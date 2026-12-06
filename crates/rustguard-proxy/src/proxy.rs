use crate::bypass_learner::BypassLearner;
use crate::ca::{build_upstream_tls_config, RootCaManager};
use crate::connection_pool::UpstreamConnector;
use crate::error::ProxyResult;
use crate::mitm::{handle_mitm_request, MitmContext};
use crate::splicing::splice_bidirectional;
use crate::tls::{build_leaf_server_config, peek_client_hello};
use dashmap::DashMap;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use rustguard_core::config::{ProxyConfig, StealthConfig};
use rustguard_filter::engine::FilterEngine;
use rustguard_stealth::cname_uncloak::CnameUncloakCache;
use rustguard_userscript::runtime::UserscriptManager;
use rustguard_wfp::windivert_redirect::{NatKey, OriginalFlowMeta};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify, Semaphore};
use tracing::{debug, error, info, warn};

/// Local transparent HTTP/HTTPS MITM proxy server.
pub struct MitmProxyServer {
    bind_addr: SocketAddr,
    ca: Arc<RootCaManager>,
    bypass_learner: Arc<BypassLearner>,
    ctx: Arc<MitmContext>,
    nat_table: Arc<DashMap<NatKey, OriginalFlowMeta>>,
    running: Arc<AtomicBool>,
    shutdown: Arc<Notify>,
    bound_addr: parking_lot::RwLock<Option<SocketAddr>>,
}

impl MitmProxyServer {
    /// Create a new local MITM proxy server.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        bind_addr: SocketAddr,
        ca: Arc<RootCaManager>,
        proxy_cfg: Arc<arc_swap::ArcSwap<ProxyConfig>>,
        stealth_cfg: Arc<arc_swap::ArcSwap<StealthConfig>>,
        filter_engine: Arc<FilterEngine>,
        cname_cache: Arc<CnameUncloakCache>,
        userscripts: Arc<UserscriptManager>,
        nat_table: Arc<DashMap<NatKey, OriginalFlowMeta>>,
        telemetry_tx: Option<mpsc::Sender<rustguard_core::telemetry::TelemetryEvent>>,
    ) -> ProxyResult<Self> {
        let upstream_tls = build_upstream_tls_config()?;
        let dpi_split = if proxy_cfg.load().dpi_bypass {
            Some(5usize)
        } else {
            None
        };
        let connector = UpstreamConnector::new(upstream_tls, None, dpi_split);

        let mut secret = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut secret);

        let ctx = Arc::new(MitmContext {
            proxy_cfg,
            stealth_cfg,
            filter_engine,
            cname_cache,
            userscripts,
            connector,
            telemetry_tx,
            token_secret: secret,
        });

        Ok(Self {
            bind_addr,
            ca,
            bypass_learner: Arc::new(BypassLearner::new()),
            ctx,
            nat_table,
            running: Arc::new(AtomicBool::new(false)),
            shutdown: Arc::new(Notify::new()),
            bound_addr: parking_lot::RwLock::new(None),
        })
    }

    /// Borrow the bypass learner (to display auto-bypassed apps in UI).
    pub fn bypass_learner(&self) -> Arc<BypassLearner> {
        self.bypass_learner.clone()
    }

    /// Borrow the Root CA manager.
    pub fn ca_manager(&self) -> Arc<RootCaManager> {
        self.ca.clone()
    }

    /// Bound socket address.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.read()
    }

    /// Start accepting transparent TCP connections.
    pub async fn start(&self) -> ProxyResult<()> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Ok(());
        }

        let listener = TcpListener::bind(self.bind_addr).await?;
        let actual_addr = listener.local_addr()?;
        *self.bound_addr.write() = Some(actual_addr);
        info!("MITM proxy listening on {}", actual_addr);

        let ca = self.ca.clone();
        let learner = self.bypass_learner.clone();
        let ctx = self.ctx.clone();
        let nat_table = self.nat_table.clone();
        let running = self.running.clone();
        let shutdown = self.shutdown.clone();
        let conn_sem = Arc::new(Semaphore::new(512));

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.notified() => break,
                    res = listener.accept() => {
                        match res {
                            Ok((stream, peer_addr)) => {
                                let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                                    warn!("MITM proxy max concurrent connections reached");
                                    continue;
                                };
                                let ca = ca.clone();
                                let learner = learner.clone();
                                let ctx = ctx.clone();
                                let nat_table = nat_table.clone();
                                let local_port = actual_addr.port();

                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = handle_connection(
                                        stream,
                                        peer_addr,
                                        local_port,
                                        ca,
                                        learner,
                                        ctx,
                                        nat_table,
                                    )
                                    .await
                                    {
                                        debug!("Proxy connection {} ended: {}", peer_addr, e);
                                    }
                                });
                            }
                            Err(e) => {
                                if running.load(Ordering::Acquire) {
                                    error!("Proxy accept error: {}", e);
                                }
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(())
    }

    /// Stop accepting new connections.
    pub fn stop(&self) {
        if self.running.swap(false, Ordering::SeqCst) {
            self.shutdown.notify_waiters();
            info!("MITM proxy stopped");
        }
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    local_port: u16,
    ca: Arc<RootCaManager>,
    learner: Arc<BypassLearner>,
    ctx: Arc<MitmContext>,
    nat_table: Arc<DashMap<NatKey, OriginalFlowMeta>>,
) -> ProxyResult<()> {
    let nat_key = NatKey {
        proto: 6,
        client_ip: peer_addr.ip(),
        client_port: peer_addr.port(),
        proxy_port: local_port,
    };
    let meta = nat_table.get(&nat_key).map(|v| v.clone());
    let (target_addr, app_pid, app_exe) = match meta {
        Some(m) => (m.original_dst, m.pid, m.app_exe),
        None => (peer_addr, 0, String::new()),
    };

    // Peek first byte to distinguish TLS ClientHello (0x16) vs plain HTTP
    let mut first = [0u8; 1];
    let n = stream.peek(&mut first).await?;
    if n == 0 {
        return Ok(());
    }

    if first[0] == 0x16 {
        let peeked = peek_client_hello(&stream).await?;
        let sni = peeked
            .sni
            .clone()
            .unwrap_or_else(|| target_addr.ip().to_string());
        let cfg = ctx.proxy_cfg.load();

        if learner.should_bypass(&cfg, &app_exe, peeked.sni.as_deref()) {
            let mut up = ctx.connector.connect_tcp(target_addr).await?;
            let _ = splice_bidirectional(&mut stream, &mut up).await?;
            return Ok(());
        }

        let server_cfg = build_leaf_server_config(&ca, &sni, &peeked.alpn)?;
        let start =
            tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream)
                .await
                .map_err(|e| {
                    crate::error::ProxyError::Mitm(format!("ClientHello accept failed: {}", e))
                })?;
        let tls_stream = match start.into_stream(server_cfg).await {
            Ok(s) => s,
            Err(e) => {
                // Client rejected our leaf cert -> likely certificate pinning; learn automatic bypass!
                learner.record_pin_failure(&app_exe, &sni);
                return Err(crate::error::ProxyError::CertPinning(format!(
                    "Auto-learned pin bypass for {} ({}): {}",
                    sni, app_exe, e
                )));
            }
        };

        let io = TokioIo::new(tls_stream);
        let svc = service_fn(move |req| {
            let ctx = ctx.clone();
            let sni = sni.clone();
            let app_exe = app_exe.clone();
            async move {
                handle_mitm_request(ctx, req, "https", &sni, target_addr, app_pid, &app_exe).await
            }
        });

        let _ = AutoServerBuilder::new(TokioExecutor::new())
            .serve_connection(io, svc)
            .await;
    } else {
        // Plain HTTP/1.1 or HTTP/2
        let io = TokioIo::new(stream);
        let host_fallback = target_addr.ip().to_string();
        let svc = service_fn(move |req| {
            let ctx = ctx.clone();
            let host = host_fallback.clone();
            let app_exe = app_exe.clone();
            async move {
                handle_mitm_request(ctx, req, "http", &host, target_addr, app_pid, &app_exe).await
            }
        });
        let _ = AutoServerBuilder::new(TokioExecutor::new())
            .serve_connection(io, svc)
            .await;
    }

    Ok(())
}
