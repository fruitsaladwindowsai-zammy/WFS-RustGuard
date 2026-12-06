use crate::crash_recovery::recover_orphaned_wfp;
use crate::error::{ServiceError, ServiceResult};
use crate::ipc_server::ServiceIpcHandler;
use crate::sensitive_lock::SensitiveLock;
use crate::subsystems::Subsystems;
use crate::telemetry_ring::TelemetryRing;
use arc_swap::ArcSwap;
use rustguard_core::config::RootConfig;
use rustguard_core::flow::ProtectionState;
use rustguard_core::telemetry::TelemetryBatch;
use rustguard_dns::config::DnsProxyConfig;
use rustguard_dns::filter::DnsFilterEngine;
use rustguard_dns::server::DnsServer;
use rustguard_filter::compiler::CompiledEngineBundle;
use rustguard_filter::engine::FilterEngine;
use rustguard_firewall::engine::FirewallEngine;
use rustguard_firewall::geoip::GeoIpResolver;
use rustguard_ipc::protocol::TelemetryStreamMessage;
use rustguard_ipc::sddl::DEFAULT_PIPE_NAME;
use rustguard_ipc::server::IpcServer;
use rustguard_proxy::ca::RootCaManager;
use rustguard_proxy::proxy::MitmProxyServer;
use rustguard_stealth::cname_uncloak::CnameUncloakCache;
use rustguard_storage::config_store::ConfigStore;
use rustguard_storage::filter_cache::FilterCache;
use rustguard_storage::sqlite::init_database;
use rustguard_userscript::runtime::UserscriptManager;
use rustguard_wfp::anti_loop::AntiLoopExclusion;
use rustguard_wfp::wfp_session::WfpSession;
use rustguard_wfp::windivert_redirect::{RedirectorConfig, WinDivertRedirector};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify};
use tracing::{info, warn};

/// Orchestrates startup, live operation, and graceful teardown of all RustGuard subsystems.
pub struct ServiceOrchestrator {
    shutdown: Arc<Notify>,
}

impl Default for ServiceOrchestrator {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceOrchestrator {
    /// Create a new orchestrator.
    pub fn new() -> Self {
        Self {
            shutdown: Arc::new(Notify::new()),
        }
    }

    /// Borrow shutdown trigger.
    pub fn shutdown_handle(&self) -> Arc<Notify> {
        self.shutdown.clone()
    }

    /// Run the bounded-thread Tokio runtime until shutdown is signaled.
    pub fn run_blocking(&self) -> ServiceResult<()> {
        let worker_threads = std::thread::available_parallelism()
            .map(|n| n.get().min(4))
            .unwrap_or(2);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .thread_name("rustguard-svc")
            .enable_all()
            .build()?;

        rt.block_on(self.run_async())
    }

    /// Boot all subsystems asynchronously and wait for shutdown.
    pub async fn run_async(&self) -> ServiceResult<()> {
        let data_dir = resolve_data_dir();
        std::fs::create_dir_all(&data_dir)?;

        let _ = recover_orphaned_wfp();

        let config_store = ConfigStore::new(data_dir.join("config.toml"));
        let root_cfg = config_store
            .load()
            .await
            .unwrap_or_else(|_| RootConfig::default());
        let _ = config_store.save(&root_cfg).await;

        let db = init_database(data_dir.join("data").join("rustguard.db")).await?;
        let filter_cache = FilterCache::new(db.clone(), data_dir.join("cache"))?;

        // Fast snapshot load (< 150ms) or empty fallback before first background sync
        let initial_bundle =
            match CompiledEngineBundle::load_from_cache(&filter_cache, "default_content_bundle")
                .await
            {
                Ok(Some(b)) => (*b).clone_for_swap(),
                _ => CompiledEngineBundle::compile(
                    ["||doubleclick.net^", "||googlesyndication.com^"],
                    Default::default(),
                ),
            };
        let filter_engine = Arc::new(FilterEngine::new(initial_bundle));

        let cname_cache = Arc::new(CnameUncloakCache::new());
        let userscripts = Arc::new(UserscriptManager::new());

        let mut dns_cfg =
            DnsProxyConfig::from_core(&root_cfg.dns).unwrap_or_else(|_| DnsProxyConfig::default());
        // If port 53 bind fails in unprivileged console dev mode, fallback cleanly
        let dns_server = match DnsServer::new(dns_cfg.clone(), DnsFilterEngine::default()) {
            Ok(s) => Arc::new(s),
            Err(e) => return Err(ServiceError::SubsystemInit(e.to_string())),
        };
        if let Err(e) = dns_server.start().await {
            warn!(
                "DNS bind {} failed ({}); falling back to 127.0.0.1:5353",
                dns_cfg.listen_addr, e
            );
            dns_cfg.listen_addr = "127.0.0.1:5353"
                .parse()
                .map_err(|_| ServiceError::Config("invalid fallback addr".to_string()))?;
            dns_server.swap_config(dns_cfg.clone());
            let _ = dns_server.start().await;
        }

        let cname_clone = cname_cache.clone();
        dns_server.set_event_hook(Arc::new(move |ev| {
            if !ev.cname_chain.is_empty() {
                cname_clone.record_cnames(&ev.domain, ev.cname_chain);
            }
        }));

        let ca = Arc::new(
            RootCaManager::load_or_create(data_dir.join("certs"))
                .map_err(|e| ServiceError::SubsystemInit(e.to_string()))?,
        );

        let anti_loop = Arc::new(AntiLoopExclusion::new()?);
        let wfp = match WfpSession::new(anti_loop.clone()) {
            Ok(w) => Some(Arc::new(w)),
            Err(e) => {
                warn!(
                    "WFP session skipped (run elevated for full kernel firewall): {}",
                    e
                );
                None
            }
        };

        let divert_cfg = RedirectorConfig {
            proxy_port: root_cfg.proxy.bind_address.port(),
            dns_port: dns_server.local_addr().map(|a| a.port()).unwrap_or(53),
            downgrade_quic: root_cfg.advanced.quic_downgrade,
            ..Default::default()
        };
        let divert_inst = Arc::new(WinDivertRedirector::new(divert_cfg, anti_loop));
        let nat_table = divert_inst.nat_table();
        let divert = match divert_inst.start() {
            Ok(()) => Some(divert_inst),
            Err(e) => {
                warn!(
                    "WinDivert skipped (run elevated with WinDivert64.sys): {}",
                    e
                );
                None
            }
        };

        let geoip_country = data_dir.join("data").join("dbip-country-lite.mmdb");
        let geoip_asn = data_dir.join("data").join("dbip-asn-lite.mmdb");
        let geoip = GeoIpResolver::open(Some(&geoip_country), Some(&geoip_asn))
            .unwrap_or_else(|_| GeoIpResolver::empty());
        let firewall = Arc::new(FirewallEngine::new(root_cfg.firewall.clone(), geoip));

        let (telem_tx, mut telem_rx) = mpsc::channel(2048);
        let proxy_cfg = Arc::new(ArcSwap::from_pointee(root_cfg.proxy.clone()));
        let stealth_cfg = Arc::new(ArcSwap::from_pointee(root_cfg.stealth.clone()));

        let mitm_proxy = Arc::new(
            MitmProxyServer::new(
                root_cfg.proxy.bind_address,
                ca.clone(),
                proxy_cfg.clone(),
                stealth_cfg.clone(),
                filter_engine.clone(),
                cname_cache.clone(),
                userscripts.clone(),
                nat_table,
                Some(telem_tx),
            )
            .map_err(|e| ServiceError::SubsystemInit(e.to_string()))?,
        );
        if let Err(e) = mitm_proxy.start().await {
            warn!("MITM proxy listen failed: {}", e);
        }

        let sub = Arc::new(Subsystems {
            started_at: Instant::now(),
            data_dir,
            config_store,
            config: Arc::new(ArcSwap::from_pointee(root_cfg.clone())),
            proxy_cfg,
            stealth_cfg,
            protection_state: Arc::new(ArcSwap::from_pointee(ProtectionState::Active)),
            db,
            filter_cache,
            filter_engine,
            cname_cache,
            userscripts,
            dns_server,
            ca,
            mitm_proxy,
            firewall,
            wfp,
            divert,
            telemetry: Arc::new(TelemetryRing::new(2048)),
            lock: Arc::new(SensitiveLock::default()),
            shutdown: self.shutdown.clone(),
        });

        // Start daily 24h automatic open-source list updater
        sub.spawn_daily_updater();

        // Start Named Pipe IPC server
        let mut ipc_server = IpcServer::new(DEFAULT_PIPE_NAME, ServiceIpcHandler::new(sub.clone()));
        ipc_server.start().await?;
        let ipc_arc = Arc::new(tokio::sync::Mutex::new(ipc_server));

        // Coalesced telemetry pump (records in ring + broadcasts every 250ms / 64 events)
        let sub_telem = sub.clone();
        let ipc_telem = ipc_arc.clone();
        let shut_telem = self.shutdown.clone();
        tokio::spawn(async move {
            let mut batch = Vec::with_capacity(64);
            let mut seq = 0u64;
            let mut interval = tokio::time::interval(Duration::from_millis(250));
            loop {
                tokio::select! {
                    _ = shut_telem.notified() => break,
                    Some(ev) = telem_rx.recv() => {
                        sub_telem.telemetry.record(ev.clone());
                        batch.push(ev);
                        if batch.len() >= 64 {
                            seq += 1;
                            let msg = TelemetryStreamMessage::Batch(TelemetryBatch::new(std::mem::take(&mut batch), seq));
                            ipc_telem.lock().await.broadcast_telemetry(msg).await;
                        }
                    }
                    _ = interval.tick() => {
                        if !batch.is_empty() {
                            seq += 1;
                            let msg = TelemetryStreamMessage::Batch(TelemetryBatch::new(std::mem::take(&mut batch), seq));
                            ipc_telem.lock().await.broadcast_telemetry(msg).await;
                        }
                    }
                }
            }
        });

        info!("WFS-RustGuard service is fully operational");
        self.shutdown.notified().await;

        info!("Shutting down WFS-RustGuard subsystems...");
        if let Some(d) = &sub.divert {
            d.stop();
        }
        sub.mitm_proxy.stop();
        sub.dns_server.stop().await;
        ipc_arc.lock().await.shutdown().await;
        info!("WFS-RustGuard service stopped cleanly");
        Ok(())
    }
}

fn resolve_data_dir() -> PathBuf {
    if let Ok(pd) = std::env::var("ProgramData") {
        let candidate = PathBuf::from(pd).join("RustGuard");
        if std::fs::create_dir_all(&candidate).is_ok() {
            return candidate;
        }
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("RustGuard")
}

trait CloneForSwap {
    fn clone_for_swap(&self) -> Self;
}

impl CloneForSwap for CompiledEngineBundle {
    fn clone_for_swap(&self) -> Self {
        match self.to_bytes().and_then(|b| Self::from_bytes(&b)) {
            Ok(b) => b,
            Err(_) => Self::compile(std::iter::empty::<&str>(), self.dynamic_matrix.clone()),
        }
    }
}
