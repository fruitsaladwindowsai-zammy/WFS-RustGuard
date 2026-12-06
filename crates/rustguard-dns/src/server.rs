use crate::cache::{normalize_qname, DnsCache};
use crate::config::DnsProxyConfig;
use crate::error::{DnsError, DnsResult};
use crate::filter::{null_ip_for, DnsFilterDecision, DnsFilterEngine, DnsRewriteTarget};
use crate::safesearch::SafeSearchEnforcer;
use crate::split_dns::SplitDnsRouter;
use crate::upstream::UpstreamClient;
use arc_swap::ArcSwap;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use rustguard_ipc::protocol::DnsStats;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::{debug, error, info};

/// Callback invoked whenever DNS resolves CNAME records or logs a query event.
pub type DnsEventHook = Arc<dyn Fn(DnsQueryEvent) + Send + Sync>;

/// Telemetry/CNAME event emitted by `DnsServer`.
#[derive(Debug, Clone)]
pub struct DnsQueryEvent {
    /// Queried domain name.
    pub domain: String,
    /// Query record type.
    pub record_type: String,
    /// True if blocked or rewritten by filter/parental rule.
    pub blocked: bool,
    /// Matched rule string if any.
    pub matched_rule: Option<String>,
    /// Resolved CNAME chain (for CNAME uncloaking).
    pub cname_chain: Vec<String>,
    /// Latency in microseconds.
    pub latency_us: u64,
}

/// High-throughput local DNS proxy server (UDP + TCP).
pub struct DnsServer {
    config: Arc<ArcSwap<DnsProxyConfig>>,
    filter: Arc<ArcSwap<DnsFilterEngine>>,
    cache: Arc<DnsCache>,
    upstream: Arc<UpstreamClient>,
    running: Arc<AtomicBool>,
    shutdown: Arc<Notify>,
    total_queries: Arc<AtomicU64>,
    blocked_queries: Arc<AtomicU64>,
    last_latencies: Arc<parking_lot::RwLock<HashMap<String, u64>>>,
    event_hook: Arc<parking_lot::RwLock<Option<DnsEventHook>>>,
    tasks: parking_lot::Mutex<Vec<JoinHandle<()>>>,
    bound_addr: parking_lot::RwLock<Option<SocketAddr>>,
}

impl DnsServer {
    /// Create a new local DNS server instance.
    pub fn new(config: DnsProxyConfig, filter: DnsFilterEngine) -> DnsResult<Self> {
        let cache = Arc::new(DnsCache::new(
            config.cache_max_entries,
            config.cache_min_ttl,
            config.cache_max_ttl,
        ));
        let upstream = Arc::new(UpstreamClient::new(config.query_timeout)?);

        Ok(Self {
            config: Arc::new(ArcSwap::from_pointee(config)),
            filter: Arc::new(ArcSwap::from_pointee(filter)),
            cache,
            upstream,
            running: Arc::new(AtomicBool::new(false)),
            shutdown: Arc::new(Notify::new()),
            total_queries: Arc::new(AtomicU64::new(0)),
            blocked_queries: Arc::new(AtomicU64::new(0)),
            last_latencies: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            event_hook: Arc::new(parking_lot::RwLock::new(None)),
            tasks: parking_lot::Mutex::new(Vec::new()),
            bound_addr: parking_lot::RwLock::new(None),
        })
    }

    /// Attach a telemetry/CNAME callback.
    pub fn set_event_hook(&self, hook: DnsEventHook) {
        *self.event_hook.write() = Some(hook);
    }

    /// Atomically hot-swap DNS filter rules with zero downtime.
    pub fn swap_filter(&self, new_filter: DnsFilterEngine) {
        self.filter.store(Arc::new(new_filter));
        self.cache.flush();
    }

    /// Atomically hot-swap DNS configuration.
    pub fn swap_config(&self, new_cfg: DnsProxyConfig) {
        self.config.store(Arc::new(new_cfg));
    }

    /// Return the actual bound local socket address (useful when bound to port `0` in tests).
    pub fn local_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.read()
    }

    /// Start listening on UDP and TCP sockets.
    pub async fn start(&self) -> DnsResult<()> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Ok(());
        }

        let listen_addr = self.config.load().listen_addr;
        let udp = Arc::new(UdpSocket::bind(listen_addr).await?);
        let actual_addr = udp.local_addr()?;
        *self.bound_addr.write() = Some(actual_addr);

        let tcp = TcpListener::bind(actual_addr).await?;
        info!("DNS proxy listening on {} (UDP+TCP)", actual_addr);

        let ctx = ServerContext {
            config: self.config.clone(),
            filter: self.filter.clone(),
            cache: self.cache.clone(),
            upstream: self.upstream.clone(),
            total_queries: self.total_queries.clone(),
            blocked_queries: self.blocked_queries.clone(),
            last_latencies: self.last_latencies.clone(),
            event_hook: self.event_hook.clone(),
        };

        // UDP worker loop
        let udp_ctx = ctx.clone();
        let udp_running = self.running.clone();
        let udp_shutdown = self.shutdown.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    _ = udp_shutdown.notified() => break,
                    res = udp.recv_from(&mut buf) => {
                        match res {
                            Ok((n, peer)) => {
                                let req = buf[..n].to_vec();
                                let sock = udp.clone();
                                let c = udp_ctx.clone();
                                tokio::spawn(async move {
                                    match handle_dns_wire(&c, &req).await {
                                        Ok(resp) => {
                                            let _ = sock.send_to(&resp, peer).await;
                                        }
                                        Err(e) => debug!("DNS UDP query error: {}", e),
                                    }
                                });
                            }
                            Err(e) => {
                                if udp_running.load(Ordering::Acquire) {
                                    error!("DNS UDP recv error: {}", e);
                                }
                                break;
                            }
                        }
                    }
                }
            }
        });

        // TCP worker loop
        let tcp_ctx = ctx;
        let tcp_running = self.running.clone();
        let tcp_shutdown = self.shutdown.clone();
        let tcp_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tcp_shutdown.notified() => break,
                    res = tcp.accept() => {
                        match res {
                            Ok((mut stream, _peer)) => {
                                let c = tcp_ctx.clone();
                                tokio::spawn(async move {
                                    loop {
                                        let mut len_buf = [0u8; 2];
                                        if stream.read_exact(&mut len_buf).await.is_err() {
                                            break;
                                        }
                                        let len = u16::from_be_bytes(len_buf) as usize;
                                        if len == 0 || len > 65535 {
                                            break;
                                        }
                                        let mut req = vec![0u8; len];
                                        if stream.read_exact(&mut req).await.is_err() {
                                            break;
                                        }
                                        match handle_dns_wire(&c, &req).await {
                                            Ok(resp) => {
                                                let mut framed = Vec::with_capacity(2 + resp.len());
                                                framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                                                framed.extend_from_slice(&resp);
                                                if stream.write_all(&framed).await.is_err() {
                                                    break;
                                                }
                                            }
                                            Err(e) => {
                                                debug!("DNS TCP query error: {}", e);
                                                break;
                                            }
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                if tcp_running.load(Ordering::Acquire) {
                                    error!("DNS TCP accept error: {}", e);
                                }
                                break;
                            }
                        }
                    }
                }
            }
        });

        let mut tasks = self.tasks.lock();
        tasks.push(udp_task);
        tasks.push(tcp_task);
        Ok(())
    }

    /// Flush the DNS cache.
    pub fn flush_cache(&self) {
        self.cache.flush();
    }

    /// Benchmark all configured upstreams.
    pub async fn benchmark_upstreams(&self) -> HashMap<String, u64> {
        let upstreams = self.config.load().upstreams.clone();
        let res = self.upstream.benchmark(&upstreams).await;
        *self.last_latencies.write() = res.clone();
        res
    }

    /// Snapshot live DNS statistics for IPC / UI.
    pub fn stats(&self) -> DnsStats {
        DnsStats {
            total_queries: self.total_queries.load(Ordering::Relaxed),
            cache_hits: self.cache.hits(),
            cache_misses: self.cache.misses(),
            blocked_queries: self.blocked_queries.load(Ordering::Relaxed),
            upstream_latency_ms: self.last_latencies.read().clone(),
            cache_size: self.cache.len(),
        }
    }

    /// Stop the DNS server cleanly.
    pub async fn stop(&self) {
        if self.running.swap(false, Ordering::SeqCst) {
            self.shutdown.notify_waiters();
            let handles = std::mem::take(&mut *self.tasks.lock());
            for h in handles {
                h.abort();
            }
            info!("DNS proxy stopped");
        }
    }
}

#[derive(Clone)]
struct ServerContext {
    config: Arc<ArcSwap<DnsProxyConfig>>,
    filter: Arc<ArcSwap<DnsFilterEngine>>,
    cache: Arc<DnsCache>,
    upstream: Arc<UpstreamClient>,
    total_queries: Arc<AtomicU64>,
    blocked_queries: Arc<AtomicU64>,
    last_latencies: Arc<parking_lot::RwLock<HashMap<String, u64>>>,
    event_hook: Arc<parking_lot::RwLock<Option<DnsEventHook>>>,
}

async fn handle_dns_wire(ctx: &ServerContext, wire_query: &[u8]) -> DnsResult<Vec<u8>> {
    let start = std::time::Instant::now();
    ctx.total_queries.fetch_add(1, Ordering::Relaxed);

    let req = Message::from_vec(wire_query)?;
    let Some(query) = req.queries().first() else {
        return Err(DnsError::InvalidDomain("Missing DNS question".to_string()));
    };

    let qname = normalize_qname(&query.name().to_string());
    let qtype = query.query_type();
    let cfg = ctx.config.load();

    // 1. Split-DNS routing
    let split = SplitDnsRouter::new(cfg.split_dns.clone());
    if let Some(lan_dns) = split.match_upstream(&qname) {
        let resp = ctx.upstream.query_plain_addr(lan_dns, wire_query).await?;
        emit_event(ctx, qname, qtype, false, None, Vec::new(), start);
        return Ok(resp);
    }

    // 2. Parental SafeSearch CNAME rewrite
    let safesearch = SafeSearchEnforcer::new(cfg.safesearch.clone());
    if let Some(rw) = safesearch.check_rewrite(&qname) {
        ctx.blocked_queries.fetch_add(1, Ordering::Relaxed);
        let resp = build_cname_response(&req, &rw.cname_target)?;
        emit_event(
            ctx,
            qname,
            qtype,
            true,
            Some(format!("safesearch -> {}", rw.cname_target)),
            vec![rw.cname_target],
            start,
        );
        return Ok(resp);
    }

    // 3. AdGuard DNS rules / hosts / service toggles
    if cfg.enable_filtering {
        let filter = ctx.filter.load();
        match filter.evaluate(&qname, qtype) {
            DnsFilterDecision::Block { rule, rcode } => {
                ctx.blocked_queries.fetch_add(1, Ordering::Relaxed);
                let resp = build_block_response(&req, qtype, rcode)?;
                emit_event(ctx, qname, qtype, true, Some(rule), Vec::new(), start);
                return Ok(resp);
            }
            DnsFilterDecision::Rewrite { rule, target } => {
                let resp = match target {
                    DnsRewriteTarget::Ip(ip) => build_ip_response(&req, ip)?,
                    DnsRewriteTarget::Cname(cname) => build_cname_response(&req, &cname)?,
                    DnsRewriteTarget::Status(rc) => build_block_response(&req, qtype, rc)?,
                };
                emit_event(ctx, qname, qtype, true, Some(rule), Vec::new(), start);
                return Ok(resp);
            }
            DnsFilterDecision::Allow | DnsFilterDecision::AllowOverride { .. } => {}
        }
    }

    // 4. Cache lookup
    if cfg.enable_cache {
        if let Some(cached) = ctx.cache.get(&qname, qtype, req.id()) {
            emit_event(ctx, qname, qtype, false, None, Vec::new(), start);
            return Ok(cached);
        }
    }

    // 5. Encrypted upstream exchange (DoH / DoT / DoQ)
    let up_resp = ctx
        .upstream
        .exchange(&cfg.upstreams, cfg.upstream_strategy, wire_query)
        .await?;

    ctx.last_latencies
        .write()
        .insert(up_resp.upstream_id.clone(), up_resp.latency_ms);

    if cfg.enable_cache {
        if let Ok(parsed) = Message::from_vec(&up_resp.wire_bytes) {
            ctx.cache
                .put(&qname, qtype, &parsed, up_resp.wire_bytes.clone());
        }
    }

    emit_event(ctx, qname, qtype, false, None, up_resp.cname_chain, start);
    Ok(up_resp.wire_bytes)
}

fn emit_event(
    ctx: &ServerContext,
    domain: String,
    qtype: RecordType,
    blocked: bool,
    matched_rule: Option<String>,
    cname_chain: Vec<String>,
    start: std::time::Instant,
) {
    if let Some(hook) = ctx.event_hook.read().as_ref() {
        hook(DnsQueryEvent {
            domain,
            record_type: qtype.to_string(),
            blocked,
            matched_rule,
            cname_chain,
            latency_us: start.elapsed().as_micros() as u64,
        });
    }
}

fn build_block_response(
    req: &Message,
    qtype: RecordType,
    rcode: ResponseCode,
) -> DnsResult<Vec<u8>> {
    let mut resp = Message::new();
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(req.op_code());
    resp.set_recursion_desired(req.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_response_code(rcode);
    for q in req.queries() {
        resp.add_query(q.clone());
    }

    if rcode == ResponseCode::NoError {
        if let (Some(q), Some(ip)) = (req.queries().first(), null_ip_for(qtype)) {
            let rdata = match ip {
                IpAddr::V4(v4) => RData::A(A(v4)),
                IpAddr::V6(v6) => RData::AAAA(AAAA(v6)),
            };
            resp.add_answer(Record::from_rdata(q.name().clone(), 60, rdata));
        }
    }
    Ok(resp.to_vec()?)
}

fn build_ip_response(req: &Message, ip: IpAddr) -> DnsResult<Vec<u8>> {
    let mut resp = Message::new();
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_recursion_desired(req.recursion_desired());
    resp.set_recursion_available(true);
    for q in req.queries() {
        resp.add_query(q.clone());
    }
    if let Some(q) = req.queries().first() {
        let rdata = match ip {
            IpAddr::V4(v4) => RData::A(A(v4)),
            IpAddr::V6(v6) => RData::AAAA(AAAA(v6)),
        };
        resp.add_answer(Record::from_rdata(q.name().clone(), 60, rdata));
    }
    Ok(resp.to_vec()?)
}

fn build_cname_response(req: &Message, target: &str) -> DnsResult<Vec<u8>> {
    let mut resp = Message::new();
    resp.set_id(req.id());
    resp.set_message_type(MessageType::Response);
    resp.set_recursion_desired(req.recursion_desired());
    resp.set_recursion_available(true);
    for q in req.queries() {
        resp.add_query(q.clone());
    }
    if let Some(q) = req.queries().first() {
        let fqdn = Name::from_ascii(format!("{}.", target.trim_end_matches('.')))?;
        resp.add_answer(Record::from_rdata(
            q.name().clone(),
            60,
            RData::CNAME(CNAME(fqdn)),
        ));
    }
    Ok(resp.to_vec()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::OpCode;
    use hickory_proto::op::Query;

    #[tokio::test]
    async fn test_local_dns_server_blocks_and_rewrites() {
        let cfg = DnsProxyConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        };

        let filter = DnsFilterEngine::from_lines([
            "||ads.example.com^",
            "||nas.home^$dnsrewrite=192.168.1.99",
        ]);
        let server = DnsServer::new(cfg, filter).expect("create server");
        server.start().await.expect("start server");
        let addr = server.local_addr().expect("bound addr");

        // Test over DNS-over-TCP on loopback (works reliably even behind strict host UDP loopback firewalls).
        let mut msg = Message::new();
        msg.set_id(0x4242);
        msg.set_message_type(MessageType::Query);
        msg.set_op_code(OpCode::Query);
        msg.set_recursion_desired(true);
        msg.add_query(Query::query(
            Name::from_ascii("nas.home.").unwrap(),
            RecordType::A,
        ));
        let payload = msg.to_vec().unwrap();

        let mut tcp_client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let len_prefix = (payload.len() as u16).to_be_bytes();
        tcp_client.write_all(&len_prefix).await.unwrap();
        tcp_client.write_all(&payload).await.unwrap();
        let mut rlen_buf = [0u8; 2];
        tcp_client.read_exact(&mut rlen_buf).await.unwrap();
        let rlen = u16::from_be_bytes(rlen_buf) as usize;
        let mut tbuf = vec![0u8; rlen];
        tcp_client.read_exact(&mut tbuf).await.unwrap();
        let resp = Message::from_vec(&tbuf).unwrap();
        assert_eq!(resp.id(), 0x4242);
        assert_eq!(resp.answers().len(), 1);
        assert_eq!(
            resp.answers()[0].data(),
            Some(&RData::A(A("192.168.1.99".parse().unwrap())))
        );

        // Second query on a fresh TCP stream verifies ad-blocking
        let mut ad_msg = Message::new();
        ad_msg.set_id(0x4343);
        ad_msg.set_message_type(MessageType::Query);
        ad_msg.set_op_code(OpCode::Query);
        ad_msg.set_recursion_desired(true);
        ad_msg.add_query(Query::query(
            Name::from_ascii("ads.example.com.").unwrap(),
            RecordType::A,
        ));
        let ad_payload = ad_msg.to_vec().unwrap();
        let mut tcp_ad = tokio::net::TcpStream::connect(addr).await.unwrap();
        tcp_ad
            .write_all(&(ad_payload.len() as u16).to_be_bytes())
            .await
            .unwrap();
        tcp_ad.write_all(&ad_payload).await.unwrap();
        tcp_ad.read_exact(&mut rlen_buf).await.unwrap();
        let ad_rlen = u16::from_be_bytes(rlen_buf) as usize;
        let mut ad_tbuf = vec![0u8; ad_rlen];
        tcp_ad.read_exact(&mut ad_tbuf).await.unwrap();
        let ad_resp = Message::from_vec(&ad_tbuf).unwrap();
        assert_eq!(ad_resp.id(), 0x4343);
        assert_eq!(server.stats().blocked_queries, 1);

        server.stop().await;
    }
}
