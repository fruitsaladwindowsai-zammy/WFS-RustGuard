use crate::config::{DnsProtocol, UpstreamConfig, UpstreamStrategy};
use crate::error::{DnsError, DnsResult};
use hickory_proto::op::Message;
use hickory_proto::rr::RData;
use reqwest::Client;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tracing::debug;

/// Result of querying an upstream DNS server.
#[derive(Debug, Clone)]
pub struct UpstreamResponse {
    /// Upstream ID that answered.
    pub upstream_id: String,
    /// Raw DNS wire-format response bytes.
    pub wire_bytes: Vec<u8>,
    /// Round-trip latency in milliseconds.
    pub latency_ms: u64,
    /// Extracted CNAME chain from the answer section (feeds CNAME uncloaking).
    pub cname_chain: Vec<String>,
}

/// Encrypted upstream DNS client supporting DoH, DoT, DoQ, Plain, and parallel benchmarking.
pub struct UpstreamClient {
    http_client: Client,
    tls_connector: TlsConnector,
    rr_counter: AtomicUsize,
    query_timeout: Duration,
}

impl UpstreamClient {
    /// Create a new upstream client with WebPKI root certificates (`ring`).
    pub fn new(query_timeout: Duration) -> DnsResult<Self> {
        let http_client = Client::builder()
            .timeout(query_timeout)
            .pool_idle_timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| DnsError::Doh(format!("Reqwest client init failed: {}", e)))?;

        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(DnsError::Tls)?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        Ok(Self {
            http_client,
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
            rr_counter: AtomicUsize::new(0),
            query_timeout,
        })
    }

    /// Forward a DNS wire-format query across configured upstreams according to `strategy`.
    pub async fn exchange(
        &self,
        upstreams: &[UpstreamConfig],
        strategy: UpstreamStrategy,
        wire_query: &[u8],
    ) -> DnsResult<UpstreamResponse> {
        let mut enabled: Vec<&UpstreamConfig> = upstreams.iter().filter(|u| u.enabled).collect();
        if enabled.is_empty() {
            return Err(DnsError::Upstream("No enabled DNS upstreams".to_string()));
        }
        enabled.sort_by_key(|u| u.priority);

        match strategy {
            UpstreamStrategy::RoundRobin => {
                let start = self.rr_counter.fetch_add(1, Ordering::Relaxed) % enabled.len();
                for offset in 0..enabled.len() {
                    let u = enabled[(start + offset) % enabled.len()];
                    if let Ok(resp) = self.query_single(u, wire_query).await {
                        return Ok(resp);
                    }
                }
                Err(DnsError::Upstream("All upstreams failed".to_string()))
            }
            UpstreamStrategy::Parallel => {
                let mut set = tokio::task::JoinSet::new();
                for u in enabled.iter().take(4) {
                    let u_owned = (*u).clone();
                    let q = wire_query.to_vec();
                    let http = self.http_client.clone();
                    let tls = self.tls_connector.clone();
                    let to = self.query_timeout;
                    set.spawn(
                        async move { query_upstream_raw(&http, &tls, to, &u_owned, &q).await },
                    );
                }
                while let Some(res) = set.join_next().await {
                    if let Ok(Ok(resp)) = res {
                        return Ok(resp);
                    }
                }
                Err(DnsError::Upstream(
                    "Parallel upstream queries failed".to_string(),
                ))
            }
            _ => {
                let mut last_err = None;
                for u in enabled {
                    match self.query_single(u, wire_query).await {
                        Ok(resp) => return Ok(resp),
                        Err(e) => {
                            debug!("Upstream {} failed: {}", u.id, e);
                            last_err = Some(e);
                        }
                    }
                }
                Err(last_err.unwrap_or_else(|| DnsError::Upstream("No response".to_string())))
            }
        }
    }

    /// Query a single plain UDP/TCP DNS server directly (used for Split-DNS forwarding).
    pub async fn query_plain_addr(
        &self,
        addr: SocketAddr,
        wire_query: &[u8],
    ) -> DnsResult<Vec<u8>> {
        query_plain_udp(addr, wire_query, self.query_timeout).await
    }

    /// Query a specific upstream configuration.
    pub async fn query_single(
        &self,
        upstream: &UpstreamConfig,
        wire_query: &[u8],
    ) -> DnsResult<UpstreamResponse> {
        query_upstream_raw(
            &self.http_client,
            &self.tls_connector,
            self.query_timeout,
            upstream,
            wire_query,
        )
        .await
    }

    /// Benchmark all enabled upstreams concurrently with a lightweight query and return `id -> rtt_ms`.
    pub async fn benchmark(&self, upstreams: &[UpstreamConfig]) -> HashMap<String, u64> {
        let probe = build_probe_query("example.com");
        let mut results = HashMap::new();
        let mut set = tokio::task::JoinSet::new();

        for u in upstreams.iter().filter(|u| u.enabled) {
            let u_owned = u.clone();
            let q = probe.clone();
            let http = self.http_client.clone();
            let tls = self.tls_connector.clone();
            let to = Duration::from_secs(3);
            set.spawn(async move {
                let res = query_upstream_raw(&http, &tls, to, &u_owned, &q).await;
                (u_owned.id, res.map(|r| r.latency_ms))
            });
        }

        while let Some(Ok((id, res))) = set.join_next().await {
            if let Ok(ms) = res {
                results.insert(id, ms);
            }
        }
        results
    }
}

async fn query_upstream_raw(
    http_client: &Client,
    tls_connector: &TlsConnector,
    query_timeout: Duration,
    upstream: &UpstreamConfig,
    wire_query: &[u8],
) -> DnsResult<UpstreamResponse> {
    let start = Instant::now();
    let wire_bytes = match upstream.protocol {
        DnsProtocol::Doh => {
            let resp = http_client
                .post(&upstream.address)
                .header("content-type", "application/dns-message")
                .header("accept", "application/dns-message")
                .body(wire_query.to_vec())
                .send()
                .await
                .map_err(|e| DnsError::Doh(e.to_string()))?;

            if !resp.status().is_success() {
                return Err(DnsError::Doh(format!("HTTP {}", resp.status())));
            }
            resp.bytes()
                .await
                .map_err(|e| DnsError::Doh(e.to_string()))?
                .to_vec()
        }
        DnsProtocol::Dot => {
            let addr: SocketAddr = upstream
                .address
                .parse()
                .map_err(|e| DnsError::Dot(format!("Invalid DoT addr: {}", e)))?;
            let sni = upstream
                .tls_server_name
                .clone()
                .unwrap_or_else(|| addr.ip().to_string());
            query_dot(tls_connector, addr, &sni, wire_query, query_timeout).await?
        }
        DnsProtocol::Doq => {
            let addr: SocketAddr = upstream
                .address
                .parse()
                .map_err(|e| DnsError::Doq(format!("Invalid DoQ addr: {}", e)))?;
            let sni = upstream
                .tls_server_name
                .clone()
                .unwrap_or_else(|| addr.ip().to_string());
            query_doq(addr, &sni, wire_query, query_timeout).await?
        }
        DnsProtocol::Plain | DnsProtocol::Dnscrypt => {
            let addr: SocketAddr = upstream
                .address
                .parse()
                .map_err(|e| DnsError::Upstream(format!("Invalid DNS addr: {}", e)))?;
            query_plain_udp(addr, wire_query, query_timeout).await?
        }
    };

    let cname_chain = extract_cnames(&wire_bytes);
    Ok(UpstreamResponse {
        upstream_id: upstream.id.clone(),
        wire_bytes,
        latency_ms: start.elapsed().as_millis() as u64,
        cname_chain,
    })
}

async fn query_plain_udp(
    addr: SocketAddr,
    wire_query: &[u8],
    query_timeout: Duration,
) -> DnsResult<Vec<u8>> {
    let bind_addr = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(addr).await?;
    sock.send(wire_query).await?;

    let mut buf = vec![0u8; 4096];
    let n = timeout(query_timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| DnsError::Upstream("Plain DNS timeout".to_string()))??;
    buf.truncate(n);
    Ok(buf)
}

async fn query_dot(
    tls_connector: &TlsConnector,
    addr: SocketAddr,
    sni: &str,
    wire_query: &[u8],
    query_timeout: Duration,
) -> DnsResult<Vec<u8>> {
    let fut = async {
        let tcp = TcpStream::connect(addr).await?;
        let server_name = ServerName::try_from(sni.to_string())
            .map_err(|_| DnsError::Dot("Invalid SNI name".to_string()))?;
        let mut tls = tls_connector.connect(server_name, tcp).await?;

        let len_prefix = (wire_query.len() as u16).to_be_bytes();
        tls.write_all(&len_prefix).await?;
        tls.write_all(wire_query).await?;
        tls.flush().await?;

        let mut resp_len_buf = [0u8; 2];
        tls.read_exact(&mut resp_len_buf).await?;
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        let mut resp = vec![0u8; resp_len];
        tls.read_exact(&mut resp).await?;
        Ok::<Vec<u8>, DnsError>(resp)
    };

    timeout(query_timeout, fut)
        .await
        .map_err(|_| DnsError::Dot("DoT query timed out".to_string()))?
}

async fn query_doq(
    addr: SocketAddr,
    sni: &str,
    wire_query: &[u8],
    query_timeout: Duration,
) -> DnsResult<Vec<u8>> {
    let fut = async {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(DnsError::Tls)?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"doq".to_vec()];

        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| DnsError::Doq(e.to_string()))?;
        let mut endpoint = quinn::Endpoint::client(if addr.is_ipv6() {
            "[::]:0"
                .parse()
                .map_err(|_| DnsError::Doq("bind".to_string()))?
        } else {
            "0.0.0.0:0"
                .parse()
                .map_err(|_| DnsError::Doq("bind".to_string()))?
        })?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));

        let conn = endpoint
            .connect(addr, sni)
            .map_err(|e| DnsError::Doq(e.to_string()))?
            .await
            .map_err(|e| DnsError::Doq(e.to_string()))?;

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| DnsError::Doq(e.to_string()))?;

        // RFC 9250 DNS-over-QUIC: 2-octet length prefix + message with ID=0.
        let mut query = wire_query.to_vec();
        if query.len() >= 2 {
            query[0] = 0;
            query[1] = 0;
        }
        let len_prefix = (query.len() as u16).to_be_bytes();
        send.write_all(&len_prefix)
            .await
            .map_err(|e| DnsError::Doq(e.to_string()))?;
        send.write_all(&query)
            .await
            .map_err(|e| DnsError::Doq(e.to_string()))?;
        let _ = send.finish();

        let mut len_buf = [0u8; 2];
        recv.read_exact(&mut len_buf)
            .await
            .map_err(|e| DnsError::Doq(e.to_string()))?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        let mut resp = vec![0u8; resp_len];
        recv.read_exact(&mut resp)
            .await
            .map_err(|e| DnsError::Doq(e.to_string()))?;

        if resp.len() >= 2 && wire_query.len() >= 2 {
            resp[0] = wire_query[0];
            resp[1] = wire_query[1];
        }
        conn.close(0u32.into(), b"done");
        Ok::<Vec<u8>, DnsError>(resp)
    };

    timeout(query_timeout, fut)
        .await
        .map_err(|_| DnsError::Doq("DoQ query timed out".to_string()))?
}

/// Extract CNAME targets from a serialized DNS response message.
pub fn extract_cnames(wire_bytes: &[u8]) -> Vec<String> {
    let Ok(msg) = Message::from_vec(wire_bytes) else {
        return Vec::new();
    };
    let mut cnames = Vec::new();
    for ans in msg.answers() {
        if let Some(RData::CNAME(target)) = ans.data() {
            cnames.push(
                target
                    .to_string()
                    .trim_end_matches('.')
                    .to_ascii_lowercase(),
            );
        }
    }
    cnames
}

fn build_probe_query(domain: &str) -> Vec<u8> {
    use hickory_proto::op::{MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RecordType};
    let mut msg = Message::new();
    msg.set_id(0x1337);
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    if let Ok(name) = Name::from_ascii(domain) {
        msg.add_query(Query::query(name, RecordType::A));
    }
    msg.to_vec().unwrap_or_default()
}
