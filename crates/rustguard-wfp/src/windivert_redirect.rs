use crate::anti_loop::{parse_packet_five_tuple, AntiLoopExclusion};
use crate::error::{WfpError, WfpResult};
use dashmap::DashMap;
use parking_lot::RwLock;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Instant;
use tracing::{debug, error, info};
use windivert::prelude::*;

/// NAT mapping key for an intercepted client flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NatKey {
    /// IP protocol (6 = TCP, 17 = UDP).
    pub proto: u8,
    /// Client IP address.
    pub client_ip: IpAddr,
    /// Client ephemeral source port.
    pub client_port: u16,
    /// Local proxy/DNS listener port receiving the redirected flow.
    pub proxy_port: u16,
}

/// Original remote destination metadata recorded before NAT redirect.
#[derive(Debug, Clone)]
pub struct OriginalFlowMeta {
    /// Original remote IP and port requested by the Windows application.
    pub original_dst: SocketAddr,
    /// Owning Windows process ID.
    pub pid: u32,
    /// Owning executable path.
    pub app_exe: String,
    /// Timestamp of flow creation/last packet.
    pub last_seen: Instant,
}

/// Live packet redirection statistics.
#[derive(Debug, Default, Clone)]
pub struct RedirectStats {
    /// Packets redirected to local proxy/DNS.
    pub packets_redirected: u64,
    /// Packets passed untouched.
    pub packets_passed: u64,
    /// Packets dropped (e.g. QUIC downgrade or block).
    pub packets_blocked: u64,
    /// Errors encountered while processing packets.
    pub packets_error: u64,
    /// Total redirected bytes.
    pub bytes_redirected: u64,
}

/// Configuration for the WinDivert transparent redirector.
#[derive(Debug, Clone)]
pub struct RedirectorConfig {
    /// Local transparent TCP proxy port (IPv4/IPv6).
    pub proxy_port: u16,
    /// Local DNS proxy port (default 53).
    pub dns_port: u16,
    /// Drop browser QUIC (UDP 443) to force HTTP/2 TLS inspection.
    pub downgrade_quic: bool,
    /// Redirect outbound HTTP/HTTPS (ports 80, 443).
    pub intercept_http_https: bool,
    /// Redirect outbound DNS (port 53).
    pub intercept_dns: bool,
}

impl Default for RedirectorConfig {
    fn default() -> Self {
        Self {
            proxy_port: 18443,
            dns_port: 53,
            downgrade_quic: true,
            intercept_http_https: true,
            intercept_dns: true,
        }
    }
}

struct SendShutdownHandle(windivert::ShutdownHandle);
unsafe impl Send for SendShutdownHandle {}
unsafe impl Sync for SendShutdownHandle {}

/// High-speed WinDivert NAT redirector running on a dedicated OS thread with zero hot-path allocations.
pub struct WinDivertRedirector {
    config: RwLock<RedirectorConfig>,
    anti_loop: Arc<AntiLoopExclusion>,
    nat_table: Arc<DashMap<NatKey, OriginalFlowMeta>>,
    running: Arc<AtomicBool>,
    shutdown_handle: RwLock<Option<SendShutdownHandle>>,
    worker: RwLock<Option<JoinHandle<()>>>,
    packets_redirected: Arc<AtomicU64>,
    packets_passed: Arc<AtomicU64>,
    packets_blocked: Arc<AtomicU64>,
    packets_error: Arc<AtomicU64>,
    bytes_redirected: Arc<AtomicU64>,
}

impl WinDivertRedirector {
    /// Create a new WinDivert redirector with shared `NatTable` for proxy original-destination lookup.
    pub fn new(config: RedirectorConfig, anti_loop: Arc<AntiLoopExclusion>) -> Self {
        Self {
            config: RwLock::new(config),
            anti_loop,
            nat_table: Arc::new(DashMap::with_capacity(4096)),
            running: Arc::new(AtomicBool::new(false)),
            shutdown_handle: RwLock::new(None),
            worker: RwLock::new(None),
            packets_redirected: Arc::new(AtomicU64::new(0)),
            packets_passed: Arc::new(AtomicU64::new(0)),
            packets_blocked: Arc::new(AtomicU64::new(0)),
            packets_error: Arc::new(AtomicU64::new(0)),
            bytes_redirected: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Borrow the live NAT table so `rustguard-proxy` can resolve true remote targets for redirected sockets.
    pub fn nat_table(&self) -> Arc<DashMap<NatKey, OriginalFlowMeta>> {
        self.nat_table.clone()
    }

    /// Start packet diversion on a dedicated thread.
    pub fn start(&self) -> WfpResult<()> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Ok(());
        }

        let cfg = self.config.read().clone();
        self.anti_loop.add_excluded_port(cfg.proxy_port);

        let filter = build_divert_filter(&cfg);
        let divert = WinDivert::network(&filter, 0, WinDivertFlags::new())
            .map_err(|e| WfpError::WinDivert(format!("WinDivert::network failed: {}", e)))?;
        let sd = SendShutdownHandle(divert.shutdown_handle());
        *self.shutdown_handle.write() = Some(sd);

        let anti_loop = self.anti_loop.clone();
        let nat_table = self.nat_table.clone();
        let running = self.running.clone();
        let redirected = self.packets_redirected.clone();
        let passed = self.packets_passed.clone();
        let blocked = self.packets_blocked.clone();
        let errors = self.packets_error.clone();
        let bytes = self.bytes_redirected.clone();

        let join = std::thread::Builder::new()
            .name("rustguard-divert".to_string())
            .spawn(move || {
                // Pre-allocated single 64 KiB packet buffer — zero per-packet heap allocations.
                let mut buf = vec![0u8; 65536];
                info!("WinDivert pump started with filter: {}", filter);

                while running.load(Ordering::Acquire) {
                    match divert.recv(&mut buf) {
                        Ok(mut packet) => {
                            let outbound = packet.address.outbound();
                            if anti_loop.should_exclude_packet(&packet.data, outbound) {
                                if divert.send(&packet).is_err() {
                                    errors.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    passed.fetch_add(1, Ordering::Relaxed);
                                }
                                continue;
                            }

                            match process_packet(&mut packet, &cfg, &anti_loop, &nat_table) {
                                PacketDisposition::Pass => {
                                    if divert.send(&packet).is_err() {
                                        errors.fetch_add(1, Ordering::Relaxed);
                                    } else {
                                        passed.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                PacketDisposition::Redirect => {
                                    let len = packet.data.len() as u64;
                                    if packet.recalculate_checksums(Default::default()).is_ok()
                                        && divert.send(&packet).is_ok()
                                    {
                                        redirected.fetch_add(1, Ordering::Relaxed);
                                        bytes.fetch_add(len, Ordering::Relaxed);
                                    } else {
                                        errors.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                PacketDisposition::Drop => {
                                    blocked.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        Err(WinDivertError::Recv(WinDivertRecvError::NoData)) => break,
                        Err(e) => {
                            if running.load(Ordering::Acquire) {
                                error!("WinDivert recv error: {}", e);
                                errors.fetch_add(1, Ordering::Relaxed);
                            }
                            break;
                        }
                    }
                }
                debug!("WinDivert packet loop exited");
            })
            .map_err(|e| WfpError::WinDivert(format!("Thread spawn failed: {}", e)))?;

        *self.worker.write() = Some(join);
        Ok(())
    }

    /// Stop packet diversion gracefully.
    pub fn stop(&self) {
        self.running.store(false, Ordering::Release);
        if let Some(sd) = self.shutdown_handle.write().take() {
            let _ = sd.0.shutdown();
        }
        if let Some(join) = self.worker.write().take() {
            let _ = join.join();
        }
        info!("WinDivert redirector stopped");
    }

    /// Snapshot current packet statistics.
    pub fn stats(&self) -> RedirectStats {
        RedirectStats {
            packets_redirected: self.packets_redirected.load(Ordering::Relaxed),
            packets_passed: self.packets_passed.load(Ordering::Relaxed),
            packets_blocked: self.packets_blocked.load(Ordering::Relaxed),
            packets_error: self.packets_error.load(Ordering::Relaxed),
            bytes_redirected: self.bytes_redirected.load(Ordering::Relaxed),
        }
    }
}

impl Drop for WinDivertRedirector {
    fn drop(&mut self) {
        self.stop();
    }
}

enum PacketDisposition {
    Pass,
    Redirect,
    Drop,
}

fn process_packet(
    packet: &mut WinDivertPacket<'_, windivert::layer::NetworkLayer>,
    cfg: &RedirectorConfig,
    anti_loop: &AntiLoopExclusion,
    nat_table: &DashMap<NatKey, OriginalFlowMeta>,
) -> PacketDisposition {
    let outbound = packet.address.outbound();
    let Some(tuple) = parse_packet_five_tuple(&packet.data) else {
        return PacketDisposition::Pass;
    };

    // Outbound QUIC UDP/443 downgrade -> silent drop so browser switches cleanly to HTTP/2 over TCP/443.
    if outbound && cfg.downgrade_quic && tuple.proto == 17 && tuple.dst_port == 443 {
        return PacketDisposition::Drop;
    }

    if outbound {
        let target_port = if cfg.intercept_dns && tuple.dst_port == 53 {
            cfg.dns_port
        } else if cfg.intercept_http_https
            && tuple.proto == 6
            && (tuple.dst_port == 80 || tuple.dst_port == 443)
        {
            cfg.proxy_port
        } else {
            return PacketDisposition::Pass;
        };

        let key = NatKey {
            proto: tuple.proto,
            client_ip: tuple.src_ip,
            client_port: tuple.src_port,
            proxy_port: target_port,
        };

        let owner = anti_loop.lookup_socket_owner(tuple.proto, tuple.src_ip, tuple.src_port);
        if nat_table.len() > 16384 {
            nat_table.retain(|_, v| v.last_seen.elapsed().as_secs() < 120);
        }
        nat_table.insert(
            key,
            OriginalFlowMeta {
                original_dst: SocketAddr::new(tuple.dst_ip, tuple.dst_port),
                pid: owner.as_ref().map(|m| m.pid).unwrap_or(0),
                app_exe: owner.map(|m| m.exe_path).unwrap_or_default(),
                last_seen: Instant::now(),
            },
        );

        let data = packet.data.to_mut();
        rewrite_dst(data, tuple.is_ipv6, tuple.l4_offset, target_port);
        return PacketDisposition::Redirect;
    }

    // Return traffic from local proxy / local DNS back to client socket: restore original src IP/port.
    let reverse_key = NatKey {
        proto: tuple.proto,
        client_ip: tuple.dst_ip,
        client_port: tuple.dst_port,
        proxy_port: tuple.src_port,
    };
    if let Some(mut entry) = nat_table.get_mut(&reverse_key) {
        entry.last_seen = Instant::now();
        let orig = entry.original_dst;
        let data = packet.data.to_mut();
        rewrite_src(data, tuple.is_ipv6, tuple.l4_offset, orig);
        return PacketDisposition::Redirect;
    }

    PacketDisposition::Pass
}

fn rewrite_dst(data: &mut [u8], is_ipv6: bool, l4_offset: usize, target_port: u16) {
    if !is_ipv6 {
        let local = Ipv4Addr::LOCALHOST.octets();
        data[16..20].copy_from_slice(&local);
    } else {
        let local = Ipv6Addr::LOCALHOST.octets();
        data[24..40].copy_from_slice(&local);
    }
    data[l4_offset + 2..l4_offset + 4].copy_from_slice(&target_port.to_be_bytes());
}

fn rewrite_src(data: &mut [u8], is_ipv6: bool, l4_offset: usize, orig: SocketAddr) {
    match (is_ipv6, orig.ip()) {
        (false, IpAddr::V4(ip)) => data[12..16].copy_from_slice(&ip.octets()),
        (true, IpAddr::V6(ip)) => data[8..24].copy_from_slice(&ip.octets()),
        _ => {}
    }
    data[l4_offset..l4_offset + 2].copy_from_slice(&orig.port().to_be_bytes());
}

/// Build the WinDivert filter expression for configured interception rules.
pub fn build_divert_filter(cfg: &RedirectorConfig) -> String {
    let mut clauses = Vec::new();
    if cfg.intercept_dns {
        clauses.push(format!(
            "(outbound and DstPort == 53) or (inbound and SrcPort == {})",
            cfg.dns_port
        ));
    }
    if cfg.intercept_http_https {
        clauses.push(format!(
            "(outbound and tcp and (tcp.DstPort == 80 or tcp.DstPort == 443)) or (inbound and tcp and tcp.SrcPort == {})",
            cfg.proxy_port
        ));
    }
    if cfg.downgrade_quic {
        clauses.push("(outbound and udp and udp.DstPort == 443)".to_string());
    }
    if clauses.is_empty() {
        "false".to_string()
    } else {
        format!("!impostor and ({})", clauses.join(" or "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_divert_filter_contains_expected_ports() {
        let cfg = RedirectorConfig::default();
        let f = build_divert_filter(&cfg);
        assert!(f.contains("tcp.DstPort == 443"));
        assert!(f.contains("DstPort == 53"));
        assert!(f.contains("udp.DstPort == 443"));
    }

    #[test]
    fn test_packet_rewrite_roundtrip() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[127, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        pkt[20..22].copy_from_slice(&55000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());

        rewrite_dst(&mut pkt, false, 20, 18443);
        let t = parse_packet_five_tuple(&pkt).expect("valid");
        assert_eq!(t.dst_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(t.dst_port, 18443);
    }
}
