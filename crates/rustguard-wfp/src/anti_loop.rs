use crate::error::WfpResult;
use dashmap::DashMap;
use parking_lot::RwLock;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::id as process_id;
use std::time::{Duration, Instant};
use tracing::info;
use windows::core::PWSTR;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Lightweight cached mapping from `(protocol, local_ip, local_port)` -> `(pid, image_path)`.
#[derive(Debug, Clone)]
pub struct ProcessMeta {
    /// Windows process ID.
    pub pid: u32,
    /// Full executable path (lowercase normalized for matching).
    pub exe_path: String,
    /// Cache insertion time.
    pub cached_at: Instant,
}

/// Anti-loop exclusion and local socket-to-PID attribution manager.
pub struct AntiLoopExclusion {
    service_pid: u32,
    service_exe_path: Option<String>,
    excluded_ports: RwLock<HashSet<u16>>,
    socket_pid_cache: DashMap<(u8, IpAddr, u16), ProcessMeta>,
    pid_exe_cache: DashMap<u32, String>,
}

impl AntiLoopExclusion {
    /// Create a new anti-loop exclusion manager for the current process.
    pub fn new() -> WfpResult<Self> {
        let pid = process_id();
        let exe_path = Self::query_process_image(pid);
        info!(
            "Anti-loop exclusion initialized: service_pid={}, exe={:?}",
            pid, exe_path
        );

        Ok(Self {
            service_pid: pid,
            service_exe_path: exe_path,
            excluded_ports: RwLock::new(HashSet::new()),
            socket_pid_cache: DashMap::with_capacity(2048),
            pid_exe_cache: DashMap::with_capacity(512),
        })
    }

    /// Return the service's own PID.
    pub fn service_pid(&self) -> u32 {
        self.service_pid
    }

    /// Return the service executable path if resolved.
    pub fn service_exe_path(&self) -> Option<&str> {
        self.service_exe_path.as_deref()
    }

    /// Register a local port (e.g. proxy listener or upstream ephemeral port) as excluded.
    pub fn add_excluded_port(&self, port: u16) {
        self.excluded_ports.write().insert(port);
    }

    /// Remove a local port from exclusion.
    pub fn remove_excluded_port(&self, port: u16) {
        self.excluded_ports.write().remove(&port);
    }

    /// Check if a PID is excluded (our own service process).
    #[inline]
    pub fn should_exclude_by_pid(&self, pid: u32) -> bool {
        pid == self.service_pid
    }

    /// Check if a raw IPv4/IPv6 packet belongs to our own local proxy ports or service PID.
    pub fn should_exclude_packet(&self, packet: &[u8], outbound: bool) -> bool {
        let Some(tuple) = parse_packet_five_tuple(packet) else {
            return false;
        };

        let local_port = if outbound {
            tuple.src_port
        } else {
            tuple.dst_port
        };

        if self.excluded_ports.read().contains(&local_port) {
            return true;
        }

        if outbound {
            if let Some(meta) = self.lookup_socket_owner(tuple.proto, tuple.src_ip, tuple.src_port)
            {
                return meta.pid == self.service_pid;
            }
        }

        false
    }

    /// Resolve owning `(pid, exe_path)` for a local socket using `GetExtendedTcpTable`/`UdpTable` with TTL cache.
    pub fn lookup_socket_owner(
        &self,
        proto: u8,
        local_ip: IpAddr,
        local_port: u16,
    ) -> Option<ProcessMeta> {
        let key = (proto, local_ip, local_port);
        if let Some(entry) = self.socket_pid_cache.get(&key) {
            if entry.cached_at.elapsed() < Duration::from_secs(5) {
                return Some(entry.clone());
            }
        }

        let pid = match (proto, local_ip) {
            (6, IpAddr::V4(ip)) => find_tcp4_pid(ip, local_port),
            (6, IpAddr::V6(ip)) => find_tcp6_pid(ip, local_port),
            (17, IpAddr::V4(ip)) => find_udp4_pid(ip, local_port),
            (17, IpAddr::V6(ip)) => find_udp6_pid(ip, local_port),
            _ => None,
        }?;

        let exe_path = if let Some(cached) = self.pid_exe_cache.get(&pid) {
            cached.clone()
        } else {
            let resolved = Self::query_process_image(pid).unwrap_or_default();
            if self.pid_exe_cache.len() > 2048 {
                self.pid_exe_cache.clear();
            }
            self.pid_exe_cache.insert(pid, resolved.clone());
            resolved
        };

        let meta = ProcessMeta {
            pid,
            exe_path,
            cached_at: Instant::now(),
        };

        if self.socket_pid_cache.len() > 8192 {
            self.socket_pid_cache.clear();
        }
        self.socket_pid_cache.insert(key, meta.clone());
        Some(meta)
    }

    /// Query full executable image path for a Windows PID.
    pub fn query_process_image(pid: u32) -> Option<String> {
        if pid == 0 || pid == 4 {
            return Some("System".to_string());
        }
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_FORMAT(0),
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        };
        unsafe {
            let _ = CloseHandle(handle);
        }
        if ok.is_ok() && len > 0 {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        }
    }
}

/// Parsed IPv4/IPv6 + TCP/UDP 5-tuple from a raw IP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketFiveTuple {
    /// True if IPv6, false if IPv4.
    pub is_ipv6: bool,
    /// IP protocol number (6 = TCP, 17 = UDP).
    pub proto: u8,
    /// Header length of the IP layer in bytes (L4 header offset).
    pub l4_offset: usize,
    /// Source IP address.
    pub src_ip: IpAddr,
    /// Destination IP address.
    pub dst_ip: IpAddr,
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
}

/// Parse IPv4/IPv6 + TCP/UDP 5-tuple without any heap allocation.
pub fn parse_packet_five_tuple(packet: &[u8]) -> Option<PacketFiveTuple> {
    if packet.is_empty() {
        return None;
    }
    let version = packet[0] >> 4;
    match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = ((packet[0] & 0x0F) as usize) * 4;
            if ihl < 20 || packet.len() < ihl + 4 {
                return None;
            }
            let proto = packet[9];
            if proto != 6 && proto != 17 {
                return None;
            }
            let src_ip = IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            ));
            let dst_ip = IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            ));
            let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
            let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
            Some(PacketFiveTuple {
                is_ipv6: false,
                proto,
                l4_offset: ihl,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
            })
        }
        6 => {
            if packet.len() < 44 {
                return None;
            }
            let proto = packet[6];
            if proto != 6 && proto != 17 {
                return None;
            }
            let mut src_octets = [0u8; 16];
            let mut dst_octets = [0u8; 16];
            src_octets.copy_from_slice(&packet[8..24]);
            dst_octets.copy_from_slice(&packet[24..40]);
            let src_port = u16::from_be_bytes([packet[40], packet[41]]);
            let dst_port = u16::from_be_bytes([packet[42], packet[43]]);
            Some(PacketFiveTuple {
                is_ipv6: true,
                proto,
                l4_offset: 40,
                src_ip: IpAddr::V6(Ipv6Addr::from(src_octets)),
                dst_ip: IpAddr::V6(Ipv6Addr::from(dst_octets)),
                src_port,
                dst_port,
            })
        }
        _ => None,
    }
}

fn find_tcp4_pid(local_ip: Ipv4Addr, local_port: u16) -> Option<u32> {
    let mut size = 0u32;
    unsafe {
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let ret = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if ret != 0 {
        return None;
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };
    let target_ip = u32::from_ne_bytes(local_ip.octets());
    for row in rows {
        let port = u16::from_be(row.dwLocalPort as u16);
        if port == local_port && (row.dwLocalAddr == target_ip || row.dwLocalAddr == 0) {
            return Some(row.dwOwningPid);
        }
    }
    None
}

fn find_tcp6_pid(local_ip: Ipv6Addr, local_port: u16) -> Option<u32> {
    let mut size = 0u32;
    unsafe {
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let ret = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if ret != 0 {
        return None;
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };
    let target = local_ip.octets();
    for row in rows {
        let port = u16::from_be(row.dwLocalPort as u16);
        if port == local_port && (row.ucLocalAddr == target || row.ucLocalAddr == [0u8; 16]) {
            return Some(row.dwOwningPid);
        }
    }
    None
}

fn find_udp4_pid(local_ip: Ipv4Addr, local_port: u16) -> Option<u32> {
    let mut size = 0u32;
    unsafe {
        let _ = GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
    }
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let ret = unsafe {
        GetExtendedUdpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if ret != 0 {
        return None;
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };
    let target_ip = u32::from_ne_bytes(local_ip.octets());
    for row in rows {
        let port = u16::from_be(row.dwLocalPort as u16);
        if port == local_port && (row.dwLocalAddr == target_ip || row.dwLocalAddr == 0) {
            return Some(row.dwOwningPid);
        }
    }
    None
}

fn find_udp6_pid(local_ip: Ipv6Addr, local_port: u16) -> Option<u32> {
    let mut size = 0u32;
    unsafe {
        let _ = GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
    }
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let ret = unsafe {
        GetExtendedUdpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if ret != 0 {
        return None;
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };
    let target = local_ip.octets();
    for row in rows {
        let port = u16::from_be(row.dwLocalPort as u16);
        if port == local_port && (row.ucLocalAddr == target || row.ucLocalAddr == [0u8; 16]) {
            return Some(row.dwOwningPid);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ipv4_tcp_five_tuple() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
        pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());

        let tuple = parse_packet_five_tuple(&pkt).expect("valid IPv4 TCP");
        assert!(!tuple.is_ipv6);
        assert_eq!(tuple.proto, 6);
        assert_eq!(tuple.src_port, 51234);
        assert_eq!(tuple.dst_port, 443);
        assert_eq!(tuple.dst_ip, IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
    }

    #[test]
    fn test_anti_loop_self_pid() {
        let anti = AntiLoopExclusion::new().expect("init anti_loop");
        assert!(anti.should_exclude_by_pid(std::process::id()));
        assert!(!anti.should_exclude_by_pid(std::process::id() + 100));
        anti.add_excluded_port(18443);
        assert!(anti.excluded_ports.read().contains(&18443));
    }
}
