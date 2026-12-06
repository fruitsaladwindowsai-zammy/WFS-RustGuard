use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use windows::core::PCWSTR;
use windows::Win32::Foundation::HWND;
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_DISPLAYNAME};

/// Discovered Windows application metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredApp {
    /// BLAKE3 hash of normalized lowercase executable path.
    pub app_id: String,
    /// Full executable path.
    pub exe_path: String,
    /// Friendly display name.
    pub display_name: String,
    /// Active PID if currently running.
    pub active_pid: Option<u32>,
    /// True if known installed browser.
    pub is_browser: bool,
}

/// Discover active networked applications and well-known installed Windows browsers.
pub fn discover_apps() -> Vec<DiscoveredApp> {
    let mut by_path: HashMap<String, DiscoveredApp> = HashMap::new();

    // 1. Check active TCP table PIDs
    for pid in active_tcp_pids() {
        if let Some(exe) = rustguard_wfp::anti_loop::AntiLoopExclusion::query_process_image(pid) {
            if exe == "System" || exe.is_empty() {
                continue;
            }
            let norm = exe.to_ascii_lowercase();
            by_path.entry(norm.clone()).or_insert_with(|| {
                let display_name = shell_display_name(&exe).unwrap_or_else(|| file_stem(&exe));
                DiscoveredApp {
                    app_id: blake3::hash(norm.as_bytes()).to_hex().to_string(),
                    exe_path: exe.clone(),
                    display_name,
                    active_pid: Some(pid),
                    is_browser: is_known_browser(&norm),
                }
            });
        }
    }

    // 2. Probe standard installed browser locations on Windows
    let candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Mozilla Firefox\firefox.exe",
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
    ];
    for c in candidates {
        if Path::new(c).exists() {
            let norm = c.to_ascii_lowercase();
            by_path
                .entry(norm.clone())
                .or_insert_with(|| DiscoveredApp {
                    app_id: blake3::hash(norm.as_bytes()).to_hex().to_string(),
                    exe_path: c.to_string(),
                    display_name: file_stem(c),
                    active_pid: None,
                    is_browser: true,
                });
        }
    }

    let mut apps: Vec<DiscoveredApp> = by_path.into_values().collect();
    apps.sort_by(|a, b| a.display_name.cmp(&b.display_name));
    apps
}

fn active_tcp_pids() -> Vec<u32> {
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
        return Vec::new();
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
        return Vec::new();
    }
    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let rows =
        unsafe { std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize) };
    rows.iter().map(|r| r.dwOwningPid).collect()
}

fn shell_display_name(path: &str) -> Option<String> {
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut info = SHFILEINFOW::default();
    let res = unsafe {
        SHGetFileInfoW(
            PCWSTR(wide.as_ptr()),
            windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL,
            Some(&mut info),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_DISPLAYNAME,
        )
    };
    if res == 0 {
        return None;
    }
    let end = info
        .szDisplayName
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(info.szDisplayName.len());
    let name = String::from_utf16_lossy(&info.szDisplayName[..end]);
    let _ = HWND::default();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn file_stem(path: &str) -> String {
    Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(path)
        .to_string()
}

fn is_known_browser(norm_path: &str) -> bool {
    norm_path.ends_with("chrome.exe")
        || norm_path.ends_with("msedge.exe")
        || norm_path.ends_with("firefox.exe")
        || norm_path.ends_with("brave.exe")
        || norm_path.ends_with("vivaldi.exe")
        || norm_path.ends_with("opera.exe")
}
