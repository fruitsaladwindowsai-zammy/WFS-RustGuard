use crate::anti_loop::AntiLoopExclusion;
use crate::error::{WfpError, WfpResult};
use crate::filter_builder::FilterSpecBuilder;
use parking_lot::Mutex;
use std::net::Ipv4Addr;
use std::sync::Arc;
use tracing::{debug, info, warn};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmProviderDeleteByKey0, FwpmSubLayerAdd0,
    FwpmSubLayerDeleteByKey0, FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
    FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_ENUM_TEMPLATE0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_PROVIDER0, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC,
    FWPM_SUBLAYER0, FWP_BYTE_BLOB, FWP_MATCH_NOT_EQUAL,
};
use windows::Win32::System::Com::CoCreateGuid;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

/// Deterministic RustGuard WFP Provider GUID.
pub const RUSTGUARD_PROVIDER_GUID: GUID = GUID::from_u128(0x9a21f401_7b12_4d9e_a810_7741e5010001);
/// Sublayer for unconditional self-exclusion (`0xFFFF`).
pub const SUBLAYER_SELF_ALLOW_GUID: GUID = GUID::from_u128(0x9a21f401_7b12_4d9e_a810_7741e5010002);
/// Sublayer for emergency kill-switch (`0x8000`).
pub const SUBLAYER_KILLSWITCH_GUID: GUID = GUID::from_u128(0x9a21f401_7b12_4d9e_a810_7741e5010003);
/// Sublayer for application-level firewall rules (`0x4000`).
pub const SUBLAYER_FIREWALL_GUID: GUID = GUID::from_u128(0x9a21f401_7b12_4d9e_a810_7741e5010004);
/// Sublayer for anti-bypass DNS enforcement (`0x2000`).
pub const SUBLAYER_DNS_LOCK_GUID: GUID = GUID::from_u128(0x9a21f401_7b12_4d9e_a810_7741e5010005);

/// Dynamic Windows Filtering Platform session manager with atomic transactions and crash-safe cleanup.
pub struct WfpSession {
    session_handle: HANDLE,
    anti_loop: Arc<AntiLoopExclusion>,
    active_filter_ids: Mutex<Vec<u64>>,
    killswitch_filter_ids: Mutex<Vec<u64>>,
    dns_lock_filter_ids: Mutex<Vec<u64>>,
    is_active: Mutex<bool>,
}

unsafe impl Send for WfpSession {}
unsafe impl Sync for WfpSession {}

impl WfpSession {
    /// Open a dynamic WFP session, sweep orphaned RustGuard filters, and register sublayers.
    pub fn new(anti_loop: Arc<AntiLoopExclusion>) -> WfpResult<Self> {
        let mut session_name: Vec<u16> = "RustGuard Dynamic Session\0".encode_utf16().collect();
        let session_cfg = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(session_name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            ..Default::default()
        };

        let mut session_handle = HANDLE::default();
        let status = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session_cfg),
                &mut session_handle,
            )
        };
        if status != 0 {
            return Err(WfpError::Wfp("FwpmEngineOpen0 failed".to_string(), status));
        }

        // Sweep any stale persistent objects left by an unclean previous exit.
        let _ = Self::sweep_orphans_on_handle(session_handle);

        // Register provider + prioritized sublayers inside a transaction.
        let tx = unsafe { FwpmTransactionBegin0(session_handle, 0) };
        if tx != 0 {
            unsafe {
                let _ = FwpmEngineClose0(session_handle);
            }
            return Err(WfpError::TransactionFailed(format!("0x{:08X}", tx)));
        }

        if let Err(e) = Self::register_provider_and_sublayers(session_handle) {
            unsafe {
                let _ = FwpmTransactionAbort0(session_handle);
                let _ = FwpmEngineClose0(session_handle);
            }
            return Err(e);
        }

        let commit = unsafe { FwpmTransactionCommit0(session_handle) };
        if commit != 0 {
            unsafe {
                let _ = FwpmEngineClose0(session_handle);
            }
            return Err(WfpError::TransactionFailed(format!("0x{:08X}", commit)));
        }

        let mgr = Self {
            session_handle,
            anti_loop,
            active_filter_ids: Mutex::new(Vec::new()),
            killswitch_filter_ids: Mutex::new(Vec::new()),
            dns_lock_filter_ids: Mutex::new(Vec::new()),
            is_active: Mutex::new(true),
        };

        // Install unconditional self-allow filter for our service executable.
        if let Err(e) = mgr.install_self_allow_filters() {
            warn!(
                "Failed to install self-allow WFP filter (non-admin?): {}",
                e
            );
        }

        info!("WFP dynamic session initialized cleanly");
        Ok(mgr)
    }

    fn register_provider_and_sublayers(handle: HANDLE) -> WfpResult<()> {
        let mut p_name: Vec<u16> = "WFS-RustGuard\0".encode_utf16().collect();
        let mut p_desc: Vec<u16> = "WFS-RustGuard System Privacy & Firewall\0"
            .encode_utf16()
            .collect();
        let provider = FWPM_PROVIDER0 {
            providerKey: RUSTGUARD_PROVIDER_GUID,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(p_name.as_mut_ptr()),
                description: PWSTR(p_desc.as_mut_ptr()),
            },
            ..Default::default()
        };
        let st = unsafe { FwpmProviderAdd0(handle, &provider, None) };
        // FWP_E_ALREADY_EXISTS = 0x80320009
        if st != 0 && st != 0x8032_0009 {
            return Err(WfpError::Wfp("FwpmProviderAdd0 failed".to_string(), st));
        }

        let sublayers = [
            (
                SUBLAYER_SELF_ALLOW_GUID,
                "RustGuard Self Allow\0",
                0xFFFFu16,
            ),
            (
                SUBLAYER_KILLSWITCH_GUID,
                "RustGuard KillSwitch\0",
                0x8000u16,
            ),
            (SUBLAYER_FIREWALL_GUID, "RustGuard Firewall\0", 0x4000u16),
            (SUBLAYER_DNS_LOCK_GUID, "RustGuard DNS Lock\0", 0x2000u16),
        ];

        for (key, name_str, weight) in sublayers {
            let mut s_name: Vec<u16> = name_str.encode_utf16().collect();
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: key,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(s_name.as_mut_ptr()),
                    description: PWSTR::null(),
                },
                providerKey: &RUSTGUARD_PROVIDER_GUID as *const GUID as *mut GUID,
                weight,
                ..Default::default()
            };
            let st = unsafe { FwpmSubLayerAdd0(handle, &sublayer, None) };
            if st != 0 && st != 0x8032_0009 {
                return Err(WfpError::Wfp("FwpmSubLayerAdd0 failed".to_string(), st));
            }
        }
        Ok(())
    }

    fn install_self_allow_filters(&self) -> WfpResult<()> {
        let Some(exe) = self.anti_loop.service_exe_path() else {
            return Ok(());
        };
        let app_id_blob = Self::get_app_id_bytes(exe)?;
        let layers = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ];
        for layer in layers {
            let filter = FilterSpecBuilder::new(
                "RustGuard Self Allow",
                "Permit rustguard-service outbound traffic",
                Self::new_guid(),
                RUSTGUARD_PROVIDER_GUID,
                layer,
                SUBLAYER_SELF_ALLOW_GUID,
            )
            .permit(true)
            .weight(15)
            .match_app_id_blob(
                windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_MATCH_EQUAL,
                app_id_blob.clone(),
            )
            .build();
            let id = self.add_filter(&filter.raw)?;
            self.active_filter_ids.lock().push(id);
        }
        Ok(())
    }

    /// Enable or disable DNS anti-bypass lock (blocks outbound port 53 & DoT 853 outside service).
    pub fn set_dns_anti_bypass(&self, enabled: bool) -> WfpResult<()> {
        self.clear_filter_group(&self.dns_lock_filter_ids)?;
        if !enabled {
            return Ok(());
        }

        let Some(exe) = self.anti_loop.service_exe_path() else {
            return Ok(());
        };
        let app_id_blob = Self::get_app_id_bytes(exe)?;

        let mut added = Vec::new();
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            for (proto, port) in [(17u8, 53u16), (6u8, 53u16), (6u8, 853u16)] {
                let built = FilterSpecBuilder::new(
                    "RustGuard DNS Anti-Bypass",
                    "Force DNS through local RustGuard resolver",
                    Self::new_guid(),
                    RUSTGUARD_PROVIDER_GUID,
                    layer,
                    SUBLAYER_DNS_LOCK_GUID,
                )
                .permit(false)
                .weight(10)
                .match_protocol(proto)
                .match_remote_port(port)
                .match_app_id_blob(FWP_MATCH_NOT_EQUAL, app_id_blob.clone())
                .build();
                let id = self.add_filter(&built.raw)?;
                added.push(id);
            }
        }
        *self.dns_lock_filter_ids.lock() = added;
        info!("DNS anti-bypass WFP lock armed");
        Ok(())
    }

    /// Enable or disable the strict WFP kill-switch (blocks all non-loopback non-service traffic).
    pub fn set_kill_switch(&self, armed: bool) -> WfpResult<()> {
        self.clear_filter_group(&self.killswitch_filter_ids)?;
        if !armed {
            info!("WFP Kill-Switch disarmed");
            return Ok(());
        }

        let mut added = Vec::new();
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ] {
            let allow_loopback = FilterSpecBuilder::new(
                "RustGuard KillSwitch Loopback Permit",
                "Allow localhost IPC during kill switch",
                Self::new_guid(),
                RUSTGUARD_PROVIDER_GUID,
                layer,
                SUBLAYER_KILLSWITCH_GUID,
            )
            .permit(true)
            .weight(15);

            let allow_built = if layer == FWPM_LAYER_ALE_AUTH_CONNECT_V4
                || layer == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
            {
                allow_loopback
                    .match_remote_ipv4(Ipv4Addr::LOCALHOST)
                    .build()
            } else {
                allow_loopback
                    .match_remote_ipv6(std::net::Ipv6Addr::LOCALHOST)
                    .build()
            };
            added.push(self.add_filter(&allow_built.raw)?);

            let block_all = FilterSpecBuilder::new(
                "RustGuard KillSwitch Block All",
                "Block internet while kill switch armed",
                Self::new_guid(),
                RUSTGUARD_PROVIDER_GUID,
                layer,
                SUBLAYER_KILLSWITCH_GUID,
            )
            .permit(false)
            .weight(1)
            .build();
            added.push(self.add_filter(&block_all.raw)?);
        }

        *self.killswitch_filter_ids.lock() = added;
        info!("WFP Kill-Switch armed");
        Ok(())
    }

    /// Block or allow a specific Windows application executable path in WFP.
    pub fn add_app_rule(&self, exe_path: &str, allow: bool) -> WfpResult<Vec<u64>> {
        let app_id_blob = Self::get_app_id_bytes(exe_path)?;
        let mut ids = Vec::new();
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ] {
            let built = FilterSpecBuilder::new(
                format!("RustGuard App Rule: {}", exe_path),
                "Per-application firewall rule",
                Self::new_guid(),
                RUSTGUARD_PROVIDER_GUID,
                layer,
                SUBLAYER_FIREWALL_GUID,
            )
            .permit(allow)
            .weight(12)
            .match_app_id_blob(
                windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_MATCH_EQUAL,
                app_id_blob.clone(),
            )
            .build();
            let id = self.add_filter(&built.raw)?;
            ids.push(id);
            self.active_filter_ids.lock().push(id);
        }
        Ok(ids)
    }

    /// Add a single filter to the active WFP session.
    pub fn add_filter(&self, filter: &FWPM_FILTER0) -> WfpResult<u64> {
        let mut filter_id = 0u64;
        let status =
            unsafe { FwpmFilterAdd0(self.session_handle, filter, None, Some(&mut filter_id)) };
        if status != 0 {
            return Err(WfpError::Wfp("FwpmFilterAdd0 failed".to_string(), status));
        }
        debug!("Added WFP filter ID={}", filter_id);
        Ok(filter_id)
    }

    /// Delete a filter by ID.
    pub fn delete_filter(&self, filter_id: u64) -> WfpResult<()> {
        let status = unsafe { FwpmFilterDeleteById0(self.session_handle, filter_id) };
        if status != 0 && status != 0x8032_0003 {
            return Err(WfpError::Wfp(
                "FwpmFilterDeleteById0 failed".to_string(),
                status,
            ));
        }
        Ok(())
    }

    fn clear_filter_group(&self, group: &Mutex<Vec<u64>>) -> WfpResult<()> {
        let ids: Vec<u64> = std::mem::take(&mut *group.lock());
        for id in ids {
            let _ = self.delete_filter(id);
        }
        Ok(())
    }

    /// Convert a file path into an `ALE_APP_ID` blob via `FwpmGetAppIdFromFileName0`.
    pub fn get_app_id_bytes(path: &str) -> WfpResult<Vec<u8>> {
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut blob_ptr: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let status = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide.as_ptr()), &mut blob_ptr) };
        if status != 0 || blob_ptr.is_null() {
            return Err(WfpError::Wfp(
                format!("FwpmGetAppIdFromFileName0 failed for {}", path),
                status,
            ));
        }
        let bytes = unsafe {
            let blob = &*blob_ptr;
            std::slice::from_raw_parts(blob.data, blob.size as usize).to_vec()
        };
        unsafe {
            FwpmFreeMemory0((&mut blob_ptr as *mut *mut FWP_BYTE_BLOB).cast());
        }
        Ok(bytes)
    }

    /// Remove any leftover RustGuard WFP objects across the system (`rustguardctl wfp-reset`).
    pub fn reset_all_rustguard_filters() -> WfpResult<usize> {
        let mut handle = HANDLE::default();
        let status =
            unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut handle) };
        if status != 0 {
            return Err(WfpError::Wfp("FwpmEngineOpen0 failed".to_string(), status));
        }
        let removed = Self::sweep_orphans_on_handle(handle)?;
        unsafe {
            let _ = FwpmEngineClose0(handle);
        }
        Ok(removed)
    }

    fn sweep_orphans_on_handle(handle: HANDLE) -> WfpResult<usize> {
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &RUSTGUARD_PROVIDER_GUID as *const GUID as *mut GUID,
            ..Default::default()
        };
        let mut enum_handle = HANDLE::default();
        let st = unsafe { FwpmFilterCreateEnumHandle0(handle, Some(&template), &mut enum_handle) };
        if st != 0 {
            return Ok(0);
        }

        let mut removed = 0usize;
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut returned = 0u32;
            let st =
                unsafe { FwpmFilterEnum0(handle, enum_handle, 64, &mut entries, &mut returned) };
            if st != 0 || returned == 0 || entries.is_null() {
                break;
            }
            let slice = unsafe { std::slice::from_raw_parts(entries, returned as usize) };
            for &filter_ptr in slice {
                if !filter_ptr.is_null() {
                    let fid = unsafe { (*filter_ptr).filterId };
                    if unsafe { FwpmFilterDeleteById0(handle, fid) } == 0 {
                        removed += 1;
                    }
                }
            }
            unsafe {
                FwpmFreeMemory0((&mut entries as *mut *mut *mut FWPM_FILTER0).cast());
            }
        }

        unsafe {
            let _ = FwpmFilterDestroyEnumHandle0(handle, enum_handle);
        }
        for sub in [
            SUBLAYER_SELF_ALLOW_GUID,
            SUBLAYER_KILLSWITCH_GUID,
            SUBLAYER_FIREWALL_GUID,
            SUBLAYER_DNS_LOCK_GUID,
        ] {
            let _ = unsafe { FwpmSubLayerDeleteByKey0(handle, &sub) };
        }
        let _ = unsafe { FwpmProviderDeleteByKey0(handle, &RUSTGUARD_PROVIDER_GUID) };
        Ok(removed)
    }

    /// Generate a new random Windows GUID.
    pub fn new_guid() -> GUID {
        unsafe { CoCreateGuid() }.unwrap_or_default()
    }
}

impl Drop for WfpSession {
    fn drop(&mut self) {
        let mut active = self.is_active.lock();
        if *active {
            let _ = self.clear_filter_group(&self.killswitch_filter_ids);
            let _ = self.clear_filter_group(&self.dns_lock_filter_ids);
            let _ = self.clear_filter_group(&self.active_filter_ids);
            unsafe {
                let _ = FwpmEngineClose0(self.session_handle);
            }
            *active = false;
            info!("WFP dynamic session closed cleanly");
        }
    }
}
