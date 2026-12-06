#![allow(clippy::large_enum_variant)]

use crate::error::IpcError;
use rustguard_core::telemetry::{AggregatedStats, TelemetryBatch};
use rustguard_core::{
    config::RootConfig,
    flow::{FlowDecision, ProtectionState},
    profile::ProfileConfig,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Request from client (UI/CLI) to service.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcRequest {
    /// Get current service status.
    GetStatus,
    /// Get full configuration.
    GetConfig,
    /// Update configuration (partial update).
    UpdateConfig { config: RootConfig },
    /// Get active profile.
    GetActiveProfile,
    /// Set active profile by name.
    SetActiveProfile { name: String },
    /// Get all profiles.
    GetProfiles,
    /// Update a specific profile.
    UpdateProfile { profile: ProfileConfig },
    /// Get protection state.
    GetProtectionState,
    /// Set protection state.
    SetProtectionState { state: ProtectionState },
    /// Pause protection (with optional duration).
    PauseProtection {
        until: Option<chrono::DateTime<chrono::Utc>>,
    },
    /// Resume protection.
    ResumeProtection,
    /// Arm kill switch.
    ArmKillSwitch,
    /// Disarm kill switch.
    DisarmKillSwitch,
    /// Get telemetry stream subscription (server push).
    SubscribeTelemetry { since_sequence: Option<u64> },
    /// Unsubscribe from telemetry.
    UnsubscribeTelemetry,
    /// Get aggregated statistics for dashboard.
    GetAggregatedStats {
        since: Option<chrono::DateTime<chrono::Utc>>,
    },
    /// Test a URL against the filter engine.
    TestFilter { url: String, resource_type: String },
    /// Trigger filter list update.
    UpdateFilters,
    /// Get filter lists metadata.
    GetFilterLists,
    /// Enable/disable a filter list.
    SetFilterListEnabled { id: String, enabled: bool },
    /// Add custom filter list.
    AddFilterList { url: String, name: String },
    /// Remove custom filter list.
    RemoveFilterList { id: String },
    /// Get firewall rules.
    GetFirewallRules,
    /// Add firewall rule.
    AddFirewallRule { rule: FirewallRule },
    /// Update firewall rule.
    UpdateFirewallRule { rule: FirewallRule },
    /// Remove firewall rule.
    RemoveFirewallRule { app_id: String },
    /// Get DNS stats.
    GetDnsStats,
    /// Flush DNS cache.
    FlushDnsCache,
    /// Run DNS benchmark.
    BenchmarkDns,
    /// Get certificate status.
    GetCertificateStatus,
    /// Install root certificate.
    InstallRootCert,
    /// Export root certificate.
    ExportRootCert { format: CertExportFormat },
    /// Remove root certificate.
    RemoveRootCert,
    /// Get service logs.
    GetLogs {
        since: Option<chrono::DateTime<chrono::Utc>>,
        limit: Option<usize>,
    },
    /// Reset WFP (emergency network recovery).
    ResetWfp,
    /// Trigger full diagnostics export.
    ExportDiagnostics,
    /// Get version info.
    GetVersion,
    /// Resolve an interactive firewall Ask-mode connection prompt.
    ResolveAskPrompt { prompt_id: uuid::Uuid, allow: bool },
    /// Verify sensitive lock PIN.
    VerifyPin { pin: String },
    /// Set or update sensitive lock PIN.
    SetPin { new_pin: String },
    /// Discover installed & active Windows apps.
    GetDiscoveredApps,
    /// Toggle Extension Coexistence Mode (skip redundant HTML rewriting) for a browser.
    SetBrowserCoexistence { app_exe: String, coexistence: bool },
    /// List installed userscripts & userstyles.
    GetUserscripts,
    /// Install a userscript/userstyle from raw source.
    InstallUserscript { source: String, enabled: bool },
    /// Enable/disable a userscript by ID.
    ToggleUserscript { id: String, enabled: bool },
    /// Get auto-bypassed pinned certificate domains.
    GetAutoBypassedApps,
}

/// Firewall rule for IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    pub app_id: String,
    pub action: rustguard_core::config::FirewallAction,
    pub domains: Vec<String>,
    pub ports: Vec<u16>,
    pub protocols: Vec<rustguard_core::config::FirewallProtocol>,
}

/// Certificate export format.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CertExportFormat {
    Pem,
    Der,
    Pfx,
}

/// Response from service to client.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcResponse {
    /// Successful response with data.
    Ok { data: ResponseData },
    /// Error response.
    Err { code: IpcErrorCode, message: String },
}

/// Response data payload variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseData {
    Status(ServiceStatus),
    Config(RootConfig),
    ActiveProfile(ProfileConfig),
    Profiles(HashMap<String, ProfileConfig>),
    ProtectionState(ProtectionState),
    AggregatedStats(AggregatedStats),
    FilterTestResult(FilterTestResult),
    FilterLists(Vec<rustguard_core::rule::FilterList>),
    FirewallRules(Vec<FirewallRule>),
    DnsStats(DnsStats),
    CertificateStatus(CertificateStatus),
    CertificateExport(Vec<u8>),
    Logs(Vec<LogEntry>),
    Version(VersionInfo),
    DiscoveredApps(Vec<DiscoveredAppInfo>),
    Userscripts(Vec<UserscriptInfo>),
    AutoBypassed(Vec<(String, String)>),
    Bool(bool),
    Unit,
}

/// Discovered Windows application summary sent over IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredAppInfo {
    pub app_id: String,
    pub exe_path: String,
    pub display_name: String,
    pub active_pid: Option<u32>,
    pub is_browser: bool,
    pub coexistence_enabled: bool,
}

/// Userscript / userstyle summary sent over IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserscriptInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub enabled: bool,
    pub matches: Vec<String>,
}

/// Service status information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub running: bool,
    pub uptime_secs: u64,
    pub protection_state: ProtectionState,
    pub active_profile: String,
    pub version: String,
    pub pid: u32,
    pub memory_rss_mb: u64,
    pub active_flows: u64,
    pub dns_cache_size: usize,
    pub cert_cache_size: usize,
}

/// Filter test result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterTestResult {
    pub url: String,
    pub matched: bool,
    pub rule: Option<String>,
    pub filter_list: Option<String>,
    pub action: FlowDecision,
}

/// DNS statistics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsStats {
    pub total_queries: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub blocked_queries: u64,
    pub upstream_latency_ms: HashMap<String, u64>,
    pub cache_size: usize,
}

/// Certificate status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateStatus {
    pub installed: bool,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub not_before: Option<chrono::DateTime<chrono::Utc>>,
    pub not_after: Option<chrono::DateTime<chrono::Utc>>,
    pub fingerprint_sha256: Option<String>,
    pub in_system_store: bool,
    pub in_firefox_policy: bool,
}

/// Log entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub level: String,
    pub target: String,
    pub message: String,
}

/// Version information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionInfo {
    pub version: String,
    pub git_hash: Option<String>,
    pub build_date: String,
    pub rust_version: String,
    pub target: String,
}

/// IPC error codes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IpcErrorCode {
    InternalError,
    NotFound,
    InvalidInput,
    PermissionDenied,
    ServiceUnavailable,
    ConfigError,
    CertError,
    DnsError,
    FilterError,
    FirewallError,
    IoError,
    Timeout,
    InvalidState,
}

impl From<IpcError> for IpcResponse {
    fn from(err: IpcError) -> Self {
        let message = err.to_string();
        IpcResponse::Err {
            code: err.into(),
            message,
        }
    }
}

impl From<IpcError> for IpcErrorCode {
    fn from(err: IpcError) -> Self {
        match err {
            IpcError::Internal(_) => IpcErrorCode::InternalError,
            IpcError::NotFound(_) => IpcErrorCode::NotFound,
            IpcError::InvalidInput(_) => IpcErrorCode::InvalidInput,
            IpcError::PermissionDenied(_) => IpcErrorCode::PermissionDenied,
            IpcError::ServiceUnavailable(_) => IpcErrorCode::ServiceUnavailable,
            IpcError::ConfigError(_) => IpcErrorCode::ConfigError,
            IpcError::CertError(_) => IpcErrorCode::CertError,
            IpcError::DnsError(_) => IpcErrorCode::DnsError,
            IpcError::FilterError(_) => IpcErrorCode::FilterError,
            IpcError::FirewallError(_) => IpcErrorCode::FirewallError,
            IpcError::IoError(_) => IpcErrorCode::IoError,
            IpcError::Timeout => IpcErrorCode::Timeout,
            IpcError::InvalidState(_) => IpcErrorCode::InvalidState,
            _ => IpcErrorCode::InternalError,
        }
    }
}

/// Telemetry stream message (server push).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryStreamMessage {
    /// Batch of telemetry events.
    Batch(TelemetryBatch),
    /// Aggregated stats update (periodic).
    StatsUpdate(AggregatedStats),
    /// Protection state changed.
    ProtectionStateChanged(ProtectionState),
    /// Configuration changed.
    ConfigChanged(RootConfig),
    /// Filter list updated.
    FilterListUpdated,
    /// Firewall rule changed.
    FirewallRuleChanged,
    /// DNS stats updated.
    DnsStatsUpdated(DnsStats),
    /// Service shutting down.
    Shutdown,
}
