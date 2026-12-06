use crate::error::CoreResult;
use crate::flow::ProtectionState;
use crate::profile::ProfileConfig;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

/// Root configuration file structure.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RootConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub protection_state: ProtectionState,
    #[serde(default)]
    pub active_profile: String,
    #[serde(default)]
    pub profiles: HashMap<String, ProfileConfig>,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub firewall: FirewallConfig,
    #[serde(default)]
    pub stealth: StealthConfig,
    #[serde(default)]
    pub userscript: UserscriptConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub advanced: AdvancedConfig,
}

fn default_version() -> u32 {
    1
}

impl Default for RootConfig {
    fn default() -> Self {
        let mut profiles = HashMap::new();
        profiles.insert("default".to_string(), ProfileConfig::default());

        Self {
            version: 1,
            protection_state: ProtectionState::Active,
            active_profile: "default".to_string(),
            profiles,
            dns: DnsConfig::default(),
            proxy: ProxyConfig::default(),
            firewall: FirewallConfig::default(),
            stealth: StealthConfig::default(),
            userscript: UserscriptConfig::default(),
            logging: LoggingConfig::default(),
            advanced: AdvancedConfig::default(),
        }
    }
}

impl RootConfig {
    /// Load configuration from TOML file.
    pub fn load(path: &std::path::Path) -> CoreResult<Self> {
        let content = std::fs::read_to_string(path)?;
        toml::from_str(&content).map_err(|e| crate::error::CoreError::Config(e.to_string()))
    }

    /// Save configuration atomically to TOML file.
    pub fn save(&self, path: &std::path::Path) -> CoreResult<()> {
        let content = toml::to_string_pretty(self)
            .map_err(|e| crate::error::CoreError::Config(e.to_string()))?;
        let tmp_path = path.with_extension("toml.tmp");
        std::fs::write(&tmp_path, content)?;
        std::fs::rename(tmp_path, path)?;
        Ok(())
    }

    /// Get the currently active profile configuration.
    pub fn active_profile(&self) -> Option<&ProfileConfig> {
        self.profiles.get(&self.active_profile)
    }

    /// Get the currently active profile configuration mutably.
    pub fn active_profile_mut(&mut self) -> Option<&mut ProfileConfig> {
        self.profiles.get_mut(&self.active_profile)
    }
}

/// DNS configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DnsConfig {
    #[serde(default = "default_dns_bind")]
    pub bind_address: SocketAddr,
    #[serde(default)]
    pub upstreams: Vec<DnsUpstreamConfig>,
    #[serde(default = "default_true")]
    pub enable_cache: bool,
    #[serde(default = "default_cache_size")]
    pub cache_size: usize,
    #[serde(default = "default_bootstrap_dns")]
    pub bootstrap_dns: Vec<SocketAddr>,
    #[serde(default)]
    pub safe_search: SafeSearchConfig,
    #[serde(default)]
    pub split_dns: SplitDnsConfig,
}

fn default_dns_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 53))
}

fn default_true() -> bool {
    true
}

fn default_cache_size() -> usize {
    10000
}

fn default_bootstrap_dns() -> Vec<SocketAddr> {
    vec![
        SocketAddr::from(([1, 1, 1, 1], 53)),
        SocketAddr::from(([8, 8, 8, 8], 53)),
    ]
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            bind_address: default_dns_bind(),
            upstreams: vec![DnsUpstreamConfig::default()],
            enable_cache: true,
            cache_size: default_cache_size(),
            bootstrap_dns: default_bootstrap_dns(),
            safe_search: SafeSearchConfig::default(),
            split_dns: SplitDnsConfig::default(),
        }
    }
}

/// DNS upstream configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DnsUpstreamConfig {
    #[serde(default)]
    pub id: String,
    #[serde(default = "default_upstream_type")]
    pub upstream_type: UpstreamType,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub tls_name: Option<String>,
    #[serde(default)]
    pub verify_cert: bool,
    #[serde(default)]
    pub skip_bootstrap: bool,
}

fn default_upstream_type() -> UpstreamType {
    UpstreamType::DoH
}

impl Default for DnsUpstreamConfig {
    fn default() -> Self {
        Self {
            id: "cloudflare".to_string(),
            upstream_type: UpstreamType::DoH,
            address: "https://cloudflare-dns.com/dns-query".to_string(),
            tls_name: Some("cloudflare-dns.com".to_string()),
            verify_cert: true,
            skip_bootstrap: false,
        }
    }
}

/// Upstream DNS protocol type.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamType {
    Plain,
    DoH,
    DoT,
    DoQ,
    DNSCrypt,
}

/// SafeSearch configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SafeSearchConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub google: bool,
    #[serde(default = "default_true")]
    pub bing: bool,
    #[serde(default = "default_true")]
    pub duckduckgo: bool,
    #[serde(default = "default_true")]
    pub youtube: bool,
}

impl Default for SafeSearchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            google: true,
            bing: true,
            duckduckgo: true,
            youtube: true,
        }
    }
}

/// Split-DNS configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SplitDnsConfig {
    #[serde(default)]
    pub rules: Vec<SplitDnsRule>,
}

/// Split-DNS rule mapping domain suffix to custom upstream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SplitDnsRule {
    pub suffix: String,
    pub upstream: DnsUpstreamConfig,
}

/// Proxy configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyConfig {
    #[serde(default = "default_proxy_bind")]
    pub bind_address: SocketAddr,
    #[serde(default = "default_true")]
    pub enable_mitm: bool,
    #[serde(default = "default_true")]
    pub enable_http2: bool,
    #[serde(default = "default_true")]
    pub enable_websocket: bool,
    #[serde(default)]
    pub bypass_domains: Vec<String>,
    #[serde(default)]
    pub bypass_apps: Vec<String>,
    #[serde(default = "default_true")]
    pub extension_coexistence: bool,
    #[serde(default)]
    pub extension_coexistence_apps: Vec<String>,
    #[serde(default)]
    pub dpi_bypass: bool,
    #[serde(default = "default_true")]
    pub strict_blocking: bool,
    #[serde(default = "default_interstitial_port")]
    pub interstitial_port: u16,
}

fn default_proxy_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8080))
}

fn default_interstitial_port() -> u16 {
    8081
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_address: default_proxy_bind(),
            enable_mitm: true,
            enable_http2: true,
            enable_websocket: true,
            bypass_domains: vec![
                "windowsupdate.com".to_string(),
                "microsoft.com".to_string(),
                "google.com".to_string(),
            ],
            bypass_apps: vec![],
            extension_coexistence: true,
            extension_coexistence_apps: vec![],
            dpi_bypass: false,
            strict_blocking: true,
            interstitial_port: default_interstitial_port(),
        }
    }
}

/// Firewall configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FirewallConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_firewall_mode")]
    pub default_action: FirewallAction,
    #[serde(default)]
    pub rules: Vec<AppFirewallRule>,
    #[serde(default = "default_true")]
    pub ask_mode: bool,
    #[serde(default = "default_ask_timeout")]
    pub ask_timeout_secs: u64,
    #[serde(default)]
    pub geoip_enabled: bool,
    #[serde(default)]
    pub telemetry_profiles: Vec<TelemetryProfile>,
}

fn default_firewall_mode() -> FirewallAction {
    FirewallAction::Allow
}

fn default_ask_timeout() -> u64 {
    30
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_action: FirewallAction::Allow,
            rules: vec![],
            ask_mode: true,
            ask_timeout_secs: default_ask_timeout(),
            geoip_enabled: true,
            telemetry_profiles: vec![],
        }
    }
}

/// Firewall action for a rule.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FirewallAction {
    Allow,
    Block,
    Ask,
}

/// Application firewall rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppFirewallRule {
    pub app_id: String,
    pub action: FirewallAction,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub protocols: Vec<FirewallProtocol>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FirewallProtocol {
    Tcp,
    Udp,
    Both,
}

/// Telemetry blocker profile.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TelemetryProfile {
    pub name: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub apps: Vec<String>,
}

/// Stealth/privacy configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StealthConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub remove_tracking_params: bool,
    #[serde(default = "default_true")]
    pub sanitize_referer: bool,
    #[serde(default)]
    pub mask_user_agent: bool,
    #[serde(default = "default_true")]
    pub strip_x_client_data: bool,
    #[serde(default = "default_true")]
    pub hide_search_queries: bool,
    #[serde(default = "default_true")]
    pub block_third_party_cookies: bool,
    #[serde(default = "default_cookie_ttl")]
    pub first_party_cookie_ttl_days: u32,
    #[serde(default = "default_true")]
    pub cname_uncloaking: bool,
    #[serde(default = "default_true")]
    pub anti_fingerprinting: bool,
    #[serde(default = "default_true")]
    pub block_webrtc: bool,
    #[serde(default)]
    pub block_push_api: bool,
    #[serde(default)]
    pub block_location_api: bool,
    #[serde(default = "default_true")]
    pub block_send_beacon: bool,
    #[serde(default = "default_true")]
    pub send_gpc_header: bool,
    #[serde(default)]
    pub send_dnt_header: bool,
}

fn default_cookie_ttl() -> u32 {
    30
}

impl Default for StealthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            remove_tracking_params: true,
            sanitize_referer: true,
            mask_user_agent: false,
            strip_x_client_data: true,
            hide_search_queries: true,
            block_third_party_cookies: true,
            first_party_cookie_ttl_days: 30,
            cname_uncloaking: true,
            anti_fingerprinting: true,
            block_webrtc: true,
            block_push_api: false,
            block_location_api: false,
            block_send_beacon: true,
            send_gpc_header: true,
            send_dnt_header: false,
        }
    }
}

/// Userscript configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UserscriptConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub auto_update: bool,
    #[serde(default = "default_update_interval")]
    pub update_interval_hours: u64,
    #[serde(default)]
    pub bundled_scripts: Vec<String>,
}

fn default_update_interval() -> u64 {
    24
}

impl Default for UserscriptConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_update: true,
            update_interval_hours: 24,
            bundled_scripts: vec![],
        }
    }
}

/// Logging configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LoggingConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default = "default_true")]
    pub file_logging: bool,
    #[serde(default = "default_log_dir")]
    pub log_dir: PathBuf,
    #[serde(default = "default_max_log_files")]
    pub max_log_files: usize,
    #[serde(default = "default_max_log_size_mb")]
    pub max_log_size_mb: u64,
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_log_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("RustGuard")
        .join("logs")
}

fn default_max_log_files() -> usize {
    10
}

fn default_max_log_size_mb() -> u64 {
    10
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            file_logging: true,
            log_dir: default_log_dir(),
            max_log_files: default_max_log_files(),
            max_log_size_mb: default_max_log_size_mb(),
        }
    }
}

/// Advanced configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AdvancedConfig {
    #[serde(default = "default_worker_threads")]
    pub worker_threads: usize,
    #[serde(default = "default_true")]
    pub ipv6_enabled: bool,
    #[serde(default = "default_true")]
    pub quic_downgrade: bool,
    #[serde(default)]
    pub debug_dns: bool,
    #[serde(default)]
    pub debug_proxy: bool,
    #[serde(default)]
    pub debug_wfp: bool,
}

fn default_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().min(4))
        .unwrap_or(4)
}

impl Default for AdvancedConfig {
    fn default() -> Self {
        Self {
            worker_threads: default_worker_threads(),
            ipv6_enabled: true,
            quic_downgrade: true,
            debug_dns: false,
            debug_proxy: false,
            debug_wfp: false,
        }
    }
}
