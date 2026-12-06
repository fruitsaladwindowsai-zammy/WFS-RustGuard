use crate::error::{DnsError, DnsResult};
use rustguard_core::config::{DnsConfig as CoreDnsConfig, UpstreamType};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use url::Url;

/// DNS proxy configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsProxyConfig {
    /// Listen address for local DNS proxy (default: 127.0.0.1:53)
    pub listen_addr: SocketAddr,

    /// Upstream DNS servers configuration
    pub upstreams: Vec<UpstreamConfig>,

    /// Upstream selection strategy
    pub upstream_strategy: UpstreamStrategy,

    /// Enable DNS cache
    pub enable_cache: bool,

    /// Cache TTL bounds
    pub cache_min_ttl: Duration,
    pub cache_max_ttl: Duration,

    /// Maximum cache entries
    pub cache_max_entries: usize,

    /// Enable AdGuard DNS filtering rules
    pub enable_filtering: bool,

    /// Filter rule sources (URLs or local paths)
    pub filter_sources: Vec<String>,

    /// Split-DNS configuration
    pub split_dns: SplitDnsConfig,

    /// SafeSearch configuration
    pub safesearch: SafeSearchConfig,

    /// Anti-bypass configuration
    pub anti_bypass: AntiBypassConfig,

    /// Enable DNSSEC validation
    pub enable_dnssec: bool,

    /// Timeout for upstream queries
    pub query_timeout: Duration,

    /// Number of worker tasks
    pub workers: usize,

    /// Enable DoH server endpoint
    pub enable_doh_server: bool,

    /// DoH server listen address
    pub doh_listen_addr: SocketAddr,

    /// DoH server path
    pub doh_path: String,
}

/// Upstream DNS server configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    /// Unique identifier
    pub id: String,

    /// Display name
    pub name: String,

    /// Upstream protocol
    pub protocol: DnsProtocol,

    /// Server address (IP:port for DoT/DoQ/DNSCrypt, URL for DoH)
    pub address: String,

    /// TLS/SSL verification (for DoT/DoQ/DoH)
    pub tls_verify: bool,

    /// TLS server name (SNI)
    pub tls_server_name: Option<String>,

    /// DNSCrypt provider name
    pub dnscrypt_provider_name: Option<String>,

    /// DNSCrypt provider public key
    pub dnscrypt_provider_key: Option<String>,

    /// Priority (lower = higher priority)
    pub priority: u32,

    /// Weight for load balancing
    pub weight: u32,

    /// Enable this upstream
    pub enabled: bool,

    /// Custom bootstrap DNS for DoH/DoT hostname resolution
    pub bootstrap_dns: Option<Vec<SocketAddr>>,
}

/// DNS protocol types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsProtocol {
    /// Plain DNS (UDP/TCP)
    Plain,
    /// DNS over HTTPS
    Doh,
    /// DNS over TLS
    Dot,
    /// DNS over QUIC
    Doq,
    /// DNSCrypt
    Dnscrypt,
}

/// Upstream selection strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamStrategy {
    /// Use first available upstream (priority order)
    Priority,
    /// Round-robin across enabled upstreams
    RoundRobin,
    /// Random selection weighted by weight
    WeightedRandom,
    /// Parallel query to all, use fastest response
    Parallel,
    /// Failover: try in priority order until success
    Failover,
}

/// Split-DNS configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitDnsConfig {
    /// Enable split-DNS
    pub enabled: bool,

    /// Domain -> upstream mapping
    pub domain_rules: HashMap<String, String>,

    /// Network interface -> upstream mapping
    pub interface_rules: HashMap<String, String>,

    /// Default upstream for unmatched domains
    pub default_upstream: Option<String>,

    /// Fallback to system DNS for unmatched
    pub fallback_to_system: bool,
}

/// SafeSearch configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeSearchConfig {
    /// Enable SafeSearch enforcement
    pub enabled: bool,

    /// Enforcement mode
    pub mode: SafeSearchMode,

    /// Custom SafeSearch domains (beyond defaults)
    pub custom_domains: Vec<String>,

    /// Upstream that supports SafeSearch (e.g., Google, Bing, DuckDuckGo)
    pub safesearch_upstream: Option<String>,
}

/// SafeSearch enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SafeSearchMode {
    /// Enforce SafeSearch on known engines
    Enforce,
    /// Report only (log but don't rewrite)
    ReportOnly,
    /// Disable SafeSearch
    Off,
}

/// Anti-bypass configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntiBypassConfig {
    /// Enable anti-bypass protection
    pub enabled: bool,

    /// Block plain DNS on non-loopback interfaces
    pub block_plain_dns: bool,

    /// Block DoH on known bypass endpoints
    pub block_doh_bypass: bool,

    /// Block DoT on non-standard ports
    pub block_nonstandard_dot: bool,

    /// Allowed DNS servers (bypass anti-bypass)
    pub allowed_servers: Vec<IpAddr>,

    /// WFP filter enforcement (requires rustguard-wfp)
    pub enforce_wfp: bool,
}

impl Default for DnsProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 53)),
            upstreams: vec![
                UpstreamConfig {
                    id: "cloudflare-doh".to_string(),
                    name: "Cloudflare DoH".to_string(),
                    protocol: DnsProtocol::Doh,
                    address: "https://cloudflare-dns.com/dns-query".to_string(),
                    tls_verify: true,
                    tls_server_name: Some("cloudflare-dns.com".to_string()),
                    dnscrypt_provider_name: None,
                    dnscrypt_provider_key: None,
                    priority: 10,
                    weight: 100,
                    enabled: true,
                    bootstrap_dns: None,
                },
                UpstreamConfig {
                    id: "quad9-dot".to_string(),
                    name: "Quad9 DoT".to_string(),
                    protocol: DnsProtocol::Dot,
                    address: "9.9.9.9:853".to_string(),
                    tls_verify: true,
                    tls_server_name: Some("dns.quad9.net".to_string()),
                    dnscrypt_provider_name: None,
                    dnscrypt_provider_key: None,
                    priority: 20,
                    weight: 100,
                    enabled: true,
                    bootstrap_dns: None,
                },
            ],
            upstream_strategy: UpstreamStrategy::Failover,
            enable_cache: true,
            cache_min_ttl: Duration::from_secs(60),
            cache_max_ttl: Duration::from_secs(3600),
            cache_max_entries: 10000,
            enable_filtering: true,
            filter_sources: vec![
                "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt".to_string(),
            ],
            split_dns: SplitDnsConfig::default(),
            safesearch: SafeSearchConfig::default(),
            anti_bypass: AntiBypassConfig::default(),
            enable_dnssec: true,
            query_timeout: Duration::from_secs(5),
            workers: 4,
            enable_doh_server: false,
            doh_listen_addr: SocketAddr::from(([127, 0, 0, 1], 8053)),
            doh_path: "/dns-query".to_string(),
        }
    }
}

impl Default for SplitDnsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            domain_rules: HashMap::new(),
            interface_rules: HashMap::new(),
            default_upstream: None,
            fallback_to_system: true,
        }
    }
}

impl Default for SafeSearchConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: SafeSearchMode::Enforce,
            custom_domains: Vec::new(),
            safesearch_upstream: None,
        }
    }
}

impl Default for AntiBypassConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            block_plain_dns: true,
            block_doh_bypass: true,
            block_nonstandard_dot: true,
            allowed_servers: vec![
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)),
            ],
            enforce_wfp: true,
        }
    }
}

impl DnsProxyConfig {
    /// Load from core config.
    pub fn from_core(core: &CoreDnsConfig) -> DnsResult<Self> {
        let upstreams = if core.upstreams.is_empty() {
            Self::default().upstreams
        } else {
            core.upstreams
                .iter()
                .enumerate()
                .map(|(idx, u)| UpstreamConfig {
                    id: if u.id.is_empty() {
                        format!("upstream-{}", idx)
                    } else {
                        u.id.clone()
                    },
                    name: if u.id.is_empty() {
                        u.address.clone()
                    } else {
                        u.id.clone()
                    },
                    protocol: match u.upstream_type {
                        UpstreamType::Plain => DnsProtocol::Plain,
                        UpstreamType::DoH => DnsProtocol::Doh,
                        UpstreamType::DoT => DnsProtocol::Dot,
                        UpstreamType::DoQ => DnsProtocol::Doq,
                        UpstreamType::DNSCrypt => DnsProtocol::Dnscrypt,
                    },
                    address: u.address.clone(),
                    tls_verify: u.verify_cert,
                    tls_server_name: u.tls_name.clone(),
                    dnscrypt_provider_name: None,
                    dnscrypt_provider_key: None,
                    priority: (idx as u32 + 1) * 10,
                    weight: 100,
                    enabled: true,
                    bootstrap_dns: Some(core.bootstrap_dns.clone()),
                })
                .collect()
        };

        let mut domain_rules = HashMap::new();
        for rule in &core.split_dns.rules {
            domain_rules.insert(rule.suffix.clone(), rule.upstream.address.clone());
        }

        Ok(Self {
            listen_addr: core.bind_address,
            upstreams,
            upstream_strategy: UpstreamStrategy::Failover,
            enable_cache: core.enable_cache,
            cache_min_ttl: Duration::from_secs(60),
            cache_max_ttl: Duration::from_secs(3600),
            cache_max_entries: core.cache_size.max(64),
            enable_filtering: true,
            filter_sources: Vec::new(),
            split_dns: SplitDnsConfig {
                enabled: !domain_rules.is_empty(),
                domain_rules,
                ..Default::default()
            },
            safesearch: SafeSearchConfig {
                enabled: core.safe_search.enabled,
                mode: if core.safe_search.enabled {
                    SafeSearchMode::Enforce
                } else {
                    SafeSearchMode::Off
                },
                custom_domains: Vec::new(),
                safesearch_upstream: None,
            },
            anti_bypass: AntiBypassConfig::default(),
            enable_dnssec: true,
            query_timeout: Duration::from_secs(5),
            workers: 4,
            enable_doh_server: false,
            doh_listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8053),
            doh_path: "/dns-query".to_string(),
        })
    }

    /// Validate configuration.
    pub fn validate(&self) -> DnsResult<()> {
        if self.upstreams.is_empty() {
            return Err(DnsError::Config(
                "At least one upstream required".to_string(),
            ));
        }

        for upstream in &self.upstreams {
            if !upstream.enabled {
                continue;
            }

            match upstream.protocol {
                DnsProtocol::Doh => {
                    Url::parse(&upstream.address)
                        .map_err(|e| DnsError::Config(format!("Invalid DoH URL: {}", e)))?;
                }
                DnsProtocol::Dot | DnsProtocol::Doq => {
                    upstream
                        .address
                        .parse::<SocketAddr>()
                        .map_err(|e| DnsError::Config(format!("Invalid DoT/DoQ address: {}", e)))?;
                }
                DnsProtocol::Dnscrypt => {
                    upstream.address.parse::<SocketAddr>().map_err(|e| {
                        DnsError::Config(format!("Invalid DNSCrypt address: {}", e))
                    })?;
                    if upstream.dnscrypt_provider_name.is_none()
                        || upstream.dnscrypt_provider_key.is_none()
                    {
                        return Err(DnsError::Config(
                            "DNSCrypt requires provider name and key".to_string(),
                        ));
                    }
                }
                DnsProtocol::Plain => {
                    upstream.address.parse::<SocketAddr>().map_err(|e| {
                        DnsError::Config(format!("Invalid plain DNS address: {}", e))
                    })?;
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = DnsProxyConfig::default();
        assert!(!config.upstreams.is_empty());
        assert_eq!(config.listen_addr.port(), 53);
        assert!(config.enable_cache);
    }

    #[test]
    fn test_config_validation() {
        let mut config = DnsProxyConfig::default();
        config.validate().unwrap();

        // Empty upstreams should fail
        config.upstreams.clear();
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_upstream_url_parsing() {
        let upstream = UpstreamConfig {
            id: "test".to_string(),
            name: "Test".to_string(),
            protocol: DnsProtocol::Doh,
            address: "https://dns.example.com/dns-query".to_string(),
            tls_verify: true,
            tls_server_name: None,
            dnscrypt_provider_name: None,
            dnscrypt_provider_key: None,
            priority: 10,
            weight: 100,
            enabled: true,
            bootstrap_dns: None,
        };

        let config = DnsProxyConfig {
            upstreams: vec![upstream],
            ..Default::default()
        };
        config.validate().unwrap();
    }
}
