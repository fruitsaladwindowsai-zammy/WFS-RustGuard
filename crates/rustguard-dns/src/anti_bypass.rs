use crate::config::AntiBypassConfig;
use std::net::IpAddr;

/// Known public DoH/DoT resolver IPs blocked on port 443/853 when Anti-Bypass is armed
/// so apps cannot bypass system DNS filtering.
pub const KNOWN_DOH_BYPASS_IPS: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "94.140.14.14",
    "94.140.15.15",
    "45.90.28.0",
    "45.90.30.0",
];

/// Anti-bypass policy helper consumed by `rustguard-service` / `rustguard-wfp`.
#[derive(Debug, Clone)]
pub struct AntiBypassPolicy {
    config: AntiBypassConfig,
}

impl AntiBypassPolicy {
    /// Create a new anti-bypass policy.
    pub fn new(config: AntiBypassConfig) -> Self {
        Self { config }
    }

    /// Return parsed public DoH resolver IPs that non-service apps should not contact directly.
    pub fn blocked_doh_ips(&self) -> Vec<IpAddr> {
        if !self.config.enabled || !self.config.block_doh_bypass {
            return Vec::new();
        }
        KNOWN_DOH_BYPASS_IPS
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .filter(|ip| !self.config.allowed_servers.contains(ip))
            .collect()
    }

    /// Whether plain port 53 / DoT 853 should be locked down in WFP.
    pub fn should_enforce_wfp(&self) -> bool {
        self.config.enabled && self.config.enforce_wfp
    }
}
