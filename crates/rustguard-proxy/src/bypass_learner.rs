use dashmap::DashMap;
use rustguard_core::config::ProxyConfig;
use std::time::{Duration, Instant};

/// Built-in banking, government, and known certificate-pinned domains bypassed by default.
pub const BUILTIN_BYPASS_SUFFIXES: &[&str] = &[
    "paypal.com",
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "citibank.com",
    "irs.gov",
    "login.microsoftonline.com",
    "steampowered.com",
    "steamcommunity.com",
    "discordapp.com",
    "apple.com",
    "icloud.com",
];

/// Tracks explicit exclusions and automatically learned certificate-pinned `(app_exe, sni)` pairs.
pub struct BypassLearner {
    learned_pins: DashMap<(String, String), Instant>,
    ttl: Duration,
}

impl Default for BypassLearner {
    fn default() -> Self {
        Self::new()
    }
}

impl BypassLearner {
    /// Create a new bypass learner with 30-day pin memory.
    pub fn new() -> Self {
        Self {
            learned_pins: DashMap::new(),
            ttl: Duration::from_secs(30 * 24 * 3600),
        }
    }

    /// Record a domain+app pair that rejected our MITM leaf certificate.
    pub fn record_pin_failure(&self, app_exe: &str, sni: &str) {
        let key = (app_exe.to_ascii_lowercase(), sni.to_ascii_lowercase());
        self.learned_pins.insert(key, Instant::now());
    }

    /// Check if `(app_exe, sni)` should bypass TLS MITM and splice directly.
    pub fn should_bypass(&self, cfg: &ProxyConfig, app_exe: &str, sni: Option<&str>) -> bool {
        if !cfg.enable_mitm {
            return true;
        }
        let app_lc = app_exe.to_ascii_lowercase();
        if cfg
            .bypass_apps
            .iter()
            .any(|a| app_lc.ends_with(&a.to_ascii_lowercase()) || app_lc == a.to_ascii_lowercase())
        {
            return true;
        }

        let Some(host) = sni else {
            return false;
        };
        let host_lc = host.to_ascii_lowercase();

        if BUILTIN_BYPASS_SUFFIXES
            .iter()
            .any(|suf| host_lc == *suf || host_lc.ends_with(&format!(".{}", suf)))
        {
            return true;
        }

        if cfg.bypass_domains.iter().any(|d| {
            host_lc == d.to_ascii_lowercase()
                || host_lc.ends_with(&format!(".{}", d.to_ascii_lowercase()))
        }) {
            return true;
        }

        if let Some(entry) = self.learned_pins.get(&(app_lc, host_lc)) {
            if entry.elapsed() < self.ttl {
                return true;
            }
        }

        false
    }

    /// List all currently learned pinned bypass pairs.
    pub fn learned_entries(&self) -> Vec<(String, String)> {
        self.learned_pins.iter().map(|e| e.key().clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bypass_learner_records_and_matches() {
        let learner = BypassLearner::new();
        let cfg = ProxyConfig::default();
        assert!(learner.should_bypass(&cfg, "chrome.exe", Some("www.paypal.com")));
        assert!(!learner.should_bypass(&cfg, "chrome.exe", Some("news.example.com")));

        learner.record_pin_failure("discord.exe", "gateway.discord.gg");
        assert!(learner.should_bypass(&cfg, "discord.exe", Some("gateway.discord.gg")));
    }
}
