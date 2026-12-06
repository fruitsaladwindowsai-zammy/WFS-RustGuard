use dashmap::DashSet;
use moka::sync::Cache;
use std::time::Duration;

/// Shared CNAME Uncloaking cache populated by `rustguard-dns` and queried by `rustguard-proxy`/`rustguard-stealth`.
/// Also provides fast parent-company attribution (Google, Meta, Microsoft, Amazon, ByteDance, etc.).
pub struct CnameUncloakCache {
    aliases: Cache<String, Vec<String>>,
    known_tracker_suffixes: DashSet<String>,
}

impl Default for CnameUncloakCache {
    fn default() -> Self {
        Self::new()
    }
}

impl CnameUncloakCache {
    /// Create a new bounded CNAME uncloaking cache (16,384 domain aliases, 1h TTL).
    pub fn new() -> Self {
        let known_tracker_suffixes = DashSet::new();
        for suffix in DEFAULT_DISGUISED_TRACKER_SUFFIXES {
            known_tracker_suffixes.insert((*suffix).to_string());
        }
        Self {
            aliases: Cache::builder()
                .max_capacity(16_384)
                .time_to_live(Duration::from_secs(3600))
                .build(),
            known_tracker_suffixes,
        }
    }

    /// Record a DNS CNAME chain `(first_party_host -> [cname_targets...])`.
    pub fn record_cnames(&self, host: &str, cnames: Vec<String>) {
        if cnames.is_empty() {
            return;
        }
        self.aliases
            .insert(host.trim_end_matches('.').to_ascii_lowercase(), cnames);
    }

    /// Replace known disguised tracker suffixes (from `AdguardTeam/cname-trackers`).
    pub fn load_tracker_suffixes<'a>(&self, suffixes: impl IntoIterator<Item = &'a str>) {
        self.known_tracker_suffixes.clear();
        for s in suffixes {
            let clean = s
                .trim()
                .trim_start_matches("||")
                .trim_end_matches('^')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !clean.is_empty() && !clean.starts_with('!') {
                self.known_tracker_suffixes.insert(clean);
            }
        }
    }

    /// Inspect a host's resolved CNAME chain and return the cloaked tracker target if detected.
    pub fn check_cloaked_tracker(&self, host: &str) -> Option<String> {
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        let cnames = self.aliases.get(&host_lc)?;
        cnames
            .into_iter()
            .find(|target| self.is_known_tracker_domain(target))
    }

    /// Return the full cached CNAME chain for telemetry/Inspector Drawer.
    pub fn get_chain(&self, host: &str) -> Vec<String> {
        self.aliases
            .get(&host.trim_end_matches('.').to_ascii_lowercase())
            .unwrap_or_default()
    }

    fn is_known_tracker_domain(&self, domain: &str) -> bool {
        let mut rest = domain;
        loop {
            if self.known_tracker_suffixes.contains(rest) {
                return true;
            }
            match rest.find('.') {
                Some(pos) => rest = &rest[pos + 1..],
                None => return false,
            }
        }
    }
}

/// Map well-known tracker/analytics domains to parent corporations (`TrackerDB` baseline).
pub fn attribute_parent_company(domain: &str) -> Option<&'static str> {
    let d = domain.to_ascii_lowercase();
    if d.contains("doubleclick")
        || d.contains("google-analytics")
        || d.contains("googletagmanager")
        || d.contains("googlesyndication")
        || d.contains("googleadservices")
    {
        Some("Google")
    } else if d.contains("facebook") || d.contains("fbcdn") || d.contains("instagram") {
        Some("Meta")
    } else if d.contains("clarity.ms") || d.contains("msn.") || d.contains("telemetry.microsoft") {
        Some("Microsoft")
    } else if d.contains("amazon-adsystem") || d.contains("cloudfront") {
        Some("Amazon")
    } else if d.contains("byteoversea") || d.contains("tiktok") || d.contains("bytedance") {
        Some("ByteDance")
    } else if d.contains("criteo") {
        Some("Criteo")
    } else if d.contains("adobedtm") || d.contains("demdex") || d.contains("omtrdc") {
        Some("Adobe")
    } else if d.contains("taboola") {
        Some("Taboola")
    } else if d.contains("outbrain") {
        Some("Outbrain")
    } else {
        None
    }
}

const DEFAULT_DISGUISED_TRACKER_SUFFIXES: &[&str] = &[
    "eulerian.net",
    "at-o.net",
    "2o7.net",
    "omtrdc.net",
    "pardot.com",
    "dnsdelegation.io",
    "storetail.io",
    "a8.net",
    "bkrtx.com",
    "keywee.co",
    "extole.io",
    "wt-safetag.com",
    "criteo.com",
    "adobedtm.com",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cname_uncloak_detection() {
        let cache = CnameUncloakCache::new();
        cache.record_cnames(
            "metrics.shop.example",
            vec!["shop.eulerian.net".to_string()],
        );
        assert_eq!(
            cache.check_cloaked_tracker("metrics.shop.example"),
            Some("shop.eulerian.net".to_string())
        );
        assert_eq!(
            attribute_parent_company("www.google-analytics.com"),
            Some("Google")
        );
    }
}
