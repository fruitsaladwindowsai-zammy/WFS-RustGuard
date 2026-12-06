use crate::cache::normalize_qname;
use crate::config::SplitDnsConfig;
use crate::filter::domain_suffixes;
use std::net::SocketAddr;

/// Split-horizon DNS resolver routing corporate/local domain suffixes to custom LAN/VPN servers.
#[derive(Debug, Clone, Default)]
pub struct SplitDnsRouter {
    config: SplitDnsConfig,
}

impl SplitDnsRouter {
    /// Create a split-DNS router from config.
    pub fn new(config: SplitDnsConfig) -> Self {
        Self { config }
    }

    /// Look up a custom upstream address for `qname` if split-DNS matches.
    pub fn match_upstream(&self, qname: &str) -> Option<SocketAddr> {
        if !self.config.enabled {
            return None;
        }
        let host = normalize_qname(qname);

        for (pattern, addr_str) in &self.config.domain_rules {
            let clean_pat = normalize_qname(pattern.trim_start_matches("*."));
            if domain_suffixes(&host).into_iter().any(|s| s == clean_pat) {
                if let Ok(addr) = addr_str.parse::<SocketAddr>() {
                    return Some(addr);
                }
                if let Ok(ip) = addr_str.parse() {
                    return Some(SocketAddr::new(ip, 53));
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_split_dns_suffix_matching() {
        let mut rules = HashMap::new();
        rules.insert("*.corp.local".to_string(), "10.0.0.2:53".to_string());
        let router = SplitDnsRouter::new(SplitDnsConfig {
            enabled: true,
            domain_rules: rules,
            ..Default::default()
        });

        assert_eq!(
            router.match_upstream("gitlab.corp.local."),
            Some("10.0.0.2:53".parse().unwrap())
        );
        assert_eq!(router.match_upstream("example.com"), None);
    }
}
