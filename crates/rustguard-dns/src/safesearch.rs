use crate::cache::normalize_qname;
use crate::config::{SafeSearchConfig, SafeSearchMode};

/// SafeSearch CNAME rewrite rule for parental control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeSearchRewrite {
    /// Original query domain.
    pub domain: String,
    /// Vendor SafeSearch CNAME target.
    pub cname_target: String,
}

/// Parental Control SafeSearch enforcer (Google, Bing, DuckDuckGo, YouTube, Brave).
#[derive(Debug, Clone)]
pub struct SafeSearchEnforcer {
    config: SafeSearchConfig,
}

impl SafeSearchEnforcer {
    /// Create a new SafeSearch enforcer.
    pub fn new(config: SafeSearchConfig) -> Self {
        Self { config }
    }

    /// Check if `qname` should be rewritten to a SafeSearch VIP/CNAME.
    pub fn check_rewrite(&self, qname: &str) -> Option<SafeSearchRewrite> {
        if !self.config.enabled || self.config.mode != SafeSearchMode::Enforce {
            return None;
        }
        let host = normalize_qname(qname);
        let target = match host.as_str() {
            "www.google.com" | "google.com" => Some("forcesafesearch.google.com"),
            "www.bing.com" | "bing.com" => Some("strict.bing.com"),
            "duckduckgo.com" | "www.duckduckgo.com" => Some("safe.duckduckgo.com"),
            "www.youtube.com" | "m.youtube.com" | "youtubei.googleapis.com" => {
                Some("restrictmoderate.youtube.com")
            }
            "search.brave.com" => Some("forcesafe.search.brave.com"),
            _ => None,
        }?;

        Some(SafeSearchRewrite {
            domain: host,
            cname_target: target.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_safesearch_rewrites() {
        let enforcer = SafeSearchEnforcer::new(SafeSearchConfig {
            enabled: true,
            mode: SafeSearchMode::Enforce,
            ..Default::default()
        });

        let rw = enforcer
            .check_rewrite("www.google.com.")
            .expect("google rewrite");
        assert_eq!(rw.cname_target, "forcesafesearch.google.com");
        assert!(enforcer.check_rewrite("example.com").is_none());
    }
}
