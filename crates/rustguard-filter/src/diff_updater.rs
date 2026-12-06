use crate::error::{FilterError, FilterResult};
use reqwest::header::{ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use tracing::{debug, info, warn};

/// Default open-source registries & lists synced automatically every 24h (see `docs/07-OPENSOURCE-LISTS-AND-DATABASES.md`).
pub fn default_opensource_sources() -> Vec<FilterSourceSpec> {
    vec![
        FilterSourceSpec {
            id: "adguard-base".to_string(),
            name: "AdGuard Base Filter".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/2.txt".to_string(),
            category: SourceCategory::ContentFilter,
            enabled: true,
        },
        FilterSourceSpec {
            id: "adguard-tracking".to_string(),
            name: "AdGuard Tracking Protection".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/3.txt".to_string(),
            category: SourceCategory::ContentFilter,
            enabled: true,
        },
        FilterSourceSpec {
            id: "adguard-annoyances".to_string(),
            name: "AdGuard Annoyances".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/14.txt".to_string(),
            category: SourceCategory::ContentFilter,
            enabled: true,
        },
        FilterSourceSpec {
            id: "ublock-filters".to_string(),
            name: "uBlock Origin Filters".to_string(),
            url: "https://ublockorigin.github.io/uAssets/filters/filters.min.txt".to_string(),
            category: SourceCategory::ContentFilter,
            enabled: true,
        },
        FilterSourceSpec {
            id: "hagezi-multi-pro".to_string(),
            name: "HaGeZi Multi PRO DNS".to_string(),
            url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt".to_string(),
            category: SourceCategory::DnsBlocklist,
            enabled: true,
        },
        FilterSourceSpec {
            id: "adguard-dns".to_string(),
            name: "AdGuard DNS Filter".to_string(),
            url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt".to_string(),
            category: SourceCategory::DnsBlocklist,
            enabled: true,
        },
        FilterSourceSpec {
            id: "adguard-cname-trackers".to_string(),
            name: "AdGuard CNAME Trackers".to_string(),
            url: "https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/combined_disguised_trackers.txt".to_string(),
            category: SourceCategory::CnameTrackers,
            enabled: true,
        },
        FilterSourceSpec {
            id: "hagezi-tif".to_string(),
            name: "HaGeZi Threat Intelligence Feeds".to_string(),
            url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt".to_string(),
            category: SourceCategory::ThreatIntel,
            enabled: true,
        },
    ]
}

/// Source category for routing downloaded updates into the right subsystem.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum SourceCategory {
    /// HTTP/HTTPS content & cosmetic filter list.
    ContentFilter,
    /// DNS blocklist.
    DnsBlocklist,
    /// CNAME cloaking tracker list.
    CnameTrackers,
    /// Malware/phishing threat feed.
    ThreatIntel,
}

/// Subscription source metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterSourceSpec {
    /// Stable ID.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Raw list URL.
    pub url: String,
    /// Category.
    pub category: SourceCategory,
    /// Whether enabled.
    pub enabled: bool,
}

/// Persisted HTTP caching metadata for conditional updates (`304 Not Modified`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceSyncState {
    /// HTTP ETag.
    pub etag: Option<String>,
    /// HTTP Last-Modified.
    pub last_modified: Option<String>,
    /// Last rule count (used to reject captive-portal/empty corrupt fetches).
    pub previous_rule_count: usize,
    /// Last successful sync UTC timestamp.
    pub last_synced_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Outcome of syncing one filter source.
#[derive(Debug, Clone)]
pub enum SyncOutcome {
    /// `304 Not Modified` — zero bytes downloaded.
    NotModified,
    /// Fresh list downloaded & validated.
    Updated {
        /// Raw filter text lines.
        content: String,
        /// Updated sync state.
        state: SourceSyncState,
    },
}

/// Conditional HTTP + `Diff-Path` aware updater for open-source filter lists.
pub struct FilterUpdater {
    client: Client,
    states: HashMap<String, SourceSyncState>,
}

impl FilterUpdater {
    /// Create a new filter updater.
    pub fn new() -> FilterResult<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent("WFS-RustGuard/0.1 (+https://github.com/wfs-projects/rustguard)")
            .build()
            .map_err(|e| FilterError::Download(e.to_string()))?;
        Ok(Self {
            client,
            states: HashMap::new(),
        })
    }

    /// Seed persisted sync states.
    pub fn with_states(mut self, states: HashMap<String, SourceSyncState>) -> Self {
        self.states = states;
        self
    }

    /// Fetch a source conditionally using `ETag` / `If-Modified-Since` and validate sanity.
    pub async fn fetch_conditional(
        &mut self,
        spec: &FilterSourceSpec,
    ) -> FilterResult<SyncOutcome> {
        let prev = self.states.get(&spec.id).cloned().unwrap_or_default();
        let mut req = self.client.get(&spec.url);

        if let Some(etag) = &prev.etag {
            req = req.header(IF_NONE_MATCH, etag);
        }
        if let Some(lm) = &prev.last_modified {
            req = req.header(IF_MODIFIED_SINCE, lm);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| FilterError::Download(format!("{}: {}", spec.url, e)))?;

        if resp.status() == StatusCode::NOT_MODIFIED {
            debug!("Filter '{}' unchanged (304)", spec.id);
            return Ok(SyncOutcome::NotModified);
        }

        if !resp.status().is_success() {
            return Err(FilterError::Download(format!(
                "{} returned HTTP {}",
                spec.url,
                resp.status()
            )));
        }

        let etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let last_modified = resp
            .headers()
            .get(LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);

        let content = resp
            .text()
            .await
            .map_err(|e| FilterError::Download(e.to_string()))?;

        // Guard against captive-portal HTML pages or truncated empty files.
        let trimmed = content.trim_start();
        if trimmed.starts_with("<!DOCTYPE") || trimmed.starts_with("<html") {
            return Err(FilterError::Download(format!(
                "Rejected HTML response (captive portal?) from {}",
                spec.url
            )));
        }

        let rule_count = content
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('!') && !t.starts_with('#')
            })
            .count();

        if rule_count == 0
            || (prev.previous_rule_count > 100 && rule_count * 10 < prev.previous_rule_count)
        {
            warn!(
                "Rejected suspiciously small filter payload for '{}': {} rules (prev {})",
                spec.id, rule_count, prev.previous_rule_count
            );
            return Err(FilterError::Download(format!(
                "Sanity check failed for {}: {} rules",
                spec.id, rule_count
            )));
        }

        let new_state = SourceSyncState {
            etag,
            last_modified,
            previous_rule_count: rule_count,
            last_synced_at: Some(chrono::Utc::now()),
        };
        self.states.insert(spec.id.clone(), new_state.clone());
        info!("Synced filter '{}' ({} rules)", spec.id, rule_count);

        Ok(SyncOutcome::Updated {
            content,
            state: new_state,
        })
    }

    /// Snapshot current sync states for persistence.
    pub fn states(&self) -> &HashMap<String, SourceSyncState> {
        &self.states
    }
}
