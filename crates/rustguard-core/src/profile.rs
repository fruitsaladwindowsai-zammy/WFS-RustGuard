use crate::config::{DnsUpstreamConfig, StealthConfig};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use uuid::Uuid;

/// Profile configuration containing all protection settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProfileConfig {
    #[serde(default = "default_id")]
    pub id: Uuid,
    #[serde(default = "default_name")]
    pub name: String,
    #[serde(default)]
    pub dns_upstream: DnsUpstreamConfig,
    #[serde(default)]
    pub enabled_filters: HashSet<String>,
    #[serde(default)]
    pub stealth: StealthConfig,
    #[serde(default)]
    pub service_blocks: HashSet<String>,
    #[serde(default = "default_firewall_default")]
    pub firewall_default: FirewallDefaultAction,
}

fn default_id() -> Uuid {
    Uuid::new_v4()
}

fn default_name() -> String {
    "Default".to_string()
}

fn default_firewall_default() -> FirewallDefaultAction {
    FirewallDefaultAction::Allow
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4(),
            name: "Default".to_string(),
            dns_upstream: DnsUpstreamConfig::default(),
            enabled_filters: HashSet::new(),
            stealth: StealthConfig::default(),
            service_blocks: HashSet::new(),
            firewall_default: FirewallDefaultAction::Allow,
        }
    }
}

/// Default firewall action for a profile.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FirewallDefaultAction {
    Allow,
    Block,
    Ask,
}
