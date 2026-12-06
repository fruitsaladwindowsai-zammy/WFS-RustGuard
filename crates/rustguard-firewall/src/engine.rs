use crate::ask_mode::AskQueue;
use crate::geoip::{GeoIpResolver, GeoLookupResult};
use arc_swap::ArcSwap;
use rustguard_core::config::{AppFirewallRule, FirewallAction, FirewallConfig};
use rustguard_core::flow::BlockReason;
use rustguard_wfp::classify::{ClassifyAction, FlowClassifyInput, FlowPolicyEvaluator};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// Unified application firewall + GeoIP country blocker + telemetry shield engine.
pub struct FirewallEngine {
    config: ArcSwap<FirewallConfig>,
    blocked_countries: ArcSwap<HashSet<String>>,
    geoip: ArcSwap<GeoIpResolver>,
    ask_queue: Arc<AskQueue>,
}

impl FirewallEngine {
    /// Create a new firewall engine.
    pub fn new(config: FirewallConfig, geoip: GeoIpResolver) -> Self {
        let timeout = Duration::from_secs(config.ask_timeout_secs.max(5));
        Self {
            config: ArcSwap::from_pointee(config),
            blocked_countries: ArcSwap::from_pointee(HashSet::new()),
            geoip: ArcSwap::from_pointee(geoip),
            ask_queue: Arc::new(AskQueue::new(timeout)),
        }
    }

    /// Hot-swap firewall rules and configuration atomically.
    pub fn update_config(&self, config: FirewallConfig) {
        self.config.store(Arc::new(config));
    }

    /// Update globally blocked ISO country codes (e.g. `["RU", "KP"]`).
    pub fn set_blocked_countries(&self, codes: HashSet<String>) {
        let normalized: HashSet<String> =
            codes.into_iter().map(|c| c.to_ascii_uppercase()).collect();
        self.blocked_countries.store(Arc::new(normalized));
    }

    /// Hot-swap memory-mapped GeoIP MMDB reader.
    pub fn swap_geoip(&self, geoip: GeoIpResolver) {
        self.geoip.store(Arc::new(geoip));
    }

    /// Borrow the interactive Ask-mode queue.
    pub fn ask_queue(&self) -> Arc<AskQueue> {
        self.ask_queue.clone()
    }

    /// Lookup GeoIP/ASN for telemetry enrichment.
    pub fn lookup_ip(&self, ip: IpAddr) -> GeoLookupResult {
        self.geoip.load().lookup(ip)
    }

    /// Return current rules snapshot.
    pub fn rules(&self) -> Vec<AppFirewallRule> {
        self.config.load().rules.clone()
    }
}

impl FlowPolicyEvaluator for FirewallEngine {
    fn evaluate_flow(&self, ctx: &FlowClassifyInput) -> ClassifyAction {
        let cfg = self.config.load();
        if !cfg.enabled {
            return ClassifyAction::Permit;
        }

        // 1. GeoIP country block check
        if cfg.geoip_enabled {
            let blocked = self.blocked_countries.load();
            if !blocked.is_empty() {
                let geo = self.geoip.load().lookup(ctx.dst_ip);
                if let Some(cc) = geo.country_code {
                    if blocked.contains(&cc.to_ascii_uppercase()) {
                        return ClassifyAction::Block(BlockReason::FirewallBlock);
                    }
                }
            }
        }

        // 2. Per-app rule match
        let app_lc = ctx.app_exe.to_ascii_lowercase();
        for rule in &cfg.rules {
            let r_app = rule.app_id.to_ascii_lowercase();
            if app_lc == r_app || app_lc.ends_with(&r_app) {
                if !rule.ports.is_empty() && !rule.ports.contains(&ctx.dst_port) {
                    continue;
                }
                return match rule.action {
                    FirewallAction::Allow => ClassifyAction::Permit,
                    FirewallAction::Block => ClassifyAction::Block(BlockReason::FirewallBlock),
                    FirewallAction::Ask => ClassifyAction::AskPending,
                };
            }
        }

        match cfg.default_action {
            FirewallAction::Allow => ClassifyAction::Permit,
            FirewallAction::Block => ClassifyAction::Block(BlockReason::FirewallBlock),
            FirewallAction::Ask => ClassifyAction::AskPending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustguard_core::flow::FlowId;
    use std::net::Ipv4Addr;

    #[test]
    fn test_firewall_per_app_rule() {
        let mut cfg = FirewallConfig::default();
        cfg.rules.push(AppFirewallRule {
            app_id: "telemetry.exe".to_string(),
            action: FirewallAction::Block,
            domains: vec![],
            ports: vec![],
            protocols: vec![],
        });

        let fw = FirewallEngine::new(cfg, GeoIpResolver::empty());
        let action = fw.evaluate_flow(&FlowClassifyInput {
            flow_id: FlowId::new(),
            pid: 1234,
            app_exe: r"C:\Program Files\App\telemetry.exe".to_string(),
            protocol: 6,
            src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            src_port: 50000,
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            dst_port: 443,
        });
        assert_eq!(action, ClassifyAction::Block(BlockReason::FirewallBlock));
    }
}
