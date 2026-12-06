use crate::error::FirewallResult;
use rustguard_core::config::{AppFirewallRule, FirewallAction};
use rustguard_wfp::wfp_session::WfpSession;

/// Compile high-level `AppFirewallRule` policies into active WFP rules.
pub fn sync_rules_to_wfp(wfp: &WfpSession, rules: &[AppFirewallRule]) -> FirewallResult<usize> {
    let mut applied = 0usize;
    for rule in rules {
        // Only full-app Allow/Block rules map directly to WFP; domain/Ask rules evaluate dynamically.
        if rule.domains.is_empty() && rule.ports.is_empty() {
            match rule.action {
                FirewallAction::Allow => {
                    if wfp.add_app_rule(&rule.app_id, true).is_ok() {
                        applied += 1;
                    }
                }
                FirewallAction::Block => {
                    if wfp.add_app_rule(&rule.app_id, false).is_ok() {
                        applied += 1;
                    }
                }
                FirewallAction::Ask => {}
            }
        }
    }
    Ok(applied)
}
