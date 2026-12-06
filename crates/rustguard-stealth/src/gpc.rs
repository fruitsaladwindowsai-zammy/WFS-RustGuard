use rustguard_core::config::StealthConfig;
use rustguard_core::flow::StealthAction;

/// Inject Global Privacy Control (`Sec-GPC: 1`) and `DNT: 1` headers when enabled.
pub fn apply_gpc_headers(
    cfg: &StealthConfig,
    headers: &mut Vec<(String, String)>,
) -> Vec<StealthAction> {
    let mut actions = Vec::new();
    if !cfg.enabled {
        return actions;
    }

    if cfg.send_gpc_header
        && !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("sec-gpc"))
    {
        headers.push(("Sec-GPC".to_string(), "1".to_string()));
        actions.push(StealthAction::SetHeader(
            "Sec-GPC".to_string(),
            "1".to_string(),
        ));
    }
    if cfg.send_dnt_header && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("dnt")) {
        headers.push(("DNT".to_string(), "1".to_string()));
        actions.push(StealthAction::SetHeader("DNT".to_string(), "1".to_string()));
    }
    actions
}
