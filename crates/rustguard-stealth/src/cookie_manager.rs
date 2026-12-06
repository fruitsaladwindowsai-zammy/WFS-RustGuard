use cookie::Cookie;
use rustguard_core::config::StealthConfig;
use rustguard_core::flow::StealthAction;

/// Strip outgoing 3rd-party `Cookie` headers when Stealth Mode blocks third-party cookies.
pub fn filter_outgoing_cookies(
    cfg: &StealthConfig,
    is_third_party: bool,
    headers: &mut Vec<(String, String)>,
) -> Option<StealthAction> {
    if !cfg.enabled || !cfg.block_third_party_cookies || !is_third_party {
        return None;
    }
    let before = headers.len();
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
    if headers.len() != before {
        Some(StealthAction::BlockThirdPartyCookies)
    } else {
        None
    }
}

/// Filter/cap incoming `Set-Cookie` headers (drop 3rd-party or cap 1st-party `Max-Age` TTL).
pub fn filter_incoming_set_cookies(
    cfg: &StealthConfig,
    is_third_party: bool,
    headers: &mut Vec<(String, String)>,
) -> Vec<StealthAction> {
    let mut actions = Vec::new();
    if !cfg.enabled {
        return actions;
    }

    if cfg.block_third_party_cookies && is_third_party {
        let before = headers.len();
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("set-cookie"));
        if headers.len() != before {
            actions.push(StealthAction::BlockThirdPartyCookies);
        }
        return actions;
    }

    if cfg.first_party_cookie_ttl_days > 0 {
        let max_mins = cfg.first_party_cookie_ttl_days.saturating_mul(1440);
        let max_secs = (max_mins as i64) * 60;
        let mut capped_any = false;
        for (k, v) in headers.iter_mut() {
            if k.eq_ignore_ascii_case("set-cookie") {
                if let Ok(mut c) = Cookie::parse(v.clone()) {
                    let needs_cap = match c.max_age() {
                        Some(d) => d.whole_seconds() > max_secs,
                        None => true,
                    };
                    if needs_cap {
                        c.set_max_age(cookie::time::Duration::seconds(max_secs));
                        c.set_expires(None);
                        *v = c.to_string();
                        capped_any = true;
                    }
                }
            }
        }
        if capped_any {
            actions.push(StealthAction::CapCookieTtl(max_mins));
        }
    }

    actions
}
