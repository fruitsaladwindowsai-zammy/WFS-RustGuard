use rustguard_core::config::StealthConfig;
use rustguard_core::flow::StealthAction;
use url::Url;

/// Scrub outgoing HTTP request headers according to Stealth Mode settings.
pub fn scrub_request_headers(
    cfg: &StealthConfig,
    request_url: &str,
    is_third_party: bool,
    headers: &mut Vec<(String, String)>,
) -> Vec<StealthAction> {
    let mut actions = Vec::new();
    if !cfg.enabled {
        return actions;
    }

    if cfg.strip_x_client_data {
        let before = headers.len();
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("x-client-data"));
        if headers.len() != before {
            actions.push(StealthAction::RemoveHeader("x-client-data".to_string()));
        }
    }

    if cfg.sanitize_referer && is_third_party {
        let before = headers.len();
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("referer"));
        if headers.len() != before {
            actions.push(StealthAction::SanitizeReferer);
        }
    } else if cfg.hide_search_queries {
        for (k, v) in headers.iter_mut() {
            if k.eq_ignore_ascii_case("referer") {
                if let Ok(mut u) = Url::parse(v) {
                    let host = u.host_str().unwrap_or_default().to_ascii_lowercase();
                    if is_search_engine(&host) && u.query().is_some() {
                        u.set_query(None);
                        *v = u.into();
                        actions.push(StealthAction::SanitizeReferer);
                    }
                }
            }
        }
    }

    if cfg.mask_user_agent {
        let masked = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
        let mut found = false;
        for (k, v) in headers.iter_mut() {
            if k.eq_ignore_ascii_case("user-agent") {
                *v = masked.to_string();
                found = true;
            }
        }
        if found {
            actions.push(StealthAction::MaskUserAgent);
        }
        headers.retain(|(k, _)| !k.to_ascii_lowercase().starts_with("sec-ch-ua-full-version"));
    }

    // Also strip referer if request itself navigates away cleanly
    let _ = request_url;
    actions
}

fn is_search_engine(host: &str) -> bool {
    host.contains("google.")
        || host.contains("bing.com")
        || host.contains("duckduckgo.com")
        || host.contains("yahoo.com")
        || host.contains("search.brave.com")
}
