use crate::parser::ExtendedRule;
use rustguard_core::flow::ResourceType;
use rustguard_core::rule::{DynamicMatrix, MatrixAction};
use url::Url;

/// Result of evaluating dynamic matrix + extended network rules (`$removeparam`, `$replace`, `$header`).
#[derive(Debug, Clone, Default)]
pub struct ExtendedNetworkMatch {
    /// Explicit matrix block or allow decision (`Some(true)` = allow, `Some(false)` = block).
    pub matrix_override: Option<bool>,
    /// Query parameters to remove from URL.
    pub remove_params: Vec<String>,
    /// Body text `(pattern, replacement)` rules.
    pub replace_rules: Vec<(String, String)>,
}

/// Evaluate uBO-style Dynamic Filtering Matrix (`source|destination|type`).
pub fn evaluate_dynamic_matrix(
    matrix: &DynamicMatrix,
    source_host: &str,
    dest_host: &str,
    resource_type: ResourceType,
) -> Option<MatrixAction> {
    if matrix.rules.is_empty() {
        return None;
    }

    let rtype = match resource_type {
        ResourceType::Script => "script",
        ResourceType::Image => "image",
        ResourceType::Style => "stylesheet",
        ResourceType::Xmlhttprequest | ResourceType::Fetch => "xhr",
        ResourceType::Websocket => "websocket",
        ResourceType::Document => "document",
        _ => "other",
    };

    let candidates = [
        format!("{}|{}|{}", source_host, dest_host, rtype),
        format!("{}|{}|*", source_host, dest_host),
        format!("{}|*|{}", source_host, rtype),
        format!("{}|*|*", source_host),
        format!("*|{}|{}", dest_host, rtype),
        format!("*|{}|*", dest_host),
        format!("*|*|{}", rtype),
        "*|*|*".to_string(),
    ];

    for key in &candidates {
        if let Some(action) = matrix.rules.get(key) {
            if *action != MatrixAction::Inhert && *action != MatrixAction::Noop {
                return Some(*action);
            }
        }
    }
    None
}

/// Collect applicable `$removeparam` and `$replace` extended rules for a URL.
pub fn match_extended_network(
    extended_rules: &[ExtendedRule],
    request_url: &str,
) -> ExtendedNetworkMatch {
    let mut out = ExtendedNetworkMatch::default();
    let host = Url::parse(request_url)
        .ok()
        .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()))
        .unwrap_or_default();

    for rule in extended_rules {
        match rule {
            ExtendedRule::RemoveParam {
                domain_pattern,
                param,
                is_exception,
            } if !*is_exception && domain_pattern_matches(domain_pattern, &host, request_url) => {
                out.remove_params.push(param.clone());
            }
            ExtendedRule::ReplaceRule {
                domain_pattern,
                pattern,
                replacement,
            } if domain_pattern_matches(domain_pattern, &host, request_url) => {
                out.replace_rules
                    .push((pattern.clone(), replacement.clone()));
            }
            _ => {}
        }
    }

    out
}

/// Check whether an AdGuard domain/URL pattern (`||example.com^` or `*`) applies to `(host, url)`.
pub fn domain_pattern_matches(pattern: &str, host: &str, url: &str) -> bool {
    if pattern.is_empty() || pattern == "*" {
        return true;
    }
    if let Some(dom) = pattern.strip_prefix("||") {
        let dom = dom.trim_end_matches('^').to_ascii_lowercase();
        return host == dom || host.ends_with(&format!(".{}", dom));
    }
    url.contains(pattern)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dynamic_matrix_precedence() {
        let mut matrix = DynamicMatrix::default();
        matrix.rules.insert(
            "news.com|tracker.net|script".to_string(),
            MatrixAction::Block,
        );
        matrix
            .rules
            .insert("news.com|cdn.com|*".to_string(), MatrixAction::Allow);

        assert_eq!(
            evaluate_dynamic_matrix(&matrix, "news.com", "tracker.net", ResourceType::Script),
            Some(MatrixAction::Block)
        );
        assert_eq!(
            evaluate_dynamic_matrix(&matrix, "news.com", "cdn.com", ResourceType::Image),
            Some(MatrixAction::Allow)
        );
    }
}
