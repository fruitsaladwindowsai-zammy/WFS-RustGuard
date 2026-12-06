use crate::parser::ExtendedRule;

/// Domain-matched cosmetic CSS and Extended CSS payload ready to inject into `<head>`.
#[derive(Debug, Clone, Default)]
pub struct CosmeticPayload {
    /// Standard CSS display-none selectors.
    pub hide_selectors: Vec<String>,
    /// Extended CSS (`#?#` / `#$#`) rules for this host.
    pub extended_rules: Vec<(String, Option<String>)>,
}

impl CosmeticPayload {
    /// Render a single compact `<style id="rg-cosmetic">` stylesheet block.
    pub fn to_style_tag(&self) -> Option<String> {
        if self.hide_selectors.is_empty() && self.extended_rules.is_empty() {
            return None;
        }
        let mut css = String::new();
        if !self.hide_selectors.is_empty() {
            // Chunk selectors in groups of 256 so invalid single selectors never invalidate huge blocks.
            for chunk in self.hide_selectors.chunks(256) {
                css.push_str(&chunk.join(","));
                css.push_str("{display:none!important;}");
            }
        }
        for (sel, style) in &self.extended_rules {
            if let Some(st) = style {
                css.push_str(sel);
                css.push('{');
                css.push_str(st);
                css.push('}');
            }
        }
        if css.is_empty() {
            None
        } else {
            Some(format!("<style id=\"rg-cosmetic\">{}</style>", css))
        }
    }
}

/// Collect matching Extended CSS rules from parsed extended rules for `host`.
pub fn collect_extended_cosmetics(
    extended_rules: &[ExtendedRule],
    host: &str,
) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    for r in extended_rules {
        if let ExtendedRule::ExtendedCss {
            domain,
            selector,
            css_style,
        } = r
        {
            if domain_list_matches(domain, host) {
                out.push((selector.clone(), css_style.clone()));
            }
        }
    }
    out
}

/// Check comma-separated AdGuard domain list (`example.com,~sub.example.com`) against `host`.
pub fn domain_list_matches(domain_list: &str, host: &str) -> bool {
    if domain_list.is_empty() {
        return true;
    }
    let host_lc = host.to_ascii_lowercase();
    let mut has_positive = false;
    let mut matched_positive = false;

    for raw_dom in domain_list.split(',') {
        let dom = raw_dom.trim();
        if dom.is_empty() {
            continue;
        }
        if let Some(neg) = dom.strip_prefix('~') {
            if host_matches_domain(&host_lc, neg) {
                return false;
            }
        } else {
            has_positive = true;
            if host_matches_domain(&host_lc, dom) {
                matched_positive = true;
            }
        }
    }

    !has_positive || matched_positive
}

fn host_matches_domain(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{}", domain))
}
