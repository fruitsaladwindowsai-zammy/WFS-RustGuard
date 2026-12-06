use serde::{Deserialize, Serialize};

/// Parsed extended AdGuard/uBO rule that supplements core `adblock-rust` matching.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ExtendedRule {
    /// Strip query parameters matching `param` (from `$removeparam=`).
    RemoveParam {
        /// Optional domain scope (empty = global).
        domain_pattern: String,
        /// Parameter name or `/regex/` string.
        param: String,
        /// Allowlist exception (`@@...$removeparam`).
        is_exception: bool,
    },
    /// Match or strip HTTP header (`$header=name[:value]`).
    HeaderRule {
        /// Domain pattern.
        domain_pattern: String,
        /// Lowercase header name.
        header_name: String,
        /// Optional header value substring/regex.
        header_value: Option<String>,
        /// True if exception.
        is_exception: bool,
    },
    /// Replace response body text (`$replace=/pat/repl/flags`).
    ReplaceRule {
        /// Domain pattern.
        domain_pattern: String,
        /// Pattern literal or regex.
        pattern: String,
        /// Replacement string.
        replacement: String,
    },
    /// HTML element removal rule (`domain$$selector`).
    HtmlRemoval {
        /// Domain scope (empty = all domains).
        domain: String,
        /// CSS selector for `lol_html`.
        selector: String,
        /// Exception (`$@$`).
        is_exception: bool,
    },
    /// Extended CSS rule (`#?#` or `#$#`).
    ExtendedCss {
        /// Domain scope.
        domain: String,
        /// Selector or CSS rule text.
        selector: String,
        /// Optional inline CSS style (`#$#... { ... }`).
        css_style: Option<String>,
    },
    /// Scriptlet call (`#%#//scriptlet('name', 'arg1', ...)` or `##+js(...)`).
    Scriptlet {
        /// Domain scope.
        domain: String,
        /// Scriptlet name.
        name: String,
        /// Scriptlet arguments.
        args: Vec<String>,
        /// Exception (`#@%#` or `#@#+js`).
        is_exception: bool,
    },
}

/// Split raw filter lines into `(standard_adblock_lines, extended_rules)`.
pub fn partition_filter_lines<'a>(
    lines: impl IntoIterator<Item = &'a str>,
) -> (Vec<String>, Vec<ExtendedRule>) {
    let mut standard = Vec::new();
    let mut extended = Vec::new();

    for raw in lines {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with("[Adblock") {
            continue;
        }

        if let Some(ext) = try_parse_extended_rule(line) {
            // Also pass ##+js / standard cosmetic/network rules to adblock-rust when compatible
            let pass_to_adblock = matches!(ext, ExtendedRule::Scriptlet { .. });
            extended.push(ext);
            if pass_to_adblock && (line.contains("##+js") || line.contains("#@#+js")) {
                standard.push(line.to_string());
            }
        } else {
            standard.push(line.to_string());
        }
    }

    (standard, extended)
}

/// Try parsing AdGuard-specific extended rules (`$$`, `#?#`, `#$#`, `#%#//scriptlet`, `$removeparam`, `$replace`, `$header`).
pub fn try_parse_extended_rule(line: &str) -> Option<ExtendedRule> {
    if let Some((dom, sel)) = line.split_once("$@$") {
        return Some(ExtendedRule::HtmlRemoval {
            domain: dom.trim().to_ascii_lowercase(),
            selector: sel.trim().to_string(),
            is_exception: true,
        });
    }
    if let Some((dom, sel)) = line.split_once("$$") {
        return Some(ExtendedRule::HtmlRemoval {
            domain: dom.trim().to_ascii_lowercase(),
            selector: sel.trim().to_string(),
            is_exception: false,
        });
    }
    if let Some((dom, sel)) = line.split_once("#?#") {
        return Some(ExtendedRule::ExtendedCss {
            domain: dom.trim().to_ascii_lowercase(),
            selector: sel.trim().to_string(),
            css_style: None,
        });
    }
    if let Some((dom, body)) = line.split_once("#$#") {
        let (sel, style) = match body.split_once('{') {
            Some((s, st)) => (
                s.trim().to_string(),
                Some(st.trim_end_matches('}').trim().to_string()),
            ),
            None => (body.trim().to_string(), None),
        };
        return Some(ExtendedRule::ExtendedCss {
            domain: dom.trim().to_ascii_lowercase(),
            selector: sel,
            css_style: style,
        });
    }
    if let Some((dom, rest)) = line.split_once("#%#//scriptlet(") {
        let inner = rest.trim_end_matches(')');
        let mut args = parse_scriptlet_args(inner);
        if !args.is_empty() {
            let name = args.remove(0);
            return Some(ExtendedRule::Scriptlet {
                domain: dom.trim().to_ascii_lowercase(),
                name,
                args,
                is_exception: false,
            });
        }
    }
    if let Some((dom, rest)) = line.split_once("#@%#//scriptlet(") {
        let inner = rest.trim_end_matches(')');
        let mut args = parse_scriptlet_args(inner);
        if !args.is_empty() {
            let name = args.remove(0);
            return Some(ExtendedRule::Scriptlet {
                domain: dom.trim().to_ascii_lowercase(),
                name,
                args,
                is_exception: true,
            });
        }
    }
    if let Some((dom, rest)) = line.split_once("##+js(") {
        let inner = rest.trim_end_matches(')');
        let mut args: Vec<String> = inner.split(',').map(|s| s.trim().to_string()).collect();
        if !args.is_empty() {
            let name = args.remove(0);
            return Some(ExtendedRule::Scriptlet {
                domain: dom.trim().to_ascii_lowercase(),
                name,
                args,
                is_exception: false,
            });
        }
    }

    // Network modifiers
    if let Some((pat, mods)) = line.split_once('$') {
        let is_exception = pat.starts_with("@@");
        let clean_pat = pat.trim_start_matches("@@").trim().to_string();
        for m in mods.split(',') {
            let m = m.trim();
            if let Some(rp) = m.strip_prefix("removeparam=") {
                return Some(ExtendedRule::RemoveParam {
                    domain_pattern: clean_pat,
                    param: rp.trim().to_string(),
                    is_exception,
                });
            }
            if let Some(hdr) = m.strip_prefix("header=") {
                let (hname, hval) = match hdr.split_once(':') {
                    Some((n, v)) => (n.trim().to_ascii_lowercase(), Some(v.trim().to_string())),
                    None => (hdr.trim().to_ascii_lowercase(), None),
                };
                return Some(ExtendedRule::HeaderRule {
                    domain_pattern: clean_pat,
                    header_name: hname,
                    header_value: hval,
                    is_exception,
                });
            }
            if let Some(rep) = m.strip_prefix("replace=") {
                if let Some((p, r)) = parse_sed_replace(rep) {
                    return Some(ExtendedRule::ReplaceRule {
                        domain_pattern: clean_pat,
                        pattern: p,
                        replacement: r,
                    });
                }
            }
        }
    }

    None
}

fn parse_scriptlet_args(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().trim_matches('\'').trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_sed_replace(raw: &str) -> Option<(String, String)> {
    let rest = raw.strip_prefix('/')?;
    let mut parts = rest.splitn(3, '/');
    let pat = parts.next()?.to_string();
    let repl = parts.next()?.to_string();
    Some((pat, repl))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extended_rule_parsing() {
        assert!(matches!(
            try_parse_extended_rule("||example.com^$removeparam=fbclid"),
            Some(ExtendedRule::RemoveParam { .. })
        ));
        assert!(matches!(
            try_parse_extended_rule("example.com$$script[tag-content=\"ads\"]"),
            Some(ExtendedRule::HtmlRemoval {
                is_exception: false,
                ..
            })
        ));
        assert!(matches!(
            try_parse_extended_rule(
                "youtube.com#%#//scriptlet('json-prune', 'playerResponse.adPlacements')"
            ),
            Some(ExtendedRule::Scriptlet { .. })
        ));
    }
}
