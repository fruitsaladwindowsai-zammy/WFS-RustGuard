use crate::cosmetic::domain_list_matches;
use crate::error::FilterResult;
use crate::parser::ExtendedRule;
use lol_html::{element, rewrite_str, RewriteStrSettings};

/// Collect `$$` HTML element removal selectors for `host`.
pub fn html_removal_selectors(extended_rules: &[ExtendedRule], host: &str) -> Vec<String> {
    let mut removes = Vec::new();
    let mut exceptions = Vec::new();
    for r in extended_rules {
        if let ExtendedRule::HtmlRemoval {
            domain,
            selector,
            is_exception,
        } = r
        {
            if domain_list_matches(domain, host) {
                if *is_exception {
                    exceptions.push(selector.clone());
                } else {
                    removes.push(selector.clone());
                }
            }
        }
    }
    removes.retain(|s| !exceptions.contains(s));
    removes
}

/// Apply `lol_html` streaming rewrite: remove `$$` elements and inject `<style>` / `<script nonce>` payloads.
pub fn rewrite_html_document(
    html: &str,
    remove_selectors: &[String],
    head_injection: Option<&str>,
    body_end_injection: Option<&str>,
) -> FilterResult<String> {
    let mut handlers = Vec::new();

    for sel in remove_selectors {
        handlers.push(element!(sel.as_str(), |el| {
            el.remove();
            Ok(())
        }));
    }

    if let Some(head_html) = head_injection {
        let owned = head_html.to_string();
        handlers.push(element!("head", move |el| {
            el.prepend(&owned, lol_html::html_content::ContentType::Html);
            Ok(())
        }));
    }

    if let Some(body_html) = body_end_injection {
        let owned = body_html.to_string();
        handlers.push(element!("body", move |el| {
            el.append(&owned, lol_html::html_content::ContentType::Html);
            Ok(())
        }));
    }

    let out = rewrite_str(
        html,
        RewriteStrSettings {
            element_content_handlers: handlers,
            ..RewriteStrSettings::new()
        },
    )?;

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lol_html_injection_and_removal() {
        let html = "<html><head><title>Test</title></head><body><div class=\"ad-slot\">Ad</div><p>Hello</p></body></html>";
        let out = rewrite_html_document(
            html,
            &["div.ad-slot".to_string()],
            Some("<style id=\"rg-cosmetic\">.banner{display:none}</style>"),
            Some("<script nonce=\"abc\">console.log(1)</script>"),
        )
        .unwrap();

        assert!(!out.contains("ad-slot"));
        assert!(out.contains("rg-cosmetic"));
        assert!(out.contains("nonce=\"abc\""));
    }
}
