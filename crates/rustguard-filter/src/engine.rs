use crate::compiler::CompiledEngineBundle;
use crate::cosmetic::{collect_extended_cosmetics, CosmeticPayload};
use crate::html_rewriter::html_removal_selectors;
use crate::network::{evaluate_dynamic_matrix, match_extended_network, ExtendedNetworkMatch};
use crate::scriptlets::build_scriptlet_bundle;
use adblock::request::Request;
use arc_swap::ArcSwap;
use rustguard_core::flow::{BlockReason, FlowDecision, ResourceType};
use rustguard_core::rule::MatrixAction;
use std::sync::Arc;
use url::Url;

/// Evaluation result returned by `FilterEngine` for an HTTP/HTTPS request.
#[derive(Debug, Clone)]
pub struct NetworkEvalResult {
    /// Final decision (Allow / Block / Redirect).
    pub decision: FlowDecision,
    /// Matched rule string for telemetry / Inspector Drawer.
    pub matched_rule: Option<String>,
    /// Optional `$redirect` asset name.
    pub redirect_resource: Option<String>,
    /// Optional `$csp` header directives to inject on document responses.
    pub csp_directives: Option<String>,
    /// Extended network actions (`$removeparam`, `$replace`).
    pub extended: ExtendedNetworkMatch,
}

/// High-speed thread-safe AdGuard/uBO filter engine using lock-free `ArcSwap` hot-reload.
pub struct FilterEngine {
    bundle: ArcSwap<CompiledEngineBundle>,
}

impl FilterEngine {
    /// Create a new filter engine from an initial compiled bundle.
    pub fn new(bundle: CompiledEngineBundle) -> Self {
        Self {
            bundle: ArcSwap::from_pointee(bundle),
        }
    }

    /// Atomically hot-swap the active compiled bundle (zero dropped connections).
    pub fn hot_swap(&self, new_bundle: CompiledEngineBundle) {
        self.bundle.store(Arc::new(new_bundle));
    }

    /// Return current active rule count.
    pub fn rule_count(&self) -> usize {
        self.bundle.load().rule_count
    }

    /// Evaluate a network request `(url, source_url, resource_type)`.
    pub fn check_request(
        &self,
        url: &str,
        source_url: Option<&str>,
        resource_type: ResourceType,
    ) -> NetworkEvalResult {
        let guard = self.bundle.load();
        let src = source_url.unwrap_or(url);
        let dst_host = extract_host(url);
        let src_host = extract_host(src);

        // 1. Dynamic Filtering Matrix check (uBO medium/hard mode)
        if let Some(action) =
            evaluate_dynamic_matrix(&guard.dynamic_matrix, &src_host, &dst_host, resource_type)
        {
            match action {
                MatrixAction::Block => {
                    return NetworkEvalResult {
                        decision: FlowDecision::Block(BlockReason::FilterMatch),
                        matched_rule: Some(format!("matrix: {}|{}", src_host, dst_host)),
                        redirect_resource: None,
                        csp_directives: None,
                        extended: ExtendedNetworkMatch::default(),
                    };
                }
                MatrixAction::Allow => {
                    return NetworkEvalResult {
                        decision: FlowDecision::Allow,
                        matched_rule: Some(format!("matrix-allow: {}|{}", src_host, dst_host)),
                        redirect_resource: None,
                        csp_directives: None,
                        extended: match_extended_network(&guard.extended_rules, url),
                    };
                }
                _ => {}
            }
        }

        // 2. Core `adblock-rust` matching
        let rtype = resource_type_str(resource_type);
        let extended = match_extended_network(&guard.extended_rules, url);

        if let Ok(req) = Request::new(url, src, rtype, "get") {
            let res = guard.adblock_engine.check_network_request(&req);
            let csp_directives = if resource_type == ResourceType::Document {
                guard.adblock_engine.get_csp_directives(&req)
            } else {
                None
            };

            if res.should_block() {
                return NetworkEvalResult {
                    decision: FlowDecision::Block(BlockReason::FilterMatch),
                    matched_rule: res
                        .filter
                        .map(|d| d.raw_line.clone().unwrap_or_else(|| d.to_string())),
                    redirect_resource: res.redirect,
                    csp_directives,
                    extended,
                };
            }

            return NetworkEvalResult {
                decision: FlowDecision::Allow,
                matched_rule: res
                    .exception
                    .map(|d| d.raw_line.clone().unwrap_or_else(|| d.to_string())),
                redirect_resource: None,
                csp_directives,
                extended,
            };
        }

        NetworkEvalResult {
            decision: FlowDecision::Allow,
            matched_rule: None,
            redirect_resource: None,
            csp_directives: None,
            extended,
        }
    }

    /// Build cosmetic CSS, scriptlet JS, and `$$` HTML removal selectors for an HTML document URL.
    pub fn document_injections(&self, document_url: &str) -> DocumentInjections {
        let guard = self.bundle.load();
        let host = extract_host(document_url);
        let resources = guard.adblock_engine.url_cosmetic_resources(document_url);

        let extended_cosmetics = collect_extended_cosmetics(&guard.extended_rules, &host);
        let cosmetic = CosmeticPayload {
            hide_selectors: resources.hide_selectors.into_iter().collect(),
            extended_rules: extended_cosmetics,
        };

        let mut script_parts = Vec::new();
        if !resources.injected_script.is_empty() {
            script_parts.push(resources.injected_script);
        }
        if let Some(ext_js) = build_scriptlet_bundle(&guard.extended_rules, &host) {
            script_parts.push(ext_js);
        }

        DocumentInjections {
            style_tag: cosmetic.to_style_tag(),
            script_js: if script_parts.is_empty() {
                None
            } else {
                Some(script_parts.join("\n"))
            },
            html_remove_selectors: html_removal_selectors(&guard.extended_rules, &host),
        }
    }
}

/// Complete page injection payload for extensionless HTML filtering.
#[derive(Debug, Clone, Default)]
pub struct DocumentInjections {
    /// `<style id="rg-cosmetic">...</style>` block.
    pub style_tag: Option<String>,
    /// Combined scriptlets JavaScript (without outer `<script>` tag so proxy adds CSP nonce).
    pub script_js: Option<String>,
    /// CSS selectors for `$$` streaming element removal.
    pub html_remove_selectors: Vec<String>,
}

fn extract_host(raw: &str) -> String {
    Url::parse(raw)
        .ok()
        .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()))
        .unwrap_or_default()
}

fn resource_type_str(rt: ResourceType) -> &'static str {
    match rt {
        ResourceType::Document => "document",
        ResourceType::Script => "script",
        ResourceType::Image => "image",
        ResourceType::Style => "stylesheet",
        ResourceType::Font => "font",
        ResourceType::Media => "media",
        ResourceType::Websocket => "websocket",
        ResourceType::Fetch => "fetch",
        ResourceType::Xmlhttprequest => "xmlhttprequest",
        ResourceType::Ping => "ping",
        ResourceType::CspReport => "csp_report",
        ResourceType::Other => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_filter_engine_blocks_and_generates_cosmetics() {
        let bundle = CompiledEngineBundle::compile(
            [
                "||doubleclick.net^",
                "example.com##.sponsored-card",
                "example.com#%#//scriptlet('nowebrtc')",
            ],
            Default::default(),
        );
        let engine = FilterEngine::new(bundle);

        let blocked = engine.check_request(
            "https://stats.doubleclick.net/pixel.js",
            Some("https://example.com/"),
            ResourceType::Script,
        );
        assert!(matches!(blocked.decision, FlowDecision::Block(_)));

        let inj = engine.document_injections("https://example.com/article");
        assert!(inj.style_tag.unwrap().contains(".sponsored-card"));
        assert!(inj.script_js.unwrap().contains("RTCPeerConnection"));
    }
}
