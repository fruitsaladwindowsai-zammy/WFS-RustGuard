use crate::runtime::MatchedScripts;

/// Render matched userscripts & userstyles into CSP-nonce-compatible HTML snippets.
pub fn render_injections(
    matched: &MatchedScripts,
    nonce: &str,
) -> (Option<String>, Option<String>) {
    let mut head_parts = Vec::new();
    for css in &matched.styles_css {
        head_parts.push(format!("<style>{}</style>", css));
    }
    if !matched.start_js.is_empty() {
        head_parts.push(format!(
            "<script nonce=\"{}\">{}</script>",
            nonce,
            matched.start_js.join("\n")
        ));
    }

    let body = if matched.end_js.is_empty() {
        None
    } else {
        Some(format!(
            "<script nonce=\"{}\">{}</script>",
            nonce,
            matched.end_js.join("\n")
        ))
    };

    let head = if head_parts.is_empty() {
        None
    } else {
        Some(head_parts.join("\n"))
    };

    (head, body)
}
