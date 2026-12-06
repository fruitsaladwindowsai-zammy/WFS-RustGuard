use crate::error::{ProxyError, ProxyResult};
use async_compression::tokio::bufread::{
    BrotliDecoder, BrotliEncoder, DeflateDecoder, DeflateEncoder, GzipDecoder, GzipEncoder,
    ZstdDecoder, ZstdEncoder,
};
use hmac::{Hmac, Mac};
use http::HeaderMap;
use rustguard_filter::html_rewriter::rewrite_html_document;
use sha2::Sha256;
use std::io::Cursor;
use tokio::io::AsyncReadExt;

/// Check whether a `Content-Type` is textual HTML eligible for cosmetic/scriptlet/userscript rewriting.
pub fn is_html_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| {
            let ct_lc = ct.to_ascii_lowercase();
            ct_lc.starts_with("text/html") || ct_lc.starts_with("application/xhtml+xml")
        })
        .unwrap_or(false)
}

/// Decompress HTTP response body according to `Content-Encoding` (`gzip`, `deflate`, `br`, `zstd`).
pub async fn decompress_body(bytes: &[u8], content_encoding: Option<&str>) -> ProxyResult<Vec<u8>> {
    let enc = content_encoding.unwrap_or("").trim().to_ascii_lowercase();
    let reader = tokio::io::BufReader::new(Cursor::new(bytes));
    let mut out = Vec::with_capacity(bytes.len() * 2);

    match enc.as_str() {
        "gzip" | "x-gzip" => {
            let mut dec = GzipDecoder::new(reader);
            dec.read_to_end(&mut out).await?;
            Ok(out)
        }
        "deflate" => {
            let mut dec = DeflateDecoder::new(reader);
            dec.read_to_end(&mut out).await?;
            Ok(out)
        }
        "br" => {
            let mut dec = BrotliDecoder::new(reader);
            dec.read_to_end(&mut out).await?;
            Ok(out)
        }
        "zstd" => {
            let mut dec = ZstdDecoder::new(reader);
            dec.read_to_end(&mut out).await?;
            Ok(out)
        }
        _ => Ok(bytes.to_vec()),
    }
}

/// Re-compress body using the original `Content-Encoding` (or return raw bytes if identity).
pub async fn compress_body(bytes: &[u8], content_encoding: Option<&str>) -> ProxyResult<Vec<u8>> {
    let enc = content_encoding.unwrap_or("").trim().to_ascii_lowercase();
    let reader = tokio::io::BufReader::new(Cursor::new(bytes));
    let mut out = Vec::new();

    match enc.as_str() {
        "gzip" | "x-gzip" => {
            let mut enc = GzipEncoder::new(reader);
            enc.read_to_end(&mut out).await?;
            Ok(out)
        }
        "deflate" => {
            let mut enc = DeflateEncoder::new(reader);
            enc.read_to_end(&mut out).await?;
            Ok(out)
        }
        "br" => {
            let mut enc = BrotliEncoder::new(reader);
            enc.read_to_end(&mut out).await?;
            Ok(out)
        }
        "zstd" => {
            let mut enc = ZstdEncoder::new(reader);
            enc.read_to_end(&mut out).await?;
            Ok(out)
        }
        _ => Ok(bytes.to_vec()),
    }
}

/// Rewrite HTML response via `lol_html`, injecting nonce-aligned CSP directives when present.
pub fn apply_html_injections(
    html: &str,
    remove_selectors: &[String],
    head_html: Option<&str>,
    body_html: Option<&str>,
    replace_rules: &[(String, String)],
) -> ProxyResult<String> {
    let mut rewritten = rewrite_html_document(html, remove_selectors, head_html, body_html)
        .map_err(|e| ProxyError::HtmlRewrite(e.to_string()))?;

    for (pat, repl) in replace_rules {
        if let Ok(re) = regex::Regex::new(pat) {
            rewritten = re.replace_all(&rewritten, repl.as_str()).into_owned();
        } else if !pat.is_empty() {
            rewritten = rewritten.replace(pat, repl);
        }
    }

    Ok(rewritten)
}

/// Update `Content-Security-Policy` header so our injected `<script nonce="...">` and `<style>` are permitted.
pub fn inject_csp_nonce(headers: &mut HeaderMap, nonce: &str) {
    let Some(val) = headers.get(http::header::CONTENT_SECURITY_POLICY) else {
        return;
    };
    let Ok(csp_str) = val.to_str() else {
        return;
    };
    let mut updated = csp_str.to_string();
    let nonce_tok = format!("'nonce-{}'", nonce);

    if updated.contains("script-src") && !updated.contains(&nonce_tok) {
        updated = updated.replacen("script-src", &format!("script-src {}", nonce_tok), 1);
    }
    if updated.contains("style-src") && !updated.contains("'unsafe-inline'") {
        updated = updated.replacen("style-src", "style-src 'unsafe-inline'", 1);
    }
    if let Ok(hv) = http::HeaderValue::from_str(&updated) {
        headers.insert(http::header::CONTENT_SECURITY_POLICY, hv);
    }
}

/// Generate a per-response random cryptographic CSP nonce.
pub fn generate_nonce() -> String {
    let mut bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes);
    hex::encode(bytes)
}

/// Sign a temporary "Proceed once" strict-block bypass token using HMAC-SHA256.
pub fn sign_proceed_token(secret: &[u8], host: &str, exp_unix: i64) -> String {
    let key = if secret.is_empty() {
        b"rustguard-fallback-key".as_slice()
    } else {
        secret
    };
    let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(key) else {
        return format!("{}.0", exp_unix);
    };
    let msg = format!("{}:{}", host, exp_unix);
    mac.update(msg.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{}.{}", exp_unix, sig)
}

/// Render a clean Apple-inspired Strict Blocking warning HTML interstitial page.
pub fn render_strict_block_page(domain: &str, matched_rule: &str, proceed_token: &str) -> String {
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Blocked by WFS-RustGuard</title>
<style>body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#0f1116;color:#f5f7fa;font-family:-apple-system,Segoe UI,sans-serif}}
.card{{max-width:520px;padding:32px;border-radius:18px;background:rgba(32,34,40,.9);border:1px solid rgba(255,255,255,.1);box-shadow:0 24px 64px rgba(0,0,0,.5)}}
.badge{{display:inline-block;padding:4px 10px;border-radius:999px;background:rgba(239,68,68,.15);color:#f87171;font-size:12px;font-weight:600}}
h1{{margin:14px 0 8px;font-size:22px}}code{{display:block;padding:10px 12px;border-radius:10px;background:rgba(0,0,0,.35);color:#a5b4fc;font-size:13px;word-break:break-all;margin:14px 0}}
a.btn{{display:inline-block;margin-top:12px;padding:10px 18px;border-radius:10px;background:#6366f1;color:#fff;text-decoration:none;font-weight:600;font-size:14px}}</style></head>
<body><div class="card"><span class="badge">WFS-RustGuard Protection</span>
<h1>Access to {domain} was blocked</h1>
<p>This site matched an active security or tracking filter rule:</p>
<code>{rule}</code>
<a class="btn" href="?__rg_proceed={tok}">Proceed anyway (5 minutes)</a></div></body></html>"#,
        domain = domain,
        rule = matched_rule,
        tok = proceed_token
    )
}
