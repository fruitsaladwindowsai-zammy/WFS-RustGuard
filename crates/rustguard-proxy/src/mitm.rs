use crate::connection_pool::UpstreamConnector;
use crate::error::{ProxyError, ProxyResult};
use crate::html_rewriter::{
    apply_html_injections, compress_body, decompress_body, generate_nonce, inject_csp_nonce,
    is_html_content_type, render_strict_block_page, sign_proceed_token,
};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use rustguard_core::config::{ProxyConfig, StealthConfig};
use rustguard_core::flow::{FlowDecision, FlowId, ResourceType};
use rustguard_core::telemetry::{FlowAction, Protocol, TelemetryEvent};
use rustguard_filter::engine::FilterEngine;
use rustguard_stealth::anti_fingerprint::build_anti_fingerprint_js;
use rustguard_stealth::cname_uncloak::CnameUncloakCache;
use rustguard_stealth::cookie_manager::{filter_incoming_set_cookies, filter_outgoing_cookies};
use rustguard_stealth::gpc::apply_gpc_headers;
use rustguard_stealth::header_scrubber::scrub_request_headers;
use rustguard_stealth::param_stripper::strip_tracking_params;
use rustguard_userscript::injector::render_injections as render_userscript_injections;
use rustguard_userscript::runtime::UserscriptManager;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::mpsc;

/// Shared state passed to every HTTP/HTTPS MITM request handler.
pub struct MitmContext {
    /// Core proxy config.
    pub proxy_cfg: Arc<arc_swap::ArcSwap<ProxyConfig>>,
    /// Core stealth config.
    pub stealth_cfg: Arc<arc_swap::ArcSwap<StealthConfig>>,
    /// Content & cosmetic filter engine.
    pub filter_engine: Arc<FilterEngine>,
    /// CNAME uncloaking cache.
    pub cname_cache: Arc<CnameUncloakCache>,
    /// Userscript & userstyle manager.
    pub userscripts: Arc<UserscriptManager>,
    /// Upstream TCP/TLS connector.
    pub connector: UpstreamConnector,
    /// Optional telemetry sink.
    pub telemetry_tx: Option<mpsc::Sender<TelemetryEvent>>,
    /// HMAC secret for strict-block proceed tokens.
    pub token_secret: [u8; 32],
}

/// Handle a single decrypted HTTP/1.1 or HTTP/2 request inside the MITM proxy.
pub async fn handle_mitm_request(
    ctx: Arc<MitmContext>,
    req: Request<Incoming>,
    scheme: &str,
    default_host: &str,
    target_addr: SocketAddr,
    app_pid: u32,
    app_exe: &str,
) -> ProxyResult<Response<Full<Bytes>>> {
    let start = std::time::Instant::now();
    let proxy_cfg = ctx.proxy_cfg.load();
    let stealth_cfg = ctx.stealth_cfg.load();

    let host_header = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or(default_host)
        .to_string();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let mut full_url = if req.uri().scheme().is_some() {
        req.uri().to_string()
    } else {
        format!("{}://{}{}", scheme, host_header, path_and_query)
    };

    let resource_type = infer_resource_type(req.headers(), path_and_query);
    let source_url = req
        .headers()
        .get(http::header::REFERER)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let is_third_party = is_cross_site(source_url.as_deref(), &host_header);

    // 1. Evaluate FilterEngine (+ CNAME Uncloaking re-check!)
    let mut eval = ctx
        .filter_engine
        .check_request(&full_url, source_url.as_deref(), resource_type);

    if !matches!(eval.decision, FlowDecision::Block(_)) {
        if let Some(cloaked_target) = ctx.cname_cache.check_cloaked_tracker(&host_header) {
            let uncloaked_url = full_url.replacen(&host_header, &cloaked_target, 1);
            let cname_eval = ctx.filter_engine.check_request(
                &uncloaked_url,
                source_url.as_deref(),
                resource_type,
            );
            if matches!(cname_eval.decision, FlowDecision::Block(_)) {
                eval = cname_eval;
            }
        }
    }

    if matches!(eval.decision, FlowDecision::Block(_)) {
        emit_telemetry(
            &ctx,
            app_pid,
            app_exe,
            &host_header,
            &full_url,
            FlowAction::Blocked,
            eval.matched_rule.clone(),
            0,
            0,
            resource_type,
            is_third_party,
            start,
        );

        if resource_type == ResourceType::Document {
            let exp = chrono::Utc::now().timestamp() + 300;
            let tok = sign_proceed_token(&ctx.token_secret, &host_header, exp);
            let html = render_strict_block_page(
                &host_header,
                eval.matched_rule.as_deref().unwrap_or("Blocked"),
                &tok,
            );
            return Response::builder()
                .status(StatusCode::FORBIDDEN)
                .header(http::header::CONTENT_TYPE, "text/html; charset=utf-8")
                .body(Full::new(Bytes::from(html)))
                .map_err(ProxyError::Http);
        }

        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Full::new(Bytes::new()))
            .map_err(ProxyError::Http);
    }

    // 2. Stealth query param stripping & header scrubbing
    if stealth_cfg.enabled && stealth_cfg.remove_tracking_params {
        if let Some((cleaned, _)) = strip_tracking_params(&full_url, &eval.extended.remove_params) {
            full_url = cleaned;
        }
    }

    let (mut parts, incoming_body) = req.into_parts();
    let req_bytes = incoming_body
        .collect()
        .await
        .map_err(ProxyError::Hyper)?
        .to_bytes();

    let mut hdr_pairs: Vec<(String, String)> = parts
        .headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_string(), s.to_string()))
        })
        .collect();

    let mut modified = false;
    if !scrub_request_headers(&stealth_cfg, &full_url, is_third_party, &mut hdr_pairs).is_empty() {
        modified = true;
    }
    if filter_outgoing_cookies(&stealth_cfg, is_third_party, &mut hdr_pairs).is_some() {
        modified = true;
    }
    if !apply_gpc_headers(&stealth_cfg, &mut hdr_pairs).is_empty() {
        modified = true;
    }

    // Rebuild outgoing URI with stripped params
    if let Ok(parsed_uri) = full_url.parse::<http::Uri>() {
        if let Some(pq) = parsed_uri.path_and_query() {
            if let Ok(rel_uri) = pq.as_str().parse::<http::Uri>() {
                parts.uri = rel_uri;
            }
        }
    }

    parts.headers.clear();
    for (k, v) in hdr_pairs {
        if let (Ok(hn), Ok(hv)) = (
            http::header::HeaderName::from_bytes(k.as_bytes()),
            http::header::HeaderValue::from_str(&v),
        ) {
            parts.headers.append(hn, hv);
        }
    }

    // 3. Forward upstream request
    let upstream_req = Request::from_parts(parts, Full::new(req_bytes.clone()));
    let client = Client::builder(TokioExecutor::new()).build_http();
    let mut out_req = upstream_req;
    if let Ok(uri) = format!(
        "http://{}{}",
        target_addr,
        out_req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
    )
    .parse()
    {
        if scheme == "http" {
            *out_req.uri_mut() = uri;
        }
    }

    let upstream_resp = if scheme == "https" {
        send_https_upstream(&ctx.connector, target_addr, &host_header, out_req).await?
    } else {
        client
            .request(out_req)
            .await
            .map_err(|e| ProxyError::Mitm(format!("HTTP upstream failed: {}", e)))?
    };

    let (mut resp_parts, resp_body) = upstream_resp.into_parts();
    let raw_bytes = resp_body
        .collect()
        .await
        .map_err(ProxyError::Hyper)?
        .to_bytes();

    // 4. Stealth Set-Cookie filtering
    let mut resp_hdrs: Vec<(String, String)> = resp_parts
        .headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|s| (k.as_str().to_string(), s.to_string()))
        })
        .collect();
    if !filter_incoming_set_cookies(&stealth_cfg, is_third_party, &mut resp_hdrs).is_empty() {
        modified = true;
    }
    resp_parts.headers.clear();
    for (k, v) in resp_hdrs {
        if let (Ok(hn), Ok(hv)) = (
            http::header::HeaderName::from_bytes(k.as_bytes()),
            http::header::HeaderValue::from_str(&v),
        ) {
            resp_parts.headers.append(hn, hv);
        }
    }

    if let Some(csp) = eval.csp_directives {
        if let Ok(hv) = http::HeaderValue::from_str(&csp) {
            resp_parts
                .headers
                .append(http::header::CONTENT_SECURITY_POLICY, hv);
            modified = true;
        }
    }

    // 5. Extensionless vs Extension Coexistence HTML rewriting check
    let app_lc = app_exe.to_ascii_lowercase();
    let coexistence_skip = proxy_cfg.extension_coexistence
        && proxy_cfg
            .extension_coexistence_apps
            .iter()
            .any(|a| app_lc.ends_with(&a.to_ascii_lowercase()));

    let final_bytes = if !coexistence_skip && is_html_content_type(&resp_parts.headers) {
        let encoding = resp_parts
            .headers
            .get(http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);

        let plain = decompress_body(&raw_bytes, encoding.as_deref()).await?;
        let html_str = String::from_utf8_lossy(&plain);

        let doc_inj = ctx.filter_engine.document_injections(&full_url);
        let us_matched = ctx.userscripts.match_url(&full_url);
        let nonce = generate_nonce();

        let mut head_parts = Vec::new();
        if let Some(st) = doc_inj.style_tag {
            head_parts.push(st);
        }
        let mut combined_start_js = Vec::new();
        if let Some(sjs) = doc_inj.script_js {
            combined_start_js.push(sjs);
        }
        if let Some(af_js) = build_anti_fingerprint_js(&stealth_cfg) {
            combined_start_js.push(af_js);
        }
        if !combined_start_js.is_empty() {
            head_parts.push(format!(
                "<script nonce=\"{}\">{}</script>",
                nonce,
                combined_start_js.join("\n")
            ));
        }

        let (us_head, us_body) = render_userscript_injections(&us_matched, &nonce);
        if let Some(h) = us_head {
            head_parts.push(h);
        }

        let head_str = if head_parts.is_empty() {
            None
        } else {
            Some(head_parts.join("\n"))
        };

        if head_str.is_some()
            || us_body.is_some()
            || !doc_inj.html_remove_selectors.is_empty()
            || !eval.extended.replace_rules.is_empty()
        {
            inject_csp_nonce(&mut resp_parts.headers, &nonce);
            let rewritten = apply_html_injections(
                &html_str,
                &doc_inj.html_remove_selectors,
                head_str.as_deref(),
                us_body.as_deref(),
                &eval.extended.replace_rules,
            )?;
            let recompressed = compress_body(rewritten.as_bytes(), encoding.as_deref()).await?;
            resp_parts.headers.remove(http::header::CONTENT_LENGTH);
            modified = true;
            Bytes::from(recompressed)
        } else {
            raw_bytes
        }
    } else {
        raw_bytes
    };

    emit_telemetry(
        &ctx,
        app_pid,
        app_exe,
        &host_header,
        &full_url,
        if modified {
            FlowAction::Modified
        } else {
            FlowAction::Allowed
        },
        eval.matched_rule,
        final_bytes.len() as u64,
        req_bytes.len() as u64,
        resource_type,
        is_third_party,
        start,
    );

    Ok(Response::from_parts(resp_parts, Full::new(final_bytes)))
}

async fn send_https_upstream(
    connector: &UpstreamConnector,
    target_addr: SocketAddr,
    sni: &str,
    req: Request<Full<Bytes>>,
) -> ProxyResult<Response<Incoming>> {
    let tls_stream = connector.connect_tls(target_addr, sni).await?;
    let io = hyper_util::rt::TokioIo::new(tls_stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await?;
    Ok(resp)
}

fn infer_resource_type(headers: &http::HeaderMap, path: &str) -> ResourceType {
    if let Some(dest) = headers.get("sec-fetch-dest").and_then(|v| v.to_str().ok()) {
        return match dest {
            "document" | "iframe" => ResourceType::Document,
            "script" => ResourceType::Script,
            "image" => ResourceType::Image,
            "style" => ResourceType::Style,
            "font" => ResourceType::Font,
            "video" | "audio" => ResourceType::Media,
            "empty" => ResourceType::Fetch,
            _ => ResourceType::Other,
        };
    }
    let p = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
    if p.ends_with(".js") {
        ResourceType::Script
    } else if p.ends_with(".css") {
        ResourceType::Style
    } else if p.ends_with(".png")
        || p.ends_with(".jpg")
        || p.ends_with(".webp")
        || p.ends_with(".gif")
    {
        ResourceType::Image
    } else if p.ends_with(".mp4") || p.ends_with(".webm") {
        ResourceType::Media
    } else {
        ResourceType::Document
    }
}

fn is_cross_site(referer: Option<&str>, host: &str) -> bool {
    let Some(r) = referer else {
        return false;
    };
    let Ok(u) = url::Url::parse(r) else {
        return false;
    };
    let ref_host = u.host_str().unwrap_or_default().to_ascii_lowercase();
    let dst_host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    !ref_host.is_empty() && ref_host != dst_host && !dst_host.ends_with(&format!(".{}", ref_host))
}

#[allow(clippy::too_many_arguments)]
fn emit_telemetry(
    ctx: &MitmContext,
    pid: u32,
    app_exe: &str,
    host: &str,
    url: &str,
    action: FlowAction,
    matched_rule: Option<String>,
    bytes_in: u64,
    bytes_out: u64,
    resource_type: ResourceType,
    is_third_party: bool,
    start: std::time::Instant,
) {
    let Some(tx) = &ctx.telemetry_tx else {
        return;
    };
    let app_id = blake3::hash(app_exe.as_bytes()).to_hex().to_string();
    let cname_chain = ctx.cname_cache.get_chain(host);
    let _ = tx.try_send(TelemetryEvent {
        timestamp: chrono::Utc::now(),
        flow_id: FlowId::new(),
        pid,
        app_id,
        app_exe: app_exe.to_string(),
        protocol: Protocol::Tcp,
        host: host.to_string(),
        url: url.to_string(),
        action,
        matched_rule,
        filter_list_id: None,
        bytes_in,
        bytes_out,
        country_code: None,
        asn: None,
        asn_org: None,
        cname_chain,
        latency_us: start.elapsed().as_micros() as u64,
        resource_type,
        is_third_party,
    });
}
