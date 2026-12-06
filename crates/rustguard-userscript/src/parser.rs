use crate::error::{UserscriptError, UserscriptResult};
use crate::metadata::{RunAt, ScriptKind, ScriptMetadata};

/// Parse a `==UserScript==` or `==UserStyle==` source file into `(ScriptMetadata, body_code)`.
pub fn parse_script(source: &str) -> UserscriptResult<(ScriptMetadata, String)> {
    let mut meta = ScriptMetadata::default();
    let mut in_block = false;

    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.contains("==UserScript==") {
            in_block = true;
            meta.kind = ScriptKind::UserScript;
            continue;
        }
        if trimmed.contains("==UserStyle==") {
            in_block = true;
            meta.kind = ScriptKind::UserStyle;
            continue;
        }
        if trimmed.contains("==/UserScript==") || trimmed.contains("==/UserStyle==") {
            break;
        }
        if !in_block {
            continue;
        }

        let clean = trimmed
            .trim_start_matches("//")
            .trim_start_matches("/*")
            .trim_start_matches('*')
            .trim();

        if let Some(rest) = clean.strip_prefix('@') {
            let mut parts = rest.splitn(2, char::is_whitespace);
            let key = parts.next().unwrap_or_default().trim();
            let val = parts.next().unwrap_or_default().trim();

            match key {
                "name" if meta.name.is_empty() => meta.name = val.to_string(),
                "namespace" => meta.namespace = val.to_string(),
                "version" => meta.version = val.to_string(),
                "description" => meta.description = val.to_string(),
                "author" => meta.author = val.to_string(),
                "match" => meta.matches.push(val.to_string()),
                "include" => meta.includes.push(val.to_string()),
                "exclude" => meta.excludes.push(val.to_string()),
                "grant" => meta.grants.push(val.to_string()),
                "require" => meta.requires.push(val.to_string()),
                "updateURL" => meta.update_url = Some(val.to_string()),
                "downloadURL" => meta.download_url = Some(val.to_string()),
                "run-at" => {
                    meta.run_at = match val {
                        "document-start" => RunAt::DocumentStart,
                        "document-idle" => RunAt::DocumentIdle,
                        _ => RunAt::DocumentEnd,
                    };
                }
                _ => {}
            }
        }
    }

    if meta.name.is_empty() {
        return Err(UserscriptError::Metadata(
            "Missing @name directive".to_string(),
        ));
    }
    meta.id = format!(
        "{}::{}",
        if meta.namespace.is_empty() {
            "local"
        } else {
            &meta.namespace
        },
        meta.name
    );

    Ok((meta, source.to_string()))
}

/// Check if a URL matches a `@match` or `@include` glob pattern (`*://*.example.com/*`).
pub fn url_matches_pattern(pattern: &str, url: &str) -> bool {
    if pattern == "*" || pattern == "<all_urls>" {
        return true;
    }
    let regex_str = format!("^{}$", wildcard_to_regex(pattern));
    regex::Regex::new(&regex_str)
        .map(|re| re.is_match(url))
        .unwrap_or(false)
}

fn wildcard_to_regex(pat: &str) -> String {
    let mut out = String::with_capacity(pat.len() * 2);
    for ch in pat.chars() {
        if ch == '*' {
            out.push_str(".*");
        } else {
            out.push_str(&regex::escape(&ch.to_string()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_userscript_and_match() {
        let src = r#"// ==UserScript==
// @name        Clean YouTube
// @namespace   rustguard
// @version     1.0.0
// @match       https://*.youtube.com/*
// @run-at      document-start
// @grant       GM_addStyle
// ==/UserScript==
console.log('clean');"#;

        let (meta, _) = parse_script(src).unwrap();
        assert_eq!(meta.name, "Clean YouTube");
        assert_eq!(meta.run_at, RunAt::DocumentStart);
        assert!(url_matches_pattern(
            &meta.matches[0],
            "https://www.youtube.com/watch?v=123"
        ));
    }
}
