use crate::error::UserscriptResult;
use crate::metadata::{RunAt, ScriptKind, ScriptMetadata};
use crate::parser::{parse_script, url_matches_pattern};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Installed userscript or userstyle entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledScript {
    /// Parsed metadata.
    pub metadata: ScriptMetadata,
    /// Full script or CSS source code.
    pub source: String,
    /// Whether active.
    pub enabled: bool,
    /// Last updated timestamp.
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Thread-safe registry of installed userscripts & userstyles.
pub struct UserscriptManager {
    scripts: DashMap<String, InstalledScript>,
    bridge_token: String,
}

impl Default for UserscriptManager {
    fn default() -> Self {
        Self::new()
    }
}

impl UserscriptManager {
    /// Create a new userscript manager with a fresh per-session GM bridge token.
    pub fn new() -> Self {
        let token = blake3::hash(
            &chrono::Utc::now()
                .timestamp_nanos_opt()
                .unwrap_or(0)
                .to_le_bytes(),
        )
        .to_hex()
        .to_string();
        Self {
            scripts: DashMap::new(),
            bridge_token: token,
        }
    }

    /// Parse and install or update a userscript/userstyle.
    pub fn install_source(&self, source: &str, enabled: bool) -> UserscriptResult<ScriptMetadata> {
        let (meta, body) = parse_script(source)?;
        let id = meta.id.clone();
        self.scripts.insert(
            id,
            InstalledScript {
                metadata: meta.clone(),
                source: body,
                enabled,
                updated_at: chrono::Utc::now(),
            },
        );
        Ok(meta)
    }

    /// Enable or disable a script by ID.
    pub fn set_enabled(&self, id: &str, enabled: bool) -> bool {
        if let Some(mut entry) = self.scripts.get_mut(id) {
            entry.enabled = enabled;
            true
        } else {
            false
        }
    }

    /// Remove a script by ID.
    pub fn remove(&self, id: &str) -> bool {
        self.scripts.remove(id).is_some()
    }

    /// List all installed scripts.
    pub fn list(&self) -> Vec<InstalledScript> {
        self.scripts.iter().map(|e| e.value().clone()).collect()
    }

    /// Per-session GM bridge token.
    pub fn bridge_token(&self) -> &str {
        &self.bridge_token
    }

    /// Collect all enabled scripts/styles matching `url`.
    pub fn match_url(&self, url: &str) -> MatchedScripts {
        let mut start_js = Vec::new();
        let mut end_js = Vec::new();
        let mut styles_css = Vec::new();

        for entry in self.scripts.iter() {
            let s = entry.value();
            if !s.enabled {
                continue;
            }
            if !script_matches_url(&s.metadata, url) {
                continue;
            }
            match s.metadata.kind {
                ScriptKind::UserStyle => styles_css.push(s.source.clone()),
                ScriptKind::UserScript => {
                    let poly = crate::polyfills::build_gm_polyfills(
                        &s.metadata.id,
                        &s.metadata.grants,
                        &self.bridge_token,
                    );
                    let wrapped = format!("(function(){{{}\n{}}})();", poly, s.source);
                    match s.metadata.run_at {
                        RunAt::DocumentStart => start_js.push(wrapped),
                        RunAt::DocumentEnd | RunAt::DocumentIdle => end_js.push(wrapped),
                    }
                }
            }
        }

        MatchedScripts {
            start_js,
            end_js,
            styles_css,
        }
    }
}

/// Shared handle to `UserscriptManager`.
pub type SharedUserscriptManager = Arc<UserscriptManager>;

/// Scripts & styles matched for a specific document URL.
#[derive(Debug, Clone, Default)]
pub struct MatchedScripts {
    /// Scripts to inject at `<head>` (`document-start`).
    pub start_js: Vec<String>,
    /// Scripts to inject at `</body>` (`document-end` / `document-idle`).
    pub end_js: Vec<String>,
    /// CSS stylesheets (`==UserStyle==`).
    pub styles_css: Vec<String>,
}

fn script_matches_url(meta: &ScriptMetadata, url: &str) -> bool {
    if meta.excludes.iter().any(|p| url_matches_pattern(p, url)) {
        return false;
    }
    meta.matches.iter().any(|p| url_matches_pattern(p, url))
        || meta.includes.iter().any(|p| url_matches_pattern(p, url))
}
