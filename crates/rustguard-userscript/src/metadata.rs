use serde::{Deserialize, Serialize};

/// Script execution timing relative to page load.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum RunAt {
    /// Inject at the top of `<head>` before page scripts execute.
    DocumentStart,
    /// Inject at the end of `<body>` / DOMContentLoaded.
    #[default]
    DocumentEnd,
    /// Inject after page idle.
    DocumentIdle,
}

/// Script format: JavaScript Userscript vs CSS Userstyle.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum ScriptKind {
    /// `==UserScript==`
    #[default]
    UserScript,
    /// `==UserStyle==`
    UserStyle,
}

/// Parsed metadata block from a `==UserScript==` or `==UserStyle==` header.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScriptMetadata {
    /// Unique identifier (`namespace::name`).
    pub id: String,
    /// Script kind.
    pub kind: ScriptKind,
    /// Display name.
    pub name: String,
    /// Namespace.
    pub namespace: String,
    /// Version string.
    pub version: String,
    /// Description.
    pub description: String,
    /// Author.
    pub author: String,
    /// `@match` URL patterns.
    pub matches: Vec<String>,
    /// `@include` wildcard/glob patterns.
    pub includes: Vec<String>,
    /// `@exclude` wildcard/glob patterns.
    pub excludes: Vec<String>,
    /// `@grant` requested GM APIs.
    pub grants: Vec<String>,
    /// `@require` external dependency URLs.
    pub requires: Vec<String>,
    /// `@run-at` execution timing.
    pub run_at: RunAt,
    /// Optional `@updateURL`.
    pub update_url: Option<String>,
    /// Optional `@downloadURL`.
    pub download_url: Option<String>,
}
