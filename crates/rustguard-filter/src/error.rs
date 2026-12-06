use rustguard_core::error::CoreError;
use std::io;
use thiserror::Error;

/// Filter engine errors.
#[derive(Debug, Error)]
pub enum FilterError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("Adblock parsing error: {0}")]
    AdblockParse(String),

    #[error("Adblock compilation error: {0}")]
    AdblockCompile(String),

    #[error("CSS selector error: {0}")]
    CssSelector(String),

    #[error("Scriptlet error: {0}")]
    Scriptlet(String),

    #[error("HTML rewriter error: {0}")]
    HtmlRewriter(String),

    #[error("lol_html error: {0}")]
    LolHtml(#[from] lol_html::errors::RewritingError),

    #[error("Regex error: {0}")]
    Regex(#[from] regex::Error),

    #[error("Diff update error: {0}")]
    DiffUpdate(String),

    #[error("Cache error: {0}")]
    Cache(String),

    #[error("Core error: {0}")]
    Core(#[from] CoreError),

    #[error("Invalid rule syntax: {0}")]
    InvalidRule(String),

    #[error("Unsupported rule type: {0}")]
    UnsupportedRuleType(String),

    #[error("Filter list download error: {0}")]
    Download(String),

    #[error("Checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
}

/// Result type alias for filter operations.
pub type FilterResult<T> = Result<T, FilterError>;
