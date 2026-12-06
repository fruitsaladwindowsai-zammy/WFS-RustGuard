use rustguard_core::error::CoreError;
use thiserror::Error;

/// Userscript engine errors.
#[derive(Debug, Error)]
pub enum UserscriptError {
    /// Failed to parse script header or syntax.
    #[error("Parsing error: {0}")]
    Parse(String),
    /// Invalid or incomplete userscript metadata.
    #[error("Metadata error: {0}")]
    Metadata(String),
    /// Runtime error.
    #[error("Runtime error: {0}")]
    Runtime(String),
    /// Polyfill generation error.
    #[error("Polyfill error: {0}")]
    Polyfill(String),
    /// Updater HTTP error.
    #[error("Updater error: {0}")]
    Updater(String),
    /// Injection error.
    #[error("Injection error: {0}")]
    Injection(String),
    /// Core error.
    #[error("Core error: {0}")]
    Core(#[from] CoreError),
    /// IO error.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

/// Result type alias for userscript operations.
pub type UserscriptResult<T> = Result<T, UserscriptError>;
