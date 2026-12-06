use rustguard_core::error::CoreError;
use rustguard_ipc::error::IpcError;
use std::io;
use thiserror::Error;

/// CLI errors.
#[derive(Debug, Error)]
pub enum CliError {
    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// IPC error.
    #[error("IPC error: {0}")]
    Ipc(#[from] IpcError),
    /// Core error.
    #[error("Core error: {0}")]
    Core(#[from] CoreError),
    /// Configuration error.
    #[error("Configuration error: {0}")]
    Config(String),
    /// Command error.
    #[error("Command error: {0}")]
    Command(String),
    /// Argument parsing error.
    #[error("Argument parsing error: {0}")]
    ArgParse(#[from] clap::Error),
    /// JSON serialization error.
    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Result type alias for CLI operations.
pub type CliResult<T> = Result<T, CliError>;
