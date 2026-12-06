use std::io;
use thiserror::Error;
use windows::core::Error as WindowsError;

/// IPC-specific errors.
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("Internal error: {0}")]
    Internal(String),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Permission denied: {0}")]
    PermissionDenied(String),

    #[error("Service unavailable: {0}")]
    ServiceUnavailable(String),

    #[error("Configuration error: {0}")]
    ConfigError(String),

    #[error("Certificate error: {0}")]
    CertError(String),

    #[error("DNS error: {0}")]
    DnsError(String),

    #[error("Filter error: {0}")]
    FilterError(String),

    #[error("Firewall error: {0}")]
    FirewallError(String),

    #[error("I/O error: {0}")]
    IoError(#[from] io::Error),

    #[error("Windows API error: {0}")]
    WindowsError(#[from] WindowsError),

    #[error("Serialization error: {0}")]
    SerializationError(#[from] postcard::Error),

    #[error("Timeout")]
    Timeout,

    #[error("Invalid state: {0}")]
    InvalidState(String),

    #[error("Frame too large: {0} bytes (max 1048576)")]
    FrameTooLarge(usize),

    #[error("Connection closed")]
    ConnectionClosed,

    #[error("Pipe not found")]
    PipeNotFound,

    #[error("Authentication failed")]
    AuthenticationFailed,
}

/// Result type alias for IPC operations.
pub type IpcResult<T> = Result<T, IpcError>;
