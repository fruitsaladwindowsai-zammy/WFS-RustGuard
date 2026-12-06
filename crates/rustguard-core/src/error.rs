use thiserror::Error;

/// Top-level error type for RustGuard core operations.
#[derive(Error, Debug)]
pub enum CoreError {
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Invalid IP address: {0}")]
    InvalidIp(String),

    #[error("Invalid URL: {0}")]
    InvalidUrl(String),

    #[error("UUID error: {0}")]
    Uuid(#[from] uuid::Error),

    #[error("Time parsing error: {0}")]
    TimeParse(#[from] chrono::ParseError),

    #[error("Postcard serialization error: {0}")]
    Postcard(#[from] postcard::Error),

    #[error("Internal error: {0}")]
    Internal(String),
}

/// Result type alias for core operations.
pub type CoreResult<T> = Result<T, CoreError>;
