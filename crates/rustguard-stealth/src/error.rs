use rustguard_core::error::CoreError;
use thiserror::Error;

/// Stealth engine errors.
#[derive(Debug, Error)]
pub enum StealthError {
    #[error("Parameter stripping error: {0}")]
    ParamStrip(String),

    #[error("Header scrubbing error: {0}")]
    HeaderScrub(String),

    #[error("Cookie management error: {0}")]
    Cookie(String),

    #[error("CNAME uncloaking error: {0}")]
    CnameUncloak(String),

    #[error("Anti-fingerprinting error: {0}")]
    AntiFingerprint(String),

    #[error("GPC error: {0}")]
    Gpc(String),

    #[error("Core error: {0}")]
    Core(#[from] CoreError),

    #[error("Configuration error: {0}")]
    Config(String),
}

/// Result type alias for stealth operations.
pub type StealthResult<T> = Result<T, StealthError>;
