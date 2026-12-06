use rustguard_core::error::CoreError;
use std::io;
use thiserror::Error;
use windows::core::Error as WindowsError;

/// WFP-specific errors.
#[derive(Debug, Error)]
pub enum WfpError {
    #[error("Windows API error: {0}")]
    Windows(#[from] WindowsError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("WFP error: {0} (HRESULT: 0x{1:08X})")]
    Wfp(String, u32),

    #[error("WinDivert error: {0}")]
    WinDivert(String),

    #[error("Transaction failed: {0}")]
    TransactionFailed(String),

    #[error("Session not initialized")]
    SessionNotInitialized,

    #[error("Filter not found: {0}")]
    FilterNotFound(u64),

    #[error("Provider not found: {0}")]
    ProviderNotFound(String),

    #[error("Sublayer not found: {0}")]
    SublayerNotFound(String),

    #[error("Anti-loop exclusion failed: {0}")]
    AntiLoopFailed(String),

    #[error("Core error: {0}")]
    Core(#[from] CoreError),

    #[error("Invalid parameter: {0}")]
    InvalidParameter(String),

    #[error("Insufficient privileges: requires Administrator/LocalSystem")]
    InsufficientPrivileges,
}

/// Result type alias for WFP operations.
pub type WfpResult<T> = Result<T, WfpError>;
