use rustguard_core::error::CoreError;
use std::io;
use thiserror::Error;

/// Firewall engine errors.
#[derive(Debug, Error)]
pub enum FirewallError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("WFP error: {0}")]
    Wfp(#[from] rustguard_wfp::error::WfpError),

    #[error("Core error: {0}")]
    Core(#[from] CoreError),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Rule compilation error: {0}")]
    RuleCompilation(String),

    #[error("Application discovery error: {0}")]
    AppDiscovery(String),

    #[error("GeoIP/ASN error: {0}")]
    GeoIp(String),

    #[error("IPC error: {0}")]
    Ipc(#[from] rustguard_ipc::error::IpcError),

    #[error("Storage error: {0}")]
    Storage(#[from] rustguard_storage::error::StorageError),

    #[error("Permission denied: {0}")]
    PermissionDenied(String),
}

/// Result type alias for firewall operations.
pub type FirewallResult<T> = Result<T, FirewallError>;
