use rustguard_core::error::CoreError;
use rustguard_ipc::error::IpcError;
use rustguard_storage::error::StorageError;
use rustguard_wfp::error::WfpError;
use std::io;
use thiserror::Error;
use windows_service::Error as WinSvcError;

/// Service orchestrator errors.
#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("Windows Service error: {0}")]
    WinSvc(#[from] WinSvcError),

    #[error("WFP error: {0}")]
    Wfp(#[from] WfpError),

    #[error("IPC error: {0}")]
    Ipc(#[from] IpcError),

    #[error("Storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("Core error: {0}")]
    Core(#[from] CoreError),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Subsystem initialization error: {0}")]
    SubsystemInit(String),

    #[error("Subsystem shutdown error: {0}")]
    SubsystemShutdown(String),

    #[error("Privilege check failed: {0}")]
    PrivilegeCheck(String),

    #[error("Service already running")]
    AlreadyRunning,

    #[error("Service not running")]
    NotRunning,

    #[error("Shutdown signal received")]
    Shutdown,
}

/// Result type alias for service operations.
pub type ServiceResult<T> = Result<T, ServiceError>;
