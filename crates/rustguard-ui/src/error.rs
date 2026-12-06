use rustguard_core::error::CoreError;
use rustguard_ipc::error::IpcError;
use std::io;
use thiserror::Error;

/// UI application errors.
#[derive(Debug, Error)]
pub enum UiError {
    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// IPC error.
    #[error("IPC error: {0}")]
    Ipc(#[from] IpcError),
    /// Core error.
    #[error("Core error: {0}")]
    Core(#[from] CoreError),
    /// Iced runtime error.
    #[error("Iced error: {0}")]
    Iced(String),
    /// Window/DWM error.
    #[error("Window error: {0}")]
    Window(String),
    /// Tray icon error.
    #[error("Tray icon error: {0}")]
    TrayIcon(String),
    /// Notification error.
    #[error("Notification error: {0}")]
    Notification(String),
}

/// Result type alias for UI operations.
pub type UiResult<T> = Result<T, UiError>;
