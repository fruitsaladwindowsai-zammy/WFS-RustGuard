use rusqlite::Error as SqliteError;
use std::io;
use thiserror::Error;
use windows::core::Error as WindowsError;

/// Storage-specific errors.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] SqliteError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("Windows API error: {0}")]
    Windows(#[from] WindowsError),

    #[error("TOML serialization error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("TOML deserialization error: {0}")]
    TomlDe(#[from] toml::de::Error),

    #[error("Zstd compression error: {0}")]
    Zstd(String),

    #[error("Argon2 error: {0}")]
    Argon2(String),

    #[error("Background task error: {0}")]
    Join(#[from] tokio::task::JoinError),

    #[error("Rkyv error: {0}")]
    Rkyv(String),

    #[error("Bincode error: {0}")]
    Bincode(#[from] bincode::Error),

    #[error("Migration error: {0}")]
    Migration(String),

    #[error("Config not found")]
    ConfigNotFound,

    #[error("Invalid config version: {0}")]
    InvalidConfigVersion(u32),

    #[error("DPAPI error: {0}")]
    Dpapi(String),

    #[error("PIN verification failed")]
    PinVerificationFailed,

    #[error("Filter cache error: {0}")]
    FilterCache(String),
}

/// Result type alias for storage operations.
pub type StorageResult<T> = Result<T, StorageError>;
