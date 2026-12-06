#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![warn(rustdoc::broken_intra_doc_links)]

//! Storage layer for RustGuard: SQLite WAL, atomic TOML config, DPAPI secrets, and filter cache.

pub mod config_store;
pub mod dpapi;
pub mod error;
pub mod filter_cache;
pub mod migrations;
pub mod sqlite;

pub use config_store::*;
pub use dpapi::*;
pub use error::*;
pub use filter_cache::*;
pub use migrations::*;
pub use sqlite::*;
