#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![warn(rustdoc::broken_intra_doc_links)]

//! Companion CLI (rustguardctl) for headless control and diagnostics.
//!
//! This crate provides:
//! - Service control (start/stop/restart/status)
//! - Configuration management (get/set/export/import)
//! - Certificate management (install/export/trust/verify)
//! - DNS diagnostics (benchmark, flush, test)
//! - Firewall diagnostics (rules, test-connection)
//! - Filter list management (update, compile, verify)
//! - Log export and telemetry queries
//! - Shell completion generation

pub mod cert;
pub mod commands;
pub mod completions;
pub mod diagnostics;
pub mod error;
pub mod ipc_client;
pub mod output;

pub use cert::*;
pub use commands::*;
pub use completions::*;
pub use diagnostics::*;
pub use error::*;
pub use ipc_client::*;
pub use output::*;
