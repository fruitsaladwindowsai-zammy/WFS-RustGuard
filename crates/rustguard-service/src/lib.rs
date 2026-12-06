#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![warn(rustdoc::broken_intra_doc_links)]

//! Privileged Windows Service (LocalSystem) orchestrator.
//!
//! This crate provides:
//! - SCM lifecycle management (start/stop/pause/continue)
//! - Subsystem orchestration: WFP, WinDivert, DNS proxy, MITM proxy, firewall
//! - Named Pipe IPC server for unprivileged UI/CLI clients
//! - Telemetry ring buffer and event streaming
//! - Crash recovery with atomic WFP teardown
//! - Windows Hello / Argon2id lock for sensitive settings

pub mod crash_recovery;
pub mod error;
pub mod ipc_server;
pub mod orchestrator;
pub mod sensitive_lock;
pub mod service;
pub mod subsystems;
pub mod telemetry_ring;

pub use crash_recovery::*;
pub use error::*;
pub use ipc_server::*;
pub use orchestrator::*;
pub use sensitive_lock::*;
pub use service::*;
pub use subsystems::*;
pub use telemetry_ring::*;
