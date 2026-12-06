#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![warn(rustdoc::broken_intra_doc_links)]

//! WFP rule compiler and runtime enforcement for firewall policies.
//!
//! This crate provides:
//! - Per-application WFP rule compilation from high-level policies
//! - Application discovery (PE metadata, icons, signatures)
//! - Ask-mode prompt handling via IPC to UI
//! - GeoIP/ASN-based rules
//! - Firewall telemetry profiles
//! - Real-time rule updates via ArcSwap hot-swap

pub mod app_discovery;
pub mod ask_mode;
pub mod engine;
pub mod error;
pub mod geoip;
pub mod rule_compiler;
pub mod telemetry;

pub use app_discovery::*;
pub use ask_mode::*;
pub use engine::*;
pub use error::*;
pub use geoip::*;
pub use rule_compiler::*;
pub use telemetry::*;
