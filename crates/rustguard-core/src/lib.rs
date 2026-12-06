#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![warn(rustdoc::broken_intra_doc_links)]

//! Core domain models, configuration schema, telemetry events, and error types for RustGuard.

pub mod config;
pub mod error;
pub mod flow;
pub mod profile;
pub mod rule;
pub mod telemetry;

pub use config::*;
pub use error::*;
pub use flow::*;
pub use profile::*;
pub use rule::*;
pub use telemetry::*;
