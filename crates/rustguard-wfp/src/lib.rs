#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![warn(rustdoc::broken_intra_doc_links)]

//! Windows Filtering Platform (WFP) integration and WinDivert packet redirection.
//!
//! This crate provides:
//! - WFP dynamic session management (providers, sublayers, filters)
//! - WinDivert packet interception and redirection
//! - Anti-loop exclusion for service self-traffic
//! - Atomic transaction-based filter updates

pub mod anti_loop;
pub mod classify;
pub mod error;
pub mod filter_builder;
pub mod wfp_session;
pub mod windivert_redirect;

pub use anti_loop::*;
pub use classify::*;
pub use error::*;
pub use filter_builder::*;
pub use wfp_session::*;
pub use windivert_redirect::*;
