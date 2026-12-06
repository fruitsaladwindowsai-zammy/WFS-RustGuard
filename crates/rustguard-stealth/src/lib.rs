#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![warn(rustdoc::broken_intra_doc_links)]

//! Stealth/privacy protection engine.
//!
//! This crate provides:
//! - Query parameter stripping (UTM, tracking params)
//! - Header scrubbing (Referer, X-Forwarded-For, etc.)
//! - Cookie TTL limiting and sanitization
//! - CNAME uncloaking for tracker detection
//! - Anti-fingerprinting (canvas, font, audio, etc.)
//! - Global Privacy Control (GPC) header injection

pub mod anti_fingerprint;
pub mod cname_uncloak;
pub mod cookie_manager;
pub mod error;
pub mod gpc;
pub mod header_scrubber;
pub mod param_stripper;

pub use anti_fingerprint::*;
pub use cname_uncloak::*;
pub use cookie_manager::*;
pub use error::*;
pub use gpc::*;
pub use header_scrubber::*;
pub use param_stripper::*;
