#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![warn(rustdoc::broken_intra_doc_links)]

//! Encrypted DNS proxy with DoH, DoT, DoQ, and DNSCrypt support.
//!
//! This crate provides:
//! - Local DNS proxy server (port 53) with upstream encrypted DNS
//! - AdGuard DNS filtering rules support
//! - Split-DNS for corporate/VPN domains
//! - SafeSearch enforcement
//! - DNS cache with TTL management
//! - Anti-bypass protection via WFP

pub mod anti_bypass;
pub mod cache;
pub mod config;
pub mod error;
pub mod filter;
pub mod safesearch;
pub mod server;
pub mod split_dns;
pub mod upstream;

pub use anti_bypass::*;
pub use cache::*;
pub use config::*;
pub use error::*;
pub use filter::*;
pub use safesearch::*;
pub use server::*;
pub use split_dns::*;
pub use upstream::*;
