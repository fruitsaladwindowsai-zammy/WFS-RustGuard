#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![warn(rustdoc::broken_intra_doc_links)]

//! Adblock filtering engine with extended CSS, scriptlets, and HTML rules.
//!
//! This crate provides:
//! - AdGuard-compatible filter rule parsing (adblock-rust)
//! - Extended CSS selector support (elemhide, :style, :remove, etc.)
//! - Scriptlet injection (AdGuard scriptlets, uBO scriptlets)
//! - HTML rule rewriting (lol_html streaming)
//! - Diff-based filter list updates
//! - Compiled rules caching (rkyv/memmap2)

pub mod compiler;
pub mod cosmetic;
pub mod diff_updater;
pub mod engine;
pub mod error;
pub mod html_rewriter;
pub mod network;
pub mod parser;
pub mod scriptlets;

pub use compiler::*;
pub use cosmetic::*;
pub use diff_updater::*;
pub use engine::*;
pub use error::*;
pub use html_rewriter::*;
pub use network::*;
pub use parser::*;
pub use scriptlets::*;
