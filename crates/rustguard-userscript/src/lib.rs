#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![warn(rustdoc::broken_intra_doc_links)]

//! Userscript and Userstyle engine with Wasm runtime.
//!
//! This crate provides:
//! - Userscript (==UserScript==) metadata parsing (@match, @grant, etc.)
//! - Userstyle (==UserStyle==) parsing
//! - GM_* API polyfills (GM_xmlhttpRequest, GM_setValue, etc.)
//! - Wasmtime-based WASM execution sandbox
//! - Auto-updater for userscript catalogs
//! - Script injection via lol_html

pub mod error;
pub mod injector;
pub mod metadata;
pub mod parser;
pub mod polyfills;
pub mod runtime;
pub mod updater;

pub use error::*;
pub use injector::*;
pub use metadata::*;
pub use parser::*;
pub use polyfills::*;
pub use runtime::*;
pub use updater::*;
