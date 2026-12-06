#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![warn(rustdoc::broken_intra_doc_links)]

//! Named Pipe IPC transport, framing, SDDL ACLs, and RPC protocol for RustGuard.

pub mod client;
pub mod error;
pub mod framing;
pub mod protocol;
pub mod sddl;
pub mod server;

pub use client::*;
pub use error::*;
pub use framing::*;
pub use protocol::*;
pub use sddl::*;
pub use server::*;
