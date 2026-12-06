#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![warn(rustdoc::broken_intra_doc_links)]

//! Local HTTPS MITM proxy with streaming HTML rewriting.
//!
//! This crate provides:
//! - tokio-rustls based TLS termination
//! - rcgen for on-the-fly leaf certificate generation
//! - Root CA management (DPAPI-protected private key)
//! - hyper HTTP/1.1 and HTTP/2 proxy
//! - lol_html streaming HTML/CSS/JS rewriting
//! - DPI ClientHello splitting (QUIC downgrade)
//! - Certificate pinning bypass learner
//! - Connection pooling and zero-copy splicing

pub mod bypass_learner;
pub mod ca;
pub mod connection_pool;
pub mod error;
pub mod html_rewriter;
pub mod mitm;
pub mod proxy;
pub mod splicing;
pub mod tls;

pub use bypass_learner::*;
pub use ca::*;
pub use connection_pool::*;
pub use error::*;
pub use html_rewriter::*;
pub use mitm::*;
pub use proxy::*;
pub use splicing::*;
pub use tls::*;
