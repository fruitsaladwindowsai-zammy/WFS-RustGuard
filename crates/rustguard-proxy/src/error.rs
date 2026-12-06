use rustguard_core::error::CoreError;
use std::io;
use thiserror::Error;

/// Proxy/MITM errors.
#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),

    #[error("Certificate generation error: {0}")]
    CertGen(#[from] rcgen::Error),

    #[error("Hyper error: {0}")]
    Hyper(#[from] hyper::Error),

    #[error("HTTP error: {0}")]
    Http(#[from] http::Error),

    #[error("lol_html error: {0}")]
    LolHtml(#[from] lol_html::errors::RewritingError),

    #[error("CA error: {0}")]
    Ca(String),

    #[error("MITM error: {0}")]
    Mitm(String),

    #[error("HTML rewriting error: {0}")]
    HtmlRewrite(String),

    #[error("Bypass learner error: {0}")]
    BypassLearner(String),

    #[error("Connection pool error: {0}")]
    ConnectionPool(String),

    #[error("Splicing error: {0}")]
    Splicing(String),

    #[error("Core error: {0}")]
    Core(#[from] CoreError),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Certificate pinning detected: {0}")]
    CertPinning(String),
}

/// Result type alias for proxy operations.
pub type ProxyResult<T> = Result<T, ProxyError>;
