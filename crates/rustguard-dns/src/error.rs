use rustguard_core::error::CoreError;
use std::io;
use thiserror::Error;

/// DNS-specific errors.
#[derive(Debug, Error)]
pub enum DnsError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("Hickory protocol error: {0}")]
    HickoryProto(#[from] hickory_proto::error::ProtoError),

    #[error("Hickory resolver error: {0}")]
    HickoryResolver(#[from] hickory_resolver::error::ResolveError),

    #[error("DNS server error: {0}")]
    Server(String),

    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Upstream DNS error: {0}")]
    Upstream(String),

    #[error("Cache error: {0}")]
    Cache(String),

    #[error("Filter error: {0}")]
    Filter(String),

    #[error("Split-DNS error: {0}")]
    SplitDns(String),

    #[error("SafeSearch error: {0}")]
    SafeSearch(String),

    #[error("Anti-bypass error: {0}")]
    AntiBypass(String),

    #[error("Core error: {0}")]
    Core(#[from] CoreError),

    #[error("Invalid domain name: {0}")]
    InvalidDomain(String),

    #[error("Unsupported query type: {0}")]
    UnsupportedQueryType(u16),

    #[error("DNSCrypt error: {0}")]
    Dnscrypt(String),

    #[error("DoH error: {0}")]
    Doh(String),

    #[error("DoT error: {0}")]
    Dot(String),

    #[error("DoQ error: {0}")]
    Doq(String),
}

/// Result type alias for DNS operations.
pub type DnsResult<T> = Result<T, DnsError>;
