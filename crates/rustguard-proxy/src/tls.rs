use crate::ca::RootCaManager;
use crate::error::ProxyResult;
use rustls::ServerConfig;
use std::io::Cursor;
use std::sync::Arc;
use tokio::net::TcpStream;

/// Result of non-destructively peeking a TLS `ClientHello` before deciding MITM vs pass-through splice.
#[derive(Debug, Clone, Default)]
pub struct PeekedClientHello {
    /// Extracted SNI hostname (if present).
    pub sni: Option<String>,
    /// Offered ALPN protocols.
    pub alpn: Vec<Vec<u8>>,
}

/// Non-destructively peek SNI & ALPN from an incoming TLS `TcpStream` using `TcpStream::peek`.
pub async fn peek_client_hello(stream: &TcpStream) -> ProxyResult<PeekedClientHello> {
    let mut buf = vec![0u8; 4096];
    let n = stream.peek(&mut buf).await?;
    if n == 0 {
        return Ok(PeekedClientHello::default());
    }

    let mut acceptor = rustls::server::Acceptor::default();
    let mut cursor = Cursor::new(&buf[..n]);
    let _ = acceptor.read_tls(&mut cursor);
    match acceptor.accept() {
        Ok(Some(accepted)) => {
            let hello = accepted.client_hello();
            let sni = hello.server_name().map(|s| s.to_ascii_lowercase());
            let alpn = hello
                .alpn()
                .map(|it| it.map(|a| a.to_vec()).collect())
                .unwrap_or_default();
            Ok(PeekedClientHello { sni, alpn })
        }
        _ => Ok(PeekedClientHello::default()),
    }
}

/// Build a `rustls::ServerConfig` for a single SNI leaf certificate, matching client ALPN.
pub fn build_leaf_server_config(
    ca: &RootCaManager,
    host: &str,
    client_alpn: &[Vec<u8>],
) -> ProxyResult<Arc<ServerConfig>> {
    let leaf = ca.leaf_for_host(host)?;
    let key = RootCaManager::private_key_from_der(&leaf.key_der);
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(leaf.chain, key)?;

    if client_alpn.iter().any(|a| a.as_slice() == b"h2") {
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    } else {
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    }

    Ok(Arc::new(cfg))
}
