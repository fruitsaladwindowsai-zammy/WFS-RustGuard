use crate::error::{ProxyError, ProxyResult};
use crate::splicing::write_split_client_hello;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_socks::tcp::Socks5Stream;

/// Upstream TCP/TLS connector supporting direct routing, SOCKS5 split-tunneling, and DPI ClientHello splitting.
#[derive(Clone)]
pub struct UpstreamConnector {
    tls_config: Arc<rustls::ClientConfig>,
    socks5_proxy: Option<SocketAddr>,
    dpi_split_bytes: Option<usize>,
}

impl UpstreamConnector {
    /// Create a new upstream connector.
    pub fn new(
        tls_config: Arc<rustls::ClientConfig>,
        socks5_proxy: Option<SocketAddr>,
        dpi_split_bytes: Option<usize>,
    ) -> Self {
        Self {
            tls_config,
            socks5_proxy,
            dpi_split_bytes,
        }
    }

    /// Open a raw TCP connection to `target` (directly or via configured SOCKS5 upstream proxy).
    pub async fn connect_tcp(&self, target: SocketAddr) -> ProxyResult<TcpStream> {
        if let Some(proxy_addr) = self.socks5_proxy {
            let socks = Socks5Stream::connect(proxy_addr, target)
                .await
                .map_err(|e| ProxyError::ConnectionPool(format!("SOCKS5 connect failed: {}", e)))?;
            Ok(socks.into_inner())
        } else {
            let stream = TcpStream::connect(target).await?;
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
    }

    /// Connect and perform an upstream TLS handshake for `sni`.
    pub async fn connect_tls(
        &self,
        target: SocketAddr,
        sni: &str,
    ) -> ProxyResult<TlsStream<TcpStream>> {
        let tcp = self.connect_tcp(target).await?;
        let server_name = rustls::pki_types::ServerName::try_from(sni.to_string())
            .map_err(|_| ProxyError::Mitm(format!("Invalid SNI '{}'", sni)))?;
        let connector = TlsConnector::from(self.tls_config.clone());
        let tls = connector.connect(server_name, tcp).await?;
        Ok(tls)
    }

    /// Forward raw bytes on a bypassed socket, optionally splitting the first ClientHello for DPI evasion.
    pub async fn forward_initial_bytes(
        &self,
        upstream: &mut TcpStream,
        initial_bytes: &[u8],
    ) -> ProxyResult<()> {
        if let Some(split) = self.dpi_split_bytes {
            write_split_client_hello(upstream, initial_bytes, split).await
        } else {
            use tokio::io::AsyncWriteExt;
            upstream.write_all(initial_bytes).await?;
            Ok(())
        }
    }
}
