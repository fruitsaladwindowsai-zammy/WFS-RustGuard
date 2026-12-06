use crate::error::{IpcError, IpcResult};
use crate::framing::{decode_message, encode_message, MAX_FRAME_SIZE};
use crate::protocol::{IpcRequest, IpcResponse, ResponseData, TelemetryStreamMessage};
use crate::sddl::build_pipe_security_descriptor;
use bytes::BytesMut;
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::{mpsc, RwLock};
use tokio::task::JoinHandle;
use tracing::{debug, error, info};

/// Handler trait for processing IPC requests.
pub trait IpcHandler: Send + Sync + 'static {
    /// Handle an incoming request and return a response.
    fn handle_request(&self, request: IpcRequest) -> impl Future<Output = IpcResponse> + Send;

    /// Called when a new client connects.
    fn on_client_connect(&self, client_id: u64) -> impl Future<Output = IpcResult<()>> + Send {
        let _ = client_id;
        async { Ok(()) }
    }

    /// Called when a client disconnects.
    fn on_client_disconnect(&self, client_id: u64) -> impl Future<Output = IpcResult<()>> + Send {
        let _ = client_id;
        async { Ok(()) }
    }
}

/// IPC Server for Windows Named Pipe communication with SDDL security.
pub struct IpcServer<H: IpcHandler> {
    pipe_name: String,
    handler: Arc<H>,
    clients: Arc<RwLock<HashMap<u64, ClientHandle>>>,
    next_client_id: Arc<AtomicU64>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    server_handle: Option<JoinHandle<()>>,
}

struct ClientHandle {
    telemetry_tx: Option<mpsc::Sender<TelemetryStreamMessage>>,
    task_handle: JoinHandle<()>,
}

impl<H: IpcHandler> IpcServer<H> {
    /// Create a new IPC server with the given handler.
    pub fn new(pipe_name: impl Into<String>, handler: H) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            handler: Arc::new(handler),
            clients: Arc::new(RwLock::new(HashMap::new())),
            next_client_id: Arc::new(AtomicU64::new(1)),
            shutdown_tx: None,
            server_handle: None,
        }
    }

    /// Start the server and listen for connections.
    pub async fn start(&mut self) -> IpcResult<()> {
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
        self.shutdown_tx = Some(shutdown_tx);

        let pipe_name = self.pipe_name.clone();
        let handler = self.handler.clone();
        let clients = self.clients.clone();
        let next_client_id = self.next_client_id.clone();

        // Bind first instance synchronously to catch permission/name errors early.
        let initial_server = Self::create_pipe_instance(&pipe_name, true)?;

        let handle = tokio::spawn(async move {
            info!("IPC server listening on {}", pipe_name);
            let mut next_pipe = Some(initial_server);

            loop {
                let server = match next_pipe.take() {
                    Some(p) => p,
                    None => match Self::create_pipe_instance(&pipe_name, false) {
                        Ok(p) => p,
                        Err(e) => {
                            error!("Failed to create pipe instance: {}", e);
                            tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
                            continue;
                        }
                    },
                };

                tokio::select! {
                    _ = &mut shutdown_rx => {
                        info!("IPC server shutdown requested");
                        break;
                    }
                    res = server.connect() => {
                        match res {
                            Ok(()) => {
                                // Pre-create next pipe instance immediately so no client misses accept.
                                next_pipe = Self::create_pipe_instance(&pipe_name, false).ok();
                                Self::spawn_client(server, &handler, &clients, &next_client_id).await;
                            }
                            Err(e) => {
                                error!("Named pipe connect error: {}", e);
                                tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }

            let mut clients_guard = clients.write().await;
            for (_, client) in clients_guard.drain() {
                client.task_handle.abort();
            }
            info!("IPC server stopped");
        });

        self.server_handle = Some(handle);
        Ok(())
    }

    fn create_pipe_instance(pipe_name: &str, first: bool) -> IpcResult<NamedPipeServer> {
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first).reject_remote_clients(true);

        if let Ok(sd) = build_pipe_security_descriptor() {
            let mut attrs = sd.security_attributes();
            let ptr = (&mut attrs as *mut windows::Win32::Security::SECURITY_ATTRIBUTES)
                as *mut std::ffi::c_void;
            // Safety: `attrs` points to valid `sd` for the duration of `create_with_security_attributes_raw`.
            let server = unsafe { opts.create_with_security_attributes_raw(pipe_name, ptr)? };
            Ok(server)
        } else {
            Ok(opts.create(pipe_name)?)
        }
    }

    async fn spawn_client(
        pipe: NamedPipeServer,
        handler: &Arc<H>,
        clients: &Arc<RwLock<HashMap<u64, ClientHandle>>>,
        next_client_id: &Arc<AtomicU64>,
    ) {
        let client_id = next_client_id.fetch_add(1, Ordering::Relaxed);
        let _ = handler.on_client_connect(client_id).await;

        let handler_c = handler.clone();
        let clients_c = clients.clone();

        let task_handle = tokio::spawn(async move {
            if let Err(e) = Self::handle_client(client_id, pipe, handler_c, clients_c).await {
                debug!("Client {} ended: {}", client_id, e);
            }
        });

        let mut guard = clients.write().await;
        guard.insert(
            client_id,
            ClientHandle {
                telemetry_tx: None,
                task_handle,
            },
        );
    }

    async fn handle_client(
        client_id: u64,
        mut pipe: NamedPipeServer,
        handler: Arc<H>,
        clients: Arc<RwLock<HashMap<u64, ClientHandle>>>,
    ) -> IpcResult<()> {
        let mut read_buf = BytesMut::with_capacity(8192);

        loop {
            let mut header = [0u8; 4];
            match pipe.read_exact(&mut header).await {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => break,
                Err(e) => return Err(IpcError::IoError(e)),
            }

            let frame_len = u32::from_le_bytes(header) as usize;
            if frame_len > MAX_FRAME_SIZE {
                return Err(IpcError::FrameTooLarge(frame_len));
            }

            read_buf.resize(frame_len, 0);
            pipe.read_exact(&mut read_buf).await?;

            let request: IpcRequest = decode_message(&read_buf)?;

            if let IpcRequest::SubscribeTelemetry { .. } = &request {
                let (tx, mut rx) = mpsc::channel::<TelemetryStreamMessage>(256);
                {
                    let mut guard = clients.write().await;
                    if let Some(c) = guard.get_mut(&client_id) {
                        c.telemetry_tx = Some(tx);
                    }
                }

                let ack = IpcResponse::Ok {
                    data: ResponseData::Unit,
                };
                write_async_frame(&mut pipe, &encode_message(&ack)?).await?;

                while let Some(msg) = rx.recv().await {
                    let encoded = encode_message(&msg)?;
                    if write_async_frame(&mut pipe, &encoded).await.is_err() {
                        break;
                    }
                }
                break;
            }

            let response = handler.handle_request(request).await;
            let encoded = encode_message(&response)?;
            if write_async_frame(&mut pipe, &encoded).await.is_err() {
                break;
            }
        }

        let _ = handler.on_client_disconnect(client_id).await;
        clients.write().await.remove(&client_id);
        Ok(())
    }

    /// Broadcast a telemetry message to all subscribed clients (coalesced/non-blocking).
    pub async fn broadcast_telemetry(&self, message: TelemetryStreamMessage) {
        let guard = self.clients.read().await;
        for client in guard.values() {
            if let Some(tx) = &client.telemetry_tx {
                let _ = tx.try_send(message.clone());
            }
        }
    }

    /// Get the number of connected clients.
    pub async fn client_count(&self) -> usize {
        self.clients.read().await.len()
    }

    /// Shutdown the server gracefully.
    pub async fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.server_handle.take() {
            let _ = handle.await;
        }
    }
}

async fn write_async_frame<W: AsyncWriteExt + Unpin>(writer: &mut W, data: &[u8]) -> IpcResult<()> {
    if data.len() > MAX_FRAME_SIZE {
        return Err(IpcError::FrameTooLarge(data.len()));
    }
    let len = data.len() as u32;
    writer.write_all(&len.to_le_bytes()).await?;
    writer.write_all(data).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::IpcClient;
    use crate::protocol::{ServiceStatus, VersionInfo};
    use rustguard_core::flow::ProtectionState;

    struct DummyHandler;

    impl IpcHandler for DummyHandler {
        async fn handle_request(&self, request: IpcRequest) -> IpcResponse {
            match request {
                IpcRequest::GetStatus => IpcResponse::Ok {
                    data: ResponseData::Status(ServiceStatus {
                        running: true,
                        uptime_secs: 42,
                        protection_state: ProtectionState::Active,
                        active_profile: "default".to_string(),
                        version: "0.1.0".to_string(),
                        pid: std::process::id(),
                        memory_rss_mb: 18,
                        active_flows: 0,
                        dns_cache_size: 0,
                        cert_cache_size: 0,
                    }),
                },
                IpcRequest::GetVersion => IpcResponse::Ok {
                    data: ResponseData::Version(VersionInfo {
                        version: "0.1.0".to_string(),
                        git_hash: None,
                        build_date: "2026-12-06".to_string(),
                        rust_version: "1.100".to_string(),
                        target: "x86_64-pc-windows".to_string(),
                    }),
                },
                _ => IpcResponse::Ok {
                    data: ResponseData::Unit,
                },
            }
        }
    }

    #[tokio::test]
    async fn test_named_pipe_roundtrip() {
        let pipe_name = format!(r"\\.\pipe\rustguard-ipc-test-{}", uuid::Uuid::new_v4());
        let mut server = IpcServer::new(pipe_name.clone(), DummyHandler);
        server.start().await.expect("start server");

        let client_cfg = IpcClient::new(pipe_name);
        let mut client = client_cfg.connect_with_retry().await.expect("connect");
        let status = client.get_status().await.expect("get_status");
        assert!(status.running);
        assert_eq!(status.uptime_secs, 42);

        client.close().await.expect("close");
        server.shutdown().await;
    }
}
