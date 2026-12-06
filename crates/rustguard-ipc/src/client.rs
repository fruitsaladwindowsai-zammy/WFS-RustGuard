use crate::error::{IpcError, IpcResult};
use crate::framing::{decode_message, encode_message, MAX_FRAME_SIZE};
use crate::protocol::{
    IpcErrorCode, IpcRequest, IpcResponse, ResponseData, TelemetryStreamMessage,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use tokio::time::timeout;
use tracing::{debug, info};

/// IPC Client for connecting to the RustGuard service.
pub struct IpcClient {
    pipe_name: String,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_reconnect_attempts: u32,
    reconnect_delay: Duration,
}

impl IpcClient {
    /// Create a new IPC client with default settings.
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self {
            pipe_name: pipe_name.into(),
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(30),
            max_reconnect_attempts: 10,
            reconnect_delay: Duration::from_millis(250),
        }
    }

    /// Set connection timeout.
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Set request timeout.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Set maximum reconnect attempts.
    pub fn with_max_reconnect_attempts(mut self, attempts: u32) -> Self {
        self.max_reconnect_attempts = attempts;
        self
    }

    /// Connect to the service with retry logic.
    pub async fn connect_with_retry(&self) -> IpcResult<ConnectedClient> {
        let mut last_error = None;

        for attempt in 1..=self.max_reconnect_attempts {
            match timeout(self.connect_timeout, self.connect_once()).await {
                Ok(Ok(client)) => {
                    info!("Connected to RustGuard service on attempt {}", attempt);
                    return Ok(client);
                }
                Ok(Err(e)) => {
                    last_error = Some(e);
                }
                Err(_) => {
                    last_error = Some(IpcError::Timeout);
                }
            }

            if attempt < self.max_reconnect_attempts {
                debug!(
                    "Connection attempt {} failed, retrying in {:?}...",
                    attempt, self.reconnect_delay
                );
                tokio::time::sleep(self.reconnect_delay).await;
            }
        }

        Err(last_error.unwrap_or_else(|| {
            IpcError::ServiceUnavailable("Max reconnect attempts reached".to_string())
        }))
    }

    /// Connect once without retries.
    pub async fn connect_once(&self) -> IpcResult<ConnectedClient> {
        let pipe = ClientOptions::new().open(&self.pipe_name)?;
        Ok(ConnectedClient {
            pipe,
            request_timeout: self.request_timeout,
        })
    }
}

/// Connected IPC client for sending requests and receiving responses.
pub struct ConnectedClient {
    pipe: NamedPipeClient,
    request_timeout: Duration,
}

impl ConnectedClient {
    /// Send a request and wait for a response.
    pub async fn request(&mut self, request: IpcRequest) -> IpcResult<IpcResponse> {
        let encoded = encode_message(&request)?;
        write_async_frame(&mut self.pipe, &encoded).await?;

        let response_fut = async {
            let mut header = [0u8; 4];
            self.pipe.read_exact(&mut header).await?;

            let frame_len = u32::from_le_bytes(header) as usize;
            if frame_len > MAX_FRAME_SIZE {
                return Err(IpcError::FrameTooLarge(frame_len));
            }

            let mut buf = vec![0u8; frame_len];
            self.pipe.read_exact(&mut buf).await?;

            let response: IpcResponse = decode_message(&buf)?;
            Ok(response)
        };

        match timeout(self.request_timeout, response_fut).await {
            Ok(result) => result,
            Err(_) => Err(IpcError::Timeout),
        }
    }

    /// Subscribe to the live telemetry stream (consumes this client connection).
    pub async fn subscribe_telemetry(
        mut self,
        since_sequence: Option<u64>,
    ) -> IpcResult<TelemetryStream> {
        let request = IpcRequest::SubscribeTelemetry { since_sequence };
        let encoded = encode_message(&request)?;
        write_async_frame(&mut self.pipe, &encoded).await?;

        let mut header = [0u8; 4];
        self.pipe.read_exact(&mut header).await?;
        let frame_len = u32::from_le_bytes(header) as usize;
        if frame_len > MAX_FRAME_SIZE {
            return Err(IpcError::FrameTooLarge(frame_len));
        }

        let mut buf = vec![0u8; frame_len];
        self.pipe.read_exact(&mut buf).await?;
        let response: IpcResponse = decode_message(&buf)?;

        match response {
            IpcResponse::Ok { .. } => Ok(TelemetryStream {
                pipe: tokio::io::split(self.pipe).0,
            }),
            IpcResponse::Err { code, message } => Err(map_err(code, message)),
        }
    }

    /// Close the connection.
    pub async fn close(mut self) -> IpcResult<()> {
        self.pipe.shutdown().await?;
        Ok(())
    }

    /// Get service status.
    pub async fn get_status(&mut self) -> IpcResult<crate::protocol::ServiceStatus> {
        match self.request(IpcRequest::GetStatus).await? {
            IpcResponse::Ok {
                data: ResponseData::Status(s),
            } => Ok(s),
            IpcResponse::Ok { .. } => {
                Err(IpcError::InvalidInput("Unexpected response".to_string()))
            }
            IpcResponse::Err { code, message } => Err(map_err(code, message)),
        }
    }

    /// Get configuration.
    pub async fn get_config(&mut self) -> IpcResult<rustguard_core::config::RootConfig> {
        match self.request(IpcRequest::GetConfig).await? {
            IpcResponse::Ok {
                data: ResponseData::Config(c),
            } => Ok(c),
            IpcResponse::Ok { .. } => {
                Err(IpcError::InvalidInput("Unexpected response".to_string()))
            }
            IpcResponse::Err { code, message } => Err(map_err(code, message)),
        }
    }

    /// Get protection state.
    pub async fn get_protection_state(
        &mut self,
    ) -> IpcResult<rustguard_core::flow::ProtectionState> {
        match self.request(IpcRequest::GetProtectionState).await? {
            IpcResponse::Ok {
                data: ResponseData::ProtectionState(s),
            } => Ok(s),
            IpcResponse::Ok { .. } => {
                Err(IpcError::InvalidInput("Unexpected response".to_string()))
            }
            IpcResponse::Err { code, message } => Err(map_err(code, message)),
        }
    }

    /// Set protection state.
    pub async fn set_protection_state(
        &mut self,
        state: rustguard_core::flow::ProtectionState,
    ) -> IpcResult<()> {
        match self
            .request(IpcRequest::SetProtectionState { state })
            .await?
        {
            IpcResponse::Ok { .. } => Ok(()),
            IpcResponse::Err { code, message } => Err(map_err(code, message)),
        }
    }

    /// Pause protection.
    pub async fn pause_protection(
        &mut self,
        until: Option<chrono::DateTime<chrono::Utc>>,
    ) -> IpcResult<()> {
        match self.request(IpcRequest::PauseProtection { until }).await? {
            IpcResponse::Ok { .. } => Ok(()),
            IpcResponse::Err { code, message } => Err(map_err(code, message)),
        }
    }

    /// Resume protection.
    pub async fn resume_protection(&mut self) -> IpcResult<()> {
        match self.request(IpcRequest::ResumeProtection).await? {
            IpcResponse::Ok { .. } => Ok(()),
            IpcResponse::Err { code, message } => Err(map_err(code, message)),
        }
    }
}

/// Telemetry stream receiver.
pub struct TelemetryStream {
    pipe: tokio::io::ReadHalf<NamedPipeClient>,
}

impl TelemetryStream {
    /// Receive the next telemetry message.
    pub async fn next(&mut self) -> IpcResult<Option<TelemetryStreamMessage>> {
        let mut header = [0u8; 4];

        match self.pipe.read_exact(&mut header).await {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => return Ok(None),
            Err(e) => return Err(IpcError::IoError(e)),
        }

        let frame_len = u32::from_le_bytes(header) as usize;
        if frame_len > MAX_FRAME_SIZE {
            return Err(IpcError::FrameTooLarge(frame_len));
        }

        let mut buf = vec![0u8; frame_len];
        self.pipe.read_exact(&mut buf).await?;

        let message: TelemetryStreamMessage = decode_message(&buf)?;
        Ok(Some(message))
    }
}

fn map_err(code: IpcErrorCode, message: String) -> IpcError {
    match code {
        IpcErrorCode::InternalError => IpcError::Internal(message),
        IpcErrorCode::NotFound => IpcError::NotFound(message),
        IpcErrorCode::InvalidInput => IpcError::InvalidInput(message),
        IpcErrorCode::PermissionDenied => IpcError::PermissionDenied(message),
        IpcErrorCode::ServiceUnavailable => IpcError::ServiceUnavailable(message),
        IpcErrorCode::ConfigError => IpcError::ConfigError(message),
        IpcErrorCode::CertError => IpcError::CertError(message),
        IpcErrorCode::DnsError => IpcError::DnsError(message),
        IpcErrorCode::FilterError => IpcError::FilterError(message),
        IpcErrorCode::FirewallError => IpcError::FirewallError(message),
        IpcErrorCode::IoError => IpcError::Internal(message),
        IpcErrorCode::Timeout => IpcError::Timeout,
        IpcErrorCode::InvalidState => IpcError::InvalidState(message),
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
