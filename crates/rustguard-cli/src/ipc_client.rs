use crate::error::CliResult;
use rustguard_ipc::client::{ConnectedClient, IpcClient};
use rustguard_ipc::sddl::DEFAULT_PIPE_NAME;
use std::time::Duration;

/// Connect to the running `rustguard-service` over Named Pipes.
pub async fn connect_service() -> CliResult<ConnectedClient> {
    let client = IpcClient::new(DEFAULT_PIPE_NAME)
        .with_max_reconnect_attempts(3)
        .with_connect_timeout(Duration::from_secs(2));
    Ok(client.connect_with_retry().await?)
}
