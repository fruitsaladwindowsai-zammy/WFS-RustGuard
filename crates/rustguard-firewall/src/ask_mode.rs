use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::sync::oneshot;
use uuid::Uuid;

/// Pending interactive Ask-mode connection prompt sent to UI / Windows Toast.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AskPrompt {
    /// Unique prompt ID.
    pub prompt_id: Uuid,
    /// Executable path.
    pub app_exe: String,
    /// Friendly app name.
    pub app_name: String,
    /// Remote host or IP.
    pub remote_host: String,
    /// Remote port.
    pub remote_port: u16,
    /// Optional GeoIP country code.
    pub country_code: Option<String>,
}

/// Manages held connections awaiting interactive Allow/Block decision from UI/Toast.
pub struct AskQueue {
    pending: DashMap<Uuid, oneshot::Sender<bool>>,
    timeout: Duration,
}

impl AskQueue {
    /// Create a new Ask-mode queue with default response timeout.
    pub fn new(timeout: Duration) -> Self {
        Self {
            pending: DashMap::new(),
            timeout,
        }
    }

    /// Wait for user decision on `prompt_id` (returns `false` on timeout -> fail safe).
    pub async fn wait_for_decision(&self, prompt_id: Uuid) -> bool {
        let (tx, rx) = oneshot::channel();
        self.pending.insert(prompt_id, tx);
        let res = tokio::time::timeout(self.timeout, rx).await;
        self.pending.remove(&prompt_id);
        matches!(res, Ok(Ok(true)))
    }

    /// Resolve a pending prompt from UI/Toast action (`allow = true | false`).
    pub fn resolve(&self, prompt_id: Uuid, allow: bool) -> bool {
        if let Some((_, tx)) = self.pending.remove(&prompt_id) {
            let _ = tx.send(allow);
            true
        } else {
            false
        }
    }
}
