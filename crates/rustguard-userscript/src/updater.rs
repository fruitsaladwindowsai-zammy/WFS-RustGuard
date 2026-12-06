use crate::error::{UserscriptError, UserscriptResult};
use crate::runtime::UserscriptManager;
use reqwest::Client;
use std::time::Duration;
use tracing::info;

/// Auto-updater for installed userscripts with `@updateURL` / `@downloadURL`.
pub struct UserscriptUpdater {
    client: Client,
}

impl UserscriptUpdater {
    /// Create a new userscript updater.
    pub fn new() -> UserscriptResult<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| UserscriptError::Updater(e.to_string()))?;
        Ok(Self { client })
    }

    /// Check and apply updates for all installed scripts that specify a download/update URL.
    pub async fn update_all(&self, manager: &UserscriptManager) -> usize {
        let mut updated = 0;
        for script in manager.list() {
            let Some(url) = script
                .metadata
                .download_url
                .as_ref()
                .or(script.metadata.update_url.as_ref())
            else {
                continue;
            };
            if let Ok(resp) = self.client.get(url).send().await {
                if resp.status().is_success() {
                    if let Ok(body) = resp.text().await {
                        if let Ok(new_meta) = manager.install_source(&body, script.enabled) {
                            if new_meta.version != script.metadata.version {
                                info!(
                                    "Updated userscript '{}' {} -> {}",
                                    new_meta.name, script.metadata.version, new_meta.version
                                );
                                updated += 1;
                            }
                        }
                    }
                }
            }
        }
        updated
    }
}
