use crate::error::{StorageError, StorageResult};
use rustguard_core::config::RootConfig;
use std::fs;
use std::path::{Path, PathBuf};
use tokio::task::spawn_blocking;

/// Atomic TOML configuration store with filesystem-level atomicity.
pub struct ConfigStore {
    config_path: PathBuf,
}

impl ConfigStore {
    /// Create a new config store at the given path.
    pub fn new(config_path: PathBuf) -> Self {
        Self { config_path }
    }

    /// Load configuration from disk.
    pub async fn load(&self) -> StorageResult<RootConfig> {
        let path = self.config_path.clone();
        spawn_blocking(move || {
            if !path.exists() {
                return Err(StorageError::ConfigNotFound);
            }

            let content = fs::read_to_string(&path)?;
            let config: RootConfig = toml::from_str(&content)?;
            Ok(config)
        })
        .await?
    }

    /// Save configuration atomically to disk.
    /// Writes to a temporary file in the same directory, then atomically renames.
    pub async fn save(&self, config: &RootConfig) -> StorageResult<()> {
        let path = self.config_path.clone();
        let config = config.clone();

        spawn_blocking(move || {
            // Serialize to TOML
            let content = toml::to_string_pretty(&config)?;

            // Write to temporary file in same directory (for atomic rename)
            let tmp_path = path.with_extension("toml.tmp");
            fs::write(&tmp_path, content)?;

            // Ensure data is flushed to disk
            let file = fs::File::options().write(true).open(&tmp_path)?;
            file.sync_all()?;

            // Atomic rename
            fs::rename(&tmp_path, &path)?;

            Ok(())
        })
        .await?
    }

    /// Get the config file path.
    pub fn path(&self) -> &Path {
        &self.config_path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustguard_core::config::RootConfig;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_config_store_save_load() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let store = ConfigStore::new(config_path);

        let config = RootConfig::default();
        store.save(&config).await.unwrap();

        let loaded = store.load().await.unwrap();
        assert_eq!(loaded.version, config.version);
        assert_eq!(loaded.active_profile, config.active_profile);
    }

    #[tokio::test]
    async fn test_config_store_atomic_save() {
        let dir = tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let store = ConfigStore::new(config_path.clone());

        let config = RootConfig::default();
        store.save(&config).await.unwrap();

        // Verify file exists and is valid TOML
        let content = fs::read_to_string(&config_path).unwrap();
        let _parsed: RootConfig = toml::from_str(&content).unwrap();

        // Verify no temp file left behind
        let tmp_path = config_path.with_extension("toml.tmp");
        assert!(!tmp_path.exists());
    }
}
