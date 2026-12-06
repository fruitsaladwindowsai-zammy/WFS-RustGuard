use crate::error::{StorageError, StorageResult};
use crate::sqlite::SqlitePool;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use tracing::debug;

/// Serialized filter snapshot metadata & payload stored with zstd compression.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedFilterSnapshot {
    /// Snapshot format version.
    pub version: u32,
    /// Source identifier / URL.
    pub source_url: String,
    /// HTTP ETag from last successful sync.
    pub etag: Option<String>,
    /// Last-Modified header value.
    pub last_modified: Option<String>,
    /// BLAKE3 hex digest of uncompressed payload.
    pub source_hash: String,
    /// Number of parsed/compiled rules.
    pub rule_count: usize,
    /// UTC timestamp when compiled.
    pub compiled_at: chrono::DateTime<chrono::Utc>,
    /// Raw serialized filter engine bytes (e.g. `adblock` serialized engine + metadata).
    pub payload: Vec<u8>,
}

/// Persistent SQLite + zstd-compressed disk snapshot cache for compiled filter engines.
#[derive(Clone)]
pub struct FilterCache {
    pool: SqlitePool,
    cache_dir: PathBuf,
}

impl FilterCache {
    /// Create a new filter cache backed by SQLite metadata and zstd snapshot files.
    pub fn new(pool: SqlitePool, cache_dir: impl AsRef<Path>) -> StorageResult<Self> {
        let dir = cache_dir.as_ref().to_path_buf();
        if !dir.exists() {
            fs::create_dir_all(&dir)?;
        }
        Ok(Self {
            pool,
            cache_dir: dir,
        })
    }

    /// Compress and save a snapshot atomically, preserving `*.prev.bin.zst` for instant rollback.
    pub async fn save_snapshot(
        &self,
        key: &str,
        snapshot: &CachedFilterSnapshot,
    ) -> StorageResult<()> {
        let raw = postcard::to_allocvec(snapshot)
            .map_err(|e| StorageError::FilterCache(format!("Serialize snapshot failed: {}", e)))?;
        let compressed = zstd::stream::encode_all(raw.as_slice(), 3)
            .map_err(|e| StorageError::Zstd(e.to_string()))?;

        let safe_key = sanitize_key(key);
        let active_path = self.cache_dir.join(format!("{}.bin.zst", safe_key));
        let prev_path = self.cache_dir.join(format!("{}.prev.bin.zst", safe_key));
        let tmp_path = self.cache_dir.join(format!("{}.tmp.bin.zst", safe_key));

        let compressed_disk = compressed.clone();
        tokio::task::spawn_blocking(move || -> StorageResult<()> {
            fs::write(&tmp_path, &compressed_disk)?;
            if active_path.exists() {
                let _ = fs::copy(&active_path, &prev_path);
            }
            fs::rename(&tmp_path, &active_path)?;
            Ok(())
        })
        .await
        .map_err(|e| StorageError::FilterCache(e.to_string()))??;

        let source_url = snapshot.source_url.clone();
        let source_hash = snapshot.source_hash.clone();
        let rule_count = snapshot.rule_count as i64;
        let compiled_at = snapshot.compiled_at.to_rfc3339();
        let expires_at = (snapshot.compiled_at + chrono::Duration::days(7)).to_rfc3339();

        self.pool
            .transaction(move |tx| {
                tx.execute(
                    "INSERT INTO filter_rules_cache (source_url, source_hash, rules_data, compiled_at, expires_at, rule_count)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(source_url) DO UPDATE SET
                        source_hash = excluded.source_hash,
                        rules_data = excluded.rules_data,
                        compiled_at = excluded.compiled_at,
                        expires_at = excluded.expires_at,
                        rule_count = excluded.rule_count",
                    rusqlite::params![source_url, source_hash, compressed, compiled_at, expires_at, rule_count],
                )?;
                Ok(())
            })
            .await?;

        debug!(
            "Saved zstd filter snapshot '{}' ({} rules)",
            key, snapshot.rule_count
        );
        Ok(())
    }

    /// Load the latest snapshot from disk (fast path) or SQLite fallback.
    pub async fn load_snapshot(&self, key: &str) -> StorageResult<Option<CachedFilterSnapshot>> {
        let safe_key = sanitize_key(key);
        let active_path = self.cache_dir.join(format!("{}.bin.zst", safe_key));
        let prev_path = self.cache_dir.join(format!("{}.prev.bin.zst", safe_key));

        let disk_res =
            tokio::task::spawn_blocking(move || -> StorageResult<Option<CachedFilterSnapshot>> {
                for path in [&active_path, &prev_path] {
                    if path.exists() {
                        if let Ok(bytes) = fs::read(path) {
                            if let Ok(raw) = zstd::stream::decode_all(bytes.as_slice()) {
                                if let Ok(snap) = postcard::from_bytes::<CachedFilterSnapshot>(&raw)
                                {
                                    return Ok(Some(snap));
                                }
                            }
                        }
                    }
                }
                Ok(None)
            })
            .await
            .map_err(|e| StorageError::FilterCache(e.to_string()))??;

        if disk_res.is_some() {
            return Ok(disk_res);
        }

        let source_key = key.to_string();
        let db_bytes = self
            .pool
            .query(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT rules_data FROM filter_rules_cache WHERE source_url = ?1 LIMIT 1",
                )?;
                let res: Result<Vec<u8>, _> = stmt.query_row([source_key], |row| row.get(0));
                match res {
                    Ok(b) => Ok(Some(b)),
                    Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
                    Err(e) => Err(e.into()),
                }
            })
            .await?;

        match db_bytes {
            Some(bytes) => {
                let raw = zstd::stream::decode_all(bytes.as_slice())
                    .map_err(|e| StorageError::Zstd(e.to_string()))?;
                let snap: CachedFilterSnapshot = postcard::from_bytes(&raw)
                    .map_err(|e| StorageError::FilterCache(format!("Decode failed: {}", e)))?;
                Ok(Some(snap))
            }
            None => Ok(None),
        }
    }

    /// Roll back active snapshot file to `*.prev.bin.zst` if present.
    pub async fn rollback_snapshot(&self, key: &str) -> StorageResult<bool> {
        let safe_key = sanitize_key(key);
        let active_path = self.cache_dir.join(format!("{}.bin.zst", safe_key));
        let prev_path = self.cache_dir.join(format!("{}.prev.bin.zst", safe_key));

        tokio::task::spawn_blocking(move || -> StorageResult<bool> {
            if prev_path.exists() {
                fs::copy(&prev_path, &active_path)?;
                Ok(true)
            } else {
                Ok(false)
            }
        })
        .await
        .map_err(|e| StorageError::FilterCache(e.to_string()))?
    }
}

fn sanitize_key(key: &str) -> String {
    key.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_filter_cache_roundtrip_and_rollback() {
        let dir = tempdir().unwrap();
        let pool = SqlitePool::new(dir.path().join("test.db"), 2)
            .await
            .unwrap();
        let cache = FilterCache::new(pool, dir.path().join("snapshots")).unwrap();

        let snap1 = CachedFilterSnapshot {
            version: 1,
            source_url: "default_bundle".to_string(),
            etag: Some("v1".to_string()),
            last_modified: None,
            source_hash: "abc".to_string(),
            rule_count: 100,
            compiled_at: chrono::Utc::now(),
            payload: vec![1, 2, 3, 4],
        };
        cache.save_snapshot("default_bundle", &snap1).await.unwrap();

        let snap2 = CachedFilterSnapshot {
            version: 1,
            source_url: "default_bundle".to_string(),
            etag: Some("v2".to_string()),
            last_modified: None,
            source_hash: "def".to_string(),
            rule_count: 200,
            compiled_at: chrono::Utc::now(),
            payload: vec![5, 6, 7, 8],
        };
        cache.save_snapshot("default_bundle", &snap2).await.unwrap();

        let loaded = cache
            .load_snapshot("default_bundle")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.rule_count, 200);

        assert!(cache.rollback_snapshot("default_bundle").await.unwrap());
        let rolled = cache
            .load_snapshot("default_bundle")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rolled.rule_count, 100);
    }
}
