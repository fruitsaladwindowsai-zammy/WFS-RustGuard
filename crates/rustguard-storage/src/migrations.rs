use crate::error::{StorageError, StorageResult};
use rusqlite::Connection;
use tracing::info;

/// Current schema version.
pub const SCHEMA_VERSION: u32 = 1;

/// Run all pending migrations.
pub fn run_migrations(conn: &mut Connection) -> StorageResult<()> {
    let current_version = get_version(conn)?;

    if current_version == 0 {
        run_migration_001(conn)?;
        set_version(conn, 1)?;
        info!("Migration 001 (initial schema) applied");
    } else if current_version > SCHEMA_VERSION {
        return Err(StorageError::Migration(format!(
            "Database schema version {} is newer than supported version {}",
            current_version, SCHEMA_VERSION
        )));
    }

    Ok(())
}

/// Get current schema version from database.
fn get_version(conn: &Connection) -> StorageResult<u32> {
    // Create version table if it doesn't exist
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_version (
            version INTEGER NOT NULL,
            applied_at TEXT NOT NULL DEFAULT (datetime('now'))
        )",
        [],
    )?;

    // Try to get current version
    let version: Result<u32, _> = conn.query_row(
        "SELECT version FROM schema_version ORDER BY applied_at DESC LIMIT 1",
        [],
        |row| row.get(0),
    );

    match version {
        Ok(v) => Ok(v),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(0),
        Err(e) => Err(e.into()),
    }
}

/// Set schema version.
fn set_version(conn: &Connection, version: u32) -> StorageResult<()> {
    conn.execute(
        "INSERT INTO schema_version (version) VALUES (?1)",
        [version],
    )?;
    Ok(())
}

/// Migration 001: Initial schema.
fn run_migration_001(conn: &mut Connection) -> StorageResult<()> {
    let tx = conn.transaction()?;

    // Profiles table
    tx.execute_batch(
        "CREATE TABLE profiles (
            id TEXT PRIMARY KEY,           -- UUID
            name TEXT NOT NULL UNIQUE,     -- Profile name
            data BLOB NOT NULL,            -- Serialized ProfileConfig (postcard)
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now')),
            is_active INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX idx_profiles_name ON profiles(name);
        CREATE INDEX idx_profiles_active ON profiles(is_active);",
    )?;

    // Filter rules cache table
    tx.execute_batch(
        "CREATE TABLE filter_rules_cache (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_url TEXT NOT NULL,
            source_hash TEXT NOT NULL,     -- SHA256 of source content
            rules_data BLOB NOT NULL,      -- CompiledRules (postcard)
            compiled_at TEXT NOT NULL DEFAULT (datetime('now')),
            expires_at TEXT NOT NULL,
            rule_count INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX idx_filter_rules_source ON filter_rules_cache(source_url);
        CREATE INDEX idx_filter_rules_expires ON filter_rules_cache(expires_at);",
    )?;

    // DNS cache table
    tx.execute_batch(
        "CREATE TABLE dns_cache (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            query_type INTEGER NOT NULL,   -- 1=A, 28=AAAA, etc.
            answer_data BLOB NOT NULL,     -- Serialized DNS response
            ttl INTEGER NOT NULL,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            expires_at TEXT NOT NULL
        );
        CREATE UNIQUE INDEX idx_dns_cache_lookup ON dns_cache(domain, query_type);
        CREATE INDEX idx_dns_cache_expires ON dns_cache(expires_at);",
    )?;

    // Network flows table (for telemetry)
    tx.execute_batch(
        "CREATE TABLE network_flows (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            flow_id TEXT NOT NULL,         -- FlowId UUID
            profile_id TEXT NOT NULL,      -- Profile UUID
            timestamp TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            dst_ip TEXT NOT NULL,
            src_port INTEGER NOT NULL,
            dst_port INTEGER NOT NULL,
            protocol INTEGER NOT NULL,     -- 6=TCP, 17=UDP
            decision INTEGER NOT NULL,     -- FlowDecision enum
            block_reason INTEGER,          -- BlockReason enum (if blocked)
            bytes_sent INTEGER NOT NULL DEFAULT 0,
            bytes_recv INTEGER NOT NULL DEFAULT 0,
            duration_ms INTEGER NOT NULL DEFAULT 0,
            process_name TEXT,
            process_id INTEGER,
            sni TEXT,
            host TEXT
        );
        CREATE INDEX idx_network_flows_timestamp ON network_flows(timestamp);
        CREATE INDEX idx_network_flows_profile ON network_flows(profile_id);
        CREATE INDEX idx_network_flows_decision ON network_flows(decision);",
    )?;

    // Statistics aggregation table
    tx.execute_batch(
        "CREATE TABLE daily_stats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            date TEXT NOT NULL,            -- YYYY-MM-DD
            profile_id TEXT NOT NULL,
            total_flows INTEGER NOT NULL DEFAULT 0,
            blocked_flows INTEGER NOT NULL DEFAULT 0,
            allowed_flows INTEGER NOT NULL DEFAULT 0,
            redirected_flows INTEGER NOT NULL DEFAULT 0,
            total_bytes_sent INTEGER NOT NULL DEFAULT 0,
            total_bytes_recv INTEGER NOT NULL DEFAULT 0,
            dns_queries INTEGER NOT NULL DEFAULT 0,
            dns_blocked INTEGER NOT NULL DEFAULT 0,
            dns_encrypted INTEGER NOT NULL DEFAULT 0,
            https_scanned INTEGER NOT NULL DEFAULT 0,
            https_blocked INTEGER NOT NULL DEFAULT 0,
            https_bypassed INTEGER NOT NULL DEFAULT 0,
            UNIQUE(date, profile_id)
        );
        CREATE INDEX idx_daily_stats_date ON daily_stats(date);",
    )?;

    // Settings/key-value store for misc data
    tx.execute_batch(
        "CREATE TABLE settings (
            key TEXT PRIMARY KEY,
            value BLOB NOT NULL,           -- Postcard serialized
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );",
    )?;

    // Certificate store for MITM CA
    tx.execute_batch(
        "CREATE TABLE certificates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subject TEXT NOT NULL,
            issuer TEXT NOT NULL,
            serial_number TEXT NOT NULL,
            not_before TEXT NOT NULL,
            not_after TEXT NOT NULL,
            pem_data BLOB NOT NULL,        -- Full PEM chain
            private_key BLOB,              -- Encrypted with DPAPI (optional)
            is_ca INTEGER NOT NULL DEFAULT 0,
            is_root INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(subject, serial_number)
        );
        CREATE INDEX idx_certificates_subject ON certificates(subject);",
    )?;

    // User script store
    tx.execute_batch(
        "CREATE TABLE user_scripts (
            id TEXT PRIMARY KEY,           -- UUID
            name TEXT NOT NULL,
            description TEXT,
            script_data BLOB NOT NULL,     -- Compiled WASM or source
            script_type INTEGER NOT NULL,  -- 0=WASM, 1=JS source
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );
        CREATE INDEX idx_user_scripts_enabled ON user_scripts(enabled);",
    )?;

    tx.commit()?;
    Ok(())
}

/// Vacuum and optimize database.
pub fn vacuum(conn: &Connection) -> StorageResult<()> {
    conn.execute("VACUUM", [])?;
    conn.execute("ANALYZE", [])?;
    Ok(())
}

/// Prune expired entries.
pub fn prune_expired(conn: &Connection) -> StorageResult<usize> {
    let mut pruned = 0;

    // Prune DNS cache
    pruned += conn.execute(
        "DELETE FROM dns_cache WHERE expires_at < datetime('now')",
        [],
    )?;

    // Prune filter rules cache
    pruned += conn.execute(
        "DELETE FROM filter_rules_cache WHERE expires_at < datetime('now')",
        [],
    )?;

    // Prune old flows (keep last 30 days)
    pruned += conn.execute(
        "DELETE FROM network_flows WHERE timestamp < datetime('now', '-30 days')",
        [],
    )?;

    // Prune old daily stats (keep last 365 days)
    pruned += conn.execute(
        "DELETE FROM daily_stats WHERE date < date('now', '-365 days')",
        [],
    )?;

    Ok(pruned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn test_migrations() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_migrations(&mut conn).unwrap();

        // Verify tables exist
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table'")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

        assert!(tables.iter().any(|t| t == "profiles"));
        assert!(tables.iter().any(|t| t == "filter_rules_cache"));
        assert!(tables.iter().any(|t| t == "dns_cache"));
        assert!(tables.iter().any(|t| t == "network_flows"));
        assert!(tables.iter().any(|t| t == "daily_stats"));
        assert!(tables.iter().any(|t| t == "settings"));
        assert!(tables.iter().any(|t| t == "certificates"));
        assert!(tables.iter().any(|t| t == "user_scripts"));
        assert!(tables.iter().any(|t| t == "schema_version"));

        // Verify version
        let version: u32 = conn
            .query_row("SELECT version FROM schema_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    #[test]
    fn test_prune_expired() {
        let mut conn = Connection::open_in_memory().unwrap();
        run_migrations(&mut conn).unwrap();

        // Insert expired DNS entry
        conn.execute(
            "INSERT INTO dns_cache (domain, query_type, answer_data, ttl, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params!["example.com", 1i64, vec![0u8], 300i64, "2020-01-01"],
        ).unwrap();

        // Insert valid DNS entry
        conn.execute(
            "INSERT INTO dns_cache (domain, query_type, answer_data, ttl, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params!["valid.com", 1i64, vec![0u8], 300i64, "2099-01-01"],
        ).unwrap();

        let pruned = prune_expired(&conn).unwrap();
        assert_eq!(pruned, 1);

        // Valid entry should remain
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM dns_cache", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }
}
