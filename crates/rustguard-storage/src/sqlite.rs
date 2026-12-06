use crate::error::{StorageError, StorageResult};
use crate::migrations::run_migrations;
use parking_lot::Mutex;
use rusqlite::{Connection, OpenFlags};
use std::path::Path;
use std::sync::Arc;
use tracing::{debug, info};

/// SQLite connection pool with WAL mode and bounded low-RAM cache.
#[derive(Clone)]
pub struct SqlitePool {
    path: String,
    connections: Arc<Mutex<Vec<Connection>>>,
    max_connections: usize,
}

impl SqlitePool {
    /// Create a new SQLite pool with the given database path.
    pub async fn new(path: impl AsRef<Path>, max_connections: usize) -> StorageResult<Self> {
        let path_str = path.as_ref().to_string_lossy().to_string();
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }

        let path_clone = path_str.clone();
        let conn = tokio::task::spawn_blocking(move || -> StorageResult<Connection> {
            let mut conn = Self::create_connection(&path_clone)?;
            run_migrations(&mut conn)?;
            Ok(conn)
        })
        .await
        .map_err(|e| StorageError::Migration(e.to_string()))??;

        let mut connections = Vec::with_capacity(max_connections.max(1));
        connections.push(conn);

        Ok(Self {
            path: path_str,
            connections: Arc::new(Mutex::new(connections)),
            max_connections: max_connections.max(1),
        })
    }

    /// Create a new SQLite connection configured for WAL mode and minimal RAM footprint.
    fn create_connection(path: &str) -> StorageResult<Connection> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI;

        let conn = Connection::open_with_flags(path, flags)?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA cache_size = -2000;
             PRAGMA temp_store = MEMORY;
             PRAGMA mmap_size = 0;
             PRAGMA page_size = 4096;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;",
        )?;

        conn.set_prepared_statement_cache_capacity(64);
        debug!("SQLite connection opened: {}", path);
        Ok(conn)
    }

    /// Get a connection from the pool synchronously inside blocking tasks.
    pub fn get_sync(&self) -> StorageResult<PooledConnection> {
        {
            let mut pool = self.connections.lock();
            if let Some(conn) = pool.pop() {
                if conn.execute("SELECT 1", []).is_ok() {
                    return Ok(PooledConnection {
                        conn: Some(conn),
                        pool: self.connections.clone(),
                        max_connections: self.max_connections,
                    });
                }
            }
        }

        let conn = Self::create_connection(&self.path)?;
        Ok(PooledConnection {
            conn: Some(conn),
            pool: self.connections.clone(),
            max_connections: self.max_connections,
        })
    }

    /// Execute a read-only or general database closure on a blocking thread.
    pub async fn query<T, F>(&self, f: F) -> StorageResult<T>
    where
        F: FnOnce(&Connection) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let pool = self.clone();
        tokio::task::spawn_blocking(move || {
            let conn = pool.get_sync()?;
            f(conn.as_ref()?)
        })
        .await
        .map_err(|e| StorageError::Io(std::io::Error::other(e.to_string())))?
    }

    /// Execute a write transaction on a blocking thread.
    pub async fn transaction<T, F>(&self, f: F) -> StorageResult<T>
    where
        F: FnOnce(&mut rusqlite::Transaction<'_>) -> StorageResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let pool = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut pooled = pool.get_sync()?;
            let conn = pooled.as_mut()?;
            let mut tx = conn.transaction()?;
            let result = f(&mut tx)?;
            tx.commit()?;
            Ok(result)
        })
        .await
        .map_err(|e| StorageError::Io(std::io::Error::other(e.to_string())))?
    }

    /// Get the database path.
    pub fn path(&self) -> &str {
        &self.path
    }
}

/// RAII wrapper returning the SQLite connection back to the pool on drop.
pub struct PooledConnection {
    conn: Option<Connection>,
    pool: Arc<Mutex<Vec<Connection>>>,
    max_connections: usize,
}

impl PooledConnection {
    /// Borrow the underlying SQLite connection.
    pub fn as_ref(&self) -> StorageResult<&Connection> {
        self.conn
            .as_ref()
            .ok_or_else(|| StorageError::Migration("Connection already taken".to_string()))
    }

    /// Borrow the underlying SQLite connection mutably.
    pub fn as_mut(&mut self) -> StorageResult<&mut Connection> {
        self.conn
            .as_mut()
            .ok_or_else(|| StorageError::Migration("Connection already taken".to_string()))
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            let mut guard = self.pool.lock();
            if guard.len() < self.max_connections {
                guard.push(conn);
            }
        }
    }
}

/// Initialize the SQLite database schema at `path`.
pub async fn init_database(path: impl AsRef<Path>) -> StorageResult<SqlitePool> {
    let pool = SqlitePool::new(path, 4).await?;
    info!("Database initialized successfully");
    Ok(pool)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_sqlite_pool() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("test.db");
        let pool = SqlitePool::new(&db_path, 2).await.unwrap();

        let result = pool
            .query(|conn| {
                let mut stmt = conn.prepare("SELECT 1")?;
                let val: i32 = stmt.query_row([], |row| row.get(0))?;
                Ok(val)
            })
            .await
            .unwrap();
        assert_eq!(result, 1);
    }

    #[tokio::test]
    async fn test_transaction() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("test.db");
        let pool = SqlitePool::new(&db_path, 2).await.unwrap();

        pool.transaction(|tx| {
            tx.execute(
                "CREATE TABLE IF NOT EXISTS test (id INTEGER PRIMARY KEY, value TEXT)",
                [],
            )?;
            tx.execute("INSERT INTO test (value) VALUES (?1)", ["hello"])?;
            Ok(())
        })
        .await
        .unwrap();

        let count: i64 = pool
            .query(|conn| Ok(conn.query_row("SELECT COUNT(*) FROM test", [], |row| row.get(0))?))
            .await
            .unwrap();
        assert_eq!(count, 1);
    }
}
