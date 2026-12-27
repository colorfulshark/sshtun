use std::path::Path;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};

use crate::config::toml_io::DeclarativeConfig;
use crate::error::CoreResult;
use crate::models::{AuditEvent, HostConfig, TunnelConfig};

/// SQLite-backed persistence store operating in WAL mode for safe concurrent access.
pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    /// Open or create a SQLite database at `path` with WAL mode and schema migrations enabled.
    pub fn open<P: AsRef<Path>>(path: P) -> CoreResult<Self> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        Self::init_connection(conn)
    }

    /// Create an in-memory SQLite store (useful for testing and ephemeral daemon runs).
    pub fn open_in_memory() -> CoreResult<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init_connection(conn)
    }

    fn init_connection(conn: Connection) -> CoreResult<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;

        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS hosts (
                id TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tunnels (
                id TEXT PRIMARY KEY,
                host_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_tunnels_host_id ON tunnels(host_id);
            CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp DESC);
            "#,
        )?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn upsert_host(&self, host: &HostConfig) -> CoreResult<()> {
        host.validate()?;
        let json = serde_json::to_string(host)?;
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("store mutex poisoned");
        conn.execute(
            r#"
            INSERT INTO hosts (id, payload_json, updated_at)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(id) DO UPDATE SET
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at
            "#,
            params![host.id, json, now],
        )?;
        Self::record_audit_locked(&conn, "host", &host.id, "upsert", &host.hostname)?;
        Ok(())
    }

    pub fn get_host(&self, id: &str) -> CoreResult<Option<HostConfig>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT payload_json FROM hosts WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    pub fn list_hosts(&self) -> CoreResult<Vec<HostConfig>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare("SELECT payload_json FROM hosts ORDER BY id ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut hosts = Vec::new();
        for row in rows {
            hosts.push(serde_json::from_str(&row?)?);
        }
        Ok(hosts)
    }

    pub fn delete_host(&self, id: &str) -> CoreResult<bool> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let deleted = conn.execute("DELETE FROM hosts WHERE id = ?1", params![id])?;
        if deleted > 0 {
            Self::record_audit_locked(&conn, "host", id, "delete", "")?;
        }
        Ok(deleted > 0)
    }

    pub fn upsert_tunnel(&self, tunnel: &TunnelConfig) -> CoreResult<()> {
        tunnel.validate()?;
        let json = serde_json::to_string(tunnel)?;
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("store mutex poisoned");
        conn.execute(
            r#"
            INSERT INTO tunnels (id, host_id, payload_json, updated_at)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(id) DO UPDATE SET
                host_id = excluded.host_id,
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at
            "#,
            params![tunnel.id, tunnel.host_id, json, now],
        )?;
        Self::record_audit_locked(
            &conn,
            "tunnel",
            &tunnel.id,
            "upsert",
            tunnel.mode.short_label(),
        )?;
        Ok(())
    }

    pub fn get_tunnel(&self, id: &str) -> CoreResult<Option<TunnelConfig>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT payload_json FROM tunnels WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    pub fn list_tunnels(&self) -> CoreResult<Vec<TunnelConfig>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare("SELECT payload_json FROM tunnels ORDER BY id ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut tunnels = Vec::new();
        for row in rows {
            tunnels.push(serde_json::from_str(&row?)?);
        }
        Ok(tunnels)
    }

    pub fn delete_tunnel(&self, id: &str) -> CoreResult<bool> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let deleted = conn.execute("DELETE FROM tunnels WHERE id = ?1", params![id])?;
        if deleted > 0 {
            Self::record_audit_locked(&conn, "tunnel", id, "delete", "")?;
        }
        Ok(deleted > 0)
    }

    pub fn record_audit(
        &self,
        entity_type: &str,
        entity_id: &str,
        action: &str,
        details: &str,
    ) -> CoreResult<()> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        Self::record_audit_locked(&conn, entity_type, entity_id, action, details)
    }

    fn record_audit_locked(
        conn: &Connection,
        entity_type: &str,
        entity_id: &str,
        action: &str,
        details: &str,
    ) -> CoreResult<()> {
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO audit_events (timestamp, entity_type, entity_id, action, details) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now, entity_type, entity_id, action, details],
        )?;
        Ok(())
    }

    pub fn list_audit_events(&self, limit: usize) -> CoreResult<Vec<AuditEvent>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, entity_type, entity_id, action, details FROM audit_events ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let ts_str: String = row.get(1)?;
            let timestamp = DateTime::parse_from_rfc3339(&ts_str)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            Ok(AuditEvent {
                id: row.get(0)?,
                timestamp,
                entity_type: row.get(2)?,
                entity_id: row.get(3)?,
                action: row.get(4)?,
                details: row.get(5)?,
            })
        })?;
        let mut events = Vec::new();
        for row in rows {
            events.push(row?);
        }
        Ok(events)
    }

    /// Apply a declarative TOML configuration transactionally (upsert hosts and tunnels).
    /// If `prune` is true, hosts/tunnels absent from `cfg` are removed.
    pub fn apply_declarative(&self, cfg: &DeclarativeConfig, prune: bool) -> CoreResult<()> {
        cfg.validate()?;
        let mut conn = self.conn.lock().expect("store mutex poisoned");
        let tx = conn.transaction()?;
        let now = Utc::now().to_rfc3339();

        for host in &cfg.hosts {
            let json = serde_json::to_string(host)?;
            tx.execute(
                r#"
                INSERT INTO hosts (id, payload_json, updated_at)
                VALUES (?1, ?2, ?3)
                ON CONFLICT(id) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    updated_at = excluded.updated_at
                "#,
                params![host.id, json, now],
            )?;
        }

        for tunnel in &cfg.tunnels {
            let json = serde_json::to_string(tunnel)?;
            tx.execute(
                r#"
                INSERT INTO tunnels (id, host_id, payload_json, updated_at)
                VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT(id) DO UPDATE SET
                    host_id = excluded.host_id,
                    payload_json = excluded.payload_json,
                    updated_at = excluded.updated_at
                "#,
                params![tunnel.id, tunnel.host_id, json, now],
            )?;
        }

        if prune {
            let keep_tunnels: std::collections::HashSet<&str> =
                cfg.tunnels.iter().map(|t| t.id.as_str()).collect();
            let existing_tunnels: Vec<String> = {
                let mut stmt = tx.prepare("SELECT id FROM tunnels")?;
                stmt.query_map([], |r| r.get(0))?
                    .collect::<Result<Vec<_>, _>>()?
            };
            for id in existing_tunnels {
                if !keep_tunnels.contains(id.as_str()) {
                    tx.execute("DELETE FROM tunnels WHERE id = ?1", params![id])?;
                }
            }

            let keep_hosts: std::collections::HashSet<&str> =
                cfg.hosts.iter().map(|h| h.id.as_str()).collect();
            let existing_hosts: Vec<String> = {
                let mut stmt = tx.prepare("SELECT id FROM hosts")?;
                stmt.query_map([], |r| r.get(0))?
                    .collect::<Result<Vec<_>, _>>()?
            };
            for id in existing_hosts {
                if !keep_hosts.contains(id.as_str()) {
                    tx.execute("DELETE FROM hosts WHERE id = ?1", params![id])?;
                }
            }
        }

        Self::record_audit_locked(
            &tx,
            "config",
            "declarative",
            "apply",
            &format!(
                "hosts={}, tunnels={}, prune={}",
                cfg.hosts.len(),
                cfg.tunnels.len(),
                prune
            ),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Export all persisted hosts and tunnels as a `DeclarativeConfig`.
    pub fn export_declarative(&self) -> CoreResult<DeclarativeConfig> {
        Ok(DeclarativeConfig {
            version: 1,
            hosts: self.list_hosts()?,
            tunnels: self.list_tunnels()?,
        })
    }
}
