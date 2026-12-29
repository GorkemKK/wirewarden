use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, Connection};
use serde::Serialize;
use thiserror::Error;

use crate::alert::{Alert, AlertError, AlertSink, Severity};

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("I/O error initializing alert store: {0}")]
    Io(#[from] std::io::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("corrupt stored alert field '{field}': {message}")]
    InvalidData {
        field: &'static str,
        message: String,
    },
}

/// Device identity metadata stored in SQLite (`devices` table).
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct DeviceInfo {
    pub ip: String,
    pub custom_name: Option<String>,
    pub auto_name: Option<String>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub updated_at: Option<String>,
    pub first_seen: Option<String>,
}

/// A persisted device presence timeline event (`device_events` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceEvent {
    pub id: i64,
    pub ip: String,
    pub mac: Option<String>,
    pub event_type: String,
    pub timestamp: String,
}

impl DeviceInfo {
    pub fn display_name(&self) -> Option<&str> {
        self.custom_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.auto_name.as_deref().filter(|s| !s.trim().is_empty()))
    }
}

/// Filter parameters pushed directly into SQL for alert queries.
#[derive(Debug, Clone, Default)]
pub struct AlertFilter {
    pub limit: usize,
    pub min_severity: Option<Severity>,
    pub detector: Option<String>,
    pub query: Option<String>,
    pub include_trusted: bool,
}

/// A persisted user-trusted suppression rule together with its row ID and creation time.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TrustedRule {
    pub id: i64,
    pub src_ip: String,
    pub detector: String,
    pub target: String,
    pub created_at: String,
}

/// An alert retrieved from SQLite together with its row identifier.
#[derive(Debug, Clone)]
pub struct StoredAlert {
    pub id: i64,
    pub alert: Alert,
}

#[cfg(unix)]
fn set_restrictive_file_mode(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if (perms.mode() & 0o777) != 0o600 {
            perms.set_mode(0o600);
            if let Err(e) = fs::set_permissions(path, perms) {
                tracing::warn!(path = %path.display(), error = %e, "failed to set 0600 permissions on SQLite file");
            }
        }
    }
}

#[cfg(unix)]
fn set_restrictive_db_permissions(path: &Path) {
    set_restrictive_file_mode(path);
    let mut wal = path.as_os_str().to_os_string();
    wal.push("-wal");
    set_restrictive_file_mode(Path::new(&wal));
    let mut shm = path.as_os_str().to_os_string();
    shm.push("-shm");
    set_restrictive_file_mode(Path::new(&shm));
}

#[cfg(not(unix))]
fn set_restrictive_db_permissions(_path: &Path) {}

fn escape_like_pattern(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('%');
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out.push('%');
    out
}

/// SQLite-backed alert store configured in WAL mode.
pub struct SqliteAlertStore {
    conn: Connection,
}

impl SqliteAlertStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        set_restrictive_db_permissions(path);
        let store = Self::init(conn)?;
        set_restrictive_db_permissions(path);
        Ok(store)
    }

    /// Opens an already-initialized database without running DDL statements or demo cleanup.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        set_restrictive_db_permissions(path);
        Ok(Self { conn })
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, StorageError> {
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                severity_rank INTEGER NOT NULL,
                detector TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                dst_port INTEGER NOT NULL,
                metadata TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_severity_ts
                ON alerts (severity_rank, timestamp DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_alerts_ts_id
                ON alerts (timestamp DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_alerts_detector_ts
                ON alerts (detector, timestamp DESC, id DESC);
            CREATE TABLE IF NOT EXISTS devices (
                ip TEXT PRIMARY KEY,
                custom_name TEXT,
                auto_name TEXT,
                mac TEXT,
                vendor TEXT,
                updated_at TEXT NOT NULL,
                first_seen TEXT
            );
            CREATE TABLE IF NOT EXISTS device_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                mac TEXT,
                event_type TEXT NOT NULL,
                timestamp TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_device_events_ip_id
                ON device_events(ip, id DESC);
            CREATE TABLE IF NOT EXISTS trusted_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                src_ip TEXT NOT NULL,
                detector TEXT NOT NULL,
                target TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(src_ip, detector, target)
            );",
        )?;
        let has_first_seen = {
            let mut stmt = conn.prepare("PRAGMA table_info(devices)")?;
            let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
            let mut found = false;
            for col in cols {
                if col? == "first_seen" {
                    found = true;
                    break;
                }
            }
            found
        };
        if !has_first_seen {
            conn.execute("ALTER TABLE devices ADD COLUMN first_seen TEXT", [])?;
        }
        conn.execute(
            "UPDATE devices SET first_seen = updated_at WHERE first_seen IS NULL",
            [],
        )?;
        let store = Self { conn };
        if let Err(e) = store.clear_demo_devices() {
            tracing::warn!(error = %e, "failed to clear legacy demo devices during init");
        }
        Ok(store)
    }

    /// Returns the active SQLite journal mode (e.g. `wal` for file-backed databases).
    pub fn journal_mode(&self) -> Result<String, StorageError> {
        let mode: String = self
            .conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        Ok(mode)
    }

    /// Inserts an alert and returns its assigned row ID.
    pub fn insert(&self, alert: &Alert) -> Result<i64, StorageError> {
        let timestamp = alert.timestamp.to_rfc3339_opts(SecondsFormat::Micros, true);
        let metadata = serde_json::to_string(&alert.metadata)?;
        self.conn.execute(
            "INSERT INTO alerts (
                timestamp, severity, severity_rank, detector, title,
                description, src_ip, dst_ip, dst_port, metadata
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                timestamp,
                alert.severity.as_str(),
                alert.severity.rank(),
                alert.detector,
                alert.title,
                alert.description,
                alert.src_ip.to_string(),
                alert.dst_ip.to_string(),
                u32::from(alert.dst_port),
                metadata,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Inserts a batch of alerts inside a single SQLite transaction.
    pub fn insert_batch(&mut self, alerts: &[Alert]) -> Result<usize, StorageError> {
        if alerts.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO alerts (
                    timestamp, severity, severity_rank, detector, title,
                    description, src_ip, dst_ip, dst_port, metadata
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?;
            for alert in alerts {
                let timestamp = alert.timestamp.to_rfc3339_opts(SecondsFormat::Micros, true);
                let metadata = serde_json::to_string(&alert.metadata)?;
                stmt.execute(params![
                    timestamp,
                    alert.severity.as_str(),
                    alert.severity.rank(),
                    alert.detector,
                    alert.title,
                    alert.description,
                    alert.src_ip.to_string(),
                    alert.dst_ip.to_string(),
                    u32::from(alert.dst_port),
                    metadata,
                ])?;
            }
        }
        tx.commit()?;
        Ok(alerts.len())
    }

    /// Deletes all persisted alerts and returns the number of removed rows.
    pub fn clear_all(&self) -> Result<usize, StorageError> {
        let deleted = self.conn.execute("DELETE FROM alerts", [])?;
        Ok(deleted)
    }

    /// Retains at most `max_rows` most recent alerts (ordered by `timestamp DESC, id DESC`).
    pub fn prune_old_alerts(&self, max_rows: usize) -> Result<usize, StorageError> {
        if max_rows == 0 {
            return self.clear_all();
        }
        let limit_i64 = i64::try_from(max_rows).unwrap_or(i64::MAX);
        let deleted = self.conn.execute(
            "DELETE FROM alerts
             WHERE id NOT IN (
                 SELECT id FROM alerts
                 ORDER BY timestamp DESC, id DESC
                 LIMIT ?1
             )",
            params![limit_i64],
        )?;
        Ok(deleted)
    }

    /// Removes synthetic demo device rows (never removes user-renamed devices).
    pub fn clear_demo_devices(&self) -> Result<usize, StorageError> {
        let deleted = self.conn.execute(
            "DELETE FROM devices
             WHERE mac = 'A4:5E:60:11:22:33'
               AND ip IN ('192.168.1.50', '192.168.1.77', '192.168.1.88')
               AND (custom_name IS NULL OR TRIM(custom_name) = '')",
            [],
        )?;
        Ok(deleted)
    }

    /// Removes previously generated synthetic demo alerts so repeated Demo clicks do not stack duplicates.
    pub fn clear_demo_alerts(&self) -> Result<usize, StorageError> {
        let tx = self.conn.unchecked_transaction()?;
        let deleted = tx.execute(
            "DELETE FROM alerts
             WHERE (json_valid(metadata) AND json_extract(metadata, '$.source') = 'demo')
                OR (src_ip = '192.168.1.50' AND dst_ip = '10.0.0.10' AND detector = 'port_scan')
                OR (src_ip = '192.168.1.77' AND dst_ip = '8.8.8.8' AND detector = 'dns_tunneling' AND metadata LIKE '%example.com%')
                OR (src_ip = '192.168.1.88' AND dst_ip = '203.0.113.42' AND detector = 'data_exfiltration')",
            [],
        )?;
        tx.execute(
            "DELETE FROM devices
             WHERE mac = 'A4:5E:60:11:22:33'
               AND ip IN ('192.168.1.50', '192.168.1.77', '192.168.1.88')
               AND (custom_name IS NULL OR TRIM(custom_name) = '')",
            [],
        )?;
        tx.commit()?;
        Ok(deleted)
    }

    /// Saves or updates a user-provided friendly name for a device IP.
    pub fn set_device_name(&self, ip: &str, name: &str) -> Result<(), StorageError> {
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let cleaned = name.trim();
        self.conn.execute(
            "INSERT INTO devices (ip, custom_name, updated_at, first_seen)
             VALUES (?1, ?2, ?3, ?3)
             ON CONFLICT(ip) DO UPDATE SET
               custom_name = excluded.custom_name,
               updated_at = excluded.updated_at,
               first_seen = COALESCE(devices.first_seen, excluded.first_seen)",
            params![ip, cleaned, now],
        )?;
        Ok(())
    }

    /// Records automatically discovered DHCP/mDNS/MAC/vendor clues without overwriting custom names.
    /// If the MAC address for an existing IP changes (DHCP churn), overwrites `auto_name` and `vendor`
    /// instead of retaining stale metadata from the previous device.
    pub fn upsert_device_auto(
        &self,
        ip: &str,
        auto_name: Option<&str>,
        mac: Option<&str>,
        vendor: Option<&str>,
    ) -> Result<(), StorageError> {
        self.upsert_device_auto_with_status(ip, auto_name, mac, vendor)
            .map(|_| ())
    }

    /// Like [`Self::upsert_device_auto`], returning `true` if `ip` was newly inserted and `false`
    /// if it already existed. Preserves `first_seen` on updates and sets it to `now` on insert.
    pub fn upsert_device_auto_with_status(
        &self,
        ip: &str,
        auto_name: Option<&str>,
        mac: Option<&str>,
        vendor: Option<&str>,
    ) -> Result<bool, StorageError> {
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO devices (ip, auto_name, mac, vendor, updated_at, first_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![ip, auto_name, mac, vendor, now],
        )?;
        if inserted > 0 {
            return Ok(true);
        }
        self.conn.execute(
            "UPDATE devices SET
               auto_name = CASE
                 WHEN ?3 IS NOT NULL AND mac IS NOT NULL AND UPPER(?3) != UPPER(mac)
                   THEN ?2
                 ELSE COALESCE(?2, auto_name)
               END,
               vendor = CASE
                 WHEN ?3 IS NOT NULL AND mac IS NOT NULL AND UPPER(?3) != UPPER(mac)
                   THEN ?4
                 ELSE COALESCE(?4, vendor)
               END,
               mac = COALESCE(?3, mac),
               updated_at = ?5,
               first_seen = COALESCE(first_seen, ?5)
             WHERE ip = ?1",
            params![ip, auto_name, mac, vendor, now],
        )?;
        Ok(false)
    }

    /// Lists all known devices keyed by IP string.
    pub fn list_devices(&self) -> Result<HashMap<String, DeviceInfo>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT ip, custom_name, auto_name, mac, vendor, updated_at, first_seen FROM devices",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(DeviceInfo {
                ip: row.get(0)?,
                custom_name: row.get(1)?,
                auto_name: row.get(2)?,
                mac: row.get(3)?,
                vendor: row.get(4)?,
                updated_at: row.get(5)?,
                first_seen: row.get(6)?,
            })
        })?;
        let mut out = HashMap::new();
        for row in rows {
            let info = row?;
            out.insert(info.ip.clone(), info);
        }
        Ok(out)
    }

    /// Returns the total number of known devices in the store.
    pub fn count_devices(&self) -> Result<usize, StorageError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM devices", [], |row| row.get(0))?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    /// Counts devices whose `first_seen` timestamp is at or after `since_iso`.
    pub fn count_new_devices_since(&self, since_iso: &str) -> Result<usize, StorageError> {
        let bound = match DateTime::parse_from_rfc3339(since_iso) {
            Ok(dt) => {
                let utc = dt.with_timezone(&Utc);
                let rounded = if utc.timestamp_subsec_nanos() > 0 {
                    utc + chrono::Duration::seconds(1)
                } else {
                    utc
                };
                rounded.to_rfc3339_opts(SecondsFormat::Secs, true)
            }
            Err(_) => since_iso.to_string(),
        };
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM devices WHERE first_seen IS NOT NULL AND first_seen >= ?1",
            params![bound],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    /// Records a presence timeline event for a device.
    pub fn record_device_event(
        &self,
        ip: &str,
        mac: Option<&str>,
        event_type: &str,
    ) -> Result<(), StorageError> {
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        self.conn.execute(
            "INSERT INTO device_events (ip, mac, event_type, timestamp)
             VALUES (?1, ?2, ?3, ?4)",
            params![ip, mac, event_type, now],
        )?;
        Ok(())
    }

    /// Returns up to `limit` most recent presence events for `ip` (newest first).
    pub fn list_device_events(
        &self,
        ip: &str,
        limit: usize,
    ) -> Result<Vec<DeviceEvent>, StorageError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT id, ip, mac, event_type, timestamp
             FROM device_events
             WHERE ip = ?1
             ORDER BY id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![ip, limit_i64], |row| {
            Ok(DeviceEvent {
                id: row.get(0)?,
                ip: row.get(1)?,
                mac: row.get(2)?,
                event_type: row.get(3)?,
                timestamp: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Retains at most `max_rows` most recent device events (ordered by `id DESC`).
    pub fn prune_old_device_events(&self, max_rows: usize) -> Result<usize, StorageError> {
        if max_rows == 0 {
            let deleted = self.conn.execute("DELETE FROM device_events", [])?;
            return Ok(deleted);
        }
        let limit_i64 = i64::try_from(max_rows).unwrap_or(i64::MAX);
        let deleted = self.conn.execute(
            "DELETE FROM device_events
             WHERE id NOT IN (
                 SELECT id FROM device_events
                 ORDER BY id DESC
                 LIMIT ?1
             )",
            params![limit_i64],
        )?;
        Ok(deleted)
    }

    /// Deletes a persisted device record and its presence events by IP address.
    /// Returns `true` if a device row was deleted.
    pub fn delete_device(&self, ip: &str) -> Result<bool, StorageError> {
        let ip = ip.trim();
        let tx = self.conn.unchecked_transaction()?;
        let deleted = tx.execute("DELETE FROM devices WHERE ip = ?1", params![ip])?;
        tx.execute("DELETE FROM device_events WHERE ip = ?1", params![ip])?;
        tx.commit()?;
        Ok(deleted > 0)
    }

    /// Adds a user-trusted rule so matching future alerts are treated as normal/suppressed.
    pub fn add_trusted_rule(
        &self,
        src_ip: &str,
        detector: &str,
        target: &str,
    ) -> Result<(), StorageError> {
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        self.conn.execute(
            "INSERT OR IGNORE INTO trusted_rules (src_ip, detector, target, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![src_ip, detector, target, now],
        )?;
        Ok(())
    }

    /// Returns all trusted `(src_ip, detector, target)` tuples.
    pub fn list_trusted_rules(&self) -> Result<HashSet<(String, String, String)>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT src_ip, detector, target FROM trusted_rules")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        let mut out = HashSet::new();
        for row in rows {
            out.insert(row?);
        }
        Ok(out)
    }

    /// Returns all trusted suppression rules with row IDs and timestamps (newest first).
    pub fn list_trusted_rules_detailed(&self) -> Result<Vec<TrustedRule>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, src_ip, detector, target, created_at
             FROM trusted_rules
             ORDER BY created_at DESC, id DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(TrustedRule {
                id: row.get(0)?,
                src_ip: row.get(1)?,
                detector: row.get(2)?,
                target: row.get(3)?,
                created_at: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Deletes a single trusted suppression rule by row ID. Returns `true` if a row was removed.
    pub fn delete_trusted_rule(&self, id: i64) -> Result<bool, StorageError> {
        let deleted = self
            .conn
            .execute("DELETE FROM trusted_rules WHERE id = ?1", params![id])?;
        Ok(deleted > 0)
    }

    /// Removes all user-trusted suppression rules and returns how many rules were deleted.
    pub fn clear_trusted_rules(&self) -> Result<usize, StorageError> {
        let deleted = self.conn.execute("DELETE FROM trusted_rules", [])?;
        Ok(deleted)
    }

    /// Retrieves a single alert by its row ID.
    pub fn get_by_id(&self, id: i64) -> Result<Option<StoredAlert>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, severity, detector, title,
                    description, src_ip, dst_ip, dst_port, metadata
             FROM alerts
             WHERE id = ?1
             LIMIT 1",
        )?;

        let mut rows = stmt.query_map(params![id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, String>(9)?,
            ))
        })?;

        let Some(row) = rows.next() else {
            return Ok(None);
        };
        Self::decode_row(row?).map(Some)
    }

    fn decode_row(
        row: (
            i64,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            i64,
            String,
        ),
    ) -> Result<StoredAlert, StorageError> {
        let (
            id,
            ts_str,
            sev_str,
            detector,
            title,
            description,
            src_str,
            dst_str,
            port_i64,
            meta_str,
        ) = row;

        let timestamp = DateTime::parse_from_rfc3339(&ts_str)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|e| StorageError::InvalidData {
                field: "timestamp",
                message: e.to_string(),
            })?;
        let severity = Severity::from_str(&sev_str).map_err(|e| StorageError::InvalidData {
            field: "severity",
            message: e.to_string(),
        })?;
        let src_ip = IpAddr::from_str(&src_str).map_err(|e| StorageError::InvalidData {
            field: "src_ip",
            message: e.to_string(),
        })?;
        let dst_ip = IpAddr::from_str(&dst_str).map_err(|e| StorageError::InvalidData {
            field: "dst_ip",
            message: e.to_string(),
        })?;
        let dst_port = u16::try_from(port_i64).map_err(|e| StorageError::InvalidData {
            field: "dst_port",
            message: e.to_string(),
        })?;
        let metadata = serde_json::from_str(&meta_str)?;

        Ok(StoredAlert {
            id,
            alert: Alert {
                timestamp,
                severity,
                detector,
                title,
                description,
                src_ip,
                src_port: None,
                dst_ip,
                dst_port,
                metadata,
            },
        })
    }

    /// Returns up to `limit` most recent alerts matching at least `min_severity`.
    pub fn query_recent(
        &self,
        limit: usize,
        min_severity: Option<Severity>,
    ) -> Result<Vec<StoredAlert>, StorageError> {
        if limit == 0 {
            return Ok(Vec::new());
        }

        let min_rank = min_severity.unwrap_or(Severity::Low).rank();
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, severity, detector, title,
                    description, src_ip, dst_ip, dst_port, metadata
             FROM alerts
             WHERE severity_rank >= ?1
             ORDER BY timestamp DESC, id DESC
             LIMIT ?2",
        )?;

        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = stmt.query_map(params![min_rank, limit_i64], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, String>(9)?,
            ))
        })?;

        let mut results = Vec::new();
        for row in rows {
            match row {
                Ok(raw) => match Self::decode_row(raw) {
                    Ok(alert) => results.push(alert),
                    Err(e) => {
                        tracing::warn!(error = %e, "skipping corrupt stored alert row");
                    }
                },
                Err(e) => {
                    tracing::warn!(error = %e, "skipping unreadable alert row");
                }
            }
        }

        Ok(results)
    }

    /// Returns up to `limit` most recent alerts with `timestamp >= since_iso`.
    pub fn query_alerts_since(
        &self,
        since_iso: &str,
        limit: usize,
    ) -> Result<Vec<StoredAlert>, StorageError> {
        if limit == 0 {
            return Ok(Vec::new());
        }

        let bound = DateTime::parse_from_rfc3339(since_iso)
            .map(|dt| {
                dt.with_timezone(&Utc)
                    .to_rfc3339_opts(SecondsFormat::Micros, true)
            })
            .unwrap_or_else(|_| since_iso.to_string());

        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, severity, detector, title,
                    description, src_ip, dst_ip, dst_port, metadata
             FROM alerts
             WHERE timestamp >= ?1
             ORDER BY timestamp DESC, id DESC
             LIMIT ?2",
        )?;

        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = stmt.query_map(params![bound, limit_i64], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, String>(9)?,
            ))
        })?;

        let mut results = Vec::new();
        for row in rows {
            match row {
                Ok(raw) => match Self::decode_row(raw) {
                    Ok(alert) => results.push(alert),
                    Err(e) => {
                        tracing::warn!(error = %e, "skipping corrupt stored alert row");
                    }
                },
                Err(e) => {
                    tracing::warn!(error = %e, "skipping unreadable alert row");
                }
            }
        }

        Ok(results)
    }

    /// Queries alerts applying severity, detector, text search, and trusted-rule suppression in SQL.
    pub fn query_filtered(&self, filter: &AlertFilter) -> Result<Vec<StoredAlert>, StorageError> {
        if filter.limit == 0 {
            return Ok(Vec::new());
        }

        let mut sql = String::from(
            "SELECT a.id, a.timestamp, a.severity, a.detector, a.title,
                    a.description, a.src_ip, a.dst_ip, a.dst_port, a.metadata
             FROM alerts a
             LEFT JOIN devices d ON d.ip = a.src_ip
             WHERE a.severity_rank >= ?1",
        );
        let min_rank = filter.min_severity.unwrap_or(Severity::Low).rank();
        let mut bind: Vec<SqlValue> = vec![SqlValue::Integer(min_rank)];

        if let Some(ref det) = filter.detector {
            let trimmed = det.trim();
            if !trimmed.is_empty() {
                let idx = bind.len() + 1;
                sql.push_str(&format!(" AND LOWER(a.detector) = LOWER(?{idx})"));
                bind.push(SqlValue::Text(trimmed.to_string()));
            }
        }

        if !filter.include_trusted {
            sql.push_str(
                " AND NOT EXISTS (
                    SELECT 1 FROM trusted_rules tr
                    WHERE tr.src_ip = a.src_ip
                      AND tr.detector = a.detector
                      AND tr.target = (
                          CASE
                            WHEN a.detector = 'live_connection' THEN
                              a.dst_ip || ':' || a.dst_port || ':' || LOWER(TRIM(COALESCE(
                                CASE WHEN json_valid(a.metadata) AND json_type(a.metadata, '$.process_name') = 'text'
                                  THEN json_extract(a.metadata, '$.process_name')
                                END, ''
                              )))
                            WHEN a.detector = 'new_device' THEN
                              COALESCE(
                                CASE WHEN json_valid(a.metadata) AND json_type(a.metadata, '$.src_mac') = 'text'
                                  THEN UPPER(NULLIF(TRIM(json_extract(a.metadata, '$.src_mac')), ''))
                                END,
                                a.src_ip
                              )
                            WHEN json_valid(a.metadata) AND json_type(a.metadata, '$.base_domain') = 'text' THEN
                              LOWER(json_extract(a.metadata, '$.base_domain'))
                            WHEN json_valid(a.metadata) AND json_type(a.metadata, '$.sni') = 'text' THEN
                              LOWER(json_extract(a.metadata, '$.sni'))
                            WHEN json_valid(a.metadata) AND json_type(a.metadata, '$.query') = 'text' THEN
                              LOWER(json_extract(a.metadata, '$.query'))
                            ELSE a.dst_ip
                          END
                      )
                )",
            );
        }

        if let Some(ref q) = filter.query {
            let trimmed = q.trim();
            if !trimmed.is_empty() {
                let idx = bind.len() + 1;
                sql.push_str(&format!(
                    " AND (
                        a.src_ip LIKE ?{idx} ESCAPE '\\'
                        OR a.dst_ip LIKE ?{idx} ESCAPE '\\'
                        OR CAST(a.dst_port AS TEXT) LIKE ?{idx} ESCAPE '\\'
                        OR a.detector LIKE ?{idx} ESCAPE '\\'
                        OR a.title LIKE ?{idx} ESCAPE '\\'
                        OR a.description LIKE ?{idx} ESCAPE '\\'
                        OR a.metadata LIKE ?{idx} ESCAPE '\\'
                        OR COALESCE(d.custom_name, '') LIKE ?{idx} ESCAPE '\\'
                        OR COALESCE(d.auto_name, '') LIKE ?{idx} ESCAPE '\\'
                        OR COALESCE(d.vendor, '') LIKE ?{idx} ESCAPE '\\'
                    )"
                ));
                bind.push(SqlValue::Text(escape_like_pattern(trimmed)));
            }
        }

        let limit_idx = bind.len() + 1;
        sql.push_str(&format!(
            " ORDER BY a.timestamp DESC, a.id DESC LIMIT ?{limit_idx}"
        ));
        let limit_i64 = i64::try_from(filter.limit).unwrap_or(i64::MAX);
        bind.push(SqlValue::Integer(limit_i64));

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(bind), |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, String>(9)?,
            ))
        })?;

        let mut results = Vec::new();
        for row in rows {
            match row {
                Ok(raw) => match Self::decode_row(raw) {
                    Ok(alert) => results.push(alert),
                    Err(e) => {
                        tracing::warn!(error = %e, "skipping corrupt stored alert row");
                    }
                },
                Err(e) => {
                    tracing::warn!(error = %e, "skipping unreadable alert row");
                }
            }
        }

        Ok(results)
    }
}

/// [`AlertSink`] adapter that persists every emitted alert into SQLite.
pub struct SqliteAlertSink {
    store: SqliteAlertStore,
}

impl SqliteAlertSink {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        Ok(Self {
            store: SqliteAlertStore::open(path)?,
        })
    }

    pub fn new(store: SqliteAlertStore) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &SqliteAlertStore {
        &self.store
    }

    pub fn into_inner(self) -> SqliteAlertStore {
        self.store
    }
}

impl AlertSink for SqliteAlertSink {
    fn emit(&mut self, alert: &Alert) -> Result<(), AlertError> {
        self.store
            .insert(alert)
            .map_err(|e| AlertError::Storage(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_alert(ts_us: u64, severity: Severity, title: &str, dst_port: u16) -> Alert {
        Alert::from_packet_time(
            ts_us,
            severity,
            "port_scan",
            title,
            "detected activity",
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            dst_port,
            serde_json::json!({ "ports": 20 }),
        )
    }

    #[test]
    fn insert_and_query_recent_with_limit_and_severity() {
        let store = SqliteAlertStore::open_in_memory().expect("open in-memory db");

        store
            .insert(&make_alert(
                1_700_000_001_000_000,
                Severity::Low,
                "low-1",
                80,
            ))
            .unwrap();
        store
            .insert(&make_alert(
                1_700_000_002_000_000,
                Severity::Medium,
                "med-1",
                443,
            ))
            .unwrap();
        store
            .insert(&make_alert(
                1_700_000_003_000_000,
                Severity::High,
                "high-1",
                22,
            ))
            .unwrap();
        store
            .insert(&make_alert(
                1_700_000_004_000_000,
                Severity::Critical,
                "crit-1",
                53,
            ))
            .unwrap();

        let all = store.query_recent(10, None).unwrap();
        assert_eq!(all.len(), 4);
        assert_eq!(all[0].alert.title, "crit-1");
        assert_eq!(
            store.get_by_id(all[0].id).unwrap().unwrap().alert.title,
            "crit-1"
        );
        assert!(store.get_by_id(999_999).unwrap().is_none());
        assert_eq!(all[3].alert.title, "low-1");
        assert_eq!(all[0].alert.dst_port, 53);
        assert_eq!(all[0].alert.metadata["ports"], 20);

        let top_two = store.query_recent(2, None).unwrap();
        assert_eq!(top_two.len(), 2);
        assert_eq!(top_two[0].alert.title, "crit-1");
        assert_eq!(top_two[1].alert.title, "high-1");

        let high_plus = store.query_recent(10, Some(Severity::High)).unwrap();
        assert_eq!(high_plus.len(), 2);
        assert_eq!(high_plus[0].alert.severity, Severity::Critical);
        assert_eq!(high_plus[1].alert.severity, Severity::High);

        assert!(store.query_recent(0, None).unwrap().is_empty());

        let cleared = store.clear_all().unwrap();
        assert_eq!(cleared, 4);
        assert!(store.query_recent(10, None).unwrap().is_empty());
    }

    #[test]
    fn device_names_and_trusted_rules_persist() {
        let store = SqliteAlertStore::open_in_memory().expect("open in-memory db");
        store
            .upsert_device_auto(
                "192.168.1.88",
                Some("Ofis-Laptop"),
                Some("A4:5E:60:11:22:33"),
                Some("Apple"),
            )
            .unwrap();
        assert_eq!(
            store.list_devices().unwrap()["192.168.1.88"].display_name(),
            Some("Ofis-Laptop")
        );

        // Custom user name takes precedence over auto-discovered DHCP name.
        store
            .set_device_name("192.168.1.88", "Ayşe'nin MacBook'u")
            .unwrap();
        let dev = store.list_devices().unwrap();
        assert_eq!(
            dev["192.168.1.88"].display_name(),
            Some("Ayşe'nin MacBook'u")
        );
        assert_eq!(dev["192.168.1.88"].vendor.as_deref(), Some("Apple"));

        store
            .add_trusted_rule("192.168.1.88", "data_exfiltration", "drive.google.com")
            .unwrap();
        let rules = store.list_trusted_rules().unwrap();
        assert!(rules.contains(&(
            "192.168.1.88".to_string(),
            "data_exfiltration".to_string(),
            "drive.google.com".to_string(),
        )));

        assert_eq!(store.clear_trusted_rules().unwrap(), 1);
        assert!(store.list_trusted_rules().unwrap().is_empty());
    }

    #[test]
    fn sqlite_file_uses_wal_mode_and_sink_persists() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let db_path = std::env::temp_dir().join(format!(
            "wirewarden_test_{}_{}.db",
            std::process::id(),
            nanos
        ));

        {
            let mut sink = SqliteAlertSink::open(&db_path).expect("open sqlite sink");
            assert_eq!(sink.store().journal_mode().unwrap().to_lowercase(), "wal");
            sink.emit(&make_alert(
                1_700_000_010_000_000,
                Severity::High,
                "sink-alert",
                8080,
            ))
            .unwrap();
        }

        let reopened = SqliteAlertStore::open(&db_path).expect("reopen sqlite store");
        let rows = reopened.query_recent(5, None).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].alert.title, "sink-alert");
        assert_eq!(rows[0].alert.severity, Severity::High);
        assert_eq!(rows[0].alert.dst_port, 8080);

        drop(reopened);
        let _ = fs::remove_file(&db_path);
        let _ = fs::remove_file(db_path.with_extension("db-wal"));
        let _ = fs::remove_file(db_path.with_extension("db-shm"));
    }

    #[test]
    fn upsert_device_auto_overwrites_stale_fields_on_dhcp_mac_change() {
        let store = SqliteAlertStore::open_in_memory().unwrap();
        store
            .upsert_device_auto(
                "192.168.1.42",
                Some("Old-Laptop"),
                Some("AA:BB:CC:11:22:33"),
                Some("Apple"),
            )
            .unwrap();
        // Same MAC keeps existing COALESCE values when incoming fields are None.
        store
            .upsert_device_auto("192.168.1.42", None, Some("aa:bb:cc:11:22:33"), None)
            .unwrap();
        let dev = store.list_devices().unwrap()["192.168.1.42"].clone();
        assert_eq!(dev.auto_name.as_deref(), Some("Old-Laptop"));
        assert_eq!(dev.vendor.as_deref(), Some("Apple"));

        // Different MAC overwrites stale vendor & auto_name even when incoming fields are None.
        store
            .upsert_device_auto("192.168.1.42", None, Some("DD:EE:FF:44:55:66"), None)
            .unwrap();
        let replaced = store.list_devices().unwrap()["192.168.1.42"].clone();
        assert_eq!(replaced.mac.as_deref(), Some("DD:EE:FF:44:55:66"));
        assert_eq!(replaced.auto_name, None);
        assert_eq!(replaced.vendor, None);
    }

    #[test]
    fn query_recent_skips_corrupt_rows_and_clear_demo_uses_json_extract() {
        let mut store = SqliteAlertStore::open_in_memory().unwrap();
        let valid = make_alert(1_700_000_001_000_000, Severity::High, "valid-alert", 443);
        let mut demo = make_alert(1_700_000_002_000_000, Severity::Low, "demo-alert", 80);
        demo.metadata = serde_json::json!({ "source": "demo" });
        store.insert_batch(&[valid, demo]).unwrap();

        // Inject a corrupt row (invalid IP and invalid JSON).
        store
            .conn
            .execute(
                "INSERT INTO alerts (
                    timestamp, severity, severity_rank, detector, title,
                    description, src_ip, dst_ip, dst_port, metadata
                ) VALUES ('2025-01-01T00:00:00Z', 'high', 3, 'port_scan', 'bad',
                          'bad', 'not-an-ip', '10.0.0.1', 80, '{not-json')",
                [],
            )
            .unwrap();

        let rows = store.query_recent(10, None).unwrap();
        assert_eq!(rows.len(), 2);

        let cleared = store.clear_demo_alerts().unwrap();
        assert_eq!(cleared, 1);
        let remaining = store.query_recent(10, None).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].alert.title, "valid-alert");
    }

    #[test]
    fn query_filtered_pushes_detector_search_and_trusted_suppression_to_sql() {
        let store = SqliteAlertStore::open_in_memory().unwrap();
        store.set_device_name("192.168.1.10", "Kitchen-PC").unwrap();

        let mut scan = make_alert(1_700_000_001_000_000, Severity::Medium, "scan-1", 22);
        scan.detector = "port_scan".to_string();
        let mut dns = make_alert(1_700_000_002_000_000, Severity::High, "dns-1", 53);
        dns.detector = "dns_tunneling".to_string();
        dns.metadata = serde_json::json!({ "base_domain": "secret.example.org" });
        let mut live = make_alert(1_700_000_003_000_000, Severity::High, "live-1", 4444);
        live.detector = "live_connection".to_string();
        live.metadata = serde_json::json!({ "process_name": "nc.exe" });

        store.insert(&scan).unwrap();
        store.insert(&dns).unwrap();
        store.insert(&live).unwrap();

        // Filter by detector & severity.
        let only_dns = store
            .query_filtered(&AlertFilter {
                limit: 10,
                min_severity: Some(Severity::High),
                detector: Some("dns_tunneling".to_string()),
                query: None,
                include_trusted: false,
            })
            .unwrap();
        assert_eq!(only_dns.len(), 1);
        assert_eq!(only_dns[0].alert.title, "dns-1");

        // Search matches joined custom device name and escapes LIKE wildcards.
        let by_device = store
            .query_filtered(&AlertFilter {
                limit: 10,
                query: Some("kitchen".to_string()),
                include_trusted: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(by_device.len(), 3);

        let wildcard = store
            .query_filtered(&AlertFilter {
                limit: 10,
                query: Some("%".to_string()),
                include_trusted: true,
                ..Default::default()
            })
            .unwrap();
        assert!(wildcard.is_empty());

        // Trusted rule suppression for DNS base_domain and live_connection dst:port:proc.
        store
            .add_trusted_rule("192.168.1.10", "dns_tunneling", "secret.example.org")
            .unwrap();
        store
            .add_trusted_rule("192.168.1.10", "live_connection", "10.0.0.5:4444:nc.exe")
            .unwrap();

        let unsuppressed = store
            .query_filtered(&AlertFilter {
                limit: 10,
                include_trusted: false,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(unsuppressed.len(), 1);
        assert_eq!(unsuppressed[0].alert.title, "scan-1");

        let with_trusted = store
            .query_filtered(&AlertFilter {
                limit: 10,
                include_trusted: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(with_trusted.len(), 3);

        // Detailed trusted rules list & delete by ID.
        let detailed = store.list_trusted_rules_detailed().unwrap();
        assert_eq!(detailed.len(), 2);
        assert!(store.delete_trusted_rule(detailed[0].id).unwrap());
        assert!(!store.delete_trusted_rule(detailed[0].id).unwrap());
        assert_eq!(store.list_trusted_rules_detailed().unwrap().len(), 1);
    }

    #[test]
    fn delete_device_removes_existing_and_returns_false_for_missing() {
        let store = SqliteAlertStore::open_in_memory().unwrap();
        store
            .upsert_device_auto(
                "192.168.1.42",
                Some("Office-Laptop"),
                Some("00:1B:21:11:22:33"),
                Some("Intel"),
            )
            .unwrap();

        let listed = store.list_devices().unwrap();
        assert!(listed.contains_key("192.168.1.42"));
        assert!(listed["192.168.1.42"].updated_at.is_some());

        assert!(store.delete_device("192.168.1.42").unwrap());
        assert!(!store.delete_device("192.168.1.42").unwrap());
        assert!(!store.delete_device("192.168.1.250").unwrap());
        assert!(store.list_devices().unwrap().is_empty());
    }

    #[test]
    fn query_filtered_suppresses_new_device_by_mac_or_ip_and_delete_clears_events() {
        let store = SqliteAlertStore::open_in_memory().unwrap();

        let ip_mac = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));
        let new_with_mac = Alert {
            timestamp: Utc::now(),
            severity: Severity::Medium,
            detector: "new_device".to_string(),
            title: "New device with MAC".to_string(),
            description: "joined".to_string(),
            src_ip: ip_mac,
            src_port: None,
            dst_ip: ip_mac,
            dst_port: 0,
            metadata: serde_json::json!({ "src_mac": "aa:bb:cc:dd:ee:42" }),
        };
        let ip_nomac = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 43));
        let new_without_mac = Alert {
            timestamp: Utc::now(),
            severity: Severity::Medium,
            detector: "new_device".to_string(),
            title: "New device without MAC".to_string(),
            description: "joined".to_string(),
            src_ip: ip_nomac,
            src_port: None,
            dst_ip: ip_nomac,
            dst_port: 0,
            metadata: serde_json::json!({ "src_mac": "   " }),
        };
        store.insert(&new_with_mac).unwrap();
        store.insert(&new_without_mac).unwrap();

        store
            .add_trusted_rule("192.168.1.42", "new_device", "AA:BB:CC:DD:EE:42")
            .unwrap();
        store
            .add_trusted_rule("192.168.1.43", "new_device", "192.168.1.43")
            .unwrap();

        let unsuppressed = store
            .query_filtered(&AlertFilter {
                limit: 10,
                detector: Some("new_device".to_string()),
                include_trusted: false,
                ..Default::default()
            })
            .unwrap();
        assert!(unsuppressed.is_empty());

        let with_trusted = store
            .query_filtered(&AlertFilter {
                limit: 10,
                detector: Some("new_device".to_string()),
                include_trusted: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(with_trusted.len(), 2);

        store
            .upsert_device_auto(
                "192.168.1.42",
                Some("Guest"),
                Some("AA:BB:CC:DD:EE:42"),
                Some("Apple"),
            )
            .unwrap();
        store
            .record_device_event("192.168.1.42", Some("AA:BB:CC:DD:EE:42"), "first_seen")
            .unwrap();
        store
            .record_device_event("192.168.1.99", None, "first_seen")
            .unwrap();

        assert!(store.delete_device("192.168.1.42").unwrap());
        assert!(store
            .list_device_events("192.168.1.42", 10)
            .unwrap()
            .is_empty());
        assert_eq!(
            store.list_device_events("192.168.1.99", 10).unwrap().len(),
            1
        );
    }

    #[test]
    fn prune_old_alerts_keeps_newest_rows() {
        let store = SqliteAlertStore::open_in_memory().unwrap();
        for i in 1..=5u64 {
            store
                .insert(&make_alert(
                    1_700_000_000_000_000 + i * 1_000_000,
                    Severity::Medium,
                    &format!("alert-{i}"),
                    80,
                ))
                .unwrap();
        }
        let pruned = store.prune_old_alerts(2).unwrap();
        assert_eq!(pruned, 3);
        let remaining = store.query_recent(10, None).unwrap();
        assert_eq!(remaining.len(), 2);
        assert_eq!(remaining[0].alert.title, "alert-5");
        assert_eq!(remaining[1].alert.title, "alert-4");
    }

    #[cfg(unix)]
    #[test]
    fn sqlite_db_files_use_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let db_path = std::env::temp_dir().join(format!(
            "wirewarden_perm_test_{}_{}.db",
            std::process::id(),
            nanos
        ));
        let store = SqliteAlertStore::open(&db_path).unwrap();
        let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        drop(store);
        let _ = fs::remove_file(&db_path);
        let mut wal = db_path.as_os_str().to_os_string();
        wal.push("-wal");
        let _ = fs::remove_file(wal);
        let mut shm = db_path.as_os_str().to_os_string();
        shm.push("-shm");
        let _ = fs::remove_file(shm);
    }

    #[test]
    fn devices_migration_adds_and_backfills_first_seen() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE devices (
                ip TEXT PRIMARY KEY,
                custom_name TEXT,
                auto_name TEXT,
                mac TEXT,
                vendor TEXT,
                updated_at TEXT NOT NULL
            );
            INSERT INTO devices (ip, custom_name, auto_name, mac, vendor, updated_at)
            VALUES ('192.168.1.5', 'NAS', NULL, '00:11:22:33:44:55', 'Synology', '2026-01-01T00:00:00Z');",
        )
        .unwrap();

        let store = SqliteAlertStore::init(conn).unwrap();
        let devs = store.list_devices().unwrap();
        let nas = &devs["192.168.1.5"];
        assert_eq!(nas.first_seen.as_deref(), Some("2026-01-01T00:00:00Z"));
        assert_eq!(nas.updated_at.as_deref(), Some("2026-01-01T00:00:00Z"));
    }

    #[test]
    fn upsert_device_auto_with_status_preserves_first_seen_and_counts() {
        let store = SqliteAlertStore::open_in_memory().unwrap();
        assert_eq!(store.count_devices().unwrap(), 0);

        let inserted = store
            .upsert_device_auto_with_status(
                "192.168.1.20",
                Some("Laptop"),
                Some("AA:BB:CC:00:00:01"),
                Some("Apple"),
            )
            .unwrap();
        assert!(inserted);
        assert_eq!(store.count_devices().unwrap(), 1);

        // Pin first_seen to an earlier timestamp to verify updates preserve it.
        store
            .conn
            .execute(
                "UPDATE devices SET first_seen = '2025-06-01T12:00:00Z' WHERE ip = '192.168.1.20'",
                [],
            )
            .unwrap();

        let inserted_again = store
            .upsert_device_auto_with_status(
                "192.168.1.20",
                Some("Laptop-Renamed"),
                Some("AA:BB:CC:00:00:01"),
                Some("Apple"),
            )
            .unwrap();
        assert!(!inserted_again);
        assert_eq!(
            store.list_devices().unwrap()["192.168.1.20"]
                .first_seen
                .as_deref(),
            Some("2025-06-01T12:00:00Z")
        );

        // set_device_name preserves first_seen on update and populates it on new insert.
        store.set_device_name("192.168.1.20", "My Laptop").unwrap();
        assert_eq!(
            store.list_devices().unwrap()["192.168.1.20"]
                .first_seen
                .as_deref(),
            Some("2025-06-01T12:00:00Z")
        );
        store.set_device_name("192.168.1.21", "Router").unwrap();
        assert!(store.list_devices().unwrap()["192.168.1.21"]
            .first_seen
            .is_some());
        assert_eq!(store.count_devices().unwrap(), 2);

        // count_new_devices_since handles RFC3339 boundaries including subsecond precision.
        assert_eq!(
            store
                .count_new_devices_since("2025-06-01T12:00:00Z")
                .unwrap(),
            2
        );
        assert_eq!(
            store
                .count_new_devices_since("2025-06-01T12:00:00.500Z")
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .count_new_devices_since("2099-01-01T00:00:00Z")
                .unwrap(),
            0
        );
    }

    #[test]
    fn device_events_record_list_and_prune() {
        let store = SqliteAlertStore::open_in_memory().unwrap();
        store
            .record_device_event("192.168.1.10", Some("AA:BB:CC:11:22:33"), "joined")
            .unwrap();
        store
            .record_device_event("192.168.1.10", Some("AA:BB:CC:11:22:33"), "seen")
            .unwrap();
        store
            .record_device_event("192.168.1.99", None, "joined")
            .unwrap();
        store
            .record_device_event("192.168.1.10", Some("AA:BB:CC:11:22:33"), "left")
            .unwrap();

        let events = store.list_device_events("192.168.1.10", 10).unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].event_type, "left");
        assert_eq!(events[1].event_type, "seen");
        assert_eq!(events[2].event_type, "joined");
        assert_eq!(events[0].mac.as_deref(), Some("AA:BB:CC:11:22:33"));
        assert!(store
            .list_device_events("192.168.1.10", 0)
            .unwrap()
            .is_empty());

        let pruned = store.prune_old_device_events(2).unwrap();
        assert_eq!(pruned, 2);
        let remaining_10 = store.list_device_events("192.168.1.10", 10).unwrap();
        let remaining_99 = store.list_device_events("192.168.1.99", 10).unwrap();
        assert_eq!(remaining_10.len(), 1);
        assert_eq!(remaining_10[0].event_type, "left");
        assert_eq!(remaining_99.len(), 1);

        assert_eq!(store.prune_old_device_events(0).unwrap(), 2);
        assert!(store
            .list_device_events("192.168.1.10", 10)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn query_alerts_since_filters_by_timestamp_and_normalizes_precision() {
        let store = SqliteAlertStore::open_in_memory().unwrap();
        let t1 = 1_700_000_000_000_000u64;
        let t2 = 1_700_000_000_500_000u64;
        let t3 = 1_700_000_002_000_000u64;
        store
            .insert(&make_alert(t1, Severity::Low, "a1", 80))
            .unwrap();
        store
            .insert(&make_alert(t2, Severity::High, "a2", 443))
            .unwrap();
        store
            .insert(&make_alert(t3, Severity::Critical, "a3", 22))
            .unwrap();

        let since_t1_secs = DateTime::<Utc>::from_timestamp(1_700_000_000, 0)
            .unwrap()
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        let res = store.query_alerts_since(&since_t1_secs, 10).unwrap();
        assert_eq!(res.len(), 3);
        assert_eq!(res[0].alert.title, "a3");
        assert_eq!(res[1].alert.title, "a2");
        assert_eq!(res[2].alert.title, "a1");

        let since_t2 = DateTime::<Utc>::from_timestamp(1_700_000_000, 500_000_000)
            .unwrap()
            .to_rfc3339_opts(SecondsFormat::Micros, true);
        let res2 = store.query_alerts_since(&since_t2, 10).unwrap();
        assert_eq!(res2.len(), 2);
        assert_eq!(res2[0].alert.title, "a3");
        assert_eq!(res2[1].alert.title, "a2");

        let limited = store.query_alerts_since(&since_t1_secs, 1).unwrap();
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].alert.title, "a3");
        assert!(store
            .query_alerts_since(&since_t1_secs, 0)
            .unwrap()
            .is_empty());
    }
}
