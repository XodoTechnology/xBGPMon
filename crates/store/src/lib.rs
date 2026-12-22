//! SQLite-backed persistence for xBGPMon.
//!
//! Single-writer model: all access goes through one `Connection`
//! guarded by a std Mutex. Queries are short; the API layer calls
//! them directly (no await while holding the lock).

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde_json::Value;
use std::sync::Mutex;
use xbgpmon_core::*;
use xbgpmon_pfx as pfx;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serde: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("{0}")]
    Msg(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// API key metadata returned to its owner (never the key itself).
#[derive(Debug, Clone, serde::Serialize)]
pub struct ApiKeyInfo {
    pub id: i64,
    /// Last 4 chars of the plaintext key, for display only.
    pub hint: String,
    pub name: String,
    pub created_at: String,
    pub last_used: Option<String>,
}

pub struct Store {
    conn: Mutex<Connection>,
}

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS watches (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    prefix      TEXT NOT NULL UNIQUE,
    asn         INTEGER,
    label       TEXT,
    grp         TEXT,
    monitors    TEXT NOT NULL DEFAULT '{}',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_watches_enabled ON watches(enabled);

CREATE TABLE IF NOT EXISTS monitors (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    kind        TEXT NOT NULL,
    channel     TEXT NOT NULL DEFAULT 'default',
    enabled     INTEGER NOT NULL DEFAULT 1,
    params      TEXT NOT NULL DEFAULT '{}',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    kind            TEXT NOT NULL,
    severity        TEXT NOT NULL,
    state           TEXT NOT NULL DEFAULT 'open',
    watch_id        INTEGER REFERENCES watches(id) ON DELETE SET NULL,
    prefix          TEXT,
    asn             INTEGER,
    summary         TEXT NOT NULL,
    detail          TEXT NOT NULL DEFAULT '{}',
    grp             TEXT,
    dedup_key       TEXT NOT NULL,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    count           INTEGER NOT NULL DEFAULT 1,
    acked_by        TEXT,
    acked_at        TEXT,
    silenced_until  TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_state ON alerts(state);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(dedup_key);
CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen);
CREATE INDEX IF NOT EXISTS idx_alerts_watch ON alerts(watch_id);

CREATE TABLE IF NOT EXISTS users (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT NOT NULL UNIQUE,
    pass_hash    TEXT NOT NULL,
    role         TEXT NOT NULL DEFAULT 'user',
    created_at   TEXT NOT NULL,
    last_login   TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    token       TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS api_keys (
    key         TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    last_used   TEXT
);

CREATE TABLE IF NOT EXISTS layouts (
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    data        TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (user_id, name)
);

CREATE TABLE IF NOT EXISTS kv (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifiers (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL UNIQUE,
    url           TEXT NOT NULL,
    secret        TEXT,
    fmt           TEXT NOT NULL DEFAULT 'json',
    min_severity  TEXT NOT NULL DEFAULT 'info',
    groups        TEXT NOT NULL DEFAULT '[]',
    config        TEXT NOT NULL DEFAULT '{}',
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_queue (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    notifier_id   INTEGER NOT NULL,
    body          TEXT NOT NULL,
    content_type  TEXT NOT NULL,
    attempts      INTEGER NOT NULL DEFAULT 0,
    next_attempt  INTEGER NOT NULL,
    last_error    TEXT,
    dead          INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    delivered_at  TEXT
);
CREATE INDEX IF NOT EXISTS idx_wq_due ON webhook_queue(dead, next_attempt);

-- UI-managed BGP sources. Rows shadow same-named entries from the
-- TOML config's sources[] (full replace: kind/enabled/params); rows
-- without a config counterpart are purely UI-managed.
CREATE TABLE IF NOT EXISTS sources (
    name       TEXT PRIMARY KEY,
    kind       TEXT NOT NULL,
    enabled    INTEGER NOT NULL DEFAULT 1,
    params     TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"#;

impl Store {
    pub fn open(path: &str) -> Result<Self> {
        let conn = if path == ":memory:" {
            Connection::open_in_memory()?
        } else {
            if let Some(parent) = std::path::Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|e| StoreError::Msg(e.to_string()))?;
                }
            }
            Connection::open(path)?
        };
        conn.execute_batch(SCHEMA)?;
        // Idempotent column migrations for tables created before a
        // column was added (CREATE TABLE IF NOT EXISTS won't alter).
        for ddl in [
            "ALTER TABLE notifiers ADD COLUMN groups TEXT NOT NULL DEFAULT '[]'",
            "ALTER TABLE api_keys ADD COLUMN hint TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE notifiers ADD COLUMN config TEXT NOT NULL DEFAULT '{}'",
        ] {
            if let Err(e) = conn.execute_batch(ddl) {
                if !e.to_string().contains("duplicate column") {
                    return Err(e.into());
                }
            }
        }
        migrate_api_keys(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ---------- kv ----------

    pub fn kv_get(&self, k: &str) -> Result<Option<String>> {
        let c = self.lock();
        Ok(c.query_row("SELECT v FROM kv WHERE k=?1", params![k], |r| r.get(0))
            .optional()?)
    }

    pub fn kv_set(&self, k: &str, v: &str) -> Result<()> {
        let c = self.lock();
        c.execute(
            "INSERT INTO kv(k,v) VALUES(?1,?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            params![k, v],
        )?;
        Ok(())
    }

    // ---------- watches ----------

    pub fn list_watches(&self, include_disabled: bool) -> Result<Vec<Watch>> {
        let c = self.lock();
        let sql = if include_disabled {
            "SELECT * FROM watches ORDER BY prefix"
        } else {
            "SELECT * FROM watches WHERE enabled=1 ORDER BY prefix"
        };
        let mut st = c.prepare(sql)?;
        let rows = st.query_map([], watch_row)?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn get_watch(&self, id: i64) -> Result<Option<Watch>> {
        let c = self.lock();
        Ok(c
            .query_row("SELECT * FROM watches WHERE id=?1", params![id], watch_row)
            .optional()?)
    }

    pub fn upsert_watch(&self, w: &mut Watch) -> Result<i64> {
        // canonicalize prefix text
        let pr = pfx::range(&w.prefix)
            .ok_or_else(|| StoreError::Msg(format!("bad prefix {}", w.prefix)))?;
        w.prefix = pr.text;
        w.pfx = Some(Prefix::new(pr.afi, pr.len, pr.start));
        let now = Utc::now().to_rfc3339();
        let monitors = serde_json::to_string(&w.monitors)?;
        let c = self.lock();
        // w.id != 0 means "update THIS row" (PUT /watches/{id}); the
        // prefix UNIQUE constraint must not silently retarget the
        // write at a different watch. w.id == 0 keeps the historic
        // upsert-by-prefix semantics used by POST and bulk import.
        let existing: Option<i64> = if w.id != 0 {
            let row: Option<i64> = c
                .query_row(
                    "SELECT id FROM watches WHERE id=?1",
                    params![w.id],
                    |r| r.get(0),
                )
                .optional()?;
            if row.is_none() {
                return Err(StoreError::Msg(format!("watch {} not found", w.id)));
            }
            let clash: Option<i64> = c
                .query_row(
                    "SELECT id FROM watches WHERE prefix=?1 AND id != ?2",
                    params![w.prefix, w.id],
                    |r| r.get(0),
                )
                .optional()?;
            if clash.is_some() {
                return Err(StoreError::Msg(format!(
                    "prefix {} is already watched",
                    w.prefix
                )));
            }
            Some(w.id)
        } else {
            c.query_row(
                "SELECT id FROM watches WHERE prefix=?1",
                params![w.prefix],
                |r| r.get(0),
            )
            .optional()?
        };
        let id = if let Some(id) = existing {
            c.execute(
                "UPDATE watches SET prefix=?2,asn=?3,label=?4,grp=?5,monitors=?6,enabled=?7,updated_at=?8 WHERE id=?1",
                params![
                    id,
                    w.prefix,
                    w.asn.map(|v| v as i64),
                    w.label,
                    w.group,
                    monitors,
                    w.enabled as i64,
                    now
                ],
            )?;
            id
        } else {
            c.execute(
                "INSERT INTO watches(prefix,asn,label,grp,monitors,enabled,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?7)",
                params![
                    w.prefix,
                    w.asn.map(|v| v as i64),
                    w.label,
                    w.group,
                    monitors,
                    w.enabled as i64,
                    now
                ],
            )?;
            c.last_insert_rowid()
        };
        w.id = id;
        w.created_at = now.clone();
        w.updated_at = now;
        Ok(id)
    }

    pub fn delete_watch(&self, id: i64) -> Result<bool> {
        let c = self.lock();
        Ok(c.execute("DELETE FROM watches WHERE id=?1", params![id])? > 0)
    }

    // ---------- monitors ----------

    pub fn list_monitors(&self) -> Result<Vec<MonitorInstance>> {
        let c = self.lock();
        let mut st = c.prepare("SELECT * FROM monitors ORDER BY name")?;
        let rows = st.query_map([], monitor_row)?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn upsert_monitor(&self, m: &mut MonitorInstance) -> Result<i64> {
        let now = Utc::now().to_rfc3339();
        let params = serde_json::to_string(&m.params)?;
        let c = self.lock();
        // Same id-vs-name keying rule as watches: m.id != 0 updates
        // that row and the name must not collide with another
        // monitor; m.id == 0 upserts by name.
        let existing: Option<i64> = if m.id != 0 {
            let row: Option<i64> = c
                .query_row(
                    "SELECT id FROM monitors WHERE id=?1",
                    params![m.id],
                    |r| r.get(0),
                )
                .optional()?;
            if row.is_none() {
                return Err(StoreError::Msg(format!("monitor {} not found", m.id)));
            }
            let clash: Option<i64> = c
                .query_row(
                    "SELECT id FROM monitors WHERE name=?1 AND id != ?2",
                    params![m.name, m.id],
                    |r| r.get(0),
                )
                .optional()?;
            if clash.is_some() {
                return Err(StoreError::Msg(format!(
                    "monitor name '{}' is taken",
                    m.name
                )));
            }
            Some(m.id)
        } else {
            c.query_row(
                "SELECT id FROM monitors WHERE name=?1",
                params![m.name],
                |r| r.get(0),
            )
            .optional()?
        };
        let id = if let Some(id) = existing {
            c.execute(
                "UPDATE monitors SET name=?2,kind=?3,channel=?4,enabled=?5,params=?6,updated_at=?7 WHERE id=?1",
                params![id, m.name, m.kind, m.channel, m.enabled as i64, params, now],
            )?;
            id
        } else {
            c.execute(
                "INSERT INTO monitors(name,kind,channel,enabled,params,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,?6,?6)",
                params![m.name, m.kind, m.channel, m.enabled as i64, params, now],
            )?;
            c.last_insert_rowid()
        };
        m.id = id;
        m.updated_at = now;
        Ok(id)
    }

    pub fn delete_monitor(&self, id: i64) -> Result<bool> {
        let c = self.lock();
        Ok(c.execute("DELETE FROM monitors WHERE id=?1", params![id])? > 0)
    }

    // ---------- notifiers ----------

    pub fn list_notifiers(&self) -> Result<Vec<Notifier>> {
        let c = self.lock();
        let mut st = c.prepare("SELECT * FROM notifiers ORDER BY name")?;
        let rows = st.query_map([], notifier_row)?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn get_notifier(&self, id: i64) -> Result<Option<Notifier>> {
        let c = self.lock();
        c.query_row(
            "SELECT * FROM notifiers WHERE id=?1",
            params![id],
            notifier_row,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn upsert_notifier(&self, n: &mut Notifier) -> Result<i64> {
        let now = Utc::now().to_rfc3339();
        let c = self.lock();
        // n.id != 0 updates that row (name must be free of other
        // rows); n.id == 0 upserts by name.
        let existing: Option<i64> = if n.id != 0 {
            let row: Option<i64> = c
                .query_row(
                    "SELECT id FROM notifiers WHERE id=?1",
                    params![n.id],
                    |r| r.get(0),
                )
                .optional()?;
            if row.is_none() {
                return Err(StoreError::Msg(format!("notifier {} not found", n.id)));
            }
            let clash: Option<i64> = c
                .query_row(
                    "SELECT id FROM notifiers WHERE name=?1 AND id != ?2",
                    params![n.name, n.id],
                    |r| r.get(0),
                )
                .optional()?;
            if clash.is_some() {
                return Err(StoreError::Msg(format!(
                    "notifier name '{}' is taken",
                    n.name
                )));
            }
            Some(n.id)
        } else {
            c.query_row(
                "SELECT id FROM notifiers WHERE name=?1",
                params![n.name],
                |r| r.get(0),
            )
            .optional()?
        };
        let id = if let Some(id) = existing {
            c.execute(
                "UPDATE notifiers SET name=?2,url=?3,secret=?4,fmt=?5,min_severity=?6,groups=?7,config=?8,enabled=?9 WHERE id=?1",
                params![
                    id,
                    n.name,
                    n.url,
                    n.secret,
                    n.format,
                    n.min_severity.as_str(),
                    serde_json::to_string(&n.groups)?,
                    serde_json::to_string(&n.config)?,
                    n.enabled as i64
                ],
            )?;
            id
        } else {
            c.execute(
                "INSERT INTO notifiers(name,url,secret,fmt,min_severity,groups,config,enabled,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    n.name,
                    n.url,
                    n.secret,
                    n.format,
                    n.min_severity.as_str(),
                    serde_json::to_string(&n.groups)?,
                    serde_json::to_string(&n.config)?,
                    n.enabled as i64,
                    now
                ],
            )?;
            c.last_insert_rowid()
        };
        n.id = id;
        n.created_at = now;
        Ok(id)
    }

    pub fn delete_notifier(&self, id: i64) -> Result<bool> {
        let c = self.lock();
        Ok(c.execute("DELETE FROM notifiers WHERE id=?1", params![id])? > 0)
    }

    // ---------- sources (UI-managed) ----------

    fn source_row(r: &Row<'_>) -> rusqlite::Result<SourceConfig> {
        let params_str: String = r.get(3)?;
        Ok(SourceConfig {
            name: r.get(0)?,
            kind: r.get(1)?,
            enabled: r.get::<_, i64>(2)? != 0,
            params: serde_json::from_str(&params_str).unwrap_or(Value::Null),
        })
    }

    pub fn list_sources(&self) -> Result<Vec<SourceConfig>> {
        let c = self.lock();
        let mut st = c.prepare("SELECT name,kind,enabled,params FROM sources ORDER BY name")?;
        let rows = st.query_map([], Self::source_row)?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn get_source(&self, name: &str) -> Result<Option<SourceConfig>> {
        let c = self.lock();
        c.query_row(
            "SELECT name,kind,enabled,params FROM sources WHERE name=?1",
            params![name],
            Self::source_row,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Upsert by name (name is the natural key).
    pub fn upsert_source(&self, s: &SourceConfig) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let c = self.lock();
        let params_str = serde_json::to_string(&s.params)?;
        c.execute(
            "INSERT INTO sources(name,kind,enabled,params,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,?5)
             ON CONFLICT(name) DO UPDATE SET kind=?2,enabled=?3,params=?4,updated_at=?5",
            params![s.name, s.kind, s.enabled as i64, params_str, now],
        )?;
        Ok(())
    }

    pub fn delete_source(&self, name: &str) -> Result<bool> {
        let c = self.lock();
        Ok(c.execute("DELETE FROM sources WHERE name=?1", params![name])? > 0)
    }

    // ---------- webhook delivery queue ----------

    /// Queue a failed webhook delivery for retry. First retry is
    /// scheduled `first_delay_secs` out.
    pub fn enqueue_webhook(
        &self,
        notifier_id: i64,
        body: &str,
        content_type: &str,
        first_delay_secs: i64,
    ) -> Result<()> {
        let c = self.lock();
        c.execute(
            "INSERT INTO webhook_queue(notifier_id,body,content_type,attempts,next_attempt,created_at) VALUES(?1,?2,?3,0,?4,?5)",
            params![
                notifier_id,
                body,
                content_type,
                Utc::now().timestamp() + first_delay_secs,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    /// Deliveries due for retry (not dead, next_attempt <= now).
    pub fn due_webhooks(&self, now: i64, limit: usize) -> Result<Vec<WebhookDelivery>> {
        let c = self.lock();
        let mut st = c.prepare(
            "SELECT id,notifier_id,body,content_type,attempts FROM webhook_queue \
             WHERE dead=0 AND delivered_at IS NULL AND next_attempt<=?1 \
             ORDER BY id LIMIT ?2",
        )?;
        let rows = st.query_map(params![now, limit as i64], |r| {
            Ok(WebhookDelivery {
                id: r.get(0)?,
                notifier_id: r.get(1)?,
                body: r.get(2)?,
                content_type: r.get(3)?,
                attempts: r.get(4)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Mark a queued delivery as successfully delivered.
    pub fn webhook_delivered(&self, id: i64) -> Result<()> {
        let c = self.lock();
        c.execute(
            "UPDATE webhook_queue SET delivered_at=?2 WHERE id=?1",
            params![id, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    /// Record a failed attempt: bump counter, schedule next try (or
    /// dead-letter when `dead` is set).
    pub fn webhook_retry(
        &self,
        id: i64,
        attempts: i64,
        next_attempt: i64,
        last_error: &str,
        dead: bool,
    ) -> Result<()> {
        let c = self.lock();
        c.execute(
            "UPDATE webhook_queue SET attempts=?2,next_attempt=?3,last_error=?4,dead=?5 WHERE id=?1",
            params![id, attempts, next_attempt, last_error, dead as i64],
        )?;
        Ok(())
    }

    /// (pending, dead-lettered) queue depth for metrics.
    pub fn webhook_queue_stats(&self) -> Result<(i64, i64)> {
        let c = self.lock();
        let pending: i64 = c.query_row(
            "SELECT COUNT(*) FROM webhook_queue WHERE dead=0 AND delivered_at IS NULL",
            [],
            |r| r.get(0),
        )?;
        let dead: i64 = c.query_row(
            "SELECT COUNT(*) FROM webhook_queue WHERE dead=1",
            [],
            |r| r.get(0),
        )?;
        Ok((pending, dead))
    }

    // ---------- alerts ----------

    /// Insert or bump an alert by dedup_key.
    ///
    /// If an alert with the same dedup_key exists in a non-resolved
    /// state, its last_seen/count are updated and the existing row is
    /// returned with `bumped=true` semantics encoded via `count`.
    /// Otherwise a new row is inserted.
    pub fn raise_alert(&self, a: &Alert) -> Result<(Alert, bool)> {
        let now = Utc::now().to_rfc3339();
        let detail = serde_json::to_string(&a.detail)?;
        let c = self.lock();
        // Find the most recent non-resolved alert with this key.
        let existing = c
            .query_row(
                "SELECT id FROM alerts WHERE dedup_key=?1 AND state != 'resolved'
                 ORDER BY id DESC LIMIT 1",
                params![a.dedup_key],
                |r| r.get::<_, i64>(0),
            )
            .optional()?;

        if let Some(id) = existing {
            c.execute(
                "UPDATE alerts SET last_seen=?2, count=count+1,
                    severity=CASE
                        WHEN ?3='critical' OR severity='critical' THEN 'critical'
                        WHEN ?3='high' OR severity='high' THEN 'high'
                        WHEN ?3='medium' OR severity='medium' THEN 'medium'
                        WHEN ?3='low' OR severity='low' THEN 'low'
                        ELSE 'info' END,
                    detail=?4, summary=?5
                 WHERE id=?1",
                params![
                    id,
                    now,
                    a.severity.as_str(),
                    detail,
                    a.summary
                ],
            )?;
            let alert = c
                .query_row("SELECT * FROM alerts WHERE id=?1", params![id], alert_row)
                .optional()?
                .ok_or_else(|| StoreError::Msg("alert vanished".into()))?;
            return Ok((alert, true));
        }

        c.execute(
            "INSERT INTO alerts(kind,severity,state,watch_id,prefix,asn,summary,detail,grp,dedup_key,first_seen,last_seen,count)
             VALUES(?1,?2,'open',?3,?4,?5,?6,?7,?8,?9,?10,?10,1)",
            params![
                a.kind,
                a.severity.as_str(),
                a.watch_id,
                a.prefix,
                a.asn.map(|v| v as i64),
                a.summary,
                detail,
                a.group,
                a.dedup_key,
                now
            ],
        )?;
        let id = c.last_insert_rowid();
        let alert = c
            .query_row("SELECT * FROM alerts WHERE id=?1", params![id], alert_row)?;
        Ok((alert, false))
    }

    /// Resolve all open alerts matching a predicate-free dedup set --
    /// used when a watched condition clears (e.g. prefix re-appears).
    /// Returns the ids of rows transitioned to resolved.
    pub fn resolve_alerts_by_keys(&self, keys: &[String]) -> Result<Vec<i64>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let c = self.lock();
        let now = Utc::now().to_rfc3339();
        let mut ids = Vec::new();
        {
            let mut st = c.prepare(
                "UPDATE alerts SET state='resolved', last_seen=?1 WHERE dedup_key=?2 AND state != 'resolved' RETURNING id",
            )?;
            for k in keys {
                let rows = st.query_map(params![now, k], |r| r.get::<_, i64>(0))?;
                for r in rows {
                    ids.push(r?);
                }
            }
        }
        Ok(ids)
    }

    /// Mark alerts resolved when their watch is deleted/disabled.
    /// Returns the ids of rows transitioned to resolved.
    pub fn resolve_alerts_for_watch(&self, watch_id: i64) -> Result<Vec<i64>> {
        let c = self.lock();
        let now = Utc::now().to_rfc3339();
        let mut st = c.prepare(
            "UPDATE alerts SET state='resolved', last_seen=?1 WHERE watch_id=?2 AND state != 'resolved' RETURNING id",
        )?;
        let rows = st.query_map(params![now, watch_id], |r| r.get::<_, i64>(0))?;
        let mut ids = Vec::new();
        for r in rows {
            ids.push(r?);
        }
        Ok(ids)
    }

    /// Delete resolved alerts last seen more than `days` ago.
    /// RFC3339 timestamps compare correctly as strings (all writes go
    /// through Utc::now().to_rfc3339()). Open alerts are kept.
    /// Returns the number of rows deleted.
    pub fn purge_resolved_alerts_older_than(&self, days: i64) -> Result<u64> {
        let cutoff = (chrono::Utc::now() - chrono::Duration::days(days)).to_rfc3339();
        let c = self.lock();
        Ok(c.execute(
            "DELETE FROM alerts WHERE state='resolved' AND last_seen < ?1",
            params![cutoff],
        )? as u64)
    }

    /// Delete expired sessions (expiry is checked at read time, but
    /// rows would otherwise accumulate forever).
    pub fn purge_expired_sessions(&self) -> Result<u64> {
        let c = self.lock();
        Ok(c.execute(
            "DELETE FROM sessions WHERE expires_at < ?1",
            params![Utc::now().to_rfc3339()],
        )? as u64)
    }

    /// Delete webhook_queue rows that are done with: delivered rows
    /// older than `delivered_days`, dead-lettered rows older than
    /// `dead_days` (dead rows are kept briefly for inspection).
    pub fn purge_webhook_queue(&self, delivered_days: i64, dead_days: i64) -> Result<u64> {
        let now = Utc::now();
        let delivered_cut = (now - chrono::Duration::days(delivered_days)).to_rfc3339();
        let dead_cut = (now - chrono::Duration::days(dead_days)).to_rfc3339();
        let c = self.lock();
        Ok(c.execute(
            "DELETE FROM webhook_queue WHERE \
             (delivered_at IS NOT NULL AND delivered_at < ?1) OR \
             (dead=1 AND created_at < ?2)",
            params![delivered_cut, dead_cut],
        )? as u64)
    }

    /// Count resolved alerts eligible for purge at `days` retention.
    pub fn count_purgeable_alerts(&self, days: i64) -> Result<u64> {
        let cutoff = (chrono::Utc::now() - chrono::Duration::days(days)).to_rfc3339();
        let c = self.lock();
        Ok(c.query_row(
            "SELECT COUNT(*) FROM alerts WHERE state='resolved' AND last_seen < ?1",
            params![cutoff],
            |r| r.get::<_, i64>(0),
        )? as u64)
    }

    pub fn list_alerts(
        &self,
        state: Option<&str>,
        kind: Option<&str>,
        prefix: Option<&str>,
        limit: u32,
        before_id: Option<i64>,
    ) -> Result<Vec<Alert>> {
        let c = self.lock();
        let mut sql = String::from("SELECT * FROM alerts WHERE 1=1");
        let mut binds: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        if let Some(s) = state {
            sql.push_str(" AND state=?");
            binds.push(Box::new(s.to_string()));
        }
        if let Some(k) = kind {
            sql.push_str(" AND kind=?");
            binds.push(Box::new(k.to_string()));
        }
        if let Some(p) = prefix {
            sql.push_str(" AND prefix=?");
            binds.push(Box::new(p.to_string()));
        }
        if let Some(b) = before_id {
            sql.push_str(" AND id<?");
            binds.push(Box::new(b));
        }
        sql.push_str(" ORDER BY id DESC LIMIT ?");
        binds.push(Box::new(limit.min(1000) as i64));
        let params_refs: Vec<&dyn rusqlite::ToSql> =
            binds.iter().map(|b| b.as_ref()).collect();
        let mut st = c.prepare(&sql)?;
        let rows = st.query_map(params_refs.as_slice(), alert_row)?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn count_alerts(&self, state: Option<&str>) -> Result<(u64, u64)> {
        let c = self.lock();
        let (open, total): (i64, i64) = if let Some(s) = state {
            (
                c.query_row(
                    "SELECT COUNT(*) FROM alerts WHERE state=?1",
                    params![s],
                    |r| r.get(0),
                )?,
                c.query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))?,
            )
        } else {
            (
                c.query_row(
                    "SELECT COUNT(*) FROM alerts WHERE state='open'",
                    [],
                    |r| r.get(0),
                )?,
                c.query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))?,
            )
        };
        Ok((open as u64, total as u64))
    }

    pub fn get_alert(&self, id: i64) -> Result<Option<Alert>> {
        let c = self.lock();
        Ok(c
            .query_row("SELECT * FROM alerts WHERE id=?1", params![id], alert_row)
            .optional()?)
    }

    pub fn set_alert_state(
        &self,
        id: i64,
        state: AlertState,
        actor: Option<&str>,
        silenced_until: Option<&str>,
    ) -> Result<Option<Alert>> {
        let c = self.lock();
        let now = Utc::now().to_rfc3339();
        c.execute(
            "UPDATE alerts SET state=?2, acked_by=COALESCE(?3,acked_by),
                acked_at=CASE WHEN ?2='acked' THEN ?4 ELSE acked_at END,
                silenced_until=?5, last_seen=CASE WHEN ?2='resolved' THEN ?4 ELSE last_seen END
             WHERE id=?1",
            params![
                id,
                serde_json::to_value(state)?.as_str().unwrap_or("open").to_string(),
                actor,
                now,
                silenced_until
            ],
        )?;
        c.query_row("SELECT * FROM alerts WHERE id=?1", params![id], alert_row)
            .optional()
            .map_err(Into::into)
    }

    // ---------- users / sessions / keys / layouts ----------

    pub fn user_count(&self) -> Result<u64> {
        let c = self.lock();
        Ok(c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get::<_, i64>(0))? as u64)
    }

    pub fn create_user(&self, username: &str, pass_hash: &str, role: &str) -> Result<i64> {
        let c = self.lock();
        let now = Utc::now().to_rfc3339();
        c.execute(
            "INSERT INTO users(username,pass_hash,role,created_at) VALUES(?1,?2,?3,?4)",
            params![username, pass_hash, role, now],
        )?;
        Ok(c.last_insert_rowid())
    }

    pub fn get_user_by_name(&self, username: &str) -> Result<Option<User>> {
        let c = self.lock();
        Ok(c
            .query_row(
                "SELECT * FROM users WHERE username=?1",
                params![username],
                user_row,
            )
            .optional()?)
    }

    pub fn get_user(&self, id: i64) -> Result<Option<User>> {
        let c = self.lock();
        Ok(c
            .query_row("SELECT * FROM users WHERE id=?1", params![id], user_row)
            .optional()?)
    }

    pub fn list_users(&self) -> Result<Vec<User>> {
        let c = self.lock();
        let mut st = c.prepare("SELECT * FROM users ORDER BY username")?;
        let rows = st.query_map([], user_row)?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn set_user_password(&self, user_id: i64, pass_hash: &str) -> Result<()> {
        let c = self.lock();
        c.execute(
            "UPDATE users SET pass_hash=?1 WHERE id=?2",
            params![pass_hash, user_id],
        )?;
        Ok(())
    }

    pub fn set_user_role(&self, user_id: i64, role: &str) -> Result<()> {
        let c = self.lock();
        c.execute("UPDATE users SET role=?1 WHERE id=?2", params![role, user_id])?;
        Ok(())
    }

    /// Remove a user plus their sessions and API keys. Returns false
    /// when no such user exists.
    pub fn delete_user(&self, user_id: i64) -> Result<bool> {
        let c = self.lock();
        let n = c.execute("DELETE FROM sessions WHERE user_id=?1", params![user_id])?;
        let _ = n;
        c.execute("DELETE FROM api_keys WHERE user_id=?1", params![user_id])?;
        let n = c.execute("DELETE FROM users WHERE id=?1", params![user_id])?;
        Ok(n > 0)
    }

    pub fn touch_login(&self, user_id: i64) -> Result<()> {
        let c = self.lock();
        c.execute(
            "UPDATE users SET last_login=?1 WHERE id=?2",
            params![Utc::now().to_rfc3339(), user_id],
        )?;
        Ok(())
    }

    pub fn create_session(&self, token: &str, user_id: i64, ttl_secs: i64) -> Result<()> {
        let c = self.lock();
        let now = Utc::now();
        let exp = now + chrono::Duration::seconds(ttl_secs);
        c.execute(
            "INSERT INTO sessions(token,user_id,created_at,expires_at) VALUES(?1,?2,?3,?4)",
            params![token, user_id, now.to_rfc3339(), exp.to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn session_user(&self, token: &str) -> Result<Option<User>> {
        let c = self.lock();
        let now = Utc::now().to_rfc3339();
        Ok(c
            .query_row(
                "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id
                 WHERE s.token=?1 AND s.expires_at > ?2",
                params![token, now],
                user_row,
            )
            .optional()?)
    }

    pub fn delete_session(&self, token: &str) -> Result<()> {
        let c = self.lock();
        c.execute("DELETE FROM sessions WHERE token=?1", params![token])?;
        Ok(())
    }

    /// Delete a user's sessions, optionally keeping one token (the
    /// caller's current session). Used on password changes so stolen
    /// sessions don't survive a credential rotation. Returns the
    /// number of sessions removed.
    pub fn delete_user_sessions(&self, user_id: i64, keep_token: Option<&str>) -> Result<usize> {
        let c = self.lock();
        let n = match keep_token {
            Some(t) => c.execute(
                "DELETE FROM sessions WHERE user_id=?1 AND token != ?2",
                params![user_id, t],
            )?,
            None => c.execute("DELETE FROM sessions WHERE user_id=?1", params![user_id])?,
        };
        Ok(n)
    }

    /// Store an API key. Only the SHA-256 hash is persisted; the
    /// plaintext is shown to the caller exactly once at creation.
    /// `hint` keeps the last 4 chars of the plaintext so the UI can
    /// show a recognizable suffix without exposing the key.
    pub fn create_api_key(&self, key: &str, user_id: i64, name: &str) -> Result<()> {
        let c = self.lock();
        let hint = key.chars().rev().take(4).collect::<String>().chars().rev().collect::<String>();
        c.execute(
            "INSERT INTO api_keys(key,hint,user_id,name,created_at) VALUES(?1,?2,?3,?4,?5)",
            params![
                hash_api_key(key),
                hint,
                user_id,
                name,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn api_key_user(&self, key: &str) -> Result<Option<User>> {
        let c = self.lock();
        let hash = hash_api_key(key);
        let row = c
            .query_row(
                "SELECT u.* FROM api_keys k JOIN users u ON u.id=k.user_id WHERE k.key=?1",
                params![hash],
                user_row,
            )
            .optional()?;
        if row.is_some() {
            let _ = c.execute(
                "UPDATE api_keys SET last_used=?1 WHERE key=?2",
                params![Utc::now().to_rfc3339(), hash],
            );
        }
        Ok(row)
    }

    /// API keys visible to their owner: row id (for revoke), display
    /// hint, name, timestamps. The key material itself is never
    /// returned after creation.
    pub fn list_api_keys(&self, user_id: i64) -> Result<Vec<ApiKeyInfo>> {
        let c = self.lock();
        let mut st = c.prepare(
            "SELECT rowid,hint,name,created_at,last_used FROM api_keys WHERE user_id=?1 ORDER BY created_at",
        )?;
        let rows = st.query_map(params![user_id], |r| {
            Ok(ApiKeyInfo {
                id: r.get(0)?,
                hint: r.get(1)?,
                name: r.get(2)?,
                created_at: r.get(3)?,
                last_used: r.get(4)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn delete_api_key(&self, id: i64, user_id: i64) -> Result<bool> {
        let c = self.lock();
        Ok(c.execute(
            "DELETE FROM api_keys WHERE rowid=?1 AND user_id=?2",
            params![id, user_id],
        )? > 0)
    }

    pub fn get_layout(&self, user_id: i64, name: &str) -> Result<Option<Value>> {
        let c = self.lock();
        let v: Option<String> = c
            .query_row(
                "SELECT data FROM layouts WHERE user_id=?1 AND name=?2",
                params![user_id, name],
                |r| r.get(0),
            )
            .optional()?;
        Ok(v.and_then(|s| serde_json::from_str(&s).ok()))
    }

    pub fn put_layout(&self, user_id: i64, name: &str, data: &Value) -> Result<()> {
        let c = self.lock();
        let s = serde_json::to_string(data)?;
        c.execute(
            "INSERT INTO layouts(user_id,name,data,updated_at) VALUES(?1,?2,?3,?4)
             ON CONFLICT(user_id,name) DO UPDATE SET data=excluded.data, updated_at=excluded.updated_at",
            params![user_id, name, s, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn delete_layout(&self, user_id: i64, name: &str) -> Result<bool> {
        let c = self.lock();
        Ok(c.execute(
            "DELETE FROM layouts WHERE user_id=?1 AND name=?2",
            params![user_id, name],
        )? > 0)
    }

    pub fn list_layouts(&self, user_id: i64) -> Result<Vec<(String, Value)>> {
        let c = self.lock();
        let mut st = c.prepare("SELECT name,data FROM layouts WHERE user_id=?1 ORDER BY name")?;
        let rows = st.query_map(params![user_id], |r| {
            let d: String = r.get(1)?;
            Ok((r.get::<_, String>(0)?, serde_json::from_str(&d).unwrap_or(Value::Null)))
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>().map_err(Into::into)
    }

    // ---------- password hashing ----------

    pub fn hash_password(password: &str) -> String {
        use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
        use argon2::Argon2;
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .unwrap_or_else(|_| {
                // Only reachable on OS RNG failure. Store a
                // well-formed but unusable PHC string: the account
                // simply cannot log in, and no plaintext-equivalent
                // marker is persisted.
                "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGFzaGFzaGFzaA".to_string()
            })
    }

    pub fn verify_password(hash: &str, password: &str) -> bool {
        use argon2::password_hash::{PasswordHash, PasswordVerifier};
        use argon2::Argon2;
        let Ok(parsed) = PasswordHash::new(hash) else {
            return false;
        };
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    }
}

/// A queued webhook delivery awaiting retry.
#[derive(Debug, Clone)]
pub struct WebhookDelivery {
    pub id: i64,
    pub notifier_id: i64,
    pub body: String,
    pub content_type: String,
    pub attempts: i64,
}

/// A user account row.
#[derive(Debug, Clone)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub pass_hash: String,
    pub role: String,
    pub created_at: String,
    pub last_login: Option<String>,
}

fn user_row(r: &Row) -> rusqlite::Result<User> {
    Ok(User {
        id: r.get("id")?,
        username: r.get("username")?,
        pass_hash: r.get("pass_hash")?,
        role: r.get("role")?,
        created_at: r.get("created_at")?,
        last_login: r.get("last_login")?,
    })
}

fn watch_row(r: &Row) -> rusqlite::Result<Watch> {
    let prefix: String = r.get("prefix")?;
    let monitors_json: String = r.get("monitors")?;
    let monitors: WatchMonitors = serde_json::from_str(&monitors_json).unwrap_or_default();
    Ok(Watch {
        id: r.get("id")?,
        pfx: Prefix::parse(&prefix),
        prefix,
        asn: r.get::<_, Option<i64>>("asn")?.map(|v| v as u32),
        label: r.get("label")?,
        group: r.get("grp")?,
        monitors,
        enabled: r.get::<_, i64>("enabled")? != 0,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn monitor_row(r: &Row) -> rusqlite::Result<MonitorInstance> {
    let params_json: String = r.get("params")?;
    Ok(MonitorInstance {
        id: r.get("id")?,
        name: r.get("name")?,
        kind: r.get("kind")?,
        channel: r.get("channel")?,
        enabled: r.get::<_, i64>("enabled")? != 0,
        params: serde_json::from_str(&params_json).unwrap_or(Value::Null),
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn notifier_row(r: &Row) -> rusqlite::Result<Notifier> {
    let groups_json: String = r.get("groups")?;
    Ok(Notifier {
        id: r.get("id")?,
        name: r.get("name")?,
        url: r.get("url")?,
        secret: r.get("secret")?,
        format: r.get("fmt")?,
        min_severity: serde_json::from_value(Value::String(r.get::<_, String>(
            "min_severity",
        )?))
        .unwrap_or(Severity::Info),
        groups: serde_json::from_str(&groups_json).unwrap_or_default(),
        config: r
            .get::<_, String>("config")
            .ok()
            .and_then(|c| serde_json::from_str(&c).ok())
            .unwrap_or_else(|| serde_json::json!({})),
        enabled: r.get::<_, i64>("enabled")? != 0,
        created_at: r.get("created_at")?,
    })
}

fn alert_row(r: &Row) -> rusqlite::Result<Alert> {
    let detail: String = r.get("detail")?;
    Ok(Alert {
        id: r.get("id")?,
        kind: r.get("kind")?,
        severity: serde_json::from_value(Value::String(r.get::<_, String>("severity")?))
            .unwrap_or(Severity::Info),
        state: serde_json::from_value(Value::String(r.get::<_, String>("state")?))
            .unwrap_or(AlertState::Open),
        watch_id: r.get("watch_id")?,
        prefix: r.get("prefix")?,
        asn: r.get::<_, Option<i64>>("asn")?.map(|v| v as u32),
        summary: r.get("summary")?,
        detail: serde_json::from_str(&detail).unwrap_or(Value::Null),
        group: r.get("grp")?,
        dedup_key: r.get("dedup_key")?,
        first_seen: r.get("first_seen")?,
        last_seen: r.get("last_seen")?,
        count: r.get::<_, i64>("count")? as u32,
        acked_by: r.get("acked_by")?,
        acked_at: r.get("acked_at")?,
        silenced_until: r.get("silenced_until")?,
    })
}

/// SHA-256 of an API key, stored instead of the key itself. API
/// keys are high-entropy random tokens, so a fast hash (not argon2)
/// is the right tool: lookup stays O(1) on the PRIMARY KEY.
fn hash_api_key(key: &str) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(key.as_bytes());
    let digest = h.finalize();
    let mut s = String::with_capacity(7 + 64);
    s.push_str("sha256:");
    for b in digest {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// One-time migration: rewrite any plaintext api_keys rows to their
/// hashed form. Runs at open() while the plaintext is still
/// available; afterwards lookups are hash-only.
fn migrate_api_keys(conn: &Connection) -> Result<()> {
    let mut st = conn.prepare("SELECT rowid,key FROM api_keys WHERE key NOT LIKE 'sha256:%'")?;
    let rows: Vec<(i64, String)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?;
    drop(st);
    for (rowid, plain) in rows {
        let hint: String = plain
            .chars()
            .rev()
            .take(4)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        conn.execute(
            "UPDATE api_keys SET key=?1, hint=?2 WHERE rowid=?3",
            params![hash_api_key(&plain), hint, rowid],
        )?;
    }
    Ok(())
}

/// Generate a URL-safe random token (sessions / API keys).
pub fn random_token(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    base64_url(&buf)
}

fn base64_url(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(T[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(T[(n & 63) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn alert(dedup: &str) -> Alert {
        Alert {
            id: 0,
            kind: "hijack".into(),
            severity: Severity::High,
            state: AlertState::Open,
            watch_id: None,
            prefix: Some("203.0.113.0/24".into()),
            asn: Some(64512),
            summary: "test".into(),
            detail: json!({}),
            group: Some("default".into()),
            dedup_key: dedup.into(),
            first_seen: String::new(),
            last_seen: String::new(),
            count: 1,
            acked_by: None,
            acked_at: None,
            silenced_until: None,
        }
    }

    #[test]
    fn purge_removes_only_resolved() {
        let s = Store::open(":memory:").unwrap();
        let (resolved, _) = s.raise_alert(&alert("k-res")).unwrap();
        let (open, _) = s.raise_alert(&alert("k-open")).unwrap();

        s.resolve_alerts_by_keys(&["k-res".to_string()]).unwrap();
        // days=-1 puts the cutoff in the future: every resolved row is
        // eligible, open rows must survive regardless.
        let n = s.purge_resolved_alerts_older_than(-1).unwrap();
        assert_eq!(n, 1);
        assert!(s.get_alert(resolved.id).unwrap().is_none());
        assert!(s.get_alert(open.id).unwrap().is_some());
    }

    #[test]
    fn alert_severity_never_downgrades() {
        let s = Store::open(":memory:").unwrap();
        let mut a = alert("k-sev");
        a.severity = Severity::Critical;
        s.raise_alert(&a).unwrap();
        a.severity = Severity::Low;
        let (bumped, is_bump) = s.raise_alert(&a).unwrap();
        assert!(is_bump);
        assert_eq!(bumped.severity, Severity::Critical);
    }

    fn watch(prefix: &str) -> Watch {
        Watch {
            id: 0,
            prefix: prefix.into(),
            pfx: None,
            asn: None,
            label: None,
            group: None,
            monitors: WatchMonitors::default(),
            enabled: true,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[test]
    fn watch_upsert_keys_by_id_when_set() {
        let s = Store::open(":memory:").unwrap();
        let mut a = watch("10.0.0.0/24");
        let id_a = s.upsert_watch(&mut a).unwrap();
        let mut b = watch("10.0.1.0/24");
        let id_b = s.upsert_watch(&mut b).unwrap();
        assert_ne!(id_a, id_b);

        // id-keyed update may change the prefix freely
        let mut upd = watch("10.0.2.0/24");
        upd.id = id_a;
        upd.label = Some("renamed".into());
        assert_eq!(s.upsert_watch(&mut upd).unwrap(), id_a);
        assert_eq!(s.get_watch(id_a).unwrap().unwrap().prefix, "10.0.2.0/24");

        // but not onto a prefix another watch owns
        let mut clash = watch("10.0.1.0/24");
        clash.id = id_a;
        assert!(s.upsert_watch(&mut clash).is_err());

        // unknown id errors instead of silently inserting
        let mut ghost = watch("10.9.9.0/24");
        ghost.id = 9999;
        assert!(s.upsert_watch(&mut ghost).is_err());
        assert_eq!(s.list_watches(true).unwrap().len(), 2);
    }

    #[test]
    fn api_keys_hashed_and_revocable() {
        let s = Store::open(":memory:").unwrap();
        let uid = s
            .create_user("u1", &Store::hash_password("pw"), "user")
            .unwrap();
        s.create_api_key("sekret-token-1234", uid, "ci").unwrap();

        // plaintext still authenticates
        assert!(s.api_key_user("sekret-token-1234").unwrap().is_some());
        assert!(s.api_key_user("wrong").unwrap().is_none());

        // list exposes only the display hint and row id
        let keys = s.list_api_keys(uid).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].hint, "1234");
        assert_eq!(keys[0].name, "ci");

        assert!(s.delete_api_key(keys[0].id, uid).unwrap());
        assert!(s.api_key_user("sekret-token-1234").unwrap().is_none());
    }

    #[test]
    fn api_key_plaintext_rows_migrate() {
        use rusqlite::Connection;
        let path = std::env::temp_dir().join(format!("xbm-keymig-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            // legacy schema: no hint column, plaintext key material
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "CREATE TABLE api_keys(key TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
                    name TEXT NOT NULL, created_at TEXT NOT NULL, last_used TEXT);
                 INSERT INTO api_keys VALUES('plain-token-1234',1,'old','2024-01-01',NULL);",
            )
            .unwrap();
        }
        let s = Store::open(path.to_str().unwrap()).unwrap();
        let uid = s
            .create_user("u1", &Store::hash_password("pw"), "user")
            .unwrap();
        assert_eq!(uid, 1);

        // migrated row authenticates by plaintext and stores only a hash
        assert!(s.api_key_user("plain-token-1234").unwrap().is_some());
        let keys = s.list_api_keys(uid).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].hint, "1234");

        let c = Connection::open(&path).unwrap();
        let stored: String = c
            .query_row("SELECT key FROM api_keys", [], |r| r.get(0))
            .unwrap();
        assert!(stored.starts_with("sha256:"));
        assert!(!stored.contains("plain-token"));
        drop(c);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn purges_sessions_and_webhook_queue() {
        let s = Store::open(":memory:").unwrap();
        let uid = s
            .create_user("u1", &Store::hash_password("pw"), "user")
            .unwrap();
        s.create_session("tok-expired", uid, -10).unwrap();
        s.create_session("tok-live", uid, 3600).unwrap();
        assert_eq!(s.purge_expired_sessions().unwrap(), 1);
        assert!(s.session_user("tok-live").unwrap().is_some());

        // pending deliveries are never purged; delivered/dead are
        s.enqueue_webhook(1, "{}", "application/json", 0).unwrap();
        assert_eq!(s.purge_webhook_queue(-1, -1).unwrap(), 0);
        s.webhook_delivered(1).unwrap();
        assert_eq!(s.purge_webhook_queue(-1, -1).unwrap(), 1);

        s.enqueue_webhook(1, "{}", "application/json", 0).unwrap();
        s.webhook_retry(2, 8, 0, "boom", true).unwrap();
        assert_eq!(s.purge_webhook_queue(-1, -1).unwrap(), 1);
        let (pending, dead) = s.webhook_queue_stats().unwrap();
        assert_eq!((pending, dead), (0, 0));
    }
}
