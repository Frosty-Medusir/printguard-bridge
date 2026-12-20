use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde_json::json;

use crate::error::PrintGuardError;
use crate::storage::models::{
    AdminEvent, JobEvent, JobFilter, JobRecord, NewJobEvent, QueueOverride, RoutingRule,
    StatsSummary,
};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS ipp_job_seq (
    id INTEGER PRIMARY KEY AUTOINCREMENT
);

CREATE TABLE IF NOT EXISTS jobs (
    id                     TEXT PRIMARY KEY,
    ipp_job_id             INTEGER NOT NULL UNIQUE,
    received_at            TEXT NOT NULL,
    node_ip                TEXT NOT NULL,
    node_hostname          TEXT,
    user_name              TEXT NOT NULL,
    doc_title              TEXT NOT NULL,
    source_protocol        TEXT NOT NULL,
    source_queue           TEXT NOT NULL,
    doc_format             TEXT NOT NULL,
    copies                 INTEGER NOT NULL DEFAULT 1,
    original_bytes         INTEGER NOT NULL,
    stamped_bytes          INTEGER,
    page_count             INTEGER,
    original_sha256        TEXT NOT NULL,
    stamped_sha256         TEXT,
    qr_payload             TEXT,
    stamp_status           TEXT NOT NULL,
    stamp_error            TEXT,
    policy_applied         TEXT NOT NULL,
    routed_target_printer  TEXT,
    delivery_status        TEXT NOT NULL,
    delivery_error         TEXT,
    original_archive_path  TEXT NOT NULL,
    stamped_archive_path   TEXT,
    updated_at             TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_jobs_received_at     ON jobs(received_at DESC);
CREATE INDEX IF NOT EXISTS idx_jobs_node_ip         ON jobs(node_ip);
CREATE INDEX IF NOT EXISTS idx_jobs_user_name       ON jobs(user_name);
CREATE INDEX IF NOT EXISTS idx_jobs_source_queue    ON jobs(source_queue);
CREATE INDEX IF NOT EXISTS idx_jobs_delivery_status ON jobs(delivery_status);
CREATE INDEX IF NOT EXISTS idx_jobs_ipp_job_id      ON jobs(ipp_job_id);

CREATE TABLE IF NOT EXISTS job_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id       TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    event_time   TEXT NOT NULL,
    event_type   TEXT NOT NULL,
    actor        TEXT NOT NULL,
    details_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_job_events_job_id ON job_events(job_id, event_time ASC);

CREATE TABLE IF NOT EXISTS routing_rules (
    id              TEXT PRIMARY KEY,
    priority        INTEGER NOT NULL,
    enabled         INTEGER NOT NULL DEFAULT 1,
    match_queue     TEXT,
    match_node_cidr TEXT,
    match_user      TEXT,
    match_format    TEXT,
    action_type     TEXT NOT NULL,
    action_target   TEXT,
    action_reason   TEXT,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS queue_overrides (
    queue_name              TEXT PRIMARY KEY,
    override_target_printer TEXT,
    updated_by              TEXT NOT NULL,
    updated_at              TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    event_time   TEXT NOT NULL,
    actor        TEXT NOT NULL,
    action       TEXT NOT NULL,
    details_json TEXT
);
"#;

#[derive(Clone)]
pub struct AuditStore {
    conn: Arc<Mutex<Connection>>,
}

impl AuditStore {
    pub fn open(path: &Path) -> Result<Self, PrintGuardError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    async fn run_blocking<F, T>(&self, f: F) -> Result<T, PrintGuardError>
    where
        F: FnOnce(&mut Connection) -> Result<T, PrintGuardError> + Send + 'static,
        T: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| PrintGuardError::Database("SQLite mutex poisoned".to_string()))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| PrintGuardError::Internal(format!("SQLite blocking task failed: {e}")))?
    }

    pub async fn next_ipp_job_id(&self) -> Result<i32, PrintGuardError> {
        self.run_blocking(|conn| {
            conn.execute("INSERT INTO ipp_job_seq DEFAULT VALUES", [])?;
            let id = conn.last_insert_rowid();
            i32::try_from(id)
                .map_err(|_| PrintGuardError::Database("ipp_job_id overflowed i32".to_string()))
        })
        .await
    }

    pub async fn insert_job(
        &self,
        job: JobRecord,
        initial_events: Vec<NewJobEvent>,
    ) -> Result<(), PrintGuardError> {
        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO jobs (
                    id, ipp_job_id, received_at, node_ip, node_hostname, user_name, doc_title,
                    source_protocol, source_queue, doc_format, copies,
                    original_bytes, stamped_bytes, page_count, original_sha256, stamped_sha256,
                    qr_payload, stamp_status, stamp_error, policy_applied, routed_target_printer,
                    delivery_status, delivery_error, original_archive_path, stamped_archive_path,
                    updated_at
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                    ?8, ?9, ?10, ?11,
                    ?12, ?13, ?14, ?15, ?16,
                    ?17, ?18, ?19, ?20, ?21,
                    ?22, ?23, ?24, ?25,
                    ?26
                )",
                params![
                    job.id,
                    job.ipp_job_id,
                    job.received_at,
                    job.node_ip,
                    job.node_hostname,
                    job.user_name,
                    job.doc_title,
                    job.source_protocol,
                    job.source_queue,
                    job.doc_format,
                    job.copies,
                    job.original_bytes,
                    job.stamped_bytes,
                    job.page_count,
                    job.original_sha256,
                    job.stamped_sha256,
                    job.qr_payload,
                    job.stamp_status,
                    job.stamp_error,
                    job.policy_applied,
                    job.routed_target_printer,
                    job.delivery_status,
                    job.delivery_error,
                    job.original_archive_path,
                    job.stamped_archive_path,
                    job.updated_at,
                ],
            )?;

            for ev in initial_events {
                tx.execute(
                    "INSERT INTO job_events (job_id, event_time, event_type, actor, details_json)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        ev.job_id,
                        ev.event_time,
                        ev.event_type,
                        ev.actor,
                        ev.details_json
                    ],
                )?;
            }

            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn append_job_event(&self, event: NewJobEvent) -> Result<(), PrintGuardError> {
        self.run_blocking(move |conn| {
            conn.execute(
                "INSERT INTO job_events (job_id, event_time, event_type, actor, details_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    event.job_id,
                    event.event_time,
                    event.event_type,
                    event.actor,
                    event.details_json
                ],
            )?;
            Ok(())
        })
        .await
    }

    /// Atomically transitions a `held` or `failed` job to `releasing` to prevent
    /// concurrent double-dispatch races on `POST /api/jobs/{id}/release`.
    pub async fn claim_job_for_release(&self, job_id: &str) -> Result<bool, PrintGuardError> {
        let job_id = job_id.to_string();
        let now = Utc::now().to_rfc3339();
        self.run_blocking(move |conn| {
            let affected = conn.execute(
                "UPDATE jobs
                 SET delivery_status = 'releasing',
                     updated_at = ?2
                 WHERE id = ?1 AND delivery_status IN ('held', 'failed')",
                params![job_id, now],
            )?;
            Ok(affected == 1)
        })
        .await
    }

    pub async fn update_delivery(
        &self,
        job_id: &str,
        routed_target: Option<String>,
        delivery_status: &str,
        delivery_error: Option<String>,
        event: NewJobEvent,
    ) -> Result<(), PrintGuardError> {
        let job_id = job_id.to_string();
        let delivery_status = delivery_status.to_string();
        let now = Utc::now().to_rfc3339();
        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE jobs
                 SET routed_target_printer = COALESCE(?2, routed_target_printer),
                     delivery_status = ?3,
                     delivery_error = ?4,
                     updated_at = ?5
                 WHERE id = ?1",
                params![job_id, routed_target, delivery_status, delivery_error, now],
            )?;
            tx.execute(
                "INSERT INTO job_events (job_id, event_time, event_type, actor, details_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    event.job_id,
                    event.event_time,
                    event.event_type,
                    event.actor,
                    event.details_json
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn get_job_by_id(&self, id: &str) -> Result<Option<JobRecord>, PrintGuardError> {
        let id = id.to_string();
        self.run_blocking(move |conn| {
            let mut stmt = conn.prepare(SELECT_JOB_SQL_BY_ID)?;
            let row = stmt.query_row(params![id], row_to_job).optional()?;
            Ok(row)
        })
        .await
    }

    pub async fn get_job_by_ipp_id(
        &self,
        ipp_job_id: i32,
    ) -> Result<Option<JobRecord>, PrintGuardError> {
        self.run_blocking(move |conn| {
            let mut stmt = conn.prepare(SELECT_JOB_SQL_BY_IPP_ID)?;
            let row = stmt
                .query_row(params![ipp_job_id], row_to_job)
                .optional()?;
            Ok(row)
        })
        .await
    }

    pub async fn list_jobs(&self, filter: JobFilter) -> Result<Vec<JobRecord>, PrintGuardError> {
        self.run_blocking(move |conn| {
            let mut sql = String::from(SELECT_JOB_BASE_SQL);
            sql.push_str(" WHERE 1=1");
            let mut bind_vals: Vec<rusqlite::types::Value> = Vec::new();

            if let Some(ip) = filter.node_ip.filter(|s| !s.trim().is_empty()) {
                sql.push_str(" AND node_ip = ?");
                bind_vals.push(rusqlite::types::Value::Text(ip));
            }
            if let Some(user) = filter.user.filter(|s| !s.trim().is_empty()) {
                sql.push_str(" AND LOWER(user_name) LIKE LOWER(?)");
                bind_vals.push(rusqlite::types::Value::Text(format!("%{user}%")));
            }
            if let Some(queue) = filter.queue.filter(|s| !s.trim().is_empty()) {
                sql.push_str(" AND source_queue = ?");
                bind_vals.push(rusqlite::types::Value::Text(queue));
            }
            if let Some(status) = filter.status.filter(|s| !s.trim().is_empty()) {
                sql.push_str(" AND delivery_status = ?");
                bind_vals.push(rusqlite::types::Value::Text(status));
            }

            let limit = filter.limit.unwrap_or(100).clamp(1, 500);
            let offset = filter.offset.unwrap_or(0).max(0);
            sql.push_str(" ORDER BY received_at DESC LIMIT ? OFFSET ?");
            bind_vals.push(rusqlite::types::Value::Integer(limit));
            bind_vals.push(rusqlite::types::Value::Integer(offset));

            let mut stmt = conn.prepare(&sql)?;
            let iter = stmt.query_map(params_from_iter(bind_vals), row_to_job)?;
            let mut out = Vec::new();
            for item in iter {
                out.push(item?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn list_job_events(&self, job_id: &str) -> Result<Vec<JobEvent>, PrintGuardError> {
        let job_id = job_id.to_string();
        self.run_blocking(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, job_id, event_time, event_type, actor, details_json
                 FROM job_events
                 WHERE job_id = ?1
                 ORDER BY id ASC",
            )?;
            let iter = stmt.query_map(params![job_id], |row| {
                Ok(JobEvent {
                    id: row.get(0)?,
                    job_id: row.get(1)?,
                    event_time: row.get(2)?,
                    event_type: row.get(3)?,
                    actor: row.get(4)?,
                    details_json: row.get(5)?,
                })
            })?;
            let mut out = Vec::new();
            for item in iter {
                out.push(item?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn count_queued_jobs(&self, queue: &str) -> Result<i32, PrintGuardError> {
        let queue = queue.to_string();
        self.run_blocking(move |conn| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM jobs
                 WHERE source_queue = ?1 AND delivery_status IN ('pending', 'held')",
                params![queue],
                |r| r.get(0),
            )?;
            Ok(count.min(i64::from(i32::MAX)) as i32)
        })
        .await
    }

    pub async fn stats_summary(&self) -> Result<StatsSummary, PrintGuardError> {
        self.run_blocking(|conn| {
            let summary = conn.query_row(
                "SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN stamp_status = 'stamped' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN delivery_status = 'delivered' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN delivery_status = 'held' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN delivery_status = 'blocked' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN delivery_status = 'failed' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN delivery_status = 'cancelled' THEN 1 ELSE 0 END), 0)
                 FROM jobs",
                [],
                |row| {
                    Ok(StatsSummary {
                        total_jobs: row.get(0)?,
                        stamped_jobs: row.get(1)?,
                        delivered_jobs: row.get(2)?,
                        held_jobs: row.get(3)?,
                        blocked_jobs: row.get(4)?,
                        failed_jobs: row.get(5)?,
                        cancelled_jobs: row.get(6)?,
                    })
                },
            )?;
            Ok(summary)
        })
        .await
    }

    pub async fn seed_rules_if_empty(&self, rules: &[RoutingRule]) -> Result<(), PrintGuardError> {
        let rules = rules.to_vec();
        self.run_blocking(move |conn| {
            let existing: i64 =
                conn.query_row("SELECT COUNT(*) FROM routing_rules", [], |r| r.get(0))?;
            if existing > 0 || rules.is_empty() {
                return Ok(());
            }
            let tx = conn.transaction()?;
            for rule in rules {
                tx.execute(
                    "INSERT INTO routing_rules (
                        id, priority, enabled, match_queue, match_node_cidr, match_user,
                        match_format, action_type, action_target, action_reason, updated_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        rule.id,
                        rule.priority,
                        i32::from(rule.enabled),
                        rule.match_queue,
                        rule.match_node_cidr,
                        rule.match_user,
                        rule.match_format,
                        rule.action_type,
                        rule.action_target,
                        rule.action_reason,
                        rule.updated_at,
                    ],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn list_rules(&self) -> Result<Vec<RoutingRule>, PrintGuardError> {
        self.run_blocking(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, priority, enabled, match_queue, match_node_cidr, match_user,
                        match_format, action_type, action_target, action_reason, updated_at
                 FROM routing_rules
                 ORDER BY priority ASC, id ASC",
            )?;
            let iter = stmt.query_map([], |row| {
                let enabled_int: i32 = row.get(2)?;
                Ok(RoutingRule {
                    id: row.get(0)?,
                    priority: row.get(1)?,
                    enabled: enabled_int != 0,
                    match_queue: row.get(3)?,
                    match_node_cidr: row.get(4)?,
                    match_user: row.get(5)?,
                    match_format: row.get(6)?,
                    action_type: row.get(7)?,
                    action_target: row.get(8)?,
                    action_reason: row.get(9)?,
                    updated_at: row.get(10)?,
                })
            })?;
            let mut out = Vec::new();
            for item in iter {
                out.push(item?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn upsert_rule(&self, rule: RoutingRule, actor: &str) -> Result<(), PrintGuardError> {
        let actor = actor.to_string();
        let now = Utc::now().to_rfc3339();
        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO routing_rules (
                    id, priority, enabled, match_queue, match_node_cidr, match_user,
                    match_format, action_type, action_target, action_reason, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                ON CONFLICT(id) DO UPDATE SET
                    priority = excluded.priority,
                    enabled = excluded.enabled,
                    match_queue = excluded.match_queue,
                    match_node_cidr = excluded.match_node_cidr,
                    match_user = excluded.match_user,
                    match_format = excluded.match_format,
                    action_type = excluded.action_type,
                    action_target = excluded.action_target,
                    action_reason = excluded.action_reason,
                    updated_at = excluded.updated_at",
                params![
                    rule.id,
                    rule.priority,
                    i32::from(rule.enabled),
                    rule.match_queue,
                    rule.match_node_cidr,
                    rule.match_user,
                    rule.match_format,
                    rule.action_type,
                    rule.action_target,
                    rule.action_reason,
                    rule.updated_at,
                ],
            )?;
            let details = serde_json::to_string(&rule).ok();
            tx.execute(
                "INSERT INTO admin_events (event_time, actor, action, details_json)
                 VALUES (?1, ?2, 'rule_upserted', ?3)",
                params![now, actor, details],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn delete_rule(&self, rule_id: &str, actor: &str) -> Result<bool, PrintGuardError> {
        let rule_id = rule_id.to_string();
        let actor = actor.to_string();
        let now = Utc::now().to_rfc3339();
        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            let affected = tx.execute("DELETE FROM routing_rules WHERE id = ?1", params![rule_id])?;
            if affected > 0 {
                let details = json!({ "rule_id": rule_id }).to_string();
                tx.execute(
                    "INSERT INTO admin_events (event_time, actor, action, details_json)
                     VALUES (?1, ?2, 'rule_deleted', ?3)",
                    params![now, actor, details],
                )?;
            }
            tx.commit()?;
            Ok(affected > 0)
        })
        .await
    }

    pub async fn list_queue_overrides(&self) -> Result<Vec<QueueOverride>, PrintGuardError> {
        self.run_blocking(|conn| {
            let mut stmt = conn.prepare(
                "SELECT queue_name, override_target_printer, updated_by, updated_at
                 FROM queue_overrides
                 ORDER BY queue_name ASC",
            )?;
            let iter = stmt.query_map([], |row| {
                Ok(QueueOverride {
                    queue_name: row.get(0)?,
                    override_target_printer: row.get(1)?,
                    updated_by: row.get(2)?,
                    updated_at: row.get(3)?,
                })
            })?;
            let mut out = Vec::new();
            for item in iter {
                out.push(item?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn set_queue_override(
        &self,
        queue: &str,
        target: Option<String>,
        actor: &str,
    ) -> Result<(), PrintGuardError> {
        let queue = queue.to_string();
        let actor = actor.to_string();
        let now = Utc::now().to_rfc3339();
        self.run_blocking(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO queue_overrides (queue_name, override_target_printer, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(queue_name) DO UPDATE SET
                    override_target_printer = excluded.override_target_printer,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at",
                params![queue, target, actor, now],
            )?;
            let details = json!({
                "queue_name": queue,
                "override_target_printer": target,
            })
            .to_string();
            tx.execute(
                "INSERT INTO admin_events (event_time, actor, action, details_json)
                 VALUES (?1, ?2, 'queue_route_changed', ?3)",
                params![now, actor, details],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn list_admin_events(&self, limit: i64) -> Result<Vec<AdminEvent>, PrintGuardError> {
        let limit = limit.clamp(1, 500);
        self.run_blocking(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, event_time, actor, action, details_json
                 FROM admin_events
                 ORDER BY id DESC
                 LIMIT ?1",
            )?;
            let iter = stmt.query_map(params![limit], |row| {
                Ok(AdminEvent {
                    id: row.get(0)?,
                    event_time: row.get(1)?,
                    actor: row.get(2)?,
                    action: row.get(3)?,
                    details_json: row.get(4)?,
                })
            })?;
            let mut out = Vec::new();
            for item in iter {
                out.push(item?);
            }
            Ok(out)
        })
        .await
    }
}

const SELECT_JOB_BASE_SQL: &str = "SELECT
    id, ipp_job_id, received_at, node_ip, node_hostname, user_name, doc_title,
    source_protocol, source_queue, doc_format, copies,
    original_bytes, stamped_bytes, page_count, original_sha256, stamped_sha256,
    qr_payload, stamp_status, stamp_error, policy_applied, routed_target_printer,
    delivery_status, delivery_error, original_archive_path, stamped_archive_path,
    updated_at
FROM jobs";

const SELECT_JOB_SQL_BY_ID: &str = "SELECT
    id, ipp_job_id, received_at, node_ip, node_hostname, user_name, doc_title,
    source_protocol, source_queue, doc_format, copies,
    original_bytes, stamped_bytes, page_count, original_sha256, stamped_sha256,
    qr_payload, stamp_status, stamp_error, policy_applied, routed_target_printer,
    delivery_status, delivery_error, original_archive_path, stamped_archive_path,
    updated_at
FROM jobs WHERE id = ?1";

const SELECT_JOB_SQL_BY_IPP_ID: &str = "SELECT
    id, ipp_job_id, received_at, node_ip, node_hostname, user_name, doc_title,
    source_protocol, source_queue, doc_format, copies,
    original_bytes, stamped_bytes, page_count, original_sha256, stamped_sha256,
    qr_payload, stamp_status, stamp_error, policy_applied, routed_target_printer,
    delivery_status, delivery_error, original_archive_path, stamped_archive_path,
    updated_at
FROM jobs WHERE ipp_job_id = ?1";

fn row_to_job(row: &rusqlite::Row<'_>) -> rusqlite::Result<JobRecord> {
    Ok(JobRecord {
        id: row.get(0)?,
        ipp_job_id: row.get(1)?,
        received_at: row.get(2)?,
        node_ip: row.get(3)?,
        node_hostname: row.get(4)?,
        user_name: row.get(5)?,
        doc_title: row.get(6)?,
        source_protocol: row.get(7)?,
        source_queue: row.get(8)?,
        doc_format: row.get(9)?,
        copies: row.get(10)?,
        original_bytes: row.get(11)?,
        stamped_bytes: row.get(12)?,
        page_count: row.get(13)?,
        original_sha256: row.get(14)?,
        stamped_sha256: row.get(15)?,
        qr_payload: row.get(16)?,
        stamp_status: row.get(17)?,
        stamp_error: row.get(18)?,
        policy_applied: row.get(19)?,
        routed_target_printer: row.get(20)?,
        delivery_status: row.get(21)?,
        delivery_error: row.get(22)?,
        original_archive_path: row.get(23)?,
        stamped_archive_path: row.get(24)?,
        updated_at: row.get(25)?,
    })
}
