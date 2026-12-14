use crate::config::RuntimeConfig;
use crate::protocol::{now_ms, BundleManifest, MailBundle};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct DbStore {
    path: PathBuf,
    retention_max_streams: usize,
    retention_max_events: usize,
    conn: Mutex<Connection>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoredAppConfig {
    pub configured: bool,
    pub revision: i64,
    pub updated_at_ms: u64,
    pub config: RuntimeConfig,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfigHistoryItem {
    pub id: i64,
    pub revision: i64,
    pub action: String,
    pub actor_ip: String,
    pub node_id: String,
    pub routes_count: usize,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncStateRecord {
    pub driver: String,
    pub uid_validity: u32,
    pub last_seen_uid: u32,
    pub total_cycles: u64,
    pub success_cycles: u64,
    pub error_cycles: u64,
    pub last_sync_started_ms: u64,
    pub last_sync_finished_ms: u64,
    pub last_sync_duration_ms: u64,
    pub next_sync_at_ms: u64,
    pub last_sync_status: String,
    pub last_sync_error: Option<String>,
    pub drafts_scanned_total: u64,
    pub drafts_matched_total: u64,
    pub drafts_appended_total: u64,
    pub drafts_gc_deleted_total: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GlobalCounters {
    pub total_ws_auth_ok: u64,
    pub total_ws_auth_err: u64,
    pub total_ws_source_blocked: u64,
    pub total_streams_opened: u64,
    pub total_streams_completed: u64,
    pub total_streams_failed: u64,
    pub total_streams_rejected: u64,
    pub total_bytes_up: u64,
    pub total_bytes_down: u64,
    pub total_bundles_sent: u64,
    pub total_bundles_received: u64,
    pub total_bundles_acked: u64,
    pub total_bundles_retransmitted: u64,
    pub total_bundles_expired: u64,
    pub total_bundles_duplicate: u64,
    pub total_attachment_bytes_sent: u64,
    pub total_attachment_bytes_received: u64,
    pub avg_ack_rtt_ms: Option<u64>,
    pub ack_rtt_samples: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RouteStatRecord {
    pub codename: String,
    pub streams_opened: u64,
    pub streams_completed: u64,
    pub streams_failed: u64,
    pub streams_rejected: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub last_active_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimeseriesPoint {
    pub bucket_start_ms: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub attachment_bytes_sent: u64,
    pub attachment_bytes_received: u64,
    pub streams_opened: u64,
    pub streams_rejected: u64,
    pub bundles_sent: u64,
    pub bundles_received: u64,
    pub sync_errors: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyStreamRecord {
    pub stream_id: String,
    pub mode: String,
    pub src_identity: String,
    pub client_addr: String,
    pub peer_node: Option<String>,
    pub dst_codename: String,
    pub target_host: String,
    pub dst_port: u16,
    pub status: String,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub opened_at_ms: u64,
    pub updated_at_ms: u64,
    pub closed_at_ms: Option<u64>,
    pub error_detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MailBundleRecord {
    pub bundle_id: String,
    pub direction: String,
    pub src_node: String,
    pub dst_node: String,
    pub state: String,
    pub frame_count: usize,
    pub ack_count: usize,
    pub payload_bytes: usize,
    pub attachment_bytes: usize,
    pub retries: u32,
    pub tracked_streams: Vec<String>,
    pub created_at_ms: u64,
    pub last_sent_at_ms: u64,
    pub acked_at_ms: Option<u64>,
    pub error_detail: Option<String>,
}

pub struct PersistedInFlightBundle {
    pub bundle: MailBundle,
    pub retries: u32,
    pub last_sent_at_ms: u64,
    pub tracked_streams: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventLogRecord {
    pub id: i64,
    pub ts_ms: u64,
    pub level: String,
    pub category: String,
    pub summary: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SqliteFileStats {
    pub sqlite_path: String,
    pub file_size_bytes: u64,
    pub wal_size_bytes: u64,
    pub routes_rows: u64,
    pub streams_rows: u64,
    pub bundles_rows: u64,
    pub seen_bundles_rows: u64,
    pub events_rows: u64,
    pub timeseries_rows: u64,
    pub history_rows: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DbTelemetrySnapshot {
    pub sync_state: SyncStateRecord,
    pub counters: GlobalCounters,
    pub route_stats: Vec<RouteStatRecord>,
    pub timeseries: Vec<TimeseriesPoint>,
    pub db_stats: SqliteFileStats,
}

impl DbStore {
    pub fn open(
        path: impl AsRef<Path>,
        retention_max_streams: usize,
        retention_max_events: usize,
    ) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create SQLite directory '{}'", parent.display())
                })?;
            }
        }

        let conn = Connection::open(&path_buf)
            .with_context(|| format!("failed to open SQLite database '{}'", path_buf.display()))?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )
        .context("failed to initialize SQLite WAL pragmas")?;

        let store = Self {
            path: path_buf,
            retention_max_streams: retention_max_streams.max(100),
            retention_max_events: retention_max_events.max(100),
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        store.mark_interrupted_streams_on_boot()?;
        Ok(store)
    }

    pub fn sqlite_path_display(&self) -> String {
        self.path.display().to_string()
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS app_config (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                configured INTEGER NOT NULL DEFAULT 0,
                revision INTEGER NOT NULL DEFAULT 1,
                config_json TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS routes (
                codename TEXT PRIMARY KEY,
                owner_node TEXT NOT NULL,
                client_ip TEXT NOT NULL,
                ports_json TEXT,
                source_ips_json TEXT,
                source_ports_json TEXT,
                allowed_sources_json TEXT,
                description TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                updated_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS config_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                revision INTEGER NOT NULL,
                action TEXT NOT NULL,
                actor_ip TEXT NOT NULL,
                config_json TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS admin_sessions (
                token_hash TEXT PRIMARY KEY,
                client_ip TEXT NOT NULL,
                user_agent TEXT NOT NULL DEFAULT '',
                created_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                last_seen_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sync_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                driver TEXT NOT NULL DEFAULT 'imap',
                uid_validity INTEGER NOT NULL DEFAULT 0,
                last_seen_uid INTEGER NOT NULL DEFAULT 0,
                total_cycles INTEGER NOT NULL DEFAULT 0,
                success_cycles INTEGER NOT NULL DEFAULT 0,
                error_cycles INTEGER NOT NULL DEFAULT 0,
                last_sync_started_ms INTEGER NOT NULL DEFAULT 0,
                last_sync_finished_ms INTEGER NOT NULL DEFAULT 0,
                last_sync_duration_ms INTEGER NOT NULL DEFAULT 0,
                next_sync_at_ms INTEGER NOT NULL DEFAULT 0,
                last_sync_status TEXT NOT NULL DEFAULT 'IDLE',
                last_sync_error TEXT,
                drafts_scanned_total INTEGER NOT NULL DEFAULT 0,
                drafts_matched_total INTEGER NOT NULL DEFAULT 0,
                drafts_appended_total INTEGER NOT NULL DEFAULT 0,
                drafts_gc_deleted_total INTEGER NOT NULL DEFAULT 0
            );

            INSERT OR IGNORE INTO sync_state (id) VALUES (1);

            CREATE TABLE IF NOT EXISTS global_counters (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                total_ws_auth_ok INTEGER NOT NULL DEFAULT 0,
                total_ws_auth_err INTEGER NOT NULL DEFAULT 0,
                total_ws_source_blocked INTEGER NOT NULL DEFAULT 0,
                total_streams_opened INTEGER NOT NULL DEFAULT 0,
                total_streams_completed INTEGER NOT NULL DEFAULT 0,
                total_streams_failed INTEGER NOT NULL DEFAULT 0,
                total_streams_rejected INTEGER NOT NULL DEFAULT 0,
                total_bytes_up INTEGER NOT NULL DEFAULT 0,
                total_bytes_down INTEGER NOT NULL DEFAULT 0,
                total_bundles_sent INTEGER NOT NULL DEFAULT 0,
                total_bundles_received INTEGER NOT NULL DEFAULT 0,
                total_bundles_acked INTEGER NOT NULL DEFAULT 0,
                total_bundles_retransmitted INTEGER NOT NULL DEFAULT 0,
                total_bundles_expired INTEGER NOT NULL DEFAULT 0,
                total_bundles_duplicate INTEGER NOT NULL DEFAULT 0,
                total_attachment_bytes_sent INTEGER NOT NULL DEFAULT 0,
                total_attachment_bytes_received INTEGER NOT NULL DEFAULT 0,
                ack_rtt_sum_ms INTEGER NOT NULL DEFAULT 0,
                ack_rtt_samples INTEGER NOT NULL DEFAULT 0
            );

            INSERT OR IGNORE INTO global_counters (id) VALUES (1);

            CREATE TABLE IF NOT EXISTS route_stats (
                codename TEXT PRIMARY KEY,
                streams_opened INTEGER NOT NULL DEFAULT 0,
                streams_completed INTEGER NOT NULL DEFAULT 0,
                streams_failed INTEGER NOT NULL DEFAULT 0,
                streams_rejected INTEGER NOT NULL DEFAULT 0,
                bytes_up INTEGER NOT NULL DEFAULT 0,
                bytes_down INTEGER NOT NULL DEFAULT 0,
                last_active_ms INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS metrics_timeseries (
                bucket_start_ms INTEGER PRIMARY KEY,
                bytes_up INTEGER NOT NULL DEFAULT 0,
                bytes_down INTEGER NOT NULL DEFAULT 0,
                attachment_bytes_sent INTEGER NOT NULL DEFAULT 0,
                attachment_bytes_received INTEGER NOT NULL DEFAULT 0,
                streams_opened INTEGER NOT NULL DEFAULT 0,
                streams_rejected INTEGER NOT NULL DEFAULT 0,
                bundles_sent INTEGER NOT NULL DEFAULT 0,
                bundles_received INTEGER NOT NULL DEFAULT 0,
                sync_errors INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS proxy_streams (
                stream_id TEXT PRIMARY KEY,
                mode TEXT NOT NULL,
                src_identity TEXT NOT NULL,
                client_addr TEXT NOT NULL,
                peer_node TEXT,
                dst_codename TEXT NOT NULL,
                target_host TEXT NOT NULL DEFAULT '',
                dst_port INTEGER NOT NULL,
                status TEXT NOT NULL,
                bytes_up INTEGER NOT NULL DEFAULT 0,
                bytes_down INTEGER NOT NULL DEFAULT 0,
                opened_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                closed_at_ms INTEGER,
                error_detail TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_proxy_streams_updated ON proxy_streams(updated_at_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_proxy_streams_status  ON proxy_streams(status);

            CREATE TABLE IF NOT EXISTS mail_bundles (
                bundle_id TEXT PRIMARY KEY,
                direction TEXT NOT NULL,
                src_node TEXT NOT NULL,
                dst_node TEXT NOT NULL,
                state TEXT NOT NULL,
                frame_count INTEGER NOT NULL,
                ack_count INTEGER NOT NULL,
                payload_bytes INTEGER NOT NULL,
                attachment_bytes INTEGER NOT NULL,
                retries INTEGER NOT NULL DEFAULT 0,
                tracked_streams_json TEXT NOT NULL DEFAULT '[]',
                manifest_json TEXT,
                raw_payload_blob BLOB,
                created_at_ms INTEGER NOT NULL,
                last_sent_at_ms INTEGER NOT NULL,
                acked_at_ms INTEGER,
                error_detail TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_mail_bundles_sent ON mail_bundles(last_sent_at_ms DESC);
            CREATE INDEX IF NOT EXISTS idx_mail_bundles_state ON mail_bundles(state);

            CREATE TABLE IF NOT EXISTS seen_bundles (
                bundle_id TEXT PRIMARY KEY,
                src_node TEXT NOT NULL,
                seen_at_ms INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_seen_bundles_ts ON seen_bundles(seen_at_ms ASC);

            CREATE TABLE IF NOT EXISTS pending_acks (
                bundle_id TEXT PRIMARY KEY,
                peer_node TEXT NOT NULL,
                queued_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS event_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_ms INTEGER NOT NULL,
                level TEXT NOT NULL,
                category TEXT NOT NULL,
                summary TEXT NOT NULL,
                detail TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_event_logs_ts ON event_logs(id DESC);
            ",
        )
        .context("failed to initialize SQLite tables")?;
        Ok(())
    }

    fn mark_interrupted_streams_on_boot(&self) -> Result<()> {
        let now = now_ms() as i64;
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        conn.execute(
            "UPDATE proxy_streams
             SET status = 'FAILED',
                 updated_at_ms = ?1,
                 closed_at_ms = ?1,
                 error_detail = COALESCE(error_detail, '服务重启，历史未闭合代理流自动终止')
             WHERE status IN ('QUEUED', 'APPENDED', 'PEER_ACKED', 'CONNECTED')",
            params![now],
        )?;
        Ok(())
    }

    // ========================================================================
    // Configuration & Routes Persistence
    // ========================================================================

    pub fn load_or_init_config(&self) -> Result<StoredAppConfig> {
        {
            let conn = self.conn.lock().expect("SQLite mutex poisoned");
            let row: Option<(i64, i64, String, i64)> = conn
                .query_row(
                    "SELECT configured, revision, config_json, updated_at_ms FROM app_config WHERE id = 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;

            if let Some((configured_i, revision, json_str, updated_i)) = row {
                let mut cfg: RuntimeConfig = serde_json::from_str(&json_str)
                    .context("failed to deserialize RuntimeConfig from SQLite app_config")?;
                cfg.sanitize();
                return Ok(StoredAppConfig {
                    configured: configured_i != 0,
                    revision,
                    updated_at_ms: updated_i.max(0) as u64,
                    config: cfg,
                });
            }
        }

        let starter = RuntimeConfig::default_starter_template();
        self.save_runtime_config(&starter, false, "BOOTSTRAP_INIT", "local")
    }

    pub fn save_runtime_config(
        &self,
        cfg: &RuntimeConfig,
        configured: bool,
        action: &str,
        actor_ip: &str,
    ) -> Result<StoredAppConfig> {
        let mut clean_cfg = cfg.clone();
        clean_cfg.sanitize();
        let json_str = serde_json::to_string(&clean_cfg)?;
        let now = now_ms();
        let now_i = now as i64;
        let configured_i: i64 = if configured { 1 } else { 0 };

        let mut conn = self.conn.lock().expect("SQLite mutex poisoned");
        let tx = conn.transaction()?;

        let prev_rev: Option<i64> = tx
            .query_row("SELECT revision FROM app_config WHERE id = 1", [], |r| r.get(0))
            .optional()?;
        let next_rev = prev_rev.map_or(1, |r| r + 1);

        tx.execute(
            "INSERT INTO app_config (id, configured, revision, config_json, updated_at_ms)
             VALUES (1, ?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                 configured = excluded.configured,
                 revision = excluded.revision,
                 config_json = excluded.config_json,
                 updated_at_ms = excluded.updated_at_ms",
            params![configured_i, next_rev, json_str, now_i],
        )?;

        tx.execute("DELETE FROM routes", [])?;
        for r in &clean_cfg.routes {
            let ports_json = r
                .ports
                .as_ref()
                .and_then(|v| serde_json::to_string(v).ok());
            let sips_json = r
                .source_ips
                .as_ref()
                .and_then(|v| serde_json::to_string(v).ok());
            let sports_json = r
                .source_ports
                .as_ref()
                .and_then(|v| serde_json::to_string(v).ok());
            let asrc_json = r
                .allowed_sources
                .as_ref()
                .and_then(|v| serde_json::to_string(v).ok());

            tx.execute(
                "INSERT INTO routes (
                    codename, owner_node, client_ip, ports_json,
                    source_ips_json, source_ports_json, allowed_sources_json,
                    description, enabled, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    r.codename,
                    r.owner_node,
                    r.client_ip,
                    ports_json,
                    sips_json,
                    sports_json,
                    asrc_json,
                    r.description,
                    if r.enabled { 1i64 } else { 0i64 },
                    now_i
                ],
            )?;
        }

        tx.execute(
            "INSERT INTO config_history (revision, action, actor_ip, config_json, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![next_rev, action, actor_ip, json_str, now_i],
        )?;

        // Keep at most 100 config history snapshots
        tx.execute(
            "DELETE FROM config_history
             WHERE id NOT IN (SELECT id FROM config_history ORDER BY id DESC LIMIT 100)",
            [],
        )?;

        if action != "BOOTSTRAP_INIT" {
            let summary = format!(
                "配置已更新 (版本 v{}, 动作: {}, 节点: {}, 路由数: {}, 启用: {})",
                next_rev,
                action,
                clean_cfg.node.node_id,
                clean_cfg.routes.len(),
                clean_cfg.enabled
            );
            tx.execute(
                "INSERT INTO event_logs (ts_ms, level, category, summary, detail)
                 VALUES (?1, 'INFO', 'CONFIG', ?2, ?3)",
                params![now_i, summary, Some(format!("operator_ip={}", actor_ip))],
            )?;
        }

        tx.commit()?;

        Ok(StoredAppConfig {
            configured,
            revision: next_rev,
            updated_at_ms: now,
            config: clean_cfg,
        })
    }

    pub fn list_config_history(&self, limit: usize) -> Result<Vec<ConfigHistoryItem>> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, revision, action, actor_ip, config_json, created_at_ms
             FROM config_history
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            let json_str: String = r.get(4)?;
            let parsed: Option<RuntimeConfig> = serde_json::from_str(&json_str).ok();
            let (node_id, routes_count) = parsed
                .map(|c| (c.node.node_id, c.routes.len()))
                .unwrap_or_else(|| ("unknown".to_string(), 0));
            Ok(ConfigHistoryItem {
                id: r.get(0)?,
                revision: r.get(1)?,
                action: r.get(2)?,
                actor_ip: r.get(3)?,
                node_id,
                routes_count,
                created_at_ms: r.get::<_, i64>(5)?.max(0) as u64,
            })
        })?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    // ========================================================================
    // Web Admin Session Management
    // ========================================================================

    pub fn create_admin_session(
        &self,
        token_sha256: &str,
        client_ip: &str,
        user_agent: &str,
        ttl_secs: u64,
    ) -> Result<u64> {
        let now = now_ms();
        let expires = now.saturating_add(ttl_secs.saturating_mul(1000));
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        conn.execute(
            "DELETE FROM admin_sessions WHERE expires_at_ms <= ?1",
            params![now as i64],
        )?;
        conn.execute(
            "INSERT OR REPLACE INTO admin_sessions
             (token_hash, client_ip, user_agent, created_at_ms, expires_at_ms, last_seen_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?4)",
            params![
                token_sha256,
                client_ip,
                user_agent,
                now as i64,
                expires as i64
            ],
        )?;
        Ok(expires)
    }

    pub fn validate_and_touch_session(&self, token_sha256: &str) -> bool {
        let now = now_ms() as i64;
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let expires: Option<i64> = conn
            .query_row(
                "SELECT expires_at_ms FROM admin_sessions WHERE token_hash = ?1",
                params![token_sha256],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);

        match expires {
            Some(exp) if exp > now => {
                let _ = conn.execute(
                    "UPDATE admin_sessions SET last_seen_at_ms = ?1 WHERE token_hash = ?2",
                    params![now, token_sha256],
                );
                true
            }
            Some(_) => {
                let _ = conn.execute(
                    "DELETE FROM admin_sessions WHERE token_hash = ?1",
                    params![token_sha256],
                );
                false
            }
            None => false,
        }
    }

    pub fn delete_admin_session(&self, token_sha256: &str) {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let _ = conn.execute(
            "DELETE FROM admin_sessions WHERE token_hash = ?1",
            params![token_sha256],
        );
    }

    // ========================================================================
    // Mail Sync Cursor & Health Persistence
    // ========================================================================

    pub fn load_sync_cursor(&self) -> (u32, u32) {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        conn.query_row(
            "SELECT uid_validity, last_seen_uid FROM sync_state WHERE id = 1",
            [],
            |r| {
                let uv: i64 = r.get(0)?;
                let lu: i64 = r.get(1)?;
                Ok((uv.max(0) as u32, lu.max(0) as u32))
            },
        )
        .unwrap_or((0, 0))
    }

    pub fn reset_sync_cursor(&self, driver: &str) {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let _ = conn.execute(
            "UPDATE sync_state
             SET driver = ?1, uid_validity = 0, last_seen_uid = 0, last_sync_status = 'CURSOR_RESET'
             WHERE id = 1",
            params![driver],
        );
    }

    pub fn set_next_sync_at(&self, driver: &str, next_sync_at_ms: u64) {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let _ = conn.execute(
            "UPDATE sync_state SET driver = ?1, next_sync_at_ms = ?2 WHERE id = 1",
            params![driver, next_sync_at_ms as i64],
        );
    }

    pub fn record_sync_cycle_start(&self, driver: &str, started_ms: u64) {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let _ = conn.execute(
            "UPDATE sync_state
             SET driver = ?1, last_sync_started_ms = ?2, last_sync_status = 'SYNCING'
             WHERE id = 1",
            params![driver, started_ms as i64],
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_sync_cycle_end(
        &self,
        driver: &str,
        uid_validity: u32,
        last_seen_uid: u32,
        started_ms: u64,
        scanned: u64,
        matched: u64,
        appended: u64,
        gc_deleted: u64,
        err_msg: Option<&str>,
    ) {
        let finished_ms = now_ms();
        let duration_ms = finished_ms.saturating_sub(started_ms);
        let is_ok = err_msg.is_none();
        let status = if is_ok { "OK" } else { "ERROR" };

        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let _ = conn.execute(
            "UPDATE sync_state
             SET driver = ?1,
                 uid_validity = ?2,
                 last_seen_uid = ?3,
                 total_cycles = total_cycles + 1,
                 success_cycles = success_cycles + ?4,
                 error_cycles = error_cycles + ?5,
                 last_sync_finished_ms = ?6,
                 last_sync_duration_ms = ?7,
                 last_sync_status = ?8,
                 last_sync_error = ?9,
                 drafts_scanned_total = drafts_scanned_total + ?10,
                 drafts_matched_total = drafts_matched_total + ?11,
                 drafts_appended_total = drafts_appended_total + ?12,
                 drafts_gc_deleted_total = drafts_gc_deleted_total + ?13
             WHERE id = 1",
            params![
                driver,
                uid_validity as i64,
                last_seen_uid as i64,
                if is_ok { 1i64 } else { 0i64 },
                if is_ok { 0i64 } else { 1i64 },
                finished_ms as i64,
                duration_ms as i64,
                status,
                err_msg,
                scanned as i64,
                matched as i64,
                appended as i64,
                gc_deleted as i64,
            ],
        );

        if let Some(err) = err_msg {
            bump_timeseries_locked(&conn, finished_ms, 0, 0, 0, 0, 0, 0, 0, 0, 1);
            insert_event_locked(
                &conn,
                finished_ms,
                "ERROR",
                "MAIL_SYNC",
                "草稿箱轮询同步失败",
                Some(err),
                self.retention_max_events,
            );
        } else if matched > 0 || appended > 0 || gc_deleted > 0 {
            let summary = format!(
                "草稿箱同步完成 (扫描: {}, 接收匹配: {}, 写入附件草稿: {}, 清理超期: {}, 耗时: {}ms)",
                scanned, matched, appended, gc_deleted, duration_ms
            );
            insert_event_locked(
                &conn,
                finished_ms,
                "INFO",
                "MAIL_SYNC",
                &summary,
                None,
                self.retention_max_events,
            );
        }
    }

    // ========================================================================
    // Persistent Dedup Window, Pending ACKs & Outbound/Inbound Mail Bundles
    // ========================================================================

    pub fn load_seen_bundles(&self, limit: usize) -> Vec<String> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let mut stmt = match conn
            .prepare("SELECT bundle_id FROM seen_bundles ORDER BY seen_at_ms ASC LIMIT ?1")
        {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = match stmt.query_map(params![limit as i64], |r| r.get::<_, String>(0)) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };
        rows.flatten().collect()
    }

    pub fn insert_seen_bundle(&self, bundle_id: &str, src_node: &str, max_window: usize) {
        let now = now_ms() as i64;
        let cap = max_window.max(64) as i64;
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let _ = conn.execute(
            "INSERT OR REPLACE INTO seen_bundles (bundle_id, src_node, seen_at_ms)
             VALUES (?1, ?2, ?3)",
            params![bundle_id, src_node, now],
        );
        let _ = conn.execute(
            "DELETE FROM seen_bundles
             WHERE bundle_id NOT IN (
                 SELECT bundle_id FROM seen_bundles ORDER BY seen_at_ms DESC LIMIT ?1
             )",
            params![cap],
        );
    }

    pub fn load_pending_acks(&self) -> Vec<(String, String)> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let mut stmt = match conn
            .prepare("SELECT peer_node, bundle_id FROM pending_acks ORDER BY queued_at_ms ASC")
        {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = match stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };
        rows.flatten().collect()
    }

    pub fn enqueue_pending_ack(&self, peer_node: &str, bundle_id: &str) {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let _ = conn.execute(
            "INSERT OR IGNORE INTO pending_acks (bundle_id, peer_node, queued_at_ms)
             VALUES (?1, ?2, ?3)",
            params![bundle_id, peer_node, now_ms() as i64],
        );
    }

    pub fn clear_pending_acks(&self, bundle_ids: &[String]) {
        if bundle_ids.is_empty() {
            return;
        }
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        for bid in bundle_ids {
            let _ = conn.execute("DELETE FROM pending_acks WHERE bundle_id = ?1", params![bid]);
        }
    }

    pub fn load_inflight_bundles(&self) -> Vec<PersistedInFlightBundle> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let mut stmt = match conn.prepare(
            "SELECT manifest_json, raw_payload_blob, retries, last_sent_at_ms, tracked_streams_json
             FROM mail_bundles
             WHERE direction = 'OUTBOUND' AND state = 'IN_FLIGHT' AND manifest_json IS NOT NULL
             ORDER BY last_sent_at_ms ASC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = match stmt.query_map([], |r| {
            let m_json: String = r.get(0)?;
            let blob: Option<Vec<u8>> = r.get(1)?;
            let retries: i64 = r.get(2)?;
            let last_sent: i64 = r.get(3)?;
            let tracked_json: String = r.get(4)?;
            Ok((
                m_json,
                blob.unwrap_or_default(),
                retries.max(0) as u32,
                last_sent.max(0) as u64,
                tracked_json,
            ))
        }) {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };

        let mut out = Vec::new();
        for item in rows.flatten() {
            if let Ok(manifest) = serde_json::from_str::<BundleManifest>(&item.0) {
                let tracked: Vec<String> = serde_json::from_str(&item.4).unwrap_or_default();
                out.push(PersistedInFlightBundle {
                    bundle: MailBundle {
                        manifest,
                        raw_payload_blob: item.1,
                    },
                    retries: item.2,
                    last_sent_at_ms: item.3,
                    tracked_streams: tracked,
                });
            }
        }
        out
    }

    pub fn record_outbound_bundle_sent(
        &self,
        bundle: &MailBundle,
        attachment_bytes: usize,
        tracked_streams: &[String],
        is_retransmit: bool,
        retries: u32,
    ) {
        let now = now_ms();
        let now_i = now as i64;
        let has_data_frames = !bundle.manifest.frames.is_empty();
        let state = if has_data_frames {
            "IN_FLIGHT"
        } else {
            "ACK_ONLY_SENT"
        };
        let tracked_json = serde_json::to_string(tracked_streams).unwrap_or_else(|_| "[]".into());
        let manifest_json = if has_data_frames {
            serde_json::to_string(&bundle.manifest).ok()
        } else {
            None
        };
        let blob_opt: Option<&[u8]> = if has_data_frames {
            Some(bundle.raw_payload_blob.as_slice())
        } else {
            None
        };

        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        if is_retransmit {
            let _ = conn.execute(
                "UPDATE mail_bundles
                 SET retries = ?1, last_sent_at_ms = ?2
                 WHERE bundle_id = ?3",
                params![retries as i64, now_i, bundle.manifest.bundle_id],
            );
            let _ = conn.execute(
                "UPDATE global_counters
                 SET total_bundles_retransmitted = total_bundles_retransmitted + 1,
                     total_attachment_bytes_sent = total_attachment_bytes_sent + ?1
                 WHERE id = 1",
                params![attachment_bytes as i64],
            );
        } else {
            let _ = conn.execute(
                "INSERT OR REPLACE INTO mail_bundles (
                    bundle_id, direction, src_node, dst_node, state,
                    frame_count, ack_count, payload_bytes, attachment_bytes,
                    retries, tracked_streams_json, manifest_json, raw_payload_blob,
                    created_at_ms, last_sent_at_ms
                 ) VALUES (?1, 'OUTBOUND', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    bundle.manifest.bundle_id,
                    bundle.manifest.src_node,
                    bundle.manifest.dst_node,
                    state,
                    bundle.manifest.frames.len() as i64,
                    bundle.manifest.acks.len() as i64,
                    bundle.raw_payload_blob.len() as i64,
                    attachment_bytes as i64,
                    retries as i64,
                    tracked_json,
                    manifest_json,
                    blob_opt,
                    bundle.manifest.created_at_ms as i64,
                    now_i
                ],
            );
            let _ = conn.execute(
                "UPDATE global_counters
                 SET total_bundles_sent = total_bundles_sent + 1,
                     total_attachment_bytes_sent = total_attachment_bytes_sent + ?1
                 WHERE id = 1",
                params![attachment_bytes as i64],
            );
        }

        bump_timeseries_locked(
            &conn,
            now,
            0,
            0,
            attachment_bytes as u64,
            0,
            0,
            0,
            1,
            0,
            0,
        );
    }

    pub fn record_outbound_bundle_acked(&self, bundle_id: &str, rtt_ms: u64) {
        let now = now_ms() as i64;
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let _ = conn.execute(
            "UPDATE mail_bundles
             SET state = 'ACKED',
                 acked_at_ms = ?1,
                 manifest_json = NULL,
                 raw_payload_blob = NULL
             WHERE bundle_id = ?2",
            params![now, bundle_id],
        );
        let _ = conn.execute(
            "UPDATE global_counters
             SET total_bundles_acked = total_bundles_acked + 1,
                 ack_rtt_sum_ms = ack_rtt_sum_ms + ?1,
                 ack_rtt_samples = ack_rtt_samples + 1
             WHERE id = 1",
            params![rtt_ms as i64],
        );
    }

    pub fn record_outbound_bundle_expired(&self, bundle_id: &str, error_msg: &str) {
        let now = now_ms();
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let _ = conn.execute(
            "UPDATE mail_bundles
             SET state = 'EXPIRED',
                 manifest_json = NULL,
                 raw_payload_blob = NULL,
                 error_detail = ?1
             WHERE bundle_id = ?2",
            params![error_msg, bundle_id],
        );
        let _ = conn.execute(
            "UPDATE global_counters
             SET total_bundles_expired = total_bundles_expired + 1
             WHERE id = 1",
            [],
        );
        insert_event_locked(
            &conn,
            now,
            "WARN",
            "ARQ",
            &format!("附件包 {} 超过最大重传次数未收到对端确认", bundle_id),
            Some(error_msg),
            self.retention_max_events,
        );
    }

    pub fn record_inbound_bundle(
        &self,
        bundle: &MailBundle,
        attachment_bytes: usize,
        is_duplicate: bool,
    ) {
        let now = now_ms();
        let now_i = now as i64;
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        if is_duplicate {
            let _ = conn.execute(
                "UPDATE global_counters
                 SET total_bundles_duplicate = total_bundles_duplicate + 1
                 WHERE id = 1",
                [],
            );
            return;
        }

        let _ = conn.execute(
            "INSERT OR REPLACE INTO mail_bundles (
                bundle_id, direction, src_node, dst_node, state,
                frame_count, ack_count, payload_bytes, attachment_bytes,
                retries, tracked_streams_json, manifest_json, raw_payload_blob,
                created_at_ms, last_sent_at_ms, acked_at_ms
             ) VALUES (?1, 'INBOUND', ?2, ?3, 'CONSUMED', ?4, ?5, ?6, ?7, 0, '[]', NULL, NULL, ?8, ?9, ?9)",
            params![
                bundle.manifest.bundle_id,
                bundle.manifest.src_node,
                bundle.manifest.dst_node,
                bundle.manifest.frames.len() as i64,
                bundle.manifest.acks.len() as i64,
                bundle.raw_payload_blob.len() as i64,
                attachment_bytes as i64,
                bundle.manifest.created_at_ms as i64,
                now_i,
            ],
        );
        let _ = conn.execute(
            "UPDATE global_counters
             SET total_bundles_received = total_bundles_received + 1,
                 total_attachment_bytes_received = total_attachment_bytes_received + ?1
             WHERE id = 1",
            params![attachment_bytes as i64],
        );
        bump_timeseries_locked(
            &conn,
            now,
            0,
            0,
            0,
            attachment_bytes as u64,
            0,
            0,
            0,
            1,
            0,
        );

        // Bound non-inflight mail_bundles history to 2000 rows
        let _ = conn.execute(
            "DELETE FROM mail_bundles
             WHERE state != 'IN_FLIGHT'
               AND bundle_id NOT IN (
                   SELECT bundle_id FROM mail_bundles
                   WHERE state != 'IN_FLIGHT'
                   ORDER BY last_sent_at_ms DESC LIMIT 2000
               )",
            [],
        );
    }

    pub fn list_mail_bundles(
        &self,
        state_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MailBundleRecord>> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let filter = state_filter
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("ALL"));

        let sql = if filter.is_some() {
            "SELECT bundle_id, direction, src_node, dst_node, state, frame_count, ack_count,
                    payload_bytes, attachment_bytes, retries, tracked_streams_json,
                    created_at_ms, last_sent_at_ms, acked_at_ms, error_detail
             FROM mail_bundles
             WHERE state = ?1
             ORDER BY last_sent_at_ms DESC
             LIMIT ?2"
        } else {
            "SELECT bundle_id, direction, src_node, dst_node, state, frame_count, ack_count,
                    payload_bytes, attachment_bytes, retries, tracked_streams_json,
                    created_at_ms, last_sent_at_ms, acked_at_ms, error_detail
             FROM mail_bundles
             ORDER BY last_sent_at_ms DESC
             LIMIT ?2"
        };

        let mut stmt = conn.prepare(sql)?;
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<MailBundleRecord> {
            let tracked_str: String = r.get(10)?;
            let tracked_streams: Vec<String> = serde_json::from_str(&tracked_str).unwrap_or_default();
            Ok(MailBundleRecord {
                bundle_id: r.get(0)?,
                direction: r.get(1)?,
                src_node: r.get(2)?,
                dst_node: r.get(3)?,
                state: r.get(4)?,
                frame_count: r.get::<_, i64>(5)?.max(0) as usize,
                ack_count: r.get::<_, i64>(6)?.max(0) as usize,
                payload_bytes: r.get::<_, i64>(7)?.max(0) as usize,
                attachment_bytes: r.get::<_, i64>(8)?.max(0) as usize,
                retries: r.get::<_, i64>(9)?.max(0) as u32,
                tracked_streams,
                created_at_ms: r.get::<_, i64>(11)?.max(0) as u64,
                last_sent_at_ms: r.get::<_, i64>(12)?.max(0) as u64,
                acked_at_ms: r.get::<_, Option<i64>>(13)?.map(|v| v.max(0) as u64),
                error_detail: r.get(14)?,
            })
        };

        let mut out = Vec::new();
        if let Some(st) = filter {
            let rows = stmt.query_map(params![st, limit as i64], map_row)?;
            for item in rows {
                out.push(item?);
            }
        } else {
            // When no filter, ?2 is still the first bound param if we prepare without ?1
            drop(stmt);
            let mut stmt_all = conn.prepare(
                "SELECT bundle_id, direction, src_node, dst_node, state, frame_count, ack_count,
                        payload_bytes, attachment_bytes, retries, tracked_streams_json,
                        created_at_ms, last_sent_at_ms, acked_at_ms, error_detail
                 FROM mail_bundles
                 ORDER BY last_sent_at_ms DESC
                 LIMIT ?1",
            )?;
            let rows = stmt_all.query_map(params![limit as i64], map_row)?;
            for item in rows {
                out.push(item?);
            }
        }
        Ok(out)
    }

    // ========================================================================
    // WebSocket Auth & Proxy Stream Lifecycle / Byte Traffic Persistence
    // ========================================================================

    pub fn record_ws_auth_ok(&self, source_id: &str, peer_addr: &str) {
        let now = now_ms();
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let _ = conn.execute(
            "UPDATE global_counters SET total_ws_auth_ok = total_ws_auth_ok + 1 WHERE id = 1",
            [],
        );
        insert_event_locked(
            &conn,
            now,
            "INFO",
            "WS_AUTH",
            &format!("客户端 '{}' 已通过鉴权接入 ({})", source_id, peer_addr),
            None,
            self.retention_max_events,
        );
    }

    pub fn record_ws_auth_rejected(&self, peer_addr: &str, reason: &str, source_blocked: bool) {
        let now = now_ms();
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        if source_blocked {
            let _ = conn.execute(
                "UPDATE global_counters
                 SET total_ws_source_blocked = total_ws_source_blocked + 1
                 WHERE id = 1",
                [],
            );
        } else {
            let _ = conn.execute(
                "UPDATE global_counters
                 SET total_ws_auth_err = total_ws_auth_err + 1
                 WHERE id = 1",
                [],
            );
        }
        insert_event_locked(
            &conn,
            now,
            "SECURITY",
            "WS_AUTH",
            &format!("拒绝客户端连接 {}：{}", peer_addr, reason),
            None,
            self.retention_max_events,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_stream_opened(
        &self,
        stream_id: &str,
        mode: &str,
        src_identity: &str,
        client_addr: &str,
        peer_node: Option<&str>,
        dst_codename: &str,
        target_host: &str,
        dst_port: u16,
        initial_status: &str,
        initial_bytes_up: u64,
    ) {
        let now = now_ms();
        let now_i = now as i64;
        let conn = self.conn.lock().expect("SQLite mutex poisoned");

        let _ = conn.execute(
            "INSERT OR REPLACE INTO proxy_streams (
                stream_id, mode, src_identity, client_addr, peer_node,
                dst_codename, target_host, dst_port, status,
                bytes_up, bytes_down, opened_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11, ?11)",
            params![
                stream_id,
                mode,
                src_identity,
                client_addr,
                peer_node,
                dst_codename,
                target_host,
                dst_port as i64,
                initial_status,
                initial_bytes_up as i64,
                now_i
            ],
        );

        let _ = conn.execute(
            "UPDATE global_counters
             SET total_streams_opened = total_streams_opened + 1,
                 total_bytes_up = total_bytes_up + ?1
             WHERE id = 1",
            params![initial_bytes_up as i64],
        );

        let _ = conn.execute(
            "INSERT INTO route_stats (codename, streams_opened, bytes_up, last_active_ms)
             VALUES (?1, 1, ?2, ?3)
             ON CONFLICT(codename) DO UPDATE SET
                 streams_opened = route_stats.streams_opened + 1,
                 bytes_up = route_stats.bytes_up + excluded.bytes_up,
                 last_active_ms = excluded.last_active_ms",
            params![dst_codename, initial_bytes_up as i64, now_i],
        );

        bump_timeseries_locked(&conn, now, initial_bytes_up, 0, 0, 0, 1, 0, 0, 0, 0);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_stream_rejected(
        &self,
        stream_id: &str,
        mode: &str,
        src_identity: &str,
        client_addr: &str,
        dst_codename: &str,
        dst_port: u16,
        reason: &str,
    ) {
        let now = now_ms();
        let now_i = now as i64;
        let conn = self.conn.lock().expect("SQLite mutex poisoned");

        let _ = conn.execute(
            "INSERT OR REPLACE INTO proxy_streams (
                stream_id, mode, src_identity, client_addr, peer_node,
                dst_codename, target_host, dst_port, status,
                bytes_up, bytes_down, opened_at_ms, updated_at_ms, closed_at_ms, error_detail
             ) VALUES (?1, ?2, ?3, ?4, NULL, ?5, '', ?6, 'REJECTED', 0, 0, ?7, ?7, ?7, ?8)",
            params![
                stream_id,
                mode,
                src_identity,
                client_addr,
                dst_codename,
                dst_port as i64,
                now_i,
                reason
            ],
        );

        let _ = conn.execute(
            "UPDATE global_counters
             SET total_streams_rejected = total_streams_rejected + 1
             WHERE id = 1",
            [],
        );

        let _ = conn.execute(
            "INSERT INTO route_stats (codename, streams_rejected, last_active_ms)
             VALUES (?1, 1, ?2)
             ON CONFLICT(codename) DO UPDATE SET
                 streams_rejected = route_stats.streams_rejected + 1,
                 last_active_ms = excluded.last_active_ms",
            params![dst_codename, now_i],
        );

        bump_timeseries_locked(&conn, now, 0, 0, 0, 0, 0, 1, 0, 0, 0);
        insert_event_locked(
            &conn,
            now,
            "SECURITY",
            "PROXY",
            &format!(
                "拦截代理请求 {}:{} (来源: {})",
                dst_codename, dst_port, src_identity
            ),
            Some(reason),
            self.retention_max_events,
        );
    }

    pub fn update_stream_status(&self, stream_id: &str, status: &str, detail: Option<&str>) {
        let now_i = now_ms() as i64;
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        if let Some(d) = detail {
            let _ = conn.execute(
                "UPDATE proxy_streams
                 SET status = ?1, updated_at_ms = ?2, error_detail = ?3
                 WHERE stream_id = ?4 AND closed_at_ms IS NULL",
                params![status, now_i, d, stream_id],
            );
        } else {
            let _ = conn.execute(
                "UPDATE proxy_streams
                 SET status = ?1, updated_at_ms = ?2
                 WHERE stream_id = ?3 AND closed_at_ms IS NULL",
                params![status, now_i, stream_id],
            );
        }
    }

    pub fn record_stream_traffic(
        &self,
        stream_id: &str,
        dst_codename: &str,
        add_bytes_up: u64,
        add_bytes_down: u64,
    ) {
        if add_bytes_up == 0 && add_bytes_down == 0 {
            return;
        }
        let now = now_ms();
        let now_i = now as i64;
        let conn = self.conn.lock().expect("SQLite mutex poisoned");

        let _ = conn.execute(
            "UPDATE proxy_streams
             SET bytes_up = bytes_up + ?1,
                 bytes_down = bytes_down + ?2,
                 updated_at_ms = ?3
             WHERE stream_id = ?4",
            params![add_bytes_up as i64, add_bytes_down as i64, now_i, stream_id],
        );

        let _ = conn.execute(
            "UPDATE global_counters
             SET total_bytes_up = total_bytes_up + ?1,
                 total_bytes_down = total_bytes_down + ?2
             WHERE id = 1",
            params![add_bytes_up as i64, add_bytes_down as i64],
        );

        if !dst_codename.is_empty() {
            let _ = conn.execute(
                "INSERT INTO route_stats (codename, bytes_up, bytes_down, last_active_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(codename) DO UPDATE SET
                     bytes_up = route_stats.bytes_up + excluded.bytes_up,
                     bytes_down = route_stats.bytes_down + excluded.bytes_down,
                     last_active_ms = excluded.last_active_ms",
                params![
                    dst_codename,
                    add_bytes_up as i64,
                    add_bytes_down as i64,
                    now_i
                ],
            );
        }

        bump_timeseries_locked(&conn, now, add_bytes_up, add_bytes_down, 0, 0, 0, 0, 0, 0, 0);
    }

    pub fn record_stream_closed(
        &self,
        stream_id: &str,
        dst_codename: &str,
        error_detail: Option<&str>,
    ) {
        let now = now_ms();
        let now_i = now as i64;
        let final_status = if error_detail.is_some() {
            "FAILED"
        } else {
            "COMPLETED"
        };

        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let changed = conn
            .execute(
                "UPDATE proxy_streams
                 SET status = ?1,
                     updated_at_ms = ?2,
                     closed_at_ms = ?2,
                     error_detail = COALESCE(?3, error_detail)
                 WHERE stream_id = ?4 AND closed_at_ms IS NULL",
                params![final_status, now_i, error_detail, stream_id],
            )
            .unwrap_or(0);

        if changed > 0 {
            if error_detail.is_some() {
                let _ = conn.execute(
                    "UPDATE global_counters
                     SET total_streams_failed = total_streams_failed + 1
                     WHERE id = 1",
                    [],
                );
                if !dst_codename.is_empty() {
                    let _ = conn.execute(
                        "UPDATE route_stats
                         SET streams_failed = streams_failed + 1, last_active_ms = ?1
                         WHERE codename = ?2",
                        params![now_i, dst_codename],
                    );
                }
            } else {
                let _ = conn.execute(
                    "UPDATE global_counters
                     SET total_streams_completed = total_streams_completed + 1
                     WHERE id = 1",
                    [],
                );
                if !dst_codename.is_empty() {
                    let _ = conn.execute(
                        "UPDATE route_stats
                         SET streams_completed = streams_completed + 1, last_active_ms = ?1
                         WHERE codename = ?2",
                        params![now_i, dst_codename],
                    );
                }
            }

            // Periodic bounded pruning of closed proxy_streams
            let _ = conn.execute(
                "DELETE FROM proxy_streams
                 WHERE closed_at_ms IS NOT NULL
                   AND stream_id NOT IN (
                       SELECT stream_id FROM proxy_streams
                       WHERE closed_at_ms IS NOT NULL
                       ORDER BY updated_at_ms DESC LIMIT ?1
                   )",
                params![self.retention_max_streams as i64],
            );
        }
    }

    pub fn list_proxy_streams(
        &self,
        status_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ProxyStreamRecord>> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let filter = status_filter
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("ALL"));

        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<ProxyStreamRecord> {
            Ok(ProxyStreamRecord {
                stream_id: r.get(0)?,
                mode: r.get(1)?,
                src_identity: r.get(2)?,
                client_addr: r.get(3)?,
                peer_node: r.get(4)?,
                dst_codename: r.get(5)?,
                target_host: r.get(6)?,
                dst_port: r.get::<_, i64>(7)?.max(0) as u16,
                status: r.get(8)?,
                bytes_up: r.get::<_, i64>(9)?.max(0) as u64,
                bytes_down: r.get::<_, i64>(10)?.max(0) as u64,
                opened_at_ms: r.get::<_, i64>(11)?.max(0) as u64,
                updated_at_ms: r.get::<_, i64>(12)?.max(0) as u64,
                closed_at_ms: r.get::<_, Option<i64>>(13)?.map(|v| v.max(0) as u64),
                error_detail: r.get(14)?,
            })
        };

        let mut out = Vec::new();
        match filter {
            Some("ACTIVE") => {
                let mut stmt = conn.prepare(
                    "SELECT stream_id, mode, src_identity, client_addr, peer_node,
                            dst_codename, target_host, dst_port, status,
                            bytes_up, bytes_down, opened_at_ms, updated_at_ms, closed_at_ms, error_detail
                     FROM proxy_streams
                     WHERE closed_at_ms IS NULL
                     ORDER BY updated_at_ms DESC
                     LIMIT ?1",
                )?;
                for item in stmt.query_map(params![limit as i64], map_row)? {
                    out.push(item?);
                }
            }
            Some(exact_status) => {
                let mut stmt = conn.prepare(
                    "SELECT stream_id, mode, src_identity, client_addr, peer_node,
                            dst_codename, target_host, dst_port, status,
                            bytes_up, bytes_down, opened_at_ms, updated_at_ms, closed_at_ms, error_detail
                     FROM proxy_streams
                     WHERE status = ?1
                     ORDER BY updated_at_ms DESC
                     LIMIT ?2",
                )?;
                for item in stmt.query_map(params![exact_status, limit as i64], map_row)? {
                    out.push(item?);
                }
            }
            None => {
                let mut stmt = conn.prepare(
                    "SELECT stream_id, mode, src_identity, client_addr, peer_node,
                            dst_codename, target_host, dst_port, status,
                            bytes_up, bytes_down, opened_at_ms, updated_at_ms, closed_at_ms, error_detail
                     FROM proxy_streams
                     ORDER BY updated_at_ms DESC
                     LIMIT ?1",
                )?;
                for item in stmt.query_map(params![limit as i64], map_row)? {
                    out.push(item?);
                }
            }
        }

        Ok(out)
    }

    // ========================================================================
    // Event Logs, Telemetry Snapshot & Database Maintenance
    // ========================================================================

    pub fn log_event(&self, level: &str, category: &str, summary: &str, detail: Option<&str>) {
        let now = now_ms();
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        insert_event_locked(
            &conn,
            now,
            level,
            category,
            summary,
            detail,
            self.retention_max_events,
        );
    }

    pub fn list_events(
        &self,
        category_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<EventLogRecord>> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        let cat = category_filter
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("ALL"));

        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<EventLogRecord> {
            Ok(EventLogRecord {
                id: r.get(0)?,
                ts_ms: r.get::<_, i64>(1)?.max(0) as u64,
                level: r.get(2)?,
                category: r.get(3)?,
                summary: r.get(4)?,
                detail: r.get(5)?,
            })
        };

        let mut out = Vec::new();
        if let Some(c) = cat {
            let mut stmt = conn.prepare(
                "SELECT id, ts_ms, level, category, summary, detail
                 FROM event_logs
                 WHERE category = ?1
                 ORDER BY id DESC
                 LIMIT ?2",
            )?;
            for item in stmt.query_map(params![c, limit as i64], map_row)? {
                out.push(item?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, ts_ms, level, category, summary, detail
                 FROM event_logs
                 ORDER BY id DESC
                 LIMIT ?1",
            )?;
            for item in stmt.query_map(params![limit as i64], map_row)? {
                out.push(item?);
            }
        }
        Ok(out)
    }

    pub fn get_telemetry_snapshot(&self) -> Result<DbTelemetrySnapshot> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");

        let sync_state = conn.query_row(
            "SELECT driver, uid_validity, last_seen_uid, total_cycles, success_cycles, error_cycles,
                    last_sync_started_ms, last_sync_finished_ms, last_sync_duration_ms, next_sync_at_ms,
                    last_sync_status, last_sync_error, drafts_scanned_total, drafts_matched_total,
                    drafts_appended_total, drafts_gc_deleted_total
             FROM sync_state WHERE id = 1",
            [],
            |r| {
                Ok(SyncStateRecord {
                    driver: r.get(0)?,
                    uid_validity: r.get::<_, i64>(1)?.max(0) as u32,
                    last_seen_uid: r.get::<_, i64>(2)?.max(0) as u32,
                    total_cycles: r.get::<_, i64>(3)?.max(0) as u64,
                    success_cycles: r.get::<_, i64>(4)?.max(0) as u64,
                    error_cycles: r.get::<_, i64>(5)?.max(0) as u64,
                    last_sync_started_ms: r.get::<_, i64>(6)?.max(0) as u64,
                    last_sync_finished_ms: r.get::<_, i64>(7)?.max(0) as u64,
                    last_sync_duration_ms: r.get::<_, i64>(8)?.max(0) as u64,
                    next_sync_at_ms: r.get::<_, i64>(9)?.max(0) as u64,
                    last_sync_status: r.get(10)?,
                    last_sync_error: r.get(11)?,
                    drafts_scanned_total: r.get::<_, i64>(12)?.max(0) as u64,
                    drafts_matched_total: r.get::<_, i64>(13)?.max(0) as u64,
                    drafts_appended_total: r.get::<_, i64>(14)?.max(0) as u64,
                    drafts_gc_deleted_total: r.get::<_, i64>(15)?.max(0) as u64,
                })
            },
        )?;

        let counters = conn.query_row(
            "SELECT total_ws_auth_ok, total_ws_auth_err, total_ws_source_blocked,
                    total_streams_opened, total_streams_completed, total_streams_failed, total_streams_rejected,
                    total_bytes_up, total_bytes_down,
                    total_bundles_sent, total_bundles_received, total_bundles_acked,
                    total_bundles_retransmitted, total_bundles_expired, total_bundles_duplicate,
                    total_attachment_bytes_sent, total_attachment_bytes_received,
                    ack_rtt_sum_ms, ack_rtt_samples
             FROM global_counters WHERE id = 1",
            [],
            |r| {
                let rtt_sum = r.get::<_, i64>(17)?.max(0) as u64;
                let rtt_samples = r.get::<_, i64>(18)?.max(0) as u64;
                let avg_ack_rtt_ms = if rtt_samples > 0 {
                    Some(rtt_sum / rtt_samples)
                } else {
                    None
                };
                Ok(GlobalCounters {
                    total_ws_auth_ok: r.get::<_, i64>(0)?.max(0) as u64,
                    total_ws_auth_err: r.get::<_, i64>(1)?.max(0) as u64,
                    total_ws_source_blocked: r.get::<_, i64>(2)?.max(0) as u64,
                    total_streams_opened: r.get::<_, i64>(3)?.max(0) as u64,
                    total_streams_completed: r.get::<_, i64>(4)?.max(0) as u64,
                    total_streams_failed: r.get::<_, i64>(5)?.max(0) as u64,
                    total_streams_rejected: r.get::<_, i64>(6)?.max(0) as u64,
                    total_bytes_up: r.get::<_, i64>(7)?.max(0) as u64,
                    total_bytes_down: r.get::<_, i64>(8)?.max(0) as u64,
                    total_bundles_sent: r.get::<_, i64>(9)?.max(0) as u64,
                    total_bundles_received: r.get::<_, i64>(10)?.max(0) as u64,
                    total_bundles_acked: r.get::<_, i64>(11)?.max(0) as u64,
                    total_bundles_retransmitted: r.get::<_, i64>(12)?.max(0) as u64,
                    total_bundles_expired: r.get::<_, i64>(13)?.max(0) as u64,
                    total_bundles_duplicate: r.get::<_, i64>(14)?.max(0) as u64,
                    total_attachment_bytes_sent: r.get::<_, i64>(15)?.max(0) as u64,
                    total_attachment_bytes_received: r.get::<_, i64>(16)?.max(0) as u64,
                    avg_ack_rtt_ms,
                    ack_rtt_samples: rtt_samples,
                })
            },
        )?;

        let mut route_stats = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT codename, streams_opened, streams_completed, streams_failed,
                        streams_rejected, bytes_up, bytes_down, last_active_ms
                 FROM route_stats
                 ORDER BY (bytes_up + bytes_down) DESC, streams_opened DESC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(RouteStatRecord {
                    codename: r.get(0)?,
                    streams_opened: r.get::<_, i64>(1)?.max(0) as u64,
                    streams_completed: r.get::<_, i64>(2)?.max(0) as u64,
                    streams_failed: r.get::<_, i64>(3)?.max(0) as u64,
                    streams_rejected: r.get::<_, i64>(4)?.max(0) as u64,
                    bytes_up: r.get::<_, i64>(5)?.max(0) as u64,
                    bytes_down: r.get::<_, i64>(6)?.max(0) as u64,
                    last_active_ms: r.get::<_, i64>(7)?.max(0) as u64,
                })
            })?;
            for item in rows {
                route_stats.push(item?);
            }
        }

        let mut timeseries = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT bucket_start_ms, bytes_up, bytes_down, attachment_bytes_sent,
                        attachment_bytes_received, streams_opened, streams_rejected,
                        bundles_sent, bundles_received, sync_errors
                 FROM metrics_timeseries
                 ORDER BY bucket_start_ms DESC
                 LIMIT 60",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(TimeseriesPoint {
                    bucket_start_ms: r.get::<_, i64>(0)?.max(0) as u64,
                    bytes_up: r.get::<_, i64>(1)?.max(0) as u64,
                    bytes_down: r.get::<_, i64>(2)?.max(0) as u64,
                    attachment_bytes_sent: r.get::<_, i64>(3)?.max(0) as u64,
                    attachment_bytes_received: r.get::<_, i64>(4)?.max(0) as u64,
                    streams_opened: r.get::<_, i64>(5)?.max(0) as u64,
                    streams_rejected: r.get::<_, i64>(6)?.max(0) as u64,
                    bundles_sent: r.get::<_, i64>(7)?.max(0) as u64,
                    bundles_received: r.get::<_, i64>(8)?.max(0) as u64,
                    sync_errors: r.get::<_, i64>(9)?.max(0) as u64,
                })
            })?;
            for item in rows {
                timeseries.push(item?);
            }
            timeseries.reverse();
        }

        let db_stats = self.compute_db_stats_locked(&conn);

        Ok(DbTelemetrySnapshot {
            sync_state,
            counters,
            route_stats,
            timeseries,
            db_stats,
        })
    }

    pub fn prune_and_vacuum(
        &self,
        keep_streams: usize,
        keep_events: usize,
        reset_counters: bool,
    ) -> Result<SqliteFileStats> {
        let conn = self.conn.lock().expect("SQLite mutex poisoned");
        conn.execute(
            "DELETE FROM proxy_streams
             WHERE closed_at_ms IS NOT NULL
               AND stream_id NOT IN (
                   SELECT stream_id FROM proxy_streams
                   WHERE closed_at_ms IS NOT NULL
                   ORDER BY updated_at_ms DESC LIMIT ?1
               )",
            params![keep_streams as i64],
        )?;
        conn.execute(
            "DELETE FROM mail_bundles
             WHERE state != 'IN_FLIGHT'
               AND bundle_id NOT IN (
                   SELECT bundle_id FROM mail_bundles
                   WHERE state != 'IN_FLIGHT'
                   ORDER BY last_sent_at_ms DESC LIMIT ?1
               )",
            params![keep_streams.max(50) as i64],
        )?;
        conn.execute(
            "DELETE FROM event_logs
             WHERE id NOT IN (SELECT id FROM event_logs ORDER BY id DESC LIMIT ?1)",
            params![keep_events as i64],
        )?;

        if reset_counters {
            conn.execute("DELETE FROM global_counters", [])?;
            conn.execute("INSERT INTO global_counters (id) VALUES (1)", [])?;
            conn.execute("DELETE FROM route_stats", [])?;
            conn.execute("DELETE FROM metrics_timeseries", [])?;
        }

        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;");
        Ok(self.compute_db_stats_locked(&conn))
    }

    fn compute_db_stats_locked(&self, conn: &Connection) -> SqliteFileStats {
        let count_of = |table: &str| -> u64 {
            conn.query_row(&format!("SELECT COUNT(*) FROM {}", table), [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap_or(0)
            .max(0) as u64
        };

        let file_size_bytes = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        let wal_path = PathBuf::from(format!("{}-wal", self.path.display()));
        let wal_size_bytes = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);

        SqliteFileStats {
            sqlite_path: self.sqlite_path_display(),
            file_size_bytes,
            wal_size_bytes,
            routes_rows: count_of("routes"),
            streams_rows: count_of("proxy_streams"),
            bundles_rows: count_of("mail_bundles"),
            seen_bundles_rows: count_of("seen_bundles"),
            events_rows: count_of("event_logs"),
            timeseries_rows: count_of("metrics_timeseries"),
            history_rows: count_of("config_history"),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn bump_timeseries_locked(
    conn: &Connection,
    ts_ms: u64,
    b_up: u64,
    b_down: u64,
    att_sent: u64,
    att_recv: u64,
    st_open: u64,
    st_rej: u64,
    bd_sent: u64,
    bd_recv: u64,
    sync_err: u64,
) {
    let bucket = (ts_ms - (ts_ms % 60_000)) as i64;
    let _ = conn.execute(
        "INSERT INTO metrics_timeseries (
            bucket_start_ms, bytes_up, bytes_down, attachment_bytes_sent, attachment_bytes_received,
            streams_opened, streams_rejected, bundles_sent, bundles_received, sync_errors
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(bucket_start_ms) DO UPDATE SET
             bytes_up = metrics_timeseries.bytes_up + excluded.bytes_up,
             bytes_down = metrics_timeseries.bytes_down + excluded.bytes_down,
             attachment_bytes_sent = metrics_timeseries.attachment_bytes_sent + excluded.attachment_bytes_sent,
             attachment_bytes_received = metrics_timeseries.attachment_bytes_received + excluded.attachment_bytes_received,
             streams_opened = metrics_timeseries.streams_opened + excluded.streams_opened,
             streams_rejected = metrics_timeseries.streams_rejected + excluded.streams_rejected,
             bundles_sent = metrics_timeseries.bundles_sent + excluded.bundles_sent,
             bundles_received = metrics_timeseries.bundles_received + excluded.bundles_received,
             sync_errors = metrics_timeseries.sync_errors + excluded.sync_errors",
        params![
            bucket,
            b_up as i64,
            b_down as i64,
            att_sent as i64,
            att_recv as i64,
            st_open as i64,
            st_rej as i64,
            bd_sent as i64,
            bd_recv as i64,
            sync_err as i64,
        ],
    );

    // Keep last 24h (1440 1-minute buckets)
    let cutoff = bucket - (1440 * 60_000);
    let _ = conn.execute(
        "DELETE FROM metrics_timeseries WHERE bucket_start_ms < ?1",
        params![cutoff],
    );
}

fn insert_event_locked(
    conn: &Connection,
    ts_ms: u64,
    level: &str,
    category: &str,
    summary: &str,
    detail: Option<&str>,
    max_rows: usize,
) {
    let _ = conn.execute(
        "INSERT INTO event_logs (ts_ms, level, category, summary, detail)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![ts_ms as i64, level, category, summary, detail],
    );
    let _ = conn.execute(
        "DELETE FROM event_logs
         WHERE id NOT IN (SELECT id FROM event_logs ORDER BY id DESC LIMIT ?1)",
        params![max_rows as i64],
    );
}
