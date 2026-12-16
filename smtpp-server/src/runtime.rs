use crate::config::{validate_single_route, BootstrapConfig, RouteEntry, RuntimeConfig};
use crate::crypto::CryptoEngine;
use crate::db::{DbStore, DbTelemetrySnapshot, StoredAppConfig};
use crate::mail_worker::MailSyncWorker;
use crate::router::{LiveRouterSnapshot, RouterCore};
use crate::storage::build_storage;
use crate::ws_server;
use anyhow::{bail, Result};
use serde::Serialize;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{oneshot, watch, Mutex, Notify};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

struct ActiveGeneration {
    router: Arc<RouterCore>,
    manual_sync: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
    mail_handle: JoinHandle<()>,
    ws_handle: JoinHandle<()>,
}

struct ControllerState {
    stored: StoredAppConfig,
    active: Option<ActiveGeneration>,
    engine_error: Option<String>,
}

pub struct EngineController {
    bootstrap: BootstrapConfig,
    db: Arc<DbStore>,
    started_at: Instant,
    sync_on_start: bool,
    state: Mutex<ControllerState>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineStatusSummary {
    pub version: &'static str,
    pub uptime_secs: u64,
    pub configured: bool,
    pub service_enabled: bool,
    pub engine_running: bool,
    pub engine_error: Option<String>,
    pub revision: i64,
    pub config_updated_at_ms: u64,
    pub node_id: String,
    pub peer_nodes: Vec<String>,
    pub localhost_alias: Option<String>,
    pub ws_listen_addr: String,
    pub ws_tls_enabled: bool,
    pub web_listen_addr: String,
    pub mail_driver: String,
    pub mail_target_desc: String,
    pub poll_interval_secs: u64,
    pub active_poll_interval_secs: u64,
    pub active_window_secs: u64,
    pub immediate_outbound_flush: bool,
    pub max_attachment_bytes: usize,
    pub routes_total: usize,
    pub routes_enabled: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FullOverviewResponse {
    pub engine: EngineStatusSummary,
    pub live: LiveRouterSnapshot,
    pub telemetry: DbTelemetrySnapshot,
    pub routes: Vec<RouteEntry>,
}

impl EngineController {
    pub async fn initialize(
        bootstrap: BootstrapConfig,
        db: Arc<DbStore>,
        sync_on_start: bool,
    ) -> Result<Arc<Self>> {
        let stored = db.load_or_init_config()?;

        let ctrl = Arc::new(Self {
            bootstrap,
            db,
            started_at: Instant::now(),
            sync_on_start,
            state: Mutex::new(ControllerState {
                stored: stored.clone(),
                active: None,
                engine_error: None,
            }),
        });

        if stored.configured && stored.config.enabled {
            let mut st = ctrl.state.lock().await;
            if let Err(e) = ctrl
                .start_generation_locked(&mut st, stored.config, sync_on_start)
                .await
            {
                let msg = format!("{:#}", e);
                error!(error = %msg, "Failed to start runtime engine on boot");
                st.engine_error = Some(msg.clone());
                ctrl.db.log_event(
                    "ERROR",
                    "CONFIG",
                    "启动时加载运行引擎失败，请在 Web 管理端检查配置",
                    Some(&msg),
                );
            }
        } else {
            info!(
                configured = stored.configured,
                enabled = stored.config.enabled,
                "SMTPP runtime engine is in standby; awaiting configuration/activation via Web Admin Console"
            );
        }

        Ok(ctrl)
    }

    pub fn bootstrap(&self) -> &BootstrapConfig {
        &self.bootstrap
    }

    pub fn db(&self) -> &Arc<DbStore> {
        &self.db
    }

    pub async fn get_stored_config(&self) -> StoredAppConfig {
        self.state.lock().await.stored.clone()
    }

    pub async fn apply_runtime_config(
        &self,
        mut new_cfg: RuntimeConfig,
        action: &str,
        actor_ip: &str,
    ) -> Result<StoredAppConfig> {
        new_cfg.sanitize();
        new_cfg.validate(new_cfg.enabled)?;

        let mut st = self.state.lock().await;
        let old_cfg = st.stored.config.clone();

        // Reset IMAP/Dir cursor if underlying mailbox target changed
        let mailbox_changed = old_cfg.mail.driver != new_cfg.mail.driver
            || old_cfg.mail.imap_host != new_cfg.mail.imap_host
            || old_cfg.mail.imap_port != new_cfg.mail.imap_port
            || old_cfg.mail.imap_user != new_cfg.mail.imap_user
            || old_cfg.mail.drafts_folder != new_cfg.mail.drafts_folder
            || old_cfg.mail.mock_dir_path != new_cfg.mail.mock_dir_path;

        let saved = self
            .db
            .save_runtime_config(&new_cfg, true, action, actor_ip)?;

        if mailbox_changed {
            self.db.reset_sync_cursor(&new_cfg.mail.driver);
        }

        // Fast path: zero-downtime hot swap when only routes or WS auth/ACL settings changed
        if new_cfg.enabled
            && st.active.is_some()
            && st.engine_error.is_none()
            && old_cfg.can_hot_swap_in_place(&new_cfg)
        {
            if let Some(ref active) = st.active {
                active.router.hot_update_config(new_cfg);
            }
            st.stored = saved.clone();
            info!(
                revision = saved.revision,
                action,
                "Applied zero-downtime hot configuration update"
            );
            return Ok(saved);
        }

        // Full lifecycle transition: cleanly stop previous workers and start new generation if enabled
        Self::stop_generation_locked(&mut st).await;
        st.stored = saved.clone();

        if saved.config.enabled {
            if let Err(e) = self
                .start_generation_locked(&mut st, saved.config.clone(), self.sync_on_start)
                .await
            {
                let msg = format!("{:#}", e);
                st.engine_error = Some(msg.clone());
                self.db.log_event(
                    "ERROR",
                    "CONFIG",
                    "配置已保存至 SQLite，但运行引擎启动失败",
                    Some(&msg),
                );
                bail!("配置已保存，但启动运行服务失败: {}", msg);
            }
        } else {
            st.engine_error = None;
            info!("Runtime proxy & mail engine paused via Web Admin Console");
        }

        Ok(saved)
    }

    pub async fn toggle_service_enabled(
        &self,
        enabled: bool,
        actor_ip: &str,
    ) -> Result<StoredAppConfig> {
        let mut cfg = self.state.lock().await.stored.config.clone();
        cfg.enabled = enabled;
        let action = if enabled {
            "WEB_SERVICE_START"
        } else {
            "WEB_SERVICE_PAUSE"
        };
        self.apply_runtime_config(cfg, action, actor_ip).await
    }

    pub async fn upsert_route(
        &self,
        mut route: RouteEntry,
        original_codename: Option<&str>,
        actor_ip: &str,
    ) -> Result<StoredAppConfig> {
        let mut cfg = self.state.lock().await.stored.config.clone();

        route.codename = route.codename.trim().to_string();
        route.owner_node = route.owner_node.trim().to_string();
        route.client_ip = route.client_ip.trim().to_string();
        route.description = route.description.trim().to_string();

        let mut valid_nodes: HashSet<&str> =
            cfg.node.peer_nodes.iter().map(|s| s.as_str()).collect();
        valid_nodes.insert(cfg.node.node_id.as_str());
        validate_single_route(&route, &valid_nodes)?;

        if let Some(orig) = original_codename {
            if orig != route.codename && cfg.routes.iter().any(|r| r.codename == route.codename) {
                bail!("目标路由代号 '{}' 已存在", route.codename);
            }
            if let Some(slot) = cfg.routes.iter_mut().find(|r| r.codename == orig) {
                *slot = route;
            } else {
                cfg.routes.push(route);
            }
        } else if let Some(slot) = cfg.routes.iter_mut().find(|r| r.codename == route.codename) {
            *slot = route;
        } else {
            cfg.routes.push(route);
        }

        self.apply_runtime_config(cfg, "WEB_ROUTE_UPSERT", actor_ip)
            .await
    }

    pub async fn delete_route(&self, codename: &str, actor_ip: &str) -> Result<StoredAppConfig> {
        let mut cfg = self.state.lock().await.stored.config.clone();
        let before = cfg.routes.len();
        cfg.routes.retain(|r| r.codename != codename);
        if cfg.routes.len() == before {
            bail!("未找到目标路由代号 '{}'", codename);
        }
        if cfg.enabled && cfg.routes.is_empty() {
            bail!("服务启用状态下至少需保留一条目标路由；如需清空请先暂停服务");
        }
        self.apply_runtime_config(cfg, "WEB_ROUTE_DELETE", actor_ip)
            .await
    }

    pub async fn trigger_sync_now(&self) -> Result<()> {
        let st = self.state.lock().await;
        let Some(ref active) = st.active else {
            bail!("当前运行引擎未启动，请先启用服务后再执行立即同步");
        };
        active.manual_sync.notify_one();
        Ok(())
    }

    pub async fn build_overview(&self) -> Result<FullOverviewResponse> {
        let (stored, engine_running, engine_error, live) = {
            let st = self.state.lock().await;
            let live = if let Some(ref active) = st.active {
                active.router.live_snapshot().await
            } else {
                LiveRouterSnapshot {
                    active_ws_sessions: 0,
                    ws_sessions: Vec::new(),
                    active_entry_streams: 0,
                    active_exit_streams: 0,
                    in_flight_bundles: 0,
                    outbox_total_frames: 0,
                    outbox_total_acks: 0,
                    peer_outboxes: Vec::new(),
                    adaptive_fast_mode: false,
                    active_mode_remaining_secs: 0,
                }
            };
            (
                st.stored.clone(),
                st.active.is_some(),
                st.engine_error.clone(),
                live,
            )
        };

        let cfg = &stored.config;
        let mail_target_desc = if cfg.mail.driver == "imap" {
            if cfg.mail.imap_host.is_empty() {
                "IMAPS (待填写邮箱服务器)".to_string()
            } else {
                format!(
                    "{}:{} / {} ({})",
                    cfg.mail.imap_host,
                    cfg.mail.imap_port,
                    cfg.mail.drafts_folder,
                    cfg.mail.imap_user
                )
            }
        } else {
            format!("本地目录: {}", cfg.mail.mock_dir_path)
        };

        let routes_enabled = cfg.routes.iter().filter(|r| r.enabled).count();
        let engine = EngineStatusSummary {
            version: env!("CARGO_PKG_VERSION"),
            uptime_secs: self.started_at.elapsed().as_secs(),
            configured: stored.configured,
            service_enabled: cfg.enabled,
            engine_running,
            engine_error,
            revision: stored.revision,
            config_updated_at_ms: stored.updated_at_ms,
            node_id: cfg.node.node_id.clone(),
            peer_nodes: cfg.node.peer_nodes.clone(),
            localhost_alias: cfg.node.localhost_alias.clone(),
            ws_listen_addr: cfg.ws.listen_addr.clone(),
            ws_tls_enabled: cfg.ws.tls_cert_path.is_some(),
            web_listen_addr: self.bootstrap.web.listen_addr.clone(),
            mail_driver: cfg.mail.driver.clone(),
            mail_target_desc,
            poll_interval_secs: cfg.mail.poll_interval_secs,
            active_poll_interval_secs: cfg.mail.effective_active_poll_interval_secs(),
            active_window_secs: cfg.mail.active_window_secs,
            immediate_outbound_flush: cfg.mail.immediate_outbound_flush,
            max_attachment_bytes: cfg.mail.max_attachment_bytes,
            routes_total: cfg.routes.len(),
            routes_enabled,
        };

        let telemetry = self.db.get_telemetry_snapshot()?;

        Ok(FullOverviewResponse {
            engine,
            live,
            telemetry,
            routes: cfg.routes.clone(),
        })
    }

    pub async fn shutdown(&self) {
        let mut st = self.state.lock().await;
        Self::stop_generation_locked(&mut st).await;
    }

    async fn start_generation_locked(
        &self,
        st: &mut ControllerState,
        cfg: RuntimeConfig,
        sync_on_start: bool,
    ) -> Result<()> {
        let master_psk = cfg.decode_psk()?;
        let crypto = CryptoEngine::new(&master_psk);
        let storage = build_storage(&cfg.mail)?;
        let router = Arc::new(RouterCore::new(cfg, Arc::clone(&self.db)));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let manual_sync = Arc::new(Notify::new());
        let (bind_tx, bind_rx) = oneshot::channel::<std::result::Result<(), String>>();

        let ws_router = Arc::clone(&router);
        let ws_shutdown = shutdown_rx.clone();
        let ws_handle = tokio::spawn(async move {
            if let Err(e) = ws_server::run_ws_server(ws_router, ws_shutdown, Some(bind_tx)).await {
                warn!(error = %e, "WebSocket server task exited with error");
            }
        });

        match bind_rx.await {
            Ok(Ok(())) => {}
            Ok(Err(err_msg)) => {
                let _ = shutdown_tx.send(true);
                let _ = ws_handle.await;
                bail!("{}", err_msg);
            }
            Err(_) => {
                let _ = shutdown_tx.send(true);
                let _ = ws_handle.await;
                bail!("WebSocket 监听任务在绑定端口前异常退出");
            }
        }

        let mail_worker = MailSyncWorker::new(
            Arc::clone(&router),
            storage,
            crypto,
            Arc::clone(&manual_sync),
        );
        let mail_handle = tokio::spawn(mail_worker.run(shutdown_rx, sync_on_start));

        st.active = Some(ActiveGeneration {
            router,
            manual_sync,
            shutdown_tx,
            mail_handle,
            ws_handle,
        });
        st.engine_error = None;
        Ok(())
    }

    async fn stop_generation_locked(st: &mut ControllerState) {
        if let Some(active) = st.active.take() {
            let _ = active.shutdown_tx.send(true);
            let _ = tokio::join!(active.mail_handle, active.ws_handle);
        }
    }
}
