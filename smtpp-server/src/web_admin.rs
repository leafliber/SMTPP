use crate::config::{MailConfig, RouteEntry, RuntimeConfig};
use crate::crypto::constant_time_eq;
use crate::runtime::EngineController;
use crate::storage::test_mail_storage_connectivity;
use crate::ws_server::build_optional_tls_acceptor;
use anyhow::{anyhow, bail, Context, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

const WEB_UI_HTML: &str = include_str!("web_ui.html");
const SESSION_COOKIE_NAME: &str = "smtpp_admin_session";
const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const LOGIN_FAIL_DELAY_MS: u64 = 300;
const RATE_LIMIT_WINDOW_SECS: u64 = 300;
const RATE_LIMIT_MAX_ATTEMPTS: u32 = 8;
const RATE_LIMIT_LOCKOUT_SECS: u64 = 60;

struct LoginAttemptTracker {
    failures: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

struct WebAdminServer {
    controller: Arc<EngineController>,
    tls_enabled: bool,
    password_sha256: [u8; 32],
    rate_limiter: Mutex<HashMap<IpAddr, LoginAttemptTracker>>,
}

struct HttpRequest {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status_code: u16,
    status_text: &'static str,
    content_type: String,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json<T: Serialize>(status_code: u16, payload: &T) -> Self {
        let body = serde_json::to_vec(payload)
            .unwrap_or_else(|_| b"{\"error\":\"serialization failed\"}".to_vec());
        Self {
            status_code,
            status_text: status_reason(status_code),
            content_type: "application/json; charset=utf-8".to_string(),
            extra_headers: vec![("Cache-Control".to_string(), "no-store".to_string())],
            body,
        }
    }

    fn err_json(status_code: u16, msg: impl Into<String>) -> Self {
        #[derive(Serialize)]
        struct ErrBody {
            ok: bool,
            error: String,
        }
        Self::json(
            status_code,
            &ErrBody {
                ok: false,
                error: msg.into(),
            },
        )
    }

    fn html(content: &'static str) -> Self {
        Self {
            status_code: 200,
            status_text: "OK",
            content_type: "text/html; charset=utf-8".to_string(),
            extra_headers: vec![("Cache-Control".to_string(), "no-store".to_string())],
            body: content.as_bytes().to_vec(),
        }
    }

    fn download(filename: &str, content_type: &str, data: Vec<u8>) -> Self {
        Self {
            status_code: 200,
            status_text: "OK",
            content_type: content_type.to_string(),
            extra_headers: vec![
                ("Cache-Control".to_string(), "no-store".to_string()),
                (
                    "Content-Disposition".to_string(),
                    format!("attachment; filename=\"{}\"", filename),
                ),
            ],
            body: data,
        }
    }

    fn no_content() -> Self {
        Self {
            status_code: 204,
            status_text: "No Content",
            content_type: "text/plain".to_string(),
            extra_headers: Vec::new(),
            body: Vec::new(),
        }
    }
}

pub async fn run_web_admin_server(
    controller: Arc<EngineController>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let web_cfg = &controller.bootstrap().web;
    let tls_acceptor = build_optional_tls_acceptor(
        web_cfg.tls_cert_path.as_deref(),
        web_cfg.tls_key_path.as_deref(),
    )?;

    let listener = TcpListener::bind(&web_cfg.listen_addr)
        .await
        .with_context(|| {
            format!(
                "failed to bind Web Management Console on {}",
                web_cfg.listen_addr
            )
        })?;

    let scheme = if tls_acceptor.is_some() {
        "https"
    } else {
        "http"
    };
    info!(
        url = %format!("{}://{}", scheme, web_cfg.listen_addr),
        sqlite = %controller.db().sqlite_path_display(),
        "SMTPP Web Management Console listening"
    );

    let state = Arc::new(WebAdminServer {
        password_sha256: sha256_bytes(web_cfg.password.as_bytes()),
        tls_enabled: tls_acceptor.is_some(),
        controller,
        rate_limiter: Mutex::new(HashMap::new()),
    });

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((tcp_stream, peer_addr)) => {
                        let _ = tcp_stream.set_nodelay(true);
                        let srv = Arc::clone(&state);
                        let tls_clone = tls_acceptor.clone();
                        tokio::spawn(async move {
                            let res = if let Some(acceptor) = tls_clone {
                                match acceptor.accept(tcp_stream).await {
                                    Ok(tls_stream) => handle_http_conn(tls_stream, peer_addr, srv).await,
                                    Err(e) => Err(e.into()),
                                }
                            } else {
                                handle_http_conn(tcp_stream, peer_addr, srv).await
                            };
                            if let Err(e) = res {
                                debug!(peer = %peer_addr, error = %e, "Web Admin HTTP connection closed");
                            }
                        });
                    }
                    Err(e) => {
                        error!(error = %e, "TCP accept error on Web Admin listener");
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("Web Management Console shutting down");
                    break;
                }
            }
        }
    }

    Ok(())
}

async fn handle_http_conn<S>(stream: S, peer_addr: SocketAddr, srv: Arc<WebAdminServer>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (r_half, mut w_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(r_half);

    loop {
        let req = match tokio::time::timeout(
            Duration::from_secs(30),
            read_http_request(&mut reader),
        )
        .await
        {
            Ok(Ok(Some(req))) => req,
            Ok(Ok(None)) => break,
            Ok(Err(e)) => {
                let resp = HttpResponse::err_json(400, format!("Bad HTTP Request: {}", e));
                let _ = write_http_response(&mut w_half, &resp, true).await;
                break;
            }
            Err(_) => break,
        };

        let want_close = req
            .headers
            .get("connection")
            .map_or(false, |v| v.eq_ignore_ascii_case("close"));

        let resp = srv.dispatch_request(req, peer_addr).await;
        if write_http_response(&mut w_half, &resp, want_close)
            .await
            .is_err()
        {
            break;
        }
        if want_close {
            break;
        }
    }

    Ok(())
}

impl WebAdminServer {
    async fn dispatch_request(&self, req: HttpRequest, peer_addr: SocketAddr) -> HttpResponse {
        let method = req.method.as_str();
        let path = req.path.as_str();

        // 1. Static SPA & Public Auth Endpoints
        if method == "GET" && (path == "/" || path == "/index.html") {
            return HttpResponse::html(WEB_UI_HTML);
        }
        if method == "GET" && path == "/favicon.ico" {
            return HttpResponse::no_content();
        }
        if method == "GET" && path == "/api/auth/status" {
            return self.handle_auth_status(&req).await;
        }
        if method == "POST" && path == "/api/auth/login" {
            return self.handle_login(&req, peer_addr).await;
        }
        if method == "POST" && path == "/api/auth/logout" {
            return self.handle_logout(&req);
        }

        // 2. Authenticate Admin Session for all protected `/api/*` endpoints
        if !self.is_authenticated(&req) {
            return HttpResponse::err_json(401, "未登录或登录会话已过期，请重新输入管理密码登录");
        }

        let actor_ip = peer_addr.ip().to_string();

        match (method, path) {
            ("GET", "/api/overview") => match self.controller.build_overview().await {
                Ok(ov) => HttpResponse::json(200, &ov),
                Err(e) => HttpResponse::err_json(500, format!("{:#}", e)),
            },

            ("GET", "/api/streams") => {
                let status = req.query.get("status").map(String::as_str);
                let limit = parse_limit(req.query.get("limit"), 150, 1000);
                match self.controller.db().list_proxy_streams(status, limit) {
                    Ok(streams) => {
                        #[derive(Serialize)]
                        struct Resp<T> {
                            ok: bool,
                            streams: T,
                        }
                        HttpResponse::json(200, &Resp { ok: true, streams })
                    }
                    Err(e) => HttpResponse::err_json(500, format!("{:#}", e)),
                }
            }

            ("GET", "/api/bundles") => {
                let state = req.query.get("state").map(String::as_str);
                let limit = parse_limit(req.query.get("limit"), 150, 1000);
                match self.controller.db().list_mail_bundles(state, limit) {
                    Ok(bundles) => {
                        #[derive(Serialize)]
                        struct Resp<T> {
                            ok: bool,
                            bundles: T,
                        }
                        HttpResponse::json(200, &Resp { ok: true, bundles })
                    }
                    Err(e) => HttpResponse::err_json(500, format!("{:#}", e)),
                }
            }

            ("GET", "/api/events") => {
                let cat = req.query.get("category").map(String::as_str);
                let limit = parse_limit(req.query.get("limit"), 150, 1000);
                let events = match self.controller.db().list_events(cat, limit) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(500, format!("{:#}", e)),
                };
                let history = self
                    .controller
                    .db()
                    .list_config_history(30)
                    .unwrap_or_default();
                #[derive(Serialize)]
                struct Resp<E, H> {
                    ok: bool,
                    events: E,
                    history: H,
                }
                HttpResponse::json(
                    200,
                    &Resp {
                        ok: true,
                        events,
                        history,
                    },
                )
            }

            ("GET", "/api/config") => {
                let stored = self.controller.get_stored_config().await;
                let boot = self.controller.bootstrap();
                #[derive(Serialize)]
                struct BootstrapInfo {
                    web_listen_addr: String,
                    web_tls_enabled: bool,
                    session_ttl_secs: u64,
                    sqlite_path: String,
                }
                #[derive(Serialize)]
                struct Resp<C> {
                    ok: bool,
                    stored: C,
                    bootstrap: BootstrapInfo,
                }
                HttpResponse::json(
                    200,
                    &Resp {
                        ok: true,
                        stored,
                        bootstrap: BootstrapInfo {
                            web_listen_addr: boot.web.listen_addr.clone(),
                            web_tls_enabled: boot.web.tls_cert_path.is_some(),
                            session_ttl_secs: boot.web.session_ttl_secs,
                            sqlite_path: self.controller.db().sqlite_path_display(),
                        },
                    },
                )
            }

            ("PUT", "/api/config") => {
                let parsed: RuntimeConfig = match serde_json::from_slice(&req.body) {
                    Ok(c) => c,
                    Err(e) => {
                        return HttpResponse::err_json(
                            400,
                            format!("配置 JSON 格式错误: {}", e),
                        )
                    }
                };
                match self
                    .controller
                    .apply_runtime_config(parsed, "WEB_SAVE", &actor_ip)
                    .await
                {
                    Ok(saved) => {
                        #[derive(Serialize)]
                        struct Resp<C> {
                            ok: bool,
                            stored: C,
                        }
                        HttpResponse::json(200, &Resp { ok: true, stored: saved })
                    }
                    Err(e) => HttpResponse::err_json(400, format!("{:#}", e)),
                }
            }

            ("POST", "/api/routes") => {
                #[derive(Deserialize)]
                struct UpsertRouteReq {
                    route: RouteEntry,
                    #[serde(default)]
                    original_codename: Option<String>,
                }
                let payload: UpsertRouteReq = match serde_json::from_slice(&req.body) {
                    Ok(p) => p,
                    Err(e) => {
                        return HttpResponse::err_json(
                            400,
                            format!("路由参数解析失败: {}", e),
                        )
                    }
                };
                match self
                    .controller
                    .upsert_route(
                        payload.route,
                        payload.original_codename.as_deref(),
                        &actor_ip,
                    )
                    .await
                {
                    Ok(saved) => {
                        #[derive(Serialize)]
                        struct Resp<C> {
                            ok: bool,
                            stored: C,
                        }
                        HttpResponse::json(200, &Resp { ok: true, stored: saved })
                    }
                    Err(e) => HttpResponse::err_json(400, format!("{:#}", e)),
                }
            }

            ("GET", "/api/config/export") => {
                let fmt = req
                    .query
                    .get("format")
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_else(|| "toml".to_string());
                let is_peer = req
                    .query
                    .get("peer")
                    .map_or(false, |v| v == "1" || v.eq_ignore_ascii_case("true"));

                let stored = self.controller.get_stored_config().await;
                let target_cfg = if is_peer {
                    stored.config.to_peer_mirror()
                } else {
                    stored.config
                };
                let suffix = if is_peer { "-peer-mirror" } else { "" };
                let safe_node: String = target_cfg
                    .node
                    .node_id
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                    .collect();
                let node_label = if safe_node.is_empty() {
                    "node".to_string()
                } else {
                    safe_node
                };

                if fmt == "json" {
                    match target_cfg.to_exported_json() {
                        Ok(text) => HttpResponse::download(
                            &format!("smtpp-{}{}.json", node_label, suffix),
                            "application/json; charset=utf-8",
                            text.into_bytes(),
                        ),
                        Err(e) => HttpResponse::err_json(500, format!("{:#}", e)),
                    }
                } else {
                    match target_cfg.to_exported_toml() {
                        Ok(text) => HttpResponse::download(
                            &format!("smtpp-{}{}.toml", node_label, suffix),
                            "application/toml; charset=utf-8",
                            text.into_bytes(),
                        ),
                        Err(e) => HttpResponse::err_json(500, format!("{:#}", e)),
                    }
                }
            }

            ("POST", "/api/config/import") => {
                #[derive(Deserialize)]
                struct ImportReq {
                    #[serde(default)]
                    format: Option<String>,
                    content: String,
                    #[serde(default)]
                    enable_after_import: Option<bool>,
                    #[serde(default)]
                    dry_run: bool,
                }
                let payload: ImportReq = match serde_json::from_slice(&req.body) {
                    Ok(p) => p,
                    Err(e) => {
                        return HttpResponse::err_json(
                            400,
                            format!("导入请求 JSON 无效: {}", e),
                        )
                    }
                };
                let (mut cfg, detected_fmt) =
                    match RuntimeConfig::parse_imported(&payload.content, payload.format.as_deref())
                    {
                        Ok(pair) => pair,
                        Err(e) => return HttpResponse::err_json(400, format!("{:#}", e)),
                    };

                if let Some(en) = payload.enable_after_import {
                    cfg.enabled = en;
                }
                if let Err(e) = cfg.validate(cfg.enabled) {
                    return HttpResponse::err_json(400, format!("{:#}", e));
                }

                if payload.dry_run {
                    #[derive(Serialize)]
                    struct DryRunResp {
                        ok: bool,
                        dry_run: bool,
                        detected_format: &'static str,
                        preview: RuntimeConfig,
                    }
                    return HttpResponse::json(
                        200,
                        &DryRunResp {
                            ok: true,
                            dry_run: true,
                            detected_format: detected_fmt,
                            preview: cfg,
                        },
                    );
                }

                let action = format!("WEB_IMPORT_{}", detected_fmt.to_ascii_uppercase());
                match self
                    .controller
                    .apply_runtime_config(cfg, &action, &actor_ip)
                    .await
                {
                    Ok(saved) => {
                        #[derive(Serialize)]
                        struct Resp {
                            ok: bool,
                            detected_format: &'static str,
                            stored: crate::db::StoredAppConfig,
                        }
                        HttpResponse::json(
                            200,
                            &Resp {
                                ok: true,
                                detected_format: detected_fmt,
                                stored: saved,
                            },
                        )
                    }
                    Err(e) => HttpResponse::err_json(400, format!("{:#}", e)),
                }
            }

            ("POST", "/api/actions/sync-now") => match self.controller.trigger_sync_now().await {
                Ok(()) => {
                    #[derive(Serialize)]
                    struct Resp {
                        ok: bool,
                        message: &'static str,
                    }
                    HttpResponse::json(
                        200,
                        &Resp {
                            ok: true,
                            message: "已触发立即同步指令，后台邮件工作线程正在轮询草稿箱",
                        },
                    )
                }
                Err(e) => HttpResponse::err_json(400, format!("{:#}", e)),
            },

            ("POST", "/api/actions/toggle-service") => {
                #[derive(Deserialize)]
                struct ToggleReq {
                    enabled: bool,
                }
                let payload: ToggleReq = match serde_json::from_slice(&req.body) {
                    Ok(p) => p,
                    Err(e) => return HttpResponse::err_json(400, format!("参数错误: {}", e)),
                };
                match self
                    .controller
                    .toggle_service_enabled(payload.enabled, &actor_ip)
                    .await
                {
                    Ok(saved) => {
                        #[derive(Serialize)]
                        struct Resp<C> {
                            ok: bool,
                            stored: C,
                        }
                        HttpResponse::json(200, &Resp { ok: true, stored: saved })
                    }
                    Err(e) => HttpResponse::err_json(400, format!("{:#}", e)),
                }
            }

            ("POST", "/api/actions/test-mail") => {
                let mail_cfg: MailConfig = match serde_json::from_slice(&req.body) {
                    Ok(c) => c,
                    Err(e) => {
                        return HttpResponse::err_json(
                            400,
                            format!("邮箱配置参数格式错误: {}", e),
                        )
                    }
                };
                match test_mail_storage_connectivity(mail_cfg).await {
                    Ok(msg) => {
                        #[derive(Serialize)]
                        struct Resp {
                            ok: bool,
                            message: String,
                        }
                        HttpResponse::json(200, &Resp { ok: true, message: msg })
                    }
                    Err(e) => HttpResponse::err_json(400, format!("{:#}", e)),
                }
            }

            ("POST", "/api/actions/generate-secret") => {
                #[derive(Deserialize)]
                struct GenReq {
                    #[serde(default = "default_32")]
                    bytes: usize,
                }
                fn default_32() -> usize {
                    32
                }
                let n = serde_json::from_slice::<GenReq>(&req.body)
                    .map(|r| r.bytes.clamp(8, 64))
                    .unwrap_or(32);
                let mut buf = vec![0u8; n];
                rand::thread_rng().fill_bytes(&mut buf);
                #[derive(Serialize)]
                struct Resp {
                    ok: bool,
                    hex: String,
                }
                HttpResponse::json(
                    200,
                    &Resp {
                        ok: true,
                        hex: hex::encode(buf),
                    },
                )
            }

            ("POST", "/api/actions/prune") => {
                #[derive(Deserialize)]
                struct PruneReq {
                    #[serde(default = "default_keep_200")]
                    keep_streams: usize,
                    #[serde(default = "default_keep_200")]
                    keep_events: usize,
                    #[serde(default)]
                    reset_counters: bool,
                }
                fn default_keep_200() -> usize {
                    200
                }
                let p: PruneReq = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, format!("参数错误: {}", e)),
                };
                match self.controller.db().prune_and_vacuum(
                    p.keep_streams,
                    p.keep_events,
                    p.reset_counters,
                ) {
                    Ok(db_stats) => {
                        self.controller.db().log_event(
                            "INFO",
                            "ADMIN",
                            "管理员执行了 SQLite 历史数据清理与 VACUUM 压缩",
                            Some(&format!(
                                "operator_ip={}, reset_counters={}",
                                actor_ip, p.reset_counters
                            )),
                        );
                        #[derive(Serialize)]
                        struct Resp<S> {
                            ok: bool,
                            db_stats: S,
                        }
                        HttpResponse::json(200, &Resp { ok: true, db_stats })
                    }
                    Err(e) => HttpResponse::err_json(500, format!("{:#}", e)),
                }
            }

            _ if method == "DELETE" && path.starts_with("/api/routes/") => {
                let raw_cn = &path["/api/routes/".len()..];
                let codename = url_decode(raw_cn);
                match self.controller.delete_route(&codename, &actor_ip).await {
                    Ok(saved) => {
                        #[derive(Serialize)]
                        struct Resp<C> {
                            ok: bool,
                            stored: C,
                        }
                        HttpResponse::json(200, &Resp { ok: true, stored: saved })
                    }
                    Err(e) => HttpResponse::err_json(400, format!("{:#}", e)),
                }
            }

            _ => HttpResponse::err_json(404, format!("Not Found: {} {}", method, path)),
        }
    }

    async fn handle_auth_status(&self, req: &HttpRequest) -> HttpResponse {
        let authed = self.is_authenticated(req);
        let stored = self.controller.get_stored_config().await;
        #[derive(Serialize)]
        struct StatusResp {
            ok: bool,
            authenticated: bool,
            version: &'static str,
            node_id: String,
            configured: bool,
            service_enabled: bool,
        }
        HttpResponse::json(
            200,
            &StatusResp {
                ok: true,
                authenticated: authed,
                version: env!("CARGO_PKG_VERSION"),
                node_id: stored.config.node.node_id,
                configured: stored.configured,
                service_enabled: stored.config.enabled,
            },
        )
    }

    async fn handle_login(&self, req: &HttpRequest, peer_addr: SocketAddr) -> HttpResponse {
        let ip = peer_addr.ip();

        // Check brute-force lockout
        {
            let mut rl = self.rate_limiter.lock().expect("rate limiter mutex poisoned");
            if let Some(tracker) = rl.get_mut(&ip) {
                if let Some(until) = tracker.locked_until {
                    if Instant::now() < until {
                        let remain = until.saturating_duration_since(Instant::now()).as_secs() + 1;
                        return HttpResponse::err_json(
                            429,
                            format!("登录失败次数过多，请等待 {} 秒后再试", remain),
                        );
                    }
                    tracker.locked_until = None;
                    tracker.failures = 0;
                    tracker.window_start = Instant::now();
                }
            }
        }

        #[derive(Deserialize)]
        struct LoginReq {
            password: String,
        }
        let parsed: LoginReq = match serde_json::from_slice(&req.body) {
            Ok(p) => p,
            Err(_) => return HttpResponse::err_json(400, "请求格式错误，请输入登录密码"),
        };

        let candidate_hash = sha256_bytes(parsed.password.as_bytes());
        if !constant_time_eq(&candidate_hash, &self.password_sha256) {
            warn!(peer = %peer_addr, "Rejected Web Admin login: invalid password");
            {
                let mut rl = self.rate_limiter.lock().expect("rate limiter mutex poisoned");
                let now = Instant::now();
                let entry = rl.entry(ip).or_insert(LoginAttemptTracker {
                    failures: 0,
                    window_start: now,
                    locked_until: None,
                });
                if now.duration_since(entry.window_start).as_secs() > RATE_LIMIT_WINDOW_SECS {
                    entry.failures = 0;
                    entry.window_start = now;
                }
                entry.failures += 1;
                if entry.failures >= RATE_LIMIT_MAX_ATTEMPTS {
                    entry.locked_until =
                        Some(now + Duration::from_secs(RATE_LIMIT_LOCKOUT_SECS));
                }
            }
            self.controller.db().log_event(
                "SECURITY",
                "ADMIN",
                "Web 管理端静态密码登录失败",
                Some(&format!("client_ip={}", ip)),
            );
            tokio::time::sleep(Duration::from_millis(LOGIN_FAIL_DELAY_MS)).await;
            return HttpResponse::err_json(401, "管理密码错误");
        }

        // Clear rate limit tracker on valid login
        {
            let mut rl = self.rate_limiter.lock().expect("rate limiter mutex poisoned");
            rl.remove(&ip);
        }

        let mut raw_token = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw_token);
        let token_hex = hex::encode(raw_token);
        let token_sha = sha256_hex(token_hex.as_bytes());

        let ttl_secs = self.controller.bootstrap().web.session_ttl_secs;
        let ua = req
            .headers
            .get("user-agent")
            .map(String::as_str)
            .unwrap_or("");

        let expires_at_ms = match self.controller.db().create_admin_session(
            &token_sha,
            &ip.to_string(),
            ua,
            ttl_secs,
        ) {
            Ok(exp) => exp,
            Err(e) => return HttpResponse::err_json(500, format!("创建会话失败: {}", e)),
        };

        self.controller.db().log_event(
            "INFO",
            "ADMIN",
            "管理员成功登录 Web 管理控制台",
            Some(&format!("client_ip={}", ip)),
        );

        #[derive(Serialize)]
        struct LoginOk {
            ok: bool,
            expires_at_ms: u64,
        }
        let mut resp = HttpResponse::json(
            200,
            &LoginOk {
                ok: true,
                expires_at_ms,
            },
        );
        let secure_attr = if self.tls_enabled { "; Secure" } else { "" };
        resp.extra_headers.push((
            "Set-Cookie".to_string(),
            format!(
                "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
                SESSION_COOKIE_NAME, token_hex, ttl_secs, secure_attr
            ),
        ));
        resp
    }

    fn handle_logout(&self, req: &HttpRequest) -> HttpResponse {
        if let Some(tok) = extract_session_token(req) {
            let token_sha = sha256_hex(tok.as_bytes());
            self.controller.db().delete_admin_session(&token_sha);
        }
        #[derive(Serialize)]
        struct LogoutOk {
            ok: bool,
        }
        let mut resp = HttpResponse::json(200, &LogoutOk { ok: true });
        resp.extra_headers.push((
            "Set-Cookie".to_string(),
            format!(
                "{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
                SESSION_COOKIE_NAME
            ),
        ));
        resp
    }

    fn is_authenticated(&self, req: &HttpRequest) -> bool {
        let Some(tok) = extract_session_token(req) else {
            return false;
        };
        if tok.len() < 32 {
            return false;
        }
        let token_sha = sha256_hex(tok.as_bytes());
        self.controller.db().validate_and_touch_session(&token_sha)
    }
}

fn extract_session_token(req: &HttpRequest) -> Option<String> {
    if let Some(auth_hdr) = req.headers.get("authorization") {
        if let Some(bearer) = auth_hdr
            .strip_prefix("Bearer ")
            .or_else(|| auth_hdr.strip_prefix("bearer "))
        {
            let trimmed = bearer.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Some(cookie_hdr) = req.headers.get("cookie") {
        for part in cookie_hdr.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                if k.trim() == SESSION_COOKIE_NAME {
                    let val = v.trim();
                    if !val.is_empty() {
                        return Some(val.to_string());
                    }
                }
            }
        }
    }
    None
}

async fn read_http_request<R>(reader: &mut BufReader<R>) -> Result<Option<HttpRequest>>
where
    R: AsyncRead + Unpin,
{
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
        return Ok(None);
    }
    let req_trimmed = request_line.trim_end_matches(['\r', '\n']);
    if req_trimmed.is_empty() {
        return Ok(None);
    }

    let mut parts = req_trimmed.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP method"))?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP request target"))?;

    let (raw_path, query_map) = match raw_target.split_once('?') {
        Some((p, q)) => (p, parse_query_string(q)),
        None => (raw_target, HashMap::new()),
    };

    let mut headers = HashMap::new();
    let mut total_hdr_bytes = request_line.len();
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).await?;
        if read == 0 {
            bail!("unexpected EOF inside HTTP headers");
        }
        total_hdr_bytes += read;
        if total_hdr_bytes > MAX_HEADER_BYTES {
            bail!("HTTP headers exceed 32 KiB limit");
        }
        let clean = line.trim_end_matches(['\r', '\n']);
        if clean.is_empty() {
            break;
        }
        if let Some((k, v)) = clean.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let mut body = Vec::new();
    if let Some(te) = headers.get("transfer-encoding") {
        if te.to_ascii_lowercase().contains("chunked") {
            loop {
                let mut size_line = String::new();
                if reader.read_line(&mut size_line).await? == 0 {
                    bail!("unexpected EOF in chunked body");
                }
                let hex_part = size_line
                    .trim()
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim();
                let chunk_len = usize::from_str_radix(hex_part, 16)
                    .context("invalid chunk size hex")?;
                if chunk_len == 0 {
                    let mut trail = String::new();
                    let _ = reader.read_line(&mut trail).await;
                    break;
                }
                if body.len().saturating_add(chunk_len) > MAX_BODY_BYTES {
                    bail!("HTTP request body exceeds 4 MiB limit");
                }
                let prev_len = body.len();
                body.resize(prev_len + chunk_len, 0);
                reader.read_exact(&mut body[prev_len..]).await?;
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).await?;
            }
        }
    } else if let Some(cl_str) = headers.get("content-length") {
        let content_len: usize = cl_str.parse().context("invalid Content-Length")?;
        if content_len > MAX_BODY_BYTES {
            bail!("HTTP request body exceeds 4 MiB limit");
        }
        if content_len > 0 {
            body.resize(content_len, 0);
            reader.read_exact(&mut body).await?;
        }
    }

    Ok(Some(HttpRequest {
        method,
        path: raw_path.to_string(),
        query: query_map,
        headers,
        body,
    }))
}

async fn write_http_response<W>(
    writer: &mut W,
    resp: &HttpResponse,
    close_conn: bool,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let conn_val = if close_conn { "close" } else { "keep-alive" };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Connection: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n",
        resp.status_code,
        resp.status_text,
        resp.content_type,
        resp.body.len(),
        conn_val
    );
    for (k, v) in &resp.extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    writer.write_all(head.as_bytes()).await?;
    if !resp.body.is_empty() {
        writer.write_all(&resp.body).await?;
    }
    writer.flush().await?;
    Ok(())
}

fn parse_query_string(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        match pair.split_once('=') {
            Some((k, v)) => {
                map.insert(url_decode(k), url_decode(v));
            }
            None => {
                map.insert(url_decode(pair), String::new());
            }
        }
    }
    map
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(val) =
                    u8::from_str_radix(&String::from_utf8_lossy(&bytes[i + 1..i + 3]), 16)
                {
                    out.push(val);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_limit(opt: Option<&String>, default_val: usize, max_val: usize) -> usize {
    opt.and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(default_val)
        .clamp(1, max_val)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let res = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Response",
    }
}
