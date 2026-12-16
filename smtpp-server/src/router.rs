use crate::config::{RouteEntry, RuntimeConfig};
use crate::crypto::WIRE_FIXED_OVERHEAD;
use crate::db::DbStore;
use crate::protocol::{
    now_ms, BundleAck, BundleManifest, DeliveryStatus, MailBundle, ManifestFrame, ProxyCloseFrame,
    ProxyDataMeta, ProxyDirection, ProxyOpenMeta, QueuedInternalFrame, RouteSummary, ServerWsFrame,
    IMBP_PROTOCOL_VERSION,
};
use anyhow::{bail, Result};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex, Notify};
use tracing::{debug, info, warn};
use uuid::Uuid;

pub type WsOutboundTx = mpsc::UnboundedSender<ServerWsFrame>;

struct BoundedDedupSet {
    cap: usize,
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl BoundedDedupSet {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(64),
            order: VecDeque::new(),
            set: HashSet::new(),
        }
    }

    fn insert(&mut self, id: String) -> bool {
        if self.set.contains(&id) {
            return false;
        }
        if self.order.len() >= self.cap {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
        self.set.insert(id.clone());
        self.order.push_back(id);
        true
    }
}

#[derive(Debug, Clone)]
pub struct ClientSessionInfo {
    pub session_id: u64,
    pub source_id: String,
    pub peer_addr: SocketAddr,
    pub server_local_ip: IpAddr,
    pub connected_at_ms: u64,
    pub tx: WsOutboundTx,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveClientSessionView {
    pub session_id: u64,
    pub source_id: String,
    pub peer_addr: String,
    pub connected_at_ms: u64,
    pub active_streams: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerOutboxView {
    pub peer_node: String,
    pub pending_frames: usize,
    pub pending_acks: usize,
    pub pending_payload_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveRouterSnapshot {
    pub active_ws_sessions: usize,
    pub ws_sessions: Vec<LiveClientSessionView>,
    pub active_entry_streams: usize,
    pub active_exit_streams: usize,
    pub in_flight_bundles: usize,
    pub outbox_total_frames: usize,
    pub outbox_total_acks: usize,
    pub peer_outboxes: Vec<PeerOutboxView>,
    pub adaptive_fast_mode: bool,
    pub active_mode_remaining_secs: u64,
}

enum DirectWriteCmd {
    Data { bytes: Vec<u8>, eof: bool },
    Close,
}

struct EntryProxyStream {
    session_id: u64,
    tx: WsOutboundTx,
    dst_codename: String,
    dst_port: u16,
    remote_node: Option<String>,
    direct_tx: Option<mpsc::UnboundedSender<DirectWriteCmd>>,
    next_out_seq: u64,
    expected_in_seq: u64,
    reorder_buf: BTreeMap<u64, (Vec<u8>, bool)>,
    connected_notified: bool,
}

struct ExitProxyStream {
    dst_codename: String,
    tx: mpsc::UnboundedSender<DirectWriteCmd>,
    expected_in_seq: u64,
    reorder_buf: BTreeMap<u64, (Vec<u8>, bool)>,
}

#[derive(Default)]
struct PeerOutbox {
    acks: Vec<BundleAck>,
    frames: VecDeque<QueuedInternalFrame>,
}

struct PendingExitOpen {
    meta: ProxyOpenMeta,
    initial_bytes: Vec<u8>,
    expected_in_seq: u64,
    reorder_buf: BTreeMap<u64, (Vec<u8>, bool)>,
}

pub struct InFlightBundle {
    pub bundle: MailBundle,
    pub last_sent_at: Instant,
    pub retries: u32,
    pub tracked_streams: Vec<String>,
}

struct RouterInner {
    next_session_id: u64,
    sessions: HashMap<u64, ClientSessionInfo>,
    entry_streams: HashMap<String, EntryProxyStream>,
    exit_streams: HashMap<String, ExitProxyStream>,
    peer_outboxes: HashMap<String, PeerOutbox>,
    in_flight_bundles: HashMap<String, InFlightBundle>,
    seen_bundles: BoundedDedupSet,
}

pub struct RouterCore {
    cfg: RwLock<Arc<RuntimeConfig>>,
    routes: RwLock<HashMap<String, RouteEntry>>,
    db: Arc<DbStore>,
    outbound_notify: Arc<Notify>,
    active_until_ms: AtomicU64,
    inner: Mutex<RouterInner>,
}

impl RouterCore {
    pub fn new(cfg: RuntimeConfig, db: Arc<DbStore>) -> Self {
        let routes = cfg.active_route_map();
        let dedup_cap = cfg.mail.dedup_window_size;
        let mut peer_outboxes: HashMap<String, PeerOutbox> = HashMap::new();
        for peer in &cfg.node.peer_nodes {
            peer_outboxes.insert(peer.clone(), PeerOutbox::default());
        }

        // Restore persisted piggybacked ACKs from SQLite
        for (peer_node, bundle_id) in db.load_pending_acks() {
            peer_outboxes
                .entry(peer_node)
                .or_default()
                .acks
                .push(BundleAck { bundle_id });
        }

        // Restore persisted seen_bundles dedup window from SQLite
        let mut seen_bundles = BoundedDedupSet::new(dedup_cap);
        for bid in db.load_seen_bundles(dedup_cap) {
            seen_bundles.insert(bid);
        }

        // Restore unacknowledged IN_FLIGHT outbound bundles from SQLite for crash-safe ARQ
        let mut in_flight_bundles = HashMap::new();
        let now_epoch_ms = now_ms();
        for item in db.load_inflight_bundles() {
            let age_ms = now_epoch_ms.saturating_sub(item.last_sent_at_ms);
            let approx_last_sent = Instant::now()
                .checked_sub(Duration::from_millis(age_ms))
                .unwrap_or_else(Instant::now);
            in_flight_bundles.insert(
                item.bundle.manifest.bundle_id.clone(),
                InFlightBundle {
                    bundle: item.bundle,
                    last_sent_at: approx_last_sent,
                    retries: item.retries,
                    tracked_streams: item.tracked_streams,
                },
            );
        }

        let initial_active_until = if !in_flight_bundles.is_empty() {
            now_epoch_ms.saturating_add(cfg.mail.active_window_secs.saturating_mul(1000))
        } else {
            0
        };

        Self {
            cfg: RwLock::new(Arc::new(cfg)),
            routes: RwLock::new(routes),
            db,
            outbound_notify: Arc::new(Notify::new()),
            active_until_ms: AtomicU64::new(initial_active_until),
            inner: Mutex::new(RouterInner {
                next_session_id: 1,
                sessions: HashMap::new(),
                entry_streams: HashMap::new(),
                exit_streams: HashMap::new(),
                peer_outboxes,
                in_flight_bundles,
                seen_bundles,
            }),
        }
    }

    pub fn config_arc(&self) -> Arc<RuntimeConfig> {
        self.cfg
            .read()
            .expect("RouterCore cfg RwLock poisoned")
            .clone()
    }

    pub fn db(&self) -> &Arc<DbStore> {
        &self.db
    }

    pub fn outbound_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.outbound_notify)
    }

    /// Extends the adaptive active fast-polling window (`active_window_secs`).
    pub fn touch_activity_window(&self) {
        let cfg = self.config_arc();
        let until = now_ms().saturating_add(cfg.mail.active_window_secs.saturating_mul(1000));
        self.active_until_ms.fetch_max(until, Ordering::Relaxed);
    }

    /// Extends the active window and wakes `MailSyncWorker` immediately if `immediate_outbound_flush` is enabled.
    fn trigger_outbound_business_frame(&self) {
        self.touch_activity_window();
        if self.config_arc().mail.immediate_outbound_flush {
            self.outbound_notify.notify_one();
        }
    }

    /// Returns `true` if any business frames (`ProxyOpen`/`ProxyData`/`ProxyClose`) are queued in memory.
    pub async fn has_queued_outbound_frames(&self) -> bool {
        let inner = self.inner.lock().await;
        inner.peer_outboxes.values().any(|ob| !ob.frames.is_empty())
    }

    /// Returns `(is_adaptive_fast_mode, active_mode_remaining_secs)`.
    pub async fn adaptive_poll_status(&self) -> (bool, u64) {
        let now = now_ms();
        let until = self.active_until_ms.load(Ordering::Relaxed);
        let window_rem_secs = until.saturating_sub(now) / 1000;

        let has_pending_work = {
            let inner = self.inner.lock().await;
            !inner.entry_streams.is_empty()
                || !inner.exit_streams.is_empty()
                || !inner.in_flight_bundles.is_empty()
                || inner
                    .peer_outboxes
                    .values()
                    .any(|ob| !ob.frames.is_empty() || !ob.acks.is_empty())
        };

        let is_active = has_pending_work || now < until;
        let rem_secs = if window_rem_secs > 0 {
            window_rem_secs
        } else if has_pending_work {
            self.config_arc().mail.effective_active_poll_interval_secs()
        } else {
            0
        };
        (is_active, rem_secs)
    }

    /// Zero-downtime hot update of routes and WS auth/ACL settings without dropping connections.
    pub fn hot_update_config(&self, new_cfg: RuntimeConfig) {
        let new_routes = new_cfg.active_route_map();
        *self
            .routes
            .write()
            .expect("RouterCore routes RwLock poisoned") = new_routes;
        *self.cfg.write().expect("RouterCore cfg RwLock poisoned") = Arc::new(new_cfg);
    }

    pub fn lookup_route(&self, codename: &str) -> Option<RouteEntry> {
        self.routes
            .read()
            .expect("RouterCore routes RwLock poisoned")
            .get(codename)
            .cloned()
    }

    pub fn allows_ws_client_source(&self, peer_addr: SocketAddr, server_local_ip: IpAddr) -> bool {
        self.config_arc()
            .ws
            .allows_client_source(peer_addr, server_local_ip)
    }

    pub fn list_routes(&self) -> Vec<RouteSummary> {
        let cfg = self.config_arc();
        let local_node = &cfg.node.node_id;
        let routes_guard = self
            .routes
            .read()
            .expect("RouterCore routes RwLock poisoned");
        let mut list: Vec<RouteSummary> = routes_guard
            .values()
            .map(|r| RouteSummary {
                codename: r.codename.clone(),
                local: &r.owner_node == local_node,
                allowed_ports: r.ports.clone(),
                description: r.description.clone(),
            })
            .collect();
        list.sort_by(|a, b| a.codename.cmp(&b.codename));
        list
    }

    pub async fn live_snapshot(&self) -> LiveRouterSnapshot {
        let inner = self.inner.lock().await;

        let mut stream_counts_by_sess: HashMap<u64, usize> = HashMap::new();
        for st in inner.entry_streams.values() {
            *stream_counts_by_sess.entry(st.session_id).or_insert(0) += 1;
        }

        let mut ws_sessions: Vec<LiveClientSessionView> = inner
            .sessions
            .values()
            .map(|s| LiveClientSessionView {
                session_id: s.session_id,
                source_id: s.source_id.clone(),
                peer_addr: s.peer_addr.to_string(),
                connected_at_ms: s.connected_at_ms,
                active_streams: stream_counts_by_sess.get(&s.session_id).copied().unwrap_or(0),
            })
            .collect();
        ws_sessions.sort_by_key(|s| s.session_id);

        let mut outbox_total_frames = 0usize;
        let mut outbox_total_acks = 0usize;
        let mut peer_outboxes = Vec::new();

        for (peer, ob) in &inner.peer_outboxes {
            let pending_frames = ob.frames.len();
            let pending_acks = ob.acks.len();
            let pending_payload_bytes: usize = ob
                .frames
                .iter()
                .map(|f| match f {
                    QueuedInternalFrame::ProxyOpen { payload, .. } => payload.len(),
                    QueuedInternalFrame::ProxyData { payload, .. } => payload.len(),
                    QueuedInternalFrame::ProxyClose(_) => 0,
                })
                .sum();
            outbox_total_frames += pending_frames;
            outbox_total_acks += pending_acks;
            peer_outboxes.push(PeerOutboxView {
                peer_node: peer.clone(),
                pending_frames,
                pending_acks,
                pending_payload_bytes,
            });
        }
        peer_outboxes.sort_by(|a, b| a.peer_node.cmp(&b.peer_node));

        let now = now_ms();
        let until = self.active_until_ms.load(Ordering::Relaxed);
        let window_rem_secs = until.saturating_sub(now) / 1000;
        let has_pending_work = !inner.entry_streams.is_empty()
            || !inner.exit_streams.is_empty()
            || !inner.in_flight_bundles.is_empty()
            || outbox_total_frames > 0
            || outbox_total_acks > 0;
        let adaptive_fast_mode = has_pending_work || now < until;
        let active_mode_remaining_secs = if window_rem_secs > 0 {
            window_rem_secs
        } else if has_pending_work {
            self.config_arc().mail.effective_active_poll_interval_secs()
        } else {
            0
        };

        LiveRouterSnapshot {
            active_ws_sessions: ws_sessions.len(),
            ws_sessions,
            active_entry_streams: inner.entry_streams.len(),
            active_exit_streams: inner.exit_streams.len(),
            in_flight_bundles: inner.in_flight_bundles.len(),
            outbox_total_frames,
            outbox_total_acks,
            peer_outboxes,
            adaptive_fast_mode,
            active_mode_remaining_secs,
        }
    }

    pub async fn register_session(
        &self,
        claimed_source_id: Option<&str>,
        peer_addr: SocketAddr,
        server_local_ip: IpAddr,
        tx: WsOutboundTx,
    ) -> ClientSessionInfo {
        let mut inner = self.inner.lock().await;
        let session_id = inner.next_session_id;
        inner.next_session_id += 1;

        let source_id = claimed_source_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("client-{}", session_id));

        let info = ClientSessionInfo {
            session_id,
            source_id: source_id.clone(),
            peer_addr,
            server_local_ip,
            connected_at_ms: now_ms(),
            tx,
        };
        inner.sessions.insert(session_id, info.clone());
        drop(inner);

        self.db
            .record_ws_auth_ok(&source_id, &peer_addr.to_string());
        info!(
            session_id,
            source_id = %source_id,
            peer = %peer_addr,
            "Sending client WebSocket session authenticated"
        );
        info
    }

    pub async fn unregister_session(&self, session_id: u64) {
        let mut closed_streams = Vec::new();
        let mut queued_remote_close = false;
        let removed_session = {
            let mut inner = self.inner.lock().await;
            let removed = inner.sessions.remove(&session_id);

            let stream_ids: Vec<String> = inner
                .entry_streams
                .iter()
                .filter(|(_, st)| st.session_id == session_id)
                .map(|(sid, _)| sid.clone())
                .collect();

            for sid in stream_ids {
                if let Some(st) = inner.entry_streams.remove(&sid) {
                    closed_streams.push((sid.clone(), st.dst_codename.clone()));
                    if let Some(dtx) = st.direct_tx {
                        let _ = dtx.send(DirectWriteCmd::Close);
                    } else if let Some(peer_node) = st.remote_node {
                        queued_remote_close = true;
                        inner
                            .peer_outboxes
                            .entry(peer_node)
                            .or_default()
                            .frames
                            .push_back(QueuedInternalFrame::ProxyClose(ProxyCloseFrame {
                                stream_id: sid,
                                direction: ProxyDirection::ClientToTarget,
                                error: Some("Originating client disconnected".to_string()),
                            }));
                    }
                }
            }
            removed
        };

        if queued_remote_close {
            self.trigger_outbound_business_frame();
        }

        for (sid, codename) in closed_streams {
            self.db
                .record_stream_closed(&sid, &codename, Some("客户端连接断开"));
        }

        if let Some(sess) = removed_session {
            info!(
                session_id,
                source_id = %sess.source_id,
                "Sending client WebSocket session disconnected"
            );
        }
    }

    pub async fn handle_client_proxy_open(
        self: &Arc<Self>,
        session: &ClientSessionInfo,
        stream_id: String,
        dst_codename: String,
        dst_port: u16,
        payload_b64: String,
        eof: bool,
    ) {
        let cfg = self.config_arc();
        let peer_str = session.peer_addr.to_string();

        let Some(route) = self.lookup_route(&dst_codename) else {
            let reason = format!("Unknown or disabled target codename '{}'", dst_codename);
            self.db.record_stream_rejected(
                &stream_id,
                "MAIL_ENTRY",
                &session.source_id,
                &peer_str,
                &dst_codename,
                dst_port,
                &reason,
            );
            let _ = session.tx.send(ServerWsFrame::ProxyClose {
                stream_id,
                error: Some(reason),
            });
            return;
        };

        // 1. Validate TARGET port against `route.ports` (`ports` ONLY restricts target port!)
        if !route.allows_target_port(dst_port) {
            let reason = format!(
                "Target port {} is not permitted for '{}' (allowed target ports: {:?})",
                dst_port,
                dst_codename,
                route.ports.as_deref().unwrap_or(&[])
            );
            warn!(
                stream_id = %stream_id,
                source_id = %session.source_id,
                dst = %dst_codename,
                dst_port,
                "Blocked PROXY_OPEN to disallowed target port"
            );
            self.db.record_stream_rejected(
                &stream_id,
                "MAIL_ENTRY",
                &session.source_id,
                &peer_str,
                &dst_codename,
                dst_port,
                &reason,
            );
            let _ = session.tx.send(ServerWsFrame::ProxyClose {
                stream_id,
                error: Some(reason),
            });
            return;
        }

        // 2. Validate optional SEPARATE source restrictions (`source_ips`, `source_ports`, `allowed_sources`)
        if !route.allows_client_endpoint(session.peer_addr, session.server_local_ip) {
            let reason = format!(
                "Client source endpoint {} is not permitted by source_ips/source_ports on route '{}'",
                session.peer_addr, dst_codename
            );
            warn!(stream_id = %stream_id, error = %reason, "Blocked PROXY_OPEN by route source filter");
            self.db.record_stream_rejected(
                &stream_id,
                "MAIL_ENTRY",
                &session.source_id,
                &peer_str,
                &dst_codename,
                dst_port,
                &reason,
            );
            let _ = session.tx.send(ServerWsFrame::ProxyClose {
                stream_id,
                error: Some(reason),
            });
            return;
        }

        let local_node = &cfg.node.node_id;
        if !route.allows_caller_identity(&session.source_id, local_node) {
            let reason = format!(
                "Caller '{}' is not listed in allowed_sources for route '{}'",
                session.source_id, dst_codename
            );
            warn!(stream_id = %stream_id, error = %reason, "Blocked PROXY_OPEN by allowed_sources");
            self.db.record_stream_rejected(
                &stream_id,
                "MAIL_ENTRY",
                &session.source_id,
                &peer_str,
                &dst_codename,
                dst_port,
                &reason,
            );
            let _ = session.tx.send(ServerWsFrame::ProxyClose {
                stream_id,
                error: Some(reason),
            });
            return;
        }

        let initial_bytes = if payload_b64.trim().is_empty() {
            Vec::new()
        } else {
            match BASE64_STD.decode(payload_b64.trim()) {
                Ok(b) => b,
                Err(e) => {
                    let reason = format!("Invalid Base64 in PROXY_OPEN: {}", e);
                    self.db.record_stream_rejected(
                        &stream_id,
                        "MAIL_ENTRY",
                        &session.source_id,
                        &peer_str,
                        &dst_codename,
                        dst_port,
                        &reason,
                    );
                    let _ = session.tx.send(ServerWsFrame::ProxyClose {
                        stream_id,
                        error: Some(reason),
                    });
                    return;
                }
            }
        };

        // Same-server local target shortcut: dial directly in real time without IMAP round-trip
        if &route.owner_node == local_node {
            self.spawn_local_direct_proxy(
                session.clone(),
                route,
                stream_id,
                dst_port,
                initial_bytes,
                eof,
            )
            .await;
            return;
        }

        // Cross-node slow-mail outbound proxy via shared IMAP Drafts
        let max_frag = cfg.mail.effective_max_fragment_bytes();
        let total_len = initial_bytes.len();
        let target_host_label = route.client_ip.clone();
        let owner_node = route.owner_node.clone();

        self.db.record_stream_opened(
            &stream_id,
            "MAIL_ENTRY",
            &session.source_id,
            &peer_str,
            Some(&owner_node),
            &dst_codename,
            &target_host_label,
            dst_port,
            "QUEUED",
            total_len as u64,
        );

        let chunks: Vec<Vec<u8>> = if initial_bytes.is_empty() {
            vec![Vec::new()]
        } else {
            initial_bytes.chunks(max_frag).map(|s| s.to_vec()).collect()
        };
        let num_chunks = chunks.len();
        let opened_at_ms = now_ms();

        {
            let mut inner = self.inner.lock().await;
            inner.entry_streams.insert(
                stream_id.clone(),
                EntryProxyStream {
                    session_id: session.session_id,
                    tx: session.tx.clone(),
                    dst_codename: dst_codename.clone(),
                    dst_port,
                    remote_node: Some(owner_node.clone()),
                    direct_tx: None,
                    next_out_seq: num_chunks as u64,
                    expected_in_seq: 0,
                    reorder_buf: BTreeMap::new(),
                    connected_notified: false,
                },
            );

            let outbox = inner.peer_outboxes.entry(owner_node.clone()).or_default();
            for (idx, chunk) in chunks.into_iter().enumerate() {
                let chunk_eof = eof && (idx + 1 == num_chunks);
                if idx == 0 {
                    outbox.frames.push_back(QueuedInternalFrame::ProxyOpen {
                        stream_id: stream_id.clone(),
                        src_identity: session.source_id.clone(),
                        dst_codename: dst_codename.clone(),
                        dst_port,
                        seq: 0,
                        eof: chunk_eof,
                        payload: chunk,
                        opened_at_ms,
                    });
                } else {
                    outbox.frames.push_back(QueuedInternalFrame::ProxyData {
                        stream_id: stream_id.clone(),
                        direction: ProxyDirection::ClientToTarget,
                        seq: idx as u64,
                        eof: chunk_eof,
                        payload: chunk,
                    });
                }
            }
        }

        self.trigger_outbound_business_frame();

        info!(
            stream_id = %stream_id,
            source_id = %session.source_id,
            dst = %dst_codename,
            dst_port,
            exit_node = %owner_node,
            initial_bytes = total_len,
            eof,
            "Queued PROXY_OPEN for remote exit server"
        );

        let sync_mode_desc = if cfg.mail.immediate_outbound_flush {
            format!(
                "immediate outbound flush + {}s active fast poll",
                cfg.mail.effective_active_poll_interval_secs()
            )
        } else {
            format!("next mail sync <= {}s", cfg.mail.poll_interval_secs)
        };

        let _ = session.tx.send(ServerWsFrame::Status {
            stream_id,
            dst_codename,
            dst_port,
            status: DeliveryStatus::Queued,
            detail: format!(
                "Queued for exit server '{}' ({} initial bytes, {})",
                owner_node, total_len, sync_mode_desc
            ),
            ts_ms: opened_at_ms,
        });
    }

    pub async fn handle_client_proxy_data(
        &self,
        session_id: u64,
        stream_id: String,
        payload_b64: String,
        eof: bool,
    ) {
        let raw = if payload_b64.trim().is_empty() {
            Vec::new()
        } else {
            match BASE64_STD.decode(payload_b64.trim()) {
                Ok(b) => b,
                Err(_) => return,
            }
        };

        let raw_len = raw.len() as u64;
        let max_frag = self.config_arc().mail.effective_max_fragment_bytes();

        let (dst_codename, queued_remote_data) = {
            let mut inner = self.inner.lock().await;
            let Some(st) = inner.entry_streams.get_mut(&stream_id) else {
                return;
            };
            if st.session_id != session_id {
                return;
            }
            let codename = st.dst_codename.clone();

            if let Some(ref dtx) = st.direct_tx {
                let _ = dtx.send(DirectWriteCmd::Data { bytes: raw, eof });
                (codename, false)
            } else if let Some(peer_node) = st.remote_node.clone() {
                let chunks: Vec<Vec<u8>> = if raw.is_empty() {
                    vec![Vec::new()]
                } else {
                    raw.chunks(max_frag).map(|s| s.to_vec()).collect()
                };
                let count = chunks.len();
                let start_seq = st.next_out_seq;
                st.next_out_seq += count as u64;

                let outbox = inner.peer_outboxes.entry(peer_node).or_default();
                for (i, chunk) in chunks.into_iter().enumerate() {
                    outbox.frames.push_back(QueuedInternalFrame::ProxyData {
                        stream_id: stream_id.clone(),
                        direction: ProxyDirection::ClientToTarget,
                        seq: start_seq + (i as u64),
                        eof: eof && (i + 1 == count),
                        payload: chunk,
                    });
                }
                (codename, true)
            } else {
                return;
            }
        };

        if queued_remote_data {
            self.trigger_outbound_business_frame();
        }

        if raw_len > 0 {
            self.db
                .record_stream_traffic(&stream_id, &dst_codename, raw_len, 0);
        }
    }

    pub async fn handle_client_proxy_close(&self, session_id: u64, stream_id: String) {
        let (closed_codename, queued_remote_close) = {
            let mut inner = self.inner.lock().await;
            let Some(st) = inner.entry_streams.get(&stream_id) else {
                return;
            };
            if st.session_id != session_id {
                return;
            }
            let st = inner.entry_streams.remove(&stream_id).unwrap();
            let codename = st.dst_codename.clone();
            if let Some(dtx) = st.direct_tx {
                let _ = dtx.send(DirectWriteCmd::Close);
                (codename, false)
            } else if let Some(peer_node) = st.remote_node {
                inner
                    .peer_outboxes
                    .entry(peer_node)
                    .or_default()
                    .frames
                    .push_back(QueuedInternalFrame::ProxyClose(ProxyCloseFrame {
                        stream_id: stream_id.clone(),
                        direction: ProxyDirection::ClientToTarget,
                        error: None,
                    }));
                (codename, true)
            } else {
                (codename, false)
            }
        };

        if queued_remote_close {
            self.trigger_outbound_business_frame();
        }

        self.db
            .record_stream_closed(&stream_id, &closed_codename, None);
    }

    async fn spawn_local_direct_proxy(
        self: &Arc<Self>,
        session: ClientSessionInfo,
        route: RouteEntry,
        stream_id: String,
        dst_port: u16,
        initial_bytes: Vec<u8>,
        initial_eof: bool,
    ) {
        let cfg = self.config_arc();
        let target_host = route
            .effective_target_host(cfg.node.localhost_alias.as_deref())
            .to_string();
        let connect_timeout = Duration::from_secs(cfg.mail.proxy_connect_timeout_secs);
        let idle_timeout = Duration::from_secs(cfg.mail.proxy_session_idle_secs);
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<DirectWriteCmd>();

        self.db.record_stream_opened(
            &stream_id,
            "LOCAL_DIRECT",
            &session.source_id,
            &session.peer_addr.to_string(),
            None,
            &route.codename,
            &target_host,
            dst_port,
            "CONNECTED",
            initial_bytes.len() as u64,
        );

        {
            let mut inner = self.inner.lock().await;
            inner.entry_streams.insert(
                stream_id.clone(),
                EntryProxyStream {
                    session_id: session.session_id,
                    tx: session.tx.clone(),
                    dst_codename: route.codename.clone(),
                    dst_port,
                    remote_node: None,
                    direct_tx: Some(cmd_tx),
                    next_out_seq: 0,
                    expected_in_seq: 0,
                    reorder_buf: BTreeMap::new(),
                    connected_notified: true,
                },
            );
        }

        let router_clone = Arc::clone(self);
        let dst_codename = route.codename.clone();
        tokio::spawn(async move {
            let tcp = match dial_target_host(&target_host, dst_port, connect_timeout).await {
                Ok(s) => s,
                Err(e) => {
                    let err_msg = format!(
                        "Failed to connect to local target {}:{}: {}",
                        target_host, dst_port, e
                    );
                    router_clone
                        .db
                        .record_stream_closed(&stream_id, &dst_codename, Some(&err_msg));
                    let _ = session.tx.send(ServerWsFrame::ProxyClose {
                        stream_id: stream_id.clone(),
                        error: Some(err_msg),
                    });
                    router_clone.inner.lock().await.entry_streams.remove(&stream_id);
                    return;
                }
            };

            let _ = session.tx.send(ServerWsFrame::Status {
                stream_id: stream_id.clone(),
                dst_codename: dst_codename.clone(),
                dst_port,
                status: DeliveryStatus::Connected,
                detail: format!("Connected directly to local target {}:{}", target_host, dst_port),
                ts_ms: now_ms(),
            });

            let (mut r_half, mut w_half) = tcp.into_split();
            if !initial_bytes.is_empty() && w_half.write_all(&initial_bytes).await.is_err() {
                let err_msg = "Target closed connection during initial write";
                router_clone
                    .db
                    .record_stream_closed(&stream_id, &dst_codename, Some(err_msg));
                let _ = session.tx.send(ServerWsFrame::ProxyClose {
                    stream_id: stream_id.clone(),
                    error: Some(err_msg.to_string()),
                });
                router_clone.inner.lock().await.entry_streams.remove(&stream_id);
                return;
            }
            if initial_eof {
                let _ = w_half.shutdown().await;
            }

            let writer_task = tokio::spawn(async move {
                while let Some(cmd) = cmd_rx.recv().await {
                    match cmd {
                        DirectWriteCmd::Data { bytes, eof } => {
                            if !bytes.is_empty() && w_half.write_all(&bytes).await.is_err() {
                                break;
                            }
                            if eof {
                                let _ = w_half.shutdown().await;
                            }
                        }
                        DirectWriteCmd::Close => {
                            let _ = w_half.shutdown().await;
                            break;
                        }
                    }
                }
            });

            let mut buf = vec![0u8; 64 * 1024];
            let mut close_err: Option<String> = None;
            loop {
                match tokio::time::timeout(idle_timeout, r_half.read(&mut buf)).await {
                    Ok(Ok(0)) => {
                        let _ = session.tx.send(ServerWsFrame::ProxyData {
                            stream_id: stream_id.clone(),
                            payload_b64: String::new(),
                            eof: true,
                        });
                        let _ = session.tx.send(ServerWsFrame::ProxyClose {
                            stream_id: stream_id.clone(),
                            error: None,
                        });
                        break;
                    }
                    Ok(Ok(n)) => {
                        router_clone
                            .db
                            .record_stream_traffic(&stream_id, &dst_codename, 0, n as u64);
                        if session
                            .tx
                            .send(ServerWsFrame::ProxyData {
                                stream_id: stream_id.clone(),
                                payload_b64: BASE64_STD.encode(&buf[..n]),
                                eof: false,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(Err(e)) => {
                        let msg = format!("Target read error: {}", e);
                        close_err = Some(msg.clone());
                        let _ = session.tx.send(ServerWsFrame::ProxyClose {
                            stream_id: stream_id.clone(),
                            error: Some(msg),
                        });
                        break;
                    }
                    Err(_) => {
                        let msg = "Local proxy session idle timeout".to_string();
                        close_err = Some(msg.clone());
                        let _ = session.tx.send(ServerWsFrame::ProxyClose {
                            stream_id: stream_id.clone(),
                            error: Some(msg),
                        });
                        break;
                    }
                }
            }

            writer_task.abort();
            router_clone.inner.lock().await.entry_streams.remove(&stream_id);
            router_clone.db.record_stream_closed(
                &stream_id,
                &dst_codename,
                close_err.as_deref(),
            );
        });
    }

    pub async fn ingest_incoming_bundle(
        self: &Arc<Self>,
        bundle: MailBundle,
        attachment_bytes: usize,
    ) -> Result<()> {
        let cfg = self.config_arc();
        if bundle.manifest.dst_node != cfg.node.node_id {
            bail!(
                "bundle destination mismatch: expected '{}', got '{}'",
                cfg.node.node_id,
                bundle.manifest.dst_node
            );
        }

        let mut pending_opens_order: Vec<String> = Vec::new();
        let mut pending_opens_map: HashMap<String, PendingExitOpen> = HashMap::new();
        let mut acked_bundles_meta: Vec<(String, u64, Vec<String>)> = Vec::new();
        let mut traffic_updates: Vec<(String, String, u64, u64)> = Vec::new();
        let mut status_updates: Vec<(String, &'static str)> = Vec::new();
        let mut closed_streams: Vec<(String, String, Option<String>)> = Vec::new();

        let src_node = bundle.manifest.src_node.clone();
        let bundle_id = bundle.manifest.bundle_id.clone();
        let dedup_cap = cfg.mail.dedup_window_size;
        let needs_ack = !bundle.manifest.frames.is_empty();

        if needs_ack {
            self.touch_activity_window();
            self.db.enqueue_pending_ack(&src_node, &bundle_id);
        }

        let is_duplicate = {
            let mut inner = self.inner.lock().await;

            if needs_ack {
                inner
                    .peer_outboxes
                    .entry(src_node.clone())
                    .or_default()
                    .acks
                    .push(BundleAck {
                        bundle_id: bundle_id.clone(),
                    });
            }

            let now = now_ms();
            for ack in &bundle.manifest.acks {
                if let Some(inflight) = inner.in_flight_bundles.remove(&ack.bundle_id) {
                    let rtt = now.saturating_sub(inflight.bundle.manifest.created_at_ms);
                    info!(
                        bundle_id = %ack.bundle_id,
                        peer = %src_node,
                        rtt_ms = rtt,
                        "Received piggybacked BundleAck from peer server"
                    );
                    for sid in &inflight.tracked_streams {
                        if let Some(entry_st) = inner.entry_streams.get(sid) {
                            let _ = entry_st.tx.send(ServerWsFrame::Status {
                                stream_id: sid.clone(),
                                dst_codename: entry_st.dst_codename.clone(),
                                dst_port: entry_st.dst_port,
                                status: DeliveryStatus::PeerAcked,
                                detail: format!(
                                    "Exit server '{}' picked up proxy request from Drafts",
                                    src_node
                                ),
                                ts_ms: now,
                            });
                        }
                    }
                    acked_bundles_meta.push((ack.bundle_id.clone(), rtt, inflight.tracked_streams));
                }
            }

            if !inner.seen_bundles.insert(bundle_id.clone()) {
                true
            } else {
                false
            }
        };

        for (ack_id, rtt, sids) in acked_bundles_meta {
            self.db.record_outbound_bundle_acked(&ack_id, rtt);
            for sid in sids {
                self.db.update_stream_status(&sid, "PEER_ACKED", None);
            }
        }

        if is_duplicate {
            debug!(
                bundle_id = %bundle_id,
                "Duplicate MailBundle ignored (piggybacked ACK re-queued)"
            );
            self.db.record_inbound_bundle(&bundle, attachment_bytes, true);
            return Ok(());
        }

        self.db.insert_seen_bundle(&bundle_id, &src_node, dedup_cap);
        self.db
            .record_inbound_bundle(&bundle, attachment_bytes, false);

        let MailBundle {
            manifest,
            raw_payload_blob,
        } = bundle;

        info!(
            bundle_id = %manifest.bundle_id,
            src_node = %manifest.src_node,
            frames = manifest.frames.len(),
            blob_bytes = raw_payload_blob.len(),
            "Ingesting decrypted proxy MailBundle"
        );

        {
            let mut inner = self.inner.lock().await;
            for frame in manifest.frames {
                match frame {
                    ManifestFrame::ProxyOpen(meta) => {
                        let slice = raw_payload_blob
                            [meta.payload_offset..meta.payload_offset + meta.payload_len]
                            .to_vec();
                        let sid = meta.stream_id.clone();
                        let next_seq = meta.seq.saturating_add(1);
                        pending_opens_order.push(sid.clone());
                        pending_opens_map.insert(
                            sid,
                            PendingExitOpen {
                                meta,
                                initial_bytes: slice,
                                expected_in_seq: next_seq,
                                reorder_buf: BTreeMap::new(),
                            },
                        );
                    }
                    ManifestFrame::ProxyData(meta) => {
                        let slice = raw_payload_blob
                            [meta.payload_offset..meta.payload_offset + meta.payload_len]
                            .to_vec();
                        if meta.direction == ProxyDirection::ClientToTarget {
                            if let Some(po) = pending_opens_map.get_mut(&meta.stream_id) {
                                po.reorder_buf.insert(meta.seq, (slice, meta.eof));
                                while let Some((chunk, eof)) =
                                    po.reorder_buf.remove(&po.expected_in_seq)
                                {
                                    po.expected_in_seq += 1;
                                    po.initial_bytes.extend_from_slice(&chunk);
                                    if eof {
                                        po.meta.eof = true;
                                    }
                                }
                                continue;
                            }
                        }
                        Self::ingest_proxy_data_locked(
                            &mut inner,
                            meta,
                            slice,
                            &mut traffic_updates,
                            &mut status_updates,
                            &mut closed_streams,
                        );
                    }
                    ManifestFrame::ProxyClose(cf) => {
                        if cf.direction == ProxyDirection::ClientToTarget {
                            if let Some(po) = pending_opens_map.get_mut(&cf.stream_id) {
                                po.meta.eof = true;
                                continue;
                            }
                        }
                        Self::ingest_proxy_close_locked(&mut inner, cf, &mut closed_streams);
                    }
                }
            }
        }

        for (sid, st_label) in status_updates {
            self.db.update_stream_status(&sid, st_label, None);
        }
        for (sid, codename, b_up, b_down) in traffic_updates {
            self.db.record_stream_traffic(&sid, &codename, b_up, b_down);
        }
        for (sid, codename, err_opt) in closed_streams {
            self.db
                .record_stream_closed(&sid, &codename, err_opt.as_deref());
        }

        if !pending_opens_order.is_empty() {
            let mut handles = Vec::with_capacity(pending_opens_order.len());
            for sid in pending_opens_order {
                if let Some(pending) = pending_opens_map.remove(&sid) {
                    let router_clone = Arc::clone(self);
                    let peer_src = src_node.clone();
                    handles.push(tokio::spawn(async move {
                        router_clone
                            .execute_exit_proxy_open(peer_src, pending)
                            .await;
                    }));
                }
            }
            for h in handles {
                let _ = h.await;
            }
        }

        Ok(())
    }

    fn ingest_proxy_data_locked(
        inner: &mut RouterInner,
        meta: ProxyDataMeta,
        bytes: Vec<u8>,
        traffic_updates: &mut Vec<(String, String, u64, u64)>,
        status_updates: &mut Vec<(String, &'static str)>,
        closed_streams: &mut Vec<(String, String, Option<String>)>,
    ) {
        match meta.direction {
            ProxyDirection::ClientToTarget => {
                let Some(exit_st) = inner.exit_streams.get_mut(&meta.stream_id) else {
                    return;
                };
                let codename = exit_st.dst_codename.clone();
                exit_st.reorder_buf.insert(meta.seq, (bytes, meta.eof));
                while let Some((chunk, eof)) = exit_st.reorder_buf.remove(&exit_st.expected_in_seq)
                {
                    exit_st.expected_in_seq += 1;
                    if !chunk.is_empty() {
                        traffic_updates.push((
                            meta.stream_id.clone(),
                            codename.clone(),
                            chunk.len() as u64,
                            0,
                        ));
                    }
                    let _ = exit_st.tx.send(DirectWriteCmd::Data { bytes: chunk, eof });
                }
            }
            ProxyDirection::TargetToClient => {
                let mut remove_stream = false;
                let mut codename_opt = None;
                if let Some(entry_st) = inner.entry_streams.get_mut(&meta.stream_id) {
                    let codename = entry_st.dst_codename.clone();
                    codename_opt = Some(codename.clone());
                    if !entry_st.connected_notified {
                        entry_st.connected_notified = true;
                        status_updates.push((meta.stream_id.clone(), "CONNECTED"));
                    }
                    entry_st.reorder_buf.insert(meta.seq, (bytes, meta.eof));
                    while let Some((chunk, eof)) =
                        entry_st.reorder_buf.remove(&entry_st.expected_in_seq)
                    {
                        entry_st.expected_in_seq += 1;
                        if !chunk.is_empty() {
                            traffic_updates.push((
                                meta.stream_id.clone(),
                                codename.clone(),
                                0,
                                chunk.len() as u64,
                            ));
                        }
                        let _ = entry_st.tx.send(ServerWsFrame::ProxyData {
                            stream_id: meta.stream_id.clone(),
                            payload_b64: BASE64_STD.encode(&chunk),
                            eof,
                        });
                        if eof {
                            let _ = entry_st.tx.send(ServerWsFrame::ProxyClose {
                                stream_id: meta.stream_id.clone(),
                                error: None,
                            });
                            remove_stream = true;
                        }
                    }
                }
                if remove_stream {
                    inner.entry_streams.remove(&meta.stream_id);
                    if let Some(cn) = codename_opt {
                        closed_streams.push((meta.stream_id, cn, None));
                    }
                }
            }
        }
    }

    fn ingest_proxy_close_locked(
        inner: &mut RouterInner,
        cf: ProxyCloseFrame,
        closed_streams: &mut Vec<(String, String, Option<String>)>,
    ) {
        match cf.direction {
            ProxyDirection::ClientToTarget => {
                if let Some(exit_st) = inner.exit_streams.remove(&cf.stream_id) {
                    let _ = exit_st.tx.send(DirectWriteCmd::Close);
                    closed_streams.push((cf.stream_id, exit_st.dst_codename, cf.error));
                }
            }
            ProxyDirection::TargetToClient => {
                if let Some(entry_st) = inner.entry_streams.remove(&cf.stream_id) {
                    let err_clone = cf.error.clone();
                    let _ = entry_st.tx.send(ServerWsFrame::ProxyClose {
                        stream_id: cf.stream_id.clone(),
                        error: cf.error,
                    });
                    closed_streams.push((cf.stream_id, entry_st.dst_codename, err_clone));
                }
            }
        }
    }

    async fn execute_exit_proxy_open(
        self: &Arc<Self>,
        src_node: String,
        pending: PendingExitOpen,
    ) {
        let PendingExitOpen {
            meta,
            initial_bytes,
            expected_in_seq,
            reorder_buf,
        } = pending;
        let cfg = self.config_arc();
        let peer_label = format!("mail:{}", src_node);

        let Some(route) = self.lookup_route(&meta.dst_codename) else {
            let err = format!("Unknown or disabled target codename '{}'", meta.dst_codename);
            self.db.record_stream_rejected(
                &meta.stream_id,
                "MAIL_EXIT",
                &meta.src_identity,
                &peer_label,
                &meta.dst_codename,
                meta.dst_port,
                &err,
            );
            self.enqueue_exit_close(&src_node, &meta.stream_id, Some(err))
                .await;
            return;
        };

        if route.owner_node != cfg.node.node_id {
            let err = format!(
                "Route '{}' is not owned by exit server '{}'",
                meta.dst_codename, cfg.node.node_id
            );
            self.db.record_stream_rejected(
                &meta.stream_id,
                "MAIL_EXIT",
                &meta.src_identity,
                &peer_label,
                &meta.dst_codename,
                meta.dst_port,
                &err,
            );
            self.enqueue_exit_close(&src_node, &meta.stream_id, Some(err))
                .await;
            return;
        }

        if !route.allows_target_port(meta.dst_port) {
            let err = format!(
                "Exit server rejected target port {} on '{}' (allowed target ports: {:?})",
                meta.dst_port,
                meta.dst_codename,
                route.ports.as_deref().unwrap_or(&[])
            );
            warn!(stream_id = %meta.stream_id, error = %err, "Blocked disallowed target port on exit server");
            self.db.record_stream_rejected(
                &meta.stream_id,
                "MAIL_EXIT",
                &meta.src_identity,
                &peer_label,
                &meta.dst_codename,
                meta.dst_port,
                &err,
            );
            self.enqueue_exit_close(&src_node, &meta.stream_id, Some(err))
                .await;
            return;
        }

        if !route.allows_caller_identity(&meta.src_identity, &src_node) {
            let err = format!(
                "Exit server rejected caller '{}' (node '{}') via allowed_sources on '{}'",
                meta.src_identity, src_node, meta.dst_codename
            );
            warn!(stream_id = %meta.stream_id, error = %err, "Blocked caller by allowed_sources on exit server");
            self.db.record_stream_rejected(
                &meta.stream_id,
                "MAIL_EXIT",
                &meta.src_identity,
                &peer_label,
                &meta.dst_codename,
                meta.dst_port,
                &err,
            );
            self.enqueue_exit_close(&src_node, &meta.stream_id, Some(err))
                .await;
            return;
        }

        let target_host = route
            .effective_target_host(cfg.node.localhost_alias.as_deref())
            .to_string();
        let connect_timeout = Duration::from_secs(cfg.mail.proxy_connect_timeout_secs);

        self.db.record_stream_opened(
            &meta.stream_id,
            "MAIL_EXIT",
            &meta.src_identity,
            &peer_label,
            Some(&src_node),
            &meta.dst_codename,
            &target_host,
            meta.dst_port,
            "CONNECTED",
            initial_bytes.len() as u64,
        );

        info!(
            stream_id = %meta.stream_id,
            src_node = %src_node,
            caller = %meta.src_identity,
            target = %format!("{}:{}", target_host, meta.dst_port),
            initial_bytes = initial_bytes.len(),
            eof = meta.eof,
            "Dialing outbound proxy target from exit server"
        );

        let tcp = match dial_target_host(&target_host, meta.dst_port, connect_timeout).await {
            Ok(s) => s,
            Err(e) => {
                let err = format!(
                    "Exit server failed to connect to target {}:{}: {}",
                    target_host, meta.dst_port, e
                );
                warn!(stream_id = %meta.stream_id, error = %err, "Outbound target TCP connect failed");
                self.db
                    .record_stream_closed(&meta.stream_id, &meta.dst_codename, Some(&err));
                self.enqueue_exit_close(&src_node, &meta.stream_id, Some(err))
                    .await;
                return;
            }
        };

        let (mut r_half, mut w_half) = tcp.into_split();
        if !initial_bytes.is_empty() {
            if let Err(e) = w_half.write_all(&initial_bytes).await {
                let err = format!("Target write failed: {}", e);
                self.db
                    .record_stream_closed(&meta.stream_id, &meta.dst_codename, Some(&err));
                self.enqueue_exit_close(&src_node, &meta.stream_id, Some(err))
                    .await;
                return;
            }
        }
        if meta.eof {
            let _ = w_half.shutdown().await;
        }

        let quiet_window = Duration::from_millis(cfg.mail.proxy_initial_wait_ms.max(100));
        let max_harvest_wall = Duration::from_secs(8);
        let harvest_start = Instant::now();
        let max_frag = cfg.mail.effective_max_fragment_bytes();

        let mut harvested = Vec::new();
        let mut hit_eof = false;
        let mut read_err: Option<String> = None;
        let mut tmp = vec![0u8; 64 * 1024];

        let is_http_mutation = initial_bytes.starts_with(b"POST ")
            || initial_bytes.starts_with(b"PUT ")
            || initial_bytes.starts_with(b"PATCH ");

        while harvest_start.elapsed() < max_harvest_wall {
            let only_interim_100 = harvested.starts_with(b"HTTP/1.1 100")
                && !harvested[12..].windows(7).any(|w| w == b"HTTP/1.");
            let wait = if only_interim_100 || (harvested.is_empty() && is_http_mutation) {
                quiet_window.max(Duration::from_millis(6000))
            } else if harvested.is_empty() {
                quiet_window.max(Duration::from_millis(1500))
            } else {
                quiet_window
            };
            match tokio::time::timeout(wait, r_half.read(&mut tmp)).await {
                Ok(Ok(0)) => {
                    hit_eof = true;
                    break;
                }
                Ok(Ok(n)) => {
                    harvested.extend_from_slice(&tmp[..n]);
                    if harvested.len() >= max_frag {
                        break;
                    }
                }
                Ok(Err(e)) => {
                    read_err = Some(format!("Target read error: {}", e));
                    break;
                }
                Err(_) => {
                    break;
                }
            }
        }

        if !harvested.is_empty() {
            self.db.record_stream_traffic(
                &meta.stream_id,
                &meta.dst_codename,
                0,
                harvested.len() as u64,
            );
        }

        let mut next_target_seq: u64 = 0;
        if !harvested.is_empty() || hit_eof {
            next_target_seq = self
                .enqueue_exit_response_chunks(
                    &src_node,
                    &meta.stream_id,
                    0,
                    &harvested,
                    hit_eof,
                    max_frag,
                )
                .await;
        }

        if let Some(err_msg) = read_err {
            self.db
                .record_stream_closed(&meta.stream_id, &meta.dst_codename, Some(&err_msg));
            self.enqueue_exit_close(&src_node, &meta.stream_id, Some(err_msg))
                .await;
            return;
        }

        if hit_eof {
            self.db
                .record_stream_closed(&meta.stream_id, &meta.dst_codename, None);
            debug!(
                stream_id = %meta.stream_id,
                response_bytes = harvested.len(),
                "Outbound target TCP request completed with EOF in single sync cycle"
            );
            return;
        }

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<DirectWriteCmd>();
        {
            let mut inner = self.inner.lock().await;
            inner.exit_streams.insert(
                meta.stream_id.clone(),
                ExitProxyStream {
                    dst_codename: meta.dst_codename.clone(),
                    tx: cmd_tx,
                    expected_in_seq,
                    reorder_buf,
                },
            );
        }

        let writer_task = tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    DirectWriteCmd::Data { bytes, eof } => {
                        if !bytes.is_empty() && w_half.write_all(&bytes).await.is_err() {
                            break;
                        }
                        if eof {
                            let _ = w_half.shutdown().await;
                        }
                    }
                    DirectWriteCmd::Close => {
                        let _ = w_half.shutdown().await;
                        break;
                    }
                }
            }
        });

        let router_clone = Arc::clone(self);
        let stream_id_bg = meta.stream_id.clone();
        let dst_codename_bg = meta.dst_codename.clone();
        let idle_timeout = Duration::from_secs(cfg.mail.proxy_session_idle_secs);

        tokio::spawn(async move {
            let mut seq = next_target_seq;
            let mut buf = vec![0u8; 64 * 1024];
            let mut close_err: Option<String> = None;
            loop {
                match tokio::time::timeout(idle_timeout, r_half.read(&mut buf)).await {
                    Ok(Ok(0)) => {
                        let _ = router_clone
                            .enqueue_exit_response_chunks(
                                &src_node,
                                &stream_id_bg,
                                seq,
                                &[],
                                true,
                                max_frag,
                            )
                            .await;
                        break;
                    }
                    Ok(Ok(n)) => {
                        router_clone.db.record_stream_traffic(
                            &stream_id_bg,
                            &dst_codename_bg,
                            0,
                            n as u64,
                        );
                        seq = router_clone
                            .enqueue_exit_response_chunks(
                                &src_node,
                                &stream_id_bg,
                                seq,
                                &buf[..n],
                                false,
                                max_frag,
                            )
                            .await;
                    }
                    Ok(Err(e)) => {
                        let msg = format!("Target read error: {}", e);
                        close_err = Some(msg.clone());
                        router_clone
                            .enqueue_exit_close(&src_node, &stream_id_bg, Some(msg))
                            .await;
                        break;
                    }
                    Err(_) => {
                        let msg = "Exit proxy TCP session idle timeout".to_string();
                        close_err = Some(msg.clone());
                        router_clone
                            .enqueue_exit_close(&src_node, &stream_id_bg, Some(msg))
                            .await;
                        break;
                    }
                }
            }
            writer_task.abort();
            router_clone
                .inner
                .lock()
                .await
                .exit_streams
                .remove(&stream_id_bg);
            router_clone.db.record_stream_closed(
                &stream_id_bg,
                &dst_codename_bg,
                close_err.as_deref(),
            );
        });
    }

    async fn enqueue_exit_response_chunks(
        &self,
        dst_peer_node: &str,
        stream_id: &str,
        start_seq: u64,
        data: &[u8],
        eof: bool,
        max_frag: usize,
    ) -> u64 {
        let chunks: Vec<Vec<u8>> = if data.is_empty() {
            vec![Vec::new()]
        } else {
            data.chunks(max_frag).map(|s| s.to_vec()).collect()
        };
        let count = chunks.len();
        {
            let mut inner = self.inner.lock().await;
            let outbox = inner
                .peer_outboxes
                .entry(dst_peer_node.to_string())
                .or_default();

            for (i, chunk) in chunks.into_iter().enumerate() {
                outbox.frames.push_back(QueuedInternalFrame::ProxyData {
                    stream_id: stream_id.to_string(),
                    direction: ProxyDirection::TargetToClient,
                    seq: start_seq + (i as u64),
                    eof: eof && (i + 1 == count),
                    payload: chunk,
                });
            }
        }
        self.trigger_outbound_business_frame();
        start_seq + (count as u64)
    }

    async fn enqueue_exit_close(
        &self,
        dst_peer_node: &str,
        stream_id: &str,
        error: Option<String>,
    ) {
        {
            let mut inner = self.inner.lock().await;
            inner
                .peer_outboxes
                .entry(dst_peer_node.to_string())
                .or_default()
                .frames
                .push_back(QueuedInternalFrame::ProxyClose(ProxyCloseFrame {
                    stream_id: stream_id.to_string(),
                    direction: ProxyDirection::TargetToClient,
                    error,
                }));
        }
        self.trigger_outbound_business_frame();
    }

    /// Returns `(MailBundle, tracked_streams, is_retransmit, retry_attempt)`.
    pub async fn prepare_outbound_bundles(&self) -> Vec<(MailBundle, Vec<String>, bool, u32)> {
        let cfg = self.config_arc();
        let mut expired_records: Vec<(String, String, Vec<(String, String)>)> = Vec::new();
        let mut ready: Vec<(MailBundle, Vec<String>, bool, u32)> = Vec::new();

        {
            let mut inner = self.inner.lock().await;

            let effective_ack_secs = if cfg.mail.driver == "imap" {
                cfg.mail.ack_timeout_secs.max(
                    cfg.mail
                        .poll_interval_secs
                        .saturating_add(cfg.mail.effective_active_poll_interval_secs()),
                )
            } else {
                cfg.mail.ack_timeout_secs
            };
            let ack_timeout = Duration::from_secs(effective_ack_secs);
            let max_retries = cfg.mail.max_retries;
            let mut expired_bundle_ids = Vec::new();

            for (bid, inflight) in inner.in_flight_bundles.iter_mut() {
                if inflight.last_sent_at.elapsed() >= ack_timeout {
                    if inflight.retries >= max_retries {
                        expired_bundle_ids.push(bid.clone());
                    } else {
                        inflight.retries += 1;
                        inflight.last_sent_at = Instant::now();
                        warn!(
                            bundle_id = %bid,
                            dst_node = %inflight.bundle.manifest.dst_node,
                            attempt = inflight.retries,
                            "Bundle ACK timeout; scheduling attachment retransmission to Drafts"
                        );
                        ready.push((
                            inflight.bundle.clone(),
                            inflight.tracked_streams.clone(),
                            true,
                            inflight.retries,
                        ));
                    }
                }
            }

            for bid in expired_bundle_ids {
                if let Some(failed) = inner.in_flight_bundles.remove(&bid) {
                    let err_msg = format!(
                        "Peer server '{}' did not acknowledge draft after {} retries",
                        failed.bundle.manifest.dst_node, max_retries
                    );
                    warn!(
                        bundle_id = %bid,
                        dst_node = %failed.bundle.manifest.dst_node,
                        "Max retries exhausted for MailBundle; closing affected proxy streams"
                    );
                    let mut closed_sids = Vec::new();
                    for sid in &failed.tracked_streams {
                        if let Some(entry_st) = inner.entry_streams.remove(sid) {
                            let _ = entry_st.tx.send(ServerWsFrame::ProxyClose {
                                stream_id: sid.clone(),
                                error: Some(err_msg.clone()),
                            });
                            closed_sids.push((sid.clone(), entry_st.dst_codename));
                        }
                    }
                    expired_records.push((bid, err_msg, closed_sids));
                }
            }

            let max_attachment_bytes = cfg.mail.max_attachment_bytes;
            let local_node = cfg.node.node_id.clone();
            let ttl_secs = cfg.mail.draft_ttl_secs;

            for (peer_node, outbox) in inner.peer_outboxes.iter_mut() {
                while !outbox.acks.is_empty() || !outbox.frames.is_empty() {
                    let acks = std::mem::take(&mut outbox.acks);
                    let mut manifest_frames = Vec::new();
                    let mut raw_payload_blob = Vec::new();
                    let mut streams_in_bundle = HashSet::new();

                    let mut estimated_wire_bytes = WIRE_FIXED_OVERHEAD + 256 + acks.len() * 64;

                    while let Some(front) = outbox.frames.front() {
                        let item_cost = match front {
                            QueuedInternalFrame::ProxyOpen { payload, .. } => 280 + payload.len(),
                            QueuedInternalFrame::ProxyData { payload, .. } => 200 + payload.len(),
                            QueuedInternalFrame::ProxyClose(cf) => {
                                180 + cf.error.as_ref().map_or(0, |s| s.len())
                            }
                        };

                        if !manifest_frames.is_empty()
                            && estimated_wire_bytes + item_cost > max_attachment_bytes
                        {
                            break;
                        }

                        let item = outbox.frames.pop_front().unwrap();
                        estimated_wire_bytes += item_cost;

                        match item {
                            QueuedInternalFrame::ProxyOpen {
                                stream_id,
                                src_identity,
                                dst_codename,
                                dst_port,
                                seq,
                                eof,
                                payload,
                                opened_at_ms,
                            } => {
                                let offset = raw_payload_blob.len();
                                let len = payload.len();
                                raw_payload_blob.extend_from_slice(&payload);
                                streams_in_bundle.insert(stream_id.clone());
                                manifest_frames.push(ManifestFrame::ProxyOpen(ProxyOpenMeta {
                                    stream_id,
                                    src_identity,
                                    dst_codename,
                                    dst_port,
                                    seq,
                                    eof,
                                    payload_offset: offset,
                                    payload_len: len,
                                    opened_at_ms,
                                }));
                            }
                            QueuedInternalFrame::ProxyData {
                                stream_id,
                                direction,
                                seq,
                                eof,
                                payload,
                            } => {
                                let offset = raw_payload_blob.len();
                                let len = payload.len();
                                raw_payload_blob.extend_from_slice(&payload);
                                streams_in_bundle.insert(stream_id.clone());
                                manifest_frames.push(ManifestFrame::ProxyData(ProxyDataMeta {
                                    stream_id,
                                    direction,
                                    seq,
                                    eof,
                                    payload_offset: offset,
                                    payload_len: len,
                                }));
                            }
                            QueuedInternalFrame::ProxyClose(cf) => {
                                streams_in_bundle.insert(cf.stream_id.clone());
                                manifest_frames.push(ManifestFrame::ProxyClose(cf));
                            }
                        }
                    }

                    let bundle_id = Uuid::new_v4().to_string();
                    let bundle = MailBundle {
                        manifest: BundleManifest {
                            v: IMBP_PROTOCOL_VERSION,
                            bundle_id,
                            src_node: local_node.clone(),
                            dst_node: peer_node.clone(),
                            created_at_ms: now_ms(),
                            ttl_secs,
                            acks,
                            frames: manifest_frames,
                        },
                        raw_payload_blob,
                    };
                    let tracked_streams: Vec<String> = streams_in_bundle.into_iter().collect();
                    ready.push((bundle, tracked_streams, false, 0));
                }
            }
        }

        for (bid, err_msg, closed_sids) in expired_records {
            self.db.record_outbound_bundle_expired(&bid, &err_msg);
            for (sid, codename) in closed_sids {
                self.db
                    .record_stream_closed(&sid, &codename, Some(&err_msg));
            }
        }

        ready
    }

    pub async fn mark_bundle_appended(
        &self,
        bundle: MailBundle,
        attachment_bytes: usize,
        tracked_streams: Vec<String>,
        is_retransmit: bool,
        retry_attempt: u32,
    ) {
        let ack_ids: Vec<String> = bundle
            .manifest
            .acks
            .iter()
            .map(|a| a.bundle_id.clone())
            .collect();
        self.db.clear_pending_acks(&ack_ids);
        self.db.record_outbound_bundle_sent(
            &bundle,
            attachment_bytes,
            &tracked_streams,
            is_retransmit,
            retry_attempt,
        );

        if !is_retransmit {
            for sid in &tracked_streams {
                self.db.update_stream_status(sid, "APPENDED", None);
            }
        }

        let mut inner = self.inner.lock().await;
        if !is_retransmit {
            for sid in &tracked_streams {
                if let Some(entry_st) = inner.entry_streams.get(sid) {
                    let _ = entry_st.tx.send(ServerWsFrame::Status {
                        stream_id: sid.clone(),
                        dst_codename: entry_st.dst_codename.clone(),
                        dst_port: entry_st.dst_port,
                        status: DeliveryStatus::Appended,
                        detail: format!(
                            "Encrypted MIME attachment '{}' written to Drafts for '{}'",
                            bundle.manifest.bundle_id, bundle.manifest.dst_node
                        ),
                        ts_ms: now_ms(),
                    });
                }
            }
            if !bundle.manifest.frames.is_empty() {
                inner.in_flight_bundles.insert(
                    bundle.manifest.bundle_id.clone(),
                    InFlightBundle {
                        bundle,
                        last_sent_at: Instant::now(),
                        retries: 0,
                        tracked_streams,
                    },
                );
            }
        }
    }

    pub async fn requeue_failed_append(&self, bundle: MailBundle, is_retransmit: bool) {
        if is_retransmit {
            return;
        }
        let MailBundle {
            manifest,
            raw_payload_blob,
        } = bundle;

        let mut inner = self.inner.lock().await;
        let outbox = inner.peer_outboxes.entry(manifest.dst_node).or_default();
        outbox.acks.extend(manifest.acks);

        for frame in manifest.frames.into_iter().rev() {
            match frame {
                ManifestFrame::ProxyOpen(meta) => {
                    let slice = raw_payload_blob
                        [meta.payload_offset..meta.payload_offset + meta.payload_len]
                        .to_vec();
                    outbox.frames.push_front(QueuedInternalFrame::ProxyOpen {
                        stream_id: meta.stream_id,
                        src_identity: meta.src_identity,
                        dst_codename: meta.dst_codename,
                        dst_port: meta.dst_port,
                        seq: meta.seq,
                        eof: meta.eof,
                        payload: slice,
                        opened_at_ms: meta.opened_at_ms,
                    });
                }
                ManifestFrame::ProxyData(meta) => {
                    let slice = raw_payload_blob
                        [meta.payload_offset..meta.payload_offset + meta.payload_len]
                        .to_vec();
                    outbox.frames.push_front(QueuedInternalFrame::ProxyData {
                        stream_id: meta.stream_id,
                        direction: meta.direction,
                        seq: meta.seq,
                        eof: meta.eof,
                        payload: slice,
                    });
                }
                ManifestFrame::ProxyClose(cf) => {
                    outbox.frames.push_front(QueuedInternalFrame::ProxyClose(cf));
                }
            }
        }
    }
}

async fn dial_target_host(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| anyhow::anyhow!("DNS lookup timed out for {}:{}", host, port))??
            .collect();

    if addrs.is_empty() {
        bail!("no addresses resolved for {}:{}", host, port);
    }

    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = Some(anyhow::Error::from(e)),
            Err(_) => {
                last_err = Some(anyhow::anyhow!("TCP connect timed out to {}", addr));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed to connect to {}:{}", host, port)))
}
