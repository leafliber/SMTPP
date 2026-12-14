use crate::config::{RouteEntry, ServerConfig};
use crate::crypto::WIRE_FIXED_OVERHEAD;
use crate::protocol::{
    now_ms, BundleAck, BundleManifest, DeliveryStatus, MailBundle, ManifestFrame, ProxyCloseFrame,
    ProxyDataMeta, ProxyDirection, ProxyOpenMeta, QueuedInternalFrame, RouteSummary, ServerWsFrame,
    IMBP_PROTOCOL_VERSION,
};
use anyhow::{bail, Result};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex};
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
    pub tx: WsOutboundTx,
}

enum DirectWriteCmd {
    Data { bytes: Vec<u8>, eof: bool },
    Close,
}

/// Entry-side state for a proxied stream initiated by a local WebSocket client.
struct EntryProxyStream {
    session_id: u64,
    tx: WsOutboundTx,
    dst_codename: String,
    dst_port: u16,
    /// `None` if local same-server direct TCP shortcut; `Some(peer_node)` if routed via IMAP Drafts
    remote_node: Option<String>,
    direct_tx: Option<mpsc::UnboundedSender<DirectWriteCmd>>,
    next_out_seq: u64,
    expected_in_seq: u64,
    reorder_buf: BTreeMap<u64, (Vec<u8>, bool)>,
}

/// Exit-side state for an active outbound TCP socket opened by this server to a target `host:port`.
struct ExitProxyStream {
    tx: mpsc::UnboundedSender<DirectWriteCmd>,
    expected_in_seq: u64,
    reorder_buf: BTreeMap<u64, (Vec<u8>, bool)>,
}

#[derive(Default)]
struct PeerOutbox {
    acks: Vec<BundleAck>,
    frames: VecDeque<QueuedInternalFrame>,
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
    cfg: ServerConfig,
    routes: HashMap<String, RouteEntry>,
    inner: Mutex<RouterInner>,
}

impl RouterCore {
    pub fn new(cfg: ServerConfig) -> Self {
        let routes = cfg.route_map();
        let dedup_cap = cfg.mail.dedup_window_size;
        let mut peer_outboxes = HashMap::new();
        for peer in &cfg.node.peer_nodes {
            peer_outboxes.insert(peer.clone(), PeerOutbox::default());
        }

        Self {
            cfg,
            routes,
            inner: Mutex::new(RouterInner {
                next_session_id: 1,
                sessions: HashMap::new(),
                entry_streams: HashMap::new(),
                exit_streams: HashMap::new(),
                peer_outboxes,
                in_flight_bundles: HashMap::new(),
                seen_bundles: BoundedDedupSet::new(dedup_cap),
            }),
        }
    }

    pub fn config(&self) -> &ServerConfig {
        &self.cfg
    }

    /// Optional `[ws] source_ips` / `[ws] source_ports` check on incoming WebSocket client connections.
    /// Defaults to `true` (unrestricted) when those fields are omitted.
    pub fn allows_ws_client_source(&self, peer_addr: SocketAddr, server_local_ip: IpAddr) -> bool {
        self.cfg.ws.allows_client_source(peer_addr, server_local_ip)
    }

    /// Lists configured target routes and their allowed target ports (never exposing internal target IPs).
    pub fn list_routes(&self) -> Vec<RouteSummary> {
        let local_node = &self.cfg.node.node_id;
        let mut list: Vec<RouteSummary> = self
            .routes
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
            tx,
        };
        inner.sessions.insert(session_id, info.clone());
        info!(
            session_id,
            source_id = %source_id,
            peer = %peer_addr,
            "Sending client WebSocket session authenticated"
        );
        info
    }

    pub async fn unregister_session(&self, session_id: u64) {
        let mut inner = self.inner.lock().await;
        let removed_session = inner.sessions.remove(&session_id);

        // Close any active proxy streams owned by this disconnected WS client
        let stream_ids: Vec<String> = inner
            .entry_streams
            .iter()
            .filter(|(_, st)| st.session_id == session_id)
            .map(|(sid, _)| sid.clone())
            .collect();

        for sid in stream_ids {
            if let Some(st) = inner.entry_streams.remove(&sid) {
                if let Some(dtx) = st.direct_tx {
                    let _ = dtx.send(DirectWriteCmd::Close);
                } else if let Some(peer_node) = st.remote_node {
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

        if let Some(sess) = removed_session {
            info!(
                session_id,
                source_id = %sess.source_id,
                "Sending client WebSocket session disconnected"
            );
        }
    }

    /// Handles `PROXY_OPEN` from a connected sending client.
    pub async fn handle_client_proxy_open(
        self: &Arc<Self>,
        session: &ClientSessionInfo,
        stream_id: String,
        dst_codename: String,
        dst_port: u16,
        payload_b64: String,
        eof: bool,
    ) {
        let Some(route) = self.routes.get(&dst_codename).cloned() else {
            let _ = session.tx.send(ServerWsFrame::ProxyClose {
                stream_id,
                error: Some(format!("Unknown target codename '{}'", dst_codename)),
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
            let _ = session.tx.send(ServerWsFrame::ProxyClose {
                stream_id,
                error: Some(reason),
            });
            return;
        }

        let local_node = &self.cfg.node.node_id;
        if !route.allows_caller_identity(&session.source_id, local_node) {
            let reason = format!(
                "Caller '{}' is not listed in allowed_sources for route '{}'",
                session.source_id, dst_codename
            );
            warn!(stream_id = %stream_id, error = %reason, "Blocked PROXY_OPEN by allowed_sources");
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
                    let _ = session.tx.send(ServerWsFrame::ProxyClose {
                        stream_id,
                        error: Some(format!("Invalid Base64 in PROXY_OPEN: {}", e)),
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
        let max_frag = self.cfg.mail.effective_max_fragment_bytes();
        let total_len = initial_bytes.len();
        let chunks: Vec<Vec<u8>> = if initial_bytes.is_empty() {
            vec![Vec::new()]
        } else {
            initial_bytes.chunks(max_frag).map(|s| s.to_vec()).collect()
        };
        let num_chunks = chunks.len();

        let mut inner = self.inner.lock().await;
        inner.entry_streams.insert(
            stream_id.clone(),
            EntryProxyStream {
                session_id: session.session_id,
                tx: session.tx.clone(),
                dst_codename: dst_codename.clone(),
                dst_port,
                remote_node: Some(route.owner_node.clone()),
                direct_tx: None,
                next_out_seq: num_chunks as u64,
                expected_in_seq: 0,
                reorder_buf: BTreeMap::new(),
            },
        );

        let outbox = inner
            .peer_outboxes
            .entry(route.owner_node.clone())
            .or_default();
        let opened_at_ms = now_ms();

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

        info!(
            stream_id = %stream_id,
            source_id = %session.source_id,
            dst = %dst_codename,
            dst_port,
            exit_node = %route.owner_node,
            initial_bytes = total_len,
            eof,
            "Queued PROXY_OPEN for remote exit server"
        );

        let _ = session.tx.send(ServerWsFrame::Status {
            stream_id,
            dst_codename,
            dst_port,
            status: DeliveryStatus::Queued,
            detail: format!(
                "Queued for exit server '{}' ({} initial bytes, next mail sync <= {}s)",
                route.owner_node, total_len, self.cfg.mail.poll_interval_secs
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

        let max_frag = self.cfg.mail.effective_max_fragment_bytes();
        let mut inner = self.inner.lock().await;
        let Some(st) = inner.entry_streams.get_mut(&stream_id) else {
            return;
        };
        if st.session_id != session_id {
            return;
        }

        if let Some(ref dtx) = st.direct_tx {
            let _ = dtx.send(DirectWriteCmd::Data { bytes: raw, eof });
            return;
        }

        let Some(peer_node) = st.remote_node.clone() else {
            return;
        };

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
    }

    pub async fn handle_client_proxy_close(&self, session_id: u64, stream_id: String) {
        let mut inner = self.inner.lock().await;
        let Some(st) = inner.entry_streams.get(&stream_id) else {
            return;
        };
        if st.session_id != session_id {
            return;
        }
        let st = inner.entry_streams.remove(&stream_id).unwrap();
        if let Some(dtx) = st.direct_tx {
            let _ = dtx.send(DirectWriteCmd::Close);
        } else if let Some(peer_node) = st.remote_node {
            inner
                .peer_outboxes
                .entry(peer_node)
                .or_default()
                .frames
                .push_back(QueuedInternalFrame::ProxyClose(ProxyCloseFrame {
                    stream_id,
                    direction: ProxyDirection::ClientToTarget,
                    error: None,
                }));
        }
    }

    /// Direct local TCP proxy when `route.owner_node == local_node_id`.
    async fn spawn_local_direct_proxy(
        self: &Arc<Self>,
        session: ClientSessionInfo,
        route: RouteEntry,
        stream_id: String,
        dst_port: u16,
        initial_bytes: Vec<u8>,
        initial_eof: bool,
    ) {
        let target_host = route
            .effective_target_host(self.cfg.node.localhost_alias.as_deref())
            .to_string();
        let connect_timeout = Duration::from_secs(self.cfg.mail.proxy_connect_timeout_secs);
        let idle_timeout = Duration::from_secs(self.cfg.mail.proxy_session_idle_secs);
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<DirectWriteCmd>();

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
                },
            );
        }

        let router_clone = Arc::clone(self);
        let dst_codename = route.codename.clone();
        tokio::spawn(async move {
            let tcp = match dial_target_host(&target_host, dst_port, connect_timeout).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = session.tx.send(ServerWsFrame::ProxyClose {
                        stream_id: stream_id.clone(),
                        error: Some(format!(
                            "Failed to connect to local target {}:{}: {}",
                            target_host, dst_port, e
                        )),
                    });
                    router_clone.inner.lock().await.entry_streams.remove(&stream_id);
                    return;
                }
            };

            let _ = session.tx.send(ServerWsFrame::Status {
                stream_id: stream_id.clone(),
                dst_codename,
                dst_port,
                status: DeliveryStatus::Connected,
                detail: format!("Connected directly to local target {}:{}", target_host, dst_port),
                ts_ms: now_ms(),
            });

            let (mut r_half, mut w_half) = tcp.into_split();
            if !initial_bytes.is_empty() && w_half.write_all(&initial_bytes).await.is_err() {
                let _ = session.tx.send(ServerWsFrame::ProxyClose {
                    stream_id: stream_id.clone(),
                    error: Some("Target closed connection during initial write".to_string()),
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
                        let _ = session.tx.send(ServerWsFrame::ProxyClose {
                            stream_id: stream_id.clone(),
                            error: Some(format!("Target read error: {}", e)),
                        });
                        break;
                    }
                    Err(_) => {
                        let _ = session.tx.send(ServerWsFrame::ProxyClose {
                            stream_id: stream_id.clone(),
                            error: Some("Local proxy session idle timeout".to_string()),
                        });
                        break;
                    }
                }
            }

            writer_task.abort();
            router_clone.inner.lock().await.entry_streams.remove(&stream_id);
        });
    }

    /// Ingests a decrypted `MailBundle` fetched from the shared IMAP Drafts folder.
    /// Executes any new `ProxyOpen` outbound target connections and harvests fast initial
    /// responses BEFORE returning so `MailSyncWorker` can flush responses in the very same tick!
    pub async fn ingest_incoming_bundle(self: &Arc<Self>, bundle: MailBundle) -> Result<()> {
        let MailBundle {
            manifest,
            raw_payload_blob,
        } = bundle;

        if manifest.dst_node != self.cfg.node.node_id {
            bail!(
                "bundle destination mismatch: expected '{}', got '{}'",
                self.cfg.node.node_id,
                manifest.dst_node
            );
        }

        let mut pending_opens: Vec<(ProxyOpenMeta, Vec<u8>)> = Vec::new();

        {
            let mut inner = self.inner.lock().await;

            // Always piggyback BundleAck back to sender
            inner
                .peer_outboxes
                .entry(manifest.src_node.clone())
                .or_default()
                .acks
                .push(BundleAck {
                    bundle_id: manifest.bundle_id.clone(),
                });

            // Process piggybacked ACKs for our in-flight bundles
            for ack in &manifest.acks {
                if let Some(inflight) = inner.in_flight_bundles.remove(&ack.bundle_id) {
                    info!(
                        bundle_id = %ack.bundle_id,
                        peer = %manifest.src_node,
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
                                    manifest.src_node
                                ),
                                ts_ms: now_ms(),
                            });
                        }
                    }
                }
            }

            if !inner.seen_bundles.insert(manifest.bundle_id.clone()) {
                debug!(
                    bundle_id = %manifest.bundle_id,
                    "Duplicate MailBundle ignored (piggybacked ACK re-queued)"
                );
                return Ok(());
            }

            info!(
                bundle_id = %manifest.bundle_id,
                src_node = %manifest.src_node,
                frames = manifest.frames.len(),
                blob_bytes = raw_payload_blob.len(),
                "Ingesting decrypted proxy MailBundle"
            );

            for frame in manifest.frames {
                match frame {
                    ManifestFrame::ProxyOpen(meta) => {
                        let slice = raw_payload_blob
                            [meta.payload_offset..meta.payload_offset + meta.payload_len]
                            .to_vec();
                        pending_opens.push((meta, slice));
                    }
                    ManifestFrame::ProxyData(meta) => {
                        let slice = raw_payload_blob
                            [meta.payload_offset..meta.payload_offset + meta.payload_len]
                            .to_vec();
                        self.ingest_proxy_data_locked(&mut inner, meta, slice);
                    }
                    ManifestFrame::ProxyClose(cf) => {
                        self.ingest_proxy_close_locked(&mut inner, cf);
                    }
                }
            }
        }

        // Dial new exit target connections outside the mutex lock so we can harvest fast responses!
        if !pending_opens.is_empty() {
            let mut handles = Vec::with_capacity(pending_opens.len());
            for (meta, initial_bytes) in pending_opens {
                let router_clone = Arc::clone(self);
                let src_node = manifest.src_node.clone();
                handles.push(tokio::spawn(async move {
                    router_clone
                        .execute_exit_proxy_open(src_node, meta, initial_bytes)
                        .await;
                }));
            }
            for h in handles {
                let _ = h.await;
            }
        }

        Ok(())
    }

    fn ingest_proxy_data_locked(
        &self,
        inner: &mut RouterInner,
        meta: ProxyDataMeta,
        bytes: Vec<u8>,
    ) {
        match meta.direction {
            ProxyDirection::ClientToTarget => {
                let Some(exit_st) = inner.exit_streams.get_mut(&meta.stream_id) else {
                    return;
                };
                exit_st.reorder_buf.insert(meta.seq, (bytes, meta.eof));
                while let Some((chunk, eof)) = exit_st.reorder_buf.remove(&exit_st.expected_in_seq)
                {
                    exit_st.expected_in_seq += 1;
                    let _ = exit_st.tx.send(DirectWriteCmd::Data { bytes: chunk, eof });
                }
            }
            ProxyDirection::TargetToClient => {
                let mut remove_stream = false;
                if let Some(entry_st) = inner.entry_streams.get_mut(&meta.stream_id) {
                    entry_st.reorder_buf.insert(meta.seq, (bytes, meta.eof));
                    while let Some((chunk, eof)) =
                        entry_st.reorder_buf.remove(&entry_st.expected_in_seq)
                    {
                        entry_st.expected_in_seq += 1;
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
                }
            }
        }
    }

    fn ingest_proxy_close_locked(&self, inner: &mut RouterInner, cf: ProxyCloseFrame) {
        match cf.direction {
            ProxyDirection::ClientToTarget => {
                if let Some(exit_st) = inner.exit_streams.remove(&cf.stream_id) {
                    let _ = exit_st.tx.send(DirectWriteCmd::Close);
                }
            }
            ProxyDirection::TargetToClient => {
                if let Some(entry_st) = inner.entry_streams.remove(&cf.stream_id) {
                    let _ = entry_st.tx.send(ServerWsFrame::ProxyClose {
                        stream_id: cf.stream_id,
                        error: cf.error,
                    });
                }
            }
        }
    }

    /// Exit-server execution of `ProxyOpen`: verifies target `ports` & `allowed_sources`,
    /// dials `<effective_target_host>:<dst_port>`, writes `initial_bytes`, harvests the initial
    /// response burst within `proxy_initial_wait_ms` so it ships back in the SAME sync tick,
    /// and spawns a background duplex task if the TCP connection remains open.
    async fn execute_exit_proxy_open(
        self: &Arc<Self>,
        src_node: String,
        meta: ProxyOpenMeta,
        initial_bytes: Vec<u8>,
    ) {
        let Some(route) = self.routes.get(&meta.dst_codename).cloned() else {
            self.enqueue_exit_close(
                &src_node,
                &meta.stream_id,
                Some(format!("Unknown target codename '{}'", meta.dst_codename)),
            )
            .await;
            return;
        };

        if route.owner_node != self.cfg.node.node_id {
            self.enqueue_exit_close(
                &src_node,
                &meta.stream_id,
                Some(format!(
                    "Route '{}' is not owned by exit server '{}'",
                    meta.dst_codename, self.cfg.node.node_id
                )),
            )
            .await;
            return;
        }

        // Zero-trust target port check on exit server (`ports` ONLY restricts target destination port!)
        if !route.allows_target_port(meta.dst_port) {
            let err = format!(
                "Exit server rejected target port {} on '{}' (allowed target ports: {:?})",
                meta.dst_port,
                meta.dst_codename,
                route.ports.as_deref().unwrap_or(&[])
            );
            warn!(stream_id = %meta.stream_id, error = %err, "Blocked disallowed target port on exit server");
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
            self.enqueue_exit_close(&src_node, &meta.stream_id, Some(err))
                .await;
            return;
        }

        let target_host = route
            .effective_target_host(self.cfg.node.localhost_alias.as_deref())
            .to_string();
        let connect_timeout = Duration::from_secs(self.cfg.mail.proxy_connect_timeout_secs);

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
                self.enqueue_exit_close(&src_node, &meta.stream_id, Some(err))
                    .await;
                return;
            }
        };

        let (mut r_half, mut w_half) = tcp.into_split();
        if !initial_bytes.is_empty() {
            if let Err(e) = w_half.write_all(&initial_bytes).await {
                self.enqueue_exit_close(
                    &src_node,
                    &meta.stream_id,
                    Some(format!("Target write failed: {}", e)),
                )
                .await;
                return;
            }
        }
        if meta.eof {
            let _ = w_half.shutdown().await;
        }

        // Fast initial response harvest so quick HTTP/TCP replies ship back in the SAME sync cycle!
        let quiet_window = Duration::from_millis(self.cfg.mail.proxy_initial_wait_ms.max(100));
        let max_harvest_wall = Duration::from_secs(8);
        let harvest_start = Instant::now();
        let max_frag = self.cfg.mail.effective_max_fragment_bytes();

        let mut harvested = Vec::new();
        let mut hit_eof = false;
        let mut read_err: Option<String> = None;
        let mut tmp = vec![0u8; 64 * 1024];

        while harvest_start.elapsed() < max_harvest_wall {
            let wait = if harvested.is_empty() {
                // Give target service up to max(quiet_window, 1500ms) for first response byte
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
                    // Quiet window elapsed; flush whatever we collected so far
                    break;
                }
            }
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
            self.enqueue_exit_close(&src_node, &meta.stream_id, Some(err_msg))
                .await;
            return;
        }

        if hit_eof {
            debug!(
                stream_id = %meta.stream_id,
                response_bytes = harvested.len(),
                "Outbound target TCP request completed with EOF in single sync cycle"
            );
            return;
        }

        // Target TCP connection remains open -> register stateful ExitProxyStream & background tasks
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<DirectWriteCmd>();
        {
            let mut inner = self.inner.lock().await;
            inner.exit_streams.insert(
                meta.stream_id.clone(),
                ExitProxyStream {
                    tx: cmd_tx,
                    expected_in_seq: 1,
                    reorder_buf: BTreeMap::new(),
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
        let idle_timeout = Duration::from_secs(self.cfg.mail.proxy_session_idle_secs);

        tokio::spawn(async move {
            let mut seq = next_target_seq;
            let mut buf = vec![0u8; 64 * 1024];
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
                        router_clone
                            .enqueue_exit_close(
                                &src_node,
                                &stream_id_bg,
                                Some(format!("Target read error: {}", e)),
                            )
                            .await;
                        break;
                    }
                    Err(_) => {
                        router_clone
                            .enqueue_exit_close(
                                &src_node,
                                &stream_id_bg,
                                Some("Exit proxy TCP session idle timeout".to_string()),
                            )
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
        start_seq + (count as u64)
    }

    async fn enqueue_exit_close(
        &self,
        dst_peer_node: &str,
        stream_id: &str,
        error: Option<String>,
    ) {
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

    /// Coalesces outbound proxy frames & piggybacked ACKs into binary `MailBundle`s (`<= 45 MiB`).
    pub async fn prepare_outbound_bundles(&self) -> Vec<(MailBundle, Vec<String>, bool)> {
        let mut inner = self.inner.lock().await;
        let mut ready: Vec<(MailBundle, Vec<String>, bool)> = Vec::new();

        // 1. Check ARQ timeouts on in-flight bundles
        let ack_timeout = Duration::from_secs(self.cfg.mail.ack_timeout_secs);
        let max_retries = self.cfg.mail.max_retries;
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
                    ));
                }
            }
        }

        for bid in expired_bundle_ids {
            if let Some(failed) = inner.in_flight_bundles.remove(&bid) {
                warn!(
                    bundle_id = %bid,
                    dst_node = %failed.bundle.manifest.dst_node,
                    "Max retries exhausted for MailBundle; closing affected proxy streams"
                );
                for sid in &failed.tracked_streams {
                    if let Some(entry_st) = inner.entry_streams.remove(sid) {
                        let _ = entry_st.tx.send(ServerWsFrame::ProxyClose {
                            stream_id: sid.clone(),
                            error: Some(format!(
                                "Peer server '{}' did not acknowledge draft after {} retries",
                                failed.bundle.manifest.dst_node, max_retries
                            )),
                        });
                    }
                }
            }
        }

        // 2. Coalesce new outbound proxy frames + piggybacked ACKs into <= 45 MiB binary attachments
        let max_attachment_bytes = self.cfg.mail.max_attachment_bytes;
        let local_node = self.cfg.node.node_id.clone();
        let ttl_secs = self.cfg.mail.draft_ttl_secs;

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
                ready.push((bundle, tracked_streams, false));
            }
        }

        ready
    }

    pub async fn mark_bundle_appended(
        &self,
        bundle: MailBundle,
        tracked_streams: Vec<String>,
        is_retransmit: bool,
    ) {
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
    let addrs: Vec<SocketAddr> = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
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
