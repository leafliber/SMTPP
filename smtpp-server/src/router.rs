use crate::config::{RouteEntry, ServerConfig};
use crate::crypto::WIRE_FIXED_OVERHEAD;
use crate::protocol::{
    now_ms, BundleAck, BundleManifest, DataFrameMeta, DeliveryStatus, DestinationInfo, MailBundle,
    ManifestFrame, QueuedInternalFrame, ReceiptFrame, ServerWsFrame, IMBP_PROTOCOL_VERSION,
};
use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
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
struct LiveSession {
    session_id: u64,
    tx: WsOutboundTx,
}

#[derive(Debug, Clone)]
struct PendingLocalDelivery {
    msg_id: String,
    src_codename: String,
    src_node: String,
    dst_codename: String,
    content_type: String,
    /// Stored as raw binary bytes in memory; Base64-encoded only on WS dispatch
    payload: Vec<u8>,
    sent_at_ms: u64,
}

#[derive(Debug, Clone)]
struct TrackedOriginMessage {
    src_codename: String,
    client_req_id: Option<String>,
    dst_codename: String,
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
    pub data_msg_ids: Vec<String>,
}

struct ReassemblyEntry {
    src_codename: String,
    src_node: String,
    dst_codename: String,
    content_type: String,
    sent_at_ms: u64,
    frag_total: u32,
    chunks: BTreeMap<u32, Vec<u8>>,
    first_seen: Instant,
}

struct RouterInner {
    next_session_id: u64,
    sessions: HashMap<String, LiveSession>,
    delivery_queues: HashMap<String, VecDeque<PendingLocalDelivery>>,
    tracked_origins: HashMap<String, TrackedOriginMessage>,
    peer_outboxes: HashMap<String, PeerOutbox>,
    in_flight_bundles: HashMap<String, InFlightBundle>,
    reassembly_pool: HashMap<String, ReassemblyEntry>,
    seen_bundles: BoundedDedupSet,
    seen_messages: BoundedDedupSet,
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
                delivery_queues: HashMap::new(),
                tracked_origins: HashMap::new(),
                peer_outboxes,
                in_flight_bundles: HashMap::new(),
                reassembly_pool: HashMap::new(),
                seen_bundles: BoundedDedupSet::new(dedup_cap),
                seen_messages: BoundedDedupSet::new(dedup_cap),
            }),
        }
    }

    pub fn config(&self) -> &ServerConfig {
        &self.cfg
    }

    /// Fast pre-handshake TCP firewall check: returns `true` only if `(peer_ip, peer_port)`
    /// satisfies at least one local route owned by this server node.
    pub fn is_peer_endpoint_permitted(
        &self,
        peer_addr: SocketAddr,
        server_local_ip: IpAddr,
    ) -> bool {
        let local_node = &self.cfg.node.node_id;
        self.routes
            .values()
            .any(|r| &r.owner_node == local_node && r.matches_endpoint(peer_addr, server_local_ip))
    }

    pub fn authenticate_route(
        &self,
        peer_addr: SocketAddr,
        server_local_ip: IpAddr,
        claimed_codename: Option<&str>,
    ) -> Result<String> {
        let local_node = &self.cfg.node.node_id;
        let peer_ip = peer_addr.ip();
        let peer_port = peer_addr.port();

        if let Some(code) = claimed_codename.map(str::trim).filter(|s| !s.is_empty()) {
            let route = self
                .routes
                .get(code)
                .ok_or_else(|| anyhow!("unknown codename '{}'", code))?;

            if &route.owner_node != local_node {
                bail!(
                    "codename '{}' belongs to remote node '{}', cannot bind locally",
                    code,
                    route.owner_node
                );
            }
            if !route.matches_ip(peer_ip, server_local_ip) {
                bail!(
                    "source IP {} is not authorized for codename '{}' (expected {})",
                    peer_ip,
                    code,
                    route.client_ip
                );
            }
            if !route.matches_port(peer_port) {
                bail!(
                    "source port {} is not in allowed ports {:?} for codename '{}'",
                    peer_port,
                    route.ports.as_deref().unwrap_or(&[]),
                    code
                );
            }
            Ok(route.codename.clone())
        } else {
            let matches: Vec<&RouteEntry> = self
                .routes
                .values()
                .filter(|r| {
                    &r.owner_node == local_node && r.matches_endpoint(peer_addr, server_local_ip)
                })
                .collect();

            match matches.len() {
                0 => bail!(
                    "no local codename authorizes source endpoint {}:{}",
                    peer_ip,
                    peer_port
                ),
                1 => Ok(matches[0].codename.clone()),
                _ => bail!(
                    "multiple local codenames match endpoint {}:{}; please specify 'codename' in AUTH",
                    peer_ip,
                    peer_port
                ),
            }
        }
    }

    pub fn list_destinations_for(&self, caller_codename: &str) -> Vec<DestinationInfo> {
        let local_node = &self.cfg.node.node_id;
        let mut list: Vec<DestinationInfo> = self
            .routes
            .values()
            .filter(|r| r.codename != caller_codename)
            .map(|r| DestinationInfo {
                codename: r.codename.clone(),
                local: &r.owner_node == local_node,
                description: r.description.clone(),
            })
            .collect();
        list.sort_by(|a, b| a.codename.cmp(&b.codename));
        list
    }

    pub async fn register_session(&self, codename: &str, tx: WsOutboundTx) -> (u64, usize) {
        let mut inner = self.inner.lock().await;
        let session_id = inner.next_session_id;
        inner.next_session_id += 1;

        inner.sessions.insert(
            codename.to_string(),
            LiveSession {
                session_id,
                tx: tx.clone(),
            },
        );

        let queue = inner
            .delivery_queues
            .entry(codename.to_string())
            .or_default();
        let pending_count = queue.len();

        let now = now_ms();
        for item in queue.iter() {
            let _ = tx.send(ServerWsFrame::Deliver {
                msg_id: item.msg_id.clone(),
                src_codename: item.src_codename.clone(),
                dst_codename: item.dst_codename.clone(),
                content_type: item.content_type.clone(),
                payload_b64: BASE64_STD.encode(&item.payload),
                sent_at_ms: item.sent_at_ms,
                delivered_at_ms: now,
            });
        }

        info!(
            codename,
            session_id,
            pending_offline_count = pending_count,
            "Client WebSocket session registered"
        );
        (session_id, pending_count)
    }

    pub async fn unregister_session(&self, codename: &str, session_id: u64) {
        let mut inner = self.inner.lock().await;
        if let Some(existing) = inner.sessions.get(codename) {
            if existing.session_id == session_id {
                inner.sessions.remove(codename);
                info!(codename, session_id, "Client WebSocket session disconnected");
            }
        }
    }

    pub async fn handle_client_send(
        &self,
        src_codename: &str,
        client_req_id: Option<String>,
        dst_codename: &str,
        content_type: String,
        payload_b64: String,
    ) {
        let msg_id = Uuid::new_v4().to_string();
        let sent_at_ms = now_ms();

        let Some(dst_route) = self.routes.get(dst_codename).cloned() else {
            self.push_status_to_local(
                src_codename,
                ServerWsFrame::Status {
                    msg_id,
                    client_req_id,
                    dst_codename: dst_codename.to_string(),
                    status: DeliveryStatus::Failed,
                    detail: format!("Unknown destination codename '{}'", dst_codename),
                    ts_ms: sent_at_ms,
                },
            )
            .await;
            return;
        };

        let raw_payload = match BASE64_STD.decode(payload_b64.trim()) {
            Ok(bytes) => bytes,
            Err(e) => {
                self.push_status_to_local(
                    src_codename,
                    ServerWsFrame::Status {
                        msg_id,
                        client_req_id,
                        dst_codename: dst_codename.to_string(),
                        status: DeliveryStatus::Failed,
                        detail: format!("Invalid Base64 payload: {}", e),
                        ts_ms: sent_at_ms,
                    },
                )
                .await;
                return;
            }
        };
        drop(payload_b64);

        let local_node = &self.cfg.node.node_id;

        if &dst_route.owner_node == local_node {
            let mut inner = self.inner.lock().await;
            inner.tracked_origins.insert(
                msg_id.clone(),
                TrackedOriginMessage {
                    src_codename: src_codename.to_string(),
                    client_req_id,
                    dst_codename: dst_codename.to_string(),
                },
            );
            let online = Self::enqueue_local_delivery_locked(
                &self.cfg,
                &mut inner,
                PendingLocalDelivery {
                    msg_id: msg_id.clone(),
                    src_codename: src_codename.to_string(),
                    src_node: local_node.clone(),
                    dst_codename: dst_codename.to_string(),
                    content_type,
                    payload: raw_payload,
                    sent_at_ms,
                },
            );
            let (status, detail) = if online {
                (
                    DeliveryStatus::Queued,
                    "Dispatched to local WebSocket client; awaiting DELIVER_ACK".to_string(),
                )
            } else {
                (
                    DeliveryStatus::QueuedOffline,
                    "Target local client offline; buffered in local offline queue".to_string(),
                )
            };
            Self::notify_origin_locked(&inner, &msg_id, status, detail);
            return;
        }

        // Cross-node route via shared IMAP Drafts MIME attachments:
        // Only split into fragments when payload exceeds `effective_max_fragment_bytes` (~44 MiB)
        let max_frag = self.cfg.mail.effective_max_fragment_bytes();
        let total_bytes = raw_payload.len();
        let chunks: Vec<Vec<u8>> = if raw_payload.is_empty() {
            vec![Vec::new()]
        } else {
            raw_payload.chunks(max_frag).map(|s| s.to_vec()).collect()
        };
        drop(raw_payload);
        let frag_total = chunks.len() as u32;

        let mut inner = self.inner.lock().await;
        inner.tracked_origins.insert(
            msg_id.clone(),
            TrackedOriginMessage {
                src_codename: src_codename.to_string(),
                client_req_id,
                dst_codename: dst_codename.to_string(),
            },
        );

        let outbox = inner
            .peer_outboxes
            .entry(dst_route.owner_node.clone())
            .or_default();

        for (idx, chunk) in chunks.into_iter().enumerate() {
            outbox.frames.push_back(QueuedInternalFrame::Data {
                msg_id: msg_id.clone(),
                src_codename: src_codename.to_string(),
                dst_codename: dst_codename.to_string(),
                frag_idx: idx as u32,
                frag_total,
                content_type: content_type.clone(),
                payload: chunk,
                sent_at_ms,
            });
        }

        info!(
            msg_id = %msg_id,
            src = src_codename,
            dst = dst_codename,
            dst_node = %dst_route.owner_node,
            bytes = total_bytes,
            fragments = frag_total,
            "Payload accepted into outbound MIME attachment coalescing queue"
        );

        Self::notify_origin_locked(
            &inner,
            &msg_id,
            DeliveryStatus::Queued,
            format!(
                "Queued for peer node '{}' ({} bytes in {} attachment fragment(s), next sync <= {}s)",
                dst_route.owner_node, total_bytes, frag_total, self.cfg.mail.poll_interval_secs
            ),
        );
    }

    pub async fn handle_client_deliver_ack(&self, dst_codename: &str, msg_id: &str) {
        let mut inner = self.inner.lock().await;
        let Some(queue) = inner.delivery_queues.get_mut(dst_codename) else {
            return;
        };

        let Some(pos) = queue.iter().position(|m| m.msg_id == msg_id) else {
            return;
        };
        let delivered_item = queue.remove(pos).unwrap();

        info!(
            msg_id,
            src = %delivered_item.src_codename,
            dst = dst_codename,
            "Client acknowledged message delivery (DELIVER_ACK)"
        );

        if delivered_item.src_node == self.cfg.node.node_id {
            Self::notify_origin_locked(
                &inner,
                msg_id,
                DeliveryStatus::Delivered,
                format!("Delivered and acknowledged by '{}'", dst_codename),
            );
            inner.tracked_origins.remove(msg_id);
        } else {
            let outbox = inner
                .peer_outboxes
                .entry(delivered_item.src_node.clone())
                .or_default();
            outbox
                .frames
                .push_back(QueuedInternalFrame::Receipt(ReceiptFrame {
                    msg_id: delivered_item.msg_id,
                    src_codename: delivered_item.src_codename,
                    dst_codename: dst_codename.to_string(),
                    status: DeliveryStatus::Delivered,
                    detail: format!("Delivered and acknowledged by '{}'", dst_codename),
                    ts_ms: now_ms(),
                }));
        }
    }

    /// Ingests a decrypted `MailBundle` (`BundleManifest` + `raw_payload_blob`) from a Draft attachment.
    pub async fn ingest_incoming_bundle(&self, bundle: MailBundle) -> Result<()> {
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

        let mut inner = self.inner.lock().await;

        inner
            .peer_outboxes
            .entry(manifest.src_node.clone())
            .or_default()
            .acks
            .push(BundleAck {
                bundle_id: manifest.bundle_id.clone(),
            });

        for ack in &manifest.acks {
            if let Some(inflight) = inner.in_flight_bundles.remove(&ack.bundle_id) {
                info!(
                    bundle_id = %ack.bundle_id,
                    peer = %manifest.src_node,
                    "Received piggybacked BundleAck from peer server"
                );
                for mid in &inflight.data_msg_ids {
                    Self::notify_origin_locked(
                        &inner,
                        mid,
                        DeliveryStatus::PeerAcked,
                        format!(
                            "Remote server '{}' fetched and acknowledged attachment draft",
                            manifest.src_node
                        ),
                    );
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
            acks = manifest.acks.len(),
            "Ingesting decrypted MIME attachment MailBundle"
        );

        for frame in manifest.frames {
            match frame {
                ManifestFrame::Data(meta) => {
                    let slice = &raw_payload_blob
                        [meta.payload_offset..meta.payload_offset + meta.payload_len];
                    self.ingest_data_frame_locked(&mut inner, &manifest.src_node, meta, slice)?;
                }
                ManifestFrame::Receipt(rf) => {
                    Self::notify_origin_locked(&inner, &rf.msg_id, rf.status, rf.detail);
                    if rf.status == DeliveryStatus::Delivered || rf.status == DeliveryStatus::Failed
                    {
                        inner.tracked_origins.remove(&rf.msg_id);
                    }
                }
            }
        }

        Ok(())
    }

    fn ingest_data_frame_locked(
        &self,
        inner: &mut RouterInner,
        src_node: &str,
        meta: DataFrameMeta,
        chunk_bytes: &[u8],
    ) -> Result<()> {
        let Some(route) = self.routes.get(&meta.dst_codename) else {
            warn!(
                msg_id = %meta.msg_id,
                dst = %meta.dst_codename,
                "Dropping incoming DATA frame for unknown codename"
            );
            return Ok(());
        };
        if route.owner_node != self.cfg.node.node_id {
            warn!(
                msg_id = %meta.msg_id,
                dst = %meta.dst_codename,
                owner = %route.owner_node,
                "Dropping incoming DATA frame not owned by local server"
            );
            return Ok(());
        }

        if meta.frag_total == 0 || meta.frag_idx >= meta.frag_total {
            warn!(msg_id = %meta.msg_id, "Invalid fragment indices in DATA frame");
            return Ok(());
        }

        // Fast path: unfragmented message/file (up to ~44 MiB)
        if meta.frag_total == 1 {
            if !inner.seen_messages.insert(meta.msg_id.clone()) {
                return Ok(());
            }
            let online = Self::enqueue_local_delivery_locked(
                &self.cfg,
                inner,
                PendingLocalDelivery {
                    msg_id: meta.msg_id.clone(),
                    src_codename: meta.src_codename.clone(),
                    src_node: src_node.to_string(),
                    dst_codename: meta.dst_codename.clone(),
                    content_type: meta.content_type,
                    payload: chunk_bytes.to_vec(),
                    sent_at_ms: meta.sent_at_ms,
                },
            );
            if !online {
                inner
                    .peer_outboxes
                    .entry(src_node.to_string())
                    .or_default()
                    .frames
                    .push_back(QueuedInternalFrame::Receipt(ReceiptFrame {
                        msg_id: meta.msg_id,
                        src_codename: meta.src_codename,
                        dst_codename: meta.dst_codename,
                        status: DeliveryStatus::QueuedOffline,
                        detail: "Target client offline; stored in remote offline queue".to_string(),
                        ts_ms: now_ms(),
                    }));
            }
            return Ok(());
        }

        // Multi-attachment large file (>44 MiB) reassembly path
        let entry = inner
            .reassembly_pool
            .entry(meta.msg_id.clone())
            .or_insert_with(|| ReassemblyEntry {
                src_codename: meta.src_codename.clone(),
                src_node: src_node.to_string(),
                dst_codename: meta.dst_codename.clone(),
                content_type: meta.content_type.clone(),
                sent_at_ms: meta.sent_at_ms,
                frag_total: meta.frag_total,
                chunks: BTreeMap::new(),
                first_seen: Instant::now(),
            });

        if entry.frag_total != meta.frag_total {
            warn!(msg_id = %meta.msg_id, "Mismatched frag_total across fragments; dropping");
            inner.reassembly_pool.remove(&meta.msg_id);
            return Ok(());
        }

        entry.chunks.insert(meta.frag_idx, chunk_bytes.to_vec());

        if entry.chunks.len() == entry.frag_total as usize {
            let completed = inner.reassembly_pool.remove(&meta.msg_id).unwrap();
            if !inner.seen_messages.insert(meta.msg_id.clone()) {
                return Ok(());
            }
            let total_len: usize = completed.chunks.values().map(|v| v.len()).sum();
            let mut full_bytes = Vec::with_capacity(total_len);
            for (_, part) in completed.chunks {
                full_bytes.extend_from_slice(&part);
            }

            info!(
                msg_id = %meta.msg_id,
                fragments = completed.frag_total,
                total_bytes = full_bytes.len(),
                "Reassembled multi-attachment large file/message"
            );

            let online = Self::enqueue_local_delivery_locked(
                &self.cfg,
                inner,
                PendingLocalDelivery {
                    msg_id: meta.msg_id.clone(),
                    src_codename: completed.src_codename.clone(),
                    src_node: completed.src_node.clone(),
                    dst_codename: completed.dst_codename.clone(),
                    content_type: completed.content_type,
                    payload: full_bytes,
                    sent_at_ms: completed.sent_at_ms,
                },
            );
            if !online {
                inner
                    .peer_outboxes
                    .entry(completed.src_node)
                    .or_default()
                    .frames
                    .push_back(QueuedInternalFrame::Receipt(ReceiptFrame {
                        msg_id: meta.msg_id,
                        src_codename: completed.src_codename,
                        dst_codename: completed.dst_codename,
                        status: DeliveryStatus::QueuedOffline,
                        detail: "Target client offline; reassembled file buffered in offline queue"
                            .to_string(),
                        ts_ms: now_ms(),
                    }));
            }
        }

        Ok(())
    }

    /// Coalesces outbound frames & piggybacked ACKs into binary `MailBundle`s whose encrypted
    /// attachment wire size is guaranteed `<= max_attachment_bytes` (default 45 MiB).
    pub async fn prepare_outbound_bundles(&self) -> Vec<(MailBundle, Vec<String>, bool)> {
        let mut inner = self.inner.lock().await;
        let mut ready: Vec<(MailBundle, Vec<String>, bool)> = Vec::new();

        // 1. Clean up expired partial reassembly buffers
        let reassembly_ttl = Duration::from_secs(self.cfg.mail.reassembly_timeout_secs);
        inner.reassembly_pool.retain(|mid, entry| {
            let alive = entry.first_seen.elapsed() <= reassembly_ttl;
            if !alive {
                warn!(msg_id = %mid, "Discarding timed-out incomplete fragment buffer");
            }
            alive
        });

        // 2. Check ARQ timeouts on in-flight bundles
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
                        inflight.data_msg_ids.clone(),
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
                    "Max retries exhausted for MailBundle; marking messages FAILED"
                );
                for mid in &failed.data_msg_ids {
                    Self::notify_origin_locked(
                        &inner,
                        mid,
                        DeliveryStatus::Failed,
                        format!(
                            "Peer node '{}' did not acknowledge draft after {} retries",
                            failed.bundle.manifest.dst_node, max_retries
                        ),
                    );
                    inner.tracked_origins.remove(mid);
                }
            }
        }

        // 3. Coalesce new outbound frames + piggybacked ACKs into <= 45 MiB binary attachments
        let max_attachment_bytes = self.cfg.mail.max_attachment_bytes;
        let local_node = self.cfg.node.node_id.clone();
        let ttl_secs = self.cfg.mail.draft_ttl_secs;

        for (peer_node, outbox) in inner.peer_outboxes.iter_mut() {
            while !outbox.acks.is_empty() || !outbox.frames.is_empty() {
                let acks = std::mem::take(&mut outbox.acks);
                let mut manifest_frames = Vec::new();
                let mut raw_payload_blob = Vec::new();
                let mut msg_ids_in_bundle = HashSet::new();

                // Conservative upper bound of encrypted attachment wire bytes:
                // WIRE_FIXED_OVERHEAD (36) + base manifest JSON (~256) + 64 per ACK
                let mut estimated_wire_bytes = WIRE_FIXED_OVERHEAD + 256 + acks.len() * 64;

                while let Some(front) = outbox.frames.front() {
                    let item_cost = match front {
                        QueuedInternalFrame::Data {
                            content_type,
                            payload,
                            ..
                        } => 280 + content_type.len() + payload.len(),
                        QueuedInternalFrame::Receipt(rf) => 240 + rf.detail.len(),
                    };

                    if !manifest_frames.is_empty()
                        && estimated_wire_bytes + item_cost > max_attachment_bytes
                    {
                        break;
                    }

                    let item = outbox.frames.pop_front().unwrap();
                    estimated_wire_bytes += item_cost;

                    match item {
                        QueuedInternalFrame::Data {
                            msg_id,
                            src_codename,
                            dst_codename,
                            frag_idx,
                            frag_total,
                            content_type,
                            payload,
                            sent_at_ms,
                        } => {
                            let offset = raw_payload_blob.len();
                            let len = payload.len();
                            raw_payload_blob.extend_from_slice(&payload);
                            msg_ids_in_bundle.insert(msg_id.clone());
                            manifest_frames.push(ManifestFrame::Data(DataFrameMeta {
                                msg_id,
                                src_codename,
                                dst_codename,
                                frag_idx,
                                frag_total,
                                content_type,
                                payload_offset: offset,
                                payload_len: len,
                                sent_at_ms,
                            }));
                        }
                        QueuedInternalFrame::Receipt(rf) => {
                            manifest_frames.push(ManifestFrame::Receipt(rf));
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
                let data_msg_ids: Vec<String> = msg_ids_in_bundle.into_iter().collect();
                ready.push((bundle, data_msg_ids, false));
            }
        }

        ready
    }

    pub async fn mark_bundle_appended(
        &self,
        bundle: MailBundle,
        data_msg_ids: Vec<String>,
        is_retransmit: bool,
    ) {
        let mut inner = self.inner.lock().await;
        if !is_retransmit {
            for mid in &data_msg_ids {
                Self::notify_origin_locked(
                    &inner,
                    mid,
                    DeliveryStatus::Appended,
                    format!(
                        "Encrypted MIME attachment '{}' written to IMAP Drafts for '{}'",
                        bundle.manifest.bundle_id, bundle.manifest.dst_node
                    ),
                );
            }
            if !bundle.manifest.frames.is_empty() {
                inner.in_flight_bundles.insert(
                    bundle.manifest.bundle_id.clone(),
                    InFlightBundle {
                        bundle,
                        last_sent_at: Instant::now(),
                        retries: 0,
                        data_msg_ids,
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
                ManifestFrame::Data(meta) => {
                    let slice = raw_payload_blob
                        [meta.payload_offset..meta.payload_offset + meta.payload_len]
                        .to_vec();
                    outbox.frames.push_front(QueuedInternalFrame::Data {
                        msg_id: meta.msg_id,
                        src_codename: meta.src_codename,
                        dst_codename: meta.dst_codename,
                        frag_idx: meta.frag_idx,
                        frag_total: meta.frag_total,
                        content_type: meta.content_type,
                        payload: slice,
                        sent_at_ms: meta.sent_at_ms,
                    });
                }
                ManifestFrame::Receipt(rf) => {
                    outbox.frames.push_front(QueuedInternalFrame::Receipt(rf));
                }
            }
        }
    }

    fn enqueue_local_delivery_locked(
        cfg: &ServerConfig,
        inner: &mut RouterInner,
        item: PendingLocalDelivery,
    ) -> bool {
        let dst = item.dst_codename.clone();
        let queue = inner.delivery_queues.entry(dst.clone()).or_default();
        if queue.len() >= cfg.ws.offline_queue_limit {
            warn!(
                codename = %dst,
                limit = cfg.ws.offline_queue_limit,
                "Offline delivery queue full; evicting oldest unacknowledged message"
            );
            queue.pop_front();
        }
        queue.push_back(item.clone());

        if let Some(session) = inner.sessions.get(&dst) {
            let _ = session.tx.send(ServerWsFrame::Deliver {
                msg_id: item.msg_id,
                src_codename: item.src_codename,
                dst_codename: item.dst_codename,
                content_type: item.content_type,
                payload_b64: BASE64_STD.encode(&item.payload),
                sent_at_ms: item.sent_at_ms,
                delivered_at_ms: now_ms(),
            });
            true
        } else {
            false
        }
    }

    fn notify_origin_locked(
        inner: &RouterInner,
        msg_id: &str,
        status: DeliveryStatus,
        detail: String,
    ) {
        let Some(origin) = inner.tracked_origins.get(msg_id) else {
            return;
        };
        let Some(session) = inner.sessions.get(&origin.src_codename) else {
            return;
        };
        let _ = session.tx.send(ServerWsFrame::Status {
            msg_id: msg_id.to_string(),
            client_req_id: origin.client_req_id.clone(),
            dst_codename: origin.dst_codename.clone(),
            status,
            detail,
            ts_ms: now_ms(),
        });
    }

    async fn push_status_to_local(&self, codename: &str, frame: ServerWsFrame) {
        let inner = self.inner.lock().await;
        if let Some(session) = inner.sessions.get(codename) {
            let _ = session.tx.send(frame);
        }
    }
}
