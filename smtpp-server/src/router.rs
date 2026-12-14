use crate::config::{RouteEntry, ServerConfig};
use crate::protocol::{
    now_ms, BundleAck, DataFrame, DeliveryStatus, DestinationInfo, InternalFrame, MailBundle,
    ReceiptFrame, ServerWsFrame, PROTOCOL_VERSION,
};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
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

    /// Inserts `id` and returns `true` if it was newly inserted (`false` if duplicate).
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
    payload_b64: String,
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
    frames: VecDeque<InternalFrame>,
    frame_msg_ids: HashSet<String>,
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
    /// Unacknowledged deliveries per local codename (persisted across WS reconnects until DELIVER_ACK)
    delivery_queues: HashMap<String, VecDeque<PendingLocalDelivery>>,
    /// Tracks local senders so async STATUS transitions can be pushed back to originating WS client
    tracked_origins: HashMap<String, TrackedOriginMessage>,
    /// Coalescing outbox per peer server node
    peer_outboxes: HashMap<String, PeerOutbox>,
    /// Unacknowledged bundles awaiting piggybacked BundleAck from remote node
    in_flight_bundles: HashMap<String, InFlightBundle>,
    /// Partial multi-fragment message buffers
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

    /// Validates client IP and requested codename against the static routing table.
    /// If `claimed_codename` is `None`, attempts automatic resolution when `peer_ip`
    /// uniquely maps to a single local route on this server node.
    pub fn authenticate_route(
        &self,
        peer_ip: IpAddr,
        claimed_codename: Option<&str>,
    ) -> Result<String> {
        let local_node = &self.cfg.node.node_id;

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
            if normalize_ip(route.client_ip) != normalize_ip(peer_ip) {
                bail!(
                    "source IP {} is not authorized for codename '{}' (expected {})",
                    peer_ip,
                    code,
                    route.client_ip
                );
            }
            Ok(route.codename.clone())
        } else {
            let matches: Vec<&RouteEntry> = self
                .routes
                .values()
                .filter(|r| {
                    &r.owner_node == local_node && normalize_ip(r.client_ip) == normalize_ip(peer_ip)
                })
                .collect();

            match matches.len() {
                0 => bail!("no local codename bound to source IP {}", peer_ip),
                1 => Ok(matches[0].codename.clone()),
                _ => bail!(
                    "multiple local codenames share source IP {}; please specify 'codename' in AUTH",
                    peer_ip
                ),
            }
        }
    }

    /// Lists logical destination codenames (never exposing underlying IP addresses).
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

    /// Registers an authenticated WebSocket session and returns `(session_id, pending_offline_count)`.
    /// Also flushes any queued offline deliveries immediately to `tx`.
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
                payload_b64: item.payload_b64.clone(),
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

    /// Handles an outbound `SEND` frame from a locally authenticated WebSocket client.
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

        let local_node = &self.cfg.node.node_id;

        // Same-server local route shortcut
        if &dst_route.owner_node == local_node {
            let mut inner = self.inner.lock().await;
            inner.tracked_origins.insert(
                msg_id.clone(),
                TrackedOriginMessage {
                    src_codename: src_codename.to_string(),
                    client_req_id: client_req_id.clone(),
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
                    payload_b64,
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

        // Cross-node route via shared IMAP Drafts folder: fragment if large & queue for coalescing
        let max_frag = self.cfg.mail.max_fragment_bytes.max(1024);
        let chunks: Vec<&[u8]> = if raw_payload.is_empty() {
            vec![&[]]
        } else {
            raw_payload.chunks(max_frag).collect()
        };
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
        outbox.frame_msg_ids.insert(msg_id.clone());

        for (idx, slice) in chunks.into_iter().enumerate() {
            outbox.frames.push_back(InternalFrame::Data(DataFrame {
                msg_id: msg_id.clone(),
                src_codename: src_codename.to_string(),
                dst_codename: dst_codename.to_string(),
                frag_idx: idx as u32,
                frag_total,
                content_type: content_type.clone(),
                payload_b64: BASE64_STD.encode(slice),
                sent_at_ms,
            }));
        }

        info!(
            msg_id = %msg_id,
            src = src_codename,
            dst = dst_codename,
            dst_node = %dst_route.owner_node,
            bytes = raw_payload.len(),
            fragments = frag_total,
            "Message accepted into outbound Draft coalescing queue"
        );

        Self::notify_origin_locked(
            &inner,
            &msg_id,
            DeliveryStatus::Queued,
            format!(
                "Queued for peer node '{}' ({} fragment(s), next sync cycle <= {}s)",
                dst_route.owner_node, frag_total, self.cfg.mail.poll_interval_secs
            ),
        );
    }

    /// Processes `DELIVER_ACK` from a receiving WebSocket client, removing the message from
    /// its offline/pending buffer and emitting an end-to-end `DELIVERED` receipt.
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
            // Queue piggybacked end-to-end receipt back to originating peer node
            let outbox = inner
                .peer_outboxes
                .entry(delivered_item.src_node.clone())
                .or_default();
            outbox.frames.push_back(InternalFrame::Receipt(ReceiptFrame {
                msg_id: delivered_item.msg_id,
                src_codename: delivered_item.src_codename,
                dst_codename: dst_codename.to_string(),
                status: DeliveryStatus::Delivered,
                detail: format!("Delivered and acknowledged by '{}'", dst_codename),
                ts_ms: now_ms(),
            }));
        }
    }

    /// Ingests a decrypted `MailBundle` fetched from the shared Drafts folder.
    pub async fn ingest_incoming_bundle(&self, bundle: MailBundle) -> Result<()> {
        if bundle.dst_node != self.cfg.node.node_id {
            bail!(
                "bundle destination mismatch: expected '{}', got '{}'",
                self.cfg.node.node_id,
                bundle.dst_node
            );
        }

        let mut inner = self.inner.lock().await;

        // Always enqueue piggybacked BundleAck back to sender (even if duplicate, in case prior ACK was lost)
        inner
            .peer_outboxes
            .entry(bundle.src_node.clone())
            .or_default()
            .acks
            .push(BundleAck {
                bundle_id: bundle.bundle_id.clone(),
            });

        // Process piggybacked ACKs for our previously sent bundles
        for ack in &bundle.acks {
            if let Some(inflight) = inner.in_flight_bundles.remove(&ack.bundle_id) {
                info!(
                    bundle_id = %ack.bundle_id,
                    peer = %bundle.src_node,
                    "Received piggybacked BundleAck from peer server"
                );
                for mid in &inflight.data_msg_ids {
                    Self::notify_origin_locked(
                        &inner,
                        mid,
                        DeliveryStatus::PeerAcked,
                        format!("Remote server '{}' fetched and acknowledged draft", bundle.src_node),
                    );
                }
            }
        }

        // Bundle-level idempotency check
        if !inner.seen_bundles.insert(bundle.bundle_id.clone()) {
            debug!(
                bundle_id = %bundle.bundle_id,
                "Duplicate MailBundle ignored (piggybacked ACK re-queued)"
            );
            return Ok(());
        }

        info!(
            bundle_id = %bundle.bundle_id,
            src_node = %bundle.src_node,
            frames = bundle.frames.len(),
            acks = bundle.acks.len(),
            "Ingesting decrypted MailBundle from Drafts"
        );

        for frame in bundle.frames {
            match frame {
                InternalFrame::Data(df) => {
                    self.ingest_data_frame_locked(&mut inner, &bundle.src_node, df)?;
                }
                InternalFrame::Receipt(rf) => {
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
        df: DataFrame,
    ) -> Result<()> {
        let Some(route) = self.routes.get(&df.dst_codename) else {
            warn!(
                msg_id = %df.msg_id,
                dst = %df.dst_codename,
                "Dropping incoming DATA frame for unknown codename"
            );
            return Ok(());
        };
        if route.owner_node != self.cfg.node.node_id {
            warn!(
                msg_id = %df.msg_id,
                dst = %df.dst_codename,
                owner = %route.owner_node,
                "Dropping incoming DATA frame not owned by local server"
            );
            return Ok(());
        }

        if df.frag_total == 0 || df.frag_idx >= df.frag_total {
            warn!(msg_id = %df.msg_id, "Invalid fragment indices in DATA frame");
            return Ok(());
        }

        // Fast path: single-fragment message
        if df.frag_total == 1 {
            if !inner.seen_messages.insert(df.msg_id.clone()) {
                return Ok(());
            }
            let online = Self::enqueue_local_delivery_locked(
                &self.cfg,
                inner,
                PendingLocalDelivery {
                    msg_id: df.msg_id.clone(),
                    src_codename: df.src_codename.clone(),
                    src_node: src_node.to_string(),
                    dst_codename: df.dst_codename.clone(),
                    content_type: df.content_type,
                    payload_b64: df.payload_b64,
                    sent_at_ms: df.sent_at_ms,
                },
            );
            if !online {
                inner
                    .peer_outboxes
                    .entry(src_node.to_string())
                    .or_default()
                    .frames
                    .push_back(InternalFrame::Receipt(ReceiptFrame {
                        msg_id: df.msg_id,
                        src_codename: df.src_codename,
                        dst_codename: df.dst_codename,
                        status: DeliveryStatus::QueuedOffline,
                        detail: "Target client offline; stored in remote offline queue".to_string(),
                        ts_ms: now_ms(),
                    }));
            }
            return Ok(());
        }

        // Multi-fragment reassembly path
        let chunk_bytes = BASE64_STD
            .decode(df.payload_b64.trim())
            .context("invalid Base64 in incoming fragment")?;

        let entry = inner
            .reassembly_pool
            .entry(df.msg_id.clone())
            .or_insert_with(|| ReassemblyEntry {
                src_codename: df.src_codename.clone(),
                src_node: src_node.to_string(),
                dst_codename: df.dst_codename.clone(),
                content_type: df.content_type.clone(),
                sent_at_ms: df.sent_at_ms,
                frag_total: df.frag_total,
                chunks: BTreeMap::new(),
                first_seen: Instant::now(),
            });

        if entry.frag_total != df.frag_total {
            warn!(msg_id = %df.msg_id, "Mismatched frag_total across fragments; dropping");
            inner.reassembly_pool.remove(&df.msg_id);
            return Ok(());
        }

        entry.chunks.insert(df.frag_idx, chunk_bytes);

        if entry.chunks.len() == entry.frag_total as usize {
            let completed = inner.reassembly_pool.remove(&df.msg_id).unwrap();
            if !inner.seen_messages.insert(df.msg_id.clone()) {
                return Ok(());
            }
            let total_len: usize = completed.chunks.values().map(|v| v.len()).sum();
            let mut full_bytes = Vec::with_capacity(total_len);
            for (_, part) in completed.chunks {
                full_bytes.extend_from_slice(&part);
            }

            info!(
                msg_id = %df.msg_id,
                fragments = completed.frag_total,
                total_bytes = full_bytes.len(),
                "Reassembled multi-fragment message"
            );

            let _ = Self::enqueue_local_delivery_locked(
                &self.cfg,
                inner,
                PendingLocalDelivery {
                    msg_id: df.msg_id,
                    src_codename: completed.src_codename,
                    src_node: completed.src_node,
                    dst_codename: completed.dst_codename,
                    content_type: completed.content_type,
                    payload_b64: BASE64_STD.encode(&full_bytes),
                    sent_at_ms: completed.sent_at_ms,
                },
            );
        }

        Ok(())
    }

    /// Drains pending outbound frames & piggybacked ACKs into coalesced `MailBundle`s
    /// respecting `max_bundle_bytes`, plus collects timed-out bundles needing retransmission.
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
                        dst_node = %inflight.bundle.dst_node,
                        attempt = inflight.retries,
                        "Bundle ACK timeout; scheduling retransmission to Drafts"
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
                    dst_node = %failed.bundle.dst_node,
                    "Max retries exhausted for MailBundle; marking messages FAILED"
                );
                for mid in &failed.data_msg_ids {
                    Self::notify_origin_locked(
                        &inner,
                        mid,
                        DeliveryStatus::Failed,
                        format!(
                            "Peer node '{}' did not acknowledge draft after {} retries",
                            failed.bundle.dst_node, max_retries
                        ),
                    );
                    inner.tracked_origins.remove(mid);
                }
            }
        }

        // 3. Coalesce new outbound frames + piggybacked ACKs per peer node
        let max_bundle_bytes = self.cfg.mail.max_bundle_bytes;
        let local_node = self.cfg.node.node_id.clone();
        let ttl_secs = self.cfg.mail.draft_ttl_secs;

        for (peer_node, outbox) in inner.peer_outboxes.iter_mut() {
            while !outbox.acks.is_empty() || !outbox.frames.is_empty() {
                let acks = std::mem::take(&mut outbox.acks);
                let mut frames = Vec::new();
                let mut approx_bytes = 256usize + acks.len() * 64;
                let mut msg_ids_in_bundle = HashSet::new();

                while let Some(front) = outbox.frames.front() {
                    let est = serde_json::to_vec(front).map(|v| v.len()).unwrap_or(512);
                    if !frames.is_empty() && approx_bytes + est > max_bundle_bytes {
                        break;
                    }
                    let frame = outbox.frames.pop_front().unwrap();
                    if let InternalFrame::Data(ref df) = frame {
                        msg_ids_in_bundle.insert(df.msg_id.clone());
                    }
                    approx_bytes += est;
                    frames.push(frame);
                }

                let bundle_id = Uuid::new_v4().to_string();
                let bundle = MailBundle {
                    v: PROTOCOL_VERSION,
                    bundle_id,
                    src_node: local_node.clone(),
                    dst_node: peer_node.clone(),
                    created_at_ms: now_ms(),
                    ttl_secs,
                    acks,
                    frames,
                };
                let data_msg_ids: Vec<String> = msg_ids_in_bundle.into_iter().collect();
                ready.push((bundle, data_msg_ids, false));
            }
            outbox.frame_msg_ids.clear();
        }

        ready
    }

    /// Records a newly appended bundle into the ARQ in-flight tracker (if it carries frames)
    /// and notifies local senders that their message reached the shared Drafts folder.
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
                        "Encrypted bundle '{}' written to IMAP Drafts for '{}'",
                        bundle.bundle_id, bundle.dst_node
                    ),
                );
            }
            // Only track in-flight ARQ for bundles containing DATA or RECEIPT frames
            // (pure ACK-only bundles must not trigger infinite ACK-of-ACK loops!)
            if !bundle.frames.is_empty() {
                inner.in_flight_bundles.insert(
                    bundle.bundle_id.clone(),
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

    /// Re-queues a bundle's frames & ACKs back into the peer outbox if `append_draft` failed transiently.
    pub async fn requeue_failed_append(&self, bundle: MailBundle, is_retransmit: bool) {
        if is_retransmit {
            return;
        }
        let mut inner = self.inner.lock().await;
        let outbox = inner.peer_outboxes.entry(bundle.dst_node).or_default();
        outbox.acks.extend(bundle.acks);
        for frame in bundle.frames.into_iter().rev() {
            outbox.frames.push_front(frame);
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
                payload_b64: item.payload_b64,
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

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else if v6.is_loopback() {
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(v6)
            }
        }
        other => other,
    }
}
