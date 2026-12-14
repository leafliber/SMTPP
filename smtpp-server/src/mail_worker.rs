use crate::crypto::CryptoEngine;
use crate::protocol::now_ms;
use crate::router::RouterCore;
use crate::storage::DraftStorage;
use rand::Rng;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Notify};
use tracing::{debug, error, info, warn};

pub struct MailSyncWorker {
    router: Arc<RouterCore>,
    storage: Arc<dyn DraftStorage>,
    crypto: CryptoEngine,
    manual_sync: Arc<Notify>,
}

struct PollStats {
    scanned: u64,
    matched: u64,
    gc_deleted: u64,
}

impl MailSyncWorker {
    pub fn new(
        router: Arc<RouterCore>,
        storage: Arc<dyn DraftStorage>,
        crypto: CryptoEngine,
        manual_sync: Arc<Notify>,
    ) -> Self {
        Self {
            router,
            storage,
            crypto,
            manual_sync,
        }
    }

    pub async fn run(self, mut shutdown_rx: watch::Receiver<bool>, sync_on_start: bool) {
        let cfg = self.router.config_arc();
        let base_interval = cfg.mail.poll_interval_secs;
        let max_jitter = cfg.mail.poll_jitter_secs;
        let driver = cfg.mail.driver.clone();

        info!(
            node_id = %cfg.node.node_id,
            driver = %driver,
            poll_interval_secs = base_interval,
            poll_jitter_secs = max_jitter,
            max_attachment_mb = cfg.mail.max_attachment_bytes / (1024 * 1024),
            "Mail synchronization worker started (IMBP/2.0 MIME Attachment + SQLite Cursor mode)"
        );

        let (mut uid_validity, mut last_seen_uid) = self.router.db().load_sync_cursor();
        let mut cycle_count: u64 = 0;

        if sync_on_start {
            self.execute_sync_cycle(&mut uid_validity, &mut last_seen_uid, true)
                .await;
            cycle_count += 1;
        }

        loop {
            let jitter = compute_jitter(max_jitter);
            let wait_secs = base_interval + jitter;
            let next_at_ms = now_ms().saturating_add(wait_secs.saturating_mul(1000));
            self.router.db().set_next_sync_at(&driver, next_at_ms);
            debug!(wait_secs, "Waiting for next Drafts sync cycle");

            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(wait_secs)) => {}
                _ = self.manual_sync.notified() => {
                    info!("Manual Drafts sync triggered from Web Admin Console");
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("Mail synchronization worker shutting down");
                        break;
                    }
                }
            }

            if *shutdown_rx.borrow() {
                break;
            }

            let run_gc_scan = cycle_count % 15 == 0;
            self.execute_sync_cycle(&mut uid_validity, &mut last_seen_uid, run_gc_scan)
                .await;
            cycle_count += 1;
        }
    }

    async fn execute_sync_cycle(
        &self,
        uid_validity: &mut u32,
        last_seen_uid: &mut u32,
        include_all_for_gc: bool,
    ) {
        let driver = self.router.config_arc().mail.driver.clone();
        let started_ms = now_ms();
        self.router.db().record_sync_cycle_start(&driver, started_ms);

        let mut scanned = 0u64;
        let mut matched = 0u64;
        let mut gc_deleted = 0u64;
        let mut sync_err: Option<String> = None;

        match self
            .poll_and_consume_drafts(uid_validity, last_seen_uid, include_all_for_gc)
            .await
        {
            Ok(st) => {
                scanned = st.scanned;
                matched = st.matched;
                gc_deleted = st.gc_deleted;
            }
            Err(e) => {
                let err_text = format!("{:#}", e);
                error!(error = %err_text, "Drafts polling phase encountered an error");
                sync_err = Some(err_text);
            }
        }

        let (appended, flush_err) = self.flush_outbound_bundles().await;
        if sync_err.is_none() {
            sync_err = flush_err;
        }

        self.router.db().record_sync_cycle_end(
            &driver,
            *uid_validity,
            *last_seen_uid,
            started_ms,
            scanned,
            matched,
            appended,
            gc_deleted,
            sync_err.as_deref(),
        );
    }

    async fn poll_and_consume_drafts(
        &self,
        uid_validity: &mut u32,
        last_seen_uid: &mut u32,
        include_all_for_gc: bool,
    ) -> anyhow::Result<PollStats> {
        let cfg = self.router.config_arc();
        let local_node = &cfg.node.node_id;
        let max_attachment_bytes = cfg.mail.max_attachment_bytes;

        let scan = self
            .storage
            .scan_headers(*uid_validity, *last_seen_uid, include_all_for_gc)
            .await?;

        if *uid_validity != scan.uid_validity {
            *uid_validity = scan.uid_validity;
            *last_seen_uid = 0;
        }

        let now_epoch = chrono::Utc::now().timestamp().max(0) as u64;
        let ttl_secs = cfg.mail.draft_ttl_secs;

        let mut known_nodes = cfg.node.peer_nodes.clone();
        known_nodes.push(local_node.clone());

        let scanned = scan.headers.len() as u64;
        let mut matched = 0u64;
        let mut gc_deleted = 0u64;

        for hdr in scan.headers {
            if hdr.uid > *last_seen_uid {
                *last_seen_uid = hdr.uid;
            }

            if let Some(subject_token) =
                self.crypto.match_subject_for_node(&hdr.subject, local_node)
            {
                matched += 1;
                debug!(uid = hdr.uid, "Matched incoming SMTPP attachment draft for local node");
                let Some(raw_eml) = self.storage.fetch_draft_body(hdr.uid).await? else {
                    continue;
                };

                match self.crypto.decrypt_bundle_from_eml(
                    &subject_token,
                    &raw_eml,
                    max_attachment_bytes,
                ) {
                    Ok((bundle, attachment_bytes)) => {
                        let bundle_id = bundle.manifest.bundle_id.clone();
                        if let Err(e) = self
                            .router
                            .ingest_incoming_bundle(bundle, attachment_bytes)
                            .await
                        {
                            warn!(
                                uid = hdr.uid,
                                bundle_id = %bundle_id,
                                error = %e,
                                "Failed to ingest decrypted attachment bundle"
                            );
                        }
                        if let Err(e) = self.storage.delete_draft(hdr.uid).await {
                            warn!(
                                uid = hdr.uid,
                                bundle_id = %bundle_id,
                                error = %e,
                                "Failed to expunge consumed draft (dedup window will guard next poll)"
                            );
                        }
                    }
                    Err(e) => {
                        warn!(
                            uid = hdr.uid,
                            error = %e,
                            "Draft matched Subject tag but failed MIME/AEAD decryption; deleting corrupted draft"
                        );
                        let _ = self.storage.delete_draft(hdr.uid).await;
                    }
                }
                continue;
            }

            if include_all_for_gc {
                if let Some(created_ts) = hdr.created_epoch_secs {
                    if now_epoch.saturating_sub(created_ts) > ttl_secs
                        && self.crypto.is_known_smtpp_subject(&hdr.subject, &known_nodes)
                    {
                        info!(
                            uid = hdr.uid,
                            age_secs = now_epoch.saturating_sub(created_ts),
                            "Garbage-collecting expired orphan SMTPP draft"
                        );
                        if self.storage.delete_draft(hdr.uid).await.is_ok() {
                            gc_deleted += 1;
                        }
                    }
                }
            }
        }

        Ok(PollStats {
            scanned,
            matched,
            gc_deleted,
        })
    }

    async fn flush_outbound_bundles(&self) -> (u64, Option<String>) {
        let cfg = self.router.config_arc();
        let mailbox_addr = if cfg.mail.imap_user.is_empty() {
            "smtpp-bus@localhost"
        } else {
            cfg.mail.imap_user.as_str()
        };

        let outbound = self.router.prepare_outbound_bundles().await;
        if outbound.is_empty() {
            return (0, None);
        }

        let mut appended_count = 0u64;
        let mut last_err: Option<String> = None;

        for (bundle, tracked_streams, is_retransmit, retry_attempt) in outbound {
            let bundle_id = bundle.manifest.bundle_id.clone();
            let dst_node = bundle.manifest.dst_node.clone();
            let frame_count = bundle.manifest.frames.len();
            let ack_count = bundle.manifest.acks.len();

            let (_, attachment_bytes, raw_eml) =
                match self.crypto.encrypt_bundle_to_eml(mailbox_addr, &bundle) {
                    Ok(triple) => triple,
                    Err(e) => {
                        let msg = format!("{:#}", e);
                        error!(bundle_id = %bundle_id, error = %msg, "Failed to encrypt outbound attachment bundle");
                        last_err = Some(msg);
                        continue;
                    }
                };

            let eml_len = raw_eml.len();
            match self.storage.append_draft(raw_eml).await {
                Ok(()) => {
                    appended_count += 1;
                    info!(
                        bundle_id = %bundle_id,
                        dst_node = %dst_node,
                        frames = frame_count,
                        acks = ack_count,
                        attachment_bytes,
                        eml_bytes = eml_len,
                        retransmit = is_retransmit,
                        "Appended coalesced encrypted MIME attachment draft"
                    );
                    self.router
                        .mark_bundle_appended(
                            bundle,
                            attachment_bytes,
                            tracked_streams,
                            is_retransmit,
                            retry_attempt,
                        )
                        .await;
                }
                Err(e) => {
                    let msg = format!("{:#}", e);
                    error!(
                        bundle_id = %bundle_id,
                        dst_node = %dst_node,
                        error = %msg,
                        "Failed to APPEND attachment draft to mailbox; re-queueing for next cycle"
                    );
                    last_err = Some(msg);
                    self.router
                        .requeue_failed_append(bundle, is_retransmit)
                        .await;
                }
            }
        }

        (appended_count, last_err)
    }
}

fn compute_jitter(max_jitter: u64) -> u64 {
    if max_jitter > 0 {
        rand::thread_rng().gen_range(0..=max_jitter)
    } else {
        0
    }
}
