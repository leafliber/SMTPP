use serde::{Deserialize, Serialize};

/// External WebSocket Protocol version (EWSP/1.0)
pub const EWSP_PROTOCOL_VERSION: u8 = 1;
/// Internal Mail-Bus Protocol version (IMBP/2.0 — Binary MIME Attachment Container)
pub const IMBP_PROTOCOL_VERSION: u8 = 2;

// ============================================================================
// Shared Lifecycle Status
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DeliveryStatus {
    Queued,
    QueuedOffline,
    Appended,
    PeerAcked,
    Delivered,
    Failed,
}

// ============================================================================
// Internal Mail-Bus Protocol (IMBP/2.0 — Binary Attachment + Manifest)
// ============================================================================

/// In-memory representation of a coalesced binary attachment bundle (`SM2\0`).
/// Before ChaCha20-Poly1305 encryption, wire plaintext is:
/// `[u32 BE manifest_json_len][BundleManifest UTF-8 JSON][raw_payload_blob]`
/// eliminating double-Base64 bloat for large image/file transfers.
#[derive(Debug, Clone)]
pub struct MailBundle {
    pub manifest: BundleManifest,
    pub raw_payload_blob: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleManifest {
    pub v: u8,
    pub bundle_id: String,
    pub src_node: String,
    pub dst_node: String,
    pub created_at_ms: u64,
    pub ttl_secs: u64,
    #[serde(default)]
    pub acks: Vec<BundleAck>,
    #[serde(default)]
    pub frames: Vec<ManifestFrame>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleAck {
    pub bundle_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ManifestFrame {
    Data(DataFrameMeta),
    Receipt(ReceiptFrame),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataFrameMeta {
    pub msg_id: String,
    pub src_codename: String,
    pub dst_codename: String,
    pub frag_idx: u32,
    pub frag_total: u32,
    pub content_type: String,
    /// Byte offset inside `MailBundle.raw_payload_blob`
    pub payload_offset: usize,
    /// Raw unencoded byte length inside `MailBundle.raw_payload_blob`
    pub payload_len: usize,
    pub sent_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptFrame {
    pub msg_id: String,
    pub src_codename: String,
    pub dst_codename: String,
    pub status: DeliveryStatus,
    pub detail: String,
    pub ts_ms: u64,
}

/// Outbox queue item prior to coalescing into a `MailBundle`.
#[derive(Debug, Clone)]
pub enum QueuedInternalFrame {
    Data {
        msg_id: String,
        src_codename: String,
        dst_codename: String,
        frag_idx: u32,
        frag_total: u32,
        content_type: String,
        payload: Vec<u8>,
        sent_at_ms: u64,
    },
    Receipt(ReceiptFrame),
}

// ============================================================================
// External WebSocket Protocol (EWSP/1.0)
// ============================================================================

fn default_content_type() -> String {
    "text/plain".to_string()
}

fn default_ewsp_version() -> u8 {
    EWSP_PROTOCOL_VERSION
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ClientWsFrame {
    Auth {
        #[serde(default = "default_ewsp_version")]
        version: u8,
        #[serde(default)]
        codename: Option<String>,
        token: String,
    },
    Send {
        #[serde(default)]
        client_req_id: Option<String>,
        dst_codename: String,
        #[serde(default = "default_content_type")]
        content_type: String,
        payload_b64: String,
    },
    DeliverAck {
        msg_id: String,
    },
    Routes,
    Ping {
        #[serde(default)]
        ts_ms: Option<u64>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestinationInfo {
    pub codename: String,
    pub local: bool,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ServerWsFrame {
    AuthOk {
        codename: String,
        node_id: String,
        poll_interval_secs: u64,
        pending_offline_count: usize,
        destinations: Vec<DestinationInfo>,
    },
    AuthErr {
        reason: String,
    },
    Status {
        msg_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        client_req_id: Option<String>,
        dst_codename: String,
        status: DeliveryStatus,
        detail: String,
        ts_ms: u64,
    },
    Deliver {
        msg_id: String,
        src_codename: String,
        dst_codename: String,
        content_type: String,
        payload_b64: String,
        sent_at_ms: u64,
        delivered_at_ms: u64,
    },
    RoutesResp {
        destinations: Vec<DestinationInfo>,
    },
    Pong {
        ts_ms: u64,
    },
    Error {
        reason: String,
    },
}

pub fn now_ms() -> u64 {
    chrono::Utc::now().timestamp_millis().max(0) as u64
}
