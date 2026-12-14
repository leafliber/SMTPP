use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u8 = 1;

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
// Internal Mail-Bus Protocol (IMBP/1.0)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailBundle {
    pub v: u8,
    pub bundle_id: String,
    pub src_node: String,
    pub dst_node: String,
    pub created_at_ms: u64,
    pub ttl_secs: u64,
    #[serde(default)]
    pub acks: Vec<BundleAck>,
    #[serde(default)]
    pub frames: Vec<InternalFrame>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleAck {
    pub bundle_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InternalFrame {
    Data(DataFrame),
    Receipt(ReceiptFrame),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataFrame {
    pub msg_id: String,
    pub src_codename: String,
    pub dst_codename: String,
    pub frag_idx: u32,
    pub frag_total: u32,
    pub content_type: String,
    pub payload_b64: String,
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

// ============================================================================
// External WebSocket Protocol (EWSP/1.0)
// ============================================================================

fn default_content_type() -> String {
    "text/plain".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ClientWsFrame {
    Auth {
        #[serde(default = "default_proto_version")]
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

fn default_proto_version() -> u8 {
    PROTOCOL_VERSION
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
