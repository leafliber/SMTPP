use serde::{Deserialize, Serialize};

/// External WebSocket Protocol version
pub const EWSP_PROTOCOL_VERSION: u8 = 1;
/// Internal Mail-Bus Protocol version (IMBP/2.0 — Binary MIME Attachment Container)
pub const IMBP_PROTOCOL_VERSION: u8 = 2;

// ============================================================================
// Shared Lifecycle Status & Proxy Stream Direction
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DeliveryStatus {
    Queued,
    Appended,
    PeerAcked,
    Connected,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProxyDirection {
    ClientToTarget,
    TargetToClient,
}

// ============================================================================
// Internal Mail-Bus Protocol (IMBP/2.0 — Binary Attachment + Proxy Frames)
// ============================================================================

/// In-memory representation of a coalesced binary attachment bundle (`SM2\0`).
/// Plaintext before ChaCha20-Poly1305 encryption:
/// `[u32 BE manifest_json_len][BundleManifest UTF-8 JSON][raw_payload_blob]`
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
    /// Opens an outbound TCP proxy connection on `dst_node` to `<dst_codename>:<dst_port>`
    /// and optionally writes the initial request payload slice in 0-RTT slow-mail fashion.
    ProxyOpen(ProxyOpenMeta),
    /// Carries bidirectional TCP stream payload chunks in sequence order (`seq`).
    ProxyData(ProxyDataMeta),
    /// Closes an active proxy stream (`error` is `Some(...)` if rejected or reset).
    ProxyClose(ProxyCloseFrame),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyOpenMeta {
    pub stream_id: String,
    pub src_identity: String,
    pub dst_codename: String,
    pub dst_port: u16,
    pub seq: u64,
    pub eof: bool,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub opened_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyDataMeta {
    pub stream_id: String,
    pub direction: ProxyDirection,
    pub seq: u64,
    pub eof: bool,
    pub payload_offset: usize,
    pub payload_len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyCloseFrame {
    pub stream_id: String,
    pub direction: ProxyDirection,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Outbox queue item prior to coalescing into a `MailBundle`.
#[derive(Debug, Clone)]
pub enum QueuedInternalFrame {
    ProxyOpen {
        stream_id: String,
        src_identity: String,
        dst_codename: String,
        dst_port: u16,
        seq: u64,
        eof: bool,
        payload: Vec<u8>,
        opened_at_ms: u64,
    },
    ProxyData {
        stream_id: String,
        direction: ProxyDirection,
        seq: u64,
        eof: bool,
        payload: Vec<u8>,
    },
    ProxyClose(ProxyCloseFrame),
}

// ============================================================================
// External WebSocket Protocol (EWSP — Sending Client <-> Entry Rust Server)
// ============================================================================

fn default_ewsp_version() -> u8 {
    EWSP_PROTOCOL_VERSION
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ClientWsFrame {
    Auth {
        #[serde(default = "default_ewsp_version")]
        version: u8,
        /// Optional logical caller identifier (used only when `allowed_sources` is configured)
        #[serde(default, alias = "codename")]
        source_id: Option<String>,
        token: String,
    },
    /// Opens a proxied TCP connection to `<dst_codename>:<dst_port>` via the owning exit server
    ProxyOpen {
        stream_id: String,
        dst_codename: String,
        dst_port: u16,
        #[serde(default)]
        payload_b64: String,
        #[serde(default)]
        eof: bool,
    },
    /// Sends subsequent TCP stream bytes on an open `stream_id`
    ProxyData {
        stream_id: String,
        #[serde(default)]
        payload_b64: String,
        #[serde(default)]
        eof: bool,
    },
    /// Closes `stream_id` from the client side
    ProxyClose {
        stream_id: String,
        #[serde(default)]
        reason: Option<String>,
    },
    Routes,
    Ping {
        #[serde(default)]
        ts_ms: Option<u64>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteSummary {
    pub codename: String,
    pub local: bool,
    /// Allowed target ports on this route (`None` means unrestricted target ports)
    pub allowed_ports: Option<Vec<u16>>,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ServerWsFrame {
    AuthOk {
        source_id: String,
        node_id: String,
        poll_interval_secs: u64,
        routes: Vec<RouteSummary>,
    },
    AuthErr {
        reason: String,
    },
    Status {
        stream_id: String,
        dst_codename: String,
        dst_port: u16,
        status: DeliveryStatus,
        detail: String,
        ts_ms: u64,
    },
    ProxyData {
        stream_id: String,
        payload_b64: String,
        eof: bool,
    },
    ProxyClose {
        stream_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    RoutesResp {
        routes: Vec<RouteSummary>,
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
