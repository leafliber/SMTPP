use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

/// Default binary attachment limit per Draft email: 45 MiB (47,185,920 bytes)
pub const DEFAULT_MAX_ATTACHMENT_BYTES: usize = 45 * 1024 * 1024;
/// Default single fragment threshold: 44 MiB (leaves headroom for manifest + AEAD tag inside 45 MiB)
pub const DEFAULT_MAX_FRAGMENT_BYTES: usize = 44 * 1024 * 1024;
/// Default WebSocket max frame/message size: 128 MiB (supports Base64-encoded 45 MiB+ files)
pub const DEFAULT_MAX_WS_FRAME_BYTES: usize = 128 * 1024 * 1024;

/// Embedded default TOML template so a single standalone binary (`smtpp-server.exe`)
/// can initialize `server.toml` out-of-the-box without requiring external template files.
pub const EMBEDDED_CONFIG_TEMPLATE: &str = r#"# =============================================================================
# SMTPP Rust Server Configuration (IMBP/2.0 45MB Attachment + EWSP/1.0 WS/WSS)
# =============================================================================

[node]
node_id = "server_a"
peer_nodes = ["server_b"]

[ws]
listen_addr = "0.0.0.0:9001"
auth_token = "change-this-ws-secret-token"
# Optional TLS PEM files to enable wss://
# tls_cert_path = "certs/server.crt"
# tls_key_path  = "certs/server.key"
handshake_timeout_secs = 10
offline_queue_limit = 256

[mail]
driver = "imap"
imap_host = "imap.example.com"
imap_port = 993
imap_user = "shared-dead-drop@example.com"
imap_password = "your-email-app-password"
drafts_folder = "Drafts"
accept_invalid_certs = false

# Default Drafts polling & coalesced flush interval: 60s (+ 0..5s random jitter)
poll_interval_secs = 60
poll_jitter_secs = 5

# 64-hex-char (256-bit) master Pre-Shared Key (MUST match across all peer servers)
psk_hex = "8f4b2e91c7a053d61e84b9207c3f5a1d6e9b0c42781a3f5d90c2e4b6a81d3f57"

# Default binary file attachment limit: 45 MiB (47,185,920 bytes)
max_attachment_bytes = 47185920
max_fragment_bytes = 46137344
ack_timeout_secs = 180
max_retries = 3
draft_ttl_secs = 86400

# =============================================================================
# Static Destination Codename <-> Client Host/Port Routing Table
#   - client_ip : IPv4, IPv6, or "localhost" (server's own local interfaces)
#   - ports     : Optional allowed client TCP ports (omit to allow any port)
# =============================================================================

[[routes]]
codename = "ALPHA_OPS"
owner_node = "server_a"
client_ip = "localhost"
# ports = [51001, 51002]
description = "Zone A Local Operations Client"

[[routes]]
codename = "BRAVO_CORE"
owner_node = "server_b"
client_ip = "10.20.2.21"
description = "Zone B Remote Core Client"
"#;

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub node: NodeConfig,
    pub ws: WsConfig,
    pub mail: MailConfig,
    pub routes: Vec<RouteEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NodeConfig {
    /// Unique identifier for this Rust server node (e.g. "server_a")
    pub node_id: String,
    /// Known peer server node IDs sharing the same mailbox (e.g. ["server_b"])
    pub peer_nodes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WsConfig {
    /// Listen address for External WebSocket Protocol (e.g. "0.0.0.0:9001")
    pub listen_addr: String,
    /// Shared authentication token required during WS AUTH handshake
    pub auth_token: String,
    /// Optional PEM certificate path to enable WSS (TLS 1.2/1.3)
    #[serde(default)]
    pub tls_cert_path: Option<String>,
    /// Optional PEM private key path to enable WSS (TLS 1.2/1.3)
    #[serde(default)]
    pub tls_key_path: Option<String>,
    /// Maximum seconds allowed for AUTH handshake after TCP/TLS accept
    #[serde(default = "default_handshake_timeout_secs")]
    pub handshake_timeout_secs: u64,
    /// Maximum queued messages buffered per offline local client codename
    #[serde(default = "default_offline_queue_limit")]
    pub offline_queue_limit: usize,
    /// Maximum WebSocket frame/message size in bytes (default: 128 MiB)
    #[serde(default = "default_max_ws_frame_bytes")]
    pub max_ws_frame_bytes: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MailConfig {
    /// Storage backend driver: "imap" for real IMAPS mailbox, "dir" for local shared folder mock
    #[serde(default = "default_mail_driver")]
    pub driver: String,
    /// IMAPS hostname (required when driver = "imap")
    #[serde(default)]
    pub imap_host: String,
    /// IMAPS port (default: 993)
    #[serde(default = "default_imap_port")]
    pub imap_port: u16,
    /// Shared email account login username
    #[serde(default)]
    pub imap_user: String,
    /// Shared email account login password or app-specific token
    #[serde(default)]
    pub imap_password: String,
    /// Target Drafts mailbox folder name (e.g. "Drafts" or "[Gmail]/Drafts")
    #[serde(default = "default_drafts_folder")]
    pub drafts_folder: String,
    /// Allow self-signed TLS certificates on local test IMAP servers
    #[serde(default)]
    pub accept_invalid_certs: bool,
    /// Shared local folder path when driver = "dir"
    #[serde(default = "default_mock_dir_path")]
    pub mock_dir_path: String,
    /// Polling & bundle flush interval in seconds (initial default restricted to 60s)
    #[serde(default = "default_poll_interval_secs")]
    pub poll_interval_secs: u64,
    /// Random jitter (0..=poll_jitter_secs) added per cycle to avoid IMAP session collisions
    #[serde(default = "default_poll_jitter_secs")]
    pub poll_jitter_secs: u64,
    /// 64-character hex string (32 bytes / 256-bit) master Pre-Shared Key
    pub psk_hex: String,
    /// Maximum encrypted binary attachment size per Draft email (default: 45 MiB = 47,185,920 bytes)
    #[serde(default = "default_max_attachment_bytes", alias = "max_bundle_bytes")]
    pub max_attachment_bytes: usize,
    /// Maximum raw payload bytes per message fragment (default: 44 MiB = 46,137,344 bytes)
    #[serde(default = "default_max_fragment_bytes")]
    pub max_fragment_bytes: usize,
    /// Seconds to wait for peer BundleAck before retransmitting bundle (default: 180s)
    #[serde(default = "default_ack_timeout_secs")]
    pub ack_timeout_secs: u64,
    /// Maximum bundle retransmission attempts
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    /// Orphan/zombie SMTPP draft TTL in seconds before garbage collection (default: 86400s)
    #[serde(default = "default_draft_ttl_secs")]
    pub draft_ttl_secs: u64,
    /// Incomplete fragment reassembly timeout in seconds (default: 600s)
    #[serde(default = "default_reassembly_timeout_secs")]
    pub reassembly_timeout_secs: u64,
    /// Sliding window capacity for consumed bundle_id and msg_id deduplication
    #[serde(default = "default_dedup_window_size")]
    pub dedup_window_size: usize,
}

/// Host binding specification for a static route entry:
/// supports explicit IPv4/IPv6 addresses as well as `"localhost"` (server-local interfaces).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientHostSpec {
    /// Server-local address: matches loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.1`)
    /// or connections originating from the server's own local socket IP.
    Localhost,
    /// Explicit IPv4 or IPv6 client address.
    Ip(IpAddr),
}

impl ClientHostSpec {
    pub fn matches(&self, peer_ip: IpAddr, server_local_ip: IpAddr) -> bool {
        let norm_peer = normalize_ip(peer_ip);
        let norm_local = normalize_ip(server_local_ip);
        match self {
            ClientHostSpec::Localhost => {
                norm_peer.is_loopback() || (!norm_local.is_unspecified() && norm_peer == norm_local)
            }
            ClientHostSpec::Ip(expected) => normalize_ip(*expected) == norm_peer,
        }
    }
}

impl fmt::Display for ClientHostSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientHostSpec::Localhost => write!(f, "localhost"),
            ClientHostSpec::Ip(ip) => write!(f, "{}", ip),
        }
    }
}

impl<'de> Deserialize<'de> for ClientHostSpec {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("localhost") {
            return Ok(ClientHostSpec::Localhost);
        }
        let ip: IpAddr = trimmed.parse().map_err(|_| {
            serde::de::Error::custom(format!(
                "invalid client_ip '{}': expected IPv4, IPv6, or \"localhost\"",
                trimmed
            ))
        })?;
        Ok(ClientHostSpec::Ip(ip))
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PortsInput {
    Single(u16),
    Multiple(Vec<u16>),
}

fn deserialize_optional_ports<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Vec<u16>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<PortsInput>::deserialize(deserializer)?;
    Ok(opt.map(|inp| match inp {
        PortsInput::Single(p) => vec![p],
        PortsInput::Multiple(v) => v,
    }))
}

pub fn normalize_ip(ip: IpAddr) -> IpAddr {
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

#[derive(Debug, Clone, Deserialize)]
pub struct RouteEntry {
    /// Logical destination codename (e.g. "ALPHA_OPS", "BRAVO_CORE")
    pub codename: String,
    /// Server node ID that owns this endpoint
    pub owner_node: String,
    /// Static client host bound to this route on its owner server side (IPv4/IPv6 or "localhost")
    pub client_ip: ClientHostSpec,
    /// Optional whitelist of allowed client TCP ports; when omitted (`None`), any port is permitted
    #[serde(
        default,
        deserialize_with = "deserialize_optional_ports",
        alias = "port",
        alias = "client_ports",
        alias = "allowed_ports"
    )]
    pub ports: Option<Vec<u16>>,
    /// Optional human-readable description
    #[serde(default)]
    pub description: String,
}

impl RouteEntry {
    pub fn matches_ip(&self, peer_ip: IpAddr, server_local_ip: IpAddr) -> bool {
        self.client_ip.matches(peer_ip, server_local_ip)
    }

    pub fn matches_port(&self, peer_port: u16) -> bool {
        self.ports
            .as_ref()
            .map_or(true, |allowed| allowed.contains(&peer_port))
    }

    pub fn matches_endpoint(&self, peer_addr: SocketAddr, server_local_ip: IpAddr) -> bool {
        self.matches_ip(peer_addr.ip(), server_local_ip) && self.matches_port(peer_addr.port())
    }
}

fn default_handshake_timeout_secs() -> u64 {
    10
}
fn default_offline_queue_limit() -> usize {
    256
}
fn default_max_ws_frame_bytes() -> usize {
    DEFAULT_MAX_WS_FRAME_BYTES
}
fn default_mail_driver() -> String {
    "imap".to_string()
}
fn default_imap_port() -> u16 {
    993
}
fn default_drafts_folder() -> String {
    "Drafts".to_string()
}
fn default_mock_dir_path() -> String {
    "./.mock_drafts".to_string()
}
fn default_poll_interval_secs() -> u64 {
    60
}
fn default_poll_jitter_secs() -> u64 {
    5
}
fn default_max_attachment_bytes() -> usize {
    DEFAULT_MAX_ATTACHMENT_BYTES
}
fn default_max_fragment_bytes() -> usize {
    DEFAULT_MAX_FRAGMENT_BYTES
}
fn default_ack_timeout_secs() -> u64 {
    180
}
fn default_max_retries() -> u32 {
    3
}
fn default_draft_ttl_secs() -> u64 {
    86_400
}
fn default_reassembly_timeout_secs() -> u64 {
    600
}
fn default_dedup_window_size() -> usize {
    4096
}

impl MailConfig {
    /// Clamps fragment size so 1 fragment + manifest + AEAD overhead always fits within `max_attachment_bytes`.
    pub fn effective_max_fragment_bytes(&self) -> usize {
        let safe_budget = self.max_attachment_bytes.saturating_sub(16 * 1024);
        self.max_fragment_bytes.min(safe_budget).max(1024)
    }
}

impl ServerConfig {
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file: {}", path.display()))?;
        let cfg: ServerConfig = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config: {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn decode_psk(&self) -> Result<[u8; 32]> {
        let bytes = hex::decode(self.mail.psk_hex.trim())
            .context("mail.psk_hex must be valid hexadecimal")?;
        if bytes.len() != 32 {
            bail!(
                "mail.psk_hex must decode to exactly 32 bytes (64 hex chars), got {} bytes",
                bytes.len()
            );
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        Ok(key)
    }

    pub fn route_map(&self) -> HashMap<String, RouteEntry> {
        self.routes
            .iter()
            .map(|r| (r.codename.clone(), r.clone()))
            .collect()
    }

    fn validate(&self) -> Result<()> {
        if self.node.node_id.trim().is_empty() {
            bail!("node.node_id cannot be empty");
        }
        if self.node.peer_nodes.is_empty() {
            bail!("node.peer_nodes must specify at least one peer server node");
        }
        if self.node.peer_nodes.contains(&self.node.node_id) {
            bail!("node.peer_nodes must not contain local node.node_id");
        }
        let _ = self.decode_psk()?;

        if self.mail.poll_interval_secs == 0 {
            bail!("mail.poll_interval_secs must be >= 1");
        }
        if self.mail.max_fragment_bytes == 0 || self.mail.max_attachment_bytes < 20 * 1024 {
            bail!("mail.max_attachment_bytes must be >= 20480 and max_fragment_bytes > 0");
        }

        match self.mail.driver.as_str() {
            "imap" => {
                if self.mail.imap_host.trim().is_empty()
                    || self.mail.imap_user.trim().is_empty()
                    || self.mail.imap_password.is_empty()
                {
                    bail!("mail.imap_host, mail.imap_user, and mail.imap_password are required when driver = 'imap'");
                }
            }
            "dir" => {
                if self.mail.mock_dir_path.trim().is_empty() {
                    bail!("mail.mock_dir_path cannot be empty when driver = 'dir'");
                }
            }
            other => bail!("unsupported mail.driver '{}': expected 'imap' or 'dir'", other),
        }

        if self.ws.auth_token.trim().is_empty() {
            bail!("ws.auth_token cannot be empty");
        }
        if self.ws.tls_cert_path.is_some() != self.ws.tls_key_path.is_some() {
            bail!("ws.tls_cert_path and ws.tls_key_path must both be set or both omitted");
        }

        if self.routes.is_empty() {
            bail!("routes table cannot be empty");
        }

        let mut valid_nodes: HashSet<&str> =
            self.node.peer_nodes.iter().map(|s| s.as_str()).collect();
        valid_nodes.insert(self.node.node_id.as_str());

        let mut seen_codenames = HashSet::new();
        for route in &self.routes {
            if route.codename.is_empty()
                || !route
                    .codename
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                bail!(
                    "invalid route codename '{}': only ASCII alphanumeric, '_', '-' allowed",
                    route.codename
                );
            }
            if !seen_codenames.insert(route.codename.as_str()) {
                bail!("duplicate route codename '{}'", route.codename);
            }
            if !valid_nodes.contains(route.owner_node.as_str()) {
                bail!(
                    "route '{}' references unknown owner_node '{}'",
                    route.codename,
                    route.owner_node
                );
            }
            if let Some(ref port_list) = route.ports {
                if port_list.is_empty() {
                    bail!(
                        "route '{}' has empty 'ports' array; omit 'ports' to allow all ports, or list valid port numbers (1..=65535)",
                        route.codename
                    );
                }
                if port_list.contains(&0) {
                    bail!("route '{}' contains invalid port 0 in 'ports'", route.codename);
                }
            }
        }

        Ok(())
    }
}
