use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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
# SMTPP Rust Server Configuration (Outbound Slow-Mail TCP/HTTP Proxy)
# =============================================================================

[node]
node_id = "server_a"
peer_nodes = ["server_b"]
# Optional: when running inside a Docker container, set to "host.docker.internal"
# so target routes with client_ip = "localhost" reach services on the Docker host.
# localhost_alias = "host.docker.internal"

[ws]
listen_addr = "0.0.0.0:36001"
auth_token = "change-this-ws-secret-token"
# Optional TLS PEM files to enable wss://
# tls_cert_path = "certs/server.crt"
# tls_key_path  = "certs/server.key"

# Optional incoming client source restrictions (omit to allow any IP / port with valid token):
# source_ips   = ["localhost", "10.10.1.0/24"]
# source_ports = [40001, 40002]
handshake_timeout_secs = 10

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
# Static Destination Codename <-> Target Host & Target Port Routing Table
#   - client_ip       : Target host address ("localhost", IP, or hostname) that
#                       owner_node connects OUT to when proxying requests.
#   - ports           : Optional allowed TARGET ports on that host (omit = unrestricted).
#   - source_ips      : Optional allowed caller client source IPs/CIDRs (omit = unrestricted).
#   - source_ports    : Optional allowed caller client source ports (omit = unrestricted).
#   - allowed_sources : Optional allowed caller source_id / node names (omit = unrestricted).
# =============================================================================

[[routes]]
codename = "A_SERVER"
owner_node = "server_a"
client_ip = "localhost"
ports = [31001, 31002]
description = "Zone A Restricted Local Service Ports"

[[routes]]
codename = "B_SERVER"
owner_node = "server_b"
client_ip = "localhost"
ports = [3000, 3001]
description = "Zone B Restricted Local Service Ports"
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
    /// Optional override for `"localhost"` target routes (e.g. `"host.docker.internal"` inside Docker)
    #[serde(default)]
    pub localhost_alias: Option<String>,
}

/// Source IP / CIDR rule for optional incoming client source filtering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceHostRule {
    /// Matches server-local connections (loopback `127.0.0.0/8`, `::1`, `::ffff:127.0.0.1`,
    /// or connections where `peer_ip == server_local_ip`).
    Localhost,
    /// Matches an exact IPv4 or IPv6 address.
    Ip(IpAddr),
    /// Matches an IPv4 CIDR subnet (e.g. `10.10.1.0/24`).
    Ipv4Cidr { net: u32, mask: u32, prefix: u8 },
    /// Matches an IPv6 CIDR subnet (e.g. `fd00::/64`).
    Ipv6Cidr { net: u128, mask: u128, prefix: u8 },
}

impl SourceHostRule {
    pub fn matches(&self, peer_ip: IpAddr, server_local_ip: IpAddr) -> bool {
        let norm_peer = normalize_ip(peer_ip);
        let norm_local = normalize_ip(server_local_ip);
        match self {
            SourceHostRule::Localhost => {
                norm_peer.is_loopback() || (!norm_local.is_unspecified() && norm_peer == norm_local)
            }
            SourceHostRule::Ip(expected) => normalize_ip(*expected) == norm_peer,
            SourceHostRule::Ipv4Cidr { net, mask, .. } => match norm_peer {
                IpAddr::V4(v4) => (u32::from(v4) & *mask) == (*net & *mask),
                IpAddr::V6(_) => false,
            },
            SourceHostRule::Ipv6Cidr { net, mask, .. } => match peer_ip {
                IpAddr::V6(v6) => (u128::from(v6) & *mask) == (*net & *mask),
                IpAddr::V4(_) => false,
            },
        }
    }
}

impl fmt::Display for SourceHostRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SourceHostRule::Localhost => write!(f, "localhost"),
            SourceHostRule::Ip(ip) => write!(f, "{}", ip),
            SourceHostRule::Ipv4Cidr { net, prefix, .. } => {
                write!(f, "{}/{}", Ipv4Addr::from(*net), prefix)
            }
            SourceHostRule::Ipv6Cidr { net, prefix, .. } => {
                write!(f, "{}/{}", Ipv6Addr::from(*net), prefix)
            }
        }
    }
}

impl<'de> Deserialize<'de> for SourceHostRule {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("localhost") {
            return Ok(SourceHostRule::Localhost);
        }
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_part.trim().parse().map_err(|_| {
                serde::de::Error::custom(format!("invalid CIDR IP '{}' in '{}'", ip_part, trimmed))
            })?;
            let prefix: u8 = prefix_part.trim().parse().map_err(|_| {
                serde::de::Error::custom(format!(
                    "invalid CIDR prefix '{}' in '{}'",
                    prefix_part, trimmed
                ))
            })?;
            return match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(serde::de::Error::custom("IPv4 CIDR prefix must be <= 32"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u32 << (32 - prefix)
                    };
                    Ok(SourceHostRule::Ipv4Cidr {
                        net: u32::from(v4),
                        mask,
                        prefix,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(serde::de::Error::custom("IPv6 CIDR prefix must be <= 128"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u128 << (128 - prefix)
                    };
                    Ok(SourceHostRule::Ipv6Cidr {
                        net: u128::from(v6),
                        mask,
                        prefix,
                    })
                }
            };
        }

        let ip: IpAddr = trimmed.parse().map_err(|_| {
            serde::de::Error::custom(format!(
                "invalid source_ips rule '{}': expected IPv4, IPv6, CIDR, or \"localhost\"",
                trimmed
            ))
        })?;
        Ok(SourceHostRule::Ip(ip))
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
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(v6)
            }
        }
        other => other,
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct WsConfig {
    /// Listen address for External WebSocket Protocol (e.g. "0.0.0.0:36001")
    pub listen_addr: String,
    /// Shared authentication token required during WS AUTH handshake
    pub auth_token: String,
    /// Optional PEM certificate path to enable WSS (TLS 1.2/1.3)
    #[serde(default)]
    pub tls_cert_path: Option<String>,
    /// Optional PEM private key path to enable WSS (TLS 1.2/1.3)
    #[serde(default)]
    pub tls_key_path: Option<String>,
    /// Optional incoming WebSocket client source IP / CIDR whitelist (omitted = unrestricted)
    #[serde(default)]
    pub source_ips: Option<Vec<SourceHostRule>>,
    /// Optional incoming WebSocket client source TCP port whitelist (omitted = unrestricted)
    #[serde(default, deserialize_with = "deserialize_optional_ports")]
    pub source_ports: Option<Vec<u16>>,
    /// Maximum seconds allowed for AUTH handshake after TCP/TLS accept
    #[serde(default = "default_handshake_timeout_secs")]
    pub handshake_timeout_secs: u64,
    /// Retained for TOML backward compatibility with v1/v2.0 configs
    #[serde(default = "default_offline_queue_limit")]
    pub offline_queue_limit: usize,
    /// Maximum WebSocket frame/message size in bytes (default: 128 MiB)
    #[serde(default = "default_max_ws_frame_bytes")]
    pub max_ws_frame_bytes: usize,
}

impl WsConfig {
    /// Checks whether an incoming WebSocket client's `(peer_ip, peer_port)` passes
    /// the optional `[ws] source_ips` and `[ws] source_ports` filters.
    /// When neither is configured, returns `true` (default unrestricted).
    pub fn allows_client_source(&self, peer_addr: SocketAddr, server_local_ip: IpAddr) -> bool {
        let ip_ok = self.source_ips.as_ref().map_or(true, |rules| {
            rules
                .iter()
                .any(|rule| rule.matches(peer_addr.ip(), server_local_ip))
        });
        let port_ok = self
            .source_ports
            .as_ref()
            .map_or(true, |ports| ports.contains(&peer_addr.port()));
        ip_ok && port_ok
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct MailConfig {
    /// Storage backend driver: "imap" for real IMAPS mailbox, "dir" for local shared folder mock
    #[serde(default = "default_mail_driver")]
    pub driver: String,
    #[serde(default)]
    pub imap_host: String,
    #[serde(default = "default_imap_port")]
    pub imap_port: u16,
    #[serde(default)]
    pub imap_user: String,
    #[serde(default)]
    pub imap_password: String,
    #[serde(default = "default_drafts_folder")]
    pub drafts_folder: String,
    #[serde(default)]
    pub accept_invalid_certs: bool,
    #[serde(default = "default_mock_dir_path")]
    pub mock_dir_path: String,
    #[serde(default = "default_poll_interval_secs")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_poll_jitter_secs")]
    pub poll_jitter_secs: u64,
    pub psk_hex: String,
    #[serde(default = "default_max_attachment_bytes", alias = "max_bundle_bytes")]
    pub max_attachment_bytes: usize,
    #[serde(default = "default_max_fragment_bytes")]
    pub max_fragment_bytes: usize,
    #[serde(default = "default_ack_timeout_secs")]
    pub ack_timeout_secs: u64,
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_draft_ttl_secs")]
    pub draft_ttl_secs: u64,
    #[serde(default = "default_reassembly_timeout_secs")]
    pub reassembly_timeout_secs: u64,
    #[serde(default = "default_dedup_window_size")]
    pub dedup_window_size: usize,
    /// Timeout in seconds when connecting from exit server to target host:port (default: 15s)
    #[serde(default = "default_proxy_connect_timeout_secs")]
    pub proxy_connect_timeout_secs: u64,
    /// Quiet window in milliseconds to collect initial fast target response before same-tick flush (default: 600ms)
    #[serde(default = "default_proxy_initial_wait_ms")]
    pub proxy_initial_wait_ms: u64,
    /// Idle timeout in seconds for open multi-turn proxied TCP connections (default: 300s)
    #[serde(default = "default_proxy_session_idle_secs")]
    pub proxy_session_idle_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RouteEntry {
    /// Logical destination codename (e.g. "A_SERVER", "B_SERVER")
    pub codename: String,
    /// Exit server node ID that owns and connects out to this target
    pub owner_node: String,
    /// Target host address ("localhost", "host.docker.internal", IPv4/IPv6, or DNS hostname)
    #[serde(alias = "target_host", alias = "target_ip", alias = "host")]
    pub client_ip: String,
    /// Optional whitelist of allowed TARGET destination ports; omitted = no target port restriction
    #[serde(
        default,
        deserialize_with = "deserialize_optional_ports",
        alias = "port",
        alias = "target_ports"
    )]
    pub ports: Option<Vec<u16>>,
    /// Optional whitelist of allowed caller source IPs / CIDRs for this route; omitted = unrestricted
    #[serde(default)]
    pub source_ips: Option<Vec<SourceHostRule>>,
    /// Optional whitelist of allowed caller source TCP ports for this route; omitted = unrestricted
    #[serde(default, deserialize_with = "deserialize_optional_ports")]
    pub source_ports: Option<Vec<u16>>,
    /// Optional whitelist of allowed caller `source_id` or `src_node` identities; omitted = unrestricted
    #[serde(default)]
    pub allowed_sources: Option<Vec<String>>,
    /// Optional human-readable description
    #[serde(default)]
    pub description: String,
}

impl RouteEntry {
    /// Resolves the actual target hostname/IP to dial from the exit server.
    pub fn effective_target_host<'a>(&'a self, localhost_alias: Option<&'a str>) -> &'a str {
        let raw = self.client_ip.trim();
        if raw.eq_ignore_ascii_case("localhost") {
            if let Some(alias) = localhost_alias.map(str::trim).filter(|s| !s.is_empty()) {
                return alias;
            }
            return "127.0.0.1";
        }
        raw
    }

    /// Checks whether `dst_port` is permitted by `ports` (TARGET port restriction ONLY).
    pub fn allows_target_port(&self, dst_port: u16) -> bool {
        if dst_port == 0 {
            return false;
        }
        self.ports
            .as_ref()
            .map_or(true, |allowed| allowed.contains(&dst_port))
    }

    /// Checks optional ingress client source IP / source port restrictions configured on this route.
    pub fn allows_client_endpoint(&self, peer_addr: SocketAddr, server_local_ip: IpAddr) -> bool {
        let ip_ok = self.source_ips.as_ref().map_or(true, |rules| {
            rules
                .iter()
                .any(|r| r.matches(peer_addr.ip(), server_local_ip))
        });
        let port_ok = self
            .source_ports
            .as_ref()
            .map_or(true, |ports| ports.contains(&peer_addr.port()));
        ip_ok && port_ok
    }

    /// Checks optional `allowed_sources` (matching either `caller_source_id` or `caller_node_id`).
    pub fn allows_caller_identity(&self, caller_source_id: &str, caller_node_id: &str) -> bool {
        self.allowed_sources.as_ref().map_or(true, |allowed| {
            allowed
                .iter()
                .any(|item| item == caller_source_id || item == caller_node_id)
        })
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
fn default_proxy_connect_timeout_secs() -> u64 {
    15
}
fn default_proxy_initial_wait_ms() -> u64 {
    600
}
fn default_proxy_session_idle_secs() -> u64 {
    300
}

impl MailConfig {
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
        validate_optional_port_list("ws.source_ports", &self.ws.source_ports)?;
        if let Some(ref rules) = self.ws.source_ips {
            if rules.is_empty() {
                bail!("ws.source_ips cannot be an empty array; omit 'source_ips' to allow all IPs");
            }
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
            let target_host = route.client_ip.trim();
            if target_host.is_empty() || target_host.chars().any(|c| c.is_whitespace()) {
                bail!(
                    "route '{}' has invalid target client_ip '{}'",
                    route.codename,
                    route.client_ip
                );
            }
            validate_optional_port_list(&format!("route '{}'.ports", route.codename), &route.ports)?;
            validate_optional_port_list(
                &format!("route '{}'.source_ports", route.codename),
                &route.source_ports,
            )?;
            if let Some(ref rules) = route.source_ips {
                if rules.is_empty() {
                    bail!(
                        "route '{}' has empty 'source_ips'; omit field to allow all source IPs",
                        route.codename
                    );
                }
            }
            if let Some(ref allowed) = route.allowed_sources {
                if allowed.is_empty() {
                    bail!(
                        "route '{}' has empty 'allowed_sources'; omit field to allow all authenticated callers",
                        route.codename
                    );
                }
            }
        }

        Ok(())
    }
}

fn validate_optional_port_list(label: &str, opt: &Option<Vec<u16>>) -> Result<()> {
    if let Some(ref list) = opt {
        if list.is_empty() {
            bail!(
                "{} cannot be an empty array; omit the field to leave ports unrestricted",
                label
            );
        }
        if list.contains(&0) {
            bail!("{} contains invalid port 0", label);
        }
    }
    Ok(())
}
