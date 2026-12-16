use anyhow::{bail, Context, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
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

/// Embedded v3.0 minimal bootstrap TOML template.
/// All protocol, WebSocket, mailbox, encryption, and routing settings are configured in the
/// Web Management Console and persisted in SQLite.
pub const EMBEDDED_CONFIG_TEMPLATE: &str = r#"# =============================================================================
# SMTPP Rust Server v3.0 启动引导配置文件 (server.toml)
# 说明：
#   所有节点拓扑 ([node])、外部 WebSocket 协议 ([ws])、内部邮箱草稿箱 ([mail])
#   以及目标代号路由表 ([[routes]]) 均已统一收归至 Web 管理端配置，并持久化保存在
#   SQLite 数据库文件中（支持在 Web 端可视化编辑与一键 TOML/JSON 导入导出）。
# =============================================================================

[web]
# Web 管理端 HTTP/HTTPS 监听地址
listen_addr = "0.0.0.0:36080"

# Web 管理端静态登录密码（请修改为高强度密码）
password = "change-this-admin-password"

# 登录会话有效期（秒，默认 28800 = 8 小时）
session_ttl_secs = 28800

# 可选：为 Web 管理端启用 HTTPS (TLS 1.2/1.3)
# tls_cert_path = "certs/admin.crt"
# tls_key_path  = "certs/admin.key"

[database]
# SQLite 数据文件保存路径（保存全部运行时配置、路由表、同步游标、数据状态与统计信息）
sqlite_path = "./data/smtpp.db"

# 自动保留的历史代理流记录与审计事件条数上限
retention_max_streams = 5000
retention_max_events  = 2000
"#;

// ============================================================================
// 1. Bootstrap Configuration (`server.toml` — Web Login & SQLite File Path Only)
// ============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct BootstrapConfig {
    #[serde(alias = "admin")]
    pub web: WebAdminConfig,
    #[serde(default, alias = "sqlite", alias = "storage")]
    pub database: DatabaseConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WebAdminConfig {
    /// Listen address for Web Management Console (e.g. "0.0.0.0:36080")
    #[serde(default = "default_web_listen_addr")]
    pub listen_addr: String,
    /// Static login password required to authenticate to the Web Management Console
    pub password: String,
    /// Login session cookie TTL in seconds (default: 28800 = 8h)
    #[serde(default = "default_session_ttl_secs")]
    pub session_ttl_secs: u64,
    /// Optional PEM certificate path for HTTPS Web Admin
    #[serde(default)]
    pub tls_cert_path: Option<String>,
    /// Optional PEM private key path for HTTPS Web Admin
    #[serde(default)]
    pub tls_key_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DatabaseConfig {
    /// Path to SQLite database file storing configs, routes, runtime states, and telemetry
    #[serde(default = "default_sqlite_path", alias = "path", alias = "db_path")]
    pub sqlite_path: String,
    /// Maximum historical completed/closed stream rows retained in SQLite
    #[serde(default = "default_retention_max_streams")]
    pub retention_max_streams: usize,
    /// Maximum operational/security event log rows retained in SQLite
    #[serde(default = "default_retention_max_events")]
    pub retention_max_events: usize,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            sqlite_path: default_sqlite_path(),
            retention_max_streams: default_retention_max_streams(),
            retention_max_events: default_retention_max_events(),
        }
    }
}

impl BootstrapConfig {
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read bootstrap config file: {}", path.display()))?;
        let cfg: BootstrapConfig = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML bootstrap config: {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.web.listen_addr.trim().is_empty() {
            bail!("web.listen_addr cannot be empty");
        }
        if self.web.password.is_empty() {
            bail!("web.password cannot be empty in server.toml");
        }
        if self.web.tls_cert_path.is_some() != self.web.tls_key_path.is_some() {
            bail!("web.tls_cert_path and web.tls_key_path must both be set or both omitted");
        }
        if self.database.sqlite_path.trim().is_empty() {
            bail!("database.sqlite_path cannot be empty");
        }
        Ok(())
    }
}

// ============================================================================
// 2. Runtime Configuration (Managed in Web UI & Stored in SQLite)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeConfig {
    /// Master switch controlling whether the WS proxy & Mail sync workers run
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub node: NodeConfig,
    pub ws: WsConfig,
    pub mail: MailConfig,
    #[serde(default)]
    pub routes: Vec<RouteEntry>,
}

#[allow(dead_code)]
pub type ServerConfig = RuntimeConfig;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Unique identifier for this Rust server node (e.g. "server_a")
    pub node_id: String,
    /// Known peer server node IDs sharing the same mailbox (e.g. ["server_b"])
    pub peer_nodes: Vec<String>,
    /// Optional override for `"localhost"` target routes (e.g. `"host.docker.internal"` inside Docker)
    #[serde(default, skip_serializing_if = "Option::is_none")]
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

impl Serialize for SourceHostRule {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsConfig {
    /// Listen address for External WebSocket Protocol (e.g. "0.0.0.0:36001")
    pub listen_addr: String,
    /// Shared authentication token required during WS AUTH handshake
    pub auth_token: String,
    /// Optional PEM certificate path to enable WSS (TLS 1.2/1.3)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_path: Option<String>,
    /// Optional PEM private key path to enable WSS (TLS 1.2/1.3)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_path: Option<String>,
    /// Optional incoming WebSocket client source IP / CIDR whitelist (omitted = unrestricted)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ips: Option<Vec<SourceHostRule>>,
    /// Optional incoming WebSocket client source TCP port whitelist (omitted = unrestricted)
    #[serde(
        default,
        deserialize_with = "deserialize_optional_ports",
        skip_serializing_if = "Option::is_none"
    )]
    pub source_ports: Option<Vec<u16>>,
    /// Maximum seconds allowed for AUTH handshake after TCP/TLS accept
    #[serde(default = "default_handshake_timeout_secs")]
    pub handshake_timeout_secs: u64,
    #[serde(default = "default_offline_queue_limit")]
    pub offline_queue_limit: usize,
    /// Maximum WebSocket frame/message size in bytes (default: 128 MiB)
    #[serde(default = "default_max_ws_frame_bytes")]
    pub max_ws_frame_bytes: usize,
}

impl WsConfig {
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

    /// Returns true if listener socket / TLS binding settings match `other`,
    /// meaning WS tokens and ACLs can be hot-updated without rebinding the TCP port.
    pub fn listener_binding_eq(&self, other: &Self) -> bool {
        self.listen_addr == other.listen_addr
            && self.tls_cert_path == other.tls_cert_path
            && self.tls_key_path == other.tls_key_path
            && self.max_ws_frame_bytes == other.max_ws_frame_bytes
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Fast polling interval (seconds) used automatically during active traffic windows (default: 30s)
    #[serde(default = "default_active_poll_interval_secs")]
    pub active_poll_interval_secs: u64,
    /// Duration (seconds) to remain in fast polling mode after last proxy traffic (default: 180s)
    #[serde(default = "default_active_window_secs")]
    pub active_window_secs: u64,
    /// Immediately flush newly queued outbound requests to Drafts without waiting for the next poll tick
    #[serde(default = "default_true")]
    pub immediate_outbound_flush: bool,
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
    #[serde(default = "default_proxy_connect_timeout_secs")]
    pub proxy_connect_timeout_secs: u64,
    #[serde(default = "default_proxy_initial_wait_ms")]
    pub proxy_initial_wait_ms: u64,
    #[serde(default = "default_proxy_session_idle_secs")]
    pub proxy_session_idle_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
        skip_serializing_if = "Option::is_none",
        alias = "port",
        alias = "target_ports"
    )]
    pub ports: Option<Vec<u16>>,
    /// Optional whitelist of allowed caller source IPs / CIDRs for this route; omitted = unrestricted
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ips: Option<Vec<SourceHostRule>>,
    /// Optional whitelist of allowed caller source TCP ports for this route; omitted = unrestricted
    #[serde(
        default,
        deserialize_with = "deserialize_optional_ports",
        skip_serializing_if = "Option::is_none"
    )]
    pub source_ports: Option<Vec<u16>>,
    /// Optional whitelist of allowed caller `source_id` or `src_node` identities; omitted = unrestricted
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_sources: Option<Vec<String>>,
    /// Optional human-readable description
    #[serde(default)]
    pub description: String,
    /// Whether this route is currently active
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl RouteEntry {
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

    pub fn allows_caller_identity(&self, caller_source_id: &str, caller_node_id: &str) -> bool {
        self.allowed_sources.as_ref().map_or(true, |allowed| {
            allowed
                .iter()
                .any(|item| item == caller_source_id || item == caller_node_id)
        })
    }
}

fn default_true() -> bool {
    true
}
fn default_web_listen_addr() -> String {
    "0.0.0.0:36080".to_string()
}
fn default_session_ttl_secs() -> u64 {
    28_800
}
fn default_sqlite_path() -> String {
    "./data/smtpp.db".to_string()
}
fn default_retention_max_streams() -> usize {
    5000
}
fn default_retention_max_events() -> usize {
    2000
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
    180
}
fn default_active_poll_interval_secs() -> u64 {
    30
}
fn default_active_window_secs() -> u64 {
    180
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
    360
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

    pub fn effective_active_poll_interval_secs(&self) -> u64 {
        self.active_poll_interval_secs
            .min(self.poll_interval_secs)
            .max(1)
    }
}

impl RuntimeConfig {
    /// Generates an initial unconfigured starter profile stored in a brand-new SQLite DB.
    /// Services remain paused (`enabled = false`) until the administrator configures or imports
    /// settings in the Web Management Console.
    pub fn default_starter_template() -> Self {
        let mut psk_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut psk_bytes);
        let mut tok_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut tok_bytes);

        Self {
            enabled: false,
            node: NodeConfig {
                node_id: "server_a".to_string(),
                peer_nodes: vec!["server_b".to_string()],
                localhost_alias: None,
            },
            ws: WsConfig {
                listen_addr: "0.0.0.0:36001".to_string(),
                auth_token: hex::encode(tok_bytes),
                tls_cert_path: None,
                tls_key_path: None,
                source_ips: None,
                source_ports: None,
                handshake_timeout_secs: default_handshake_timeout_secs(),
                offline_queue_limit: default_offline_queue_limit(),
                max_ws_frame_bytes: default_max_ws_frame_bytes(),
            },
            mail: MailConfig {
                driver: "imap".to_string(),
                imap_host: String::new(),
                imap_port: 993,
                imap_user: String::new(),
                imap_password: String::new(),
                drafts_folder: "Drafts".to_string(),
                accept_invalid_certs: false,
                mock_dir_path: "./.mock_drafts".to_string(),
                poll_interval_secs: 180,
                active_poll_interval_secs: 30,
                active_window_secs: 180,
                immediate_outbound_flush: true,
                poll_jitter_secs: 5,
                psk_hex: hex::encode(psk_bytes),
                max_attachment_bytes: DEFAULT_MAX_ATTACHMENT_BYTES,
                max_fragment_bytes: DEFAULT_MAX_FRAGMENT_BYTES,
                ack_timeout_secs: 360,
                max_retries: 3,
                draft_ttl_secs: 86_400,
                reassembly_timeout_secs: 600,
                dedup_window_size: 4096,
                proxy_connect_timeout_secs: 15,
                proxy_initial_wait_ms: 600,
                proxy_session_idle_secs: 300,
            },
            routes: vec![
                RouteEntry {
                    codename: "A_SERVER".to_string(),
                    owner_node: "server_a".to_string(),
                    client_ip: "localhost".to_string(),
                    ports: Some(vec![31001, 31002]),
                    source_ips: None,
                    source_ports: None,
                    allowed_sources: None,
                    description: "Zone A 服务器受限目标端口服务".to_string(),
                    enabled: true,
                },
                RouteEntry {
                    codename: "B_SERVER".to_string(),
                    owner_node: "server_b".to_string(),
                    client_ip: "localhost".to_string(),
                    ports: Some(vec![3000, 3001]),
                    source_ips: None,
                    source_ports: None,
                    allowed_sources: None,
                    description: "Zone B 服务器受限目标端口服务".to_string(),
                    enabled: true,
                },
            ],
        }
    }

    /// Normalizes empty optional strings to `None` before validation/persistence.
    pub fn sanitize(&mut self) {
        self.node.node_id = self.node.node_id.trim().to_string();
        self.node.peer_nodes = self
            .node
            .peer_nodes
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self.node.localhost_alias = self
            .node
            .localhost_alias
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        self.ws.listen_addr = self.ws.listen_addr.trim().to_string();
        self.ws.auth_token = self.ws.auth_token.trim().to_string();
        self.ws.tls_cert_path = self
            .ws
            .tls_cert_path
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.ws.tls_key_path = self
            .ws
            .tls_key_path
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if self.ws.source_ips.as_ref().map_or(false, |v| v.is_empty()) {
            self.ws.source_ips = None;
        }
        if self
            .ws
            .source_ports
            .as_ref()
            .map_or(false, |v| v.is_empty())
        {
            self.ws.source_ports = None;
        }

        self.mail.driver = self.mail.driver.trim().to_ascii_lowercase();
        self.mail.imap_host = self.mail.imap_host.trim().to_string();
        self.mail.imap_user = self.mail.imap_user.trim().to_string();
        self.mail.drafts_folder = self.mail.drafts_folder.trim().to_string();
        self.mail.mock_dir_path = self.mail.mock_dir_path.trim().to_string();
        self.mail.psk_hex = self.mail.psk_hex.trim().to_ascii_lowercase();
        if self.mail.active_poll_interval_secs == 0 {
            self.mail.active_poll_interval_secs = 30;
        }
        if self.mail.active_window_secs == 0 {
            self.mail.active_window_secs = 180;
        }

        for r in &mut self.routes {
            r.codename = r.codename.trim().to_string();
            r.owner_node = r.owner_node.trim().to_string();
            r.client_ip = r.client_ip.trim().to_string();
            r.description = r.description.trim().to_string();
            if r.ports.as_ref().map_or(false, |v| v.is_empty()) {
                r.ports = None;
            }
            if r.source_ips.as_ref().map_or(false, |v| v.is_empty()) {
                r.source_ips = None;
            }
            if r.source_ports.as_ref().map_or(false, |v| v.is_empty()) {
                r.source_ports = None;
            }
            if let Some(srcs) = r.allowed_sources.take() {
                let cleaned: Vec<String> = srcs
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !cleaned.is_empty() {
                    r.allowed_sources = Some(cleaned);
                }
            }
        }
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

    /// Returns active enabled routes mapped by codename.
    pub fn active_route_map(&self) -> HashMap<String, RouteEntry> {
        self.routes
            .iter()
            .filter(|r| r.enabled)
            .map(|r| (r.codename.clone(), r.clone()))
            .collect()
    }

    /// Validates runtime configuration. When `require_ready_to_run` is true (or `self.enabled` is true),
    /// strictly checks IMAP credentials and non-empty routes as well.
    pub fn validate(&self, require_ready_to_run: bool) -> Result<()> {
        let strict = require_ready_to_run || self.enabled;

        if self.node.node_id.trim().is_empty() {
            bail!("node.node_id 不能为空");
        }
        if self.node.peer_nodes.is_empty() {
            bail!("node.peer_nodes 至少需要指定一个对端节点");
        }
        if self.node.peer_nodes.contains(&self.node.node_id) {
            bail!("node.peer_nodes 不能包含本机 node_id '{}'", self.node.node_id);
        }
        let _ = self.decode_psk()?;

        if self.mail.poll_interval_secs == 0 {
            bail!("mail.poll_interval_secs 必须 >= 1 秒");
        }
        if self.mail.active_poll_interval_secs == 0 {
            bail!("mail.active_poll_interval_secs 必须 >= 1 秒");
        }
        if self.mail.max_fragment_bytes == 0 || self.mail.max_attachment_bytes < 20 * 1024 {
            bail!("mail.max_attachment_bytes 必须 >= 20480 且 max_fragment_bytes > 0");
        }

        match self.mail.driver.as_str() {
            "imap" => {
                if strict
                    && (self.mail.imap_host.trim().is_empty()
                        || self.mail.imap_user.trim().is_empty()
                        || self.mail.imap_password.is_empty())
                {
                    bail!(
                        "启用 IMAP 驱动时，mail.imap_host、mail.imap_user 与 mail.imap_password 不能为空"
                    );
                }
            }
            "dir" => {
                if self.mail.mock_dir_path.trim().is_empty() {
                    bail!("启用 dir 驱动时，mail.mock_dir_path 不能为空");
                }
            }
            other => bail!("不支持的 mail.driver '{}'（仅支持 'imap' 或 'dir'）", other),
        }

        if self.ws.listen_addr.trim().is_empty() {
            bail!("ws.listen_addr 不能为空");
        }
        if self.ws.auth_token.trim().is_empty() {
            bail!("ws.auth_token 不能为空");
        }
        if self.ws.tls_cert_path.is_some() != self.ws.tls_key_path.is_some() {
            bail!("ws.tls_cert_path 与 ws.tls_key_path 必须同时配置或同时留空");
        }
        validate_optional_port_list("ws.source_ports", &self.ws.source_ports)?;

        if strict && self.routes.is_empty() {
            bail!("启用服务时，目标路由表 routes 至少需要配置一条路由");
        }

        let mut valid_nodes: HashSet<&str> =
            self.node.peer_nodes.iter().map(|s| s.as_str()).collect();
        valid_nodes.insert(self.node.node_id.as_str());

        let mut seen_codenames = HashSet::new();
        for route in &self.routes {
            validate_single_route(route, &valid_nodes)?;
            if !seen_codenames.insert(route.codename.as_str()) {
                bail!("存在重复的路由目标代号 '{}'", route.codename);
            }
        }

        Ok(())
    }

    /// Generates a peer-node mirror configuration (swapping `node_id` <-> `peer_nodes[0]`)
    /// for quick export & one-click import on the peer server.
    pub fn to_peer_mirror(&self) -> Self {
        let mut cloned = self.clone();
        if let Some(first_peer) = cloned.node.peer_nodes.first().cloned() {
            let old_local = cloned.node.node_id.clone();
            cloned.node.node_id = first_peer.clone();
            cloned.node.peer_nodes[0] = old_local;
        }
        cloned
    }

    /// Exports runtime configuration to clean TOML text.
    pub fn to_exported_toml(&self) -> Result<String> {
        let body = toml::to_string_pretty(self).context("failed to serialize RuntimeConfig to TOML")?;
        Ok(format!(
            "# SMTPP v3.0 Web Runtime Configuration Export\n# Node: {}\n\n{}",
            self.node.node_id, body
        ))
    }

    /// Exports runtime configuration to pretty JSON text.
    pub fn to_exported_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).context("failed to serialize RuntimeConfig to JSON")
    }

    /// Parses an imported TOML or JSON configuration payload (auto-detecting format if omitted).
    pub fn parse_imported(raw_content: &str, format_hint: Option<&str>) -> Result<(Self, &'static str)> {
        let trimmed = raw_content.trim();
        if trimmed.is_empty() {
            bail!("导入的配置内容不能为空");
        }

        let hint = format_hint.unwrap_or("auto").trim().to_ascii_lowercase();
        let prefer_json = hint == "json" || (hint == "auto" && trimmed.starts_with('{'));

        let (mut cfg, detected_fmt) = if prefer_json {
            let parsed: RuntimeConfig = serde_json::from_str(trimmed)
                .context("JSON 配置解析失败，请检查字段格式")?;
            (parsed, "json")
        } else {
            let parsed: RuntimeConfig = toml::from_str(trimmed)
                .context("TOML 配置解析失败，请检查字段格式")?;
            (parsed, "toml")
        };

        cfg.sanitize();
        cfg.validate(false)?;
        Ok((cfg, detected_fmt))
    }

    /// Returns true if only routes or hot-updatable WS auth/ACL settings differ,
    /// allowing zero-downtime hot update without restarting WS listener or Mail worker.
    pub fn can_hot_swap_in_place(&self, next: &Self) -> bool {
        self.enabled == next.enabled
            && self.node == next.node
            && self.mail == next.mail
            && self.ws.listener_binding_eq(&next.ws)
    }
}

pub fn validate_single_route(route: &RouteEntry, valid_nodes: &HashSet<&str>) -> Result<()> {
    if route.codename.is_empty()
        || !route
            .codename
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        bail!(
            "无效的路由代号 '{}'：仅允许字母、数字、下划线 '_' 与连字符 '-'",
            route.codename
        );
    }
    if !valid_nodes.contains(route.owner_node.as_str()) {
        bail!(
            "路由 '{}' 的 owner_node '{}' 不在当前已知节点列表 {:?} 中",
            route.codename,
            route.owner_node,
            valid_nodes
        );
    }
    let target_host = route.client_ip.trim();
    if target_host.is_empty() || target_host.chars().any(|c| c.is_whitespace()) {
        bail!("路由 '{}' 的目标主机地址 client_ip '{}' 无效", route.codename, route.client_ip);
    }
    validate_optional_port_list(&format!("route '{}'.ports", route.codename), &route.ports)?;
    validate_optional_port_list(
        &format!("route '{}'.source_ports", route.codename),
        &route.source_ports,
    )?;
    Ok(())
}

fn validate_optional_port_list(label: &str, opt: &Option<Vec<u16>>) -> Result<()> {
    if let Some(ref list) = opt {
        if list.is_empty() {
            bail!("{} 不能为空数组；不限制端口请留空/省略该字段", label);
        }
        if list.contains(&0) {
            bail!("{} 包含无效端口号 0", label);
        }
    }
    Ok(())
}
