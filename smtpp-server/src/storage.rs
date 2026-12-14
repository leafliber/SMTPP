use crate::config::MailConfig;
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use base64::{
    engine::general_purpose::{STANDARD as BASE64_STD, STANDARD_NO_PAD as BASE64_NO_PAD},
    Engine as _,
};
use rustls::pki_types::ServerName;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

type RustlsImapStream = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

#[derive(Debug, Clone)]
pub struct DraftHeader {
    pub uid: u32,
    pub subject: String,
    pub created_epoch_secs: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct MailboxHeaderScan {
    pub uid_validity: u32,
    pub headers: Vec<DraftHeader>,
}

#[async_trait]
pub trait DraftStorage: Send + Sync {
    /// Writes a new RFC 5322 plaintext Base64 draft to the shared Drafts folder.
    async fn append_draft(&self, raw_eml: String) -> Result<()>;

    /// Lists draft headers. When `include_all_for_gc` is false, returns only UIDs > `last_seen_uid`
    /// (unless `UIDVALIDITY` changed, in which case all UIDs are returned).
    async fn scan_headers(
        &self,
        prev_uid_validity: u32,
        last_seen_uid: u32,
        include_all_for_gc: bool,
    ) -> Result<MailboxHeaderScan>;

    /// Fetches the complete raw RFC 5322 bytes of a specific draft by UID.
    async fn fetch_draft_body(&self, uid: u32) -> Result<Option<Vec<u8>>>;

    /// Marks the specified draft UID `\Deleted` and expunges it safely.
    async fn delete_draft(&self, uid: u32) -> Result<()>;
}

pub fn build_storage(cfg: &MailConfig) -> Result<Arc<dyn DraftStorage>> {
    match cfg.driver.as_str() {
        "imap" => Ok(Arc::new(ImapDraftStorage::new(cfg.clone()))),
        "dir" => Ok(Arc::new(DirDraftStorage::new(PathBuf::from(
            &cfg.mock_dir_path,
        ))?)),
        other => Err(anyhow!("unsupported storage driver: {}", other)),
    }
}

/// Tests connectivity and folder access for a candidate `MailConfig` from the Web Admin UI.
pub async fn test_mail_storage_connectivity(cfg: MailConfig) -> Result<String> {
    match cfg.driver.trim() {
        "imap" => {
            if cfg.imap_host.trim().is_empty()
                || cfg.imap_user.trim().is_empty()
                || cfg.imap_password.is_empty()
            {
                return Err(anyhow!(
                    "请先填写完整的 IMAP 服务器地址、邮箱账号与密码/授权码"
                ));
            }
            tokio::task::spawn_blocking(move || -> Result<String> {
                let (mut session, has_uidplus, uid_validity, exists_count, resolved_folder) =
                    ImapDraftStorage::connect_and_select(&cfg, None)?;
                let uids = list_all_folder_uids(&mut session, exists_count)?;
                let count = uids.len();
                let _ = session.logout();
                let decoded_name = decode_imap_utf7(&resolved_folder);
                let folder_label = if decoded_name != resolved_folder {
                    format!("{} [IMAP编码: {}]", decoded_name, resolved_folder)
                } else {
                    resolved_folder
                };
                Ok(format!(
                    "IMAPS 连接与草稿箱 '{}' 验证成功 (UIDVALIDITY={}, 当前草稿数={}, UIDPLUS={})",
                    folder_label, uid_validity, count, has_uidplus
                ))
            })
            .await
            .context("IMAP 连通性测试任务异常终止")?
        }
        "dir" => {
            let p = PathBuf::from(cfg.mock_dir_path.trim());
            if p.as_os_str().is_empty() {
                return Err(anyhow!("mock_dir_path 不能为空"));
            }
            std::fs::create_dir_all(&p)
                .with_context(|| format!("无法创建或访问本地模拟草稿目录 '{}'", p.display()))?;
            let count = std::fs::read_dir(&p)
                .map(|it| {
                    it.flatten()
                        .filter(|e| {
                            e.file_name()
                                .to_str()
                                .map_or(false, |s| s.ends_with(".eml"))
                        })
                        .count()
                })
                .unwrap_or(0);
            Ok(format!(
                "本地目录草稿驱动 '{}' 读写正常 (当前 .eml 草稿数={})",
                p.display(),
                count
            ))
        }
        other => Err(anyhow!("不支持的存储驱动 '{}'（仅支持 imap 或 dir）", other)),
    }
}

// ============================================================================
// 1. Real IMAPS Drafts Folder Storage Driver
// ============================================================================

pub struct ImapDraftStorage {
    cfg: MailConfig,
    /// Serializes IMAP sessions so this node never opens >1 concurrent IMAP connection
    conn_lock: Arc<Mutex<()>>,
    /// Caches auto-discovered wire folder name (e.g. `&g0l6P3ux-` for Chinese `草稿箱`)
    cached_wire_folder: Arc<StdMutex<Option<String>>>,
}

impl ImapDraftStorage {
    pub fn new(cfg: MailConfig) -> Self {
        Self {
            cfg,
            conn_lock: Arc::new(Mutex::new(())),
            cached_wire_folder: Arc::new(StdMutex::new(None)),
        }
    }

    fn connect_and_select(
        cfg: &MailConfig,
        folder_cache: Option<&Arc<StdMutex<Option<String>>>>,
    ) -> Result<(imap::Session<RustlsImapStream>, bool, u32, u32, String)> {
        let mut client = match Self::dial_imaps_greeting(&cfg.imap_host, cfg.imap_port, cfg.accept_invalid_certs) {
            Ok(c) => c,
            Err(primary_err) => {
                // Enterprise mail systems frequently expose Webmail on `mail.<domain>` (443 only)
                // and IMAPS on `imap.<domain>:993`. Auto-probe `imap.<domain>` if `mail.<domain>` fails!
                if let Some(rest) = cfg.imap_host.trim().strip_prefix("mail.") {
                    let alt_host = format!("imap.{}", rest);
                    match Self::dial_imaps_greeting(&alt_host, cfg.imap_port, cfg.accept_invalid_certs) {
                        Ok(c) => {
                            info!(
                                configured_host = %cfg.imap_host,
                                fallback_host = %alt_host,
                                "Configured mail.<domain> closed IMAPS greeting; automatically connected via imap.<domain>"
                            );
                            c
                        }
                        Err(_) => return Err(primary_err),
                    }
                } else {
                    return Err(primary_err);
                }
            }
        };

        let mut session = client
            .login(&cfg.imap_user, &cfg.imap_password)
            .map_err(|(err, _)| anyhow!("IMAP login failed for '{}': {}", cfg.imap_user, err))?;

        let (has_uidplus, has_id_cap) = {
            let caps = session
                .capabilities()
                .context("failed to query IMAP capabilities")?;
            (caps.has_str("UIDPLUS"), caps.has_str("ID"))
        };

        // Send RFC 2971 client ID when supported (required by several domestic enterprise mail servers)
        if has_id_cap {
            let _ = session.run_command_and_read_response(
                "ID (\"name\" \"SMTPP\" \"version\" \"3.0.0\" \"vendor\" \"SMTPP\")",
            );
        }

        let cached_opt = folder_cache
            .and_then(|c| c.lock().ok().and_then(|g| g.clone()));

        let (mailbox, resolved_folder) =
            resolve_and_select_drafts_folder(&mut session, &cfg.drafts_folder, cached_opt.as_deref())?;

        if let Some(cache) = folder_cache {
            if let Ok(mut guard) = cache.lock() {
                *guard = Some(resolved_folder.clone());
            }
        }

        let uid_validity = mailbox.uid_validity.unwrap_or(1);
        let exists_count = mailbox.exists;

        Ok((session, has_uidplus, uid_validity, exists_count, resolved_folder))
    }

    fn dial_imaps_greeting(
        host: &str,
        port: u16,
        accept_invalid_certs: bool,
    ) -> Result<imap::Client<RustlsImapStream>> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_cfg = if accept_invalid_certs {
            rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .context("failed to configure TLS protocol versions")?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier(provider)))
                .with_no_client_auth()
        } else {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .context("failed to configure TLS protocol versions")?
                .with_root_certificates(root_store)
                .with_no_client_auth()
        };

        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| anyhow!("invalid IMAP hostname '{}'", host))?;
        let tls_conn = rustls::ClientConnection::new(Arc::new(client_cfg), server_name)
            .context("failed to initialize rustls IMAPS client connection")?;

        let addrs: Vec<_> = (host, port)
            .to_socket_addrs()
            .with_context(|| format!("DNS lookup failed for {}:{}", host, port))?
            .collect();
        if addrs.is_empty() {
            return Err(anyhow!("no IP address resolved for '{}'", host));
        }

        // Prefer IPv4 addresses first so dual-stack hosts inside Docker bridges don't hit unreachable IPv6 routes
        let socket_addr = addrs
            .iter()
            .copied()
            .find(|a| a.is_ipv4())
            .unwrap_or(addrs[0]);

        let tcp = TcpStream::connect_timeout(&socket_addr, Duration::from_secs(20))
            .with_context(|| format!("TCP connect to {}:{} ({}) failed", host, port, socket_addr))?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(60)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(60)));

        let tls_stream = rustls::StreamOwned::new(tls_conn, tcp);
        let mut client = imap::Client::new(tls_stream);
        client
            .read_greeting()
            .with_context(|| format!("failed to read IMAPS server greeting from {}:{}", host, port))?;
        Ok(client)
    }
}

#[async_trait]
impl DraftStorage for ImapDraftStorage {
    async fn append_draft(&self, raw_eml: String) -> Result<()> {
        let _guard = self.conn_lock.lock().await;
        let cfg = self.cfg.clone();
        let cache = Arc::clone(&self.cached_wire_folder);

        tokio::task::spawn_blocking(move || -> Result<()> {
            let (mut session, _, _, _, resolved_folder) =
                Self::connect_and_select(&cfg, Some(&cache))?;
            let res = session
                .append(&resolved_folder, raw_eml.as_bytes())
                .with_context(|| format!("IMAP APPEND to '{}' failed", resolved_folder));
            let _ = session.logout();
            res
        })
        .await
        .context("IMAP append task panicked")?
    }

    async fn scan_headers(
        &self,
        prev_uid_validity: u32,
        last_seen_uid: u32,
        include_all_for_gc: bool,
    ) -> Result<MailboxHeaderScan> {
        let _guard = self.conn_lock.lock().await;
        let cfg = self.cfg.clone();
        let cache = Arc::clone(&self.cached_wire_folder);

        tokio::task::spawn_blocking(move || -> Result<MailboxHeaderScan> {
            let (mut session, _, uid_validity, exists_count, _) =
                Self::connect_and_select(&cfg, Some(&cache))?;
            let effective_last_uid = if prev_uid_validity != 0 && prev_uid_validity != uid_validity {
                warn!(
                    prev = prev_uid_validity,
                    current = uid_validity,
                    "IMAP UIDVALIDITY changed; resetting incremental UID cursor to 0"
                );
                0
            } else if include_all_for_gc {
                0
            } else {
                last_seen_uid
            };

            let all_uids = list_all_folder_uids(&mut session, exists_count)?;

            let mut target_uids: Vec<u32> = all_uids
                .into_iter()
                .filter(|&uid| uid > effective_last_uid)
                .collect();
            target_uids.sort_unstable();

            let mut headers = Vec::with_capacity(target_uids.len());
            // Fetch headers in bounded batches of 64 UIDs to avoid oversized IMAP commands
            for chunk in target_uids.chunks(64) {
                let uid_set = chunk
                    .iter()
                    .map(|u| u.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                let fetches = session
                    .uid_fetch(&uid_set, "(UID BODY.PEEK[HEADER])")
                    .context("IMAP UID FETCH HEADER failed")?;

                for fetch in fetches.iter() {
                    if let (Some(uid), Some(raw_hdr)) = (fetch.uid, fetch.header()) {
                        let (subject, created_epoch_secs) = parse_rfc5322_header_fields(raw_hdr);
                        headers.push(DraftHeader {
                            uid,
                            subject,
                            created_epoch_secs,
                        });
                    }
                }
            }

            headers.sort_by_key(|h| h.uid);
            let _ = session.logout();
            Ok(MailboxHeaderScan {
                uid_validity,
                headers,
            })
        })
        .await
        .context("IMAP header scan task panicked")?
    }

    async fn fetch_draft_body(&self, uid: u32) -> Result<Option<Vec<u8>>> {
        let _guard = self.conn_lock.lock().await;
        let cfg = self.cfg.clone();
        let cache = Arc::clone(&self.cached_wire_folder);

        tokio::task::spawn_blocking(move || -> Result<Option<Vec<u8>>> {
            let (mut session, _, _, _, _) = Self::connect_and_select(&cfg, Some(&cache))?;
            let fetches = session
                .uid_fetch(uid.to_string(), "(UID BODY.PEEK[])")
                .with_context(|| format!("IMAP UID FETCH BODY for UID {} failed", uid))?;

            let body = fetches
                .iter()
                .find(|f| f.uid == Some(uid))
                .and_then(|f| f.body().map(|b| b.to_vec()));

            let _ = session.logout();
            Ok(body)
        })
        .await
        .context("IMAP fetch body task panicked")?
    }

    async fn delete_draft(&self, uid: u32) -> Result<()> {
        let _guard = self.conn_lock.lock().await;
        let cfg = self.cfg.clone();
        let cache = Arc::clone(&self.cached_wire_folder);

        tokio::task::spawn_blocking(move || -> Result<()> {
            let (mut session, has_uidplus, _, _, _) =
                Self::connect_and_select(&cfg, Some(&cache))?;
            session
                .uid_store(uid.to_string(), "+FLAGS.SILENT (\\Deleted)")
                .with_context(|| format!("IMAP UID STORE \\Deleted failed for UID {}", uid))?;

            if has_uidplus {
                debug!(uid, "Expunging consumed draft via RFC 4315 UID EXPUNGE");
                session
                    .uid_expunge(uid.to_string())
                    .with_context(|| format!("IMAP UID EXPUNGE failed for UID {}", uid))?;
            } else {
                debug!(uid, "Server lacks UIDPLUS; falling back to standard EXPUNGE");
                session.expunge().context("IMAP EXPUNGE failed")?;
            }

            let _ = session.logout();
            Ok(())
        })
        .await
        .context("IMAP delete draft task panicked")?
    }
}

// ============================================================================
// 2. Local Shared-Directory Mock Drafts Driver (Zero-Mailbox Local E2E Testing)
// ============================================================================

pub struct DirDraftStorage {
    dir: PathBuf,
    io_lock: Arc<Mutex<()>>,
}

impl DirDraftStorage {
    pub fn new(dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create mock drafts dir: {}", dir.display()))?;
        Ok(Self {
            dir,
            io_lock: Arc::new(Mutex::new(())),
        })
    }

    fn allocate_next_uid(&self) -> Result<u32> {
        // Scan highest existing UID and atomically reserve via exclusive file creation
        loop {
            let mut max_uid = 0u32;
            for entry in std::fs::read_dir(&self.dir)? {
                let entry = entry?;
                let name = entry.file_name();
                if let Some(s) = name.to_str() {
                    if let Some(stem) = s.strip_suffix(".eml").or_else(|| s.strip_suffix(".tmp")) {
                        if let Ok(id) = stem.parse::<u32>() {
                            max_uid = max_uid.max(id);
                        }
                    }
                }
            }
            let candidate = max_uid + 1;
            let tmp_path = self.dir.join(format!("{:010}.tmp", candidate));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
            {
                Ok(_) => return Ok(candidate),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }
}

#[async_trait]
impl DraftStorage for DirDraftStorage {
    async fn append_draft(&self, raw_eml: String) -> Result<()> {
        let _guard = self.io_lock.lock().await;
        let uid = self.allocate_next_uid()?;
        let tmp_path = self.dir.join(format!("{:010}.tmp", uid));
        let final_path = self.dir.join(format!("{:010}.eml", uid));
        tokio::fs::write(&tmp_path, raw_eml.as_bytes()).await?;
        tokio::fs::rename(&tmp_path, &final_path).await?;
        Ok(())
    }

    async fn scan_headers(
        &self,
        _prev_uid_validity: u32,
        last_seen_uid: u32,
        include_all_for_gc: bool,
    ) -> Result<MailboxHeaderScan> {
        let _guard = self.io_lock.lock().await;
        let threshold = if include_all_for_gc { 0 } else { last_seen_uid };
        let mut entries = tokio::fs::read_dir(&self.dir).await?;
        let mut headers = Vec::new();

        while let Some(entry) = entries.next_entry().await? {
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            let Some(stem) = name_str.strip_suffix(".eml") else {
                continue;
            };
            let Ok(uid) = stem.parse::<u32>() else {
                continue;
            };
            if uid <= threshold {
                continue;
            }
            if let Ok(raw) = tokio::fs::read(entry.path()).await {
                let hdr_slice = extract_header_slice(&raw);
                let (subject, created_epoch_secs) = parse_rfc5322_header_fields(hdr_slice);
                headers.push(DraftHeader {
                    uid,
                    subject,
                    created_epoch_secs,
                });
            }
        }

        headers.sort_by_key(|h| h.uid);
        Ok(MailboxHeaderScan {
            uid_validity: 1,
            headers,
        })
    }

    async fn fetch_draft_body(&self, uid: u32) -> Result<Option<Vec<u8>>> {
        let path = self.dir.join(format!("{:010}.eml", uid));
        match tokio::fs::read(&path).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    async fn delete_draft(&self, uid: u32) -> Result<()> {
        let path = self.dir.join(format!("{:010}.eml", uid));
        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

fn extract_header_slice(raw: &[u8]) -> &[u8] {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        &raw[..pos + 2]
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        &raw[..pos + 1]
    } else {
        raw
    }
}

/// Parses `Subject` and `Date` from RFC 5322 header bytes, supporting folded header lines.
pub fn parse_rfc5322_header_fields(raw_header: &[u8]) -> (String, Option<u64>) {
    let text = String::from_utf8_lossy(raw_header);
    let mut unfolded_lines: Vec<String> = Vec::new();

    for line in text.lines() {
        let clean = line.trim_end_matches('\r');
        if clean.is_empty() {
            break;
        }
        if (clean.starts_with(' ') || clean.starts_with('\t')) && !unfolded_lines.is_empty() {
            let last = unfolded_lines.last_mut().unwrap();
            last.push(' ');
            last.push_str(clean.trim());
        } else {
            unfolded_lines.push(clean.to_string());
        }
    }

    let mut subject = String::new();
    let mut created_epoch_secs = None;

    for line in unfolded_lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("subject") {
                subject = v.trim().to_string();
            } else if k.eq_ignore_ascii_case("date") {
                if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(v.trim()) {
                    let ts = dt.timestamp();
                    if ts >= 0 {
                        created_epoch_secs = Some(ts as u64);
                    }
                }
            }
        }
    }

    (subject, created_epoch_secs)
}

#[derive(Debug)]
struct InsecureCertVerifier(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Resolves and `SELECT`s the target Drafts folder, supporting:
/// 1. Direct Chinese folder names (automatically encoded to RFC 3501 Modified UTF-7, e.g. `草稿箱` -> `&g0l6P3ux-`)
/// 2. Automatic discovery via `LIST "" "*"` (`\Drafts` attribute or localized `草稿箱` / `草稿` / `Draft` / `Drafts`)
///    when `"Drafts"` does not exist on domestic enterprise mail servers (e.g. Richmail / Coremail / 139 / 163).
fn resolve_and_select_drafts_folder(
    session: &mut imap::Session<RustlsImapStream>,
    configured_folder: &str,
    cached_wire: Option<&str>,
) -> Result<(imap::types::Mailbox, String)> {
    if let Some(cached) = cached_wire {
        if let Ok(mb) = session.select(cached) {
            return Ok((mb, cached.to_string()));
        }
    }

    let trimmed = configured_folder.trim();
    let primary_wire = encode_imap_utf7_if_needed(trimmed);

    let first_err = if !primary_wire.is_empty() && !primary_wire.eq_ignore_ascii_case("auto") {
        match session.select(&primary_wire) {
            Ok(mb) => return Ok((mb, primary_wire)),
            Err(e) => Some(e),
        }
    } else {
        None
    };

    // Query actual folder list from the IMAP server to auto-discover Drafts or provide diagnostics
    let mut discovered: Vec<(String, String, bool)> = Vec::new();
    if let Ok(names) = session.list(Some(""), Some("*")) {
        for n in names.iter() {
            let raw = n.name().to_string();
            let decoded = decode_imap_utf7(&raw);
            let has_draft_attr = n
                .attributes()
                .iter()
                .any(|a| format!("{:?}", a).to_ascii_lowercase().contains("draft"));
            discovered.push((raw, decoded, has_draft_attr));
        }
    }

    let lower_cfg = trimmed.to_ascii_lowercase();
    let is_draft_intent = trimmed.is_empty()
        || lower_cfg == "auto"
        || lower_cfg == "drafts"
        || lower_cfg == "draft"
        || lower_cfg == "[gmail]/drafts"
        || lower_cfg == "&g0l6p3ux-"
        || lower_cfg == "&g0l6pw-"
        || trimmed == "草稿箱"
        || trimmed == "草稿";

    let mut candidates: Vec<String> = Vec::new();

    // Exact case-insensitive match against discovered raw or decoded folder names
    for (raw, decoded, _) in &discovered {
        if raw.eq_ignore_ascii_case(trimmed) || decoded.eq_ignore_ascii_case(trimmed) {
            if !candidates.contains(raw) {
                candidates.push(raw.clone());
            }
        }
    }

    if is_draft_intent {
        // 1. RFC 6154 \Drafts SPECIAL-USE attribute
        for (raw, _, has_draft_attr) in &discovered {
            if *has_draft_attr && !candidates.contains(raw) {
                candidates.push(raw.clone());
            }
        }
        // 2. Common Chinese & English Drafts folder names (full name or leaf after '/' or '.')
        for (raw, decoded, _) in &discovered {
            let leaf = decoded
                .rsplit(['/', '.'])
                .next()
                .unwrap_or(decoded.as_str())
                .trim();
            let leaf_lower = leaf.to_ascii_lowercase();
            if (leaf == "草稿箱"
                || leaf == "草稿"
                || leaf_lower == "drafts"
                || leaf_lower == "draft")
                && !candidates.contains(raw)
            {
                candidates.push(raw.clone());
            }
        }
        // 3. Fallback standard wire names in case LIST output was restricted
        for fallback in [
            "&g0l6P3ux-",
            "&g0l6Pw-",
            "Draft",
            "Drafts",
            "INBOX.Drafts",
            "INBOX/Drafts",
        ] {
            let s = fallback.to_string();
            if s != primary_wire && !candidates.contains(&s) {
                candidates.push(s);
            }
        }
    }

    for cand in candidates {
        if let Ok(mb) = session.select(&cand) {
            let decoded = decode_imap_utf7(&cand);
            info!(
                configured = %trimmed,
                resolved_wire = %cand,
                resolved_display = %decoded,
                "Auto-resolved IMAP Drafts folder"
            );
            return Ok((mb, cand));
        }
    }

    let available_desc = if discovered.is_empty() {
        "未能通过 LIST 获取文件夹列表".to_string()
    } else {
        discovered
            .iter()
            .map(|(raw, dec, is_dr)| {
                let tag = if *is_dr { " [\\Drafts]" } else { "" };
                if raw == dec {
                    format!("{}{}", raw, tag)
                } else {
                    format!("{} ({}){}", dec, raw, tag)
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };

    let base_err = first_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "folder not found".to_string());
    Err(anyhow!(
        "无法打开草稿箱文件夹 '{}' ({})；当前邮箱可用文件夹: [{}]",
        trimmed,
        base_err,
        available_desc
    ))
}

/// Encodes non-ASCII folder names (such as `草稿箱`) into RFC 3501 Section 5.1.3 Modified UTF-7.
/// Pure ASCII inputs (e.g. `Drafts` or already-encoded `&g0l6P3ux-`) are preserved as-is.
pub fn encode_imap_utf7_if_needed(input: &str) -> String {
    if input.is_ascii() {
        return input.to_string();
    }
    let mut out = String::new();
    let mut utf16_buf: Vec<u8> = Vec::new();

    let flush_utf16 = |buf: &mut Vec<u8>, dst: &mut String| {
        if !buf.is_empty() {
            let b64 = BASE64_NO_PAD.encode(&buf).replace('/', ",");
            dst.push('&');
            dst.push_str(&b64);
            dst.push('-');
            buf.clear();
        }
    };

    for ch in input.chars() {
        let code = ch as u32;
        if (0x20..=0x7e).contains(&code) {
            flush_utf16(&mut utf16_buf, &mut out);
            if ch == '&' {
                out.push_str("&-");
            } else {
                out.push(ch);
            }
        } else {
            let mut u16_pair = [0u16; 2];
            for u in ch.encode_utf16(&mut u16_pair) {
                utf16_buf.extend_from_slice(&u.to_be_bytes());
            }
        }
    }
    flush_utf16(&mut utf16_buf, &mut out);
    out
}

/// Decodes RFC 3501 Modified UTF-7 mailbox names (e.g. `&g0l6P3ux-` -> `草稿箱`) for display & matching.
pub fn decode_imap_utf7(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::new();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == b'-') {
                if rel_end == 0 {
                    out.push('&');
                } else {
                    let b64_mod =
                        String::from_utf8_lossy(&bytes[i + 1..i + 1 + rel_end]).replace(',', "/");
                    let pad = (4 - (b64_mod.len() % 4)) % 4;
                    let padded = format!("{}{}", b64_mod, "=".repeat(pad));
                    if let Ok(decoded_bytes) = BASE64_STD.decode(padded.as_bytes()) {
                        if decoded_bytes.len() % 2 == 0 {
                            let u16s: Vec<u16> = decoded_bytes
                                .chunks_exact(2)
                                .map(| pair| u16::from_be_bytes([pair[0], pair[1]]))
                                .collect();
                            out.push_str(&String::from_utf16_lossy(&u16s));
                        } else {
                            out.push_str(&String::from_utf8_lossy(&bytes[i..=i + 1 + rel_end]));
                        }
                    } else {
                        out.push_str(&String::from_utf8_lossy(&bytes[i..=i + 1 + rel_end]));
                    }
                }
                i += rel_end + 2;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Lists all message UIDs in the currently selected folder using `FETCH 1:* (UID)` when `exists_count > 0`.
/// Avoids `UID SEARCH ALL` because domestic enterprise servers (such as Richmail / 139) emit a trailing
/// space before `\r\n` on `* SEARCH ... \r\n` that trips `imap-proto`'s strict parser.
fn list_all_folder_uids(
    session: &mut imap::Session<RustlsImapStream>,
    exists_count: u32,
) -> Result<Vec<u32>> {
    if exists_count == 0 {
        return Ok(Vec::new());
    }
    match session.fetch("1:*", "(UID)") {
        Ok(fetches) => {
            let mut uids: Vec<u32> = fetches.iter().filter_map(|f| f.uid).collect();
            uids.sort_unstable();
            uids.dedup();
            Ok(uids)
        }
        Err(fetch_err) => match session.uid_search("ALL") {
            Ok(set) => {
                let mut uids: Vec<u32> = set.into_iter().collect();
                uids.sort_unstable();
                Ok(uids)
            }
            Err(_) => Err(anyhow!("IMAP FETCH 1:* (UID) failed: {}", fetch_err)),
        },
    }
}



