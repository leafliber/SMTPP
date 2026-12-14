use crate::config::MailConfig;
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use rustls::pki_types::ServerName;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::{debug, warn};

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
                let (mut session, has_uidplus, uid_validity) =
                    ImapDraftStorage::connect_and_select(&cfg)?;
                let uids = session
                    .uid_search("ALL")
                    .context("IMAP UID SEARCH ALL 失败")?;
                let count = uids.len();
                let _ = session.logout();
                Ok(format!(
                    "IMAPS 连接与草稿箱 '{}' 验证成功 (UIDVALIDITY={}, 当前草稿数={}, UIDPLUS={})",
                    cfg.drafts_folder, uid_validity, count, has_uidplus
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
}

impl ImapDraftStorage {
    pub fn new(cfg: MailConfig) -> Self {
        Self {
            cfg,
            conn_lock: Arc::new(Mutex::new(())),
        }
    }

    fn connect_and_select(
        cfg: &MailConfig,
    ) -> Result<(imap::Session<RustlsImapStream>, bool, u32)> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_cfg = if cfg.accept_invalid_certs {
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

        let server_name = ServerName::try_from(cfg.imap_host.clone())
            .map_err(|_| anyhow!("invalid IMAP hostname '{}'", cfg.imap_host))?;
        let tls_conn = rustls::ClientConnection::new(Arc::new(client_cfg), server_name)
            .context("failed to initialize rustls IMAPS client connection")?;

        let socket_addr = (cfg.imap_host.as_str(), cfg.imap_port)
            .to_socket_addrs()
            .with_context(|| format!("DNS lookup failed for {}:{}", cfg.imap_host, cfg.imap_port))?
            .next()
            .ok_or_else(|| anyhow!("no IP address resolved for '{}'", cfg.imap_host))?;

        let tcp = TcpStream::connect_timeout(&socket_addr, Duration::from_secs(20))
            .with_context(|| format!("TCP connect to {}:{} failed", cfg.imap_host, cfg.imap_port))?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(60)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(60)));

        let tls_stream = rustls::StreamOwned::new(tls_conn, tcp);
        let mut client = imap::Client::new(tls_stream);
        client
            .read_greeting()
            .context("failed to read IMAPS server greeting")?;

        let mut session = client
            .login(&cfg.imap_user, &cfg.imap_password)
            .map_err(|(err, _)| anyhow!("IMAP login failed for '{}': {}", cfg.imap_user, err))?;

        let caps = session
            .capabilities()
            .context("failed to query IMAP capabilities")?;
        let has_uidplus = caps.has_str("UIDPLUS");

        let mailbox = session
            .select(&cfg.drafts_folder)
            .with_context(|| format!("failed to SELECT folder '{}'", cfg.drafts_folder))?;
        let uid_validity = mailbox.uid_validity.unwrap_or(1);

        Ok((session, has_uidplus, uid_validity))
    }
}

#[async_trait]
impl DraftStorage for ImapDraftStorage {
    async fn append_draft(&self, raw_eml: String) -> Result<()> {
        let _guard = self.conn_lock.lock().await;
        let cfg = self.cfg.clone();

        tokio::task::spawn_blocking(move || -> Result<()> {
            let (mut session, _, _) = Self::connect_and_select(&cfg)?;
            let res = session
                .append(&cfg.drafts_folder, raw_eml.as_bytes())
                .with_context(|| format!("IMAP APPEND to '{}' failed", cfg.drafts_folder));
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

        tokio::task::spawn_blocking(move || -> Result<MailboxHeaderScan> {
            let (mut session, _, uid_validity) = Self::connect_and_select(&cfg)?;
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

            let all_uids = session
                .uid_search("ALL")
                .context("IMAP UID SEARCH ALL failed")?;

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

        tokio::task::spawn_blocking(move || -> Result<Option<Vec<u8>>> {
            let (mut session, _, _) = Self::connect_and_select(&cfg)?;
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

        tokio::task::spawn_blocking(move || -> Result<()> {
            let (mut session, has_uidplus, _) = Self::connect_and_select(&cfg)?;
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

