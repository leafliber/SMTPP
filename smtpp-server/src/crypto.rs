use crate::protocol::{BundleManifest, MailBundle, ManifestFrame};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

/// IMBP/2.0 Binary Attachment Wire Magic
pub const WIRE_MAGIC_V2: &[u8; 4] = b"SM2\0";
/// Fixed wire encryption overhead: 4 (Magic) + 12 (Nonce) + 4 (ManifestLen) + 16 (Poly1305 Tag) = 36 bytes
pub const WIRE_FIXED_OVERHEAD: usize = 36;
pub const SUBJECT_PREFIX: &str = "Draft-Memo-";

#[derive(Clone)]
pub struct CryptoEngine {
    enc_key: [u8; 32],
    route_key: [u8; 32],
}

impl CryptoEngine {
    pub fn new(master_psk: &[u8; 32]) -> Self {
        let enc_key = derive_subkey(master_psk, b"SMTPP-v1-AEAD-KEY");
        let route_key = derive_subkey(master_psk, b"SMTPP-v1-ROUTE-KEY");
        Self { enc_key, route_key }
    }

    /// Generates a blinded Subject routing token `<16hex_nonce>-<16hex_hmac>`
    /// and the full RFC 5322 Subject line `Draft-Memo-<token>`.
    pub fn make_subject_for_node(&self, dst_node: &str) -> (String, String) {
        let mut route_nonce = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut route_nonce);
        let tag = self.compute_route_tag(&route_nonce, dst_node);
        let token = format!("{}-{}", hex::encode(route_nonce), hex::encode(tag));
        let subject = format!("{}{}", SUBJECT_PREFIX, token);
        (token, subject)
    }

    /// Checks whether an email Subject line carries a valid blinded routing tag
    /// addressed to `candidate_node`. Returns `Some(subject_token)` on match.
    pub fn match_subject_for_node(&self, subject: &str, candidate_node: &str) -> Option<String> {
        let trimmed = subject.trim();
        let token = trimmed.strip_prefix(SUBJECT_PREFIX)?.trim();
        if token.len() != 33 || token.as_bytes()[16] != b'-' {
            return None;
        }
        let nonce_hex = &token[..16];
        let tag_hex = &token[17..];

        let nonce_bytes = hex::decode(nonce_hex).ok()?;
        let claimed_tag = hex::decode(tag_hex).ok()?;
        if nonce_bytes.len() != 8 || claimed_tag.len() != 8 {
            return None;
        }

        let expected_tag = self.compute_route_tag(&nonce_bytes, candidate_node);
        if constant_time_eq(&claimed_tag, &expected_tag) {
            Some(token.to_string())
        } else {
            None
        }
    }

    /// Checks whether an email Subject belongs to ANY configured node.
    /// Used strictly to garbage-collect expired SMTPP drafts without touching human drafts.
    pub fn is_known_smtpp_subject(&self, subject: &str, known_nodes: &[String]) -> bool {
        known_nodes
            .iter()
            .any(|node| self.match_subject_for_node(subject, node).is_some())
    }

    /// Encodes `[u32 BE manifest_len][manifest JSON][raw_payload_blob]`, AEAD-encrypts with
    /// `ChaCha20-Poly1305` (using `subject_token` as AAD), and wraps the encrypted binary
    /// as a standard RFC 5322 `multipart/mixed` file attachment (`application/octet-stream`).
    ///
    /// Returns `(subject_token, binary_attachment_size, raw_eml_string)`.
    pub fn encrypt_bundle_to_eml(
        &self,
        mailbox_addr: &str,
        bundle: &MailBundle,
    ) -> Result<(String, usize, String)> {
        let (subject_token, subject) = self.make_subject_for_node(&bundle.manifest.dst_node);
        let manifest_bytes =
            serde_json::to_vec(&bundle.manifest).context("failed to serialize BundleManifest")?;

        if manifest_bytes.len() > u32::MAX as usize {
            bail!("BundleManifest exceeds u32::MAX bytes");
        }

        let mut plaintext =
            Vec::with_capacity(4 + manifest_bytes.len() + bundle.raw_payload_blob.len());
        plaintext.extend_from_slice(&(manifest_bytes.len() as u32).to_be_bytes());
        plaintext.extend_from_slice(&manifest_bytes);
        plaintext.extend_from_slice(&bundle.raw_payload_blob);

        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.enc_key));
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plaintext,
                    aad: subject_token.as_bytes(),
                },
            )
            .map_err(|e| anyhow!("ChaCha20-Poly1305 encryption failed: {}", e))?;

        // Free pre-encryption plaintext buffer promptly for large 45 MiB payloads
        drop(plaintext);

        let attachment_len = 4 + 12 + ciphertext.len();
        let mut wire = Vec::with_capacity(attachment_len);
        wire.extend_from_slice(WIRE_MAGIC_V2);
        wire.extend_from_slice(&nonce_bytes);
        wire.extend_from_slice(&ciphertext);
        drop(ciphertext);

        let b64 = BASE64_STD.encode(&wire);
        drop(wire);
        let wrapped_b64 = wrap_base64_76(&b64);
        drop(b64);

        let mut boundary_rand = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut boundary_rand);
        let boundary = format!("smtpp-mime-{}", hex::encode(boundary_rand));

        let short_id: String = bundle
            .manifest
            .bundle_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(10)
            .collect();
        let filename = format!("bundle-{}.bin", short_id);

        let addr = if mailbox_addr.contains('@') {
            mailbox_addr
        } else {
            "smtpp-bus@localhost"
        };
        let rfc2822_date = chrono::Utc::now().to_rfc2822();
        let msg_uid = Uuid::new_v4();

        let eml = format!(
            "From: {addr}\r\n\
             To: {addr}\r\n\
             Subject: {subject}\r\n\
             Date: {rfc2822_date}\r\n\
             Message-ID: <{msg_uid}@smtpp.internal>\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\
             \r\n\
             --{boundary}\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: 7bit\r\n\
             \r\n\
             Draft attachment synchronized.\r\n\
             \r\n\
             --{boundary}\r\n\
             Content-Type: application/octet-stream; name=\"{filename}\"\r\n\
             Content-Disposition: attachment; filename=\"{filename}\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             {wrapped_b64}\r\n\
             --{boundary}--\r\n"
        );

        Ok((subject_token, attachment_len, eml))
    }

    /// Extracts the binary attachment from an RFC 5322 `multipart/mixed` draft,
    /// verifies `max_attachment_bytes` bounds, authenticates & decrypts `SM2\0` AEAD ciphertext
    /// (bound to `subject_token` as AAD), and unpacks `MailBundle` (`manifest` + `raw_payload_blob`).
    pub fn decrypt_bundle_from_eml(
        &self,
        subject_token: &str,
        raw_eml: &[u8],
        max_attachment_bytes: usize,
    ) -> Result<(MailBundle, usize)> {
        let wire = extract_mime_attachment_bytes(raw_eml)?;
        let attachment_len = wire.len();

        // Guard against oversized attachment bombs (allow 64 KiB slack for small config mismatches)
        if attachment_len > max_attachment_bytes.saturating_add(65536) {
            bail!(
                "attachment binary size ({} bytes) exceeds max_attachment_bytes limit ({} bytes)",
                attachment_len,
                max_attachment_bytes
            );
        }

        if attachment_len < WIRE_FIXED_OVERHEAD {
            bail!("encrypted attachment too short ({} bytes)", attachment_len);
        }
        if &wire[..4] != WIRE_MAGIC_V2 {
            bail!("invalid SMTPP IMBP/2.0 attachment magic header (expected SM2\\0)");
        }

        let nonce = Nonce::from_slice(&wire[4..16]);
        let ciphertext = &wire[16..];

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.enc_key));
        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: subject_token.as_bytes(),
                },
            )
            .map_err(|e| anyhow!("ChaCha20-Poly1305 authentication/decryption failed: {}", e))?;

        drop(wire);

        if plaintext.len() < 4 {
            bail!("decrypted IMBP/2.0 payload missing manifest length prefix");
        }
        let manifest_len =
            u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]) as usize;
        let payload_start = 4usize
            .checked_add(manifest_len)
            .ok_or_else(|| anyhow!("manifest length overflow"))?;
        if payload_start > plaintext.len() {
            bail!(
                "corrupted IMBP/2.0 container: manifest_len {} exceeds plaintext size {}",
                manifest_len,
                plaintext.len()
            );
        }

        let manifest: BundleManifest = serde_json::from_slice(&plaintext[4..payload_start])
            .context("failed to parse decrypted BundleManifest JSON")?;
        let raw_payload_blob = plaintext[payload_start..].to_vec();

        // Validate every ProxyOpen / ProxyData offset & length against raw_payload_blob bounds
        for frame in &manifest.frames {
            let (off, len) = match frame {
                ManifestFrame::ProxyOpen(meta) => (meta.payload_offset, meta.payload_len),
                ManifestFrame::ProxyData(meta) => (meta.payload_offset, meta.payload_len),
                ManifestFrame::ProxyClose(_) => continue,
            };
            let end = off
                .checked_add(len)
                .ok_or_else(|| anyhow!("ManifestFrame payload offset overflow"))?;
            if end > raw_payload_blob.len() {
                bail!(
                    "ManifestFrame slice [{}..{}] out of bounds for blob len {}",
                    off,
                    end,
                    raw_payload_blob.len()
                );
            }
        }

        Ok((
            MailBundle {
                manifest,
                raw_payload_blob,
            },
            attachment_len,
        ))
    }

    fn compute_route_tag(&self, route_nonce: &[u8], node_id: &str) -> [u8; 8] {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.route_key)
            .expect("HMAC accepts 32-byte key");
        mac.update(route_nonce);
        mac.update(b":");
        mac.update(node_id.as_bytes());
        let full = mac.finalize().into_bytes();
        let mut out = [0u8; 8];
        out.copy_from_slice(&full[..8]);
        out
    }
}

/// Parses an RFC 5322 `multipart/mixed` message and Base64-decodes the binary attachment part.
fn extract_mime_attachment_bytes(raw_eml: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(raw_eml)
        .map(std::borrow::Cow::Borrowed)
        .unwrap_or_else(|_| String::from_utf8_lossy(raw_eml));

    let (top_headers, body) = split_headers_and_body(&text)
        .ok_or_else(|| anyhow!("malformed RFC 5322 draft: missing header/body separator"))?;

    let boundary = extract_mime_boundary(top_headers)
        .ok_or_else(|| anyhow!("missing multipart MIME boundary in draft Content-Type header"))?;

    let delim = format!("--{}", boundary);
    for raw_part in body.split(&delim).skip(1) {
        let trimmed_start = raw_part.trim_start_matches(['\r', '\n']);
        if raw_part.starts_with("--") || trimmed_start.is_empty() {
            continue;
        }
        let Some((part_hdrs, part_body)) = split_headers_and_body(trimmed_start) else {
            continue;
        };

        let hdr_lower = unfold_headers(part_hdrs).to_ascii_lowercase();
        let is_attachment = hdr_lower.contains("content-disposition: attachment")
            || hdr_lower.contains("content-disposition:attachment")
            || hdr_lower.contains("application/octet-stream");

        if !is_attachment {
            continue;
        }

        let clean_b64: Vec<u8> = part_body
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();

        let decoded = BASE64_STD
            .decode(&clean_b64)
            .context("failed to Base64-decode MIME attachment body")?;
        return Ok(decoded);
    }

    bail!("no binary attachment MIME part found in draft")
}

fn split_headers_and_body(raw: &str) -> Option<(&str, &str)> {
    if let Some(idx) = raw.find("\r\n\r\n") {
        Some((&raw[..idx], &raw[idx + 4..]))
    } else if let Some(idx) = raw.find("\n\n") {
        Some((&raw[..idx], &raw[idx + 2..]))
    } else {
        None
    }
}

fn unfold_headers(raw_headers: &str) -> String {
    let mut out = String::with_capacity(raw_headers.len());
    for (i, line) in raw_headers.lines().enumerate() {
        let clean = line.trim_end_matches('\r');
        if i > 0 && (clean.starts_with(' ') || clean.starts_with('\t')) {
            out.push(' ');
            out.push_str(clean.trim());
        } else {
            if i > 0 {
                out.push('\n');
            }
            out.push_str(clean);
        }
    }
    out
}

fn extract_mime_boundary(raw_headers: &str) -> Option<String> {
    let unfolded = unfold_headers(raw_headers);
    for line in unfolded.lines() {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("content-type") {
            continue;
        }
        for param in val.split(';').skip(1) {
            let Some((pk, pv)) = param.trim().split_once('=') else {
                continue;
            };
            if pk.trim().eq_ignore_ascii_case("boundary") {
                let b = pv.trim().trim_matches('"').trim_matches('\'');
                if !b.is_empty() {
                    return Some(b.to_string());
                }
            }
        }
    }
    None
}

fn derive_subkey(master_psk: &[u8; 32], context_label: &[u8]) -> [u8; 32] {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(master_psk).expect("HMAC accepts 32-byte key");
    mac.update(context_label);
    let result = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    key.copy_from_slice(&result);
    key
}

fn wrap_base64_76(b64: &str) -> String {
    let mut out = String::with_capacity(b64.len() + (b64.len() / 76) * 2 + 2);
    for (idx, chunk) in b64.as_bytes().chunks(76).enumerate() {
        if idx > 0 {
            out.push_str("\r\n");
        }
        out.push_str(std::str::from_utf8(chunk).expect("base64 is valid ASCII"));
    }
    out
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
