use crate::protocol::MailBundle;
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

pub const WIRE_MAGIC: &[u8; 4] = b"SM1\0";
pub const SUBJECT_PREFIX: &str = "Draft-Memo-";
pub const ARMOR_BEGIN: &str = "-----BEGIN SMTPP BUNDLE-----";
pub const ARMOR_END: &str = "-----END SMTPP BUNDLE-----";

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

    /// Checks whether an email Subject belongs to ANY configured peer node.
    /// Used strictly to garbage-collect expired SMTPP drafts without ever touching human drafts.
    pub fn is_known_smtpp_subject(&self, subject: &str, known_nodes: &[String]) -> bool {
        known_nodes
            .iter()
            .any(|node| self.match_subject_for_node(subject, node).is_some())
    }

    /// Serializes, AEAD-encrypts (`ChaCha20-Poly1305` with Subject token as AAD),
    /// Base64-armors, and formats a `MailBundle` into a standard RFC 5322 `text/plain` draft.
    pub fn encrypt_bundle_to_eml(
        &self,
        mailbox_addr: &str,
        bundle: &MailBundle,
    ) -> Result<(String, String)> {
        let (subject_token, subject) = self.make_subject_for_node(&bundle.dst_node);
        let plaintext = serde_json::to_vec(bundle).context("failed to serialize MailBundle")?;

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

        let mut wire = Vec::with_capacity(4 + 12 + ciphertext.len());
        wire.extend_from_slice(WIRE_MAGIC);
        wire.extend_from_slice(&nonce_bytes);
        wire.extend_from_slice(&ciphertext);

        let b64 = BASE64_STD.encode(&wire);
        let wrapped_b64 = wrap_base64_76(&b64);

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
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: 7bit\r\n\
             \r\n\
             {ARMOR_BEGIN}\r\n\
             {wrapped_b64}\r\n\
             {ARMOR_END}\r\n"
        );

        Ok((subject_token, eml))
    }

    /// Extracts the ASCII-armored Base64 payload from raw RFC 5322 email bytes,
    /// verifies `SM1\0` magic + AEAD tag (bound to `subject_token` as AAD),
    /// and deserializes `MailBundle`.
    pub fn decrypt_bundle_from_eml(
        &self,
        subject_token: &str,
        raw_eml: &[u8],
    ) -> Result<MailBundle> {
        let text = String::from_utf8_lossy(raw_eml);
        let start_idx = text
            .find(ARMOR_BEGIN)
            .ok_or_else(|| anyhow!("missing '{}' armor header in draft", ARMOR_BEGIN))?
            + ARMOR_BEGIN.len();
        let rest = &text[start_idx..];
        let end_idx = rest
            .find(ARMOR_END)
            .ok_or_else(|| anyhow!("missing '{}' armor footer in draft", ARMOR_END))?;

        let clean_b64: String = rest[..end_idx]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();

        let wire = BASE64_STD
            .decode(clean_b64.as_bytes())
            .context("invalid Base64 in SMTPP draft body")?;

        // Minimum size: 4 (magic) + 12 (nonce) + 16 (Poly1305 tag) = 32 bytes
        if wire.len() < 32 {
            bail!("encrypted wire payload too short ({} bytes)", wire.len());
        }
        if &wire[..4] != WIRE_MAGIC {
            bail!("invalid SMTPP wire magic header");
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

        let bundle: MailBundle =
            serde_json::from_slice(&plaintext).context("failed to parse decrypted MailBundle")?;
        Ok(bundle)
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
