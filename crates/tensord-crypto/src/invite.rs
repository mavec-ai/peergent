use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    encoding::{b64url_decode, b64url_encode},
    error::CryptoError,
    identity::{Identity, PublicIdentity, verify_signature},
};

/// Invite code prefix.
pub const INVITE_PREFIX: &str = "tsd1";
/// Full deep-link prefix.
pub const INVITE_SCHEME_PREFIX: &str = "tensord://pair#";
const INVITE_VERSION: u8 = 1;

/// Signed invite payload. The bearer secret travels separately in the code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitePayload {
    pub v: u8,
    pub rel_id: String,
    pub inviter: PublicIdentity,
    pub listen_addr: String,
    pub expires_at_ms: u64,
    pub nonce: String,
    pub space_only: bool,
    #[serde(default)]
    pub sig: String,
}

impl InvitePayload {
    /// Deterministic signed bytes: every field except `sig`.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let mut unsigned = self.clone();
        unsigned.sig.clear();
        serde_json::to_vec(&unsigned).map_err(|e| CryptoError::Serialization(e.to_string()))
    }

    /// Verify version, inviter identity binding, required fields, and signature.
    pub fn verify(&self) -> Result<(), CryptoError> {
        if self.v != INVITE_VERSION {
            return Err(CryptoError::InvalidInvite(format!(
                "unsupported invite version {}",
                self.v
            )));
        }
        if self.rel_id.trim().is_empty() {
            return Err(CryptoError::InvalidInvite("rel_id is empty".to_string()));
        }
        if self.listen_addr.trim().is_empty() {
            return Err(CryptoError::InvalidInvite(
                "listen_addr is empty".to_string(),
            ));
        }
        self.inviter
            .validate()
            .map_err(|e| CryptoError::InvalidInvite(format!("invalid inviter identity: {e}")))?;
        let key = self.inviter.ed25519_pub_bytes()?;
        let bytes = self.signing_bytes()?;
        verify_signature(&key, &bytes, &self.sig)
            .map_err(|_| CryptoError::InvalidInvite("invalid invite signature".to_string()))
    }

    /// True when `now_ms` is at or after `expires_at_ms`.
    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }
}

/// A decoded invite: signed payload plus the 32-byte bearer secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedInvite {
    pub payload: InvitePayload,
    pub secret: [u8; 32],
}

/// SHA-256 hex of an invite bearer secret (what the host stores).
pub fn invite_secret_hash_hex(secret: &[u8; 32]) -> String {
    hex::encode(Sha256::digest(secret))
}

/// Create a signed invite code and its secret hash for storage.
///
/// Returns `(code, secret_hash_hex)`. The invite expires at `now_ms + ttl_ms`.
#[allow(clippy::too_many_arguments)]
pub fn create_invite(
    identity: &Identity,
    display_name: &str,
    listen_addr: &str,
    rel_id: &str,
    ttl_ms: u64,
    now_ms: u64,
    space_only: bool,
) -> Result<(String, String), CryptoError> {
    if display_name.trim().is_empty() {
        return Err(CryptoError::InvalidInvite(
            "display_name is empty".to_string(),
        ));
    }
    if listen_addr.trim().is_empty() {
        return Err(CryptoError::InvalidInvite(
            "listen_addr is empty".to_string(),
        ));
    }
    if rel_id.trim().is_empty() {
        return Err(CryptoError::InvalidInvite("rel_id is empty".to_string()));
    }
    if ttl_ms == 0 {
        return Err(CryptoError::InvalidInvite("ttl_ms must be > 0".to_string()));
    }
    let expires_at_ms = now_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| CryptoError::InvalidInvite("invite expiry overflow".to_string()))?;

    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let inviter = identity.public_identity(display_name, Some(listen_addr.to_string()));
    let mut payload = InvitePayload {
        v: INVITE_VERSION,
        rel_id: rel_id.to_string(),
        inviter,
        listen_addr: listen_addr.to_string(),
        expires_at_ms,
        nonce: hex::encode(nonce),
        space_only,
        sig: String::new(),
    };
    let signing_bytes = payload.signing_bytes()?;
    payload.sig = identity.sign(&signing_bytes);

    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let secret_hash = invite_secret_hash_hex(&secret);
    Ok((encode_invite(&payload, &secret), secret_hash))
}

/// Encode a payload and bearer secret as `tsd1.<payload>.<secret>`.
pub fn encode_invite(payload: &InvitePayload, secret: &[u8; 32]) -> String {
    let payload_bytes = serde_json::to_vec(payload).unwrap_or_default();
    format!(
        "{INVITE_PREFIX}.{}.{}",
        b64url_encode(payload_bytes),
        b64url_encode(secret)
    )
}

/// Decode and verify an invite code or `tensord://pair#...` link.
pub fn decode_invite(input: &str) -> Result<DecodedInvite, CryptoError> {
    let trimmed = input.trim();
    let code = trimmed
        .strip_prefix(INVITE_SCHEME_PREFIX)
        .unwrap_or(trimmed);
    let mut parts = code.split('.');
    let prefix = parts
        .next()
        .ok_or_else(|| CryptoError::InvalidInvite("empty invite".to_string()))?;
    if prefix != INVITE_PREFIX {
        return Err(CryptoError::InvalidInvite(format!(
            "unsupported invite prefix '{prefix}'"
        )));
    }
    let payload_part = parts
        .next()
        .ok_or_else(|| CryptoError::InvalidInvite("missing invite payload".to_string()))?;
    let secret_part = parts
        .next()
        .ok_or_else(|| CryptoError::InvalidInvite("missing invite secret".to_string()))?;
    if parts.next().is_some() {
        return Err(CryptoError::InvalidInvite(
            "too many invite segments".to_string(),
        ));
    }

    let payload_bytes = b64url_decode(payload_part)
        .map_err(|e| CryptoError::InvalidInvite(format!("invalid payload encoding: {e}")))?;
    let payload: InvitePayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| CryptoError::InvalidInvite(format!("invalid payload JSON: {e}")))?;
    payload.verify()?;

    let secret_bytes = b64url_decode(secret_part)
        .map_err(|e| CryptoError::InvalidInvite(format!("invalid secret encoding: {e}")))?;
    let secret: [u8; 32] = secret_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidInvite("invite secret must be 32 bytes".to_string()))?;

    Ok(DecodedInvite { payload, secret })
}
