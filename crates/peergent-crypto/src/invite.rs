use peergent_core::{EndpointDescriptor, HybridSignature, validate_endpoint_set};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    encoding::{b64url_decode, b64url_encode},
    error::CryptoError,
    identity::{Identity, PublicIdentity, SignatureDomain, verify_hybrid_signature},
};

/// Invite code prefix for protocol v3.
pub const INVITE_PREFIX: &str = "prg3";
/// Full deep-link prefix.
pub const INVITE_SCHEME_PREFIX: &str = "peergent://pair#";
/// Current signed invite payload version.
pub const INVITE_VERSION: u8 = 3;
/// Maximum accepted/accepted generated invite code length (measured v3 codes
/// are roughly 12 KiB; 32 KiB leaves room for long relay URLs/display names).
pub const MAX_INVITE_CODE_BYTES: usize = 32 * 1024;
/// Relationship ids are generated as `rel_<32 hex>`; bound and restrict the
/// wire-supplied value so it is safe for human cards/logs and bounded storage.
pub const MAX_REL_ID_BYTES: usize = 128;

fn validate_rel_id(rel_id: &str) -> Result<(), CryptoError> {
    if rel_id.trim().is_empty() {
        return Err(CryptoError::InvalidInvite("rel_id is empty".to_string()));
    }
    if rel_id.len() > MAX_REL_ID_BYTES
        || !rel_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(CryptoError::InvalidInvite(format!(
            "rel_id must be 1..={MAX_REL_ID_BYTES} ASCII letters, digits, '_' or '-'"
        )));
    }
    Ok(())
}

/// Signed invite payload. The bearer secret travels separately in the code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvitePayload {
    pub v: u8,
    pub rel_id: String,
    pub inviter: PublicIdentity,
    pub endpoints: Vec<EndpointDescriptor>,
    pub expires_at_ms: u64,
    pub nonce: String,
    pub space_only: bool,
    #[serde(default)]
    pub sig: HybridSignature,
}

impl InvitePayload {
    /// Deterministic signed bytes: every field except both signature strings.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let mut unsigned = self.clone();
        unsigned.sig = HybridSignature::default();
        serde_json::to_vec(&unsigned).map_err(|e| CryptoError::Serialization(e.to_string()))
    }

    /// Verify version, inviter identity binding, required fields, and hybrid signature.
    pub fn verify(&self) -> Result<(), CryptoError> {
        if self.v != INVITE_VERSION {
            return Err(CryptoError::InvalidInvite(format!(
                "unsupported invite version {}; protocol v3 requires payload v=3",
                self.v
            )));
        }
        validate_rel_id(&self.rel_id)?;
        validate_endpoint_set(&self.endpoints)
            .map_err(|e| CryptoError::InvalidInvite(format!("invalid invite endpoints: {e}")))?;
        self.inviter
            .validate()
            .map_err(|e| CryptoError::InvalidInvite(format!("invalid inviter identity: {e}")))?;
        if self.inviter.endpoints != self.endpoints {
            return Err(CryptoError::InvalidInvite(
                "inviter endpoints do not match invite endpoints".to_string(),
            ));
        }
        validate_endpoints_bind_identity(&self.endpoints, &self.inviter.ed25519_pub)
            .map_err(CryptoError::InvalidInvite)?;
        let ed = self
            .inviter
            .ed25519_pub_bytes()
            .map_err(|e| CryptoError::InvalidInvite(format!("invalid inviter identity: {e}")))?;
        let ml_dsa = self
            .inviter
            .ml_dsa_pub_bytes()
            .map_err(|e| CryptoError::InvalidInvite(format!("invalid inviter identity: {e}")))?;
        let bytes = self.signing_bytes()?;
        verify_hybrid_signature(&ed, &ml_dsa, SignatureDomain::Invite, &bytes, &self.sig)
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

/// SHA-256 hex of a 32-byte bearer secret (invites and device enrollment).
pub fn secret_hash_hex(secret: &[u8; 32]) -> String {
    hex::encode(Sha256::digest(secret))
}

/// SHA-256 hex of an invite bearer secret (what the host stores).
pub fn invite_secret_hash_hex(secret: &[u8; 32]) -> String {
    secret_hash_hex(secret)
}

/// Create a signed invite code and its secret hash for storage.
///
/// Returns `(code, secret_hash_hex)`. The invite expires at `now_ms + ttl_ms`.
#[allow(clippy::too_many_arguments)]
pub fn create_invite(
    identity: &Identity,
    display_name: &str,
    endpoints: &[EndpointDescriptor],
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
    validate_endpoint_set(endpoints)
        .map_err(|e| CryptoError::InvalidInvite(format!("invalid invite endpoints: {e}")))?;
    validate_rel_id(rel_id)?;
    if ttl_ms == 0 {
        return Err(CryptoError::InvalidInvite("ttl_ms must be > 0".to_string()));
    }
    let expires_at_ms = now_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| CryptoError::InvalidInvite("invite expiry overflow".to_string()))?;

    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let inviter = identity.public_identity(display_name, endpoints.to_vec());
    validate_endpoints_bind_identity(endpoints, &inviter.ed25519_pub)
        .map_err(CryptoError::InvalidInvite)?;
    let mut payload = InvitePayload {
        v: INVITE_VERSION,
        rel_id: rel_id.to_string(),
        inviter,
        endpoints: endpoints.to_vec(),
        expires_at_ms,
        nonce: hex::encode(nonce),
        space_only,
        sig: HybridSignature::default(),
    };
    let signing_bytes = payload.signing_bytes()?;
    payload.sig = identity.sign(SignatureDomain::Invite, &signing_bytes);

    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let secret_hash = invite_secret_hash_hex(&secret);
    let code = encode_invite(&payload, &secret);
    if code.len() > MAX_INVITE_CODE_BYTES {
        return Err(CryptoError::InvalidInvite(format!(
            "invite code exceeds {MAX_INVITE_CODE_BYTES} bytes"
        )));
    }
    Ok((code, secret_hash))
}

/// Every iroh descriptor must name the identity's own Ed25519 key.
fn validate_endpoints_bind_identity(
    endpoints: &[EndpointDescriptor],
    ed25519_pub: &str,
) -> Result<(), String> {
    for endpoint in endpoints {
        if let EndpointDescriptor::Iroh { endpoint_id, .. } = endpoint
            && endpoint_id != ed25519_pub
        {
            return Err("iroh endpoint_id does not match the identity ed25519_pub".to_string());
        }
    }
    Ok(())
}

/// Encode a payload and bearer secret as `prg3.<payload>.<secret>`.
///
/// Panics only if `InvitePayload`'s fixed JSON shape unexpectedly fails to
/// serialize (it contains only strings/numbers/booleans and strict nested
/// structs, so serialization is infallible by construction).
pub fn encode_invite(payload: &InvitePayload, secret: &[u8; 32]) -> String {
    let payload_bytes =
        serde_json::to_vec(payload).expect("InvitePayload is always JSON-serializable");
    format!(
        "{INVITE_PREFIX}.{}.{}",
        b64url_encode(payload_bytes),
        b64url_encode(secret)
    )
}

/// Decode and verify an invite code or `peergent://pair#...` link.
pub fn decode_invite(input: &str) -> Result<DecodedInvite, CryptoError> {
    let trimmed = input.trim();
    let code = trimmed
        .strip_prefix(INVITE_SCHEME_PREFIX)
        .unwrap_or(trimmed);
    // Apply the cap to the bare `prg3.<payload>.<secret>` code, matching the
    // length measured by `create_invite`; the optional scheme prefix is not
    // part of the code budget.
    if code.len() > MAX_INVITE_CODE_BYTES {
        return Err(CryptoError::InvalidInvite(format!(
            "invite code exceeds {MAX_INVITE_CODE_BYTES} bytes"
        )));
    }
    let mut parts = code.split('.');
    let prefix = parts
        .next()
        .ok_or_else(|| CryptoError::InvalidInvite("empty invite".to_string()))?;
    if prefix == "prg1" {
        return Err(CryptoError::InvalidInvite(
            "unsupported invite prefix 'prg1': protocol v2 invites are rejected; create a new v3 invite"
                .to_string(),
        ));
    }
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
    // Check the version before strict typed deserialization so older payload
    // shapes (v1 listen_addr, v2 legacy sig string) get a clear error.
    let value: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| CryptoError::InvalidInvite(format!("invalid payload JSON: {e}")))?;
    let raw_version = value.get("v");
    match raw_version.and_then(serde_json::Value::as_u64) {
        Some(version) if version == u64::from(INVITE_VERSION) => {}
        Some(version) => {
            return Err(CryptoError::InvalidInvite(format!(
                "unsupported invite version {version}; protocol v3 requires payload v=3"
            )));
        }
        None => {
            if raw_version.is_none() || raw_version.is_some_and(serde_json::Value::is_null) {
                return Err(CryptoError::InvalidInvite(
                    "missing invite payload version; protocol v3 requires payload v=3".to_string(),
                ));
            }
            let shown = raw_version.map_or_else(|| "invalid".to_string(), ToString::to_string);
            return Err(CryptoError::InvalidInvite(format!(
                "unsupported invite version {shown}; protocol v3 requires payload v=3"
            )));
        }
    }
    let payload: InvitePayload = serde_json::from_value(value)
        .map_err(|e| CryptoError::InvalidInvite(format!("invalid payload JSON: {e}")))?;
    payload.verify()?;

    let secret_bytes = b64url_decode(secret_part)
        .map_err(|e| CryptoError::InvalidInvite(format!("invalid secret encoding: {e}")))?;
    let secret: [u8; 32] = secret_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidInvite("invite secret must be 32 bytes".to_string()))?;

    Ok(DecodedInvite { payload, secret })
}
