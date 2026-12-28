//! High-level Postbox sealing/opening and rotating routing-window derivation.
//!
//! The relay sees only [`PostboxRecord`] fields. `seal_envelope` binds the
//! record's routing ID, deposit ID, expiry, and ephemeral public key into the
//! AEAD AAD and binds relationship/generation/agent IDs into the message key.
//! `open_record` verifies the same context and returns the inner signed
//! [`MessageEnvelope`] for daemon-level Ed25519/relationship verification.

use peergent_core::MessageEnvelope;
use peergent_crypto::{
    CryptoError, Identity, PostboxAadFields, PostboxKeyContext, b64url_encode, postbox_open,
    postbox_routing_id, postbox_routing_secret, postbox_seal,
};
use rand::{RngCore, rngs::OsRng};
use thiserror::Error;

use crate::error::{PostboxError, PostboxErrorCode};
use crate::protocol::{
    POSTBOX_CLOCK_SKEW_MS, POSTBOX_MAX_CIPHERTEXT_BYTES, POSTBOX_MAX_FETCH_ROUTING_IDS,
    POSTBOX_MAX_PLAINTEXT_BYTES, POSTBOX_MAX_TTL_MS, POSTBOX_PROTOCOL_VERSION,
    POSTBOX_ROUTING_EPOCH_MS, POSTBOX_ROUTING_WINDOW_FUTURE_EPOCHS,
    POSTBOX_ROUTING_WINDOW_PAST_EPOCHS, PostboxPlaintext, PostboxRecord, decode_ciphertext,
    decode_deposit_id, decode_ephemeral_pub, decode_nonce, decode_routing_id,
    validate_record_shape,
};

/// Typed failure opening a fetched record. `code()` returns stable audit reason
/// codes safe for logs (never includes ciphertext, IDs, or raw error text).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PostboxOpenError {
    #[error("postbox record routing id is outside the derived window")]
    RoutingMismatch,
    #[error("postbox record invalid: {0}")]
    InvalidRecord(PostboxErrorCode),
    #[error("postbox record decryption failed")]
    DecryptFailed,
    #[error("postbox record expired")]
    Expired,
    #[error("postbox record plaintext invalid")]
    InvalidPlaintext,
}

impl PostboxOpenError {
    /// Stable audit reason code: one of `routing_mismatch`, `invalid_record`,
    /// `invalid_plaintext`, `decrypt_failed`, `expired`.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::RoutingMismatch => "routing_mismatch",
            Self::InvalidRecord(_) => "invalid_record",
            Self::InvalidPlaintext => "invalid_plaintext",
            Self::DecryptFailed => "decrypt_failed",
            Self::Expired => "expired",
        }
    }
}

fn routing_crypto_error() -> PostboxError {
    PostboxError::Server(PostboxErrorCode::InvalidRecord)
}

/// Saturating epoch range `[base - PAST, base + FUTURE]` for a timestamp.
pub(crate) fn routing_window_epochs(now_ms: u64) -> (u64, u64) {
    let base = now_ms / POSTBOX_ROUTING_EPOCH_MS;
    (
        base.saturating_sub(POSTBOX_ROUTING_WINDOW_PAST_EPOCHS),
        base.saturating_add(POSTBOX_ROUTING_WINDOW_FUTURE_EPOCHS),
    )
}

/// Derive the recipient's routing-ID window for one relationship at `now_ms`.
///
/// Returns one ID per epoch in `[base - 4, base + 1]` (saturating at epoch 0),
/// so at most six IDs, never truncated. The relay only returns records for
/// requested IDs; querying a batch reveals window grouping to the relay, which
/// is a documented metadata residual.
pub fn routing_window(
    identity: &Identity,
    peer_x25519_pub: &[u8; 32],
    relationship_id: &str,
    generation: u64,
    now_ms: u64,
) -> Result<Vec<String>, PostboxError> {
    let routing_secret = postbox_routing_secret(&identity.x25519_secret_bytes(), peer_x25519_pub)
        .map_err(|_| routing_crypto_error())?;
    let (start, end) = routing_window_epochs(now_ms);
    let mut ids = Vec::with_capacity((end - start + 1) as usize);
    let mut epoch = start;
    loop {
        ids.push(postbox_routing_id(
            &routing_secret,
            relationship_id,
            generation,
            epoch,
        ));
        if epoch == end {
            break;
        }
        epoch += 1;
    }
    if ids.len() > POSTBOX_MAX_FETCH_ROUTING_IDS {
        return Err(PostboxError::Server(PostboxErrorCode::InvalidRequest));
    }
    Ok(ids)
}

/// Seal a signed v3 envelope into an opaque [`PostboxRecord`] for the recipient.
///
/// Sender context (`from`, `to`, relationship ID, generation) must match the
/// caller-supplied relationship/recipient context; the sender agent ID in the
/// key context is always derived from `sender_identity`. Expiry is
/// `min(envelope.expires_at_ms, now + 72h)` and must be strictly in the future.
/// Oversize plaintext/ciphertext returns `Server(RecordTooLarge)`; an already
/// expired envelope returns `Server(Expired)`; low-order keys or mismatched
/// context return `Server(InvalidRecord)` — all permanent (non-retryable).
#[allow(clippy::too_many_arguments)]
pub fn seal_envelope(
    sender_identity: &Identity,
    recipient_agent_id: &str,
    recipient_x25519_pub: &[u8; 32],
    relationship_id: &str,
    generation: u64,
    envelope: &MessageEnvelope,
    now_ms: u64,
) -> Result<PostboxRecord, PostboxError> {
    if envelope.v != 3
        || envelope.from != sender_identity.agent_id()
        || envelope.to != recipient_agent_id
        || envelope.rel != relationship_id
        || envelope.generation != generation
    {
        return Err(PostboxError::Server(PostboxErrorCode::InvalidRecord));
    }

    let ttl_cap = now_ms.saturating_add(POSTBOX_MAX_TTL_MS);
    let expires_at_ms = envelope
        .expires_at_ms
        .map_or(ttl_cap, |expiry| expiry.min(ttl_cap));
    if expires_at_ms <= now_ms {
        return Err(PostboxError::Server(PostboxErrorCode::Expired));
    }

    let routing_secret =
        postbox_routing_secret(&sender_identity.x25519_secret_bytes(), recipient_x25519_pub)
            .map_err(|_| routing_crypto_error())?;
    let epoch = now_ms / POSTBOX_ROUTING_EPOCH_MS;
    let routing_id = postbox_routing_id(&routing_secret, relationship_id, generation, epoch);
    let routing_raw = decode_routing_id(&routing_id)
        .ok_or(PostboxError::Server(PostboxErrorCode::InvalidRecord))?;

    let mut deposit_raw = [0u8; 16];
    OsRng.fill_bytes(&mut deposit_raw);
    let deposit_id = b64url_encode(deposit_raw);

    let plaintext = PostboxPlaintext {
        v: POSTBOX_PROTOCOL_VERSION,
        expires_at_ms,
        envelope: envelope.clone(),
    };
    let plaintext_bytes = serde_json::to_vec(&plaintext)
        .map_err(|_| PostboxError::Server(PostboxErrorCode::InvalidRecord))?;
    if plaintext_bytes.len() > POSTBOX_MAX_PLAINTEXT_BYTES {
        return Err(PostboxError::Server(PostboxErrorCode::RecordTooLarge));
    }

    let context = PostboxKeyContext {
        sender_agent_id: sender_identity.agent_id(),
        recipient_agent_id,
        relationship_id,
        generation,
    };
    let fields = PostboxAadFields {
        version: POSTBOX_PROTOCOL_VERSION,
        routing_id: routing_raw,
        deposit_id: deposit_raw,
        expires_at_ms,
    };
    let sealed = postbox_seal(recipient_x25519_pub, &context, &fields, &plaintext_bytes)
        .map_err(|_| PostboxError::Server(PostboxErrorCode::InvalidRecord))?;
    if sealed.ciphertext.len() > POSTBOX_MAX_CIPHERTEXT_BYTES {
        return Err(PostboxError::Server(PostboxErrorCode::RecordTooLarge));
    }

    let record = PostboxRecord {
        v: POSTBOX_PROTOCOL_VERSION,
        routing_id,
        deposit_id,
        expires_at_ms,
        ephemeral_pub: b64url_encode(sealed.ephemeral_pub),
        nonce: b64url_encode(sealed.nonce),
        ciphertext: b64url_encode(&sealed.ciphertext),
    };
    validate_record_shape(&record).map_err(PostboxError::Server)?;
    Ok(record)
}

/// Open and validate a fetched record, returning the inner signed envelope for
/// daemon-level verification (sender signature, pinning, relationship state).
///
/// `expected_routing_ids` must be the recipient's derived window for this fetch;
/// the record's routing ID must be a member of both that set and the window
/// derived here at `now_ms`. The inner envelope's fields are intentionally not
/// checked against the relationship here so that daemon verification produces
/// typed `sender_mismatch`/`recipient_mismatch`/`generation_mismatch` reasons;
/// this function only authenticates the plaintext and expiry bounds.
#[allow(clippy::too_many_arguments)]
pub fn open_record(
    recipient_identity: &Identity,
    sender_agent_id: &str,
    sender_x25519_pub: &[u8; 32],
    relationship_id: &str,
    generation: u64,
    record: &PostboxRecord,
    expected_routing_ids: &[String],
    now_ms: u64,
) -> Result<MessageEnvelope, PostboxOpenError> {
    use PostboxOpenError::{
        DecryptFailed, Expired, InvalidPlaintext, InvalidRecord, RoutingMismatch,
    };

    validate_record_shape(record).map_err(InvalidRecord)?;
    if !expected_routing_ids
        .iter()
        .any(|id| id == &record.routing_id)
    {
        return Err(RoutingMismatch);
    }
    let window = routing_window(
        recipient_identity,
        sender_x25519_pub,
        relationship_id,
        generation,
        now_ms,
    )
    .map_err(|_| InvalidRecord(PostboxErrorCode::InvalidRecord))?;
    if !window.iter().any(|id| id == &record.routing_id) {
        return Err(RoutingMismatch);
    }

    let routing_raw = decode_routing_id(&record.routing_id)
        .ok_or(InvalidRecord(PostboxErrorCode::InvalidRecord))?;
    let deposit_raw = decode_deposit_id(&record.deposit_id)
        .ok_or(InvalidRecord(PostboxErrorCode::InvalidRecord))?;
    let ephemeral_pub = decode_ephemeral_pub(&record.ephemeral_pub)
        .ok_or(InvalidRecord(PostboxErrorCode::InvalidRecord))?;
    let nonce =
        decode_nonce(&record.nonce).ok_or(InvalidRecord(PostboxErrorCode::InvalidRecord))?;
    let ciphertext = decode_ciphertext(&record.ciphertext).map_err(InvalidRecord)?;

    let context = PostboxKeyContext {
        sender_agent_id,
        recipient_agent_id: recipient_identity.agent_id(),
        relationship_id,
        generation,
    };
    let fields = PostboxAadFields {
        version: record.v,
        routing_id: routing_raw,
        deposit_id: deposit_raw,
        expires_at_ms: record.expires_at_ms,
    };
    let plaintext_bytes = postbox_open(
        &recipient_identity.x25519_secret_bytes(),
        &ephemeral_pub,
        &context,
        &fields,
        &nonce,
        &ciphertext,
    )
    .map_err(|err| match err {
        CryptoError::InvalidKey(_) => InvalidRecord(PostboxErrorCode::InvalidRecord),
        _ => DecryptFailed,
    })?;

    // Pre-check plaintext and inner envelope versions before strict typed
    // parsing so legacy v1 envelopes (string sig) and any non-v3 envelope are
    // rejected with the same InvalidPlaintext error without verification.
    let value: serde_json::Value =
        serde_json::from_slice(&plaintext_bytes).map_err(|_| InvalidPlaintext)?;
    if value.get("v").and_then(serde_json::Value::as_u64)
        != Some(u64::from(POSTBOX_PROTOCOL_VERSION))
        || value
            .get("envelope")
            .and_then(|env| env.get("v"))
            .and_then(serde_json::Value::as_u64)
            != Some(3)
    {
        return Err(InvalidPlaintext);
    }
    let plaintext: PostboxPlaintext =
        serde_json::from_value(value).map_err(|_| InvalidPlaintext)?;
    if plaintext.v != POSTBOX_PROTOCOL_VERSION || plaintext.envelope.v != 3 {
        return Err(InvalidPlaintext);
    }
    if plaintext.expires_at_ms != record.expires_at_ms {
        return Err(InvalidPlaintext);
    }
    if record.expires_at_ms <= now_ms {
        return Err(Expired);
    }
    let max_expiry = plaintext
        .envelope
        .ts_ms
        .saturating_add(POSTBOX_MAX_TTL_MS)
        .saturating_add(POSTBOX_CLOCK_SKEW_MS.saturating_mul(2));
    if record.expires_at_ms > max_expiry {
        return Err(InvalidPlaintext);
    }
    if plaintext
        .envelope
        .expires_at_ms
        .is_some_and(|envelope_expiry| envelope_expiry < record.expires_at_ms)
    {
        return Err(InvalidPlaintext);
    }
    Ok(plaintext.envelope)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_window_epochs_saturates_and_never_exceeds_max_ids() {
        let mut checked = 0usize;
        // Minute-by-minute sweep over six days including now = 0 and every
        // epoch/TTL/skew boundary; 6 days * 24h * 60 = 8640 iterations.
        let end_ms = 6 * POSTBOX_ROUTING_EPOCH_MS;
        let mut now = 0u64;
        while now <= end_ms {
            let (start, end) = routing_window_epochs(now);
            assert!(start <= end);
            let count = end - start + 1;
            assert!(count <= POSTBOX_MAX_FETCH_ROUTING_IDS as u64);
            let base = now / POSTBOX_ROUTING_EPOCH_MS;
            let expected_start = base.saturating_sub(POSTBOX_ROUTING_WINDOW_PAST_EPOCHS);
            let expected_end = base + POSTBOX_ROUTING_WINDOW_FUTURE_EPOCHS;
            assert_eq!((start, end), (expected_start, expected_end), "now={now}");
            if base < POSTBOX_ROUTING_WINDOW_PAST_EPOCHS {
                assert_eq!(count, base + 2, "tiny now={now} must not underflow");
            } else {
                assert_eq!(
                    count,
                    POSTBOX_ROUTING_WINDOW_PAST_EPOCHS + POSTBOX_ROUTING_WINDOW_FUTURE_EPOCHS + 1
                );
            }
            checked += 1;
            now += 60_000;
        }
        assert_eq!(checked, 8641);
        // Near u64::MAX the window saturates its timestamp arithmetic and never wraps.
        let base = u64::MAX / POSTBOX_ROUTING_EPOCH_MS;
        let (start, end) = routing_window_epochs(u64::MAX);
        assert_eq!(start, base - POSTBOX_ROUTING_WINDOW_PAST_EPOCHS);
        assert_eq!(end, base + POSTBOX_ROUTING_WINDOW_FUTURE_EPOCHS);
        assert_eq!(end - start + 1, 6);
    }
}
