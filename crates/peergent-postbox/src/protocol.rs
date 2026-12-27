//! Wire protocol shapes, constants, and strict validation for Postbox.
//!
//! The relay is blind: every field it sees is either an opaque canonical
//! base64url value, a timestamp, a version, or an enumerated operation. All
//! binary fields use RFC 4648 base64url without padding and must re-encode
//! canonically.

use peergent_core::MessageEnvelope;
use peergent_crypto::{b64url_decode, b64url_encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::PostboxErrorCode;

pub const POSTBOX_PROTOCOL_VERSION: u8 = 1;
/// Rotating routing-ID epoch length (24 h).
pub const POSTBOX_ROUTING_EPOCH_MS: u64 = 24 * 60 * 60 * 1000;
/// Maximum record TTL (72 h).
pub const POSTBOX_MAX_TTL_MS: u64 = 72 * 60 * 60 * 1000;
/// Clock skew allowance for routing windows and relay deposit checks (5 min).
pub const POSTBOX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;
/// Maximum serialized plaintext bytes inside one sealed record (64 KiB).
pub const POSTBOX_MAX_PLAINTEXT_BYTES: usize = 64 * 1024;
/// Maximum decoded ciphertext bytes (plaintext + 16-byte Poly1305 tag).
pub const POSTBOX_MAX_CIPHERTEXT_BYTES: usize = POSTBOX_MAX_PLAINTEXT_BYTES + 16;
/// Maximum encoded ciphertext length (base64url no-pad).
pub const POSTBOX_MAX_CIPHERTEXT_B64_LEN: usize = POSTBOX_MAX_CIPHERTEXT_BYTES.div_ceil(3) * 4 - 1;
/// Maximum request frame (4-byte length prefix excluded).
pub const POSTBOX_MAX_REQUEST_FRAME_BYTES: usize = 128 * 1024;
/// Maximum response frame (4-byte length prefix excluded).
pub const POSTBOX_MAX_RESPONSE_FRAME_BYTES: usize = 1024 * 1024;
/// Maximum routing IDs accepted in one Fetch request.
pub const POSTBOX_MAX_FETCH_ROUTING_IDS: usize = 8;
/// Maximum records returned in one Fetch response.
pub const POSTBOX_MAX_FETCH_RECORDS: usize = 8;
/// Maximum deposit IDs accepted in one Ack request.
pub const POSTBOX_MAX_ACK_DEPOSIT_IDS: usize = 64;
/// Routing-window epochs in the past included in recipient fetches.
pub const POSTBOX_ROUTING_WINDOW_PAST_EPOCHS: u64 = 4;
/// Routing-window epochs in the future included in recipient fetches.
pub const POSTBOX_ROUTING_WINDOW_FUTURE_EPOCHS: u64 = 1;

pub const POSTBOX_ROUTING_ID_BYTES: usize = 16;
pub const POSTBOX_DEPOSIT_ID_BYTES: usize = 16;
pub const POSTBOX_EPHEMERAL_PUB_BYTES: usize = 32;
pub const POSTBOX_NONCE_BYTES: usize = 24;
pub const POSTBOX_AEAD_TAG_BYTES: usize = 16;

/// One opaque record stored and forwarded by a blind relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostboxRecord {
    pub v: u8,
    pub routing_id: String,
    pub deposit_id: String,
    pub expires_at_ms: u64,
    pub ephemeral_pub: String,
    pub nonce: String,
    pub ciphertext: String,
}

/// Plaintext encrypted inside [`PostboxRecord::ciphertext`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostboxPlaintext {
    pub v: u8,
    pub expires_at_ms: u64,
    pub envelope: MessageEnvelope,
}

/// One request per connection. Framed as 4-byte big-endian length + JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PostboxRequest {
    Deposit {
        v: u8,
        record: PostboxRecord,
    },
    Fetch {
        v: u8,
        routing_ids: Vec<String>,
    },
    Ack {
        v: u8,
        routing_id: String,
        deposit_ids: Vec<String>,
    },
}

/// Relay response variant matching the request operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum PostboxResponse {
    Deposited { v: u8, duplicate: bool },
    Fetched { v: u8, records: Vec<PostboxRecord> },
    Acked { v: u8, deleted: usize },
    Error { v: u8, code: PostboxErrorCode },
}

impl PostboxResponse {
    /// Protocol version carried by any response variant.
    pub fn version(&self) -> u8 {
        match self {
            Self::Deposited { v, .. }
            | Self::Fetched { v, .. }
            | Self::Acked { v, .. }
            | Self::Error { v, .. } => *v,
        }
    }
}

/// Result of a successful Deposit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositResult {
    pub duplicate: bool,
}

fn decode_canonical<const N: usize>(value: &str) -> Option<[u8; N]> {
    let bytes = b64url_decode(value).ok()?;
    if bytes.len() != N {
        return None;
    }
    if b64url_encode(&bytes) != value {
        return None;
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Some(out)
}

/// Decode a canonical 16-byte routing ID (22 base64url chars, no padding).
pub fn decode_routing_id(value: &str) -> Option<[u8; POSTBOX_ROUTING_ID_BYTES]> {
    decode_canonical::<POSTBOX_ROUTING_ID_BYTES>(value)
}

/// Decode a canonical 16-byte deposit ID (idempotency key).
pub fn decode_deposit_id(value: &str) -> Option<[u8; POSTBOX_DEPOSIT_ID_BYTES]> {
    decode_canonical::<POSTBOX_DEPOSIT_ID_BYTES>(value)
}

/// Decode a canonical 32-byte ephemeral X25519 public key.
pub fn decode_ephemeral_pub(value: &str) -> Option<[u8; POSTBOX_EPHEMERAL_PUB_BYTES]> {
    decode_canonical::<POSTBOX_EPHEMERAL_PUB_BYTES>(value)
}

/// Decode a canonical 24-byte XChaCha20Poly1305 nonce.
pub fn decode_nonce(value: &str) -> Option<[u8; POSTBOX_NONCE_BYTES]> {
    decode_canonical::<POSTBOX_NONCE_BYTES>(value)
}

/// Decode canonical base64url ciphertext enforcing the 65,552-byte record limit
/// and a minimum Poly1305 tag length. Bounded before allocation.
pub fn decode_ciphertext(value: &str) -> Result<Vec<u8>, PostboxErrorCode> {
    if value.len() > POSTBOX_MAX_CIPHERTEXT_B64_LEN {
        return Err(PostboxErrorCode::RecordTooLarge);
    }
    let bytes = b64url_decode(value).map_err(|_| PostboxErrorCode::InvalidRecord)?;
    if b64url_encode(&bytes) != value {
        return Err(PostboxErrorCode::InvalidRecord);
    }
    if bytes.len() > POSTBOX_MAX_CIPHERTEXT_BYTES {
        return Err(PostboxErrorCode::RecordTooLarge);
    }
    if bytes.len() < POSTBOX_AEAD_TAG_BYTES {
        return Err(PostboxErrorCode::InvalidRecord);
    }
    Ok(bytes)
}

/// Structural record validation (version, canonical encodings, lengths, size).
/// Independent of time and of any relay/recipient clock.
pub fn validate_record_shape(record: &PostboxRecord) -> Result<(), PostboxErrorCode> {
    if record.v != POSTBOX_PROTOCOL_VERSION {
        return Err(PostboxErrorCode::UnsupportedVersion);
    }
    decode_routing_id(&record.routing_id).ok_or(PostboxErrorCode::InvalidRecord)?;
    decode_deposit_id(&record.deposit_id).ok_or(PostboxErrorCode::InvalidRecord)?;
    decode_ephemeral_pub(&record.ephemeral_pub).ok_or(PostboxErrorCode::InvalidRecord)?;
    decode_nonce(&record.nonce).ok_or(PostboxErrorCode::InvalidRecord)?;
    decode_ciphertext(&record.ciphertext)?;
    Ok(())
}

/// Relay-side deposit validation: structural checks plus TTL window
/// `now < expires_at_ms <= now + MAX_TTL + CLOCK_SKEW`.
pub fn validate_record_for_deposit(
    record: &PostboxRecord,
    now_ms: u64,
) -> Result<(), PostboxErrorCode> {
    validate_record_shape(record)?;
    if record.expires_at_ms <= now_ms {
        return Err(PostboxErrorCode::Expired);
    }
    let max_expiry = now_ms
        .saturating_add(POSTBOX_MAX_TTL_MS)
        .saturating_add(POSTBOX_CLOCK_SKEW_MS);
    if record.expires_at_ms > max_expiry {
        return Err(PostboxErrorCode::InvalidRecord);
    }
    Ok(())
}

/// Canonical record hash used for relay idempotency and tombstones.
pub fn record_hash(record: &PostboxRecord) -> [u8; 32] {
    let bytes = serde_json::to_vec(record).expect("postbox record serializes");
    let digest = Sha256::digest(&bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Validate a request, checking version first so a newer client receives
/// `UnsupportedVersion` even when its payload uses unknown future fields.
pub fn validate_request(request: &PostboxRequest) -> Result<(), PostboxErrorCode> {
    match request {
        PostboxRequest::Deposit { v, record } => {
            if *v != POSTBOX_PROTOCOL_VERSION {
                return Err(PostboxErrorCode::UnsupportedVersion);
            }
            validate_record_shape(record)
        }
        PostboxRequest::Fetch { v, routing_ids } => {
            if *v != POSTBOX_PROTOCOL_VERSION {
                return Err(PostboxErrorCode::UnsupportedVersion);
            }
            if routing_ids.len() > POSTBOX_MAX_FETCH_ROUTING_IDS {
                return Err(PostboxErrorCode::TooManyRoutingIds);
            }
            for routing_id in routing_ids {
                decode_routing_id(routing_id).ok_or(PostboxErrorCode::InvalidRequest)?;
            }
            Ok(())
        }
        PostboxRequest::Ack {
            v,
            routing_id,
            deposit_ids,
        } => {
            if *v != POSTBOX_PROTOCOL_VERSION {
                return Err(PostboxErrorCode::UnsupportedVersion);
            }
            decode_routing_id(routing_id).ok_or(PostboxErrorCode::InvalidRequest)?;
            if deposit_ids.len() > POSTBOX_MAX_ACK_DEPOSIT_IDS {
                return Err(PostboxErrorCode::InvalidRequest);
            }
            for deposit_id in deposit_ids {
                decode_deposit_id(deposit_id).ok_or(PostboxErrorCode::InvalidRequest)?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record() -> PostboxRecord {
        PostboxRecord {
            v: 1,
            routing_id: b64url_encode([1u8; 16]),
            deposit_id: b64url_encode([2u8; 16]),
            expires_at_ms: 10_000,
            ephemeral_pub: b64url_encode([3u8; 32]),
            nonce: b64url_encode([4u8; 24]),
            ciphertext: b64url_encode([5u8; 32]),
        }
    }

    #[test]
    fn ciphertext_b64_limit_constant_is_exact() {
        let encoded = b64url_encode(vec![0u8; POSTBOX_MAX_CIPHERTEXT_BYTES]);
        assert_eq!(encoded.len(), POSTBOX_MAX_CIPHERTEXT_B64_LEN);
        let mut record = sample_record();
        record.ciphertext = encoded;
        assert_eq!(validate_record_shape(&record), Ok(()));

        let too_large = b64url_encode(vec![0u8; POSTBOX_MAX_CIPHERTEXT_BYTES + 1]);
        assert_eq!(too_large.len(), POSTBOX_MAX_CIPHERTEXT_B64_LEN + 1);
        record.ciphertext = too_large;
        assert_eq!(
            validate_record_shape(&record),
            Err(PostboxErrorCode::RecordTooLarge)
        );
    }

    #[test]
    fn record_shape_rejects_non_canonical_and_wrong_lengths() {
        assert_eq!(validate_record_shape(&sample_record()), Ok(()));
        let mut record = sample_record();
        record.v = 2;
        assert_eq!(
            validate_record_shape(&record),
            Err(PostboxErrorCode::UnsupportedVersion)
        );

        // Same decoded bytes as [0u8; 16] but non-zero trailing pad bits.
        let mut record = sample_record();
        record.routing_id = "AAAAAAAAAAAAAAAAAAAAAB".to_string();
        assert_eq!(
            validate_record_shape(&record),
            Err(PostboxErrorCode::InvalidRecord)
        );

        let mut record = sample_record();
        record.routing_id = format!("{}=", record.routing_id);
        assert_eq!(
            validate_record_shape(&record),
            Err(PostboxErrorCode::InvalidRecord)
        );

        for mutation in [
            |r: &mut PostboxRecord| r.deposit_id = b64url_encode([2u8; 15]),
            |r: &mut PostboxRecord| r.ephemeral_pub = b64url_encode([3u8; 31]),
            |r: &mut PostboxRecord| r.nonce = b64url_encode([4u8; 23]),
            |r: &mut PostboxRecord| r.ciphertext = b64url_encode([5u8; 15]),
            |r: &mut PostboxRecord| r.ciphertext = "not base64!!".to_string(),
        ] {
            let mut record = sample_record();
            mutation(&mut record);
            assert_eq!(
                validate_record_shape(&record),
                Err(PostboxErrorCode::InvalidRecord)
            );
        }
    }

    #[test]
    fn deposit_validation_enforces_ttl_window() {
        let mut record = sample_record();
        record.expires_at_ms = 10_000;
        assert_eq!(validate_record_for_deposit(&record, 9_999), Ok(()));
        assert_eq!(
            validate_record_for_deposit(&record, 10_000),
            Err(PostboxErrorCode::Expired)
        );
        record.expires_at_ms = 1_000 + POSTBOX_MAX_TTL_MS + POSTBOX_CLOCK_SKEW_MS;
        assert_eq!(validate_record_for_deposit(&record, 1_000), Ok(()));
        record.expires_at_ms += 1;
        assert_eq!(
            validate_record_for_deposit(&record, 1_000),
            Err(PostboxErrorCode::InvalidRecord)
        );
    }

    #[test]
    fn request_validation_checks_version_first_and_bounds_ids() {
        let routing = b64url_encode([1u8; 16]);
        let deposit = b64url_encode([2u8; 16]);
        assert_eq!(
            validate_request(&PostboxRequest::Fetch {
                v: 2,
                routing_ids: vec!["garbage".to_string(); 99],
            }),
            Err(PostboxErrorCode::UnsupportedVersion)
        );
        assert_eq!(
            validate_request(&PostboxRequest::Fetch {
                v: 1,
                routing_ids: vec![routing.clone(); POSTBOX_MAX_FETCH_ROUTING_IDS + 1],
            }),
            Err(PostboxErrorCode::TooManyRoutingIds)
        );
        assert_eq!(
            validate_request(&PostboxRequest::Fetch {
                v: 1,
                routing_ids: vec![routing.clone(); POSTBOX_MAX_FETCH_ROUTING_IDS],
            }),
            Ok(())
        );
        assert_eq!(
            validate_request(&PostboxRequest::Fetch {
                v: 1,
                routing_ids: vec!["garbage".to_string()],
            }),
            Err(PostboxErrorCode::InvalidRequest)
        );
        assert_eq!(
            validate_request(&PostboxRequest::Ack {
                v: 1,
                routing_id: routing.clone(),
                deposit_ids: vec![deposit.clone(); POSTBOX_MAX_ACK_DEPOSIT_IDS],
            }),
            Ok(())
        );
        assert_eq!(
            validate_request(&PostboxRequest::Ack {
                v: 1,
                routing_id: routing.clone(),
                deposit_ids: vec![deposit; POSTBOX_MAX_ACK_DEPOSIT_IDS + 1],
            }),
            Err(PostboxErrorCode::InvalidRequest)
        );
        assert_eq!(
            validate_request(&PostboxRequest::Ack {
                v: 1,
                routing_id: routing,
                deposit_ids: vec!["bad".to_string()],
            }),
            Err(PostboxErrorCode::InvalidRequest)
        );
    }

    #[test]
    fn request_and_response_wire_shapes_are_strict() {
        let routing = b64url_encode([1u8; 16]);
        let request = PostboxRequest::Fetch {
            v: 1,
            routing_ids: vec![routing],
        };
        let json = serde_json::to_string(&request).unwrap();
        assert!(json.starts_with("{\"op\":\"fetch\",\"v\":1,\"routing_ids\":["));
        assert_eq!(
            serde_json::from_str::<PostboxRequest>(&json).unwrap(),
            request
        );
        assert!(
            serde_json::from_str::<PostboxRequest>(
                "{\"op\":\"fetch\",\"v\":1,\"routing_ids\":[],\"extra\":1}"
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<PostboxRequest>(
                "{\"op\":\"fetch\",\"v\":1,\"routing_ids\":[],\"op\":\"ack\"}"
            )
            .is_err()
        );

        let response = PostboxResponse::Deposited {
            v: 1,
            duplicate: true,
        };
        let json = serde_json::to_string(&response).unwrap();
        assert_eq!(
            json,
            "{\"status\":\"deposited\",\"v\":1,\"duplicate\":true}"
        );
        assert_eq!(
            serde_json::from_str::<PostboxResponse>(&json).unwrap(),
            response
        );
        assert!(
            serde_json::from_str::<PostboxResponse>(
                "{\"status\":\"deposited\",\"v\":1,\"duplicate\":true,\"x\":0}"
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<PostboxResponse>(
                "{\"status\":\"nope\",\"v\":1,\"duplicate\":true}"
            )
            .is_err()
        );
    }

    #[test]
    fn record_hash_is_stable_and_field_sensitive() {
        let base = sample_record();
        let mut changed = base.clone();
        changed.deposit_id = b64url_encode([9u8; 16]);
        assert_eq!(record_hash(&base), record_hash(&base.clone()));
        assert_ne!(record_hash(&base), record_hash(&changed));
    }
}
