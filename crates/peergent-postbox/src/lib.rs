#![forbid(unsafe_code)]
//! Blind store-and-forward Postbox for Peergent.
//!
//! This crate owns the relay wire protocol, high-level sealing/open helpers,
//! strict validation, the TCP client, and the in-memory reference relay. It is
//! transport- and store-agnostic so the M6 Concierge service can implement the
//! same protocol with durable storage, TLS/QUIC, and admission control.
//!
//! Trust model in one line: the relay sees opaque ciphertext plus rotating
//! routing IDs, random deposit IDs, expiry timestamps, and record sizes; it can
//! drop or replay records but cannot read or forge them. Sender authorship is
//! proven only by the Ed25519 signature on the inner [`peergent_core::MessageEnvelope`],
//! which the recipient verifies against the pinned peer key after decryption.

pub mod client;
pub mod error;
pub mod frame;
pub mod protocol;
pub mod queue;
pub mod seal;
pub mod server;

pub use client::{PostboxApi, PostboxClientConfig, PostboxEndpoint, TcpPostboxClient};
pub use error::{PostboxError, PostboxErrorCode};
pub use frame::{read_frame, write_frame};
pub use protocol::{
    DepositResult, POSTBOX_AEAD_TAG_BYTES, POSTBOX_CLOCK_SKEW_MS, POSTBOX_DEPOSIT_ID_BYTES,
    POSTBOX_EPHEMERAL_PUB_BYTES, POSTBOX_MAX_ACK_DEPOSIT_IDS, POSTBOX_MAX_CIPHERTEXT_B64_LEN,
    POSTBOX_MAX_CIPHERTEXT_BYTES, POSTBOX_MAX_FETCH_RECORDS, POSTBOX_MAX_FETCH_ROUTING_IDS,
    POSTBOX_MAX_PLAINTEXT_BYTES, POSTBOX_MAX_REQUEST_FRAME_BYTES, POSTBOX_MAX_RESPONSE_FRAME_BYTES,
    POSTBOX_MAX_TTL_MS, POSTBOX_NONCE_BYTES, POSTBOX_PROTOCOL_VERSION, POSTBOX_ROUTING_EPOCH_MS,
    POSTBOX_ROUTING_ID_BYTES, POSTBOX_ROUTING_WINDOW_FUTURE_EPOCHS,
    POSTBOX_ROUTING_WINDOW_PAST_EPOCHS, PostboxPlaintext, PostboxRecord, PostboxRequest,
    PostboxResponse, decode_ciphertext, decode_deposit_id, decode_ephemeral_pub, decode_nonce,
    decode_routing_id, record_hash, validate_record_for_deposit, validate_record_shape,
    validate_request,
};
pub use queue::{PostboxQueue, PostboxQueueStats, PostboxServerConfig};
pub use seal::{PostboxOpenError, open_record, routing_window, seal_envelope};
pub use server::{PostboxClock, PostboxServer};
