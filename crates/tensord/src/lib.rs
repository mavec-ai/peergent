#![forbid(unsafe_code)]
//! tensord daemon library: pairing, mediated outbound pipeline, approvals,
//! inbound verification, rules, audit, and persistence wiring.

pub mod daemon;
pub mod error;
pub mod pairing;
pub mod util;
pub mod wire;

pub use daemon::{
    Daemon, InboundMessage, ResolveOutcome, SubmitOutcome, derive_data_classes,
    verify_inbound_envelope,
};
pub use error::DaemonError;
pub use pairing::PairingHost;
pub use tensord_store::{
    AuditEntry, MessageDirection, StoredIdentity, StoredMessage, StoredRelationship,
};
