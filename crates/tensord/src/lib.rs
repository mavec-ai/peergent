#![forbid(unsafe_code)]
//! tensord daemon library: pairing, mediated outbound pipeline, approvals,
//! inbound verification, rules, audit, and persistence wiring.

pub mod daemon;
pub mod error;
pub mod pairing;
pub mod util;
pub mod wire;

pub use daemon::{
    APPROVAL_CLAIM_LEASE_MS, Daemon, DaemonOptions, InboundMessage, ResolveOutcome, SubmitOutcome,
    TransportOptions, approval_message_id, derive_data_classes, verify_inbound_envelope,
};
pub use error::DaemonError;
pub use pairing::PairingHost;
pub use tensord_core::EndpointDescriptor;
pub use tensord_store::{
    AuditEntry, MessageDirection, StoredIdentity, StoredMessage, StoredRelationship,
};
pub use tensord_transport::{
    AuthenticatedPeer, Connection, IrohConfig, IrohRelayMode, IrohTransport, TransportError,
    TransportKind, TransportListener,
};
pub use util::{is_wildcard_addr, resolve_advertised_addr, validate_reachable_addr};
