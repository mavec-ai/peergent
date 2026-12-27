#![forbid(unsafe_code)]
//! tensord daemon library: pairing, mediated outbound pipeline, approvals,
//! inbound verification, rules, audit, and persistence wiring.

pub mod acp;
pub mod broker;
pub mod daemon;
pub mod error;
pub mod pairing;
pub mod util;
pub mod wire;

pub use acp::AcpAsk;
pub use broker::{
    AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW, AUTO_DRAFT_MAX_PER_WINDOW, AUTO_DRAFT_TASK,
    AUTO_DRAFT_WINDOW_MS, BrokerDraft, BrokerDraftOutcome, BrokerOptions,
    MAX_BROKER_PEER_MESSAGE_CHARS, MAX_BROKER_TASK_CHARS, MAX_FREEBUSY_SLOTS, MAX_FREEBUSY_SPAN_MS,
    StubFreeBusyProvider,
};
pub use daemon::{
    APPROVAL_CLAIM_LEASE_MS, Daemon, DaemonOptions, InboundMessage, ResolveOutcome, SubmitOutcome,
    TransportOptions, approval_message_id, derive_data_classes, verify_inbound_envelope,
};
pub use error::DaemonError;
pub use pairing::PairingHost;
pub use tensord_acp::{
    AcpAgentSpec, AcpConfigError, AcpError, AcpRuntime, DEFAULT_ACP_TIMEOUT, MAX_ACP_TIMEOUT_SECS,
};
pub use tensord_core::EndpointDescriptor;
pub use tensord_store::{
    AuditEntry, MessageDirection, StoredIdentity, StoredMessage, StoredRelationship,
};
pub use tensord_transport::{
    AuthenticatedPeer, Connection, IrohConfig, IrohRelayMode, IrohTransport, TransportError,
    TransportKind, TransportListener,
};
pub use util::{is_wildcard_addr, resolve_advertised_addr, validate_reachable_addr};
