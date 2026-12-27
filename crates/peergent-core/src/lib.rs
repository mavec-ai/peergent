#![forbid(unsafe_code)]
//! Core domain types and deterministic safety logic for Peergent.
//!
//! This crate is intentionally I/O-free: everything here can be unit tested
//! without a database, network, or language model.

pub mod approval;
pub mod capability;
pub mod endpoint;
pub mod envelope;
pub mod error;
pub mod filter;
pub mod loopguard;
pub mod relationship;
pub mod rule;
pub mod verdict;

pub use approval::{Approval, ApprovalStatus, Draft, draft_hash};
pub use capability::Capability;
pub use endpoint::{
    EndpointDescriptor, MAX_ENDPOINTS, is_wildcard_addr, resolve_advertised_addr,
    validate_endpoint_set, validate_reachable_addr,
};
pub use envelope::{MessageEnvelope, MessageKind, Part};
pub use error::CoreError;
pub use filter::{Precheck, PrecheckConfig, precheck_parts};
pub use loopguard::check_rate;
pub use relationship::{Relationship, RelationshipMode, RelationshipState, TrustPreset};
pub use rule::{Rule, RuleConstraints, RuleEffect};
pub use verdict::{
    DraftContext, ReviewerVerdict, ValidatedVerdict, VerdictDecision, validate_verdict,
};
