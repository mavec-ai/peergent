#![forbid(unsafe_code)]
//! Core domain types and deterministic safety logic for tensord.
//!
//! This crate is intentionally I/O-free: everything here can be unit tested
//! without a database, network, or language model.

pub mod approval;
pub mod capability;
pub mod envelope;
pub mod error;
pub mod filter;
pub mod loopguard;
pub mod relationship;
pub mod rule;
pub mod verdict;

pub use approval::{Approval, ApprovalStatus, Draft, draft_hash};
pub use capability::Capability;
pub use envelope::{MessageEnvelope, MessageKind, Part};
pub use error::CoreError;
pub use filter::{Precheck, PrecheckConfig, precheck_parts};
pub use loopguard::check_rate;
pub use relationship::{Relationship, RelationshipState, TrustPreset};
pub use rule::{Rule, RuleConstraints, RuleEffect};
pub use verdict::{
    DraftContext, ReviewerVerdict, ValidatedVerdict, VerdictDecision, validate_rewrite,
    validate_verdict,
};
