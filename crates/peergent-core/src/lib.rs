#![forbid(unsafe_code)]
//! Core domain types and deterministic safety logic for Peergent.
//!
//! This crate is intentionally I/O-free: everything here can be unit tested
//! without a database, network, or language model.

/// Current Peergent protocol version.
pub const PROTOCOL_VERSION: u32 = 3;

pub mod approval;
pub mod capability;
pub mod citation;
pub mod device;
pub mod endpoint;
pub mod envelope;
pub mod error;
pub mod filter;
pub mod inbound;
pub mod job;
pub mod loopguard;
pub mod relationship;
pub mod rule;
pub mod rule_authoring;
pub mod rule_proposal;
pub mod setup;
pub mod submission;
pub mod verdict;

pub use approval::{Approval, ApprovalStatus, Draft, draft_hash};
pub use capability::Capability;
pub use citation::{
    ApprovalDecision, CitationError, MAX_APPROVAL_CITATIONS, MAX_CITATION_AGE_MS,
    MAX_USER_MESSAGE_CHARS, RULE_CONFIRMATION_MAX_AGE_MS, UserMessage, UserMessageKind,
    VerifiedCitation, has_affirmative_approval_cue, has_confirmation_cue, has_negative_cue,
    user_quote_hash, validate_user_message_text, verify_approval_citations,
    verify_rule_confirmation,
};
pub use device::{MAX_DEVICE_NAME_CHARS, new_device_id, validate_device_id, validate_device_name};
pub use endpoint::{
    EndpointDescriptor, MAX_ENDPOINTS, is_wildcard_addr, resolve_advertised_addr,
    validate_endpoint_set, validate_reachable_addr,
};
pub use envelope::{
    HybridSignature, LegacyMessageEnvelope, MAX_FILE_MIME_CHARS, MAX_FILE_NAME_CHARS,
    MAX_FILE_PARTS, MAX_PARTS, MAX_TOTAL_TEXT_CHARS, MessageEnvelope, MessageKind, Part,
};
pub use error::CoreError;
pub use filter::{Precheck, PrecheckConfig, precheck_parts};
pub use inbound::{
    DeterministicInboundDetector, InboundAssessment, InboundDetector, InboundFlag,
    MAX_INBOUND_LINKS, MAX_INBOUND_SCAN_CHARS, assess_inbound_parts, assess_inbound_text,
};
pub use job::{
    JobPreview, JobValidationError, MAX_JOB_TRIGGERS, MAX_JOB_TTL_MS, MIN_JOB_TTL_MS,
    ONGOING_JOB_TASK, OngoingJob, OngoingJobKind, OngoingJobStatus, validate_job_creation,
};
pub use loopguard::check_rate;
pub use relationship::{Relationship, RelationshipMode, RelationshipState, TrustPreset};
pub use rule::{Rule, RuleConstraints, RuleEffect};
pub use rule_authoring::{
    DEFAULT_RULE_TTL_MS, ExpiryBasis, MAX_RULE_REQUEST_CHARS, MAX_RULE_TEXT_CHARS, MAX_RULE_TTL_MS,
    MIN_RULE_TTL_MS, ParsedRuleRequest, RULE_CAPABILITIES, RULE_DATA_CLASSES, RuleAuthoringError,
    RuleValidationError, ValidatedRuleFields, canonical_rule_text, format_utc_ms,
    normalize_supported_data_classes, parse_rule_request, validate_rule_fields,
};
pub use rule_proposal::{
    PROMOTION_RULE_TTL_MS, RuleProposal, RuleProposalOrigin, RuleProposalStatus, RuleScopeLimit,
    origin_label, validate_rule_proposal, validate_rule_scope_against_limit,
};
pub use setup::{
    SetupCandidate, StandingRuleSuggestion, existing_rule_covers, setup_rule_candidates,
    standing_rule_suggestions,
};
pub use submission::{
    DenyKind, DraftOrigin, HoldTrigger, PreReview, ReviewOutcome, SendTrigger, SubmissionDecision,
    SubmissionInput, SubmissionPolicyError, derive_data_classes, evaluate_post_review,
    evaluate_pre_review,
};
pub use verdict::{
    DraftContext, ReviewerVerdict, ValidatedVerdict, VerdictDecision, validate_verdict,
};
