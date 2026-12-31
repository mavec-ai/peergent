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
pub mod connector;
pub mod device;
pub mod endpoint;
pub mod envelope;
pub mod error;
pub mod filter;
pub mod inbound;
pub mod job;
pub mod loopguard;
pub mod quick_reply;
pub mod relationship;
pub mod rule;
pub mod rule_authoring;
pub mod rule_proposal;
pub mod setup;
pub mod submission;
pub mod taint;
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
pub use connector::{
    CONNECTOR_ACCOUNT_HANDLE_LEN, CONNECTOR_ACTION_CALENDAR_EVENT_CREATE,
    CONNECTOR_ACTION_CALENDAR_EVENT_DELETE, CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
    CONNECTOR_GRANT_ID_LEN, CONNECTOR_GRANT_RETENTION_MS, ConnectorAction, ConnectorActionClass,
    ConnectorActionDecision, ConnectorActionGrant, ConnectorActionPolicyInput, ConnectorDenyKind,
    ConnectorGrantPreview, ConnectorGrantRevokeReason, ConnectorGrantStatus,
    ConnectorValidationError, DEFAULT_CONNECTOR_GRANT_TTL_HOURS, DEFAULT_CONNECTOR_GRANT_USES,
    MAX_CONNECTOR_ACCOUNTS, MAX_CONNECTOR_ACTION_SPAN_MS, MAX_CONNECTOR_ENDPOINT_LEN,
    MAX_CONNECTOR_GRANT_TTL_HOURS, MAX_CONNECTOR_GRANT_TTL_MS, MAX_CONNECTOR_GRANT_USES,
    MAX_CONNECTOR_GRANT_WINDOW_MS, MAX_CONNECTOR_GRANTS_GLOBAL,
    MAX_CONNECTOR_GRANTS_PER_RELATIONSHIP, MAX_CONNECTOR_LABEL_CHARS, MAX_CONNECTOR_SECRET_BYTES,
    MAX_FREEBUSY_SLOTS, MIN_CONNECTOR_GRANT_REMAINING_TTL_MS, MIN_CONNECTOR_GRANT_TTL_HOURS,
    MIN_CONNECTOR_GRANT_USES, connector_grant_hash, evaluate_connector_action,
    is_valid_account_handle, is_valid_grant_id, new_account_handle, new_connector_grant_id,
    preview_connector_grant, validate_connector_grant_action_id, validate_connector_grant_expiry,
    validate_connector_grant_max_uses, validate_connector_grant_window_ms,
    validate_connector_label, validate_connector_secret,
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
    is_invisible_format_char, sanitize_untrusted_prompt_text,
};
pub use job::{
    JobPreview, JobValidationError, MAX_JOB_TRIGGERS, MAX_JOB_TTL_MS, MIN_JOB_TTL_MS,
    ONGOING_JOB_TASK, OngoingJob, OngoingJobKind, OngoingJobStatus, validate_job_creation,
};
pub use loopguard::check_rate;
pub use quick_reply::{
    DEFAULT_QUICK_REPLY_MAX_USES, DEFAULT_QUICK_REPLY_TTL_HOURS, MAX_QUICK_REPLIES_GLOBAL,
    MAX_QUICK_REPLIES_PER_RELATIONSHIP, MAX_QUICK_REPLY_LABEL_CHARS, MAX_QUICK_REPLY_MAX_USES,
    MAX_QUICK_REPLY_TEXT_CHARS, MAX_QUICK_REPLY_TTL_HOURS, MAX_QUICK_REPLY_TTL_MS,
    MAX_STORED_QUICK_REPLIES_PER_RELATIONSHIP, MIN_QUICK_REPLY_MAX_USES,
    MIN_QUICK_REPLY_REMAINING_TTL_MS, MIN_QUICK_REPLY_TTL_HOURS, QUICK_REPLY_MAX_PER_WINDOW,
    QUICK_REPLY_TERMINAL_RETENTION_MS, QUICK_REPLY_USE_LEASE_MS, QUICK_REPLY_WINDOW_MS,
    QuickReplyPreview, QuickReplyRevokeReason, QuickReplyStatus, QuickReplyTemplate,
    QuickReplyValidationError, TemplateAvailability, is_valid_choice_id, new_choice_id,
    normalize_template_label, preview_quick_reply, template_content_hash,
    template_request_fingerprint, validate_create_expiry, validate_max_uses,
    validate_template_text,
};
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
    AuthorizationBasis, DenyKind, HoldTrigger, PreReview, ProposalSource, ReviewOutcome,
    SubmissionDecision, SubmissionInput, SubmissionKind, SubmissionPolicyError,
    TemplateInvocationInput, derive_data_classes, evaluate_post_review, evaluate_pre_review,
    evaluate_template_invocation,
};
pub use taint::{
    HostileTaint, RuleOfTwoDecision, RuleOfTwoInput, TaintLeg, approval_clears_taint,
    evaluate_rule_of_two, hostile_taint_blocks_automated_sensitive_read,
    hostile_taint_blocks_template_autosend, hostile_taint_code,
};
pub use verdict::{MAX_TRIAGE_REASON_CHARS, ReviewerVerdict, VerdictDecision};
