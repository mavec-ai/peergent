#![forbid(unsafe_code)]
//! SQLite persistence for Peergent.
//!
//! One connection guarded by the caller (the daemon wraps `Store` in a mutex).
//! WAL mode, foreign keys, and a five second busy timeout are enabled on open.
//! All multi-step mutations use explicit transactions.

use std::{
    fs::{File, OpenOptions, TryLockError},
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use peergent_core::{
    Approval, ApprovalStatus, Capability, ConnectorActionGrant, ConnectorDenyKind,
    ConnectorValidationError, CoreError, DenyKind, EndpointDescriptor, InboundFlag,
    LegacyMessageEnvelope, MessageEnvelope, MessageKind, OngoingJob, OngoingJobStatus, Part,
    QuickReplyTemplate, QuickReplyValidationError, Relationship, RelationshipMode,
    RelationshipState, Rule, RuleProposal, RuleProposalOrigin, RuleProposalStatus, TrustPreset,
    UserMessage, UserMessageKind, assess_inbound_parts, draft_hash as compute_draft_hash,
    new_device_id, validate_device_id, validate_device_name, validate_endpoint_set,
};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, TransactionBehavior, params, params_from_iter,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

mod connector_store;
mod quick_reply_store;

const SCHEMA_VERSION: i64 = 12;

/// Phase 0 approval-queue limits. Exported so the daemon and tests agree on
/// the exact enforcement constants.
pub const MAX_PENDING_APPROVALS_PER_PEER: usize = 20;
pub const MAX_PENDING_APPROVALS_GLOBAL: usize = 100;
pub const UNTRUSTED_SUBMISSION_WINDOW_MS: u64 = 60_000;
pub const UNTRUSTED_SUBMISSION_MAX_PER_WINDOW: usize = 10;
pub const IDEMPOTENCY_TTL_MS: u64 = 86_400_000;
/// Current policy epoch stored in `policy_meta`; v12 refuses other epochs.
pub const POLICY_EPOCH: u32 = 5;
/// Human-readable policy description stored in `policy_meta`.
pub const POLICY_DESCRIPTION: &str = "taint_aware_rule_of_two";
/// Closed approval trigger codes accepted on write.
pub const CLOSED_APPROVAL_TRIGGERS: [&str; 6] = [
    "flagged_inbound",
    "tainted_context",
    "rule_of_two",
    "human_approval_required",
    "reviewer_ask",
    "reviewer_error",
];

fn approval_message_id_for_store(approval_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"peergent/approval-message/v1\0");
    hasher.update(approval_id.as_bytes());
    let digest = hasher.finalize();
    format!("apmsg_{}", hex::encode(&digest[..16]))
}

fn hold_reason_for_trigger(trigger: &str) -> &'static str {
    match trigger {
        "flagged_inbound" => {
            "Inbound message was flagged for prompt injection; human approval required."
        }
        "tainted_context" => {
            "Conversation is tainted until a human resets the flagged-inbound hold; human approval required."
        }
        "rule_of_two" => {
            "A sensitive calendar read occurred in this conversation turn; human approval required before sending."
        }
        "reviewer_ask" => "Reviewer triage requires human approval.",
        "reviewer_error" => "Reviewer triage failed; human approval required.",
        _ => "Human approval required before sending.",
    }
}

/// How long an in-progress idempotency reservation stays alive before it can
/// be retried (covers a crashed request without waiting the full TTL).
pub const IDEMPOTENCY_RESERVATION_MS: u64 = 120_000;

/// Sentinel stored in `outcome_json` while an idempotent submission is in
/// flight. It is never returned as a replay outcome.
const IDEMPOTENCY_IN_PROGRESS: &str = "__in_progress__";

/// Stored MCP idempotency outcome for one relationship-scoped key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredIdempotency {
    pub draft_hash: String,
    pub outcome_json: String,
    pub expires_at_ms: u64,
}

/// Result of atomically claiming an MCP idempotency key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyClaimOutcome {
    /// First claim for this key/draft; caller must complete or abort it with
    /// the returned ownership token.
    Reserved { claim_id: String },
    /// Another request with the same key/draft is still in flight.
    InProgress,
    /// The key already completed with the same draft; replay this outcome.
    Replay(StoredIdempotency),
    /// The key is bound to a different draft hash.
    Conflict,
}

/// Result of atomically attempting to hold a pending approval under caps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldApprovalOutcome {
    Created(Approval),
    /// An identical pending draft already exists; no new row was inserted.
    Coalesced(Approval),
    /// An identical draft is currently being resolved (`sending`); the caller
    /// should return a retryable closed denial instead of inserting a duplicate.
    InFlight,
    LimitPerPeer,
    LimitGlobal,
}

/// Result of atomically recording an untrusted submission attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmissionAttemptOutcome {
    Allowed { count_in_window: usize },
    RateLimited,
}

/// Durable per-relationship flagged-inbound latch with its compare-and-clear token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationshipFlagLatch {
    pub relationship_id: String,
    pub flagged_message_id: String,
    pub set_at_ms: u64,
}

/// Result of compare-and-clear for a flagged-inbound latch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClearLatchOutcome {
    Cleared(RelationshipFlagLatch),
    Absent,
    Mismatch(Option<RelationshipFlagLatch>),
}

/// Result of inserting/verifying an inbound message id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundInsertOutcome {
    Inserted,
    Duplicate,
    IdCollision,
}

/// Why a quick-reply Postbox commit was blocked at commit time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickReplyBlock {
    FlaggedHold,
    TaintedHold,
    RuleOfTwoHold,
    Denied(DenyKind),
}

impl QuickReplyBlock {
    pub const fn code(self) -> &'static str {
        match self {
            QuickReplyBlock::FlaggedHold => "flagged_inbound",
            QuickReplyBlock::TaintedHold => "tainted_context",
            QuickReplyBlock::RuleOfTwoHold => "rule_of_two",
            QuickReplyBlock::Denied(kind) => kind.as_str(),
        }
    }
}

/// Outcome of atomically creating a quick-reply template.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateQuickReplyOutcome {
    Created(QuickReplyTemplate),
    Invalid(QuickReplyValidationError),
    LimitPerRelationship,
    LimitGlobal,
    LimitStored,
    RelationshipNotFound,
    RelationshipInactive,
}

/// Result of revoking a quick-reply template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickReplyRevokeResult {
    pub template: QuickReplyTemplate,
    pub newly_revoked: bool,
    pub cancelled_outbox: usize,
    pub cancelled_message_ids: Vec<String>,
    pub pending_holds: usize,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevokeQuickReplyOutcome {
    Revoked(QuickReplyRevokeResult),
    NotFound,
}

/// One consumed connector action use row (never refunded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorActionUse {
    pub use_id: String,
    pub grant_id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub account_handle: String,
    pub action_id: String,
    pub worker_action_id: String,
    pub planned_hash: String,
    pub outcome: ConnectorUseOutcome,
    pub created_at_ms: u64,
    pub resolved_at_ms: Option<u64>,
    pub turn_message_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorUseOutcome {
    Consumed,
    Completed,
    Failed,
}

impl ConnectorUseOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Consumed => "consumed",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumeConnectorUseOutcome {
    Consumed(ConnectorActionUse),
    Denied(ConnectorDenyKind),
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateConnectorGrantOutcome {
    Created {
        grant: ConnectorActionGrant,
        superseded: Option<String>,
    },
    StaleActiveGrant,
    LimitPerRelationship,
    LimitGlobal,
    RelationshipNotFound,
    RelationshipInactive,
    Invalid(ConnectorValidationError),
}

/// Closed use-row outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickReplyUseOutcome {
    Reserved,
    Sent,
    Queued,
    Failed,
}

impl QuickReplyUseOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            QuickReplyUseOutcome::Reserved => "reserved",
            QuickReplyUseOutcome::Sent => "sent",
            QuickReplyUseOutcome::Queued => "queued",
            QuickReplyUseOutcome::Failed => "failed",
        }
    }
    fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "reserved" => Ok(QuickReplyUseOutcome::Reserved),
            "sent" => Ok(QuickReplyUseOutcome::Sent),
            "queued" => Ok(QuickReplyUseOutcome::Queued),
            "failed" => Ok(QuickReplyUseOutcome::Failed),
            other => Err(StoreError::Corrupt(format!(
                "unknown quick-reply use outcome '{other}'"
            ))),
        }
    }
}

/// Optional MCP idempotency linkage persisted with a quick-reply use row so a
/// retry after a crash can recover the original outcome without a second use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickReplyIdempotencyContext {
    pub key_hash: String,
    pub fingerprint: String,
}

/// A live quick-reply reservation holding the per-use OS lock guard.
#[derive(Debug)]
pub struct QuickReplyUseReservation {
    pub template: QuickReplyTemplate,
    pub use_id: String,
    pub message_id: String,
    pub claim_id: String,
    pub generation: u64,
    pub remaining_uses: u32,
    _lock: Option<File>,
}

impl QuickReplyUseReservation {
    /// True when this reservation owns a file-backed advisory lock.
    pub fn has_os_lock(&self) -> bool {
        self._lock.is_some()
    }
}

/// Outcome of reserving one quick-reply use.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum ReserveQuickReplyOutcome {
    Reserved(QuickReplyUseReservation),
    HeldFlagged,
    HeldTainted,
    HeldRuleOfTwo,
    Denied(DenyKind),
}

/// Outcome of a pre-transport / queue-commit / drain eligibility check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuickReplyDispatchStatus {
    Allowed,
    FlaggedHold,
    TaintedHold,
    RuleOfTwoHold,
    Denied(DenyKind),
}

/// Outcome of atomically committing a direct quick-reply send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitQuickReplyUseOutcome {
    Committed,
    ClaimLost,
    Conflict,
}

/// Policy facts read in one consistent snapshot for pure template evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuickReplyPolicyFacts {
    pub flag_latch: Option<RelationshipFlagLatch>,
    pub latest_inbound_flags: Vec<InboundFlag>,
    pub has_inbound_turn: bool,
    pub pending_approval: bool,
    pub last_outbound_automatic: bool,
    pub invocation_in_progress: bool,
    pub turn_message_id: Option<String>,
    pub turn_current: bool,
    pub conversation_tainted: bool,
    pub sensitive_read_in_turn: bool,
}

/// Persisted latest-inbound turn snapshot (rowid insertion order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatestInboundState {
    pub message_id: String,
    pub flags: Vec<InboundFlag>,
}

/// Content-free provenance for approvals held from a quick-reply invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalQuickReplyProvenance {
    pub approval_id: String,
    pub choice_id: String,
    pub template_hash: String,
    pub recorded_at_ms: u64,
}

/// Outcome of recovering a recent quick-reply use for an MCP idempotency key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyUseLookup {
    None,
    Conflict,
    Live,
    Finished {
        outcome: QuickReplyUseOutcome,
        message_id: String,
        outbox_expires_at_ms: Option<u64>,
    },
}

/// Result of finishing an approval with its outbound message and optional latch clear.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalApprovedCommit {
    pub finished: bool,
    pub latch_cleared: Option<RelationshipFlagLatch>,
}

/// Where a `flagged_inbound` approval's taint-link snapshot comes from.
///
/// `Pinned` is used by broker/ACP runs (including `None` when the run started
/// with no inbound turn: no link is recorded, even if a flagged inbound arrives
/// mid-run). `CurrentLatch` is used by direct MCP free-text holds with no pinned
/// run, where snapshotting the current latch is the correct source context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalTaintSource<'a> {
    /// Source/pinned conversation turn (None records no taint link).
    Pinned(Option<&'a str>),
    /// Snapshot the current `relationship_flag_latches.flagged_message_id`.
    CurrentLatch,
}
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Errors produced by peergent-store.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("corrupt data: {0}")]
    Corrupt(String),
    #[error("audit chain error: {0}")]
    AuditChain(String),
    #[error("already initialized: {0}")]
    AlreadyInitialized(String),
}

/// Identity row persisted locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredIdentity {
    pub agent_id: String,
    pub display_name: String,
    pub ed25519_pub: String,
    pub x25519_pub: String,
    pub ml_dsa_pub: String,
    pub ml_kem_pub: String,
    pub created_at_ms: u64,
    pub key_generation: u32,
}

/// Lifecycle status of a local device record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus {
    Active,
    Revoked,
}

impl DeviceStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }

    fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "active" => Ok(Self::Active),
            "revoked" => Ok(Self::Revoked),
            other => Err(StoreError::Corrupt(format!(
                "unknown device status '{other}'"
            ))),
        }
    }
}

/// Local device metadata record. This is a local roster/UX record, not a
/// distributed trust list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDevice {
    pub device_id: String,
    pub display_name: String,
    pub status: DeviceStatus,
    pub is_current: bool,
    pub enrolled_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
}

/// Outcome of the atomic identity-rotation store transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRotationStoreOutcome {
    pub revoked_relationships: usize,
    pub revoked_devices: Vec<StoredDevice>,
    pub target_device_id: Option<String>,
    pub cancelled_jobs: Vec<OngoingJob>,
}

/// A relationship plus the pinned public keys and reachable endpoints of the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRelationship {
    pub relationship: Relationship,
    pub peer_ed25519_pub: String,
    pub peer_x25519_pub: String,
    pub peer_ml_dsa_pub: String,
    pub peer_ml_kem_pub: String,
    pub peer_endpoints: Vec<EndpointDescriptor>,
    pub peer_key_generation: u32,
    pub peer_root_ed25519_pub: String,
    pub peer_root_x25519_pub: String,
    pub peer_root_ml_dsa_pub: String,
}

impl StoredRelationship {
    /// First TCP endpoint, if the peer advertised one (used for legacy display fields).
    pub fn primary_tcp_addr(&self) -> Option<&str> {
        self.peer_endpoints
            .iter()
            .find_map(|endpoint| match endpoint {
                EndpointDescriptor::Tcp { addr } => Some(addr.as_str()),
                EndpointDescriptor::Iroh { .. } => None,
            })
    }

    /// Raw display predicate: both peer PQ columns are empty (legacy v2 row).
    /// Authoritative validation/classification lives in `peergent-crypto`.
    pub fn is_legacy_v2(&self) -> bool {
        self.peer_ml_dsa_pub.is_empty() && self.peer_ml_kem_pub.is_empty()
    }
}

/// Outcome of a transactional trust-preset update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresetUpdateOutcome {
    /// No relationship exists for this peer agent id.
    NotFound,
    /// The relationship is revoked or expired and cannot be re-trusted.
    Inactive(StoredRelationship),
    /// The relationship already has the requested preset.
    Unchanged(StoredRelationship),
    /// The preset changed; includes the previous preset.
    Changed {
        relationship: StoredRelationship,
        previous: TrustPreset,
    },
}

/// Outcome of a transactional relationship-mode update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModeUpdateOutcome {
    /// No relationship exists for this peer agent id.
    NotFound,
    /// The relationship is revoked or expired and cannot change mode.
    Inactive(StoredRelationship),
    /// The relationship already has the requested mode.
    Unchanged(StoredRelationship),
    /// The mode changed; includes the previous mode.
    Changed {
        relationship: StoredRelationship,
        previous: RelationshipMode,
    },
}

/// Atomic result of pausing (detaching) a peer relationship.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PauseRelationshipOutcome {
    /// The active relationship was paused and its active jobs were cancelled.
    Paused {
        relationship: StoredRelationship,
        cancelled_jobs: Vec<OngoingJob>,
    },
    /// The newest relationship was already paused.
    Unchanged(StoredRelationship),
    /// No relationship exists for this peer agent id.
    NotFound,
    /// The relationship is not in a state that can be paused.
    Inactive(StoredRelationship),
}

/// Atomic result of resuming (re-attaching) a paused peer relationship.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeRelationshipOutcome {
    /// The paused relationship was resumed to active.
    Resumed(StoredRelationship),
    /// The newest relationship was already active.
    Unchanged(StoredRelationship),
    /// No relationship exists for this peer agent id.
    NotFound,
    /// The relationship is not in a state that can be resumed.
    Inactive(StoredRelationship),
}

/// A stored invite record. `secret_hash` is the SHA-256 hex of the bearer secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredInvite {
    pub id: String,
    pub secret_hash: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub consumed_at_ms: Option<u64>,
}

/// Direction of a stored message relative to the local agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageDirection {
    Inbound,
    Outbound,
}

impl MessageDirection {
    fn as_str(self) -> &'static str {
        match self {
            MessageDirection::Inbound => "inbound",
            MessageDirection::Outbound => "outbound",
        }
    }

    fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "inbound" => Ok(MessageDirection::Inbound),
            "outbound" => Ok(MessageDirection::Outbound),
            other => Err(StoreError::Corrupt(format!(
                "unknown message direction '{other}'"
            ))),
        }
    }
}

/// A stored envelope: active v3 messages or display-only legacy v1 history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredEnvelope {
    V3(MessageEnvelope),
    LegacyV1(LegacyMessageEnvelope),
}

impl StoredEnvelope {
    /// True for pre-v3 (protocol v2) historical messages (display-only).
    pub fn is_legacy_v2(&self) -> bool {
        matches!(self, Self::LegacyV1(_))
    }

    /// Active v3 envelope, if this is not legacy history.
    pub fn as_v3(&self) -> Option<&MessageEnvelope> {
        match self {
            Self::V3(envelope) => Some(envelope),
            Self::LegacyV1(_) => None,
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::V3(e) => &e.id,
            Self::LegacyV1(e) => &e.id,
        }
    }

    pub fn rel(&self) -> &str {
        match self {
            Self::V3(e) => &e.rel,
            Self::LegacyV1(e) => &e.rel,
        }
    }

    pub fn conv(&self) -> &str {
        match self {
            Self::V3(e) => &e.conv,
            Self::LegacyV1(e) => &e.conv,
        }
    }

    pub fn from(&self) -> &str {
        match self {
            Self::V3(e) => &e.from,
            Self::LegacyV1(e) => &e.from,
        }
    }

    pub fn to(&self) -> &str {
        match self {
            Self::V3(e) => &e.to,
            Self::LegacyV1(e) => &e.to,
        }
    }

    pub fn ts_ms(&self) -> u64 {
        match self {
            Self::V3(e) => e.ts_ms,
            Self::LegacyV1(e) => e.ts_ms,
        }
    }

    pub fn generation(&self) -> u64 {
        match self {
            Self::V3(e) => e.generation,
            Self::LegacyV1(e) => e.generation,
        }
    }

    pub fn kind(&self) -> MessageKind {
        match self {
            Self::V3(e) => e.kind,
            Self::LegacyV1(e) => e.kind,
        }
    }

    pub fn parts(&self) -> &[Part] {
        match self {
            Self::V3(e) => &e.parts,
            Self::LegacyV1(e) => &e.parts,
        }
    }

    pub fn in_reply_to(&self) -> Option<&str> {
        match self {
            Self::V3(e) => e.in_reply_to.as_deref(),
            Self::LegacyV1(e) => e.in_reply_to.as_deref(),
        }
    }

    pub fn expires_at_ms(&self) -> Option<u64> {
        match self {
            Self::V3(e) => e.expires_at_ms,
            Self::LegacyV1(e) => e.expires_at_ms,
        }
    }
}

/// A stored envelope row (active v3 or legacy v1 display history).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    pub relationship_id: String,
    pub direction: MessageDirection,
    pub envelope: StoredEnvelope,
    pub created_at_ms: u64,
}

/// One entry in the append-only, hash-chained audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: i64,
    pub ts_ms: u64,
    pub actor: String,
    pub event: String,
    pub detail_json: String,
    pub prev_hash: String,
    pub hash: String,
}

/// Maximum durable Postbox outbox rows per relationship across all states.
pub const MAX_POSTBOX_OUTBOX_PER_RELATIONSHIP: usize = 32;
/// Maximum durable Postbox outbox rows globally across all states.
pub const MAX_POSTBOX_OUTBOX_TOTAL: usize = 256;

/// Atomic result of confirming a rule proposal.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmRuleProposalOutcome {
    Confirmed {
        proposal: RuleProposal,
        rule: Rule,
        superseded_setup: Vec<RuleProposal>,
    },
    NotPending,
    RelationshipInactive,
}

/// Atomic result of inserting an ongoing job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertOngoingJobOutcome {
    Inserted,
    ActiveJobExists,
    RelationshipInactive,
}

/// Atomic result of cancelling an ongoing job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelOngoingJobOutcome {
    Cancelled(OngoingJob),
    Expired(OngoingJob),
    AlreadyTerminal(OngoingJob),
    NotFound,
}

/// Atomic result of claiming one trigger for an ongoing job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimOngoingJobOutcome {
    Claimed { job: OngoingJob, trigger_index: u32 },
    Expired(OngoingJob),
    Exhausted(OngoingJob),
    Cancelled(OngoingJob),
    Unavailable,
}

/// Lifecycle of a durable sender outbox row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostboxOutboxState {
    Pending,
    Deposited,
    WithdrawPending,
}

impl PostboxOutboxState {
    /// Wire/database name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Deposited => "deposited",
            Self::WithdrawPending => "withdraw_pending",
        }
    }

    fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "pending" => Ok(Self::Pending),
            "deposited" => Ok(Self::Deposited),
            "withdraw_pending" => Ok(Self::WithdrawPending),
            other => Err(StoreError::Corrupt(format!(
                "unknown postbox outbox state '{other}'"
            ))),
        }
    }
}

/// One durable sender outbox row. `record_json` holds the sealed relay record
/// while pending and is cleared once deposited/withdrawing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPostboxOutbox {
    pub message_id: String,
    pub relationship_id: String,
    pub generation: u64,
    pub routing_id: String,
    pub deposit_id: String,
    pub expires_at_ms: u64,
    pub record_json: String,
    pub state: PostboxOutboxState,
    pub attempts: u32,
    pub next_attempt_at_ms: u64,
    pub last_error: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Input for an atomic queued-postbox commit. Carries the signed envelope so
/// the store can insert the local outbound message row in the same transaction
/// as the outbox row (and finish a claimed approval when applicable).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPostboxOutbox {
    pub message_id: String,
    pub relationship_id: String,
    pub generation: u64,
    pub routing_id: String,
    pub deposit_id: String,
    pub expires_at_ms: u64,
    pub record_json: String,
    pub envelope: MessageEnvelope,
    pub next_attempt_at_ms: u64,
    pub created_at_ms: u64,
}

/// Counts of durable outbox rows by state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct PostboxOutboxCounts {
    pub pending: usize,
    pub deposited: usize,
    pub withdraw_pending: usize,
}

/// Reference to an expired/purged outbox row for audit emission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostboxOutboxRef {
    pub message_id: String,
    pub relationship_id: String,
}

/// Why a queued-postbox commit was refused before any durable write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostboxCommitRejection {
    RelationshipInactive,
    RelationshipMismatch,
    GenerationMismatch,
    CapabilityMissing,
    MessageConflict,
    QuotaExceeded,
    ApprovalClaimLost,
    ApprovalNotSending,
    QuickReplyUnavailable(QuickReplyBlock),
}

/// Result of an atomic queued-postbox commit.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostboxCommitOutcome {
    Committed {
        row: StoredPostboxOutbox,
        message_inserted: bool,
        latch_cleared: Option<RelationshipFlagLatch>,
    },
    Rejected(PostboxCommitRejection),
}

/// Reason an outbox row was moved to `withdraw_pending` by reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostboxCancelReason {
    RelationshipInactive,
    GenerationMismatch,
    CapabilityMissing,
    LegacyRelationship,
    QuickReplyUnavailable,
}

impl PostboxCancelReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RelationshipInactive => "relationship_inactive",
            Self::GenerationMismatch => "generation_mismatch",
            Self::CapabilityMissing => "capability_missing",
            Self::LegacyRelationship => "legacy_relationship",
            Self::QuickReplyUnavailable => "quick_reply_unavailable",
        }
    }
}

/// A reconciled outbox row that must now be withdrawn from the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostboxOutboxCancel {
    pub message_id: String,
    pub relationship_id: String,
    pub reason: PostboxCancelReason,
}

fn approval_status_str(status: ApprovalStatus) -> &'static str {
    match status {
        ApprovalStatus::Pending => "pending",
        ApprovalStatus::Sending => "sending",
        ApprovalStatus::Approved => "approved",
        ApprovalStatus::Denied => "denied",
        ApprovalStatus::Dropped => "dropped",
    }
}

const SCHEMA: &str = r#"
CREATE TABLE identity (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    agent_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    ed25519_pub TEXT NOT NULL,
    x25519_pub TEXT NOT NULL,
    ml_dsa_pub TEXT NOT NULL DEFAULT '',
    ml_kem_pub TEXT NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL,
    key_generation INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE relationships (
    id TEXT PRIMARY KEY,
    peer_agent_id TEXT NOT NULL,
    peer_display_name TEXT NOT NULL,
    peer_ed25519_pub TEXT NOT NULL,
    peer_x25519_pub TEXT NOT NULL,
    peer_ml_dsa_pub TEXT NOT NULL DEFAULT '',
    peer_ml_kem_pub TEXT NOT NULL DEFAULT '',
    peer_endpoints_json TEXT NOT NULL DEFAULT '[]',
    preset TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'mediated',
    state TEXT NOT NULL,
    space_only INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    started_at_ms INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    peer_key_generation INTEGER NOT NULL DEFAULT 0,
    peer_root_ed25519_pub TEXT NOT NULL DEFAULT '',
    peer_root_x25519_pub TEXT NOT NULL DEFAULT '',
    peer_root_ml_dsa_pub TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_relationships_peer ON relationships(peer_agent_id);
-- At most one live relationship per peer agent id.
CREATE UNIQUE INDEX idx_relationships_one_live_peer
    ON relationships(peer_agent_id)
    WHERE state NOT IN ('revoked', 'expired');

CREATE TABLE invites (
    id TEXT PRIMARY KEY,
    secret_hash TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    consumed_at_ms INTEGER
);

CREATE TABLE messages (
    id TEXT PRIMARY KEY,
    relationship_id TEXT NOT NULL REFERENCES relationships(id),
    direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound')),
    envelope_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_messages_rel ON messages(relationship_id, created_at_ms);

CREATE TABLE rules (
    id TEXT PRIMARY KEY,
    relationship_id TEXT NOT NULL REFERENCES relationships(id),
    rule_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_rules_rel ON rules(relationship_id, created_at_ms);

CREATE TABLE approvals (
    id TEXT PRIMARY KEY,
    relationship_id TEXT NOT NULL REFERENCES relationships(id),
    status TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    resolved_at_ms INTEGER,
    claimed_at_ms INTEGER,
    claim_id TEXT,
    draft_hash TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL
);
CREATE INDEX idx_approvals_status ON approvals(status, created_at_ms);
CREATE UNIQUE INDEX idx_approvals_pending_draft
    ON approvals(relationship_id, draft_hash) WHERE status IN ('pending', 'sending');

CREATE TABLE audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    actor TEXT NOT NULL,
    event TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);

CREATE TABLE postbox_outbox (
    message_id TEXT PRIMARY KEY,
    relationship_id TEXT NOT NULL REFERENCES relationships(id),
    generation INTEGER NOT NULL,
    routing_id TEXT NOT NULL,
    deposit_id TEXT NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending','deposited','withdraw_pending')),
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at_ms INTEGER NOT NULL,
    last_error TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(routing_id, deposit_id)
);
CREATE INDEX idx_postbox_outbox_state_next ON postbox_outbox(state, next_attempt_at_ms);
CREATE INDEX idx_postbox_outbox_rel ON postbox_outbox(relationship_id, state);

CREATE TABLE devices (
    device_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active','revoked')),
    is_current INTEGER NOT NULL DEFAULT 0 CHECK (is_current IN (0, 1)),
    enrolled_at_ms INTEGER NOT NULL,
    revoked_at_ms INTEGER
);
CREATE UNIQUE INDEX idx_devices_one_current ON devices(is_current) WHERE is_current = 1;
CREATE INDEX idx_devices_status ON devices(status);

CREATE TABLE user_messages (
  id TEXT PRIMARY KEY,
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  peer_agent_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  reply_to_approval_id TEXT,
  reply_to_proposal_id TEXT
);
CREATE INDEX idx_user_messages_rel ON user_messages(relationship_id, created_at_ms, id);

CREATE TABLE rule_proposals (
  id TEXT PRIMARY KEY,
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  status TEXT NOT NULL CHECK (status IN ('pending','confirmed','rejected','superseded')),
  created_at_ms INTEGER NOT NULL,
  resolved_at_ms INTEGER,
  payload_json TEXT NOT NULL
);
CREATE INDEX idx_rule_proposals_rel ON rule_proposals(relationship_id, created_at_ms, id);
CREATE INDEX idx_rule_proposals_status ON rule_proposals(status, relationship_id);

CREATE TABLE ongoing_jobs (
  id TEXT PRIMARY KEY,
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  peer_agent_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active','cancelled','exhausted','expired')),
  max_triggers INTEGER NOT NULL,
  triggers_used INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  payload_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_ongoing_jobs_one_active
  ON ongoing_jobs(relationship_id) WHERE status = 'active';
CREATE INDEX idx_ongoing_jobs_rel ON ongoing_jobs(relationship_id, created_at_ms, id);

CREATE TABLE policy_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT INTO policy_meta (key, value) VALUES ('policy_epoch', '5');
INSERT INTO policy_meta (key, value) VALUES ('description', 'taint_aware_rule_of_two');

CREATE TABLE submission_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    relationship_id TEXT NOT NULL REFERENCES relationships(id),
    source TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_submission_attempts_rel_time
    ON submission_attempts(relationship_id, created_at_ms);

CREATE TABLE idempotency_keys (
    relationship_id TEXT NOT NULL REFERENCES relationships(id),
    key TEXT NOT NULL,
    draft_hash TEXT NOT NULL,
    outcome_json TEXT NOT NULL,
    claim_id TEXT NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (relationship_id, key)
);
CREATE INDEX idx_idempotency_expires ON idempotency_keys(expires_at_ms);

CREATE TABLE quick_reply_templates (
  choice_id TEXT PRIMARY KEY,
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  peer_agent_id TEXT NOT NULL,
  label TEXT NOT NULL,
  text TEXT NOT NULL,
  template_hash TEXT NOT NULL,
  draft_hash TEXT NOT NULL,
  max_uses INTEGER NOT NULL CHECK (max_uses BETWEEN 1 AND 10),
  uses_count INTEGER NOT NULL DEFAULT 0 CHECK (uses_count >= 0 AND uses_count <= max_uses),
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER,
  revoke_reason TEXT CHECK (revoke_reason IS NULL OR revoke_reason = 'human_revoked'),
  CHECK ((revoked_at_ms IS NULL) = (revoke_reason IS NULL))
);
CREATE INDEX idx_quick_reply_templates_rel
  ON quick_reply_templates(relationship_id, created_at_ms, choice_id);
CREATE INDEX idx_quick_reply_templates_live
  ON quick_reply_templates(revoked_at_ms, expires_at_ms);

CREATE TABLE relationship_flag_latches (
  relationship_id TEXT PRIMARY KEY REFERENCES relationships(id),
  flagged_message_id TEXT NOT NULL,
  set_at_ms INTEGER NOT NULL
);

CREATE TABLE inbound_message_flags (
  message_id TEXT PRIMARY KEY REFERENCES messages(id),
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  flags_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_inbound_message_flags_rel
  ON inbound_message_flags(relationship_id, message_id);

CREATE TABLE approval_quick_reply_provenance (
  approval_id TEXT PRIMARY KEY REFERENCES approvals(id),
  choice_id TEXT NOT NULL,
  template_hash TEXT NOT NULL,
  recorded_at_ms INTEGER NOT NULL
);

CREATE TABLE approval_taint_links (
  approval_id TEXT PRIMARY KEY REFERENCES approvals(id) ON DELETE CASCADE,
  flagged_message_id TEXT NOT NULL
);

CREATE TABLE quick_reply_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  source TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_quick_reply_attempts_rel_time
  ON quick_reply_attempts(relationship_id, created_at_ms);

CREATE TABLE quick_reply_uses (
  use_id TEXT PRIMARY KEY,
  choice_id TEXT NOT NULL REFERENCES quick_reply_templates(choice_id),
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  template_hash TEXT NOT NULL,
  draft_hash TEXT NOT NULL,
  message_id TEXT NOT NULL UNIQUE,
  outcome TEXT NOT NULL CHECK (outcome IN ('reserved','sent','queued','failed')),
  claim_id TEXT NOT NULL,
  generation INTEGER NOT NULL,
  reserved_at_ms INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  resolved_at_ms INTEGER,
  idempotency_key_hash TEXT,
  request_fingerprint TEXT,
  turn_message_id TEXT REFERENCES messages(id)
);
CREATE INDEX idx_quick_reply_uses_choice
  ON quick_reply_uses(choice_id, created_at_ms);
CREATE INDEX idx_quick_reply_uses_turn
  ON quick_reply_uses(relationship_id, turn_message_id, outcome);
CREATE INDEX idx_quick_reply_uses_rel
  ON quick_reply_uses(relationship_id, created_at_ms);
CREATE INDEX idx_quick_reply_uses_idem
  ON quick_reply_uses(relationship_id, idempotency_key_hash, created_at_ms);
CREATE UNIQUE INDEX idx_quick_reply_one_reserved
  ON quick_reply_uses(relationship_id) WHERE outcome = 'reserved';

CREATE TABLE connector_action_grants (
  grant_id TEXT PRIMARY KEY,
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  peer_agent_id TEXT NOT NULL,
  account_handle TEXT NOT NULL,
  action_id TEXT NOT NULL,
  max_window_ms INTEGER NOT NULL CHECK (max_window_ms BETWEEN 1 AND 2678400000),
  max_uses INTEGER NOT NULL CHECK (max_uses BETWEEN 1 AND 100),
  uses_count INTEGER NOT NULL DEFAULT 0 CHECK (uses_count >= 0 AND uses_count <= max_uses),
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER,
  revoke_reason TEXT CHECK (revoke_reason IS NULL OR revoke_reason IN ('human_revoked','superseded','account_revoked')),
  grant_hash TEXT NOT NULL,
  CHECK ((revoked_at_ms IS NULL) = (revoke_reason IS NULL))
);
CREATE UNIQUE INDEX idx_connector_grants_one_active
  ON connector_action_grants(relationship_id, action_id) WHERE revoked_at_ms IS NULL;
CREATE INDEX idx_connector_grants_rel
  ON connector_action_grants(relationship_id, created_at_ms, grant_id);
CREATE INDEX idx_connector_grants_account
  ON connector_action_grants(account_handle, revoked_at_ms);

CREATE TABLE connector_action_uses (
  use_id TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL REFERENCES connector_action_grants(grant_id) ON DELETE CASCADE,
  relationship_id TEXT NOT NULL,
  peer_agent_id TEXT NOT NULL,
  account_handle TEXT NOT NULL,
  action_id TEXT NOT NULL,
  worker_action_id TEXT NOT NULL,
  planned_hash TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('consumed','completed','failed')),
  created_at_ms INTEGER NOT NULL,
  resolved_at_ms INTEGER,
  turn_message_id TEXT REFERENCES messages(id)
);
CREATE INDEX idx_connector_uses_grant ON connector_action_uses(grant_id, created_at_ms);
CREATE INDEX idx_connector_uses_rel ON connector_action_uses(relationship_id, created_at_ms);
CREATE INDEX idx_connector_uses_turn
  ON connector_action_uses(relationship_id, turn_message_id, outcome);
"#;

/// Verify the v12 turn-correlation columns exist (shape check independent of
/// user_version/epoch so a forged/malformed v12 DB fails closed on both opens).
fn validate_v12_shape(conn: &Connection) -> Result<(), StoreError> {
    conn.prepare("SELECT turn_message_id FROM connector_action_uses LIMIT 0")
        .map_err(|_| StoreError::Corrupt("connector_action_uses missing v12 shape".to_string()))?;
    conn.prepare("SELECT turn_message_id FROM quick_reply_uses LIMIT 0")
        .map_err(|_| StoreError::Corrupt("quick_reply_uses missing v12 shape".to_string()))?;
    conn.prepare("SELECT flagged_message_id FROM approval_taint_links LIMIT 0")
        .map_err(|_| StoreError::Corrupt("approval_taint_links missing v12 shape".to_string()))?;
    Ok(())
}

/// A claimed in-flight approval (`pending -> sending`).
///
/// The claim is fenced by a random `claim_id` stored in the database and by an
/// OS advisory lock on a per-approval lock file held for the lifetime of this
/// guard. The lock is released automatically if the owning process dies, which
/// lets recovery distinguish a crashed resolver from a live (possibly
/// suspended) one without relying only on wall-clock leases.
#[derive(Debug)]
pub struct ApprovalClaim {
    claim_id: String,
    _lock: Option<File>,
}

impl ApprovalClaim {
    /// Fencing token that must be presented to finish or release the claim.
    pub fn claim_id(&self) -> &str {
        &self.claim_id
    }
}

enum ApprovalLock {
    /// Lock acquired; `Some(file)` for file-backed stores, `None` for in-memory.
    Acquired(Option<File>),
    /// Another live resolver holds the lock.
    Busy,
}

/// SQLite-backed state store.
pub struct Store {
    conn: Connection,
    lock_dir: Option<PathBuf>,
}

impl Store {
    /// Open (or create) a store at `path`.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        let lock_dir = path.parent().map(|parent| {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("peergent.sqlite");
            parent.join(format!("{name}.locks"))
        });
        let mut store = Self { conn, lock_dir };
        store.configure(true)?;
        store.migrate()?;
        store.validate_policy_epoch()?;
        validate_v12_shape(&store.conn)?;
        Ok(store)
    }

    /// Open an existing local store strictly for read-only queries.
    ///
    /// No migration, lock directory, pragma writes, or application writes:
    /// the path must be an existing regular file, the connection uses
    /// `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`, and the schema
    /// version must already be the current [`SCHEMA_VERSION`].
    pub fn open_read_only(path: &Path) -> Result<Self, StoreError> {
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "read-only store path must be an existing regular file",
            )));
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::from_millis(500))?;
        conn.execute_batch("PRAGMA query_only = ON;")?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version != SCHEMA_VERSION {
            return Err(StoreError::Corrupt(format!(
                "unsupported schema version {version}"
            )));
        }
        let epoch: Option<String> = conn
            .query_row(
                "SELECT value FROM policy_meta WHERE key = 'policy_epoch'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let epoch_ok =
            epoch.as_deref().and_then(|value| value.parse::<u32>().ok()) == Some(POLICY_EPOCH);
        if !epoch_ok {
            return Err(StoreError::Corrupt(format!(
                "unsupported policy epoch {}",
                epoch.as_deref().unwrap_or("missing")
            )));
        }
        validate_v12_shape(&conn)?;
        Ok(Self {
            conn,
            lock_dir: None,
        })
    }

    /// Open an ephemeral in-memory store (used by tests and `doctor`).
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        let mut store = Self {
            conn,
            lock_dir: None,
        };
        store.configure(false)?;
        store.migrate()?;
        store.validate_policy_epoch()?;
        Ok(store)
    }

    fn configure(&self, file_backed: bool) -> Result<(), StoreError> {
        self.conn.busy_timeout(Duration::from_secs(5))?;
        self.conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        if file_backed {
            self.conn
                .execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
        }
        Ok(())
    }

    fn migrate(&mut self) -> Result<(), StoreError> {
        // BEGIN IMMEDIATE serializes concurrent openers so the version check
        // and schema changes happen atomically and only once.
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        match version {
            0 => {
                tx.execute_batch(SCHEMA)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                tx.commit()?;
            }
            1 => {
                // v1 -> v2: approval claim lease/token columns and at most one
                // live relationship per peer. Older duplicate live links (from
                // before supersession existed) keep the newest row and revoke
                // the rest before the unique index is created.
                tx.execute_batch(
                    "ALTER TABLE approvals ADD COLUMN claimed_at_ms INTEGER;
                     ALTER TABLE approvals ADD COLUMN claim_id TEXT;
                     UPDATE relationships SET state = 'revoked'
                     WHERE state NOT IN ('revoked', 'expired')
                       AND id NOT IN (
                           SELECT id FROM (
                               SELECT id, ROW_NUMBER() OVER (
                                   PARTITION BY peer_agent_id
                                   ORDER BY updated_at_ms DESC, created_at_ms DESC, id DESC
                               ) AS rn
                               FROM relationships
                               WHERE state NOT IN ('revoked', 'expired')
                           ) WHERE rn = 1
                       );
                     CREATE UNIQUE INDEX idx_relationships_one_live_peer
                         ON relationships(peer_agent_id)
                         WHERE state NOT IN ('revoked', 'expired');",
                )?;
                Self::migrate_v2_to_v3(&tx)?;
                Self::migrate_v3_to_v4(&tx)?;
                Self::migrate_v4_to_v5(&tx)?;
                Self::migrate_v5_to_v6(&tx)?;
                Self::migrate_v6_to_v7(&tx)?;
                Self::migrate_v7_to_v8(&tx)?;
                Self::migrate_v8_to_v9(&tx)?;
                Self::migrate_v9_to_v10(&tx)?;
                Self::migrate_v10_to_v11(&tx)?;
                Self::migrate_v11_to_v12(&tx)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                tx.commit()?;
            }
            2 => {
                Self::migrate_v2_to_v3(&tx)?;
                Self::migrate_v3_to_v4(&tx)?;
                Self::migrate_v4_to_v5(&tx)?;
                Self::migrate_v5_to_v6(&tx)?;
                Self::migrate_v6_to_v7(&tx)?;
                Self::migrate_v7_to_v8(&tx)?;
                Self::migrate_v8_to_v9(&tx)?;
                Self::migrate_v9_to_v10(&tx)?;
                Self::migrate_v10_to_v11(&tx)?;
                Self::migrate_v11_to_v12(&tx)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                tx.commit()?;
            }
            3 => {
                Self::migrate_v3_to_v4(&tx)?;
                Self::migrate_v4_to_v5(&tx)?;
                Self::migrate_v5_to_v6(&tx)?;
                Self::migrate_v6_to_v7(&tx)?;
                Self::migrate_v7_to_v8(&tx)?;
                Self::migrate_v8_to_v9(&tx)?;
                Self::migrate_v9_to_v10(&tx)?;
                Self::migrate_v10_to_v11(&tx)?;
                Self::migrate_v11_to_v12(&tx)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                tx.commit()?;
            }
            4 => {
                Self::migrate_v4_to_v5(&tx)?;
                Self::migrate_v5_to_v6(&tx)?;
                Self::migrate_v6_to_v7(&tx)?;
                Self::migrate_v7_to_v8(&tx)?;
                Self::migrate_v8_to_v9(&tx)?;
                Self::migrate_v9_to_v10(&tx)?;
                Self::migrate_v10_to_v11(&tx)?;
                Self::migrate_v11_to_v12(&tx)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                tx.commit()?;
            }
            5 => {
                Self::migrate_v5_to_v6(&tx)?;
                Self::migrate_v6_to_v7(&tx)?;
                Self::migrate_v7_to_v8(&tx)?;
                Self::migrate_v8_to_v9(&tx)?;
                Self::migrate_v9_to_v10(&tx)?;
                Self::migrate_v10_to_v11(&tx)?;
                Self::migrate_v11_to_v12(&tx)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                tx.commit()?;
            }
            6 => {
                Self::migrate_v6_to_v7(&tx)?;
                Self::migrate_v7_to_v8(&tx)?;
                Self::migrate_v8_to_v9(&tx)?;
                Self::migrate_v9_to_v10(&tx)?;
                Self::migrate_v10_to_v11(&tx)?;
                Self::migrate_v11_to_v12(&tx)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                tx.commit()?;
            }
            7 => {
                Self::migrate_v7_to_v8(&tx)?;
                Self::migrate_v8_to_v9(&tx)?;
                Self::migrate_v9_to_v10(&tx)?;
                Self::migrate_v10_to_v11(&tx)?;
                Self::migrate_v11_to_v12(&tx)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                tx.commit()?;
            }
            8 => {
                Self::migrate_v8_to_v9(&tx)?;
                Self::migrate_v9_to_v10(&tx)?;
                Self::migrate_v10_to_v11(&tx)?;
                Self::migrate_v11_to_v12(&tx)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                tx.commit()?;
            }
            9 => {
                Self::migrate_v9_to_v10(&tx)?;
                Self::migrate_v10_to_v11(&tx)?;
                Self::migrate_v11_to_v12(&tx)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                tx.commit()?;
            }
            10 => {
                Self::migrate_v10_to_v11(&tx)?;
                Self::migrate_v11_to_v12(&tx)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                tx.commit()?;
            }
            11 => {
                Self::migrate_v11_to_v12(&tx)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                tx.commit()?;
            }
            SCHEMA_VERSION => {
                tx.commit()?;
            }
            other => {
                return Err(StoreError::Corrupt(format!(
                    "unsupported schema version {other}"
                )));
            }
        }
        Ok(())
    }

    /// v8 -> v9: Phase 0 downgrade guard, submission attempt ledger, MCP
    /// idempotency, and legacy pending-approval cleanup.
    ///
    /// Legacy pending approvals remain pending, but their review trigger is
    /// mapped into the closed Phase 0 hold-trigger set and any old
    /// reviewer/human prose in `reason` is stripped so it cannot re-enter the
    /// approval flow as trusted context. Drafts/hashes are untouched.
    fn migrate_v8_to_v9(tx: &Connection) -> Result<(), StoreError> {
        tx.execute_batch(
            "CREATE TABLE policy_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
             );
             INSERT OR IGNORE INTO policy_meta (key, value) VALUES ('policy_epoch', '2');
             INSERT OR IGNORE INTO policy_meta (key, value) VALUES ('description', 'human_approval_only');
             CREATE TABLE submission_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                source TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
             );
             CREATE INDEX idx_submission_attempts_rel_time
                ON submission_attempts(relationship_id, created_at_ms);
             CREATE TABLE idempotency_keys (
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                key TEXT NOT NULL,
                draft_hash TEXT NOT NULL,
                outcome_json TEXT NOT NULL,
                claim_id TEXT NOT NULL DEFAULT '',
                created_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                PRIMARY KEY (relationship_id, key)
             );
             CREATE INDEX idx_idempotency_expires ON idempotency_keys(expires_at_ms);",
        )?;
        // Add and backfill the indexed draft_hash column on approvals.
        tx.execute_batch("ALTER TABLE approvals ADD COLUMN draft_hash TEXT NOT NULL DEFAULT '';")?;
        // Read every approval payload once; corrupt legacy rows fail the
        // migration transaction closed rather than being silently dropped.
        let all_approvals: Vec<(String, String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, status, payload_json FROM approvals
                 ORDER BY created_at_ms ASC, id ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };
        let mut seen_active_holds: std::collections::HashSet<(String, String)> =
            std::collections::HashSet::new();
        for (id, status, payload) in all_approvals {
            let mut approval: Approval = serde_json::from_str(&payload).map_err(|e| {
                StoreError::Corrupt(format!("stored approval is invalid JSON: {e}"))
            })?;
            let is_active_hold = status == "pending" || status == "sending";
            if !is_active_hold {
                // Resolved historical rows are untouched except for the new
                // indexed draft_hash column; audit/history stays intact.
                tx.execute(
                    "UPDATE approvals SET draft_hash = ?1 WHERE id = ?2",
                    params![approval.draft_hash, id],
                )?;
                continue;
            }
            // Legacy pending AND sending rows are active holds: normalize their
            // trigger/prose, clear any stale claim, close inactive links and
            // deduplicate identical drafts (keep oldest by created_at_ms, id).
            if !CLOSED_APPROVAL_TRIGGERS.contains(&approval.trigger.as_str()) {
                approval.trigger = "human_approval_required".to_string();
            }
            approval.reason = None;
            let rel_state: Option<String> = tx
                .query_row(
                    "SELECT state FROM relationships WHERE id = ?1",
                    params![approval.relationship_id],
                    |row| row.get(0),
                )
                .optional()?;
            let inactive = !matches!(rel_state.as_deref(), Some("active") | Some("paused"));
            let duplicate = !seen_active_holds.insert((
                approval.relationship_id.clone(),
                approval.draft_hash.clone(),
            ));
            let mut new_status = "pending".to_string();
            let mut resolved_at_ms: Option<u64> = None;
            if inactive || duplicate {
                approval.status = ApprovalStatus::Dropped;
                new_status = "dropped".to_string();
                if approval.resolved_at_ms.is_none() {
                    approval.resolved_at_ms = Some(approval.created_at_ms);
                }
                resolved_at_ms = approval.resolved_at_ms;
            } else {
                // A recovered legacy `sending` row becomes pending again; no
                // live resolver exists across the v8→v9 upgrade.
                approval.status = ApprovalStatus::Pending;
            }
            let updated = serde_json::to_string(&approval)?;
            tx.execute(
                "UPDATE approvals
                 SET status = ?1, draft_hash = ?2, payload_json = ?3,
                     claimed_at_ms = NULL, claim_id = NULL, resolved_at_ms = ?4
                 WHERE id = ?5",
                params![
                    new_status,
                    approval.draft_hash,
                    updated,
                    resolved_at_ms.map(u64_to_i64).transpose()?,
                    id
                ],
            )?;
        }
        tx.execute_batch(
            "CREATE UNIQUE INDEX idx_approvals_pending_draft
                ON approvals(relationship_id, draft_hash)
                WHERE status IN ('pending', 'sending');",
        )?;
        // Legacy queued deliveries were authorized under the pre-v9 policy.
        // Never let the v9 daemon deposit them: pending rows are dropped and
        // already-deposited rows are scheduled for withdrawal.
        tx.execute("DELETE FROM postbox_outbox WHERE state = 'pending'", [])?;
        tx.execute(
            "UPDATE postbox_outbox
             SET state = 'withdraw_pending', next_attempt_at_ms = 0
             WHERE state = 'deposited'",
            [],
        )?;
        Ok(())
    }

    /// v9 -> v10: typed quick replies, persisted inbound flags, flag latch,
    /// quick-reply attempt/use ledgers, and approval provenance. Creates no
    /// templates and enables no sends; backfills persisted flag codes and a
    /// current-turn latch from existing flagged inbound history.
    fn migrate_v9_to_v10(tx: &Connection) -> Result<(), StoreError> {
        tx.execute_batch(
            "CREATE TABLE quick_reply_templates (
                choice_id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                peer_agent_id TEXT NOT NULL,
                label TEXT NOT NULL,
                text TEXT NOT NULL,
                template_hash TEXT NOT NULL,
                draft_hash TEXT NOT NULL,
                max_uses INTEGER NOT NULL CHECK (max_uses BETWEEN 1 AND 10),
                uses_count INTEGER NOT NULL DEFAULT 0 CHECK (uses_count >= 0 AND uses_count <= max_uses),
                created_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                revoked_at_ms INTEGER,
                revoke_reason TEXT CHECK (revoke_reason IS NULL OR revoke_reason = 'human_revoked'),
                CHECK ((revoked_at_ms IS NULL) = (revoke_reason IS NULL))
             );
             CREATE INDEX idx_quick_reply_templates_rel
                ON quick_reply_templates(relationship_id, created_at_ms, choice_id);
             CREATE INDEX idx_quick_reply_templates_live
                ON quick_reply_templates(revoked_at_ms, expires_at_ms);
             CREATE TABLE relationship_flag_latches (
                relationship_id TEXT PRIMARY KEY REFERENCES relationships(id),
                flagged_message_id TEXT NOT NULL,
                set_at_ms INTEGER NOT NULL
             );
             CREATE TABLE inbound_message_flags (
                message_id TEXT PRIMARY KEY REFERENCES messages(id),
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                flags_json TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
             );
             CREATE INDEX idx_inbound_message_flags_rel
                ON inbound_message_flags(relationship_id, message_id);
             CREATE TABLE approval_quick_reply_provenance (
                approval_id TEXT PRIMARY KEY REFERENCES approvals(id),
                choice_id TEXT NOT NULL,
                template_hash TEXT NOT NULL,
                recorded_at_ms INTEGER NOT NULL
             );
             CREATE TABLE quick_reply_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                source TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
             );
             CREATE INDEX idx_quick_reply_attempts_rel_time
                ON quick_reply_attempts(relationship_id, created_at_ms);
             CREATE TABLE quick_reply_uses (
                use_id TEXT PRIMARY KEY,
                choice_id TEXT NOT NULL REFERENCES quick_reply_templates(choice_id),
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                template_hash TEXT NOT NULL,
                draft_hash TEXT NOT NULL,
                message_id TEXT NOT NULL UNIQUE,
                outcome TEXT NOT NULL CHECK (outcome IN ('reserved','sent','queued','failed')),
                claim_id TEXT NOT NULL,
                generation INTEGER NOT NULL,
                reserved_at_ms INTEGER NOT NULL,
                created_at_ms INTEGER NOT NULL,
                resolved_at_ms INTEGER,
                idempotency_key_hash TEXT,
                request_fingerprint TEXT
             );
             CREATE INDEX idx_quick_reply_uses_choice
                ON quick_reply_uses(choice_id, created_at_ms);
             CREATE INDEX idx_quick_reply_uses_rel
                ON quick_reply_uses(relationship_id, created_at_ms);
             CREATE INDEX idx_quick_reply_uses_idem
                ON quick_reply_uses(relationship_id, idempotency_key_hash, created_at_ms);
             CREATE UNIQUE INDEX idx_quick_reply_one_reserved
                ON quick_reply_uses(relationship_id) WHERE outcome = 'reserved';
             INSERT INTO policy_meta (key, value) VALUES ('policy_epoch', '3')
                ON CONFLICT(key) DO UPDATE SET value = excluded.value;
             INSERT INTO policy_meta (key, value) VALUES ('description', 'quick_replies_only')
                ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        )?;

        // Backfill persisted inbound flags and current-turn flagged latch from
        // stored history. Unparseable inbound envelopes fail migration closed.
        struct MsgRow {
            rowid: i64,
            relationship_id: String,
            direction: String,
            message_id: String,
            flags: Vec<InboundFlag>,
            created_at_ms: u64,
        }
        let rows: Vec<MsgRow> = {
            let mut stmt = tx.prepare(
                "SELECT rowid, relationship_id, direction, id, envelope_json, created_at_ms
                 FROM messages ORDER BY rowid ASC",
            )?;
            let mapped = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in mapped {
                let (rowid, relationship_id, direction, message_id, envelope_json, created_at) =
                    row?;
                let mut flags = Vec::new();
                if direction == "inbound" {
                    let value: Value = serde_json::from_str(&envelope_json).map_err(|e| {
                        StoreError::Corrupt(format!(
                            "stored inbound envelope is invalid JSON during v9->v10 migration: {e}"
                        ))
                    })?;
                    let version = value.get("v").and_then(Value::as_u64);
                    let parts = match version {
                        Some(3) => {
                            let env: MessageEnvelope = serde_json::from_value(value).map_err(|e| {
                                StoreError::Corrupt(format!(
                                    "stored inbound v3 envelope is invalid during v9->v10 migration: {e}"
                                ))
                            })?;
                            env.parts
                        }
                        Some(1) => {
                            let env: LegacyMessageEnvelope =
                                serde_json::from_value(value).map_err(|e| {
                                    StoreError::Corrupt(format!(
                                        "stored inbound legacy envelope is invalid during v9->v10 migration: {e}"
                                    ))
                                })?;
                            env.parts
                        }
                        other => {
                            return Err(StoreError::Corrupt(format!(
                                "stored inbound envelope has unsupported version {other:?} during v9->v10 migration"
                            )));
                        }
                    };
                    flags = assess_inbound_parts(&parts).flags().to_vec();
                }
                out.push(MsgRow {
                    rowid,
                    relationship_id,
                    direction,
                    message_id,
                    flags,
                    created_at_ms: created_at.max(0) as u64,
                });
            }
            out
        };
        for row in &rows {
            if row.direction != "inbound" {
                continue;
            }
            tx.execute(
                "INSERT INTO inbound_message_flags
                    (message_id, relationship_id, flags_json, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    row.message_id,
                    row.relationship_id,
                    serde_json::to_string(&row.flags)?,
                    u64_to_i64(row.created_at_ms)?,
                ],
            )?;
        }
        let mut last_outbound: std::collections::HashMap<String, i64> =
            std::collections::HashMap::new();
        for row in &rows {
            if row.direction == "outbound" {
                last_outbound.insert(row.relationship_id.clone(), row.rowid);
            }
        }
        let mut latches: std::collections::HashMap<String, (String, u64)> =
            std::collections::HashMap::new();
        for row in &rows {
            if row.direction != "inbound" || row.flags.is_empty() {
                continue;
            }
            let last = last_outbound
                .get(&row.relationship_id)
                .copied()
                .unwrap_or(0);
            if row.rowid > last {
                latches.insert(
                    row.relationship_id.clone(),
                    (row.message_id.clone(), row.created_at_ms),
                );
            }
        }
        for (relationship_id, (message_id, set_at_ms)) in latches {
            tx.execute(
                "INSERT INTO relationship_flag_latches
                    (relationship_id, flagged_message_id, set_at_ms)
                 VALUES (?1, ?2, ?3)",
                params![relationship_id, message_id, u64_to_i64(set_at_ms)?],
            )?;
        }
        Ok(())
    }

    /// v10 -> v11: bounded connector action consent grants and use ledger.
    /// Creates no grants and enables no connector calls.
    fn migrate_v10_to_v11(tx: &Connection) -> Result<(), StoreError> {
        tx.execute_batch(
            "CREATE TABLE connector_action_grants (
                grant_id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                peer_agent_id TEXT NOT NULL,
                account_handle TEXT NOT NULL,
                action_id TEXT NOT NULL,
                max_window_ms INTEGER NOT NULL CHECK (max_window_ms BETWEEN 1 AND 2678400000),
                max_uses INTEGER NOT NULL CHECK (max_uses BETWEEN 1 AND 100),
                uses_count INTEGER NOT NULL DEFAULT 0 CHECK (uses_count >= 0 AND uses_count <= max_uses),
                created_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                revoked_at_ms INTEGER,
                revoke_reason TEXT CHECK (revoke_reason IS NULL OR revoke_reason IN ('human_revoked','superseded','account_revoked')),
                grant_hash TEXT NOT NULL,
                CHECK ((revoked_at_ms IS NULL) = (revoke_reason IS NULL))
             );
             CREATE UNIQUE INDEX idx_connector_grants_one_active
                ON connector_action_grants(relationship_id, action_id) WHERE revoked_at_ms IS NULL;
             CREATE INDEX idx_connector_grants_rel
                ON connector_action_grants(relationship_id, created_at_ms, grant_id);
             CREATE INDEX idx_connector_grants_account
                ON connector_action_grants(account_handle, revoked_at_ms);
             CREATE TABLE connector_action_uses (
                use_id TEXT PRIMARY KEY,
                grant_id TEXT NOT NULL REFERENCES connector_action_grants(grant_id) ON DELETE CASCADE,
                relationship_id TEXT NOT NULL,
                peer_agent_id TEXT NOT NULL,
                account_handle TEXT NOT NULL,
                action_id TEXT NOT NULL,
                worker_action_id TEXT NOT NULL,
                planned_hash TEXT NOT NULL,
                outcome TEXT NOT NULL CHECK (outcome IN ('consumed','completed','failed')),
                created_at_ms INTEGER NOT NULL,
                resolved_at_ms INTEGER
             );
             CREATE INDEX idx_connector_uses_grant
                ON connector_action_uses(grant_id, created_at_ms);
             CREATE INDEX idx_connector_uses_rel
                ON connector_action_uses(relationship_id, created_at_ms);
             INSERT INTO policy_meta (key, value) VALUES ('policy_epoch', '4')
                ON CONFLICT(key) DO UPDATE SET value = excluded.value;
             INSERT INTO policy_meta (key, value) VALUES ('description', 'quick_replies_and_connectors')
                ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        )?;
        Ok(())
    }

    /// v11 -> v12: Phase 4 taint/Rule-of-Two turn correlation + downgrade guard.
    /// Existing rows keep NULL turn_message_id (legacy/migrated); new daemon writes
    /// always pin the turn. Bumps policy epoch/description so older binaries reject.
    fn migrate_v11_to_v12(tx: &Connection) -> Result<(), StoreError> {
        tx.execute_batch(
            "ALTER TABLE connector_action_uses
                ADD COLUMN turn_message_id TEXT REFERENCES messages(id);
             ALTER TABLE quick_reply_uses
                ADD COLUMN turn_message_id TEXT REFERENCES messages(id);
             CREATE INDEX idx_connector_uses_turn
                ON connector_action_uses(relationship_id, turn_message_id, outcome);
             CREATE INDEX idx_quick_reply_uses_turn
                ON quick_reply_uses(relationship_id, turn_message_id, outcome);
             CREATE TABLE IF NOT EXISTS approval_taint_links (
                approval_id TEXT PRIMARY KEY REFERENCES approvals(id) ON DELETE CASCADE,
                flagged_message_id TEXT NOT NULL
             );
             INSERT INTO policy_meta (key, value) VALUES ('policy_epoch', '5')
                ON CONFLICT(key) DO UPDATE SET value = excluded.value;
             INSERT INTO policy_meta (key, value) VALUES ('description', 'taint_aware_rule_of_two')
                ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
        )?;
        Ok(())
    }

    /// v2 -> v3: store multi-transport peer endpoints, backfilling existing
    /// `peer_listen_addr` values as a single TCP endpoint descriptor.
    fn migrate_v2_to_v3(tx: &Connection) -> Result<(), StoreError> {
        tx.execute_batch(
            "ALTER TABLE relationships ADD COLUMN peer_endpoints_json TEXT NOT NULL DEFAULT '[]';",
        )?;
        let legacy: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, peer_listen_addr FROM relationships
                 WHERE peer_listen_addr IS NOT NULL AND trim(peer_listen_addr) <> ''",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };
        for (id, addr) in legacy {
            // Legacy listen_addr values were never fully validated; only
            // backfill descriptors that pass v3 validation, otherwise leave
            // an empty list so the row remains readable (and re-pairing works).
            let candidate = vec![EndpointDescriptor::tcp(addr.trim().to_string())];
            let endpoints = if validate_endpoint_set(&candidate).is_ok() {
                candidate
            } else {
                Vec::new()
            };
            let json = serde_json::to_string(&endpoints)?;
            tx.execute(
                "UPDATE relationships SET peer_endpoints_json = ?1 WHERE id = ?2",
                params![json, id],
            )?;
        }
        Ok(())
    }

    /// v3 -> v4: add per-relationship outbound mode (existing rows default to mediated).
    fn migrate_v3_to_v4(tx: &Connection) -> Result<(), StoreError> {
        tx.execute_batch(
            "ALTER TABLE relationships ADD COLUMN mode TEXT NOT NULL DEFAULT 'mediated';",
        )?;
        Ok(())
    }

    /// v4 -> v5: add the durable sender Postbox outbox table and indexes.
    fn migrate_v4_to_v5(tx: &Connection) -> Result<(), StoreError> {
        tx.execute_batch(
            "CREATE TABLE postbox_outbox (
                message_id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                generation INTEGER NOT NULL,
                routing_id TEXT NOT NULL,
                deposit_id TEXT NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                record_json TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('pending','deposited','withdraw_pending')),
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at_ms INTEGER NOT NULL,
                last_error TEXT,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                UNIQUE(routing_id, deposit_id)
             );
             CREATE INDEX idx_postbox_outbox_state_next ON postbox_outbox(state, next_attempt_at_ms);
             CREATE INDEX idx_postbox_outbox_rel ON postbox_outbox(relationship_id, state);",
        )?;
        Ok(())
    }

    /// v5 -> v6: add hybrid PQ pinned public key columns (empty for migrated
    /// rows, which are classified as legacy v2 or corrupt by the daemon).
    fn migrate_v5_to_v6(tx: &Connection) -> Result<(), StoreError> {
        tx.execute_batch(
            "ALTER TABLE identity ADD COLUMN ml_dsa_pub TEXT NOT NULL DEFAULT '';
             ALTER TABLE identity ADD COLUMN ml_kem_pub TEXT NOT NULL DEFAULT '';
             ALTER TABLE relationships ADD COLUMN peer_ml_dsa_pub TEXT NOT NULL DEFAULT '';
             ALTER TABLE relationships ADD COLUMN peer_ml_kem_pub TEXT NOT NULL DEFAULT '';",
        )?;
        Ok(())
    }

    /// v6 -> v7: add identity/relationship generations, peer root pins with
    /// generation-0 backfill for normal v3 rows, and the local devices table.
    fn migrate_v6_to_v7(tx: &Connection) -> Result<(), StoreError> {
        tx.execute_batch(
            "ALTER TABLE identity ADD COLUMN key_generation INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE relationships ADD COLUMN peer_key_generation INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE relationships ADD COLUMN peer_root_ed25519_pub TEXT NOT NULL DEFAULT '';
             ALTER TABLE relationships ADD COLUMN peer_root_x25519_pub TEXT NOT NULL DEFAULT '';
             ALTER TABLE relationships ADD COLUMN peer_root_ml_dsa_pub TEXT NOT NULL DEFAULT '';
             UPDATE relationships
                SET peer_root_ed25519_pub = peer_ed25519_pub,
                    peer_root_x25519_pub = peer_x25519_pub,
                    peer_root_ml_dsa_pub = peer_ml_dsa_pub
              WHERE peer_ml_dsa_pub <> '' AND peer_ml_kem_pub <> '';
             CREATE TABLE devices (
                device_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('active','revoked')),
                is_current INTEGER NOT NULL DEFAULT 0 CHECK (is_current IN (0, 1)),
                enrolled_at_ms INTEGER NOT NULL,
                revoked_at_ms INTEGER
             );
             CREATE UNIQUE INDEX idx_devices_one_current ON devices(is_current) WHERE is_current = 1;
             CREATE INDEX idx_devices_status ON devices(status);",
        )?;
        Ok(())
    }

    /// v7 -> v8: add local human messages, rule proposals, and bounded ongoing jobs.
    fn migrate_v7_to_v8(tx: &Connection) -> Result<(), StoreError> {
        tx.execute_batch(
            "CREATE TABLE user_messages (
                id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                peer_agent_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                reply_to_approval_id TEXT,
                reply_to_proposal_id TEXT
             );
             CREATE INDEX idx_user_messages_rel ON user_messages(relationship_id, created_at_ms, id);
             CREATE TABLE rule_proposals (
                id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                status TEXT NOT NULL CHECK (status IN ('pending','confirmed','rejected','superseded')),
                created_at_ms INTEGER NOT NULL,
                resolved_at_ms INTEGER,
                payload_json TEXT NOT NULL
             );
             CREATE INDEX idx_rule_proposals_rel ON rule_proposals(relationship_id, created_at_ms, id);
             CREATE INDEX idx_rule_proposals_status ON rule_proposals(status, relationship_id);
             CREATE TABLE ongoing_jobs (
                id TEXT PRIMARY KEY,
                relationship_id TEXT NOT NULL REFERENCES relationships(id),
                peer_agent_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('active','cancelled','exhausted','expired')),
                max_triggers INTEGER NOT NULL,
                triggers_used INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                payload_json TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
             );
             CREATE UNIQUE INDEX idx_ongoing_jobs_one_active
                ON ongoing_jobs(relationship_id) WHERE status = 'active';
             CREATE INDEX idx_ongoing_jobs_rel ON ongoing_jobs(relationship_id, created_at_ms, id);",
        )?;
        Ok(())
    }

    // ----- identity -----

    /// Insert or replace the single local identity row.
    pub fn set_identity(&mut self, identity: &StoredIdentity) -> Result<(), StoreError> {
        Self::set_identity_conn(&self.conn, identity)
    }

    fn set_identity_conn(conn: &Connection, identity: &StoredIdentity) -> Result<(), StoreError> {
        conn.execute(
            "INSERT INTO identity (id, agent_id, display_name, ed25519_pub, x25519_pub,
                                   ml_dsa_pub, ml_kem_pub, created_at_ms, key_generation)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
                agent_id = excluded.agent_id,
                display_name = excluded.display_name,
                ed25519_pub = excluded.ed25519_pub,
                x25519_pub = excluded.x25519_pub,
                ml_dsa_pub = excluded.ml_dsa_pub,
                ml_kem_pub = excluded.ml_kem_pub,
                created_at_ms = excluded.created_at_ms,
                key_generation = excluded.key_generation",
            params![
                identity.agent_id,
                identity.display_name,
                identity.ed25519_pub,
                identity.x25519_pub,
                identity.ml_dsa_pub,
                identity.ml_kem_pub,
                u64_to_i64(identity.created_at_ms)?,
                i64::from(identity.key_generation),
            ],
        )?;
        Ok(())
    }

    /// Fetch the local identity, if initialized.
    pub fn get_identity(&self) -> Result<Option<StoredIdentity>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT agent_id, display_name, ed25519_pub, x25519_pub, ml_dsa_pub, ml_kem_pub, created_at_ms, key_generation FROM identity WHERE id = 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?,
                    ))
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((
                agent_id,
                display_name,
                ed25519_pub,
                x25519_pub,
                ml_dsa_pub,
                ml_kem_pub,
                created_at_ms,
                key_generation,
            )) => Ok(Some(StoredIdentity {
                agent_id,
                display_name,
                ed25519_pub,
                x25519_pub,
                ml_dsa_pub,
                ml_kem_pub,
                created_at_ms: i64_to_u64(created_at_ms)?,
                key_generation: u32::try_from(key_generation).map_err(|_| {
                    StoreError::Corrupt(format!("invalid identity key_generation {key_generation}"))
                })?,
            })),
        }
    }

    /// Transactionally backfill the local identity row's PQ public keys on
    /// daemon-open migration from a legacy schema-v5 database, appending the
    /// `identity_pq_migrated` audit entry in the same transaction.
    ///
    /// - Both columns empty → update row + audit once, return `Ok(true)`.
    /// - Both columns already equal `ml_dsa_pub`/`ml_kem_pub` → no-op `Ok(false)`.
    /// - Partial, mismatched, or missing/wrong-agent rows → `StoreError::Corrupt`.
    pub fn migrate_identity_pq(
        &mut self,
        agent_id: &str,
        ml_dsa_pub: &str,
        ml_kem_pub: &str,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = tx
            .query_row(
                "SELECT agent_id, ml_dsa_pub, ml_kem_pub FROM identity WHERE id = 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((stored_agent, stored_dsa, stored_kem)) = row else {
            return Err(StoreError::Corrupt(
                "identity row missing during PQ migration".to_string(),
            ));
        };
        if stored_agent != agent_id {
            return Err(StoreError::Corrupt(
                "identity agent_id mismatch during PQ migration".to_string(),
            ));
        }
        if stored_dsa.is_empty() && stored_kem.is_empty() {
            let changed = tx.execute(
                "UPDATE identity SET ml_dsa_pub = ?1, ml_kem_pub = ?2
                 WHERE id = 1 AND ml_dsa_pub = '' AND ml_kem_pub = ''",
                params![ml_dsa_pub, ml_kem_pub],
            )?;
            if changed != 1 {
                return Err(StoreError::Corrupt(
                    "identity PQ migration raced with another writer".to_string(),
                ));
            }
            Self::append_audit_conn(
                &tx,
                agent_id,
                "identity_pq_migrated",
                &serde_json::json!({"agent_id": agent_id, "count": 1}).to_string(),
                now_ms,
            )?;
            tx.commit()?;
            return Ok(true);
        }
        if stored_dsa == ml_dsa_pub && stored_kem == ml_kem_pub {
            tx.commit()?;
            return Ok(false);
        }
        Err(StoreError::Corrupt(
            "identity PQ columns are partial or mismatched".to_string(),
        ))
    }

    // ----- relationships -----

    /// Insert or update a relationship and its pinned peer data.
    pub fn upsert_relationship(&mut self, stored: &StoredRelationship) -> Result<(), StoreError> {
        Self::upsert_relationship_conn(&self.conn, stored)
    }

    fn upsert_relationship_conn(
        conn: &Connection,
        stored: &StoredRelationship,
    ) -> Result<(), StoreError> {
        let rel = &stored.relationship;
        conn.execute(
            "INSERT INTO relationships (
                id, peer_agent_id, peer_display_name, peer_ed25519_pub, peer_x25519_pub,
                peer_ml_dsa_pub, peer_ml_kem_pub, peer_endpoints_json, preset, mode, state,
                space_only, generation, revision, started_at_ms, created_at_ms, updated_at_ms,
                peer_key_generation, peer_root_ed25519_pub, peer_root_x25519_pub, peer_root_ml_dsa_pub
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                       ?18, ?19, ?20, ?21)
             ON CONFLICT(id) DO UPDATE SET
                peer_agent_id = excluded.peer_agent_id,
                peer_display_name = excluded.peer_display_name,
                peer_ed25519_pub = excluded.peer_ed25519_pub,
                peer_x25519_pub = excluded.peer_x25519_pub,
                peer_ml_dsa_pub = excluded.peer_ml_dsa_pub,
                peer_ml_kem_pub = excluded.peer_ml_kem_pub,
                peer_endpoints_json = excluded.peer_endpoints_json,
                preset = excluded.preset,
                mode = excluded.mode,
                state = excluded.state,
                space_only = excluded.space_only,
                generation = excluded.generation,
                revision = excluded.revision,
                started_at_ms = excluded.started_at_ms,
                created_at_ms = excluded.created_at_ms,
                updated_at_ms = excluded.updated_at_ms,
                peer_key_generation = excluded.peer_key_generation,
                peer_root_ed25519_pub = excluded.peer_root_ed25519_pub,
                peer_root_x25519_pub = excluded.peer_root_x25519_pub,
                peer_root_ml_dsa_pub = excluded.peer_root_ml_dsa_pub",
            params![
                rel.id,
                rel.peer_agent_id,
                rel.peer_display_name,
                stored.peer_ed25519_pub,
                stored.peer_x25519_pub,
                stored.peer_ml_dsa_pub,
                stored.peer_ml_kem_pub,
                serde_json::to_string(&stored.peer_endpoints)?,
                rel.preset.as_str(),
                rel.mode.as_str(),
                rel.state.as_str(),
                i64::from(rel.space_only),
                u64_to_i64(rel.generation)?,
                u64_to_i64(rel.revision)?,
                u64_to_i64(rel.started_at_ms)?,
                u64_to_i64(rel.created_at_ms)?,
                u64_to_i64(rel.updated_at_ms)?,
                i64::from(stored.peer_key_generation),
                stored.peer_root_ed25519_pub,
                stored.peer_root_x25519_pub,
                stored.peer_root_ml_dsa_pub,
            ],
        )?;
        Ok(())
    }

    fn relationships_for_peer_conn(
        conn: &Connection,
        peer_agent_id: &str,
    ) -> Result<Vec<StoredRelationship>, StoreError> {
        let sql = format!(
            "SELECT {} FROM relationships WHERE peer_agent_id = ?1 \
             ORDER BY (state IN ('revoked', 'expired')) ASC, \
                      updated_at_ms DESC, created_at_ms DESC, id DESC",
            Self::RELATIONSHIP_COLUMNS
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![peer_agent_id], Self::map_relationship_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?.into_stored()?);
        }
        Ok(out)
    }

    /// Insert or update a relationship in one transaction, revoking every other
    /// live relationship with the same peer first. Returns the superseded
    /// relationship ids (newest first, excluding the stored one) and any active
    /// ongoing jobs cancelled by the revocation.
    pub fn upsert_relationship_superseding(
        &mut self,
        stored: &StoredRelationship,
        now_ms: u64,
    ) -> Result<(Vec<String>, Vec<OngoingJob>), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = Self::relationships_for_peer_conn(&tx, &stored.relationship.peer_agent_id)?;
        let mut superseded = Vec::new();
        let mut cancelled_jobs = Vec::new();
        for mut old in existing {
            if old.relationship.id == stored.relationship.id
                || matches!(
                    old.relationship.state,
                    RelationshipState::Revoked | RelationshipState::Expired
                )
            {
                continue;
            }
            old.relationship
                .transition(RelationshipState::Revoked, now_ms)?;
            Self::upsert_relationship_conn(&tx, &old)?;
            let cancelled =
                Self::cancel_active_jobs_for_relationship_conn(&tx, &old.relationship.id, now_ms)?;
            superseded.push(old.relationship.id);
            cancelled_jobs.extend(cancelled);
        }
        Self::upsert_relationship_conn(&tx, stored)?;
        tx.commit()?;
        Ok((superseded, cancelled_jobs))
    }

    /// List every relationship ever recorded for a peer, newest/live first and
    /// including revoked/superseded rows. Used by the human audit view.
    pub fn list_relationships_for_peer(
        &self,
        peer_agent_id: &str,
    ) -> Result<Vec<StoredRelationship>, StoreError> {
        Self::relationships_for_peer_conn(&self.conn, peer_agent_id)
    }

    /// Change the trust preset of the newest relationship with
    /// `peer_agent_id` in one immediate transaction.
    ///
    /// Revoked/expired relationships are rejected as [`PresetUpdateOutcome::Inactive`];
    /// only the preset, revision and updated timestamp are modified, so a
    /// concurrent revoke cannot be overwritten by a stale read.
    pub fn set_relationship_preset(
        &mut self,
        peer_agent_id: &str,
        preset: TrustPreset,
        now_ms: u64,
    ) -> Result<PresetUpdateOutcome, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = Self::relationships_for_peer_conn(&tx, peer_agent_id)?;
        let Some(mut stored) = existing.into_iter().next() else {
            tx.commit()?;
            return Ok(PresetUpdateOutcome::NotFound);
        };
        if matches!(
            stored.relationship.state,
            RelationshipState::Revoked | RelationshipState::Expired
        ) {
            tx.commit()?;
            return Ok(PresetUpdateOutcome::Inactive(stored));
        }
        if stored.relationship.preset == preset {
            tx.commit()?;
            return Ok(PresetUpdateOutcome::Unchanged(stored));
        }
        let previous = stored.relationship.preset;
        stored.relationship.preset = preset;
        stored.relationship.revision = stored.relationship.revision.saturating_add(1);
        stored.relationship.updated_at_ms = now_ms;
        Self::upsert_relationship_conn(&tx, &stored)?;
        tx.commit()?;
        Ok(PresetUpdateOutcome::Changed {
            relationship: stored,
            previous,
        })
    }

    /// Change the outbound mode of the newest relationship with `peer_agent_id` in one
    /// immediate transaction.
    ///
    /// Revoked/expired relationships are rejected as [`ModeUpdateOutcome::Inactive`];
    /// only the mode, revision and updated timestamp are modified, so a concurrent
    /// revoke cannot be overwritten by a stale read. Preset, rules and approvals are
    /// untouched.
    pub fn set_relationship_mode(
        &mut self,
        peer_agent_id: &str,
        mode: RelationshipMode,
        now_ms: u64,
    ) -> Result<ModeUpdateOutcome, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = Self::relationships_for_peer_conn(&tx, peer_agent_id)?;
        let Some(mut stored) = existing.into_iter().next() else {
            tx.commit()?;
            return Ok(ModeUpdateOutcome::NotFound);
        };
        if matches!(
            stored.relationship.state,
            RelationshipState::Revoked | RelationshipState::Expired
        ) {
            tx.commit()?;
            return Ok(ModeUpdateOutcome::Inactive(stored));
        }
        if stored.relationship.mode == mode {
            tx.commit()?;
            return Ok(ModeUpdateOutcome::Unchanged(stored));
        }
        let previous = stored.relationship.mode;
        stored.relationship.mode = mode;
        stored.relationship.revision = stored.relationship.revision.saturating_add(1);
        stored.relationship.updated_at_ms = now_ms;
        Self::upsert_relationship_conn(&tx, &stored)?;
        tx.commit()?;
        Ok(ModeUpdateOutcome::Changed {
            relationship: stored,
            previous,
        })
    }

    /// Revoke every live relationship with `peer_agent_id` in one transaction.
    ///
    /// Returns the newest relationship for that peer (whether or not it was
    /// already revoked), the number of rows transitioned to `revoked`, and the
    /// active ongoing jobs cancelled with those relationships.
    pub fn revoke_relationships_for_peer(
        &mut self,
        peer_agent_id: &str,
        now_ms: u64,
    ) -> Result<(Option<StoredRelationship>, usize, Vec<OngoingJob>), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = Self::relationships_for_peer_conn(&tx, peer_agent_id)?;
        let mut newest = None;
        let mut revoked = 0usize;
        let mut cancelled_jobs = Vec::new();
        for peer in existing {
            let mut peer = peer;
            if !matches!(
                peer.relationship.state,
                RelationshipState::Revoked | RelationshipState::Expired
            ) {
                peer.relationship
                    .transition(RelationshipState::Revoked, now_ms)?;
                Self::upsert_relationship_conn(&tx, &peer)?;
                let cancelled = Self::cancel_active_jobs_for_relationship_conn(
                    &tx,
                    &peer.relationship.id,
                    now_ms,
                )?;
                cancelled_jobs.extend(cancelled);
                revoked += 1;
            }
            if newest.is_none() {
                newest = Some(peer);
            }
        }
        tx.commit()?;
        Ok((newest, revoked, cancelled_jobs))
    }

    /// Pause (detach) the newest relationship for `peer_agent_id` in one immediate
    /// transaction, atomically cancelling its active ongoing jobs.
    ///
    /// Only Active -> Paused transitions are allowed; already-Paused is Unchanged,
    /// and Pending/Accepted/Connecting/Revoked/Expired are Inactive.
    pub fn pause_relationship(
        &mut self,
        peer_agent_id: &str,
        now_ms: u64,
    ) -> Result<PauseRelationshipOutcome, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = Self::relationships_for_peer_conn(&tx, peer_agent_id)?;
        let Some(mut stored) = existing.into_iter().next() else {
            tx.commit()?;
            return Ok(PauseRelationshipOutcome::NotFound);
        };
        match stored.relationship.state {
            RelationshipState::Paused => {
                tx.commit()?;
                Ok(PauseRelationshipOutcome::Unchanged(stored))
            }
            RelationshipState::Active => {
                stored
                    .relationship
                    .transition(RelationshipState::Paused, now_ms)?;
                Self::upsert_relationship_conn(&tx, &stored)?;
                let cancelled_jobs = Self::cancel_active_jobs_for_relationship_conn(
                    &tx,
                    &stored.relationship.id,
                    now_ms,
                )?;
                tx.commit()?;
                Ok(PauseRelationshipOutcome::Paused {
                    relationship: stored,
                    cancelled_jobs,
                })
            }
            _ => {
                tx.commit()?;
                Ok(PauseRelationshipOutcome::Inactive(stored))
            }
        }
    }

    /// Resume (re-attach) the newest relationship for `peer_agent_id` in one
    /// immediate transaction. Only Paused -> Active transitions are allowed;
    /// already-Active is Unchanged and all other states are Inactive.
    pub fn resume_relationship(
        &mut self,
        peer_agent_id: &str,
        now_ms: u64,
    ) -> Result<ResumeRelationshipOutcome, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = Self::relationships_for_peer_conn(&tx, peer_agent_id)?;
        let Some(mut stored) = existing.into_iter().next() else {
            tx.commit()?;
            return Ok(ResumeRelationshipOutcome::NotFound);
        };
        match stored.relationship.state {
            RelationshipState::Active => {
                tx.commit()?;
                Ok(ResumeRelationshipOutcome::Unchanged(stored))
            }
            RelationshipState::Paused => {
                stored
                    .relationship
                    .transition(RelationshipState::Active, now_ms)?;
                Self::upsert_relationship_conn(&tx, &stored)?;
                tx.commit()?;
                Ok(ResumeRelationshipOutcome::Resumed(stored))
            }
            _ => {
                tx.commit()?;
                Ok(ResumeRelationshipOutcome::Inactive(stored))
            }
        }
    }

    fn map_relationship_row(row: &rusqlite::Row<'_>) -> Result<RelationshipRow, rusqlite::Error> {
        Ok(RelationshipRow {
            id: row.get(0)?,
            peer_agent_id: row.get(1)?,
            peer_display_name: row.get(2)?,
            peer_ed25519_pub: row.get(3)?,
            peer_x25519_pub: row.get(4)?,
            peer_ml_dsa_pub: row.get(5)?,
            peer_ml_kem_pub: row.get(6)?,
            peer_endpoints_json: row.get(7)?,
            preset: row.get(8)?,
            mode: row.get(9)?,
            state: row.get(10)?,
            space_only: row.get::<_, i64>(11)?,
            generation: row.get::<_, i64>(12)?,
            revision: row.get::<_, i64>(13)?,
            started_at_ms: row.get::<_, i64>(14)?,
            created_at_ms: row.get::<_, i64>(15)?,
            updated_at_ms: row.get::<_, i64>(16)?,
            peer_key_generation: row.get::<_, i64>(17)?,
            peer_root_ed25519_pub: row.get(18)?,
            peer_root_x25519_pub: row.get(19)?,
            peer_root_ml_dsa_pub: row.get(20)?,
        })
    }

    const RELATIONSHIP_COLUMNS: &'static str = "id, peer_agent_id, peer_display_name, peer_ed25519_pub, peer_x25519_pub, peer_ml_dsa_pub, peer_ml_kem_pub, peer_endpoints_json, preset, mode, state, space_only, generation, revision, started_at_ms, created_at_ms, updated_at_ms, peer_key_generation, peer_root_ed25519_pub, peer_root_x25519_pub, peer_root_ml_dsa_pub";

    /// Get a relationship by its id.
    pub fn get_relationship(&self, id: &str) -> Result<Option<StoredRelationship>, StoreError> {
        let sql = format!(
            "SELECT {} FROM relationships WHERE id = ?1",
            Self::RELATIONSHIP_COLUMNS
        );
        let row = self
            .conn
            .query_row(&sql, params![id], Self::map_relationship_row)
            .optional()?;
        row.map(RelationshipRow::into_stored).transpose()
    }

    /// Get the most recently updated relationship for a peer agent id.
    pub fn get_relationship_by_agent(
        &self,
        peer_agent_id: &str,
    ) -> Result<Option<StoredRelationship>, StoreError> {
        let sql = format!(
            "SELECT {} FROM relationships WHERE peer_agent_id = ?1 ORDER BY updated_at_ms DESC, rowid DESC LIMIT 1",
            Self::RELATIONSHIP_COLUMNS
        );
        let row = self
            .conn
            .query_row(&sql, params![peer_agent_id], Self::map_relationship_row)
            .optional()?;
        row.map(RelationshipRow::into_stored).transpose()
    }

    /// Get the most recently updated **live** relationship (not revoked/expired)
    /// for a peer agent id, ignoring newer revoked/expired historical rows.
    pub fn get_live_relationship_by_agent(
        &self,
        peer_agent_id: &str,
    ) -> Result<Option<StoredRelationship>, StoreError> {
        let sql = format!(
            "SELECT {} FROM relationships WHERE peer_agent_id = ?1
             AND state NOT IN ('revoked', 'expired')
             ORDER BY updated_at_ms DESC, rowid DESC LIMIT 1",
            Self::RELATIONSHIP_COLUMNS
        );
        let row = self
            .conn
            .query_row(&sql, params![peer_agent_id], Self::map_relationship_row)
            .optional()?;
        row.map(RelationshipRow::into_stored).transpose()
    }

    /// List all relationships ordered by creation time.
    pub fn list_relationships(&self) -> Result<Vec<StoredRelationship>, StoreError> {
        let sql = format!(
            "SELECT {} FROM relationships ORDER BY created_at_ms ASC, id ASC",
            Self::RELATIONSHIP_COLUMNS
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], Self::map_relationship_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?.into_stored()?);
        }
        Ok(out)
    }

    // ----- invites -----

    /// Persist a new invite record. Fails if the invite id already exists.
    pub fn create_invite_record(
        &mut self,
        id: &str,
        secret_hash: &str,
        created_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO invites (id, secret_hash, created_at_ms, expires_at_ms, consumed_at_ms)
             VALUES (?1, ?2, ?3, ?4, NULL)",
            params![
                id,
                secret_hash,
                u64_to_i64(created_at_ms)?,
                u64_to_i64(expires_at_ms)?,
            ],
        )?;
        Ok(())
    }

    /// Fetch an invite record by id.
    pub fn get_invite(&self, id: &str) -> Result<Option<StoredInvite>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT id, secret_hash, created_at_ms, expires_at_ms, consumed_at_ms FROM invites WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                    ))
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((id, secret_hash, created_at_ms, expires_at_ms, consumed_at_ms)) => {
                Ok(Some(StoredInvite {
                    id,
                    secret_hash,
                    created_at_ms: i64_to_u64(created_at_ms)?,
                    expires_at_ms: i64_to_u64(expires_at_ms)?,
                    consumed_at_ms: consumed_at_ms.map(i64_to_u64).transpose()?,
                }))
            }
        }
    }

    /// Atomically consume an invite if it matches the secret hash and is unexpired.
    ///
    /// Returns `true` only for the single caller that wins the conditional update.
    pub fn consume_invite(
        &mut self,
        id: &str,
        secret_hash: &str,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let changed = self.conn.execute(
            "UPDATE invites SET consumed_at_ms = ?1
             WHERE id = ?2 AND secret_hash = ?3 AND consumed_at_ms IS NULL AND expires_at_ms > ?1",
            params![u64_to_i64(now_ms)?, id, secret_hash],
        )?;
        Ok(changed == 1)
    }

    // ----- messages -----

    fn ensure_v3_envelope_for_storage(envelope: &MessageEnvelope) -> Result<(), StoreError> {
        if envelope.v != 3 {
            return Err(StoreError::Core(CoreError::InvalidEnvelope(format!(
                "unsupported envelope version {}; protocol v3 requires v=3",
                envelope.v
            ))));
        }
        Ok(())
    }

    /// Insert a verified v3 envelope. Returns `false` for a duplicate message id.
    pub fn insert_message(
        &mut self,
        relationship_id: &str,
        direction: MessageDirection,
        envelope: &MessageEnvelope,
        created_at_ms: u64,
    ) -> Result<bool, StoreError> {
        Self::ensure_v3_envelope_for_storage(envelope)?;
        let envelope_json = serde_json::to_string(envelope)?;
        let changed = self.conn.execute(
            "INSERT OR IGNORE INTO messages (id, relationship_id, direction, envelope_json, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                envelope.id,
                relationship_id,
                direction.as_str(),
                envelope_json,
                u64_to_i64(created_at_ms)?,
            ],
        )?;
        Ok(changed == 1)
    }

    fn map_message_row(
        row: &rusqlite::Row<'_>,
    ) -> Result<(String, String, String, i64), rusqlite::Error> {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    }

    fn message_from_raw(
        relationship_id: String,
        direction: String,
        envelope_json: String,
        created_at_ms: i64,
    ) -> Result<StoredMessage, StoreError> {
        let direction = MessageDirection::parse(&direction)?;
        let value: Value = serde_json::from_str(&envelope_json)
            .map_err(|e| StoreError::Corrupt(format!("stored envelope is invalid JSON: {e}")))?;
        let version = value.get("v").and_then(Value::as_u64);
        let envelope = match version {
            Some(3) => {
                let envelope: MessageEnvelope = serde_json::from_value(value).map_err(|e| {
                    StoreError::Corrupt(format!("stored v3 envelope is invalid: {e}"))
                })?;
                StoredEnvelope::V3(envelope)
            }
            Some(1) => {
                let legacy: LegacyMessageEnvelope = serde_json::from_value(value).map_err(|e| {
                    StoreError::Corrupt(format!("stored legacy envelope is invalid: {e}"))
                })?;
                if legacy.v != 1 {
                    return Err(StoreError::Corrupt(format!(
                        "stored legacy envelope has unexpected version {}",
                        legacy.v
                    )));
                }
                StoredEnvelope::LegacyV1(legacy)
            }
            Some(other) => {
                return Err(StoreError::Corrupt(format!(
                    "unsupported stored envelope version {other}"
                )));
            }
            None => {
                return Err(StoreError::Corrupt(
                    "stored envelope is missing version".to_string(),
                ));
            }
        };
        Ok(StoredMessage {
            relationship_id,
            direction,
            envelope,
            created_at_ms: i64_to_u64(created_at_ms)?,
        })
    }

    /// Fetch a stored message by envelope id.
    pub fn get_message(&self, id: &str) -> Result<Option<StoredMessage>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT relationship_id, direction, envelope_json, created_at_ms FROM messages WHERE id = ?1",
                params![id],
                Self::map_message_row,
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((rel, dir, json, created)) => {
                Ok(Some(Self::message_from_raw(rel, dir, json, created)?))
            }
        }
    }

    /// List messages for a relationship in chronological order.
    /// Latest inbound message by insertion order (rowid), used for turn/taint
    /// correlation instead of wall-clock timestamps.
    pub fn latest_inbound_message(
        &self,
        relationship_id: &str,
    ) -> Result<Option<StoredMessage>, StoreError> {
        let raw: Option<(String, String, String, i64)> = self
            .conn
            .query_row(
                "SELECT relationship_id, direction, envelope_json, created_at_ms
                 FROM messages
                 WHERE relationship_id = ?1 AND direction = 'inbound'
                 ORDER BY rowid DESC LIMIT 1",
                params![relationship_id],
                Self::map_message_row,
            )
            .optional()?;
        match raw {
            None => Ok(None),
            Some((rel, dir, json, created)) => {
                Ok(Some(Self::message_from_raw(rel, dir, json, created)?))
            }
        }
    }

    pub fn list_messages(&self, relationship_id: &str) -> Result<Vec<StoredMessage>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT relationship_id, direction, envelope_json, created_at_ms
             FROM messages WHERE relationship_id = ?1 ORDER BY created_at_ms ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![relationship_id], Self::map_message_row)?;
        let mut out = Vec::new();
        for row in rows {
            let (rel, dir, json, created) = row?;
            out.push(Self::message_from_raw(rel, dir, json, created)?);
        }
        Ok(out)
    }

    // ----- rules -----

    /// Insert or replace a rule.
    pub fn upsert_rule(&mut self, rule: &Rule) -> Result<(), StoreError> {
        let rule_json = serde_json::to_string(rule)?;
        self.conn.execute(
            "INSERT INTO rules (id, relationship_id, rule_json, created_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                relationship_id = excluded.relationship_id,
                rule_json = excluded.rule_json,
                created_at_ms = excluded.created_at_ms",
            params![
                rule.id,
                rule.relationship_id,
                rule_json,
                u64_to_i64(rule.created_at_ms)?,
            ],
        )?;
        Ok(())
    }

    /// List rules for a relationship.
    pub fn list_rules(&self, relationship_id: &str) -> Result<Vec<Rule>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT rule_json FROM rules WHERE relationship_id = ?1 ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![relationship_id], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let json = row?;
            let rule: Rule = serde_json::from_str(&json)
                .map_err(|e| StoreError::Corrupt(format!("stored rule is invalid JSON: {e}")))?;
            out.push(rule);
        }
        Ok(out)
    }

    /// Fetch a rule by id.
    pub fn get_rule(&self, rule_id: &str) -> Result<Option<Rule>, StoreError> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT rule_json FROM rules WHERE id = ?1",
                params![rule_id],
                |row| row.get(0),
            )
            .optional()?;
        match json {
            None => Ok(None),
            Some(json) => Ok(Some(serde_json::from_str(&json).map_err(|e| {
                StoreError::Corrupt(format!("stored rule is invalid JSON: {e}"))
            })?)),
        }
    }

    /// Delete a rule by id, returning the removed rule in the same transaction.
    pub fn delete_rule_returning(&mut self, rule_id: &str) -> Result<Option<Rule>, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let json: Option<String> = tx
            .query_row(
                "SELECT rule_json FROM rules WHERE id = ?1",
                params![rule_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(json) = json else {
            tx.commit()?;
            return Ok(None);
        };
        let rule: Rule = serde_json::from_str(&json)
            .map_err(|e| StoreError::Corrupt(format!("stored rule is invalid JSON: {e}")))?;
        tx.execute("DELETE FROM rules WHERE id = ?1", params![rule_id])?;
        tx.commit()?;
        Ok(Some(rule))
    }

    /// Delete a rule by id. Returns true when a row was removed.
    pub fn delete_rule(&mut self, rule_id: &str) -> Result<bool, StoreError> {
        Ok(self.delete_rule_returning(rule_id)?.is_some())
    }

    // ----- approvals -----

    /// Persist a pending approval.
    pub fn create_approval(&mut self, approval: &Approval) -> Result<(), StoreError> {
        Self::validate_approval_write(approval)?;
        let payload_json = serde_json::to_string(approval)?;
        self.conn.execute(
            "INSERT INTO approvals (id, relationship_id, status, created_at_ms, resolved_at_ms, draft_hash, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                approval.id,
                approval.relationship_id,
                approval_status_str(approval.status),
                u64_to_i64(approval.created_at_ms)?,
                approval.resolved_at_ms.map(u64_to_i64).transpose()?,
                approval.draft_hash,
                payload_json,
            ],
        )?;
        Ok(())
    }

    /// Atomically coalesce or create a pending approval under per-peer/global
    /// caps. Checks and insert happen in one immediate transaction so
    /// concurrent requests cannot exceed the caps or create duplicate pending
    /// drafts for the same relationship.
    pub fn hold_approval_atomic(
        &mut self,
        approval: &Approval,
    ) -> Result<HoldApprovalOutcome, StoreError> {
        self.hold_approval_atomic_for_source(approval, ApprovalTaintSource::CurrentLatch)
    }

    /// Convenience wrapper: pinned source turn (None records no taint link).
    pub fn hold_approval_atomic_for_turn(
        &mut self,
        approval: &Approval,
        source_turn_message_id: Option<&str>,
    ) -> Result<HoldApprovalOutcome, StoreError> {
        self.hold_approval_atomic_for_source(
            approval,
            ApprovalTaintSource::Pinned(source_turn_message_id),
        )
    }

    /// Snapshot the current latch message id for an unpinned MCP free-text hold.
    pub fn hold_approval_atomic_for_current_latch(
        &mut self,
        approval: &Approval,
    ) -> Result<HoldApprovalOutcome, StoreError> {
        self.hold_approval_atomic_for_source(approval, ApprovalTaintSource::CurrentLatch)
    }

    /// Like `hold_approval_atomic`, but for a `flagged_inbound` hold also
    /// snapshots the source according to `source` into `approval_taint_links`
    /// so a later human approval can clear the durable latch only when it is
    /// tied to that exact flagged message (not merely a timestamp). Other
    /// triggers never get a taint link.
    pub fn hold_approval_atomic_for_source(
        &mut self,
        approval: &Approval,
        source: ApprovalTaintSource<'_>,
    ) -> Result<HoldApprovalOutcome, StoreError> {
        if approval.status != ApprovalStatus::Pending {
            return Err(StoreError::Corrupt(
                "hold_approval_atomic requires a pending approval".to_string(),
            ));
        }
        Self::validate_approval_write(approval)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = tx
            .query_row(
                "SELECT status, payload_json FROM approvals
                 WHERE status IN ('pending', 'sending')
                   AND relationship_id = ?1 AND draft_hash = ?2
                 ORDER BY created_at_ms ASC, id ASC LIMIT 1",
                params![approval.relationship_id, approval.draft_hash],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        if let Some((status, payload)) = existing {
            if status == "sending" {
                tx.commit()?;
                return Ok(HoldApprovalOutcome::InFlight);
            }
            let found: Approval = Self::parse_approval_json(&payload)?;
            tx.commit()?;
            return Ok(HoldApprovalOutcome::Coalesced(found));
        }
        // A queued approval is marked `approved` before its immediate relay
        // deposit completes. While its outbox row is still pending/deposited,
        // treat the identical draft as in-flight so a competing hold cannot
        // enqueue a second plaintext copy during that window.
        let approved_ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT id FROM approvals
                 WHERE relationship_id = ?1 AND draft_hash = ?2 AND status = 'approved'
                 ORDER BY created_at_ms ASC, id ASC",
            )?;
            let rows = stmt.query_map(
                params![approval.relationship_id, approval.draft_hash],
                |row| row.get::<_, String>(0),
            )?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };
        for approved_id in approved_ids {
            let message_id = approval_message_id_for_store(&approved_id);
            let outbox_state: Option<String> = tx
                .query_row(
                    "SELECT state FROM postbox_outbox WHERE message_id = ?1",
                    params![message_id],
                    |row| row.get(0),
                )
                .optional()?;
            if matches!(
                outbox_state.as_deref(),
                Some("pending") | Some("deposited") | Some("withdraw_pending")
            ) {
                tx.commit()?;
                return Ok(HoldApprovalOutcome::InFlight);
            }
        }
        let per_relationship: i64 = tx.query_row(
            "SELECT COUNT(*) FROM approvals
             WHERE relationship_id = ?1 AND status IN ('pending', 'sending')",
            params![approval.relationship_id],
            |row| row.get(0),
        )?;
        if usize::try_from(per_relationship).unwrap_or(usize::MAX) >= MAX_PENDING_APPROVALS_PER_PEER
        {
            tx.commit()?;
            return Ok(HoldApprovalOutcome::LimitPerPeer);
        }
        let global: i64 = tx.query_row(
            "SELECT COUNT(*) FROM approvals
             WHERE status IN ('pending', 'sending')
               AND relationship_id IN (
                   SELECT id FROM relationships WHERE state NOT IN ('revoked', 'expired')
               )",
            [],
            |row| row.get(0),
        )?;
        if usize::try_from(global).unwrap_or(usize::MAX) >= MAX_PENDING_APPROVALS_GLOBAL {
            tx.commit()?;
            return Ok(HoldApprovalOutcome::LimitGlobal);
        }
        let payload_json = serde_json::to_string(approval)?;
        tx.execute(
            "INSERT INTO approvals (id, relationship_id, status, created_at_ms, resolved_at_ms, draft_hash, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                approval.id,
                approval.relationship_id,
                approval_status_str(approval.status),
                u64_to_i64(approval.created_at_ms)?,
                approval.resolved_at_ms.map(u64_to_i64).transpose()?,
                approval.draft_hash,
                payload_json,
            ],
        )?;
        if approval.trigger == "flagged_inbound" {
            let linked_turn: Option<String> = match source {
                ApprovalTaintSource::Pinned(turn) => turn.map(str::to_string),
                ApprovalTaintSource::CurrentLatch => tx
                    .query_row(
                        "SELECT flagged_message_id FROM relationship_flag_latches
                         WHERE relationship_id = ?1",
                        params![approval.relationship_id],
                        |row| row.get(0),
                    )
                    .optional()?,
            };
            if let Some(flagged_message_id) = linked_turn {
                tx.execute(
                    "INSERT OR IGNORE INTO approval_taint_links
                        (approval_id, flagged_message_id)
                     VALUES (?1, ?2)",
                    params![approval.id, flagged_message_id],
                )?;
            }
        }
        tx.commit()?;
        Ok(HoldApprovalOutcome::Created(approval.clone()))
    }

    /// Flagged message id snapshotted when a `flagged_inbound` approval was held.
    pub fn approval_taint_link(&self, approval_id: &str) -> Result<Option<String>, StoreError> {
        let link = self
            .conn
            .query_row(
                "SELECT flagged_message_id FROM approval_taint_links WHERE approval_id = ?1",
                params![approval_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(link)
    }

    /// Fetch an approval by id.
    pub fn get_approval(&self, id: &str) -> Result<Option<Approval>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT payload_json FROM approvals WHERE id = ?1",
                params![id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some(json) => Ok(Some(serde_json::from_str(&json).map_err(|e| {
                StoreError::Corrupt(format!("stored approval is invalid JSON: {e}"))
            })?)),
        }
    }

    /// List approvals, optionally filtered by status.
    pub fn list_approvals(
        &self,
        status: Option<ApprovalStatus>,
    ) -> Result<Vec<Approval>, StoreError> {
        let mut out = Vec::new();
        let mut push_row = |json: String| -> Result<(), StoreError> {
            let approval: Approval = serde_json::from_str(&json).map_err(|e| {
                StoreError::Corrupt(format!("stored approval is invalid JSON: {e}"))
            })?;
            out.push(approval);
            Ok(())
        };
        match status {
            Some(status) => {
                let mut stmt = self.conn.prepare(
                    "SELECT payload_json FROM approvals WHERE status = ?1 ORDER BY created_at_ms ASC, id ASC",
                )?;
                let rows = stmt.query_map(params![approval_status_str(status)], |row| {
                    row.get::<_, String>(0)
                })?;
                for row in rows {
                    push_row(row?)?;
                }
            }
            None => {
                let mut stmt = self.conn.prepare(
                    "SELECT payload_json FROM approvals ORDER BY created_at_ms ASC, id ASC",
                )?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                for row in rows {
                    push_row(row?)?;
                }
            }
        }
        Ok(out)
    }

    /// Number of pending approvals for one relationship.
    pub fn count_pending_approvals_for_relationship(
        &self,
        relationship_id: &str,
    ) -> Result<usize, StoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM approvals
             WHERE status IN ('pending', 'sending') AND relationship_id = ?1",
            params![relationship_id],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(count).unwrap_or(usize::MAX))
    }

    /// Number of pending approvals across the whole store.
    pub fn count_pending_approvals_global(&self) -> Result<usize, StoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM approvals
             WHERE status IN ('pending', 'sending')
               AND relationship_id IN (
                   SELECT id FROM relationships WHERE state NOT IN ('revoked', 'expired')
               )",
            [],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(count).unwrap_or(usize::MAX))
    }

    /// Find the oldest pending approval for a relationship with this exact
    /// draft hash. Used to coalesce repeated identical untrusted drafts.
    pub fn find_pending_approval_by_hash(
        &self,
        relationship_id: &str,
        draft_hash: &str,
    ) -> Result<Option<Approval>, StoreError> {
        let payload = self
            .conn
            .query_row(
                "SELECT payload_json FROM approvals
                 WHERE status = 'pending' AND relationship_id = ?1 AND draft_hash = ?2
                 ORDER BY created_at_ms ASC, id ASC LIMIT 1",
                params![relationship_id, draft_hash],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        match payload {
            Some(payload) => Ok(Some(Self::parse_approval_json(&payload)?)),
            None => Ok(None),
        }
    }

    /// Read the Phase 0 policy epoch stored in the database.
    /// Current stored policy description (read-only diagnostics/tests).
    pub fn policy_description(&self) -> Result<String, StoreError> {
        self.conn
            .query_row(
                "SELECT value FROM policy_meta WHERE key = 'description'",
                [],
                |row| row.get(0),
            )
            .map_err(|_| {
                StoreError::Corrupt("policy description missing from policy_meta".to_string())
            })
    }

    pub fn policy_epoch(&self) -> Result<u32, StoreError> {
        let value: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM policy_meta WHERE key = 'policy_epoch'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let Some(value) = value else {
            return Err(StoreError::Corrupt(
                "policy_epoch missing from policy_meta".to_string(),
            ));
        };
        value
            .parse::<u32>()
            .map_err(|_| StoreError::Corrupt(format!("invalid policy_epoch value '{value}'")))
    }

    fn validate_policy_epoch(&self) -> Result<(), StoreError> {
        let epoch = self.policy_epoch()?;
        if epoch != POLICY_EPOCH {
            return Err(StoreError::Corrupt(format!(
                "unsupported policy epoch {epoch}"
            )));
        }
        Ok(())
    }

    fn validate_approval_write(approval: &Approval) -> Result<(), StoreError> {
        if !CLOSED_APPROVAL_TRIGGERS.contains(&approval.trigger.as_str()) {
            return Err(StoreError::Corrupt(format!(
                "unknown approval trigger '{}'",
                approval.trigger
            )));
        }
        let expected = compute_draft_hash(&approval.relationship_id, &approval.draft);
        if approval.draft_hash != expected {
            return Err(StoreError::Corrupt(
                "approval draft_hash does not match its draft/relationship".to_string(),
            ));
        }
        Ok(())
    }

    /// Atomically record one untrusted submission attempt if the sliding
    /// window still has capacity. Over-limit attempts are not stored, so a
    /// client cannot extend its own lockout indefinitely or grow the table
    /// without bound.
    pub fn record_submission_attempt(
        &mut self,
        relationship_id: &str,
        source: &str,
        now_ms: u64,
    ) -> Result<SubmissionAttemptOutcome, StoreError> {
        let window = u64_to_i64(UNTRUSTED_SUBMISSION_WINDOW_MS)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Concurrent processes sample their own `now` before entering the
        // transaction. A row inserted milliseconds later would look like a
        // "future" timestamp and be excluded by an upper bound, letting a burst
        // exceed the limit. Clamp to the newest stored timestamp for this
        // relationship and count all rows inside the window from there.
        let newest: Option<i64> = tx
            .query_row(
                "SELECT MAX(created_at_ms) FROM submission_attempts WHERE relationship_id = ?1",
                params![relationship_id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        let requested_now = u64_to_i64(now_ms)?;
        let now = newest.map_or(requested_now, |value| requested_now.max(value));
        let threshold = now.saturating_sub(window);
        tx.execute(
            "DELETE FROM submission_attempts
             WHERE relationship_id = ?1 AND created_at_ms < ?2",
            params![relationship_id, threshold],
        )?;
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM submission_attempts
             WHERE relationship_id = ?1 AND created_at_ms >= ?2",
            params![relationship_id, threshold],
            |row| row.get(0),
        )?;
        let count = usize::try_from(count).unwrap_or(usize::MAX);
        if count >= UNTRUSTED_SUBMISSION_MAX_PER_WINDOW {
            tx.commit()?;
            return Ok(SubmissionAttemptOutcome::RateLimited);
        }
        tx.execute(
            "INSERT INTO submission_attempts (relationship_id, source, created_at_ms)
             VALUES (?1, ?2, ?3)",
            params![relationship_id, source, now],
        )?;
        tx.commit()?;
        Ok(SubmissionAttemptOutcome::Allowed {
            count_in_window: count + 1,
        })
    }

    /// Count untrusted attempts currently inside the window without consuming
    /// budget. Used to reject expensive broker/ACP generation early.
    pub fn submission_attempts_in_window(
        &self,
        relationship_id: &str,
        now_ms: u64,
    ) -> Result<usize, StoreError> {
        let requested_now = u64_to_i64(now_ms)?;
        let newest: Option<i64> = self
            .conn
            .query_row(
                "SELECT MAX(created_at_ms) FROM submission_attempts WHERE relationship_id = ?1",
                params![relationship_id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        let now = newest.map_or(requested_now, |value| requested_now.max(value));
        let threshold = now.saturating_sub(u64_to_i64(UNTRUSTED_SUBMISSION_WINDOW_MS)?);
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM submission_attempts
             WHERE relationship_id = ?1 AND created_at_ms >= ?2",
            params![relationship_id, threshold],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(count).unwrap_or(usize::MAX))
    }

    /// Atomically claim an idempotency key for an in-flight MCP submission.
    /// Same key + same draft returns `InProgress` while another caller holds
    /// the reservation; same key + different draft returns `Conflict`; an
    /// expired completed or stale reservation is replaced.
    pub fn claim_idempotency(
        &mut self,
        relationship_id: &str,
        key: &str,
        draft_hash: &str,
        now_ms: u64,
    ) -> Result<IdempotencyClaimOutcome, StoreError> {
        let now = u64_to_i64(now_ms)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Opportunistically prune expired rows globally before claiming; this
        // is the production GC path for completed/in-progress idempotency keys.
        tx.execute(
            "DELETE FROM idempotency_keys WHERE expires_at_ms <= ?1",
            params![now],
        )?;
        let existing = tx
            .query_row(
                "SELECT draft_hash, outcome_json, expires_at_ms FROM idempotency_keys
                 WHERE relationship_id = ?1 AND key = ?2",
                params![relationship_id, key],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;
        if let Some((stored_hash, outcome_json, expires_at)) = existing {
            let expires_at_ms = i64_to_u64(expires_at)?;
            if expires_at_ms > now_ms {
                if stored_hash != draft_hash {
                    tx.commit()?;
                    return Ok(IdempotencyClaimOutcome::Conflict);
                }
                if outcome_json == IDEMPOTENCY_IN_PROGRESS {
                    tx.commit()?;
                    return Ok(IdempotencyClaimOutcome::InProgress);
                }
                tx.commit()?;
                return Ok(IdempotencyClaimOutcome::Replay(StoredIdempotency {
                    draft_hash: stored_hash,
                    outcome_json,
                    expires_at_ms,
                }));
            }
            tx.execute(
                "DELETE FROM idempotency_keys WHERE relationship_id = ?1 AND key = ?2",
                params![relationship_id, key],
            )?;
        }
        let reservation_expires = now_ms
            .checked_add(IDEMPOTENCY_RESERVATION_MS)
            .ok_or_else(|| StoreError::Corrupt("idempotency reservation expiry overflow".into()))?;
        let claim_id = format!("idem_{}", uuid::Uuid::new_v4().simple());
        tx.execute(
            "INSERT INTO idempotency_keys
                (relationship_id, key, draft_hash, outcome_json, claim_id, created_at_ms, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                relationship_id,
                key,
                draft_hash,
                IDEMPOTENCY_IN_PROGRESS,
                claim_id,
                now,
                u64_to_i64(reservation_expires)?,
            ],
        )?;
        tx.commit()?;
        Ok(IdempotencyClaimOutcome::Reserved { claim_id })
    }

    /// Complete an owned in-progress reservation with its serialized outcome
    /// and extend its TTL to the full retention window. Returns false when the
    /// reservation was lost (expired and reclaimed, aborted, or already done).
    pub fn complete_idempotency(
        &mut self,
        relationship_id: &str,
        key: &str,
        claim_id: &str,
        outcome_json: &str,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let expires = now_ms
            .checked_add(IDEMPOTENCY_TTL_MS)
            .ok_or_else(|| StoreError::Corrupt("idempotency expiry overflow".into()))?;
        let changed = self.conn.execute(
            "UPDATE idempotency_keys
             SET outcome_json = ?4, expires_at_ms = ?5
             WHERE relationship_id = ?1 AND key = ?2 AND claim_id = ?3
               AND outcome_json = ?6",
            params![
                relationship_id,
                key,
                claim_id,
                outcome_json,
                u64_to_i64(expires)?,
                IDEMPOTENCY_IN_PROGRESS,
            ],
        )?;
        Ok(changed == 1)
    }

    /// Abort an owned in-progress reservation after an internal/retryable
    /// outcome, removing it so a retry can make progress immediately. Returns
    /// false when the reservation was already lost/reclaimed.
    pub fn abort_idempotency(
        &mut self,
        relationship_id: &str,
        key: &str,
        claim_id: &str,
    ) -> Result<bool, StoreError> {
        let changed = self.conn.execute(
            "DELETE FROM idempotency_keys
             WHERE relationship_id = ?1 AND key = ?2 AND claim_id = ?3
               AND outcome_json = ?4",
            params![relationship_id, key, claim_id, IDEMPOTENCY_IN_PROGRESS],
        )?;
        Ok(changed == 1)
    }

    /// Fetch a non-expired, completed idempotency record.
    pub fn get_idempotency(
        &mut self,
        relationship_id: &str,
        key: &str,
        now_ms: u64,
    ) -> Result<Option<StoredIdempotency>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT draft_hash, outcome_json, expires_at_ms FROM idempotency_keys
                 WHERE relationship_id = ?1 AND key = ?2",
                params![relationship_id, key],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((draft_hash, outcome_json, expires_at)) = row else {
            return Ok(None);
        };
        let expires_at_ms = i64_to_u64(expires_at)?;
        if expires_at_ms <= now_ms || outcome_json == IDEMPOTENCY_IN_PROGRESS {
            if expires_at_ms <= now_ms {
                self.conn.execute(
                    "DELETE FROM idempotency_keys WHERE relationship_id = ?1 AND key = ?2",
                    params![relationship_id, key],
                )?;
            }
            return Ok(None);
        }
        Ok(Some(StoredIdempotency {
            draft_hash,
            outcome_json,
            expires_at_ms,
        }))
    }

    /// Delete idempotency records whose TTL has elapsed.
    pub fn prune_idempotency(&mut self, now_ms: u64) -> Result<usize, StoreError> {
        let deleted = self.conn.execute(
            "DELETE FROM idempotency_keys WHERE expires_at_ms <= ?1",
            params![u64_to_i64(now_ms)?],
        )?;
        Ok(deleted)
    }

    fn parse_approval_json(payload: &str) -> Result<Approval, StoreError> {
        serde_json::from_str(payload)
            .map_err(|e| StoreError::Corrupt(format!("stored approval is invalid JSON: {e}")))
    }

    fn approval_lock_path(&self, id: &str) -> Option<PathBuf> {
        self.lock_dir.as_ref().map(|dir| {
            let safe: String = id
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            dir.join(format!("{safe}.lock"))
        })
    }

    fn acquire_approval_lock(&self, id: &str) -> Result<ApprovalLock, StoreError> {
        let Some(path) = self.approval_lock_path(id) else {
            // In-memory stores cannot be shared across processes.
            return Ok(ApprovalLock::Acquired(None));
        };
        if let Some(dir) = &self.lock_dir {
            std::fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        match file.try_lock() {
            Ok(()) => Ok(ApprovalLock::Acquired(Some(file))),
            Err(TryLockError::WouldBlock) => Ok(ApprovalLock::Busy),
            Err(TryLockError::Error(err)) => Err(err.into()),
        }
    }

    /// Try to take the advisory lock for `id` without blocking.
    fn probe_approval_lock(&self, id: &str) -> Result<ApprovalLock, StoreError> {
        self.acquire_approval_lock(id)
    }

    /// Atomically claim a pending approval for resolution (`pending -> sending`).
    ///
    /// Exactly one concurrent caller (in-process or across processes) can win
    /// this compare-and-swap. The returned [`ApprovalClaim`] carries a random
    /// fencing token (`claim_id`) and holds a per-approval OS file lock; keep it
    /// alive for the whole resolution and pass `claim_id()` to
    /// [`Store::finish_approval`] / [`Store::release_approval`]. A live claim
    /// (even a suspended one) is never recovered by
    /// [`Store::recover_stale_approvals`] while its lock is held.
    pub fn claim_approval(
        &mut self,
        id: &str,
        now_ms: u64,
    ) -> Result<Option<ApprovalClaim>, StoreError> {
        let lock = match self.acquire_approval_lock(id)? {
            ApprovalLock::Acquired(lock) => lock,
            ApprovalLock::Busy => return Ok(None),
        };
        let claim_id = format!("claim_{}", uuid::Uuid::new_v4().simple());
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let payload: Option<String> = tx
            .query_row(
                "SELECT payload_json FROM approvals WHERE id = ?1 AND status = 'pending'",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(payload) = payload else {
            tx.commit()?;
            return Ok(None);
        };
        let mut approval = Self::parse_approval_json(&payload)?;
        approval.status = ApprovalStatus::Sending;
        approval.resolved_at_ms = None;
        let new_payload = serde_json::to_string(&approval)?;
        let changed = tx.execute(
            "UPDATE approvals SET status = 'sending', resolved_at_ms = NULL,
                claimed_at_ms = ?1, claim_id = ?2, payload_json = ?3
             WHERE id = ?4 AND status = 'pending'",
            params![u64_to_i64(now_ms)?, claim_id, new_payload, id],
        )?;
        tx.commit()?;
        if changed == 1 {
            Ok(Some(ApprovalClaim {
                claim_id,
                _lock: lock,
            }))
        } else {
            Ok(None)
        }
    }

    /// Whether `claim_id` is still the live owner of a `sending` approval.
    pub fn approval_claim_matches(&self, id: &str, claim_id: &str) -> Result<bool, StoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM approvals
             WHERE id = ?1 AND status = 'sending' AND claim_id = ?2",
            params![id, claim_id],
            |row| row.get(0),
        )?;
        Ok(count == 1)
    }

    /// Finish a claimed approval (`sending -> approved|denied`) exactly once.
    ///
    /// Requires the fencing token returned by [`Store::claim_approval`]; a stale
    /// resolver whose claim was recovered cannot finish another claim.
    pub fn finish_approval(
        &mut self,
        id: &str,
        claim_id: &str,
        status: ApprovalStatus,
        reason: Option<&str>,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        if !matches!(
            status,
            ApprovalStatus::Approved | ApprovalStatus::Denied | ApprovalStatus::Dropped
        ) {
            return Err(StoreError::Corrupt(
                "finish_approval requires approved, denied, or dropped".to_string(),
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let payload: Option<String> = tx
            .query_row(
                "SELECT payload_json FROM approvals
                 WHERE id = ?1 AND status = 'sending' AND claim_id = ?2",
                params![id, claim_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(payload) = payload else {
            tx.commit()?;
            return Ok(false);
        };
        let mut approval = Self::parse_approval_json(&payload)?;
        approval.status = status;
        approval.reason = reason.map(str::to_string);
        approval.resolved_at_ms = Some(now_ms);
        let new_payload = serde_json::to_string(&approval)?;
        let changed = tx.execute(
            "UPDATE approvals SET status = ?1, resolved_at_ms = ?2,
                claimed_at_ms = NULL, claim_id = NULL, payload_json = ?3
             WHERE id = ?4 AND status = 'sending' AND claim_id = ?5",
            params![
                approval_status_str(status),
                u64_to_i64(now_ms)?,
                new_payload,
                id,
                claim_id
            ],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    /// Release a claimed approval back to `pending` (`sending -> pending`).
    ///
    /// Requires the fencing token; a stale resolver cannot release a newer
    /// claim owned by another process.
    pub fn release_approval(&mut self, id: &str, claim_id: &str) -> Result<bool, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let payload: Option<String> = tx
            .query_row(
                "SELECT payload_json FROM approvals
                 WHERE id = ?1 AND status = 'sending' AND claim_id = ?2",
                params![id, claim_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(payload) = payload else {
            tx.commit()?;
            return Ok(false);
        };
        let mut approval = Self::parse_approval_json(&payload)?;
        approval.status = ApprovalStatus::Pending;
        approval.resolved_at_ms = None;
        let new_payload = serde_json::to_string(&approval)?;
        let changed = tx.execute(
            "UPDATE approvals SET status = 'pending', resolved_at_ms = NULL,
                claimed_at_ms = NULL, claim_id = NULL, payload_json = ?1
             WHERE id = ?2 AND status = 'sending' AND claim_id = ?3",
            params![new_payload, id, claim_id],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    /// Recover in-flight (`sending`) approvals whose resolver is no longer alive.
    ///
    /// For file-backed stores this takes each approval's OS advisory lock
    /// non-blocking: if the lock is still held, a live resolver owns the claim
    /// (even if it is suspended or its wall-clock lease elapsed) and the row is
    /// left untouched; if the lock can be acquired, the previous owner crashed
    /// or exited and the row is reset to `pending`. For in-memory stores (no
    /// cross-process locking) the `now_ms`/`lease_ms` lease is used instead.
    /// Returns the number of recovered approvals.
    pub fn recover_stale_approvals(
        &mut self,
        now_ms: u64,
        lease_ms: u64,
    ) -> Result<u64, StoreError> {
        let cutoff = now_ms.saturating_sub(lease_ms);
        let rows: Vec<(String, Option<i64>, Option<String>, String)> = {
            let mut stmt = self.conn.prepare(
                "SELECT id, claimed_at_ms, claim_id, payload_json FROM approvals
                 WHERE status = 'sending' ORDER BY id ASC",
            )?;
            let mapped = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row?);
            }
            out
        };
        let mut recovered = 0u64;
        for (id, claimed_at, claim_id, payload) in rows {
            let lock = match self.probe_approval_lock(&id)? {
                ApprovalLock::Acquired(lock) => lock,
                ApprovalLock::Busy => continue,
            };
            if lock.is_none() {
                // In-memory fallback: honor the wall-clock lease.
                let stale =
                    claimed_at.is_none_or(|at| at <= u64_to_i64(cutoff).unwrap_or(i64::MAX));
                if !stale {
                    continue;
                }
            }
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let current: Option<String> = tx
                .query_row(
                    "SELECT payload_json FROM approvals
                     WHERE id = ?1 AND status = 'sending'
                       AND COALESCE(claim_id, '') = ?2",
                    params![id, claim_id.as_deref().unwrap_or("")],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(current_payload) = current else {
                tx.commit()?;
                continue;
            };
            if current_payload != payload {
                tx.commit()?;
                continue;
            }
            let mut approval = Self::parse_approval_json(&payload)?;
            approval.status = ApprovalStatus::Pending;
            approval.resolved_at_ms = None;
            let new_payload = serde_json::to_string(&approval)?;
            let changed = tx.execute(
                "UPDATE approvals SET status = 'pending', resolved_at_ms = NULL,
                    claimed_at_ms = NULL, claim_id = NULL, payload_json = ?1
                 WHERE id = ?2 AND status = 'sending' AND COALESCE(claim_id, '') = ?3",
                params![new_payload, id, claim_id.as_deref().unwrap_or("")],
            )?;
            tx.commit()?;
            recovered += changed as u64;
            drop(lock);
        }
        Ok(recovered)
    }

    // ----- audit log -----

    fn audit_hash(prev_hash: &str, entry: &AuditEntry) -> String {
        let mut hasher = Sha256::new();
        hasher.update(prev_hash.as_bytes());
        hasher.update(b"\n");
        hasher.update(entry.ts_ms.to_string().as_bytes());
        hasher.update(b"\n");
        hasher.update(entry.actor.as_bytes());
        hasher.update(b"\n");
        hasher.update(entry.event.as_bytes());
        hasher.update(b"\n");
        hasher.update(entry.detail_json.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Append an audit event in an immediate transaction, chaining its hash.
    pub fn append_audit(
        &mut self,
        actor: &str,
        event: &str,
        detail_json: &str,
        now_ms: u64,
    ) -> Result<AuditEntry, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let entry = Self::append_audit_conn(&tx, actor, event, detail_json, now_ms)?;
        tx.commit()?;
        Ok(entry)
    }

    pub(crate) fn append_audit_conn(
        conn: &Connection,
        actor: &str,
        event: &str,
        detail_json: &str,
        now_ms: u64,
    ) -> Result<AuditEntry, StoreError> {
        let _: Value = serde_json::from_str(detail_json).map_err(|e| {
            StoreError::Corrupt(format!("audit detail_json must be valid JSON: {e}"))
        })?;
        let prev_hash: Option<String> = conn
            .query_row(
                "SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let prev_hash = prev_hash.unwrap_or_else(|| GENESIS_HASH.to_string());
        let mut entry = AuditEntry {
            seq: 0,
            ts_ms: now_ms,
            actor: actor.to_string(),
            event: event.to_string(),
            detail_json: detail_json.to_string(),
            prev_hash: prev_hash.clone(),
            hash: String::new(),
        };
        entry.hash = Self::audit_hash(&prev_hash, &entry);
        conn.execute(
            "INSERT INTO audit_log (ts_ms, actor, event, detail_json, prev_hash, hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                u64_to_i64(now_ms)?,
                actor,
                event,
                detail_json,
                prev_hash,
                entry.hash,
            ],
        )?;
        entry.seq = conn.last_insert_rowid();
        Ok(entry)
    }

    fn map_audit_row(row: &rusqlite::Row<'_>) -> Result<AuditRow, rusqlite::Error> {
        Ok(AuditRow {
            seq: row.get(0)?,
            ts_ms: row.get::<_, i64>(1)?,
            actor: row.get(2)?,
            event: row.get(3)?,
            detail_json: row.get(4)?,
            prev_hash: row.get(5)?,
            hash: row.get(6)?,
        })
    }

    /// List all audit entries in sequence order.
    pub fn list_audit(&self) -> Result<Vec<AuditEntry>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, ts_ms, actor, event, detail_json, prev_hash, hash FROM audit_log ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], Self::map_audit_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?.into_entry()?);
        }
        Ok(out)
    }

    /// Latest audit log sequence number (0 when empty), without loading rows.
    pub fn latest_audit_seq(&self) -> Result<u64, StoreError> {
        let seq: i64 =
            self.conn
                .query_row("SELECT COALESCE(MAX(seq), 0) FROM audit_log", [], |row| {
                    row.get(0)
                })?;
        Ok(u64::try_from(seq).unwrap_or(0))
    }

    /// Sorted distinct audit event names present in the local log.
    pub fn distinct_audit_events(&self) -> Result<Vec<String>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT event FROM audit_log ORDER BY event ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Read a filtered audit page in one read transaction: returns the last
    /// `limit` matching entries in chronological order plus the total number of
    /// matching entries. Never mutates the audit log.
    ///
    /// `peer` matches either `detail_json.peer_agent_id == peer` or a
    /// `detail_json.rel_id` contained in `rel_ids` (a single JSON-array bind
    /// parameter via `json_each`, avoiding unbounded bind lists).
    pub fn list_audit_page(
        &self,
        event: Option<&str>,
        job: Option<&str>,
        peer: Option<(&str, &[String])>,
        limit: usize,
    ) -> Result<(Vec<AuditEntry>, usize), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let mut clauses: Vec<String> = Vec::new();
        let mut values: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(event) = event {
            values.push(rusqlite::types::Value::Text(event.to_string()));
            clauses.push(format!("event = ?{}", values.len()));
        }
        if let Some(job) = job {
            values.push(rusqlite::types::Value::Text(job.to_string()));
            clauses.push(format!(
                "json_extract(detail_json, '$.job_id') = ?{}",
                values.len()
            ));
        }
        if let Some((peer, rel_ids)) = peer {
            let rel_json = serde_json::to_string(rel_ids)?;
            values.push(rusqlite::types::Value::Text(peer.to_string()));
            let peer_idx = values.len();
            values.push(rusqlite::types::Value::Text(rel_json));
            let rel_idx = values.len();
            clauses.push(format!(
                "(json_extract(detail_json, '$.peer_agent_id') = ?{peer_idx} OR EXISTS (SELECT 1 FROM json_each(?{rel_idx}) WHERE json_each.value = json_extract(detail_json, '$.rel_id')))"
            ));
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        let total: i64 = tx.query_row(
            &format!("SELECT COUNT(*) FROM audit_log{where_sql}"),
            rusqlite::params_from_iter(values.iter()),
            |row| row.get(0),
        )?;
        let mut page_values = values;
        page_values.push(rusqlite::types::Value::Integer(
            i64::try_from(limit).unwrap_or(i64::MAX),
        ));
        let limit_idx = page_values.len();
        let sql = format!(
            "SELECT seq, ts_ms, actor, event, detail_json, prev_hash, hash FROM audit_log{where_sql} ORDER BY seq DESC LIMIT ?{limit_idx}"
        );
        let mut entries = Vec::new();
        {
            let mut stmt = tx.prepare(&sql)?;
            let rows = stmt.query_map(
                rusqlite::params_from_iter(page_values.iter()),
                Self::map_audit_row,
            )?;
            for row in rows {
                entries.push(row?.into_entry()?);
            }
        }
        tx.commit()?;
        entries.reverse();
        Ok((entries, usize::try_from(total).unwrap_or(usize::MAX)))
    }

    /// List audit entries whose event name is one of `events`, oldest first.
    ///
    /// Used by broker auto-draft suppression so it does not have to load and
    /// JSON-parse the whole audit log on every inbound message.
    pub fn list_audit_by_events(&self, events: &[&str]) -> Result<Vec<AuditEntry>, StoreError> {
        if events.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = (0..events.len())
            .map(|index| format!("?{}", index + 1))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT seq, ts_ms, actor, event, detail_json, prev_hash, hash \
             FROM audit_log WHERE event IN ({placeholders}) ORDER BY seq ASC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(events.iter()), Self::map_audit_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?.into_entry()?);
        }
        Ok(out)
    }

    /// Recompute and verify the entire audit hash chain. Returns the entry count.
    pub fn verify_audit_chain(&self) -> Result<u64, StoreError> {
        let entries = self.list_audit()?;
        let mut prev = GENESIS_HASH.to_string();
        let mut count = 0u64;
        for entry in &entries {
            if entry.prev_hash != prev {
                return Err(StoreError::AuditChain(format!(
                    "prev_hash mismatch at seq {}",
                    entry.seq
                )));
            }
            let expected = Self::audit_hash(&prev, entry);
            if expected != entry.hash {
                return Err(StoreError::AuditChain(format!(
                    "hash mismatch at seq {}",
                    entry.seq
                )));
            }
            prev = entry.hash.clone();
            count += 1;
        }
        Ok(count)
    }
}

struct RawPostboxOutboxRow {
    message_id: String,
    relationship_id: String,
    generation: i64,
    routing_id: String,
    deposit_id: String,
    expires_at_ms: i64,
    record_json: String,
    state: String,
    attempts: i64,
    next_attempt_at_ms: i64,
    last_error: Option<String>,
    created_at_ms: i64,
    updated_at_ms: i64,
}

impl RawPostboxOutboxRow {
    fn into_stored(self) -> Result<StoredPostboxOutbox, StoreError> {
        Ok(StoredPostboxOutbox {
            message_id: self.message_id,
            relationship_id: self.relationship_id,
            generation: i64_to_u64(self.generation)?,
            routing_id: self.routing_id,
            deposit_id: self.deposit_id,
            expires_at_ms: i64_to_u64(self.expires_at_ms)?,
            record_json: self.record_json,
            state: PostboxOutboxState::parse(&self.state)?,
            attempts: u32::try_from(self.attempts).map_err(|_| {
                StoreError::Corrupt(format!("invalid postbox attempts {}", self.attempts))
            })?,
            next_attempt_at_ms: i64_to_u64(self.next_attempt_at_ms)?,
            last_error: self.last_error,
            created_at_ms: i64_to_u64(self.created_at_ms)?,
            updated_at_ms: i64_to_u64(self.updated_at_ms)?,
        })
    }
}

struct ApprovalCommitCtx {
    approval_id: String,
    claim_id: String,
    approval: Approval,
    resolution_reason: Option<String>,
}

impl Store {
    const OUTBOX_COLUMNS: &'static str = "message_id, relationship_id, generation, routing_id, deposit_id, expires_at_ms, record_json, state, attempts, next_attempt_at_ms, last_error, created_at_ms, updated_at_ms";

    fn get_relationship_conn(
        conn: &Connection,
        id: &str,
    ) -> Result<Option<StoredRelationship>, StoreError> {
        let sql = format!(
            "SELECT {} FROM relationships WHERE id = ?1",
            Self::RELATIONSHIP_COLUMNS
        );
        let row = conn
            .query_row(&sql, params![id], Self::map_relationship_row)
            .optional()?;
        row.map(RelationshipRow::into_stored).transpose()
    }

    fn map_postbox_outbox_row(
        row: &rusqlite::Row<'_>,
    ) -> Result<RawPostboxOutboxRow, rusqlite::Error> {
        Ok(RawPostboxOutboxRow {
            message_id: row.get(0)?,
            relationship_id: row.get(1)?,
            generation: row.get(2)?,
            routing_id: row.get(3)?,
            deposit_id: row.get(4)?,
            expires_at_ms: row.get(5)?,
            record_json: row.get(6)?,
            state: row.get(7)?,
            attempts: row.get(8)?,
            next_attempt_at_ms: row.get(9)?,
            last_error: row.get(10)?,
            created_at_ms: row.get(11)?,
            updated_at_ms: row.get(12)?,
        })
    }

    fn get_postbox_outbox_conn(
        conn: &Connection,
        message_id: &str,
    ) -> Result<Option<StoredPostboxOutbox>, StoreError> {
        let sql = format!(
            "SELECT {} FROM postbox_outbox WHERE message_id = ?1",
            Self::OUTBOX_COLUMNS
        );
        let row = conn
            .query_row(&sql, params![message_id], Self::map_postbox_outbox_row)
            .optional()?;
        row.map(RawPostboxOutboxRow::into_stored).transpose()
    }

    fn query_postbox_outbox_rows(
        conn: &Connection,
        sql: &str,
        now_i: i64,
        limit_i: i64,
    ) -> Result<Vec<StoredPostboxOutbox>, StoreError> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(params![now_i, limit_i], Self::map_postbox_outbox_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?.into_stored()?);
        }
        Ok(out)
    }

    fn approval_finish_approved_conn(
        conn: &Connection,
        ctx: &ApprovalCommitCtx,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        let mut approval = ctx.approval.clone();
        approval.status = ApprovalStatus::Approved;
        approval.resolved_at_ms = Some(now_ms);
        approval.reason = ctx.resolution_reason.clone();
        let payload_json = serde_json::to_string(&approval)?;
        let changed = conn.execute(
            "UPDATE approvals SET status = 'approved', resolved_at_ms = ?1,
                claimed_at_ms = NULL, claim_id = NULL, payload_json = ?2
             WHERE id = ?3 AND status = 'sending' AND claim_id = ?4",
            params![
                u64_to_i64(now_ms)?,
                payload_json,
                ctx.approval_id,
                ctx.claim_id
            ],
        )?;
        if changed != 1 {
            return Err(StoreError::Corrupt(
                "approval claim lost during postbox commit".to_string(),
            ));
        }
        Ok(())
    }

    fn commit_postbox_tx(
        tx: &Connection,
        item: &NewPostboxOutbox,
        approval: Option<(&str, &str)>,
        approval_reason: Option<&str>,
        expected_latch: Option<&RelationshipFlagLatch>,
        now_ms: u64,
    ) -> Result<PostboxCommitOutcome, StoreError> {
        use PostboxCommitOutcome::{Committed, Rejected};
        use PostboxCommitRejection::{
            ApprovalClaimLost, ApprovalNotSending, CapabilityMissing, GenerationMismatch,
            MessageConflict, QuickReplyUnavailable, QuotaExceeded, RelationshipInactive,
            RelationshipMismatch,
        };

        let Some(rel) = Self::get_relationship_conn(tx, &item.relationship_id)? else {
            return Ok(Rejected(RelationshipInactive));
        };
        if rel.relationship.state != RelationshipState::Active {
            return Ok(Rejected(RelationshipInactive));
        }
        if rel.relationship.generation != item.generation {
            return Ok(Rejected(GenerationMismatch));
        }
        if !rel.relationship.has_capability(Capability::ChatSend) {
            return Ok(Rejected(CapabilityMissing));
        }
        if item.envelope.id != item.message_id
            || item.envelope.rel != item.relationship_id
            || item.envelope.generation != item.generation
            || item.envelope.to != rel.relationship.peer_agent_id
        {
            return Ok(Rejected(RelationshipMismatch));
        }

        // Purge expired outbox rows before any existing-row/quota decision so an
        // expired row never blocks or masquerades as a live queued message.
        tx.execute(
            "DELETE FROM postbox_outbox WHERE expires_at_ms <= ?1",
            params![u64_to_i64(now_ms)?],
        )?;

        let mut approval_ctx: Option<ApprovalCommitCtx> = None;
        if let Some((approval_id, claim_id)) = approval {
            let row: Option<(String, Option<String>, String, String)> = tx
                .query_row(
                    "SELECT status, claim_id, relationship_id, payload_json
                     FROM approvals WHERE id = ?1",
                    params![approval_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?;
            let Some((status, row_claim_id, approval_rel_id, payload_json)) = row else {
                return Ok(Rejected(ApprovalNotSending));
            };
            if approval_rel_id != item.relationship_id {
                return Ok(Rejected(RelationshipMismatch));
            }
            let approval_value = Self::parse_approval_json(&payload_json)?;
            if approval_value.relationship_id != item.relationship_id
                || approval_value.peer_agent_id != rel.relationship.peer_agent_id
            {
                return Ok(Rejected(RelationshipMismatch));
            }
            if status == "approved" {
                // Idempotent retry after the atomic commit already finished the
                // approval: only an identical existing outbox row is accepted.
                let existing = Self::get_postbox_outbox_conn(tx, &item.message_id)?;
                return match existing {
                    Some(row)
                        if row.relationship_id == item.relationship_id
                            && row.generation == item.generation =>
                    {
                        let latch_cleared = Self::clear_latch_for_commit_conn(
                            tx,
                            &item.relationship_id,
                            expected_latch,
                        )?;
                        Ok(Committed {
                            row,
                            message_inserted: false,
                            latch_cleared,
                        })
                    }
                    Some(_) => Ok(Rejected(MessageConflict)),
                    None => Ok(Rejected(ApprovalNotSending)),
                };
            }
            if status != "sending" {
                return Ok(Rejected(ApprovalNotSending));
            }
            if row_claim_id.as_deref() != Some(claim_id) {
                return Ok(Rejected(ApprovalClaimLost));
            }
            if approval_value.status != ApprovalStatus::Sending {
                return Err(StoreError::Corrupt(
                    "stored approval payload status does not match row".to_string(),
                ));
            }
            approval_ctx = Some(ApprovalCommitCtx {
                approval_id: approval_id.to_string(),
                claim_id: claim_id.to_string(),
                approval: approval_value,
                resolution_reason: approval_reason.map(str::to_string),
            });
        }

        let template_use = match Self::quick_reply_commit_check_conn(tx, item, now_ms)? {
            Ok(is_template) => is_template,
            Err(block) => return Ok(Rejected(QuickReplyUnavailable(block))),
        };
        if template_use && approval_ctx.is_some() {
            return Ok(Rejected(RelationshipMismatch));
        }

        if let Some(row) = Self::get_postbox_outbox_conn(tx, &item.message_id)? {
            if row.relationship_id != item.relationship_id || row.generation != item.generation {
                return Ok(Rejected(MessageConflict));
            }
            if let Some(ctx) = approval_ctx.as_ref() {
                Self::approval_finish_approved_conn(tx, ctx, now_ms)?;
            }
            if template_use {
                let _ = Self::quick_reply_mark_queued_conn(tx, &item.message_id, now_ms)?;
            }
            let latch_cleared =
                Self::clear_latch_for_commit_conn(tx, &item.relationship_id, expected_latch)?;
            return Ok(Committed {
                row,
                message_inserted: false,
                latch_cleared,
            });
        }

        let duplicate_deposit: Option<String> = tx
            .query_row(
                "SELECT message_id FROM postbox_outbox WHERE routing_id = ?1 AND deposit_id = ?2",
                params![item.routing_id, item.deposit_id],
                |row| row.get(0),
            )
            .optional()?;
        if duplicate_deposit.is_some() {
            return Ok(Rejected(MessageConflict));
        }

        let rel_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM postbox_outbox WHERE relationship_id = ?1",
            params![item.relationship_id],
            |row| row.get(0),
        )?;
        let total_count: i64 =
            tx.query_row("SELECT COUNT(*) FROM postbox_outbox", [], |row| row.get(0))?;
        if rel_count >= MAX_POSTBOX_OUTBOX_PER_RELATIONSHIP as i64
            || total_count >= MAX_POSTBOX_OUTBOX_TOTAL as i64
        {
            return Ok(Rejected(QuotaExceeded));
        }

        Self::ensure_v3_envelope_for_storage(&item.envelope)?;
        let envelope_json = serde_json::to_string(&item.envelope)?;
        let existing_message: Option<(String, String, String)> = tx
            .query_row(
                "SELECT relationship_id, direction, envelope_json FROM messages WHERE id = ?1",
                params![item.message_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let message_inserted = match existing_message {
            Some((rel_id, direction, json)) => {
                if rel_id != item.relationship_id
                    || direction != "outbound"
                    || json != envelope_json
                {
                    return Ok(Rejected(MessageConflict));
                }
                false
            }
            None => {
                tx.execute(
                    "INSERT INTO messages (id, relationship_id, direction, envelope_json, created_at_ms)
                     VALUES (?1, ?2, 'outbound', ?3, ?4)",
                    params![
                        item.message_id,
                        item.relationship_id,
                        envelope_json,
                        u64_to_i64(now_ms)?,
                    ],
                )?;
                true
            }
        };

        let now_i = u64_to_i64(now_ms)?;
        tx.execute(
            "INSERT INTO postbox_outbox
                (message_id, relationship_id, generation, routing_id, deposit_id,
                 expires_at_ms, record_json, state, attempts, next_attempt_at_ms,
                 last_error, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', 0, ?8, NULL, ?9, ?10)",
            params![
                item.message_id,
                item.relationship_id,
                u64_to_i64(item.generation)?,
                item.routing_id,
                item.deposit_id,
                u64_to_i64(item.expires_at_ms)?,
                item.record_json,
                u64_to_i64(item.next_attempt_at_ms)?,
                u64_to_i64(item.created_at_ms)?,
                now_i,
            ],
        )?;

        if let Some(ctx) = approval_ctx.as_ref() {
            Self::approval_finish_approved_conn(tx, ctx, now_ms)?;
        }
        if template_use && !Self::quick_reply_mark_queued_conn(tx, &item.message_id, now_ms)? {
            return Err(StoreError::Corrupt(
                "quick-reply use was not reserved at queue commit".to_string(),
            ));
        }
        let latch_cleared =
            Self::clear_latch_for_commit_conn(tx, &item.relationship_id, expected_latch)?;

        let row = StoredPostboxOutbox {
            message_id: item.message_id.clone(),
            relationship_id: item.relationship_id.clone(),
            generation: item.generation,
            routing_id: item.routing_id.clone(),
            deposit_id: item.deposit_id.clone(),
            expires_at_ms: item.expires_at_ms,
            record_json: item.record_json.clone(),
            state: PostboxOutboxState::Pending,
            attempts: 0,
            next_attempt_at_ms: item.next_attempt_at_ms,
            last_error: None,
            created_at_ms: item.created_at_ms,
            updated_at_ms: now_ms,
        };
        Ok(Committed {
            row,
            message_inserted,
            latch_cleared,
        })
    }

    /// Atomically commit a queued delivery: validate the relationship is still
    /// active with matching generation and `chat.send`, purge expired rows,
    /// enforce per-relationship/global quotas, insert the outbound message row
    /// and the pending outbox row in one immediate transaction. Reusing an
    /// existing `message_id` with the same relationship/generation is
    /// idempotent and does not insert a second message or charge quota again.
    pub fn commit_queued_postbox(
        &mut self,
        item: &NewPostboxOutbox,
        now_ms: u64,
    ) -> Result<PostboxCommitOutcome, StoreError> {
        self.commit_queued_postbox_with_latch(item, None, now_ms)
    }

    /// Atomically commit a queued delivery with an optional compare-and-clear
    /// latch snapshot (used for local human-origin queued sends).
    pub fn commit_queued_postbox_with_latch(
        &mut self,
        item: &NewPostboxOutbox,
        expected_latch: Option<&RelationshipFlagLatch>,
        now_ms: u64,
    ) -> Result<PostboxCommitOutcome, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let outcome = Self::commit_postbox_tx(&tx, item, None, None, expected_latch, now_ms)?;
        tx.commit()?;
        Ok(outcome)
    }

    /// Same atomic commit as [`Store::commit_queued_postbox`], plus verify the
    /// approval claim fence (`status='sending'`, matching `claim_id`) and finish
    /// the approval `approved` in the same transaction. Repeating after a
    /// successful commit with the same `message_id` is idempotent.
    pub fn commit_queued_postbox_approval(
        &mut self,
        item: &NewPostboxOutbox,
        approval_id: &str,
        claim_id: &str,
        now_ms: u64,
    ) -> Result<PostboxCommitOutcome, StoreError> {
        self.commit_queued_postbox_approval_with_reason(item, approval_id, claim_id, None, now_ms)
    }

    /// Same atomic queued-approval commit, recording the optional human
    /// resolution note as the finished approval's reason (clearing the hold
    /// reason when `reason` is `None`).
    pub fn commit_queued_postbox_approval_with_reason(
        &mut self,
        item: &NewPostboxOutbox,
        approval_id: &str,
        claim_id: &str,
        reason: Option<&str>,
        now_ms: u64,
    ) -> Result<PostboxCommitOutcome, StoreError> {
        self.commit_queued_postbox_approval_with_reason_and_latch(
            item,
            approval_id,
            claim_id,
            reason,
            None,
            now_ms,
        )
    }

    /// Same atomic queued-approval commit with an optional human-gesture latch
    /// snapshot cleared conditionally in the same transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_queued_postbox_approval_with_reason_and_latch(
        &mut self,
        item: &NewPostboxOutbox,
        approval_id: &str,
        claim_id: &str,
        reason: Option<&str>,
        expected_latch: Option<&RelationshipFlagLatch>,
        now_ms: u64,
    ) -> Result<PostboxCommitOutcome, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let outcome = Self::commit_postbox_tx(
            &tx,
            item,
            Some((approval_id, claim_id)),
            reason,
            expected_latch,
            now_ms,
        )?;
        tx.commit()?;
        Ok(outcome)
    }

    /// Roll back a just-committed pending outbox row (and optionally the
    /// outbound message row) after a permanent/expired immediate deposit
    /// rejection. Only a still-`pending` row is rolled back; if a concurrent
    /// drain already deposited it this returns `false` and changes nothing, so
    /// no relay record can be orphaned.
    pub fn rollback_queued_postbox(
        &mut self,
        message_id: &str,
        delete_message: bool,
    ) -> Result<bool, StoreError> {
        self.rollback_queued_postbox_with_latch(message_id, delete_message, None)
    }

    /// Roll back a pending outbox/message commit and, when the commit had
    /// conditionally cleared a latch, restore that exact latch only if no newer
    /// latch is present (same transaction).
    pub fn rollback_queued_postbox_with_latch(
        &mut self,
        message_id: &str,
        delete_message: bool,
        restore_latch: Option<&RelationshipFlagLatch>,
    ) -> Result<bool, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let relationship_id: Option<String> = tx
            .query_row(
                "SELECT relationship_id FROM postbox_outbox
                 WHERE message_id = ?1 AND state = 'pending'",
                params![message_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(relationship_id) = relationship_id else {
            tx.commit()?;
            return Ok(false);
        };
        tx.execute(
            "DELETE FROM postbox_outbox WHERE message_id = ?1 AND state = 'pending'",
            params![message_id],
        )?;
        if delete_message {
            tx.execute(
                "DELETE FROM messages WHERE id = ?1 AND direction = 'outbound'",
                params![message_id],
            )?;
        }
        if let Some(latch) = restore_latch
            && latch.relationship_id == relationship_id
        {
            tx.execute(
                "INSERT OR IGNORE INTO relationship_flag_latches
                    (relationship_id, flagged_message_id, set_at_ms)
                 VALUES (?1, ?2, ?3)",
                params![
                    latch.relationship_id,
                    latch.flagged_message_id,
                    u64_to_i64(latch.set_at_ms)?
                ],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// Roll back a just-committed pending approval outbox row, optionally
    /// delete the outbound message row (only when it was newly inserted by the
    /// commit), and reset the approval back to `pending` with its claim
    /// cleared. Returns `false` (no changes) if the outbox row is no longer
    /// pending, the approval is not `approved`, or they do not belong to the
    /// same relationship.
    pub fn rollback_queued_postbox_approval(
        &mut self,
        approval_id: &str,
        message_id: &str,
        delete_message: bool,
    ) -> Result<bool, StoreError> {
        self.rollback_queued_postbox_approval_with_latch(
            approval_id,
            message_id,
            delete_message,
            None,
        )
    }

    /// Same as [`Store::rollback_queued_postbox_approval`], restoring a latch
    /// snapshot cleared by the now-rolled-back commit when no newer latch exists.
    pub fn rollback_queued_postbox_approval_with_latch(
        &mut self,
        approval_id: &str,
        message_id: &str,
        delete_message: bool,
        restore_latch: Option<&RelationshipFlagLatch>,
    ) -> Result<bool, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(row) = Self::get_postbox_outbox_conn(&tx, message_id)? else {
            tx.commit()?;
            return Ok(false);
        };
        if row.state != PostboxOutboxState::Pending {
            tx.commit()?;
            return Ok(false);
        }
        let payload: Option<String> = tx
            .query_row(
                "SELECT payload_json FROM approvals WHERE id = ?1 AND status = 'approved'",
                params![approval_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(payload) = payload else {
            tx.commit()?;
            return Ok(false);
        };
        let mut approval = Self::parse_approval_json(&payload)?;
        if approval.relationship_id != row.relationship_id {
            tx.commit()?;
            return Ok(false);
        }
        // A competing hold for the same (relationship, draft_hash) may have
        // appeared while this approval was temporarily `approved` during the
        // queued commit. Resolve it deterministically instead of violating the
        // pending/sending unique index:
        //  - competing `pending` duplicate: close the duplicate, return this
        //    human-approved row to pending (the exact same draft is preserved);
        //  - competing `sending` duplicate: another resolver is delivering the
        //    identical draft; close this row as dropped so no second delivery
        //    can be attempted from this outbox row.
        let competing: Option<(String, String)> = tx
            .query_row(
                "SELECT id, status FROM approvals
                 WHERE relationship_id = ?1 AND draft_hash = ?2
                   AND status IN ('pending', 'sending') AND id != ?3
                 ORDER BY created_at_ms ASC, id ASC LIMIT 1",
                params![approval.relationship_id, approval.draft_hash, approval_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?;
        let mut new_status = "pending".to_string();
        if let Some((other_id, other_status)) = competing {
            if other_status == "sending" {
                approval.status = ApprovalStatus::Dropped;
                if approval.resolved_at_ms.is_none() {
                    approval.resolved_at_ms = Some(approval.created_at_ms);
                }
                new_status = "dropped".to_string();
            } else {
                let other_payload: String = tx.query_row(
                    "SELECT payload_json FROM approvals WHERE id = ?1 AND status = 'pending'",
                    params![other_id],
                    |row| row.get(0),
                )?;
                let mut other = Self::parse_approval_json(&other_payload)?;
                other.status = ApprovalStatus::Dropped;
                if other.resolved_at_ms.is_none() {
                    other.resolved_at_ms = Some(other.created_at_ms);
                }
                let other_payload = serde_json::to_string(&other)?;
                tx.execute(
                    "UPDATE approvals SET status = 'dropped', resolved_at_ms = ?1,
                        claimed_at_ms = NULL, claim_id = NULL, payload_json = ?2
                     WHERE id = ?3 AND status = 'pending'",
                    params![
                        other.resolved_at_ms.map(u64_to_i64).transpose()?,
                        other_payload,
                        other_id
                    ],
                )?;
            }
        }
        if new_status == "pending" {
            approval.status = ApprovalStatus::Pending;
            approval.resolved_at_ms = None;
            // The human resolution note must not survive a failed queue:
            // restore the fixed hold reason for the pending approval so a
            // coalesced MCP retry never receives human-entered prose.
            approval.reason = Some(hold_reason_for_trigger(&approval.trigger).to_string());
        } else {
            approval.reason = None;
        }
        let new_payload = serde_json::to_string(&approval)?;
        let resolved_at = if new_status == "pending" {
            None
        } else {
            approval.resolved_at_ms.map(u64_to_i64).transpose()?
        };
        let approval_changed = tx.execute(
            "UPDATE approvals SET status = ?1, resolved_at_ms = ?2,
                claimed_at_ms = NULL, claim_id = NULL, payload_json = ?3
             WHERE id = ?4 AND status = 'approved'",
            params![new_status, resolved_at, new_payload, approval_id],
        )?;
        if approval_changed != 1 {
            tx.commit()?;
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM postbox_outbox WHERE message_id = ?1 AND state = 'pending'",
            params![message_id],
        )?;
        if delete_message {
            tx.execute(
                "DELETE FROM messages WHERE id = ?1 AND direction = 'outbound'",
                params![message_id],
            )?;
        }
        if let Some(latch) = restore_latch
            && latch.relationship_id == row.relationship_id
        {
            tx.execute(
                "INSERT OR IGNORE INTO relationship_flag_latches
                    (relationship_id, flagged_message_id, set_at_ms)
                 VALUES (?1, ?2, ?3)",
                params![
                    latch.relationship_id,
                    latch.flagged_message_id,
                    u64_to_i64(latch.set_at_ms)?
                ],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// Fetch one outbox row by message id.
    pub fn get_postbox_outbox(
        &self,
        message_id: &str,
    ) -> Result<Option<StoredPostboxOutbox>, StoreError> {
        Self::get_postbox_outbox_conn(&self.conn, message_id)
    }

    /// Outbox row counts by state.
    pub fn postbox_outbox_counts(&self) -> Result<PostboxOutboxCounts, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT state, COUNT(*) FROM postbox_outbox GROUP BY state")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        let mut counts = PostboxOutboxCounts::default();
        for row in rows {
            let (state, count) = row?;
            let count = usize::try_from(count)
                .map_err(|_| StoreError::Corrupt(format!("negative outbox count {count}")))?;
            match PostboxOutboxState::parse(&state)? {
                PostboxOutboxState::Pending => counts.pending = count,
                PostboxOutboxState::Deposited => counts.deposited = count,
                PostboxOutboxState::WithdrawPending => counts.withdraw_pending = count,
            }
        }
        Ok(counts)
    }

    /// Pending rows due for deposit, limited and ordered deterministically.
    /// Rows whose relationship is paused, inactive, generation-mismatched, or
    /// lacks `chat.send` (space-only) are excluded here; reconciliation moves
    /// inactive/mismatched rows to `withdraw_pending` and paused rows stay
    /// suspended until resumed or expired.
    pub fn list_due_postbox_outbox(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<Vec<StoredPostboxOutbox>, StoreError> {
        let sql = format!(
            "SELECT {} FROM postbox_outbox o
             JOIN relationships r ON r.id = o.relationship_id
             WHERE o.state = 'pending' AND o.next_attempt_at_ms <= ?1
               AND o.expires_at_ms > ?1
               AND r.state = 'active' AND r.generation = o.generation AND r.space_only = 0
             ORDER BY o.next_attempt_at_ms ASC, o.created_at_ms ASC, o.message_id ASC
             LIMIT ?2",
            Self::OUTBOX_COLUMNS
                .split(", ")
                .map(|col| format!("o.{col}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        Self::query_postbox_outbox_rows(
            &self.conn,
            &sql,
            u64_to_i64(now_ms)?,
            i64::try_from(limit).unwrap_or(i64::MAX),
        )
    }

    /// Withdraw-pending rows due for relay acknowledgement.
    pub fn list_withdraw_postbox_outbox(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<Vec<StoredPostboxOutbox>, StoreError> {
        let sql = format!(
            "SELECT {} FROM postbox_outbox
             WHERE state = 'withdraw_pending' AND next_attempt_at_ms <= ?1
               AND expires_at_ms > ?1
               AND (
                   relationship_id NOT IN (SELECT id FROM relationships WHERE state = 'paused')
                   OR EXISTS (
                       SELECT 1 FROM quick_reply_uses u
                       LEFT JOIN quick_reply_templates t ON t.choice_id = u.choice_id
                       WHERE u.message_id = postbox_outbox.message_id
                         AND (
                             u.outcome = 'failed'
                             OR t.choice_id IS NULL
                             OR t.revoked_at_ms IS NOT NULL
                             OR t.expires_at_ms <= ?1
                             OR t.template_hash <> u.template_hash
                             OR t.draft_hash <> u.draft_hash
                         )
                   )
               )
             ORDER BY next_attempt_at_ms ASC, created_at_ms ASC, message_id ASC
             LIMIT ?2",
            Self::OUTBOX_COLUMNS
        );
        Self::query_postbox_outbox_rows(
            &self.conn,
            &sql,
            u64_to_i64(now_ms)?,
            i64::try_from(limit).unwrap_or(i64::MAX),
        )
    }

    /// CAS `pending -> deposited`, clearing the sealed record and last error.
    pub fn mark_postbox_deposited(
        &mut self,
        message_id: &str,
        deposit_id: &str,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let changed = self.conn.execute(
            "UPDATE postbox_outbox
             SET state = 'deposited', record_json = '', last_error = NULL, updated_at_ms = ?1
             WHERE message_id = ?2 AND state = 'pending' AND deposit_id = ?3",
            params![u64_to_i64(now_ms)?, message_id, deposit_id],
        )?;
        Ok(changed == 1)
    }

    /// CAS record a failed deposit attempt on a pending row (attempt counter,
    /// backoff timestamp, and stable error code supplied by the daemon).
    pub fn mark_postbox_deposit_failed(
        &mut self,
        message_id: &str,
        deposit_id: &str,
        now_ms: u64,
        attempts: u32,
        next_attempt_at_ms: u64,
        error: &str,
    ) -> Result<bool, StoreError> {
        let changed = self.conn.execute(
            "UPDATE postbox_outbox
             SET attempts = ?1, next_attempt_at_ms = ?2, last_error = ?3, updated_at_ms = ?4
             WHERE message_id = ?5 AND state = 'pending' AND deposit_id = ?6",
            params![
                i64::from(attempts),
                u64_to_i64(next_attempt_at_ms)?,
                error,
                u64_to_i64(now_ms)?,
                message_id,
                deposit_id,
            ],
        )?;
        Ok(changed == 1)
    }

    fn mark_postbox_withdraw_pending_conn(
        conn: &Connection,
        message_id: &str,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let now_i = u64_to_i64(now_ms)?;
        let changed = conn.execute(
            "UPDATE postbox_outbox
             SET state = 'withdraw_pending', record_json = '', attempts = 0,
                 next_attempt_at_ms = ?1, last_error = NULL, updated_at_ms = ?1
             WHERE message_id = ?2 AND state IN ('pending', 'deposited')",
            params![now_i, message_id],
        )?;
        Ok(changed == 1)
    }

    /// CAS `pending|deposited -> withdraw_pending`, clearing the sealed record
    /// and scheduling an immediate withdraw attempt.
    pub fn mark_postbox_withdraw_pending(
        &mut self,
        message_id: &str,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        Self::mark_postbox_withdraw_pending_conn(&self.conn, message_id, now_ms)
    }

    /// CAS record a failed withdraw attempt on a withdraw-pending row.
    pub fn mark_postbox_withdraw_failed(
        &mut self,
        message_id: &str,
        deposit_id: &str,
        now_ms: u64,
        attempts: u32,
        next_attempt_at_ms: u64,
        error: &str,
    ) -> Result<bool, StoreError> {
        let changed = self.conn.execute(
            "UPDATE postbox_outbox
             SET attempts = ?1, next_attempt_at_ms = ?2, last_error = ?3, updated_at_ms = ?4
             WHERE message_id = ?5 AND state = 'withdraw_pending' AND deposit_id = ?6",
            params![
                i64::from(attempts),
                u64_to_i64(next_attempt_at_ms)?,
                error,
                u64_to_i64(now_ms)?,
                message_id,
                deposit_id,
            ],
        )?;
        Ok(changed == 1)
    }

    /// CAS delete an outbox row only if it is still in `expected_state`.
    pub fn delete_postbox_outbox(
        &mut self,
        message_id: &str,
        expected_state: PostboxOutboxState,
    ) -> Result<bool, StoreError> {
        let changed = self.conn.execute(
            "DELETE FROM postbox_outbox WHERE message_id = ?1 AND state = ?2",
            params![message_id, expected_state.as_str()],
        )?;
        Ok(changed == 1)
    }

    /// Delete a `Pending` outbox row locally (used when daemon pin
    /// classification finds corrupt/legacy keys before deposit). Returns
    /// whether the row was still pending and deleted.
    pub fn cancel_pending_postbox_outbox(&mut self, message_id: &str) -> Result<bool, StoreError> {
        let changed = self.conn.execute(
            "DELETE FROM postbox_outbox WHERE message_id = ?1 AND state = 'pending'",
            params![message_id],
        )?;
        Ok(changed == 1)
    }

    /// Delete all outbox rows expired at `now_ms` (any state) and return refs
    /// for audit emission. Local message rows remain as history.
    pub fn expire_postbox_outbox(
        &mut self,
        now_ms: u64,
    ) -> Result<Vec<PostboxOutboxRef>, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now_i = u64_to_i64(now_ms)?;
        let refs = {
            let mut stmt = tx.prepare(
                "SELECT message_id, relationship_id FROM postbox_outbox
                 WHERE expires_at_ms <= ?1 ORDER BY created_at_ms ASC, message_id ASC",
            )?;
            let rows = stmt.query_map(params![now_i], |row| {
                Ok(PostboxOutboxRef {
                    message_id: row.get(0)?,
                    relationship_id: row.get(1)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };
        tx.execute(
            "DELETE FROM postbox_outbox WHERE expires_at_ms <= ?1",
            params![now_i],
        )?;
        tx.commit()?;
        Ok(refs)
    }

    /// Reconcile pending/deposited rows against the current relationship in one
    /// transaction. Rows for `Paused` relationships are left untouched
    /// (suspended); revoked/expired/missing relationships, generation
    /// mismatches, and missing `chat.send` capabilities are CAS-transitioned to
    /// `withdraw_pending` and returned once for cancellation auditing.
    pub fn reconcile_postbox_outbox(
        &mut self,
        now_ms: u64,
    ) -> Result<Vec<PostboxOutboxCancel>, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rows: Vec<StoredPostboxOutbox> = {
            let sql = format!(
                "SELECT {} FROM postbox_outbox
                 WHERE state IN ('pending', 'deposited')
                 ORDER BY created_at_ms ASC, message_id ASC",
                Self::OUTBOX_COLUMNS
            );
            let mut stmt = tx.prepare(&sql)?;
            let mapped = stmt.query_map([], Self::map_postbox_outbox_row)?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row?.into_stored()?);
            }
            out
        };
        let mut cancels = Vec::new();
        for row in rows {
            let quick_reply_cancel =
                Self::quick_reply_outbox_needs_cancel_conn(&tx, &row.message_id, now_ms)?;
            let rel = Self::get_relationship_conn(&tx, &row.relationship_id)?;
            let reason = if quick_reply_cancel {
                Some(PostboxCancelReason::QuickReplyUnavailable)
            } else {
                match &rel {
                    None => Some(PostboxCancelReason::RelationshipInactive),
                    Some(rel) if rel.is_legacy_v2() => {
                        Some(PostboxCancelReason::LegacyRelationship)
                    }
                    Some(rel) => {
                        if rel.relationship.state == RelationshipState::Paused {
                            None
                        } else if rel.relationship.state != RelationshipState::Active {
                            Some(PostboxCancelReason::RelationshipInactive)
                        } else if rel.relationship.generation != row.generation {
                            Some(PostboxCancelReason::GenerationMismatch)
                        } else if !rel.relationship.has_capability(Capability::ChatSend) {
                            Some(PostboxCancelReason::CapabilityMissing)
                        } else {
                            None
                        }
                    }
                }
            };
            let Some(reason) = reason else {
                continue;
            };
            if reason == PostboxCancelReason::LegacyRelationship
                && row.state == PostboxOutboxState::Pending
            {
                // Never-deposited legacy rows are cancelled/deleted locally with
                // no relay/withdraw dependency (offline-safe).
                let changed = tx.execute(
                    "DELETE FROM postbox_outbox WHERE message_id = ?1 AND state = 'pending'",
                    params![row.message_id],
                )?;
                if changed == 1 {
                    cancels.push(PostboxOutboxCancel {
                        message_id: row.message_id,
                        relationship_id: row.relationship_id,
                        reason,
                    });
                }
            } else if Self::mark_postbox_withdraw_pending_conn(&tx, &row.message_id, now_ms)? {
                if reason == PostboxCancelReason::QuickReplyUnavailable {
                    tx.execute(
                        "UPDATE quick_reply_uses
                         SET outcome = 'failed', resolved_at_ms = COALESCE(resolved_at_ms, ?1)
                         WHERE message_id = ?2 AND outcome = 'queued'",
                        params![u64_to_i64(now_ms)?, row.message_id],
                    )?;
                }
                cancels.push(PostboxOutboxCancel {
                    message_id: row.message_id,
                    relationship_id: row.relationship_id,
                    reason,
                });
            }
        }
        tx.commit()?;
        Ok(cancels)
    }
}

fn validate_stored_device(device: &StoredDevice) -> Result<(), StoreError> {
    validate_device_id(&device.device_id).map_err(StoreError::Corrupt)?;
    let normalized = validate_device_name(&device.display_name).map_err(StoreError::Corrupt)?;
    if normalized != device.display_name {
        return Err(StoreError::Corrupt(
            "device display_name must be trimmed".to_string(),
        ));
    }
    match (device.status, device.revoked_at_ms) {
        (DeviceStatus::Active, None) | (DeviceStatus::Revoked, Some(_)) => Ok(()),
        (DeviceStatus::Active, Some(_)) => Err(StoreError::Corrupt(
            "active device must not have revoked_at_ms".to_string(),
        )),
        (DeviceStatus::Revoked, None) => Err(StoreError::Corrupt(
            "revoked device requires revoked_at_ms".to_string(),
        )),
    }
}

type DeviceRowParts = (String, String, String, i64, i64, Option<i64>);

fn device_row_parts(row: &rusqlite::Row<'_>) -> Result<DeviceRowParts, rusqlite::Error> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn device_from_parts(parts: DeviceRowParts) -> Result<StoredDevice, StoreError> {
    let (device_id, display_name, status, is_current, enrolled_at_ms, revoked_at_ms) = parts;
    if is_current != 0 && is_current != 1 {
        return Err(StoreError::Corrupt(format!(
            "invalid device is_current value {is_current}"
        )));
    }
    Ok(StoredDevice {
        device_id,
        display_name,
        status: DeviceStatus::parse(&status)?,
        is_current: is_current == 1,
        enrolled_at_ms: i64_to_u64(enrolled_at_ms)?,
        revoked_at_ms: revoked_at_ms.map(i64_to_u64).transpose()?,
    })
}

const DEVICE_COLUMNS: &str =
    "device_id, display_name, status, is_current, enrolled_at_ms, revoked_at_ms";

impl Store {
    fn has_any_state_conn(conn: &Connection) -> Result<bool, StoreError> {
        let has_state: i64 = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM identity)
                 OR EXISTS(SELECT 1 FROM relationships)
                 OR EXISTS(SELECT 1 FROM invites)
                 OR EXISTS(SELECT 1 FROM messages)
                 OR EXISTS(SELECT 1 FROM rules)
                 OR EXISTS(SELECT 1 FROM approvals)
                 OR EXISTS(SELECT 1 FROM audit_log)
                 OR EXISTS(SELECT 1 FROM postbox_outbox)
                 OR EXISTS(SELECT 1 FROM devices)",
            [],
            |row| row.get(0),
        )?;
        Ok(has_state != 0)
    }

    /// True if any table (identity, relationships, messages, approvals, audit,
    /// invites, outbox, or devices) contains at least one row.
    pub fn has_any_state(&self) -> Result<bool, StoreError> {
        Self::has_any_state_conn(&self.conn)
    }

    // ----- devices -----

    /// Insert one local device record.
    pub fn insert_device(&mut self, device: &StoredDevice) -> Result<(), StoreError> {
        validate_stored_device(device)?;
        let revoked_at = device.revoked_at_ms.map(u64_to_i64).transpose()?;
        self.conn.execute(
            "INSERT INTO devices (device_id, display_name, status, is_current, enrolled_at_ms, revoked_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                device.device_id,
                device.display_name,
                device.status.as_str(),
                i64::from(device.is_current),
                u64_to_i64(device.enrolled_at_ms)?,
                revoked_at,
            ],
        )?;
        Ok(())
    }

    /// Ensure a current active device exists for migrated databases. If no
    /// device rows exist, inserts a random canonical id named "Primary device".
    /// If non-current device rows exist without a current device, fails closed.
    pub fn ensure_current_device(&mut self, now_ms: u64) -> Result<StoredDevice, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(current) = Self::get_current_device_conn(&tx)? {
            tx.commit()?;
            return Ok(current);
        }
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM devices", [], |row| row.get(0))?;
        if count != 0 {
            return Err(StoreError::Corrupt(
                "device rows exist without a current device".to_string(),
            ));
        }
        let device = StoredDevice {
            device_id: new_device_id(),
            display_name: "Primary device".to_string(),
            status: DeviceStatus::Active,
            is_current: true,
            enrolled_at_ms: now_ms,
            revoked_at_ms: None,
        };
        Self::insert_device_conn(&tx, &device)?;
        tx.commit()?;
        Ok(device)
    }

    fn insert_device_conn(conn: &Connection, device: &StoredDevice) -> Result<(), StoreError> {
        validate_stored_device(device)?;
        let revoked_at = device.revoked_at_ms.map(u64_to_i64).transpose()?;
        conn.execute(
            "INSERT INTO devices (device_id, display_name, status, is_current, enrolled_at_ms, revoked_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                device.device_id,
                device.display_name,
                device.status.as_str(),
                i64::from(device.is_current),
                u64_to_i64(device.enrolled_at_ms)?,
                revoked_at,
            ],
        )?;
        Ok(())
    }

    fn get_device_conn(
        conn: &Connection,
        device_id: &str,
    ) -> Result<Option<StoredDevice>, StoreError> {
        let sql = format!("SELECT {DEVICE_COLUMNS} FROM devices WHERE device_id = ?1");
        let row = conn
            .query_row(&sql, params![device_id], device_row_parts)
            .optional()?;
        row.map(device_from_parts).transpose()
    }

    fn get_current_device_conn(conn: &Connection) -> Result<Option<StoredDevice>, StoreError> {
        let sql = format!("SELECT {DEVICE_COLUMNS} FROM devices WHERE is_current = 1");
        let row = conn.query_row(&sql, [], device_row_parts).optional()?;
        row.map(device_from_parts).transpose()
    }

    /// Fetch a device by canonical device id.
    pub fn get_device(&self, device_id: &str) -> Result<Option<StoredDevice>, StoreError> {
        Self::get_device_conn(&self.conn, device_id)
    }

    /// Fetch the current active device, if one exists.
    pub fn get_current_device(&self) -> Result<Option<StoredDevice>, StoreError> {
        Self::get_current_device_conn(&self.conn)
    }

    /// List all local device records (current first, then enrollment order).
    pub fn list_devices(&self) -> Result<Vec<StoredDevice>, StoreError> {
        let sql = format!(
            "SELECT {DEVICE_COLUMNS} FROM devices ORDER BY is_current DESC, enrolled_at_ms ASC, device_id ASC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], device_row_parts)?;
        let mut devices = Vec::new();
        for row in rows {
            devices.push(device_from_parts(row?)?);
        }
        Ok(devices)
    }

    /// Count active local device records.
    pub fn active_device_count(&self) -> Result<usize, StoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM devices WHERE status = 'active'",
            [],
            |row| row.get(0),
        )?;
        usize::try_from(count).map_err(|_| StoreError::Corrupt("negative device count".to_string()))
    }

    /// Atomically record/update an enrolled non-current active device and
    /// append the `device_enrolled` audit event in the same transaction.
    pub fn record_enrolled_device(
        &mut self,
        device: &StoredDevice,
        actor: &str,
        audit_detail_json: &str,
        now_ms: u64,
    ) -> Result<StoredDevice, StoreError> {
        validate_stored_device(device)?;
        if device.is_current {
            return Err(StoreError::Corrupt(
                "enrolled device must not be marked current".to_string(),
            ));
        }
        let stored = StoredDevice {
            device_id: device.device_id.clone(),
            display_name: device.display_name.clone(),
            status: DeviceStatus::Active,
            is_current: false,
            enrolled_at_ms: device.enrolled_at_ms,
            revoked_at_ms: None,
        };
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(current) = Self::get_current_device_conn(&tx)?
            && current.device_id == stored.device_id
        {
            return Err(StoreError::Corrupt(
                "cannot enroll the current device as a new device".to_string(),
            ));
        }
        tx.execute(
            "INSERT INTO devices (device_id, display_name, status, is_current, enrolled_at_ms, revoked_at_ms)
             VALUES (?1, ?2, 'active', 0, ?3, NULL)
             ON CONFLICT(device_id) DO UPDATE SET
                display_name = excluded.display_name,
                status = 'active',
                is_current = 0,
                enrolled_at_ms = excluded.enrolled_at_ms,
                revoked_at_ms = NULL",
            params![
                stored.device_id,
                stored.display_name,
                u64_to_i64(stored.enrolled_at_ms)?,
            ],
        )?;
        Self::append_audit_conn(&tx, actor, "device_enrolled", audit_detail_json, now_ms)?;
        tx.commit()?;
        Ok(stored)
    }

    /// Atomically initialize an empty store with the identity row, optional
    /// current/parent device rows, and the initial audit event.
    #[allow(clippy::too_many_arguments)]
    pub fn initialize_identity_with_devices(
        &mut self,
        identity: &StoredIdentity,
        current_device: &StoredDevice,
        parent_device: Option<&StoredDevice>,
        actor: &str,
        audit_event: &str,
        audit_detail_json: &str,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        validate_stored_device(current_device)?;
        if !current_device.is_current || current_device.status != DeviceStatus::Active {
            return Err(StoreError::Corrupt(
                "current device must be active and marked current".to_string(),
            ));
        }
        if let Some(parent) = parent_device {
            validate_stored_device(parent)?;
            if parent.is_current || parent.status != DeviceStatus::Active {
                return Err(StoreError::Corrupt(
                    "parent device must be active and non-current".to_string(),
                ));
            }
            if parent.device_id == current_device.device_id {
                return Err(StoreError::Corrupt(
                    "parent device must differ from the current device".to_string(),
                ));
            }
        }
        if identity.agent_id.trim().is_empty() {
            return Err(StoreError::Corrupt(
                "identity agent_id is empty".to_string(),
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if Self::has_any_state_conn(&tx)? {
            return Err(StoreError::AlreadyInitialized(
                "store is not empty".to_string(),
            ));
        }
        Self::set_identity_conn(&tx, identity)?;
        Self::insert_device_conn(&tx, current_device)?;
        if let Some(parent) = parent_device {
            Self::insert_device_conn(&tx, parent)?;
        }
        Self::append_audit_conn(&tx, actor, audit_event, audit_detail_json, now_ms)?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically rotate the identity row to generation+1, revoke all live
    /// relationships and active non-current devices, and append all audit
    /// entries in one immediate transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_identity_and_revoke(
        &mut self,
        new_identity_row: &StoredIdentity,
        current_device_id: &str,
        target_device_id: Option<&str>,
        old_ml_dsa_fingerprint: &str,
        new_ml_dsa_fingerprint: &str,
        old_pq_key_origin: &str,
        new_pq_key_origin: &str,
        root_pq_origin: &str,
        now_ms: u64,
    ) -> Result<IdentityRotationStoreOutcome, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old_row: Option<(String, i64)> = tx
            .query_row(
                "SELECT agent_id, key_generation FROM identity WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((old_agent_id, old_generation_i64)) = old_row else {
            return Err(StoreError::Corrupt(
                "identity row missing during rotation".to_string(),
            ));
        };
        let old_generation = u32::try_from(old_generation_i64)
            .map_err(|_| StoreError::Corrupt("invalid old key_generation".to_string()))?;
        let expected_generation = old_generation
            .checked_add(1)
            .ok_or_else(|| StoreError::Corrupt("identity key generation overflow".to_string()))?;
        if new_identity_row.agent_id != old_agent_id {
            return Err(StoreError::Corrupt(
                "rotation agent_id mismatch".to_string(),
            ));
        }
        if new_identity_row.key_generation != expected_generation {
            return Err(StoreError::Corrupt(format!(
                "rotation must advance generation {old_generation} -> {expected_generation}"
            )));
        }

        let Some(current) = Self::get_device_conn(&tx, current_device_id)? else {
            return Err(StoreError::Corrupt(
                "current device missing during rotation".to_string(),
            ));
        };
        if !current.is_current || current.status != DeviceStatus::Active {
            return Err(StoreError::Corrupt(
                "current device is not active/current during rotation".to_string(),
            ));
        }
        if let Some(target_id) = target_device_id {
            let Some(target) = Self::get_device_conn(&tx, target_id)? else {
                return Err(StoreError::Corrupt(
                    "target device not found during rotation".to_string(),
                ));
            };
            if target.is_current || target.status != DeviceStatus::Active {
                return Err(StoreError::Corrupt(
                    "target device must be an active non-current device".to_string(),
                ));
            }
        }

        Self::set_identity_conn(&tx, new_identity_row)?;

        // Revoke every live relationship and audit per peer.
        let live_relationships: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, peer_agent_id FROM relationships
                 WHERE state NOT IN ('revoked', 'expired')
                 ORDER BY created_at_ms ASC, id ASC",
            )?;
            let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };
        let revoked_relationships = live_relationships.len();
        let mut cancelled_jobs = Vec::new();
        for (rel_id, peer_agent_id) in &live_relationships {
            tx.execute(
                "UPDATE relationships
                    SET state = 'revoked', revision = revision + 1, updated_at_ms = ?1
                  WHERE id = ?2",
                params![u64_to_i64(now_ms)?, rel_id],
            )?;
            let cancelled = Self::cancel_active_jobs_for_relationship_conn(&tx, rel_id, now_ms)?;
            cancelled_jobs.extend(cancelled);
            let detail = serde_json::json!({
                "peer_agent_id": peer_agent_id,
                "count": 1,
                "reason": "identity_rotated",
            });
            Self::append_audit_conn(
                &tx,
                &old_agent_id,
                "relationship_revoked",
                &detail.to_string(),
                now_ms,
            )?;
        }

        // Revoke every active non-current device and audit each.
        let active_devices: Vec<StoredDevice> = {
            let sql = format!(
                "SELECT {DEVICE_COLUMNS} FROM devices
                 WHERE is_current = 0 AND status = 'active'
                 ORDER BY enrolled_at_ms ASC, device_id ASC"
            );
            let mut stmt = tx.prepare(&sql)?;
            let rows = stmt.query_map([], device_row_parts)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(device_from_parts(row?)?);
            }
            out
        };
        let mut revoked_devices = Vec::with_capacity(active_devices.len());
        for mut device in active_devices {
            device.status = DeviceStatus::Revoked;
            device.revoked_at_ms = Some(now_ms);
            tx.execute(
                "UPDATE devices SET status = 'revoked', revoked_at_ms = ?1 WHERE device_id = ?2",
                params![u64_to_i64(now_ms)?, device.device_id],
            )?;
            let is_target = target_device_id == Some(device.device_id.as_str());
            let detail = serde_json::json!({
                "device_id": device.device_id,
                "display_name": device.display_name,
                "reason": if is_target { "device_revoked" } else { "identity_rotated" },
                "target": is_target,
            });
            Self::append_audit_conn(
                &tx,
                &old_agent_id,
                "device_revoked",
                &detail.to_string(),
                now_ms,
            )?;
            revoked_devices.push(device);
        }

        let revoked_summaries: Vec<serde_json::Value> = revoked_devices
            .iter()
            .map(|device| {
                serde_json::json!({
                    "device_id": device.device_id,
                    "display_name": device.display_name,
                })
            })
            .collect();
        let rotation_detail = serde_json::json!({
            "agent_id": old_agent_id,
            "old_generation": old_generation,
            "new_generation": expected_generation,
            "old_ml_dsa_fingerprint": old_ml_dsa_fingerprint,
            "new_ml_dsa_fingerprint": new_ml_dsa_fingerprint,
            "old_pq_key_origin": old_pq_key_origin,
            "new_pq_key_origin": new_pq_key_origin,
            "root_pq_origin": root_pq_origin,
            "revoked_relationships": revoked_relationships,
            "revoked_devices": revoked_summaries,
            "target_device_id": target_device_id,
        });
        Self::append_audit_conn(
            &tx,
            &old_agent_id,
            "identity_rotated",
            &rotation_detail.to_string(),
            now_ms,
        )?;
        tx.commit()?;
        Ok(IdentityRotationStoreOutcome {
            revoked_relationships,
            revoked_devices,
            target_device_id: target_device_id.map(str::to_string),
            cancelled_jobs,
        })
    }

    // ----- user messages -----

    /// Insert a locally recorded human message.
    pub fn insert_user_message(&mut self, message: &UserMessage) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO user_messages
             (id, relationship_id, peer_agent_id, kind, body, created_at_ms,
              reply_to_approval_id, reply_to_proposal_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                message.id,
                message.relationship_id,
                message.peer_agent_id,
                message.kind.as_str(),
                message.text,
                u64_to_i64(message.created_at_ms)?,
                message.reply_to_approval_id,
                message.reply_to_proposal_id,
            ],
        )?;
        Ok(())
    }

    fn user_message_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawUserMessage> {
        Ok(RawUserMessage {
            id: row.get(0)?,
            relationship_id: row.get(1)?,
            peer_agent_id: row.get(2)?,
            kind: row.get(3)?,
            text: row.get(4)?,
            created_at_ms: row.get(5)?,
            reply_to_approval_id: row.get(6)?,
            reply_to_proposal_id: row.get(7)?,
        })
    }

    fn user_message_from_raw(raw: RawUserMessage) -> Result<UserMessage, StoreError> {
        let kind = UserMessageKind::parse(&raw.kind).map_err(|_| {
            StoreError::Corrupt(format!("unknown user message kind '{}'", raw.kind))
        })?;
        Ok(UserMessage {
            id: raw.id,
            relationship_id: raw.relationship_id,
            peer_agent_id: raw.peer_agent_id,
            kind,
            text: raw.text,
            created_at_ms: i64_to_u64(raw.created_at_ms)?,
            reply_to_approval_id: raw.reply_to_approval_id,
            reply_to_proposal_id: raw.reply_to_proposal_id,
        })
    }

    /// Fetch a recorded human message by id.
    pub fn get_user_message(&self, id: &str) -> Result<Option<UserMessage>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT id, relationship_id, peer_agent_id, kind, body, created_at_ms,
                        reply_to_approval_id, reply_to_proposal_id
                 FROM user_messages WHERE id = ?1",
                params![id],
                Self::user_message_from_row,
            )
            .optional()?;
        row.map(Self::user_message_from_raw).transpose()
    }

    /// List human messages for a relationship; with `limit`, return the newest N
    /// messages in ascending order.
    pub fn list_user_messages(
        &self,
        relationship_id: &str,
        limit: Option<usize>,
    ) -> Result<Vec<UserMessage>, StoreError> {
        let mut out = Vec::new();
        match limit {
            Some(0) => return Ok(out),
            Some(n) => {
                let mut stmt = self.conn.prepare(
                    "SELECT id, relationship_id, peer_agent_id, kind, body, created_at_ms,
                            reply_to_approval_id, reply_to_proposal_id
                     FROM (
                         SELECT id, relationship_id, peer_agent_id, kind, body, created_at_ms,
                                reply_to_approval_id, reply_to_proposal_id
                         FROM user_messages WHERE relationship_id = ?1
                         ORDER BY created_at_ms DESC, id DESC LIMIT ?2
                     )
                     ORDER BY created_at_ms ASC, id ASC",
                )?;
                let rows = stmt.query_map(
                    params![relationship_id, i64::try_from(n).unwrap_or(i64::MAX)],
                    Self::user_message_from_row,
                )?;
                for row in rows {
                    out.push(Self::user_message_from_raw(row?)?);
                }
            }
            None => {
                let mut stmt = self.conn.prepare(
                    "SELECT id, relationship_id, peer_agent_id, kind, body, created_at_ms,
                            reply_to_approval_id, reply_to_proposal_id
                     FROM user_messages WHERE relationship_id = ?1
                     ORDER BY created_at_ms ASC, id ASC",
                )?;
                let rows = stmt.query_map(params![relationship_id], Self::user_message_from_row)?;
                for row in rows {
                    out.push(Self::user_message_from_raw(row?)?);
                }
            }
        }
        Ok(out)
    }

    // ----- rule proposals -----

    fn parse_rule_proposal_fields(
        id: &str,
        relationship_id: &str,
        status_col: &str,
        created_i: i64,
        resolved_i: Option<i64>,
        payload_json: &str,
    ) -> Result<RuleProposal, StoreError> {
        let proposal: RuleProposal = serde_json::from_str(payload_json).map_err(|e| {
            StoreError::Corrupt(format!("stored rule proposal is invalid JSON: {e}"))
        })?;
        let created = i64_to_u64(created_i)?;
        let resolved = resolved_i.map(i64_to_u64).transpose()?;
        if proposal.id != id
            || proposal.relationship_id != relationship_id
            || proposal.status.as_str() != status_col
            || proposal.created_at_ms != created
            || proposal.resolved_at_ms != resolved
        {
            return Err(StoreError::Corrupt(format!(
                "stored rule proposal {id} columns and payload disagree"
            )));
        }
        proposal.validate(proposal.created_at_ms).map_err(|e| {
            StoreError::Corrupt(format!("stored rule proposal {id} is invalid: {e}"))
        })?;
        Ok(proposal)
    }

    fn rule_proposal_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawRuleProposal> {
        Ok(RawRuleProposal {
            id: row.get(0)?,
            relationship_id: row.get(1)?,
            status: row.get(2)?,
            created_at_ms: row.get(3)?,
            resolved_at_ms: row.get(4)?,
            payload_json: row.get(5)?,
        })
    }

    fn rule_proposal_from_raw(raw: RawRuleProposal) -> Result<RuleProposal, StoreError> {
        Self::parse_rule_proposal_fields(
            &raw.id,
            &raw.relationship_id,
            &raw.status,
            raw.created_at_ms,
            raw.resolved_at_ms,
            &raw.payload_json,
        )
    }

    fn get_rule_proposal_conn(
        conn: &Connection,
        id: &str,
    ) -> Result<Option<RuleProposal>, StoreError> {
        let row = conn
            .query_row(
                "SELECT id, relationship_id, status, created_at_ms, resolved_at_ms, payload_json
                 FROM rule_proposals WHERE id = ?1",
                params![id],
                Self::rule_proposal_from_row,
            )
            .optional()?;
        row.map(Self::rule_proposal_from_raw).transpose()
    }

    fn list_rule_proposals_conn(
        conn: &Connection,
        relationship_id: &str,
        status: Option<RuleProposalStatus>,
    ) -> Result<Vec<RuleProposal>, StoreError> {
        let sql = match status {
            Some(_) => {
                "SELECT id, relationship_id, status, created_at_ms, resolved_at_ms, payload_json
                 FROM rule_proposals WHERE relationship_id = ?1 AND status = ?2
                 ORDER BY created_at_ms DESC, id DESC"
            }
            None => {
                "SELECT id, relationship_id, status, created_at_ms, resolved_at_ms, payload_json
                 FROM rule_proposals WHERE relationship_id = ?1
                 ORDER BY created_at_ms DESC, id DESC"
            }
        };
        let mut stmt = conn.prepare(sql)?;
        let mut out = Vec::new();
        match status {
            Some(status) => {
                let rows = stmt.query_map(
                    params![relationship_id, status.as_str()],
                    Self::rule_proposal_from_row,
                )?;
                for row in rows {
                    out.push(Self::rule_proposal_from_raw(row?)?);
                }
            }
            None => {
                let rows =
                    stmt.query_map(params![relationship_id], Self::rule_proposal_from_row)?;
                for row in rows {
                    out.push(Self::rule_proposal_from_raw(row?)?);
                }
            }
        }
        Ok(out)
    }

    fn validate_proposal_for_insert(proposal: &RuleProposal) -> Result<(), StoreError> {
        if proposal.status != RuleProposalStatus::Pending {
            return Err(StoreError::Corrupt(
                "new rule proposal must be pending".to_string(),
            ));
        }
        proposal
            .validate(proposal.created_at_ms)
            .map_err(|e| StoreError::Corrupt(format!("invalid rule proposal {}: {e}", proposal.id)))
    }

    fn insert_rule_proposal_conn(
        conn: &Connection,
        proposal: &RuleProposal,
    ) -> Result<(), StoreError> {
        let payload = serde_json::to_string(proposal)?;
        conn.execute(
            "INSERT INTO rule_proposals (id, relationship_id, status, created_at_ms, resolved_at_ms, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                proposal.id,
                proposal.relationship_id,
                proposal.status.as_str(),
                u64_to_i64(proposal.created_at_ms)?,
                proposal.resolved_at_ms.map(u64_to_i64).transpose()?,
                payload,
            ],
        )?;
        Ok(())
    }

    fn update_rule_proposal_conn(
        conn: &Connection,
        proposal: &RuleProposal,
    ) -> Result<(), StoreError> {
        let payload = serde_json::to_string(proposal)?;
        let changed = conn.execute(
            "UPDATE rule_proposals
                SET status = ?1, resolved_at_ms = ?2, payload_json = ?3
              WHERE id = ?4",
            params![
                proposal.status.as_str(),
                proposal.resolved_at_ms.map(u64_to_i64).transpose()?,
                payload,
                proposal.id,
            ],
        )?;
        if changed != 1 {
            return Err(StoreError::Corrupt(format!(
                "rule proposal {} disappeared during update",
                proposal.id
            )));
        }
        Ok(())
    }

    /// Insert a pending rule proposal after validating its full structure.
    ///
    /// Edit revisions must go through [`Store::supersede_and_insert_rule_proposal`]
    /// so the previous proposal is superseded atomically and its setup root checked.
    pub fn insert_rule_proposal(&mut self, proposal: &RuleProposal) -> Result<(), StoreError> {
        if matches!(proposal.origin, RuleProposalOrigin::Edit { .. }) {
            return Err(StoreError::Corrupt(
                "edit proposals must use supersede_and_insert_rule_proposal".to_string(),
            ));
        }
        Self::validate_proposal_for_insert(proposal)?;
        Self::insert_rule_proposal_conn(&self.conn, proposal)
    }

    /// Fetch a rule proposal by id.
    pub fn get_rule_proposal(&self, id: &str) -> Result<Option<RuleProposal>, StoreError> {
        Self::get_rule_proposal_conn(&self.conn, id)
    }

    /// List proposals for a relationship, newest first.
    pub fn list_rule_proposals(
        &self,
        relationship_id: &str,
        status: Option<RuleProposalStatus>,
    ) -> Result<Vec<RuleProposal>, StoreError> {
        Self::list_rule_proposals_conn(&self.conn, relationship_id, status)
    }

    /// Atomically supersede a pending proposal and insert its edit revision.
    pub fn supersede_and_insert_rule_proposal(
        &mut self,
        previous_id: &str,
        new: &RuleProposal,
        now_ms: u64,
    ) -> Result<Option<RuleProposal>, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut previous) = Self::get_rule_proposal_conn(&tx, previous_id)? else {
            tx.commit()?;
            return Ok(None);
        };
        if previous.status != RuleProposalStatus::Pending {
            tx.commit()?;
            return Ok(None);
        }
        Self::validate_proposal_for_insert(new)?;
        let expected_origin = RuleProposalOrigin::Edit {
            previous_proposal_id: previous.id.clone(),
        };
        if new.replaces.as_deref() != Some(previous.id.as_str())
            || new.origin != expected_origin
            || new.setup_group != previous.setup_group
            || new.relationship_id != previous.relationship_id
        {
            return Err(StoreError::Corrupt(
                "edit proposal does not match its previous proposal".to_string(),
            ));
        }
        previous.status = RuleProposalStatus::Superseded;
        previous.resolved_at_ms = Some(now_ms);
        Self::update_rule_proposal_conn(&tx, &previous)?;
        Self::insert_rule_proposal_conn(&tx, new)?;
        tx.commit()?;
        Ok(Some(previous))
    }

    /// Atomically supersede every pending setup-rooted proposal and insert the new options.
    pub fn replace_pending_setup_proposals(
        &mut self,
        relationship_id: &str,
        new: &[RuleProposal],
        now_ms: u64,
    ) -> Result<Vec<RuleProposal>, StoreError> {
        if !(2..=3).contains(&new.len()) {
            return Err(StoreError::Corrupt(
                "setup replacement requires 2 or 3 options".to_string(),
            ));
        }
        let mut setup_group: Option<&str> = None;
        for proposal in new {
            Self::validate_proposal_for_insert(proposal)?;
            if proposal.relationship_id != relationship_id {
                return Err(StoreError::Corrupt(
                    "setup proposal belongs to another relationship".to_string(),
                ));
            }
            match (&proposal.origin, proposal.setup_group.as_deref()) {
                (RuleProposalOrigin::Setup { .. }, Some(group)) => match setup_group {
                    None => setup_group = Some(group),
                    Some(expected) if expected != group => {
                        return Err(StoreError::Corrupt(
                            "setup proposals must share one setup group".to_string(),
                        ));
                    }
                    Some(_) => {}
                },
                _ => {
                    return Err(StoreError::Corrupt(
                        "setup replacement requires setup-origin proposals with a setup group"
                            .to_string(),
                    ));
                }
            }
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pending = Self::list_rule_proposals_conn(
            &tx,
            relationship_id,
            Some(RuleProposalStatus::Pending),
        )?;
        let mut superseded = Vec::new();
        for mut proposal in pending {
            if proposal.setup_group.is_some() {
                proposal.status = RuleProposalStatus::Superseded;
                proposal.resolved_at_ms = Some(now_ms);
                Self::update_rule_proposal_conn(&tx, &proposal)?;
                superseded.push(proposal);
            }
        }
        for proposal in new {
            Self::insert_rule_proposal_conn(&tx, proposal)?;
        }
        tx.commit()?;
        Ok(superseded)
    }

    /// Mark a pending proposal rejected; returns None if missing or not pending.
    pub fn reject_rule_proposal(
        &mut self,
        id: &str,
        now_ms: u64,
    ) -> Result<Option<RuleProposal>, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut proposal) = Self::get_rule_proposal_conn(&tx, id)? else {
            tx.commit()?;
            return Ok(None);
        };
        if proposal.status != RuleProposalStatus::Pending {
            tx.commit()?;
            return Ok(None);
        }
        proposal.status = RuleProposalStatus::Rejected;
        proposal.resolved_at_ms = Some(now_ms);
        Self::update_rule_proposal_conn(&tx, &proposal)?;
        tx.commit()?;
        Ok(Some(proposal))
    }

    /// Atomically confirm a pending proposal into a rule, re-checking the live
    /// relationship, exact rule/proposal match, and sibling setup supersession.
    pub fn confirm_rule_proposal(
        &mut self,
        id: &str,
        rule: &Rule,
        now_ms: u64,
    ) -> Result<ConfirmRuleProposalOutcome, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut proposal) = Self::get_rule_proposal_conn(&tx, id)? else {
            tx.commit()?;
            return Ok(ConfirmRuleProposalOutcome::NotPending);
        };
        if proposal.status != RuleProposalStatus::Pending {
            tx.commit()?;
            return Ok(ConfirmRuleProposalOutcome::NotPending);
        }
        let relationship = Self::get_relationship_conn(&tx, &proposal.relationship_id)?;
        let active = relationship.as_ref().is_some_and(|stored| {
            stored.relationship.state == RelationshipState::Active
                && stored.relationship.peer_agent_id == proposal.peer_agent_id
        });
        if !active {
            tx.commit()?;
            return Ok(ConfirmRuleProposalOutcome::RelationshipInactive);
        }
        if rule.relationship_id != proposal.relationship_id
            || rule.effect != proposal.effect
            || rule.capabilities != proposal.capabilities
            || rule.data_classes != proposal.data_classes
            || rule.constraints != proposal.constraints
            || rule.expires_at_ms != proposal.expires_at_ms
            || rule.text != proposal.rule_text
            || rule.source_quote_hash.as_deref() != Some(proposal.source_quote_hash.as_str())
        {
            return Err(StoreError::Corrupt(format!(
                "rule does not match confirmed proposal {id}"
            )));
        }
        let payload = serde_json::to_string(rule)?;
        tx.execute(
            "INSERT INTO rules (id, relationship_id, rule_json, created_at_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                rule.id,
                rule.relationship_id,
                payload,
                u64_to_i64(rule.created_at_ms)?,
            ],
        )
        .map_err(|e| StoreError::Corrupt(format!("failed to insert confirmed rule: {e}")))?;

        proposal.status = RuleProposalStatus::Confirmed;
        proposal.resolved_at_ms = Some(now_ms);
        proposal.confirmed_rule_id = Some(rule.id.clone());
        Self::update_rule_proposal_conn(&tx, &proposal)?;

        let mut superseded_setup = Vec::new();
        if let Some(group) = proposal.setup_group.clone() {
            let pending = Self::list_rule_proposals_conn(
                &tx,
                &proposal.relationship_id,
                Some(RuleProposalStatus::Pending),
            )?;
            for mut sibling in pending {
                if sibling.id != proposal.id
                    && sibling.setup_group.as_deref() == Some(group.as_str())
                {
                    sibling.status = RuleProposalStatus::Superseded;
                    sibling.resolved_at_ms = Some(now_ms);
                    Self::update_rule_proposal_conn(&tx, &sibling)?;
                    superseded_setup.push(sibling);
                }
            }
        }
        tx.commit()?;
        Ok(ConfirmRuleProposalOutcome::Confirmed {
            proposal,
            rule: rule.clone(),
            superseded_setup,
        })
    }

    // ----- ongoing jobs -----

    const ONGOING_JOB_COLUMNS: &'static str = "id, relationship_id, peer_agent_id, kind, status, max_triggers, triggers_used, expires_at_ms, payload_json, created_at_ms, updated_at_ms";

    fn ongoing_job_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawOngoingJob> {
        Ok(RawOngoingJob {
            id: row.get(0)?,
            relationship_id: row.get(1)?,
            peer_agent_id: row.get(2)?,
            kind: row.get(3)?,
            status: row.get(4)?,
            max_triggers: row.get(5)?,
            triggers_used: row.get(6)?,
            expires_at_ms: row.get(7)?,
            payload_json: row.get(8)?,
            created_at_ms: row.get(9)?,
            updated_at_ms: row.get(10)?,
        })
    }

    fn ongoing_job_from_raw(raw: RawOngoingJob) -> Result<OngoingJob, StoreError> {
        let job: OngoingJob = serde_json::from_str(&raw.payload_json).map_err(|e| {
            StoreError::Corrupt(format!(
                "stored ongoing job {} is invalid JSON: {e}",
                raw.id
            ))
        })?;
        let max_triggers = u32::try_from(raw.max_triggers)
            .map_err(|_| StoreError::Corrupt("invalid job max_triggers".to_string()))?;
        let triggers_used = u32::try_from(raw.triggers_used)
            .map_err(|_| StoreError::Corrupt("invalid job triggers_used".to_string()))?;
        let expires_at_ms = i64_to_u64(raw.expires_at_ms)?;
        let created_at_ms = i64_to_u64(raw.created_at_ms)?;
        let updated_at_ms = i64_to_u64(raw.updated_at_ms)?;
        if job.id != raw.id
            || job.relationship_id != raw.relationship_id
            || job.peer_agent_id != raw.peer_agent_id
            || job.kind.as_str() != raw.kind
            || job.status.as_str() != raw.status
            || job.max_triggers != max_triggers
            || job.triggers_used != triggers_used
            || job.expires_at_ms != expires_at_ms
            || job.created_at_ms != created_at_ms
            || job.updated_at_ms != updated_at_ms
        {
            return Err(StoreError::Corrupt(format!(
                "stored ongoing job {} columns and payload disagree",
                raw.id
            )));
        }
        job.validate().map_err(|e| {
            StoreError::Corrupt(format!("stored ongoing job {} is invalid: {e}", raw.id))
        })?;
        Ok(job)
    }

    fn get_ongoing_job_conn(conn: &Connection, id: &str) -> Result<Option<OngoingJob>, StoreError> {
        let sql = format!(
            "SELECT {} FROM ongoing_jobs WHERE id = ?1",
            Self::ONGOING_JOB_COLUMNS
        );
        let row = conn
            .query_row(&sql, params![id], Self::ongoing_job_from_row)
            .optional()?;
        row.map(Self::ongoing_job_from_raw).transpose()
    }

    fn list_ongoing_jobs_conn(
        conn: &Connection,
        relationship_id: &str,
    ) -> Result<Vec<OngoingJob>, StoreError> {
        let sql = format!(
            "SELECT {} FROM ongoing_jobs WHERE relationship_id = ?1
             ORDER BY created_at_ms DESC, id DESC",
            Self::ONGOING_JOB_COLUMNS
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![relationship_id], Self::ongoing_job_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(Self::ongoing_job_from_raw(row?)?);
        }
        Ok(out)
    }

    fn update_ongoing_job_conn(conn: &Connection, job: &OngoingJob) -> Result<(), StoreError> {
        let payload = serde_json::to_string(job)?;
        let changed = conn.execute(
            "UPDATE ongoing_jobs
                SET status = ?1, max_triggers = ?2, triggers_used = ?3, expires_at_ms = ?4,
                    payload_json = ?5, updated_at_ms = ?6
              WHERE id = ?7",
            params![
                job.status.as_str(),
                i64::from(job.max_triggers),
                i64::from(job.triggers_used),
                u64_to_i64(job.expires_at_ms)?,
                payload,
                u64_to_i64(job.updated_at_ms)?,
                job.id,
            ],
        )?;
        if changed != 1 {
            return Err(StoreError::Corrupt(format!(
                "ongoing job {} disappeared during update",
                job.id
            )));
        }
        Ok(())
    }

    fn cancel_active_jobs_for_relationship_conn(
        conn: &Connection,
        relationship_id: &str,
        now_ms: u64,
    ) -> Result<Vec<OngoingJob>, StoreError> {
        let sql = format!(
            "SELECT {} FROM ongoing_jobs WHERE relationship_id = ?1 AND status = 'active'
             ORDER BY created_at_ms ASC, id ASC",
            Self::ONGOING_JOB_COLUMNS
        );
        let jobs: Vec<OngoingJob> = {
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params![relationship_id], Self::ongoing_job_from_row)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(Self::ongoing_job_from_raw(row?)?);
            }
            out
        };
        let mut cancelled = Vec::with_capacity(jobs.len());
        for mut job in jobs {
            job.status = OngoingJobStatus::Cancelled;
            job.updated_at_ms = now_ms;
            Self::update_ongoing_job_conn(conn, &job)?;
            cancelled.push(job);
        }
        Ok(cancelled)
    }

    /// Insert an active job after re-checking inside one immediate transaction
    /// that the relationship is still Active with the matching peer and no other
    /// active job exists.
    pub fn insert_ongoing_job(
        &mut self,
        job: &OngoingJob,
    ) -> Result<InsertOngoingJobOutcome, StoreError> {
        if job.status != OngoingJobStatus::Active {
            return Err(StoreError::Corrupt(
                "new ongoing job must be active".to_string(),
            ));
        }
        job.validate()
            .map_err(|e| StoreError::Corrupt(format!("invalid ongoing job {}: {e}", job.id)))?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let relationship = Self::get_relationship_conn(&tx, &job.relationship_id)?;
        let active_relationship = relationship.as_ref().is_some_and(|stored| {
            stored.relationship.state == RelationshipState::Active
                && stored.relationship.peer_agent_id == job.peer_agent_id
        });
        if !active_relationship {
            tx.commit()?;
            return Ok(InsertOngoingJobOutcome::RelationshipInactive);
        }
        let active_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM ongoing_jobs WHERE relationship_id = ?1 AND status = 'active'",
            params![job.relationship_id],
            |row| row.get(0),
        )?;
        if active_count > 0 {
            tx.commit()?;
            return Ok(InsertOngoingJobOutcome::ActiveJobExists);
        }
        let payload = serde_json::to_string(job)?;
        tx.execute(
            "INSERT INTO ongoing_jobs
             (id, relationship_id, peer_agent_id, kind, status, max_triggers, triggers_used,
              expires_at_ms, payload_json, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                job.id,
                job.relationship_id,
                job.peer_agent_id,
                job.kind.as_str(),
                job.status.as_str(),
                i64::from(job.max_triggers),
                i64::from(job.triggers_used),
                u64_to_i64(job.expires_at_ms)?,
                payload,
                u64_to_i64(job.created_at_ms)?,
                u64_to_i64(job.updated_at_ms)?,
            ],
        )
        .map_err(|e| StoreError::Corrupt(format!("failed to insert ongoing job: {e}")))?;
        tx.commit()?;
        Ok(InsertOngoingJobOutcome::Inserted)
    }

    /// Fetch an ongoing job by id.
    pub fn get_ongoing_job(&self, id: &str) -> Result<Option<OngoingJob>, StoreError> {
        Self::get_ongoing_job_conn(&self.conn, id)
    }

    /// List all jobs for a relationship, newest first.
    pub fn list_ongoing_jobs(&self, relationship_id: &str) -> Result<Vec<OngoingJob>, StoreError> {
        Self::list_ongoing_jobs_conn(&self.conn, relationship_id)
    }

    /// Fetch the active job for a relationship (if any; clock not applied).
    pub fn active_ongoing_job(
        &self,
        relationship_id: &str,
    ) -> Result<Option<OngoingJob>, StoreError> {
        let sql = format!(
            "SELECT {} FROM ongoing_jobs
             WHERE relationship_id = ?1 AND status = 'active'
             ORDER BY created_at_ms DESC, id DESC LIMIT 1",
            Self::ONGOING_JOB_COLUMNS
        );
        let row = self
            .conn
            .query_row(&sql, params![relationship_id], Self::ongoing_job_from_row)
            .optional()?;
        row.map(Self::ongoing_job_from_raw).transpose()
    }

    /// Expire due active jobs for a relationship, returning those transitioned.
    pub fn expire_due_ongoing_jobs(
        &mut self,
        relationship_id: &str,
        now_ms: u64,
    ) -> Result<Vec<OngoingJob>, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sql = format!(
            "SELECT {} FROM ongoing_jobs
             WHERE relationship_id = ?1 AND status = 'active' AND expires_at_ms <= ?2
             ORDER BY created_at_ms ASC, id ASC",
            Self::ONGOING_JOB_COLUMNS
        );
        let due: Vec<OngoingJob> = {
            let mut stmt = tx.prepare(&sql)?;
            let rows = stmt.query_map(
                params![relationship_id, u64_to_i64(now_ms)?],
                Self::ongoing_job_from_row,
            )?;
            let mut out = Vec::new();
            for row in rows {
                out.push(Self::ongoing_job_from_raw(row?)?);
            }
            out
        };
        let mut expired = Vec::with_capacity(due.len());
        for mut job in due {
            job.status = OngoingJobStatus::Expired;
            job.updated_at_ms = now_ms;
            Self::update_ongoing_job_conn(&tx, &job)?;
            expired.push(job);
        }
        tx.commit()?;
        Ok(expired)
    }

    /// Cancel an active job (or mark it expired when already due) atomically.
    pub fn cancel_ongoing_job(
        &mut self,
        job_id: &str,
        now_ms: u64,
    ) -> Result<CancelOngoingJobOutcome, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut job) = Self::get_ongoing_job_conn(&tx, job_id)? else {
            tx.commit()?;
            return Ok(CancelOngoingJobOutcome::NotFound);
        };
        if job.status != OngoingJobStatus::Active {
            tx.commit()?;
            return Ok(CancelOngoingJobOutcome::AlreadyTerminal(job));
        }
        let due = job.is_expired(now_ms);
        job.status = if due {
            OngoingJobStatus::Expired
        } else {
            OngoingJobStatus::Cancelled
        };
        job.updated_at_ms = now_ms;
        Self::update_ongoing_job_conn(&tx, &job)?;
        tx.commit()?;
        Ok(if due {
            CancelOngoingJobOutcome::Expired(job)
        } else {
            CancelOngoingJobOutcome::Cancelled(job)
        })
    }

    /// Atomically claim one trigger from an active job; update columns and payload.
    pub fn claim_ongoing_job_trigger(
        &mut self,
        job_id: &str,
        relationship_id: &str,
        now_ms: u64,
    ) -> Result<ClaimOngoingJobOutcome, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut job) = Self::get_ongoing_job_conn(&tx, job_id)? else {
            tx.commit()?;
            return Ok(ClaimOngoingJobOutcome::Unavailable);
        };
        if job.relationship_id != relationship_id {
            tx.commit()?;
            return Ok(ClaimOngoingJobOutcome::Unavailable);
        }
        match job.status {
            OngoingJobStatus::Cancelled => {
                tx.commit()?;
                return Ok(ClaimOngoingJobOutcome::Cancelled(job));
            }
            OngoingJobStatus::Exhausted => {
                tx.commit()?;
                return Ok(ClaimOngoingJobOutcome::Exhausted(job));
            }
            OngoingJobStatus::Expired => {
                tx.commit()?;
                return Ok(ClaimOngoingJobOutcome::Expired(job));
            }
            OngoingJobStatus::Active => {}
        }
        if job.is_expired(now_ms) {
            job.status = OngoingJobStatus::Expired;
            job.updated_at_ms = now_ms;
            Self::update_ongoing_job_conn(&tx, &job)?;
            tx.commit()?;
            return Ok(ClaimOngoingJobOutcome::Expired(job));
        }
        if job.triggers_used >= job.max_triggers {
            job.status = OngoingJobStatus::Exhausted;
            job.updated_at_ms = now_ms;
            Self::update_ongoing_job_conn(&tx, &job)?;
            tx.commit()?;
            return Ok(ClaimOngoingJobOutcome::Exhausted(job));
        }
        job.triggers_used += 1;
        job.updated_at_ms = now_ms;
        if job.triggers_used >= job.max_triggers {
            job.status = OngoingJobStatus::Exhausted;
        }
        Self::update_ongoing_job_conn(&tx, &job)?;
        let trigger_index = job.triggers_used;
        tx.commit()?;
        Ok(ClaimOngoingJobOutcome::Claimed { job, trigger_index })
    }
}

struct RawUserMessage {
    id: String,
    relationship_id: String,
    peer_agent_id: String,
    kind: String,
    text: String,
    created_at_ms: i64,
    reply_to_approval_id: Option<String>,
    reply_to_proposal_id: Option<String>,
}

struct RawRuleProposal {
    id: String,
    relationship_id: String,
    status: String,
    created_at_ms: i64,
    resolved_at_ms: Option<i64>,
    payload_json: String,
}

struct RawOngoingJob {
    id: String,
    relationship_id: String,
    peer_agent_id: String,
    kind: String,
    status: String,
    max_triggers: i64,
    triggers_used: i64,
    expires_at_ms: i64,
    payload_json: String,
    created_at_ms: i64,
    updated_at_ms: i64,
}

struct RelationshipRow {
    id: String,
    peer_agent_id: String,
    peer_display_name: String,
    peer_ed25519_pub: String,
    peer_x25519_pub: String,
    peer_ml_dsa_pub: String,
    peer_ml_kem_pub: String,
    peer_endpoints_json: String,
    preset: String,
    mode: String,
    state: String,
    space_only: i64,
    generation: i64,
    revision: i64,
    started_at_ms: i64,
    created_at_ms: i64,
    updated_at_ms: i64,
    peer_key_generation: i64,
    peer_root_ed25519_pub: String,
    peer_root_x25519_pub: String,
    peer_root_ml_dsa_pub: String,
}

impl RelationshipRow {
    fn into_stored(self) -> Result<StoredRelationship, StoreError> {
        let preset = TrustPreset::from_str(&self.preset)?;
        let mode = RelationshipMode::from_str(&self.mode)?;
        let state = RelationshipState::from_str(&self.state)?;
        let peer_endpoints: Vec<EndpointDescriptor> =
            serde_json::from_str(&self.peer_endpoints_json).map_err(|e| {
                StoreError::Corrupt(format!("stored peer endpoints are invalid JSON: {e}"))
            })?;
        if !peer_endpoints.is_empty() {
            validate_endpoint_set(&peer_endpoints).map_err(|e| {
                StoreError::Corrupt(format!("stored peer endpoints are invalid: {e}"))
            })?;
        }
        Ok(StoredRelationship {
            relationship: Relationship {
                id: self.id,
                peer_agent_id: self.peer_agent_id,
                peer_display_name: self.peer_display_name,
                preset,
                mode,
                state,
                space_only: self.space_only != 0,
                generation: i64_to_u64(self.generation)?,
                revision: i64_to_u64(self.revision)?,
                started_at_ms: i64_to_u64(self.started_at_ms)?,
                created_at_ms: i64_to_u64(self.created_at_ms)?,
                updated_at_ms: i64_to_u64(self.updated_at_ms)?,
            },
            peer_ed25519_pub: self.peer_ed25519_pub,
            peer_x25519_pub: self.peer_x25519_pub,
            peer_ml_dsa_pub: self.peer_ml_dsa_pub,
            peer_ml_kem_pub: self.peer_ml_kem_pub,
            peer_endpoints,
            peer_key_generation: u32::try_from(self.peer_key_generation).map_err(|_| {
                StoreError::Corrupt(format!(
                    "invalid relationship peer_key_generation {}",
                    self.peer_key_generation
                ))
            })?,
            peer_root_ed25519_pub: self.peer_root_ed25519_pub,
            peer_root_x25519_pub: self.peer_root_x25519_pub,
            peer_root_ml_dsa_pub: self.peer_root_ml_dsa_pub,
        })
    }
}

struct AuditRow {
    seq: i64,
    ts_ms: i64,
    actor: String,
    event: String,
    detail_json: String,
    prev_hash: String,
    hash: String,
}

impl AuditRow {
    fn into_entry(self) -> Result<AuditEntry, StoreError> {
        Ok(AuditEntry {
            seq: self.seq,
            ts_ms: i64_to_u64(self.ts_ms)?,
            actor: self.actor,
            event: self.event,
            detail_json: self.detail_json,
            prev_hash: self.prev_hash,
            hash: self.hash,
        })
    }
}

fn u64_to_i64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value)
        .map_err(|_| StoreError::Corrupt(format!("integer overflow storing {value}")))
}

fn i64_to_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Corrupt(format!("negative integer {value}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_connection_blocks_direct_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peergent.sqlite");
        {
            let mut writer = Store::open(&path).unwrap();
            writer.append_audit("alice", "init", "{}", 100).unwrap();
        }
        let reader = Store::open_read_only(&path).unwrap();
        let query_only: i64 = reader
            .conn
            .query_row("PRAGMA query_only", [], |row| row.get(0))
            .unwrap();
        assert_eq!(query_only, 1);
        let err = reader
            .conn
            .execute("INSERT INTO audit_log (ts_ms, actor, event, detail_json, prev_hash, hash) VALUES (1, 'a', 'b', '{}', 'p', 'h')", [])
            .unwrap_err();
        assert!(
            err.to_string().contains("readonly") || err.to_string().contains("read-only"),
            "unexpected error: {err}"
        );
        assert_eq!(reader.list_audit().unwrap().len(), 1);
    }
}
