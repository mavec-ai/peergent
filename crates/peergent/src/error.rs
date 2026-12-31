use peergent_core::{
    CitationError, ConnectorValidationError, CoreError, JobValidationError,
    QuickReplyValidationError, RuleAuthoringError, RuleValidationError,
};
use peergent_crypto::CryptoError;
use peergent_llm::LlmError;
use peergent_postbox::PostboxError;
use peergent_store::{QuickReplyBlock, StoreError};
use peergent_transport::TransportError;
use thiserror::Error;

/// Errors produced by the peergent daemon.
#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("transport error: {0}")]
    Transport(TransportError),
    #[error("llm error: {0}")]
    Llm(#[from] LlmError),
    #[error("broker error: {0}")]
    Broker(String),
    #[error("acp error: {0}")]
    Acp(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("already initialized: {0}")]
    AlreadyInitialized(String),
    #[error("not initialized: {0}")]
    NotInitialized(String),
    #[error("identity mismatch between keystore and store")]
    IdentityMismatch,
    #[error("identity keystore is locked by another process")]
    IdentityBusy,
    #[error("device enrollment is unavailable, expired, or already completed")]
    DeviceEnrollmentUnavailable,
    #[error("device enrollment expired")]
    DeviceEnrollmentExpired,
    #[error("device enrollment rejected: {0}")]
    DeviceEnrollmentRejected(String),
    #[error("device not found: {0}")]
    DeviceNotFound(String),
    #[error("device cannot be revoked: {0}")]
    DeviceNotRevocable(String),
    #[error("relationship not found: {0}")]
    RelationshipNotFound(String),
    #[error("relationship is not active")]
    RelationshipNotActive,
    #[error("relationship uses legacy protocol v2; re-pair both sides to upgrade to protocol v3")]
    LegacyRelationship,
    #[error("invite is unavailable, expired, or already consumed")]
    InviteUnavailable,
    #[error("invite expired")]
    InviteExpired,
    #[error("SAS was rejected")]
    SasRejected,
    #[error("peer rejected pairing: {0}")]
    PeerRejected(String),
    #[error("approval not found: {0}")]
    ApprovalNotFound(String),
    #[error("approval already resolved: {0}")]
    ApprovalAlreadyResolved(String),
    #[error("approval claim was lost to another resolver: {0}")]
    ApprovalClaimLost(String),
    #[error("approval integrity check failed: {0}")]
    DraftIntegrity(String),
    #[error("peer has no transport endpoint")]
    MissingPeerAddress,
    #[error("peer endpoint requires iroh, but iroh transport is disabled in this daemon")]
    TransportDisabled,
    #[error("postbox is not configured")]
    PostboxNotConfigured,
    #[error("postbox error: {0}")]
    Postbox(#[from] PostboxError),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("timed out")]
    Timeout,
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("rule authoring error: {0}")]
    RuleAuthoring(#[from] RuleAuthoringError),
    #[error("rule validation error: {0}")]
    RuleValidation(#[from] RuleValidationError),
    #[error("rule proposal not found: {0}")]
    RuleProposalNotFound(String),
    #[error("rule proposal is already resolved: {0}")]
    RuleProposalAlreadyResolved(String),
    #[error("rule proposal hash mismatch: expected {expected}, actual {actual}")]
    RuleProposalHashMismatch { expected: String, actual: String },
    #[error("rule confirmation citation rejected: {0}")]
    RuleConfirmationCitation(CitationError),
    #[error("approval citation rejected: {0}")]
    ApprovalCitation(CitationError),
    #[error("standing-rule suggestion not found: {0}")]
    SuggestionNotFound(String),
    #[error("ongoing job not found: {0}")]
    OngoingJobNotFound(String),
    #[error("an active ongoing job already exists for relationship: {0}")]
    ActiveOngoingJobExists(String),
    #[error("ongoing job validation error: {0}")]
    JobValidation(#[from] JobValidationError),
    #[error("quick reply validation error: {0}")]
    QuickReplyValidation(#[from] QuickReplyValidationError),
    #[error("quick reply not found: {0}")]
    QuickReplyNotFound(String),
    #[error("quick reply limit reached: {0}")]
    QuickReplyLimit(&'static str),
    #[error("quick reply preview is stale; refresh and confirm again")]
    QuickReplyStale,
    #[error("flagged-inbound latch changed; review the current flagged message and retry")]
    FlagLatchChanged,
    #[error("quick reply is blocked: {0:?}")]
    QuickReplyBlocked(QuickReplyBlock),
    #[error("connector validation error: {0}")]
    ConnectorValidation(#[from] ConnectorValidationError),
    #[error("connector grant not found: {0}")]
    ConnectorGrantNotFound(String),
    #[error("connector grant changed; refresh the preview and confirm again")]
    ConnectorGrantStale,
    #[error("connector account not found")]
    ConnectorAccountNotFound,
    #[error("connector catalog is {0}")]
    ConnectorCatalog(&'static str),
    #[error("relationship does not grant calendar.freebusy.read")]
    ConnectorCapabilityNotGranted,
    #[error("connector grant limit reached: {0}")]
    ConnectorGrantLimit(&'static str),
    #[error("connector vault is not configured")]
    ConnectorVaultMissing,
    #[error("connector is unavailable: {0}")]
    ConnectorUnavailable(&'static str),
    #[error("connector grant rollback failed")]
    ConnectorRollbackFailed,
    #[error("daemon lock poisoned")]
    LockPoisoned,
}

impl From<TransportError> for DaemonError {
    fn from(err: TransportError) -> Self {
        match err {
            TransportError::InvalidAddress(message) => DaemonError::InvalidRequest(message),
            other => DaemonError::Transport(other),
        }
    }
}
