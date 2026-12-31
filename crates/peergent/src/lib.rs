#![forbid(unsafe_code)]
//! Peergent daemon library: pairing, structural outbound authorization
//! (local exact send / human approval hold / tightening triage), approvals,
//! inbound verification, rules, audit, and persistence wiring.

pub mod acp;
mod agent;
pub mod broker;
pub mod chat;
pub mod daemon;
pub mod enrollment;
pub mod error;
pub mod identity;
pub mod identity_lock;
pub mod jobs;
pub mod pairing;
pub mod postbox;
pub mod rule_ux;
pub mod util;
pub mod wire;

pub use acp::AcpAsk;
pub use agent::{AgentConnectorStatus, AgentHandle, AgentTemplate};
pub use broker::{
    AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW, AUTO_DRAFT_MAX_PER_WINDOW, AUTO_DRAFT_TASK,
    AUTO_DRAFT_WINDOW_MS, BrokerDraft, BrokerDraftOutcome, BrokerOptions,
    MAX_BROKER_PEER_MESSAGE_CHARS, MAX_BROKER_TASK_CHARS, MAX_FREEBUSY_SLOTS, MAX_FREEBUSY_SPAN_MS,
    StubFreeBusyProvider,
};
pub use daemon::connector_impl::{
    ConnectorDiagnostics, ConnectorGrantPreviewView, ConnectorGrantView,
};
pub use daemon::quick_reply_impl::{OutboundPolicyDetail, QuickReplyPolicyStatus};
pub use daemon::{
    APPROVAL_CLAIM_LEASE_MS, ConnectorPresence, ConnectorRuntime, Daemon, DaemonOptions,
    InboundMessage, ResolveOutcome, RuleExpiry, SubmitOutcome, TransportOptions,
    approval_message_id, relationship_key_state, verify_inbound_envelope,
};
pub use enrollment::{
    DeviceEnrollPrompt, DeviceEnrollmentOutcome, DeviceJoinHost, DeviceJoinOptions,
    DeviceJoinOutcome, DeviceJoinPrompt,
};
pub use error::DaemonError;
pub use identity::{IdentityRotationOutcome, write_backup_file_new};
pub use identity_lock::IDENTITY_LOCK_WAIT;
pub use pairing::{PairingHost, PairingPeerSummary, PairingPrompt, RelationshipReplacement};
pub use peergent_acp::{
    ACP_PRESETS, AcpAgentSpec, AcpConfigError, AcpError, AcpRuntime, ContainmentDiagnostics,
    CredentialStoreInfo, DEFAULT_ACP_TIMEOUT, DEFAULT_AUTH_PROVIDER, DEFAULT_CPU_PERCENT,
    DEFAULT_FILE_MIB, DEFAULT_MEMORY_MIB, DEFAULT_OPENCODE_HOST, DEFAULT_TASKS_MAX,
    DEFAULT_TMP_MIB, DEFAULT_WORKSPACE_MIB, EgressEvent, EgressOutcome, EgressReport,
    MAX_ACP_TIMEOUT_SECS, MAX_CPU_PERCENT, MAX_MEMORY_MIB, MAX_TASKS_MAX, MAX_WORKSPACE_MIB,
    MIN_CPU_PERCENT, MIN_MEMORY_MIB, MIN_TASKS_MAX, MIN_WORKSPACE_MIB, RUNTIME_MAX_MARGIN_SECS,
    ResourceLimits, SandboxDiagnostics, SandboxError, SandboxSeedFile, ScopeHandle, StagedAuthInfo,
    diagnose_sandbox, diagnose_sandbox_with_limits, inspect_credential_store,
    parse_auth_providers_env, probe_opencode_binary, resolve_allowed_hosts_env, run_sandbox_relay,
    validate_model_for_providers, validate_model_string,
};
pub use peergent_core::{
    ApprovalDecision, DeterministicInboundDetector, EndpointDescriptor, InboundAssessment,
    InboundDetector, InboundFlag, PROTOCOL_VERSION, RelationshipMode, UserMessage, UserMessageKind,
    derive_data_classes,
};
pub use peergent_postbox::{
    DepositResult, POSTBOX_CLOCK_SKEW_MS, POSTBOX_MAX_ACK_DEPOSIT_IDS, POSTBOX_MAX_FETCH_RECORDS,
    POSTBOX_MAX_FETCH_ROUTING_IDS, POSTBOX_MAX_PLAINTEXT_BYTES, POSTBOX_MAX_REQUEST_FRAME_BYTES,
    POSTBOX_MAX_RESPONSE_FRAME_BYTES, POSTBOX_MAX_TTL_MS, POSTBOX_PROTOCOL_VERSION,
    POSTBOX_ROUTING_EPOCH_MS, PostboxApi, PostboxClientConfig, PostboxEndpoint, PostboxError,
    PostboxErrorCode, PostboxOpenError, PostboxPlaintext, PostboxQueue, PostboxRecord,
    PostboxRequest, PostboxResponse, PostboxServer, PostboxServerConfig, TcpPostboxClient,
    open_record, record_hash, routing_window, seal_envelope,
};
pub use peergent_store::{
    ApprovalQuickReplyProvenance, AuditEntry, DeviceStatus, MessageDirection, PostboxOutboxCounts,
    QuickReplyRevokeResult, RelationshipFlagLatch, StoredDevice, StoredEnvelope, StoredIdentity,
    StoredMessage, StoredRelationship,
};
pub use peergent_transport::{
    AuthenticatedPeer, Connection, IrohConfig, IrohRelayMode, IrohTransport, TransportError,
    TransportKind, TransportListener,
};
pub use postbox::{
    PostboxDrainReport, PostboxFetchReport, PostboxPollReport, is_postbox_queueable_delivery_error,
    postbox_backoff_ms,
};
pub use rule_ux::{SetupOptionView, SetupOptionsView};
pub use util::{
    is_wildcard_addr, resolve_advertised_addr, validate_reachable_addr, write_private_file_atomic,
};
