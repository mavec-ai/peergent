#![forbid(unsafe_code)]
//! ACP (Agent Client Protocol) runtime adapter for Peergent.
//!
//! Production Phase 1 supports only the `opencode` preset (`opencode acp`), run
//! inside the strict Linux bubblewrap/seccomp sandbox with staged credentials and
//! a per-run egress CONNECT proxy. The harness never inherits the parent
//! environment, is never granted filesystem/terminal client capabilities, and
//! every permission request is denied. The returned draft is only a proposal;
//! callers must still run it through their mediated review/approval pipeline.
//!
//! Process-group signalling is Unix-only (macOS/Linux). Production runs fail
//! closed on non-Linux platforms; the non-default `test-support` feature exposes
//! a mock-only unsandboxed path for protocol/pipeline tests.

mod collector;
mod config;
mod error;
mod prompt;
mod runtime;
mod staging;
mod types;
mod workspace;

pub use collector::{MAX_ACP_OUTPUT_CHARS, MAX_ACP_PERMISSION_EVENTS, MAX_ACP_TOOL_CALL_IDS};
pub use config::{
    ACP_PRESETS, AcpAgentSpec, AcpRuntime, DEFAULT_ACP_TIMEOUT, MAX_ACP_TIMEOUT_SECS,
};
pub use error::{AcpConfigError, AcpError};
pub use peergent_sandbox::{
    ContainmentDiagnostics, DEFAULT_CPU_PERCENT, DEFAULT_FILE_MIB, DEFAULT_MEMORY_MIB,
    DEFAULT_TASKS_MAX, DEFAULT_TMP_MIB, DEFAULT_WORKSPACE_MIB, EgressEvent, EgressOutcome,
    EgressReport, MAX_CPU_PERCENT, MAX_MEMORY_MIB, MAX_TASKS_MAX, MAX_WORKSPACE_MIB,
    MIN_CPU_PERCENT, MIN_MEMORY_MIB, MIN_TASKS_MAX, MIN_WORKSPACE_MIB, RUNTIME_MAX_MARGIN_SECS,
    ResourceLimits, SandboxDiagnostics, SandboxError, SandboxSeedFile, ScopeHandle,
    diagnose as diagnose_sandbox, diagnose_with_limits as diagnose_sandbox_with_limits,
    run_relay_with_file_limit as run_sandbox_relay,
};
pub use prompt::{
    AcpDraftRequest, MAX_ACP_CONTEXT_CHARS, MAX_ACP_PEER_MESSAGE_CHARS, MAX_ACP_PROMPT_CHARS,
    MAX_ACP_TASK_CHARS, NO_REPLY_SENTINEL, build_prompt, sanitize_text, truncate_for_budget,
};
pub use runtime::{MAX_ACP_FRAME_BYTES, MAX_ACP_STDERR_BYTES, MAX_ACP_STREAM_BYTES};
pub use staging::{
    CredentialStoreInfo, DEFAULT_AUTH_PROVIDER, DEFAULT_OPENCODE_HOST, StagedAuthInfo,
    inspect_credential_store, parse_auth_providers_env, probe_opencode_binary,
    resolve_allowed_hosts_env, validate_model_for_providers, validate_model_string,
};
pub use types::{
    AcpAgentInfo, AcpDraftText, AcpOutput, AcpPermissionDenial, AcpRunReport, AcpStopReason,
    PermissionDecision,
};
