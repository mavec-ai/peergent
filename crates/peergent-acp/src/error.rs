//! Error types for the ACP runtime.

use std::time::Duration;

use thiserror::Error;

/// Errors from configuring an ACP agent specification (presets or command line).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AcpConfigError {
    /// Unknown preset name (valid presets: opencode, claude, codex, gemini).
    #[error(
        "unknown ACP agent preset '{0}' (valid presets: opencode, claude, codex, gemini; or use a custom command)"
    )]
    UnknownPreset(String),
    /// The command line was empty or had no executable.
    #[error("ACP command must not be empty")]
    EmptyCommand,
    /// Shell-word parsing of the custom command line failed.
    #[error("invalid ACP command line: {0}")]
    InvalidCommandLine(String),
}

/// Errors from an ACP runtime invocation.
///
/// Every harness-controlled string in these variants is sanitized and truncated
/// before construction so it is safe to show in a terminal or write to the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AcpError {
    /// The request or prompt failed local validation.
    #[error("invalid ACP request: {0}")]
    InvalidRequest(String),
    /// The agent process could not be spawned.
    #[error("failed to start ACP agent `{command}`: {message}")]
    Spawn { command: String, message: String },
    /// The ephemeral workspace could not be created.
    #[error("failed to prepare ACP workspace: {0}")]
    Workspace(String),
    /// The overall run timed out and the agent was terminated.
    #[error("ACP agent timed out after {0:?}")]
    Timeout(Duration),
    /// The agent asked the client to authenticate first.
    #[error("ACP agent requires authentication; log in with the harness CLI first ({0})")]
    AuthRequired(String),
    /// The agent answered `initialize` with a protocol version other than 1.
    #[error("ACP agent does not support protocol version 1 (reported version {0})")]
    UnsupportedProtocolVersion(u16),
    /// The prompt turn ended with a stop reason other than end_turn/refusal.
    #[error("ACP agent stopped with reason `{0}`")]
    UnexpectedStop(String),
    /// The agent's streamed draft exceeded the output character limit.
    #[error("ACP agent output exceeded the {limit}-character limit")]
    OutputTooLarge { limit: usize },
    /// A single newline-delimited ACP message exceeded the frame byte limit.
    #[error("ACP agent sent a message larger than the {limit}-byte limit")]
    OversizedFrame { limit: usize },
    /// The agent's total stdout exceeded the per-run stream byte limit.
    #[error("ACP agent sent more than the {limit}-byte output limit for one run")]
    StreamTooLarge { limit: usize },
    /// The agent process exited before completing the prompt turn.
    #[error("ACP agent exited before completing the turn ({status}){stderr_detail}")]
    ProcessExited {
        status: String,
        stderr_detail: String,
    },
    /// A protocol/JSON-RPC error from a live agent or connection.
    #[error("ACP protocol error: {0}")]
    Protocol(String),
    /// The requested harness is not supported by the strict sandboxed runtime.
    #[error("unsupported ACP harness: {0}")]
    UnsupportedHarness(String),
    /// No usable strict OS sandbox backend is available on this host.
    #[error("ACP OS sandbox unavailable: {0}")]
    SandboxUnavailable(String),
    /// Minimal OpenCode credential/config staging failed closed.
    #[error("OpenCode auth staging failed: {0}")]
    AuthStaging(String),
    /// Per-run egress proxy startup/configuration failed.
    #[error("egress proxy failed: {0}")]
    EgressProxy(String),
    /// Sandbox launch preparation or spawn failed.
    #[error("sandboxed ACP launch failed: {0}")]
    SandboxLaunch(String),
}

impl AcpError {
    /// Closed audit/log-safe code (never includes stderr, prompts, or peer text).
    pub const fn code(&self) -> &'static str {
        match self {
            AcpError::InvalidRequest(_) => "invalid_request",
            AcpError::Spawn { .. } => "spawn",
            AcpError::Workspace(_) => "workspace",
            AcpError::Timeout(_) => "timeout",
            AcpError::AuthRequired(_) => "auth_required",
            AcpError::UnsupportedProtocolVersion(_) => "protocol_version",
            AcpError::UnexpectedStop(_) => "unexpected_stop",
            AcpError::OutputTooLarge { .. } => "output_too_large",
            AcpError::OversizedFrame { .. } => "oversized_frame",
            AcpError::StreamTooLarge { .. } => "stream_too_large",
            AcpError::ProcessExited { .. } => "process_exited",
            AcpError::Protocol(_) => "protocol",
            AcpError::UnsupportedHarness(_) => "unsupported_harness",
            AcpError::SandboxUnavailable(_) => "sandbox_unavailable",
            AcpError::AuthStaging(_) => "auth_staging",
            AcpError::EgressProxy(_) => "egress_proxy",
            AcpError::SandboxLaunch(_) => "sandbox_launch",
        }
    }
}
