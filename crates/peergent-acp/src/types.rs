//! Result types returned by the ACP runtime.

use peergent_sandbox::EgressReport;

use crate::error::AcpError;

/// The agent's proposed draft text, or a deliberate no-reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcpDraftText {
    /// A text-only reply proposed by the agent.
    Reply(String),
    /// The agent refused, produced no text, or replied with the no-reply sentinel.
    NoReply,
}

/// Terminal stop reason of a successful prompt turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcpStopReason {
    /// The agent finished its turn normally (`end_turn`).
    EndTurn,
    /// The agent refused to continue (`refusal`), mapped to [`AcpDraftText::NoReply`].
    Refusal,
}

impl AcpStopReason {
    /// Stable lowercase name used in logs and docs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EndTurn => "end_turn",
            Self::Refusal => "refusal",
        }
    }
}

/// Identity the agent reported during `initialize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpAgentInfo {
    /// Agent programmatic name (sanitized/truncated).
    pub name: String,
    /// Optional human-readable title (sanitized/truncated).
    pub title: Option<String>,
    /// Agent version (sanitized/truncated).
    pub version: String,
}

/// How the client answered a `session/request_permission`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionDecision {
    /// Selected an option of kind `reject_always`.
    RejectedAlways,
    /// Selected an option of kind `reject_once`.
    RejectedOnce,
    /// No reject option was offered; answered `cancelled`.
    Cancelled,
}

impl PermissionDecision {
    /// Stable wire-ish name used in audit details.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RejectedAlways => "rejected_always",
            Self::RejectedOnce => "rejected_once",
            Self::Cancelled => "cancelled",
        }
    }
}

/// A denied permission request recorded for audit (bounded list, sanitized).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpPermissionDenial {
    /// Tool title from the request or cached tool-call update (sanitized, ≤ 120 chars).
    pub title: Option<String>,
    /// Tool kind name (e.g. `execute`, `edit`) when reported.
    pub kind: Option<String>,
    /// Which denial the client answered with.
    pub decision: PermissionDecision,
}

/// Successful prompt-turn output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpOutput {
    /// Proposed draft or no-reply.
    pub draft: AcpDraftText,
    /// Terminal stop reason.
    pub stop_reason: AcpStopReason,
    /// Agent identity from `initialize`, when reported.
    pub agent_info: Option<AcpAgentInfo>,
}

/// Result of one ACP runtime invocation: outcome plus telemetry (also on failure).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpRunReport {
    /// Agent label (`opencode`, `claude`, `codex`, `gemini`, or `custom`).
    pub agent: String,
    /// Run outcome.
    pub outcome: Result<AcpOutput, AcpError>,
    /// Distinct tool calls observed in `session/update` notifications.
    pub tool_calls: u32,
    /// Bounded list of denied permission requests (up to 64).
    pub permission_denials: Vec<AcpPermissionDenial>,
    /// Total number of denied permission requests (may exceed the recorded list).
    pub permission_denied_count: u32,
    /// Closed sandbox backend label (`"bubblewrap"` in production, `"none"`
    /// for test-support unsandboxed mock runs or failures before sandbox selection).
    pub backend: String,
    /// Bounded egress proxy telemetry for this run.
    pub egress: EgressReport,
}
