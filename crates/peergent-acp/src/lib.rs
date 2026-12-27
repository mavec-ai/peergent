#![forbid(unsafe_code)]
//! ACP (Agent Client Protocol) runtime adapter for Peergent.
//!
//! Spawns an external ACP v1 agent (OpenCode, Claude Code, Codex, Gemini, or a custom
//! command) in an isolated ephemeral workspace and turns one prompt into a text-only
//! draft. The harness never receives `PEERGENT_*` environment variables, is never
//! granted filesystem/terminal client capabilities, and every permission request is
//! denied. The returned draft is only a proposal; callers must still run it through
//! their mediated review/approval pipeline.
//!
//! Process-group signalling is Unix-only (macOS/Linux); on other platforms only the
//! direct child is terminated. Kernel-level sandboxing is a separate roadmap item.

mod collector;
mod config;
mod error;
mod prompt;
mod runtime;
mod types;
mod workspace;

pub use collector::{MAX_ACP_OUTPUT_CHARS, MAX_ACP_PERMISSION_EVENTS, MAX_ACP_TOOL_CALL_IDS};
pub use config::{
    ACP_PRESETS, AcpAgentSpec, AcpRuntime, DEFAULT_ACP_TIMEOUT, MAX_ACP_TIMEOUT_SECS,
};
pub use error::{AcpConfigError, AcpError};
pub use prompt::{
    AcpDraftRequest, MAX_ACP_CONTEXT_CHARS, MAX_ACP_PEER_MESSAGE_CHARS, MAX_ACP_PROMPT_CHARS,
    MAX_ACP_TASK_CHARS, NO_REPLY_SENTINEL, build_prompt, sanitize_text, truncate_for_budget,
};
pub use runtime::{MAX_ACP_FRAME_BYTES, MAX_ACP_STDERR_BYTES, MAX_ACP_STREAM_BYTES};
pub use types::{
    AcpAgentInfo, AcpDraftText, AcpOutput, AcpPermissionDenial, AcpRunReport, AcpStopReason,
    PermissionDecision,
};
