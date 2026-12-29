use thiserror::Error;

/// Errors produced by peergent-llm. Any error during review or brokering must
/// cause the daemon to hold the draft for human approval (fail closed).
#[derive(Debug, Error)]
pub enum LlmError {
    #[error("invalid endpoint: {0}")]
    InvalidEndpoint(String),
    #[error("http error {status}: {body}")]
    Http { status: u16, body: String },
    #[error("transport error: {0}")]
    Transport(String),
    #[error("request timed out")]
    Timeout,
    #[error("unexpected response: {0}")]
    UnexpectedResponse(String),
    #[error("invalid JSON from model: {0}")]
    InvalidJson(String),
    #[error("invalid reviewer verdict: {0}")]
    InvalidVerdict(String),
    #[error("invalid broker action: {0}")]
    InvalidAction(String),
    #[error("tool denied: {0}")]
    ToolDenied(String),
    #[error("model returned no draft")]
    NoDraft,
    #[error("broker step limit reached ({0})")]
    StepLimit(usize),
    #[error("model error: {0}")]
    Model(String),
}

impl LlmError {
    /// Closed audit/log-safe code for this error. Raw provider response bodies,
    /// model text and transport strings must never be persisted in audit.
    pub const fn code(&self) -> &'static str {
        match self {
            LlmError::InvalidEndpoint(_) => "invalid_endpoint",
            LlmError::Http { .. } => "http_error",
            LlmError::Transport(_) => "transport",
            LlmError::Timeout => "timeout",
            LlmError::UnexpectedResponse(_) => "unexpected_response",
            LlmError::InvalidJson(_) => "invalid_json",
            LlmError::InvalidVerdict(_) => "invalid_verdict",
            LlmError::InvalidAction(_) => "invalid_action",
            LlmError::ToolDenied(_) => "tool_denied",
            LlmError::NoDraft => "no_draft",
            LlmError::StepLimit(_) => "step_limit",
            LlmError::Model(_) => "model_error",
        }
    }
}
