use thiserror::Error;

/// Errors produced by peergent-core.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoreError {
    #[error("invalid capability: {0}")]
    InvalidCapability(String),
    #[error("invalid relationship state transition: {from} -> {to}")]
    InvalidTransition { from: String, to: String },
    #[error("invalid envelope: {0}")]
    InvalidEnvelope(String),
    #[error("invalid relationship state: {0}")]
    InvalidState(String),
    #[error("invalid relationship mode: {0}")]
    InvalidMode(String),
    #[error("verdict error: {0}")]
    Verdict(String),
    #[error("rewrite rejected: {0}")]
    Rewrite(String),
    #[error("precheck blocked: {0}")]
    Precheck(String),
    #[error("rate limit exceeded: {0}")]
    RateLimited(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}
