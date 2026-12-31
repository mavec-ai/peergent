use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// Maximum reviewer-provided triage reason length accepted by the parser.
/// The daemon discards the reason and never persists, audits, logs, or
/// returns it over MCP.
pub const MAX_TRIAGE_REASON_CHARS: usize = 512;

/// The reviewer's tightening-only triage decision. There is intentionally no
/// `allow` variant: a model can never authorize a send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictDecision {
    Deny,
    Ask,
}

/// Strict schema returned by the reviewer triage model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewerVerdict {
    pub decision: VerdictDecision,
    #[serde(default)]
    pub reason: String,
}

impl ReviewerVerdict {
    /// Parse a triage verdict from model output. Accepts raw JSON or a single
    /// fenced ```json block. Unknown fields, `allow`, and unknown decisions are
    /// rejected. The optional reason is bounded and never stored by callers.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        let mut body = raw.trim();
        if let Some(rest) = body.strip_prefix("```") {
            let Some(newline) = rest.find('\n') else {
                return Err(CoreError::Verdict(
                    "unterminated code fence in reviewer verdict".to_string(),
                ));
            };
            let inner = rest[newline + 1..].trim_end();
            let Some(stripped) = inner.strip_suffix("```") else {
                return Err(CoreError::Verdict(
                    "unterminated code fence in reviewer verdict".to_string(),
                ));
            };
            body = stripped.trim();
        }
        if body.is_empty() {
            return Err(CoreError::Verdict("empty reviewer verdict".to_string()));
        }
        let verdict = serde_json::from_str::<ReviewerVerdict>(body)
            .map_err(|e| CoreError::Verdict(format!("invalid reviewer verdict JSON: {e}")))?;
        if verdict.reason.chars().count() > MAX_TRIAGE_REASON_CHARS {
            return Err(CoreError::Verdict(
                "reviewer verdict reason is too long".to_string(),
            ));
        }
        Ok(verdict)
    }
}
