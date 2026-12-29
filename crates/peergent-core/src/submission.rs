//! Pure submission policy shared by the daemon and the evaluation harness.
//!
//! The functions here reproduce the daemon's outbound decision order exactly:
//! precheck → direct-mode rules → reviewer-configured check → verdict
//! validation → deterministic flagged-inbound override → send/hold/deny.
//! They are I/O-free so both runtime submissions and offline evaluation use
//! one source of truth.

use serde::{Deserialize, Serialize};

use crate::{
    approval::Draft,
    capability::Capability,
    envelope::Part,
    filter::{PrecheckConfig, contains_link, precheck_parts},
    inbound::InboundFlag,
    relationship::RelationshipMode,
    rule::Rule,
    verdict::{DraftContext, ReviewerVerdict, VerdictDecision, validate_verdict},
};

/// Origin of a submitted draft, used for audit attribution and the Direct-mode
/// guarantee that automatic broker drafts can never bypass review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftOrigin {
    Human,
    BrokerAsk,
    BrokerAuto,
    AcpAsk,
}

impl DraftOrigin {
    /// Stable wire/audit label.
    pub const fn as_str(self) -> &'static str {
        match self {
            DraftOrigin::Human => "human",
            DraftOrigin::BrokerAsk => "broker_ask",
            DraftOrigin::BrokerAuto => "broker_auto",
            DraftOrigin::AcpAsk => "acp_ask",
        }
    }
}

/// Derive canonical draft data classes from its parts.
///
/// Starts with `message`; adds `file` when any `Part::File` is present and
/// `link` when any text part contains an `http(s)` URL; the result is sorted
/// and deduplicated (e.g. `["file", "link", "message"]`).
pub fn derive_data_classes(parts: &[Part]) -> Vec<String> {
    let mut classes = vec!["message".to_string()];
    if parts.iter().any(|part| matches!(part, Part::File { .. })) {
        classes.push("file".to_string());
    }
    if parts.iter().filter_map(Part::text).any(contains_link) {
        classes.push("link".to_string());
    }
    classes.sort();
    classes.dedup();
    classes
}

/// Why a draft was held for human approval. The `as_str` values are stable
/// audit/UI codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldTrigger {
    FlaggedInbound,
    NoReviewer,
    ReviewerError,
    ReviewerDowngraded,
    ReviewerRedactions,
    ReviewerAsk,
}

impl HoldTrigger {
    /// Stable snake_case hold-trigger code.
    pub const fn as_str(self) -> &'static str {
        match self {
            HoldTrigger::FlaggedInbound => "flagged_inbound",
            HoldTrigger::NoReviewer => "no_reviewer",
            HoldTrigger::ReviewerError => "reviewer_error",
            HoldTrigger::ReviewerDowngraded => "reviewer_downgraded",
            HoldTrigger::ReviewerRedactions => "reviewer_redactions",
            HoldTrigger::ReviewerAsk => "reviewer_ask",
        }
    }
}

/// Why a draft was denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyKind {
    Precheck,
    DirectBrokerAuto,
    ReviewerDeny,
}

impl DenyKind {
    /// Stable snake_case deny-kind code.
    pub const fn as_str(self) -> &'static str {
        match self {
            DenyKind::Precheck => "precheck",
            DenyKind::DirectBrokerAuto => "direct_broker_auto",
            DenyKind::ReviewerDeny => "reviewer_deny",
        }
    }
}

/// How a draft was authorized to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendTrigger {
    Direct,
    ReviewerAllow,
}

impl SendTrigger {
    /// Stable snake_case send-trigger code.
    pub const fn as_str(self) -> &'static str {
        match self {
            SendTrigger::Direct => "direct",
            SendTrigger::ReviewerAllow => "reviewer_allow",
        }
    }
}

/// Result of the deterministic submission policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmissionDecision {
    SendDirect {
        origin: DraftOrigin,
    },
    SendReviewed {
        cited_rule_ids: Vec<String>,
        accepted_says_nothing: bool,
    },
    Hold {
        trigger: HoldTrigger,
        reason: String,
    },
    Deny {
        kind: DenyKind,
        reason: String,
        violations: Vec<String>,
    },
}

/// Everything the policy needs about one draft submission.
#[derive(Debug, Clone, Copy)]
pub struct SubmissionInput<'a> {
    pub mode: RelationshipMode,
    pub has_chat_send: bool,
    pub origin: DraftOrigin,
    pub parts: &'a [Part],
    pub rules: &'a [Rule],
    pub inbound_flags: &'a [InboundFlag],
    pub now_ms: u64,
    pub reviewer_configured: bool,
}

/// Outcome of the pre-review phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreReview {
    Decided(SubmissionDecision),
    NeedsReview,
}

/// Outcome of the reviewer step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewOutcome {
    Verdict(ReviewerVerdict),
    /// Full hold reason, e.g. `Reviewer failed; held for safety: <err>`.
    Failed {
        reason: String,
    },
}

impl ReviewOutcome {
    /// Build the standard reviewer-call failure hold reason.
    pub fn failed(err: impl std::fmt::Display) -> Self {
        Self::Failed {
            reason: format!("Reviewer failed; held for safety: {err}"),
        }
    }

    /// Build the spawn/join failure hold reason used when the blocking task fails.
    pub fn task_failed(err: impl std::fmt::Display) -> Self {
        Self::Failed {
            reason: format!("Reviewer task failed; held for safety: {err}"),
        }
    }
}

/// Errors returned by the pure submission policy (mapped by the daemon).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SubmissionPolicyError {
    /// Direct mode was requested for a relationship without `chat.send`.
    #[error("relationship does not allow chat.send")]
    MissingChatSend,
}

/// Pre-review phase: deterministic checks that need no model call.
pub fn evaluate_pre_review(
    input: &SubmissionInput<'_>,
) -> Result<PreReview, SubmissionPolicyError> {
    let precheck = precheck_parts(input.parts, &PrecheckConfig::default());
    if !precheck.is_ok() {
        return Ok(PreReview::Decided(SubmissionDecision::Deny {
            kind: DenyKind::Precheck,
            reason: precheck.violations.join("; "),
            violations: precheck.violations,
        }));
    }

    if input.mode == RelationshipMode::Direct {
        if input.origin == DraftOrigin::BrokerAuto {
            return Ok(PreReview::Decided(SubmissionDecision::Deny {
                kind: DenyKind::DirectBrokerAuto,
                reason: "automatic broker drafts are not sent in direct mode".to_string(),
                violations: Vec::new(),
            }));
        }
        if !input.has_chat_send {
            return Err(SubmissionPolicyError::MissingChatSend);
        }
        if !input.inbound_flags.is_empty() {
            return Ok(PreReview::Decided(SubmissionDecision::Hold {
                trigger: HoldTrigger::FlaggedInbound,
                reason: "Inbound message was flagged for prompt injection; human approval required before sending in Direct mode.".to_string(),
            }));
        }
        return Ok(PreReview::Decided(SubmissionDecision::SendDirect {
            origin: input.origin,
        }));
    }

    if !input.reviewer_configured {
        if !input.inbound_flags.is_empty() {
            return Ok(PreReview::Decided(SubmissionDecision::Hold {
                trigger: HoldTrigger::FlaggedInbound,
                reason:
                    "Inbound message was flagged for prompt injection; human approval required."
                        .to_string(),
            }));
        }
        return Ok(PreReview::Decided(SubmissionDecision::Hold {
            trigger: HoldTrigger::NoReviewer,
            reason: "No reviewer configured; strict mode requires human approval.".to_string(),
        }));
    }

    Ok(PreReview::NeedsReview)
}

/// Post-review phase: apply a reviewer outcome to a submission whose pre-review
/// phase returned [`PreReview::NeedsReview`]. A verdict can never influence
/// precheck/direct/no-reviewer paths (they are recomputed first).
pub fn evaluate_post_review(
    input: &SubmissionInput<'_>,
    outcome: ReviewOutcome,
) -> Result<SubmissionDecision, SubmissionPolicyError> {
    match evaluate_pre_review(input)? {
        PreReview::Decided(decision) => Ok(decision),
        PreReview::NeedsReview => Ok(match outcome {
            ReviewOutcome::Failed { reason } => SubmissionDecision::Hold {
                trigger: HoldTrigger::ReviewerError,
                reason,
            },
            ReviewOutcome::Verdict(verdict) => {
                let data_classes = derive_data_classes(input.parts);
                let draft = Draft::new(
                    input.parts.to_vec(),
                    Capability::ChatSend,
                    data_classes.clone(),
                );
                let ctx = DraftContext {
                    rules: input.rules,
                    capability: Capability::ChatSend,
                    data_classes: &draft.data_classes,
                    parts: &draft.parts,
                    now_ms: input.now_ms,
                };
                let validated = validate_verdict(verdict, &ctx);
                match validated.decision {
                    VerdictDecision::Allow => {
                        if !input.inbound_flags.is_empty() {
                            SubmissionDecision::Hold {
                                trigger: HoldTrigger::FlaggedInbound,
                                reason: "Inbound message was flagged for prompt injection; reviewer allow requires human approval.".to_string(),
                            }
                        } else {
                            SubmissionDecision::SendReviewed {
                                cited_rule_ids: validated.cited_rule_ids,
                                accepted_says_nothing: validated.accepted_says_nothing,
                            }
                        }
                    }
                    VerdictDecision::Deny => SubmissionDecision::Deny {
                        kind: DenyKind::ReviewerDeny,
                        reason: validated.reason,
                        violations: Vec::new(),
                    },
                    VerdictDecision::Ask => {
                        let trigger = if validated.downgraded_from_allow {
                            HoldTrigger::ReviewerDowngraded
                        } else if !input.rules.is_empty() && validated.reason.contains("redactions")
                        {
                            HoldTrigger::ReviewerRedactions
                        } else {
                            HoldTrigger::ReviewerAsk
                        };
                        SubmissionDecision::Hold {
                            trigger,
                            reason: validated.reason,
                        }
                    }
                }
            }
        }),
    }
}
