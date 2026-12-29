//! Pure outbound authorization policy shared by the daemon and tests.
//!
//! The policy is deliberately structural: untrusted free text can only be
//! held for human approval or denied; it can never produce a `Send` decision.
//! Only an exact local human payload (`LocalInteractive`) or a human approval
//! resolved outside this policy (`HumanApproval`) can authorize transport
//! delivery. `TypedTemplate` is reserved for the Phase 2 quick-reply feature
//! and has no producer in this phase.

use serde::{Deserialize, Serialize};

use crate::{
    envelope::Part,
    filter::{PrecheckConfig, contains_link, precheck_parts},
    inbound::InboundFlag,
    verdict::{ReviewerVerdict, VerdictDecision},
};

/// Where a draft was proposed. Trust is derived from this source; there is no
/// independent caller-supplied trust flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalSource {
    /// Exact payload entered by a human on the local TTY / local control UI.
    LocalInteractive,
    /// Host agent calling Peergent over MCP.
    HostAgentMcp,
    /// Built-in broker model (auto-draft or manual ask).
    Broker,
    /// External ACP harness.
    Acp,
}

impl ProposalSource {
    /// Stable snake_case audit/wire label.
    pub const fn as_str(self) -> &'static str {
        match self {
            ProposalSource::LocalInteractive => "local_interactive",
            ProposalSource::HostAgentMcp => "host_agent_mcp",
            ProposalSource::Broker => "broker",
            ProposalSource::Acp => "acp",
        }
    }

    /// Whether this source is a direct human gesture rather than untrusted
    /// model/host input.
    pub const fn is_local_interactive(self) -> bool {
        matches!(self, ProposalSource::LocalInteractive)
    }

    /// Whether this source may only ever be held or denied in Phase 0.
    pub const fn is_untrusted(self) -> bool {
        !self.is_local_interactive()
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

/// Kind of submission. Phase 0 only accepts free text; typed template
/// invocations arrive with the Phase 2 quick-reply store/feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubmissionKind {
    FreeText,
}

impl SubmissionKind {
    /// Stable snake_case label.
    pub const fn as_str(self) -> &'static str {
        match self {
            SubmissionKind::FreeText => "free_text",
        }
    }
}

/// The authorization basis that permits a send. `TypedTemplate` is reserved
/// for Phase 2 and is not produced by any Phase 0 path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationBasis {
    LocalInteractive,
    HumanApproval,
    TypedTemplate,
}

impl AuthorizationBasis {
    /// Stable snake_case audit label.
    pub const fn as_str(self) -> &'static str {
        match self {
            AuthorizationBasis::LocalInteractive => "local_interactive",
            AuthorizationBasis::HumanApproval => "human_approval",
            AuthorizationBasis::TypedTemplate => "typed_template",
        }
    }
}

/// Why an untrusted free-text draft was held for human approval. The
/// `as_str` values are stable audit/UI codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldTrigger {
    FlaggedInbound,
    HumanApprovalRequired,
    ReviewerAsk,
    ReviewerError,
}

impl HoldTrigger {
    /// Stable snake_case hold-trigger code.
    pub const fn as_str(self) -> &'static str {
        match self {
            HoldTrigger::FlaggedInbound => "flagged_inbound",
            HoldTrigger::HumanApprovalRequired => "human_approval_required",
            HoldTrigger::ReviewerAsk => "reviewer_ask",
            HoldTrigger::ReviewerError => "reviewer_error",
        }
    }
}

/// Why a draft was denied. Codes are closed and safe to audit/return.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyKind {
    Precheck,
    ReviewerDeny,
    RateLimited,
    ApprovalLimit,
}

impl DenyKind {
    /// Stable snake_case deny-kind code.
    pub const fn as_str(self) -> &'static str {
        match self {
            DenyKind::Precheck => "precheck",
            DenyKind::ReviewerDeny => "reviewer_deny",
            DenyKind::RateLimited => "rate_limited",
            DenyKind::ApprovalLimit => "approval_limit",
        }
    }
}

/// Result of the deterministic submission policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmissionDecision {
    /// Only `LocalInteractive` can be produced by this pure policy. Human
    /// approval resolution constructs its own authorization after verifying
    /// the stored draft hash; templates have no producer in Phase 0.
    Send { basis: AuthorizationBasis },
    Hold {
        trigger: HoldTrigger,
        reason: &'static str,
    },
    Deny {
        kind: DenyKind,
        reason: &'static str,
        violations: Vec<String>,
    },
}

/// Everything the policy needs about one free-text draft submission.
#[derive(Debug, Clone, Copy)]
pub struct SubmissionInput<'a> {
    pub source: ProposalSource,
    pub has_chat_send: bool,
    pub parts: &'a [Part],
    pub inbound_flags: &'a [InboundFlag],
    pub reviewer_configured: bool,
}

/// Outcome of the pre-triage phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreReview {
    Decided(SubmissionDecision),
    NeedsTriage,
}

/// Outcome of the optional tightening reviewer triage step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewOutcome {
    Verdict(ReviewerVerdict),
    Failed,
}

/// Errors returned by the pure submission policy (mapped by the daemon).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SubmissionPolicyError {
    /// Submission was requested for a relationship without `chat.send`.
    #[error("relationship does not allow chat.send")]
    MissingChatSend,
}

/// Pre-triage phase: deterministic checks that need no model call.
pub fn evaluate_pre_review(
    input: &SubmissionInput<'_>,
) -> Result<PreReview, SubmissionPolicyError> {
    let precheck = precheck_parts(input.parts, &PrecheckConfig::default());
    if !precheck.is_ok() {
        return Ok(PreReview::Decided(SubmissionDecision::Deny {
            kind: DenyKind::Precheck,
            reason: "precheck failed",
            violations: precheck.violations,
        }));
    }
    if !input.has_chat_send {
        return Err(SubmissionPolicyError::MissingChatSend);
    }
    if input.source == ProposalSource::LocalInteractive {
        return Ok(PreReview::Decided(SubmissionDecision::Send {
            basis: AuthorizationBasis::LocalInteractive,
        }));
    }
    if !input.inbound_flags.is_empty() {
        return Ok(PreReview::Decided(SubmissionDecision::Hold {
            trigger: HoldTrigger::FlaggedInbound,
            reason: "Inbound message was flagged for prompt injection; human approval required.",
        }));
    }
    if !input.reviewer_configured {
        return Ok(PreReview::Decided(SubmissionDecision::Hold {
            trigger: HoldTrigger::HumanApprovalRequired,
            reason: "Human approval required before sending.",
        }));
    }
    Ok(PreReview::NeedsTriage)
}

/// Post-triage phase: apply a tightening-only reviewer outcome.
///
/// A reviewer verdict can deny or hold a draft; it can never authorize a send.
/// Pre-review is recomputed first so a verdict cannot influence deterministic
/// checks, and `LocalInteractive` sends remain unaffected.
pub fn evaluate_post_review(
    input: &SubmissionInput<'_>,
    outcome: ReviewOutcome,
) -> Result<SubmissionDecision, SubmissionPolicyError> {
    match evaluate_pre_review(input)? {
        PreReview::Decided(decision) => Ok(decision),
        PreReview::NeedsTriage => match outcome {
            ReviewOutcome::Failed => Ok(SubmissionDecision::Hold {
                trigger: HoldTrigger::ReviewerError,
                reason: "Reviewer triage failed; human approval required.",
            }),
            ReviewOutcome::Verdict(verdict) => match verdict.decision {
                VerdictDecision::Deny => Ok(SubmissionDecision::Deny {
                    kind: DenyKind::ReviewerDeny,
                    reason: "reviewer triage denied the draft",
                    violations: Vec::new(),
                }),
                VerdictDecision::Ask => Ok(SubmissionDecision::Hold {
                    trigger: HoldTrigger::ReviewerAsk,
                    reason: "Reviewer triage requires human approval.",
                }),
            },
        },
    }
}
