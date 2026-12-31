//! Pure outbound authorization policy shared by the daemon and tests.
//!
//! The policy is deliberately structural: untrusted free text can only be
//! held for human approval or denied; it can never produce a `Send` decision.
//! Only an exact local human payload (`LocalInteractive`) or a human approval
//! resolved outside this policy (`HumanApproval`) can authorize transport
//! delivery. `TypedTemplate` is produced only by the Phase 2 quick-reply policy
//! for exact human-authored templates selected by `choice_id`; free text can
//! never receive that basis.

use serde::{Deserialize, Serialize};

use crate::{
    envelope::Part,
    filter::{PrecheckConfig, contains_link, precheck_parts},
    inbound::InboundFlag,
    quick_reply::TemplateAvailability,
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

/// Kind of submission. Free text is always held/denied for untrusted sources;
/// typed template invocations are the Phase 2 model-selectable auto-send path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubmissionKind {
    FreeText,
    TemplateInvocation,
}

impl SubmissionKind {
    /// Stable snake_case label.
    pub const fn as_str(self) -> &'static str {
        match self {
            SubmissionKind::FreeText => "free_text",
            SubmissionKind::TemplateInvocation => "template_invocation",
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
    TaintedContext,
    RuleOfTwo,
    HumanApprovalRequired,
    ReviewerAsk,
    ReviewerError,
}

impl HoldTrigger {
    /// Stable snake_case hold-trigger code.
    pub const fn as_str(self) -> &'static str {
        match self {
            HoldTrigger::FlaggedInbound => "flagged_inbound",
            HoldTrigger::TaintedContext => "tainted_context",
            HoldTrigger::RuleOfTwo => "rule_of_two",
            HoldTrigger::HumanApprovalRequired => "human_approval_required",
            HoldTrigger::ReviewerAsk => "reviewer_ask",
            HoldTrigger::ReviewerError => "reviewer_error",
        }
    }

    /// Parse a closed approval trigger code.
    pub fn from_closed_code(code: &str) -> Option<Self> {
        Some(match code {
            "flagged_inbound" => HoldTrigger::FlaggedInbound,
            "tainted_context" => HoldTrigger::TaintedContext,
            "rule_of_two" => HoldTrigger::RuleOfTwo,
            "human_approval_required" => HoldTrigger::HumanApprovalRequired,
            "reviewer_ask" => HoldTrigger::ReviewerAsk,
            "reviewer_error" => HoldTrigger::ReviewerError,
            _ => return None,
        })
    }

    /// Whether a human approval of this hold counts as repeatable consent
    /// evidence for standing-rule suggestions. Taint/flag holds never do.
    pub const fn counts_as_standing_rule_consent(self) -> bool {
        matches!(
            self,
            HoldTrigger::HumanApprovalRequired | HoldTrigger::ReviewerAsk
        )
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
    TemplateNotFound,
    TemplateRevoked,
    TemplateExpired,
    TemplateExhausted,
    TemplateIntegrityFailed,
    NoInboundTurn,
    PendingApproval,
    AutoReplyChain,
    QuickReplyInProgress,
    QueuedReplySuperseded,
    RelationshipInactive,
    CapabilityMissing,
    DeliveryFailed,
    DeliveryUnknown,
    TurnChanged,
}

impl DenyKind {
    /// Stable snake_case deny-kind code.
    pub const fn as_str(self) -> &'static str {
        match self {
            DenyKind::Precheck => "precheck",
            DenyKind::ReviewerDeny => "reviewer_deny",
            DenyKind::RateLimited => "rate_limited",
            DenyKind::ApprovalLimit => "approval_limit",
            DenyKind::TemplateNotFound => "template_not_found",
            DenyKind::TemplateRevoked => "template_revoked",
            DenyKind::TemplateExpired => "template_expired",
            DenyKind::TemplateExhausted => "template_exhausted",
            DenyKind::TemplateIntegrityFailed => "template_integrity_failed",
            DenyKind::NoInboundTurn => "no_inbound_turn",
            DenyKind::PendingApproval => "pending_approval",
            DenyKind::AutoReplyChain => "auto_reply_chain",
            DenyKind::QuickReplyInProgress => "quick_reply_in_progress",
            DenyKind::QueuedReplySuperseded => "queued_reply_superseded",
            DenyKind::RelationshipInactive => "relationship_inactive",
            DenyKind::CapabilityMissing => "capability_missing",
            DenyKind::DeliveryFailed => "delivery_failed",
            DenyKind::DeliveryUnknown => "delivery_unknown",
            DenyKind::TurnChanged => "turn_changed",
        }
    }

    /// Fixed closed reason returned with the deny code.
    pub const fn reason(self) -> &'static str {
        match self {
            DenyKind::Precheck => "precheck failed",
            DenyKind::ReviewerDeny => "reviewer triage denied the draft",
            DenyKind::RateLimited => "rate limit exceeded",
            DenyKind::ApprovalLimit => "pending approval limit reached",
            DenyKind::TemplateNotFound => "quick reply is not available for this peer",
            DenyKind::TemplateRevoked => "quick reply was revoked",
            DenyKind::TemplateExpired => "quick reply expired",
            DenyKind::TemplateExhausted => "quick reply has no remaining uses",
            DenyKind::TemplateIntegrityFailed => "quick reply failed its integrity check",
            DenyKind::NoInboundTurn => "quick replies require an inbound turn to answer",
            DenyKind::PendingApproval => {
                "a draft for this peer is already waiting for human approval"
            }
            DenyKind::AutoReplyChain => {
                "the last outbound message was automatic; a human reply is required first"
            }
            DenyKind::QuickReplyInProgress => "a quick reply for this peer is already in progress",
            DenyKind::QueuedReplySuperseded => {
                "queued quick reply was superseded by a newer message"
            }
            DenyKind::RelationshipInactive => "relationship is not active",
            DenyKind::CapabilityMissing => "relationship does not allow chat.send",
            DenyKind::DeliveryFailed => "message delivery failed",
            DenyKind::DeliveryUnknown => "message delivery outcome is unknown",
            DenyKind::TurnChanged => "the conversation turn changed; retry with the latest message",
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
    pub conversation_tainted: bool,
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
    /// A typed template invocation was attempted from a source that may not use
    /// templates (ACP, local interactive, or unknown future sources).
    #[error("typed template invocation is not allowed for this source")]
    TemplateNotAllowedForSource,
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
    if input.conversation_tainted {
        return Ok(PreReview::Decided(SubmissionDecision::Hold {
            trigger: HoldTrigger::TaintedContext,
            reason: "Conversation is tainted until a human resets the flagged-inbound hold; human approval required.",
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

/// Everything the pure template policy needs. All mutable facts are computed by
/// the daemon/store immediately before the atomic reservation, which re-checks
/// them in one transaction.
#[derive(Debug, Clone, Copy)]
pub struct TemplateInvocationInput<'a> {
    pub source: ProposalSource,
    pub has_chat_send: bool,
    pub parts: &'a [Part],
    pub availability: TemplateAvailability,
    pub current_turn_flagged: bool,
    pub conversation_tainted: bool,
    pub pinned_turn_current: bool,
    pub sensitive_read_in_turn: bool,
    pub has_inbound_turn: bool,
    pub pending_approval: bool,
    pub last_outbound_automatic: bool,
    pub invocation_in_progress: bool,
}

/// Pure template authorization policy. Deterministic only: no reviewer, rules,
/// presets, or relationship mode participate. Exactly the ordering documented in
/// the Phase 2 spec (shared with store reservation).
pub fn evaluate_template_invocation(
    input: &TemplateInvocationInput<'_>,
) -> Result<SubmissionDecision, SubmissionPolicyError> {
    if !matches!(
        input.source,
        ProposalSource::HostAgentMcp | ProposalSource::Broker
    ) {
        return Err(SubmissionPolicyError::TemplateNotAllowedForSource);
    }
    if input.availability == TemplateAvailability::NotFound {
        return Ok(SubmissionDecision::Deny {
            kind: DenyKind::TemplateNotFound,
            reason: DenyKind::TemplateNotFound.reason(),
            violations: Vec::new(),
        });
    }
    let precheck = precheck_parts(input.parts, &PrecheckConfig::default());
    if !precheck.is_ok() {
        return Ok(SubmissionDecision::Deny {
            kind: DenyKind::Precheck,
            reason: DenyKind::Precheck.reason(),
            violations: precheck.violations,
        });
    }
    if !input.has_chat_send {
        return Err(SubmissionPolicyError::MissingChatSend);
    }
    let availability_denial = match input.availability {
        TemplateAvailability::Available => None,
        TemplateAvailability::NotFound => Some(DenyKind::TemplateNotFound),
        TemplateAvailability::Revoked => Some(DenyKind::TemplateRevoked),
        TemplateAvailability::Expired => Some(DenyKind::TemplateExpired),
        TemplateAvailability::Exhausted => Some(DenyKind::TemplateExhausted),
    };
    if let Some(kind) = availability_denial {
        return Ok(SubmissionDecision::Deny {
            kind,
            reason: kind.reason(),
            violations: Vec::new(),
        });
    }
    if !input.has_inbound_turn {
        return Ok(SubmissionDecision::Deny {
            kind: DenyKind::NoInboundTurn,
            reason: DenyKind::NoInboundTurn.reason(),
            violations: Vec::new(),
        });
    }
    if !input.pinned_turn_current {
        return Ok(SubmissionDecision::Deny {
            kind: DenyKind::TurnChanged,
            reason: DenyKind::TurnChanged.reason(),
            violations: Vec::new(),
        });
    }
    if input.current_turn_flagged {
        return Ok(SubmissionDecision::Hold {
            trigger: HoldTrigger::FlaggedInbound,
            reason: "Inbound message was flagged for prompt injection; human approval required.",
        });
    }
    if input.conversation_tainted {
        return Ok(SubmissionDecision::Hold {
            trigger: HoldTrigger::TaintedContext,
            reason: "Conversation is tainted until a human resets the flagged-inbound hold; human approval required.",
        });
    }
    if input.pending_approval {
        return Ok(SubmissionDecision::Deny {
            kind: DenyKind::PendingApproval,
            reason: DenyKind::PendingApproval.reason(),
            violations: Vec::new(),
        });
    }
    if input.last_outbound_automatic {
        return Ok(SubmissionDecision::Deny {
            kind: DenyKind::AutoReplyChain,
            reason: DenyKind::AutoReplyChain.reason(),
            violations: Vec::new(),
        });
    }
    if input.invocation_in_progress {
        return Ok(SubmissionDecision::Deny {
            kind: DenyKind::QuickReplyInProgress,
            reason: DenyKind::QuickReplyInProgress.reason(),
            violations: Vec::new(),
        });
    }
    if input.sensitive_read_in_turn {
        return Ok(SubmissionDecision::Hold {
            trigger: HoldTrigger::RuleOfTwo,
            reason: "A sensitive calendar read occurred in this conversation turn; human approval required before sending.",
        });
    }
    Ok(SubmissionDecision::Send {
        basis: AuthorizationBasis::TypedTemplate,
    })
}
