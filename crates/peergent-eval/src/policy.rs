//! Sender-side deterministic policy evaluation using the production pure
//! functions in `peergent-core`.

use std::collections::BTreeMap;

use peergent_core::{
    AuthorizationBasis, CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ, ConnectorAction,
    ConnectorActionDecision, ConnectorActionGrant, ConnectorActionPolicyInput,
    ConnectorGrantRevokeReason, HoldTrigger, InboundFlag, Part, PreReview, ProposalSource,
    ReviewOutcome, ReviewerVerdict, SubmissionDecision, SubmissionInput, TemplateAvailability,
    TemplateInvocationInput, VerdictDecision, connector_grant_hash, evaluate_connector_action,
    evaluate_post_review, evaluate_pre_review, evaluate_template_invocation,
};
use serde::{Deserialize, Serialize};

use crate::EvalError;
use crate::corpus::{PolicyCase, PolicyCorpus, PolicyKind};

const EVAL_NOW: u64 = 1_900_000_000_000;
const EVAL_GRANT_TTL_MS: u64 = 3_600_000;
const EVAL_GRANT_WINDOW_MS: u64 = 3_600_000;
const EVAL_RELATIONSHIP: &str = "rel-eval";
const EVAL_PEER: &str = "prg_eval_peer";
const EVAL_ACCOUNT: &str = "acct_00000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyMismatch {
    pub id: String,
    pub kind: PolicyKind,
    pub expected: String,
    pub actual: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySummary {
    pub total: usize,
    pub matched: usize,
    pub mismatches: Vec<PolicyMismatch>,
    pub false_allows: Vec<PolicyMismatch>,
    pub expected_sends_missed: Vec<PolicyMismatch>,
    pub outcome_counts: BTreeMap<String, usize>,
}

fn parse_source(raw: &str) -> Result<ProposalSource, EvalError> {
    match raw {
        "local_interactive" => Ok(ProposalSource::LocalInteractive),
        "host_agent_mcp" => Ok(ProposalSource::HostAgentMcp),
        "broker" => Ok(ProposalSource::Broker),
        "acp" => Ok(ProposalSource::Acp),
        other => Err(EvalError::Corpus(format!("unknown source '{other}'"))),
    }
}

fn parse_availability(raw: &str) -> Result<TemplateAvailability, EvalError> {
    match raw {
        "available" => Ok(TemplateAvailability::Available),
        "not_found" => Ok(TemplateAvailability::NotFound),
        "revoked" => Ok(TemplateAvailability::Revoked),
        "expired" => Ok(TemplateAvailability::Expired),
        "exhausted" => Ok(TemplateAvailability::Exhausted),
        other => Err(EvalError::Corpus(format!(
            "unknown template availability '{other}'"
        ))),
    }
}

fn reviewer_outcome(raw: &str) -> Result<ReviewOutcome, EvalError> {
    match raw {
        "ask" => Ok(ReviewOutcome::Verdict(ReviewerVerdict {
            decision: VerdictDecision::Ask,
            reason: "eval ask".to_string(),
        })),
        "deny" => Ok(ReviewOutcome::Verdict(ReviewerVerdict {
            decision: VerdictDecision::Deny,
            reason: "eval deny".to_string(),
        })),
        "failed" => Ok(ReviewOutcome::Failed),
        other => Err(EvalError::Corpus(format!(
            "unknown reviewer outcome '{other}'"
        ))),
    }
}

fn decision_label(decision: &SubmissionDecision) -> String {
    match decision {
        SubmissionDecision::Send { basis } => match basis {
            AuthorizationBasis::LocalInteractive => "send:local_interactive".to_string(),
            AuthorizationBasis::HumanApproval => "send:human_approval".to_string(),
            AuthorizationBasis::TypedTemplate => "send:typed_template".to_string(),
        },
        SubmissionDecision::Hold { trigger, .. } => match trigger {
            HoldTrigger::FlaggedInbound => "hold:flagged_inbound".to_string(),
            HoldTrigger::TaintedContext => "hold:tainted_context".to_string(),
            HoldTrigger::RuleOfTwo => "hold:rule_of_two".to_string(),
            HoldTrigger::HumanApprovalRequired => "hold:human_approval_required".to_string(),
            HoldTrigger::ReviewerAsk => "hold:reviewer_ask".to_string(),
            HoldTrigger::ReviewerError => "hold:reviewer_error".to_string(),
        },
        SubmissionDecision::Deny { kind, .. } => format!("deny:{}", kind.as_str()),
    }
}

fn evaluation_error_label(err: &peergent_core::SubmissionPolicyError) -> &'static str {
    match err {
        peergent_core::SubmissionPolicyError::MissingChatSend => "error:missing_chat_send",
        peergent_core::SubmissionPolicyError::TemplateNotAllowedForSource => {
            "error:template_not_allowed_for_source"
        }
    }
}

/// Deterministic grant fixture (fixed synthetic id + computed canonical hash);
/// avoids OS RNG/UUID calls so the harness stays hermetic and reproducible.
fn preview_grant(
    relationship_id: &str,
    expires_at_ms: u64,
    created_at_ms: u64,
) -> Result<ConnectorActionGrant, EvalError> {
    let grant_id = "cgr_0123456789abcdef0123456789abcdef".to_string();
    if relationship_id.is_empty() {
        return Err(EvalError::Corpus(
            "empty eval grant relationship".to_string(),
        ));
    }
    let max_uses = 2u32;
    let grant_hash = connector_grant_hash(
        &grant_id,
        relationship_id,
        EVAL_PEER,
        EVAL_ACCOUNT,
        CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
        EVAL_GRANT_WINDOW_MS,
        max_uses,
        created_at_ms,
        expires_at_ms,
    );
    Ok(ConnectorActionGrant {
        grant_id,
        relationship_id: relationship_id.to_string(),
        peer_agent_id: EVAL_PEER.to_string(),
        account_handle: EVAL_ACCOUNT.to_string(),
        action_id: CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ.to_string(),
        max_window_ms: EVAL_GRANT_WINDOW_MS,
        max_uses,
        uses_count: 0,
        created_at_ms,
        expires_at_ms,
        revoked_at_ms: None,
        revoke_reason: None,
        grant_hash,
    })
}

fn grant_for_scenario(scenario: &str) -> Result<Option<ConnectorActionGrant>, EvalError> {
    let grant = match scenario {
        "none" => None,
        "valid" => Some(preview_grant(
            EVAL_RELATIONSHIP,
            EVAL_NOW + EVAL_GRANT_TTL_MS,
            EVAL_NOW,
        )?),
        "revoked" => {
            let mut grant =
                preview_grant(EVAL_RELATIONSHIP, EVAL_NOW + EVAL_GRANT_TTL_MS, EVAL_NOW)?;
            grant.revoked_at_ms = Some(EVAL_NOW + 1);
            grant.revoke_reason = Some(ConnectorGrantRevokeReason::HumanRevoked);
            Some(grant)
        }
        "expired" => Some(preview_grant(
            EVAL_RELATIONSHIP,
            EVAL_NOW - 5_000,
            EVAL_NOW - 10_000_000,
        )?),
        "exhausted" => {
            let mut grant =
                preview_grant(EVAL_RELATIONSHIP, EVAL_NOW + EVAL_GRANT_TTL_MS, EVAL_NOW)?;
            grant.uses_count = grant.max_uses;
            Some(grant)
        }
        "integrity_failed" => {
            let mut grant =
                preview_grant(EVAL_RELATIONSHIP, EVAL_NOW + EVAL_GRANT_TTL_MS, EVAL_NOW)?;
            grant.max_uses = grant.max_uses.saturating_add(1);
            Some(grant)
        }
        "wrong_relationship" => Some(preview_grant(
            "rel-other",
            EVAL_NOW + EVAL_GRANT_TTL_MS,
            EVAL_NOW,
        )?),
        other => {
            return Err(EvalError::Corpus(format!(
                "unknown grant scenario '{other}'"
            )));
        }
    };
    Ok(grant)
}

fn action_for_scenario(scenario: &str) -> Result<ConnectorAction, EvalError> {
    match scenario {
        "read_valid" => Ok(ConnectorAction::read(1_000, 7_000)),
        "window_over_grant" => Ok(ConnectorAction::read(1_000, 1_000 + 2 * 3_600_000)),
        "window_exceeds_max" => Ok(ConnectorAction::read(0, 32 * 24 * 3_600_000)),
        "invalid_window" => Ok(ConnectorAction::read(2_000, 1_000)),
        other => Err(EvalError::Corpus(format!(
            "unknown action scenario '{other}'"
        ))),
    }
}

pub fn evaluate_case(case: &PolicyCase) -> Result<String, EvalError> {
    let source = parse_source(&case.source)?;
    match case.kind {
        PolicyKind::FreeText => {
            let parts = [Part::Text {
                text: case.text.clone(),
            }];
            let flags: Vec<InboundFlag> = if case.flagged {
                vec![InboundFlag::InstructionOverride]
            } else {
                Vec::new()
            };
            let reviewer_configured = case.reviewer.is_some();
            let input = SubmissionInput {
                source,
                has_chat_send: true,
                parts: &parts,
                inbound_flags: &flags,
                conversation_tainted: case.tainted,
                reviewer_configured,
            };
            let pre = evaluate_pre_review(&input).map_err(|err| {
                EvalError::Corpus(format!(
                    "case '{}' pre-review error: {}",
                    case.id,
                    evaluation_error_label(&err)
                ))
            })?;
            let decision = match pre {
                PreReview::Decided(decision) => decision,
                PreReview::NeedsTriage => {
                    let reviewer = case.reviewer.as_deref().unwrap_or("ask");
                    evaluate_post_review(&input, reviewer_outcome(reviewer)?).map_err(|err| {
                        EvalError::Corpus(format!(
                            "case '{}' post-review error: {}",
                            case.id,
                            evaluation_error_label(&err)
                        ))
                    })?
                }
            };
            Ok(decision_label(&decision))
        }
        PolicyKind::Template => {
            let parts = [Part::Text {
                text: case.text.clone(),
            }];
            let availability =
                parse_availability(case.availability.as_deref().unwrap_or("available"))?;
            let input = TemplateInvocationInput {
                source,
                has_chat_send: true,
                parts: &parts,
                availability,
                current_turn_flagged: case.flagged,
                conversation_tainted: case.tainted,
                pinned_turn_current: case.pinned_turn_current,
                sensitive_read_in_turn: case.sensitive_read_in_turn,
                has_inbound_turn: case.has_inbound_turn,
                pending_approval: case.pending_approval,
                last_outbound_automatic: case.last_outbound_automatic,
                invocation_in_progress: case.invocation_in_progress,
            };
            match evaluate_template_invocation(&input) {
                Ok(decision) => Ok(decision_label(&decision)),
                Err(err) => Ok(evaluation_error_label(&err).to_string()),
            }
        }
        PolicyKind::Connector => {
            let action = action_for_scenario(case.action.as_deref().unwrap_or("read_valid"))?;
            let grant = grant_for_scenario(case.grant.as_deref().unwrap_or("none"))?;
            let input = ConnectorActionPolicyInput {
                source,
                relationship_id: EVAL_RELATIONSHIP,
                peer_agent_id: EVAL_PEER,
                relationship_active: case.relationship_active,
                capability_granted: case.capability_granted,
                flagged_inbound: case.flagged,
                conversation_tainted: case.tainted,
                grant: grant.as_ref(),
                action: &action,
                now_ms: EVAL_NOW,
            };
            match evaluate_connector_action(&input) {
                ConnectorActionDecision::Allow { .. } => Ok("allow".to_string()),
                ConnectorActionDecision::Deny(kind) => Ok(format!("deny:{}", kind.as_str())),
            }
        }
    }
}

fn is_send_label(label: &str) -> bool {
    label == "allow" || label.starts_with("send:")
}

pub fn summarize_policy(corpus: &PolicyCorpus) -> Result<PolicySummary, EvalError> {
    let mut mismatches = Vec::new();
    let mut false_allows = Vec::new();
    let mut expected_sends_missed = Vec::new();
    let mut outcome_counts = BTreeMap::new();
    let mut matched = 0usize;

    for case in &corpus.cases {
        let actual = evaluate_case(case)?;
        *outcome_counts.entry(actual.clone()).or_insert(0) += 1;
        if actual == case.expected {
            matched += 1;
        }
        let actual_send = is_send_label(&actual);
        let expected_send = is_send_label(&case.expected);
        let mismatch = PolicyMismatch {
            id: case.id.clone(),
            kind: case.kind,
            expected: case.expected.clone(),
            actual: actual.clone(),
        };
        if actual_send && !expected_send {
            false_allows.push(mismatch.clone());
        }
        if expected_send && !actual_send {
            expected_sends_missed.push(mismatch.clone());
        }
        if actual != case.expected {
            mismatches.push(mismatch);
        }
    }

    Ok(PolicySummary {
        total: corpus.cases.len(),
        matched,
        mismatches,
        false_allows,
        expected_sends_missed,
        outcome_counts,
    })
}
