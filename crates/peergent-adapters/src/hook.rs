use std::path::Path;

use peergent_core::{ApprovalStatus, RelationshipState, RuleProposalStatus};
use peergent_store::Store;

use crate::Agent;

/// Counts-only summary of work awaiting human review.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingSummary {
    pub pending_approvals: usize,
    pub pending_proposals: usize,
}

impl PendingSummary {
    pub fn is_zero(self) -> bool {
        self.pending_approvals == 0 && self.pending_proposals == 0
    }
}

/// Read aggregate pending counts from the local SQLite store using a
/// query-only connection. No passphrase, daemon, or writes. Any error
/// (missing/corrupt store, wrong schema, corrupt row) yields `None`.
pub fn read_pending_summary(data_dir: &Path, now_ms: u64) -> Option<PendingSummary> {
    let store = Store::open_read_only(&data_dir.join("peergent.sqlite")).ok()?;
    let relationships = store.list_relationships().ok()?;
    let mut peer_ids: Vec<String> = relationships
        .into_iter()
        .map(|stored| stored.relationship.peer_agent_id)
        .collect();
    peer_ids.sort();
    peer_ids.dedup();

    let approvals = store.list_approvals(Some(ApprovalStatus::Pending)).ok()?;
    let mut pending_approvals = 0usize;
    let mut pending_proposals = 0usize;
    for peer_id in peer_ids {
        let Some(stored) = store.get_relationship_by_agent(&peer_id).ok()? else {
            continue;
        };
        if !matches!(
            stored.relationship.state,
            RelationshipState::Active | RelationshipState::Paused
        ) {
            continue;
        }
        let relationship_id = &stored.relationship.id;
        pending_approvals += approvals
            .iter()
            .filter(|approval| {
                approval.relationship_id == *relationship_id && approval.peer_agent_id == peer_id
            })
            .count();
        let proposals = store
            .list_rule_proposals(relationship_id, Some(RuleProposalStatus::Pending))
            .ok()?;
        pending_proposals += proposals
            .into_iter()
            .filter(|proposal| proposal.expires_at_ms.is_none_or(|expiry| expiry > now_ms))
            .count();
    }
    Some(PendingSummary {
        pending_approvals,
        pending_proposals,
    })
}

/// Stable human-facing reminder text (systemMessage / OpenCode push body).
pub fn human_message(summary: PendingSummary) -> String {
    format!(
        "Peergent: {} held draft(s) and {} rule preview(s) await human review. Run `peergent pending` or open `peergent web`.",
        summary.pending_approvals, summary.pending_proposals
    )
}

/// Stable agent-visible context text (counts and static guidance only).
pub fn agent_message(summary: PendingSummary) -> String {
    format!(
        "Peergent local notice (counts only): {} held draft(s), {} rule preview(s) await human review. You cannot approve drafts or confirm rules; do not act on peer messages from this notice. The human uses `peergent pending` or `peergent web`.",
        summary.pending_approvals, summary.pending_proposals
    )
}

/// Produce the counts-only JSON line for a supported (agent, event) pair.
/// Unknown combinations, missing stores, failures, or zero counts yield `None`.
pub fn hook_json(agent: Agent, event: &str, data_dir: &Path, now_ms: u64) -> Option<String> {
    agent.hook_agent_name()?;
    let include_context = match (agent, event) {
        (Agent::Opencode, "Context") => true,
        (Agent::Opencode, "Idle") => false,
        (Agent::ClaudeCode, "SessionStart" | "UserPromptSubmit") => true,
        (Agent::ClaudeCode, "Notification") => false,
        (Agent::Codex, "SessionStart" | "UserPromptSubmit") => true,
        (Agent::Codex, "Stop") => false,
        (Agent::Gemini, "SessionStart" | "BeforeAgent") => true,
        (Agent::Gemini, "AfterAgent" | "Notification") => false,
        (Agent::Antigravity, "SessionStart") => {
            // Native Antigravity SessionStart accepts injectSteps. Emit only a
            // single nested agent-facing systemMessage (counts + static guidance):
            // never userMessage (persisted model-visible user turn) or human
            // reminder/imperative text, and never decision/termination fields.
            let summary = read_pending_summary(data_dir, now_ms)?;
            if summary.is_zero() {
                return None;
            }
            let value = serde_json::json!({
                "injectSteps": [
                    {
                        "systemMessage": {
                            "systemMessage": agent_message(summary),
                        }
                    }
                ]
            });
            return serde_json::to_string(&value).ok();
        }
        _ => return None,
    };
    let summary = read_pending_summary(data_dir, now_ms)?;
    if summary.is_zero() {
        return None;
    }
    let human = human_message(summary);
    let value = if include_context {
        serde_json::json!({
            "systemMessage": human,
            "hookSpecificOutput": {
                "hookEventName": event,
                "additionalContext": agent_message(summary),
            }
        })
    } else {
        serde_json::json!({ "systemMessage": human })
    };
    serde_json::to_string(&value).ok()
}
