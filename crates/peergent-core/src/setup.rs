use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Approval, ApprovalStatus, Capability, ExpiryBasis, RelationshipMode, Rule, RuleEffect,
    canonical_rule_text, rule_authoring::RULE_CAPABILITIES, rule_proposal::PROMOTION_RULE_TTL_MS,
};

const TTL_7D_MS: u64 = 7 * 86_400_000;
const TTL_14D_MS: u64 = 14 * 86_400_000;
const TTL_30D_MS: u64 = 30 * 86_400_000;

struct PoolCandidate {
    effect: RuleEffect,
    data_classes: &'static [&'static str],
    ttl_ms: u64,
    description: &'static str,
}

const CANDIDATE_POOL: [PoolCandidate; 5] = [
    PoolCandidate {
        effect: RuleEffect::Allow,
        data_classes: &["message"],
        ttl_ms: TTL_7D_MS,
        description: "Allow plain-text replies only for 7 days.",
    },
    PoolCandidate {
        effect: RuleEffect::Allow,
        data_classes: &["message", "link"],
        ttl_ms: TTL_7D_MS,
        description: "Allow plain-text replies and links for 7 days.",
    },
    PoolCandidate {
        effect: RuleEffect::Ask,
        data_classes: &["message", "link", "file"],
        ttl_ms: TTL_30D_MS,
        description: "Ask me before sending messages, links, or files for 30 days.",
    },
    PoolCandidate {
        effect: RuleEffect::Ask,
        data_classes: &["message"],
        ttl_ms: TTL_14D_MS,
        description: "Ask me before plain-text replies for 14 days.",
    },
    PoolCandidate {
        effect: RuleEffect::Ask,
        data_classes: &["message", "link"],
        ttl_ms: TTL_14D_MS,
        description: "Ask me before sending links or plain-text replies for 14 days.",
    },
];

/// One generated, bounded, opt-in setup option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupCandidate {
    pub option: u8,
    pub effect: RuleEffect,
    pub capabilities: Vec<Capability>,
    pub data_classes: Vec<String>,
    pub expires_at_ms: u64,
    pub expiry_basis: ExpiryBasis,
    pub description: String,
    pub rule_text: String,
    pub already_covered: bool,
}

/// True when an unexpired rule of the same effect covers all `data_classes`.
pub fn existing_rule_covers(
    rules: &[Rule],
    effect: RuleEffect,
    data_classes: &[String],
    now_ms: u64,
) -> bool {
    rules.iter().any(|rule| {
        !rule.is_expired(now_ms)
            && rule.effect == effect
            && rule.covers(Capability::ChatSend, data_classes, now_ms)
    })
}

/// Deterministically generate 2–3 bounded setup options tailored to current rules
/// and pending approval pressure.
pub fn setup_rule_candidates(
    existing_rules: &[Rule],
    pending_approval_count: usize,
    now_ms: u64,
) -> Vec<SetupCandidate> {
    let order: Vec<usize> = if pending_approval_count > 0 {
        vec![2, 3, 4, 0, 1]
    } else {
        vec![0, 1, 2, 3, 4]
    };
    let candidates: Vec<(usize, SetupCandidate, bool)> = order
        .iter()
        .map(|&index| {
            let pool = &CANDIDATE_POOL[index];
            let data_classes: Vec<String> = pool
                .data_classes
                .iter()
                .map(|class| (*class).to_string())
                .collect();
            let covered = existing_rule_covers(existing_rules, pool.effect, &data_classes, now_ms);
            let candidate = SetupCandidate {
                option: 0,
                effect: pool.effect,
                capabilities: RULE_CAPABILITIES.to_vec(),
                expires_at_ms: now_ms.saturating_add(pool.ttl_ms),
                expiry_basis: ExpiryBasis::Explicit,
                description: pool.description.to_string(),
                rule_text: canonical_rule_text(pool.effect, &data_classes),
                data_classes,
                already_covered: covered,
            };
            (index, candidate, covered)
        })
        .collect();

    let mut uncovered: Vec<SetupCandidate> = candidates
        .iter()
        .filter(|(_, _, covered)| !*covered)
        .map(|(_, candidate, _)| candidate.clone())
        .collect();
    let covered: Vec<SetupCandidate> = candidates
        .iter()
        .filter(|(_, _, covered)| *covered)
        .map(|(_, candidate, _)| candidate.clone())
        .collect();

    uncovered.truncate(3);
    let mut selected = uncovered;
    for filler in covered {
        if selected.len() >= 2 {
            break;
        }
        selected.push(filler);
    }
    for (offset, candidate) in selected.iter_mut().enumerate() {
        candidate.option = (offset + 1) as u8;
    }
    selected
}

/// A read-only suggestion to promote repeated same-scope approvals into a bounded rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandingRuleSuggestion {
    pub id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub peer_display_name: String,
    pub effect: RuleEffect,
    pub capabilities: Vec<Capability>,
    pub data_classes: Vec<String>,
    pub approved_count: usize,
    pub approval_ids: Vec<String>,
    pub max_expiry_ms: u64,
}

fn canonical_draft_classes(classes: &[String]) -> Option<Vec<String>> {
    let mut has_message = false;
    let mut has_link = false;
    let mut has_file = false;
    for class in classes {
        match class.as_str() {
            "message" => has_message = true,
            "link" => has_link = true,
            "file" => has_file = true,
            _ => return None,
        }
    }
    if !has_message {
        return None;
    }
    let mut out = Vec::new();
    out.push("message".to_string());
    if has_link {
        out.push("link".to_string());
    }
    if has_file {
        out.push("file".to_string());
    }
    Some(out)
}

fn suggestion_id(relationship_id: &str, data_classes: &[String]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"peergent/rule-suggestion/v1\0");
    hasher.update(relationship_id.as_bytes());
    hasher.update(b"\0chat.send\0");
    hasher.update(data_classes.join(",").as_bytes());
    let digest = hasher.finalize();
    format!("sug_{}", hex::encode(&digest[..8]))
}

/// Read-only standing-rule suggestions from repeated human approvals.
pub fn standing_rule_suggestions(
    relationship_id: &str,
    peer_agent_id: &str,
    peer_display_name: &str,
    mode: RelationshipMode,
    approvals: &[Approval],
    existing_rules: &[Rule],
    now_ms: u64,
) -> Vec<StandingRuleSuggestion> {
    if mode == RelationshipMode::Direct {
        return Vec::new();
    }
    let mut groups: BTreeMap<String, (Vec<String>, BTreeSet<String>)> = BTreeMap::new();
    for approval in approvals {
        if approval.status != ApprovalStatus::Approved
            || approval.relationship_id != relationship_id
            || approval.draft.capability != Capability::ChatSend
            || matches!(
                approval.trigger.as_str(),
                "flagged_inbound" | "reviewer_error"
            )
        {
            continue;
        }
        let Some(classes) = canonical_draft_classes(&approval.draft.data_classes) else {
            continue;
        };
        let key = classes.join(",");
        let entry = groups
            .entry(key)
            .or_insert_with(|| (classes, BTreeSet::new()));
        entry.1.insert(approval.id.clone());
    }

    let mut suggestions = Vec::new();
    for (_, (classes, approval_ids)) in groups {
        if approval_ids.len() < 2 {
            continue;
        }
        if existing_rule_covers(existing_rules, RuleEffect::Allow, &classes, now_ms)
            || existing_rule_covers(existing_rules, RuleEffect::Deny, &classes, now_ms)
        {
            continue;
        }
        let approval_ids: Vec<String> = approval_ids.into_iter().collect();
        suggestions.push(StandingRuleSuggestion {
            id: suggestion_id(relationship_id, &classes),
            relationship_id: relationship_id.to_string(),
            peer_agent_id: peer_agent_id.to_string(),
            peer_display_name: peer_display_name.to_string(),
            effect: RuleEffect::Allow,
            capabilities: RULE_CAPABILITIES.to_vec(),
            data_classes: classes,
            approved_count: approval_ids.len(),
            approval_ids,
            max_expiry_ms: now_ms.saturating_add(PROMOTION_RULE_TTL_MS),
        });
    }
    suggestions.sort_by(|a, b| {
        b.approved_count
            .cmp(&a.approved_count)
            .then_with(|| a.data_classes.join(",").cmp(&b.data_classes.join(",")))
    });
    suggestions
}
