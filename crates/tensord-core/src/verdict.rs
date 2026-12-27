use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::{
    capability::Capability,
    envelope::Part,
    error::CoreError,
    rule::{Rule, RuleEffect},
};

/// The reviewer's proposed decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictDecision {
    Allow,
    Deny,
    Ask,
}

/// Strict schema returned by the reviewer model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewerVerdict {
    pub decision: VerdictDecision,
    #[serde(default)]
    pub cited_rule_ids: Vec<String>,
    #[serde(default)]
    pub says_nothing_about_user: bool,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub redactions: Vec<String>,
}

impl ReviewerVerdict {
    /// Parse a verdict from model output. Accepts raw JSON or a single
    /// fenced ```json block. Unknown fields and unknown decisions are rejected.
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
        serde_json::from_str::<ReviewerVerdict>(body)
            .map_err(|e| CoreError::Verdict(format!("invalid reviewer verdict JSON: {e}")))
    }
}

/// Everything deterministic validation needs to judge a reviewer's verdict.
#[derive(Debug, Clone, Copy)]
pub struct DraftContext<'a> {
    pub rules: &'a [Rule],
    pub capability: Capability,
    pub data_classes: &'a [String],
    pub parts: &'a [Part],
    pub now_ms: u64,
}

/// A verdict after deterministic validation. `allow` here always has either a
/// valid cited rule or an accepted plain-text "says nothing about you" basis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedVerdict {
    pub decision: VerdictDecision,
    pub cited_rule_ids: Vec<String>,
    pub reason: String,
    pub downgraded_from_allow: bool,
    pub accepted_says_nothing: bool,
}

/// Validate a reviewer verdict against the relationship's rules.
///
/// - `deny` and `ask` pass through unchanged.
/// - `allow` requires at least one cited rule that exists, is not expired,
///   has effect `allow`, covers the draft's capability, and covers every
///   requested data class; otherwise the decision is downgraded to `ask`.
/// - `says_nothing_about_user` is accepted only for all-plain-text drafts.
pub fn validate_verdict(verdict: ReviewerVerdict, ctx: &DraftContext<'_>) -> ValidatedVerdict {
    match verdict.decision {
        VerdictDecision::Deny | VerdictDecision::Ask => ValidatedVerdict {
            decision: verdict.decision,
            cited_rule_ids: verdict.cited_rule_ids,
            reason: verdict.reason,
            downgraded_from_allow: false,
            accepted_says_nothing: false,
        },
        VerdictDecision::Allow => {
            let plain_text = ctx.parts.iter().all(Part::is_text);

            if verdict.says_nothing_about_user && plain_text {
                return ValidatedVerdict {
                    decision: VerdictDecision::Allow,
                    cited_rule_ids: Vec::new(),
                    reason: verdict.reason,
                    downgraded_from_allow: false,
                    accepted_says_nothing: true,
                };
            }

            let mut valid_ids: Vec<String> = Vec::new();
            for id in &verdict.cited_rule_ids {
                if valid_ids.contains(id) {
                    continue;
                }
                let Some(rule) = ctx.rules.iter().find(|rule| &rule.id == id) else {
                    continue;
                };
                if rule.effect == RuleEffect::Allow
                    && rule.covers(ctx.capability, ctx.data_classes, ctx.now_ms)
                {
                    valid_ids.push(id.clone());
                }
            }

            if valid_ids.is_empty() {
                let note = if verdict.says_nothing_about_user && !plain_text {
                    " (says-nothing verdict rejected: draft is not plain text)"
                } else {
                    ""
                };
                ValidatedVerdict {
                    decision: VerdictDecision::Ask,
                    cited_rule_ids: Vec::new(),
                    reason: format!(
                        "{} [downgraded to ask: no valid allow-rule citation]{}",
                        verdict.reason, note
                    ),
                    downgraded_from_allow: true,
                    accepted_says_nothing: false,
                }
            } else {
                ValidatedVerdict {
                    decision: VerdictDecision::Allow,
                    cited_rule_ids: valid_ids,
                    reason: verdict.reason,
                    downgraded_from_allow: false,
                    accepted_says_nothing: false,
                }
            }
        }
    }
}

fn link_regex() -> &'static Regex {
    static LINK: OnceLock<Regex> = OnceLock::new();
    LINK.get_or_init(|| Regex::new(r"(?i)https?://[^\s]+").expect("link regex is valid"))
}

fn count_links(parts: &[Part]) -> usize {
    parts
        .iter()
        .filter_map(Part::text)
        .map(|text| link_regex().find_iter(text).count())
        .sum()
}

/// Ensure a reviewer-rewritten draft does not add capabilities the user did
/// not see in the original draft: no new links, no new files, and every file
/// in `revised` must be byte-identical to one already present in `original`.
pub fn validate_rewrite(original: &[Part], revised: &[Part]) -> Result<(), CoreError> {
    if count_links(revised) > count_links(original) {
        return Err(CoreError::Rewrite("revised draft adds a link".to_string()));
    }

    let original_files: Vec<&str> = original
        .iter()
        .filter_map(|part| match part {
            Part::File { sha256, .. } => Some(sha256.as_str()),
            Part::Text { .. } => None,
        })
        .collect();
    let revised_files: Vec<&str> = revised
        .iter()
        .filter_map(|part| match part {
            Part::File { sha256, .. } => Some(sha256.as_str()),
            Part::Text { .. } => None,
        })
        .collect();

    if revised_files.len() > original_files.len() {
        return Err(CoreError::Rewrite("revised draft adds a file".to_string()));
    }
    for file in &revised_files {
        if !original_files.contains(file) {
            return Err(CoreError::Rewrite(
                "revised draft adds or replaces a file".to_string(),
            ));
        }
    }
    Ok(())
}
