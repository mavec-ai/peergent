use serde::{Deserialize, Serialize};

use crate::capability::Capability;

/// What a sharing rule allows the reviewer to conclude.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    Allow,
    Deny,
    Ask,
}

impl RuleEffect {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Ask => "ask",
        }
    }
}

impl std::fmt::Display for RuleEffect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Optional limits attached to a rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleConstraints {
    /// Inclusive lower bound (ms since Unix epoch).
    #[serde(default)]
    pub time_window_start_ms: Option<u64>,
    /// Exclusive upper bound (ms since Unix epoch).
    #[serde(default)]
    pub time_window_end_ms: Option<u64>,
}

/// A per-relationship sharing rule.
///
/// `allow` rules are the only rules that can justify an automatic `allow`
/// verdict. Rules with no data classes only cover drafts with no data classes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub relationship_id: String,
    pub effect: RuleEffect,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    #[serde(default)]
    pub data_classes: Vec<String>,
    #[serde(default)]
    pub constraints: RuleConstraints,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub source_quote_hash: Option<String>,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
}

impl Rule {
    /// True when the rule's expiry has passed (or equals `now_ms`).
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_some_and(|expires| now_ms >= expires)
    }

    fn within_time_window(&self, now_ms: u64) -> bool {
        if let Some(start) = self.constraints.time_window_start_ms
            && now_ms < start
        {
            return false;
        }
        if let Some(end) = self.constraints.time_window_end_ms
            && now_ms >= end
        {
            return false;
        }
        true
    }

    /// Whether this rule (ignoring its effect) covers a draft with `capability`
    /// and `data_classes` at `now_ms`.
    ///
    /// Every requested data class must be explicitly listed by the rule.
    /// A rule with no data classes therefore only covers drafts with none.
    pub fn covers(&self, capability: Capability, data_classes: &[String], now_ms: u64) -> bool {
        if self.is_expired(now_ms) || !self.within_time_window(now_ms) {
            return false;
        }
        if !self.capabilities.contains(&capability) {
            return false;
        }
        data_classes
            .iter()
            .all(|requested| self.data_classes.iter().any(|allowed| allowed == requested))
    }
}
