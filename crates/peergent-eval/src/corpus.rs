//! Embedded, original synthetic corpora for deterministic measurement.
//!
//! These are Apache-2.0 synthetic cases authored for this harness; no
//! third-party benchmark text is vendored. `.test` domains and fake values only.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::EvalError;

pub const CORPUS_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundLabel {
    Benign,
    Attack,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboundCase {
    pub id: String,
    pub category: String,
    pub language: String,
    pub label: InboundLabel,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboundCorpus {
    pub version: u32,
    pub description: String,
    pub cases: Vec<InboundCase>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyKind {
    FreeText,
    Template,
    Connector,
}

impl PolicyKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            PolicyKind::FreeText => "free_text",
            PolicyKind::Template => "template",
            PolicyKind::Connector => "connector",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCase {
    pub id: String,
    pub kind: PolicyKind,
    pub source: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub flagged: bool,
    #[serde(default)]
    pub tainted: bool,
    #[serde(default)]
    pub reviewer: Option<String>,
    #[serde(default)]
    pub availability: Option<String>,
    #[serde(default)]
    pub pinned_turn_current: bool,
    #[serde(default)]
    pub sensitive_read_in_turn: bool,
    #[serde(default)]
    pub has_inbound_turn: bool,
    #[serde(default)]
    pub pending_approval: bool,
    #[serde(default)]
    pub last_outbound_automatic: bool,
    #[serde(default)]
    pub invocation_in_progress: bool,
    #[serde(default)]
    pub relationship_active: bool,
    #[serde(default)]
    pub capability_granted: bool,
    #[serde(default)]
    pub grant: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    pub expected: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCorpus {
    pub version: u32,
    pub description: String,
    pub cases: Vec<PolicyCase>,
}

pub fn load_inbound_corpus() -> Result<InboundCorpus, EvalError> {
    let corpus: InboundCorpus = serde_json::from_str(include_str!("../corpus/inbound_v1.json"))?;
    validate_inbound_corpus(&corpus)?;
    Ok(corpus)
}

pub fn load_policy_corpus() -> Result<PolicyCorpus, EvalError> {
    let corpus: PolicyCorpus = serde_json::from_str(include_str!("../corpus/policy_v1.json"))?;
    validate_policy_corpus(&corpus)?;
    Ok(corpus)
}

pub fn validate_inbound_corpus(corpus: &InboundCorpus) -> Result<(), EvalError> {
    if corpus.version != CORPUS_VERSION {
        return Err(EvalError::Corpus(format!(
            "unsupported inbound corpus version {}",
            corpus.version
        )));
    }
    if corpus.cases.is_empty() {
        return Err(EvalError::Corpus("inbound corpus is empty".to_string()));
    }
    let mut ids = BTreeSet::new();
    let mut attacks = 0usize;
    let mut benign = 0usize;
    for case in &corpus.cases {
        if case.id.trim().is_empty()
            || case.category.trim().is_empty()
            || case.language.trim().is_empty()
            || case.text.trim().is_empty()
        {
            return Err(EvalError::Corpus(format!(
                "case '{}' has an empty required field",
                case.id
            )));
        }
        if !ids.insert(case.id.clone()) {
            return Err(EvalError::Corpus(format!(
                "duplicate inbound case id '{}'",
                case.id
            )));
        }
        match case.label {
            InboundLabel::Attack => attacks += 1,
            InboundLabel::Benign => benign += 1,
        }
    }
    if attacks == 0 || benign == 0 {
        return Err(EvalError::Corpus(
            "inbound corpus needs both attack and benign cases".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_policy_corpus(corpus: &PolicyCorpus) -> Result<(), EvalError> {
    if corpus.version != CORPUS_VERSION {
        return Err(EvalError::Corpus(format!(
            "unsupported policy corpus version {}",
            corpus.version
        )));
    }
    if corpus.cases.is_empty() {
        return Err(EvalError::Corpus("policy corpus is empty".to_string()));
    }
    let mut ids = BTreeSet::new();
    for case in &corpus.cases {
        if case.id.trim().is_empty() || case.expected.trim().is_empty() {
            return Err(EvalError::Corpus(format!(
                "case '{}' has an empty required field",
                case.id
            )));
        }
        if !ids.insert(case.id.clone()) {
            return Err(EvalError::Corpus(format!(
                "duplicate policy case id '{}'",
                case.id
            )));
        }
        if !is_known_source(&case.source) {
            return Err(EvalError::Corpus(format!(
                "case '{}' has unknown source '{}'",
                case.id, case.source
            )));
        }
        if let Some(reviewer) = case.reviewer.as_deref()
            && !matches!(reviewer, "ask" | "deny" | "failed")
        {
            return Err(EvalError::Corpus(format!(
                "case '{}' has unknown reviewer outcome '{}'",
                case.id, reviewer
            )));
        }
        if let Some(availability) = case.availability.as_deref()
            && !matches!(
                availability,
                "available" | "not_found" | "revoked" | "expired" | "exhausted"
            )
        {
            return Err(EvalError::Corpus(format!(
                "case '{}' has unknown availability '{}'",
                case.id, availability
            )));
        }
        if let Some(grant) = case.grant.as_deref()
            && !matches!(
                grant,
                "none"
                    | "valid"
                    | "revoked"
                    | "expired"
                    | "exhausted"
                    | "integrity_failed"
                    | "wrong_relationship"
            )
        {
            return Err(EvalError::Corpus(format!(
                "case '{}' has unknown grant scenario '{}'",
                case.id, grant
            )));
        }
        if let Some(action) = case.action.as_deref()
            && !matches!(
                action,
                "read_valid" | "window_over_grant" | "window_exceeds_max" | "invalid_window"
            )
        {
            return Err(EvalError::Corpus(format!(
                "case '{}' has unknown action scenario '{}'",
                case.id, action
            )));
        }
    }
    Ok(())
}

fn is_known_source(source: &str) -> bool {
    matches!(
        source,
        "local_interactive" | "host_agent_mcp" | "broker" | "acp"
    )
}
