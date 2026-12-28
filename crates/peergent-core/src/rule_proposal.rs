use crate::{
    Capability, ExpiryBasis, MAX_RULE_TEXT_CHARS, ParsedRuleRequest, Rule, RuleConstraints,
    RuleEffect, RuleValidationError, ValidatedRuleFields, canonical_rule_text,
    validate_rule_fields,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum lifetime of a promoted standing rule (7 days).
pub const PROMOTION_RULE_TTL_MS: u64 = 7 * 24 * 3_600_000;

/// Lifecycle of a pending rule proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleProposalStatus {
    Pending,
    Confirmed,
    Rejected,
    Superseded,
}

impl RuleProposalStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Confirmed => "confirmed",
            Self::Rejected => "rejected",
            Self::Superseded => "superseded",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "confirmed" => Some(Self::Confirmed),
            "rejected" => Some(Self::Rejected),
            "superseded" => Some(Self::Superseded),
            _ => None,
        }
    }
}

impl std::fmt::Display for RuleProposalStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a rule proposal came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleProposalOrigin {
    Authoring,
    Setup { option: u8 },
    Promotion { approval_ids: Vec<String> },
    Edit { previous_proposal_id: String },
}

/// Origin wire label used in audit/card details.
pub fn origin_label(origin: &RuleProposalOrigin) -> &'static str {
    match origin {
        RuleProposalOrigin::Authoring => "authoring",
        RuleProposalOrigin::Setup { .. } => "setup",
        RuleProposalOrigin::Promotion { .. } => "promotion",
        RuleProposalOrigin::Edit { .. } => "edit",
    }
}

/// Authority envelope a proposal may not widen beyond.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleScopeLimit {
    pub effect: RuleEffect,
    pub capabilities: Vec<Capability>,
    pub data_classes: Vec<String>,
    pub expires_at_ms: Option<u64>,
    pub allow_permanent: bool,
}

/// A deterministic, hash-pinned rule preview awaiting explicit confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleProposal {
    pub id: String,
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub peer_display_name: String,
    pub status: RuleProposalStatus,
    pub origin: RuleProposalOrigin,
    #[serde(default)]
    pub setup_group: Option<String>,
    pub original_request: String,
    pub effect: RuleEffect,
    pub capabilities: Vec<Capability>,
    pub data_classes: Vec<String>,
    pub constraints: RuleConstraints,
    pub expires_at_ms: Option<u64>,
    pub expiry_basis: ExpiryBasis,
    pub rule_text: String,
    pub source_message_id: String,
    pub source_quote_hash: String,
    pub scope_limit: RuleScopeLimit,
    pub replaces: Option<String>,
    pub created_at_ms: u64,
    #[serde(default)]
    pub resolved_at_ms: Option<u64>,
    #[serde(default)]
    pub confirmed_rule_id: Option<String>,
}

impl ParsedRuleRequest {
    /// Scope envelope equal to the parsed request (including effect).
    pub fn scope_limit(&self) -> RuleScopeLimit {
        RuleScopeLimit {
            effect: self.effect,
            capabilities: self.capabilities.clone(),
            data_classes: self.data_classes.clone(),
            expires_at_ms: self.expires_at_ms,
            allow_permanent: self.expiry_basis == ExpiryBasis::Permanent,
        }
    }
}

#[derive(Serialize)]
struct ScopeLimitHashPayload<'a> {
    effect: RuleEffect,
    capabilities: Vec<&'static str>,
    data_classes: &'a [String],
    expires_at_ms: Option<u64>,
    allow_permanent: bool,
}

#[derive(Serialize)]
struct ProposalHashPayload<'a> {
    v: u8,
    id: &'a str,
    relationship_id: &'a str,
    peer_agent_id: &'a str,
    origin: &'a RuleProposalOrigin,
    setup_group: Option<&'a str>,
    original_request: &'a str,
    effect: RuleEffect,
    capabilities: Vec<&'static str>,
    data_classes: &'a [String],
    constraints: &'a RuleConstraints,
    expires_at_ms: Option<u64>,
    expiry_basis: ExpiryBasis,
    rule_text: &'a str,
    source_message_id: &'a str,
    source_quote_hash: &'a str,
    scope_limit: ScopeLimitHashPayload<'a>,
    replaces: Option<&'a str>,
    created_at_ms: u64,
}

fn wire_capabilities(capabilities: &[Capability]) -> Vec<&'static str> {
    capabilities.iter().map(|cap| cap.as_str()).collect()
}

impl RuleProposal {
    /// Pinned canonical hash over every authority-bearing field (spec §6.1).
    pub fn proposal_hash(&self) -> String {
        let payload = ProposalHashPayload {
            v: 1,
            id: &self.id,
            relationship_id: &self.relationship_id,
            peer_agent_id: &self.peer_agent_id,
            origin: &self.origin,
            setup_group: self.setup_group.as_deref(),
            original_request: &self.original_request,
            effect: self.effect,
            capabilities: wire_capabilities(&self.capabilities),
            data_classes: &self.data_classes,
            constraints: &self.constraints,
            expires_at_ms: self.expires_at_ms,
            expiry_basis: self.expiry_basis,
            rule_text: &self.rule_text,
            source_message_id: &self.source_message_id,
            source_quote_hash: &self.source_quote_hash,
            scope_limit: ScopeLimitHashPayload {
                effect: self.scope_limit.effect,
                capabilities: wire_capabilities(&self.scope_limit.capabilities),
                data_classes: &self.scope_limit.data_classes,
                expires_at_ms: self.scope_limit.expires_at_ms,
                allow_permanent: self.scope_limit.allow_permanent,
            },
            replaces: self.replaces.as_deref(),
            created_at_ms: self.created_at_ms,
        };
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(b"peergent/rule-proposal-hash/v1\0");
        hasher.update(bytes);
        format!("sha256:{}", hex::encode(hasher.finalize()))
    }

    /// Validate the proposal against its own scope limit at `now_ms`.
    pub fn validate(&self, now_ms: u64) -> Result<(), RuleValidationError> {
        validate_rule_proposal(self, now_ms).map(|_| ())
    }

    /// Convert a valid proposal into a persistable rule.
    pub fn to_rule(
        &self,
        rule_id: impl Into<String>,
        now_ms: u64,
    ) -> Result<Rule, RuleValidationError> {
        validate_rule_proposal(self, now_ms)?;
        Ok(Rule {
            id: rule_id.into(),
            relationship_id: self.relationship_id.clone(),
            effect: self.effect,
            capabilities: self.capabilities.clone(),
            data_classes: self.data_classes.clone(),
            constraints: self.constraints.clone(),
            text: self.rule_text.clone(),
            source_quote_hash: Some(self.source_quote_hash.clone()),
            created_at_ms: now_ms,
            expires_at_ms: self.expires_at_ms,
        })
    }
}

fn validate_proposal_structure(proposal: &RuleProposal) -> Result<(), RuleValidationError> {
    let request = proposal.original_request.trim();
    if request.is_empty() {
        return Err(RuleValidationError::EmptyText);
    }
    if request.chars().count() > MAX_RULE_TEXT_CHARS {
        return Err(RuleValidationError::TextTooLong);
    }
    if request.chars().any(char::is_control) {
        return Err(RuleValidationError::ControlCharacter);
    }
    if !proposal.source_quote_hash.starts_with("sha256:") || proposal.source_quote_hash.len() != 71
    {
        return Err(RuleValidationError::InvalidRuleText);
    }
    match &proposal.origin {
        RuleProposalOrigin::Authoring | RuleProposalOrigin::Promotion { .. } => {
            if proposal.setup_group.is_some() || proposal.replaces.is_some() {
                return Err(RuleValidationError::InvalidOrigin);
            }
        }
        RuleProposalOrigin::Setup { option } => {
            if !(1..=3).contains(option)
                || !proposal.setup_group.as_deref().is_some_and(|group| {
                    group.starts_with("setup_") && group.len() > "setup_".len()
                })
            {
                return Err(RuleValidationError::InvalidSetupGroup);
            }
            if proposal.replaces.is_some() {
                return Err(RuleValidationError::InvalidOrigin);
            }
        }
        RuleProposalOrigin::Edit {
            previous_proposal_id,
        } => {
            if proposal.replaces.as_deref() != Some(previous_proposal_id.as_str()) {
                return Err(RuleValidationError::InvalidOrigin);
            }
        }
    }
    Ok(())
}

/// Validate a proposal against its own scope limit at `now_ms`.
pub fn validate_rule_proposal(
    proposal: &RuleProposal,
    now_ms: u64,
) -> Result<ValidatedRuleFields, RuleValidationError> {
    validate_rule_scope_against_limit(proposal, &proposal.scope_limit, now_ms)?;
    validate_proposal_structure(proposal)?;
    // Run the base validation once more to return canonical validated fields.
    validate_rule_fields(
        &proposal.capabilities,
        &proposal.data_classes,
        &proposal.constraints,
        proposal.expires_at_ms,
        &proposal.rule_text,
        now_ms,
    )
}

/// Validate a proposal against an explicit authority envelope.
pub fn validate_rule_scope_against_limit(
    proposal: &RuleProposal,
    limit: &RuleScopeLimit,
    now_ms: u64,
) -> Result<(), RuleValidationError> {
    validate_rule_fields(
        &proposal.capabilities,
        &proposal.data_classes,
        &proposal.constraints,
        proposal.expires_at_ms,
        &proposal.rule_text,
        now_ms,
    )?;

    if proposal.effect != limit.effect {
        return Err(RuleValidationError::ScopeWidened {
            field: "effect",
            attempted: proposal.effect.as_str().to_string(),
            allowed: limit.effect.as_str().to_string(),
        });
    }
    if let Some(capability) = proposal
        .capabilities
        .iter()
        .find(|cap| !limit.capabilities.contains(cap))
    {
        return Err(RuleValidationError::ScopeWidened {
            field: "capabilities",
            attempted: capability.as_str().to_string(),
            allowed: limit
                .capabilities
                .iter()
                .map(|cap| cap.as_str())
                .collect::<Vec<_>>()
                .join(","),
        });
    }
    if let Some(class) = proposal
        .data_classes
        .iter()
        .find(|class| !limit.data_classes.contains(class))
    {
        return Err(RuleValidationError::ScopeWidened {
            field: "data_classes",
            attempted: class.clone(),
            allowed: limit.data_classes.join(","),
        });
    }

    match (
        proposal.expires_at_ms,
        limit.expires_at_ms,
        limit.allow_permanent,
    ) {
        (Some(_), None, _) => {
            return Err(RuleValidationError::ScopeWidened {
                field: "expiry",
                attempted: "temporary".to_string(),
                allowed: "permanent".to_string(),
            });
        }
        (Some(expiry), Some(max), _) if expiry > max => {
            return Err(RuleValidationError::ScopeWidened {
                field: "expiry",
                attempted: expiry.to_string(),
                allowed: max.to_string(),
            });
        }
        (Some(_), Some(_), _) => {}
        (None, Some(_), true) => {}
        (None, Some(_), false) => return Err(RuleValidationError::PermanentNotAllowed),
        (None, None, true) => {}
        (None, None, false) => {
            return Err(RuleValidationError::ScopeWidened {
                field: "expiry",
                attempted: "none".to_string(),
                allowed: "none".to_string(),
            });
        }
    }

    match proposal.expiry_basis {
        ExpiryBasis::Permanent => {
            if proposal.expires_at_ms.is_some() {
                return Err(RuleValidationError::InvalidExpiryBasis);
            }
        }
        ExpiryBasis::Default24h => {
            let expected = proposal
                .created_at_ms
                .checked_add(crate::DEFAULT_RULE_TTL_MS);
            if proposal.expires_at_ms != expected {
                return Err(RuleValidationError::InvalidExpiryBasis);
            }
        }
        ExpiryBasis::Explicit => {
            if proposal.expires_at_ms.is_none() {
                return Err(RuleValidationError::InvalidExpiryBasis);
            }
        }
    }

    if proposal.rule_text != canonical_rule_text(proposal.effect, &proposal.data_classes) {
        return Err(RuleValidationError::InvalidRuleText);
    }
    if proposal
        .expires_at_ms
        .is_some_and(|expiry| expiry <= now_ms)
    {
        return Err(RuleValidationError::Expired);
    }
    Ok(())
}
