use peergent_core::{
    Approval, ApprovalStatus, CitationError, ExpiryBasis, PROMOTION_RULE_TTL_MS, ParsedRuleRequest,
    RULE_CONFIRMATION_MAX_AGE_MS, RelationshipMode, RelationshipState, Rule, RuleConstraints,
    RuleEffect, RuleProposal, RuleProposalOrigin, RuleProposalStatus, RuleScopeLimit,
    RuleValidationError, SetupCandidate, StandingRuleSuggestion, TrustPreset, UserMessage,
    UserMessageKind, canonical_rule_text, origin_label, parse_rule_request, setup_rule_candidates,
    standing_rule_suggestions as core_standing_rule_suggestions, validate_rule_proposal,
    validate_user_message_text, verify_rule_confirmation,
};
use peergent_store::{ConfirmRuleProposalOutcome, StoredRelationship};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{daemon::Daemon, error::DaemonError, util::now_ms};

const PROMOTION_REQUEST_TEXT: &str = "Promote repeated approvals to a bounded standing rule.";

/// One setup option plus whether an existing active rule already covers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupOptionView {
    pub proposal: RuleProposal,
    pub already_covered: bool,
}

/// Complete deterministic per-connection setup view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupOptionsView {
    pub relationship_id: String,
    pub peer_agent_id: String,
    pub peer_display_name: String,
    pub preset: TrustPreset,
    pub mode: RelationshipMode,
    pub existing_rule_count: usize,
    pub pending_approval_count: usize,
    pub direct_mode_warning: bool,
    pub expired_pending_count: usize,
    pub options: Vec<SetupOptionView>,
}

fn check_source_message(
    message: &UserMessage,
    relationship_id: &str,
    expected_kind: UserMessageKind,
    now: u64,
    require_recent: bool,
) -> Result<(), DaemonError> {
    if message.relationship_id != relationship_id || message.kind != expected_kind {
        return Err(DaemonError::InvalidRequest(
            "user message kind or relationship is not valid for this action".to_string(),
        ));
    }
    if message.created_at_ms > now {
        return Err(DaemonError::InvalidRequest(
            "user message timestamp is in the future".to_string(),
        ));
    }
    if require_recent && now - message.created_at_ms > RULE_CONFIRMATION_MAX_AGE_MS {
        return Err(DaemonError::InvalidRequest(
            "user message is too old for this action; repeat the command".to_string(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_proposal(
    peer: &StoredRelationship,
    source: &UserMessage,
    original_request: String,
    effect: RuleEffect,
    capabilities: Vec<peergent_core::Capability>,
    data_classes: Vec<String>,
    expires_at_ms: Option<u64>,
    expiry_basis: ExpiryBasis,
    rule_text: String,
    origin: RuleProposalOrigin,
    setup_group: Option<String>,
    replaces: Option<String>,
    now: u64,
) -> RuleProposal {
    let scope_limit = RuleScopeLimit {
        effect,
        capabilities: capabilities.clone(),
        data_classes: data_classes.clone(),
        expires_at_ms,
        allow_permanent: expiry_basis == ExpiryBasis::Permanent,
    };
    RuleProposal {
        id: format!("rprop_{}", uuid::Uuid::new_v4().simple()),
        relationship_id: peer.relationship.id.clone(),
        peer_agent_id: peer.relationship.peer_agent_id.clone(),
        peer_display_name: peer.relationship.peer_display_name.clone(),
        status: RuleProposalStatus::Pending,
        origin,
        setup_group,
        original_request,
        effect,
        capabilities,
        data_classes,
        constraints: RuleConstraints::default(),
        expires_at_ms,
        expiry_basis,
        rule_text,
        source_message_id: source.id.clone(),
        source_quote_hash: source.quote_hash(),
        scope_limit,
        replaces,
        created_at_ms: now,
        resolved_at_ms: None,
        confirmed_rule_id: None,
    }
}

fn proposal_from_parsed(
    peer: &StoredRelationship,
    source: &UserMessage,
    parsed: ParsedRuleRequest,
    origin: RuleProposalOrigin,
    setup_group: Option<String>,
    replaces: Option<String>,
    now: u64,
) -> RuleProposal {
    build_proposal(
        peer,
        source,
        source.text.clone(),
        parsed.effect,
        parsed.capabilities,
        parsed.data_classes,
        parsed.expires_at_ms,
        parsed.expiry_basis,
        parsed.rule_text,
        origin,
        setup_group,
        replaces,
        now,
    )
}

fn proposal_created_detail(proposal: &RuleProposal) -> serde_json::Value {
    let mut detail = json!({
        "proposal_id": proposal.id,
        "proposal_hash": proposal.proposal_hash(),
        "rel_id": proposal.relationship_id,
        "origin": origin_label(&proposal.origin),
        "effect": proposal.effect,
        "capabilities": proposal.capabilities,
        "data_classes": proposal.data_classes,
        "expires_at_ms": proposal.expires_at_ms,
        "expiry_basis": proposal.expiry_basis.as_str(),
        "source_message_id": proposal.source_message_id,
        "source_quote_hash": proposal.source_quote_hash,
        "replaces": proposal.replaces,
    });
    match &proposal.origin {
        RuleProposalOrigin::Promotion { approval_ids } => {
            detail["approval_ids"] = json!(approval_ids);
        }
        RuleProposalOrigin::Setup { option } => {
            detail["option"] = json!(option);
        }
        RuleProposalOrigin::Edit {
            previous_proposal_id,
        } => {
            detail["previous_proposal_id"] = json!(previous_proposal_id);
        }
        RuleProposalOrigin::Authoring => {}
    }
    if let Some(group) = &proposal.setup_group {
        detail["setup_group"] = json!(group);
    }
    detail
}

impl Daemon {
    /// Fetch any approval (pending or resolved) for human card rendering.
    pub fn approval(&self, approval_id: &str) -> Result<Option<Approval>, DaemonError> {
        Ok(self.lock_store()?.get_approval(approval_id)?)
    }

    /// All relationship IDs ever recorded for a peer (all states), for audit filtering.
    pub fn peer_relationship_ids(&self, peer_agent_id: &str) -> Result<Vec<String>, DaemonError> {
        Ok(self
            .lock_store()?
            .list_relationships_for_peer(peer_agent_id)?
            .into_iter()
            .map(|stored| stored.relationship.id)
            .collect())
    }

    /// Record a locally authored human message in the closed consent-context table.
    #[allow(clippy::too_many_arguments)]
    pub fn record_user_message(
        &self,
        peer_agent_id: &str,
        text: &str,
        kind: UserMessageKind,
        reply_to_approval_id: Option<&str>,
        reply_to_proposal_id: Option<&str>,
        now: u64,
    ) -> Result<UserMessage, DaemonError> {
        let peer = self.peer(peer_agent_id)?;
        if peer.relationship.state != RelationshipState::Active {
            return Err(DaemonError::RelationshipNotActive);
        }
        let text = validate_user_message_text(text).map_err(|err| {
            DaemonError::InvalidRequest(format!("invalid user message: {}", err.code()))
        })?;
        if reply_to_approval_id.is_some() && reply_to_proposal_id.is_some() {
            return Err(DaemonError::InvalidRequest(
                "a user message may not bind both an approval and a rule proposal".to_string(),
            ));
        }
        match kind {
            UserMessageKind::ApprovalReply => {
                if reply_to_proposal_id.is_some() {
                    return Err(DaemonError::InvalidRequest(
                        "approval_reply cannot bind a rule proposal".to_string(),
                    ));
                }
                let Some(approval_id) = reply_to_approval_id else {
                    return Err(DaemonError::InvalidRequest(
                        "approval_reply requires reply_to_approval_id".to_string(),
                    ));
                };
                let approval = self
                    .lock_store()?
                    .get_approval(approval_id)?
                    .ok_or_else(|| DaemonError::ApprovalNotFound(approval_id.to_string()))?;
                if approval.relationship_id != peer.relationship.id
                    || approval.peer_agent_id != peer.relationship.peer_agent_id
                {
                    return Err(DaemonError::InvalidRequest(
                        "approval belongs to another relationship".to_string(),
                    ));
                }
            }
            UserMessageKind::ChatMessage
            | UserMessageKind::RuleRequest
            | UserMessageKind::SetupRequest
            | UserMessageKind::PromotionRequest => {
                if reply_to_approval_id.is_some() || reply_to_proposal_id.is_some() {
                    return Err(DaemonError::InvalidRequest(format!(
                        "{} must not carry a reply binding",
                        kind.as_str()
                    )));
                }
            }
            UserMessageKind::RuleEditRequest | UserMessageKind::RuleConfirmation => {
                if reply_to_approval_id.is_some() {
                    return Err(DaemonError::InvalidRequest(format!(
                        "{} cannot bind an approval",
                        kind.as_str()
                    )));
                }
                let Some(proposal_id) = reply_to_proposal_id else {
                    return Err(DaemonError::InvalidRequest(format!(
                        "{} requires reply_to_proposal_id",
                        kind.as_str()
                    )));
                };
                let proposal = self
                    .lock_store()?
                    .get_rule_proposal(proposal_id)?
                    .ok_or_else(|| DaemonError::RuleProposalNotFound(proposal_id.to_string()))?;
                if proposal.relationship_id != peer.relationship.id {
                    return Err(DaemonError::InvalidRequest(
                        "rule proposal belongs to another relationship".to_string(),
                    ));
                }
            }
        }
        let message = UserMessage {
            id: format!("umsg_{}", uuid::Uuid::new_v4().simple()),
            relationship_id: peer.relationship.id.clone(),
            peer_agent_id: peer.relationship.peer_agent_id.clone(),
            kind,
            text,
            created_at_ms: now,
            reply_to_approval_id: reply_to_approval_id.map(str::to_string),
            reply_to_proposal_id: reply_to_proposal_id.map(str::to_string),
        };
        self.lock_store()?.insert_user_message(&message)?;
        Ok(message)
    }

    /// List local human messages for the peer's current relationship (oldest first).
    pub fn user_messages(&self, peer_agent_id: &str) -> Result<Vec<UserMessage>, DaemonError> {
        let peer = self.peer(peer_agent_id)?;
        Ok(self
            .lock_store()?
            .list_user_messages(&peer.relationship.id, None)?)
    }

    /// Fetch one local human message by id.
    pub fn user_message(&self, id: &str) -> Result<Option<UserMessage>, DaemonError> {
        Ok(self.lock_store()?.get_user_message(id)?)
    }

    fn require_pending_message(
        &self,
        message_id: &str,
        relationship_id: &str,
    ) -> Result<UserMessage, DaemonError> {
        let message = self
            .user_message(message_id)?
            .ok_or_else(|| DaemonError::InvalidRequest("unknown user message".to_string()))?;
        if message.relationship_id != relationship_id {
            return Err(DaemonError::InvalidRequest(
                "user message belongs to another relationship".to_string(),
            ));
        }
        Ok(message)
    }

    /// Parse a recorded rule request into a pending proposal (nothing active).
    pub fn propose_rule_from_message(
        &self,
        peer_agent_id: &str,
        message_id: &str,
        now: u64,
    ) -> Result<RuleProposal, DaemonError> {
        let peer = self.peer(peer_agent_id)?;
        if peer.relationship.state != RelationshipState::Active {
            return Err(DaemonError::RelationshipNotActive);
        }
        let message = self.require_pending_message(message_id, &peer.relationship.id)?;
        check_source_message(
            &message,
            &peer.relationship.id,
            UserMessageKind::RuleRequest,
            now,
            false,
        )?;
        let parsed = parse_rule_request(&message.text, now)?;
        let proposal = proposal_from_parsed(
            &peer,
            &message,
            parsed,
            RuleProposalOrigin::Authoring,
            None,
            None,
            now,
        );
        validate_rule_proposal(&proposal, now)?;
        self.lock_store()?.insert_rule_proposal(&proposal)?;
        self.audit(
            "rule_proposal_created",
            proposal_created_detail(&proposal),
            now,
        )?;
        Ok(proposal)
    }

    /// Create a new pending revision of a proposal from a reply-bound edit request.
    pub fn edit_rule_proposal(
        &self,
        previous_id: &str,
        message_id: &str,
        now: u64,
    ) -> Result<RuleProposal, DaemonError> {
        let previous = self
            .rule_proposal(previous_id)?
            .ok_or_else(|| DaemonError::RuleProposalNotFound(previous_id.to_string()))?;
        let peer = self.peer(&previous.peer_agent_id)?;
        if peer.relationship.state != RelationshipState::Active
            || peer.relationship.id != previous.relationship_id
        {
            return Err(DaemonError::RelationshipNotActive);
        }
        if previous.status != RuleProposalStatus::Pending {
            return Err(DaemonError::RuleProposalAlreadyResolved(
                previous_id.to_string(),
            ));
        }
        if previous.expires_at_ms.is_some_and(|expiry| expiry <= now) {
            return Err(DaemonError::RuleValidation(RuleValidationError::Expired));
        }
        let message = self.require_pending_message(message_id, &previous.relationship_id)?;
        check_source_message(
            &message,
            &previous.relationship_id,
            UserMessageKind::RuleEditRequest,
            now,
            false,
        )?;
        if message.reply_to_proposal_id.as_deref() != Some(previous.id.as_str())
            || message.created_at_ms < previous.created_at_ms
        {
            return Err(DaemonError::InvalidRequest(
                "edit request must reply to the proposal and follow it".to_string(),
            ));
        }
        let parsed = parse_rule_request(&message.text, now)?;
        let proposal = proposal_from_parsed(
            &peer,
            &message,
            parsed,
            RuleProposalOrigin::Edit {
                previous_proposal_id: previous.id.clone(),
            },
            previous.setup_group.clone(),
            Some(previous.id.clone()),
            now,
        );
        validate_rule_proposal(&proposal, now)?;
        let updated_previous = self
            .lock_store()?
            .supersede_and_insert_rule_proposal(&previous.id, &proposal, now)?
            .ok_or_else(|| DaemonError::RuleProposalAlreadyResolved(previous.id.clone()))?;
        self.audit(
            "rule_proposal_edited",
            json!({
                "old_proposal_id": updated_previous.id,
                "old_proposal_hash": updated_previous.proposal_hash(),
                "new_proposal_id": proposal.id,
                "new_proposal_hash": proposal.proposal_hash(),
                "rel_id": proposal.relationship_id,
            }),
            now,
        )?;
        Ok(proposal)
    }

    /// Reject a pending proposal (discard preview; no authority created).
    pub fn reject_rule_proposal(
        &self,
        proposal_id: &str,
        now: u64,
    ) -> Result<RuleProposal, DaemonError> {
        let proposal = self
            .rule_proposal(proposal_id)?
            .ok_or_else(|| DaemonError::RuleProposalNotFound(proposal_id.to_string()))?;
        if proposal.status != RuleProposalStatus::Pending {
            return Err(DaemonError::RuleProposalAlreadyResolved(
                proposal_id.to_string(),
            ));
        }
        let rejected = self
            .lock_store()?
            .reject_rule_proposal(proposal_id, now)?
            .ok_or_else(|| DaemonError::RuleProposalAlreadyResolved(proposal_id.to_string()))?;
        self.audit(
            "rule_proposal_rejected",
            json!({"proposal_id": rejected.id, "rel_id": rejected.relationship_id}),
            now,
        )?;
        Ok(rejected)
    }

    /// List all proposals for the peer's current relationship, newest first.
    pub fn rule_proposals(&self, peer_agent_id: &str) -> Result<Vec<RuleProposal>, DaemonError> {
        let peer = self.peer(peer_agent_id)?;
        Ok(self
            .lock_store()?
            .list_rule_proposals(&peer.relationship.id, None)?)
    }

    /// Fetch one proposal by id.
    pub fn rule_proposal(&self, proposal_id: &str) -> Result<Option<RuleProposal>, DaemonError> {
        Ok(self.lock_store()?.get_rule_proposal(proposal_id)?)
    }

    /// Confirm a proposal using the daemon's authoritative wall clock.
    pub fn confirm_rule_proposal(
        &self,
        proposal_id: &str,
        expected_hash: &str,
        confirmation_message_id: &str,
    ) -> Result<Rule, DaemonError> {
        let now = now_ms();
        self.confirm_rule_proposal_at(proposal_id, expected_hash, confirmation_message_id, now)
    }

    pub(crate) fn confirm_rule_proposal_at(
        &self,
        proposal_id: &str,
        expected_hash: &str,
        confirmation_message_id: &str,
        now: u64,
    ) -> Result<Rule, DaemonError> {
        let proposal = self
            .rule_proposal(proposal_id)?
            .ok_or_else(|| DaemonError::RuleProposalNotFound(proposal_id.to_string()))?;
        if proposal.status != RuleProposalStatus::Pending {
            let _ = self.audit(
                "rule_confirmation_rejected",
                json!({
                    "proposal_id": proposal.id,
                    "rel_id": proposal.relationship_id,
                    "reason": "proposal_not_pending",
                }),
                now,
            );
            return Err(DaemonError::RuleProposalAlreadyResolved(
                proposal_id.to_string(),
            ));
        }
        let actual_hash = proposal.proposal_hash();
        if expected_hash != actual_hash {
            let _ = self.audit(
                "rule_confirmation_rejected",
                json!({
                    "proposal_id": proposal.id,
                    "rel_id": proposal.relationship_id,
                    "reason": "hash_mismatch",
                }),
                now,
            );
            return Err(DaemonError::RuleProposalHashMismatch {
                expected: expected_hash.to_string(),
                actual: actual_hash,
            });
        }
        let message = match self.user_message(confirmation_message_id)? {
            Some(message) => message,
            None => {
                let _ = self.audit(
                    "rule_confirmation_rejected",
                    json!({
                        "proposal_id": proposal.id,
                        "rel_id": proposal.relationship_id,
                        "reason": "unknown_citation",
                    }),
                    now,
                );
                return Err(DaemonError::RuleConfirmationCitation(
                    CitationError::UnknownCitation,
                ));
            }
        };
        let verified = verify_rule_confirmation(
            &message,
            &proposal.relationship_id,
            &proposal.id,
            proposal.created_at_ms,
            now,
        )
        .map_err(|err| {
            let _ = self.audit(
                "rule_confirmation_rejected",
                json!({
                    "proposal_id": proposal.id,
                    "rel_id": proposal.relationship_id,
                    "reason": err.code(),
                }),
                now,
            );
            DaemonError::RuleConfirmationCitation(err)
        })?;
        let live_active = {
            let store = self.lock_store()?;
            store
                .get_relationship(&proposal.relationship_id)?
                .is_some_and(|stored| {
                    stored.relationship.state == RelationshipState::Active
                        && stored.relationship.peer_agent_id == proposal.peer_agent_id
                })
        };
        if !live_active {
            let _ = self.audit(
                "rule_confirmation_rejected",
                json!({
                    "proposal_id": proposal.id,
                    "rel_id": proposal.relationship_id,
                    "reason": "relationship_inactive",
                }),
                now,
            );
            return Err(DaemonError::RelationshipNotActive);
        }
        if let Err(err) = validate_rule_proposal(&proposal, now) {
            let _ = self.audit(
                "rule_confirmation_rejected",
                json!({
                    "proposal_id": proposal.id,
                    "rel_id": proposal.relationship_id,
                    "reason": err.code(),
                }),
                now,
            );
            return Err(DaemonError::RuleValidation(err));
        }
        let rule = proposal
            .to_rule(format!("rule_{}", uuid::Uuid::new_v4().simple()), now)
            .map_err(|err| {
                let _ = self.audit(
                    "rule_confirmation_rejected",
                    json!({
                        "proposal_id": proposal.id,
                        "rel_id": proposal.relationship_id,
                        "reason": err.code(),
                    }),
                    now,
                );
                DaemonError::RuleValidation(err)
            })?;
        let outcome = self
            .lock_store()?
            .confirm_rule_proposal(&proposal.id, &rule, now)?;
        match outcome {
            ConfirmRuleProposalOutcome::Confirmed {
                proposal: confirmed,
                rule,
                superseded_setup,
            } => {
                for sibling in &superseded_setup {
                    self.audit(
                        "rule_proposal_superseded",
                        json!({
                            "proposal_id": sibling.id,
                            "proposal_hash": sibling.proposal_hash(),
                            "rel_id": sibling.relationship_id,
                            "reason": "setup_option_confirmed",
                        }),
                        now,
                    )?;
                }
                self.audit(
                    "rule_confirmed",
                    json!({
                        "rule_id": rule.id,
                        "proposal_id": confirmed.id,
                        "proposal_hash": confirmed.proposal_hash(),
                        "rel_id": confirmed.relationship_id,
                        "origin": origin_label(&confirmed.origin),
                        "effect": confirmed.effect,
                        "capabilities": confirmed.capabilities,
                        "data_classes": confirmed.data_classes,
                        "expires_at_ms": confirmed.expires_at_ms,
                        "source_message_id": confirmed.source_message_id,
                        "source_quote_hash": confirmed.source_quote_hash,
                        "confirmation_message_id": verified.message_id,
                        "confirmation_quote_hash": verified.quote_hash,
                    }),
                    now,
                )?;
                Ok(rule)
            }
            ConfirmRuleProposalOutcome::NotPending => {
                let _ = self.audit(
                    "rule_confirmation_rejected",
                    json!({
                        "proposal_id": proposal.id,
                        "rel_id": proposal.relationship_id,
                        "reason": "proposal_not_pending",
                    }),
                    now,
                );
                Err(DaemonError::RuleProposalAlreadyResolved(proposal.id))
            }
            ConfirmRuleProposalOutcome::RelationshipInactive => {
                let _ = self.audit(
                    "rule_confirmation_rejected",
                    json!({
                        "proposal_id": proposal.id,
                        "rel_id": proposal.relationship_id,
                        "reason": "relationship_inactive",
                    }),
                    now,
                );
                Err(DaemonError::RelationshipNotActive)
            }
        }
    }

    fn setup_proposal(
        peer: &StoredRelationship,
        source: &UserMessage,
        candidate: &SetupCandidate,
        setup_group: &str,
        now: u64,
    ) -> RuleProposal {
        build_proposal(
            peer,
            source,
            candidate.description.clone(),
            candidate.effect,
            candidate.capabilities.clone(),
            candidate.data_classes.clone(),
            Some(candidate.expires_at_ms),
            candidate.expiry_basis,
            candidate.rule_text.clone(),
            RuleProposalOrigin::Setup {
                option: candidate.option,
            },
            Some(setup_group.to_string()),
            None,
            now,
        )
    }

    /// Create 2–3 tailored, bounded pending setup options. No rule is created.
    pub fn create_setup_options(
        &self,
        peer_agent_id: &str,
        request_message_id: &str,
        now: u64,
    ) -> Result<SetupOptionsView, DaemonError> {
        let peer = self.peer(peer_agent_id)?;
        if peer.relationship.state != RelationshipState::Active {
            return Err(DaemonError::RelationshipNotActive);
        }
        let message = self.require_pending_message(request_message_id, &peer.relationship.id)?;
        check_source_message(
            &message,
            &peer.relationship.id,
            UserMessageKind::SetupRequest,
            now,
            true,
        )?;
        let (existing_rules, pending_approval_count, expired_pending_count) = {
            let store = self.lock_store()?;
            let rules: Vec<Rule> = store
                .list_rules(&peer.relationship.id)?
                .into_iter()
                .filter(|rule| !rule.is_expired(now))
                .collect();
            let approvals = store.list_approvals(None)?;
            let pending = approvals
                .iter()
                .filter(|approval| {
                    approval.relationship_id == peer.relationship.id
                        && matches!(
                            approval.status,
                            ApprovalStatus::Pending | ApprovalStatus::Sending
                        )
                })
                .count();
            let proposals = store
                .list_rule_proposals(&peer.relationship.id, Some(RuleProposalStatus::Pending))?;
            let expired = proposals
                .iter()
                .filter(|proposal| proposal.expires_at_ms.is_some_and(|expiry| expiry <= now))
                .count();
            (rules, pending, expired)
        };
        let candidates = setup_rule_candidates(&existing_rules, pending_approval_count, now);
        let setup_group = format!("setup_{}", uuid::Uuid::new_v4().simple());
        let mut proposals = Vec::with_capacity(candidates.len());
        for candidate in &candidates {
            let proposal = Self::setup_proposal(&peer, &message, candidate, &setup_group, now);
            validate_rule_proposal(&proposal, now)?;
            proposals.push(proposal);
        }
        let superseded = self.lock_store()?.replace_pending_setup_proposals(
            &peer.relationship.id,
            &proposals,
            now,
        )?;
        for old in &superseded {
            self.audit(
                "rule_proposal_superseded",
                json!({
                    "proposal_id": old.id,
                    "proposal_hash": old.proposal_hash(),
                    "rel_id": old.relationship_id,
                    "reason": "setup_refresh",
                }),
                now,
            )?;
        }
        let option_details: Vec<serde_json::Value> = proposals
            .iter()
            .map(|proposal| {
                json!({
                    "proposal_id": proposal.id,
                    "proposal_hash": proposal.proposal_hash(),
                    "effect": proposal.effect,
                    "data_classes": proposal.data_classes,
                    "expires_at_ms": proposal.expires_at_ms,
                })
            })
            .collect();
        self.audit(
            "rule_setup_options_created",
            json!({
                "rel_id": peer.relationship.id,
                "options": option_details,
                "active_rules_created": 0,
            }),
            now,
        )?;
        let options = proposals
            .into_iter()
            .zip(candidates)
            .map(|(proposal, candidate)| SetupOptionView {
                proposal,
                already_covered: candidate.already_covered,
            })
            .collect();
        Ok(SetupOptionsView {
            relationship_id: peer.relationship.id.clone(),
            peer_agent_id: peer.relationship.peer_agent_id.clone(),
            peer_display_name: peer.relationship.peer_display_name.clone(),
            preset: peer.relationship.preset,
            mode: peer.relationship.mode,
            existing_rule_count: existing_rules.len(),
            pending_approval_count,
            direct_mode_warning: peer.relationship.mode == RelationshipMode::Direct,
            expired_pending_count,
            options,
        })
    }

    /// Read-only standing-rule suggestions from repeated same-scope human approvals.
    pub fn standing_rule_suggestions(
        &self,
        peer_agent_id: &str,
        now: u64,
    ) -> Result<Vec<StandingRuleSuggestion>, DaemonError> {
        let peer = self.peer(peer_agent_id)?;
        if peer.relationship.state != RelationshipState::Active {
            return Ok(Vec::new());
        }
        let (approvals, rules) = {
            let store = self.lock_store()?;
            (
                store.list_approvals(Some(ApprovalStatus::Approved))?,
                store.list_rules(&peer.relationship.id)?,
            )
        };
        Ok(core_standing_rule_suggestions(
            &peer.relationship.id,
            &peer.relationship.peer_agent_id,
            &peer.relationship.peer_display_name,
            peer.relationship.mode,
            &approvals,
            &rules,
            now,
        ))
    }

    /// Build a pending, bounded promotion preview from a current suggestion.
    pub fn propose_promoted_rule(
        &self,
        peer_agent_id: &str,
        suggestion_id: &str,
        message_id: &str,
        now: u64,
    ) -> Result<RuleProposal, DaemonError> {
        let peer = self.peer(peer_agent_id)?;
        if peer.relationship.state != RelationshipState::Active {
            return Err(DaemonError::RelationshipNotActive);
        }
        let message = self.require_pending_message(message_id, &peer.relationship.id)?;
        check_source_message(
            &message,
            &peer.relationship.id,
            UserMessageKind::PromotionRequest,
            now,
            true,
        )?;
        let suggestions = self.standing_rule_suggestions(peer_agent_id, now)?;
        let suggestion = suggestions
            .into_iter()
            .find(|suggestion| suggestion.id == suggestion_id)
            .ok_or_else(|| DaemonError::SuggestionNotFound(suggestion_id.to_string()))?;
        let expiry = now
            .checked_add(PROMOTION_RULE_TTL_MS)
            .ok_or_else(|| DaemonError::InvalidRequest("promotion expiry overflow".to_string()))?;
        let proposal = build_proposal(
            &peer,
            &message,
            PROMOTION_REQUEST_TEXT.to_string(),
            RuleEffect::Allow,
            suggestion.capabilities.clone(),
            suggestion.data_classes.clone(),
            Some(expiry),
            ExpiryBasis::Explicit,
            canonical_rule_text(RuleEffect::Allow, &suggestion.data_classes),
            RuleProposalOrigin::Promotion {
                approval_ids: suggestion.approval_ids.clone(),
            },
            None,
            None,
            now,
        );
        validate_rule_proposal(&proposal, now)?;
        self.lock_store()?.insert_rule_proposal(&proposal)?;
        self.audit(
            "rule_proposal_created",
            proposal_created_detail(&proposal),
            now,
        )?;
        Ok(proposal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PairingHost;
    use peergent_core::RULE_CONFIRMATION_MAX_AGE_MS;

    const PASS: &str = "rule-ux-unit-passphrase";

    async fn pair(a: &Daemon, b: &Daemon) {
        let host = PairingHost::start(a, "127.0.0.1:0", "Alice", 60_000, now_ms(), false)
            .await
            .unwrap();
        let code = host.invite_code().to_string();
        let listener = b.secure_listener("127.0.0.1:0").await.unwrap();
        let addr = listener.tcp_local_addr().unwrap().to_string();
        let (h, j) = tokio::join!(
            host.wait_for_peer(|_| true),
            b.join_invite(&code, &addr, |_| true)
        );
        h.unwrap();
        j.unwrap();
        drop(listener);
        drop(host);
    }

    #[tokio::test]
    async fn confirm_rule_proposal_at_enforces_wall_clock_boundaries_and_audits() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let a = Daemon::init(dir_a.path(), "Alice", PASS).unwrap();
        let b = Daemon::init(dir_b.path(), "Bob", PASS).unwrap();
        pair(&a, &b).await;
        let base = 1_767_225_600_000u64;

        let req = a
            .record_user_message(
                b.agent_id(),
                "allow messages for 1 minute",
                UserMessageKind::RuleRequest,
                None,
                None,
                base,
            )
            .unwrap();
        let proposal = a
            .propose_rule_from_message(b.agent_id(), &req.id, base + 1)
            .unwrap();
        let hash = proposal.proposal_hash();
        let confirmation = a
            .record_user_message(
                b.agent_id(),
                "confirm",
                UserMessageKind::RuleConfirmation,
                None,
                Some(&proposal.id),
                base + 2,
            )
            .unwrap();
        // Expired at the expiry instant (exclusive expiry).
        let err = a
            .confirm_rule_proposal_at(
                &proposal.id,
                &hash,
                &confirmation.id,
                proposal.expires_at_ms.unwrap(),
            )
            .unwrap_err();
        assert!(matches!(
            err,
            DaemonError::RuleValidation(RuleValidationError::Expired)
        ));
        let rejected = a
            .audit_events()
            .unwrap()
            .into_iter()
            .rfind(|e| e.event == "rule_confirmation_rejected")
            .unwrap();
        assert!(rejected.detail_json.contains("\"reason\":\"expired\""));

        // Stale confirmation beyond the 5-minute window.
        let err = a
            .confirm_rule_proposal_at(
                &proposal.id,
                &hash,
                &confirmation.id,
                base + 2 + RULE_CONFIRMATION_MAX_AGE_MS + 1,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            DaemonError::RuleConfirmationCitation(CitationError::StaleConfirmation)
        ));
        // Success boundary just before expiry with a fresh confirmation.
        let rule = a
            .confirm_rule_proposal_at(
                &proposal.id,
                &hash,
                &confirmation.id,
                proposal.expires_at_ms.unwrap() - 1,
            )
            .unwrap();
        assert_eq!(rule.expires_at_ms, proposal.expires_at_ms);
    }
}
