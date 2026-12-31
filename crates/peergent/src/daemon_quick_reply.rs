//! Phase 2 daemon quick-reply authority, deterministic policy execution, atomic
//! reservation/fencing, latch compare-and-clear, and human-only management APIs.

use peergent_core::{
    Capability, DenyKind, Draft, InboundAssessment, InboundFlag, Part, QuickReplyPreview,
    QuickReplyTemplate, RelationshipState, SubmissionDecision, TemplateAvailability,
    TemplateInvocationInput, evaluate_template_invocation, is_valid_choice_id, new_choice_id,
    preview_quick_reply, template_request_fingerprint,
};
use peergent_store::{
    ClearLatchOutcome, CommitQuickReplyUseOutcome, CreateQuickReplyOutcome, IDEMPOTENCY_TTL_MS,
    IdempotencyClaimOutcome, IdempotencyUseLookup, QuickReplyBlock, QuickReplyDispatchStatus,
    QuickReplyIdempotencyContext, QuickReplyRevokeResult, QuickReplyUseOutcome,
    QuickReplyUseReservation, RelationshipFlagLatch, ReserveQuickReplyOutcome,
    RevokeQuickReplyOutcome, SubmissionAttemptOutcome,
};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{
    daemon::{
        Daemon, DeliveryOutcome, SubmitOutcome, authorized, delivery_error_code,
        map_submission_policy_error, peer_keys_for_v3,
    },
    error::DaemonError,
    postbox::PostboxFence,
    util::now_ms,
};

/// Closed per-path outbound policy vocabulary exposed by status surfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutboundPolicyDetail {
    pub free_text: &'static str,
    pub quick_replies: &'static str,
    pub flagged_inbound: &'static str,
    pub acp_quick_replies: &'static str,
}

/// Closed quick-reply policy status shared by CLI/web/MCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuickReplyPolicyStatus {
    pub outbound_policy: &'static str,
    pub outbound_policy_detail: OutboundPolicyDetail,
    pub quick_replies_active: usize,
}

impl OutboundPolicyDetail {
    pub const fn fixed() -> Self {
        Self {
            free_text: "hold_for_human_approval",
            quick_replies: "auto_send_if_unflagged",
            flagged_inbound: "hold_for_human_approval",
            acp_quick_replies: "forbidden",
        }
    }
}

/// Internal result carrying optional template-hash metadata for audit (broker).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TemplateSubmitResult {
    pub outcome: SubmitOutcome,
    pub template_hash: Option<String>,
    pub use_consumed: bool,
}

const FLAGGED_HOLD_REASON: &str =
    "Inbound message was flagged for prompt injection; human approval required.";

fn retryable_template_denial(outcome: &SubmitOutcome) -> bool {
    matches!(
        outcome,
        SubmitOutcome::Denied { code, .. }
            if matches!(
                code.as_str(),
                "rate_limited"
                    | "approval_limit"
                    | "approval_in_progress"
                    | "pending_approval"
                    | "auto_reply_chain"
                    | "quick_reply_in_progress"
                    | "no_inbound_turn"
                    | "relationship_inactive"
                    | "capability_missing"
                    | "turn_changed"
            )
    )
}

fn wall_now_for(now: u64) -> u64 {
    now_ms().max(now)
}

impl Daemon {
    #[allow(clippy::too_many_arguments)]
    fn audit_template_deny(
        &self,
        relationship_id: &str,
        choice_id: &str,
        template_hash: Option<&str>,
        kind: DenyKind,
        origin_label: &'static str,
        violation_count: Option<usize>,
        now: u64,
    ) -> Result<SubmitOutcome, DaemonError> {
        let audit_kind = match kind {
            DenyKind::RateLimited => "rate_limit",
            other => other.as_str(),
        };
        let mut detail = json!({
            "rel_id": relationship_id,
            "kind": audit_kind,
            "reason": kind.reason(),
            "origin": origin_label,
            "choice_id": choice_id,
        });
        if let Some(hash) = template_hash {
            detail["template_hash"] = json!(hash);
        }
        if let Some(count) = violation_count {
            detail["violation_count"] = json!(count);
        }
        self.audit("draft_blocked", detail, now)?;
        Ok(SubmitOutcome::Denied {
            code: kind.as_str().to_string(),
            reason: kind.reason().to_string(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn hold_template_approval(
        &self,
        peer: &peergent_store::StoredRelationship,
        draft: &Draft,
        inbound_flags: &[InboundFlag],
        trigger: &'static str,
        reason: &str,
        origin_label: &'static str,
        choice_id: &str,
        template_hash: &str,
        source_turn_message_id: Option<&str>,
        now: u64,
    ) -> Result<SubmitOutcome, DaemonError> {
        self.hold_approval(
            peer,
            draft,
            trigger,
            reason.to_string(),
            inbound_flags,
            origin_label,
            None,
            Some((choice_id, template_hash)),
            peergent_store::ApprovalTaintSource::Pinned(source_turn_message_id),
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn hold_template_for_trigger(
        &self,
        peer: &peergent_store::StoredRelationship,
        draft: &Draft,
        inbound_flags: &[InboundFlag],
        trigger: &'static str,
        origin_label: &'static str,
        choice_id: &str,
        template_hash: &str,
        source_turn_message_id: Option<&str>,
        now: u64,
    ) -> Result<SubmitOutcome, DaemonError> {
        let reason = match trigger {
            "flagged_inbound" => FLAGGED_HOLD_REASON,
            "tainted_context" => {
                "Conversation is tainted until a human resets the flagged-inbound hold; human approval required."
            }
            "rule_of_two" => {
                "A sensitive calendar read occurred in this conversation turn; human approval required before sending."
            }
            _ => "Human approval required before sending.",
        };
        self.hold_template_approval(
            peer,
            draft,
            inbound_flags,
            trigger,
            reason,
            origin_label,
            choice_id,
            template_hash,
            source_turn_message_id,
            now,
        )
    }

    fn finish_template_use_failed(
        &self,
        auth: &authorized::AuthorizedSend,
        now: u64,
    ) -> Result<(), DaemonError> {
        let Some((use_id, claim_id)) = auth.use_ref() else {
            return Ok(());
        };
        let wall_now = wall_now_for(now);
        let mut store = self.lock_store()?;
        let _ = store.finish_quick_reply_use(
            use_id,
            claim_id,
            QuickReplyUseOutcome::Failed,
            now,
            wall_now,
        )?;
        Ok(())
    }

    fn audit_template_delivery_failed(
        &self,
        auth: &authorized::AuthorizedSend,
        origin_label: &'static str,
        error_code: &'static str,
        now: u64,
    ) -> Result<(), DaemonError> {
        let Some((use_id, _claim_id)) = auth.use_ref() else {
            return Ok(());
        };
        self.audit(
            "draft_delivery_failed",
            json!({
                "rel_id": auth.relationship_id(),
                "trigger": "typed_template",
                "origin": origin_label,
                "choice_id": auth.choice_id().unwrap_or_default(),
                "template_hash": auth.template_hash().unwrap_or_default(),
                "use_id": use_id,
                "error_code": error_code,
            }),
            now,
        )?;
        Ok(())
    }

    fn template_failure_to_denial(
        &self,
        auth: &authorized::AuthorizedSend,
        origin_label: &'static str,
        kind: DenyKind,
        now: u64,
    ) -> Result<SubmitOutcome, DaemonError> {
        let _ = self.finish_template_use_failed(auth, now);
        self.audit_template_deny(
            auth.relationship_id(),
            auth.choice_id().unwrap_or_default(),
            auth.template_hash(),
            kind,
            origin_label,
            None,
            now,
        )
    }

    /// Deliver an authorized typed quick reply. The reservation guard is held
    /// for the whole direct/queue attempt; a reserved use is never refunded.
    pub(super) async fn send_authorized_template(
        &self,
        auth: authorized::AuthorizedSend,
        origin_label: &'static str,
        now: u64,
        reservation: Option<QuickReplyUseReservation>,
    ) -> Result<SubmitOutcome, DaemonError> {
        let _reservation = reservation;
        if auth.basis() != peergent_core::AuthorizationBasis::TypedTemplate {
            return Err(DaemonError::Protocol(
                "send_authorized_template requires a typed-template token".to_string(),
            ));
        }
        let Some(choice_id) = auth.choice_id().map(str::to_string) else {
            return Err(DaemonError::Protocol(
                "typed-template token missing choice id".to_string(),
            ));
        };
        let Some(template_hash) = auth.template_hash().map(str::to_string) else {
            return Err(DaemonError::Protocol(
                "typed-template token missing template hash".to_string(),
            ));
        };
        let Some((use_id, claim_id)) = auth
            .use_ref()
            .map(|(use_id, claim_id)| (use_id.to_string(), claim_id.to_string()))
        else {
            return Err(DaemonError::Protocol(
                "typed-template token missing use fence".to_string(),
            ));
        };
        let Some(message_id) = auth.message_id().map(str::to_string) else {
            return Err(DaemonError::Protocol(
                "typed-template token missing message id".to_string(),
            ));
        };
        let wall_now = wall_now_for(now);

        let current = match self.load_authorized_peer(&auth) {
            Ok(peer) => peer,
            Err(err) => {
                let kind = match err {
                    DaemonError::RelationshipNotActive => DenyKind::RelationshipInactive,
                    _ => DenyKind::DeliveryFailed,
                };
                return self.template_failure_to_denial(&auth, origin_label, kind, now);
            }
        };

        let dispatch = self.lock_store()?.quick_reply_reserved_dispatch_status(
            &use_id,
            &claim_id,
            &message_id,
            auth.generation(),
            now,
            wall_now,
        )?;
        match dispatch {
            QuickReplyDispatchStatus::Denied(kind) => {
                return self.template_failure_to_denial(&auth, origin_label, kind, now);
            }
            QuickReplyDispatchStatus::FlaggedHold
            | QuickReplyDispatchStatus::TaintedHold
            | QuickReplyDispatchStatus::RuleOfTwoHold => {
                let _ = self.finish_template_use_failed(&auth, now);
                let facts = self.lock_store()?.quick_reply_policy_facts(
                    &current.relationship.id,
                    now,
                    wall_now_for(now),
                )?;
                let flags = facts.latest_inbound_flags;
                let hold_turn = facts.turn_message_id;
                let trigger = match dispatch {
                    QuickReplyDispatchStatus::FlaggedHold => "flagged_inbound",
                    QuickReplyDispatchStatus::TaintedHold => "tainted_context",
                    QuickReplyDispatchStatus::RuleOfTwoHold => "rule_of_two",
                    _ => unreachable!("matched hold dispatch"),
                };
                return self.hold_template_for_trigger(
                    &current,
                    auth.draft(),
                    &flags,
                    trigger,
                    origin_label,
                    &choice_id,
                    &template_hash,
                    hold_turn.as_deref(),
                    now,
                );
            }
            QuickReplyDispatchStatus::Allowed => {}
        }

        let envelope = match self.build_authorized_envelope(&auth, &current, now) {
            Ok(envelope) => envelope,
            Err(err) => {
                let _ = self.audit_template_delivery_failed(
                    &auth,
                    origin_label,
                    delivery_error_code(&err),
                    now,
                );
                return self.template_failure_to_denial(
                    &auth,
                    origin_label,
                    DenyKind::DeliveryFailed,
                    now,
                );
            }
        };

        match self
            .deliver_with_postbox(&current, &envelope, now, PostboxFence::Template)
            .await
        {
            Ok(DeliveryOutcome::Direct { duplicate }) => {
                let commit = self.lock_store()?.commit_quick_reply_use_message(
                    &use_id,
                    &claim_id,
                    &current.relationship.id,
                    auth.generation(),
                    &envelope,
                    now,
                    wall_now,
                )?;
                match commit {
                    CommitQuickReplyUseOutcome::Committed => {
                        self.audit(
                            "draft_sent",
                            json!({
                                "rel_id": current.relationship.id,
                                "message_id": message_id,
                                "trigger": "typed_template",
                                "origin": origin_label,
                                "choice_id": choice_id,
                                "template_hash": template_hash,
                                "use_id": use_id,
                                "duplicate_ack": duplicate,
                            }),
                            now,
                        )?;
                        Ok(SubmitOutcome::Sent { message_id })
                    }
                    CommitQuickReplyUseOutcome::ClaimLost
                    | CommitQuickReplyUseOutcome::Conflict => {
                        let _ = self.finish_template_use_failed(&auth, now);
                        let _ = self.audit(
                            "template_use_lost",
                            json!({
                                "rel_id": current.relationship.id,
                                "use_id": use_id,
                                "message_id": message_id,
                                "origin": origin_label,
                            }),
                            now,
                        );
                        Ok(SubmitOutcome::Denied {
                            code: DenyKind::DeliveryUnknown.as_str().to_string(),
                            reason: DenyKind::DeliveryUnknown.reason().to_string(),
                        })
                    }
                }
            }
            Ok(DeliveryOutcome::Queued {
                message_id: queued_message_id,
                expires_at_ms,
                ..
            }) => {
                self.audit(
                    "draft_queued",
                    json!({
                        "rel_id": current.relationship.id,
                        "message_id": queued_message_id,
                        "trigger": "typed_template",
                        "origin": origin_label,
                        "choice_id": choice_id,
                        "template_hash": template_hash,
                        "use_id": use_id,
                        "expires_at_ms": expires_at_ms,
                    }),
                    now,
                )?;
                Ok(SubmitOutcome::Queued {
                    message_id: queued_message_id,
                    expires_at_ms,
                })
            }
            Err(DaemonError::QuickReplyBlocked(block)) => {
                let _ = self.finish_template_use_failed(&auth, now);
                match block {
                    QuickReplyBlock::FlaggedHold
                    | QuickReplyBlock::TaintedHold
                    | QuickReplyBlock::RuleOfTwoHold => {
                        let facts = self.lock_store()?.quick_reply_policy_facts(
                            &current.relationship.id,
                            now,
                            wall_now_for(now),
                        )?;
                        let flags = facts.latest_inbound_flags;
                        let hold_turn = facts.turn_message_id;
                        let trigger = match block {
                            QuickReplyBlock::FlaggedHold => "flagged_inbound",
                            QuickReplyBlock::TaintedHold => "tainted_context",
                            QuickReplyBlock::RuleOfTwoHold => "rule_of_two",
                            _ => unreachable!("matched hold block"),
                        };
                        self.hold_template_for_trigger(
                            &current,
                            auth.draft(),
                            &flags,
                            trigger,
                            origin_label,
                            &choice_id,
                            &template_hash,
                            hold_turn.as_deref(),
                            now,
                        )
                    }
                    QuickReplyBlock::Denied(kind) => self.audit_template_deny(
                        &current.relationship.id,
                        &choice_id,
                        Some(&template_hash),
                        kind,
                        origin_label,
                        None,
                        now,
                    ),
                }
            }
            Err(err) => {
                let _ = self.finish_template_use_failed(&auth, now);
                let _ = self.audit_template_delivery_failed(
                    &auth,
                    origin_label,
                    delivery_error_code(&err),
                    now,
                );
                Ok(SubmitOutcome::Denied {
                    code: DenyKind::DeliveryFailed.as_str().to_string(),
                    reason: DenyKind::DeliveryFailed.reason().to_string(),
                })
            }
        }
    }

    /// Deterministic template invocation core shared by MCP and broker. Always
    /// charges the separate quick-reply attempt budget once per non-replay call.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn submit_template_invocation(
        &self,
        peer_agent_id: &str,
        choice_id: &str,
        source: peergent_core::ProposalSource,
        origin_label: &'static str,
        expected_relationship_id: Option<&str>,
        turn_message_id: Option<&str>,
        turn_flags: &[InboundFlag],
        idempotency: Option<&QuickReplyIdempotencyContext>,
        now: u64,
    ) -> Result<TemplateSubmitResult, DaemonError> {
        if !matches!(
            source,
            peergent_core::ProposalSource::HostAgentMcp | peergent_core::ProposalSource::Broker
        ) {
            return Err(DaemonError::InvalidRequest(
                "typed templates are available only to MCP host drafts and the broker".to_string(),
            ));
        }
        let peer = self.peer(peer_agent_id)?;
        if peer.relationship.state != RelationshipState::Active
            || expected_relationship_id.is_some_and(|expected| expected != peer.relationship.id)
        {
            return Err(DaemonError::RelationshipNotActive);
        }
        let _ = peer_keys_for_v3(&peer)?;
        let rel_id = peer.relationship.id.clone();
        let peer_id = peer.relationship.peer_agent_id.clone();

        let attempt =
            self.lock_store()?
                .record_quick_reply_attempt(&rel_id, source.as_str(), now)?;
        if matches!(attempt, SubmissionAttemptOutcome::RateLimited) {
            let outcome = self.audit_template_deny(
                &rel_id,
                choice_id,
                None,
                DenyKind::RateLimited,
                origin_label,
                None,
                now,
            )?;
            return Ok(TemplateSubmitResult {
                outcome,
                template_hash: None,
                use_consumed: false,
            });
        }

        let raw_template = self.lock_store()?.get_quick_reply_template(choice_id)?;
        let template = match raw_template {
            None => None,
            Some(template)
                if template.relationship_id == rel_id && template.peer_agent_id == peer_id =>
            {
                Some(template)
            }
            Some(_) => None,
        };
        let (template, availability) = match template {
            None => (None, TemplateAvailability::NotFound),
            Some(template) => {
                if template.verify_integrity().is_err() {
                    let outcome = self.audit_template_deny(
                        &rel_id,
                        choice_id,
                        Some(&template.template_hash),
                        DenyKind::TemplateIntegrityFailed,
                        origin_label,
                        None,
                        now,
                    )?;
                    return Ok(TemplateSubmitResult {
                        outcome,
                        template_hash: None,
                        use_consumed: false,
                    });
                }
                let availability = template.availability(now);
                (Some(template), availability)
            }
        };

        let draft = template.as_ref().map(QuickReplyTemplate::draft);
        let parts: &[Part] = draft.as_ref().map_or(&[], |draft| draft.parts.as_slice());
        let template_hash = template.as_ref().map(|t| t.template_hash.clone());
        let facts = self
            .lock_store()?
            .quick_reply_policy_facts(&rel_id, now, wall_now_for(now))?;
        let mut combined = facts.latest_inbound_flags.clone();
        for flag in turn_flags {
            if !combined.contains(flag) {
                combined.push(*flag);
            }
        }
        let combined = InboundAssessment::new(combined);
        let pinned_turn_current = facts.turn_message_id.as_deref() == turn_message_id;
        let input = TemplateInvocationInput {
            source,
            has_chat_send: peer.relationship.has_capability(Capability::ChatSend),
            parts,
            availability,
            current_turn_flagged: !combined.flags().is_empty(),
            conversation_tainted: facts.flag_latch.is_some(),
            pinned_turn_current,
            sensitive_read_in_turn: facts.sensitive_read_in_turn,
            has_inbound_turn: facts.has_inbound_turn,
            pending_approval: facts.pending_approval,
            last_outbound_automatic: facts.last_outbound_automatic,
            invocation_in_progress: facts.invocation_in_progress,
        };
        let decision = evaluate_template_invocation(&input).map_err(map_submission_policy_error)?;
        let hold_turn = turn_message_id
            .or(facts.turn_message_id.as_deref())
            .map(str::to_string);

        match decision {
            SubmissionDecision::Hold { trigger, reason } => {
                let draft = draft.ok_or_else(|| {
                    DaemonError::Protocol("template hold without stored template".to_string())
                })?;
                let template_hash = template_hash.unwrap_or_default();
                let outcome = self.hold_template_approval(
                    &peer,
                    &draft,
                    combined.flags(),
                    trigger.as_str(),
                    reason,
                    origin_label,
                    choice_id,
                    &template_hash,
                    hold_turn.as_deref(),
                    now,
                )?;
                Ok(TemplateSubmitResult {
                    outcome,
                    template_hash: Some(template_hash),
                    use_consumed: false,
                })
            }
            SubmissionDecision::Deny {
                kind, violations, ..
            } => {
                let violation_count = (kind == DenyKind::Precheck).then_some(violations.len());
                let outcome = self.audit_template_deny(
                    &rel_id,
                    choice_id,
                    template_hash.as_deref(),
                    kind,
                    origin_label,
                    violation_count,
                    now,
                )?;
                Ok(TemplateSubmitResult {
                    outcome,
                    template_hash,
                    use_consumed: false,
                })
            }
            SubmissionDecision::Send { basis } => {
                if basis != peergent_core::AuthorizationBasis::TypedTemplate {
                    return Err(DaemonError::Protocol(
                        "template policy produced a non-template basis".to_string(),
                    ));
                }
                let template = template.ok_or_else(|| {
                    DaemonError::Protocol("template send without stored template".to_string())
                })?;
                let use_id = format!("tuse_{}", uuid::Uuid::new_v4().simple());
                let digest = Sha256::digest(format!("peergent/template-message/v1\0{use_id}"));
                let message_id = format!("tplmsg_{}", hex::encode(&digest[..16]));
                let wall_now = wall_now_for(now);
                let reserve = self.lock_store()?.reserve_quick_reply_use(
                    &template.choice_id,
                    &rel_id,
                    peer.relationship.generation,
                    &use_id,
                    &message_id,
                    turn_message_id,
                    idempotency,
                    now,
                    wall_now,
                )?;
                match reserve {
                    ReserveQuickReplyOutcome::Reserved(reservation) => {
                        let auth = authorized::AuthorizedSend::typed_template(
                            &reservation.template,
                            peer.relationship.generation,
                            &reservation.use_id,
                            &reservation.claim_id,
                            reservation.message_id.clone(),
                        )?;
                        let outcome = self
                            .send_authorized_template(auth, origin_label, now, Some(reservation))
                            .await?;
                        Ok(TemplateSubmitResult {
                            outcome,
                            template_hash: Some(template.template_hash),
                            use_consumed: true,
                        })
                    }
                    ReserveQuickReplyOutcome::HeldFlagged
                    | ReserveQuickReplyOutcome::HeldTainted
                    | ReserveQuickReplyOutcome::HeldRuleOfTwo => {
                        let trigger = match reserve {
                            ReserveQuickReplyOutcome::HeldFlagged => "flagged_inbound",
                            ReserveQuickReplyOutcome::HeldTainted => "tainted_context",
                            ReserveQuickReplyOutcome::HeldRuleOfTwo => "rule_of_two",
                            _ => unreachable!("matched hold outcome"),
                        };
                        let outcome = self.hold_template_for_trigger(
                            &peer,
                            &template.draft(),
                            combined.flags(),
                            trigger,
                            origin_label,
                            &template.choice_id,
                            &template.template_hash,
                            hold_turn.as_deref(),
                            now,
                        )?;
                        Ok(TemplateSubmitResult {
                            outcome,
                            template_hash: Some(template.template_hash),
                            use_consumed: false,
                        })
                    }
                    ReserveQuickReplyOutcome::Denied(kind) => {
                        let outcome = self.audit_template_deny(
                            &rel_id,
                            &template.choice_id,
                            Some(&template.template_hash),
                            kind,
                            origin_label,
                            None,
                            now,
                        )?;
                        Ok(TemplateSubmitResult {
                            outcome,
                            template_hash: Some(template.template_hash),
                            use_consumed: false,
                        })
                    }
                }
            }
        }
    }

    fn complete_template_idempotency(
        &self,
        rel_id: &str,
        key: &str,
        claim_id: &str,
        outcome: &SubmitOutcome,
        use_consumed: bool,
        now: u64,
    ) -> Result<(), DaemonError> {
        if retryable_template_denial(outcome) && !use_consumed {
            let mut store = self.lock_store()?;
            let _ = store.abort_idempotency(rel_id, key, claim_id)?;
            return Ok(());
        }
        let json = serde_json::to_string(outcome)?;
        let mut store = self.lock_store()?;
        let _ = store.complete_idempotency(rel_id, key, claim_id, &json, now_ms().max(now))?;
        Ok(())
    }

    /// Submit a host-agent quick-reply choice (MCP) with crash-consistent
    /// idempotency recovery and no free-text fallback.
    pub async fn submit_host_agent_quick_reply(
        &self,
        peer_agent_id: &str,
        choice_id: &str,
        idempotency_key: Option<&str>,
        now: u64,
    ) -> Result<SubmitOutcome, DaemonError> {
        if let Some(key) = idempotency_key {
            crate::daemon::validate_idempotency_key(key)?;
        }
        if !is_valid_choice_id(choice_id) {
            return Err(DaemonError::InvalidRequest(
                "choice_id must be tpl_ followed by 32 lowercase hex characters".to_string(),
            ));
        }
        let peer = self.peer(peer_agent_id)?;
        if peer.relationship.state != RelationshipState::Active {
            return Err(DaemonError::RelationshipNotActive);
        }
        let _ = peer_keys_for_v3(&peer)?;
        let rel_id = peer.relationship.id.clone();
        let fingerprint = template_request_fingerprint(&rel_id, choice_id);
        let key_hash = idempotency_key.map(|key| hex::encode(Sha256::digest(key.as_bytes())));

        let mut reserved_claim: Option<(String, String)> = None;
        if let (Some(key), Some(hash)) = (idempotency_key, key_hash.as_deref()) {
            let claim = self
                .lock_store()?
                .claim_idempotency(&rel_id, key, &fingerprint, now)?;
            match claim {
                IdempotencyClaimOutcome::Replay(record) => {
                    let outcome: SubmitOutcome = serde_json::from_str(&record.outcome_json)
                        .map_err(|e| {
                            DaemonError::InvalidRequest(format!(
                                "stored idempotency outcome is invalid: {e}"
                            ))
                        })?;
                    return self.reconcile_replayed_outcome(outcome);
                }
                IdempotencyClaimOutcome::Conflict => {
                    self.audit("idempotency_conflict", json!({"rel_id": rel_id}), now)?;
                    return Ok(SubmitOutcome::Denied {
                        code: "idempotency_conflict".to_string(),
                        reason: "idempotency key reuse with different draft".to_string(),
                    });
                }
                IdempotencyClaimOutcome::InProgress => {
                    return Ok(SubmitOutcome::Denied {
                        code: "idempotency_in_progress".to_string(),
                        reason: "idempotent request already in progress".to_string(),
                    });
                }
                IdempotencyClaimOutcome::Reserved { claim_id } => {
                    let lookup = self.lock_store()?.inspect_quick_reply_use_for_idempotency(
                        &rel_id,
                        hash,
                        &fingerprint,
                        now.saturating_sub(IDEMPOTENCY_TTL_MS),
                        wall_now_for(now),
                    )?;
                    match lookup {
                        IdempotencyUseLookup::None => {}
                        IdempotencyUseLookup::Conflict => {
                            let outcome = SubmitOutcome::Denied {
                                code: "idempotency_conflict".to_string(),
                                reason: "idempotency key reuse with different draft".to_string(),
                            };
                            self.audit("idempotency_conflict", json!({"rel_id": rel_id}), now)?;
                            self.complete_template_idempotency(
                                &rel_id, key, &claim_id, &outcome, true, now,
                            )?;
                            return Ok(outcome);
                        }
                        IdempotencyUseLookup::Live => {
                            let mut store = self.lock_store()?;
                            let _ = store.abort_idempotency(&rel_id, key, &claim_id)?;
                            return Ok(SubmitOutcome::Denied {
                                code: "quick_reply_in_progress".to_string(),
                                reason: "a quick reply for this peer is already in progress"
                                    .to_string(),
                            });
                        }
                        IdempotencyUseLookup::Finished {
                            outcome: QuickReplyUseOutcome::Sent,
                            message_id,
                            ..
                        } => {
                            let outcome = SubmitOutcome::Sent { message_id };
                            self.complete_template_idempotency(
                                &rel_id, key, &claim_id, &outcome, true, now,
                            )?;
                            return Ok(outcome);
                        }
                        IdempotencyUseLookup::Finished {
                            outcome: QuickReplyUseOutcome::Queued,
                            message_id,
                            outbox_expires_at_ms: Some(expires_at_ms),
                        } => {
                            let outcome = SubmitOutcome::Queued {
                                message_id,
                                expires_at_ms,
                            };
                            self.complete_template_idempotency(
                                &rel_id, key, &claim_id, &outcome, true, now,
                            )?;
                            return Ok(outcome);
                        }
                        IdempotencyUseLookup::Finished {
                            outcome: QuickReplyUseOutcome::Queued,
                            outbox_expires_at_ms: None,
                            ..
                        }
                        | IdempotencyUseLookup::Finished {
                            outcome: QuickReplyUseOutcome::Failed,
                            ..
                        } => {
                            let outcome = SubmitOutcome::Denied {
                                code: "delivery_failed".to_string(),
                                reason: "quick reply delivery failed".to_string(),
                            };
                            self.complete_template_idempotency(
                                &rel_id, key, &claim_id, &outcome, true, now,
                            )?;
                            return Ok(outcome);
                        }
                        IdempotencyUseLookup::Finished {
                            outcome: QuickReplyUseOutcome::Reserved,
                            ..
                        } => {
                            // Reserved is never returned by the store lookup
                            // (it resolves to Live/Finished Failed), but keep a
                            // closed fail-safe if a future change adds it.
                            let outcome = SubmitOutcome::Denied {
                                code: "quick_reply_in_progress".to_string(),
                                reason: "a quick reply for this peer is already in progress"
                                    .to_string(),
                            };
                            let mut store = self.lock_store()?;
                            let _ = store.abort_idempotency(&rel_id, key, &claim_id)?;
                            return Ok(outcome);
                        }
                    }
                    reserved_claim = Some((claim_id, key.to_string()));
                }
            }
        }

        let context = match (key_hash, reserved_claim.as_ref()) {
            (Some(key_hash), Some(_)) => Some(QuickReplyIdempotencyContext {
                key_hash,
                fingerprint: fingerprint.clone(),
            }),
            _ => None,
        };
        let turn_message_id = self.lock_store()?.latest_inbound_message_id(&rel_id)?;
        let result = self
            .submit_template_invocation(
                peer_agent_id,
                choice_id,
                peergent_core::ProposalSource::HostAgentMcp,
                "host_agent_mcp",
                Some(&rel_id),
                turn_message_id.as_deref(),
                &[],
                context.as_ref(),
                now,
            )
            .await;
        match (result, reserved_claim) {
            (Ok(result), Some((claim_id, key))) => {
                self.complete_template_idempotency(
                    &rel_id,
                    &key,
                    &claim_id,
                    &result.outcome,
                    result.use_consumed,
                    now,
                )?;
                Ok(result.outcome)
            }
            (Ok(result), None) => Ok(result.outcome),
            (Err(err), Some((claim_id, key))) => {
                let mut store = self.lock_store()?;
                let _ = store.abort_idempotency(&rel_id, &key, &claim_id)?;
                Err(err)
            }
            (Err(err), None) => Err(err),
        }
    }

    /// Validate and build an exact preview for a quick reply without persistence.
    pub fn preview_quick_reply_template(
        &self,
        peer_agent_id: &str,
        label: &str,
        text: &str,
        max_uses: u32,
        expires_at_ms: u64,
        now: u64,
    ) -> Result<QuickReplyPreview, DaemonError> {
        let peer = self.peer(peer_agent_id)?;
        if peer.relationship.state != RelationshipState::Active {
            return Err(DaemonError::RelationshipNotActive);
        }
        preview_quick_reply(
            &peer.relationship.id,
            &peer.relationship.peer_agent_id,
            label,
            text,
            max_uses,
            expires_at_ms,
            now,
        )
        .map_err(DaemonError::from)
    }

    /// Human-only create; requires the caller-confirmed preview hash.
    #[allow(clippy::too_many_arguments)]
    pub fn create_quick_reply_template(
        &self,
        peer_agent_id: &str,
        label: &str,
        text: &str,
        max_uses: u32,
        expires_at_ms: u64,
        expected_template_hash: &str,
        now: u64,
    ) -> Result<QuickReplyTemplate, DaemonError> {
        let preview = self.preview_quick_reply_template(
            peer_agent_id,
            label,
            text,
            max_uses,
            expires_at_ms,
            now,
        )?;
        if preview.template_hash != expected_template_hash {
            return Err(DaemonError::QuickReplyStale);
        }
        let data_classes = preview.data_classes.clone();
        let template = preview
            .into_template(new_choice_id(), now)
            .map_err(DaemonError::from)?;
        let outcome = self
            .lock_store()?
            .create_quick_reply_template(&template, now)?;
        match outcome {
            CreateQuickReplyOutcome::Created(created) => {
                self.audit(
                    "template_created",
                    json!({
                        "rel_id": created.relationship_id,
                        "peer_agent_id": created.peer_agent_id,
                        "choice_id": created.choice_id,
                        "template_hash": created.template_hash,
                        "draft_hash": created.draft_hash,
                        "max_uses": created.max_uses,
                        "expires_at_ms": created.expires_at_ms,
                        "data_classes": data_classes,
                    }),
                    now,
                )?;
                Ok(created)
            }
            CreateQuickReplyOutcome::Invalid(err) => Err(DaemonError::QuickReplyValidation(err)),
            CreateQuickReplyOutcome::LimitPerRelationship => {
                Err(DaemonError::QuickReplyLimit("per_relationship"))
            }
            CreateQuickReplyOutcome::LimitGlobal => Err(DaemonError::QuickReplyLimit("global")),
            CreateQuickReplyOutcome::LimitStored => Err(DaemonError::QuickReplyLimit("stored")),
            CreateQuickReplyOutcome::RelationshipNotFound => {
                Err(DaemonError::RelationshipNotFound(peer_agent_id.to_string()))
            }
            CreateQuickReplyOutcome::RelationshipInactive => {
                Err(DaemonError::RelationshipNotActive)
            }
        }
    }

    /// Human view: raw template rows for the peer's current relationship
    /// (terminal/corrupt rows included; views compute integrity/status).
    pub fn list_quick_reply_templates(
        &self,
        peer_agent_id: &str,
    ) -> Result<Vec<QuickReplyTemplate>, DaemonError> {
        let peer = self.peer(peer_agent_id)?;
        Ok(self
            .lock_store()?
            .list_quick_reply_templates(&peer.relationship.id)?)
    }

    /// Crate-only usable templates for one relationship (MCP/broker helpers).
    pub(crate) fn list_usable_quick_reply_templates(
        &self,
        relationship_id: &str,
        now: u64,
    ) -> Result<Vec<QuickReplyTemplate>, DaemonError> {
        Ok(self
            .lock_store()?
            .list_usable_quick_reply_templates(relationship_id, now)?)
    }

    /// Raw template lookup by id (human revoke card; works for corrupt rows).
    pub fn quick_reply_template_by_id(
        &self,
        choice_id: &str,
    ) -> Result<Option<QuickReplyTemplate>, DaemonError> {
        Ok(self.lock_store()?.get_quick_reply_template(choice_id)?)
    }

    /// Human view helper: current flagged-inbound latch for a peer.
    pub fn quick_reply_flag_latch(
        &self,
        peer_agent_id: &str,
    ) -> Result<Option<RelationshipFlagLatch>, DaemonError> {
        let peer = self.peer(peer_agent_id)?;
        Ok(self
            .lock_store()?
            .relationship_flag_latch(&peer.relationship.id)?)
    }

    /// Compare-and-clear a latch with the token the human displayed.
    pub fn clear_quick_reply_flag_latch(
        &self,
        peer_agent_id: &str,
        expected: &RelationshipFlagLatch,
        now: u64,
    ) -> Result<Option<RelationshipFlagLatch>, DaemonError> {
        let peer = self.peer(peer_agent_id)?;
        if expected.relationship_id != peer.relationship.id {
            return Err(DaemonError::FlagLatchChanged);
        }
        let outcome = self
            .lock_store()?
            .clear_relationship_flag_latch(&peer.relationship.id, expected)?;
        match outcome {
            ClearLatchOutcome::Cleared(latch) => {
                self.audit(
                    "inbound_flag_latch_cleared",
                    json!({
                        "rel_id": latch.relationship_id,
                        "peer_agent_id": peer_agent_id,
                        "flagged_message_id": latch.flagged_message_id,
                        "set_at_ms": latch.set_at_ms,
                        "via": "human_clear",
                    }),
                    now,
                )?;
                Ok(Some(latch))
            }
            ClearLatchOutcome::Absent => Ok(None),
            ClearLatchOutcome::Mismatch(current) => {
                let _ = self.audit(
                    "inbound_flag_latch_clear_conflict",
                    json!({
                        "rel_id": peer.relationship.id,
                        "expected_set_at_ms": expected.set_at_ms,
                        "actual_set_at_ms": current.as_ref().map(|latch| latch.set_at_ms),
                    }),
                    now,
                );
                Err(DaemonError::FlagLatchChanged)
            }
        }
    }

    /// Human-only revoke; idempotent, cancels outbox copies to withdraw_pending.
    pub async fn revoke_quick_reply_template(
        &self,
        choice_id: &str,
        now: u64,
    ) -> Result<QuickReplyRevokeResult, DaemonError> {
        let outcome = self
            .lock_store()?
            .revoke_quick_reply_template(choice_id, now)?;
        let result = match outcome {
            RevokeQuickReplyOutcome::Revoked(result) => result,
            RevokeQuickReplyOutcome::NotFound => {
                return Err(DaemonError::QuickReplyNotFound(choice_id.to_string()));
            }
        };
        if result.newly_revoked {
            for message_id in &result.cancelled_message_ids {
                self.audit(
                    "postbox_outbox_cancelled",
                    json!({
                        "rel_id": result.template.relationship_id,
                        "message_id": message_id,
                        "reason": "quick_reply_unavailable",
                    }),
                    now,
                )?;
            }
        }
        self.audit(
            "template_revoked",
            json!({
                "rel_id": result.template.relationship_id,
                "choice_id": result.template.choice_id,
                "template_hash": result.template.template_hash,
                "newly_revoked": result.newly_revoked,
                "cancelled_outbox": result.cancelled_outbox,
                "pending_holds": result.pending_holds,
            }),
            now,
        )?;
        if result.newly_revoked && result.cancelled_outbox > 0 && self.postbox_enabled() {
            let _ = self.drain_postbox_outbox(now).await;
        }
        Ok(result)
    }

    /// Approval quick-reply provenance (local human cards only; never MCP).
    pub fn approval_quick_reply_provenance(
        &self,
        approval_id: &str,
    ) -> Result<Option<peergent_store::ApprovalQuickReplyProvenance>, DaemonError> {
        Ok(self
            .lock_store()?
            .approval_quick_reply_provenance(approval_id)?)
    }

    /// Exact outbound policy status shared by CLI, web, and MCP.
    pub fn quick_reply_policy_status(
        &self,
        now: u64,
    ) -> Result<QuickReplyPolicyStatus, DaemonError> {
        let active = self.lock_store()?.active_quick_reply_count(now)?;
        Ok(QuickReplyPolicyStatus {
            outbound_policy: "quick_replies_only",
            outbound_policy_detail: OutboundPolicyDetail::fixed(),
            quick_replies_active: active,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn denied(code: &str) -> SubmitOutcome {
        SubmitOutcome::Denied {
            code: code.to_string(),
            reason: "test".to_string(),
        }
    }

    #[test]
    fn retryable_template_denials_include_turn_changed_and_exclude_final_denials() {
        assert!(retryable_template_denial(&denied("turn_changed")));
        for code in [
            "rate_limited",
            "approval_limit",
            "approval_in_progress",
            "pending_approval",
            "auto_reply_chain",
            "quick_reply_in_progress",
            "no_inbound_turn",
            "relationship_inactive",
            "capability_missing",
        ] {
            assert!(retryable_template_denial(&denied(code)), "{code}");
        }
        for code in [
            "idempotency_conflict",
            "template_revoked",
            "template_integrity_failed",
            "precheck_failed",
            "quick_reply_unavailable",
        ] {
            assert!(!retryable_template_denial(&denied(code)), "{code}");
        }
        assert!(!retryable_template_denial(&SubmitOutcome::Held {
            approval_id: "appr_x".to_string(),
            code: "tainted_context".to_string(),
            reason: "held".to_string(),
        }));
    }
}
