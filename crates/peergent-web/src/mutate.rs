use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::StatusCode,
};
use peergent::{DaemonError, RelationshipFlagLatch, ResolveOutcome, StoredRelationship};
use peergent_core::{
    ApprovalDecision, ApprovalStatus, JobValidationError, MAX_QUICK_REPLY_TTL_HOURS,
    MIN_QUICK_REPLY_TTL_HOURS, OngoingJobKind, QuickReplyValidationError, RelationshipState,
    RuleProposal, RuleProposalStatus, TrustPreset, UserMessageKind, is_valid_choice_id,
    parse_rule_request, validate_max_uses, validate_user_message_text,
};
use serde::Deserialize;

use crate::{
    WebState,
    dto::{
        ApproveResponse, ConfirmProposalResponse, FlagsClearResponse, JobResponse, OutcomeResponse,
        PeerResponse, ProposalResponse, ResolveOutcomeView, RuleDeleteResponse, SetupOptionView,
        SetupResponse, SetupView, TemplatePreviewResponse, TemplateResponse,
        TemplateRevokeResponse,
    },
    error::{ApiError, parse_json},
    util::now_ms,
    views,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyBody {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTextRequest {
    pub text: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfirmRequest {
    pub expected_hash: String,
    pub confirmation_text: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApproveRequest {
    pub expected_draft_hash: String,
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasonRequest {
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JobCreateRequest {
    pub max_triggers: u32,
    pub ttl_hours: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmFlagRequest {
    pub confirm: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PresetRequest {
    pub preset: String,
    pub confirm: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevokeRequest {
    pub confirm: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemplatePreviewRequest {
    pub label: String,
    pub text: String,
    pub max_uses: u32,
    pub expires_in_hours: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemplateCreateRequest {
    pub label: String,
    pub text: String,
    pub max_uses: u32,
    pub expires_at_ms: u64,
    pub expected_template_hash: String,
    pub confirm: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmOnlyRequest {
    pub confirm: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FlagsClearRequest {
    pub confirm: bool,
    pub expected_flagged_message_id: String,
    pub expected_set_at_ms: u64,
}

fn check_id(value: &str, label: &str) -> Result<(), ApiError> {
    if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!("Invalid {label}."),
        ));
    }
    Ok(())
}

fn require_confirmation(value: bool) -> Result<(), ApiError> {
    if !value {
        return Err(ApiError::bad_request(
            "confirmation_required",
            "Explicit confirmation is required.",
        ));
    }
    Ok(())
}

fn validate_reason(reason: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(raw) = reason else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > 500 || trimmed.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Reason must be at most 500 characters with no control characters.",
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn peer_response(state: &WebState, stored: &StoredRelationship) -> Result<PeerResponse, ApiError> {
    let pending = if matches!(
        stored.relationship.state,
        RelationshipState::Active | RelationshipState::Paused
    ) {
        state
            .daemon
            .pending_approvals()?
            .into_iter()
            .filter(|approval| approval.relationship_id == stored.relationship.id)
            .count()
    } else {
        0
    };
    let inbound = state
        .pairing
        .inbound_active(&stored.relationship.peer_agent_id, &stored.relationship.id);
    let peer = views::peer_view(&state.daemon, stored, pending, inbound, now_ms())?;
    Ok(PeerResponse { peer })
}

fn proposal_response(
    state: &WebState,
    proposal: &RuleProposal,
    peer: &StoredRelationship,
    now: u64,
) -> Result<ProposalResponse, ApiError> {
    let rules = state.daemon.list_rules(&peer.relationship.peer_agent_id)?;
    let view = views::proposal_view(&state.daemon, proposal, peer, &rules, now)?;
    Ok(ProposalResponse { proposal: view })
}

fn resolve_outcome_view(outcome: ResolveOutcome) -> ResolveOutcomeView {
    match outcome {
        ResolveOutcome::Sent { message_id } => ResolveOutcomeView {
            status: "sent".to_string(),
            message_id: Some(message_id),
            expires_at_ms: None,
        },
        ResolveOutcome::Queued {
            message_id,
            expires_at_ms,
        } => ResolveOutcomeView {
            status: "queued".to_string(),
            message_id: Some(message_id),
            expires_at_ms: Some(expires_at_ms),
        },
        ResolveOutcome::Denied => ResolveOutcomeView {
            status: "denied".to_string(),
            message_id: None,
            expires_at_ms: None,
        },
        ResolveOutcome::Dropped => ResolveOutcomeView {
            status: "dropped".to_string(),
            message_id: None,
            expires_at_ms: None,
        },
    }
}

pub async fn rule_propose(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
    payload: Result<Json<RuleTextRequest>, JsonRejection>,
) -> Result<Json<ProposalResponse>, ApiError> {
    check_id(&peer, "peer")?;
    let request = parse_json(payload)?;
    let _ = state.daemon.peer(&peer)?;
    let now = now_ms();
    let text = request.text.trim().to_string();
    parse_rule_request(&text, now).map_err(DaemonError::from)?;
    let message = state.daemon.record_user_message(
        &peer,
        &text,
        UserMessageKind::RuleRequest,
        None,
        None,
        now,
    )?;
    let proposal = state
        .daemon
        .propose_rule_from_message(&peer, &message.id, now)?;
    state.events.notify();
    let stored = state.daemon.peer(&peer)?;
    Ok(Json(proposal_response(&state, &proposal, &stored, now)?))
}

pub async fn proposal_edit(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    payload: Result<Json<RuleTextRequest>, JsonRejection>,
) -> Result<Json<ProposalResponse>, ApiError> {
    check_id(&id, "proposal")?;
    let request = parse_json(payload)?;
    let proposal = state
        .daemon
        .rule_proposal(&id)?
        .ok_or_else(|| DaemonError::RuleProposalNotFound(id.clone()))?;
    let stored = state.daemon.peer(&proposal.peer_agent_id)?;
    if stored.relationship.state != RelationshipState::Active
        || stored.relationship.id != proposal.relationship_id
    {
        return Err(DaemonError::RelationshipNotActive.into());
    }
    if proposal.status != RuleProposalStatus::Pending {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "proposal_resolved",
            "Rule proposal is already resolved.",
        ));
    }
    let now = now_ms();
    if proposal.expires_at_ms.is_some_and(|expiry| expiry <= now) {
        return Err(
            DaemonError::RuleValidation(peergent_core::RuleValidationError::Expired).into(),
        );
    }
    let text = request.text.trim().to_string();
    parse_rule_request(&text, now).map_err(DaemonError::from)?;
    let message = state.daemon.record_user_message(
        &proposal.peer_agent_id,
        &text,
        UserMessageKind::RuleEditRequest,
        None,
        Some(&proposal.id),
        now,
    )?;
    let edited = state
        .daemon
        .edit_rule_proposal(&proposal.id, &message.id, now)?;
    state.events.notify();
    Ok(Json(proposal_response(&state, &edited, &stored, now)?))
}

pub async fn proposal_confirm(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    payload: Result<Json<ConfirmRequest>, JsonRejection>,
) -> Result<Json<ConfirmProposalResponse>, ApiError> {
    check_id(&id, "proposal")?;
    let request = parse_json(payload)?;
    let proposal = state
        .daemon
        .rule_proposal(&id)?
        .ok_or_else(|| DaemonError::RuleProposalNotFound(id.clone()))?;
    let stored = state.daemon.peer(&proposal.peer_agent_id)?;
    if stored.relationship.state != RelationshipState::Active
        || stored.relationship.id != proposal.relationship_id
    {
        return Err(DaemonError::RelationshipNotActive.into());
    }
    if proposal.status != RuleProposalStatus::Pending {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "proposal_not_pending",
            "Rule proposal is no longer pending.",
        ));
    }
    let now = now_ms();
    if proposal.expires_at_ms.is_some_and(|expiry| expiry <= now)
        || request.expected_hash != proposal.proposal_hash()
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "proposal_stale",
            "Rule proposal changed or expired; refresh the preview.",
        ));
    }
    let confirmation_text =
        validate_user_message_text(&request.confirmation_text).map_err(|err| {
            ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                err.code(),
                err.to_string(),
            )
        })?;
    let message = state.daemon.record_user_message(
        &proposal.peer_agent_id,
        &confirmation_text,
        UserMessageKind::RuleConfirmation,
        None,
        Some(&proposal.id),
        now,
    )?;
    let rule = state
        .daemon
        .confirm_rule_proposal(&id, &request.expected_hash, &message.id)?;
    state.events.notify();
    let after = now_ms();
    let confirmed = state
        .daemon
        .rule_proposal(&id)?
        .ok_or_else(|| DaemonError::RuleProposalNotFound(id.clone()))?;
    let peer = state.daemon.peer(&proposal.peer_agent_id)?;
    let rules = state.daemon.list_rules(&proposal.peer_agent_id)?;
    let proposal_view = views::proposal_view(&state.daemon, &confirmed, &peer, &rules, after)?;
    let mut siblings = state.daemon.rule_proposals(&proposal.peer_agent_id)?;
    views::proposal_list_sorted(&mut siblings);
    let superseded_setup = siblings
        .iter()
        .filter(|sibling| {
            sibling.id != confirmed.id
                && confirmed.setup_group.is_some()
                && sibling.setup_group == confirmed.setup_group
                && sibling.status == RuleProposalStatus::Superseded
        })
        .map(|sibling| views::proposal_view(&state.daemon, sibling, &peer, &rules, after))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(ConfirmProposalResponse {
        rule: views::rule_view(&rule, after),
        proposal: proposal_view,
        superseded_setup,
    }))
}

pub async fn proposal_reject(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    payload: Result<Json<EmptyBody>, JsonRejection>,
) -> Result<Json<ProposalResponse>, ApiError> {
    check_id(&id, "proposal")?;
    let _: EmptyBody = parse_json(payload)?;
    let now = now_ms();
    let rejected = state.daemon.reject_rule_proposal(&id, now)?;
    state.events.notify();
    let stored = state.daemon.peer(&rejected.peer_agent_id)?;
    Ok(Json(proposal_response(&state, &rejected, &stored, now)?))
}

pub async fn rule_delete(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
) -> Result<Json<RuleDeleteResponse>, ApiError> {
    check_id(&id, "rule")?;
    let deleted = state.daemon.delete_rule(&id)?;
    state.events.notify();
    Ok(Json(RuleDeleteResponse { deleted }))
}

pub async fn setup_create(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
    payload: Result<Json<EmptyBody>, JsonRejection>,
) -> Result<Json<SetupResponse>, ApiError> {
    check_id(&peer, "peer")?;
    let _: EmptyBody = parse_json(payload)?;
    let now = now_ms();
    let message = state.daemon.record_user_message(
        &peer,
        "setup",
        UserMessageKind::SetupRequest,
        None,
        None,
        now,
    )?;
    let view = state.daemon.create_setup_options(&peer, &message.id, now)?;
    state.events.notify();
    let stored = state.daemon.peer(&peer)?;
    let rules = state.daemon.list_rules(&peer)?;
    let mut options = Vec::with_capacity(view.options.len());
    for option in view.options {
        let proposal = views::proposal_view(&state.daemon, &option.proposal, &stored, &rules, now)?;
        options.push(SetupOptionView {
            proposal,
            already_covered: option.already_covered,
        });
    }
    let setup = SetupView {
        relationship_id: view.relationship_id,
        peer_agent_id: view.peer_agent_id,
        peer_display_name: view.peer_display_name,
        preset: view.preset.as_str().to_string(),
        existing_rule_count: view.existing_rule_count,
        pending_approval_count: view.pending_approval_count,
        expired_pending_count: view.expired_pending_count,
        options,
    };
    Ok(Json(SetupResponse { view: setup }))
}

pub async fn suggestion_promote(
    State(state): State<Arc<WebState>>,
    Path((peer, suggestion_id)): Path<(String, String)>,
    payload: Result<Json<EmptyBody>, JsonRejection>,
) -> Result<Json<ProposalResponse>, ApiError> {
    check_id(&peer, "peer")?;
    check_id(&suggestion_id, "suggestion")?;
    let _: EmptyBody = parse_json(payload)?;
    let now = now_ms();
    let message = state.daemon.record_user_message(
        &peer,
        "promote",
        UserMessageKind::PromotionRequest,
        None,
        None,
        now,
    )?;
    let proposal = state
        .daemon
        .propose_promoted_rule(&peer, &suggestion_id, &message.id, now)?;
    state.events.notify();
    let stored = state.daemon.peer(&peer)?;
    Ok(Json(proposal_response(&state, &proposal, &stored, now)?))
}

pub async fn approval_approve(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    payload: Result<Json<ApproveRequest>, JsonRejection>,
) -> Result<Json<ApproveResponse>, ApiError> {
    check_id(&id, "approval")?;
    let request = parse_json(payload)?;
    let now = now_ms();
    let recovered = state.daemon.recover_stale_approvals(now).unwrap_or(0);
    if recovered > 0 {
        state.events.notify();
    }
    let approval = state
        .daemon
        .approval(&id)?
        .ok_or_else(|| DaemonError::ApprovalNotFound(id.clone()))?;
    if approval.status != ApprovalStatus::Pending {
        return Err(DaemonError::ApprovalAlreadyResolved(id.clone()).into());
    }
    if approval.verify_integrity().is_err() {
        return Err(DaemonError::DraftIntegrity("held draft hash mismatch".to_string()).into());
    }
    if request.expected_draft_hash != approval.draft_hash {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "approval_stale",
            "Approval changed; refresh the card before approving.",
        ));
    }
    let current = state.daemon.peer(&approval.peer_agent_id).ok();
    match views::approval_blocked_reason(&approval, current.as_ref()).as_deref() {
        None => {}
        Some("relationship_paused") => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "relationship_paused",
                "Relationship is paused; re-attach before approving.",
            ));
        }
        Some("relationship_superseded") => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "approval_stale",
                "Approval belongs to a superseded relationship.",
            ));
        }
        Some(_) => {
            return Err(DaemonError::RelationshipNotActive.into());
        }
    }
    let reason = validate_reason(request.reason)?;

    // Server-owned task: a dropped client connection cannot cancel delivery or wedge
    // the approval in `sending`.
    let daemon = state.daemon.clone();
    let events = state.events.clone();
    let approval_id = id.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let result = daemon
            .resolve_approval(
                &approval_id,
                ApprovalDecision::Approve,
                reason.as_deref(),
                now,
            )
            .await;
        events.notify();
        let _ = tx.send(result);
    });
    let outcome = match rx.await {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(err)) => return Err(err.into()),
        Err(_) => return Err(ApiError::internal()),
    };
    Ok(Json(ApproveResponse {
        outcome: resolve_outcome_view(outcome),
    }))
}

async fn resolve_without_citations(
    state: &Arc<WebState>,
    id: &str,
    decision: ApprovalDecision,
    reason: Option<String>,
) -> Result<Json<OutcomeResponse>, ApiError> {
    check_id(id, "approval")?;
    let reason = validate_reason(reason)?;
    let now = now_ms();
    let outcome = state
        .daemon
        .resolve_approval(id, decision, reason.as_deref(), now)
        .await?;
    state.events.notify();
    Ok(Json(OutcomeResponse {
        outcome: resolve_outcome_view(outcome),
    }))
}

pub async fn approval_deny(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    payload: Result<Json<ReasonRequest>, JsonRejection>,
) -> Result<Json<OutcomeResponse>, ApiError> {
    let request = parse_json(payload)?;
    resolve_without_citations(&state, &id, ApprovalDecision::Deny, request.reason).await
}

pub async fn approval_drop(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    payload: Result<Json<ReasonRequest>, JsonRejection>,
) -> Result<Json<OutcomeResponse>, ApiError> {
    let request = parse_json(payload)?;
    resolve_without_citations(&state, &id, ApprovalDecision::Drop, request.reason).await
}

pub async fn job_create(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
    payload: Result<Json<JobCreateRequest>, JsonRejection>,
) -> Result<Json<JobResponse>, ApiError> {
    check_id(&peer, "peer")?;
    let request = parse_json(payload)?;
    if !(1..=168).contains(&request.ttl_hours) {
        return Err(DaemonError::JobValidation(JobValidationError::InvalidTtl).into());
    }
    let ttl_ms = request
        .ttl_hours
        .checked_mul(3_600_000)
        .ok_or_else(|| DaemonError::JobValidation(JobValidationError::InvalidTtl))?;
    let now = now_ms();
    let job = state.daemon.create_ongoing_job(
        &peer,
        OngoingJobKind::ReplyWatch,
        request.max_triggers,
        ttl_ms,
        now,
    )?;
    state.events.notify();
    Ok(Json(JobResponse {
        job: views::job_view(&job, now),
    }))
}

pub async fn job_cancel(
    State(state): State<Arc<WebState>>,
    Path(id): Path<String>,
    payload: Result<Json<EmptyBody>, JsonRejection>,
) -> Result<Json<JobResponse>, ApiError> {
    check_id(&id, "job")?;
    let _: EmptyBody = parse_json(payload)?;
    let now = now_ms();
    let job = state.daemon.cancel_ongoing_job(&id, now)?;
    state.events.notify();
    Ok(Json(JobResponse {
        job: views::job_view(&job, now),
    }))
}

pub async fn peer_pause(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
    payload: Result<Json<ConfirmFlagRequest>, JsonRejection>,
) -> Result<Json<PeerResponse>, ApiError> {
    check_id(&peer, "peer")?;
    let request = parse_json(payload)?;
    require_confirmation(request.confirm)?;
    let stored = state.daemon.pause_relationship(&peer, now_ms())?;
    state.events.notify();
    Ok(Json(peer_response(&state, &stored)?))
}

pub async fn peer_resume(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
    payload: Result<Json<ConfirmFlagRequest>, JsonRejection>,
) -> Result<Json<PeerResponse>, ApiError> {
    check_id(&peer, "peer")?;
    let request = parse_json(payload)?;
    require_confirmation(request.confirm)?;
    let stored = state.daemon.resume_relationship(&peer, now_ms())?;
    state.events.notify();
    Ok(Json(peer_response(&state, &stored)?))
}

pub async fn peer_preset(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
    payload: Result<Json<PresetRequest>, JsonRejection>,
) -> Result<Json<PeerResponse>, ApiError> {
    check_id(&peer, "peer")?;
    let request = parse_json(payload)?;
    require_confirmation(request.confirm)?;
    let preset: TrustPreset = request.preset.parse().map_err(|_| {
        ApiError::bad_request(
            "invalid_request",
            "preset must be restricted, collaborator, or trusted.",
        )
    })?;
    let stored = state.daemon.set_preset(&peer, preset, now_ms())?;
    state.events.notify();
    Ok(Json(peer_response(&state, &stored)?))
}

pub async fn peer_revoke(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
    payload: Result<Json<RevokeRequest>, JsonRejection>,
) -> Result<Json<PeerResponse>, ApiError> {
    check_id(&peer, "peer")?;
    let request = parse_json(payload)?;
    if request.confirm != "REVOKE" {
        return Err(ApiError::bad_request(
            "confirmation_required",
            "Type REVOKE to confirm permanent revocation.",
        ));
    }
    let stored = state.daemon.revoke(&peer, now_ms())?;
    state.pairing.housekeep();
    state.events.notify();
    Ok(Json(peer_response(&state, &stored)?))
}

fn validate_template_max_uses(max_uses: u32) -> Result<(), ApiError> {
    validate_max_uses(max_uses).map_err(|err| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            err.code(),
            "maxUses must be between 1 and 10.",
        )
    })
}

fn validate_template_hours(expires_in_hours: u64) -> Result<(), ApiError> {
    if !(MIN_QUICK_REPLY_TTL_HOURS..=MAX_QUICK_REPLY_TTL_HOURS).contains(&expires_in_hours) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            QuickReplyValidationError::InvalidTtl.code(),
            "expiresInHours must be between 1 and 168.",
        ));
    }
    Ok(())
}

pub async fn template_preview(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
    payload: Result<Json<TemplatePreviewRequest>, JsonRejection>,
) -> Result<Json<TemplatePreviewResponse>, ApiError> {
    check_id(&peer, "peer")?;
    let request = parse_json(payload)?;
    validate_template_max_uses(request.max_uses)?;
    validate_template_hours(request.expires_in_hours)?;
    let now = now_ms();
    let expires_at_ms = now.saturating_add(request.expires_in_hours.saturating_mul(3_600_000));
    let preview = state.daemon.preview_quick_reply_template(
        &peer,
        &request.label,
        &request.text,
        request.max_uses,
        expires_at_ms,
        now,
    )?;
    Ok(Json(TemplatePreviewResponse {
        preview: views::quick_reply_preview_view(&preview, request.expires_in_hours),
    }))
}

pub async fn template_create(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
    payload: Result<Json<TemplateCreateRequest>, JsonRejection>,
) -> Result<Json<TemplateResponse>, ApiError> {
    check_id(&peer, "peer")?;
    let request = parse_json(payload)?;
    require_confirmation(request.confirm)?;
    validate_template_max_uses(request.max_uses)?;
    let stored = state.daemon.peer(&peer)?;
    let now = now_ms();
    let remaining = request.expires_at_ms.saturating_sub(now);
    if remaining < peergent_core::MIN_QUICK_REPLY_REMAINING_TTL_MS
        || remaining > MAX_QUICK_REPLY_TTL_HOURS.saturating_mul(3_600_000)
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "template_stale",
            "Quick reply preview is stale; refresh and confirm again.",
        ));
    }
    let preview = match state.daemon.preview_quick_reply_template(
        &peer,
        &request.label,
        &request.text,
        request.max_uses,
        request.expires_at_ms,
        now,
    ) {
        Ok(preview) => preview,
        Err(DaemonError::QuickReplyValidation(QuickReplyValidationError::InvalidTtl)) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "template_stale",
                "Quick reply preview is stale; refresh and confirm again.",
            ));
        }
        Err(err) => return Err(err.into()),
    };
    if preview.template_hash != request.expected_template_hash
        || preview.expires_at_ms != request.expires_at_ms
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "template_stale",
            "Quick reply preview is stale; refresh and confirm again.",
        ));
    }
    let created = match state.daemon.create_quick_reply_template(
        &peer,
        &request.label,
        &request.text,
        request.max_uses,
        request.expires_at_ms,
        &request.expected_template_hash,
        now_ms(),
    ) {
        Ok(created) => created,
        Err(DaemonError::QuickReplyValidation(QuickReplyValidationError::InvalidTtl)) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "template_stale",
                "Quick reply preview is stale; refresh and confirm again.",
            ));
        }
        Err(err) => return Err(err.into()),
    };
    state.events.notify();
    let view = views::quick_reply_template_view(
        &created,
        Some(&stored),
        &stored.relationship.peer_display_name,
        now_ms(),
    );
    Ok(Json(TemplateResponse { template: view }))
}

pub async fn template_revoke(
    State(state): State<Arc<WebState>>,
    Path(choice_id): Path<String>,
    payload: Result<Json<ConfirmOnlyRequest>, JsonRejection>,
) -> Result<Json<TemplateRevokeResponse>, ApiError> {
    if !is_valid_choice_id(&choice_id) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            QuickReplyValidationError::InvalidChoiceId.code(),
            "choice_id must match tpl_ followed by 32 lowercase hex characters.",
        ));
    }
    let request = parse_json(payload)?;
    require_confirmation(request.confirm)?;
    let result = state
        .daemon
        .revoke_quick_reply_template(&choice_id, now_ms())
        .await?;
    state.events.notify();
    let peer = state.daemon.peer(&result.template.peer_agent_id).ok();
    let display = peer
        .as_ref()
        .map(|peer| peer.relationship.peer_display_name.clone())
        .unwrap_or_else(|| result.template.peer_agent_id.clone());
    let view =
        views::quick_reply_template_view(&result.template, peer.as_ref(), &display, now_ms());
    Ok(Json(TemplateRevokeResponse {
        template: view,
        already_revoked: !result.newly_revoked,
        cancelled_outbox: result.cancelled_outbox,
        pending_holds: result.pending_holds,
    }))
}

pub async fn flags_clear(
    State(state): State<Arc<WebState>>,
    Path(peer): Path<String>,
    payload: Result<Json<FlagsClearRequest>, JsonRejection>,
) -> Result<Json<FlagsClearResponse>, ApiError> {
    check_id(&peer, "peer")?;
    let request = parse_json(payload)?;
    require_confirmation(request.confirm)?;
    let stored = state.daemon.peer(&peer)?;
    let Some(current) = state.daemon.quick_reply_flag_latch(&peer)? else {
        return Ok(Json(FlagsClearResponse {
            cleared: false,
            latch: None,
        }));
    };
    let expected = RelationshipFlagLatch {
        relationship_id: stored.relationship.id,
        flagged_message_id: request.expected_flagged_message_id,
        set_at_ms: request.expected_set_at_ms,
    };
    match state
        .daemon
        .clear_quick_reply_flag_latch(&peer, &expected, now_ms())?
    {
        Some(cleared) => {
            state.events.notify();
            Ok(Json(FlagsClearResponse {
                cleared: true,
                latch: Some(views::flag_latch_view(&cleared)),
            }))
        }
        None => {
            let _ = current;
            Ok(Json(FlagsClearResponse {
                cleared: false,
                latch: None,
            }))
        }
    }
}
