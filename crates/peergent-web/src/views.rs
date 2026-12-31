use std::collections::{BTreeSet, HashMap};

use peergent::{
    ApprovalQuickReplyProvenance, AuditEntry, Daemon, MessageDirection, RelationshipFlagLatch,
    StoredMessage, StoredRelationship,
};
use peergent_core::{
    Approval, ApprovalStatus, EndpointDescriptor, MessageKind, OngoingJob, Part, QuickReplyPreview,
    QuickReplyTemplate, RelationshipState, Rule, RuleProposal, RuleProposalOrigin,
    RuleProposalStatus, StandingRuleSuggestion, UserMessage, derive_data_classes,
    existing_rule_covers,
};

use crate::dto::{
    ApprovalQuickReplyProvenanceView, ApprovalView, AuditEntryView, ConnectorDiagnosticsView,
    ConstraintsDto, DoctorAuditView, DoctorCheck, DoctorView, EndpointDto, FlagLatchView,
    InboundListenerView, JobView, JobsResponse, MessageView, MessagesResponse,
    OutboundPolicyDetailView, PartDto, PeerView, PostboxOutboxDto, ProposalOriginDto,
    ProposalScopeLimitDto, ProposalView, QuickReplyTemplateView, RuleView, RulesResponse,
    SetupSummaryView, StatusView, SuggestionView, TemplatePreviewView, UserMessageView,
};

pub fn part_to_dto(part: &Part) -> PartDto {
    match part {
        Part::Text { text } => PartDto::Text { text: text.clone() },
        Part::File {
            name,
            sha256,
            mime,
            size,
        } => PartDto::File {
            name: name.clone(),
            sha256: sha256.clone(),
            mime: mime.clone(),
            size: *size,
        },
    }
}

pub fn parts_to_dto(parts: &[Part]) -> Vec<PartDto> {
    parts.iter().map(part_to_dto).collect()
}

pub fn endpoint_to_dto(endpoint: &EndpointDescriptor) -> EndpointDto {
    match endpoint {
        EndpointDescriptor::Tcp { addr } => EndpointDto::Tcp { addr: addr.clone() },
        EndpointDescriptor::Iroh {
            endpoint_id,
            relay_url,
            direct_addrs,
        } => EndpointDto::Iroh {
            endpoint_id: endpoint_id.clone(),
            relay_url: relay_url.clone(),
            direct_addrs: direct_addrs.clone(),
        },
    }
}

pub fn endpoints_to_dto(endpoints: &[EndpointDescriptor]) -> Vec<EndpointDto> {
    endpoints.iter().map(endpoint_to_dto).collect()
}

pub fn approval_status_str(status: ApprovalStatus) -> &'static str {
    match status {
        ApprovalStatus::Pending => "pending",
        ApprovalStatus::Sending => "sending",
        ApprovalStatus::Approved => "approved",
        ApprovalStatus::Denied => "denied",
        ApprovalStatus::Dropped => "dropped",
    }
}

pub fn message_kind_str(kind: MessageKind) -> &'static str {
    match kind {
        MessageKind::Message => "message",
        MessageKind::Ack => "ack",
        MessageKind::Receipt => "receipt",
        MessageKind::Control => "control",
    }
}

pub fn user_message_view(message: &UserMessage) -> UserMessageView {
    UserMessageView {
        id: message.id.clone(),
        relationship_id: message.relationship_id.clone(),
        peer_agent_id: message.peer_agent_id.clone(),
        kind: message.kind.as_str().to_string(),
        text: message.text.clone(),
        created_at_ms: message.created_at_ms,
        reply_to_approval_id: message.reply_to_approval_id.clone(),
        reply_to_proposal_id: message.reply_to_proposal_id.clone(),
        quote_hash: message.quote_hash(),
    }
}

fn constraints_dto(constraints: &peergent_core::RuleConstraints) -> ConstraintsDto {
    ConstraintsDto {
        time_window_start_ms: constraints.time_window_start_ms,
        time_window_end_ms: constraints.time_window_end_ms,
    }
}

pub fn rule_view(rule: &Rule, now: u64) -> RuleView {
    RuleView {
        id: rule.id.clone(),
        relationship_id: rule.relationship_id.clone(),
        effect: rule.effect.as_str().to_string(),
        capabilities: rule
            .capabilities
            .iter()
            .map(|capability| capability.as_str().to_string())
            .collect(),
        data_classes: rule.data_classes.clone(),
        constraints: constraints_dto(&rule.constraints),
        text: rule.text.clone(),
        source_quote_hash: rule.source_quote_hash.clone(),
        created_at_ms: rule.created_at_ms,
        expires_at_ms: rule.expires_at_ms,
        expired: rule.is_expired(now),
    }
}

fn origin_dto(origin: &RuleProposalOrigin) -> ProposalOriginDto {
    match origin {
        RuleProposalOrigin::Authoring => ProposalOriginDto::Authoring,
        RuleProposalOrigin::Setup { option } => ProposalOriginDto::Setup { option: *option },
        RuleProposalOrigin::Promotion { approval_ids } => ProposalOriginDto::Promotion {
            approval_ids: approval_ids.clone(),
        },
        RuleProposalOrigin::Edit {
            previous_proposal_id,
        } => ProposalOriginDto::Edit {
            previous_proposal_id: previous_proposal_id.clone(),
        },
    }
}

pub fn proposal_view(
    daemon: &Daemon,
    proposal: &RuleProposal,
    peer: &StoredRelationship,
    rules: &[Rule],
    now: u64,
) -> Result<ProposalView, peergent::DaemonError> {
    let expired = proposal.expires_at_ms.is_some_and(|expiry| expiry <= now);
    let source_message = daemon
        .user_message(&proposal.source_message_id)?
        .as_ref()
        .map(user_message_view);
    let actionable = proposal.status == RuleProposalStatus::Pending
        && !expired
        && peer.relationship.state == peergent_core::RelationshipState::Active
        && proposal.relationship_id == peer.relationship.id;
    Ok(ProposalView {
        proposal_id: proposal.id.clone(),
        proposal_hash: proposal.proposal_hash(),
        relationship_id: proposal.relationship_id.clone(),
        peer_agent_id: proposal.peer_agent_id.clone(),
        peer_display_name: proposal.peer_display_name.clone(),
        status: proposal.status.as_str().to_string(),
        origin: origin_dto(&proposal.origin),
        setup_group: proposal.setup_group.clone(),
        original_request: proposal.original_request.clone(),
        effect: proposal.effect.as_str().to_string(),
        capabilities: proposal
            .capabilities
            .iter()
            .map(|capability| capability.as_str().to_string())
            .collect(),
        data_classes: proposal.data_classes.clone(),
        constraints: constraints_dto(&proposal.constraints),
        expires_at_ms: proposal.expires_at_ms,
        expiry_basis: proposal.expiry_basis.as_str().to_string(),
        rule_text: proposal.rule_text.clone(),
        source_message_id: proposal.source_message_id.clone(),
        source_quote_hash: proposal.source_quote_hash.clone(),
        scope_limit: ProposalScopeLimitDto {
            effect: proposal.scope_limit.effect.as_str().to_string(),
            capabilities: proposal
                .scope_limit
                .capabilities
                .iter()
                .map(|capability| capability.as_str().to_string())
                .collect(),
            data_classes: proposal.scope_limit.data_classes.clone(),
            expires_at_ms: proposal.scope_limit.expires_at_ms,
            allow_permanent: proposal.scope_limit.allow_permanent,
        },
        replaces: proposal.replaces.clone(),
        created_at_ms: proposal.created_at_ms,
        resolved_at_ms: proposal.resolved_at_ms,
        confirmed_rule_id: proposal.confirmed_rule_id.clone(),
        expired,
        existing_rule_covers: existing_rule_covers(
            rules,
            proposal.effect,
            &proposal.data_classes,
            now,
        ),
        actionable,
        source_message,
    })
}

pub fn suggestion_view(suggestion: &StandingRuleSuggestion) -> SuggestionView {
    SuggestionView {
        id: suggestion.id.clone(),
        relationship_id: suggestion.relationship_id.clone(),
        peer_agent_id: suggestion.peer_agent_id.clone(),
        peer_display_name: suggestion.peer_display_name.clone(),
        effect: suggestion.effect.as_str().to_string(),
        capabilities: suggestion
            .capabilities
            .iter()
            .map(|capability| capability.as_str().to_string())
            .collect(),
        data_classes: suggestion.data_classes.clone(),
        approved_count: suggestion.approved_count,
        approval_ids: suggestion.approval_ids.clone(),
        max_expiry_ms: suggestion.max_expiry_ms,
    }
}

/// Current (newest) relationship for every unique peer, via `daemon.peer`.
pub fn current_relationships(
    daemon: &Daemon,
) -> Result<HashMap<String, StoredRelationship>, peergent::DaemonError> {
    let peers: BTreeSet<String> = daemon
        .list_peers()?
        .into_iter()
        .map(|stored| stored.relationship.peer_agent_id)
        .collect();
    let mut current = HashMap::new();
    for peer_id in peers {
        let stored = daemon.peer(&peer_id)?;
        current.insert(peer_id, stored);
    }
    Ok(current)
}

/// Actionable pending approvals: only the current relationship per peer, Active or
/// Paused; ordered oldest first. Revoked/superseded approvals are excluded.
pub fn actionable_pending_approvals(
    daemon: &Daemon,
) -> Result<Vec<(Approval, StoredRelationship, Option<String>)>, peergent::DaemonError> {
    let current = current_relationships(daemon)?;
    let mut out = Vec::new();
    for approval in daemon.pending_approvals()? {
        let Some(peer) = current.get(&approval.peer_agent_id) else {
            continue;
        };
        if approval.relationship_id != peer.relationship.id {
            continue;
        }
        if !matches!(
            peer.relationship.state,
            peergent_core::RelationshipState::Active | peergent_core::RelationshipState::Paused
        ) {
            continue;
        }
        let blocked = approval_blocked_reason(&approval, Some(peer));
        out.push((approval, peer.clone(), blocked));
    }
    out.sort_by(|(left, _, _), (right, _, _)| {
        left.created_at_ms
            .cmp(&right.created_at_ms)
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(out)
}

pub fn approval_blocked_reason(
    approval: &Approval,
    current: Option<&StoredRelationship>,
) -> Option<String> {
    if approval.status != ApprovalStatus::Pending {
        return None;
    }
    let Some(current) = current else {
        return Some("relationship_inactive".to_string());
    };
    if approval.relationship_id == current.relationship.id {
        match current.relationship.state {
            peergent_core::RelationshipState::Active => None,
            peergent_core::RelationshipState::Paused => Some("relationship_paused".to_string()),
            _ => Some("relationship_inactive".to_string()),
        }
    } else {
        Some("relationship_superseded".to_string())
    }
}

pub fn approval_view(
    approval: &Approval,
    current: Option<&StoredRelationship>,
    peer_display_name: &str,
) -> ApprovalView {
    ApprovalView {
        approval_id: approval.id.clone(),
        relationship_id: approval.relationship_id.clone(),
        peer_agent_id: approval.peer_agent_id.clone(),
        peer_display_name: peer_display_name.to_string(),
        draft_hash: approval.draft_hash.clone(),
        capability: approval.draft.capability.as_str().to_string(),
        data_classes: approval.draft.data_classes.clone(),
        parts: parts_to_dto(&approval.draft.parts),
        trigger: approval.trigger.clone(),
        reason: approval.reason.clone(),
        status: approval_status_str(approval.status).to_string(),
        created_at_ms: approval.created_at_ms,
        resolved_at_ms: approval.resolved_at_ms,
        integrity_ok: approval.verify_integrity().is_ok(),
        blocked_reason: approval_blocked_reason(approval, current),
        quick_reply_provenance: None,
    }
}

pub fn quick_reply_template_view(
    template: &QuickReplyTemplate,
    peer: Option<&StoredRelationship>,
    peer_display_name: &str,
    now: u64,
) -> QuickReplyTemplateView {
    let integrity_ok = template.verify_integrity().is_ok();
    let status = template.status(now).as_str();
    let relationship_can_chat = peer.is_some_and(|peer| {
        peer.relationship.state == RelationshipState::Active
            && peer
                .relationship
                .has_capability(peergent_core::Capability::ChatSend)
    });
    QuickReplyTemplateView {
        choice_id: template.choice_id.clone(),
        relationship_id: template.relationship_id.clone(),
        peer_agent_id: template.peer_agent_id.clone(),
        peer_display_name: peer_display_name.to_string(),
        label: template.label.clone(),
        text: template.text.clone(),
        template_hash: template.template_hash.clone(),
        draft_hash: template.draft_hash.clone(),
        capability: template.capability().as_str().to_string(),
        data_classes: derive_data_classes(&template.draft().parts),
        max_uses: template.max_uses,
        uses_count: template.uses_count,
        remaining_uses: template.uses_remaining(),
        created_at_ms: template.created_at_ms,
        expires_at_ms: template.expires_at_ms,
        revoked_at_ms: template.revoked_at_ms,
        revoke_reason: template
            .revoke_reason
            .map(|reason| reason.as_str().to_string()),
        integrity_ok,
        status: status.to_string(),
        usable: integrity_ok && relationship_can_chat && status == "active",
    }
}

pub fn flag_latch_view(latch: &RelationshipFlagLatch) -> FlagLatchView {
    FlagLatchView {
        relationship_id: latch.relationship_id.clone(),
        flagged_message_id: latch.flagged_message_id.clone(),
        set_at_ms: latch.set_at_ms,
    }
}

pub fn quick_reply_preview_view(
    preview: &QuickReplyPreview,
    expires_in_hours: u64,
) -> TemplatePreviewView {
    TemplatePreviewView {
        label: preview.label.clone(),
        text: preview.text.clone(),
        label_chars: preview.label_chars,
        text_chars: preview.text_chars,
        data_classes: preview.data_classes.clone(),
        max_uses: preview.max_uses,
        expires_in_hours,
        expires_at_ms: preview.expires_at_ms,
        template_hash: preview.template_hash.clone(),
        draft_hash: preview.draft_hash.clone(),
    }
}

pub fn approval_quick_reply_provenance_view(
    daemon: &Daemon,
    approval_id: &str,
    now: u64,
) -> Option<ApprovalQuickReplyProvenanceView> {
    let provenance: ApprovalQuickReplyProvenance =
        daemon.approval_quick_reply_provenance(approval_id).ok()??;
    let template = daemon
        .quick_reply_template_by_id(&provenance.choice_id)
        .ok()
        .flatten();
    let template_status = match template {
        None => "missing".to_string(),
        Some(template) if template.verify_integrity().is_err() => "integrity_failed".to_string(),
        Some(template) => template.status(now).as_str().to_string(),
    };
    Some(ApprovalQuickReplyProvenanceView {
        choice_id: provenance.choice_id,
        template_hash: provenance.template_hash,
        template_status,
    })
}

pub fn approval_view_for(
    daemon: &Daemon,
    approval: &Approval,
) -> Result<ApprovalView, peergent::DaemonError> {
    let current = daemon.peer(&approval.peer_agent_id).ok();
    let display = current
        .as_ref()
        .map(|peer| peer.relationship.peer_display_name.clone())
        .unwrap_or_else(|| approval.peer_agent_id.clone());
    let mut view = approval_view(approval, current.as_ref(), &display);
    view.quick_reply_provenance =
        approval_quick_reply_provenance_view(daemon, &approval.id, peergent::util::now_ms());
    Ok(view)
}

#[allow(dead_code)]
pub fn peer_display_name(daemon: &Daemon, peer_agent_id: &str) -> String {
    daemon
        .peer(peer_agent_id)
        .map(|peer| peer.relationship.peer_display_name)
        .unwrap_or_else(|_| peer_agent_id.to_string())
}

fn scoped_pending_counts(
    daemon: &Daemon,
    current: &HashMap<String, StoredRelationship>,
) -> Result<HashMap<String, usize>, peergent::DaemonError> {
    let mut counts = HashMap::new();
    for approval in daemon.pending_approvals()? {
        let Some(peer) = current.get(&approval.peer_agent_id) else {
            continue;
        };
        if approval.relationship_id == peer.relationship.id
            && matches!(
                peer.relationship.state,
                peergent_core::RelationshipState::Active | peergent_core::RelationshipState::Paused
            )
        {
            *counts
                .entry(peer.relationship.peer_agent_id.clone())
                .or_insert(0) += 1;
        }
    }
    Ok(counts)
}

pub fn peer_view(
    daemon: &Daemon,
    stored: &StoredRelationship,
    pending_approvals: usize,
    inbound_listener_active: bool,
    now: u64,
) -> Result<PeerView, peergent::DaemonError> {
    let jobs = daemon.list_ongoing_jobs_readonly(&stored.relationship.peer_agent_id)?;
    let active_job_count = jobs
        .iter()
        .filter(|job| job.effective_status(now) == peergent_core::OngoingJobStatus::Active)
        .count();
    let state = stored.relationship.state;
    Ok(PeerView {
        agent_id: stored.relationship.peer_agent_id.clone(),
        display_name: stored.relationship.peer_display_name.clone(),
        relationship_id: stored.relationship.id.clone(),
        state: state.as_str().to_string(),
        preset: stored.relationship.preset.as_str().to_string(),
        key_state: peergent::relationship_key_state(stored).to_string(),
        legacy_v2: peergent::relationship_key_state(stored) == "legacy_v2",
        peer_key_generation: stored.peer_key_generation,
        ml_dsa_fingerprint: peergent_crypto::ml_dsa_fingerprint(&stored.peer_ml_dsa_pub),
        endpoints: endpoints_to_dto(&stored.peer_endpoints),
        space_only: stored.relationship.space_only,
        generation: stored.relationship.generation,
        revision: stored.relationship.revision,
        started_at_ms: stored.relationship.started_at_ms,
        created_at_ms: stored.relationship.created_at_ms,
        updated_at_ms: stored.relationship.updated_at_ms,
        can_detach: state == peergent_core::RelationshipState::Active,
        can_resume: state == peergent_core::RelationshipState::Paused,
        can_revoke: matches!(
            state,
            peergent_core::RelationshipState::Active | peergent_core::RelationshipState::Paused
        ),
        pending_approvals,
        active_job_count,
        inbound_listener_active,
    })
}

pub fn list_peer_views(
    daemon: &Daemon,
    now: u64,
    inbound_active: &dyn Fn(&str, &str) -> bool,
) -> Result<Vec<PeerView>, peergent::DaemonError> {
    let current = current_relationships(daemon)?;
    let pending_counts = scoped_pending_counts(daemon, &current)?;
    let mut peers: Vec<StoredRelationship> = current.into_values().collect();
    peers.sort_by(|left, right| {
        left.relationship
            .peer_display_name
            .to_lowercase()
            .cmp(&right.relationship.peer_display_name.to_lowercase())
            .then_with(|| {
                left.relationship
                    .peer_agent_id
                    .cmp(&right.relationship.peer_agent_id)
            })
    });
    let mut out = Vec::with_capacity(peers.len());
    for peer in peers {
        let peer_id = peer.relationship.peer_agent_id.clone();
        let pending = pending_counts.get(&peer_id).copied().unwrap_or(0);
        let inbound = inbound_active(&peer_id, &peer.relationship.id);
        out.push(peer_view(daemon, &peer, pending, inbound, now)?);
    }
    Ok(out)
}

pub fn message_view(daemon: &Daemon, message: &StoredMessage) -> MessageView {
    let direction = match message.direction {
        MessageDirection::Inbound => "inbound",
        MessageDirection::Outbound => "outbound",
    };
    let parts = message.envelope.parts();
    let inbound_flags = if message.direction == MessageDirection::Inbound {
        daemon
            .assess_inbound(parts)
            .codes()
            .into_iter()
            .map(str::to_string)
            .collect()
    } else {
        Vec::new()
    };
    MessageView {
        message_id: message.envelope.id().to_string(),
        direction: direction.to_string(),
        kind: message_kind_str(message.envelope.kind()).to_string(),
        ts_ms: message.envelope.ts_ms(),
        created_at_ms: message.created_at_ms,
        from: message.envelope.from().to_string(),
        to: message.envelope.to().to_string(),
        parts: parts_to_dto(parts),
        inbound_flags,
        legacy_v2: message.envelope.is_legacy_v2(),
    }
}

pub fn messages_response(daemon: &Daemon, messages: &[StoredMessage]) -> MessagesResponse {
    MessagesResponse {
        messages: messages
            .iter()
            .map(|message| message_view(daemon, message))
            .collect(),
    }
}

pub fn proposal_list_sorted(proposals: &mut [RuleProposal]) {
    proposals.sort_by(|left, right| {
        right
            .created_at_ms
            .cmp(&left.created_at_ms)
            .then_with(|| right.id.cmp(&left.id))
    });
}

pub fn rule_list_sorted(rules: &mut [Rule]) {
    rules.sort_by(|left, right| {
        right
            .created_at_ms
            .cmp(&left.created_at_ms)
            .then_with(|| right.id.cmp(&left.id))
    });
}

pub fn rules_response(
    daemon: &Daemon,
    peer_agent_id: &str,
    now: u64,
) -> Result<RulesResponse, peergent::DaemonError> {
    let peer = daemon.peer(peer_agent_id)?;
    let mut rules = daemon.list_rules(peer_agent_id)?;
    rule_list_sorted(&mut rules);
    let mut proposals = daemon.rule_proposals(peer_agent_id)?;
    proposal_list_sorted(&mut proposals);
    let proposals = proposals
        .iter()
        .map(|proposal| proposal_view(daemon, proposal, &peer, &rules, now))
        .collect::<Result<Vec<_>, _>>()?;
    let suggestions = daemon
        .standing_rule_suggestions(peer_agent_id, now)?
        .iter()
        .map(suggestion_view)
        .collect();
    let existing_rule_count = rules.iter().filter(|rule| !rule.is_expired(now)).count();
    let pending_approval_count = daemon
        .pending_approvals()?
        .into_iter()
        .filter(|approval| approval.relationship_id == peer.relationship.id)
        .count();
    let expired_pending_count = daemon
        .rule_proposals(peer_agent_id)?
        .into_iter()
        .filter(|proposal| {
            proposal.status == RuleProposalStatus::Pending
                && proposal.expires_at_ms.is_some_and(|expiry| expiry <= now)
        })
        .count();
    Ok(RulesResponse {
        rules: rules.iter().map(|rule| rule_view(rule, now)).collect(),
        proposals,
        suggestions,
        setup_summary: SetupSummaryView {
            existing_rule_count,
            pending_approval_count,
            expired_pending_count,
        },
    })
}

pub fn job_view(job: &OngoingJob, now: u64) -> JobView {
    JobView {
        id: job.id.clone(),
        relationship_id: job.relationship_id.clone(),
        peer_agent_id: job.peer_agent_id.clone(),
        kind: job.kind.as_str().to_string(),
        status: job.status.as_str().to_string(),
        effective_status: job.effective_status(now).as_str().to_string(),
        task: job.task.clone(),
        trigger: job.trigger.clone(),
        max_triggers: job.max_triggers,
        triggers_used: job.triggers_used,
        expires_at_ms: job.expires_at_ms,
        created_at_ms: job.created_at_ms,
        updated_at_ms: job.updated_at_ms,
    }
}

pub fn jobs_response(
    daemon: &Daemon,
    peer_agent_id: &str,
    now: u64,
) -> Result<JobsResponse, peergent::DaemonError> {
    let jobs = daemon.list_ongoing_jobs_readonly(peer_agent_id)?;
    Ok(JobsResponse {
        jobs: jobs.iter().map(|job| job_view(job, now)).collect(),
    })
}

pub fn audit_entry_view(entry: &AuditEntry) -> AuditEntryView {
    AuditEntryView {
        seq: entry.seq,
        ts_ms: entry.ts_ms,
        actor: entry.actor.clone(),
        event: entry.event.clone(),
        detail_json: entry.detail_json.clone(),
        detail: serde_json::from_str(&entry.detail_json).ok(),
        prev_hash: entry.prev_hash.clone(),
        hash: entry.hash.clone(),
    }
}

pub fn status_view(
    daemon: &Daemon,
    now: u64,
    inbound_listeners: Vec<InboundListenerView>,
) -> Result<StatusView, peergent::DaemonError> {
    let current = current_relationships(daemon)?;
    let device = daemon.current_device()?;
    let outbox = daemon.postbox_outbox_counts()?;
    let pending_counts = scoped_pending_counts(daemon, &current)?;
    let global_pending = daemon.pending_approvals()?.len();
    let pending_approvals: usize = pending_counts.values().sum();
    let active_peer_count = current
        .values()
        .filter(|peer| peer.relationship.state == peergent_core::RelationshipState::Active)
        .count();
    let mut pending_proposals = 0usize;
    let mut active_jobs = 0usize;
    for peer in current.values() {
        let peer_id = &peer.relationship.peer_agent_id;
        pending_proposals += daemon
            .rule_proposals(peer_id)?
            .into_iter()
            .filter(|proposal| {
                proposal.status == RuleProposalStatus::Pending
                    && proposal.expires_at_ms.is_none_or(|expiry| expiry > now)
            })
            .count();
        active_jobs += daemon
            .list_ongoing_jobs_readonly(peer_id)?
            .into_iter()
            .filter(|job| job.effective_status(now) == peergent_core::OngoingJobStatus::Active)
            .count();
    }
    let keystore_version = daemon.keystore_version();
    let policy = daemon.quick_reply_policy_status(now)?;
    let connector_diag = daemon.connector_diagnostics();
    Ok(StatusView {
        agent_id: daemon.agent_id().to_string(),
        display_name: daemon.display_name().to_string(),
        key_generation: daemon.key_generation(),
        device_id: device.device_id,
        device_name: device.display_name,
        devices_active: daemon.active_device_count()?,
        keystore_version,
        legacy_keystore: keystore_version == 1,
        pq_key_origin: daemon.pq_key_origin().to_string(),
        legacy_pq_keys: daemon.pq_key_origin() == "legacy_v1_derived",
        root_pq_origin: daemon.root_pq_origin().to_string(),
        legacy_root_keys: daemon.root_pq_origin() == "legacy_v1_derived",
        protocol_version: peergent::PROTOCOL_VERSION,
        version: env!("CARGO_PKG_VERSION").to_string(),
        outbound_policy: policy.outbound_policy.to_string(),
        outbound_policy_detail: OutboundPolicyDetailView {
            free_text: policy.outbound_policy_detail.free_text.to_string(),
            quick_replies: policy.outbound_policy_detail.quick_replies.to_string(),
            flagged_inbound: policy.outbound_policy_detail.flagged_inbound.to_string(),
            acp_quick_replies: policy.outbound_policy_detail.acp_quick_replies.to_string(),
        },
        quick_replies_active: policy.quick_replies_active,
        review_mode: if daemon.has_reviewer() {
            "reviewer"
        } else {
            "strict"
        }
        .to_string(),
        broker_mode: daemon.broker_mode().to_string(),
        connector_mode: connector_diag.mode,
        connector_enabled: connector_diag.connector_enabled,
        connector_switch_state: connector_diag.switch_state,
        connector_grants_active: connector_diag.grants_active,
        acp_mode: daemon.acp_agent().unwrap_or("off").to_string(),
        postbox_mode: if daemon.postbox_enabled() {
            "on"
        } else {
            "off"
        }
        .to_string(),
        postbox_outbox: PostboxOutboxDto {
            pending: outbox.pending,
            deposited: outbox.deposited,
            withdraw_pending: outbox.withdraw_pending,
        },
        peer_count: current.len(),
        active_peer_count,
        pending_approvals,
        stale_pending_approvals: global_pending.saturating_sub(pending_approvals),
        pending_proposals,
        active_jobs,
        inbound_listeners,
        server_time_ms: now,
    })
}

pub fn doctor_view(daemon: &Daemon, status: StatusView, now: u64) -> DoctorView {
    let (audit_ok, audit_entries, audit_error) = match daemon.audit_verify() {
        Ok(entries) => (true, Some(entries), None),
        Err(_) => (
            false,
            None,
            Some("Audit chain verification failed.".to_string()),
        ),
    };
    let keystore_exists = daemon.data_dir().join("identity.json").exists();
    // Count only the current (newest) relationship per peer: a re-paired v3 peer
    // whose old superseded row was legacy v2 is no longer a legacy v2 peer.
    let legacy_v2_peers = current_relationships(daemon)
        .map(|current| {
            current
                .values()
                .filter(|peer| peergent::relationship_key_state(peer) == "legacy_v2")
                .count()
        })
        .unwrap_or(0);
    let mut checks = Vec::new();
    checks.push(DoctorCheck {
        id: "audit_chain".to_string(),
        label: "Audit hash chain".to_string(),
        status: if audit_ok { "ok" } else { "fail" }.to_string(),
        detail: if audit_ok {
            format!("Verified {} entries.", audit_entries.unwrap_or(0))
        } else {
            "Audit chain verification failed.".to_string()
        },
    });
    checks.push(DoctorCheck {
        id: "keystore".to_string(),
        label: "Encrypted keystore file".to_string(),
        status: if keystore_exists { "ok" } else { "fail" }.to_string(),
        detail: if keystore_exists {
            "identity.json is present.".to_string()
        } else {
            "identity.json is missing.".to_string()
        },
    });
    checks.push(DoctorCheck {
        id: "legacy_keystore".to_string(),
        label: "Keystore format".to_string(),
        status: if status.legacy_keystore {
            "warn"
        } else {
            "ok"
        }
        .to_string(),
        detail: if status.legacy_keystore {
            "Legacy v1 keystore format detected; rotate identity or recreate the identity to upgrade to keystore v3.".to_string()
        } else {
            "Keystore v3 (current format).".to_string()
        },
    });
    checks.push(DoctorCheck {
        id: "legacy_pq_keys".to_string(),
        label: "Operational PQ key provenance".to_string(),
        status: if status.legacy_pq_keys { "warn" } else { "ok" }.to_string(),
        detail: if status.legacy_pq_keys {
            "Operational PQ keys were derived from the legacy Ed25519 seed; rotate identity for fresh operational PQ keys.".to_string()
        } else {
            "Operational PQ keys are fresh.".to_string()
        },
    });
    checks.push(DoctorCheck {
        id: "legacy_root_keys".to_string(),
        label: "Root PQ key provenance".to_string(),
        status: if status.legacy_root_keys {
            "warn"
        } else {
            "ok"
        }
        .to_string(),
        detail: if status.legacy_root_keys {
            "Root ML-DSA key is legacy-derived; old v1 keystores/backups remain root-equivalent."
                .to_string()
        } else {
            "Root PQ key is fresh.".to_string()
        },
    });
    checks.push(DoctorCheck {
        id: "legacy_v2_peers".to_string(),
        label: "Legacy v2 peers".to_string(),
        status: if legacy_v2_peers > 0 { "warn" } else { "ok" }.to_string(),
        detail: if legacy_v2_peers > 0 {
            format!(
                "{legacy_v2_peers} legacy v2 peer(s) present; legacy history is display-only and re-pairing is required for protocol v3."
            )
        } else {
            "No legacy v2 peers.".to_string()
        },
    });
    checks.push(DoctorCheck {
        id: "review_mode".to_string(),
        label: "Outbound review".to_string(),
        status: "ok".to_string(),
        detail: if status.review_mode == "reviewer" {
            "Reviewer triage configured (tightening only: deny/ask); every free-text draft still waits for human approval."
                .to_string()
        } else {
            "No reviewer configured; every free-text draft is held for human approval.".to_string()
        },
    });
    checks.push(DoctorCheck {
        id: "acp_runtime".to_string(),
        label: "ACP runtime".to_string(),
        status: "ok".to_string(),
        detail: if status.acp_mode == "off" {
            "ACP runtime is off (external harness opt-in via CLI environment).".to_string()
        } else {
            format!(
                "ACP runtime configured: {} (explicit CLI `ask --runtime acp` only).",
                status.acp_mode
            )
        },
    });
    checks.push(DoctorCheck {
        id: "broker".to_string(),
        label: "Broker runtime".to_string(),
        status: "ok".to_string(),
        detail: format!("Broker mode: {}.", status.broker_mode),
    });
    let connector_diag = daemon.connector_diagnostics();
    let connector_ok = (connector_diag.mode == "off"
        && connector_diag.switch_state != "disabled"
        && connector_diag.switch_state != "corrupt")
        || (connector_diag.mode == "vault_worker"
            && connector_diag.connector_enabled
            && connector_diag.vault_present
            && connector_diag.vault_permissions_ok
            && connector_diag.passphrase_present
            && connector_diag.passphrase_permissions_ok
            && connector_diag.catalog_state == "ok");
    checks.push(DoctorCheck {
        id: "connectors".to_string(),
        label: "Connector vault".to_string(),
        status: if connector_ok { "ok" } else { "warn" }.to_string(),
        detail: format!(
            "Connector mode: {}; switch: {}; enabled: {}; vault present: {}, passphrase present: {}, catalog: {} ({} account(s)), active grants: {}.",
            connector_diag.mode,
            connector_diag.switch_state,
            connector_diag.connector_enabled,
            connector_diag.vault_present,
            connector_diag.passphrase_present,
            connector_diag.catalog_state,
            connector_diag.catalog_accounts,
            connector_diag.grants_active
        ),
    });
    checks.push(DoctorCheck {
        id: "postbox".to_string(),
        label: "Postbox outbox".to_string(),
        status: if status.postbox_outbox.withdraw_pending > 0 {
            "warn"
        } else {
            "ok"
        }
        .to_string(),
        detail: format!(
            "Postbox {}; pending {}, deposited {}, withdraw-pending {}.",
            status.postbox_mode,
            status.postbox_outbox.pending,
            status.postbox_outbox.deposited,
            status.postbox_outbox.withdraw_pending
        ),
    });
    checks.push(DoctorCheck {
        id: "inbound_listener".to_string(),
        label: "Web inbound listeners".to_string(),
        status: if status.active_peer_count > 0 && status.inbound_listeners.is_empty() {
            "warn"
        } else {
            "ok"
        }
        .to_string(),
        detail: if status.inbound_listeners.is_empty() {
            "No inbound listener is active in this web process; use `peergent serve` or pair in this UI to receive messages.".to_string()
        } else {
            format!(
                "{} inbound listener(s) active in this web process (process-lifetime only).",
                status.inbound_listeners.len()
            )
        },
    });
    let mut warnings = Vec::new();
    if status.legacy_pq_keys {
        warnings.push(
            "Legacy v1 keystore provenance: operational PQ keys were derived from the legacy Ed25519 seed; run `peergent identity rotate` to generate fresh operational PQ keys."
                .to_string(),
        );
    }
    if status.legacy_root_keys {
        warnings.push(
            "Root ML-DSA key is legacy-derived and remains legacy root authority until you create a fresh identity."
                .to_string(),
        );
    }
    if status.legacy_keystore {
        warnings.push(
            "Legacy v1 keystore format detected; operational/root PQ provenance warnings continue to apply until identity rotation or a fresh identity."
                .to_string(),
        );
    }
    if legacy_v2_peers > 0 {
        warnings.push(format!(
            "{} legacy v2 peer(s) present; legacy history is display-only and re-pairing is required for protocol v3.",
            legacy_v2_peers
        ));
    }
    if connector_diag.vault_present && !connector_diag.passphrase_present {
        warnings.push(
            "Connector vault is present but the passphrase file is missing; connector actions fail closed until it is restored."
                .to_string(),
        );
    }
    if connector_diag.passphrase_present && !connector_diag.vault_present {
        warnings.push(
            "Connector passphrase file is present but the vault is missing; link an account or remove the stray passphrase file."
                .to_string(),
        );
    }
    if connector_diag.vault_present && !connector_diag.vault_permissions_ok {
        warnings.push(
            "Connector vault permissions are too open or not owner-controlled; set them to 0600."
                .to_string(),
        );
    }
    if connector_diag.passphrase_present && !connector_diag.passphrase_permissions_ok {
        warnings.push(
            "Connector passphrase file permissions are too open or not owner-controlled; set them to 0600."
                .to_string(),
        );
    }
    if connector_diag.vault_present && connector_diag.catalog_state != "ok" {
        warnings.push(format!(
            "Connector catalog is {}; run `peergent connectors sync` to rebuild it from the vault.",
            connector_diag.catalog_state
        ));
    }
    if connector_diag.grants_active > 0 && connector_diag.mode == "off" {
        warnings.push(
            "Connector action grants are active but connector mode is off; configure the vault/passphrase."
                .to_string(),
        );
    }
    if connector_diag.vault_present && !connector_diag.connector_configured {
        warnings.push(
            "Connector vault is present but connector mode is off; check passphrase/vault paths."
                .to_string(),
        );
    }
    if connector_diag.switch_state == "disabled" {
        warnings.push(
            "Connector emergency stop is engaged (switch disabled); connector actions are blocked until `peergent connectors enable`."
                .to_string(),
        );
    } else if connector_diag.switch_state == "corrupt" {
        warnings.push(
            "Connector switch state or lock is corrupt; connector actions are blocked until `peergent connectors disable` or `enable` repairs it."
                .to_string(),
        );
    } else if connector_diag.switch_state == "uninitialized" && connector_diag.connector_configured
    {
        warnings.push(
            "Connector switch is uninitialized while connector config exists; connector actions are blocked until `peergent connectors enable`."
                .to_string(),
        );
    }
    if connector_diag.mode == "vault_worker"
        && !connector_diag.vault_present
        && !connector_diag.passphrase_present
    {
        warnings.push(
            "Connector mode is vault_worker (configured by env override) but neither the vault nor passphrase file exists; connector actions fail closed until configured."
                .to_string(),
        );
    }
    let _ = now;
    DoctorView {
        status,
        audit: DoctorAuditView {
            ok: audit_ok,
            entries: audit_entries,
            error: audit_error,
        },
        keystore_exists,
        connectors: ConnectorDiagnosticsView {
            mode: connector_diag.mode,
            connector_enabled: connector_diag.connector_enabled,
            switch_state: connector_diag.switch_state,
            connector_configured: connector_diag.connector_configured,
            vault_present: connector_diag.vault_present,
            vault_permissions_ok: connector_diag.vault_permissions_ok,
            passphrase_present: connector_diag.passphrase_present,
            passphrase_permissions_ok: connector_diag.passphrase_permissions_ok,
            catalog_state: connector_diag.catalog_state,
            catalog_accounts: connector_diag.catalog_accounts,
            grants_active: connector_diag.grants_active,
        },
        checks,
        warnings,
    }
}
