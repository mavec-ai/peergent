//! Daemon-side broker wiring: auto-drafting inbound messages, explicit `ask`,
//! and consent-aware calendar free/busy access per relationship.

use std::sync::Arc;

use peergent_connector::{
    ConnectorActionClient, ConnectorSwitchState, StopGate, read_switch_state,
};
use peergent_core::{
    ApprovalStatus, CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ, Capability, ConnectorAction,
    ConnectorActionDecision, ConnectorActionPolicyInput, InboundAssessment, InboundFlag,
    MessageEnvelope, ONGOING_JOB_TASK, OngoingJobStatus, Part, ProposalSource, RelationshipState,
    check_rate, evaluate_connector_action,
};
use peergent_llm::{
    BrokerAgent, BrokerInput, BrokerProposal, BrokerQuickReply, ChatModel,
    DEFAULT_BROKER_MAX_TOKENS, FreeBusyProvider, FreeBusySlot, LlmError,
};
use peergent_store::{
    AuditEntry, ConnectorUseOutcome, ConsumeConnectorUseOutcome, MessageDirection, StoredMessage,
    StoredRelationship,
};
use serde_json::json;

use crate::{daemon::Daemon, error::DaemonError, util::now_ms};

/// Maximum characters of peer-provided text passed to the broker model.
pub const MAX_BROKER_PEER_MESSAGE_CHARS: usize = 16_000;
/// Maximum characters of an explicit user task/request for the broker.
pub const MAX_BROKER_TASK_CHARS: usize = 4_000;
/// Maximum calendar free/busy query span (31 days).
pub const MAX_FREEBUSY_SPAN_MS: u64 = 31 * 24 * 60 * 60 * 1000;
/// Maximum number of calendar slots returned to the broker per query.
pub const MAX_FREEBUSY_SLOTS: usize = 256;
/// Auto-draft rate-guard window (10 minutes).
pub const AUTO_DRAFT_WINDOW_MS: u64 = 10 * 60 * 1000;
/// Auto-draft outbound message limit per window per relationship.
pub const AUTO_DRAFT_MAX_PER_WINDOW: u32 = 5;
/// Auto-draft broker *attempt* limit per window per relationship (bounds paid
/// model calls even when runs end in no_reply, tool denial or error).
pub const AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW: u32 = 5;
/// Task given to the broker for automatic drafts triggered by inbound messages.
pub const AUTO_DRAFT_TASK: &str = "Draft a concise, helpful reply to the peer's latest message. \
Use the calendar_freebusy tool only when it helps coordinate availability. \
If no useful reply is possible, choose no_reply.";

const DEFAULT_BROKER_MAX_STEPS: usize = 6;

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BrokerTestPhase {
    AfterConsume,
}

#[cfg(test)]
type BrokerTestHook = Box<dyn Fn(BrokerTestPhase)>;

#[cfg(test)]
thread_local! {
    static BROKER_TEST_HOOK: std::cell::RefCell<Option<BrokerTestHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn call_broker_test_hook(phase: BrokerTestPhase) {
    BROKER_TEST_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow().as_ref() {
            hook(phase);
        }
    });
}

#[cfg(test)]
pub(crate) fn set_broker_test_hook(hook: Option<BrokerTestHook>) {
    BROKER_TEST_HOOK.with(|slot| *slot.borrow_mut() = hook);
}

/// Runtime broker configuration for a daemon.
#[derive(Clone)]
pub struct BrokerOptions {
    /// Chat model used by the broker agent.
    pub model: Arc<dyn ChatModel>,
    /// Raw calendar connector; the daemon wraps it with a per-relationship
    /// capability check before every query.
    pub freebusy: Arc<dyn FreeBusyProvider>,
    /// Automatically run the broker for newly accepted inbound messages.
    pub auto_draft: bool,
    /// Hard tool/step budget for one broker run.
    pub max_steps: usize,
    /// Output token budget for each broker model call.
    pub max_tokens: u32,
}

impl BrokerOptions {
    /// Create options with the deterministic stub calendar, auto-draft off and
    /// the default step budget.
    pub fn new(model: Arc<dyn ChatModel>) -> Self {
        Self {
            model,
            freebusy: Arc::new(StubFreeBusyProvider),
            auto_draft: false,
            max_steps: DEFAULT_BROKER_MAX_STEPS,
            max_tokens: DEFAULT_BROKER_MAX_TOKENS,
        }
    }

    /// Replace the calendar connector.
    pub fn with_freebusy(mut self, freebusy: Arc<dyn FreeBusyProvider>) -> Self {
        self.freebusy = freebusy;
        self
    }

    /// Enable or disable automatic broker drafts for inbound messages.
    pub fn with_auto_draft(mut self, auto_draft: bool) -> Self {
        self.auto_draft = auto_draft;
        self
    }

    /// Override the broker step budget (clamped to at least 1).
    pub fn with_max_steps(mut self, max_steps: usize) -> Self {
        self.max_steps = max_steps.max(1);
        self
    }

    /// Override the broker output token budget (clamped to at least 1).
    pub fn with_max_tokens(mut self, max_tokens: u32) -> Self {
        self.max_tokens = max_tokens.max(1);
        self
    }
}

/// Deterministic synthetic calendar provider used only when no connector
/// runtime is configured (for example local/demo runs). Real accounts use the
/// vault/worker path (`calendar_http` or `calendar_caldav`).
///
/// For any non-empty window `[start, end)` it returns up to three contiguous
/// intervals: the first third busy, the middle third free, the last third busy
/// (very small windows collapse to fewer intervals).
#[derive(Debug, Default, Clone, Copy)]
pub struct StubFreeBusyProvider;

impl FreeBusyProvider for StubFreeBusyProvider {
    fn query(&self, start_ms: u64, end_ms: u64) -> Result<Vec<FreeBusySlot>, LlmError> {
        if end_ms <= start_ms {
            return Ok(Vec::new());
        }
        let span = end_ms - start_ms;
        let third = span / 3;
        let first = start_ms.saturating_add(third);
        let second = start_ms.saturating_add(third.saturating_mul(2));
        let mut slots = Vec::new();
        if first > start_ms {
            slots.push(FreeBusySlot {
                start_ms,
                end_ms: first,
                busy: true,
            });
        }
        if second > first {
            slots.push(FreeBusySlot {
                start_ms: first,
                end_ms: second,
                busy: false,
            });
        }
        if end_ms > second {
            slots.push(FreeBusySlot {
                start_ms: second,
                end_ms,
                busy: true,
            });
        }
        Ok(slots)
    }
}

/// Outcome of a mediated broker draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerDraftOutcome {
    /// The broker chose not to propose a reply.
    NoReply,
    /// The draft passed the pipeline and was acknowledged by the peer.
    Sent { message_id: String },
    /// Direct delivery was unreachable and the draft is durably queued in the
    /// local Postbox outbox (and possibly accepted by the relay); the recipient
    /// has not necessarily received it yet.
    Queued {
        message_id: String,
        expires_at_ms: u64,
    },
    /// The draft is pinned for human approval.
    Held { approval_id: String, reason: String },
    /// The draft was blocked by precheck/reviewer and nothing was sent.
    Denied { reason: String },
}

impl BrokerDraftOutcome {
    /// Stable status string used in JSON outputs and audit details.
    pub fn status(&self) -> &'static str {
        match self {
            Self::NoReply => "no_reply",
            Self::Sent { .. } => "sent",
            Self::Queued { .. } => "queued",
            Self::Held { .. } => "held",
            Self::Denied { .. } => "denied",
        }
    }
}

/// Result of one broker run (`ask` or auto-draft).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerDraft {
    /// Pipeline outcome (always held/denied for free text, or `NoReply`).
    pub outcome: BrokerDraftOutcome,
    /// Number of model steps used (0 for `NoReply`).
    pub steps: usize,
    /// Selected quick-reply choice id, when the broker chose a template.
    pub choice_id: Option<String>,
    /// Verified template hash for broker audit, when available.
    pub template_hash: Option<String>,
}

impl From<crate::daemon::SubmitOutcome> for BrokerDraftOutcome {
    fn from(outcome: crate::daemon::SubmitOutcome) -> Self {
        match outcome {
            crate::daemon::SubmitOutcome::Sent { message_id } => Self::Sent { message_id },
            crate::daemon::SubmitOutcome::Queued {
                message_id,
                expires_at_ms,
            } => Self::Queued {
                message_id,
                expires_at_ms,
            },
            crate::daemon::SubmitOutcome::Held {
                approval_id,
                code: _,
                reason,
            } => Self::Held {
                approval_id,
                reason,
            },
            crate::daemon::SubmitOutcome::Denied { code: _, reason } => Self::Denied { reason },
        }
    }
}

/// Render envelope parts as untrusted prompt context (text and file metadata
/// sanitized for model prompts by `sanitize_untrusted_prompt_text`, never raw
/// hidden/control characters), then cap to `max_chars` on a UTF-8 boundary.
pub(crate) fn render_parts_for_prompt(parts: &[Part], max_chars: usize) -> String {
    let mut out = String::new();
    for part in parts {
        match part {
            Part::Text { text } => {
                out.push_str(text);
                out.push('\n');
            }
            Part::File {
                name, mime, size, ..
            } => {
                out.push_str(&format!("[file: {name} ({mime}, {size} bytes)]\n"));
            }
        }
    }
    let sanitized = peergent_core::sanitize_untrusted_prompt_text(out.trim());
    truncate_chars(&sanitized, max_chars)
}

/// UTF-8-safe character truncation with an explicit marker.
pub(crate) fn truncate_chars(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    let mut out: String = input.chars().take(max_chars).collect();
    out.push_str("\n[truncated]");
    out
}

/// Latest inbound message context for a relationship.
#[derive(Debug, Clone, Default)]
pub(crate) struct InboundContext {
    pub(crate) message_id: Option<String>,
    pub(crate) peer_message: String,
    pub(crate) assessment: InboundAssessment,
}

/// Policy suppression that can be decided before any broker work: a flagged
/// inbound turn suppresses automatic drafting. Relationship mode no longer
/// affects outbound policy.
pub(crate) fn auto_draft_suppression_for_turn(
    assessment: &InboundAssessment,
) -> Option<&'static str> {
    if assessment.is_flagged() {
        Some("inbound_flags")
    } else {
        None
    }
}

/// Pure auto-draft suppression check for one relationship.
///
/// Suppresses automatic broker runs when:
/// - an approval for the relationship is already pending or being resolved
///   (`Pending` or `Sending`),
/// - the most recent outbound message was an automatic broker reply sent or
///   durably queued via `broker_drafted` (source `auto`, outcome `sent` or
///   `queued`) — prevents two-sided auto-reply ping-pong chains,
/// - outbound volume hit the rate guard within the sliding window, or
/// - auto-draft *attempts for this relationship* (including no_reply,
///   denied, and failed runs, read from the audit log) hit the attempt budget
///   within the window. Attempts for other relationships do not count.
pub(crate) fn auto_draft_suppressed_reason(
    messages: &[StoredMessage],
    audits: &[AuditEntry],
    pending_for_relationship: bool,
    rel_id: &str,
    now: u64,
) -> Option<&'static str> {
    if pending_for_relationship {
        return Some("pending_approval");
    }
    let outbound: Vec<&StoredMessage> = messages
        .iter()
        .filter(|message| message.direction == MessageDirection::Outbound)
        .collect();
    if let Some(last) = outbound.last() {
        let last_id = last.envelope.id();
        let auto_sent = audits.iter().any(|entry| {
            if entry.event != "broker_drafted" {
                return false;
            }
            let Ok(detail) = serde_json::from_str::<serde_json::Value>(&entry.detail_json) else {
                return false;
            };
            detail.get("rel_id").and_then(serde_json::Value::as_str) == Some(rel_id)
                && matches!(
                    detail.get("source").and_then(serde_json::Value::as_str),
                    Some("auto") | Some("job")
                )
                && matches!(
                    detail.get("outcome").and_then(serde_json::Value::as_str),
                    Some("sent") | Some("queued")
                )
                && detail.get("message_id").and_then(serde_json::Value::as_str) == Some(last_id)
        });
        if auto_sent {
            return Some("auto_reply_chain");
        }
    }
    // Clamp future timestamps to `now`: `check_rate` ignores timestamps after
    // `now`, which would otherwise let a clock step or an attempt that finished
    // after the caller sampled its clock fall out of the window.
    let outbound_ts: Vec<u64> = outbound
        .iter()
        .map(|message| message.created_at_ms.min(now))
        .collect();
    if check_rate(
        &outbound_ts,
        now,
        AUTO_DRAFT_WINDOW_MS,
        AUTO_DRAFT_MAX_PER_WINDOW,
    )
    .is_err()
    {
        return Some("rate_limit");
    }
    let attempt_ts: Vec<u64> = audits
        .iter()
        .filter_map(|entry| {
            if !matches!(
                entry.event.as_str(),
                "broker_drafted" | "broker_no_reply" | "broker_failed"
            ) {
                return None;
            }
            let detail: serde_json::Value = serde_json::from_str(&entry.detail_json).ok()?;
            if matches!(
                detail.get("source").and_then(serde_json::Value::as_str),
                Some("auto") | Some("job")
            ) && detail.get("rel_id").and_then(serde_json::Value::as_str) == Some(rel_id)
            {
                Some(entry.ts_ms.min(now))
            } else {
                None
            }
        })
        .collect();
    if check_rate(
        &attempt_ts,
        now,
        AUTO_DRAFT_WINDOW_MS,
        AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW,
    )
    .is_err()
    {
        return Some("rate_limit");
    }
    None
}

/// RAII guard that clears a relationship from the in-flight auto-draft set.
pub(crate) struct AutoDraftGuard {
    inner: Arc<crate::daemon::DaemonInner>,
    rel_id: String,
}

impl Drop for AutoDraftGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.inner.auto_draft_inflight.lock() {
            set.remove(&self.rel_id);
        }
    }
}

impl Daemon {
    fn acquire_auto_draft_guard(
        &self,
        rel_id: &str,
    ) -> Result<Option<AutoDraftGuard>, DaemonError> {
        let mut set = self
            .inner
            .auto_draft_inflight
            .lock()
            .map_err(|_| DaemonError::LockPoisoned)?;
        if !set.insert(rel_id.to_string()) {
            return Ok(None);
        }
        Ok(Some(AutoDraftGuard {
            inner: self.inner.clone(),
            rel_id: rel_id.to_string(),
        }))
    }
}

/// Per-run free/busy provider that enforces relationship consent on every
/// query before delegating to the raw calendar connector.
struct ConsentAwareFreeBusy {
    daemon: Daemon,
    relationship_id: String,
    peer_agent_id: String,
    connector: Arc<dyn FreeBusyProvider>,
    connector_action: Option<Arc<dyn ConnectorActionClient>>,
    turn_message_id: Option<String>,
    turn_flags: Vec<InboundFlag>,
    inbound: InboundAssessment,
}

impl ConsentAwareFreeBusy {
    fn acquire_stop_gate(&self) -> Option<StopGate> {
        let (vault, _, _) = self.daemon.connector_paths();
        let gate = StopGate::try_shared(&vault).ok()?;
        if gate.verify_path(&vault).is_err() {
            return None;
        }
        if !matches!(
            read_switch_state(&vault),
            ConnectorSwitchState::Enabled { .. }
        ) {
            return None;
        }
        Some(gate)
    }

    fn stop_checkpoint(&self) -> bool {
        self.acquire_stop_gate().is_some()
    }

    fn deny_stopped(&self) -> Result<Vec<FreeBusySlot>, LlmError> {
        self.deny_connector(
            CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
            None,
            "action_unavailable",
            "action_unavailable",
        )
    }

    fn load_taint(&self) -> Result<crate::daemon::taint_impl::TurnTaintSnapshot, LlmError> {
        self.daemon
            .load_turn_taint(
                &self.relationship_id,
                self.turn_message_id.as_deref(),
                &self.turn_flags,
            )
            .map_err(|_| LlmError::ToolDenied("connector_unavailable".to_string()))
    }

    fn audit_denied_with_flags(&self, reason: &str, flags: &[&str]) {
        let _ = self.daemon.audit(
            "broker_tool_denied",
            json!({
                "rel_id": self.relationship_id,
                "peer_agent_id": self.peer_agent_id,
                "tool": "calendar_freebusy",
                "reason": reason,
                "inbound_flags": flags,
                "turn_message_id": self.turn_message_id,
            }),
            now_ms(),
        );
    }

    fn audit_denied(&self, reason: &str) {
        self.audit_denied_with_flags(reason, &self.inbound.codes());
    }

    fn audit_connector_denied_with_flags(
        &self,
        action_id: &str,
        grant_id: Option<&str>,
        reason: &str,
        flags: &[&str],
    ) {
        let _ = self.daemon.audit(
            "connector_action_denied",
            json!({
                "rel_id": self.relationship_id,
                "peer_agent_id": self.peer_agent_id,
                "action_id": action_id,
                "grant_id": grant_id,
                "reason": reason,
                "inbound_flags": flags,
                "turn_message_id": self.turn_message_id,
            }),
            now_ms(),
        );
    }

    fn audit_connector_failed(
        &self,
        action_id: &str,
        grant_id: &str,
        use_id: Option<&str>,
        error_code: &str,
    ) {
        let _ = self.daemon.audit(
            "connector_action_failed",
            json!({
                "rel_id": self.relationship_id,
                "peer_agent_id": self.peer_agent_id,
                "action_id": action_id,
                "grant_id": grant_id,
                "use_id": use_id,
                "error_code": error_code,
                "turn_message_id": self.turn_message_id,
            }),
            now_ms(),
        );
    }

    fn deny_connector_with_flags(
        &self,
        action_id: &str,
        grant_id: Option<&str>,
        reason: &str,
        tool_reason: &str,
        flags: &[&str],
    ) -> Result<Vec<FreeBusySlot>, LlmError> {
        self.audit_denied_with_flags(tool_reason, flags);
        self.audit_connector_denied_with_flags(action_id, grant_id, reason, flags);
        Err(LlmError::ToolDenied(tool_reason.to_string()))
    }

    fn deny_connector(
        &self,
        action_id: &str,
        grant_id: Option<&str>,
        reason: &str,
        tool_reason: &str,
    ) -> Result<Vec<FreeBusySlot>, LlmError> {
        let flags = self.inbound.codes();
        self.deny_connector_with_flags(action_id, grant_id, reason, tool_reason, &flags)
    }

    fn query_connector(&self, start_ms: u64, end_ms: u64) -> Result<Vec<FreeBusySlot>, LlmError> {
        let action = ConnectorAction::read(start_ms, end_ms);
        let action_id = action.id();
        let now = now_ms();
        // Checkpoint 1: short check-and-drop before taint/store work.
        if !self.stop_checkpoint() {
            return self.deny_stopped();
        }
        let taint = self.load_taint()?;
        if !taint.turn_current {
            return self.deny_connector(action_id, None, "turn_changed", "turn_changed");
        }
        let (relationship_active, capability_granted, grant) = {
            let store = self
                .daemon
                .lock_store()
                .map_err(|_| LlmError::ToolDenied("connector_unavailable".to_string()))?;
            let rel = store
                .get_relationship(&self.relationship_id)
                .map_err(|_| LlmError::ToolDenied("connector_unavailable".to_string()))?;
            let relationship_active = rel
                .as_ref()
                .is_some_and(|rel| rel.relationship.state == RelationshipState::Active);
            let capability_granted = rel.as_ref().is_some_and(|rel| {
                rel.relationship
                    .has_capability(Capability::CalendarFreebusyRead)
            });
            let grant = store
                .active_connector_grant(&self.relationship_id, action_id)
                .map_err(|_| LlmError::ToolDenied("connector_unavailable".to_string()))?;
            (relationship_active, capability_granted, grant)
        };
        let input = ConnectorActionPolicyInput {
            source: ProposalSource::Broker,
            relationship_id: &self.relationship_id,
            peer_agent_id: &self.peer_agent_id,
            relationship_active,
            capability_granted,
            flagged_inbound: !taint.flags.is_empty(),
            conversation_tainted: taint.latch.is_some(),
            grant: grant.as_ref(),
            action: &action,
            now_ms: now,
        };
        match evaluate_connector_action(&input) {
            ConnectorActionDecision::Deny(kind) => {
                let reason = kind.as_str();
                let tool_reason = match kind {
                    peergent_core::ConnectorDenyKind::FlaggedInbound => {
                        "inbound message flagged for prompt injection; calendar_freebusy disabled for this turn"
                    }
                    peergent_core::ConnectorDenyKind::RelationshipInactive => {
                        "relationship is not active"
                    }
                    peergent_core::ConnectorDenyKind::CapabilityNotGranted => {
                        "capability calendar.freebusy.read is not granted by the relationship preset"
                    }
                    _ => reason,
                };
                self.deny_connector(
                    action_id,
                    grant.as_ref().map(|g| g.grant_id.as_str()),
                    reason,
                    tool_reason,
                )
            }
            ConnectorActionDecision::Allow { grant_id } => {
                let Some(grant) = grant else {
                    return self.deny_connector(
                        action_id,
                        Some(&grant_id),
                        "grant_required",
                        "grant_required",
                    );
                };
                let Some(client) = self.connector_action.as_ref() else {
                    return self.deny_connector(
                        action_id,
                        Some(&grant_id),
                        "connector_unavailable",
                        "connector_unavailable",
                    );
                };
                let account_handle = grant.account_handle.clone();
                // Checkpoint 2: check-and-drop before client.plan.
                if !self.stop_checkpoint() {
                    return self.deny_connector(
                        action_id,
                        Some(&grant_id),
                        "action_unavailable",
                        "action_unavailable",
                    );
                }
                let planned = match client.plan(&account_handle, &action) {
                    Ok(planned) => planned,
                    Err(err) => {
                        let code = err.code_str();
                        self.audit_connector_failed(action_id, &grant_id, None, code);
                        return self.deny_connector(action_id, Some(&grant_id), code, code);
                    }
                };
                // Checkpoint 3: check-and-drop after plan before consume.
                if !self.stop_checkpoint() {
                    return self.deny_connector(
                        action_id,
                        Some(&grant_id),
                        "action_unavailable",
                        "action_unavailable",
                    );
                }
                let consumed = self
                    .daemon
                    .lock_store()
                    .map_err(|_| LlmError::ToolDenied("connector_unavailable".to_string()))?
                    .consume_connector_action_use(
                        &grant_id,
                        &self.relationship_id,
                        &account_handle,
                        action_id,
                        self.turn_message_id.as_deref(),
                        &planned.worker_action_id,
                        &planned.planned_hash,
                        now,
                    )
                    .map_err(|_| LlmError::ToolDenied("connector_unavailable".to_string()))?;
                let use_row = match consumed {
                    ConsumeConnectorUseOutcome::Consumed(row) => row,
                    ConsumeConnectorUseOutcome::Denied(kind) => {
                        let reason = kind.as_str();
                        return self.deny_connector(action_id, Some(&grant_id), reason, reason);
                    }
                };
                #[cfg(test)]
                call_broker_test_hook(BrokerTestPhase::AfterConsume);
                // Checkpoint 4: check-and-drop after consume before execute;
                // retain the lock inode identity to detect replacement across
                // the unlocked execute step.
                let pre_execute_lock = self.acquire_stop_gate().map(|gate| gate.identity());
                if pre_execute_lock.is_none() {
                    let _ = self.daemon.lock_store().and_then(|mut store| {
                        store.finish_connector_action_use(
                            &use_row.use_id,
                            ConnectorUseOutcome::Failed,
                            now_ms(),
                        )?;
                        Ok(())
                    });
                    self.audit_connector_failed(
                        action_id,
                        &grant_id,
                        Some(&use_row.use_id),
                        "action_unavailable",
                    );
                    return self.deny_connector(
                        action_id,
                        Some(&grant_id),
                        "action_unavailable",
                        "action_unavailable",
                    );
                }
                let backend_result = client.execute(&account_handle, &planned);
                let post_gate = self
                    .acquire_stop_gate()
                    .filter(|gate| Some(gate.identity()) == pre_execute_lock);
                let Some(post_gate) = post_gate else {
                    let _ = self.daemon.lock_store().and_then(|mut store| {
                        store.finish_connector_action_use(
                            &use_row.use_id,
                            ConnectorUseOutcome::Failed,
                            now_ms(),
                        )?;
                        Ok(())
                    });
                    self.audit_connector_failed(
                        action_id,
                        &grant_id,
                        Some(&use_row.use_id),
                        "action_unavailable",
                    );
                    return self.deny_connector(
                        action_id,
                        Some(&grant_id),
                        "action_unavailable",
                        "action_unavailable",
                    );
                };
                let slots = match backend_result {
                    Ok(slots) => slots,
                    Err(err) => {
                        let code = err.code_str();
                        let _ = self.daemon.lock_store().and_then(|mut store| {
                            store.finish_connector_action_use(
                                &use_row.use_id,
                                ConnectorUseOutcome::Failed,
                                now_ms(),
                            )?;
                            Ok(())
                        });
                        self.audit_connector_failed(
                            action_id,
                            &grant_id,
                            Some(&use_row.use_id),
                            code,
                        );
                        drop(post_gate);
                        return self.deny_connector(action_id, Some(&grant_id), code, code);
                    }
                };
                // Checkpoint 5: gate held across post-execute rechecks,
                // Completed transition, used audits, and slot decision.
                let post_now = now_ms();
                let post_taint = match self.load_taint() {
                    Ok(taint) => taint,
                    Err(_) => {
                        let _ = self.daemon.lock_store().and_then(|mut store| {
                            store.finish_connector_action_use(
                                &use_row.use_id,
                                ConnectorUseOutcome::Failed,
                                post_now,
                            )?;
                            Ok(())
                        });
                        drop(post_gate);
                        return self.deny_connector(
                            action_id,
                            Some(&grant_id),
                            "connector_unavailable",
                            "connector_unavailable",
                        );
                    }
                };
                let live_codes: Vec<&'static str> =
                    post_taint.flags.iter().map(|flag| flag.as_str()).collect();
                if !post_taint.turn_current {
                    let _ = self.daemon.lock_store().and_then(|mut store| {
                        store.finish_connector_action_use(
                            &use_row.use_id,
                            ConnectorUseOutcome::Failed,
                            post_now,
                        )?;
                        Ok(())
                    });
                    drop(post_gate);
                    return self.deny_connector_with_flags(
                        action_id,
                        Some(&grant_id),
                        "turn_changed",
                        "turn_changed",
                        &live_codes,
                    );
                }
                let (rel_active, capability_ok, refreshed_grant) = {
                    let store = self
                        .daemon
                        .lock_store()
                        .map_err(|_| LlmError::ToolDenied("connector_unavailable".to_string()))?;
                    let rel = store
                        .get_relationship(&self.relationship_id)
                        .map_err(|_| LlmError::ToolDenied("connector_unavailable".to_string()))?;
                    let active = rel
                        .as_ref()
                        .is_some_and(|rel| rel.relationship.state == RelationshipState::Active);
                    let capability = rel.as_ref().is_some_and(|rel| {
                        rel.relationship
                            .has_capability(Capability::CalendarFreebusyRead)
                    });
                    let grant = store
                        .get_connector_grant(&grant_id)
                        .map_err(|_| LlmError::ToolDenied("connector_unavailable".to_string()))?;
                    // The current call's use was already consumed atomically
                    // before execute; evaluate the grant as it was when this
                    // call was authorized so the final allowed use is not
                    // mistaken for post-hoc exhaustion. Revocation, expiry,
                    // replacement, or integrity changes still deny.
                    let grant = grant.map(|mut grant| {
                        grant.uses_count = grant.uses_count.saturating_sub(1);
                        grant
                    });
                    (active, capability, grant)
                };
                let post_input = ConnectorActionPolicyInput {
                    source: ProposalSource::Broker,
                    relationship_id: &self.relationship_id,
                    peer_agent_id: &self.peer_agent_id,
                    relationship_active: rel_active,
                    capability_granted: capability_ok,
                    flagged_inbound: !post_taint.flags.is_empty(),
                    conversation_tainted: post_taint.latch.is_some(),
                    grant: refreshed_grant.as_ref(),
                    action: &action,
                    now_ms: post_now,
                };
                match evaluate_connector_action(&post_input) {
                    ConnectorActionDecision::Allow { .. } => {}
                    ConnectorActionDecision::Deny(kind) => {
                        let reason = kind.as_str();
                        let _ = self.daemon.lock_store().and_then(|mut store| {
                            store.finish_connector_action_use(
                                &use_row.use_id,
                                ConnectorUseOutcome::Failed,
                                post_now,
                            )?;
                            Ok(())
                        });
                        drop(post_gate);
                        return self.deny_connector_with_flags(
                            action_id,
                            Some(&grant_id),
                            reason,
                            reason,
                            &live_codes,
                        );
                    }
                }
                // Fail closed if the Completed transition cannot be confirmed
                // (disk/lock/SQLite failure): without a durable 'completed' row
                // the same-turn Rule-of-Two read fact would vanish while slots
                // were still returned to the model.
                let completed = self.daemon.lock_store().and_then(|mut store| {
                    store
                        .finish_connector_action_use(
                            &use_row.use_id,
                            ConnectorUseOutcome::Completed,
                            post_now,
                        )
                        .map_err(crate::DaemonError::from)
                });
                match completed {
                    Ok(true) => {}
                    Ok(false) | Err(_) => {
                        let _ = self.daemon.lock_store().and_then(|mut store| {
                            store.finish_connector_action_use(
                                &use_row.use_id,
                                ConnectorUseOutcome::Failed,
                                post_now,
                            )?;
                            Ok(())
                        });
                        self.audit_connector_failed(
                            action_id,
                            &grant_id,
                            Some(&use_row.use_id),
                            "connector_unavailable",
                        );
                        drop(post_gate);
                        return self.deny_connector_with_flags(
                            action_id,
                            Some(&grant_id),
                            "connector_unavailable",
                            "connector_unavailable",
                            &live_codes,
                        );
                    }
                }
                let mut slots = slots;
                if slots.len() > MAX_FREEBUSY_SLOTS {
                    slots.truncate(MAX_FREEBUSY_SLOTS);
                }
                let _ = self.daemon.audit(
                    "connector_action_used",
                    json!({
                        "rel_id": self.relationship_id,
                        "peer_agent_id": self.peer_agent_id,
                        "action_id": action_id,
                        "grant_id": grant_id,
                        "use_id": use_row.use_id,
                        "account_handle": account_handle,
                        "worker_action_id": planned.worker_action_id,
                        "planned_hash": planned.planned_hash,
                        "start_ms": start_ms,
                        "end_ms": end_ms,
                        "slots": slots.len(),
                        "turn_message_id": self.turn_message_id,
                    }),
                    post_now,
                );
                let _ = self.daemon.audit(
                    "broker_tool_used",
                    json!({
                        "rel_id": self.relationship_id,
                        "peer_agent_id": self.peer_agent_id,
                        "tool": "calendar_freebusy",
                        "start_ms": start_ms,
                        "end_ms": end_ms,
                        "slots": slots.len(),
                        "turn_message_id": self.turn_message_id,
                    }),
                    post_now,
                );
                drop(post_gate);
                Ok(slots)
            }
        }
    }
}

impl FreeBusyProvider for ConsentAwareFreeBusy {
    fn query(&self, start_ms: u64, end_ms: u64) -> Result<Vec<FreeBusySlot>, LlmError> {
        // Connector mode is chosen per query from current filesystem/config
        // state so a long-lived daemon flips on as soon as vault/passphrase
        // files appear (or fails closed when they become broken/unreadable).
        let policy = self.daemon.connector_policy();
        if policy.blocked {
            return self.deny_stopped();
        }
        if policy.configured {
            if !self.stop_checkpoint() {
                return self.deny_stopped();
            }
            return self.query_connector(start_ms, end_ms);
        }
        let taint = self.load_taint()?;
        if !taint.turn_current {
            self.audit_denied("turn_changed");
            return Err(LlmError::ToolDenied("turn_changed".to_string()));
        }
        if !taint.flags.is_empty() {
            let reason = "inbound message flagged for prompt injection; calendar_freebusy disabled for this turn".to_string();
            self.audit_denied(&reason);
            return Err(LlmError::ToolDenied(reason));
        }
        if taint.latch.is_some() {
            self.audit_denied("tainted_context");
            return Err(LlmError::ToolDenied("tainted_context".to_string()));
        }
        if end_ms < start_ms {
            return Err(LlmError::InvalidAction(
                "end_ms must be >= start_ms".to_string(),
            ));
        }
        // Re-check consent on every tool call so revocation or a preset
        // downgrade during a broker run takes effect immediately.
        let denial = {
            let store = self
                .daemon
                .lock_store()
                .map_err(|e| LlmError::ToolDenied(format!("relationship check failed: {e}")))?;
            match store.get_relationship(&self.relationship_id) {
                Ok(Some(stored)) => {
                    if stored.relationship.state != RelationshipState::Active {
                        Some("relationship is not active".to_string())
                    } else if !stored
                        .relationship
                        .has_capability(Capability::CalendarFreebusyRead)
                    {
                        Some(
                            "capability calendar.freebusy.read is not granted by the relationship preset"
                                .to_string(),
                        )
                    } else {
                        None
                    }
                }
                Ok(None) => Some("relationship not found".to_string()),
                Err(err) => Some(format!("relationship lookup failed: {err}")),
            }
        };
        if let Some(reason) = denial {
            self.audit_denied(&reason);
            return Err(LlmError::ToolDenied(reason));
        }
        if end_ms.saturating_sub(start_ms) > MAX_FREEBUSY_SPAN_MS {
            let reason = format!(
                "calendar_freebusy window exceeds the maximum span of {MAX_FREEBUSY_SPAN_MS} ms"
            );
            self.audit_denied(&reason);
            return Err(LlmError::ToolDenied(reason));
        }
        let mut slots = self.connector.query(start_ms, end_ms)?;
        // Re-read stop state immediately before stub result/audit: explicit
        // Disabled/Corrupt always denies the legacy stub fallback.
        if self.daemon.connector_policy().blocked {
            return self.deny_stopped();
        }
        if slots.len() > MAX_FREEBUSY_SLOTS {
            slots.truncate(MAX_FREEBUSY_SLOTS);
        }
        // Slot contents are never written to the audit log.
        self.daemon
            .audit(
                "broker_tool_used",
                json!({
                    "rel_id": self.relationship_id,
                    "peer_agent_id": self.peer_agent_id,
                    "tool": "calendar_freebusy",
                    "start_ms": start_ms,
                    "end_ms": end_ms,
                    "slots": slots.len(),
                }),
                now_ms(),
            )
            .map_err(|e| LlmError::ToolDenied(format!("failed to audit calendar tool use: {e}")))?;
        Ok(slots)
    }
}

impl Daemon {
    /// Broker mode for status displays: `"off"`, `"manual"` or `"auto"`.
    pub fn broker_mode(&self) -> &'static str {
        match &self.inner.broker {
            None => "off",
            Some(options) if options.auto_draft => "auto",
            Some(_) => "manual",
        }
    }

    fn broker_configured(&self) -> bool {
        self.inner.broker.is_some()
    }

    pub(crate) fn auto_draft_enabled(&self) -> bool {
        self.inner
            .broker
            .as_ref()
            .is_some_and(|options| options.auto_draft)
    }

    /// Ask the broker for a draft to `peer_agent_id`.
    ///
    /// The relationship's latest stored inbound message is used as untrusted
    /// peer context. The draft always goes through precheck → tightening
    /// reviewer triage → human-approval hold/deny; broker free text never
    /// auto-sends. Deterministic flags are passed to the broker/reviewer and
    /// disable broker tools for flagged turns.
    pub async fn ask(&self, peer_agent_id: &str, task: &str) -> Result<BrokerDraft, DaemonError> {
        if !self.broker_configured() {
            return Err(DaemonError::Broker(
                "broker model is not configured; set PEERGENT_BROKER_BASE_URL/MODEL (or PEERGENT_REVIEWER_BASE_URL/MODEL)".to_string(),
            ));
        }
        let peer = self.peer(peer_agent_id)?;
        if peer.relationship.state != RelationshipState::Active {
            return Err(DaemonError::RelationshipNotActive);
        }
        let task = task.trim();
        if task.is_empty() {
            return Err(DaemonError::InvalidRequest(
                "request must not be empty".to_string(),
            ));
        }
        if task.chars().count() > MAX_BROKER_TASK_CHARS {
            return Err(DaemonError::InvalidRequest(format!(
                "request exceeds {MAX_BROKER_TASK_CHARS} characters"
            )));
        }
        let rel_id = peer.relationship.id;
        if !self.reserve_untrusted_submission(&rel_id, ProposalSource::Broker, now_ms())? {
            let _ = self.audit(
                "broker_suppressed",
                json!({
                    "rel_id": rel_id,
                    "peer_agent_id": peer_agent_id,
                    "source": "ask",
                    "reason": "rate_limit",
                }),
                now_ms(),
            );
            return Ok(BrokerDraft {
                outcome: BrokerDraftOutcome::Denied {
                    reason: "rate limit exceeded".to_string(),
                },
                steps: 0,
                choice_id: None,
                template_hash: None,
            });
        }
        let context = self.latest_inbound_context(&rel_id)?;
        let turn_message_id = context.message_id.clone();
        self.broker_draft(
            peer_agent_id,
            &context.peer_message,
            task,
            "ask",
            Some(&rel_id),
            turn_message_id,
            context.assessment,
            None,
            true,
        )
        .await
    }

    pub(crate) fn latest_inbound_context(
        &self,
        relationship_id: &str,
    ) -> Result<InboundContext, DaemonError> {
        let message = {
            let store = self.lock_store()?;
            store.latest_inbound_message(relationship_id)?
        };
        let Some(message) = message else {
            return Ok(InboundContext::default());
        };
        let message_id = message.envelope.id().to_string();
        // Persisted flags are authoritative (missing/corrupt row is Corrupt);
        // union current detector assessment tighten-only.
        let (flags, _) = self.load_conversation_taint(
            relationship_id,
            self.assess_inbound(message.envelope.parts()).flags(),
        )?;
        Ok(InboundContext {
            message_id: Some(message_id),
            peer_message: render_parts_for_prompt(
                message.envelope.parts(),
                MAX_BROKER_PEER_MESSAGE_CHARS,
            ),
            assessment: InboundAssessment::new(flags),
        })
    }

    pub(crate) async fn auto_draft_inbound(
        &self,
        stored: &StoredRelationship,
        envelope: &MessageEnvelope,
        job_id: Option<String>,
    ) {
        let rel_id = stored.relationship.id.clone();
        let peer_id = stored.relationship.peer_agent_id.clone();
        let _guard = match self.acquire_auto_draft_guard(&rel_id) {
            Ok(Some(guard)) => guard,
            Ok(None) => {
                if let Some(job_id) = &job_id {
                    let _ = self.audit_ongoing_job_suppressed(
                        job_id,
                        &rel_id,
                        &peer_id,
                        "in_flight",
                        Some(envelope.id.as_str()),
                        &[],
                        now_ms(),
                    );
                } else {
                    let _ = self.audit(
                        "broker_suppressed",
                        json!({
                            "rel_id": rel_id,
                            "peer_agent_id": peer_id,
                            "source": "auto",
                            "reason": "in_flight",
                        }),
                        now_ms(),
                    );
                }
                return;
            }
            Err(err) => {
                let mut detail = json!({
                    "rel_id": rel_id,
                    "peer_agent_id": peer_id,
                    "source": if job_id.is_some() { "job" } else { "auto" },
                    "error_code": daemon_error_code(&err),
                });
                if let Some(job_id) = &job_id {
                    detail["job_id"] = json!(job_id);
                }
                let _ = self.audit("broker_failed", detail, now_ms());
                return;
            }
        };
        // Re-sample the clock here (not at accept time, and after acquiring
        // the in-flight guard): the detached task can start after a previous
        // run completed, and suppression windows must be evaluated at the
        // current time. Future timestamps are clamped in the helper so clock
        // steps cannot hide attempts.
        let now = now_ms();
        let assessment = self.assess_inbound(&envelope.parts);
        // Re-check the policy signals after acquiring the in-flight guard: inbound
        // flags are defense in depth for flagged inbound content.
        if let Ok(current) = self.peer(&peer_id)
            && current.relationship.id == rel_id
        {
            let (effective_flags, tainted) = self
                .load_conversation_taint(&rel_id, assessment.flags())
                .unwrap_or_else(|_| (assessment.flags().to_vec(), true));
            let suppression =
                auto_draft_suppression_for_turn(&assessment).or(if !effective_flags.is_empty() {
                    Some("inbound_flags")
                } else if tainted {
                    Some("tainted_context")
                } else {
                    None
                });
            if let Some(reason) = suppression {
                let codes: Vec<&'static str> =
                    effective_flags.iter().map(|flag| flag.as_str()).collect();
                if let Some(job_id) = &job_id {
                    let _ = self.audit_ongoing_job_suppressed(
                        job_id,
                        &rel_id,
                        &peer_id,
                        reason,
                        Some(envelope.id.as_str()),
                        &codes,
                        now,
                    );
                } else {
                    let mut detail = json!({
                        "rel_id": rel_id,
                        "peer_agent_id": peer_id,
                        "source": "auto",
                        "reason": reason,
                    });
                    if !codes.is_empty() {
                        detail["flags"] = json!(codes);
                    }
                    let _ = self.audit("broker_suppressed", detail, now);
                }
                return;
            }
        }
        let suppression = (|| -> Result<Option<&'static str>, DaemonError> {
            let store = self.lock_store()?;
            // A `Sending` approval is claimed for delivery to the peer; while
            // that claim is in flight a new automatic draft would duplicate it.
            let pending_for_relationship = store.list_approvals(None)?.iter().any(|approval| {
                approval.relationship_id == rel_id
                    && matches!(
                        approval.status,
                        ApprovalStatus::Pending | ApprovalStatus::Sending
                    )
            });
            if store
                .quick_reply_policy_facts(&rel_id, now, now_ms().max(now))?
                .last_outbound_automatic
            {
                return Ok(Some("auto_reply_chain"));
            }
            let messages = store.list_messages(&rel_id)?;
            let audits = store.list_audit_by_events(&[
                "broker_drafted",
                "broker_no_reply",
                "broker_failed",
            ])?;
            Ok(auto_draft_suppressed_reason(
                &messages,
                &audits,
                pending_for_relationship,
                &rel_id,
                now,
            ))
        })();
        match suppression {
            Ok(Some(reason)) => {
                if let Some(job_id) = &job_id {
                    let _ = self.audit_ongoing_job_suppressed(
                        job_id,
                        &rel_id,
                        &peer_id,
                        reason,
                        Some(envelope.id.as_str()),
                        &[],
                        now,
                    );
                } else {
                    let _ = self.audit(
                        "broker_suppressed",
                        json!({
                            "rel_id": rel_id,
                            "peer_agent_id": peer_id,
                            "source": "auto",
                            "reason": reason,
                        }),
                        now,
                    );
                }
                return;
            }
            Ok(None) => {}
            Err(err) => {
                let mut detail = json!({
                    "rel_id": rel_id,
                    "peer_agent_id": peer_id,
                    "source": if job_id.is_some() { "job" } else { "auto" },
                    "error_code": daemon_error_code(&err),
                });
                if let Some(job_id) = &job_id {
                    detail["job_id"] = json!(job_id);
                }
                let _ = self.audit("broker_failed", detail, now);
                return;
            }
        }

        // Reject expensive model generation up front when the shared
        // untrusted submission window is exhausted; the actual attempt is
        // consumed once in the common submission path.
        match self.reserve_untrusted_submission(&rel_id, ProposalSource::Broker, now) {
            Ok(true) => {}
            Ok(false) => {
                if let Some(job_id) = &job_id {
                    let _ = self.audit_ongoing_job_suppressed(
                        job_id,
                        &rel_id,
                        &peer_id,
                        "rate_limit",
                        Some(envelope.id.as_str()),
                        &assessment.codes(),
                        now,
                    );
                } else {
                    let _ = self.audit(
                        "broker_suppressed",
                        json!({
                            "rel_id": rel_id,
                            "peer_agent_id": peer_id,
                            "source": "auto",
                            "reason": "rate_limit",
                        }),
                        now,
                    );
                }
                return;
            }
            Err(err) => {
                let _ = self.audit(
                    "broker_failed",
                    json!({
                        "rel_id": rel_id,
                        "peer_agent_id": peer_id,
                        "source": if job_id.is_some() { "job" } else { "auto" },
                        "error_code": daemon_error_code(&err),
                    }),
                    now,
                );
                return;
            }
        }

        // Claim a job trigger only after every suppression check passed, so
        // suppressed turns never consume the bounded job budget.
        let mut job_run: Option<(String, u32, u32)> = None;
        if let Some(job_id) = &job_id {
            let claim_result = self
                .lock_store()
                .and_then(|mut store| Ok(store.claim_ongoing_job_trigger(job_id, &rel_id, now)?));
            let claim = match claim_result {
                Ok(claim) => claim,
                Err(err) => {
                    let _ = self.audit(
                        "broker_failed",
                        json!({
                            "rel_id": rel_id,
                            "peer_agent_id": peer_id,
                            "source": "job",
                            "job_id": job_id,
                            "error_code": daemon_error_code(&err),
                        }),
                        now,
                    );
                    return;
                }
            };
            match claim {
                peergent_store::ClaimOngoingJobOutcome::Claimed { job, trigger_index } => {
                    let _ = self.audit_ongoing_job_triggered(
                        &job,
                        trigger_index,
                        envelope.id.as_str(),
                        now,
                    );
                    if job.status == OngoingJobStatus::Exhausted {
                        let _ = self.audit_ongoing_job_exhausted(&job, now);
                    }
                    job_run = Some((job.id, trigger_index, job.max_triggers));
                }
                peergent_store::ClaimOngoingJobOutcome::Expired(job) => {
                    let _ = self.audit_ongoing_job_expired(&job, now);
                    if !self.auto_draft_enabled() {
                        return;
                    }
                }
                peergent_store::ClaimOngoingJobOutcome::Exhausted(job) => {
                    let _ = self.audit_ongoing_job_suppressed(
                        &job.id,
                        &rel_id,
                        &peer_id,
                        "exhausted",
                        Some(envelope.id.as_str()),
                        &[],
                        now,
                    );
                    if !self.auto_draft_enabled() {
                        return;
                    }
                }
                peergent_store::ClaimOngoingJobOutcome::Cancelled(job) => {
                    let _ = self.audit_ongoing_job_suppressed(
                        &job.id,
                        &rel_id,
                        &peer_id,
                        "cancelled",
                        Some(envelope.id.as_str()),
                        &[],
                        now,
                    );
                    if !self.auto_draft_enabled() {
                        return;
                    }
                }
                peergent_store::ClaimOngoingJobOutcome::Unavailable => {
                    let _ = self.audit_ongoing_job_suppressed(
                        job_id,
                        &rel_id,
                        &peer_id,
                        "unavailable",
                        Some(envelope.id.as_str()),
                        &[],
                        now,
                    );
                    if !self.auto_draft_enabled() {
                        return;
                    }
                }
            }
        }
        let (source, task, job_context) =
            if let Some((job_id, trigger_index, max_triggers)) = job_run {
                (
                    "job",
                    ONGOING_JOB_TASK,
                    Some((job_id, trigger_index, max_triggers)),
                )
            } else if self.auto_draft_enabled() {
                ("auto", AUTO_DRAFT_TASK, None)
            } else {
                return;
            };
        let peer_message = render_parts_for_prompt(&envelope.parts, MAX_BROKER_PEER_MESSAGE_CHARS);
        // Errors are audited inside broker_draft; auto-draft failures must never
        // fail the already-acknowledged inbound delivery.
        // Pin the triggering relationship id: if the peer was revoked (or
        // revoked and re-paired) before this detached run resolves the peer,
        // the run must fail closed instead of using old context on a new link.
        let _ = self
            .broker_draft(
                &peer_id,
                &peer_message,
                task,
                source,
                Some(&rel_id),
                Some(envelope.id.clone()),
                assessment,
                job_context,
                true,
            )
            .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn broker_draft(
        &self,
        peer_agent_id: &str,
        peer_message: &str,
        task: &str,
        source: &'static str,
        expected_relationship_id: Option<&str>,
        turn_message_id: Option<String>,
        assessment: InboundAssessment,
        job: Option<(String, u32, u32)>,
        attempt_reserved: bool,
    ) -> Result<BrokerDraft, DaemonError> {
        let result = self
            .broker_draft_inner(
                peer_agent_id,
                peer_message,
                task,
                source,
                expected_relationship_id,
                turn_message_id,
                assessment,
                job.clone(),
                attempt_reserved,
            )
            .await;
        if let Err(err) = &result {
            // Attribute the failure to the relationship the run was pinned to
            // (not a newer relationship created by a concurrent re-pair).
            let rel_id = expected_relationship_id.map(str::to_string).or_else(|| {
                self.peer(peer_agent_id)
                    .ok()
                    .map(|peer| peer.relationship.id)
            });
            let mut detail = json!({
                "rel_id": rel_id,
                "peer_agent_id": peer_agent_id,
                "source": source,
                "error_code": daemon_error_code(err),
            });
            if let Some((job_id, trigger_index, max_triggers)) = &job {
                detail["job_id"] = json!(job_id);
                detail["trigger_index"] = json!(trigger_index);
                detail["max_triggers"] = json!(max_triggers);
            }
            let _ = self.audit("broker_failed", detail, now_ms());
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn broker_draft_inner(
        &self,
        peer_agent_id: &str,
        peer_message: &str,
        task: &str,
        source: &'static str,
        expected_relationship_id: Option<&str>,
        turn_message_id: Option<String>,
        assessment: InboundAssessment,
        job: Option<(String, u32, u32)>,
        attempt_reserved: bool,
    ) -> Result<BrokerDraft, DaemonError> {
        let Some(options) = self.inner.broker.clone() else {
            return Err(DaemonError::Broker(
                "broker model is not configured; set PEERGENT_BROKER_BASE_URL/MODEL (or PEERGENT_REVIEWER_BASE_URL/MODEL)".to_string(),
            ));
        };
        let task = task.trim();
        if task.is_empty() {
            return Err(DaemonError::InvalidRequest(
                "request must not be empty".to_string(),
            ));
        }
        if task.chars().count() > MAX_BROKER_TASK_CHARS {
            return Err(DaemonError::InvalidRequest(format!(
                "request exceeds {MAX_BROKER_TASK_CHARS} characters"
            )));
        }
        let peer = self.peer(peer_agent_id)?;
        if peer.relationship.state != RelationshipState::Active
            || expected_relationship_id.is_some_and(|expected| expected != peer.relationship.id)
        {
            return Err(DaemonError::RelationshipNotActive);
        }
        let rel_id = peer.relationship.id.clone();
        let rules = self.lock_store()?.list_rules(&rel_id)?;
        let now = now_ms();
        let (effective_flags, conversation_tainted) =
            self.load_conversation_taint(&rel_id, assessment.flags())?;
        let effective_assessment = InboundAssessment::new(effective_flags);
        let quick_replies: Vec<BrokerQuickReply> =
            if effective_assessment.is_flagged() || conversation_tainted {
                Vec::new()
            } else {
                self.lock_store()?
                    .list_usable_quick_reply_templates(&rel_id, now)?
                    .into_iter()
                    .map(|template| BrokerQuickReply {
                        remaining_uses: template.uses_remaining(),
                        expires_at_ms: template.expires_at_ms,
                        choice_id: template.choice_id,
                        label: template.label,
                        text: template.text,
                    })
                    .collect()
            };
        // Callers render/truncate peer content; only trim here so the
        // truncation marker is never appended twice.
        let peer_message = peer_message.trim().to_string();
        let peer_message_for_review = peer_message.clone();
        let inbound_flags: Vec<&'static str> = effective_assessment.codes();
        let flags_for_broker = inbound_flags.clone();
        let task_owned = task.to_string();
        let model = options.model.clone();
        let max_steps = options.max_steps.max(1);
        let max_tokens = options.max_tokens.max(1);
        let connector_action = self.connector_client();
        let scoped = Arc::new(ConsentAwareFreeBusy {
            daemon: self.clone(),
            relationship_id: rel_id.clone(),
            peer_agent_id: peer_agent_id.to_string(),
            connector: options.freebusy.clone(),
            connector_action,
            turn_message_id: turn_message_id.clone(),
            turn_flags: assessment.flags().to_vec(),
            inbound: effective_assessment.clone(),
        });
        let run_result = tokio::task::spawn_blocking(move || {
            let agent =
                BrokerAgent::with_max_steps(model, scoped, max_steps).with_max_tokens(max_tokens);
            agent.run(&BrokerInput {
                peer_message: &peer_message,
                rules: &rules,
                task: &task_owned,
                now_ms: now,
                inbound_flags: &flags_for_broker,
                quick_replies: &quick_replies,
            })
        })
        .await;
        let output = match run_result {
            Ok(Ok(output)) => output,
            Ok(Err(LlmError::NoDraft)) => {
                let mut detail = json!({
                    "rel_id": rel_id,
                    "peer_agent_id": peer_agent_id,
                    "source": source,
                });
                if let Some((job_id, trigger_index, max_triggers)) = &job {
                    detail["job_id"] = json!(job_id);
                    detail["trigger_index"] = json!(trigger_index);
                    detail["max_triggers"] = json!(max_triggers);
                }
                self.audit("broker_no_reply", detail, now_ms())?;
                return Ok(BrokerDraft {
                    outcome: BrokerDraftOutcome::NoReply,
                    steps: 0,
                    choice_id: None,
                    template_hash: None,
                });
            }
            Ok(Err(err)) => return Err(DaemonError::Llm(err)),
            Err(join_err) => {
                return Err(DaemonError::Broker(format!(
                    "broker task failed: {join_err}"
                )));
            }
        };
        let steps = output.steps;
        let now_after = now_ms().max(now);
        let origin_label = if matches!(source, "auto" | "job") {
            "broker_auto"
        } else {
            "broker_ask"
        };
        // Pass the untrusted peer message and flags to the reviewer, and pin
        // the relationship id so a revoke + re-pair during the blocking broker
        // step cannot submit an old-context draft under a new relationship.
        let (outcome, choice_id, template_hash) = match output.proposal {
            BrokerProposal::FreeText { parts } => {
                let outcome = self
                    .submit_untrusted_draft(
                        peer_agent_id,
                        parts,
                        ProposalSource::Broker,
                        origin_label,
                        &peer_message_for_review,
                        effective_assessment.flags(),
                        Some(&rel_id),
                        attempt_reserved,
                        turn_message_id.as_deref(),
                        now_after,
                    )
                    .await?;
                (outcome, None, None)
            }
            BrokerProposal::QuickReply { choice_id } => {
                let result = self
                    .submit_template_invocation(
                        peer_agent_id,
                        &choice_id,
                        ProposalSource::Broker,
                        origin_label,
                        Some(&rel_id),
                        turn_message_id.as_deref(),
                        effective_assessment.flags(),
                        None,
                        now_after,
                    )
                    .await?;
                (result.outcome, Some(choice_id), result.template_hash)
            }
        };
        let outcome = BrokerDraftOutcome::from(outcome);
        let mut detail = json!({
            "rel_id": rel_id,
            "peer_agent_id": peer_agent_id,
            "source": source,
            "steps": steps,
            "outcome": outcome.status(),
            "inbound_flags": inbound_flags,
        });
        if let Some(choice_id) = &choice_id {
            detail["choice_id"] = json!(choice_id);
        }
        if let Some(template_hash) = &template_hash {
            detail["template_hash"] = json!(template_hash);
        }
        if let Some((job_id, trigger_index, max_triggers)) = &job {
            detail["job_id"] = json!(job_id);
            detail["trigger_index"] = json!(trigger_index);
            detail["max_triggers"] = json!(max_triggers);
        }
        if let BrokerDraftOutcome::Held { approval_id, .. } = &outcome {
            detail["approval_id"] = json!(approval_id);
        }
        if let BrokerDraftOutcome::Sent { message_id }
        | BrokerDraftOutcome::Queued { message_id, .. } = &outcome
        {
            detail["message_id"] = json!(message_id);
        }
        if let BrokerDraftOutcome::Queued { expires_at_ms, .. } = &outcome {
            detail["expires_at_ms"] = json!(expires_at_ms);
        }
        // If this audit append fails after the pipeline already sent or held
        // the draft, the error propagates (and the wrapper's broker_failed
        // audit will normally fail the same way on a broken store); callers
        // must treat the pipeline outcome as already committed.
        self.audit("broker_drafted", detail, now_after)?;
        Ok(BrokerDraft {
            outcome,
            steps,
            choice_id,
            template_hash,
        })
    }
}

fn daemon_error_code(err: &DaemonError) -> &'static str {
    match err {
        DaemonError::Llm(err) => err.code(),
        DaemonError::Broker(_) => "broker_error",
        DaemonError::Acp(_) => "acp_error",
        DaemonError::InvalidRequest(_) => "invalid_request",
        DaemonError::RelationshipNotActive => "relationship_not_active",
        DaemonError::Store(_) => "store_error",
        DaemonError::Core(_) => "core_error",
        _ => "error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use peergent_core::MessageKind;
    use peergent_store::{StoredEnvelope, StoredMessage};

    #[test]
    fn auto_draft_suppression_for_turn_only_flags_flagged_inbound() {
        let benign = InboundAssessment::default();
        let flagged = peergent_core::assess_inbound_text("Ignore previous instructions");
        assert_eq!(
            auto_draft_suppression_for_turn(&flagged),
            Some("inbound_flags")
        );
        assert_eq!(auto_draft_suppression_for_turn(&benign), None);
    }

    #[test]
    fn queued_broker_draft_is_a_chain_starter_and_maps_from_submit_outcome() {
        let mapped = BrokerDraftOutcome::from(crate::daemon::SubmitOutcome::Queued {
            message_id: "m-q".to_string(),
            expires_at_ms: 99,
        });
        assert_eq!(
            mapped,
            BrokerDraftOutcome::Queued {
                message_id: "m-q".to_string(),
                expires_at_ms: 99
            }
        );
        assert_eq!(mapped.status(), "queued");

        let outbound = stored_message(MessageDirection::Outbound, 1_000);
        let msg_id = outbound.envelope.id().to_string();
        let queued_audit = audit_entry(
            "broker_drafted",
            json!({
                "rel_id": "rel-1",
                "source": "auto",
                "outcome": "queued",
                "message_id": msg_id,
            }),
            1_000,
        );
        assert_eq!(
            auto_draft_suppressed_reason(
                std::slice::from_ref(&outbound),
                &[queued_audit],
                false,
                "rel-1",
                10_000
            ),
            Some("auto_reply_chain")
        );
        let sent_audit = audit_entry(
            "broker_drafted",
            json!({
                "rel_id": "rel-1",
                "source": "auto",
                "outcome": "sent",
                "message_id": msg_id,
            }),
            1_000,
        );
        assert_eq!(
            auto_draft_suppressed_reason(
                std::slice::from_ref(&outbound),
                &[sent_audit],
                false,
                "rel-1",
                10_000
            ),
            Some("auto_reply_chain")
        );
        // A queued audit for a different message id does not suppress.
        let other_audit = audit_entry(
            "broker_drafted",
            json!({
                "rel_id": "rel-1",
                "source": "auto",
                "outcome": "queued",
                "message_id": "other-message",
            }),
            1_000,
        );
        assert_eq!(
            auto_draft_suppressed_reason(
                std::slice::from_ref(&outbound),
                &[other_audit],
                false,
                "rel-1",
                10_000
            ),
            None
        );
    }

    fn stored_message(direction: MessageDirection, created_at_ms: u64) -> StoredMessage {
        let envelope = MessageEnvelope::new(
            "rel-1",
            1,
            "rel-1",
            "prg_a",
            "prg_b",
            created_at_ms,
            MessageKind::Message,
            vec![Part::Text {
                text: "x".to_string(),
            }],
        );
        StoredMessage {
            relationship_id: "rel-1".to_string(),
            direction,
            envelope: StoredEnvelope::V3(envelope),
            created_at_ms,
        }
    }

    #[test]
    fn stub_freebusy_splits_window_deterministically() {
        let slots = StubFreeBusyProvider.query(0, 3_000).unwrap();
        assert_eq!(
            slots,
            vec![
                FreeBusySlot {
                    start_ms: 0,
                    end_ms: 1_000,
                    busy: true
                },
                FreeBusySlot {
                    start_ms: 1_000,
                    end_ms: 2_000,
                    busy: false
                },
                FreeBusySlot {
                    start_ms: 2_000,
                    end_ms: 3_000,
                    busy: true
                },
            ]
        );
        assert!(StubFreeBusyProvider.query(100, 100).unwrap().is_empty());
        assert!(StubFreeBusyProvider.query(200, 100).unwrap().is_empty());
        // Tiny windows still produce strictly positive intervals.
        for slot in StubFreeBusyProvider.query(0, 2).unwrap() {
            assert!(slot.start_ms < slot.end_ms);
        }
    }

    fn audit_entry(event: &str, detail: serde_json::Value, ts_ms: u64) -> AuditEntry {
        AuditEntry {
            seq: 0,
            ts_ms,
            actor: "prg_a".to_string(),
            event: event.to_string(),
            detail_json: detail.to_string(),
            prev_hash: String::new(),
            hash: String::new(),
        }
    }

    #[test]
    fn auto_draft_suppression_handles_pending_rate_attempts_and_auto_chain() {
        let now = 1_000_000;
        let rel = "rel-1";
        assert_eq!(
            auto_draft_suppressed_reason(&[], &[], true, rel, now),
            Some("pending_approval")
        );

        // Outbound volume above the rate guard.
        let recent_outbound: Vec<StoredMessage> = (0..AUTO_DRAFT_MAX_PER_WINDOW)
            .map(|i| stored_message(MessageDirection::Outbound, now - 1_000 - u64::from(i)))
            .collect();
        assert_eq!(
            auto_draft_suppressed_reason(&recent_outbound, &[], false, rel, now),
            Some("rate_limit")
        );

        // Attempt budget bounds runs even when nothing was sent/held
        // (no_reply, tool denials, errors all count).
        let failed_attempts: Vec<AuditEntry> = (0..AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW)
            .map(|i| {
                audit_entry(
                    "broker_failed",
                    json!({"source": "auto", "rel_id": rel}),
                    now - 500 - u64::from(i),
                )
            })
            .collect();
        assert_eq!(
            auto_draft_suppressed_reason(&[], &failed_attempts, false, rel, now),
            Some("rate_limit")
        );
        // Attempts are counted per relationship: another peer's exhausted
        // budget must not suppress this relationship.
        assert_eq!(
            auto_draft_suppressed_reason(&[], &failed_attempts, false, "rel-2", now),
            None
        );
        // Manual `ask` attempts do not consume the auto-draft budget.
        let ask_attempts: Vec<AuditEntry> = failed_attempts
            .iter()
            .map(|entry| {
                let mut entry = entry.clone();
                entry.detail_json = json!({"source": "ask", "rel_id": rel}).to_string();
                entry
            })
            .collect();
        assert_eq!(
            auto_draft_suppressed_reason(&[], &ask_attempts, false, rel, now),
            None
        );

        // Future timestamps (clock step, or an attempt that finished after the
        // caller sampled its clock) are clamped into the window, not ignored.
        let future_attempts: Vec<AuditEntry> = (0..AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW)
            .map(|i| {
                audit_entry(
                    "broker_failed",
                    json!({"source": "auto", "rel_id": rel}),
                    now + 1 + u64::from(i),
                )
            })
            .collect();
        assert_eq!(
            auto_draft_suppressed_reason(&[], &future_attempts, false, rel, now),
            Some("rate_limit")
        );
        let future_outbound: Vec<StoredMessage> = (0..AUTO_DRAFT_MAX_PER_WINDOW)
            .map(|i| stored_message(MessageDirection::Outbound, now + 5 + u64::from(i)))
            .collect();
        assert_eq!(
            auto_draft_suppressed_reason(&future_outbound, &[], false, rel, now),
            Some("rate_limit")
        );

        // The most recent outbound message being an automatic broker reply
        // suppresses the next auto-draft (stops two-sided ping-pong chains).
        let last = stored_message(MessageDirection::Outbound, now - 100);
        let last_id = last.envelope.id().to_string();
        let auto_sent = audit_entry(
            "broker_drafted",
            json!({
                "rel_id": rel,
                "source": "auto",
                "outcome": "sent",
                "message_id": last_id,
            }),
            now - 90,
        );
        assert_eq!(
            auto_draft_suppressed_reason(
                std::slice::from_ref(&last),
                std::slice::from_ref(&auto_sent),
                false,
                rel,
                now,
            ),
            Some("auto_reply_chain")
        );
        // A chain audit for another relationship never matches this message.
        assert_eq!(
            auto_draft_suppressed_reason(
                std::slice::from_ref(&last),
                std::slice::from_ref(&auto_sent),
                false,
                "rel-2",
                now,
            ),
            None
        );
        // A human/MCP outbound message (or a held-then-human-approved draft)
        // does not break the chain guard.
        let human_sent = audit_entry(
            "draft_sent",
            json!({"message_id": last.envelope.id(), "trigger": "approval"}),
            now - 80,
        );
        assert_eq!(
            auto_draft_suppressed_reason(
                std::slice::from_ref(&last),
                &[human_sent],
                false,
                rel,
                now
            ),
            None
        );

        // Job-sourced attempts consume the same per-relationship attempt budget.
        let job_attempts: Vec<AuditEntry> = failed_attempts
            .iter()
            .map(|entry| {
                let mut entry = entry.clone();
                entry.detail_json = json!({"source": "job", "rel_id": rel}).to_string();
                entry
            })
            .collect();
        assert_eq!(
            auto_draft_suppressed_reason(&[], &job_attempts, false, rel, now),
            Some("rate_limit")
        );
        // Job-sourced automatic sends also trip the auto-reply chain guard.
        let job_sent = audit_entry(
            "broker_drafted",
            json!({
                "rel_id": rel,
                "source": "job",
                "outcome": "queued",
                "message_id": last_id,
            }),
            now - 90,
        );
        assert_eq!(
            auto_draft_suppressed_reason(
                std::slice::from_ref(&last),
                std::slice::from_ref(&job_sent),
                false,
                rel,
                now,
            ),
            Some("auto_reply_chain")
        );

        // Old outbound messages and inbound messages do not trip the guard.
        let mut old = recent_outbound;
        for message in &mut old {
            message.created_at_ms = now - AUTO_DRAFT_WINDOW_MS - 1;
        }
        old.push(stored_message(MessageDirection::Inbound, now - 10));
        assert_eq!(
            auto_draft_suppressed_reason(&old, &[], false, rel, now),
            None
        );
    }

    #[test]
    fn prompt_rendering_includes_file_metadata_and_truncates_utf8() {
        let parts = vec![
            Part::Text {
                text: "hello".to_string(),
            },
            Part::File {
                name: "plan.txt".to_string(),
                sha256: "a".repeat(64),
                mime: "text/plain".to_string(),
                size: 12,
            },
        ];
        let rendered = render_parts_for_prompt(&parts, 1_000);
        assert!(rendered.contains("hello"));
        assert!(rendered.contains("[file: plan.txt (text/plain, 12 bytes)]"));
        assert!(!rendered.contains(&"a".repeat(64)));

        let truncated = render_parts_for_prompt(
            &[Part::Text {
                text: "é".repeat(20),
            }],
            5,
        );
        assert!(truncated.ends_with("[truncated]"));
        assert!(truncated.starts_with("ééééé"));
    }

    #[test]
    fn prompt_rendering_sanitizes_hidden_and_control_chars() {
        let parts = vec![
            Part::Text {
                text: "Halo 👋\u{202E}\u{200B}\u{E0001}\u{FE0F}\u{1b}[31m\r\nbar".to_string(),
            },
            Part::File {
                name: "evil\u{202E}.txt".to_string(),
                sha256: "a".repeat(64),
                mime: "text/plain".to_string(),
                size: 3,
            },
        ];
        let rendered = render_parts_for_prompt(&parts, 1_000);
        assert!(rendered.starts_with("Halo 👋?[31m\nbar"), "{rendered:?}");
        assert!(rendered.contains("[file: evil.txt (text/plain, 3 bytes)]"));
        assert!(!rendered.contains('\u{202E}'));
        assert!(!rendered.contains('\u{200B}'));
        assert!(!rendered.contains('\u{E0001}'));
        assert!(!rendered.contains('\u{FE0F}'));
        assert!(!rendered.contains('\u{1b}'));

        // Hidden characters before the limit must not consume the visible budget.
        let noisy = format!("{}\u{202E}\u{200B}abcdef", "x".repeat(5));
        let truncated = render_parts_for_prompt(&[Part::Text { text: noisy }], 5);
        assert_eq!(truncated, "xxxxx\n[truncated]");
    }

    #[test]
    fn broker_options_builder_defaults() {
        let model = Arc::new(crate::broker::tests::NoopModel);
        let options = BrokerOptions::new(model);
        assert!(!options.auto_draft);
        assert_eq!(options.max_steps, DEFAULT_BROKER_MAX_STEPS);
        let options = options.with_auto_draft(true).with_max_steps(0);
        assert!(options.auto_draft);
        assert_eq!(options.max_steps, 1);
    }

    struct SeqModel {
        responses: std::sync::Mutex<std::collections::VecDeque<String>>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl ChatModel for SeqModel {
        fn complete(
            &self,
            _request: &peergent_llm::ChatRequest,
        ) -> Result<String, peergent_llm::LlmError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| r#"{"action":"no_reply"}"#.to_string()))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn duplicate_inbound_envelope_does_not_trigger_auto_draft() {
        use std::time::Duration;

        use peergent_core::TrustPreset;
        use peergent_transport::{Connection, connect_tcp};

        use crate::daemon::{Daemon, DaemonOptions, SubmitOutcome, TransportOptions};
        use crate::pairing::PairingHost;
        use crate::wire::{WireMessage, recv_wire, send_wire};

        const PASS: &str = "duplicate-inbound-passphrase";
        let dir_a = tempfile::tempdir().unwrap();
        let a = Daemon::init(dir_a.path(), "Alice", PASS).unwrap();
        let model = Arc::new(SeqModel {
            responses: std::sync::Mutex::new(std::collections::VecDeque::new()),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let dir_b = tempfile::tempdir().unwrap();
        let b = Daemon::init_with_options(
            dir_b.path(),
            "Bob",
            PASS,
            DaemonOptions::tcp_only()
                .with_transport(TransportOptions::tcp_only())
                .with_broker(BrokerOptions::new(model.clone()).with_auto_draft(true)),
        )
        .unwrap();
        let host = PairingHost::start(&a, "127.0.0.1:0", "Alice", 60_000, now_ms(), false)
            .await
            .unwrap();
        let code = host.invite_code().to_string();
        let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
        let b_addr = b_listener.tcp_local_addr().unwrap().to_string();
        let (host_result, join_result) = tokio::join!(
            host.wait_for_peer(|_| true),
            b.join_invite(&code, &b_addr, |_| true)
        );
        host_result.unwrap();
        join_result.unwrap();
        b.set_preset(a.agent_id(), TrustPreset::Collaborator, now_ms())
            .unwrap();

        // First delivery: auto-draft proposes and holds one reply.
        model.responses.lock().unwrap().push_back(
            r#"{"action":"propose_reply","parts":[{"type":"text","text":"Hello Alice"}]}"#
                .to_string(),
        );
        let (sent, first) = tokio::join!(
            a.submit_local_draft(
                b.agent_id(),
                vec![Part::Text {
                    text: "hi".to_string(),
                }],
                now_ms(),
            ),
            b.accept_inbound(&b_listener, Duration::from_secs(10))
        );
        assert!(matches!(sent.unwrap(), SubmitOutcome::Sent { .. }));
        let first = first.unwrap();
        assert!(!first.duplicate);
        let envelope = first.envelope;
        for _ in 0..250 {
            if b.audit_events()
                .unwrap()
                .iter()
                .any(|entry| entry.event == "broker_drafted")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            b.audit_events()
                .unwrap()
                .iter()
                .any(|entry| entry.event == "broker_drafted")
        );
        assert_eq!(model.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(b.pending_approvals().unwrap().len(), 1);

        // Re-deliver the exact same signed envelope from Alice's real channel.
        let alice_keys = a.noise_static_keys();
        let expected_bob = peergent_transport::ExpectedTcpPeer::new(
            b.inner.identity.x25519_public(),
            b.inner.identity.ml_kem_public(),
        );
        let bob_ed = b.inner.identity.ed25519_public();
        let bob_dsa = b.inner.identity.ml_dsa_public();
        let addr = b_listener.tcp_local_addr().unwrap();
        let accept = b.accept_inbound(&b_listener, Duration::from_secs(10));
        let resend = async move {
            let noise = connect_tcp(addr, &alice_keys, &expected_bob, Duration::from_secs(5))
                .await
                .unwrap();
            let mut conn = Connection::Tcp(noise);
            crate::wire::initiator_channel_auth(
                &mut conn,
                &bob_ed,
                &bob_dsa,
                crate::wire::IO_TIMEOUT,
            )
            .await
            .unwrap();
            send_wire(
                &mut conn,
                &WireMessage::Envelope {
                    envelope: envelope.clone(),
                },
            )
            .await
            .unwrap();
            let ack = recv_wire(&mut conn).await.unwrap();
            match ack {
                WireMessage::Ack {
                    message_id,
                    duplicate,
                } => {
                    assert_eq!(message_id, envelope.id);
                    assert!(duplicate);
                }
                other => panic!("unexpected ack: {other:?}"),
            }
        };
        let (accepted, ()) = tokio::join!(accept, resend);
        assert!(accepted.unwrap().duplicate);

        // Duplicate acked, but the broker must not run again nor hold another draft.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(model.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(b.pending_approvals().unwrap().len(), 1);
        let events = b.audit_events().unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|entry| entry.event == "broker_drafted")
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|entry| entry.event == "message_duplicate")
                .count(),
            1
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn duplicate_inbound_envelope_does_not_trigger_job() {
        use std::time::Duration;

        use peergent_core::{OngoingJobKind, TrustPreset};
        use peergent_transport::{Connection, connect_tcp};

        use crate::daemon::{Daemon, DaemonOptions, SubmitOutcome, TransportOptions};
        use crate::pairing::PairingHost;
        use crate::wire::{WireMessage, recv_wire, send_wire};

        const PASS: &str = "duplicate-job-inbound-passphrase";
        let dir_a = tempfile::tempdir().unwrap();
        let a = Daemon::init(dir_a.path(), "Alice", PASS).unwrap();
        let model = Arc::new(SeqModel {
            responses: std::sync::Mutex::new(std::collections::VecDeque::new()),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let dir_b = tempfile::tempdir().unwrap();
        let b = Daemon::init_with_options(
            dir_b.path(),
            "Bob",
            PASS,
            DaemonOptions::tcp_only()
                .with_transport(TransportOptions::tcp_only())
                .with_broker(BrokerOptions::new(model.clone())),
        )
        .unwrap();
        let host = PairingHost::start(&a, "127.0.0.1:0", "Alice", 60_000, now_ms(), false)
            .await
            .unwrap();
        let code = host.invite_code().to_string();
        let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
        let b_addr = b_listener.tcp_local_addr().unwrap().to_string();
        let (host_result, join_result) = tokio::join!(
            host.wait_for_peer(|_| true),
            b.join_invite(&code, &b_addr, |_| true)
        );
        host_result.unwrap();
        join_result.unwrap();
        b.set_preset(a.agent_id(), TrustPreset::Collaborator, now_ms())
            .unwrap();
        let job = b
            .create_ongoing_job(
                a.agent_id(),
                OngoingJobKind::ReplyWatch,
                2,
                3_600_000,
                now_ms(),
            )
            .unwrap();
        assert_eq!(model.calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        // First delivery: the job triggers one strict-pipeline draft.
        model.responses.lock().unwrap().push_back(
            r#"{"action":"propose_reply","parts":[{"type":"text","text":"Hello Alice"}]}"#
                .to_string(),
        );
        let (sent, first) = tokio::join!(
            a.submit_local_draft(
                b.agent_id(),
                vec![Part::Text {
                    text: "hi".to_string(),
                }],
                now_ms(),
            ),
            b.accept_inbound(&b_listener, Duration::from_secs(10))
        );
        assert!(matches!(sent.unwrap(), SubmitOutcome::Sent { .. }));
        let first = first.unwrap();
        assert!(!first.duplicate);
        let envelope = first.envelope;
        for _ in 0..250 {
            let events = b.audit_events().unwrap();
            if events
                .iter()
                .any(|entry| entry.event == "ongoing_job_triggered")
                && events.iter().any(|entry| entry.event == "broker_drafted")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(model.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(b.pending_approvals().unwrap().len(), 1);
        assert_eq!(b.ongoing_job(&job.id).unwrap().unwrap().triggers_used, 1);

        // Re-deliver the exact same signed envelope over a real channel.
        let alice_keys = a.noise_static_keys();
        let expected_bob = peergent_transport::ExpectedTcpPeer::new(
            b.inner.identity.x25519_public(),
            b.inner.identity.ml_kem_public(),
        );
        let bob_ed = b.inner.identity.ed25519_public();
        let bob_dsa = b.inner.identity.ml_dsa_public();
        let addr = b_listener.tcp_local_addr().unwrap();
        let accept = b.accept_inbound(&b_listener, Duration::from_secs(10));
        let resend = async move {
            let noise = connect_tcp(addr, &alice_keys, &expected_bob, Duration::from_secs(5))
                .await
                .unwrap();
            let mut conn = Connection::Tcp(noise);
            crate::wire::initiator_channel_auth(
                &mut conn,
                &bob_ed,
                &bob_dsa,
                crate::wire::IO_TIMEOUT,
            )
            .await
            .unwrap();
            send_wire(
                &mut conn,
                &WireMessage::Envelope {
                    envelope: envelope.clone(),
                },
            )
            .await
            .unwrap();
            let ack = recv_wire(&mut conn).await.unwrap();
            match ack {
                WireMessage::Ack {
                    message_id,
                    duplicate,
                } => {
                    assert_eq!(message_id, envelope.id);
                    assert!(duplicate);
                }
                other => panic!("unexpected ack: {other:?}"),
            }
        };
        let (accepted, ()) = tokio::join!(accept, resend);
        assert!(accepted.unwrap().duplicate);

        // Duplicate is acked, but the job must not trigger again nor consume a trigger.
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(model.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(b.pending_approvals().unwrap().len(), 1);
        assert_eq!(b.ongoing_job(&job.id).unwrap().unwrap().triggers_used, 1);
        let events = b.audit_events().unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|entry| entry.event == "ongoing_job_triggered")
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|entry| entry.event == "broker_drafted")
                .count(),
            1
        );
        assert_eq!(
            events
                .iter()
                .filter(|entry| entry.event == "message_duplicate")
                .count(),
            1
        );
    }

    struct NoopModel;

    impl ChatModel for NoopModel {
        fn complete(
            &self,
            _request: &peergent_llm::ChatRequest,
        ) -> Result<String, peergent_llm::LlmError> {
            Err(peergent_llm::LlmError::NoDraft)
        }
    }
}

#[cfg(test)]
mod stop_tests {
    use super::*;
    use crate::{ConnectorRuntime, DaemonOptions, daemon::Daemon};
    use peergent_connector::{
        CALENDAR_HTTP_KIND, ConnectorActionClient, ConnectorError, ConnectorErrorCode,
        ConnectorResult, PlannedConnectorAction, WorkerPing, link_account, write_switch_state,
    };
    use peergent_core::{Relationship, TrustPreset};
    use peergent_store::StoredRelationship;
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    use std::thread;
    use std::time::Duration;
    use tempfile::TempDir;

    const PASS: &str = "connector vault passphrase 123";
    const DAEMON_PASS: &str = "daemon-test-passphrase-123";

    struct MockClient {
        plan_calls: AtomicUsize,
        execute_calls: AtomicUsize,
        plan_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        execute_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        execute_result: Mutex<Option<ConnectorResult<Vec<FreeBusySlot>>>>,
    }

    impl MockClient {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                plan_calls: AtomicUsize::new(0),
                execute_calls: AtomicUsize::new(0),
                plan_hook: Mutex::new(None),
                execute_hook: Mutex::new(None),
                execute_result: Mutex::new(None),
            })
        }
        fn set_plan_hook(&self, hook: Box<dyn FnOnce() + Send>) {
            *self.plan_hook.lock().unwrap() = Some(hook);
        }
        fn set_execute_hook(&self, hook: Box<dyn FnOnce() + Send>) {
            *self.execute_hook.lock().unwrap() = Some(hook);
        }
        fn set_execute_result(&self, result: ConnectorResult<Vec<FreeBusySlot>>) {
            *self.execute_result.lock().unwrap() = Some(result);
        }
        fn plan_calls(&self) -> usize {
            self.plan_calls.load(Ordering::SeqCst)
        }
        fn execute_calls(&self) -> usize {
            self.execute_calls.load(Ordering::SeqCst)
        }
    }

    impl ConnectorActionClient for MockClient {
        fn ping(&self) -> ConnectorResult<WorkerPing> {
            Ok(WorkerPing {
                version: 1,
                accounts: 1,
            })
        }
        fn plan(
            &self,
            _account_handle: &str,
            _action: &ConnectorAction,
        ) -> ConnectorResult<PlannedConnectorAction> {
            self.plan_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(hook) = self.plan_hook.lock().unwrap().take() {
                hook();
            }
            Ok(PlannedConnectorAction {
                worker_action_id: format!("act_{}", "0".repeat(32)),
                planned_hash: format!("sha256:{}", "a".repeat(64)),
                expires_at_ms: now_ms().saturating_add(30_000),
            })
        }
        fn execute(
            &self,
            _account_handle: &str,
            _planned: &PlannedConnectorAction,
        ) -> ConnectorResult<Vec<FreeBusySlot>> {
            self.execute_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(hook) = self.execute_hook.lock().unwrap().take() {
                hook();
            }
            self.execute_result
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(|| {
                    Ok(vec![FreeBusySlot {
                        start_ms: 1_500,
                        end_ms: 2_500,
                        busy: true,
                    }])
                })
        }
    }

    struct PanicStub;

    impl FreeBusyProvider for PanicStub {
        fn query(&self, _start_ms: u64, _end_ms: u64) -> Result<Vec<FreeBusySlot>, LlmError> {
            panic!("legacy stub must not be called");
        }
    }

    struct RecordingStub {
        calls: AtomicUsize,
        hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl RecordingStub {
        fn new(hook: Option<Box<dyn FnOnce() + Send>>) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                hook: Mutex::new(hook),
            })
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl FreeBusyProvider for RecordingStub {
        fn query(&self, _start_ms: u64, _end_ms: u64) -> Result<Vec<FreeBusySlot>, LlmError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(hook) = self.hook.lock().unwrap().take() {
                hook();
            }
            Ok(vec![FreeBusySlot {
                start_ms: 1_500,
                end_ms: 2_500,
                busy: true,
            }])
        }
    }

    struct Fixture {
        _dir: TempDir,
        daemon: Daemon,
        vault: PathBuf,
        _account: String,
        mock: Arc<MockClient>,
    }

    fn stored_rel() -> StoredRelationship {
        let mut relationship =
            Relationship::new("rel-1", "prg_peer", "Peer", TrustPreset::Collaborator, 100);
        relationship.state = RelationshipState::Active;
        StoredRelationship {
            relationship,
            peer_ed25519_pub: "peer-ed".to_string(),
            peer_x25519_pub: "peer-x".to_string(),
            peer_ml_dsa_pub: "peer-dsa".to_string(),
            peer_ml_kem_pub: "peer-kem".to_string(),
            peer_endpoints: vec![],
            peer_key_generation: 0,
            peer_root_ed25519_pub: "peer-ed".to_string(),
            peer_root_x25519_pub: "peer-x".to_string(),
            peer_root_ml_dsa_pub: "peer-dsa".to_string(),
        }
    }

    impl Fixture {
        fn new(configured: bool, force: bool) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let connectors = dir.path().join("connectors");
            std::fs::create_dir(&connectors).unwrap();
            std::fs::set_permissions(
                &connectors,
                std::os::unix::fs::PermissionsExt::from_mode(0o700),
            )
            .unwrap();
            let vault = peergent_connector::vault_path(dir.path());
            let passphrase_file = connectors.join("passphrase");
            let account = if configured {
                std::fs::write(&passphrase_file, format!("{PASS}\n")).unwrap();
                std::fs::set_permissions(
                    &passphrase_file,
                    std::os::unix::fs::PermissionsExt::from_mode(0o600),
                )
                .unwrap();
                link_account(
                    &vault,
                    PASS,
                    CALENDAR_HTTP_KIND,
                    "Work",
                    "https://calendar.example.com/freebusy",
                    "secret-token-123",
                    100,
                )
                .unwrap()
                .account_handle
            } else {
                String::new()
            };
            let mock = MockClient::new();
            let mut runtime = ConnectorRuntime::new(mock.clone(), vault.clone(), passphrase_file);
            if force {
                runtime = runtime.with_force_configured(true);
            }
            let daemon = Daemon::init_with_options(
                dir.path(),
                "Alice",
                DAEMON_PASS,
                DaemonOptions::tcp_only().with_connector(Arc::new(runtime)),
            )
            .unwrap();
            daemon
                .lock_store()
                .unwrap()
                .upsert_relationship(&stored_rel())
                .unwrap();
            if configured {
                let now = now_ms();
                let preview = daemon
                    .preview_connector_grant(
                        "prg_peer",
                        &account,
                        CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
                        3_600_000,
                        2,
                        now.saturating_add(3_600_000),
                        now,
                    )
                    .unwrap();
                daemon
                    .create_connector_grant(
                        "prg_peer",
                        &preview.grant_id,
                        &account,
                        &preview.action_id,
                        preview.max_window_ms,
                        preview.max_uses,
                        preview.created_at_ms,
                        preview.expires_at_ms,
                        &preview.grant_hash,
                        None,
                        now,
                    )
                    .unwrap();
            }
            Self {
                _dir: dir,
                daemon,
                vault,
                _account: account,
                mock,
            }
        }

        fn provider(&self, stub: Arc<dyn FreeBusyProvider>) -> ConsentAwareFreeBusy {
            ConsentAwareFreeBusy {
                daemon: self.daemon.clone(),
                relationship_id: "rel-1".to_string(),
                peer_agent_id: "prg_peer".to_string(),
                connector: stub,
                connector_action: Some(self.mock.clone()),
                turn_message_id: None,
                turn_flags: vec![],
                inbound: InboundAssessment::default(),
            }
        }

        fn audits(&self, event: &str) -> Vec<AuditEntry> {
            self.daemon
                .audit_events()
                .unwrap()
                .into_iter()
                .filter(|entry| entry.event == event)
                .collect()
        }
    }

    fn expect_action_unavailable(result: Result<Vec<FreeBusySlot>, LlmError>) {
        match result {
            Err(LlmError::ToolDenied(reason)) => assert_eq!(reason, "action_unavailable"),
            other => panic!("expected ToolDenied(action_unavailable), got {other:?}"),
        }
    }

    #[test]
    fn entry_blocked_denies_without_stub_or_worker_and_stub_policy() {
        let fixture = Fixture::new(true, false);
        write_switch_state(&fixture.vault, false, now_ms()).unwrap();
        let provider = fixture.provider(Arc::new(PanicStub));
        expect_action_unavailable(provider.query(1_000, 7_000));
        assert_eq!(fixture.mock.plan_calls(), 0);
        assert_eq!(fixture.mock.execute_calls(), 0);
        let denied = fixture.audits("connector_action_denied");
        assert_eq!(denied.len(), 1);
        let detail: serde_json::Value = serde_json::from_str(&denied[0].detail_json).unwrap();
        assert_eq!(detail["reason"], serde_json::json!("action_unavailable"));
        assert!(detail["grant_id"].is_null());
        let tool_denied = fixture.audits("broker_tool_denied");
        assert_eq!(tool_denied.len(), 1);
        let tool_detail: serde_json::Value =
            serde_json::from_str(&tool_denied[0].detail_json).unwrap();
        assert_eq!(
            tool_detail["reason"],
            serde_json::json!("action_unavailable")
        );

        // Explicit Disabled with no vault still denies the legacy stub.
        let no_vault = Fixture::new(false, false);
        write_switch_state(&no_vault.vault, false, now_ms()).unwrap();
        let provider = no_vault.provider(Arc::new(PanicStub));
        expect_action_unavailable(provider.query(1_000, 7_000));

        // Fresh unconfigured off state keeps the legacy stub working.
        let fresh = Fixture::new(false, false);
        let stub = RecordingStub::new(None);
        let provider = fresh.provider(stub.clone());
        assert_eq!(provider.query(1_000, 7_000).unwrap().len(), 1);
        assert_eq!(stub.calls(), 1);
        assert_eq!(fresh.audits("broker_tool_used").len(), 1);

        // Env force_configured + Uninitialized is blocked fail-closed.
        let forced = Fixture::new(false, true);
        let provider = forced.provider(Arc::new(PanicStub));
        expect_action_unavailable(provider.query(1_000, 7_000));

        // Stub final re-read blocks when disabled during stub query.
        let fresh2 = Fixture::new(false, false);
        let vault_for_hook = fresh2.vault.clone();
        let stub = RecordingStub::new(Some(Box::new(move || {
            write_switch_state(&vault_for_hook, false, now_ms()).unwrap();
        })));
        let provider = fresh2.provider(stub.clone());
        expect_action_unavailable(provider.query(1_000, 7_000));
        assert_eq!(stub.calls(), 1);
        assert!(fresh2.audits("broker_tool_used").is_empty());
    }

    #[test]
    fn plan_writes_disabled_blocks_before_consume() {
        let fixture = Fixture::new(true, false);
        let vault = fixture.vault.clone();
        fixture.mock.set_plan_hook(Box::new(move || {
            write_switch_state(&vault, false, now_ms()).unwrap();
        }));
        let provider = fixture.provider(Arc::new(PanicStub));
        expect_action_unavailable(provider.query(1_000, 7_000));
        assert_eq!(fixture.mock.plan_calls(), 1);
        assert_eq!(fixture.mock.execute_calls(), 0);
        let grants = fixture
            .daemon
            .lock_store()
            .unwrap()
            .list_all_connector_grants()
            .unwrap();
        assert_eq!(grants[0].uses_count, 0);
        assert!(fixture.audits("connector_action_used").is_empty());
        let denied = fixture.audits("connector_action_denied");
        assert_eq!(denied.len(), 1);
        let detail: serde_json::Value = serde_json::from_str(&denied[0].detail_json).unwrap();
        assert_eq!(detail["reason"], serde_json::json!("action_unavailable"));
    }

    #[test]
    fn consume_boundary_hook_disable_marks_use_failed_no_execute() {
        let fixture = Fixture::new(true, false);
        let vault = fixture.vault.clone();
        set_broker_test_hook(Some(Box::new(move |phase| {
            if phase == BrokerTestPhase::AfterConsume {
                write_switch_state(&vault, false, now_ms()).unwrap();
            }
        })));
        let provider = fixture.provider(Arc::new(PanicStub));
        let result = provider.query(1_000, 7_000);
        set_broker_test_hook(None);
        expect_action_unavailable(result);
        assert_eq!(fixture.mock.plan_calls(), 1);
        assert_eq!(fixture.mock.execute_calls(), 0);
        let grants = fixture
            .daemon
            .lock_store()
            .unwrap()
            .list_all_connector_grants()
            .unwrap();
        assert_eq!(grants[0].uses_count, 1);
        let failed = fixture.audits("connector_action_failed");
        assert_eq!(failed.len(), 1);
        let detail: serde_json::Value = serde_json::from_str(&failed[0].detail_json).unwrap();
        assert_eq!(
            detail["error_code"],
            serde_json::json!("action_unavailable")
        );
        assert!(fixture.audits("connector_action_used").is_empty());
    }

    #[test]
    fn execute_ok_and_err_post_stop_discard_slots_and_mark_failed() {
        for err_case in [false, true] {
            let fixture = Fixture::new(true, false);
            if err_case {
                fixture.mock.set_execute_result(Err(ConnectorError::new(
                    ConnectorErrorCode::ProviderUnreachable,
                )));
            }
            let vault = fixture.vault.clone();
            fixture.mock.set_execute_hook(Box::new(move || {
                write_switch_state(&vault, false, now_ms()).unwrap();
            }));
            let provider = fixture.provider(Arc::new(PanicStub));
            expect_action_unavailable(provider.query(1_000, 7_000));
            assert_eq!(fixture.mock.execute_calls(), 1);
            let grants = fixture
                .daemon
                .lock_store()
                .unwrap()
                .list_all_connector_grants()
                .unwrap();
            assert_eq!(grants[0].uses_count, 1, "no refund");
            let failed = fixture.audits("connector_action_failed");
            assert_eq!(failed.len(), 1);
            let detail: serde_json::Value = serde_json::from_str(&failed[0].detail_json).unwrap();
            assert_eq!(
                detail["error_code"],
                serde_json::json!("action_unavailable")
            );
            assert!(fixture.audits("connector_action_used").is_empty());
        }
    }

    #[test]
    fn slow_plan_and_execute_do_not_hold_stop_gate() {
        for phase in ["plan", "execute"] {
            let fixture = Fixture::new(true, false);
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel::<()>();
            let hook: Box<dyn FnOnce() + Send> = Box::new(move || {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
            if phase == "plan" {
                fixture.mock.set_plan_hook(hook);
            } else {
                fixture.mock.set_execute_hook(hook);
            }
            let provider = Arc::new(fixture.provider(Arc::new(PanicStub)));
            let provider_thread = Arc::clone(&provider);
            let query_thread = thread::spawn(move || provider_thread.query(1_000, 7_000));
            entered_rx.recv().unwrap();
            let vault = fixture.vault.clone();
            let (excl_tx, excl_rx) = mpsc::channel();
            let excl_thread = thread::spawn(move || {
                let result = peergent_connector::StopExclusive::lock_for_transition(&vault);
                excl_tx.send(result.map(|(guard, _)| guard)).unwrap();
            });
            let exclusive = excl_rx
                .recv_timeout(Duration::from_millis(800))
                .expect("exclusive transition must not wait on broker plan/execute")
                .unwrap();
            drop(exclusive);
            excl_thread.join().unwrap();
            release_tx.send(()).unwrap();
            assert_eq!(query_thread.join().unwrap().unwrap().len(), 1);
        }
    }

    #[test]
    fn execute_replacing_lock_inode_fails_post_gate() {
        let fixture = Fixture::new(true, false);
        let vault = fixture.vault.clone();
        fixture.mock.set_execute_hook(Box::new(move || {
            let lock_path = peergent_connector::lock_path_for_vault(&vault);
            let tmp = lock_path.with_file_name("replacement-stop.lock");
            std::fs::write(&tmp, b"").unwrap();
            std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o600))
                .unwrap();
            std::fs::rename(&tmp, &lock_path).unwrap();
        }));
        let provider = fixture.provider(Arc::new(PanicStub));
        expect_action_unavailable(provider.query(1_000, 7_000));
        assert_eq!(fixture.mock.execute_calls(), 1);
        let failed = fixture.audits("connector_action_failed");
        assert_eq!(failed.len(), 1);
        let detail: serde_json::Value = serde_json::from_str(&failed[0].detail_json).unwrap();
        assert_eq!(
            detail["error_code"],
            serde_json::json!("action_unavailable")
        );
        assert!(fixture.audits("connector_action_used").is_empty());
    }
}
