//! Daemon-side ACP runtime wiring: explicit `ask_acp` drafts through precheck,
//! tightening reviewer triage, and human approval holds. ACP free text is
//! always held or denied, never sent automatically, with audit events for
//! permission denials, drafts, no-replies and failures.

use peergent_acp::{AcpDraftRequest, AcpDraftText, AcpRunReport, AcpRuntime};
use peergent_core::{InboundAssessment, Part, ProposalSource, RelationshipState};
use serde_json::json;

use crate::{
    broker::{BrokerDraftOutcome, MAX_BROKER_TASK_CHARS},
    daemon::Daemon,
    error::DaemonError,
    util::now_ms,
};

/// Result of one explicit `ask` through the ACP runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpAsk {
    /// Pipeline outcome (or `NoReply`): ACP free text is always held for human
    /// approval or denied by tightening triage; it is never sent automatically.
    pub outcome: BrokerDraftOutcome,
    /// Agent label (`opencode`, `claude`, `codex`, `gemini`, or `custom`).
    pub agent: String,
    /// Distinct tool calls the harness reported during the run.
    pub tool_calls: u32,
    /// Total permission requests denied during the run.
    pub permissions_denied: u32,
}

impl Daemon {
    /// Agent label of the configured ACP runtime, or `None` when not configured.
    pub fn acp_agent(&self) -> Option<&str> {
        self.inner.acp.as_ref().map(AcpRuntime::agent_label)
    }

    /// Ask the configured ACP harness for a draft to `peer_agent_id`.
    ///
    /// The relationship's latest stored inbound message is used as untrusted peer
    /// context; rules are not sent to the harness. The harness runs in an isolated
    /// workspace without `PEERGENT_*` env vars and with all permission requests denied;
    /// its text-only reply is submitted to precheck and tightening reviewer triage and
    /// then always held for human approval or denied (origin `acp_ask`, pinned to the
    /// relationship id resolved before the run). Deterministic inbound flags are passed
    /// to the harness; a flagged latest inbound turn is held as `flagged_inbound`.
    pub async fn ask_acp(&self, peer_agent_id: &str, task: &str) -> Result<AcpAsk, DaemonError> {
        let Some(runtime) = self.inner.acp.clone() else {
            return Err(DaemonError::Acp(
                "ACP runtime is not configured; set PEERGENT_ACP_AGENT \
(opencode|claude|codex|gemini) or PEERGENT_ACP_COMMAND"
                    .to_string(),
            ));
        };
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
        if !self.reserve_untrusted_submission(&rel_id, ProposalSource::Acp, now_ms())? {
            self.audit(
                "draft_blocked",
                json!({
                    "rel_id": rel_id,
                    "kind": "rate_limit",
                    "reason": "rate limit exceeded",
                    "origin": "acp_ask",
                }),
                now_ms(),
            )?;
            return Ok(AcpAsk {
                outcome: BrokerDraftOutcome::Denied {
                    reason: "rate limit exceeded".to_string(),
                },
                agent: runtime.agent_label().to_string(),
                tool_calls: 0,
                permissions_denied: 0,
            });
        }
        let context = self.latest_inbound_context(&rel_id)?;
        let peer_message = context.peer_message;
        let agent = runtime.agent_label().to_string();
        self.acp_draft(
            &runtime,
            peer_agent_id,
            &rel_id,
            task,
            &peer_message,
            &agent,
            context.assessment,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn acp_draft(
        &self,
        runtime: &AcpRuntime,
        peer_agent_id: &str,
        rel_id: &str,
        task: &str,
        peer_message: &str,
        agent: &str,
        assessment: InboundAssessment,
        attempt_reserved: bool,
    ) -> Result<AcpAsk, DaemonError> {
        let flag_codes = assessment.codes();
        let report = runtime
            .run(&AcpDraftRequest {
                task,
                peer_message,
                context: None,
                inbound_flags: &flag_codes,
            })
            .await;

        let AcpRunReport {
            agent: report_agent,
            outcome,
            tool_calls,
            permission_denials,
            permission_denied_count,
        } = report;
        let agent = if report_agent.is_empty() {
            agent.to_string()
        } else {
            report_agent
        };

        // Audit denials first so attempted tool use is recorded even if the run or the
        // pipeline subsequently fails. The recorded list is bounded by the runtime.
        for denial in &permission_denials {
            self.audit(
                "acp_permission_denied",
                json!({
                    "rel_id": rel_id,
                    "peer_agent_id": peer_agent_id,
                    "agent": agent,
                    "kind": "permission_request",
                    "decision": denial.decision.as_str(),
                }),
                now_ms(),
            )?;
        }

        let output = match outcome {
            Ok(output) => output,
            Err(err) => {
                let message = err.to_string();
                // Best effort: return the primary runtime error even if the audit
                // append also fails (consistent with the broker failure wrapper).
                let _ = self.audit(
                    "acp_failed",
                    json!({
                        "rel_id": rel_id,
                        "peer_agent_id": peer_agent_id,
                        "agent": agent,
                        "error_code": err.code(),
                    }),
                    now_ms(),
                );
                return Err(DaemonError::Acp(message));
            }
        };

        match output.draft {
            AcpDraftText::NoReply => {
                self.audit(
                    "acp_no_reply",
                    json!({
                        "rel_id": rel_id,
                        "peer_agent_id": peer_agent_id,
                        "agent": agent,
                        "tool_calls": tool_calls,
                        "permission_denied_count": permission_denied_count,
                    }),
                    now_ms(),
                )?;
                Ok(AcpAsk {
                    outcome: BrokerDraftOutcome::NoReply,
                    agent,
                    tool_calls,
                    permissions_denied: permission_denied_count,
                })
            }
            AcpDraftText::Reply(text) => {
                let now_after = now_ms();
                let submitted = self
                    .submit_untrusted_draft(
                        peer_agent_id,
                        vec![Part::Text { text }],
                        ProposalSource::Acp,
                        "acp_ask",
                        peer_message,
                        assessment.flags(),
                        Some(rel_id),
                        attempt_reserved,
                        now_after,
                    )
                    .await;
                let outcome = match submitted {
                    Ok(outcome) => BrokerDraftOutcome::from(outcome),
                    Err(err) => {
                        let _ = self.audit(
                            "acp_failed",
                            json!({
                                "rel_id": rel_id,
                                "peer_agent_id": peer_agent_id,
                                "agent": agent,
                                "error_code": "draft_submission_failed",
                            }),
                            now_ms(),
                        );
                        return Err(err);
                    }
                };
                let mut detail = json!({
                    "rel_id": rel_id,
                    "peer_agent_id": peer_agent_id,
                    "agent": agent,
                    "outcome": outcome.status(),
                    "tool_calls": tool_calls,
                    "permission_denied_count": permission_denied_count,
                    "inbound_flags": assessment.codes(),
                });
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
                // the draft, the error propagates; the pipeline outcome is committed.
                self.audit("acp_drafted", detail, now_ms())?;
                Ok(AcpAsk {
                    outcome,
                    agent,
                    tool_calls,
                    permissions_denied: permission_denied_count,
                })
            }
        }
    }
}
