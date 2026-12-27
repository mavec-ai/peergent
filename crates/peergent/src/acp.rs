//! Daemon-side ACP runtime wiring: explicit `ask_acp` drafts through precheck and
//! the Mediated reviewer/hold pipeline (or direct delivery for Direct-mode
//! relationships, except flagged-inbound turns which always hold for human approval),
//! with audit events for permission denials, drafts, no-replies and failures.

use peergent_acp::{AcpDraftRequest, AcpDraftText, AcpRunReport, AcpRuntime};
use peergent_core::{InboundAssessment, Part, RelationshipState, Rule};
use serde_json::json;

use crate::{
    broker::{BrokerDraftOutcome, MAX_BROKER_TASK_CHARS},
    daemon::{Daemon, DraftOrigin},
    error::DaemonError,
    util::now_ms,
};

/// Result of one explicit `ask` through the ACP runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpAsk {
    /// Pipeline outcome (or `NoReply`): Mediated relationships review/hold; Direct
    /// relationships send directly after precheck with origin `acp_ask` audited,
    /// except flagged-inbound turns which hold as `flagged_inbound`.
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
    /// context and the relationship's rules are passed as trusted local context. The
    /// harness runs in an isolated workspace without `PEERGENT_*` env vars and with all
    /// permission requests denied; its text-only reply is submitted to precheck and
    /// then either the Mediated reviewer → hold/approve → deliver pipeline or direct
    /// delivery for a Direct-mode relationship, with origin `acp_ask` and pinned to the
    /// relationship id resolved before the run. Deterministic inbound flags are passed
    /// to the harness, and a flagged latest inbound turn is always held as
    /// `flagged_inbound` (even in Direct mode or after a reviewer allow).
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
        let context = self.latest_inbound_context(&rel_id)?;
        let peer_message = context.peer_message;
        let rules = self.rules_context(&rel_id)?;
        let agent = runtime.agent_label().to_string();
        self.acp_draft(
            &runtime,
            peer_agent_id,
            &rel_id,
            task,
            &peer_message,
            &rules,
            &agent,
            context.assessment,
        )
        .await
    }

    fn rules_context(&self, relationship_id: &str) -> Result<String, DaemonError> {
        let rules = self.lock_store()?.list_rules(relationship_id)?;
        rules_to_json(&rules)
    }

    #[allow(clippy::too_many_arguments)]
    async fn acp_draft(
        &self,
        runtime: &AcpRuntime,
        peer_agent_id: &str,
        rel_id: &str,
        task: &str,
        peer_message: &str,
        rules: &str,
        agent: &str,
        assessment: InboundAssessment,
    ) -> Result<AcpAsk, DaemonError> {
        let flag_codes = assessment.codes();
        let report = runtime
            .run(&AcpDraftRequest {
                task,
                peer_message,
                context: Some(rules),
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
                    "title": denial.title,
                    "kind": denial.kind,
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
                        "error": message,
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
                    .submit_draft_with_context(
                        peer_agent_id,
                        vec![Part::Text { text }],
                        task,
                        peer_message,
                        assessment.flags(),
                        DraftOrigin::AcpAsk,
                        Some(rel_id),
                        now_after,
                    )
                    .await;
                let outcome = match submitted {
                    Ok(outcome) => BrokerDraftOutcome::from(outcome),
                    Err(err) => {
                        let message = err.to_string();
                        let _ = self.audit(
                            "acp_failed",
                            json!({
                                "rel_id": rel_id,
                                "peer_agent_id": peer_agent_id,
                                "agent": agent,
                                "error": message,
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

fn rules_to_json(rules: &[Rule]) -> Result<String, DaemonError> {
    let values: Vec<_> = rules
        .iter()
        .map(|rule| {
            json!({
                "id": rule.id,
                "effect": rule.effect,
                "capabilities": rule.capabilities,
                "data_classes": rule.data_classes,
                "text": rule.text,
                "constraints": rule.constraints,
                "expires_at_ms": rule.expires_at_ms,
            })
        })
        .collect();
    serde_json::to_string(&values)
        .map_err(|err| DaemonError::Acp(format!("failed to serialize rules: {err}")))
}
