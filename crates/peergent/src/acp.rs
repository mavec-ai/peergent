//! Daemon-side ACP runtime wiring: explicit `ask_acp` drafts through precheck,
//! tightening reviewer triage, and human approval holds. ACP free text is
//! always held or denied, never sent automatically, with audit events for
//! permission denials, drafts, no-replies and failures.

use peergent_acp::{AcpDraftRequest, AcpDraftText, AcpRunReport, AcpRuntime, EgressOutcome};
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
                "ACP runtime is not configured; set PEERGENT_ACP_AGENT=opencode \
(strict Linux bubblewrap sandbox only)"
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
        let crate::broker::InboundContext {
            message_id,
            peer_message,
            assessment,
        } = context;
        let agent = runtime.agent_label().to_string();
        self.acp_draft(
            &runtime,
            peer_agent_id,
            &rel_id,
            task,
            &peer_message,
            &agent,
            assessment,
            true,
            message_id.as_deref(),
        )
        .await
    }

    fn audit_acp_egress(
        &self,
        rel_id: &str,
        peer_agent_id: &str,
        agent: &str,
        egress: &peergent_acp::EgressReport,
        now: u64,
    ) -> Result<(), DaemonError> {
        for event in &egress.events {
            match event.outcome {
                EgressOutcome::Allowed => {
                    self.audit(
                        "acp_egress",
                        json!({
                            "rel_id": rel_id,
                            "peer_agent_id": peer_agent_id,
                            "agent": agent,
                            "host": event.host,
                            "port": event.port,
                            "bytes_up": event.bytes_up,
                            "bytes_down": event.bytes_down,
                        }),
                        now,
                    )?;
                }
                EgressOutcome::Rejected => {
                    self.audit(
                        "acp_egress_rejected",
                        json!({
                            "rel_id": rel_id,
                            "peer_agent_id": peer_agent_id,
                            "agent": agent,
                            "reason": event.reason,
                        }),
                        now,
                    )?;
                }
            }
        }
        if egress.dropped > 0 {
            self.audit(
                "acp_egress_dropped",
                json!({
                    "rel_id": rel_id,
                    "peer_agent_id": peer_agent_id,
                    "agent": agent,
                    "count": egress.dropped,
                }),
                now,
            )?;
        }
        Ok(())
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
        source_turn_message_id: Option<&str>,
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
            backend,
            egress,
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

        // Audit bounded egress telemetry on both success and failure paths.
        self.audit_acp_egress(rel_id, peer_agent_id, &agent, &egress, now_ms())?;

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
                        "sandbox": backend,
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
                        "sandbox": backend,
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
                        source_turn_message_id,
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
                                "sandbox": backend,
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
                    "sandbox": backend,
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

#[cfg(test)]
mod tests {
    use super::*;
    use peergent_acp::{EgressEvent, EgressOutcome, EgressReport};

    #[test]
    fn egress_audit_records_closed_bounded_events_without_rejected_host() {
        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::init(dir.path(), "Alice", "egress-audit-pass").unwrap();
        let mut report = EgressReport::default();
        report.push(EgressEvent {
            outcome: EgressOutcome::Allowed,
            host: Some("opencode.ai".to_string()),
            port: Some(443),
            reason: None,
            bytes_up: 12,
            bytes_down: 34,
        });
        report.push(EgressEvent {
            outcome: EgressOutcome::Rejected,
            host: None,
            port: None,
            reason: Some("proxy_host_not_allowed".to_string()),
            bytes_up: 0,
            bytes_down: 0,
        });
        report.dropped = 7;
        daemon
            .audit_acp_egress("rel_1", "prg_peer", "opencode", &report, 1234)
            .unwrap();
        let events = daemon.audit_events().unwrap();
        let detail = |name: &str| -> Vec<serde_json::Value> {
            events
                .iter()
                .filter(|entry| entry.event == name)
                .map(|entry| serde_json::from_str(&entry.detail_json).unwrap())
                .collect()
        };
        let allowed = detail("acp_egress");
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0]["host"], "opencode.ai");
        assert_eq!(allowed[0]["port"], 443);
        assert_eq!(allowed[0]["bytes_up"], 12);
        assert_eq!(allowed[0]["bytes_down"], 34);
        assert!(allowed[0].get("reason").is_none());
        let rejected = detail("acp_egress_rejected");
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0]["reason"], "proxy_host_not_allowed");
        assert!(rejected[0].get("host").is_none());
        assert!(rejected[0].get("port").is_none());
        let dropped = detail("acp_egress_dropped");
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0]["count"], 7);
        let serialized: String = events
            .iter()
            .map(|entry| format!("{} {}", entry.event, entry.detail_json))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!serialized.contains("sk-"));
        assert!(!serialized.contains("token"));
    }
}
