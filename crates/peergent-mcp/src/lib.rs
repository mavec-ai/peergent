#![forbid(unsafe_code)]
//! MCP stdio server exposing agent-safe Peergent tools to host agents.
//!
//! Security boundary: the host agent may read status/lists, submit drafts, and
//! inspect pending holds, but it can never approve its own held drafts, mutate
//! rules, or read raw inbound peer messages. Those actions live only in the
//! human-facing CLI/UI.

use peergent::{Daemon, SubmitOutcome};
use peergent_core::{Part, RelationshipMode, RelationshipState};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

/// MCP server bound to a local daemon.
pub struct McpServer {
    daemon: Daemon,
}

impl McpServer {
    /// Create a server for `daemon`.
    pub fn new(daemon: Daemon) -> Self {
        Self { daemon }
    }

    /// Handle one newline-delimited JSON-RPC message. Returns `None` for
    /// notifications and blank lines.
    pub async fn handle_line(&self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let value: Value = match serde_json::from_str(trimmed) {
            Ok(value) => value,
            Err(err) => {
                return Some(
                    error_response(Value::Null, -32700, format!("parse error: {err}")).to_string(),
                );
            }
        };
        self.handle_request(value)
            .await
            .map(|value| value.to_string())
    }

    async fn handle_request(&self, value: Value) -> Option<Value> {
        let id = value.get("id").cloned();
        let Some(method) = value.get("method").and_then(Value::as_str) else {
            return id.map(|id| error_response(id, -32600, "invalid request: missing method"));
        };
        // JSON-RPC notifications (including notifications/initialized) never get a reply.
        let id = id?;
        let params = value.get("params").cloned().unwrap_or_else(|| json!({}));
        match method {
            "initialize" => {
                let protocol = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("2025-06-18");
                Some(success(
                    id,
                    json!({
                        "protocolVersion": protocol,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "peergent", "version": env!("CARGO_PKG_VERSION")},
                        "instructions": "peergent lets you coordinate with paired people's agents. Outbound drafts may be held for human approval, except for peers whose human owner explicitly enabled Direct mode (a lower-security tier: prechecked drafts send directly). When a peer is unreachable and an optional blind Postbox relay is configured, a draft may be durably queued instead of sent; queued means local/relay queueing, not recipient receipt. You cannot approve drafts, change modes, change rules, or read raw peer messages; the human does that with the peergent CLI."
                    }),
                ))
            }
            "ping" => Some(success(id, json!({}))),
            "tools/list" => Some(success(id, json!({"tools": tool_definitions()}))),
            "tools/call" => {
                let Some(name) = params.get("name").and_then(Value::as_str) else {
                    return Some(error_response(id, -32602, "missing tool name"));
                };
                if !tool_definitions().iter().any(|tool| tool["name"] == name) {
                    return Some(error_response(id, -32602, format!("unknown tool: {name}")));
                }
                let arguments = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match self.call_tool(name, &arguments).await {
                    Ok(result) => Some(success(id, tool_result(result, false))),
                    Err(message) => Some(success(id, tool_result(Value::String(message), true))),
                }
            }
            other => Some(error_response(
                id,
                -32601,
                format!("method not found: {other}"),
            )),
        }
    }

    async fn call_tool(&self, name: &str, arguments: &Value) -> Result<Value, String> {
        match name {
            "peergent_status" => self.tool_status(),
            "peergent_list_peers" => self.tool_list_peers(),
            "peergent_list_rules" => self.tool_list_rules(arguments),
            "peergent_send_draft" => self.tool_send_draft(arguments).await,
            "peergent_pending" => self.tool_pending(),
            "peergent_audit_verify" => self.tool_audit_verify(),
            other => Err(format!("unknown tool: {other}")),
        }
    }

    fn tool_status(&self) -> Result<Value, String> {
        let peers = self.daemon.list_peers().map_err(|e| e.to_string())?;
        let pending = self.daemon.pending_approvals().map_err(|e| e.to_string())?;
        let postbox_outbox_pending = if self.daemon.postbox_enabled() {
            self.daemon
                .postbox_outbox_counts()
                .map_err(|e| e.to_string())?
                .pending
        } else {
            0
        };
        Ok(json!({
            "agent_id": self.daemon.agent_id(),
            "display_name": self.daemon.display_name(),
            "key_generation": self.daemon.key_generation(),
            "peers": peers.len(),
            "pending_approvals": pending.len(),
            "review_mode": if self.daemon.has_reviewer() { "reviewer" } else { "strict" },
            "broker_mode": self.daemon.broker_mode(),
            "acp_mode": self.daemon.acp_agent().unwrap_or("off"),
            "postbox_mode": if self.daemon.postbox_enabled() { "on" } else { "off" },
            "postbox_outbox_pending": postbox_outbox_pending,
            "direct_peers": peers
                .iter()
                .filter(|peer| {
                    peer.relationship.mode == RelationshipMode::Direct
                        && !matches!(
                            peer.relationship.state,
                            RelationshipState::Revoked | RelationshipState::Expired
                        )
                })
                .count(),
            "protocol_version": peergent::PROTOCOL_VERSION,
        }))
    }

    fn tool_list_peers(&self) -> Result<Value, String> {
        let peers = self.daemon.list_peers().map_err(|e| e.to_string())?;
        let items: Vec<Value> = peers
            .iter()
            .map(|peer| {
                let key_state = peergent::relationship_key_state(peer);
                json!({
                    "agent_id": peer.relationship.peer_agent_id,
                    "display_name": peer.relationship.peer_display_name,
                    "relationship_id": peer.relationship.id,
                    "state": peer.relationship.state.as_str(),
                    "preset": peer.relationship.preset.as_str(),
                    "mode": peer.relationship.mode.as_str(),
                    "lower_security_tier": peer.relationship.mode == RelationshipMode::Direct,
                    "key_state": key_state,
                    "legacy_v2": key_state == "legacy_v2",
                    "peer_key_generation": peer.peer_key_generation,
                    "endpoints": peer.peer_endpoints,
                    // Legacy M1 display field: first TCP endpoint, if any.
                    "listen_addr": peer.primary_tcp_addr(),
                })
            })
            .collect();
        Ok(json!({"peers": items}))
    }

    fn tool_list_rules(&self, arguments: &Value) -> Result<Value, String> {
        let peer = required_str(arguments, "peer")?;
        let rules = self.daemon.list_rules(peer).map_err(|e| e.to_string())?;
        let values = serde_json::to_value(&rules).map_err(|e| e.to_string())?;
        Ok(json!({"rules": values}))
    }

    async fn tool_send_draft(&self, arguments: &Value) -> Result<Value, String> {
        let peer = required_str(arguments, "peer")?;
        let text = required_str(arguments, "text")?;
        if text.trim().is_empty() {
            return Err("argument 'text' must not be empty".to_string());
        }
        let request = arguments
            .get("request")
            .and_then(Value::as_str)
            .unwrap_or("");
        let outcome = self
            .daemon
            .submit_draft(
                peer,
                vec![Part::Text {
                    text: text.to_string(),
                }],
                request,
                peergent::util::now_ms(),
            )
            .await
            .map_err(|e| e.to_string())?;
        let value = match outcome {
            SubmitOutcome::Sent { message_id } => {
                json!({"status": "sent", "message_id": message_id})
            }
            SubmitOutcome::Queued {
                message_id,
                expires_at_ms,
            } => json!({
                "status": "queued",
                "message_id": message_id,
                "expires_at_ms": expires_at_ms,
            }),
            SubmitOutcome::Held {
                approval_id,
                reason,
            } => json!({"status": "held", "approval_id": approval_id, "reason": reason}),
            SubmitOutcome::Denied { reason } => json!({"status": "denied", "reason": reason}),
        };
        Ok(value)
    }

    fn tool_pending(&self) -> Result<Value, String> {
        let approvals = self.daemon.pending_approvals().map_err(|e| e.to_string())?;
        let items: Vec<Value> = approvals
            .iter()
            .map(|approval| {
                json!({
                    "approval_id": approval.id,
                    "peer": approval.peer_agent_id,
                    "relationship_id": approval.relationship_id,
                    "draft_hash": approval.draft_hash,
                    "trigger": approval.trigger,
                    "reason": approval.reason,
                    "created_at_ms": approval.created_at_ms,
                    "capability": approval.draft.capability.as_str(),
                    "data_classes": approval.draft.data_classes,
                    "parts": approval.draft.parts,
                })
            })
            .collect();
        Ok(json!({"approvals": items}))
    }

    fn tool_audit_verify(&self) -> Result<Value, String> {
        let entries = self.daemon.audit_verify().map_err(|e| e.to_string())?;
        Ok(json!({"ok": true, "entries": entries}))
    }
}

/// Serve MCP over newline-delimited JSON on `reader`/`writer` until EOF.
pub async fn serve_stdio<R, W>(
    server: &McpServer,
    reader: &mut R,
    writer: &mut W,
) -> std::io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line).await?;
        if read == 0 {
            break;
        }
        if let Some(response) = server.handle_line(&line).await {
            writer.write_all(response.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

fn required_str<'a>(arguments: &'a Value, key: &str) -> Result<&'a str, String> {
    arguments
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| format!("missing or empty argument '{key}'"))
}

fn success(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error_response(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message.into()}
    })
}

fn tool_result(value: Value, is_error: bool) -> Value {
    let text = match value {
        Value::String(text) => text,
        other => serde_json::to_string_pretty(&other).unwrap_or_else(|_| other.to_string()),
    };
    json!({
        "content": [{"type": "text", "text": text}],
        "isError": is_error
    })
}

fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "peergent_status",
            "description": "Show local peergent agent id, peer count, pending approval count, review mode, and informational Postbox mode/outbox-pending status.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
        json!({
            "name": "peergent_list_peers",
            "description": "List paired peers with relationship state and trust preset.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
        json!({
            "name": "peergent_list_rules",
            "description": "List sharing rules for one paired peer.",
            "inputSchema": {
                "type": "object",
                "properties": {"peer": {"type": "string", "description": "Peer agent id (prg_...)"}},
                "required": ["peer"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "peergent_send_draft",
            "description": "Submit a text draft for a peer. The daemon prechecks it; for Mediated peers it is reviewed and either sent, held for human approval, or denied, while for Direct-mode peers (explicit human opt-in, lower-security tier) it is sent directly after precheck. If direct delivery is unreachable and a Postbox relay is configured, the result status may be queued (durably queued, not yet recipient-received). You cannot approve drafts or change modes yourself.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "peer": {"type": "string", "description": "Peer agent id (prg_...)"},
                    "text": {"type": "string", "description": "Message text to propose"},
                    "request": {"type": "string", "description": "Optional user request that motivated this draft"}
                },
                "required": ["peer", "text"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "peergent_pending",
            "description": "List drafts currently held for human approval. Read-only: approval happens only through the human-facing peergent CLI/UI.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
        json!({
            "name": "peergent_audit_verify",
            "description": "Verify the local audit hash chain and return the entry count.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
    ]
}
