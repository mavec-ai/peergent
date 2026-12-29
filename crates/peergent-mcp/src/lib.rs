#![forbid(unsafe_code)]
//! MCP stdio server exposing agent-safe Peergent tools to host agents.
//!
//! Security boundary: the host agent may read status/peer metadata, submit
//! drafts, inspect pending metadata, and verify the audit chain. It can never
//! approve drafts, send local interactive messages, mutate rules/modes, or
//! read raw peer messages, rule text, held draft parts, or reviewer prose.
//! Every free-text draft waits for human approval; even a configured reviewer
//! is tightening-only triage and never authorizes a send.

use peergent::AgentHandle;
use peergent_core::Part;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

/// MCP server bound to a restricted `AgentHandle` (never a raw daemon).
pub struct McpServer {
    agent: AgentHandle,
}

impl McpServer {
    /// Create a server over the restricted host-agent facade.
    pub fn new(agent: AgentHandle) -> Self {
        Self { agent }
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
                        "instructions": "peergent lets you coordinate with paired people's agents. Every free-text draft you submit waits for explicit human approval; no free text is sent automatically. A configured reviewer is tightening-only triage (it can deny or ask, never approve). When a peer is unreachable and an optional blind Postbox relay is configured, an approved draft may be durably queued instead of sent; queued means local/relay queueing, not recipient receipt. You cannot approve drafts, change rules or modes, read raw peer messages, or read held draft content."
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
        if name != "peergent_send_draft" {
            reject_unknown_arguments(arguments, &[])?;
        }
        match name {
            "peergent_status" => self.tool_status(),
            "peergent_list_peers" => self.tool_list_peers(),
            "peergent_send_draft" => self.tool_send_draft(arguments).await,
            "peergent_pending" => self.tool_pending(),
            "peergent_audit_verify" => self.tool_audit_verify(),
            other => Err(format!("unknown tool: {other}")),
        }
    }

    fn tool_status(&self) -> Result<Value, String> {
        let peers = self.agent.list_peers().map_err(|e| e.to_string())?;
        let pending = self.agent.pending_approvals().map_err(|e| e.to_string())?;
        let postbox_outbox_pending = if self.agent.postbox_enabled() {
            self.agent
                .postbox_outbox_counts()
                .map_err(|e| e.to_string())?
                .pending
        } else {
            0
        };
        Ok(json!({
            "agent_id": self.agent.agent_id(),
            "display_name": self.agent.display_name(),
            "key_generation": self.agent.key_generation(),
            "peers": peers.len(),
            "pending_approvals": pending.len(),
            "outbound_policy": "human_approval_only",
            "review_mode": if self.agent.has_reviewer() { "reviewer" } else { "strict" },
            "broker_mode": self.agent.broker_mode(),
            "acp_mode": self.agent.acp_agent().unwrap_or("off"),
            "postbox_mode": if self.agent.postbox_enabled() { "on" } else { "off" },
            "postbox_outbox_pending": postbox_outbox_pending,
            "protocol_version": peergent::PROTOCOL_VERSION,
        }))
    }

    fn tool_list_peers(&self) -> Result<Value, String> {
        let peers = self.agent.list_peers().map_err(|e| e.to_string())?;
        let items = serde_json::to_value(&peers).map_err(|e| e.to_string())?;
        Ok(json!({"peers": items}))
    }

    async fn tool_send_draft(&self, arguments: &Value) -> Result<Value, String> {
        reject_unknown_arguments(arguments, &["peer", "text", "idempotency_key"])?;
        let peer = required_str(arguments, "peer")?;
        let text = required_str(arguments, "text")?;
        let idempotency_key = match arguments.get("idempotency_key") {
            None | Some(Value::Null) => None,
            Some(Value::String(key)) => Some(key.as_str()),
            Some(_) => return Err("argument 'idempotency_key' must be a string".to_string()),
        };
        let outcome = self
            .agent
            .submit_host_agent_draft(
                peer,
                vec![Part::Text {
                    text: text.to_string(),
                }],
                idempotency_key,
                peergent::util::now_ms(),
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(submit_outcome_json(outcome))
    }

    fn tool_pending(&self) -> Result<Value, String> {
        let approvals = self.agent.pending_approvals().map_err(|e| e.to_string())?;
        let items = serde_json::to_value(&approvals).map_err(|e| e.to_string())?;
        Ok(json!({"approvals": items}))
    }

    fn tool_audit_verify(&self) -> Result<Value, String> {
        let entries = self.agent.audit_verify().map_err(|e| e.to_string())?;
        Ok(json!({"ok": true, "entries": entries}))
    }
}

fn submit_outcome_json(outcome: peergent::SubmitOutcome) -> Value {
    match outcome {
        peergent::SubmitOutcome::Sent { message_id } => {
            json!({"status": "sent", "message_id": message_id})
        }
        peergent::SubmitOutcome::Queued {
            message_id,
            expires_at_ms,
        } => json!({
            "status": "queued",
            "message_id": message_id,
            "expires_at_ms": expires_at_ms,
        }),
        peergent::SubmitOutcome::Held {
            approval_id,
            code,
            reason,
        } => json!({
            "status": "held",
            "approval_id": approval_id,
            "code": code,
            "reason": reason,
        }),
        peergent::SubmitOutcome::Denied { code, reason } => {
            json!({"status": "denied", "code": code, "reason": reason})
        }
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

fn reject_unknown_arguments(arguments: &Value, allowed: &[&str]) -> Result<(), String> {
    let Some(object) = arguments.as_object() else {
        return Err("arguments must be a JSON object".to_string());
    };
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown argument '{key}'"));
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
            "description": "Show local peergent agent id, peer count, pending approval count, outbound policy, review triage mode, and informational Postbox mode/outbox-pending status.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
        json!({
            "name": "peergent_list_peers",
            "description": "List paired peers with relationship state and trust preset.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
        json!({
            "name": "peergent_send_draft",
            "description": "Submit a text draft for a peer. Every free-text draft waits for explicit human approval or is denied by deterministic precheck/tightening triage; it is never sent automatically. An optional idempotency_key (1-128 chars) makes retries return the stored outcome. You cannot approve drafts or change rules/modes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "peer": {"type": "string", "description": "Peer agent id (prg_...)"},
                    "text": {"type": "string", "description": "Message text to propose"},
                    "idempotency_key": {"type": "string", "description": "Optional 1-128 character retry idempotency key"}
                },
                "required": ["peer", "text"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "peergent_pending",
            "description": "List metadata for drafts currently held for human approval. Read-only and content-free: approval happens only through the human-facing peergent CLI/UI.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
        json!({
            "name": "peergent_audit_verify",
            "description": "Verify the local audit hash chain and return the entry count.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false}
        }),
    ]
}
