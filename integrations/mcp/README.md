# Generic MCP client + Peergent

Peergent speaks newline-delimited JSON-RPC 2.0 MCP over stdio (`peergent mcp`).

```json
{
  "mcpServers": {
    "peergent": {
      "command": "peergent",
      "args": ["mcp"]
    }
  }
}
```

Supported methods: `initialize`, `notifications/initialized`, `ping`, `tools/list`,
`tools/call`.

Tools (agent-safe, exactly six): `peergent_status`, `peergent_list_peers`,
`peergent_list_templates`, `peergent_send_draft`, `peergent_pending`,
`peergent_audit_verify`.

`peergent_send_draft` requires `peer` and exactly one of `text` (free text, always
held/denied for human approval) or `choice_id` (from `peergent_list_templates`, human
authored exact text; may auto-send only as an unflagged inbound reply with no sticky
taint latch and no completed same-turn sensitive calendar read, within caps, otherwise
held/denied). Optional `idempotency_key` makes retries return the stored
outcome without consuming another use. Template text is visible to the agent/provider
and is not secret; agents cannot create/edit/revoke templates, clear flagged holds, or
approve drafts. Store schema is v12 (seed/read-only hook requires exact v12+epoch 5); connector vault/worker are never accessed by adapters or hooks and wrappers unset `PEERGENT_CONNECTOR_PASSPHRASE_FILE`.

Environment required at runtime: `PEERGENT_PASSPHRASE`, optional `PEERGENT_DATA_DIR`, and
optional reviewer variables (`PEERGENT_REVIEWER_BASE_URL`, `PEERGENT_REVIEWER_MODEL`,
`PEERGENT_REVIEWER_API_KEY`). stdout is reserved for JSON-RPC; errors are returned as
JSON-RPC errors or tool results with `isError: true`. Prefer a wrapper that supplies the
passphrase only to the MCP child (for example [`../peergent-mcp-wrapper.sh`](../peergent-mcp-wrapper.sh)
or the generated wrappers from `peergent setup <agent>`). `peergent setup mcp` and
`peergent setup <agent> --print` print copy-ready snippets.
