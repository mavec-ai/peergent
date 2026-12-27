# Generic MCP client + tensord

tensord speaks newline-delimited JSON-RPC 2.0 MCP over stdio (`tensord mcp`).

```json
{
  "mcpServers": {
    "tensord": {
      "command": "tensord",
      "args": ["mcp"]
    }
  }
}
```

Supported methods: `initialize`, `notifications/initialized`, `ping`, `tools/list`,
`tools/call`.

Tools (agent-safe): `tensord_status`, `tensord_list_peers`, `tensord_list_rules`,
`tensord_send_draft`, `tensord_pending`, `tensord_audit_verify`.

Environment required at runtime: `TENSORD_PASSPHRASE`, optional `TENSORD_DATA_DIR`, and
optional reviewer variables (`TENSORD_REVIEWER_BASE_URL`, `TENSORD_REVIEWER_MODEL`,
`TENSORD_REVIEWER_API_KEY`). stdout is reserved for JSON-RPC; errors are returned as
JSON-RPC errors or tool results with `isError: true`.
