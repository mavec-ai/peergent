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

Tools (agent-safe): `peergent_status`, `peergent_list_peers`, `peergent_list_rules`,
`peergent_send_draft`, `peergent_pending`, `peergent_audit_verify`.

Environment required at runtime: `PEERGENT_PASSPHRASE`, optional `PEERGENT_DATA_DIR`, and
optional reviewer variables (`PEERGENT_REVIEWER_BASE_URL`, `PEERGENT_REVIEWER_MODEL`,
`PEERGENT_REVIEWER_API_KEY`). stdout is reserved for JSON-RPC; errors are returned as
JSON-RPC errors or tool results with `isError: true`.
