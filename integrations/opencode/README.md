# OpenCode + tensord (M1: MCP)

1. Make sure `tensord` is on the `PATH` used by OpenCode and that
   `TENSORD_PASSPHRASE` / `TENSORD_DATA_DIR` are available to it.
2. Merge the `mcp.tensord` block from [`opencode.jsonc`](opencode.jsonc) into your
   `opencode.jsonc` (`~/.config/opencode/opencode.jsonc` for global).
3. Restart OpenCode. Ask the agent to call `tensord_status`.

Available tools: `tensord_status`, `tensord_list_peers`, `tensord_list_rules`,
`tensord_send_draft`, `tensord_pending`, `tensord_audit_verify`.

The agent cannot approve its own held drafts. When `tensord_send_draft` returns
`status: held`, a human runs:

```bash
tensord pending
tensord approve <approval_id> --reason "ok"
```

Native OpenCode hooks/plugin for push notifications and wake are planned for M3; see
`docs/ADAPTERS.md`.
