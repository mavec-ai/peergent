# OpenCode + Peergent (M1: MCP)

1. Make sure `peergent` is on the `PATH` used by OpenCode and that
   `PEERGENT_PASSPHRASE` / `PEERGENT_DATA_DIR` are available to it.
2. Merge the `mcp.peergent` block from [`opencode.jsonc`](opencode.jsonc) into your
   `opencode.jsonc` (`~/.config/opencode/opencode.jsonc` for global).
3. Restart OpenCode. Ask the agent to call `peergent_status`.

Available tools: `peergent_status`, `peergent_list_peers`, `peergent_list_rules`,
`peergent_send_draft`, `peergent_pending`, `peergent_audit_verify`.

The agent cannot approve its own held drafts. When `peergent_send_draft` returns
`status: held`, a human runs:

```bash
peergent pending
peergent approve <approval_id> --reason "ok"
```

Native OpenCode hooks/plugin for push notifications and wake are planned for M3; see
`docs/ADAPTERS.md`.
