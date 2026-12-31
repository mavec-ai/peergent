# Claude Code + Peergent (M3 Task 5 adapter)

Recommended (works on 2.1.87 and latest tested 2.1.358): close Claude Code, then install
the merged user adapter (managed `~/.claude/peergent/{hook.sh,mcp-wrapper.sh}`, merged
`~/.claude/settings.json` hooks, merged `~/.claude.json` user MCP entry — `.claude.json`
is kept at mode 0600, backups go to `~/.peergent/backups/<stamp>-claude-code/`):

```bash
peergent setup claude-code
peergent setup claude-code --dry-run
peergent doctor
```

Restart Claude Code and run `/mcp` to confirm `peergent`. Hooks surface counts-only review
notices at SessionStart/UserPromptSubmit and `Notification(idle_prompt)`; they never carry
peer content or approve/confirm. If Claude was open and overwrote `.claude.json`, re-run
setup with it closed. See [`../../docs/ADAPTERS.md`](../../docs/ADAPTERS.md) for backups/
restore and the `.claude.json` restore caveat.

**Static plugin bundle (alternative):** [`peergent-plugin/`](peergent-plugin/) is a
self-contained plugin (`.claude-plugin/plugin.json`, `.mcp.json`, `hooks/hooks.json`,
`hook.sh`, `mcp-wrapper.sh`) that resolves `peergent` from `PATH` and reads
`PEERGENT_DATA_DIR`/`$HOME/.peergent`:

```bash
claude plugin validate integrations/claude-code/peergent-plugin
claude --plugin-dir integrations/claude-code/peergent-plugin
```

Do **not** use `--plugin-dir` together with `peergent setup claude-code` on the same
machine — hooks and MCP would be registered twice.

**Manual MCP-only alternative (legacy):** copy [`.mcp.json`](.mcp.json) to a project root
or run `claude mcp add peergent -- peergent mcp`; ensure the MCP process obtains the
passphrase via a wrapper or its `env` block. `peergent setup claude-code --print` prints
the current snippet.

Available tools: exactly six agent-safe tools (`peergent_status`, `peergent_list_peers`,
`peergent_list_templates`, `peergent_send_draft`, `peergent_pending`,
`peergent_audit_verify`). `peergent_send_draft` takes exactly one of `text` or
`choice_id`; template text is visible to the agent/provider, and agents cannot
create/edit/revoke templates or clear flagged holds. Human approval stays in
`peergent pending` / `peergent web`. Store schema v12 (`policy_epoch=5`).
