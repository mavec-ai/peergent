# Codex CLI + tensord (M1: MCP)

Append the block from [`config.toml`](config.toml) to `~/.codex/config.toml` (or use the
equivalent `codex mcp add` command if your Codex version supports it), then restart
Codex. The Codex process must see `TENSORD_PASSPHRASE` and optionally `TENSORD_DATA_DIR`;
use a wrapper script if your environment is not inherited.

Verify with `/mcp` in Codex. The agent gets agent-safe tools only. Human approval:

```bash
tensord pending
tensord approve <approval_id> --reason "ok"
```

Native Codex hooks for push delivery are planned for M3.
