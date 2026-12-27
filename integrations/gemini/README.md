# Gemini CLI + Peergent (M1: MCP)

Merge the `mcpServers.peergent` entry from [`settings.json`](settings.json) into
`~/.gemini/settings.json` (or your project's `.gemini/settings.json`), then restart
Gemini CLI. Make sure `PEERGENT_PASSPHRASE` (and `PEERGENT_DATA_DIR` if not default) are
available to the Gemini process.

The agent gets agent-safe tools only. Human approval:

```bash
peergent pending
peergent approve <approval_id>
```

A Gemini CLI extension with hooks/push is planned for M3.
