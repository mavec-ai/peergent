# Gemini CLI + tensord (M1: MCP)

Merge the `mcpServers.tensord` entry from [`settings.json`](settings.json) into
`~/.gemini/settings.json` (or your project's `.gemini/settings.json`), then restart
Gemini CLI. Make sure `TENSORD_PASSPHRASE` (and `TENSORD_DATA_DIR` if not default) are
available to the Gemini process.

The agent gets agent-safe tools only. Human approval:

```bash
tensord pending
tensord approve <approval_id>
```

A Gemini CLI extension with hooks/push is planned for M3.
