# Claude Code + tensord (M1: MCP)

Option A — project scope: copy [`.mcp.json`](.mcp.json) to your project root.

Option B — user scope:

```bash
claude mcp add tensord -- tensord mcp
```

Make sure Claude Code's environment has `TENSORD_PASSPHRASE` and (optionally)
`TENSORD_DATA_DIR`. If needed, wrap the command:

```bash
#!/bin/sh
export TENSORD_PASSPHRASE='...'
export TENSORD_DATA_DIR="$HOME/.tensord"
exec tensord mcp
```

Then in Claude Code run `/mcp` to confirm the `tensord` server is connected. The agent
gets agent-safe tools only; human approval stays in the `tensord` CLI:

```bash
tensord pending
tensord approve <approval_id>
```

Native Claude Code plugin/hooks for push delivery are planned for M3.
