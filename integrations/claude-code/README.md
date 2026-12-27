# Claude Code + Peergent (M1: MCP)

Option A — project scope: copy [`.mcp.json`](.mcp.json) to your project root.

Option B — user scope:

```bash
claude mcp add peergent -- peergent mcp
```

Make sure Claude Code's environment has `PEERGENT_PASSPHRASE` and (optionally)
`PEERGENT_DATA_DIR`. If needed, wrap the command:

```bash
#!/bin/sh
export PEERGENT_PASSPHRASE='...'
export PEERGENT_DATA_DIR="$HOME/.peergent"
exec peergent mcp
```

Then in Claude Code run `/mcp` to confirm the `peergent` server is connected. The agent
gets agent-safe tools only; human approval stays in the `peergent` CLI:

```bash
peergent pending
peergent approve <approval_id>
```

Native Claude Code plugin/hooks for push delivery are planned for M3.
