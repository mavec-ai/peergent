# Antigravity CLI/App/IDE + Peergent (M3 Task 5 adapter)

Google replaced Gemini CLI for consumer tiers with **Antigravity CLI (`agy`) on
2026-06-18**; Antigravity uses native local plugins under `~/.gemini/config/plugins/`.
Recommended install (native plugin: `plugin.json`, `mcp_config.json`, `hooks.json`,
`scripts/hook.sh`, `mcp-wrapper.sh` with backups at
`~/.peergent/backups/<stamp>-antigravity/`):

```bash
peergent setup antigravity
peergent setup antigravity --dry-run
peergent doctor
```

Then reload plugins/restart Antigravity; `agy plugin list` should show `peergent` (1 MCP
server + 1 hook), `/mcp` should show Peergent, and a new session with pending held drafts/
rule previews shows a counts-only notice. Only `SessionStart` is installed: it injects a
single agent-facing `systemMessage` inside `injectSteps` (no `userMessage`, no human
reminder/imperative text, no `Stop`/`PreInvocation`, no decision fields). The injected
counts snapshot can go stale during a long session and refreshes at the next session.
Human approvals remain in `peergent pending` / `peergent web`.

Do **not** install both `peergent setup gemini` and `peergent setup antigravity` on the
same machine, or decline importing the Peergent legacy Gemini extension during
Antigravity onboarding, to avoid duplicate plugins/MCP/hooks. `agy plugin import gemini`
is not needed for Peergent.

Manual MCP-only alternative: merge [`mcp_config.json`](mcp_config.json) into
`~/.gemini/config/mcp_config.json` (use a wrapper or `env` for the passphrase). The agent
gets the six agent-safe tools only. Validation with `agy 1.6.4` passes non-strict
`agy plugin validate` (logo note only) and lists the generated plugin with 1 MCP server +
1 hook. Interactive TUI/`/mcp` demo steps and the version matrix are in
[`../../docs/ADAPTERS.md`](../../docs/ADAPTERS.md).
