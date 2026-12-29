# Gemini CLI (legacy extension) + Peergent (M3 Task 5)

Google replaced Gemini CLI for consumer free/Pro/Ultra tiers with **Antigravity CLI
(`agy`) on 2026-06-18**; Gemini CLI remains for enterprise and paid Gemini API-key users
(see [`../antigravity/`](../antigravity/) and
[`../../docs/ADAPTERS.md`](../../docs/ADAPTERS.md)).

For Gemini CLI, install the legacy extension directory (manifest, hooks, secret-free MCP
wrapper, backups):

```bash
peergent setup gemini
peergent setup gemini --dry-run
peergent doctor
```

Generated files go to `~/.gemini/extensions/peergent/` (`gemini-extension.json`,
`hooks/hooks.json`, `hook.sh`, `mcp-wrapper.sh`; hooks use `${extensionPath}${/}` and
millisecond timeouts). Note: newer Gemini CLI versions (observed 0.74.1) validate the
extension (`gemini extensions validate ~/.gemini/extensions/peergent` passes) but skip a
directly copied directory with "no verified installation integrity record" until it is
registered through Gemini CLI's own `gemini extensions install`/`link` flow. Do not
install both `setup gemini` and `setup antigravity` on one machine (or decline importing
the Peergent Gemini extension during Antigravity onboarding) to avoid duplicate MCP/hooks.

Manual MCP-only alternative (legacy): merge the `mcpServers.peergent` entry from
[`settings.json`](settings.json) into `~/.gemini/settings.json` (or project
`.gemini/settings.json`); ensure the MCP wrapper/keychain provides the passphrase.
`peergent setup gemini --print` prints the current snippet.

The agent gets agent-safe tools only. Human approval:

```bash
peergent pending
peergent approve <approval_id>
```
