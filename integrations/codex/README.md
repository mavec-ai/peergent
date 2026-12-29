# Codex CLI + Peergent (M3 Task 5 adapter)

Recommended: close Codex, then install merged hooks + MCP config (managed
`~/.codex/peergent/{hook,mcp-wrapper.sh}`, merged `~/.codex/hooks.json`, merged
`[mcp_servers.peergent]` in `~/.codex/config.toml` via `toml_edit` preserving comments/
trust state; backups under `~/.peergent/backups/<stamp>-codex/`):

```bash
peergent setup codex
peergent setup codex --dry-run
peergent doctor
```

Restart Codex, verify `codex mcp list` shows `peergent`, and **open `/hooks` to review and
trust the Peergent hooks** — Codex requires trust for non-managed hooks before they run.
Trust is bound to the hook definition hash in `hooks.json` (not launcher script bytes);
re-running setup with the same home keeps the definition, while changing home/launcher
path requires re-trust. If `config.toml` also contains inline `[hooks]`, Codex loads both;
setup leaves user inline hooks untouched and warns. Hooks surface counts-only notices
(SessionStart/UserPromptSubmit, Stop human message) and never include peer content or
approve/confirm. See [`../../docs/ADAPTERS.md`](../../docs/ADAPTERS.md) for details,
backups/restore, and verification.

Manual MCP-only alternative (legacy): append [`config.toml`](config.toml) to
`~/.codex/config.toml` or use `codex mcp add`; ensure the MCP wrapper/keychain provides
the passphrase. `peergent setup codex --print` prints the current snippet.

The agent gets agent-safe tools only. Human approval:

```bash
peergent pending
peergent approve <approval_id> --reason "ok"
```
