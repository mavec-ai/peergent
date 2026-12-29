# OpenCode + Peergent (M3 Task 5 adapter)

Recommended: install the native plugin v2 directory (no npm deps, includes MCP wrapper,
counts-only context notice, and best-effort `session.idle` push):

```bash
peergent setup opencode          # writes ~/.config/opencode/plugins/peergent/ with backups
peergent setup opencode --dry-run
peergent doctor
```

Restart OpenCode afterwards. The plugin registers the `peergent` MCP server via
`ctx.mcp.transform` (using a generated secret-free wrapper), injects counts-only
review notices via `ctx.session.hook("context")`, and optionally sends a counts-only body
through OpenCode's own push API on idle. Hooks never include peer content and never
approve/confirm; human actions stay in `peergent pending` / `peergent web`. See
[`../../docs/ADAPTERS.md`](../../docs/ADAPTERS.md) for layout, backups/restore, hook output
shapes, and verification details.

Manual MCP-only alternative (legacy): merge the `mcp.peergent` block from
[`opencode.jsonc`](opencode.jsonc) into your `opencode.jsonc` (`~/.config/opencode/opencode.jsonc`
for global), restart OpenCode, and make sure the MCP process can obtain the passphrase via a
wrapper (e.g. [`../peergent-mcp-wrapper.sh`](../peergent-mcp-wrapper.sh)) or its `env`
block. `peergent setup opencode --print` prints the current snippet.

Available tools: `peergent_status`, `peergent_list_peers`, `peergent_list_rules`,
`peergent_send_draft`, `peergent_pending`, `peergent_audit_verify`.

The agent cannot approve its own held drafts. When `peergent_send_draft` returns
`status: held`, a human runs:

```bash
peergent pending
peergent approve <approval_id> --reason "ok"
```
