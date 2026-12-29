# Peergent integrations

`peergent mcp` is a standard MCP stdio server. Any MCP-capable agent can launch it. The
files here are copy-ready manual snippets/configs; **`peergent setup <agent>` now installs
the recommended local adapter** (plugin/extension + hooks + secret-free MCP wrapper with
backups and idempotence) for **OpenCode, Claude Code, Codex CLI, Gemini CLI (legacy), and
Antigravity CLI/App/IDE**. Use `peergent setup <agent> --print` (or `peergent setup mcp`)
for copy-ready snippets only. See [`../docs/ADAPTERS.md`](../docs/ADAPTERS.md) for layouts,
backups/restore, hook events, manual demos, and the version matrix.

Prerequisites on the machine running the agent:

1. `peergent` is on `PATH` or passed via `--binary` (build with `cargo build --release`
   and add `target/release` to `PATH`, or install from a release once available).
2. The MCP server needs `PEERGENT_DATA_DIR` and `PEERGENT_PASSPHRASE` (the daemon needs
   them to open the keystore). Generated MCP wrappers embed the binary/data dir and read
   the passphrase from the MCP child env or the OS keychain (`security` on macOS or
   `secret-tool` on Linux) — never from harness config files; hook launchers never need
   the passphrase and unset it.
3. Optional reviewer settings (`PEERGENT_REVIEWER_BASE_URL`, `PEERGENT_REVIEWER_MODEL`,
   `PEERGENT_REVIEWER_API_KEY`) if you want Balanced mode instead of Strict hold-all.

The agent receives **agent-safe tools only**: status, peers, rules (read), send draft,
pending (read), audit verify. Approving/denying drafts, changing rules, reading raw
messages, and revoking peers happen via the human `peergent` CLI or `peergent web`, which
require an interactive terminal confirmation for those sensitive actions. That TTY check
is an accidental/automation guard (any PTY satisfies it), not proof a human is present.
The real boundary is the MCP tool surface plus OS-level isolation; see
`docs/THREAT_MODEL.md`.
