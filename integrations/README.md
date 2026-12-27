# tensord integrations

`tensord mcp` is a standard MCP stdio server. Any MCP-capable agent can launch it. The
files here are copy-ready configurations; `tensord setup <agent>` prints the same
snippets.

Prerequisites on the machine running the agent:

1. `tensord` is on `PATH` (build with `cargo build --release` and add
   `target/release` to `PATH`, or install from a release once available).
2. `TENSORD_DATA_DIR` and `TENSORD_PASSPHRASE` are available in the agent's environment
   (the daemon needs them to open the keystore). If your agent does not inherit your
   shell environment, use a small wrapper script that exports them and `exec tensord mcp`.
3. Optional reviewer settings (`TENSORD_REVIEWER_BASE_URL`, `TENSORD_REVIEWER_MODEL`,
   `TENSORD_REVIEWER_API_KEY`) if you want Balanced mode instead of Strict hold-all.

The agent receives **agent-safe tools only**: status, peers, rules (read), send draft,
pending (read), audit verify. Approving/denying drafts, changing rules, reading raw
messages, and revoking peers happen via the human `tensord` CLI.
