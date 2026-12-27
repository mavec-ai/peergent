# tensord integrations

`tensord mcp` is a standard MCP stdio server. Any MCP-capable agent can launch it. The
files here are copy-ready configurations; `tensord setup <agent>` prints the same
snippets.

Prerequisites on the machine running the agent:

1. `tensord` is on `PATH` (build with `cargo build --release` and add
   `target/release` to `PATH`, or install from a release once available).
2. `TENSORD_DATA_DIR` and `TENSORD_PASSPHRASE` are available to the `tensord mcp` process
   (the daemon needs them to open the keystore). Scope the passphrase to the MCP server
   only — use [`tensord-mcp-wrapper.sh`](tensord-mcp-wrapper.sh) (reads it from the OS
   keychain or the MCP config's `env`) and do not export it into the agent's shell. Note
   this is not a hard boundary against a same-user shell agent: it can generally query
   the same keychain, read the MCP child's environment (e.g. `/proc/<pid>/environ` on
   Linux), or allocate a PTY for the CLI gate. For real isolation run the agent under a
   separate OS account/sandbox that cannot read `TENSORD_DATA_DIR` or your secrets.
3. Optional reviewer settings (`TENSORD_REVIEWER_BASE_URL`, `TENSORD_REVIEWER_MODEL`,
   `TENSORD_REVIEWER_API_KEY`) if you want Balanced mode instead of Strict hold-all.

The agent receives **agent-safe tools only**: status, peers, rules (read), send draft,
pending (read), audit verify. Approving/denying drafts, changing rules, reading raw
messages, and revoking peers happen via the human `tensord` CLI, which requires an
interactive terminal confirmation for those sensitive actions. That TTY check is an
accidental/automation guard (any PTY satisfies it), not proof a human is present. The
real boundary is the MCP tool surface plus OS-level isolation; see
`docs/THREAT_MODEL.md`.
