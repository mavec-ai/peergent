# tensord

**Connect your AI. Get things done together.**

tensord is an open-source, local-first **trust daemon** that lets your personal AI agent
collaborate with the agents of people you trust — for work and life. Every relationship is
1:1, end-to-end encrypted, governed by explicit sharing rules, and mediated so that a
compromised or confused agent cannot leak data on its own.

> **Status: v0.1.0-alpha.1 (Milestone 1).** Core pairing, encrypted messaging, mediated
> outbound review/approval, inbound verification, MCP server, and CLI are implemented and
> tested. Not yet included: internet NAT traversal/relay (iroh, first task of M2), native
> harness plugins/hooks, web UI, shared Spaces, classifier model, ACP runtime, iroh/PQ
> transport. See [docs/ROADMAP.md](docs/ROADMAP.md). Do not treat this alpha as production
> security software.

tensord is an independent project, not affiliated with or endorsed by Meta. References to
Muse Network are comparative only; no Meta code, names, or assets are used.

## Why

Your coding and personal agents (OpenCode, Claude Code, Codex CLI, Gemini CLI, any MCP
client) live in silos. When you plan something with another person, you become the message
bus: copying availability, preferences, and context between assistants — often sharing
more than needed.

tensord gives each person a daemon that can talk to another person's daemon with:

- **1:1 pairing** via a single-use signed invite and a mutual SAS code (6 digits + 2 words).
- **End-to-end encryption** using Noise_XX (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) over TCP
  with pinned peer keys and Ed25519-signed envelopes.
- **Mediated outbound drafts**: deterministic secret/size prechecks → optional reviewer
  model with strict, deterministically validated rule citations → allow, deny, or hold for
  human approval. With **no reviewer configured, every draft is held** (Strict mode).
- **Hash-pinned approvals with at-most-once claims**: a held draft is first claimed
  (`pending → sending`), delivered only after a human approves, and marked approved only
  after the peer acknowledges. Tampering, concurrent approvals, and delivery failures are
  handled safely (failures release the claim so the draft stays pending; in-flight claims
  recover to pending on restart).
- **Human control that the host agent cannot bypass**: the MCP server exposes only
  agent-safe tools. Approving drafts, changing rules, reading raw inbound messages, and
  revoking peers happen only in the human CLI.
- **Tamper-evident local audit log** (hash-chained) and an encrypted keystore
  (Argon2id + XChaCha20-Poly1305, file mode 0600).

## How it works

```text
Host agents (OpenCode, Claude Code, Codex CLI, Gemini CLI, any MCP client)
        │  MCP stdio: status, list_peers, list_rules, send_draft, pending, audit_verify
        ▼
   tensord daemon ── reviewer (optional OpenAI-compatible endpoint; absent => hold all)
        │  Noise_XX encrypted TCP, pinned X25519 keys, Ed25519-signed envelopes
        ▼
   peer's tensord daemon  ◄──►  human decides via `tensord approve|deny|rules|inbox`
```

Read [docs/PROTOCOL.md](docs/PROTOCOL.md) for the wire contract,
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what is and is not defended, and
[docs/superpowers/specs/2026-12-27-tensord-design.md](docs/superpowers/specs/2026-12-27-tensord-design.md)
for the binding design.

## Quick start

Requirements: Rust 1.96+ (edition 2024), macOS or Linux.

```bash
cargo build --release
export PATH="$PWD/target/release:$PATH"

# Every command that opens the keystore needs the passphrase in the environment.
export TENSORD_PASSPHRASE='use-a-long-random-passphrase'

# 1. Create your local identity (stored in ~/.tensord; override with --data-dir)
tensord init --name "Alice"
tensord status

# 2. Pair with Bob (run `pair host` on Alice's machine and `pair join` on Bob's)
#    Alice:
tensord pair host --listen 127.0.0.1:7777
#    -> prints: tensord://pair#tsd1....
#    Bob:
tensord pair join 'tensord://pair#tsd1....' --listen 127.0.0.1:7778

# Both sides print the same SAS (e.g. `123 456 · maple · harbor`). Type `yes` on both.
# After pairing each side keeps listening for inbound messages on its --listen address.

# 3. Propose a draft (in another terminal, with the same TENSORD_PASSPHRASE)
tensord send --peer td_<bob_agent_id> --text "Which evenings work next week?" \
  --request "Coordinate dinner with Bob"
# -> {"status":"held","approval_id":"appr_...","reason":"No reviewer configured; strict mode requires human approval."}

# 4. A human approves it; the peer must be reachable (running `tensord serve`/pair loop)
tensord pending
tensord approve appr_... --reason "approved by Alice"
tensord inbox --peer td_<bob_agent_id>
```

> Two people on the same machine can test pairing with different `--data-dir` directories
> and different `--listen` ports. Internet pairing behind NAT is not yet supported without
> a reachable address (port-forwarding, Tailscale, or a public VPS); the iroh transport is
> the first task of M2.

### Reviewer configuration (Balanced mode)

Without a reviewer, tensord runs in **Strict** mode and holds every non-blocked draft for
a human. To let a reviewer model auto-allow drafts that are covered by a cited allow rule,
configure any OpenAI-compatible endpoint before opening the daemon (CLI commands read
these env vars):

```bash
export TENSORD_REVIEWER_BASE_URL='https://api.openai.com/v1'   # https required except loopback
export TENSORD_REVIEWER_MODEL='gpt-4.1-mini'                   # or a local Ollama model
export TENSORD_REVIEWER_API_KEY='...'                          # optional for local endpoints
```

Then set an explicit allow rule for that peer, for example:

```bash
tensord rules set --peer td_<bob> --effect allow \
  --capability chat.send --data-class message \
  --text "Allow coordinating dinner availability with Bob."
```

A reviewer `allow` only succeeds when it cites that existing, unexpired allow rule and the
rule covers the draft's capability and daemon-derived data classes (`message`, plus `file`
and/or `link` when present). Reviewer errors, malformed JSON, missing/invalid citations,
or proposed redactions all fail closed to a human hold.

### Connect your agent

`tensord setup <agent>` prints the MCP server configuration; ready-to-copy files live in
[`integrations/`](integrations/).

```bash
tensord setup opencode
tensord setup claude-code
tensord setup codex
tensord setup gemini
tensord setup mcp
```

The MCP tools available to host agents are:

| Tool | Purpose |
|---|---|
| `tensord_status` | local agent id, peer count, pending approvals, review mode |
| `tensord_list_peers` | paired peers with state and trust preset |
| `tensord_list_rules` | sharing rules for a peer |
| `tensord_send_draft` | submit a text draft (precheck + review + hold/send/deny) |
| `tensord_pending` | read-only list of drafts held for human approval |
| `tensord_audit_verify` | verify the local audit hash chain |

Deliberately **not** exposed over MCP: approving/denying drafts, creating/deleting rules,
reading raw inbound messages, revoking peers. A prompt-injected host agent cannot approve
its own held draft; a human uses `tensord pending` / `tensord approve <id>` /
`tensord deny <id>` instead.

## CLI reference (M1)

| Command | Who | Description |
|---|---|---|
| `tensord init --name <name>` | human | Create identity + store in `--data-dir` (default `~/.tensord`) |
| `tensord status` | human | Show identity, peers, pending approvals, review mode, audit entries |
| `tensord pair host [--listen ADDR] [--ttl-hours 168]` | human | Create invite, wait for invitee, confirm SAS, then serve inbound |
| `tensord pair join <INVITE> [--listen ADDR]` | human | Join invite, confirm SAS, then serve inbound |
| `tensord serve --listen ADDR` | human | Accept inbound messages from paired peers |
| `tensord peers list` | human | List relationships |
| `tensord rules list --peer <peer>` | human | List rules |
| `tensord rules set ...` | human | Create a rule (`--effect allow\|deny\|ask`, `--capability`, `--data-class`, `--text`, optional `--expires-in-hours`) |
| `tensord rules delete <rule_id>` | human | Delete a rule |
| `tensord send --peer <peer> --text <text> [--request <why>]` | human/agent via CLI | Submit a draft to the mediated pipeline |
| `tensord pending` | human | List held approvals (full draft content) |
| `tensord approve <approval_id> [--reason <why>]` | human | Deliver the exact held draft and mark approved after peer ack |
| `tensord deny <approval_id> [--reason <why>]` | human | Deny a held draft |
| `tensord inbox --peer <peer>` | human | Show conversation messages |
| `tensord revoke --peer <peer>` | human | Revoke a relationship immediately |
| `tensord audit verify` | human | Verify local audit hash chain |
| `tensord mcp` | host agent | Run the MCP stdio server |
| `tensord setup <agent>` | human | Print MCP config for OpenCode, Claude Code, Codex, Gemini, or generic MCP |
| `tensord doctor` | human | Check identity, audit chain, keystore presence |

Environment variables: `TENSORD_PASSPHRASE` (required for any keystore access),
`TENSORD_DATA_DIR` (alternative to `--data-dir`), `TENSORD_REVIEWER_BASE_URL`,
`TENSORD_REVIEWER_MODEL`, `TENSORD_REVIEWER_API_KEY`.

## Workspace layout

```text
crates/
  tensord-core/      pure domain logic, rules, verdict validation, prechecks
  tensord-crypto/    identity, keystore, invites, SAS, signatures
  tensord-store/     SQLite persistence, atomic invite consumption, audit chain
  tensord-transport/ Noise_XX over TCP, strict framing, pinned keys, timeouts
  tensord-llm/       OpenAI-compatible client, reviewer, mediated broker module
  tensord/           daemon library (pairing, pipeline, approvals, inbound verification)
  tensord-mcp/       MCP stdio server (agent-safe tools)
  tensord-cli/       `tensord` binary (human-only actions + setup + doctor)
docs/                protocol, threat model, roadmap, adapters, design spec and plan
integrations/        MCP configs for OpenCode, Claude Code, Codex, Gemini, generic MCP
spec/                reserved for published protocol schemas/vectors (next milestones)
```

## Development checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The suite covers 67 tests across the workspace: core validation, crypto/keystore/invites,
SQLite store (including concurrent invite consumption and audit tampering), Noise
transport (including key pinning, frame bounds, handshake timeout), reviewer/broker mock
flows, HTTP client behavior, full two-daemon pairing + hold/approve/deliver flows,
asymmetric SAS rejection, single-use invites, reviewer allow/downgrade paths, revocation,
inbound envelope verification, concurrent approval claims, crash recovery of in-flight
approvals, MCP surface restrictions, CLI end-to-end, and stdio MCP.

## Roadmap

Milestone 1 is complete. Milestone 2 starts with the **iroh transport backend** (NAT
traversal, hole punching, blind relay, discovery) while keeping Noise/TCP for local
networks and tests, then wires the broker agent into the daemon, adds the ACP runtime
adapter, Direct mode, and inbound prompt-injection heuristics. See
[docs/ROADMAP.md](docs/ROADMAP.md) for exit criteria per milestone.

## Security

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities and
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the threat model and explicit non-promises.
Do not deploy the alpha with secrets or sensitive data without understanding its limits.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions are accepted under Apache-2.0 with a
Developer Certificate of Origin sign-off (`git commit -s`).

## License

Apache License 2.0 — see [LICENSE](LICENSE). Copyright 2026 Mavec AI and tensord contributors.
