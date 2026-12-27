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
- **Hash-pinned approvals with fenced at-most-once claims**: a held draft is first claimed
  (`pending → sending`) under a random `claim_id` fencing token plus a per-approval OS
  file lock held for the whole resolution, delivered only after a human approves, and
  marked approved only after the peer acknowledges. Tampering, concurrent approvals
  (in-process or across processes), and delivery failures are handled safely: failures
  release the claim so the draft stays pending; a resolver re-checks its claim
  immediately before sending; a live claim is never preempted (even if suspended past
  its lease), and claims abandoned by a crashed process are recovered to pending when a
  daemon opens the store. A stale resolver cannot finish or release a newer claim.
  Retries reuse a deterministic message id so receivers deduplicate lost-ack retries.
- **One live relationship per peer**: pairing again with the same peer revokes the older
  link (`relationship_superseded`); `revoke` cuts every live relationship with that peer.
- **Agent-safe MCP surface**: the MCP server exposes only status/list/read/send-draft/
  pending/audit-verify tools. Approving drafts, changing rules, reading raw inbound
  messages (`inbox`/`serve`), and revoking peers are CLI actions that require an
  **interactive terminal confirmation** (`Type 'yes'`) and are not available over MCP.
  That TTY check is an accidental/automation guard, **not proof that a human is
  present**: any PTY satisfies it, and a same-user shell agent can read the keychain or
  the MCP child's environment and access the data directory. The real boundary is the
  MCP tool surface plus OS-level isolation: scope the passphrase to the `tensord mcp`
  child (e.g. [`integrations/tensord-mcp-wrapper.sh`](integrations/tensord-mcp-wrapper.sh))
  and, for strong isolation, run the host agent under a separate OS account/sandbox that
  cannot read `~/.tensord` or your secrets (see `docs/THREAT_MODEL.md`).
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

# 2. Pair with Bob (run `pair host` on Alice's machine and `pair join` on Bob's).
#    Pairing commands need an interactive terminal for the SAS confirmation.
#    Alice:
tensord pair host --listen 127.0.0.1:7777
#    -> prints: tensord://pair#tsd1.... and the advertised address
#    Bob:
tensord pair join 'tensord://pair#tsd1....' --listen 127.0.0.1:7778
#    On a LAN/VPS where you bind a wildcard, advertise a reachable address:
#    tensord pair host --listen 0.0.0.0:7777 --advertise 192.168.1.10:7777
#    (wildcard binds without --advertise are rejected)

# Both sides print the same SAS (e.g. `123 456 · maple · harbor`). Type `yes` on both;
# each side has up to 5 minutes to confirm. The host only activates after the invitee
# sends a final acknowledgement, so an expired invitee prompt cannot leave one side
# paired alone. After pairing each side keeps listening for inbound messages on its
# --listen address.

# 3. Propose a draft (in another terminal, with the same TENSORD_PASSPHRASE)
tensord send --peer td_<bob_agent_id> --text "Which evenings work next week?" \
  --request "Coordinate dinner with Bob"
# -> {"status":"held","approval_id":"appr_...","reason":"No reviewer configured; strict mode requires human approval."}

# 4. A human approves it in an interactive terminal; the peer must be reachable
tensord pending
tensord approve appr_... --reason "approved by Alice"   # prompts: Type 'yes' to confirm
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
and/or `link` when present). Exception: the reviewer may allow a plain-text draft whose
data classes are only `message` via `says_nothing_about_user: true` (no links, no files,
no redactions). Reviewer errors, malformed JSON, missing/invalid citations, proposed
redactions, or rules that expired during the review all fail closed to a human hold. The
clock is re-sampled after the blocking reviewer call before validating the verdict.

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

Recommended for any host agent: point the MCP config at
[`integrations/tensord-mcp-wrapper.sh`](integrations/tensord-mcp-wrapper.sh) (or another
wrapper) that provides `TENSORD_PASSPHRASE` only to the `tensord mcp` child, reading it
from your OS keychain or the MCP config's own `env` block. That keeps the passphrase out
of the agent's inherited shell environment and makes the CLI's interactive-terminal gate
effective against accidental/automated invocation. It is **not** a hard boundary against
a same-user shell agent: such an agent may still be able to query the same keychain,
read the MCP child's environment, allocate a PTY, or read `~/.tensord`. For strong
separation run the agent under a different OS account or sandbox (see
`docs/THREAT_MODEL.md`).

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
| `tensord pair host [--listen ADDR] [--advertise ADDR] [--ttl-hours 168]` | human (TTY) | Create invite, wait for invitee, confirm SAS, then serve inbound; `--advertise` is required for wildcard binds |
| `tensord pair join <INVITE> [--listen ADDR] [--advertise ADDR]` | human (TTY) | Join invite, confirm SAS, then serve inbound |
| `tensord serve --listen ADDR` | human (TTY) | Accept inbound messages from paired peers |
| `tensord peers list` | human | List relationships |
| `tensord rules list --peer <peer>` | human | List rules |
| `tensord rules set ...` | human (TTY) | Create a rule (`--effect allow\|deny\|ask`, `--capability`, `--data-class`, `--text`, optional `--expires-in-hours > 0`) |
| `tensord rules delete <rule_id>` | human (TTY) | Delete a rule |
| `tensord send --peer <peer> --text <text> [--request <why>]` | human/agent via CLI | Submit a draft to the mediated pipeline |
| `tensord pending` | human/agent (via MCP `tensord_pending`) | List held approvals (held outbound drafts, same scope as MCP) |
| `tensord approve <approval_id> [--reason <why>]` | human (TTY) | Deliver the exact held draft and mark approved after peer ack |
| `tensord deny <approval_id> [--reason <why>]` | human (TTY) | Deny a held draft |
| `tensord inbox --peer <peer>` | human (TTY) | Show conversation messages |
| `tensord revoke --peer <peer>` | human (TTY) | Revoke every live relationship with that peer immediately |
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

The suite covers 80 tests across the workspace: core validation (including
`validate_verdict` blocking empty/vacuous says-nothing contexts), crypto/keystore/invites,
SQLite store (concurrent invite consumption, concurrent approval claims, claim-token
fencing, v1→v2 in-place migration, transactional relationship supersede/revoke, audit
tampering), Noise transport (key pinning, frame bounds, handshake timeout),
reviewer/broker mock flows, HTTP client behavior, full two-daemon pairing +
hold/approve/deliver flows, slow human SAS confirmation, stray pairing connections,
wrong-secret invitees not aborting/burning the pairing, host final-ack requirement,
invite-expiry wait termination, asymmetric SAS rejection, single-use invites, reviewer
allow/downgrade paths, rules expiring during delayed review, revocation,
one-live-relationship supersession, inbound envelope verification, cross-process approval
claim safety (OS lock + fencing token + lease fallback), deterministic retry message ids,
wildcard-bind/advertise validation (IPv4-mapped IPv6, malformed advertise forms), MCP
surface restrictions, CLI end-to-end (including TTY-gated sensitive commands), and
stdio MCP.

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
