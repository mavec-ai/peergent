# tensord — Design Document

- **Status:** Approved direction (2026-12-27), implementation in progress
- **Project:** tensord (independent open-source project, Apache-2.0)
- **Org:** `mavec-ai`
- **Tagline:** *Connect your AI. Get things done together.*
- **Category line:** *The collaboration network for personal AI.*
- **Trust line:** *You choose who connects — and what gets shared.*
- **Developer line:** *The open trust daemon for personal AI agents.*

## 1. Intent and why

Personal AI agents (OpenCode, Claude Code, Codex, Gemini CLI, OpenClaw, …) are isolated.
When people want to get something done together — a dinner, a trip, a project follow-up —
the humans still act as the message bus, copy-pasting context between assistants and
revealing more than necessary.

Meta's Muse Network (2026-12-21) demonstrated the right architectural ideas but is closed,
locked to Meta accounts and its social graph, tied to Muse's cloud VMs, and only connects
Muse agents. No mature open-source project offers a Muse-style personal agent network that
(a) works with existing harnesses, (b) enforces explicit per-relationship sharing rules,
and (c) keeps the human in control with defense in depth against prompt injection.

`tensord` fills that gap: an open, local-first **trust daemon** and protocol that lets
personal agents collaborate on behalf of people who trust each other — for work and life.

### What success looks like (v0.1)

1. Two people can pair their agents with an invite + SAS confirmation in under two minutes.
2. Four harnesses (OpenCode, Claude Code, Codex CLI, Gemini CLI) plus any MCP client can
   drive tensord and see approval requests.
3. A mediated conversation works end to end: peer message → isolated broker agent drafts a
   reply → deterministic checks → reviewer (if configured) → rule-cited verdict → human
   approval when needed → encrypted delivery.
4. It is impossible for a conversation agent to send a message without passing the daemon's
   policy/approval gate; every outbound message is bound to the reviewed draft hash.
5. `cargo test`, `cargo clippy --all-targets -- -D warnings`, and `cargo fmt --check` are clean.

### Non-goals for v0.1

- No group chat primitive (groups later via orchestrated 1:1 threads + Shared Spaces).
- No hosted control plane, no cloud VMs, no mobile app.
- No mini-app Spaces, emails connector, payments, A2A bridge, or Poppy client yet.
- No custom LLM model and no training on user data.
- No claim of solving prompt injection; the design bounds impact and fails closed.

### Anti-goals

- Silent data sharing, auto-sending private data without rules/consent, mandatory central
  accounts or social-graph upload, proprietary protocol, vendor lock-in, telemetry by default.

## 2. Product decisions

| Decision | Choice |
|---|---|
| Name | **tensord** (daemon + project; pronounced "TEN-sord") |
| Primary scope | **1:1 relationships** |
| First harnesses | OpenCode, Claude Code, Codex CLI, Gemini CLI, generic MCP |
| Conversation runtime | **Built-in broker agent** (LLM loop, no shell/credentials); ACP runtime optional |
| Modes | **Direct** (teammate, host agent reads peer messages) and **Mediated** (default for personal) |
| Security default | Mediated = **Balanced**; **Strict** automatically when no reviewer is configured |
| Transport | Direct P2P E2EE; blind relay/Postbox optional; no relay holds plaintext or keys |
| Crypto | Ed25519 + X25519 + ChaCha20Poly1305 + Argon2id (MVP); hybrid PQ upgrade after review |
| Stack | Rust daemon/CLI/MCP; TypeScript integrations; vanilla JS local UI (later) |
| License | Apache-2.0 |

### Positioning

Muse Network's copy blends social grammar (*Connect Your Muses*, *meet their Muse*,
*friends, family, colleagues*, *together*) with a productivity promise (*Get More Done
Together*). `tensord` positions as a **collaboration network** for work and life: relational
enough to feel like a network, concrete enough to sell.

- Hero: **Connect your AI. Get things done together.**
- Subline: *tensord connects your AI with the AIs of colleagues, friends and family — so
  plans, projects and follow-ups get done together, under rules you control.*
- CTA: **Connect your AI**

### Modes

| | Direct (Teammate) | Mediated (Personal) |
|---|---|---|
| Who reads peer messages | Host agent (plugin/hook) | Dedicated broker agent |
| Isolation | Low–medium | High: own workspace, memory, no credentials |
| Policy | Optional rules/holds | Rules + deterministic checks + reviewer + approval |
| Use | Coding teammates, self-peers, low risk | Family/friends/colleagues, private data |

## 3. Architecture

```
Host agents / UI / CLI
 OpenCode plugin   Claude Code plugin   Codex hooks   Gemini ext   MCP clients
       │                │                  │             │            │
       └────────────────┴──── local API (MCP stdio, CLI; HTTP later) ─┘
                                  │
                     ┌────────────▼─────────────┐
                     │         tensord          │
                     │ identity · store         │
                     │ transport (Noise/TCP)    │
                     │ policy · deterministic   │
                     │ reviewer · approvals     │
                     │ broker agent · outbox    │
                     │ audit (hash chain)       │
                     └────┬──────────────┬──────┘
                          │              │
          P2P E2EE channel │              │ sandboxed runtime (later, ACP)
                          ▼              └─ bwrap/Landlock/seccomp → harness
                tensord milik peer
```

### Components

- **tensord-core** — domain types, capabilities, rules, message envelope, draft/approval
  hashing, deterministic filters (secrets, links, size), verdict validation (rule
  citations, rewrite constraints), loop guard. No I/O.
- **tensord-crypto** — identity (Ed25519 signing + X25519 Noise static key), encrypted
  keystore (Argon2id + XChaCha20Poly1305), invite tokens, SAS derivation, domain-separated
  signatures.
- **tensord-store** — SQLite (WAL) persistence: identity, relationships, invites, messages,
  rules, approvals, audit hash chain.
- **tensord-transport** — Noise_XX over TCP (`snow`), length-prefixed JSON frames,
  reconnect-per-request RPC, listener/dialer. Transport abstraction keeps the door open
  for iroh QUIC.
- **tensord-llm** — OpenAI-compatible reviewer client (blocking HTTP via `ureq`), strict
  JSON verdict parsing, mockable; broker agent loop with mediated tools (mailbox, free/busy
  stub/connector, propose reply) and mock tests.
- **tensordd** (binary `tensord`) — library + CLI: init, status, invite, pair, peers, rules,
  send/ask, inbox, pending, approve/deny, mcp, setup, audit verify. Owns the outbound
  pipeline and approval gate.
- **tensord-mcp** — MCP stdio server exposing network tools to host agents.

### Outbound pipeline (Mediated)

```
draft (broker/host)
  → policy precheck (deterministic: secrets, size, attachment limits, link policy)
  → rules fast-path / reviewer model (strict schema; cites rule ids)
  → deterministic verdict validation (citations exist; allow requires valid Allow rule;
    rewrite cannot add links/files/interactive; "says nothing about you" plain-text only)
  → allow → deliver; ask/uncertain → hold in approval inbox (hash-pinned);
    deny → reject
  → resolved approval re-verifies draft hash before delivering
```

If no reviewer is configured, the daemon **fails closed to Strict**: every outbound
message is held for human approval (unless a matching explicit Allow rule covers it and
the reviewer requirement is disabled by config; default: still hold).

## 4. Protocol (v1 draft)

### Identity

- `agent_id = "td_" + base32(sha256(ed25519_pub || x25519_pub))[..26]` (lowercase).
- Ed25519 key signs envelopes and invites; X25519 key is the Noise static key.
- Public identity: `agent_id`, `display_name`, `ed25519_pub` (base64url), `x25519_pub`
  (base64url), optional `listen_addr`.

### Relationship state machine

```
pending → accepted → connecting → active → paused | revoked | expired
space_only = capabilities ⊆ {space.view, space.use, space.edit}; upgrade via connect
```

Mutations carry `expected_revision` (optimistic concurrency); revoke binds
`relationship_generation_id`, `revision`, `started_at_ms`.

### Invite

```
tensord://pair#tsd1.<base64url(json payload)>.<base64url(secret)>
```

Payload: `{ v, rel_id, inviter: PublicIdentity, listen_addr, expires_at, nonce, space_only }`,
signed by the inviter's Ed25519 key. The daemon stores only `sha256(secret)` plus metadata
(single-use, default TTL 7 days). Invitation payloads are never shown to models.

### Pairing handshake

1. Host binds a TCP listener (Noise responder). Invite includes `listen_addr` + inviter keys.
2. Invitee dials, runs Noise_XX (authenticating inviter's X25519 static key against the
   signed invite payload), sends `InviteOpen { secret, identity, signature }`.
3. Host verifies secret hash, expiry, signature, and that `agent_id` matches keys; marks
   invite consumed; derives SAS from handshake hash; responds `InviteAccepted { sas }`.
4. Both users compare the SAS (`6 digits + 2 words`) and confirm. Either side can reject;
   the relationship only becomes `active` after confirmation.
5. Peer keys and listen address are pinned in the store. Later messages arrive over fresh
   Noise_XX connections and are Ed25519-signed envelopes; signatures are verified against
   the pinned key.

### Envelope

```
{ "v":1, "id":"<uuid>", "rel":"<uuid>", "generation":1, "conv":"<uuid>",
  "from":"td_...", "to":"td_...", "ts_ms":1767...,
  "kind":"message|ack|receipt|control",
  "parts":[{"type":"text","text":"..."}],
  "in_reply_to":null, "expires_at_ms":null,
  "sig":"<base64url ed25519 over canonical JSON without sig>" }
```

Canonical signing payload: sorted-key JSON of the envelope without `sig` (serialize via
`serde_json::to_vec` of a deterministic struct order; document that field order is fixed
by the struct). Tests pin the wire bytes.

### Rules

```
{ "id":"rule_...", "relationship_id":"...", "effect":"allow|deny|ask",
  "capabilities":["chat.send","calendar.freebusy.read"],
  "data_classes":["availability"], "constraints":{"max_msgs_per_day":20},
  "text":"...", "source_quote_hash":"sha256:...", "expires_at_ms":null,
  "created_at_ms":... }
```

### Reviewer verdict

```
{ "decision":"allow|deny|ask", "cited_rule_ids":["rule_..."],
  "says_nothing_about_user":false, "reason":"...", "redactions":[] }
```

Deterministic validation in `tensord-core`:
- `cited_rule_ids` must exist, have `effect=allow`, not be expired, and cover the draft's
  capability and data classes; otherwise an `allow` is downgraded to `ask`.
- `says_nothing_about_user=true` is accepted only for plain-text drafts (no files/links).
- Rewrites cannot add links, files, or interactive elements.

### Approvals

- `Approval { id, relationship_id, draft_hash, draft, capability, data_classes, trigger,
  status: pending|approved|denied, created_at_ms, resolved_at_ms }`.
- `draft_hash = sha256(canonical_json({relationship_id, draft}))`.
- Resolution re-verifies the hash and only delivers the stored draft.

## 5. Security and privacy

Threat model summary:

- **Malicious/compromised peer**: content is untrusted; broker agent isolated; classifier /
  reviewer / rule citations; permissions never inherited from the main agent.
- **Prompt injection via content**: deterministic secret filters, tool-less broker, outbound
  reviewer, fail-closed approvals.
- **Network attacker / relay**: Noise_XX E2EE; relay (future) sees ciphertext only; pinned
  keys; signatures; replay protection by message id dedupe.
- **Local attacker**: keystore encrypted at rest (Argon2id + XChaCha20Poly1305); key file
  mode 0600; credentials never sent to model.
- **Revocation lag**: local block + secret removal; a peer's future handshake/message is
  rejected once revoked.
- **Reviewer errors**: deterministic citation checks; fail-closed to `ask`; Strict mode;
  audit log; public red-team evals (roadmap).

Privacy defaults: local-first; no telemetry; no training; data stays in the local store;
only message content needed for inference is sent to the user's configured LLM endpoint;
local models (Ollama/OpenAI-compatible localhost) are supported by configuration.

Explicit non-promises: reviewer can be wrong; prompt injection is not "solved"; network
metadata is visible to relays when used; PQ hybrid handshake is roadmap (after review).

## 6. Adapters

- **Host adapters** (v0.1): MCP server is the universal surface (`tensord mcp`); config
  snippets/generators for OpenCode, Claude Code, Codex, Gemini CLI.
- **Runtime** (v0.1): built-in broker agent. ACP runtime adapter is a later task.
- **Connectors** (v0.1): calendar free/busy provider interface with a local/stub provider;
  Google/CalDAV providers later.
- **Golden rule**: in Mediated mode raw peer messages never enter the main agent's context;
  host agents receive only structured holds/summaries or request transcripts explicitly.

## 7. Roadmap (from plan)

- F0 (1–2 wks): spike/spec — **delivered in this milestone docs + core scaffolding**
- F1 (3–4 wks): core node — **this implementation covers the F1 slice + safety core**
- F2 (3–4 wks): safety core + Mediated broker — **this implementation covers policy,
  verdict validation, approvals, reviewer, broker agent (mock + real client)**
- F3 (3 wks): adapters & UX — **this implementation ships MCP server + setup configs;
  plugins/UI next**
- F4 (3 wks): reviewer/classifier/PQ/hardening — **reviewer client + deterministic checks
  shipped; classifier model, PQ, sandbox next**
- F5 (3 wks): connectors, Spaces, v0.1 release — **calendar stub shipped; Spaces later**
- F6+: OpenClaw/Cursor/etc., A2A bridge, Poppy, group orchestration, audit.

The repository records this honestly: current state is **v0.1.0-alpha / Milestone 1**,
not the full v0.1 release. See `docs/ROADMAP.md`.
