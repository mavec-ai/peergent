# tensord — Design Document

- **Status:** M1 implemented (2026-12-27); M2+ planned
- **Project:** tensord (independent open-source project, Apache-2.0)
- **Org:** `mavec-ai`
- **Tagline:** *Connect your AI. Get things done together.*
- **Category line:** *The collaboration network for personal AI.*
- **Trust line:** *You choose who connects — and what gets shared.*
- **Developer line:** *The open trust daemon for personal AI agents.*

> This document is the binding authority for the project. Where the
> implementation plan or earlier discussion differs from this file, this file
> wins. Sections marked **As-built (M1)** describe what actually shipped in
> Milestone 1; sections marked **Planned** are explicitly deferred and must not
> be presented as existing.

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

### What M1 success looks like (delivered)

1. Two daemons pair over an authenticated Noise_XX channel with a single-use signed
   invite, a one-time secret hash, and a **mutual** SAS confirmation protocol.
2. A mediated draft pipeline: deterministic precheck → optional reviewer (strict JSON,
   citations validated deterministically) → allow/deny/ask; with **no reviewer every
   non-blocked draft is held** (Strict mode).
3. Held approvals are hash-pinned; resolution re-verifies the hash and relationship state,
   delivers the exact stored draft, and only marks the approval approved after the peer
   acknowledges.
4. Inbound envelopes are verified against the pinned peer keys, relationship state,
   generation, recipient, expiry, and Ed25519 signature; duplicates are deduped.
5. An **agent-safe MCP stdio server** (host agents cannot approve drafts, mutate rules, or
   read raw peer messages) plus a **human CLI** that can (pair, approve/deny, rules,
   inbox, revoke, audit verify, setup snippets, mcp).
6. Tests, `cargo clippy --all-targets -- -D warnings`, and `cargo fmt --check` are clean.

### Non-goals for M1

- No iroh/NAT traversal/relay yet (see §7; M2 first task).
- No group chat primitive (groups later via orchestrated 1:1 threads + Shared Spaces).
- No hosted control plane, cloud VMs, mobile app, web UI, plugins/hooks, Spaces, email
  connector, payments, A2A bridge, Poppy client, ACP runtime, or classifier model.
- No custom LLM model and no training on user data.
- No claim of solving prompt injection; the design bounds impact and fails closed.

### Anti-goals

- Silent data sharing, auto-sending private data without rules/consent, mandatory central
  accounts or social-graph upload, proprietary protocol, vendor lock-in, telemetry by
  default.

## 2. Product decisions

| Decision | Choice |
|---|---|
| Name | **tensord** (project + binary; pronounced "TEN-sord") |
| Primary scope | **1:1 relationships** |
| First harnesses | OpenCode, Claude Code, Codex CLI, Gemini CLI, generic MCP (via MCP server + setup snippets) |
| Conversation runtime | Built-in broker agent module (standalone in M1, daemon wiring planned M2); ACP runtime planned |
| Modes | Direct (teammate; planned) and **Mediated** (implemented for outbound drafts) |
| Security default | Mediated = **Strict when no reviewer configured (always hold)**; Balanced via configured reviewer |
| Transport (M1) | Noise_XX (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) over TCP; direct dial with pinned static keys; no relay/NAT traversal yet |
| Transport (M2) | Add iroh QUIC transport backend (hole punching + blind relay + discovery) while keeping Noise/TCP for LAN/local/tests; multi-endpoint invites |
| Crypto (M1) | Ed25519 + X25519 + ChaCha20-Poly1305/AES-GCM (Noise) + Argon2id keystore; hybrid PQ planned after review |
| Stack | Rust workspace; CLI (`tensord`), MCP stdio server; TypeScript integrations live in `integrations/` as MCP configs |
| License | Apache-2.0 |

### Positioning

Muse Network's copy blends social grammar (*Connect Your Muses*, *meet their Muse*,
*friends, family, colleagues*, *together*) with a productivity promise (*Get More Done
Together*). `tensord` positions as a **collaboration network** for work and life.

- Hero: **Connect your AI. Get things done together.**
- Descriptor: **The collaboration network for personal AI.**
- Subline: *tensord connects your AI with the AIs of colleagues, friends and family — so
  plans, projects and follow-ups get done together, under rules you control.*
- CTA: **Connect your AI**

## 3. Architecture (as-built M1)

```
Host agents (OpenCode / Claude Code / Codex / Gemini / any MCP client)
        │  MCP stdio (agent-safe tools)          Human CLI (`tensord`)
        ▼                                                ▼
 ┌─────────────────────────── tensord daemon (crate `tensord`) ──────────────────────┐
 │ Daemon: identity · keystore · SQLite store · policy/verdict validation · approvals │
 │         inbound envelope verification · audit hash chain · pairing state machine   │
 └───────────────┬───────────────────────────────────────────┬────────────────────────┘
                 │ tensord-llm (reviewer client, broker module)│ tensord-transport (Noise_XX/TCP)
                 ▼                                            ▼
        OpenAI-compatible endpoint                 Peer daemon (same stack)
        (optional reviewer; absent => Strict)      direct TCP; iroh planned for M2
```

### Crates

- **tensord-core** — pure domain logic, no I/O: capabilities, trust presets, relationship
  state machine, message envelope (strict JSON, signed bytes pinned by test), rules,
  reviewer verdict parsing/validation (rule citations, `says_nothing_about_user`,
  redactions → ask), draft hash (canonical, binds capability + data classes + parts),
  deterministic precheck (secrets, links, size, file parts), rate guard.
- **tensord-crypto** — identity (Ed25519 signing + X25519 Noise static key, `agent_id =
  td_ + base32(sha256(ed25519_pub || x25519_pub))[..26]`), encrypted keystore (Argon2id
  19 MiB t=2 p=1 + XChaCha20-Poly1305, header bound as AAD, parameter caps), signed
  single-use invites (`tsd1.<payload>.<secret>`), SAS derivation (6 digits + 2 words).
- **tensord-store** — SQLite (WAL, foreign keys, 5 s busy timeout): identity, relationships
  with pinned peer keys, invites (atomic conditional consume), messages (dedupe by id),
  rules, approvals (single-resolution transaction), append-only hash-chained audit log.
- **tensord-transport** — `Noise_XX_25519_ChaChaPoly_BLAKE2s` over TCP. Initiator verifies
  the responder static key **before** sending handshake message 3. Application frames:
  4-byte BE plaintext length + Noise ciphertext; plaintext cap **65,519 bytes**. Handshake
  and accept timeouts. Pinned key mismatch aborts.
- **tensord-llm** — `ChatModel` trait + `OpenAiCompatClient` (ureq, https-only except
  loopback, explicit timeouts, non-2xx errors), `Reviewer` (verdict-only, strict schema,
  untrusted contents labelled), `BrokerAgent` (tool loop with `calendar_freebusy` stub
  provider, hard step budget, JSON actions; standalone in M1 — daemon wiring planned).
- **tensord (lib)** — `Daemon`: init/open (keystore 0600, dir 0700, atomic write),
  pairing host/join, mediated `submit_draft`, `resolve_approval`, `accept_inbound`,
  rules, revoke, audit verify. Error type `DaemonError`.
- **tensord-mcp** — MCP stdio JSON-RPC server with agent-safe tools only.
- **tensord-cli** — binary `tensord`: init/status/pair/serve/peers/rules/send/inbox/
  pending/approve/deny/revoke/audit/mcp/setup/doctor.

### Key invariants (M1)

1. No relay holds plaintext or keys (M1 has no relay at all; M2 iroh relay is blind).
2. State, keys, and audit live locally; the daemon is the policy enforcement point.
3. Capability is fixed to `chat.send` and data classes are derived by the daemon
   (`message`, plus `file` if a file part exists, plus `link` if any URL is present);
   callers cannot relabel a draft.
4. With no reviewer configured, every draft that passes precheck is held (fail closed).
5. Reviewer output never directly sends: citations are validated deterministically;
   `allow` requires a cited, unexpired `allow` rule covering capability and all data
   classes; `says_nothing_about_user` is accepted only for all-text drafts with no
   redactions; any non-empty `redactions` downgrades to ask (v0.1 never auto-sends edits).
6. Held drafts are hash-pinned; resolution first claims the approval atomically
   (`pending → sending → approved|denied`), re-verifies the hash and active relationship,
   delivers the exact stored parts, and flips to approved only after peer ack. Claims are
   released on failure; leftover claims recover to pending when the daemon opens the store.
7. Inbound envelopes must pass pinned-key, relationship-active, generation, sender,
   recipient, expiry/structure, and Ed25519 signature checks before storage.
8. The host agent (MCP) cannot approve drafts, change rules, or read raw inbound
   messages; those are human CLI actions.
9. Invites are single-use (atomic conditional update), expire, and are only persisted as
   a secret hash. Pairing becomes active only after both sides sign confirmations after
   both humans accept the SAS.
10. Audit log is append-only and hash-chained; verification detects tampering.

## 4. Protocol (v1, as-built M1)

### Pairing

Invite code: `tsd1.<base64url(payload_json)>.<base64url(32-byte secret)>`, optionally
prefixed `tensord://pair#`. Payload fields: `v, rel_id, inviter, listen_addr,
expires_at_ms, nonce, space_only, sig`. `sig` is Ed25519 over the payload without `sig`.
Host stores only `sha256(secret)` (and expiry); expiration is enforced by the host and
joiner. The invite advertises the host's single TCP endpoint in M1.

Handshake messages (inside Noise_XX, each JSON `WireMessage` with a `type` tag):

1. `invite_open { secret_b64, identity, listen_addr, transcript_sig }` — invitee signs
   `tensord/pair/open/v1\0 || hex(handshake_hash) || "\n" || sha256_hex(secret)`.
2. Host verifies: secret hash matches stored invite; not expired; invite atomically
   consumed; identity validates (`agent_id` matches keys); `identity.x25519_pub ==
   noise remote_static`; `listen_addr` matches identity and is non-empty; transcript
   signature valid; not self-pairing. On failure host sends `pairing_reject` (generic
   "invite unavailable or expired" for secret/expiry/consumption) and returns an error.
3. Host sends `invite_accepted { rel_id }` (invalid attempts do not reveal existence).
4. Invitee derives SAS from the Noise handshake hash; calls its human confirmation
   callback. Reject → `pairing_reject`. Confirm → signs `tensord/pair/confirm/v1\0 ||
   hex(handshake_hash) || "\n" || rel_id` and sends `pairing_confirm { rel_id,
   handshake_hash_b64, signature }`.
5. Host verifies the invitee confirmation signature, then calls its own human SAS
   confirmation callback. Reject → `pairing_reject` (invite stays consumed/burned).
   Confirm → host sends its own signed `pairing_confirm`.
6. Invitee verifies the host confirmation signature. Only then do both sides persist the
   relationship as `active` (generation 1, preset `restricted`, pinned Ed25519 + X25519
   keys and listen address) and audit `pairing_completed`.

Asymmetric rejection therefore leaves nothing paired on either side. Failure/abort after
invite consumption burns the invite (single-use by design).

### Message envelope

```
{ "v":1, "id":"<uuid>", "rel":"<rel_id>", "generation":1, "conv":"<rel_id>",
  "from":"td_...", "to":"td_...", "ts_ms":1767...,
  "kind":"message|ack|receipt|control",
  "parts":[{"type":"text","text":"..."}],
  "in_reply_to":null, "expires_at_ms":null,
  "sig":"<base64url Ed25519 over signing_bytes>" }
```

`signing_bytes()` is `serde_json::to_vec` of the same struct with `sig = ""`; field order
is fixed by the struct declaration and pinned by a test vector. Inbound JSON uses
`deny_unknown_fields` for the envelope and parts. `conv` equals the relationship id in M1.
Limits: 1..=32 parts, total text ≤ 32,000 chars, ≤ 10 file parts, file ≤ 10 MiB, mime/name
non-empty, sha256 64 hex chars. Envelopes with `expires_at_ms <= now` are rejected.

Inbound `accept_inbound`: reads `envelope`, looks up `rel`, verifies (relationship exists,
rel matches, to == local agent, from == pinned peer, state active, generation matches,
channel static key == pinned peer X25519, envelope valid at now, Ed25519 signature),
inserts with `INSERT OR IGNORE` (duplicate id → not stored again), replies
`ack { message_id, duplicate }`, audits `message_received`/`message_duplicate`. Failures
reply `error` and audit `inbound_rejected`.

### Rules

```
{ "id":"rule_...", "relationship_id":"...", "effect":"allow|deny|ask",
  "capabilities":["chat.send"], "data_classes":["message"],
  "constraints": { "time_window_start_ms": null, "time_window_end_ms": null },
  "text":"...", "source_quote_hash":null, "created_at_ms":..., "expires_at_ms":null }
```

`Rule::covers(capability, data_classes, now_ms)` requires: not expired, inside the
optional time window (`start <= now < end`), capability listed, and **every** requested
data class listed (an empty data-class list only covers drafts with no data classes).
Rules are per relationship. No message-count or task-scoped constraints in M1.

### Draft, verdict, approval

- `Draft { parts, capability, data_classes }`; daemon sets `capability = chat.send` and
  derives data classes (`message`, `file`, `link`).
- `draft_hash = "sha256:" + hex(sha256(canonical_json({v:1, relationship_id, capability,
  data_classes sorted+deduped, parts})))`.
- Reviewer output is strict JSON with exactly: `decision`, `cited_rule_ids`,
  `says_nothing_about_user`, `reason`, `redactions`. Unknown fields/decisions rejected.
  The reviewer prompt labels peer message/draft as untrusted, forbids invented rule ids,
  and forbids rewriting in v0.1.
- `validate_verdict`: deny/ask pass through; allow with `says_nothing_about_user` accepted
  only if all parts are text and `redactions` is empty; otherwise allow requires at least
  one cited rule that exists, has effect allow, and covers capability + data classes;
  non-empty `redactions` or no valid citation downgrades to ask.
- Pipeline: precheck → (no reviewer → hold with trigger `no_reviewer`) → reviewer call in
  `spawn_blocking` (model error/malformed verdict → hold `reviewer_error`) → re-read
  relationship (still active) and fresh rules → validate verdict → allow: deliver and
  store outbound message (peer ack required; delivery failure returns error and audits
  `draft_delivery_failed`); deny: audit + `Denied`; ask/downgraded: hold approval.
- `Approval { id, relationship_id, peer_agent_id, draft_hash, draft, trigger, status:
  pending|sending|approved|denied, reason, created_at_ms, resolved_at_ms }`. Integrity
  check recomputes the hash. `resolve_approval` (human CLI only): missing/non-pending
  checks + hash check; the resolver atomically claims the approval (`pending → sending`)
  so concurrent resolutions cannot double-send; deny finishes as `denied`; approve
  requires an active relationship, re-checks integrity, builds and signs the envelope
  from stored parts, delivers, requires ack, then finishes as `approved` and records the
  outbound message. Any failure after claiming releases the claim back to `pending`
  (retryable); `Daemon::open` resets leftover `sending` approvals to `pending` (audit
  `approvals_recovered`).

### Wire messages

`WireMessage` (internally tagged `type`): `invite_open`, `invite_accepted`,
`pairing_confirm`, `pairing_reject`, `envelope`, `ack`, `error`. Reads/writes after
handshake use a 15 s timeout; pairing accept timeout is 120 s.

## 5. Security and privacy (as-built)

Threat model summary:

- **Malicious/compromised peer**: content is untrusted; precheck, reviewer, rule
  citations, fail-closed holds, strict envelope verification. Broker agent is standalone
  in M1 (wiring in M2) and has no shell/network tools.
- **Prompt injection via content**: deterministic secret filter (common API keys, PEM
  headers, JWTs, Slack tokens), reviewer strict schema, citations checked by code,
  redactions/ambiguous output → hold. No auto-send without a configured reviewer and a
  valid allow rule.
- **Network attacker**: Noise_XX (mutual auth, forward secrecy), pinned static keys
  checked before handshake message 3, Ed25519 signed envelopes, replay dedupe. No relay
  in M1. No iroh/NAT traversal yet (M2).
- **Local attacker**: keystore encrypted at rest (Argon2id + XChaCha20-Poly1305; KDF header
  authenticated as AAD; KDF params bounds checked), dir 0700 / keystore 0600, atomic
  rename; `Identity` Debug redacts secrets; passphrases never logged.
- **Revocation**: `revoke` transitions to `revoked`, persisted; pending approvals for that
  relationship refuse delivery; inbound envelopes rejected; outbound drafts rejected.
- **Reviewer errors**: deterministic citation checks; fail closed to hold; audit; public
  red-team evals are planned.
- **Host agent overreach**: MCP exposes only `tensord_status`, `tensord_list_peers`,
  `tensord_list_rules`, `tensord_send_draft`, `tensord_pending`, `tensord_audit_verify`.
  Approve/deny, rule mutation, raw inbox, revoke are CLI-only.

Privacy defaults: local-first; no telemetry; no training; data stays in local SQLite;
only reviewer prompt content (draft, rules, request) is sent to the configured reviewer
endpoint; loopback HTTP reviewers are allowed, non-loopback endpoints require HTTPS.

Explicit non-promises: reviewer can be wrong; prompt injection is not solved; metadata is
visible to network observers; no PQ hybrid handshake yet; no iroh relay privacy claims
yet; broker agent is not yet wired into the daemon.

## 6. Adapters (M1 status)

- Host agents connect through the **MCP stdio server** (`tensord mcp`); setup snippets for
  OpenCode, Claude Code, Codex CLI, Gemini CLI and generic MCP are printed by
  `tensord setup <agent>` and checked into `integrations/`.
- No native plugins/hooks/web UI in M1; the MCP surface lets any of the four harnesses
  call tensord tools today. Push notifications/wake, plugin hooks, and UI are M3 items.
- Runtime: broker agent module is implemented and tested with mocks; wiring it into the
  daemon (auto-draft on inbound messages, consent-aware free/busy) is M2.
- Golden rule: in Mediated mode raw peer messages never enter the host agent's context;
  the MCP server does not expose them.

## 7. Roadmap and discipline gates

Milestones are executed in order; no milestone starts until the previous one's exit
criteria are met and committed. See `docs/ROADMAP.md` for the detailed checklist.

- **M1 — Core + safety foundation (delivered):** workspace, core, crypto, store,
  Noise/TCP transport, reviewer/broker modules, daemon pairing + mediated pipeline +
  approvals + inbound verification, MCP server, CLI, tests, docs, Apache-2.0.
- **M2 — Reachability + mediated runtime:** (1) **iroh transport backend** with
  multi-endpoint invites while keeping Noise/TCP for local/LAN/tests; (2) wire broker
  agent into daemon (inbound → broker draft → pipeline) and a consent-aware free/busy
  connector interface; (3) ACP runtime adapter behind optional config; (4) `Direct`
  mode for teammates; (5) inbound prompt-injection heuristics.
- **M3 — Adapters & UX:** OpenCode plugin, Claude Code plugin/hooks, Codex hooks, Gemini
  extension; local web UI (connections, transcript, approvals, rules); push/wake.
- **M4 — Reviewer/classifier/PQ/hardening:** reviewer improvements, classifier model,
  hybrid PQ Noise handshake, sandboxed runtime (bwrap/Landlock/seccomp), external review,
  public red-team eval report.
- **M5 — Spaces + connectors + v0.1 release:** shared docs/boards (view/use/edit, P2P),
  calendar connector (CalDAV/ICS then Google), packaging, launch.
- **M6 — Ecosystem → v1.0:** OpenClaw/Cursor/Copilot/Hermes/Pi adapters, A2A bridge,
  Poppy client, Postbox/Concierge (blind offline store-and-forward + tickets), group
  orchestration, true group E2EE (MLS), external security audit, spec 1.0.

Current repository state: **v0.1.0-alpha.1 / Milestone 1**. Not the full v0.1 release.
