# Peergent — Design Document

> **Supersession note (2026-12-30):** the inbound ML/classifier model referenced as an
> M4 deliverable in this historical design is **explicitly deferred/out of current M4
> scope** after the 2026 non-classifier defense research/decision
> (`docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md`); deterministic
> and architectural controls remain the security boundary.


- **Status:** Peergent `v0.1.0-alpha.3` (M1 + M2 Tasks 1–6 + M3 Tasks 1–5 delivered; M3 exit gate met and tagged `v0.1.0-alpha.3`): protocol v3 hybrid post-quantum cryptography, identity/trust lifecycle (root-anchored generations/dual rotation certificates, pinned peer roots, keystore v3/v1-v2 read, encrypted backups/recovery codes, authenticated device enrollment, local device revocation, schema v7; `2026-12-28-peergent-m3-identity-lifecycle-design.md`), rule & approval UX with deterministic core (bounded EN/ID NL rule previews + exact hash-pinned confirmation cards, tailored 2–3 option setup with at most one confirmed, closed-context cited approvals with full escaped cards + `Draft hash` + deny/drop, bounded standing-rule promotion, explicit Reply-watch jobs, human-visible `audit list`, schema v8; `2026-12-28-peergent-m3-rule-approval-ux-design.md`), local web human control plane (loopback axum server + embedded React UI, pairing workers/QR/SAS, approvals/rules/setup/jobs/audit/doctor, pause/resume, SSE; `2026-12-28-peergent-m3-local-web-ui-design.md`), and harness adapters/wake/onboarding (`peergent-adapters` crate, idempotent backed-up `peergent setup <agent>` for OpenCode/Claude Code/Codex/Gemini legacy/Antigravity native plugin, read-only counts-only `peergent hook`, expanded total read-only adapter diagnostics in `peergent doctor`, adapter smoke + CI; `2026-12-29-peergent-m3-adapters-wake-onboarding-design.md` rev 4.1). M4–M7 are planned/in progress.
- **Project:** Peergent (Peer + Agent; independent open-source project, Apache-2.0)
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

`peergent` fills that gap: an open, local-first **trust daemon** and protocol that lets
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

- No iroh/NAT traversal/relay in M1 (delivered in M2 Task 1; see `2026-12-27-peergent-m2-iroh-design.md`).
- No group chat primitive (groups later via orchestrated 1:1 threads + Shared Spaces).
- No hosted control plane, cloud VMs, mobile app, hosted web UI (a loopback-only local web UI
  was delivered in M3 Task 4), plugins/hooks, Spaces, email
  connector, payments, A2A bridge, Poppy client, kernel-sandboxed ACP runtime, or
  classifier model (M2 Tasks 1–6 later added iroh transport, broker wiring, an opt-in
  process-isolated ACP runtime adapter, Direct mode, deterministic inbound
  prompt-injection defenses, and Postbox blind offline store-and-forward; the optional
  local classifier and sandbox remain M4).
- No custom LLM model and no training on user data.
- No claim of solving prompt injection; the design bounds impact and fails closed.

### Anti-goals

- Silent data sharing, auto-sending private data without rules/consent, mandatory central
  accounts or social-graph upload, proprietary protocol, vendor lock-in, telemetry by
  default.

## 2. Product decisions

| Decision | Choice |
|---|---|
| Name | **Peergent** (Peer + Agent; project + binary; pronounced "PEER-jent") |
| Primary scope | **1:1 relationships** |
| First harnesses | OpenCode, Claude Code, Codex CLI, Gemini CLI, generic MCP (via MCP server + setup snippets) |
| Conversation runtime | Built-in broker agent wired into the daemon (M2 Task 2: manual `peergent ask` + opt-in auto-draft, consent-aware free/busy stub) plus optional process-isolated **ACP runtime adapter** (M2 Task 3: `peergent ask --runtime acp` for external OpenCode/Claude/Codex/Gemini harnesses, deny-all permissions); kernel sandbox planned M4 |
| Modes | **Mediated** (default: reviewer + hold/approval for outbound drafts, including broker and ACP draft proposals) and **Direct** (M2 Task 4: explicit human opt-in per relationship, lower security tier; bypasses reviewer/rule lookup and hold/approval for benign turns only; deterministic precheck, signing, E2EE, audit, revocation/pinning and `chat.send` capability remain; automatic broker auto-draft is suppressed, and M2 Task 5 flagged inbound turns hold model-origin drafts as `flagged_inbound`; MCP/agents cannot change mode) |
| Security default | Mediated = **Strict when no reviewer configured (always hold)**; Balanced via configured reviewer |
| Transport (M1) | Noise_XX (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) over TCP; direct dial with pinned static keys; no relay/NAT traversal yet |
| Transport (M2 + M3 Task 1) | **Delivered:** iroh QUIC transport backend (hole punching + blind relay + discovery) while keeping TCP for LAN/local/tests; multi-endpoint invites. Protocol **v3** replaces TCP Noise_XX with hybrid PQNoise `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256`, requires iroh TLS group `X25519MLKEM768` immediately after handshake, uses ALPN/exporter `/3`, and adds mandatory responder hybrid channel auth on both transports. No v2 fallback/downgrade. |
| Crypto (M1 → M3 Task 2) | **Delivered protocol v3 + identity lifecycle:** hybrid key exchange ML-KEM-768 + X25519 (TCP PQNoise via clatter + ML-KEM adapter; iroh TLS hybrid group) and hybrid signatures Ed25519 + ML-DSA-65 (both required, purpose-separated domains including `IdentityRotate`/`DeviceEnroll`); `prg3` invites, v3 envelope/wire/SAS/transcripts, root-anchored key generations with root+previous-gen certificates, pinned peer root keys, keystore v3 (v1/v2 read, persistent origins), zeroizing secret bundle, passphrase/24-word recovery-code encrypted backups, authenticated `dev1` TCP device enrollment, schema v7 devices/PQ/root pins, ACVP KATs/pinned vectors/OpenSSL cross-check, fuzz/perf. Dependencies `clatter`/`ml-kem`/`ml-dsa`/iroh are unaudited and documented residuals in THREAT_MODEL |
| Stack | Rust workspace; CLI (`peergent`), MCP stdio server; TypeScript integrations live in `integrations/` as MCP configs |
| License | Apache-2.0 |

### Positioning

Muse Network's copy blends social grammar (*Connect Your Muses*, *meet their Muse*,
*friends, family, colleagues*, *together*) with a productivity promise (*Get More Done
Together*). `peergent` positions as a **collaboration network** for work and life.

- Hero: **Connect your AI. Get things done together.**
- Descriptor: **The collaboration network for personal AI.**
- Subline: *Peergent connects your AI with the AIs of colleagues, friends and family — so
  plans, projects and follow-ups get done together, under rules you control.*
- CTA: **Connect your AI**

## 3. Architecture (as-built M1; M2 + M3 Task 1 extensions noted below)

```
Host agents (OpenCode / Claude Code / Codex / Gemini / any MCP client)
        │  MCP stdio (agent-safe tools)          Human CLI (`peergent`)
        ▼                                                ▼
 ┌────────────────────────── Peergent daemon (crate `peergent`) ───────────────────────┐
 │ Daemon: identity · keystore · SQLite store · policy/verdict validation · approvals │
 │         inbound envelope verification · audit hash chain · pairing state machine   │
 └───────────────┬───────────────────────────────────────────┬────────────────────────┘
                 │ peergent-llm (reviewer/broker) · peergent-acp │ peergent-transport (hybrid PQNoise/TCP + iroh QUIC)
                 ▼                                            ▼
        OpenAI-compatible endpoint(s)              Peer daemon (same stack)
        (optional reviewer/broker; absent reviewer => Strict, absent broker => no broker)
                                                   direct TCP or iroh QUIC (relay/NAT traversal)
                                                   fallback if unreachable + configured:
                                                   blind Postbox relay (`peergent-postbox`)
```

### Crates

- **peergent-core** — pure domain logic, no I/O: capabilities, trust presets, relationship
  state machine, message envelope (strict JSON, signed bytes pinned by test), rules,
  reviewer verdict parsing/validation (rule citations, `says_nothing_about_user`,
  redactions → ask), draft hash (canonical, binds capability + data classes + parts),
  deterministic precheck (secrets, links, size, file parts), rate guard.
- **peergent-crypto** — v3 identity (Ed25519 + X25519 + ML-DSA-65 + ML-KEM-768; same
  `agent_id = prg_ + base32(sha256(root_ed25519_pub || root_x25519_pub))[..26]`),
  root-anchored generations (`Identity::rotate`; root-signed `rotation_cert` +
  previous-generation `previous_cert`; generation-aware `PublicIdentity` with strict
  validation/pinned rotation verification/fingerprint), hybrid signatures with
  purpose/algorithm domain separation (`Invite`, `PairOpen`, `PairConfirm`, `Envelope`,
  `ChannelAuth`, `IdentityRotate`, `DeviceEnroll`), tri-state pin classifier, keystore v3
  + v1/v2 read (Argon2id 19 MiB t=2 p=1 + XChaCha20-Poly1305, header AAD, caps,
  `pq_key_origin`/`root_pq_origin`), zeroizing `SecretBundleV1`, `peergent-backup` v1
  passphrase/recovery-code encryption with pre-KDF header bounds and 138-bit 24-word
  checksummed codes, hybrid-signed single-use `prg3` invites (max 32 KiB), `dev1`
  enrollment codes/transcripts (32 KiB cap), SAS v3, channel-auth helpers, and Postbox
  primitives (M2 Task 6, sealing still classical).
- **peergent-postbox** — blind store-and-forward protocol crate (M2 Task 6): strict
  framed-JSON Deposit/Fetch/Ack wire protocol over TCP, constants/canonical validation,
  high-level seal/open/routing-window helpers, `PostboxApi` trait + `TcpPostboxClient`
  (one connection per request, total 10 s deadline, pre-crypto response validation),
  in-memory `PostboxQueue` + `PostboxServer` reference relay (quotas, tombstones,
  expiry, DoS bounds, injectable clock). No keys/crypto in the relay; durable/TLS/QUIC/
  admission-controlled Concierge is M6 on the same protocol.
- **peergent-store** — SQLite (WAL, foreign keys, 5 s busy timeout; **schema v8** adds local `user_messages`, `rule_proposals`, and bounded `ongoing_jobs` with atomic setup/confirm/claim/cancellation state in M3 Task 3, after schema v7 added
  identity/relationship key generations, pinned peer root keys (v6→v7 backfill only for
  rows with both PQ pins non-empty), and local `devices` rows in M3 Task 2, after schema
  v6 added PQ pins in Task 1, schema v5 added `postbox_outbox`, schema v4 added
  `relationships.mode`, schema v3 added `peer_endpoints_json`; transactional v1–v6
  migrations preserve rows, display-only `StoredEnvelope::LegacyV1` for v1 history,
  transactional `migrate_identity_pq` audit-once, atomic
  `initialize_identity_with_devices` / `record_enrolled_device` /
  `rotate_identity_and_revoke`): identity,
  relationships with pinned peer keys and a partial unique index enforcing at most one
  live link per peer, invites (atomic conditional consume), messages (dedupe by id),
  rules, approvals (single-resolution transaction; `claimed_at_ms` lease timestamp and
  random `claim_id` fencing token; a per-approval OS advisory file lock under
  `<db>.locks/` held by `ApprovalClaim`), append-only hash-chained audit log. v1
  databases migrate in place in one immediate transaction: adds `claimed_at_ms` and
  `claim_id`, revokes older duplicate live relationships, and creates the unique index.
  Relationship supersede/revoke use single store transactions. Schema v5 adds the durable
  sender `postbox_outbox` (32/relationship, 256 total, atomic queued-message/approval
  commits, rollback, CAS transitions, expiry, reconciliation with `Paused` suspension,
  withdraw tombstones, v3 legacy/corrupt-pin outbox handling; see
  `2026-12-28-peergent-m2-postbox-design.md` and PROTOCOL §10).
- **peergent-transport** — unified `Connection`/`TransportListener` over two backends:
  **hybrid PQNoise** `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256` over TCP
  (`clatter` 2.3.0 PQNoise + seed-based RustCrypto `ml-kem` 0.3.8 adapter; 4 messages;
  prologue `peergent/transport/v3\0`; handshake frames 4-byte prefixed, cap 65,535;
  catch_unwind panic boundary; hybrid static-key pin check before msg3) and the iroh 1.7
  QUIC backend (relay fallback, hole punching, optional n0 discovery; ALPN/exporter `/3`;
  required `X25519MLKEM768` TLS group enforced immediately after handshake before
  streams/exporter; Ed25519 `EndpointId == ed25519_pub`; detailed in
  `2026-12-28-peergent-m3-crypto-v3-design.md` §8). Application frames: 4-byte BE
  plaintext length + AEAD ciphertext; plaintext cap **65,519 bytes**. Handshake/accept
  timeouts; pinned-key mismatch aborts. Mandatory channel auth (`ChannelHello`/`ChannelAuth`)
  runs above both transports before invite secrets/envelopes.
- **peergent-llm** — `ChatModel` trait + `OpenAiCompatClient` (ureq, https-only except
  loopback, explicit timeouts, non-2xx errors), `Reviewer` (verdict-only, strict schema,
  untrusted contents labelled, receives peer message + `draft_origin`), `BrokerAgent`
  (tool loop with `calendar_freebusy` tool, hard step budget, JSON actions, text-only
  proposals).
- **peergent-acp** — ACP v1 runtime adapter (M2 Task 3): harness presets/custom command,
  isolated temp workspace + `PEERGENT_*`-stripped child env, deny-all permission policy,
  bounded framing/output, PID-reuse-safe process-group supervision, typed errors.
- **Peergent (lib)** — `Daemon`: init/open (keystore 0600, dir 0700, atomic write),
  pairing host/join, mediated `submit_draft`, `resolve_approval`, `accept_inbound`,
  rules, revoke, `set_preset`, broker runtime (`ask`, opt-in auto-draft, consent-aware
  free/busy wrapper, `StubFreeBusyProvider`), ACP runtime (`ask_acp`, audits, pinned
  origin `acp_ask`), Postbox delivery fallback/outbox drain/recipient fetch (`Queued`
  outcomes, shared verification/ingest/auto-draft parity, typed `InboundVerifyError`,
  serialized drain via in-process mutex + OS lock), audit verify. Error type
  `DaemonError`.
- **peergent-mcp** — MCP stdio JSON-RPC server with agent-safe tools only.
- **peergent-cli** — binary `peergent`: init/status/pair/serve/peers/rules/send/inbox/
  pending/approve/deny/revoke/audit/postbox poll/mcp/setup/doctor; Postbox env
  `PEERGENT_POSTBOX_URL`/`PEERGENT_POSTBOX_POLL_SECS`, background serve poll task,
  status/doctor Postbox fields, queued JSON outputs.

### Key invariants (M1)

1. No relay holds plaintext or keys (M1 had no relay; the M2 Task 1 iroh relay is blind:
   it forwards QUIC/TLS ciphertext and metadata only; the optional M2 Task 6 Postbox
   relay stores opaque sealed records with rotating routing IDs/deposit IDs/expiry only
   and cannot decrypt or forge them — sender authenticity remains the inner Ed25519
   envelope signature against pinned keys, and plain TCP reference-relay metadata
   residuals are documented until M6 Concierge TLS/QUIC).
2. State, keys, and audit live locally; the daemon is the policy enforcement point.
3. Capability is fixed to `chat.send` and data classes are derived by the daemon
   (`message`, plus `file` if a file part exists, plus `link` if any URL is present);
   callers cannot relabel a draft.
4. With no reviewer configured, every Mediated draft that passes precheck is held (fail
   closed). Direct mode (M2 Task 4, explicit human opt-in per relationship) bypasses only
   reviewer/rule lookup and hold/approval for benign turns: precheck, signing, audit,
   revocation checks and the `chat.send` capability still apply; automatic `broker_auto`
   drafts are never sent in Direct mode, and flagged inbound turns hold model-originated
   drafts as `flagged_inbound` (M2 Task 5).
5. Reviewer output never directly sends: citations are validated deterministically after
   re-sampling the clock and re-reading the relationship (the re-sampled clock is also
   used for reviewer-error holds); `allow` requires a cited, unexpired `allow` rule
   covering capability and all data classes; `says_nothing_about_user` is accepted only
   for non-empty all-text drafts whose non-empty derived data classes are a subset of
   `{message}` (no links/files) with no redactions; any non-empty `redactions` downgrades
   to ask (v0.1 never auto-sends edits).
6. Held drafts are hash-pinned; resolution first claims the approval atomically with a
   random `claim_id` fencing token and a per-approval OS file lock held for the whole
   resolution (`pending → sending (claimed_at_ms, claim_id) → approved|denied`),
   re-verifies the hash and active relationship, re-checks claim ownership immediately
   before sending, delivers the exact stored parts with a deterministic message id
   (`apmsg_<sha256("peergent/approval-message/v1\0" || approval_id)[..16]>`) so lost-ack
   retries deduplicate, and flips to approved only after peer ack. `finish`/`release`
   require the matching `claim_id`; a stale resolver audits `approval_claim_lost` and
   cannot finalize or release a newer claim. When a daemon opens the store, only claims
   whose OS lock is free (owner crashed/exited) are recovered to pending
   (`approvals_recovered`); a live, even suspended, resolver is never preempted
   (in-memory stores fall back to the 120 s lease).
7. Inbound envelopes must pass relationship exists, `rel` and `conv` equal the
   relationship, pinned-key, relationship-active, generation, sender, recipient,
   expiry/structure, and Ed25519 signature checks before storage.
8. The host agent (MCP) cannot approve drafts, change rules, or read raw inbound
   messages; those are human CLI actions. Sensitive CLI actions (approve/deny, rule
   set/delete, revoke, inbox, serve) require an interactive terminal confirmation and the
   keystore passphrase; `pair` requires a TTY up front. The TTY check is an
   accidental/automation guard, not proof a human is present (any PTY satisfies it; a
   same-user shell agent can read the keychain/MCP child env and `~/.peergent`). The
   boundary is the MCP tool surface plus OS-level isolation (separate account/sandbox,
   passphrase scoped to the `peergent mcp` child via
   `integrations/peergent-mcp-wrapper.sh` or the MCP config env).
9. Invites are single-use (atomic conditional update after pre-consume verification),
   expire, and are only persisted as a secret hash. Pairing becomes active only after both
   sides sign confirmations after both humans accept the SAS, and the host persists only
   after the invitee's final `pairing_final` acknowledgement (an expired invitee prompt
   cannot leave the host active alone). Persisting a new pairing
   revokes any previous live relationship with the same peer (`relationship_superseded`);
   each peer has at most one live link and `revoke --peer` revokes every live link.
10. Audit log is append-only and hash-chained; verification detects tampering.
11. Advertised listen addresses must be reachable by peers: wildcard binds (`0.0.0.0`,
    `[::]`) are rejected unless an explicit advertised `host:port` is supplied.

## 4. Protocol (protocol v3 after M3 Task 1; M1/M2 text below is superseded where noted)

> **Protocol v3 (M3 Task 1) supersedes the transport/invite/envelope/signature details
> in this section.** As-built v3 details are in `docs/PROTOCOL.md` §1–§5 and the binding
> design in `2026-12-28-peergent-m3-crypto-v3-design.md`: hybrid PQNoise TCP
> (`Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256`), iroh ALPN `/3` + required
> `X25519MLKEM768` group, mandatory responder hybrid channel auth (`ChannelHello` →
> `ChannelAuth` Ed25519+ML-DSA-65 over channel binding) before any invite secret/envelope,
> `prg3`/payload v3 invites (hybrid Ed25519+ML-DSA-65 signature, ~12.1 KiB, max 32 KiB),
> strict `WireFrame {v:3}`, hybrid-signed pairing transcripts (`/v3`) and SAS
> (`peergent/sas/v3\0`), envelope `v=3` with hybrid `sig` (both halves required), hybrid
> inbound verification/pin tri-state, keystore v2 (v1 read/migration), schema v6 PQ pins,
> legacy fail-closed/re-pair and display-only v1 history. v2 invites/peers/envelopes are
> rejected with clear errors; no downgrade. The M1/M2 narrative immediately below is
> retained as historical design rationale; draft/verdict/approval/rule/audit/revocation
> invariants remain binding. M2 Task 1 had previously upgraded invites to v2
> (`endpoints`, `binding_b64`, `/v2` transcript domains, `pairing_complete`).

### Pairing

Invite code: `prg1.<base64url(payload_json)>.<base64url(32-byte secret)>`, optionally
prefixed `peergent://pair#`. Payload fields (v2): `v, rel_id, inviter, endpoints,
expires_at_ms, nonce, space_only, sig`. `sig` is Ed25519 over the payload without `sig`.
Host stores only `sha256(secret)` (and expiry); expiration is enforced by the host and
joiner. The invite advertises the host's reachable endpoint descriptors (TCP and/or
iroh; wildcard TCP binds require an explicit advertised reachable `host:port`).

Handshake messages (inside the transport channel — Noise_XX on TCP or iroh QUIC; each
is a JSON `WireMessage` with a `type` tag and strict unknown-field rejection):

1. Invitee validates its own `my_endpoints` and races connection attempts against every
   endpoint in `payload.endpoints` (TCP pinned X25519 / iroh pinned `EndpointId`); the
   first established, key-pinned connection wins and losing dials are aborted before any
   frame is sent. It sends
   `invite_open { secret_b64, identity, transcript_sig }`, where `identity.endpoints` is
   the invitee's own endpoint list, signing
   `peergent/pair/open/v2\0 || hex(channel_binding) || "\n" || sha256_hex(secret)`.
   `channel_binding` is the Noise handshake hash (TCP) or
   `sha256("peergent/iroh/channel-binding/v1\0" || TLS-exporter-32)` (iroh).
2. Host verifies (before consuming, so malformed/forged opens do not burn the invite):
   invite unexpired; secret decodes to 32 bytes and its SHA-256 hex matches; valid
   non-empty endpoint set (canonical `ed25519_pub`, iroh `endpoint_id == ed25519_pub`);
   `identity.validate()` passes; not self-pairing; channel authentication matches the
   identity (TCP Noise `remote_static == x25519_pub`, iroh `remote_id == ed25519_pub`);
   transcript signature valid with `identity.ed25519_pub`. **Then** the invite is
   atomically consumed (`UPDATE ... WHERE consumed_at_ms IS NULL AND expires_at_ms > now`).
   On pre-consume failure the host sends `pairing_reject` and keeps waiting for another
   invitee (unauthenticated wrong-secret opens are not audited; waiting ends at invite
   expiry). Stray/stalled connections are ignored; TCP per-connection handshake budget is
   10 s, iroh handshake+stream budget 10 s, and the first wire frame gets up to 10 s.
3. Host sends `invite_accepted { rel_id }` (invalid attempts do not reveal existence).
4. Invitee derives `SAS = derive_sas(channel_binding)`; calls its human confirmation
   callback. Reject → `pairing_reject`. Confirm → signs `peergent/pair/confirm/v2\0 ||
   hex(channel_binding) || "\n" || rel_id` and sends `pairing_confirm { rel_id,
   binding_b64, signature }`.
5. Host verifies the invitee confirmation (binding equality + signature), then calls its
   own human SAS confirmation callback. Reject → `pairing_reject` (invite stays
   consumed/burned). Confirm → host sends its own signed `pairing_confirm` and waits up
   to 15 s for `pairing_final`.
6. Invitee verifies the host confirmation, sends `pairing_final { rel_id }`, and waits up
   to 15 s for `pairing_complete`. Host persists the relationship only after receiving
   `pairing_final`, re-sampling `now_ms()`, then sends `pairing_complete { rel_id }`
   (auditing `pairing_complete_failed` if that send fails). Invitee persists only after
   receiving `pairing_complete`, re-sampling `now_ms()`, and closes the connection. Both
   sides persist as `active` (generation 1, preset `restricted`, pinned Ed25519 + X25519
   keys, `peer_endpoints`, `started_at_ms`) and audit `pairing_completed`.

Asymmetric rejection therefore leaves nothing paired on either side. Failure/abort after
invite consumption burns the invite (single-use by design). Waits for the peer's signed
`pairing_confirm` after a human is involved allow 300 s each way. The invitee reports
success only after the host persisted (`pairing_complete`); a crash or lost ack between
the host and invitee commits can still leave one side paired without the other, and
re-pairing supersedes the stale link as the recovery path.

Persisting the active relationship revokes any earlier non-revoked relationship with the
same `peer_agent_id` on that side (`relationship_superseded`); `revoke` by peer id
revokes every live relationship with that peer.

### Message envelope

```
{ "v":1, "id":"<uuid>", "rel":"<rel_id>", "generation":1, "conv":"<rel_id>",
  "from":"prg_...", "to":"prg_...", "ts_ms":1767...,
  "kind":"message|ack|receipt|control",
  "parts":[{"type":"text","text":"..."}],
  "in_reply_to":null, "expires_at_ms":null,
  "sig":"<base64url Ed25519 over signing_bytes>" }
```

`signing_bytes()` is `serde_json::to_vec` of the same struct with `sig = ""`; field order
is fixed by the struct declaration and pinned by a test vector. Inbound JSON uses
`deny_unknown_fields` for the envelope and parts. `conv` equals the relationship id in M1.
Limits: 1..=32 parts, total text ≤ 32,000 chars, ≤ 10 file parts, file ≤ 10 MiB,
name non-empty ≤ 255 chars, mime non-empty ≤ 255 printable ASCII chars (control/
non-ASCII rejected; `precheck_parts` applies the same MIME rule to drafts), sha256 64 hex
chars. Envelopes with `expires_at_ms <= now` are rejected.

Inbound `accept_inbound`: reads `envelope`, looks up `rel`, verifies (relationship exists,
rel matches, `conv == relationship id`, to == local agent, from == pinned peer, state
active, generation matches, channel static key == pinned peer X25519, envelope valid at
now, Ed25519 signature),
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
  only if parts are non-empty and all text, the draft's data classes are non-empty and a
  subset of `{message}` (no links/files), and `redactions` is empty; otherwise allow
  requires at least one cited
  rule that exists, has effect allow, and covers capability + data classes; non-empty
  `redactions` or no valid citation downgrades to ask.
- Pipeline (Mediated): precheck → (no reviewer → hold with trigger `no_reviewer`) →
  reviewer call in `spawn_blocking` (model error/malformed verdict → hold
  `reviewer_error`) → re-sample clock (`now_ms()`) → re-read relationship (still active)
  and fresh rules → validate verdict → allow: deliver and store outbound message (peer
  ack required; delivery failure returns error and audits `draft_delivery_failed`);
  deny: audit + `Denied`; ask/downgraded: hold approval. Direct mode bypasses the
  reviewer/rule lookup and approval step only: after precheck, if the relationship is
  active/direct with `chat.send` (re-read before signing), sign and deliver directly,
  audit `draft_sent` (`trigger: "direct"`, `mode: "direct"`, `origin`), and store the
  outbound message; see `2026-12-27-peergent-m2-direct-design.md`. M2 Task 5 adds
  deterministic inbound flag screening (`peergent-core::inbound`: bounded language-
  agnostic normalization/decoding over text and attachment name/MIME metadata, additive
  `InboundDetector` pipeline with deterministic baseline): flagged peer context
  suppresses auto-draft (`broker_suppressed` reason `inbound_flags`), disables broker
  calendar tools, labels reviewer/broker/ACP prompts and CLI transcript, and
  deterministically holds model-originated drafts with trigger `flagged_inbound`
  (overriding reviewer allow in Mediated and direct send in Direct); human/MCP drafts
  without peer context are unaffected; see
  `2026-12-27-peergent-m2-inbound-defense-design.md`.
- M3 Task 3 adds pure `rule_authoring` (bounded EN/ID parser, canonical text, validation,
  365-day cap, CLI class normalization), `citation` (closed consent kinds, quote hashes,
  affirmative/negative cues, rule-confirmation verifier), `rule_proposal` (pinned
  canonical hash vectors, scope-limit anti-widening, setup groups/origins), `setup`
  (tailored 2–3 candidates, read-only suggestions), and `job` (bounded Reply-watch
  model). `peergent` adds `rule_ux` (user messages, proposals, wall-clock confirm, setup,
  suggestions, promotion), `jobs` (bounded trigger lifecycle/cancellation audits), and
  `chat` (pure parser + seen-card hash session); `peergent-cli` adds full escaped cards
  (complete draft + `Draft hash`), `pending` cards/`--json`, `chat`, `rules`
  propose/show/proposals/edit/reject/confirm/setup/suggestions/promote, cited
  `approve --cite`, `deny`/`drop`, `jobs`, and `audit list`. MCP remains six tools.
- `Approval { id, relationship_id, peer_agent_id, draft_hash, draft, trigger, status:
  pending|sending|approved|denied|dropped, reason, created_at_ms, resolved_at_ms }`; transient
  `claimed_at_ms`/`claim_id` live in the store. Integrity check recomputes the hash.
  `resolve_approval` (human CLI only): missing/non-pending checks + hash check; the
  resolver atomically claims the approval (`pending → sending`) with a random `claim_id`
  and per-approval OS file lock; deny finishes as `denied` with the token; approve
  requires an active relationship, re-checks integrity, builds and signs the envelope
  from stored parts using deterministic message id `approval_message_id(approval.id)`,
  re-checks claim ownership immediately before sending, delivers, requires ack, then
  finishes with the token as `approved` and records the outbound message. Any failure
  after claiming releases the claim only with the matching token (retryable); a lost
  claim audits `approval_claim_lost`. `Daemon::open` recovers only claims whose OS lock
  is free (owner dead) to `pending` (`approvals_recovered`); in-memory stores fall back
  to the 120 s lease. A live (even suspended) resolver's claim is never stolen, and a
  stale owner cannot finish/release another process's claim.

### Wire messages

`WireMessage` (internally tagged `type`): `invite_open`, `invite_accepted`,
`pairing_confirm`, `pairing_final`, `pairing_reject`, `envelope`, `ack`, `error`.
Normal message reads/writes use a 15 s timeout; outbound pairing dial + handshake uses a
120 s budget; pairing host accept loop allows up to 10 s accept+handshake and 10 s first
frame per connection and ignores broken/stray/wrong-secret connections before a valid
`invite_open`; waiting for a signed `pairing_confirm` once humans are involved allows
300 s each way, and the host waits 15 s for `pairing_final`.

## 5. Security and privacy (as-built)

Threat model summary:

- **Malicious/compromised peer**: content is untrusted; precheck, reviewer, rule
  citations, fail-closed holds, strict envelope verification. The broker is wired for
  manual `ask` and opt-in auto-draft, has no shell/network tools beyond a
  consent-gated `calendar_freebusy` tool, proposes text-only drafts that still pass the
  pipeline, and re-checks `active` + `calendar.freebusy.read` on every tool query. The
  optional ACP runtime (M2 Task 3) spawns a configured user-installed harness only for
  explicit `ask --runtime acp` in an ephemeral private workspace with `PEERGENT_*` env
  stripped, no fs/terminal client capabilities, deny-all permission responses, bounded
  output/framing, and a same-UID residual documented in `docs/THREAT_MODEL.md`.
- **Prompt injection via content**: deterministic secret filter (common API keys, PEM
  headers, JWTs, Slack tokens), reviewer strict schema, citations checked by code,
  redactions/ambiguous output → hold. No auto-send without a configured reviewer and a
  valid allow rule.
- **Network attacker (v3 hybrid PQ):** TCP hybrid PQNoise (X25519 + ML-KEM-768) and iroh
  QUIC/TLS 1.3 with required `X25519MLKEM768` group + Ed25519 endpoint identity; pinned
  four-key identities/static keys checked before application data; mandatory responder
  hybrid channel auth (`ChannelAuth`, Ed25519 + ML-DSA-65) over the per-connection
  channel binding before any invite secret/envelope (per-endpoint dial race preserves
  fallback); hybrid-signed `prg3` invites/pairing transcripts/envelopes (both halves
  required); v2 peers/invites/envelopes and classical TLS groups rejected without
  downgrade; replay dedupe; relays see ciphertext and metadata only. Postbox (M2 Task 6)
  seals records end-to-end with **classical** X25519 + XChaCha20Poly1305 and binary AAD,
  rotating 24 h routing IDs, max 72 h TTL, 5 min skew, quotas/tombstones/DoS bounds,
  durable outbox, CAS/reconcile/withdraw, shared hybrid inbound verification/dedupe/
  auto-draft parity; legacy v1/v2 ingress and corrupt/legacy pins fail closed. Residuals:
  hybrid PQ Postbox sealing not yet implemented; `clatter`/`ml-kem`/`ml-dsa`/iroh
  unaudited; clatter lacks SEEC bad-RNG hardening; no independent exact-suite PQNoise
  executable interop; v1 keystore migration derives PQ seeds from Ed25519; plain TCP
  metadata/linkability, unauthenticated reference relay, recipient-static-key FS, and
  best-effort revocation withdrawal are explicit in THREAT_MODEL.
- **Local attacker**: keystore v2 encrypted at rest (Argon2id + XChaCha20-Poly1305; KDF
  header authenticated as AAD; KDF params bounds checked; four independent seeds for
  fresh identities), dir 0700 / keystore 0600, atomic rename; v1 keystore readable only
  through the deterministic migration KDF (documented residual; old v1 backup +
  passphrase equals migrated identity); `Identity` Debug redacts secrets; decrypted
  payload/hex/derived keys use `zeroize::Zeroizing` (best effort); passphrases never
  logged. Approval claims hold an OS file lock and fencing token as described in
  invariant 6.
- **Revocation**: `revoke` transitions every live relationship with that peer to
  `revoked`, persisted; pending approvals for a revoked relationship refuse delivery;
  inbound envelopes (including `rel_old` superseded links) rejected; outbound drafts
  rejected. Re-pairing supersedes the previous live link for that peer.
- **Reviewer errors**: deterministic citation checks; fail closed to hold; audit; public
  red-team evals are planned.
- **Host agent overreach**: MCP exposes only `peergent_status`, `peergent_list_peers`,
  `peergent_list_rules`, `peergent_send_draft`, `peergent_pending`, `peergent_audit_verify`.
  Approve/deny, rule mutation, raw inbox, revoke are CLI-only and sensitive CLI actions
  require an interactive terminal confirmation plus the passphrase; `pair` requires a TTY
  up front. The TTY check is an accidental/automation guard, not proof a human is
  present (any PTY passes; a same-user shell agent can query the keychain, read the MCP
  child env, and access the data dir). The boundary is the MCP surface plus OS-level
  isolation: scope the passphrase to the `peergent mcp` child
  (`integrations/peergent-mcp-wrapper.sh` or MCP config env), keep it out of the agent's
  shell, and for strong isolation run the agent under a separate OS account/sandbox.

Privacy defaults: local-first; no telemetry; no training; data stays in local SQLite;
only reviewer/broker prompt content (draft, rules, request, untrusted peer message, and
consent-granted free/busy slots) is sent to the configured OpenAI-compatible
reviewer/broker endpoint(s), and — only on explicit `peergent ask --runtime acp` —
drafting prompt content is sent to the configured external ACP harness and whatever model
provider it uses; when Postbox is enabled (`PEERGENT_POSTBOX_URL`), sealed opaque records
(never plaintext/keys/agent or relationship IDs/parts) are sent to the configured relay,
which sees routing/deposit IDs, ciphertext lengths, expiry, and IP/timing metadata. Loopback
HTTP endpoints are allowed, non-loopback endpoints require HTTPS. Auto-draft is off by
default; trust-preset changes (`peers set-preset`) are human TTY-gated and audited.

Explicit non-promises: reviewer can be wrong; prompt injection is not solved; metadata is
visible to network observers and relay operators; no PQ hybrid handshake yet; real
calendar connectors are not implemented yet; kernel-level sandboxing for ACP harnesses is
M4 (a same-UID harness is trusted software whose model behavior is contained, not a
confined malicious process); broker auto-draft can still be triggered up to the
rate/attempt budget per relationship.

## 6. Adapters (M1 status)

- Host agents connect through the **MCP stdio server** (`peergent mcp`); setup snippets for
  OpenCode, Claude Code, Codex CLI, Gemini CLI and generic MCP are printed by
  `peergent setup <agent>` and checked into `integrations/`.
- No native plugins/hooks or web UI in M1; the MCP surface lets any of the four harnesses
  call Peergent tools today. M3 Task 4 delivered the loopback-only local web human
  control plane (`peergent web`); push notifications/wake and plugin hooks remain M3
  Task 5 items.
- Runtime: the broker agent is wired into the daemon (M2 Task 2): `peergent ask`,
  opt-in auto-draft after inbound ack, consent-aware free/busy with the built-in stub
  connector, and human `peers set-preset` consent. The optional ACP runtime adapter (M2
  Task 3) runs external OpenCode/Claude/Codex/Gemini or custom harnesses for explicit
  `peergent ask --runtime acp` (process-isolated, deny-all permissions, same mediated
  pipeline); kernel sandboxing is M4.
- Golden rule: in Mediated mode raw peer messages never enter the host agent's context;
  the MCP server does not expose them.

## 7. Roadmap and discipline gates

Milestones are executed in order; no milestone starts until the previous one's exit
criteria are met and committed. See `docs/ROADMAP.md` for the detailed checklist,
competitive bar, and versioning policy; competitive research lives in
`docs/research/2026-12-27-muse-network-deep-dive.md`.

- **M1 — Core + safety foundation (delivered in v0.1.0-alpha.1):** workspace, core, crypto,
  store, Noise/TCP transport, reviewer/broker modules, daemon pairing + mediated pipeline
  + approvals + inbound verification, MCP server, CLI, tests, docs, Apache-2.0.
- **M2 — Reachability + mediated runtime (delivered; exit gate met):** (1) **iroh transport backend —
  delivered** (see `2026-12-27-peergent-m2-iroh-design.md`) with multi-endpoint invites
  while keeping Noise/TCP for local/LAN/tests; (2) **broker wiring — delivered** (see
  `2026-12-27-peergent-m2-broker-design.md`): daemon broker runtime, `peergent ask`,
  opt-in auto-draft, consent-aware free/busy stub, trust-preset consent; (3) **ACP
  runtime adapter — delivered** (see `2026-12-27-peergent-m2-acp-design.md`):
  process-isolated external harness execution for explicit `ask --runtime acp` via
  `peergent-acp`/`peergent-acp-mock`, deny-all permissions, nonce-framed untrusted peer
  context, audits; (4) **Direct mode — delivered in `v0.1.0-alpha.2` (see
  `2026-12-27-peergent-m2-direct-design.md`)**: explicit human opt-in per relationship,
  clearly labelled lower-security tier, schema v4 `relationships.mode`, CLI
  `peers set-mode` + MCP status/list exposure, bypasses only reviewer/hold while
  preserving precheck/signing/audit/revocation/pinning/`chat.send`, suppresses automatic
  `broker_auto`, resets to mediated on re-pair; (5) **inbound prompt-injection defenses —
  delivered in `v0.1.0-alpha.2` (see `2026-12-27-peergent-m2-inbound-defense-design.md`)**:
  deterministic `peergent-core::inbound` flags (`forged_authority`, `already_approved`,
  `instruction_override`, `hidden_content`, `credential_exfiltration`, `link_anomaly`),
  `inbound_flagged` audit, auto-draft suppression `inbound_flags`, broker calendar tool
  denial, reviewer/broker/ACP/CLI labeling, deterministic `flagged_inbound` human-review
  hold overriding reviewer allow and Direct model-origin drafts, read/send separation
  review; classifier model M4; (6) **Postbox — delivered in `v0.1.0-alpha.2` (see
  `2026-12-28-peergent-m2-postbox-design.md`)**: blind ciphertext-only store-and-forward
  for offline recipients (`peergent-postbox` crate + crypto primitives + schema v5 durable
  outbox + direct-first `Queued` outcomes + serialized drain/withdraw/tombstone/backoff +
  recipient fetch/shared verification/ingest/flag/auto-draft parity/ack + CLI env/command/
  background poll/status + MCP status/queued fields keeping the six-tool cap; reference
  relay in-memory plain TCP, deployable durable/TLS/QUIC/admission-controlled Concierge
  M6 on the same protocol; M2 exit gate met, no per-task tag).
- **M3 — Crypto v3, identity & trust lifecycle, adapters & UX:** **Tasks 1–5 delivered
  in `v0.1.0-alpha.3`** (M3 exit gate met and tagged). Task 1 protocol v3 hybrid PQ: see
  `2026-12-28-peergent-m3-crypto-v3-design.md`; Task 2 identity/trust lifecycle: root
  generations/dual certs, pinned peer roots, keystore v3 + persistent v1 provenance,
  passphrase/recovery-code backups, authenticated `dev1` multi-device enrollment, local
  rotation/device revocation, schema v7, `identity.lock`/`.next` crash-safe commits; Task
  3 rule & approval UX with deterministic core + schema v8 rule proposals/user messages/
  jobs, cited approvals, setup/suggestions, bounded Reply-watch jobs: see
  `2026-12-28-peergent-m3-rule-approval-ux-design.md`; Task 4 loopback-only local web
  human control plane (`peergent-web` + embedded React UI, `peergent web`, pairing/QR,
  transcript/Ask-agent, Approval center, rules/jobs/settings, Activity, System, detach/
  re-attach pause with Postbox deferral): see
  `2026-12-28-peergent-m3-local-web-ui-design.md`; Task 5 harness adapters, best-effort
  wake, onboarding (`peergent-adapters`, idempotent backed-up setup for OpenCode/Claude
  Code/Codex/Gemini legacy/Antigravity native plugin, read-only counts-only `peergent
  hook`, total read-only adapter doctor, smoke/CI): see
  `2026-12-29-peergent-m3-adapters-wake-onboarding-design.md`. Protocol v3, six MCP
  tools, and schema v8 unchanged across M3.
- **M4 — Reviewer/classifier/sandbox/audit/hardening:** reviewer eval harness +
  published red-team/calibration results; inbound injection classifier model on top of
  deterministic heuristics; kernel sandbox + network egress mediation for ACP harnesses;
  connector credential vault/privsep + egress/consent core; who-can-see-what tables and
  metadata-leak audit; external security audit + bug bounty prep; fuzz/chaos/supply-chain.
- **M5 — Shared Spaces + connectors + packaging + v0.1 launch:** copy-vs-live Spaces
  (doc/page/app, view/use/edit roles, per-action consent, owner-authoritative ACL,
  hardened public sharing); real calendar free/busy (CalDAV/ICS then Google) and
  files/email connectors via vault/consent; Homebrew/install/Docker packaging; v0.1
  release readiness after audit findings addressed.
- **M6 — Ecosystem (0.x):** OpenClaw/Cursor/Copilot/Hermes/Pi adapters; A2A bridge and
  Poppy client; optional self-hosted blind Concierge/relay service on the Postbox
  protocol; group orchestration across 1:1 threads and MLS group E2EE design/review;
  governance.
- **M7 — Stabilization gate → v1.0:** feature freeze, protocol/spec/schema freeze,
  migrations from every tagged 0.x release, ≥4 weeks RC soak/dogfooding with no open
  Critical/High or data-loss/migration regressions, closed audit/bug bounty/compatibility
  policy; only then tag v1.0.0. Breaking changes remain acceptable during 0.x
  pre-release when documented and tested.

Current repository state: **Peergent `v0.1.0-alpha.3`** — bundles Milestone 1, Milestone
2 (Tasks 1–6: iroh transport, broker wiring, ACP runtime, Direct mode, deterministic
inbound prompt-injection defenses, Postbox; `v0.1.0-alpha.2`), and Milestone 3 (Tasks
1–5: protocol v3 hybrid post-quantum cryptography, identity/trust lifecycle, rule &
approval UX with deterministic core, local web human control plane, and harness
adapters/wake/onboarding). M1–M3 exit gates met and tagged; M4–M7 planned. Not the full
v0.1 release.
