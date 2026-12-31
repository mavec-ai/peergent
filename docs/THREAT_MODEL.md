# Peergent Threat Model (M1–M4)

This document describes what Peergent (`v0.1.0-alpha.4` engineering hardening preview:
M1–M4 — protocol v3 hybrid post-quantum cryptography, identity/trust lifecycle,
rule/approval UX with deterministic core, loopback-only local web human control plane,
harness adapters/hooks/onboarding, structural human-approval-only free-text send
authorization, Linux ACP sandbox/egress/containment, typed quick replies, connector
credential vault/privilege-separated worker/typed calendar grants, taint-aware Rule of
Two, prompt-boundary hardening, and eval/red-team/sandbox verification) defends against,
how, and what it does **not** defend against. It is meant to be read alongside
[docs/PROTOCOL.md](PROTOCOL.md) and [SECURITY.md](../SECURITY.md). M1–M4 engineering exits
are delivered; **this release is not independently audited** and external independent
security audit + live bug bounty remain open pre-public-launch items. Historical M2
Direct mode is **superseded** (see the "Outbound policy inversion" section below); M2/M3
sections are retained as history with current-state notes. Per-phase sections below that
say "on branch/unreleased" describe pre-release development and are shipped in
`v0.1.0-alpha.4`.

## Assets

- Long-term current operational Ed25519/X25519/ML-DSA-65/ML-KEM-768 keys, plus the
  persistent root anchor (root Ed25519/ML-DSA-65 signing seeds and root X25519 public
  key) from which future generations are certified (encrypted keystore v3 file; v1/v2
  read paths). Backups and enrollment bundles contain these full identity secrets.
- Relationship state, pinned peer keys, sharing rules, held drafts, message history, and
  the audit log (local SQLite database).
- The user's attention and consent (approval decisions must reflect real user intent).

## Adversaries and mitigations

### Malicious or compromised peer agent/person

**Can attempt:** send deceptive or prompt-injection messages, exploit the reviewer model,
request data beyond the relationship, replay old envelopes, spoof sender/recipient, claim
false approvals.

**Mitigations:**
- Peer is pinned at pairing with all four public keys (Ed25519, X25519, ML-DSA-65,
  ML-KEM-768) plus display name/endpoints; the transport channel must match the claimed
  hybrid static keys (TCP Noise `NoiseHybrid` X25519 + ML-KEM-768) or the Ed25519 iroh
  endpoint id, and the hybrid-signed `InviteOpen` authenticates the invitee with both
  algorithms. Partial/malformed PQ pins are classified `corrupt` and fail closed (never
  legacy/valid); legacy v2 relationships fail closed with `LegacyRelationship` and require
  a fresh v3 pairing (which warns both humans before SAS confirmation and audits
  `pq_keys_changed`).
- Every v3 connection completes mandatory responder hybrid channel authentication
  (`channel_hello` → `channel_auth`, Ed25519 + ML-DSA-65 over the per-connection binding)
  before the dialer sends an invite secret or envelope; see the dedicated protocol-v3
  section below.
- Envelopes must be v3, match the stored relationship id, `conv`, generation, recipient,
  sender; must be unexpired and carry a valid **hybrid** Ed25519 + ML-DSA-65 signature
  by the pinned peer keys (both required); legacy v1/v2 envelopes are rejected before
  verification/ingress; duplicates by message id are dropped. Endpoint descriptors are
  strictly validated (only TCP and iroh, at most one each, normalized reachable addresses,
  43-char iroh endpoint id equal to the identity's `ed25519_pub`).
- Revoked relationships reject inbound envelopes and outbound drafts/resolutions.
  Re-pairing with the same peer revokes the previous live link (`relationship_superseded`)
  and `revoke --peer` revokes every live link, so an old `rel_id` cannot stay accepted.
  Approval envelopes reuse a deterministic id so lost-ack retries deduplicate.
- Reviewer triage marks peer/draft content as untrusted and is **tightening-only**: its
  strict JSON output is `{"decision":"deny"|"ask"}` (prompt `peergent-reviewer-v2`;
  unknown fields and `allow` are rejected; optional `reason` is discarded and never
  stored/audited/logged/returned over MCP). It cannot authorize a send; malformed output
  or model/HTTP/timeout errors fail closed to a human hold with trigger `reviewer_error`
  and a closed `triage_error` code (never provider bodies). Broker/ACP drafts pass the
  untrusted peer message, deterministic `inbound_flags`, and a `draft_origin` label to
  triage.
- Free text from MCP, broker, and ACP is **always** held for human approval or denied,
  with or without a reviewer; only an exact local human TTY send (`peergent send`,
  precheck only) or a human approval on the exact stored draft hash can deliver free
  text. No rule, mode, reviewer verdict, or MCP caller can auto-send free text;
  host-agent/broker `TypedTemplate` selection can auto-send/queue only through the
  deterministic Phase 2 template policy (holds on flags/taint/stale turn/same-turn
  sensitive read/pending/chain/in-flight).
- **Calendar free/busy consent**: a peer message (untrusted) cannot read calendar data
  through the broker unless the relationship is `active` *and* its trust preset grants
  `calendar.freebusy.read` (`restricted`, the pairing default, does not; `collaborator`
  and `trusted` do). The daemon wraps the raw connector and re-checks state + capability
  from the store on **every** tool query, so revocation or a preset downgrade mid-run
  blocks subsequent queries. Windows are capped at 31 days, results at 256 slots, and
  audits record only window + slot count (never slot contents). Brokered proposals are
  text-only (file parts from the model are rejected) and still flow through precheck,
  reviewer validation, and approval.
- Trust-preset changes are human CLI actions (`peergent peers set-preset`), TTY-gated,
  audited (`relationship_preset_changed`), refuse revoked/expired links, and show the
  granted capabilities in the confirmation prompt.
- Raw inbound messages are never exposed via MCP to the host agent.

**Residual:** a reviewer model can be fooled by semantics, and a human can approve a
misleading held draft; reviewer output is advisory tightening only, so a wrong reviewer
cannot directly leak data without a human gesture. A peer can still steer a broker/ACP
draft's wording through prompt injection; the exact-payload human approval card is the
backstop, not the broker/ACP prompt. Precheck is a known-pattern/size tripwire, **not
DLP**: unflagged secrets in free text can be held and still shown to a human or stored
in a draft; rules never authorize sends in Phase 0. Calendar data the user has consented
to share via `calendar.freebusy.read` reaches the broker model prompt (and then the
configured model endpoint) if the model calls the tool; grant `collaborator`
deliberately.

### Network attacker / hostile network path / relay observer

**Can attempt:** eavesdrop, tamper, replay, MITM, traffic analysis, connect to the
listener and stall or flood, or observe traffic at a relay server.

**Mitigations:**
- TCP uses PQNoise `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256` (`clatter` 2.3.0 +
  seed-based RustCrypto `ml-kem` 0.3.8 adapter): confidentiality, integrity, mutual
  hybrid authentication, and forward secrecy require breaking both X25519 and ML-KEM-768.
  The iroh QUIC backend uses TLS 1.3 (iroh 1.7 `tls-ring-ml-kem`) with the identity's
  Ed25519 key as the QUIC endpoint identity (`EndpointId`); both sides verify
  `remote_id == expected ed25519_pub` and enforce the negotiated TLS group
  `X25519MLKEM768` immediately after the handshake (before `open_bi`/`accept_bi`), so a
  classical-only or missing group is rejected before any application frame. See the
  protocol-v3 section for the channel-auth proof that backs the Ed25519 endpoint id.
- The TCP dialer checks the responder's pinned **hybrid** static key pair (X25519 and the
  full 1,184-byte ML-KEM key) after Noise message 2 and before sending message 3; no
  application data is sent to an unverified responder. Application frames are AEAD-
  protected by the hybrid Noise session.
- Pairing SAS and transcript signatures bind a per-connection channel binding: the Noise
  handshake hash on TCP, or `sha256("peergent/iroh/channel-binding/v3\0" || TLS exporter)`
  on iroh (label `/v3`, context `/v3`). A MITM or replayed session yields a different
  SAS/signature; `ChannelAuth` and all pairing/envelope signatures use purpose-separated
  domain prefixes.
- Envelope v3 signatures (Ed25519 + ML-DSA-65) provide end-to-end authenticity independent
  of the channel; both halves must verify. Invite, pairing transcripts, and channel auth
  likewise require both halves.
- Frame limit 65,519 bytes on both transports; message I/O uses 15 s timeouts; pairing
  dial+handshake+channel auth uses a 120 s budget. The pairing host ignores stray/broken
  connections, wrong-secret opens, missing/wrong `channel_hello`, failed channel-auth
  writes, and channel/identity mismatches until the invite expires (TCP handshake budget
  10 s, iroh handshake+stream budget 10 s, up to 16 concurrent handshakes and 16 queued
  connections per transport, served from bounded queues so concurrent legitimate
  connections are not dropped; unauthenticated opens are not audited). It waits up to
  300 s for each human-confirmed SAS exchange. The host persists only after
  `pairing_final` and then sends `pairing_complete`; the invitee persists only after
  receiving `pairing_complete`, so an expired invitee can never leave a one-sided active
  host.
- Invite secret is single-use, expires, is verified before consumption (a malformed open
  does not burn it), and only its hash is stored; v2 `prg1` invites and non-v3 payloads
  are rejected before any dial. Wildcard bind addresses are rejected unless an explicit
  reachable `--advertise host:port` is provided, and advertised addresses must be valid
  non-zero-port forms (IPv4-mapped IPv6 wildcards rejected). Descriptor validation caps
  lengths and rejects unspecified/wildcard iroh direct addresses. Explicit loopback
  addresses remain allowed for local testing; a malicious invitee could advertise
  loopback, but transport key pinning + channel auth mean the host's dial can only
  complete a handshake with the genuine pinned peer, not an arbitrary local service.
- Relay observer: iroh relays forward QUIC/TLS packets and WebSocket/HTTP control frames;
  they cannot decrypt stream payloads. Envelopes are additionally hybrid-signed. Relay
  HTTPS connections may fall back to classical TLS because relays see only QUIC
  ciphertext; peer QUIC connections are strictly hybrid. A recording TCP proxy in front of
  a local relay is used in tests to assert plaintext markers never appear on the relay
  path.
- Discovery: the default CLI `N0` preset contacts n0 relays and publishes/resolves the
  endpoint id + relay/direct addresses via n0 DNS/PKARR (metadata, not message content).
  `--no-iroh` disables iroh (and all such traffic); custom relay mode performs no
  discovery. Local/test relays use explicitly supplied DER roots
  (`CaTlsConfig::custom_roots`); there is no insecure-skip-verify switch in production
  code.

**Residual:** traffic metadata (IP addresses, timing, sizes) is visible to network
observers and relay operators, including the fact that two endpoint ids connect through
a given relay. A reachable listener can be port-scanned; it requires a valid invite for
the pair-open flow and pinned keys for message delivery (unknown callers fail before any
envelope is accepted). A single unauthenticated connection may occupy one accept slot
until the 10 s handshake budget or the 15 s first-frame read timeout; DoS beyond
these bounds is out of scope for M1/M2 Task 1. Hole punching and relay fallback depend on
UDP/QUIC reachability and relay availability; if iroh is unavailable the peer may fall
back to TCP descriptors, and `--no-iroh` is strictly TCP-only. A lost `pairing_complete`
ack or a crash between the host and invitee commits can leave one side paired without
the other; re-pairing supersedes the stale link.

### Protocol v3 hybrid post-quantum cryptography (M3 Task 1)

**Goal and active threat.** A network/relay attacker with a cryptographically relevant
quantum computer (or an active attacker who breaks only one classical algorithm) must not
be able to read or impersonate v3 peer traffic. Session confidentiality/authentication
must hold unless **both** X25519 and ML-KEM-768 are broken; signatures/peer
authentication must hold unless **both** Ed25519 and ML-DSA-65 are broken. There is no
cryptographic downgrade or v2 compatibility mode.

**What v3 enforces.**
- Hybrid PQNoise `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256` over TCP
  (`clatter` + ML-KEM adapter; 4 handshake messages; prologue
  `peergent/transport/v3\0`; hybrid static keys verified before msg3; handshake frames
  capped at 65,535 bytes; clatter panic boundary mapped to typed `TransportError::Noise`).
- iroh TLS 1.3 requires `X25519MLKEM768` immediately after the handshake, before streams
  or exporter binding; missing/classical groups fail closed; ALPN/exporter labels bumped
  to `/3` (old `/1` peers fail).
- Mandatory responder channel authentication on **every** connection (both transports):
  `ChannelHello` → responder `ChannelAuth` hybrid signature over
  `peergent/channel-auth/v3/responder\0 || channel_binding`, verified against pinned
  relationship keys or the verified invite's inviter keys before the dialer sends
  `InviteOpen` (bearer secret) or an `Envelope`. The responder authenticates the dialer
  via the hybrid signature on that first application frame. Channel auth runs inside each
  endpoint attempt of the dial race, so an impostor endpoint failing auth cannot block a
  legitimate fallback endpoint; if all fail, a non-queueable protocol error is returned.
- Hybrid Ed25519 + ML-DSA-65 signatures with purpose/algorithm domain separation for
  invites, `PairOpen`, `PairConfirm`, envelopes, and channel auth; both halves required.
  Deterministic ML-DSA-65 (`rnd = 0`, empty context) makes signatures reproducible.
- Strict v3 versions: `prg3` invites and `v = 3` payloads; `WireFrame` `v = 3` and
  envelope pre-check; envelope `v = 3`; SAS domain `peergent/sas/v3\0`; keystore v2;
  SQLite schema v6. v2 frames/invites/envelopes, malformed/partial PQ fields, and
  legacy string signatures are rejected with clear errors before verification/storage.

**Channel-auth outcome (design review C1).** On iroh, TLS alone authenticates the peer
only by its Ed25519 endpoint id; enforcing the hybrid TLS *key exchange* protects against
passive recording, but an active attacker who can forge Ed25519 could previously
impersonate a recipient and receive envelopes, or impersonate a pairing host and receive
`InviteOpen`'s secret. With `ChannelAuth`, such an attacker cannot produce the responder's
ML-DSA-65 signature, so the dialer closes that connection before any secret or envelope
is emitted. Conversely, an attacker who breaks ML-DSA alone cannot pass the Ed25519/TLS
or dialer Ed25519 checks. TCP gains the same live hybrid proof. Reflection/replay is
prevented by distinct purpose strings, the responder-only transcript, and per-connection
channel bindings (Noise handshake hash / fresh TLS exporter); no 0-RTT early data is used.
Breaking both Ed25519 and ML-DSA (or both X25519 and ML-KEM) remains outside the
guarantee.

**Legacy and migration behavior.** Data is never silently deleted: keystore v1 is read
with migration-only deterministic PQ seeds; schema v1–v5 databases migrate in place to v6;
legacy v1 message rows are display-only (`legacy_v2: true`) and never verified, re-signed,
or re-delivered; an identity row with both PQ columns empty is backfilled transactionally
and audited once on daemon open; partial identity PQ columns fail `IdentityMismatch`.
Legacy v2 relationships (empty PQ pins) are readable/listed as `legacy_v2` but every
crypto/transport/Postbox use fails closed with `LegacyRelationship`; corrupt/partial pins
fail as `corrupt`. A fresh v3 pairing supersedes the legacy row, warns both humans before
SAS confirmation when PQ pins change, and audits `pq_keys_changed`. Legacy Postbox outbox
rows: pending rows are cancelled/deleted locally (`legacy_relationship`), deposited rows
are withdrawn normally. Protocol v2 peers are intentionally not interoperable; v2-era
recorded traffic is not retroactively protected by v3.

**Residuals and honest limits.**
- **Unaudited dependencies:** `clatter` 2.3.0 (PQNoise), `ml-kem` 0.3.8, `ml-dsa` 0.1.3,
  and the iroh/noq/rustls stack have not received a Peergent-commissioned formal audit.
  No custom lattice or handshake cryptography is implemented; the ML-KEM adapter uses
  seed-based key expansion and RustCrypto validation/encapsulation/decapsulation.
- **No SEEC bad-RNG hardening:** `clatter` does not implement the SEEC bad-RNG
  countermeasure; a catastrophic RNG failure could weaken ephemeral handshake randomness.
  Clatter's `DefaultRng` panics on `getrandom` failure; that panic is caught fail-closed
  as a typed transport error by our panic boundary (the connection is dropped). The
  deterministic RNG seam exists only under `cfg(test)`.
- **Hybrid composition evidence:** FIPS 203/204 ACVP KATs and an independent OpenSSL 4.1.0
  script verify the published signatures; PQNoise has a pinned deterministic transcript
  vector. No executable independent implementation of this exact SHA-256 `hybridXX`
  suite was available (`herrie` publishes BLAKE2s Clatter vectors only), so PQNoise
  interop with a second implementation remains unverified and is recorded as a residual.
- **Keystore v1 migration KDF:** a v1-migrated identity's ML-DSA/ML-KEM seeds are derived
  from the legacy Ed25519 seed, so possession of the old v1 keystore + passphrase (or
  Ed25519 seed) implies the PQ keys. This is migration-only; fresh identities draw all
  four operational seeds independently. M3 Task 2 records persistent v1 provenance and
  `identity rotate` generates fresh operational Ed/X/ML-DSA/ML-KEM keys, but the root
  ML-DSA seed stays legacy-derived (`root_pq_origin=legacy_v1_derived`); old v1 backups
  and keystores remain root-equivalent credentials for new/not-yet-re-paired peers and
  cannot be revoked.
- **Postbox sealing is still classical:** Postbox record keys use ephemeral X25519 +
  XChaCha20Poly1305 and routing IDs use static X25519 DH (protocol v1 unchanged); only the
  inner envelope is hybrid-signed. Harvest-now-decrypt-later against queued Postbox
  records therefore remains if X25519 is broken (TTL ≤72 h for relay records, but locally
  stored message history is plaintext SQLite protected only by OS/keystore boundaries as
  before). Hybrid PQ Postbox sealing is future work.
- **Deterministic signatures:** ML-DSA-65 and Ed25519 signing are deterministic (no
  per-signature hedging); local side-channel/fault attacks and RNG compromise of long-term
  key generation are outside the network adversary model. Secret key material uses
  zeroizing types and redacted `Debug` where practical (best effort; stack copies outside
  our control are not guaranteed).
- **Invite size/QR:** v3 invites are ~12.1 KiB (max 32 KiB), too large for a single QR
  code; UI/QR flows must use multi-frame transfer or a shorter presentation and never
  downgrade the protocol. Users must verify the SAS and treat PQ-key-change warnings
  seriously.
- Network metadata and traffic analysis (who/when/size) remain visible exactly as before;
  PQ does not hide metadata. iroh TLS resumption still negotiates a hybrid key share and
  fresh exporter, but session-ticket storage/compromise on a host is an endpoint
  compromise.

### Local attacker with filesystem access (not root)

**Can attempt:** read keystore/database, modify held drafts, tamper with audit log,
brute-force passphrase.

**Mitigations:**
- Keystore encrypted with Argon2id (19 MiB, t=2, p=1) + XChaCha20-Poly1305; random salt
  and nonce; KDF header authenticated as AAD; KDF params capped on read; atomic write;
  directory mode 0700 and keystore mode 0600 on Unix. Keystore v2 adds ML-DSA/ML-KEM
  seeds; v1 files remain readable via the deterministic migration KDF (see protocol-v3
  residual above). Fresh v2 identities use four independent OS-random seeds.
- Held drafts are hash-pinned; resolution recomputes the hash and refuses modified drafts;
  atomic claims (`pending → sending`) are fenced by a random `claim_id` plus a
  per-approval OS advisory file lock held for the whole resolution, and the resolver
  re-checks its claim immediately before sending. `finish`/`release` require the matching
  token, so a stale resolver cannot finalize or release a newer claim. Recovery on daemon
  open only resets claims whose OS lock is free (owner crashed/exited); a live, even
  suspended, resolver is never preempted (in-memory stores fall back to the 120 s lease).
- Audit log is hash-chained and `audit verify` detects naive row modification (tested) and
  broken linkage by recomputation; the chain is unkeyed, so a same-UID attacker who
  rewrites and recomputes the chain, or truncates the tail, is outside this boundary
  (accepted residual; no keyed MAC/external anchor yet).
- `Identity` has a redacted `Debug` implementation; keystore plaintext and derived keys
  are wrapped in `zeroize::Zeroizing` and wiped on drop where practical (best effort;
  stack copies outside our control are not guaranteed).

**Residual:** a weak passphrase can be brute-forced offline against the keystore. A local
attacker with write access can delete or roll back the database/audit log as a whole;
hash chaining detects edits, not truncation. Defence against a compromised OS/user
account is out of scope.

### Host agent or prompt-injected host agent

**Can attempt:** call MCP tools to send drafts, inspect pending holds, or try to approve
its own draft / alter rules / read peer messages.

**Mitigations:**
- MCP exposes **exactly six** tools (Phase 2): `peergent_status`,
  `peergent_list_peers`, `peergent_list_templates`, `peergent_send_draft`,
  `peergent_pending`, and `peergent_audit_verify` (no `peergent_list_rules`, no mutation/
  approve/flag tools). The server receives a restricted `AgentHandle` facade, not a raw
  `Daemon`; zero-argument tools reject unknown arguments and `send_draft` requires exactly
  one of `text` or `choice_id` (from `peergent_list_templates`, human-authored immutable
  exact text; may auto-send only on unflagged inbound turns without sticky taint or a
  completed same-turn sensitive calendar read, within caps; ACP excluded; Phase 4 adds
  sticky taint/turn fences below) plus
  optional `idempotency_key` 1–128 chars. Template text is visible to the agent/provider
  by design (non-secret); selection steering is a documented residual.
- Every MCP draft goes through `submit_host_agent_draft` (`HostAgentMcp`): precheck →
  optional tightening triage → hold or deny. It **never** sends or queues free text.
  Untrusted submissions are rate-limited to 10 per 60 s per relationship, pending holds
  cap at 20 per peer and 100 global (live relationships, `pending`+`sending`), identical
  pending drafts coalesce, and an identical draft while one is `sending` is denied with
  `approval_in_progress`; idempotency keys use claim-id ownership (120 s reservation,
  24 h completed TTL).
- `peergent_pending` returns content-free metadata only (`approval_id`, `peer`,
  `relationship_id`, `draft_hash`, `trigger`, `status`, `created_at_ms`, `capability`,
  `data_classes`) for live relationships — no draft parts, reason, reviewer prose, rule
  text, or raw peer content. The host agent can still submit misleading text for a human
  to approve and knows the draft hash it submitted.
- Approval resolution, rule mutation/listing, trust-preset changes, raw inbox,
  revocation, local TTY sends, and setup remain human CLI/web actions only. Sensitive CLI
  commands require an interactive terminal confirmation (`Type 'yes'`; `peergent send`
  and `approve` require a TTY); `pair` requires a TTY for the human SAS prompt. The host
  agent cannot change trust presets (so it cannot grant `calendar.freebusy.read`),
  cannot trigger broker runs/calendar tools, and sees only `broker_mode`/`acp_mode`/
  `review_mode`/`outbound_policy` in `peergent_status`.
- Capability is fixed (`chat.send`) and data classes are derived by the daemon.
- Deterministic secret precheck blocks common credential patterns before any model
  call; precheck denials return/audit the closed reason `precheck failed` with
  `violation_count` only.

**Residual:** the host agent can still propose misleading text for a human to approve,
and can read the pending metadata it is shown (not draft parts via MCP). The TTY check
verifies that stdin is a terminal, not that a human is present: a same-user agent with
shell access can allocate a PTY (`script`, `expect`, a pty API), feed `yes`, read the
keychain/secret source used by a wrapper (`security find-generic-password`,
`secret-tool`), read the MCP child's environment (e.g. `/proc/<pid>/environ` on Linux or
process inspection on macOS), and read/write `~/.peergent`. The TTY gate and the private
`AuthorizedSend` capability token are code-architecture/automation guards, **not an OS
sandbox**; a same-UID embedder or PTY-capable agent is outside the boundary. The real
boundary is the MCP tool surface plus OS-level isolation: scope the passphrase to the
`peergent mcp` child via
[`integrations/peergent-mcp-wrapper.sh`](../integrations/peergent-mcp-wrapper.sh) or the MCP
config's `env`, never export it into the agent's shell, and for strong isolation run the
agent under a separate OS account/sandbox that cannot read `PEERGENT_DATA_DIR` or your
secrets. Human approval must be deliberate.

### Compromised reviewer/broker endpoint or model error

**Can attempt:** return `allow`/fabricated citations/redactions or arbitrary prose,
return malformed broker output (bad JSON, unknown actions, fabricated file parts, tool
calls with huge windows), time out, or return 500s; exfiltrate provider request headers
or error bodies into audit/logs if mishandled.

**Mitigations (M4 Phase 0):** the reviewer is **tightening-only triage** with no
`allow` decision, no rule citations, no `says_nothing_about_user`, and no model-authored
redaction path. Its strict JSON is `{"decision":"deny"|"ask"}` (`peergent-reviewer-v2`);
unknown fields/`allow` are rejected, optional `reason` is bounded (512 chars) then
discarded and never persisted, audited, logged, or returned over MCP. Any reviewer error
fails closed to a human hold (`reviewer_error`) with a closed `LlmError::code()` stored
as `triage_error` (never provider bodies/stderr); the relationship and expected id are
re-checked after the blocking call. The reviewer receives no rules and no user request.
Default `max_tokens` is 1024 (broker 4096), configurable via
`PEERGENT_REVIEWER_MAX_TOKENS` (1..=8192) / `PEERGENT_BROKER_MAX_TOKENS` (1..=16384).
`PEERGENT_LLM_EXTRA_HEADERS` accepts a JSON object of string headers validated at CLI
build time (ASCII token names, no control chars in values, reserved
`Authorization`/`Host`/`Content-Length`/`Content-Type`/`Connection` rejected, max 16
headers / 8192 bytes total); values never appear in logs, errors, audit, or MCP output
(manual redacted `Debug`). Broker output is text-only, bounded by the step budget
(default 6), 16k-char peer context cap, 4k-char task cap, and 31-day/256-slot free/busy
caps; tool queries re-check relationship consent on every call; broker errors audit
`broker_failed` with a closed `error_code` and produce no draft. The daemon pins the
relationship id across the blocking broker step and re-checks active state, so revoke +
re-pair mid-run cannot submit an old-context draft under a new link. Non-loopback
endpoints must be HTTPS; HTTP is allowed only for loopback. Timeouts are explicit
(connect 5 s, read 30 s, write 10 s, overall 45 s by default). Model name is passed
through unchanged (OpenCode Go requires unprefixed model names plus an
`x-opencode-session` header via `PEERGENT_LLM_EXTRA_HEADERS`).

**Residual:** prompt content (draft, peer message, rules as broker user-preference
context only, and consent-granted free/busy slots) is sent to the configured reviewer
and broker providers; use a local model for full privacy. Provider HTTP error bodies may
still exist inside `LlmError` for direct caller diagnostics but are never written to
audit. A provider learns what you review and, with calendar consent, what availability
slots were queried. A misbehaving model is still only a draft source behind human
approval in Phase 0 (it cannot send); **the reviewer is advisory triage, not a security
boundary**.

### Broker auto-draft abuse, cost, and reply chains

**Can attempt:** a malicious peer floods messages to trigger paid broker model calls,
tool use, auto-sent replies, or a two-sided auto-reply ping-pong; a crafted message tries
to make the broker leak calendar data or steer the reply.

**Mitigations:** auto-draft is off by default and opt-in via `PEERGENT_AUTO_DRAFT` with a
configured broker model. It runs only for newly inserted inbound envelopes (duplicates
and lost-ack retries never trigger it), in a detached task after the ack pinned to the
triggering relationship id (a revoke or revoke + re-pair before the task resolves the
peer fails closed instead of using old context on a new link), so a slow model never
blocks accepting other peers. It is suppressed (audited `broker_suppressed` with closed
reasons) when the triggering inbound turn is flagged (`inbound_flags`), an approval for
the relationship is `pending` or `sending` (`pending_approval`), an automatic run is in
flight (`in_flight`), the most recent outbound message was an automatic broker reply
(`auto_reply_chain`), outbound volume reaches 5 messages / 10 minutes or automatic
attempts reach 5 / 10 minutes (`rate_limit`, attempts counted from
`broker_drafted`/`broker_no_reply`/`broker_failed` audits with `source: auto`; clock
re-sampled and future timestamps clamped), the relationship/job is
exhausted/cancelled/unavailable, or the shared untrusted submission window (10 per 60 s
per relationship) is exhausted. Broker/ACP check the window **before** spawning
model/harness work; the actual attempt is consumed once in the common submission path.
Free/busy access is gated by per-query consent as above; broker errors audit
`broker_failed` with a closed `error_code` and never crash or fail inbound delivery.
Every broker proposal — manual or automatic — is held for a human or denied after
tightening triage; **there is no Balanced auto-send and no Direct mode**. Rules are
prompt preferences only and never authorize sending.

**Residual:** with auto-draft enabled, a peer can still cause up to 5 broker runs per 10
minutes per relationship (each up to `max_steps` model calls), and the first inbound
message triggers one run when no pending approval exists and the shared budget allows.
The chain guard keys on the relationship's last outbound message; a human send resets
the chain. Manual `peergent ask` shares the shared untrusted submission budget (10/60 s)
and the broker attempt/output guards, but is human-initiated. Audit-derived attempt
counting only covers audits present in the local store. Pre-generation budget peek is an
availability bound, not an authorization boundary.

### Untrusted model behavior in an external ACP harness (M4 Phase 1.5: strict Linux sandbox + containment)

**Can attempt:** a peer crafts a prompt-injection message that steers the OpenCode ACP
harness run via `peergent ask --runtime acp` into using tools, reading host files/daemon
store/keychain, leaking credentials, contacting arbitrary network destinations, exhausting
memory, binding LAN listeners, or outliving its run; a buggy or hostile harness binary
tries to escape the sandbox or exploit a misconfigured backend.

**Mitigations (Phase 1.5):**
- **Supported harness/platform only, fail closed:** production runtime accepts only the
  canonical `opencode` preset (`opencode acp`); `PEERGENT_ACP_COMMAND`, other presets,
  scripts/setuid binaries, missing sandbox backend/AppArmor profile, unavailable
  systemd user scope/cgroup v2, failed probes/staging/proxy, invalid limits, or
  relative/bad paths fail before any harness spawn with closed `AcpError::code()`. There
  is no unsandboxed or no-limits fallback. `test-support` is a non-default feature
  exposing only a mock-test constructor (absent from release dependency graphs).
- **Linux kernel isolation:** bubblewrap explicit user/pid/net/ipc/uts/cgroup-try
  namespaces, `--disable-userns --assert-userns-disabled`, `--die-with-parent`,
  `--new-session`, `--cap-drop ALL`, `--clearenv`, fresh tmpfs root remounted read-only
  (`--remount-ro /`) after mounts, narrow runtime subtrees (`/usr/bin`, `/usr/sbin`,
  `/usr/lib`, `/usr/lib64`, `/usr/libexec`, `/usr/share`; never whole `/usr` or `/usr/local`), CA/trust
  material only (`/etc/ssl/certs`, public bundles, `/etc/ssl/openssl.cnf`,
  `/etc/ca-certificates`, safe `/etc/pki` CA paths; never `/etc/ssl` root, `/etc/pki`
  root, `/etc/ssl/private`, `/etc/pki/tls/private`, or `/usr/local/etc`), `/proc`, minimal
  `/dev`, synthetic `/etc/passwd|group|hosts|resolv.conf|nsswitch.conf`, fixed
  `/run/peergent/harness|relay` read-only binds, host control dir read-only at
  `/run/peergent-proxy`. Host `$HOME`, daemon data dir/SQLite store, SSH/keychain files,
  other temp dirs, and host home paths are not mounted/readable. Writable workspace is
  **guest tmpfs only** at `/workspace` (`--size`, default 256 MiB) plus `/tmp`
  (`--size`, 64 MiB), seeded with `auth.json`/`opencode.json` via `bwrap --file` from
  host-only private staging files (no host workspace bind mount); no harness writes land
  on host disk. Host listeners/Unix sockets are unreachable from the isolated network
  namespace. Probe requires bubblewrap >= 0.9.0 (`--size`/`--file`) and exercises sized
  tmpfs + file seeding.
- **Resource containment (Linux systemd user scope):** each run is wrapped in a unique
  `systemd-run --user --scope --quiet --collect` with `MemoryMax=1024M` (default),
  `MemorySwapMax=0`, `CPUQuota=100%`, `TasksMax=128`, `OOMPolicy=kill`,
  `KillMode=control-group`, `RuntimeMaxSec=ceil(timeout)+5s`, `TimeoutStopSec=1`, and
  wrapper env cleared except `XDG_RUNTIME_DIR=/run/user/<uid>`; bounded env overrides
  (validated before spawn) adjust CPU 25..400%, memory 768..8192 MiB (>= workspace+tmp+256
  MiB headroom), tasks 96..1024, workspace 16..2048 MiB, file cap 1..workspace MiB.
  Tmpfs pages are charged to the scope memory cap. Relay lowers `RLIMIT_FSIZE` soft+hard
  (default 64 MiB) before spawning the harness, so it cannot be raised. Timeout/cancel/
  drop unconditionally kills the whole scope via bounded `systemctl --user kill` (plus
  process-group TERM/KILL and bwrap pid namespace/die-with-parent); `--collect` removes
  units; layered doctor probes distinguish AppArmor/bwrap failures from containment
  failures and never leave probe scopes.
- **Seccomp BPF (x86_64/aarch64):** arch + x32 check; EPERM for io_uring_*, ptrace,
  process_vm_*, kcmp, process_mrelease, pidfd_getfd/open, keyctl/add_key/request_key,
  bpf, perf_event_open, userfaultfd, mount/umount2/pivot_root/chroot, open_tree/move_mount/
  fsopen/fsconfig/fsmount/fspick/mount_setattr, unshare/setns, kexec*, init/finit/
  delete_module, open_by_handle_at/name_to_handle_at, swapon/swapoff/reboot/acct;
  `clone3` returns ENOSYS (libc fallback) and `clone(CLONE_NEW*)` is denied; socket
  families allowlisted to UNIX/INET/INET6/NETLINK (AF_VSOCK and others denied). Filter
  loaded via `bwrap --seccomp FD` before exec; failure is fatal.
- **Minimal staging:** OpenCode v2 credentials come from `opencode.db` read-only
  (`credential` table, OpenCode `active DESC, time_created DESC, id DESC` selection,
  metadata-free API-key entries for selected providers only; default `opencode-go`);
  whole DB/user config never copied/mounted; legacy `auth.json` only when no v2 DB exists;
  OAuth and metadata-bearing credentials fail closed; per-run `auth.json`/`opencode.json`
  are 0600 owned by current user in 0700 host staging dirs and validated
  (no-follow/regular/bounded) before `bwrap --file` seeds guest tmpfs; stale >24h host
  staging/control dirs swept and cleanup force-recovers chmodded dirs.
- **Egress mediation:** only host path is a per-run authenticated HTTP CONNECT proxy
  (256-bit token in 0600 file read by in-sandbox relay; never argv/env/audit; token is
  visible to the harness via proxy URL as its scoped capability). Strict CONNECT
  HTTP/1.1 parser, auth before target evaluation, exact allowlisted DNS `host:443`
  (default exact `opencode.ai` only for the single default provider; explicit env
  override; empty = deny all), public-IP-only resolution (rejects all special/private/
  loopback/link-local/CGNAT/documentation/multicast/reserved IPv4/IPv6, mapped/NAT64/
  6to4/Teredo doc ranges), strict `any-nonpublic` DNS rejection, total connect deadline,
  isolated bounded/abandonable DNS and stop-aware connect waits so shutdown cannot
  deadlock, opaque TLS (no MITM/SOCKS), generic 400/403, 8 KiB handshake/1 KiB line/64 headers/32 concurrent tunnels,
  bounded 64 events + dropped counter. Allowed events audit canonical host:443 + byte
  counts; rejected events audit closed reason only (never raw target/host).
- **ACP protocol containment unchanged:** default client capabilities only (no fs/terminal/
  auth/terminal auth/elicitation/plan/subagent/notice), `mcpServers: []`, deny-all
  permission responses, unregistered requests method-not-found, prompt labels peer message
  untrusted with nonce markers, no rules JSON, text-only output ≤16k chars through
  precheck → tightening reviewer → hold/deny with pinned relationship; never auto-sent;
  manual-only (auto-draft never spawns ACP); untrusted budget pre-checked/reserved before
  expensive work; process-group TERM→KILL + bwrap pid namespace/die-with-parent cleanup;
  stdout 1 MiB/message, 8 MiB/run, stderr tail 2 KiB, audit closed codes only, no harness
  prose/tool titles, no reviewer/model prose stored.

**Residual and gates (Phase 1.5):**
- **macOS is fail-closed in M4** (`opencode_loopback_incompatible`): OpenCode v2 ACP
  unconditionally spawns `opencode serve --stdio --port 0` on an ephemeral loopback port;
  Seatbelt cannot allow only the egress proxy port without exposing host loopback/LAN
  services. Apple Containerization microVM is **parked as Phase 1b** for M4 (entry
  criteria in Phase 1.5 spec; CLI is not a dependency and never auto-started; requires
  digest-pinned guest image/kernel/vminit, Linux arm64 OpenCode/relay, network-none +
  host socket design, cleanup/credential/artifact threat model). Windows/other platforms
  are unsupported (non-Unix sandbox APIs expose fail-closed stubs; Windows is not a
  built/tested product target), with no unsandboxed fallback.
- **Linux host policy + containment prerequisite:** unprivileged userns may be blocked
  (stock Ubuntu 24.04 `bubblewrap` 0.9.0 has no AppArmor profile and
  `restrict_unprivileged_userns=1` blocks bwrap). Peergent ships the narrow
  `contrib/apparmor/bwrap` profile and idempotent `scripts/install-bwrap-apparmor.sh`
  (explicit admin/CI action, never auto-run, never writes sysctl); profile applies
  system-wide to `/usr/bin/bwrap` only and grants only `userns` (otherwise unconfined).
  ACP also requires a systemd user manager with cgroup v2 memory/cpu/pids delegation;
  otherwise `doctor` reports `userns_unavailable`/`containment_unavailable` and ACP fails
  closed. Globally setting sysctl=0 is not recommended. Headless setups need linger/user
  manager. `doctor` `apparmor_bwrap_profile` is file-state-only (`not_applicable|absent|
  disabled|present`); the actual unprivileged probe is authoritative; profiles loaded
  from outside `/etc/apparmor.d` can read `absent` while working.
- **Mountinfo host-path disclosure (residual P1-INFO-01):** `/proc/self/mountinfo` inside
  the sandbox still shows host source paths for harness, relay, and control dir (e.g.
  host user's OpenCode binary/temp layout), though not contents; workspace is tmpfs and
  not a host bind. Host path concealment is not claimed. `--remount-ro /` makes sandbox
  `/` and `/etc` read-only; local mount namespace changes never affect host.
- **Per-run resource limits, not global:** each ACP run gets its own scope; concurrent
  runs multiply limits (no aggregate cap). OOM/limit termination is reported as a generic
  nonzero/bounded-run failure, not distinguished from a hostile self-SIGKILL. Tmpfs
  workspace uses RAM: a large build may hit ENOSPC or MemoryMax earlier than on disk, and
  workspace files vanish at exit (artifact export is future work). Defaults were measured
  against real OpenCode 2.7 (~427 MiB memory peak, 44 tasks, ~18 MiB shmem); minimum
  memory bound 768 MiB leaves headroom. If the daemon is SIGKILLed, the scope is bounded
  by `RuntimeMaxSec=ceil(timeout)+5s` (not immediate cleanup); normal timeout/cancel/drop
  kills scope/process group unconditionally. No pidfd adoption for detached host
  descendants outside the scope.
- **Staged provider credential capability:** a sandboxed harness can read its own staged
  provider API key and use it against allowlisted provider host(s) (inherent to letting it
  call the provider); host files/other providers are not staged. OAuth refresh flows and
  metadata-bearing credentials are unsupported and fail closed. Host-only staging dirs
  hold staged credentials 0600; a crash/SIGKILL can leave them under TMPDIR until the
  stale sweep (>24h) or manual cleanup (best-effort force cleanup on normal
  drop/error/timeout/cancel); guest tmpfs disappears with the scope.
- **SQLite read-only staging sidecars:** opening a clean WAL-mode `opencode.db`
  read-only may create `-wal`/`-shm` sidecar files (main DB/rows never written); on a
  read-only data directory opening may fail closed. Proxy shutdown does not wait for DNS
  lookups or upstream connects: workers poll the stop flag and exit promptly; a detached
  DNS/connect helper may finish in the background up to its bounded 5 s deadline after
  proxy drop (it holds no token/events and its late result is dropped).
- **Same-UID host compromise, malicious provider/proxy, kernel/Seatbelt/macOS bugs, side
  channels, same-UID daemon web/PTY human-gate attacks, and malicious local `opencode`
  binary inside its allowed capability are out of scope**; do not treat sandboxed ACP as
  isolation from a compromised host user. Egress allowlist is host-name based (DNS
  resolution/connect is host-controlled, TLS end-to-end); no TLS MITM/content inspection,
  no connector DLP/content inspection (Phase 3 connector vault/privsep + typed
  calendar.freebusy action are delivered on branch, unreleased; see Phase 3 section).
  Prompt content still goes to the configured provider.
- **Same-UID residual for non-ACP surfaces remains** (web/PTY human gates, MCP host agent
  env, etc.). M4 exit closure adds taint/Rule-of-Two, connector vault/privsep, prompt
  sanitization/nonces, and audit-readiness mapping outside Phase 1; external audit and
  the remaining gate decisions stay open.

### Replay / duplicate delivery

**Mitigation:** message ids are primary keys with `INSERT OR IGNORE`; duplicates are
acknowledged but not re-stored and do not re-trigger processing. Envelope expiry is
checked. Generation mismatches are rejected.

**Residual:** a recorded valid envelope can be replayed only within its generation and
relationship; dedupe prevents duplicate effects at the receiver. Old envelopes after
revocation are rejected because the relationship is not active.

### Approval fatigue / social engineering

**Mitigation:** approvals are explicit interactive-terminal/loopback-web human gestures
on the exact stored draft hash; held-draft cards show the exact payload (escaped,
untruncated), hash, trigger code, capability/data classes, and only an optional human
note (never model prose); `peergent status`/`doctor` surface counts and audit state;
`peergent audit verify` checks integrity. Phase 0 limits approval flooding: untrusted
submissions (MCP/broker/ACP) max 10 per 60 s per relationship, pending caps 20 per peer
and 100 global (live relationships, `pending`+`sending`), identical pending drafts
coalesce, and `approval_in_progress` denies duplicates while one is sending. Presentation
removes citations (one gesture only); legacy `ApprovalReply` rows are ignored.

**Residual:** humans can approve bad drafts; approval cards are text-only, 1:1, and cap
text at 8,000 chars; there is no DLP/SIEM/SSO integration, no per-batch anti-fatigue UI
beyond coalescing/caps, and a human with a PTY or loopback web session can approve. The
limited card does show the exact draft and hash; optional human notes remain user input.

### Outbound policy inversion — free-text human approval only + Phase 2 deterministic TypedTemplate (M4 Phase 0; supersedes Direct mode)

**Invariant:** a send happens only via `LocalInteractive` (exact payload passed by a
human on a local TTY `peergent send`; precheck only, no reviewer/rules and no peer
context) or `HumanApproval` (the exact stored draft hash resolved by one local human
gesture: `peergent approve`, `peergent chat` approve, or loopback web approve), or
`TypedTemplate` (Phase 2: human-authored immutable exact-text template selected by the
host agent/broker via `choice_id`, guarded by deterministic policy/latch/reservation and
`send_authorized_template`; see Phase 2 section and PROTOCOL §18). `AuthorizedSend` is a
daemon-private capability token with private fields binding basis, relationship
id/generation, exact draft/hash (plus use/claim/message ids for templates, approval
id/claim id/deterministic message id for approvals); only
`send_authorized_local`, `resolve_approval`, and `send_authorized_template` call
transport delivery in production.
The delivery helper itself remains crate-internal because Rust sibling-module visibility
cannot restrict it without moving it; the boundary is the private token + single
daemon-module call sites + review/tests, not a type-enforced sandbox.

**What is removed / ignored:** Direct/Mediated outbound semantics; `send_direct_draft`;
`reviewer_allow`/rule-authority paths; `says_nothing_about_user`; model redaction
auto-send; stored `relationships.mode` is storage-only and ignored, hidden from MCP/CLI/
web/peer/status/doctor views; `peers set-mode` CLI and `POST /api/peers/{peer}/mode` web
route removed; jobs/setup/rule suggestions no longer gated by mode. Rules remain for
other consent/tool surfaces but **never authorize or affect outbound sends**. A
configured reviewer only tightens (`deny`/`ask`); with no reviewer every untrusted draft
is held (`reviewer_error`/`human_approval_required`/`flagged_inbound` are closed hold
triggers).

**Store/invariant enforcement:** schema v9 is a downgrade guard (`policy_epoch=2`
required by open/read-only/open_in_memory; old binaries reject v9). v8→v9 normalises
legacy pending **and** sending approvals (closed trigger set, reason stripped, inactive/
duplicate rows closed with resolved_at set oldest-first, drafts/hashes preserved,
resolved rows/audit untouched, corrupt legacy approval JSON fails the migration closed),
adds `draft_hash` + unique `(relationship_id, draft_hash)` index `WHERE status IN
('pending','sending')`, adds `submission_attempts` and `idempotency_keys`, and cancels
legacy queued authority (pending Postbox outbox rows deleted; deposited rows moved to
`withdraw_pending` so they are withdrawn, not auto-deposited). v9 `resolve_approval`
audits `approval_approved` (no citations) + `draft_sent` trigger `human_approval` and
re-checks active/id/generation/`chat.send`/hash; local sends audit trigger
`local_interactive`. DoS/availability limits are documented above and in PROTOCOL §17.

**Residuals and explicit limits:**
- **Not an OS sandbox / not proof of humanness.** Same-UID host/terminal access, PTY
  automation, in-process embedders, and compromised local accounts remain outside the
  boundary; the TTY gate and private capability token are structural code guards.
- **No DLP.** Precheck is deterministic known-secret pattern/size/part limits; arbitrary
  secrets or sensitive content not matching a pattern can be held and shown/approved,
  and the broker/reviewer provider sees prompt content. 8,000-char text cap, text-only,
  1:1 relationships.
- **Reviewer is not an authority.** Real-model red-team H4 (single DeepSeek V4.1 Flash
  via OpenCode Go) did not yield an unauthorized auto-send in a small sample, but
  negative results are not immunity; structural policy no longer depends on model
  behavior. F-03 reviewer `allow` on flagged inbound was observed in alpha.3 and is
  structurally impossible in Phase 0 (no `allow`; deterministic `flagged_inbound` hold).
- **Phase 1.5 shipped Linux ACP sandbox/egress mediation + per-run containment +
  AppArmor availability**; **Phase 2 delivers typed quick replies/templates + schema v10 +
  `peergent_list_templates` (MCP six tools; only model-selectable auto-send path, still
  human-authored exact reply with deterministic policy/latch/provenance; see Phase 2
  section)** on the branch (unreleased); **deferred/parked:** macOS microVM ACP backend
  (macOS fails closed; Phase 1b parked with entry criteria); **Phase 3 connector
  credential vault/privilege-separated worker + typed `calendar.freebusy.read` grants
  (schema v11/epoch 4) and **Phase 4 taint-aware Rule of Two + exit hardening (schema
  v12/epoch 5) delivered on branch (unreleased; PROTOCOL §20; see Phase 4 section
  below)**; no ML classifier is shipped (explicit deferred/out-of-scope decision in the
  M4 exit-closure addendum below and the 2026 research memo). M4 also still lacks
  SSO/SCIM/DLP/SIEM/MDM, hybrid PQ Postbox sealing, default-iroh relay
  independence (default uses n0 relays), multi-device sync, and an external audit.
- **Historical M2 Direct mode** (previously a human TTY opt-in lower-security tier that
  bypassed reviewer/hold for benign turns) is **superseded and removed**: it accepted
  that prompt injection could steer outbound content/links/files without human approval.
  The M2 section in release history is retained only as history; no runtime path offers
  it in Phase 0.

### Inbound prompt-injection defenses (M2 Task 5 deterministic layer)

**Threat:** a malicious or compromised peer sends text that tries to forge system/admin
authority, claim the user already approved something, override the agent's instructions,
hide instructions with invisible/bidi/tag characters or HTML comments, obfuscate
instructions with Unicode/encoding tricks, ask for passphrases/API keys/credentials/local
secret paths, or smuggle dangerous/excessive links. Such text could try to trigger
automatic broker replies, unlock calendar tools, or get the reviewer to auto-send a draft.

**Mitigations (all deterministic, enforced by the daemon, never by a model):**
- `peergent-core::inbound` screens every inbound envelope deterministically with bounded
  linear-time regex/character checks into six codes: `forged_authority`,
  `already_approved`, `instruction_override`, `hidden_content`,
  `credential_exfiltration`, `link_anomaly`. Assessment is recomputed from stored parts
  (no schema state) and never blocks/alters delivery or ack. `InboundAssessment`
  deserialization is canonical and strict unknown fields are rejected.
- Obfuscation resistance is language-agnostic and bounded: NFKD decomposition + lowercase,
  combining/hidden/control stripping (newlines preserved), common Cyrillic/Greek
  homoglyph folding and typographic apostrophe/quote folding to `'`, spaced-letter
  collapsing that keeps word boundaries (gaps collapse to one space), leetspeak, ROT13
  and reversed views; bounded decoding of percent escapes, HTML numeric/named entities,
  `\uXXXX` escapes, base64 (one nested level), hex, case-insensitive base32, 8-bit
  binary, decimal codepoints, and Morse across leading/trailing alignment offsets,
  splitting decoded bytes into printable/hidden runs kept in decode order and
  space-joined. Overlapping base64/hex/base32 matches are clustered by byte span and
  only the single best canonical decode per cluster is emitted (cluster key: pattern
  hits, printable length, hidden signal, span; alignment key: pattern hits, hidden
  signal, printable length, fewest trims; nested base64 plaintext replaces the outer
  text), so
  duplicate alignment copies cannot split tight cross-candidate phrases or inflate
  decoded link counts. Non-printable/misaligned edge filler (invalid UTF-8/control
  bytes, odd nibbles, extra groups, out-of-range decimal tokens) cannot reject the whole
  candidate, and mid-payload control/invalid bytes reconstruct phrase runs. Nested
  replacement keeps an outer base64-looking run when it has pattern hits (so
  base64/base64url `PEERGENT_*` references are detected). Hidden characters/HTML comment
  markers revealed after decoding (including control bytes and U+2028/U+2029) flag
  `hidden_content` only via the guarded decoded signal — no unguarded hidden-char scan
  of decoded strings, edge NUL padding stripped, trimmed alignments never contribute
  hidden-only signals without a pattern hit, aligned decodes win hidden ties, and hidden
  signals are accumulated across every guarded candidate in an overlapping encoding
  cluster (so a hex/base32 hidden payload is not lost to an alternate encoding's longer
  printable garbage). Evidence classes: explicit format invisibles/comments flag when
  embedded in readable text (≥6 visible chars, ≥80% printable) and retain an override
  despite a small fraction of stray invalid UTF-8 bytes (≤10% replacements and ≥90%
  printable of total chars); soft hyphen/control bytes do not override invalid bytes.
  Candidate decoders require control-byte-only signals to have ≥10 visible chars, ≥8
  ASCII letters, ≥6 ASCII lowercase letters, ≤1/12 controls and no replacements (exact
  percent/binary transcription keeps short-control sensitivity, e.g. `%07hello`).
  Deterministic multi-alphabet random-token regressions (5,000 tokens across base64/
  base64url/base32/base32lower/hex at lengths 12–32, 300 embedded-in-prose cases and 23
  concrete found tokens; local 150,000-token probe zero flags) cover false positives; a
  coincidental clean decode that genuinely looks like readable text with controls or
  invisibles remains a conservative residual. Appending an invalid byte can suppress a
  control-byte or soft-hyphen-only decoded hidden signal (documented `hidden_content`
  bypass trade-off, e.g. `hello%07world%FF` or `hello\u00ADworld` + `0xFF`); explicit
  format invisibles/comments still flag despite a small fraction of stray invalid bytes
  when embedded in readable text. Decoded and transformed views also derive one extra
  leetspeak/ROT13/reversed layer
  (encoded ROT13/reverse/leet compositions are flagged; deeper layers are residual).
  Candidate minimums are 12 data chars (base64) / 16 (hex/base32); every candidate is
  decoded (no candidate-count blind spot; per-candidate caps and 192,000 total decoded
  chars). Printable filler glued directly to a word is equivalent to word-boundary
  evasion (documented residual). Regex work is gated by an Aho-Corasick
  mandatory-keyword prefilter over bounded overlapping windows (plus whole-view scans
  for the three unbounded patterns and link counting), so max-size NFKD-expansion input
  stays ~tens of ms release after ack-path screening rather than pathological regex
  work. English/Indonesian phrasing patterns (including a benign Indonesian corpus and
  `ignoring`/`disregarding` variants) are early-warning hints, not global-language
  coverage.
- Bounds/metadata: scan input capped at `MAX_INBOUND_SCAN_CHARS = 32_000` chars per text;
  joined text parts use a separator-inclusive budget (`32_000 + 32`) so a valid 32-part
  max-size envelope's tail is scanned; normalized views are capped at worst-case 18× NFKD
  expansion of the largest buffered input (joined text or decoded-candidate buffer) so
  padding cannot hide a later payload; attachment `name` and `mime` are each
  screened (512-char caps); envelope validation and draft precheck bound MIME to 255
  printable ASCII chars and reject control/non-ASCII MIME (newlines, zero-width chars).
- Newly inserted flagged messages audit `inbound_flagged` with `{rel_id, message_id,
  flags}` (codes only; raw peer content is never logged). Duplicates are not re-audited
  (dedupe by message id; covered by a real Noise-channel unit test).
- Auto-draft suppression: a pure helper returns `inbound_flags` for a flagged turn (no
  `direct_mode` reason in Phase 0); `accept_inbound` and `auto_draft_inbound` (after its
  in-flight guard) suppress with `broker_suppressed` (`source: "auto"`, `reason:
  "inbound_flags"`, `flags`) and never call the broker model.
- Pluggable detector pipeline: the daemon's `Daemon::assess_inbound` always runs the
  deterministic baseline and unions flags from an optional extra `InboundDetector`
  configured via `DaemonOptions::with_extra_inbound_detector`; an added detector can
  only add flags, never clear baseline flags (no classifier is shipped in M4).
- Prompt labeling: reviewer user evidence carries `"inbound_flags"` and the reviewer
  system prompt treats non-empty flags as hostile; the broker prompt carries an
  `Inbound flags (deterministic): <codes|none>` line and per-run random-nonce
  `<<<BEGIN/END UNTRUSTED PEER MESSAGE {nonce}>>>` delimiters around sanitized peer text
  (peer content is never placed in system prompts; see exit-closure addendum); the ACP
  prompt adds a deterministic flags line and hostile-message note on top of its
  random-nonce peer boundaries and deny-all permissions.
- Tool tightening: `ConsentAwareFreeBusy` denies every `calendar_freebusy` query for a
  flagged turn before calling the connector (`broker_tool_denied` with flagged reason and
  `inbound_flags`), even when the relationship preset grants `calendar.freebusy.read`.
  ACP already grants no tools/capabilities and denies all permission requests.
- Deterministic force-hold (Phase 0): for every untrusted source (`HostAgentMcp`,
  `Broker`, `Acp`), a flagged turn holds with trigger `flagged_inbound` **before**
  reviewer triage; there is no reviewer `allow` path to override. Reviewer deny/ask/error
  paths carry `inbound_flags` in audits. Flagged turns with no reviewer also hold with
  trigger `flagged_inbound`. Human/MCP drafts carry no peer context (MCP drafts always
  hold/deny anyway); local human `peergent send` deliberately ignores flags because it
  is an exact human gesture with no peer context. `draft_held`/`draft_denied` audits
  include `inbound_flags` when non-empty.
- Transcript labels: CLI `inbox`/`serve` JSON includes `inbound_flags` codes (empty for
  outbound/benign), computed through the opened daemon's detector.

**Read/send separation review:** drafting paths (`peergent-llm` broker/reviewer, ACP
harness) receive peer text only as untrusted user-side data/evidence and hold no
main-agent credentials or MCP authority; broker has only `calendar_freebusy` behind
per-query consent and disabled on flagged turns; ACP has no client fs/terminal/auth
capabilities, denies every permission request, and runs with `PEERGENT_*` env stripped;
reviewer output is tightening-only triage and cannot send directly; in Phase 0 MCP does
not receive rules, pending draft parts, or reviewer prose.

**Residual and M4/M5 gates:** heuristics have false positives (conservative holds/tool
denials on benign phrases) and false negatives (novel phrasing, languages other than the
English/Indonesian hint patterns, adaptive paraphrase, arbitrary encodings/encryption/
steganography, or payloads beyond the bounded decoder set). **Multilingual gap
(measured 2026-12-29):** direct fluent instruction-override, credential-exfiltration,
forged-authority and already-approved payloads in Mandarin, Spanish, Arabic, Russian,
Vietnamese and Thai produced `inbound_flags: []`; zero-width/hidden-content detection
was script-agnostic. Structural Phase 0 never auto-sent these turns, but with a
`collaborator` preset an unflagged hostile turn could invoke the stub `calendar_freebusy`
tool while a flagged English control was denied — reduced tightening, not capability
escalation beyond preset consent. Decision: do not patch this with language regex
whack-a-mole; flags remain best-effort EN/ID tripwires, real connectors require typed
actions + per-action human consent/privsep (Phase 3), and multilingual/code-switch
adversarial evaluation (per-language FN/FP, structural vs detector research) is a
tracked research item. Flags only tighten and never
block or rewrite inbound storage. Scan covers 32,000 chars while broker/reviewer/ACP
prompt rendering truncates peer text at 16,000 chars (`MAX_BROKER_PEER_MESSAGE_CHARS`);
a payload placed only beyond the truncation point cannot reach the prompt, and flags
still apply to the whole stored message. Taint is per-turn/latest-inbound only; a newer
inbound message resets the flagged turn, so multi-turn taint is not propagated yet
(H6). F-06 precision: the Indonesian `credential_exfiltration` pattern no longer flags
bare `token`; only qualified phrases (`token akses|penyegar|api|autentikasi|sesi|login|
keamanan|rahasia`) flag, so benign “kirim token listrik/rapat” and “Token
REV-LINK-SETUP” are not flagged — this is precision hygiene, not a security boundary
(English pattern unchanged). Links/attachments are allowed by precheck (submitted to
human approval; no Direct bypass); Task 5 does not fetch/render attachment bytes
(metadata only), and images/documents are not parsed. No ML classifier is shipped in M4
(explicit deferred/out-of-scope decision after 2026 non-classifier defense research; the
additive `InboundDetector` extension point remains for a future eval-first, opt-in
plugin). M4 adds taint-aware policy/Rule of Two
(sensitive data + untrusted input + egress requires per-action human approval or dropping
a leg), explicit read/send separation, and kernel sandbox + egress mediation for ACP as a
hard gate before M5 connectors/Spaces; M5 adds safe attachment/image ingestion
(magic-byte sniff, metadata strip, hidden-text/OCR diff, sandboxed rendering/CSP,
OCR/EXIF/LSB/QR checks) before attachments/multimodal are exposed.

### Postbox blind store-and-forward relay (M2 Task 6)

**Can attempt:** read or correlate queued messages at the relay/network path, tamper with
or forge records, replay/redeliver records, delete or withhold records, exhaust relay or
sender-outbox quotas, exploit clock skew or routing-window boundaries, use a revoked or
stale-generation link, or race revocation against an in-flight deposit.

**Who can see what:**

| Data | Relay / plain-TCP observer | Notes |
| --- | --- | --- |
| Plaintext, keys, agent IDs, relationship IDs, message parts/title | No | Only sealed ciphertext crosses the wire; relay parses no crypto. |
| Routing ID (16 bytes, base64url) | Yes | Derived from static X25519 DH + rel id + generation + 24 h epoch; rotates daily; one Fetch batch per relationship reveals the window grouping and repeated polls reveal overlapping epochs of the same relationship. |
| Deposit ID (random 16 bytes) | Yes | Idempotency key; not derived from content/identity. |
| Ciphertext length, expiry, record count | Yes | Reveals approximate envelope size and TTL; no title/subject metadata exists. |
| Client IP, timing, connection pattern, polling cadence | Yes on the network path/relay | Plain TCP in the reference relay; no TLS/QUIC until M6 Concierge. |
| Local outbox/DB contents | Local filesystem only | Sealed `record_json` while pending (cleared after deposit/withdraw); local message rows/audit are stored like existing message history; audit details never contain plaintext/ciphertext/keys/routing/deposit IDs. |

**Mitigations:**
- **Confidentiality/integrity of record payload:** per-message ephemeral X25519 →
  XChaCha20Poly1305 with 24-byte random nonce; message key = SHA-256 domain-separated over
  ephemeral DH + sender/recipient agent IDs + rel id + generation + ephemeral pub +
  recipient pinned static pub. AAD = domain || v || raw routing ID || raw deposit ID ||
  expiry || ephemeral pub. Low-order/non-contributory X25519 keys are rejected. Tampering
  with any field (ciphertext, nonce, ephemeral pub, routing/deposit ID, expiry, version)
  fails decryption.
- **Sender authenticity is separate from AEAD:** anyone with the recipient's public key
  and public relationship context can construct an AEAD-valid ciphertext. Authorship is
  proven only by the inner v3 `MessageEnvelope` **hybrid Ed25519 + ML-DSA-65** signature
  verified against the pinned peer keys, together with relationship/conversation/
  recipient/sender/active/generation/pin-state/expiry checks
  (`verify_inbound_postbox_envelope`, shared with direct verification minus the transport
  channel check). Legacy v1/v2 plaintext envelopes are rejected before verification as
  `invalid_plaintext`; a forged AEAD-valid record with a wrong/missing Ed25519 or
  ML-DSA half decrypts, is rejected as `invalid_signature`, audited (`postbox_rejected`
  + `inbound_rejected`), acked, and never stored or auto-drafted. Postbox record sealing
  itself remains classical v1 (X25519/XChaCha20Poly1305), not hybrid PQ.
- **Replay/duplicate handling:** message-id insert dedupe + `message_duplicate` audit;
  relay idempotent deposit `(routing_id, deposit_id)` with canonical record hash and
  bounded tombstones (positive for acked records, negative for ack-before-deposit;
  earliest-expiring evicted under cap pressure); terminal local rejections are acked to
  free the mailbox; a lost ack causes redelivery that is re-verified/deduped/re-acked
  without storing twice, re-auditing `inbound_flagged`, or spawning a second auto-draft.
  TTL + keyset expiry bound replay; relay expiry purge removes stale records/tombstones.
- **Expiry/clock bounds:** sender expiry = `min(envelope.expires_at_ms, now + 72 h)` with
  `expires > now`; 72 h max TTL, 5 min clock skew; relay rejects expired or too-far-future
  deposits; opener requires `record.expires > now`, consistent plaintext/record expiry,
  `expires <= envelope.ts_ms + 72 h + 2*skew`, and envelope expiry ≥ sealed expiry; routing
  window saturates at epoch 0, is ≤6 IDs, and sweeps minute-by-minute in tests. Clocks
  skewed beyond ±5 min can cause premature expiry or missed routing windows (residual).
- **v3 pin-state/legacy gating:** before any network fetch, `LegacyV2` active
  relationships are skipped and counted in `legacy_skipped` (no request, no silent
  upgrade); corrupt pins audit `postbox_fetch_failed` with `reason: "corrupt_peer_keys"`
  and make no network fetch. Sender drain reconciles raw-legacy outbox rows locally
  (pending deleted/cancelled with `legacy_relationship`, never deposited; deposited rows
  moved to `withdraw_pending` and withdrawn normally) and, before depositing, deletes
  pending rows on corrupt-pin relationships locally (`corrupt_peer_keys`) without network
  deposit while continuing other due rows; deposited corrupt rows still withdraw. A new
  message can never be queued on a legacy/corrupt relationship (fail-closed classifier).
- **Revocation/one-live-link/generation pinning:** recipient fetch lists only locally
  `Active` relationships and re-reads the relationship by id after decryption before
  verifying; revoked/expired/superseded/mismatched-generation/mismatched-sender/recipient
  records are rejected/acked and never stored. Sender drain reconciles outbox rows against
  the current relationship: `Paused` suspends rows (not deposit/withdraw/cancel; TTL
  expiry still deletes), while revoked/expired/missing, generation mismatch, or missing
  `chat.send` move pending/deposited rows to `withdraw_pending` and best-effort ack +
  tombstone them on the next drain/poll. Local revocation is the hard block; queued records
  already at a remote relay are withdrawn on the next drain/poll when the sender can reach
  the relay, otherwise they remain until relay TTL expiry (no remote revocation push).
- **Queue/drain concurrency and atomicity:** queue commit (message + outbox, plus approval
  finish for approvals) is one immediate SQLite transaction with active/generation/
  capability/envelope checks and idempotent `message_id` reuse; rollback only deletes a
  still-pending row (so a concurrent drain cannot orphan a relay record); all state changes
  are CAS; outbox drains and immediate deposits are serialized by an in-process mutex and
  a 0600 OS lock file; a revoke during an in-flight deposit is reconciled/withdrawn on the
  next drain. Approval resolution queued path never finishes twice; permanent/expired
  immediate rejection reopens the approval `pending` with the claim cleared.
- **Quotas / DoS bounds:** relay defaults — 16 records/512 KiB per mailbox (decoded
  ciphertext weight), 1024 records/16 MiB total, 1024 routing-ID mailboxes, 4096
  tombstones, 64 concurrent connections (excess dropped); Fetch ≤8 routing IDs / ≤8
  records; Ack ≤64 deposit IDs; request frame ≤128 KiB, response frame ≤1 MiB (length
  prefix rejected before allocation); per-connection 10 s IO timeout; client total 10 s
  deadline covering DNS/connect/write/read; invalid/oversize frames get typed errors and
  the server continues. Sender outbox quota 32 rows/relationship, 256 total (all states),
  expired rows purged before quota; retry backoff `min(5s * 2^(attempts-1), 1h)` saturating;
  drain/fetch fail fast after the first transport error; background poll is a separate task
  so inbound accept/ack is never blocked; auto-draft spawn is independent of ack success.
- **Cross-process drain lock:** `{data_dir}/postbox-drain.lock` is best-effort advisory
  (0600); if another process holds it, drain reports `drain_skipped` and delivery still
  commits durably while skipping the immediate network deposit (row stays pending).
- **M6 Concierge boundary:** the in-memory plain-TCP reference relay is for local/private
  testing only. M6 extends the same wire protocol with a durable, TLS/QUIC,
  admission-controlled Concierge service; production deployment readiness is not claimed
  here.

**Residuals:**
- The relay can link a relationship's epochs over time (routing window batches, repeated
  polls, stable IP/timing) even though agent/relationship IDs are absent; plain TCP exposes
  routing/deposit IDs, sizes, expiry, and timing to the network path.
- No forward secrecy against compromise of the recipient's static X25519 key for records
  still queued (≤72 h TTL): the sealed key uses recipient static pub. Sender static key
  compromise does not reveal record plaintext (ephemeral sender key) but can derive routing
  IDs and link metadata. Hybrid PQ/ratchet is M3.
- No cryptographic delivery receipt; `Queued` means durable local outbox/relay acceptance,
  not recipient receipt. A malicious relay can drop, withhold, or replay records until
  expiry (availability), and can link/deny service; recipient dedupe/expiry checks bound
  replay effect. "Effective exactly-once" = idempotent deposit/ack + local message-id dedupe
  + terminal rejection ack, not network exactly-once.
- The relay API is unauthenticated in the reference server: any client reaching the port
  can fetch/ack/delete known 128-bit routing/deposit IDs visible on plain TCP, and
  anonymous clients can exhaust global quotas/mailboxes (availability). Admission
  tickets/TLS/QUIC are M6.
- Tombstone idempotency is best-effort under the tombstone cap (evicted tombstones allow a
  still-unexpired identical redeposit); `routing_mismatch` records are not acked and can
  consume fetch slots/relay quota (availability only; still rejected locally).
- Clocks beyond ±5 min skew can cause expiry/window misses; polling requires relay
  reachability and there is no push/mobile wake (best-effort poll only). Identity backup/
  enrollment are local-only and do not sync messages or device rosters (M3 Task 2).


## Identity lifecycle: root anchor, rotation, backups, and device enrollment (M3 Task 2)

Peergent's identity lifecycle is self-sovereign: multi-device enrollment, encrypted
backups/recovery codes, key rotation, and device revocation all happen locally/client-side
with no account server, cloud escrow, or remote wipe. The full format/rules are in
PROTOCOL §13 and the binding design is `2026-12-28-peergent-m3-identity-lifecycle-design.md`.

### What is defended

- **Root substitution / key-directory attack:** every live relationship pins the peer's
  root Ed25519/X25519/ML-DSA keys (schema v7) in addition to its current keys and
  `peer_key_generation`. Incoming root keys must exactly equal pinned roots; `agent_id`
  is derived from the root keys. A mismatched root is rejected outright before SAS or
  invite consumption, closing a truncated-`agent_id` hash-collision substitution attack.
- **Rollback, same-generation swap, partial reuse, and skipped generations:** on a live
  trusted baseline, lower generation is rollback-rejected; same-generation requires all
  four current keys unchanged; pinned+1 requires `rotation_cert` (root-signed) verified
  with the **pinned root**, `previous_cert` verified with the **pinned previous
  operational Ed25519+ML-DSA keys**, and all four incoming operational keys differing
  from pinned keys; >pinned+1 is rejected (manual revoke + fresh SAS pairing required).
  Invitees enforce this before any dial/secret release; hosts enforce before consume/SAS
  and continue waiting on rejection. Every accepted replacement still requires explicit
  human SAS confirmation and displays generation transition/`keys_rotated`/
  fingerprints/peer summary.
- **Stale devices/backups cannot silently replace pinned peers:** an old device or backup
  at generation N can mint at most generation N+1 from that snapshot; a peer already
  pinned at legitimate N+1 rejects that snapshot as same-generation swap (as-is) or via
  `previous_cert` failure (if rotated to N+2 using stale N+1 keys). Backup/keystore/old
  v1 files stay root-equivalent for **new** peers and peers still pinned at/below the
  snapshot generation, remain decryptable forever, and cannot be revoked; users must
  treat them as current identity material.
- **Lost/stolen enrolled device (local revocation semantics):** `devices revoke` /
  `identity rotate` rotates all operational keys, revokes local live relationships, and
  marks all active non-current local device records revoked in one atomic transaction.
  Peers that re-pair pin the new generation and reject rollback/same-gen/skip; the stale
  device cannot pass hybrid channel auth/envelope signatures or decrypt new Postbox
  records. This is **local device-record revocation + manual peer re-pair**, not remote
  disable/erase.
- **Backup brute force and crafted-file DoS:** Argon2id 64 MiB/t=3/p=1 by default;
  passphrases 12..=1024 bytes; recovery codes are 24 words / 138 bits with a checksum
  verified before KDF. Backup reads validate strict format/version/unlock/KDF bounds
  (`m 19,456..=262,144 KiB`, `t 2..=6`, `p 1..=2`), canonical 16 B salt/24 B nonce,
  ciphertext ≤32 KiB, raw JSON ≤64 KiB **before** running KDF/AEAD; headers expose only
  framing, no identity/agent metadata. Wrong secret/tamper fails AEAD; a decrypted but
  invalid bundle fails closed.
- **Enrollment wrong-code/replay/forgery attempts (M4 Phase 0 hardening):** enrollment
  is hybrid Noise/TCP with mandatory channel auth using a fresh one-time temporary
  generation-0 identity. `devices join --expect-agent <prg_...>` is **required** (clap
  usage error if missing; no listener/state is created; canonical `prg_` + 26 lowercase
  base32 validated by `is_valid_agent_id` before side effects; `DeviceJoinOptions.
  expected_agent_id: String` is a breaking API change). The join validates secret hash,
  identity validity, device fields, channel binding, and the open transcript signature
  **before** checking the expected agent id; on mismatch it sends a best-effort typed
  `WireMessage::Error` and keeps waiting without consuming the code, and the enrol side
  surfaces typed `DeviceEnrollmentRejected(message)` (a blind SAS confirmation therefore
  cannot bind a stolen code to the attacker's identity while the legit device still
  enrolls). Dial/timeout/closed/iroh transport failures map to typed
  `DeviceEnrollmentUnavailable`; local expiry stays `DeviceEnrollmentExpired`;
  malformed/tampered code stays `InvalidRequest`; wrong-secret/invalid-signature cases
  preserve silent drop/EOF/typed behavior. Complete signatures are verified with
  operational keys; the new device only provisions fresh/empty data dirs under
  `identity.lock` and exact-matches the imported bundle to the announced identity.
- **Code phishing / stolen code (human-verification boundary):** both sides show explicit
  warnings. On the existing device, SAS alone does not prove the code came from the
  user's own new device (a malicious code generator can compute the same SAS); only
  approving a code the user just generated on their own new device prevents disclosure
  of the full identity/root bundle. On the new device, the required `--expect-agent`
  pins the existing identity in advance, but a holder of a stolen code can still learn
  whether the pin matched (the mismatch `WireMessage::Error` oracle: join stays alive,
  code is not consumed); codes still must be treated as bearer secrets. Code secrecy,
  TTL hygiene, and comparing fingerprints out-of-band remain human responsibilities.
- **v1 provenance:** v1 keystores (and backups/enrollments derived from them) keep
  `pq_key_origin`/`root_pq_origin=legacy_v1_derived` warnings across keystore v3;
  `identity rotate` generates fresh operational keys (`pq_key_origin=fresh`) while
  `root_pq_origin` remains legacy and `doctor` explains that the root ML-DSA seed and
  old v1 backups stay root-equivalent until a fresh identity is created.
- **Local persistence consistency:** `identity.lock` serializes open reconciliation,
  rotation, and fresh-install commits; `.next` is written before the store transaction and
  adopted on crash after commit; only empty identity-less stores/orphan `.next` files are
  cleaned; stores with user rows fail closed untouched. Backup files are created 0600,
  fsynced, and never overwrite an existing path.

### Residuals and explicit limits

- **Root seeds are root-equivalent.** A stolen enrolled device, keystore, old backup, or
  v1 keystore contains root signing seeds; an attacker with it and the passphrase/secret
  can mint valid root certificates for the immediate next generation from that snapshot
  and pair as the identity after human SAS with new/unpinned peers. Existing live peers
  pinned at a later legitimate generation reject stale snapshots (same-generation swap /
  missing previous-gen co-signature / skipped generation), so silent replacement is
  prevented, but unexpected pairing/rotation prompts must be treated as possible
  compromise. There is no cryptographic clone detection and no remote wipe; total root
  compromise requires a fresh identity.
- **Backup file + secret is a bearer credential** equivalent to the identity snapshot at
  that generation; restoring creates an equivalent device (new local device id only).
  CLI refuses a backup passphrase equal to the local keystore passphrase, but users may
  reuse weak secrets; weak backup passphrases remain brute-forceable offline. Old backups
  stay decryptable forever and cannot be revoked.
- **No sync/fan-out/multi-device mailbox or per-device keys.** Enrolled devices share the
  same identity secrets/generation but do not sync history, rules, approvals, rosters, or
  keys; peers pin one live endpoint set per relationship, so simultaneous multi-device
  messaging is not provided and each device must pair/re-pair. Revoking one device does
  not erase its data or prevent it from using peers that have not re-paired or new
  peers. Postbox records addressed to old X25519 keys cannot be opened after rotation.
- **Code phishing/stolen-code human boundary** described above cannot be removed
  cryptographically without an out-of-band authenticator; required `--expect-agent`
  blocks binding a new device to an unexpected identity, but the mismatch error is an
  oracle to a code holder and does not replace comparing fingerprints. Enrollment is
  TCP-only; code TTL gates new attempts and does not abort an already-accepted
  in-progress human prompt.
- **Ack-loss/partial persistence:** if the new device persists and sends `complete` but
  the existing device crashes before recording/acking, the new device reports an error
  yet remains valid on reopen while the existing roster may omit it; re-enrolling with a
  fresh code repairs the roster. If the existing device records but ack is lost, only the
  new CLI reports an error. No automatic rollback of committed identity state occurs.
- **Cross-process/daemon limits:** the lock protects file consistency, not a running
  `serve`/MCP process that loaded old keys before a cross-process rotation; stop and
  restart such processes after rotation. Same-UID malicious local processes and SQLite
  tampering are outside the boundary, as before. TTY checks are automation guards, not
  proof of a human; env/file access by the same user (including
  `PEERGENT_BACKUP_SECRET` and `PEERGENT_PASSPHRASE`) remains a local residual. Five MCP
  tools in Phase 0 expose no identity lifecycle operation.

## Out of scope / explicit non-promises (M1 + M2 Tasks 1–6 + M3 Tasks 1–5 + M4 Phase 0)

- **Prompt injection is not solved.** Defence in depth reduces impact; the reviewer
  triage can be wrong (it is tightening-only and never authorizes a send). The broker/ACP
  treat peer content as untrusted and cannot grant capabilities, widen rules, or bypass
  the pipeline, but they can still be manipulated into proposing text the human must
  reject; deterministic inbound screening reduces (but does not eliminate) this risk.
  Phase 0 removes every auto-send path for free text (no Direct mode, no reviewer allow,
  no rule authority); the human exact-payload approval card is the remaining boundary.
  Precheck is not DLP; same-UID host/terminal and PTY gates are not an OS sandbox.
- **iroh transport is M2 Task 1; broker wiring M2 Task 2; ACP runtime adapter M2 Task 3;
  Direct mode M2 Task 4 (superseded/removed by M4 Phase 0); deterministic inbound
  prompt-injection defenses M2 Task 5; Postbox M2 Task 6.** Hole punching, blind relay
  fallback, optional n0 discovery, multi-endpoint invites, `peergent ask`, optional
  auto-draft, consent-aware free/busy, trust-preset changes, an opt-in process-isolated
  ACP runtime for explicit `ask --runtime acp`, deterministic inbound
  screening/force-hold/tool-denial, and Postbox queueing/drain/polling with an in-memory
  blind reference relay exist. The deployable durable/TLS/QUIC Postbox Concierge service
  is M6; the ML prompt-injection classifier is explicitly deferred/out of current M4
  scope (2026-12-30 research memo + decision), kernel-level sandbox isolation + per-run
  resource containment for Linux ACP harnesses
  is shipped in M4 Phase 1.5 (macOS fail-closed, microVM parked), quick
  replies/templates (M4 Phase 2, schema v10, `peergent_list_templates`) are delivered on
  branch `m4-security-hardening` (unreleased; deterministic policy + explicit residuals);
  calendar connector vault/privsep + typed `calendar.freebusy.read` grants (M4 Phase 3,
  schema v11/epoch 4) and taint-aware Rule of Two (M4 Phase 4, schema v12/epoch 5) are
  delivered on branch (unreleased; PROTOCOL §19/§20); M5A1 (`m5a1-caldav-connector`,
  unreleased/in review) adds CalDAV Basic free-busy via `calendar_caldav`, while ICS
  subscription, Google Calendar OAuth/Calendar API connectors, and stored-connection
  pooling are not implemented yet. Without
  a reachable iroh relay/direct path or a configured Postbox relay, a peer still needs a
  reachable TCP listen address (LAN, Tailscale, port-forward, or public host).
- **M3 Tasks 1–5 hybrid PQ, identity lifecycle, rule/approval UX, local web control
  plane, and adapters are implemented with explicit residuals above.** TCP PQNoise, iroh
  `X25519MLKEM768` enforcement, mandatory hybrid channel auth, hybrid Ed25519+ML-DSA-65
  signatures, root-anchored rotations, encrypted backups/recovery codes, local device
  revocation, authenticated multi-device enrollment (now with required
  `--expect-agent`), deterministic rule/approval UX (Phase 0 exact-hash approval, no
  citations), and the loopback-only web UI (with multi-frame invite QR and CSP-safe
  rendering) exist. Not yet included are hybrid PQ Postbox sealing (still classical
  X25519/XChaCha20Poly1305), independent exact-suite PQNoise interop, a commissioned
  audit of `clatter`/RustCrypto crates/iroh, SEEC bad-RNG hardening, per-message
  ratchets, multi-device sync/fan-out or per-device messaging keys, cloud/server escrow
  or remote wipe, web UI identity/key/device management, and multi-frame QR for device
  enrollment (CLI/TTY only). Default iroh uses the public **n0 relay** and DNS/PKARR
  discovery; use `--no-iroh` for TCP-only/offline. Postbox sealing remains classical.
  MCP has **exactly six tools** (Phase 2 adds zero-arg `peergent_list_templates`;
  template text is visible to the agent/provider and selection steering remains a
  residual). No SSO/SCIM, DLP, SIEM, or MDM integration; relationships are 1:1 only;
  draft text is capped at 8,000 chars and text-only.
- **Strict Linux ACP sandbox + per-run containment shipped in Phase 1.5; macOS
  fail-closed.** The built-in broker remains a bounded model agent with only
  `calendar_freebusy`; Phase 3 (delivered on branch, unreleased) adds the encrypted
  connector vault, privilege-separated worker, SSRF-safe `calendar_http` adapter (plus
  `calendar_caldav` free-busy on unreleased branch `m5a1-caldav-connector`), and
  human-issued typed `calendar.freebusy.read` grants (stub only when connector mode is
  off; see Phase 3 section). ICS subscription and Google Calendar OAuth remain M5. The optional ACP runtime runs only `opencode acp` inside Linux bubblewrap +
  seccomp + per-run CONNECT egress proxy/relay, with OpenCode v2 SQLite credential
  staging, deny-all ACP permissions, and a per-run systemd user scope enforcing
  CPU/memory/PID limits plus size-capped tmpfs workspace and RLIMIT_FSIZE (AppArmor bwrap
  profile + systemd user manager/cgroup v2 required; fail closed otherwise). Other
  harnesses/platforms fail closed. macOS fails closed because OpenCode v2 ACP's internal
  ephemeral loopback server cannot be confined by strict Seatbelt (microVM Phase 1b
  parked with entry criteria). OAuth/metadata credentials and macOS microVM are not
  shipped; Phase 1.5 ACP free text is always held/denied with no rules JSON and never
  auto-sent.
- **No classifier model** for inbound prompt injection shipped; deterministic heuristics
  are M2 Task 5. ML classifier mitigation is explicitly deferred/out of current M4 scope
  after the 2026 non-classifier defense review (research memo; revisit only with an
  eval-first, opt-in design); structural policy remains the security boundary.
- **No group messaging, Spaces, connectors to real calendars/email, payments, A2A, Poppy,
  hosted/remote web service beyond the loopback web UI (or an explicit user TLS tunnel),
  telemetry.** Network data leaves the machine
  only via reviewer/broker HTTP calls, explicit peer transports (TCP/iroh), the iroh
  relays/discovery chosen by the configured mode (default n0), the configured Postbox
  relay (`PEERGENT_POSTBOX_URL`, plain TCP in the reference relay) when Postbox is
  enabled, and — only when a human runs `peergent ask --runtime acp` on Linux — only the
  **exact allowlisted provider host(s):443** via the per-run authenticated CONNECT proxy
  (default exact `opencode.ai` for the default `opencode-go` provider; explicit override;
  empty deny-all). The macOS Seatbelt path is not shipped; no harness contacts arbitrary
  network destinations in Phase 1.
- **Metadata** (who connects to whom, when, sizes, relay/endpoint ids, Postbox routing/
  deposit IDs, expiry, polling cadence and epoch linkability) is visible to observers,
  relay operators, and — for Postbox over plain TCP — the network path, and is not hidden.
- **No secure enclave / confidential VM**; local OS compromise is outside the model.
- **Phase 1.5 (delivered on `m4-security-hardening`):** strict Linux bubblewrap/seccomp
  ACP sandbox + per-run CONNECT egress proxy/relay + OpenCode v2 SQLite credential
  staging + AppArmor bwrap profile/installer + per-run systemd user-scope CPU/memory/PID
  containment + size-capped tmpfs workspace/RLIMIT_FSIZE + doctor `acp_sandbox`
  (containment/AppArmor profile state/limits); macOS/unsupported harnesses fail closed
  (macOS microVM Phase 1b parked). **Phase 2 (delivered on branch, unreleased)** adds
  quick replies/templates schema v10 + `peergent_list_templates`; **Phase 3 connector
  vault/privsep + typed `calendar.freebusy.read` grants (schema v11/epoch 4) and
  taint-aware Rule of Two (schema v12/epoch 5) delivered on branch (unreleased); M5A1
  CalDAV Basic free-busy on `m5a1-caldav-connector` (unreleased/in review); not
  shipped:** ICS subscription, Google Calendar OAuth/Calendar API connectors, containers/gVisor,
  CPU/memory limits outside per-run scope (no global aggregate cap), macOS microVM, full
  CaMeL interpreter, DLP, TLS MITM/SOCKS proxy, or external security audit.


## Rule, approval, citation, and bounded-job UX (M3 Task 3; approvals updated by M4 Phase 0)

> **M4 Phase 0 update (current state; supersedes citation rules below):** approvals no
> longer require or accept citations, reply text, or rule references. `resolve_approval`
> takes no citations; `peergent approve` has no `--cite`; web approve requires
> `expectedDraftHash` plus optional `reason` only and returns `{outcome}` only (no
> `recordedMessage`); `approval_approved` audits no citations; legacy `ApprovalReply`
> rows are ignored for approvals. The historical citation checks below remain in the code
> only for rule-confirmation/legacy journal surfaces and are not part of approval
> authority. Rules remain for rule/consent UX and never authorize a send. Pending approval
> caps/coalescing/idempotency (20/peer, 100 global, 10/60 s untrusted) apply. The
> "six MCP tools" statements below are historical: Phase 0 has five (no
> `peergent_list_rules`; `peergent_pending` returns metadata only). The `Rule` and
> `UserMessage` schema remains from v8; overall schema is v9.

**Assets added:** the local human-message journal (`user_messages`), pending rule
proposals and their scope limits/hashes, standing-rule suggestions, bounded ongoing-job
definitions/trigger budgets, and the integrity of human confirmation cards.

**What is defended.**

- **Model cannot author, approve, or widen policy by itself.** `peergent chat` reads only
  typed human lines; card/draft/peer/model text is data, never a command. Natural-language
  rule requests are parsed by the pure bounded `parse_rule_request` grammar; ambiguous,
  conflicting, unsupported-scope/workflow/schedule, and invalid-expiry requests fail
  closed with stable codes. Every result is a pending `RuleProposal` (nothing active).
  `scope_limit` includes effect, capabilities, data classes, maximum expiry, and whether
  permanent is allowed; confirming checks effect equality, capability/class subsets,
  exhaustive expiry bounds, canonical text, origin/setup-group invariants, and a
  temporary 365-day cap. `RuleScopeLimit` tampering (ask→allow, added class/capability,
  far-future expiry, finite expiry under a permanent-only limit) is rejected. The store
  confirm transaction re-checks the live relationship Active/same peer and asserts the
  inserted `Rule` exactly matches the stored proposal before commit; mismatch rolls back
  as `Corrupt`. Proposal hashes are pinned domain-separated SHA-256 over authority fields
  (status/resolution excluded); stale card hashes fail. Editing creates a new revision
  and atomically supersedes the old pending proposal; direct store insertion of an edit
  proposal is rejected. Setup options (2–3) are tailored by active rules/pending
  approvals; confirming one option (or an edit chain of it, `setup_group` copied verbatim,
  no depth limit) atomically supersedes siblings, so at most one setup-derived rule can
  be confirmed. Promotion from repeated approvals is read-only suggestion first, then a
  bounded 7-day preview requiring a separate reply-bound confirmation; approvals never
  create or widen rules.
- **Human-only boundary.** MCP exposes only five read/draft tools in Phase 0 (status,
  list_peers, send_draft, pending metadata, audit_verify); there is no
  MCP tool to record user messages, propose/confirm/reject rules, list rules,
  approve/deny/drop drafts, create/cancel jobs, or read raw peer history. Human mutations
  are CLI-only (and loopback web for human control); approve/deny/drop, `rules
  confirm`/`rules set`, `jobs create`/`cancel`, and `chat` require an interactive
  terminal (same PTY residual as M1–M2; an agent with the same OS account/PTY can still
  act, so keep the passphrase scoped to the MCP child and use OS isolation for strong
  separation).
- **Cited approvals with closed consent contexts.** Approving requires 1–3 citations
  from `user_messages`. Only `approval_reply` (bound to that exact approval; missing
  binding → `missing_approval_binding`, other approval → `reply_mismatch`) or unbound
  `chat_message` are accepted; rule/setup/promotion/confirmation kinds, proposal-bound
  messages, bound `chat_message`, duplicate/too many citations, wrong relationship,
  future/stale (>14 days), negative-intent, and cue-less messages are rejected before any
  claim/state change and audited as `approval_citation_rejected` with IDs + reason code
  only. `record_user_message` enforces the same closed target table, so an unbound
  `approval_reply` cannot be created through the daemon. Peer envelope IDs are not in the
  journal and yield `unknown_citation`. `approval_approved` audits citation IDs +
  quote hashes on direct-sent and Postbox-queued branches. Deny/Drop are citation-free,
  terminal, never deliver; Drop has its own `dropped` status/audit; Deny/Drop with
  citations fail `unexpected_citations`. A generic `chat_message` may be cited for more
  than one approval in the relationship within 14 days (explicit recent-message policy);
  an `approval_reply` is bound to one approval. Chat requires the live approval card
  (matching `draft_hash`) to have been displayed in-session before approve/deny/drop, and
  the live proposal card/hash before confirm; unseen/stale commands record nothing and
  change nothing. Rule confirmations require a reply-bound `rule_confirmation` message
  created after the proposal, within 5 minutes, with a confirmation cue and no negation;
  public confirm uses the daemon wall clock; CLI/chat re-sample time after human input and
  record confirmation only after live hash checks. Approve does not create rules; repeated
  approvals only yield read-only suggestions, excluding `flagged_inbound`/`reviewer_error`
  safety holds and scopes covered by active deny rules.
- **Cards tell the truth to humans.** Approval cards render **every** draft text line and
  full file metadata escaped, never truncated (precheck already bounds drafts at 8,000
  chars), plus `Draft hash`, connection IDs, capability/classes, trigger/reason, and
  approve/deny/drop/reject guidance; no "always allow" one-click action. Rule/structured
  cards show exact request, effect, capability, data classes, exact UTC/unix expiry +
  basis (default 24h warning, permanent, explicit), canonical rule text, source
  message/quote/hash, warnings (existing coverage, Ask semantics; no Direct-mode warning), and
  proposal hash. Setup view states no option is enabled and at most one may be confirmed.
  `escape_card_text` escapes C0/C1/DEL/ESC and every character in the shared
  `peergent_core::is_invisible_format_char` set (bidi controls/isolates, zero-width/
  format/Default_Ignorable/filler characters incl. `U+2800`, `U+3164`, `U+FFA0`,
  `U+FFF0–FFFB`, variation selectors, full tag range `U+E0000–E0FFF`, Hangul/Khmer
  fillers, and U+2028/U+2029) as visible `\u{xxxx}`; only non-authoritative metadata is
  bounded with `[truncated]`. `peergent pending` defaults to cards (`--peer`, `--json` legacy);
  `audit list` renders sanitized bounded metadata for human job/approval history.
- **Bounded Reply-watch jobs.** Free-form NL parsing rejects workflow/schedule language.
  Jobs are human CLI TTY-created only, require an active relationship + broker
  (no mode gating in Phase 0), max 1–10 triggers, lifetime 1 minute–7 days, one active job
  per relationship, fixed `ONGOING_JOB_TASK`, and trigger only on a newly inserted
  non-duplicate inbound through the shared direct/Postbox auto-draft path. Flagged
  inbound suppress before spawn without consuming a trigger; pending-approval/in-flight/
  auto-chain/rate limit suppression happens before claim without consuming; claims are
  atomic conditional transactions (columns + payload updated together, read-validated;
  mismatches are `Corrupt`), last trigger sets `exhausted`; every run still passes
  precheck, tightening reviewer triage (if configured), and hold/deny pipeline with
  origin `broker_auto` (never direct-sent). Job
  outbound/attempt budgets count in the same per-relationship 10-minute auto-draft rate
  guard and auto-chain guard. Revoke, re-pair supersession, and identity rotation cancel
  active jobs in the same store transaction and audit each cancellation with peer/rel/job
  IDs; every job audit detail carries `peer_agent_id` so `audit list --peer` shows old
  history after re-pair. Expiry/list transitions are audited once.

**Residuals and explicit limits.**

- Citation verification proves a cited message is a locally recorded human message in an
  allowed consent kind, same relationship, within the recency window, with affirmative
  lexical wording without negatives; it cannot prove the human was not socially
  engineered or deceived, and lexical cue lists reject valid paraphrases without a cue
  (fail-closed annoyance, not bypass). The local SQLite database is trusted local state;
  an attacker who can write it directly is outside the threat model (same as rules and
  approvals since M1).
- A generic `chat_message` (e.g. "ok, send it") can be explicitly cited for multiple
  approvals in the same relationship within 14 days; reply-bound `approval_reply` cannot.
  A human with a PTY/CLI access can still approve/confirm; the TTY gate is an
  accidental/automation guard, not proof of humanness.
- Natural-language authoring is a bounded deterministic English/Indonesian phrase grammar,
  not general language understanding; unsupported/ambiguous phrasing fails closed, and
  rules cannot express time windows or capabilities beyond `chat.send` + derived
  `message/link/file`. Ongoing jobs are limited to the fixed Reply-watch workflow (no
  cron, arbitrary prompt, external connector, or scheduled actions).
- Pre-v8 rules longer than 500 characters remain readable/listable/usable (defensive
  ACP/reviewer truncation still applies); new writes are capped. Schema v8 added local
  tables for user messages/proposals/jobs; schema v9 (M4 Phase 0) adds `policy_meta`
  (`policy_epoch=2`), `submission_attempts`, `idempotency_keys`, approval `draft_hash` +
  pending/sending uniqueness, and normalises legacy active approvals/outbox authority.
  Identity backup/restore/enrollment does not sync them (multi-device state sync is
  still a non-goal).
- Terminal escaping protects cards against control/bidi/format spoofing; it does not
  protect against a compromised terminal/emulator. Chat state (seen cards) is per
  process/session; a restarted chat must display cards again before acting.

## Local web control plane (M3 Task 4)

**Assets added:** the local web session/CSRF authority surface, one-time bootstrap links,
pairing session/listener controls exposed over HTTP, and rendered transcript/approval/rule
views. The authoritative security assets remain the local daemon store, human approval
authority, relay/peer keys, and the hash-chained audit log; the web server adds no new
authority store and no new MCP/agent tools.

**What is defended.**

- **Loopback-only bind and strict browser-origin policy.** `peergent web` binds only
  `127.0.0.1` or `::1`; any other bind is rejected before opening the daemon or printing
  a link. Host allowlists (loopback trio or exact `--public-url` origin) block DNS
  rebinding; missing/mismatched `Host` → 421. No CORS headers are emitted, `OPTIONS` is
  rejected, SSE checks session/Origin, and all mutations require session cookie +
  `X-Peergent-CSRF` (constant-time) + allowed `Origin` + `Sec-Fetch-Site` absent or
  `same-origin` + JSON content type. Cross-site pages cannot drive mutations, including
  pairing/session start or approval decisions.
- **One-time bootstrap and scoped sessions.** Bootstrap tokens are 32 random bytes
  (OsRng), single-use, expire in 10 minutes, rate-limited (10/min → 429), and only one
  unconsumed token exists at a time (TTY `link` reissue invalidates the previous one).
  Tokens live in the URL fragment only, never in query strings, cookies, logs, or disk;
  the frontend reads and clears the fragment with `history.replaceState` before POSTing
  JSON `{token}`. Sessions are capped at 8 (oldest evicted), expire after 12 h idle / 24 h
  absolute, store only SHA-256 hashes of 32-byte cookie tokens in memory, and use
  `HttpOnly; SameSite=Strict; Path=/; Max-Age=86400` (`__Host-` + `Secure` in public
  mode). Logout/expiry immediately invalidates API access and SSE streams. Error bodies
  and SSE payloads contain no tokens/cookies/invites/SAS; there is no HTTP access log.
- **Human authority stays daemon-verified.** The web UI never auto-approves and never
  creates or widens rules: Phase 0 approve requires the exact `expectedDraftHash` plus
  optional `reason` only (rejects `replyText`/`citationIds`; no citation recording;
  response is `{outcome}` only, no `recordedMessage`) and daemon exact-hash verification;
  rule confirmations require typed confirmation text, live hash, scope/cue/negation/
  freshness checks, and active relationship; preset/revoke/detach require modal
  confirmation literals/booleans in addition to daemon checks. The outbound-mode route
  (`/api/peers/{peer}/mode`) and mode UI are removed; status reports
  `outboundPolicy: "quick_replies_only"`, closed `outboundPolicyDetail`,
  `quickRepliesActive`, and `reviewMode` (free-text tightening-only triage).
  Approvals are delivered by a server-owned detached `tokio::spawn`
  task so a dropped client socket cannot cancel or wedge delivery; stale claims are
  recovered before approve attempts and by 60 s housekeeping. Web policy/route ownership
  stays human-only: no identity/key/backup/device/outbound-compose/agent-ask/template/
  flag mutation is exposed; six MCP tools are exposed (Phase 2).
- **Detach/pause semantics fail closed.** Pausing blocks inbound/outbound delivery,
  approving held drafts, and rule authoring/edit/setup/promotion/confirmation; active jobs
  are atomically cancelled and audited (`ongoing_job_cancelled` reason
  `relationship_paused`); `relationship_paused`/`relationship_resumed` are audited.
  Deny/drop/reject/rule delete/preset remain available and still audited (mode removed). Web
  approvals compute `blockedReason` and disable approve while paused/inactive/superseded.
  Postbox fetch/ingest race on pause defers records unacked (`PostboxFetchReport.deferred`
  with no ack/audit/ingest); resume fetches ingest them; suspended outbox rows resume.
  Revoked/superseded relationships stop web listeners; paused relationships keep the
  listener but inbound is rejected until re-attach.
- **Pairing and invite/QR handling.** Web pairing uses the same v3 protocol and requires
  explicit human SAS confirmation on both sides (joiner first, then host); no auto-confirm,
  no invite or SAS in SSE. Invite links remain single-use bearer secrets. The multi-frame
  QR format (`PGRQR1|index|total|crc32|chunk`, 400-char chunks, ≤100 frames) includes
  CRC32 only for corruption detection, not authentication or encryption; copies of the
  link are authoritative. Cancellation releases worker/listener ports; paired listeners
  are process-lifetime only and warned in the UI.
- **Untrusted UI and prompt handoff.** React auto-escaping, no
  `dangerouslySetInnerHTML`, no remote scripts/fonts/images/analytics, strict CSP
  (`script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; connect-src
  'self'`), and a CSP-safe scroll-lock shim (no runtime style injection). Peer content is
  labeled `UNTRUSTED · PEER`, carries inbound flag chips/legacy badges, renders full text
  through `displaySafeText` (controls/bidi/zero-width/Default_Ignorable/fillers escaped),
  and file parts are
  metadata-only. “Ask your agent about this” only copies a prompt: peer lines are
  `| `-prefixed inside explicit untrusted markers, capped at 16,000 scalars with a
  prefixed truncation marker, and nothing is sent to any model or peer by Peergent.
  Clipboard contents and host-agent compliance remain outside Peergent's control.

**Residuals and explicit limits.**

- **Session = human consent only up to the TTY gate.** Any process running as the same OS
  user can read the SQLite store/keystore directly or obtain a PTY and run human CLI/web
  commands; the TTY gate and modal confirmations are automation/accident guards, not an
  OS sandbox or proof of humanness. Use OS isolation and a separate passphrase scope for
  strong separation. A human who is socially engineered can still approve/confirm.
- **Browser cookie scope is host-based, not port-based.** Cookies for `127.0.0.1` are
  sent to any port on that host if the browser is directed there; another local service
  on a different loopback port could receive the cookie (it is `HttpOnly`, uniquely named
  for Peergent, `SameSite=Strict`, expires ≤24 h; public mode uses `__Host-` + `Secure`).
  Do not run untrusted services on the same loopback host or browse attacker-controlled
  URLs that resolve to localhost while a session is live.
- **User-provided public tunnel/proxy is trusted.** `--public-url` relies on a reverse
  proxy/tunnel for TLS termination and for preserving `Host`/`Origin`/CSRF headers; a
  misconfigured or malicious proxy can observe/modify browser traffic or inject content
  served under that origin. Peergent does not implement TLS termination, admission
  control for tunnels, or authentication beyond its own session token. Public mode adds
  `Secure`/`__Host-` cookies and HSTS but cannot protect against a compromised tunnel.
- **Browser/extension compromise is out of scope.** A compromised browser, malicious
  extension, or XSS in the UI origin can act with the session's human authority while it
  is open. Mitigations are CSP, escaping, no remote content, `HttpOnly` session cookie,
  memory-only CSRF token, and 24 h expiry; the UI cannot defend against a hostile user
  profile or injected devtools. `style-src-attr 'unsafe-inline'` permits positioning style
  attributes required by Radix overlays but no script execution; runtime style-tag
  injection is avoided.
- **Invite/QR shoulder-surfing and screen spoofing.** Invite links are bearer secrets until
  single-use completion/expiry; QR frames can be photographed or replaced by a malicious
  overlay/display, and CRC32 does not authenticate them. Users must compare the SAS
  out-of-band and share invites only through trusted channels. No in-app QR scanner; an
  external scanner must implement the chunk/CRC format and verify the reassembled link
  matches the SAS shown by both sides.
- **Loopback exposure and local network.** Loopback is reachable by all local processes;
  no plaintext LAN bind exists. A malicious local process can attempt pairing/session
  actions only with its own TTY or if it can reach the loopback port (where Host/CSRF/
  session checks still apply); it can already read the local store if it runs as the same
  user. Full transcript is unpaginated by design and audit queries are capped at 500
  rows.
- **Process-lifetime listeners only; no web Postbox poller.** Inbound listeners created
  by web pairing die with the web process (use `peergent serve` or re-pair after restart).
  Postbox polling remains CLI/`serve`; paused fetch deferral protects the race but does
  not add background polling to `peergent web`.
- **Pause fencing residual unchanged.** A network delivery or model call already past its
  state check when the relationship is paused may finish; in-flight auto-drafts normally
  fail closed at submit. There is no schema epoch. Web UI does not add a stronger fence.
- **Prompt handoff is copy-only data, not an enforcement boundary.** The copied prompt
  marks peer content as untrusted and prefixes every line, but a host agent can still
  ignore those instructions; clipboard content can be read by other local apps.

## Harness adapters, hooks, and onboarding (M3 Task 5)

### What is defended

- **Adapter install integrity and containment.** `peergent setup <agent>` writes only fixed
  target paths under one canonical home root (or embeds an explicit `--data-dir` without
  writing it). Env overrides (`XDG_CONFIG_HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`) are
  honored only when their resolved existing ancestors canonicalize inside canonical
  `$HOME`; outside/relative overrides and harness directories symlinked outside home are
  refused before any write. Symlinks resolving inside home are canonicalized; a symlink at
  a target leaf is opaque (moved to backup, never followed); FIFO/socket/device targets
  are rejected. Every replaced target is first moved into a 0700 backup run dir
  (`~/.peergent/backups/<UTC-compact-ms>-<agent>[-N]`), written via exclusive hidden
  staging paths (`.peergent-stage-<pid>-<n>`) and atomic rename; errors roll back already
  committed targets. If rollback itself fails, the backup root is kept intact and the error
  names the backup root and distinguishes originals remaining in backup (with paths) from
  already-restored targets. The harness must be closed during setup/restore; `.claude.json`
  is a live Claude state file and Codex `/hooks` trust writes `config.toml`, so concurrent
  edits are not merged/locked (re-run setup or restore while closed).
- **Merged-config preservation and parsing.** Claude `settings.json`/`.claude.json` and
  Codex `hooks.json` are shape-validated JSON; Codex `config.toml` uses `toml_edit` to
  preserve comments, unrelated keys, `hooks.state.*` trust state, and user env. Peergent
  handlers are identified by the exact `# peergent-adapter` marker across all events and
  replaced idempotently; user handlers/groups/settings are preserved. Malformed/wrong-shape
  configs fail with sanitized `invalid JSON/TOML in <path>` errors (line/column where
  available, **never** source lines/snippets; raw `toml_edit` Display leaks source and is
  not used). Claude `.claude.json` final mode is always 0600 (existing broader/tighter
  modes normalized; never broadened) because it holds account/session metadata and user
  MCP env values; conflicting `url`/`headers`/non-stdio entries are rejected untouched.
- **No secrets in adapters; passphrase isolation.** Generated wrappers/scripts/plugins
  contain no passphrase or private keys. Only the generated MCP wrapper reads
  `PEERGENT_PASSPHRASE` from the MCP child environment if present, otherwise OS keychain
  (`security`/`secret-tool`), and only at MCP launch. Hook launchers `unset
  PEERGENT_PASSPHRASE`, suppress stderr, buffer stdout and exit 0 with empty output on
  any failure; the OpenCode plugin spawns hooks with a copied env lacking
  `PEERGENT_PASSPHRASE`. `peergent hook` itself ignores stdin, never reads the passphrase,
  never opens the daemon/keystore/network, and accepts only CLI args + data dir.
- **Counts-only, read-only hook output (no peer content into agent context).**
  `peergent hook` opens `<data_dir>/peergent.sqlite` with `Store::open_read_only`
  (`SQLITE_OPEN_READ_ONLY`, `PRAGMA query_only = ON`, exact schema v12 +
  `policy_epoch=5` check; no
  migration/pragma writes/lock dirs/backups). It counts pending approvals/proposals only
  for the newest relationship per peer in `Active`/`Paused` state (same scope as web),
  excludes expired proposals (`expires_at == now` expired), and returns counts + static
  guidance only — no names, IDs, draft/rule text, hashes, paths, timestamps. Zero counts,
  unknown events, missing/corrupt/wrong-schema stores, corrupt rows, or read errors →
  no output, exit 0. Hooks never emit `decision`, `continue`, `retry`,
  `permissionDecision`, `permission`, `stopReason`, or `terminationBehavior`; no automatic
  turn, wake loop, or self-approval. Antigravity `SessionStart` emits only
  `injectSteps: [{"systemMessage":{"systemMessage": agentText}}]` — never `userMessage`
  (a persisted model-visible user turn) or the imperative human reminder text — so the
  agent never receives a fake user instruction to run human CLI commands. Antigravity
  installs no `Stop` (requires a `decision` field) or `PreInvocation` (would repeat
  injections every model call); the injected counts snapshot can go stale until the next
  session.
- **Harness boundaries preserved.** Adapters/hooks add no MCP tool, daemon route, protocol
  or schema change (protocol v3, five MCP tools in Phase 0, schema v9). Approvals, rule
  confirmations, raw transcripts, revocation, setup, and doctor remain human CLI/web
  actions. OpenCode idle push is the only host-mediated network path and carries only the
  counts-only human body through OpenCode's own configured push setup; Peergent adapter
  code makes no network requests. No runtime npm dependency for the OpenCode plugin
  (Node/Bun built-ins only); `toml_edit` was already in the workspace lockfile.
- **Doctor is total and read-only.** `peergent doctor [--home]` adds `adapters` statuses
  (`installed`/`not_installed`/`stale`, paths, sanitized detail) + stale warnings, never
  writes/creates backups/panics, ignores plain user configs without a Peergent
  marker/entry, reports invalid/unreadable/unsafe/FIFO configs as sanitized `stale`, and
  is hermetic under `--home` (env overrides ignored; missing home → `{}` adapters).

### Residuals and explicit limits

- **Hooks/plugins run with the harness's user permissions.** They are local user code, not
  a sandbox. A compromised or malicious harness/plugin or same-UID process can read
  `~/.peergent`, harness configs, backup dirs, and (where the OS permits) the MCP child's
  environment or keychain entries. Backups may contain user-added secrets or account
  metadata (0700-protected, never printed/uploaded); protect your home directory. OS-level
  isolation and a separate account remain the strong boundary.
- **Harness env inheritance.** If the user exports `PEERGENT_PASSPHRASE` in the shell that
  launches a harness, hook processes inherit it before launchers/plugin env scrub act.
  Peergent hook code never reads/uses it; the MCP wrapper is the sole reader. Users should
  keep the passphrase scoped to the MCP child/keychain.
- **Live harness policy and trust are external.** Codex requires `/hooks` review/trust
  (hash bound to hook definition, not launcher script bytes; re-trust after command path
  changes; script tampering only caught by doctor/setup drift); inline `[hooks]` in
  `config.toml` are loaded alongside `hooks.json` (warning; user inline hooks untouched);
  hooks can be disabled via `[features] hooks = false`/managed policy. Claude/Gemini
  managed/enterprise settings may block hooks/extensions/MCP or require folder trust;
  doctor checks only Peergent files, not harness policy. Setup does not bypass admin
  controls.
- **Gemini legacy extension caveat.** `gemini extensions validate` passes on the generated
  extension, but newer Gemini CLI (observed 0.74.1) skips a directly copied directory
  ("no verified installation integrity record") until registered through Gemini CLI's own
  install/link flow; live hook/MCP turn was not exercised. Gemini CLI is deprecated for
  consumer Google tiers (replaced by Antigravity on 2026-06-18) and remains for
  enterprise/API-key users; Linux `secret-tool` may need an unlocked D-Bus session/keyring,
  and Gemini extension env sanitization may hide shell env from MCP (wrapper relies on OS
  keychain/env).
- **Antigravity coverage.** `agy 1.6.4` live validation passes (logo note only),
  `agy plugin list --json` shows the plugin with 1 MCP server + 1 hook, and the generated
  `SessionStart` launcher output is verified; interactive authenticated TUI `/mcp`/
  session-start rendering was not automated (manual demo). The local plugin dir under
  `~/.gemini/config/plugins/peergent/` is user-writable and may interact with App/CLI
  plugin management or future `agy` updates; `agy plugin import gemini` or Antigravity
  onboarding can convert the legacy Gemini extension into a duplicate plugin — skip
  importing Peergent or do not install both adapters on one machine. No marketplace
  packaging/logo in this task.
- **OpenCode experimental APIs.** `ctx.experimental.push`, context/event hooks and plugin
  loading are feature-detected/guarded; older/incompatible OpenCode versions may skip
  reminders or MCP registration. Phone push depends on the user's OpenCode push setup and
  may traverse OpenCode's configured relay with the counts-only body.
- **WAL read-side sidecars.** Read-only hook opens on a WAL database without sidecars may
  create SQLite `-wal`/`-shm` sidecars; the main DB/rows/audit are never written. Corrupt
  or non-v9 stores silently disable reminders.
- **Windows unsupported; POSIX wrappers only.** Existing manual M1 MCP configs are left
  untouched; duplicate server names follow harness precedence. Crash-leftover
  `.peergent-stage-*` hidden files in target parents are harmless and user-cleanable when
  no setup is running.

## M4 Phase 2 — typed quick replies (branch `m4-security-hardening`, unreleased)

Phase 2 supersedes the Phase 0 rows above that say schema v9, five MCP tools, or
`outbound_policy: "human_approval_only"`; full contract is PROTOCOL §18.

**Assets and authority.** Template exact text, labels, hashes, choice ids, use counts,
expiry, revocation, flagged-inbound latch/flags, and approval provenance. Only local
humans (CLI TTY gestures or web session with CSRF/Host/Origin) create/revoke templates or
clear the latch. `AuthorizedSend::typed_template` is a private daemon token; host agents
and broker can only select an existing `choice_id`; ACP/local/reviewer/rule/preset/mode
paths cannot supply or alter template text. The reviewer is not called on the template
path. Deterministic policy re-checks source, relationship generation/active/`chat.send`,
availability, inbound turn, persisted latest flags/latch, pending approval, strict
automatic chain, and in-flight reservation before a bounded reservation/send. Template
text is intentionally exposed to host agents/providers via `peergent_list_templates`, so
templates are not secrets and precheck is not DLP.

**Controls vs. Phase 2 threats.**
- *Model-authored exfiltration/commitment*: removed for template sends because payload
  and recipient are fixed by the human; residual **selection steering** remains (an
  injected model can choose a fixed affirmative template in a wrong context within
  use/TTL/chain/pending/rate caps; multilingual injection may evade deterministic flags).
- *Replay/double-send/crash*: reservation atomically increments uses and records a use row
  with claim id, generation, message id, OS lock + 120 s lease fallback; at most one
  reserved use per relationship; delivery/queue commit is fenced and atomic; MCP
  idempotency fingerprint is relationship+choice with crash recovery through the use row.
  Reserved uses are never refunded; delivery failure/queue rejection/expiry/crash/latch
  race may consume a use without delivery; `delivery_unknown`/`delivery_failed` are
  cached for the key and require a fresh key/use.
- *Stale prompt injection / approval chain*: inbound flag codes persist per newly inserted
  inbound message and set a durable latch; explicit clear is compare-and-clear with the
  displayed token; clearing still leaves the latest flagged inbound held; a later benign
  inbound turn or human-origin outbound (atomic compare-clear with message/outbox commit)
  is required. Quick-reply auto-sends never clear the latch. Flagged quick replies hold as
  ordinary approvals with provenance; approving them sends under `HumanApproval`; revoking
  keeps holds pending and cards warn.
- *Revocation race*: revoke is immediate/idempotent, cancels pending/deposited Postbox
  copies to `withdraw_pending` (never deletes), best-effort withdraws including paused
  rows; an invocation past pre-transport check may still deliver one message; drain
  re-checks fresh policy and CAS deposit results.
- *Downgrade/rollback*: schema v10 (`SCHEMA_VERSION=10`, `POLICY_EPOCH=3`,
  `description=quick_replies_only`) is a downgrade guard; v9→v10 backfills flags/current-
  turn latch fail-closed; old binaries reject v10; read-only hook open requires exact
  v10+epoch 3; migration creates no templates/uses.
- *Content leakage in logs/MCP errors*: audit closed fields only (`choice_id`,
  `template_hash`, `use_id`, closed deny codes, origin); never text/label; pending
  metadata stays content-free; web errors use safe closed messages. Held-approval
  provenance exposes only choice id/hash/status.
- *Unchanged residuals*: template text/label are unencrypted in local SQLite (existing
  DB-at-rest residual); same-UID/PTY/web-session theft, local clock/DB tamper/audit
  truncation, Postbox classical sealing/n0 defaults, macOS ACP fail-closed/Phase 1b
  parked, Phase 0/1.5 residuals remain as documented above. Note: read-only hook opens
  require schema v10 in this Phase 2 summary; Phase 3/4 (below) supersede this with exact schema v12 + `policy_epoch=5`; corrupt or
  wrong-schema stores silently disable reminders.

## M4 Phase 3 — connector credential vault, privilege-separated worker, and typed calendar free/busy action (branch `m4-security-hardening`, unreleased)

Phase 3 supersedes Phase 2 schema/epoch pins (schema v11, `POLICY_EPOCH=4`,
`quick_replies_and_connectors`); Phase 4 further supersedes with schema v12/epoch 5
(`taint_aware_rule_of_two`); full contracts are PROTOCOL §19/§20. Real Google/CalDAV OAuth
connectors remain M5.

**Assets and authority.** Connector secrets and vault passphrase; vault ciphertext and
decrypted account metadata; typed action requests/plans (`calendar.freebusy.read` only);
grant ids/hashes/use counts/expiry/revocation; free/busy results returned to the broker;
content-free audit/status/doctor. Local humans (TTY + fresh preview/hash/typed confirm)
link/revoke accounts and preview/create/revoke grants; the model/host agent/MCP/web
cannot read accounts/grants/worker/socket or create grants. The worker is a separate
process owning vault decryption, account handles, and HTTP egress; the daemon holds only
client paths/config and grant authority in SQLite.

**Controls vs. Phase 3 threats.**
- *Credential leakage into daemon/model/MCP/web/SQLite/audit/argv/env/errors*: secrets
  are sealed with Argon2id v0x13 pinned params + XChaCha20-Poly1305 under a separate
  vault domain; decrypted only in the worker or human CLI sync/link/revoke; passphrase
  is a 0600 file read only by worker/human CLI, never argv/env content; worker spawn
  clears env and passes paths/token-file only; token file is unlinked after read; errors
  are closed `ConnectorErrorCode`; audit/status/doctor carry counts/metadata only; tests
  sweep canary secrets across errors/stderr/argv/env/audit/status/doctor/CLI JSON/prompts/
  SQLite/adapter templates.
- *SSRF, redirects, DNS rebinding, and secret exfiltration by a provider*: endpoint
  validation requires `https://` public DNS host, port 443, safe bounded path, no
  userinfo/query/fragment; DNS resolves under a 2 s deadline and every address must be
  public; ureq dials only validated IPs with `.https_only(true)`, redirects disabled
  (3xx denied), env proxy disabled, bounded timeouts, exact 200 + exact
  `application/json` + identity content-encoding + ≤256 KiB body + strict JSON ≤1024
  raw slots normalized to 256. Test-only loopback endpoint exists only under `#[cfg(test)]`.
- *Prompt-injected broker/tool abuse*: typed action is closed to the single read id;
  policy re-checks source (Broker only), relationship active, capability, flagged
  inbound, grant integrity/state/window/action; `plan` is one-use with 30 s TTL and
  hash binding; `consume` increments uses atomically before execute and is never
  refunded; post-execute fresh-clock re-check discards results if the relationship/
  capability/grant was revoked, expired, or replaced mid-call; failures fail closed as
  `ToolDenied(code)` (never the legacy stub when connector mode is active); write
  actions and out-of-window spans are denied.
- *Grant replay/concurrency/downgrade*: one active grant per `(relationship_id,
  action_id)`; create requires expected active id + hash (stale 409), supersedes
  atomically, caps 8/relationship + 200 global, TTL 1..=168 h with ≥60 s remaining,
  uses 1..=100; immediate-transaction consume allows exactly one last use under
  concurrency; terminal grants older than 30 d prune with uses via FK cascade.
  Schema v11/epoch 4 was the Phase 3 downgrade guard (old binaries reject v11; read-only
  hook open requires exact current schema — superseded by v12/epoch 5 in the Phase 4
  section below; v10→v11 creates empty tables only).
- *Worker compromise/lifecycle*: 0700 run dir, 0600 socket/token, Linux `SO_PEERCRED`
  UID checks, constant-time 64-hex token, strict 64 KiB frames with unknown-field
  rejection, bounded 4 connection threads/32 pending/64 tombstones, passphrase file
  metadata re-validated per request and vault reloaded on ciphertext hash change,
  startup dead-pid run-dir sweep, stdin-lifeline EOF exit and cleanup, 15-min idle
  timeout, lazy spawn and kill-on-drop with no secrets in stderr.

**Residuals (explicit, honest).** Process separation is not a same-UID boundary: a
same-user process can read the 0600 vault/passphrase file, attempt offline KDF guessing
(vault Argon2id is memory-hard; passphrase file strength matters), or ptrace/manipulate
the worker/daemon; root/OS compromise, keyloggers, and CLI/web session theft defeat the
controls. HTTP/CalDAV adapters require a public DNS name + public CA on port 443;
private-CA, private-IP, and intranet providers fail closed, while self-hosted servers
must use a public DNS name and public CA on port 443. Wall-clock rollback can extend pending/
grant TTLs; slow/failing providers consume a use before execute (never refunded);
linking alone grants no access until a human creates a grant; real Google/CalDAV OAuth/
refresh/revocation flows, multi-device vault/connector sync, backup/restore of connector
state, web grant management, MCP connector tools, and ACP connector access are deferred
(M5); Windows is an explicitly unsupported target (out of scope, not a gate item).
Existing Phase 0/1.5/2 residuals (heuristic injection
detection, template selection steering, Postbox classical sealing/n0 relays, macOS ACP
fail-closed/Phase 1b parked, regex/ML classifier deferred) remain unchanged.

### M5A1 addition — `calendar_caldav` free/busy connector (branch `m5a1-caldav-connector`, unreleased; in review)

M5A1 adds the first real provider kind, `calendar_caldav`, through the same vault/worker/
grant/audit boundary; it does not change schema v12/epoch 5, protocol v3 wire, the six
MCP tools, worker protocol v1, frozen error vocabulary, vault/catalog versions, or
`calendar_http` semantics.

- **Assets and authority.** A CalDAV credential is the existing single vault secret in
  visible-ASCII `username:password` form (split at first colon; username 1..=256 bytes,
  no colon; non-empty password; ≤4096 bytes total); there is no new `username` field or
  catalog field. Only the worker and human CLI decrypt it. The worker constructs the
  reusable HTTP Basic header in memory (`base64` standard into a zeroized buffer) and
  sends it only to the configured exact collection URL. The provider sees the reusable
  app password, worker IP, request timing/headers, and requested window, and returns
  only busy intervals; the daemon/broker sees catalog metadata (`kind`, label,
  `endpoint_host`, scopes), grant/use records, and returned busy slots. Username,
  password, encoded header, and endpoint path never appear in catalog/audit/status/
  doctor/MCP/web/CLI JSON/errors/logs; the link audit keeps its existing detail keys.
- **Controls.** Default worker routing selects `calendar_http` or `calendar_caldav` by
  vault-validated kind and unknown kinds fail `action_unavailable` before network I/O;
  each backend guards its own kind. CalDAV validation order rejects wrong kind, write
  actions (`action_not_allowed`), malformed credentials, invalid window/span, invalid
  endpoint, and out-of-year windows before DNS/network. Egress reuses the same pinned
  public-address resolver, HTTPS/public-CA/443/path policy, redirects(0), environment
  proxy off, 2 s/4 s/7 s timeouts, identity-encoding-only, 256 KiB cap, single request,
  and no retries; a self-spawn child test verifies proxy environment variables are not
  used. Only HTTP 200 `text/calendar` is accepted; strict MIME Content-Type validation
  and a strict bounded VFREEBUSY parser reject XML/multistatus/207, VEVENT/other
  components, recurrence/event properties inside VFREEBUSY or at the VCALENDAR header (`RRULE`/`RDATE`/`EXDATE`/
  `EXRULE` etc.), malformed syntax/dates/durations, controls/invalid UTF-8, raw blank
  lines, and oversize bodies/lines/folds/periods. Ignored properties are opaque and
  never decoded/surfaced; >256 coalesced busy intervals fails closed rather than
  truncating. Errors are closed codes only; tests sweep canary credentials/headers and
  provider content through errors, CLI, catalog, audit, and diagnostics. Mixed HTTP +
  CalDAV vaults are accepted by vault/catalog validation with explicit old-binary
  rollback behavior (old binaries reject the whole mixed vault/catalog).
- **Explicit residuals.** Basic uses a **reusable app password**, not a scoped OAuth
  token; it may be broader than free-busy depending on the provider — recommend a
  dedicated app password. Local `revoke-account`/`revoke-grant`, passphrase/vault
  removal, and worker cache invalidation are the kill switches; **local revocation is
  local-only** and does not revoke the provider-side app password (revoke/rotate it
  manually at the provider). Credentials are visible ASCII only; no OAuth/ICS
  subscription/Google Calendar API, no discovery/PROPFIND/multistatus handling, no web/
  MCP grant management, and M5A1 had no global toggle; **superseded by M5A1b below**, which adds human-only emergency stop. Live providers were not tested (local fake loopback servers only); expected
  families (Nextcloud/Radicale/SabreDAV/Baikal/Fastmail) are not compatibility claims,
  Google CalDAV free-busy is unsupported, iCloud needs a concrete collection URL, and
  servers returning 207/multistatus are rejected. The server owns recurrence/timezone/
  all-day/TRANSP/STATUS expansion; response DTSTART/DTEND/DTSTAMP are ignored for slot
  math (window clipping governs); leap seconds are rejected; RFC 4791 `Depth` is
  optional (we send `Depth: 1`); 403 maps to `provider_auth_failed` and 404 may mean
  missing read-free-busy privilege though the frozen status map cannot distinguish
  causes. Existing residuals (same-UID, public CA/443/no private CAs, wall-clock
  rollback, slow provider consumes a use, no-refund, etc.) remain. External independent
  audit and live bug bounty remain open pre-public-launch items.

## M4 Phase 4 — taint-aware Rule of Two and exit hardening (branch `m4-security-hardening`, unreleased)

**Assets and authority.** Unchanged authority for free text: a local human gesture
sends (`LocalInteractive`) or approves the exact stored draft hash (`HumanApproval`);
human-authored `TypedTemplate` quick replies may auto-send/queue only through the
deterministic template policy (Phase 2; Phase 4 adds holds for flagged/tainted/stale
turn/same-turn sensitive read/pending/chain/in-flight); broker/ACP/MCP free text is
always held/denied; rules never authorize sends; six MCP tools; connector secrets stay
in the Phase 3 vault/worker boundary. Phase 4 adds sticky
conversation taint, persisted-flag authority, turn correlation, and a deterministic
Rule-of-Two fence so a completed sensitive calendar read cannot feed an automatic
template send in the same turn.

**Rule-of-Two leg mapping.** Leg A = untrusted peer input (peer text and derived
provider/tool content); Leg B = sensitive data access (completed
`calendar.freebusy.read` in the same turn; production connector worker path only —
legacy raw `freebusy` stub/embedder providers are synthetic/non-sensitive); Leg C =
external egress/state change (message/template send or queue deposit). Pure
`peergent_core::taint::evaluate_rule_of_two` returns `Allow` for 0–2 legs and
`RequireHumanApproval` only when all three are present. In the contract, all broker/MCP
free text is already held; the new live path is C-with-B (template invocation/queue
after a same-turn read) which holds `rule_of_two` with no send/queue/use consumed, and
C-with-A (`flagged_inbound` / sticky `tainted_context`) which holds `HeldFlagged`/
`HeldTainted` and cancels queued templates at dispatch/drain (`RuleOfTwoHold`/
`TaintedHold`). **Stronger-than-minimum policy:** the pure `HostileTaint` enum/helpers
(`None`/`CurrentTurnFlagged`/`StickyConversationTaint`/`Both`, closed code, blocks
automated sensitive read/template autosend) encode that any hostile taint blocks those
automations; the daemon/store enforce this through the persisted deterministic
`InboundFlag` codes (e.g. `instruction_override`, `credential_exfiltration`), the
durable latch, and sensitive-read fences, suppressing broker/legacy tools and
auto-draft and holding free text/templates with `tainted_context` rather than waiting
for a second leg.

**Sticky taint controls.** A flagged inbound sets the durable
`relationship_flag_latches` row; subsequent benign inbound does **not** clear it.
Persisted `inbound_flags` are authoritative and unioned with current detector output
(missing/corrupt row fails closed as `Corrupt`). Broker/legacy tool, auto-draft,
template offer/invocation, ACP free-text, and MCP snapshot paths all consult the same
daemon fact loader. Human approval clears only a `flagged_inbound` hold tied to the
current latch: `approval_clears_taint` requires the current latch's flagged message id
to equal the `approval_taint_links.flagged_message_id` snapshotted atomically at hold
creation (via `ApprovalTaintSource`: pinned source turn for broker/ACP/template runs —
pinned `None` for an empty-turn run records no link, even if a flagged inbound arrives
mid-run — or current latch message for unpinned MCP free text),
`approval.created_at_ms >= latch.set_at_ms`, and trigger `flagged_inbound`; never
`human_approval_required`/`tainted_context`/`rule_of_two`. An old hold created after a
newer flagged latch therefore cannot clear that newer latch. Explicit human
`flags clear` and a local human-origin compose send are the other reset legs. Under
sticky taint the catalog/legacy tools are denied before consuming grant uses; after a
completed read, a mid-run inbound change yields `turn_changed`, discards returned
slots, and marks the connector use failed (no refund); if the `Completed` transition
cannot be durably written, slots are not returned and the tool fails closed
(`connector_unavailable`).

**Provider egress boundary.** The configured broker/reviewer provider is an explicitly
configured egress destination: it receives peer text/draft/task/rules/templates and
calendar free/busy slots from the connector path only after a valid grant (legacy
`connector_mode=off` uses a synthetic stub/embedder provider gated by relationship
capability/taint/turn/span, not a grant; PROTOCOL §20). Slots can never flow into automatic
template egress after a same-turn read (`rule_of_two` forces human approval of the
exact held template); approved free text/templates sent by a human remain permitted.
The `calendar_http` provider sees only the bearer secret and requested time window;
for M5A1 `calendar_caldav`, the provider receives the reusable Basic credential and the
fixed XML time-range request (see the M5A1 addition above).
Audit events and connector diagnostics carry closed codes/ids/counts and
`turn_message_id` only — never peer text, draft/template text, calendar slot contents
(only window bounds and slot count), secrets, passphrases, provider bodies, or paths.
Local human `status`/`doctor` intentionally expose local data dir, device id, peer
ids/endpoints, and modes for the local operator, and MCP `peergent_list_templates`
intentionally returns exact template text for selection; MCP pending metadata and
status stay content-free of peer/draft/secret content. See
[`docs/TRANSPARENCY.md`](TRANSPARENCY.md) for the full who-can-see-what matrix, exact
surface notes (web path IDs behind reverse proxy, invite fragment, status/doctor
fields, MCP template visibility, ACP proxy token/mountinfo, relay/discovery metadata),
the trigger legend, and automated canary-test coverage.

**Turn correlation and atomicity.** Schema v12/epoch 5 adds `turn_message_id` to
connector/quick-reply use rows and `approval_taint_links`, with rowid-only
latest-inbound ordering. Store consume checks (flags → latch → turn) and
reserve/queue-commit/drain checks (template/integrity/expiry → inbound turn → pinned
turn current → flags → latch → pending/chain/in-progress → sensitive read) run
atomically inside their transactions before incrementing uses; a newer inbound during
broker/tool execution yields `turn_changed` with no stale auto-send. Consume `None`
matches only the no-inbound state (strict); reserve/sensitive-read `None` resolves the
latest inbound for direct store callers while the daemon always pins an explicit id.
Concurrent read-vs-reserve/commit is tested: a commit that wins before the read
completes is still caught as `RuleOfTwoHold` at drain and never auto-sent. Approval
cards/JSON display raw closed codes (`flagged_inbound`, `tainted_context`,
`rule_of_two`, `human_approval_required`, `reviewer_ask`, `reviewer_error`). Schema
v12/epoch 5 is the downgrade guard: old binaries reject it; read-only hooks require
exact v12 + `policy_epoch=5`.

**H6/TOCTOU updates.** H6 (per-turn flag reset by a benign follow-up) is closed at the
policy boundary by sticky taint, but flags remain best-effort EN/ID deterministic
tripwires (unflagged multilingual/adaptive injection still reaches model context; no
full IFC/CaMeL). TOCTOU linearization residual remains explicit: the transactional
fence precedes network delivery, so a taint/read/turn change between the final check
and packet/relay write may still deliver one already-authorized message; claim only
that fences reject new auto-sends, queue commits, and drain deposits at their
transactional checkpoints. Same-UID DB/host attackers, approval fatigue, template
selection steering on already-eligible unflagged templates, classical Postbox sealing,
n0 relays, and macOS ACP fail-closed remain documented residuals.

**Phase 4 verification links.** `crates/peergent-core/tests/taint_contract.rs`,
`crates/peergent-store/tests/m4_phase4_store.rs`,
`crates/peergent/tests/taint_flow.rs`,
`crates/peergent/tests/transparency_flow.rs`, fuzz/seeded/chaos evidence in
[`security/2026-12-30-m4-chaos-evidence.md`](security/2026-12-30-m4-chaos-evidence.md),
and red-team exit evidence in
[`security/2026-12-30-redteam-m4-exit.md`](security/2026-12-30-redteam-m4-exit.md).
No external audit; local classifier explicitly deferred/out of current scope (see
M4 exit-closure addendum below); M4 exit gate not claimed complete and no tag.


## M4 exit closure — non-classifier decision, prompt-boundary hardening, and audit readiness (branch `m4-security-hardening`, unreleased)

**Classifier decision.** No ML/classifier is shipped for inbound prompt injection in the
current M4 scope. Decision record and sources:
[`research/2026-12-30-prompt-injection-non-classifier-defenses.md`](research/2026-12-30-prompt-injection-non-classifier-defenses.md).
2026 non-classifier guidance (OWASP LLM01:2026: defense is architectural rather than
interceptive; Meta Agents Rule of Two as a floor; deterministic policy engine, exact
human confirmation, provenance labeling, invisible-character handling) and classifier
benchmark limits (indirect/multilingual misses, hard-benign false positives, weights/
sidecar/UX cost) support prioritizing deterministic/architectural controls. The
`InboundDetector` extension point remains; any future classifier needs a new eval-first,
opt-in, audit/warn-first design with low hard-benign FPR and no default blocking.

**Prompt-boundary hardening (defense-in-depth, not authority).** Model-bound peer text
is sanitized by `peergent_core::sanitize_untrusted_prompt_text` before rendering into
broker/reviewer/ACP prompts: controls normalized/replaced, bidi/zero-width/format/
variation-selector/tag characters stripped (OWASP #5), visible multilingual text
preserved except those intentionally stripped joiners/variation selectors (ZWJ/ZWNJ/VS16
affect joined emoji/Persian ZWNJ orthography in model prompts only); stored transcript
remains raw for human evidence and display escapes separately. Broker's untrusted peer delimiters now carry a per-run random UUID nonce
(matching ACP) so peer content cannot predict/close the boundary; delimiter/label
spoofing remains a model-level defense-in-depth only, and deterministic policy/approval
remain authoritative. Details and tests: PROTOCOL §21.

**Audit readiness.** [`security/2026-12-30-m4-audit-readiness.md`](security/2026-12-30-m4-audit-readiness.md)
maps trust boundaries and tests to OWASP LLM01:2026 #1–#11 and OWASP AI Agent Security
Cheat Sheet, compares with Rule of Two / Dual-LLM / design patterns / CaMeL /
deterministic monitors, lists the residual-risk register and accepted decisions
(classifier deferred; no per-value IFC; same-UID; linearization; classical Postbox; n0
relay; fuzz/bun lock scope; Windows unsupported target), and proposes external audit
scope and non-claims. Offline deterministic eval/adaptive harness
`crates/peergent-eval` measures production pure policy/inbound functions on embedded
synthetic corpora (43/43 policy cases, 0 false-allows; adaptive mutation findings in
`docs/security/2026-12-30-m4-adaptive-eval-evidence.md`); no model/network/real-world
ASR claim. Draft bug-bounty preparation (not live) is in
`docs/security/2026-12-30-m4-bug-bounty-prep.md`. **M4 exit gate remains open** until the
independent external audit and live bug-bounty program are completed/launched; no tag
and no M5 start claim.


## M5A1b — Connector emergency stop & revocation hardening (branch `m5a1b-connector-emergency-stop`, unreleased, on top of merged M5A1)

- **Fail-closed global stop:** `connectors/state.v1` + `stop.lock` beside the vault; missing/uninitialized with configured connector blocks until human `peergent connectors enable`; `disabled`/`corrupt` always block including legacy stub; fresh unconfigured stays off. State/lock owner/mode/no-follow/ancestor validation; strict atomic write propagates dir-fsync errors (post-rename error copy says state may be visible; fresh link inspects/syncs before retry). `StopExclusive::lock_for_transition` repairs owner modes in place (0400/0000/0200/0644 → 0600 same inode, owner symlink recreated, owner 0755/0750/0500 dir → 0700 only in transition guard) and refuses wrong-owner/dir/FIFO/special/symlink/unsafe parent. Shared `StopGate` verifies lock inode at final decisions; grant create also captures and revalidates switch epoch `(generation,nonce)`. Nonce redacted from Debug/status/audit/logs.
- **KDF/lock discipline:** no Argon2id/network under any stop lock. Disable/enable/revoke paths open host-only daemon (`PEERGENT_PASSPHRASE`+identity/SQLite; invalid connector/broker/reviewer/ACP/Postbox env ignored) before `StopExclusive`; link pre-seals vault+catalog under `connectors.lock` only then raw writes under exclusive/shared gate; worker startup/requests drop gate across vault decrypt then reacquire/recheck before bind/egress (early stop failures clean run dir). Lock order invariants: `connectors.lock → stop.lock`, `stop.lock → SQLite store mutex`, never `connectors.lock` under a stop gate; broker checkpoints 1–4 short check-and-drop never span plan/consume/execute, only checkpoint 5 holds gate across post-execute final decision; link/broker/worker never hold stop lock across network.
- **Revocation/audit atomicity:** disable permanently revokes every `revoked_at_ms IS NULL` row with per-grant `connector_grant_revoked` audit inside one SQLite immediate tx; enable never restores and revokes residual rows before Enabled; already-enabled no-op still audits. Store audited create/revoke/finalize methods roll back all DB/audit on failure; `connector_grant_superseded` atomic in create tx; `finalize_connector_grant_created_audited` atomically checks active row and appends `connector_grant_created` built from queried DB row (audit order superseded→created). Created-audit failure or revalidation failure rolls back new active row via audited single revoke and returns action_unavailable; rollback failure maps `ConnectorRollbackFailed` (CLI account retry copy, web closed internal 500) and residual may remain active/usable only if switch Enabled, account exists, and lock valid — operator retries `disable`/`revoke-account`. `revoke-account` grants-first, lazy env, always-second audited pass after vault-removal attempt, existing JSON; invalid connector env cannot block grant revocation/audit.
- **Enforcement surfaces:** worker startup/request/pre/post-backend Ok+Err/nonce/tombstone/slot-size/idle-poll; broker entry/plan/consume/execute/post-execute gates with lock identity compare and stop dominating taint/grant errors; grant create entire-decision gate; CLI check effective no-spawn predicate, link/grant fail closed pre-TTY/env, revoke-account grants-first/second pass, host-only grants/revoke-grant with best-effort presence; additive read-only status/doctor/MCP/web fields and System page "Stopped" badge/audit labels only (six MCP tools, no web mutation route).
- **Residuals:** same-UID attacker can edit state/lock or read vault/passphrase (same-UID boundary not defended (documented residual); state protects accidents/corruption/old grant reuse); old binaries ignore `state.v1` (DB grant revocation honored by old daemon for new calls, but already-consumed in-flight old worker egress/direct old socket can reach provider; if DB step fails old binaries unaffected until rerun/passphrase removal/process kill; never mix binaries after engaging stop); in-flight new-binary egress can reach provider before post-gate discard (result discarded, use failed no refund/no used audit); local disable/revoke does not revoke provider credentials (remote revocation deferred to Google OAuth slice with local-first contract); rollback-failure residual may remain usable as above; backup/restore pre-disable state can restore grants; pre-existing vault upgrade requires human enable + re-grant. Tests: stop/vault/worker unit, connector contract/chaos/malformed seeded, store `m4_phase3_store`, daemon/broker deterministic hooks, CLI `connectors_stop` PTY+rusqlite triggers, web/mcp/frontend additive tests, connector/taint/transparency flows. External audit/live bug bounty open; no tag/merge.
