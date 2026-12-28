# Security Policy

Peergent is an alpha-stage security project: the latest release is `v0.1.0-alpha.2`
(M1 + M2 Tasks 1–6), and `main` now implements **M3 Task 1 — protocol v3 hybrid
post-quantum cryptography** (tag `v0.1.0-alpha.3` is reserved until the M3 exit gate).
We take security reports seriously and welcome responsible disclosure.

## Reporting a vulnerability

Please **do not open a public issue** for suspected vulnerabilities. Instead:

- Use GitHub's private vulnerability reporting on `github.com/mavec-ai/peergent`
  (Security → Report a vulnerability), or
- Contact the maintainers privately via the repository's security advisory channel.

Include:

- affected version/commit,
- a clear description of the issue and impact,
- reproduction steps or a proof of concept (if safe to share),
- any suggested mitigation.

We aim to acknowledge reports within a few business days. Please allow reasonable time
for a fix before public disclosure.

## Scope

In scope (M1 + M2 Tasks 1–6 + M3 Task 1; protocol v3, store schema v6, envelope v3):
- pairing protocol and invite handling (single-use expiring signed multi-endpoint `prg3`
  invites, maximal 32 KiB code cap, hybrid Ed25519 + ML-DSA-65 signatures, atomic consume,
  v2 `prg1`/payload rejection, channel-auth-ordered pairing, SAS v3, pre-SAS replacement
  warnings);
- hybrid PQNoise TCP (`Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256` via clatter +
  ML-KEM-768 adapter, hybrid static-key pinning before msg3, frame caps, panic boundary),
  iroh QUIC/TLS 1.3 with mandatory `X25519MLKEM768` group enforcement immediately after
  handshake and ALPN/exporter `/3`, and mandatory responder hybrid channel authentication
  on every connection before invite secrets or envelopes are sent;
- v3 envelopes and hybrid signatures (Ed25519 + ML-DSA-65 both required, purpose/domain
  separation, strict lengths/canonical encodings), legacy v1/v2 ingress rejection, hybrid
  inbound verification, precheck/verdict validation, approval integrity, deterministic
  inbound prompt-injection defenses, Direct mode, broker runtime, optional ACP runtime
  adapter (process isolation, env scrubbing, deny-all permissions, bounded output),
  Postbox blind store-and-forward (v3 envelopes/sealing boundaries, legacy/corrupt outbox
  handling, schema v6 outbox), audit chain, MCP tool boundary, CLI input handling;
- local data migrations: keystore v2 writes + v1 read/derivation, SQLite v1–v5 → v6
  in-place migrations, identity PQ backfill + audit-once, legacy v1 message display-only
  history, legacy v2 relationship fail-closed and v3 re-pair semantics, partial/corrupt
  pin failure;
- published vectors/KATs and independent checks (FIPS 203/204 ACVP KATs, OpenSSL 4.1.0
  signature composition script, deterministic PQNoise transcript, SAS/invite/transcript
  vectors), fuzz targets, and performance bounds.

Out of scope / known limitations (see `docs/THREAT_MODEL.md`): prompt-injection success
against a human-approved flow; kernel-level sandboxing for ACP harnesses
(bwrap/Landlock/seccomp/cgroup, planned M4) and the same-UID harness residual; real
calendar connectors (planned M5); **hybrid PQ sealing for Postbox records** (records
remain classical X25519/XChaCha20Poly1305 carrying v3 hybrid-signed envelopes, so
harvest-now-decrypt-later applies to queued Postbox records if X25519 is broken); no
formal/commissioned audit of `clatter`, `ml-kem`, `ml-dsa`, or iroh/noq/rustls;
clatter's lack of SEEC bad-RNG hardening; no independent executable exact-suite PQNoise
interop (herrie covers BLAKE2s vectors only); no hybrid PQ ratchets; no classifier model
(M4); no web UI/plugins/Spaces yet; DoS beyond implemented timeouts/limits/bounded queues;
relay/discovery metadata visibility; the Postbox reference relay is in-memory plain TCP
for local/private/testing scope (durable/TLS/QUIC/admission-controlled Concierge is M6)
with documented unauthenticated-relay/linkability/static-key-FS residuals; protocol v2
peers are intentionally unsupported (no downgrade); v2-era recorded traffic is not
retroactively protected; a v1 keystore migration derives PQ seeds deterministically from
the legacy Ed25519 seed (old v1 backup + passphrase equals the migrated identity; Task 2
must re-randomize); compromise of the local OS/account.

## Hardening already in place (M1 + M2 Tasks 1–6 + M3 Task 1)

- **Hybrid PQ key exchange:** TCP PQNoise `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256`
  (clatter 2.3.0, prologue `peergent/transport/v3\0`, 4-message handshake, 4-byte frame
  prefix, 65,535-byte handshake cap, 65,519-byte app plaintext cap; hybrid static keys
  verified before msg3; panic boundary). iroh 1.7 QUIC/TLS 1.3 requires
  `X25519MLKEM768` immediately after handshake before stream creation/exporter binding;
  classical/missing groups fail closed; ALPN `peergent/transport/3`; old `/1` rejected;
  relay HTTPS may be classical (sees only ciphertext).
- **Mandatory responder channel authentication:** every connection on both transports
  performs `ChannelHello` → `ChannelAuth` (Ed25519+ML-DSA-65 signature over
  `peergent/channel-auth/v3/responder\0 || channel_binding`) and the dialer verifies it
  against pinned/invite keys before sending `InviteOpen`/secret or `Envelope`. Runs inside
  each endpoint attempt so impostors cannot block fallback. Closes active Ed25519-only
  iroh impersonation and gives TCP the same live hybrid responder proof; dialer
  authenticated by hybrid signature on its first application frame.
- **Hybrid signatures:** Ed25519 + ML-DSA-65, both required, over purpose/algorithm
  domain-separated prefixes (`Invite`, `PairOpen`, `PairConfirm`, `Envelope`,
  `ChannelAuth`); strict canonical base64url/length/key validation; deterministic
  signatures; old Ed25519-only verification removed from active paths.
- **Protocol v3 strictness:** `prg3`/payload v3 invites (max 32 KiB before parsing),
  `WireFrame {v:3}` wrapper, envelope `v=3` prechecks on wire and in Postbox plaintext,
  v2 invites/bare frames/classical Noise/ALPN peers rejected; no downgrade.
- **Pin-state and legacy safety:** tri-state `classify_peer_pins` (`Complete`, `LegacyV2`,
  `Corrupt`) checked at every submit/draft/approve/deliver/dial/Postbox/inbound entry;
  legacy relationships fail closed (`LegacyRelationship`) and are superseded by fresh v3
  pairing with pre-SAS replacement warning and `pq_keys_changed` audit; corrupt/partial
  pins fail closed; legacy v1 messages are display-only history, never verified/stored
  via active ingress; legacy/corrupt Postbox outbox rows are cancelled locally or
  withdrawn without depositing new work.
- **Migrations:** keystore v2 (four independent OS-random seeds when generated;
  Argon2id 19 MiB/t=2/p=1 + XChaCha20-Poly1305, random salt/nonce, KDF header AAD, caps,
  atomic 0600 write in 0700 dir); v1 read with deterministic PQ derivation; SQLite schema
  v6 adds PQ pin columns with in-place v1–v5 migrations; legacy identity row PQ columns
  backfilled transactionally with `identity_pq_migrated` audited once; partial identity
  columns fail `IdentityMismatch`; no automatic keystore rewrite.
- **Vectors/evidence:** FIPS 203 ML-KEM-768 and FIPS 204 ML-DSA-65 ACVP KATs with upstream
  provenance; pinned identity/signature/transcript/SAS/invite-size vectors; independent
  OpenSSL 4.1.0 script verifies all 12 published signature halves over exact
  domain-prefixed messages; deterministic PQNoise transcript vector; cargo-fuzz targets
  with bounded local sessions; release performance numbers and bounds.
- **Envelopes and pairing:** v3 hybrid-signed envelopes; inbound verification checks
  relationship/state/generation/sender/recipient/pin-state/channel/expiry/signature;
  message-id dedupe; single-use expiring invites with only secret hash stored; mutual SAS
  confirmation (v3 domain) with signed hybrid transcripts; nothing persisted unless both
  humans confirm and channel auth/confirmations verify.
- Deterministic precheck for common credential patterns before any model call.
- Reviewer output strict JSON, rule citations validated deterministically, redactions and
  all errors fail closed to a human hold; with no reviewer every draft is held.
- Hash-pinned approvals; resolution re-verifies hash and active relationship; approved
  only after peer acknowledgement; delivery failures remain pending.
- Audit log hash-chained; `peergent audit verify` detects tampering.
- MCP exposes agent-safe tools only (no approval, no rule mutation, no raw inbox, no
  trust-preset changes, no broker/ACP runs); six-tool cap unchanged; status now reports
  `protocol_version: 3`, peers report `key_state`/`legacy_v2`, inbox reports `legacy_v2`.
- Reviewer/broker endpoints must be HTTPS unless loopback; explicit timeouts; non-2xx
  errors fail closed.
- Broker: calendar free/busy requires `active` + `calendar.freebusy.read` re-checked on
  every tool query; audits never contain slot contents; auto-draft is opt-in, per-run
  detached after ack, rate/attempt bounded, and stops automatic reply chains.
- ACP runtime: ephemeral 0700 temp workspace, `PEERGENT_*`/`PEERGENT` env removed
  (case-insensitively), no fs/terminal client capabilities, every permission request
  denied, 1 MiB frame and 8 MiB per-run stream caps, output cap, PID-reuse-safe
  timeout/process-group cleanup; drafts still go through the mediated pipeline.
- Direct mode: explicit human TTY-gated opt-in per relationship (audited, resets on
  re-pair), MCP cannot change modes, precheck/signing/revocation/audit/`chat.send` still
  enforced, automatic `broker_auto` suppressed in Direct, flagged-inbound model-origin
  drafts forced to human hold (`flagged_inbound`). Direct is a documented lower-security
  tier.
- Inbound prompt-injection defenses: deterministic bounded linear-time screening for six
  flag codes over text and attachment name/MIME metadata with bounded decoding; prompts
  label peer content untrusted and carry flags; newly inserted flagged messages audit
  `inbound_flagged` (codes only); auto-draft suppressed, broker calendar tool denied,
  reviewer/model allow overridden to human `flagged_inbound` hold for model-origin drafts,
  optional additive `InboundDetector` union (tightening only).
- Postbox: blind store-and-forward with opaque sealed records (ephemeral X25519 +
  XChaCha20Poly1305, context-bound key/AAD; classical sealing over v3 hybrid-signed
  envelopes; sender authenticity solely from the inner hybrid signature + pinned keys and
  pin-state/relationship checks; forged AEAD-valid records rejected/audited/acked);
  rotating 24 h routing IDs, ≤72 h TTL, duplicate/tombstone idempotency, bounded relay
  quotas/frames/timeouts, direct-first fallback only on unreachable-class errors with
  explicit `Queued` outcomes (not recipient receipt); schema v6 durable outbox with
  atomic commit/approval fence/claim-safe rollback/CAS/reconcile, `legacy_skipped` fetch
  count, legacy/corrupt outbox local cancellation/withdraw; recipient re-verifies
  relationship/pin-state/generation/expiry/hybrid signature and shares direct
  ingest/flag/auto-draft/dedupe parity; CLI/MCP queued/outbox/legacy status output and
  audit details contain no plaintext, ciphertext, keys, routing or deposit IDs. Reference
  relay is local/private/testing only; deployable Concierge is M6.

## Non-promises

The reviewer/broker models and external ACP harnesses can be wrong; prompt injection is
not solved; network metadata is visible to observers and relay operators. Hybrid PQ is
shipped for transports, channel auth, invitations, pairing transcripts, and envelopes, but
Postbox record sealing remains classical X25519/XChaCha20Poly1305, `clatter`/`ml-kem`/
`ml-dsa`/iroh are not formally audited, clatter lacks SEEC bad-RNG hardening, and no
independent exact-suite PQNoise executable interop is claimed. v2 peers are intentionally
rejected; v2-era traffic is not retroactively protected; v1-migrated keystores retain the
deterministic PQ-seed residual until Task 2 rotation. Postbox reference-relay plain-TCP
metadata / static-key forward-secrecy and unauthenticated-relay residuals are documented
in `docs/THREAT_MODEL.md`; there is no kernel-level sandbox for ACP harnesses yet (M4), so
a same-UID harness is trusted software whose model behavior is contained rather than a
confined malicious process; real calendar connectors are not implemented yet; the Postbox
relay is not a production/deployable service until M6 Concierge. Do not use this alpha to
protect secrets or sensitive personal data in adversarial settings.
