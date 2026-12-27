# Security Policy

Peergent is an alpha-stage security project (`v0.1.0-alpha.2`). We take security reports
seriously and welcome responsible disclosure.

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

In scope (M1 + M2 Tasks 1–6; protocol v2, store schema v5, envelope v1): pairing protocol
and invite handling (single-use expiring signed multi-endpoint invites, `prg1.` prefix,
atomic consume), Noise/TCP and iroh QUIC transports (relay/hole punching, channel
binding, pinned keys), envelope verification, precheck/verdict validation, approval
integrity, keystore, audit chain, MCP tool boundary, CLI input handling, broker runtime
(consent-aware free/busy wrapper, auto-draft guardrails, trust-preset changes), the
optional ACP runtime adapter (process isolation, `PEERGENT_*`/`PEERGENT` env scrubbing
case-insensitively, deny-all permission policy, bounded framing/output), explicit
per-relationship Direct mode (lower-security opt-in; precheck/signing/revocation/audit
preserved, auto-draft suppressed, flagged-inbound model-origin drafts held), deterministic
inbound prompt-injection screening/tightening (`inbound_flagged`, auto-draft suppression,
broker calendar tool denial, `flagged_inbound` human review), and Postbox blind
store-and-forward (sealed records, rotating routing IDs, durable SQLite outbox, direct-
first queue fallback, serialized drain/withdraw/backoff/fail-fast, recipient poll with
direct inbound verification/ingest/auto-draft parity, relay quotas/tombstones/DoS bounds,
CLI/MCP status fields).

Out of scope (known limitations, see `docs/THREAT_MODEL.md`): prompt-injection success
against a human-approved flow; kernel-level sandboxing for ACP harnesses
(bwrap/Landlock/seccomp/cgroup, planned M4) and the same-UID harness residual; real
calendar connectors (planned M5); no hybrid PQ handshake yet (M3); no classifier model
(M4); no web UI/plugins/Spaces yet; DoS beyond implemented timeouts/limits/bounded queues;
relay/discovery metadata visibility; Postbox reference relay is in-memory plain TCP for
local/private/testing scope (durable/TLS/QUIC/admission-controlled Concierge is M6) with
documented unauthenticated-relay/epoch-linkability/recipient-static-key-FS residuals;
compromise of the local OS/account.

## Hardening already in place (M1 + M2 Tasks 1–6)

- Noise_XX (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) and iroh 1.7 QUIC/TLS 1.3 with the
  Ed25519 identity as the endpoint id; pinned keys verified before application data;
  65,519-byte frame limit; handshake/read/write timeouts; relays see ciphertext and
  metadata only.
- Pairing transcripts/SAS bound to a per-connection channel binding (Noise handshake hash
  or iroh TLS exporter); protocol v2 multi-endpoint invites (`prg1.` prefix, single-use,
  expiring, atomic consume).
- Ed25519-signed envelopes; inbound verification checks relationship, state, generation,
  sender, recipient, pinned channel key, expiry, and signature; message-id dedupe.
- Single-use expiring invites; only the secret hash is stored; atomic conditional consume.
- Mutual SAS confirmation with signed transcripts; nothing persisted unless both sides
  confirm.
- Deterministic precheck for common credential patterns before any model call.
- Reviewer output strict JSON, rule citations validated deterministically, redactions and
  all errors fail closed to a human hold; with no reviewer every draft is held.
- Hash-pinned approvals; resolution re-verifies hash and active relationship; approved
  only after peer acknowledgement; delivery failures remain pending.
- Keystore: Argon2id (19 MiB, t=2, p=1) + XChaCha20-Poly1305, random salt/nonce, KDF
  header bound as AAD, KDF caps, atomic 0600 write in 0700 dir.
- Audit log hash-chained; `peergent audit verify` detects tampering.
- MCP exposes agent-safe tools only (no approval, no rule mutation, no raw inbox, no
  trust-preset changes, no broker/ACP runs); six-tool cap unchanged in M2.
- Reviewer/broker endpoints must be HTTPS unless loopback; explicit timeouts; non-2xx
  errors fail closed.
- Broker: calendar free/busy requires `active` + `calendar.freebusy.read` re-checked on
  every tool query; audits never contain slot contents; auto-draft is opt-in, per-run
  detached after ack, rate/attempt bounded, and stops automatic reply chains (`sent` or
  `queued` automatic outcomes).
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
  flag codes (`forged_authority`, `already_approved`, `instruction_override`,
  `hidden_content`, `credential_exfiltration`, `link_anomaly`) over text and attachment
  name/MIME metadata with bounded decoding; prompts label peer content untrusted and
  carry flags; newly inserted flagged messages audit `inbound_flagged` (codes only);
  auto-draft suppressed, broker calendar tool denied for the turn, reviewer/model allow
  overridden to human `flagged_inbound` hold for model-origin drafts, and optional
  additive `InboundDetector` union (tightening only).
- Postbox: end-to-end sealed opaque relay records (ephemeral X25519 + XChaCha20Poly1305,
  key/AAD context binding agent/relationship/generation/routing/deposit/expiry/ephemeral
  pub; published vectors); sender authorship solely inner Ed25519 envelope + pinned key
  (AEAD-valid forged-signature records rejected/audited/acked); rotating 24 h routing IDs,
  ≤72 h TTL, duplicate/tombstone idempotency, bounded relay quotas/tombstones/frame/
  connection/timeouts and fail-fast client deadlines; direct-first fallback only on
  unreachable-class errors with explicit `Queued` outcomes (not recipient receipt);
  atomic SQLite v5 outbox commits/approval fence/claim-safe rollback/CAS/reconcile with
  `Paused` suspension; recipient re-verifies relationship/pin/generation/expiry/signature
  and shares direct ingest/flag/auto-draft/dedupe parity (no duplicate storage or second
  auto-draft after lost ack); CLI/MCP queued/outbox status output and audit details
  contain no plaintext, ciphertext, keys, routing or deposit IDs (local pending outbox
  rows hold the sealed `record_json` plus routing/deposit IDs like local message history,
  cleared after deposit/withdraw). Reference relay is local/private/testing only;
  deployable Concierge is M6.

## Non-promises

The reviewer/broker models and external ACP harnesses can be wrong; prompt injection is
not solved; network metadata is visible to observers and relay operators; there is no
hybrid PQ handshake yet (planned M3) and Postbox reference-relay plain-TCP metadata /
recipient-static-key forward-secrecy and unauthenticated-relay residuals are documented in
`docs/THREAT_MODEL.md`; there is no kernel-level sandbox for ACP harnesses yet (M4), so a
same-UID harness is trusted software whose model behavior is contained rather than a
confined malicious process; real calendar connectors are not implemented yet; the Postbox
relay is not a production/deployable service until M6 Concierge. Do not use this alpha to
protect secrets or sensitive personal data in adversarial settings.
