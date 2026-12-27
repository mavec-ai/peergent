# Security Policy

Peergent (formerly tensord) is an alpha-stage security project (`v0.2.0-alpha.1`). We take
security reports seriously and welcome responsible disclosure. Peergent is not compatible
with the earlier tensord `v0.1.0-alpha.1` alpha (renamed identifiers and domain separators).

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

In scope (M1 + M2 Tasks 1–3): pairing protocol and invite handling (protocol v2
multi-endpoint invites), Noise/TCP and iroh QUIC transports (relay/hole punching, channel
binding), envelope verification, precheck/verdict validation, approval integrity, keystore,
audit chain, MCP tool boundary, CLI input handling, broker runtime (consent-aware free/busy
wrapper, auto-draft guardrails, trust-preset changes), and the optional ACP runtime adapter
(process isolation, `PEERGENT_*`/legacy env scrubbing, deny-all permission policy, bounded
framing/output).

Out of scope (known limitations, see `docs/THREAT_MODEL.md`): prompt-injection success
against a human-approved flow, kernel-level sandboxing for ACP harnesses (bwrap/Landlock/
seccomp/cgroup, planned M4) and the same-UID harness residual, real calendar connectors
(planned M5), no hybrid PQ handshake, no classifier model, remaining M2 tasks (Direct mode,
inbound prompt-injection heuristics, Postbox), no web UI/plugins, DoS beyond basic
timeouts/limits and bounded queues, relay/discovery metadata visibility, compromise of the
local OS/account.

## Hardening already in place (M1 + M2 Tasks 1–3)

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
  trust-preset changes, no broker/ACP runs).
- Reviewer/broker endpoints must be HTTPS unless loopback; explicit timeouts; non-2xx
  errors fail closed.
- Broker: calendar free/busy requires `active` + `calendar.freebusy.read` re-checked on
  every tool query; audits never contain slot contents; auto-draft is opt-in, per-run
  detached after ack, rate/attempt bounded, and stops automatic reply chains.
- ACP runtime: ephemeral 0700 temp workspace, `PEERGENT_*` and legacy `TENSORD_*` env
  removed, no fs/terminal client capabilities, every permission request denied, 1 MiB
  frame and 8 MiB per-run stream caps, output cap, PID-reuse-safe timeout/process-group
  cleanup; drafts still go through the mediated pipeline.

## Non-promises

The reviewer/broker models and external ACP harnesses can be wrong; prompt injection is
not solved; network metadata is visible to observers and relay operators; there is no
kernel-level sandbox for ACP harnesses yet (M4), so a same-UID harness is trusted
software whose model behavior is contained rather than a confined malicious process; real
calendar connectors are not implemented yet; no post-quantum handshake yet. Do not use
this alpha to protect secrets or sensitive personal data in adversarial settings.
