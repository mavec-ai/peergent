# Security Policy

tensord is an alpha-stage security project (`v0.1.0-alpha.1`). We take security reports
seriously and welcome responsible disclosure.

## Reporting a vulnerability

Please **do not open a public issue** for suspected vulnerabilities. Instead:

- Use GitHub's private vulnerability reporting on `github.com/mavec-ai/tensord`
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

In scope (M1): pairing protocol, invite handling, Noise/TCP transport, envelope
verification, precheck/verdict validation, approval integrity, keystore, audit chain, MCP
tool boundary, CLI input handling.

Out of scope for M1 (known limitations, see `docs/THREAT_MODEL.md`): prompt-injection
success against a human-approved flow, lack of NAT traversal/relay, no hybrid PQ, no
classifier, no sandboxed runtime, no web UI/plugins, DoS beyond basic timeouts/limits,
compromise of the local OS/account.

## Hardening already in place (M1)

- Noise_XX (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) with pinned static keys verified before
  handshake message 3; 65,519-byte frame limit; handshake/read/write timeouts.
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
- Audit log hash-chained; `tensord audit verify` detects tampering.
- MCP exposes agent-safe tools only (no approval, no rule mutation, no raw inbox).
- Reviewer endpoint must be HTTPS unless loopback; explicit timeouts; non-2xx errors fail
  closed.

## Non-promises

The reviewer can be wrong; prompt injection is not solved; network metadata is visible;
there is no iroh relay/NAT traversal yet; no post-quantum handshake yet. Do not use this
alpha to protect secrets or sensitive personal data in adversarial settings.
