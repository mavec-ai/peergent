# tensord Threat Model (M1)

This document describes what `tensord` v0.1.0-alpha.1 defends against, how, and what it
does **not** defend against. It is meant to be read alongside
[docs/PROTOCOL.md](PROTOCOL.md) and [SECURITY.md](../SECURITY.md).

## Assets

- Long-term Ed25519 signing key and X25519 static key (encrypted keystore file).
- Relationship state, pinned peer keys, sharing rules, held drafts, message history, and
  the audit log (local SQLite database).
- The user's attention and consent (approval decisions must reflect real user intent).

## Adversaries and mitigations (M1)

### Malicious or compromised peer agent/person

**Can attempt:** send deceptive or prompt-injection messages, exploit the reviewer model,
request data beyond the relationship, replay old envelopes, spoof sender/recipient, claim
false approvals.

**Mitigations:**
- Peer is pinned at pairing (Ed25519 + X25519 keys, display name, listen address); Noise
  static key must match the claimed identity during pairing.
- Envelopes must match the stored relationship id, generation, recipient, sender; must be
  unexpired and validly Ed25519-signed by the pinned peer key; duplicates by message id
  are dropped.
- Revoked relationships reject inbound envelopes and outbound drafts/resolutions.
- Reviewer prompt marks peer/draft content as untrusted; reviewer output is strict JSON
  validated deterministically (citations must exist and cover capability + data classes;
  redactions force a hold; no auto-rewrite).
- Without a reviewer, nothing is auto-sent (Strict).
- Raw inbound messages are never exposed via MCP to the host agent.

**Residual:** a reviewer model can be fooled by semantics; a valid allow rule plus a
misjudging reviewer can still leak data. This is why rules should be narrow, redactions
are held, and the audit log + transcript allow review after the fact.

### Network attacker / hostile network path

**Can attempt:** eavesdrop, tamper, replay, MITM, traffic analysis, connect to the
listener and stall or flood.

**Mitigations:**
- Noise_XX (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) gives confidentiality, integrity,
  mutual authentication, and forward secrecy per connection.
- Initiator checks the responder's pinned static key before sending handshake message 3;
  no application data is sent to an unverified responder.
- Envelope Ed25519 signatures provide end-to-end authenticity independent of the channel.
- Frame limit 65,519 bytes; handshake/accept and read/write timeouts (120 s pairing,
  15 s message I/O).
- Invite secret is single-use, expires, and only its hash is stored.

**Residual:** traffic metadata (IP addresses, timing, sizes) is visible to network
observers. A reachable listener can be port-scanned; it requires a valid invite for the
invite-open flow and pinned keys for message delivery (unknown callers fail before any
envelope is accepted). DoS protection beyond timeouts/limits is out of scope for M1.
No relay exists yet; the iroh relay (M2) will see only ciphertext and metadata.

### Local attacker with filesystem access (not root)

**Can attempt:** read keystore/database, modify held drafts, tamper with audit log,
brute-force passphrase.

**Mitigations:**
- Keystore encrypted with Argon2id (19 MiB, t=2, p=1) + XChaCha20-Poly1305; random salt
  and nonce; KDF header authenticated as AAD; KDF params capped on read; atomic write;
  directory mode 0700 and keystore mode 0600 on Unix.
- Held drafts are hash-pinned; resolution recomputes the hash and refuses modified drafts;
  atomic claims (`pending → sending`) prevent concurrent double-resolution/double-send.
- Audit log is hash-chained and `audit verify` detects modification of any row (tested).
- `Identity` has a redacted `Debug` implementation; keystore plaintext is zeroized.

**Residual:** a weak passphrase can be brute-forced offline against the keystore. A local
attacker with write access can delete or roll back the database/audit log as a whole;
hash chaining detects edits, not truncation. Defence against a compromised OS/user
account is out of scope.

### Host agent or prompt-injected host agent

**Can attempt:** call MCP tools to send drafts, inspect pending holds, or try to approve
its own draft / alter rules / read peer messages.

**Mitigations:**
- MCP exposes only `tensord_status`, `tensord_list_peers`, `tensord_list_rules`,
  `tensord_send_draft`, `tensord_pending`, `tensord_audit_verify`.
- Approval resolution, rule mutation, raw inbox, revocation, and setup are human CLI
  actions only.
- Capability is fixed (`chat.send`) and data classes are derived by the daemon; the caller
  cannot relabel a draft to dodge rule coverage.
- Deterministic secret precheck blocks common credential patterns before the reviewer.
- Every MCP-originated draft still flows through the daemon pipeline; the host agent gets
  no direct network send ability.

**Residual:** the host agent can still propose misleading text for a human to approve, and
can read the pending draft content it is shown. Human approval must be deliberate.

### Compromised reviewer endpoint or model error

**Can attempt:** return `allow` with fabricated rules, return malformed output, time out,
or return 500s.

**Mitigations:** strict JSON parsing (unknown fields rejected), deterministic citation
validation against fresh rules, redaction → ask, any error → hold (`reviewer_error`),
relationship re-checked after the blocking reviewer call, fail closed to human approval.
Non-loopback reviewer endpoints must be HTTPS; HTTP is allowed only for loopback
(Ollama/llama.cpp/vLLM). Timeouts are explicit (connect 5 s, read 30 s, write 10 s,
overall 45 s by default).

**Residual:** prompt content (draft, rules, request) is sent to the reviewer provider; use
a local model for full privacy. A reviewer provider learns what you review.

### Replay / duplicate delivery

**Mitigation:** message ids are primary keys with `INSERT OR IGNORE`; duplicates are
acknowledged but not re-stored and do not re-trigger processing. Envelope expiry is
checked. Generation mismatches are rejected.

**Residual:** a recorded valid envelope can be replayed only within its generation and
relationship; dedupe prevents duplicate effects at the receiver. Old envelopes after
revocation are rejected because the relationship is not active.

### Approval fatigue / social engineering

**Mitigation:** approvals are explicit CLI commands; held drafts include reviewer reason
and trigger; rules can be narrow (capability + data class + time window + expiry);
`tensord status` and `doctor` surface counts and audit state; `tensord audit verify`
checks integrity.

**Residual:** humans can approve bad drafts. M1 has no rate/batch UI or UI warnings.

## Out of scope for M1 (explicit non-promises)

- **Prompt injection is not solved.** Defence in depth reduces impact; the reviewer can
  be wrong.
- **No NAT traversal, relay, hole punching, or discovery** (iroh is M2). Pairing requires
  a reachable listen address (LAN, Tailscale, port-forward, or public host).
- **No hybrid post-quantum handshake yet** (planned after design/audit; M4).
- **No sandboxed agent runtime/ACP yet**; the broker module is standalone and tested with
  mocks. It has no shell/tools beyond the calendar free/busy trait.
- **No classifier model** for inbound prompt injection yet; heuristics/M2.
- **No group messaging, Spaces, connectors to real calendars/email, payments, A2A, Poppy,
  web UI, native harness plugins/hooks, or telemetry.** No data leaves the machine except
  reviewer HTTP calls and explicit peer connections.
- **Metadata** (who connects to whom, when, sizes) is visible to observers and is not
  hidden.
- **No secure enclave / confidential VM**; local OS compromise is outside the model.
