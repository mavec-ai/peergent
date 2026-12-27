# tensord Threat Model (M1 + M2 Task 1)

This document describes what `tensord` (v0.1.0-alpha.1 plus the Unreleased M2 Task 1
iroh transport backend) defends against, how, and what it does **not** defend against.
It is meant to be read alongside [docs/PROTOCOL.md](PROTOCOL.md) and
[SECURITY.md](../SECURITY.md).

## Assets

- Long-term Ed25519 signing key and X25519 static key (encrypted keystore file).
- Relationship state, pinned peer keys, sharing rules, held drafts, message history, and
  the audit log (local SQLite database).
- The user's attention and consent (approval decisions must reflect real user intent).

## Adversaries and mitigations

### Malicious or compromised peer agent/person

**Can attempt:** send deceptive or prompt-injection messages, exploit the reviewer model,
request data beyond the relationship, replay old envelopes, spoof sender/recipient, claim
false approvals.

**Mitigations:**
- Peer is pinned at pairing (Ed25519 + X25519 keys, display name, listen address); Noise
  static key must match the claimed identity during pairing.
- Envelopes must match the stored relationship id, `conv`, generation, recipient, sender;
  must be unexpired and validly Ed25519-signed by the pinned peer key; duplicates by
  message id are dropped. Endpoint descriptors are strictly validated (only TCP and iroh,
  at most one each, normalized reachable addresses, 43-char iroh endpoint id equal to the
  identity's `ed25519_pub`).
- Revoked relationships reject inbound envelopes and outbound drafts/resolutions.
  Re-pairing with the same peer revokes the previous live link (`relationship_superseded`)
  and `revoke --peer` revokes every live link, so an old `rel_id` cannot stay accepted.
  Approval envelopes reuse a deterministic id so lost-ack retries deduplicate.
- Reviewer prompt marks peer/draft content as untrusted; reviewer output is strict JSON
  validated deterministically (citations must exist and cover capability + data classes;
  redactions force a hold; no auto-rewrite).
- Without a reviewer, nothing is auto-sent (Strict).
- Raw inbound messages are never exposed via MCP to the host agent.

**Residual:** a reviewer model can be fooled by semantics; a valid allow rule plus a
misjudging reviewer can still leak data. This is why rules should be narrow, redactions
are held, and the audit log + transcript allow review after the fact.

### Network attacker / hostile network path / relay observer

**Can attempt:** eavesdrop, tamper, replay, MITM, traffic analysis, connect to the
listener and stall or flood, or observe traffic at a relay server.

**Mitigations:**
- Noise_XX (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) gives confidentiality, integrity,
  mutual authentication, and forward secrecy on TCP. The iroh QUIC backend uses TLS 1.3
  (iroh 1.7 with `tls-ring-ml-kem`; hybrid key exchange where negotiated) with the
  identity's Ed25519 key as the QUIC endpoint identity (`EndpointId`). The dialer
  connects to the `EndpointId` named in the signed invite and both sides verify the
  TLS-authenticated `remote_id == expected ed25519_pub`; mismatches abort before any
  application frame is trusted or answered (the accepting side must read the first
  untrusted frame to learn the claimed identity, then verifies it against the channel).
- Initiator checks the responder's pinned X25519 static key before sending Noise
  handshake message 3; no application data is sent to an unverified responder.
- Pairing SAS and transcript signatures bind a per-connection channel binding: the Noise
  handshake hash on TCP, or `sha256(domain || TLS exporter)` (`export_keying_material`)
  on iroh. A MITM or replayed session yields a different SAS/signature.
- Envelope Ed25519 signatures provide end-to-end authenticity independent of the channel.
- Frame limit 65,519 bytes on both transports; message I/O uses 15 s timeouts; pairing
  dial+handshake uses a 120 s budget. The pairing host ignores stray/broken connections,
  wrong-secret opens and channel/identity mismatches until the invite expires (TCP
  handshake budget 10 s, iroh handshake+stream budget 10 s, up to 16 concurrent handshakes
  and 16 queued connections per transport, served from bounded queues so concurrent
  legitimate connections are not dropped; unauthenticated opens are not audited). It waits up to 300 s for each
  human-confirmed SAS exchange. The host persists only after `pairing_final` and then
  sends `pairing_complete`; the invitee persists only after receiving `pairing_complete`,
  so an expired invitee can never leave a one-sided active host.
- Invite secret is single-use, expires, is verified before consumption (a malformed open
  does not burn it), and only its hash is stored. Wildcard bind addresses are rejected
  unless an explicit reachable `--advertise host:port` is provided, and advertised
  addresses must be valid non-zero-port forms (IPv4-mapped IPv6 wildcards rejected).
  Descriptor validation caps lengths and rejects unspecified/wildcard iroh direct
  addresses. Explicit loopback addresses remain allowed for local testing; a malicious
  invitee could advertise loopback, but transport key pinning means the host's dial can
  only complete a handshake with the genuine pinned peer, not an arbitrary local service.
- Relay observer: iroh relays forward QUIC/TLS packets and WebSocket/HTTP control frames;
  they cannot decrypt stream payloads. Envelopes are additionally Ed25519-signed. A
  recording TCP proxy in front of a local relay is used in tests to assert plaintext
  markers never appear on the relay path.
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

### Local attacker with filesystem access (not root)

**Can attempt:** read keystore/database, modify held drafts, tamper with audit log,
brute-force passphrase.

**Mitigations:**
- Keystore encrypted with Argon2id (19 MiB, t=2, p=1) + XChaCha20-Poly1305; random salt
  and nonce; KDF header authenticated as AAD; KDF params capped on read; atomic write;
  directory mode 0700 and keystore mode 0600 on Unix.
- Held drafts are hash-pinned; resolution recomputes the hash and refuses modified drafts;
  atomic claims (`pending → sending`) are fenced by a random `claim_id` plus a
  per-approval OS advisory file lock held for the whole resolution, and the resolver
  re-checks its claim immediately before sending. `finish`/`release` require the matching
  token, so a stale resolver cannot finalize or release a newer claim. Recovery on daemon
  open only resets claims whose OS lock is free (owner crashed/exited); a live, even
  suspended, resolver is never preempted (in-memory stores fall back to the 120 s lease).
- Audit log is hash-chained and `audit verify` detects modification of any row (tested).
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
- MCP exposes only `tensord_status`, `tensord_list_peers`, `tensord_list_rules`,
  `tensord_send_draft`, `tensord_pending`, `tensord_audit_verify`.
- Approval resolution, rule mutation, raw inbox, revocation, and setup are human CLI
  actions only. Sensitive CLI commands (`approve`, `deny`, `rules set/delete`, `revoke`,
  `inbox`, `serve`) require an interactive terminal confirmation (`Type 'yes'`); `pair`
  also requires a TTY up front for the human SAS prompt. `pending` shows held outbound
  drafts only, matching the read-only MCP `tensord_pending` tool.
- Capability is fixed (`chat.send`) and data classes are derived by the daemon; the caller
  cannot relabel a draft to dodge rule coverage.
- Deterministic secret precheck blocks common credential patterns before the reviewer.
- Every MCP-originated draft still flows through the daemon pipeline; the host agent gets
  no direct network send ability.

**Residual:** the host agent can still propose misleading text for a human to approve, and
can read the pending draft content it is shown. The TTY check verifies that stdin is a
terminal, not that a human is present: a same-user agent with shell access can allocate a
PTY (`script`, `expect`, a pty API), feed `yes`, read the keychain/secret source used by
a wrapper (`security find-generic-password`, `secret-tool`), read the MCP child's
environment (e.g. `/proc/<pid>/environ` on Linux or process inspection on macOS), and
read/write `~/.tensord`. The TTY gate is therefore an accidental/automation guard, not a
security boundary. The real boundary is the MCP tool surface plus OS-level isolation:
scope the passphrase to the `tensord mcp` child via
[`integrations/tensord-mcp-wrapper.sh`](../integrations/tensord-mcp-wrapper.sh) or the MCP
config's `env`, never export it into the agent's shell, and for strong isolation run the
agent under a separate OS account/sandbox that cannot read `TENSORD_DATA_DIR` or your
secrets. Human approval must be deliberate.

### Compromised reviewer endpoint or model error

**Can attempt:** return `allow` with fabricated rules, return malformed output, time out,
or return 500s.

**Mitigations:** strict JSON parsing (unknown fields rejected), deterministic citation
validation against fresh rules, redaction → ask, any error → hold (`reviewer_error`),
clock re-sampled and relationship re-checked after the blocking reviewer call (a rule
that expired during review cannot auto-send), fail closed to human approval. The rule-free
`says_nothing_about_user` path applies only to non-empty plain-text drafts whose
non-empty data classes are a subset of `{message}` (no links or files) with no
redactions; reviewer-error holds also use the post-review clock sample.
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

**Mitigation:** approvals are explicit interactive-terminal-gated CLI commands; held
drafts include reviewer reason
and trigger; rules can be narrow (capability + data class + time window + expiry);
`tensord status` and `doctor` surface counts and audit state; `tensord audit verify`
checks integrity.

**Residual:** humans can approve bad drafts. M1 has no rate/batch UI or UI warnings.

## Out of scope / explicit non-promises (M1 + M2 Task 1)

- **Prompt injection is not solved.** Defence in depth reduces impact; the reviewer can
  be wrong.
- **iroh transport is M2 Task 1 only.** Hole punching, blind relay fallback, optional n0
  discovery, and multi-endpoint invites exist, but broker wiring, ACP runtime, Direct
  mode, inbound prompt-injection heuristics, Postbox, and stored-connection pooling are
  not implemented yet. Without a reachable iroh relay/direct path, a peer still needs a
  reachable TCP listen address (LAN, Tailscale, port-forward, or public host).
- **No full post-quantum handshake yet.** Noise/TCP is classical X25519; iroh uses TLS
  1.3 via `tls-ring-ml-kem` (hybrid key exchange where negotiated), but identity
  signatures remain Ed25519. A hybrid PQ Noise handshake is planned for M4.
- **No sandboxed agent runtime/ACP yet**; the broker module is standalone and tested with
  mocks. It has no shell/tools beyond the calendar free/busy trait.
- **No classifier model** for inbound prompt injection yet; heuristics/M2.
- **No group messaging, Spaces, connectors to real calendars/email, payments, A2A, Poppy,
  web UI, native harness plugins/hooks, or telemetry.** Network data leaves the machine
  only via reviewer HTTP calls, explicit peer transports (TCP/iroh), and the iroh
  relays/discovery chosen by the configured mode.
- **Metadata** (who connects to whom, when, sizes, relay/endpoint ids) is visible to
  observers and relay operators and is not hidden.
- **No secure enclave / confidential VM**; local OS compromise is outside the model.
