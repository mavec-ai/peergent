# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project follows semantic
versioning once 1.0 is reached.

## [Unreleased] — M2 Task 1: iroh transport backend

### Added

- **iroh 1.7 QUIC transport** in `tensord-transport`: NAT traversal, hole punching, blind
  relay fallback, optional n0 DNS/PKARR discovery (`N0` default), custom relay mode with
  explicit DER roots for self-hosted/test relays, relay-only mode for simulated NAT.
  Endpoint secret key is the tensord Ed25519 identity, so iroh `EndpointId ==
  ed25519_pub`; ALPN `tensord/transport/1`.
- Unified transport API: `Connection` (`Tcp`/`Iroh`) with `channel_binding()`,
  `authenticated_peer()`, JSON/byte framing (65,519-byte cap on both transports);
  `TransportListener` with TCP + iroh accept multiplexing via `JoinSet` and concurrent
  handshakes (10 s per-connection budget, 16 concurrent handshakes + 16 queued
  connections per transport; persistent accept loops never abort concurrent legitimate
  connections).
  `AuthenticatedPeer::{NoiseX25519, IrohEd25519}`.
- Channel binding for pairing SAS and transcript signatures: Noise handshake hash on
  TCP; `sha256(domain || RFC 5705/8446 TLS exporter)` on iroh (`export_keying_material`).
- `EndpointDescriptor::{Tcp, Iroh}` domain type in `tensord-core` with strict
  validation (normalized reachable addresses, no wildcards, 43-char base64url endpoint
  ids, IP:port iroh direct addrs, length caps) and shared address helpers.
- Invite protocol v2 (`v = 2`, `endpoints` list, inviter endpoints equality, iroh
  endpoint id bound to `ed25519_pub`); v1 invites are rejected with a clear unsupported
  version error. `InviteOpen` uses `identity.endpoints` (strict wire parsing, no v1
  `listen_addr`); `PairingConfirm.binding_b64`; transcript domains bumped to
  `tensord/pair/{open,confirm}/v2`.
- Symmetric pairing completion: `pairing_final` from invitee, then host persists and
  sends `pairing_complete`; invitee persists only after receiving it. Host audits
  `pairing_complete_failed` if the final ack send fails.
- Multi-endpoint dialing (`dial_endpoints`): all stored/invite endpoints race
  concurrently; first key-pinned connection wins, losing dials are aborted before any
  `invite_open` is sent, iroh setup runs inside its task so unreachable iroh never gates
  TCP, and deterministic preferred errors are returned when all fail.
- `DaemonOptions`/`TransportOptions` + `Daemon::{init_with_options, open_with_options}`
  with lazy shared iroh endpoint (`Daemon::iroh_transport`); `Daemon::transport_listener`
  (TCP optional + iroh) and TCP-only `secure_listener`; `join_invite_with_endpoints`
  (legacy `join_invite` remains TCP-only); `PairingHost::start_with_listener`.
- CLI: global `--no-iroh`; iroh enabled by default for pairing/serving/delivery; `serve`
  gains `--advertise`; pair host/join print all advertised endpoints; peers JSON adds
  `endpoints` while keeping legacy `listen_addr` as the first TCP endpoint (CLI + MCP).
- Store schema v3: `peer_endpoints_json` replaces legacy `peer_listen_addr` in fresh
  schema; transactional v1→v3 and v2→v3 migrations backfill legacy listen_addr as a TCP
  descriptor; `StoredRelationship.peer_endpoints` + `primary_tcp_addr()`.
- Docs: M2 Task 1 design spec and implementation plan; PROTOCOL v2, THREAT_MODEL,
  ROADMAP, README and integration notes updated.
- 103 workspace tests (up from 80): endpoint validation, invite v2, store migrations,
  iroh transport contract (relay-only roundtrip, channel binding freshness, identity
  mismatch, frame cap, stalled accept, proxy ciphertext-only), daemon iroh flow
  (simulated NAT relay-only pairing + two-way delivery, dead-TCP→iroh fallback,
  dead-iroh→TCP without waiting, concurrent inbound deliveries from two peers, full-flow
  proxy ciphertext-only, SAS agreement), wrong TCP and iroh channel identities not
  burning the invite, non-lossy concurrent TCP/iroh connections, invalid legacy
  listen_addr migration handling, strict wire parsing.

### Changed

- `PublicIdentity.listen_addr` → `PublicIdentity.endpoints: Vec<EndpointDescriptor>`;
  `Identity::public_identity`/`PublicIdentity::from_identity` take an endpoint vector.
- `verify_inbound_envelope` takes `AuthenticatedPeer` instead of a raw X25519 key and
  accepts `IrohEd25519` matching the pinned peer Ed25519 key.
- `Daemon::secure_listener` now returns `TransportListener`; `tcp_local_addr()` replaces
  `local_addr()`.
- `TransportListener::with_iroh` takes `&mut self` (leaves listener unchanged on error).

### Security notes

- Relay sees ciphertext and metadata only (verified by recording-proxy tests at transport
  and daemon levels); `--no-iroh` avoids all iroh/relay/discovery traffic.
- Custom relay TLS roots are explicit DER certificates (`CaTlsConfig::custom_roots`);
  no insecure-skip-verify switch ships in production code.
- `IrohConnection` reply linger is 5 s and holds connection + endpoint clones; explicit
  `close()` skips linger; delivery closes on every path.
- Descriptor/identity mismatches and malformed wire frames are rejected before invite
  consumption; unauthenticated opens remain unaudited.

### Known limitations

- No connection pooling/reuse: each envelope delivery opens a new connection (TCP or
  QUIC). Hole punching/relay setup depends on UDP/QUIC and relay availability.
- A lost `pairing_complete` ack or a crash between host/invitee commits can leave one
  side paired without the other; re-pairing supersedes the stale link.
- Broker wiring, ACP runtime, Direct mode, inbound heuristics, Postbox (M2 tasks 2–6)
  and M3+ features remain out of scope for this task.

## [0.1.0-alpha.1] — 2026-12-27 (Milestone 1)

### Added

- Rust workspace crates: `tensord-core`, `tensord-crypto`, `tensord-store`,
  `tensord-transport`, `tensord-llm`, `tensord` (daemon library), `tensord-mcp`,
  `tensord-cli` (binary `tensord`).
- Ed25519 + X25519 identities derived to `td_...` agent ids.
- Encrypted keystore: Argon2id (19 MiB, t=2, p=1) + XChaCha20-Poly1305 with KDF header as
  AAD, atomic write, directory 0700 / file 0600; decrypted payload, hex encodings, and
  derived keys are wrapped in `zeroize::Zeroizing` for best-effort wiping.
- Signed single-use invites (`tsd1.<payload>.<secret>`), secret-hash storage, atomic
  conditional consumption.
- Noise_XX (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) TCP transport with pinned responder keys
  checked before handshake message 3, strict frame limit (65,519 bytes), timeouts.
- Mutual pairing protocol with SAS (6 digits + 2 words), signed confirmations, and a
  final invitee acknowledgement (`pairing_final`) so the host persists only after the
  invitee verified the host confirmation; nothing persisted unless both humans confirm.
- SQLite store (WAL, foreign keys, busy timeout; schema v2 with transactional v1
  migration): relationships with pinned peer keys and a partial unique index for one live
  link per peer, invites, messages with dedupe, rules, single-resolution approvals,
  hash-chained audit log.
- Mediated outbound pipeline: deterministic precheck (secrets, links, size, file parts) →
  optional reviewer → deterministic verdict validation → allow/deny/hold; no reviewer
  means Strict hold-all.
- Hash-pinned approvals: exact stored draft delivered, approved only after peer ack;
  failures remain pending and retryable; fenced atomic `pending → sending →
  approved|denied` claims (random `claim_id` + per-approval OS file lock; 120 s lease
  fallback for in-memory stores), ownership re-check before sending, dead-owner recovery
  on daemon open, retries reuse a deterministic message id.
- One live relationship per peer: transactional re-pairing supersession, transactional
  `revoke --peer`, partial unique index.
- Wildcard-bind protection: `--advertise` required for `0.0.0.0`/`[::]` and IPv4-mapped
  IPv6 wildcards; advertised addresses syntax-validated; pairing has an upfront TTY
  check and tolerates stray/wrong-secret opens (rejected without burning the invite or
  aborting the host), host final-ack requirement, invite-expiry termination, and slow
  human SAS confirmation (300 s each way).
- Sensitive CLI actions (`approve`, `deny`, `rules set/delete`, `revoke`, `inbox`,
  `serve`) require an interactive terminal confirmation; `pair` requires a TTY up front;
  documented honestly as an accidental/automation guard rather than a hard boundary,
  with a bundled MCP wrapper script and OS-isolation guidance.
- Keystore zeroization hardening (`Zeroizing` payload/hex/key buffers).
- `verify_inbound_envelope` requires `conv == relationship.id`; `says_nothing_about_user`
  requires non-empty plain-text parts and data classes exactly `{message}`; reviewer
  clock re-sampled before error holds; `--ttl-hours 0` / `--expires-in-hours 0` rejected.
- Inbound envelope verification (relationship, generation, sender, recipient, state,
  pinned channel key, expiry, Ed25519 signature), dedupe, ack/error replies and audit.
- Reviewer client for OpenAI-compatible endpoints (HTTPS or loopback HTTP, explicit
  timeouts) and standalone broker module with tool loop and step budget.
- MCP stdio server exposing agent-safe tools only: `tensord_status`,
  `tensord_list_peers`, `tensord_list_rules`, `tensord_send_draft`, `tensord_pending`,
  `tensord_audit_verify`.
- CLI `tensord`: init, status, pair host/join, serve, peers list, rules list/set/delete,
  send, inbox, pending, approve, deny, revoke, audit verify, mcp, setup, doctor.
- Setup snippets and integration configs for OpenCode, Claude Code, Codex CLI, Gemini
  CLI, generic MCP.
- Documentation: design spec, M1 implementation plan, protocol, threat model, roadmap,
  adapters, security policy, contributing guide.
- 80 workspace tests covering core, crypto, store, transport, LLM client, daemon flows,
  MCP surface, and CLI/MCP stdio.

### Known limitations (explicit)

- Transport is direct Noise_XX over TCP; no iroh/NAT traversal/relay/discovery yet.
- Broker agent module is not yet wired into the daemon.
- No native harness plugins/hooks, no web UI, no Spaces, no real calendar/email
  connectors, no prompt-injection classifier model, no ACP runtime, no PQ handshake.
- Reviewer can be wrong; prompt injection is not solved. Alpha software — do not use with
  sensitive data without reviewing `docs/THREAT_MODEL.md`.
