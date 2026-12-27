# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project follows semantic
versioning once 1.0 is reached.

## [0.1.0-alpha.1] — 2026-12-27 (Milestone 1)

### Added

- Rust workspace crates: `tensord-core`, `tensord-crypto`, `tensord-store`,
  `tensord-transport`, `tensord-llm`, `tensord` (daemon library), `tensord-mcp`,
  `tensord-cli` (binary `tensord`).
- Ed25519 + X25519 identities derived to `td_...` agent ids.
- Encrypted keystore: Argon2id (19 MiB, t=2, p=1) + XChaCha20-Poly1305 with KDF header as
  AAD, atomic write, directory 0700 / file 0600.
- Signed single-use invites (`tsd1.<payload>.<secret>`), secret-hash storage, atomic
  conditional consumption.
- Noise_XX (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) TCP transport with pinned responder keys
  checked before handshake message 3, strict frame limit (65,519 bytes), timeouts.
- Mutual pairing protocol with SAS (6 digits + 2 words) and signed confirmations; nothing
  persisted unless both humans confirm.
- SQLite store (WAL, foreign keys, busy timeout): relationships with pinned peer keys,
  invites, messages with dedupe, rules, single-resolution approvals, hash-chained audit
  log.
- Mediated outbound pipeline: deterministic precheck (secrets, links, size, file parts) →
  optional reviewer → deterministic verdict validation → allow/deny/hold; no reviewer
  means Strict hold-all.
- Hash-pinned approvals: exact stored draft delivered, approved only after peer ack;
  failures remain pending and retryable.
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
- 64 workspace tests covering core, crypto, store, transport, LLM client, daemon flows,
  MCP surface, and CLI/MCP stdio.

### Known limitations (explicit)

- Transport is direct Noise_XX over TCP; no iroh/NAT traversal/relay/discovery yet.
- Broker agent module is not yet wired into the daemon.
- No native harness plugins/hooks, no web UI, no Spaces, no real calendar/email
  connectors, no prompt-injection classifier model, no ACP runtime, no PQ handshake.
- Reviewer can be wrong; prompt injection is not solved. Alpha software — do not use with
  sensitive data without reviewing `docs/THREAT_MODEL.md`.
