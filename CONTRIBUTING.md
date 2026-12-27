# Contributing to Peergent

Thanks for helping build an open, safety-first personal agent network.

## Ground rules

- Be respectful and constructive. Security and privacy issues follow
  [SECURITY.md](SECURITY.md) (private disclosure, not public issues).
- All contributions are licensed under Apache-2.0. Sign off your commits with
  `git commit -s` (Developer Certificate of Origin).
- Keep changes scoped to the current milestone in [docs/ROADMAP.md](docs/ROADMAP.md) unless
  an issue says otherwise. Do not claim features that are not implemented.
- Never add telemetry, silent data sharing, or network calls that bypass the daemon's
  policy. No `unsafe` code (workspace forbids it).

## Development

Requirements: Rust 1.96+ (edition 2024). Format, lint, and test before sending a PR:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Guidelines:

- Write a failing test first for behavior changes (TDD). Keep tests deterministic; use
  temp dirs, loopback sockets, and mock `ChatModel` implementations instead of real
  network/LLM calls.
- Never weaken existing tests to make a change pass; fix the cause.
- Keep daemon, store, transport, and policy logic in their respective crates; avoid
  adding I/O to `peergent-core` or `peergent-crypto`.
- Do not log passphrases, private keys, invite secrets, or raw reviewer prompts containing
  secrets.
- Update the relevant docs (`README.md`, `docs/PROTOCOL.md`, `docs/THREAT_MODEL.md`,
  `docs/ROADMAP.md`) when behavior or the security boundary changes.
- Security-sensitive changes (crypto, pairing, policy, approvals, MCP boundary) require a
  reviewer pass and new tests covering the failure modes.

## Commit style

Short imperative subjects, e.g. `feat(crypto): ...`, `fix(store): ...`, `docs: ...`.
Reference the milestone (`M1`, `M2`, ...) in the body when useful.

## Reporting issues

Use GitHub issues for bugs and feature requests (no secrets in reports). For security
issues see [SECURITY.md](SECURITY.md).
