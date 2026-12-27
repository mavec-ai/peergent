# tensord Roadmap

Milestones are sequential and gated. A milestone starts only after the previous one's
exit criteria are met, committed, and verified. No milestone claims features it has not
shipped. See `docs/superpowers/specs/2026-12-27-tensord-design.md` for the binding design.

## M1 — Core + safety foundation (delivered: v0.1.0-alpha.1)

Scope shipped:

- Rust workspace: `tensord-core`, `tensord-crypto`, `tensord-store`, `tensord-transport`,
  `tensord-llm`, `tensord` (daemon library), `tensord-mcp`, `tensord-cli`.
- Identity + encrypted keystore (Argon2id + XChaCha20-Poly1305; dir 0700 / file 0600).
- Signed single-use invites + SAS with **mutual** confirmation and transcript signatures.
- Noise_XX TCP transport with pinned static keys, frame limits (65,519 bytes), timeouts.
- SQLite store (WAL, foreign keys, atomic invite consumption, dedupe, single-resolution
  approvals, partial unique index for one live link per peer, hash-chained audit log;
  schema v2 with transactional in-place v1 migration).
- Mediated outbound pipeline: precheck → reviewer (optional) → deterministic verdict
  validation → allow/deny/hold; no reviewer ⇒ Strict hold-all.
- Hash-pinned approvals with fenced atomic claims (`pending → sending → approved|denied`,
  random `claim_id` token + per-approval OS file lock, 120 s lease fallback for in-memory
  stores): exact stored draft delivered, approved only after peer ack; failures release
  back to pending; a claim re-checks ownership before sending; live claims are never
  preempted; finish/release require the token; dead-owner claims recover on open; retries
  reuse a deterministic message id so receivers deduplicate.
- One live relationship per peer: transactional supersede on re-pairing and transactional
  `revoke --peer` cutting all live links; enforced by a partial unique index.
- Wildcard bind protection: `--advertise` required for wildcard binds (including
  IPv4-mapped IPv6); advertised addresses are syntax-validated; upfront TTY check for
  pairing; stray/wrong-secret pairing connections tolerated without burning the invite;
  host persists only after the invitee's final `pairing_final` acknowledgement; slow
  human SAS confirmation (300 s each way) supported.
- Inbound envelope verification (relationship, state, generation, sender, recipient,
  pinned channel key, expiry, signature) + dedupe + ack.
- MCP stdio server with **agent-safe** tools only; human-only CLI for approvals, rules,
  inbox, revoke, setup, doctor.
- Reviewer client (OpenAI-compatible over HTTPS or loopback HTTP, explicit timeouts) and
  standalone broker module with tool loop and step budget.
- Docs: design spec, implementation plan, protocol, threat model, roadmap, adapters;
  integration configs for OpenCode, Claude Code, Codex CLI, Gemini CLI, generic MCP.
- Tests: 80 workspace tests; clippy `-D warnings`; fmt check.

Exit criteria (all met):

- `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo fmt --all -- --check` are clean.
- Two-daemon pairing + hold → approve → deliver flow passes end to end.
- Asymmetric SAS rejection, invite reuse, revocation, reviewer allow/downgrade, inbound
  verifier, MCP restrictions, CLI and MCP stdio tests pass.
- Independent code review performed twice; Critical/Important findings fixed with tests
  (pairing timeouts/stray/wrong-secret connections, cross-process approval claim
  fencing/lock, one-live-link-per-peer supersession, wildcard-bind advertise, TTY-gated
  sensitive CLI commands and honest residual-risk docs, host final-ack pairing).
- Apache-2.0 repository pushed to `github.com/mavec-ai/tensord`.

Non-goals intentionally excluded: iroh/NAT traversal, relay, plugins/hooks, web UI,
Spaces, real connectors, classifier model, ACP runtime, broker daemon wiring, group
messaging, PQ handshake.

## M2 — Reachability + mediated runtime

Ordered tasks:

1. **iroh transport backend** (first task): add an iroh QUIC backend to
   `tensord-transport` (hole punching, relay fallback, discovery) while keeping
   Noise_XX/TCP for local/LAN/tests. Invite payload gains multi-endpoint descriptors
   (`tcp` and `iroh`), and iroh's Ed25519 NodeId is verified against `identity.ed25519_pub`.
   Exit: two daemons behind simulated NAT pair and exchange envelopes over iroh in an
   integration test; TCP tests remain green; relay sees ciphertext only.
2. **Broker wiring**: inbound peer message → broker agent (tool loop + consent-aware
   free/busy provider) → `submit_draft` pipeline → hold/approve; add `tensord ask` and
   optional auto-draft mode; integrate the calendar free/busy stub connector with
   per-relationship capability checks.
3. **ACP runtime adapter** (optional): run an isolated external harness (OpenCode ACP,
   claude-acp, codex-acp, gemini --acp) as a conversation runtime in a sandbox; keep the
   built-in broker as the safe default.
4. **Direct mode** for teammates (opt-in, clearly labelled lower security tier).
5. **Inbound prompt-injection heuristics** (deterministic flags; model classifier in M4).
6. **Postbox** blind store-and-forward mailbox for offline recipients (ciphertext only).

Exit criteria: NAT scenario works; broker flow tested end to end with mock + HTTP stub;
revocation during review tested; Direct mode explicitly opt-in; docs updated.

## M3 — Adapters & UX

- OpenCode plugin v2 (hooks + MCP), Claude Code plugin/hooks, Codex hooks, Gemini
  extension; push notifications/wake best-effort; setup commands write configs with
  backups.
- Local web UI: connections, live transcript, approval inbox, rule editor, audit view.
- `tensord doctor` expanded; quickstart + demo video.

## M4 — Reviewer, classifier, PQ, hardening

- Reviewer improvements/eval harness with published red-team results (false-allow,
  false-deny, latency).
- Optional inbound prompt-injection classifier model.
- Hybrid PQ Noise handshake (ML-KEM-768 + X25519, ML-DSA-65 + Ed25519) after review.
- Sandboxed runtime (bwrap/Landlock/seccomp/cgroup) for ACP harnesses.
- External security audit; bug bounty preparation.

## M5 — Spaces, connectors, v0.1 release

- Shared Spaces (docs/boards, view/use/edit, P2P proxy, owner-authoritative ACL).
- Calendar free/busy connectors (CalDAV/ICS, then Google Calendar OAuth); files.
- Packaging (Homebrew tap, install script, Docker image), public docs, launch.

## M6 — Ecosystem → v1.0

- OpenClaw, Cursor, Copilot CLI, Hermes, Pi, OpenBot/OpenMausBot adapters.
- A2A bridge and Poppy client (business agents).
- Optional self-hosted blind Concierge (admission tickets, wake) and relay.
- Group orchestration across 1:1 threads; true group E2EE (sender keys → MLS) later.
- External audit, spec 1.0, governance.

## Current state

- Version: `0.1.0-alpha.1` (M1).
- Branch: `feat/m1-core` merged to `main` and pushed to `mavec-ai/tensord`.
- Next task (M2): iroh transport backend (do not start before M1 is merged/pushed).
