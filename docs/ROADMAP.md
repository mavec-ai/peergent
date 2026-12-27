# Peergent Roadmap

Milestones are sequential and gated. A milestone starts only after the previous one's
exit criteria are met, committed, and verified. No milestone claims features it has not
shipped. See `docs/superpowers/specs/2026-12-27-peergent-design.md` for the binding design.

## M1 — Core + safety foundation (delivered: v0.1.0-alpha.1, tagged as tensord)

Scope shipped:

- Rust workspace: `peergent-core`, `peergent-crypto`, `peergent-store`, `peergent-transport`,
  `peergent-llm`, `peergent` (daemon library), `peergent-mcp`, `peergent-cli`.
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
- Apache-2.0 repository pushed to `github.com/mavec-ai/peergent`.

Non-goals intentionally excluded: iroh/NAT traversal, relay, plugins/hooks, web UI,
Spaces, real connectors, classifier model, ACP runtime, broker daemon wiring, group
messaging, PQ handshake.

## M2 — Reachability + mediated runtime (in progress)

Ordered tasks:

1. **iroh transport backend — DELIVERED.** iroh 1.7 QUIC backend in
   `peergent-transport` (unified `Connection`/`TransportListener` over Noise/TCP and iroh;
   hole punching, relay fallback, optional n0 discovery; Ed25519 endpoint identity equals
   `identity.ed25519_pub`; TLS-exporter channel binding for SAS/transcripts). Invite
   payload v2 carries multi-endpoint descriptors (`tcp` and `iroh`); descriptor dialing
   races endpoints and falls back between transports; SQLite schema v3 stores
   `peer_endpoints` with transactional v1/v2 migration; CLI enables iroh by default with
   global `--no-iroh`; `serve` gained `--advertise`.
   Exit evidence (all met): `crates/peergent/tests/iroh_flow.rs` pairs and exchanges
   envelopes over iroh relay-only mode (simulated NAT, no direct IP transports) with
   local relay servers; dead-TCP→iroh and dead-iroh→live-TCP fallback tests; recording
   TCP proxy tests at transport and daemon levels assert plaintext markers never appear
   on the relay path; all TCP M1 tests remain green; store v1/v2→v3 migration tests;
   fmt/clippy/`-D warnings`/tests clean.
2. **Broker wiring — DELIVERED.** Daemon-owned broker runtime (`BrokerOptions`: model,
   raw free/busy connector, auto-draft flag, step budget) in `crates/peergent/src/broker.rs`;
   inbound peer messages can trigger a detached auto-draft run after the ack and
   `peergent ask --peer <peer> --request <task>` runs the broker on demand using the
   relationship's latest inbound message as untrusted context. Every proposal still flows
   through `submit_draft` (precheck → reviewer → allow/hold/deny), with the untrusted peer
   message and `draft_origin` (`broker_auto`/`broker_ask`) shown to the reviewer and the
   relationship id pinned across the blocking broker step. Calendar free/busy access goes
   through a per-run consent wrapper that re-checks `active` + `calendar.freebusy.read`
   on every query, caps windows at 31 days and slots at 256, and audits use/denial
   without slot contents; deterministic `StubFreeBusyProvider` is the default connector
   (real connectors remain M5). Trust-preset consent: `Daemon::set_preset` (transactional)
   and TTY-gated `peergent peers set-preset` with `relationship_preset_changed` audit.
   Broker proposals are text-only; CLI env `PEERGENT_BROKER_BASE_URL/MODEL/API_KEY`
   (falls back to the reviewer model) and `PEERGENT_AUTO_DRAFT`; `broker_mode`
   (`off`/`manual`/`auto`) exposed in `status`, `doctor`, and MCP `peergent_status` (no new
   MCP tools). Auto-draft guardrails: off by default, new inbound envelopes only, detached
   after ack and pinned to the triggering relationship id (revoke or revoke + re-pair
   fails closed), suppressed for pending/`sending` approvals, in-flight runs, automatic
   reply chains (`auto_reply_chain`), outbound rate (5 / 10 min), and a per-relationship
   automatic attempt budget (5 / 10 min, audits filtered by `rel_id`, fresh clock sample
   with future timestamps clamped).
   Exit evidence (all met): `crates/peergent/tests/broker_flow.rs` covers restricted
   preset denying `calendar_freebusy` (denial + failure audits, no pending) and
   collaborator promotion allowing it through hold/approve/deliver; `ask` using latest
   inbound context and errors/no-reply/oversized window; auto-draft pending/`sending`
   approval suppression, per-relationship attempt-budget suppression (two-peer test), and
   auto-reply-chain suppression; preset downgrade mid-run blocking the next tool query;
   reviewer seeing peer message + `broker_auto` origin and allowing a cited rule;
   two-sided auto-reply chain stopping after one automatic turn per side; revocation
   during broker model call, during reviewer call, during a failing reviewer call, and
   deterministic gated revoke + re-pair during broker and reviewer runs (pinned
   relationship id, no old-context draft);
   duplicate inbound envelope not re-triggering auto-draft (unit test over the real Noise
   channel); and a local OpenAI-compatible HTTP stub end to end (real
   `OpenAiCompatClient` for broker + reviewer: tool call → free/busy slots → proposal →
   reviewer allow → auto-delivered reply). CLI tests cover broker/auto-draft env
   validation, `ask` error path, status `broker_mode`, and `peers set-preset`
   validation/TTY gate. 128 workspace tests; fmt/clippy/`-D warnings` clean.
3. **ACP runtime adapter — DELIVERED (optional).** New library crate `peergent-acp`
   runs an external ACP v1 harness (`opencode acp`, `claude-agent-acp`, `codex-acp`,
   `gemini --acp`, or a custom shell-words command) as a draft runtime for explicit
   `peergent ask --runtime acp`; the built-in broker remains the default and the only
   runtime used by auto-draft. Process-level isolation: ephemeral 0700 temp workspace
   (canonicalized, removed after the run), parent env filtered to drop all `PEERGENT_*`
   variables and bare `PEERGENT` (case-insensitively) with `PWD`/`TMPDIR` pointed inside
   the workspace, own process group with PID-reuse-safe TERM → KILL escalation (only
   while the child is proven unreaped; wait errors never signal) and a Drop backstop,
   1 MiB per-message frame cap and 8 MiB per-run stream cap via a pump task, 16k-char
   draft cap,
   bounded stderr/tool-call/denial buffers. Default ACP client capabilities (no fs,
   no terminal, no auth/elicitation/plan/subagent/notice), `mcpServers: []`, and
   deny-all `session/request_permission` (RejectAlways > RejectOnce > Cancelled);
   unhandled agent→client requests get JSON-RPC method-not-found. Peer text is placed
   last inside random-nonce marker boundaries; drafts pass precheck → reviewer
   (`draft_origin: acp_ask`, peer message + draft shown) → hold/approve → deliver with
   the relationship id pinned across the run (revoke or revoke + re-pair fails closed).
   Audit events: `acp_permission_denied`, `acp_drafted`, `acp_no_reply`, `acp_failed`.
   CLI: `peergent ask --runtime broker|acp`, env `PEERGENT_ACP_AGENT` XOR
   `PEERGENT_ACP_COMMAND`, `PEERGENT_ACP_TIMEOUT_SECS` (1..=3600, default 120), status/
   doctor/MCP `acp_mode`; Ctrl-C/SIGTERM drops the ask future so guards clean up;
   MCP tool set unchanged. Kernel-level sandboxing (bwrap/Landlock/seccomp/cgroup)
   remains M4; a same-UID harness is trusted software whose untrusted model behavior is
   contained (deny-all permissions, stripped `PEERGENT_*` env, pipeline review), not a
   malicious local binary.
   Exit evidence (all met): `crates/peergent-acp` unit tests (presets, custom command
   quoting, OsString-safe env filtering, prompt bounds/nonce framing/sanitization,
   output classification, permission policy never selecting allow options, collector
   caps, workspace 0700/removal); `crates/peergent-acp-mock` integration tests with a
   configurable mock ACP agent (12 runtime tests: ok roundtrip + tool count + report
   env/cwd, permission deny/no-title fallback/allow-only cancel, unadvertised fs
   rejected, timeout kills child + grandchild, SIGTERM-ignoring harness escalated to
   SIGKILL, dropped run future cleans up, crash sanitized stderr + early exit error,
   protocol-version mismatch (v2/v3)/auth-required/refusal/empty/max-tokens
   classification, huge output + oversized single frame + 8 MiB stream flood bounded,
   spawn/invalid-request errors, concurrent isolation, child-process env-scrub probe;
   10 daemon tests: validation errors, hold → approve → deliver
   with latest inbound + rules in mock report, permission denial audits, refusal/crash/
   timeout/max-tokens/auth-required audits, reviewer `acp_ask` origin + cited-rule
   auto-send, oversized rules truncation, gated revocation and revoke + re-pair, and
   auto-draft with broker + ACP configured never spawning ACP; pipeline precheck blocking
   a secret ACP draft; a child-process probe proving `PEERGENT_*` env scrubbing end to end;
   and a flooding harness tripping the 8 MiB stream cap). CLI tests cover ACP env
   validation, `ask --runtime acp` errors, `--runtime` parsing, status/MCP `acp_mode`,
   and pure ask-JSON mapping for all outcomes. 175 workspace tests; fmt/clippy/
   `-D warnings` clean.
4. **Direct mode** for teammates (opt-in, clearly labelled lower security tier; next).
5. **Inbound prompt-injection heuristics** (deterministic flags; model classifier in M4).
6. **Postbox** blind store-and-forward mailbox for offline recipients (ciphertext only).

M2 overall exit criteria (tasks 1–3 met; Direct mode pending): NAT scenario works;
broker flow tested end to end with mock + HTTP stub; revocation during review tested;
ACP runtime tested end to end with a mock harness; Direct mode explicitly opt-in;
docs updated.

## M3 — Adapters & UX

- OpenCode plugin v2 (hooks + MCP), Claude Code plugin/hooks, Codex hooks, Gemini
  extension; push notifications/wake best-effort; setup commands write configs with
  backups.
- Local web UI: connections, live transcript, approval inbox, rule editor, audit view.
- `peergent doctor` expanded; quickstart + demo video.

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

- Version: `0.2.0-alpha.1` (Peergent rename release; bundles M1 + M2 Tasks 1–3). The M1
  tag `v0.1.0-alpha.1` remains historical under the former tensord name; the rename is a
  breaking pre-release namespace change with no compatibility shim (see
  `CHANGELOG.md`).
- M1 complete and tagged; M2 Task 1 (iroh transport backend, protocol v2, schema v3),
  M2 Task 2 (broker wiring, `peergent ask`, optional auto-draft, consent-aware free/busy
  stub, trust-preset consent), and M2 Task 3 (optional ACP runtime adapter for explicit
  `peergent ask --runtime acp`, process-isolated mock-tested harness execution) delivered.
- Branch: `main` (feature branches merged and pushed to `mavec-ai/peergent`).
- Next task (M2 Task 4): Direct mode for teammates (opt-in, clearly labelled lower
  security tier) — the remaining required M2 exit criterion.
