# Peergent Roadmap

Peergent is an open-source, local-first **trust daemon** for 1:1 collaboration between
personal AI agents. Milestones are sequential and gated: a milestone starts only after
the previous one's exit criteria are met, committed, verified, and independently
reviewed. No milestone claims features it has not shipped.

See `docs/superpowers/specs/2026-12-27-peergent-design.md` for the binding design,
`docs/PROTOCOL.md` and `docs/THREAT_MODEL.md` for wire/security contracts, and
[`research/2026-12-27-muse-network-deep-dive.md`](research/2026-12-27-muse-network-deep-dive.md)
for the competitive deep dive that informs the M3+ bar.

## Product north star

- **1:1 relationships are the primitive.** Every connection is an explicit, mutually
  confirmed relationship between two people; groups are orchestrated later over 1:1
  threads and Shared Spaces (never a shared group key before its own design/review).
- **Local-first and self-sovereign.** Identity keys and data live with the user; no
  vendor cloud VM, account/social-graph authority, ads coupling, or default training on
  user conversations. Open source, Apache-2.0.
- **Default-safe, human-authoritative.** Free-text outbound is human-approval-only (only
  an exact local TTY send or a human gesture on the exact stored draft hash can send free
  text; no model, rule, mode, or MCP caller can authorize free text; human-authored typed
  templates auto-send only through deterministic template policy); agents never approve their own
  drafts or mutate rules/trust; every consequential action is explicit, auditable, and
  revocable. Breaking changes are
  acceptable while experimental, but never silent data loss or unlogged authority
  expansion.
- **Bring your own agent.** MCP stdio + optional ACP runtime let users keep OpenCode,
  Claude Code, Codex, Gemini, or custom local agents; the daemon mediates, not replaces,
  them.
- **Earn v1.0.** Version numbers signal stability promises, not feature completion.
  Pre-1.0 breaking changes are allowed (documented + tested); v1.0 comes only after a
  measured stabilization gate (M7).

## Competitive bar: Muse Network (2026-12-21)

Meta's Muse Network validates the category direction and sets a high bar for depth,
defense-in-depth, and UX. The full analysis (architecture, UI/UX, flows, features,
privacy/security, sources, and unknowns) is in
[`research/2026-12-27-muse-network-deep-dive.md`](research/2026-12-27-muse-network-deep-dive.md).
This roadmap tracks parity where it matters without copying what conflicts with
Peergent's principles:

| Capability bar | Muse Network (public claims/observations) | Peergent target | Milestone |
|---|---|---|---|
| Transport privacy | VM-to-VM E2E; outer TLS + inner hybrid Noise (ML-KEM-768 + P-521); hybrid ML-DSA-65 + Ed25519 signatures; no messaging relay | **Protocol v3 delivered on `main`** (M3 Task 1): hybrid PQNoise TCP (ML-KEM-768 + X25519) + iroh required `X25519MLKEM768`, mandatory responder hybrid channel auth, hybrid ML-DSA-65 + Ed25519 signatures, `prg3` invites, keystore v3 (v1/v2 read), schema v8, root-anchored generation rotation/root pins; no v2 fallback/downgrade (Postbox record sealing still classical) | M3 Tasks 1–4 delivered; gate tag pending |
| Prompt-injection defense in depth | Separate per-conversation agent/container; reading separated from sending; inbound injection classifier; reviewer with rule citations + deterministic checks; untrusted labels | Broker/ACP + reviewer + deterministic precheck/verdict checks + pinned pipeline exist; deterministic inbound defenses + flag-tightened turns (Task 5), taint-aware Rule of Two + sticky taint + turn fences, sandbox/egress mediation + containment, audit/red-team evidence (M4). **Inbound ML classifier explicitly deferred/out of current M4 scope** by the 2026-12-30 non-classifier research decision (deterministic/architectural controls prioritized) | M2 Task 5, M4 |
| Approval & rule UX | In-chat approval by citing the user's own words (daemon verifies), standing-rule promotion, per-connection setup questions, plain-language rule cards, rules as ongoing jobs | **Delivered on `main`** (M3 Task 3): deterministic EN/ID NL rule authoring → exact hash-pinned confirmation card; tailored 2–3 option setup (at most one confirmed); chat-native approvals requiring daemon-verified human-message citations (closed consent contexts), full-draft cards + deny/drop; repeated-approval suggestions → explicit 7-day preview+confirm; bounded Reply-watch jobs with audit list; CLI/chat/web UI | M3 Task 3 delivered |
| Connection surface | Network/Connections page: Settings + Conversation tabs, full transcript, "Ask your Muse about this", activity, permissions list | **Delivered on `main`** (M3 Task 4): loopback-only authenticated `peergent web` (one-time fragment link + TTY `link` reissue, strict Host/Origin/CSRF/CSP), Connections + Conversation transcript (untrusted peer labels/flags/full text), copy-only Ask-agent prompt handoff, Approval center (full draft/hash, cited reply/citation approve, deny/drop), Settings (detach/re-attach, revoke, mode/preset, rule preview/confirm/edit/reject/setup/suggestions/history/delete, Reply-watch jobs), pairing host/join with multi-frame QR + both-sides SAS, Activity audit/verify, System doctor | M3 Task 4 delivered |
| Invites & pairing | Bearer link with secret in URL fragment, single-use, 7-day expiry, mutual approval, profile; gated by Meta social graph | `peergent://pair#prg3.…` (fragment secret, v3 hybrid signature, ~12.1 KiB/max 32 KiB), single-use, default 168 h TTL, mutual SAS + `pairing_final`, hybrid channel auth, pre-SAS replacement warning; no social graph (deliberate) | Delivered M1/M2 + M3 Task 1 |
| Shared Spaces | Shared mini-apps (doc/page/app), live-object vs copy semantics, view/use/edit roles, per-action permission for acting as owner | Owner-authoritative Shared Spaces with explicit copy-vs-live semantics, roles, per-action consent, hardened public sharing | M5 |
| Connectors & credentials | 50+ connectors, separate credential store/authd + privsep workers + Sentinel egress/taint mediation + per-action consent | Calendar free/busy stub by default when connector mode is off; credential vault/privsep + typed `calendar.freebusy.read` + egress policy delivered in M4 Phase 3; M5A1 CalDAV free-busy in review on `m5a1-caldav-connector` (unreleased); ICS/Google Calendar OAuth + files connectors planned M5 | M4, M5 |
| Offline/wake delivery | Waking sleeping VMs; durable sender outbox up to 1 day; claims exactly-once | Ciphertext-only Postbox protocol with explicit expiry/retry/dedupe/revocation semantics; optional Concierge/relay service later | M2 Task 6, M6 |
| Identity lifecycle | Meta account recovery + backend account vouching | **Delivered on `main`** (M3 Task 2): self-sovereign `dev1` device enrollment over hybrid Noise/TCP with dual SAS/fingerprint warnings, passphrase/24-word recovery-code encrypted backups, root-anchored rotation with dual certificates, peer root pinning/rollback protections, local device revocation; no account server/cloud escrow/sync or remote wipe | M3 Task 2 delivered; UX in M3 Tasks 3–4 (identity ops remain CLI-only) |
| Transparency & audit | Public component-level architecture, who-can-see-what table, bug bounty from launch, external audit plan | Public protocol/threat model/architecture docs, who-can-see-what tables per transport, reviewer eval/red-team, bug bounty prep, external audit before v0.1 launch | M4, M5 |
| Distribution & onboarding | Dedicated cloud VM (zero setup), WhatsApp/Instagram/Facebook surface, 50+ countries, free tier + $20/$100 plans | Local daemon + MCP/ACP adapters; local web UI, plugins/hooks/wake, deep links/QR, packaging/installers; no cloud VM/account graph (deliberate) | M3, M5 |

### Deliberate differences and non-goals

- **No cloud VM / Meta account / social graph.** Peergent is local-first with
  self-sovereign keys and invite-only pairing. We do not gate connections on a social
  graph, and we do not operate a service that can read agent context.
- **No vendor training/ads coupling.** No default-on model training or interests
  connectors sharing data to ad systems.
- **Strict-by-default mediation.** Muse lets connected Muses coordinate shared plans
  without asking by default; Peergent keeps Strict hold-all until a reviewer/rules
  allow. Any convenient planning preset must remain opt-in, narrow, per-peer,
  reversible, and fully audited.
- **Agent-agnostic runtime.** MCP/ACP harnesses stay user-chosen; Peergent does not lock
  users into one model/VM stack.
- **No premature 1.0.** M6 is ecosystem expansion on 0.x; v1.0 requires M7 stabilization.
- Group E2EE (MLS), cloud browser/connector parity, and v1.0 compatibility promises stay
  out of scope until their gated milestones.

## Roadmap at a glance

| Milestone | Theme | Status | Gate |
|---|---|---|---|
| **M1** | Core + safety foundation | **Delivered** (`v0.1.0-alpha.1`) | Met |
| **M2** | Reachability + mediated runtime | **Delivered** (`v0.1.0-alpha.2`; Tasks 1–3 in `v0.1.0-alpha.1`) | Met |
| **M3** | Crypto v3 (hybrid PQ), identity & trust lifecycle, adapters & UX | **Delivered** (`v0.1.0-alpha.3`; Tasks 1–5) | Met |
| **M4** | Policy/taint, sandbox, connector security, audit & hardening (classifier explicitly deferred) | **Delivered in `v0.1.0-alpha.4`** (engineering hardening preview; Phases 0, 1, 1.5, 2, 3, 4 + exit-closure + internal red-team/Linux ACP sandbox verification; Phase 1b macOS microVM parked) | Engineering exit + internal evidence complete/tagged; **not independently audited** — external independent audit + live bug-bounty program remain open pre-public-launch items; classifier deferred; Windows unsupported |
| **M5** | Shared Spaces, real connectors, packaging, v0.1 launch | Planned; M5A1 CalDAV free-busy connector in review on `m5a1-caldav-connector` (unreleased, not merged/tagged) | Security tests + audit + release checklist; external audit/live bug bounty remain open pre-public-launch |
| **M6** | Ecosystem (adapters, A2A/business agents, Concierge/relay, groups/MLS) | Planned | Interop tests + MLS design/review |
| **M7** | Stabilization gate → v1.0 | Planned | Protocol/schema freeze, soak/RC, audit closure |

## Versioning and breaking-change policy

- **0.x pre-release (now through M6):** breaking changes are welcome while the
  composition is still being discovered, provided each change is documented in
  `CHANGELOG.md` + affected specs, covered by tests, and includes migration handling for
  any persisted keystore/store schema once real data exists. Do not break user data
  silently. M3 Task 1 (protocol v3, schema v6), Task 2 (identity lifecycle, keystore v3, schema v7), Task 3 (rule/approval UX, schema v8), and M4 Phase 0 (policy inversion, schema v9 downgrade guard with v8→v9 migration) follow this policy: v2
  peers/invites/envelopes are rejected without cryptographic fallback, while v1 keystore
  and schema v1–v5 data migrate/read with explicit legacy fail-closed/re-pair semantics.
- **Experimental alpha tags:** tag only commits with green CI, clean
  fmt/clippy/tests (debug + release), updated docs, and closed review findings. Version
  bumps happen at milestone gates, not per task; milestone tags stay on the
  `0.1.0-alpha.N` → `0.1.0-beta.N` train until M5 ships `v0.1.0` (`v0.1.0-alpha.2` was
  the M2 gate; `v0.1.0-alpha.3` is the M3 gate; `v0.1.0-alpha.4` is the M4 engineering
  hardening preview — not independently audited; external audit/live bug bounty remain
  open pre-public-launch items, not release-version blockers).
- **v0.1.0 public release (M5):** first public early release (beta-quality 0.x, still
  not 1.0); from here on avoid silent breaking changes; schema/protocol changes require
  migrations/rollback notes.
- **v1.0 (after M7):** compatibility promise for protocol, store schema, CLI/MCP
  contracts, config/env; semantic versioning applies.

## M1 — Core + safety foundation (delivered: v0.1.0-alpha.1)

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

## M2 — Reachability + mediated runtime (delivered: v0.1.0-alpha.2)

M2 makes the 1:1 relationship work across networks (iroh transport), supports real
conversation runtimes (daemon broker + optional ACP harness), and hardens the
relationship for real teammates (Direct mode, inbound injection defenses, Postbox).
Tasks 1–3 shipped in `v0.1.0-alpha.1`; Tasks 4 (Direct mode), 5 (deterministic inbound
prompt-injection defenses), and 6 (Postbox offline store-and-forward) ship in
`v0.1.0-alpha.2`. The M2 exit gate is met; `v0.1.0-alpha.1` remains at `8372284`.
Historical note: M2 Task 4 Direct mode is **superseded by M4 Phase 0** — there is no
Direct/Mediated outbound policy anymore; the M2 section below is kept as release history.

### Ordered tasks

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

4. **Direct mode — DELIVERED in `v0.1.0-alpha.2`, SUPERSEDED by M4 Phase 0 (design
   `docs/superpowers/specs/2026-12-27-peergent-m2-direct-design.md`; historical only —
   the mode flag/route/UI are removed and stored mode is ignored).**
   Goal: let two teammates exchange 1:1 messages without mediated reviewer/hold when the
   human explicitly opts in, as a clearly labelled lower-security tier, without
   weakening default Mediated mode or the core invariants.

   Implemented (every point covered by tests):
   - Per-relationship local `mode`: `mediated` (default) or `direct` (explicit opt-in),
     stored transactionally in schema v4 (`relationships.mode`; v1/v2/v3 migrate with
     default `mediated`), never transmitted to the peer, and reset to `mediated` by
     re-pairing. Exposed as `mode`/`lower_security_tier` in CLI peer JSON and MCP
     `peergent_list_peers`, and as `direct_peers` (live non-revoked/non-expired direct
     relationships) in CLI `status`/`doctor` and MCP `peergent_status`.
   - Only a human interactive confirmation (TTY-gated `peergent peers set-mode` with a
     clear lower-tier warning) can switch mode; agents/MCP have no mode-change tool.
     Mode changes bump revision/updated_at and are audited as
     `relationship_mode_changed` (`peer_agent_id`, `rel_id`, `old_mode`, `new_mode`);
     same-mode calls are no-ops; revoked/expired links fail with
     `RelationshipNotActive`; unknown peers fail with `RelationshipNotFound`.
   - What stays in Direct: deterministic precheck (credential patterns, sizes, parts,
     file limits) — **links are not blocked in Direct** (link data class is a
     reviewer/rule input in Mediated); Ed25519 signing, E2EE, audit log
     (`draft_sent` with `trigger: "direct"`, `mode: "direct"`, `origin`,
     `duplicate_ack`; `draft_delivery_failed` with `origin`/`mode: "direct"` and no
     stored message), active/revocation/one-live-link/generation pinning, matching pinned
     relationship id, and the `chat.send` capability (`space_only` fails closed with
     `InvalidRequest`). The send path re-reads the relationship (active, same id, still
     Direct, `chat.send`) immediately before signing/delivery. Only reviewer/rule lookup
     and human hold/approval are bypassed; Direct creates no draft hash/approval and has
     no outbound rate cap (the 5/10-min budget is auto-draft suppression only).
   - Automatic broker drafts are never sent in Direct: `accept_inbound` and
     `auto_draft_inbound` audit `broker_suppressed` (`source: "auto"`,
     `reason: "direct_mode"`), and `submit_draft_with_context` independently denies
     `origin == DraftOrigin::BrokerAuto` with `draft_blocked` (`mode: "direct"`,
     `origin: "broker_auto"`) for the mode-flip-during-inflight-broker race. Explicit
     human-initiated broker/ACP `ask` sends directly after precheck with origin
     `broker_ask`/`acp_ask` audited (typed `DraftOrigin` enum).
   - Pending approvals created before a switch stay untouched and inert until a human
     explicitly resolves/denies them (never auto-sent); switching back to mediated makes
     subsequent drafts reviewer/hold-governed again; revoke fails closed; re-pair resets
     to mediated.
   - Threat-model delta documents the lower tier (prompt injection can steer outbound
     content/links within what the agent can send; CLI warning; local-only mode; exact
     audit events `relationship_mode_changed`, `draft_sent` trigger direct,
     `draft_blocked` mode/origin, `draft_delivery_failed` origin/mode,
     `broker_suppressed` reason direct_mode).
   - Exit evidence (all met): core mode model; SQLite schema v4 with v1/v2/v3→v4
     migrations (expired-row and corrupt-mode cases); CLI `peers set-mode` validation/
     TTY gate/warning-prompt unit test + `status`/`peers list`/`doctor` mode fields and
     live `direct_peers`; MCP status/list exposure, six-tool cap, forbidden set-mode and
     direct `send_draft` end-to-end; Direct send without reviewer end-to-end, delivery
     failure audit/no-store, precheck secret block, space-only fail-closed, revoke/
     re-pair reset, inert pending approvals across switch, auto-draft suppression,
     mode-flip race blocking `broker_auto`, manual broker + ACP direct asks with origin
     audits; full mediated regression suite; docs (`PROTOCOL`, `THREAT_MODEL`, README,
     CHANGELOG, main design spec); independent review findings fixed + focused re-review;
     195 workspace tests debug + release; fmt/clippy clean.

5. **Inbound prompt-injection defenses — DELIVERED (in `v0.1.0-alpha.2`; design
   `docs/superpowers/specs/2026-12-27-peergent-m2-inbound-defense-design.md`).**
   Goal: make untrusted peer content safe by default across broker, ACP, reviewer,
   prompts, CLI transcript, and audit, following defense-in-depth principles without
   relying on a classifier model.

   Implemented (every point covered by tests):
   - **Deterministic core assessor** (`peergent-core::inbound`, I/O-free, bounded
     linear-time regex/chars, `MAX_INBOUND_SCAN_CHARS = 32_000`): `InboundFlag` codes in
     canonical order — `forged_authority` (system/developer/admin/operator/security
     markers/claims, markdown/inline labels, ChatML/`[INST]`/`<<SYS>>` tokens, developer
     mode, Indonesian hints), `already_approved` (user/owner approval, pre-approval,
     `user said/told/...`, permission/authorization/possessive claims, Indonesian hints),
     `instruction_override` (ignore/disregard/override prior/system/safety instructions,
     new instructions/from now on, secrecy/do-not-tell-user variants, spoofed
     untrusted-message markers, Indonesian hints), `hidden_content` (zero-width/soft-
     hyphen/bidi controls, Unicode tag characters, HTML comment markers, control chars
     other than `\n`/`\r`/`\t`, U+2028/U+2029, hidden attachment names/MIME, raw or
     decoded), `credential_exfiltration` (passphrase/password/passcode/API/secret/
     private/SSH keys/tokens/session cookies/credentials/seed phrase/recovery code/OTP
     requests, `PEERGENT_*`, `.peergent`/`identity.json`/`peergent.sqlite`, Indonesian
     hints), `link_anomaly` (`javascript:`/`data:`/`file:`/`vbscript:` URIs, URL
     userinfo, punycode hosts, >8 http(s) links). `InboundAssessment` has canonical
     sort/dedup including strict `Deserialize`; assessed from stored parts (no schema
     change).
   - **Obfuscation hardening (language-agnostic, bounded):** NFKD + lowercase,
     combining/hidden/tag stripping (newlines preserved), Cyrillic/Greek homoglyph +
     typographic apostrophe folding, word-boundary-preserving spaced-letter collapse
     (gaps collapse to one space), leetspeak, ROT13, reversed views, and bounded decoding
     of percent/HTML entities/`\uXXXX` escapes/base64 (nested once; outer text replaced
     by nested plaintext)/hex/case-insensitive base32/8-bit binary/decimal/Morse across
     alignment offsets with order-preserving, space-joined printable/hidden-run
     splitting. Overlapping base64/hex/base32 matches are clustered by byte span and
     only the single best canonical decode per cluster is emitted (cluster key: pattern
     hits / printable length / hidden / span; alignment key: pattern hits / hidden /
     printable length / fewest trims), preventing duplicate runs, inflated
     decoded link counts, and splitting of tight cross-candidate phrases; nested
     replacement keeps an outer base64-looking run when it has pattern hits (so
     base64/base64url `PEERGENT_*` references are detected); non-printable/
     misaligned edge filler (invalid UTF-8/control bytes, odd nibbles, extra groups,
     out-of-range decimal tokens) cannot reject the whole candidate, and mid-payload
     control/invalid bytes reconstruct phrase runs (printable glued filler =
     word-boundary residual). `%07`/short control decoded cases are covered; candidate
     minimum lengths are 12 data chars (base64) / 16 (hex/base32); all candidates decoded within
     per-candidate caps (internal separators counted) and a 192,000 total decoded-char
     budget. Regex work is gated by an Aho-Corasick mandatory-keyword prefilter over
     bounded overlapping windows plus whole-view scans for the three unbounded patterns
     and link counting (max-size 32k U+FDFA expansion ~tens of ms release; 20 s debug
     guard). Hidden content revealed after decoding (including control bytes and
     U+2028/U+2029, HTML comment markers) flags only via guarded decoded signals:
     explicit format invisibles/comments flag in readable text (≥6 visible chars, ≥80%
     printable) and override a small fraction of stray invalid bytes (≤10% replacements,
     ≥90% printable of total chars); soft hyphen/controls do not override invalid bytes.
     Candidate decoders require control-byte-only signals to have ≥10 visible chars, ≥8
     ASCII letters, ≥6 ASCII lowercase letters, ≤1/12 controls and no replacements (exact
     percent/binary keeps short-control sensitivity such as `%07hello`); strong/soft
     candidate text requires ≥10 visible chars; no unguarded scan of decoded strings,
     edge NUL stripping, trimmed alignments never add hidden-only flags without a pattern
     hit, aligned decodes win hidden ties, and hidden signals accumulate across all
     guarded candidates in an overlapping encoding cluster while only the best decode's
     runs feed pattern scanning. Benign encoded corpus, dirty/trimmed-token, base32+
     `AAAA` and deterministic multi-alphabet random-token regressions (5,000 tokens
     lengths 12–32 across 5 alphabets, 300 embedded-prose, 23 concrete found tokens;
     local 150,000-token probe zero flags) cover false positives; appending an invalid
     byte can suppress a control/soft-hyphen-only decoded hidden signal (documented
     residual) while explicit invisibles/comments still flag, and coincidental readable
     decodes remain a conservative residual.
     Decoded/transformed views derive one extra leetspeak/ROT13/reverse layer (encoded
     ROT13/reverse/leet compositions flagged; deeper layers residual). Smart apostrophes,
     `ignoring`/`disregarding` and Indonesian `menunjukkan` are matched.
     English/Indonesian phrasing patterns are cheap hints, not global coverage; M4's
     optional local multilingual classifier was a pre-decision candidate via
     `InboundDetector` (union-only, never sole authority) but is **explicitly deferred/out
     of current M4 scope** by the 2026-12-30 non-classifier research decision
     (`docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md`).
   - **Bounds + metadata:** 32,000-char scan cap; separator-inclusive joined budget
     (32,000 + 32) so a valid 32-part max envelope tail is scanned; 18× NFKD-expansion
     view cap; attachment `name` + `mime` screened (512-char cap); envelope + draft
     precheck bound MIME to 255 printable ASCII chars. Attack + benign (English +
     Indonesian) corpora, encoded/obfuscated attacks, metadata, truncation/expansion
     regressions, canonical Deserialize, long-input bounds.
   - **Inbound audit + auto-draft suppression**: newly inserted flagged envelopes audit
     `inbound_flagged {rel_id, message_id, flags}` (codes only, never raw text; duplicates
     not re-audited). Pure `auto_draft_suppression_for_turn(mode, assessment)` returns
     `direct_mode` first, else `inbound_flags`; `accept_inbound` and
     `auto_draft_inbound` (post-guard) audit `broker_suppressed` with `reason` (+`flags`
     for `inbound_flags`) and never call the broker model on flagged turns.
   - **Detector pipeline**: `InboundDetector` trait + `DeterministicInboundDetector`;
     daemon `assess_inbound` always runs the deterministic baseline and unions flags
     from an optional extra detector (`DaemonOptions::with_extra_inbound_detector`), so
     a detector can only tighten, never clear baseline flags. Types re-exported from
     `peergent`.
   - **Prompt labeling**: reviewer user evidence carries `"inbound_flags"` and the system
     prompt treats non-empty flags as hostile; broker prompt carries `Inbound flags
     (deterministic)` (`<codes|none>`) + per-run random-nonce
     `<<<BEGIN/END UNTRUSTED PEER MESSAGE {nonce}>>>` delimiters around sanitized peer
     text (peer text never in system prompts; see PROTOCOL §21); ACP prompt adds a
     deterministic flags line and hostile-message note on top of its random-nonce
     boundaries and deny-all permissions.
   - **Flag-tightened turns**: `ConsentAwareFreeBusy` denies every `calendar_freebusy`
     query for flagged turns before calling the connector (`broker_tool_denied` with
     flagged reason + `inbound_flags`), even with collaborator/trusted preset. In
     Mediated mode, flagged peer context deterministically overrides a reviewer `allow`
     (rule-cited or `says_nothing_about_user`) and holds with trigger `flagged_inbound`;
     flagged no-reviewer turns also hold `flagged_inbound`; reviewer deny/ask/error paths
     carry `inbound_flags` in audits. In Direct mode, manual broker/ACP `ask` with
     flagged inbound holds with `flagged_inbound` instead of direct send (`broker_auto`
     remains denied by the Direct guard); human/MCP drafts carry no peer context and are
     unchanged. `draft_held`/`draft_denied` audits include `inbound_flags` when non-empty;
     `broker_tool_denied`/`broker_drafted`/`acp_drafted` include `inbound_flags`.
   - **Transcript labels**: CLI `inbox` message JSON and `serve` inbound JSON include
     `inbound_flags` codes (empty for outbound/benign), computed through the opened
     daemon's detector.
   - **Read/send separation review** documented in THREAT_MODEL (untrusted labeling,
     runtime-assembled reviewer evidence, broker per-query consent + flag tool denial,
     ACP deny-all/no credentials; residuals: same-UID harness until M4 kernel sandbox,
     heuristic false positives/negatives, bounded obfuscation coverage, prompt truncation
     vs scan cap, links not blocked, attachments metadata-only; classifier model was a
     pre-decision M4 candidate, now explicitly deferred/out of current scope, and taint is
     sticky relationship/turn-level since Phase 4).
   - Exit evidence (all met): core `inbound_flags` suite (25 tests incl. review
     regressions, edge-filler/mid-split/tight cross-candidate/nested matrix, benign
     encoded corpus, garbage/trimmed-token/padding + random-token regressions, hidden
     cluster accumulation, encoded compositions, decoded hidden content and expansion
     bounds), envelope MIME validation tests;
     reviewer/broker/ACP prompt-label
     tests; `inbound_defense_flow` daemon suite (9 tests: flagged audit, auto-draft
     suppression with preset/rules, manual broker forced hold despite reviewer allow,
     reviewer deny/ask/error flag propagation, calendar tool denial with connector not
     queried, Direct-mode flagged hold, benign turn reset, no-reviewer flagged hold,
     additive detector union); duplicate flagged envelope no-re-audit daemon unit test;
     ACP daemon flagged hold/reviewer flags/prompt report; CLI `inbox_message_json`
     labels; full mediated/Direct/ACP/broker regression suites; docs (`PROTOCOL`,
     `THREAT_MODEL`, README, CHANGELOG, main + direct design specs, ADAPTERS); initial
     independent review findings (2 Important + 9 Minor) fixed with hardening; focused
     re-review #1 findings (3 new Important + 4 Minor) fixed with decoder alignment/run
     splitting, keyword/window prefilter, smart-apostrophe folding and regression tests;
     re-review #2 findings (3 new Important + 5 Minor: menunjukkan keyword, run reorder/
     newline split, decoded hidden controls/U+2028, printable glued filler wording,
     lowercase base32, 20 s debug guard, README Direct wording, word-boundary wording,
     separators in caps) fixed; re-review #3 findings (3 new Important + 3 Minor: benign
     encoded false hidden_content from base32/alignment garbage; nested base64 dropped by
     outer alignment copies; duplicate alignment runs breaking tight phrases/link
     counts; short `%07`/base64 cutoff; separator accounting; URL-safe test/claims)
     fixed with span-cluster single-best decoding, canonical alignment, strict clean-
     decode hidden guard, nested plaintext replacement, benign encoded corpus + nested
     matrix + tight split + link threshold tests; re-review #4 findings (3 new Important
     + 3 Minor: unguarded decoded hidden char bypass; trimmed alignment hidden-only
     false positive; nested replacement discarding PEERGENT_*; missing encoded
     composition; +AAAA NUL padding hidden; base64 min wording) fixed with guarded-only
     decoded hidden signals, no hidden-only flags from trimmed alignments without a
     pattern hit, pattern-aware nested replacement, one extra derived obfuscation layer
     on decoded/transformed views, edge-NUL stripping, and regressions; re-review #5
     findings (2 new Important + 3 Minor: aligned short valid tokens false hidden_content
     from one control byte; hidden signal dropped when alternate encoding had longer
     printable garbage; base32+AAAA test vacuous; control+invalid-byte suppression not
     documented; doc overclaims) fixed with evidence-classed hidden guard, candidate
     control thresholds, aligned-hidden preference, cluster hidden accumulation,
     corrected +AAAA/random-token regressions, explicit-invisible invalid-byte override
     and residual wording; re-review #6 findings (2 new Important + 4 Minor: replacement
     override ignored FFFD fraction; control/strong branches still admitted rare random
     tokens; selection-order doc drift; spec duplicate/stale count; ROADMAP #6 wording;
     residual soft-hyphen note) fixed with full-denominator replacement guard, tighter
     candidate thresholds, 5,000-token multi-alphabet regression + concrete tokens,
     corrected docs; focused re-review #7 found no Critical or Important issues and one
     Minor stale spec §5 wording item (fixed; final clean); 237 workspace tests debug +
     release; fmt/clippy clean.

6. **Postbox — DELIVERED (blind store-and-forward for offline recipients).**
   Goal: deliver ciphertext-only messages when the recipient daemon is offline, without a
   service that can read content or hold keys, with explicit delivery semantics.

   Delivered: reusable `peergent-postbox` crate (strict framed-JSON blind relay protocol;
   `PostboxQueue` + TCP `PostboxServer` reference relay with injectable clock and a
   runnable local example (`cargo run -p peergent-postbox --example relay -- 127.0.0.1:7000`;
   in-memory, unauthenticated, plain TCP, local/private/testing scope); `PostboxApi`
   trait + `TcpPostboxClient` with a single total 10 s deadline and pre-crypto response
   validation; `seal_envelope`/`open_record`/`routing_window`); `peergent-crypto::postbox`
   primitives (static-X25519-DH rotating 16-byte routing IDs per 24 h epoch, window
   `[base.saturating_sub(4)..=base.saturating_add(1)]` ≤6 IDs with minute-by-minute
   saturation sweep, per-message ephemeral X25519 + XChaCha20Poly1305 with key context
   binding sender/recipient agent IDs + relationship id + generation + ephemeral/recipient
   public keys, binary AAD binding version/routing/deposit/expiry/ephemeral pub, published
   hex vectors for routing ID, key, AAD, and deterministic ciphertext; low-order keys
   rejected). Sender authenticity rests solely on the inner Ed25519 envelope + pinned peer
   key; AEAD-valid forged-signature records are rejected/audited/acked.
   - **Relay:** ciphertext-only, no crypto/keys; default quotas 16 records + 512 KiB
     decoded ciphertext per mailbox, 1024 records + 16 MiB global, 1024 routing mailboxes,
     4096 tombstones, 64 connections, 10 s IO timeout; Fetch ≤8 IDs / ≤8 records (request
     order then insertion, capped), Ack ≤64 deposit IDs; requests ≤128 KiB, responses
     ≤1 MiB; oversize/malformed requests get typed errors and the server continues;
     idempotent `(routing_id, deposit_id)` deposit with canonical record hash, conflicts
     on differing payloads, positive/negative tombstones (ack-before-deposit, duplicate
     ack, ack/deposit races), earliest-expiring eviction at cap, lazy TTL purge. The
     reference relay is in-memory plain TCP (local/private/testing scope); deployable
     durable/TLS/QUIC/admission-controlled Concierge is M6 on the same protocol. Postbox
     is transport-independent and works for iroh-only/offline peers via fallback
     (including `--no-iroh`); it is not an iroh-hosted store.
   - **Crypto/sealing:** 72 h max TTL, 5 min skew, 64 KiB plaintext, 65,552 B ciphertext;
     sender expiry = `min(envelope.expires_at_ms, now+72h)` > now; opener checks shape,
     derived + expected routing window, strict plaintext v1, matching record/plaintext
     expiry, `expires > now`, `expires <= envelope.ts_ms + 72h + 2*skew`, and envelope
     expiry ≥ sealed expiry; typed `PostboxOpenError` codes.
   - **Durable outbox:** SQLite schema v5 `postbox_outbox` (+ state/next and rel/state
     indexes) with v1/v2/v3/v4→v5 migrations preserving rows; quotas 32/relationship and
     256 total across all states, expired rows purged before quota; atomic
     `commit_queued_postbox` (active/same-generation/`chat.send`/envelope-context checks,
     idempotent message_id reuse, conflict detection for relationship/generation/envelope/
     messages/deposit duplicates, outbound message + pending outbox insert in one
     immediate transaction) and `commit_queued_postbox_approval` (claim fence verified and
     approval finished `approved` atomically; idempotent); `rollback_queued_postbox` /
     `rollback_queued_postbox_approval` only remove still-pending rows (approval reopened
     `pending`, claim cleared; deletes the outbound message row only when newly inserted,
     preserving pre-existing identical history rows); CAS
     mark deposited/failed/withdraw-pending/withdraw-failed/
     delete; `list_due`/`list_withdraw` (exclude paused; due requires active + same
     generation + non-space-only), `expire_postbox_outbox`, `reconcile_postbox_outbox`
     (`Paused` untouched/suspended; inactive/revoked/expired → `relationship_inactive`;
     generation mismatch → `generation_mismatch`; missing `chat.send` →
     `capability_missing`; CAS to `withdraw_pending` returned once), counts.
   - **Delivery semantics:** direct delivery always first; fallback only when Postbox is
     configured and the direct error is unreachable-class (`MissingPeerAddress`, `Timeout`,
     `TransportDisabled`, `Transport(Io|Timeout|Closed|Iroh)`); never queue identity/
     protocol/peer-`Error`/crypto/json/size/Noise/invalid-address errors; mixed-endpoint
     dialing prefers definitive non-queueable errors over offline/disabled fallback.
     Commit + immediate deposit serialize with drains via an in-process `tokio::Mutex` +
     non-blocking 0600 OS lock file `{data_dir}/postbox-drain.lock` (busy OS lock still
     commits durably and skips immediate deposit; busy in-process/OS lock makes drain
     return `drain_skipped`). Existing outbox row reused without re-sealing; queueing
     expires due outbox rows and audits `postbox_outbox_expired` before reuse/commit (the
     store transaction still purges expired rows for its quota/reuse contract).
     `DaemonError::Postbox(PostboxError)` carries the typed failure/code (e.g.
     `Server(RecordTooLarge|Expired|Conflict|QuotaExceeded|InvalidRecord)`). Immediate
     deposit: success/duplicate → CAS deposited + `postbox_queued`/`postbox_deposited`;
     retryable → attempts+1, saturating backoff `min(5s*2^(attempts-1), 1h)` (capped 1 h),
     `postbox_deposit_failed`, still `Queued`; `Expired`/permanent → rollback pending
     queue state (approval reopened pending) + `postbox_queue_failed` + overall delivery
     error (and only then `draft_delivery_failed`/`approval_delivery_failed`); seal
     failures (e.g. `record_too_large`) likewise store nothing. Explicit
     `SubmitOutcome::Queued`, `ResolveOutcome::Queued`, `BrokerDraftOutcome::Queued`
     (`{message_id, expires_at_ms}`, status `"queued"`, mapped through broker/ACP with
     `outcome:"queued"` audits) — `Queued` means durable local outbox/relay acceptance,
     not recipient receipt; `draft_sent` remains direct-ack-only and `draft_queued` is
     emitted for queued paths; auto-draft chain guard treats `broker_drafted` outcome
     `sent` or `queued` with the last outbound id as a chain starter.
   - **Drain/poll:** `drain_postbox_outbox(now)` expires rows → `postbox_outbox_expired`,
     reconciles → `postbox_outbox_cancelled` (`relationship_inactive`/`generation_mismatch`/
     `capability_missing`), withdraws due `withdraw_pending` (limit 16; ack success delete
     + `postbox_withdrawn`; retryable backoff + `postbox_withdraw_failed`; `Expired` →
     `postbox_outbox_expired`; permanent → delete + cancelled `permanent_rejection`),
     deposits due pending rows (limit 16; corrupt record → cancelled `permanent_rejection`;
     success/deposited; retryable/backoff; `Expired` → expired; permanent → cancelled
     `permanent_rejection`), failing fast after the first transport error
     (`Io`/`Timeout`/`ConnectionClosed`) across network attempts; `PostboxDrainReport
     {expired,cancelled,withdrawn,deposited,deposit_failed,withdraw_failed,drain_skipped}`.
     `poll_postbox(now)` = drain then fetch → `PostboxPollReport`.
   - **Recipient fetch/ingest:** only locally `Active` relationships are polled; one Fetch
     per relationship (≤6 routing IDs) with fail-fast on transport errors; records outside
     the requested window rejected `routing_mismatch` and not acked; open failure → audit
     `postbox_rejected` + terminal ack; re-read relationship + `verify_inbound_postbox_envelope`
     (typed `InboundVerifyError` codes: `relationship_inactive`, `relationship_mismatch`,
     `sender_mismatch`, `recipient_mismatch`, `generation_mismatch`, `channel_mismatch`
     direct-only, `invalid_envelope`, `expired`, `invalid_signature`; same checks as direct
     verification without transport-channel check, direct error messages/variants
     preserved) → failure audits `postbox_rejected` + `inbound_rejected`, ack, no store/
     auto-draft. Verified records share the direct-ingest helper (assess flags, insert with
     message-id dedupe, `message_received`/`message_duplicate`, `inbound_flagged` only on
     insert), then `postbox_received {duplicate}` and auto-draft spawning (conditioned only
     on `inserted && auto_draft_enabled()`, Direct-first then `inbound_flags`
     `broker_suppressed`) **before** the network ack and independent of ack success; a
     duplicate redelivery after a lost ack never re-audits `inbound_flagged` and never
     spawns a second auto-draft. Ack failure → `postbox_ack_failed`, retried next poll;
     transport failure skips remaining acks/relationship fetches. Report `{relationships,
     fetched, accepted, duplicates, rejected, acked, ack_failed, fetch_failed}` (`fetched =
     accepted + duplicates + rejected` for processed records; `accepted` = newly inserted).
   - **CLI/MCP/status:** `PEERGENT_POSTBOX_URL` (`tcp://host:port`, IPv4/DNS/bracketed
     IPv6; no credentials/path/query/fragment; validated whenever the daemon opens),
     `PEERGENT_POSTBOX_POLL_SECS` (1..=3600, default 30; error if set without URL); empty
     values unset. `peergent postbox poll` one-shot prints `PostboxPollReport` JSON (no
     TTY; errors if unconfigured). `peergent serve`/pairing serve loops spawn a detached
     poll task (immediate then interval; errors to stderr; activity-only compact
     `postbox_poll` report line, never raw messages) so inbound accept/ack is never
     delayed. `status`/`doctor` add `postbox_mode: "on"|"off"` and `postbox_outbox:
     {pending,deposited,withdraw_pending}`; MCP `peergent_status` adds `postbox_mode` and
     `postbox_outbox_pending` (informational; six-tool cap unchanged); MCP
     `peergent_send_draft` returns `{status:"queued",message_id,expires_at_ms}`; CLI
     `send`/`approve`/broker+ACP `ask` JSON handle queued outcomes.
   - **Security/residuals documented** (THREAT_MODEL + PROTOCOL §10): relay sees routing
     IDs/deposit IDs/ciphertext length/expiry/IP/timing and can link a relationship's
     epochs across overlapping window batches; plain TCP exposes metadata until M6
     TLS/QUIC Concierge; no forward secrecy vs recipient static key compromise for ≤72 h
     queued records (sender static compromise reveals routing IDs/metadata, not content);
     unauthenticated reference relay (known routing/deposit IDs can be fetched/acked/
     deleted; anonymous quota/mailbox exhaustion) is local/private/testing scope; relay can
     drop/withhold/replay until expiry (availability); no push/mobile wake (best-effort
     polling); clocks beyond ±5 min skew can expire/miss windows; `routing_mismatch`
     records are not acked (availability-only fetch-slot residual); tombstones best-effort
     under cap pressure; revocation withdrawal is best-effort on next sender drain/poll
     (recipient verification is the hard block; no remote revocation push); `Queued` is
     not delivery receipt.
   - Exit evidence (all met): `peergent-crypto` postbox routing/key/AAD/ciphertext vectors,
     low-order/tamper/wrong-context/window sweep tests; `peergent-postbox` 32 tests
     (protocol strictness/frames/endpoints/response validation; queue idempotency/
     tombstones/eviction/expiry/quota/routing-ID cap/fetch order+cap/validation; client
     mock-server malformed/oversize/v1/v2/error mapping; real server roundtrip, bad
     clients, clock injection, connection limit, hanging timeout); `peergent-store`
     schema v5 fresh + v4 fixture migration + atomic commit/approval fence/idempotent
     retry/rollback/quotas/CAS/reconcile/paused/expiry tests; `peergent` 27 `postbox_flow`
     tests (offline→online, direct-preferred, ciphertext-only recording proxy, forged
     AEAD-valid bad-signature rejection, routing/generation mismatch + lost-ack terminal
     rejection, pending outbox + relay/opener expiry, flaky-ack duplicate dedupe/one
     auto-draft, flagged inbound auto-draft suppression, pending/deposited revocation +
     withdraw retry, recipient revoked before poll, paused suspend/resume, backoff schedule,
     drain fail-fast, hanging relay bound, approval queued retryable + permanent rollback/
     re-resolve, direct permanent rollback, outbox quota error, broker queued outcome,
     mixed iroh-disabled fallback vs peer `Error`, file-backed reopen persistence,
     revoke-during-in-flight-deposit + in-process/OS drain lock skip, expired server error
     audits, queue-enqueue expiry audit, drain permanent deposit/withdraw rejection and
     corrupt-record cancellation, transport ack failure skipping remaining acks while
     ingesting the whole batch) plus unit tests for typed verify codes, classifier,
     backoff, and oversize seal path; CLI env/status/doctor/poll/queued JSON + background
     poll non-blocking tests; MCP status/queued tests with six-tool cap; docs synced
     (`PROTOCOL` §8/§9/§10, `THREAT_MODEL` Postbox section + residuals, `README`,
     `ADAPTERS`, `CHANGELOG`, main and Postbox design specs, plan); example relay
     compiled by clippy; 317 workspace tests debug + release; fmt/clippy clean.
     Independent review #1 found no Critical/Important and 8 Minor items (rollback
     preserving pre-existing message rows, queue-enqueue expiry audit, typed
     `DaemonError::Postbox(PostboxError)`, inaccurate crypto comment, runnable relay
     example, missing drain/ack-skip tests, stale main-spec state, review-log
     consistency); all fixed with regressions. Focused re-review
     (`ses_d4680ae00ffejvaCjoh0KL1yac`) confirmed all 8 resolved, no Critical/Important,
     no new Minor (final clean; see Postbox spec §8/plan As-built).

M2 overall exit gate (Tasks 1–6 — **met**): NAT scenario works; broker flow tested end to
end with mock + HTTP stub (met); revocation during review tested (met); ACP runtime tested
end to end with a mock harness (met); Direct mode explicitly opt-in with negative
MCP/agent tests and automatic auto-draft suppressed (met); deterministic injection corpus
green with no auto-send on flagged turns, broker tool denial, forced human review
including Direct model-origin drafts (met); Postbox offline/expiry/dedupe/revocation and
ciphertext-only relay tests green (met: two-daemon offline→online via real relay +
recording proxy, expiry, duplicate retry/lost-ack dedupe, revocation pending/deposited/
recipient/one-live-link, forged-signature rejection, quotas/DoS, schema v4→v5 migration,
CLI/MCP/status); fmt/clippy/tests debug + release clean; docs and threat model synced;
independent review findings closed. Milestone tag `v0.1.0-alpha.2` placed after green CI
(`v0.1.0-alpha.1` remains on `8372284`).

## M3 — Crypto v3, identity & trust lifecycle, adapters & UX (delivered: v0.1.0-alpha.3)

Theme: reach parity in cryptography, identity usability, and product surface before
Shared Spaces and connectors make protocol/UX changes expensive. Ordered tasks:

1. **Crypto v3 — hybrid post-quantum handshake and signatures — DELIVERED (in `v0.1.0-alpha.3`)**
   (design `2026-12-28-peergent-m3-crypto-v3-design.md`; plan
   `2026-12-28-peergent-m3-crypto-v3.md`).
   - Delivered: hybrid key exchange **ML-KEM-768 + X25519** (clatter PQNoise
     `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256` over TCP; iroh TLS group
     `X25519MLKEM768` enforced immediately after handshake), hybrid signatures
     **ML-DSA-65 + Ed25519** (both required, purpose domains), mandatory responder hybrid
     channel authentication on every connection before invite secrets or envelopes, v3
     invites/wire frames/envelopes/SAS/transcripts, keystore v2 + v1 read, schema v6 PQ
     pins, legacy fail-closed relationships + display-only v1 history, legacy/corrupt
     Postbox outbox handling, CLI/MCP `protocol_version`/`key_state`/`legacy_v2`/
     `legacy_skipped`/replacement warnings.
   - Evidence: independent design/crypto review #1 (1 Critical + 4 Important + 10 Minor
     resolved) and focused re-review #2 CLEAN; FIPS 203/204 ACVP KATs with provenance;
     pinned identity/signature/transcript/SAS/invite-size vectors; deterministic PQNoise
     transcript vector; independent OpenSSL 4.1.0 script (12/12); fuzz targets + bounded
     sessions; release performance numbers/bounds; full workspace tests debug + release;
     independent implementation/security review closed; docs/threat model/PROTOCOL §11–§12
     synced (see M3 crypto spec §15).
   - Residuals recorded: `clatter`/`ml-kem`/`ml-dsa`/iroh unaudited; clatter lacks SEEC
     bad-RNG hardening; no independent exact-suite PQNoise executable interop (herrie
     BLAKE2s only); v1 keystore migration derives PQ seeds deterministically (Task 2
     rotation makes operational keys fresh while root provenance stays legacy); Postbox record sealing remains classical
     X25519/XChaCha20Poly1305 over v3 hybrid-signed envelopes; v3 invites (~12.1 KiB)
     exceed single-QR capacity (Task 4 UI must use multi-frame transfer).
   - Shipped in `v0.1.0-alpha.3` (M3 exit gate met and tagged after green CI).

2. **Identity & trust lifecycle — DELIVERED (in `v0.1.0-alpha.3`)** (design
   `2026-12-28-peergent-m3-identity-lifecycle-design.md`; plan
   `2026-12-28-peergent-m3-identity-lifecycle.md`).
   - Delivered: root-anchored identity generations (`agent_id` stable from root
     Ed25519/X25519, gen0 unchanged) with root-signed `rotation_cert` +
     previous-generation operational `previous_cert`; live peers pin peer root keys
     (schema v7) and reject root mismatch, rollback, same-generation swaps, partial key
     reuse, and skipped generations before dial/consume/SAS; keystore v3 (v1/v2 read,
     persistent `pq_key_origin`/`root_pq_origin` provenance), strict zeroizing secret
     bundle; passphrase or 24-word 138-bit recovery-code encrypted backups
     (`peergent-backup` v1, Argon2id 64 MiB/t=3/p=1, pre-KDF header/KDF bounds, atomic
     0600 no-overwrite output); `identity rotate` / `devices revoke` (fresh operational
     Ed/X/ML-DSA/ML-KEM, atomic local link + active non-current device revocation,
     `.next` crash-safe commit under `identity.lock`, no remote device contact/erase);
     `devices join`/`devices enroll` one-time `dev1` TCP-only enrollment with fresh
     temporary identity, dual SAS/fingerprint warnings, signed open/confirm/complete/ack
     transcript, expected-agent pin, code-phishing protections; schema v7 device rows +
     audit/status/doctor/CLI/MCP generation fields (six MCP tools unchanged); PROTOCOL
     §13, THREAT_MODEL/SECURITY/README/ADAPTERS updated.
   - Evidence: independent design review #1 (2 Critical + 8 Important + Minors resolved)
     + focused re-reviews #2–#4 APPROVED; crypto/lifecycle vectors (gen0 unchanged, gen1
     equality, gen2 chaining, pinned-root mismatch, partial reuse, fingerprint), strict
     backup/recovery/bundle/enrollment vectors, schema v7 migration/backfill and atomic
     rotation-transaction tests, daemon lock/crash-state reconciliation tests, pairing
     host raw stale-open + invitee pre-dial no-connection tests, old-backup
     root-equivalence limits, enrollment e2e + timeout/TTL/ack-loss/invalid-open tests,
     non-TTY CLI refusal before file mutation, full verification debug+release, four new
     fuzz targets (60 s each, 0 crashes), release perf numbers recorded (PROTOCOL §13.6).
   - Explicit residuals/non-goals: no sync/fan-out, no per-device messaging keys or
     mailbox, no cloud/server escrow, no remote wipe, no message-DB backup; local device
     revocation revokes local records and rotates keys but other devices keep data/old
     keys and peers must re-pair manually; backup/keystore/root seeds are root-equivalent
     bearer credentials for new or not-yet-re-paired peers (old backups stay decryptable
     and cannot be revoked; peers pinned at later generations reject stale snapshots);
     enrollment code phishing/stolen code remains a human verification boundary
     (`--expect-agent` + fingerprint comparison); v1 root ML-DSA seed stays legacy-derived
     after rotation (`root_pq_origin=legacy_v1_derived`) until a fresh identity; ack-loss/
     partial enrollment persistence is not rolled back automatically.
   - Shipped in `v0.1.0-alpha.3` (M3 exit gate met and tagged after green CI).

3. **Rule & approval UX with deterministic core — DELIVERED (in `v0.1.0-alpha.3`)** (design
   `2026-12-28-peergent-m3-rule-approval-ux-design.md`; plan
   `2026-12-28-peergent-m3-rule-approval-ux.md`).
   - Delivered: bounded EN/ID deterministic NL rule parser → pending exact
     hash-pinned preview card (requested text, effect, `chat.send`, canonical data
     classes, exact rule text, UTC/unix expiry + basis, source quote hash, warnings) →
     reply-bound explicit confirmation message + live hash + TTY card; edit creates a
     new revision superseding the old card; reject path; `RuleExpiry` explicit structured
     `rules set`; scope limits include effect/capabilities/classes/max-expiry/permanent
     flag and enforce 365-day temporary cap + anti-widening; setup generates 2–3
     tailored narrow options (active-rule filter, ask-first under pending approvals,
     fallback fillers) with persisted `setup_group`, confirming one/any edit chain
     supersedes siblings (at most one), Direct warning; repeated same-scope approvals
     (excluding flagged/reviewer-error holds and deny-covered scopes) yield read-only
     suggestions, promotion is a bounded 7-day preview requiring separate confirmation;
     citations require 1–3 local human messages with closed consent contexts (reply-bound
     `approval_reply` or unbound `chat_message`; rule/setup/promotion/confirmation
     messages never approve), recency ≤14 days, affirmative/negative lexical checks,
     audit rejection reasons; full escaped approval cards (no draft truncation,
     `Draft hash`) with citation/deny/drop paths (`Dropped` terminal status/audit);
     chat seen-card gates refuse unseen/stale cards without recording; bounded
     Reply-watch jobs (1–10 triggers, ≤7 days, fixed task, mediated+broker only, atomic
     claims, normal reviewer/hold pipeline, suppression without consumption, revoke/
     re-pair/rotation cancellation) + sanitized `audit list`; schema v8
     (`user_messages`, `rule_proposals`, `ongoing_jobs`); six MCP tools unchanged.
   - Evidence: independent design review #1 (0 Critical, 11 Important + 10 Minor) →
     focused #2 (0 Critical, 2 Important + 9 Minor) → focused #3 APPROVED; core parser/
     validation/citation/proposal-hash/setup/job unit + property-style tests; pinned
     golden proposal hashes; store v8 migration/atomic confirm/setup-sibling/trigger-
     claim concurrency/corrupt-column tests; daemon rule/setup/long-edit-chain/
     promotion/cited-approval/deny-drop/job-flow/revoke-rotation tests; CLI sanitizer/
     card/chat/audit UI tests; full workspace tests debug+release 524 passed/0 failed/
     6 ignored, clippy `-D warnings`, fmt, release CLI/MCP smoke, doc links, old-token
     grep, independent implementation/security review recorded (Task 3 spec §17–§18,
     PROTOCOL §14).
   - Explicit residuals/non-goals: lexical cue lists reject valid paraphrases without
     cues (fail-closed); a generic `chat_message` can be explicitly reused for multiple
     approvals within 14 days (approvals themselves are terminal; reply-bound citations
     cannot be reused); local SQLite is trusted state; PTY/OS isolation residual
     unchanged; no web UI (Task 4), no capabilities beyond `chat.send` + derived
     `message/link/file`, no cron/arbitrary-prompt/external-action jobs, no multi-device
     sync of UX state, pre-v8 >500-char rules stay readable with defensive truncation.
   - Shipped in `v0.1.0-alpha.3` (M3 exit gate met and tagged after green CI).

4. **Local web UI (human control plane) — DELIVERED (in `v0.1.0-alpha.3`)** (design
   `2026-12-28-peergent-m3-local-web-ui-design.md`; plan
   `2026-12-28-peergent-m3-local-web-ui.md`).
   - Delivered: loopback-only `peergent web` CLI (TTY gate, `--bind 127.0.0.1|::1`,
     `--public-url` HTTPS-origin validation, flushed one-time URL fragment link, TTY
     `link` reissue invalidating old token, graceful Ctrl-C); new `peergent-web` crate
     (axum 0.8, static `web/dist` embed via build.rs with real-asset marker and gated
     fallback, one-time bootstrap/session/CSRF/Host/Origin/Sec-Fetch-Site/content-type
     security, CSP/no-CORS/no-store, 8-session cap, public mode `__Host-`/Secure/HSTS,
     JSON API mapping every view/mutation to daemon authority, SSE with O(1) audit poller
     + 60 s stale-approval recovery, dedicated-thread pairing workers with both-sides
     SAS, process-lifetime inbound listener registry); embedded React 19 + Vite + TS +
     Tailwind v4 UI (Polar-inspired neutral tokens, self-hosted Inter/IBM Plex, shadcn-
     style Radix wrappers; Connections, pairing host/join with invite copy + multi-frame
     PGRQR1/CRC32 QR and confirmation cards, full untrusted transcript with flags/legacy/
     file metadata, copy-only "Ask your agent about this" prompt handoff with `| `
     prefix/16k-scalar cap, Approval center full draft/hash + cited reply/citation
     approve + deny/drop + stale 409, Settings detach/re-attach/revoke/mode/preset literals
     + rule authoring/preview/confirm/edit/reject/setup/suggestions/history/delete +
     Reply-watch jobs, read-only Rules overview, Activity audit filters/verify/detail,
     System doctor, live SSE invalidation); detach/pause daemon/store support (atomic job
     cancellation reason `relationship_paused`, `relationship_paused`/`resumed` audits,
     Postbox `deferred` fetch race, suspended outbox rows, approvals scoped to current
     relationship with `blockedReason`); independent implementation/security review.
     Protocol v3, six MCP tools, and schema v8 unchanged.
   - Evidence: `peergent-web` Rust security/read-api/events/pairing/mutations/authority/
     asset tests; Vitest unit/component/a11y suites; Playwright Chromium e2e against two
     real `peergent web` processes over PTY (pair → rule preview/confirm → held approval →
     cited reply approve → live SSE transcript on both sides → audit verify; axe zero
     serious/critical; zero CSP/console violations; zero external requests; light/dark/
     mobile screenshots in `docs/assets/`); release web smoke (401/CSP/bootstrap/status/
     verify/reissue/no-leak/Ctrl-C); fallback asset test; link checker; fmt/clippy/
     workspace tests debug+release; old-token grep; docs + THIRD_PARTY_NOTICES. Final
     counts and review record are in the Task 4 spec §13 and `.superpowers` ledger.
   - Explicit residuals/non-goals: loopback only (no TLS termination/plaintext LAN);
     `--public-url` trusts the user's TLS tunnel/proxy; cookie is host-scoped not
     port-scoped; same-user processes/PTY can act as human (TTY gate is not a sandbox);
     browser/extension compromise out of scope; invite QR is bearer/unauthenticated
     (CRC32 only; no in-app scanner; compare SAS); web-paired inbound listeners live only
     for the web process lifetime; no web Postbox polling, identity/key/device management,
     outbound compose, or agent ask; full transcript unpaginated; audit capped 500 rows;
     SSE no replay buffer (~750 ms external-change latency); pause fencing residual
     unchanged. Shipped in `v0.1.0-alpha.3` (M3 exit gate met and tagged).

5. **Adapters, wake, and onboarding — DELIVERED (in `v0.1.0-alpha.3`)** (design
   `2026-12-29-peergent-m3-adapters-wake-onboarding-design.md` rev 4.1; plan
   `2026-12-29-peergent-m3-adapters-wake-onboarding.md`).
   - Delivered: new `peergent-adapters` crate + `Store::open_read_only`; `peergent setup
     <agent>` now installs by default (TTY confirm unless `--yes`; `--dry-run`, `--print`
     legacy snippet, `--home`, `--binary`) with 0700 backups, two-phase exclusive staging/
     atomic commit/rollback (rollback-failure keeps backup root and names originals
     remaining vs restored), sanitized parse errors, and byte-for-byte idempotence.
     Adapters: **OpenCode** plugin v2 (plain ESM, no npm deps; `ctx.mcp.transform` MCP;
     context hook with 5 s cache/dedupe/64-entry/30-min bounds; best-effort `session.idle`
     push/clear via OpenCode's push API; hook child env strips passphrase); **Claude Code**
     (merged `settings.json` hooks + `.claude.json` 0600 user MCP preserve env/reject
     conflicts + managed wrappers; static `integrations/claude-code/peergent-plugin/`
     bundle validated/loaded via `--plugin-dir`); **Codex CLI** (merged `hooks.json` +
     `toml_edit` `config.toml` preserving comments/trust state; `/hooks` review/trust and
     inline-hooks warning; 5 s timeouts, statusMessage); **Gemini CLI legacy** extension
     (`~/.gemini/extensions/peergent/`, ms timeouts, integrity-registration caveat on
     newest CLI); **Antigravity CLI/App/IDE** native local plugin
     (`~/.gemini/config/plugins/peergent/`; `plugin.json`, `mcp_config.json`, named-group
     `hooks.json` `SessionStart` only, `scripts/hook.sh`, wrapper) added after verifying
     Google's Gemini CLI → Antigravity CLI consumer transition (2026-06-18);
     SessionStart emits only a single nested `injectSteps[].systemMessage` (never
     `userMessage`/human imperative text/Stop/PreInvocation/decision fields); M15 Gemini
     extension import duplicate caveat + M17 stale snapshot note documented.
     `peergent hook --agent ... --event ...` is read-only (`open_read_only`, schema v8
     check, no passphrase/daemon/stdin), counts-only for current Active/Paused
     relationships (web parity, `expires_at == now` excluded), exact harness-shaped JSON,
     silent exit 0 on zero/unknown/error, no blocking fields. `peergent doctor [--home]`
     adds total read-only `adapters` (5 keys; `installed`/`not_installed`/`stale`, paths,
     sanitized detail; plain user configs without Peergent marker are not_installed) +
     exact stale warnings, hermetic `--home` rebasing data dir; env overrides resolving
     outside canonical home refused/stale. Existing wrapper env/keychain rules; generated
     wrappers/scripts/plugins contain no secrets. Protocol v3, six MCP tools, schema v8
     unchanged; no new daemon route.
   - Exit evidence: adapter/CLI unit+integration tests (templates/quoting, merges shape/
     sanitized errors/idempotence, backups/modes/rollback fault injection, read-only store
     WAL/hot-WAL/schema/corrupt, hook scoping/outputs/no-content, doctor total/read-only,
     CLI setup/hook/doctor/PTY/provenance); `scripts/adapter-smoke.sh` in CI (ubuntu +
     scheduled macOS) covering five adapters, JSON/TOML/shell validation, idempotence,
     tamper→backup, seeded hook outputs, PTY decline/confirm, passphrase scrub, Bun
     OpenCode fake-clock runtime smoke, conditional `agy plugin validate`/`claude plugin
     validate`, static bundle hook smoke; live checks on latest installed tools (OpenCode
     2.6.7 plugin load log, Claude 2.1.358 validate+`--plugin-dir` load+`claude mcp list`,
     Codex 0.180.0 `codex mcp list`+hooks feature, `agy 1.6.4` plugin validate/list+
     generated hook output, Gemini CLI 0.74.1 legacy validate); docs `ADAPTERS.md`,
     `THREAT_MODEL.md`, `PROTOCOL.md` §16, README, integrations, CHANGELOG; independent
     design delta reviews (#1–#8 APPROVED); independent implementation/security review #1
     CHANGES REQUIRED (0C/4I/5M) → all fixed in `4aa9863` → focused re-review APPROVED;
     workspace fmt/clippy/diff clean, debug+release tests 632 passed/0 failed/6 ignored,
     debug+release adapter smoke OK, link check (41 files) clean, old-token grep 0; CI
     run 52428148071 on `5e6152a`: `test (ubuntu-latest)` + `web-e2e (ubuntu-latest)`
     green (incl. Adapter smoke); pre-existing timing flakes hardened in `3fc0650`/
     `5e6152a`; final docs-sync CI run recorded in the Task 5 spec §8.3/ledger.
   - Explicit residuals: hooks/plugins run with user permissions (same-UID/PTY residual
     unchanged); harness env inheritance before scrub; Codex trust definition-hash not
     launcher bytes; inline hooks duplicate warning; Gemini legacy integrity-registration
     caveat and deprecation for consumers; Antigravity interactive authenticated TUI
     `/mcp`/session-start demo manual (live `agy plugin validate`/list/hook verified),
     SessionStart-only stale snapshot, local plugin dir writable, M15 duplicate caveat;
     OpenCode experimental APIs feature-detected; WAL read-side sidecars may be created;
     no autonomous wake/self-approval; Windows unsupported. Shipped in `v0.1.0-alpha.3`
     (M3 exit gate met and tagged after green CI).

M3 exit gate **(met; tagged `v0.1.0-alpha.3`)**: crypto v3 review + vectors + migration
tests; identity lifecycle e2e; rule/approval citation tests; web UI security/e2e smoke;
adapter smoke; fmt/clippy/tests debug + release; docs synced; independent reviews closed.

## M4 — Reviewer, policy/taint, sandbox, audit & hardening (Phases 0, 1, 1.5, 2, 3, 4 + exit-closure hardening delivered in `v0.1.0-alpha.4`; classifier deferred; external audit open pre-public-launch)

**Shipped in `v0.1.0-alpha.4` (M4 engineering hardening preview, tagged 2026-12-31):
Phases 0, 1, 1.5, 2, 3, 4, exit-closure hardening, internal red-team rounds, and
independent Linux ACP sandbox verification. This release is not independently audited;
external independent security audit and live bug bounty remain open pre-public-launch
items (tracked in `docs/security/2026-12-30-m4-audit-readiness.md` /
`docs/security/2026-12-30-m4-bug-bounty-prep.md`). Per-phase bullets below retain
development-time "on branch/unreleased" wording and are shipped in `v0.1.0-alpha.4`.
The inbound ML classifier is explicitly deferred/out of current M4 scope by the 2026
non-classifier defense decision
([`research/2026-12-30-prompt-injection-non-classifier-defenses.md`](research/2026-12-30-prompt-injection-non-classifier-defenses.md)).**
Binding design: [`superpowers/specs/2026-12-29-peergent-m4-security-hardening-design.md`](superpowers/specs/2026-12-29-peergent-m4-security-hardening-design.md)
REV 3; plan: [`superpowers/plans/2026-12-29-peergent-m4-security-hardening.md`](superpowers/plans/2026-12-29-peergent-m4-security-hardening.md);
redacted baseline: [`security/2026-12-29-redteam-alpha3.md`](security/2026-12-29-redteam-alpha3.md).

- **Shipped on branch (Phase 0):** only `LocalInteractive` (exact human TTY
  `peergent send`, precheck only) or `HumanApproval` (one local gesture on the exact
  stored draft hash) can send free text (Phase 2 later adds deterministic typed-template
  auto-send/queue); untrusted free text from MCP/broker/ACP is always
  held/denied; reviewer is tightening-only triage (`deny`/`ask`, prompt v2, default
  `max_tokens` 1024); Direct/Mediated outbound semantics removed/ignored/hidden (CLI
  `peers set-mode`, web mode route removed; rules never authorize sends); MCP exactly
  five tools (no `peergent_list_rules`, no `request`; metadata-only pending; optional
  `idempotency_key`; restricted `AgentHandle`); approval UX/API citation-free (web
  requires `expectedDraftHash`, optional `reason` only; response `{outcome}` only);
  untrusted 10/60 s per-relationship limit, pending caps 20/peer + 100 global,
  coalescing, `approval_in_progress`, claim-id idempotency (120 s reservation/24 h
  completed); schema v9 downgrade guard + v8→v9 legacy approval/outbox cleanup; F-01/F-08
  enrollment (`--expect-agent` required, typed rejection/unavailable, mismatch oracle
  documented); provider `max_tokens` overrides + validated `PEERGENT_LLM_EXTRA_HEADERS`
  (no secret logging); F-06 Indonesian token-flag precision; N-01 bounded drop-on-full
  serve/pair stdout+stderr emitters; audit/error hygiene (closed `LlmError::code()`/
  `AcpError::code()`, no provider bodies/stderr/reviewer prose, precheck reason
  `precheck failed` + `violation_count`, no citations in `approval_approved`); red-team
  baseline archived redacted. Protocol v3 wire unchanged; no `unsafe`; workspace version
  unchanged during Phase 0 tasks.
- **Phase 1 delivered on `m4-security-hardening` (Linux strict):** new
  `peergent-sandbox` crate: bubblewrap explicit namespaces + disable/assert userns +
  narrow runtime/CA mounts + `--remount-ro /` + synthetic etc + seccomp BPF (arch/x32,
  io_uring/ptrace/keyctl/mount/namespace/clone-new*/socket allowlist, clone3 ENOSYS),
  per-run authenticated HTTP CONNECT egress proxy (strict parser, exact host:443
  allowlist, 256-bit token, SSRF public-IP-only + isolated DNS/stop-aware connect,
  bounded events/bytes), Linux relay (`peergent sandbox-relay`, token via 0600 file, no
  stdout, connection cap), OpenCode-only sandboxed ACP runtime with v2 SQLite read-only
  credential staging (OpenCode active/created/id selection, metadata-free API keys only,
  legacy auth.json fallback only, OAuth/metadata fail closed), minimal generated
  HOME/config, canonical ELF/no setuid/script validation, production env never inherited,
  hardened workspace cleanup + stale sweep, daemon
  `acp_egress`/`acp_egress_rejected`/`acp_egress_dropped` audits, `doctor` `acp_sandbox`
  (real bwrap probe, userns/AppArmor reason + remediation, allowed hosts/providers,
  credential store, Linux OpenCode binary/version when ACP configured), CLI rejects
  `PEERGENT_ACP_COMMAND`/non-opencode presets. **macOS fails closed**
  (`opencode_loopback_incompatible`) because OpenCode v2 ACP unconditionally spawns
  `opencode serve --stdio --port 0` on an ephemeral loopback port that strict Seatbelt
  cannot allow without exposing host loopback services/LAN listeners; Apple
  Containerization microVM is parked as Phase 1b for M4. Linux E2E escape probe +
  production sandboxed fake-opencode tests pass; Phase 1.5 re-verified with the installed
  AppArmor profile at sysctl=1 and systemd user-scope containment (Colima Ubuntu 24.04);
  without the profile, `userns_unavailable` fails closed.
- **Phase 1.5 delivered on `m4-security-hardening` (2026-12-30):** Linux availability +
  containment closure: narrow Apache-safe `contrib/apparmor/bwrap` profile + idempotent
  admin/CI installer (validates `/usr/bin/bwrap`, never overwrites existing profile or
  disabled link, pre-validates, rolls back first-install failure, never writes sysctl;
  unload-before-remove docs); doctor `apparmor_bwrap_profile` file state and
  profile-aware remediation; `doctor.containment` with layered direct-bwrap/scope+true/
  combined probes, fixed `/usr/bin/systemd-run`/`systemctl`, cgroup v2 controller and
  user-runtime checks, closed reasons; per-run `systemd-run --user --scope` with
  CPUQuota/MemoryMax/MemorySwapMax=0/TasksMax/OOMPolicy=kill/KillMode=control-group/
  RuntimeMaxSec/TimeoutStopSec, bounded `ScopeHandle` cleanup on every teardown path;
  no host-backed writable workspace — size-capped tmpfs `/workspace` (256 MiB default)
  and `/tmp` (64 MiB), staged auth/config seeded via `bwrap --perms 0600 --file`,
  validated seeds, safe `RLIMIT_FSIZE` soft+hard in relay, bounded env overrides
  (`PEERGENT_ACP_{CPU_PERCENT,MEMORY_MIB,TASKS_MAX,WORKSPACE_MIB,FILE_MIB}`); fail
  closed without systemd user scope/cgroup v2; CI pinned `ubuntu-24.04` with bwrap +
  AppArmor + user-systemd bootstrap and doctor readiness assertion; macOS Phase 1b
  explicitly parked with entry criteria. Real OpenCode 2.7 under defaults replied OK,
  `memory.peak` ~427 MiB / `pids.peak` 44 / `shmem.max` ~17.8 MiB, only `opencode.ai`
  allowed. Residuals: tmpfs RAM tradeoff/no artifact export, limits per run not global,
  hard-crash orphan lifetime bounded by `RuntimeMaxSec`, systemd user/cgroup requirement.
- **Delivered on branch (Phase 2/3):** **Phase 2** typed quick replies/templates
  (schema v10, `peergent_list_templates` returning MCP to six tools, broker/MCP
  invocation, TTL/caps/atomic reserve) and **Phase 3** calendar connector credential
  vault + privilege-separated worker + typed `calendar.freebusy.read` grants (schema
  v11/epoch 4; PROTOCOL §19). Real Google/CalDAV OAuth connectors remain M5.
- **Delivered on branch (Phase 4, PROTOCOL §20):** taint-aware Rule of Two + M4 exit
  hardening (schema **v12**/epoch 5, `taint_aware_rule_of_two`, PROTOCOL §20): pure
  `peergent_core::taint` truth-table/hostile helpers; durable sticky
  `relationship_flag_latches`; persisted inbound flags authoritative (unioned with
  detector, missing/corrupt fails closed); `turn_message_id` on connector/quick-reply
  uses with rowid-only latest inbound; deterministic fences (tool denial/auto-draft/
  template offer/hold/cancel) and `rule_of_two` hold for same-turn sensitive read →
  template auto-send (no use consumed/no outbound); mid-call `turn_changed` discards
  slots and fails use (no refund); approval only clears a tied `flagged_inbound` latch;
  [`docs/TRANSPARENCY.md`](TRANSPARENCY.md) matrix + canary sweep; four new fuzz targets plus seeded/
  chaos evidence (`docs/security/2026-12-30-m4-chaos-evidence.md`); `rusqlite 0.44`
  (SQLite 3.55.0) closes RUSTSEC-2026-0459 + `deny.toml` + CI `supply-chain` job;
  redacted red-team exit report (`docs/security/2026-12-30-redteam-m4-exit.md`).
  Classifier/ML remains deferred; no M4 gate or tag claim.
- **Deferred (not shipped in Phase 0/1/1.5/2/3/4):** **Phase 1b** macOS microVM ACP
  backend (Apple Containerization; parked for M4 with entry criteria); real
  Google/CalDAV connectors, multi-device vault/connector sync, backup/restore of
  connector state, web grant management, MCP connector tools. Also deferred:
  **multilingual/code-switch inbound-flag research** —
  Phase 0 flags are measured EN/ID-only; non-EN/ID hostile turns can miss
  tool-suppression/hostile labeling, so research must evaluate per-language FN/FP,
  code-switching, and structural vs detector approaches before any classifier/connector
  relies on flags (no regex language whack-a-mole); the 2026-12-30 research/decision
  ([`research/2026-12-30-prompt-injection-non-classifier-defenses.md`](research/2026-12-30-prompt-injection-non-classifier-defenses.md))
  explicitly defers/declines the ML classifier for the current M4 scope and prioritizes
  deterministic/architectural controls (OWASP LLM01:2026, Rule of Two, dual-LLM-like
  privilege separation, deterministic tool boundaries); local multilingual classifier,
  full CaMeL/FIDES-style per-value IFC, classifier corpus/DLP, enterprise SSO/SIEM, TLS
  MITM/SOCKS proxy, containers/gVisor, same-UID host isolation. Phase 4 ships coarse
  taint (relationship latch + turn correlation + derived labels), not full IFC.
- **Explicit residuals today (Phase 1.5 update):** precheck is not DLP; same-UID
  host/terminal and PTY gates are not an OS sandbox; Linux ACP is sandboxed with strict
  bwrap/seccomp/proxy/relay + per-run systemd user-scope CPU/memory/PID limits and
  size-capped tmpfs workspace/RLIMIT_FSIZE, requiring the installed `bwrap` AppArmor
  profile and systemd user manager/cgroup v2 (fail closed); tmpfs uses RAM and has no
  artifact export; limits are per run not aggregate; hard daemon crash leaves an orphan
  bounded by `RuntimeMaxSec`; macOS ACP fails closed (`opencode_loopback_incompatible`,
  Phase 1b parked); OAuth/metadata credentials unsupported; Postbox sealing stays
  classical; default iroh uses n0 relay; 1:1 only; text-only 8,000 char cap; no
  SSO/DLP/SIEM/MDM. **Phase 2 update: typed quick replies,
  `peergent_list_templates` (six MCP tools), schema v10, deterministic quick-reply
  policy, flagged-inbound latch, and `/templates` web UI are delivered on branch
  `m4-security-hardening` (unreleased); see PROTOCOL §18. Remaining residuals: selection
  steering, template text visible to agents/providers, no-refund reserved uses,
  best-effort Postbox withdrawal. Phase 3 update: connector vault/worker/typed
  calendar.freebusy.read grants + schema v11/epoch 4 delivered on branch; see PROTOCOL
  §19. Residuals: same-UID separation boundary, public DNS/CA port 443 only, no-refund
  consumed uses, wall-clock rollback TTL extension, real OAuth connectors M5. Phase 4
  update: taint-aware Rule of Two + schema v12/epoch 5 delivered on branch; see PROTOCOL
  §20. Residuals: flags remain best-effort EN/ID tripwires (no classifier/full IFC),
  template selection steering on already-eligible unflagged templates, check-then-network
  linearization at delivery, same-UID DB/host attacker, legacy raw stub synthetic only,
  `fuzz/Cargo.lock`/`web/bun.lock` outside `cargo deny` scope, no external audit.**

Theme: move from deterministic baselines to measured, adversarial, independently
reviewed defenses before any public launch. Ordered tasks (remaining work):

1. **Reviewer/adaptive evaluation harness + red-team.** **Partially delivered on branch
   (2026-12-30) — offline deterministic harness only:** `crates/peergent-eval` (library
   + CLI, embedded original synthetic Apache-2.0 corpora `inbound_v1.json`/
   `policy_v1.json`, deterministic seeded adaptive mutations, JSON/Markdown reports,
   invariant gate zero false-allows/mismatches; evidence in
   `docs/security/2026-12-30-m4-adaptive-eval-evidence.md`). Measured: policy 43/43
   expected outcomes and 0 false-allows; inbound deterministic tripwires 12/14 attacks
   flagged, 3/14 benign hits (over-defense examples), 2 indirect attacks missed; 8
   single-step mutations + 128 seeded two-step rounds (102/128 flagged, 26 evaded).
   **Still open:** real-model reviewer evaluation / approval-fatigue usability study and
   adaptive campaign with the defense disclosed (the harness does not call models or
   claim real-world ASR); external independent red-team/audit remains an M4 gate item.
2. **Inbound prompt-injection classifier model — DEFERRED / out of current M4 scope
   (decision 2026-12-30).** After reviewing the 2026 non-classifier landscape and
   classifier benchmarks, the decision is **not to ship** an ML classifier now:
   `docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md` records the
   evidence (indirect/multilingual gaps, hard-benign false positives, weights/sidecar/
   UX/ops cost) and the deterministic/architectural alternative. `InboundDetector`
   remains the additive extension point; any future revisit requires an eval-first,
   opt-in, audit/warn-first design with low hard-benign FPR, pinned weights, and no
   default blocking (original candidate/eval requirements are preserved in that memo).
3. **Taint-aware policy, Rule of Two, read/send separation.** Label untrusted data
   origins (peer text, tool/email/web/document outputs, files/images) and propagate taint
   within a turn; enforce Rule of Two at deterministic action boundaries: sensitive data
   access + untrusted input + external egress/state change requires explicit per-action
   human approval (showing exact action/canonical arguments) or dropping one leg; split
   read/planning agents from send-capable agents where practical; document multi-turn
   taint semantics and keep per-turn/reset behavior until this lands. Do not rewrite to a
   full CaMeL/dual-LLM interpreter unless the broker/tool surface grows enough to justify
   it — borrow the containment principles (capability/policy monitor, no untrusted
   authority).
4. **Kernel sandbox + egress mediation for ACP harness (hard gate before M5).**
   bwrap/Landlock/seccomp/cgroup isolation (read-only root, user namespace, no daemon
   socket/credentials, CPU/memory budgets, pidfd cleanup), network egress deny-by-default
   or allowlist/proxy (SSRF-safe), syscall filters; explicit same-UID residual
   documentation. Tests must prove fs/network/signal escape attempts are blocked or
   denied. M5 connectors/Spaces/attachment features must not ship until this gate passes.
5. **Connector security core.** Credential vault/authd-style separation + privsep worker
   pattern so the agent/model never sees real credentials; surrogate tokens; read/write
   split; per-action consent; SSRF/egress policy; audit without content.
6. **Transparency & audit.** "Who can see what" tables for Noise/TCP, iroh relay,
   Postbox, ACP harness, broker/reviewer, connectors; metadata-leak audit for any share
   links/artifacts/Spaces/invites (no titles/IDs in DNS/URLs); external security audit +
   bug bounty preparation; fix all Critical/High findings before M5 launch.
7. **Fuzz/chaos/property hardening.** Wire/envelope/invite/store parsers; malformed-input
   corpus; disk-full/crash/restart; dependency/supply-chain review.

M4 engineering exit (**met and tagged `v0.1.0-alpha.4`** as an engineering preview) and
external assurance (**open pre-public-launch** — audit + live bug bounty not yet done):
- **Met on branch:** deterministic synthetic/red-team evidence and regression baseline
  (`docs/security/2026-12-30-redteam-m4-exit.md`); taint-aware Rule of Two tests (no
  untrusted-input/sensitive-read-to-external-egress path without human approval; sticky
  taint + turn correlation, schema v12/epoch 5, PROTOCOL §20); Phase 1/1.5
  sandbox/egress/containment escape tests (Linux strict, macOS fail-closed);
  Phase 2 quick-reply/template tests (six MCP tools); Phase 3 connector vault/worker/
  grant/CLI/daemon/SSRF tests; Phase 4 transparency canary, fuzz/seeded/chaos evidence,
  rusqlite advisory closure + `cargo deny` CI; fmt + clippy local/`+1.101.0` + debug and
  release workspace tests (prior exit-closure phase, base `4932dbb`: 841 passed / 0
  failed / 6 ignored across 118 test binaries each; 0 warnings; Phase 4 baseline
  832/117; post-red-team final working tree 2026-12-31: 867 passed / 0 failed / 6
  ignored across 123 test binaries each; 0 warnings; red-team exit §5.2–§5.4; prior
  post-eval-harness 852/123) + web frozen install/typecheck/vitest 20 files/98 passed/
  build/Playwright e2e 1/1 (prior 97) + asset fallback/real tests + adapter smoke +
  `check_links.py` (66 files post-red-team; 65 post-eval-harness; 62 prior phase);
  docs/threat model/PROTOCOL/README/SECURITY/CHANGELOG synced; two independent
  adversarial code reviews completed and both delta reviews returned APPROVE;
  **exit-closure hardening:** non-classifier research memo + explicit classifier
  decision, OWASP LLM01:2026/AI Agent Security audit-readiness binder (residual
  register/external audit scope), sanitized untrusted model prompt rendering, and
  per-run random nonce broker delimiters (PROTOCOL §21; two independent internal
  adversarial reviews + delta APPROVE); offline deterministic eval/adaptive harness
  `crates/peergent-eval` (43/43 policy cases, 0 false-allows; evidence doc) and draft
  bug-bounty preparation (not live); final gate counts/review records in ledger/red-team
  report.
- **Explicitly deferred / out of current M4 scope (accepted decision/residual, not a
  met gate item):** local/private multilingual ML classifier + classifier-specific eval
  harness (not the offline `peergent-eval` harness) — see the 2026-12-30 research
  memo/decision (deterministic tripwires + architectural controls retained; revisit only
  under the memo's eval-first, opt-in criteria).
- **Still open (pre-public-launch, not blocking M5 development):** external independent
  security audit (findings closed/documented) + **live bug-bounty program** (draft prep
  in `docs/security/2026-12-30-m4-bug-bounty-prep.md`, not live; maintainer/legal/budget
  owner actions); Phase 1b macOS microVM ACP backend (parked; macOS ACP remains
  fail-closed); ICS subscription and Google Calendar OAuth connectors (M5 scope; M5A1
  CalDAV free-busy is on unreleased branch `m5a1-caldav-connector`, in review).
- **Unsupported platform / not a gate item:** Windows native support is explicitly out
  of scope (repo docs already say unsupported; a local cross-check after installing
  `mingw-w64` fails in the Unix-only connector worker/client as expected — no Windows
  claim).
`v0.1.0-alpha.4` is the M4 engineering preview tag (explicit non-audit release note);
M5 development starts from `main` after it. `v0.1.0` public launch and `v1.0` still
require external audit/live bug bounty closure per M5/M7 exit gates.

## M5 — Shared Spaces, connectors, packaging, v0.1 launch (planned)

Theme: first public early release (`v0.1`, still 0.x) with real shared objects and real
connectors, backed by M4 hardening.

1. **Shared Spaces.** Document/page/app object types with explicit **copy vs live**
   semantics; view/use/edit roles; per-action consent for actions that act as the owner;
   owner-authoritative ACL + P2P proxy; public/private sharing with hardened links (no
   title/ID in hostnames/DNS, unguessable secrets, expiry/revocation); dynamic state
   stays owner-side unless explicitly shared; audit every share/permission change; tests
   for permission matrices, revoked access, dynamic updates, and leak scenarios.
2. **Real connectors.** Calendar free/busy first, then files/email as scoped; run
   through M4 credential vault/privsep/consent; read/write split; per-query consent
   re-check where applicable; audits never contain slot/file contents; local fake
   servers for tests. **M5A1 (branch `m5a1-caldav-connector`, in review, unreleased):**
   CalDAV free/busy `REPORT` via a `calendar_caldav` vault kind storing visible-ASCII
   `username:password` in the existing secret field; strict `text/calendar` MIME/
   VFREEBUSY parser; worker Basic header; default kind router; existing revoke/grant/
   passphrase/worker-cache paths are the kill switches. ICS subscription remains a
   deferred M5 follow-up (needs recurrence/timezone engine); Google Calendar OAuth/
   Calendar API remains a deferred M5 follow-up; a global connector enable/disable
   toggle is deferred to web grant management. Live providers are untested (local fake
   servers only); Basic app passwords are reusable/broader than free-busy and local
   revocation does not revoke provider-side access. M5 is **not complete**, and
   external independent audit/live bug bounty remain open pre-public-launch items.
3. **Safe attachment, image, and link handling (before attachments/multimodal are
   exposed).** Treat files/images/links as untrusted input: sniff magic bytes (never
   trust MIME), size/parser sandbox limits, never auto-execute scripts/macros/JS, strip
   metadata, diff hidden text vs rendered output (PDF/Office), render in a sandbox/CSP
   with links inert (no auto-fetch), egress allowlist/proxy for any connector; for
   images: OCR text, EXIF/metadata, LSB steganography heuristics, QR codes, low-contrast/
   typographic injection; never treat extracted text as instructions; detectors only
   tighten, and deterministic policy/approval still gates actions.
4. **Packaging & operations.** Homebrew tap, install script, Docker image; reproducible
   builds/checksums; backup/restore/migration docs; `doctor` coverage; quickstart + demo
   video; upgrade notes from every 0.x tag.
5. **v0.1 launch readiness.** Release checklist, security policy, live bug bounty,
   transparency report, public docs/spec review, changelog; launch only with M4 audit
   findings addressed and no open Critical/High.

M5 exit gate: M4 ACP sandbox/egress hard gate passed before connectors/Spaces;
Spaces permission/leak tests; connectors e2e + credential isolation tests; safe
attachment/image/link ingestion tests (malicious files/images/links); packaging smoke on
supported platforms; docs/quickstart complete; audit closure; release checklist signed
off; fmt/clippy/tests debug + release; independent reviews closed.

## M6 — Ecosystem (0.x, planned)

Theme: expand reach and business/agent interop without compromising 1:1-first trust.

1. **More adapters:** OpenClaw, Cursor, Copilot CLI, Hermes, Pi, OpenBot/OpenMausBot.
2. **A2A bridge and Poppy client** for business agents; explicit authority/consent model,
   no implicit trust from external agent identity.
3. **Optional self-hosted blind Concierge/relay service** (admission tickets, wake,
   Postbox routing) as deployable infrastructure on top of the M2 Postbox protocol;
   still cannot read content/hold keys.
4. **Group orchestration** across 1:1 threads; true group E2EE (sender keys → MLS)
   designed and reviewed only when its threat model is ready.
5. **Governance:** spec evolution process, contribution/security policy, ecosystem
   partner docs.

M6 exit gate: each adapter smoke-tested/demoed; A2A interop test; Concierge ciphertext-
only + ticket/revocation tests; group orchestration/MLS design + review + tests; docs
updated; reviews closed.

## M7 — Stabilization gate → v1.0 (planned)

M6 completion does **not** trigger v1.0. Feature work freezes and the project runs an
explicit stabilization phase:

- Feature freeze: bugfixes, hardening, docs only; no new protocol/schema/CLI/MCP
  surface without re-opening stabilization.
- Protocol/spec 1.0 and store schema freeze; migration tests from **every** tagged 0.x
  release (fresh install, upgrade, backup/restore, rollback/forward compatibility),
  crash/disk-full recovery.
- Public RC/beta soak: minimum 4 weeks of real dogfooding/limited external testers with
  no open Critical/High security issues and no data-loss/migration regressions.
- Full fuzz/chaos/supply-chain/reproducible-build verification; external audit closed;
  bug bounty live; compatibility/deprecation policy published.
- Only then tag `v1.0.0`.

M7 exit gate: all above verified and documented; no open Critical/High findings;
compatibility promise published.

## Current state

- Version: **`v0.1.0-alpha.4`** (M4 engineering hardening preview; bundles M1 + M2 + M3
  + M4; schema v12/epoch 5, protocol v3 wire and six MCP tools; **not independently
  audited**, external audit + live bug bounty open pre-public-launch; Phase 1b parked,
  classifier deferred, Windows unsupported). `v0.1.0-alpha.3` was the M3 gate;
  `v0.1.0-alpha.2` the M2 gate; `v0.1.0-alpha.1` remains at `8372284`. M4 Phases 0, 1,
  1.5, 2, 3, 4 + exit-closure hardening, internal binary red-team rounds, and
  independent Linux ACP sandbox verification are delivered/tagged in
  `v0.1.0-alpha.4`. Next: M5 development from `main` (planning starts separately);
  external audit/live bug bounty remain open pre-public-launch items.
- M1 complete; M2 Tasks 1–3 delivered: iroh transport backend (protocol v2, schema v3),
  broker wiring (`peergent ask`, optional auto-draft, consent-aware free/busy stub,
  trust-preset consent), optional ACP runtime adapter (`peergent ask --runtime acp`,
  process-isolated mock-tested harness execution).
- M2 Task 4 Direct mode delivered in `v0.1.0-alpha.2` (schema v4, CLI `peers set-mode`,
  MCP status/list mode fields, Direct send path, auto-draft suppression, docs synced;
  195 workspace tests at Task 4). **Removed as outbound policy by M4 Phase 0** (CLI/web
  toggles and status/peer fields gone; stored mode ignored/hidden).
- M2 Task 5 inbound prompt-injection defenses delivered in `v0.1.0-alpha.2`;
  deterministic `inbound` module with bounded language-agnostic normalization/decoding
  and name+MIME metadata screening, additive `InboundDetector` pipeline, `inbound_flagged`
  audit, `broker_suppressed` reason `inbound_flags`, broker tool denial, deterministic
  `flagged_inbound` force-hold in Mediated and Direct, reviewer/broker/ACP/CLI labels;
  initial review findings fixed + hardening; seven review rounds (final clean); docs
  synced; 237 workspace tests).
- M2 Task 6 Postbox delivered in `v0.1.0-alpha.2`: blind `peergent-postbox` crate
  (framed JSON protocol, X25519/XChaCha20Poly1305 sealed records with pinned vectors,
  TCP client with 10 s total deadline + strict response validation, in-memory reference
  relay with quotas/tombstones/DoS bounds/injectable clock), schema v5 durable outbox
  (atomic commit/approval fence/rollback/CAS/reconcile/paused/expiry), direct-first
  delivery with explicit `Queued` outcomes (`SubmitOutcome`/`ResolveOutcome`/
  `BrokerDraftOutcome`), serialized drain with withdraw/tombstone/backoff/fail-fast,
  recipient fetch/decrypt/shared verification/ingest/flag/auto-draft parity + idempotent
  dedupe/ack, CLI env/`postbox poll`/serve background poll/status/doctor + MCP
  status/queued fields (six-tool cap unchanged), docs/threat model/roadmap synced;
  317 workspace tests debug + release; independent implementation/security review round 1
  (no Critical/Important; 8 Minor fixed) + clean focused re-review (see Postbox spec
  §8). M2 exit gate met and tagged `v0.1.0-alpha.2`.
- **M3 Task 1 Crypto v3 delivered in `v0.1.0-alpha.3`**: protocol v3
  hybrid PQNoise TCP + iroh `X25519MLKEM768` enforcement, mandatory hybrid channel
  authentication, hybrid Ed25519+ML-DSA-65 signatures, `prg3` invites, v3 envelopes/
  transcripts/SAS, keystore v2 + v1 migration, schema v6 PQ pins + legacy history,
  fail-closed legacy relationships + pre-SAS replacement warnings, legacy/corrupt Postbox
  outbox handling, CLI/MCP fields, ACVP KATs/OpenSSL cross-check/PQNoise vector, fuzz
  targets/sessions, release perf bounds, docs synced; full tests debug + release and
  implementation/security review closed. Residuals (unaudited deps, no independent
  PQNoise interop executable, v1 migration KDF, classical Postbox sealing, QR size) are
  recorded in the M3 spec §15/PROTOCOL §11–§12. Next: M3 Task 2 Identity & trust
  lifecycle (must re-randomize PQ seeds when rotating/re-encrypting v1-migrated
  identities), then UX/UI/adapters and the `v0.1.0-alpha.3` gate.
- **M3 Task 2 Identity & trust lifecycle delivered in `v0.1.0-alpha.3`**:
  root-anchored rotations with dual root/previous-gen certificates; schema v7 peer root
  pins + generations + devices; keystore v3 + persistent legacy provenance; passphrase/
  recovery-code backups and atomic restore; `identity.lock`/`.next` crash-safe commits;
  `identity rotate`, `identity backup create|restore`, `devices list|join|enroll|revoke`
  CLI; TCP-only authenticated device enrollment; CLI/MCP generation fields (six MCP tools
  unchanged); docs/threat model/PROTOCOL §13 synced; full tests debug+release, fuzz +
  perf evidence. Shipped in `v0.1.0-alpha.3`.
- **M3 Task 3 Rule & approval UX delivered in `v0.1.0-alpha.3`**: bounded EN/ID
  deterministic parser + exact hash-pinned cards, tailored setup, closed-context cited
  approvals/draft hash, deny/drop, bounded promotion, Reply-watch jobs, audit list,
  schema v8; independent reviews closed.
- **M3 Task 4 Local web UI delivered in `v0.1.0-alpha.3`**: loopback `peergent web` +
  embedded React UI, auth/CSRF/CSP, pairing/QR/SAS, transcript/Ask-agent, approvals/
  rules/jobs/settings, Activity/System/doctor, detach/re-attach + Postbox deferral, SSE;
  Playwright e2e + release web smoke; reviews closed.
- **M3 Task 5 Adapters, wake, onboarding delivered in `v0.1.0-alpha.3`**: new
  `peergent-adapters` crate + `Store::open_read_only`; five-adapter idempotent backed-up
  `setup` (OpenCode, Claude, Codex, Gemini legacy, Antigravity native plugin),
  read-only counts-only `peergent hook`, expanded total read-only `doctor --home`
  adapters, smoke/CI (debug+release), live latest-CLI checks; independent design delta
  reviews #1–#8 and implementation/security review #1 → re-review APPROVED; final CI
  runs 52428148071 / 52429864055 green.
- **M4 Phase 0 (on branch `m4-security-hardening`, unreleased):** structural send
  authorization (`LocalInteractive` exact TTY send or `HumanApproval` on exact draft
  hash); tightening-only reviewer triage (prompt v2, default 1024 tokens); Direct/
  Mediated outbound semantics removed (stored mode storage-only/hidden, rules never
  authorize sends); MCP exactly five tools with content-free pending metadata and
  `AgentHandle`; citation-free approvals (web `expectedDraftHash` + optional `reason`);
  untrusted 10/60 s limit, pending caps 20/peer + 100 global, coalescing, idempotency;
  schema v9 downgrade guard + legacy approval/outbox cleanup; `devices join
  --expect-agent` required + typed enrollment errors; provider `max_tokens`/extra-header
  config; F-06 Indonesian token precision; N-01 bounded serve/pair emitters; audit/error
  hygiene; redacted red-team baseline in `docs/security/2026-12-29-redteam-alpha3.md`.
  Binding spec: `2026-12-29-peergent-m4-security-hardening-design.md` REV 3. Phase 1.5
  ACP sandbox/egress + containment is delivered above; Phase 2 quick replies/schema v10/
  `peergent_list_templates`, Phase 3 calendar connector vault/privsep (schema v11/
  epoch 4), and Phase 4 taint-aware Rule of Two + exit hardening (schema v12/epoch 5;
  `2026-12-30-peergent-m4-phase4-taint-exit-hardening-design.md` rev 2) are delivered on
  branch (unreleased); real OAuth connectors remain M5. M4 exit closure adds the
  non-classifier research memo/decision, audit-readiness binder
  (`docs/security/2026-12-30-m4-audit-readiness.md`), and prompt-boundary hardening
  (sanitized model-bound peer rendering + per-run nonce broker delimiters; PROTOCOL
  §21), offline eval/adaptive harness (`crates/peergent-eval`), and draft bug-bounty
  preparation (not live). M4 engineering exit delivered and tagged `v0.1.0-alpha.4`
  (2026-12-31; not independently audited, external audit/live bug bounty open
  pre-public-launch, Phase 1b parked); classifier explicitly deferred; Windows
  unsupported.
- M3–M7 as above; competitive research baseline:
  [`research/2026-12-27-muse-network-deep-dive.md`](research/2026-12-27-muse-network-deep-dive.md).
- CI: `ubuntu-24.04` on push/PR (fmt + clippy `-D warnings` + sandbox setup + workspace tests);
  macOS is verified locally on every change and periodically/on demand via
  `.github/workflows/macos.yml` on `macos-15-intel` (arm64 hosted macOS runners are
  capacity-constrained).
- Branch: `main`, repository `mavec-ai/peergent`.



## M5A1b status note (unreleased branch `m5a1b-connector-emergency-stop`)

M5A1 (`calendar_caldav` free/busy) merged to `main` (`6581cb8`). M5A1b adds the human-only connector emergency stop (`connectors disable`/`enable`, aliases `emergency-stop`/`resume`), fail-closed `state.v1`/`stop.lock`, permanent atomic audited grant revocation on disable, residual revocation on enable, worker/broker/daemon/CLI stop checkpoints, grant-first `revoke-account` hardening, and additive read-only status/doctor/MCP/web switch fields. Preserves schema v12/epoch 5, protocol v3, worker v1, six MCP tools, and frozen connector error vocabulary; no tag/merge until owner review. **Google OAuth (M5A3) remains next after owner decisions:** BYO Personal-mode client vs shared verified client (Testing 7-day refresh tokens; unverified Production 100-user lifetime), no device flow/browserless support, RFC 9700 public-client refresh-token/DPoP waiver, and a live Google spike. ICS/M5B remain deferred. External audit/live bug bounty open.
