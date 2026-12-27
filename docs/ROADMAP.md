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
- **Default-safe, human-authoritative.** Mediated outbound review/approval is the
  default; agents never approve their own drafts or mutate rules/trust; every
  consequential action is explicit, auditable, and revocable. Breaking changes are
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
| Transport privacy | VM-to-VM E2E; outer TLS + inner hybrid Noise (ML-KEM-768 + P-521); hybrid ML-DSA-65 + Ed25519 signatures; no messaging relay | Noise/TCP + iroh QUIC with Ed25519/X25519 and pinned keys today; **hybrid PQ protocol v3** (ML-KEM-768 + X25519, ML-DSA-65 + Ed25519) designed and shipped before UX/Spaces depend on v2 | M3 (first task) |
| Prompt-injection defense in depth | Separate per-conversation agent/container; reading separated from sending; inbound injection classifier; reviewer with rule citations + deterministic checks; untrusted labels | Broker/ACP + reviewer + deterministic precheck/verdict checks + pinned pipeline exist; deterministic inbound defenses + flag-tightened turns (Task 5), classifier model + sandbox/egress mediation + eval/red-team (M4) | M2 Task 5, M4 |
| Approval & rule UX | In-chat approval by citing the user's own words (daemon verifies), standing-rule promotion, per-connection setup questions, plain-language rule cards, rules as ongoing jobs | Structured rules/presets + human TTY approvals exist; chat-native cited approval, rule authoring → validated structured rule preview, per-connection setup, and rule-as-job UX | M3 |
| Connection surface | Network/Connections page: Settings + Conversation tabs, full transcript, "Ask your Muse about this", activity, permissions list | Local web UI with Connections/settings, transcript, ask-your-agent, approval center, rule cards, audit view | M3 |
| Invites & pairing | Bearer link with secret in URL fragment, single-use, 7-day expiry, mutual approval, profile; gated by Meta social graph | `peergent://pair#prg1.…` (fragment secret), single-use, default 168 h TTL, mutual SAS + `pairing_final`; no social graph (deliberate) | Delivered M1/M2 |
| Shared Spaces | Shared mini-apps (doc/page/app), live-object vs copy semantics, view/use/edit roles, per-action permission for acting as owner | Owner-authoritative Shared Spaces with explicit copy-vs-live semantics, roles, per-action consent, hardened public sharing | M5 |
| Connectors & credentials | 50+ connectors, separate credential store/authd + privsep workers + Sentinel egress/taint mediation + per-action consent | Calendar free/busy stub today; credential vault/privsep + egress policy (M4), real calendar/files connectors (M5) | M4, M5 |
| Offline/wake delivery | Waking sleeping VMs; durable sender outbox up to 1 day; claims exactly-once | Ciphertext-only Postbox protocol with explicit expiry/retry/dedupe/revocation semantics; optional Concierge/relay service later | M2 Task 6, M6 |
| Identity lifecycle | Meta account recovery + backend account vouching | Self-sovereign multi-device enrollment, encrypted key backup/recovery codes, key rotation/device revocation, verification UX (no account server) | M3 (new; gap) |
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
| **M2** | Reachability + mediated runtime | In progress: Tasks 1–3 in `v0.1.0-alpha.1`; Tasks 4–5 delivered on `main` (Unreleased); Task 6 next | Tasks 1–6 + evidence |
| **M3** | Crypto v3 (hybrid PQ), identity & trust lifecycle, adapters & UX | Planned | Specs + crypto identity/UX exit evidence |
| **M4** | Reviewer/classifier, sandbox, connector security, audit & hardening | Planned | Eval + sandbox/egress tests + audit findings closed |
| **M5** | Shared Spaces, real connectors, packaging, v0.1 launch | Planned | Security tests + audit + release checklist |
| **M6** | Ecosystem (adapters, A2A/business agents, Concierge/relay, groups/MLS) | Planned | Interop tests + MLS design/review |
| **M7** | Stabilization gate → v1.0 | Planned | Protocol/schema freeze, soak/RC, audit closure |

## Versioning and breaking-change policy

- **0.x pre-release (now through M6):** breaking changes are welcome while the
  composition is still being discovered, provided each change is documented in
  `CHANGELOG.md` + affected specs, covered by tests, and includes migration handling for
  any persisted keystore/store schema once real data exists. Do not break user data
  silently.
- **Experimental alpha tags:** tag only commits with green CI, clean
  fmt/clippy/tests (debug + release), updated docs, and closed review findings. Version
  bumps happen at milestone gates, not per task; milestone tags stay on the
  `0.1.0-alpha.N` → `0.1.0-beta.N` train until M5 ships `v0.1.0` (the next milestone
  tag after M2 is `v0.1.0-alpha.2`).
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

## M2 — Reachability + mediated runtime (in progress)

M2 makes the 1:1 relationship work across networks (iroh transport), supports real
conversation runtimes (daemon broker + optional ACP harness), and hardens the
relationship for real teammates (Direct mode, inbound injection defenses, Postbox).
Tasks 1–3 shipped in `v0.1.0-alpha.1`; Tasks 4 (Direct mode) and 5 (deterministic
inbound prompt-injection defenses) are delivered on `main` for the next alpha; Task 6
(Postbox) is the remaining gated work.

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

4. **Direct mode — DELIVERED on `main` (Unreleased; design
   `docs/superpowers/specs/2026-12-27-peergent-m2-direct-design.md`).**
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

5. **Inbound prompt-injection defenses — DELIVERED on `main` (Unreleased; design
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
     optional local multilingual classifier is additive via `InboundDetector`
     (union-only, never sole authority).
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
     (deterministic)` (`<codes|none>`) + explicit `<<<BEGIN/END UNTRUSTED PEER MESSAGE>>>`
     delimiters (peer text never in system prompts); ACP prompt adds a deterministic flags
     line and hostile-message note on top of its random-nonce boundaries and deny-all
     permissions.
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
     classifier model M4, heuristic false positives/negatives, bounded obfuscation
     coverage, prompt truncation vs scan cap, per-turn taint only, links not blocked,
     attachments metadata-only).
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

6. **Postbox — PLANNED (blind store-and-forward for offline recipients).**
   Goal: deliver ciphertext-only messages when the recipient daemon is offline, without
   a service that can read content or hold keys, with explicit delivery semantics.

   Requirements:
   - Ciphertext-only Postbox protocol: opaque envelope for the recipient relationship/
     channel; Postbox/relay cannot decrypt or forge; minimize metadata (short-lived
     routing IDs, bounded sizes/timestamps, no titles/subjects in URLs or hostnames);
     TTL/expiry, queue quotas and DoS bounds, replay protection.
   - Delivery semantics: durable sender outbox, retry/backoff, idempotent dedupe
     (effective exactly-once handling without claiming impossible guarantees), bounded
     expiry window set in the spec, best-effort wake, relationship generation pinning;
     revocation/one-live-link while a message is queued blocks delivery.
   - Integration: compatible with iroh relay; optional self-hosted Postbox/Concierge
     service layer is M6 (not a reimplementation here); daemon status + audit events.
   - Exit evidence: two-daemon offline→online delivery; expiry; duplicate retry/dedupe;
     revocation while queued; ciphertext-only relay/proxy inspection tests; quota/DoS
     bounds; store migration if needed; docs/PROTOCOL + THREAT_MODEL; review.

M2 overall exit gate (Tasks 1–6; Tasks 1–5 met, Task 6 pending): NAT scenario works;
broker flow tested end to end with mock + HTTP stub; revocation during review tested; ACP
runtime tested end to end with a mock harness; Direct mode explicitly opt-in with negative
MCP/agent tests and automatic auto-draft suppressed (met); deterministic injection corpus
green with no auto-send on flagged turns, broker tool denial, forced human review
including Direct model-origin drafts (met); Postbox offline/expiry/dedupe/revocation and
ciphertext-only relay tests green (Task 6); fmt/clippy/tests debug + release clean; docs
and threat model synced; independent review findings closed.

## M3 — Crypto v3, identity & trust lifecycle, adapters & UX (planned)

Theme: reach parity in cryptography, identity usability, and product surface before
Shared Spaces and connectors make protocol/UX changes expensive. Ordered tasks:

1. **Crypto v3 — hybrid post-quantum handshake and signatures.**
   - Design spec + independent crypto review first. Target primitives: hybrid key
     exchange **ML-KEM-768 + X25519** (evaluate P-521 only if needed for parity; keep
     existing Ed25519/X25519 identity model), hybrid signatures **ML-DSA-65 + Ed25519**
     (both required to verify), domain separation updates, transcript/channel-binding
     binding for both Noise/TCP and iroh QUIC.
   - Protocol/invite/envelope version bump (v3) with explicit downgrade resistance,
     old-version rejection/migration path, and re-pair semantics; test vectors; fuzz/
     property tests on parsing; performance bounds measured on local + iroh paths.
   - Exit evidence: spec + review; v2 peers/invites rejected with clear errors; new
     vectors and interop tests; full suite debug + release; threat model updated.

2. **Identity & trust lifecycle (new gap vs Muse Network's Meta account recovery).**
   - Multi-device enrollment (new device added via explicit human approval on an existing
     device, SAS/QR/fingerprint verification), encrypted key backup/recovery (recovery
     codes or passphrase-wrapped encrypted backup; no server escrow), key rotation and
     device revocation, re-pair handling, keystore versioning/migration.
   - Threat model for recovery/phishing/device theft; no account server or "trust us"
     escrow; recovery never bypasses pinned-key/SAS invariants silently.
   - Exit evidence: end-to-end tests for enroll/verify/rotate/revoke/recover; wrong-code
     and replay tests; backup corruption handling; docs + threat model; review.

3. **Rule & approval UX with deterministic core.**
   - Natural-language rule authoring → deterministic validation → structured rule
     preview + explicit human confirmation card (exact text/data classes/capabilities/
     expiry shown); per-connection setup questions that generate 2–3 narrow, opt-in
     scope options (never enabled silently); reply/edit via chat.
   - "Rule as ongoing job" only as an explicit structured workflow with bounded triggers
     and human-visible audit; human-only rule/trust mutation stays enforced; MCP cannot
     mutate rules.
   - Chat-native approval: held drafts surfaced in conversation with a **daemon-verified
     citation of the user's own message** (reply, original request, or recent message);
     model cannot invent approval; promote repeated answers to standing rules only after
     explicit confirmation. Approval-fatigue safeguards and clear reject/drop paths.
   - Exit evidence: unit/property tests for citation verification and rule validation
     (reject nonexistent/expired/widening rules); audit coverage; UI tests; docs.

4. **Local web UI (human control plane).**
   - Localhost-only authenticated UI (CSRF/origin/session hardening): Connections list +
     connection page with **Settings** and **Conversation** tabs (full transcript,
     detach/re-attach, "Ask your agent about this" with untrusted labeling), invite
     link/QR + copy, both-sides confirmation card, activity/audit log, pending approvals,
     rule cards + history, status/doctor, live daemon events.
   - No new agent/MCP authority: human-only actions remain human-only; ACP/broker modes
     and Direct mode surfaced with clear badges/warnings; accessible, responsive, and
     playable from a phone on the same LAN only with explicit opt-in/TLS or user-provided
     tunnel.
   - Exit evidence: local security tests (bind/auth/CSRF), end-to-end UI smoke for
     pairing → rule → approval → transcript, broken-link/a11y checks; docs + screenshots.

5. **Adapters, wake, and onboarding.**
   - OpenCode plugin v2 (hooks + MCP), Claude Code plugin/hooks, Codex hooks, Gemini
     extension; `peergent setup <agent>` writes configs with backups and idempotence;
     push/wake best-effort; expanded `doctor`; quickstart + demo.
   - Exit evidence: setup tests incl. backup/idempotence; adapter smoke tests/manual
     demos for each harness; docs/ADAPTERS updated.

M3 exit gate: crypto v3 review + vectors + migration tests; identity lifecycle e2e;
rule/approval citation tests; web UI security/e2e smoke; adapter smoke; fmt/clippy/tests
debug + release; docs synced; independent reviews closed.

## M4 — Reviewer, classifier, policy/taint, sandbox, audit & hardening (planned)

Theme: move from deterministic baselines to measured, adversarial, independently
reviewed defenses before any public launch. Ordered tasks:

1. **Reviewer evaluation harness + adaptive red-team.** Publishable eval harness with
   false-allow/false-deny/latency metrics; adversarial prompt corpus; adaptive/iterative
   red-team campaigns (AgentDojo/Agent Security Bench-style agentic tool-use scenarios
   plus email/document/tool-output indirect injection); approval-fatigue usability
   findings; regression gates for prompt/reviewer changes.
2. **Inbound prompt-injection classifier model** (additive on top of M2 Task 5
   heuristics, implemented via `InboundDetector`): local/private multilingual classifier
   (no peer content sent to third-party APIs by default), evaluated candidate models and
   quantized sizes (e.g. Horizon small, Wolf Defender, Prompt Guard 2, NeuralTrust small,
   encoding/obfuscation-focused models), high threshold, tighten-only, never sole
   authority, deterministic fallback and fail-closed timeout; runs async/off the critical
   path where possible (estimated ~10–500 ms and ~100 MB–1 GB RAM for 22M–300M-parameter
   local models, benchmarked per platform). Evaluation must measure attack ASR, benign
   FPR per language, and adaptive attacks against datasets such as AltayBench (47
   languages, 23 obfuscation methods), PIDS-Bench (attack + hard-benign),
   LLMail-Inject, AgentDojo/Agent Security Bench/InjecAgent, BrowseSafe++ (web),
   CrackedPDFs (PDF hidden injection), and OPI-Bench (visual/OCR), with our own
   regression corpus. Flags union with deterministic flags and can only tighten.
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

M4 exit gate: eval/red-team results published (internal/public as appropriate);
classifier metrics (ASR + benign FPR + adaptive) + additive pipeline tests; taint-aware
policy/Rule of Two tests (no untrusted-input-to-sensitive-egress path without approval);
sandbox/egress escape tests as a hard gate before M5; connector vault tests; external
audit completed and findings closed/documented; fuzz/chaos suite green; fmt/clippy/tests
debug + release; docs/threat model synced.

## M5 — Shared Spaces, connectors, packaging, v0.1 launch (planned)

Theme: first public early release (`v0.1`, still 0.x) with real shared objects and real
connectors, backed by M4 hardening.

1. **Shared Spaces.** Document/page/app object types with explicit **copy vs live**
   semantics; view/use/edit roles; per-action consent for actions that act as the owner;
   owner-authoritative ACL + P2P proxy; public/private sharing with hardened links (no
   title/ID in hostnames/DNS, unguessable secrets, expiry/revocation); dynamic state
   stays owner-side unless explicitly shared; audit every share/permission change; tests
   for permission matrices, revoked access, dynamic updates, and leak scenarios.
2. **Real connectors.** Calendar free/busy first (CalDAV/ICS, then Google Calendar
   OAuth), then files/email as scoped; run through M4 credential vault/privsep/consent;
   read/write split; per-query consent re-check where applicable; audits never contain
   slot/file contents; local fake servers for tests; connector kill switch.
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

- Version: `v0.1.0-alpha.1` (first Peergent alpha; bundles M1 + M2 Tasks 1–3). M2 Tasks
  4–5 are delivered on `main` and will ship in the next alpha tag after the remaining M2
  gate (Task 6 Postbox).
- M1 complete; M2 Tasks 1–3 delivered: iroh transport backend (protocol v2, schema v3),
  broker wiring (`peergent ask`, optional auto-draft, consent-aware free/busy stub,
  trust-preset consent), optional ACP runtime adapter (`peergent ask --runtime acp`,
  process-isolated mock-tested harness execution).
- M2 Task 4 Direct mode delivered (Unreleased on `main`; schema v4, CLI `peers set-mode`,
  MCP status/list mode fields, Direct send path, auto-draft suppression, docs synced;
  195 workspace tests at Task 4).
- M2 Task 5 inbound prompt-injection defenses delivered (Unreleased on `main`;
  deterministic `inbound` module with bounded language-agnostic normalization/decoding
  and name+MIME metadata screening, additive `InboundDetector` pipeline, `inbound_flagged`
  audit, `broker_suppressed` reason `inbound_flags`, broker tool denial, deterministic
  `flagged_inbound` force-hold in Mediated and Direct, reviewer/broker/ACP/CLI labels;
  initial review findings fixed + hardening; seven review rounds (final clean); docs
  synced; 237 workspace tests).
- M2 remaining: Task 6 Postbox (next; design spec pending).
- M3–M7 as above; competitive research baseline:
  [`research/2026-12-27-muse-network-deep-dive.md`](research/2026-12-27-muse-network-deep-dive.md).
- CI: `ubuntu-latest` on push/PR (fmt + clippy `-D warnings` + workspace tests);
  macOS is verified locally on every change and periodically/on demand via
  `.github/workflows/macos.yml` on `macos-15-intel` (arm64 hosted macOS runners are
  capacity-constrained).
- Branch: `main`, repository `mavec-ai/peergent`.

