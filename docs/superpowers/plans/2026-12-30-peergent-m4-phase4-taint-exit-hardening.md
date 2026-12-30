# Peergent M4 Phase 4 — taint-aware Rule of Two + M4 exit hardening implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development
> or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox
> (`- [ ]`) syntax for tracking. User supplied “gas / do your best” native execution with
> mandatory adversarial code review + delta reviews; implement directly in the session,
> use subagents for review/verification, commit once on `m4-security-hardening` (no tag).

**Goal:** close the M4 item-3 taint/Rule-of-Two gaps (sticky conversation taint,
persisted-flag authority, turn-correlated sensitive-read/auto-send fence, schema
v12/epoch 5 downgrade guard) and the M4 exit-evidence gaps (transparency tables +
canary sweep, fuzz/seeded/chaos, rusqlite advisory remediation + cargo-deny CI, red-team
exit report, stale docs cleanup) without weakening Phase 0–3 authority.

**Architecture:** pure `peergent-core::taint` truth-table + closed hold/deny codes
wired into one daemon fact loader, broker sensitive-read/template boundaries, and
atomic store fences; schema v12 adds nullable `turn_message_id` to connector uses and
quick-reply uses; existing `relationship_flag_latches` remains the single durable
sticky-taint row; `turn_message_id` is snapshotted once per broker/MCP turn and fences
reject stale turns (`turn_changed`) or sensitive-read+auto-send (`rule_of_two`).

**Tech Stack:** Rust 2024 workspace (rust-version 1.96; CI stable + local clippy
1.101.0), SQLite via rusqlite 0.44 (bundled SQLite 3.55.0), React/Vite web tests,
cargo-fuzz 0.13.2 nightly local, cargo-deny 0.22.3.

**Spec:** `docs/superpowers/specs/2026-12-30-peergent-m4-phase4-taint-exit-hardening-design.md`
(rev 2 binding; design review resolutions §11).

## Global Constraints

- Workspace version stays `0.1.0-alpha.3`; no tag; protocol v3 wire and exactly six MCP
  tools unchanged; `#![forbid(unsafe_code)]`; no new runtime dependency except upgrading
  `rusqlite` to 0.44.0 and existing fuzz/test deps; no real secrets; synthetic canaries only.
- Free-text outbound from untrusted sources always held/denied; LocalInteractive exact
  TTY or HumanApproval exact draft hash only; reviewer tightening-only; templates remain
  human-authored exact text; grant/worker authority and no-refund uses unchanged.
- Latest inbound ordering is always `ORDER BY rowid DESC LIMIT 1`; `created_at_ms` display
  only. Missing/corrupt flags row for an existing inbound is `StoreError::Corrupt`.
- Sticky taint latch cleared only by human compare-and-clear, explicit local compose, or
  `flagged_inbound` approval tied to the latch (`created_at_ms >= latch.set_at_ms`);
  never by benign inbound, template sends, or other-trigger approvals.
- All new closed codes: `tainted_context`, `rule_of_two`, `turn_changed`; audit/status/
  errors never include peer/draft/template text, calendar slots, secrets, passphrases, or
  paths (except documented local CLI/local data dir). Raw closed trigger codes displayed
  consistently in cards/JSON with docs legend.
- After every task: `cargo fmt --all`, `cargo clippy -p <crates> --all-targets -- -D
  warnings` (local + 1.101.0 before final gate), targeted tests green; no warnings.

## Review Focus

- **Inbound M2 arriving mid-broker-run after M1 calendar read** — no template auto-send/
  queue; `turn_changed` at consume/reserve/queue/drain/post-execute; test in core/store/
  daemon (`taint_flow.rs`).
- **Flagged M1 then benign M2, and an old pending approval** — latch stays set; broker
  tool/auto-draft/template/free-text hold; approving old/stale or tainted/rule-of-two
  approval does not clear latch; tests.
- **Unflagged broker read then template selection; tainted stub/connector/legacy path** —
  read+template holds `rule_of_two` with no use consumed/sent; hostile taint denies stub
  and connector before plan; custom legacy provider residual documented/tested.
- **Schema v12 missing column, reverse-shape v11, future v13, hook read-only** — both
  opens shape-check; open migrates v11, read-only rejects v11; old binaries reject v12;
  v12 accepted/v11 silent in adapter hook; tests.
- **Postbox queued template + read/turn/taint race at queue commit/drain** — commit
  rejects `QuickReplyUnavailable(block)`, drain cancels `quick_reply_unavailable`, never
  deposits; check-then-network residual documented; concurrency tests.

## Task 0 — Supply-chain remediation first (rusqlite 0.44 + cargo-deny)

**Files:** `Cargo.toml`, `Cargo.lock`, new `deny.toml`, `.github/workflows/ci.yml`,
`scripts/fuzz-smoke.sh` (optional), tests touching SQLite (store/acp/web/cli/adapters).

**Interfaces / deliverables:**
- `Cargo.toml` workspace `rusqlite = { version = "0.44", features = ["bundled"] }`;
  `cargo update -p rusqlite` resolves `libsqlite3-sys 0.41.x` (SQLite 3.55.0).
- Add a store test asserting `rusqlite::version()`/bundled SQLite >= 3.54 (or
  `SELECT sqlite_version()`) and no runtime error; fix any 0.44 API breakage across store/
  acp/web/cli/adapters with behavior unchanged; run full affected package tests.
- `deny.toml`: advisories (vulnerability deny; unmaintained/yanked explicit; no ignore
  for RUSTSEC-2026-0459 after upgrade), licenses allowlist discovered by running (e.g.
  Apache-2.0/MIT/BSD-2/3/ISC/Unicode-3.0/MPL-2.0/CC0 if present; no allow-all), bans
  (wildcards deny; duplicate versions explicit documented policy), sources crates.io only.
  Document scope: workspace `Cargo.lock`; excluded untracked `fuzz/Cargo.lock` and
  `web/bun.lock` separate evidence (`bun audit` if available documented).
- CI new `supply-chain` job (checkout, Rust stable, fast cargo-deny install/action,
  `cargo deny check`, timeout 15) without changing existing jobs.

- [ ] **Step 1:** Upgrade rusqlite workspace dep/lock; `cargo check --workspace` and fix
  compile/API issues + add SQLite version test; run `cargo test -p peergent-store -p
  peergent-acp -p peergent-web -p peergent-cli` (debug) green.
- [ ] **Step 2:** Write `deny.toml`; run `cargo deny check` until all checks pass
  honestly (no advisory ignore); record dependency delta + advisory closure.
- [ ] **Step 3:** Add CI supply-chain job; validate YAML; record scope/residuals.
- [ ] **Step 4:** Run clippy/fmt on touched crates; commit work-in-progress only if
  splitting (otherwise stage for final phase commit).

## Task 1 — Pure core taint policy + closed codes/triggers

**Files:** Create `crates/peergent-core/src/taint.rs`; modify
`crates/peergent-core/src/{lib.rs,submission.rs,connector.rs,setup.rs}`;
tests new `crates/peergent-core/tests/taint_contract.rs`; update
`crates/peergent-core/tests/{submission_policy,connector_action_contract}.rs`.

**Interfaces:**
- `TaintLeg { UntrustedInput, SensitiveAccess, ExternalEgress }`;
  `RuleOfTwoInput { untrusted_input: bool, sensitive_access: bool, external_egress: bool }`;
  `RuleOfTwoDecision { Allow, RequireHumanApproval, Deny }`;
  `evaluate_rule_of_two(&RuleOfTwoInput) -> RuleOfTwoDecision` (0–2 legs Allow, 3 legs
  RequireHumanApproval); `HostileTaint { None, CurrentTurnFlagged, StickyConversationTaint,
  Both }` + `hostile_taint_blocks_automated_sensitive_read` /
  `hostile_taint_blocks_template_autosend` (true except None); closed helper
  `hostile_taint_code(HostileTaint) -> Option<&'static str>` (`flagged_inbound`/
  `tainted_context`).
- `HoldTrigger` adds `TaintedContext` (`tainted_context`) and `RuleOfTwo`
  (`rule_of_two`); `HoldTrigger::counts_as_standing_rule_consent(self) -> bool` false for
  FlaggedInbound, ReviewerError, TaintedContext, RuleOfTwo; use in `setup.rs`; closed
  `CLOSED_APPROVAL_TRIGGERS` updated in Task 2.
- `ConnectorDenyKind` adds `TaintedContext` (`tainted_context`) and `TurnChanged`
  (`turn_changed`); `ConnectorActionPolicyInput` adds `conversation_tainted: bool`;
  `evaluate_connector_action` order source→relationship→capability→flagged_inbound→
  conversation_tainted→grant integrity/state/action/window.
- `SubmissionInput` adds `conversation_tainted: bool`; pre-review: precheck→capability→
  LocalInteractive send→flags Hold FlaggedInbound→conversation_tainted Hold TaintedContext
  (skip reviewer)→reviewer config/triage. Update all constructors in core/daemon/tests.
- `TemplateInvocationInput` replaces `flagged_latched` with explicit fields:
  `current_turn_flagged: bool`, `conversation_tainted: bool`,
  `pinned_turn_current: bool`, `sensitive_read_in_turn: bool` (plus existing fields).
  Order: source→precheck→capability→availability state→inbound turn→pinned_turn_current
  Deny `TurnChanged`→current_turn_flagged Hold FlaggedInbound→conversation_tainted Hold
  TaintedContext→pending deny→chain deny→in_progress deny→sensitive_read_in_turn Hold
  RuleOfTwo→Send TypedTemplate. Add `DenyKind::TurnChanged` (`turn_changed`) and reason.

- [ ] **Step 1:** Write failing `taint_contract.rs` truth table (all 8 leg combos; hostile
  helpers; closed codes), updated `submission_policy`/`connector_action_contract` tests
  for new fields/order/triggers.
- [ ] **Step 2:** Implement `taint.rs`, enum/field changes in core; export from lib;
  update setup suggestion exclusion + tests.
- [ ] **Step 3:** Run `cargo test -p peergent-core`; fix all constructors/tests;
  `cargo clippy -p peergent-core --all-targets -- -D warnings` clean.

## Task 2 — Schema v12/epoch 5, turn correlation, store fences

**Files:** `crates/peergent-store/src/{lib.rs,connector_store.rs,quick_reply_store.rs}`;
new `crates/peergent-store/tests/m4_phase4_store.rs`; update schema/epoch pins in
`m4_phase0_store.rs`, `m4_phase2_store.rs`, `m4_phase3_store.rs`, `store_contract.rs`,
`identity_store_v7.rs`, `rule_ux_store_v8.rs`, `read_only_v8.rs`, adapter hook tests;
`crates/peergent-core/src/setup.rs` if trigger whitelist moves.

**Interfaces:**
- `SCHEMA_VERSION=12`, `POLICY_EPOCH=5`, description `taint_aware_rule_of_two`; fresh
  schema + `migrate_v11_to_v12(tx)` chained by all v1..v11 arms: add nullable
  `connector_action_uses.turn_message_id REFERENCES messages(id)` + index
  `idx_connector_uses_turn(relationship_id, turn_message_id, outcome)` and
  `quick_reply_uses.turn_message_id REFERENCES messages(id)` + index
  `idx_quick_reply_uses_turn(relationship_id, turn_message_id, outcome)`; create
  `approval_taint_links(approval_id PRIMARY KEY REFERENCES approvals(id), flagged_message_id)`
  (`IF NOT EXISTS`; legacy approvals get no link); update `policy_meta` epoch
  5/description.
- Shape check in `Store::open` and `open_read_only`: exact v12+epoch 5 + probe
  `SELECT turn_message_id FROM connector_action_uses LIMIT 0`, `quick_reply_uses`, and
  `SELECT flagged_message_id FROM approval_taint_links LIMIT 0` (Corrupt on missing).
  Read-only rejects v11; open migrates reverse-shape v11; old binaries reject v12.
- Approval latch tie: `ApprovalTaintSource::{Pinned(Option<&str>), CurrentLatch}` +
  `hold_approval_atomic_for_source` snapshot link only for `flagged_inbound`;
  `approval_clears_taint` requires trigger/time/link-message equality; broker/ACP pass
  pinned turn (pinned `None` = no link), MCP unpinned free text uses `CurrentLatch`;
  tests cover tied clear, older-turn/newer-latch non-clear, empty-turn mid-run
  non-clear (broker + ACP), and coalescing preserving existing link.
- Single turn helper `latest_inbound_message_id_conn` (`direction='inbound' ORDER BY
  rowid DESC LIMIT 1`); `Store::latest_inbound_message_id`, `latest_inbound_flags`
  (no inbound→empty; inbound missing/corrupt flags row→Corrupt), `latest_inbound_state`
  returning `LatestInboundState { message_id: Option<String>, flags: Vec<InboundFlag> }`
  (or equivalent), `inbound_message_flags(message_id)`, `turn_is_current_conn`,
  `sensitive_read_in_turn_conn(conn, rel, Option<&str>)`.
- `create_connector_grant` trigger whitelist includes new triggers via
  `CLOSED_APPROVAL_TRIGGERS` length 6 + `hold_reason_for_trigger`/existing store
  validation unchanged shape.
- `consume_connector_action_use(..., turn_message_id: Option<&str>, ...)` checks inside
  Immediate tx before increment: flags→`Denied(FlaggedInbound)`, latch→
  `Denied(TaintedContext)`, turn not current→`Denied(TurnChanged)`, then existing grant
  checks/revoked/expired/exhausted; insert stores turn id; `ConnectorActionUse` adds
  `turn_message_id: Option<String>`; no increment on deny; foreign/unknown id closed
  Denied(TurnChanged) not StoreError.
- `QuickReplyUseReservation`/use rows include `turn_message_id`; `reserve_quick_reply_use`
  takes `turn_message_id: Option<&str>` (None=latest for tests; daemon always Some),
  inserts it; `QuickReplyPolicyFacts` adds `sensitive_read_in_turn`, `turn_message_id`,
  `turn_current`, `conversation_tainted`; exact fence order/outcomes:
  `ReserveQuickReplyOutcome::{HeldFlagged,HeldTainted,HeldRuleOfTwo,Denied(kind)}`,
  `QuickReplyBlock::{FlaggedHold,TaintedHold,RuleOfTwoHold,Denied(kind)}` (`code()` maps
  all), `QuickReplyDispatchStatus::{Allowed,FlaggedHold,TaintedHold,RuleOfTwoHold,
  Denied(kind)}`; `DenyKind::TurnChanged`. Reserve/queue-commit/drain checks:
  integrity/expiry→inbound turn→pinned turn current→turn flags→latch→pending (reserve)→
  chain→in-progress (reserve)→sensitive read in pinned turn. Queue commit returns
  Rejected/QuickReplyUnavailable(block); drain cancel path unchanged reason
  `quick_reply_unavailable`; post-reservation race marks failed/no deposit.
- `m4_phase4_store.rs` tests: fresh v12/read-only/version 13 reject; v11 fixture with
  audit/rows migrates columns NULL; reverse-shape v11 open migrates/read-only rejects;
  missing-column v12 rejected both; rowid ordering equal/out-of-order timestamps; latest
  flags missing/corrupt row Corrupt; consume taint/turn/foreign id atomic no increment;
  reserve/queue/drain RuleOfTwo/TaintedHold/TurnChanged + concurrency; queued
  human-approved (non-template) draft unaffected by later taint.

- [ ] **Step 1:** Write failing tests in `m4_phase4_store.rs` for schema/migration/
  shape/ordering/consume/fences; update existing pins to expect v12/epoch5/version13.
- [ ] **Step 2:** Implement schema/migration/shape/helpers/consume/reserve outcomes and
  update all store call sites/tests; adapter hook pins/tests.
- [ ] **Step 3:** `cargo test -p peergent-store --no-fail-fast` + adapters hook tests;
  clippy clean.

## Task 3 — Daemon/broker/ACP/MCP taint wiring, turn pin, approval clear semantics

**Files:** `crates/peergent/src/{daemon.rs,broker.rs,acp.rs,daemon_quick_reply.rs,
daemon_connector.rs,agent.rs}`, maybe `crates/peergent-core/src/submission.rs` post-review
hook; tests new `crates/peergent/tests/taint_flow.rs`; update broker/inbound/template/
connector/postbox/acp tests + old schema/migration unit tests in `daemon.rs`.

**Interfaces:**
- Daemon fact loader: `latest_inbound_context` uses `Store::latest_inbound_message` /
  `latest_inbound_state` (rowid order) + current `assess_inbound` union stored flags;
  returns message_id + assessment. `submit_untrusted_core` loads stored latest flags
  (union caller flags) and latch; `SubmissionInput` fields; after reviewer triage
  reload facts before `evaluate_post_review` (stale verdict cannot send/hold with wrong
  trigger); audit closed flags/trigger; `closed_trigger`/`hold_reason_for_code`/
  `hold_reason_for_trigger` add new triggers; standing rule suggestion excludes new
  triggers.
- `maybe_spawn_auto_draft`: loads stored latest flags ∪ assessment + latch; suppress
  reason `inbound_flags` if flags nonempty else `tainted_context`; no model call/attempt
  consumed on suppression; job path same; audit closed.
- Broker:
  - `broker_draft`/`broker_draft_inner` take pinned `turn_message_id: Option<String>`
    (auto-draft/job = triggering envelope.id; ask = context.message_id); `ConsentAwareFreeBusy`
    stores pinned turn id; quick_replies offered empty when current flags or latch set;
    call `submit_template_invocation` with pinned turn id.
  - Per-query taint in both connector and legacy stub paths: read live latest flags
    (pinned turn message flags ∪ current assessment? use store latest flags of pinned
    message + current assessment) and latch; map to `ConnectorActionPolicyInput`
    `flagged_inbound` (current turn flags) / `conversation_tainted` (latch); legacy stub
    path denies before provider with broker_tool_denied reason `flagged_inbound`/
    `tainted_context` and connector_action_audit? Connector path audits both as today.
    Deny before plan/consume; no grant use burned/worker call.
  - Connector `query_connector` passes pinned turn id to consume; consume denial maps
    closed; post-execute fresh store check (`turn_is_current`, latest flags, latch,
    grant) discards slots, finish Failed, audit denied reason; audit
    `connector_action_used` includes `turn_message_id`.
  - Legacy stub synthetic non-sensitive: no connector use row; hostile taint still
    denied; unflagged stub read + template auto-send remains allowed (two legs A+C) test;
    custom legacy provider residual documented/tested.
- Approval/local send latch clear:
  - local compose (`submit_local_draft`) keeps clearing latch atomically on matching
    snapshot;
  - approval resolution clears latch only for `flagged_inbound` trigger with
    `approval.created_at_ms >= latch.set_at_ms` (helper `approval_clears_taint`);
    other triggers/old approvals do not clear (pass expected_latch None accordingly);
    tests old pending draft + later hostile latch, tainted_context/rule_of_two approvals.
- ACP: uses latest persisted flags ∪ assessment + latch; submits untrusted draft with
  `conversation_tainted`; forces flagged/tainted hold; no tools/templates.
- MCP: `submit_host_agent_quick_reply` snapshots latest inbound id at start, passes to
  `submit_template_invocation`; template policy/holds; free-text loader loads latest
  flags/latch; update lib.rs instructions text for sticky taint/read fence; six tools
  unchanged. Agent `closed_trigger` maps new triggers.
- Daemon `submit_template_invocation` signature adds `turn_message_id: Option<&str>`;
  maps `TurnChanged` deny, `TaintedContext`/`RuleOfTwo` holds, store outcome variants
  HeldFlagged/HeldTainted/HeldRuleOfTwo exactly (no stale combined flags); dispatch
  status RuleOfTwoHold/TaintedHold hold/fail paths; postbox queue block mapping.
- `taint_flow.rs` tests (spec §9 matrix): sticky flag benign follow-up, clear semantics,
  old approval not clearing, persisted detector survives reopen, unflagged connector
  read → template hold rule_of_two/no send/use not consumed, tool denial no grant use,
  mid-call flag/turn discard, legacy stub hostile deny vs unflagged allow, MCP tainted
  hold, audit canary/turn id, queued template race never deposits (with Task 4 postbox).

- [ ] **Step 1:** Write/adapt failing tests in `taint_flow.rs` + update broker_flow/
  inbound_defense_flow/template_flow/connector_flow/postbox_flow/acp_daemon expectations
  (replace reset-on-benign tests with sticky semantics + explicit clear).
- [ ] **Step 2:** Implement daemon/broker/ACP/MCP/approval wiring and outcome mappings;
  fix all callers/tests; keep prompt anchor constants unchanged (verify prompt tests).
- [ ] **Step 3:** Targeted tests green + clippy clean; existing Phase 0–3 flows verified.

## Task 4 — Postbox/drain fences, web/CLI/MCP closed codes, UI/tests

**Files:** `crates/peergent/src/postbox.rs`, `crates/peergent-store/src/quick_reply_store.rs`,
`crates/peergent-web/src/{views.rs,dto.rs,api.rs,error.rs}`, web
`src/{lib/types.ts,pages/ApprovalsPage.tsx,components/ApprovalDetail.tsx,test/*}`,
`crates/peergent-cli/src/main.rs`, `crates/peergent-mcp/src/lib.rs`, relevant tests.

**Interfaces:**
- Postbox template queue commit maps `QuickReplyBlock::{TaintedHold,RuleOfTwoHold}` to
  `Rejected(QuickReplyUnavailable(block))`; drain maps `QuickReplyDispatchStatus::{TaintedHold,
  RuleOfTwoHold}` to cancel `quick_reply_unavailable`; reserved dispatch status
  TaintedHold/RuleOfTwoHold turns into hold/fail paths without refund; tests concurrency
  queue/drain race (sensitive read/turn change/taint after reserve) never deposits;
  human-approved non-template queued draft unaffected by later taint.
- Web/CLI/MCP: raw closed trigger codes displayed consistently; JSON/DTOs no content
  changes needed except any eligibility helper recalculation (use facts incl.
  sensitive_read_in_turn/latch/turn current or keep server authoritative); add frontend
  tests for `tainted_context`/`rule_of_two` trigger rendering if fixtures; MCP status/Pending
  contracts unchanged six tools; update MCP instructions text per review.
- CLI approval cards/trigger labels use closed codes; no secrets; tests update.

- [ ] **Step 1:** Add failing postbox race/drain tests in store/postbox tests and
  trigger/UI/CLI/MCP tests.
- [ ] **Step 2:** Implement mappings/labels/instruction text; make tests pass; frontend
  typecheck/tests/build/e2e updated as needed.
- [ ] **Step 3:** Targeted Rust + web tests green; clippy clean.

## Task 5 — Transparency, metadata-leak audit, stale docs cleanup

**Files:** Create `docs/TRANSPARENCY.md`; modify `docs/THREAT_MODEL.md`,
`docs/PROTOCOL.md` (§20 + notes), `docs/ROADMAP.md`, `SECURITY.md`, `README.md`,
`docs/ADAPTERS.md`, `integrations/*/README.md`, `integrations/README.md`,
`CHANGELOG.md`; tests new/extended canary sweep (`crates/peergent-web/tests/transparency.rs`
and/or `crates/peergent/tests/transparency_flow.rs` / CLI tests), existing connector/
adapters canaries.

**Interfaces / deliverables:**
- `docs/TRANSPARENCY.md`: tables per surface (Noise/TCP, iroh + n0, Postbox, ACP
  harness/proxy, broker/reviewer provider, connector vault/worker/calendar_http, local
  CLI/web/MCP/adapters/hooks, OS/DB/audit); content vs metadata incl. web API path IDs
  behind reverse proxy, invite fragment rel_id/identity/endpoints, local status IDs,
  MCP peers/endpoints/templates/pending metadata, ACP proxy token/mountinfo, connector
  status counts; trigger-code legend; links to evidence tests; residual honest limits.
- Fix stale docs found by audit: five-tool/schema v9 current-state claims, Phase 3
  deferred statements, fuzz “four targets”/old counts, schema v11/epoch4 pins → v12/epoch5
  (historical design docs get supersession note, not rewritten), README/status/doctor
  rows consistent with Phase 4.
- Canary sweep tests: allowed human surfaces (approval DTO/card draft text, transcript
  peer text, template routes/MCP list) presence vs forbidden audit/status/doctor/MCP
  pending/audit verify/connector diagnostics/worker stderr-argv-env/error absence;
  synthetic canaries only, no real secrets.

- [ ] **Step 1:** Write failing canary sweep test(s) (or extend existing) and run to see
  current passes/fixes; implement any needed redaction/eligibility fixes.
- [ ] **Step 2:** Write TRANSPARENCY.md and update all docs/pins/links; stage new docs and
  run `python3 scripts/check_links.py` until 0 broken.
- [ ] **Step 3:** Verify docs consistency via grep for stale claims; tests green.

## Task 6 — Fuzz targets, seeded malformed loops, chaos tests

**Files:** `fuzz/Cargo.toml`, new `fuzz/fuzz_targets/{sealed_envelope,connector_frame,
calendar_response,endpoint_url}.rs` (+ postbox protocol target if feasible);
`crates/peergent-crypto/src/sealed.rs` (+ tests), `crates/peergent-connector/src/{backend.rs,
protocol.rs}` + new tests `crates/peergent-connector/tests/connector_malformed.rs`; new
store/connector chaos tests `crates/peergent-connector/tests/connector_chaos.rs`,
`crates/peergent-store/tests/m4_phase4_chaos.rs`; optionally postbox seeded tests;
`docs/security/2026-12-30-m4-chaos-evidence.md`.

**Interfaces:**
- `peergent_crypto::validate_sealed_envelope(envelope: &str, max_plaintext: usize) ->
  Result<(), CryptoError>` pure pre-KDF validation shared by `open_secret` (header
  format/version/kdf/params/salt/nonce/ciphertext bounds; no KDF); export from crypto lib.
- `peergent_connector::backend::parse_freebusy_response_body(bytes: &[u8], start_ms: u64,
  end_ms: u64) -> ConnectorResult<Vec<FreeBusySlot>>` pure strict parser/normalizer
  shared by backend after HTTP checks; export/use in tests/fuzz.
- Fuzz targets per spec §7 (4 new; Postbox only if sync public decoder exists else
  seeded tests); update `fuzz/Cargo.toml` deps (`peergent-connector`); run
  `cargo +nightly fuzz build` and each target ≥60 s; record actual stats/corpus/0
  crashes artifacts in PROTOCOL §20 / exit evidence; update stale docs count.
- Always-on seeded xorshift loops (no new crate) in crypto/connector/postbox tests:
  sealed envelope random/mutated/truncated, connector frame/Request/Response/action,
  endpoint URLs, calendar response body random/mutated/oversize, vault/catalog JSON
  corruption, postbox request/response/plaintext/frame if feasible; never panic, closed
  errors.
- Chaos/corruption tests (Unix-gated/root-skip): vault/catalog unwritable dir/truncated/
  corrupt; worker stale run-dir cleanup/restart; store unwritable/truncated SQLite/
  invalid future version; audit chain after reopen/migration; document exact coverage
  and non-claims (no ENOSPC/power-loss/migration-abort injection claim) in chaos evidence
  doc.

- [ ] **Step 1:** Add pure helpers + failing seeded/fuzz-facing tests; implement helpers
  without changing behavior; unit tests green.
- [ ] **Step 2:** Add fuzz targets + build/run 60 s each locally; capture stats.
- [ ] **Step 3:** Add chaos tests; run targeted packages; write chaos evidence doc;
  clippy/fmt clean.

## Task 7 — Red-team exit report, exit checklist, final doc sync

**Files:** Create `docs/security/2026-12-30-redteam-m4-exit.md`; update
`docs/ROADMAP.md` M4 exit checklist/current state, `README.md`, `SECURITY.md`,
`docs/PROTOCOL.md` §20 evidence, `docs/THREAT_MODEL.md`, `CHANGELOG.md`, progress ledger.

**Deliverables:**
- Redacted synthetic exit report: target commit/date, scope/limits (no external audit,
  classifier deferred, macOS fail-closed, no new tag), H1–H8 disposition + H9–H14
  (quick-reply steering/sticky taint; connector vault/worker/grant/SSRF; metadata leaks
  transparency matrix; ACP sandbox/egress/kill-restart; adapter env exposure; supply
  chain advisory closure RUSTSEC-2026-0459), commands/tests/fuzz evidence with actual
  results, honest remaining M4 gate items (external audit, ML classifier deferred).
- ROADMAP M4 item 3/6/7 and exit checklist updated with exactly what is met/remaining;
  do not mark M4 gate complete or tag. Update CHANGELOG `[Unreleased] — M4 Phase 4`.
- Progress ledger append evidence/review IDs/decisions.

- [ ] **Step 1:** Draft report from actual verification outputs (fill after Task 8 gates
  partly; update counts/results then).
- [ ] **Step 2:** Update ROADMAP/README/SECURITY/PROTOCOL/THREAT_MODEL/CHANGELOG; stage
  docs, check_links green, grep stale claims.
- [ ] **Step 3:** Ensure progress ledger updated; no unsupported claims.

## Task 8 — Final verification, adversarial code review + delta, commit/push CI

**Gates:**
- `cargo fmt --all -- --check`; clippy local + `+1.101.0` `-D warnings`.
- `cargo test --workspace --no-fail-fast` debug (expect 0 failed; record binaries/counts).
- `cargo test --release --workspace --no-fail-fast` (record counts/warnings; may use
  nohup detached due >15m build).
- Web: frozen `bun install --frozen-lockfile`, typecheck, vitest, build, Playwright e2e;
  asset fallback isolated target + `PEERGENT_REQUIRE_REAL=1 assets_real`.
- `bash scripts/adapter-smoke.sh`; `python3 scripts/check_links.py`; `cargo deny check`;
  `cargo tree --workspace --edges normal` no test-support; `cargo tree -i rusqlite` +
  SQLite version proof; fuzz results; Windows cross-check if env allows (document if
  mingw missing); diff/secret/whitespace/unsafe scans; worktree clean after commit.
- Adversarial code review (security + integration/UX subagents) on full diff; fix all
  Critical/Important + reasonable minors with tests; delta reviews PASS.
- Commit `feat(m4): ...` on `m4-security-hardening` (no tag), push PR #1, watch CI run
  green (`test (ubuntu-24.04)` incl. supply-chain job + `web-e2e`), update ledger,
  final Indonesian report with evidence/pros-cons/residuals.

- [ ] **Step 1:** Run clippy/fmt/targeted tests after final edits; fix warnings/errors.
- [ ] **Step 2:** Run debug + release workspace tests (stable web dist built before);
  record outputs.
- [ ] **Step 3:** Run web/e2e/assets/adapter smoke/check_links/cargo deny/fuzz evidence/
  trees/secret scans; record outputs.
- [ ] **Step 4:** Launch adversarial code review (2 subagents) + fold fixes; delta reviews.
- [ ] **Step 5:** Stage all, commit no tag, push branch, CI green; update ledger; final
  report in Indonesian (honest residuals/minors).

## Self-review notes (coverage/consistency)

- Spec §4.1–4.4 covered by Tasks 1–4; §5 by Task 2; §6 by Task 5; §7 by Task 0/6; §8 by
  Task 7; §9–§10 gates in Task 8; §11 all review findings mapped to tasks above.
- Type/name consistency: `latest_inbound_state`, `turn_is_current_conn`,
  `sensitive_read_in_turn(_conn)`, `turn_message_id`, `TurnChanged`, `TaintedContext`,
  `RuleOfTwo`, `HeldFlagged/HeldTainted/HeldRuleOfTwo`,
  `FlaggedHold/TaintedHold/RuleOfTwoHold` used consistently across Tasks 1–4.
- Uncovered failure modes from Review Focus each have task-owned tests (taint_flow,
  m4_phase4_store, postbox race, transparency canary, chaos/fuzz).
