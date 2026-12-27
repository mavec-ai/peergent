# Peergent M2 Task 2 — Broker wiring Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Wire the existing broker agent into the daemon so inbound peer messages (optional auto-draft) and `peergent ask` produce drafts through the mediated pipeline, with calendar free/busy access gated per relationship by explicit capability consent.

**Architecture:** New `crates/peergent/src/broker.rs` owns `BrokerOptions`, `StubFreeBusyProvider`, `ConsentAwareFreeBusy`, `Daemon::ask`/`broker_draft`/`auto_draft_inbound`. `DaemonInner` holds optional broker runtime; `accept_inbound` invokes auto-draft after ack only for newly stored messages. `Daemon::set_preset` + CLI `peers set-preset` manage trust-preset consent. `peergent-llm` broker is hardened to text-only proposals and gains `LlmError::ToolDenied`.

**Tech Stack:** Rust 1.96 (edition 2024), tokio, serde, existing `peergent-llm` ChatModel/FreeBusyProvider traits, existing `OpenAiCompatClient`, existing `submit_draft` pipeline.

**Spec:** `docs/superpowers/specs/2026-12-27-peergent-m2-broker-design.md`

## Global Constraints

- License Apache-2.0; `#![forbid(unsafe_code)]`; workspace clippy lints; every commit must pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (debug and release).
- No protocol/wire changes, no store schema change, no new MCP tools. Existing M1/M2 Task 1 tests stay green.
- Broker output always goes through `Daemon::submit_draft` (precheck → reviewer → allow/hold/deny); no direct send path.
- Free/busy tool access requires relationship `Active` + `Capability::CalendarFreebusyRead` checked on every query; denied/used queries audited without slot contents.
- Auto-draft off by default; skipped for duplicate inbound, when a pending approval exists for that relationship, when a run for that relationship is in flight, when the last outbound message was an automatic broker reply (`auto_reply_chain`), when outbound rate guard trips (10 min / 5 messages via `check_rate`), or when automatic attempts reach 5 per 10 min (counted from audits).
- Audit events: `broker_tool_used`, `broker_tool_denied`, `broker_drafted`, `broker_no_reply`, `broker_failed`, `broker_suppressed`, `relationship_preset_changed`.
- Env vars: `PEERGENT_BROKER_BASE_URL`, `PEERGENT_BROKER_MODEL`, `PEERGENT_BROKER_API_KEY`, `PEERGENT_AUTO_DRAFT`; broker falls back to reviewer model config when broker base URL is unset.

## Review Focus

- Tool consent races: revocation or preset downgrade between broker start and tool query / submit must block data access and draft creation; test delayed broker model + revoke and delayed reviewer + revoke.
- Prompt injection in auto-draft: untrusted peer text must never grant capabilities or bypass reviewer/hold; broker proposals are text-only and go through `submit_draft`; test restricted preset denies free/busy and pending holds.
- Auto-draft amplification: duplicates, pending approvals, and rate guard prevent unbounded LLM calls/drafts; test duplicate skip, pending suppression, and rate helper.
- Hidden model output parts: non-text parts (fabricated files) from broker are rejected by BrokerAgent; test.
- CLI config errors: `PEERGENT_AUTO_DRAFT` without a model, `PEERGENT_BROKER_BASE_URL` without model, broker calls with no model configured must fail clearly; env cleanup in CLI tests.

---

### Task 1: Broker agent hardening (`peergent-llm`)

**Files:**
- Modify: `crates/peergent-llm/src/error.rs`, `crates/peergent-llm/src/broker.rs`
- Test: `crates/peergent-llm/tests/llm_contract.rs`

**Interfaces:**
- Produces: `LlmError::ToolDenied(String)` (`#[error("tool denied: {0}")]`); `BrokerAgent::run` rejects `propose_reply` containing any non-text part with `LlmError::InvalidAction`.
- Consumes: existing `BrokerAgent`, `Part::is_text`, `FreeBusyProvider`.

- [x] **Step 1:** Add failing tests: broker scripted with `propose_reply` containing `{"type":"file",...}` returns `InvalidAction`; `LlmError::ToolDenied("x".into()).to_string()` contains "tool denied".
- [x] **Step 2:** Run `cargo test -p peergent-llm broker` -> RED.
- [x] **Step 3:** Add `ToolDenied` variant; in `propose_reply` after parsing parts require `!parts.is_empty()` and `parts.iter().all(Part::is_text)` else `InvalidAction("propose_reply may only contain text parts")`.
- [x] **Step 4:** `cargo test -p peergent-llm`; expect all pass.
- [x] **Step 5:** Commit `feat(llm): harden broker output to text-only and add ToolDenied error`.

**As built:** `ReviewInput` also gained `origin: &'a str` and the reviewer user prompt gained `"draft_origin"` (plus a system-prompt note for non-human origins), so broker drafts show the reviewer the untrusted peer message and that a model proposed them. Reviewer contract tests updated; all committed together with the broker-wiring commit (no intermediate per-task commits).

---

### Task 2: Daemon trust-preset consent (`set_preset`) + CLI `peers set-preset`

**Files:**
- Modify: `crates/peergent/src/daemon.rs`, `crates/peergent-cli/src/main.rs`, `crates/peergent-cli/tests/cli.rs`
- Test: `crates/peergent/tests/broker_flow.rs` (initial `set_preset` tests) or `m1_flow.rs`.

**Interfaces:**
- Produces: `Daemon::set_preset(&self, peer_agent_id: &str, preset: TrustPreset, now: u64) -> Result<StoredRelationship, DaemonError>`; CLI `PeersCommands::SetPreset { peer: String, preset: String }` with `--preset` parsed via `TrustPreset::from_str`, TTY `confirm_human`, prints peer JSON.
- Consumes: existing store `get_relationship_by_agent`/`upsert_relationship`, `TrustPreset`.

- [x] **Step 1:** Write failing daemon test in `crates/peergent/tests/broker_flow.rs`: pair A/B (TCP); assert B peer preset restricted; `b.set_preset(a.agent_id(), TrustPreset::Collaborator, t).unwrap()` returns preset collaborator, revision incremented, audit contains `relationship_preset_changed`; repeat same preset -> no extra audit/revision; revoke then `set_preset` returns `RelationshipNotActive`.
- [x] **Step 2:** Run test -> RED (`set_preset` missing).
- [x] **Step 3:** Implement `set_preset` in daemon.rs; add CLI command + TTY gate; add `peers set-preset --peer prg_x --preset collaborator` to CLI non-TTY rejection list; parse invalid preset error path.
- [x] **Step 4:** Run daemon test + CLI tests.
- [x] **Step 5:** Commit `feat(daemon,cli): trust preset consent command with audit`.

**As built:** preset updates moved into `Store::set_relationship_preset` (one immediate SQLite transaction returning `PresetUpdateOutcome`) to close a cross-process revoke TOCTOU; CLI `peers set-preset` parses the preset *before* `confirm_human` and lists granted capabilities in the prompt; non-TTY invalid-preset error is tested separately from the TTY-gate list.

---

### Task 3: Broker runtime module, free/busy consent, ask + auto-draft wiring

**Files:**
- Create: `crates/peergent/src/broker.rs`
- Modify: `crates/peergent/src/daemon.rs`, `crates/peergent/src/lib.rs`, `crates/peergent/src/error.rs`, `crates/peergent/src/util.rs` (if helpers)
- Test: `crates/peergent/tests/broker_flow.rs`

**Interfaces:**
- Produces:
  - `pub struct BrokerOptions { pub model: Arc<dyn ChatModel>, pub freebusy: Arc<dyn FreeBusyProvider>, pub auto_draft: bool, pub max_steps: usize }` with `new(model)`, `with_freebusy`, `with_auto_draft`, `with_max_steps`; `Clone`.
  - `pub struct StubFreeBusyProvider` implementing `FreeBusyProvider`.
  - `pub enum BrokerDraftOutcome { NoReply, Sent { message_id }, Held { approval_id, reason }, Denied { reason } }`; `pub struct BrokerDraft { pub outcome: BrokerDraftOutcome, pub steps: usize }`.
  - `DaemonOptions { reviewer, transport, broker: Option<BrokerOptions> }` + `with_broker`; `Daemon::broker_mode() -> &'static str` (`off|manual|auto`).
  - `Daemon::{ask(&self, peer_agent_id: &str, task: &str) -> Result<BrokerDraft, DaemonError>, set_preset...}`; private `broker_draft`, `auto_draft_inbound`, `ConsentAwareFreeBusy`.
  - Constants: `MAX_BROKER_PEER_MESSAGE_CHARS = 16_000`, `MAX_BROKER_TASK_CHARS = 4_000`, `MAX_FREEBUSY_SPAN_MS = 31 * 24 * 3600 * 1000`, `MAX_FREEBUSY_SLOTS = 256`, `AUTO_DRAFT_WINDOW_MS = 600_000`, `AUTO_DRAFT_MAX_PER_WINDOW = 5`; `AUTO_DRAFT_TASK` const.
  - `DaemonError::Broker(String)` (`#[error("broker error: {0}")]`).
- Consumes: `peergent_llm::{BrokerAgent, BrokerInput, BrokerOutput, FreeBusyProvider, FreeBusySlot, ChatModel, LlmError}`, `peergent_core::{Capability, Part, check_rate}`, Task 1/2.

**As built deviations (review-driven):**
- `AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW = 5` added; suppression helper signature is `(messages, audits, pending_for_relationship, rel_id, now)` and checks pending approval, auto-reply chain, outbound rate, and automatic attempt budget; `DaemonInner.auto_draft_inflight` adds an in-flight guard (`"in_flight"`).
- `accept_inbound` spawns a detached task for `auto_draft_inbound` after `drop(conn)` (never blocks the accept loop or fails the ack).
- `submit_draft_with_context(peer, parts, user_request, peer_message, origin, expected_relationship_id, now)` (pub(crate)) added; public `submit_draft` delegates with `""`/`"human"`/`None`; broker pins the relationship id; reviewer-error holds re-read the relationship before holding.
- `submit_draft_with_context` also accepts the reviewer-error path fix (revocation during a failing reviewer call → `RelationshipNotActive`, no pending approval) with a dedicated test.
- Auto-draft tests poll (detached task) and accept on the sender listener concurrently with auto-send; `crates/peergent/src/pairing.rs` test `DaemonOptions` literals gained `broker: None`.
- `pub(crate)` unit tests live in `crates/peergent/src/broker.rs` (stub slots, suppression helper incl. per-relationship attempts + future-timestamp clamping, prompt rendering, builder defaults, duplicate-inbound over a real Noise connection); integration tests in `crates/peergent/tests/broker_flow.rs` (17 tests incl. preset downgrade mid-run, auto-reply chain two-daemon test, failing-reviewer revocation, `Sending`-approval suppression, per-relationship attempt budget with two peers, gate-deterministic revoke + re-pair during broker and during reviewer runs). Store adds `list_audit_by_events` (SQL-filtered broker audit lookup) and `PresetUpdateOutcome`.
- Implementation review (`ses_d490e4569ffeiP63YlqfScVzie`) Important fixes: attempt budget scoped by `rel_id`; `auto_draft_inbound` re-samples `now_ms()` (after acquiring the in-flight guard) and clamps future timestamps; `broker_draft`/`broker_draft_inner` take `expected_relationship_id` so auto-draft (`stored.relationship.id`) and `ask` (resolved peer id) are pinned from entry. Minors: `Pending | Sending` approval suppression, retry-based budget test, stronger prompt assertion, `list_audit_by_events`, docs wording, deterministic gate in the revoke+re-pair test so the pinned-id mismatch branch is always exercised; added a second gated revoke+re-pair-during-review test. Focused re-review (`ses_d48fc4961ffeUolzh9I9EVjaqc`): fixes sound, no Critical/Important; the remaining Minor (clock sampling order) fixed.

- [x] **Step 1:** Write failing unit + integration tests for: stub freebusy slots; consent provider denies restricted preset (`ToolDenied`, audit `broker_tool_denied`), allows collaborator after `set_preset` (audit `broker_tool_used`), rejects >31-day window; auto-draft strict flow (restricted denies → audit `broker_failed`, no pending; collaborator → model tool+propose → `submit_draft` → pending held; approve delivers to peer); `ask` uses latest inbound text and explicit task, returns Held; suppression pure helper for pending/rate; duplicate inbound skip; revocation during broker model call and during reviewer call leave no pending/delivery and audit failure; oversized task rejected; broker missing → `DaemonError::Broker` message.
- [x] **Step 2:** Run `cargo test -p peergent --test broker_flow` -> RED.
- [x] **Step 3:** Implement `broker.rs`, wire `DaemonInner`/options/init/open/error/lib exports, hook `accept_inbound` after ack (`drop(conn)`) when `inserted && auto_draft`; ensure auto-draft errors audited and swallowed; `ConsentAwareFreeBusy` re-reads store; `broker_draft` uses `spawn_blocking`; `submit_draft` handles precheck/reviewer/hold/send; `ask` renders latest inbound message via text/file metadata helper; text-only broker output guaranteed by Task 1 + submit precheck.
- [x] **Step 4:** Run `cargo test -p peergent`; all broker tests + existing M1/M2 tests pass.
- [x] **Step 5:** Commit `feat(daemon): wire broker agent with consent-aware free/busy, ask and auto-draft`.

---

### Task 4: HTTP-stub end-to-end broker + reviewer flow

**Files:**
- Test: `crates/peergent/tests/broker_flow.rs` (add local OpenAI-compatible HTTP stub using std TcpListener + `OpenAiCompatClient`)
- Maybe Modify: `crates/peergent/Cargo.toml` dev-deps (ureq already normal? `peergent-llm` provides OpenAiCompatClient, no new dep needed).

**Interfaces:**
- Consumes: `peergent_llm::OpenAiCompatClient`, `DaemonOptions { reviewer: Some(client), broker: Some(BrokerOptions::new(client).with_auto_draft(true)) }`, `OpenAiCompatClient` requires loopback HTTP allowed.

- [x] **Step 1:** Add test: local HTTP stub queue serves broker tool call → broker propose reply → reviewer allow citing rule id; daemon B with real OpenAiCompatClient broker+reviewer, auto_draft true; pair A/B; B `set_preset(collaborator)`; B allow rule `chat.send`/`message`; A sends draft held → A resolve + B accept_inbound + A accept_inbound concurrently; assert B's broker queried free/busy (stub body 2 contains slot JSON), reviewer allowed, reply auto-delivered to A, A messages contain broker reply, audits contain `broker_tool_used` and `draft_sent` with trigger reviewer_allow.
- [x] **Step 2:** Run test -> iterate until green (stub must handle sequential requests and correct content-length).
- [x] **Step 3:** Commit `test(daemon): broker + reviewer end-to-end over OpenAI-compatible HTTP stub`.

**As built:** local `HttpStub` (nonblocking `TcpListener` + scripted response queue + recorded request bodies, joined on drop) started once with three scripted responses (tool call, proposal, allow citing the created rule); assertions cover broker prompt (task + peer text), second broker step (slots), reviewer body (`draft_origin: broker_auto`, peer text, draft, rule id), auto-delivered reply to Alice, and audit correlation (`draft_sent` trigger `reviewer_allow`, `message_id`).

---

### Task 5: CLI `peergent ask`, broker env config, status, tests

**Files:**
- Modify: `crates/peergent-cli/src/main.rs`, `crates/peergent-cli/tests/cli.rs`, `crates/peergent-mcp/src/lib.rs` (broker_mode in status optionally)
- Test: `crates/peergent-cli/tests/cli.rs`

**Interfaces:**
- Produces: `Commands::Ask { #[arg(long)] peer: String, #[arg(long)] request: String }`; `build_broker_model(&reviewer)` env parsing (`PEERGENT_BROKER_BASE_URL/MODEL/API_KEY`, fallback reviewer model; `PEERGENT_AUTO_DRAFT` parse; errors if auto-draft without model); `open_daemon` builds `DaemonOptions { reviewer, transport, broker }`; status_json includes `"broker_mode"`; CLI/MCP status broker_mode.
- Consumes: Task 3 `BrokerOptions`, `Daemon::ask`, `Daemon::broker_mode`.

- [x] **Step 1:** Update CLI test helper `run` to env_remove `PEERGENT_BROKER_*` / `PEERGENT_AUTO_DRAFT`; add tests: `status` JSON contains `broker_mode == "off"` by default; `ask --peer prg_missing --request hi` with no broker env fails with broker-not-configured-style error or clear error; `PEERGENT_AUTO_DRAFT=1` without model fails clearly; `PEERGENT_BROKER_BASE_URL` set without `PEERGENT_BROKER_MODEL` fails clearly; `peers set-preset` non-TTY rejected (already in sensitive list).
- [x] **Step 2:** Run `cargo test -p peergent-cli` -> RED.
- [x] **Step 3:** Implement env parsing/refactor `build_model`, Ask branch (prints JSON with status/steps), peers set-preset branch, status broker_mode; update `run` helper env cleanup.
- [x] **Step 4:** Run CLI + MCP tests; verify no env leakage.
- [x] **Step 5:** Commit `feat(cli,mcp): peergent ask, broker env config, trust preset command, broker status`.

**As built:** shared `build_openai_model` helper keeps legacy reviewer behavior but rejects orphan broker model/API key without base URL; `PEERGENT_AUTO_DRAFT` is trimmed/lowercased with invalid-value errors; `status`/`doctor` and MCP `peergent_status` include `broker_mode`; test helper `configured_command` clears all reviewer/broker/auto-draft env vars (also used by the MCP stdio test); tests pin `ask` unconfigured error, auto-draft-without-model, invalid boolean, missing model, orphan vars, reviewer fallback manual/auto, broker-only manual, and invalid preset before TTY.

---

### Task 6: Docs, verification, independent review

**Files:**
- Modify: `docs/PROTOCOL.md`, `docs/THREAT_MODEL.md`, `docs/ROADMAP.md`, `README.md`, `CHANGELOG.md`, `docs/ADAPTERS.md`, `docs/superpowers/specs/2026-12-27-peergent-design.md`, `docs/superpowers/specs/2026-12-27-peergent-m2-broker-design.md` (as-built notes), plan file, ledger `.superpowers/.../progress.md`.

- [x] **Step 1:** Sync docs: PROTOCOL broker/ask/auto-draft/preset/audit events/capabilities; THREAT_MODEL prompt-injection-broker, calendar consent, auto-draft abuse, model privacy; README quickstart/env/CLI table/status/tests; ROADMAP M2 Task 2 delivered + task 3 next; CHANGELOG Unreleased; ADAPTERS; main spec pointers; final test count.
- [x] **Step 2:** Full verification: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (debug + release), release build; manual CLI E2E if applicable (`ask` with local stub? at least help/status/error).
- [x] **Step 3:** Independent subagent code review of diff; fix Critical/Important (and reasonable Minor) with tests; re-verify.
- [x] **Step 4:** Commit docs/fixes, push main, wait CI green, update ledger, report.

**As built:** docs synced (PROTOCOL, THREAT_MODEL, ROADMAP, README, CHANGELOG, ADAPTERS, binding design spec, M2 broker spec as-built, this plan). Final verification: 128 workspace tests debug + release, `fmt --check`, `clippy --workspace --all-targets -- -D warnings`, `cargo build --release`, CLI E2E (`ask`/status/error paths), independent implementation review with fixes.

---

## Self-review checklist

- Spec coverage: broker runtime/options + stub (Tasks 3), consent provider + capability check (3), broker hardening (1), auto-draft + suppression (3), ask + latest context (3), set_preset CLI/daemon (2), HTTP stub e2e (4), CLI env/command/status (5), docs/verification/review (6). No MCP tool additions; no schema/wire changes.
- Types consistent: `BrokerOptions::new/with_freebusy/with_auto_draft/with_max_steps`; `BrokerDraftOutcome`; `Daemon::ask`; `Daemon::set_preset`; `DaemonError::Broker`; `LlmError::ToolDenied`; env names.
- Review Focus tests assigned: consent/revocation races (Task 3), prompt injection/restricted preset (Task 3/4), auto-draft suppression helpers (Task 3), non-text parts (Task 1), CLI config errors (Task 5).
