# Peergent M2 Task 4 — Direct mode Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement
> this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Add an explicit, per-relationship, human-opt-in Direct mode for teammates that
bypasses only reviewer + human hold/approval while preserving precheck, signing, E2EE,
audit, revocation/pinning and auditability; expose mode in CLI/MCP; suppress automatic
background broker sends in Direct.

**Architecture:** Core `RelationshipMode` on `Relationship`; SQLite schema v4
(`relationships.mode`) with transactional `Store::set_relationship_mode`; daemon
`Daemon::set_mode` + a Direct branch inside `submit_draft_with_context` (single policy
point for CLI/MCP/broker/ACP); auto-draft suppressed in `accept_inbound`,
`auto_draft_inbound`, and the `broker_auto` submit guard; human-only CLI
`peers set-mode` with TTY confirmation; MCP status/list expose mode fields with no new
tools; docs/threat model updated.

**Tech Stack:** Rust 1.96 (edition 2024), rusqlite, serde, tokio, clap; existing
`peergent-core`/`peergent-store`/`peergent`/`peergent-cli`/`peergent-mcp` crates.

**Spec:** `docs/superpowers/specs/2026-12-27-peergent-m2-direct-design.md`

## Global Constraints

- Apache-2.0; `#![forbid(unsafe_code)]`; workspace clippy lints; every commit passes
  `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, and
  `cargo test --workspace` (debug and release).
- No wire/envelope protocol change (protocol version stays 2); no new MCP tools; store
  schema version bumps to 4 with v1/v2/v3 migrations to `mode = 'mediated'`.
- Direct mode is opt-in per relationship, human-only to change, resets to mediated on
  re-pair, and never bypasses precheck, signing, audit, active/revocation checks,
  one-live-link/generation pinning, or part/size limits.
- Automatic `broker_auto` drafts are never sent directly; auto-draft is suppressed in
  Direct mode with audit `broker_suppressed` reason `direct_mode` (with defense in depth
  at task start and in the submit guard for mode-flip races).
- Manual broker/ACP `ask` in Direct sends directly after precheck, audited with
  `draft_sent` `trigger: "direct"`, `mode: "direct"`, `origin: "broker_ask" | "acp_ask"`.
- Existing mediated behavior, approvals, rules, ACP/broker audits, and tests stay green.
- Audit events: `relationship_mode_changed`, `draft_sent` (trigger direct / reviewer_allow
  / approval), `draft_blocked` (adds `mode`), `draft_delivery_failed` (direct adds
  `origin`/`mode`), `broker_suppressed` (`reason: "direct_mode"`).
- Update docs + CHANGELOG `[Unreleased] — M2 Task 4: Direct mode`; update test counts.

## Review Focus (for independent reviewer)

- Authority boundary: can MCP/agent flip mode, send direct without mode, bypass precheck,
  or exploit auto-draft in Direct (including race: mode flips while broker model runs)?
- Store migration atomicity/idempotence v1/v2/v3→v4 and mode default; no corrupt row
  interpretation; mode setter transaction semantics (revoke/non-active/unchanged).
- Direct branch semantics: active/pin check, chat.send capability (space_only), audit
  fields, no reviewer/rule/pending creation, revocation/re-pair reset, pending approvals
  inert across switch, direct→mediated behavior.
- CLI TTY gate (host agents cannot run `peers set-mode`), parse-before-gate, warning copy.
- MCP surface unchanged tools; status/list fields accurate; host agent cannot approve/
  mutate mode; tests not weakened.
- Docs/threat model accuracy and no overclaim (Direct lower tier residuals documented).

---

### Task 1: Core `RelationshipMode` and `Relationship.mode`

**Files:**
- Modify: `crates/peergent-core/src/relationship.rs`, `crates/peergent-core/src/error.rs`,
  `crates/peergent-core/src/lib.rs`
- Test: `crates/peergent-core/tests/core_contract.rs`

**Interfaces:** `RelationshipMode::{Mediated, Direct}` (Default Mediated; serde
snake_case; as_str/Display/FromStr -> `CoreError::InvalidMode`); `Relationship.mode`
initialized to Mediated by `Relationship::new`; re-export from `peergent-core` and
`peergent`.

- [x] Step 1: Add failing core tests: default `Relationship::new(...).mode == Mediated`,
  serde/json roundtrip for `direct`, `as_str`/`Display`/FromStr roundtrip, invalid mode
  returns `CoreError::InvalidMode`.
- [x] Step 2: Run `cargo test -p peergent-core` -> RED.
- [x] Step 3: Implement `RelationshipMode` + `CoreError::InvalidMode` + field/export.
- [x] Step 4: Run `cargo test -p peergent-core`; fix relationship literals elsewhere when
  compiling workspace later.

### Task 2: Store schema v4, migrations, `set_relationship_mode`

**Files:**
- Modify: `crates/peergent-store/src/lib.rs`
- Test: `crates/peergent-store/tests/store_contract.rs`

**Interfaces:** `SCHEMA_VERSION = 4`; schema + `migrate_v3_to_v4` (`ALTER TABLE
relationships ADD COLUMN mode TEXT NOT NULL DEFAULT 'mediated'`); update insert/select
columns/row mapping for mode; `ModeUpdateOutcome` + `Store::set_relationship_mode(
peer_agent_id, mode, now_ms)`.

- [x] Step 1: Add failing store tests: fresh relationship roundtrips mode; set mode
  changes mode/bumps revision/updated_at; same mode unchanged; revoked/expired inactive;
  unknown peer not found; v1/v2 migrations default mode mediated; new v3→v4 migration test
  (v3 schema with active + revoked rows → both mediated, fields preserved, reopen
  idempotent).
- [x] Step 2: Run `cargo test -p peergent-store` -> RED.
- [x] Step 3: Implement schema v4, chained migrations, row mapping/upsert, mode setter
  (immediate transaction matching preset semantics), outcome enum.
- [x] Step 4: Run `cargo test -p peergent-store`; all green.

### Task 3: Daemon `set_mode`, Direct submission path, auto-draft suppression

**Files:**
- Modify: `crates/peergent/src/daemon.rs`, `crates/peergent/src/broker.rs`,
  `crates/peergent/src/lib.rs`
- Test: `crates/peergent/tests/direct_flow.rs` (new), existing suites

**Interfaces:** `Daemon::set_mode(peer_agent_id, RelationshipMode, now)` ->
`Result<StoredRelationship, DaemonError>`; `submit_draft_with_context` Direct branch
(precheck always; `broker_auto` guard; `has_capability(ChatSend)` guard; direct
sign/deliver/store/audit); `accept_inbound`/`auto_draft_inbound` Direct suppression.

- [x] Step 1: Write failing tests in `direct_flow.rs` (helpers copied/adapted from
  broker_flow): default mediated; `set_mode` audit/idempotence/revoked/not-found; direct
  send strict-mode e2e without reviewer (audit trigger direct, no pending, B stores
  message); switch back mediated holds; direct precheck secret blocked with audit mode
  direct and no delivery; direct revoke fails closed; re-pair resets mode to mediated;
  pending approval inert across mode switch and still human-resolvable; auto-draft in
  Direct suppressed (`broker_suppressed` direct_mode, broker model not called, no reply);
  auto-draft mode-flip race (gated broker model, switch to Direct while in flight →
  `broker_auto` blocked, no send); manual broker `ask` in Direct sends directly.
- [x] Step 2: Run `cargo test -p peergent --test direct_flow` -> RED (compile fails until
  core/store/daemon APIs exist).
- [x] Step 3: Implement `set_mode`; update `submit_draft_with_context`; add capability guard
  and auto-draft suppression at all three layers; adjust `accept_inbound`.
- [x] Step 4: Run direct_flow + existing `cargo test -p peergent` (m1_flow, broker_flow,
  iroh_flow, unit tests); fix regressions.
- [x] Step 5: Add space_only/chat.send Direct guard test (unit in daemon or integration if
  constructible).

### Task 4: CLI `peers set-mode`, status fields, tests

**Files:**
- Modify: `crates/peergent-cli/src/main.rs`
- Test: `crates/peergent-cli/tests/cli.rs`

**Interfaces:** `PeersCommands::SetMode { peer, mode }`; parse mode before TTY gate; strong
`confirm_human` warning; `peer_json` adds `mode` + `lower_security_tier`; `status_json`
adds `direct_peers`; doctor inherits.

- [x] Step 1: Add failing CLI tests: `peers set-mode --peer prg_x --mode bogus` fails
  with `invalid mode 'bogus'` before TTY gate; `peers set-mode --peer prg_x --mode direct`
  non-TTY fails with `interactive terminal` (add to sensitive list); status/doctor
  `direct_peers == 0`.
- [x] Step 2: Run `cargo test -p peergent-cli` -> RED.
- [x] Step 3: Implement command, JSON fields, help/comment updates; update setup text if
  needed.
- [x] Step 4: Run `cargo test -p peergent-cli`; all green.

### Task 5: MCP mode exposure and direct send behavior

**Files:**
- Modify: `crates/peergent-mcp/src/lib.rs`
- Test: `crates/peergent-mcp/tests/mcp_contract.rs`

**Interfaces:** `peergent_status` adds `direct_peers`; `peergent_list_peers` adds
`mode` + `lower_security_tier`; initialize instructions + `peergent_send_draft` description
explain Direct lower tier; no new tools.

- [x] Step 1: Add failing MCP tests: status `direct_peers` 0 then 1 after `set_mode`;
  list_peers mode/lower_security_tier; forbidden `peergent_set_mode` etc.; tools list
  unchanged (6 tools); MCP `send_draft` to Direct peer delivers directly end-to-end
  (listener task, status sent, B message stored, no pending) while mediated default still
  holds (existing test).
- [x] Step 2: Run `cargo test -p peergent-mcp` -> RED.
- [x] Step 3: Implement fields/instructions/description; no tool schema changes.
- [x] Step 4: Run `cargo test -p peergent-mcp`; all green.

### Task 6: ACP manual ask in Direct mode test

**Files:**
- Test: `crates/peergent-acp-mock/tests/acp_daemon.rs` (add test using existing mock
  harness helpers)

**Interfaces:** Consumes `Daemon::set_mode` + `ask_acp`; verifies direct send with
`origin: "acp_ask"` audit and no pending; existing mediated ACP tests unchanged.

- [x] Step 1: Add test: pair A/B, B set_mode(A, Direct), mock ACP reply scripted, spawn
  A inbound accept, `b.ask_acp(a, "reply")` -> Sent, A stores reply, audit `draft_sent`
  trigger direct/origin acp_ask; no approval.
- [x] Step 2: Run `cargo test -p peergent-acp-mock`; all green.

### Task 7: Docs, changelog, roadmap, full verification, independent review

**Files:**
- Modify: `docs/PROTOCOL.md`, `docs/THREAT_MODEL.md`, `README.md`, `docs/ROADMAP.md`,
  `docs/superpowers/specs/2026-12-27-peergent-design.md`, `CHANGELOG.md`, affected specs
  (`...m2-direct-design.md` As-built), test-count references.
- [x] Step 1: Sync docs: protocol store schema v4 + Direct mode policy/audit; threat
  model Direct lower-tier delta/residuals; README feature/CLI table/status/tests; ROADMAP
  mark M2 Task 4 DELIVERED + evidence + current state next Task 5; main design spec modes
  row/store schema/roadmap; CHANGELOG `[Unreleased] — M2 Task 4: Direct mode` section.
- [x] Step 2: Update test count across README/ROADMAP/CHANGELOG/spec references.
- [x] Step 3: Verification battery: `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`
  debug + release, `cargo build --workspace --release`, CLI/MCP smoke (init/status/peers
  set-mode invalid/TTY; MCP initialize/tools/status), link checker, old-token grep,
  `git diff --check`.
- [x] Step 4: Dispatch independent implementation/security review subagent over the full
  diff/spec; fix Critical/Important/Minor findings with tests; focused re-review; re-run
  battery.
- [x] Step 5: Commit Task 4, push to `main`, watch CI green (ubuntu-latest), update
  ledger; no tag per policy (milestone gate) — next task M2 Task 5.

## As-built notes (post-review)

- All tasks completed; 195 workspace tests debug + release, fmt/clippy clean, release
  build and CLI/MCP smoke clean.
- Deviations/additions from the initial plan: typed `pub(crate) enum DraftOrigin`
  (replaces `&str` origin; exhaustive `BrokerAuto` guard); `send_direct_draft` re-reads
  the relationship (active/same id/direct/`chat.send`) immediately before signing and
  delivery; `direct_peers` counts only live (non-revoked, non-expired) Direct
  relationships; CLI `mode_change_prompt` helper with unit test; extra tests for Direct
  delivery failure, CLI mode JSON/live `direct_peers`, MCP six-tool cap/revoked
  `direct_peers` 0, store expired/corrupt mode; docs corrected per review (links not
  blocked in Direct; no draft hash/outbound rate cap in Direct; exact audit event names;
  Mediated-qualified rustdoc/spec wording).
- Independent review: no Critical/Important code/security defects; Important/Minor doc
  and coverage findings fixed (see `2026-12-27-peergent-m2-direct-design.md` §7).
