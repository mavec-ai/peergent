# Peergent M2 Task 3 — ACP runtime adapter Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run an isolated external ACP harness (OpenCode, Claude Code, Codex, Gemini, or a custom command) as an optional draft runtime for explicit `peergent ask --runtime acp`, producing text-only drafts through the existing mediated pipeline while keeping the built-in broker as the safe default.

**Architecture:** New library crate `crates/peergent-acp` (config/presets, prompt builder, process isolation + ACP v1 client via `agent-client-protocol` 5.10 `ByteStreams`, deny-all permission policy, timeout/process-group shutdown, typed errors). New internal test package `crates/peergent-acp-mock` (`publish = false`) with a configurable mock ACP v1 agent binary and integration tests for both the runtime and the `peergent` daemon. Daemon adds `DaemonOptions.acp`, `Daemon::ask_acp`, `Daemon::acp_agent`, audit events and origin `acp_ask`. CLI adds `ask --runtime`, ACP env parsing, `acp_mode` in status/doctor; MCP `peergent_status` adds `acp_mode` (no new tools).

**Tech Stack:** Rust 1.96 (edition 2024), tokio (adds `process`), tokio-util `compat`, `agent-client-protocol` 5.10.0 (ACP v1, no optional SDK features), `shell-words`, `rustix` (unix process-group kill), `thiserror`, `uuid`, `serde_json`; existing daemon pipeline/store/CLI.

**Spec:** `docs/superpowers/specs/2026-12-27-peergent-m2-acp-design.md`

## Global Constraints

- License Apache-2.0; `#![forbid(unsafe_code)]`; workspace clippy lints; every commit passes `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (debug and release).
- No wire-format changes, no store schema change, no new MCP tools. Existing tests stay green.
- Child env: drop all `PEERGENT_*` vars, keep the rest, override `TMPDIR`/`TMP`/`TEMP` to `<workspace>/tmp` and `PWD` to `<workspace>`; run in ephemeral `peergent-acp-<uuid>` temp workspace with own process group.
- Client capabilities are defaults (no fs/terminal/auth/elicitation/plan/subagent/notice); EVERY permission request is denied; unhandled client requests get method-not-found; `mcpServers: []`; protocol v1 only.
- ACP output is text-only and capped; always through `submit_draft_with_context` (origin `acp_ask`, peer message, pinned relationship id); no direct send; auto-draft never uses ACP.
- Audit events: `acp_permission_denied`, `acp_drafted`, `acp_no_reply`, `acp_failed`.
- Env: `PEERGENT_ACP_AGENT` (opencode|claude|codex|gemini) XOR `PEERGENT_ACP_COMMAND`; `PEERGENT_ACP_TIMEOUT_SECS` 1..=3600 (default 120); errors at daemon open like broker env.

## Review Focus

- Isolation: PEERGENT_* env never reaches the child; workspace never in data dir/user cwd; no fs/terminal capabilities; permission requests always denied (RejectAlways > RejectOnce > Cancelled), including allow-only option lists; unadvertised fs request rejected without breaking turn; process group (incl. grandchildren) killed on timeout/error; workspace removed.
- Injection/pipeline: peer message labelled untrusted in prompt; harness output draft goes through precheck/reviewer/hold; reviewer sees `draft_origin: acp_ask` + peer message; auto-send only with cited allow rule; revocation or revoke+re-pair during a gated run yields no pending/delivery and `acp_failed` for the old rel id.
- Robustness: timeout, crash with stderr tail, protocol version mismatch, auth-required, refusal/no-reply, non-EndTurn stops, oversized output, malformed/hostile agent input, concurrent runs isolated.
- CLI/UX: `--runtime broker|acp` default broker; clear unconfigured error; env validation errors; `acp_mode` in status/doctor/MCP; built-in broker behavior unchanged.
- No leaks/deadlocks: no store lock held during ACP run; SDK callbacks only lock short-lived collectors and respond immediately; child reaped on all paths; clippy/fmt clean.

---

### Task 1: Workspace plumbing + `peergent-acp` config & pure helpers

**Files:**
- Modify: `Cargo.toml` (workspace members/deps; tokio `process` feature)
- Create: `crates/peergent-acp/Cargo.toml`, `crates/peergent-acp/src/lib.rs`, `crates/peergent-acp/src/config.rs`, `crates/peergent-acp/src/prompt.rs`
- Test: unit tests inside the new modules (`#[cfg(test)]`)

**Interfaces:**
- Produces: `AcpAgentSpec` (`preset`, `from_command_line`, `new`, `label`, `command`, `args`), `AcpConfigError`, `AcpRuntime` (`new`, `with_timeout`, `agent_label`, `timeout`), `AcpDraftRequest`, constants (`DEFAULT_ACP_TIMEOUT`, `MAX_ACP_*`, `NO_REPLY_SENTINEL`), `build_prompt`, `filtered_child_env` (pub(crate) pure helper), `classify_output`, `choose_permission_denial` (pub(crate) pure helpers).
- Consumes: `shell-words`, `uuid`, `thiserror`, `tokio`, `serde_json`.

- [x] **Step 1:** Add `crates/peergent-acp` to workspace members + `[workspace.dependencies]` entries (`agent-client-protocol = "5.10.0"`, `tokio-util = { version = "0.7", features = ["compat"] }`, `shell-words = "1"`, `rustix = { version = "1", features = ["process"] }`, `peergent-acp = { path = ... }`), add `"process"` to workspace tokio features. Create `crates/peergent-acp/Cargo.toml` (deps: agent-client-protocol default-features=false, tokio workspace, tokio-util, shell-words, thiserror, uuid, serde_json; unix: rustix).
- [x] **Step 2:** Write unit tests first: presets (trim/case-insensitive; commands/args; unknown preset error lists names); `from_command_line` (quoted args, `npx -y ...`, empty, unterminated); env filter (drops `PEERGENT_PASSPHRASE`, `PEERGENT_DATA_DIR`, `PEERGENT_REVIEWER_API_KEY`, exact `PEERGENT`; keeps `PATH`, `HOME`, `ANTHROPIC_API_KEY`; overrides `TMPDIR`/`TMP`/`TEMP`/`PWD`); prompt builder (labels untrusted, contains task/peer/context, appends context section only when present; rejects empty task, oversized task/peer/context/prompt; exact `NO_REPLY` instruction); output classification (trim, empty→NoReply, `no_reply`/` NO_REPLY \n`→NoReply, normal text→Reply, Refusal→NoReply, `MaxTokens`/unknown→UnexpectedStop, cap overflow→OutputTooLarge); permission choice (allow-only→Cancelled, reject_once+reject_always→RejectAlways, reject_once only→RejectOnce, reject_always only→RejectAlways); workspace create/drop (temp dir named `peergent-acp-*`, 0700 on unix, `tmp/` exists, removed on drop); title sanitize/truncate helper.
- [x] **Step 3:** Run `cargo test -p peergent-acp` → RED (compile/missing).
- [x] **Step 4:** Implement `config.rs`, `prompt.rs`, `lib.rs` exports and pure helpers (runtime module stubbed with types only if needed to compile).
- [x] **Step 5:** `cargo test -p peergent-acp` green; `cargo fmt`/`clippy -p peergent-acp` clean.

---

### Task 2: `peergent-acp` runtime + mock ACP agent package + runtime integration tests

**Files:**
- Create: `crates/peergent-acp/src/runtime.rs` (or `run.rs`), `crates/peergent-acp/src/error.rs`, `crates/peergent-acp/src/workspace.rs`
- Create: `crates/peergent-acp-mock/Cargo.toml` (`publish = false`), `crates/peergent-acp-mock/src/lib.rs`, `crates/peergent-acp-mock/src/bin/mock-acp-agent.rs`
- Create: `crates/peergent-acp-mock/tests/acp_runtime.rs`
- Modify: workspace members + deps (`peergent-acp-mock` not in workspace.dependencies)

**Interfaces:**
- Produces: `AcpRuntime::run(&AcpDraftRequest) -> AcpRunReport`; types `AcpRunReport { agent, outcome, tool_calls, permission_denials, permission_denied_count }`, `AcpOutput { draft: AcpDraftText, stop_reason: AcpStopReason, agent_info: Option<AcpAgentInfo> }`, `AcpDraftText::{Reply(String), NoReply}`, `AcpStopReason::{EndTurn, Refusal}` (or string), `AcpAgentInfo { name, title, version }`, `AcpPermissionDenial { title, kind, decision }`, `PermissionDecision::{RejectedAlways, RejectedOnce, Cancelled}` (`as_str`), `AcpError` variants (`InvalidRequest`, `Spawn`, `Workspace`, `Timeout(Duration)`, `AuthRequired(String)`, `UnsupportedProtocolVersion(u16)`, `UnexpectedStop(String)`, `OutputTooLarge{limit}`, `ProcessExited{status, stderr_detail}`, `Protocol(String)`).
- Mock bin CLI: `mock-acp-agent --mode <ok|permission|permission_allow_only|fs|hang|crash|bad_version|auth_required|refusal|max_tokens|huge|gate> [--report <path>] [--gate-file <path>] [--pid-file <path>] [--grandchild]`. Modes: use SDK `Agent.v1()` handlers (initialize/new_session/prompt), `ByteStreams` over tokio stdio (no `stdio` feature). Report JSON: `{prompt, cwd, tmpdir, pwd, home, peergent_env_keys: [...], pid}`. `hang`/`gate`: don't respond until killed/gate file appears; `gate` waits for file then replies "Gated reply". `hang --grandchild --pid-file`: spawn `sleep 60` grandchild and write both PIDs; never reply.
- Consumes: `agent-client-protocol` 5.10 (v1 schema, `ByteStreams`, `Client.v1()`, `Agent.v1()`, handler macros), `tokio-util` compat, `rustix` (unix killpg; tests liveness check).

- [x] **Step 1:** Scaffold `peergent-acp-mock` bin + package; write runtime integration tests (RED before runtime).
- [x] **Step 2:** Tests: ok roundtrip (streamed text, tool_calls counted, agent info, non-text ignored); permission deny (mock reports selected deny; denial record title/kind/decision); allow-only → Cancelled; fs unadvertised request errors but turn completes; workspace/env/cwd report + workspace removed + no `PEERGENT_*` keys; timeout with grandchild kills whole process group (pids dead, fast return); crash surfaces stderr marker + nonzero status; bad_version → UnsupportedProtocolVersion(2); auth_required → AuthRequired; refusal → NoReply; max_tokens → UnexpectedStop; huge output → OutputTooLarge; spawn failure (missing binary) → Spawn error; concurrent runs (two `run()` calls in parallel both succeed with isolated workspaces).
- [x] **Step 3:** Implement runtime: workspace guard; env filter; spawn; stderr ring; SDK client with handlers; initialize/new_session/prompt; timeout; shutdown/kill/reap; observer/collector; error mapping; output classification; report assembly.
- [x] **Step 4:** `cargo test -p peergent-acp -p peergent-acp-mock` green; clippy/fmt clean.

---

### Task 3: Daemon integration (`ask_acp`, audits, origin `acp_ask`)

**Files:**
- Modify: `crates/peergent/Cargo.toml` (dep `peergent-acp`), `crates/peergent/src/lib.rs`, `crates/peergent/src/daemon.rs`, `crates/peergent/src/error.rs`, `crates/peergent/src/broker.rs` (make `latest_inbound_text` pub(crate) / share helpers), `crates/peergent-llm/src/reviewer.rs` (prompt note)
- Create: `crates/peergent/src/acp.rs`
- Test: `crates/peergent-acp-mock/tests/acp_daemon.rs` (dev-deps: Peergent, peergent-core, tempfile, tokio, rustix optional)

**Interfaces:**
- Produces: `DaemonOptions.acp: Option<AcpRuntime>` + `with_acp`; `Daemon::acp_agent() -> Option<&str>`; `Daemon::ask_acp(peer, task) -> Result<AcpAsk, DaemonError>`; `AcpAsk { outcome: BrokerDraftOutcome, agent: String, tool_calls: u32, permissions_denied: u32 }`; `DaemonError::Acp(String)`; audit events `acp_permission_denied`, `acp_drafted`, `acp_no_reply`, `acp_failed`.
- Consumes: `peergent_acp::{AcpRuntime, AcpDraftRequest}`, existing `submit_draft_with_context`, `latest_inbound_text`, `truncate_chars`, `render_parts_for_prompt`, `MAX_BROKER_TASK_CHARS`.

- [x] **Step 1:** Write failing daemon integration tests (in `peergent-acp-mock/tests/acp_daemon.rs`) using the mock bin via `PEERGENT_ACP_MOCK_BIN`? No — env var `CARGO_BIN_EXE_mock-acp-agent` is available in that package's integration tests; build `AcpAgentSpec::new("custom", mock_bin, ["--mode","ok", ...])`.
  Tests: unconfigured/missing peer/empty/oversized task errors; hold → approve → deliver over TCP with latest inbound + rules in mock report/prompt; permission denial audits + counts + denial text; refusal → NoReply + `acp_no_reply`; crash → `acp_failed` error; timeout (runtime `.with_timeout(300ms)` on hang mode) → error + `acp_failed`; reviewer ask → held with `trigger reviewer_ask` and reviewer request containing `"draft_origin": "acp_ask"`, peer text, draft text; gated mock (mode gate, gate file written by test after waiting for mock report) + revoke → `RelationshipNotActive`, no pending, `acp_failed` old rel id, no `acp_drafted`; gated + revoke + re-pair → same pinned mismatch; rules/peer context verification.
- [x] **Step 2:** Run tests → RED.
- [x] **Step 3:** Implement `DaemonOptions.acp`, `DaemonInner.acp`, `Daemon::ask_acp` + audits + `AcpAsk`, `DaemonError::Acp`, lib exports, reviewer prompt note update; make helpers `pub(crate)` as needed.
- [x] **Step 4:** `cargo test -p peergent -p peergent-acp-mock` green; existing tests unchanged; clippy/fmt clean.

---

### Task 4: CLI `ask --runtime acp`, ACP env config, status/MCP `acp_mode`

**Files:**
- Modify: `crates/peergent-cli/src/main.rs`, `crates/peergent-cli/tests/cli.rs`, `crates/peergent-mcp/src/lib.rs`, `crates/peergent-mcp/tests/mcp_contract.rs`

**Interfaces:**
- Produces: `ask --runtime <broker|acp>` (clap `ValueEnum`, default broker); `--runtime` JSON includes `"runtime":"broker"` or `"runtime":"acp"` + `"agent"`, `"tool_calls"`, `"permissions_denied"`; env `PEERGENT_ACP_AGENT`, `PEERGENT_ACP_COMMAND`, `PEERGENT_ACP_TIMEOUT_SECS` parsed by `build_acp()`; `status_json`/`doctor`/MCP `peergent_status` add `"acp_mode"`.
- Consumes: `peergent::{AcpAsk, ...}`, `peergent_acp::{AcpAgentSpec, AcpRuntime}` (re-export needed types from `peergent` or add direct `peergent-acp` dep to CLI; prefer direct dep `peergent-acp` for spec/runtime constructors), `Daemon::ask_acp`, `Daemon::acp_agent`.

- [x] **Step 1:** Update CLI test helper env cleanup (add `PEERGENT_ACP_AGENT`, `PEERGENT_ACP_COMMAND`, `PEERGENT_ACP_TIMEOUT_SECS`); add failing tests: status default `acp_mode == "off"`; preset `PEERGENT_ACP_AGENT=opencode` → `"opencode"`; `PEERGENT_ACP_COMMAND="my-agent --flag"` → `"custom"`; invalid preset, both set, invalid quoting, timeout 0/abc/99999, timeout without agent → clear errors; `ask --runtime acp` unconfigured → "ACP runtime is not configured"; configured + unknown peer → relationship error; invalid `--runtime` rejected; MCP status `acp_mode == "off"`.
- [x] **Step 2:** Run `cargo test -p peergent-cli -p peergent-mcp` → RED.
- [x] **Step 3:** Implement `build_acp`, `DaemonOptions.acp`, `AskRuntime` enum, ask JSON mapping (`runtime` field for broker too), status/doctor JSON, MCP status field; env cleanup in helpers.
- [x] **Step 4:** CLI + MCP tests green; clippy/fmt clean.

---

### Task 5: Docs, full verification, builder/implementation review, commit/push

**Files:**
- Modify: `docs/PROTOCOL.md`, `docs/THREAT_MODEL.md`, `docs/ROADMAP.md`, `README.md`, `CHANGELOG.md`, `docs/ADAPTERS.md`, `docs/superpowers/specs/2026-12-27-peergent-design.md`, `docs/superpowers/specs/2026-12-27-peergent-m2-acp-design.md` (as-built notes), plan file, ledger `.superpowers/.../progress.md`.

- [x] **Step 1:** Sync docs: ACP runtime adapter, presets/env, `ask --runtime acp`, isolation guarantees + explicit non-promises (no kernel sandbox until M4; env except PEERGENT_* inherited; same-user residual), audit events, `acp_mode`, reviewer `acp_ask` origin; ROADMAP Task 3 delivered + Task 4 next; README quickstart/env/CLI table/tests count; CHANGELOG Unreleased; ADAPTERS; main spec; as-built spec notes; test counts.
- [x] **Step 2:** Full verification: fmt --check, clippy `-D warnings`, workspace tests debug + release, release build, CLI smoke (`status` acp_mode, env errors, `ask --runtime acp` unconfigured/unknown peer with env config), repeated runtime tests for flakiness.
- [x] **Step 3:** Independent implementation review subagent; fix Critical/Important (+ reasonable Minor) with tests; focused re-review; re-verify.
- [x] **Step 4:** Commit on `main`, push, wait CI green on ubuntu + macOS, update ledger, report.

---

## Builder-check corrections (binding overrides)

Builder-check review `ses_d48b78737ffetPaFeBwD6XPJGV` added these binding requirements (see
spec §6 for detail); where this plan and the spec differ, the spec + these notes win:

- **Task 1**: add `truncate_for_budget` (marker counted inside budget), `sanitize_text`
  (control + Unicode bidi → `?`, truncate), OsString-safe `filtered_child_env`, and
  collector pure-struct unit tests (64 denial cap + total count, 256 tool-call ids with
  truncated ids/titles, title cache, permission selection never picks allow kinds).
- **Task 2**: add bounded stdout pump (1 MiB per-line cap → `OversizedFrame`, closes SDK
  stream); PID-reuse-safe supervision (never killpg after reap; `timeout(wait)` pattern;
  Drop probes `try_wait()` first; PID > 1 only; cfg(unix) killpg, `start_kill()` fallback
  elsewhere); drain stderr to EOF ≤ 300 ms before diagnostics; sanitize all
  harness-controlled text; `peergent-acp-mock` dev-deps include `peergent-llm`, `tempfile`,
  `rustix` (unix) and both new crates set `[lints] workspace = true`; mock bin adds
  `--mode ignore_term_hang`, `early_close`, raw-stdio modes (`raw_bad_version`,
  `raw_huge_line`), atomic report writes (temp+rename), canonicalized paths, `/bin/sleep`
  grandchild, polled liveness with zombie grace; integration tests add outer timeouts,
  short runtime timeouts for `gate`/`hang`, cancellation drop test, SIGTERM-ignore
  escalation test, multi-byte output cap, collector caps.
- **Task 3**: `build_prompt` owns inclusive truncation of peer message/context (long peer
  text and oversized rules JSON must still draft); rules JSON includes `expires_at_ms`;
  audit field `permission_denied_count` (records stay bounded 64); `AcpAsk {
  outcome, agent, tool_calls, permissions_denied }` where `permissions_denied` is the
  total; reviewer prompt note mentions `acp_ask` as an external agentic harness; test
  auto-draft with broker + ACP configured never runs the mock ACP agent (report file
  absent); `peergent-acp-mock` needs dev-dep `peergent-llm` for the recording reviewer
  `ChatModel`.
- **Task 4**: ACP ask path wraps the ask future with `tokio::select!` against Ctrl-C and
  Unix SIGTERM, dropping the future on signal; pure `ask_json` helpers + unit tests for
  broker/acp × held/sent/denied/no_reply; env empty-string semantics (trimmed empty =
  unset; empty timeout = unset).
- **Task 5**: docs honesty — ROADMAP Task 3 wording becomes process-isolated (kernel
  sandbox M4); THREAT_MODEL gains ACP harness-execution section (same-UID trusted binary,
  untrusted model behavior, no OS-permission boundary, inherited non-PEERGENT env,
  arbitrary harness network destinations, process-group cleanup limits, Unix-only);
  update "no ACP runtime" statements.
- Note: `cargo test -p peergent-acp` alone does not run the mock-backed integration tests
  (they live in `peergent-acp-mock`); use `cargo test --workspace`.

## Self-review checklist

- Spec coverage: presets/config/prompt/output/permissions tasks 1–2; runtime process isolation + protocol task 2; daemon `ask_acp`/audits/origin/pin task 3; CLI/MCP task 4; docs/verification/review task 5. No wire/schema/MCP-tool changes; no auto-draft via ACP.
- Review-focus tests assigned: env/workspace/permission/process-group tests (Task 2), revocation pin + reviewer origin + pipeline tests (Task 3), CLI config errors (Task 4).

## Execution notes (as built)

- Tasks 1–4 implemented TDD-style; `peergent-acp` unit tests (21) first, then mock-agent runtime integration (12) and daemon integration (10) in `peergent-acp-mock`, then CLI/MCP tests (7 CLI integration + 3 CLI unit + MCP contract). Workspace total: 175 tests.
- `peergent-acp-mock` has dev-deps `peergent`, `peergent-acp`, `peergent-core`, `peergent-llm`, `peergent-transport`, `tempfile`, `rustix` (unix); both new crates set `[lints] workspace = true`; `peergent-acp-mock` is `publish = false`.
- Deviations from the original plan text folded in via the builder-check corrections above: bounded stdout pump + `OversizedFrame`; PID-reuse-safe `ChildGuard` (signals only while unreaped; `timeout(wait)` pattern); `AcpError::Spawn` stores sanitized strings; prompt truncation owned by `build_prompt`; SDK `peer negotiated <N>` error data mapping for protocol mismatch; mock raw-stdio modes (`raw_bad_version`, `raw_huge_line`, `raw_garbage`) + `ignore_term_hang`/`gate`; daemon tests use gated mock runs for revoke and revoke+re-pair; serde_json `preserve_order` feature unification required sorting keys in one existing broker test assertion.
- Docs synced: PROTOCOL, THREAT_MODEL, ROADMAP, README, CHANGELOG, ADAPTERS, binding spec, ACP spec §5.1/§7/§8, this plan.
- Implementation review (`ses_d489fc98cffeID7X136jDHq6Rf`): no Critical; Important fixes: wait-error PID-reuse state machine (`WaitOutcome`/`ChildState`, no `kill_on_drop`), 8 MiB aggregate stdout cap (`StreamTooLarge`, mock `flood`), case-insensitive `PEERGENT*` env stripping (mock report `env_leak_keys` + `acp-runtime-probe` child-process test). Minors: version parsing for both SDK error wordings (tested v2/v3), uniform error exit probe, best-effort `acp_failed` audits, rules `constraints` in prompt, TMPDIR wording, cancellation denial-audit residual, wider hang-test timeouts, secret-draft pipeline-block test. Final: 175 workspace tests debug + release.
