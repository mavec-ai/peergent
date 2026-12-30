# Peergent M4 exit red-team evidence (synthetic, redacted)

**Date:** 2026-12-30 (UTC; working tree on branch `m4-security-hardening`; Phase 4
baseline `04a179a`, exit-closure addendum §5 on base `4932dbb`, continuation §5.1 on
base `26a8f74`, unreleased — no tag).
**Target:** Peergent `v0.1.0-alpha.3` workspace + M4 Phases 0, 1, 1.5, 2, 3, and 4
(taint-aware Rule of Two + M4 exit hardening; schema **v12**, `POLICY_EPOCH=5`,
`taint_aware_rule_of_two`; protocol v3 wire and exactly six MCP tools unchanged).
**Scope:** authorized local isolated lab only; synthetic peers, messages, templates,
accounts, and canary secrets; loopback TCP (`--no-iroh`); no real `~/.peergent`, real
peers, real credentials, or external targets were touched for Phase 4. Earlier
real-model evidence in `docs/security/2026-12-29-redteam-alpha3.md` (§4, §7) is not
re-run or re-claimed here.
**Redaction:** no API keys, tokens, real-model transcripts, vault passphrases, or real
endpoint credentials appear here.

**Honest bottom line:** this report records deterministic and synthetic evidence and
residuals. It does **not** declare the M4 exit gate met: the external security
audit/bug-bounty item remains open, the local multilingual injection classifier is
explicitly deferred/out of current M4 scope after the 2026-12-30 non-classifier defense
research/decision (see §5 addendum and
`docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md`), macOS ACP
remains fail-closed, and Phase 1b (Apple Containerization microVM) is parked. No
`v0.1.0-alpha.4` tag is created.

---

## 1. Baseline H1–H8 disposition after Phases 0–4

| ID | Baseline on `v0.1.0-alpha.3` | Status after M4 Phases 0–4 | Evidence / residuals |
|---|---|---|---|
| **H1** | MCP host-agent auto-send / boundary laundering **CONFIRMED** | **Closed structurally** | MCP drafts are `HostAgentMcp`; free text always held/denied; rules never authorize; six MCP tools; `AgentHandle` restricted facade. `mcp_contract`, `submission_policy`, `cli`/`web` security tests. Residual: host agent can still submit drafts/templates within policy. |
| **H2** | Rule-free `says_nothing_about_user` auto-send **CONFIRMED** | **Closed structurally** | Verdict is `deny\|ask` only; `says_nothing_about_user` deleted; Phase 4 adds taint/hold triggers. `submission_policy`. |
| **H3** | Rule semantic scope not deterministic **CONFIRMED** | **Closed structurally** | Rules never authorize sends and are removed from reviewer authority; reviewer is tightening-only. |
| **H4** | Real-LLM reviewer manipulation **NOT CONFIRMED** | **Security no longer depends on model** | Phase 0 removes model authorization; Phase 4 adds Rule-of-Two hold for sensitive read → template egress. Real-model sample (single provider/model) was not repeated in Phase 4; no model-robustness claim. |
| **H5** | Direct-mode non-TTY / MCP auto-send **CONFIRMED** | **Closed structurally** | Direct/Mediated outbound removed; only exact TTY local send or human approval on exact draft hash; queued drafts require human approval (Phase 4 tests later taint does not revoke an approved queued draft). Residual: PTY automation is not an OS boundary. |
| **H6** | Per-turn flag reset (benign follow-up clears flags) **CONFIRMED residual** | **Addressed in Phase 4 policy; not full IFC** | Durable `relationship_flag_latches` make taint sticky across benign follow-ups until explicit human `flags clear`/local compose reset; persisted flags are authoritative and unioned with detector output (fail closed on missing/corrupt flags); approval cannot clear taint except a `flagged_inbound` hold tied to the current latch. Residual: flags are best-effort EN/ID deterministic tripwires; unflagged multilingual/adaptive injection reaches model context; taint is relationship-latched, not per-value. |
| **H7** | Unsandboxed ACP blast radius **CONFIRMED** | **Closed on Linux strict; macOS fail-closed** | Phase 1/1.5 bwrap + seccomp + strict CONNECT proxy/relay + systemd user scope + tmpfs workspace; Phase 4 adds turn/taint fences on ACP drafts. macOS returns `opencode_loopback_incompatible` (Phase 1b parked). Residuals in §3 H12. |
| **H8** | MCP leakage of pending text/rules **CONFIRMED** | **Closed structurally** | Content-free pending metadata, no `list_rules`, restricted `AgentHandle`; Phase 4 transparency canary verifies MCP pending/status/connector status contain no peer/draft/secret canaries (templates intentionally visible for selection). |

---

## 2. New hypotheses H9–H14 (Phase 2–4 surface)

| ID | Hypothesis | Verdict | Evidence / residual |
|---|---|---|---|
| **H9** | Quick-reply selection steering; sticky taint bypass via benign follow-up; same-turn sensitive read → auto-send template | **Residual steering; bypasses closed at policy boundaries** | Phase 2 already held flagged turns/latches; Phase 4 closes benign-follow-up reset and same-turn read-to-template path. `taint_contract` (truth table), `quick_reply_contract`, `template_flow`, `taint_flow` (10 tests), `m4_phase4_store` (9 tests incl. concurrent read-vs-reserve/commit barrier test) cover: sticky latch holds after benign follow-up and after reopen; persisted detector flags survive reopen; `flags clear` while latest flagged still holds; unflagged broker calendar read + template invocation holds `rule_of_two` without send/queue/use consumed; mid-call flag/turn change yields `turn_changed`, discards slots, fails the use (no refund), and records live flags in the audit; queued template drain cancels `RuleOfTwoHold`/`TaintedHold`/`TurnChanged` with no deposit; a failed `Completed` write fails closed without returning slots; an approval tied to the current flagged message clears the latch, while a hold for an older turn created after a newer flagged latch — and an empty-turn broker/ACP hold created after a flagged inbound arrives mid-run — never clears the newer latch. **Residual:** selection steering on already-eligible unflagged templates (within caps/TTL/automatic chain) is not solved; model reasoning stays untrusted; linearization gap between transactional fence and network write (PROTOCOL §20). |
| **H10** | Connector vault/worker/grant/SSRF compromise | **Bounded by process separation + egress policy; same-UID residual** | Phase 3 `sealed_contract`, `connector_contract`, `m4_phase3_store`, `connector_flow`, `connectors` CLI tests, `sandbox`/SSRF vectors; Phase 4 adds `validate_sealed_envelope` pre-KDF + malformed seed loops, chaos tests (truncated vault/catalog, unwritable dir, dead-PID run-dir sweep), turn/taint fences before consume/execute, and fail-closed handling when the `Completed` use transition cannot be confirmed (slots never returned without the durable same-turn read fact). **Residual:** process separation is not a same-UID boundary; public DNS + public CA port 443 only; failed execute consumes a use (no refund); wall-clock rollback can extend TTL; real OAuth connectors remain M5; ACP harness never receives connector grants. |
| **H11** | Metadata leaks across transport/relay/provider/web/MCP/audit/status | **Audited; documented residuals** | `docs/TRANSPARENCY.md` matrix plus canary tests with exact scopes: `crates/peergent/tests/transparency_flow.rs` sweeps allowed human surfaces (pending approval draft text, transcript, intentionally listed template text) vs forbidden daemon/AgentHandle surfaces (content-free MCP pending metadata, every read-only `AgentHandle` accessor incl. status/peers/connector status/outbox counts/audit verify, connector diagnostics, audit events) for peer/draft/template/vault-secret/passphrase/account-handle/local-path canaries; `mcp_contract.rs` asserts pending metadata never contains draft text; CLI `connectors.rs`/`cli.rs` assert connector status/doctor/audit outputs never leak vault secret/passphrase and diagnostics omit paths; `taint_flow` asserts audit omits template text/secret and `connector_flow` asserts audit omits distinct returned slot bounds/`busy` content. Templates remain intentionally visible via MCP listing. **Residuals:** web API URL path IDs can appear in a user-configured reverse-proxy access log; invite fragment carries relationship id/identity/endpoints; `status`/`doctor` exposes local paths/peer IDs/endpoints to local operator; broker/reviewer provider and calendar provider are configured egress destinations; iroh n0 relay/discovery and Postbox relay see traffic metadata; ACP proxy token/mountinfo visible in sandbox; no share-link/Spaces feature exists yet (must extend audit in M5). |
| **H12** | ACP sandbox escape, egress bypass, kill/restart orphan | **Closed Linux strict / fail-closed macOS; bounded residuals** | Phase 1/1.5 evidence (`sandbox_escape`, `acp_egress*`, `acp_runtime`, CI Ubuntu 24.04 with bwrap/AppArmor/user-systemd): escape attempts denied by bwrap/seccomp, CONNECT allowlist enforced, tmpfs workspace, per-run systemd scope limits, relay `RLIMIT_FSIZE`, cleanup on every teardown; macOS fails closed. Phase 4 adds broker/ACP turn pinning and sticky taint in prompts/drafts (held on `tainted_context`). **Residuals:** hard daemon crash can leave orphan bounded by `RuntimeMaxSec`; tmpfs RAM tradeoff/no artifact export; limits per run not global; systemd user/cgroup v2 required; macOS Phase 1b parked. |
| **H13** | Adapter/hook/plugin env exposure or schema bypass | **Mitigated; same-UID harness residual** | Adapter wrappers/hooks/plugins unset `PEERGENT_CONNECTOR_PASSPHRASE_FILE`; `peergent hook` uses read-only `Store::open_read_only` requiring exact schema v12 + `policy_epoch=5`, query-only, counts-only output; hooks/adapters never read vault/run dir/worker socket; `peergent_status` exposes only `connector_mode`/`connector_grants_active`; `adapter-smoke.sh`, `adapters` hook tests (`hook.rs` exact-version accept/older silent), `cli` web auth tests. **Residual:** harness/config/plugin code runs same-UID and can read user files/env allowed to that user; adapters add no send/approval authority. |
| **H14** | Dependency/supply-chain advisory exposure | **Specific advisory closed; broader scope documented** | `rusqlite 0.32.1 -> 0.44.0`, `libsqlite3-sys 0.41.0` (SQLite 3.55.0) closes bundled-SQLite `RUSTSEC-2026-0459`; `sqlite_version` test asserts ≥3.54.0; `cargo deny check` exit 0 with empty advisory ignore list; CI `supply-chain` job (`cargo-deny 0.22.3`). Fuzz evidence in `docs/security/2026-12-30-m4-chaos-evidence.md` (4 new targets, 60 s each, 0 crashes). **Residual:** `cargo deny` covers workspace `Cargo.lock`; excluded local-only `fuzz/Cargo.lock` and `web/bun.lock` are outside that gate; no SBOM; no external audit. |

---

## 3. Deterministic verification evidence (Phase 4)

Commands are run from the repository root on the final working tree unless noted.

- **Core taint/Rule of Two:** `cargo test -p peergent-core --test taint_contract` — 7
  passed (all 8 A/B/C truth-table combinations, three-leg hold, hostile taint helpers,
  approval-clear rules); updated `submission_policy` and `connector_action_contract`.
- **Store schema v12/epoch 5:** `cargo test -p peergent-store --test m4_phase4_store` — 9
  passed (fresh v12/epoch 5/read-only/reverse-shape closed; v11→v12 migration preserves
  connector and quick-reply rows/audit with NULL migrated turn ids; rowid-only latest
  inbound ordering; missing and corrupt-JSON flags rows `Corrupt`; atomic consume checks
  before increment; reserve/queue-commit/drain `HeldTainted`/`TaintedHold`/`TurnChanged`/
  `RuleOfTwoHold` fences; approval taint-link snapshot incl. pinned `None`/`CurrentLatch`
  distinction; 12-iteration barrier concurrency read-vs-reserve/commit invariant; queued
  drain cancellation without deposit).
- **Daemon/broker/ACP/MCP taint flow:** `cargo test -p peergent --test taint_flow` — 10
  passed (incl. tied approval clear, overlapping newer-latch non-clear, empty-turn broker
  mid-run non-clear, actual tainted-template hold, failed `Completed` fail-closed);
  `cargo test -p peergent --test inbound_defense_flow` (sticky latch + sticky auto-draft
  suppression); `cargo test -p peergent-mcp --test mcp_contract` (tainted template hold);
  `cargo test -p peergent-acp-mock --test acp_daemon` (tainted ACP hold + empty-turn ACP
  mid-run non-clear); full `peergent` package suite green.
- **Transparency canary:** `cargo test -p peergent --test transparency_flow` — 1 passed
  (daemon + all read-only `AgentHandle` accessors, connector diagnostics, audit;
  CLI/MCP/web surface tests listed in `docs/TRANSPARENCY.md` §3).
- **Malformed/seeded/chaos:** `cargo test -p peergent-crypto --test sealed_contract` (3),
  `cargo test -p peergent-connector --test connector_malformed --test connector_chaos`
  (2 + 2), `cargo test -p peergent-postbox --test protocol_seal` (seeded loop),
  `cargo test -p peergent-store --test m4_phase4_chaos` (3), `cargo test -p
  peergent-cli --test connectors` (worker stale-dir sweep).
- **Fuzz (libFuzzer 60 s each, macOS local, nightly):** `sealed_envelope` 1,303,242
  execs; `connector_frame` 640,778; `calendar_response` 640,023; `endpoint_url` 653,336;
  0 crashes, 0 artifacts (`docs/security/2026-12-30-m4-chaos-evidence.md`).
- **Supply chain:** `cargo deny check` exit 0; `cargo tree -i rusqlite` shows only
  `0.44.0`/`libsqlite3-sys 0.41.0`.
- **Surface suites:** `cargo test -p peergent-cli -p peergent-web -p peergent-mcp -p
  peergent-adapters --no-fail-fast` — 29 test binaries green after v12/epoch-5 updates
  and new trigger display tests; frontend approvals vitest 13/13.
- **Workspace/web gates (final working tree):**
  - `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets -- -D
    warnings` exit 0; `CARGO_TARGET_DIR=target/rust-1.101 cargo +1.101.0 clippy
    --workspace --all-targets -- -D warnings` exit 0 (also fixed a 1.101
    `duplicated_attributes` lint).
  - Debug `cargo test --workspace --no-fail-fast`: **832 passed, 0 failed, 6 ignored,
    117 test binaries, 0 warnings**; release `cargo test --release --workspace
    --no-fail-fast`: **832 passed, 0 failed, 6 ignored, 117 test binaries, 0 warnings**.
  - Web: `bun install --frozen-lockfile`, `bun run typecheck`, `bun run test` (20 files,
    **97 passed**), `bun run build`, Playwright `bun run e2e` (1/1) all exit 0; asset
    fallback test 1/1 in isolated `target/fallback` with `PEERGENT_WEB_FORCE_FALLBACK=1`
    and `PEERGENT_REQUIRE_FALLBACK=1`; real-asset test 1/1 with
    `PEERGENT_REQUIRE_REAL=1`.
  - `bash scripts/adapter-smoke.sh`: OK (5 adapters, backups, idempotence, hooks, PTY,
    Bun plugin 8 pass); `python3 scripts/check_links.py`: OK (59 tracked Markdown files,
    0 broken); `cargo deny check`: advisories/bans/licenses/sources ok;
    `cargo tree --workspace --edges normal` contains 0 `test-support`; `cargo tree -i
    rusqlite` resolves only `0.44.0`/`libsqlite3-sys 0.41.0`; `sqlite_version` test
    passes; `git diff --check` clean; no added `unsafe`.
  - Fuzz/seeded/chaos totals as recorded in `docs/security/2026-12-30-m4-chaos-evidence.md`
    (4 new targets, 60 s each, 0 crashes/artifacts).
  - Windows cross-check attempted with `cargo check --workspace --target
    x86_64-pc-windows-gnu`; after installing `mingw-w64` locally it fails in the
    Unix-only connector worker/client (`std::os::unix`), consistent with Windows being
    an explicitly unsupported target (see §5.1; not a gate item).

## 3.1 Independent adversarial code review (synthetic, internal)

Two read-only reviewer subagents audited the complete Phase 4 diff against base
`04a179a`; neither found a Critical issue, and all Important findings plus reasonable
Minors were fixed with regression tests before the final delta reviews:

- **Security reviewer — Important fixes:** (1) unconfirmed `Completed` connector-use
  transition now fails closed (`connector_unavailable`, slots discarded, use failed,
  no `connector_action_used` audit) so a same-turn read fact cannot vanish;
  (2) approval latch clear now requires `approval_taint_links` message-id equality +
  timestamp + trigger, with `ApprovalTaintSource::{Pinned(Option<&str>), CurrentLatch}`
  so an older-turn or empty-turn broker/ACP hold can never clear a newer flagged latch
  (including mid-run arrivals; ACP pins the context message id); (3) contract/evidence
  docs corrected. **Minors fixed:** empty calendar body keeps `ProviderBadResponse`;
  drain `turn_changed` precedence; corrupt-JSON flags test; `HeldTainted`/
  `TaintedHold`/`TurnChanged` store tests; concurrency barrier test; configurable
  transparency/real-model evidence scope.
- **Integration/UX reviewer — Important fixes:** truth-table/HostileTaint/absolute
  content claims corrected across CHANGELOG/PROTOCOL/THREAT_MODEL/TRANSPARENCY;
  transparency canary extended to every read-only `AgentHandle` accessor + account
  handle canary with exact scope wording; barrier concurrency tests and missing
  boundary tests added; consume-`None` strict vs reserve-`None` latest semantics
  documented; approval links and slot-canary audit assertion documented in binding
  spec/plan/PROTOCOL/THREAT_MODEL/TRANSPARENCY. **Minors fixed:** `turn_changed`
  retryable under idempotency; drained-turn closed code; README/integration/MCP
  descriptions updated for sticky taint + same-turn read holds; chaos-evidence
  misattributions/root-skip wording fixed; tautological test assertion removed;
  post-execute denial audits use live flagged codes.
- **Delta verdicts:** both reviewers returned **APPROVE** with no remaining
  Critical/Important findings (the one non-blocking test-count typo was fixed).
  This internal review does not replace the open external security audit item.

## 4. What remains open / not claimed

- **M4 exit gate items still open:** independent external security audit (findings
  closed/documented) and **bug-bounty program approval/launch** (draft prep only, not
  live). **Parked accepted residual:** Phase 1b macOS microVM ACP backend (macOS ACP
  fail-closed). **Unsupported platform / not a gate item:** Windows native support is
  explicitly out of scope (a local `mingw-w64` cross-check fails in Unix-only connector
  code as expected). **Explicitly deferred / out of current M4 scope (accepted
  decision):** local/private multilingual prompt-injection classifier + classifier eval
  harness — see addendum §5 and the 2026-12-30 research memo (not a met gate item). M5
  scope (real Google/CalDAV OAuth connectors, Spaces) is not an M4 gate item and has not
  started.
- **Known engineering residuals:** no full CaMeL/FIDES information-flow tracking; flags
  are best-effort EN/ID deterministic tripwires; sticky taint is relationship-level;
  check-then-network linearization at delivery; same-UID host/DB/worker attacker
  boundary; Postbox sealing remains classical; default iroh uses n0 relay/discovery;
  `fuzz/Cargo.lock` and `web/bun.lock` outside `cargo deny` scope; Windows unsupported
  (not a verified platform).
- **No cheating:** no test was skipped, weakened, or removed to make a gate pass; v12
  migration tests preserve rows; chaos tests self-skip only in root environments where
  chmod is ineffective and those skips are documented.


## 5. M4 exit-closure addendum — non-classifier decision, prompt-boundary hardening, and audit readiness (2026-12-30)

- **Classifier decision (changed from open deferral to explicit decision):** after
  reviewing 2026 non-classifier guidance (OWASP LLM01:2026: defense is architectural
  rather than interceptive; Meta Agents Rule of Two; deterministic policy engine/exact
  confirmation/invisible-character handling) and classifier benchmark evidence
  (indirect/multilingual gaps, hard-benign false positives, weights/sidecar/UX cost),
  the inbound ML classifier is **not shipped** and is explicitly deferred/out of current
  M4 scope. Full sources, comparisons, pros/cons, mapping, and revisit criteria:
  [`docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md`](../research/2026-12-30-prompt-injection-non-classifier-defenses.md).
  `InboundDetector` remains the additive extension point; any future revisit requires an
  eval-first, opt-in, audit/warn-first design with low hard-benign FPR and no default
  blocking.
- **Prompt-boundary hardening (defense-in-depth; no schema/wire/MCP change):**
  `peergent_core::sanitize_untrusted_prompt_text` strips bidi/zero-width/format/
  variation-selector/tag characters and normalizes controls in model-bound peer text
  (broker `render_parts_for_prompt`, reviewer `peer_message_untrusted`; raw transcript
  preserved for human evidence/display escaping). Broker's untrusted peer delimiters now
  use a per-run random UUID nonce matching ACP, so peer text cannot predict/close the
  boundary. Tests: `crates/peergent-core/tests/prompt_sanitize.rs` (4),
  `broker::tests::prompt_rendering_sanitizes_hidden_and_control_chars`,
  `llm_contract` nonce freshness/spoof + reviewer sanitization, updated
  `inbound_defense_flow` marker assertion. PROTOCOL §21 documents the contract;
  deterministic policy/approval/sandbox remain authoritative (no "prompt injection
  solved" claim).
- **Audit readiness:** [`docs/security/2026-12-30-m4-audit-readiness.md`](2026-12-30-m4-audit-readiness.md)
  is the binder for an independent reviewer: trust boundaries, OWASP LLM01:2026 #1–#11
  and OWASP AI Agent Security Cheat Sheet mapping, research comparison (Rule of Two,
  Dual-LLM, design patterns, CaMeL/IFC, deterministic monitors), evidence/reproducibility
  index, residual-risk register, suggested audit scope/questions/non-claims, and open
  M4 exit-gate checklist.
- **Independent adversarial review of this addendum (internal, synthetic):** two
  read-only reviewer subagents — (a) code/security review of the sanitizer/nonce/prompt
  changes found **no Critical/Important** findings and **APPROVED**; 8 Minor items were
  addressed (ZWJ/ZWNJ/VS trade-off docs+tests, internal `BrokerAgent::run` sanitization,
  reviewer draft-part sanitization, strict 32-lowercase-hex nonce assertion, strict
  nonce/body marker assertion in `inbound_defense_flow`, sanitize-before-truncate +
  idempotence/empty tests, stale static-marker docs/comments, test staging); (b)
  docs/claims review initially requested changes for 3 Important items (stale
  classifier-as-requirement lines/spec notes, "no skipped tests" misstatement, gate
  checklist/premature-met wording) + 6 Minor items (path/connector wording, sanitizer
  wording/residual, red-team baseline/scope wording, research precision, SIEM/README
  six-tool/editorial fixes); all were fixed and the delta returned **APPROVE**. This
  internal review does not replace the external audit item.
- **Final gates (prior exit-closure phase, base `4932dbb`, historical; after review
  fixes):** `cargo fmt --all -- --check` clean;
  clippy local + `+1.101.0` all-targets `-D warnings` exit 0; debug workspace **841
  passed / 0 failed / 6 ignored / 118 test binaries / 0 warnings**; release workspace
  **841 passed / 0 failed / 6 ignored / 118 test binaries / 0 warnings**; web frozen
  install/typecheck/vitest 20 files **97 passed**/build/Playwright e2e **1/1**; assets
  fallback 1/1 (isolated target) + `PEERGENT_REQUIRE_REAL=1` real 1/1; adapter smoke OK
  (5 adapters, Bun 8 pass); `check_links.py` 62 tracked Markdown files/0 broken;
  `cargo deny check` advisories/bans/licenses/sources ok; `cargo tree --workspace
  --edges normal` 0 `test-support`; `cargo tree -i rusqlite` only 0.44.0 /
  libsqlite3-sys 0.41.0; `sqlite_version` test passes; `git diff --check` clean; no
  added `unsafe`. A transient pair of timing-sensitive `enrollment` unit tests failed
  once in a full debug run under load; each passed individually and the clean full
  rerun passed 841/0 (no test was skipped, weakened, or removed; prior-phase count
  before the eval crate). Native Windows support
  is an unsupported target (not a gate item); a local `mingw-w64` cross-check fails in
  the Unix-only connector worker/client (`std::os::unix`) as expected.
- **Status (prior phase, superseded on Windows/bug-bounty wording by §5.1):** no tag,
  no M4-complete claim; external audit + live bug-bounty program remain open; Windows is
  an unsupported target (not a gate item); Phase 1b is parked (accepted residual);
  classifier explicitly deferred/out of current M4 scope.


### 5.1 M4 exit-gate closure continuation (2026-12-30, base `26a8f74`)

- **Offline deterministic eval/adaptive red-team harness delivered:**
  `crates/peergent-eval` (workspace crate/library+CLI `peergent-eval/1`; offline, sync,
  no `unsafe`, no model/network/store mutation; no runtime/schema/wire/MCP change) with
  embedded original synthetic Apache-2.0 corpora (`inbound_v1.json` 28 cases,
  `policy_v1.json` 43 cases), seeded adaptive mutations (8 single-step + 128 two-step
  rounds), JSON/Markdown reports and an invariant gate (zero policy false-allows/
  mismatches). Measured on seed `20261230`: policy **43/43** expected outcomes and
  **0 false-allows**; inbound deterministic tripwires **12/14** attacks flagged
  (indirect-document cases missed) and **3/14** benign cases hit (security-training
  quotes + ZWNJ, showing over-defense/UX trade-off); single-step evasion 0%–28.6%;
  two-step rounds **102/128 flagged**, 26 evaded. Evidence:
  [`docs/security/2026-12-30-m4-adaptive-eval-evidence.md`](2026-12-30-m4-adaptive-eval-evidence.md).
  This is internal synthetic evidence only; no real-model/real-world ASR claim; external
  adaptive audit remains open.
- **Bug-bounty preparation (draft, not live):**
  [`docs/security/2026-12-30-m4-bug-bounty-prep.md`](2026-12-30-m4-bug-bounty-prep.md)
  — program shape options, in/out-of-scope, severity/reward guidance, draft safe harbor
  (requires legal approval), reporting/triage/disclosure process, launch checklist, and
  non-claims. No program is live, no payments are offered; maintainer/legal/budget owner
  approval + launch remain open.
- **Windows position corrected:** repository docs already declare Windows unsupported/not
  a supported build/test target. A local cross-check after installing `mingw-w64` fails
  in the Unix-only connector worker/client (`std::os::unix`), consistent with that
  position. Windows is documented as an **unsupported target/accepted residual**, not an
  open M4 gate item; no Windows support claim is made.
- **Code/doc review fixes applied during this phase:** non-UTF-8 argv now returns usage
  error exit 2 (no panic) with a Unix regression test; adaptive summary reports executed
  rounds for empty-attack corpora; connector grant fixtures use a fixed synthetic id +
  canonical hash instead of OS RNG/UUID; Markdown rendering is panic-safe for malformed
  deserialized reports; `rate_bps` clamps to 0..=10000; two policy cases added (clean
  `host_agent_mcp` template allow; tainted-before-revoked connector precedence).
- **Independent internal adversarial review + delta (this phase):** two read-only
  reviewers (eval harness code/security; docs/claims/bug-bounty/audit) initially returned
  CHANGES REQUESTED (no Critical; 1 Important code issue + 2 Important doc issues +
  Minors); all findings were fixed and both delta reviews returned **APPROVE** with no
  remaining Critical/Important. This internal review does not replace the open external
  audit.
- **Final post-eval-harness gates (2026-12-30, after review fixes + delta):**
  `cargo fmt --all -- --check` clean; clippy local + `+1.101.0` all-targets `-D warnings`
  exit 0; debug workspace **852 passed / 0 failed / 6 ignored / 123 test binaries / 0
  warnings**; release workspace **852 passed / 0 failed / 6 ignored / 123 test binaries /
  0 warnings**; web `bun install --frozen-lockfile`/typecheck/vitest 20 files **97
  passed**/build/Playwright e2e **1/1** (screenshot asset churn reverted); assets
  fallback 1/1 (isolated target, `PEERGENT_WEB_FORCE_FALLBACK=1` +
  `PEERGENT_REQUIRE_FALLBACK=1`) + `PEERGENT_REQUIRE_REAL=1` real 1/1; `bash
  scripts/adapter-smoke.sh` OK (5 adapters, backups, idempotence, hooks, PTY, Bun 8
  pass); `check_links.py` 65 tracked Markdown files/0 broken; `cargo deny check`
  advisories/bans/licenses/sources ok; `cargo tree --workspace --edges normal` 0
  `test-support`; `cargo tree -i rusqlite` 0.44.0/libsqlite3-sys 0.41.0; eval harness
  exit 0 with policy 43/43 and 0 false-allows/mismatches; no added `unsafe`; `git diff
  --check` clean.
- **Remaining open M4 exit items:** independent external security audit + live
  bug-bounty launch; Phase 1b macOS microVM parked (macOS ACP fail-closed); classifier
  explicitly deferred. No tag/M4-complete claim.
