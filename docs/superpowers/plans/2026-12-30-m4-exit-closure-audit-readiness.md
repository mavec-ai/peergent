# M4 Exit Closure — Non-Classifier Defense Research, Decision, Audit Readiness, and Prompt-Boundary Hardening

**Status:** active plan (branch `m4-security-hardening`, base `4932dbb`; no tag).
**Goal:** close the classifier decision honestly (classifier not shipped / deferred after
2026 non-classifier research), harden the existing deterministic prompt-injection
boundaries from that research, and produce an audit-readiness package that maps
Peergent's controls and residuals to OWASP LLM01:2026 / Agents Rule of Two / design
patterns, without claiming the external audit or M4 exit gate is complete.

**Research inputs (Dec 2026):** OWASP LLM01:2026 Prompt Injection (architectural
defense rather than interceptive; Rule of Two floor; deterministic policy engine;
human confirmation; provenance labeling; invisible-character handling; MCP/tool
integrity), Meta Agents Rule of Two (2025-10-31), Google DeepMind CaMeL, Design
Patterns for Securing LLM Agents against Prompt Injections (arXiv 2506.08837),
OWASP AI Agent Security Cheat Sheet, Progent/ToolFence/APEX/TokenTaint/FIDES research,
and 2026 open-source classifier benchmark evidence (documented in the memo).

**Approach chosen (and alternatives):**
- **Chosen:** retain deterministic/architectural controls; classifier stays NOT shipped
  (explicitly deferred/out of current scope; no model weights/sidecar/dependency/UX
  friction); add two low-risk defense-in-depth improvements already proven in the
  research: (a) sanitize untrusted peer content rendered into model prompts (strip
  invisible/bidi/tag/variation-selector characters, normalize controls), and (b) replace
  broker's static prompt-injection delimiters with per-run random nonce delimiters
  matching ACP. Produce research memo + audit-readiness binder + decision docs.
- **Rejected:** adding a local classifier sidecar (heavier/ops/UX false positives; 2026
  benchmark evidence inconclusive for multilingual/indirect); implementing full
  CaMeL/FIDES per-value IFC now (large rewrite, utility/token cost; tool surface is
  still small); starting M5 product work before M4 audit closure.

## Task 0 — Research memo and classifier decision record
- Create `docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md` with
  sources, evidence, comparisons (pros/cons), Peergent mapping, gaps, and the explicit
  decision (classifier deferred/out of scope for now; revisit criteria).
- Record decision in ledger; update plan status.

## Task 1 — Prompt-boundary hardening (TDD)
- Failing tests first:
  - core unit/integration test for shared `sanitize_untrusted_prompt_text` (preserve
    normal multilingual text; normalize CRLF/CR to LF; replace other controls with `?`;
    strip bidi/zero-width/variation-selector/tag/format characters; line/paragraph
    separators → `\n`).
  - broker/reviewer/ACP-facing rendered peer text sanitized (`render_parts_for_prompt`);
    reviewer input sanitized; direct helper tests.
  - broker prompt uses per-run random nonce in both BEGIN/END untrusted peer markers
    (matching ACP), and two runs get different nonces; peer-supplied old static marker
    cannot close the nonce boundary.
- Implement:
  - `peergent_core::inbound::sanitize_untrusted_prompt_text` exported from core.
  - `crates/peergent/src/broker.rs::render_parts_for_prompt` applies it before
    truncation (covers broker prompt, auto-draft, reviewer peer text, ACP peer text).
  - `crates/peergent-llm/src/reviewer.rs` sanitizes `peer_message_untrusted` before
    serialization (check exact prompt anchor tests still pass for normal text).
  - `crates/peergent-llm/src/broker.rs` generates `uuid` v4 simple per-run nonce for
    markers; add `uuid` workspace dep to peergent-llm; update `llm_contract` and
    `inbound_defense_flow` marker assertions; add nonce/spoof test.
- Update PROTOCOL/THREAT_MODEL notes for sanitized model-bound rendering and random
  nonce delimiters (defense-in-depth; not a security boundary; policy remains
  deterministic). Run targeted tests + clippy/fmt.

## Task 2 — Audit-readiness package
- Create `docs/security/2026-12-30-m4-audit-readiness.md`:
  - Scope/status (branch, commit, workspace version, no tag; M4 exit gate not claimed).
  - Control matrix mapped to OWASP LLM01:2026 items 1–11 and OWASP AI Agent Security
    Cheat Sheet categories; rule-of-two leg map; design-pattern/CaMeL/Progent compare.
  - Evidence index (tests/files/commands/results) and reproducibility commands.
  - Residual risk register + accepted decisions (classifier deferred; macOS ACP
    fail-closed/Phase 1b parked; same-UID; linearization; classical Postbox; n0 relay;
    fuzz/bun lock scope; Windows check blocked locally).
  - External audit readiness: suggested scope/questions, artifact index, known
    non-claims; bug-bounty prep note.
  - Honest gaps/next actions (no fake claims).

## Task 3 — Docs and ledger sync
- Update ROADMAP (M4 item 2 classifier decision; gate wording: classifier explicitly
  deferred/out of scope for current M4 scope, still external audit/Phase 1b/Windows
  open; no gate/tag claim), THREAT_MODEL, PROTOCOL, SECURITY, README, CHANGELOG,
  red-team exit report (`docs/security/2026-12-30-redteam-m4-exit.md`), and progress
  ledger links. Add research memo + audit-readiness to link check. Ensure no stale
  "classifier deferred until evidence warrants separate optional spec/plugin" claims
  conflict with the new explicit decision.

## Task 4 — Independent adversarial review + delta
- Two read-only subagents: security/code review of prompt-boundary hardening (no
  bypass/regression, sanitization conservative, nonce correctness, tests meaningful,
  no new deps/warnings); docs/audit-readiness review (truthfulness vs code, stale
  claims/links, overclaims, OWASP mapping accuracy, residual completeness).
- Fix Critical/Important + reasonable Minors with tests/docs; delta re-review to
  APPROVE from both.

## Task 5 — Final gates, commit (no tag), push, CI
- `cargo fmt --all -- --check`; clippy local + `+1.101.0` all-targets `-D warnings`.
- Workspace debug + release tests (expect 0 failed/warnings; record counts).
- Web frozen install/typecheck/vitest/build/e2e only if frontend/embedded web affected
  (record result); asset fallback/real; adapter smoke; check_links; cargo deny; cargo
  tree normal no test-support; rusqlite/sqlite version; diff/secret/whitespace/unsafe
  scans; windows cross-check documented as blocked if toolchain absent.
- Stage all (revert e2e screenshot churn if produced), commit
  `docs(m4): record non-classifier defense decision and audit readiness` (or feat for
  prompt-boundary hardening), no tag, push `m4-security-hardening`, watch PR #1 CI
  jobs green; update ledger; final Indonesian report with evidence/pros-cons/residuals.
