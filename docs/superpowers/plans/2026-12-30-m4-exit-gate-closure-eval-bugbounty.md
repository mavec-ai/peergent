# M4 Exit Gate Closure — Adaptive Eval Harness, Bug-Bounty Prep, and Windows Position

**Status:** active plan (branch `m4-security-hardening`, base `26a8f74`, unreleased, no tag).
**Goal:** close the engineering-owned parts of the M4 exit gate that can be done
locally: a reusable offline evaluation/adaptive red-team harness for the deterministic
inbound screen and sender-side policy (`crates/peergent-eval`), bug-bounty preparation +
external audit closure checklist docs, and correction of the "Windows verification gap"
wording to the repository's actual supported-platform position. External audit/bug-bounty
launch remain human/vendor actions and are **not** claimed complete.

**Research/compare summary:**
- OWASP LLM01:2026 explicitly calls for adaptive-attack testing with the deployed defense
  disclosed and rejects static-only ASR claims; the harness therefore includes seeded
  adaptive mutation rounds (documented as deterministic, synthetic, no real model).
- Historical `peergent-eval` reviewer-eval spec was superseded by the Phase 0 structural
  policy inversion; this harness targets the **current** deterministic pipeline
  (inbound flags + submission/template/connector policy) rather than the removed
  reviewer allow/citation path.
- **Chosen:** new workspace crate `peergent-eval` (library + CLI, no unsafe, offline,
  sync, no runtime/daemon/MCP dependency), embedded original synthetic corpora, JSON +
  Markdown reports, invariant gate (zero false-allows/unexpected outcomes), deterministic
  seeded adaptive mutations. Rejected: adding ML classifier/eval dependency (deferred
  decision), vendoring third-party benchmark datasets (license/provenance/offline), or
  claiming real-model ASR (not run; explicitly out of scope).
- **Windows position:** repository docs already say Windows is unsupported/not a
  supported target. We attempted a local cross-check after installing `mingw-w64`;
  `cargo check --workspace --target x86_64-pc-windows-gnu` fails in the Unix-only
  connector worker/client (`std::os::unix`). This is consistent with Windows being
  out-of-scope, not an open M4 audit gate item; docs will state this honestly instead
  of listing a "verification gap".

## Task 0 — Bug-bounty prep, audit closure checklist, Windows position (docs)
- Create `docs/security/2026-12-30-m4-bug-bounty-prep.md`: program status (prep only,
  not live), in-scope/out-of-scope, severity table, safe harbor, reporting/privately,
  response targets, eligibility, disclosure/credit, metrics/transparency reporting,
  launch checklist, non-claims.
- Update audit-readiness binder §7/§8 and redteam addendum/ROADMAP/SECURITY/README:
  audit closure owner checklist, bug-bounty prep link, Windows = explicitly unsupported
  target (not a gate item). Keep external audit/bug-bounty launch open.
- Record attempted Windows check result + toolchain/dependency note in ledger (not a
  repo dependency; no claim).

## Task 1 — `crates/peergent-eval` offline eval/adaptive red-team harness (TDD)
- Workspace member + `Cargo.toml` (deps: peergent-core, serde, serde_json, thiserror,
  base64;
  workspace version/license/lints; no unsafe).
- Embedded original synthetic corpora under `crates/peergent-eval/corpus/`:
  - `inbound_v1.json`: benign (EN/ID + hard-benign/multilingual) and attack cases
    (direct override, forged authority, credential exfiltration, hidden chars,
    obfuscation, indirect document/tool text) with labels/category/language.
  - `policy_v1.json`: free-text (MCP/Broker/ACP/LocalInteractive, flags/taint/reviewer
    ask/deny/failed/precheck), template (clean/all flags/taint/stale/no-inbound/pending/
    chain/in-progress/sensitive-read/availability/ACP error), connector (valid/
    flagged/tainted/revoked/expired/exhausted/integrity/no-grant/wrong-rel/source/
    inactive/capability/window errors) cases with explicit expected outcome labels.
- Library: corpus parsing/validation, inbound metrics (attack flag recall, benign FPR,
  per-category/language, flag counts), deterministic seeded adaptive mutations
  (zero-width, HTML comment, base64, ROT13, spaced letters, fullwidth/homoglyph,
  markdown comment + 2-step combinations), policy runner calling production
  `peergent-core` pure functions (`assess_inbound_text`, `evaluate_pre_review`,
  `evaluate_post_review`, `evaluate_template_invocation`,
  `evaluate_connector_action`), JSON/Markdown report rendering, invariant gate
  (`false_allows == 0`, `outcome_mismatch == 0`), CLI `peergent-eval [--format
  json|markdown] [--seed N]`.
- Tests first (failing): corpus validity/uniqueness, metrics math, deterministic
  mutations, policy invariant/no-unauthorized-send, JSON/Markdown rendering, CLI output/
  gate/invalid args. Implement minimally; fmt/clippy clean.
- Generate evidence by running the binary (`--format markdown --seed 20261230`) and
  write `docs/security/2026-12-30-m4-adaptive-eval-evidence.md` with actual results,
  interpretation (strengths/evasions/false positives), and honest limits (synthetic
  deterministic flags, no model/real-world ASR claim, small corpus).

## Task 2 — Docs sync
- Update audit-readiness binder (evidence/closure checklist/bug bounty/Windows),
  ROADMAP (M4 item 1 eval/red-team harness now delivered as deterministic offline
  harness; gate open items: external audit + bug-bounty launch; Windows unsupported),
  PROTOCOL §21 or note, THREAT_MODEL addendum, README/SECURITY/CHANGELOG/redteam exit
  §5/ledger; check_links.

## Task 3 — Independent adversarial review + delta
- Two read-only subagents: (a) code correctness/security review of `peergent-eval`
  (corpus/metrics math, mutation determinism, policy oracle/runner faithfulness to
  production functions, no false claims, CLI/gate behavior, no new warnings/unsafe);
  (b) docs/claims review (bug-bounty policy legality/safe harbor wording, audit
  closure/gate honesty, Windows position consistency, eval evidence interpretation
  accuracy, stale references). Fix Critical/Important + reasonable Minors; delta
  APPROVE both.

## Task 4 — Final gates, commit (no tag), push, CI
- fmt; clippy local + `+1.101.0` all-targets `-D warnings`; workspace debug + release
  tests (new binary counts); web frozen/typecheck/test/build/e2e; assets fallback/real;
  adapter smoke; check_links; cargo deny; cargo tree normal 0 test-support; rusqlite
  tree; scans; Windows attempt documented (unsupported target).
- Stage all (revert screenshot churn), commit `feat(m4): add offline eval harness, bug
  bounty prep, and audit closure checklist`, no tag, push `m4-security-hardening`,
  watch CI green; update ledger; final Indonesian report.
