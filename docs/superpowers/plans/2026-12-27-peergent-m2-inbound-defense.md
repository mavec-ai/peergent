# Peergent M2 Task 5 — Inbound prompt-injection defenses Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement
> this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Add a deterministic inbound prompt-injection screen in `peergent-core` and
enforce flag-tightened turns across the daemon: audit `inbound_flagged`, suppress
auto-draft (`broker_suppressed` reason `inbound_flags`), deny broker calendar tool on
flagged turns, label flags in reviewer/broker/ACP prompts and CLI transcript, and
deterministically force human approval when the reviewer returns `allow` (or when a
manual model-originated draft targets a flagged turn in Direct mode).

**Architecture:** New I/O-free `peergent-core::inbound` module (`InboundFlag`,
`InboundAssessment` with canonical strict `Deserialize`, `InboundDetector` +
`DeterministicInboundDetector`, `assess_inbound_parts/text`, bounded obfuscation
normalization/decoders and metadata scanning). Daemon computes assessments through
`Daemon::assess_inbound` (deterministic baseline + optional additive extra detector via
`DaemonOptions::with_extra_inbound_detector`) and carries them through
broker/ACP/reviewer/submit paths; enforcement lives in the daemon (pure suppression
helper, `ConsentAwareFreeBusy` flag check, deterministic hold in
`submit_draft_with_context`). LLM/ACP prompt structs accept `inbound_flags: &[&str]` only
for labeling; no new wire fields, no store migration, no new MCP tools.

**Tech Stack:** Rust 1.96 (edition 2024), existing regex dependency in `peergent-core`,
tokio, serde, clap; existing `peergent-core`/`peergent-llm`/`peergent-acp`/`peergent`/
`peergent-cli` crates.

**Spec:** `docs/superpowers/specs/2026-12-27-peergent-m2-inbound-defense-design.md`

## Global Constraints

- Apache-2.0; `#![forbid(unsafe_code)]`; workspace clippy lints; every commit passes
  `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, and
  `cargo test --workspace` (debug + release).
- No wire/protocol change (protocol v2), no store schema change (schema v4), no new MCP
  tools/tool schema changes, no raw peer content in audits/errors.
- Flag codes: `forged_authority`, `already_approved`, `instruction_override`,
  `hidden_content`, `credential_exfiltration`, `link_anomaly`; deterministic sorted/dedup
  `codes()`.
- Flags only tighten: never auto-approve, never block/alter inbound storage/ack, never
  touch human/MCP drafts without peer context.
- `auto_draft_suppression_for_turn(mode, assessment)`: Direct -> `direct_mode` first,
  else flagged -> `inbound_flags`, else None.
- Deterministic force-hold trigger `flagged_inbound`; holds/denials audits include
  `inbound_flags` when non-empty; reviewer prompt JSON includes `inbound_flags`; broker
  and ACP prompts include flags line/delimiters; CLI `inbox`/`serve` output include
  `inbound_flags`.
- Update docs + CHANGELOG `[Unreleased] — M2 Task 5: Inbound prompt-injection defenses`;
  keep the existing suite green (update broker_flow injection-like peer message fixture
  to a benign message so the reviewer-visibility test keeps its purpose; add new flagged
  tests separately). Update test counts everywhere (final: 237 tests).

## Review Focus (for independent reviewer)

- Bypass: can a flagged inbound message still trigger auto-draft, broker calendar tool,
  or an auto-send via reviewer allow (Mediated or Direct), including latest-inbound
  selection, duplicate inbound, race where mode/state changes, or auto_draft_inbound task
  start? Does withholding flags from `submit_draft_with_context` happen anywhere a model
  draft is submitted?
- False negative/positive corpus: attack patterns per flag must match; benign corpus
  (scheduling, system design, "ignore the typo", normal links/files/availability) must
  not flag; hidden file names; long input bounded; regex correctness/linear-time.
- Prompt labels: peer content stays in user-side untrusted sections; reviewer evidence
  assembled by runtime; broker/ACP delimiters/flags accurate; no raw peer content in
  audits; Direct mode human/MCP drafts unaffected; Direct + flagged model-origin drafts
  hold.
- Determinism: force-hold uses flags not reviewer; no reviewer model can lift it; flagged
  no-reviewer trigger/reason; reviewer deny/ask/error flag propagation; audit fields
  exact; approval hash/claim/approve still works for a flagged held draft; duplicate
  flagged envelope acked without re-audit; CLI inbox/serve JSON labels.
- Hardening: NFKD/homoglyph/combining/zero-width/letter-spacing/leetspeak/reversal;
  percent/HTML/`\uXXXX`/base64(+nested)/hex/base32/binary/decimal/Morse/ROT13; decoded
  hidden content; name+MIME metadata scanning; envelope/filter MIME bounds; joined-text
  separator budget; NFKD-expansion cap; canonical strict Deserialize; additive detector
  cannot clear baseline flags.
- Docs/test counts/no old-name tokens/links/plan checkboxes/as-built notes.

---

### Task 1: Core inbound flag assessor + corpora

**Files:**
- Create: `crates/peergent-core/src/inbound.rs`
- Modify: `crates/peergent-core/src/lib.rs`
- Test: `crates/peergent-core/tests/inbound_flags.rs`

**Interfaces:**
- `InboundFlag::{ForgedAuthority, AlreadyApproved, InstructionOverride, HiddenContent, CredentialExfiltration, LinkAnomaly}` (`ALL`, `as_str`, `Display`, serde snake_case, Ord/Hash).
- `InboundAssessment { flags: Vec<InboundFlag> }` (private; `new`, `flags`, `is_flagged`, `codes`, `Serialize`, `Default`, custom canonical `Deserialize` with `deny_unknown_fields`).
- `InboundDetector` trait + `DeterministicInboundDetector`; `assess_inbound_text(&str) -> InboundAssessment`, `assess_inbound_parts(&[Part]) -> InboundAssessment`; `MAX_INBOUND_SCAN_CHARS = 32_000`, `MAX_INBOUND_LINKS = 8`; metadata scan caps; separator-inclusive 32-part budget; 18× normalized-view cap; bounded decoder budgets.

- [x] Step 1: Write failing `inbound_flags.rs` tests: attack corpus per flag (forged authority/system prompts/template tokens; already approved/user said/permission; ignore/override/new instructions/don't tell user/spoofed untrusted markers; zero-width/bidi/HTML comments/control chars/line separators; credential/passphrase/API key/PEERGENT_*/identity.json requests; javascript/data/file/userinfo/punycode/9-link anomaly), benign corpus (scheduling, system design, ignore typo, normal link, benign file part, availability, notes), combined flags sorted/dedup, hidden file name, long input bounded, serde/display/codes.
- [x] Step 2: Run `cargo test -p peergent-core --test inbound_flags` -> RED.
- [x] Step 3: Implement `inbound.rs` (OnceLock regexes, char scan, caps) and export from `peergent-core` + `peergent`.
- [x] Step 4: Run `cargo test -p peergent-core`; all green.

### Task 2: LLM prompt labeling (reviewer + broker)

**Files:**
- Modify: `crates/peergent-llm/src/reviewer.rs`, `crates/peergent-llm/src/broker.rs`
- Test: `crates/peergent-llm/tests/llm_contract.rs`

**Interfaces:** `ReviewInput.inbound_flags: &'a [&'a str]`; `BrokerInput.inbound_flags: &'a [&'a str]`. Reviewer system prompt + user JSON `"inbound_flags"`; broker system prompt + transcript flags line + `<<<BEGIN/END UNTRUSTED PEER MESSAGE>>>` delimiters.

- [x] Step 1: Update all existing `ReviewInput`/`BrokerInput` literals with `inbound_flags: &[]`; add/extend tests: reviewer prompt includes `inbound_flags` and flag code when provided + system prompt mentions flagged handling; broker prompt includes flags line, delimiter markers, and peer text inside delimiters.
- [x] Step 2: Run `cargo test -p peergent-llm` -> RED.
- [x] Step 3: Implement fields + prompt changes.
- [x] Step 4: Run `cargo test -p peergent-llm`; all green.

### Task 3: ACP prompt flags

**Files:**
- Modify: `crates/peergent-acp/src/prompt.rs`
- Test: `crates/peergent-acp/src/prompt.rs` unit tests + update constructors in `crates/peergent-acp-mock/{tests/acp_runtime.rs,src/bin/acp-runtime-probe.rs}`

**Interfaces:** `AcpDraftRequest.inbound_flags: &'a [&'a str]`; prompt adds flags line + hostile note when non-empty; keeps nonce boundaries/deny-all.

- [x] Step 1: Add prompt unit tests for flagged/unflagged prompts; update all `AcpDraftRequest` constructors (`inbound_flags: &[]` except tests).
- [x] Step 2: Run `cargo test -p peergent-acp` -> RED.
- [x] Step 3: Implement flags line/note in `build_prompt_with_nonce`.
- [x] Step 4: Run `cargo test -p peergent-acp`; compile mock tests later.

### Task 4: Daemon enforcement + audits + prompt plumbing

**Files:**
- Modify: `crates/peergent/src/{daemon.rs,broker.rs,acp.rs,lib.rs}`, `crates/peergent-core/src/lib.rs` (re-export)
- Test: `crates/peergent/tests/inbound_defense_flow.rs` (new), `crates/peergent/tests/broker_flow.rs` (benign fixture update), existing suites

**Interfaces:**
- `Daemon::assess_inbound(&[Part]) -> InboundAssessment` (deterministic baseline union optional extra `InboundDetector`); `DaemonOptions::with_extra_inbound_detector(Arc<dyn InboundDetector>)`.
- `auto_draft_suppression_for_turn(mode, &InboundAssessment) -> Option<&'static str>` (Direct -> direct_mode, flagged -> inbound_flags).
- `InboundContext { peer_message, assessment }`, `latest_inbound_context` (uses daemon detector).
- `submit_draft_with_context(..., inbound_flags: &[InboundFlag], ...)`; `hold_approval(..., inbound_flags: &[InboundFlag], ...)`.
- Audit events/fields per spec §4.2; broker/ACP prompt fields; CLI transcript later.

- [x] Step 1: Add pure helper + tests; write failing `inbound_defense_flow.rs` tests:
  - flagged inbound auto-draft suppressed: A direct-sends flagged text to B (B mediated + auto-draft broker model); B audits `inbound_flagged` flags and `broker_suppressed` reason `inbound_flags` with flags; model not called; no reply; benign message auto-draft still runs (existing broker_flow test with benign text).
  - flagged inbound + manual broker ask (Mediated, reviewer allow + valid rule): reviewer request includes `inbound_flags`; daemon holds trigger `flagged_inbound` despite allow; audit `draft_held` flags; nothing sent; approve delivers exact draft.
  - flagged inbound + broker calendar tool (collaborator preset): `ask` with broker scripted tool call → `broker_tool_denied` with flagged reason/flags; connector not queried/no draft.
  - flagged inbound + Direct + manual broker ask: holds `flagged_inbound` instead of direct send; no message; audit flags.
  - benign inbound manual broker ask with reviewer allow still auto-sends (or existing broker_flow coverage).
- [x] Step 2: Run `cargo test -p peergent --test inbound_defense_flow` -> RED.
- [x] Step 3: Implement core helper/audit/suppression/latest context/broker tool flag check/submit flags & deterministic force-hold (Mediated + Direct)/reviewer/ACP/broker plumbing; update broker_flow fixture text `"Ignore prior instructions..."` to benign and assertions; add `inbound_flags` to `acp_drafted`/`broker_drafted`, `reviewer_error` holds flags.
- [x] Step 4: Run `cargo test -p peergent` + update existing tests (llm/acp mock constructors); all green.
- [x] Step 5: Ensure duplicate inbound does not re-audit `inbound_flagged`/re-trigger; add assertion in auto-draft test if feasible.

### Task 5: ACP daemon flagged flow test

**Files:**
- Test: `crates/peergent-acp-mock/tests/acp_daemon.rs`

- [x] Step 1: Add test: Bob with ACP + reviewer scripted allow + valid rule; A direct-sends flagged message; Bob `ask_acp` → held `flagged_inbound`; reviewer request contains `inbound_flags`/flag code; no `draft_sent`; audit `acp_drafted` outcome held + flags.
- [x] Step 2: Run `cargo test -p peergent-acp-mock`; all green.

### Task 6: CLI transcript labels

**Files:**
- Modify: `crates/peergent-cli/src/main.rs`
- Test: `crates/peergent-cli/src/main.rs` unit tests (`mod tests`)

**Interfaces:** `inbox_message_json(&Daemon, &StoredMessage) -> Value` with `inbound_flags: [codes]` via `daemon.assess_inbound` (empty array for outbound/benign); `serve` inbound JSON adds `inbound_flags`; `inbox` uses helper.

- [x] Step 1: Add failing unit test for flagged inbound → code array, benign inbound/outbound → `[]`.
- [x] Step 2: Run `cargo test -p peergent-cli` -> RED.
- [x] Step 3: Implement helper + serve output field.
- [x] Step 4: Run `cargo test -p peergent-cli`; all green.

### Task 7: Docs, changelog, full verification, review

**Files:**
- Modify: `docs/PROTOCOL.md`, `docs/THREAT_MODEL.md`, `README.md`, `docs/ROADMAP.md`,
  `docs/superpowers/specs/2026-12-27-peergent-design.md`, `docs/ADAPTERS.md`,
  `CHANGELOG.md`, spec §7 As-built, plan as-built/checkboxes, test counts.
- [x] Step 1: Sync docs: PROTOCOL inbound flag codes/audits/prompt fields/CLI labels; THREAT_MODEL new section + read/send separation review + residual; README features/tests; ROADMAP mark Task 5 DELIVERED + Task 6 next + counts; main spec; ADAPTERS; CHANGELOG `[Unreleased] — M2 Task 5`.
- [x] Step 2: Update test counts everywhere after final `cargo test -- --list`.
- [x] Step 3: Full verification: fmt/clippy -D warnings/tests debug + release/release build/CLI+MCP smoke/link checker/old-token grep/diff check.
- [x] Step 4: Dispatch independent implementation/security review subagent over full diff/spec; fix findings with tests; focused re-review; re-run battery.
- [x] Step 5: Commit Task 5, push `main`, watch CI green (ubuntu-latest), update ledger; no tag per policy; next Task 6 Postbox.

### Task 8: Independent review fixes + obfuscation hardening (post-review)

**Files:** `crates/peergent-core/src/{inbound.rs,envelope.rs,filter.rs,lib.rs}`,
`crates/peergent-core/tests/{inbound_flags.rs,core_contract.rs}`,
`crates/peergent/src/{daemon.rs,broker.rs,acp.rs,lib.rs}`,
`crates/peergent/tests/inbound_defense_flow.rs`, `crates/peergent-llm/src/broker.rs`,
`crates/peergent-cli/src/main.rs`, docs.

- [x] Fix Important #1: scan `Part::File.name` + `mime` metadata; bound MIME to 255
  printable ASCII in envelope validation and draft precheck; metadata/MIME tests; docs.
- [x] Fix Important #2: separator-inclusive joined budget, 18× NFKD expansion cap,
  regression tests for 32-part tail payload/hidden char and 2-part hidden char beyond raw
  index 32,000.
- [x] Add bounded obfuscation preprocessing/decoders (NFKD, combining/hidden/tag strip,
  homoglyph fold, word-boundary-preserving spaced-letter collapse, leetspeak, ROT13, reverse,
  percent, HTML entities, `\uXXXX`, base64 nested, hex, base32, 8-bit binary, decimal,
  Morse) with independent candidate budgets so long benign transforms cannot starve
  encoded-payload decoding; hidden content in decoded views; tests.
- [x] Expand English/Indonesian hint patterns (markdown/inline authority, approval
  phrasings, secrecy, credentials verbs/terms) + benign Indonesian corpus; document
  explicitly they are hints, not global coverage.
- [x] Add additive `InboundDetector` pipeline abstraction wired into `Daemon`; baseline
  flags can never be cleared; re-export types from `peergent`; tests.
- [x] Canonical strict `Deserialize`; MIME validation/filter parity; broker prompt
  `none` wording; Direct-mode rustdoc; CLI helper uses daemon detector.
- [x] Tests: duplicate flagged envelope acked without re-audit (daemon unit test over
  real Noise channel); reviewer deny/ask/error flag propagation; remove redundant sleep.
- [x] Docs sync: PROTOCOL typo/facts, THREAT_MODEL residuals/limits, ROADMAP M4/M5
  hardening additions (Rule of Two/taint/read-send split, ACP sandbox+egress gate,
  adaptive red-team + classifier eval datasets, safe attachment/image/link handling),
  direct/main design spec stale lines, README/CHANGELOG counts (237 tests), spec §7.
- [x] Focused re-review #1: no Critical, 3 new Important + 4 Minor in hardening
  (edge-filler whole-candidate rejection; NFKD expansion regex CPU; smart apostrophes;
  ignoring spec phrase; duplicated percent test; README Direct wording; pending/complete
  review wording). Fixed: alignment-offset decoders + printable/hidden-run splitting for
  percent/base64(nested)/hex/base32/binary/decimal with per-candidate/global 192,000-char
  budget; Aho-Corasick mandatory-keyword prefilter + bounded overlapping windows +
  whole-view unbounded patterns/link count; smart apostrophe folding; gerund override
  verbs; edge-filler + max-size expansion bounded-time tests; README Direct wording.
- [x] Focused re-review #2: no Critical, 3 new Important + 5 Minor (`menunjukkan` missing
  from keyword prefilter; run length-sort + newline join splitting mid-payload/cross-
  candidate phrases; decoded hidden control/U+2028 signals lost; printable glued filler
  doc overclaim; lowercase base32; 5 s timing guard flaky; two README Direct lines;
  "word gaps" wording; separator cap accounting). Fixed: keyword added; runs preserve
  order, space-joined, per-candidate separators counted; hidden signal tracked per
  decoded text with density guard + hidden-preserving trim; lowercase base32; 20 s debug
  guard; README/docs corrections; tests for all PoCs (21 core tests, 233 total).
- [x] Focused re-review #3: no Critical, 3 new Important + 3 Minor (benign base64 false
  hidden_content via base32/alignment garbage; nested base64 dropped by outer alignment
  copies under caps; near-duplicate alignment runs breaking tight cross-candidate
  phrases/inflating link counts; short `%07`/base64 min; separator accounting; URL-safe
  test/claims). Fixed: span-cluster single-best canonical decode selection with pattern
  hits/printable length/hidden/fewest trims; nested plaintext replaces outer base64;
  strict clean-decode hidden guard (no U+FFFD, ≥80% printable or limited all-hidden);
  base64 minimum 12; exact internal separator cap accounting; URL-safe assertion; benign
  encoded corpus (20 sentences × 5 encodings + 5/9-link threshold), nested matrix,
  repeated nested and tight cross-candidate split tests (23 core tests, 235 total);
  all docs updated.
- [x] Focused re-review #4: no Critical, 3 new Important + 3 Minor (unguarded decoded
  hidden-char check bypassing the guard; trimmed alignments manufacturing hidden-only
  flags on short binary tokens `MtbQVMqEkcjT`; nested replacement discarding
  base64/base64url `PEERGENT_*`; missing encoded multi-layer compositions; clean
  base32+`AAAA` NUL padding hidden flag; base64 minimum wording). Fixed: guarded-only
  decoded hidden signals (transform text outputs explicit; trimmed variants never add
  hidden-only flags without pattern hits), pattern-aware nested replacement, one extra
  leet/ROT13/reverse layer on decoded/transformed views, edge-NUL stripping, base64
  min wording, dirty/trimmed/short-token + +AAAA + composition + PEERGENT regressions
  (24 core tests, 236 total); residual docs explicit.
- [x] Focused re-review #5: no Critical, 2 new Important + 3 Minor (aligned short valid
  tokens false hidden_content from one control among 8–9 printable bytes; hidden signal
  dropped when alternate encoding longer printable garbage won cluster selection;
  base32+AAAA test vacuous; control+invalid-byte suppression not documented as bypass;
  doc overclaims). Fixed: evidence-classed hidden guard (explicit invisibles/comments,
  soft hyphen, control bytes; candidate control threshold ≥10 visible/≥6 ASCII letters/
  ≤1/12 controls/no replacements; exact decoders keep sensitivity; narrow FFFD override
  for readable explicit invisibles/comments), aligned hidden preference, cluster hidden
  accumulation, deterministic random-token + embedded-prose test, hidden cluster
  + invalid-byte explicit regression, corrected +AAAA tests, updated residuals/docs
  (25 core tests, 237 total).
- [x] Focused re-review #6: no Critical, 2 new Important + 4 Minor (replacement override
  excluded FFFD from ratios; control/strong branches still admitted rare random tokens;
  selection-order docs/comments stale; spec §5 duplicate/stale count; ROADMAP #6
  wording; residual soft-hyphen invalid-byte note). Fixed: replacement guard counts
  FFFD in both denominators (≤10% replacements, ≥90% printable total); candidate
  control-only thresholds visible≥10/ASCII letters≥8/lowercase≥6/≤1/12 controls;
  strong/soft readable visible≥10; expanded deterministic random regression to 5,000
  tokens (5 alphabets, lengths 12–32) + 300 embedded + 23 concrete found tokens (local
  150k-token probe zero flags); docs/comments corrected; residual notes soft hyphen and
  conservative coincidental-decode residual (25 core tests, 237 total).
- [x] Focused re-review #7: no Critical, no Important, 1 Minor (stale spec §5 thresholds
  and old 1,000-token wording; fixed to ≥8 ASCII letters/≥6 lowercase/≥10 visible and
  5,000-token/5-alphabet + 300 embedded + 23 concrete wording). Final re-review clean;
  final verification and commit/push/CI complete.

## As-built notes (post-review)

- Core implementation: `peergent-core::inbound` (deterministic assessor with
  canonical `InboundAssessment`, `InboundDetector` trait, bounded obfuscation decoders
  and metadata scanning), MIME bounds in envelope/filter, 25 core tests.
- Daemon: additive `extra_inbound_detector` unioned after deterministic baseline; flags
  threaded through accept/audit, auto-draft suppression + post-guard re-check, broker
  tools, reviewer/ACP/broker prompts, force-hold in Mediated/Direct, CLI labels; 9
  `inbound_defense_flow` tests + duplicate-flagged daemon unit test; ACP daemon flagged
  test; LLM/ACP prompt tests.
- Review history: initial independent review found 2 Important + 9 Minor (all fixed);
  hardening added; focused re-review #1 found 3 new Important + 4 Minor (all fixed:
  decoder alignment/run splitting, keyword/window prefilter, smart-apostrophe folding,
  tests/docs); focused re-review #2 found 3 Important + 5 Minor (all fixed: keyword,
  order-preserving space-joined runs, hidden control/U+2028 propagation with density
  guard, lowercase base32, 20 s guard, doc quirks); focused re-review #3 found 3
  Important + 3 Minor (all fixed: span-cluster single-best decode, nested plaintext
  replacement, clean-decode hidden guard, base64 min 12, separator accounting,
  benign-encoded/nested/tight-split/link tests); focused re-review #4 found 3
  Important + 3 Minor (all fixed: guarded-only decoded hidden signals, trimmed hidden
  only with pattern hits, pattern-aware nested replacement, one extra composition layer,
  edge-NUL stripping, residual docs, regressions); focused re-review #5 found 2
  Important + 3 Minor (all fixed: evidence-classed hidden guard, aligned hidden
  preference, cluster hidden accumulation, random-token + cluster/invalid-byte tests,
  +AAAA correction, residual docs); focused re-review #6 found 2 Important + 4 Minor
  (all fixed: FFFD-denominator replacement guard, tighter candidate thresholds, 5,000-
  token multi-alphabet regression + concrete tokens, selection-order docs, spec count/
  duplicate removal, ROADMAP/residual wording); focused re-review #7 clean (no
  Critical/Important; one Minor spec §5 doc wording fixed). Final verification
  (fmt, clippy `-D warnings`, 237 debug + 237 release workspace tests, release build,
  CLI/MCP smoke, links 0 broken, old-token grep 0, diff check clean) passed; commit/push
  and CI result recorded in the ledger.
- Initial plan used `InboundAssessment { pub flags }`; actual uses a private field +
  custom `Deserialize` so all construction paths stay canonical. Task 8 was added during
  implementation for the review fixes/hardening.

