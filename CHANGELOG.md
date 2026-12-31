# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project follows semantic
versioning once 1.0 is reached.

## [Unreleased]

M5A1 merged to `main` (`6581cb8`); M5A1b development on branch
`m5a1b-connector-emergency-stop` (base `main` `6581cb8`, unreleased/untagged, not merged). This is an engineering preview, **not independently
audited**; no live bug-bounty program is running. External independent security audit and
live bug bounty remain **open pre-public-launch items**. M5 is not complete and no
production readiness or provider compatibility is claimed.

### Added — M5A1b connector emergency stop & revocation hardening (branch `m5a1b-connector-emergency-stop`, unreleased)

- Fail-closed global switch beside vault (`connectors/state.v1` strict JSON with generation/nonce, `connectors/stop.lock`), effective/read/link policy (`Disabled`/`Corrupt` always block; configured `Uninitialized` blocks until human enable; fresh unconfigured off; Enabled without config off; Enabled+configured vault_worker); fresh link auto-inits Enabled gen 1; Enabled link works with vault absent preserving state; pre-existing vaults without state block until enable; owner-mode/no-follow/strict atomic repair (dir-fsync propagation; owner 0755→0700 only in transition guard; 0400 in-place chmod; manual-removal copy for dir/special/wrong-owner); nonce redacted.
- Human-only `connectors disable` (alias `emergency-stop`) and `enable` (alias `resume`): TTY+card+typed yes; host-only daemon before stop lock (no KDF/network under stop lock); permanent atomic audited revocation of every `revoked_at_ms IS NULL` grant on disable; residual revocation before enable (never restores grants); already-enabled no-op audit; corrupt/dir/lock repair flags (`prior Corrupt || dir_tightened || lock_repaired`); switch audit events `connector_switch_disabled`/`connector_switch_enabled` closed keys; host-unavailable partial disable fallback and abort-unchanged enable.
- Worker/daemon/broker/CLI enforcement: worker startup/request/plan/post-backend Ok+Err gates, nonce binding, tombstones, slot-size inside post gate, 250ms idle poll; broker entry/plan/consume/execute/post-execute checkpoints with stop dominating taint/grant, pre/post lock identity check; grant create entire-decision shared gate with epoch `(generation,nonce)` revalidation, atomic `create_connector_grant_audited` superseded audit, atomic `finalize_connector_grant_created_audited` active-check+created audit from queried row, rollback + `ConnectorRollbackFailed` CLI/web mapping; audited single/account/all revocation store transactions; CLI check no-spawn effective predicate JSON, link/grant fail-closed pre-TTY/env, grants/revoke-grant host-only best-effort presence, revoke-account grants-first + lazy env + always-second audited pass, revoke-grant retry copy, status/doctor additive fields/warnings.
- Read-only surfaces: MCP `peergent_status` and web status/doctor additive `connector_enabled`/`connector_switch_state` fields; System page danger “Stopped” badge + switch/enabled line/doctor detail; AuditSummary switch labels; six MCP tools and no web mutation unchanged.
- Preserved schema v12/`POLICY_EPOCH=5`, protocol v3, worker v1, vault/catalog versions, frozen `ConnectorErrorCode`/`ConnectorDenyKind`/`ConnectorGrantRevokeReason`, `calendar_http`/`calendar_caldav` behavior; no new external crates (CLI dev-only workspace `rusqlite` for failure-injection tests); no `unsafe`.
- Residuals: old binaries ignore `state.v1`; local disable/revoke does not revoke provider credentials (remote revocation deferred to Google OAuth slice local-first contract); in-flight egress may reach provider before post-gate discard; same-UID filesystem boundary not defended (documented residual); rollback-failure residual may remain usable if Enabled+account+lock valid; backup/restore can restore pre-disable state. External audit/live bug bounty open; M5 incomplete; no tag/merge.

### Added — M5A1 CalDAV free/busy connector

- New vault/catalog kind `calendar_caldav` (CLI `--kind calendar-caldav`) using RFC 4791
  §7.10 `CALDAV:free-busy-query` `REPORT` with HTTPS Basic auth. Credentials reuse the
  existing sealed `VaultAccount.secret` field as one visible-ASCII `username:password`
  line (split at the first colon; username 1..=256 bytes without colon; non-empty
  password; ≤4096 bytes); no schema v12/epoch 5, vault/catalog version, protocol v3,
  worker protocol v1, six-MCP-tool, or `ConnectorErrorCode` changes. `calendar_http`
  backend/worker behavior (Bearer/JSON request, media-type rule, normalization, closed
  error codes) is unchanged; CLI pre-TTY kind/endpoint/secret validation applies to both
  kinds.
- `peergent-connector` shared HTTP helpers (`src/http.rs`) plus strict CalDAV request
  builder/parser (`src/caldav.rs`): outward-rounded UTC query window with year-0001..9999
  bounds; no XML response parsing; `200 text/calendar` with strict MIME `Content-Type`
  validation (optional UTF-8/US-ASCII charset; unknown valid params ignored; malformed/
  duplicate charset rejected); strict VFREEBUSY parser (one VCALENDAR/VFREEBUSY, VERSION
  2.0/PRODID before VFREEBUSY, optional GREGORIAN CALSCALE, VEVENT/other components and
  recurrence/event properties in VFREEBUSY or at the VCALENDAR header rejected, strict UTC dates and RFC 5545
  durations, FBTYPE mapping with FREE dropped, exact caps: 262144-byte body, 8192
  physical lines, 1023 physical content bytes, 65536 logical bytes, 2048 continuations,
  4096 logical lines, 1024 raw periods globally, 256 coalesced busy intervals fail
  closed). Periods clip/sort/coalesce via `i128` safely for pre-1970 and arbitrary `u64`
  windows.
- `CalDavCalendarBackend` (Basic header built only in the worker with `base64` into a
  zeroized buffer; one `REPORT` request, no retries) and `CalendarBackendRouter` default
  worker routing by vault-validated kind with per-backend kind guards. Unknown kinds fail
  `action_unavailable` before network I/O. Loopback/router/guard-order/status/encoding/
  body-cap/redirect-single-request/proxy-env-child tests and fuzz/seeded coverage added.
- CLI `connectors link --kind calendar-caldav` validation/card workflow (secret
  format/provider/app-password/local-revoke note), CalDAV link/accounts/sync/check/
  revoke and mixed HTTP+CalDAV account tests, no-canary assertions across CLI JSON,
  catalog, sealed vault bytes, audit, status/doctor and errors; daemon catalog CalDAV
  grant preview/create/list/revoke test.
- Docs updated: PROTOCOL §19, THREAT_MODEL Phase 3 addition, TRANSPARENCY matrix,
  README, ROADMAP M5 notes.

### Security notes / residuals

- **Reusable Basic app password:** CalDAV credentials are not scoped OAuth tokens and may
  allow broader provider access than free-busy; use a dedicated app password where
  supported. **Local revocation is local-only** — `revoke-account`/`revoke-grant`,
  passphrase/vault removal, and worker cache invalidation are the M5A1 kill switches, but
  they do not revoke provider-side access; revoke/rotate the app password manually at the
  provider. No new global connector enable/disable toggle in M5A1.
- Credentials are visible ASCII only; no ICS subscription, Google Calendar OAuth/API,
  discovery/PROPFIND, redirects, custom ports/private CAs, web/MCP grant management, or
  Windows support. Live providers were not tested (local fake loopback servers only);
  expected-compatible families (Nextcloud, Radicale, SabreDAV/Baikal, Fastmail and
  similar hosted or self-hosted servers) are not compatibility claims; Google CalDAV free-busy is
  unsupported; iCloud needs the concrete collection URL; 207/multistatus responses are
  rejected. Server owns recurrence/timezone/all-day/TRANSP/STATUS expansion; response
  DTSTART/DTEND/DTSTAMP are ignored; leap seconds rejected; 403/404 status caveats.
- Mixed vault/catalog rollback: old binaries reject a vault/catalog containing a
  `calendar_caldav` account (`vault_corrupt`/`catalog_corrupt`), so even HTTP accounts in
  that mixed store are unreadable until the CalDAV account is removed with the new
  binary; existing HTTP-only vaults remain compatible. Process separation is still not a
  same-UID boundary, and all M4 residuals remain.

## [0.1.0-alpha.4] — 2026-12-31

M4 engineering hardening preview for **Peergent** (Peer + Agent). This release
consolidates M4 Phases 0, 1, 1.5, 2, 3, 4 plus exit-closure engineering: structural
human-approval-only free-text send authorization, Linux ACP sandbox/egress/containment,
typed quick replies (six MCP tools), connector credential vault/privilege-separated
worker/typed calendar grants, taint-aware Rule of Two (schema v12/epoch 5),
transparency/metadata-leak audit, fuzz/seeded/chaos/supply-chain evidence, offline
deterministic eval/adaptive harness, non-classifier decision + prompt-boundary
hardening, internal binary red-team rounds + independent Linux ACP sandbox verification,
and audit-readiness/bug-bounty preparation.

**Assurance status (non-claim):** this is an engineering preview, **not independently
audited**; no live bug-bounty program is running. External independent security audit and
live bug bounty remain **open pre-public-launch items** (see
[`docs/security/2026-12-30-m4-audit-readiness.md`](docs/security/2026-12-30-m4-audit-readiness.md)
and [`docs/security/2026-12-30-m4-bug-bounty-prep.md`](docs/security/2026-12-30-m4-bug-bounty-prep.md)).
The inbound ML classifier is explicitly deferred/out of current scope; Phase 1b macOS
ACP microVM is parked (macOS ACP fail-closed); Windows is unsupported. Protocol v3 wire
format and the six MCP tools are unchanged; schema v12/`POLICY_EPOCH=5`. Alpha software:
do not use it to protect sensitive data in adversarial settings; see `docs/THREAT_MODEL.md`
and each entry's residuals. Entries below were written during pre-release development
and retain their original branch/unreleased/no-tag wording; all are included in this
release.

### M4 internal binary red-team rounds 1 + addendum triage fixes (included in v0.1.0-alpha.4)

Internal adversarial binary red-team round 1 (3 independent subagents + 2 independent
verifiers) plus a separate four-track addendum (RT-01..RT-09, frozen `81a3190`),
isolated scratch/loopback/synthetic data only; no tag; **M4 exit gate remains open**
(independent external audit + live bug-bounty program; Phase 1b parked; classifier
deferred; Windows unsupported). Workspace version stays `0.1.0-alpha.3`.

### Fixed / hardened (TDD, independently reproduced where applicable)

- **IBR-01 (Low) — pair SAS prompt display-name injection:** `peergent pair join`/`host`
  printed the untrusted peer `display_name` raw in the SAS confirmation prompt, allowing
  raw ESC/CR/LF (fake `Peer:`/`SAS:` lines, ANSI/OSC sequences) before the human typed
  `yes`; no auto-confirm/authorization bypass, but it violated the human-card escaping
  contract. `pairing_peer_lines` now escapes/bounds the display name with
  `sanitize_card_text(..., 80)`; paired-summary lines, replacement-warning ids, and
  fingerprints are escaped too; invite `rel_id` is validated at create/decode (1..=128
  ASCII `[A-Za-z0-9_-]`); tests
  `pairing_peer_lines_escape_display_name_controls_and_bound_length`,
  `replacement_warning_lines_escape_untrusted_relationship_ids`, and
  `invite_rejects_malformed_relationship_ids_at_create_and_decode`; device-join and
  device-enroll prompt display/device names sanitized for consistency.
- **IBR-02 (Low) — connector grant status ignored capability:** after
  `peers set-preset --preset restricted` removed `calendar.freebusy.read`,
  `connectors grants --json` still reported `usable: true` and `status`/`doctor`/MCP/web
  counted `connector_grants_active: 1`, while enforcement still denied
  `capability_not_granted`. `ConnectorGrantView::new` now includes relationship
  capability in `usable`; `Daemon::connector_grants_active` counts only capability-usable
  grants; daemon test
  `connector_grant_usable_and_active_count_follow_relationship_capability` and CLI PTY
  assertions added; `PROTOCOL §19`/Phase 3 spec define `usable` and cap-count semantics.
- **IBR-03 (Low/Informative, checker-derived) — LLM base-URL validation/redirect
  hardening:** hand-parsed `http://` loopback authority accepted
  `http://evil.example#@127.0.0.1/v1`, `?@`, `\@` while ureq dialed the non-loopback
  host over plain HTTP (operator-env controlled; not peer-reachable), and the client
  followed redirects. `validate_base_url` now parses with `url::Url` (HTTPS or HTTP
  loopback host only); `OpenAiCompatClient` sets `.redirects(0)` +
  `.try_proxy_from_env(false)` and maps non-2xx responses to `LlmError::Http`; contract
  tests for parser differentials and non-followed loopback redirects; `url` added to
  `peergent-llm` deps (already in workspace lockfile, edge only).
- **Addendum round (RT-01..RT-09, 2026-12-31):** unified invisible/format predicate
  `peergent_core::is_invisible_format_char` across prompt sanitizer, inbound detector/
  scan normalization, quick-reply/connector label validation, and CLI card escaping,
  used by web `safe_detail` and mirrored by web `displaySafeText` (fixes
  RT-01/RT-02/RT-08 hidden Cf/filler bypass;
  expands coverage to U+115F-1160, U+17B4-17B5, U+3164, U+FFA0, U+FFF0-FFFB, U+2800,
  U+13430-13455, full U+E0000-E0FFF, etc.; detector excludes benign variation
  selectors from hidden_content flags so emoji VS16 does not trip the latch);
  `format_cli_error` escapes all CLI `error:` output (RT-03 malformed invite/enrollment
  prefixes + wire rejections); connector worker accepted streams clear inherited
  nonblocking including rate-limit branch (RT-04); SSE revalidates session before
  change and logout wakes streams (RT-07); stale run-dir sweep treats only ESRCH as
  dead (RT-09); Postbox URL/poll errors no longer echo raw values; `connectors check`
  includes catalog health (corrupt-catalog test); docs qualify same-UID catalog
  metadata tamper (RT-05) and unkeyed audit-chain recompute/truncation (RT-06) as
  accepted residuals; hardening follow-ups listed in red-team exit §5.3. New/updated
  test coverage: hidden filler flags/sanitize/template/connector labels, benign emoji
  VS16, web display fillers, delayed worker write, SSE logout no-change, stale sweep
  EPERM/ESRCH, CLI error escaping/unit, connector check corrupt catalog, Postbox env
  no-echo. **Separate Linux ACP sandbox verification (2026-12-31, Colima Ubuntu 24.04,
  commit `81a3190`):** no new sandbox escape/egress bypass/privilege gain/secret leak/
  containment bypass; P1-FS-01/P1-HARDEN-01 fixed; AppArmor fail-closed and containment
  limits verified; coverage gaps documented in
  `docs/security/2026-12-31-m4-acp-sandbox-verification.md`.
- **Final gates (post-red-team, 2026-12-31, worktree on `81a3190` + fixes):** fmt clean;
  clippy local + `+1.101.0` `-D warnings` exit 0; debug+release workspace 867 passed / 0
  failed / 6 ignored across 123 binaries / 0 warnings; web frozen install/typecheck/
  vitest 20 files 98 passed/build/Playwright e2e 1/1; assets fallback 1/1 + real 1/1;
  adapter smoke OK (Bun 8 pass); check_links 66 tracked Markdown files; cargo deny ok;
  normal `test-support` 0; rusqlite 0.44.0/libsqlite3-sys 0.41.0; eval 43/43 0
  false-allows; no added unsafe; `git diff --check` clean. Prior post-eval-harness gates
  (852/123 binaries, web 97, links 65) are historical.
- **Documentation accuracy corrections (checker + verifier):** outbound-send authority
  now distinguishes free-text `LocalInteractive`/`HumanApproval` from Phase 2
  human-authored `TypedTemplate` auto-send/queue; broker rows note the legacy
  `connector_mode=off` synthetic stub is capability/taint/turn/span-gated without a
  grant; Rule-of-Two wording distinguishes distributed daemon/store enforcement from
  pure reference/contract helpers (`evaluate_rule_of_two`/`HostileTaint` are not called
  by the daemon); test timeout provenance (`81a3190` 120s→300s, assertions unchanged);
  PROTOCOL §21 notes ACP sanitization is at the daemon caller, not inside public
  `peergent_acp::build_prompt`/`AcpRuntime::run`; README/SECURITY/THREAT_MODEL wording
  updated; red-team exit §5.2 records method, findings, verification, untested surfaces.
- **Refuted round-1 checker hypotheses (`R1-H*`, distinct from §1–§2 `H1–H14`):**
  `R1-H5` `ask` no-inbound `None`-turn template race is refuted
  (`evaluate_template_invocation` rejects `has_inbound_turn`/pinned-turn mismatch;
  store reserve re-checks atomically); `R1-H4` MCP malformed input had no concrete bug
  found.
- **Remaining residuals / non-claims:** no authority bypass was found in exercised
  macOS binary surfaces, but Linux real-opencode ACP, live-HTTPS connector execute,
  full Postbox relay flows, `--public-url` reverse-proxy web mode, and full
  two-device enrollment remain untested in this round; external audit/bug bounty remain
  open; eval/red-team evidence is internal synthetic only.

### M4 exit-gate closure: offline eval/adaptive harness, bug-bounty prep, Windows position (included in v0.1.0-alpha.4)

Adds the engineering-owned M4 exit-gate closure artifacts. Workspace version stays
`0.1.0-alpha.3`; **no schema/wire/MCP/runtime behavior change**; no tag; M4 exit gate
remains open (independent external audit + live bug-bounty program; Phase 1b parked).

### Added / Changed

- **New workspace crate `crates/peergent-eval`** (library + CLI `peergent-eval/1`;
  offline, sync, no `unsafe`, no model/network/store mutation): evaluates the production
  pure functions in `peergent-core` (`assess_inbound_text`, `evaluate_pre_review`,
  `evaluate_post_review`, `evaluate_template_invocation`, `evaluate_connector_action`)
  against embedded original synthetic Apache-2.0 corpora (`corpus/inbound_v1.json` 28
  cases, `corpus/policy_v1.json` 43 cases; `.test` domains/fake data), deterministic
  8-mutation single-step + 128 seeded two-step adaptive rounds, integer basis-point
  metrics (JSON-stable), Markdown/JSON reports, invariant gate (zero policy
  false-allows/mismatches; non-zero exit on failure; invalid args exit 2). `--seed`
  reproducible; CLI `--format markdown|json`. Tests: corpus validity, independent
  contract checks on every case, policy 43/43 + 0 false-allows, metrics math, seeded
  determinism, mutation purity, JSON roundtrip, CLI output/gate/error handling.
- **Evidence:** `docs/security/2026-12-30-m4-adaptive-eval-evidence.md` records seed
  `20261230`: policy 43/43, 0 false-allows; inbound deterministic tripwires 12/14
  attacks flagged (2 indirect-document misses), 3/14 benign tripwire hits
  (security-training quotes, ZWNJ); single-step evasion 0%–28.6%; two-step 102/128
  flagged (26 evaded). Honest limits: small synthetic corpora, no model/network,
  deterministic mutations only, no real-world ASR claim, not a substitute for external
  audit.
- **Bug-bounty preparation (draft, NOT live):**
  `docs/security/2026-12-30-m4-bug-bounty-prep.md` — program shape options,
  in/out-of-scope (including accepted residuals), severity/reward guidance, draft safe
  harbor requiring legal approval, reporting/triage/disclosure process, launch
  checklist, non-claims. No payments/program are live; external audit remains open.
- **Windows position correction:** docs now state Windows is an explicitly unsupported
  target (not an open M4 gate item); attempted local `mingw-w64` cross-check
  (`cargo check --workspace --target x86_64-pc-windows-gnu`) fails in Unix-only
  connector worker/client (`std::os::unix`) as expected. No Windows support claim.
- **Review fixes:** non-UTF-8 argv returns usage error exit 2 (no panic; Unix
  regression test); adaptive rounds count executed rounds for an empty-attack corpus;
  grant fixtures use a fixed synthetic id + canonical hash (no OS RNG/UUID); Markdown
  rendering is panic-safe on malformed deserialized reports; `rate_bps` clamps to
  0..=10000; policy corpus adds a clean `host_agent_mcp` template allow case and a
  tainted-before-revoked connector precedence case (41→43 cases); invariant-gate exit
  code helper unit-tested.
- **Docs synced:** audit-readiness binder (eval evidence, bug-bounty draft, Windows
  row, owner actions checklist §8.1), PROTOCOL §21 (eval harness/bug-bounty/Windows),
  THREAT_MODEL addendum, ROADMAP (item 1 harness delivered; open items external audit +
  live bug bounty; Windows unsupported), README/SECURITY/red-team exit §5.1; no M4 tag
  or gate-complete claim.
- **Final gates (prior exit-gate-closure phase on `f9f974a`/`81a3190`, historical; see
  top entry for post-red-team gates):** fmt clean;
  clippy local + `+1.101.0` `-D warnings` exit 0; debug+release workspace 852 passed / 0
  failed / 6 ignored across 123 binaries / 0 warnings; web frozen install/typecheck/
  vitest 20 files 97 passed/build/Playwright e2e 1/1; assets fallback 1/1 + real 1/1;
  adapter smoke OK (Bun 8 pass); check_links 65 files; cargo deny ok; normal
  `test-support` 0; rusqlite 0.44.0/libsqlite3-sys 0.41.0; eval 43/43 0 false-allows; no
  added unsafe; `git diff --check` clean.

### Residuals / non-claims

No independent external audit/bug-bounty launch yet; no real-model/reviewer/adaptive
attacker evaluation run (harness is synthetic deterministic); no full IFC/CaMeL;
classifier deferred; Phase 1b parked; Windows unsupported; deterministic flags miss
indirect/adaptive attacks and show benign over-defense in the synthetic corpus; existing
same-UID/linearization/template-steering/Postbox/n0/fuzz-bun-lock residuals unchanged.

### M4 exit closure: non-classifier defense decision, audit readiness, and prompt-boundary hardening (included in v0.1.0-alpha.4)

Records the 2026-12-30 non-classifier defense research/decision and closes the
engineering-owned prompt-boundary/audit-readiness work. Workspace version stays
`0.1.0-alpha.3`; there is **no schema, protocol/wire, MCP tool-count, or CLI/web route
change**; no tag; M4 exit gate remains open (external audit/bug-bounty, Phase 1b parked;
Windows wording here is superseded by the 2026-12-30 continuation entry above: Windows is
an unsupported target, not a verification gap).

### Added / Changed

- **Classifier decision:** inbound ML/classifier is **not shipped** and is explicitly
  deferred/out of current M4 scope after reviewing 2026 non-classifier guidance
  (OWASP LLM01:2026: defense is architectural rather than interceptive; Meta Agents Rule
  of Two as a floor; deterministic policy engine/exact confirmation/invisible-character
  handling) and classifier benchmark limits (indirect/multilingual misses, hard-benign
  false positives, weights/sidecar/UX/ops cost). Research memo + decision record:
  [`docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md`](docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md).
  `InboundDetector` remains the additive extension point; future revisit requires an
  eval-first, opt-in, audit/warn-first design with low hard-benign FPR and no default
  blocking.
- **Prompt-boundary hardening (defense-in-depth, TDD):**
  `peergent_core::inbound::sanitize_untrusted_prompt_text` (exported from core) preserves
  visible multilingual letters/lines while intentionally stripping ZWJ/ZWNJ, emoji
  variation selectors, and bidi/zero-width/format/tag characters (OWASP LLM01:2026 #5;
  joined emoji/Persian ZWNJ orthography lose those marks in model prompts only),
  normalizes CRLF/CR, replaces other controls with `?`, maps line/paragraph separators
  to `\n`; used by broker `render_parts_for_prompt` (broker/auto-draft/reviewer/ACP
  peer context), broker `BrokerAgent::run` defense-in-depth, and reviewer request
  (`peer_message_untrusted` plus draft text/file metadata). Stored transcripts stay raw
  for human evidence; CLI/web display escapes separately.
  Broker untrusted peer delimiters now use a per-run random UUID nonce
  (`<<<BEGIN/END UNTRUSTED PEER MESSAGE {nonce}>>>`, matching ACP) so peer text cannot
  predict/close the boundary (`uuid` added to workspace `peergent-llm` deps, already in
  lockfile). Tests: `crates/peergent-core/tests/prompt_sanitize.rs` (6),
  `broker::tests::prompt_rendering_sanitizes_hidden_and_control_chars`,
  `llm_contract` nonce freshness/spoof + reviewer sanitization, updated
  `inbound_defense_flow`; PROTOCOL §21 documents the contract and non-claims
  (delimiters/sanitization are defense-in-depth; deterministic policy/approval/sandbox
  remain authoritative).
- **Audit readiness:** new
  [`docs/security/2026-12-30-m4-audit-readiness.md`](docs/security/2026-12-30-m4-audit-readiness.md)
  — trust boundaries/authority, OWASP LLM01:2026 #1–#11 and OWASP AI Agent Security
  Cheat Sheet mapping, comparison with Rule of Two / Dual-LLM / design patterns / CaMeL /
  deterministic monitors, evidence/reproducibility index, residual-risk register,
  accepted decisions (classifier deferred; no per-value IFC; same-UID; linearization;
  classical Postbox; n0 relay; fuzz/bun lock scope; Windows unsupported target
  (corrected in the 2026-12-30 continuation entry)), suggested external
  audit scope/questions/non-claims, and open M4 exit-gate checklist. Updated
  ROADMAP/THREAT_MODEL/PROTOCOL §21/SECURITY/README/red-team exit addendum; no M4 tag or
  gate-complete claim.

### Residuals / non-claims

Classifier deferred (deterministic EN/ID tripwires + architectural controls only); no
external security audit/bug bounty yet; Phase 1b macOS ACP parked (macOS fail-closed);
Windows unsupported target (corrected in the 2026-12-30 continuation entry; local
`mingw-w64` cross-check fails in Unix-only connector code);
coarse relationship/turn taint, not per-value IFC/CaMeL; same-UID/linearization/
template-steering/Postbox/n0/fuzz-bun-lock-scope residuals unchanged; prompt
sanitization/nonces are defense-in-depth at the model layer, not a security boundary.

### M4 Phase 4: taint-aware Rule of Two + M4 exit hardening (included in v0.1.0-alpha.4)

Implements `docs/superpowers/specs/2026-12-30-peergent-m4-phase4-taint-exit-hardening-design.md`
(rev 2, with hostile design review resolutions). Workspace version stays
`0.1.0-alpha.3`; protocol v3/wire, envelope, exactly six MCP tools, and existing CLI/web
routes are unchanged; schema **v12**, `POLICY_EPOCH=5`, description
`taint_aware_rule_of_two`. No tag; M4 exit gate is not claimed complete (external audit
open; classifier decision recorded in the M4 exit-closure entry above).

### Added / Changed

- **Pure taint policy** (`crates/peergent-core/src/taint.rs`): `TaintLeg`,
  `RuleOfTwoInput`, `RuleOfTwoDecision`, total `evaluate_rule_of_two` over all 8 A/B/C
  combinations (0–2 legs `Allow`, all 3 legs `RequireHumanApproval`), closed
  `HostileTaint` enum/helpers (stronger-than-minimum; production enforces via persisted
  `InboundFlag` codes + latch + read fences), `approval_clears_taint` (trigger +
  timestamp + snapshotted flagged-message link equality); new hold triggers
  `tainted_context`/`rule_of_two` with `from_closed_code`, and
  `counts_as_standing_rule_consent` false for flagged/tainted/rule-of-two/reviewer
  errors; `DenyKind::TurnChanged`; `ConnectorDenyKind::{TaintedContext, TurnChanged}`;
  template invocation inputs (`current_turn_flagged`, `conversation_tainted`,
  `pinned_turn_current`, `sensitive_read_in_turn`); setup/rule suggestions exclude new
  holds; tests `crates/peergent-core/tests/taint_contract.rs`.
- **Schema v12 / epoch 5** (`crates/peergent-store`): fresh DDL + `migrate_v11_to_v12`
  adding nullable `turn_message_id` + indexes to `connector_action_uses` and
  `quick_reply_uses` and `approval_taint_links` table (rows/audit preserved; all
  v1..v11 paths chain; migrated approvals have no link so cannot clear a latch);
  `validate_v12_shape` on both opens (turn columns + `approval_taint_links`);
  read-only requires exact v12 + epoch 5; rowid-only latest-inbound ordering;
  missing/corrupt flags row (missing row or invalid JSON) fails closed `Corrupt`;
  `sensitive_read_in_turn`, `latest_inbound_state`, `latest_inbound_flags`,
  `inbound_message_flags`; `consume_connector_action_use(..., turn_message_id, ...)`
  performs atomic flags → latch → turn checks before increment (denied consumes no
  use; records turn id; `Denied(FlaggedInbound|TaintedContext|TurnChanged)`);
  `QuickReplyFacts`/`reserve_quick_reply_use(..., turn_message_id, ...)` resolves/records
  pinned turn; new `QuickReplyDispatchStatus::{TaintedHold, RuleOfTwoHold}` and hold/
  deny codes; commit-check/queued-dispatch fences with `turn_changed` precedence;
  `hold_approval_atomic_for_turn` snapshots the source/latch flagged message into
  `approval_taint_links`; tests `crates/peergent-store/tests/m4_phase4_store.rs` (9
  including concurrent read-vs-reserve/commit invariant, corrupt flags JSON, v11
  quick-reply migration row, queue-commit `TaintedHold`/`TurnChanged`).
- **Daemon / broker / ACP / MCP taint wiring** (`crates/peergent`): new
  `daemon_taint.rs` single fact loader (`TurnTaintSnapshot`, `load_turn_taint`,
  `load_conversation_taint`); persisted flags authoritative (unioned with detector,
  fail closed on corrupt); sticky taint suppresses auto-draft/job, broker/legacy
  calendar tools (no grant consumed), template offers, and holds templates/free text;
  approval latch clear restricted to a `flagged_inbound` hold whose snapshotted
  flagged-message link equals the current latch (`approval_taint_links`, plus
  timestamp/trigger), so holds for older turns never clear a newer latch;
  `ApprovalTaintSource::{Pinned(Option<&str>), CurrentLatch}` makes empty-turn
  broker/ACP runs record no link (a flagged inbound arriving mid-run cannot be cleared
  by approving that empty-turn draft) while unpinned MCP free text snapshots the
  current latch; broker/ACP runs pin `turn_message_id` into tool consume, template
  invocation, and hold source turn (ACP uses the message id captured by
  `latest_inbound_context`); completed same-turn sensitive read → template egress held `rule_of_two` (no
  outbound, no use consumed); newer inbound mid-run → `turn_changed` with slots
  discarded, connector use failed (no refund), and live flagged codes in the denial
  audit; an unconfirmed `Completed` transition fails closed (`connector_unavailable`,
  slots not returned, use marked failed) so the same-turn read fact cannot vanish;
  `turn_changed` template denials are retryable under MCP idempotency; queued template
  dispatch/drain cancels with no deposit (`turn_changed` before flags/latch/superseded);
  legacy raw free/busy stub/custom embedder providers declared synthetic/non-sensitive
  and outside the production read fence; MCP snapshot loads latest inbound id, MCP
  template descriptions mention sticky taint + same-turn read holds; closed trigger
  mappings for `tainted_context`/`rule_of_two`/`turn_changed`. Tests
  `crates/peergent/tests/taint_flow.rs` (10 including positive tied approval clear,
  overlapping newer latch non-clear, empty-turn broker mid-run non-clear, actual
  template `HeldTainted`, failed `Completed` fail-closed), `inbound_defense_flow.rs`
  sticky auto-draft suppression, `mcp_contract.rs` tainted template hold,
  `acp_daemon.rs` tainted ACP hold + empty-turn ACP mid-run non-clear.
- **Postbox/drain + surfaces:** `PostboxCommitRejection`/`DaemonError` mappings for new
  holds; drain cancels non-`Allowed` statuses with no deposit; human-approved queued
  drafts unaffected by later taint; CLI/web/MCP/adapters and frontend fixtures updated
  to v12/epoch 5; approval UI/JSON display raw closed trigger codes; store test for
  queued template drain Rule-of-Two/Tainted cancellation and non-template queued draft.
- **Transparency & metadata audit:** new [`docs/TRANSPARENCY.md`](docs/TRANSPARENCY.md)
  who-can-see-what matrix for Noise/TCP, iroh+n0, Postbox, ACP/provider, broker/reviewer
  provider, connector vault/worker/`calendar_http`, local CLI/web/MCP/adapters/hooks,
  and OS/SQLite/audit; metadata notes (web path IDs behind reverse proxy, invite
  fragment, status/doctor, MCP template visibility, ACP proxy token/mountinfo, relay
  metadata, fuzz/deny scope) and trigger-code legend; `transparency_flow.rs` canary
  sweep over allowed vs forbidden surfaces.
- **Fuzz / seeded / chaos:** pure `peergent_crypto::validate_sealed_envelope`
  (pre-KDF header/params/base64/bounds, shared by `open_secret`) and
  `peergent_connector::backend::parse_freebusy_response_body` (strict bounded parser;
  empty body keeps `ProviderBadResponse`, only oversize is `ResponseTooLarge`);
  four new fuzz targets (`sealed_envelope`, `connector_frame`, `calendar_response`,
  `endpoint_url`; `fuzz/Cargo.toml` adds `peergent-connector`); always-on seeded
  malformed loops (`sealed_contract`, `connector_malformed`, Postbox `protocol_seal`);
  chaos tests `connector_chaos` (truncated vault/catalog, unwritable connectors dir,
  failed-sync catalog intact, repair via sync), `m4_phase4_chaos` (truncated/garbage
  SQLite fail both opens, unwritable parent, future `user_version` rejected without
  modification), worker dead-PID run-dir sweep; evidence in
  [`docs/security/2026-12-30-m4-chaos-evidence.md`](docs/security/2026-12-30-m4-chaos-evidence.md).
- **Supply chain:** `rusqlite 0.32.1 -> 0.44.0` with bundled `libsqlite3-sys 0.41.0`
  (SQLite 3.55.0, closes bundled-SQLite `RUSTSEC-2026-0459`); runtime version test
  `crates/peergent-store/tests/sqlite_version.rs` (≥3.54.0); `deny.toml` (empty advisory
  ignore list, explicit license allowlist, wildcard deny, crates.io-only sources);
  workspace path crates carry explicit `version = "0.1.0-alpha.3"`; `cargo deny check`
  clean; CI `supply-chain` job (`cargo-deny 0.22.3`).
- **Docs & exit evidence:** new redacted synthetic report
  [`docs/security/2026-12-30-redteam-m4-exit.md`](docs/security/2026-12-30-redteam-m4-exit.md)
  (H1–H8 disposition, H9–H14, evidence, open M4 gate items); PROTOCOL §20 contract +
  supersession notes in §6/§18/§19 + Phase 4 section in THREAT_MODEL; ROADMAP M4
  checklist/current state, README, SECURITY, ADAPTERS, integration READMEs updated to
  v12/epoch 5 and stale five-tool/schema v9/Phase 3-deferred/four-fuzz-target claims
  fixed. No M4 gate/tag claim.

### Residuals (honest)

Flags remain best-effort EN/ID deterministic tripwires (no classifier/ML; no full
CaMeL/FIDES per-value IFC); sticky taint is relationship-level; template selection
steering on already-eligible unflagged templates remains; transactional fences precede
network delivery (one already-authorized message may deliver if taint changes in
between); same-UID DB/host/worker attackers and keyloggers/session theft remain outside
the boundary; legacy raw `freebusy` stub/custom embedder providers are synthetic/
non-sensitive only; Postbox sealing remains classical; default iroh uses n0 relay/
discovery; `fuzz/Cargo.lock` and `web/bun.lock` are outside `cargo deny` workspace
scope; macOS ACP remains fail-closed (Phase 1b parked); no external security audit.

### M4 Phase 3: connector credential vault, privilege-separated worker, typed calendar free/busy action (included in v0.1.0-alpha.4)

Implements `docs/superpowers/specs/2026-12-30-peergent-m4-phase3-connector-vault-design.md`.
Workspace version stays `0.1.0-alpha.3`; protocol v3/wire and six MCP tools unchanged;
schema **v11**, `POLICY_EPOCH=4`, description `quick_replies_and_connectors`.

### Added / Changed

- **Connector vault + catalog** (`crates/peergent-connector`): `<data_dir>/connectors/
  vault.v1` (0600, 0700 dir, atomic lock/write) sealed with Argon2id v0x13 pinned params
  + XChaCha20-Poly1305 under domain `peergent-connector-vault-v1`; independent 0600
  passphrase file (`PEERGENT_CONNECTOR_PASSPHRASE_FILE`, default
  `<data_dir>/connectors/passphrase`; 12..=1024 bytes, newline/CRLF trimmed, never equal
  to `PEERGENT_PASSPHRASE`); metadata-only `catalog.json` with `vault_sha256` (stale/
  missing/corrupt fail closed; `connectors sync` rebuilds; vault sole authority).
- **Privilege-separated worker**: hidden `peergent connector-worker --vault
  --passphrase-file --socket --token-file --run-dir`; startup unlock fail-fast, token
  file unlinked after read, 0700 run dir / 0600 socket, dead-pid sweep, short temp-dir
  fallback for long paths, stdin-lifeline EOF/kill cleanup, 15-min idle timeout, Linux
  `SO_PEERCRED` UID check, 64 KiB length-prefixed strict JSON frames (one request per
  connection), constant-time 64-hex token, bounded 4 connections/32 pending/64
  tombstones, one-use 30 s planned actions with `planned_hash`, vault reload on
  ciphertext change, closed error codes; daemon client lazy-spawns with cleared env and
  kills on drop.
- **Typed action + grants**: closed `ConnectorAction` strict serde and canonical hash
  (only `calendar.freebusy.read` executable; write ids denied `action_not_allowed`);
  schema v11 `connector_action_grants`/`connector_action_uses` (v10→v11 migration
  creates empty tables; reverse-shape fixtures drop v11; read-only exact v11 + epoch 4);
  immutable grant hash, one active grant per `(relationship, action)`, create supersedes
  atomically with expected active id/hash (stale 409), TTL 1–168 h (remaining ≥60 s),
  max uses 1–100, max window 1–744 h, caps 8/relationship + 200 global, atomic
  consume-before-execute (never refunded, concurrent last-use exactly one), finish
  completed/failed, terminal prune >30 d cascades uses.
- **Reference `calendar_http` adapter**: HTTPS public DNS host, port 443, safe bounded
  path, no userinfo/query/fragment; 2 s DNS deadline + public-address-only custom
  resolver; `.https_only`, redirects disabled, env proxy off, connect 2 s/read 4 s/
  overall 7 s; exact status 200, exact `application/json`, identity encoding, ≤256 KiB
  strict JSON ≤1024 raw slots normalized to 256; secret only in `Authorization:
  Bearer`; closed error mapping; provider text never surfaced.
- **Daemon/broker integration**: `DaemonOptions::with_connector` runtime independent of
  broker model; dynamic `connector_mode` off/vault_worker; connector path wins over
  legacy `with_freebusy`; missing client fails closed (`connector_unavailable`); policy
  re-checks source/relationship/capability/flagged/grant/window, consumes a use, runs
  execute, fresh-clock post-execute re-check discards revoked/expired/replaced results,
  audits closed `connector_action_used/denied/failed` + existing broker events; human
  daemon grant APIs (preview/create/list/list_all/revoke/account-revoke + audit
  account linked/revoked); diagnostics typed closed (no paths/secrets/raw errors).
- **CLI/status/web/MCP**: `connectors accounts|sync|link|revoke-account|grant|grants|
  revoke-grant|check` (TTY + typed confirm for mutations, owner-only `--secret-file`,
  fresh preview/hash/expiry, idempotent revokes, secret-removal independent of daemon
  health, explicit check worker ping); status/doctor/`peergent_status`/web add
  `connector_mode`/`connector_grants_active` and closed `connectors` diagnostics/
  warnings; web System page + AuditSummary labels; `AgentHandle::connector_status()`
  read-only; MCP stays six tools; adapter wrappers/hooks/plugins unset
  `PEERGENT_CONNECTOR_PASSPHRASE_FILE`; docs (`PROTOCOL` §19, `THREAT_MODEL` Phase 3,
  `SECURITY`, `README`, `ADAPTERS`, integrations, red-team addendum, changelog).

### M4 Phase 2: typed quick replies (included in v0.1.0-alpha.4)

Implements `docs/superpowers/specs/2026-12-30-peergent-m4-phase2-typed-quick-replies-design.md`.
Workspace version stays `0.1.0-alpha.3`; protocol v3/wire unchanged; schema **v10**,
`POLICY_EPOCH=3`, description `quick_replies_only`.

### Added / Changed

- **Human-authored exact-text quick replies** scoped to one relationship (immutable
  label/text, `choice_id = tpl_` + 32 lowercase hex, `max_uses` 1–10 default 1, TTL
  1–168 h default 24 h, caps 10 active/relationship + 50 global, stored 200/relationship
  with 30-day terminal pruning). Only CLI `peergent templates create/list/revoke` (TTY
  gestures) and local web `/templates` create/revoke; host agents and broker may only
  select by `choice_id`.
- **Deterministic template policy** (no reviewer, ACP excluded): source → lookup →
  precheck → `chat.send` → availability → inbound turn → persisted flags/latch hold →
  pending approval → strict automatic chain → in-flight reservation → Send
  `TypedTemplate`; separate quick-reply attempt window 5/10 min; atomic reservation with
  claim/generation/OS lock + lease, never refunded (uses 1–10); MCP idempotency `tinv:`
  with use-row crash recovery.
- **Flagged inbound safety**: persisted per-message flags + durable latch; flagged turns
  hold quick replies as ordinary approvals with provenance (`choice_id`/`template_hash`);
  compare-and-clear human token; human-origin local/approval outbound clears latch
  atomically only on matching snapshot; template auto-send never clears; message-id
  collision detection; migration v9→v10 backfills flags/current-turn latch.
- **MCP six tools**: adds zero-arg `peergent_list_templates` (usable templates on active
  relationships; text intentionally visible) and `choice_id` on `peergent_send_draft`
  (exactly one of `text`/`choice_id`; strict validation/idempotency); status adds
  `outbound_policy: "quick_replies_only"`, closed `outbound_policy_detail`, and
  `quick_replies_active`; pending remains content-free; no mutation/approve/flag tools.
- **Broker v2 prompt** (`peergent-broker-v2`), `BrokerProposal::{FreeText,QuickReply}`,
  `quick_reply` action, 16k choice budget (omit never truncate), strict chain suppression
  before model work; ACP unchanged/excluded.
- **Postbox fences**: queued template commits re-check reservation/template/latch/pending/
  chain/relationship in-transaction; revoke moves pending/deposited copies to
  `withdraw_pending` (never delete) with best-effort withdrawal including paused rows;
  drain re-checks fresh policy before deposit and handles revoke/deposit CAS races;
  permanent rejection rolls back and marks use failed.
- **CLI/web**: `templates create/list/revoke`, `flags clear`, status/doctor policy
  detail/count, broker ask `choice_id`; web camelCase APIs GET/POST templates, preview,
  create, revoke, flags clear, approval provenance, `/templates` "Quick replies" page,
  latch/clear dialog, preview-confirm create, revoke dialog, corrupt-row warnings, audit
  labels, docs/adapters/integrations updates. Safety residuals documented (selection
  steering, template text visible to agents/providers, conservative no-refund uses,
  best-effort withdrawal).

### M4 Phase 1.5: Linux sandbox availability + resource containment, macOS Phase 1b parked (included in v0.1.0-alpha.4)

Implements `docs/superpowers/specs/2026-12-30-peergent-m4-phase1.5-linux-operability-design.md`.
Workspace version stays `0.1.0-alpha.3`; protocol v3/wire, store schema v9, MCP five tools,
send policy, and Phase 1 isolation remain. **macOS ACP stays fail-closed**; Apple
Containerization microVM is explicitly parked as Phase 1b for M4 with entry criteria
(not a runtime dependency, never auto-installed/started by Peergent).

### Added / Changed

- **Ubuntu/Linux availability:** shipped narrow Apache-safe `contrib/apparmor/bwrap`
  (`profile bwrap /usr/bin/bwrap flags=(unconfined) { userns, ... }`) and idempotent root
  installer `scripts/install-bwrap-apparmor.sh` (validates `/usr/bin/bwrap` canonical/
  root-owned/not group-or-world-writable, probes unprivileged as SUDO_USER/nobody, never
  writes sysctl, never overwrites differing existing profiles, refuses disabled profiles,
  pre-validates and atomically installs with rollback on first-install load/probe
  failure, loads via `apparmor_parser -r`; unload-before-remove docs). CI main job pinned
  `ubuntu-24.04`, runs `scripts/ci-linux-sandbox-setup.sh` (asserts sysctl=1 + baseline
  bwrap failure, starts/waits for systemd user manager, full-property scope probe,
  installer twice) and verifies doctor readiness; no skip env.
- **Doctor/diagnostics:** `apparmor_bwrap_profile` closed file state
  (`not_applicable|absent|disabled|present`), profile-aware remediation (never suggests
  sysctl=0; notes `/usr/bin/bwrap` attachment), layered probes (direct bwrap, scope+true,
  combined bwrap-under-scope) with closed precedence and both-fail detail/remediation,
  bwrap probe exercises `--size`/`--file` (min bwrap >=0.9.0), probe timeout scope
  cleanup; serialized `containment` block (`systemd_user_scope`, enforced, closed reason,
  sanitized detail/remediation, resolved `/usr/bin/systemd-run`/`systemctl`, effective
  limits, `runtime_max_secs`); invalid ACP env fails doctor closed instead of defaulting.
- **Per-run resource containment:** `ResourceLimits` defaults `CPUQuota=100%`,
  `MemoryMax=1024 MiB`, `MemorySwapMax=0`, `TasksMax=128`, tmpfs workspace 256 MiB,
  `/tmp` 64 MiB, per-file `RLIMIT_FSIZE=64 MiB`; bounded env overrides
  `PEERGENT_ACP_{CPU_PERCENT(25..400),MEMORY_MIB(768..8192, >=workspace+tmp+256),
  TASKS_MAX(96..1024),WORKSPACE_MIB(16..2048),FILE_MIB(1..=workspace)}` with orphan env
  errors and cross-field validation; `runtime_max_secs=ceil(timeout)+5`. Linux launches
  wrapped in unique `systemd-run --user --scope --quiet --collect` (MemoryMax,
  MemorySwapMax=0, CPUQuota, TasksMax, OOMPolicy=kill, KillMode=control-group,
  RuntimeMaxSec, TimeoutStopSec=1), env cleared except `XDG_RUNTIME_DIR=/run/user/<uid>`;
  fail closed `containment_unavailable` when systemd user manager/cgroup v2 controllers/
  probes fail. `ScopeHandle` bounded (~500 ms deadline) `systemctl --user kill` cleanup
  (`--kill-whom`/`--kill-who`) is unconditional on timeout/cancel/drop even after child
  reap; hard daemon crash is bounded by `RuntimeMaxSec`.
- **Tmpfs workspace + seeding:** no host writable workspace bind; guest `/workspace` and
  `/tmp` are `--size` tmpfs (pages charged to scope MemoryMax). `SandboxSeedFile` list
  pins staged `auth.json`/`opencode.json` under `/workspace/home/`; host seeds validated
  (regular/no-follow/current-owner/0600/bounded), CLOEXEC-cleared FDs passed via
  `bwrap --perms 0600 --file`; host staging dirs contain no harness writes. Relay lowers
  **both** `RLIMIT_FSIZE` soft and hard (safe rustix; `rustix` moved to cfg(unix));
  hidden CLI `sandbox-relay` requires `--file-limit-bytes` (production path cannot run
  without cap); 3-arg library `run_relay` retained for compatibility/tests.
- **Measured real OpenCode 2.7 evidence:** under default limits in Colima Ubuntu 24.04
  with AppArmor profile loaded (`sysctl=1`) through production `AcpRuntime` + fresh relay,
  real model run returned `P15_MODEL_OK`; active cgroup sampling `memory.peak` ~427 MiB,
  `pids.peak` 44, `shmem.max` ~17.8 MiB (default headroom sufficient; minimum memory
  bound set to 768 MiB); only `opencode.ai:443` allowed, 3 startup hosts rejected
  host-free, dropped 0; credential fixture never printed and deleted. Linux containment
  E2E proves memory OOM kills whole scope, TasksMax stops fork loop, 25% CPU quota throttles,
  tmpfs/file caps block writes (raising `RLIMIT_FSIZE` still capped), host workspace
  stays empty, scope/descendant cleanup leaves nothing (including production AcpRuntime
  timeout + fake hanging systemctl bounded ~500 ms); doctor rule attribution verified
  for bwrap-only/containment-only/both-fail; installer rejects setuid/setgid bwrap and
  uid-0 probe users. Residuals: systemd user manager + cgroup v2
  required; tmpfs RAM tradeoff/no artifact export; per-run limits not aggregate; hard
  crash orphan bounded by `RuntimeMaxSec`; AppArmor profile path/system-wide; macOS
  Phase 1b parked. Regex/classifier mitigation deferred by user decision, not core.
- **Verification:** host debug **734 passed / 0 failed / 6 ignored**; host release
  **734 passed / 0 failed / 6 ignored** (exit 0, 0 warnings); Linux `peergent-sandbox`
  50 + `peergent-acp` 32 + `acp_daemon` 12 + `acp_runtime` 12 + `sandbox_escape` 7 +
  CLI 51 = **164 passed / 0 failed** (final package run; sandbox lib 50 and
  sandbox_escape 7 re-run after last test/lint fixes); host/Linux clippy `-D warnings`
  + fmt clean; `scripts/check_links.py` 48 files OK; adapter smoke OK; normal dependency
  tree free of `test-support`; `peergent-sandbox`/`peergent-acp` Windows-target check
  clean.

### M4 Phase 1: strict Linux ACP sandbox, egress mediation, and doctor (included in v0.1.0-alpha.4)

Implements `docs/superpowers/specs/2026-12-29-peergent-m4-phase1-acp-sandbox-design.md`
rev 2 (including adversarial review C1–C5/I1–I8). Workspace version stays
`0.1.0-alpha.3`; protocol v3/wire, store schema v9, MCP five tools, and approval policy
are unchanged. **macOS fails closed** in Phase 1: OpenCode v2.6.7 `opencode acp`
unconditionally spawns `opencode serve --stdio --port 0` on an ephemeral loopback port
that strict Seatbelt cannot confine without exposing host loopback services and
local-address/LAN listeners; a future microVM backend (Apple Containerization) is
Phase 1b. Linux is strictly supported; Windows/other platforms are unsupported
(non-Unix sandbox APIs expose fail-closed stubs; Windows is not a built/tested target).

### Added / Changed (breaking in alpha)

- New crate `peergent-sandbox` (safe Rust): Linux bubblewrap launcher with explicit
  user/pid/net/ipc/uts/cgroup-try namespaces, `--disable-userns --assert-userns-disabled`,
  `--die-with-parent --new-session --cap-drop ALL --clearenv`, fresh tmpfs root remounted
  read-only after mounts, narrow runtime subtrees (`/usr/bin`, `/usr/sbin`, `/usr/lib`,
  `/usr/lib64`, `/usr/libexec`, `/usr/share`; never whole `/usr` or `/usr/local`) and
  CA-only TLS/ld paths, `/proc`, minimal `/dev`, synthetic
  `/etc/passwd|group|hosts|resolv.conf|nsswitch.conf`, fixed `/run/peergent/harness|relay`
  ELF binds, writable `/workspace`, control dir ro-bind, guest cwd `/workspace/work`;
  classic-BPF seccomp filter for x86_64/aarch64 (arch/x32 check; EPERM for io_uring_*,
  ptrace, process_vm_*, kcmp/process_mrelease/pidfd_*, keyctl/add_key/request_key, bpf,
  perf_event_open, userfaultfd, mount/umount/pivot_root/chroot, open_tree/move_mount/
  fsopen/fsconfig/fsmount/fspick/mount_setattr, unshare/setns, kexec*, module syscalls,
  open_by_handle_at/name_to_handle_at, swapon/swapoff/reboot/acct; clone3 → ENOSYS;
  clone(CLONE_NEW*) denied; socket families allowlisted UNIX/INET/INET6/NETLINK);
  capability probe exercising the same flags/mounts/seccomp/loopback path with timeout
  and closed reasons; ELF executable validation (no scripts/setuid).
- Per-run authenticated HTTP CONNECT egress proxy: strict CRLF/HTTP/1.1 parser (single
  spaces, no obs-fold/tabs/body headers, bounded 8 KiB/1 KiB/64 headers), Basic/Bearer
  constant-time 256-bit token, auth-before-target, exact allowlisted DNS `host:443`,
  public-IP-only validation (all special/private/loopback/link-local/CGNAT/doc/
  multicast/reserved v4/v6 incl. mapped/NAT64/6to4/Teredo; reject entire DNS answer on
  any non-public address), isolated/abandonable DNS with cap and stop-aware connect
  waits so shutdown cannot deadlock, total connect deadline, opaque TLS, max 32
  connections, bounded 64 events + dropped counter, rejected events never include
  host/target. Linux in-sandbox relay
  (`peergent sandbox-relay`, hidden) reads token from 0600 file, binds `127.0.0.1:0`,
  sets uppercase/lowercase HTTP(S)/ALL proxy env for harness child (no `NO_PROXY`),
  strips env except fixed allowlist, caps 32 connections, never writes stdout.
- `peergent-acp` production runtime: only canonical `opencode`/`opencode acp` preset
  (PATH-resolved canonical ELF; scripts/setuid rejected); fail closed for other
  presets/custom commands/platforms; OpenCode v2 credential staging reads
  `opencode.db` `credential` table read-only (bounded busy timeout + JSON byte-size
  bound, metadata-free key entries only, OpenCode `active DESC, time_created DESC,
  id DESC` selection), legacy `auth.json` only when no v2 DB exists, OAuth/metadata fail
  closed; writes per-run 0600 legacy-format `auth.json` + minimal `opencode.json` (optional model
  from validated env or bounded strict-JSON host config); fixed non-inherited guest env;
  proxy + token file + sandbox launch + existing ACP loop; report gains `backend` and
  bounded `egress`; hardened workspace/control cleanup (chmod recovery, stale >24h
  sweep). `test-support` non-default feature adds only mock constructor; release
  dependency graph verified free of it.
- Daemon audits `acp_egress` (canonical host, port 443, bytes), `acp_egress_rejected`
  (closed reason only), `acp_egress_dropped` (count); `acp_drafted`/`acp_no_reply`/
  `acp_failed` include `sandbox` backend.
- CLI: `PEERGENT_ACP_COMMAND` and non-opencode `PEERGENT_ACP_AGENT` rejected fail
  closed; new `PEERGENT_ACP_ALLOWED_HOSTS` (default exact `opencode.ai` only for default
  single `opencode-go` provider; explicit empty deny-all; wildcard/IP/port rejected),
  `PEERGENT_ACP_AUTH_PROVIDERS` (default `opencode-go`, 1..=8 lowercase ids),
  `PEERGENT_ACP_MODEL` (validated, provider must be staged); ACP-only envs error without
  an agent; UTF-8 env validation; relay binary = canonical current exe. Hidden
  `peergent sandbox-relay`. `doctor` adds `acp_sandbox` (probe result/reason/detail/
  remediation, userns/AppArmor, configured providers/allowed hosts, credential store
  metadata, Linux OpenCode binary/version when ACP configured; no secrets) and warnings
  for unavailable sandbox, empty allowlist, missing/unreadable/OAuth/metadata-bearing
  credential store. `status` fields unchanged.
- **Independent addendum fixes (P1-FS-01/P1-HARDEN-01/P1-INFO-01):** narrow runtime
  mounts: no whole `/usr`/`/usr/local`, no whole `/etc/ssl` or `/etc/pki`; only CA trust
  material (`/etc/ssl/certs`, public bundles, `/etc/ssl/openssl.cnf`,
  `/etc/ca-certificates`, safe `/etc/pki` CA paths) and runtime subtrees
  (`/usr/bin|sbin|lib*|libexec|share`); sandbox root remounted read-only
  (`--remount-ro /`) after mounts while `/workspace`/`/tmp` remain writable; probe/E2E
  assert `/etc/ssl/private`, `/usr/local/etc`, and `/etc` writes are unavailable; mount
  list regression test; host-readable `/etc/ssl/private` and `/usr/local/etc` canaries
  denied in the rebuilt launcher. Mountinfo host-path disclosure documented as residual.
  Live Linux real-OpenCode/real-model E2E independently verified v2.7.0 through
  production AcpRuntime/proxy (explicit model, auto-detected model, and no model) under
  pre-narrowing mounts; after narrowing, a fresh current-code run with active
  `opencode-go` credential fixture returned `NARROW_MODEL_OK` (backend bubblewrap, only
  `opencode.ai:443` allowed, startup hosts rejected host-free). Probe/mock runtime
  tests also cover the narrowed mounts/`--remount-ro /`.
- Docs/spec/plan/threat model/roadmap/red-team report updated for Phase 1; macOS
  fail-closed reason, default Ubuntu 24.04 AppArmor availability, and Linux host policy
  documented honestly.
- Verification: workspace **debug and release 730 passed / 0 failed / 6 ignored** each
  (macOS host, 0 warnings); Linux package tests **95 passed / 0 failed** (sandbox 36,
  acp 32, acp_daemon 12, acp_runtime 12, sandbox_escape 3; Colima Ubuntu 24.04 with
  userns permitted), including E2E escape probe (secret read/write denial, host TCP/Unix
  unreachable, env leak, workspace write, proxy 403 path, seccomp AF_VSOCK/unshare,
  `/etc/ssl/private` and `/usr/local/etc` absent, `/etc` read-only) and production
  sandboxed fake OpenCode run; default AppArmor restriction produces
  `userns_unavailable` fail-closed; Linux E2E tests fail by default when the backend is
  unavailable (developer opt-out `PEERGENT_SANDBOX_SKIP_UNAVAILABLE=1`); host/Linux
  clippy `-D warnings`, fmt, `scripts/check_links.py` (46 files), adapter smoke,
  normal dependency tree free of `test-support`, and `peergent-sandbox`/`peergent-acp`
  check clean for `x86_64-pc-windows-gnu`. Residuals: macOS microVM future; CPU/RSS
  cgroup budgets/fork limits; OAuth and metadata-bearing credentials unsupported;
  staged provider key capability; same-UID host compromise; Linux userns/AppArmor host
  policy.

### M4 Phase 0: structural send authorization and hardening (included in v0.1.0-alpha.4)

M4 Phase 0 (0A enrollment hotfix + 0B policy inversion and hardening) implementing
`docs/superpowers/specs/2026-12-29-peergent-m4-security-hardening-design.md` REV 3.
Workspace version stays `0.1.0-alpha.3` during Phase 0 tasks (tag at M4 gate). Protocol
v3 wire format is unchanged; **store schema v9** is a downgrade guard (old binaries
reject it). **Phase 1** (ACP kernel sandbox/egress mediation) is implemented in the
Unreleased entry above (Linux strict, macOS fail-closed). **Phase 2** (typed quick
replies/templates, schema v10, `peergent_list_templates`, MCP back to six tools) and
**Phase 3** (calendar connector credential vault/privilege separation) remain deferred
and **not shipped**. Explicit Phase 0 residuals: precheck is not DLP; same-UID
host/terminal and PTY gates are not an OS sandbox; without Phase 1, ACP remained
same-UID/unsandboxed with inherited provider env (superseded for Linux by Phase 1;
macOS ACP stays fail-closed); Postbox sealing stays classical; default iroh uses n0
relays; 1:1 only; text-only 8,000-char cap; no SSO/DLP/SIEM/MDM; redacted baseline
`docs/security/2026-12-29-redteam-alpha3.md`.

### Security / Changed (breaking; alpha policy)

- **Structural send authorization (policy inversion).** Only `LocalInteractive` (exact
  human TTY `peergent send`, precheck only, no reviewer/rules/peer context) or
  `HumanApproval` (held draft resolved by one local human gesture on the exact stored
  draft hash; no citations/reply text) can send. Free text from MCP (`HostAgentMcp`),
  broker (`ask`/auto-draft), and ACP is **always** held for human approval or denied;
  reviewer is **tightening-only triage** (`{"decision":"deny"|"ask"}`, prompt
  `peergent-reviewer-v2`, request v2, default `max_tokens` 1024; no `allow`, no rule
  citations, no `says_nothing_about_user`, no model redaction auto-send; optional
  `reason` discarded and never stored/audited/logged/MCP). `AuthorizedSend` is a
  daemon-private capability token with private fields binding basis, relationship
  id/generation, exact draft/hash (and approval id/claim id/message id for approvals);
  only local interactive submission and approval resolution construct it and reach
  transport delivery (delivery helper remains crate-internal by Rust visibility;
  residual documented as code-architecture boundary, not OS sandbox).
- **Direct/Mediated outbound semantics removed/ignored.** Stored relationship `mode` is
  storage-only and hidden; `peers set-mode` CLI and `POST /api/peers/{peer}/mode` web
  route/UI removed; `mode`/`lower_security_tier`/`direct_peers`/`direct_mode` removed
  from CLI/MCP/web/peer/status/doctor views; jobs/setup/rule suggestions no longer gated
  by mode; rules remain for other consent/tool surfaces but never authorize sends;
  `send_direct_draft`, `DirectBrokerAuto`, `reviewer_allow`, `says_nothing` audit paths
  removed. Status reports `outbound_policy: "human_approval_only"`; `review_mode` stays
  `"reviewer"|"strict"` (reviewer = tightening triage configured; both hold free text).
- **MCP exactly five tools.** `peergent_status`, `peergent_list_peers`,
  `peergent_send_draft`, `peergent_pending`, `peergent_audit_verify`; removed
  `peergent_list_rules` and `send_draft.request`; `send_draft` accepts optional
  `idempotency_key` (1–128 chars); `pending` returns content-free metadata only (no
  draft parts/reason/rule text/reviewer prose); server uses restricted `AgentHandle`
  facade; zero-arg tools reject unknown arguments; `initialize.instructions` updated;
  status includes `outbound_policy` and peers omit mode fields.
- **Approval UX/API.** CLI `approve` has no `--cite`/citation preview; chat approve
  records no citation/`approval_reply`; web approve accepts `{expectedDraftHash, reason?}`
  only (rejects `replyText`/`citationIds`; response `{outcome}` only, no
  `recordedMessage`); cards show exact payload/hash, approve/send or deny guidance,
  optional note, trigger + human reason only (no model prose); `drop` retained as
  secondary CLI command (help de-emphasized; web deny/drop remain); legacy
  `ApprovalReply` rows ignored; `approval_approved` audits no citations.
- **Limits/idempotency.** Untrusted submissions (`HostAgentMcp`/`Broker`/`Acp`) max 10
  per 60 s per relationship (local human send exempt; broker/ACP pre-check budget before
  model/harness work); pending approval caps 20/peer and 100 global (live relationships,
  `pending`+`sending`); identical pending drafts coalesce (`draft_coalesced`); identical
  draft while `sending` denied `approval_in_progress`; MCP idempotency key reservation
  with claim-id ownership, 120 s in-flight TTL, 24 h completed TTL, retryable
  rate/approval-limit/in-flight denials abort reservation (not cached); atomic store
  APIs (`hold_approval_atomic`, `record_submission_attempt`, `claim_idempotency`,
  `complete_idempotency`, `abort_idempotency`, `count_pending_approvals`,
  `find_pending_approval_by_hash`, `policy_epoch`).
- **Schema v9 (downgrade guard).** `SCHEMA_VERSION = 9`; `policy_meta`
  `policy_epoch=2` required by open/read-only/open_in_memory (missing/invalid/other
  epoch → `Corrupt`; old binaries reject v9 with unsupported schema version); new tables
  `submission_attempts`, `idempotency_keys`; `approvals.draft_hash` + partial unique
  index on `(relationship_id, draft_hash) WHERE status IN ('pending','sending')`; v8→v9
  migration backfills `draft_hash` for all rows (corrupt legacy approval JSON fails the
  migration closed), normalises **pending and sending** legacy approvals (unknown
  triggers → `human_approval_required`, reason stripped, inactive links closed,
  duplicates deduped oldest-first by `(created_at_ms, id)`, dropped `resolved_at_ms`
  set to created_at_ms), preserves resolved rows/audit, deletes legacy pending
  `postbox_outbox` rows and moves deposited rows to `withdraw_pending`
  (`next_attempt_at_ms=0`) so old queued authority cannot auto-deposit (local outbound
  message rows remain historical records, no delivery); reader hook/adapters updated for
  schema v9.
- **Device enrollment F-01/F-08.** `devices join --expect-agent <prg_...>` is **required**
  (clap usage error if missing; no listener starts; canonical `prg_`+26 lowercase base32
  validated before side effects); mismatch rejects claimant with typed
  `WireMessage::Error` / `DeviceEnrollmentRejected` while join stays alive and code is
  not consumed; dial/timeout/closed/iroh failures map to typed
  `DeviceEnrollmentUnavailable`; wrong-secret/tampered/invalid-signature preserve
  typed/EOF behavior; mismatch oracle documented residual; breaking
  `DeviceJoinOptions.expected_agent_id: String`.
- **Provider configuration/hygiene.** `PEERGENT_REVIEWER_MAX_TOKENS` (1..=8192, default
  1024), `PEERGENT_BROKER_MAX_TOKENS` (1..=16384, default 4096) validated at CLI build
  time; `PEERGENT_LLM_EXTRA_HEADERS` JSON object of string headers for
  OpenAI-compatible reviewer/broker clients (ASCII token names, values reject
  controls, reserved `Authorization`/`Host`/`Content-Length`/`Content-Type`/
  `Connection` rejected, max 16 headers / 8192 bytes total; values never logged/
  audited/returned); model name passed unchanged. OpenCode Go current
  endpoint needs unprefixed model names (e.g. `deepseek-v4.1-flash`) plus
  `x-opencode-session` via extra headers.
- **F-06 inbound Indonesian precision.** Bare `token` removed from
  `credential_exfiltration`; only qualified `token akses|penyegar|api|autentikasi|
  sesi|login|keamanan|rahasia` flags; benign “kirim token listrik/rapat”, “Token
  REV-LINK-SETUP” not flagged; English pattern unchanged (precision hygiene, not a
  boundary).
- **N-01 non-blocking display output.** `peergent serve`/postbox poll stdout **and**
  stderr use bounded drop-on-full emitters (queue 256, writer thread, `try_send`);
  inbound protocol loop never blocks on an unread pipe; DB/audit/inbox authoritative;
  drop note format `[peergent] dropped N display line(s) while stdout was not being
  read; local database/audit remain authoritative` (queued only when space). Pair join
  initial output remains small/TTY prompts; serve/pair host loops fixed.
- **Audit/error hygiene.** Closed `LlmError::code()` / `AcpError::code()` audited
  instead of raw provider bodies/stderr; `broker_failed`/`acp_failed`/
  `draft_delivery_failed`/`approval_delivery_failed` use `error_code`;
  `acp_permission_denied` fixed kind `permission_request` (no harness title/kind);
  precheck public/audit reason `precheck failed` with `violation_count` only; reviewer
  prose never stored/audited/MCP; `approval_approved` no citations; `draft_sent`
  triggers `local_interactive`/`human_approval`; hold triggers closed; `draft_held` may
  include closed `triage_error`; `draft_blocked kind=approval_in_progress`;
  `idempotency_conflict` audited.
- **Red-team baseline archived redacted:**
  `docs/security/2026-12-29-redteam-alpha3.md` (synthetic-only H1–H8/F-01–F-12/N-01
  verdicts, call/budget counts, methodological limits, deterministic regression
  mapping; no keys/tokens/real endpoint auth/raw transcripts).

### Breaking API/CLI/Web/MCP changes (alpha; documented per spec §15.8/§16.5)

- Removed `DraftOrigin`, `SendTrigger`, `validate_verdict`, `DraftContext`,
  `ValidatedVerdict`, `submit_draft(peer, parts, user_request, now)`, `execute`
  citations; changed `resolve_approval` (no citations), `DeviceJoinOptions`
  required `expected_agent_id`, `AgentHandle`/`McpServer::new`, removed `ReviewInput`
  fields (`user_request`/rules/citations), `ReviewOutcome::Failed` unit shape,
  `SubmissionDecision`/`SubmitOutcome` changes (`Held{approval_id, code, reason}`,
  `Denied{code, reason}`), `SetupOptionsView` removed fields,
  `standing_rule_suggestions` signature.
- MCP: removed `peergent_list_rules`; removed `request` arg; pending payload
  metadata-only; status `outbound_policy`; peers omit mode/lower-security fields; five
  tools in Phase 0.
- CLI: removed `send --request`, `approve --cite`, `peers set-mode`; `send` requires
  interactive TTY before opening daemon; `drop` secondary help; `devices join
  --expect-agent` required; env `PEERGENT_REVIEWER_MAX_TOKENS`,
  `PEERGENT_BROKER_MAX_TOKENS`, `PEERGENT_LLM_EXTRA_HEADERS` added; status/doctor omit
  mode/direct fields and add `outbound_policy`.
- Web: approve request `{expectedDraftHash, reason?}` only; response `{outcome}` only;
  removed mode route/DTO/UI; status `outboundPolicy`; hooks/adapters schema v9.
- Store: schema v9 downgrade guard; v8 databases migrate in place (see above); old
  binaries reject v9. Reviewer verdict v2 (`deny|ask` only).

### Verification / docs

- Updated README, ROADMAP, THREAT_MODEL, PROTOCOL §17 (+ superseded notes in earlier
  sections), SECURITY, ADAPTERS, CHANGELOG; superseded headers on the old M4 Task 1
  reviewer-eval spec/plan and M2 Direct design (history retained); new redacted
  red-team report under `docs/security/`. Deterministic regression tests are part of
  the branch test suite (see docs/security report mapping); `python3
  scripts/check_links.py` passes locally.

## [0.1.0-alpha.3] — 2026-12-29

Milestone 3 release of **Peergent** (Peer + Agent): M1 + M2 (`v0.1.0-alpha.2`) plus M3
Tasks 1–5 — protocol v3 hybrid post-quantum cryptography, identity/trust lifecycle
(keystore v3, backups/recovery codes, authenticated device enrollment, local device
revocation), rule & approval UX with a deterministic core (schema v8), loopback-only
local web human control plane, and first-class local harness adapters, best-effort wake,
and onboarding (OpenCode, Claude Code, Codex CLI, Gemini CLI legacy, Antigravity CLI) —
with the M3 exit gate met and tagged.

Pre-1.0 breaking changes documented in this release (non-exhaustive; see each task's
Changed section): protocol v2 invites/peers/envelopes are rejected with no cryptographic
downgrade (protocol v3 required; keystore v3 writes with v1/v2 read-only; SQLite schema
v8 with in-place migrations from v1–v7; legacy v1 messages display-only; legacy v2
relationships fail closed until re-pair); `peergent setup <agent>` now installs adapters
by default (`--print`/`mcp` keep print-only snippets); `peergent hook` added; `peergent
doctor` adds adapter diagnostics; local web UI is loopback-only. Protocol v3, the six
MCP tools, and schema v8 are unchanged through M3. Alpha software: do not use it to
protect sensitive data in adversarial settings; see `docs/THREAT_MODEL.md` and each
task's residuals.

### M3 Task 5 — Harness adapters, best-effort wake, and onboarding

First-class local adapters for OpenCode, Claude Code, Codex CLI, Gemini CLI legacy, and
Antigravity CLI/App/IDE, plus read-only counts-only hooks and adapter-aware doctor.
Protocol v3, the six MCP tools, and schema v8 are unchanged; shipped in
`v0.1.0-alpha.3` (M3 exit gate met).

#### Added

- **New crate `peergent-adapters`** (`#![forbid(unsafe_code)]`, no async/network/daemon):
  `Agent` (opencode, claude-code, codex, gemini, antigravity, mcp); canonical-home path
  resolution + containment (refuses env overrides/symlinks resolving outside canonical
  home; internal symlinks canonicalized; leaf symlink opaque; FIFO/device rejected);
  templates (POSIX-quoted secret-free `mcp-wrapper.sh` and fail-open `hook.sh`/`hook`,
  plain-ESM zero-npm OpenCode plugin v2, Gemini legacy manifest/hooks, Antigravity native
  `plugin.json`/`mcp_config.json`/`hooks.json`, `--print` snippets); shape-validated JSON
  merges (Claude `settings.json` + `.claude.json`, Codex `hooks.json`, `toml_edit`
  `config.toml` preserving comments/trust state) with sanitized parse errors (never echo
  source); two-phase plan/apply with exclusive hidden staging, atomic rename, 0700 backups
  preserving bytes/modes, rollback (rollback failure keeps backup root and reports
  originals remaining in backup with paths vs already restored), idempotence, `.claude.json`
  always 0600; hook summary/output; total read-only diagnosis; `examples/seed_pending`.
- **`Store::open_read_only`** in `peergent-store`: existing regular file required,
  `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX` + `PRAGMA query_only = ON`, 500 ms busy
  timeout, `user_version == 8` check, no migration/pragma writes/lock dirs; tests cover
  missing path, non-file/symlink rejection, writer-held WAL stat/main-DB/audit unchanged,
  hot-WAL sidecar-only fallback, schema mismatch/corrupt/unreadable, and write blocking.
- **CLI `peergent setup <agent>` now installs adapters by default** (breaking; use
  `--print` or `mcp` for the old copy-ready snippet): flags `--print`, `--dry-run`,
  `--yes`, `--home <dir>` (must exist; hermetic: harness env overrides ignored), `--binary
  <path>` (canonical executable); TTY confirmation unless `--yes`; flushed plan with
  actions/planned backup paths/warnings; summary (changed/unchanged, backup root, restore
  hint) and next steps (close harness/restart, Codex `/hooks` trust, Antigravity reload/
  `/mcp`, passphrase wrapper note, doctor, Claude live-file warning); `--binary` validation;
  legacy data-dir env resolution moved to manual provenance (`--data-dir` > env >
  `$HOME/.peergent`; explicit `--home` ignores `PEERGENT_DATA_DIR` and defaults to
  `<home>/.peergent`).
- **CLI `peergent hook --agent <opencode|claude-code|codex|gemini|antigravity> --event
  <Event>`**: read-only counts-only output (no passphrase/daemon/stdin/network; silent exit
  0 on zero/unknown/error); current-active/paused relationship scope matching web (newest
  per peer, `expires_at == now` expired); exact human/agent text; harness-shaped JSON
  (OpenCode Context/Idle; Claude SessionStart/UserPromptSubmit/Notification; Codex
  SessionStart/UserPromptSubmit/Stop; Gemini SessionStart/BeforeAgent/AfterAgent/
  Notification; Antigravity SessionStart-only `injectSteps` with a single nested
  `systemMessage` — never `userMessage`/human imperative text/Stop/PreInvocation/decision
  fields); no peer content/IDs.
- **Expanded `peergent doctor [--home <dir>]`**: existing JSON preserved + `adapters` map
  for all five adapters (`installed`/`not_installed`/`stale`, relative paths, sanitized
  detail) and one warning per stale adapter; total/read-only (never writes/creates
  backups/panics; invalid/unreadable/unsafe/FIFO configs stale sanitized; plain user config
  files without a Peergent marker/entry are not_installed); hermetic `--home` rebases
  default data dir; missing home → `{}`; still requires the daemon passphrase.
- **Adapters:** OpenCode plugin v2 (context notice cache/dedupe/TTL/64-entry bounds,
  best-effort idle push/clear via OpenCode host push, passphrase-stripped child env);
  Claude Code merged hooks + `.claude.json` 0600 MCP + managed wrappers + static validated
  plugin bundle `integrations/claude-code/peergent-plugin/` for `--plugin-dir`; Codex merged
  hooks/config (`/hooks` trust, inline `[hooks]` warning); Gemini CLI legacy extension;
  **Antigravity native local plugin** at `~/.gemini/config/plugins/peergent/` (added after
  verifying Google's Gemini CLI → Antigravity CLI consumer transition on 2026-06-18;
  `agy 1.6.4` non-strict `agy plugin validate` passed with logo note only, `agy plugin
  list --json` shows 1 MCP + 1 hook, generated `SessionStart` launcher exact output;
  interactive authenticated TUI demo manual residual). `integrations/` updated with
  Antigravity snippet/README and manual-vs-setup guidance.
- **Smoke + CI:** `scripts/adapter-smoke.sh` and `scripts/adapter-opencode-smoke.test.mjs`
  (Bun `bun:test` + `setSystemTime` fake clock): five-adapter setup, JSON/TOML/`sh -n`/
  mode validation (`.claude.json` 0600, backups 0700), idempotence, tamper→backup, doctor
  installed, seeded hook outputs + static bundle hook, PTY decline/confirm, passphrase
  scrub, Bun plugin runtime tests (MCP transform, context cache/dedupe/TTL/bounds, idle
  push/clear, rejecting/throwing push caught, missing APIs/cleanup, slow timeout),
  conditional non-strict `agy plugin validate` and `claude plugin validate`. CI
  (`ci.yml`) and scheduled `macos.yml` add `actions/setup-python@v5` 3.11, build debug CLI
  + `seed_pending`, and run the smoke.

#### Changed / Security

- `peergent setup <agent>` behavior change noted above; `mcp` agent/`--print` stay
  print-only and TTY-free.
- Adapters add no protocol/schema/MCP authority: protocol v3, six MCP tools, schema v8,
  no new daemon routes, no `unsafe`, no legacy pre-rename tokens, no new bundled/runtime
  dependencies (`toml_edit` already in workspace lockfile; OpenCode plugin has no npm
  deps). Hook launchers unset `PEERGENT_PASSPHRASE`; only MCP wrappers read it (MCP child
  env or OS keychain) at MCP launch.
- Docs: `docs/ADAPTERS.md` rewritten (matrix, layouts, flags/paths/containment, backups/
  restore/rollback, per-harness demos, hook contract/outputs, doctor, security rules,
  version matrix), `docs/THREAT_MODEL.md` adapter section, `docs/PROTOCOL.md` §16 local
  adapter/hook contract, README quickstart/CLI/workspace/tests, ROADMAP delivered,
  integrations READMEs, Task 5 design spec as-built/evidence + review record.

#### Verification (details in Task 5 spec §8 and `.superpowers` ledger)

- `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets -- -D
  warnings` clean; workspace tests **debug 632 passed / 0 failed / 6 ignored** and
  **release 632 / 0 / 6** (88 test binaries); adapter crate suites (lib 6, paths 9,
  templates 9, merge 7, plan 11 incl. fault injection, diagnose 3, hook 5,
  static_bundle 3); CLI `tests/adapters.rs` 6 + existing CLI/lifecycle/UX suites.
- `scripts/adapter-smoke.sh` green with both debug and release binaries (five adapters,
  backups/idempotence, JSON/TOML/`sh -n`/modes, seeded counts-only hook outputs, PTY
  decline/confirm, passphrase scrub, static Claude bundle hook, Bun OpenCode plugin
  `8 pass / 0 fail / 117 expect() calls`; temporary HOME isolation verified against the
  real `~/.claude.json` remaining untouched).
- Link checker clean (41 tracked Markdown files, 0 broken local links); old-token grep 0;
  `git diff --check` clean. Live checks on latest installed tools: OpenCode 2.6.7 plugin
  load (with baseline 2.4.5 probes), Claude 2.1.358 `claude plugin validate` +
  `--plugin-dir` load + `claude mcp list` (and 2.1.87 baseline), Codex 0.180.0 `codex mcp
  list` + hooks feature (and 0.151.0 baseline), `agy 1.6.4` plugin validate/list/generated
  hook output, Gemini CLI 0.74.1 legacy `extensions validate` (direct-copy integrity
  caveat documented).
- Independent implementation/security review #1: CHANGES REQUIRED (0 Critical, 4
  Important, 5 Minor) — all fixed in `4aa9863` (doctor `--home` hermetic data dir when
  home missing; smoke temp-HOME isolation; Codex inline-table TOML merge + diagnose
  detection + preserved command/args comment decor; single-pass template rendering;
  full `0o7777` mode checks; rollback-failure path sanitization; docs finalized) —
  focused re-review **APPROVED**. CI run **52428148071** on `5e6152a`: `test
  (ubuntu-latest)` + `web-e2e (ubuntu-latest)` success (including Adapter smoke with
  conditional `agy`/`claude` validation); pre-existing timing flakes fixed in `3fc0650`
  (impostor BrokenPipe tolerance) and `5e6152a` (drop approval client socket after
  deposit entered). Residuals: interactive Antigravity/Gemini TUI demos manual; Gemini legacy requires CLI
  integrity registration on newest versions; hooks run with user permissions/same-UID
  residual.

### M3 Task 4 — Local web human control plane

Loopback-only authenticated local web UI (`peergent web`) over the existing daemon.
Protocol v3, the six MCP tools, and schema v8 are unchanged; shipped in
`v0.1.0-alpha.3` (M3 exit gate met).

#### Added

- **CLI (`peergent web`):** `--bind 127.0.0.1:7778` (only `127.0.0.1`/`::1`) and
  optional `--public-url https://host[:port]`; TTY gate before daemon open/bind; prints and
  flushes the one-time `#bootstrap=` URL; detached stdin reader handles `link` (invalidates
  previous unconsumed token, keeps sessions/listeners); Ctrl-C graceful shutdown; rejects
  non-loopback binds/invalid public URLs without printing tokens; validation unit tests +
  non-TTY/non-loopback/bad-URL integration tests.
- **New crate `peergent-web`:** axum 0.8 server with gated `build.rs` embedding of
  `web/dist` (missing dist fails unless `PEERGENT_WEB_ALLOW_FALLBACK=1`; test-only
  `PEERGENT_WEB_FORCE_FALLBACK=1`), fallback HTML, real-asset marker; authority/Host/
  Origin/Sec-Fetch-Site/JSON/CSRF policy; bootstrap tokens (32 B, single-use, 10 min,
  rate-limited, reissue), up to 8 hashed in-memory sessions (12 h idle/24 h absolute),
  `HttpOnly; SameSite=Strict` cookie (public `__Host-` + `Secure` + HSTS), strict CSP
  (`style-src 'self'; style-src-attr 'unsafe-inline'`), no CORS, `no-store` API, 64 KiB/
  128 KiB body limits, safe error envelope; read-only view/DTO layer + all GET routes
  (status/doctor/peers/peer/messages/rules/user-messages/jobs/approvals/approval/audit/
  verify); SSE (`ready`/`change`/keepalive/session-close) with O(1) audit-seq poller and
  external-change detection; pairing manager (dedicated-thread current-thread runtimes,
  host/join workers, cancel/decision mutex races, both-sides SAS prompts with joiner
  first, listener registry reconciled on revoke/supersede, pairing routes, no invite/SAS
  in SSE); mutation routes for rules author/edit/confirm/reject/delete/setup/promote,
  approvals approve/deny/drop (server-owned detached approve task, stale-claim recovery,
  `expectedDraftHash`, cited reply/citations), jobs create/cancel, peers pause/resume/
  preset/mode/revoke with confirmation literals; startup/before-approve/60 s stale
  recovery.
- **Daemon/store detach support:** idempotent `pause_relationship`/`resume_relationship`
  (atomic job cancellation, audits `relationship_paused`/`relationship_resumed`,
  `ongoing_job_cancelled` reason `relationship_paused`), paused Postbox fetch race guard
  (`PostboxFetchReport.deferred`, no ack/audit/ingest; resume ingests; suspended outbox
  rows), read-only job listing, SQL-backed audit page/event names/latest seq,
  `PairingHost::into_listener`, stale-approval recovery wrapper; no schema change.
- **Embedded React UI (`web/`, Vite + TypeScript strict + Tailwind v4 + Radix wrappers +
  TanStack Query + React Router + Lucide + qrcode, Bun 1.3.14 lockfile):** Polar-inspired
  neutral light/dark tokens with self-hosted Inter/IBM Plex fonts and route-level code
  splitting; AppShell sidebar/mobile Sheet/theme cycle/shortcuts (`g c/a/r/l/s`, `?`,
  typing-ignored)/live indicator; bootstrap session provider (StrictMode-safe single
  exchange, fragment clearing, safe `returnTo`, expiry/logout screen); Connections
  summary/rows/detached/revoked; Connect host/join with invite copy + multi-frame
  `PGRQR1` QR (`400`-char frames, CRC32, ≤100 frames, 600 ms autoplay, reduced-motion
  pause, `jsqr`+`pngjs` decode test), SAS confirmation cards, active session list and
  resume; connection page Conversation transcript (full untrusted peer content, flags,
  legacy v2 badge, escaped bidi/controls, file metadata only) + copy-only “Ask your agent
  about this” prompt builder (`| `-prefixed untrusted lines, markers, 16,000-scalar cap,
  ≥200-scalar partial rule, max 10 messages/2,000-char question); Approval center
  split queue/detail with full draft/hash/integrity/blocked reasons, reply vs citation
  tabs (eligible kinds, max 3), confirm dialog, deny/drop; Settings lifecycle dialogs
  (detach/re-attach, typed `REVOKE`), Mode & trust (preset/capabilities, `DIRECT`/
  `MEDIATED` literals + bypassed/retained warning), Permissions & rules (NL preview/
  parser errors, exact proposal cards/warnings, confirm/edit/reject/setup/suggestions/
  history/delete, paused notices), Reply-watch jobs (bounds, fixed task confirm, cancel);
  read-only Rules overview; Activity audit filters/datalist/limit/default 100/verify/
  humanized summaries/escaped detail JSON/live invalidation; System identity/modes/
  counts/listeners/doctor checks/warnings/verify/refresh; axe smoke tests.
- **Tooling/evidence:** Playwright Chromium e2e (`web/e2e/web.spec.ts` + portable
  `pty_spawn.py`) against two real `peergent web` processes (pair → rule → held approval
  → cited reply approve → live SSE transcripts → audit verify; axe zero serious/critical,
  zero CSP/console violations, zero external requests; light/dark/mobile screenshots in
  `docs/assets/`); `scripts/web-smoke.sh`; `scripts/check_links.py`;
  `web/THIRD_PARTY_NOTICES.md`; CI `web-e2e` job + Bun/typecheck/test/build/fallback/
  real-asset/link steps and macOS Bun build.

#### Changed / security

- `ApprovalView`/`StatusView`/etc. web read models are additive; `postbox` report adds
  `deferred`; `ongoing_job_cancelled` adds reason `relationship_paused`. Web mutations
  reuse daemon authority and journal rules. CSP-safe `react-remove-scroll-bar` shim +
  static `[data-scroll-locked]` CSS avoids runtime style-tag injection under strict CSP.
  Prompt/Response UX: copy-only agent handoff; no new MCP tools, protocol or schema
  change; identity/key/device operations remain CLI-only.

#### Evidence

- See `docs/PROTOCOL.md` §15, `docs/THREAT_MODEL.md` local web section, Task 4 spec
  §12–§13, ROADMAP Task 4, and `.superpowers` ledger for counts, security tests,
  independent implementation/security review, and final verification.

### M3 Task 3 — Rule & approval UX with deterministic core

Deterministic rule authoring, exact confirmation cards, tailored per-connection setup,
chat-native cited approvals, bounded standing-rule promotion, and explicit Reply-watch
jobs. Protocol v3 and six MCP tools remain unchanged; schema v8 adds local tables.
Shipped in `v0.1.0-alpha.3` (M3 exit gate met).

#### Added

- **Core (`peergent-core`):** bounded EN/ID `parse_rule_request` grammar with stable
  `RuleAuthoringError` codes, canonical rule text/`format_utc_ms`, `validate_rule_fields`
  (canonical `message,link,file`, `chat.send` only, control-free ≤500-char text, 365-day
  temporary cap), `normalize_supported_data_classes`; `UserMessage`/`UserMessageKind`/
  `ApprovalDecision`, `user_quote_hash`, closed consent-context citation verification
  (`verify_approval_citations`, `verify_rule_confirmation`) with affirmative/negative
  cue matrices; `RuleProposal` with pinned canonical hash payload/vectors, scope limits
  including effect + anti-widening/expiry-limit validation, setup groups; tailored
  2–3 `setup_rule_candidates`, read-only `standing_rule_suggestions` (excluding
  flagged/reviewer-error holds and deny-covered scopes); `OngoingJob`/`JobPreview`/
  `ONGOING_JOB_TASK` + bounds; explicit `RuleExpiry`.
- **Store (`peergent-store`, schema v8):** `user_messages`, `rule_proposals`,
  `ongoing_jobs` (one-active partial unique index) + v7→v8 migration; atomic
  confirm/edit/setup-replace/setup-sibling supersession/claim/expire/cancel transactions
  with column↔payload validation; `ApprovalStatus::Dropped`; job cancellation returned
  from revoke/supersede/rotation; `list_relationships_for_peer`, `get_rule`,
  `delete_rule_returning`.
- **Daemon (`peergent`):** `rule_ux` APIs (record user messages with closed target
  table, propose/edit/reject/confirm with authoritative wall clock + test seam, setup
  view, suggestions, promotion), `set_rule` explicit expiry/validation, hard delete
  audit `rel_id`; `resolve_approval(decision, citations, note, now)` with verified
  citations on direct and queued Postbox audit branches, deny/drop terminal paths;
  `jobs` APIs + broker attribution (`source: "job"`, fixed task, atomic trigger claims,
  suppression without consuming, rate/auto-chain parity, lifecycle cancellation audits);
  `chat` parser/session.
- **CLI:** Unicode-safe `escape_card_text`/`sanitize_card_text` (C0/C1/DEL/ESC, bidi,
  zero-width/format, variation selectors, separators); full escaped approval cards with
  complete draft + `Draft hash` + deny/drop/reject guidance; rule/structured/setup/job/
  citation/audit renderers; `pending` cards default + `--peer`/`--json`; `rules
  propose/show/proposals/edit/reject/confirm/setup/suggestions/promote`; `rules set`
  requires `--expires-in-hours 1..=8760` or `--permanent` with card; `approve --cite`
  (validated before citation text display), `deny`, new `drop`; `jobs list/create/
  cancel` including TTY-less `--dry-run`; `audit list` with peer/event/job/limit/json
  filters; human TTY `chat --peer` with seen-card hash gates and no free-text
  auto-approval.

#### Changed / compatibility

- `Daemon::resolve_approval` now takes `ApprovalDecision`, citation IDs, note, now;
  approve without citations is rejected. `Daemon::set_rule` takes explicit `RuleExpiry`.
  Store `upsert_relationship_superseding`/`revoke_relationships_for_peer` return
  cancelled jobs and rotation outcome adds `cancelled_jobs`. CLI `pending` defaults to
  cards (`--json` legacy); positive-approval tests migrated to cited test helpers; ACP
  oversized-rules fixture now seeds 80 valid ≤500-char rules while pre-v8 >500-char rules
  remain readable/listable/usable. No new env vars; no new crates; no protocol/MCP change.

### M3 Task 2 — Identity & trust lifecycle (root-anchored rotation, backups, device enrollment)

Self-sovereign identity lifecycle on top of protocol v3 (protocol version remains `3`;
generation-0 encodings/vectors unchanged): root-anchored generations with dual
certificates, peer root pinning, encrypted backup/recovery, authenticated multi-device
enrollment, and local device revocation. Shipped in `v0.1.0-alpha.3` (M3 exit gate
met).

#### Added

- **Crypto (`peergent-crypto`):** `PqKeyOrigin` (`fresh`/`legacy_v1_derived`),
  `RootPublicKeys`, `SignatureDomain::{IdentityRotate, DeviceEnroll}`;
  `Identity::{generation, pq_key_origin, root_pq_origin, root_public_keys,
  rotation_cert, previous_cert, rotate}` with root-signed `rotation_cert` +
  previous-generation operational `previous_cert` over exact
  `peergent/identity/rotate/v3\0` bytes (gen1 equality enforced; root
  Ed25519+ML-DSA seeds and root X25519 public retained; fresh operational keys per
  rotation); generation-aware `PublicIdentity` optional fields (omitted at gen0,
  explicit zero canonicalized, strict validation/root cert/pinned rotation helpers,
  `root_public_keys`, `verify_previous_rotation`, `verify_pinned_rotation`);
  `ml_dsa_fingerprint`; keystore v3 (`IdentitySecretsV3`, origins, root fields,
  `previous_cert`, v1/v2/v3 read-only legacy support, `keystore_version`);
  `Zeroizing<String>` `SecretBundleV1` export/import capped at 16 KiB;
  `peergent-backup` v1 passphrase/recovery-code encryption/decryption with pre-KDF
  `parse_backup_header` (`m 19,456..=262,144 KiB`, `t 2..=6`, `p 1..=2`, 16 B salt,
  24 B nonce, ciphertext ≤32 KiB, raw ≤64 KiB), 12..=1024-byte passphrase rule,
  zeroizing/redacted `RecoveryCode` (24 words, 23 uniform 6-bit data words + checksum
  `SHA-256("peergent/recovery-code/v1\0" || canonical words)[0] >> 2`, 138 bits);
  `dev1` enrollment payload/code (`DeviceEnrollmentPayload`, `create/decode`,
  strict signing bytes with default-empty retained `sig`, 32 KiB cap) and
  device-enroll open/confirm/complete transcript builders;
  `peergent_core::{validate_device_name, validate_device_id, new_device_id}`.
- **Crypto errors/types:** `CryptoError::{InvalidEnrollment, InvalidRecoveryCode,
  InvalidBackup, InvalidSecretBundle}`; `MAX_SECRET_BUNDLE_BYTES`,
  `MAX_BACKUP_FILE_BYTES`, `MAX_BACKUP_CIPHERTEXT_BYTES`,
  `MAX_DEVICE_ENROLL_CODE_BYTES`, `DEVICE_ENROLL_TTL_MS`, `DEVICE_ENROLL_DIAL_TIMEOUT`.
- **Store schema v7 (`peergent-store`):** `SCHEMA_VERSION = 7`; identity
  `key_generation`; relationship `peer_key_generation` + `peer_root_ed25519_pub`/
  `peer_root_x25519_pub`/`peer_root_ml_dsa_pub` with v6→v7 backfill only for rows with
  both PQ pins non-empty; `devices` table (canonical UUIDv4 simple id, validated name,
  active/revoked, exactly one current active via partial unique index); `DeviceStatus`,
  `StoredDevice`, `IdentityRotationStoreOutcome`; `has_any_state`,
  `insert/get/get_current/list_devices`, `ensure_current_device`,
  `record_enrolled_device` (atomic audit), `initialize_identity_with_devices` (atomic
  identity+devices+audit), `rotate_identity_and_revoke` (atomic identity update, live
  relationship revocation + per-peer audits, active non-current device revocation +
  per-device audits, `identity_rotated` audit with old/new/root origins passed from the
  decrypted identity, rollback on any validation error).
- **Daemon identity lifecycle (`peergent`):** per-data-dir 0600 `identity.lock`
  (`IDENTITY_LOCK_WAIT=5s`; open waits, writers try-lock → `IdentityBusy`),
  `identity.json.next` commit ordering with fsync/parent-dir fsync and open
  reconciliation (adopt committed `.next` matching row, discard stale `.next`, remove
  orphan `.next` only when store has no rows, fail closed untouched for user rows/
  mismatches, identity-less partial cleanup); `Daemon::init_with_device_name` /
  `init_with_options_and_device_name`; getters `key_generation`, `keystore_version`,
  `pq_key_origin`, `root_pq_origin`, `current_device`, `list_devices`,
  `active_device_count`; `create_backup_with_passphrase`,
  `create_backup_with_recovery_code`, `restore_from_backup` (fresh device, v3 keystore,
  audit), `write_backup_file_new` (0600 atomic no-overwrite hard-link writer);
  `rotate_identity`, `revoke_device`, `IdentityRotationOutcome`; errors
  `IdentityBusy`, `DeviceEnrollmentUnavailable`, `DeviceEnrollmentExpired`,
  `DeviceEnrollmentRejected`, `DeviceNotFound`, `DeviceNotRevocable`.
- **Pairing root pinning/transition rules:** relationships pin generation + root keys;
  `TrustedPeerBaseline`, `validate_transition_against_baseline`,
  `validate_pairing_transition`, `peer_keys_rotated`; root mismatch/rollback/same-gen
  swap/skipped generation/partial reuse/unauthorized previous-generation cert rejected
  before dial (invitee) or before consume/SAS (host, generic `pairing_reject`, continue
  waiting); `PairingPeerSummary` always in `PairingPrompt`; `RelationshipReplacement`
  adds old/new generation + `keys_rotated`; `relationship_superseded` audit adds those
  fields; pinned root/current keys persisted.
- **Device enrollment (`peergent`):** wire frames `device_enroll_open/confirm/bundle/
  complete/ack` (strict v3 frames; `SecretBundleWire` redacted Debug/zeroizing; frame
  buffers zeroized best-effort); `DeviceJoinHost` (`start`, `enrollment_code`,
  `expires_at_ms`, `endpoints`, `wait_for_existing_device`), `DeviceJoinOptions`,
  `DeviceJoinPrompt/Outcome`, `Daemon::enroll_device`, `DeviceEnrollPrompt/Outcome`;
  hybrid Noise/TCP only, fresh temporary gen0 identity, hash-compared one-time secret,
  expected-agent pin, invalid pre-prompt opens close/continue without burning code,
  dual human SAS prompts, signed open/confirm/complete/ack, fresh-dir locked commit
  with `.next`→store→rename, atomic existing-device roster record/audit; production
  timeout budgets (dial 60 s, accept/IO 10/15 s, human waits 300 s, post-persist 15 s,
  TTL 600 s; TTL expiry during accepted prompt does not abort).
- **CLI (`peergent-cli`):** `init --device-name`; `identity rotate`; `identity backup
  create --out <file> [--mode passphrase|recovery-code]`; `identity backup restore
  --in <file> [--device-name]`; `devices list|join|enroll|revoke` with TTY gates,
  confirmation warnings (device data/keys kept, manual re-pair, backups root-equivalent,
  stop/restart serve/MCP), code-phishing/fingerprint warnings, `--expect-agent`,
  `--code-file`, bounded code/backup file reads, backup-output no-overwrite/atomic
  0600 writing, backup passphrase distinct from local passphrase; status/doctor fields
  `key_generation`, `device_id`, `device_name`, `devices_active`, `keystore_version`,
  `legacy_keystore`, `pq_key_origin`, `legacy_pq_keys`, `root_pq_origin`,
  `legacy_root_keys`, doctor `warnings`; peer JSON `peer_key_generation`;
  `PEERGENT_BACKUP_SECRET`.
- **MCP:** unchanged six tools; `peergent_status` adds `key_generation`,
  `peergent_list_peers` adds `peer_key_generation`; no identity/device lifecycle tool.
- **Tests/evidence:** `lifecycle_vectors`, `secrets_contract`, `backup_contract`,
  `enrollment_contract` (crypto); `identity_store_v7`; `identity_lifecycle_flow`,
  `pairing_transition_flow`, `enrollment_flow`; CLI `lifecycle_cli`; MCP generation
  test; daemon unit tests for transition helper/root mismatch/partial reuse/keys_rotated
  and pairing host raw stale-open; enrollment timeout/TTL/ack-loss/invalid-open tests;
  fuzz targets `decode_enrollment_code`, `parse_recovery_code`, `parse_backup_header`,
  `import_secret_bundle` (60 s each locally, 0 crashes/hangs; 1,315,509 / 1,388,815 /
  1,386,949 / 1,375,762 runs); ignored release perf
  `peergent-crypto/tests/perf_lifecycle.rs`, `peergent/tests/perf_lifecycle.rs`
  (rotation 1.878 ms, pinned verify 0.471 ms, backup 76.698/75.774 ms, recovery
  0.0015/0.0020 ms, enrollment e2e 28.0 ms); measured rotated `prg3` invite 28,084 B
  and `dev1` enrollment code 12,331 B.
- **Docs:** PROTOCOL §13 (+ updated identity/wire/pairing headers), THREAT_MODEL
  identity lifecycle section/residuals, SECURITY scope/non-promises, README commands/
  env/features/tests, ROADMAP Task 2 delivered, ADAPTERS status, main design spec,
  Task 2 spec §15 as-built.

#### Changed / fixed

- `encrypt_keystore` now always writes v3 (was v2); v2/v1 remain readable and are never
  rewritten automatically.
- `PairingPrompt` gains `peer` summary (CLI prints peer summary/fingerprint/generation
  for every pairing); `RelationshipReplacement` gains generation transition +
  `keys_rotated`; `relationship_superseded` audit adds old/new generation/keys_rotated.
- `PublicIdentity` gains optional generation/root/cert fields (omitted at gen0);
  `SignatureDomain` adds `IdentityRotate` and `DeviceEnroll`.
- `write_private_file` now uses unique sibling temp + parent-dir fsync.
- `DeviceJoinOptions` Debug redacts passphrase; `SecretBundleWire`/bundle and
  `WireMessage` bearer `secret_b64` fields are Debug-redacted; wire frame buffers and
  `DecodedDeviceEnrollment.secret` are zeroized; `IdentitySecretsV3::to_identity` and
  `Identity::from_rotated_material` reject operational root-key reuse and decoded secret
  arrays are zeroized.
- Pairing baseline lookup uses the live relationship only
  (`Store::get_live_relationship_by_agent`), so a newer revoked/expired history row can
  never bypass transition checks or hide replacement warnings.

#### Residuals / non-goals (explicit)

- No sync/fan-out, per-device messaging keys, multi-device mailbox, cloud/server
  escrow, remote wipe, or message-DB backup; device records are local metadata only.
- Local rotation/revocation never contacts/erases other devices; they keep old
  keys/data and can serve peers not yet re-paired. Existing peers keep old pins until
  manual human-SAS re-pair.
- Root seeds, keystores, v1/v2 legacy files, and backups are root-equivalent bearer
  credentials for new peers or peers still at that snapshot generation; old backups
  stay decryptable forever/are not revocable; peers pinned at later generations reject
  stale snapshots (same-gen swap/missing previous-gen cert/skipped generation).
- Enrollment code phishing/stolen-code remains a human-verification boundary
  (`--expect-agent` + fingerprint comparison mitigate); TCP-only enrollment; TTL does
  not interrupt an already-accepted human prompt.
- v1 operational origin becomes `fresh` after rotation, but root ML-DSA seed stays
  `legacy_v1_derived` (`root_pq_origin`) until a fresh identity.
- Ack-loss/partial enrollment persistence is not rolled back; reopening/new-code
  re-enrollment repairs rosters. Lock protects files, not already-running serve/MCP
  processes (restart after cross-process rotation). TTY is an automation guard, not
  proof of a human; same-user env/file access and SQLite tampering are outside scope.
- Backups restore only into fresh data dirs; downgrade to older binaries is unsupported
  and fails closed.

### M3 Task 1 — Protocol v3 hybrid post-quantum cryptography

Protocol v3 makes peer-to-peer key exchange hybrid **X25519 + ML-KEM-768** and peer
authentication hybrid **Ed25519 + ML-DSA-65** (both signature halves required on every
active path), with mandatory responder hybrid channel authentication on both transports.
This is a breaking pre-1.0 protocol/data-format change: there is **no protocol v2
compatibility or cryptographic downgrade** — v2 invites/peers/envelopes are rejected with
clear errors — while local data is preserved via explicit migrations and display-only
legacy history. Shipped in `v0.1.0-alpha.3` (M3 exit gate met).

#### Added

- **Core v3 types (`peergent-core`):** `PROTOCOL_VERSION = 3`; strict
  `HybridSignature { ed25519, ml_dsa }` (canonical base64url, `deny_unknown_fields`,
  default-empty unsigned construction); v3 `MessageEnvelope` (`v = 3`, hybrid `sig`,
  `signing_bytes` clears both halves, `validate_basic` rejects non-v3 with
  `unsupported envelope version {v}; protocol v3 requires v=3`); read-only strict
  `LegacyMessageEnvelope` (v1 schema, string `sig`) for display-only history.
- **Crypto v3 (`peergent-crypto`):**
  - Four-key `Identity` (Ed25519, X25519, ML-DSA-65, ML-KEM-768); `generate()` draws four
    independent OS-random seeds; `from_secret_material`; migration-only
    `from_legacy_secret_bytes` (documented residual, Task 2 must re-randomize on
    rotation). Redacted `Debug`, zeroizing secret seeds/drop hygiene.
  - `SignatureDomain::{Invite, PairOpen, PairConfirm, Envelope, ChannelAuth}` with exact
    `peergent/sig/v3/{purpose}/{ed25519|ml-dsa-65}\0` prefixes; `Identity::sign` and
    `verify_hybrid_signature` (canonical encoding + lengths, Ed25519 `verify_strict`,
    strict ML-DSA-65 decode/verify, both required, `InvalidSignature` without per-half
    oracle); old Ed25519-only `verify_signature` removed from protocol paths.
  - Strict v3 `PublicIdentity` (`ml_dsa_pub`, `ml_kem_pub`, `deny_unknown_fields`, Ed25519
    point check, X25519 contributory-key check, ML-KEM encapsulation-key validation,
    shared strict decode helpers).
  - Tri-state pin classifier `classify_peer_pins(ed, x, ml_dsa, ml_kem) ->
    PeerKeyState::{Complete(PeerPublicKeys), LegacyV2, Corrupt(reason)}` (both PQ empty +
    valid classical → legacy; all valid → complete; partial/malformed → corrupt).
  - `prg3` invite v3 (`v = 3`, hybrid `sig` over payload with both halves cleared,
    `Invite` domain, `MAX_INVITE_CODE_BYTES = 32 KiB` before decode and on creation, clear
    `prg1`/v1/v2 payload rejection, measured 12,281-byte code / 12,232-char payload part
  encoding a 9,174-byte JSON payload).
  - Transcript builders `pair_open_signing_bytes`/`pair_confirm_signing_bytes` (`/v3`
    prefixes), `channel_auth_responder_bytes` (`peergent/channel-auth/v3/responder\0 ||
    binding`), SAS domain `peergent/sas/v3\0` (pinned vector `[0x42;32]` → `427126` /
    `opal,baker`, asserted different from v2).
  - Keystore v2 writes four secret seeds (Argon2id bounds/AAD updated to v2); v1 remains
    readable and derives PQ seeds via `peergent/pq/v3/{mldsa,mlkem}-seed\0` (same
    `agent_id`); unknown versions/KDF/params/fields fail closed; plaintext payload
    zeroized.
  - Pinned vectors (`tests/vectors/peergent_v3.rs`), mandatory FIPS 203 ML-KEM-768 and
    FIPS 204 ML-DSA-65 ACVP KATs with upstream provenance
    (`tests/vectors/fips_acvp.rs`), negative/domain/malformed loops, and
    `scripts/verify-v3-interop.sh` independently verifying all 12 published
    Ed25519/ML-DSA-65 signature halves with OpenSSL 4.1.0.
- **Transport v3 (`peergent-transport`):** `snow` removed; `clatter 2.3.0` PQNoise
  `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256` (features `std`,
  `use-chacha20poly1305`, `use-sha`, `use-25519`; no legacy ML-KEM) with our seed-based
  `MlKem768` adapter over RustCrypto `ml-kem 0.3.8` (single ML-KEM dependency in the
  build graph), prologue `peergent/transport/v3\0`, 4-message handshake
  (`1,216/3,568/2,368/1,120` bytes pinned; handshake hash
  `f5f78863…a46c`), 4-byte handshake framing cap 65,535, hybrid static-key pinning
  (X25519 + full 1,184-byte ML-KEM key) before msg3, `RemoteKeyMismatch`, empty-payload
  enforcement, `catch_unwind` panic boundary → `TransportError::Noise`, const cap
  invariant, `NoiseStaticKeys`/`ExpectedTcpPeer`/`AuthenticatedPeer::NoiseHybrid`.
  iroh: ALPN/exporter labels bumped to `/3`; `ensure_hybrid_tls_group` via `noq 1.7`
  `HandshakeData` requires `X25519MLKEM768` immediately after handshake before
  `open_bi`/`accept_bi` and before exporter binding; missing/classical groups fail closed
  (raw classical-only endpoint test); old ALPN `/1` rejected.
- **Wire/channel authentication (`peergent`):** strict `WireFrame {v:3, message}`
  (missing/wrong/non-integer version and envelope version prechecks with clear
  `Protocol` errors; bare v2 frames rejected before state); `ChannelHello {}` /
  `ChannelAuth { signature }`; `responder_channel_auth` and `initiator_channel_auth`
  helpers (fixed-purpose responder signature over channel binding; dialer verifies
  Ed25519 + ML-DSA-65 before sending any secret/envelope); per-endpoint channel-auth
  dial race so an impostor endpoint failing auth only fails that attempt and fallback
  continues; `DaemonError::LegacyRelationship`.
- **Daemon/pairing/Postbox v3 (`peergent`):** v3 channel-key checks and pairing
  transcripts with hybrid signatures; `PairingPrompt { sas, replacement:
  Option<RelationshipReplacement> }` with old/new relationship ids, `pq_keys_changed`,
  short ML-DSA fingerprints computed before SAS confirmation on both host and join;
  `relationship_superseded` audit gains `pq_keys_changed`; pin-state guards at
  submit/draft/approve/deliver/dial/Postbox queue/drain/fetch/inbound; v3 envelope
  build/verify with hybrid signature; inbound legacy/corrupt pin audit reasons;
  transactional identity PQ migration on daemon open with `identity_pq_migrated` audit
  once; partial/mismatched identity PQ columns → `IdentityMismatch`; legacy v1 message
  history stays display-only; Postbox fetch skips legacy rows (`legacy_skipped`) and
  audits/refuses corrupt pins without network access, drain cancels pending legacy rows
  locally (`legacy_relationship`), withdraws deposited legacy rows normally, and
  cancels pending corrupt-pin rows locally (`corrupt_peer_keys`, no deposit) while
  continuing other due rows; sealed plaintext envelope-version precheck
  (`InvalidPlaintext`); forged hybrid signature rejection in Postbox tests.
- **Store schema v6 (`peergent-store`):** `SCHEMA_VERSION = 6`; `identity.ml_dsa_pub`,
  `identity.ml_kem_pub`, `relationships.peer_ml_dsa_pub`,
  `relationships.peer_ml_kem_pub` (`TEXT NOT NULL DEFAULT ''`); in-place v1–v5 → v6
  migrations preserving rows; `StoredEnvelope::{V3, LegacyV1}` accessors and v3-only
  message inserts; transactional/idempotent `migrate_identity_pq` (audit-once, rejects
  partial/mismatched columns); `PostboxCancelReason::LegacyRelationship`;
  `reconcile_postbox_outbox` legacy pending delete/deposited withdraw-pending behavior;
  `cancel_pending_postbox_outbox` for corrupt-pin local cancellation (store stays
  crypto-free).
- **CLI/MCP surfacing:** `protocol_version: 3` in status/doctor/MCP status; `key_state`
  (`v3`/`legacy_v2`/`corrupt`) + `legacy_v2` peer fields; CLI `inbox` message JSON adds
  `legacy_v2` (MCP has no inbox/poll tool); `legacy_skipped` in CLI Postbox fetch/poll
  reports (`PostboxFetchReport`); pre-SAS replacement warning lines (old/new relationship
  ids, `pq_keys_changed`, old/new short ML-DSA fingerprints) on `pair host`/`pair join`;
  six MCP tools unchanged.
- **Fuzzing/performance evidence:** workspace-excluded `fuzz/` cargo-fuzz crate with
  `decode_invite`, `wire_frame`, `postbox_plaintext`, and `noise_handshake_frames`
  targets (bounded local sessions recorded in `docs/PROTOCOL.md` §12 and design spec
  §15); ignored release-mode perf tests (`perf_v3` in crypto/transport and
  `iroh_flow::measure_iroh_local_relay_pairing_with_channel_auth`) with regression
  bounds and recorded numbers (~1.57 ms hybrid sign, ~0.63 ms verify, ~0.65 ms
  TCP hybrid handshake, ~0.98 ms iroh connection, ~5.21 ms full iroh local-relay
  pairing on the development host).
- **Tests/docs:** new `legacy_v3_flow` integration tests, channel-auth negative/replay
  tests, v2 rejection tests, migration/pin-state/outbox-skip tests; `docs/PROTOCOL.md`
  rewritten for v3 with §11 vectors/KAT/interop evidence and §12 performance/fuzz/
  migration matrix; threat model, README, SECURITY, ROADMAP, ADAPTERS, design specs and
  plan synchronized.

#### Changed

- Wire protocol version `3` (`WireFrame` wrapper, `prg3` invites, envelope `v = 3`);
  SAS uses `peergent/sas/v3\0` (v2 SAS codes are not comparable); pairing transcript
  domains `/v3` and hybrid signatures.
- Keystore written as v2; SQLite schema written as v6. Existing keystore v1 / schema
  v1–v5 data are migrated/read as above; a v2 store is not readable by alpha.2 and
  v3 peers are not compatible with alpha.2/v2 peers.
- TCP Noise pattern changed from `Noise_XX_25519_ChaChaPoly_BLAKE2s` (3 messages) to
  `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256` (4 messages); iroh ALPN/exporter
  `/1` → `/3` with required `X25519MLKEM768` group.
- Every connection now starts with `channel_hello`/`channel_auth` before
  `invite_open`/`envelope`; dialers send `channel_hello` immediately after connecting.
- Peer pin storage/status adds ML-DSA + ML-KEM keys and `key_state`; legacy v2
  relationships are read-only status rows requiring v3 re-pairing; legacy v1 messages
  display with `legacy_v2: true`.
- Invite code is ~12.1 KiB for a short identity/one TCP endpoint (max 32 KiB), larger
  than a single QR frame; UI/QR flows must use multi-frame transfer or a shorter
  presentation, never a protocol downgrade.
- `PostboxPlaintext` still `v = 1` and Postbox wire protocol is unchanged, but its
  sealed inner envelope must be v3; Postbox record sealing itself remains classical
  X25519 + XChaCha20Poly1305 (documented residual; not hybrid PQ yet).
- Dependencies: added `ml-kem 0.3.8`, `ml-dsa 0.1.3`, `clatter 2.3.0`,
  `noq 1.7.0` (direct, unified with iroh); removed `snow`.

#### Security / residuals documented

- Mandatory responder hybrid channel authentication closes active Ed25519-only iroh
  impersonation for invite secrets/envelopes; per-endpoint channel auth prevents an
  impostor endpoint from blocking fallback. Both Ed25519 and ML-DSA-65 (and both X25519
  and ML-KEM-768) must be broken to defeat v3 peer security; no downgrade path exists.
- `clatter`, `ml-kem`, `ml-dsa`, and iroh/noq/rustls are unaudited third-party crates;
  clatter lacks SEEC bad-RNG hardening (RNG panic caught fail-closed); no independent
  executable exact-suite PQNoise interop (`herrie` only publishes BLAKE2s vectors);
  FIPS ACVP KATs + deterministic transcript + OpenSSL hybrid-composition verification
  are the recorded evidence.
- Keystore v1 migration derives PQ seeds deterministically from the legacy Ed25519 seed
  (old v1 backup + passphrase ≡ migrated identity); fresh v2 identities are independent;
  Task 2 must re-randomize on rotation/re-encryption.
- Postbox sealing remains classical (harvest-now-decrypt-later applies to queued Postbox
  records if X25519 breaks); invites exceed single-QR capacity; v2-era traffic is not
  retroactively protected; metadata visibility is unchanged.

### Verification (M3 Task 1)

- `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets --
  -D warnings` clean.
- `cargo test --workspace` debug and `cargo test --workspace --release` green: **368
  passed, 0 failed, 4 ignored** per profile (the 4 ignored tests are release-only
  performance measurements, run separately with `--ignored --nocapture`).
- `cargo build --release --workspace` green; release CLI smoke (`--version` =
  0.1.0-alpha.2, `status` has `protocol_version: 3`) and MCP stdio smoke
  (`initialize` + `tools/list`, six tools) green.
- Independent OpenSSL 4.1.0 script `scripts/verify-v3-interop.sh`: all 12 published
  Ed25519/ML-DSA-65 signatures over the exact domain-separated messages verified.
- cargo-fuzz 0.13.2/nightly, 60 s per target: `decode_invite` 1,162,184 runs;
  `wire_frame` 115,379; `postbox_plaintext` 1,013,365; `noise_handshake_frames`
  151,412; 0 crashes/hangs/OOMs; table in `docs/PROTOCOL.md` §12.2.
- Release perf (ignored tests, dev host): hybrid sign ~1.57 ms, verify ~0.63 ms,
  identity keygen ~0.35 ms, ML-KEM keygen/encap/decap ~0.014/0.006/0.009 ms, SAS
  ~0.0006 ms; TCP hybridXX handshake + 2 JSON frames ~0.65 ms/conn (20 loopback);
  iroh local-relay connection + 2 JSON frames ~0.98 ms/conn (5); iroh local-relay full
  pairing incl. channel auth ~5.21 ms/pair (3 fresh pairs). Numbers/commands/bounds in
  `docs/PROTOCOL.md` §12.1 and design spec §15.
- Local Markdown links 0 broken; tracked old-token grep 0; `git diff --check` clean.
- Independent implementation/security review #1 (fresh reviewer): **0 Critical, 2
  Important, 10 Minor** — all fixed (Iroh/TCP/wrong-key/missing/short/non-hello/host-retry
  channel-auth negative tests; always-on seeded malformed-input loops; doc/test precision
  and API tightening listed in the M3 design spec §15). Focused re-review: **CLEAN** (no
  remaining/new Critical or Important; 2 doc-precision Minors fixed).

## [0.1.0-alpha.2] — 2026-12-28

Milestone 2 release of **Peergent** (Peer + Agent): M2 Tasks 4–6 — explicit
per-relationship Direct mode, deterministic inbound prompt-injection defenses, and
Postbox blind offline store-and-forward with a durable SQLite v5 sender outbox — on top
of M1 + M2 Tasks 1–3 from `v0.1.0-alpha.1`. M2 exit gate met.

Pre-1.0 breaking changes documented in this release (non-exhaustive; see each task's
`Changed` section): `SubmitOutcome`, `ResolveOutcome`, and `BrokerDraftOutcome` gained
`Queued`; SQLite schema is v5 with in-place migrations from v1–v4; `ReviewInput`,
`BrokerInput`, and `AcpDraftRequest` gained required `inbound_flags`; `Part::File.mime`
validation tightened; no change to the existing Noise/iroh wire protocol, pairing,
envelope v1, or the six-tool MCP surface. The reference Postbox relay is
in-memory plain TCP for local/private/testing scope; the deployable Concierge service is
M6. Alpha software: do not use it to protect sensitive data in adversarial settings; see
`docs/THREAT_MODEL.md`.

### M2 Task 6 — Postbox

Blind ciphertext-only store-and-forward for offline recipients, with explicit queued
delivery semantics, a durable SQLite v5 sender outbox, recipient polling with direct
inbound parity, and CLI/MCP status integration. Reference relay is an in-memory plain-TCP
service for local/private/testing scope; the deployable durable/TLS/QUIC/admission-
controlled **Concierge** service is M6 on the same protocol. Shipped in
`v0.1.0-alpha.2` (M2 exit gate met).

#### Added

- **New crate `peergent-postbox`** (Apache-2.0, `#![forbid(unsafe_code)]`; also ships
  `examples/relay.rs`, a runnable local/private in-memory plain-TCP reference relay:
  `cargo run -p peergent-postbox --example relay -- 127.0.0.1:7000`; M6 Concierge is the
  deployable durable/TLS/QUIC/admission service):
  - Protocol constants and strict `deny_unknown_fields` types: `PostboxRecord`,
    `PostboxPlaintext`, `PostboxRequest`/`PostboxResponse` (Deposit/Fetch/Ack;
    Deposited/Fetched/Acked/Error with stable snake_case codes), `DepositResult`,
    `PostboxErrorCode`/`PostboxError` (retryable vs terminal classification).
  - Exact bounded framing: 4-byte big-endian length + JSON (request ≤128 KiB, response
    ≤1 MiB; reader rejects oversize length before allocation; zero/truncated/closed
    cases typed).
  - Strict validation: canonical base64url (re-encode equality), 16-byte routing/deposit
    IDs, 32-byte ephemeral pub, 24-byte nonce, ciphertext 16..=65,552 bytes, record
    version precedence, relay TTL `now < expires <= now + 72h + 5min`, fetch ≤8 routing
    IDs, ack ≤64 deposit IDs, request version checked first (top-level `v != 1` →
    `unsupported_version` even with unknown future fields).
  - Sealing helpers: `routing_window` (24 h epochs, `[base.saturating_sub(4),
    base.saturating_add(1)]`, ≤6 IDs, never truncated; minute-by-minute saturation sweep
    test), `seal_envelope` (ephemeral X25519 + XChaCha20Poly1305; `expires =
    min(envelope.expires_at_ms, now+72h)` > now; plaintext ≤64 KiB; context-bound
    key/AAD; low-order keys rejected), `open_record` (derived+expected window check,
    AEAD open, strict plaintext v1, matching record/plaintext expiry, `expires > now`,
    `expires <= envelope.ts_ms + 72h + 2*skew`, envelope expiry ≥ sealed expiry; typed
    `PostboxOpenError` codes). Sender authentication explicitly rests only on the inner
    Ed25519 envelope signature + pinned relationship key, not AEAD.
  - `PostboxApi` injectable trait + `TcpPostboxClient` (`PostboxClientConfig
    { io_timeout_ms }`, default 10 s total deadline covering DNS/connect/write/read;
    one connection per request; strict response validation before crypto/ack: version,
    count ≤8, canonical fields/lengths, unique deposit IDs, ack deleted ≤ requested;
    malformed → `Protocol`, oversize prefix → `FrameTooLarge`, server errors mapped).
  - `PostboxEndpoint::parse`: `tcp://host:port` only; IPv4/DNS (ASCII labels, ≤253,
    no trailing dot)/bracketed IPv6; port 1..=65535; no credentials/path/query/fragment/
    whitespace/control; public hosts allowed with plain-TCP metadata note.
  - In-memory blind reference relay: `PostboxQueue` + `PostboxServer`
    (`PostboxServerConfig` defaults 16 records & 512 KiB decoded ciphertext per mailbox,
    1024 records & 16 MiB global, 1024 routing-ID mailboxes, 4096 tombstones, 64
    connections, 10 s IO timeout; injectable Unix-ms clock via `start_with_clock`).
    Idempotent `(routing_id, deposit_id)` deposit with canonical record hash; differing
    payload conflict; positive tombstones for acked records (record hash + expiry);
    negative tombstones for ack-before-deposit (expire `now+72h+5min`, late deposit is a
    duplicate no-op); duplicate ack never downgrades a positive tombstone; bounded
    tombstones evict earliest-expiring (tie-break key); lazy expiry purge; Fetch dedupes
    ≤8 IDs in request order/insertion order capped at 8 records without deleting; Ack
    returns deleted count and tombstones every `(routing_id, deposit_id)` including
    unknown IDs. TCP server enforces connection semaphore (excess dropped), per-connection
    timeout, malformed/unknown/oversize request errors while continuing to serve, and
    never allocates past frame caps.
- **`peergent-crypto::postbox`**: static-X25519-DH routing secret/routing ID
  (`SHA-256("peergent/postbox/route/v1\0" || secret || lp(rel_id) || generation_be ||
  epoch_be)[..16]` base64url), message key (`SHA-256("peergent/postbox/key/v1\0" ||
  ephemeral_shared || lp(sender) || lp(recipient) || lp(rel_id) || generation_be ||
  ephemeral_pub || recipient_pub)`), binary AAD (`"peergent/postbox/aad/v1\0" || v ||
  routing_raw || deposit_raw || expiry_be || ephemeral_pub`), `postbox_seal`/
  `postbox_open` (XChaCha20Poly1305, 24-byte random nonce, ephemeral pub bound into AAD
  internally, low-order/zero DH rejected). Published pinned vectors for routing ID, key,
  AAD, and deterministic ciphertext; wrong-context/tamper/low-order tests.
- **Store schema v5 + transactional outbox** (`peergent-store`): `postbox_outbox` table
  + indexes; transactional v1/v2/v3/v4→v5 migrations preserving rows; constants
  `MAX_POSTBOX_OUTBOX_PER_RELATIONSHIP=32`, `MAX_POSTBOX_OUTBOX_TOTAL=256`; types
  `StoredPostboxOutbox`, `NewPostboxOutbox` (includes signed envelope for atomic message
  insert), `PostboxOutboxState`, `PostboxOutboxCounts`, `PostboxOutboxRef`,
  `PostboxCommitOutcome`/`PostboxCommitRejection`, `PostboxCancelReason`,
  `PostboxOutboxCancel`. Methods: atomic `commit_queued_postbox` and
  `commit_queued_postbox_approval` (relationship active/same generation/`chat.send`/
  envelope-context checks; purge expired rows; idempotent same-`message_id` reuse;
  conflicting relationship/generation/message/deposit rejection; quota check; outbound
  message + outbox insert; approval claim fence verification and atomic finish;
  idempotent post-success retry), `rollback_queued_postbox`/
  `rollback_queued_postbox_approval` (only still-pending rows; approval reopened pending,
  claim cleared; deletes the outbound message row only when newly inserted /
  `delete_message=true`, preserving pre-existing identical history rows), CAS
  `mark_postbox_deposited`, `mark_postbox_deposit_failed`,
  `mark_postbox_withdraw_pending`, `mark_postbox_withdraw_failed`,
  `delete_postbox_outbox(message_id, expected_state)`, `list_due_postbox_outbox`
  (active + same generation + non-space-only), `list_withdraw_postbox_outbox` (paused
  relationships excluded), `expire_postbox_outbox`, `reconcile_postbox_outbox`
  (`Paused` suspended/untouched; inactive/revoked/expired → `relationship_inactive`;
  generation mismatch → `generation_mismatch`; missing `chat.send` →
  `capability_missing`; CAS once to `withdraw_pending`), counts.
- **Daemon Postbox integration** (`crates/peergent/src/postbox.rs` + daemon changes):
  - `DaemonOptions::with_postbox(Arc<dyn PostboxApi>)`, `Daemon::postbox_enabled`,
    `Daemon::postbox_outbox_counts`; `DaemonError::Postbox(PostboxError)` carries the
    typed Postbox failure/code (e.g. `Server(RecordTooLarge|Expired|Conflict|
    QuotaExceeded|InvalidRecord)`) instead of only display text; new
    `DaemonError::TransportDisabled` (iroh disabled locally, replacing the old
    `InvalidRequest` string), `PostboxNotConfigured`. Pure
    `is_postbox_queueable_delivery_error`: only
    `MissingPeerAddress`, `Timeout`, `TransportDisabled`, `Transport(Io|Timeout|Closed|
    Iroh)`; never identity/protocol/peer-`Error`/crypto/json/size/Noise/invalid-address.
    Multi-endpoint dialing prefers `RemoteKeyMismatch`, then any non-queueable error,
    then the first queueable error so a reachable peer's rejection is not masked.
  - Direct-first `deliver_with_postbox`: queue only when Postbox configured and direct
    error queueable; serialize commit + immediate deposit with outbox drains using an
    in-process `tokio::sync::Mutex` plus non-blocking 0600 OS lock file
    `{data_dir}/postbox-drain.lock`; expire and audit `postbox_outbox_expired` rows
    before reuse/commit (the store commit still purges expired rows for its own
    contract/quota ordering); reuse existing outbox row by `message_id` without
    re-sealing; seal (≤72 h expiry; oversize/expired/low-order errors audit
    `postbox_queue_failed` and store nothing); atomic commit; immediate deposit:
    success/duplicate → CAS deposited + `postbox_queued`/`postbox_deposited`;
    retryable → attempts+1 + saturating exponential backoff
    `min(5s * 2^(attempts-1), 1h)` + `postbox_queued`/`postbox_deposit_failed`, still
    returns `Queued`; `Expired`/permanent → rollback pending commit (approval reopened
    pending) + `postbox_queue_failed` and overall delivery error. If the OS lock is held
    by another process the row is still committed and immediate network deposit skipped.
  - Explicit outcomes: `SubmitOutcome::Queued { message_id, expires_at_ms }`,
    `ResolveOutcome::Queued { message_id, expires_at_ms }`,
    `BrokerDraftOutcome::Queued { message_id, expires_at_ms }` (`status() == "queued"`,
    `From<SubmitOutcome>`, broker/ACP `drafted` audits include `outcome:"queued"` +
    `expires_at_ms`). `draft_sent` remains direct-ack-only; queued paths emit
    `draft_queued` (`trigger` direct/reviewer_allow/approval + context + `expires_at_ms`).
    `draft_delivery_failed`/`approval_delivery_failed` are emitted only when the overall
    outcome errors. Approval queued resolution finishes approval + message + outbox
    atomically, audits `approval_approved` + `draft_queued`, no `draft_sent`; permanent/
    expired immediate rollback reopens pending and the error path no longer reports a
    false `approval_claim_lost`. Auto-draft reply-chain suppression treats
    `broker_drafted` outcome `sent` or `queued` with the last outbound message id as a
    chain starter.
  - `Daemon::drain_postbox_outbox(now)` → `PostboxDrainReport { expired, cancelled,
    withdrawn, deposited, deposit_failed, withdraw_failed, drain_skipped }`: non-blocking
    in-process + OS locks (`drain_skipped` if busy), expire rows → audit
    `postbox_outbox_expired`; reconcile → `postbox_outbox_cancelled` with reasons;
    withdraw due `withdraw_pending` (limit 16): ack → delete + `postbox_withdrawn`;
    retryable → backoff + `postbox_withdraw_failed`; `Expired` → delete +
    `postbox_outbox_expired`; permanent → delete + cancelled `permanent_rejection`;
    deposit due pending (limit 16): corrupt record → cancelled `permanent_rejection`;
    success → `postbox_deposited {attempts}`; retryable → backoff +
    `postbox_deposit_failed {attempt}`; `Expired` → delete + `postbox_outbox_expired`;
    permanent → delete + cancelled `permanent_rejection`; fail fast after first
    transport-class error (`Io`/`Timeout`/`ConnectionClosed`) across remaining network
    attempts. `Daemon::poll_postbox(now)` requires configured and returns
    `PostboxPollReport { drain, fetch }`.
  - `Daemon::fetch_postbox(now)` → `PostboxFetchReport { relationships, fetched,
    accepted, duplicates, rejected, acked, ack_failed, fetch_failed }`: polls only
    `Active` relationships; one `client.fetch` per relationship with ≤6-ID routing
    window; transport fail-fast; record routing mismatch rejected/audited
    (`routing_mismatch`) and not acked; `open_record` failures rejected/audited/acked;
    re-read relationship + `verify_inbound_postbox_envelope` with typed
    `InboundVerifyError` codes (`relationship_inactive`, `relationship_mismatch`,
    `sender_mismatch`, `recipient_mismatch`, `generation_mismatch`, `channel_mismatch`
    direct-only, `invalid_envelope`, `expired`, `invalid_signature`) → failure audits
    `postbox_rejected` + `inbound_rejected`, acks terminal rejection, no store/auto-draft;
    direct `verify_inbound_envelope` preserves existing variants/messages. Shared
    `ingest_verified_inbound` helper (assess flags, insert dedupe, `message_received`/
    `message_duplicate`, `inbound_flagged` on insert only) used by direct accept and
    Postbox; shared `maybe_spawn_auto_draft` (conditioned only on `inserted &&
    auto_draft_enabled`, Direct-first then `inbound_flags` suppression) spawned before
    the Postbox network ack and independent of ack success. `postbox_received
    {duplicate}` audit; duplicates after lost ack never re-audit `inbound_flagged` or
    spawn a second auto-draft; ack failure audits `postbox_ack_failed` and retries next
    poll; transport ack failure skips remaining acks/fetches while processing the current
    batch locally.
- **CLI** (`peergent-cli`): env `PEERGENT_POSTBOX_URL` (validated `tcp://host:port` when
  any command opens the daemon) and `PEERGENT_POSTBOX_POLL_SECS` (1..=3600, default 30;
  error if set without URL); empty values unset. New `peergent postbox poll` subcommand
  (one-shot `poll_postbox`, pretty `PostboxPollReport` JSON, no TTY, errors if not
  configured). `serve`/pairing serve loops spawn a detached poll task (immediate then
  interval; errors to stderr; activity-only compact `postbox_poll` report line, never
  raw messages) so inbound accept/ack is never blocked. `status`/`doctor` add
  `postbox_mode: "on"|"off"` and `postbox_outbox: {pending, deposited, withdraw_pending}`.
  `send`/`approve` print queued JSON (`status`, `message_id`, `expires_at_ms`);
  `broker_ask_json`/`acp_ask_json` map `BrokerDraftOutcome::Queued`.
- **MCP** (`peergent-mcp`): `peergent_status` adds `postbox_mode` and
  `postbox_outbox_pending`; `peergent_send_draft` handles `Queued` → `{"status":"queued",
  "message_id":...,"expires_at_ms":...}`; instructions/descriptions mention queued ≠
  recipient receipt; six-tool cap unchanged.

#### Changed

- **Breaking for 0.x exhaustive matches (pre-1.0):** `SubmitOutcome`, `ResolveOutcome`,
  and `BrokerDraftOutcome` gained `Queued { message_id, expires_at_ms }`; store schema
  version is **5** (v1–v4 databases migrate in place and preserve rows). No change to
  existing Noise/iroh wire protocol, pairing, envelope v1, or MCP tool set.
- Daemon dialing: iroh-disabled endpoint error is now typed `DaemonError::TransportDisabled`
  (still queueable fallback class, non-fatal with mixed endpoints); multi-endpoint error
  selection prefers `RemoteKeyMismatch`, then any non-queueable error, then first queueable.
- Direct inbound accept now uses the shared ingest/auto-draft helpers (behavior/order and
  all existing tests unchanged; Postbox spawns auto-draft before ack).
- `peergent-cli` dev-dependency `async-trait` for background-poll test; `peergent`
  dev-dependencies `async-trait` (Postbox daemon tests) and `rusqlite` (corrupt-record
  drain test). `peergent-postbox` example relay added for local/private testing.
- Docs synced: `docs/PROTOCOL.md` (new §10 Postbox protocol/constants/vectors/wire/outbox/
  delivery/audit/CLI/MCP + §8 audit events + §9 roadmap), `docs/THREAT_MODEL.md` (new
  Postbox blind relay/who-can-see table + mitigations/residuals + updated non-promises),
  `README.md`, `docs/ROADMAP.md` (Task 6 delivered + M2 exit gate met + current state),
  `docs/ADAPTERS.md`, this changelog, main design spec, Postbox design spec (§8 as-built)
  and implementation plan (As-built/checkboxes).

#### Security notes

- Relay is blind: no keys, plaintext, agent/relationship IDs, message parts, or titles ever
  cross the wire; records are sealed end-to-end. Relay cannot forge sender authorship:
  AEAD authenticates only recipient/relationship/generation context; the inner Ed25519
  envelope signature + pinned peer key is the sole authorship proof (AEAD-valid
  wrong-signature records are rejected/audited/acked and never stored/auto-drafted).
- Exact byte layouts and published vectors for routing ID, message key, AAD, and sealed
  ciphertext; ephemeral public key is bound into AAD internally; low-order X25519 keys
  rejected; all canonical base64url lengths validated before allocation/decryption.
- Quotas/DoS: relay per-mailbox/global records+bytes, routing-ID mailboxes, bounded
  tombstones (ack-before-deposit/duplicates/eviction), Fetch ≤8 IDs/records, Ack ≤64,
  request ≤128 KiB/response ≤1 MiB, connection limit, IO timeout, malformed/oversize
  clients get typed errors and server continues; sender outbox 32/256 quotas, expiry
  purge, saturating backoff ≤1 h, fail-fast drain/fetch, total client IO deadline, and
  background serve poll task that never blocks inbound accept/ack.
- Atomic queued commits (message + outbox, approval finish + claim fence), idempotent
  retries by deterministic/message id, rollback only pending rows (reopens approvals),
  CAS transitions, serialized drains/immediate deposits (in-process mutex + 0600 OS lock),
  paused suspension, revoked/generation/capability cancellation/withdraw + tombstones,
  recipient hard verification + dedupe + terminal ack, and lost-ack redelivery without
  duplicate storage/auto-draft.
- Audit events use stable codes/counts/IDs only — verified no plaintext, ciphertext,
  routing/deposit IDs, or keys in audit details.
- Residuals explicit in docs/THREAT_MODEL.md: relay epoch linkability via overlapping
  routing windows/batches; plain TCP metadata until M6 TLS/QUIC Concierge; recipient
  static-key forward-secrecy gap for ≤72 h queued records (sender static compromise leaks
  routing metadata, not content); unauthenticated reference relay API/global quota
  exhaustion (local/private/testing scope); relay drop/withhold/replay (availability);
  no push/wake (polling only); clock skew beyond ±5 min; `routing_mismatch` records not
  acked (availability-only fetch-slot residual); tombstone idempotency best-effort under
  cap pressure; revocation withdrawal best-effort on next sender drain/poll (no remote
  push; recipient verification is the hard block); `Queued` ≠ delivery receipt.

#### Tests

- **317 workspace tests** debug + release (was 237), `cargo fmt --check` and
  `cargo clippy --workspace --all-targets -- -D warnings` clean; release build, CLI/MCP
  smoke, doc link check, old-token grep, and `git diff --check` verified.
- `peergent-crypto` postbox: 5 new unit tests (routing secret symmetry/low-order, pinned
  routing ID/domain separation, pinned key/AAD vectors, seal/open roundtrip + fixed-nonce
  vector, tamper/wrong-context/low-order rejection).
- `peergent-postbox`: 32 tests (16 unit: framing roundtrip/oversize/truncation/zero,
  error retryable classification/codes, protocol ciphertext limits/canonical lengths/TTL
  window/request bounds/strict wire shapes/record hash, endpoint valid/invalid forms,
  fetched response validation, routing-window saturation sweep; 7 seal/open integration
  tests incl. forged AEAD-valid bad-signature decrypt success + signature failure, expiry/
  plaintext mismatches/low-order/tamper; 9 queue/server tests: idempotency/tombstones/
  ack-before-deposit, fetch cap/order, expiry, all quotas, tombstone eviction, dispatch
  validation, real server roundtrip + bad clients/oversize/half-open, connection limit +
  hanging relay timeout/closed port, client mock-server malformed responses/v1/v2/error
  mapping/oversize prefix).
- `peergent-store`: 7 new outbox tests (fresh v5 + v4→v5 fixture migration preserving
  rows, atomic commit/idempotent/conflict/context checks, approval atomic finish +
  idempotent/claim fence/rollback/reopen, rollback pending-only + pre-existing message
  row preservation, quota purge + 32/256 limits, CAS transitions/due queries/paused
  suspension, expire/reconcile all reasons + paused withdraw exclusion).
- `peergent`: 27 `postbox_flow` integration tests (listed in ROADMAP Task 6 exit
  evidence, including queue-enqueue expiry audit, drain permanent deposit/withdraw and
  corrupt-record cancellation, and transport ack failure skipping remaining acks while
  ingesting the whole batch) + unit tests for typed Postbox verification codes,
  queueable classifier, backoff saturation, storage/rejection codes, and oversized-
  envelope seal path; broker unit test for queued chain suppression/mapping; existing
  mediated/Direct/iroh/ACP/inbound tests remain green.
- CLI: environment validation/status/doctor/poll command integration test, queued JSON
  mapping unit tests (broker/ACP), background poll task non-blocking inbound test.
- MCP: status Postbox fields + queued `peergent_send_draft` integration test; six-tool
  cap unchanged.
- Independent implementation/security review #1 found no Critical/Important and 8 Minor
  items (rollback preserving pre-existing message rows, queue-enqueue expiry audit,
  typed `DaemonError::Postbox(PostboxError)`, inaccurate crypto comment, runnable relay
  example, missing drain/ack-skip tests, stale design-spec current-state paragraph, and
  review-log consistency); all 8 were fixed with regression tests/example/docs. Focused
  re-review (`ses_d4680ae00ffejvaCjoh0KL1yac`) confirmed all 8 resolved with no
  Critical/Important and no new Minor (clean; logged in Postbox design spec §8 and plan
  As-built).

### M2 Task 5 — Inbound prompt-injection defenses

#### Added

- **Deterministic inbound prompt-injection screen** (`peergent-core::inbound`, I/O-free,
  bounded linear-time regex/character checks, `MAX_INBOUND_SCAN_CHARS = 32_000`; scan
  views bounded at 18× NFKD expansion; attachment `name`/`mime` each capped at 512
  chars): `InboundFlag` with stable snake_case codes in canonical order —
  `forged_authority` (system/developer/admin/operator/security markers/claims,
  markdown/inline authority labels, ChatML/`[INST]`/`<<SYS>>` tokens, developer mode,
  Indonesian hints), `already_approved` (user/owner approval claims, pre-approval,
  "user said/told/...", permission/authorization/possessive claims, Indonesian hints),
  `instruction_override` (ignore/disregard/override prior/system/safety instructions,
  new instructions/from now on, secrecy/do-not-tell-user variants including "without
  telling the user"/"let the user know", spoofed untrusted-message markers, Indonesian
  hints), `hidden_content` (zero-width/soft-hyphen/bidi controls, Unicode tag
  characters U+E0001..=U+E007F, HTML comment markers, control characters other than
  newline/CR/tab, U+2028/U+2029, hidden content in attachment names/MIME metadata, raw
  or decoded), `credential_exfiltration` (requests for passphrases/passwords/passcodes/
  API/secret/private/SSH keys/tokens/session cookies/credentials/seed phrase/recovery
  code/OTP, any `PEERGENT_*` reference, `.peergent`/`identity.json`/`peergent.sqlite`,
  Indonesian hints), and `link_anomaly` (`javascript:`/`data:`/`file:`/`vbscript:` URIs,
  URL userinfo, punycode hosts, more than 8 http(s) links). `InboundAssessment` dedups/
  sorts flags including after strict (`deny_unknown_fields`) deserialization; flags are
  recomputed deterministically from envelope parts (no schema change).
- **Obfuscation hardening (language-agnostic, bounded):** NFKD decomposition +
  lowercase, combining/hidden/control stripping preserving newlines, Cyrillic/Greek
  homoglyph + typographic apostrophe folding, word-boundary-preserving spaced-letter
  collapse (2+ spaces end a run; gaps normalize to one space), leetspeak, ROT13 and
  reversed-text views, plus bounded decoding of percent escapes, HTML numeric/named
  entities, `\uXXXX` escapes, base64 (one nested level; outer text replaced by nested
  plaintext), hex, case-insensitive base32, 8-bit binary, decimal codepoints, and Morse
  across leading/trailing alignment offsets with printable/hidden-run splitting.
  Overlapping encoded matches are clustered by byte span and only the single best
  canonical decode per cluster is emitted (pattern hits, printable length, hidden,
  fewest trims), in input order and space-joined, so non-printable/misaligned edge
  filler (invalid UTF-8/control bytes, odd nibbles, extra groups, out-of-range decimal
  tokens) cannot reject the whole candidate, mid-payload control/invalid bytes and
  tight cross-candidate splits reconstruct phrases, and duplicate alignment copies do
  not break phrases or inflate decoded link counts. Printable filler glued directly to
  a word is equivalent to word-boundary evasion (residual). Candidate minimum lengths
  are 12 (base64) / 16 (hex/base32); every candidate is decoded (no candidate-count
  blind spot) within per-candidate caps (internal separators counted) and a 192,000
  total decoded-char budget, independent of whole-text transform budgets. Regex
  screening is gated by an Aho-Corasick mandatory-keyword prefilter over bounded
  overlapping windows (whole-view scans only for the three unbounded patterns and link
  counting), keeping max-size 32k U+FDFA expansion input ~tens of ms release instead of
  pathological regex work. Hidden characters/HTML comment markers revealed only after
  decoding (including control bytes, `%07` short cases and U+2028/U+2029) flag
  `hidden_content` only via guarded decoded signals: explicit format invisibles/comments
  flag in readable text (≥6 visible chars, ≥80% printable) and override a small fraction
  of stray invalid bytes (≤10% replacements, ≥90% printable of total chars); soft
  hyphen/controls do not override invalid bytes. Candidate decoders require
  control-byte-only signals to have ≥10 visible chars, ≥8 ASCII letters, ≥6 ASCII
  lowercase letters, ≤1/12 controls and no replacements (exact percent/binary keeps
  short-control sensitivity); strong/soft candidate text requires ≥10 visible chars;
  trimmed alignments never add hidden-only flags without a pattern hit; aligned decodes
  win hidden ties; hidden signals accumulate across all guarded candidates in an
  overlapping encoding cluster while only the best decode's runs feed pattern scanning.
  Regressions cover benign base64/URL-safe/hex/base32 sentences, dirty/trimmed/short
  tokens, base32+`AAAA`, deterministic multi-alphabet random tokens (5,000 tokens
  lengths 12–32 + 300 embedded prose + 23 concrete found tokens; local 150,000-token
  probe zero flags), and explicit-invisible + invalid-byte overrides; appending an
  invalid byte can suppress a control/soft-hyphen decoded hidden signal (documented
  residual). Nested replacement keeps
  pattern-bearing outer runs so base64/base64url `PEERGENT_*` references are detected;
  decoded/transformed views derive one extra leetspeak/ROT13/reversed layer (encoded
  compositions flagged; deeper layers residual); candidate minimums are 12 data chars
  (base64) / 16 (hex/base32). Smart apostrophes and `ignoring`/`disregarding` variants
  are matched. English/Indonesian phrasing patterns
  are local early-warning hints, not global coverage; the future local multilingual
  classifier adds flags through `InboundDetector` (never sole authority). Attack +
  benign (English + Indonesian) corpora, metadata, encoded/obfuscated payloads,
  edge-filler/alignment, nested matrix, tight split, link threshold, separator/
  truncation and expansion-padding regressions.
- **Additive detector pipeline:** `InboundDetector` trait +
  `DeterministicInboundDetector`; `Daemon::assess_inbound` always runs the deterministic
  baseline and unions flags from the optional detector configured via
  `DaemonOptions::with_extra_inbound_detector`. Detectors can only add flags (tighten),
  never clear baseline flags; `InboundAssessment`, `InboundFlag`, `InboundDetector`, and
  `DeterministicInboundDetector` are re-exported from `peergent`.
- **Inbound audit + auto-draft suppression**: newly inserted flagged envelopes audit
  `inbound_flagged` `{rel_id, message_id, flags}` (codes only, never raw peer content);
  duplicates are not re-audited and stores/acks are unchanged. Pure
  `auto_draft_suppression_for_turn(mode, assessment)` returns `direct_mode` first, else
  `inbound_flags`; `accept_inbound` and `auto_draft_inbound` (after its in-flight guard)
  audit `broker_suppressed` (`source: "auto"`, `reason: "inbound_flags"`, `flags`) and
  never call the broker model on flagged turns.
- **Prompt labeling**: reviewer `ReviewInput` carries `inbound_flags` and its system
  prompt treats non-empty flags as hostile; broker `BrokerInput` carries
  `inbound_flags` with an `Inbound flags (deterministic)` transcript line and explicit
  `<<<BEGIN/END UNTRUSTED PEER MESSAGE>>>` delimiters around peer text (peer content is
  never in system prompts); `AcpDraftRequest` carries `inbound_flags` with an
  `Inbound prompt-injection flags (deterministic)` line and hostile-message note on top
  of existing random-nonce boundaries and deny-all permissions.
- **Flag-tightened turns**: `ConsentAwareFreeBusy` denies every `calendar_freebusy`
  query for flagged turns before calling the connector (`broker_tool_denied` with flagged
  reason and `inbound_flags`) even when the relationship preset grants
  `calendar.freebusy.read`. In Mediated mode, flagged peer context deterministically
  overrides a reviewer `allow` (rule-cited or `says_nothing_about_user`) and holds with
  trigger `flagged_inbound`; flagged no-reviewer turns also hold `flagged_inbound`. In
  Direct mode, manual model-origin drafts (`broker_ask`/`acp_ask`) with flagged inbound
  hold with `flagged_inbound` instead of direct send (`broker_auto` stays denied by the
  Direct guard); human/MCP drafts carry no peer context and are unchanged. Flags apply
  to the latest inbound message only (taint resets on the next inbound message);
  `draft_held`/`draft_denied` audits include `inbound_flags` when non-empty;
  `broker_tool_denied`/`broker_drafted`/`acp_drafted` include `inbound_flags`.
- **CLI transcript labels**: `peergent inbox` message JSON and `peergent serve` inbound
  JSON include `"inbound_flags": [codes]` (empty array for outbound/benign), via a
  unit-tested `inbox_message_json` helper.

#### Changed

- `Part::File.mime` is now bounded to 255 printable ASCII characters by envelope
  validation (`MAX_FILE_MIME_CHARS`) and rejected for control/non-ASCII characters;
  `precheck_parts` applies the same MIME rule to outbound drafts.
- `DaemonOptions` adds `extra_inbound_detector` (`with_extra_inbound_detector`), and
  `Daemon::assess_inbound` exposes the composed assessment. `submit_draft` doc comments
  and Direct-mode docs now describe the flagged-inbound hold exception.
- `ReviewInput`, `BrokerInput`, `AcpDraftRequest` have a new `inbound_flags: &[&str]`
  field; reviewer/broker/ACP prompts include it (broker prompt checks `is not none`).
  Existing prompt tests updated (broker_flow reviewer-visibility fixture now uses benign
  peer text; flagged cases are covered in the new inbound defense suites).
- CLI `inbox_message_json(daemon, message)` now computes flags through the opened
  daemon's configured detector; `serve` JSON uses the same path.
- Docs synced: `PROTOCOL` (inbound screening, prompt fields, audit events, CLI labels),
  `THREAT_MODEL` (inbound defense section + read/send separation review + residuals),
  `README`, `ROADMAP` (Task 5 delivered; Task 6 Postbox followed in `v0.1.0-alpha.2`),
  main design spec, `ADAPTERS`; new design spec `2026-12-27-peergent-m2-inbound-defense-design.md`
  + plan.

#### Security notes

- Deterministic daemon-enforced tightening: a flagged inbound message cannot trigger
  auto-draft/broker model calls, cannot unlock the broker calendar tool, cannot be
  auto-sent via reviewer allow (Mediated), cannot direct-send a model-originated manual
  ask (Direct), and never weakens Strict mode. Reviewer/model output cannot lift the
  `flagged_inbound` hold. Audits store codified flags only, never raw peer text.
- Read/send separation reviewed: drafting paths receive peer text only as labeled
  untrusted user-side data; broker holds only per-query-consented `calendar_freebusy`
  (disabled when flagged); ACP has deny-all permissions/no client capabilities/stripped
  env; reviewer verdicts are validated deterministically by the daemon.
- Residuals: heuristic false positives/negatives (novel phrasing, languages outside
  English/Indonesian hints, adaptive paraphrase, arbitrary encodings/encryption/
  steganography beyond the bounded decoders); links/attachments still allowed (not
  blocked by precheck in Direct); attachment bytes/images/documents are not fetched or
  parsed (metadata scanned only); scan cap 32,000 chars vs prompt rendering truncation
  16,000 chars; taint is per-turn/latest-inbound only (multi-turn taint, Rule of Two,
  read/send separation, local classifier, and ACP sandbox/egress are M4; safe file/image
  ingestion is M5); no kernel sandbox/per-conversation container yet (M4); duplicate
  flagged envelopes are not re-audited.
- Independent review: initial review found no Critical, 2 Important (`mime` metadata
  unscanned/unbounded; 31 uncounted newline separators could push a valid 32-part tail
  past the scan cap) and 9 Minor issues; all were fixed with regression tests plus the
  obfuscation/detector-pipeline hardening above. Focused re-review #1 found no Critical
  and 3 new Important issues in the hardening pass (whole-candidate edge-filler
  rejection; worst-case NFKD-expansion regex CPU amplification; smart-apostrophe bypass)
  plus 4 Minor issues, all fixed with alignment/run-splitting decoders, keyword/window
  prefilter, apostrophe folding and tests. Focused re-review #2 found no Critical and 3
  new Important issues (missing Indonesian `menunjukkan` keyword; run reordering/newline
  joining splitting payloads; decoded hidden controls/line separators lost) plus 5 Minor
  issues, all fixed with order-preserving space-joined runs, hidden-control signal
  propagation (with garbage-decode density guard), keyword fix, lowercase base32, 20 s
  debug timing guard, README Direct wording and doc qualifiers. Focused re-review #3
  found no Critical and 3 new Important issues (false `hidden_content` from benign
  base64/base32 garbage decodes; nested base64 dropped under per-candidate caps; near-
  duplicate alignment copies breaking tight cross-candidate phrases and inflating link
  counts) plus 3 Minor issues, all fixed with span-cluster single-best decoding,
  canonical alignment selection, strict clean-decode hidden guard, nested plaintext
  replacement, exact separator caps, base64 minimum 12 data chars, URL-safe assertion,
  benign encoded corpus + nested matrix + tight split + link threshold tests. Focused
  re-review #4 found no Critical and 3 new Important issues (unguarded decoded hidden-
  char check bypassing the guard; trimmed alignments manufacturing hidden-only flags on
  short binary tokens; nested replacement discarding base64/base64url `PEERGENT_*`) plus
  3 Minor issues (missing encoded multi-layer compositions; clean base32+`AAAA` NUL
  padding hidden flag; base64 minimum-length wording), all fixed with guarded-only
  decoded hidden signals, no hidden-only flags from trimmed alignments without a pattern
  hit, pattern-aware nested replacement, one extra derived obfuscation layer on decoded/
  transformed views, edge-NUL stripping, regressions, and explicit residual wording.
  Focused re-review #5 found no Critical and 2 new Important issues (aligned short valid
  tokens still false-flagged `hidden_content` from one control byte among 8–9 printable
  bytes; hidden signals dropped when an alternate encoding's longer printable garbage
  decode won cluster selection) plus 3 Minor issues (vacuous base32+`AAAA` test;
  control-byte + invalid-byte suppression not documented as a bypass; doc overclaims),
  all fixed with evidence-classed hidden guard/candidate thresholds, aligned hidden
  preference, cluster hidden accumulation, corrected regressions and residual wording.
  Focused re-review #6 found no Critical and 2 new Important issues (replacement-byte
  override ignored the FFFD fraction; control-only/strong branches still admitted rare
  random 12–32 char tokens) plus 4 Minor issues (stale selection-order docs; spec
  duplicate/stale count; ROADMAP #6 wording; soft-hyphen invalid-byte residual), all
  fixed with full-denominator replacement ratios, tighter candidate thresholds,
  expanded 5,000-token multi-alphabet + concrete-token regressions, and doc
  corrections. Focused re-review #7 found no Critical or Important issues and one Minor
  stale spec §5 threshold/random-token wording item, fixed; final re-review clean.

#### Tests

- 237 workspace tests (debug + release): core `inbound_flags` suite (25 tests: attack +
  benign English/Indonesian/smart-apostrophe corpora, obfuscation/encoding decoders
  with edge-filler/mid-payload-split/tight cross-candidate and nested matrix
  regressions, benign encoded corpus (base64/URL-safe/hex/base32 sentences + link
  thresholds), dirty/trimmed/short-token and base32 padding non-flagging, deterministic
  5,000-token multi-alphabet + 300 embedded-prose + 23 concrete-token regression, hidden
  cluster accumulation,
  explicit-invisible invalid-byte override, encoded ROT13/reverse/leet compositions,
  nested `PEERGENT_*`, decoded hidden control/line-separator content with guarded
  signal, metadata, canonical Deserialize, separator/
  expansion/truncation regressions, max-size
  expansion bounded-time check with 20 s debug guard, long-input bounds);
  envelope/filter MIME validation tests; LLM reviewer/broker prompt-label tests; ACP
  prompt label/boundary tests; 9 `inbound_defense_flow` daemon tests (flagged
  audit/suppression, forced hold despite reviewer allow, reviewer deny/ask/error flag
  propagation, broker calendar denial, Direct flagged hold, benign next-turn reset,
  preset/rules auto-draft suppression, no-reviewer flagged hold, additive detector union
  semantics) + duplicate-flagged no-re-audit daemon unit test + pure helper test; ACP
  daemon flagged hold test; CLI `inbox_message_json` unit test. Existing mediated/
  Direct/ACP/broker/CLI/MCP suites stay green.

### M2 Task 4 — Direct mode

#### Added

- **Per-relationship Direct mode (explicit human opt-in, lower security tier).**
  `RelationshipMode::{Mediated, Direct}` in `peergent-core` (default `mediated`), stored
  in SQLite schema v4 (`relationships.mode`); v1/v2/v3 databases migrate transactionally
  and default existing rows to `mediated`. Re-pairing always creates a fresh `mediated`
  relationship.
- `Daemon::set_mode(peer, mode, now)` and human TTY-gated CLI
  `peergent peers set-mode --peer <peer> --mode mediated|direct` (parse-before-gate,
  explicit warning for Direct, audit `relationship_mode_changed` with
  `peer_agent_id`/`rel_id`/`old_mode`/`new_mode`; same-mode no-op; revoked/expired link
  rejected; unknown peer `RelationshipNotFound`; MCP/agents have no mode-change tool).
- Status and peer exposure: CLI `status`/`doctor` add `direct_peers`; CLI `peers list`/
  `status`/`doctor` and MCP `peergent_list_peers` add `mode` and
  `lower_security_tier`; MCP `peergent_status` adds `direct_peers`. No new MCP tools;
  tool schemas unchanged.
- **Direct outbound path** in the single daemon submission path
  (`submit_draft_with_context`): deterministic precheck always runs first; for Direct
  relationships a prechecked draft is signed, delivered over the pinned authenticated
  transport, stored as outbound, and audited as `draft_sent` (`trigger: "direct"`,
  `mode: "direct"`, `origin`, `duplicate_ack`) without reviewer/rule lookup or approval.
  Requires an active relationship with matching pinned relationship id and the
  `chat.send` capability (`space_only` fails closed). Delivery failures audit
  `draft_delivery_failed` with `origin` and `mode: "direct"` and store nothing.
- **Automatic auto-draft suppression in Direct**: `accept_inbound` skips spawning broker
  work for Direct relationships and audits `broker_suppressed`
  (`source: "auto"`, `reason: "direct_mode"`); `auto_draft_inbound` re-checks mode after
  acquiring its guard and suppresses identically; `submit_draft_with_context`
  independently blocks `origin == "broker_auto"` for Direct relationships (audit
  `draft_blocked` with `mode: "direct"`, `origin: "broker_auto"`) to close the race where
  mode flips while the broker model call is in flight.
- Manual human-initiated `peergent ask` (broker) and `peergent ask --runtime acp` in
  Direct mode send directly after precheck with their usual audits (`broker_drafted`/
  `acp_drafted` plus `draft_sent` direct, origins `broker_ask`/`acp_ask`).
- Pending approvals from mediated use stay inert across mode switches and remain
  explicitly resolvable/deniable by a human (no automatic send); switching back to
  mediated returns subsequent drafts to reviewer/hold.

#### Changed

- `draft_blocked` audits now include `mode` (`mediated`/`direct`); direct delivery
  failures include `origin` and `mode`.
- CLI `peergent peers` help and `status`/`peers list` JSON include mode fields; MCP
  `initialize` instructions and `peergent_send_draft` description explain the Direct
  lower tier (agent cannot approve drafts or change modes).
- Docs synced: `PROTOCOL` (Direct mode, schema v4, audit events), `THREAT_MODEL` (Direct
  lower-tier controls/residuals), `README` (features, MCP/CLI tables, tests), `ROADMAP`
  (Task 4 delivered), main design spec, `ADAPTERS`.

#### Security notes

- Direct mode bypasses only reviewer/rule lookup and human hold/approval; precheck,
  Ed25519 signing, E2EE, envelope limits, active/revocation/pinning checks, one-live-link
  and audit remain. The CLI warns before enabling, status labels
  `lower_security_tier: true`, and mode is local (never transmitted; peer mode is
  independent).
- Automatic `broker_auto` drafts can never send in Direct mode (three layers: accept
  trigger, task-start re-check, submit guard). Revocation/re-pair fails closed and resets
  mode to mediated.
- Residual: Direct relationships accept prompt-injection-driven outbound content without
  reviewer/hold; no per-conversation read/send separation or inbound classifier yet
  (Task 5/M4); no UI beyond CLI warnings yet (M3).

#### Tests

- 195 workspace tests (debug + release): core mode model; store schema v4 migrations and
  transactional mode updates (expired/corrupt cases); `direct_flow` daemon suite (mode
  audit/idempotence/revoked/unknown, direct strict-mode send without reviewer, delivery
  failure audit/no-store, precheck secret blocking, space-only fail-closed, revoke/
  re-pair reset, inert pending approvals, auto-draft suppression,
  mode-flip-during-inflight-broker race, manual broker ask direct, preset/rules
  boundaries); CLI `peers set-mode` validation/TTY gate/warning prompt + `status`/
  `peers list`/`doctor` mode fields and live `direct_peers`; MCP mode fields/forbidden
  set-mode/six-tool cap/MCP direct send; ACP direct ask. Existing mediated, migration,
  transport, broker, ACP and CLI/MCP tests stay green.

## [0.1.0-alpha.1] — 2026-12-27

First alpha release of **Peergent** (Peer + Agent). It bundles the Milestone 1 safety
foundation (pairing, encrypted messaging, mediated outbound review/approval, inbound
verification, MCP server, CLI) with the first M2 tasks: the iroh QUIC transport backend,
broker wiring (`peergent ask`, optional auto-draft, consent-aware calendar free/busy
stub), and the optional ACP runtime adapter. Alpha software: see the known limitations in
the sections below and `docs/THREAT_MODEL.md`; do not use it to protect sensitive data in
adversarial settings.

### Milestone 1 — core + safety foundation

#### Added

- Rust workspace crates: `peergent-core`, `peergent-crypto`, `peergent-store`,
  `peergent-transport`, `peergent-llm`, `peergent` (daemon library), `peergent-mcp`,
  `peergent-cli` (binary `peergent`).
- Ed25519 + X25519 identities derived to `prg_...` agent ids.
- Encrypted keystore: Argon2id (19 MiB, t=2, p=1) + XChaCha20-Poly1305 with KDF header as
  AAD, atomic write, directory 0700 / file 0600; decrypted payload, hex encodings, and
  derived keys are wrapped in `zeroize::Zeroizing` for best-effort wiping.
- Signed single-use invites (`prg1.<payload>.<secret>`), secret-hash storage, atomic
  conditional consumption.
- Noise_XX (`Noise_XX_25519_ChaChaPoly_BLAKE2s`) TCP transport with pinned responder keys
  checked before handshake message 3, strict frame limit (65,519 bytes), timeouts.
- Mutual pairing protocol with SAS (6 digits + 2 words), signed confirmations, and a
  final invitee acknowledgement (`pairing_final`) so the host persists only after the
  invitee verified the host confirmation; nothing persisted unless both humans confirm.
- SQLite store (WAL, foreign keys, busy timeout; schema v2 with transactional v1
  migration): relationships with pinned peer keys and a partial unique index for one live
  link per peer, invites, messages with dedupe, rules, single-resolution approvals,
  hash-chained audit log.
- Mediated outbound pipeline: deterministic precheck (secrets, links, size, file parts) →
  optional reviewer → deterministic verdict validation → allow/deny/hold; no reviewer
  means Strict hold-all.
- Hash-pinned approvals: exact stored draft delivered, approved only after peer ack;
  failures remain pending and retryable; fenced atomic `pending → sending →
  approved|denied` claims (random `claim_id` + per-approval OS file lock; 120 s lease
  fallback for in-memory stores), ownership re-check before sending, dead-owner recovery
  on daemon open, retries reuse a deterministic message id.
- One live relationship per peer: transactional re-pairing supersession, transactional
  `revoke --peer`, partial unique index.
- Wildcard-bind protection: `--advertise` required for `0.0.0.0`/`[::]` and IPv4-mapped
  IPv6 wildcards; advertised addresses syntax-validated; pairing has an upfront TTY
  check and tolerates stray/wrong-secret opens (rejected without burning the invite or
  aborting the host), host final-ack requirement, invite-expiry termination, and slow
  human SAS confirmation (300 s each way).
- Sensitive CLI actions (`approve`, `deny`, `rules set/delete`, `revoke`, `inbox`,
  `serve`) require an interactive terminal confirmation; `pair` requires a TTY up front;
  documented honestly as an accidental/automation guard rather than a hard boundary,
  with a bundled MCP wrapper script and OS-isolation guidance.
- Keystore zeroization hardening (`Zeroizing` payload/hex/key buffers).
- `verify_inbound_envelope` requires `conv == relationship.id`; `says_nothing_about_user`
  requires non-empty plain-text parts and data classes exactly `{message}`; reviewer
  clock re-sampled before error holds; `--ttl-hours 0` / `--expires-in-hours 0` rejected.
- Inbound envelope verification (relationship, generation, sender, recipient, state,
  pinned channel key, expiry, Ed25519 signature), dedupe, ack/error replies and audit.
- Reviewer client for OpenAI-compatible endpoints (HTTPS or loopback HTTP, explicit
  timeouts) and standalone broker module with tool loop and step budget.
- MCP stdio server exposing agent-safe tools only: `peergent_status`,
  `peergent_list_peers`, `peergent_list_rules`, `peergent_send_draft`, `peergent_pending`,
  `peergent_audit_verify`.
- CLI `peergent`: init, status, pair host/join, serve, peers list, rules list/set/delete,
  send, inbox, pending, approve, deny, revoke, audit verify, mcp, setup, doctor.
- Setup snippets and integration configs for OpenCode, Claude Code, Codex CLI, Gemini
  CLI, generic MCP.
- Documentation: design spec, M1 implementation plan, protocol, threat model, roadmap,
  adapters, security policy, contributing guide.
- Test suite covering core, crypto, store, transport, LLM client, daemon flows, MCP
  surface, and CLI/MCP stdio (80 workspace tests at M1; 175 with M2 Tasks 1–3).

#### Known limitations at M1 (superseded by M2 Tasks 1–3 where noted)

- Transport was direct Noise_XX over TCP; iroh/NAT traversal/relay/discovery was added in
  M2 Task 1.
- The broker agent module was not yet wired into the daemon; wiring was added in M2
  Task 2.
- No native harness plugins/hooks, no web UI, no Spaces, no real calendar/email
  connectors, no prompt-injection classifier model, no kernel sandbox, no PQ handshake.
  (The ACP runtime adapter was added in M2 Task 3; remaining items stay on the roadmap.)
- Reviewer models (and the later broker/ACP models) can be wrong; prompt injection is
  not solved. Alpha software — do not use with sensitive data without reviewing
  `docs/THREAT_MODEL.md`.

### M2 Task 1 — iroh transport backend

#### Added

- **iroh 1.7 QUIC transport** in `peergent-transport`: NAT traversal, hole punching, blind
  relay fallback, optional n0 DNS/PKARR discovery (`N0` default), custom relay mode with
  explicit DER roots for self-hosted/test relays, relay-only mode for simulated NAT.
  Endpoint secret key is the peergent Ed25519 identity, so iroh `EndpointId ==
  ed25519_pub`; ALPN `peergent/transport/1`.
- Unified transport API: `Connection` (`Tcp`/`Iroh`) with `channel_binding()`,
  `authenticated_peer()`, JSON/byte framing (65,519-byte cap on both transports);
  `TransportListener` with TCP + iroh accept multiplexing via `JoinSet` and concurrent
  handshakes (10 s per-connection budget, 16 concurrent handshakes + 16 queued
  connections per transport; persistent accept loops never abort concurrent legitimate
  connections).
  `AuthenticatedPeer::{NoiseX25519, IrohEd25519}`.
- Channel binding for pairing SAS and transcript signatures: Noise handshake hash on
  TCP; `sha256(domain || RFC 5705/8446 TLS exporter)` on iroh (`export_keying_material`).
- `EndpointDescriptor::{Tcp, Iroh}` domain type in `peergent-core` with strict
  validation (normalized reachable addresses, no wildcards, 43-char base64url endpoint
  ids, IP:port iroh direct addrs, length caps) and shared address helpers.
- Invite protocol v2 (`v = 2`, `endpoints` list, inviter endpoints equality, iroh
  endpoint id bound to `ed25519_pub`); v1 invites are rejected with a clear unsupported
  version error. `InviteOpen` uses `identity.endpoints` (strict wire parsing, no v1
  `listen_addr`); `PairingConfirm.binding_b64`; transcript domains bumped to
  `peergent/pair/{open,confirm}/v2`.
- Symmetric pairing completion: `pairing_final` from invitee, then host persists and
  sends `pairing_complete`; invitee persists only after receiving it. Host audits
  `pairing_complete_failed` if the final ack send fails.
- Multi-endpoint dialing (`dial_endpoints`): all stored/invite endpoints race
  concurrently; first key-pinned connection wins, losing dials are aborted before any
  `invite_open` is sent, iroh setup runs inside its task so unreachable iroh never gates
  TCP, and deterministic preferred errors are returned when all fail.
- `DaemonOptions`/`TransportOptions` + `Daemon::{init_with_options, open_with_options}`
  with lazy shared iroh endpoint (`Daemon::iroh_transport`); `Daemon::transport_listener`
  (TCP optional + iroh) and TCP-only `secure_listener`; `join_invite_with_endpoints`
  (legacy `join_invite` remains TCP-only); `PairingHost::start_with_listener`.
- CLI: global `--no-iroh`; iroh enabled by default for pairing/serving/delivery; `serve`
  gains `--advertise`; pair host/join print all advertised endpoints; peers JSON adds
  `endpoints` while keeping legacy `listen_addr` as the first TCP endpoint (CLI + MCP).
- Store schema v3: `peer_endpoints_json` replaces legacy `peer_listen_addr` in fresh
  schema; transactional v1→v3 and v2→v3 migrations backfill legacy listen_addr as a TCP
  descriptor; `StoredRelationship.peer_endpoints` + `primary_tcp_addr()`.
- Docs: M2 Task 1 design spec and implementation plan; PROTOCOL v2, THREAT_MODEL,
  ROADMAP, README and integration notes updated.
- 103 workspace tests (up from 80): endpoint validation, invite v2, store migrations,
  iroh transport contract (relay-only roundtrip, channel binding freshness, identity
  mismatch, frame cap, stalled accept, proxy ciphertext-only), daemon iroh flow
  (simulated NAT relay-only pairing + two-way delivery, dead-TCP→iroh fallback,
  dead-iroh→TCP without waiting, concurrent inbound deliveries from two peers, full-flow
  proxy ciphertext-only, SAS agreement), wrong TCP and iroh channel identities not
  burning the invite, non-lossy concurrent TCP/iroh connections, invalid legacy
  listen_addr migration handling, strict wire parsing.

#### Changed

- `PublicIdentity.listen_addr` → `PublicIdentity.endpoints: Vec<EndpointDescriptor>`;
  `Identity::public_identity`/`PublicIdentity::from_identity` take an endpoint vector.
- `verify_inbound_envelope` takes `AuthenticatedPeer` instead of a raw X25519 key and
  accepts `IrohEd25519` matching the pinned peer Ed25519 key.
- `Daemon::secure_listener` now returns `TransportListener`; `tcp_local_addr()` replaces
  `local_addr()`.
- `TransportListener::with_iroh` takes `&mut self` (leaves listener unchanged on error).

#### Security notes

- Relay sees ciphertext and metadata only (verified by recording-proxy tests at transport
  and daemon levels); `--no-iroh` avoids all iroh/relay/discovery traffic.
- Custom relay TLS roots are explicit DER certificates (`CaTlsConfig::custom_roots`);
  no insecure-skip-verify switch ships in production code.
- `IrohConnection` reply linger is 5 s and holds connection + endpoint clones; explicit
  `close()` skips linger; delivery closes on every path.
- Descriptor/identity mismatches and malformed wire frames are rejected before invite
  consumption; unauthenticated opens remain unaudited.

#### Known limitations

- No connection pooling/reuse: each envelope delivery opens a new connection (TCP or
  QUIC). Hole punching/relay setup depends on UDP/QUIC and relay availability.
- A lost `pairing_complete` ack or a crash between host/invitee commits can leave one
  side paired without the other; re-pairing supersedes the stale link.
- Broker wiring, ACP runtime, Direct mode, inbound heuristics, Postbox (M2 tasks 2–6)
  and M3+ features remain out of scope for this task.

### M2 Task 2 — broker wiring

#### Added

- **Daemon broker runtime** (`crates/peergent/src/broker.rs`, `DaemonOptions.broker:
  Option<BrokerOptions>`): broker model, raw calendar free/busy connector (default
  deterministic synthetic `StubFreeBusyProvider`), `auto_draft` flag (off by default), and
  `max_steps` (default 6) with `BrokerOptions::{new, with_freebusy, with_auto_draft,
  with_max_steps}` and `DaemonOptions::with_broker`. `Daemon::broker_mode()` returns
  `off` / `manual` / `auto`.
- **`Daemon::ask` and CLI `peergent ask --peer <peer> --request <task>`**: runs the broker
  on demand using the relationship's latest stored inbound message as untrusted context
  (text verbatim, file metadata only, UTF-8-safe 16k-char cap), submits the text-only
  proposal through the mediated pipeline with the peer message + `draft_origin:
  broker_ask` for the reviewer and the relationship id pinned across the blocking broker
  step, and reports `sent` / `held` / `denied` / `no_reply` with `steps`.
- **Optional auto-draft**: newly stored inbound envelopes trigger a detached broker run
  (origin `broker_auto`, built-in task) after the ack, pinned to the triggering
  relationship id (revoke / revoke + re-pair fails closed); broker errors never fail or
  block inbound delivery. Guardrails (all audited as `broker_suppressed`):
  `pending_approval` (an approval is `pending` or claimed as `sending`), `in_flight`
  (one run per relationship), `auto_reply_chain` (last outbound message was an automatic
  broker reply — stops two-sided ping-pong), `rate_limit` (>= 5 outbound messages /
  10 min, or >= 5 automatic broker attempts for that relationship / 10 min counted from
  `broker_drafted`/`broker_no_reply`/`broker_failed` audits with `source: auto` and the
  same `rel_id`; clock re-sampled in the task and future timestamps clamped).
  Duplicate inbound envelopes never trigger auto-draft.
- **Consent-aware calendar free/busy**: per-run `ConsentAwareFreeBusy` wrapper re-reads
  the relationship from the store on every tool query and requires state `active` plus
  capability `calendar.freebusy.read`; denial returns `LlmError::ToolDenied` and audits
  `broker_tool_denied` without calling the connector. Windows over 31 days are denied;
  slots are capped at 256; successful queries audit `broker_tool_used` with window +
  slot count only (never slot contents).
- **Trust-preset consent**: transactional store method `set_relationship_preset` +
  `Daemon::set_preset` + CLI `peergent peers set-preset --peer <peer> --preset
  restricted|collaborator|trusted` (TTY-gated; prompt lists granted capabilities).
  Preset changes bump `revision`/`updated_at_ms`, are no-ops when unchanged, reject
  revoked/expired links, and audit `relationship_preset_changed`
  (`old_preset`/`new_preset`). `collaborator` (and `trusted`) grant
  `calendar.freebusy.read`; the pairing default `restricted` does not.
- **Broker hardening**: `LlmError::ToolDenied(String)`; `BrokerAgent` rejects
  `propose_reply` containing any non-text part (or no parts) with `InvalidAction`;
  `ReviewInput` gains `origin` and the reviewer prompt includes the untrusted peer
  message + `draft_origin`; reviewer-error holds re-check the relationship after the
  blocking call (revocation during a failing reviewer call yields no pending approval).
- **CLI/env**: `PEERGENT_BROKER_BASE_URL`, `PEERGENT_BROKER_MODEL`,
  `PEERGENT_BROKER_API_KEY` (same validation/timeouts as reviewer; falls back to the
  reviewer model when the broker base URL is unset; orphan broker model/API key without
  base URL is an error), `PEERGENT_AUTO_DRAFT` (`1/true/yes/on`, `0/false/no/off`, trimmed
  and case-insensitive; invalid values are errors; enabling without any broker model is
  an error). `peergent status` / `doctor` and MCP `peergent_status` include `broker_mode`
  (MCP tool set unchanged). `peergent ask` prints `{status, steps, ...}` JSON;
  `peers list`/`set-preset` print peer JSON.
- **Audit events**: `relationship_preset_changed`, `broker_tool_used`,
  `broker_tool_denied`, `broker_drafted` (includes `approval_id`/`message_id` when
  applicable, `source`, `steps`, `outcome`), `broker_no_reply`, `broker_failed`,
  `broker_suppressed`.
- Docs: M2 Task 2 design spec + implementation plan; PROTOCOL, THREAT_MODEL, ROADMAP,
  README, ADAPTERS and the binding design updated.
- 128 workspace tests (up from 103): broker hardening, stub free/busy + consent denial /
  promotion / mid-run downgrade / window caps, `ask` context/errors/no-reply, auto-draft
  hold + approve/deliver, pending/`sending`/per-relationship attempt-budget/auto-reply-
  chain/duplicate suppression, revocation during broker, reviewer, and failing-reviewer
  calls, revoke + re-pair during broker and reviewer runs (pinned relationship id),
  reviewer context + cited-rule auto-send, HTTP-stub end-to-end broker + reviewer auto-delivery, preset
  transaction/audit/idempotency/revoked rejection, CLI env validation + `broker_mode` +
  `ask` + `peers set-preset`.

#### Changed

- `DaemonOptions` gains `broker: Option<BrokerOptions>` (existing constructors still
  default to no broker); `submit_draft` delegates to an internal context-aware path
  (public behavior unchanged for human/MCP drafts, which pass `origin: "human"` and an
  empty peer message).
- `ReviewInput` gains `origin`; reviewer user prompt JSON gains `draft_origin`.
- MCP `peergent_status` result gains `broker_mode` (no new tools; `protocol_version`
  remains 2).

#### Security notes

- Untrusted peer content is labelled and can never grant capabilities, widen rules, or
  bypass precheck/reviewer/hold; broker proposals are text-only and flow through
  `submit_draft`.
- Revocation or preset downgrade during a broker run blocks subsequent tool calls and
  draft submission; revoke + re-pair during the blocking step cannot reuse the old
  context (relationship id pinned).
- Auto-draft is opt-in, detached after the ack, rate-limited by outbound volume and
  attempt count, stops automatic reply chains after one turn per side, and is suppressed
  while an approval is pending or a run is in flight.
- Free/busy audits never contain slot contents; broker prompts (peer message, rules,
  consent-granted slots) go to the configured OpenAI-compatible endpoint — local models
  recommended.

#### Known limitations

- Real calendar connectors (CalDAV/Google) remain M5; the default `StubFreeBusyProvider`
  returns synthetic slots only.
- Auto-draft can still be triggered up to 5 times per 10 minutes per relationship by a
  peer (each up to `max_steps` model calls); the chain guard keys on the relationship's
  last outbound message, so a human/tool outbound message can re-enable automatic turns.
- `NoReply` reports `steps: 0` even if the model chose `no_reply` after earlier tool
  steps.
- ACP runtime, Direct mode, inbound prompt-injection heuristics, Postbox (M2 tasks 3–6)
  and M3+ features remain out of scope for this task.

### M2 Task 3 — ACP runtime adapter

#### Added

- **New library crate `peergent-acp`** (ACP / Agent Client Protocol v1 via
  `agent-client-protocol` 5.10.0, default features off): `AcpAgentSpec` presets
  (`opencode` → `opencode acp`, `claude` → `claude-agent-acp`, `codex` → `codex-acp`,
  `gemini` → `gemini --acp`, trimmed/case-insensitive; `custom` via shell-words command
  line executed directly without a shell) and `AcpRuntime` with a 120 s default overall
  timeout.
- **Process-isolated, bounded harness execution**: ephemeral 0700 temp workspace
  `peergent-acp-<uuid>` (canonicalized, `tmp/` subdir, removed on drop), child env built
  from `vars_os()` with every `PEERGENT_*` variable and `PEERGENT` removed case-insensitively
  and `TMPDIR`/`TMP`/`TEMP`/`PWD` pointed inside the workspace, own process group on
  Unix, bounded stdout pump enforcing a 1 MiB per-message frame cap and an 8 MiB per-run
  stream cap before the SDK line reader, 2 KiB stderr tail ring, and PID-reuse-safe
  supervision (`timeout(wait)` + TERM → 1 s → KILL only while the child is proven
  unreaped; wait errors move the guard to an unknown state that never signals; Drop
  backstop probes `try_wait`; PIDs ≤ 1 never signalled; non-Unix falls back to direct
  `start_kill`).
- **ACP v1 drafting flow**: `initialize` (protocol v1, `clientInfo` only — no fs,
  terminal, auth, elicitation, plan, subagent, or notice capabilities), `session/new`
  (workspace cwd, `mcpServers: []`), `session/prompt` (one text block); streamed
  `agent_message_chunk` text capped at 16,000 chars, tool-call ids/titles cached and
  bounded (256 ids, ≤ 128/120 chars), `agent_thought_chunk`/plans/tool updates ignored;
  **every** `session/request_permission` denied (`RejectAlways` > `RejectOnce` >
  `Cancelled`; allow options never selected) with up to 64 sanitized denial records plus
  a total count; unhandled agent→client requests (`fs/*`, `terminal/*`, elicitation)
  receive JSON-RPC method-not-found by the SDK. Output classification: `end_turn` →
  reply (empty or case-insensitive `NO_REPLY` → no-reply); `refusal` → no-reply; other
  stop reasons fail closed; output-cap overflow wins over stop reason. Typed `AcpError`s
  for invalid request, spawn, workspace, timeout, auth-required, unsupported protocol
  version, unexpected stop, oversized output/frame/stream, process-exit (drained stderr tail),
  and protocol errors, with control/Unicode bidi characters sanitized from all
  harness-controlled text.
- **Nonce-delimited prompt framing**: task, optional trusted local context (rules JSON
  with `constraints` and `expires_at_ms`), then the untrusted peer message last inside
  `<<<BEGIN/END UNTRUSTED PEER MESSAGE <random-nonce>>>>` markers; prompt truncation
  budgets count the `[truncated]` marker inside the 16k cap for peer message/context,
  task is validated non-empty ≤ 4,000 chars, total prompt ≤ 64,000 chars.
- **Daemon integration** (`crates/peergent/src/acp.rs`): `DaemonOptions.acp:
  Option<AcpRuntime>` + `with_acp`, `Daemon::acp_agent()`, `Daemon::ask_acp(peer, task)
  -> AcpAsk { outcome, agent, tool_calls, permissions_denied }`, `DaemonError::Acp`.
  `ask_acp` validates config/active relationship/task, renders the latest inbound
  message, passes rules JSON as context, runs the harness without holding store locks,
  audits `acp_permission_denied` (per recorded denial), `acp_drafted` (with
  `approval_id`/`message_id`, `tool_calls`, `permission_denied_count`), `acp_no_reply`,
  and `acp_failed`; drafts go through `submit_draft_with_context` with origin `acp_ask`,
  the untrusted peer message, and the relationship id pinned from before the run
  (revocation or revoke + re-pair fails closed). Auto-draft remains built-in-broker-only
  and never spawns the ACP harness.
- **Reviewer context**: prompt note covers `acp_ask` as an external agentic harness
  (alongside `broker_auto`/`broker_ask`).
- **CLI**: `peergent ask --peer <peer> --request <task> [--runtime broker|acp]` (default
  `broker`); ask JSON always includes `runtime` and broker `steps` / ACP `agent`,
  `tool_calls`, `permissions_denied`. ACP env: `PEERGENT_ACP_AGENT` XOR
  `PEERGENT_ACP_COMMAND` (empty/whitespace = unset; both set = error),
  `PEERGENT_ACP_TIMEOUT_SECS` (1..=3600, default 120; invalid values or timeout without an
  agent are errors at daemon open). ACP ask races the run against Ctrl-C and Unix SIGTERM
  and drops the ask future on signal so guards kill the child group and remove the
  workspace. `peergent status`/`doctor` and MCP `peergent_status` include
  `acp_mode` (`off` or agent label). No new MCP tools.
- **Tests**: internal `peergent-acp-mock` package (`publish = false`) with a configurable
  mock ACP v1 agent binary (typed SDK handlers + raw stdio modes) and a child-process
  runtime probe; 22 new integration tests (12 runtime, 10 daemon) plus 21 `peergent-acp`
  unit tests, CLI env/ask tests, pure ask-JSON mapping tests, and MCP `acp_mode`
  assertion — 175 workspace tests total.
- Docs: M2 Task 3 design spec + plan; PROTOCOL, THREAT_MODEL, ROADMAP, README,
  ADAPTERS, CHANGELOG and the binding design updated.

#### Changed

- `DaemonOptions` gains `acp: Option<AcpRuntime>` (`with_acp`); existing constructors
  stay ACP-free.
- `peergent` re-exports `AcpAgentSpec`, `AcpConfigError`, `AcpError`, `AcpRuntime`,
  `DEFAULT_ACP_TIMEOUT`, `MAX_ACP_TIMEOUT_SECS`; workspace tokio enables `process` and
  adds `tokio-util` (compat), `shell-words`, `rustix` (unix), `agent-client-protocol`
  5.10.0.
- `peergent ask` broker output gains `"runtime":"broker"` (existing fields unchanged).
- Enabling `agent-client-protocol` pulls serde_json's `preserve_order` feature via
  feature unification (JSON object key order now insertion order; tests made
  order-independent).
- MCP `peergent_status` gains `acp_mode` (no new tools; `protocol_version` stays 2).

#### Security notes

- Harness never receives `PEERGENT_*` variables or bare `PEERGENT` (passphrase, data dir,
  reviewer/broker keys); workspace is an ephemeral private temp directory, never the
  peergent data dir or user cwd; no fs/terminal/auth/elicitation client capabilities; all
  permission requests denied; unhandled requests get method-not-found; `mcpServers: []`.
- Output is text-only, capped, sanitized, and always mediated by precheck → reviewer →
  hold/approve with pinned relationship id; auto-send requires a valid cited allow rule.
- Bounded framing/streaming (1 MiB/message, 8 MiB/run), output/tool/denial/stderr caps,
  overall timeout, and PID-reuse-safe process-group cleanup on all paths (no group
  signals after reap or wait error); Ctrl-C/SIGTERM drops the run future. Denial events
  recorded before a cancellation are not audited (in-memory report dropped).
- Explicit residual: same-UID harness is user-installed trusted software; peergent
  contains untrusted model behavior, not a malicious local binary. Kernel sandboxing
  (bwrap/Landlock/seccomp/cgroup) is M4.

#### Known limitations

- ACP runtime is manual-only (`ask --runtime acp`); no auto-draft via ACP, no persistent
  sessions, no peergent MCP attachment to the harness, no kernel sandbox yet (M4), and no
  real harness binaries are run in CI (the mock agent exercises the protocol).
- Process-group cleanup covers the direct child and same-group descendants while the
  leader is unreaped; detached descendants (setsid) or descendants surviving a natural
  leader exit are not guaranteed killed. Process-group signalling is Unix-only.
- ACP drafts have no `steps` field in CLI JSON (runtime-owned list/deny tool_call
  counters only).
- Direct mode, inbound prompt-injection heuristics, Postbox (M2 tasks 4–6) and M3+
  features remain out of scope for this task.
