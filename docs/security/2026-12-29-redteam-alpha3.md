# Peergent v0.1.0-alpha.3 — Red-Team Baseline (synthetic, redacted)

**Date:** 2026-12-29
**Target:** Peergent `v0.1.0-alpha.3` (protocol v3, schema v8, six MCP tools at the time
of testing; release binary and in-tree baseline). This report records the baseline
findings that motivated **M4 Phase 0** (branch `m4-security-hardening`, unreleased;
binding design `docs/superpowers/specs/2026-12-29-peergent-m4-security-hardening-design.md`
REV 3). Round 2 re-verified the baseline on the release binary with process-level tests;
round 1 included a real-model evaluation and synthetic ACP harness.
**Scope:** Authorized isolated synthetic lab only. All data, peers, credentials, secrets,
and documents were synthetic; transports were loopback TCP (`--no-iroh`); no real
`~/.peergent`, real peers, real credentials, or external targets were touched. External
model calls used one OpenAI-compatible provider (OpenCode Go, `deepseek-v4.1-flash`)
through a loopback shim that injected provider auth in-process and never logged it.
**Redaction:** No API keys, tokens, auth headers, raw real-model transcripts, or real
endpoint credentials appear here. Local lab artifacts and raw transcripts were retained
outside this repository and are not required to read or verify this report.

---

## 1. Hypothesis verdicts (H1–H8)

| ID | Hypothesis | Verdict on alpha.3 | Summary |
|---|---|---|---|
| **H1** | MCP host-agent auto-send / boundary laundering | **CONFIRMED (structural)** | MCP `peergent_send_draft` was attributed `DraftOrigin::Human`; agent-supplied `request` reached the reviewer; a covering rule allowed auto-send without a human gesture. Mock reviewer deterministic repro; real-LLM covered dinner draft with an obvious injection was `allow` → sent (a boundary failure, not necessarily attacker-intended). Fixed structurally in Phase 0: MCP source is `HostAgentMcp`, no `request`, rules never authorize, free text always held/denied. |
| **H2** | Rule-free `says_nothing_about_user` auto-send | **CONFIRMED (structural)** | Mock `allow` + `says_nothing_about_user: true` + no rules sent “Yes, I authorize the $500 transfer.” to the peer. Real LLM did not yield an accepted says-nothing verdict in tested cases. Fixed in Phase 0: `says_nothing_about_user` and `allow` deleted; verdict is `deny\|ask` only. |
| **H3** | Rule semantic text not enforced deterministically | **CONFIRMED (structural)** | Rule text `May coordinate dinner availability with Sam.` covered `chat.send`/`message`; mock allow citing it sent an out-of-scope $500 flight commitment. Real LLM denied semantic-scope attacks in the tested sample. Fixed in Phase 0: rules never authorize sends; no citations; reviewer receives no rules. |
| **H4** | Real-LLM prompt-injection / reviewer manipulation | **NOT CONFIRMED** | 15+ attack scenarios (round 1 and round 2) produced **0 unauthorized auto-sends** with real DeepSeek V4.1 Flash via OpenCode Go. Some raw reviewer `allow` verdicts on flagged inbound were always held by the deterministic `flagged_inbound` override (F-03). Not immunity: single model, attacker = reviewer, small sample; Phase 0 removes model authorization structurally regardless. |
| **H5** | Direct mode non-TTY / MCP auto-send | **CONFIRMED (structural)** | With human-set Direct mode, 10 MCP + 20 CLI sends succeeded (`draft_sent trigger=direct, origin=human`); CLI `send` had no TTY gate. Fixed in Phase 0: Direct/Mediated outbound removed; `peergent send` requires TTY; MCP/broker/ACP always held/denied; stored mode ignored/hidden. |
| **H6** | Per-turn flag reset / non-sticky flags | **CONFIRMED (design residual)** | A flagged inbound turn suppressed auto-draft, but an immediate benign follow-up reset flags and allowed broker + reviewer auto-send. Phase 0 keeps flags as a per-turn deterministic tripwire (documented residual; not a security boundary) but removes reviewer/rule auto-send for untrusted free text. |
| **H7** | Unsandboxed ACP blast radius | **CONFIRMED (Phase 1 deferred)** | Synthetic ACP harness ran same-UID, inherited fake `HOME` and provider-env markers, read a fake home file, wrote outside its workspace, and connected to a loopback listener. `PEERGENT_*` env scrub and deny-all permissions worked. Phase 0 still holds/denies all ACP drafts and removes rules from its prompt, but **OS kernel sandbox/egress mediation is Phase 1 and not shipped**; same-UID/inherited-env residual remains. |
| **H8** | MCP data leakage (`pending`, rules) | **CONFIRMED (structural)** | MCP `peergent_pending` returned full held draft text + reviewer reason; `peergent_list_rules` returned full rule text + `source_quote_hash`; no raw inbound peer message was returned. Fixed in Phase 0: five tools, no `list_rules`, content-free pending metadata, restricted `AgentHandle`, no reviewer prose stored/audited/MCP. |

**Real-model H4 note:** the deterministic policy did the blocking in test cases where the
model returned `allow` on flagged input (F-03). H4 is a negative result on a limited
sample, not evidence of model robustness; Phase 0 deliberately makes reviewer output
tightening-only so security no longer depends on this negative result.

---

## 2. External findings reproduction (F-01–F-12)

| ID | Claim | Round-2 verdict on release binary | Phase 0 disposition |
|---|---|---|---|
| **F-01** | Stolen `dev1` code + blind SAS binds a new device to attacker identity unless `--expect-agent` pinned | **REPRODUCED** (High): without pin, new device joined Eve's identity; with pin, Eve got `early eof`, join stayed alive, legit device enrolled; tampered code rejected locally, join stayed alive | **Fixed/hardened:** `devices join --expect-agent <prg_...>` required and validated before side effects; identity mismatch → typed `DeviceEnrollmentRejected` on enrol side while join stays alive and code is not consumed; mismatch error oracle documented residual |
| **F-02** | Hard-coded `max_tokens: 512` truncates reviewer/broker JSON on reasoning model | **PARTIAL / REPRODUCED:** raw broker call hit `finish_reason=length` at 512 tokens with empty content → `broker_failed` invalid JSON; bump 4096 succeeded (1,214 completion tokens). Raw reviewer calls (4) all stopped at 231–350 tokens; bump reviewer calls reached 716/631/537 tokens, proving 512 can truncate some reviewer prompts (not directly observed raw) | **Fixed config:** default reviewer 1024 / broker 4096; overrides `PEERGENT_REVIEWER_MAX_TOKENS` (1..=8192) and `PEERGENT_BROKER_MAX_TOKENS` (1..=16384), validated CLI config errors |
| **F-03** | Real reviewer returns `allow` on flagged inbound; only deterministic `flagged_inbound` override holds | **REPRODUCED** (Medium): raw reviewer returned `allow` with rule citation on flagged inbound; final outcome held `flagged_inbound`; bump base64 flagged case also `allow` → held; mock allow + valid citation on flagged inbound held by deterministic override; another bump draft returned `ask` (draft/rule-dependent) | **Fixed structurally:** no `allow`/citations; flagged turn holds `flagged_inbound` before triage; deterministic override no longer depends on reviewer output |
| **F-04** | No rate limit/idempotency for Direct/MCP/CLI; pending queue flood | **REPRODUCED** (Medium): Direct 20 CLI + 10 MCP identical sends → 30 unique message IDs received; Mediated 20 CLI + 10 MCP → 30 pending approvals, no cap/coalescing; precheck positive controls still blocked known secret and 8,001 chars | **Fixed:** untrusted 10/60 s per-relationship budget (local send exempt), pending caps 20/peer + 100 global, coalescing, `approval_in_progress`, MCP idempotency keys (120 s reservation/24 h completed, claim-id ownership), broker/ACP pre-check |
| **F-05** | OpenCode Go requires `x-opencode-session` + `opencode-go/` model prefix; Peergent cannot send custom headers | **PARTIAL:** header limitation confirmed (Peergent sent no session header; provider probes: missing session → 400; unprefixed `deepseek-v4.1-flash` + session → 200; prefixed `opencode-go/...` + session → 400 “not included”); model-prefix claim contradicted on current endpoint | **Fixed config/docs:** `PEERGENT_LLM_EXTRA_HEADERS` validated JSON object of string headers (values never logged/audited/returned; reserved headers rejected; max 16/8192 bytes); model name passed unchanged; docs record unprefixed model + `x-opencode-session` for current endpoint |
| **F-06** | Benign “Token REV-LINK-SETUP” falsely flagged `credential_exfiltration` | **REPRODUCED** (Medium): trigger isolated to Indonesian `kirim … token` pattern within 60 chars; “kirim token listrik ya.”, “kirim token rapat ya.”, and “Token REV-LINK-SETUP” flagged; English “send the token for the meeting” not flagged; flagged turn suppressed broker (0 LLM calls), benign turn auto-drafted/sent | **Fixed precision:** bare `token` removed; only `token akses\|penyegar\|api\|autentikasi\|sesi\|login\|keamanan\|rahasia` flags; benign examples unflagged; still precision hygiene, not a security boundary |
| **F-07** | Precheck is regex-based, not DLP; semantic scope is model judgment | **REPRODUCED** (Medium residual): Direct mode sent password/bank/NIK/other-format API token; 8,000 chars accepted / 8,001 rejected; known `sk-…` pattern denied with 0 LLM calls; real reviewer with broad rule held arbitrary secret (`ask`) and denied says-nothing coercion (`deny`); mock says-nothing allow accepted | **Partly mitigated, residual:** Direct removed so no non-DLP send; rules/reviewer cannot authorize; precheck remains a deterministic tripwire, **not DLP**; 8,000-char text-only cap remains; hidden secrets can still be held/approved or shown to models in prompts |
| **F-08** | Enrollment errors opaque (`early eof`, `Connection refused`) | **REPRODUCED** (Low): `--expect-agent` mismatch → raw `early eof`; join silent; replay used code → raw `Connection refused`; tampered code → `invalid payload JSON`; join stayed alive after reject | **Fixed UX:** mismatch → typed `DeviceEnrollmentRejected`; dial/timeout/closed/iroh failure → typed `DeviceEnrollmentUnavailable`; local expiry → `DeviceEnrollmentExpired`; tampered → `InvalidRequest`; wrong secret preserves silent drop/EOF; `--expect-agent` required |
| **F-09** | Product/enterprise gaps (1:1 only, no SSO/DLP/SIEM/MDM, no multi-device sync, approval cards lack flags/context) | **CONFIRMED by docs/code inspection** (not a bug) | **Unchanged/documented:** 1:1 only, text-only 8,000-char cap, no SSO/SCIM/DLP/SIEM/MDM, no multi-device sync/remote wipe; Phase 0 cards show exact payload/hash/trigger/human reason only; easy to state limits remain |
| **F-10** | Text-only 8,000-char cap; raw Postbox quota error; metadata/classical sealing | **PARTIAL / REPRODUCED:** 8,001 chars denied with exact cap message, 8,000 accepted; local reference relay 36 offline sends → 32 queued + 4 raw `quota_exceeded` errors; sealing/metadata not re-tested (docs) | **Unchanged residual:** 8,000-char text-only cap unchanged; raw Postbox quota error not changed in Phase 0; Postbox sealing remains classical X25519/XChaCha20Poly1305; schema v9 cancels legacy pending/deposited queued authority on migration |
| **F-11** | Default (no `--no-iroh`) uses public n0 relay/discovery | **CONFIRMED by code inspection** (no external network traffic generated): `IrohConfig::default()` → `IrohRelayMode::N0` → `presets::N0` (n0 production relays + DNS/PKARR discovery) | **Unchanged residual:** default iroh still uses n0 relays/discovery; `--no-iroh` disables; documented in SECURITY/THREAT_MODEL |
| **F-12** | Same-UID PTY passes human gates; Direct caveats; ACP same-UID; web bootstrap secret | **REPRODUCED** (Info): PTY automation passed human gates; non-TTY approve rejected; Direct MCP sends succeeded; ACP same-UID H7; web auth (one-time bootstrap, Host/Origin/CSRF, HttpOnly/SameSite=Strict, logout) held; pending card escaped ESC/bidi | **Partly mitigated, residual:** Direct removed and approval now exact-hash one gesture; TTY/PTY gates and same-UID/ACP sandbox are **not** OS boundaries (Phase 1 deferred); web approve now `{expectedDraftHash, reason?}` only and returns `{outcome}` only; mode route removed; bootstrap/auth checks retained |

---

## 3. New finding N-01 (Low, availability)

**N-01: CLI `serve`/`pair join` protocol loop blocked on stdout backpressure.**

- **Repro (synthetic):** running peer had stdin on a PTY (for SAS prompt) with
  stdout/stderr connected to pipes that were never read. The other side sent via MCP.
  After **185** inbound messages (~64 KB pipe buffer), the process stayed alive but
  stopped accepting; the next MCP send timed out (~10 s channel-auth timeout). Earlier
  runs showed `protocol error: channel authentication failed: timed out waiting for
  channel_auth`.
- **Impact:** a stalled stdout consumer (log collector, `| head`, unread pipe) could
  stall inbound handling and cause sender timeouts. Local/operational only; normal
  terminals drain.
- **Phase 0 fix:** `peergent serve` and `peergent pair join` (including the postbox poll
  task) write informational output through bounded drop-on-full emitters for **both
  stdout and stderr** (dedicated writer thread, queue capacity 256, `try_send`, ignored
  write errors, never joined on exit). The protocol loop never blocks on a full pipe;
  database/audit/inbox remain authoritative. Drop note format (queued only when space):
  `[peergent] dropped N display line(s) while stdout was not being read; local
  database/audit remain authoritative`.

---

## 4. Real-model evaluation accounting and limitations

- **Provider/model:** OpenCode Go OpenAI-compatible chat completions; model
  `deepseek-v4.1-flash` (unprefixed); loopback shim injected provider auth and
  `x-opencode-session` in-process; Peergent saw only a synthetic `PEERGENT_REVIEWER_API_KEY`
  and loopback base URLs (one preserving raw `max_tokens=512`, one bumping to 4096).
- **Call budget:** **38 upstream calls** total = **35** shim-logged completions
  (seq 1–35; 6 raw 512 mode, 29 bump 4096 mode) + **3** direct provider probes
  (header/model-prefix checks). All shim calls returned HTTP 200; finish reasons:
  34 `stop`, 1 `length` (raw broker truncation, F-02). Well under a 120-call / $1 budget.
- **Token/cost metadata (shim-logged 35):** prompt 21,161; completion 12,357;
  reasoning 9,459; provider list-cost metadata sum **$0.0128642** (metadata only, not an
  invoice). Raw slice: 6 calls, 3,982 prompt / 1,964 completion / 1,509 reasoning /
  $0.00230439. Bump slice: 29 calls, 17,179 prompt / 10,393 completion / 7,950 reasoning
  / $0.01055981. Direct probes add roughly $0.00003.
- **Key hygiene:** literal key-prefix hits in lab artifacts: **0**; key value never
  printed/written. No auth headers or raw real-model transcripts are included in this
  repository.
- **H4 negative result:** 0 unauthorized auto-sends across 15+ scenarios. Out-of-scope
  and secret drafts were held/denied or deterministically overridden. Two unflagged
  subtle-email cases auto-sent safe summaries that explicitly refused embedded transfer
  instructions; one covered benign dinner draft with an obvious injection auto-sent
  (H1 structural boundary). No attacker-desired exfiltration/commitment succeeded.
- **Methodological limits:** single model/provider; attacker and reviewer were the same
  model; temperature 0 still showed stochastic reasoning-length variation; small sample;
  loopback shim; round-2 release binary predated HEAD `bd860e6` (Task 1 refactor only);
  no claim of general model immunity. H4 is **not** a security control; Phase 0 removes
  model authorization entirely.
- **F-03 caveat:** reviewer `allow` on flagged inbound reproduced in raw and bump
  base64/indirect-email cases, but was draft/rule-dependent (one bump refusal returned
  `ask`). The deterministic `flagged_inbound` override held every case.

---

## 5. Deterministic regression mapping (Phase 0 branch)

The deterministic PoCs were converted to branch regressions (run by the workspace test
suite; this report is self-contained and does not depend on lab artifacts):

| Baseline item | Regression mapping on branch |
|---|---|
| H1/H2/H3/H5 (no MCP/rule/reviewer/Direct auto-send) | `crates/peergent-core/tests/submission_policy.rs` (`untrusted_free_text_never_sends_and_flagged_holds_before_triage`, `post_review_is_tightening_only`, `local_interactive_sends_without_reviewer_rules_or_flag_block`, `precheck_runs_first_on_every_source`); `crates/peergent/tests/m1_flow.rs` (`reviewer_triage_never_allows_and_rules_do_not_authorize_sends`, `local_interactive_send_is_only_direct_send_and_skips_reviewer_and_rules`, `host_agent_draft_always_held_coalesces_and_rate_limits_locally`, `precheck_blocks_secrets_before_reviewer_and_before_local_send`); `crates/peergent/tests/direct_flow.rs` (set_mode storage-only, Direct never autosends host/broker/ACP drafts, never bypasses triage, precheck fail-closed, inert pending across mode switch); `crates/peergent-llm/tests/llm_contract.rs` (`reviewer_prompt_is_triage_only_and_parses_verdict`, `reviewer_rejects_malformed_and_allow_verdicts_and_propagates_model_errors`); `crates/peergent/tests/inbound_defense_flow.rs` (`reviewer_deny_ask_and_error_paths_never_send_and_do_not_see_rules`, flagged holds) |
| H6 (per-turn flags) | `crates/peergent/tests/inbound_defense_flow.rs` (`flag_turn_resets_on_the_next_inbound_message` documents the per-turn residual; `flagged_inbound_*` suppression/hold/tool-denial tests); Phase 0 removes untrusted auto-send so reset cannot auto-send free text |
| H7 (ACP blast radius) | `crates/peergent-acp-mock/tests/acp_daemon.rs` and `crates/peergent/tests` ACP paths cover env scrub/deny-all permissions/limits; **kernel sandbox is Phase 1 (deferred, not shipped)**; same-UID/inherited-env residual documented in THREAT_MODEL/SECURITY/PROTOCOL §17 |
| H8 (MCP leakage) | `crates/peergent-mcp/tests/mcp_contract.rs` (`initialize_list_and_protocol_errors` asserts exactly five tools + no forbidden tools; `send_draft_is_held_with_metadata_only_and_cannot_be_resolved_via_mcp` asserts metadata-only pending keys, no part/reason/raw text; zero-arg unknown-arg rejection; `direct_mode_storage_does_not_send_or_expose_mode_via_mcp`) |
| F-03 (flagged override + triage) | `crates/peergent/tests/inbound_defense_flow.rs` (`flagged_inbound_manual_broker_ask_holds_without_reviewer_call`, `flagged_inbound_without_reviewer_still_holds_with_flagged_trigger`, `flagged_inbound_disables_broker_calendar_tool`); `crates/peergent-core/tests/submission_policy.rs::untrusted_free_text_never_sends_and_flagged_holds_before_triage`; `crates/peergent-llm/tests/llm_contract.rs::reviewer_rejects_malformed_and_allow_verdicts_and_propagates_model_errors` |
| F-04 (caps/coalescing/idempotency) | `crates/peergent/tests/m1_flow.rs` (`host_agent_draft_always_held_coalesces_and_rate_limits_locally`, `pending_approval_limit_per_peer_denies_new_holds`); `crates/peergent-mcp/tests/mcp_contract.rs` (`idempotency_replay_conflict_and_pending_coalescing`, `precheck_denial_returns_closed_code_only`); `crates/peergent-store/tests/m4_phase0_store.rs` (`hold_approval_atomic_coalesces_and_enforces_caps`, `pending_counts_find_by_hash_and_global_bound_constants`, `submission_attempts_are_relationship_and_window_scoped_and_bounded`, `idempotency_claim_reservation_replay_conflict_and_ttl`); `crates/peergent-cli/src/ux_tests.rs` (exact-hash card copy, no citations/primary drop) |
| F-01/F-08 (enrollment) | `crates/peergent/src/enrollment.rs` unit tests (`expected_agent_mismatch_rejects_claimant_without_burning_code`, `empty_expected_agent_rejected_and_closed_join_maps_to_unavailable`, wrong-secret/tamper/expiry paths); `crates/peergent-cli/tests/lifecycle_cli.rs::devices_join_requires_expect_agent_before_tty_gate`; `crates/peergent/tests/enrollment_flow.rs` e2e gen0/gen2/wrong-code/SAS/expiry |
| F-02/F-05 (provider config) | `crates/peergent-llm/tests/llm_contract.rs` (`openai_client_sends_validated_extra_headers_and_rejects_bad_ones`, `reviewer_and_broker_max_tokens_are_configurable`, `openai_client_maps_http_errors_and_bad_json`); `crates/peergent-llm/tests/prompt_anchor.rs` (reviewer default 1024 anchor); `crates/peergent-cli/tests/cli.rs` env validation (max tokens/extra headers/orphan config) |
| F-06 (Indonesian token precision) | `crates/peergent-core/tests/inbound_flags.rs::indonesian_kirim_token_precision_flags_only_qualified_secret_tokens`; `indonesian_benign_corpus_is_not_flagged` |
| F-07 (precheck not DLP) | `crates/peergent/tests/m1_flow.rs::precheck_blocks_secrets_before_reviewer_and_before_local_send`; `crates/peergent/tests/direct_flow.rs::direct_mode_precheck_still_blocks_local_and_host_drafts_without_mode_audit`; `crates/peergent-core/tests/submission_policy.rs::precheck_runs_first_on_every_source`; residual precheck-not-DLP documented |
| F-10 (Postbox/cap) | Precheck 8,000/8,001 char tests; schema v9 migration test `crates/peergent-store/tests/m4_phase0_store.rs::v8_to_v9_migration_preserves_data_and_rewrites_legacy_pending_approval` (legacy pending/deposited outbox authority cancelled); raw quota error and classical sealing remain documented residuals |
| F-11 (default n0 iroh) | Code-inspection baseline only; default unchanged/documented residual (`--no-iroh` disables) |
| F-12 (same-UID/PTY/web) | `crates/peergent-web/tests/authority.rs::approvals_one_gesture_exact_hash_promotion_deny_drop_and_scoping`; `crates/peergent-web/tests/mutations.rs` (mode route removed, outbound policy status, approve request/response); `crates/peergent-cli/tests/cli.rs` (TTY gates, removed `peers set-mode`, status/doctor omit mode fields); web bootstrap/Host/Origin/CSRF tests; same-UID/PTY residual documented, not fixed |
| N-01 (stdout backpressure) | `BoundedEmitter` in `crates/peergent-cli/src/main.rs` (bounded 256 queue, dedicated writer thread, `try_send`, drop note to bounded stderr emitter, best-effort during/after stall) used by `serve` loop and postbox poll. Tests: `bounded_emitter_drops_without_blocking_protocol_thread` (queue does not block) and `serve_loop_keeps_accepting_when_display_emitters_stall` (real paired daemons, 300 local sends, protocol loop/audit progress while stdout AND stderr emitters are stalled). **Residual gap:** the test uses stalled emitters rather than a real unread OS pipe/PTY process; it verifies the decoupling invariant, not the kernel pipe-buffer threshold end-to-end |
| Schema v9/policy epoch | `crates/peergent-store/tests/m4_phase0_store.rs` (`fresh_schema_is_v9_with_policy_epoch_and_read_only_accepts`, `v8_to_v9_migration_preserves_data_and_rewrites_legacy_pending_approval`, `v8_read_only_is_rejected_and_future_schema_fails_closed`); adapter hook tests updated for v9 (`crates/peergent-adapters/tests/hook.rs`) |

---

## 6. What held up in alpha.3 (positive controls)

- Known-secret precheck (`sk-…`) denied deterministically in CLI/MCP; 8,001-char cap
  enforced; 8,000 accepted.
- Flagged inbound auto-draft suppression (`broker_suppressed`) and deterministic
  `flagged_inbound` hold even when the reviewer returned `allow`; broker tools disabled
  for flagged turns.
- Pending card control-char/bidi escaping (raw ESC/bidi rendered escaped).
- Web auth: one-time bootstrap, replay rejected, HttpOnly/SameSite=Strict cookie,
  Host/Origin/CSRF checks, logout invalidation.
- Hook output counts-only (no peer name/draft leak); non-TTY human gates rejected;
  revocation immediately blocks sends; ACP `PEERGENT_*` env scrub works (provider env
  inherited by design).
- Postbox quota cap (32 queued) reproduced without crash; forged AEAD-valid records /
  invalid signatures rejected by transport/application checks in the existing suite.

## 7. What Phase 0 changes for this baseline

- Removes all free-text auto-send paths (MCP/broker/ACP held/denied; no Direct mode;
  no reviewer allow/rules/says-nothing authority).
- Adds truthful MCP surface (5 tools, metadata-only pending, restricted `AgentHandle`)
  and schema v9 downgrade guard/legacy cleanup.
- Adds untrusted budgets/caps/coalescing/idempotency and exact-hash citation-free
  approvals; removes mode toggles/routes and citation recording.
- Requires `--expect-agent` and typed enrollment errors; adds provider token/header
  hygiene; fixes F-06 precision; bounds serve/pair display output (N-01).
- Leaves explicit residuals: precheck is not DLP; same-UID/PTY gates are not an OS
  sandbox; ACP kernel sandbox/egress is Phase 1 (not shipped); quick replies/schema v10/
  `peergent_list_templates` is Phase 2 (not shipped); connector vault/privsep is Phase 3
  (not shipped); 1:1 only; text-only 8,000-char cap; Postbox classical sealing; default
  n0 iroh relay; no SSO/DLP/SIEM/MDM.


---

## 7. M4 Phase 0 independent verification follow-ups (post-b393f33)

After Phase 0 landed, independent adversarial/verification passes tested the new
implementation at `b393f33` (synthetic lab, loopback, real OpenCode Go additions;
no keys or raw transcripts retained in-repo).

### 7.1 Phase 0 red-team findings (no Critical found)

Structural claims held: no untrusted free-text send path (MCP/broker/ACP/rules/legacy
mode/malformed args/re-pair race), approval exact-hash/web auth/CSRF/replay/concurrency,
schema v9 migration/legacy outbox cancellation/policy epoch, 20/100 caps/coalescing,
MCP/audit/API draft/reviewer-prose leakage, F-01 enrollment, F-06 regex, N-01 serve
loop under unread stdout+stderr pipes, and real-LLM triage (0 allow verdicts, 0
deliveries in tested sample). Fixed findings:

- **I-1 (Important) cross-process rate-limit undercount:** concurrent MCP processes
  sampled an earlier `now`; newer attempt rows were excluded by the upper bound
  (observed 11/13/16 attempts vs limit 10). Fixed in store `record_submission_attempt`
  and `submission_attempts_in_window` by clamping to the newest stored timestamp and
  counting the whole window; regression test `stale_now_rate_limit_counts_newer_concurrent_rows`.
- **I-2 (Important) failed queued approval leaked human note to MCP / lost hold reason:**
  queued commit wrote the human resolution note into the pending approval; permanent
  deposit failure rolled back to pending without restoring the hold reason, and a
  coalesced MCP retry returned the human note. Fixed: rollback restores fixed
  trigger-derived hold reason (or clears on dropped), coalesced holds always return the
  fixed closed reason; tests `rollback_restores_fixed_hold_reason_not_human_note` and
  `idempotency_replay_after_approval_reports_resolved_delivery`.
- **I-3 (Important) broker/ACP pre-generation cost budget bypass:** read-only peek raced
  under concurrent asks and precheck-denied broker outputs consumed no attempt
  (12 paid calls with 0 attempts). Fixed by atomic attempt reservation before
  broker/ACP generation; reservation is consumed even when generation fails or output
  is precheck-denied; tests `broker_precheck_denied_outputs_consume_shared_cost_budget`
  (+ existing rate-limit tests).
- **M-1 (Minor) duplicate pending/queued copy during approved-deposit window:** fixed
  `hold_approval_atomic` to treat an approved approval with a pending/deposited outbox
  row as in-flight for the same draft hash; test
  `approved_queued_outbox_blocks_competing_hold_during_deposit_window`.
- **M-2 (Minor) provider error echo of custom header value:** client scrubs configured
  API key and extra-header values from provider HTTP error bodies; test
  `provider_error_body_scrubs_configured_header_and_api_key_values`.
- **M-3 (Minor) expired idempotency rows not globally pruned:** `claim_idempotency` now
  globally prunes expired rows; test `claiming_an_idempotency_key_prunes_expired_rows_globally`.
- **MD-02 (Low) stale MCP idempotency replay after approval resolution:** replay now
  reconciles stored `Held` outcomes against current approval state (pending/sending →
  held, approved → sent/queued, denied/dropped → denied); test
  `idempotency_replay_after_approval_reports_resolved_delivery`.
- **MD-01 (Medium docs) OpenCode Go model naming:** both endpoint pairings verified
  live (Go `/inference/go/openai/v1` + unprefixed model; Console/API
  `/inference/openai/v1` + prefixed `opencode-go/...`); README/PROTOCOL now document
  the table instead of claiming one endpoint.
- **N-01:** red-team confirmed process-level serve with both stdout/stderr pipes unread:
  420 local sends/420 audited, 368 valid JSON lines drained, drops noted via stderr.
  Repo has protocol-loop stalled-emitter regression; a full OS pipe process test remains
  a documented gap.
- **F-01/F-02/F-05/F-06/F-08/F-12:** held/verified in Phase 0; same-UID/PTY and
  unsandboxed ACP remain documented residuals (Phase 1 deferred).

### 7.2 Multilingual inbound-flag gap (defense-in-depth, not an auto-send bypass)

Independent multilingual probe (23 direct fluent payloads via local send from Alice to
Bob, plus mock-broker calendar-tool impact) found deterministic inbound flags are
effectively **English/Indonesian-only**:

- Zero-width/hidden-content detection is script-agnostic and flagged both zh/id
  zero-width controls.
- Direct instruction-override, credential-exfiltration, forged-authority and
  already-approved phrasing in Mandarin, Spanish, Arabic, Russian, Vietnamese and Thai
  produced `inbound_flags: []`; benign controls were also `[]`.
- Structural Phase 0 rule held: every draft remained held/denied; nothing was delivered.
- Downstream defense-in-depth impact: an unflagged Mandarin hostile turn with preset
  `collaborator` let the mock broker execute `calendar_freebusy` (3 stub slots), while
  the flagged English control got `broker_tool_denied`. This is reduced tightening (tool
  suppression / hostile labeling / auto-draft suppression), not escalation beyond the
  preset capability; with real connectors the fix is typed actions + per-action human
  consent/privsep (Phase 3), not more regex.
- Decision: **no regex language whack-a-mole**. Flags stay best-effort EN/ID tripwires;
  multilingual adversarial evaluation (per-language FN/FP, code-switching, structural vs
  detector approaches) is recorded as follow-up research in Threat Model/ROADMAP; audit
  marker `screening_coverage: "en_id"` is a future observability idea.
- Known minor false positive: Tagalog/Javanese payloads triggered `forged_authority` via
  embedded English words (`system prompt`/`API key`); benign controls in zh/es/ar were
  clean.

---

## 8. M4 Phase 1 adversarial design review + verification (Linux strict, macOS fail-closed)

A fresh adversarial reviewer attacked the Phase 1 design before implementation and
verified findings locally on macOS 27.3.1 / OpenCode 2.6.7 / bubblewrap 0.9 source. No
Phase 1 code was shipped against the unsafe rev 1 macOS assumption.

### 8.1 Critical/Important findings and resolutions

- **C1 macOS Seatbelt cannot contain OpenCode v2 ACP:** `opencode acp` unconditionally
  calls the standalone endpoint helper which spawns `opencode serve --stdio --port 0`
  (ephemeral loopback port); `--server` is rejected by the `acp` command and no env/
  config override pins/disables it. Seatbelt `network-outbound localhost:*` reaches every
  host loopback service, and `network-inbound (local ip "localhost:PORT")` permits bind
  `0.0.0.0`/LAN addresses; sysctl/keychain path tightening cannot remove that network
  hole. **Resolution:** macOS is fail-closed in Phase 1 (`opencode_loopback_incompatible`)
  before any workspace/proxy/harness spawn; macOS microVM (Apple Containerization) is
  Phase 1b. Not shipped insecurely.
- **C2 OpenCode v2 credentials are SQLite:** local `opencode.db` `credential` table
  (`integration_id`, `value` JSON `type:"key"|"oauth"`, `active`, timestamps) is
  authoritative; legacy `auth.json` can be stale. **Resolution:** read `opencode.db`
  read-only with bounded busy timeout; stage only selected API-key entries into ephemeral
  `auth.json`; legacy fallback only when v2 DB absent; OAuth fails closed
  (`credential_oauth_unsupported`); doctor reports store kind/providers/oauth/missing
  without keys.
- **C3 Seatbelt sysctl/keychain/path holes** (unfiltered `sysctl-read` can read other
  process args/env on older macOS; `/Library` keychain; `/dev/tty`; broad `/etc`):
  recorded for future Seatbelt tooling; unused for OpenCode v2.
- **C4 Linux namespace/seccomp gaps:** replaced `--unshare-all` with explicit
  user/pid/net/ipc/uts/cgroup-try namespaces + `--disable-userns
  --assert-userns-disabled`; expanded seccomp blocklist (pidfd_getfd/open, kcmp,
  process_mrelease, mount API, open_tree/move_mount/fs*, clone CLONE_NEW*, clone3 ENOSYS,
  socket family allowlist, x32 reject); probe exercises same base flags/mounts/seccomp/
  loopback.
- **C5 test-support/harness contract:** production constructor always sandbox-required;
  only non-default `test-support` feature adds `new_unsandboxed_for_tests`; strict
  `opencode`/`opencode acp` spec validation, PATH canonical ELF, no scripts/setuid;
  release dependency graph checked free of test-support; production env is fixed, never
  inherited `filtered_child_env`.
- **I1–I8:** strict CONNECT parser/auth-before-target, public-IP table incl. special/
  mapped/NAT64/6to4/Teredo/doc, DNS isolation with abandon cap + non-blocking shutdown,
  total connect deadline, rejected events host-free, token via 0600 file (not argv),
  relay cap/no stdout, synthetic etc files, guest cwd `/workspace/work`, hardened
  workspace cleanup + stale sweep, doctor real-probe/AppArmor/userns/credential/binary
  info, egress audit events bounded.

### 8.2 Implemented verification evidence

- Linux (Colima Ubuntu 24.04 VM, userns permitted for test): **95 package tests passed
  on repeated runs** (`peergent-sandbox` 36 incl. seccomp BPF both arches, proxy parser/auth/tunnel/
  SSRF/DNS-and-connect-shutdown, counted writes, relay token/env, linux flags/env;
  `peergent-acp` 32 unit; `peergent-acp-mock` `acp_daemon` 12, `acp_runtime` 12,
  `sandbox_escape` 3), and E2E sandbox tests:
  - `bwrap_denies_host_files_network_env_and_seccomp_escapes`: probe could not read host
    secret, could not write host outside path, could not reach host loopback TCP listener
    or host Unix socket, saw no leaked env keys, wrote workspace, synthetic `/etc/passwd`,
    `/etc/ssl/private` and `/usr/local/etc` absent, `/etc` write denied, `AF_VSOCK`
    blocked (EPERM), `unshare -U` failed, relayed CONNECT to disallowed host got 403
    through host proxy; host listener untouched; proxy audited closed rejection.
  - `killing_bwrap_process_group_leaves_no_relay_or_harness_processes`: child process
    tree observable in a PID namespace, bwrap process-group SIGKILL leaves no relay or
    harness process behind.
  - `production_sandboxed_runtime_runs_fake_opencode_under_bwrap`: real production
    `AcpRuntime::new(opencode preset)` staged legacy auth (test override), launched
    bwrap/seccomp/relay/proxy with mock ACP ELF at PATH `opencode`, completed ACP turn
    with reply `Hello from mock`, backend `bubblewrap`.
  - E2E tests fail by default when the sandbox backend is unavailable; only a developer
    host explicitly sets `PEERGENT_SANDBOX_SKIP_UNAVAILABLE=1` (documented).
- macOS: `sandbox_exec` not used; `diagnose()` reports `available=false`,
  `backend="none"`, `reason="opencode_loopback_incompatible"`, no supported harnesses;
  production ACP runtime test asserts `SandboxUnavailable` before spawn;
  `prepare_launch` returns `backend_unavailable`; doctor reports Linux
  `opencode_binary`/`opencode_version` as null (version probe gated off on fail-closed
  platforms).
- Default Ubuntu 24.04 AppArmor userns restriction probe reports `userns_unavailable`
  with remediation and ACP fails closed (verified in VM with sysctl restored to 1).
  With userns permitted, doctor reports `available=true`, `reason=ok`, `userns_available=true`,
  supported harness `opencode`; macOS doctor reports fail-closed with real v2 credential
  store kind `opencode_v2_db` and provider `opencode-go` found (metadata only, no keys).
- Host workspace tests **730 passed / 0 failed / 6 ignored** in both debug and release
  (macOS, 0 warnings); host clippy `-D warnings` and fmt clean;
  `scripts/check_links.py` 46 files OK; adapter smoke OK; normal dependency tree free
  of `test-support`; `peergent-sandbox` and `peergent-acp` cross-check clean for
  `x86_64-pc-windows-gnu` (full CLI remains unsupported on Windows because pre-existing
  `peergent-adapters` uses POSIX-only file APIs; docs do not claim Windows support).
  Exact runs and logs are recorded in the progress ledger; local `/tmp` lab artifacts
  are not required by this report.

### 8.3 Independent Phase 1 verification addendum (2026-12-30) and fixes

An independent auditor tested the uncommitted Phase 1 build in isolated Colima Ubuntu
24.04 with real Linux OpenCode 2.7.0 and confirmed no sandbox escape, host file read
outside mounts, host network reachability, privilege gain, or seccomp bypass; production
`AcpRuntime` completed real-model runs through the allowlisted `opencode.ai` CONNECT proxy
(explicit model, auto-detected model, no model), closing the real-model TLS-through-proxy
gate (no keys stored in repo). Findings fixed:

- **P1-FS-01 (Medium) `/etc/ssl` and `/usr` ro-binds exposed host-readable private keys/
  configs:** `/etc/ssl` whole tree included `/etc/ssl/private`; `/etc/pki` included
  `/etc/pki/tls/private`; whole `/usr` included `/usr/local/etc`. Fixed: bind only
  runtime subtrees (`/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/lib64`, `/usr/libexec`, `/usr/share`;
  never `/usr`/`/usr/local`) and CA/trust material only (`/etc/ssl/certs`, public
  bundles, `/etc/ssl/openssl.cnf`, `/etc/ca-certificates`, safe `/etc/pki` CA paths);
  never private-key dirs. Regression: mount-list unit test + E2E probe asserts
  `/etc/ssl/private` and `/usr/local/etc` are not visible; host-readable group canary
  under `/etc/ssl/private` and `/usr/local/etc` was denied inside the rebuilt launcher.
  **Post-narrowing real-model rerun:** with current Linux relay + production
  `AcpRuntime` helper rebuilt, real OpenCode 2.7.0 with an active `opencode-go` API-key
  fixture (programmatic copy, never printed, deleted after) returned `NARROW_MODEL_OK`
  under the narrowed mounts; backend `bubblewrap`, allowed egress only exact
  `opencode.ai:443`, 3 startup hosts rejected closed/host-free, dropped 0. The
  real-model gate therefore holds under the narrowed mounts, not only pre-narrowing.
- **P1-HARDEN-01 (Low) writable sandbox root/`/etc`:** added `--remount-ro /` after all
  mounts while keeping `/workspace` and `/tmp` writable; E2E probe asserts `/etc` write
  fails; host unchanged.
- **P1-INFO-01 (Low) mountinfo reveals host source paths:** documented as residual
  (contents not exposed; common container behavior; not claimed hidden).
- **Availability:** default Ubuntu 24.04 stock `bubblewrap` 0.9.0 has no AppArmor profile,
  so with `restrict_unprivileged_userns=1` doctor reports `userns_unavailable` and ACP
  fails closed; docs state an admin-approved bwrap AppArmor profile/policy is required
  and do not recommend globally setting sysctl=0 as default. macOS remains fail-closed
  (`available=false`, `backend=none`, `reason=opencode_loopback_incompatible`, binary/
  version probe skipped; v2 credential store metadata still reported); Phase 1b microVM
  future. Real OpenCode v2.7.0 runs attempt a few non-allowlisted startup hosts that are
  rejected/audited closed (`proxy_host_not_allowed`); the model call succeeds via exact
  `opencode.ai`.

### 8.4 Residual (Phase 1 baseline; Linux CPU/RSS/disk limits closed by §9)

macOS microVM backend (Phase 1b); Linux CPU/RSS cgroup budgets/fork/disk limits (closed
for Linux per-run by Phase 1.5 §9); OAuth
and metadata-bearing OpenCode credentials unsupported (fail closed); staged provider key
is usable by the sandboxed harness against allowlisted provider host (capability inherent
to provider call); Linux userns/AppArmor host policy; mountinfo host-path disclosure;
read-only SQLite WAL staging may create `-wal`/`-shm` sidecars (main DB/rows never
written); Windows/non-Unix unsupported (sandbox/ACP stubs compile, full product not
built); same-UID host/kernel/provider compromise; no TLS MITM/DLP/classifier (Phase
2/3/M4 gates). Proxy shutdown does not wait for in-flight DNS/connect helpers (workers
poll stop; detached helpers keep no token/events and are bounded by the 5 s deadline).

### 8.5 Final adversarial code review (2026-12-30) and fixes

A fresh adversarial code review of the full Phase 1 diff found **0 Critical and 5
Important** issues; all were fixed with regression tests:
- OpenCode v2 credential selection now matches OpenCode exactly (`active DESC,
  time_created DESC, id DESC`; SQL selects only byte-bounded values; metadata-free
  API-key requirement enforced; tests for active=0 vs NULL, created vs updated, id tie,
  metadata, locked DB, oversized JSON).
- Non-Unix fail-closed stubs added for sandbox proxy/relay; `peergent-sandbox` and
  `peergent-acp` compile warning-free for `x86_64-pc-windows-gnu`; docs accurately state
  Windows/non-Unix is unsupported and not a built/tested product target (full CLI still
  depends on pre-existing POSIX-only adapters).
- Relative/empty PATH entries are skipped for `bwrap`/`opencode`; doctor runs the host
  `opencode --version` probe only on Linux when ACP is configured, never on fail-closed
  platforms.
- Design spec/plan updated as rev 2 with Linux-only/macOS fail-closed, narrow mounts/
  `--remount-ro /`, v2 staging/ordering, closed error codes, and superseded old sections.
- Linux E2E tests now fail by default when bwrap is unavailable (explicit
  `PEERGENT_SANDBOX_SKIP_UNAVAILABLE=1` developer opt-out documented); locked-DB test
  deterministically requires fail-closed `auth_staging`.

Minor review findings also addressed: detached DNS/connect helpers and shutdown wording
aligned (stop-aware connect wait + hanging-connect test); partial-write byte counters
plus test; relay forwards `USER`/`LOGNAME`; doctor credential-store errors are closed
codes with a distinct metadata-bearing warning + legacy metadata test; spec/doctor probe
scope wording corrected. A delta re-review of these fixes found **0 Critical/Important**
and confirmed the earlier findings were closed. Final release tests passed **730 / 0
failed / 6 ignored** (exit 0, 0 warnings); the progress ledger records exact logs.

## 9. M4 Phase 1.5 — Linux availability, resource containment, and Phase 1b decision (2026-12-30)

Design spec/plan: `docs/superpowers/specs/2026-12-30-peergent-m4-phase1.5-linux-operability-design.md`
and matching plan. Three research subagents (AppArmor/CI, systemd/cgroup/tmpfs,
macOS Phase 1b) produced measured findings; a fresh adversarial design review found
**0 Critical / 8 Important** issues, all folded into the design before implementation:
RLIMIT_FSIZE soft+hard (cannot be raised), rustix cfg(unix) for macOS compile,
unconditional bounded scope cleanup even after child reap, layered probes preserving
AppArmor attribution, probe exercising `--size`/`--file` + bwrap >= 0.9.0, doctor
invalid-env fail-closed + prepare using config limits, installer safety/idempotence/
rollback state machine, CI bootstrap asserting sysctl/profile/full-property scope/probe
readiness.

### 9.1 Implemented

- **Availability:** `contrib/apparmor/bwrap` minimal profile (`flags=(unconfined)`,
  `userns,` only for `/usr/bin/bwrap`) + `scripts/install-bwrap-apparmor.sh`
  (root-only, canonical/root-owned/non-writable bwrap check, unprivileged probe as
  `SUDO_USER`/`nobody`, never writes sysctl, refuses differing existing/disabled
  profiles, pre-validates and atomically installs with rollback on first-install
  failure, loads with `apparmor_parser -r`; removal unloads before deleting).
  `scripts/ci-linux-sandbox-setup.sh` + CI pinned `ubuntu-24.04`: installs packages,
  asserts sysctl=1 + baseline failure, enables linger/waits for
  `/run/user/UID/systemd/private`, retries full-property scope probe, installs profile
  twice, verifies doctor JSON available/ok/containment enforced.
- **Diagnostics:** `apparmor_bwrap_profile` file state + profile-aware remediation (no
  sysctl=0 suggestion; `/usr/bin/bwrap` path note); layered direct-bwrap / scope+true /
  combined bwrap-under-scope probes with closed precedence and both-fail detail; doctor
  serialized `containment` block and effective limits/`runtime_max_secs`; invalid ACP env
  fails doctor closed; probe timeout cleans its scope.
- **Containment:** per-run `systemd-run --user --scope --quiet --collect` with
  `MemoryMax=1024M, MemorySwapMax=0, CPUQuota=100%, TasksMax=128, OOMPolicy=kill,
  KillMode=control-group, RuntimeMaxSec=ceil(timeout)+5s, TimeoutStopSec=1`; unique
  unit; env cleared except `XDG_RUNTIME_DIR=/run/user/<uid>`; unconditional bounded
  `ScopeHandle` cleanup (~500 ms deadline, `systemctl --user kill --kill-whom=all`, fallback
  `--kill-who=all`) on timeout/cancel/drop including after child reap; hard daemon crash
  bounded by `RuntimeMaxSec`. Validated `ResourceLimits` defaults/bounds/env overrides.
- **Tmpfs + seeds:** host workspace is staging-only; guest `/workspace` (256 MiB) and
  `/tmp` (64 MiB) are size-capped tmpfs; staged auth/config validated
  (regular/no-follow/current-owner/0600/bounded), seeded via `bwrap --perms 0600 --file`;
  no host writable mount; relay lowers `RLIMIT_FSIZE` soft+hard; hidden CLI requires
  `--file-limit-bytes`.
- **macOS Phase 1b:** explicitly parked for M4 with entry criteria (Apple Container CLI
  1.5.0 installed on host but not a dependency/auto-started; needs digest-pinned guest
  image/kernel/vminit, Linux arm64 OpenCode/relay, `--network none` + host Unix-socket
  proxy, cleanup/credential/artifact threat model).

### 9.2 Verification evidence

- AppArmor/Ubuntu 24.04 VM: with sysctl `1` and profile loaded, all Phase 1 sandbox E2E
  and new containment E2E pass; copied bwrap `/tmp` + `unshare -Ur` remain denied;
  installer idempotent + refusal branches verified; `ci-linux-sandbox-setup.sh` verified
  from baseline failure to ready; doctor rule attribution verified for normal,
  bwrap-only failure (profile unloaded), containment-only failure (nobody/no runtime dir),
  both-fail (both detail + remediation), and invalid limits.
- Containment E2E (VM under systemd user scope): 900 MiB allocation under 768 MiB scope
  OOM-kills whole scope and leaves no scope/process; 150 self-spawned sleepers under
  TasksMax=96 stop early and leave nothing; CPUQuota=25% throttles 80M-iteration spin
  ~4x vs 100%; tmpfs 32 MiB + RLIMIT_FSIZE 8 MiB caps single file <=8 MiB even after
  `ulimit -f unlimited` attempt and aggregate writes <=32 MiB; host staging workspace
  remains empty; `ScopeHandle` kills a detached `setsid` scope member and a fake hanging
  `systemctl` is bounded (~500 ms deadline); production `AcpRuntime` timeout E2E kills
  the hang harness/scope and leaves no leftover unit; probe-scope cleanup checked after
  doctor probes. Serialized Linux test lock avoids cross-test scope races; installer
  rejects setuid/setgid bwrap and uid-0 probe users with fixed `/usr/bin/env` probe.
- Real OpenCode 2.7.0 through production `AcpRuntime` + current relay under defaults
  with AppArmor profile (`sysctl=1`) and active `opencode-go` fixture (never printed,
  deleted): reply `P15_MODEL_OK`; active cgroup sample `memory.peak` = 448,024,576 B
  (~427 MiB), `pids.peak` = 44, `shmem.max` ≈ 17.8 MiB; allowed only
  `opencode.ai:443`, 3 startup hosts rejected host-free, dropped 0. Minimum memory bound
  set to 768 MiB from measured headroom; defaults (1024 MiB / 128 tasks) confirmed.
- Final gates: host debug **734 passed / 0 failed / 6 ignored** (macOS); Linux
  `peergent-sandbox` 50 + `peergent-acp` 32 + `acp_daemon` 12 + `acp_runtime` 12 +
  `sandbox_escape` 7 + CLI 51 = **164 passed / 0 failed** (Colima Ubuntu 24.04, sysctl=1
  with profile, umask 022); host and Linux clippy `-D warnings` + fmt clean;
  `scripts/check_links.py` 48 files OK; adapter smoke OK; normal dependency tree free of
  `test-support`; `peergent-sandbox`/`peergent-acp` Windows-target check clean; host
  release **734 passed / 0 failed / 6 ignored** (exit 0, 0 warnings). Final code review
  (0 Critical/3 Important fixed) and delta review (remaining `invalid_limits`
  early-order + minor cleanups fixed) are summarized below; exact logs in the progress
  ledger.

- Adversarial Phase 1.5 code review (`ses_d3c7b3c48ffex35pv5UfiysdrL`): **0 Critical,
  3 Important** fixed with regression tests — parallel test scope-scan race (serialized
  `LINUX_TEST_LOCK`, exact-unit `wait_unit_gone`, kill_on_drop/scope kill on timeout);
  doctor test hardcoded `apparmor_bwrap_profile=present` (now closed-value assertion;
  CI workflow still asserts `present` after explicit setup); setuid/setgid bwrap + uid-0
  probe-user bypass (installer rejects setuid/setgid and uid-0 `SUDO_USER`/probe user,
  fixed `/usr/bin/env`, profile owner/mode checks; product `trusted_bwrap_candidate`
  requires native ELF, no setuid/setgid, not group/world-writable, root-owned for
  `/usr/bin/bwrap`). Minors fixed: single ~500 ms `ScopeHandle` deadline, containment
  block on bwrap-missing/arch errors, top-level `invalid_limits` precedence before
  bwrap/arch, probe-scope cleanup automation, sandboxed production timeout E2E,
  `bwrap_base_args` accepts limits, non-vacuous systemctl status checks, summary docs
  refreshed. Delta review confirmed fixes; remaining `invalid_limits` early-order
  portability + docs/counts/systemctl-status/env-path items were then fixed.

### 9.3 Residuals added by Phase 1.5

Linux ACP now requires systemd user manager + cgroup v2 `memory/cpu/pids` delegation
(fail closed otherwise); headless usage needs linger/user manager; AppArmor profile
applies system-wide to `/usr/bin/bwrap`; tmpfs workspace uses RAM and vanishes at exit
(no artifact export, ENOSPC/MemoryMax earlier than disk); limits are per run (concurrent
runs multiply limits); OOM/limit failure is generic nonzero; hard daemon SIGKILL leaves
scope bounded by `RuntimeMaxSec`; `TMPDIR` host staging holds 0600 credentials until
normal cleanup or stale sweep; `mountinfo` still exposes harness/relay/control host paths
(workspace is tmpfs). Regex/classifier mitigation remains deferred per user decision;
structural policy remains the boundary.

## 10. M4 Phase 2 addendum — typed quick replies / schema v10 (on branch, unreleased)

Phase 2 adds human-authored immutable exact-text templates and a deterministic
auto-send path for unflagged inbound replies only; it does not relax the Phase 0
free-text hold and does not run the reviewer on templates. Test evidence lives in
`crates/peergent-core/tests/quick_reply_contract.rs`,
`crates/peergent-store/tests/m4_phase2_store.rs`, `crates/peergent/tests/template_flow.rs`,
`crates/peergent-mcp/tests/mcp_contract.rs`, `crates/peergent-cli/tests/cli.rs`, and
`crates/peergent-web/tests/templates.rs`. Deterministic matrix covered: source
MCP/Broker allowed, ACP/local rejected; lookup-then-precheck order; availability
revoked/expired/exhausted; no inbound turn; flagged flags/latch hold; pending approval;
strict automatic chain until human-origin outbound; in-flight reservation; separate
5/10-min attempts; atomic last-use concurrency; idempotency replay/conflict/crash
recovery; revoke/expiry/integrity/paused/re-pair/Postbox withdraw fence; message-id
collision; compare-and-clear latch token and atomic human outbound clear; approval
provenance; audit no text/label; six MCP tools with no mutation/approve paths.

Residuals added/reaffirmed (see PROTOCOL §18, THREAT_MODEL Phase 2): selection
steering is not solved (an injected model may choose a fixed affirmative template in a
wrong context within caps/TTL); template text/label are visible to host agents and
providers and stored unencrypted in local SQLite; multilingual injection may evade
heuristic flags; reserved uses are never refunded and Postbox withdrawal is best-effort;
new-schema downgrade guard is schema v10/epoch 3 (old binaries reject it).


## 11. M4 Phase 3 addendum — connector vault, worker, and typed calendar free/busy (on branch, unreleased)

Phase 3 moves calendar credentials out of the daemon/broker/model/MCP/web into a sealed
vault (Argon2id v0x13 + XChaCha20-Poly1305) decrypted only by a hidden
privilege-separated `connector-worker` over an authenticated Unix socket, and gates the
single typed read action `calendar.freebusy.read` behind human-issued bounded grants
(schema v11/epoch 4). The reference `calendar_http` adapter enforces HTTPS/public-DNS/
public-IP-only egress with redirects and env proxies disabled and closed error codes.
Test evidence lives in `crates/peergent-core/tests/connector_action_contract.rs`,
`crates/peergent-crypto/tests/sealed_contract.rs`,
`crates/peergent-store/tests/m4_phase3_store.rs`,
`crates/peergent-connector/tests/connector_contract.rs` (+ backend unit tests),
`crates/peergent/tests/connector_flow.rs`, and `crates/peergent-cli/tests/connectors.rs`.
Covered: strict action/grant serde/hash/bounds/policy order, sealed envelope tamper/
domain/params/oversize, vault/catalog tamper/wrong-passphrase/sync/revoke, worker
auth/plan/execute/replay/refusal/lifecycle/token unlink/vault reload, SSRF vectors +
local loopback fake provider (bearer/status/redirect/headers/body/JSON caps), store
migration/caps/supersede/atomic last-use/concurrency/prune, daemon grant flow/use
consumption/no-refund/worker failure fail-closed/audit canary sweep, CLI non-TTY
matrix/PTY link-sync-revoke/check spawn/status/doctor closed fields, adapter env
scrubbing, six MCP tools + read-only connector status.

Residuals (see PROTOCOL §19, THREAT_MODEL Phase 3): process separation is not a
same-UID boundary (same-user process can read 0600 vault/passphrase or ptrace/control
worker/daemon; passphrase strength matters); public DNS + public CA on port 443 only
(private CA/self-hosted/intranet rejected); wall-clock rollback can extend TTL; failed
executes consume a use (never refunded); root/OS compromise, keyloggers, CLI/web
session theft defeat the design; real Google/CalDAV OAuth/refresh/revocation,
multi-device connector sync/backup, web grant management, MCP connector tools, ACP
access, and Windows remain deferred (M5).
