# M4 Audit Readiness & Non-Classifier Defense Mapping (2026-12-30)

**Status:** working-tree audit binder for branch `m4-security-hardening` (base
`81a3190` + internal red-team round-1/addendum/sandbox-verification fixes, 2026-12-31;
prior phases `26a8f74`, `4932dbb`; unreleased, no tag). **Not an audit report and not an
M4 exit declaration.**
The independent external audit, bug-bounty launch, and remaining gate items in §8
remain open.

**Purpose:** make it easy for an external reviewer to (a) locate every security
boundary and its tests, (b) compare Peergent's architecture with the 2026
non-classifier prompt-injection guidance, and (c) see the residual risks and accepted
decisions without digging through plans/ledgers. Related evidence:

- [`docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md`](../research/2026-12-30-prompt-injection-non-classifier-defenses.md)
  — research memo and classifier decision (classifier deferred / not shipped).
- [`docs/security/2026-12-30-redteam-m4-exit.md`](2026-12-30-redteam-m4-exit.md) —
  H1–H14 disposition, commands/results, internal adversarial reviews.
- [`docs/security/2026-12-30-m4-chaos-evidence.md`](2026-12-30-m4-chaos-evidence.md) —
  fuzz/seeded/chaos/supply-chain evidence and non-claims.
- [`docs/TRANSPARENCY.md`](../TRANSPARENCY.md) — who-can-see-what matrix and metadata
  notes.
- [`docs/security/2026-12-30-m4-adaptive-eval-evidence.md`](2026-12-30-m4-adaptive-eval-evidence.md)
  — offline deterministic eval/adaptive harness results (`crates/peergent-eval`,
  28 inbound/43 policy cases).
- [`docs/security/2026-12-30-m4-bug-bounty-prep.md`](2026-12-30-m4-bug-bounty-prep.md) —
  draft bug-bounty preparation/scope/safe-harbor checklist (not live).
- `docs/PROTOCOL.md` §17–§21, `docs/THREAT_MODEL.md` (Phase 0–4 + exit addendum),
  `SECURITY.md`, `docs/ADAPTERS.md`.

---

## 1. Trust boundaries and authority (what an auditor should attack)

| Boundary | Authority / rule | Where enforced | Primary evidence |
|---|---|---|---|
| Outbound send | **Free text** can send only via `LocalInteractive` exact local TTY gesture or `HumanApproval` on the exact stored draft hash; human-authored `TypedTemplate` quick replies (Phase 2) can auto-send/queue only through the deterministic template policy (allowed source, unflagged/untainted, current inbound turn, no pending/chain/in-flight/same-turn sensitive read; else hold/deny); MCP/broker/ACP free text is always held/denied; rules never authorize; reviewer is tightening-only (`deny\|ask`) | `crates/peergent-core/src/submission.rs`; `crates/peergent/src/daemon.rs` (inline `mod authorized`); `crates/peergent/src/agent.rs` | `submission_policy`, `taint_contract`, `mcp_contract`, `cli`, `web` security/authority tests |
| Deterministic policy / taint | Distributed deterministic Rule-of-Two enforcement (template/connector policy, persisted flags/latch, turn-pinned store fences, taint loader) plus pure reference truth-table/`HostileTaint` helpers tested in `taint_contract` (not called by the daemon; see PROTOCOL §20); sticky `relationship_flag_latches`; persisted inbound flags authoritative (union detector, fail closed `Corrupt`); turn-pinned sensitive-read/template fences; approval clear only for linked `flagged_inbound` hold | `crates/peergent-core/src/taint.rs`, `inbound.rs`; `crates/peergent-store/src/{lib.rs,quick_reply_store.rs,connector_store.rs}`; `crates/peergent/src/daemon_taint.rs` | `taint_contract`, `m4_phase4_store`, `taint_flow`, concurrency barrier test |
| Templates / quick replies | Human-authored immutable exact text; unflagged + untainted + no same-turn sensitive read + caps/TTL; atomic reserve/queue/drain fences; approval not revoked by later taint | `quick_reply_store.rs`, `daemon_quick_reply.rs` | `m4_phase2_store`, `m4_phase4_store`, `template_flow` |
| Broker / reviewer model provider | Explicitly configured egress destination; no send/tool authority; only one typed read tool (`calendar.freebusy.read`): in `vault_worker` mode grant-gated, taint/turn-checked, post-execute discard; in legacy `off` mode the synthetic stub/embedder provider is capability/taint/turn/span-gated but not grant-gated (non-sensitive synthetic slots; PROTOCOL §20); reviewer never authorizes; prompts label peer content untrusted; model-bound peer rendering sanitized; broker delimiter uses per-run random nonce | `crates/peergent-llm/src/{broker.rs,reviewer.rs}`; `crates/peergent/src/broker.rs`; `connector_store.rs` | `llm_contract`, `prompt_anchor`, `broker_flow`, `connector_flow`, `taint_flow`, `prompt_sanitize` |
| ACP harness | Linux-only strict bubblewrap/seccomp + authenticated CONNECT proxy/relay + per-run systemd user scope + tmpfs workspace/RLIMIT_FSIZE; OpenCode SQLite read-only credential staging; deny-all permissions; drafts always held/denied; macOS fails closed | `crates/peergent-sandbox`, `crates/peergent-acp`, `crates/peergent/src/{acp.rs,agent.rs}` | `sandbox_escape`, `acp_runtime`, `acp_daemon`, `acp_egress*`, CI Linux sandbox setup |
| Connector vault / worker / provider | Secrets only in sealed vault/worker/human CLI; Argon2id + XChaCha20-Poly1305; 0600/0700; authenticated Unix socket; one-use 30 s plan/consume-before-execute (no refund); public-DNS/HTTPS/443/SSRF-safe/no redirect/no env proxy; bounded strict JSON; grants bounded per relationship; closed error/audit codes | `crates/peergent-connector`, `connector_store.rs`, `crates/peergent/src/daemon.rs`, CLI `connectors` | `sealed_contract`, `connector_contract`, `connector_malformed`, `connector_chaos`, `m4_phase3_store`, `connector_flow`, `connectors` CLI tests |
| Transports (TCP/PQNoise, iroh, Postbox) | Protocol v3 hybrid PQNoise / iroh QUIC+TLS hybrid enforcement; hybrid signatures/channel auth; Postbox blind sealed relay (classical outer seal over v3 signed envelopes); local reference relay in-memory plain TCP | `crates/peergent-crypto`, `peergent-transport`, `peergent-postbox`, `postbox.rs` | `transport_contract`, `iroh_contract`, `m1_flow`, `legacy_v3_flow`, `postbox_flow`, `protocol_seal` |
| Local CLI / web / MCP / adapters / hooks | Human-only mutations via TTY+exact confirmation or loopback web session (cookie/Host/Origin/CSRF/CSP); MCP exactly six tools + restricted `AgentHandle`, content-free pending metadata; hooks read-only exact schema v12 + epoch 5 counts-only; wrappers unset connector passphrase env var; six-tool/no-send boundary | `crates/peergent-cli`, `peergent-web`, `peergent-mcp`, `peergent-adapters` | `cli`, `connectors`, `web` security/read_api/templates/authority, `mcp_contract`, `adapters` hook tests, `adapter-smoke.sh` |
| Storage / audit / OS | SQLite plaintext at rest (documented residual) with 0600/0700 where private; append-only hash-chained audit stores closed codes/ids/counts, no peer/draft/template/secret/slot content/paths; same-UID host attacker out of boundary | `crates/peergent-store/src/lib.rs`, all daemon paths | `store_contract`, `m4_phase*_store`, `transparency_flow`, `identity_lifecycle_flow` |

---

## 2. Mapping to OWASP LLM01:2026 Prompt Injection controls

Reference: https://genai.owasp.org/llm2026/llm012026-prompt-injection (controls #1–#11).
Status terms: **Implemented** (code + tests), **Partly** (control exists with documented
residual), **Not shipped** (explicitly out of current scope), **Open** (external gate).

| # | OWASP control | Peergent status | Implementation / evidence | Residual / gap |
|---|---|---|---|---|
| 1 | Constrain model role/capabilities in system prompt; pair with privilege controls | **Implemented** | Broker/reviewer/ACP model prompts constrain roles; policy layer is authoritative regardless of prompt. Free text always held; one typed broker tool; ACP deny-all; MCP six tools | Model can ignore prompt limits; mitigated by deterministic policy/approval, not prompt trust |
| 2 | Strict output schema + trusted validation before downstream acts | **Implemented** | Strict serde/JSON key/type validation for broker/reviewer actions, templates, connector worker protocol v1, MCP arguments; deterministic policy decides; no second LLM call for validation | Schema-valid output can still be semantically malicious; policy/approval gate |
| 3 | Filter at every modality boundary | **Partly / Not shipped** | Text-only 8,000-char cap; deterministic EN/ID flags (union, tighten-only); hidden-content flags; attachment metadata screened (no parsing); rendering escapes invisible chars; model-bound peer rendering sanitized | No images/audio/PDF/OCR/attachment content ingestion yet; M5 must add modality-specific handling before exposing them |
| 4 | Credentials/state in app code, least privilege, deterministic policy engine re-validating at execution | **Implemented** | Vault/worker holds secrets; daemon never sees them; connector policy re-check per query and post-execute; atomic store consume/reserve/queue/drain; exact-hash approvals; fail-closed if `Completed` transition unconfirmed; per-relationship/global caps | Same-UID attacker; check-then-network linearization; single typed read action still small surface |
| 5 | Strip tag-block/variation-selector/zero-width chars at ingest/render boundaries | **Implemented (render/model) / stored raw for evidence** | `peergent_core::sanitize_untrusted_prompt_text` used by broker `render_parts_for_prompt` and reviewer request; strips bidi/zero-width/format/VS/tag chars, normalizes controls; CLI/web display escape controls/bidi/zero-width/tag/VS and Default_Ignorable/filler chars (including pair SAS prompt + invite `rel_id` validation after internal red-team fixes); inbound `HiddenContent` flags | Raw transcript remains unmodified for human evidence (escaped at display); for ACP, sanitization is enforced at the daemon caller (`render_parts_for_prompt`), not inside public `peergent_acp::build_prompt`/`AcpRuntime::run`; M5 renderers must reuse safe helpers |
| 6 | Structurally separate, provenance-labeled external content channel | **Implemented (defense-in-depth)** | Prompts label peer content untrusted + flag codes; ACP and broker use per-run random nonce BEGIN/END markers; peer text sanitized before model prompts | Static labeling/markers are not a security boundary (adaptive spoofing/mimicry possible); deterministic policy remains authoritative |
| 7 | Explicit human confirmation for privileged/irreversible/externally visible actions with exact rendered action | **Implemented** | Local TTY send; web/CLI approval shows exact draft/hash/trigger; `expectedDraftHash`; one local gesture; claim-id fencing; approval cannot be reused; ACP/MCP cannot approve; template provenance shown | Approval fatigue/social engineering; PTY automation; same-UID keylogger/session theft |
| 8 | Budget capabilities with Rule of Two as a floor | **Implemented (distributed enforcement)** | Daemon/store enforce deterministic equivalent checks (template/connector policy, durable sticky taint latch, persisted flags + turn-correlated read/template fences, `approval_clears_taint` link/timestamp tie); pure `evaluate_rule_of_two`/hostile-taint helpers are reference/contract-tested in `taint_contract` and not called by the daemon (PROTOCOL §20) | Coarse relationship/turn taint, not per-value IFC/CaMeL; template steering on eligible unflagged templates |
| 9 | Treat agent memory writes as privileged | **Implemented (no agent memory writes)** | No agent-writable persistent memory; rules/templates/jobs/approvals/user messages are human-only local gestures; inbound flags/latches cleared only by human `flags clear`/local compose/tied flagged approval | Future Spaces/attachments/memory features must preserve human-only writes; no runtime anomaly monitor |
| 10 | Pin/sign/verify MCP servers and third-party tool packages; audit tool descriptions; monitor composition | **Partly** | Own local MCP server (six fixed tools, restricted `AgentHandle`), static adapter bundles with tests, connector worker strict protocol, cargo-deny CI, prompt/description reviewed; no remote/third-party tool registry support | No third-party MCP/tool marketplace yet; if added, need pin/sign/description hash reviews and composition limits |
| 11 | Test against adaptive attackers with deployed defense disclosed; reject static-only ASR claims | **Partly / Open** | Synthetic red-team baseline + exit evidence, transparency canary, fuzz/seeded/chaos, internal adversarial review/delta, internal binary red-team round 1 (see §5/red-team exit §5.2), offline deterministic eval/adaptive harness (`crates/peergent-eval`: 28 inbound/43 policy cases, 0 false-allows, 8 mutations + 128 seeded two-step rounds; evidence doc), CI Linux sandbox/AppArmor/systemd + supply-chain job, workspace tests debug/release | **External independent audit/adaptive campaign not performed**; eval harness is synthetic deterministic (no real model/real-world ASR claim); internal evidence only; no bug bounty live (draft prep only) |

---

## 3. Mapping to OWASP AI Agent Security Cheat Sheet (2026)

Reference:
https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html

| Area | Peergent implementation | Status / residual |
|---|---|---|
| Tool scoping & least privilege | Broker exposes one typed read (`calendar.freebusy.read`): in `vault_worker` mode gated by human-created grant; legacy `off` stub path is capability/taint/turn/span-gated without a grant (synthetic slots); ACP deny-all; MCP six read/draft tools; connector account/grant mutation is TTY CLI only (web grant management deferred); credentials never in prompts/context | Implemented; M5 should keep per-tool manifests/capabilities when adding tools |
| Tool authorization middleware outside model | Daemon `authorized::AuthorizedSend`, store policy checks, connector grant consume/execute policy; MCP `AgentHandle`; ACP egress proxy/relay | Implemented; check-then-network residual documented |
| Approval bound to exact action + atomic single-use | Approval record bound to stored draft hash, relationship, generation, claim id; claim consumed atomically; web `expectedDraftHash`; connector/template one-use fences | Implemented; local human/TTY/PTY limitations |
| Coding-agent pre-execution hooks | Peergent's own ACP harness is sandboxed/deny-all; adapters only install wrappers/MCP/hooks and read-only `peergent hook`; no Peergent-controlled pre-tool hook in arbitrary host agents | Partly/out of product scope: host agent's own tools are outside Peergent; docs should not claim control over them |
| Input validation & prompt-injection defense | Deterministic flags + taint; no classifier (decision); untrusted labels + nonce delimiters; hidden-char flags/sanitization; MCP/broker/ACP drafts held | Partly: heuristic flags EN/ID only; no ML; flags remain tightening tripwires |
| Memory & context security | No agent memory/RAG store; inbound flags/latches human-reset; run/relationship/turn pinning; context minimization (ACP sees task+latest peer message; reviewer sees draft/peer/flags) | Implemented for current scope; M5 must revisit for attachments/Spaces/memory |
| Human-in-the-loop controls | Exact-hash approval, full untrusted draft display, deny/drop, web/CLI/TTY gates, untrusted caps/coalescing/idempotency, approval provenance | Implemented; fatigue/social engineering residual |
| Output validation & guardrails | Strict JSON/action parse; policy re-check; post-execute connector re-check/discard; audit closed codes; web escapes untrusted text; no auto-loading remote content in held drafts | Implemented; content semantics not DLP |
| Monitoring & observability | Hash-chained append-only audit, closed event codes, web Activity/verify, doctor diagnostics, transparency canary; SSE live updates | Implemented; no SIEM/external alerting/anomaly detection |
| Multi-agent security | 1:1 only, no sub-agent delegation or group orchestration; dual LLM-like separation between model and policy/worker; connector worker separate process | Not applicable yet; M6 group orchestration must design authz/delegation explicitly |
| Data protection & privacy | No model/daemon access to connector secrets; vault ciphertext + separate passphrase; audit no content; local SQLite plaintext residual; display escaping | Implemented within local-first threat model; same-UID/OS compromise residual |
| Secure testing & release gates | CI: fmt, clippy `-D warnings`, Linux sandbox setup, workspace tests, web e2e, `cargo deny`; synthetic red-team/chaos/fuzz evidence; offline deterministic eval/adaptive harness (`peergent-eval`); internal adversarial reviews/delta + internal binary red-team; 6 pre-existing `#[ignore]` tests and documented root-conditioned permission-test self-skips; no tests newly skipped or removed; no assertion weakened; one test-only timing bound raised 120s→300s in `81a3190` (assertions unchanged; red-team exit §4) | Implemented; external audit/adaptive red-team open; Windows unsupported target (not a gate item) |
| Third-party agent skills/tools | Not supported as third-party marketplace; adapter/plugin static bundles checked by smoke/tests; no remote skill loader | Out of scope; if added, require content-hash pinning, review, sandboxing |

---

## 4. Comparison with research patterns (honest positioning)

| Pattern / research | Peergent position | Pros/cons and why |
|---|---|---|
| Meta Agents Rule of Two (A/B/C; max 2, all 3 human) | Implemented via distributed deterministic checks (template/connector policy, sticky taint latch, turn fences) + human approval; pure truth-table/`HostileTaint` helpers are reference/contract tests, not daemon call path; documented in PROTOCOL §20 / THREAT_MODEL Phase 4 | Pros: deterministic, low UX friction, catches read→auto-send; cons: coarse labels, still relies on human approval; no full autonomy for A+B+C |
| Dual-LLM / privilege separation | Model/harness has no send/approval/credential authority; broker has one read tool (grant-gated in `vault_worker` mode; legacy `off` stub is capability-gated synthetic slots); connector worker separate; ACP sandboxed; ACP sees only task/latest peer message/flags | Pros: simple, strong blast-radius reduction; cons: not full custom interpreter; model still sees peer text (broker/ACP prompt) but policy contains consequences |
| Six design patterns (action-selector, plan-then-execute, map-reduce, dual-LLM, code-then-execute, context-minimization) | Closest to **action-selector** (fixed templates choices, one typed tool, fixed human actions) + **dual-LLM-like** split + **context-minimization** (ACP only task+latest peer; reviewer limited inputs) | Pros: matches application-specific product; cons: no general code/plan execution; template selection steering residual |
| CaMeL / FIDES / token-level IFC | **Not implemented** (deliberate; coarse taint only) | Pros of full IFC: provable flow guarantees in threat model; cons: agent rewrite, token/utility cost, complexity; tool surface too small now; revisit if M5/M6 adds broad tools/attachments/multi-agent |
| Deterministic reference monitors (Progent/ToolFence/APEX/MCP-Secure style) | Peergent already enforces policy at tool/store boundaries (grant + taint/turn + approval + caps); no user-authored policy DSL/general tool proxy | Pros: small attack surface; cons: if tool surface grows, add scoped policy/manifest per tool rather than classifiers |
| Spotlighting / provenance labeling | Untrusted labels + per-run random nonce delimiters + sanitized peer rendering; policy does not trust model compliance | Pros: cheap defense-in-depth; cons: model-level labeling not a guarantee (OWASP #6; adaptive attackers) |
| Classifier / guardrail model (Prompt Guard, LLM Guard, NeMo rails, etc.) | **Not shipped** — explicit decision in research memo | Pros: might catch unseen phrasing; cons: false-positive UX friction, indirect/multilingual gaps, weights/sidecar/ops/licensing; revisit only with eval and opt-in |

---

## 5. Evidence index and reproducibility

All commands run from the repository root unless noted. Commands below are the
reproducible gate set. Prior Phase 4 baseline: 832 passed / 0 failed / 6 ignored across
117 test binaries (debug and release). Prior exit-closure phase gates (base `4932dbb`,
before the eval crate and bug-bounty docs): formatting clean; clippy local + `+1.101.0`
all-targets `-D warnings` exit 0; debug+release workspace 841 passed / 0 failed / 6
ignored across 118 binaries / 0 warnings; web 97/97 + e2e 1/1; assets/adapter/deny/tree
green; `check_links` 62 files OK. **Current post-red-team final gates (2026-12-31,
worktree on `81a3190` + round-1/addendum/sandbox fixes): formatting clean; clippy local +
`+1.101.0` all-targets `-D warnings` exit 0; debug+release workspace 867 passed / 0
failed / 6 ignored across 123 binaries / 0 warnings; web frozen install/typecheck/vitest
20 files/98 passed/build/Playwright e2e 1/1; assets fallback 1/1 (isolated target) +
`PEERGENT_REQUIRE_REAL=1` real 1/1; adapter smoke OK (5 adapters, Bun 8 pass);
`check_links` 66 files OK; `cargo deny check` ok; normal `test-support` count 0; rusqlite
0.44.0/libsqlite3-sys 0.41.0; no added `unsafe`; `git diff --check` clean; eval harness
43/43 policy cases with 0 false-allows/mismatches.** Prior post-eval-harness gates on
`f9f974a`/`81a3190` were 852/123 binaries, web 97 tests, check_links 65 (historical).
Records: red-team exit §5.2–§5.4 and the active ledger. Windows native
support: repository docs declare Windows unsupported; a local `cargo check --workspace
--target x86_64-pc-windows-gnu` after installing `mingw-w64` fails in the Unix-only
connector worker/client (`std::os::unix`) as expected — accepted residual, not a gate
item. Reproduce with:

```bash
# Formatting / lints
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
CARGO_TARGET_DIR=target/rust-1.101 cargo +1.101.0 clippy --workspace --all-targets -- -D warnings

# Workspace tests (debug and release)
cargo test --workspace --no-fail-fast
cargo test --release --workspace --no-fail-fast

# Security-relevant suites
cargo test -p peergent-core --test taint_contract --test prompt_sanitize --test submission_policy
cargo test -p peergent-store --test m4_phase4_store --test m4_phase4_chaos --test sqlite_version
cargo test -p peergent --test taint_flow --test connector_flow --test transparency_flow --test inbound_defense_flow --test postbox_flow
cargo test -p peergent-llm --test llm_contract --test prompt_anchor
cargo test -p peergent-crypto --test sealed_contract
cargo test -p peergent-connector --test connector_contract --test connector_malformed --test connector_chaos
cargo test -p peergent-postbox --test protocol_seal
cargo test -p peergent-mcp --test mcp_contract
cargo test -p peergent-acp-mock --test acp_daemon --test acp_runtime
cargo test -p peergent-cli --test connectors --test cli
cargo test -p peergent-adapters --test hook
cargo test -p peergent-web --test assets_real --test security --test read_api --test authority --test templates
cargo test -p peergent-eval
cargo run -p peergent-eval -- --format json --seed 20261230   # invariant gate: false_allows=0/mismatches=0
cargo run -p peergent-eval -- --format markdown --seed 20261230

# Fuzz (local nightly; 60 s each; see chaos evidence for stats)
cargo +nightly fuzz build
for t in sealed_envelope connector_frame calendar_response endpoint_url; do
  cargo +nightly fuzz run "$t" -- -max_total_time=60 -print_final_stats=1
done

# Supply chain / dependency / docs / adapters / web
cargo deny check
cargo tree --workspace --edges normal | grep -c test-support   # expect 0
cargo tree -i rusqlite                                         # 0.44.0 / libsqlite3-sys 0.41.0
bash scripts/adapter-smoke.sh
python3 scripts/check_links.py
cd web && bun install --frozen-lockfile && bun run typecheck && bun run test && bun run build && bun run e2e
```

Evidence artifacts:

- Red-team exit: `docs/security/2026-12-30-redteam-m4-exit.md` (H1–H14, fuzz/chaos links,
  internal adversarial review + delta verdicts).
- Chaos/fuzz/supply-chain: `docs/security/2026-12-30-m4-chaos-evidence.md` (4 new libFuzzer
  targets 60 s each 0 crashes, seeded malformed loops, vault/SQLite chaos, non-claims).
- Transparency: `docs/TRANSPARENCY.md` + `crates/peergent/tests/transparency_flow.rs`.
- Research/decision: `docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md`.
- Offline eval/adaptive harness: `crates/peergent-eval` (library+CLI, embedded original
  synthetic corpora, seeded deterministic mutations) and
  `docs/security/2026-12-30-m4-adaptive-eval-evidence.md`; 43/43 policy cases matched,
  0 false-allows, 12/14 inbound attacks flagged, 3/14 benign tripwire hits, 102/128
  two-step adaptive rounds flagged (see evidence doc for interpretation/limits).
- Bug-bounty prep (draft, not live): `docs/security/2026-12-30-m4-bug-bounty-prep.md`.
- Internal adversarial binary red-team round 1: `docs/security/2026-12-30-redteam-m4-exit.md` §5.2
  (3 independent subagents + 2 independent verifiers on `81a3190`; 2 Low findings
  independently reproduced and fixed: pair SAS display-name escaping (+ follow-on invite
  `rel_id` validation/device-prompt sanitization) and connector grant `usable`/active
  count capability; plus LLM base-URL parser-differential/redirect hardening from
  checker; no authority bypass in exercised macOS binary surfaces; untested
  Linux-ACP/live-HTTPS/etc. surfaces documented; internal evidence only, not external
  audit). Addendum round §5.3 records a second four-track binary red-team addendum
  (RT-01..RT-09 dispositions: hidden-character scanner/sanitizer/template/CLI+web
  display unification, pairing error echo, worker nonblocking, SSE logout revocation,
  stale run-dir sweep fixed; same-UID catalog/audit-chain claims qualified as accepted
  residuals). Separate Linux ACP sandbox verification:
  `docs/security/2026-12-31-m4-acp-sandbox-verification.md` (Ubuntu 24.04/bubblewrap/
  AppArmor/systemd user scope, commit `81a3190`; no new escape/egress/privilege/secret/
  containment bypass; coverage gaps listed).
- Prior gate results (Phase 4): debug/release 832 passed / 0 failed / 6 ignored across
  117 test binaries each; web 97 tests + e2e 1/1; assets fallback/real; adapter smoke;
  check_links 59; cargo deny ok; CI run `52816408152` green (test, supply-chain,
  web-e2e). Prior exit-closure phase (base `4932dbb`) gate counts were 841/118 binaries
  and 62 Markdown files; current post-eval-harness counts live in red-team exit §5.1
  and the active ledger.

---

## 6. Residual risk register & accepted decisions

| Risk / gap | Status / decision | Compensating control / next owner |
|---|---|---|
| ML/classifier for inbound prompt injection not shipped | **Accepted decision (2026-12-30): deferred / out of current M4 scope** after non-classifier research memo | Deterministic flags + taint + Rule of Two + human approval; revisit only per memo §5 criteria (eval-first, opt-in audit/warn, low hard-benign FPR) |
| External security audit + bug bounty not performed/live | **Open M4 exit gate item** | Audit-readiness binder (this doc) + red-team/chaos/eval evidence; draft bug-bounty policy/scope/safe-harbor checklist in `docs/security/2026-12-30-m4-bug-bounty-prep.md`; owner must commission independent audit, approve/launch program, and close findings before M4 gate/tag |
| Phase 1b macOS microVM ACP backend | **Parked / fail-closed** | macOS ACP returns `opencode_loopback_incompatible`; Linux strict sandbox accepted for now; revisit with Apple Containerization entry criteria |
| Windows native support | **Out of scope / unsupported target (accepted residual, not a gate item)** | Repository docs state Windows is unsupported/not a supported build/test target; a local cross-check attempted after installing `mingw-w64` fails in the Unix-only connector worker/client (`std::os::unix`) as expected. CI is Linux + local macOS; any Windows support would need a separate scoped design/plan |
| Same-UID attacker / keylogger / session theft | **Out of boundary (documented)** | 0600/0700, vault/worker separation, exact TTY/hash approval, hash-chained audit; not an OS/kernel boundary |
| Coarse taint, no per-value IFC/CaMeL | **Accepted limitation** | Relationship latch + turn pinning + hostile taint + Rule of Two; revisit if M5 tool/attachment surface expands |
| Deterministic flags EN/ID best-effort; multilingual/adaptive evasion | **Accepted limitation** | Flags are tightening tripwires, not sole authority; architectural controls bound consequences; classifier deferred |
| Template selection steering on eligible unflagged templates | **Documented residual** | Human-authored fixed text, caps/TTL, automatic-chain stop, audit; model reasoning never trusted |
| Prompt-boundary sanitization/nonces are defense-in-depth | **Documented trade-off** | `sanitize_untrusted_prompt_text` strips ZWJ/ZWNJ, variation selectors, bidi/format/tag chars and normalizes controls in model-bound text (visible letters/lines preserved; joined emoji/Persian ZWNJ orthography lose marks in prompts only, never stored transcripts); nonce delimiters prevent static spoofing but adaptive model-level mimicry remains; deterministic policy/approval/sandbox stay authoritative |
| Check-then-network linearization | **Documented residual** | Transactional fences at consume/reserve/queue/drain; one already-authorized message may deliver if taint changes between final check and network write; no atomicity-with-network claim |
| Connector: public DNS/CA/443 only; failed execute consumes a use; wall-clock rollback TTL; per-run ACP limits/tmpfs/no artifact export; hard-crash orphan bounded `RuntimeMaxSec` | **Documented residuals** | SSRF-safe egress, one-use plan/execute, bounded grants/caps, resource limits; M5 real OAuth connectors to address |
| Postbox classical sealing; default iroh n0 relay/discovery; plain-TCP reference relay | **Documented residuals** | v3 hybrid envelope/signature inside Postbox; `--no-iroh`; durable Concierge M6 |
| `fuzz/Cargo.lock` and `web/bun.lock` outside `cargo deny` workspace scope; no SBOM; no external crypto audit/interoperability executable | **Documented scope limits** | Workspace `Cargo.lock` `cargo deny` CI; fuzz/chaos evidence; crypto KATs/OpenSSL cross-check; do not overclaim dependency coverage |
| CLI/web message-view inbound flags are detector-recomputed advisory display while policy uses persisted flags | **Documented residual** | Policy/server decisions and audit are authoritative; update UI helper later if cheap |
| Attachments/images/Spaces/multimodal not shipped | **M5 scope** | Do not expose before modality-boundary sanitization/validation, taint/provenance, and safe rendering (OWASP #3/#5/#6) are designed and tested |
| No SIEM/anomaly detection/DLP/SSO/MDM; 1:1 only; 8,000-char text-only cap | **Scope limits** | Documented in THREAT_MODEL/SECURITY; architectural controls prioritized |
| Internal adversarial review ≠ external audit | **Explicit non-claim** | Red-team exit reports internal review/delta + internal binary red-team results separately from open external audit item |
| Pure Rule-of-Two/`HostileTaint` helpers are reference/contract functions, not daemon call path | **Implemented via distributed equivalents** | Daemon/store enforce persisted flags/latch/turn fences/policy (PROTOCOL §20); do not report helpers as dead code without checking equivalents; internal binary red-team round 1 confirmed no authority bypass in exercised macOS binary surfaces |
| Internal binary red-team coverage gaps | **Untested surfaces documented** | Round 1/addendum tested macOS binary paths only; separate Linux ACP sandbox verification (2026-12-31, Colima Ubuntu 24.04, commit `81a3190`) found no escape/egress/privilege/secret/containment bypass using production `peergent-sandbox` + `peergent-acp` with adversarial fake opencode harness (coverage gaps: hard SIGKILL orphan, fallocate/sparse RLIMIT_FSIZE, AppArmor installer refusal states, real OpenCode v2.7/live provider, concurrent ACP, exhaustive seccomp fuzzing); live-HTTPS connector execute, full Postbox flows, `--public-url` reverse-proxy mode, and full two-device enrollment remain for external audit/CI Linux; see red-team exit §5.2–§5.4 and sandbox verification doc |
| Connector `catalog.json` metadata is cached/display-only and unauthenticated against same-UID writes | **Accepted same-UID residual (docs corrected 2026-12-31)** | Vault/worker remains authoritative for secrets/execution (`account_not_found` on forged accounts); catalog tamper/forged labels/hosts require same-UID write (out of boundary); docs no longer claim catalog is tamper-proof authority |
| Audit hash chain is unkeyed | **Accepted same-UID residual (docs corrected 2026-12-31)** | Detects naive modification/broken linkage; same-UID rewrite/recompute or tail truncation is out of boundary (no keyed MAC/external anchor yet); docs qualified |
| Addendum hardening follow-ups not fixed in this round | **Documented follow-ups** | Unkeyed grant/template hashes, check-then-network, best-effort connector success audit, vault plaintext/file size edges, 0700-file permission check wording, per-relationship grant cap 8 reachability, temp run-dir sweep, bootstrap rate-limit DoS, unknown worker stderr mapped `worker_crashed` not `worker_unavailable`, MCP malformed UTF-8/batch/notification/`jsonrpc` looseness, unbounded MCP stdin `read_line`, other malformed env values echoed raw (Postbox URL/poll fixed), asset 404 cache policy, SQLite file mode, axum header/read timeouts; see red-team exit §5.3 |
| Offline eval/adaptive harness is synthetic, not a real-model/real-world eval | **Documented scope limit** | Fixed synthetic corpora (28 inbound/43 policy), deterministic seeded string mutations, production pure functions; measures tripwire/policy regressions and known evasions; no model/network/adaptive attacker claim; external audit/real-model eval still open |

---

## 7. External audit readiness

**Suggested audit scope (in priority order):**

1. **Policy/authority enforcement**: `peergent-core` submission/template/connector
   policy + daemon/store atomicity (turn pinning, approval links, taint latch,
   queue/drain fences, fail-closed paths) — attempt bypasses with malformed state,
   concurrency, meet-in-the-middle turn changes, approval coalescing/claims.
2. **Prompt-injection containment**: broker/reviewer/ACP prompts, nonce/sanitization
   changes, template selection, tool-call gating, no free-text auto-send; verify
   policy independent of model output.
3. **ACP sandbox/egress/containment** (Linux strict + macOS fail-closed): escape,
   network allowlist/proxy, filesystem/env/credential isolation, kill/restart cleanup,
   resource limits.
4. **Connector vault/worker/SSRF**: crypto envelope/KDF, file permissions, socket
   auth, one-use plan/hash, egress policy/DNS rebinding/redirects, error/audit leakage.
5. **Transports/crypto**: PQNoise/iroh hybrid enforcement, signatures/transcript/SAS,
   Postbox blind relay/classical seal boundary, downgrade/legacy guards.
6. **Operational/local surfaces**: CLI/web auth/CSRF/CSP/loopback/public-url proxy
   metadata, MCP restricted facade/JSON-RPC, adapters/hooks read-only/counts-only,
   supply-chain (`cargo-deny`, CI), schema migration/read-only fail-closed behavior.

**Artifacts to hand an auditor:** this binder, research memo, red-team exit, chaos
evidence, transparency matrix, PROTOCOL, THREAT_MODEL, SECURITY, ADAPTERS, schema v12
migration tests, CI config, `deny.toml`, `Cargo.lock`, source at the target commit.

**Known non-claims for the audit engagement:** no claim of formal verification,
provable IFC/CaMeL, classifier robustness, complete adaptive-attack immunity, external
crypto library audit, same-UID isolation, or Windows support. Suggested remediation
tracking: Critical/High findings closed/documented before any M4 tag/M5 start.

**Bug bounty prep (not live):** draft scope/out-of-scope/severity/safe-harbor/reporting/
launch checklist in [`docs/security/2026-12-30-m4-bug-bounty-prep.md`](2026-12-30-m4-bug-bounty-prep.md);
`SECURITY.md` private reporting channel exists. Maintainers/legal/budget owner must
approve and launch before any payout/public commitment.

---

## 8. M4 exit gate checklist (as of this binder)

| Gate item | State | Notes |
|---|---|---|
| Phase 0 structural authorization/hardening | **Met (evidence)** | See red-team exit / PROTOCOL §17 |
| Phase 1/1.5 Linux ACP sandbox/egress/containment | **Met (Linux) / macOS fail-closed** | Phase 1b parked (accepted) |
| Phase 2 quick replies/templates (schema v10, six MCP tools) | **Met (evidence)** | Superseded schema pins by v12; semantics intact |
| Phase 3 connector vault/worker/grants | **Met (evidence)** | Real OAuth connectors M5 |
| Phase 4 taint-aware Rule of Two + exit hardening | **Met (evidence)** | 832+ tests at Phase 4, fuzz/chaos, supply chain, transparency, reviews |
| M4 exit-closure hardening (non-classifier decision + prompt-boundary hardening + audit binder) | **Implemented; final gates and independent review/delta passed** | Research memo + sanitization/nonce + audit binder; classifier deferred; two reviewers + delta APPROVE (docs review initially requested changes, all fixed/re-verified) |
| Offline deterministic eval/adaptive red-team harness | **Implemented (evidence; synthetic only)** | `crates/peergent-eval` CLI/library + corpora + `docs/security/2026-12-30-m4-adaptive-eval-evidence.md`; policy 43/43, 0 false-allows; real-model/external adaptive campaign still open |
| Bug-bounty preparation | **Draft ready; program not live** | `docs/security/2026-12-30-m4-bug-bounty-prep.md` (scope/severity/safe-harbor/launch checklist); maintainer/legal/budget approval + launch still open |
| External independent security audit + live bug-bounty program | **Open** | Required for M4 exit gate/tag (draft prep only; not live) |
| ML inbound classifier + classifier-specific eval harness | **Explicitly deferred/out of current scope (decision)** | Revisit criteria in research memo §5; does not refer to the offline `peergent-eval` harness |
| Phase 1b macOS microVM ACP | **Parked (accepted residual)** | macOS ACP fail-closed |
| Windows native support | **Unsupported target / out of scope (accepted residual)** | Documented unsupported; attempted mingw cross-check fails in Unix-only connector code; not an M4 gate claim |
| fmt/clippy/tests debug+release/docs synced | **Met at final gates (post-red-team)** | 867 passed/0 failed/6 ignored/123 binaries debug+release; 0 warnings; web 98/98 + e2e 1/1; assets fallback/real; adapter smoke; check_links 66 files; deny/tree green; eval 43/43 0 false-allows (ledger + red-team exit §5.2–§5.4) |

**Conclusion:** the engineering-owned M4 implementation and evidence package — now
including the offline eval/adaptive harness and draft bug-bounty preparation — is ready
for independent external audit; final gates and internal adversarial review/delta
records live in the ledgers and red-team exit. The M4 exit gate remains **unmet** until
the external audit and live bug-bounty program are completed/launched and findings
closed. No tag is created and no M5 feature work is claimed.

### 8.1 Owner actions before any M4 tag / M5 start (none of the external items are done)

1. **Engage an independent external security auditor** with this binder and the red-team
   exit/chaos/eval evidence; triage findings; fix/document Critical/High; publish/attach
   the report (internal/public as appropriate).
2. **Approve and launch the bug-bounty program** using the draft in
   `docs/security/2026-12-30-m4-bug-bounty-prep.md`: choose program shape/budget/legal
   terms, approve safe harbor/privacy/disclosure policy, configure private reporting and
   triage owner/backup, then announce.
3. **Close out the accepted decisions explicitly:** classifier deferred/out of current
   M4 scope (per research memo); Phase 1b macOS ACP parked (macOS ACP fail-closed);
   Windows unsupported target; no real-model/real-world eval claims.
4. **Final gate re-run/sign-off** on the exact tag candidate: fmt/clippy, debug+release
   workspace tests, web/e2e/assets, adapter smoke, link check, cargo deny, eval harness
   invariant gate, fuzz/chaos evidence, audited dependency status, clean tree, no tag
   until all above are recorded.
