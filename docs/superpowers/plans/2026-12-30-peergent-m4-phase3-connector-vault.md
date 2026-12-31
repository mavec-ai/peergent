# Peergent M4 Phase 3 — connector vault/privsep worker/typed action implementation plan

**Spec:** `docs/superpowers/specs/2026-12-30-peergent-m4-phase3-connector-vault-design.md`
(rev 1; adversarial design review resolutions folded before coding).
**Predecessor:** Phase 2 commit `c74d496` on `m4-security-hardening` (PR #1 CI run
52671909852 green); no tag; push allowed on existing PR branch only.
**Goal:** implement encrypted connector credential vault, privilege-separated worker +
typed action protocol, schema v11 connector grants/uses, SSRF-safe reference calendar
free/busy adapter, daemon/broker policy integration, CLI/status/doctor/web/MCP fields,
docs, full verification, adversarial code review + delta, commit without tag.

## Task 0 — Research + spec + adversarial design review (in progress)

- 3 research subagents: security/architecture (`ses_d38eee91effelKYCoFkVT2pvEu`),
  integration map (`ses_d38eee91effdSAc083KY33mb9f`), UX/prior art
  (`ses_d38eee91dffeqZ5t1fv1O5kNMB`). Approaches compared in spec §3: chosen B
  (separate encrypted vault + per-user worker over authenticated UDS), bounded SQLite
  grant ledger, reference fixed-endpoint HTTPS calendar_http adapter; Candidate C/OS
  keychain/Google OAuth/CalDAV/write handlers deferred.
- Spec rev 1 written; launch adversarial design reviewers (security + integration/UX);
  fold all Critical/Important into spec rev 2 §13 before code.

## Task 1 — Core domain/policy + crypto sealed envelope

Files: `crates/peergent-core/src/{connector.rs (new),lib.rs}`;
`crates/peergent-crypto/src/{sealed.rs (new),lib.rs}`;
tests `crates/peergent-core/tests/connector_action_contract.rs`,
`crates/peergent-crypto/tests/sealed_contract.rs`.
- Core constants/action/grant types/hashes/validation/preview/policy/deny kinds per spec
  §5; strict serde; `new_grant_id`/`new_account_handle`; policy order.
- Crypto sealed envelope per spec §7: Argon2id params, XChaCha20Poly1305, AAD domain,
  strict header, bounds, zeroize, redacted errors; reuse private `kdf::derive_key`.
- Gate: core/crypto tests + clippy.

## Task 2 — Store schema v11 grants/uses + migration

Files: `crates/peergent-store/src/{lib.rs,connector_store.rs (new)}`;
new `crates/peergent-store/tests/m4_phase3_store.rs`; update `m4_phase2_store.rs`,
`read_only_v8.rs`/`store_contract.rs`/`m4_phase0_store.rs`/`identity_store_v7.rs`/
`rule_ux_store_v8.rs` schema/epoch/reverse-shape expectations; `peergent-adapters/tests/
hook.rs` schema v11.
- `SCHEMA_VERSION=11`, `POLICY_EPOCH=4`, description `quick_replies_and_connectors`;
  fresh + v10→v11 migration chained all versions; tables/indexes/checks per spec §6;
  open_read_only exact v11+epoch4; old binaries reject v11.
- Store APIs create/supersede/prune/caps/get/list/active/revoke/account-revoke/consume/
  finish/active count; atomic concurrent last-use; never refund.
- Gate: store tests + adapters hook + clippy.

## Task 3 — New `peergent-connector` crate: vault, protocol, worker, client, HTTP backend

Files: new `crates/peergent-connector/{Cargo.toml,src/{lib.rs,vault.rs,protocol.rs,
worker.rs,client.rs,backend.rs,http.rs,error.rs,catalog.rs}}`; workspace Cargo.toml.
- Vault/catalog atomic 0700/0600/lock/validation/redacted zeroized; link/list/revoke;
  worker reload on ciphertext hash; no secrets in Debug/errors.
- Protocol strict bounded frames/token constant-time/closed errors; plan/execute
  one-use pending, expiry/hash/replay; worker server Unix socket 0600 in 0700 dir,
  Linux SO_PEERCRED; client lazy spawn/kill-on-drop/stdin passphrase/readiness/error
  closed; `ConnectorActionClient` trait.
- HTTP reference backend: endpoint validation, public-IP pre-resolve/custom resolver,
  TLS/no redirect/no env proxy/timeouts/body cap/content-type/strict JSON/normalize;
  test-only private endpoint constructor for local HTTP tests; SSRF vector unit tests.
- Tests: vault/protocol/worker fake backend/http local server/client spawn (via CLI
  hidden worker in CLI tests or test helper); clippy.

## Task 4 — Daemon/broker integration + grants APIs + audit/errors/status

Files: `crates/peergent/Cargo.toml` (dep connector), `src/{broker.rs,daemon.rs,error.rs,
lib.rs,agent.rs? no new methods}`; new `src/daemon_connector.rs` or extend broker/daemon;
`crates/peergent/tests/connector_flow.rs`.
- `BrokerOptions.connector: Option<Arc<dyn ConnectorActionClient>>` + builder; legacy
  path unchanged. Connector wrapper policy/plan/consume/execute/post-check/audit flow per
  spec §9; errors closed; grant APIs preview/create/list/revoke/account-revoke; status
  helpers `connector_mode`, `connector_grants_active`, `connector_diagnostics`.
- Audit events per spec; no secret/slot/label leaks; daemon error mapping.
- Tests: mock client grant matrix, flagged/inactive/capability/window/exhausted/revoked/
  worker errors/post-execute revoke/audit canary absence/concurrency; legacy tests green.
- Gate: `cargo test -p peergent`, clippy.

## Task 5 — CLI, status/doctor, MCP, web, frontend

Files: `crates/peergent-cli/src/main.rs` + tests; `crates/peergent-mcp/src/lib.rs` +
tests; `crates/peergent-web/src/{dto,views,api? status/doctor}.rs` + tests;
`web/src/{lib/types.ts,pages/SystemPage.tsx,components/AuditSummary.tsx,test/*}`.
- CLI env validation/connector mode builder (data_dir), commands accounts/link/
  revoke-account/grant/grants/revoke-grant + hidden connector-worker; TTY gates/hidden
  prompt/stdin secret; cards/JSON/status/doctor; test env clearing.
- MCP still six tools; status adds connector_mode/grants_active; tests.
- Web status/doctor fields + SystemPage/AuditSummary labels/fixtures/tests/a11y; no new
  routes.
- Gate: MCP/CLI/web Rust tests, frontend typecheck/test/build.

## Task 6 — Docs, adapters, integrations, evidence

- Update README, PROTOCOL §19 (+ §6/§17/§18), THREAT_MODEL Phase 3, SECURITY, ROADMAP,
  ADAPTERS (hook no vault/worker; fix stale schema refs), CHANGELOG, redteam addendum,
  integrations README notes, progress ledger; stage docs before check_links.
- Update adapters/hook tests if schema v11 expectations; no hook vault access.

## Task 7 — Full verification, adversarial code review + delta, commit/push CI

- Gates in spec §11 order: fmt, clippy local+1.101, debug+release workspace, frontend
  frozen/typecheck/test/build, fallback/real assets, e2e, adapter smoke, check_links,
  diff/secret/whitespace, dependency tree no test-support, Windows check (if env allows),
  push PR #1 branch, CI `gh run` green.
- Independent adversarial code reviews (security + integration/UX), fix all Critical/
  Important with tests, delta review pass, ledger evidence, commit without tag, final
  Indonesian report with concrete evidence/residuals.