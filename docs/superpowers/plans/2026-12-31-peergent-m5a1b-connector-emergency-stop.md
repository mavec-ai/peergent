# M5A1b Connector Emergency Stop & Revocation Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans (inline) + test-driven-development. Steps use `- [ ]`.

**Goal:** Add a persisted fail-closed global connector emergency stop (human TTY `connectors disable`/`enable`) enforced by daemon, broker, worker, and CLI, with permanent grant revocation on disable and grant-first `revoke-account` hardening, without changing schema v12/epoch 5, worker protocol v1, frozen error vocabulary/MCP tool count, or existing connector backend behavior.

**Architecture:** New `peergent-connector/src/stop.rs` owns strict `state.v1` JSON (`version, enabled, generation, nonce, changed_at_ms`), atomic write/repair, owner/mode/nofollow checks, lock-health validation, `StopGate` shared gate, and `StopExclusive` transition guard. Worker checks state+lock at startup and every request, stores switch nonce in pending actions, gates pre-backend and post-backend (Ok and Err), and polls while idle. Daemon gates broker checkpoints + grant create/preview/ping; grant create holds shared stop gate across check+insert+post-commit catalog revalidation. CLI adds `disable`/`enable` (aliases), blocks link/grant/check fail-closed, allows list/sync/revoke, and revokes account grants first via atomic store+audit transactions. Web/MCP/AgentHandle add read-only fields. Fresh `link_account` on a new vault auto-inits Enabled under `connectors.lock`+`StopExclusive`; pre-existing vaults without state are blocked until human `enable`.

**Tech Stack:** Rust 2024, existing `serde_json`, `rand`, `sha2`, `zeroize`, std file locks (`std::fs::File::try_lock`/`try_lock_shared`, already used by `vault.rs`), existing atomic/private-file patterns, existing CLI/daemon/worker/web/MCP tests.

**Spec:** `docs/superpowers/specs/2026-12-31-peergent-m5a1b-connector-emergency-stop-design.md`

## Global Constraints

- Base `main` `6581cb8` (M5A1 merged, main CI `52955800754` green); branch `m5a1b-connector-emergency-stop`; version stays `0.1.0-alpha.4`; no tag/merge without owner; external audit/live bounty open.
- Keep `SCHEMA_VERSION=12`, `POLICY_EPOCH=5`, protocol v3 wire, six MCP tools, `PROTOCOL_VERSION=1`, vault/catalog versions, `ConnectorErrorCode`, `ConnectorDenyKind`, `ConnectorGrantRevokeReason`, `calendar_http`/`calendar_caldav` behavior unchanged. No new crates; no `unsafe`.
- `state.v1` JSON ≤512 bytes, strict `version=1`, `enabled` bool, `generation >=1`, `nonce` 64 lowercase hex (32 OsRng bytes, redacted from Debug/logs), `changed_at_ms >=1` (writer uses `now_ms.max(1)`); deny unknown/missing/duplicate fields; `generation = prev.checked_add(1)` else error; raw invalid → `Corrupt`.
- State path `<vault_path.parent()>/state.v1`; lock `<vault_path.parent()>/stop.lock`; independent of `PEERGENT_CONNECTOR_PASSPHRASE_FILE`. Parent dir reader: real owner dir, `mode & 0o022 == 0`; data_dir ancestor if present real owner dir not group/world writable; writer repairs owner 0755 dir to 0700, refuses group/world-writable/symlink/wrong-owner parent. State/lock regular owner-only `mode & 0o077 == 0`, no-follow, bounded; any unsafe/unreadable/invalid → `Corrupt`.
- `ConnectorSwitchState = Enabled{generation,nonce} | Disabled{generation,nonce} | Uninitialized | Corrupt` (`Debug` must redact nonce; no Copy). Reader returns `Corrupt` if state Enabled/Disabled and `stop.lock` missing/unsafe. Effective blocked = Disabled/Corrupt or (Uninitialized && connector configured). Canonical effective: `connector_mode="disabled"` when blocked, else `"vault_worker"` if configured, else `"off"`; `connector_enabled = mode=="vault_worker" && switch Enabled`; grant usable/active counts use effective enabled.
- Link-specific policy (distinct): `link_blocked = Disabled|Corrupt || (Uninitialized && vault path object exists via no-follow symlink_metadata)`; passphrase/env force excluded. Link order: precheck before connectors.lock/decrypt (no files) → `connectors.lock` → no-follow vault recheck → fresh init (`Uninitialized`+vault absent): acquire `StopExclusive`, recheck, hold through vault+catalog+Enabled state write (vault-first then state; state write failure leaves Uninitialized+vault blocked); existing Enabled: decrypt under connectors.lock, acquire shared `StopGate`, recheck enabled/lock, hold across vault/catalog write. Lock order invariant: `connectors.lock → stop.lock`; no `connectors.lock` while holding gate; `stop.lock → SQLite store mutex`; no network/Argon2 under stop lock (fresh path no KDF).
- Gates: `StopGate::try_shared(vault_path) -> ConnectorResult<StopGate>` opens existing lock no-follow safe, `try_lock_shared` nonblocking; any error/busy/unsafe/missing → `ActionUnavailable`. `StopExclusive::lock_for_transition(vault_path) -> ConnectorResult<StopExclusive>` ensures safe owner dir/lock (0755→0700 repair), retries exclusive `try_lock` 25ms/5s deadline; methods `read_state`, `write_state(vault_path, enabled, now_ms)`, `init_enabled_if_uninitialized(...)`. `write_switch_state(vault_path, enabled, now_ms)` convenience locks internally; never call while already holding StopExclusive. Drop unlocks.
- Disable permanently revokes **every row with `revoked_at_ms IS NULL`** (regardless expiry/exhaustion/relationship/capability/integrity), `revoke_reason='human_revoked'`, per-grant `connector_grant_revoked` audit inserted atomically in same immediate SQLite tx. Enable never restores; revokes residual active rows before writing Enabled; if already Enabled no-op (no grant revoke/generation change) but still audits `connector_switch_enabled` with already_enabled true. Both human TTY + card + typed `yes` always. Switch audit failure after state/DB success → nonzero retryable error (rerun emits switch audit with already flags; no rollback); per-grant DB+audit failure rolls back transaction.
- Stop code everywhere frozen `action_unavailable`: worker `ConnectorErrorCode::ActionUnavailable`; broker `ToolDenied("action_unavailable")`; daemon `ConnectorUnavailable("action_unavailable")`; CLI maps exact code to `action_unavailable: connector action is unavailable`; CLI check `error_code:"action_unavailable"`. New audit literals only `connector_switch_disabled`/`connector_switch_enabled` with closed keys; no paths/nonces.
- No remote provider revocation abstraction this slice; document local-first future contract. No schema/protocol/error/MCP tool changes.

## Review Focus

- **Fail-closed state/lock:** missing state+configured blocks; Enabled/Disabled with missing/unsafe lock → Corrupt blocked; explicit Disabled/Corrupt blocks stub; parent 0755 read accepted/write repairs 0700; symlink/FIFO/dir/wrong owner/mode/ancestor refused; no creation on read; nonce hidden from Debug/output; generation/nonce/atomic fsync/temp cleanup/overflow.
- **Race closure:** link fresh init vs disable returns ActionUnavailable/no re-enable; grant create holds shared gate through state check+insert commit and disable exclusive waits/catches; create vs revoke-account closed by post-commit catalog/switch revalidation + revoke-account second audited pass; broker final gate held through rechecks/Completed/audits on Ok+Err; worker pre/post gate on Ok+Err; no lock-order deadlock (stop→store, connectors→stop).
- **Grant safety:** disable revokes all `revoked_at_ms IS NULL` rows incl paused/downgraded/expired/exhausted; enable no restore/residual revoke; enable already-enabled preserves new grants; in-flight stop fails use/no refund/no used audit/no slots; stop dominates taint/grant errors at broker entry.
- **Worker bypass:** blocked startup no socket before passphrase/vault; direct valid-token socket blocked; ping/plan/execute blocked; plan→disable→execute ActionUnavailable no backend; disable→enable old plan rejected/nonce mismatch; idle poll clears vault cache+pending; post-stop Ok/Err drops slots, tombstone replay denied; missing lock zero backend calls.
- **Revocation/audit:** audited store methods atomic per-grant audits inside tx; rollback all on audit fail; exact counts/JSON keys preserved; daemon-unavailable still removes vault + partial copy; grants error still removes vault; second revoke pass; revoke-grant retry copy; worker cache invalidation plan→revoke→execute.
- **Status/UX/compat:** mode disabled + additive connector_enabled/switch_state CLI/doctor/MCP/web/AgentHandle; fresh off/uninitialized/Enabled combos; check no-spawn all non-enabled; grant/link blocked before TTY/daemon; web badge/audit labels/types/tests; no mutation route; six MCP tools; old-binary/upgrade residual precise; docs/canary/nonce leaks.

---

### Task 1a: `stop.rs` state/lock module (pure + filesystem)

**Files:** create `crates/peergent-connector/src/stop.rs`; modify `lib.rs`, `vault.rs` (`ensure_unix_private_dir`/`write_private_atomic` visibility or stop-local helpers), `tests/connector_malformed.rs`.

**Public interfaces (export from lib.rs):**
- `pub const STOP_STATE_FILE_NAME: &str = "state.v1"; pub const STOP_LOCK_FILE_NAME: &str = "stop.lock"; pub const MAX_STOP_STATE_BYTES: usize = 512; pub const STOP_LOCK_DEADLINE: Duration = Duration::from_secs(5); pub const STOP_POLL_INTERVAL: Duration = Duration::from_millis(250);`
- `#[derive(Debug, Clone, PartialEq, Eq)] pub enum ConnectorSwitchState { Enabled { generation: u64, nonce: String }, Disabled { generation: u64, nonce: String }, Uninitialized, Corrupt }` (manual Debug or redacted nonce in Debug; nonce never in status/audit/logs) with `as_str()`, `is_enabled()`, `is_blocked(configured: bool)`, `generation()`, `nonce()`. Also `pub struct ConnectorSwitch { pub state: ConnectorSwitchState }` optional wrapper; prefer direct enum with custom Debug.
- `pub fn switch_state_path(vault_path: &Path) -> PathBuf`, `lock_path_for_vault`, `connector_dir_for_vault`.
- `pub fn parse_switch_state_bytes(bytes: &[u8]) -> Result<(bool, u64, String, u64), ()>` (or private data struct public) for seeded tests; validates strictly.
- `pub fn read_switch_state(vault_path: &Path) -> ConnectorSwitchState` (no create; checks parent/ancestor, state, lock health; any unsafe/unreadable → Corrupt; absent parent+state → Uninitialized).
- `pub fn write_switch_state(vault_path: &Path, enabled: bool, now_ms: u64) -> ConnectorResult<ConnectorSwitchState>` convenience = `StopExclusive::lock_for_transition` + `write_state`; used by tests/initialization only.
- `pub struct StopGate { file: File }`; `StopGate::try_shared(vault_path: &Path) -> ConnectorResult<StopGate>`.
- `pub struct StopExclusive { file: File }`; `StopExclusive::lock_for_transition(vault_path: &Path) -> ConnectorResult<StopExclusive>`; methods `read_state(&self, vault_path) -> ConnectorSwitchState`, `write_state(&self, vault_path, enabled, now_ms) -> ConnectorResult<ConnectorSwitchState>` (unconditionally writes requested state with new generation/nonce; caller owns state policy), `init_enabled_if_uninitialized(&self, vault_path, now_ms) -> ConnectorResult<ConnectorSwitchState>` (Uninitialized → write Enabled generation 1; Enabled → return existing unchanged; Disabled/Corrupt → ActionUnavailable). Methods assume lock held (no self-locking).
- `pub fn connector_path_present(path: &Path) -> bool` (symlink_metadata != NotFound); `pub fn connector_presence_configured(vault_path, passphrase_file, force) -> bool`; `pub fn link_blocked(vault_path, state) -> bool` (no-follow vault presence helper `vault_path_object_exists -> Result<bool,()>`; any non-NotFound error blocks/Corrupt).

**Steps:**
- [ ] **Step 1 failing tests** in `stop.rs` unit (tempfile dev-dep already) + seeded malformed in `connector_malformed.rs`:
  - parse valid enabled/disabled; reject bad JSON/version/unknown/missing/duplicate/oversize/non-UTF8/nonce uppercase/short/long/generation 0/changed_at 0; seeded 512 random bytes parse no panic.
  - read: missing connectors dir/state → Uninitialized; parent 0755 accepted; parent 0777/symlink/wrong-owner/wrong-mode/ancestor unsafe → Corrupt; state symlink/FIFO/dir/mode 0640/0644/wrong owner/oversize/invalid → Corrupt; Enabled/Disabled with missing/symlink/FIFO/dir/mode/missing lock → Corrupt; valid enabled+0600 lock → Enabled.
  - write: creates 0700 dir from absent/repairs 0755→0700, lock/state 0600, generation increments/new nonce/now0→1; overflow error; temp cleanup/no leftover; old state intact on injected failure (e.g. parent read-only or destination dir refusal); replaces corrupt regular/symlink state; refuses directory/unsafe parent; corrupt state read via write; disabled→enabled/ enabled→disabled.
  - gate: StopGate succeeds when lock free; exclusive held → shared WouldBlock→ActionUnavailable; shared held → exclusive waits then timeout error (use shorter test deadline? make deadline configurable test-only or spawn thread release before 5s; test timeout 5s acceptable once or expose cfg(test) deadline); nonce absent from Debug/errors.
- [ ] **Step 2 run RED:** `cargo test -p peergent-connector --lib stop::` + clippy later.
- [ ] **Step 3 implement** stop.rs; make vault helpers `pub(crate)` only if reused (ensure dir rules carefully: reader 0755 vs writer repair; do not alter vault `ensure_unix_private_dir` stricter behavior for vault writes); manual Debug redacts nonce; `std::fs::File::try_lock*` (Unix cfg; non-Unix Corrupt/error); lock open no-create for gate, create/repair for exclusive; parent/ancestor checks; atomic temp+fsync+rename+dir fsync; cleanup; checked generation.
- [ ] **Step 4 GREEN:** `cargo test -p peergent-connector --lib stop::`, `--test connector_malformed`; `cargo fmt --all`; clippy connector `--all-targets -- -D warnings`.
- [ ] **Step 5 Commit** (`feat(connector): add fail-closed connector switch state and gates`).

### Task 1b: Vault/link integration + contract tests

**Files:** `vault.rs` (`link_account`), `connector_contract.rs`, `connector_chaos.rs` (if affected), `vault.rs` unit tests.

- [ ] **Step 1 failing tests:**
  - `link_account` fresh new vault with passphrase present (and env force outside) auto-inits Enabled gen1; metadata/serialize unchanged; state/lock 0600; mixed re-link while Enabled works/keeps generation/nonce; fresh link with vault symlink/dangling symlink blocked; pre-existing vault + missing state link → ActionUnavailable without passphrase decrypt (wrong passphrase still ActionUnavailable); Disabled/Corrupt state link → ActionUnavailable no files; state write failure (simulated read-only/invalid state? unit helper) leaves Uninitialized+vault; disabled state after link read via `read_switch_state`; fresh link with `PEERGENT_CONNECTOR_PASSPHRASE_FILE` irrelevant at library level.
  - Existing link/list/sync/revoke mixed tests remain green via auto-init.
- [ ] **Step 2 RED:** `cargo test -p peergent-connector --lib stop:: --test connector_contract --test connector_chaos`.
- [ ] **Step 3 implement** link_account order per Global Constraints: precheck read_switch_state/disabled/corrupt/uninitialized+existing vault via no-follow symlink_metadata before lock/decrypt; acquire connectors.lock; recheck; fresh: StopExclusive, re-read; if Enabled proceed without writing; if Uninitialized+vault absent proceed with fresh flag; if blocked error; push/seal/write vault/catalog; if fresh write Enabled state under same StopExclusive; existing Enabled: decrypt under lock (no stop lock), acquire shared StopGate, re-read state Enabled/lock healthy, hold across vault/catalog write; if state changed blocked error. State write failure after vault/catalog returns error (Uninitialized+vault blocked). Release guards/drop. Update docs/comments.
- [ ] **Step 4 GREEN:** `cargo test -p peergent-connector --lib vault:: --test connector_contract --test connector_chaos --test connector_malformed`; clippy connector.
- [ ] **Step 5 Commit** (`feat(connector): initialize switch state on fresh link and enforce link policy`).

### Task 2: Worker enforcement

**Files:** `worker.rs`, `connector_contract.rs`.

- [ ] **Step 1 failing tests:** worker unit tempdir-enabled state fixture + contract tests:
  - startup Disabled/Corrupt/Uninitialized/lock-unsafe → ActionUnavailable no socket/run dir cleanup; token file removed? token read before state (startup order).
  - normal plan/execute works; ping/plan/execute blocked after stop state written (Enabled→Disabled) returns ActionUnavailable; startup seeded enabled.
  - plan→write Disabled→execute ActionUnavailable zero backend call; plan→Disabled→Enabled (new nonce)→execute ActionUnavailable/ActionNotFound (pending cleared/nonce mismatch) zero backend; plan→revoke_account→execute AccountNotFound zero backend/ping count drops; slow backend returns Ok after state disabled → ActionUnavailable slots dropped + tombstone replay ReplayDenied after re-enable; slow backend returns Err after disabled → ActionUnavailable (not provider error); missing/symlink lock while Enabled → zero backend calls ActionUnavailable; idle poll clear vault cache+pending without exit; direct socket valid token blocked.
  - existing expired_pending_action test updated with tempdir state+nonce; wrong_token test unchanged token-first.
- [ ] **Step 2 RED:** `cargo test -p peergent-connector --lib worker:: --test connector_contract`.
- [ ] **Step 3 implement** worker: startup state+shared gate Enabled before passphrase/vault; `ensure_enabled` acquires nonblocking shared StopGate, reads state, drops; clears vault cache+pending (retain expired/tombstones) on blocked; PendingAction add `nonce`; Plan entry + post-plan check; Execute top, pre-backend under shared gate state+nonce, backend result captured, post-backend under shared gate state+nonce on Ok/Err; clear cache/pending/drop slots; tombstone preserved; accept loop 250ms clear_if_stopped; no protocol/config change. Keep `run_worker_with_backend*` signatures.
- [ ] **Step 4 GREEN:** `cargo test -p peergent-connector --lib worker:: --test connector_contract`; clippy connector.
- [ ] **Step 5 Commit** (`feat(connector): enforce emergency stop and nonce in worker`).

### Task 3a: Store audited grant revocation

**Files:** `crates/peergent-store/src/connector_store.rs`, `crates/peergent-store/tests/m4_phase3_store.rs`.

- [ ] **Step 1 failing tests:** audit failure rolls back all updates (use invalid? append_audit_conn fails if JSON invalid only from internal detail; inject corrupt audit chain/DB trigger? Store tests can create trigger failing insert on audit_log or corrupt last hash? Simpler add test that detail/audit atomic via trigger `BEFORE INSERT ON audit_log ... RAISE(ABORT)` then assert grants still active; and success creates exact audit rows matching revoked rows). Row predicate includes paused/downgraded/expired/exhausted/integrity-failing (all revoked_at_ms NULL). Account audited method reason account_revoked; all audited method reason human_revoked; single-grant audited newly_revoked true/false/no audit for already revoked; deterministic order; existing old method test preserved.
- [ ] **Step 2 RED:** `cargo test -p peergent-store --test m4_phase3_store`.
- [ ] **Step 3 implement** methods:
  - `revoke_all_connector_grants_audited(&mut self, actor:&str, now:u64, audit_now:u64) -> Result<Vec<ConnectorActionGrant>, StoreError>`
  - `revoke_connector_grants_for_account_audited(&mut self, actor:&str, account_handle:&str, now:u64, audit_now:u64) -> Result<Vec<ConnectorActionGrant>, StoreError>`
  - `revoke_connector_grant_audited(&mut self, actor:&str, grant_id:&str, now:u64, audit_now:u64) -> Result<Option<(ConnectorActionGrant,bool)>, StoreError>`
  All immediate tx using existing `append_audit_conn(&tx, actor, "connector_grant_revoked", &json, audit_now)` inside tx; update rows with exact `revoked_at_ms IS NULL`; build detail existing keys; commit after audits; rollback on any error. Keep `revoke_connector_grants_for_account` delegating non-audited for existing tests. No schema change.
- [ ] **Step 4 GREEN:** `cargo test -p peergent-store --test m4_phase3_store` + store lib tests; clippy store.
- [ ] **Step 5 Commit** (`feat(store): make connector grant revocation audit atomic`).

### Task 3b: Daemon policy/status/grant views/ping

**Files:** `crates/peergent/src/daemon_connector.rs`, `agent.rs`, tests `connector_flow.rs`, `transparency_flow.rs`.

- [ ] **Step 1 failing tests:** mode transitions fresh off→link enabled vault_worker→disable disabled→enable vault_worker; disabled+no vault mode disabled; uninitialized+passphrase-only mode disabled/blocked; enabled+no config mode off enabled false; diagnostics fields/switch_state/grants_active 0; AgentConnectorStatus enabled/switch_state; list grants usable false/count 0 while blocked; preview/create/fresh_catalog_account blocked first action_unavailable; revoke grant/account allowed blocked; ping blocked no spawn; create vs disable shared gate barrier using test hook? Can hold StopExclusive in test while calling daemon create on thread? daemon create tries shared gate nonblocking -> ActionUnavailable; and shared gate held by create through insert tested via store? Add daemon test with a test-only gate hold or reverse; plan implement create acquires StopGate, can test holding StopExclusive blocks create; test commit-before-disable revoke via calling create with slow? At least unit test gate busy. Post-commit catalog revalidation: simulate account removal between catalog check/insert? Unit test calling create with catalog removed after? Hard; design code helper.
- [ ] **Step 2 RED:** `cargo test -p peergent --test connector_flow --test transparency_flow`.
- [ ] **Step 3 implement:**
  - `connector_configured()` uses shared presence helper; `connector_switch_state()`; `connector_blocked()`; `connector_mode()` disabled/vault_worker/off; `connector_enabled()`; diagnostics fields; grant view enabled param; usable; active count.
  - blocked gate first in `fresh_catalog_account`, `preview_connector_grant`, `create_connector_grant`; grant create acquires `StopGate::try_shared`, reads state Enabled under gate, validates/inserts while holding gate, post-commit revalidates fresh catalog/account + switch; if invalid revoke newly created grant via audited single-grant store method and return ConnectorUnavailable action_unavailable (if already revoked newly=false okay). Preview also gate? blocked check first; no need hold gate for dry-run except consistent state read; fine.
  - `connector_worker_ping` if !connector_enabled/blocked -> ActionUnavailable no spawn. Audit helpers switch events. `revoke_all_connector_grants` audited; `revoke_connector_grants_for_account` audited detailed; `revoke_connector_grant` audited store; return counts; errors.
- [ ] **Step 4 GREEN:** `cargo test -p peergent --test connector_flow --test transparency_flow`; clippy `peergent-store`? touched daemon only + connector lib reexports? clippy peergent.
- [ ] **Step 5 Commit** (`feat(daemon): expose truthful connector switch state and audited revocation`).

### Task 3c: Broker stop gating and revocation hardening daemon behaviors

**Files:** `crates/peergent/src/broker.rs`, `daemon_connector.rs`, tests `connector_flow.rs`, `taint_flow.rs`, `transparency_flow.rs`.

- [ ] **Step 1 failing tests:** broker configured+disabled/corrupt/uninitialized blocks action_unavailable before mock plan/execute/store, audits broker_tool_denied+connector_action_denied, no stub; explicit disabled no-vault blocks PanicFreeBusy stub; fresh off stub still works; env force-uninitialized blocks; stop dominates taint/grant errors at entry; mock client writing Disabled state inside plan → pre-consume no consume/use; inside execute Ok→post-gate use failed/no used audit/action_unavailable; inside execute Err→action_unavailable; create-vs disable residual grant not usable; slow worker? broker tests mock. Unit test checkpoint helper for after-consume/before-execute if needed via internal cfg(test) hook. Lock busy test: hold StopExclusive in test, broker query configured enabled → action_unavailable zero mock calls. Also worker stop tests already Task 2.
- [ ] **Step 2 RED:** `cargo test -p peergent --test connector_flow --test taint_flow --test transparency_flow`.
- [ ] **Step 3 implement** broker helpers: effective query policy; shared gate at entry for configured; checkpoints; post-execute gate on Ok/Err holding through post rechecks/finish/audits; scoped store guards; denial audits after dropping gate; legacy stub final state re-read before audit/return; helper `stop_denied` audit keys; no used audits on stop; ensure existing taint/revoke tests pass.
- [ ] **Step 4 GREEN:** `cargo test -p peergent --test connector_flow --test taint_flow --test transparency_flow`; clippy peergent.
- [ ] **Step 5 Commit** (`feat(daemon): gate broker connector flow at every stop checkpoint`).

### Task 4a: CLI `disable`/`enable` commands

**Files:** `crates/peergent-cli/src/connectors.rs` (subcommands/dispatch/card/JSON/audit), new `crates/peergent-cli/tests/connectors_stop.rs` (isolated test binary with minimal PTY helpers), `main.rs` if needed for help/subcommand.

- [ ] **Step 1 failing tests (new target):** non-TTY disable/enable rejected no mutation; decline confirm no state/grants; disable success works without connector passphrase/env, card+typed yes, state disabled 0600/lock 0600, revokes all grants incl active rows, per-grant audits once + switch audit, JSON exact keys, idempotent rerun already_disabled true revokes any residual row/audits again; disable with corrupt state replaces/repaired flag; state write failure (unwritable dir/unsafe parent) nonzero fallback copy no DB revoke; daemon/DB/revoke fail after state write partial nonzero state disabled copy mentions rerun/removal/old binaries; audit failure after state/DB success nonzero retry copy rerun audits; enable non-enabled card+typed yes revokes residual grants atomic, writes Enabled new gen/nonce, audit, JSON exact; enable already Enabled still TTY/card/typed yes no-op no grant revocation/new generation unchanged audit already_enabled true, audit failure retry; enable residual revoke fails abort state not enabled; enable repair corrupt/lock unsafe; no canary/nonce/path leaks in stdout/stderr/errors.
- [ ] **Step 2 RED:** `cargo test -p peergent-cli --test connectors_stop`.
- [ ] **Step 3 implement** clap variants `Disable`/`Enable` with `visible_alias`; run_disable: require_tty, card, confirm, StopExclusive hold, read state, write Disabled unless already Disabled (repaired flag), while guard held open daemon/revoke_all_connector_grants/audit switch; partial/error mapping; JSON; run_enable: require_tty/card/confirm, StopExclusive, read state; if Enabled audit switch already_enabled true (repair lock via lock_for_transition), JSON no grant revoke/state rewrite; else open daemon/revoke_all_connector_grants (must succeed, atomic), write Enabled, audit switch, JSON; errors. Add daemon audit call helper methods; ensure open_daemon host env not connector env. Lock guard must be dropped before returning; handle lock timeout fallback copy.
- [ ] **Step 4 GREEN:** `cargo test -p peergent-cli --test connectors_stop`; clippy CLI.
- [ ] **Step 5 Commit** (`feat(cli): add human emergency stop and enable commands`).

### Task 4b: CLI check/link/grant policy + status/doctor

**Files:** `crates/peergent-cli/src/connectors.rs`, `crates/peergent-cli/src/main.rs` (status/doctor), tests `connectors_stop.rs`, existing `connectors.rs`, `connectors_caldav.rs`.

- [ ] **Step 1 failing tests:** check Disabled/Corrupt/Uninitialized fresh/configured/lock-unsafe/Enabled-no-config → no worker spawn, exact JSON/error exit (even wrong/missing passphrase); check Enabled normal adds enabled/switch_state true; link fresh with passphrase/env allowed and auto-inits; link with existing vault no state/Disabled/Corrupt blocked action_unavailable before env/TTY/vault read; grant dry-run/create blocked (Disabled/Corrupt/Uninitialized+configured) before TTY/daemon/env fail; mapping `action_unavailable: connector action is unavailable`; status/doctor fields/warnings fresh off warning-free, disabled/corrupt/uninitialized-configured warnings, no paths/nonces; existing CLI tests updated for new check/status/doctor fields.
- [ ] **Step 2 RED:** `cargo test -p peergent-cli --test connectors_stop --test connectors --test connectors_caldav --bin peergent`.
- [ ] **Step 3 implement** run_check state-first no-spawn; run_link link policy precheck; run_grant preflight state/presence before TTY/daemon + connector_daemon_err mapping; `status_json` fields; `doctor_warnings` additions; check JSON fields; ensure `connectors check` doesn't read connector passphrase; preserve existing validation ordering (kind/label/endpoint/secret before link switch check).
- [ ] **Step 4 GREEN:** same cargo test command; clippy CLI.
- [ ] **Step 5 Commit** (`feat(cli): fail closed for check/link/grant while stopped`).

### Task 4c: CLI revoke-account/revoke-grant hardening

**Files:** `connectors.rs`, `tests/connectors_stop.rs`, existing CLI/daemon tests.

- [ ] **Step 1 failing tests:** revoke-account success order grants revoked before vault removal (assert via audit/store/worker or failure injection); daemon unavailable still removes vault + partial error; daemon opens but grant revoke fails still removes vault + partial; vault removal fails after grants revoked partial + retry; second pass catches residual grant created before vault removal (barrier/test hook or direct store insert after? Simulate by injecting grant via store between? Could test post-removal second pass revokes residual row inserted manually via daemon create before blocking? Maybe use test-only hook or daemon method? At least test second pass revokes active grant if first pass somehow missed via test seam; design/plan implement; unit test helper). Idempotent retries/JSON keys `{revoked,already_revoked,account_handle,grants_revoked}`, per-grant audits once, account audit retry; revoke-grant atomic audit failure rollback/retry copy; revoked while blocked allowed; worker cache plan→revoke→execute AccountNotFound.
- [ ] **Step 2 RED:** `cargo test -p peergent-cli --test connectors_stop --test connectors --test connectors_caldav`.
- [ ] **Step 3 implement** run_revoke_account reorder: handle validation/TTY, best-effort metadata card, confirm, open daemon; if open fail attempt vault removal if passphrase readable -> partial error; else daemon revoke account first (audited atomic); attempt vault removal if vault exists (lazy passphrase; missing/fail partial); after vault removal/absent run second daemon audited account revoke; total count; if grants/vault partial error; if success audit account_revoked total (failure retry error); JSON existing keys. run_revoke_grant: daemon uses audited store; map post-confirm non-not-found error with retry hint; keep success JSON. Worker/cache tests if needed.
- [ ] **Step 4 GREEN:** same tests; clippy CLI/peergent.
- [ ] **Step 5 Commit** (`fix(cli): revoke account grants before removing vault secret`).

### Task 5: Web/MCP/AgentHandle additive read-only fields + frontend

**Files:** `crates/peergent/src/agent.rs` (if not done Task 3b), `crates/peergent-mcp/src/lib.rs`, `crates/peergent-mcp/tests/mcp_contract.rs`, `crates/peergent-web/src/dto.rs`, `views.rs`, tests `read_api.rs`, `authority.rs`; frontend `web/src/lib/types.ts`, `web/src/pages/SystemPage.tsx`, `web/src/components/AuditSummary.tsx`, tests `web/src/test/{helpers.tsx,system.test.tsx,a11y.test.tsx,untrusted-names.test.tsx,shell.test.tsx,audit.test.tsx}`.

- [ ] **Step 1 failing tests:** MCP status default fresh `connector_enabled:false`, `connector_switch_state:"uninitialized"`, disabled state mode disabled/enabled false/switch disabled, six tools unchanged; status JSON CLI already Task 4b; web `/api/status` new camelCase fields/disabled mode/grants 0; `/api/doctor` connectors fields/warnings/blocked check warn/disabled badge, fresh warnings[] empty; authority no connector POST; AuditSummary labels `connector_switch_disabled`/`connector_switch_enabled`; frontend tests/fixtures/a11y updated.
- [ ] **Step 2 RED:** `cargo test -p peergent-mcp --test mcp_contract`, `cargo test -p peergent-web --test read_api --test authority`, `(cd web && bun run typecheck && bun run test)`.
- [ ] **Step 3 implement** `AgentConnectorStatus { mode, grants_active, enabled, switch_state }`; MCP JSON keys; web DTO fields + views mapping/warnings/doctor check; frontend types/SystemPage badge (disabled danger/warn “Stopped”, off neutral, vault_worker success; detail includes switch state), AuditSummary labels, fixtures/tests; no route/mutation changes.
- [ ] **Step 4 GREEN:** commands above + `cargo test -p peergent --test connector_flow --test transparency_flow`; clippy MCP/web.
- [ ] **Step 5 Commit** (`feat(web,mcp): expose connector emergency stop status read-only`).

### Task 6: Docs, seeded/fuzz verification, reviews, full gates, PR

**Files:** `docs/PROTOCOL.md` §19 new M5A1b subsection + update stale “no new global toggle”/mode values; `docs/THREAT_MODEL.md`; `docs/TRANSPARENCY.md`; `README.md`; `CHANGELOG.md` [Unreleased]; `docs/ROADMAP.md`; `connector_malformed.rs` seeded state parser; `fuzz`? no new target required, run existing builds; ledger.

- [ ] **Step 1 docs** precise mode values/state/commands/JSON/events/audit/upgrade/old-binary residual/revocation contract/Google OAuth open decisions; stage docs before `check_links`.
- [ ] **Step 2 seeded/fuzz:** `connector_malformed` includes random parse_switch_state_bytes loop; run `cargo test -p peergent-connector --test connector_malformed`; `cargo +nightly fuzz build calendar_response` and `connector_frame` (existing targets; after code changes).
- [ ] **Step 3 independent review agents** security + builder pre-implementation APPROVE (done after design/plan v2); final adversarial code/security + docs/claims reviews, delta APPROVE both; fix Critical/Important + reasonable Minors.
- [ ] **Step 4 full gates serial** (disk ≥30 GiB before release: clean `target/debug/incremental`, `target/release/incremental`, `fuzz/target`, stale toolchain target caches; no concurrent cargo):
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo +1.101.0 clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace --no-fail-fast` (expect 904 + new tests, 0 failed/6 ignored, 0 warnings)
  - `cargo test --workspace --release --no-fail-fast`
  - `(cd web && bun install --frozen-lockfile && bun run typecheck && bun run test && bun run build && bun run e2e)` (revert docs/assets)
  - fallback/real asset tests (`CARGO_TARGET_DIR=target/fallback PEERGENT_WEB_FORCE_FALLBACK=1 PEERGENT_REQUIRE_FALLBACK=1 cargo test -p peergent-web --test assets_fallback`; `PEERGENT_REQUIRE_REAL=1 cargo test -p peergent-web --test assets_real`)
  - `cargo build -p peergent-cli && cargo build -p peergent-adapters --example seed_pending && bash scripts/adapter-smoke.sh`
  - `python3 scripts/check_links.py`; `cargo deny check`; `if cargo tree --workspace --edges normal | grep -q test-support; then exit 1; fi`; `cargo tree -i rusqlite` (0.44.0) / `-i libsqlite3-sys` (0.41.0)
  - `cargo run -q -p peergent-eval -- --format json --seed 20261230` (`invariants_ok:=true`, policy 43/43)
  - `git diff --check`; unsafe scan excluding comments; clean tree.
- [ ] **Step 5 commit(s), push `m5a1b-connector-emergency-stop`, open PR to main, watch CI green; no tag/merge without owner; update ledger; final Indonesian report with rulings/residuals.

## Self-Review Notes

- Spec coverage: state/lock/link → 1a/1b; worker → 2; store/daemon/broker → 3a/3b/3c; CLI → 4a/4b/4c; web/MCP/AgentHandle → 5; docs/gates → 6.
- Interfaces consistent: `ConnectorSwitchState`, `StopGate::try_shared`, `StopExclusive`, `read_switch_state`, `write_switch_state`, `connector_mode/enabled/switch_state`, audit store methods, worker nonce, CLI aliases/JSON.
- No schema/protocol/error/MCP-tool changes; no new crates; remote provider revocation deferred.
