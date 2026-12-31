# Peergent M5A1b — Connector Emergency Stop & Revocation Hardening Design

**Status:** design v2 for independent security + builder review (branch
`m5a1b-connector-emergency-stop`, base `main` `6581cb8` with M5A1 merged, unreleased).
No production code until both review agents approve design + plan.
**Scope owner:** M5A safety prerequisite before Google OAuth (M5A3).

## 1. Why this slice next (research comparison)

Deep research (three independent subagents; official Google/OAuth/IETF sources)
compared M5A3 Google Calendar OAuth free/busy, M5A2 ICS subscription, M5B safe
attachments, and an emergency-stop/revocation-hardening slice. Findings:

- **Google OAuth is technically compatible** with the M4/M5A1 boundary (fixed
  `freeBusy` endpoint, busy-only response, `calendar.freebusy` scope, loopback PKCE
  desktop flow, canonical JSON in the existing sealed secret, no new crates), **but**
  it has unresolved owner/policy blockers: Personal-mode BYO client vs verified shared
  client (Testing refresh tokens expire in 7 days; unverified Production has a
  100-new-user lifetime cap and warnings; verification takes weeks), no Calendar
  device flow/browserless support, RFC 9700 public-client refresh-token concern (Google
  DPoP is new/optional; default refresh tokens are long-lived bearer credentials),
  two-host timeout budget, and no live Google spike yet.
- **ICS subscription is deferred**: full VCALENDAR content (privacy regression), URL as
  bearer secret, recurrence/timezone engine, large parser surface.
- **M5B attachments** is a larger orthogonal untrusted-input subsystem and remains
  required before attachments/multimodal are exposed.
- **Immediate high-value improvement:** M5A1 explicitly deferred a global connector
  kill switch and remote-revocation contract. Current kill paths are local-only,
  destructive, or per-grant; a running idle worker caches pending plans; the broker can
  fall back to the synthetic stub when vault/passphrase are removed; and
  `revoke-account` currently removes the vault secret before revoking DB grants. A
  fail-closed emergency stop plus grant-first revocation hardening closes these gaps
  across all current and future connector kinds (including OAuth refresh tokens) before
  adding more credentials.

**Outcome:** implement M5A1b now; Google OAuth remains next after owner decides client
model/DPoP/live-spike (open decisions documented in ROADMAP/design notes, not
implemented here).

## 2. Goals / non-goals / constraints

**Goals**
- Persisted, fail-closed, human-only global connector emergency stop
  (`connectors disable`, visible alias `emergency-stop`; `connectors enable`, visible
  alias `resume`) that blocks every connector action across daemon, broker, worker, CLI
  check, and direct worker socket use, without deleting accounts/vault/catalog.
- Disable **permanently revokes every grant row with `revoked_at_ms IS NULL`** (regardless
  of expiry, exhaustion, relationship state, capability, or view usability); enable
  never restores grants (re-grant required). A compromised/suspended grant cannot
  silently resume; old daemons honor revoked DB grants even though they ignore
  `state.v1`.
- Worker checks state + lock at startup and every request, clears decrypted vault cache
  and pending plans while stopped, rejects pre-stop pending IDs after re-enable via
  switch nonce, gates before backend egress and after backend (both `Ok` and `Err`), and
  polls state while idle.
- Daemon broker gates stop state at entry, before plan, before consume, before execute,
  and inside a shared-lock final commit gate; removes legacy stub fallback while stop is
  blocked or configured-without-enabled; reports truthful status
  (`connector_mode="disabled"`, `connector_enabled`, `switch_state`). Grant creation
  holds a shared stop gate across state check + insert commit so disable cannot race it.
- Harden `revoke-account`: revoke DB grants first via one SQLite immediate transaction
  that atomically inserts per-grant audit rows, then remove vault secret; preserve
  fail-safe secret removal when daemon/DB/audit is unavailable, retry residual revoke
  after vault removal, keep existing CLI JSON keys; idempotent retries.
- Additive read-only status/doctor fields in CLI/MCP/web/AgentHandle; no MCP tools/web
  mutation routes added. Update docs and tests; no schema/epoch/protocol/error-vocabulary
  changes.

**Non-goals**
- No SQLite schema/`POLICY_EPOCH` bump (remains v12/epoch 5), no new
  `ConnectorErrorCode`, `ConnectorDenyKind`, `ConnectorGrantRevokeReason`, MCP tool, or
  worker protocol field/frame.
- No web/MCP/AgentHandle stop/resume mutation; no pause/resume-with-grants mode; no
  automatic re-grant; no provider remote revocation implementation yet (deferred to
  Google OAuth slice with a documented local-first contract); no global toggle tied to
  passphrase/vault deletion.
- No change to `calendar_http`/`calendar_caldav` request/response behavior, grants/TTL/
  caps, audit content rules, or vault/catalog versions.

**Constraints**
- No new dependencies; reuse `serde_json`, `sha2`, `rand`, `std::fs::File::try_lock*`
  (already used by `vault.rs`) and existing atomic/fs helpers where visibility allows
  (`ensure_unix_private_dir`/`write_private_atomic` may become `pub(crate)` or a
  stop-local equivalent); all new code no `unsafe`.
- State and lock live beside vault, derived from `vault_path.parent()`: `<connector_dir>/
  state.v1` and `<connector_dir>/stop.lock`; independent of
  `PEERGENT_CONNECTOR_PASSPHRASE_FILE`. Parent dir must be real owner dir not group/other
  writable; state/lock regular owner-only no-follow; atomic writes/fsync; strict
  versioned JSON ≤512 bytes; nonce never logged/audited/status; state path not exposed.

## 3. State model, locking, and semantics

### 3.1 File format and readers

`<connector_dir>/state.v1` strict JSON:

```json
{"version":1,"enabled":false,"generation":3,"nonce":"<64 lower-hex>","changed_at_ms":1767225600000}
```

- `version == 1`; `enabled` bool; `generation` u64 ≥1; `nonce` exactly 64 lowercase hex
  (32 random bytes; treated as non-secret but redacted from Debug/logs); `changed_at_ms`
  u64 ≥1 (writer uses `now_ms.max(1)`); deny missing/unknown/duplicate/oversized
  fields; raw ≤512 bytes; UTF-8 strict.
- Lock file `<connector_dir>/stop.lock`: regular file, owner euid, `mode & 0o077 == 0`
  (0600 expected; 0400 acceptable for shared opens); created 0600 by transitions.
- Reader (`read_switch_state(vault_path) -> ConnectorSwitchState` where enum is
  `Enabled { generation, nonce } | Disabled { generation, nonce } | Uninitialized |
  Corrupt`, manual/debug redacting nonce; also `read_switch`/`ConnectorSwitch` wrapper
  with custom Debug omitting nonce) validates:
  - Immediate parent (`connectors`) missing + no state → `Uninitialized` (reader never
    creates). Existing parent must be real dir (not symlink), owner euid, `mode & 0o022
    == 0`; existing data_dir ancestor, if present, must be real dir owner euid and not
    group/world writable (documented TOCTOU/same-UID residual).
  - State file open with `O_NOFOLLOW|O_NONBLOCK`; NotFound → `Uninitialized`; fstat
    regular/owner/`mode & 0o077 == 0`/size ≤512; parse/validate; any failure → `Corrupt`.
  - If state is `Enabled` or `Disabled`, `stop.lock` must exist as a safe regular owner
    file (`mode & 0o077 == 0`); missing/unsafe lock → `Corrupt` (blocked truthfully).
    (Lock file existence/shape is part of effective state; no state-only "enabled".)
  - Non-Unix: read → `Corrupt`; write/gate → error; tests Unix-gated where needed.
- Atomic write/repair (`StopExclusive::write_state`): owner dir may be 0755; writer
  tightens owner-owned 0755 dir to 0700 (safe repair) before writing; group/world
  writable/symlink/wrong-owner parent refused (`Corrupt`/error); temp
  `.tmp-<pid>-<hex>-state.v1` with `create_new` mode 0600, write, `sync_all`, chmod, rename,
  dir fsync (propagate dir fsync error), cleanup temp on any failure; replace corrupt
  regular/symlink state via rename, refuse directory destination/special file. Never
  truncate in place. `generation = old.checked_add(1).ok_or(...)?` else 1; fresh 32-byte
  OsRng nonce; lock file created/repaired 0600 owner regular.
- Effective policy:
  - `Disabled` or `Corrupt` → **blocked always** (even with no vault/passphrase; no
    legacy stub fallback).
  - `Enabled` → configured ⇒ normal `vault_worker`; not configured ⇒ `off` (fresh/no
    vault; legacy stub allowed only here).
  - `Uninitialized` → configured ⇒ **blocked fail-closed** (pre-M5A1b vaults require
    explicit human `connectors enable`; upgrade note); not configured ⇒ `off` legacy
    stub unchanged.
  - `PEERGENT_CONNECTOR_PASSPHRASE_FILE`/`force_configured` never overrides blocked
    state and never relocates state/lock.
  - **Canonical effective predicate:** `connector_mode="disabled"` when blocked
    (`Disabled`/`Corrupt`, or `Uninitialized`+configured); else `"vault_worker"` when
    configured; else `"off"`. `connector_enabled = (mode == "vault_worker") && state ==
    Enabled` (equivalently switch enabled + lock healthy + configured). Grant
    `usable`/active counts use this predicate. `agent.rs` struct uses `enabled: bool,
    switch_state: String`; MCP emits `connector_enabled`/`connector_switch_state`.
- **Link-specific policy (distinct from generic blocked):**
  - `link_blocked(vault_path, state)` = `Disabled|Corrupt` OR (`Uninitialized` AND vault
    path object exists via no-follow `symlink_metadata`, where NotFound is absent and any
    other result errors/blocks). Passphrase-file presence and env override do NOT enter
    this predicate (fresh CLI link always has passphrase file/env force).
  - `link_account` validation order: validate args → `read_switch_state`; if
    Disabled/Corrupt or (`Uninitialized` and vault path exists via symlink_metadata) →
    `ActionUnavailable` before acquiring vault lock/decrypt/no files created → acquire
    `connectors.lock` → recheck vault presence no-follow → acquire `StopExclusive` →
    re-read state under exclusive lock: `Enabled` proceed; `Uninitialized` + vault absent
    proceed (fresh, to be initialized); `Uninitialized` + vault exists, `Disabled`,
    `Corrupt` → `ActionUnavailable`; then push account, seal/write vault, write catalog,
    then if fresh initialized write `Enabled` state (generation 1, fresh nonce) via
    already-locked writer; if state write fails after vault/catalog, return error leaving
    `Uninitialized`+vault (fail closed; human enable required, retry link returns
    ActionUnavailable). Lock order invariant: `connectors.lock → stop.lock`; no path may
    acquire `connectors.lock` while holding a shared stop gate.
  - CLI `run_link` uses `link_blocked` after existing kind/label/endpoint/secret
    validation and before env/passphrase/TTY; fresh link with existing passphrase/env
    override works; pre-existing vault without state requires `enable`.
- State mutations only in human CLI transitions (`StopExclusive`), never daemon/worker.
  Corrupt state repairs only via human TTY disable/enable after confirmation; enable
  removes invalid regular/symlink state/lock, refuses directory/unsafe parent.

### 3.2 Locking and gates

- `StopGate::try_shared(vault_path) -> ConnectorResult<StopGate>`: open existing
  `stop.lock` no-follow, verify safe regular owner mode, `try_lock_shared`
  nonblocking; any failure/busy/unsafe/missing → `ActionUnavailable`. Drop releases
  lock/close; `Send + Sync`, not Clone.
- `StopExclusive::lock_for_transition(vault_path) -> ConnectorResult<StopExclusive>`:
  ensure safe owner dir (0755→0700 repair), create/repair safe owner lock 0600, retry
  `try_lock` exclusive with 25 ms sleep and 5 s deadline (timeout → error with fallback
  copy at CLI). Methods held under exclusive lock: `read_state(vault_path)`,
  `write_state(vault_path, enabled, now_ms)`, `init_enabled_if_uninitialized(...)`.
  Public convenience `write_switch_state(vault_path, enabled, now_ms)` acquires
  StopExclusive then writes (tests/initialization); never call while already holding
  StopExclusive.
- Lock order: `stop.lock → SQLite store mutex` for daemon/CLI operations;
  `connectors.lock → stop.lock` in link/revoke vault mutation. No path acquires
  `connectors.lock` while holding a shared stop gate. Link/`link_account`: validate args
  → precheck state/vault presence (no lock/decrypt) → acquire `connectors.lock` →
  no-follow vault-presence recheck → if fresh init (`Uninitialized` + vault absent),
  acquire `StopExclusive`, recheck under it, hold it across writing vault+catalog+Enabled
  state (no KDF/network in this path) → if existing Enabled vault, load/decrypt under
  `connectors.lock` (no stop lock held), then acquire shared `StopGate`, recheck
  Enabled/lock healthy, hold shared gate across vault/catalog write. A concurrent
  disable either waits for the shared gate or runs before the fresh-init recheck and
  blocks it; disable cannot be silently overwritten by link. Disable/enable hold
  `StopExclusive` across daemon grant revocation + switch audit while touching SQLite
  (lock order stop→store); broker/grant create hold shared gate then briefly store
  (same order), so no deadlock; network/Argon2 never run under stop lock except no-KDF
  fresh link file writes.

### 3.3 CLI commands and authority

- **Disable** (`connectors disable` / alias `emergency-stop`): human TTY only
  (`require_tty`), card + typed `yes` confirmation (because it permanently revokes
  grants; idempotent rerun still confirms). Card states: blocks every connector action
  in all daemons/workers for this data dir including legacy stub; revokes all active
  grant rows permanently (re-grant required after enable); accounts/vault/catalog stay;
  revoke/accounts/grants/sync/disable/enable remain; corrupt state/lock replaced;
  local-only (provider credentials not revoked); old-binary residual.
  - Flow: TTY → card/confirm → acquire `StopExclusive` (bounded); read state under lock;
    if not already `Disabled`, write `Disabled` (new gen/nonce; if Corrupt repaired
    flag true, already_disabled false; if already Disabled keep existing state/no
    rewrite); **hold exclusive guard across** opening daemon, revoking all grant rows
    with `revoked_at_ms IS NULL` atomically with per-grant audits, switch audit, then
    release (so grant create cannot commit concurrently; any create pending on shared
    gate waits/fails). If already Disabled: still revoke residual active grants (all
    non-revoked rows) and audit switch with `already_disabled=true`; generation
    unchanged.
  - Outcomes/exit:
    * state write fails → error nonzero, no DB/audit mutation, exact fallback copy
      instructing remove/rename passphrase and kill worker/daemon processes.
    * state written but daemon open/DB/audit fails → keep state disabled; release lock;
      return nonzero partial copy: state is disabled for new binaries, local grant
      revocation/audit incomplete, rerun `peergent connectors disable`; if DB revocation
      failed, old binaries may still use active grants until rerun/secret removal;
      mention removing passphrase/killing processes. No success JSON on partial error;
      tests assert keywords/codes.
    * full success (state+all-grant revocation atomic tx+switch audit append) → print
      card result + JSON `{"disabled":true,"already_disabled":bool,
      "emergency_stop":"disabled","generation":N,"grants_revoked":M,
      "repaired_corrupt_state":bool}`. If the switch audit append fails after state/DB
      success → nonzero retryable error (rerun disable emits audit with
      already_disabled true; grants atomic/revoked), no success JSON; state stays
      disabled. Per-grant DB revocation+audit is one SQLite tx (all-or-nothing).
  - Disable works without connector passphrase/connector env; only daemon host env
    (`PEERGENT_PASSPHRASE`) needed for audit/DB; if daemon can't open, state remains
    disabled + partial error with fallback.
- **Enable** (`connectors enable` / alias `resume`): human TTY + card + typed `yes`
  **always** (including already-enabled; confirmation card explains no-op when already
  enabled; does not revoke grants). Card states grants are NOT restored; residual active
  grants will be revoked; pending plans invalidated by new nonce; corrupt state/lock
  repaired.
  - Flow: TTY → confirm → acquire `StopExclusive` (repairs safe lock); read state under
    lock:
    * `Enabled`: no-op; do not revoke grants, do not change generation/nonce; audit
      `connector_switch_enabled {generation, grants_revoked:0, already_enabled:true,
      repaired_corrupt_state:false}`; if audit fails return nonzero retryable error
      (rerun emits audit again without revoking new grants); success JSON
      `{"enabled":true,"already_enabled":true,"emergency_stop":"none","generation":N,
      "grants_revoked":0,"repaired_corrupt_state":false}`.
    * `Disabled`/`Corrupt`/`Uninitialized` (not enabled): **hold exclusive guard**,
      open daemon, revoke every row `revoked_at_ms IS NULL` atomically with per-grant
      audits; if daemon/DB/audit fails → abort without enabling (state remains
      disabled/corrupt/uninitialized; nonzero error); then write `Enabled` (new
      gen/nonce; repaired_corrupt true if prior states Corrupt or lock/dir unsafe;
      for Uninitialized with fresh/no vault, generation 1); audit switch
      `connector_switch_enabled {generation, grants_revoked, already_enabled:false,
      repaired_corrupt_state}`; if audit fails after state write → nonzero retryable
      error (rerun already-enabled branch emits audit; no rollback); release guard;
      success JSON `{"enabled":true,"already_enabled":false,"emergency_stop":"none",
      "generation":N,"grants_revoked":M,"repaired_corrupt_state":bool}`.
  - Enable requires daemon open/revoke even if no vault; if host daemon env invalid,
    fails without enabling.
- New closed audit event literals: `connector_switch_disabled` details
  `{generation, grants_revoked, already_disabled, repaired_corrupt_state}`;
  `connector_switch_enabled` details `{generation, grants_revoked, already_enabled,
  repaired_corrupt_state}`. Per-grant revocations use existing `connector_grant_revoked`
  keys (`grant_id, rel_id, action_id, newly_revoked:true, reason:"human_revoked"`),
  stored in same SQLite tx as grant update. No paths/nonces/secrets in audit/status.
- **Check (`connectors check`)**: read effective switch state first. If `!state.
  is_enabled()` (covers Disabled, Corrupt, Uninitialized fresh/configured, lock unsafe,
  Enabled-but-no-config) → **do not spawn worker**, JSON existing keys plus:
  `ok:false, worker_ready:false, vault_unlocked:false, accounts:0,
  error_code:"action_unavailable", enabled:false, switch_state:<state>`; human output
  includes Mode/Switch/Enabled lines; return nonzero `CliError("action_unavailable")`.
  If enabled → existing worker ping/check flow; JSON adds `enabled:true,
  switch_state:"enabled"`; catalog error precedence unchanged for enabled.
- **Link**: allowed only per link-specific policy; link card existing + warning if
  pre-existing blocked/upgrade; JSON keys unchanged. Auto-init fresh link enabled as
  §3.1.
- **Grant**: `preview_connector_grant`/`create_connector_grant` blocked first →
  `DaemonError::ConnectorUnavailable("action_unavailable")`; CLI maps that exact code
  to `action_unavailable: connector action is unavailable`. CLI `run_grant` after
  argument validation (handle/action/ranges) and before TTY/`open_daemon` reads switch
  state + presence (`Disabled|Corrupt` or `Uninitialized` with vault/passphrase/env
  configured) → returns `action_unavailable` immediately (so blocked grant fails even
  with invalid/missing daemon env; PTY create also blocked before TTY). `--dry-run`
  also blocked. `grants` list/revoke allowed while blocked; `revoke-grant` atomic store
  audit; on post-confirm daemon error CLI returns concrete retry copy
  (`...the grant may already be revoked; rerun peergent connectors revoke-grant <id> to
  retry the audit idempotently`) for non-not-found errors.
- `accounts`, `sync`, `grants`, `revoke-grant`, `revoke-account`, `disable`, `enable`
  allowed while blocked; `link`/grant preview+create/check fail closed. No MCP/web/
  AgentHandle mutation commands; status/doctor read-only display only.

## 4. Enforcement

**Shared `stop.rs` API (public in `peergent-connector`, exported from lib.rs):**
- `STOP_STATE_FILE_NAME="state.v1"`, `STOP_LOCK_FILE_NAME="stop.lock"`,
  `MAX_STOP_STATE_BYTES=512`, `STOP_LOCK_DEADLINE=5s`, `STOP_POLL_INTERVAL=250ms`.
- `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum ConnectorSwitchState {
  Enabled, Disabled, Uninitialized, Corrupt }` + `as_str()`, `is_enabled()`,
  `is_blocked(configured: bool)`; `pub struct ConnectorSwitch { state, generation:
  Option<u64>, nonce: Option<Zeroizing<String>> }` with custom Debug redacting nonce
  and `read_switch_state(vault_path) -> ConnectorSwitchState` /
  `read_switch(vault_path) -> ConnectorSwitch`; `parse_switch_state_bytes(bytes) ->
  Result<SwitchData, ()>` public for seeded malformed tests; path helpers
  `switch_state_path(vault_path)`, `lock_path_for_vault(vault_path)`,
  `connector_dir_for_vault(vault_path)`.
- `StopGate::try_shared(vault_path) -> ConnectorResult<StopGate>`; `StopExclusive::
  lock_for_transition(vault_path) -> ConnectorResult<StopExclusive>` with
  `read_state`, `write_state(enabled, now_ms)`, `init_enabled_if_uninitialized` (or
  equivalent); `write_switch_state(vault_path, enabled, now_ms)` convenience acquiring
  exclusive; `connector_presence_configured(vault_path, passphrase_file, force) -> bool`
  shared by daemon/CLI (symlink_metadata != NotFound semantics matching existing daemon
  helper); `link_blocked` predicate helper. All errors closed; no raw path/secret in
  Display/Debug (ActionUnavailable/Timeout/VaultCorrupt/Internal as appropriate); tests
  can hold gates to test WouldBlock.

**Daemon (`daemon_connector.rs`, `broker.rs`, `agent.rs`)**
- `connector_configured()` unchanged formula using shared presence helper; fresh read
  `connector_switch_state()` (returns Corrupt if lock unsafe/missing); `connector_blocked
  = state.is_blocked(configured)`; `connector_mode()` as §3.1; `connector_enabled()` =
  mode=="vault_worker" && state Enabled.
- `ConnectorDiagnostics` adds `connector_enabled: bool`, `switch_state: String`;
  compute configured/state/blocked/mode/enabled from one read; `grants_active` 0 when
  !connector_enabled.
- `ConnectorGrantView::new` adds `connector_enabled: bool`; `usable = integrity &&
  relationship_active && capability && status Active && connector_enabled`; lists pass
  effective enabled; `connector_grants_active` counts usable (0 blocked/off).
- Grant preview/create/`fresh_catalog_account`: blocked check first (fresh_catalog_account
  blocked first; preview/create blocked first → `ConnectorUnavailable("action_unavailable")`;
  stop dominates peer/validation/catalog errors). `create_connector_grant` acquires
  shared `StopGate` and holds it across state check + catalog/account validation + store
  insert commit; if gate unavailable/busy/blocked → ActionUnavailable, no row.
  Disable/enable exclusive lock waits for shared holders, then state+revoke; any insert
  that committed before the transition is seen/revoked by disable. After insert commit
  and gate release, re-read fresh catalog/account and switch; if the account no longer
  exists or switch not enabled, atomically revoke that newly created grant (audited via
  single-grant audited store method) and return ActionUnavailable (closes create vs
  revoke-account race; revoke-account also runs a second audited account revoke pass
  after vault/catalog removal).
- `connector_worker_ping` blocked (or not enabled) → ActionUnavailable before touching
  client/spawn. Lists/revoke allowed blocked.
- Broker `ConsentAwareFreeBusy::query`: first policy:
  * if `read_switch_state` blocked (`Disabled`/`Corrupt` always; `Uninitialized`+
    configured) → audit `broker_tool_denied` + `connector_action_denied` (existing keys,
    reason/tool_reason `action_unavailable`, grant_id null) and return
    `LlmError::ToolDenied("action_unavailable")`; never stub.
  * if configured: acquire shared `StopGate` nonblocking; failure/busy/state not Enabled
    → same deny; drop gate before audits; else proceed `query_connector` (gate used
    inside).
  * if not configured and state `Enabled`/`Uninitialized` → legacy stub path (fresh
    works); re-read state immediately before stub result return/audit; if blocked
    (`Disabled`/`Corrupt`) deny action_unavailable instead of returning slots/audit.
- `query_connector` checkpoints (synchronous inside spawn_blocking; store guards scoped):
  1 entry stop gate/state; 2 before `client.plan`; 3 after plan before `consume`; 4 after
  consume before `client.execute` (if blocked/busy: finish use Failed, audits failed/
  denied, action_unavailable); 5 after execute **for both Ok and Err** acquire
  nonblocking shared `StopGate`, verify state Enabled (and switch nonce consistency?
  broker doesn't know worker nonce; state enabled suffices) hold gate through post-taint/
  turn/relationship/capability/grant refresh checks, `finish(Completed)`, audits
  `connector_action_used`/`broker_tool_used`, and until returning slots decision; if
  gate busy/blocked → mark use Failed (no refund), audit `connector_action_failed
  error_code:"action_unavailable"` + denied `action_unavailable`, drop gate before
  denial audits, return action_unavailable; if backend Err and still enabled → existing
  error path (finish failed, error code). Never used audits/no slots when stop wins.
  Linearization: an action that holds shared gate across final commit may complete just
  before disable exclusive acquires; disable follows it. In-flight network already sent
  may reach provider (bounded timeouts), result discarded.
- New `Daemon::audit_connector_switch_disabled/enabled`; `Daemon::revoke_all_connector_
  grants(now) -> Result<usize, DaemonError>` calls store audited method (returns count;
  atomic per-grant audits); `revoke_connector_grants_for_account` uses audited store
  method. Revocation methods always allowed blocked.

**Store (`connector_store.rs`, `m4_phase3_store.rs`)**
- Add immediate-transaction audited methods using existing `append_audit_conn` helper
  inside tx (actor passed from daemon `agent_id`; detail JSON existing per-grant keys):
  * `revoke_all_connector_grants_audited(&mut self, actor, now, audit_now) ->
    Result<Vec<ConnectorActionGrant>, StoreError>`: select all rows `revoked_at_ms IS
    NULL` ordered by created_at_ms/grant_id, update `revoked_at_ms=now, revoke_reason=
    'human_revoked'`, append one `connector_grant_revoked` audit per row
    (`newly_revoked:true, reason:"human_revoked"`), commit; any failure rolls back all.
  * `revoke_connector_grants_for_account_audited(&mut self, actor, account_handle,
    now, audit_now) -> Result<Vec<ConnectorActionGrant>, StoreError>`: same predicate
    `revoked_at_ms IS NULL` for account, `revoke_reason='account_revoked'`, per-grant
    audits with reason `"account_revoked"` inside tx (exact rows; handles paused/
    downgraded/expired/exhausted/integrity-failed rows); rollback all on error.
  * `revoke_connector_grant_audited(&mut self, actor, grant_id, now, audit_now) ->
    Result<Option<(ConnectorActionGrant,bool)>, StoreError>`: update+audit same tx
    (`human_revoked`, newly_revoked flag; no audit if already revoked/not found).
  * Existing `revoke_connector_grants_for_account` stays for existing store tests
    (delegates non-audited) or wraps; no schema change.
- Daemon account revoke audits `connector_account_revoked {account_handle,
  grants_revoked}` after vault removal/absent; if audit fails retry emits 0.

**Worker (`worker.rs`)**
- Startup after validate_run_dir/read_token_file (token removed) and **before passphrase/
  vault reads**: `read_switch_state` + shared StopGate locked check must be Enabled;
  else Err(ActionUnavailable), no socket bound. (Startup acquires shared gate and state
  under it; missing/unsafe lock Corrupt -> ActionUnavailable.)
- `handle_request`: token auth first, then stop check; blocked clears vault cache +
  pending (`expired`/`tombstones` retained) and returns ActionUnavailable for Ping/Plan/
  Execute. `ensure_enabled()` acquires nonblocking shared StopGate, reads state under
  gate, drops gate, returns nonce; any failure/busy/not Enabled → ActionUnavailable after
  clearing.
- Plan: entry check; compute plan; **post-plan recheck** `ensure_enabled` under shared
  gate before inserting/returning Planned (if blocked → ActionUnavailable, no pending
  inserted); PendingAction stores `nonce`. Pending cap/TTL unchanged; if check fails
  clear pending/cache.
- Execute: top stop check before removing pending; existing expiry/hash/account/vault/
  revision; **pre-backend** acquire shared gate + read state Enabled + nonce match; if
  blocked/mismatch clear cache/pending, ActionUnavailable, no backend call, no
  tombstone; release gate before backend; insert tombstone; call backend capturing
  `Result` (do not `?` before post-gate); **post-backend** acquire nonblocking shared
  gate + read state Enabled + nonce match on BOTH Ok and Err; if blocked/mismatch clear
  cache/pending, drop slots/error, return ActionUnavailable; if Ok and enabled → return
  slots (after size check? size check inside gate/decision; no frame on stop); if Err
  and enabled → return backend error. Tombstone remains on post-stop so replay after
  enable yields ReplayDenied; old pending IDs cleared/post-stop fail ActionUnavailable
  or ActionNotFound after enable as designed.
- Accept loop: every 250 ms while WouldBlock/idle, read state; if not enabled call
  `clear_if_stopped` (vault cache + pending only), keep process alive for deterministic
  ActionUnavailable; no exit. On enable, next request reloads vault.
- No protocol/frame/config change; update worker unit `test_state` to tempdir with
  seeded enabled state and nonce; contract tests link fresh auto-init enabled.

**Revocation hardening CLI/daemon**
- `revoke-account`: validate handle → `require_tty` → best-effort metadata card (if
  vault/passphrase unreadable show metadata unavailable; no failure yet) → confirm →
  open daemon; if open fails attempt vault removal if vault exists/passphrase readable;
  return partial error (existing-style) explaining secret removed/not, grants not
  revoked, rerun; if daemon opens: revoke grants for account first (audited atomic) →
  attempt vault removal if vault exists (passphrase read lazily; if missing/fails return
  partial error grants revoked/secret not removed, rerun after fixing); if grants step
  errors still attempt vault removal; after vault removal/absent always run a second
  audited `revoke_connector_grants_for_account` pass to catch any grant committed before
  vault/catalog removal (total = first successful + second counts; each row audited once
  atomically). If vault removal failed or either revoke pass remains failed, return
  partial nonzero error (grants may be revoked/secret may remain; rerun is idempotent).
  If vault removed/absent and grants revoked, audit `connector_account_revoked
  {account_handle, grants_revoked: total}`; if audit fails return retry error (rerun
  audits 0); success print existing 4-key JSON `{revoked, already_revoked,
  account_handle, grants_revoked}`. Revoke allowed while blocked.
- `revoke-grant`: store single-grant update+audit is one immediate transaction (audit
  failure rolls back revocation; no partial audit); daemon uses audited method; CLI
  post-confirm daemon errors (non-not-found) append concrete retry copy; success JSON
  existing `{revoked:true, already_revoked:bool, grant_id}`. Retry revokes/audits once.
- Worker cache invalidation digest already; tests plan→revoke account→execute
  AccountNotFound/no backend/ping count drops.

## 5. Status / surface additions and compatibility

- `Daemon::connector_mode()` returns `"off" | "vault_worker" | "disabled"`.
- CLI `status`: add `connector_enabled`, `connector_switch_state`; mode may disabled.
- CLI `doctor`: `connectors` diagnostics add `connector_enabled`, `switch_state`;
  warnings: disabled/corrupt always; configured+uninitialized; lock-unsafe classified
  corrupt; fresh unconfigured uninitialized warning-free (web read_api expects
  warnings ==[] on fresh app); no paths/nonces.
- MCP `peergent_status`: add `connector_enabled`, `connector_switch_state`; still six
  tools; `AgentConnectorStatus { mode, grants_active, enabled, switch_state }`
  read-only.
- Web `/api/status`: `connectorEnabled`, `connectorSwitchState`; doctor `connectors`
  adds `connectorEnabled`, `switchState`; doctor check treats blocked/disabled switch
  as warn; System page badge: disabled => danger/warning “Stopped”, vault_worker =>
  success, off neutral; doctor detail shows switch; AuditSummary labels switch events;
  types/fixtures/tests updated; no new mutation routes.
- Grant `usable:false` when !connector_enabled; `connector_grants_active` 0.
- Backward compatibility: old binaries ignore state.v1/new status fields; schema/epoch
  unchanged; revoked DB grants honored by old daemons (consume/post-check) but already-
  consumed in-flight old worker egress/direct old socket not stopped; if disable DB step
  fails, old binaries unaffected until rerun/secret removal; pre-existing vaults no state
  fail closed until human `connectors enable` revokes residual grants + re-grant.
  Fresh link auto-init enabled. Never mix pre-M5A1b binaries after engaging stop.

## 6. Security / transparency residuals (documented)

- Same-UID attacker can read/write vault/passphrase/state/lock, drive PTY, or ptrace;
  fail-closed state protects against accidental deletion/corruption and old-grant reuse
  after disable, not a same-UID boundary. Parent/ancestor path TOCTOU same-UID residual.
- Old binaries ignore `state.v1`; old daemon honors revoked DB grants for new calls but
  already-consumed in-flight old-worker egress/direct old socket can reach provider; if
  disable DB/audit step fails, old binaries unaffected until rerun or passphrase/vault
  removal/process kill. Never mix binaries after engaging stop.
- In-flight new-binary egress already on wire when disable lands may reach provider
  (bounded timeouts); result discarded, use failed/no refund, no used audit.
- Local disable/revoke does not revoke provider-side credentials; remote provider
  revocation deferred to Google OAuth slice with local-first contract (revoke grants +
  vault first, remote best-effort closed outcome, fixed host/form body, warning
  project-wide invalidation, allowed while stop engaged); disable never unlocks vault.
- Fresh installs no vault/passphrase keep legacy synthetic stub for Uninitialized/Enabled
  off; explicit Disabled/Corrupt always denies stub; configured requires Enabled.
  Existing vaults upgrade requires human enable + re-grant; link on existing uninit vault
  blocked. Backup/restore of pre-disable DB+connectors state can restore grants (existing
  backup residual). No external audit/live bounty claim; M5 incomplete; no tag.

## 7. Test matrix / acceptance

- **State module unit/seeded:** valid enabled/disabled; rejects bad JSON/version/unknown/
  duplicate/oversize/non-UTF8/bad nonce uppercase/short/long/generation 0/changed 0;
  parse_switch_state_bytes seeded 512 random bodies no panic; symlink/FIFO/dir/wrong
  owner/mode/unsafe parent/ancestor → Corrupt; missing parent/state → Uninitialized
  (no create); Enabled/Disabled with missing/unsafe lock → Corrupt; parent 0755 reader
  accepts, writer tightens to 0700/writes; group-writable parent refused; atomic temp
  cleanup/rename/fsync failure old state intact; generation+nonce change, overflow error;
  exclusive lock waits bounded on held shared gate/timeout; shared gate WouldBlock/busy;
  corrupt regular/symlink repair; dir refusal; nonce absent from Debug/errors.
- **Vault/link:** fresh link with passphrase present + env override auto-inits enabled;
  pre-existing vault no state link blocked action_unavailable before decrypt; deleted
  state after link => daemon mode disabled/blocked; dangling vault symlink not fresh;
  concurrent disable vs link (barrier) cannot re-enable; state write failure leaves
  Uninitialized+vault blocked; existing link/revoke/mixed tests pass; catalog/audit/
  CLI JSON canaries.
- **Worker:** startup blocked/corrupt/uninitialized/lock-unsafe fails ActionUnavailable
  no socket; ping/plan blocked; plan→disable→execute ActionUnavailable before backend;
  plan→disable→enable→execute ActionUnavailable/old ID not found; plan→revoke vault→
  execute AccountNotFound no backend/ping count drops; idle poll clears cache+pending;
  slow backend Ok and Err post-stop → ActionUnavailable slots/error dropped, tombstone
  ReplayDenied after enable; missing lock Enabled zero backend calls; direct socket valid
  token blocked; normal plan/execute/replay/expired unchanged.
- **Daemon/broker:** mode transitions off/vault_worker/disabled; diagnostics/status
  fields and connector_enabled effective predicate across fresh off/passphrase-only
  blocked/Enabled-no-config/Disabled/Corrupt/lock-unsafe; grant preview/create blocked
  first; create-vs-disable barrier (shared gate held through insert; disable waits then
  revokes it; inverse sees disabled); list active/usable false/count 0; revoke allowed
  blocked; broker entry/plan/consume/execute/final checkpoints via mock writing state in
  plan/execute and unit seam for consume boundary; post-execute Ok+Err stop discards and
  marks failed/no used audit; stub final recheck explicit disabled denies PanicFreeBusy;
  env override can't bypass; disable revokes paused/downgraded/expired/exhausted rows;
  enable no-op doesn't revoke new grant; enable aborts if residual revoke fails.
- **Store:** audited revoke methods atomic grant+audit per row (audit failure rolls back
  all), exact rows predicate `revoked_at_ms IS NULL`, retries 0, existing test preserved;
  no schema/epoch change.
- **CLI:** new `connectors_stop.rs` isolated: non-TTY disable/enable rejected no
  mutation; disable card+typed yes decline no marker; success state 0600/JSON/audit/
  idempotent rerun revokes residual audits already_disabled; disable no vault/passphrase
  works; state write fail fallback nonzero no DB; daemon/DB/audit fail partial nonzero
  state disabled; enable card+typed yes/no restore/revokes residual/idempotent no-op not
  revoking new grant/repairs corrupt+lock; enable audit fail retry; check all switch
  states/configured combos no-spawn/JSON/error; link fresh vs existing blocked; grant
  dry-run/create blocked pre-TTY/daemon; accounts/sync/grants/revoke allowed; revoke-
  account grant-first/daemon unavailable fallback/grants failure still removes vault/
  second revoke pass/idempotent JSON; revoke-grant retry copy; status/doctor fields/
  warnings; no canary/nonce/path leaks.
- **MCP/web/frontend:** status/doctor additive fields, warnings, badge/audit labels,
  types/fixtures/a11y/e2e, six tools unchanged, no mutation route, canary/path leaks.
- **Gates:** fmt; clippy workspace local + `+1.101.0`; debug+release workspace tests;
  fuzz build (`calendar_response`, `connector_frame`); web frozen install/typecheck/
  test/build/e2e + revert docs/assets; assets fallback/real; adapter smoke+
  seed_pending; check_links staged; cargo deny; test-support absent; rusqlite versions;
  eval seed invariants 43/43; diff check; no added unsafe; clean tree; disk ≥30 GiB
  before release (currently clean ~24 GiB: remove target incremental, fuzz/target, stale
  toolchain target caches before release); independent reviews APPROVE; PR/CI green; no
  tag/merge without owner.
