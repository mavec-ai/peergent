# Peergent M5A1b — Connector Emergency Stop & Revocation Hardening Design

**Status:** design v5 for independent security + builder review (branch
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
  holds a shared stop gate across the entire decision (state check, insert/supersede,
  epoch revalidation, finalize + created audit) so disable cannot race it.
- Harden `revoke-account`: revoke DB grants first via one SQLite immediate transaction
  that atomically inserts per-grant audit rows, then remove vault secret; preserve
  fail-safe secret removal when daemon/DB/audit is unavailable, retry residual revoke
  after vault removal, keep existing CLI JSON keys; idempotent retries.
- Additive read-only status/doctor fields in CLI/MCP/web/AgentHandle; no MCP tools/web
  mutation routes added. Update docs and tests; no schema/epoch/protocol/error-vocabulary
  changes; an internal additive `DaemonError::ConnectorRollbackFailed` is mapped to
  the closed internal web error (500, no detail) in `peergent-web/src/error.rs` and to
  the CLI retry copy below; no wire/worker/JSON/error-code vocabulary changes.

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
- No new external crates; reuse `serde_json`, `sha2`, `rand`, `std::fs::File::try_lock*`
  (already used by `vault.rs`). Existing workspace crate `rusqlite` may be added as a
  CLI dev-dependency only (test failure injection, already in workspace lockfile). Use
  a new strict atomic helper (stop-local or `pub(crate)` in vault.rs) that propagates dir
  fsync errors and cleans temp, for state file and link pre-sealed raw vault/catalog
  writes; do not blindly reuse `write_private_atomic` (it ignores dir fsync errors).
  Pre-rename failures leave the old file/state intact; **post-rename dir-fsync failures
  return an error while the new file/state may already be visible** — caller copy says
  inspect/retry accordingly (fresh link: inspect accounts or run `connectors sync`
  before retry to avoid duplicate account), and a cfg(test) injectable post-rename
  fsync-failure test documents observed behavior. All new code no `unsafe`.
- State and lock live beside vault, derived from `vault_path.parent()`: `<connector_dir>/
  state.v1` and `<connector_dir>/stop.lock`; independent of
  `PEERGENT_CONNECTOR_PASSPHRASE_FILE`. Parent dir must be real owner dir not group/other
  writable; state/lock regular owner-only no-follow; atomic writes/fsync; strict
  versioned JSON ≤512 bytes; nonce never logged/audited/status; state path not exposed.

### 2.1 State-mechanism alternatives (recorded before implementation)

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| **State file beside vault + DB grant revocation (chosen)** | Worker can check before passphrase/vault/DB without protocol change; nonce/generation invalidates pending; atomic rename/lock; no schema/epoch bump; DB grant revocation gives old daemons a durable stop and permanent grant removal | Old binaries ignore the file; file+DB not one atomic transaction (partial steps explicit/nonzero/retryable); same-UID can edit files | **Chosen** |
| SQLite `policy_meta`/table only | Same DB as grants/audit; could gate consume in transaction | Worker cannot read DB without protocol/config/daemon; no bump leaves unofficial v12 shape drift; schema v13/epoch 6 migration + old-binary downgrade churn; two sources if worker also needs file | Rejected |
| Marker-only file (presence=disabled, absence=enabled) | Smallest | Deletion fails open; no nonce/generation to invalidate pending; no shared/exclusive transition lock | Rejected |
| Remove/rename vault/passphrase | No new state; destructive | Loses accounts/grants/re-enable; both removed flips mode off → stub; breaks revoke/audit | Rejected |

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
- Reader returns the single authoritative payload enum (no wrapper):
  `#[derive(Clone, PartialEq, Eq)] pub enum ConnectorSwitchState { Enabled { generation:
  u64, nonce: String }, Disabled { generation: u64, nonce: String }, Uninitialized,
  Corrupt }` with manual `Debug` redacting nonce, `as_str()`, `is_enabled()`,
  `is_blocked(configured: bool)`, `generation() -> Option<u64>`, `nonce() -> Option<&str>`;
  `read_switch_state(vault_path) -> ConnectorSwitchState`; public
  `parse_switch_state_bytes(bytes) -> Result<ParsedSwitchState, ()>` where
  `ParsedSwitchState { enabled: bool, generation: u64, nonce: String, changed_at_ms: u64 }`
  has redacted Debug. No `Copy`, no `ConnectorSwitch`/`read_switch` wrapper. Reader validates:
  - Immediate parent (`connectors`) missing + no state → `Uninitialized` (reader never
    creates). Existing parent must be real dir (not symlink), owner euid, `mode & 0o022
    == 0`; existing data_dir ancestor, if present, must be real dir owner euid and not
    group/world writable (documented TOCTOU/same-UID residual).
  - State file open with `O_NOFOLLOW|O_NONBLOCK`; NotFound → `Uninitialized`; fstat
    regular/owner/`mode & 0o077 == 0`/size ≤512; parse/validate; any failure → `Corrupt`.
  - If state is `Enabled` or `Disabled`, `stop.lock` must exist as a safe regular owner
    file readable by owner (`mode & 0o400 != 0` and `mode & 0o077 == 0`; 0600/0400
    accepted); missing/unreadable/unsafe lock → `Corrupt` (blocked truthfully).
    **Writer repair policy (single source of truth):** owner-owned regular lock with any
    mode (including 0000/0200/0400/0644) is `chmod 0600` **in place on the same inode**
    (0400 is a valid shared-gate mode, never unlink/recreate; for unreadable 0000/0200
    lstat-verify owner+regular then chmod by path — same-UID TOCTOU residual — and tests
    assert inode unchanged for 0000 and 0400); owner-owned symlink lock
    is unlinked and recreated 0600; wrong-owner/directory/FIFO/special lock or
    symlink/wrong-owner/group-or-world-writable parent is refused with
    manual-removal/repair copy and never chmod/unlinked. Lock file existence/shape is
    part of effective state; no state-only "enabled".
  - Non-Unix: read → `Corrupt`; write/gate → error; tests Unix-gated where needed.
- Atomic write/repair (`StopExclusive::write_state`): **dir repair policy:** parent must
  be a real owner-owned directory with `mode & 0o022 == 0`; writer chmods it to 0700
  (e.g. 0755/0750/0500 → 0700; 0700 unchanged) before writing; group/world-writable
  (e.g. 0775/0777), symlink, or wrong-owner parent refused (`Corrupt`/error); strict
  atomic helper:
  temp `.tmp-<pid>-<hex>-state.v1` with `create_new` mode 0600, write, `sync_all`, chmod,
  rename, dir fsync (propagate dir fsync error), cleanup temp on any failure; state
  destination: owner-owned corrupt regular (bad content/mode) or symlink replaced via
  rename; wrong-owner/directory/special file refused with manual-removal copy. Never
  truncate in place. `generation = old.checked_add(1).ok_or(...)?` else 1; fresh 32-byte
  OsRng nonce; lock file created/repaired per policy above.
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
  - `link_account` validation order (no KDF/network under any stop lock): validate args →
    `read_switch_state`; if `Disabled`/`Corrupt` or (`Uninitialized` and vault path exists
    via no-follow symlink_metadata) → `ActionUnavailable` before vault lock/decrypt/no
    files created → acquire `connectors.lock` → recheck vault presence no-follow.
    - **Enabled path (vault present OR absent):** load existing vault, or start a new
      empty vault on `VaultMissing` (human `enable` before first `link`); decrypt and seal
      updated vault bytes + compute catalog bytes **under `connectors.lock` only** (KDF
      outside stop lock); acquire shared `StopGate`; recheck state Enabled + lock healthy;
      write pre-sealed vault/catalog bytes (no KDF) under shared gate; release. State,
      generation, and nonce unchanged.
    - **Fresh `Uninitialized` + vault absent path:** create account/vault, **seal vault
      bytes (KDF) and compute catalog bytes under `connectors.lock` only**; acquire
      `StopExclusive`; re-read state under lock: if still `Uninitialized` + vault absent,
      write pre-sealed vault/catalog bytes then `Enabled` state (generation 1, fresh
      nonce) via strict raw atomic writes (no KDF/network), release; if recheck now finds
      `Enabled` + vault absent (concurrent human enable won), write pre-sealed vault/
      catalog bytes without touching state/generation/nonce, release; otherwise abort
      `ActionUnavailable` with files unchanged. If the state write fails before rename
      after vault/catalog, return error leaving `Uninitialized`+vault fail-closed (human
      enable required; retry link blocked). If rename succeeded but dir fsync failed,
      return error noting state may already be Enabled: caller must inspect accounts or
      run `connectors sync` before retrying link (retry could append a duplicate account);
      cfg(test) post-rename fsync-failure hook test covers both behaviors.
    - **0755 connectors dir:** `connectors.lock`/vault ops require 0700 and run before any
      stop gate; both fresh and existing link fail on 0755 until human `connectors
      disable`/`enable` repairs to 0700 (or chmod), documented/tested. Lock order
      invariant: `connectors.lock → stop.lock`; no path acquires `connectors.lock` while
      holding a shared stop gate.
  - CLI `run_link` uses `link_blocked` after existing kind/label/endpoint/secret
    validation and before env/passphrase/TTY; fresh link with existing passphrase/env
    override works; pre-existing vault without state requires `enable`.
- State mutations only in human CLI transitions (`StopExclusive`) plus fresh-link
  auto-init under `connectors.lock`; daemon/worker never write state. Corrupt state
  repairs only via human TTY disable/enable after confirmation; enable/disable replace
  **owner-owned** invalid regular/symlink state/lock per repair policy above (after
  confirmation), but refuse wrong-owner/directory/FIFO/special destinations and
  symlink/group-world-writable parents, reporting manual-removal/repair copy rather than
  claiming replacement.

### 3.2 Locking and gates

- `StopGate::try_shared(vault_path) -> ConnectorResult<StopGate>`: open existing
  `stop.lock` no-follow, verify safe regular owner mode, `try_lock_shared`
  nonblocking; any failure/busy/unsafe/missing → `ActionUnavailable`. Drop releases
  lock/close; `Send + Sync`, not Clone.
- `StopExclusive::lock_for_transition(vault_path) -> ConnectorResult<(StopExclusive,
  LockRepair)>` where `LockRepair { pub dir_tightened: bool, pub lock_repaired: bool,
  pub lock_created: bool }`: ensure safe owner dir per dir repair policy above (owner
  real dir `mode & 0o022 == 0` → chmod 0700; `dir_tightened=true` iff mode changed;
  group/world-writable/symlink/wrong-owner refused), create/repair owner lock per the
  single repair policy above (`lock_created=true` when absent; `lock_repaired=true` iff
  existing lock was invalid/corrupt — unreadable/over-permissive mode or owner symlink —
  and repaired; valid 0400 lock is normalized in place to 0600 with `lock_repaired=false`
  so `repaired_corrupt_state` is not inflated; owner regular any mode incl. 0400 →
  in-place chmod 0600 same inode; owner symlink unlink/recreate; refuse
  wrong-owner/directory/FIFO/special/symlink-parent/group-world-writable parent), retry
  `try_lock` exclusive with 25 ms sleep and 5 s deadline (timeout → error with fallback
  copy at CLI). Methods held under exclusive lock: `read_state`,
  `write_state(vault_path, enabled, now_ms)` (unconditionally writes requested state
  with new gen/nonce; state policy owned by caller), `init_enabled_if_uninitialized`
  (Uninitialized→write Enabled generation 1; Enabled→unchanged; Disabled/Corrupt→
  ActionUnavailable). CLI captures `prior_state = read_switch_state` before locking for
  repair reporting: `repaired_corrupt_state = prior_state == Corrupt || repair.
  dir_tightened || repair.lock_repaired` (valid 0400 lock normalization alone does not
  set it). Public convenience `write_switch_state`
  acquires StopExclusive then writes (tests/init use; never call while holding guard).
- Gate inode stability: `StopGate`/`StopExclusive` store lock fd metadata `(dev, ino)`;
  before any final commit decision (broker final gate, worker post-backend) call
  `StopGate::verify_path(vault_path) -> ConnectorResult<()>`: open `stop.lock` no-follow
  and fstat compare dev/ino; mismatch/unsafe/missing → fail closed `ActionUnavailable`.
  Tests replace/delete lock while shared gate held → final commit fails.
- Lock order: `stop.lock → SQLite store mutex`; `connectors.lock → stop.lock`; no path
  acquires `connectors.lock` while holding a shared stop gate. Link/`link_account`:
  precheck state/vault presence → `connectors.lock` → no-follow vault recheck →
  build+seal vault and compute catalog bytes **under `connectors.lock` only** (KDF, no
  stop lock) → fresh: acquire `StopExclusive`, recheck Uninitialized/Enabled+vault absent
  and write pre-sealed vault/catalog bytes (+ Enabled state when still Uninitialized)
  via strict raw atomic writes (no KDF/network), release; Enabled (vault present or
  absent): acquire shared `StopGate`, recheck Enabled/lock, write pre-sealed vault/
  catalog bytes (no KDF), release. Disable/enable: open host-only daemon first (host
  keystore KDF before any stop lock), then acquire `StopExclusive` and hold only across
  state read/write + daemon audited revocation + switch audit (no KDF/network); if
  disable host daemon open fails, still acquire guard and write Disabled state then
  return partial. Broker/grant create hold shared gate only for short filesystem/SQLite
  work (stop→store order); broker checkpoints 1–4 drop gate before plan/consume/execute;
  only checkpoint 5 holds shared gate across final rechecks/audits/slot decision. Grant
  create holds shared gate across the entire decision (insert/revalidation/audit). No
  path holds store then acquires stop lock. Worker startup/entry drops gate before vault
  KDF and reacquires+rechecks before bind/egress. Therefore no Argon2id/network runs
  under any stop lock. Vault ops still require 0700 connectors dir; directory 0755→0700
  repair occurs only in stop disable/enable transition guard (link precheck runs before
  it and fails 0755), while lock creation/repair can also occur during fresh-link
  `StopExclusive` initialization (dir already required 0700 by `connectors.lock`).

### 3.3 CLI commands and authority

- **Disable** (`connectors disable` / alias `emergency-stop`): human TTY only
  (`require_tty`), card + typed `yes` confirmation (because it permanently revokes
  grants; idempotent rerun still confirms). Card states: blocks every connector action
  in all daemons/workers for this data dir including legacy stub; revokes all active
  grant rows permanently (re-grant required after enable); accounts/vault/catalog stay;
  revoke/accounts/grants/sync/disable/enable remain; replaceable owner-owned corrupt
  regular/symlink state/lock is replaced, while directory/FIFO/special/wrong-owner/unsafe
  files require manual removal; local-only (provider credentials not revoked);
  old-binary residual.
  - Flow: TTY → card/confirm → capture `prior_state = read_switch_state`; **open
    host-only daemon first** (new `open_host_daemon` helper: `DaemonOptions::tcp_only()`
    + tcp transport, host `PEERGENT_PASSPHRASE` only; does not parse broker/reviewer/
    ACP/Postbox/connector env; host keystore KDF happens here **before** any stop lock) →
    acquire `StopExclusive` (bounded; repairs lock/dir; returns LockRepair); read state
    under lock; compute `repaired_corrupt_state` from prior/repair; if not already
    `Disabled`, write `Disabled` (new gen/nonce; already_disabled=false; if prior
    Disabled keep state/generation unchanged → already_disabled=true); hold exclusive
    guard across daemon revoke-all (all `revoked_at_ms IS NULL` rows atomic with
    per-grant audits) + switch audit; release. If host daemon open failed: still acquire
    guard and write Disabled state (unless already Disabled), release, return partial
    nonzero with old-binary/remove-passphrase/kill-process fallback; no DB/audit claimed.
    If already Disabled: still revoke residual active grants and audit switch with
    already_disabled=true; generation unchanged; repaired flag accurate.
  - Outcomes/exit:
    * state write fails → error nonzero, no DB/audit mutation claimed: pre-rename
      failure leaves prior state intact and prints exact fallback copy instructing
      remove/rename passphrase and kill worker/daemon processes; post-rename dir-fsync
      failure prints copy that state may already be Disabled and to rerun inspect/disable
      (still nonzero, no DB/audit success claim).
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
  - Disable/enable/revoke-account/revoke-grant/`grants` listing use `open_host_daemon`
    (host passphrase + identity/SQLite only; invalid connector/broker/reviewer/ACP/
    Postbox env does not block DB/audit/revocation/listing); disable works without
    connector passphrase/connector env; if host daemon can't open, disable state remains
    disabled + partial fallback. Revoke-account never calls `resolve_connector_env`
    eagerly (best-effort metadata card + lazy vault removal; invalid connector env shows
    "metadata unavailable" and still revokes grants/audits; if vault absent revocation
    completes unchanged by connector env); revoke-grant never calls it at all.
- **Enable** (`connectors enable` / alias `resume`): human TTY + card + typed `yes`
  **always** (including already-enabled; confirmation card explains no-op when already
  enabled; does not revoke grants). Card states grants are NOT restored; residual active
  grants will be revoked; pending plans invalidated; replaceable corrupt state/lock
  repaired (directory/special requires manual removal). Flow: TTY/confirm → capture
  `prior_state` → **open host-only daemon first** (if open fails return error, state
  unchanged, no lock held) → acquire `StopExclusive` (repair lock/dir) → read state under
  lock; compute `repaired_corrupt_state = prior_state == Corrupt || repair.dir_tightened
  || repair.lock_repaired`:
    * `Enabled` under repaired lock: no-op; do not revoke grants, do not change
      generation/nonce; audit `connector_switch_enabled {generation, grants_revoked:0,
      already_enabled:true, repaired_corrupt_state}` (true if lock/dir was repaired or
      prior effective state Corrupt); if audit fails return nonzero retryable error
      (rerun emits audit again without revoking new grants); success JSON
      `{"enabled":true,"already_enabled":true,"emergency_stop":"none","generation":N,
      "grants_revoked":0,"repaired_corrupt_state":bool}`.
    * `Disabled`/`Corrupt`/`Uninitialized` (not enabled): **hold exclusive guard**,
      revoke every row `revoked_at_ms IS NULL` atomically with per-grant audits using the
      already-open host daemon; if DB/audit fails → abort without enabling (state remains
      blocked; nonzero error); then write `Enabled` (new gen/nonce; all Uninitialized
      transitions use generation 1; repaired_corrupt true iff prior effective Corrupt/
      repair flag); audit switch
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
- **Check (`connectors check`)**: compute effective `connector_enabled` (`mode ==
  "vault_worker" && state == Enabled`, so configured + Enabled + lock healthy). If
  `!connector_enabled` (covers Disabled, Corrupt, lock unsafe, Uninitialized
  fresh/configured, Enabled-but-no-config) → **do not spawn worker**, JSON existing
  keys plus:
  `ok:false, worker_ready:false, vault_unlocked:false, accounts:0,
  error_code:"action_unavailable", enabled:false, switch_state:<raw state>` (for
  Enabled-no-config: enabled false, switch_state "enabled"); human output includes
  Mode/Switch/Enabled lines; return nonzero `CliError("action_unavailable")`. If
  effectively enabled → existing worker ping/check flow; Enabled+missing passphrase
  still spawns and returns vault_key_unavailable/vault_locked as existing; JSON adds
  `enabled:true, switch_state:"enabled"`; catalog error precedence unchanged.
- **Link**: allowed only per link-specific policy; link card existing + warning if
  pre-existing blocked/upgrade; JSON keys unchanged. Auto-init fresh link enabled as
  §3.1.
- **Grant**: `preview_connector_grant`/`create_connector_grant` blocked first →
  `DaemonError::ConnectorUnavailable("action_unavailable")`; CLI maps that exact code
  to `action_unavailable: connector action is unavailable`;
  `DaemonError::ConnectorRollbackFailed` in `run_grant` maps using the validated account
  argument to `connector_rollback_failed: connector grant rollback/audit incomplete; run
  'peergent connectors revoke-account <account>' or 'peergent connectors disable' to
  retry cleanup` (generic `connector_daemon_err` copy instead says run `peergent
  connectors grants` to identify the account, then `revoke-account <handle>` or
  `disable`; no dangling `<acct>`). CLI `run_grant` after
  argument validation (handle/action/ranges) and before TTY/`open_daemon` reads switch
  state + presence (`Disabled|Corrupt` or `Uninitialized` with vault/passphrase/env
  configured) → returns `action_unavailable` immediately (so blocked grant fails even
  with invalid/missing daemon env; PTY create also blocked before TTY). `--dry-run`
  also blocked. `grants` list/revoke allowed while blocked (both use host-only daemon;
  invalid connector/broker env does not block; `grants` listing passes best-effort
  validated connector presence—env-override passphrase path + force flag—to the host-only
  daemon so an env-override-only configured vault reports `vault_worker`/usable
  accurately); `revoke-grant` atomic store audit; on
  post-confirm daemon error CLI returns concrete retry copy
  (`...the grant may already be revoked; rerun peergent connectors revoke-grant <id> to
  retry the audit idempotently`) for non-not-found errors.
- `accounts`, `sync`, `grants`, `revoke-grant`, `revoke-account`, `disable`, `enable`
  allowed while blocked; `link`/grant preview+create/check fail closed. No MCP/web/
  AgentHandle mutation commands; status/doctor read-only display only.

## 4. Enforcement

**Shared `stop.rs` API (public in `peergent-connector`, exported from lib.rs):**
- `STOP_STATE_FILE_NAME="state.v1"`, `STOP_LOCK_FILE_NAME="stop.lock"`,
  `MAX_STOP_STATE_BYTES=512`, `STOP_LOCK_DEADLINE=5s`, `STOP_POLL_INTERVAL=250ms`.
- Single authoritative payload enum (same as §3.1, no wrapper/Copy):
  `#[derive(Clone, PartialEq, Eq)] pub enum ConnectorSwitchState { Enabled { generation:
  u64, nonce: String }, Disabled { generation: u64, nonce: String }, Uninitialized,
  Corrupt }` with manual `Debug` redacting nonce, `as_str()`, `is_enabled()`,
  `is_blocked(configured: bool)`, `generation()`, `nonce()`;
  `read_switch_state(vault_path) -> ConnectorSwitchState`; public
  `ParsedSwitchState { enabled, generation, nonce, changed_at_ms }` + redacted Debug;
  `parse_switch_state_bytes(bytes) -> Result<ParsedSwitchState, ()>`; path helpers
  `switch_state_path`, `lock_path_for_vault`, `connector_dir_for_vault`; presence/policy
  helpers `connector_path_present`, `connector_presence_configured(vault_path,
  passphrase_file, force)`, `link_blocked(vault_path, state)`.
- `StopGate { file, dev, ino }`: `try_shared(vault_path)`, `verify_path(&self,
  vault_path)`; `LockRepair { dir_tightened, lock_repaired, lock_created }`;
  `StopExclusive { file, dev, ino }`: `lock_for_transition(vault_path) -> (StopExclusive,
  LockRepair)`, `verify_path`, `read_state`, `write_state(vault_path, enabled, now_ms)`,
  `init_enabled_if_uninitialized`; convenience `write_switch_state(vault_path, enabled,
  now_ms)` (never called under held guard). All errors closed; no raw path/secret/nonce
  in Display/Debug (ActionUnavailable/Timeout/VaultCorrupt/Internal); tests hold gates
  to assert WouldBlock/deadline/inode replacement.

**Daemon (`daemon_connector.rs`, `broker.rs`, `agent.rs`)**
- Host-only daemon presence: additive `ConnectorPresence { vault_path, passphrase_file,
  force_configured }` + `DaemonOptions::with_connector_presence` (default None);
  `Daemon::connector_paths()` prefers `ConnectorRuntime`, then presence, else default
  vault/default passphrase/force=false. `open_host_daemon` for disable/enable/
  revoke-account sets no presence (no connector env parsing); `grants` listing **and
  `revoke-grant` card/listing** use a host-only daemon with best-effort resolved
  presence (valid env override path/force passed so env-override-only config reports
  `vault_worker`/usable accurately; invalid env falls back default presence and still
  lists; revocation succeeds regardless). No connector client/worker built.
- `connector_configured()` unchanged formula using shared presence helper; fresh read
  `connector_switch_state()` (returns Corrupt if lock unsafe/missing); `connector_blocked
  = state.is_blocked(configured)`; `connector_mode()` as §3.1; `connector_enabled()` =
  mode=="vault_worker" && state Enabled.
- `ConnectorDiagnostics` adds `connector_enabled: bool`, `switch_state: String`;
  compute configured/state/blocked/mode/enabled from one read; pass that captured
  `connector_enabled` flag into grant-list/count so `grants_active` is 0 whenever the
  reported `connector_enabled` is false (no second state read/transient mismatch).
- `ConnectorGrantView::new` adds `connector_enabled: bool`; `usable = integrity &&
  relationship_active && capability && status Active && connector_enabled`; lists pass
  effective enabled; `connector_grants_active` counts usable (0 blocked/off).
- Grant preview/create/`fresh_catalog_account`: blocked check first (fresh_catalog_account
  blocked first; preview/create blocked first → `ConnectorUnavailable("action_unavailable")`;
  stop dominates peer/validation/catalog errors). `create_connector_grant` acquires the
  shared `StopGate` and **holds it across the entire decision**: state check +
  `verify_path`, capturing the switch **epoch `(generation, nonce)`**; catalog/account
  validation; store insert commit using `create_connector_grant_audited` (atomically
  emits `connector_grant_superseded` for any superseded old row inside the same
  transaction, rollback on audit failure); `gate.verify_path(vault_path)`; fresh
  catalog/account/switch revalidation requiring state `Enabled` **with identical
  generation+nonce epoch**; store `finalize_connector_grant_created_audited` (one
  immediate SQLite tx atomically verifies the row still has `revoked_at_ms IS NULL` and
  appends `connector_grant_created`, returning false/no audit if already revoked or
  missing; audit failure rolls back that tx); return decision. Gate unavailable/busy/
  blocked (state not Enabled/lock unhealthy) → ActionUnavailable, no row. All work under
  the gate is filesystem/SQLite only (no KDF/network), preserving stop→store order;
  disable/enable exclusive waits for shared holders and then revokes any committed row.
  Revoke-account first pass may revoke the new row while create holds the shared gate
  (revoke-account does not take stop gate); the finalize tx detects inactive row and
  emits no created audit. Failure handling, all skipping success/created audit:
  - `verify_path` fails, catalog/account/switch revalidation fails (including epoch
    mismatch), or finalize returns false (row already revoked/missing): if row is still
    active, rollback via audited single-grant revoke; if already revoked, no extra
    revoke; the superseded old grant already has atomic `connector_grant_superseded`
    audit; return ActionUnavailable.
  - `finalize_connector_grant_created_audited` returns StoreError (audit failure):
    attempt audited single-grant rollback of the new row; if rollback succeeds return
    ActionUnavailable (no active new row, no created audit; rollback revoked audit
    exists); if rollback fails return `DaemonError::ConnectorRollbackFailed`.
  - Audit-trigger matrix: trigger on `connector_grant_created` only → create tx
    succeeds, finalize Err, rollback revoke audit succeeds → new row revoked+audited,
    old superseded audit preserved, no created audit, ActionUnavailable. Trigger on all
    audit inserts with no prior grant → create tx commits (no audit in tx), finalize
    Err, rollback revoke audit fails → `ConnectorRollbackFailed`, residual new row may
    remain active/usable until operator retry. Trigger on all audit inserts with prior
    active grant → create tx's superseded audit fails, tx rolls back (old grant remains
    active, no new row, no audit); daemon propagates store error (no rollback needed).
  - If any rollback revoke itself fails (DB/audit), return internal
    `DaemonError::ConnectorRollbackFailed` (CLI copy/account context above). Residual:
    the active row **may remain usable** if switch is Enabled, the account exists, and
    the lock is valid (e.g. created-audit failure with audit system down, or verify_path
    failure from lock replacement with rollback failure); operator must retry
    `disable`/`revoke-account` urgently — do not claim it is always unusable. When
    switch is disabled or the account was removed, the residual is unusable (worker
    account_not_found/stop) and retried revoke cleans it.
  - Audit ordering: on successful replacement, `connector_grant_superseded` is emitted
    inside the create tx **before** `connector_grant_created` from the finalize tx
    (previous daemon emitted created then superseded); documented/tests assert new
    order, consumers must not assume creation precedes supersession.
  - Tests cover: raw state toggle Disabled→Enabled with new generation/nonce while
    paused at the cfg(test) AfterInsertBeforeRevalidate hook (epoch mismatch rejected;
    no success/created audit; rollback; test-only raw write bypasses held gate),
    revoke-account/direct revoke during hook (finalize false; no extra revoke), lock
    inode replacement during create, created-audit trigger failure with and without a
    superseded prior grant, rollback failure -> ConnectorRollbackFailed + operator
    cleanup, channel-controlled concurrent StopExclusive wait (no indefinite hook wait),
    and real linearization (create holds gate/commits+audits, then disable acquires and
    revokes).
- `connector_worker_ping` blocked (or not enabled) → ActionUnavailable before touching
  client/spawn. Lists/revoke allowed blocked.
- Broker `ConsentAwareFreeBusy::query`: first policy (entry gate below is short
  check-and-drop):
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
  **checkpoints 1–4 are short check-and-drop**: acquire nonblocking shared `StopGate`,
  read state Enabled (and `verify_path`), then **drop immediately** before
  `client.plan`/store `consume`/`client.execute` (never hold gate across plan, consume,
  execute, worker network, or any await). 1 entry stop state/gate; 2 before
  `client.plan`; 3 after plan before `consume`; 4 after consume before `client.execute`
  (blocked/busy at 4: finish use Failed, audits failed/denied, action_unavailable). 5
  after execute **for both Ok and Err** acquire nonblocking shared `StopGate`, read state
  Enabled (broker does **not** check worker nonce; relies on DB grant revocation +
  state), call `gate.verify_path(vault_path)`, and **hold gate** through post-taint/turn/
  relationship/capability/grant refresh checks, `finish(Completed)`,
  `connector_action_used`/`broker_tool_used` audits, and slot-return decision; if gate
  busy/blocked/verify fails → mark use Failed (no refund), audit
  `connector_action_failed error_code:"action_unavailable"` + denied
  `action_unavailable`, drop gate before denial audits, return action_unavailable; if
  backend Err and still enabled → existing error path (finish failed, error code).
  Worker validates slot count inside its own post-backend gate before returning; broker
  keeps existing `MAX_FREEBUSY_SLOTS` check. Never used audits/no slots when stop wins.
  Tests with slow mock plan/execute + concurrent exclusive acquisition prove exclusive
  does not wait on plan/execute and completes within the 5 s deadline.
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
  * `create_connector_grant_audited(&mut self, actor, grant, expected_active_grant_id,
    now, audit_now) -> Result<CreateConnectorGrantOutcome, StoreError>`: same immediate
    create/supersede transaction as existing method; when an active grant is superseded,
    append `connector_grant_superseded` audit for the old grant inside the same tx before
    commit; audit failure rolls back create/supersede; no created audit here.
  * `finalize_connector_grant_created_audited(&mut self, actor, grant, now, audit_now)
    -> Result<bool, StoreError>`: one immediate tx; query active row; if exists and
    `revoked_at_ms IS NULL`, append `connector_grant_created` audit inside tx with
    existing keys **built from the queried committed row** (assert/ignore passed grant
    only as identity; audit reflects DB truth) and return true; if missing or already
    revoked return false/no audit; audit failure rolls back tx and returns Err (no row
    change).
  * `revoke_connector_grant_audited(&mut self, actor, grant_id, now, audit_now) ->
    Result<Option<(ConnectorActionGrant,bool)>, StoreError>`: update+audit same tx
    (`human_revoked`, newly_revoked flag). If grant exists and is already revoked, still
    append existing-style `connector_grant_revoked {newly_revoked:false, reason:null}`
    inside tx (preserves prior daemon idempotent audit semantics); not found → None/no
    audit. Audit failure rolls back any update.
  * Existing `revoke_connector_grants_for_account` stays for existing store tests
    (delegates non-audited) or wraps; no schema change.
- Daemon account revoke audits `connector_account_revoked {account_handle,
  grants_revoked}` after vault removal/absent; if audit fails retry emits 0.

**Worker (`worker.rs`)**
- Startup after validate_run_dir/read_token_file (token removed) and **before passphrase/
  vault reads**: acquire shared StopGate, read state under it, drop gate; must be
  Enabled else Err(ActionUnavailable), no socket bound, `cleanup_run_dir(&config)`
  called before return. Then read/decrypt vault (Argon2id KDF with **no stop lock
  held**). After decrypt, reacquire shared StopGate, re-read state + verify lock
  path/inode, and bind socket **while holding that shared gate**; if blocked/lock
  changed → drop gate, `cleanup_run_dir(&config)`, return ActionUnavailable (no socket/
  run-dir left); release gate after successful bind. Every early stop rejection after
  validate_run_dir calls `cleanup_run_dir` (token already removed). Startup KDF never holds stop
  lock; a disable racing during KDF either lands before recheck (startup aborts) or
  waits for the short bind gate then wins; worker per-request checks stop thereafter.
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
  cache/pending, drop slots/error, return ActionUnavailable; if Ok and enabled → perform
  worker slot-size validation **inside the post-backend gate/decision** before returning
  any slots (no frame on stop); if Err and enabled → return backend error. Tombstone remains on post-stop so replay after
  enable yields ReplayDenied; old pending IDs cleared/post-stop fail ActionUnavailable
  or ActionNotFound after enable as designed.
- Accept loop: every 250 ms while WouldBlock/idle, read state; if not enabled call
  `clear_if_stopped` (vault cache + pending only), keep process alive for deterministic
  ActionUnavailable; no exit. On enable, next request reloads vault.
- No protocol/frame/config change; update worker unit `test_state` to tempdir with
  seeded enabled state and nonce; contract tests link fresh auto-init enabled.

**Revocation hardening CLI/daemon**
- `revoke-account`: validate handle → `require_tty` → best-effort metadata card
  (`resolve_connector_env`/vault metadata errors are caught and shown as "metadata
  unavailable", never fail before confirm) → confirm → open host-only daemon (no
  `resolve_connector_env`/connector runtime); if open fails attempt vault removal if env/
  passphrase readable; return partial error (existing-style) explaining secret removed/
  not, grants not revoked, rerun; if daemon opens: revoke grants for account first
  (audited atomic) →
  attempt vault removal if vault exists (resolve connector env + passphrase lazily; if
  env invalid/missing/unreadable or removal fails record partial; if vault is absent no
  connector env is needed and revocation succeeds); if grants step errors still attempt
  vault removal; **whether vault removal
  succeeded or failed**, always run a second audited `revoke_connector_grants_for_account`
  pass after the vault-removal attempt to catch any grant committed before/around
  vault/catalog removal (total = first successful + second counts; each row audited once
  atomically). If vault removal failed or either revoke pass remains failed, return
  partial nonzero error (grants may be revoked/secret may remain; rerun is idempotent).
  If vault removed/absent and grants revoked, audit `connector_account_revoked
  {account_handle, grants_revoked: total}`; if audit fails return retry error (rerun
  audits 0); success print existing 4-key JSON `{revoked, already_revoked,
  account_handle, grants_revoked}`. Revoke allowed while blocked.
- `revoke-grant`: host-only daemon with best-effort resolved presence for card/listing
  (never `resolve_connector_env` eagerly; invalid env fallback default, no hard fail);
  store single-grant
  update+audit is one immediate transaction (audit failure rolls back update; no partial
  audit); daemon uses audited method (existing
  idempotent rerun emits `newly_revoked:false, reason:null`); CLI post-confirm daemon
  errors (non-not-found) append concrete retry copy; success JSON existing
  `{revoked:true, already_revoked:bool, grant_id}`. Retry revokes/audits once.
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
  types/fixtures/tests updated; no new mutation routes. `peergent-web/src/error.rs`
  `From<DaemonError>` maps `ConnectorRollbackFailed` to closed internal 500 (no detail
  leak) alongside existing internal variants.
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
- Grant-create rollback failure residual may remain active/usable when switch is Enabled,
  account exists, and lock is valid (e.g. audit failure); operator retry disable/
  revoke-account cleans; successful replacement audit order is superseded then created.
- `connector_account_revoked` retry after audit failure emits `grants_revoked:0` while
  per-grant revocation audits already exist atomically; account event count is not a
  cumulative historical total on retry (documented residual).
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
  accepts, writer tightens owner 0755/0750/0500→0700 (0700 unchanged dir_tightened=false);
  group-writable parent refused; in-place chmod 0600 preserves inode for 0000/0400;
  cfg(test) injectable post-rename dir-fsync failure returns error while new state may
  be visible; atomic temp
  cleanup/rename/fsync failure old state intact; generation+nonce change, overflow error;
  exclusive lock waits bounded on held shared gate/timeout; shared gate WouldBlock/busy;
  corrupt regular/symlink repair; dir refusal; nonce absent from Debug/errors.
- **Vault/link:** fresh link with passphrase present + env override auto-inits enabled;
  pre-existing vault no state link blocked action_unavailable before decrypt; deleted
  state after link => daemon mode disabled/blocked; dangling vault symlink not fresh;
  concurrent disable vs link (barrier) cannot re-enable; state write failure leaves
  Uninitialized+vault blocked (pre-rename state failure) and post-rename dir-fsync
  failure returns error with state possibly Enabled (inspect/sync before retry);
  human enable with no vault then link succeeds keeping
  generation/nonce; concurrent enable vs fresh link recheck writes without state change
  or fails ActionUnavailable with retry succeeding; 0755 dir fresh+existing link fail
  until stop repair/chmod; existing link/revoke/mixed tests pass; catalog/audit/CLI JSON
  canaries.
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
  first; create-vs-disable barrier (shared gate held through insert/finalize; exclusive
  channel-controlled waits then acquires/revokes; real linearization create success then
  disable revokes; inverse sees disabled); create epoch capture: raw Disabled→Enabled new
  gen/nonce toggle at AfterInsertBeforeRevalidate hook → epoch mismatch, no success/
  created audit, rollback, grant not active; revoke-account/direct revoke during hook →
  finalize false/no extra revoke; lock-inode replacement during create; created-audit
  trigger failure with and without superseded prior grant → no active new row, no
  created audit, prior superseded audit retained, rollback revoked audit (or
  ConnectorRollbackFailed when rollback audit also blocked) + CLI nonzero/retry copy;
  audit order superseded then created on success; rollback failure residual may remain
  usable until operator retries disable/revoke-account; list active/
  usable false/count 0; revoke allowed blocked; broker entry/plan/consume/execute/final
  checkpoints via mock writing state in plan/execute and unit seam for consume boundary;
  slow mock plan/execute + concurrent exclusive completes within 5 s (gates 1–4 dropped);
  post-execute Ok+Err stop discards and marks failed/no used audit; inode replacement at
  post-gate fails; stub final recheck explicit disabled denies PanicFreeBusy; env override
  can't bypass; disable revokes paused/downgraded/expired/exhausted rows; enable no-op
  doesn't revoke new grant; enable aborts if residual revoke fails.
- **Store:** audited revoke methods + create_connector_grant_audited +
  finalize_connector_grant_created_audited atomic grant+audit per row (audit failure
  rolls back all/create+supersede/finalize tx), exact rows predicate `revoked_at_ms IS
  NULL`, finalize false on missing/revoked no audit, retries 0, existing test preserved;
  no schema/epoch change.
- **CLI:** new `connectors_stop.rs` isolated: non-TTY disable/enable rejected no
  mutation; disable card+typed yes decline no marker; aliases emergency-stop/resume
  accepted/help shown; invalid connector/broker env does not block disable/grants/revoke;
  grants listing with vault absent + valid env-override passphrase + Enabled reports
  vault_worker/usable accurately;
  disable card copy honest for dir/special; success state 0600/JSON/audit/
  idempotent rerun revokes residual audits already_disabled; disable no vault/passphrase
  works; genuinely refused state-write (0777/symlink parent/directory destination)
  fallback nonzero no DB; daemon/DB/audit fail partial nonzero
  state disabled; enable card+typed yes/no restore/revokes residual/idempotent no-op not
  revoking new grant/repairs corrupt+lock; enable audit fail retry; check all switch
  states/configured combos no-spawn/JSON/error; link fresh vs existing blocked; grant
  dry-run/create blocked pre-TTY/daemon; accounts/sync/grants/revoke allowed; revoke-
  account grant-first/daemon unavailable fallback/grants failure still removes vault/
  second revoke pass (including vault-removal-failure path)/idempotent JSON; invalid
  connector env revoke-account still revokes grants (partial if vault remains; success if
  vault absent); revoke-grant retry copy/host-only + env-override presence card;
  status/doctor fields/warnings; no canary/nonce/path leaks.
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
