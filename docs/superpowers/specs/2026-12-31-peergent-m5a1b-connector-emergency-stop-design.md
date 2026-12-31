# Peergent M5A1b — Connector Emergency Stop & Revocation Hardening Design

**Status:** design v1 for independent security + builder review (branch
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
model/DPoP/live-spike (documented as open decisions in ROADMAP/design notes, not
implemented here).

## 2. Goals / non-goals / constraints

**Goals**
- Persisted, fail-closed, human-only global connector emergency stop
  (`connectors disable`, alias `emergency-stop`; `connectors enable`, alias `resume`)
  that blocks every connector action across daemon, broker, worker, CLI check, and
  direct worker socket use, without deleting accounts/vault/catalog.
- Disable **permanently revokes all active connector action grants**; enable never
  restores grants (re-grant required). A compromised/suspended grant cannot silently
  resume; old binaries honor revoked DB rows even if they ignore `state.v1`.
- Worker checks stop state at startup and every request, clears decrypted vault cache
  and pending plans while stopped, rejects pre-stop pending IDs after re-enable via
  switch nonce, and gates post-backend result return with a shared lock.
- Daemon broker gates stop state at entry, before plan, before consume, before execute,
  and inside a shared-lock final commit gate; removes legacy stub fallback while stop is
  engaged/corrupt or while configured without an enabled switch; reports truthful
  status (`connector_mode="disabled"`, `connector_enabled`, `switch_state`).
- Harden `revoke-account`: revoke DB grants first (atomic exact-row result + per-grant
  audit), then remove vault secret; preserve fail-safe secret removal when daemon/DB is
  unavailable and keep existing CLI JSON keys; idempotent retries.
- Additive read-only status/doctor fields in CLI/MCP/web; no MCP tools/web mutation
  routes added. Update docs and tests; no schema/epoch/protocol/error-vocabulary changes.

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
- State lives beside vault: `<connectors>/state.v1`, derived from `vault_path.parent()`,
  independent of `PEERGENT_CONNECTOR_PASSPHRASE_FILE`. 0600 owner-only regular file in
  owner-owned non-group/world-writable directory; atomic write+fsync; strict versioned
  JSON ≤512 bytes; no path/nonce/secret in logs/audit/status.
- No new dependencies; reuse `serde_json`, `sha2`, `rand`, `rustix`/`fs2`-free `flock`
  via existing `rustix::fs` feature already used by vault lock, and existing atomic/fs
  helpers where visibility allows. All new code no `unsafe`.

## 3. State model and semantics

### 3.1 File format

`<connector_dir>/state.v1`, strict JSON:

```json
{"version":1,"enabled":false,"generation":3,"nonce":"<64 lower-hex>","changed_at_ms":1767225600000}
```

- `version == 1`, `generation >= 1`, `nonce` 64 lowercase hex (32 random bytes),
  `changed_at_ms > 0`; extra/missing fields rejected; compact or whitespace JSON both
  accepted (not secret), but bounded; raw ≤512 bytes.
- Every transition (enable/disable) increments `generation` from previous valid state
  (or 1 if absent/corrupt) and writes fresh random `nonce`; nonce invalidates worker
  pending plans across disable→enable.
- A lock file `<connector_dir>/stop.lock` (0600, owner, regular, no symlink) is created
  by state initialization/transitions. Exclusive lock held while changing state;
  daemon/worker final gates take **non-blocking shared** lock: `WouldBlock` means a
  transition is in progress → fail closed `action_unavailable`. If lock file is missing/
  unsafe while state is enabled, gates fail closed until human enable/disable repairs.
- Reader result (closed enum, public in `peergent-connector`):
  - `Enabled { generation, nonce }` → `"enabled"`
  - `Disabled { generation, nonce }` → `"disabled"`
  - `Uninitialized` → `"uninitialized"` (state file absent; connectors dir absent or safe
    owner dir; **no** vault/passphrase/state config)
  - `Corrupt` → `"corrupt"` (any unsafe/unreadable/invalid state or unsafe parent dir)
- Effective policy:
  - `Disabled` or `Corrupt` → **blocked always** (even with no vault/passphrase; no
    legacy stub fallback).
  - `Enabled` → configured ⇒ normal `vault_worker`; not configured ⇒ `off` (fresh/no
    vault; legacy stub allowed only here).
  - `Uninitialized` → configured ⇒ **blocked fail-closed** (pre-M5A1b vaults require
    explicit human `connectors enable`; upgrade note); not configured ⇒ `off` legacy
    stub unchanged.
  - `PEERGENT_CONNECTOR_PASSPHRASE_FILE`/`force_configured` never overrides blocked
    state and never relocates the state file.
- Parent directory read checks: missing → `Uninitialized` if state absent (reader must
  not create); existing parent must be real dir, owner euid, not group/other-writable
  (`mode & 0o022 == 0`); state file opened `O_NOFOLLOW|O_NONBLOCK`, fstat regular,
  owner, `mode & 0o077 == 0`, bounded read; any failure `Corrupt`. Writers require/
  create 0700 directory; atomic temp `O_EXCL` 0600 + fsync + rename + dir fsync under
  exclusive `stop.lock`; cleanup temp on failure. No marker deletion bypass: deleting
  state with configured vault yields `Uninitialized` blocked.
- **Fresh-link initialization:** `link_account` on a **brand-new vault** (vault file
  absent) with `Uninitialized` switch initializes `Enabled` state (generation 1, fresh
  nonce) as part of the locked link operation; if state `Disabled`/`Corrupt` or
  `Uninitialized`+existing vault, `link_account` fails `action_unavailable`. Thus fresh
  onboarding and existing link-based tests remain functional, while pre-existing
  unconfigured vaults fail closed until explicit enable. CLI `connectors link` checks
  effective blocked state before mutation; card notes upgrade/enable requirement.
- State writes/repairs by CLI only; daemon/worker never write. Corrupt state can be
  repaired only by human TTY `disable` (rewrite disabled) or `enable` (after typed
  confirmation; removes invalid regular/symlink file, refuses directory/unsafe parent).

### 3.2 CLI commands and authority

- `peergent connectors disable` (visible alias `emergency-stop`), human TTY only
  (`require_tty`), card + typed `yes` confirmation (because disable now permanently
  revokes grants; idempotent rerun still confirms/checks residual grants). Card states:
  blocks all connector actions in all daemons/workers for this data dir (including
  legacy stub), revokes all active grants permanently (re-grant required after enable),
  accounts/credentials stay sealed, revoke commands remain available, corrupt state will
  be replaced, local-only (provider credentials not revoked).
  - Order under exclusive `stop.lock`: (1) if not already Disabled/Corrupt, atomically
    write Disabled state with new generation/nonce (if already Disabled keep existing
    state/no rewrite; if Corrupt replace with Disabled); (2) open daemon, atomically
    revoke all active grants (per-grant audit), audit `connector_switch_disabled
    {generation, grants_revoked, already_disabled}`; (3) if daemon/DB/audit fails after
    state write, exit non-zero with explicit partial copy; state remains disabled and
    rerun is idempotent; (4) if state write fails, exit non-zero with fallback
    instruction (remove/rename passphrase) and no mutation.
  - JSON unchanged keys? New command JSON:
    `{"disabled":true,"already_disabled":bool,"emergency_stop":"disabled","generation":N,"grants_revoked":M,"audit_recorded":bool}`.
- `peergent connectors enable` (visible alias `resume`), human TTY only + card + typed
  `yes`. Card states grants are NOT restored, residual active grants will be revoked
  now, pending worker plans invalidated, accounts/vault retained.
  - If state already Enabled: no-op JSON `{"enabled":true,"already_enabled":true,
    "emergency_stop":"none","generation":N,"grants_revoked":0,"audit_recorded":null}`
    and **must not revoke grants created since enable**.
  - Otherwise: open daemon, revoke any residual active grants (must succeed or abort
    without enabling), then under exclusive `stop.lock` write Enabled state (new gen/
    nonce; repair Corrupt regular/symlink), ensure `stop.lock` exists/0600, audit
    `connector_switch_enabled {generation, grants_revoked, repaired_corrupt_state}`;
    if state write fails after grants revoked, error; retry safe. If daemon cannot open/
    revoke, leave state blocked and error (human can fix DB or continue with revoke).
  - JSON `{"enabled":true,"already_enabled":false,"emergency_stop":"none",
    "generation":N,"grants_revoked":M,"audit_recorded":bool}`.
- Audit events new closed literals `connector_switch_disabled`/`connector_switch_enabled`
  (no paths/nonces/secrets); grant revocation audit events reuse existing
  `connector_grant_revoked` reason `"human_revoked"` (DB reason existing enum value);
  broker/action denial reason uses frozen `action_unavailable` (no new closed code).
- `connectors check`: if blocked, do **not** spawn worker; output existing JSON keys
  plus `enabled:false`, `switch_state`, `ok:false`, `worker_ready:false`,
  `vault_unlocked:false`, `accounts:0`, `error_code:"action_unavailable"`, exit
  non-zero. If enabled, existing behavior plus `enabled:true`, `switch_state:"enabled"`.
- `connectors grant --dry-run`/create and `link` blocked with `action_unavailable`
  before vault/daemon mutation; `sync`, `accounts`, `grants`, `revoke-grant`,
  `revoke-account`, `disable`, `enable` remain allowed while disabled. `accounts`/
  `grants` remain readable metadata; `grants` shows `usable:false`/count 0 while
  blocked (grants normally revoked by disable; residual rows fail closed).
- No MCP/web/AgentHandle mutation commands; status/doctor read-only display only.

## 4. Enforcement

**Shared module** `peergent-connector/src/stop.rs`: constants, `ConnectorSwitchState`,
path helpers, `read_switch_state`, `read_switch_state_for_connector_dir`,
`write_switch_state`, `initialize_enabled_if_new_vault` helper, `StopGate`
(shared non-blocking lock), exclusive transition lock, outcomes/errors without
secrets. Exported public functions for CLI/daemon/worker. Filesystem ownership/mode/
nofollow/atomic rules per §3.

**Daemon (`daemon_connector.rs`, `broker.rs`)**
- `connector_switch_state()` fresh read; `connector_blocked()`; `connector_mode()`:
  `"disabled"` when blocked (Disabled/Corrupt, or Uninitialized+configured), else
  `"vault_worker"` if configured, else `"off"`; `connector_enabled()` bool.
- `ConnectorDiagnostics` adds `connector_enabled: bool`, `switch_state: String`
  (`enabled|disabled|uninitialized|corrupt`); `grants_active` 0 when not enabled.
- Broker `ConsentAwareFreeBusy::query`: stop gate first. If blocked, deny
  `LlmError::ToolDenied("action_unavailable")`, audit `broker_tool_denied` +
  `connector_action_denied` with existing keys (reason `action_unavailable`,
  grant_id null); never call legacy stub. If not configured and state Enabled/
  Uninitialized → legacy path unchanged. If configured and Enabled → existing
  connector flow.
- `query_connector` checkpoints: entry, before plan, after plan/before consume, after
  consume/before execute, and post-execute shared-lock final gate around rechecks +
  `Completed` + audit; any stop/busy gate → mark consumed use failed (no refund), audit
  failed/denied closed, return `action_unavailable`, never slots; no
  `connector_action_used`/`broker_tool_used`.
- `fresh_catalog_account`, `preview_connector_grant`, `create_connector_grant`: blocked
  → `DaemonError::ConnectorUnavailable("action_unavailable")`; CLI maps to
  `action_unavailable: connector action is unavailable` (no `connector_unavailable`
  prefix split). Preview blocked (no read-only preview while stopped).
- `list_connector_grants`/`list_all_connector_grants`: allowed; pass enabled flag to
  `ConnectorGrantView::new` so `usable=false` when not enabled; status may stay
  `"active"` if residual. `connector_grants_active` counts only enabled usable.
- `revoke_connector_*` always allowed while blocked. `connector_worker_ping` returns
  `ActionUnavailable` without spawning when blocked.
- New `audit_connector_switch_disabled/enabled` helpers; add
  `revoke_all_connector_grants` atomic account/store helper for disable/enable; harden
  account revoke method to return exact revoked rows.

**Worker (`worker.rs`)**
- Startup after run-dir/token-file validation, **before passphrase/vault reads**:
  require `Enabled`; otherwise return `ActionUnavailable` (run_worker_cli prints
  closed code; no socket bound).
- `handle_request`: token check first, then `ensure_not_stopped()`; blocked clears
  vault cache and pending plans, returns `ActionUnavailable` for Ping/Plan/Execute.
- Plan stores current `nonce` in `PendingAction`. Execute: top stop check; after vault/
  account/revision check re-read state + nonce match (pre-backend); after backend
  returns acquire non-blocking shared `StopGate`, re-read state Enabled + nonce match,
  release only after deciding; blocked → clear cache/pending, drop slots, return
  `ActionUnavailable` (pending already removed/tombstoned; no slot frame). Expiry/
  replay/account-not-found semantics unchanged.
- Accept loop every 250 ms (on WouldBlock/idle) reads state; if blocked clears vault
  cache and pending without exiting (worker stays available for deterministic
  `action_unavailable`; after enable reloads on next request; old pending IDs return
  `action_not_found`). `pending`/`expired`/`tombestones` bounds unchanged.
- No protocol/frame/config change; tests' `WorkerConfig` unchanged.

**Revocation hardening (`connector_store.rs`, `daemon_connector.rs`, CLI)**
- `revoke-account`: after TTY/card/confirm, open daemon and revoke all grants for the
  account **first** (new store method returns exact rows transitioned in one immediate
  transaction; per-grant audit emitted for each), then remove vault account + rewrite
  catalog if vault/passphrase readable. If daemon unavailable, still remove vault
  secret and return non-zero partial copy; if vault removal fails after grants revoked,
  return non-zero partial copy; retries idempotent and existing JSON keys unchanged
  (`revoked`, `already_revoked`, `account_handle`, `grants_revoked`). Account revoke
  allowed while stopped. Worker cache invalidation already digest-based; add tests
  plan→revoke→execute fails `account_not_found` without backend call and ping count
  drops.
- `revoke-grant` stays immediate DB+audit; if audit fails after DB commit, error copy
  tells operator rerun idempotently to retry audit (no rollback; existing JSON keys
  preserved).

## 5. Status / surface additions and compatibility

- CLI `status`: add `connector_enabled`, `connector_switch_state`; `connector_mode`
  may be `"disabled"`.
- CLI `doctor`: `connectors` diagnostics add `connector_enabled`, `switch_state`;
  warnings for disabled/corrupt/uninitialized-configured; no paths/nonces.
- MCP `peergent_status`: add `connector_enabled`, `connector_switch_state`; still
  exactly six tools; `AgentHandle` read-only `connector_status()` adds
  `enabled`/`switch_state` fields (no mutation).
- Web `/api/status`: camelCase `connectorEnabled`, `connectorSwitchState`; doctor
  `connectors` adds `connectorEnabled`, `switchState`; doctor warning/check treats
  blocked switch as warn; System page shows Stopped/Disabled vs Enabled; AuditSummary
  labels new switch events; no new mutation routes.
- `ConnectorGrantView.usable` false when switch not enabled; `connector_grants_active`
  0; store grant caps/counts unchanged.
- Backward compatibility: old binaries ignore `state.v1` and new status fields; DB
  schema/epoch unchanged; grants revoked on disable are honored by old code; document
  mixed-version residual and pre-existing vault upgrade (`connectors enable` required
  with re-grant; old state absent = fail closed).

## 6. Security / transparency residuals (must be documented)

- Same-UID attacker can read/write vault/passphrase/state/lock, drive PTY, or ptrace;
  fail-closed state protects against accidental deletion/corruption and old-grant reuse
  after disable, not a same-UID boundary.
- Old binaries ignore `state.v1`; if both daemon+worker are old they may execute until
  grants are revoked (disable's DB step) or passphrase removed. Never mix pre-M5A1b
  binaries after engaging stop; disable rerun/removal fallback documented.
- In-flight egress already on the wire when disable lands may reach provider (bounded
  timeouts); results discarded, use failed/no refund.
- Local disable/revoke does not revoke provider-side credentials (CalDAV app password
  remains; rotate manually). Remote provider revocation deferred to OAuth slice with
  local-first contract; disable does not unlock vault to call provider.
- Fresh installs with no vault/passphrase keep legacy synthetic stub unless explicit
  Disabled/Corrupt state; configured vaults require enabled state. Upgrade of existing
  vaults requires human `connectors enable` + new grant (documented).
- No external audit/live bug bounty claim; M5 remains incomplete; no tag.

## 7. Test matrix / acceptance

- **State module unit:** parse valid enabled/disabled; rejected bad version/JSON/
  unknown/oversize/non-hex nonce/generation 0; symlink/FIFO/dir/wrong owner/mode/
  parent perms → Corrupt; absent → Uninitialized; atomic temp cleanup/rename; exclusive
  lock vs shared gate WouldBlock; transition increments generation/new nonce; repair
  corrupt via disable/enable; state write failure no partial.
- **Vault/link:** fresh link auto-inits enabled; pre-existing vault no state link fails
  action_unavailable; existing vaults with state enabled link works; mixed vault tests;
  catalog/audit/CLI JSON canaries; old vault v1 compatibility; no changes to DB schema.
- **Worker:** startup blocked/corrupt/uninitialized fails ActionUnavailable no socket;
  plan→disable→execute ActionUnavailable no backend; plan→disable→enable→execute
  ActionUnavailable/action_not_found (nonce/pending cleared); ping blocked; idle poll
  clears cache+pending; slow backend post-stop drops slots + ActionUnavailable and keeps
  tombstone; direct socket valid token blocked; enabled normal plan/execute/replay/
  expired unchanged.
- **Daemon/broker:** mode transitions off/vault_worker/disabled; diagnostics/status
  fields; configured + uninitialized/disabled/corrupt denies before store/worker;
  explicit disabled with no vault denies stub; broker checkpoints plan/consume/execute/
  final race discard slots + fail use + no used audit; stop dominates taint/grant errors
  at entry; grant preview/create blocked; list usable false/count 0; revoke grant/
  account allowed; env override cannot bypass; enable requires no residual grants
  restored.
- **CLI:** non-TTY disable/enable rejected no state; decline no mutation; disable TTY
  card/typed yes/JSON/idempotent/corrupt replace; audit best-effort success; partial DB
  failure nonzero state disabled; enable card/typed yes/no restore/revokes residual/
  idempotent no-op doesn't revoke new grants/repair corrupt; link/grant blocked
  action_unavailable; check blocked no worker spawn wrong passphrase safe; sync/
  accounts/grants/revoke allowed; revoke-account grant-first ordering + daemon
  unavailable fallback + vault failure partial + idempotence; canary sweeps.
- **Store/revocation:** exact rows + per-grant audit once; retries 0; worker cache
  invalidation plan→revoke→execute; JSON keys preserved.
- **MCP/web/frontend:** additive status/doctor fields, warnings, labels, types, e2e;
  six tools unchanged; no mutation routes; canary/path leak tests.
- **Seeded/fuzz:** add state JSON parser seeded malformed cases to connector_malformed
  (or unit seeded loop), no panic/no secret leak.
- **Gates:** fmt; clippy workspace local + `+1.101.0`; debug+release workspace tests;
  fuzz build; web frozen install/typecheck/test/build/e2e; assets fallback/real; adapter
  smoke; check_links; cargo deny; test-support absent; rusqlite versions; eval seed
  invariants; diff check; no added unsafe; clean tree; independent reviews APPROVE;
  PR/CI green; no tag/merge without owner.
