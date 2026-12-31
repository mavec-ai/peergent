# Peergent M4 Phase 1.5 — Linux sandbox availability, containment, and Phase 1b decision (design)

**Status:** implemented design for M4 Phase 1.5 (2026-12-30), after Phase 1 (`f3ad4f6`); see Completion evidence in the plan and red-team report §9
**Branch:** `m4-security-hardening`
**Scope:** close Phase 1 operability and resource-containment residuals without
changing protocol v3, store schema v9, MCP five tools, or the Phase 0 send policy:
1. make the strict `bwrap` sandbox usable on stock Ubuntu 24.04 without weakening
   the host userns sysctl, with an idempotent admin/CI setup and honest doctor state;
2. enforce per-run CPU/memory/PID limits and size-capped writable tmpfs workspaces
   (no host-backed writable workspace), failing closed when containment is unavailable;
3. explicitly park the macOS Apple Containerization microVM backend (Phase 1b) for
   M4 with entry criteria, not a rushed backend in this phase.

**Non-goals:** no regex-language expansion or ML classifier in core (deferred by
user decision; structural send authorization remains the boundary); no macOS ACP
backend; no protocol/schema/MCP change; no TLS MITM/DLP/connector vault.

## 1. Intent and why

Phase 1 Linux isolation is strong, but two product residuals were left:
- Stock Ubuntu 24.04 `bubblewrap` 0.9.0 has no AppArmor profile; with default
  `kernel.apparmor_restrict_unprivileged_userns=1`, `bwrap` fails and ACP is
  unusable unless an admin globally disables the sysctl (not acceptable).
- A hostile harness can consume CPU/RAM, fork/thread until timeout, or write
  unbounded data into the host-backed workspace; `timeout`/process-group cleanup
  bounds lifetime but not resources.

Phase 1.5 closes both with admin-actionable availability and kernel containment,
and records the macOS decision so the scope of M4 is explicit.

## 2. Decisions and approaches

### 2.1 Linux availability: minimal AppArmor profile (chosen)

Verified in Colima Ubuntu 24.04.4 (kernel 6.8, bubblewrap 0.9.0, AppArmor 4.0.1):
with `kernel.apparmor_restrict_unprivileged_userns=1` and this profile loaded,
all 3 `sandbox_escape` E2E tests pass; a copied `bwrap` in `/tmp` and
`unshare -Ur` still fail:

```
abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
```

- Unconfined-flag is required so bwrap itself is otherwise unrestricted; the
  rule only grants userns to the `/usr/bin/bwrap` path. A stricter upstream
  `bwrap-userns-restrict` profile also worked, but is GPL text not vendored here;
  if an admin/distro already has `/etc/apparmor.d/bwrap-userns-restrict`, the
  installer uses it rather than adding a conflicting `bwrap` profile.
- `flags=(enforce)`-style child profiles with only `userns,` break bwrap's loader;
  do not use.
- The profile is an explicit admin/CI action, never auto-installed by Peergent
  and never accompanied by a sysctl write. Installer
  `scripts/install-bwrap-apparmor.sh` runs as root, verifies `/usr/bin/bwrap` is
  a canonical, regular, root-owned, non-group/world-writable executable (not a
  symlink to a user-writable target), uses fixed tool paths, and probes that
  exact executable as the invoking unprivileged user (`SUDO_USER`, fallback
  `nobody`). State table:
  - unprivileged probe already works → exit 0 without changes;
  - sysctl not `1`/absent → clear non-AppArmor explanation, exit 1, never write sysctl;
  - AppArmor unavailable/parser missing → fail closed with message;
  - `/etc/apparmor.d/disable/{bwrap-userns-restrict,bwrap}` exists → refuse
    and tell admin to remove the disable link first (doctor also reports `disabled`
    before checking `present`);
  - existing `/etc/apparmor.d/bwrap-userns-restrict` or `/etc/apparmor.d/bwrap`:
    identical profile → reload with `apparmor_parser -r` and re-probe; differing
    existing file → refuse and explain (never overwrite); missing → write
    atomically (0644 root:root), pre-validate (`apparmor_parser -Q`/temp load),
    load with `apparmor_parser -r` (not `systemctl reload`, which can no-op in
    containers), re-probe; if first-install load/probe fails, unload and remove
    only the file the script created (rollback), then fail loudly.
  Removal unloads while the file still exists (`apparmor_parser -R file && rm file`).
- Doctor adds `apparmor_bwrap_profile` with closed values
  `not_applicable|absent|disabled|present` derived from `/etc/apparmor.d` file
  state only (non-Linux omits the field; a profile loaded from outside
  `/etc/apparmor.d` can read `absent` while the probe passes); the real
  unprivileged bwrap probe remains authoritative (root bypasses the restriction
  and `aa-status` is root-only). Remediation differs for
  absent/disabled/present-but-ineffective and mentions that the shipped profile
  attaches only to `/usr/bin/bwrap`. Never suggests sysctl=0.
- CI pins the main Linux test job to `ubuntu-24.04` (current `ubuntu-latest` is
  no longer 24.04), installs `bubblewrap`/`apparmor` if missing, asserts sysctl
  is `1` and baseline unprivileged bwrap fails before installation, runs the
  installer twice (idempotence), enables linger and starts `user@UID.service`,
  waits for `/run/user/UID/systemd/private`, exports `XDG_RUNTIME_DIR`, retries
  a full-property `systemd-run --user --scope` probe, and later verifies doctor
  reports `available=true/reason=ok/containment.enforced=true`; no skip env.

Alternatives rejected: global sysctl=0 (weakens host policy); setuid bwrap
(root install and availability risk); copying GPL restrict profile;
auto-elevating from Peergent (violates least privilege).

### 2.2 Resource containment: systemd user scope + tmpfs workspace (chosen)

Measured on Ubuntu 24.04 VM (systemd 255, cgroup v2, 4 CPU/4 GiB):
`systemd-run --user --scope` takes ~4 ms median, enforces properties immediately,
propagates raw exit codes, and owns all descendants (including `setsid`):
- `MemoryMax` + `MemorySwapMax=0` + `OOMPolicy=kill` kills the whole scope on
  OOM; without `OOMPolicy=kill` a child allocator can die while parent survives.
- `CPUQuota=25%` throttles aggregate CPU across the scope (~4x wall).
- `TasksMax` maps to `pids.max` and counts threads/tasks; bwrap/relay/harness
  descendants are included.
- `RuntimeMaxSec` is a manager-side backstop even if the client is SIGKILLed;
  `TimeoutStopSec=1`, `KillMode=control-group`, `--collect` prevent leftovers.
- Scope mode needs only `XDG_RUNTIME_DIR=/run/user/<uid>` (private socket; no
  session D-Bus daemon); service mode/bus is not required. Direct cgroupfs writes
  fail from SSH/daemon scopes outside the delegated user subtree; `prlimit` alone
  is per-process/per-UID and cannot cap aggregate RSS or PIDs.

Chosen architecture:
- Resolve fixed `/usr/bin/systemd-run` and `/usr/bin/systemctl` (with `/bin`
  symlink; no PATH lookup), require cgroup v2 `/sys/fs/cgroup/cgroup.controllers`
  and memory/cpu/pids controllers, and run a real scope probe. Probe layering is
  explicit so failures keep the right remediation:
  (a) direct bwrap capability probe (userns/AppArmor/seccomp attribution),
  (b) scope + property probe with `/usr/bin/true` (containment only),
  (c) combined bwrap-under-scope probe. Precedence: bwrap missing → `bwrap_missing`;
  direct bwrap failure → existing bwrap/AppArmor reason (if containment also fails,
  append containment remediation/detail); direct pass + containment fail →
  `containment_unavailable`; both pass + combined fail → `probe_failed` with both
  checks in detail/remediation. Overall `available=false` on any failure; ACP
  fails closed before workspace/proxy/harness. No production degraded fallback.
- Launch command is `systemd-run --user --scope --quiet --collect
  --unit=peergent-acp-<uuid>.scope -p MemoryMax=... -p MemorySwapMax=0
  -p CPUQuota=...% -p TasksMax=... -p OOMPolicy=kill -p KillMode=control-group
  -p RuntimeMaxSec=ceil(timeout)+5 -p TimeoutStopSec=1 -- <bwrap args>`.
  Environment is cleared; only `XDG_RUNTIME_DIR=/run/user/<uid>` is set for the
  wrapper. `SandboxLaunch.env` carries this explicit environment for callers.
- On timeout/cancel/drop, the runtime kills the scope with
  `systemctl --user kill --kill-whom=all --signal=SIGKILL <unit>` (fallback
  `--kill-who=all` for older systemd) in addition to process-group cleanup;
  `ScopeHandle` cleanup is unconditional on every teardown path (including
  child-reaped normal exit and Drop before any state early-return), bounded
  (~500 ms deadline, kill/reap on hang), idempotent, env-cleared with explicit
  `XDG_RUNTIME_DIR`, and `--collect` lets failed scopes disappear. A hard client
  crash leaves `RuntimeMaxSec=ceil(timeout)+5 s` as the manager-side orphan
  backstop (not immediate cleanup).
- Writable workspace is **tmpfs only**:
  - `--size <workspace> --tmpfs /workspace`, dirs for `home/`, `home/.local/...`,
    `home/.config/...`, `work/`, `tmp/`; `--size <tmp> --tmpfs /tmp`;
    no host workspace bind mount. Staged `auth.json` and `opencode.json` are
    copied into the guest tmpfs via `--perms 0600 --file <fd> <dest>` from
    host-only private staging files (file guards kept open through spawn).
  - tmpfs is charged to the scope memory cgroup and bounded by both `--size`
    and `MemoryMax`; host staging/control directories contain no harness writes.
    Seed files are an explicit `SandboxSeedFile` list in `SandboxConfig`
    (`host_path`, validated guest path under `/workspace/home/`); prepare opens
    host seeds with no-follow/regular/current-owner/0600/size checks, clears
    CLOEXEC, passes `--perms 0600 --file <fd>`, and keeps guards alive. The base
    args contain exactly one sized `/tmp` tmpfs (no unsized duplicate).
  - Relay calls safe `rustix::process::setrlimit` lowering **both** RLIMIT_FSIZE
    soft and hard limits to the configured per-file cap before spawning the
    harness (inherited; cannot be raised; safe Rust, no external prlimit).
    Hidden relay accepts `--file-limit-bytes` (production path must pass a
    validated cap, never silently unlimited). `rustix` is available on Unix, so
    relay compiles on macOS too; non-Linux hidden relay still uses valid limit
    handling.
  - Tmpfs workspace is ephemeral and disappears at exit (uses RAM, so a large
    build may hit ENOSPC/MemoryMax earlier than on disk); artifact export is a
    future bounded channel (not Phase 1.5). Limits are per ACP run; concurrent
    runs multiply limits (no global aggregate cap).

Defaults (typed `ResourceLimits`, validated bounds, trusted host env overrides):
| Limit | Default | Env override | Bounds |
|---|---:|---|---|
| CPUQuota | 100% | `PEERGENT_ACP_CPU_PERCENT` | 25..=400 |
| MemoryMax | 1024 MiB | `PEERGENT_ACP_MEMORY_MIB` | 768..=8192 |
| MemorySwapMax | 0 | fixed | — |
| TasksMax | 128 | `PEERGENT_ACP_TASKS_MAX` | 96..=1024 |
| Workspace tmpfs | 256 MiB | `PEERGENT_ACP_WORKSPACE_MIB` | 16..=2048 |
| Sandbox `/tmp` | 64 MiB | fixed | — |
| Per-file FSIZE | 64 MiB (capped to workspace) | `PEERGENT_ACP_FILE_MIB` | 1..=workspace |
| RuntimeMaxSec | ceil(timeout)+5 s | derived | CLI timeout 1..=3600 s |
| TimeoutStopSec | 1 s | fixed | — |

Validation requires `memory_mib >= workspace_mib + tmp_mib + 256` and rejects
zero/unbounded/out-of-range values before staging/spawn; CLI keeps 1..=3600 s
timeout bounds, library sub-second timeouts are ceiled for `RuntimeMaxSec`.
Defaults were verified against a real OpenCode 2.7 run while the scope was
active: `memory.peak` ≈ 427 MiB (`pids.peak` 44, `shmem.max` ≈ 17.8 MiB) under
the default 1024 MiB/128-task limits, so the minimum memory bound is 768 MiB
to leave workable process headroom above the measured runtime.

Doctor adds a serialized `containment` block:
`backend` (`systemd_user_scope` or `none`), `enforced`, closed `reason`
(`ok|systemd_run_missing|systemctl_missing|cgroup_v2_unavailable|
systemd_user_unavailable|containment_probe_failed|invalid_limits`), sanitized
detail/remediation, tool paths, and effective limits. Probe scopes use short
`RuntimeMaxSec` and `--collect`; on probe timeout doctor attempts `systemctl
--user kill` for the probe unit and tests assert no `peergent-probe-*.scope`
remains. Invalid ACP env (including new limit vars) fails `peergent doctor`
closed with a clear non-secret CLI error rather than silently defaulting; direct
`diagnose_with_limits` returns `invalid_limits` for invalid library limits.
`prepare_launch` validates config limits/timeout and probes with those config
values (not defaults). macOS/non-Linux keep fail-closed diagnostics with
`apparmor_bwrap_profile`/`containment` omitted.

Alternatives rejected: direct cgroupfs writes (EPERM outside delegated user
subtree, race/cleanup complexity); prlimit-only (per-process/per-UID, breaks
Bun/Node mmap, no aggregate PIDs/RSS); RLIMIT_FSIZE alone (per-file only);
host workspace monitor (racy overshoot/inodes); systemd transient service
(needs session bus, stdio piping issues).

### 2.3 macOS Phase 1b: park explicitly for M4

Apple Container CLI 1.5.0 is installed on this host (macOS 27.3.1, Apple
silicon), but its service is not registered/running and it requires a Linux
arm64 OCI image, Kata kernel, `vminit`, a cross-built Linux relay and OpenCode
binary, network isolation (`--network none`) plus host Unix socket forwarding,
container lifecycle cleanup (`stop`/`delete` on timeout/cancel/stale), and a
new threat model. It is a separate backend project, not Phase 1.5. M4 remains
macOS ACP fail-closed (`opencode_loopback_incompatible`); Phase 1b records entry
criteria and is revisited only as its own spec/plan.

Entry criteria for a future Phase 1b: pinned CLI minimum version and supported
macOS/hardware (Apple Container CLI is not a Phase 1 runtime dependency and is
never auto-installed/started by Peergent); digest-pinned guest image/kernel/
vminit and Linux arm64 OpenCode/relay artifacts; `--network none` + host Unix
socket proxy design with escape tests; measured startup/memory and
cleanup/stale-container tests; credential staging/secret handling and artifact
export/cleanup in its threat model; explicit host service/installation UX and
threat-model delta.

### 2.4 Later mitigation note

Per user decision, classifier/regex-language mitigation is deferred and not
part of Phase 1.5. Deterministic flags remain EN/ID tripwires and structural
send authorization remains the security boundary. Revisit only with evidence
and a separate spec (optional plugin/research, not core default).

## 3. Security invariants

- No sysctl write or global userns weakening by Peergent/installer; AppArmor
  profile attaches only `/usr/bin/bwrap` and grants only `userns` with
  unconfined-otherwise flag; existing profiles never overwritten.
- No writable host path is mounted into the sandbox; tmpfs workspace seeded
  from host with `--file`, staged files 0600/current-owner/no-follow/regular,
  host staging dirs 0700.
- Scope owns bwrap/relay/harness and descendants; no harness path to cgroupfs,
  systemd socket, or host process signalling; `TasksMax`, `MemoryMax`,
  `MemorySwapMax=0`, `OOMPolicy=kill`, `CPUQuota`, `RuntimeMaxSec` enforced;
  RLIMIT_FSIZE soft+hard both capped and cannot be raised; scope cleanup is
  unconditional and bounded; hard client crash orphans bounded by RuntimeMaxSec.
- Fail closed on unavailable AppArmor/bwrap/systemd-user/cgroup/probe, invalid
  limits, missing staged files, or scope launch failure; zero harness spawned.
- Existing filesystem/network/seccomp/env/credential/audit invariants unchanged;
  no secrets/tokens in diagnostics, errors, audits, or logs.
- No new `unsafe`; `#![forbid(unsafe_code)]` retained; no `tensord`.

## 4. Verification and exit gate

- Host: `fmt --check`, `clippy --workspace --all-targets -- -D warnings`,
  debug + release `cargo test --workspace` (730+ tests, 0 failed, 6 ignored);
  `scripts/check_links.py`, adapter smoke, normal dependency tree free of
  `test-support`, Windows-target check of `peergent-sandbox`/`peergent-acp`.
- Linux VM (Colima Ubuntu 24.04) with sysctl `1` and the AppArmor profile
  loaded (no sysctl 0): installer idempotence, doctor `available=true/reason=ok`,
  sandbox crate/acp/acp-mock tests, `sandbox_escape` 3/3.
- Containment tests (Linux E2E): memory OOM kills whole scope/no leftovers;
  fork/thread loop hits TasksMax; CPU spinner throttled; workspace tmpfs write
  stops at cap/ENOSPC; per-file RLIMIT_FSIZE stops > cap and harness attempt to
  raise the limit still fails; host workspace gains no harness files; scope
  cleanup kills background `setsid` scope member and a fake hanging
  `systemctl` does not hang Drop; timeout/cancel kills scope/cgroup; missing
  systemd runtime dir fails closed before spawn; layered doctor probes report
  bwrap-only, containment-only, both-fail, invalid-limit, and missing-bwrap
  cases; doctor reports closed reasons and no leftover probe unit.
- Real OpenCode 2.7 through production `AcpRuntime` under defaults: reply OK,
  egress only allowlisted host, sample active cgroup memory.peak/pids.peak and
  workspace peak; adjust defaults if headroom is tight and re-test.
- Docs/spec/plan/report/ledger updated (README, PROTOCOL, THREAT_MODEL,
  ADAPTERS, ROADMAP, CHANGELOG, red-team report Phase 1.5 section, Phase 1.5
  spec/plan, progress ledger); macOS Phase 1b decision/entry criteria recorded.
- Independent adversarial design review before implementation and final code
  review/delta review; all Critical/Important fixed with regression tests;
  commit on `m4-security-hardening`, no push/tag without approval.
