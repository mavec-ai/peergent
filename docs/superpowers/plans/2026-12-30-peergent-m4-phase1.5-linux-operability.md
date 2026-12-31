# Peergent M4 Phase 1.5 — Linux operability, containment, and Phase 1b decision (plan)

**Spec:** `docs/superpowers/specs/2026-12-30-peergent-m4-phase1.5-linux-operability-design.md`
**Predecessor:** Phase 1 commit `f3ad4f6` on `m4-security-hardening`.
**Goal:** close Phase 1 Linux availability/containment residuals and explicitly park
macOS Phase 1b, with adversarial review and Linux+host verification.

## Task 0 — Design + adversarial review

- Write Phase 1.5 spec/plan; record subagent findings (AppArmor, cgroup/tmpfs,
  macOS Phase 1b) and user decision deferring regex/classifier mitigation.
- Dispatch fresh adversarial design review subagent (read-only); resolve all
  accepted Critical/Important findings before implementation diverges. Design
  review found 0 Critical / 8 Important (RLIMIT soft+hard, macOS rustix cfg,
  unconditional bounded scope cleanup, layered probes, probe --size/--file +
  bwrap>=0.9, doctor invalid env/prepare config limits, installer state machine,
  CI bootstrap/full-property probe); all folded into spec/plan below.

## Task 1 — Linux availability artifacts + doctor

- Add `contrib/apparmor/bwrap` (minimal verified profile, Apache-safe original).
- Add idempotent root installer `scripts/install-bwrap-apparmor.sh`:
  validate `/usr/bin/bwrap` canonical/root-owned/non-writable; fixed tool paths;
  unprivileged probe as SUDO_USER/nobody on exact path; sysctl/profile-state
  checks; never writes sysctl; disabled-profile refusal; identical file reload
  vs differing refusal; atomic install + pre-validate + rollback on first
  load/probe failure; clear remediation; docs removal ordering.
- `peergent-sandbox` diagnostics: `apparmor_bwrap_profile` state detection
  (`not_applicable|absent|disabled|present`) with temp-root unit tests; improved
  AppArmor remediation branches (no sysctl=0 suggestion; path specificity).
- CI: pin main Linux test job to `ubuntu-24.04`; install bubblewrap/apparmor;
  assert sysctl=1 and baseline bwrap failure; enable linger/start user@UID,
  wait for `/run/user/UID/systemd/private`, export XDG_RUNTIME_DIR, retry
  full-property scope probe; run installer twice; verify doctor JSON
  available/reason/containment.enforced; log sysctl/profile state; no skip env.

## Task 2 — Resource limits + tmpfs workspace foundation

- Add `limits.rs` (`ResourceLimits` defaults/bounds/validation/byte methods,
  runtime-max ceil calculation, unit tests all platforms; bounds per reviewed
  spec: CPU 25..400, memory 768..8192, tasks 96..1024, workspace 16..2048,
  tmp 64 fixed, file 1..workspace, memory >= workspace+tmp+256).
- Add `ContainmentDiagnostics`/serialized limits to `SandboxDiagnostics`;
  layered Linux probes: direct bwrap probe (extended to exercise `--size`,
  `--perms 0600 --file` FD and one sized `/tmp`; min bwrap >=0.9), scope+true
  probe with fixed `/usr/bin/systemd-run`/`systemctl`, cgroup v2 controller and
  `/run/user/<uid>` checks, explicit env; combined bwrap-under-scope probe;
  closed precedence + both-fail remediation/detail; probe timeout attempts
  scope kill and leaves no `peergent-probe-*`; AppArmor profile state.
- Linux launcher: wrap bwrap with `systemd-run --user --scope --quiet --collect
  --unit=... -p MemoryMax/MemorySwapMax/CPUQuota/TasksMax/OOMPolicy/KillMode/
  RuntimeMaxSec/TimeoutStopSec`; unique unit; env list; `ScopeHandle` bounded
  `systemctl --user kill` cleanup (`--kill-whom` fallback `--kill-who`),
  unconditional cleanup on Drop/terminate even after child reaped; fake
  hanging systemctl + background setsid scope tests.
- Replace writable host workspace bind with size-capped tmpfs `/workspace` and
  `/tmp`; explicit `SandboxSeedFile` list with validation (guest under
  `/workspace/home/`, host no-follow/regular/current-owner/0600/size), seed via
  `--perms 0600 --file <fd>` using CLOEXEC-cleared file guards; host workspace
  is staging-only; no unsized `/tmp` duplicate.
- Relay: move `rustix` to cfg(unix) (macOS compile); add 4-arg path lowering
  both soft+hard `RLIMIT_FSIZE` via safe rustix invoked by hidden CLI
  `sandbox-relay --file-limit-bytes`; keep 3-arg `run_relay` for existing
  library/test callers; validate bounds; production CLI always passes a
  validated cap.
- Update sandbox tests/probes: `sandbox-probe` prints JSON report to stdout (no
  host workspace file dependency); adjust E2E tests for `SandboxLaunch.env` and
  scope kill; add Linux unit tests for wrapper args/limit validation/tmpfs
  args/seed validation/scope handle.

## Task 3 — ACP runtime, CLI env, doctor integration

- `AcpRuntime`: `ResourceLimits` field + `with_resource_limits`; `new` defaults;
  `run_sandboxed` uses `diagnose_with_limits`, passes timeout + limits to
  `SandboxConfig`; spawn uses `launch.env`; `ChildGuard` owns `ScopeHandle`,
  cleanup unconditional on every teardown path before early returns and bounded
  on hang; preserves closed errors/audit/backend; `ScopeHandle` compiles on all
  platforms (stub/no-op non-Linux) and macOS SandboxConfig tests update.
- CLI: parse/validate `PEERGENT_ACP_{CPU_PERCENT,MEMORY_MIB,TASKS_MAX,
  WORKSPACE_MIB,FILE_MIB}` (orphan env errors without agent; UTF-8; bounds;
  effective file default min(64, workspace)); pass limits to runtime;
  `doctor.acp_sandbox` uses configured limits/timeout and serializes containment
  + AppArmor state; invalid ACP env fails doctor open with clear non-secret CLI
  error (never silently defaults; direct `diagnose_with_limits` returns
  `invalid_limits`); warnings on unavailable containment; tests/env cleanup in
  all CLI test helpers.
- `peergent/src/lib.rs` exports new diagnostics/limits APIs as needed.
- Update existing tests/probes for new `SandboxConfig` fields/defaults.

## Task 4 — E2E containment tests + real OpenCode evidence

- Linux E2E tests (under systemd user scope + AppArmor profile, sysctl=1):
  - probe still denied host fs/network/seccomp and writes only tmpfs;
  - host workspace contains no harness report/writes; stdout probe report;
  - memory OOM kills whole scope; fork/thread loop stops at TasksMax; CPU spinner
    throttled; workspace tmpfs write stops at cap/ENOSPC; per-file limit stops
    oversized file and raising RLIMIT_FSIZE still fails; timeout/cancel/process-
    group kill cleans scope + descendants incl. background setsid scope member
    and fake hanging systemctl; missing `XDG_RUNTIME_DIR`/systemd fails closed
    before spawn; layered doctor closed reasons/limit fields/no leftover probe
    unit; host workspace receives no harness files; seed validation fails
    closed for missing/symlink/wrong-mode seed.
  - full production fake-OpenCode ACP run through wrapper + relay/proxy.
- Real OpenCode 2.7 + active `opencode-go` fixture (never printed/deleted)
  through production `AcpRuntime` under defaults; sample active cgroup
  memory.peak/pids.peak/cpu/workspace before `--collect`, verify reply OK/egress
  allowlist; adjust defaults only if evidence requires, re-test.
- Host debug+release, Linux tests/clippy, fmt, links, adapter smoke, normal
  dependency tree, Windows sandbox/acp check.

## Task 5 — Docs, evidence, final review, commit

- Update README, PROTOCOL, THREAT_MODEL, ADAPTERS, ROADMAP, CHANGELOG,
  red-team report (Phase 1.5 section), spec/plan, ledger with actual evidence
  and macOS Phase 1b entry criteria; remove stale "no CPU/RSS limits" claims
  and qualify systemd/AppArmor requirements + tmpfs RAM tradeoff.
- Final adversarial code review + delta review; fix all Critical/Important and
  reasonable Minor with tests; rerun gates; secret/whitespace/link scans.
- Commit Phase 1.5 on `m4-security-hardening` (no push/tag).

## Completion evidence (2026-12-30)

- Adversarial design review found 0 Critical / 8 Important; all folded into design/plan
  and implemented.
- Host macOS debug and release **734 passed / 0 failed / 6 ignored** each (release
  exit 0, 0 warnings); host clippy `-D warnings` + fmt clean; Windows-target check of
  `peergent-sandbox`/`peergent-acp` clean.
- Linux Colima Ubuntu 24.04 with sysctl=1 and installed AppArmor profile: **164 passed /
  0 failed** (`peergent-sandbox` 50, `peergent-acp` 32, `acp_daemon` 12, `acp_runtime`
  12, `sandbox_escape` 7, CLI 51); Linux clippy clean.
- AppArmor installer/CI scripts verified in VM: baseline failure -> profile install ->
  idempotent second run; differing-existing and disabled-profile refusal; CI setup
  script ready (sysctl unchanged 1).
- Containment E2E verified: 900 MiB allocation OOM-kills 768 MiB scope; TasksMax=96
  stops 150-sleeper fork loop; CPUQuota=25% throttles ~4x; tmpfs 32 MiB + FSIZE 8 MiB
  caps single/aggregate writes (raise attempt still capped); host workspace stays empty;
  ScopeHandle kills detached setsid member and bounds hanging systemctl (~500 ms
  deadline); production AcpRuntime timeout E2E kills hang harness/scope; probe-scope
  cleanup checked; installer rejects setuid/setgid bwrap/uid-0 probe user.
- Real OpenCode 2.7.0 through production `AcpRuntime` + fresh relay under defaults:
  `P15_MODEL_OK`, `memory.peak` 448,024,576 B, `pids.peak` 44, `shmem.max` ~17.8 MiB,
  only `opencode.ai` allowed, 3 startup hosts rejected host-free, dropped 0; fixture
  deleted/never printed.
- Doctor layered probes verified for normal, bwrap-only failure, containment-only
  failure, both-fail (both detail/remediation), and invalid limits; macOS fail-closed
  doctor keeps `containment` omitted.
- `scripts/check_links.py` 48 files OK; adapter smoke OK; normal dependency tree no
  `test-support`; final code review 0 Critical/3 Important fixed + delta review
  remaining `invalid_limits` early-order/minor cleanups fixed; ledger records logs.
