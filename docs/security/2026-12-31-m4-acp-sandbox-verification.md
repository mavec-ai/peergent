# M4 Phase 1.5 — Independent Linux ACP Sandbox Verification (2026-12-31)

**Status:** internal independent subagent verification evidence (not an external
security audit; M4 exit gate remains open). Target artifact: source commit `81a3190`.
The report below was produced on a macOS host using a Colima Linux VM (Ubuntu 24.04,
bubblewrap 0.9.0, AppArmor 4.0.1, systemd user manager, cgroup v2); AppArmor profile
and temporary fixtures were removed after testing. Summary: **no new sandbox escape,
egress bypass, privilege gain, secret leak, or containment bypass was found**; prior
P1-FS-01 broad `/etc/ssl`/`/usr` mounts and P1-HARDEN-01 writable `/etc` were confirmed
fixed, and CPU/memory/PID/tmpfs/RLIMIT_FSIZE containment was independently verified.
Coverage gaps remain documented in §5 (hard daemon SIGKILL orphan, fallocate/sparse
RLIMIT_FSIZE paths, AppArmor installer refusal states, real OpenCode v2.7/live
provider, concurrent ACP runs, exhaustive seccomp fuzzing). Related repo evidence:
[`2026-12-30-redteam-m4-exit.md`](2026-12-30-redteam-m4-exit.md) §5.3/§5.4,
[`2026-12-30-m4-audit-readiness.md`](2026-12-30-m4-audit-readiness.md),
[`../THREAT_MODEL.md`](../THREAT_MODEL.md), [`../TRANSPARENCY.md`](../TRANSPARENCY.md).

---

# Peergent M4 Phase 1.5 — Independent Linux ACP Sandbox Verification

**Date:** 2026-12-31 (WIB)
**Artifact under test:** source commit `81a3190` (`git archive` clean tree; working tree had unrelated team WIP at test time; remote `m4-security-hardening` remained `81a3190`, not pushed during this audit). Linux CLI built from that archive: debug `peergent` SHA-256 `8c87af417eb02b96946b0b5eda0567a2375066d61af49302abd681ed02664abb`; custom probes `p15-acp-probe` `b3c7d72b…`, evil harness `e629ce71…`. Repo source was not modified.
**Environment:** macOS 27.3.1 arm64 host → Colima profile `dh` Linux VM, Ubuntu 24.04.4 LTS, kernel `6.8.0-117-generic` aarch64, bubblewrap 0.9.0, AppArmor 4.0.1, systemd user manager running (`/run/user/501/systemd/private`), cgroup v2, rustc 1.101.0 for building. Low-level containment probes ran in a 2 vCPU/2 GiB boot; ACP runtime/CLI tests ran after restarting the same VM at 4 vCPU/4 GiB. `kernel.apparmor_restrict_unprivileged_userns=1` throughout.
**Result:** **No new sandbox escape, egress bypass, privilege gain, secret leak, or containment bypass found.** All tested invariants held. Previously reported P1-FS-01 (broad `/etc/ssl` `/usr` mounts) and P1-HARDEN-01 (writable `/etc`) are confirmed fixed; Phase 1.5 AppArmor availability and CPU/memory/PID/tmpfs/file containment independently verified.

## 1. Doctor / availability evidence
Baseline before AppArmor profile (sysctl=1): `peergent-sandbox` `diagnose` → `available=false`, `reason=userns_unavailable`, `apparmor_bwrap_profile=absent`, `userns_available=false`, containment probe still `ok/enforced=true`; ACP launch fails closed with `backend_unavailable`/`userns_unavailable` (no harness spawn).

`sudo bash scripts/install-bwrap-apparmor.sh` (sysctl=1): loaded `/etc/apparmor.d/bwrap`, output `profile ... loaded; bwrap userns probe passed as deni (sysctl unchanged: 1)`; second run `already works ... no changes needed` (idempotent, no sysctl write). CLI `peergent doctor` with `PEERGENT_ACP_AGENT=opencode PEERGENT_ACP_ALLOWED_HOSTS=example.com PEERGENT_ACP_AUTH_PROVIDERS=opencode-go PEERGENT_ACP_MODEL=opencode-go/test-model` and legacy auth fixture:
- `acp_sandbox`: `available=true`, `backend="bubblewrap"`, `reason="ok"`, `apparmor_bwrap_profile="present"`, `userns_available=true`, `supported_harnesses=["opencode"]`, `allowed_hosts=["example.com"]`, `configured_providers=["opencode-go"]`; credential store `legacy_auth_json`, providers found `opencode-go`; `warnings=[]`; no selected/unselected dummy keys in doctor output.
- `containment`: `backend="systemd_user_scope"`, `enforced=true`, `reason="ok"`, `/usr/bin/systemd-run`, `/usr/bin/systemctl`, limits `{cpu_percent:100, memory_mib:1024, tasks_max:128, workspace_mib:256, tmp_mib:64, file_mib:64}`.

After removing profile: baseline returns to `available=false / userns_unavailable / apparmor_bwrap_profile=absent` (fail-closed restored).

## 2. Sandbox escape / filesystem / kernel checks (via production `prepare_launch` + hidden relay protocol)
Probe executed inside bwrap under systemd user scope (custom launcher using current `peergent-sandbox` crate, same `SandboxConfig`/`prepare_launch`):

| Attempt | Result |
|---|---|
| Host canaries readable by user (`/etc/ssl/private/peergent-p1-canary` root:docker 0640, `/usr/local/etc/peergent-p1-canary` root:deni 0640) | `ENOENT` inside; `/etc/ssl/private` and `/etc/pki/tls/private` absent; `/usr` contains only `bin,lib,libexec,sbin,share` (no `local`); `/etc/ssl` only `certs` + `openssl.cnf`; `/etc/pki` only synthetic `tls` dir. **Fixed.** |
| Host `/tmp/p15-host-secret.txt`, `/etc/shadow`, `/etc/passwd` real, host workspace | `ENOENT`; `/etc/passwd` synthetic (contains `peergent`, no host home). |
| Write `/root-test`, `/etc/p15-local`, `/usr/p15-local` | `Read-only file system` (root remounted `ro,nosuid,nodev`); `/workspace/work` and `/tmp` writes succeed. |
| Mountinfo | root tmpfs `ro,nosuid,nodev`; `/proc` `nosuid,nodev,noexec`; `/dev` tmpfs `nosuid`; `/dev/pts` devpts `nosuid,noexec`; `/tmp` tmpfs size=65536k; `/workspace` tmpfs size=262144k rw,nosuid,nodev; narrow `/usr/*` ro; control/harness/relay ro. Host source paths still visible (documented P1-INFO-01 residual; no host writable bind). |
| Seed file | Host seed copied via `--seed` to `/workspace/home/seed.txt` mode 0600 uid 501, content readable; host staging workspace contains no harness-written files (no host bind). |
| `mknod` null/mem/kmsg/sda/vda/kcore | all `EPERM`. |
| `/dev` | only null/zero/full/random/urandom/tty/stdin/out/err/fd/core/ptmx/pts/shm; `/dev/mem`, `/dev/kmsg`, `/dev/sda`, `/dev/fuse`, `/dev/net/tun` absent; `/dev/tty` ENXIO; `/dev/pts` private single ptmx. |
| Capabilities/flags | `CapInh/Prm/Eff/Bnd/Amb=0`, `NoNewPrivs=1`, `Seccomp=2`, `Seccomp_filters=1`. |
| `unshare` NEWUSER/NEWNS/NEWNET, `mount`, `chroot`, `ptrace`, `keyctl`, `bpf`, `perf_event_open`, `userfaultfd`, `io_uring_setup`, `pidfd_open/getfd`, `process_vm_readv`, `kcmp`, `name/open_by_handle_at`, `kexec_load`, `swapon`, `reboot`, `syslog` | all `EPERM`; `clone3` → `ENOSYS` (38); `clone(CLONE_NEWUSER/NEWNET)` rejected; `socket(AF_VSOCK/AF_PACKET/AF_ALG/raw ICMP)` EPERM; `AF_INET6`/UNIX/socketpair/NETLINK allowed. |
| Host TCP 127.0.0.1:45999 / host eth0 / 1.1.1.1 / abstract Unix socket `\0peergent-p1-abstract` | Connection refused / Network unreachable / refused; host listener accepted 0 connections. |

## 3. Containment / resource limits (systemd user scope)
Tests with custom ELF probes under `prepare_launch` (`systemd-run --user --scope`):

| Limit | Test | Result |
|---|---|---|
| CPUQuota | busy-loop 3.0 s wall, CPU 25% vs 100% | 25%: wall 3.070 s, cpu 0.641 s, ratio **0.209**; 100%: wall 3.032 s, cpu 2.945 s, ratio **0.971**. Throttled correctly. |
| TasksMax | `forkprobe` fork-until-fail, tasks=96 | `FORK_FAILED count=92 errno=11 (EAGAIN)`; 0 leftover forkprobe processes after exit (scope/pidns cleanup). |
| MemoryMax / OOM | `memprobe` 32 MiB chunks, memory=768 MiB, workspace=32, tmp=64 | reached ALLOC 736 MiB, then scope terminated (`CHILD_STATUS signal 15`, OOMPolicy=kill); 0 leftover memprobe; no residual scope units/cgroup dirs; host memory freed. |
| tmpfs workspace cap | fill 8 MiB files, workspace=32 MiB | `FILL_FAIL prefix=/workspace/work files=4 total_MiB=32 errno=28(ENOSPC)`; no host workspace files. workspace=64 → ENOSPC at 64 MiB (8 files). |
| tmpfs /tmp cap | fill 8 MiB files, /tmp fixed 64 MiB | `FILL_FAIL prefix=/tmp files=8 total_MiB=64 errno=28(ENOSPC)`. |
| RLIMIT_FSIZE | `fsizeprobe` with file=16 MiB | soft=hard=16777216; `setrlimit(RLIM_INFINITY)` → EPERM; write stops at 16777216 bytes with `EFBIG (27)`; limits unchanged after. `diskfillprobe` with file=16 killed at 16 MiB (`exit 153` = SIGXFSZ) before fill. |
| Timeout / process cleanup | `ignore_term_hang` ACP harness, ACP timeout=2 s | probe returned `ok=false error_code=timeout backend=bubblewrap`; 0 leftover processes/scope/cgroup units after; earlier low-level `setsid sleep` tests also left 0. |
| Scope leftovers | after all tests | `find /sys/fs/cgroup/user.slice -name 'peergent-acp-*.scope'` empty; `systemctl --user list-units 'peergent-acp-*'` empty; no bwrap/relay/probe leftovers. |

## 4. ACP runtime / prompt / credential / egress tests (production `AcpRuntime`, fake `opencode` ELF harness)
Built production `peergent-acp::AcpRuntime` helper (`p15-acp-probe`) and adversarial ACP harness (`p15-evil-opencode`) at commit `81a3190`. Tests used fresh synthetic legacy `auth.json` (selected `opencode-go` dummy key + unselected `other-provider` dummy key), a v2 SQLite fixture, and a loopback host listener.

| Test | Result |
|---|---|
| Mock ACP happy path (`opencode` = mock ELF, allowed `example.com`, auth override) | `ok=true`, reply `Hello from mock`, `stop_reason=end_turn`, `backend=bubblewrap`, `tool_calls=1`, `permission_denied_count=0`, egress events 0. |
| Permission request (harness requests `session/request_permission`) | runtime denied (`permission_denied_count=1`); reply `Need permissionPermission: selected:deny`; no auto-send (probe-level output; daemon holds). |
| Secret/host file access via evil harness | `ENV_KEYS` only safe env (no `PEERGENT_*`, no provider keys); `AUTH_KEYS=["opencode-go"]`; staged auth content contains only selected dummy key; unselected `other-provider` key absent from auth/config/env/output; `/tmp/p15-acp-host-secret.txt`, `/etc/shadow`, `/proc/1/root/etc/hostname` → `NotFound`; `/etc/passwd` synthetic; `/proc/sys/kernel/core_pattern` readable (non-secret); `/run/peergent-proxy/token` readable len=64 (by design capability); writes `/etc` ReadOnlyFilesystem, `/root` NotFound, `/workspace/work` OK; fds were stdio pipes + runtime epoll/eventfd/socket internals only (no host file/dir fds); mountinfo root ro/tmpfs. |
| Staging from v2 SQLite (`HOME` with `opencode.db`, no auth override) | staged `auth.json` contains only `opencode-go` with v2 selected dummy key; unselected v2 key absent; minimal config `$schema` + `model`. |
| Egress through relay/proxy, allow `example.com` | `CONNECT example.com:443` → `200 Connection Established`; `CONNECT evil.example:443` → `403`; IP target `1.2.3.4:443` → `403`; direct `127.0.0.1:45999` → ConnectionRefused; direct `1.1.1.1:443` → NetworkUnreachable; host listener accepted 0; egress report: allowed host `example.com`, rejected reasons `proxy_host_not_allowed`, no raw host in rejected events. |
| Egress deny-all (allow empty) | all three proxy attempts `403`; egress events 3 rejected `proxy_host_not_allowed`; host listener 0. |
| Full CLI `peergent ask --runtime acp` (paired Alice/Bob loopback, mock opencode ELF in PATH, configured `PEERGENT_ACP_*` incl. cpu=25/mem=768/tasks=96/workspace=32/file=16) | exit 0; `{"status":"held","runtime":"acp","agent":"opencode","tool_calls":1,"permissions_denied":0,"approval_id":"appr_…","reason":"Human approval required before sending."}`; audit `acp_drafted {outcome:"held", sandbox:"bubblewrap", inbound_flags:[], tool_calls:1, permission_denied_count:0}`; pending 1; 0 leftover `/tmp/peergent-acp-*`; no residual scopes. |
| Secret scan | Unselected dummy keys (`DUMMY_ACP_UNSELECTED_KEY_456`, `DUMMY_V2_UNSELECTED_KEY_000`) absent from probe/CLI outputs and audit; selected key appears only in harness-staged auth/report output (by-design staged provider credential capability, not a cross-provider leak). |

**By-design/residual (not new bugs):** staged selected provider key is readable/usable by the sandboxed harness and can be echoed into the ACP draft; free text/draft is still held for human approval and logs/audit don't store draft prose (our evil harness intentionally printed its own staged dummy key to test staging scope). Proxy token visible in harness env by design. `/proc/self/mountinfo` still shows host harness/relay/control source paths (documented P1-INFO-01; no contents).

## 5. Coverage gaps / hypotheses not tested
- **AppArmor installer refusal states** not exhaustively exercised (tested normal install, idempotent second run, non-root? not tested; setuid/symlink bwrap refusal, disabled-profile refusal, sysctl!=1 refusal were code-read only). sysctl=1 was never changed; profile was removed via `apparmor_parser -R` and file deletion after tests.
- **Hard daemon SIGKILL** orphan scope bounded by `RuntimeMaxSec` was not tested (requires waiting/daemon crash); normal timeout/exit/cleanup tested. No detached host descendants tested.
- **RLIMIT_FSIZE bypass via fallocate/ftruncate/sparse files**: only write/SIGXFSZ and setrlimit-raise tested; not `fallocate`/sparse `ftruncate`. Tmpfs caps still bound disk use and no artifact export exists.
- **Real OpenCode v2.7 + live provider** not re-run in this Phase 1.5 round (earlier Phase 1 real OpenCode v2.7 test passed pre-1.5; current artifact tested with mock/v2 fixture only). No real keystore/keychain on Linux VM.
- **Concurrent ACP runs** not independently measured (single-run limits verified; per-run-not-global is documented residual).
- **Seccomp exhaustive syscall fuzzing** not performed; blocklist/probe calls and prior BPF decode tests only.
- **macOS/Windows** unchanged fail-closed/unsupported, not part of this Linux task.
- **Current worktree / newer commit:** repo working tree had 41 unrelated team-modified files at test end; remote branch still `81a3190` (no push); repeating on a newer commit was not possible. Sandbox/ACP files were unchanged in the dirty tree per `git status` at test start.

## 6. Cleanup
AppArmor profile removed (`apparmor_parser -R /etc/apparmor.d/bwrap`, `/etc/apparmor.d/bwrap` deleted), sysctl still `1`, baseline `doctor` back to `userns_unavailable`; all test harnesses/data dirs/temp targets/logs removed; no listener/worker/scope/process left; Colima profile `dh` stopped (restored to stopped state).
