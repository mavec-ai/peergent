# Peergent M4 Phase 1 — ACP OS sandbox, egress mediation, and doctor (design)

> **Supersession note (2026-12-30):** the inbound ML/classifier model referenced as an
> M4 deliverable in this historical design is **explicitly deferred/out of current M4
> scope** after the 2026 non-classifier defense research/decision
> (`docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md`); deterministic
> and architectural controls remain the security boundary.


**Status:** binding design for M4 Phase 1, rev 2 (2026-12-30; includes adversarial review C1–C5/I1–I8 and independent verification addendum P1-FS-01/P1-HARDEN-01/P1-INFO-01)
**Branch:** `m4-security-hardening`
**Scope:** Phase 1 only: a new `peergent-sandbox` crate, strict Linux-only
bubblewrap-sandboxed OpenCode ACP runtime, per-run host egress proxy, Linux
namespace relay, read-only OpenCode v2 credential staging, fail-closed other
platforms/harnesses, and `peergent doctor` sandbox/credential diagnostics.
macOS fails closed in Phase 1 (see rev 2 review resolution C1); a macOS microVM
backend (Apple Containerization) is future Phase 1b. No schema, protocol, MCP
tool-surface, quick-reply, or connector change in this phase.
**Predecessor:** `2026-12-29-peergent-m4-security-hardening-design.md` (Phase 0,
commits through `3a57da1`). Phase 1 replaces the Phase 0 ACP residual ("same-UID,
unsandboxed, inherited provider env, unrestricted egress") for the supported
OpenCode harness only.

## 1. Intent and why

Phase 0 inverted send authorization and contained the *model behavior* of an ACP
harness through ACP protocol capabilities, process isolation, and approval holds.
It did not stop a buggy or hostile harness binary running as the same OS user from
reading `$HOME`, the Peergent SQLite store, SSH/cloud credentials, the user's
OpenCode database/config, writing outside its workspace, or contacting arbitrary
network destinations. The M4 security-hardening spec (§14) and roadmap make Phase 1
a hard gate before M5 connectors.

Phase 1 makes the supported harness (OpenCode ACP) run inside a strict Linux
bubblewrap/seccomp sandbox, with only a staged minimal OpenCode HOME, an ephemeral
writable workspace, and network egress limited to a per-run authenticated HTTP
CONNECT allowlist proxy. macOS fails closed in Phase 1 (`opencode_loopback_incompatible`;
see §6/§11 C1) and a microVM backend is Phase 1b. If the OS backend is unavailable
or the harness is unsupported, ACP must **fail closed**: no unsandboxed fallback.

## 2. Goals, non-goals, anti-goals

**Goals**

- `peergent-sandbox` crate (safe Rust, `#![forbid(unsafe_code)]`) providing:
  - backend detection/diagnostics and fail-closed launch planning;
  - strict Linux bubblewrap launch (`bwrap` explicit user/pid/net/ipc/uts
    namespaces, `--disable-userns --assert-userns-disabled`, minimal mounts,
    die-with-parent/new-session/cap-drop/clearenv, classic-BPF seccomp with
    x32 rejection, clone/namespace/mount/io_uring/ptrace/keyctl blocklist,
    clone3 ENOSYS and socket-family allowlist);
  - per-run host egress proxy (private Unix socket on Linux; loopback TCP for
    proxy unit tests) with strict HTTP CONNECT parser, exact host:443 allowlist,
    256-bit constant-time token, bounded/abandonable DNS isolation, public-IP-only
    total-deadline connection (SSRF-safe), bounded logging, and per-direction
    byte counts;
  - Linux in-sandbox relay (`peergent sandbox-relay`) reading token from a 0600
    read-only file (never argv/env), bounding connections, forwarding loopback
    TCP to the host Unix socket inside the network namespace;
  - macOS diagnostics/reporting fail closed with closed reason
    `opencode_loopback_incompatible`; no Seatbelt launch for OpenCode v2.
- `peergent-acp` runs only the `opencode` preset (`opencode acp`), resolves the
  canonical ELF executable, reads OpenCode v2 SQLite credentials read-only
  (legacy `auth.json` only when no v2 DB exists), stages minimal auth/config into
  an ephemeral HOME, starts the proxy, launches through `peergent-sandbox`, and
  returns sanitized egress telemetry with the run report.
- Daemon audits egress attempts (allowed host:443 + bytes; rejected closed codes)
  and the sandbox backend; ACP drafts still flow through the unchanged Phase 0
  precheck → tightening reviewer → human hold/deny pipeline and never auto-send.
- CLI env/config validation, hidden `sandbox-relay` subcommand, `doctor` JSON
  `acp_sandbox` block and warnings; docs/threat-model/residual updates.
- Tests proving escape attempts fail (filesystem, network, secrets, signals/env,
  seccomp), proxy authentication/SSRF/allowlist/byte-count/failure behavior, and
  fail-closed behavior when the OS backend or harness is unavailable.

**Non-goals (Phase 1)**

- Harnesses other than OpenCode (Claude Code, Codex, Gemini, custom commands)
  are explicitly rejected by the production runtime and CLI.
- TLS MITM, SOCKS proxy, arbitrary ports/paths, wildcard allowlists, or
  domain-fronting support. TLS is end-to-end between harness and provider through
  an opaque CONNECT tunnel.
- Same-UID host compromise of the Peergent process/human terminal, compromised
  OS/kernel, or malicious provider. A sandboxed harness that steals its *own*
  staged provider credential can still use it for allowlisted provider traffic;
  the staged credential is scoped to the provider and destroyed with the run.
- Cross-platform non-Unix support (fail closed).
- Containers/gVisor, Landlock-only mode, CPU/RSS cgroup budgets (documented
  residual; bwrap namespaces + timeout/process cleanup remain), full persistent
  OpenCode configuration/plugin marketplace, login OAuth browser flow.
- Phase 2 quick replies/templates/schema v10/MCP 6th tool; Phase 3 connector
  vault/privsep.

**Anti-goals**

- Never silently fall back to spawning the harness directly if `bwrap` is missing,
  AppArmor/user namespaces deny bwrap, or staging/proxy fails; macOS never uses a
  loopback-permissive Seatbelt profile for OpenCode v2.
- Never inherit the parent environment into the harness; never pass provider API
  keys via env; never mount/copy the user's whole `$HOME`, `~/.config/opencode`,
  `~/.local/share/opencode`, daemon data dir, keychain, or SSH sockets.
- Never put proxy tokens, auth secrets, peer text, prompt text, or raw proxy
  targets into errors, audit, doctor, or logs.
- Never weaken Phase 0 send authorization or reviewer triage in this phase.

## 3. Approaches considered

1. **Per-run container/VM** (Docker/lima/firecracker). Strongest network and
   filesystem boundary, but requires an installed runtime/daemon, image management,
   and heavy startup; unavailable on typical user laptops. Rejected for Phase 1;
   remains a possible enterprise hardening.
2. **Landlock + seccomp + env sanitization only.** No mount namespace isolation
   and no way to mediate connect destinations with classic BPF (sockaddr pointers
   cannot be filtered safely). Rejected as incomplete.
3. **Strict Linux kernel sandbox + per-run host egress proxy, macOS fail-closed**
   (chosen after adversarial review rev 2 C1):
   - Linux bubblewrap (`bwrap`) with a fresh tmpfs root remounted read-only after
     mounts, explicit user/pid/net/ipc/uts/cgroup-try namespaces,
     `--disable-userns --assert-userns-disabled`, narrow runtime subtrees
     (`/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/lib64`, `/usr/libexec`,
     `/usr/share`; never `/usr` whole or `/usr/local`) and CA-only trust paths
     (never `/etc/ssl` root, `/etc/pki` root, or private-key dirs), canonical
     harness/relay bound at fixed `/run/peergent/harness|relay`, writable
     ephemeral workspace bound at `/workspace`, `/proc`, minimal `/dev`,
     synthetic etc files, cleared env, cap-drop, die-with-parent, new session,
     and a seccomp BPF filter.
   - Host proxy listens on a private 0700 Unix socket; the in-sandbox relay
     listens on `127.0.0.1:0` inside the isolated netns and forwards to the
     mounted host socket, so the harness only ever sees
     `http://peergent:<token>@127.0.0.1:<port>`.
   - **macOS rejected for Phase 1:** OpenCode v2.6.7 `acp` unconditionally spawns
     `opencode serve --stdio --port 0` (ephemeral loopback port; no CLI/config/env
     override; `--server` rejected for `acp`). Seatbelt cannot allow only the
     egress proxy port without allowing `localhost:*`; the only viable profile
     exposes all host loopback services and permits local-address/LAN listeners
     (`network-inbound (local ip "localhost:PORT")` still allows bind `0.0.0.0`
     and LAN accept). Path/sysctl/keychain profile hardening cannot remove that
     network hole. Phase 1 therefore fails closed on macOS; Apple Containerization
     microVM is tracked as Phase 1b.
   - Unsupported platforms/backends/harnesses fail closed.

## 4. Crate and module boundaries

New workspace member `crates/peergent-sandbox`:

- `policy.rs`: pure validation — hostname normalization/allowlist, public-IP
  classification, proxy token generation/constant-time check, basic/bearer auth
  parsing helpers, closed rejection codes.
- `proxy.rs`: `EgressProxy` host server:
  - `EgressProxy::start_tcp(allowed_hosts) -> Result<(EgressProxy, SocketAddr)>`;
  - `EgressProxy::start_unix(allowed_hosts, path) -> Result<EgressProxy>`;
  - exposes endpoint/allowlist metadata to callers/tests; token material is never in
    `Debug`, and TCP proxy URL formatting is a crate-internal test helper;
  - `shutdown(self) -> EgressReport` sets stop, joins accept/worker threads, and returns
    bounded `EgressEvent`s + dropped count; detached DNS/connect helpers hold no
    token/events and may finish in the background up to their 5 s deadline;
  - `Drop` repeats shutdown idempotently so cancellation cannot leave a listener.
  - max 32 concurrent tunnels, 64 header lines, 8192-byte handshake, 1024-byte
    line, 5 s handshake/connect timeout, 200 ms copy poll for shutdown; no separate
    idle ceiling beyond the run timeout + stop flag.
- `relay.rs`: `run_relay(unix_socket, token, command)` for Linux inside-sandbox
  relay; binds `127.0.0.1:0`, sets proxy env for child, removes internal token
  variable, forwards TCP↔Unix, waits/propagates the harness exit. Pure safe std
  code; exports helper for CLI hidden subcommand.
- `linux.rs`: bwrap argument builder, narrow mount set + `--remount-ro /`,
  seccomp classic BPF builder (arch/x32 check + blocklist + socket allowlist),
  fd pass via safe rustix fcntl, relay command assembly, minimal env, probe.
- `seccomp.rs`: pure BPF builder/encoder for aarch64/x86_64.
- `lib.rs`: public `SandboxConfig`, `SandboxLaunch` (program, args, host/guest
  cwd, backend, fd guards), `diagnose() -> SandboxDiagnostics`,
  `prepare_launch(...)`, fail-closed non-Unix stubs.
- `error.rs`: closed `SandboxError` with `code()` stable strings.

`peergent-acp` gains:

- `staging.rs`: read-only OpenCode v2 SQLite `credential` table reader (bounded
  busy timeout + JSON length bound, OpenCode active DESC/time_created DESC/id DESC
  selection, metadata-free API-key only, OAuth/metadata fail closed), legacy
  `auth.json` fallback only when no v2 DB exists, minimal per-run `auth.json` +
  generated `opencode.json` (0700 dirs/0600 files), bounded model auto-detection
  from strict-JSON host config, doctor credential-store inspection (no keys).
- `sandbox` config in `AcpRuntime`: allowed hosts, auth providers (default
  `opencode-go`), optional model, optional relay binary path, optional auth path
  (default resolved from host `XDG_DATA_HOME`/`HOME`). Debug remains secret-free.
- runtime flow: validate harness preset exactly `opencode`/`opencode acp` →
  resolve canonical executable → sandbox preflight → stage auth/home → start proxy
  → prepare sandbox launch → spawn → existing ACP v1 loop → stop proxy → report
  with `backend` + egress events. Unsupported preset/custom command returns
  `AcpError::UnsupportedHarness` before any side effect.
- `AcpRunReport` adds `backend: String` (`"bubblewrap"` in production, `"none"`
  for test-support unsandboxed runs or pre-sandbox failures) and
  `egress: EgressReport`.
- A `test-support` Cargo feature (never default, never enabled by production
  build) adds `AcpRuntime::new_unsandboxed_for_tests` so existing mock harness
  tests keep exercising protocol/pipeline edges; all production constructors are
  sandbox-required and integration tests assert unsupported/fail-closed paths.

CLI:

- `build_acp` accepts `PEERGENT_ACP_AGENT=opencode` only; rejects
  `PEERGENT_ACP_COMMAND` and other presets with clear messages. Parses:
  - `PEERGENT_ACP_ALLOWED_HOSTS` (comma-separated exact lowercase-normalizable
    DNS names, no wildcards/IPs/ports; unset defaults to exact `["opencode.ai"]`
    only for the single default `opencode-go` provider; explicit empty = deny
    all);
  - `PEERGENT_ACP_AUTH_PROVIDERS` (comma-separated provider ids; default
    `opencode-go`);
  - `PEERGENT_ACP_MODEL` (optional safe model string);
  - existing `PEERGENT_ACP_TIMEOUT_SECS`;
  - sets relay binary to canonical `current_exe`.
- hidden `peergent sandbox-relay --unix-socket <path> --token-file <path> --
  <program> [args...]`.
- `doctor` adds `"acp_sandbox"` diagnostics object (backend availability, closed
  reason, sanitized detail, remediation, userns/AppArmor detection on Linux,
  allowed hosts/providers, credential store kind/providers/oauth/missing,
  Linux OpenCode binary/version when ACP configured) and warnings when ACP
  configured but sandbox/credentials unavailable; `status` keeps `acp_mode`
  (and adds no secret fields).
- doctor probes are benign, read-only local commands with timeouts.

Daemon:

- `acp_draft` audits egress telemetry before outcome handling:
  - `acp_egress` for established tunnels: `{rel_id, peer_agent_id, agent, host,
    port: 443, bytes_up, bytes_down}`;
  - `acp_egress_rejected` for rejected handshake/connect/SSRF/auth attempts:
    `{rel_id, peer_agent_id, agent, reason}` (no raw unvalidated target);
  - `acp_egress_dropped` if bounded buffer overflowed: `{rel_id, ..., count}`.
  - `acp_drafted`/`acp_failed` include `sandbox` backend code; error codes remain
    closed `AcpError::code()` values.
- No change to authorization, approval holds, reviewer path, or MCP tools.

## 5. Security invariants

1. **Fail closed:** unsupported OS/backend/harness, missing/failed `bwrap` probe,
   staging failure, proxy bind failure, or failed launch preparation returns an
   error and spawns zero harness processes. No production path disables the
   sandbox; non-Unix stubs fail closed.
2. **Filesystem (narrow mounts):** harness can read only narrow runtime subtrees
   (`/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/lib64`, `/usr/libexec`,
   `/usr/share`), CA-only trust/config material (`/etc/ssl/certs`, public CA
   bundles, `/etc/ssl/openssl.cnf`, `/etc/ca-certificates`, safe `/etc/pki` CA
   paths, loader/locale files), its canonical executable at
   `/run/peergent/harness`, synthetic `/etc/*`, and its ephemeral writable
   `/workspace`; sandbox root is remounted read-only after mounts. Never mount
   whole `/usr`/`/usr/local`, `/etc/ssl` root/private, or `/etc/pki` root/private.
   Host `$HOME`, daemon data dir/SQLite store, keychain, SSH sockets, and user
   OpenCode data/config are unreadable/unwritable. Mountinfo host source paths
   remain visible (documented residual).
3. **Environment:** parent env is not inherited. Child gets only fixed safe vars
   (HOME/XDG/TMP/PATH/locale/TERM/NO_COLOR/USER/LOGNAME) and proxy URLs; all
   `PEERGENT_*` (including passphrase/provider keys), cloud/SSH/Kubernetes vars,
   `LD_*`/`DYLD_*`/`NODE_OPTIONS`, and host provider keys are absent. Proxy URL
   contains the per-run 256-bit token; never argv/audit/logs.
4. **Auth staging:** selected providers are read from OpenCode v2 `opencode.db`
   `credential` table read-only (legacy `auth.json` only when no v2 DB exists),
   using OpenCode's `active DESC, time_created DESC, id DESC` selection; only
   metadata-free API-key entries are staged into ephemeral HOME `auth.json`
   (0600); OAuth/metadata fail closed; minimal `opencode.json`; no whole DB/config
   copy/mount.
5. **Network (Linux):** netns has loopback only and reaches host only through the
   mounted relay/Unix socket. The host proxy accepts only authenticated HTTP
   CONNECT to exact allowlisted DNS `host:443`; rejects IP literals, wildcard/
   IDN/port/path tricks, malformed/oversized handshakes, bad tokens (generic
   response), and any DNS result containing non-global/private/loopback/link-local/
   CGNAT/multicast/documentation/reserved IPv4/IPv6 (including all IPv4-mapped/
   translated forms). Connects to validated public IP directly (no re-resolution)
   with total deadline.
6. **Seccomp (Linux):** arch + x32 check; EPERM for io_uring_*, ptrace,
   process_vm_*, kcmp/process_mrelease/pidfd_*, keyctl/add_key/request_key, bpf,
   perf_event_open, userfaultfd, mount/umount2/pivot_root/chroot, open_tree/
   move_mount/fsopen/fsconfig/fsmount/fspick/mount_setattr, unshare/setns, kexec*,
   module syscalls, open_by_handle_at/name_to_handle_at, swapon/swapoff/reboot/
   acct; `clone3` ENOSYS; `clone(CLONE_NEW*)` denied; socket families allowlisted
   UNIX/INET/INET6/NETLINK. Filter loaded via bwrap before exec; failure fatal.
7. **Process cleanup:** Unix process-group TERM→KILL supervision stays in ACP
   runtime; Linux adds `bwrap --die-with-parent --new-session` and explicit
   user/pid/net/ipc/uts/cgroup-try namespaces + `--disable-userns
   --assert-userns-disabled`; relay returns child exit and workers stop; proxy
   listener/worker threads stop on drop (DNS lookup isolated/abandonable; upstream
   connect bounded by total 5s timeout and waited with stop polling so shutdown is
   not blocked by an in-flight connect; detached helpers keep no token/events).
8. **Audit hygiene:** egress events carry only allowlisted canonical host or
   closed reason codes; never Authorization headers/tokens/unvalidated targets/
   DNS/auth contents; bounded 64 events + dropped count. Allowed audit host+bytes;
   rejected audit closed reason only.
9. **Doctor honesty:** probes actual base bwrap flags/mounts/seccomp/loopback and
   reports closed userns/AppArmor reason/remediation; stock Ubuntu 24.04
   AppArmor restriction reports `userns_unavailable` and ACP fails closed; macOS
   reports `opencode_loopback_incompatible`; no secrets in doctor.

## 6. Backend details

### macOS (fail closed in Phase 1)

- OpenCode v2.6.7 `opencode acp` invokes the standalone endpoint helper which
  always spawns `opencode serve --stdio --port 0`; the ACP command rejects
  `--server`, and no environment/config option disables or pins that server. The
  ACP process must reach that ephemeral loopback port and the server must listen
  on loopback. Seatbelt has no address-scoped loopback-only rule: allowing
  `network-outbound localhost:*` reaches every host loopback service, and
  `network-inbound (local ip "localhost:PORT")` allows binding `0.0.0.0`/LAN
  addresses on that port (rev 2 C1 evidence).
- Thus Phase 1 does **not** ship a Seatbelt OpenCode backend. `diagnose()`
  reports `available=false`, `backend="none"`,
  `reason="opencode_loopback_incompatible"` with remediation; `AcpRuntime` fails
  with `SandboxUnavailable` before any workspace/proxy/harness spawn. A
  future macOS backend requires a microVM (Apple Containerization) or an
  OpenCode-supported single-process ACP mode; both are out of Phase 1 scope.
- Seatbelt profile hardening discovered in review (filtered
  `process-info-pidinfo`, narrow `/Library`, `/dev`, `/private/etc`) is recorded
  for any future Seatbelt tooling, but is not used for OpenCode v2.

### Linux bubblewrap

- Resolve `bwrap` (prefer `/usr/bin/bwrap`, then absolute PATH entries only; never
  relative/empty PATH entries) and require probe success in doctor; actual launch
  uses the canonical bwrap path.
- Fresh tmpfs root; explicit `--unshare-user --unshare-pid --unshare-net
  --unshare-ipc --unshare-uts --unshare-cgroup-try` (not `--unshare-all`, which
  turns user/cgroup unsharing into best-effort `-try`), `--disable-userns
  --assert-userns-disabled --die-with-parent --new-session --cap-drop ALL
  --clearenv`; `--proc /proc --dev /dev --tmpfs /tmp`; narrow ro-binds runtime
  subtrees (`/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/lib64`, `/usr/libexec`,
  `/usr/share`; never whole `/usr` or `/usr/local`) with matching
  `/bin`,`/sbin`,`/lib`,`/lib64` symlinks/binds; CA-only trust paths
  (`/etc/ssl/certs`, public bundles, `/etc/ssl/openssl.cnf`,
  `/etc/ssl/openssl.cnf.d`, `/etc/ca-certificates`, `/etc/pki/ca-trust`,
  `/etc/pki/tls/certs`, `/etc/pki/tls/ca-bundle.crt`, `/etc/pki/tls/openssl.cnf`,
  `/etc/alternatives`, loader/localtime files; never `/etc/ssl` root, `/etc/pki`
  root, or any private-key tree); synthetic `/etc/hosts|resolv.conf|passwd|group|
  nsswitch.conf`; canonical ELF harness/relay bound at fixed
  `/run/peergent/harness|relay`; control dir ro-bound at `/run/peergent-proxy`;
  writable workspace bound at `/workspace`; `--remount-ro /` after mounts;
  `--chdir /workspace/work`; fixed env via `--setenv` (no token in env/argv).
- Host proxy listens on `<control>/proxy.sock` 0600; token in `<control>/token`
  0600; bwrap argv contains only the token-file path, never the token.
- Relay command: `/run/peergent/relay sandbox-relay --unix-socket
  /run/peergent-proxy/proxy.sock --token-file /run/peergent-proxy/token --
  /run/peergent/harness acp`. Relay caps at 32 concurrent connections, never
  writes stdout, strips host/proxy env, sets proxy vars for the harness child.
- Seccomp filter built in Rust as little-endian `sock_filter` bytes for aarch64
  and x86_64: arch check, x32 reject, EPERM blocklist (io_uring_*, ptrace,
  process_vm_*, kcmp, process_mrelease, pidfd_getfd/open, keyctl/add_key/
  request_key, bpf, perf_event_open, userfaultfd, mount/umount/pivot_root/chroot,
  open_tree/move_mount/fsopen/fsconfig/fsmount/fspick/mount_setattr, unshare/setns,
  kexec*, module syscalls, open_by_handle_at/name_to_handle_at, swapon/swapoff/
  reboot/acct), `clone3` returns ENOSYS (libc fallback), `clone` denies
  CLONE_NEW* flags, `socket` allowlists UNIX/INET/INET6/NETLINK. Written to
  control dir 0600, CLOEXEC cleared via safe rustix fcntl, fd passed via
  `--seccomp <fd>`, file guard kept alive across spawn.
- Guest layout: workspace mounted at `/workspace`; HOME/XDG/TMP/session cwd use
  `/workspace/...`; `session/new` cwd is `/workspace/work`.

## 7. Environment/config contract

- New envs (CLI): `PEERGENT_ACP_ALLOWED_HOSTS`, `PEERGENT_ACP_AUTH_PROVIDERS`,
  `PEERGENT_ACP_MODEL`; existing `PEERGENT_ACP_AGENT=opencode`,
  `PEERGENT_ACP_TIMEOUT_SECS`. `PEERGENT_ACP_COMMAND` and non-opencode presets
  are configuration errors in Phase 1.
- Provider ids `[a-z0-9._-]{1,64}` (1..=8 entries); model
  `[A-Za-z0-9._:/-]{1,128}`; host validation per §5. Default auth providers
  `opencode-go`.
- UX-preserving safe defaults: `PEERGENT_ACP_ALLOWED_HOSTS` **unset** with the
  default single provider `opencode-go` yields the exact allowlist
  `["opencode.ai"]` (no wildcard; doctor reports the effective allowlist).
  Setting the env (including empty/whitespace = explicit deny-all) overrides it.
  Any other/extra provider without an explicit allowlist is a CLI configuration
  error naming the required env, never a broad automatic allow.
- `PEERGENT_ACP_MODEL` overrides auto-detection. When unset, the CLI/staging may
  read only a bounded regular strict-JSON `model` string from
  `$XDG_CONFIG_HOME/opencode/opencode.json` or
  `$HOME/.config/opencode/opencode.json` (<=64 KiB; parsed without copying any
  other fields; ignored when absent/invalid or when its provider prefix is not
  one of the staged providers). The generated per-run minimal config contains
  only `$schema` and this optional `model`; OpenCode's own default applies if
  none is selected.
- Staging reuses the existing OpenCode login: primary source is
  `$XDG_DATA_HOME/opencode/opencode.db` or `$HOME/.local/share/opencode/opencode.db`
  read-only (OpenCode `active DESC, time_created DESC, id DESC`, metadata-free
  API-key entries only; OAuth/metadata fail closed); legacy `auth.json` is used
  only when no v2 DB exists; no user re-login or host config directory mount.
  `PEERGENT_ACP_AUTH_PATH` is not a user env; library tests may set an explicit
  path via builder API only. Read-only SQLite may create `-wal`/`-shm` sidecars
  on WAL DBs; main DB/rows are never written.
- Doctor reports effective allowlist/providers and one-line remediation for
  unavailable sandboxes (e.g. `install bubblewrap`,
  `Ubuntu 24.04 AppArmor/userns restriction`), keeping setup low-friction without
  weakening any boundary.

## 8. Errors and audit vocabulary

`SandboxError::code()` closed codes: `unsupported_platform`, `backend_unavailable`,
`unsupported_harness`, `invalid_config`, `workspace`, `proxy`, `relay`,
`seccomp`, `spawn`, `probe_failed`. Proxy rejection/audit codes are closed
`ProxyReject` strings: `proxy_malformed`, `proxy_auth_failed`,
`proxy_host_not_allowed`, `proxy_port_not_allowed`, `proxy_ssrf_blocked`,
`proxy_dns_failed`, `proxy_upstream_failed`, `proxy_too_many_connections`.

`AcpError` adds: `UnsupportedHarness`, `SandboxUnavailable`, `AuthStaging`,
`EgressProxy`, `SandboxLaunch`, with `code()` strings `unsupported_harness`,
`sandbox_unavailable`, `auth_staging`, `egress_proxy`, `sandbox_launch`. Existing
codes unchanged. Strings sanitized; no auth/token/header/host raw content.

## 9. Verification and exit gate

- `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`.
- Debug `cargo test --workspace` and release `cargo test --workspace` zero failures.
- Proxy tests: token/auth (wrong/missing/duplicate/malformed, Basic/Bearer,
  constant-time helper), allowlist normalization/rejections, CONNECT target parse,
  port != 443, IP literal, trailing garbage/oversize headers, generic 403, fake
  connector tunnel byte counts + bounded events + dropped count, SSRF ranges
  (all non-public v4/v6 + mapped), DNS failure, upstream failure, shutdown cleanup,
  max connections.
- macOS tests: fail-closed diagnostics (`opencode_loopback_incompatible`),
  `prepare_launch` `backend_unavailable`, production AcpRuntime
  `sandbox_unavailable` before spawn; no Seatbelt OpenCode path.
- Linux tests (Colima Ubuntu 24.04 VM, also unit tests): probe binary cannot read
  host secret, cannot write outside `/workspace` (root/`/etc` remounted read-only),
  cannot see `/etc/ssl/private`/`/usr/local/etc`, cannot reach host TCP/Unix
  listeners, no env leak, workspace write/proxy 403 denial works; seccomp bytes
  decode both arches; AF_VSOCK/unshare/clone-new blocked; process-group kill
  leaves no relay/harness; production sandboxed fake-OpenCode runtime works;
  mount-list excludes whole `/usr`, `/etc/ssl`, `/etc/pki`, `/usr/local`;
  doctor reports `userns_unavailable` under default Ubuntu 24.04 AppArmor
  restriction and available when userns permitted. E2E tests fail by default when
  backend unavailable (explicit opt-out env only for developer machines).
- ACP tests: `opencode` only; unsupported/custom fails closed before spawn;
  staging filters providers, permissions 0600/0700, missing auth/bad JSON/size
  errors with no secrets; sandboxed fake `opencode` response path and egress audit
  events; `test-support` keeps existing mock protocol/pipeline coverage.
- CLI tests: env parsing valid/invalid, rejection of `PEERGENT_ACP_COMMAND` and
  other presets, doctor `acp_sandbox` fields/warnings, help hidden relay, README/
  PROTOCOL/THREAT_MODEL/ROADMAP/CHANGELOG updates; `scripts/check_links.py`.
- Adversarial subagent review of spec/plan before implementation and final review
  of diff/evidence must find no open Critical/Important security gap; findings
  fixed with regression tests.
- Frontend unaffected (no web changes expected; existing web checks re-run if
  status DTO unchanged).
- Record evidence in `docs/security/2026-12-29-redteam-alpha3.md` (Phase 1 section)
  and progress ledger; no `/tmp` dependency in committed report.

## 10. Residual after Phase 1 (must be documented truthfully)

- macOS ACP is fail-closed in Phase 1 (`opencode_loopback_incompatible`); Apple
  Containerization microVM backend is future Phase 1b. Seatbelt is not used for
  OpenCode v2.
- Stock Ubuntu 24.04 `bubblewrap` 0.9.0 ships no AppArmor profile; with default
  `kernel.apparmor_restrict_unprivileged_userns=1` doctor reports
  `userns_unavailable` and ACP fails closed. An admin-approved bwrap AppArmor
  profile/policy is required; globally setting the sysctl to 0 is not a
  recommended default. No fallback to unsandboxed.
- Mountinfo inside the sandbox reveals host source paths (not contents); accepted
  residual. SQLite read-only WAL open may create `-wal`/`-shm` sidecars; main DB
  is never written.
- CPU/RSS cgroup budgets and anti-fork-bomb limits are not implemented; timeout +
  process-group cleanup + PIDs/namespace remain. A malicious harness can still
  consume CPU/memory until timeout.
- Same-UID host process compromise, malicious proxy/provider, side channels,
  kernel exploits, and compromised OS are out of scope.
- A sandboxed harness could use its staged provider credential against the
  allowlisted provider host (capability inherent to letting it call the provider).
- Staged OpenCode auth supports metadata-free static API-key entries (e.g.
  `opencode-go`); OAuth and metadata-bearing credentials fail closed; only
  `opencode` harness is supported.
- Linux network restrictions depend on bwrap/netns/seccomp correctness; the
  proxy is the only host egress. No TLS inspection. Real OpenCode v2.7.0 runs
  were independently verified through production AcpRuntime/proxy (explicit,
  auto-detected, and absent model); startup may attempt non-allowlisted hosts
  that are rejected/audited closed while exact `opencode.ai` serves the model.
  CPU/RSS cgroup/disk/fork limits are future work.
- Phase 2 quick replies/templates/schema v10/6th MCP tool and Phase 3 connector
  vault/privsep remain deferred; M4 exit gate also still requires classifier/
  taint/red-team items outside Phase 1.


## 11. Adversarial design review resolutions (binding rev 2, 2026-12-29)

A fresh adversarial reviewer attacked rev 1 and proved C1–C5 + I1–I8 empirically
on macOS 27.3.1 / OpenCode 2.6.7 / Linux bubblewrap source. Resolutions:

- **C1 (macOS Seatbelt/OpenCode loopback):** accepted. Phase 1 macOS is
  fail-closed (`opencode_loopback_incompatible`); no Seatbelt OpenCode launch.
  Evidence: `opencode acp` calls the standalone endpoint helper unconditionally;
  spawned `serve --stdio --port 0`; ACP rejects `--server`; Seatbelt
  `localhost:*` exposes host loopback services and local-address bind/LAN accept.
  MicroVM (Apple Containerization) is Phase 1b.
- **C2 (OpenCode v2 credentials in SQLite):** accepted. Staging reads
  `~/.local/share/opencode/opencode.db` (`credential` table) read-only, copies
  only selected API-key entries into ephemeral `auth.json`; legacy `auth.json`
  only when v2 DB absent; OAuth fails closed explicitly; doctor reports store
  kind/providers/oauth/missing without keys.
- **C3 (Seatbelt sysctl/keychain/path holes):** relevant only to future Seatbelt
  tooling; recorded (filtered process-info, narrow `/Library`/`/dev`/`/etc`,
  `remote tcp`). Not used for OpenCode v2.
- **C4 (Linux namespace seccomp gaps):** accepted. Explicit namespace flags
  (no `--unshare-all`), `--disable-userns --assert-userns-disabled`, expanded
  seccomp blocklist + clone flags/clone3 ENOSYS/socket allowlist/x32 reject;
  probe exercises the same base flags + seccomp + mounts.
- **C5 (test-support / harness validation):** accepted. Production constructor
  always sandbox-required; `test-support` non-default feature adds only
  `new_unsandboxed_for_tests`; runtime validates exact `opencode`/`opencode acp`,
  PATH-resolved canonical ELF, no setuid/setgid/scripts; release dependency tree
  verified without test-support; production path uses fixed sandbox env, not
  `filtered_child_env` (test-support only).
- **I1–I4 (proxy/relay/runtime):** accepted. Strict CONNECT grammar/status,
  DNS isolation with abandoned-lookup cap and non-blocking shutdown, total
  connect deadline, events never carry rejected host, token via 0600 file (not
  argv), relay connection cap/no stdout, workspace/control cleanup hardened
  (read-only dirs, stale >24h sweep), guest cwd `/workspace/work`.
- **I5–I8 (SSRF/CLI/doctor/tests):** accepted. Public-IP table covers special
  ranges/mapped/NAT64/6to4/Teredo/doc; doctor probes base bwrap flags/mounts/seccomp/
  loopback (full workspace/control/harness/relay bind checks happen in `prepare_launch`),
  reports closed userns/AppArmor diagnostics + credential store + Linux OpenCode
  binary/version when ACP configured; egress audit helper/tests; Linux E2E escape +
  sandboxed runtime tests with mock OpenCode; mac fail-closed tests.
- **Final code review + delta re-review (2026-12-30):** 0 Critical; 5 Important fixed
  with regression tests (OpenCode active/created/id credential ordering + byte bound;
  non-Unix stubs/docs; absolute-PATH-only bwrap/opencode + doctor probe gating; spec/plan
  rev 2; E2E fail-by-default + deterministic locked-DB test). Minor shutdown/counting/
  doctor-metadata/spec/test nits fixed; delta re-review found 0 Critical/Important.
  Final evidence: host debug+release 730/0/6; Linux 95/0; narrowed-mount real OpenCode
  2.7.0 model run succeeded (`NARROW_MODEL_OK`); see red-team report §8.5.
