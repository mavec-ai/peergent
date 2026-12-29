# Peergent M4 Phase 1 — ACP OS sandbox + egress mediation (plan)

> **Revision 2 note (binding):** Task 3/4 text below still mentions Seatbelt
> profile/escape work from rev 1; that is **superseded** by the Revision 2 section
> at the bottom and the rev 2 design spec. Phase 1 ships Linux strict only; macOS
> fails closed (`opencode_loopback_incompatible`) and microVM backend is Phase 1b.
> Mounts are narrow CA/runtime subtrees + `--remount-ro /`; OpenCode v2 SQLite
> staging uses `active DESC, time_created DESC, id DESC`; Linux E2E tests fail by
> default when the backend is unavailable (explicit developer opt-out env only).

**Spec:** `docs/superpowers/specs/2026-12-29-peergent-m4-phase1-acp-sandbox-design.md`
**Predecessor:** Phase 0 complete on `m4-security-hardening` through `3a57da1`.
**Goal:** deliver `peergent-sandbox`, OpenCode-only sandboxed ACP, per-run
authenticated egress proxy, Linux relay + seccomp, staging, doctor, tests/docs/
adversarial review; no unsandboxed fallback; no schema/protocol/MCP change.

## Task 0 — Documentation + adversarial design review

- Write spec + this plan.
- Dispatch a fresh adversarial subagent to attack the design for missing gaps/
  bypasses (fake sandbox assumptions, proxy SSRF/DNS, Seatbelt holes, Linux
  namespaces/seccomp, OpenCode runtime needs, secret staging, fail-open paths,
  testability). No tracked writes from reviewer.
- Resolve every accepted finding in spec/plan before implementation diverges.

## Task 1 — `peergent-sandbox` crate foundation + pure policy

- Add workspace member + `peergent-sandbox`/deps; `#![forbid(unsafe_code)]`.
- `official` host validation (`normalize_allowed_hosts`), IP classification,
  token gen/compare helpers, closed errors, diagnostics structs.
- RED/GREEN unit tests for all allow/deny host and IPv4/IPv6 class cases,
  constant-time compare, token format, error codes.
- Commit: `feat(sandbox): add closed policy, errors, and diagnostics foundations`.

## Task 2 — Host egress proxy + relay

- Implement bounded HTTP CONNECT proxy with TCP and Unix listeners, Basic/Bearer
  token auth, exact host:443 allowlist, public-IP-only resolver/connect, generic
  403, shutdown-safe copy threads, bounded events (64) + dropped counter.
- Implement `run_relay` for Linux (bind loopback ephemeral, child env proxy URLs,
  strip internal token var, TCP↔Unix relay, exit propagation) + unit tests.
- Proxy unit tests with fake connector (auth/allowlist/parse/limit/SSRF/tunnel
  bytes/events/limits/cleanup) and real loopback listener handshake tests
  (reject paths; no external network required).
- Commit: `feat(sandbox): add authenticated CONNECT egress proxy and relay`.

## Task 3 — Backends: Seatbelt + bubblewrap + seccomp

- Seatbelt profile builder/escape + `sandbox-exec` command assembly; launch
  control dir; probe/detect; unit tests for profile contents/escaping/args.
- Linux bwrap builder: minimal mounts, unshare-all/die-with-parent/new-session/
  cap-drop/clearenv, env, workspace guest mapping, relay command, proxy dir;
  seccomp BPF builder + fd prep (rustix fcntl no CLOEXEC); probe/detect with
  closed reason classification; unit tests for args/mount filtering/seccomp bytes.
- Public `diagnose()` and `prepare_launch()` returning command + guards/guest
  layout; no direct unsandboxed fallback.
- Commit: `feat(sandbox): add Seatbelt, bubblewrap, seccomp, and doctor probes`.

## Task 4 — Sandbox escape E2E probe binary + tests

- Add test-only `sandbox-probe` binary (under `peergent-acp-mock`) that attempts:
  read/write host secret, write outside workspace, arbitrary host TCP connect,
  daemon Unix socket connect, keychain path read, env leak check, workspace write,
  and (Linux) AF_VSOCK socket / unshare launch; writes JSON report inside workspace.
- Integration test in `peergent-acp-mock/tests/sandbox_escape.rs` launches probe
  through `peergent-sandbox` on macOS Seatbelt and Linux bwrap; asserts denials and
  allowed workspace operation; fail-closed assertions when backend unavailable;
  proxy Unix/TCP smoke as applicable.
- Commit: `test(sandbox): prove filesystem, network, and env escapes are denied`.

## Task 5 — OpenCode staging + ACP runtime integration

- `peergent-acp` depends on `peergent-sandbox`; add runtime sandbox options
  (`allowed_hosts`, auth providers default `opencode-go`, optional model, auth
  path, relay binary). Add `test-support` feature + `new_unsandboxed_for_tests`.
- Implement staging module (read auth bounded/regular, filter selected provider
  entries, write 0600 auth + minimal config, 0700 dirs, no host config copy).
- Runtime: strict `opencode`/`opencode acp` validation, canonical PATH resolve,
  preflight fail-closed, stage, start proxy, sandbox launch, existing ACP loop,
  proxy shutdown, report backend/egress. Env set only fixed safe vars + proxy;
  remove parent-env inheritance.
- Update `AcpRunReport`/errors/code; daemon audits egress events + sandbox backend.
- Update existing mock tests to test-support constructor (explicitly), add tests
  for fail-closed unsupported/custom/backend errors, staging filtering/perms/
  missing/bad JSON/size, sandboxed fake `opencode` path, egress audit.
- Commit: `feat(acp): run OpenCode only inside the OS sandbox with staged auth`.

## Task 6 — CLI config, relay subcommand, doctor, docs

- `build_acp` rejects `PEERGENT_ACP_COMMAND`/non-opencode; parses allowed hosts
  (unset default provider `opencode-go` -> exact `opencode.ai`; explicit empty =
  deny all; unknown providers require explicit allowlist), auth providers, model
  (env or bounded strict-JSON auto-detect); sets relay binary=current_exe;
  validates safely.
- Hidden `sandbox-relay` command wired to `peergent-sandbox::relay::run_relay`.
- `doctor` adds `acp_sandbox` object + warnings; update env-cleanup lists/tests.
- Update README, PROTOCOL, THREAT_MODEL, ROADMAP, CHANGELOG, ADAPTERS,
  red-team report Phase 1 section; keep links clean.
- Commit: `feat(cli): wire sandboxed ACP config, relay command, and doctor`.

## Task 7 — Full verification, Linux + macOS evidence, final adversarial review

- `cargo fmt --check`; `cargo clippy --workspace --all-targets -- -D warnings`;
  debug + release `cargo test --workspace`; web checks if affected; adapter smoke;
  `scripts/check_links.py`; key/token secret scan of diff/artifacts.
- macOS: sandbox escape tests + real OpenCode startup/provider smoke through proxy
  (budgeted, no key logging) as feasible; record.
- Linux (Colima Ubuntu 24.04 VM): install toolchain/bwrap, run sandbox tests with
  userns permitted and doctor failure with default AppArmor restriction, record
  evidence honestly.
- Fresh adversarial review subagent on full diff/tests/evidence; fix all accepted
  Critical/Important (and reasonable Minor) with regression tests; re-run gates.
- Update progress ledger; final report with residuals; no push/tag without approval.

## Revision 2 (binding after adversarial design review)

- **macOS:** does not launch OpenCode in Seatbelt; fails closed with
  `opencode_loopback_incompatible` (OpenCode v2 ACP internal ephemeral loopback
  server cannot be confined to proxy-only egress/inbound by SBPL). Doctor and
  runtime fail closed; macOS microVM is Phase 1b. Tasks 3/4 Seatbelt launch parts
  are replaced by fail-closed diagnostics/tests.
- **Staging:** read OpenCode v2 SQLite `opencode.db` `credential` table read-only
  (API-key only, OAuth fail-closed), legacy `auth.json` fallback only if no v2 DB;
  minimal generated HOME; doctor store/binary/version info.
- **Linux:** explicit unshare flags + disable/assert userns; expanded seccomp
  (clone flags, clone3 ENOSYS, socket allowlist, x32, pidfd/mount/io_uring/etc.),
  token via 0600 file not argv, relay cap/no-stdout, synthetic etc files, fixed
  guest `/run/peergent/harness|relay`, `/workspace/work` guest cwd.
- **Proxy/relay/workspace:** strict CONNECT parser, auth-before-target, DNS
  isolation with abandoned cap, total connect deadline, no host on rejected
  events, bounded events + dropped, hardened workspace/control cleanup + stale
  sweep, test-support feature isolation.
- **Tests:** Linux E2E sandbox-probe (host secret read/write, host loopback TCP,
  host Unix socket, env leak, workspace write, proxy denial, vsock/unshare
  seccomp), production AcpRuntime with fake OpenCode under bwrap, mac fail-closed,
  staging v2/legacy/oauth/locked/size/model tests, proxy parser/auth/SSRF/tunnel/
  DNS-shutdown tests, doctor JSON test. Verify release dependency graph has no
  test-support feature.

## Completion evidence (2026-12-30)

Final adversarial code review and delta re-review: 0 Critical / 0 open Important.
Host workspace tests: debug **730 passed / 0 failed / 6 ignored**, release **730 / 0 / 6**
(0 warnings); host clippy `-D warnings` and fmt clean. Linux Colima Ubuntu 24.04:
**95 passed / 0 failed** (`peergent-sandbox` 36, `peergent-acp` 32, `acp_daemon` 12,
`acp_runtime` 12, `sandbox_escape` 3) with userns temporarily permitted and restored;
Linux clippy clean. Narrow-mount rerun with real OpenCode 2.7.0 through production
`AcpRuntime`/fresh relay returned `NARROW_MODEL_OK` (only `opencode.ai` allowed);
Linux doctor fails closed under default AppArmor (`userns_unavailable`) and passes with
userns permitted; macOS doctor fails closed (`opencode_loopback_incompatible`, no
binary/version probe) while reporting v2 credential-store metadata. `check_links.py`
46 OK, adapter smoke OK, normal dependency tree free of `test-support`,
`peergent-sandbox`/`peergent-acp` Windows-target check clean. See
`docs/security/2026-12-29-redteam-alpha3.md` §8 and the progress ledger.
