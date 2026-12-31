# M5A1 CalDAV Free/Busy Connector Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the first real calendar connector, `calendar_caldav`, using RFC 4791 §7.10 `CALDAV:free-busy-query` REPORT through the existing M4 vault/worker/typed-grant/SSRF-safe architecture, without changing schema v12, protocol v3, six MCP tools, worker protocol, error vocabulary, or `calendar_http` behavior.

**Architecture:** `peergent-connector` gains a shared private `http` helper (agent/egress/status/body logic factored from `HttpCalendarBackend`), a pure `caldav` module (UTC civil-date helpers, XML request builder, strict bounded VFREEBUSY parser, `CalDavCalendarBackend`), and a `CalendarBackendRouter` default backend dispatched by vault-validated `account.kind`. `VaultAccount`/catalog schemas stay unchanged: CalDAV credentials use the existing `secret` field as visible-ASCII `username:password`. Daemon/CLI accept the second kind; CLI stays `--secret-file` plus `--kind calendar-caldav`; no web/MCP connector tools are added.

**Tech Stack:** Rust 2024, existing `ureq 2.12` (`Agent::request("REPORT", …)`, `send_bytes`), workspace `base64 0.22` (added to connector crate in Task 4), existing vault/worker/grant code, local loopback TCP stubs in crate unit tests, existing `libfuzzer-sys` fuzz harness.

**Spec:** `docs/superpowers/specs/2026-12-31-peergent-m5a1-caldav-connector-design.md`

## Global Constraints

- Branch `m5a1-caldav-connector` off `main` `68cb69e`; workspace version stays `0.1.0-alpha.4`; **no tag**; external audit/live bounty remain open pre-public-launch; do not claim audit complete or start M5B–D. Ledger `.superpowers/sdd/2026-12-31-peergent-m5a1-caldav-connector/progress.md` already exists; append evidence after every task/commit.
- Keep `SCHEMA_VERSION=12`, `POLICY_EPOCH=5`, protocol v3 wire, six MCP tools, `PROTOCOL_VERSION=1`, worker request/response/planned-hash shapes, `ConnectorErrorCode` variants/strings, `calendar.freebusy.read` action id/hash/grant semantics, vault/catalog versions/domain/crypto/permissions, and `calendar_http` Bearer/JSON/parser/error/media-type behavior unchanged.
- Only new crate dependency allowed: `base64.workspace = true` in `crates/peergent-connector/Cargo.toml`, added in Task 4 (first use); Cargo.lock adds only that edge. No `chrono`/`time`/XML/ICS/recurrence crates.
- Credentials: `calendar_http` secret unchanged; `calendar_caldav` secret is `username:password` in existing `VaultAccount.secret` (visible ASCII `0x21..=0x7e`, 1..=4096 bytes; split at first `:`; username 1..=256 bytes, no `:`; password non-empty). Never add username/secret to catalog (`AccountMetadata`), audit, status/doctor, MCP, web, CLI JSON, errors, or logs.
- Exact closed codes: `split_basic_credential`/`validate_calendar_secret` failures → `InvalidAction` (never echo secret); `link_account` unknown kind → `InvalidAction`, label/secret/endpoint mapping unchanged (`Internal`/`EgressBlocked`); `validate_vault` malformed → `VaultCorrupt`; catalog malformed → `CatalogCorrupt`; `CalDavCalendarBackend::query_freebusy` order pinned: kind guard → `ActionUnavailable`; destructure `CalendarFreebusyRead` else `ActionNotAllowed` (write actions rejected before secret); `split_basic_credential` → `InvalidAction`; `action.validate()` → `InvalidAction`; `validate_endpoint_url` → `EgressBlocked` before DNS; `build_caldav_freebusy_query` → `InvalidWindow`; `prepare_http` (resolves already-validated target only). Parser check order: body cap → window validity → parse; body >262144 → `ResponseTooLarge` (wins even if window also invalid); `window_end <= window_start` → `InvalidWindow`; all other parse/structure/fold/period/cap/coalesce failures → `ProviderBadResponse`; HTTP status map unchanged.
- Egress policy unchanged: `validate_endpoint_url` (HTTPS, public multi-label DNS host, port 443, path 2..=256 printable ASCII, no userinfo/query/fragment/dot-segments, total ≤768), pinned public DNS resolution, redirects(0), env proxy off, timeouts 2s/4s/7s, identity encoding only, response body cap 262144 bytes CalDAV, single request/no retries.
- CalDAV response parsing is **not XML**; only `200 text/calendar` with one VFREEBUSY is accepted (204/207/other 2xx via existing `map_status` → `provider_rejected`). No VEVENT/event-content extraction; failures never include body/header/credential text.
- No code before design/plan review agents APPROVE (done after v2); at end independent adversarial code/security + docs review + delta APPROVE before commit/push/PR. Do not tag/merge without owner decision.
- Every task: write/verify failing test first, implement minimal code, run targeted tests, `cargo fmt --all`, clippy on touched crates `--all-targets -- -D warnings`, commit. Full repo gates serial (no concurrent cargo; disk-space verified before release build).

## Review Focus

- **Malicious/misrouted provider response must never leak content or be accepted:** 207 Multi-Status/XML, `VEVENT` with canary title/description, JSON, HTML, `RRULE`/`RDATE`/`EXDATE`/`EXRULE` inside VFREEBUSY, or any unknown nested `BEGIN` must fail closed (`provider_bad_response`/`provider_rejected`), with canary absent from error Debug/Display/audit/CLI output. Test owner: Tasks 2/4.
- **Parser caps/folding accept valid and reject hostile shapes:** 256 explicit periods folded every 75 octets accepted; 1024 raw periods across lines accepted if coalesced ≤256; boundary caps exact (262144/262145 bytes, 8192/8193 physical lines, 1023/1024 physical bytes, 65536/65537 logical bytes, 2048/2049 continuations, 4096/4097 logical lines, 1024/1025 raw periods global including FREE/out-of-window, 256/257 coalesced rejected); invalid UTF-8/BOM/lone CR/controls/HTAB rules; random bodies never panic. Test owner: Task 2/3.
- **Millisecond window conversion never fails open:** start floor/end ceil outward, exact 31d, leap years, epoch/year-9999 max, year >9999 `InvalidWindow` before network, pre-1970 periods clipped safely via i128, arbitrary u64 windows including >i64::MAX/equal/inverted safe; periods clipped to original `[start_ms,end_ms)`. Test owner: Tasks 2/4.
- **Mixed-kind vault/dispatch/legacy:** vault with HTTP+CalDAV loads/roundtrips/reloads; HTTP sends Bearer/JSON unchanged (including odd charset acceptance regression); default worker helper routes CalDAV to loopback REPORT+Basic and HTTP to POST+Bearer JSON; unknown kind fails closed with zero connections; CalDAV works in daemon grants and CLI link/accounts/check/revoke; old-binary mixed-vault rollback documented. Test owner: Tasks 1/4/5/6.
- **Credential secrecy and transparency:** canary username/password/base64 header never in catalog/audit/status/doctor/MCP/web/CLI JSON/errors/argv/logs; Basic header has no unzeroized intermediate; provider gets reusable app password (dedicated recommended, provider-side revoke manual, local revoke local-only); live providers untested. Test owner: Tasks 1/4/5/6.

---

### Task 1: Vault kind allowlist and CalDAV credential validation

**Files:**
- Modify: `crates/peergent-connector/src/vault.rs`, `crates/peergent-connector/src/lib.rs`, `crates/peergent/src/daemon_connector.rs`
- Test: unit tests in `crates/peergent-connector/src/vault.rs` + `crates/peergent-connector/tests/connector_contract.rs`

**Interfaces:**
- Consumes: existing `validate_connector_secret`, `validate_endpoint_url`, `validate_vault`, `link_account`, `validate_catalog_accounts`.
- Produces:
  - `pub const CALENDAR_CALDAV_KIND: &str = "calendar_caldav";`
  - `pub fn is_supported_calendar_kind(kind: &str) -> bool` (`calendar_http` | `calendar_caldav`)
  - `pub fn split_basic_credential(secret: &str) -> ConnectorResult<(&str, &str)>` (validates `validate_connector_secret`, splits first `:`, username 1..=256 + password non-empty; any failure `InvalidAction`; no secret in error)
  - `pub fn validate_calendar_secret(kind: &str, secret: &str) -> ConnectorResult<()>` (HTTP generic/CalDAV split all failures `InvalidAction`; unknown kind `InvalidAction`)
  - `link_account` keeps 7-arg signature; accepts both kinds; validates per-kind secret via `validate_calendar_secret` (CalDAV failure maps `Internal` consistent with existing label/secret mapping; unknown kind `InvalidAction`); `VaultAccount`/`AccountMetadata` unchanged.
  - `validate_vault` explicitly calls `validate_calendar_secret` per account + kind allowlist → `VaultCorrupt`; `validate_catalog_accounts`/daemon `fresh_catalog_account` use `is_supported_calendar_kind`.

- [ ] **Step 1: Write failing tests:**
  - `is_supported_calendar_kind` both/unknown; `split_basic_credential` success `alice:app-pass`, password with colon `alice:p:a:s:s` => `("alice","p:a:s:s")`; reject missing colon, `:pass`, `alice:`, user 257 bytes, password empty, space/tab/control/non-ASCII, >4096; password allowed `+`, `/`, `=`, `@`; errors Debug/Display never include secret.
  - `validate_calendar_secret` HTTP valid/invalid, CalDAV valid/invalid, unknown kind, exact error code `InvalidAction`.
  - `link_account` CalDAV returns metadata `kind=="calendar_caldav"`, `endpoint_host` only; unknown kind `InvalidAction`; malformed CalDAV secret `Internal`; HTTP unchanged; mixed HTTP+CalDAV list/catalog/revoke roundtrip; catalog validator accepts both kinds; crafted vault with unknown kind/malformed CalDAV secret rejected `VaultCorrupt` (cfg(test) unit test constructing `VaultPlaintext` or calling validation helper).
  - Daemon/test: catalog CalDAV account kind accepted by helper (unit/flow test in Task 5 for grant path).
- [ ] **Step 2: Run targeted tests; verify fail.**
- [ ] **Step 3: Implement** constants/helpers, per-kind validators, vault/catalog/daemon allowlist updates, lib exports, module docs. No Cargo changes in this task.
- [ ] **Step 4: Run `cargo test -p peergent-connector --lib --test connector_contract` + `cargo clippy -p peergent-connector -p peergent --all-targets -- -D warnings`; pass.**
- [ ] **Step 5: Commit** (`feat(connector): accept calendar_caldav kind and validate basic credentials`).

### Task 2: Pure CalDAV builder, UTC time helpers, strict VFREEBUSY parser, fuzz extension

**Files:**
- Create: `crates/peergent-connector/src/caldav.rs`
- Modify: `crates/peergent-connector/src/lib.rs` (`pub mod caldav;` re-exports), `fuzz/fuzz_targets/calendar_response.rs`, `crates/peergent-connector/tests/connector_malformed.rs`
- Test: unit tests in `crates/peergent-connector/src/caldav.rs`

**Interfaces:**
- Consumes: `ConnectorAction`, `FreeBusySlot`, `ConnectorError/Code`, `peergent_core` limits (`MAX_FREEBUSY_SLOTS` etc.).
- Produces:
  - `pub const MAX_CALDAV_RESPONSE_BYTES: usize = 262_144;`
  - `pub fn build_caldav_freebusy_query(start_ms: u64, end_ms: u64) -> ConnectorResult<String>`
  - `pub fn parse_caldav_freebusy_body(bytes: &[u8], window_start_ms: u64, window_end_ms: u64) -> ConnectorResult<Vec<FreeBusySlot>>`
  - Private pure helpers: `format_utc_datetime(ms, round_up)`, `parse_utc_datetime(s) -> Option<i64 secs>`, `parse_duration_secs`, line unfolder, content-line/params parser, normalizer/coalescer; caps constants exactly per design §5.

- [ ] **Step 1: Write failing tests** (unit tests in `caldav.rs`):
  - Builder: `[0,1000)` => `19700101T000000Z`/`19700101T000001Z`; RFC-style values; leap day 20240229; year boundaries; rounding `[1001,2000)` start floor/end ceil; `[999,1001)`; 31-day exact accepted; `end_ms=253402300799000` => `99991231T235959Z`; `end_ms=253402300799001` / start>=end => `InvalidWindow`; byte-exact template/namespace/UTF-8/length ≤512; arbitrary u64 pairs no panic.
  - Parser valid: RFC 4791 §7.10.1 example => two busy slots with expected ms; empty VFREEBUSY => `Ok([])`; all-outside => `Ok([])`; period forms `start/end`, `PT1H`, `P1D`, `PT30M`, `PT30S`, `PT1M30S`, `PT1H30M`, `P1DT2H3M4S`, `P1DT0S`, `P2W`, `+PT30M`, comma-separated list sharing FBTYPE, multiple FREEBUSY lines; FBTYPE default/BUSY/tentative/unavailable/x-name/lowercase/quoted all busy, FREE dropped; ignored benign props opaque; folding CRLF/LF+SP/HTAB incl multibyte split, final line EOF, CRLF/LF/mixed, leading UTF-8 BOM once, trailing empty lines after END:VCALENDAR accepted and counted; 256 explicit periods in one FREEBUSY folded every 75 octets accepted/coalesced; 1024 raw across lines coalesced ≤256 accepted.
  - Parser rejects: body >262144 bytes => `ResponseTooLarge` (and body-cap error wins when window is also equal/inverted); `window_end <= window_start` => `InvalidWindow`; empty/whitespace/XML/JSON/HTML/multistatus/VEVENT/VTODO/VJOURNAL/VTIMEZONE/VALARM/nested/unknown BEGIN inside VFREEBUSY; missing/duplicate VERSION/PRODID/VFREEBUSY; VERSION !=2.0; wrong order VERSION/PRODID after BEGIN:VFREEBUSY; CALSCALE non-GREGORIAN/duplicate; params on BEGIN/END/VERSION/PRODID; mismatched/unclosed END; properties outside components; content after END:VCALENDAR; FREEBUSY outside VFREEBUSY; forbidden props RRULE/RDATE/EXDATE/EXRULE/DURATION/TRANSP/STATUS/CLASS/SUMMARY/DESCRIPTION/LOCATION/PRIORITY/SEQUENCE/RECURRENCE-ID/ATTACH; invalid DTSTAMP/DTSTART/DTEND (non-UTC/params/duplicate); malformed content lines/params/quotes/duplicate FBTYPE/multi-value FBTYPE/TZID/VALUE !=PERIOD/duplicate VALUE; unquoted param `X=a=b` rejected; quoted `X="a=b"` accepted; RFC multi-valued ignored param list (`MEMBER="mailto:a","mailto:b"` on ATTENDEE) accepted; `Charset=UTF-8` accepted, `charset = utf-8` rejected; HTAB inside ignored opaque `COMMENT:a<TAB>b` accepted, HTAB in FREEBUSY value/date/params rejected; invalid dates (0000, 20230229, 21000229, 19000229, 99991232, month00/13, day00, hour24, min60, sec60 leap, lowercase t/z, offsets, fractions, date-only, wrong length); invalid durations (`P`, `PT`, `P1H`, `PT1H30S`, `P1W2D`, `P1Y`, `P1M`, `-PT1H`, `PT0S`, `P0D`, lowercase, fractions, overflow, end >year9999); invalid periods (missing/extra `/`, spaces/tabs/backslash, leading/trailing comma, start==end, start>end, TZID, duplicate/empty FBTYPE, VALUE); structure/controls (lone CR, NUL, BEL, ESC, 0x7F, double BOM, UTF-16 BOM, invalid UTF-8, raw blank line before/inside); exact cap boundaries: **262144-byte valid body accepted, 262145 bytes => `ResponseTooLarge`; 8192/8193 physical lines, 1023/1024-byte physical lines, 65536/65537-byte logical lines, 2048/2049 continuation lines, 4096/4097 logical lines, 1024/1025 raw periods global (incl FREE/outside), 256/257 coalesced busy intervals => `ProviderBadResponse`**.
  - Normalization: clip left/right/span whole window, adjacent `[0,1000)+[1000,2000)` coalesced, overlap/tentative coalesced, duplicates deduped, sorted, all busy=true; pre-1970 period before window dropped, spanning epoch clipped to 0; window above `i64::MAX` safe (empty or clipped); equal/inverted window `InvalidWindow`.
  - Seeded 512 deterministic pseudo-random bodies (xorshift) with varied windows never panic and errors safe; canary event text never appears in error Debug/Display.
- [ ] **Step 2: Run targeted tests; verify fail (module/functions missing).**
- [ ] **Step 3: Implement** pure builder/time/parser/normalizer per design §5 with checked arithmetic, bounded loops/caps, no unwraps on untrusted input; implement exact duration grammar; extend fuzz target to call parser with byte-derived u64 windows (including equal/inverted/u64::MAX/year boundaries) and builder with arbitrary u64 pairs; add seeded malformed CalDAV cases to `connector_malformed.rs`.
- [ ] **Step 4: Run `cargo test -p peergent-connector --lib caldav`, `--test connector_malformed`; `cargo +nightly fuzz build calendar_response`; pass.**
- [ ] **Step 5: Commit** (`feat(connector): add strict CalDAV VFREEBUSY request builder and parser`).

### Task 3: Shared HTTP transport helper refactor (behavior-preserving + transport regression tests)

**Files:**
- Create: `crates/peergent-connector/src/http.rs` (private module)
- Modify: `crates/peergent-connector/src/backend.rs`, `crates/peergent-connector/src/lib.rs` (`mod http;`)
- Test: existing `backend.rs` unit tests + new transport regression tests in `backend.rs`/`http.rs`

**Interfaces:**
- Produces crate-private helpers consumed by `backend.rs`/`caldav.rs`:
  - `pub(crate) struct PreparedHttp { pub(crate) agent: ureq::Agent, pub(crate) resolver_error: Arc<Mutex<Option<ConnectorErrorCode>>> }`
  - `pub(crate) fn prepare_http(target: &EndpointTarget) -> ConnectorResult<PreparedHttp>` (validates public addrs, builds agent with existing pinned resolver closure/timeouts/redirects(0)/try_proxy_from_env(false)/cfg(test) loopback/https_only policy)
  - `pub(crate) fn classify_transport_error(&PreparedHttp, ureq::Transport) -> ConnectorError`
  - `pub(crate) fn map_status(status: u16) -> ConnectorError`
  - `pub(crate) fn check_identity_encoding(response: &ureq::Response) -> ConnectorResult<()>`
  - `pub(crate) fn read_bounded_body(response: ureq::Response, max_bytes: usize) -> ConnectorResult<Vec<u8>>`
  - `pub(crate) fn is_json_content_type(response: &ureq::Response) -> bool` (exact existing behavior: `split(';').next().trim().eq_ignore_ascii_case("application/json")`; ignores charset/params).
- HTTP refactor must preserve exactly current request/error/media/body/JSON behavior.

- [ ] **Step 1: Add baseline transport regression tests before refactor** (in `backend.rs` existing test module): closed loopback port => expected closed code (`ProviderUnreachable` or existing mapping; run baseline to pin exact), local stub accepts then stalls > read timeout => `Timeout` (4s cost), HTTP `application/json; charset=iso-8859-1` response accepted (regression for odd charset).
- [ ] **Step 2: Run tests to verify baseline/pass (they document existing behavior; stall test may take ~4s).**
- [ ] **Step 3: Implement `http.rs` helpers; refactor `HttpCalendarBackend::execute` to use them preserving behavior and existing tests; no change to HTTP media-type rules.**
- [ ] **Step 4: Run existing backend unit tests + new transport tests; clippy touched crates; pass.**
- [ ] **Step 5: Commit** (`refactor(connector): share HTTP transport helpers for calendar backends`).

### Task 4: CalDavCalendarBackend, router/default backend, worker wiring, exports

**Files:**
- Modify: `crates/peergent-connector/Cargo.toml` (add `base64.workspace = true`), `crates/peergent-connector/src/caldav.rs` (add HTTP execute + loopback tests), `crates/peergent-connector/src/backend.rs` (kind guard on `HttpCalendarBackend` + `CalendarBackendRouter`/`BackendChoice`), `crates/peergent-connector/src/worker.rs` (`pub(crate) fn default_backend() -> Arc<CalendarBackendRouter>`, `run_worker` uses it), `crates/peergent-connector/src/lib.rs` exports
- Test: unit tests in `backend.rs`/`caldav.rs` with `test_loopback_target` + local TCP stub; worker/default_backend wiring test; existing tests unchanged

**Interfaces:**
- `HttpCalendarBackend::query_freebusy`: first `if account.kind != CALENDAR_HTTP_KIND { return Err(ActionUnavailable) }` before endpoint/DNS; `pub(crate) fn execute(&self, target, secret, action)` seam for crate tests. `PreparedHttp` fields/accessors `pub(crate)` for `backend.rs`/`caldav.rs`.
- `CalDavCalendarBackend` (unit struct, `Debug/Default`) implements `CalendarBackend`; `pub(crate) fn execute(&self, target: &EndpointTarget, secret: &str, action: &ConnectorAction) -> ConnectorResult<Vec<FreeBusySlot>>`; `query_freebusy` order: 1) kind guard (`ActionUnavailable`); 2) destructure `CalendarFreebusyRead` else `ActionNotAllowed` (write actions rejected before secret); 3) `split_basic_credential` (`InvalidAction`); 4) `action.validate()` (`InvalidAction`); 5) `validate_endpoint_url(&account.endpoint_url)` (`EgressBlocked` before DNS); 6) `build_caldav_freebusy_query` (`InvalidWindow` before DNS); 7) `prepare_http` (resolves already-validated target only) → single REPORT with exact headers (`Depth: 1`, `Content-Type: application/xml; charset=utf-8`, `Accept: text/calendar`, `User-Agent: peergent-connector/1`, `Authorization` built via exact Zeroizing `raw` + `encode_string` construction) and body → require 200 → `validate_caldav_content_type` → identity encoding → `read_bounded_body(262144)` → parser. `validate_caldav_content_type` lives in `caldav.rs`/`http.rs` and is CalDAV-only (table per design §4).
- `pub(crate) enum BackendChoice { Http, CalDav }` deriving `Debug, Clone, Copy, PartialEq, Eq`; `CalendarBackendRouter` (`Debug/Default`) with `pub(crate) fn choice(&self, kind:&str)->ConnectorResult<BackendChoice>` + `impl CalendarBackend`; router fields/accessors `pub(crate)` or `#[cfg(test)] pub(crate) fn execute_loopback(kind, target, secret, action)` helper; unknown kind `ActionUnavailable` no network; holds `http: HttpCalendarBackend`, `caldav: CalDavCalendarBackend`.
- `worker::default_backend() -> Arc<CalendarBackendRouter>` (pub(crate)); `run_worker` uses `run_worker_inner(config, default_backend(), None, true)`; `run_worker_with_backend*` unchanged. The single `run_worker -> default_backend()` assignment is verified by code review; tests directly exercise `default_backend()` behavior (not standalone router construction).
- Exports in `lib.rs`: `CALENDAR_CALDAV_KIND`, `is_supported_calendar_kind`, `validate_calendar_secret`, `split_basic_credential`, `CalDavCalendarBackend`, `CalendarBackendRouter`, `build_caldav_freebusy_query`, `parse_caldav_freebusy_body`, `MAX_CALDAV_RESPONSE_BYTES`.

- [ ] **Step 1: Write failing loopback/router/default tests:**
  - HTTP kind guard: `query_freebusy` with CalDAV kind → `ActionUnavailable` before DNS.
  - CalDAV guard order: wrong kind `ActionUnavailable`; write action (`CalendarEventCreate`/`CalendarEventDelete`) `ActionNotAllowed`; malformed secret `InvalidAction`; invalid read window/span `InvalidAction`; invalid endpoint URL `EgressBlocked`; out-of-year window `InvalidWindow`; all before DNS/no server connection, through both `query_freebusy` and router `query_freebusy`.
  - REPORT loopback: request line `REPORT /path HTTP/1.1`; exact headers (single Content-Type, Depth, Accept, User-Agent, Authorization Basic; no duplicate headers); body equals builder; Basic values for `alice:app-pass`, `alice:p:a:s:s`, `a+b@example.com`; no password/header in Debug/errors.
  - Response/status table: 200 `text/calendar` RFC example => slots; `text/calendar; charset=utf-8`/`"utf-8"`/`us-ascii`/unknown valid params accepted; missing Content-Type, non-text/calendar, `charset=iso-8859-1`/`utf-16`/`utf8`/duplicate/invalid/malformed params/trailing semicolon => `provider_bad_response`; 204/207/201/202 => `provider_rejected`; 301/302/303/307/308 single request `egress_blocked`; 401/403 `provider_auth_failed`; 404/400/409/412/500/501/503/507 `provider_rejected`; 429 `provider_rate_limited`; `Content-Encoding: gzip/br/deflate` => `provider_bad_response`, `identity` accepted; 262144 boundary accepted, 262145 => `response_too_large`; VEVENT/XML/canary response rejected, canary absent errors; HTTP odd charset regression green.
  - Proxy env: self-spawn child test using `std::env::current_exe()` + `Command::env("HTTP_PROXY",...)`/`HTTPS_PROXY`/`PEERGENT_CALDAV_PROXY_CHILD=1` and libtest args (`--exact <full_test_name>`, `--nocapture`) pointing at canary listener (no `unsafe` env mutation in-process). Test begins with recursion guard: if `PEERGENT_CALDAV_PROXY_CHILD` set, child runs direct loopback CalDAV stub and returns; otherwise parent sets env and spawns child, asserts child success and canary received 0 connections.
  - Router/default wiring: `default_backend()` choice CalDAV = CalDav, choice HTTP = Http; execute selected CalDav backend with loopback target and verify REPORT+Basic; execute selected HTTP backend with loopback target verify POST+Bearer JSON; unknown kind `ActionUnavailable` + zero canary connections; test `default_backend()` choice/loopback behavior; the single `run_worker` call to `default_backend()` is code-review-verified.
- [ ] **Step 2: Run tests; verify fail.**
- [ ] **Step 3: Implement** Cargo base64 dep, backend kind guard, router/choice, CalDav backend/HTTP execute/validator, default_backend helper/run_worker wiring, exports; Basic header exact zeroizing construction; never log/return secret/body/url.
- [ ] **Step 4: Run backend/caldav/worker unit tests + existing connector_contract (all green); clippy touched crates -D warnings.**
- [ ] **Step 5: Commit** (`feat(connector): add CalDAV free/busy backend, router, and worker wiring`).

### Task 5: CLI and daemon wiring for `calendar-caldav`

**Files:**
- Modify: `crates/peergent-cli/src/connectors.rs` (`normalize_kind`, link validation order/help/card note), `crates/peergent/src/broker.rs` stale comment, `crates/peergent-cli/tests/connectors.rs`, `crates/peergent/tests/connector_flow.rs`
- Test: CLI PTY/non-TTY + daemon grant tests

**Interfaces:**
- `normalize_kind`: `"calendar-http" => CALENDAR_HTTP_KIND`, `"calendar-caldav" => CALENDAR_CALDAV_KIND`, else `invalid_action: unsupported connector kind '{raw}' (supported: calendar-http, calendar-caldav)`.
- `run_link` order: normalize kind → label validate → endpoint validate → read secret file (existing reader keeps generic-shape messages: empty/oversized/invalid UTF-8/space/control/non-ASCII → existing `invalid_secret: ...`) → `validate_calendar_secret(kind, &secret)` (post-reader CalDAV structural failures missing colon/empty user/pass/username>256 → fixed `CliError("invalid_secret: connector secret must be username:password")` no secret; HTTP existing mapping) → resolve connector env/read passphrase → TTY gate → vault link → audit → JSON output. Card includes CalDAV-only credential/provider/residual note per design §3 (no username/password printed).
- Daemon `fresh_catalog_account` already uses supported-kind helper (Task 1); broker query unchanged; no AccountJson fields added.

- [ ] **Step 1: Write failing CLI/daemon tests:**
  - PTY link `--kind calendar-caldav` with 0600 secret file containing unique canary `caldav-user-canary-7f3a:caldav-pass-canary-9b2c`; accounts JSON kind `calendar_caldav`; link JSON fields unchanged; canary username/password/base64 header absent from stdout/stderr/catalog/audit/status/doctor/check JSON; account metadata endpoint_host only; card has provider/app-password/local-revoke note; audit `connector_account_linked` keeps existing keys `{account_handle, kind, scopes, endpoint_host}` with `kind=="calendar_caldav"` and no path/username/password/base64 canary (assert absence, not a two-key shape).
  - Non-TTY matrix: malformed/unknown kind fixed error lists `calendar-http, calendar-caldav`; CalDAV generic-shape secrets (empty/oversize/invalid UTF-8/space/tab/control/non-ASCII) fail in existing reader with existing reader messages (no canary echoed); post-reader CalDAV structural failures (no colon/empty user/empty pass/user>256) fail before vault read with fixed `invalid_secret: connector secret must be username:password`; valid secret still hits TTY gate; existing HTTP non-TTY/env tests unchanged.
  - Mixed HTTP+CalDAV accounts/sync/check/revoke via CLI; check with CalDAV-only vault works; revoke-account removes + revokes grants; existing HTTP PTY flow unchanged.
  - Daemon flow: catalog CalDAV account preview/create/list/revoke grant works (`connector_flow.rs` or focused test using linked CalDAV vault + temp daemon); broker query path unchanged.
- [ ] **Step 2: Run targeted tests; verify fail.**
- [ ] **Step 3: Implement** CLI changes + stale comments; verify daemon accepts kind (Task 1) and no other changes needed.
- [ ] **Step 4: Run `cargo test -p peergent-cli --test connectors --bin peergent` + `cargo test -p peergent --test connector_flow` + clippy -D warnings; pass.**
- [ ] **Step 5: Commit** (`feat(cli): link calendar-caldav accounts with sealed basic credentials`).

### Task 6: Docs, fuzz/seeded verification, independent review, full gates, PR

**Files:**
- Modify: `docs/PROTOCOL.md` §19 (kind/credentials/request/response/parser/status/non-goals/provider caveats/app-password residual/mixed-vault rollback/`egress_blocked` typo fix line ~3222), `docs/THREAT_MODEL.md` Phase 3/provider rows, `docs/TRANSPARENCY.md` provider rows, `README.md` connector commands/claims (expected-but-untested providers, no Google CalDAV free-busy, iCloud collection URL; no audit claim), `CHANGELOG.md` `[Unreleased]` M5A1 entry, `docs/ROADMAP.md` M5 item 2 wording (CalDAV Basic in review; ICS/Google OAuth still planned; global kill-switch toggle deferred; M5 not complete; external audit/bounty open), `fuzz/fuzz_targets/calendar_response.rs`, `crates/peergent-connector/tests/connector_malformed.rs`.
- Ledger: `.superpowers/sdd/2026-12-31-m5a1-caldav-connector/progress.md` already exists/ignored; append evidence after every task/commit (no create step in Task 6).

- [ ] **Step 1: Update docs precisely** (provider caveats, app password reusable/broader + manual provider revoke + local-only revoke, visible ASCII only, live providers untested, mixed-vault old-binary rollback, no global toggle, no audit complete); fix stale comments/lines (`PROTOCOL` 3xx→`egress_blocked`, `broker.rs`, `vault.rs` doc comments). Stage spec/plan/docs (`git add`) before check_links so `git ls-files` includes them; `python3 scripts/check_links.py` passes.
- [ ] **Step 2: Fuzz/seeded**: ensure fuzz target builds with extreme windows/builder; run `cargo +nightly fuzz build calendar_response`; run `cargo test -p peergent-connector --test connector_malformed`; pass.
- [ ] **Step 3: Independent review agents** (2 read-only subagents: adversarial code/security + docs/claims; they inspect diff vs main, spec/plan, tests, no-cheat, security boundaries). Fix Critical/Important + reasonable Minors; delta reviews until **APPROVE** both.
- [ ] **Step 4: Full gates serial** (verify `df -h` ≥30GiB before release; remove `target/debug/incremental`/`target/release/incremental` if disk pressure; do not run concurrent cargo):
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo +1.101.0 clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace --no-fail-fast` (expect previous 867 + new tests; 0 failed, 6 ignored, 0 warnings)
  - `cargo test --workspace --release --no-fail-fast`
  - `(cd web && bun install --frozen-lockfile && bun run typecheck && bun run test && bun run build && bun run e2e)` (expect 20 files/98 tests, e2e 1/1; then `git checkout -- docs/assets` to revert screenshot churn)
  - fallback: `CARGO_TARGET_DIR=target/fallback PEERGENT_WEB_FORCE_FALLBACK=1 PEERGENT_REQUIRE_FALLBACK=1 cargo test -p peergent-web --test assets_fallback`; real: `PEERGENT_REQUIRE_REAL=1 cargo test -p peergent-web --test assets_real` (1/1 each)
  - `cargo build -p peergent-cli && cargo build -p peergent-adapters --example seed_pending && bash scripts/adapter-smoke.sh` (Bun 8 pass; CI builds `seed_pending` before smoke)
  - `python3 scripts/check_links.py` (tracked files incl new docs)
  - `cargo deny check`; `! cargo tree --workspace --edges normal | grep -q test-support`; `cargo tree -i rusqlite` (0.44.0/libsqlite3-sys 0.41.0)
  - `cargo run -q -p peergent-eval -- --format json --seed 20261230` (invariants_ok true, 43/43)
  - `git diff --check`; no added `unsafe` (`git diff 68cb69e -- '*.rs' | grep -E '^\+.*\bunsafe\b'` excluding docs/comments); clean tree.
- [ ] **Step 5: Commit(s), push branch `m5a1-caldav-connector`, open PR to `main`** with honest scope/non-claims; do not tag or merge without owner approval; watch CI green; update ledger; final Indonesian report.

## Self-Review Notes

- Spec coverage: §3 account/credential → Task 1/5; §4 backend/router/worker/content-type → Tasks 2/3/4; §5 parser/caps/time → Task 2; §6 CLI/daemon/docs/tests → Tasks 5/6; §7 acceptance → Task 6.
- Interfaces consistent: `CALENDAR_CALDAV_KIND`, `is_supported_calendar_kind`, `split_basic_credential`, `validate_calendar_secret`, `build_caldav_freebusy_query`, `parse_caldav_freebusy_body`, `validate_caldav_content_type`, `CalDavCalendarBackend::execute`, `CalendarBackendRouter::choice`, `worker::default_backend`.
- Review Focus tests assigned: malicious/misrouted response (Tasks 2/4), parser caps/folding (Tasks 2/3), window conversion/pre-1970/huge u64 (Task 2/4), mixed vault/default route/legacy HTTP (Tasks 1/3/4/5/6), credential secrecy/transparency (Tasks 1/4/5/6).
- No TBDs; no schema/protocol/error vocabulary/MCP/web scope creep; base64 added only in Task 4; exact gate commands included.
