# Peergent M5A1 — Real Calendar Connector: CalDAV Free/Busy Design

**Status:** design v2 for review (branch `m5a1-caldav-connector`, base `main` `68cb69e`,
unreleased; M4 `v0.1.0-alpha.4` baseline). No production code changes until design + plan
review agents approve.
**Scope owner:** M5 “Real connectors” slice A1 (first real connector; smallest complete
secure slice).
**Related:** `docs/ROADMAP.md` M5 items 1–5, `docs/research/2026-12-27-muse-network-deep-dive.md`
§4–§7, `docs/PROTOCOL.md` §19, `docs/THREAT_MODEL.md` Phase 3, `docs/TRANSPARENCY.md`,
`docs/security/2026-12-30-m4-audit-readiness.md`.

## 1. Intent and why

M4 delivered the connector architecture — encrypted vault, privilege-separated worker,
typed `calendar.freebusy.read` action, bounded human grants, SSRF-safe egress, one-use
plan/consume/execute, and audit without content — but its only adapter is the reference
`calendar_http` JSON endpoint (Bearer secret). M5 needs **real calendar connectors** so
two people's agents can coordinate schedules through Peergent's existing consent/taint/
grant machinery.

This slice adds **one real provider kind: `calendar_caldav`**, using RFC 4791 §7.10
`CALDAV:free-busy-query` `REPORT`. It returns only busy periods for a requested time
window; recurrence and timezone expansion happen server-side. The daemon still never sees
credentials; the worker owns Basic credentials and returns only normalized busy slots.

### Why CalDAV first (research comparison)

| Dimension | CalDAV free-busy REPORT (chosen) | ICS subscription (deferred M5A2) | Google Calendar OAuth API (deferred M5A3) |
|---|---|---|---|
| Data received | Busy intervals only, window-bounded | Full VCALENDAR: event titles, descriptions, attendees; whole feed | Busy intervals for selected calendar ids |
| Auth | HTTP Basic over HTTPS (`username:app-password`), server-side `read-free-busy`/`DAV:read` authorization (RFC 4791 §6.1.1/§7.10) | URL often *is* a secret (Google secret ICS); token in path/query | OAuth 2.0 bearer, offline refresh token, PKCE loopback flow, consent screen |
| Recurrence / timezone | Server expands RRULE/EXDATE/RDATE/RECURRENCE-ID/VTIMEZONE (RFC 4791 §7.3–§7.4, §9.9) | Connector must implement RFC 5545 recurrence, overrides, all-day, TZID/VTIMEZONE | Server handles recurrence/timezone |
| New dependencies | `base64` only (already workspace-pinned) | `icalendar` + `rrule` + `chrono` + `chrono-tz` (or custom engine) | OAuth/browser flow, token refresh/revocation, API client |
| URL secrecy | Endpoint URL is not a credential; existing CLI card safe | Full URL must be redacted everywhere; query-token feeds rejected by egress | Token endpoint secret/client config |
| Response size | Typical VFREEBUSY small; fits 256 KiB cap | Real calendars routinely >256 KiB, unbounded window | Small JSON |
| Provider coverage (expected, **untested live here**) | Nextcloud, Radicale, SabreDAV/Baikal, Fastmail, many self-hosted; **Google CalDAV unsupported for free-busy**; iCloud needs concrete collection URL | Google secret address, public feeds, non-CalDAV providers | Google Calendar (the largest gap) |
| Security review surface | Small strict line parser; no XML response parsing; no secret URL | Large RFC 5545/timezone/recurrence engine; full content exposure | OAuth token lifecycle + second API schema; vault credential schema evolution |

**Decisions from research:**
- Implement **CalDAV free-busy only** in M5A1. Split ICS subscription into a later slice
  (M5A2) — a full RFC 5545 recurrence/timezone engine is a multi-PR subsystem and
  downloads full event content, which is strictly worse privacy than CalDAV. Split Google
  Calendar API (OAuth) into M5A3: Google's CalDAV interface requires OAuth and explicitly
  does not implement `free-busy-query`; its Calendar API `freeBusy` with least-privilege
  `calendar.freebusy` scope is the right target, with token refresh/revocation and vault
  credential evolution designed separately.
- No CalDAV discovery/PROPFIND in M5A1: the human configures the exact final calendar
  collection URL; no redirects, no custom ports, no private CAs, no `/.well-known`
  multi-host discovery. This matches the M4 egress policy and avoids XML multistatus
  parsing/proxy attack surface. Document provider caveats (Google CalDAV not supported;
  iCloud needs concrete collection URL; servers returning 207/multistatus rejected
  closed; 403 can mean wrong resource/preconditions, not only bad password; 404 used by
  RFC 4791 for missing read-free-busy privilege).
- Existing revoke/kill paths (`connectors revoke-account` revokes all grants + removes
  account; `revoke-grant`; removing vault/passphrase fails connector closed; worker cache
  invalidates on vault ciphertext change and pending actions fail after revocation) are
  the kill switches for this slice. A separate global web/CLI connector enable/disable
  toggle is deferred to web grant management (not M5A1). **Local revoke is local-only**:
  the provider-side app password remains valid until the human revokes/rotates it at the
  provider.
- **Transparency residual (must be documented in PROTOCOL/THREAT_MODEL/TRANSPARENCY/
  README/CLI link card):** CalDAV Basic uses a reusable app password (often broader than
  free-busy: it may read calendar data/account APIs allowed by that credential), not a
  scoped OAuth token. Recommend a dedicated app password where supported; revoke/rotate
  at the provider manually; local vault deletion does not revoke provider-side access.
  Credentials are visible ASCII only in this slice (app passwords/tokens; spaces/UTF-8
  rejected by the existing secret rule); live providers were not tested in this slice
  (local fake server only).
- Provider-side residuals documented: Depth is optional per RFC 4791 §7.10 (we send
  `Depth: 1` because it targets collection members); we ignore response
  `DTSTART`/`DTEND`/`DTSTAMP` and trust the server's completeness/window semantics;
  server handles recurrence/timezone/all-day/TRANSP/STATUS; leap second `:60` rejected
  (strict deterministic parser); 403 maps to `provider_auth_failed` under the frozen
  existing status map (may also mean wrong resource/preconditions per RFC 4791 §7.10).

## 2. Goals / non-goals / constraints

**Goals**
- Add `calendar_caldav` vault kind (CLI `--kind calendar-caldav`) for human-linked
  CalDAV calendar collections; keep `calendar_http` behavior byte-for-byte compatible.
- Worker default backend routes by vault-validated `account.kind`: `calendar_http` →
  existing Bearer/JSON adapter; `calendar_caldav` → RFC 4791 free-busy REPORT with Basic
  auth; unknown kind fails closed without network I/O.
- Strict, bounded, dependency-light iCalendar VFREEBUSY parser and pure UTC time helpers
  (no XML parsing of responses, no timezone DB, no recurrence engine).
- Reuse M4 egress/auth/grant/audit machinery unchanged: public DNS/HTTPS/443 pinned
  resolver, redirects disabled, env proxy off, timeouts, identity encoding only, 256 KiB
  body cap, closed connector error codes, no content/secret in errors/audit/logs.
- Full tests: pure request builder, HTTP loopback behavior, parser malformed/caps,
  vault/catalog/CLI/daemon grant paths, no-secret-leak assertions, seeded malformed and
  fuzz target extension.
- Docs synced: PROTOCOL §19, THREAT_MODEL, TRANSPARENCY, README, CHANGELOG, ROADMAP.

**Non-goals (M5A1)**
- No ICS/webcal subscription, no OAuth/Google Calendar API, no token refresh/revocation,
  no CalDAV discovery/PROPFIND/calendar-query/multistatus parsing, no principal/home
  discovery, no write actions, no multi-calendar aggregation, no redirects/custom
  ports/private CAs/intranet hosts, no retries, no new error-code variants.
- No vault/catalog version bump or SQLite schema/policy-epoch change; no `VaultAccount`
  field additions; no username in catalog/audit/status/doctor/MCP/web/CLI JSON. No new
  worker protocol fields/framing; no six-MCP-tool changes; no web/MCP connector mutation
  tools; no Windows support.
- No new third-party crates except `base64.workspace = true` in `peergent-connector`
  (added in the task that first uses it; workspace already pins `base64 = "0.22"`; lockfile
  adds only the direct edge).

**Constraints from M4 baseline**
- `VaultAccount.secret` remains a single `String` (visible ASCII 0x21..=0x7e, 1..=4096
  bytes); `validate_connector_secret` core rule stays unchanged.
- Endpoint validator remains `validate_endpoint_url`: HTTPS, public multi-label DNS host,
  port 443 only, no userinfo/query/fragment/dot-segments, path 2..=256 printable ASCII,
  total ≤768; resolver pins all public addresses; redirects(0), proxy off.
- Connector error vocabulary is frozen (`ConnectorErrorCode`); HTTP status mapping:
  3xx→`egress_blocked`, 401/403→`provider_auth_failed`, 429→`provider_rate_limited`,
  other non-200→`provider_rejected`; transport errors as existing (DNS/TLS/connect/
  timeout/resolver override `ssrf_blocked`/`egress_blocked`).
- `calendar.freebusy.read` action id/hash/grant/window validation unchanged; worker
  `PROTOCOL_VERSION=1`, `planned_hash`, revision/one-use/tombstone logic unchanged.
- Audit events remain closed codes/ids/counts only; worker spawn env_clear; credentials
  never in argv/env/errors/catalog/SQLite/audit/status/doctor/MCP/web.

## 3. Account model and credential encoding

**Kind:** `CALENDAR_CALDAV_KIND = "calendar_caldav"` in `peergent-connector` (exported).
`is_supported_calendar_kind(kind)` returns true for `calendar_http` | `calendar_caldav`;
used by `validate_vault`, `validate_catalog_accounts`, and daemon
`fresh_catalog_account` so the three allowlists cannot drift. CLI human kind spelling:
`--kind calendar-caldav` (existing `calendar-http` unchanged; error text lists both).

**Credential format (chosen: single secret file, no vault schema change):**
- For `calendar_caldav`, `--secret-file` contains one line `username:app-password`
  (visible ASCII 0x21..=0x7e; one trailing newline trimmed by existing reader; split at
  the **first** colon; username non-empty 1..=256 bytes and cannot contain `:`; password
  non-empty; total within existing 4096-byte secret cap). This is stored in the existing
  `VaultAccount.secret`; no `username` field, no catalog change, no vault version bump.
- Exact helper contracts (closed codes, no secret echoed):
  - `split_basic_credential(secret: &str) -> ConnectorResult<(&str, &str)>`: validates
    generic `validate_connector_secret(secret)` (visible ASCII, 1..=4096), splits at first
    `:`, requires username 1..=256 bytes and non-empty password; any failure →
    `ConnectorErrorCode::InvalidAction` (message never includes secret/password).
  - `validate_calendar_secret(kind: &str, secret: &str) -> ConnectorResult<()>`:
    `calendar_http` → `validate_connector_secret` errors mapped to `InvalidAction`;
    `calendar_caldav` → `split_basic_credential(secret).map(|_| ())`; unknown kind →
    `InvalidAction`.
  - `link_account` (unchanged 7-arg signature): unknown kind → `InvalidAction`; label/
    secret/endpoint validation failures preserve existing `Internal`/`EgressBlocked`/
    etc. mappings (CalDAV uses `validate_calendar_secret`; HTTP keeps
    `validate_connector_secret`); vault write/catalog/audit unchanged. Vault validation
    calls `validate_calendar_secret` per account (not just generic secret validation) and
    maps any failure to `VaultCorrupt`; catalog validation maps kind failure to
    `CatalogCorrupt`.
  - CLI pre-TTY validation order: `normalize_kind` → label → endpoint → read/validate
    secret file → `validate_calendar_secret(kind, secret)` → resolve connector
    env/read passphrase → TTY gate → vault open/link. Existing `read_secret_file`
    generic-shape failures keep their existing messages (`invalid_secret: invalid
    connector secret`, `invalid_secret: secret file must contain visible ASCII`, etc.);
    after the reader succeeds, CalDAV structural failures (missing colon, empty username/
    password, username >256 bytes) map to the fixed `CliError("invalid_secret: connector
    secret must be username:password")` without secret. HTTP preserves existing reader/
    validation messages. No vault state is read before pre-TTY validation succeeds;
    non-TTY credential errors are independent of passphrase-file state.
- Basic header built only in the worker at request time, with **no credential-equivalent
  intermediate unzeroized String**:
  ```rust
  let raw = Zeroizing::new(format!("{username}:{password}"));
  let mut authorization = Zeroizing::new(String::from("Basic "));
  base64::engine::general_purpose::STANDARD.encode_string(raw.as_bytes(), &mut authorization);
  ```
  (`base64 0.22::Engine::encode_string` appends into the existing `Zeroizing<String>`.)
- `VaultAccount` schema, Debug redaction, Drop zeroize, catalog metadata (handle, kind,
  label, endpoint_host, scopes, created_at) are unchanged; username is not stored/printed
  in catalog/audit/status/doctor/MCP/web/CLI JSON. Endpoint path may embed a username on
  some providers; it remains local/sealed (only host in catalog/audit) and out of errors.
- CLI link card prints kind/label/endpoint/scopes (endpoint is not a credential for
  CalDAV) and notes: credentials come from the 0600 secret file (`username:password`),
  sealed in vault and never shown to agents/model; provider receives a reusable Basic
  app password (use a dedicated app password; local revoke does not revoke provider-side
  access; revoke/rotate at provider manually); no username/password in JSON/audit.
- Why not add a structured `username` field (evaluated alternative): it is semantically
  cleaner but touches `VaultAccount` literals/API, adds plaintext identity metadata to the
  sealed vault, and increases compatibility/zeroize/Debug surface. The single
  `username:password` secret matches the existing “one opaque credential per account”
  model, requires zero schema/API migration, and is validated per-kind. Old binaries
  reject CalDAV accounts as `vault_corrupt`; **mixed vault/catalog rollback note:** because
  validation is whole-document, an old binary cannot read a mixed vault/catalog (even its
  HTTP accounts) until the CalDAV account is removed with the new binary. Existing
  HTTP-only vaults remain readable/writable by both versions; new binary reads old vaults.
- Endpoint policy: reuse `validate_endpoint_url` unchanged. CalDAV endpoint is the exact
  final calendar collection URL (HTTPS public DNS host, port 443, no query/fragment/
  userinfo/redirect); provider caveats documented.

## 4. Worker backend architecture

Current `HttpCalendarBackend` mixes egress/agent construction, request building, HTTP
error/media handling, and JSON parsing. Refactor into reusable pieces without changing
HTTP behavior:

- New private `http` module in `peergent-connector` (or `pub(crate)` helpers):
  - `prepare_http(target) -> ConnectorResult<PreparedHttp>`: resolves public addresses
    for the already-validated `EndpointTarget` via `resolve_public_addrs` (rejects
    non-public addresses), builds pinned-resolver ureq agent with exact existing
    timeouts/redirects(0)/try_proxy_from_env(false)/cfg(test) loopback policy; holds
    resolver-error slot.
  - `classify_transport_error(prepared, transport) -> ConnectorError` preserving existing
    DNS/TLS/connect/timeout/resolver mapping; `map_status(status)` shared.
  - `check_identity_encoding(response) -> ConnectorResult<()>`;
    `read_bounded_body(response, max_bytes) -> ConnectorResult<Vec<u8>>` (take cap+1,
    `response_too_large`).
  - `is_json_content_type(response) -> bool` **preserves existing HTTP behavior exactly**
    (`split(';').next().trim().eq_ignore_ascii_case("application/json")`; ignores charset/
    params). CalDAV gets its own `validate_caldav_content_type` below. Add an HTTP
    regression test that `application/json; charset=iso-8859-1` is still accepted.
- `HttpCalendarBackend` keeps public name/behavior/Bearer+JSON contract and tests, calling
  shared helpers; adds a kind guard at start of `query_freebusy`:
  `account.kind != CALENDAR_HTTP_KIND → ActionUnavailable` before endpoint/DNS. Make
  `pub(crate) fn execute(&self, target: &EndpointTarget, secret: &str, action)` seam
  available to crate tests for existing loopback tests. `PreparedHttp` fields/accessors
  are `pub(crate)` as needed by `backend.rs`/`caldav.rs`.
- New `caldav.rs` module:
  - Pure `build_caldav_freebusy_query(start_ms, end_ms) -> ConnectorResult<String>`:
    `start_ms >= end_ms` or outward-rounded end `> 253402300799000` ms
    (`9999-12-31T23:59:59Z`) → `InvalidWindow`; start floor seconds, end ceil seconds
    outward; pure integer civil-date conversion (Howard Hinnant days-from-civil/civil-
    from-days), no `chrono`/`time`; returns constant XML template with only validated
    digits (`<?xml version="1.0" encoding="utf-8"?>` +
    `<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:time-range start="…"
    end="…"/></C:free-busy-query>`).
  - Pure `parse_caldav_freebusy_body(bytes, window_start_ms, window_end_ms) ->
    ConnectorResult<Vec<FreeBusySlot>>`: strict parser in §5. Error mapping pinned:
    `bytes.len() > 262144 → ResponseTooLarge`; `window_end_ms <= window_start_ms →
    InvalidWindow`; all syntax/structure/line/fold/period/cap/coalesce failures →
    `ProviderBadResponse`. Arbitrary `u64` windows are safe: comparisons/clipping use
    `i128` (periods end ≤ year 9999; window above `i64::MAX` yields empty or clips safely);
    no casts from negative i64 to u64.
  - `CalDavCalendarBackend` implementing `CalendarBackend`; `pub(crate) fn execute(&self,
    target: &EndpointTarget, secret: &str, action: &ConnectorAction)` seam mirroring
    HTTP for loopback tests (crate-private, not public). `query_freebusy` validation order:
    1) `account.kind != CALENDAR_CALDAV_KIND → ActionUnavailable` (before DNS);
    2) destructure `ConnectorAction::CalendarFreebusyRead { start_ms, end_ms }`, else
       `ActionNotAllowed` (write `CalendarEventCreate`/`CalendarEventDelete` rejected here,
       before secret/action.validate; mirrors HTTP/worker);
    3) `split_basic_credential(&account.secret)` → `InvalidAction` on failure;
    4) `action.validate()` → `InvalidAction` on any window/span validation error
       (mirrors HTTP);
    5) `validate_endpoint_url(&account.endpoint_url)` → `EgressBlocked` on invalid URL
       (before any DNS/network);
    6) `build_caldav_freebusy_query(start_ms, end_ms)` → `InvalidWindow` for year-range
       failure (before DNS);
    7) `prepare_http(target)` (resolves public addresses for the already-validated
       `EndpointTarget`; does not validate URLs) + single `REPORT` request:
       `Depth: 1`, `Content-Type: application/xml; charset=utf-8`, `Accept:
       text/calendar`, `User-Agent: peergent-connector/1`, `Authorization: Basic …`, body
       from builder, no redirects/retries. Requires 200 only; `validate_caldav_content_type`
       (below); identity/absent encoding; body ≤262144; `parse_caldav_freebusy_body`.
  - `validate_caldav_content_type(header: Option<&str>) -> ConnectorResult<()>`:
    missing → `ProviderBadResponse`; media type before the first unquoted `;` trimmed must
    be case-insensitive `text/calendar`; split remaining parameters on **unquoted** `;`
    only; trim ASCII SP/HTAB around each segment; each segment must be `name=value` with
    **no whitespace around `=`**, name ASCII token (RFC 7230 tchar: `A-Za-z0-9` plus
    `!#$%&'*+-.^_|~` and backtick, ASCII case-insensitive), value printable ASCII
    `0x21..=0x7e` excluding `; : , " =` and whitespace, or quoted-string `"…"` (non-control UTF-8
    except `"`, no backslash escapes; `=`/`;`/`,` allowed inside quotes); reject
    empty/trailing segments, missing `=`, whitespace around `=`, unterminated quotes,
    empty values, duplicate `=` outside quotes; unknown syntactically valid params
    (`component`, `method`, `optinfo`, repeated allowed, `X-*`) accepted/ignored; at most
    one `charset` (parameter names case-insensitive); charset value token/quoted-string
    case-insensitive `utf-8` or `us-ascii` (missing = UTF-8 default); duplicate/invalid/
    other charset (`utf8`, `iso-8859-1`, `utf-16`) → `ProviderBadResponse`. Parser body
    remains UTF-8 (ASCII is a subset).
- `CalendarBackendRouter` (public, `Default`/`Debug`) holds `HttpCalendarBackend` +
  `CalDavCalendarBackend`; `pub(crate) enum BackendChoice { Http, CalDav }` deriving
  `Debug, Clone, Copy, PartialEq, Eq`; `pub(crate) fn choice(&self, kind: &str) ->
  ConnectorResult<BackendChoice>`; router fields/accessors `pub(crate)` or a
  `#[cfg(test)] pub(crate) fn execute_loopback(kind, target, secret, action)` helper so
  crate tests can dispatch by kind then call the selected backend's
  `pub(crate) fn execute` with `test_loopback_target`; unknown kind → `ActionUnavailable`
  with zero network. `impl CalendarBackend for CalendarBackendRouter` matches choice;
  unknown kind closed.
- `worker.rs`: `pub(crate) fn default_backend() -> Arc<CalendarBackendRouter>` used by
  `run_worker` (`run_worker_inner(config, default_backend(), None, true)`); injected
  `run_worker_with_backend*` APIs and protocol/state/pending/planned-hash logic unchanged.
  Unit test in worker or backend module calls `default_backend()`, asserts choice for
  CalDAV = `CalDav`, executes loopback REPORT+Basic through the selected backend, and
  choice for HTTP executes loopback POST+Bearer JSON; unknown kind `ActionUnavailable`
  and no canary listener connection. A standalone `CalendarBackendRouter::default()`
  construction is **not** accepted as the wiring test; the single assignment in
  `run_worker` (`run_worker_inner(config, default_backend(), None, true)`) remains a
  code-review-verified line, while `default_backend()` behavior is tested directly.
- Exports in `lib.rs`: `CALENDAR_CALDAV_KIND`, `is_supported_calendar_kind`,
  `validate_calendar_secret`, `split_basic_credential`, `CalDavCalendarBackend`,
  `CalendarBackendRouter`, pure CalDAV builder/parser; existing exports unchanged.

## 5. Strict VFREEBUSY parser specification

No XML parsing is performed on responses. Checks run in strict order: **body cap →
window validity → parse**; body cap error wins if both body is oversized and window is
invalid. Error mapping (pinned): body >262144 bytes → `ResponseTooLarge`; `window_end_ms
<= window_start_ms` → `InvalidWindow`; all other parse/structure/fold/period/cap/
coalesce failures → `ProviderBadResponse`. Never include body/header/credential text in
errors/Debug/Display/audit/log.

**Caps (exact boundaries, checked in order):**
- Body: **262144 bytes accepted; 262145 → `ResponseTooLarge`** (HTTP layer also
  `take(262145)`).
- Physical lines (all lines including trailing empty lines after `END:VCALENDAR`):
  **8192 accepted / 8193 rejected**; physical line content bytes excluding CRLF/LF:
  **1023 accepted / 1024 rejected**.
- Unfolded logical line bytes: **65536 accepted / 65537 rejected**; continuation lines
  per logical line: **2048 accepted / 2049 rejected**; logical content lines (including
  trailing empty lines): **4096 accepted / 4097 rejected**.
- Raw FREEBUSY periods global across all lines (including FREE/out-of-window periods):
  **1024 accepted / 1025 rejected**.
- Coalesced busy intervals after clipping: **256 accepted / 257 → `ProviderBadResponse`**
  (fail closed, **never truncate**, unlike `calendar_http`).

**Byte/line layer:** bytes must be UTF-8 (strict; strip at most one leading UTF-8 BOM;
reject UTF-16/32 BOM, double BOM, invalid UTF-8). Unfold on bytes **before** UTF-8
validation: accept CRLF and bare LF terminators, reject lone CR; continuation is
terminator followed by one SP or HTAB (removed with terminator); fold may split a
multibyte char; final line may end at EOF. Reject NUL, controls `0x00–0x08`,
`0x0B–0x1F` (except CR/LF terminators), `0x7F`. **HTAB `0x09` scope:** allowed only as
a fold continuation and inside the opaque value of an ignored property; rejected in
FREEBUSY values, date values (`VERSION`/`PRODID`/`CALSCALE`/`DTSTAMP`/`DTSTART`/`DTEND`),
and parameters (including `FBTYPE`/`VALUE`/`charset`). Empty logical lines are rejected
everywhere except trailing empty lines after `END:VCALENDAR` at EOF (counted toward
physical/logical caps).

**Content-line grammar (normative):** `name *(";" param) ":" value`; property/param
names are 1+ ASCII `[A-Za-z0-9-]` (case-insensitive; no `.`/group prefixes/underscore);
`BEGIN`/`END`/`VERSION`/`PRODID` must have **no params**; split params on unquoted `;`,
name/value at first unquoted `:`; each param is `name=value` with an unquoted token value
(`0x21..=0x7e` excluding `; : , " =` and whitespace) or quoted-string `"…"` (non-control
UTF-8 except `"`; `=`/`;`/`,` allowed inside quotes; no backslash escapes/unquoting
semantics). Non-FBTYPE/non-VALUE params may be RFC multi-valued lists
`value *("," value)` (each item token/quoted; empty items/trailing comma rejected);
`FBTYPE`/`VALUE` are single-valued. Reject empty/malformed segments, trailing `;`,
duplicate `=` outside quotes, unterminated quotes, bare params, unquoted `=` inside a
token value, whitespace/HTAB in params. Values of **ignored properties** are opaque:
only content-line grammar, UTF-8/control/caps are enforced (HTAB allowed); never
unescape/decode/surface/log them. `BEGIN`/`END` values must be bare component names
(case-insensitive, no params).

**Structure:** first logical line must be `BEGIN:VCALENDAR`; require exactly one
`VERSION:2.0` (no duplicates/other versions) and one non-empty `PRODID`, both **before**
`BEGIN:VFREEBUSY` and with no params; optional `CALSCALE` at most once, value case-
insensitive `GREGORIAN` (other/duplicate rejected); allow/ignore `METHOD` and other
syntactically valid VCALENDAR props (`X-*`, IANA); exactly one `BEGIN:VFREEBUSY`…
`END:VFREEBUSY`; reject every other `BEGIN` inside VCALENDAR or VFREEBUSY (`VEVENT`,
`VTODO`, `VJOURNAL`, `VTIMEZONE`, `VALARM`, nested/extra `VFREEBUSY`, `STANDARD`,
`DAYLIGHT`, unknown/nested), mismatched/unclosed `END`, `BEGIN`/`END` with params,
properties outside components, duplicate VERSION/PRODID, duplicate VFREEBUSY, properties
after `END:VFREEBUSY` other than `END:VCALENDAR`, and non-empty content after
`END:VCALENDAR`.

**VFREEBUSY properties:** `FREEBUSY` 0..n parsed; `DTSTAMP`/`DTSTART`/`DTEND` optional, at
most once each, **no params**, single valid UTC DATE-TIME (ignored for slot math; window
clipping governs); reject forbidden event/recurrence props inside VFREEBUSY: `RRULE`,
`RDATE`, `EXDATE`, `EXRULE`, `DURATION`, `TRANSP`, `STATUS`, `CLASS`, `SUMMARY`,
`DESCRIPTION`, `LOCATION`, `PRIORITY`, `SEQUENCE`, `RECURRENCE-ID`, `ATTACH`; allow other
syntactically valid props (`UID`, `ORGANIZER`, `ATTENDEE`, `CONTACT`, `URL`, `COMMENT`,
`REQUEST-STATUS`, `X-*`, IANA) opaque-ignored (never decoded/surfaced/logged).

**FREEBUSY line:**
- Params: optional single `FBTYPE` at most once; value single token or quoted token
  matching `[A-Za-z0-9-]+` (no comma/multi-value/empty/duplicate; case-insensitive
  `FREE`, `BUSY`, `BUSY-UNAVAILABLE`, `BUSY-TENTATIVE`; unknown x-name/IANA token →
  busy); `TZID` rejected; `VALUE` if present at most once and case-insensitive `PERIOD`
  (token/quoted); duplicate `VALUE` rejected; other syntactically valid params ignored.
- Value: non-empty comma-separated non-empty PERIODs; no whitespace (SP/HTAB), no
  backslash, no leading/trailing comma. Each period `utc-datetime "/" (utc-datetime |
  duration)`.
  - UTC DATE-TIME exactly 16 chars `YYYYMMDDTHHMMSSZ`: year `0001..=9999`, valid
    Gregorian date (2000/2400 leap; 1900/2100 not), hour 00–23, minute/second 00–59
    (reject leap second 60), uppercase `T`/`Z` only; reject floating/offset/fraction/
    date-only/lowercase/string length !=16.
  - Duration strict RFC 5545 ABNF: optional `+` allowed; never `-`; `P nW` alone OR
    `P [nD] [T (nH [nM [nS]] | nM [nS] | nS)]` with at least one component, components
    in order, uppercase; rejected: `P`, `PT`, `P1H`, `PT1H30S`, `P1W2D`, `P1Y`, `P1M`,
    negative, lowercase, fractions, zero total (`PT0S`/`P0D`); zero-valued components are
    allowed only if total duration >0 (e.g. `P1DT0S` allowed); digit lengths bounded,
    checked seconds→ms arithmetic, end > start and ≤ year-9999 max.
  - Explicit end strictly > start; checked conversion; both dates valid ≤ year-9999.
- Parsing to internal signed `i64` ms is permitted for pre-1970 dates (year 0001..);
  clipping is done in `i128` against the `u64` window; periods fully before/after window
  are dropped; no negative→u64 casts.

**Mapping/normalization:** default/unknown FBTYPE → busy; `FREE` dropped; tentative/
unavailable collapse to `busy: true`; clip to `[window_start_ms, window_end_ms)` using
i128; drop empties; sort; coalesce overlapping/adjacent busy intervals; enforce ≤256
after coalescing else `ProviderBadResponse`; return sorted
`FreeBusySlot { start_ms, end_ms, busy: true }`. Empty VFREEBUSY or all-outside-window →
`Ok(vec![])`.

**HTTP/response validation:** 200 only (204/207/other 2xx via existing `map_status` →
`provider_rejected`); `validate_caldav_content_type` above; identity/absent encoding;
body cap 262144; single request/no retries; redirects/proxy/transport errors identical to
HTTP backend.

## 6. CLI / daemon / docs / tests

**CLI (`crates/peergent-cli/src/connectors.rs`)**
- `--kind` accepts `calendar-http` and `calendar-caldav`; unsupported-kind error lists both.
- `--secret-file` remains required; for `calendar-caldav` its single line is
  `username:app-password` (0600 owner-only, ≤4096 bytes after one trailing newline,
  visible ASCII; existing reader). Validation order as §3; no vault state on pre-TTY
  errors.
- Link card: Kind, Label (escaped), Endpoint (escaped; safe non-secret CalDAV URL),
  Credentials note (`username:password` from 0600 secret file, sealed in vault, never
  shown to agents/model; reusable provider app password — dedicated app password
  recommended; local revoke is local-only, revoke/rotate at provider manually; visible
  ASCII only), Scopes, WARNING linking alone grants no access; confirm; call
  `link_account`; audit linked event uses the existing detail keys unchanged
  (`account_handle`, `kind`, `scopes`, `endpoint_host`; `kind == "calendar_caldav"`; no
  path/username/password/base64 canary; tests assert absence of canaries, not a
  two-key shape); JSON output unchanged fields.
- Existing `accounts`/`sync`/`check`/`grant`/`grants`/`revoke-grant`/`revoke-account`
  work kind-agnostically; tests cover CalDAV.

**Daemon**: `fresh_catalog_account` accepts both supported kinds and rejects unknown
kinds (`ConnectorAccountNotFound`); grant preview/create/list/revoke unchanged. Broker
query path unchanged (kind-agnostic via worker). No SQLite/schema/policy-epoch change; no
MCP/web changes; existing revoke/kill flows remain. Update stale comments (`broker.rs`
“CalDAV not implemented”, `vault.rs` “calendar_http only”, `backend.rs`/`lib.rs` module
docs).

**Security/transparency**: worker vault cache/revision/one-use semantics unchanged;
secrets only in vault/worker memory and Basic HTTP header; catalog/audit/status/doctor/
MCP/web never expose username/password/endpoint path; docs state provider sees reusable
Basic credential header, worker IP/UA/timing, requested window, returns only busy slots;
existing residuals (same-UID, public DNS/CA/443 only, no redirects/discovery, failed
execute consumes use, check-then-network, Postbox etc.) unchanged; new/residual caveats:
provider-side revocation manual, app password may be broader than free-busy, visible
ASCII only, no OAuth/ICS, live providers untested, mixed-vault old-binary rollback,
ignored response DTSTART/DTEND completeness trust, server-side recurrence/timezone,
leap-second rejection, 403/404 mapping caveats, no global kill-switch toggle in M5A1.

**Tests (TDD; detailed matrix in plan)**
1. Pure builder: epoch/RFC/leap/year/rounding/31d/max/year-9999/out-of-range
   `InvalidWindow`/byte-exact template; arbitrary u64 pairs no panic.
2. Loopback HTTP unit tests: method REPORT/path/exact header set (no duplicate
   Content-Type)/Basic (`alice:app-pass`, colon in password, `a+b@example.com`)/body
   exact; content-type table (missing rejected; missing charset accepted; utf-8/us-ascii
   quoted/unquoted; duplicate/invalid/other charset rejected; unknown valid params
   accepted); encoding; 200/204/207/201/202/3xx/401/403/404/429/5xx; redirect single
   request; body cap boundary 262144/262145; VEVENT/XML/canary rejected; canary absent
   from errors; HTTP odd-charset regression; transport closed-port + stalled-read timeout
   regression; resolver override mapping (if feasible via helper seam); proxy-env
   self-spawn child test (`Command::env`; no unsafe env mutation in-process).
3. Parser: valid RFC example, empty/outside window, period forms/duration accept-reject
   table, FBTYPE default/FREE/busy/tentative/unavailable/x-name/lowercase/quoted,
   forbidden recurrence props/unknown nested BEGIN, params/VALUE/TZID/duplicate rules,
   folding/CRLF/LF/lone CR/BOM/UTF-8/controls/HTAB, structure rejects, caps exact
   boundaries (262144/262145 bytes, 8192/8193 physical lines, 1023/1024 physical bytes,
   65536/65537 logical bytes, 2048/2049 continuations, 4096/4097 logical lines,
   1024/1025 raw periods global incl FREE/outside, 256/257 coalesced), 256 periods
   folded every 75 octets accepted, 1024 raw across lines accepted if ≤256 coalesced,
   leap dates, invalid dates/leap seconds/offsets, duration grammar table, window
   equal/inverted/huge u64/pre-1970 clipping, seeded 512 random bodies + canary error
   safety.
4. Vault/catalog/CLI/daemon: link/list/sync/revoke CalDAV, mixed HTTP+CalDAV vault,
   malformed secret/unknown kind/secret codes, HTTP behavior unchanged, catalog validator
   both kinds, daemon preview/create grant for CalDAV, CLI PTY link with unique canary
   credentials/accounts JSON kind/check/revoke, non-TTY validation before vault and
   fixed `invalid_secret` message, no canary in JSON/audit/status/doctor/errors.
5. Fuzz: extend `fuzz/fuzz_targets/calendar_response.rs` to call
   `parse_caldav_freebusy_body` with byte-derived u64 windows (including equal/inverted/
   u64::MAX/year-9999 boundaries) and `build_caldav_freebusy_query` on arbitrary u64
   pairs, alongside existing JSON parser; seeded malformed test additions in
   `connector_malformed`; no new fuzz bin/dependency.

**Docs**: PROTOCOL §19 (kind/credential/request/response/parser/status/non-goals/
provider caveats/app-password residual/mixed-vault rollback/`egress_blocked` typo fix),
THREAT_MODEL Phase 3/transparency rows, TRANSPARENCY provider rows, README connector
commands/claims (expected-but-untested providers, no Google CalDAV free-busy, iCloud
collection URL; no audit claim), CHANGELOG `[Unreleased]` M5A1 entry, ROADMAP wording
(CalDAV Basic in review; ICS/Google OAuth still planned M5A2/A3; global kill-switch
toggle deferred; M5 not complete; external audit/bounty open). Historical M4 docs
untouched.

## 7. Acceptance criteria / verification

- `calendar_http` existing tests unchanged and green; `calendar_caldav` new tests cover
  request/headers/auth/response/parser/errors/normalization/vault/CLI/daemon/no-leak.
- Full repo gates (serial, no concurrent cargo): `cargo fmt --all -- --check`; clippy
  local + `+1.101.0 --all-targets -- -D warnings`; `cargo test --workspace --no-fail-fast`;
  `cargo test --workspace --release --no-fail-fast`; `web`: `bun install --frozen-lockfile`,
  `bun run typecheck`, `bun run test`, `bun run build`, `bun run e2e` (revert
  `docs/assets` churn); assets fallback 1/1 (isolated `target/fallback` with
  `PEERGENT_WEB_FORCE_FALLBACK=1 PEERGENT_REQUIRE_FALLBACK=1`) + real 1/1
  (`PEERGENT_REQUIRE_REAL=1`); `cargo build -p peergent-cli` +
  `cargo build -p peergent-adapters --example seed_pending` +
  `bash scripts/adapter-smoke.sh`; `python3 scripts/check_links.py` (after staging new
  docs so `git ls-files` sees them); `cargo deny check`;
  `! cargo tree --workspace --edges normal | grep -q test-support`; `cargo tree -i
  rusqlite` (0.44.0/libsqlite3-sys 0.41.0); `cargo run -q -p peergent-eval -- --format
  json --seed 20261230` invariant 43/43; `git diff --check`; no added `unsafe`; clean
  tree. Ledger:
  `.superpowers/sdd/2026-12-31-peergent-m5a1-caldav-connector/progress.md`.
- Independent adversarial code/security review + docs review + delta APPROVE before
  commit; CI green on branch; PR opened from `m5a1-caldav-connector` to `main` (do not
  tag/merge without owner decision; no audit-complete claim).
- Non-claims: no external audit, no live bug bounty, no ICS/OAuth yet, no CalDAV
  discovery/redirects/custom ports, no live provider credentials tested; fake local
  server only; alpha quality.
