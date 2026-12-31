# Peergent M4 Phase 3 — connector credential vault, privilege-separated worker, and typed calendar free/busy action (design)

**Date:** 2026-12-30
**Status:** rev 1 draft for adversarial design review (security + integration/UX); binding after review closure.
**Branch:** `m4-security-hardening` (unreleased; no tag). Predecessors: Phase 0 (`a02092e` fixes),
Phase 1.5 (`3db74b5`), Phase 2 (`c74d496`; CI PR #1 run 52671909852 green).
**Roadmap basis:** `docs/ROADMAP.md` M4 item 5 (connector security core) and Phase 3
(calendar connector credential vault / privilege separation / typed action); real
CalDAV/Google OAuth connectors are M5, not this phase.

## 1. Intent and why

The broker can already call one read-only tool, `calendar_freebusy(start_ms, end_ms)`,
but it runs against an in-process `FreeBusyProvider` (`StubFreeBusyProvider` by default)
with no place to store real credentials safely. Adding a real provider in the daemon
process would put calendar credentials in the same address space as the broker model
client, reviewer client, identity keystore, and SQLite — a prompt-injection or broker bug
could reach them. Phase 3 builds the reusable security core first:

- a separate, encrypted **connector credential vault** decrypted only by a dedicated
  **privileged connector worker** process, never by the daemon/broker/model/MCP/ACP;
- a **typed action protocol** over a private authenticated Unix socket with strict
  bounded frames, opaque account handles (`acct_…`) as surrogates for real credentials,
  and read/write action classes;
- **bounded human-issued connector action grants** (per relationship + action + account,
  TTL, max uses, max window) as the per-action consent ledger, checked on every tool call
  before any worker call and consumed atomically before execution (never refunded);
- an **SSRF-safe HTTPS reference calendar free/busy adapter** (fixed human-configured
  endpoint, worker-only `Authorization` header injection, exact host/public-IP/TLS
  policy, no redirects, no env proxy, bounded response, numeric slots only);
- content-free audit events and metadata-only status/doctor surfaces.

The broker prompt (`peergent-broker-v2`), tool name/arguments, MCP six-tool surface,
protocol v3 wire, approval/draft/quick-reply pipelines, and default behavior when no
connector vault is configured stay unchanged.

## 2. Goals, non-goals, anti-goals

### Goals
- Real credentials never enter daemon/broker/model/MCP/ACP memory, prompts, SQLite,
  audit, status, doctor, or error strings; only the worker (and the human CLI during
  link/mutation) handles them.
- Separate encrypted vault file with Argon2id + XChaCha20-Poly1305, domain AAD, 0700 dir,
  0600 atomic file, independent passphrase (`PEERGENT_CONNECTOR_PASSPHRASE`, never the
  identity passphrase), no key in argv/env of the worker (stdin pipe), no secrets in logs.
- Privilege-separated worker (`peergent connector-worker`, hidden subcommand; library in
  new crate `peergent-connector`) owning vault decryption, account handles, HTTP client,
  and TLS egress. Private per-run 0700 dir, 0600 Unix socket/token, 256-bit per-start
  session token (0600 file, constant-time compare), Linux `SO_PEERCRED` same-uid/euid
  check (macOS uses socket/dir perms + token; documented residual), strict bounded JSON
  frames, one-use plan/execute action records, per-call timeouts, kill-on-drop.
- Typed action model in `peergent-core::connector` (closed action ids/classes, strict
  serde/unknown-field rejection, canonical hash/fingerprint, bounds); only
  `calendar.freebusy.read` (READ) is exposed in Phase 3; write actions are defined in
  policy/schema but have no handler/tool and fail closed.
- Human-issued bounded grants persisted in SQLite schema v11 (`connector_action_grants`,
  `connector_action_uses`): one active grant per `(relationship_id, action_id)`;
  creation supersedes prior active grant atomically; TTL 1..=168 h (remaining >=60 s),
  max uses 1..=100, max window 1..=744 h (global 31-day action cap); atomic use consume
  before worker execute; uses never refunded; grants revoked on explicit human revoke or
  account revoke; relationship revocation/pause naturally blocks via active/capability
  checks.
- Deterministic policy in core + daemon wrapper: source Broker only → relationship
  active → `calendar.freebusy.read` capability → flagged inbound turn deny → grant
  present/not revoked/not expired/uses remaining → window within grant/max → worker
  plan → consume use → worker execute → post-execute relationship/capability/grant
  re-check (discard result if revoked) → slots returned truncated to 256; legacy raw
  `FreeBusyProvider` path (`with_freebusy`) remains unchanged for tests/embedders when
  no connector client is configured.
- SSRF-safe reference `calendar_http` adapter: fixed `https://` endpoint (canonical
  public multi-label DNS host, no IP literals/localhost/private IPs, port 443 only, no
  userinfo/query/fragment, bounded path), pre-resolved validated public addresses via
  ureq custom resolver (no DNS rebinding), no redirects, env proxy disabled, TLS
  verification, bounded body/content-type/status, strict JSON numeric slots normalized
  to the requested window; secret only in `Authorization: Bearer` header; closed error
  codes; provider body never logged/audited.
- Content-free audit/status/doctor and human CLI (`connectors accounts|link|
  revoke-account|grant|grants|revoke-grant`); hidden worker subcommand; MCP remains six
  tools; no web mutation UI required (status/doctor fields only); docs/adapters/hook
  unaffected and hook never touches vault/worker.

### Non-goals (Phase 3)
- Real CalDAV/ICS, Google Calendar OAuth/PKCE, provider token refresh, event create/
  update/delete handlers, email/files connectors, OAuth browser flows — M5.
- OS-keychain/Secret Service/systemd-creds integration or a dedicated service account
  (Candidate C), TPM/Secure Enclave, Linux bwrap/systemd unit for the worker — post-M4.
- Multi-device vault sync, backup/restore of connector vault, web grant management UI,
  MCP connector tools, ACP connector access/tokens.
- Generic HTTP proxy/RPC, arbitrary URLs/headers/methods from callers, write actions
  from the broker, per-call human prompt for standing reads.

### Anti-goals (failure if true)
- Daemon/broker/model can read the vault or secret; any secret/header/body appears in
  prompt, SQLite, audit, stdout/stderr, error string, argv, or env of worker.
- Model/peer can choose URL/host/path/headers/account; SSRF bypass via redirect, DNS
  rebinding, IP literal, private/metadata address, env proxy, or plaintext HTTP.
- Stub/synthetic calendar silently used when connector vault is configured but broken/
  locked/revoked; connector failures must fail closed as tool denial.
- Grant is reusable beyond caps/TTL/revocation; use refund on failure; concurrent
  consume exceeds max uses; write action or ungranted read can execute.
- Schema bump breaks downgrade guard/read-only hook silently without updating tests/docs.

## 3. Research basis and approaches compared

Three read-only research passes mapped the codebase (broker `FreeBusyProvider`,
`ConsentAwareFreeBusy`, ACP credential staging/sandbox proxy/relay, store/audit, CLI/web
surfaces), security architecture, and UX/prior art (Muse hatch-authd/privsep/surrogates,
OS keychains, secret managers). Key findings: current consent wrapper already re-checks
active relationship + `calendar.freebusy.read` per query, disables flagged turns, caps
31 days/256 slots, and audits counts only; ACP staging is provider-key staging, not a
connector vault; the sandbox crate exposes reusable pure egress policy helpers
(`normalize_allowed_host`, `validate_resolved_addrs`, `is_public_ip`,
`generate_proxy_token`, `constant_time_eq`) and 0600 token-file/Unix-socket patterns;
existing `ureq` supports a custom resolver, disabled redirects/proxy, and TLS
verification; the only binary is `peergent` with established hidden subcommands
(`sandbox-relay`).

### 3.1 Credential ownership / separation

| Approach | Pros | Cons | Verdict |
|---|---|---|---|
| **A. In-daemon sealed vault + guarded provider trait** | Low cost; one module; no IPC | Secrets co-resident with broker model client, identity keys, SQLite; model-facing process can dump tokens; no real privilege separation | Rejected as Phase 3 (fallback only) |
| **B. Separate encrypted vault + per-user worker process over authenticated UDS (chosen)** | Real process boundary for model/broker/ACP; worker owns vault/key/TLS; reusable action protocol; macOS+Linux; no root/admin; fits single-binary distribution via hidden subcommand | Same-UID host can read socket token/keychain; more code (vault/protocol/lifecycle); no kernel sandbox for worker | **Chosen** |
| **C. Dedicated OS service account / authd + TPM/launchd/systemd unit** | Strongest same-UID boundary, hardware sealing, centralized ops | Admin install, signing/notarization, platform FFI (`forbid(unsafe_code)`), service lifecycle, weeks of packaging; overkill for local-first alpha | Deferred post-M4 |

### 3.2 Vault key / storage

| Approach | Pros | Cons | Verdict |
|---|---|---|---|
| OS keychain direct storage (Keychain/Secret Service) | Native unlock; no file crypto | No atomic versioning; Linux headless/locked variance; no vault file for CI/backup exclusion; keyring crate/ACL edge cases | Rejected as primary; future key wrapper for DEK |
| **Encrypted vault file + separate passphrase (chosen)** | Reuses Argon2id/XChaCha20Poly1305 primitives; deterministic CI; atomic 0600/0700; independent of identity passphrase; portable macOS/Linux; testable | User manages second passphrase env; same-UID can read env/socket (documented residual); Argon2 cost per unlock | **Chosen** |
| External secret manager (1Password/Vault/pass) | Real external custody/rotation | External dependency/offline failure; bootstrap secret problem; admin/service-account packaging | Deferred (future backend) |

Vault is a separate file under `<data_dir>/connectors/` (not SQLite, not identity
backup). The vault passphrase lives only in a dedicated 0600 regular file
(`PEERGENT_CONNECTOR_PASSPHRASE_FILE`, default `<data_dir>/connectors/passphrase`,
absolute path, no symlink, current uid, not group/world accessible; 12..=1024 UTF-8
bytes, no control characters, one trailing newline stripped). The daemon/MCP/web never
read the passphrase content and never hold it in env/argv/memory: the worker receives
only the passphrase **file path** (not content) and reads/validates it itself; CLI human
mutations (`connectors link`/`revoke-account`) read the same file in the human process
only, zeroize, and reject a passphrase equal to `PEERGENT_PASSPHRASE`. Worker caches
decrypted records keyed by ciphertext hash and re-reads the passphrase file on reload;
removing/breaking the passphrase file clears the cache and fails closed. `peergent mcp`/
`web`/hooks never read the passphrase file; adapter wrappers scrub the passphrase-file
path env var too.

### 3.3 Consent model

| Approach | Pros | Cons | Verdict |
|---|---|---|---|
| Capability only (`calendar.freebusy.read` preset) | Zero schema change; existing wrapper | Linking a calendar silently exposes it to every collaborator/trusted peer; no bounded uses/window/TTL; weaker "per-action consent" | Rejected alone |
| Account↔relationship binding in vault | Second opt-in; worker can enforce independently | Duplicates authority in vault vs SQLite/audit/UI; no bounded uses/TTL; CLI/worker sync complexity | Not chosen as primary |
| **Bounded SQLite grant ledger + worker account handle (chosen)** | Explicit human gesture with card; relationship/action/account scope; TTL/use/window caps; atomic consume/no-refund; auditable/supersedable/revocable; mirrors Phase 2 patterns; daemon trusted PDP, worker credential/egress PEP | Schema v11 + migration/test updates; daemon trusted to enforce relationship policy (worker does not know relationships; same-UID daemon compromise residual already assumed) | **Chosen** |
| Per-call human approval for reads | Strongest | Blocks broker loop/auto-draft; approval fatigue; writes-only approval is the real need (M5) | Deferred for writes (M5); Phase 3 read-only grants |

### 3.4 Calendar backend / egress

| Approach | Pros | Cons | Verdict |
|---|---|---|---|
| Stub/fixture-only backend in Phase 3 | Tiny; no network code | Does not exercise credential injection/SSRF/TLS; risks silent synthetic data | Rejected |
| **Reference fixed-endpoint `calendar_http` HTTPS JSON free/busy adapter (chosen)** | Real credential injection, SSRF-safe resolver, TLS, bounded response, normalized numeric slots; real end-to-end code path; tests via injectable transport/local test endpoint; M5 adds CalDAV/Google adapters on same trait | Not a consumer provider; fixed simple JSON contract documented as reference/self-hosted bridge | **Chosen** |
| Full Google OAuth + CalDAV now | Real consumer connectors | OAuth browser/PKCE/refresh/revocation/consent-screen, XML parsing, provider scopes — M5 scope; high risk/time | Deferred to M5 |
| Generic caller-supplied HTTP proxy | Flexible | SSRF/credential exfiltration by design; model could target arbitrary hosts | Rejected (anti-goal) |

Write actions (`calendar.event.create/delete`) are modeled as closed ids/class WRITE in
core/policy/tests but have no worker handler/tool/CLI grant in Phase 3; any write request
is rejected `action_not_allowed`/`action_unavailable`. M5 adds handlers plus human-each
exact-hash approval (pending action approvals), not auto-executed from the broker loop.

## 4. Invariants (binding)

1. **No secret outside vault/worker/human CLI:** real connector secrets and the vault
   passphrase content exist only in the encrypted vault file, the 0600 passphrase file,
   the worker process during decrypt/reload, and the human CLI process during explicit
   link/revoke mutations (zeroized best effort). Daemon/broker/model/MCP/web/ACP never
   read the passphrase file or hold its content in env/argv/memory; they see only the
   passphrase file path (metadata, not secret). Secrets never enter prompts, SQLite,
   audit, status/doctor JSON, stdout/stderr, argv, or worker env.
2. **Vault crypto:** vault file is AEAD (XChaCha20-Poly1305) under an Argon2id v0x13 key
   with **pinned exact params** (m=65536 KiB, t=3, p=1, salt 16, nonce 24, fresh salt/
   nonce per write); any other KDF/params/version/format/salt/nonce size is rejected
   before KDF/allocation; AAD binds format/version/kdf params + domain
   `peergent-connector-vault-v1`; header/format/size errors map `vault_corrupt`, AEAD
   auth failure (wrong passphrase or ciphertext tamper, indistinguishable) maps
   `vault_locked`; 0700 dir, 0600 regular file (no symlink, symlink_metadata checks),
   atomic temp+fsync+rename, bounded size; no secret in error strings/Debug; cipher key
   copy zeroization is best-effort (chacha20poly1305 0.10 has no zeroize feature;
   documented residual).
3. **Worker is the only process that decrypts vault/executes connector egress** (except
   human CLI vault mutations). Daemon talks to worker via private per-run 0700 dir with
   0600 Unix socket and 256-bit per-start token (0600 file unlinked by worker after read,
   constant-time compare); Linux same-uid/euid peer credential check via rustix
   `SO_PEERCRED` (macOS relies on 0700/0600 + token); strict bounded length-prefixed JSON
   frames (max 64 KiB), per-connection/call timeouts, bounded concurrent connections
   (max 4 threads), one-use pending action records consumed before egress, kill-on-drop,
   stdin lifeline EOF exits worker on parent death (cleanup socket/token/run dir), no TCP
   listener. Socket path length is checked (macOS `sun_path` 104 bytes); short run-dir/
   socket names or a private 0700 temp-dir fallback prevent long-data-dir failures.
4. **Typed actions only:** closed action ids/classes; strict unknown-field rejection;
   only `calendar.freebusy.read` READ exposed; callers supply only bounded times and
   opaque `acct_…` handle; no URL/host/path/header/method/body/credential fields accepted
   from daemon/model; write/unavailable/unknown actions rejected closed.
5. **Surrogate handles:** account handles `acct_` + 32 lowercase hex are opaque local
   selectors, not provider credentials; daemon/model/audit/CLI/status see handles/labels/
   host only, never token hints/values; worker maps handle → credential and injects
   `Authorization: Bearer <secret>` only in the fixed request to the fixed endpoint.
6. **Per-action consent ledger (schema v11):** grants are human-issued via TTY gesture,
   scoped to current relationship + peer + account handle + action id, bounded by TTL
   1..=168 h (remaining >=60 s at create), max uses 1..=100, max window 1..=744 h (and
   action global max 31 d), immutable content hash; one active grant per
   `(relationship_id, action_id)`; creating supersedes prior active grant atomically;
   revoke is idempotent/audited; account revoke revokes its grants; uses consumed
   atomically before worker execute and never refunded; concurrent consumes never exceed
   max uses; expired/revoked/exhausted/window-exceeded/flagged/inactive/capability-missing
   calls denied before any worker call; relationship/capability/grant re-checked after
   execute (result discarded if revoked mid-call).
7. **Policy order (connector path):** source Broker only → relationship active →
   `calendar.freebusy.read` capability → flagged inbound turn deny → grant present/
   integrity valid/relationship+peer+account+action match/not revoked/not expired/uses
   remaining → action id/class allowed → window bounds (start<end, action max 31 d,
   grant max window) → worker plan → atomic consume use (re-verifies grant integrity and
   all fields/relationship/capability in tx) → worker execute → post-execute re-check
   (relationship active, capability, grant still non-revoked/not expired/uses valid,
   account matches) → truncate 256 slots. Tampered grant → closed
   `grant_integrity_failed`. Legacy raw `FreeBusyProvider` path (no connector client)
   keeps existing behavior exactly.
8. **SSRF/egress:** endpoint URL is fixed at human link time: `https` only, canonical
   multi-label public DNS host via sandbox policy (reject IP literals, localhost,
   single-label, non-ASCII, ports other than 443), no userinfo/query/fragment, bounded
   path; worker resolves host once in a deadline-bounded resolver thread, validates all
   addresses are public (reuse `validate_resolved_addrs`), dials only those validated IPs
   with original hostname SNI; `.https_only(true)`, no redirects (3xx closed
   `egress_denied`), env proxy disabled, TLS verification on, connect 3 s/read 5 s/
   overall 8 s timeouts, response <=256 KiB, exact status 200, exact media type
   `application/json` (before `;` params, case-insensitive), reject any non-identity
   `Content-Encoding`; provider body/headers never logged/audited; closed error codes
   only. Client request timeout default 12 s (env 5..=60) > worker 8 s overall; pending
   action TTL 30 s > client timeout; slow/hung provider bounded without cascading uses.
9. **Response data minimization:** worker parses strict `{"slots":[{start_ms,end_ms,busy}]}`
   (unknown fields rejected; <=1024 raw slots), clamps to requested window, drops empty,
   sorts/dedupes, caps 256; returns numeric intervals only (no titles/attendees/emails/
   provider metadata). Broker prompt gets slots only; audit records counts/window/ids.
10. **Schema v11 downgrade guard:** `SCHEMA_VERSION=11`, `POLICY_EPOCH=4`,
    `description=quick_replies_and_connectors`; fresh schema and v10→v11 migration add
    `connector_action_grants` and `connector_action_uses` (empty; no grants; uses FK
    `ON DELETE CASCADE`), preserve all data/audit chain; migration chain all older
    versions; `open_read_only` exact v11+epoch4; old binaries reject v11; future versions
    fail closed; reverse-shape fixtures drop v11 tables. No connector secrets in SQLite.
    Grant caps count **active unrevoked/unexpired/non-exhausted grant rows on Active
    relationships** (capability-independent cap accounting; expired/revoked/exhausted
    terminal rows do not consume caps; `ConnectorGrantView.usable` also requires the
    current relationship capability — see IBR-02 amendment; prune deletes uses with
    grants and removes terminal grants/uses older than 30 d); global cap is checked
    after superseding any existing active grant in the same tx so rotation at cap
    succeeds.
11. **No authority surface expansion:** MCP stays exactly six tools (no connector/vault/
    grant/approval tools); `AgentHandle` unchanged; ACP has no connector API/socket/vault/
    env; hooks remain read-only/counts-only and never touch vault/worker; web has no
    connector mutation routes in Phase 3 (status/doctor fields only); protocol v3 wire and
    broker prompt id/content (`peergent-broker-v2`) unchanged.
12. **Audit content-free:** closed events/fields only (ids, action id, handle, hashes,
    counts, durations, closed codes, window times); never secrets/tokens/auth headers/
    provider bodies/slot values/endpoint query/label? labels are human metadata; audit
    omits labels/endpoint paths. Existing `broker_tool_used`/`broker_tool_denied` remain
    emitted with counts/reasons; new `connector_*` events carry closed fields.

## 5. Domain model and bounds (`peergent-core::connector`)

- Constants: `CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ = "calendar.freebusy.read"`,
  `CONNECTOR_ACTION_CALENDAR_EVENT_CREATE/DELETE` (closed write ids, rejected in Phase 3),
  `MAX_CONNECTOR_ACTION_SPAN_MS = 31 days`, `MAX_FREEBUSY_SLOTS = 256`,
  `MAX_CONNECTOR_GRANT_WINDOW_MS = 744 h` (31 days), `MIN/MAX_CONNECTOR_GRANT_TTL_HOURS =
  1..=168`, `DEFAULT_CONNECTOR_GRANT_TTL_HOURS = 24`, `MIN/MAX_CONNECTOR_GRANT_USES =
  1..=100`, `DEFAULT_CONNECTOR_GRANT_USES = 5`, `MIN_CONNECTOR_GRANT_REMAINING_TTL_MS =
  60_000`, `MAX_CONNECTOR_GRANTS_PER_RELATIONSHIP = 8`, `MAX_CONNECTOR_GRANTS_GLOBAL =
  200`, `CONNECTOR_GRANT_RETENTION_MS = 30 days` (prune terminal grants older than 30 d
  on create), `MAX_CONNECTOR_ACCOUNTS = 16`, `MAX_CONNECTOR_SECRET_BYTES = 4096`,
  `MAX_CONNECTOR_ENDPOINT_LEN = 512`, `MAX_CONNECTOR_LABEL_CHARS = 64`.
- `ConnectorActionClass { Read, Write }`.
- `ConnectorAction` strict serde `#[serde(deny_unknown_fields)]` wire shape
  `{ "id": "calendar.freebusy.read", "start_ms": u64, "end_ms": u64 }` (Phase 3 fields);
  methods `id()`, `class()`, `validate()` (id must be known read action; `start_ms <
  end_ms`; `end_ms - start_ms <= MAX_CONNECTOR_ACTION_SPAN_MS`), `canonical_hash()`
  (`sha256:<hex>` over domain `peergent/connector-action/v1\0` + id + start/end),
  `request_fingerprint(relationship_id, grant_id, action)` (`sha256:<hex>` over
  `peergent/connector-request/v1\0` + relationship_id + grant_id + action hash).
  `ConnectorValidationError` closed codes (`invalid_action`, `invalid_window`,
  `window_too_large`, `invalid_account_handle`, `invalid_label`, `invalid_endpoint`,
  `invalid_secret`, `invalid_ttl`, `invalid_max_uses`, `invalid_window_limit`).
- `ConnectorActionGrant` fields: `grant_id` (`cgr_`+32 lower hex), `relationship_id`,
  `peer_agent_id`, `account_handle` (`acct_`+32 lower hex), `action_id` (closed),
  `max_window_ms`, `max_uses`, `uses_count`, `created_at_ms`, `expires_at_ms`,
  `revoked_at_ms: Option<u64>`, `revoke_reason: Option<ConnectorGrantRevokeReason>`
  (`human_revoked`, `superseded`, `account_revoked`), `grant_hash` (`sha256:<hex>` over
  domain `peergent/connector-grant/v1\0` + canonical JSON of immutable fields:
  relationship_id, peer_agent_id, account_handle, action_id, max_window_ms, max_uses,
  expires_at_ms). Methods `verify_integrity()`, `is_usable(now)`, `uses_remaining()`,
  `status(now)` (`active|expired|exhausted|revoked` precedence revoked > expired >
  exhausted > active), `validate_connector_grant_preview(...)`; `ConnectorGrantPreview`
  carries normalized fields/hash; `new_grant_id()`/`new_account_handle()`.
- `ConnectorGrantRevokeReason::as_str()`, `ConnectorGrantStatus::as_str()`.
- Pure policy: `ConnectorActionPolicyInput { source: ProposalSource, relationship_active:
  bool, capability_granted: bool, flagged_inbound: bool, grant: Option<&ConnectorActionGrant>,
  action: &ConnectorAction, now_ms: u64 }` → `ConnectorActionDecision { Allow { grant_id },
  Deny(ConnectorDenyKind) }`; `ConnectorDenyKind` closed codes: `source_not_allowed`,
  `relationship_inactive`, `capability_not_granted`, `flagged_inbound`, `grant_required`,
  `grant_revoked`, `grant_expired`, `grant_exhausted`, `action_not_allowed`,
  `invalid_window`, `window_exceeds_grant`, `window_exceeds_max`. Order exactly invariant
  7; only `ProposalSource::Broker` allowed; legacy raw provider path not governed by this
  function (wrapper keeps old checks).

## 6. Store schema v11, migration, and APIs

`SCHEMA_VERSION=11`, `POLICY_EPOCH=4`, description `quick_replies_and_connectors`.
`migrate_v10_to_v11` in one immediate tx creates:

```sql
CREATE TABLE connector_action_grants (
  grant_id TEXT PRIMARY KEY,
  relationship_id TEXT NOT NULL,
  peer_agent_id TEXT NOT NULL,
  account_handle TEXT NOT NULL,
  action_id TEXT NOT NULL,
  max_window_ms INTEGER NOT NULL,
  max_uses INTEGER NOT NULL,
  uses_count INTEGER NOT NULL DEFAULT 0,
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER,
  revoke_reason TEXT,
  grant_hash TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_connector_grants_one_active
  ON connector_action_grants(relationship_id, action_id) WHERE revoked_at_ms IS NULL;
CREATE INDEX idx_connector_grants_rel ON connector_action_grants(relationship_id, created_at_ms, grant_id);
CREATE INDEX idx_connector_grants_account ON connector_action_grants(account_handle, revoked_at_ms);
CREATE TABLE connector_action_uses (
  use_id TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL REFERENCES connector_action_grants(grant_id) ON DELETE CASCADE,
  relationship_id TEXT NOT NULL,
  peer_agent_id TEXT NOT NULL,
  account_handle TEXT NOT NULL,
  action_id TEXT NOT NULL,
  worker_action_id TEXT NOT NULL,
  action_hash TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('consumed','completed','failed')),
  created_at_ms INTEGER NOT NULL,
  resolved_at_ms INTEGER
);
CREATE INDEX idx_connector_uses_grant ON connector_action_uses(grant_id, created_at_ms);
CREATE INDEX idx_connector_uses_rel ON connector_action_uses(relationship_id, created_at_ms);
```

Fresh schema, every older-version migration arm (chained v1..v10 → v11), and
`open_read_only` exact v11+epoch4 updated; old binaries reject v11; future version fails
closed; reverse-shape fixtures drop v11 tables. Migration creates no grants/accounts;
audit chain/rows preserved. Store APIs (`connector_store.rs` child module):

- `create_connector_grant(&mut self, grant: &ConnectorActionGrant, now) -> Result<
  CreateConnectorGrantOutcome, StoreError>`: verifies grant integrity/bounds, relationship
  exists + Active + peer matches; prunes terminal grants older than 30 d; global active
  cap; in immediate tx revokes existing non-revoked grant for `(relationship_id,
  action_id)` with `superseded` (returns `superseded: Option<String>`), inserts new grant;
  `CreateConnectorGrantOutcome::{Created { grant, superseded }, LimitPerRelationship,
  LimitGlobal, RelationshipNotFound, RelationshipInactive, Invalid }`.
- `get_connector_grant(id)`, `list_connector_grants(rel_id) -> Vec<ConnectorActionGrant>`
  (newest first incl. terminal), `active_connector_grant(rel_id, action_id) ->
  Option<ConnectorActionGrant>` (non-revoked row; may be expired/exhausted for policy
  mapping), `active_connector_grant_count(now) -> usize` (active unrevoked/unexpired/
  uses-left grant rows on Active relationships; capability-independent cap accounting —
  daemon `connector_grants_active` counts capability-usable views).
- `revoke_connector_grant(id, now) -> Option<ConnectorActionGrant>` (idempotent; sets
  revoked_at/reason human_revoked only if currently non-revoked; returns row),
  `revoke_connector_grants_for_account(account_handle, now) -> Vec<String>` (active
  non-revoked grants set `account_revoked`; returns ids), `prune_connector_grants(now)`.
- `consume_connector_action_use(grant_id, relationship_id, account_handle, action_id,
  worker_action_id, action_hash, now) -> Result<ConsumeConnectorUseOutcome, StoreError>`:
  immediate tx; relationship must exist Active and peer match grant; capability
  `CalendarFreebusyRead` still granted; grant row matches id/rel/account/action, not
  revoked, `expires_at_ms > now`, `uses_count < max_uses`; increments uses_count and
  inserts `connector_action_uses` row outcome `consumed` with random `cus_` id; returns
  `Consumed(ConnectorActionUse)` or `Denied(ConnectorDenyKind)` (`relationship_inactive`,
  `capability_not_granted`, `grant_required`, `grant_revoked`, `grant_expired`,
  `grant_exhausted`, `action_not_allowed`).
- `finish_connector_action_use(use_id, outcome: ConnectorUseOutcome::{Completed, Failed},
  now) -> bool` sets resolved_at/outcome if currently consumed (idempotent false if
  already terminal/missing).
- `ConnectorActionUse` fields mirror table; `ConnectorUseOutcome` serde snake_case.

## 7. Sealed secret envelope, vault file, and catalog

**Crypto (`peergent-crypto::sealed`)** — generic reusable sealed JSON/bytes envelope using
existing private `kdf::derive_key` (Argon2id v0x13) with **exact pinned v1 params**
(m=65536 KiB, t=3, p=1, salt 16, nonce 24); header fields `format: "peergent-sealed"`,
`version: 1`, `kdf`, params, salt/nonce base64url, ciphertext; any other format/version/
kdf/params/salt/nonce length is rejected before base64 decode/KDF/allocation; AAD binds
format/version/kdf params + caller domain string; passphrase 12..=1024 UTF-8 bytes with no
control chars; envelope/ciphertext/plaintext bounds checked before KDF; `seal_secret`/
`open_secret` return/accept `Zeroizing<Vec<u8>>`; strict `deny_unknown_fields`; header/
format/size errors -> `CryptoError::InvalidSealed`, AEAD/domain failure ->
`DecryptionFailed`; zeroizes derived key/plaintext best-effort (cipher key copy caveat
documented); no secret in errors/Debug. Reusable for future secrets; existing keystore/
backup untouched.

**Vault files (`peergent-connector::vault`)** — directory `<data_dir>/connectors/` (0700,
regular dir, owned current uid, created with `DirBuilderExt::mode(0o700)`), `vault.v1`
(0600, regular, symlink_metadata-checked, <=64 KiB), `catalog.json` (0600, <=32 KiB, no
secrets, **carries `vault_sha256` of vault ciphertext**), `passphrase` (0600 regular file
by default; env override path absolute), `connectors.lock` (0600). Vault plaintext strict
JSON: `{version:1, accounts:[{account_handle, kind:"calendar_http", label, endpoint_url,
secret, scopes:["calendar.freebusy.read"], created_at_ms, revision:1}]}`; <=16 accounts;
handle `acct_`+32 hex; label 1..=64 chars single-line no control/format; endpoint
validated by egress policy (https public DNS host, port 443, path 1..=256 RFC3986-safe
printable ASCII starting `/`, no query/fragment/userinfo, endpoint <=768 chars); secret
1..=4096 **visible ASCII 0x21..=0x7E** (no whitespace/control/non-ASCII; rejected before
use so link-time validation matches header construction); `Drop` zeroizes secret strings;
custom redacted `Debug`. Passphrase file parser (shared CLI/worker): regular 0600 owner
current uid no symlink, 12..=1024 UTF-8 bytes after stripping at most one trailing `\n` or
`\r\n`, reject interior CR/LF/control; errors never echo content; CLI link/revoke rejects
passphrase equal to `PEERGENT_PASSPHRASE`.
Catalog plaintext `{version:1, vault_sha256, accounts:[{account_handle, kind, label,
endpoint_host, scopes, created_at_ms}]}` (no path/secret). Vault is the sole authority:
mutations lock `connectors.lock` via bounded `try_lock` deadline loop (e.g., 5 s), rewrite
vault atomically (`create_new` 0600 + write + sync_all + rename + dir sync) **first**,
then regenerate catalog from the new vault (same atomic write); crash between leaves
catalog stale, detected by hash comparison (`read_catalog` returns `catalog_stale` when
vault hash differs; `catalog_missing` when vault exists without catalog). `accounts`/
`grant`/doctor require fresh catalog; `connectors sync` (passphrase + TTY) rebuilds
catalog from unlocked vault. `revoke_account` reads vault (not catalog), removes account
if present, rewrites catalog; absent account returns `removed:false` so daemon grants can
still be revoked idempotently. Header/format/size errors -> `vault_corrupt`; AEAD failure
(wrong passphrase or tamper, indistinguishable) -> `vault_locked`; missing vault ->
`vault_missing`; missing/bad passphrase file -> `vault_key_unavailable`. APIs:
`link_account(vault_path, passphrase, input) -> AccountMetadata`,
`list_accounts(vault_path, passphrase) -> Vec<AccountMetadata>`,
`read_catalog(vault_path) -> Result<Catalog, CatalogError>` (closed `ok|missing|stale|
corrupt`), `sync_catalog(vault_path, passphrase) -> AccountMetadata`,
`revoke_account(vault_path, passphrase, account_handle) -> bool`,
`load_accounts_for_worker(...)` internal; `endpoint_host` derived via egress policy.

## 8. Worker, protocol, lifecycle, reference calendar adapter, egress

**Crate/binary:** new workspace crate `peergent-connector` (lib: vault, protocol, worker,
client, backend/egress, catalog, config; depends `peergent-core`, `peergent-crypto`,
`peergent-sandbox` policy, `peergent-llm` for `FreeBusySlot`, `serde`, `serde_json`,
`thiserror`, `zeroize`, `rand`, `sha2`, `hex`, `ureq`, `url`; Unix deps `rustix`
features `fs,process,net` for socket peercred/termios? no termios needed). Hidden CLI
subcommand `peergent connector-worker --vault PATH --passphrase-file PATH --socket PATH
--token-file PATH --run-dir PATH` (like `sandbox-relay`); reads passphrase **file** itself
(never content in argv/env/parent), no stdout; on startup error prints one closed code to
stderr and exits 1. Parent spawns canonical `current_exe` with `env_clear()`, stdin piped
and **held open as lifeline** (never written; EOF when parent exits/SIGKILL), stdout/
stderr piped bounded (only exact known closed codes parsed; unknown ->
`worker_unavailable`, raw text never surfaced), args paths only. Per-run dir under
`<data_dir>/connectors/` named `r-<pid>-<8hex>` 0700 (short for `sun_path`; if socket path
>100 bytes use private 0700 temp-dir `pgc-<8hex>/s` fallback; test long data_dir);
token 32 random bytes hex 64 chars written 0600 before spawn, worker reads/validates then
**unlinks token file**; worker binds Unix socket 0600 inside 0700 dir. Worker loads vault
+ passphrase at startup (fail fast closed code `vault_missing`/`vault_key_unavailable`/
`vault_locked`/`vault_corrupt`), caches decrypted vault keyed by SHA-256 of vault
ciphertext; every request stats/revalidates passphrase file (0600 owner regular) and if
missing/bad clears cache -> `vault_key_unavailable`; on ciphertext change re-reads
passphrase file and re-decrypts (no passphrase held between decrypts; cache cleared on
failure, never stale). Parent Drop kills child, waits, removes run dir; worker stdin
lifeline EOF (parent SIGKILL/crash) triggers cleanup of socket/token/run dir and exit;
worker idle timeout 15 min also exits; startup sweep removes own-uid dead-pid `r-*` dirs
(via rustix `test_kill_process`). Linux `SO_PEERCRED` same uid/euid via
`rustix::net::sockopt::socket_peercred` (feature `net`); macOS skips peercred (0700/0600
dir + token; documented residual); non-Unix fails closed like sandbox. Client spawn/
respawn serialized under Mutex; readiness polls connect until deadline while watching
child exit; canonicalize/exec failure -> closed `worker_unavailable`, no panic.

**Protocol (frozen v1):** length-prefixed 4-byte big-endian length + JSON UTF-8 (max
frame 64 KiB), strict `deny_unknown_fields`; one request + one response per connection;
client opens a connection per plan/execute/ping; worker accepts concurrently with bounded
threads (max 4 active; excess connections read request and receive `rate_limited` or are
closed bounded; shared Mutex state). Exact request schemas:
- `{"v":1,"op":"ping","token":"<64hex>"}` → `{v:1,ok:true,version:1,accounts:<usize>}`
  (decrypts/validates vault; no vault hash/paths/secrets).
- `{"v":1,"op":"plan","token":"<64hex>","account_handle":"acct_...","action":{"id":
  "calendar.freebusy.read","start_ms":u64,"end_ms":u64}}` → `{v:1,ok:true,version:1,
  action_id:"act_...",planned_hash:"sha256:...",expires_at_ms:u64}`.
- `{"v":1,"op":"execute","token":"<64hex>","account_handle":"acct_...","action_id":
  "act_...","planned_hash":"sha256:..."}` → `{v:1,ok:true,version:1,slots:[{start_ms,
  end_ms,busy}]}`.
Errors: `{v:1,ok:false,code:"<closed>",message:"<fixed safe text>"}`; strict response
validation. Token constant-time compare (`peergent_sandbox::policy::constant_time_eq`);
wrong token -> `worker_auth_failed` close. Closed `ConnectorErrorCode` enum:
`worker_auth_failed`, `worker_protocol_error`, `worker_unavailable`, `worker_timeout`,
`vault_locked`, `vault_corrupt`, `vault_missing`, `vault_key_unavailable`,
`account_not_found`, `action_not_allowed`, `invalid_action`, `invalid_window`,
`window_too_large`, `action_unavailable`, `action_not_found`, `action_expired`,
`action_hash_mismatch`, `replay_denied`, `rate_limited`, `egress_blocked`,
`ssrf_blocked`, `dns_failed`, `tls_failed`, `provider_unreachable`,
`provider_auth_failed`, `provider_rate_limited`, `provider_rejected`,
`provider_bad_response`, `response_too_large`, `timeout`, `worker_crashed`, `internal`.
`ConnectorError` has `code()`, fixed Display, redacted Debug; no token/secret Debug on
request/config structs.

**Plan/execute:** worker `plan` validates token, action parse/validate (read action only;
write/unknown -> `action_not_allowed`), reloads vault if ciphertext hash changed, account
exists + endpoint policy valid, pending map bound <=32 (prune expired; full ->
`rate_limited`), generates `act_`+32hex and `planned_hash = sha256:<hex>(domain
"peergent/connector-worker-action/v1\0" + length-prefixed/be-u64 fields: version,
account_handle, account.revision, canonical action hash)`, stores pending `{action_id,
planned_hash, account_handle, action, expires_at_ms: now+30_000}`, returns exact response.
`execute` validates token; atomically removes pending by `action_id` **before any I/O**
(missing -> `action_not_found`, expired -> `action_expired`, account/planned_hash
mismatch -> `action_hash_mismatch`, already-executed tombstone bounded 64 ids/5 min ->
`replay_denied`); revalidates vault/account/revision (missing/changed -> closed); executes
backend; on success records tombstone and returns normalized slots; on backend error
records tombstone and returns closed code (use already consumed by daemon). Pending TTL
30 s > client request timeout default 12 s; HTTP overall 7 s inside client budget.
Client request timeout `PEERGENT_CONNECTOR_TIMEOUT_SECS` 10..=60 default 12 (pure config
resolver).

**Client `WorkerCalendar`** implements `peergent_connector::ConnectorActionClient` trait
(`plan`, `execute`, `ping`) using config `{executable: PathBuf, vault_path: PathBuf,
passphrase_file: PathBuf, timeout: Duration}` (no passphrase/secret fields); lazy spawn
worker under Mutex<Option<WorkerChild>> serialized; passphrase file path only; spawn
failure/exit before socket -> parse stderr only if exact known closed code else
`worker_unavailable`; readiness connect poll deadline 5 s watching child exit; each
request timeout config; child exit resets so next call respawns once; Drop kills child/
removes run dir; redacted Debug; metadata-only status helpers do not spawn.

**Reference backend (`calendar_http`):** trait `CalendarBackend: Send+Sync {
fn query_freebusy(&self, account: &VaultAccount, action: &ConnectorAction) ->
Result<Vec<FreeBusySlot>, ConnectorError>; }`; production `HttpCalendarBackend`.
Endpoint policy `validate_endpoint_url(raw) -> Result<EndpointTarget, ConnectorError>`:
scheme https only; no username/password; port None or 443; host normalized by
`peergent_sandbox::policy::normalize_allowed_host` (rejects IP/localhost/single-label/
non-ASCII/wildcards/ports); path starts `/`, 1..=256 printable ASCII, no `?`/`#`/control;
canonical URL `https://host[:443]path`. Request: `POST` canonical endpoint, headers
`Authorization: Bearer <secret>` (secret zeroized temp), `Content-Type: application/json`,
`Accept: application/json`, `User-Agent: peergent-connector/1`; JSON body
`{"start_ms":u64,"end_ms":u64}`; agent built with `.https_only(true)`, `.redirects(0)`,
`.try_proxy_from_env(false)`, connect 2 s/read 4 s/overall 7 s timeouts, custom resolver
that returns pre-resolved `Vec<SocketAddr>` after bounded (2 s deadline thread)
`ToSocketAddrs` + all-public validation (`validate_resolved_addrs`; any non-public ->
`ssrf_blocked`; resolution failure/timeout -> `dns_failed`/`timeout`; resolver error code
captured via shared slot since io::Error loses type), closure verifies requested netloc
host:port equals target; ureq TLS verification native/system roots (no custom root env;
private-CA self-hosted bridges fail `tls_failed`, public CA required); status exactly 200
(3xx -> `egress_denied`; 401/403 -> `provider_auth_failed`; 429 ->
`provider_rate_limited`; other -> `provider_rejected`); `Content-Encoding` must be absent
or `identity`; `Content-Type` exact media type before `;` equals `application/json`
(case-insensitive) else `provider_bad_response`; body read capped 256 KiB
(`response_too_large`); strict JSON `{"slots":[{start_ms,end_ms,busy}]}`
(`deny_unknown_fields`, raw <=1024 slots -> `provider_bad_response`); normalize: clamp
start/end to request window, drop empty, sort by (start,end,busy), dedupe exact, cap 256;
transport/timeout -> `provider_unreachable`/`timeout`; error bodies never surfaced.
Unit tests may construct a `#[cfg(test)]`-only private `EndpointTarget` allowing
`http://127.0.0.1` to exercise local fake server/headers/parsing; production validation
never allows http/loopback and test constructor is absent from release builds.
`StubFreeBusyProvider` remains only default legacy provider when connector mode
off; never fallback when connector client configured.

## 9. Daemon/broker integration, grants API, and audit

- **Runtime independent of broker:** `DaemonOptions` adds `connector:
  Option<Arc<dyn ConnectorActionClient>>` with `with_connector(...)`; `DaemonInner` holds
  it and `Daemon::connector_mode()`/diagnostics derive from filesystem + store + config,
  not from `BrokerOptions`. CLI always constructs `WorkerCalendar` config (vault path,
  passphrase file path, executable, timeout) and passes `with_connector` regardless of
  broker model; worker is lazy-spawned only on query/check. `BrokerOptions` keeps raw
  `freebusy` legacy provider; connector path is chosen **per query** when connector
  runtime is configured AND (vault exists OR passphrase file exists OR env override set).
  If vault/passphrase configured but connector client is None (library embedder) → tool
  denied `connector_unavailable` (never raw stub). If connector client Some and vault
  configured → connector wins even if `.with_freebusy` also set; legacy raw provider is
  used only when connector mode is off. Long-lived daemon started before `connectors link`
  flips to connector path on next query (no snapshot stub); test mode transition.
- `ConsentAwareFreeBusy` query flow when connector mode active:
  1. parse action from query window; fetch relationship + run assessment + active grant;
     call `evaluate_connector_action` (integrity verified). Deny → audit
     `broker_tool_denied` (existing reason strings for flagged/relationship/capability
     for compatibility; closed code otherwise) + `connector_action_denied`, return
     `LlmError::ToolDenied(reason)`.
  2. Allow → `client.plan(account_handle, action)`. Plan error → audit
     `connector_action_failed` code + `broker_tool_denied`, return ToolDenied(code).
  3. Store `consume_connector_action_use(grant_id, rel, peer, account_handle, action_id,
     planned.worker_action_id, planned.planned_hash, now)` (re-verifies grant integrity/
     fields/relationship/capability/expiry/uses in immediate tx). Denied → audit
     `connector_action_denied` + `broker_tool_denied`, no execute, return ToolDenied(code).
     Consumed(use) → `client.execute(account_handle, planned)`.
  4. Execute error → `finish_connector_action_use(use, Failed, now)`; audit
     `connector_action_failed` + `broker_tool_denied` code; return ToolDenied(code).
  5. Execute ok → re-read fresh `now_ms()` relationship active + capability + grant
     integrity/revoked/expiry/uses/account match; invalid → finish use Failed, audit
     `connector_action_denied` + `broker_tool_denied`, discard slots, return ToolDenied.
     Else finish Completed; audit `connector_action_used {rel_id, peer_agent_id,
     action_id, grant_id, use_id, account_handle, worker_action_id, planned_hash,
     start_ms, end_ms, slots}` and existing `broker_tool_used {rel_id, peer_agent_id,
     tool:"calendar_freebusy", start_ms, end_ms, slots}`; truncate slots 256; return.
  - Time source `now_ms()`; worker pending expiry own clock. Wall-clock rollback extends
    TTL (documented residual); pause/resume re-enables unexpired grants (active check);
    post-execute re-check includes expiry.
- Daemon APIs (human-only mutations; MCP gets only read-only `AgentHandle::
  connector_status() -> {mode, grants_active}`, no account/grant/worker/mutation methods):
  - `preview_connector_grant(peer, account_handle, action_id, max_window_ms, max_uses,
    expires_at_ms, now) -> ConnectorGrantPreview`: active relationship + capability +
    connector mode vault_worker (vault present) + fresh catalog + account exists with
    kind calendar_http and scope action; generates `grant_id` and `created_at_ms = now`;
    returns preview fields/hash plus `replaces: Option<ConnectorGrantSummary>` (current
    active grant that would be superseded), `broker_mode`, and warnings (`broker_off`,
    `passphrase_missing`, `worker_unchecked`); no persistence. Closed errors
    `connector_vault_missing`, `catalog_stale`/`catalog_missing`, `account_not_found`,
    `capability_not_granted`, validation codes.
  - `create_connector_grant(peer, grant_id, account_handle, action_id, max_window_ms,
    max_uses, created_at_ms, expires_at_ms, expected_grant_hash,
    expected_active_grant_id: Option<&str>, now) -> ConnectorActionGrant`: verifies
    preview invariants/hash, remaining TTL >=60 s (absolute expires unchanged), fresh
    catalog/account/capability/mode, current active grant id equals expected (else
    `ConnectorGrantStale` 409), store create superseding atomically, audit
    `connector_grant_created` + `connector_grant_superseded`.
  - `list_connector_grants(peer)` current relationship newest first;
    `list_all_connector_grants() -> Vec<ConnectorGrantView>` all rows incl. terminal/old
    relationships with `{grant fields, peer_display_name, relationship_state,
    remaining_uses, integrity_ok, status, usable}` sorted peer_agent_id/created/grant_id;
    `usable` = integrity ok && Active relationship && relationship grants
    `calendar.freebusy.read` && status active (amended 2026-12-30 after internal
    binary red-team IBR-02); `connector_grants_active`/`grants_active` count only usable
    grants; the internal grant cap continues to count active unrevoked/unexpired/
    non-exhausted rows on Active relationships;
    `revoke_connector_grant(grant_id, now)` idempotent (not found error; audit
    `connector_grant_revoked {grant_id, rel_id, action_id, newly_revoked, reason?}`);
    `revoke_connector_grants_for_account(account_handle, now) -> usize` count + audit per
    revoked grant (`reason: "account_revoked"`); public `audit_connector_account_linked(
    account_handle, kind, scopes, endpoint_host, now)` and
    `audit_connector_account_revoked(account_handle, grants_revoked, now)` for CLI
    (closed fields only; audit failure on revoke best-effort logged to stderr? never
    secret; link audit failure returned as error but vault remains linked and retry/sync
    reconciles). `connector_mode() -> "off"|"vault_worker"` dynamic from configured
    vault/passphrase-file presence; `connector_grants_active(now) -> usize`;
    `connector_diagnostics() -> ConnectorDiagnostics` typed closed:
    `{mode, connector_configured, vault_present, vault_permissions_ok,
    passphrase_present, passphrase_permissions_ok, catalog_state: "ok"|"missing"|"stale"|
    "corrupt", catalog_accounts, grants_active}` (no paths/raw errors/secrets).
- Audit vocabulary (closed, content-free; no secrets/labels/endpoint path/slot values):
  `connector_account_linked {account_handle, kind, scopes, endpoint_host}`,
  `connector_account_revoked {account_handle, grants_revoked}`,
  `connector_grant_created {grant_id, rel_id, peer_agent_id, account_handle, action_id,
  max_window_ms, max_uses, expires_at_ms, grant_hash}`,
  `connector_grant_superseded {grant_id, rel_id, action_id, replaced_by}`,
  `connector_grant_revoked {grant_id, rel_id, action_id, newly_revoked, reason?}`,
  `connector_action_used {rel_id, peer_agent_id, action_id, grant_id, use_id,
  account_handle, worker_action_id, planned_hash, start_ms, end_ms, slots}`,
  `connector_action_denied {rel_id, peer_agent_id, action_id, grant_id?, reason,
  inbound_flags?}`, `connector_action_failed {rel_id, peer_agent_id, action_id, grant_id,
  use_id?, error_code}`, plus existing `broker_tool_used`/`broker_tool_denied` and
  `broker_failed` closed `error_code` unchanged. Web AuditSummary labels updated.
- Error mapping table (closed): core validation codes (`invalid_action`, `invalid_window`,
  `window_too_large`, `invalid_account_handle`, `invalid_label`, `invalid_endpoint`,
  `invalid_secret`, `invalid_ttl`, `invalid_max_uses`, `invalid_window_limit`) map to
  `DaemonError::ConnectorValidation` (CLI exit 1 text `<code>: <safe message>`, web 422
  only if exposed); `ConnectorGrantNotFound` 404 `connector_grant_not_found`;
  `ConnectorGrantStale` 409 `connector_grant_stale`; `ConnectorVaultMissing`/
  `ConnectorUnavailable` 409/503 closed `connector_unavailable`; policy deny codes
  (`source_not_allowed`, `relationship_inactive`, `capability_not_granted`,
  `flagged_inbound`, `grant_required`, `grant_integrity_failed`, `grant_revoked`,
  `grant_expired`, `grant_exhausted`, `action_not_allowed`, `invalid_window`,
  `window_exceeds_grant`, `window_exceeds_max`) map to `LlmError::ToolDenied(code)` /
  `broker_tool_denied.reason` closed code and `connector_action_denied.reason`;
  worker codes map 1:1 to `connector_action_failed.error_code` and `ToolDenied(code)`;
  post-execute re-check denial uses the matching policy code. No raw provider/worker
  text in any error/audit.

## 10. CLI, env, status/doctor, web, MCP

- Env/config (pure value-taking resolver; add vars to CLI test env clearing and adapter
  wrapper scrub lists): `PEERGENT_CONNECTOR_PASSPHRASE_FILE` optional absolute path
  (relative/empty/non-UTF8 config error; default `<data_dir>/connectors/passphrase`);
  passphrase content is never read by daemon/MCP/web/status/doctor, only by worker and
  CLI link/revoke/sync (CLI rejects equal to `PEERGENT_PASSPHRASE`; errors never echo
  content). `PEERGENT_CONNECTOR_TIMEOUT_SECS` optional 10..=60 default 12 (worker client
  request timeout; worker HTTP overall 7 s). Connector mode/config resolver:
  `connector_configured = vault file exists OR passphrase file exists OR env override
  set`; mode `"vault_worker"` when configured else `"off"` (legacy stub only when off).
  CLI always constructs `WorkerCalendar` config with paths/executable/timeout and passes
  `DaemonOptions::with_connector` even if not configured yet, so long-lived daemons flip
  on when vault/passphrase appear later; missing/bad passphrase/vault fails closed
  (`vault_key_unavailable`/`vault_locked`/`vault_missing`), never stub. `status`/
  `doctor`/`mcp` never spawn worker and only stat metadata; `connectors check` explicitly
  spawns worker/ping to verify unlock. `build_daemon_options(dir, no_iroh)` takes
  data_dir; all call sites updated (`open_daemon`, restore, etc.).
- CLI commands:
  - `connectors accounts [--json]` read-only no TTY, reads catalog metadata (no
    passphrase, no daemon open): requires fresh catalog (stale/missing/corrupt -> closed
    error with sync hint); text cards/JSON array `{account_handle, kind, label,
    endpoint_host, scopes, created_at_ms}`; empty `[]`.
  - `connectors sync` human TTY, passphrase file required: unlocks vault, rewrites
    catalog; prints metadata JSON array (no secret).
  - `connectors link --kind calendar-http --endpoint URL --label LABEL --secret-file PATH`
    validate kind/label/endpoint/passphrase-file (must exist/valid; distinct from
    PEERGENT_PASSPHRASE) + secret-file (0600 regular owner no symlink, visible ASCII
    1..=4096, one trailing newline trimmed) before TTY; `require_tty("connectors link
    (human-only credential vault)")`; if vault exists pre-verify passphrase before
    reading secret; read secret into Zeroizing; confirm card (kind, label, full endpoint
    URL, scopes, warning: secret encrypted in vault, injected only by worker, never shown
    to agents/model; linking alone grants no access — run `connectors grant` next);
    confirm_human_line("Link this connector account"); lock + write vault first then
    catalog (0700/0600 atomic; stale catalog recoverable via sync); open daemon/audit
    `connector_account_linked` (public daemon method; if audit fails return error noting
    vault is linked and sync/retry); print JSON `{account_handle, kind, label,
    endpoint_host, scopes, created_at_ms}` (no secret/path).
  - `connectors revoke-account <account_handle>` validate handle→TTY→confirm card
    (handle/kind/label/host; warns grants revoked; idempotent)→remove from vault+catalog
    first (if vault exists passphrase file required; absent vault/account -> removed
    false) independent of daemon health→open daemon, revoke all grants for handle, audit
    `connector_account_revoked {account_handle, grants_revoked}`; if daemon open fails
    after secret removal return error instructing rerun (secret already gone; retry
    revokes grants idempotently); print `{revoked, already_revoked, account_handle,
    grants_revoked}` count.
  - `connectors grant --peer <peer> --account <acct> --action calendar.freebusy.read
    --max-window-hours 1..=744 (default 24) --expires-in-hours 1..=168 (default 24)
    --max-uses 1..=100 (default 5) [--dry-run]` validate args/ranges/handle/action before
    TTY; dry-run no TTY uses read-only preview (no mutation/migration? daemon open
    read-only not available; dry-run opens daemon without migration? store open migrates
    by design; document dry-run opens daemon but creates nothing); real require_tty→open
    daemon→preview absolute expires = now + hours*3_600_000, grant_id/created_at/hash,
    replaces active grant summary, account label/host from fresh catalog, warnings
    (broker off/passphrase missing/worker unchecked)→print card (peer display/id,
    relationship id, account handle/label/host, action id/class, max window/uses, expiry
    UTC/unix, grant hash, replaces, behavior: allows broker calendar free/busy reads for
    this relationship only; each call consumes one use never refunded; flagged/inactive/
    no capability denied; auto-draft may use it on unflagged turns; linking/granting
    replaces existing active grant for this action)→confirm_human_line("Create this
    connector action grant")→fresh now validate remaining>=60s and same absolute expiry/
    hash, expected_active_grant_id from preview→daemon create→print created grant view
    JSON (snake_case incl status/remaining_uses/integrity_ok).
  - `connectors grants [--peer <peer>] [--json]` read-only no TTY opens daemon; uses
    global all-grants view (includes terminal/old relationship rows with relationship
    state/peer display), filtered by peer when given; text cards or JSON array sorted
    peer_agent_id/created_at_ms/grant_id; empty `[]`.
  - `connectors revoke-grant <grant_id>` validate id→TTY→open daemon→load raw grant (not
    found error)→card (escaped fields, warn idempotent)→confirm→daemon revoke→print
    `{revoked:true, already_revoked, grant_id}`.
  - `connectors check [--json]` read-only no TTY: metadata diagnostics + spawn worker
    ping (requires passphrase file; does not require broker model); returns `{ok,
    worker_ready, vault_unlocked, accounts, error_code?}` closed; no secrets/paths.
  - `connector-worker` hidden subcommand (`--vault --passphrase-file --socket
    --token-file --run-dir`) calls connector crate worker run; startup closed error on
    stderr; stdin lifeline; runs until killed/idle/parent EOF.
- Status/doctor: CLI status JSON + MCP status + web StatusView add `connector_mode`,
  `connector_grants_active` (CLI snake_case; MCP snake_case; web camelCase
  `connectorMode`, `connectorGrantsActive`). Typed `ConnectorDiagnostics` (closed):
  `{mode, connector_configured, vault_present, vault_permissions_ok, passphrase_present,
  passphrase_permissions_ok, catalog_state, catalog_accounts, grants_active}` (no paths/
  raw errors/secrets/accounts). CLI doctor adds snake_case `connectors`; web DoctorView
  adds camelCase `connectors`; doctor warnings for vault-without-passphrase, passphrase-
  without-vault, bad vault/passphrase permissions, catalog stale/corrupt/missing,
  connector_configured false with vault present, grants active with mode off; SystemPage
  shows mode/grants/diagnostics; AuditSummary labels new events; types/fixtures/tests/
  a11y updated; no new web routes.
- MCP: exactly six tools unchanged; `AgentHandle` adds read-only `connector_status() ->
  {mode, grants_active}` (no account/grant/worker/mutation methods); `peergent_status`
  adds `connector_mode`, `connector_grants_active`; `peergent mcp` never spawns worker/
  reads passphrase content; tests update (forbid mutation methods, six tools unchanged).
- Docs/adapters/hooks: README, PROTOCOL §19 + update §6 broker/consent, §17.6/§18 status,
  THREAT_MODEL Phase 3 section, SECURITY, ROADMAP status/exit, ADAPTERS (hook never
  touches vault/worker; fix stale schema v9/epoch2 refs), integrations READMEs (fix
  schema v10+epoch3 pins), CHANGELOG, redteam addendum, progress ledger; adapters/hook/
  wrapper tests assert no vault/worker access and scrub `PEERGENT_CONNECTOR_PASSPHRASE_FILE`
  canary; `scripts/adapter-smoke.sh` assertion; web fixtures status fields.

## 11. Verification gates and touchpoints

- Core: `peergent-core/tests/connector_action_contract.rs` (strict action/grant serde,
  hash/fingerprint stability, validation bounds, policy order incl source/relationship/
  capability/flagged/grant states/window, status precedence, no write action allow).
- Crypto: `peergent-crypto/tests/sealed_contract.rs` (roundtrip, wrong passphrase/domain/
  tamper/version/params, bounds, zeroized/redacted, no secret in errors).
- Connector crate tests: vault (create/link/list/revoke, 0700/0600, symlink/tamper/wrong
  passphrase, catalog no secrets, concurrent lock, account cap/validation); protocol
  (frame bounds, unknown fields, auth token mismatch, timeout, malformed); worker server
  with fake backend (plan/execute one-use/replay/expired/hash mismatch/account missing/
  write rejected/rate pending cap, socket perms/peer uid on Linux); HTTP backend with
  local test endpoint (bearer header injected, no secret in errors, response parsing/
  normalization/caps, status mappings, redirect blocked, oversized/content-type/bad JSON,
  SSRF validation unit vectors: localhost/IP/private/link-local/metadata/non-https/port/
  userinfo/query/fragment/IDN; resolver public-only); client spawn tests via CLI worker
  (passphrase stdin, wrong passphrase closed code, token auth, vault reload, kill-on-drop,
  no secret in stderr/argv/env).
- Store: `m4_phase3_store.rs` fresh v11/epoch4/read-only; v10→v11 migration preserves
  rows/audit and creates empty tables; future v12/invalid epoch reject; reverse-shape v10
  fixtures drop v11; create/supersede/caps/prune; revoke/idempotent/account revoke; atomic
  consume max uses/concurrent exactly one last use/no-refund; finish outcomes; active
  count; update m4_phase2_store/read_only_v8/adapters hook schema expectations.
- Daemon: `peergent/tests/connector_flow.rs` with mock `ConnectorActionClient`: grant
  create/preview/supersede/list/revoke; broker ask/auto calendar freebusy via connector
  requires grant; denied without grant/expired/revoked/exhausted/window/flagged/inactive/
  capability/worker error; consume uses; post-execute revocation discards; audit events
  content-free (canary secret absent from audit/prompt/messages/store); legacy raw
  provider path unchanged; concurrent grant use cap; worker failure fails closed; grant
  API no MCP/AgentHandle methods.
- CLI: `cli.rs`/new connector tests env clearing, arg validation before TTY, non-TTY
  matrix for link/revoke-account/grant/revoke-grant, accounts/grants read-only JSON,
  status/doctor fields, hidden worker spawn/protocol/auth/vault error closed codes.
- Web/MCP: read_api/status/doctor fields + SystemPage/audit labels/fixtures/tests/a11y;
  MCP still six tools + status fields; forbidden connector tools absent.
- Added review-driven tests: prune-with-uses >30 d; 9th create after cycles and rotation
  at global cap; vault/catalog crash-window (vault-only write -> catalog_stale -> sync;
  catalog-only/orphan -> accounts closed); interrupted revoke-account retry idempotent;
  slow provider (>client timeout) + concurrent two-relationship calls with bounded
  threads/no cascading burns; hung DNS bounded; parent SIGKILL orphan cleanup/lifeline;
  long data_dir socket path fallback; passphrase file newline/CRLF/Unicode/1024-byte
  boundary/control/perms; sealed huge-KDF/oversize fast reject; CLI clock advance between
  grant preview/confirm stale; daemon opened before vault link flips to connector/no stub;
  post-execute revocation/expiry discard; canary sweeps across Debug/Display/errors/
  stderr/argv/env/audit/status/doctor/CLI JSON/prompts/SQLite; adapter template scrub of
  connector env canary; ACP sandbox cannot read vault/run dir/token; hook ignores vault;
  `#[cfg]` non-Unix/Windows check; protocol frame/vault/sealed parser truncation/
  malformed/property vectors.
- Docs: stage new docs before `scripts/check_links.py`; update all listed docs; redteam
  addendum; progress ledger.
- Gates (same order as Phase 2): fmt, clippy local + 1.101, debug workspace, release
  workspace, frontend frozen install/typecheck/test/build, fallback/real assets, e2e,
  adapter smoke, check_links, diff/secret/whitespace, dependency tree no test-support,
  push PR #1 branch and CI green, adversarial code review + delta review, commit no tag.

## 12. Residual risks (explicit, honest)

- **Process separation, not a same-UID boundary:** a same-user process can read the
  daemon data dir, 0600 passphrase file, 0600 socket token, and ptrace/debug same-UID
  processes; any same-UID holder of the worker token can call plan/execute directly for
  an `acct_` handle and bypass the SQLite grant ledger/TTL/uses (worker does not know
  relationships; daemon is trusted PDP). Vault/worker protect model/prompt leakage,
  broker/daemon memory bugs, ACP sandbox (no socket/vault/env), offline data-dir/backup
  theft, and accidental clients — not a compromised user session. Candidate C (service
  account/hardware key) remains post-M4. macOS lacks SO_PEERCRED check in this phase
  (0700/0600+token only). Passphrase file path env is metadata (not secret) but scrubbed
  from adapters/hooks; passphrase content is never env/argv.
- **Key/passphrase edges:** `PEERGENT_CONNECTOR_PASSPHRASE_FILE` content must be human-
  managed 0600; loss requires re-linking accounts; passphrase equal to identity passphrase
  is rejected by CLI only (worker cannot compare); cipher key copy zeroization is
  best-effort (chacha20poly1305 0.10 lacks zeroize feature); Argon2id unlock cost; no
  OS keychain/TPM/systemd-creds; same-UID vault rollback undetectable; removing vault/
  passphrase file returns mode off (legacy stub) only when both absent/override unset —
  docs warn to delete/disable connector config explicitly.
- **Reference adapter only:** `calendar_http` is a fixed-endpoint HTTPS JSON free/busy
  adapter for self-hosted bridges/tests; real Google OAuth/CalDAV, refresh tokens,
  provider scopes/revocation, write handlers and human-each write approvals are M5.
- **Standing read exposure:** an unflagged (including multilingual-evading) injected turn
  can still cause numeric free/busy intervals to enter the broker prompt/provider once a
  human grants/links an account; no classifier/DLP added; default off/restricted and
  explicit grant/window/uses/TTL bound it. Provider metadata minimized to numeric slots.
- **Vault/passphrase:** Argon2id cost per unlock; `PEERGENT_CONNECTOR_PASSPHRASE` env
  visible to same-UID; no OS keychain/TPM yet; zeroization best-effort; vault rollback by
  same-UID not detectable; account labels/endpoint host in catalog are metadata not
  secrets; no backup/restore/multi-device sync.
- **Worker failure/availability:** worker crash/restart fails pending actions closed; use
  may be consumed before an in-flight failure (never refunded); worker is unprivileged
  and unsandboxed (no seccomp/bwrap yet); provider outage/rate limits deny tool call.
- **Schema/audit:** v11 downgrade guard flips read-only hooks (old binaries reject v11;
  hooks compiled for v11 only); audit chain remains unkeyed SHA-256; no worker persistent
  log in Phase 3 (daemon audit authoritative for model-facing actions/CLI mutations);
  in-flight provider call cannot be unsent on revocation (discard result + fail closed).
- **Legacy stub:** when connector mode is off (no vault/passphrase), existing deterministic
  `StubFreeBusyProvider` remains default for backwards compatibility; docs/status clearly
  mark mode off; it is synthetic demo data, never a real calendar. Connector mode never
  falls back to stub.

## 13. Adversarial design review resolutions (binding)

Adversarial design reviews of rev 1: security 1 Critical / 13 Important / 11 Minor;
integration/UX 2 Critical / 12 Important / 6 Minor. All Critical/Important resolved
above and summarized here (rev 2):

1. **Passphrase no longer in daemon (Sec C1/Imp 3/9/21, Int Imp 3/6/13):** dedicated
   0600 passphrase file (`PEERGENT_CONNECTOR_PASSPHRASE_FILE`, default under connectors
   dir), content read only by worker and human CLI link/revoke/sync; daemon/MCP/web only
   pass path metadata; worker reads/revalidates file on each decrypt/reload, caches only
   decrypted vault keyed by ciphertext hash, never stale; passphrase never argv/env/
   stdin prompt; CLI link uses `--secret-file` 0600 (no termios/signal/echo or stdin
   conflict), distinct from identity passphrase; exact bytes/no control/one newline.
2. **Vault sole authority + catalog digest (Int C2, Sec Imp 4/5):** vault written first
   under bounded try_lock; catalog carries `vault_sha256`; stale/missing/corrupt detected
   closed; `connectors sync` rebuilds; `grant` requires fresh catalog/account; revoke
   reads vault, removes secret independent of daemon health, revokes grants
   idempotently even if account absent, returns counts; interrupted retry safe; link/
   revoke audit via public daemon methods.
3. **Runtime independent of broker + no snapshot stub (Int C1, Sec Imp 11):**
   `DaemonOptions`/`DaemonInner` hold connector client; mode/diagnostics from filesystem+
   store; CLI always configures WorkerCalendar; broker wrapper checks vault/passphrase
   presence per query and flips mode; configured-but-no-client -> `connector_unavailable`
   denial, never raw stub; `with_connector` wins over `with_freebusy` when active.
4. **Schema/prune/caps (Sec Imp 2/3/15/16, Int Imp 11):** FK `ON DELETE CASCADE`; prune
   deletes uses with terminal grants >30 d; caps count active unrevoked/unexpired/
   non-exhausted grant rows on Active relationships (capability-independent; see IBR-02
   amendment), global cap checked after superseding own active row; migration
   explicitly updates policy_meta epoch 4/description; CHECK constraints; grant
   integrity/action/account/relationship verified in policy and consume; exact
   length-prefixed/be-u64 hashes with golden vectors; grant hash includes grant_id/
   created_at_ms; `request_fingerprint` removed; planned hash renamed `planned_hash`.
5. **Worker lifecycle/timeouts/concurrency/paths (Sec Imp 6/7/8/18/22, Int Imp 4/5/14):**
   stdin lifeline EOF exits/cleans on parent death; token file unlinked after read;
   idle timeout; startup stale run-dir sweep; short run dir/socket names + private temp
   fallback when >100 bytes; bounded 4 concurrent connection threads + shared pending
   map; client timeout 12 s (10..=60) > worker HTTP overall 7 s; bounded 2 s resolver
   deadline; pending TTL 30 s; tombstones for replay; worker loads vault at startup fail
   fast then reloads on ciphertext hash change; ping fixed schema/accounts count;
   worker errors exact closed code mapping table; closed startup stderr only.
6. **Grant UX/API race/preconditions (Int Imp 7/8/9/10/12/17, Sec Imp 12):** preview/
   create require vault_worker mode, fresh catalog account+kind+scope, active
   relationship+capability, broker-off warning; preview generates grant_id/created_at/
   absolute expiry/hash and returns `replaces` active summary; create takes
   `expected_active_grant_id` + absolute expiry/hash and rejects stale 409 (no recompute
   expiry on confirm); global all-grants view includes terminal/old relationship state;
   JSON DTO shapes/sort/status/remaining_uses pinned; `AgentHandle::connector_status()`
   read-only allowed while six MCP tools/mutations remain forbidden; MCP/web/status never
   spawn worker or read passphrase; diagnostics typed closed with warnings and
   `connectors check` explicit worker unlock ping.
7. **Secret redaction/egress/hashes (Sec Imp 13/14/17/23, Int Imp 14, Minor 15/16):**
   sealed params pinned/validated before KDF/allocation; envelope sizes bounded; request/
   config/token structs redacted Debug/no Debug; fixed Display/stderr closed codes;
   HTTP exact 200/media-type/content-encoding/https_only/no redirects/no env proxy;
   private `#[cfg(test)]` endpoint only; resolver error codes captured; public-CA
   requirement documented; action/grant hashes byte-exact golden vectors; status/doctor
   no paths/raw errors; canary tests across all surfaces.
8. **Docs/tests/gates (Int Imp 13/19/20, Sec Imp 25):** integrations READMEs schema
   updates, adapter/hook/wrapper scrub of connector passphrase-file path canary, smoke
   assertions, PTY no longer needed (secret file), pure env resolver, long-lived mode
   transition, SIGKILL/orphan, slow/concurrent worker, crash-window/retry tests, Windows/
   non-Unix cfg check, fuzz-style malformed/truncation vectors. Minor items accepted as
   specified or explicitly documented residuals (wall-clock rollback, same-UID grant
   bypass, private CA, zeroization limits, no worker log).
