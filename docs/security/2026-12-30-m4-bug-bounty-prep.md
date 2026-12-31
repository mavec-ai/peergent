# M4 Bug-Bounty Preparation (DRAFT — not live)

**Status:** preparation only. **No bug bounty program is live, no payments are offered,
and no external security audit has been engaged or completed.** This draft is a working
checklist/scope proposal for maintainers and legal review; it is not legal advice and
must be approved (maintainers + legal/budget owner) before publication or any payout
commitment. M4 exit gate remains open until the external audit and live program are
actually in place.

Related: [`SECURITY.md`](../../SECURITY.md) (private reporting channel already exists),
[`docs/security/2026-12-30-m4-audit-readiness.md`](2026-12-30-m4-audit-readiness.md)
(control map, residuals, audit scope), [`docs/THREAT_MODEL.md`](../THREAT_MODEL.md),
[`docs/PROTOCOL.md`](../PROTOCOL.md).

---

## 1. Program shape (proposal to decide before launch)

| Option | Pros | Cons |
|---|---|---|
| Private GitHub Security Advisories + coordinated disclosure, no cash initially | Zero platform/budget setup, private by default, fits alpha stage | Lower external incentive; not a "bounty" until payment exists |
| Self-managed bounty (intake + severity + discretionary rewards) | Control over scope/legal process; can start with small rewards | Requires triage owner, payout/legal/tax process, anti-abuse, public policy maintenance |
| Managed platform (e.g., bug-bounty marketplace) | Triage/payment/mediation and researcher reach | Fees/scope configuration; public launch commitment; not yet selected/budgeted |

**Decision required before launch:** choose one shape, budget, payout currency/method,
triage owner/backup, legal review of safe-harbor/terms, and public announcement date.
Until then keep private reporting via GitHub Security Advisories in `SECURITY.md`.

## 2. Scope

**In scope (current supported build/code):**
- Protocol v3 transports: hybrid PQNoise TCP, iroh QUIC/TLS hybrid group enforcement,
  pairing/invites/SAS, identity/device enrollment/rotation/backup/restore.
- Send authorization: `LocalInteractive`/`HumanApproval` invariants, precheck,
  reviewer tightening-only path, MCP six-tool boundary/`AgentHandle`, CLI/web auth,
  CSRF/CSP/Host/Origin, loopback-only assumptions, session/bootstrap token handling.
- Deterministic policy/store: Rule of Two/taint latch/turn correlation, schema v12
  migration/read-only shape guards, approval claims/links/idempotency, queue/drain
  fences, Postbox outbox/reconciliation, audit hash chain/redaction.
- Connector security: sealed vault (Argon2id/XChaCha20-Poly1305), passphrase/worker
  privilege separation, worker Unix-socket protocol, typed `calendar.freebusy.read`
  grants/one-use plan/execute, `calendar_http` SSRF/DNS/redirect/body/JSON bounds.
- ACP strict Linux sandbox/egress proxy/relay/containment (macOS ACP is fail-closed and
  not a target); adapters/hooks read-only/counts-only guarantees and env scrubbing.
- Bug classes: prompt-injection policy bypass (unauthorized auto-send/queue/tool use),
  secret/content leakage in audit/status/doctor/MCP/web/errors, approval/claim replay
  or hash bypass, connector SSRF/secret exfiltration, sandbox/egress escape (Linux),
  schema/migration downgrade/fail-open, supply-chain/pinned dependency bypass.

**Out of scope / known accepted residuals (see THREAT_MODEL, audit binder)** — reports
that only restate these are not eligible unless they demonstrate a new bypass:
- Same-UID local attacker, compromised host/OS/root, keyloggers, session theft, or
  weak/compromised vault passphrase; 0600/0700 and process separation are not a
  same-UID boundary.
- Third-party model/provider behavior or model jailbreaks that do not break Peergent's
  deterministic authority (free text still held; reviewer cannot authorize).
- Social engineering/approval fatigue/PTY automation of the human gesture.
- Template selection steering on already-eligible unflagged templates; coarseness of
  relationship/turn taint (no per-value IFC/CaMeL).
- Check-then-network linearization at delivery (documented residual).
- Default iroh n0 relay/discovery, classical Postbox record sealing, reference relay
  being local/plain TCP, fuzz/bun lockfiles outside `cargo deny` scope.
- Phase 1b macOS ACP microVM (parked; macOS ACP fails closed), Windows/other unsupported
  platforms, M5 features not shipped (real OAuth connectors, Spaces, attachments).
- Automated scanner output without a concrete, reproducible impact/exploit path; DoS
  via documented bounded quotas/caps without a bypass; volumetric/network DoS.
- ML classifier absent (explicitly deferred decision; not a vulnerability).

## 3. Severity and reward guidance (draft, pending budget/legal)

| Severity | Example impact in Peergent | Draft target (subject to maintainers/budget) |
|---|---|---|
| **Critical** | Unauthenticated/remote code execution or sandbox escape on supported Linux ACP; vault/worker secret exfiltration; forged approval/message signature/channel auth; remote unauthorized send beyond policy without human gesture | Fix before M4 tag/M5; reward tier TBD (highest) |
| **High** | Policy bypass causing unauthorized auto-send/queue/tool use or taint/Rule-of-Two bypass; approval hash/claim replay; SSRF/egress allowlist bypass to private/metadata endpoints; audit/status/MCP content or secret leak | Fix before M4 tag/M5; reward tier TBD |
| **Medium** | Scoped metadata leak (IDs/endpoints/paths not meant for surface), bounded availability issue, local TTY/web session weakness requiring non-default configuration, downgrade/read-only guard bypass without data loss | Fix/documented target; reward tier TBD |
| **Low / Info** | Hardening/defense-in-depth suggestion, best-practice/docs issue, low-impact edge case with no realistic exploit path | Credit/thanks; reward at maintainer discretion |

No payment is guaranteed until a live program with published terms exists. Duplicates
and already-known issues are handled by first-report/triage order; maintainers may
combine related reports. Out-of-scope/known-residual reports may still receive credit at
maintainer discretion.

## 4. Safe harbor (draft, requires legal approval)

Maintainers intend to authorize good-faith security research under a safe-harbor
policy that: limits testing to your own accounts/data and local/loopback test setups;
prohibits privacy violations, data destruction, malware, social engineering/physical
attacks, and attacks on third-party providers/infrastructure; requires prompt private
reporting and reasonable time to fix before disclosure; and treats good-faith research
within scope as authorized under applicable law to the extent maintainers can do so.
**This draft is not a legal safe-harbor commitment until reviewed/approved and
published with program terms.**

## 5. Reporting, triage, and disclosure (draft)

- **Channel:** GitHub private vulnerability reporting on
  `github.com/mavec-ai/peergent` (Security → Report a vulnerability), as in
  `SECURITY.md`. Do **not** open a public issue. Encrypted email/PGP key is not
  currently published; add one if chosen before launch.
- **Report contents:** affected version/commit/branch, build/platform, clear impact,
  minimal reproduction (synthetic data/`.test` domains only, no real secrets), logs/PoC,
  suggested fix/mitigation, and whether the issue is already documented as out of scope.
- **Draft response targets (subject to owner availability):** acknowledge within 3
  business days; initial triage/severity within 10 business days; Critical/High fix
  target before any M4 tag/M5 release; coordinated disclosure by agreement (typically
  after fix/at least 90 days unless earlier agreed); credit/hall-of-fame opt-in.
- **Triage checklist:** reproduce on latest `m4-security-hardening`/release; check
  duplicate/known residual; classify severity/impact; assign owner; add regression test
  before fix (TDD); update audit/evidence/security notes; verify fix + CI; coordinate
  disclosure; record metrics.

## 6. Launch checklist (none checked = gate still open)

- [ ] Choose program shape/budget/payout/legal terms (maintainer + legal/budget owner).
- [ ] Approve and publish safe-harbor, scope, severity/reward terms, privacy/disclosure
      policy, and contact/PGP (if any).
- [ ] Configure GitHub Security Advisories/private reporting and notification routing;
      name primary + backup triage owner and response rotation.
- [ ] Publish public policy page/link from `SECURITY.md`/README and transparency report;
      prepare announcement and researcher FAQ.
- [ ] Confirm anti-abuse/duplicate handling and tax/payment process (if paid).
- [ ] Engage independent external security audit; receive report; triage/fix findings;
      close/document Critical/High before M4 tag/M5.
- [ ] Prepare public transparency/reporting cadence (triage SLA, fixes, metrics).

## 7. Non-claims

This document is a **draft preparation artifact**, not a live program, not a legal
agreement, not a payment promise, and not an audit report. The external security audit
and bug-bounty launch remain **open M4 exit-gate items** in
`docs/security/2026-12-30-m4-audit-readiness.md`.
