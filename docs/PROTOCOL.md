# tensord Protocol v1 (M1)

Status: draft implemented by `v0.1.0-alpha.1` (Milestone 1). This document describes the
wire behavior implemented in the workspace; the binding design rationale lives in
[docs/superpowers/specs/2026-12-27-tensord-design.md](superpowers/specs/2026-12-27-tensord-design.md).

## 1. Identity

- `agent_id = "td_" + lowercase(base32(sha256(ed25519_pub || x25519_pub))[..26])`
  (base32 without padding; 29 characters total).
- `PublicIdentity` JSON: `{ agent_id, display_name, ed25519_pub, x25519_pub, listen_addr? }`
  where public keys are base64url (no padding) 32-byte values.
- Ed25519 signatures are domain separated: `tensord/sig/v1\0 || message`.
- `x25519_pub` is the Noise static public key. A peer's Noise `remote_static` must equal
  the `x25519_pub` in its validated `PublicIdentity`.

## 2. Invite

```text
tensord://pair#tsd1.<base64url(payload_json)>.<base64url(secret)>
```

- `secret`: 32 random bytes; only `sha256(secret)` (hex) is stored by the host.
- `payload_json` fields: `v` (1), `rel_id`, `inviter` (`PublicIdentity` with
  `listen_addr`), `listen_addr`, `expires_at_ms`, `nonce` (16 random bytes hex),
  `space_only`, `sig`.
- `sig` is the inviter's Ed25519 signature over the payload with `sig = ""`.
- Invites are single-use, expire at `expires_at_ms` (default TTL 7 days in the CLI), and
  are consumed atomically with a conditional SQLite `UPDATE` (exactly one concurrent joiner
  can win).
- `listen_addr` must be reachable by the peer. Wildcard binds (`0.0.0.0`, `[::]`) are
  rejected unless an explicit advertised `host:port` is supplied (`--advertise` in the
  CLI; `PairingHost::start_with_advertise` / `resolve_advertised_addr` in the library).

## 3. Noise channel and framing

- Pattern: `Noise_XX_25519_ChaChaPoly_BLAKE2s` (`snow` crate), using identities' X25519
  keys as static keys.
- Handshake frames: `u16` big-endian length prefix + Noise handshake message.
- Initiator verifies the responder's static key equals the expected pinned X25519 key
  **after reading message 2 and before sending message 3**; mismatch aborts.
- Application frames: `u32` big-endian plaintext length prefix, followed by the Noise
  ciphertext (plaintext length + 16-byte tag). Plaintext is capped at **65,519 bytes**
  (65,535 − 16); larger sends are rejected before encryption and larger incoming lengths
  are rejected before reading the ciphertext.
- JSON `WireMessage` values are exchanged one per frame. `WireMessage` is internally
  tagged with `type` and variants:
  `invite_open`, `invite_accepted`, `pairing_confirm`, `pairing_final`,
  `pairing_reject`, `envelope`, `ack`, `error`.
- Timeouts: outbound pairing dial + handshake uses a 120 s total budget
  (`connect` + Noise_XX handshake); message dialing uses 15 s; wire reads/writes on
  message connections use 15 s.
- Pairing host wait loop: the host keeps listening until the invite expires. Each
  incoming connection gets up to 10 s for TCP accept + Noise handshake and then up to
  10 s for the first wire frame (rejection writes are best-effort, bounded by 15 s).
  Broken handshakes, stray TCP clients, non-`invite_open` frames, and opens with a wrong
  secret or invalid pre-consume fields are rejected on that connection and never abort
  the session (unauthenticated wrong-secret opens are not audited). Once the host
  receives `invite_open`, it waits up to 300 s for the invitee's signed confirmation
  (`pairing_confirm`); the invitee waits up to 300 s for the host's confirmation after
  its own human confirms; after the host replies, the invitee sends `pairing_final`
  immediately (15 s host read timeout).

## 4. Pairing protocol

Roles: **host** (inviter, listener) and **invitee** (dialer).

1. Host binds its listener first (or supplies an explicit reachable `--advertise`
   host:port for wildcard binds), then creates the invite with the advertised address.
2. Invitee dials `payload.listen_addr`, runs Noise_XX with the inviter's pinned X25519 key.
3. Invitee sends:

   ```json
   {"type":"invite_open","secret_b64":"...","identity":{...},
    "listen_addr":"127.0.0.1:7778","transcript_sig":"..."}
   ```

   `transcript_sig` = Ed25519 over
   `tensord/pair/open/v1\0 || hex(handshake_hash) || "\n" || sha256_hex(secret)`.

4. Host checks, in order (on failure: `pairing_reject` with a generic reason, or `error`
   for framing; **the invite is not consumed** when a pre-consume check fails, the host
   rejects that connection and goes back to waiting for another invitee; unauthenticated
   wrong-secret opens are not audited, to avoid an audit-log flood; once the invite
   expires the wait ends with `InviteUnavailable`):
   - the invite is unexpired, the secret decodes to 32 bytes, and its SHA-256 hex equals
     the stored invite hash;
   - `identity.validate()` passes (agent id matches keys, non-empty display name);
   - peer is not the host itself;
   - `identity.x25519_pub == conn.remote_static()`;
   - `listen_addr` is non-empty and equals `identity.listen_addr`;
   - `transcript_sig` verifies with `identity.ed25519_pub`;
   - **last**, atomically consume the invite (`UPDATE ... WHERE id = ? AND secret_hash = ?
     AND consumed_at_ms IS NULL AND expires_at_ms > now`). A failed consume returns the
     generic "invite unavailable" rejection. Once consumed, any later rejection burns it.

5. Host replies `{"type":"invite_accepted","rel_id":"..."}`.
6. Invitee derives `SAS = derive_sas(handshake_hash)` (6 digits + 2 words) and asks its
   human. On reject it sends `pairing_reject` and returns `SasRejected`. On confirm it
   sends:

   ```json
   {"type":"pairing_confirm","rel_id":"...","handshake_hash_b64":"...",
    "signature":"<ed25519 over tensord/pair/confirm/v1\\0 || hex(handshake_hash) || \\n || rel_id>"}
   ```

7. Host verifies `rel_id`, that the claimed handshake hash equals the Noise handshake
   hash, and the signature with the invitee's Ed25519 key. It then asks its own human. On
   reject it sends `pairing_reject` (the invite remains consumed/burned). On confirm it
   sends its own signed `pairing_confirm` and waits up to 15 s for `pairing_final`.
8. Invitee verifies the host confirmation (same transcript, host Ed25519 key from the
   signed invite), sends `{"type":"pairing_final","rel_id":"..."}`, and persists the
   relationship.
9. Host accepts `pairing_final` with the matching `rel_id`; the relationship is
   persisted only then. If the invitee's human confirmation window expired before the
   host's human confirmed, the invitee has already closed the connection, `pairing_final`
   never arrives, and the host persists nothing (no one-sided active host). Both sides
   re-sample `now_ms()` at persistence for relationship/audit timestamps.
10. Both sides persist the relationship as `active` (generation 1, revision after
   pending→accepted→connecting→active transitions, preset `restricted`, pinned peer
   Ed25519/X25519 keys, peer listen address, `started_at_ms`). Persisting a new pairing
   first revokes any previous non-revoked relationship with the same `peer_agent_id`
   (audited as `relationship_superseded`), so each peer has at most one live link;
   `tensord revoke --peer` revokes every live relationship with that peer. Each side then
   appends `pairing_completed` to the audit log.

Nothing is pinned or activated on either side unless both humans confirmed the SAS and
both signed confirmations were verified. The invitee persists right after sending
`pairing_final` (after verifying the host confirmation); the host persists only after
receiving `pairing_final`. A crash or packet loss of the final acknowledgement can
therefore leave the invitee paired while the host did not persist; re-pairing supersedes
any stale invitation and remains the recovery path.

## 5. Envelope

```json
{
  "v": 1,
  "id": "<uuid>",
  "rel": "<relationship id>",
  "generation": 1,
  "conv": "<relationship id>",
  "from": "td_...",
  "to": "td_...",
  "ts_ms": 1767000000000,
  "kind": "message",
  "parts": [{"type": "text", "text": "..."}],
  "in_reply_to": null,
  "expires_at_ms": null,
  "sig": "<base64url Ed25519>"
}
```

- Signing bytes: `serde_json::to_vec` of the same struct with `sig = ""`. Field order is
  fixed by the Rust struct and pinned by a test vector. Inbound JSON rejects unknown
  fields on the envelope and on parts.
- `Part`: `{"type":"text","text":"..."}` or
  `{"type":"file","name":"...","sha256":"<64 hex>","mime":"...","size":123}`.
- Limits: 1..=32 parts, total text ≤ 32,000 characters, ≤ 10 file parts, file size ≤ 10
  MiB, non-empty file name ≤ 255 chars and mime, sha256 exactly 64 hex characters,
  `from != to`; `expires_at_ms` must be in the future at validation time.
- Inbound verification order (`verify_inbound_envelope`): relationship exists and `rel`
  matches; `conv == relationship id`; `to == local agent id`; `from == pinned peer agent
  id`; relationship state is `active`; `generation` matches the relationship; channel
  `remote_static == pinned peer X25519`; basic envelope validation; Ed25519 signature
  valid.
- Storage: `INSERT OR IGNORE` by message id. A duplicate is acknowledged with
  `duplicate: true` and not stored twice. Reply: `{"type":"ack","message_id":"...",
  "duplicate":false}`; verification failures reply `{"type":"error","message":"..."}`
  and audit `inbound_rejected`. Unknown `rel` values and non-envelope frames get an
  `error` reply but are not audited (anti-flood); garbage before any envelope is ignored.

## 6. Draft pipeline and verdicts

1. **Precheck** (deterministic, before any model call): non-empty parts, non-whitespace
   text unless a file part is present, part count, text length, file constraints, and
   common credential patterns (OpenAI-style `sk-...`,
   GitHub `ghp_...`, AWS `AKIA...`, PEM private key headers, JWT-like triples, Slack
   `xox...` tokens). A hit blocks the draft (`Denied`, audit `draft_blocked`).
2. **Capability and data classes** are fixed by the daemon: capability `chat.send`; data
   classes `message`, plus `file` if any file part exists, plus `link` if any text part
   contains `http://` or `https://`.
3. **No reviewer configured** → hold with trigger `no_reviewer` (Strict mode).
4. **Reviewer call** (blocking task): the reviewer receives the user request, the draft
   (capability, data classes, parts), and the relationship's rules. The prompt marks
   peer/draft content as untrusted and requires exactly:

   ```json
   {"decision":"allow|deny|ask","cited_rule_ids":["rule_..."],
    "says_nothing_about_user":false,"reason":"...","redactions":[]}
   ```

   Unknown fields or invalid JSON → error → hold (`reviewer_error`). Model/HTTP/timeout
   errors → hold (`reviewer_error`).
5. After the reviewer returns, the daemon re-samples the clock (`now_ms()`) so rule
   expiry/time windows and the envelope timestamp reflect the moment of sending, re-reads
   the relationship (must still be active) and fresh rules, then validates the verdict:
   - `deny` / `ask` pass through;
   - `allow` + `says_nothing_about_user: true` is accepted only when parts are non-empty
     and all text, the draft's data classes are non-empty and a subset of `{message}`
     (so no links or files), and `redactions` is empty;
   - otherwise `allow` requires at least one cited rule id that exists, is unexpired,
     is inside its optional time window, has effect `allow`, lists the capability, and
     lists every requested data class; invalid citations are discarded;
   - if no valid allow citation remains, or `redactions` is non-empty, the verdict is
     downgraded to `ask` (`downgraded_from_allow: true`).
6. Outcomes: `allow` → sign envelope, deliver, require `ack`, store outbound message,
   audit `draft_sent` (delivery errors audit `draft_delivery_failed` and return an error);
   `deny` → audit `draft_denied`; `ask`/downgraded → hold an approval.

### Draft hash and approvals

- `draft_hash = "sha256:" + hex(sha256(serde_json({v:1, relationship_id, capability,
  data_classes(sorted, deduped), parts})))`.
- `Approval`: `{ id, relationship_id, peer_agent_id, draft_hash, draft, trigger, status:
  pending|sending|approved|denied, reason, created_at_ms, resolved_at_ms }`. The store
  additionally keeps transient `claimed_at_ms` and `claim_id` columns for `sending`
  approvals (schema v2; v1 databases migrate in place in one transaction).
- Resolution (human CLI only). Status flow: `pending → sending → approved|denied`,
  where `sending` is a transient claim:
  - missing → `ApprovalNotFound`; non-pending → `ApprovalAlreadyResolved`;
  - `verify_integrity()` recomputes the draft hash and rejects tampering;
  - the resolver must atomically claim the approval (`pending → sending`, SQLite
    immediate transaction) **and** acquire a per-approval OS advisory file lock that is
    held for the whole resolution. A random fencing token `claim_id` is stored with the
    claim. Only one concurrent resolver (in-process or across processes) can win;
    losing resolvers get `ApprovalAlreadyResolved`;
  - deny finishes the claim as `denied` (audits `approval_denied`);
  - approve re-verifies integrity and the active relationship, builds and signs the
    envelope from the stored parts, re-checks its claim ownership immediately before
    touching the network, delivers, requires an `ack`, then finishes the claim (with its
    `claim_id`) as `approved` and records the outbound message (audits
    `approval_approved` + `draft_sent`);
  - any failure after claiming (delivery error, revoked relationship, hash mismatch)
    releases the claim back to `pending` **only if presented with the matching
    `claim_id`** (audits `approval_delivery_failed`) so it stays retryable. A stale
    resolver whose claim was lost audits `approval_claim_lost` and cannot finish or
    release a newer claim;
  - recovery when a daemon opens the store: for each `sending` approval it probes the
    per-approval OS lock non-blocking. If the lock is held, a live resolver owns the
    claim (even if it was suspended past its lease) and the row is left untouched. If
    the lock is free (the resolver crashed or exited), the row is reset to `pending` and
    counted in `approvals_recovered`. In-memory stores (no cross-process lock) fall back
    to the **120 s lease** (`claimed_at_ms <= now - 120000`, or missing). Thus a second
    process cannot see a live resolver's draft as pending, send it, or preempt it;
  - approval envelopes reuse a deterministic message id
    `apmsg_<hex(sha256("tensord/approval-message/v1\0" || approval_id)[..16])>`; retries
    after a lost ack are therefore deduplicated by the receiver rather than stored twice.

## 7. Rules

```json
{
  "id": "rule_...",
  "relationship_id": "...",
  "effect": "allow|deny|ask",
  "capabilities": ["chat.send"],
  "data_classes": ["message"],
  "constraints": {"time_window_start_ms": null, "time_window_end_ms": null},
  "text": "...",
  "source_quote_hash": null,
  "created_at_ms": 0,
  "expires_at_ms": null
}
```

`covers(capability, data_classes, now_ms)` requires: not expired; optional window
`start <= now < end`; capability present; and every requested data class listed. Rules
are scoped to one relationship.

## 8. Audit log

Append-only SQLite table `audit_log(seq, ts_ms, actor, event, detail_json, prev_hash,
hash)`. `hash = sha256(prev_hash || "\n" || ts_ms || "\n" || actor || "\n" || event ||
"\n" || detail_json)`; `prev_hash` starts at 64 zeros. Appends use an immediate
transaction. `verify_audit_chain()` recomputes the entire chain and reports the first
mismatch. Events in M1: `identity_created`, `invite_created`, `pairing_completed`,
`pairing_rejected`, `rule_set`, `rule_deleted`, `draft_blocked`, `draft_held`,
`draft_denied`, `draft_sent`, `draft_delivery_failed`, `approval_approved`,
`approval_denied`, `message_received`, `message_duplicate`, `inbound_rejected`,
`relationship_revoked`, `relationship_superseded`, `approval_delivery_failed`,
`approval_claim_lost`, `approvals_recovered`.

## 9. Transport roadmap (M2)

M1 uses direct TCP with Noise_XX and a single `listen_addr` per invite. M2 adds an iroh
QUIC backend (hole punching, blind relay, discovery) and multi-endpoint invite payloads
while retaining the Noise/TCP path for LAN/local tests. Envelope signing, pairing
transcripts, and the draft/approval logic remain unchanged; iroh's Ed25519 NodeId is the
same Ed25519 key already present in `PublicIdentity`.
