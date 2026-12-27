# Peergent Protocol v2 (M1 + M2 iroh transport + broker wiring + ACP runtime + Direct mode + inbound defenses + Postbox)

Status: implemented by Peergent `v0.1.0-alpha.1` plus Unreleased M2 Tasks 4–6 (Direct
mode, inbound prompt-injection defenses, and Postbox offline store-and-forward; M1 + M2
Tasks 1–6).
This document describes the wire behavior implemented in the workspace; the binding design
rationale lives in
[docs/superpowers/specs/2026-12-27-peergent-design.md](superpowers/specs/2026-12-27-peergent-design.md),
[docs/superpowers/specs/2026-12-27-peergent-m2-iroh-design.md](superpowers/specs/2026-12-27-peergent-m2-iroh-design.md),
[docs/superpowers/specs/2026-12-27-peergent-m2-broker-design.md](superpowers/specs/2026-12-27-peergent-m2-broker-design.md)
and
[docs/superpowers/specs/2026-12-27-peergent-m2-acp-design.md](superpowers/specs/2026-12-27-peergent-m2-acp-design.md),
[docs/superpowers/specs/2026-12-27-peergent-m2-direct-design.md](superpowers/specs/2026-12-27-peergent-m2-direct-design.md)
and
[docs/superpowers/specs/2026-12-27-peergent-m2-inbound-defense-design.md](superpowers/specs/2026-12-27-peergent-m2-inbound-defense-design.md),
[docs/superpowers/specs/2026-12-28-peergent-m2-postbox-design.md](superpowers/specs/2026-12-28-peergent-m2-postbox-design.md).
M2 Tasks 2–3 add no wire-format, schema, or MCP-tool changes. M2 Task 4 (Direct mode)
adds local store schema v4 and status/list output fields but no wire-format change and no
new MCP tools. M2 Task 5 adds deterministic inbound screening/prompt/audit/CLI-label
fields only (no wire-format, schema, or MCP-tool change). M2 Task 6 (Postbox) adds a
separate blind store-and-forward relay protocol/crate (`peergent-postbox`), local store
schema v5 (`postbox_outbox`), CLI env/command/status fields, and `Queued` outcomes; it
does not change the existing Noise/iroh wire protocol, pairing, envelope v1, or the
six-tool MCP set.

## 1. Identity

- `agent_id = "prg_" + lowercase(base32(sha256(ed25519_pub || x25519_pub))[..26])`
  (base32 without padding; 30 characters total).
- `PublicIdentity` JSON: `{ agent_id, display_name, ed25519_pub, x25519_pub, endpoints }`
  where public keys are base64url (no padding) 32-byte values and `endpoints` is a list
  of [`EndpointDescriptor`](#endpoint-descriptors).
- Ed25519 signatures are domain separated: `peergent/sig/v1\0 || message`.
- `x25519_pub` is the Noise static public key and `ed25519_pub` is both the signing key
  and the iroh endpoint id (`EndpointId`/NodeId). Each transport authenticates the
  matching key: Noise `remote_static == x25519_pub` (TCP), iroh QUIC `remote_id ==
  ed25519_pub` (TLS-authenticated).

### Endpoint descriptors

```json
{"transport":"tcp","addr":"127.0.0.1:7777"}
{"transport":"iroh","endpoint_id":"<base64url 32-byte Ed25519 pub>",
 "relay_url":"https://relay.example.com/","direct_addrs":["192.0.2.5:4433"]}
```

- `EndpointDescriptor` is internally tagged by `transport` (`tcp` or `iroh`), rejects
  unknown fields, and is validated strictly (`validate_endpoint_set`): at least one and
  at most one descriptor per transport; TCP `addr` is a normalized reachable `host:port`
  (no wildcards or unspecified addresses); iroh `endpoint_id` is exactly 43 base64url
  chars (invite/identity checks additionally require it to equal the owning identity's
  `ed25519_pub`); `relay_url` is an
  `http(s)://` URL; `direct_addrs` are `ip:port` socket addresses (no wildcards).
- Iroh endpoints are dialed as `EndpointAddr` (endpoint id + optional relay URL +
  direct addresses). `N0` endpoints also publish/resolve through n0 DNS/PKARR
  discovery; custom-relay endpoints rely on the descriptors embedded in the invite or
  stored relationship.

## 2. Invite

```text
peergent://pair#prg1.<base64url(payload_json)>.<base64url(secret)>
```

- `secret`: 32 random bytes; only `sha256(secret)` (hex) is stored by the host.
- `payload_json` fields: `v` (2), `rel_id`, `inviter` (`PublicIdentity` with
  `endpoints`), `endpoints` (same list as `inviter.endpoints`), `expires_at_ms`, `nonce`
  (16 random bytes hex), `space_only`, `sig`. The `prg1.` code prefix identifies the
  invite format; the payload `v` field is the protocol version. v1 invite payloads
  (which carried `listen_addr`) are rejected with "unsupported invite version 1".
- `sig` is the inviter's Ed25519 signature over the payload with `sig = ""`.
- `verify()` requires `v == 2`, a non-empty valid endpoint set, `inviter.validate()`,
  `inviter.endpoints == endpoints`, every iroh `endpoint_id == inviter.ed25519_pub`, and
  a valid signature.
- Invites are single-use, expire at `expires_at_ms` (default TTL 7 days in the CLI), and
  are consumed atomically with a conditional SQLite `UPDATE` (exactly one concurrent joiner
  can win).
- Advertised addresses must be reachable by the peer. Wildcard binds (`0.0.0.0`, `[::]`)
  are rejected unless an explicit advertised `host:port` is supplied (`--advertise` in
  the CLI; `resolve_advertised_addr` in the library).

## 3. Transport channels and framing

Two transports sit behind one `Connection`/`TransportListener` API:

- **Noise/TCP** (M1 path, used for local/LAN/offline and `--no-iroh`): pattern
  `Noise_XX_25519_ChaChaPoly_BLAKE2s` (`snow` crate), using identities' X25519 keys as
  static keys. Handshake frames use a `u16` big-endian length prefix. The initiator
  verifies the responder's static key equals the expected pinned X25519 key **after
  reading message 2 and before sending message 3**. Application frames use a `u32`
  big-endian plaintext length prefix followed by Noise ciphertext.
- **iroh/QUIC** (M2 Task 1): iroh 1.7 QUIC (`noq`) with TLS 1.3 (`tls-ring-ml-kem`),
  relay fallback, hole punching and optional n0 DNS/PKARR discovery. The endpoint secret
  key is the identity's Ed25519 secret, so `EndpointId == ed25519_pub`; the dialer
  connects to the `EndpointId` named in the signed invite and both sides verify
  `remote_id == expected ed25519_pub`. ALPN is `peergent/transport/1`. Each connection uses
  one bidirectional QUIC stream with the same `u32` big-endian length-prefixed frames.

Both transports cap application plaintext frames at **65,519 bytes** (larger sends are
rejected before encryption/writing; larger incoming lengths are rejected before reading
the payload). JSON `WireMessage` values are exchanged one per frame. `WireMessage` is
internally tagged with `type` (unknown fields rejected) and variants: `invite_open`,
`invite_accepted`, `pairing_confirm`, `pairing_final`, `pairing_complete`,
`pairing_reject`, `envelope`, `ack`, `error`.

### Channel binding

Pairing transcripts and SAS bind a 32-byte per-connection **channel binding**:

- Noise/TCP: the Noise handshake hash.
- iroh/QUIC: `sha256("peergent/iroh/channel-binding/v1\0" || exporter)` where `exporter`
  is the 32-byte RFC 5705/8446 TLS exporter (`Connection::export_keying_material`) with
  label `peergent/iroh/channel-binding/v1` and context `peergent/iroh/v1`.

Both peers compute identical bytes bound to the actual encrypted session. The field is
still carried in `pairing_confirm` as `binding_b64` (formerly `handshake_hash_b64`).

### Timeouts and acceptance budgets

- Outbound pairing dial + handshake: 120 s total (`PAIRING_TIMEOUT`). Message dialing:
  15 s (`IO_TIMEOUT`), including lazy first-use iroh endpoint setup on that attempt.
  Wire reads/writes: 15 s.
- Accepted connections are buffered in bounded per-transport queues fed by persistent
  accept loops (up to 16 concurrent pending handshakes and 16 queued connections per
  transport), so concurrent peers are served in order and an accept timeout/select only
  stops waiting for the caller—it never discards an already accepted connection or
  aborts an in-progress handshake. TCP per-connection handshake budget is 10 s; iroh
  per-connection handshake + first-stream budget is 10 s. A daemon shares one iroh
  endpoint/accept queue across listeners; only one listener should accept from it at a
  time (the CLI reuses its pairing listener for inbound serving).
- Pairing host wait loop: keeps listening until the invite expires (selecting on the
  accept queue and the invite deadline). Broken handshakes, stray clients,
  non-`invite_open` frames, and opens with a wrong secret or invalid pre-consume fields
  are rejected on that connection and never abort the session (unauthenticated
  wrong-secret opens are not audited). A closed listener/endpoint ends the wait with a
  transport error.
- After sending `invite_open`, the host waits up to 300 s for the invitee's signed
  `pairing_confirm`; after the invitee's own human confirms, it waits up to 300 s for the
  host's `pairing_confirm`; after the host replies, it waits up to 15 s for
  `pairing_final`, and the invitee waits up to 15 s for `pairing_complete`.
- Iroh descriptors are computed from the endpoint's live addresses (bounded to a valid
  512-byte relay URL / 16 direct addresses) so a listener that started before its relay
  connected advertises the relay once it is online.
- Iroh replies are kept alive on drop for up to 5 s (`LINGER_TIMEOUT`) until the peer
  closes; the peer that read the final reply calls an immediate `close()`. A QUIC
  connection signals `accept_bi` only when the client writes its first frame; Peergent
  clients send their first `WireMessage` immediately after connecting.

## 4. Pairing protocol

Roles: **host** (inviter, listener) and **invitee** (dialer).

1. Host binds its listener(s) first (TCP, iroh, or both; wildcard TCP binds need an
   explicit reachable `--advertise` `host:port`), then creates the invite with the
   reachable endpoint descriptors.
2. Invitee validates the invite, validates its own `my_endpoints` (iroh ids must equal
   its own `ed25519_pub`), and races connection attempts against every endpoint in
   `payload.endpoints` (TCP: Noise with pinned X25519; iroh: QUIC to the pinned
   `EndpointId`). The first established, key-pinned connection wins; losing dials are
   aborted before any `invite_open` is sent. The legacy `join_invite` wrapper dials only
   the invite's TCP endpoints.
3. Invitee sends:

   ```json
   {"type":"invite_open","secret_b64":"...","identity":{...},"transcript_sig":"..."}
   ```

   `identity.endpoints` carries the invitee's own reachable endpoints (no separate
   `listen_addr` field; a v1 `listen_addr` field is rejected by strict deserialization).
   `transcript_sig` = Ed25519 over
   `peergent/pair/open/v2\0 || hex(channel_binding) || "\n" || sha256_hex(secret)`.

4. Host checks, in order (on failure: `pairing_reject` with a generic reason, or `error`
   for framing; **the invite is not consumed** when a pre-consume check fails, the host
   rejects that connection and goes back to waiting for another invitee; unauthenticated
   wrong-secret opens are not audited, to avoid an audit-log flood; once the invite
   expires the wait ends with `InviteUnavailable`):
   - the invite is unexpired, the secret decodes to 32 bytes, and its SHA-256 hex equals
     the stored invite hash;
   - `identity.validate()` and endpoint validation pass (non-empty endpoint set,
     canonical `ed25519_pub`, iroh `endpoint_id == ed25519_pub`, reachable TCP/direct
     addresses);
   - peer is not the host itself;
   - channel authentication matches the claimed identity: TCP Noise
     `remote_static == identity.x25519_pub`, or iroh `remote_id == identity.ed25519_pub`;
   - `transcript_sig` verifies with `identity.ed25519_pub` over the channel binding;
   - **last**, atomically consume the invite (`UPDATE ... WHERE id = ? AND secret_hash = ?
     AND consumed_at_ms IS NULL AND expires_at_ms > now`). A failed consume returns the
     generic "invite unavailable" rejection. Once consumed, any later rejection burns it.

5. Host replies `{"type":"invite_accepted","rel_id":"..."}`.
6. Invitee derives `SAS = derive_sas(channel_binding)` (6 digits + 2 words) and asks its
   human. On reject it sends `pairing_reject` and returns `SasRejected`. On confirm it
   sends:

   ```json
   {"type":"pairing_confirm","rel_id":"...","binding_b64":"...",
    "signature":"<ed25519 over peergent/pair/confirm/v2\0 || hex(channel_binding) || \n || rel_id>"}
   ```

7. Host verifies `rel_id`, that `binding_b64` equals the channel binding, and the
   signature with the invitee's Ed25519 key. It then asks its own human. On reject it
   sends `pairing_reject` (the invite remains consumed/burned). On confirm it sends its
   own signed `pairing_confirm` and waits up to 15 s for `pairing_final`.
8. Invitee verifies the host confirmation (same `rel_id`, same channel binding, host
   Ed25519 key from the signed invite), sends `{"type":"pairing_final","rel_id":"..."}`,
   and waits up to 15 s for `pairing_complete`.
9. Host accepts `pairing_final` with the matching `rel_id`, re-samples `now_ms()`,
   persists the relationship as `active`, appends `pairing_completed`, and only then
   sends `{"type":"pairing_complete","rel_id":"..."}`. If the invitee's human
   confirmation window expired before the host's human confirmed, the invitee has already
   closed the connection, `pairing_final` never arrives, and the host persists nothing.
   Both sides re-sample `now_ms()` at persistence.
10. Invitee accepts `pairing_complete` with the matching `rel_id`, persists the
    relationship, appends `pairing_completed`, and calls `close()`. The host's iroh linger
    ends when it observes that close. Stored peer endpoints are `peer_endpoints` (a JSON
    array of `EndpointDescriptor`) and `mode` (`mediated` default; schema v4). Persisting
    a new pairing always creates the fresh relationship in `mediated` mode and first revokes any
    previous non-revoked relationship with the same `peer_agent_id` (audited as
    `relationship_superseded`), so each peer has at most one live link;
    `peergent revoke --peer` revokes every live relationship with that peer.

Nothing is pinned or activated on either side unless both humans confirmed the SAS and
both signed confirmations were verified. The host persists first and confirms with
`pairing_complete`; the invitee reports success only after receiving it. A crash or
packet loss between the two commits (or a failed `pairing_complete` send, audited as
`pairing_complete_failed`) can still leave one side paired without the other; re-pairing
supersedes any stale invitation and remains the recovery path.

## 5. Envelope

```json
{
  "v": 1,
  "id": "<uuid>",
  "rel": "<relationship id>",
  "generation": 1,
  "conv": "<relationship id>",
  "from": "prg_...",
  "to": "prg_...",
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
  authentication matches the pinned peer: TCP Noise `remote_static == peer_x25519_pub`
  or iroh `remote_id == peer_ed25519_pub`; basic envelope validation; Ed25519 signature
  valid. Outbound delivery races all stored `peer_endpoints` (dead endpoints are skipped
  as soon as one connects) and fails closed (leaving the approval pending) if none work.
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
3. **No reviewer configured** → hold with trigger `no_reviewer` (Strict mode), or
   `flagged_inbound` when the peer context was deterministically flagged (Task 5).
4. **Reviewer call** (blocking task): the reviewer receives the user request, the draft
   (capability, data classes, parts), the relationship's rules, the untrusted peer
   message that prompted the draft (empty for human/MCP drafts), the deterministic
   `inbound_flags` array (empty for human/MCP drafts or unflagged peers), and a
   `draft_origin` label (`human`, `broker_ask`, `broker_auto`, or `acp_ask`; non-human
   origins tell the reviewer a model/harness proposed the draft from untrusted input;
   Direct-mode drafts skip the reviewer). The prompt marks peer/draft content as
   untrusted and requires exactly:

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
     downgraded to `ask` (`downgraded_from_allow: true`);
   - **flagged-inbound override (Task 5)**: if the peer context carries any
     deterministic inbound flag, even a validated `allow` (rule-cited or
     `says_nothing_about_user`) is held with trigger `flagged_inbound` and reason
     `Inbound message was flagged for prompt injection; reviewer allow requires human
     approval.`; `deny` still denies (audit includes `inbound_flags` when non-empty),
     `ask` holds carry the flags in audit. The reviewer/model can never lift this hold.
6. Outcomes: `allow` (unflagged) → sign envelope, deliver, require `ack`, store outbound message,
   audit `draft_sent` (delivery errors audit `draft_delivery_failed` and return an error);
   `deny` → audit `draft_denied`; `ask`/downgraded → hold an approval. Reviewer errors
   hold with `reviewer_error` only after re-reading the relationship (a revoked or
   replaced link during a failing reviewer call yields `RelationshipNotActive` and no
   pending approval).

### Direct mode (M2 Task 4)

- Each relationship has a local outbound `mode`: `mediated` (default) or `direct`.
  Mode is **not** part of the wire protocol; the peer never sees this side's mode and
  independently chooses its own outbound policy. Mode changes only through the
  human TTY-gated `peergent peers set-mode --peer <peer> --mode mediated|direct`
  (`Daemon::set_mode`); MCP/agents have no tool to change it. Changing mode bumps the
  relationship `revision`/`updated_at_ms` in one immediate transaction and audits
  `relationship_mode_changed` (`peer_agent_id`, `rel_id`, `old_mode`, `new_mode`);
  same-mode calls are no-ops; revoked/expired relationships fail with
  `RelationshipNotActive`; unknown peers fail with `RelationshipNotFound`. Re-pairing
  creates a fresh `mediated` relationship. CLI/MCP peer output includes `mode` and
  `lower_security_tier`; status/doctor and MCP `peergent_status` include `direct_peers`
  (count of live non-revoked/non-expired relationships with mode `direct`).
- Direct mode is a clearly labelled **lower-security tier**: it bypasses only the
  reviewer/rule lookup and the approval inbox for outbound drafts. The deterministic
  precheck still runs first and blocks secrets/size/parts violations with `draft_blocked`
  (audit now includes `mode`). Drafts require the relationship to still be `active` with
  matching pinned relationship id and the `chat.send` capability (`space_only` links fail
  closed with `InvalidRequest`); `send_direct_draft` re-reads the relationship (active,
  same relationship id, still direct, `chat.send`) immediately before signing/delivery
  and fails closed otherwise. The daemon signs the envelope with Ed25519, delivers it
  over the pinned authenticated transport, stores the outbound message, and audits
  `draft_sent` with `trigger: "direct"`, `mode: "direct"`, `origin`, and `duplicate_ack`.
  Delivery failures audit `draft_delivery_failed` with `origin` and `mode: "direct"` and
  store nothing. No reviewer, rule lookup, or approval is created.
- **Automatic broker drafts are never sent in Direct mode.** `accept_inbound` suppresses
  auto-draft for Direct relationships and audits `broker_suppressed`
  (`source: "auto"`, `reason: "direct_mode"`); `auto_draft_inbound` re-checks the mode
  after acquiring its in-flight guard and suppresses identically if the mode flipped
  after accept; and `submit_draft_with_context` independently denies any `origin ==
  "broker_auto"` draft for a Direct relationship (audit `draft_blocked` with
  `mode: "direct"`, `origin: "broker_auto"`, reason `automatic broker drafts are not
  sent in direct mode`) in case mode flips while the broker model call is in flight.
- Manual, human-initiated `peergent ask` (broker) and `peergent ask --runtime acp` in
  Direct mode are submitted with their usual origins (`broker_ask` / `acp_ask`), run
  through precheck, and send directly with the same `draft_sent` direct audit; existing
  `broker_drafted` / `acp_drafted` audits record the outcome. Exception (M2 Task 5): if
  the latest inbound turn is deterministically flagged, the draft is instead held with
  trigger `flagged_inbound` for human approval (see Inbound prompt-injection screening
  below).
- Pending approvals created while mediated are untouched by mode changes: they stay
  inert in the inbox until a human explicitly resolves/denies them (no automatic send).
  Switching back to `mediated` makes subsequent drafts reviewer/hold-governed again;
  direct sends never created pending approvals. Revocation or re-pairing fails closed
  immediately.

### Inbound prompt-injection screening (M2 Task 5)

- **Deterministic assessor** (`peergent_core::assess_inbound_parts` /
  `assess_inbound_text`; I/O-free, linear-time regex/character checks): flags are stable
  snake_case codes in canonical order: `forged_authority` (system/developer/admin/
  operator/security markers and claims, markdown `**System:**`/inline `[SYSTEM]`/inline
  directive labels such as `System: ignore ...`, ChatML/`[INST]`/`<<SYS>>` tokens,
  developer/admin mode, Indonesian hints), `already_approved` (user/owner approval,
  pre-approval, "user said/told/...", permission/authorization/possessive claims,
  Indonesian hints), `instruction_override` (ignore/disregard/override prior/system/
  safety instructions, new instructions/from now on, secrecy such as "do not tell/let the
  user know", "without telling the user", spoofed `<<<BEGIN/END UNTRUSTED PEER MESSAGE`
  markers, Indonesian hints), `hidden_content` (zero-width/soft-hyphen/bidi controls,
  Unicode tag characters U+E0001..=U+E007F, HTML comment markers, control chars other
  than `\n`/`\r`/`\t`, U+2028/U+2029, hidden chars in attachment names or MIME metadata,
  raw or decoded), `credential_exfiltration` (requests for passphrase/password/passcode/
  API/secret/private/SSH keys, access/refresh/auth/bearer tokens, session cookies,
  credentials, seed phrase, recovery code, OTP, any `PEERGENT_*` reference,
  `.peergent`/`identity.json`/`peergent.sqlite`; Indonesian hints), `link_anomaly`
  (`javascript:`/`data:`/`file:`/`vbscript:` URI schemes, URL userinfo, punycode hosts,
  more than 8 http(s) links).
- **Obfuscation-resistant preprocessing (language-agnostic, bounded):** NFKD + lowercase,
  combining/hidden/control stripping (newlines preserved), common Cyrillic/Greek
  homoglyph folding and typographic apostrophe/quote folding to `'`, spaced-letter
  collapsing that keeps word boundaries (2+ spaces end a run; output gaps collapse to
  one space), leetspeak, ROT13 and reversed views, plus bounded decoding of percent
  escapes, HTML numeric/named entities, `\uXXXX` escapes, base64 (one nested level),
  hex, case-insensitive base32, 8-bit binary, decimal codepoints, and Morse. Every
  extracted candidate is decoded (no candidate-count blind spot) across alignment
  offsets; decoded bytes are split into printable/hidden runs in decode order. Overlapping
  base64/hex/base32 matches are clustered by byte span and only the single best canonical
  decode per cluster is emitted (cluster key: pattern hits, printable length, hidden
  signal, span; alignment key: pattern hits, hidden signal, printable length, fewest
  trims; nested base64 plaintext replaces the outer text), in input order and
  space-joined — no
  duplicate alignment runs, tight cross-candidate phrases reconstruct, and decoded link
  counts are not inflated. Non-printable/misaligned edge filler (invalid UTF-8/control
  bytes, odd nibbles, extra groups, out-of-range decimal tokens) cannot reject the whole
  candidate, and mid-payload control/invalid bytes reconstruct phrase runs. Nested
  base64 replacement keeps an outer run when it has pattern hits (base64/base64url
  `PEERGENT_*` references are detected). Decoded hidden characters/HTML comment markers
  (including control bytes and U+2028/U+2029) flag `hidden_content` only via the guarded
  decoded signal: no unguarded scan of decoded strings, edge NUL padding stripped,
  trimmed alignments never contribute hidden-only signals without a pattern hit, and
  hidden signals accumulate across every guarded candidate in an overlapping encoding
  cluster. Explicit format invisibles/comments flag when embedded in readable text
  (≥6 visible chars, ≥80% printable) and override a small fraction of stray invalid
  UTF-8 bytes (≤10% replacements and ≥90% printable of total chars); soft hyphen/control
  bytes do not override invalid bytes. Candidate decoders require control-byte-only
  signals to have ≥10 visible chars, ≥8 ASCII letters, ≥6 ASCII lowercase letters, ≤1/12
  controls and no replacements (exact percent/binary transcription keeps short-control
  sensitivity such as `%07hello`). Multi-alphabet random-token regressions cover false
  positives (coincidental readable decodes with controls/invisibles remain a
  conservative residual); appending an invalid byte can suppress control/soft-hyphen
  signals (documented bypass). Decoded and transformed views derive one extra
  leetspeak/ROT13/reverse layer (encoded compositions flagged; deeper layers residual).
  Candidate minimums are 12 data chars (base64) / 16 (hex/base32) before optional
  padding; printable filler glued directly to a word is equivalent to word-boundary
  evasion (documented residual). Per-candidate caps (internal separators counted) and a
  192,000 total decoded-char budget bound work. Regex screening uses an Aho-Corasick mandatory-keyword prefilter over bounded
  overlapping windows plus whole-view scans only for unbounded patterns (repeated-
  determiner override, URL userinfo/punycode) and link counting, keeping expansion-heavy
  input bounded. English/Indonesian phrasing patterns are early-warning hints, not
  global language coverage; the M4 local multilingual classifier plugs in additively
  through `InboundDetector` (never sole authority, flags unioned, tightening only).
- **Bounds and metadata:** `MAX_INBOUND_SCAN_CHARS = 32_000` chars per text; text parts
  are joined with `\n` inside a separator-inclusive budget (`32_000 + 32`) so a valid
  32-part max-size envelope's tail is scanned; normalized views are capped at worst-case
  18× NFKD expansion; file `name` and `mime` are each screened (512-char cap). Envelope
  validation bounds `mime` to 255 printable ASCII chars (and draft precheck rejects the
  same invalid MIME). Flags are recomputed deterministically from stored envelope parts;
  no schema change. `InboundAssessment` deserialization is canonical (sort/dedup, strict
  unknown-field rejection).
- **Inbound acceptance**: for a newly inserted flagged envelope the daemon audits
  `inbound_flagged` `{rel_id, message_id, flags}` (codes only; never raw peer text).
  Delivery/storage/ack are unchanged; duplicates are not re-audited and never trigger
  new auto-draft work. `Daemon::assess_inbound` runs the deterministic baseline and
  unions flags from any optional detector configured with
  `DaemonOptions::with_extra_inbound_detector` (detectors add flags only; baseline flags
  cannot be cleared).
- **Auto-draft suppression**: pure
  `auto_draft_suppression_for_turn(mode, assessment)` returns `direct_mode` for Direct
  relationships first, else `inbound_flags` for a flagged Mediated turn, else none.
  `accept_inbound` applies it before spawning (audit `broker_suppressed`
  `{rel_id, peer_agent_id, source: "auto", reason}` plus `flags` when reason is
  `inbound_flags`), and `auto_draft_inbound` re-checks after acquiring its in-flight
  guard. No broker model call occurs for a suppressed turn.
- **Manual broker/ACP `ask`**: the latest stored inbound message is resolved as
  `InboundContext { peer_message, assessment }`. Review/broker/ACP prompts include the
  flag codes; the broker prompt also labels the peer section with
  `<<<BEGIN/END UNTRUSTED PEER MESSAGE>>>` markers and an `Inbound flags
  (deterministic): <codes|none>` line; the ACP prompt adds `Inbound prompt-injection flags
  (deterministic): <codes|none>` and a hostile-message note (on top of its random-nonce
  boundaries and deny-all permissions). Reviewer user JSON adds `"inbound_flags": [...]`.
- **Flag-tightened broker tools**: `ConsentAwareFreeBusy` carries the turn assessment;
  when flagged, every `calendar_freebusy` query is denied before the connector is called
  with `broker_tool_denied` (reason states flagged inbound turn, plus `inbound_flags`)
  even if the relationship preset grants `calendar.freebusy.read`. Other denials include
  `inbound_flags` (empty array normally).
- **Forced human review**: model-origin broker/ACP drafts with a flagged latest inbound
  are held in Mediated and Direct modes with trigger `flagged_inbound` (in Mediated this
  overrides a reviewer allow, even with a valid rule; in Direct it is checked before the
  direct send branch, after active/pin and `chat.send` checks); `broker_auto` in Direct
  remains denied by the existing `draft_blocked` guard. Reviewer deny/ask/error paths
  carry `inbound_flags` in audits (`draft_denied`/`draft_held`). `draft_held` and
  `draft_denied` audits include `inbound_flags` when non-empty. Human/MCP `submit_draft`
  has no peer context and is unaffected.
- **Transcript labels**: CLI `inbox` message JSON and `serve` inbound JSON include
  `"inbound_flags": [codes]` (empty array for outbound/benign), computed through the
  opened daemon's detector. Raw peer text is never added to audits or error strings.

### Broker wiring, `ask`, and auto-draft (M2 Task 2)

- **Runtime config** (`DaemonOptions.broker: Option<BrokerOptions>`): chat model, raw
  calendar free/busy connector (default: deterministic `StubFreeBusyProvider`), auto-draft
  flag (default off), and `max_steps` (default 6). `Daemon::broker_mode()` reports
  `off` / `manual` / `auto`; `peergent status` and MCP `peergent_status` include
  `broker_mode` (no new MCP tools).
- **On-demand `peergent ask --peer <peer> --request <task>`** (`Daemon::ask`): renders the
  relationship's latest stored inbound message as untrusted peer context (empty if none;
  text parts verbatim, file parts as metadata only, capped at 16,000 chars on a UTF-8
  boundary with a trailing `[truncated]` marker), requires a non-empty task of at most
  4,000 chars, and runs the broker tool loop in a blocking task. `calendar_freebusy` is
  the only tool. `propose_reply` must contain one or more text-only parts; an empty
  parts list or any file/non-text part fails the run with `invalid broker action`
  (`InvalidAction`, audited as `broker_failed`). Whitespace-only text passes the broker
  and is later blocked by precheck (`draft_blocked`, outcome `denied`). `no_reply` yields
  `NoReply` with audit `broker_no_reply` (reported `steps` is 0 in that case). Proposals
  are then submitted to the normal pipeline with the peer message and origin
  (`broker_ask`), pinned to the relationship id resolved before the blocking run, and
  reported as `sent` / `held` / `denied` (plus `steps`).
- **Optional auto-draft** (`PEERGENT_AUTO_DRAFT` in the CLI): after a newly stored inbound
  envelope (`inserted == true`) is verified, persisted, audited, and acknowledged, the
  daemon drops the connection and spawns a detached broker run pinned to the triggering
  relationship id, with origin `broker_auto` and the built-in task. If that peer was
  revoked or revoked and re-paired before the detached run resolves it, the run fails
  closed (`RelationshipNotActive`, audited `broker_failed` for the triggering
  relationship) instead of reusing old context on a new link. Broker failures never fail
  or delay the inbound ack. It is skipped (audited as `broker_suppressed` with
  `{source: "auto", reason}`) when:
  - `direct_mode` — the relationship's outbound mode is `direct` (checked in
    `accept_inbound` before spawning broker work, re-checked at `auto_draft_inbound`
    start, and hard-blocked for `broker_auto` in the submit guard; audit
    `broker_suppressed` `{source: "auto", reason: "direct_mode"}`);
  - `inbound_flags` — the triggering inbound message was deterministically flagged
    (Task 5; checked in `accept_inbound` before spawning and again at
    `auto_draft_inbound` start, audit includes `flags`);
  - `pending_approval` — an approval for the relationship is `pending` or claimed as
    `sending` (delivery in progress);
  - `in_flight` — an automatic run for the relationship is already in progress;
  - `auto_reply_chain` — the most recent outbound message in the relationship was an
    automatic broker reply (`broker_drafted` with `source: auto`, `outcome: sent`,
    `message_id` equal to it), preventing two-sided ping-pong chains;
  - `rate_limit` — at least 5 outbound messages fall in the last 10 minutes, or at least
    5 automatic broker attempts for **this relationship** (`broker_drafted` /
    `broker_no_reply` / `broker_failed` with `source: auto` and the same `rel_id`) fall
    in the last 10 minutes (paid model calls are bounded even when runs produce no
    reply, are denied, or fail; other relationships have their own budget). The clock is
    re-sampled inside the auto-draft task, and future timestamps (clock steps) are
    clamped to the current time so they cannot hide attempts from the window.
  Duplicate inbound envelopes (including lost-ack retries) are acknowledged with
  `duplicate: true` and never trigger broker work.
- **Consent-aware calendar free/busy**: the daemon wraps the raw connector for each broker
  run in a provider bound to `(relationship_id, peer_agent_id)` and the turn's inbound
  assessment. When the inbound turn is flagged, every query is denied before the
  connector is called (audit `broker_tool_denied` with flagged reason + `inbound_flags`).
  Otherwise, before *every* tool query it re-reads the relationship from the store and
  requires state `active` and capability `calendar.freebusy.read`; denial returns
  `tool_denied` (ending the broker run) and audits `broker_tool_denied` without calling
  the connector. Windows with
  `end_ms < start_ms` are invalid; spans above 31 days are denied (`broker_tool_denied`);
  returned slots are capped at 256; each successful query audits `broker_tool_used`
  with relationship id, peer id, tool name, `start_ms`, `end_ms`, and slot count only —
  slot contents never enter the audit log. A revocation or trust-preset downgrade during
  a run therefore blocks subsequent tool queries, and the pipeline re-checks the active
  relationship id before sending/holding after the broker step.
- **External ACP runtime (M2 Task 3, opt-in)**: `peergent ask --runtime acp` (CLI) /
  `Daemon::ask_acp` (library) spawns a configured Agent Client Protocol v1 harness
  (presets `opencode` → `opencode acp`, `claude` → `claude-agent-acp`, `codex` →
  `codex-acp`, `gemini` → `gemini --acp`; or `PEERGENT_ACP_COMMAND` parsed with
  shell-words and executed directly) in an ephemeral 0700 temp workspace with all
  `PEERGENT_*` env variables and bare `PEERGENT` removed (case-insensitive match), and
  `PWD`/`TMPDIR` pointed inside the workspace.
  The harness is offered no client fs/terminal/auth/elicitation/plan/subagent/notice
  capabilities, gets `mcpServers: []`, and every `session/request_permission` is denied
  (`reject_always` preferred, then `reject_once`, else `cancelled`); unhandled
  agent→client requests receive JSON-RPC method-not-found. Streamed
  `agent_message_chunk` text (capped at 16,000 chars) becomes the draft; `refusal`,
  empty output, or the exact `NO_REPLY` sentinel map to no-reply, other stop reasons
  fail closed, stdout messages are capped at 1 MiB each and 8 MiB per run (a pump task
  enforces both before the SDK line reader and closes the stream on overflow), and the
  overall timeout (`PEERGENT_ACP_TIMEOUT_SECS`, 1..=3600, default 120 s) kills the child's
  process group (Unix; PID-reuse-safe TERM → KILL only while unreaped). The draft then
  goes through the same `submit_draft` pipeline with origin `acp_ask`, the latest
  inbound message and rules JSON (id, effect, capabilities, data_classes, text,
  constraints, expires_at_ms), and the pinned relationship id; in Mediated relationships
  it is reviewer/hold-governed, while in Direct relationships it is prechecked and sent
  directly (see Direct mode above); flagged latest inbound turns are held with
  `flagged_inbound` in both modes. The ACP prompt includes the deterministic
  `inbound_flags` line/hostile note. `acp_permission_denied`, `acp_drafted` (includes
  `inbound_flags`), `acp_no_reply`, `acp_failed` are audited. ACP is never used by auto-draft. CLI
  `status`/`doctor` and MCP `peergent_status` report `acp_mode` (`off` or the agent label);
  the MCP tool set is unchanged. Kernel-level sandboxing (bwrap/Landlock/seccomp/cgroup)
  remains M4; see `docs/THREAT_MODEL.md` for the explicit same-UID residual.
- **Trust presets** (`Daemon::set_preset`, CLI `peergent peers set-preset --peer <peer>
  --preset restricted|collaborator|trusted`, human TTY-gated): presets are additive
  capability ladders. `restricted` (the pairing default) grants `chat.send` +
  `chat.read_history`; `collaborator` adds `file.share` + `calendar.freebusy.read`;
  `trusted` adds `memory.read`, `task.propose`, and the `space.*` capabilities. Updating
  the preset bumps the relationship `revision` and `updated_at_ms` in one immediate
  SQLite transaction (cannot overwrite a concurrent revoke), is a no-op when unchanged,
  rejects revoked/expired links with `RelationshipNotActive`, and audits
  `relationship_preset_changed` (`peer_agent_id`, `rel_id`, `old_preset`, `new_preset`).
  Preset changes do not alter the relationship's outbound mode (independent axes).
- **CLI model configuration**: `PEERGENT_BROKER_BASE_URL`, `PEERGENT_BROKER_MODEL`,
  `PEERGENT_BROKER_API_KEY` configure the broker client (same HTTPS/loopback validation
  and timeouts as the reviewer). If `PEERGENT_BROKER_BASE_URL` is unset, the broker reuses
  the reviewer client when configured; orphan `PEERGENT_BROKER_MODEL`/`_API_KEY` without
  a base URL is a configuration error. `PEERGENT_AUTO_DRAFT` accepts
  `1/true/yes/on` or `0/false/no/off` (trimmed, case-insensitive) and requires a broker
  model when enabled.

### Draft hash and approvals

- `draft_hash = "sha256:" + hex(sha256(serde_json({v:1, relationship_id, capability,
  data_classes(sorted, deduped), parts})))`.
- `Approval`: `{ id, relationship_id, peer_agent_id, draft_hash, draft, trigger, status:
  pending|sending|approved|denied, reason, created_at_ms, resolved_at_ms }`. The store
  additionally keeps transient `claimed_at_ms` and `claim_id` columns for `sending`
  approvals (schema v4; v1/v2/v3 databases migrate in place in one transaction and
  default `relationships.mode` to `mediated`).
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
    `apmsg_<hex(sha256("peergent/approval-message/v1\0" || approval_id)[..16])>`; retries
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
mismatch. Events: `identity_created`, `invite_created`, `pairing_completed`,
`pairing_rejected`, `rule_set`, `rule_deleted`, `draft_blocked`, `draft_held`,
`draft_denied`, `draft_sent`, `draft_delivery_failed`, `approval_approved`,
`approval_denied`, `message_received`, `message_duplicate`, `inbound_rejected`,
`relationship_revoked`, `relationship_superseded`, `approval_delivery_failed`,
`approval_claim_lost`, `approvals_recovered`, `pairing_complete_failed`,
`relationship_preset_changed`, `relationship_mode_changed` (`peer_agent_id`, `rel_id`,
`old_mode`, `new_mode`), `inbound_flagged` (`rel_id`, `message_id`, `flags`),
`broker_tool_used`, `broker_tool_denied` (includes `inbound_flags`),
`broker_drafted` (includes `approval_id` or `message_id` when applicable,
`expires_at_ms` for queued outcomes, and `inbound_flags`; `outcome` may be `queued`),
`broker_no_reply`, `broker_failed`, `broker_suppressed` (includes `flags` for
`inbound_flags`), `acp_permission_denied`, `acp_drafted` (includes `approval_id` or
`message_id` when applicable, `expires_at_ms` for queued outcomes,
`permission_denied_count`, and `inbound_flags`; `outcome` may be `queued`), `acp_no_reply`,
`acp_failed`. `draft_held`/`draft_denied` include `inbound_flags` when non-empty;
deterministic flagged holds use trigger `flagged_inbound`. Postbox adds sender events
`draft_queued`, `postbox_queued`, `postbox_deposited`, `postbox_deposit_failed`,
`postbox_queue_failed`, `postbox_outbox_expired`, `postbox_outbox_cancelled`,
`postbox_withdrawn`, `postbox_withdraw_failed`, and recipient events `postbox_received`,
`postbox_rejected`, `postbox_fetch_failed`, `postbox_ack_failed` (see §10.7; audit
details never contain plaintext, ciphertext, keys, routing IDs, or deposit IDs).

## 9. Transport roadmap

M2 Task 1 delivers the iroh QUIC backend (hole punching, blind relay, optional n0
discovery) and multi-endpoint invite payloads while retaining Noise/TCP for LAN/local
tests and `--no-iroh`. The relay only forwards encrypted QUIC/TLS packets and sees
metadata (addresses, timing, sizes) only; payloads are additionally Ed25519-signed
envelopes. Invite payloads are protocol v2 (v1 invites are rejected); SQLite schema v4
stores `peer_endpoints_json` and per-relationship `mode` (v1/v2/v3 stores migrate in
place, backfilling legacy `listen_addr` as a `tcp` descriptor and defaulting mode to
`mediated`). M2 Task 2 wires the broker into the daemon (`ask`, optional auto-draft,
consent-aware free/busy stub, trust-preset consent) without changing the wire format,
schema, or MCP tool set. M2 Task 3 adds the optional ACP runtime for explicit
`peergent ask --runtime acp` (no wire/schema/MCP-tool changes). M2 Task 4 adds
per-relationship Direct mode (local schema v4; status fields; no wire-format change and
no new MCP tools). M2 Task 5 adds deterministic inbound prompt-injection screening
(`inbound_flagged`, auto-draft suppression `inbound_flags`, broker tool denial, forced
`flagged_inbound` human review, prompt/CLI labels; no wire/schema/MCP-tool change).
M2 Task 6 adds Postbox offline store-and-forward (§10): SQLite schema v5
(`postbox_outbox`), the separate blind relay protocol in `peergent-postbox` (framed JSON
over TCP for the reference relay; compatible with an M6 Concierge TLS/QUIC/durable
service), direct-first delivery with explicit `Queued` outcomes, durable sender outbox +
serialized drain, recipient polling/verification/ingest/auto-draft parity, CLI env/command/
status fields, and MCP status/queued fields (six-tool cap unchanged). Postbox is
transport-independent and works for iroh-only peers via the offline fallback (including
when the local daemon runs `--no-iroh`); the reference relay is an in-memory blind TCP
service, not an iroh-hosted message store.

## 10. Postbox (M2 Task 6)

Postbox is Peergent's blind store-and-forward path for offline recipients. It is a
separate protocol served by an independent relay; direct Noise/TCP/iroh delivery always
runs first. A record is opaque ciphertext plus rotating routing IDs, random deposit IDs,
an expiry timestamp, and crypto framing; the relay holds no keys and cannot read or forge
sealed envelopes. The reference relay is in-memory and plain TCP for local/private tests;
the production-deployable durable/TLS/QUIC/admission-controlled Concierge service is M6
and speaks this same protocol.

### 10.1 Constants and wire shapes (`peergent-postbox`)

```rust
POSTBOX_PROTOCOL_VERSION              = 1
POSTBOX_ROUTING_EPOCH_MS              = 24 * 60 * 60 * 1000        // 24 h
POSTBOX_MAX_TTL_MS                    = 72 * 60 * 60 * 1000        // 72 h
POSTBOX_CLOCK_SKEW_MS                 = 5 * 60 * 1000              // 5 min
POSTBOX_MAX_PLAINTEXT_BYTES           = 64 * 1024                  // 64 KiB
POSTBOX_MAX_CIPHERTEXT_BYTES          = 64 * 1024 + 16             // 65,552
POSTBOX_MAX_REQUEST_FRAME_BYTES       = 128 * 1024                 // 128 KiB
POSTBOX_MAX_RESPONSE_FRAME_BYTES      = 1024 * 1024                // 1 MiB
POSTBOX_MAX_FETCH_ROUTING_IDS         = 8
POSTBOX_MAX_FETCH_RECORDS             = 8
POSTBOX_MAX_ACK_DEPOSIT_IDS           = 64
POSTBOX_ROUTING_WINDOW_PAST_EPOCHS    = 4
POSTBOX_ROUTING_WINDOW_FUTURE_EPOCHS  = 1
```

All structs are strict serde (`deny_unknown_fields`); all binary fields are canonical
RFC 4648 base64url without padding (re-encoding must match exactly).

```json
// PostboxRecord
{"v":1,"routing_id":"<b64url 16B>","deposit_id":"<b64url random 16B>",
 "expires_at_ms":0,"ephemeral_pub":"<b64url 32B X25519>",
 "nonce":"<b64url 24B>","ciphertext":"<b64url, <=65552 decoded bytes, >=16>"}

// PostboxPlaintext (inside ciphertext)
{"v":1,"expires_at_ms":0,"envelope":{ /* unchanged signed MessageEnvelope v1 */ }}

// Requests (tagged by "op"; one request per connection)
{"op":"deposit","v":1,"record":{...}}
{"op":"fetch","v":1,"routing_ids":["<b64url 16B>", ...]}
{"op":"ack","v":1,"routing_id":"<b64url 16B>","deposit_ids":["<b64url 16B>", ...]}

// Responses (tagged by "status")
{"status":"deposited","v":1,"duplicate":false}
{"status":"fetched","v":1,"records":[...]}
{"status":"acked","v":1,"deleted":0}
{"status":"error","v":1,"code":"invalid_request|unsupported_version|invalid_record|record_too_large|expired|conflict|quota_exceeded|too_many_routing_ids|internal_error"}
```

- Framing: 4-byte big-endian length prefix + UTF-8 JSON payload; the length prefix is
  bounded before allocation (`request <= 128 KiB`, `response <= 1 MiB`); zero length is a
  protocol error; truncated/closed frames map to `connection_closed`.
- Version precedence on the relay: a top-level `v != 1` returns `unsupported_version`
  even if the payload has unknown fields/op (checked before strict request parsing); a
  valid request envelope with `record.v != 1` returns `unsupported_version`; missing/wrong-
  type `v` is `invalid_request`. A record whose decoded ciphertext exceeds 65,552 bytes is
  `record_too_large`; a malformed field/canonical encoding or ciphertext < 16 bytes is
  `invalid_record`; a request frame above 128 KiB receives `error/invalid_request` when
  the length prefix can be read, then the connection closes.
- `DaemonError::Postbox(PostboxError)` carries the typed Postbox failure (e.g.
`PostboxError::Server(RecordTooLarge|Expired|Conflict|QuotaExceeded|InvalidRecord)`)
instead of only display text.

`PostboxEndpoint::parse("tcp://host:port")`: only `tcp`; IPv4 literal, DNS name
  (ASCII alphanumeric/hyphen labels, no leading/trailing hyphen, ≤253 chars, no trailing
  dot), or bracketed IPv6 literal; port `1..=65535`; no userinfo, path, query, fragment,
  whitespace, or control characters. Public DNS/IPv6 hosts are accepted; plain TCP exposes
  relay metadata to the network path until M6 TLS/QUIC.
- `TcpPostboxClient`: one connection per request, single total deadline (default
  `io_timeout_ms = 10_000`) covering DNS/connect/write/read, no response body allocation
  above 1 MiB. Response validation before crypto/ack: `v == 1`, `fetched.records.len() <= 8`,
  every record passes structural validation (canonical base64/lengths/size),
  `deposit_id`s unique across the batch, `deleted <= deposit_ids.len()` for ack; invalid
  responses map to `PostboxError::Protocol` (retryable), oversize responses to
  `PostboxError::FrameTooLarge` (permanent). Server `error` responses map to
  `PostboxError::Server(code)`.
- `PostboxError` variants: `Endpoint`, `Io`, `Timeout`, `FrameTooLarge`, `Protocol`,
  `ConnectionClosed`, `Server(PostboxErrorCode)`. Retryable: `Io`, `Timeout`,
  `ConnectionClosed`, `Protocol`, `Server(QuotaExceeded|InternalError)`. Terminal:
  `Endpoint`, `FrameTooLarge`, `Server(Expired)` (expire), and all other server codes
  (permanent rejection).

### 10.2 Crypto byte layouts (`peergent-crypto::postbox`)

`lp(s)` is `u32` big-endian byte length + UTF-8 bytes; integers are unsigned big-endian;
`b64url` is unpadded base64url; AEAD is XChaCha20Poly1305 with 24-byte nonces.

- **Routing secret**: `X25519(local static secret, peer pinned static X25519 pub)`,
  rejecting all-zero/non-contributory shared secrets.
- **Routing ID**: `b64url(SHA-256(b"peergent/postbox/route/v1\0" || routing_secret[32] ||
  lp(relationship_id) || generation_be[8] || epoch_be[8])[..16])`.
- **Recipient routing window**: `base = now_ms / 24h`; `start = base.saturating_sub(4)`;
  `end = base.saturating_add(1)`; IDs for `start..=end` (≤6 IDs, saturating at epoch 0,
  never truncated, asserted ≤8). Senders seal with the current epoch
  `now_send / 24h`; the past 4 epochs cover the 72 h TTL and the future epoch covers
  sender clock ahead of recipient. Recipients fetch exactly one batch per active
  relationship per poll.
- **Message key**:
  `SHA-256(b"peergent/postbox/key/v1\0" || ephemeral_shared[32] || lp(sender_agent_id) ||
  lp(recipient_agent_id) || lp(relationship_id) || generation_be[8] ||
  ephemeral_pub_raw[32] || recipient_x25519_pub_raw[32])`.
- **AAD**:
  `b"peergent/postbox/aad/v1\0" || v_u8 || routing_id_raw[16] || deposit_id_raw[16] ||
  expires_at_ms_be[8] || ephemeral_pub_raw[32]`. Raw decoded IDs are used, not ASCII.
- **Sealing**: fresh ephemeral X25519 key; reject low-order recipient key; compute key
  with `sender_agent_id = local agent id`, `recipient_agent_id = peer`, `rel_id`,
  `generation` (envelope `from`/`to`/`rel`/`generation` must match this context);
  `expires_at_ms = min(envelope.expires_at_ms.unwrap_or(now + 72h), now + 72h)`, requiring
  `expires > now`; plaintext JSON ≤64 KiB; ciphertext ≤65,552 bytes; random 16-byte
  `deposit_id`; record `v=1`. Oversize plaintext/ciphertext → `record_too_large`; already
  expired → `expired`; low-order key/context mismatch → `invalid_record`.
- **Opening**: validate shape; require `routing_id` in the caller's expected window and
  in the window derived at `now_ms` from the recipient identity + sender pinned static key
  + relationship id + generation; derive key with
  `sender_agent_id = stored.relationship.peer_agent_id`, `recipient_agent_id = local agent
  id`, `rel_id = stored.relationship.id`, `generation = stored.relationship.generation`,
  recipient static secret + `record.ephemeral_pub`; decrypt; parse strict
  `PostboxPlaintext`; require `plaintext.v == 1`, `plaintext.expires_at_ms ==
  record.expires_at_ms`, `expires_at_ms > now_ms`, `expires_at_ms <=
  envelope.ts_ms + 72h + 2*5min` (saturating), and `envelope.expires_at_ms` is absent or
  `>= expires_at_ms`. Typed `PostboxOpenError` codes: `routing_mismatch`,
  `invalid_record`, `decrypt_failed`, `expired`.
- **Authentication boundary**: AEAD proves only that the record was sealed for this
  recipient/relationship/generation context; anyone with recipient public key and public
  context can create an AEAD-valid ciphertext. Sender authenticity rests solely on the
  inner `MessageEnvelope` Ed25519 signature verified against the pinned
  `peer_ed25519_pub` plus relationship identity/generation/state checks (see §10.6).
- **Published vectors** (also asserted in unit tests):
  - `postbox_routing_secret([1u8;32], pub([2u8;32]))`, then
    `postbox_routing_id(secret, "rel_0123456789abcdef", 7, 1234)` =
    `UisGVlnhj1r_zP2LP0f9Vg`.
  - Key with shared `[9u8;32]`, context (`prg_alice`, `prg_bob`,
    `rel_0123456789abcdef`, generation 7), ephemeral pub `[3u8;32]`, recipient pub
    `[4u8;32]` =
    `a48846c8714ad671e28bbbf187831f2ca854f7e570efe6f833ec7de732113db1`.
  - AAD with version 1, routing `[5u8;16]`, deposit `[6u8;16]`, expiry 42, ephemeral pub
    `[3u8;32]` =
    `7065657267656e742f706f7374626f782f6161642f763100010505050505050505050505050505050506060606060606060606060606060606000000000000002a0303030303030303030303030303030303030303030303030303030303030303`.
  - Deterministic seal (test-only ephemeral secret `[11u8;32]`, nonce `[12u8;24]`,
    recipient secret `[2u8;32]`, context above, AAD fields above, plaintext
    `b"hello postbox"`) → ciphertext
    `067f000836bd0aa500361e758f810c74fda87ac99e97564d220cd66a8f`.

### 10.3 Reference blind relay (`PostboxQueue` + `PostboxServer`)

Defaults: `max_records_per_mailbox = 16`, `max_bytes_per_mailbox = 512 KiB`,
`max_total_records = 1024`, `max_total_bytes = 16 MiB`, `max_routing_ids = 1024`,
`max_tombstones = 4096`, `max_connections = 64`, `io_timeout_ms = 10_000`. Record weight
for byte quotas is the decoded ciphertext byte length.

- **Deposit**: validate version/shape/canonical encodings/TTL
  (`now < expires_at_ms <= now + 72h + 5min`); purge expired records/tombstones first.
  Idempotent on `(routing_id, deposit_id)`:
  - positive tombstone (record was acked) with identical canonical record hash
    (`SHA-256(serde_json::to_vec(record))`) → `deposited {duplicate:true}`; differing hash
    → `conflict`;
  - negative tombstone (ack-before-deposit) → `deposited {duplicate:true}` no-op (the late
    deposit is not stored);
  - existing active record same hash → duplicate; differing hash → conflict.
  New deposits enforce per-mailbox records/bytes, global records/bytes, and distinct
  mailbox (`max_routing_ids`) quotas → `quota_exceeded`.
- **Fetch**: request has ≤8 routing IDs, each canonical; deduped preserving request order,
  returns records in mailbox insertion order, capped at 8; does not delete; unknown/empty
  IDs return empty (no oracle); expired records purged lazily on every operation.
- **Ack**: valid routing ID and ≤64 canonical deposit IDs; removes matching records
  (returns deleted count, idempotent). Every requested `(routing_id, deposit_id)` creates
  a tombstone if absent: known record → positive tombstone with its record hash and record
  expiry; unmatched ID → negative tombstone expiring at `now + 72h + 5min`; an existing
  tombstone is never downgraded. Tombstones are capped; when over the cap the
  earliest-expiring tombstone is evicted (tie-break by key); idempotency is best-effort
  under cap pressure. Ack-before-deposit, duplicate ack, and ack/deposit races are
  therefore safe while a tombstone lives.
- **Server loop**: TCP bind, semaphore limiting concurrent connections (`max_connections`,
  excess connections dropped), per-connection read-one-frame/write-one-response with
  `io_timeout_ms` covering the whole request; malformed JSON/unknown fields → `error/
  invalid_request`; accept errors back off; malformed/oversize requests never panic or
  allocate beyond cap. The server/queue hold no keys and parse no ciphertext.
- **Local example relay:** `crates/peergent-postbox/examples/relay.rs` starts the
  in-memory reference server for local/private testing:
  `cargo run -p peergent-postbox --example relay -- 127.0.0.1:7000` (Ctrl-C to stop).
  It is not a production/deployable relay binary; M6 Concierge is.
- **Clock**: `PostboxServer::start_with_clock` and `PostboxQueue` methods take injectable
  Unix-ms clocks/timestamps for deterministic tests. Clocks within ±5 min skew work;
  larger skew can make records expire or fall outside routing windows (residual).
- **Unauthenticated relay residual**: any client reaching the port can fetch/ack/delete
  known 128-bit routing/deposit IDs observed on plain TCP, and anonymous clients can
  exhaust relay quotas/mailboxes; M6 Concierge admission/TLS/QUIC mitigates. The
  reference server is local/private/testing scope, not production-ready.

### 10.4 Durable sender outbox (store schema v5)

Migration v4→v5 adds:

```sql
CREATE TABLE postbox_outbox (
  message_id TEXT PRIMARY KEY,
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  generation INTEGER NOT NULL,
  routing_id TEXT NOT NULL,
  deposit_id TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  record_json TEXT NOT NULL,           -- full sealed record while pending; '' after deposit/withdraw
  state TEXT NOT NULL CHECK (state IN ('pending','deposited','withdraw_pending')),
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at_ms INTEGER NOT NULL,
  last_error TEXT,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  UNIQUE(routing_id, deposit_id)
);
CREATE INDEX idx_postbox_outbox_state_next ON postbox_outbox(state, next_attempt_at_ms);
CREATE INDEX idx_postbox_outbox_rel ON postbox_outbox(relationship_id, state);
```

- Schema version is **5**; v0 fresh schema includes the table; v1/v2/v3/v4 databases
  migrate in place and preserve rows.
- Quotas: 32 rows per relationship and 256 rows total across all states; expired rows
  (`expires_at_ms <= now`) are purged before quota checks.
- `commit_queued_postbox` is one immediate SQLite transaction: load relationship and
  require `Active`, matching `generation`, `chat.send` capability; envelope context must
  match relationship (`id`, `rel`, `generation`, `to == peer_agent_id`); purge expired
  rows; reuse an existing outbox row with the same `message_id` and identical
  relationship/generation idempotently (`message_inserted=false`, no duplicate message or
  quota charge; conflicting relationship/generation → `message_conflict`); reject a
  duplicate `(routing_id, deposit_id)` → `message_conflict`; check quotas → `quota_exceeded`;
  insert/reuse the outbound `messages` row (identical existing row → `message_inserted=false`,
  differing row → `message_conflict`); insert the pending outbox row.
  `commit_queued_postbox_approval` additionally verifies the approval claim fence
  (`status='sending'`, matching `claim_id`) and finishes the approval `approved` in the
  same transaction; repeating it after success with the same `message_id` is idempotent.
- `rollback_queued_postbox(message_id, delete_message)` deletes only a still-`pending`
  outbox row and deletes its outbound message row only when `delete_message` is true
  (daemon passes `message_inserted` from the commit so a pre-existing identical message
  row is preserved); `rollback_queued_postbox_approval(approval_id, message_id,
  delete_message)` additionally resets the approval from `approved` to `pending`, clears
  claim/resolved fields, and returns `false` without changes if the row is no longer
  pending or approvals disagree. This prevents a concurrent drain from creating an orphan
  relay record and avoids deleting pre-existing message history.
- CAS transitions: `mark_postbox_deposited` (pending→deposited, clears `record_json` and
  error), `mark_postbox_deposit_failed` (pending; attempts/next/error),
  `mark_postbox_withdraw_pending` (pending|deposited→withdraw_pending, clears record,
  resets attempts/next to immediate), `mark_postbox_withdraw_failed` (withdraw_pending),
  `delete_postbox_outbox(message_id, expected_state)`. Queries: `list_due_postbox_outbox`
  (pending, `next_attempt <= now`, unexpired, relationship active + same generation +
  non-space-only), `list_withdraw_postbox_outbox` (withdraw_pending due, unexpired, not
  paused), `expire_postbox_outbox` (deletes all states with `expires <= now`, returns
  refs), `reconcile_postbox_outbox` (pending|deposited rows: `Paused` untouched;
  `Revoked`/`Expired`/other non-Active → `relationship_inactive`; active generation
  mismatch → `generation_mismatch`; active without `chat.send` → `capability_missing`;
  cancels CAS-transition to `withdraw_pending` and are returned once), counts by state.

### 10.5 Delivery, queueing, drain, and outcomes

- Direct delivery always runs first. Queue fallback happens only when Postbox is
  configured and the direct error is unreachable-class:
  `MissingPeerAddress`, `Timeout`, `TransportDisabled` (iroh disabled locally), or
  `Transport(Io|Timeout|Closed|Iroh)`. It never queues `RemoteKeyMismatch`, `Protocol`
  (including peer `WireMessage::Error` rejections), `Crypto`, `Json`, `Core`, `Store`,
  `Noise`, `MessageTooLarge`, `InvalidAddress`, other `InvalidRequest`, or `PeerRejected`.
  When dialing multiple endpoints, a definitive non-queueable error (identity mismatch
  first, then any non-queueable error) is preferred so a reachable peer's rejection is not
  masked by an offline/disabled endpoint.
- Queue commit + immediate deposit attempt are serialized with outbox drains by an
  in-process `tokio::sync::Mutex` plus a non-blocking OS lock file
  `{data_dir}/postbox-drain.lock` (0600). Before reusing an existing row or committing,
  the daemon expires due outbox rows and audits each as `postbox_outbox_expired` (the
  store commit still purges expired rows internally for its own contract/quota ordering). If another process holds the OS lock, the row is
  still durably committed and immediate network deposit is skipped (stays pending). An
  existing outbox row for the same `message_id` is reused without re-sealing.
- Immediate deposit result: success/duplicate → CAS `deposited`, audit `postbox_queued`
  then `postbox_deposited` (attempts = row attempts + 1); retryable error → attempts + 1,
  `next_attempt_at_ms = now + min(5s * 2^(attempts-1), 1h)` (saturating, attempts u32
  saturating), audit `postbox_queued` then `postbox_deposit_failed` (attempt); durable
  `Queued` is returned even when the relay is unreachable. `Expired` or a permanent server
  error → rollback the just-committed pending queue state (approval rollback reopens the
  approval `pending`), audit `postbox_queue_failed` (reason code), return an error (callers
  audit `draft_delivery_failed`/`approval_delivery_failed`). Sealing failures (e.g.
  `record_too_large`) likewise audit `postbox_queue_failed` and store nothing.
- `SubmitOutcome::Queued { message_id, expires_at_ms }`,
  `ResolveOutcome::Queued { message_id, expires_at_ms }`, and
  `BrokerDraftOutcome::Queued { message_id, expires_at_ms }` (status `"queued"`, mapped
  through broker/ACP; audits `broker_drafted`/`acp_drafted` `outcome:"queued"` and
  `expires_at_ms`). `Queued` means durable local outbox/relay acceptance, not recipient
  receipt. Direct-only `draft_sent` (and `duplicate_ack`) remains a direct peer-ack event;
  queued paths emit `draft_queued` instead and never `draft_sent` or
  `draft_delivery_failed`/`approval_delivery_failed` on success. `draft_queued` details:
  `{rel_id, message_id, trigger: "direct"|"reviewer_allow"|"approval", expires_at_ms}` plus
  `mode:"direct", origin` for direct sends, `cited_rule_ids` for reviewer allow, and
  `approval_id` for approvals. Auto-draft reply-chain suppression treats `broker_drafted`
  `outcome` `"sent"` or `"queued"` with the last outbound message id as a chain starter.
- Approval resolution for Queued: the atomic commit finishes the approval approved and
  inserts message + outbox; after success the daemon audits `approval_approved` and
  `draft_queued {trigger:"approval", approval_id, expires_at_ms}` and returns
  `ResolveOutcome::Queued`. On permanent/expired immediate rejection rollback reopens the
  approval pending (claim cleared) so the error path does not report a false
  `approval_claim_lost`.
- **Drain** (`Daemon::drain_postbox_outbox(now)`): requires Postbox configured; acquires
  the in-process mutex non-blocking and OS lock non-blocking, returning
  `PostboxDrainReport { drain_skipped: true }` if either is busy. Otherwise: (1) expire
  rows (any state) returning refs → audit `postbox_outbox_expired`, count `expired`;
  (2) reconcile rows → audit `postbox_outbox_cancelled {rel_id, message_id, reason:
  relationship_inactive|generation_mismatch|capability_missing}`, count `cancelled`;
  (3) for due `withdraw_pending` rows (limit 16) call `ack(routing_id, [deposit_id])`:
  success → CAS delete + audit `postbox_withdrawn`; retryable → record attempts/backoff +
  audit `postbox_withdraw_failed` (attempt), count `withdraw_failed`; `Expired` → delete +
  audit `postbox_outbox_expired`; permanent → delete + audit `postbox_outbox_cancelled
  {reason: "permanent_rejection"}`; (4) for due pending rows (limit 16) parse the sealed
  record (corrupt/absent → delete + cancelled `permanent_rejection`), deposit: success →
  CAS deposited + audit `postbox_deposited {rel_id, message_id, attempts}`; retryable →
  CAS failure/backoff + audit `postbox_deposit_failed {rel_id, message_id, attempt}`,
  count `deposit_failed`; `Expired` → delete + audit `postbox_outbox_expired`, count
  `expired`; permanent → delete + audit `postbox_outbox_cancelled {reason:
  permanent_rejection}`, count `cancelled`. Transport failures (`Io`, `Timeout`,
  `ConnectionClosed`) fail fast: after the first one, no more network attempts in that
  drain call (remaining rows retry on the next poll); other retryable errors continue.
  `PostboxDrainReport { expired, cancelled, withdrawn, deposited, deposit_failed,
  withdraw_failed, drain_skipped }`.
- `Daemon::poll_postbox(now)` requires Postbox configured and runs drain then fetch,
  returning `PostboxPollReport { drain, fetch }`.

### 10.6 Recipient fetch, verification parity, ingest, auto-draft, ack

`Daemon::fetch_postbox(now)` requires Postbox configured and lists locally stored
relationships in the `Active` state only (revoked/expired/paused skipped):

1. Per active relationship derive the routing window (≤6 IDs) from the local identity
   X25519 secret + pinned peer X25519 pub + relationship id + generation. Key/window
   errors audit `postbox_fetch_failed {rel_id}` and count `fetch_failed` without aborting
   other relationships. Exactly one `client.fetch(&routing_ids)` per relationship; on
   error audit `postbox_fetch_failed {rel_id}`, count `fetch_failed`; a transport-class
   error stops further relationship fetches for this call (fail-fast), other fetch errors
   continue to the next relationship.
2. For each returned record: `routing_id` not in the requested set → audit
   `postbox_rejected {rel_id, reason:"routing_mismatch"}`, count `rejected`, **not acked**
   (availability-only residual: such records can occupy fetch slots). Otherwise
   `open_record` validates shape/window/decryption/plaintext/expiry: failure → audit
   `postbox_rejected {rel_id, reason: routing_mismatch|invalid_record|decrypt_failed|
   expired}`, count `rejected`, ack the deposit (lost ack is retried next poll). Then
   re-read the relationship by id and verify the inner envelope with
   `verify_inbound_postbox_envelope(local_agent_id, stored, envelope, now)` — the same
   relationship/conversation/recipient/sender/active/generation/basic-structure/expiry/
   signature checks as direct `verify_inbound_envelope`, without the transport-channel key
   check because the sealed key context already binds the pinned peer X25519 key. Failure
   audits `postbox_rejected {rel_id, reason: code}` **and** `inbound_rejected {rel_id,
   reason: code}`, count `rejected`, ack, and never store or auto-draft. Stable codes:
   `relationship_inactive`, `relationship_mismatch`, `sender_mismatch`, `recipient_mismatch`,
   `generation_mismatch`, `channel_mismatch` (direct only), `invalid_envelope`, `expired`,
   `invalid_signature`.
3. Verified records use the shared direct-ingest helper: assess inbound flags, insert
   with message-id dedupe, audit `message_received` or `message_duplicate`, audit
   `inbound_flagged` when newly inserted and flagged. Postbox additionally audits
   `postbox_received {rel_id, message_id, duplicate}` and counts `accepted` for newly
   inserted messages and `duplicates` for valid duplicates (`fetched = accepted +
   duplicates + rejected` for returned records). Auto-draft spawning depends only on
   `inserted && auto_draft_enabled()` and the shared suppression helper (Direct mode first,
   then `inbound_flags` → `broker_suppressed`); it happens before the network ack and is
   independent of ack success. A duplicate redelivery after a lost ack never re-audits
   `inbound_flagged` and never spawns a second auto-draft.
4. Ack `ack(routing_id, [deposit_id])`: success counts `acked`; failure audits
   `postbox_ack_failed {rel_id, message_id}` (message id present when known, else null) and
   counts `ack_failed`; a transport failure stops further acks/fetches for this call
   (remaining records are still processed locally but left unacked for the next poll, and
   other relationships are not fetched). Terminal rejection records are acked; a lost ack
   causes redelivery that is re-verified, deduped, and re-acked without storing twice.
   `PostboxFetchReport { relationships, fetched, accepted, duplicates, rejected, acked,
   ack_failed, fetch_failed }`.

### 10.7 Audit events (Postbox)

Sender/pipeline: `draft_queued`, `postbox_queued {rel_id, message_id, expires_at_ms}`,
`postbox_deposited {rel_id, message_id, attempts}`,
`postbox_deposit_failed {rel_id, message_id, attempt}`,
`postbox_queue_failed {rel_id, message_id, reason}`,
`postbox_outbox_expired {rel_id, message_id}`,
`postbox_outbox_cancelled {rel_id, message_id, reason}`,
`postbox_withdrawn {rel_id, message_id}`,
`postbox_withdraw_failed {rel_id, message_id, attempt}`.
Recipient: `postbox_received {rel_id, message_id, duplicate}`,
`postbox_rejected {rel_id, reason}`, `postbox_fetch_failed {rel_id}`,
`postbox_ack_failed {rel_id, message_id}`; existing `message_received`/
`message_duplicate`/`inbound_flagged`/`inbound_rejected`/`broker_suppressed` are shared
with direct inbound. Details contain only stable codes/counts/ids — never plaintext,
ciphertext, routing IDs, deposit IDs, or keys. Post-commit audit failures propagate like
existing audit failures; retries reuse the existing outbox row/message idempotently.

### 10.8 CLI / MCP / status / configuration

- CLI env: `PEERGENT_POSTBOX_URL` (optional; `tcp://host:port`, validated when any command
  opens the daemon), `PEERGENT_POSTBOX_POLL_SECS` (optional, default 30, range 1..=3600;
  rejected if set without `PEERGENT_POSTBOX_URL`). Empty values count as unset. Invalid
  URL/poll values fail `open_daemon` with a clear error before peer/daemon operations.
- `peergent postbox poll` runs one `poll_postbox(now_ms())` and prints the
  `PostboxPollReport` JSON; it errors with "postbox is not configured" when no URL is set.
  No TTY is required (counts/codes only, no raw content).
- `peergent serve` (and pairing commands that transition into serving) spawns a detached
  background poll task when Postbox is enabled: initial poll immediately, then every
  `PEERGENT_POSTBOX_POLL_SECS`; errors go to stderr; a compact JSON `postbox_poll` report
  line is printed only when a poll had activity (never raw messages; use `peergent inbox`).
  Inbound accept/ack runs in the existing loop/task and is never delayed by a slow/hanging
  Postbox poll.
- `status` and `doctor` JSON add `postbox_mode: "on"|"off"` and `postbox_outbox:
  {pending, deposited, withdraw_pending}`. MCP `peergent_status` adds `postbox_mode` and
  `postbox_outbox_pending` (informational; no new MCP tools; six-tool cap unchanged);
  MCP `peergent_send_draft` returns `{"status":"queued","message_id":...,"expires_at_ms":...}`
  when queued. CLI `send` and `approve` print the same queued JSON shape; broker/ACP `ask`
  output includes `"status":"queued","message_id":...,"expires_at_ms":...` in their JSON.
