# M4 Phase 4 — Fuzz, Seeded-Malformed, Chaos, and Supply-Chain Evidence

**Date:** 2026-12-30 (UTC)
**Branch:** `m4-security-hardening` (base `04a179a`; uncommitted Phase 4 working tree at
time of capture)
**Environment:** macOS local host; `rustc 1.96.1` / `cargo 1.96.1`; nightly
`cargo 1.98.0-nightly` for `cargo-fuzz`; `cargo-deny 0.22.3`.
**Scope:** local, synthetic, reproducible evidence only. No external audit, no production
traffic, no real credentials. This document records what was actually executed and what
is explicitly **not** claimed.

## 1. Supply chain — rusqlite / SQLite advisory closure

- `rusqlite` upgraded `0.32.1 -> 0.44.0`; bundled `libsqlite3-sys 0.41.0` (SQLite
  3.55.0). `crates/peergent-store/tests/sqlite_version.rs` asserts the runtime
  `sqlite_version()` is `>= 3.54.0`.
- Motivation: bundled SQLite advisory `RUSTSEC-2026-0459` (present in the prior 3.46.0
  bundle). The lockfile no longer resolves a vulnerable SQLite. `deny.toml` has an empty
  advisory ignore list (no ignores).
- `cargo deny check` result: exit 0 (`advisories ok, bans ok, licenses ok, sources ok`).
  `deny.toml` allowlists explicit permissive licenses, denies wildcard dependencies
  (workspace path crates carry explicit `version = "0.1.0-alpha.3"`), and allows only
  crates.io sources.
- CI: `.github/workflows/ci.yml` adds a `supply-chain` job running
  `cargo install cargo-deny --version 0.22.3 --locked` then `cargo deny check`.
- **Scope/limits:** `cargo deny` checks the workspace `Cargo.lock`. The workspace-excluded
  local-only `fuzz/Cargo.lock` and the frontend `web/bun.lock` are separate dependency
  inputs and are **not** claimed to be covered by this gate. No SBOM is produced.

## 2. Fuzz targets (libFuzzer, 60 s each, zero crashes)

New targets added under `fuzz/fuzz_targets/`:

| Target | Harness entry point | Executed units (60 s) | Avg exec/s | New corpus units | Result |
|---|---|---:|---:|---:|---|
| `sealed_envelope` | `peergent_crypto::validate_sealed_envelope` (pre-KDF format/params/base64/bounds) | 1,303,242 | 21,364 | 3,012 | DONE, 0 crashes / 0 artifacts |
| `connector_frame` | `peergent_connector::protocol::{read_frame, Request::from_value, Response::from_value}` | 640,778 | 10,504 | 2,583 | DONE, 0 crashes / 0 artifacts |
| `calendar_response` | `peergent_connector::backend::parse_freebusy_response_body` | 640,023 | 10,492 | 2,640 | DONE, 0 crashes / 0 artifacts |
| `endpoint_url` | `peergent_connector::validate_endpoint_url` | 653,336 | 10,710 | 1,936 | DONE, 0 crashes / 0 artifacts |

Commands (per target):

```
cargo +nightly fuzz build
cargo +nightly fuzz run <target> -- -max_total_time=60 -print_final_stats=1
```

`fuzz/Cargo.toml` adds `peergent-connector` and the four targets. `fuzz/artifacts/` is
empty; `fuzz/corpus/` is git-ignored (local corpus grows across runs). Postbox already
had `postbox_plaintext`; no separate Postbox protocol fuzz target was added (the sync
protocol decoder is private/serde-only), so Postbox parsing is covered by the seeded loop
in §3. Pre-existing fuzz targets were not re-run for this phase and are not claimed here.

## 3. Always-on seeded malformed / corruption loops (no new crates)

Deterministic xorshift loops and fixed malformed vectors run in ordinary `cargo test`:

- `crates/peergent-crypto/tests/sealed_contract.rs::validate_sealed_envelope_matches_pre_kdf_checks_without_running_argon2`:
  valid roundtrip, mutated pinned KDF params/format/version/kdf/unknown field all fail
  `InvalidSealed` in <100 ms without Argon2, empty/truncated/malformed/oversize rejected.
- `crates/peergent-connector/tests/connector_malformed.rs`: 512 random frames plus
  length-prefixed garbage through `read_frame`; mutated/truncated valid `Request` JSON
  and unknown-field rejection; valid `Response` with unknown field / `>256` slots
  rejected; 512 random provider bodies plus unknown fields/degenerate slots/1025 raw
  slots rejected, and empty body keeps closed `ProviderBadResponse`; 13 bad endpoint
  URLs and 256 random URL strings rejected/never panic.
- `crates/peergent-postbox/tests/protocol_seal.rs::seeded_malformed_postbox_request_response_and_record_never_panic`:
  400 random/mutated/truncated `PostboxRequest`, `PostboxResponse`, `PostboxRecord`
  bodies + `validate_record_shape`/`validate_request` never panic (alongside the
  pre-existing `seeded_malformed_plaintext_json_never_panics`).
- `crates/peergent-connector/tests/connector_chaos.rs`: truncated vault, corrupt catalog
  JSON, truncated catalog, failed sync leaves catalog untouched, repair by sync.
- `crates/peergent-store/tests/m4_phase4_chaos.rs`: truncated/garbage SQLite files fail
  both `Store::open` and `Store::open_read_only`; unwritable parent leaves no files;
  future `user_version = 99` rejected by both opens without byte changes; original DB
  still opens read-only and `verify_audit_chain()` passes.

## 4. Chaos / degraded-environment tests

| Scenario | Test | Observed behavior |
|---|---|---|
| Vault truncated mid-file | `connector_chaos::truncated_and_corrupt_vault_catalog_fail_closed_without_partial_catalog` | `list_accounts`/`read_catalog`/`sync_catalog` error closed; catalog state reports `Stale`/`Corrupt` (never fresh); catalog bytes unchanged on failed sync. |
| Catalog corrupt JSON / truncated | same | `read_catalog` errors, state `Corrupt`, `sync_catalog` rebuilds from vault; truncated catalog repaired by sync. |
| Connectors dir unwritable (`0500`) | `connector_chaos::unwritable_connectors_dir_fails_closed_without_temp_or_secret_leak` (skips if `getuid() == 0`) | `link_account` and `revoke_account` fail closed; vault/catalog unchanged; no `.tmp-*` leftovers; no canary secret in any remaining file; after restoring mode vault decrypts. |
| Worker stale run dir after dead PID | `crates/peergent-cli/tests/connectors.rs::connector_cli_link_check_worker_reload_and_revoke_flow` | Pre-created dead-PID `connectors/r-1999999999-deadbeef` dir with seed file is swept on next `WorkerCalendar::ping`; worker responds. |
| Store truncated (header and mid-file) / garbage file | `m4_phase4_chaos::truncated_or_corrupt_sqlite_files_fail_closed_on_both_opens` | Both writable and read-only opens fail; valid DB reopens read-only with audit chain verifying 2 entries. |
| Store parent dir unwritable (`0500`) | `m4_phase4_chaos::unwritable_parent_directory_fails_closed_for_new_store` (skips if euid 0) | `Store::open` errors; no files left in directory. |
| Future schema `user_version = 99` | `m4_phase4_chaos::future_schema_version_is_rejected_by_both_opens_without_modification` | Both opens reject; DB bytes unchanged (no downgrade/partial migration). |
| v11 fixture -> v12 migration + reverse shape | `m4_phase4_store::v11_fixture_migrates_with_rows_preserved_and_reverse_shape_is_guarded` (plus `fresh_v12_shape_read_only_and_missing_column_are_closed`) | Connector and quick-reply rows preserved with NULL migrated `turn_message_id`; exact v12/epoch 5; missing v12 column shape rejected closed. |
| Taint/turn transactional fences (sequential) | `m4_phase4_store::consume_checks_flags_latch_and_turn_atomically_before_incrementing`, `quick_reply_reserve_and_queue_fences_hold_rule_of_two_and_stale_turns`, `reserve_and_queue_commit_hold_tainted_and_turn_changed_without_consuming`, `queued_template_drain_fences_tainted_and_rule_of_two_without_deposit` | Denied/hold outcomes (`HeldTainted`, `TaintedHold`, `TurnChanged`, `RuleOfTwoHold`) consume no extra use and deposit nothing; queued drafts cancelled to `WithdrawPending` with quick-reply use `failed`. |
| Concurrent read vs template reserve/commit | `m4_phase4_store::concurrent_read_vs_template_reserve_and_commit_never_autosends_without_hold` (two connections, barrier, 12 iterations) | Completed read always recorded; if commit wins the race, drain returns `RuleOfTwoHold`; if read completes first, reserve/commit returns `HeldRuleOfTwo` or `Rejected(QuickReplyUnavailable(RuleOfTwoHold))`; never an unheld auto-send. |
| Corrupt persisted flags JSON / missing flags row | `m4_phase4_store::latest_inbound_uses_rowid_order_and_missing_flags_is_corrupt` | Both missing row and invalid `flags_json` fail closed `Corrupt` on `latest_inbound_state`, `latest_inbound_flags`, `inbound_message_flags`; rowid ordering wins over timestamp rollback. |
| Approval taint link snapshot | `m4_phase4_store::approval_taint_links_snapshot_source_turn_and_ignore_other_triggers`; `taint_flow::{tied_flagged_inbound_approval_clears_latch_after_exact_send,flagged_hold_for_older_turn_never_clears_newer_latch}` | Only a `flagged_inbound` hold linked to the current latch's flagged message clears it; an older-turn hold created after a newer latch keeps the newer latch. |

**Explicit non-claims:** no disk-full/`ENOSPC` injection, no power-loss/crash-consistency
testing, no SQLite WAL-corruption injection beyond file truncation/garbage, no fault
injection during migration transaction commit, no cross-platform chaos runs (macOS local
only), and no adversarial network-partition/relay tests beyond those already in the
transport suites. Tests gated on filesystem permissions self-skip when running as root
rather than claiming coverage.

## 5. Reproduce

```
cargo test -p peergent-crypto --test sealed_contract
cargo test -p peergent-connector --test connector_malformed --test connector_chaos
cargo test -p peergent-postbox --test protocol_seal
cargo test -p peergent-store --test m4_phase4_chaos --test m4_phase4_store
cargo test -p peergent-cli --test connectors
cargo deny check
cargo +nightly fuzz build
for t in sealed_envelope connector_frame calendar_response endpoint_url; do
  cargo +nightly fuzz run "$t" -- -max_total_time=60 -print_final_stats=1
done
```
