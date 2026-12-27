# tensord → Peergent rename plan

Status: approved ("gas, lakukan yang terbaik") after name research; executed as a separate
chore before M2 Task 4. This is a breaking namespace rename performed while the project is
pre-release (`v0.1.0-alpha.1`, never published to crates.io/npm/PyPI), so there is no
migration shim and no dual-name compatibility.

## Decisions

- **Name**: **Peergent** (Peer + Agent). Casing: `Peergent` in prose, `peergent` for
  crates/binary/commands, `PEERGENT_*` for environment variables. Tagline, category and
  trust line are unchanged. README/spec keep short "(formerly tensord)" historical notes.
- **Why Peergent over Instagent**: crates.io/npm/PyPI names are free for both; Peergent
  domains (.com/.ai/.dev/.io/.org/.app) appear unregistered, no active AI-agent product
  uses the exact spelling (only an empty GitHub user/repo; near-neighbour "Peargent" is a
  different-spelling Python framework); Instagent is crowded (15+ GitHub repos, commercial
  InstaAgent/Instagent products, arXiv paper, parked instagent.com/.ai, "Insta-" trademark
  proximity).
- **Crates / binary**: directories and packages `peergent-core`, `peergent-crypto`,
  `peergent-store`, `peergent-transport`, `peergent-llm`, `peergent-acp`, `peergent`,
  `peergent-mcp`, `peergent-cli`, `peergent-acp-mock` (internal, `publish = false`);
  binary `peergent`; repository `https://github.com/mavec-ai/peergent`.
- **Namespaced identifiers (breaking, no compatibility with tensord alpha.1)**:
  - agent id prefix `td_` → `prg_` (`prg_` + 26 base32 chars = 30 chars; was 29);
  - invite prefix `tsd1.` → `prg1.`, deep link `tensord://pair#...` →
    `peergent://pair#...`; signed invite payload `v = 2` unchanged (structure unchanged);
  - domain separation: `tensord/sig/v1` → `peergent/sig/v1`, `tensord/sas/v1` →
    `peergent/sas/v1`, `tensord/pair/open/v2` → `peergent/pair/open/v2`,
    `tensord/pair/confirm/v2` → `peergent/pair/confirm/v2`,
    `tensord/iroh/channel-binding/v1` → `peergent/iroh/channel-binding/v1` (label and
    `\0`-suffixed domain), `tensord/iroh/v1` → `peergent/iroh/v1` (context), ALPN
    `tensord/transport/1` → `peergent/transport/1`,
    `tensord/approval-message/v1` → `peergent/approval-message/v1`;
  - keystore AAD domain `tensord-keystore-v1|...` → `peergent-keystore-v1|...`;
  - env vars `TENSORD_*` → `PEERGENT_*` (PASSPHRASE, DATA_DIR, REVIEWER_*, BROKER_*,
    AUTO_DRAFT, ACP_AGENT, ACP_COMMAND, ACP_TIMEOUT_SECS); default data dir
    `~/.tensord` → `~/.peergent`; SQLite file `tensord.sqlite` → `peergent.sqlite`;
    MCP server name `tensord` → `peergent`, tools `tensord_*` → `peergent_*`;
    integrations wrapper `tensord-mcp-wrapper.sh` → `peergent-mcp-wrapper.sh` (OS keychain
    service `peergent`);
  - ACP harness env scrubbing strips `PEERGENT_*`/`PEERGENT` **and** legacy
    `TENSORD_*`/`TENSORD` case-insensitively (legacy names scrub-only; no `TENSORD_*`
    variable is read anywhere).
- **Version**: workspace version `0.1.0-alpha.1` → `0.2.0-alpha.1` (rename + M2 Tasks
  1–3 bundled; M1 tag `v0.1.0-alpha.1` remains historical under the former name). After
  push + green CI, tag `v0.2.0-alpha.1`.
- **GitHub**: rename repo `mavec-ai/tensord` → `mavec-ai/peergent` (GitHub redirects old
  URLs), update local remote, push `main` and the tag.
- **Local workspace**: rename folder `/Users/deni/projects/tensord` →
  `/Users/deni/projects/peergent` at the end; rename ignored ledger directory to
  `.superpowers/sdd/2026-12-27-peergent-m1`.
- **History**: historical spec/plan files are renamed and updated to Peergent; the
  `[0.1.0-alpha.1]` CHANGELOG entry is kept truthful under the former name tensord (body
  unchanged, annotated). No other `tensord` / `TENSORD` / `Tensord` / `tsd1` / `td_`
  references remain outside deliberate historical/formerly notes.

## Steps

- [x] **Step 1:** Confirm clean tree and green baseline (`cargo test --workspace` count
  175).
- [x] **Step 2:** `git mv` crate directories, integration wrapper, spec/plan files to
  `peergent` names; rename ignored ledger dir.
- [x] **Step 3:** Mechanical replacements across tracked text files (excluding
  `CHANGELOG.md`, handled manually): `TENSORD`→`PEERGENT`, `Tensord`→`Peergent`,
  `tensord`→`peergent`, `tsd1`→`prg1`, agent-id prefix `(?<![A-Za-z0-9_])td_`→`prg_`,
  keeping unrelated words intact. Update `agent_id_for` doc/format and length assertions
  (crypto `4 + 26`, CLI 30); invite prefix constant `prg1`; scheme prefix
  `peergent://pair#`.
- [x] **Step 4:** Version bump (`Cargo.toml` 0.2.0-alpha.1; MCP/server/CLI inherit);
  regenerate `Cargo.lock`; update crate descriptions/authors.
- [x] **Step 5:** Manual docs pass: README (name/status/old→new map/formerly
  note/version/test count/links), CHANGELOG (new `[0.2.0-alpha.1]` section with rename
  details incl. keystore AAD/keychain/legacy env scrub, M2 Task sections demoted under
  it, `[0.1.0-alpha.1]` body restored as tensord + note, rename plan referenced),
  PROTOCOL (names/domains/prefix/agent-id length/incompatibility note/legacy scrub),
  THREAT_MODEL, ROADMAP (current state, next M2 Task 4), ADAPTERS, binding design spec
  status, integrations (wrapper file name, configs), SECURITY (scope/non-promises
  refreshed for M2 Tasks 1–3), CONTRIBUTING, repo URLs, historical M1 plan `tensordd`
  working-name artifact fixed.
- [x] **Step 6:** Full verification: grep for remaining old tokens (`tensord`, `TENSORD`,
  `Tensord`, `tsd1`, boundary `td_`, old paths/URLs only deliberate history),
  `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace` debug and release, release build, CLI smoke as `peergent`
  (`--version`, `init` default `~/.peergent` dir 0700 / `peergent.sqlite`, agent id
  `prg_` length 30, `status` `acp_mode`/`broker_mode`, old `TENSORD_PASSPHRASE` ignored,
  `mcp` stdio initialize serverInfo `peergent` + six `peergent_*` tools), ACP mock tests
  stable.
- [x] **Step 7:** Independent review subagent over the rename diff; fix findings
  (implemented: legacy `TENSORD_*` scrub-only removal, legacy invite rejection tests,
  keystore AAD/keychain docs, SECURITY non-promises, README wording, plan rewrite,
  M1-plan artifact); focused re-review; re-verify.
- [x] **Step 8:** Commit `chore(rename): rename project from tensord to Peergent` (6ff8bdf);
  `gh repo rename peergent --repo mavec-ai/tensord --yes`; update local remote to
  `https://github.com/mavec-ai/peergent.git`; push `main`; wait CI green on ubuntu +
  macOS; tag `v0.2.0-alpha.1` and push tag; rename local folder; update ledger; report.

## Self-review checklist

- No missed identifiers: grep for `tensord`, `TENSORD`, `Tensord`, `tsd1`, boundary
  `(?<![A-Za-z0-9_])td_`, `github.com/mavec-ai/tensord`, `~/.tensord`, `.tensord`,
  `tensord://`; only historical/formerly/tensord-scrub mentions allowed.
- Namespace consistency: constants in `peergent-crypto` (`prg_`, `prg1`,
  `peergent://pair#`, `peergent/sig/v1`, `peergent/sas/v1`,
  `peergent-keystore-v1|...`), `peergent-transport` (`peergent/transport/1`, channel
  binding label/context/domain), `peergent` daemon (`peergent/pair/{open,confirm}/v2`,
  `peergent/approval-message/v1`), ACP env scrub (`PEERGENT_*`/`PEERGENT` plus legacy
  `TENSORD_*`/`TENSORD`, case-insensitive), MCP names `peergent_*`.
- Version alignment: workspace/Cargo.lock/README/ROADMAP/CHANGELOG/spec all
  `0.2.0-alpha.1`; old tag history untouched; `[0.1.0-alpha.1]` changelog body identical
  to its original release text.
- Tests not weakened (assertions updated for new prefix/length/names; legacy invite
  rejection explicitly tested; env-scrub probe covers case variants and legacy names).
- No dual-env/legacy-name fallback that could leak secrets or keep old namespace alive.
