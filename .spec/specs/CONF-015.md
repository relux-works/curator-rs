<!-- axiloom-spec-sync: key=CONF-015 type=conformance state=accepted rev_no=7 rev_id=rev_he32h7gzjho4qqtrbknw7k6jju -->

> **Key:** `CONF-015` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r7` (`rev_he32h7gzjho4qqtrbknw7k6jju`)
> **Grounded On:** [SPEC-021](./SPEC-021.md), [SPEC-023](./SPEC-023.md), [SPEC-024](./SPEC-024.md)

# CONF-015: Curator Parity Conformance, d617 Byte-Identical Compose Render, Managed-Home Seeds, Built-In MCP S4, Explicit Workspace Pre-Trust (HW-ENV-010) & Black-Box E2E Suite (SPEC-006, SPEC-024)

## 1. Abstract, Scope & Non-Goals
This executable conformance suite verifies every rule in `SPEC-024` (`HW-PARITY-001..008`) and `SPEC-006` `HW-ENV-010` (Explicit Path-Scoped Managed-Home Workspace Pre-Trust) across `haligward-core`, `haligward-wire`, `haligward-shell`, `haligward-cli`, `haligward-configurator`, `haligward-conformance`, and `lean/HaligwardCore`:
1. **`P0-1` Seeds & Credential Passthrough:** Real symlink verification (never copied), `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true`, Kimi credential links (`KIMI_CODE_HOME`), Codex Seed C stripping `[mcp_servers]`/`trust` + marker `v7`, Claude `.claude.json` trust seed + `claude-seed-repair`, marker `passthrough`/`seeds` populated, and `managed_spec` provider override.
2. **`P0-2` Compose E2 & `d617` Byte-Identity:** `validate_module_bytes` (UTF-8, CR, trailing LF), per-harness `environments` filtering, transitive `class: "system"` blocking vs `transitive_system_modules` opt-in, `"---\n\n## Context: <name> <version>\n"` chapter parts, and pinned byte-identical render vectors in `conformance/vectors/d617-meta-keeper.json`.
3. **`P0-3` Signature Format Parity:** Permissive mode with `!require_signers && signers.is_empty()` admits PGP-signed commits cleanly; hardened/signers-configured mode refuses non-SSH signatures with `unsupported_signature_format` (`Close`).
4. **`P0-4` Config Honesty & `audit.revocations`:** Unsupported active knobs fail closed in `validate_config`; `audit.revocations` blocks matching content-hash/commit/source-glob packages across context/skill/MCP installs, `skill exec`, and `env resolve`/`launch`.
5. **`P1-1`..`P1-10` & `P2`:** Built-in 4-harness MCP writers + `mcp_package_allowlist` + S4 `FORBIDDEN_MCP_ENV_NAMES`; semver `range`/`latest` resolution pinned to commit; permissive `KindPath` `state_sha256` (refused hardened); permissive empty `allowed_sources` (refused hardened); all 4 weights diagnostics; marker `v3`/`v7` (never writing `v4`); provider-free `env resolve --format shell|env`; `dependencies.skills` explicit refusal; exit-code classification + sanitized git stderr; `status --check` non-zero on drift; `"commands": []` accepted; Gate 4 `SPEC-028` `HW-PRESET-007` ceilings (`production <= 25,800`, `tests <= 17,000`, `grand_total <= 42,800`), `strip-boundary == 0`, Lean 4 `0 sorry`.
6. **`HW-ENV-010` Explicit Path-Scoped Managed-Home Workspace Pre-Trust:** Canonical `realpath` validation failing closed (`path_escape_refused`, exit `4`) on `/`, `$HOME`, `$HOME` ancestors, state/managed roots, broad OS roots, non-directories, `..`, leaf symlinks, and intermediate symlinks; atomic `0o600` key-preserving single-path pre-trust in `.claude.json` (`claude_code`) and `config.toml` (`codex_cli`); unapproved siblings remain untrusted; `--dry-run` validates without mutating disk.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

## 2. Terminology & Numbered Rule Inventory
- `CONF-015-01` (`decided`): `P0-1` managed-home seeds & symlink-only credential passthrough pass positive + negative E2E across all 4 harnesses.
- `CONF-015-02` (`decided`): `P0-2` compose E2 security and `d617` byte-identical per-harness render vectors pass 100%.
- `CONF-015-03` (`decided`): `P0-3` permissive PGP/x509 commit install passes while active-signer/hardened non-SSH fails closed with `unsupported_signature_format`.
- `CONF-015-04` (`decided`): `P0-4` active no-op config knobs fail closed and `audit.revocations` blocks revoked packages across install, `skill exec`, and `env resolve`/`launch`.
- `CONF-015-05` (`decided`): `P1-1`..`P1-10` & `P2` black-box CLI E2E and `dir053-parity.json` conformance vectors pass 100% on `<alias>` alongside all 4 `rust-test` lanes (`lint`, `test`, `security`, `proof`).
- `CONF-015-06` (`decided`): `SPEC-006` `HW-ENV-010` `workspace_pre_trust` conformance vectors, `homes_mcp_seeds.rs` tests, and black-box `e2e_cli.rs` tests pass 100% for both positive (single canonical dir trusted, existing keys preserved, idempotent, `0o600`, zero drift) and negative (unapproved sibling, `/`, `$HOME`, non-dir, `..`, leaf/intermediate symlink escape, corrupt/sealed TOML/JSON) controls.

## 3. State Machine & Test Layout
- `conformance/vectors/d617-meta-keeper.json`: pinned byte-identical `compose_render` vectors (`HW-PARITY-002`).
- `conformance/vectors/dir053-parity.json` & `crates/haligward-conformance/tests/conf015.rs`: executable vectors for `SPEC-024` and `SPEC-006` `HW-ENV-010` (`workspace_pre_trust`).
- `crates/haligward-shell/tests/homes_mcp_seeds.rs`, `e2e_cli.rs`, `profile_homes.rs`, and `crates/haligward-cli/tests/cli_contracts.rs`: unit, integration, and real binary black-box E2E tests.

## 4. Runner Contract & Pass Criteria
- Executed by `TOOL-006` (`rust-test --remote <alias> --ssh-forward-agent --format compact lint|test|security|proof`): all 4 lanes EXIT 0, Lean 4 `0 sorry` & standard axioms only, `CONF-013` Gate 4 `SPEC-028` `HW-PRESET-007` ceilings (`production <= 25,800`, `tests <= 17,000`, `grand_total <= 42,800`), `strip-boundary == 0`.

## 5. Honest Threat Model & Negative Controls
- Every security invariant (symlink-only creds, transitive `system` module isolation, S4 forbidden MCP env names, revocation blocking, hardened empty allowlist & unsigned local refusal, non-SSH refusal under active signers, and `HW-ENV-010` single-canonical-path workspace pre-trust refusing `/`, `$HOME`, non-dir, and symlink escapes) MUST have paired positive and negative regression tests.

## 6. Conformance Traceability Matrix
| Rule | Verification Suite |
|---|---|
| `HW-PARITY-001` | `homes.rs` tests, `homes_mcp_seeds.rs`, `profile_homes.rs`, `e2e_cli.rs` |
| `HW-PARITY-002` | `d617-meta-keeper.json` (`compose_render`), `contracts.rs`, `e2e_cli.rs` |
| `HW-PARITY-003` | `profile_homes.rs`, `e2e_cli.rs` (PGP commit permissive vs hardened) |
| `HW-PARITY-004` | `contracts.rs`, `profile_homes.rs`, `e2e_cli.rs`, `dir053-parity.json` |
| `HW-PARITY-005` | `homes_mcp_seeds.rs`, `profile_homes.rs`, `e2e_cli.rs`, `dir053-parity.json` (4-harness MCP + S4) |
| `HW-PARITY-006` | `profile_homes.rs`, `e2e_cli.rs`, `dir053-parity.json` (semver, KindPath, empty allowlist, 4 weights diags, dependencies.skills) |
| `HW-PARITY-007` | `cli_contracts.rs`, `e2e_cli.rs`, `dir053-parity.json` (v3/v7, env resolve, exit codes, --check, commands:[]) |
| `HW-PARITY-008` | `conf013.rs` Gate 4 (`SPEC-028` `HW-PRESET-007` ceilings (`production <= 25,800`, `tests <= 17,000`, `grand_total <= 42,800`), `strip-boundary == 0`) |
| `HW-ENV-010` | `homes_mcp_seeds.rs`, `e2e_cli.rs`, `dir053-parity.json` (`workspace_pre_trust`), `conf015.rs` |
