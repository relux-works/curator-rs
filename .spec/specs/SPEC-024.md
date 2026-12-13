<!-- axiloom-spec-sync: key=SPEC-024 type=spec state=accepted rev_no=6 rev_id=rev_komqwwx6jst3z7nb4flvo4q4va -->

> **Key:** `SPEC-024` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r6` (`rev_komqwwx6jst3z7nb4flvo4q4va`)
> **Grounded On:** [AXIOM-261126-39atr4](./AXIOM-261126-39atr4.md), [SPEC-021](./SPEC-021.md), [SPEC-023](./SPEC-023.md)
> **Supports:** [CONF-015](./CONF-015.md), [SPEC-025](./SPEC-025.md)

# SPEC-024: Curator Parity Restoration (P0-1..P0-4, P1-1..P1-10, P2), Built-In Managed-Home Seeds & MCP Native Writers, Compose E2 Byte-Identity, and Gate 4 Test-LOC Amendment (HW-PARITY-001..008)

## 1. Abstract, Scope & Non-Goals
This specification amends `SPEC-004`, `SPEC-005`, `SPEC-006`, `SPEC-007`, `SPEC-021`, and `SPEC-023` to close all P0, P1, and key P2 behavioral and security parity regressions identified between Go Curator and Rust Haligward (`relux-works/haligward`) while preserving zero new repositories, zero new Cargo crates, `#![forbid(unsafe_code)]`, Lean 4 `0 sorry` formal guarantees, and strict production LOC ceilings (`<= 20,930`).

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Explicitly Out-of-Scope / Superseded Legacy Surfaces (`HW-PARITY-008`):**
- **Native-Home Activation (`switch`, `--takeover`, `env unmanage --restore-backups`, `native_home` mutation):** Explicitly out of scope for Rust Haligward (`SPEC-021`); Haligward manages isolated profile homes only, avoiding native-home takeover/restore attack surfaces.
- **Deleted `SPEC-004`/`SPEC-005`/`SPEC-006` Legacy Surfaces:** `envsnapshot`, `projectcontext`, `projectmcp`, `Skillfile` / `.csk-install` / `devsub`, multi-ecosystem builders (`godriver`/`rustsource`/`swiftpm`/`npm`/`pnpm`/`yarn`/`node`), `system-prompt`/`referenced` compose forms, registry audit clients, and non-catalog harnesses (`muse`/`opencode`/`pi`/`cursor`/`gemini`/`windsurf`) remain permanently deleted per `SPEC-021` `HW-CORE-002`, superseding contradictory legacy prose in `SPEC-004`/`SPEC-005`/`SPEC-006`.
- **External Providers:** Optional overrides (`providers.runtime_provider` `managed_spec`, `providers.session_host`, `providers.skill_runtime`) remain strictly out of scope behind their abstract `providers.*` CLI contracts.

## 2. Terminology & Numbered Rule Inventory
- `HW-PARITY-001` (`decided`): **Managed-Home Credential Passthrough & Harness Seeds (`P0-1`):** `haligward-shell::homes` MUST provision launchable managed homes for all 4 catalog harnesses using a built-in table (optionally overridden by `providers.runtime_provider` `managed_spec` when configured):
  - `antigravity`: symlink `antigravity-cli/antigravity-oauth-token` (NEVER copy!) when present in native home, plus launch env `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true`.
  - `kimi_code`: symlink credentials/config (`credentials`, `config.toml`, `region`, `device_id`) from native home when present (NEVER copy!).
  - `codex_cli`: Seed C (`config.toml` stripped of `[mcp_servers]` and trust tables, preserving unrelated non-secret settings), symlink `auth.json` when file-backed credential store applies, and emit marker `version: 7` with `codex_seed_record`.
  - `claude_code`: `.claude.json` trust seed (pre-trusting managed/workspace path without onboarding prompt) + `claude-seed-repair` idempotent recovery on drift/corruption, alongside `settings.json` (`claudeMdExcludes`) and `.claudememory.json`.
  - Credential material MUST be linked strictly via symlink (NEVER copied onto managed-home disk), and the env marker MUST record exact populated `passthrough` and `seeds` entries.
- `HW-PARITY-002` (`decided`): **Compose E2 Security & Byte-Identity (`P0-2`):** `haligward-wire::context` MUST implement pure deterministic `validate_module_bytes` (valid UTF-8, zero `\r`, exactly one trailing `\n`), `applicable_modules(class, harness, is_root, transitive_system_modules)` (filtering by `module.environments` and blocking non-root `class: "system"` modules unless `environments.transitive_system_modules` explicitly allows them), and `chapter_part` (`"---\n\n## Context: <name> <version>\n"`). `haligward-shell::profiles` and `homes` MUST render per-harness monolithic documents (`BTreeMap<Harness, Vec<u8>>`) matching Go `contextmaterialize` byte-for-byte.
- `HW-PARITY-003` (`decided`): **Permissive Non-SSH Signature Skip & Explicit Format Refusal (`P0-3`):** In `gitops::verify_git_object_trust`, when `posture == Posture::Permissive && !require_signers && trusted_signers.is_empty()`, signature parsing MUST be skipped completely so PGP/x509 commits/tags (e.g. GitHub web UI merges) install cleanly. When signature verification IS active (`Hardened`, `require_signers`, or non-empty `trusted_signers`), any non-SSH signature (`PGP`/`x509`) MUST fail closed with explicit code `unsupported_signature_format` (`Close`).
- `HW-PARITY-004` (`decided`): **Zero Silent No-Op Config Knobs & Enforced `audit.revocations` (`P0-4`):** `validate_config` MUST fail closed (`invalid_knob_value` / `unknown_field`) on active unsupported knobs (`audit_registries` non-empty, `disable_builtin_registries: true`, `audit.source_policy` non-empty, `execution` non-empty, `script_diagnostics_dir` non-empty, non-empty `projects`) while preserving legacy empty containers and `d617` redacted fields (`build_ssh`/`build_https`/`extensions`). `profiles.rs` (`visit()`, `skill()`, `mcp()`) MUST enforce `audit.revocations` content-hash and commit blocking, refusing any matching package before publication.
- `HW-PARITY-005` (`decided`): **Built-In MCP Native Writers & Security Audit S4 (`P1-1`):** `haligward-shell` MUST support `requires.mcp` out of the box via built-in native writers for all 4 harnesses (`claude_code`: `.agent-context/mcp/claude_code.json`, `codex_cli`: `curator-mcp.config.toml`, `antigravity`: `config/mcp_config.json`, `kimi_code`: `mcp.json`) with protected ownership records (`mcp-native-v1/ownership/<sha256>.json`), enforcing `environments.mcp_package_allowlist`, `environments.passable_env_names`, and Security Audit S4 `FORBIDDEN_MCP_ENV_NAMES` (blocking `PATH`, `HOME`, `TMPDIR`, `IFS`, `ENV`, `BASH_ENV`, `SHELLOPTS`, `BASHOPTS`, `PS4`, `LD_*`, `DYLD_*`, `HALIGWARD_*`, `ARCHON_*`, `CURATOR_*`, `PYTHON*`, `NODE_OPTIONS`, `PERL5*`, `RUBYOPT`, `AWS_*`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GITHUB_TOKEN`, `GH_TOKEN`, etc. unless explicitly safe). Optional provider override remains supported.
- `HW-PARITY-006` (`decided`): **Semver Ranges/`latest`, Permissive Local Profiles, Permissive Empty Allowlist, Weights Diagnostics & `dependencies.skills` (`P1-2`, `P1-3`, `P1-4`, `P1-5`, `P1-10`):**
  - `gitops` MUST resolve semver `range` expressions (e.g. `^1.0.0`, `~1.2`, `>=1.0.0 <2.0.0`, `=1.2.3`) and `latest` against signed/annotated/lightweight SemVer tags and pin the exact resolved commit in `context-lock.json` (`--range` and `requires.*.range` supported).
  - Unsigned local directory profiles (`KindPath`, pinned via `state_sha256` without requiring Git or SSH signers) MUST be admitted ONLY under `security_posture: permissive`, and MUST remain refused under `hardened`.
  - Empty `allowed_sources` (`[]`) MUST permit sources under `permissive` and MUST refuse (`source_not_allowed`) under `hardened`.
  - `Closure::visit` MUST enforce all 4 weights diagnostics (`DiagWeightsNotRoot`, `DiagWeightsDuplicate`, `DiagWeightUnknown`, `DiagWeightConflict`) instead of silent first-visit wins or ignored typos.
  - Non-empty skill `dependencies.skills` MUST be refused explicitly with a clear diagnostic (never silently ignored).
- `HW-PARITY-007` (`decided`): **Marker `v3`/`v7`, Provider-Free `env resolve`, Exit Codes, `--check` & Empty `commands: []` (`P1-7`, `P1-9`, `P2`):**
  - Managed-home markers MUST be written strictly as `version: 3` (or `version: 7` for Codex homes carrying `codex_seed_record`), NEVER `version: 4` (retaining read compat for `1..=4 | 7`).
  - `haligward env resolve` MUST resolve harness env-var names from the built-in 4-harness table (`ANTIGRAVITY_HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `KIMI_CODE_HOME`, plus `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` for `antigravity`) without requiring an external `runtime_provider`, and MUST support `--format shell|env|json|compact`.
  - Git/publication/runtime failures MUST exit `3` (`Close`) or `4` (`Refuse`), NEVER exit `2` (usage), and Git failures MUST include sanitized stderr context (secret-free, bounded).
  - `haligward env status --check` and `haligward profile status --check` MUST return non-zero exit code on drift and include `"ok": bool` in JSON.
  - Legacy skill manifests containing empty `"commands": []` MUST NOT trigger false `unsupported_executable_skill` refusal.
- `HW-PARITY-008` (`decided`): **Gate 4 Test-LOC Ceiling Amendment (`SPEC-021` `HW-CORE-002`):** Production LOC ceilings remain strictly unchanged (`haligward-core <= 7,490`, `lean/HaligwardCore <= 3,800`, `haligward-shell <= 9,640`, total owned production `<= 20,930`). The owned Rust test-harness ceiling is intentionally amended from `4,000` to `14,000` (`grand_total <= 34,930`) so full black-box E2E and parity regression suites are maintained with clean readable formatting.

## 3. State Machine & Data Model
- **Compose Pipeline:** `ResolveClosure(weights 4-diag + revocations + semver/latest + KindPath) -> ValidateModuleBytes -> ForEachHarness(Applicable(class, env, transitive_system_modules) -> Header + ChapterPart + Join) -> BuiltInMcpWriter(S4 + allowlist) -> ManagedHomeSeeds(symlinks only + Seed C + Claude trust) -> WriteMarker(v3 | v7)`
- **New/Updated Wire Codes:** `unsupported_signature_format` (`Close`, `CoreError::SignerAlgUnsupported`), `package_revoked` (`Refuse`, `CoreError::HardenedFloorViolation`), `weights_duplicate` / `weight_unknown` / `weight_conflict` (`Refuse`, `CoreError::InvalidKnobValue`), `unsupported_skill_dependency` (`Refuse`, `CoreError::InvalidKnobValue`).

## 4. Wire / CLI / Config Contract
- `haligward env resolve <harness> [--profile <p>] [--workspace <dir>] [--format compact|json|shell|env]`
- `haligward env status [--profile <p>] [--check]` & `haligward profile status [<p>] [--check]`
- `haligward profile install <source> [--range <semver>|latest] ...`
- `haligward profile mcp status|install|repair <profile> [--env <harnesses>] [--dry-run]`
- Exit codes: `0` success, `1` check/drift failure, `2` CLI usage / invalid knob / unknown field, `3` `Close` (missing/unreadable evidence, git transport failure, publication busy/preimage), `4` `Refuse` (policy, trust, revocation, weights conflict, S4 MCP refusal, `path_escape_refused`).

## 5. Honest Threat Model & Security Invariants
- Credential passthrough strictly uses symlinks (validated via `symlink_metadata`, never copying token bytes into managed homes or backups).
- Transitive `class: "system"` prompt injection (`E2`) is blocked by default across all harnesses unless explicitly opted in via `environments.transitive_system_modules`.
- Security Audit S4 (`FORBIDDEN_MCP_ENV_NAMES`) blocks secret/loader env exfiltration in every built-in MCP writer.
- Permissive relaxations (`P0-3` non-SSH skip, `P1-3` unsigned `KindPath`, `P1-4` empty `allowed_sources`) are strictly gated on `Posture::Permissive` and NEVER weaken `Posture::Hardened` (Lean 4 hardened theorems remain 100% intact with `0 sorry`).

## 6. Conformance Matrix
- Verified by `CONF-015` (`TOOL-006`) + updated `CONF-013` (`d617-meta-keeper.json` byte-identical compose render vector + Gate 4 `prod <= 20,930`, `tests <= 14,000`, `grand_total <= 34,930`, `strip-boundary == 0`, Lean 4 `0 sorry`).
