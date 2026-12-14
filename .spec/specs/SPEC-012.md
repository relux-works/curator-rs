<!-- axiloom-spec-sync: key=SPEC-012 type=spec state=accepted rev_no=6 rev_id=rev_2hl53akur7uqbnr4lwjzyzutni -->

> **Key:** `SPEC-012` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r6` (`rev_2hl53akur7uqbnr4lwjzyzutni`)
> **Grounded On:** [SPEC-007](./SPEC-007.md)
> **Supports:** [CONF-006](./CONF-006.md)

# SPEC-012: Standard Agent-Facing API (agentquery guide/schema/q/m) for haligward & haligward-configurator (HW-API-001..009)
## 1. Abstract, Scope & Non-Goals
This specification standardizes the Agent-Facing API (`guide`, `schema()`, `q <dsl>`, `m <dsl>`) across BOTH the everyday `haligward` CLI (`haligward`) and the dedicated machine-administration `haligward-configurator` CLI (`haligward-configurator`), using the canonical `agentquery` engine and shared schemas (`haligward-wire`/`haligward-shell`).

Scope:
- Zero-dependency standard `agentquery` engine (parsing, AST execution, field projection, presets, semicolon batching, `--format compact|json`, `schema()` introspection, progressive `guide(topic=...)`, `--dry-run`, `--confirm`, structured refusal errors).
- Everyday `haligward` Agent-Facing API (`haligward guide`, `haligward schema`, `haligward q <dsl>`, `haligward m <dsl>`) exposing read-only operational entities (`runtimes()`, `tiers()`, `profiles()`, `environments()`, `sessions()`, `summary()`, `schema()`, `guide()`) and safe everyday profile mutations (`use_profile()`).
- Dedicated `haligward-configurator` Agent-Facing API (`haligward-configurator guide`, `haligward-configurator schema`, `haligward-configurator q <dsl>`, `haligward-configurator m <dsl>`) exposing machine config introspection (`status()`, `vocabularies()`, `knobs()`, `runtimes()`, `presets()`, `get_preset(name)`, `credential_stores()`, `env()`, `top()`, `validate()`, `schema()`, `guide()`) and validated mutations (`set_credential_store`, `unset_credential_store`, `set_runtime`, `enable_runtime`, `disable_runtime`, `unset_runtime`, `add_runtime_model`, `remove_runtime_model`, `set_preset`, `unset_preset`, `set_env`, `unset_env`, `set_top`, `unset_top`, `set_startup_verification`) backed by `config_store`.
- Full backwards compatibility for `haligward env config ...`, `haligward runtime ...`, and `haligward-configurator env|runtime|get|set|unset|show|validate`.
- Updated thin `skills/haligward-configurator/SKILL.md` (<= 45 lines) targeting `haligward-configurator guide`, `q 'schema()'`, `q`, and `m`.

Non-Goals:
- Adding MCP servers or external network dependencies.
- Removing existing backwards-compatible CLI commands (`env config`, `runtime`).
- Exposing credential/secret material (`build_ssh`, `build_https`, OAuth tokens, Keychain secrets).
- Coupling `haligward` to concrete external runtime-provider internals or adding a background WAL/journal daemon for two-file catalog updates.

## 2. Terminology & Numbered Rule Inventory
Keywords MUST, MUST NOT, REQUIRED, SHALL, SHOULD, and MAY follow RFC 2119 and RFC 8174.
- `HW-API-001` (decided): Canonical `agentquery` Engine — Both `haligward` and `haligward-configurator` MUST parse, project, batch, introspect, and execute `q` and `m` queries through the canonical `agentquery` engine rather than ad-hoc string splitters or ad-hoc `--json` formats.
- `HW-API-002` (decided): Uniform CLI Surface — Both `haligward` and `haligward-configurator` MUST expose `guide [--topic <name>] [--format compact|json]`, `schema [--format compact|json]`, `q <dsl> [--format compact|json]`, and `m <dsl> [--format compact|json] [--dry-run] [--confirm]`. Default `--format` MUST be `compact`, while `--format json` MUST emit canonical JSON.
- `HW-API-003` (decided): Everyday `haligward q` Discovery — `haligward q 'runtimes()'` MUST return locally enabled harnesses, binaries, availability, effective credential store, models, tiers, and notes with field projection and presets. Semicolon batching MUST work in a single call.
- `HW-API-004` (decided): Dedicated `haligward-configurator` DSL — `haligward-configurator q` MUST expose `schema()`, `guide()`, `status()`, `vocabularies()`, `knobs()`, `runtimes()`, `credential_stores()`, `env()`, `top()`, and `validate()`. `haligward-configurator m` MUST expose validated mutations with Layer-1 `Enum`/`Required` checks, structured errors, `--dry-run` preview without mutating live config state, and `--confirm` enforcement on ALL `destructive: true` mutations (`unset_credential_store`, `unset_runtime`, `remove_runtime_model`, `unset_preset`, `unset_env`, `unset_top`).
- `HW-API-005` (decided): Zero-Config & Read-Only Safety — `guide`, `schema`, and `q` MUST perform zero disk writes, MUST NOT execute probed binaries, MUST NOT leak secrets (`build_ssh`/`build_https`), and `guide`/`schema`/`status`/`vocabularies`/`knobs` MUST succeed even when no machine config file exists yet.
- `HW-API-006` (decided): Zero Harness-Boundary Drift — Production files MUST NOT duplicate concrete external provider internals; runtime capabilities and validation cross only the replaceable `runtime-provider/v1` CLI seam.
- `HW-API-007` (decided): Backwards Compatibility — Every registered subcommand (`guide`, `schema`, `q`, `m`) MUST support zero-write help, and existing `haligward env config` and `haligward runtime` flows MUST remain intact.
- `HW-API-008` (decided): Thin Admin Skill — `skills/haligward-configurator/SKILL.md` MUST stay <= 45 lines, host-portable, and direct admin roles to `haligward-configurator guide`, `haligward-configurator q 'schema()'`, `q`, and `m`, and everyday agents to `haligward q 'runtimes()'`.
- `HW-API-009` (decided): Ordered Two-File Model Onboarding & Standalone Decoupling (`add_runtime_model`, `remove_runtime_model`) — `haligward-configurator` MUST support idempotent 1-command model registration and removal across `<HOME>/.haligward/config.json` (`runtimes.<harness>.allowed_models[].reasoning` within `SPEC-010`'s closed vocabulary) and `<HOME>/.haligward/catalog.toml` under the shared `<HOME>/.haligward/config.json.lock` exclusive lock with ZERO WAL/journal daemon. When `providers.runtime_provider` is enabled, pre-write validation MUST execute strictly through the configured `runtime-provider/v1` subprocess seam (`capabilities` + ephemeral `0700` temp-`HOME` `launch-compile` workspace guaranteed outside all live state roots `.haligward`/`.archon`/`.curator`); when `providers.runtime_provider` is explicitly disabled (`enabled: false`), standalone validation MUST succeed without requiring an external provider binary. Every pre-write refusal MUST leave zero partial writes on live state. When BOTH files change, publication MUST execute in verified compatible intermediate order (`catalog_first` for additive updates, `config_first` for removals/narrowing); any I/O or directory-sync fault AFTER step 1 MUST fail closed with structured code `catalog_commit_incomplete` (exit `1`) and actionable idempotent re-run guidance rather than claiming success or corrupting the live intermediate state.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Admit / Committed** (exit `0`): valid `q`/`m`/`guide`/`schema` rendered in requested `OutputMode`, with all target writes and directory `sync_all` barriers completed.
- **Refuse (Pre-Write)** (exit `1` or `2`): parse error, unknown operation/field/argument, missing `--confirm` on destructive mutation, system-locked key, secret key refusal, legacy `~/.curator/catalog.toml` presence, `runtime-provider/v1` admission refusal, incompatible intermediate ordering, response-size cap overflow, or pre-rename I/O failure — emits structured JSON error with **zero partial writes** on live config/catalog state (any ephemeral `0700` temp-`HOME` validation workspace is strictly outside live state and cleaned up on drop).
- **Recovery-Pending (`catalog_commit_incomplete`, exit `1`)**: on two-file catalog mutations (`add_runtime_model`/`remove_runtime_model`) or post-rename directory-sync faults, if step 1 (`catalog.toml` in `catalog_first` or `config.json` in `config_first`) succeeded and step 2 or a post-rename `sync_dir` barrier failed, emits structured error `code: "catalog_commit_incomplete"` instructing the operator to re-run the same idempotent command to complete step 2 and re-establish directory durability.
- **Close** (exit `0`): `--dry-run` returns preview result without mutating live config/catalog state; zero-config `guide`/`status` reports `exists: false` without creating files.

## 4. Wire / CLI / Config / Registry Contract
- `haligward guide [--topic <name>] [--format compact|json]`
- `haligward schema [--format compact|json]`
- `haligward q '<dsl>' [--format compact|json]` (supports `;` batching & `{ fields|preset }`)
- `haligward m '<dsl>' [--format compact|json] [--dry-run] [--confirm]`
- `haligward-configurator [--config <path>] guide [--topic <name>] [--format compact|json]`
- `haligward-configurator [--config <path>] schema [--format compact|json]`
- `haligward-configurator [--config <path>] q '<dsl>' [--format compact|json]`
- `haligward-configurator [--config <path>] m '<dsl>' [--format compact|json] [--dry-run] [--confirm]`
- `haligward-configurator runtime add-model <harness> <id> [--tiers ...] [--efforts ...|--reasoning ...] [--recommended ...] [--context-window N] [--vendor V] [--notes TEXT] [--dry-run] [--json|--format compact|json]`
- `haligward-configurator preset [list|get <name>|set <name> (--seats ...|--seat ...) [--description TEXT]|unset <name> --confirm] [--dry-run] [--json|--format compact|json]` (`SPEC-028 HW-PRESET-003`)
- `haligward-configurator runtime remove-model <harness> <id> [--vendor V] [--dry-run] [--confirm] [--json|--format compact|json]`

## 5. Honest Threat Model, Security & Access Control Invariants
- DSL parsing uses the bounded recursive-descent `agentquery` parser — never shell `eval` or string splitting on raw semicolons.
- Destructive mutations enforce `--confirm` via shared `OpSpec.destructive` metadata before executing any statement in a batch.
- `--dry-run` performs zero live state mutations (never creates/chmods live lock files or config dirs; any ephemeral `0700` temp-`HOME` oracle workspace is strictly outside `.haligward`/`.archon`/`.curator`).
- System locks (`system_locks`) remain strictly enforced across every `m` mutation; `build_ssh`/`build_https` remain permanently refused on `q top()` / `m set_top()` / `m unset_top()`.
- `add_runtime_model` and `remove_runtime_model` enforce exact canonical `<ambient_HOME>/.haligward/config.json` provenance (rejecting `--config`, `*_CONFIG`/`*_HOME`, divergent `--home`, legacy `~/.archon`/`~/.curator` config, and legacy `~/.curator/catalog.toml`), reject batches that mix provider/posture mutations with model onboarding, and preserve manual effort-only rows in `catalog.toml`.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
Verified by `CONF-006` and Rust verification suites executed on the bound build host (`rust-test`), covering `HW-API-001..009`, projection/presets, heterogeneous compact CSV projection, pre-commit response-size bounds, batching, `--dry-run`, `--confirm` refusal on all destructive ops including `remove_runtime_model`, ordered two-file publication (`catalog_first`/`config_first`), `catalog_commit_incomplete` durability/retry semantics, standalone `runtime_provider` disabled mode, real `runtime-provider/v1` differential fixtures, and live two-host Real-Seam verification.
