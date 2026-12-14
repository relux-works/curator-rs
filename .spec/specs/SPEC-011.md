<!-- axiloom-spec-sync: key=SPEC-011 type=spec state=accepted rev_no=4 rev_id=rev_qijim5upamrrilcasjg2wvf47y -->

> **Key:** `SPEC-011` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_qijim5upamrrilcasjg2wvf47y`)
> **Grounded On:** [SPEC-007](./SPEC-007.md)
> **Supports:** [CONF-005](./CONF-005.md), [SPEC-022](./SPEC-022.md)

# SPEC-011: Separate Self-Describing haligward-configurator CLI, Shared Machine Config Engine & Provider Registry Admin (HW-CFG-001..009)
## 1. Abstract, Scope & Non-Goals
This specification defines the client/configurator separation for Haligward: keeping the everyday `haligward` CLI focused on profile install/sync/run/env-resolve and lightweight read-only runtime discovery (`haligward runtime guide`), while extracting and exposing all machine configuration inspection, validation, and mutation behind a dedicated, self-describing `haligward-configurator` binary (`cmd/haligward-configurator/`) backed by a shared internal configuration engine (`internal/machineconfig/`).

Scope:
- Shared internal engine (`internal/machineconfig/`) owning machine-config reads, writes, schema promotion, system-lock enforcement, bidirectional `credential_store`/`runtimes` sync, runtime guide generation, and configurator guide generation with ZERO duplicated logic between `cmd/haligward`, and `cmd/haligward-configurator`.
- Standalone `haligward-configurator` CLI (`guide`, `show`, `validate`, `get`, `set`, `unset`, `env`, `runtime`, `startup-verification`, `version`, `help`).
- Thin agent skill (`skills/haligward-configurator/SKILL.md`, 20-45 lines) pointing admin roles exclusively to `haligward-configurator guide`.
- 100% backwards compatibility for `haligward env config ...` and `haligward runtime ...`.

Non-Goals:
- Replacing everyday profile/env materialization in `haligward`.
- Storing, printing, or echoing secret credential material, OAuth tokens, SSH private keys, or HTTPS tokens in `guide` or `show`.
- Hardcoding host-specific harness availability or private environment paths in public repository code or skills.

## 2. Terminology & Numbered Rule Inventory
Keywords MUST, MUST NOT, REQUIRED, SHALL, SHOULD, and MAY are interpreted per RFC 2119 and RFC 8174.
- `HW-CFG-001` (decided): Single Shared Engine — `cmd/haligward`, and `cmd/haligward-configurator` MUST delegate environment knob operations, runtime registry operations, and runtime guide generation to `internal/machineconfig/` with zero duplicated mutation logic.
- `HW-CFG-002` (decided): Self-Describing Configurator Guide — `haligward-configurator guide` MUST render live machine config metadata (path, existence, schema version, security posture, system config locks), non-secret config summary, dynamically derived closed vocabularies from `internal/config` and `internal/envregistry`, knob catalog, and exact mutation examples in both compact Markdown and `--json` (`schema: "haligward-configurator-guide/v1"`).
- `HW-CFG-003` (decided): Read-Only & Secret-Free Discovery — `haligward-configurator guide`, `show`, `validate`, `get`, `env show`, `runtime guide`, and `runtime list` MUST perform zero disk writes, MUST NOT execute probed binaries, and MUST NOT emit secrets, credentials, or raw `build_ssh`/`build_https` token material.
- `HW-CFG-004` (decided): Zero-Config Resilience — `haligward-configurator guide [--json]` MUST succeed with exit code 0 even when `~/.haligward/config.json` does not exist (`config.exists: false`), emitting setup guidance and the complete schema catalog.
- `HW-CFG-005` (decided): Closed Top-Level & Environment Mutations — `haligward-configurator set|unset` MUST accept only explicitly admitted non-secret top-level keys (`security_posture`, `adapter_mode`, `default_agents`, `preferred_locale`, `skills_root`, `worktree_alias_pattern`, `allowed_sources`, `disable_builtin_registries`, `audit`, `audit_registries`, `execution`, `script_interpreters`, `script_diagnostics_dir`) or `environments.<knob>` (routed to `env set|unset`), MUST enforce system locks (`cfg.LockedBySystem`), MUST promote schemas safely (`1 -> 2` for `security_posture`; `1/2/3 -> 5` for `credential_store`/`runtimes`, preserving `5/7/11` and posture), and MUST validate atomically via `config.WriteRaw` before writing.
- `HW-CFG-006` (decided): Zero Harness-Boundary Drift — Production files under `internal/machineconfig/` and `cmd/haligward-configurator/` MUST NOT contain hardcoded harness ID literals or per-harness branches; harness metadata and aliases MUST be sourced dynamically from `envregistry`.
- `HW-CFG-007` (decided): Full Backwards Compatibility — All existing `haligward env config ...` and `haligward runtime ...` invocations and `cmd/haligward` == `cmd/curator` byte-identity MUST be preserved.
- `HW-CFG-008` (decided): Thin Admin Skill — `skills/haligward-configurator/SKILL.md` MUST stay compact (<= 45 lines), remain 100% host-portable (zero personal paths, usernames, hostnames, or duplicated static schema tables), and direct admin agents to `haligward-configurator guide`.
- `HW-CFG-009` (decided): Atomic Refusal Semantics — Invalid keys, locked keys, malformed JSON/values, unknown flags, or schema violations MUST return non-zero exit codes with explicit diagnostics on `stderr` and leave the config file byte-identical on disk.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
Every configurator operation evaluates to one of:
- **Admit** (exit `0`): read-only projection emitted to `stdout`, or candidate config validated via `config.Parse` and atomically written via `config.WriteRaw`.
- **Refuse** (exit `1` or `2`): unknown command/flag/key, invalid value, locked key, or parse failure — zero bytes modified on disk, diagnostic written to `stderr`.
- **Close** (exit `0`): zero-config `guide` reports `config.exists=false` without creating files.

Data model `haligward-configurator-guide/v1`:
- `schema`: `"haligward-configurator-guide/v1"`
- `host`: `{"os", "arch"}`
- `config`: `{"path", "exists", "schema_version", "security_posture", "system_config_path", "locked_keys"}`
- `summary`: non-secret runtime, credential store, environment, and startup verification summary
- `vocabularies`: dynamically derived harnesses, credential stores, tiers, reasoning levels, postures, isolation modes, forms, transitive system module policies, startup verification levels, schema versions
- `knobs`: structured catalogs for `top_level`, `environments`, and `runtimes`
- `examples`: exact CLI mutation commands

## 4. Wire / CLI / Config / Registry Contract
Binary: `cmd/haligward-configurator` (installed as `haligward-configurator`).
Global flags: `--config <path>` (overrides `HALIGWARD_CONFIG` / `HALIGWARD_CONFIG` / default `~/.haligward/config.json`).
Subcommands:
- `guide [--json]`
- `show [--json]`
- `validate [--json]`
- `get <key>` | `set <key> <value>` | `unset <key>`
- `env <show|set|unset> [<knob> [<value>]]`
- `runtime <guide|list|set|enable|disable|unset> [flags]`
- `startup-verification [--json | --level 1..4]`
- `version` | `help [topic]` | `-h` | `--help`

## 5. Honest Threat Model, Security & Access Control Invariants
- System locks (`LockableKeys` in system config) remain authoritative; `haligward-configurator` refuses mutations to any locked top-level or `environments.*` knob.
- Non-secret guarantee: `guide`, `show`, and `get` MUST NOT expose `build_ssh` identities, `build_https` credentials, Keychain items, or OAuth token files; `get build_ssh` / `get build_https` are refused on the generic top-level `get/set/unset` surface.
- Binary probing in `guide` and `runtime guide` uses `os.Stat` / `exec.LookPath` metadata only and never spawns external processes.
- Public repository hygiene: zero personal names, home paths, hostnames, or private product references in code, tests, docs, or skills.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
Verified by `CONF-005` executed via `TOOL-001` (`go test -race -count=1`) across `internal/machineconfig`, `cmd/haligward-configurator`, `cmd/haligward`, and `internal/config`, covering positive/negative vectors for `HW-CFG-001..009`, zero-config `guide`, locked-key refusal, schema promotion/preservation (`1/2/3/5/7/11`), atomic failure integrity, bidirectional `credential_store`/`runtimes` sync, zero-write help, and live verification on target host.

> **Provider Registry Admin (`SPEC-007`):** `haligward-configurator` additionally exposes `providers` (read) and `set_provider`/`unset_provider` (mutate) for the closed 5-role `providers.*` machine configuration section.
