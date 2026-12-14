<!-- axiloom-spec-sync: key=SPEC-010 type=spec state=accepted rev_no=6 rev_id=rev_nc3y2evua7dcm4lzwbzrlpcyri -->

> **Key:** `SPEC-010` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r6` (`rev_nc3y2evua7dcm4lzwbzrlpcyri`)
> **Grounded On:** [SPEC-007](./SPEC-007.md)
> **Supports:** [CONF-004](./CONF-004.md)

# SPEC-010: Dynamic Global Host Harness & Model Availability Registry (haligward runtime guide) (HW-RUN-001..009)
## 1. Abstract, Scope & Non-Goals
This specification defines a machine-local Global Host Harness & Model Availability Registry (`runtimes`) in `~/.haligward/config.json` and the `haligward runtime <guide|list|set|enable|disable|unset>` CLI surface (mirrored in `haligward`). It allows portable agent profiles (such as `ap-layer-fleet-delegation`) to remain 100% host-agnostic while dynamically discovering which harnesses, binaries, credential stores, models, tiers, and reasoning levels are enabled on the current workstation via `haligward runtime guide`.

Non-Goals: Storing API keys, OAuth tokens, or network credentials in `runtimes`; hardcoding machine-specific hostnames, usernames, or model lineups in repository code or profiles; executing remote network probes during `haligward runtime guide`.

## 2. Terminology & Numbered Rule Inventory
- **HW-RUN-001** (decided): Machine configuration MUST admit an optional top-level `runtimes` object in `manager-config` schema versions `5`, `7`, and `11` (refused in frozen schemas `1`–`3` and rejected in system config; user-owned and non-lockable).
- **HW-RUN-002** (decided): Keys of `runtimes` MUST be canonical registered environment/harness IDs (`envregistry.ByID`); raw CLI aliases MUST be normalized at the CLI boundary before persistence and rejected in raw config files.
- **HW-RUN-003** (decided): Each `runtimes.<harness>` entry MUST enforce a closed schema: `enabled` (bool, default false), optional `binary` (string <= 256 chars, no control chars), optional `adapter` (string <= 128 chars, no control chars), optional `credential_store` (`native` | `file` | `keychain`), optional `allowed_models` (array of closed `{id, tiers?, reasoning?, notes?}` objects with unique model IDs), and optional `notes` (string <= 1024 chars, no NUL/control chars).
- **HW-RUN-004** (decided): `allowed_models[].tiers` MUST use the closed vocabulary `{"lead", "flagship", "heavy", "mid", "fast"}` (no duplicates), and `allowed_models[].reasoning` MUST use the closed vocabulary `{"none", "minimal", "low", "medium", "high", "xhigh", "max"}` (no duplicates). Unknown fields, null maps, duplicate model IDs, or unknown vocabulary items MUST refuse atomically without modifying `config.json`.
- **HW-RUN-005** (decided): `credential_store` in `runtimes.<harness>` MUST stay synchronized with machine-level `environments.credential_store["*"][<harness>]`: `haligward runtime set <harness> --credential-store <val>` MUST persist both `runtimes.<harness>.credential_store` and `environments.credential_store["*"][<harness>]`, and environment resolution (`machineFromConfig`) MUST fall back to `runtimes.<harness>.credential_store` if `environments.credential_store["*"][<harness>]` is absent.
- **HW-RUN-006** (decided): `haligward runtime guide [--json] [--all]` MUST be read-only (zero disk writes, zero secret reads, zero network calls), MUST resolve effective `credential_store` and OS-effective backend (`Adapter.EffectiveCredentialStore`), MUST probe binary presence on `PATH` (respecting hermetic test overrides), and MUST render either compact agent-ready Markdown (default) or closed `haligward-runtime-guide/v1` JSON (`--json`) including a tier-to-harness/model routing index across enabled harnesses.
- **HW-RUN-007** (decided): `haligward runtime list [--json] [--enabled]`, `set <harness> [flags]`, `enable <harness>`, `disable <harness>`, and `unset <harness>` MUST accept CLI environment aliases, promote schema `1`–`3` files to schema `5` (preserving schema `7`/`11` and existing `security_posture`), write atomically via `config.WriteRaw`, and print canonical JSON.
- **HW-RUN-008** (decided): `runtime` and all child subcommands (`guide`, `list`, `set`, `enable`, `disable`, `unset`) MUST be registered in `commandRegistry` with zero-write `--help` / `help runtime ...` support and byte-identical parity between `cmd/haligward`.
- **HW-RUN-009** (decided): Production code in `internal/config/` and `cmd/` MUST remain trait- and registry-driven with zero new harness-ID branches or hardcoded host/model tables (`harnessboundary` compliant).

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Admit**: Valid schema 5/7/11 `runtimes` block and valid CLI flags -> atomic persist or read-only guide/list projection.
- **Refuse**: Frozen schema 1–3, system-config `runtimes`, unknown harness ID, raw alias in file, unknown field/tier/reasoning/credential_store, duplicate model ID, malformed `--model` spec -> fail closed with exit 1/2 and zero config mutation.
- **Close**: Unconfigured `runtimes` (`{}` or absent) is valid; `haligward runtime guide` returns an explicit unconfigured notice (`configured: false` in JSON) with setup commands instead of failing.

## 4. Wire / CLI / Config / Registry Contract
- Persisted key: top-level `runtimes` map in `~/.haligward/config.json`.
- Guide JSON schema: `haligward-runtime-guide/v1` (`schema`, `host.{os,arch}`, `configured`, `harnesses[]`, `tiers{lead,flagship,heavy,mid,fast}`).
- List JSON schema: `haligward-runtime-list/v1`.
- CLI `--model` shorthand grammar: `<id>[:<tier1,tier2>[:<reasoning1,reasoning2>]]` (repeatable) plus `--models-json '<json-array>'` and `--json '<harness-obj>'`.

## 5. Honest Threat Model, Security & Access Control Invariants
- Never read credential stores, environment tokens, or private files during `runtime guide` / `runtime list`.
- Never execute probed binaries during `runtime guide` (only `LookPath` metadata check).
- Never accept `runtimes` from untrusted project manifests, context packages, overlays, or system configs.
- Zero personal paths, usernames, hostnames, or private product names in repository code, specs, or tests.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- Governed by executable conformance suite `CONF-004` (`internal/config/runtimes_test.go`, `cmd/haligward/runtime_test.go`, mirrored in `cmd/curator/runtime_test.go`) executed by `TOOL-001` (`go test -race -count=1`).
- Maturity: `prose` -> `vectors` -> `live-verified`.

> **Out-of-Scope Provider Boundary (`SPEC-007`):** Runtime harness metadata and capability probing are retrieved via the configured `providers.runtime_provider` CLI (`runtime-provider/v1`); concrete provider implementations (e.g., `haligward-pantheon`) are out of scope.
