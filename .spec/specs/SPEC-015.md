<!-- axiloom-spec-sync: key=SPEC-015 type=spec state=accepted rev_no=6 rev_id=rev_nv6ij573gadpqf2knecpwq3z7y -->

> **Key:** `SPEC-015` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r6` (`rev_nv6ij573gadpqf2knecpwq3z7y`)
> **Grounded On:** [SPEC-007](./SPEC-007.md)
> **Supports:** [CONF-008](./CONF-008.md)

# SPEC-015: Harness-Neutral Interactive Launch Flags on haligward run via RuntimeProvider Contract (HW-RUN-001..007)
## 1. Abstract, Scope & Non-Goals
Governs harness-neutral interactive launch flags on `haligward run` backed by `haligward-pantheon/pkg/interactiverun` so operators select model, reasoning effort, permission posture, session continuation, and dry-run inspection without passing raw provider flags after `--`.

Scope:
- `haligward-pantheon/pkg/agentic`: `LaunchRequest.DefaultModel`, `LaunchRequest.InteractiveSession` (`Continue`, `ResumeID`), macOS `keychain` v7 Antigravity fragment acceptance (empty fragment `Env`), interactive session mapping across `agy`, `claude`, `codex`, `kimi`, `muse`, and fail-closed refusal on `pi` / `pi-native`.
- `haligward-pantheon/pkg/interactiverun`: single public facade resolving canonical system IDs, probing `agy` runtime and `ToolRelease` when required, enforcing locked `HaligwardPermissions`, and computing secret-safe `EnvOverlay`.
- `haligward/cmd/haligward/run_native.go` (byte-identical mirror in `cmd/curator/run_native.go`): CLI flags `--model`, `--effort` / `--reasoning`, `--permissions <native|yolo>`, `--continue` / `--resume <id>`, `--dry-run`, `--json`, preserving zero harness literals under `internal/harnessboundary`.

Non-Goals:
- Replacing `--` verbatim native passthrough arguments.
- Hardcoding provider flag spellings inside `haligward`.

## 2. Terminology & Numbered Rule Inventory
Keywords MUST, MUST NOT, REQUIRED, SHALL, SHOULD, MAY follow RFC 2119 / RFC 8174.
- `HW-RUN-001` (decided): Single-Source Flag Translation — `haligward` MUST delegate all provider flag mapping to `haligward-pantheon/pkg/interactiverun` and MUST NOT branch on harness IDs or spell provider flags (`internal/harnessboundary` enforced).
- `HW-RUN-002` (decided): Default Model & Effort Transport — Empty `--model` MUST set `DefaultModel: true` and omit harness model flags; `--reasoning` MUST alias `--effort` (conflicting unequal values MUST exit 2); harnesses declaring `EffortTransportNone` MUST refuse non-empty effort.
- `HW-RUN-003` (decided): Permission Posture & Release Probing — `--permissions` MUST admit only `native` or `yolo`; `yolo` MUST probe live `ToolRelease` when absent, MUST fail closed on locked global `native` policy (`ErrPermissionLocked`), and MUST fail closed on harnesses without a verified bypass flag.
- `HW-RUN-004` (decided): Session Continuation — `--continue` and `--resume <id>` MUST be mutually exclusive (exit 2) and MUST refuse conflicting continuation selectors in `--` native passthrough args (`*agentic.ResumeInvalidError`).
- `HW-RUN-005` (decided): Dry-Run Secret Hygiene — `--dry-run` (text and `--json`) MUST print only `EnvOverlay` (Pantheon/fragment-owned keys) and MUST NOT dump ambient parent environment variables; `--json` without `--dry-run` MUST exit 2.
- `HW-RUN-006` (decided): macOS Keychain v7 Antigravity Contract — `ValidateHaligwardContext` MUST accept v7 flag-home fragments with `credential_store.selection=keychain` iff `len(Env) == 0`, and MUST keep requiring `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` for `file`.
- `HW-RUN-007` (decided): Mirror & Refusal Inventory Integrity — `cmd/haligward/*.go` and `cmd/curator/*.go` MUST remain byte-identical; every new refusal site in `haligward-pantheon/pkg/agentic` MUST be inventoried with behavioral test coverage in `curator_refusal_guard_test.go`.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Admit**: Valid flags, valid Haligward fragment, supported capability & verified release -> produce deterministic `interactiverun.Result` and either render dry-run report or exec child process.
- **Refuse**: CLI usage violations (exit 2), policy/capability/continuation/lock/probe failures (exit 1), unknown system combined with neutral flags (exit 1) -> fail closed with zero child spawn.
- **Close**: Unknown system with zero neutral flags falls back cleanly to fragment home/env launch (honoring `--dry-run`).

## 4. Wire / CLI / Config / Registry Contract
- CLI: `haligward run <env-id> [--profile <name>] [--repair] [--model <id>] [--effort|--reasoning <level>] [--permissions <native|yolo>] [--continue|--resume <id>] [--dry-run [--json]] [-- <passthrough arguments>]`.
- Dry-run JSON fields: `environment`, `system`, `profile`, `binary`, `argv`, `home`, `permissions`, `tool_release`, `env`.

## 5. Honest Threat Model, Security & Access Control Invariants
- Never echo or serialize inherited parent secrets during `--dry-run`.
- Never bypass globally locked `native` permissions or unverified release gates.
- Strip forbidden ambient variables (`GEMINI_API_KEY`, `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=false`) in Antigravity child environments.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- Pantheon: `pkg/agentic/interactive_session_test.go`, `pkg/agentic/curator_context_v7_test.go`, `pkg/agentic/curator_refusal_guard_test.go`, `pkg/interactiverun/interactiverun_test.go` under `go test -race -count=1`.
- Haligward: `internal/harnessboundary`, `cmd/haligward/run_native_test.go`, `cmd/curator/run_native_test.go` under `go test -race -count=1`, plus live host E2E on `agy`, `claude`, `codex`.
- Maturity: `live-verified`.

> **Out-of-Scope Provider Boundary (`SPEC-007`):** Interactive flag compilation and banner synthesis are delegated to `providers.runtime_provider` (`launch-compile`); concrete runtime adapters (e.g., `haligward-pantheon`) are out of scope.
