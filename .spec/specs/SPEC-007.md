<!-- axiloom-spec-sync: key=SPEC-007 type=spec state=accepted rev_no=4 rev_id=rev_5lzd65rafo4cbjds5sjtivagiq -->

> **Key:** `SPEC-007` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_5lzd65rafo4cbjds5sjtivagiq`)
> **Grounded On:** [AXIOM-261126-39atr4](./AXIOM-261126-39atr4.md)
> **Supports:** [CONF-009](./CONF-009.md), [CONF-014](./CONF-014.md), [REG-001](./REG-001.md), [SPEC-010](./SPEC-010.md), [SPEC-011](./SPEC-011.md), [SPEC-012](./SPEC-012.md), [SPEC-015](./SPEC-015.md), [SPEC-016](./SPEC-016.md), [SPEC-017](./SPEC-017.md), [SPEC-018](./SPEC-018.md), [SPEC-019](./SPEC-019.md), [SPEC-020](./SPEC-020.md), [SPEC-023](./SPEC-023.md), [SPEC-025](./SPEC-025.md)

# SPEC-007: Config-Driven Provider Registry (providers.*) & Closed Subprocess Boundaries (HW-PROV-001..009)

## 1. Abstract, Scope & Non-Goals
This specification defines Haligward's declarative, config-driven **Provider Registry** (`providers.*`) in machine configuration (`config.json`), `haligward-configurator`, and `internal/providers`. It decouples Haligward from compile-time Go module dependencies and hardcoded binary names across all 5 pluggable subsystem roles:
1. `providers.runtime_provider` (default executable: `haligward-pantheon`)
2. `providers.session_host` (default executable: `haligward-sanctuary`)
3. `providers.seat_provider` (default executable: `haligward-seat`)
4. `providers.capability_proxy` (default executable: `haligward-proxy`)
5. `providers.egress_firewall` (default executable: `haligward-firewall`)

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** The internal implementations of `runtime_provider` (e.g., `haligward-pantheon` or a third-party/mock provider such as `figantheon`) and `session_host` (e.g., `haligward-sanctuary` or `figantuary`) are strictly **out of scope**. Even when `haligward-seat`, `haligward-proxy`, and `haligward-firewall` are compiled from this repository, Haligward MUST invoke them exclusively through the registered `providers.*` boundary so any compliant drop-in replacement (`figaseat`, `figaproxy`, etc.) works without modifying Haligward code.

## 2. Terminology & Numbered Rule Inventory
- `HW-PROV-001` (`decided`): **Zero Compile-Time Runtime Coupling:** `haligward/go.mod` MUST NOT import any external runtime-adapter module (specifically ZERO `github.com/relux-works/haligward-pantheon` dependency) and MUST NOT import any external session-host Go module.
- `HW-PROV-002` (`decided`): **Closed 5-Role Provider Map:** Machine configuration (`config.json` `providers` object) MUST admit strictly the 5 closed provider roles: `runtime_provider`, `session_host`, `seat_provider`, `capability_proxy`, and `egress_firewall`. Unknown provider role keys MUST fail closed with `unknown_provider_role`.
- `HW-PROV-003` (`decided`): **Provider Entry Schema:** Each role entry MUST specify `executable` (string, non-empty command name or absolute path), optional `args` (`[]string` prepended before role subcommand), optional `timeout_seconds` (`1..300`, default `30`), optional `env` (`map[string]string` static non-secret overrides), and `enabled` (`bool`, default `true`). Unknown fields MUST fail closed (`DisallowUnknownFields`).
- `HW-PROV-004` (`decided`): **Deterministic Resolution Precedence & Zero-Regression Defaults:** For every role `<role>`, executable resolution MUST evaluate strictly in order:
  1. Explicit CLI flag (when provided)
  2. Role environment variable (`HALIGWARD_RUNTIME_PROVIDER`, `HALIGWARD_SESSION_HOST`, `HALIGWARD_SEAT_PROVIDER`, `HALIGWARD_CAPABILITY_PROXY`, `HALIGWARD_EGRESS_FIREWALL`)
  3. Machine config `providers.<role>.executable`
  4. Default local binary name (`haligward-pantheon`, `haligward-sanctuary`, `haligward-seat`, `haligward-proxy`, `haligward-firewall`) resolved via `PATH` or `~/.local/bin/<default>`.
  Zero-config operators experience zero UX regression.
- `HW-PROV-005` (`decided`): **Closed Subprocess Execution & No Shell Interpolation:** Every provider invocation MUST execute via `exec.CommandContext(ctx, resolvedExe, argv...)` with explicit argv slice and bounded deadline — NEVER via `sh -c` or string interpolation.
- `HW-PROV-006` (`decided`): **`runtime_provider` Closed CLI Wire Contract (`runtime-provider/v1`):** Haligward MUST invoke `providers.runtime_provider` using strictly: `capabilities [--harness <id>]`, `drift [--harness <id>] [--strict]`, `home-plan` (JSON stdin), and `launch-compile` (JSON stdin), validating envelope `protocol == "runtime-provider/v1"`.
- `HW-PROV-007` (`decided`): **`session_host`, `seat_provider`, `capability_proxy` & `egress_firewall` CLI Contracts:** Haligward (`up`, `doctor`, `seat`, `seatprobe`, `syncbins`) MUST invoke `providers.session_host` (`up`, `status`, `doctor`, `list`, `start`, `stop`), `providers.seat_provider` (`init`, `status`, `exec`, `check`, `verify`), `providers.capability_proxy` (`serve`, `health`, `status`), and `providers.egress_firewall` (`plan`, `render`, `check`) via the resolved provider executable rather than hardcoded binary literals.
- `HW-PROV-008` (`decided`): **Configurator Exposure (`haligward-configurator`):** `haligward-configurator` MUST expose read op `providers` and mutate ops `set_provider` / `unset_provider` (both CLI and `agentquery` `q`/`m`), validating executable safety and rejecting disabled/unknown roles.
- `HW-PROV-009` (`decided`): **Fail-Closed & Drop-In Mock Replaceability:** If a configured provider is `enabled: false`, missing, exits non-zero, times out, or emits invalid JSON, Haligward MUST fail closed (`provider_disabled`, `provider_not_found`, `provider_exec_failed`, `provider_invalid_response`) with zero silent fallback to a different binary. Exception (`SPEC-028 HW-PRESET-006`): for `session_host up` single-seat invocations, exit code `1` carrying a valid CCJ-1 JSON object with a single matching failed seat row (`ok: false`, `status: "error"`, or `action: "error"`) is admitted strictly as a domain seat failure (propagating `ok: false`, exit `1`) rather than discarded as transport `provider_exec_failed`. Replacing any provider with a mock implementation (`figantheon`, `figantuary`, `figaseat`, `figaproxy`) MUST succeed end-to-end with zero Haligward code changes.

## 3. State Machine, Verdict Semantics & Data Model
- **Provider Resolution Pipeline:** `LoadConfig -> ApplyEnvOverride -> CheckEnabled -> ResolvePath -> ExecWithTimeout(argv, stdin) -> DecodeJSON -> Return | FailClosed`.
- **Verdicts:** `Admit` (enabled, resolved, exit 0, valid protocol envelope); `Refuse` (`unknown_provider_role`, `provider_disabled`, `provider_not_found`, `provider_timeout`, `provider_exec_failed`, `provider_invalid_response`).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **Config Snippet (`config.json`):**
  ```json
  "providers": {
    "runtime_provider": { "executable": "haligward-pantheon", "enabled": true },
    "session_host":     { "executable": "haligward-sanctuary", "enabled": true },
    "seat_provider":    { "executable": "haligward-seat", "enabled": true },
    "capability_proxy": { "executable": "haligward-proxy", "enabled": true },
    "egress_firewall":  { "executable": "haligward-firewall", "enabled": true }
  }
  ```
- **Refusal Codes:** `unknown_provider_role`, `invalid_provider_executable`, `provider_disabled`, `provider_not_found`, `provider_timeout`, `provider_exec_failed`, `provider_invalid_response`.

## 5. Honest Threat Model & Security Invariants
- **Binary Hijack Prevention:** Relative paths containing `..` or shell metacharacters MUST be rejected (`invalid_provider_executable`). Operators in hardened environments SHOULD pin absolute paths (`/Users/<op>/.local/bin/...` or `/opt/haligward/bin/...`) in `config.json`.
- **No Secret Leakage Across Provider Env:** Haligward MUST NOT forward raw API keys or Keychain secrets into `runtime_provider` subprocess environments during `capabilities`, `drift`, `home-plan`, or `launch-compile`.
- **Bounded Stdout/Stderr:** Provider response buffers MUST be bounded (`<= 1 MiB`) so a misbehaving third-party provider cannot exhaust host memory.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HW-PROV-001..005, 008` | `internal/providers/*_test.go`, `internal/config/*_test.go`, `internal/harnessboundary/check_test.go` | `CONF-009` |
| `HW-PROV-006..007, 009` | `internal/providers/replaceability_test.go` (`figantheon`, `figantuary`, `figaseat`, `figaproxy` drop-in mocks) | `CONF-009` |
- Gate: `go vet ./... && go test -race -count=1 ./internal/providers/... ./internal/harnessboundary/...` AND zero `haligward-pantheon` entry in `go.mod`.
