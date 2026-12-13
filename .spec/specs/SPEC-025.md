<!-- axiloom-spec-sync: key=SPEC-025 type=spec state=accepted rev_no=4 rev_id=rev_pdtdffro7snisx5qggpydr6wey -->

> **Key:** `SPEC-025` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_pdtdffro7snisx5qggpydr6wey`)
> **Grounded On:** [AXIOM-261126-39atr4](./AXIOM-261126-39atr4.md), [SPEC-007](./SPEC-007.md), [SPEC-024](./SPEC-024.md)
> **Supports:** [CONF-016](./CONF-016.md), [SPEC-026](./SPEC-026.md)

# SPEC-025: Abstract Seat Attachments (`attachment-provider/v1`), Launch Environment Policy & One-Command Seat Lifecycle (HW-ATT-001..006)

## 1. Abstract, Scope & Non-Goals
This specification defines:
1. Pluggable **Abstract Seat Attachments** (`attachment-provider/v1`), including the backwards-compatible `attachments` declaration on `launch-spec/v1`, the host attachment registry (`/attachments/<slot>`), bounded subprocess execution, S4/allowlist environment gating, `0o600` key-only JSONL startup logs, degraded banners, and child status exports.
2. **Launch Environment Policy Amendments** (`INC-001`): baseline safe host environment (`PATH` and allowlisted non-secret host vars) in `launch-compile` requests, and credential-store-gated emission of Antigravity's file-token storage override (`AGY_CLI_FORCE_FILE_TOKEN_STORAGE`).
3. **One-Command Seat Lifecycle & Live Doctor Verification**: deterministic `--json` handoff on `haligward up` (including `--dry-run`), ergonomic `--fresh`, `--restart`, and `--attach` switches on `haligward up`, and non-mock `haligward doctor --live` end-to-end verification.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Concrete attachment provider implementations (such as messaging buses, issue/board tools, or identity signers), external runtime providers (`SPEC-007`), and supervised session hosts are strictly out of scope. Haligward MUST reference attachments exclusively by abstract slot identifiers and NEVER hardcode external product names, paths, or binaries.

## 2. Terminology & Numbered Rule Inventory
- `HW-ATT-001` (`decided`): **Abstract Seat Attachment Schema (`launch-spec/v1` Additive Fields):** `LaunchSpec` MUST accept optional backwards-compatible `mode` (`""` | `"interactive"` | `"headless"`), `extra_args` (array of ASCII-control-free strings), and `attachments` (array of at most 16 `SeatAttachment` objects), omitting empty/absent fields so existing 13-field specs keep identical canonical JSON. Each `SeatAttachment` MUST enforce `deny_unknown_fields` with `slot` matching `^[a-z][a-z0-9_-]{0,31}$` (unique across the seat), optional `required` boolean (default `false`), and optional `params` string-to-string map (at most 16 entries, keys matching `^[a-z][a-z0-9_-]{0,31}$`, values `<= 512` bytes with no ASCII control bytes `< 0x20` or `0x7f`).
- `HW-ATT-002` (`decided`): **Host Attachment Registry (`/attachments/<slot>` & CLI):** Machine configuration (`schema_version >= 5`) MUST support `/attachments/<slot>` entries validated with `deny_unknown_fields`: `executable` (absolute path passing provider executable hygiene), optional `args` (`<= 64` NUL-free strings), `allowed_env_keys` (default `[]`, `<= 64` valid env keys), `timeout_seconds` (default `2`, closed range `1..=15`), and `enabled` (default `true`). System policy MAY lock `attachments` or `attachments.<slot>`. CLI MUST expose `haligward attachment list|set|unset|check [SLOT] [--executable PATH] [--args JSON] [--allow-env JSON] [--timeout-seconds N] [--enabled BOOL]`.
- `HW-ATT-003` (`decided`): **Bounded `attachment-provider/v1` Subprocess & Dual Env Gate:** Each probe MUST execute `<executable> <args...>` in its own process group with a clean host environment (`PATH`, `HOME`, `USER`, `LOGNAME`, `TMPDIR`, `LANG`, `LC_ALL` only), JSON `AttachmentRequest` on stdin (`protocol`, `op: "prepare"|"check"`, `slot`, `seat`, `profile`, `workspace`, `session_dir`, `params`), stdout capped at `64 KiB`, and hard timeout `timeout_seconds` (`1..=15s`, reaping the process group on timeout or completion). Every returned `env` key MUST pass BOTH `allowed_env_keys` AND Haligward's S4 forbidden-env denylist (`PATH`, `HOME`, `LD_*`, `DYLD_*`, `*_PROXY`, `NPM_CONFIG*`, harness home selectors, manager namespaces, credential keys). Any disallowed key MUST discard all env bindings from that slot and synthesize `status: "unavailable"`, `error.code: "env_key_refused"`. Host failures MUST synthesize closed error codes: `slot_unbound`, `slot_disabled`, `provider_missing`, `provider_timeout`, `provider_exec_failed`, `provider_invalid_json`, `env_key_refused`.
- `HW-ATT-004` (`decided`): **Best-Effort Default, Fail-Closed Required Policy & Secret-Free Observability:**
  - `required: false` (default): seat launch MUST proceed on `degraded` or `unavailable` outcomes.
  - `required: true`: seat launch MUST abort fail-closed on `unavailable` AFTER appending the `startup.log` record.
  - Every non-dry-run seat launch declaring attachments MUST append one `0o600` JSONL line (refusing symlinks on the log path and ancestors) to `sessions/<seat>/startup.log`: `{ts, seat, overall_status, attachments: [{slot, provider, required, status, env_keys, warnings, error, duration_ms}]}`. Raw environment values MUST NEVER be logged — ONLY sorted key names (`env_keys`).
  - Whenever any attachment outcome is `degraded` or `unavailable`, `haligward up` (and before `--attach`) MUST print an unmistakable `[WARN]` banner to stderr naming the seat, slot, status, error/warning code, message, hint (when present), and `startup.log` path.
  - `haligward run` MUST export approved slot env bindings plus `HALIGWARD_ATTACHMENTS_STATUS` (comma-separated `<slot>=<status>[:<code>]` summary) and `HALIGWARD_STARTUP_LOG=<abs-path>` into the launched harness child (with managed-home selectors applied last so attachments can never shadow managed homes).
  - `haligward up` MUST include `startup_attachments` in the JSON payload piped to the session-host provider so the session host may persist `startup_attachments` in `state.json` and surface it in `status`/`guide`/`inspect`/`doctor`.
- `HW-ATT-005` (`decided`): **Launch-Compile Baseline Safe Env & Antigravity Credential-Store Gating (Amends `SPEC-024` `HW-PARITY-007`):**
  - `haligward run` MUST populate `LaunchCompileRequest.env` with baseline safe host environment variables (`PATH`, `HOME`, `USER`, `LOGNAME`, `TMPDIR`, `TERM`, `LANG`, `LC_ALL`, plus configured `environments.passable_env_names` filtered by safe-key hygiene) overlaid with managed-home bindings (managed-home selectors winning on collision), so external runtime providers can locate harness binaries across all four catalog harnesses.
  - `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` MUST be emitted for `antigravity` ONLY when its effective `credential_store` is `"file"` OR its effective `isolation` is `"isolated"`, and MUST NEVER be emitted when `credential_store` is `"keychain"` (or shared `"native"`).
- `HW-ATT-006` (`decided`): **One-Command `up` Parity & Ergonomics + Live Doctor Smoke:**
  - `haligward up` MUST always pass `--json` to the configured `session_host` provider (including under `--dry-run`) so structured JSON responses are guaranteed.
  - `haligward up [SEAT|--all] [--fresh] [--restart] [--attach]` MUST forward `--restart` when `--restart` or `--fresh` is requested, mark `fresh: true` / `resume: "new"` in the piped request (clearing non-symlink `sessions/<seat>/runtime.json` when `--fresh` and not `--dry-run`), refuse `--attach` with `--all` or `--dry-run`, and on `--attach` invoke the configured `session_host` `attach --home <home> --execution <seat>` interactively after printing any degraded attachment `[WARN]` banner.
  - `haligward doctor [--harness ID] [--strict] [--live]` MUST include attachment probe summaries (`op: "check"`) and, under `--live`, run real non-mock `env resolve`, `launch-compile`, and `up --dry-run` checks.

## 3. State Machine, Verdict Semantics & Data Model
- **Attachment Probe Lifecycle:** `Declared(slot, required, params) -> LookupRegistry(/attachments/<slot>) -> [slot_unbound | slot_disabled | SpawnBounded(timeout 1..=15s, cap 64 KiB, own PGID)] -> DecodeReply -> DualEnvGate(allowed_env_keys && !S4) -> Outcome(ok | degraded | unavailable) -> AppendStartupLog(0o600, keys_only) -> Gate(required && unavailable => Refuse; else Admit + Banner + ChildEnv)`.
- **Overall Seat Attachment Status:** `"unavailable"` if any slot is `"unavailable"`, else `"degraded"` if any slot is `"degraded"`, else `"ok"`.
- **Verdicts:** `Admit` (all required slots `ok` or `degraded`); `Refuse` (`invalid_knob_value`, `provider_timeout_out_of_bounds`, `invalid_provider_executable`, `path_escape_refused`, or required attachment unavailable); `Close` (`provider_exec_failed`, `provider_timeout`, `provider_not_found`, `provider_invalid_response`).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **Protocol Identifier:** `attachment-provider/v1` (stdin JSON request, stdout JSON reply `<= 65,536` bytes, exit `0` for valid protocol replies).
- **CLI Surfaces:**
  - `haligward attachment list|set|unset|check [SLOT] [--executable PATH] [--args JSON] [--allow-env JSON] [--timeout-seconds N] [--enabled BOOL]`
  - `haligward up [SEAT|--all] [--fresh] [--restart] [--attach]`
  - `haligward doctor [--harness ID] [--strict] [--live]`
- **Synthesized Host Error Codes:** `slot_unbound`, `slot_disabled`, `provider_missing`, `provider_timeout`, `provider_exec_failed`, `provider_invalid_json`, `env_key_refused`.

## 5. Honest Threat Model & Security Invariants
- **Privilege Escalation via Attachment Env Injection:** A compromised or misconfigured attachment provider could attempt to inject `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PATH`, `HTTP_PROXY`, `NPM_CONFIG_*`, or harness home selectors (`ANTIGRAVITY_HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `KIMI_CODE_HOME`). Enforcing BOTH an explicit per-slot `allowed_env_keys` allowlist AND Haligward's unconditional S4 denylist, dropping all bindings from a violating slot, and applying managed-home selectors last guarantees attachments cannot hijack execution or redirect managed homes.
- **Secret Leakage in Startup Logs & Banners:** `sessions/<seat>/startup.log` is created/appended with mode `0o600`, symlink-free checks, and records strictly `env_keys` (key names only), NEVER raw env values.
- **Hung or Runaway Attachment Subprocesses:** Running each probe in its own process group (`setpgid`) with a `1..=15s` hard deadline and `64 KiB` output cap prevents slow or broken external tools from hanging seat startup or exhausting memory.
- **Keychain Auth Breakage on macOS:** Gating `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` strictly on `file` or `isolated` prevents overriding Keychain credentials when `credential_store == "keychain"`.

## 6. Conformance Matrix
| Rule | Verification Target | Executable Suite |
| --- | --- | --- |
| `HW-ATT-001` | `LaunchSpec` `mode`/`extra_args`/`attachments` parity & strict validation (Rust + Go) | `CONF-016-01` |
| `HW-ATT-002` | `/attachments/<slot>` config validation, locks & `haligward attachment` CLI | `CONF-016-02` |
| `HW-ATT-003` | `attachment-provider/v1` runner, dual env gate & all 7 synthesized host errors | `CONF-016-03` |
| `HW-ATT-004` | `required` vs `best_effort`, `0o600` key-only `startup.log`, `[WARN]` banner, child env | `CONF-016-04` |
| `HW-ATT-005` | `launch-compile` baseline `PATH` env & Antigravity `file`/`isolated` vs `keychain` policy | `CONF-016-05` |
| `HW-ATT-006` | `up --dry-run` `--json` parity, `--fresh`/`--restart`/`--attach` & `doctor --live` | `CONF-016-06` |
