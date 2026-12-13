<!-- axiloom-spec-sync: key=CONF-016 type=conformance state=accepted rev_no=4 rev_id=rev_6tqrsynq23twlvuynudxxitdim -->

> **Key:** `CONF-016` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_6tqrsynq23twlvuynudxxitdim`)
> **Grounded On:** [SPEC-025](./SPEC-025.md)

# CONF-016: Executable Conformance Vectors for SPEC-025 (Attachment Provider v1, Launch Env Policy & Live Doctor)

## 1. Suite Metadata
- **Governing Specification:** `SPEC-025` (`HW-ATT-001`..`HW-ATT-006`)
- **Vector Runner:** `rust-test` (`cargo nextest` across `haligward-wire`, `haligward-shell`, `haligward-cli`, and `haligward-conformance`) + `go test -race -count=1 ./pkg/launchspec/...` (`haligward-pantheon`)
- **Vector Paths:** `crates/haligward-shell/tests/attachments_v1.rs`, `crates/haligward-shell/tests/e2e_cli.rs`, `crates/haligward-conformance/tests/conf015.rs`, `pkg/launchspec/launchspec_test.go`

## 2. Executable Conformance Cases
1. **`CONF-016-01` (`HW-ATT-001` LaunchSpec Parity & Validation):** 13-field backwards compatibility; `mode`/`extra_args`/`attachments` round-trip in Rust & Go; negative vectors for unknown fields, slot regex, duplicates, >16 attachments, param regex/count/512B/ASCII-control bytes.
2. **`CONF-016-02` (`HW-ATT-002` Host Attachment Registry & CLI):** `haligward attachment set|list|check|unset`, defaults (`timeout_seconds=2`, `enabled=true`, `allowed_env_keys=[]`), absolute executable enforcement, timeout `1..=15`, system locks.
3. **`CONF-016-03` (`HW-ATT-003` Subprocess Execution & Dual Env Gate):** `ok`/`degraded`/`unavailable` flows; `allowed_env_keys` + S4 denylist (`PATH`, `LD_PRELOAD`, `ANTIGRAVITY_HOME`, `HTTP_PROXY`, `NPM_CONFIG*`) -> `env_key_refused`; all 7 synthesized host errors (`slot_unbound`, `slot_disabled`, `provider_missing`, `provider_timeout`, `provider_exec_failed`, `provider_invalid_json`, `env_key_refused`), process group reaping & 64 KiB cap.
4. **`CONF-016-04` (`HW-ATT-004` Failure Policy, `startup.log` `0o600` & Observability):** `required: false` continues with `[WARN]` banner, `0o600` key-only `startup.log` (never raw env values), `HALIGWARD_ATTACHMENTS_STATUS`, `HALIGWARD_STARTUP_LOG`, and `startup_attachments` payload; `required: true` aborts fail-closed after writing `startup.log`.
5. **`CONF-016-05` (`HW-ATT-005` Baseline Launch Env & Antigravity Credential-Store Policy):** `launch-compile` receives baseline safe `PATH` + managed-home overlay; `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` emitted strictly for `file` or `isolated`, NEVER for `keychain`.
6. **`CONF-016-06` (`HW-ATT-006` `up` JSON Parity, Ergonomics & `doctor --live`):** `up --dry-run` passes `--json`; `up` supports `--fresh`/`--restart`/`--attach` with fail-closed validation; `doctor --live` runs real `env resolve` + `launch-compile` + `up --dry-run`.
