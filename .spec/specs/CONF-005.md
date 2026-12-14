<!-- axiloom-spec-sync: key=CONF-005 type=conformance state=accepted rev_no=4 rev_id=rev_qjzwlufa53q3uyufiiudhztsnm -->

> **Key:** `CONF-005` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_qjzwlufa53q3uyufiiudhztsnm`)
> **Grounded On:** [SPEC-011](./SPEC-011.md)

# CONF-005: haligward-configurator & Shared Machine Config Engine Conformance Suite (SPEC-011)
## Conformance Vector Suite for SPEC-011 (`haligward-configurator`)
Executable Go test suites validating `HW-CFG-001..009`:
1. **`internal/machineconfig/machineconfig_test.go`**:
   - Positive & negative tests for `ShowEnv`/`SetEnv`/`UnsetEnv` (2-segment & 3-segment `credential_store`, bidirectional `runtimes` sync, `isolation`, `overlays`, `source_signers`, `mcp_package_allowlist`, system lock refusal).
   - Positive & negative tests for `ShowTop`/`SetTop`/`UnsetTop` (`security_posture` schema `1->2` promotion, `adapter_mode`, `default_agents`, locked-key refusal, secret key `build_ssh`/`build_https` refusal, atomic disk preservation on error).
   - `BuildConfiguratorGuide` with existing config, missing config (`config.exists=false`), locked system config, and secret-free projection checks.
   - `BuildRuntimeGuide` and `SetRuntime`/`ToggleRuntime`/`UnsetRuntime` parity.
2. **`cmd/haligward-configurator/main_test.go`**:
   - CLI end-to-end tests for `guide` (Markdown & `--json` `haligward-configurator-guide/v1`, zero-config & configured), `show`, `validate`, `get`/`set`/`unset` (top-level & `environments.*` forwarding), `env show|set|unset`, `runtime guide|list|set|enable|disable|unset`, `startup-verification`, `--config <path>`, zero-write `-h`/`--help`/`help`, and stderr/exit-code contracts.
   - Cross-CLI parity test verifying mutations made via `haligward-configurator` are immediately visible to `haligward runtime guide` and `haligward env config show` (and vice versa).
3. **Regression & Boundary Gates**:
   - CLI surface parity across compatibility aliases (`SPEC-013`).
   - Zero harness-ID literals in `internal/machineconfig/*.go` and `cmd/haligward-configurator/*.go`.
   - `skills/haligward-configurator/SKILL.md` exists, <= 45 lines, valid YAML frontmatter, zero hardcoded host paths/secrets.
   - Full `-race -count=1` execution via `TOOL-001`.
