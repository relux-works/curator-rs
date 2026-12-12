<!-- axiloom-spec-sync: key=CONF-006 type=conformance state=accepted rev_no=3 rev_id=rev_sca33eui2u7kjrgvzg3lu4f5c4 -->

> **Key:** `CONF-006` · **Type:** `conformance` · **State:** `accepted` · **Support:** `unsupported` · **Revision:** `r3` (`rev_sca33eui2u7kjrgvzg3lu4f5c4`)
> **Grounded On:** [SPEC-012](./SPEC-012.md)

# CONF-006: Agent-Facing API (agentquery) Conformance Suite for haligward & haligward-configurator (SPEC-012)
## Conformance Vector Suite for SPEC-012 (Agent-Facing API on `haligward` & `haligward-configurator`)
Executable Go test suites validating `HW-API-001..008`:
1. **`internal/agentapi/agentapi_test.go`**:
   - Client schema (`haligward q` / `m` / `guide`): `schema()`, `guide()`, `guide(topic=...)`, `runtimes()` with filters (`enabled`, `harness`, `tier`, `available`), field projection (`{ id models }`), presets (`minimal`, `overview`, `full`), `tiers()`, `profiles()`, `environments()`, `sessions()` (with & without sanctuary state dir), `summary()`, semicolon batching (`runtimes(); tiers(); summary()`), `compact` vs `json` rendering, and `use_profile` dry-run/apply.
   - Configurator schema (`haligward-configurator q` / `m` / `guide`): `schema()`, `guide()`, `status()` (zero-config & configured), `vocabularies()`, `knobs(group=...)`, `runtimes()`, `credential_stores()`, `env()`, `top()` (including secret refusal), `validate()`, and all mutations (`set_credential_store`, `unset_credential_store`, `set_runtime`, `enable_runtime`, `disable_runtime`, `unset_runtime`, `set_env`, `unset_env`, `set_top`, `unset_top`, `set_startup_verification`) including Layer-1 enum `AllowedValues` recovery hints, `--dry-run` zero-write proof, `--confirm` destructive guard, and system-lock refusal.
2. **CLI Integration Tests (`cmd/haligward-configurator/main_test.go` & `cmd/haligward/agent_api_test.go`)**:
   - End-to-end CLI execution of `haligward guide`, `haligward schema`, `haligward q 'runtimes()'`, `haligward q 'runtimes() { id models }; summary()' --format json`, `haligward-configurator guide`, `haligward-configurator q 'schema()'`, `haligward-configurator m 'set_credential_store(...)' --dry-run`, destructive `--confirm` refusal & acceptance, cross-CLI mutation visibility, `TestRegisteredSubcommandHelpNoWrites`, and `skills/haligward-configurator/SKILL.md` lint.
3. **Boundary & Race Gates**:
   - CLI surface parity across compatibility aliases (`SPEC-013`).
   - Zero harness-ID literals in `internal/agentquery/`, `internal/agentapi/`, `cmd/haligward-configurator/`, and `cmd/haligward/agent_api.go`.
   - Zero PII/personal paths/hostnames in Git.
   - Full `-race -count=1` via `TOOL-001`.
