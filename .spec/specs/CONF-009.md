<!-- axiloom-spec-sync: key=CONF-009 type=conformance state=accepted rev_no=4 rev_id=rev_zw2hwjyk6estak7vbx5pcqll4e -->

> **Key:** `CONF-009` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_zw2hwjyk6estak7vbx5pcqll4e`)
> **Grounded On:** [REG-001](./REG-001.md), [SPEC-007](./SPEC-007.md)

# CONF-009: Config-Driven Provider Registry (providers.*) & Drop-In Mock Replaceability Suite (SPEC-007)

- **Governing SPEC:** `SPEC-007` (`HW-PROV-001..009`), `REG-001`
- **Vector Paths (`props.vector_path`):** `internal/providers/providers_test.go,internal/providers/replaceability_test.go,internal/harnessboundary/check_test.go`
- **Runner Tool (`props.runner_tool`):** `TOOL-002` (`go test -race -count=1 ./internal/providers/... ./internal/harnessboundary/...`)

## Positive & Negative Test Vectors
1. **Zero Compile-Time Coupling:** Verify `haligward/go.mod` has zero `haligward-pantheon` dependency and `harnessboundary` passes.
2. **Closed 5-Role Config & Precedence:** Verify flag > env (`HALIGWARD_*`) > `config.json providers.*` > default `haligward-*`, unknown role refusal (`unknown_provider_role`), disabled provider refusal (`provider_disabled`), and `haligward-configurator` `providers`/`set_provider`/`unset_provider`.
3. **Mock Drop-In Replaceability:** Verify mock `figantheon`, `figantuary`, `figaseat`, and `figaproxy` executables replace default providers end-to-end with zero Haligward code changes.
