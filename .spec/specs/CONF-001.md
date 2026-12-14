<!-- axiloom-spec-sync: key=CONF-001 type=conformance state=accepted rev_no=5 rev_id=rev_whta5aqf5pt4xt7tmywnxekbie -->

> **Key:** `CONF-001` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r5` (`rev_whta5aqf5pt4xt7tmywnxekbie`)
> **Grounded On:** [REG-001](./REG-001.md), [SPEC-004](./SPEC-004.md), [SPEC-005](./SPEC-005.md), [SPEC-006](./SPEC-006.md)

# CONF-001: Haligward Core Context, Skill, CCJ-1, SkillCheck & Managed-Home Conformance Suite (SPEC-004, SPEC-005, SPEC-006)

- **Governing SPECs:** `SPEC-004`, `SPEC-005`, `SPEC-006`, `REG-001`
- **Vector Paths (`props.vector_path`):** `internal/contextpkg/contextpkg_test.go,internal/contextlock/contextlock_test.go,internal/contextmaterialize/contextmaterialize_test.go,internal/skillcheck/skillcheck_test.go,internal/ccj/ccj_test.go,internal/envmarker/envmarker_test.go,internal/crossconformance/crossconformance_test.go`
- **Runner Tool (`props.runner_tool`):** `TOOL-001` (`go test -race -count=1 ./internal/contextpkg/... ./internal/contextlock/... ./internal/contextmaterialize/... ./internal/skillcheck/... ./internal/ccj/... ./internal/envmarker/... ./internal/crossconformance/...`)

## Positive & Negative Test Vectors
1. **Context Closure & Materialization (`SPEC-004`):** Relative requires containment, lock v1/2/4/5/6 determinism, Kahn order + precedence, `curator-root-context-v2` header/hash drift detection.
2. **Skill Packaging & 4 Guards (`SPEC-005`):** Schema v1..9 admission (v10 refused), two-level filtering, broken links, `SKILL.md` size cap, hidden Unicode/secret rejection, script shebang/exec checks, `CCJ-1` safe integers & no floats, `codex-quick-validate-v1` exit codes `0..3`.
3. **Managed Homes (`SPEC-006`):** `.agent-environment.json` v1/2/3/7 (Codex Seed C), flag-home transport v7, immutable snapshots v1/v2.
