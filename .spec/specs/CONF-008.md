<!-- axiloom-spec-sync: key=CONF-008 type=conformance state=accepted rev_no=4 rev_id=rev_5lxvhilpmdve2ugrqjgiyubdc4 -->

> **Key:** `CONF-008` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_5lxvhilpmdve2ugrqjgiyubdc4`)
> **Grounded On:** [SPEC-015](./SPEC-015.md), [SPEC-016](./SPEC-016.md)

# CONF-008: Declarative LaunchSpec, Fleet Up & Provider Integration Conformance Suite (SPEC-015, SPEC-016)
## 1. Abstract, Scope & Non-Goals
Executable conformance vector suite verifying `SPEC-11` (`HW-SEAT-001..004`, `HW-VER-001..002`, `HW-SAN-001`) across `haligward-pantheon`, `haligward`, and `haligward-sanctuary`.

## 2. Vector Inventory & Runner Mapping
- `props.runner_tool`: `TOOL-001` (`go test -race -count=1`)
- `props.vector_path`: `pkg/launchspec/launchspec_test.go`, `pkg/capabilitydrift/drift_test.go`, `cmd/haligward/up_test.go`, `cmd/haligward/doctor_test.go`, `internal/sessionhost/reminders_test.go`, `internal/sanctuarycli/up_test.go`
- Positive vectors: declarative `launch.json` round-trip & compile (`agy`/`claude`/`codex`), sticky override persistence vs `--once` non-mutation, 1-line banner formatting, `resume: "last"` using `runtime.json` `last_conversation_id` vs `--continue` fallback, `backend` defaulting to `native`, sliding window `[current-2..current]` admission, live CLI capability probe pass, `sanctuary up --all`/`--tag`, reminder latest-wins coalescing in interactive & headless queues, hard-stop/revive zero-loss `GoalChain`/`Reminders`/`WakeHooks`.
- Negative vectors: unknown fields / raw `command` field rejected in `launch.json`, seat traversal (`../bad`) rejected, missing `launch.json` on `up`, major version cutover refusal, missing required flag drift detection (`capability_drift_missing_flag`), schema drift detection (`capability_drift_schema`).
