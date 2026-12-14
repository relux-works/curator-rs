<!-- axiloom-spec-sync: key=CONF-010 type=conformance state=accepted rev_no=4 rev_id=rev_s3gn5qy4h75wbd6fmc62262ene -->

> **Key:** `CONF-010` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_s3gn5qy4h75wbd6fmc62262ene`)
> **Grounded On:** [REG-001](./REG-001.md), [SPEC-017](./SPEC-017.md)

# CONF-010: OS Seat Provider (haligward-seat) & Zero-Secret Provisioning Conformance Suite (SPEC-017)

- **Governing SPEC:** `SPEC-017` (`HW-SEAT-001..009`), `REG-001`
- **Vector Paths (`props.vector_path`):** `internal/seatstore/seatstore_test.go,internal/seatprobe/seatprobe_test.go,cmd/haligward-seat/main_test.go`
- **Runner Tool (`props.runner_tool`):** `TOOL-003` (`go test -race -count=1 ./internal/seatstore/... ./internal/seatprobe/... ./cmd/haligward-seat/...`)

## Positive & Negative Test Vectors
1. **Zero-Secret Guard:** Verify `zero_secrets_in_seat` passes on clean seat (`*.pub` + `insteadOf` + dummy auth) and fails closed (`seat_secret_detected`) when any private key or real bearer token is planted.
2. **Worktree & Provider Boundary:** Verify `git-cow` / `git worktree` staging/cleanup and provider-driven `seatprobe` invocation via `providers.session_host` / `providers.runtime_provider`.
