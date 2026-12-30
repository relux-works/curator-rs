# CI Gates and Tooling

Continuous integration runs through [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)
and release publication through [`.github/workflows/release.yml`](../.github/workflows/release.yml),
mirrored locally via `Makefile` and `rust-test` offloaded lanes.

## Active Policy and Release Gates

| Gate | Purpose | Command |
| --- | --- | --- |
| Employer name gate | Ensures no internal or employer names appear in the public repository | `bash .github/ci/naming-gate.sh` |
| Release source gate | Rejects `replace`/`exclude` directives in `go.mod` and verifies release tags descend from `origin/main` | `bash .github/ci/release-source-gate.sh` |
| Release workflow gate | Verifies normal CI and release workflows invoke the release source gate unconditionally in order | `bash .github/ci/release-workflow-gate.sh` |
| GoReleaser channel gate | Verifies `.goreleaser.yml` keeps `skip_upload: "auto"` and `release.prerelease: "auto"` and stays wired in `ci.yml` | `go test -count=1 ./tools/goreleaserconfig/` |
| Test env isolation helper | Standalone Bash+Node Git/home isolation helper tested by `internal/testgitenv` | `.github/ci/isolate-test-env.sh` |

## Rust, Lean 4, and Conformance Gates

Authoritative CLI and verified-core checks live under `crates/` and `lean/`:

- **Clippy & workspace tests:** `cargo clippy --locked --workspace --all-targets -- -D warnings` and `cargo test --workspace --locked` (or `cargo nextest run --locked --workspace`).
- **Conformance suites (`CONF-013`..`CONF-023`):** `crates/curator-conformance` replays the pinned vector suites under `conformance/vectors/` and enforces Gate-4 LOC ceilings and core purity (`#![no_std]`, `#![forbid(unsafe_code)]`).
- **Verified-core proof-tree attestation:** `make rust-proof-tree REMOTE=<build-host>` verifies Charon + Aeneas extraction (zero drift), Lean 4 `lake build` + `CheckAxioms.lean` (`{propext, Classical.choice, Quot.sound}` only), bidirectional shell-seam audit, target-keyed conformance tests, and schema v3 `lean/proof-attestation.json` parity.

## Active Go OS-Seat, Proxy, and Firewall Gates

Active Go packages (`cmd/curator-seat`, `cmd/curator-proxy`, `cmd/curator-firewall`, `pkg/seatmail`, and their `internal/` support packages) are gated by:

- `gofmt -l cmd internal pkg tools` (zero formatting diffs) and `go vet ./...`
- `CGO_ENABLED=1 go test -race -count=1 ./...` on macOS and Linux
- `CGO_ENABLED=0 go test -count=1 ./...` on Linux and `CGO_ENABLED=0 go test -count=1 -run '^TestDarwinNoCGOFailsClosedOnSandboxAndACL$' ./cmd/curator-seat` on macOS
- Active Go harness boundary checks (`go test -race -count=1 ./internal/providers/... ./internal/harnessboundary/...`)
