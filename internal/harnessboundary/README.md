# Harness Boundary Guard (`internal/harnessboundary`)

`internal/harnessboundary` statically verifies Go source boundaries without
executing harness adapters:

1. **Active Go Command & Provider Surface + Exception Ratchet (`TestNoHarnessBranches`, `TestCmdHaligwardMirrorBoundary`, `cmd/harnessgate`):**
   Scans active Go command, provider, and seat-store packages (`cmd/`,
   `internal/providers/`, `internal/seatstore/`, `internal/launchspec/`,
   `internal/capabilitydrift/`, `pkg/seatmail/`) against
   `testdata/vocabulary.json` plus `harnessregistry.IDs()`, enforces zero
   active exceptions (`testdata/exceptions.json`) against the immutable frozen
   baseline (`testdata/frozen-exceptions.json`), and blocks retired
   `cmd/haligward` mirror files. CI also runs `cmd/harnessgate --ci` to enforce
   monotonic historical predecessor ratcheting on `relux-works/curator-rs`.
2. **Adapter Effect Boundary (`TestAdapterEffectBoundary`):**
   Verifies every adapter under `internal/harness/*` stays within the closed
   pure-import allowlist (no direct filesystem, process, network, `unsafe`, or
   reflection effects).
3. **Adapter Surface Ownership & Registry Contracts (`TestAdapterSurfaceOwnership`, `TestStagedOperationsAndCapabilities`):**
   Verifies an independent expected inventory of all 8 registered adapters in
   `harnessregistry.IDs()` owns its `internal/harness/<id>` package and maps
   cleanly to all 11 `harnessapi.Capability` methods.

## Local Verification

```sh
go test -race -count=1 ./internal/providers/... ./internal/harnessboundary/...
```
