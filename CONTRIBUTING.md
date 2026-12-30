# Contributing to Curator

Curator follows a small set of working agreements. They are binding for every change, human or agent authored. See [AGENTS.md](AGENTS.md) and [docs/ci-gates.md](docs/ci-gates.md) for active verification rules.

## Workflow

- Work (`knowledge`, `taskboard`, `release`) is tracked in **Axiloom** via the `axiloom` CLI (local workspace config in gitignored `.axiloom.json`). Run `axiloom guide --with-status` before mutating state.
- Spec first: the protocol specification (cited as `Spec §N.M`) is the source of truth. When implementation and spec disagree, stop and resolve the spec question before coding around it.

## Commits

- Discrete and meaningful: one logical step per commit, imperative subject, a body explaining what and why.
- Signed: SSH signature, verified on GitHub.
- Tests accompany the change in the same commit; a phase closes only with green CI on Linux (`ubuntu-latest`) and macOS (`macos-latest`).

## Test environment

Active Go tests (`cmd/curator-seat`, `cmd/curator-proxy`, `cmd/curator-firewall`,
`internal/...`, `pkg/seatmail`, `tools/goreleaserconfig`) isolate inherited Git
and agent-home variables through `internal/testgitenv.Isolate` in `TestMain`.
Run Go checks with `go test -race -count=1 ./...` and Rust workspace checks with
`cargo test --workspace --locked` (offloaded to the configured build host per
[AGENTS.md](AGENTS.md)).

## Code

- Rust (`crates/` + `lean/`) is the authoritative CLI and verified-core implementation; Go (`cmd/curator-seat`, `cmd/curator-proxy`, `cmd/curator-firewall`, `pkg/seatmail`) follows stdlib-first hygiene.
- Error messages that the spec words normatively keep the same information content.

## Naming

- The name of the alternative protocol implementation appears exactly once in this repository: the README section about the open protocol. CI enforces this with a case-insensitive grep (zero matches outside README.md, exactly one inside). Protocol file names (`Skillfile.json`, `csk-skill.json`, `.csk-install.json`, `.csk-managed.json`) are part of the wire format and are used as-is.

## Prose

- Docs and board cards are plain technical English: no em dashes, no guillemets, human grammar.

## License

Apache License 2.0. By contributing you agree that your contributions are licensed under it.
