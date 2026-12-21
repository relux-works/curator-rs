# Agent instructions for this repository

This repository is public. Everything committed here, including research notes and documentation, is visible to anyone.

## Workflow (Axiloom)

- Project tracking (`knowledge`, `taskboard`, `release`) lives in **Axiloom** (local workspace binding in gitignored `.axiloom.json`).
- Start every task with `axiloom guide --with-status` and follow the live project & dimension playbooks.
- Never commit `.axiloom.json` or local workspace state.

## Authoritative Implementation & Legacy Go Policy

- **Rust (`crates/` + `lean/`) is the authoritative production implementation** for `curator` (`curator-rs`).
- Active Go OS-seat/proxy/firewall binaries (`cmd/curator-seat`, `cmd/curator-proxy`, `cmd/curator-firewall`, `internal/seat*`) remain supported here; legacy Go CLI packages are frozen/retired (`relux-works/curator-go`).
- Sibling runtime provider repositories (e.g., `curator-runtime-go`) remain active Go and are governed by their own repositories.

## Verification, Acceptance & Build Offload

- **Real-Seam Acceptance Gate (Mandatory):** Before claiming any change shipped, execute the real live operator command against the real installed binaries (never stubs-only) — covering at least one positive path and one negative/refusal path — with zero shadow configs or unverified mock detours.
- **Strict Build/Test Offload:** Offload all heavy worker `cargo` / `rust-test` / `go` / Lean builds and test suites to the bound secondary build host (`work-mac`, e.g., `rust-test --remote work-mac --ssh-forward-agent`); do not run heavy builds or full test suites locally on the primary workstation.

## Local Harness Probe Hygiene

- **Never touch the host OS Keychain or pop up GUI dialogs during local probes/tests:** Running `agy` without `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` reads/mutates the shared host OS keychain (`keyringAuth`), and probing against a failing or stub proxy can wipe the host OAuth keychain entry and break every headless seat on the machine.
- Every local `agy` probe or test MUST export `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` and `BROWSER=/usr/bin/false`, use an isolated temporary `ANTIGRAVITY_APP_DATA_DIR` + `--gemini_dir` seeded with a dummy `antigravity-oauth-token` and `cache/onboarding.json` fixture, and route `HTTP_PROXY`/`HTTPS_PROXY` strictly to a local loopback stub proxy (zero real OAuth or browser launches).
- On macOS, prefer compiled Go test binaries (`go test`) or `127.0.0.1` Unix/existing fixtures over ad-hoc `python3` TCP `listen()` scripts so tests never trigger host Application Firewall GUI dialogs.

## Rules

- Never commit secrets, credentials, personal paths or addresses, or the names of clients or employers.
- Never store another operator's private product material in this repository.
