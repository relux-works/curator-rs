<!-- axiloom-spec-sync: key=SPEC-016 type=spec state=accepted rev_no=4 rev_id=rev_tg3eyd3wickuqubhyeexezsxm4 -->

> **Key:** `SPEC-016` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_tg3eyd3wickuqubhyeexezsxm4`)
> **Grounded On:** [SPEC-007](./SPEC-007.md)
> **Supports:** [CONF-008](./CONF-008.md)

# SPEC-016: Declarative LaunchSpec, Fleet Up & Abstract SessionHost / RuntimeProvider Integration (HW-FLEET-001..007)
## 1. Abstract, Scope & Non-Goals
Governs declarative `LaunchSpec`, per-seat state (`seats/<name>/{launch.json,runtime.json}` unified cleanly with Sanctuary session directories), `haligward up` / `haligward-sanctuary up --all`, the Pantheon sliding CLI version-support window (`[current-2..current]` minors with clean major-bump cutover), explicit capability-drift diagnostics (`doctor`), native interactive backend default, and Sanctuary reminder coalescing & crash/revive guarantees.

Scope:
- `haligward-pantheon/pkg/launchspec`: declarative `LaunchSpec` (`launch-spec/v1`) and `RuntimeSnapshot` (`seat-runtime/v1`) schemas, atomic `0600` persistence, sticky override merger, compiler to `interactiverun.Build`, and 1-line startup banner.
- `haligward-pantheon/pkg/capabilitydrift` & `docs/version-support-policy.md`: zero exact/minor upper-bound CLI pins, sliding `[current-2..current]` minor window + major cutover policy, live `--version`/`--help`/schema drift probes for `agy`, `claude`, `codex`, `kimi`.
- `haligward`: `haligward run --seat <name>` (sticky override save unless `--once`/`--no-save`), `haligward up <seat>`, and `haligward doctor` (byte-identical `cmd/haligward`, zero harness-ID literals under `internal/harnessboundary`).
- `haligward-sanctuary`: `haligward-sanctuary up <seat|--all|--tag>`, `interactive_backend: native` first-class default, capability-drift checks in `doctor`, and latest-wins reminder coalescing in both interactive (`PendingInteractive`) and headless (`state.Records`) queues with zero-loss `GoalChain`/`Reminders`/`WakeHooks` crash/revive persistence.

Non-Goals:
- Storing raw shell command strings inside `launch.json`.
- Moving or breaking existing live `~/.haligward/sanctuary/sessions/*` or `~/.curator` state during rollout.

## 2. Terminology & Numbered Rule Inventory
Keywords MUST, MUST NOT, REQUIRED, SHALL, SHOULD, MAY follow RFC 2119 / RFC 8174.
- `HW-SEAT-001` (decided): Environment vs Seat Separation — `environments/<env>/` MUST remain static (profile, skills, MCP); each launch instance MUST own its seat directory (`launch.json`, `runtime.json`, isolated harness home, Sanctuary `state.json`). Single-seat shortcut `haligward run <env>` MAY default `--seat` to `<env>` when seat mode is active.
- `HW-SEAT-002` (decided): Declarative LaunchSpec Only — `launch.json` (`version: "launch-spec/v1"`) MUST contain only typed declarative fields (`seat`, `environment`, `harness`, `model`, `effort`, `permissions`, `cwd`, `workspaces`, `resume`, `supervisor`, `backend`, `tags`), MUST reject unknown fields, and MUST NOT store raw shell command strings.
- `HW-SEAT-003` (decided): Sticky Overrides & Startup Banner — `haligward run --seat <name>` and `haligward up <seat>` with override flags MUST atomically persist updated `launch.json` (`0600`) unless `--once` or `--no-save` (or `--dry-run`) is set, and MUST emit a single-line startup banner (`seat=... harness=... model=... effort=... perms=... backend=... cwd=... resume=... [saved|once|up|dry-run]`).
- `HW-SEAT-004` (decided): Fleet Boot (`up`) & Native Default — `haligward up <seat>` and `haligward-sanctuary up <seat|--all|--tag>` MUST compile declarative `launch.json` via Pantheon at launch time and default interactive seats to `interactive_backend: native` (reserving `tmux` for headless/background or explicit `--backend tmux`).
- `HW-VER-001` (decided): Sliding Version-Support Policy — Pantheon adapters MUST NOT use exact or minor upper-bound CLI version pins on active ranges; active support MUST span `[current - 2 .. current]` minor versions within the current major, and on any major bump MUST cut over completely to the new major and drop the previous major plus all its minors.
- `HW-VER-002` (decided): Explicit Capability-Drift Diagnostics — Capability probes MUST check live CLI `--version`, required flags/subcommands in `--help`, and bundled model schema (`codex debug models --bundled`), surfacing detected CLI release + exact missing flag/field in `haligward doctor`, `haligward-sanctuary doctor`, and unverified-release launch errors.
- `HW-SAN-001` (decided): Reminder Coalescing (Latest Wins) & Zero-Loss Revive — Repeated firings of the same reminder ID while busy/fenced/frozen/dead MUST coalesce to the single latest pending entry in both `PendingInteractive` and headless `state.Records`; hard stop/revive MUST restore `GoalChain`, `Reminders`, and `WakeHooks` without loss and fire missed periodic intervals once.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Admit**: Valid `launch.json` + compatible CLI release/flags -> compile via Pantheon, persist sticky overrides (unless `--once`), emit banner, launch/boot seat.
- **Refuse**: Unknown JSON fields, raw shell fields, invalid seat name, missing `launch.json` on `up`, major version cutover, or missing required CLI flag -> fail closed with deterministic diagnostic.
- **Close**: `--dry-run` renders compiled launch plan without mutating `launch.json` or spawning child processes; already-live seats in `sanctuary up --all` are skipped cleanly unless `--restart`.

## 4. Wire / CLI / Config / Registry Contract
- `launch.json`: `{"version":"launch-spec/v1","seat":"...","environment":"...","harness":"...","model":"...","effort":"...","permissions":"native|yolo","cwd":"...","workspaces":[],"resume":"last|new|<id>","supervisor":"...","backend":"native|tmux","tags":[]}`.
- `runtime.json`: `{"version":"seat-runtime/v1","seat":"...","last_conversation_id":"...","profile_rev":"...","started_at":"...","exit_status":0}`.
- CLI: `haligward up <seat> [...]`, `haligward doctor [--json] [--harness <id>]`, `haligward-sanctuary up [<seat>|--all] [--tag <tag>] [--dry-run] [--restart]`.

## 5. Honest Threat Model, Security & Access Control Invariants
- Reject path traversal in seat identifiers (`..`, `/`, `\`).
- Write `launch.json` and `runtime.json` atomically with `0600` permissions; never persist ambient tokens or secrets.
- Never follow directory symlinks or mutate existing live `~/.haligward` (and `SPEC-013` legacy fallback) directories destructively.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- Governed by `CONF-008` executed via `TOOL-001` (`go test -race -count=1` on `work-mac`) across `haligward-pantheon`, `haligward`, and `haligward-sanctuary`, plus live host E2E on `codex 0.172.0`, `claude 2.1.333`, and `agy 1.5.21`.
- Maturity: `live-verified`.

> **Out-of-Scope Provider Boundaries (`SPEC-007`):** Sliding CLI version policy & capability drift belong to `providers.runtime_provider` (out of scope); crash/revive session supervision belongs to `providers.session_host` (out of scope); OS seat isolation belongs to `providers.seat_provider` (`SPEC-017`).
