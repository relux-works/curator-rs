<!-- axiloom-spec-sync: key=SPEC-006 type=spec state=accepted rev_no=5 rev_id=rev_owx7ubojojulzfwkbwukr2m3dy -->

> **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r5` (`rev_owx7ubojojulzfwkbwukr2m3dy`)
> **Grounded On:** [AXIOM-261126-39atr4](./AXIOM-261126-39atr4.md)
> **Supports:** [CONF-001](./CONF-001.md), [REG-001](./REG-001.md), [SPEC-009](./SPEC-009.md), [SPEC-017](./SPEC-017.md)

# SPEC-006: Managed-Home Isolation, .agent-environment Markers, Credential Passthrough, Snapshot Launch & Explicit Workspace Pre-Trust (HW-ENV-001..010)

## 1. Abstract, Scope & Non-Goals
This specification defines Haligward's managed-home environment isolation layer: `.agent-environment.json` markers (`schema_version` in `{1, 2, 3, 7}` including Codex Seed C), env-var and flag-home transport bindings, credential passthrough policy enforcement, explicit path-scoped workspace pre-trust (`HW-ENV-010`), and legacy snapshot launch contracts.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Optional per-harness home metadata overrides are queried from an out-of-scope `runtime_provider` (`SPEC-007`). Credential storage backends (`keychain`/`file`/`native`) are governed by `SPEC-009`, zero-secret OS seats by `SPEC-017`/`SPEC-018`, and superseded legacy surfaces (`envsnapshot`, native-home takeover) by `SPEC-021`/`SPEC-024`.

## 2. Terminology & Numbered Rule Inventory
- `HW-ENV-001` (`decided`): **Closed Environment Marker Schemas:** `.agent-environment.json` MUST write strictly `schema_version` `3` (or `7` for Codex Seed C homes) and read strictly `{1, 2, 3, 4, 7}` (`v5..6` and `v8+` MUST fail closed).
- `HW-ENV-002` (`decided`): **Dedicated Isolated Managed Home:** Each Haligward environment MUST materialize an isolated home directory tree (root context, skills, MCP settings, environment marker) distinct from the operator's default `$HOME` so concurrent sessions never collide on shared state or locks.
- `HW-ENV-003` (`decided`): **Transport Modes (Env-Var & Flag-Home):** Launch fragments MUST support closed versions `v2`, `v4`, and `v7` (flag-home transport where the target harness supports CLI home flags rather than `HOME` override).
- `HW-ENV-004` (`decided`): **Preflight & Seed Verification:** Before first launch or sync, Haligward MUST enforce seed ownership/permission checks without copying arbitrary unapproved dotfiles.
- `HW-ENV-005` (`decided`): **Explicit Credential Passthrough Policy:** Environment variables and auth files linked into a managed home MUST be explicitly allowlisted by environment configuration and `SPEC-009` credential-store policy; ambient host secrets MUST NOT leak implicitly, and credential files MUST be linked via symlink rather than copied.
- `HW-ENV-006` (`decided`): **Zero-Secret Mode Compatibility:** When launched inside an OS-isolated seat with a capability proxy (`SPEC-017`/`SPEC-018`), managed-home seeding MUST inject ONLY non-secret dummy/macro placeholders and proxy CA/URL bindings while keeping real bearer tokens and private keys completely absent from the seat home.
- `HW-ENV-007` (`decided`): **Immutable Managed-Home Snapshots (Legacy/Superseded by `SPEC-021`):** Where legacy snapshot descriptors are validated, they MUST bind exact content digests and fail closed if snapshot files are mutated or missing.
- `HW-ENV-008` (`decided`): **Environment Resolution Precedence:** Active environment resolution MUST follow deterministic precedence: explicit `--profile`/`--env` flag > machine config current profile; ambiguous or missing environments MUST fail closed.
- `HW-ENV-009` (`decided`): **Atomic Sync & Drift Detection:** `haligward profile sync` / `status --check` MUST write updated markers and materialized files atomically and report exact drift diffs (non-zero exit under `--check`) rather than silently overwriting user-modified untracked files.
- `HW-ENV-010` (`decided`): **Explicit Path-Scoped Managed-Home Workspace Pre-Trust:** When an operator or launcher explicitly passes or approves `--workspace <dir>` (via `haligward run ... --workspace <dir>`, `haligward env resolve ... --workspace <dir>`, or a saved seat `cwd` in `haligward up`), Haligward MUST validate and canonicalize `<dir>` via `realpath` (`fs::canonicalize`) and pre-register **strictly that single canonical directory** in the managed harness config:
  - **Fail-Closed Path Refusals (`path_escape_refused`, exit `4`):** Haligward MUST refuse BEFORE writing any file if `<dir>` is empty, non-UTF-8, contains control characters (`< 0x20` or `0x7f`) or `..` traversal components, does not exist, is not a directory, is itself a symlink, traverses any symlink component (except strict non-leaf OS platform root aliases `/tmp -> private/tmp` and `/var -> private/var` on macOS), or resolves to `/` (filesystem root), `$HOME` (either configured `--home` or ambient `HOME`), any ancestor of `$HOME` (e.g., `/Users`, `/home`), a Haligward/Archon/Curator state root (`.haligward`, `.archon`, `.curator`), the managed home itself or any of its ancestors/descendants, or an OS broad top-level root (`/tmp`, `/private/tmp`, `/var`, `/private/var`, `/etc`, `/private/etc`, `/usr`, `/bin`, `/sbin`, `/dev`, `/proc`, `/sys`, `/root`, `/opt`, `/System`, `/Library`, `/Volumes`, `/Applications`, or `$TMPDIR`).
  - **Harness Config Writes (Atomic `0o600`, Transactional Preservation, Zero Wildcards):**
    - `claude_code`: update `<CLAUDE_CONFIG_DIR>/.claude.json` atomically (`0o600`), preserving all existing top-level keys, other `projects` entries, and unrelated fields inside the target project entry, setting `hasCompletedOnboarding = true` and `projects["<canonical_cwd>"].hasTrustDialogAccepted = true`. Fail closed on symlinks or corrupt JSON; idempotent no-op if already satisfied.
    - `codex_cli`: update `<CODEX_HOME>/config.toml` atomically (`0o600`), preserving all existing keys, comments, and unrelated tables byte-for-byte, ensuring `[projects."<canonical_cwd>"]` carries `trust_level = "trusted"` (updating an existing non-`trusted` value in-place, inserting into an existing table lacking `trust_level`, or appending the table when absent). Fail closed on symlinks, malformed TOML, duplicate `[projects."<cwd>"]`/`trust_level`, `[[projects...]]`, or inline/dotted-sealed `projects`; idempotent no-op if already `trust_level = "trusted"`.
    - `antigravity` / `kimi_code`: enforce the identical fail-closed canonicalization gate; no harness trust file mutation required.
  - Haligward MUST NEVER grant wildcard or disk-wide trust, MUST NEVER pre-trust unapproved sibling/parent/child directories, and MUST NOT mutate disk under `--dry-run` (while still running the full fail-closed path validation under `--dry-run`).

## 3. State Machine, Verdict Semantics & Data Model
- **Environment Lifecycle:** `Uninitialized -> Seeded -> Synced (marker v3|v7) -> [WorkspacePreTrusted(canonical_cwd)] -> Launched | Drifted -> ReSynced | Removed`.
- **Verdicts:** `Admit` (valid marker schema, clean preflight, canonical workspace approved); `Refuse` (`unsupported_env_marker`, `path_escape_refused`, `preflight_failed`, `credential_authority_unsupported`, `invalid_knob_value`).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **CLI Surfaces:** `haligward profile install|sync|status|list|remove|mcp`, `haligward env resolve [--profile NAME] [--harness ID] [--workspace DIR] [--format compact|json|shell|env]`, `haligward env status [--profile NAME] [--check]`, `haligward run <HARNESS> [--workspace DIR] ...`, `haligward up [SEAT|--all]`.
- **Refusal Codes:** `unsupported_marker_schema`, `path_escape_refused`, `evidence_unavailable`, `credential_authority_unsupported`, `invalid_knob_value`.

## 5. Honest Threat Model & Security Invariants
- **Cross-Environment Lock & Token Leakage:** Isolating each environment's app-data/config directories prevents concurrent leads/workers from corrupting shared caches or exposing one environment's tokens to another.
- **Symlink Traversal & Pre-Prompt Trust Spoofing (`HW-ENV-010`):** Eliminating raw PTY regex auto-`y\n` trust prompts requires explicit path-scoped pre-trust at launch/resolve time. Walking every component via `symlink_metadata`, refusing broad roots (`/`, `$HOME`, `/tmp`, `/Users`, managed homes), rejecting symlinks on both workspace and harness config files, and scoping writes strictly to one canonical `cwd` prevents pre-prompt RCE, disk-wide trust escalation, and symlink write redirection.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HW-ENV-001..005, 008..009` | `crates/haligward-shell/src/homes.rs`, `tests/homes_mcp_seeds.rs`, `tests/profile_homes.rs` | `CONF-001`, `CONF-015` |
| `HW-ENV-010` | `homes::canonicalize_trusted_workspace`, `homes::pre_trust_workspace`, `mcp_native::upsert_codex_project_trust`, `tests/homes_mcp_seeds.rs`, `tests/e2e_cli.rs`, `conformance/vectors/dir053-parity.json` (`workspace_pre_trust`) | `CONF-015` |
- Gate: `rust-test --remote work-mac --ssh-forward-agent lint|test|security|proof` (all 4 lanes EXIT 0, Lean 4 `0 sorry`).
