<!-- axiloom-spec-sync: key=CONF-014 type=conformance state=accepted rev_no=6 rev_id=rev_jr4t7ha6avpw3w4f67yoimktdq -->

> **Key:** `CONF-014` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r6` (`rev_jr4t7ha6avpw3w4f67yoimktdq`)
> **Grounded On:** [REG-001](./REG-001.md), [SPEC-007](./SPEC-007.md), [SPEC-021](./SPEC-021.md), [SPEC-023](./SPEC-023.md)

# CONF-014: Legacy Curator DTO Compat, Zero-Exec Inert Materialization (`0o600`), `providers.skill_runtime` (`script-worker-v1`) & Real `haligward-shell` Black-Box E2E Suite (SPEC-023)

## 1. Abstract, Scope & Non-Goals
This conformance suite defines the executable verification contract for `SPEC-023`, covering:
1. **Lean 4 Proof & Axiom Gate (`T1..T6`):** Machine-checked extraction (`Charon -> Aeneas -> Lean 4`) and proof of all 6 `SPEC-023` obligations (`T1..T3 -> skill_admission_sound` `HW-FCORE-059`, `T4..T5 -> skill_capability_undeclared_enforced` `HW-FCORE-060`, `T6 -> inert_file_mode_sound` `HW-FCORE-061`, plus `skill_support_mask_parse_iff` `HW-FCORE-062..063`) with compile-time `T1..T6` proposition assertions in `CheckAxioms.lean` with `0 sorry`, standard axioms `{propext, Classical.choice, Quot.sound}` only, zero `bv_decide`, and verified mutation controls (`M1..M10`).
2. **Legacy Curator DTO Normalization & Lock Compat Vectors (`CONF-014` JSON vectors):** Schema-banded positive and negative parsing of `agent-context.json` (`1..=5`) and `agent-skill.json` / `csk-skill.json` / `agents/runtime.json` (`1..=9`), `codex_settings` normalization, `capabilities` validation, `withheld` hard-exclusion non-resurrection, `allow_exec` lock compatibility, and zero `npm`/`pnpm`/`yarn`/`swift`/`node` runtime modes.
3. **Inert Materialization `0o600` Regression Gate:** Positive and negative black-box tests proving Git `100755` files under `scripts/` and `references/` materialize strictly as `0o600` (`mode & 0o777 == 0o600`) across all enabled harnesses, while out-of-band `chmod +x` triggers drift detection.
4. **Unified `providers.skill_runtime` (`skill-runtime/v1`) & Drop-In Mock Gate:** Opt-in absence check (binary on `PATH` without config refuses `1284`), Phase-1 `haligward-skill-runtime` (`python3-v1`, `sh-v1`) positive/negative capability, env isolation, timeout process-group kill, output overflow zero-leak, SHA-256 verification, path confinement, argv-only metacharacter safety, Phase-2 `go-v1`/`cargo-v1` refusal vs mock advertisement admission, and third-party drop-in mock (`figaruntime`) parity.
5. **Real `haligward-shell` Black-Box CLI E2E Suite:** End-to-end execution of the real compiled `haligward` and `haligward-skill-runtime` binaries against real temporary signed Git repositories (`profile install`, `profile sync`, `skill check`, `skill exec`, `doctor`, legacy Curator multi-skill composition, and `CONF-013` Gate 4 LOC + strip-boundary check).

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals:**
- Network access to external Git hosts during automated unit/conformance runs (all E2E git repos are created locally in ephemeral `/tmp` directories with real Ed25519 SSH signatures).
- Testing kernel-specific Linux Landlock/netns isolation inside the `#![forbid(unsafe_code)]` builtin runner.

## 2. Terminology & Numbered Rule Inventory
- `CONF-014-01` (`decided`): **Lean 4 `0 sorry` & Standard Axioms Gate:** `rust-test proof` (`lake build` + `CheckAxioms.lean`) MUST pass with parent theorems `skill_admission_sound`, `skill_capability_undeclared_enforced`, `inert_file_mode_sound`, and `skill_support_mask_parse_iff` registered in `requiredTheorems` and all 6 `T1..T6` propositions independently asserted in `CheckAxioms.lean` and using ONLY `{propext, Classical.choice, Quot.sound}`.
- `CONF-014-02` (`decided`): **Core Scalar & Admission Parity Gate:** `haligward-core-tests` and `conformance/vectors/dir050-skill-runtime.json` MUST exhaustively verify the `mode x observation x advertised x source_verified` matrix, `SkillCapabilitySet` all-5-bit enforcement, `SkillExecRequest` bounds (`1..=300`, `t < provider_t`, `1..=131072`), `INERT_MODE_FORBIDDEN_MASK = 0x0E5B`, and `ALL_ERRORS` count `44` with unique non-zero codes.
- `CONF-014-03` (`decided`): **Legacy Curator v1..9 Normalization & Diagnostics Gate:** Valid legacy `agent-context.json` v1..5 and `agent-skill.json`/`csk-skill.json`/`agents/runtime.json` v1..9 manifests (including `go-v1` + `build_roots` and `script-worker-v1` + `runtime_roots`) MUST install cleanly in inert `mode: full|context`, withhold `build_roots ∪ runtime_roots ∪ script paths`, emit sorted `skill_commands` diagnostics, and refuse `mode: runtime` without an enabled `providers.skill_runtime` with `1284`.
- `CONF-014-04` (`decided`): **Inert `0o600` Negative Security Gate:** Any skill containing Git `100755` scripts or files MUST materialize strictly `0o600` on disk in every enabled harness; out-of-band `chmod 0o700` MUST be reported as drift.
- `CONF-014-05` (`decided`): **`providers.skill_runtime` (`skill-runtime/v1`) Black-Box Security Gate:** Real binary E2E MUST verify: (a) opt-in refusal when unconfigured; (b) allowlisted `env_read` visible & ambient secret hidden; (c) undeclared unenforceable capability refused `skill_capability_denied`; (d) `2x` output overflow refused `skill_exec_bounds_exceeded` with `0` leaked output bytes; (e) timeout kills child AND grandchild PIDs; (f) `..`/symlink escape & `script_sha256` mismatch refused; (g) shell metacharacters in argv (`["; touch pwn"]`) treated as literal data; (h) `go-v1`/`cargo-v1` refused by Phase-1 builtin and admitted by mock provider advertising bits `0x2`/`0x4`; (i) `npm-v1`/`swift-v1`/`node-v1` rejected; (j) wrong protocol envelope fails `Close`.
- `CONF-014-06` (`decided`): **LOC Ceiling & Strip-Boundary Gate:** `CONF-013` Gate 4 MUST pass with `SPEC-028 HW-PRESET-007 ceilings (`<= 42,800` grand total)`, zero `STRIPPED_NAMES` hits (with legacy `script_worker` `COMPAT_EXCEPTIONS` removed), and a permanent plant control verifying `ScriptWorkerV1` trips `strip-boundary` while `ScriptV1` does not.
## 3. State Machine, Vector Categories & Execution Model
- **Suite Layout:**
  1. `lean/HaligwardCore/Proofs.lean` + `CheckAxioms.lean`: Theorems `T1..T6` proved against freshly Aeneas-extracted `HaligwardCore.lean` via `<alias>` (`rust-test proof`).
  2. `crates/haligward-core-tests`: Exhaustive scalar admission matrix, capability bitset matrix, exec bounds edge cases, `check_inert_file_mode` (`0x0E5B`), `ALL_ERRORS == 44` uniqueness, and verdict-kind lattice checks.
  3. `conformance/vectors/dir050-skill-runtime.json`: Language-neutral JSON vectors covering legacy Curator v1..9 manifests, `agents/runtime.json`, `codex_settings`, withheld-root non-resurrection, `allow_exec` lock reading, `skill-runtime/v1` wire DTOs, banned modes (`npm-v1`/`swift-v1`/`node-v1`), and core admission/capability/inert-mode ops.
  4. `crates/haligward-shell/tests/e2e_cli.rs` & `crates/haligward-conformance/src/mock.rs`: Real black-box CLI E2E against ephemeral signed Git repos + `haligward-skill-runtime` + drop-in mock provider `figaruntime`.

## 4. Runner Contract, Exit Codes & Deterministic Pass/Fail Criteria
- **Runner Tool:** `TOOL-006` (`rust-test --remote <alias> --worker-sha256 <sha> --timeout 300 --format compact lint|test|security|proof`).
- **Pass Criteria:**
  - `lint`: `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --check`, `#![forbid(unsafe_code)]`, `cargo check -p haligward-core --no-default-features` -> EXIT 0.
  - `test`: `cargo nextest run --workspace` + `cargo test --doc --workspace` (including `e2e_cli`, `conf013`, `conf014`, `dir050-skill-runtime.json`, and `figaruntime` drop-in mock) -> EXIT 0.
  - `security`: `cargo audit` (0 vulns) + `cargo deny --locked check` (0 errors) -> EXIT 0.
  - `proof`: `lake build` + `CheckAxioms.lean` (`0 sorry`, `{propext, Classical.choice, Quot.sound}` only, all `52` manifest-gated obligations registered + `T1..T6` compile-time proposition assertions) -> EXIT 0.
  - Gate 4 LOC: `SPEC-028 HW-PRESET-007 ceilings (`<= 42,800` grand total)`, `strip-boundary == 0` hits, planted `ScriptWorkerV1` fails gate while `ScriptV1` passes.

## 5. Honest Threat Model & Mutation Controls (`M1..M10`)
- **Mutation Controls:** Every core and boundary check MUST be backed by mutation resistance:
  - `M1`: weakening `check_support` trips `T2` & `T3`.
  - `M2`/`M3`: admitting `Absent` or `Unavailable` handshake trips `T1` & core verdict tests.
  - `M4`: dropping `source_verified` trips `T2` (`sv = false`).
  - `M5`/`M6`: weakening `check_cap` (`&& -> ||`) or omitting a bit (`0x02`) trips `T4`.
  - `M7`: changing `timeout_seconds >= provider_timeout_seconds` to `>` trips `T5` (`300/300`).
  - `M8`: relaxing `INERT_MODE_FORBIDDEN_MASK` (`0x0E5B -> 0x0E12` or `0x0E02`) trips `T6` (`0o700`/`0o664` witnesses).
  - `M9`: omitting any parent theorem from `CheckAxioms.requiredTheorems` / `proof-manifest.json` OR weakening/removing any `T1..T6` conjunct clause trips `CheckAxioms.lean` compile-time `T1..T6` proposition assertions and `rust-test 0.2.4 proof-tree`.
  - `M10`: introducing `ScriptWorkerV1` in owned source trips `strip-boundary`.
- **Residual TCB Boundaries:** OS filesystem TOCTOU between script SHA-256 verification and interpreter `execve`, and kernel sandboxing of network/filesystem/exec (which requires an external sandboxed `skill-runtime/v1` provider advertising those bits in `enforces`).

## 6. Conformance Traceability Matrix
| Rule | Lean 4 / Core Gate | Wire / Shell / CLI E2E Gate |
|---|---|---|
| `HW-SKILL-001` | — | `dir050-skill-runtime.json`, `contracts.rs`, `e2e_cli.rs` (v1..9 + `runtime.json`) |
| `HW-SKILL-002` | `T1`, `T2` | `profile_homes.rs`, `cli_contracts.rs`, `e2e_cli.rs` (`skill_commands` + `1284` on `mode=runtime`) |
| `HW-SKILL-003` | `T6` (`0x0E5B`) | `profile_homes.rs`, `e2e_cli.rs` (Git `100755` -> `0o600`, out-of-band `+x` -> drift) |
| `HW-SKILL-004` | — | `contracts.rs`, `dir050-skill-runtime.json` (withheld roots non-resurrectable) |
| `HW-SKILL-005` | — | `contracts.rs` (`allow_exec` lock reader parity) |
| `HW-SKILL-006` | `M10` | `conf013.rs` Gate 4 (`SPEC-028 HW-PRESET-007 ceilings (`<= 42,800` grand total)`, `strip-boundary == 0`, no `script_worker` exception) |
| `HW-PROV-010` | `T1` | `config_providers_api.rs`, `e2e_cli.rs` (opt-in zero-config refusal + `figaruntime` mock) |
| `HW-PROV-011` | `T4`, `T5` | `e2e_cli.rs` (`env_clear`, overflow 0-leak, timeout tree kill, SHA-256, confinement, argv-only) |
| `HW-PROV-012` | `T3` | `dir050-skill-runtime.json`, `e2e_cli.rs` (`go-v1`/`cargo-v1` refused Phase-1, admitted via mock; `npm-v1` rejected) |
| `HW-CORE-011` | `T1`, `T2`, `T3` | `skills_tests.rs`, `dir050-skill-runtime.json` |
| `HW-CORE-012` | `T4`, `T5`, `T6` | `skills_tests.rs`, `dir050-skill-runtime.json` |
