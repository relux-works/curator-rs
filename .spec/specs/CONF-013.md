<!-- axiloom-spec-sync: key=CONF-013 type=conformance state=accepted rev_no=6 rev_id=rev_2dq7k7ubw6asuuk3po4wxfuaoy -->

> **Key:** `CONF-013` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r6` (`rev_2dq7k7ubw6asuuk3po4wxfuaoy`)
> **Grounded On:** [REG-001](./REG-001.md), [SPEC-021](./SPEC-021.md), [SPEC-022](./SPEC-022.md)

# CONF-013: Differential Go-vs-Rust+Lean4 Parity, Strip-Boundary, d617 & B1-B22 Security Regression Conformance Suite (SPEC-021, SPEC-022)

- **Governing SPECs:** `SPEC-021` (`HW-CORE-001..010`), `SPEC-022` (`HW-KNOB-001..010`), `REG-001`
- **Vector Paths (`props.vector_path`):** `conformance/vectors/dir036-rust-lean-parity.json,conformance/vectors/d617-meta-keeper.json,conformance/vectors/b1-b22-regressions.json`
- **Runner Tool (`props.runner_tool`):** `TOOL-006` (`lake build && cargo test --workspace && rust-test --remote <alias> --worker-sha256 <sha> --timeout 300`)

## 1. Formal Proof Gate (Lean 4 — `lean/HaligwardCore`)
1. **`lake build` Zero-`sorry` Gate:** All `52` manifest-gated Lean 4 theorems mandated by `FSPEC-001` (`HW-FCORE-001..063`) & `PROOF-001` (`SpecModel` + `Refinement` + `Proofs` + `CheckAxioms`) compile cleanly with zero `sorry` and `{propext, Classical.choice, Quot.sound}` only via `TOOL-009` (`rust-test 0.2.4 proof-tree --strict-fspec --strict-shell-seam`).
2. **Core Purity & LOC Ceiling Gate (`HW-CORE-001`, `HW-CORE-002`):**
   - `cargo check -p haligward-core --no-default-features` succeeds under `#![no_std]` + `#![forbid(unsafe_code)]`.
   - CI LOC ratchet (`SPEC-028` `HW-PRESET-007`) verifies `core <= 7,490`, `shell <= 11,050`, `lean <= 5,200`, `production <= 25,800`, `tests <= 17,000`, and `grand_total <= 42,800`.
   - Zero references to `DELETE_FOREVER` subsystems (`godriver`, `rustsource`, `swiftpm*`, `npm*`/`pnpm*`/`yarn*`, `artifactpolicy`, `scriptworker`, `cmd/curator`, `muse`/`opencode`/`pi`/`cursor`/`gemini`/`windsurf`).

## 2. Differential Go-vs-Rust+Lean4 Parity Vectors (`CONF-001..009` + `d617`)
1. **`relux-meta-keeper` (`d617`) Compatibility Gate (`HW-CORE-010`):** Replay pinned `d617` context/profile/skill manifests, `context-lock` v1/v2/v4/v5/v6 files, `.agent-environment` markers v1..v4, and `haligward profile install/sync` + `haligward-configurator` wire transcripts; byte-identical emitted context, lock integrity digest, and exit codes vs reference Go baseline.
2. **Closure & `EmittedOrder` Parity (`HW-CORE-006`):** Verify same-repo single-commit inheritance, cycle refusal, non-root `weights` refusal, weight-primary ordering (explicitly verifying differing weights reorder dependents ahead of dependencies), and equal-weight dependency-first lexicographic tie-breaking.
3. **4-Harness Managed-Home & Skill Guards (`HW-CORE-003`, `HW-CORE-005`):** Verify `antigravity`, `claude_code`, `codex_cli`, `kimi_code` isolation, disabled-harness zero-effect, 4 SPEC-005 guards, `codex-quick-validate-v1`, CCJ-1 roundtrip, and `Refuse(unsupported_executable_skill)` on compiled-command manifests.
4. **Native SSHSIG/Ed25519 & Crypto-Agile Vectors (`HW-CORE-007`):** Positive Ed25519 commit & tag verification, negative tag-to-commit substitution (`tag_commit_binding_mismatch`), negative unknown/reserved PQ algorithm (`Close(signer_alg_unsupported)` with zero classical fallback).

## 3. Live Defect Regression Vectors (`B1–B22` — `SPEC-022`)
1. **Typed Knob Addressing (`B1/B1a/B1b/B4/B5`):** `source_signers.github.com/example/repo` set/show/unset + `set_source_signers`/`unset_source_signer`; dotted profile `team.prod` across `permissions`/`overlays`/`isolation`/`credential_store`; unlocked `isolation.*.codex_cli`.
2. **Schema & Hardening (`B2/B3/B9/B10/B11`):** Monotone `schema_version: 12` preservation under `credential_store`/`runtimes` edits; system v12 acceptance; waiver `hash_version` on v11/v12; refusal of `HALIGWARD_SYSTEM_CONFIG` override & non-`ENOENT` stat errors -> `Close(policy_path_untrusted)`; system-locked `hardened` dominance over `schema_version: 1` and `require_source_signers: false`.
3. **AgentQuery, Dry-Run & RMW Atomicity (`B6/B7/B8/B17/B18/B22`):** Shared dry-run/apply validation observation parity (`O_RDONLY` lock trust/metadata check, snapshot/lock/floor/schema validation) explicitly separated from apply-only `O_RDWR|O_CREAT`+`flock`/RO-mount I/O and preparation-retry vs final `config_preimage_changed` refusal; rejection of malformed bools/enums/duplicate args/duplicate JSON keys; unified 4-harness alias normalization (`agy/claude/codex/kimi`); concurrent-writer `config_preimage_changed` refusal; zero delete-before-rename; reload failure -> `Unavailable`.
4. **Provider Hardening & Cache Collision (`B12/B13`):** Hardened refusal of `HALIGWARD_*_PROVIDER`, config-error -> `Close`, explicit child env allowlist, >1 MiB stdout -> `Close(provider_response_overflow)`, and distinct cache paths for `example.com/a_b/c` vs `example.com/a/b_c`.
5. **Go Seat Stack Regression Gate (`B20/B21` — coordinated with `CONF-011`/`CONF-012`):** Verify Go seat stack fixes for `seatmail` `[exp, exp+skew]` replay window, capacity-exhaustion refusal, nil-cache refusal, sender/cipher binding, and `seatfirewall` uint32 UID bounds, deny-all validation, ICMP rule caveat, and `pfctl -X` release.
