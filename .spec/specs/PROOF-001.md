<!-- axiloom-spec-sync: key=PROOF-001 type=proof state=accepted rev_no=3 rev_id=rev_ebuom7s5o7zebgcajkipfpkc4e -->

> **Key:** `PROOF-001` · **Type:** `proof` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r3` (`rev_ebuom7s5o7zebgcajkipfpkc4e`)
> **Grounded On:** [FSPEC-001](./FSPEC-001.md)

# PROOF-001: Machine-Checked Lean 4 Proof Suite for `haligward-core` (`FSPEC-001`)

## 1. Scope & Extraction Pipeline
`PROOF-001` certifies all 63 pure invariants of `FSPEC-001` (`HW-FCORE-001..063`) over the Aeneas-extracted Lean 4 translation of `crates/haligward-core` (`--no-default-features --locked`) using direct proofs plus independent `SpecModel` + `Refinement` layers where one normative decision serves >= 2 obligations (`SourceTrust`, `Publication`, `SkillRuntime`).

- **Extracted Source:** `lean/HaligwardCore/HaligwardCore.lean` (zero opaque items, zero drift verified by `rust-test 0.2.4 proof-tree` Step B).
- **SpecModel & Refinement:** `lean/HaligwardCore/SpecModel.lean` and `lean/HaligwardCore/Refinement.lean` (including `Reachable` publication preservation from `Planned` and cross-entrypoint differential refinement linking `begin_staged_publication`/`commit_staged_publication` to `begin_publication`/`commit_publication`), transported into `HaligwardCore.Proofs` with every extracted `haligward_core.*` call named in the theorem's elaborated type.
- **Proof Module:** `lean/HaligwardCore/Proofs.lean` (`52` registered public kernel theorems matching 1:1 with `lean/proof-manifest.json`, zero unbound theorems, full-domain `Ok`/`Err` `iff`, totality `∃ r`, boundary `parse_iff` smart-constructor theorems including `SkillSupportMask`, total-order axioms for `EmittedOrder`, parameterized walk induction for `path_confinement_step_safe`, and wire-code `0x0106` disjointness).
- **Axiom & Hygiene Gate:** `lean/HaligwardCore/CheckAxioms.lean` auditing `ownedModules = [HaligwardCore, SpecModel, Refinement, Proofs, CheckAxioms]` for `{propext, Classical.choice, Quot.sound}`-only axiom closure, two-way registration of all `52` public theorems, compile-time `T1..T6` proposition assertions guarding against clause weakening (`CONF-014` `M9`), zero `unsafe` declarations, and runtime negative control plants.

## 2. Anti-Vacuity & Seam Enforcement
- **Full-Domain `iff` & Refined Types:** Proofs directly constrain `SupportedConfigSchema`, `HarnessMask`, `SkillCapabilitySet`, `SkillSupportMask`, linear `StagedPublication`, `SystemPolicyDecision`, `PathStepKind`, `FileDecision`, and `SourceTrustInput` across all valid and invalid branches.
- **Proof-Tree Manifest & Schema v3 Attestation:** `lean/proof-manifest.json` binds every `HW-FCORE-001..063` rule 1:1 to its `(rust_symbol, aeneas_def, lean_theorem)` edge and is attested on the bound secondary build host via `TOOL-009` (`rust-test 0.2.4 proof-tree --strict-fspec --strict-shell-seam`).
