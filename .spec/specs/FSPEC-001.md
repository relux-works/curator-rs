<!-- axiloom-spec-sync: key=FSPEC-001 type=fspec state=accepted rev_no=7 rev_id=rev_ndu4oqfax4pql7jcuqrqkvpo7q -->

> **Key:** `FSPEC-001` · **Type:** `fspec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r7` (`rev_ndu4oqfax4pql7jcuqrqkvpo7q`)
> **Grounded On:** [AXIOM-261126-39atr4](./AXIOM-261126-39atr4.md)
> **Supports:** [PROOF-001](./PROOF-001.md), [SPEC-021](./SPEC-021.md), [SPEC-027](./SPEC-027.md)

# FSPEC-001: Haligward Pure Verified Core Invariants (`haligward-core`, `HW-FCORE-001..063`)

## 1. Scope & Non-Goals
This formal specification (`FSPEC-001`) governs the pure, zero-I/O, `#![no_std]`, `#![forbid(unsafe_code)]` protocol decision kernel implemented in `crates/haligward-core` and extracted via Charon + Aeneas to `lean/HaligwardCore/HaligwardCore.lean` for machine-checked verification in Lean 4 (`lean/HaligwardCore/Proofs.lean`, `lean/HaligwardCore/CheckAxioms.lean`).

Every requirement in `FSPEC-001` (`HW-FCORE-001` through `HW-FCORE-063`) MUST be verified 100% by machine-checked Lean 4 theorems with zero `conformance_only` fallbacks and zero unverified gaps. All filesystem I/O, Git subprocess transport, CLI argument parsing, external provider processes, and OS sandboxing are strictly out of scope and governed by shell `SPEC-*` documents grounded on `FSPEC-001`.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals, as shown here.

- **Pure Kernel Boundary:** `haligward-core` MUST remain `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency, deterministic, and panic-free on every input in its typed domain.
- **Refined Domain Types:** Domain boundary invariants MUST be encoded via private-field smart-constructor newtypes (`SupportedConfigSchema`, `HarnessMask`, `SkillCapabilitySet`, `SkillSupportMask`), linear move-only witnesses (`StagedPublication`), and closed algebraic data types (`SystemPolicyDecision`, `PathStepKind`, `FileDecision`, `SourceTrustInput`) with full-domain `parse_iff` Lean theorems.
- **Zero-Escape Axiom Discipline:** Every theorem in `PROOF-001` MUST depend exclusively on `{"propext", "Classical.choice", "Quot.sound"}` with zero `sorry`, `admit`, `axiom`, `bv_decide`, `native_decide`, `unsafe`, or `opaque` declarations across the entire owned Lean closure.

## 3. State Machine, Verdict Lattice & Data Model
- **Verdict Lattice (`HW-FCORE-001..007`):** `Admit < Close < Refuse` with left-biased tie-breaking (`combine_verdict`), two-sided identity `verdict_admit`, absorbing `Refuse`, non-admitting `Close`, and closed 44-variant error classification (`core_error_verdict_kind`, injective `core_error_code`).
- **Policy & Knob Algebra (`HW-FCORE-008..023`):** Non-downgradeable hardened posture (`effective_posture`, `evaluate_require_signers`, `evaluate_system_path_override`, `evaluate_provider_env_override`), `B10` system policy ownership gate (`system_policy_gate -> SystemPolicyDecision`), startup verification (`evaluate_startup_verification`), response cap (`<= 1,048,576 B`), and monotone schema promotion over `(1, 2, 3, 5, 7, 11, 12)` returning `SupportedConfigSchema`.
- **Trust, Closure, Ordering & Identity (`HW-FCORE-024..040`):** Strict SSHSIG algorithm admission with zero PQ/classical downgrade (`admit_sig_algorithm`, `check_tag_commit_binding`, `evaluate_source_trust`), bounded closure graph (`<= 256` nodes, `<= 1024` edges, cycle/non-root-weights/same-repo-pin guards), weight-primary topological tie-broken `EmittedOrder`, CCJ-1 `±(2^53 - 1)` integer bounds, and depth-bounded (`<= 64`) `PathStepKind` confinement.
- **Managed-Home Transactions & Skill Guards (`HW-FCORE-041..063`):** Closed 4-harness `HarnessMask` (`<= 0x0F`), linear `StagedPublication` admission/commit witness, idempotent `recover_publication`, legacy lock `(1, 2, 4, 5, 6)` and marker `(1, 2, 3, 4, 7)` schema readers, provider timeout `1..=300 s`, inert skill file-admission (`FileDecision`) and `0x0E5B` mode hygiene, `SkillCapabilitySet` (`<= 0x1F`), and executable skill admission/bounds gates.

## 4. Closed Core Contract & Deterministic Refusal Codes
Every core error variant maps injectively via `core_error_code` to a stable non-zero `u16` wire code (`0x0101..0x060D`) disjoint from `VERDICT_ADMIT_CODE = 0x0000` and reserved wire-only code `0x0106` (`CatalogCommitIncomplete`, proved `forall e, haligward_core.verdict.core_error_code e != ok 0x0106#u16` under `HW-FCORE-007`), and deterministically via `core_error_verdict_kind` to `Close` (7 evidence/budget/algorithm-unsupported variants) or `Refuse` (37 policy/validation/capability refusal variants).

## 5. Honest Threat Model & Verification Trust Boundary
- **Trusted Computing Base (TCB):** `rustc`, `Charon`, `Aeneas`, and the Lean 4.36.0 kernel (audited via `CheckAxioms.lean` with 5+ runtime negative control plants verifying detection of unlisted/private `sorry`, custom axioms, `unsafe` definitions, and external compiler-trust axioms).
- **Bidirectional Shell-Seam Coverage:** Every function governed by `HW-FCORE-001..063` MUST be directly invoked by production Rust crates (`haligward-wire`, `haligward-shell`, `haligward-cli`, `haligward-configurator`) with zero uncalled direct proofs and zero unproven called core functions as audited by the `rust-test 0.2.4 proof-tree --strict-fspec --strict-shell-seam` AST gate.

## 6. Formal Verification Matrix (`HW-FCORE-001..063`)
| Rule ID | Rust Core Symbol | Lean 4 Theorem (`PROOF-001`) | Normative Invariant |
| --- | --- | --- | --- |
| `HW-FCORE-001` | `haligward_core::verdict::verdict_admit` | `HaligwardCore.Proofs.verdict_admit_identity` | Canonical Admit verdict is two-sided identity of combine_verdict |
| `HW-FCORE-002` | `haligward_core::verdict::verdict_kind` | `HaligwardCore.Proofs.verdict_close_never_admits` | Verdict kind extraction agrees with verdict_permits_effect across Admit/Close/Refuse |
| `HW-FCORE-003` | `haligward_core::verdict::combine_verdict` | `HaligwardCore.Proofs.verdict_combine_assoc` | Three-valued lattice join Admit < Close < Refuse is associative, idempotent, Refuse-absorbing |
| `HW-FCORE-004` | `haligward_core::verdict::verdict_permits_effect` | `HaligwardCore.Proofs.verdict_close_never_admits` | Only Admit permits side effects; combining Close on either side never permits effects |
| `HW-FCORE-005` | `haligward_core::verdict::require_two_observations` | `HaligwardCore.Proofs.admit_requires_complete_evidence` | Two-observation gate admits iff both observations are Present and closes otherwise |
| `HW-FCORE-006` | `haligward_core::verdict::core_error_verdict_kind` | `HaligwardCore.Proofs.core_error_verdict_kind_sound` | Closed partition of all 44 CoreError variants into Close (7 evidence/budget/alg variants) vs Refuse (37 variants) |
| `HW-FCORE-007` | `haligward_core::verdict::core_error_code` | `HaligwardCore.Proofs.core_error_code_pinned_and_injective` | Stable non-zero injective 16-bit wire code map across all 44 CoreError variants, disjoint from `0x0000` and reserved wire code `0x0106` (`CatalogCommitIncomplete`) |
| `HW-FCORE-008` | `haligward_core::policy::effective_posture` | `HaligwardCore.Proofs.locked_policy_dominates` | Present Hardened system policy dominates user posture including v1; locked Permissive dominates unlocked user |
| `HW-FCORE-009` | `haligward_core::policy::system_policy_gate` | `HaligwardCore.Proofs.system_policy_gate_soundness` | System policy gate returns Ok(Trusted) iff Present+root+!writable, Ok(Absent) iff Absent, else PolicyPathUntrusted |
| `HW-FCORE-010` | `haligward_core::policy::evaluate_system_path_override` | `HaligwardCore.Proofs.no_env_downgrade` | Hardened posture refuses any environment override of system policy path with PolicyPathUntrusted |
| `HW-FCORE-011` | `haligward_core::policy::evaluate_locked_override` | `HaligwardCore.Proofs.locked_override_sound` | Locked key refuses any differing override with LockedBySystem; unlocked or identical value admits |
| `HW-FCORE-012` | `haligward_core::policy::evaluate_require_signers` | `HaligwardCore.Proofs.hardened_floor_no_weakening` | Hardened posture forbids explicit require_source_signers=false with HardenedFloorViolation and forces true |
| `HW-FCORE-013` | `haligward_core::policy::evaluate_provider_env_override` | `HaligwardCore.Proofs.no_env_downgrade` | Hardened posture refuses any provider environment override with ProviderEnvOverrideRefused |
| `HW-FCORE-014` | `haligward_core::policy::evaluate_provider_response_cap` | `HaligwardCore.Proofs.provider_overflow_closes` | Provider response cap admits iff !truncated and bytes <= 1,048,576, else ProviderResponseOverflow |
| `HW-FCORE-015` | `haligward_core::policy::evaluate_startup_verification` | `HaligwardCore.Proofs.startup_verification_hardened_complete` | Startup verification closes Unavailable and Hardened+Absent, refuses Present+!verified, admits Present+verified and Permissive+Absent |
| `HW-FCORE-016` | `haligward_core::knob::knob_min_schema` | `HaligwardCore.Proofs.knob_min_schema_pinned` | Total minimum schema table pinned across all 18 KnobKind variants |
| `HW-FCORE-017` | `haligward_core::knob::parse_supported_config_schema` | `HaligwardCore.Proofs.supported_config_schema_parse_iff` | Smart constructor admits iff raw in {1,2,3,5,7,11,12}, else UnsupportedSchemaVersion |
| `HW-FCORE-018` | `haligward_core::knob::supported_config_schema_raw` | `HaligwardCore.Proofs.supported_config_schema_parse_iff` | Accessor preserves exact validated raw schema version from SupportedConfigSchema |
| `HW-FCORE-019` | `haligward_core::knob::promote_schema_monotone` | `HaligwardCore.Proofs.config_schema_monotone` | Total schema promotion over refined `SupportedConfigSchema` returns `SupportedConfigSchema` with `max(current, knob_min_schema(k))`, monotone and idempotent |
| `HW-FCORE-020` | `haligward_core::knob::validate_system_schema` | `HaligwardCore.Proofs.system_schema_v12_admitted` | System config schema accepts exactly {1,2,3,5,7,11,12} and rejects all others |
| `HW-FCORE-021` | `haligward_core::knob::validate_waiver_hash_version` | `HaligwardCore.Proofs.waiver_hash_version_v11_v12_admitted` | Supported schemas >= v3 permit hash_version; v1..v2 reject it when present |
| `HW-FCORE-022` | `haligward_core::knob::validate_isolation_profile_sel` | `HaligwardCore.Proofs.isolation_default_star_unlocked` | Default star isolation selector refused when locked; unlocked star and named selectors admitted |
| `HW-FCORE-023` | `haligward_core::knob::validate_knob_edit` | `HaligwardCore.Proofs.knob_edit_progress` | Knob edit gate checks lock before raw schema parse, matches dry-run to apply, promotes via `promote_schema_monotone`, and returns validated `SupportedConfigSchema` |
| `HW-FCORE-024` | `haligward_core::sig::admit_sig_algorithm` | `HaligwardCore.Proofs.signature_algorithm_no_fallback` | Admits SshEd25519/SkSshEd25519; closes ReservedPq/Unknown and Hardened+ClassicalWeak; refuses Unsigned |
| `HW-FCORE-025` | `haligward_core::sig::check_tag_commit_binding` | `HaligwardCore.Proofs.tag_commit_binding_iff` | Tag commit binding admits non-tags or verified matching tags; refuses unverified or mismatched targets |
| `HW-FCORE-026` | `haligward_core::sig::evaluate_source_trust` | `HaligwardCore.Proofs.source_admit_authorized` | Full-domain source trust evaluation over typed SourceTrustInput across Hardened and Permissive postures |
| `HW-FCORE-027` | `haligward_core::resolve::admit_same_repo_edge` | `HaligwardCore.Proofs.same_repo_edge_iff` | Same-repo dependency edge admits iff source and commit hashes match root |
| `HW-FCORE-028` | `haligward_core::resolve::check_closure_budget` | `HaligwardCore.Proofs.closure_budget_iff` | Closure budget admits iff nodes <= 256 and edges <= 1024, else closes ClosureBudgetExceeded |
| `HW-FCORE-029` | `haligward_core::resolve::check_cycle_detected` | `HaligwardCore.Proofs.resolve_cycle_and_weights_refused` | Topological sort completion check refuses ClosureCycleDetected iff emitted != total |
| `HW-FCORE-030` | `haligward_core::resolve::check_non_root_weights` | `HaligwardCore.Proofs.resolve_cycle_and_weights_refused` | Non-root weights check refuses NonRootWeightsForbidden iff !is_root && declares_weights |
| `HW-FCORE-031` | `haligward_core::resolve::admit_member_pin` | `HaligwardCore.Proofs.resolve_same_repo_pin` | Member pin enforces closure budget first, then same-repo source+commit equality |
| `HW-FCORE-032` | `haligward_core::order::emitted_ascending` | `HaligwardCore.Proofs.emitted_order_weight_correct` | WinnerRule x PlacementRule maps deterministically to ascending vs descending weight emission |
| `HW-FCORE-033` | `haligward_core::order::compare_emitted_members` | `HaligwardCore.Proofs.emitted_order_equal_weight_topo_stable` | Total comparator orders primarily by weight rule and breaks ties strictly by topological index |
| `HW-FCORE-034` | `haligward_core::order::check_ccj_int_bounds` | `HaligwardCore.Proofs.ccj_bounds_sound` | CCJ-1 integer guard admits iff -9007199254740991 <= v <= 9007199254740991 |
| `HW-FCORE-035` | `haligward_core::ident::is_valid_host_byte` | `HaligwardCore.Proofs.host_byte_admitted_iff` | Host byte classifier admits strictly lowercase ASCII alphanumerics, hyphen, and dot |
| `HW-FCORE-036` | `haligward_core::ident::is_valid_component_byte` | `HaligwardCore.Proofs.component_byte_rejects_forbidden` | Component byte classifier admits strictly ASCII alphanumerics, hyphen, underscore, and dot |
| `HW-FCORE-037` | `haligward_core::ident::prefix_match_boundary` | `HaligwardCore.Proofs.path_confinement_step_safe` | Segment-aware source prefix boundary matches only equal length or slash-delimited prefix |
| `HW-FCORE-038` | `haligward_core::ident::path_confinement_step` | `HaligwardCore.Proofs.path_confinement_step_safe` | Path confinement step over PathStepKind preserves 0 <= depth <= 64 and refuses escape/forbidden bytes |
| `HW-FCORE-039` | `haligward_core::ident::validate_repo_rel_component` | `HaligwardCore.Proofs.repo_rel_component_sound` | Repo-relative component guard rejects empty, dot, dot-dot, and forbidden bytes |
| `HW-FCORE-040` | `haligward_core::ident::validate_canonical_length` | `HaligwardCore.Proofs.canonical_length_iff` | Canonical identifier length admits iff 1 <= len <= 4096 |
| `HW-FCORE-041` | `haligward_core::homes_txn::harness_bit` | `HaligwardCore.Proofs.disabled_harness_no_effect` | Closed 4-harness catalog maps bijectively to distinct single-bit masks 0x1, 0x2, 0x4, 0x8 |
| `HW-FCORE-042` | `haligward_core::homes_txn::harness_from_index` | `HaligwardCore.Proofs.harness_from_index_iff` | Index lookup maps 0..=3 to the 4 catalog harnesses and refuses >= 4 with UnsupportedHarness |
| `HW-FCORE-043` | `haligward_core::homes_txn::parse_harness_mask` | `HaligwardCore.Proofs.harness_mask_parse_iff` | HarnessMask smart constructor admits iff bits <= 0x0F, else UnsupportedHarness |
| `HW-FCORE-044` | `haligward_core::homes_txn::harness_mask_bits` | `HaligwardCore.Proofs.harness_mask_parse_iff` | HarnessMask accessor preserves exact validated mask bits |
| `HW-FCORE-045` | `haligward_core::homes_txn::harness_effect_allowed` | `HaligwardCore.Proofs.disabled_harness_no_effect` | Harness effect gate admits iff mask is in-catalog and harness bit is set, else HarnessDisabled/UnsupportedHarness |
| `HW-FCORE-046` | `haligward_core::homes_txn::begin_staged_publication` | `HaligwardCore.Proofs.begin_staged_publication_requires_admission` | Linear StagedPublication witness minted iff admitted && preimage_matches |
| `HW-FCORE-047` | `haligward_core::homes_txn::commit_staged_publication` | `HaligwardCore.Proofs.commit_staged_requires_verified_token` | Linear witness commits iff tok.admitted && tok.preimage_verified && physical_preimage_matches |
| `HW-FCORE-048` | `haligward_core::homes_txn::begin_publication` | `HaligwardCore.Proofs.publication_requires_admission_and_recovery_idempotent` | Publication staging requires admission and preimage match to enter Staged |
| `HW-FCORE-049` | `haligward_core::homes_txn::commit_publication` | `HaligwardCore.Proofs.publication_requires_admission_and_recovery_idempotent` | Publication commit transitions Staged+match to Committed, is idempotent on Committed, refuses Planned/Recovered |
| `HW-FCORE-050` | `haligward_core::homes_txn::recover_publication` | `HaligwardCore.Proofs.publication_requires_admission_and_recovery_idempotent` | Publication recovery is idempotent, preserves Committed, and rolls all other phases to Recovered |
| `HW-FCORE-051` | `haligward_core::homes_txn::lock_schema_readable` | `HaligwardCore.Proofs.lock_schema_readable_iff` | Lock schema reader admits strictly {1,2,4,5,6} and refuses all others including v3 |
| `HW-FCORE-052` | `haligward_core::homes_txn::marker_schema_readable` | `HaligwardCore.Proofs.marker_schema_readable_iff` | Marker schema reader admits strictly {1,2,3,4,7} and refuses all others |
| `HW-FCORE-053` | `haligward_core::homes_txn::validate_provider_timeout` | `HaligwardCore.Proofs.provider_timeout_bounds` | Provider timeout admits iff 1 <= secs <= 300 |
| `HW-FCORE-054` | `haligward_core::skills::check_skill_inert` | `HaligwardCore.Proofs.skill_guards_and_inert_sound` | Inert skill guard admits iff !has_commands && !has_build_driver |
| `HW-FCORE-055` | `haligward_core::skills::decide_skill_file_admission` | `HaligwardCore.Proofs.skill_guards_and_inert_sound` | Skill file filter over FileDecision refuses hard-excluded required files and admits only permitted inclusions |
| `HW-FCORE-056` | `haligward_core::skills::check_required_file_present` | `HaligwardCore.Proofs.required_file_present_iff` | Required skill file check admits iff present=true, else RequiredSkillFileMissing |
| `HW-FCORE-057` | `haligward_core::skills::check_codex_skill_bounds` | `HaligwardCore.Proofs.codex_skill_bounds_iff` | Skill metadata bounds admit iff !has_nul, 1 <= name <= 64, and 1 <= desc <= 1024 |
| `HW-FCORE-058` | `haligward_core::skills::parse_skill_capability_set` | `HaligwardCore.Proofs.skill_capability_set_parse_iff` | SkillCapabilitySet smart constructor admits iff declared <= 0x1F and enforceable <= 0x1F |
| `HW-FCORE-059` | `haligward_core::skills::evaluate_skill_admission` | `HaligwardCore.Proofs.skill_admission_sound` | Skill runtime admission admits Inert or Present+valid-mask+supported-bit+source-verified |
| `HW-FCORE-060` | `haligward_core::skills::evaluate_skill_capability` | `HaligwardCore.Proofs.skill_capability_undeclared_enforced` | Skill execution capability gate enforces timeout, output cap, isolation, valid mask, and all 5 capability bits |
| `HW-FCORE-061` | `haligward_core::skills::check_inert_file_mode` | `HaligwardCore.Proofs.inert_file_mode_sound` | Inert file mode check forbids all 8 set-id/sticky/write/execute bits in 0x0E5B |

| `HW-FCORE-062` | `haligward_core::skills::parse_skill_support_mask` | `HaligwardCore.Proofs.skill_support_mask_parse_iff` | SkillSupportMask smart constructor admits iff bits <= 0x0007, else EvidenceUnavailable |
| `HW-FCORE-063` | `haligward_core::skills::skill_support_mask_bits` | `HaligwardCore.Proofs.skill_support_mask_parse_iff` | SkillSupportMask accessor preserves exact validated support mask bits |
