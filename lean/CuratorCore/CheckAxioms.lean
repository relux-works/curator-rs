import Lean
import CuratorCore.SpecModel
import CuratorCore.Refinement
import CuratorCore.Proofs

/-!
Kernel hygiene gate for the `CuratorCore` library.

The build fails unless:

1. every owned declaration — each constant named under `CuratorCore` or `curator_core`
   (the Aeneas extraction), or originating in an owned module, public or private, generated or
   proved — is safe and reaches only the axioms `{propext, Classical.choice, Quot.sound}`
   through its type, value, constructors and recursor rules. Any other axiom in that closure is
   rejected: a custom axiom, `sorryAx`, the auxiliary axiom this toolchain records for
   `native_decide`, and `Lean.ofReduceBool` / `Lean.trustCompiler` where a toolchain has them;
2. every obligation in `requiredTheorems` exists as a kernel theorem, and every public theorem
   of `CuratorCore.Proofs` is registered there (two-way coverage);
3. control plants prove the audit is not vacuous: an unlisted `sorry` theorem, a private
   `sorry` theorem, a custom axiom, an `unsafe` definition, an owned theorem reaching an
   external axiom and (when present) an
   `ofReduceBool` / `trustCompiler` dependency, each added to a throw-away copy of the
   environment, must be reported.
-/

namespace CuratorCore.CheckAxioms

/-! CONF-014 M9. Independent signatures keep each clause and each execution control mandatory. -/
section
open Aeneas Aeneas.Std Result curator_core
private abbrev OK : Result (core.result.Result Unit types.CoreError) := ok (.Ok ())
private abbrev ERR (e : types.CoreError) : Result (core.result.Result Unit types.CoreError) :=
  ok (.Err e)

private theorem m9_t1_skill_default_refuses_exec (m : types.SkillRuntimeMode) (h : types.ObservationKind)
    (a : Std.U32) (sv : Bool) :
    (m ≠ .Inert → skills.evaluate_skill_admission m .Absent a sv = ERR .UnsupportedExecutableSkill
      ∧ skills.evaluate_skill_admission m .Unavailable a sv = ERR .EvidenceUnavailable) ∧
    skills.evaluate_skill_admission .Inert h a sv = OK ∧
    skills.evaluate_skill_admission .ScriptV1 .Present 1#u32 true = OK :=
  (CuratorCore.Proofs.skill_admission_sound m h a sv).1

private theorem m9_t2_skill_admission_sound (m : types.SkillRuntimeMode) (h : types.ObservationKind)
    (a : Std.U32) (sv : Bool) :
    (skills.evaluate_skill_admission m h a sv = OK ↔
      m = .Inert ∨
      (h = .Present ∧ a.val ≤ 7 ∧ (a &&& (match m with
        | .Inert => 0#u32 | .ScriptV1 => 1#u32 | .BuildGoV1 => 2#u32 | .BuildCargoV1 => 4#u32)) ≠ 0#u32 ∧ sv = true)) ∧
    (m ≠ .Inert → a.val > 7 → h = .Present →
      skills.evaluate_skill_admission m h a sv = ERR .EvidenceUnavailable) ∧
    (m ≠ .Inert → h = .Present → a.val ≤ 7 → (a &&& (match m with
        | .Inert => 0#u32 | .ScriptV1 => 1#u32 | .BuildGoV1 => 2#u32 | .BuildCargoV1 => 4#u32)) ≠ 0#u32 → sv = false →
      skills.evaluate_skill_admission m h a sv = ERR .SignerNotAuthorized) ∧
    (skills.evaluate_skill_admission m h a sv = ERR .UnsupportedExecutableSkill ↔
      m ≠ .Inert ∧ (h = .Absent ∨ (h = .Present ∧ a.val ≤ 7 ∧ (a &&& (match m with
        | .Inert => 0#u32 | .ScriptV1 => 1#u32 | .BuildGoV1 => 2#u32 | .BuildCargoV1 => 4#u32)) = 0#u32))) ∧
    (skills.evaluate_skill_admission m h a sv = ERR .EvidenceUnavailable ↔
      m ≠ .Inert ∧ (h = .Unavailable ∨ (h = .Present ∧ 7 < a.val))) ∧
    (skills.evaluate_skill_admission m h a sv = ERR .SignerNotAuthorized ↔
      m ≠ .Inert ∧ h = .Present ∧ a.val ≤ 7 ∧ (a &&& (match m with
        | .Inert => 0#u32 | .ScriptV1 => 1#u32 | .BuildGoV1 => 2#u32 | .BuildCargoV1 => 4#u32)) ≠ 0#u32 ∧ sv = false) ∧
    (∃ r, skills.evaluate_skill_admission m h a sv = ok r) ∧
    skills.evaluate_skill_admission .ScriptV1 .Present 1#u32 false = ERR .SignerNotAuthorized ∧
    skills.evaluate_skill_admission .ScriptV1 .Present 8#u32 true = ERR .EvidenceUnavailable :=
  (CuratorCore.Proofs.skill_admission_sound m h a sv).2.1

private theorem m9_t3_skill_build_requires_advertisement (a : Std.U32) (sv : Bool) :
    (∀ (m : types.SkillRuntimeMode) (b : Std.U32),
      (m, b) ∈ [(.BuildGoV1, 2#u32), (.BuildCargoV1, 4#u32)] → (a &&& b) = 0#u32 → a.val ≤ 7 →
      skills.evaluate_skill_admission m .Present a sv = ERR .UnsupportedExecutableSkill)
    ∧ (∀ w ∈ ([(.BuildGoV1, 1#u32, ERR .UnsupportedExecutableSkill),
        (.BuildCargoV1, 1#u32, ERR .UnsupportedExecutableSkill), (.BuildGoV1, 2#u32, OK),
        (.BuildCargoV1, 2#u32, ERR .UnsupportedExecutableSkill),
        (.BuildCargoV1, 4#u32, OK)] : List (types.SkillRuntimeMode × Std.U32 × _)),
      skills.evaluate_skill_admission w.1 .Present w.2.1 true = w.2.2) :=
  (CuratorCore.Proofs.skill_admission_sound .BuildGoV1 .Present a sv).2.2

private theorem m9_t4_skill_capability_undeclared_enforced (s : skills.SkillCapabilitySet)
    (q : types.SkillExecRequest) :
    (skills.evaluate_skill_capability s q = OK ↔
      1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300 ∧
      q.timeout_seconds.val < q.provider_timeout_seconds.val ∧
      1 ≤ q.max_output_bytes.val ∧ q.max_output_bytes.val ≤ 131072 ∧
      q.isolated = true ∧ s.declared.val ≤ 31 ∧ s.enforceable.val ≤ 31 ∧
      ((s.declared &&& 1#u32) ≠ 0#u32 ∨ (s.enforceable &&& 1#u32) ≠ 0#u32) ∧
      ((s.declared &&& 2#u32) ≠ 0#u32 ∨ (s.enforceable &&& 2#u32) ≠ 0#u32) ∧
      ((s.declared &&& 4#u32) ≠ 0#u32 ∨ (s.enforceable &&& 4#u32) ≠ 0#u32) ∧
      ((s.declared &&& 8#u32) ≠ 0#u32 ∨ (s.enforceable &&& 8#u32) ≠ 0#u32) ∧
      ((s.declared &&& 16#u32) ≠ 0#u32 ∨ (s.enforceable &&& 16#u32) ≠ 0#u32)) ∧
    (skills.evaluate_skill_capability s q = ERR .SkillCapabilityDenied ↔
      1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300 ∧
      q.timeout_seconds.val < q.provider_timeout_seconds.val ∧
      1 ≤ q.max_output_bytes.val ∧ q.max_output_bytes.val ≤ 131072 ∧
      ¬ (q.isolated = true ∧ s.declared.val ≤ 31 ∧ s.enforceable.val ≤ 31 ∧
        ((s.declared &&& 1#u32) ≠ 0#u32 ∨ (s.enforceable &&& 1#u32) ≠ 0#u32) ∧
        ((s.declared &&& 2#u32) ≠ 0#u32 ∨ (s.enforceable &&& 2#u32) ≠ 0#u32) ∧
        ((s.declared &&& 4#u32) ≠ 0#u32 ∨ (s.enforceable &&& 4#u32) ≠ 0#u32) ∧
        ((s.declared &&& 8#u32) ≠ 0#u32 ∨ (s.enforceable &&& 8#u32) ≠ 0#u32) ∧
        ((s.declared &&& 16#u32) ≠ 0#u32 ∨ (s.enforceable &&& 16#u32) ≠ 0#u32))) ∧
    (∃ r, skills.evaluate_skill_capability s q = ok r) ∧
    (∀ w ∈ ([(⟨31#u32, 0#u32⟩, true, OK), (⟨0#u32, 31#u32⟩, true, OK),
        (⟨30#u32, 0#u32⟩, true, ERR .SkillCapabilityDenied),
        (⟨29#u32, 0#u32⟩, true, ERR .SkillCapabilityDenied),
        (⟨27#u32, 0#u32⟩, true, ERR .SkillCapabilityDenied),
        (⟨23#u32, 0#u32⟩, true, ERR .SkillCapabilityDenied),
        (⟨15#u32, 0#u32⟩, true, ERR .SkillCapabilityDenied),
        (⟨63#u32, 0#u32⟩, true, ERR .SkillCapabilityDenied),
        (⟨31#u32, 0#u32⟩, false, ERR .SkillCapabilityDenied)] :
          List (skills.SkillCapabilitySet × Bool × _)),
      skills.evaluate_skill_capability w.1 ⟨30#u32, 31#u32, 1#u32, w.2.1⟩ = w.2.2) :=
  (CuratorCore.Proofs.skill_capability_undeclared_enforced s q).1

private theorem m9_t5_skill_exec_bounds (s : skills.SkillCapabilitySet) (q : types.SkillExecRequest) :
    (skills.evaluate_skill_capability s q = ERR .ProviderTimeoutOutOfBounds ↔
      ¬ (1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300)) ∧
    (skills.evaluate_skill_capability s q = ERR .SkillExecBoundsExceeded ↔
      1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300 ∧
      (q.provider_timeout_seconds.val ≤ q.timeout_seconds.val ∨
        q.max_output_bytes.val = 0 ∨ 131072 < q.max_output_bytes.val)) ∧
    (∃ r, skills.evaluate_skill_capability s q = ok r) ∧
    6 * types.MAX_SKILL_OUTPUT_BYTES.val + 4096 ≤ types.MAX_PROVIDER_RESPONSE_BYTES.val ∧
    (∀ w ∈ ([(0#u32, 300#u32, 1#u32, ERR .ProviderTimeoutOutOfBounds), (1#u32, 2#u32, 1#u32, OK),
        (299#u32, 300#u32, 1#u32, OK), (300#u32, 300#u32, 1#u32, ERR .SkillExecBoundsExceeded),
        (301#u32, 302#u32, 1#u32, ERR .ProviderTimeoutOutOfBounds),
        (30#u32, 31#u32, 0#u32, ERR .SkillExecBoundsExceeded), (30#u32, 31#u32, 131072#u32, OK),
        (30#u32, 31#u32, 131073#u32, ERR .SkillExecBoundsExceeded)] : List (_ × _ × _ × _)),
      skills.evaluate_skill_capability ⟨31#u32, 0#u32⟩ ⟨w.1, w.2.1, w.2.2.1, true⟩ = w.2.2.2) :=
  (CuratorCore.Proofs.skill_capability_undeclared_enforced s q).2

private theorem m9_t6_inert_file_mode_sound (m : Std.U32) :
    types.INERT_MODE_FORBIDDEN_MASK = 3675#u32 ∧
    (skills.check_inert_file_mode m = OK ↔ (m &&& 3675#u32) = 0#u32) ∧
    (skills.check_inert_file_mode m = ERR .UnsupportedExecutableSkill ↔
      (m &&& 3675#u32) ≠ 0#u32) ∧
    (∃ r, skills.check_inert_file_mode m = ok r) ∧
    (skills.check_inert_file_mode m = OK → ∀ b ∈ [2048#u32, 1024#u32, 512#u32, 64#u32, 16#u32,
      8#u32, 2#u32, 1#u32], (m &&& b) = 0#u32) ∧
    (∀ x ∈ [384#u32, 420#u32], skills.check_inert_file_mode x = OK) ∧
    (∀ b ∈ [2048#u32, 1024#u32, 512#u32, 64#u32, 16#u32, 8#u32, 2#u32, 1#u32],
      skills.check_inert_file_mode b = ERR .UnsupportedExecutableSkill) :=
  CuratorCore.Proofs.inert_file_mode_sound m

private theorem m9_t7_hardened_floor_no_weakening (p : types.Posture) (ep ev slw b : Bool) :
    (policy.evaluate_require_signers p ep ev slw = ok (.Ok b) ↔
      (p = .Hardened ∧ ((ep = true ∧ ev = false ∧ slw = true ∧ b = false) ∨ (¬ (ep = true ∧ ev = false) ∧ b = true))) ∨ (p = .Permissive ∧ b = (ep && ev))) ∧
    (policy.evaluate_require_signers p ep ev slw = ok (.Err .HardenedFloorViolation) ↔ p = .Hardened ∧ ep = true ∧ ev = false ∧ slw = false) ∧
    (∃ r, policy.evaluate_require_signers p ep ev slw = ok r) ∧
    (slw = false → (policy.evaluate_require_signers p ep ev slw = ok (.Ok b) ↔ (p = .Hardened ∧ ¬ (ep = true ∧ ev = false) ∧ b = true) ∨ (p = .Permissive ∧ b = (ep && ev)))) ∧
    policy.evaluate_require_signers .Hardened true false false = ok (.Err .HardenedFloorViolation) ∧
    policy.evaluate_require_signers .Hardened true false true = ok (.Ok false) ∧
    policy.evaluate_require_signers .Hardened true true true = ok (.Ok true) ∧
    policy.evaluate_require_signers .Hardened false false true = ok (.Ok true) ∧
    policy.evaluate_require_signers .Hardened true true false = ok (.Ok true) ∧
    policy.evaluate_require_signers .Hardened false ev slw = ok (.Ok true) ∧
    policy.evaluate_require_signers .Permissive true false slw = ok (.Ok false) ∧
    policy.evaluate_require_signers .Permissive true true slw = ok (.Ok true) :=
  CuratorCore.Proofs.hardened_floor_no_weakening p ep ev slw b

private theorem m9_t8_source_admit_authorized (inp : types.SourceTrustInput) :
    (sig.evaluate_source_trust inp = OK ↔
      inp.source_allowed = true ∧ (inp.is_tag = true → inp.tag_target_matches = true) ∧
      (((inp.require_signers = true ∨ (inp.posture = .Hardened ∧ inp.system_locked_waiver = false)) →
        inp.signer_configured = true ∧ CuratorCore.SpecModel.sigAlgAdmitted inp.posture inp.alg ∧ inp.signer_in_allowlist = true ∧ inp.sig_verified = true) ∧
       (¬(inp.require_signers = true ∨ (inp.posture = .Hardened ∧ inp.system_locked_waiver = false)) →
        inp.alg = .Unsigned ∨ CuratorCore.SpecModel.sigAlgAdmitted inp.posture inp.alg))) ∧
    sig.evaluate_source_trust inp = ok (CuratorCore.SpecModel.sourceTrustSpec inp) ∧
    (inp.is_tag = true → inp.tag_target_matches = false → sig.evaluate_source_trust inp ≠ OK) ∧
    (∃ r, sig.evaluate_source_trust inp = ok r) ∧
    (inp.system_locked_waiver = false → (sig.evaluate_source_trust inp = OK ↔
      inp.source_allowed = true ∧ (inp.is_tag = true → inp.tag_target_matches = true) ∧
      ((inp.posture = .Hardened ∨ inp.require_signers = true →
        inp.signer_configured = true ∧ CuratorCore.SpecModel.sigAlgAdmitted inp.posture inp.alg ∧ inp.signer_in_allowlist = true ∧ inp.sig_verified = true) ∧
       (inp.posture = .Permissive → inp.require_signers = false → inp.alg = .Unsigned ∨ CuratorCore.SpecModel.sigAlgAdmitted inp.posture inp.alg)))) ∧
    sig.evaluate_source_trust ⟨.Hardened, false, false, true, false, false, .Unknown, false, true, false⟩ = ERR .SourceNotAllowed ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, false, false, false, .ReservedPq, false, true, false⟩ = ERR .SourceSignersMissing ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, false, true, true, .Unknown, true, true, false⟩ = ERR .SignerAlgUnsupported ∧
    sig.evaluate_source_trust ⟨.Hardened, true, true, true, true, false, .SshEd25519, false, true, false⟩ = ERR .SignerNotAuthorized ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, true, false, false, .Unsigned, false, true, false⟩ = ERR .TagCommitBindingMismatch ∧
    sig.evaluate_source_trust ⟨.Hardened, true, true, true, true, true, .Unsigned, false, false, false⟩ = ERR .SignerNotAuthorized ∧
    sig.evaluate_source_trust ⟨.Hardened, true, true, true, false, false, .Unsigned, false, false, false⟩ = ERR .SourceSignersMissing ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, true, false, false, .ReservedPq, false, false, false⟩ = ERR .SignerAlgUnsupported ∧
    sig.evaluate_source_trust ⟨.Permissive, true, false, true, false, false, .Unknown, false, false, false⟩ = ERR .SignerAlgUnsupported ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, true, false, false, .ClassicalWeak, false, false, false⟩ = ERR .SignerAlgUnsupported ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, false, true, true, .ClassicalWeak, true, false, false⟩ = ERR .SignerAlgUnsupported ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, false, true, true, .SshEd25519, true, false, false⟩ = OK ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, false, true, true, .SshEd25519, true, true, true⟩ = OK ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, true, false, false, .Unsigned, false, false, false⟩ = OK :=
  CuratorCore.Proofs.source_admit_authorized inp

private theorem m9_t9_signature_algorithm_no_fallback (p : types.Posture) (alg : types.SigAlg) (inp : types.SourceTrustInput) :
    (sig.admit_sig_algorithm p alg = OK ↔ CuratorCore.SpecModel.sigAlgAdmitted p alg) ∧
    (sig.admit_sig_algorithm p alg = ERR .SignerAlgUnsupported ↔ alg = .ReservedPq ∨ alg = .Unknown ∨ (alg = .ClassicalWeak ∧ p = .Hardened)) ∧
    (sig.admit_sig_algorithm p alg = ERR .SignerNotAuthorized ↔ alg = .Unsigned) ∧
    (∃ r, sig.admit_sig_algorithm p alg = ok r) ∧
    ((inp.alg = .ReservedPq ∨ inp.alg = .Unknown) → sig.evaluate_source_trust inp ≠ OK) ∧
    (inp.posture = .Hardened → inp.alg = .ClassicalWeak → sig.evaluate_source_trust inp ≠ OK) ∧
    sig.admit_sig_algorithm p .SshEd25519 = OK ∧ sig.admit_sig_algorithm p .SkSshEd25519 = OK ∧
    sig.admit_sig_algorithm .Permissive .ClassicalWeak = OK ∧
    sig.admit_sig_algorithm .Hardened .ClassicalWeak = ERR .SignerAlgUnsupported ∧
    sig.admit_sig_algorithm p .Unsigned = ERR .SignerNotAuthorized :=
  CuratorCore.Proofs.signature_algorithm_no_fallback p alg inp
end

open Lean

/-- The only axioms an owned declaration may reach: Lean 4's standard foundations. -/
def allowedAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

/-- Modules whose declarations are audited whatever their names. -/
def ownedModules : List Name :=
  [`CuratorCore.CuratorCore, `CuratorCore.SpecModel, `CuratorCore.Refinement,
   `CuratorCore.Proofs, `CuratorCore.CheckAxioms]

/-- Root namespaces of owned declarations: proofs and gate, and the Aeneas extraction. -/
def ownedRoots : List Name :=
  [`CuratorCore, `curator_core]

/-- Required safety obligations; each must be a kernel theorem. -/
def requiredTheorems : List Name :=
  [ ``CuratorCore.Proofs.verdict_combine_assoc
  , ``CuratorCore.Proofs.verdict_admit_identity
  , ``CuratorCore.Proofs.verdict_close_never_admits
  , ``CuratorCore.Proofs.admit_requires_complete_evidence
  , ``CuratorCore.Proofs.core_error_verdict_kind_sound
  , ``CuratorCore.Proofs.core_error_code_pinned_and_injective
  , ``CuratorCore.Proofs.locked_policy_dominates
  , ``CuratorCore.Proofs.hardened_floor_no_weakening
  , ``CuratorCore.Proofs.no_env_downgrade
  , ``CuratorCore.Proofs.system_policy_gate_soundness
  , ``CuratorCore.Proofs.provider_overflow_closes
  , ``CuratorCore.Proofs.startup_verification_hardened_complete
  , ``CuratorCore.Proofs.supported_config_schema_parse_iff
  , ``CuratorCore.Proofs.knob_min_schema_pinned
  , ``CuratorCore.Proofs.config_schema_monotone
  , ``CuratorCore.Proofs.system_schema_v12_admitted
  , ``CuratorCore.Proofs.waiver_hash_version_v11_v12_admitted
  , ``CuratorCore.Proofs.isolation_default_star_unlocked
  , ``CuratorCore.Proofs.knob_edit_progress
  , ``CuratorCore.Proofs.tag_commit_binding_iff
  , ``CuratorCore.Proofs.source_admit_authorized
  , ``CuratorCore.Proofs.signature_algorithm_no_fallback
  , ``CuratorCore.Proofs.same_repo_edge_iff
  , ``CuratorCore.Proofs.closure_budget_iff
  , ``CuratorCore.Proofs.resolve_same_repo_pin
  , ``CuratorCore.Proofs.resolve_cycle_and_weights_refused
  , ``CuratorCore.Proofs.emitted_order_weight_correct
  , ``CuratorCore.Proofs.emitted_order_equal_weight_topo_stable
  , ``CuratorCore.Proofs.ccj_bounds_sound
  , ``CuratorCore.Proofs.path_confinement_step_safe
  , ``CuratorCore.Proofs.skill_guards_and_inert_sound
  , ``CuratorCore.Proofs.host_byte_admitted_iff
  , ``CuratorCore.Proofs.component_byte_rejects_forbidden
  , ``CuratorCore.Proofs.canonical_length_iff
  , ``CuratorCore.Proofs.repo_rel_component_sound
  , ``CuratorCore.Proofs.provider_timeout_bounds
  , ``CuratorCore.Proofs.locked_override_sound
  , ``CuratorCore.Proofs.harness_from_index_iff
  , ``CuratorCore.Proofs.harness_mask_parse_iff
  , ``CuratorCore.Proofs.disabled_harness_no_effect
  , ``CuratorCore.Proofs.lock_schema_readable_iff
  , ``CuratorCore.Proofs.marker_schema_readable_iff
  , ``CuratorCore.Proofs.begin_staged_publication_requires_admission
  , ``CuratorCore.Proofs.commit_staged_requires_verified_token
  , ``CuratorCore.Proofs.publication_requires_admission_and_recovery_idempotent
  , ``CuratorCore.Proofs.required_file_present_iff
  , ``CuratorCore.Proofs.codex_skill_bounds_iff
  , ``CuratorCore.Proofs.skill_capability_set_parse_iff
  , ``CuratorCore.Proofs.skill_support_mask_parse_iff
  , ``CuratorCore.Proofs.skill_admission_sound
  , ``CuratorCore.Proofs.skill_capability_undeclared_enforced
  , ``CuratorCore.Proofs.inert_file_mode_sound
  ]

/-- Whether `declName` is owned: its user-facing root is an owned namespace (this also covers
    private names) or it originates in an owned module. -/
def isOwned (env : Environment) (declName : Name) : Bool :=
  let user := (privateToUserName? declName).getD declName
  ownedRoots.contains user.getRoot ||
    match env.getModuleIdxFor? declName with
    | some idx => ownedModules.contains (env.header.moduleNames[idx.toNat]!)
    | none => false

/-- Constants referenced directly by a declaration: its type, its value (definitions, theorems,
    opaques), the constructors of an inductive, the inductive of a constructor and the right-hand
    sides of recursor rules. -/
def directDeps (info : ConstantInfo) : Array Name :=
  let deps := info.type.getUsedConstants
  match info with
  | .defnInfo v => deps ++ v.value.getUsedConstants
  | .thmInfo v => deps ++ v.value.getUsedConstants
  | .opaqueInfo v => deps ++ v.value.getUsedConstants
  | .inductInfo v => deps ++ v.ctors.toArray
  | .ctorInfo v => deps.push v.induct
  | .recInfo v => v.rules.foldl (fun acc rule => acc ++ rule.rhs.getUsedConstants) deps
  | _ => deps

/-- Result of auditing an environment. -/
structure Audit where
  /-- Every owned declaration that was scanned. -/
  owned : Array Name
  /-- `(axiom, owned root that first reached it)` for every axiom outside `allowedAxioms`. -/
  forbidden : Array (Name × Name)
  /-- Owned, non-compiler-generated declarations marked `unsafe` (Lean's own
      `implemented_by` helpers such as `T.ctorIdx._impl` are internal names and invisible to
      the kernel, which never lets a safe declaration depend on an unsafe one). -/
  unsafeDecls : Array Name

/-- Audit every owned declaration of `env` with one shared traversal of its dependency closure.
    Fails on a constant that the environment does not contain. -/
def auditEnv (env : Environment) : Except String Audit := Id.run do
  let owned := env.constants.fold
    (fun acc declName _ => if isOwned env declName then acc.push declName else acc) #[]
  let mut visited : NameSet := {}
  let mut forbidden : Array (Name × Name) := #[]
  let mut unsafeDecls : Array Name := #[]
  for root in owned do
    match env.find? root with
    | some info =>
      if info.isUnsafe && !root.isInternal then unsafeDecls := unsafeDecls.push root
    | none => return .error s!"owned constant {root} has no declaration"
    let mut stack : Array Name := #[root]
    while !stack.isEmpty do
      let c := stack.back!
      stack := stack.pop
      if visited.contains c then continue
      visited := visited.insert c
      match env.find? c with
      | none => return .error s!"unknown constant {c} reached from {root}"
      | some info =>
        if info matches .axiomInfo _ then
          if !allowedAxioms.contains c then forbidden := forbidden.push (c, root)
        stack := stack ++ directDeps info
  return .ok { owned, forbidden, unsafeDecls }

/-- Audit the current environment and fail with every violation. -/
def requireClean : CoreM Audit := do
  match auditEnv (← getEnv) with
  | .error msg => throwError msg
  | .ok audit =>
    for (ax, root) in audit.forbidden do
      logError m!"FORBIDDEN AXIOM {ax} reached from owned declaration {root}"
    for decl in audit.unsafeDecls do
      logError m!"UNSAFE owned declaration {decl}"
    unless audit.forbidden.isEmpty && audit.unsafeDecls.isEmpty do
      throwError "CheckAxioms: owned namespace is not clean"
    return audit

/-- A closed theorem declaration used as a control plant. -/
def plantThm (declName : Name) (ty val : Expr) : Declaration :=
  .thmDecl ⟨⟨declName, [], ty⟩, val, [declName]⟩

/-- Add `plants` (the last named `root`) to a throw-away copy of the environment and require that the
    audit scans it and reports the forbidden axiom `expected`, or, for `expected = none`, reports
    `root` as unsafe. The clean audit has no violations, so any report comes from the plant. -/
def requireCaught (label : String) (plants : List Declaration) (root : Name)
    (expected : Option Name) :
    CoreM Unit := do
  let caught ← withoutModifyingEnv do
    -- Kernel-checked insertion without the elaborator's "declaration uses `sorry`" warning.
    for plant in plants do
      match (← getEnv).addDeclCore 0 (← read).maxRecDepth.toUSize plant none with
      | .ok env' => setEnv env'
      | .error e => throwKernelException e
    match auditEnv (← getEnv) with
    | .error msg => throwError "control {label}: audit failed to run: {msg}"
    | .ok audit =>
      unless audit.owned.contains root do
        throwError "control {label}: plant {root} was not scanned"
      return match expected with
        | some ax => audit.forbidden.any (·.1 == ax)
        | none => audit.unsafeDecls.contains root
  unless caught do
    throwError "control {label}: plant {root} was NOT reported"

#eval show CoreM Unit from do
  let env ← getEnv
  -- Required obligations exist as kernel theorems.
  for thm in requiredTheorems do
    match env.find? thm with
    | some (.thmInfo _) => pure ()
    | some _ => throwError "required obligation {thm} is not a theorem"
    | none => throwError "required obligation {thm} is missing"
  -- The whole owned namespace is clean.
  let audit ← requireClean
  -- Every public theorem of `CuratorCore.Proofs` is a registered obligation.
  for decl in audit.owned do
    if decl.getPrefix == `CuratorCore.Proofs && !decl.isInternal && !isPrivateName decl then
      if let some (.thmInfo _) := env.find? decl then
        unless requiredTheorems.contains decl do
          throwError "public theorem {decl} is not registered in requiredTheorems"
  -- The scan covers the extraction, the proofs and private helpers.
  unless audit.owned.contains ``curator_core.verdict.combine_verdict &&
      audit.owned.contains ``CuratorCore.Proofs.verdict_admit_identity &&
      audit.owned.any isPrivateName do
    throwError "audit scope is incomplete"
  -- Control plants: each known violation must be reported.
  let falseTy := mkConst ``False
  -- The elaborator's own placeholder term for an unfinished proof of `False`.
  let holeVal ← (Meta.mkSorry falseTy true).run'
  let holeAx := holeVal.getAppFn.constName!
  let hole := `CuratorCore.Proofs.controlHole
  requireCaught "unlisted sorry theorem" [plantThm hole falseTy holeVal] hole
    (some holeAx)
  let privHole := mkPrivateName env `CuratorCore.Proofs.controlPrivateHole
  requireCaught "private sorry theorem" [plantThm privHole falseTy holeVal]
    privHole (some holeAx)
  let customAx := `curator_core.controlAxiom
  requireCaught "custom axiom" [.axiomDecl ⟨⟨customAx, [], falseTy⟩, false⟩]
    customAx (some customAx)
  let unsafeDef := `CuratorCore.Proofs.controlUnsafe
  requireCaught "unsafe definition"
    [.defnDecl ⟨⟨unsafeDef, [], mkConst ``Nat⟩, mkNatLit 0, .abbrev, default, [unsafeDef]⟩]
    unsafeDef none
  -- An owned theorem that reaches an axiom declared outside the owned namespace, the shape of
  -- the auxiliary axiom this toolchain records for a compiler-evaluated proof.
  let external := `ControlExternal.compilerTrust
  let viaExternal := `CuratorCore.Proofs.controlViaExternal
  requireCaught "external axiom via owned theorem"
    [.axiomDecl ⟨⟨external, [], mkConst ``True⟩, false⟩,
     plantThm viaExternal (mkConst ``True) (mkConst external)]
    viaExternal (some external)
  -- Compiler-trust axioms of other toolchains are covered whenever they exist.
  let mut legacy := 0
  for trusted in [`Lean.ofReduceBool, `Lean.trustCompiler] do
    if let some info := env.find? trusted then
      let plant := `CuratorCore.Proofs.controlTrusted ++ trusted
      requireCaught s!"{trusted} dependency"
        [plantThm plant (mkConst ``True)
          (mkApp (mkLambda `h .default info.type (mkConst ``True.intro)) (mkConst trusted))]
        plant (some trusted)
      legacy := legacy + 1
  logInfo m!"CheckAxioms: {audit.owned.size} owned declarations reach only standard axioms; \
    {requiredTheorems.length} required theorems present; {(5 + legacy : Nat)} control plants caught"

end CuratorCore.CheckAxioms
