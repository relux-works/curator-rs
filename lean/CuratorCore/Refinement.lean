import CuratorCore.CuratorCore
import CuratorCore.SpecModel

open Aeneas Aeneas.Std Result curator_core
namespace CuratorCore.Refinement
open SpecModel
attribute [local simp] Aeneas.Std.Result.ok.injEq

/-! Eliminate the extracted Rust question-mark operator at each boundary. -/
theorem try_branch_ok {α β : Type} (a : α) :
    core.result.Result.Insts.CoreOpsTry.branch (E := β) (core.result.Result.Ok a) =
      ok (core.ops.control_flow.ControlFlow.Continue a) := by
  rfl

theorem try_branch_err {α β : Type} (e : β) :
    core.result.Result.Insts.CoreOpsTry.branch (T := α) (core.result.Result.Err e) =
      ok (core.ops.control_flow.ControlFlow.Break (core.result.Result.Err e)) := by
  rfl

theorem from_residual_err {α β : Type} (e : β) :
    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
      α (core.convert.FromSame β) (core.result.Result.Err e) =
      ok (core.result.Result.Err e) := by
  simp [core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual]

theorem admit_alg_eq (p : types.Posture) (alg : types.SigAlg) :
    sig.admit_sig_algorithm p alg = ok (admitSigAlgSpec p alg) := by
  cases alg <;> cases p <;> rfl

theorem tag_eq (t v m : Bool) :
    sig.check_tag_commit_binding t v m = ok (tagCommitBindingSpec t v m) := by
  cases t <;> cases v <;> cases m <;> rfl

private theorem signed_eq (p : types.Posture) (c l : Bool) (alg : types.SigAlg) (v t m : Bool) :
    sig.check_signed_source p c l alg v t m = ok (signedSpec p c l alg v t m) := by
  cases c
  · simp [sig.check_signed_source, sig.check_signer_configured, signedSpec, try_branch_err,
      from_residual_err]
  · cases ha : admitSigAlgSpec p alg <;> cases l <;> cases v <;>
      simp [sig.check_signed_source, sig.check_signer_configured, sig.check_signer_in_allowlist,
        sig.check_signature_verified, signedSpec, thenCheck, admit_alg_eq, ha, tag_eq,
        try_branch_ok, try_branch_err, from_residual_err]

private theorem optional_eq (p : types.Posture) (alg : types.SigAlg) :
    sig.check_optional_sig_alg p alg = ok (optionalAlg p alg) := by
  cases alg <;> simp [sig.check_optional_sig_alg, optionalAlg, admit_alg_eq]

private theorem target_eq (t m : Bool) :
    sig.check_unsigned_tag_target t m = ok (tagCommitBindingSpec t true m) := by
  cases t <;> cases m <;> rfl

theorem source_trust_eq (x : types.SourceTrustInput) :
    sig.evaluate_source_trust x = ok (sourceTrustSpec x) := by
  have required (p r w) : sig.signers_required p r w = ok (signaturesRequired p r w) := by
    cases p <;> cases r <;> cases w <;> simp [sig.signers_required, signaturesRequired]
  cases hs : x.source_allowed
  · simp [sig.evaluate_source_trust, sourceTrustSpec, sig.check_source_allowed, hs, try_branch_err,
      from_residual_err]
  · cases hr : signaturesRequired x.posture x.require_signers x.system_locked_waiver <;>
      cases ha : optionalAlg x.posture x.alg <;>
      simp [sig.evaluate_source_trust, sourceTrustSpec, sig.check_source_allowed, hs, required,
        hr, try_branch_ok, try_branch_err, from_residual_err, signed_eq, optional_eq, ha, target_eq,
        thenCheck]

/-! Publication. All token values, including malformed ones, are in scope. -/
theorem begin_staged_eq (a p : Bool) :
    homes_txn.begin_staged_publication a p = ok (beginStagedSpec a p) := by
  cases a <;> cases p <;> rfl

theorem commit_staged_eq (t : homes_txn.StagedPublication) (p : Bool) :
    homes_txn.commit_staged_publication t p = ok (commitStagedSpec t p) := by
  rcases t with ⟨a, v⟩
  cases a <;> cases v <;> cases p <;> rfl

theorem begin_eq (a p : Bool) : homes_txn.begin_publication a p = ok (beginPubSpec a p) := by
  cases a <;> cases p <;> simp [homes_txn.begin_publication, begin_staged_eq, beginStagedSpec,
    beginPubSpec, try_branch_ok, try_branch_err, from_residual_err]

theorem commit_eq (s : types.PublicationPhase) (p : Bool) :
    homes_txn.commit_publication s p = ok (commitPubSpec s p) := by
  cases s <;> cases p <;> rfl

theorem recover_eq (s : types.PublicationPhase) :
    homes_txn.recover_publication s = ok (recoverPubSpec s) := by
  cases s <;> rfl

theorem publication_preserves (a p : Bool) (s q : types.PublicationPhase) :
    (homes_txn.begin_publication a p = ok (.Ok q) → PubReachable q) ∧
    (PubReachable s → homes_txn.commit_publication s p = ok (.Ok q) → PubReachable q) ∧
    (PubReachable s → homes_txn.recover_publication s = ok q → PubReachable q) := by
  simp only [begin_eq, commit_eq, recover_eq, Result.ok.injEq]
  exact ⟨fun h => .begin .planned h, fun hs h => .commit hs h, fun hs h => h ▸ PubReachable.recover hs⟩

theorem publication_differential (a p physical : Bool) :
    (do let r ← homes_txn.begin_staged_publication a p
        match r with
        | .Ok t => homes_txn.commit_staged_publication t physical
        | .Err e => ok (.Err e)) =
    (do let r ← homes_txn.begin_publication a p
        match r with
        | .Ok s => homes_txn.commit_publication s physical
        | .Err e => ok (.Err e)) := by
  cases a <;> cases p <;>
    simp [begin_staged_eq, commit_staged_eq, begin_eq, commit_eq, beginStagedSpec, beginPubSpec,
      commitStagedSpec, commitPubSpec]

/-! Skill runtime. Parsing and execution check the same closed masks. -/
theorem support_mask_eq (bits : Std.U32) :
    skills.parse_skill_support_mask bits = ok (supportMaskSpec bits) := by
  have h : types.SKILL_SUPPORT_ALL_MASK.val = 7 := by unfold types.SKILL_SUPPORT_ALL_MASK; decide
  simp only [skills.parse_skill_support_mask, supportMaskSpec, skillSupportMaskValid,
    decide_eq_true_eq, gt_iff_lt, UScalar.lt_equiv, h]
  split_ifs <;> first | rfl | omega

theorem support_bits_eq (m : skills.SkillSupportMask) :
    skills.skill_support_mask_bits m = ok (supportBitsSpec m) := rfl

theorem cap_set_eq (d e : Std.U32) :
    skills.parse_skill_capability_set d e = ok (capSetSpec d e) := by
  have h : types.SKILL_CAP_ALL_MASK.val = 31 := by unfold types.SKILL_CAP_ALL_MASK; decide
  simp only [skills.parse_skill_capability_set, capSetSpec, skillCapSetValid, decide_eq_true_eq,
    gt_iff_lt, UScalar.lt_equiv, h]
  split_ifs <;> first | rfl | omega

theorem admission_eq (m : types.SkillRuntimeMode) (h : types.ObservationKind)
    (a : Std.U32) (sv : Bool) :
    skills.evaluate_skill_admission m h a sv = ok (skillAdmissionSpec m h a sv) := by
  cases m <;> cases h <;>
    simp [skills.evaluate_skill_admission, skills.check_handshake, skillAdmissionSpec,
      skills.check_support, support_mask_eq, supportMaskSpec, try_branch_ok, try_branch_err,
      from_residual_err]
  all_goals
    cases hv : skillSupportMaskValid a <;>
      simp [skills.support_bit, supBit, lift, try_branch_ok, try_branch_err, from_residual_err]
  all_goals split_ifs <;> simp_all [skills.check_exec_source, try_branch_ok, try_branch_err,
    from_residual_err]
  all_goals cases sv <;> rfl

private theorem skill_cap_eq (s : skills.SkillCapabilitySet) (b : Std.U32) :
    skills.check_cap s b = ok (if (s.declared &&& b) ≠ 0#u32 ∨ (s.enforceable &&& b) ≠ 0#u32
      then .Ok () else .Err .SkillCapabilityDenied) := by
  simp only [skills.check_cap, lift, bind_ok]; split_ifs <;> simp_all

private theorem check_caps_eq (s : skills.SkillCapabilitySet) :
    skills.check_caps s = ok (if capsCovered s then .Ok () else .Err .SkillCapabilityDenied) := by
  unfold skills.check_caps capsCovered
  simp only [skill_cap_eq, bind_ok]
  by_cases c1 : (s.declared &&& 1#u32) ≠ 0#u32 ∨ (s.enforceable &&& 1#u32) ≠ 0#u32
  · simp only [c1, ↓reduceIte, try_branch_ok, bind_ok, true_and]
    by_cases c2 : (s.declared &&& 2#u32) ≠ 0#u32 ∨ (s.enforceable &&& 2#u32) ≠ 0#u32
    · simp only [c2, ↓reduceIte, try_branch_ok, bind_ok, true_and]
      by_cases c4 : (s.declared &&& 4#u32) ≠ 0#u32 ∨ (s.enforceable &&& 4#u32) ≠ 0#u32
      · simp only [c4, ↓reduceIte, try_branch_ok, bind_ok, true_and]
        by_cases c8 : (s.declared &&& 8#u32) ≠ 0#u32 ∨ (s.enforceable &&& 8#u32) ≠ 0#u32
        · simp only [c8, ↓reduceIte, try_branch_ok, bind_ok, true_and]
        · simp only [c8, ↓reduceIte, try_branch_err, bind_ok, from_residual_err, false_and]
      · simp only [c4, ↓reduceIte, try_branch_err, bind_ok, from_residual_err, false_and]
    · simp only [c2, ↓reduceIte, try_branch_err, bind_ok, from_residual_err, false_and]
  · simp only [c1, ↓reduceIte, try_branch_err, bind_ok, from_residual_err, false_and]

theorem capability_eq (s : skills.SkillCapabilitySet) (q : types.SkillExecRequest) :
    skills.evaluate_skill_capability s q = ok (skillCapabilitySpec s q) := by
  unfold skillCapabilitySpec
  simp only [skillCapSetValid, decide_eq_true_eq]
  have hmask : types.SKILL_CAP_ALL_MASK.val = 31 := by unfold types.SKILL_CAP_ALL_MASK; decide
  have hout : types.MAX_SKILL_OUTPUT_BYTES.val = 131072 := by unfold types.MAX_SKILL_OUTPUT_BYTES; decide
  have h1 : (1#u32 : Std.U32).val = 1 := by decide
  have h300 : (300#u32 : Std.U32).val = 300 := by decide
  have h0 : (0#u32 : Std.U32).val = 0 := by decide
  have bounds : skills.check_exec_bounds q =
      ok (if ¬ (1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300) then
          .Err .ProviderTimeoutOutOfBounds
        else if q.timeout_seconds.val ≥ q.provider_timeout_seconds.val ∨ q.max_output_bytes.val = 0 ∨
            q.max_output_bytes.val > 131072 then .Err .SkillExecBoundsExceeded else .Ok ()) := by
    simp only [skills.check_exec_bounds, homes_txn.validate_provider_timeout, UScalar.le_equiv,
      UScalar.lt_equiv, UScalar.eq_equiv, gt_iff_lt, ge_iff_le, h1, h300, h0, hout]
    by_cases ht : 1 ≤ q.timeout_seconds.val
    · by_cases ht' : q.timeout_seconds.val ≤ 300
      · simp only [ht, ht', and_self, not_true_eq_false, ↓reduceIte, bind_ok, try_branch_ok]
        split_ifs <;> first | rfl | omega
      · simp [ht, ht', try_branch_err, from_residual_err]
    · simp [ht, try_branch_err, from_residual_err]
  have valid : skills.check_cap_mask_valid s =
      ok (if s.declared.val ≤ 31 ∧ s.enforceable.val ≤ 31 then .Ok ()
          else .Err .SkillCapabilityDenied) := by
    simp only [skills.check_cap_mask_valid, gt_iff_lt, UScalar.lt_equiv, hmask]
    split_ifs <;> first | rfl | omega
  simp only [skills.evaluate_skill_capability, bounds, bind_ok]
  by_cases ht : 1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300
  · by_cases hb : q.timeout_seconds.val ≥ q.provider_timeout_seconds.val ∨
        q.max_output_bytes.val = 0 ∨ q.max_output_bytes.val > 131072
    · simp only [ht.1, ht.2, true_and, hb, not_true_eq_false, ↓reduceIte, try_branch_err,
        bind_ok, from_residual_err]
    · simp only [ht.1, ht.2, true_and, hb, not_true_eq_false, ↓reduceIte, try_branch_ok,
        bind_ok, skills.check_isolated]
      cases q.isolated <;> by_cases hv : s.declared.val ≤ 31 ∧ s.enforceable.val ≤ 31 <;>
        simp [valid, hv, try_branch_ok, try_branch_err, from_residual_err, check_caps_eq]
  · simp only [ht, not_false_eq_true, ↓reduceIte, try_branch_err, bind_ok, from_residual_err]

theorem inert_eq (m : Std.U32) :
    skills.check_inert_file_mode m = ok (inertFileModeSpec m) := by
  simp only [skills.check_inert_file_mode, types.INERT_MODE_FORBIDDEN_MASK, lift, bind_ok,
    inertFileModeSpec]
  split_ifs <;> rfl

/-! Lift the extracted depth transition to a walk, preserving the first diagnostic. -/
private theorem max_path_depth_val : types.MAX_PATH_DEPTH.val = 64 := by
  unfold types.MAX_PATH_DEPTH; decide
private theorem u32_one_val : (1#u32 : Std.U32).val = 1 := by decide

private theorem uadd_exists {ty} (x y : UScalar ty) (hb : x.val + y.val < 2 ^ ty.numBits) :
    ∃ z, x + y = ok z ∧ z.val = x.val + y.val := by
  have he := UScalar.add_equiv x y
  split at he
  · rename_i z hz
    exact ⟨z, Result.match.isOk.mp hz, he.2.1⟩
  · simp [UScalar.inBounds] at he
    omega
  · exact he.elim

private theorem usub_exists {ty} (x y : UScalar ty) (hb : y.val ≤ x.val) :
    ∃ z, x - y = ok z ∧ z.val = x.val - y.val := by
  have he := UScalar.sub_equiv x y
  split at he
  · rename_i z hz
    exact ⟨z, Result.match.isOk.mp hz, by omega⟩
  · omega
  · exact he.elim

private theorem step_parent_cases (d : Std.U32) :
    (d.val = 0 ∧
      ident.step_parent d = ok (core.result.Result.Err types.CoreError.PathEscapeRefused)) ∨
    (d.val ≠ 0 ∧ ∃ z : Std.U32, z.val + 1 = d.val ∧
      ident.step_parent d = ok (core.result.Result.Ok z)) := by
  unfold ident.step_parent
  by_cases h0 : d = 0#u32
  · left
    subst h0
    exact ⟨by decide, by simp⟩
  · right
    have hv : d.val ≠ 0 := fun hh => h0 (UScalar.eq_of_val_eq (by rw [hh]; decide))
    obtain ⟨z, hz, hzv⟩ := usub_exists d 1#u32 (by rw [u32_one_val]; omega)
    rw [u32_one_val] at hzv
    exact ⟨hv, z, by omega, by simp only [h0, ↓reduceIte, hz, bind_ok]⟩

private theorem step_child_cases (d : Std.U32) :
    (64 ≤ d.val ∧
      ident.step_child d = ok (core.result.Result.Err types.CoreError.PathDepthExceeded)) ∨
    (d.val < 64 ∧ ∃ z : Std.U32, z.val = d.val + 1 ∧
      ident.step_child d = ok (core.result.Result.Ok z)) := by
  unfold ident.step_child
  by_cases h : d >= types.MAX_PATH_DEPTH
  · left
    have hv : 64 ≤ d.val := by
      simp only [ge_iff_le, UScalar.le_equiv, max_path_depth_val] at h; exact h
    exact ⟨hv, by simp only [h, ↓reduceIte]⟩
  · right
    have hv : d.val < 64 := by
      simp only [ge_iff_le, UScalar.le_equiv, max_path_depth_val, not_le] at h; exact h
    obtain ⟨z, hz, hzv⟩ := uadd_exists d 1#u32 (by
      rw [u32_one_val]; simp only [UScalarTy.numBits]; omega)
    rw [u32_one_val] at hzv
    exact ⟨hv, z, hzv, by simp only [h, ↓reduceIte, hz, bind_ok]⟩

private theorem path_eq (d : Std.U32) (step : types.PathStepKind) :
    ident.path_confinement_step d step =
      if d.val ≤ 64 then
        match step with
        | .Absolute => ok (core.result.Result.Err types.CoreError.PathEscapeRefused)
        | .ForbiddenByte => ok (core.result.Result.Err types.CoreError.PathInvalidComponent)
        | .DotDot => ident.step_parent d
        | .Dot => ok (core.result.Result.Ok d)
        | .Normal => ident.step_child d
      else ok (core.result.Result.Err types.CoreError.PathDepthExceeded) := by
  unfold ident.path_confinement_step ident.check_depth_bound
  simp only [gt_iff_lt, UScalar.lt_equiv, max_path_depth_val]
  by_cases hd : d.val ≤ 64
  · have hd' : ¬ 64 < d.val := by omega
    simp only [hd, hd', ↓reduceIte, bind_ok, try_branch_ok]
    cases step <;> rfl
  · have hd' : 64 < d.val := by omega
    simp only [hd, hd', ↓reduceIte, bind_ok, try_branch_err, from_residual_err]

def depthOf : Decision Std.U32 → Decision Nat
  | .Ok d => .Ok d.val
  | .Err e => .Err e

theorem path_step_refines (d : Std.U32) (k : types.PathStepKind) :
    ∃ r, ident.path_confinement_step d k = ok r ∧ depthOf r = pathStep 64 d.val k := by
  rw [path_eq]
  by_cases hd : d.val ≤ 64
  · simp only [hd, ↓reduceIte, pathStep, Nat.not_lt.mpr hd]
    cases k with
    | Normal =>
      rcases step_child_cases d with ⟨h, hc⟩ | ⟨h, z, hz, hc⟩
      · exact ⟨_, hc, by simp [depthOf, Nat.not_lt.mpr h]⟩
      · exact ⟨_, hc, by simp [depthOf, h, hz]⟩
    | DotDot =>
      rcases step_parent_cases d with ⟨h, hp⟩ | ⟨h, z, hz, hp⟩
      · exact ⟨_, hp, by simp [depthOf, h]⟩
      · exact ⟨_, hp, by simp [depthOf, h]; omega⟩
    | Dot => exact ⟨_, rfl, rfl⟩
    | Absolute => exact ⟨_, rfl, rfl⟩
    | ForbiddenByte => exact ⟨_, rfl, rfl⟩
  · simp [hd, pathStep, show 64 < d.val by omega, depthOf]

theorem path_success (d n : Std.U32) (k : types.PathStepKind) :
    ident.path_confinement_step d k = ok (.Ok n) ↔ pathStep 64 d.val k = .Ok n.val := by
  obtain ⟨r, hr, hs⟩ := path_step_refines d k
  rw [hr, ← hs]; cases r <;> simp [depthOf, UScalar.eq_equiv]

theorem path_error (d : Std.U32) (k : types.PathStepKind) (e : types.CoreError) :
    ident.path_confinement_step d k = ok (.Err e) ↔ pathStep 64 d.val k = .Err e := by
  obtain ⟨r, hr, hs⟩ := path_step_refines d k
  rw [hr, ← hs]; cases r <;> simp [depthOf]

def extractedWalk (d : Std.U32) : List types.PathStepKind → Result (Decision Std.U32)
  | [] => ok (.Ok d)
  | k :: ks => do
    let r ← ident.path_confinement_step d k
    match r with
    | .Ok n => extractedWalk n ks
    | .Err e => ok (.Err e)

theorem walk_refines (d : Std.U32) (xs : List types.PathStepKind) :
    ∃ r, extractedWalk d xs = ok r ∧ depthOf r = pathWalk 64 d.val xs := by
  induction xs generalizing d with
  | nil => exact ⟨_, rfl, rfl⟩
  | cons k ks ih =>
    obtain ⟨r, hr, hs⟩ := path_step_refines d k
    cases r with
    | Err e => simp [extractedWalk, hr, pathWalk, ← hs, depthOf]
    | Ok n => simpa [extractedWalk, hr, pathWalk, ← hs, depthOf] using ih n

end CuratorCore.Refinement
