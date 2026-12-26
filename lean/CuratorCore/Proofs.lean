import CuratorCore.Refinement

/-! FSPEC-001 kernel obligations. Each manifest binding names the extraction in its type. -/
open Aeneas Aeneas.Std Result curator_core
namespace CuratorCore.Proofs
open SpecModel Refinement
attribute [local simp] Aeneas.Std.Result.ok.injEq

private theorem schema_v1_eq : types.SCHEMA_V1 = 1#u16 := by unfold types.SCHEMA_V1; rfl
private theorem schema_v2_eq : types.SCHEMA_V2 = 2#u16 := by unfold types.SCHEMA_V2; rfl
private theorem schema_v5_eq : types.SCHEMA_V5 = 5#u16 := by unfold types.SCHEMA_V5; rfl
private theorem schema_v11_eq : types.SCHEMA_V11 = 11#u16 := by unfold types.SCHEMA_V11; rfl
private theorem schema_v12_eq : types.SCHEMA_V12 = 12#u16 := by unfold types.SCHEMA_V12; rfl

private theorem schema_v1_val : types.SCHEMA_V1.val = 1 := by unfold types.SCHEMA_V1; decide
private theorem schema_v2_val : types.SCHEMA_V2.val = 2 := by unfold types.SCHEMA_V2; decide
private theorem schema_v3_val : types.SCHEMA_V3.val = 3 := by unfold types.SCHEMA_V3; decide
private theorem schema_v5_val : types.SCHEMA_V5.val = 5 := by unfold types.SCHEMA_V5; decide
private theorem schema_v7_val : types.SCHEMA_V7.val = 7 := by unfold types.SCHEMA_V7; decide
private theorem schema_v11_val : types.SCHEMA_V11.val = 11 := by unfold types.SCHEMA_V11; decide
private theorem schema_v12_val : types.SCHEMA_V12.val = 12 := by unfold types.SCHEMA_V12; decide

private theorem max_nodes_val : types.MAX_CLOSURE_NODES.val = 256 := by
  unfold types.MAX_CLOSURE_NODES; decide
private theorem max_edges_val : types.MAX_CLOSURE_EDGES.val = 1024 := by
  unfold types.MAX_CLOSURE_EDGES; decide
private theorem max_resp_val : types.MAX_PROVIDER_RESPONSE_BYTES.val = 1048576 := by
  unfold types.MAX_PROVIDER_RESPONSE_BYTES; decide
private theorem harness_all_val : types.HARNESS_ALL_MASK.val = 31 := by
  unfold types.HARNESS_ALL_MASK; decide
private theorem max_ccj_val : types.MAX_CCJ_SAFE_INT.val = 9007199254740991 := by
  unfold types.MAX_CCJ_SAFE_INT; decide
private theorem min_ccj_val : types.MIN_CCJ_SAFE_INT.val = -9007199254740991 := by
  unfold types.MIN_CCJ_SAFE_INT; decide

private theorem u16_eq_iff {s c : Std.U16} : s = c ↔ s.val = c.val :=
  ⟨fun h => h ▸ rfl, UScalar.eq_of_val_eq⟩

private def rk : types.Verdict → Nat
  | .Admit => 0
  | .Close _ => 1
  | .Refuse _ => 2

private theorem combine_eq (a b : types.Verdict) :
    verdict.combine_verdict a b = ok (if rk a < rk b then b else a) := by
  cases a <;> cases b <;>
    simp +decide [verdict.combine_verdict, verdict.verdict_kind, verdict.verdict_rank, rk]

theorem verdict_combine_assoc (a b c : types.Verdict) :
    (do let ab ← verdict.combine_verdict a b; verdict.combine_verdict ab c) =
      (do let bc ← verdict.combine_verdict b c; verdict.combine_verdict a bc) ∧
    verdict.combine_verdict a a = ok a ∧
    ((do let k ← verdict.verdict_kind a; verdict.verdict_rank k) =
      (do let k ← verdict.verdict_kind b; verdict.verdict_rank k) →
      verdict.combine_verdict a b = ok a) ∧
    (∀ rc d : Std.U16,
      verdict.combine_verdict (.Refuse rc) .Admit = ok (.Refuse rc) ∧
      verdict.combine_verdict .Admit (.Refuse rc) = ok (.Refuse rc) ∧
      verdict.combine_verdict (.Refuse rc) (.Close d) = ok (.Refuse rc) ∧
      verdict.combine_verdict (.Close d) (.Refuse rc) = ok (.Refuse rc)) ∧
    (∀ rc : Std.U16,
      (∃ w, verdict.combine_verdict (.Refuse rc) a = ok w ∧
        verdict.verdict_kind w = ok types.VerdictKind.Refuse) ∧
      (∃ w, verdict.combine_verdict a (.Refuse rc) = ok w ∧
        verdict.verdict_kind w = ok types.VerdictKind.Refuse)) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · simp only [combine_eq, bind_ok]
    cases a <;> cases b <;> cases c <;> simp [rk]
  · rw [combine_eq]; simp
  · cases a <;> cases b <;> simp +decide [verdict.verdict_kind, verdict.verdict_rank, combine_eq, rk]
  · intro rc d; simp [combine_eq, rk]
  · intro rc; cases a <;> simp [combine_eq, rk, verdict.verdict_kind]

theorem verdict_admit_identity (v : types.Verdict) :
    verdict.verdict_admit = ok types.Verdict.Admit ∧
    (do let a ← verdict.verdict_admit; verdict.combine_verdict v a) = ok v ∧
    (do let a ← verdict.verdict_admit; verdict.combine_verdict a v) = ok v := by
  refine ⟨rfl, ?_, ?_⟩ <;> cases v <;> simp [verdict.verdict_admit, combine_eq, rk]

theorem verdict_close_never_admits (c : Std.U16) (v : types.Verdict) :
    (do let w ← verdict.combine_verdict (.Close c) v; verdict.verdict_permits_effect w) =
      ok false ∧
    (do let w ← verdict.combine_verdict v (.Close c); verdict.verdict_permits_effect w) =
      ok false ∧
    (verdict.verdict_permits_effect v = ok true ↔ verdict.verdict_kind v = ok types.VerdictKind.Admit) ∧
    (do let a ← verdict.verdict_admit; verdict.verdict_permits_effect a) = ok true := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> cases v <;>
    simp [combine_eq, rk, verdict.verdict_permits_effect, verdict.verdict_kind, verdict.verdict_admit]

theorem admit_requires_complete_evidence (a b : types.ObservationKind) :
    (verdict.require_two_observations a b = ok .Admit ↔ a = .Present ∧ b = .Present) ∧
    (verdict.require_two_observations a b = ok (.Close 0x060B#u16) ↔ a ≠ .Present ∨ b ≠ .Present) ∧
    (∃ v, verdict.require_two_observations a b = ok v) ∧
    ((do let v ← verdict.require_two_observations a b; verdict.verdict_permits_effect v) =
        ok true ↔
      a = types.ObservationKind.Present ∧ b = types.ObservationKind.Present) ∧
    verdict.require_two_observations .Present .Present =
      ok types.Verdict.Admit ∧
    verdict.require_two_observations .Present .Absent = ok (types.Verdict.Close 1547#u16) ∧
    verdict.require_two_observations .Unavailable .Present =
      ok (types.Verdict.Close 1547#u16) := by
  cases a <;> cases b <;>
    simp [verdict.require_two_observations, verdict.require_observation, verdict.verdict_admit,
      verdict.verdict_from_error, verdict.core_error_verdict_kind, verdict.core_error_code,
      combine_eq, rk, verdict.verdict_permits_effect]

private def expectedVerdictKind : types.CoreError → types.VerdictKind
  | .PolicyPathUntrusted | .ConfigUnavailable | .ConfigPreimageChanged
  | .SignerAlgUnsupported | .ClosureBudgetExceeded | .ProviderResponseOverflow
  | .EvidenceUnavailable => .Close
  | _ => .Refuse

theorem core_error_verdict_kind_sound (e : types.CoreError) :
    verdict.core_error_verdict_kind e = ok (expectedVerdictKind e) ∧
    verdict.core_error_verdict_kind e ≠ ok types.VerdictKind.Admit ∧
    (verdict.core_error_verdict_kind e = ok types.VerdictKind.Close ↔
      e = .PolicyPathUntrusted ∨ e = .ConfigUnavailable ∨ e = .ConfigPreimageChanged ∨
      e = .SignerAlgUnsupported ∨ e = .ClosureBudgetExceeded ∨ e = .ProviderResponseOverflow ∨
      e = .EvidenceUnavailable) ∧
    verdict.core_error_verdict_kind .PolicyPathUntrusted = ok types.VerdictKind.Close ∧
    verdict.core_error_verdict_kind .LockedBySystem = ok types.VerdictKind.Refuse := by
  cases e <;> simp [verdict.core_error_verdict_kind, expectedVerdictKind]

private def expectedErrorCode : types.CoreError → Std.U16
  | .LockedBySystem => 0x0101#u16
  | .HardenedFloorViolation => 0x0102#u16
  | .PolicyPathUntrusted => 0x0103#u16
  | .ConfigUnavailable => 0x0104#u16
  | .ConfigPreimageChanged => 0x0105#u16
  | .InvalidSourceIdentity => 0x0201#u16
  | .AmbiguousKnobAddress => 0x0202#u16
  | .UnknownKnob => 0x0203#u16
  | .InvalidKnobValue => 0x0204#u16
  | .UnsupportedSchemaVersion => 0x0205#u16
  | .DuplicateArgument => 0x0206#u16
  | .SourceNotAllowed => 0x0301#u16
  | .SourceSignersMissing => 0x0302#u16
  | .SignerNotAuthorized => 0x0303#u16
  | .SignerAlgUnsupported => 0x0304#u16
  | .TagCommitBindingMismatch => 0x0305#u16
  | .SshSigInvalidNamespace => 0x0306#u16
  | .SameRepoCommitMismatch => 0x0401#u16
  | .ClosureCycleDetected => 0x0402#u16
  | .ClosureBudgetExceeded => 0x0403#u16
  | .NonRootWeightsForbidden => 0x0404#u16
  | .PathEscapeRefused => 0x0501#u16
  | .PathInvalidComponent => 0x0502#u16
  | .PathDepthExceeded => 0x0503#u16
  | .UnsupportedExecutableSkill => 0x0504#u16
  | .HardExcludedSkillPath => 0x0505#u16
  | .RequiredSkillFileMissing => 0x0506#u16
  | .SkillBoundsExceeded => 0x0507#u16
  | .CcjNumberOutOfBounds => 0x0508#u16
  | .SkillCapabilityDenied => 0x0509#u16
  | .SkillExecBoundsExceeded => 0x050A#u16
  | .UnsupportedHarness => 0x0601#u16
  | .HarnessDisabled => 0x0602#u16
  | .ProviderDisabled => 0x0603#u16
  | .ProviderEnvOverrideRefused => 0x0604#u16
  | .ProviderResponseOverflow => 0x0605#u16
  | .ProviderTimeoutOutOfBounds => 0x0606#u16
  | .PublicationNotAdmitted => 0x0607#u16
  | .PublicationPreimageMismatch => 0x0608#u16
  | .UnsupportedLockSchema => 0x0609#u16
  | .UnsupportedMarkerSchema => 0x060A#u16
  | .EvidenceUnavailable => 0x060B#u16
  | .StartupVerificationFailed => 0x060C#u16
  | .CredentialAuthorityUnsupported => 0x060D#u16

private def errorCodeInverse (c : Std.U16) : Option types.CoreError :=
  match c.val with
  | 0x0101 => some .LockedBySystem
  | 0x0102 => some .HardenedFloorViolation
  | 0x0103 => some .PolicyPathUntrusted
  | 0x0104 => some .ConfigUnavailable
  | 0x0105 => some .ConfigPreimageChanged
  | 0x0201 => some .InvalidSourceIdentity
  | 0x0202 => some .AmbiguousKnobAddress
  | 0x0203 => some .UnknownKnob
  | 0x0204 => some .InvalidKnobValue
  | 0x0205 => some .UnsupportedSchemaVersion
  | 0x0206 => some .DuplicateArgument
  | 0x0301 => some .SourceNotAllowed
  | 0x0302 => some .SourceSignersMissing
  | 0x0303 => some .SignerNotAuthorized
  | 0x0304 => some .SignerAlgUnsupported
  | 0x0305 => some .TagCommitBindingMismatch
  | 0x0306 => some .SshSigInvalidNamespace
  | 0x0401 => some .SameRepoCommitMismatch
  | 0x0402 => some .ClosureCycleDetected
  | 0x0403 => some .ClosureBudgetExceeded
  | 0x0404 => some .NonRootWeightsForbidden
  | 0x0501 => some .PathEscapeRefused
  | 0x0502 => some .PathInvalidComponent
  | 0x0503 => some .PathDepthExceeded
  | 0x0504 => some .UnsupportedExecutableSkill
  | 0x0505 => some .HardExcludedSkillPath
  | 0x0506 => some .RequiredSkillFileMissing
  | 0x0507 => some .SkillBoundsExceeded
  | 0x0508 => some .CcjNumberOutOfBounds
  | 0x0509 => some .SkillCapabilityDenied
  | 0x050A => some .SkillExecBoundsExceeded
  | 0x0601 => some .UnsupportedHarness
  | 0x0602 => some .HarnessDisabled
  | 0x0603 => some .ProviderDisabled
  | 0x0604 => some .ProviderEnvOverrideRefused
  | 0x0605 => some .ProviderResponseOverflow
  | 0x0606 => some .ProviderTimeoutOutOfBounds
  | 0x0607 => some .PublicationNotAdmitted
  | 0x0608 => some .PublicationPreimageMismatch
  | 0x0609 => some .UnsupportedLockSchema
  | 0x060A => some .UnsupportedMarkerSchema
  | 0x060B => some .EvidenceUnavailable
  | 0x060C => some .StartupVerificationFailed
  | 0x060D => some .CredentialAuthorityUnsupported
  | _ => none

private theorem errorCodeInverse_left (e : types.CoreError) :
    errorCodeInverse (expectedErrorCode e) = some e := by
  cases e <;> simp [expectedErrorCode, errorCodeInverse]

private theorem core_error_code_eq (e : types.CoreError) :
    verdict.core_error_code e = ok (expectedErrorCode e) := by
  cases e <;> rfl

theorem core_error_code_pinned_and_injective (e1 e2 : types.CoreError) (c : Std.U16) :
    verdict.core_error_code e1 = ok (expectedErrorCode e1) ∧
    (verdict.core_error_code e1 = ok c → c ≠ types.VERDICT_ADMIT_CODE) ∧
    (verdict.core_error_code e1 = ok c → verdict.core_error_code e2 = ok c → e1 = e2) ∧
    (∀ e : curator_core.types.CoreError, curator_core.verdict.core_error_code e ≠ ok 0x0106#u16) ∧
    verdict.core_error_code .LockedBySystem = ok 0x0101#u16 ∧
    verdict.core_error_code .CredentialAuthorityUnsupported = ok 0x060D#u16 := by
  refine ⟨core_error_code_eq e1, ?_, ?_, ?_, rfl, rfl⟩
  · intro h
    rw [core_error_code_eq] at h
    simp only [Result.ok.injEq] at h
    subst h
    unfold types.VERDICT_ADMIT_CODE
    cases e1 <;> decide
  · intro h1 h2
    rw [core_error_code_eq] at h1 h2
    simp only [Result.ok.injEq] at h1 h2
    have heq : expectedErrorCode e1 = expectedErrorCode e2 := h1.trans h2.symm
    have hinv := congrArg errorCodeInverse heq
    rw [errorCodeInverse_left, errorCodeInverse_left] at hinv
    exact Option.some.inj hinv
  · intro e
    rw [core_error_code_eq]
    simp only [ne_eq, Result.ok.injEq]
    cases e <;> decide

/-! Policy and startup evidence. -/
theorem locked_policy_dominates (user : types.Posture) (s : Std.U16) (locked : Bool)
    (sp : types.Posture) :
    policy.effective_posture user s true .Hardened true = ok .Hardened ∧
    policy.effective_posture user types.SCHEMA_V1 true .Hardened true = ok .Hardened ∧
    policy.effective_posture user s true .Hardened locked = ok .Hardened ∧
    policy.effective_posture user s true .Permissive true = ok .Permissive ∧
    policy.effective_posture user s true .Permissive false = ok user ∧
    policy.effective_posture user s false sp locked = ok user := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;> cases locked <;> simp [policy.effective_posture]

theorem hardened_floor_no_weakening (p : types.Posture) (ep ev slw b : Bool) :
    (policy.evaluate_require_signers p ep ev slw = ok (core.result.Result.Ok b) ↔
      (p = .Hardened ∧ ((ep = true ∧ ev = false ∧ slw = true ∧ b = false) ∨
        (¬ (ep = true ∧ ev = false) ∧ b = true))) ∨
      (p = .Permissive ∧ b = (ep && ev))) ∧
    (policy.evaluate_require_signers p ep ev slw =
        ok (core.result.Result.Err types.CoreError.HardenedFloorViolation) ↔
      p = .Hardened ∧ ep = true ∧ ev = false ∧ slw = false) ∧
    (∃ r, policy.evaluate_require_signers p ep ev slw = ok r) ∧
    (slw = false →
      (policy.evaluate_require_signers p ep ev slw = ok (core.result.Result.Ok b) ↔
        (p = .Hardened ∧ ¬ (ep = true ∧ ev = false) ∧ b = true) ∨
        (p = .Permissive ∧ b = (ep && ev)))) ∧
    policy.evaluate_require_signers .Hardened true false false =
      ok (core.result.Result.Err types.CoreError.HardenedFloorViolation) ∧
    policy.evaluate_require_signers .Hardened true false true = ok (core.result.Result.Ok false) ∧
    policy.evaluate_require_signers .Hardened true true true = ok (core.result.Result.Ok true) ∧
    policy.evaluate_require_signers .Hardened false false true = ok (core.result.Result.Ok true) ∧
    policy.evaluate_require_signers .Hardened true true false = ok (core.result.Result.Ok true) ∧
    policy.evaluate_require_signers .Hardened false ev slw = ok (core.result.Result.Ok true) ∧
    policy.evaluate_require_signers .Permissive true false slw = ok (core.result.Result.Ok false) ∧
    policy.evaluate_require_signers .Permissive true true slw = ok (core.result.Result.Ok true) := by
  cases p <;> cases ep <;> cases ev <;> cases slw <;> cases b <;>
    simp [policy.evaluate_require_signers]

theorem no_env_downgrade (p : types.Posture) :
    policy.evaluate_system_path_override .Hardened true =
      ok (core.result.Result.Err types.CoreError.PolicyPathUntrusted) ∧
    policy.evaluate_provider_env_override .Hardened true =
      ok (core.result.Result.Err types.CoreError.ProviderEnvOverrideRefused) ∧
    policy.evaluate_system_path_override p false = ok (core.result.Result.Ok ()) ∧
    policy.evaluate_provider_env_override p false = ok (core.result.Result.Ok ()) ∧
    policy.evaluate_system_path_override .Permissive true = ok (core.result.Result.Ok ()) ∧
    policy.evaluate_provider_env_override .Permissive true = ok (core.result.Result.Ok ()) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [policy.evaluate_system_path_override, policy.evaluate_provider_env_override]

theorem system_policy_gate_soundness (obs : types.ObservationKind) (ro w : Bool) :
    (policy.system_policy_gate obs ro w =
        ok (core.result.Result.Ok types.SystemPolicyDecision.Trusted) ↔
      obs = types.ObservationKind.Present ∧ ro = true ∧ w = false) ∧
    (policy.system_policy_gate obs ro w =
        ok (core.result.Result.Ok types.SystemPolicyDecision.Absent) ↔
      obs = types.ObservationKind.Absent) ∧
    (policy.system_policy_gate obs ro w =
        ok (core.result.Result.Err types.CoreError.PolicyPathUntrusted) ↔
      obs = types.ObservationKind.Unavailable ∨
        (obs = types.ObservationKind.Present ∧ (ro = false ∨ w = true))) ∧
    (∃ r, policy.system_policy_gate obs ro w = ok r) ∧
    policy.system_policy_gate .Absent ro w =
      ok (core.result.Result.Ok types.SystemPolicyDecision.Absent) ∧
    policy.system_policy_gate .Present true false =
      ok (core.result.Result.Ok types.SystemPolicyDecision.Trusted) ∧
    policy.system_policy_gate .Present false false =
      ok (core.result.Result.Err types.CoreError.PolicyPathUntrusted) ∧
    policy.system_policy_gate .Present true true =
      ok (core.result.Result.Err types.CoreError.PolicyPathUntrusted) := by
  cases obs <;> cases ro <;> cases w <;>
    simp [policy.system_policy_gate, policy.check_policy_file_ownership, try_branch_ok,
      try_branch_err, from_residual_err]

private theorem cap_eq (bytes : Std.U64) (tr : Bool) :
    policy.evaluate_provider_response_cap bytes tr =
      ok (if tr = false ∧ bytes.val ≤ types.MAX_PROVIDER_RESPONSE_BYTES.val
        then core.result.Result.Ok ()
        else core.result.Result.Err types.CoreError.ProviderResponseOverflow) := by
  unfold policy.evaluate_provider_response_cap
  cases tr
  · simp only [Bool.false_eq_true, ↓reduceIte, gt_iff_lt, UScalar.lt_equiv, true_and]
    split_ifs <;> first | rfl | omega
  · simp

theorem provider_overflow_closes (bytes : Std.U64) (tr : Bool) :
    (policy.evaluate_provider_response_cap bytes tr = ok (core.result.Result.Ok ()) ↔
      tr = false ∧ bytes.val ≤ types.MAX_PROVIDER_RESPONSE_BYTES.val) ∧
    (policy.evaluate_provider_response_cap bytes tr = ok (core.result.Result.Ok ()) ∨
      policy.evaluate_provider_response_cap bytes tr =
        ok (core.result.Result.Err types.CoreError.ProviderResponseOverflow)) ∧
    types.MAX_PROVIDER_RESPONSE_BYTES.val = 1048576 ∧
    policy.evaluate_provider_response_cap 1048576#u64 false = ok (core.result.Result.Ok ()) ∧
    policy.evaluate_provider_response_cap 1048577#u64 false =
      ok (core.result.Result.Err types.CoreError.ProviderResponseOverflow) ∧
    policy.evaluate_provider_response_cap 0#u64 true =
      ok (core.result.Result.Err types.CoreError.ProviderResponseOverflow) := by
  refine ⟨?_, ?_, max_resp_val, ?_, ?_, ?_⟩
  · rw [cap_eq]
    split <;> rename_i hc <;> simpa using hc
  · rw [cap_eq]
    split
    · exact Or.inl rfl
    · exact Or.inr rfl
  · rw [cap_eq, max_resp_val]; simp +decide
  · rw [cap_eq, max_resp_val]; simp +decide
  · rw [cap_eq]; simp

theorem startup_verification_hardened_complete (p : types.Posture) (v : Bool)
    (obs : types.ObservationKind) :
    (policy.evaluate_startup_verification p v obs = ok (core.result.Result.Ok ()) ↔
      (obs = types.ObservationKind.Present ∧ v = true) ∨
      (obs = types.ObservationKind.Absent ∧ p = types.Posture.Permissive)) ∧
    (policy.evaluate_startup_verification p v obs =
        ok (core.result.Result.Err types.CoreError.EvidenceUnavailable) ↔
      obs = types.ObservationKind.Unavailable ∨
      (obs = types.ObservationKind.Absent ∧ p = types.Posture.Hardened)) ∧
    (policy.evaluate_startup_verification p v obs =
        ok (core.result.Result.Err types.CoreError.StartupVerificationFailed) ↔
      obs = types.ObservationKind.Present ∧ v = false) ∧
    (∃ r, policy.evaluate_startup_verification p v obs = ok r) ∧
    policy.evaluate_startup_verification .Hardened true .Present = ok (core.result.Result.Ok ()) ∧
    policy.evaluate_startup_verification .Hardened v .Unavailable =
      ok (core.result.Result.Err types.CoreError.EvidenceUnavailable) ∧
    policy.evaluate_startup_verification .Permissive false .Present =
      ok (core.result.Result.Err types.CoreError.StartupVerificationFailed) ∧
    policy.evaluate_startup_verification .Permissive v .Absent = ok (core.result.Result.Ok ()) := by
  refine ⟨?_, ?_, ?_, ?_, rfl, ?_, rfl, ?_⟩ <;> cases p <;> cases obs <;> cases v <;>
    simp [policy.evaluate_startup_verification, policy.check_startup_verified,
      policy.check_startup_evidence_optional]

private abbrev isSupportedSchemaVal (v : Nat) : Prop :=
  v = 1 ∨ v = 2 ∨ v = 3 ∨ v = 5 ∨ v = 7 ∨ v = 11 ∨ v = 12

private theorem is_supported_val (s : Std.U16) :
    knob.is_supported_read_schema s =
      ok (decide (s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨
        s.val = 12)) := by
  unfold knob.is_supported_read_schema
  simp only [u16_eq_iff, schema_v1_val, schema_v2_val, schema_v3_val, schema_v5_val,
    schema_v7_val, schema_v11_val, schema_v12_val]
  split_ifs <;> simp_all

private theorem parse_supported_eq (s : Std.U16) :
    knob.parse_supported_config_schema s =
      ok (if s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨ s.val = 12
        then core.result.Result.Ok { raw := s }
        else core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  unfold knob.parse_supported_config_schema
  rw [is_supported_val, bind_ok]
  by_cases hs : s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨ s.val = 12 <;>
    simp [hs]

private theorem check_supported_eq (s : Std.U16) :
    knob.check_supported_schema s =
      ok (if s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨
          s.val = 12
        then core.result.Result.Ok ()
        else core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  unfold knob.check_supported_schema
  rw [parse_supported_eq]
  by_cases hs : s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨ s.val = 12
  · simp only [hs, ↓reduceIte, bind_ok, try_branch_ok]
  · simp only [hs, ↓reduceIte, bind_ok, try_branch_err, from_residual_err]

theorem supported_config_schema_parse_iff (s : Std.U16) (parsed : knob.SupportedConfigSchema) :
    (knob.parse_supported_config_schema s = ok (core.result.Result.Ok parsed) ↔
      isSupportedSchemaVal s.val ∧ parsed.raw = s) ∧
    (knob.parse_supported_config_schema s =
        ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) ↔
      ¬ isSupportedSchemaVal s.val) ∧
    knob.supported_config_schema_raw parsed = ok parsed.raw ∧
    (∃ r, knob.parse_supported_config_schema s = ok r) ∧
    knob.parse_supported_config_schema 12#u16 = ok (core.result.Result.Ok { raw := 12#u16 }) ∧
    knob.parse_supported_config_schema 4#u16 =
      ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  refine ⟨?_, ?_, rfl, ⟨_, parse_supported_eq s⟩, ?_, ?_⟩
  · rw [parse_supported_eq]
    by_cases hs : isSupportedSchemaVal s.val
    · simp only [isSupportedSchemaVal] at hs
      simp only [hs, ↓reduceIte, Result.ok.injEq, core.result.Result.Ok.injEq]
      cases parsed
      simp only [knob.SupportedConfigSchema.mk.injEq, true_and]
      exact eq_comm
    · simp only [isSupportedSchemaVal] at hs
      simp [isSupportedSchemaVal, hs]
  · rw [parse_supported_eq]
    by_cases hs : isSupportedSchemaVal s.val
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
  · rw [parse_supported_eq]; simp +decide
  · rw [parse_supported_eq]; simp +decide

private theorem min_schema_exists (k : types.KnobKind) :
    ∃ m, knob.knob_min_schema k = ok m ∧ isSupportedSchemaVal m.val := by
  cases k <;> simp [knob.knob_min_schema, isSupportedSchemaVal, schema_v1_val, schema_v2_val,
    schema_v5_val, schema_v11_val, schema_v12_val]

private theorem schema_max_eq (a b : Std.U16) :
    knob.schema_max a b = ok (if b.val ≤ a.val then a else b) := by
  unfold knob.schema_max
  simp only [ge_iff_le, UScalar.le_equiv]
  split_ifs <;> rfl

theorem knob_min_schema_pinned :
    knob.knob_min_schema .AllowedSources = ok 1#u16 ∧
    knob.knob_min_schema .CurrentProfile = ok 2#u16 ∧
    knob.knob_min_schema .SecurityPosture = ok 2#u16 ∧
    knob.knob_min_schema .CredentialStoreDefault = ok 5#u16 ∧
    knob.knob_min_schema .CredentialStoreProfile = ok 5#u16 ∧
    knob.knob_min_schema .RuntimeEntry = ok 5#u16 ∧
    knob.knob_min_schema .StartupVerification = ok 11#u16 ∧
    knob.knob_min_schema .ProviderRoleEntry = ok 12#u16 ∧
    knob.knob_min_schema .SourceSignersAll = ok 2#u16 ∧
    knob.knob_min_schema .SourceSignersFor = ok 2#u16 ∧
    knob.knob_min_schema .RequireSourceSigners = ok 2#u16 ∧
    knob.knob_min_schema .McpPackageAllowlist = ok 2#u16 ∧
    knob.knob_min_schema .PassableEnvNames = ok 2#u16 ∧
    knob.knob_min_schema .OverlaysAllowed = ok 2#u16 ∧
    knob.knob_min_schema .OverlaysFor = ok 2#u16 ∧
    knob.knob_min_schema .PermissionsFor = ok 2#u16 ∧
    knob.knob_min_schema .IsolationFor = ok 2#u16 ∧
    knob.knob_min_schema .NativeHomeFor = ok 2#u16 := by
  simp only [knob.knob_min_schema, schema_v1_eq, schema_v2_eq, schema_v5_eq, schema_v11_eq,
    schema_v12_eq, and_self]

private def raised (raw m : Std.U16) : knob.SupportedConfigSchema :=
  ⟨if m.val ≤ raw.val then raw else m⟩

private theorem raised_val (raw m : Std.U16) : (raised raw m).raw.val = Nat.max raw.val m.val := by
  simp only [raised, Nat.max_def]; split_ifs <;> omega

private theorem promote_eq (cur : knob.SupportedConfigSchema) {k : types.KnobKind} {m : Std.U16}
    (hm : knob.knob_min_schema k = ok m) :
    knob.promote_schema_monotone cur k = ok (raised cur.raw m) := by
  simp only [knob.promote_schema_monotone, hm, bind_ok, schema_max_eq, raised]

private def promoteRaw (raw : Std.U16) (k : types.KnobKind) :
    Result (Decision knob.SupportedConfigSchema) := do
  let r ← knob.parse_supported_config_schema raw
  match r with
  | .Err e => ok (.Err e)
  | .Ok cur =>
    let n ← knob.promote_schema_monotone cur k
    ok (.Ok n)

private theorem raw_eq {k : types.KnobKind} {m : Std.U16}
    (hm : knob.knob_min_schema k = ok m) (raw : Std.U16) :
    promoteRaw raw k = ok (if isSupportedSchemaVal raw.val then .Ok (raised raw m)
      else .Err .UnsupportedSchemaVersion) := by
  simp only [promoteRaw, parse_supported_eq, isSupportedSchemaVal, bind_ok]
  split_ifs <;> simp [fun cur => promote_eq cur hm]

private theorem raw_success (raw : Std.U16) (k : types.KnobKind) (n : knob.SupportedConfigSchema) :
    promoteRaw raw k = ok (.Ok n) ↔ isSupportedSchemaVal raw.val ∧
      ∃ m, knob.knob_min_schema k = ok m ∧ n.raw.val = Nat.max raw.val m.val := by
  obtain ⟨m, hm, _⟩ := min_schema_exists k
  rw [raw_eq hm raw]
  by_cases hs : isSupportedSchemaVal raw.val
  · simp only [hs, ↓reduceIte, true_and, hm, Result.ok.injEq, core.result.Result.Ok.injEq]
    constructor
    · rintro rfl; exact ⟨m, rfl, raised_val raw m⟩
    · rintro ⟨m', hm', h⟩
      subst m'
      cases n with
      | mk r =>
        have he : (raised raw m).raw = r := UScalar.eq_of_val_eq ((raised_val raw m).trans h.symm)
        exact congrArg knob.SupportedConfigSchema.mk he
  · simp [hs]

/-- The extracted record can be constructed with an arbitrary raw field in Lean.
    Promotion is total on that type and preserves validity for every supported input. -/
theorem config_schema_monotone (cur other : knob.SupportedConfigSchema) (k : types.KnobKind)
    (raw : Std.U16) :
    (∃ m n, knob.knob_min_schema k = ok m ∧ knob.promote_schema_monotone cur k = ok n ∧
      n.raw.val = Nat.max cur.raw.val m.val ∧ cur.raw.val ≤ n.raw.val ∧ m.val ≤ n.raw.val ∧
      (isSupportedSchemaVal cur.raw.val → isSupportedSchemaVal n.raw.val) ∧
      knob.promote_schema_monotone n k = ok n) ∧
    (∀ n n', cur.raw.val ≤ other.raw.val → knob.promote_schema_monotone cur k = ok n →
      knob.promote_schema_monotone other k = ok n' → n.raw.val ≤ n'.raw.val) ∧
    (promoteRaw raw k = ok (.Ok other) ↔ isSupportedSchemaVal raw.val ∧
      ∃ m, knob.knob_min_schema k = ok m ∧ other.raw.val = Nat.max raw.val m.val) ∧
    (promoteRaw raw k = ok (.Err .UnsupportedSchemaVersion) ↔ ¬ isSupportedSchemaVal raw.val) ∧
    (promoteRaw raw k = ok (.Err .UnsupportedSchemaVersion) ↔
      knob.parse_supported_config_schema raw = ok (.Err .UnsupportedSchemaVersion)) ∧
    (∃ r, promoteRaw raw k = ok r) ∧
    knob.promote_schema_monotone ⟨12#u16⟩ .CredentialStoreDefault = ok ⟨12#u16⟩ ∧
    knob.promote_schema_monotone ⟨1#u16⟩ .StartupVerification = ok ⟨11#u16⟩ ∧
    promoteRaw 4#u16 k = ok (.Err .UnsupportedSchemaVersion) := by
  obtain ⟨m, hm, hv⟩ := min_schema_exists k
  refine ⟨⟨m, raised cur.raw m, hm, promote_eq cur hm, raised_val _ _, ?_, ?_, ?_, ?_⟩,
    ?_, raw_success raw k other, ?_, ?_, ⟨_, raw_eq hm raw⟩, ?_, ?_, ?_⟩
  · rw [raised_val]; exact Nat.le_max_left _ _
  · rw [raised_val]; exact Nat.le_max_right _ _
  · intro h; unfold raised; split <;> assumption
  · rw [promote_eq _ hm]
    have h : m.val ≤ (raised cur.raw m).raw.val := by rw [raised_val]; exact Nat.le_max_right _ _
    generalize raised cur.raw m = n at h ⊢
    simp [raised, h]
  · intro n n' h
    simp only [promote_eq cur hm, promote_eq other hm, Result.ok.injEq]
    rintro rfl rfl
    simp only [raised_val, Nat.max_def]; split_ifs <;> omega
  · by_cases hs : isSupportedSchemaVal raw.val <;> simp [raw_eq hm, hs]
  · rw [(supported_config_schema_parse_iff raw other).2.1]
    by_cases hs : isSupportedSchemaVal raw.val <;> simp [raw_eq hm, hs]
  · simp +decide [knob.promote_schema_monotone, knob.knob_min_schema, schema_v5_eq, schema_max_eq]
  · simp +decide [knob.promote_schema_monotone, knob.knob_min_schema, schema_v11_eq, schema_max_eq]
  · rw [raw_eq hm]; simp +decide

theorem system_schema_v12_admitted (s : Std.U16) :
    (knob.validate_system_schema s = ok (core.result.Result.Ok ()) ↔
      isSupportedSchemaVal s.val) ∧
    (knob.validate_system_schema s =
        ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) ↔
      ¬ isSupportedSchemaVal s.val) ∧
    (∃ r, knob.validate_system_schema s = ok r) ∧
    knob.validate_system_schema types.SCHEMA_V12 = ok (core.result.Result.Ok ()) ∧
    knob.validate_system_schema types.SCHEMA_V11 = ok (core.result.Result.Ok ()) ∧
    knob.validate_system_schema 4#u16 =
      ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) ∧
    knob.validate_system_schema 13#u16 =
      ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [knob.validate_system_schema, check_supported_eq]
    by_cases hs : isSupportedSchemaVal s.val
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
  · rw [knob.validate_system_schema, check_supported_eq]
    by_cases hs : isSupportedSchemaVal s.val
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
  · rw [knob.validate_system_schema, check_supported_eq]; exact ⟨_, rfl⟩
  · rw [knob.validate_system_schema, check_supported_eq, schema_v12_val]; simp
  · rw [knob.validate_system_schema, check_supported_eq, schema_v11_val]; simp
  · rw [knob.validate_system_schema, check_supported_eq]; simp +decide
  · rw [knob.validate_system_schema, check_supported_eq]; simp +decide

private theorem waiver_eq (s : Std.U16) (hv : Bool) :
    knob.validate_waiver_hash_version s hv =
      ok (if s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨
            s.val = 12
        then (if hv = true ∧ s.val < 3
          then core.result.Result.Err types.CoreError.InvalidKnobValue
          else core.result.Result.Ok ())
        else core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) := by
  unfold knob.validate_waiver_hash_version
  rw [check_supported_eq]
  by_cases hs : s.val = 1 ∨ s.val = 2 ∨ s.val = 3 ∨ s.val = 5 ∨ s.val = 7 ∨ s.val = 11 ∨ s.val = 12
  · simp only [hs, ↓reduceIte, bind_ok, try_branch_ok, UScalar.lt_equiv, schema_v3_val]
    cases hv <;> by_cases hl : s.val < 3 <;> simp [hl]
  · simp only [hs, ↓reduceIte, bind_ok, try_branch_err, from_residual_err]

theorem waiver_hash_version_v11_v12_admitted (s : Std.U16) (hv : Bool) :
    (knob.validate_waiver_hash_version s hv = ok (core.result.Result.Ok ()) ↔
      isSupportedSchemaVal s.val ∧ (hv = true → 3 ≤ s.val)) ∧
    (knob.validate_waiver_hash_version s hv =
        ok (core.result.Result.Err types.CoreError.InvalidKnobValue) ↔
      isSupportedSchemaVal s.val ∧ hv = true ∧ s.val < 3) ∧
    (knob.validate_waiver_hash_version s hv =
        ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) ↔
      ¬ isSupportedSchemaVal s.val) ∧
    (∃ r, knob.validate_waiver_hash_version s hv = ok r) ∧
    knob.validate_waiver_hash_version types.SCHEMA_V11 true = ok (core.result.Result.Ok ()) ∧
    knob.validate_waiver_hash_version types.SCHEMA_V12 true = ok (core.result.Result.Ok ()) ∧
    knob.validate_waiver_hash_version types.SCHEMA_V1 true =
      ok (core.result.Result.Err types.CoreError.InvalidKnobValue) ∧
    knob.validate_waiver_hash_version types.SCHEMA_V2 true =
      ok (core.result.Result.Err types.CoreError.InvalidKnobValue) ∧
    knob.validate_waiver_hash_version types.SCHEMA_V1 false = ok (core.result.Result.Ok ()) := by
  refine ⟨?_, ?_, ?_, ⟨_, waiver_eq s hv⟩, ?_, ?_, ?_, ?_, ?_⟩
  · rw [waiver_eq]
    by_cases hs : isSupportedSchemaVal s.val
    · simp only [isSupportedSchemaVal] at hs
      cases hv <;> by_cases hl : s.val < 3
      all_goals simp [isSupportedSchemaVal, hs, hl]
      omega
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
  · rw [waiver_eq]
    by_cases hs : isSupportedSchemaVal s.val
    · simp only [isSupportedSchemaVal] at hs
      cases hv <;> by_cases hl : s.val < 3 <;> simp [isSupportedSchemaVal, hs, hl]
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
  · rw [waiver_eq]
    by_cases hs : isSupportedSchemaVal s.val
    · simp only [isSupportedSchemaVal] at hs
      cases hv <;> by_cases hl : s.val < 3 <;> simp [isSupportedSchemaVal, hs, hl]
    · simp only [isSupportedSchemaVal] at hs; simp [isSupportedSchemaVal, hs]
  · rw [waiver_eq, schema_v11_val]; simp
  · rw [waiver_eq, schema_v12_val]; simp
  · rw [waiver_eq, schema_v1_val]; simp
  · rw [waiver_eq, schema_v2_val]; simp
  · rw [waiver_eq, schema_v1_val]; simp

theorem isolation_default_star_unlocked (locked : Bool) :
    knob.validate_isolation_profile_sel .DefaultStar false = ok (core.result.Result.Ok ()) ∧
    knob.validate_isolation_profile_sel .DefaultStar true =
      ok (core.result.Result.Err types.CoreError.LockedBySystem) ∧
    knob.validate_isolation_profile_sel .Named locked = ok (core.result.Result.Ok ()) := by
  refine ⟨?_, ?_, ?_⟩ <;> simp [knob.validate_isolation_profile_sel, knob.check_not_locked]

private theorem edit_eq (k : types.KnobKind) (raw : Std.U16) (locked dry : Bool) :
    knob.validate_knob_edit k raw locked dry =
      if locked then ok (.Err .LockedBySystem) else promoteRaw raw k := by
  cases locked
  · obtain ⟨r, hr⟩ := (supported_config_schema_parse_iff raw ⟨raw⟩).2.2.2.1
    cases r <;> simp [knob.validate_knob_edit, knob.check_not_locked, promoteRaw, hr,
      try_branch_ok, try_branch_err, from_residual_err]
  · simp [knob.validate_knob_edit, knob.check_not_locked, try_branch_err, from_residual_err]

theorem knob_edit_progress (k : types.KnobKind) (cur : Std.U16) (n : knob.SupportedConfigSchema)
    (locked dry : Bool) :
    (knob.validate_knob_edit k cur locked dry = ok (core.result.Result.Ok n) ↔
      locked = false ∧ isSupportedSchemaVal cur.val ∧
        ∃ m, knob.knob_min_schema k = ok m ∧ n.raw.val = Nat.max cur.val m.val) ∧
    (knob.validate_knob_edit k cur locked dry =
        ok (core.result.Result.Err types.CoreError.LockedBySystem) ↔
      locked = true) ∧
    (knob.validate_knob_edit k cur locked dry =
        ok (core.result.Result.Err types.CoreError.UnsupportedSchemaVersion) ↔
      locked = false ∧ ¬ isSupportedSchemaVal cur.val) ∧
    (∃ r, knob.validate_knob_edit k cur locked dry = ok r) ∧
    knob.validate_knob_edit .CurrentProfile 7#u16 false dry =
      ok (core.result.Result.Ok { raw := 7#u16 }) ∧
    knob.validate_knob_edit .ProviderRoleEntry 1#u16 false dry =
      ok (core.result.Result.Ok { raw := 12#u16 }) ∧
    knob.validate_knob_edit k cur locked true = knob.validate_knob_edit k cur locked false ∧
    knob.validate_knob_edit k 4#u16 true dry = ok (.Err .LockedBySystem) ∧
    knob.validate_knob_edit .CurrentProfile 1#u16 false dry = ok (.Ok ⟨2#u16⟩) ∧
    knob.validate_knob_edit k 4#u16 false dry = ok (.Err .UnsupportedSchemaVersion) := by
  obtain ⟨m, hm, _⟩ := min_schema_exists k
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, rfl, ?_, ?_, ?_⟩
  · cases locked <;> simp [edit_eq, raw_success]
  · cases locked <;> by_cases hs : isSupportedSchemaVal cur.val <;> simp [edit_eq, raw_eq hm, hs]
  · cases locked <;> by_cases hs : isSupportedSchemaVal cur.val <;> simp [edit_eq, raw_eq hm, hs]
  · cases locked <;> simp [edit_eq, raw_eq hm]
  · simp +decide [edit_eq, raw_eq knob_min_schema_pinned.2.1, raised]
  · have hp : knob.knob_min_schema .ProviderRoleEntry = ok 12#u16 := by
      simp [knob.knob_min_schema, schema_v12_eq]
    simp +decide [edit_eq, raw_eq hp, raised]
  · simp [edit_eq]
  · simp +decide [edit_eq, raw_eq knob_min_schema_pinned.2.1, raised]
  · simp +decide [edit_eq, raw_eq hm]

/-! Trust and tag binding. -/
theorem tag_commit_binding_iff (it tv ttm : Bool) :
    (sig.check_tag_commit_binding it tv ttm = ok (core.result.Result.Ok ()) ↔
      it = false ∨ (tv = true ∧ ttm = true)) ∧
    (sig.check_tag_commit_binding it tv ttm =
        ok (core.result.Result.Err types.CoreError.SignerNotAuthorized) ↔
      it = true ∧ tv = false) ∧
    (sig.check_tag_commit_binding it tv ttm =
        ok (core.result.Result.Err types.CoreError.TagCommitBindingMismatch) ↔
      it = true ∧ tv = true ∧ ttm = false) ∧
    (∃ r, sig.check_tag_commit_binding it tv ttm = ok r) := by
  cases it <;> cases tv <;> cases ttm <;> simp [tag_eq, tagCommitBindingSpec]

theorem source_admit_authorized (inp : types.SourceTrustInput) :
    (sig.evaluate_source_trust inp = ok (core.result.Result.Ok ()) ↔
      inp.source_allowed = true ∧
      (inp.is_tag = true → inp.tag_target_matches = true) ∧
      (((inp.require_signers = true ∨ (inp.posture = .Hardened ∧ inp.system_locked_waiver = false)) →
        inp.signer_configured = true ∧ sigAlgAdmitted inp.posture inp.alg ∧
          inp.signer_in_allowlist = true ∧ inp.sig_verified = true) ∧
       (¬(inp.require_signers = true ∨ (inp.posture = .Hardened ∧ inp.system_locked_waiver = false)) →
        inp.alg = .Unsigned ∨ sigAlgAdmitted inp.posture inp.alg))) ∧
    sig.evaluate_source_trust inp = ok (sourceTrustSpec inp) ∧
    (inp.is_tag = true → inp.tag_target_matches = false →
      sig.evaluate_source_trust inp ≠ ok (core.result.Result.Ok ())) ∧
    (∃ r, sig.evaluate_source_trust inp = ok r) ∧
    (inp.system_locked_waiver = false →
      (sig.evaluate_source_trust inp = ok (core.result.Result.Ok ()) ↔
        inp.source_allowed = true ∧
        (inp.is_tag = true → inp.tag_target_matches = true) ∧
        ((inp.posture = .Hardened ∨ inp.require_signers = true →
          inp.signer_configured = true ∧ sigAlgAdmitted inp.posture inp.alg ∧
            inp.signer_in_allowlist = true ∧ inp.sig_verified = true) ∧
         (inp.posture = .Permissive → inp.require_signers = false →
          inp.alg = .Unsigned ∨ sigAlgAdmitted inp.posture inp.alg)))) ∧
    -- Overlapping-fault witnesses 1..8 and positive controls:
    sig.evaluate_source_trust ⟨.Hardened, false, false, true, false, false, .Unknown, false, true, false⟩ = ok (.Err .SourceNotAllowed) ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, false, false, false, .ReservedPq, false, true, false⟩ = ok (.Err .SourceSignersMissing) ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, false, true, true, .Unknown, true, true, false⟩ = ok (.Err .SignerAlgUnsupported) ∧
    sig.evaluate_source_trust ⟨.Hardened, true, true, true, true, false, .SshEd25519, false, true, false⟩ = ok (.Err .SignerNotAuthorized) ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, true, false, false, .Unsigned, false, true, false⟩ = ok (.Err .TagCommitBindingMismatch) ∧
    sig.evaluate_source_trust ⟨.Hardened, true, true, true, true, true, .Unsigned, false, false, false⟩ = ok (.Err .SignerNotAuthorized) ∧
    sig.evaluate_source_trust ⟨.Hardened, true, true, true, false, false, .Unsigned, false, false, false⟩ = ok (.Err .SourceSignersMissing) ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, true, false, false, .ReservedPq, false, false, false⟩ = ok (.Err .SignerAlgUnsupported) ∧
    sig.evaluate_source_trust ⟨.Permissive, true, false, true, false, false, .Unknown, false, false, false⟩ = ok (.Err .SignerAlgUnsupported) ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, true, false, false, .ClassicalWeak, false, false, false⟩ = ok (.Err .SignerAlgUnsupported) ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, false, true, true, .ClassicalWeak, true, false, false⟩ = ok (.Err .SignerAlgUnsupported) ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, false, true, true, .SshEd25519, true, false, false⟩ = ok (.Ok ()) ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, false, true, true, .SshEd25519, true, true, true⟩ = ok (.Ok ()) ∧
    sig.evaluate_source_trust ⟨.Hardened, true, false, true, false, false, .Unsigned, false, false, false⟩ = ok (.Ok ()) := by
  refine ⟨?_, source_trust_eq inp, ?_, ⟨_, source_trust_eq inp⟩, ?_,
    ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · simpa only [source_trust_eq, Result.ok.injEq] using source_ok inp
  · intro hit htm hok
    rw [source_trust_eq, Result.ok.injEq] at hok
    have ht := ((source_ok inp).mp hok).2.1 hit
    simp [htm] at ht
  · intro hw
    rw [source_trust_eq, Result.ok.injEq, source_ok]
    cases inp.posture <;> cases inp.require_signers <;> simp [hw]
  all_goals rw [source_trust_eq]; rfl

theorem signature_algorithm_no_fallback (p : types.Posture) (alg : types.SigAlg)
    (inp : types.SourceTrustInput) :
    (sig.admit_sig_algorithm p alg = ok (core.result.Result.Ok ()) ↔
      sigAlgAdmitted p alg) ∧
    (sig.admit_sig_algorithm p alg =
        ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported) ↔
      alg = .ReservedPq ∨ alg = .Unknown ∨ (alg = .ClassicalWeak ∧ p = .Hardened)) ∧
    (sig.admit_sig_algorithm p alg =
        ok (core.result.Result.Err types.CoreError.SignerNotAuthorized) ↔
      alg = .Unsigned) ∧
    (∃ r, sig.admit_sig_algorithm p alg = ok r) ∧
    ((inp.alg = .ReservedPq ∨ inp.alg = .Unknown) →
      sig.evaluate_source_trust inp ≠ ok (core.result.Result.Ok ())) ∧
    (inp.posture = .Hardened → inp.alg = .ClassicalWeak →
      sig.evaluate_source_trust inp ≠ ok (core.result.Result.Ok ())) ∧
    sig.admit_sig_algorithm p .SshEd25519 = ok (core.result.Result.Ok ()) ∧
    sig.admit_sig_algorithm p .SkSshEd25519 = ok (core.result.Result.Ok ()) ∧
    sig.admit_sig_algorithm .Permissive .ClassicalWeak = ok (core.result.Result.Ok ()) ∧
    sig.admit_sig_algorithm .Hardened .ClassicalWeak =
      ok (core.result.Result.Err types.CoreError.SignerAlgUnsupported) ∧
    sig.admit_sig_algorithm p .Unsigned =
      ok (core.result.Result.Err types.CoreError.SignerNotAuthorized) := by
  refine ⟨?_, ?_, ?_, ⟨_, admit_alg_eq p alg⟩, ?_, ?_, ?_, ?_, rfl, rfl, ?_⟩
  · cases p <;> cases alg <;> simp [admit_alg_eq, admitSigAlgSpec, sigAlgAdmitted]
  · cases p <;> cases alg <;> simp [admit_alg_eq, admitSigAlgSpec]
  · cases p <;> cases alg <;> simp [admit_alg_eq, admitSigAlgSpec]
  · intro halg hok
    have h := ((source_admit_authorized inp).1.mp hok).2.2
    rcases halg with h1 | h1 <;> rw [h1] at h <;>
      cases hp : inp.posture <;> cases hrs : inp.require_signers <;>
      cases hw : inp.system_locked_waiver <;>
      simp [hp, hrs, hw, sigAlgAdmitted] at h
  · intro hp halg hok
    have h := ((source_admit_authorized inp).1.mp hok).2.2
    rw [hp, halg] at h
    cases hrs : inp.require_signers <;> cases hw : inp.system_locked_waiver <;>
      simp [hrs, hw, sigAlgAdmitted] at h
  all_goals cases p <;> rfl

private theorem budget_eq (n e : Std.U32) :
    resolve.check_closure_budget n e =
      ok (if n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val
        then core.result.Result.Ok ()
        else core.result.Result.Err types.CoreError.ClosureBudgetExceeded) := by
  unfold resolve.check_closure_budget
  simp only [gt_iff_lt, UScalar.lt_equiv]
  split_ifs <;> first | rfl | omega

private theorem same_repo_eq (rs rc ms mc : Std.U64) :
    resolve.admit_same_repo_edge rs rc ms mc =
      ok (if rs = ms ∧ rc = mc
        then core.result.Result.Ok ()
        else core.result.Result.Err types.CoreError.SameRepoCommitMismatch) := by
  unfold resolve.admit_same_repo_edge
  by_cases h1 : rs = ms <;> by_cases h2 : rc = mc <;> simp [h1, h2]

private theorem member_pin_eq (same : Bool) (rs rc ms mc : Std.U64) (n e : Std.U32) :
    resolve.admit_member_pin same rs rc ms mc n e =
      ok (if n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val
        then (if same = true ∧ ¬ (rs = ms ∧ rc = mc)
          then core.result.Result.Err types.CoreError.SameRepoCommitMismatch
          else core.result.Result.Ok ())
        else core.result.Result.Err types.CoreError.ClosureBudgetExceeded) := by
  unfold resolve.admit_member_pin
  rw [budget_eq]
  by_cases hb : n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val
  · simp only [hb, and_self, ↓reduceIte, bind_ok, try_branch_ok]
    cases same
    · simp
    · rw [same_repo_eq]
      by_cases hp : rs = ms ∧ rc = mc <;> simp [hp]
  · simp only [hb, ↓reduceIte, bind_ok, try_branch_err, from_residual_err]

theorem same_repo_edge_iff (rs rc ms mc : Std.U64) :
    (resolve.admit_same_repo_edge rs rc ms mc = ok (core.result.Result.Ok ()) ↔
      rs = ms ∧ rc = mc) ∧
    (resolve.admit_same_repo_edge rs rc ms mc =
        ok (core.result.Result.Err types.CoreError.SameRepoCommitMismatch) ↔
      ¬ (rs = ms ∧ rc = mc)) ∧
    (∃ r, resolve.admit_same_repo_edge rs rc ms mc = ok r) ∧
    resolve.admit_same_repo_edge 7#u64 9#u64 7#u64 9#u64 = ok (core.result.Result.Ok ()) ∧
    resolve.admit_same_repo_edge 7#u64 9#u64 7#u64 8#u64 =
      ok (core.result.Result.Err types.CoreError.SameRepoCommitMismatch) := by
  refine ⟨?_, ?_, ⟨_, same_repo_eq rs rc ms mc⟩, ?_, ?_⟩
  · rw [same_repo_eq]; by_cases h : rs = ms ∧ rc = mc <;> simp [h]
  · rw [same_repo_eq]; by_cases h : rs = ms ∧ rc = mc <;> simp [h]
  · rw [same_repo_eq]; simp
  · rw [same_repo_eq]; simp +decide

theorem closure_budget_iff (n e : Std.U32) :
    (resolve.check_closure_budget n e = ok (core.result.Result.Ok ()) ↔
      n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val) ∧
    (resolve.check_closure_budget n e =
        ok (core.result.Result.Err types.CoreError.ClosureBudgetExceeded) ↔
      ¬ (n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val)) ∧
    (∃ r, resolve.check_closure_budget n e = ok r) ∧
    types.MAX_CLOSURE_NODES.val = 256 ∧
    types.MAX_CLOSURE_EDGES.val = 1024 ∧
    resolve.check_closure_budget 256#u32 1024#u32 = ok (core.result.Result.Ok ()) ∧
    resolve.check_closure_budget 257#u32 0#u32 =
      ok (core.result.Result.Err types.CoreError.ClosureBudgetExceeded) ∧
    resolve.check_closure_budget 0#u32 1025#u32 =
      ok (core.result.Result.Err types.CoreError.ClosureBudgetExceeded) := by
  refine ⟨?_, ?_, ⟨_, budget_eq n e⟩, max_nodes_val, max_edges_val, ?_, ?_, ?_⟩
  · rw [budget_eq]
    by_cases h : n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val <;>
      simp [h]
  · rw [budget_eq]
    by_cases h : n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val <;>
      simp [h]
  all_goals rw [budget_eq, max_nodes_val, max_edges_val]; simp +decide

theorem resolve_same_repo_pin (same : Bool) (rs rc ms mc : Std.U64) (n e : Std.U32) :
    (resolve.admit_member_pin same rs rc ms mc n e = ok (core.result.Result.Ok ()) ↔
      n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val ∧
        (same = true → rs = ms ∧ rc = mc)) ∧
    (resolve.admit_member_pin same rs rc ms mc n e =
        ok (core.result.Result.Err types.CoreError.ClosureBudgetExceeded) ↔
      ¬ (n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val)) ∧
    (resolve.admit_member_pin same rs rc ms mc n e =
        ok (core.result.Result.Err types.CoreError.SameRepoCommitMismatch) ↔
      n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val ∧
        same = true ∧ ¬ (rs = ms ∧ rc = mc)) ∧
    (∃ r, resolve.admit_member_pin same rs rc ms mc n e = ok r) ∧
    resolve.admit_member_pin true 7#u64 9#u64 7#u64 9#u64 256#u32 1024#u32 =
      ok (core.result.Result.Ok ()) ∧
    resolve.admit_member_pin true 7#u64 9#u64 7#u64 8#u64 1#u32 1#u32 =
      ok (core.result.Result.Err types.CoreError.SameRepoCommitMismatch) ∧
    resolve.admit_member_pin false 7#u64 9#u64 1#u64 2#u64 256#u32 1024#u32 =
      ok (core.result.Result.Ok ()) ∧
    resolve.admit_member_pin false 7#u64 9#u64 7#u64 9#u64 257#u32 1#u32 =
      ok (core.result.Result.Err types.CoreError.ClosureBudgetExceeded) := by
  refine ⟨?_, ?_, ?_, ⟨_, member_pin_eq same rs rc ms mc n e⟩, ?_, ?_, ?_, ?_⟩
  · rw [member_pin_eq]
    by_cases hb : n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val
    · cases same <;> by_cases hp : rs = ms ∧ rc = mc <;> simp [hb, hp]
    · simp only [hb, ↓reduceIte, Result.ok.injEq, reduceCtorEq, false_iff]
      rintro ⟨h1, h2, _⟩
      exact hb ⟨h1, h2⟩
  · rw [member_pin_eq]
    by_cases hb : n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val
    · cases same <;> by_cases hp : rs = ms ∧ rc = mc <;> simp [hb, hp]
    · simp [hb]
  · rw [member_pin_eq]
    by_cases hb : n.val ≤ types.MAX_CLOSURE_NODES.val ∧ e.val ≤ types.MAX_CLOSURE_EDGES.val
    · cases same <;> by_cases hp : rs = ms ∧ rc = mc <;> simp [hb, hp]
    · simp only [hb, ↓reduceIte, Result.ok.injEq, core.result.Result.Err.injEq, reduceCtorEq, false_iff]
      rintro ⟨h1, h2, _⟩
      exact hb ⟨h1, h2⟩
  all_goals rw [member_pin_eq, max_nodes_val, max_edges_val]; simp +decide

theorem resolve_cycle_and_weights_refused (emitted total : Std.U32) (root : Bool) :
    (emitted ≠ total → resolve.check_cycle_detected emitted total =
      ok (core.result.Result.Err types.CoreError.ClosureCycleDetected)) ∧
    resolve.check_non_root_weights false true =
      ok (core.result.Result.Err types.CoreError.NonRootWeightsForbidden) ∧
    resolve.check_cycle_detected total total = ok (core.result.Result.Ok ()) ∧
    resolve.check_non_root_weights true true = ok (core.result.Result.Ok ()) ∧
    resolve.check_non_root_weights root false = ok (core.result.Result.Ok ()) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro hne
    simp [resolve.check_cycle_detected, hne]
  · simp [resolve.check_non_root_weights]
  · simp [resolve.check_cycle_detected]
  · simp [resolve.check_non_root_weights]
  · simp [resolve.check_non_root_weights]

private theorem cmp_u32_eq (a b : Std.U32) :
    order.cmp_u32 a b =
      ok (if a.val < b.val then types.OrderCmp.Less
        else if b.val < a.val then types.OrderCmp.Greater else types.OrderCmp.Equal) := by
  unfold order.cmp_u32 order.order_from_flags
  simp only [gt_iff_lt, UScalar.lt_equiv, decide_eq_true_eq]
  split_ifs <;> rfl

private theorem cmp_i64_eq (a b : Std.I64) :
    order.cmp_i64 a b =
      ok (if a.val < b.val then types.OrderCmp.Less
        else if b.val < a.val then types.OrderCmp.Greater else types.OrderCmp.Equal) := by
  unfold order.cmp_i64 order.order_from_flags
  simp only [gt_iff_lt, IScalar.lt_equiv, decide_eq_true_eq]
  split_ifs <;> rfl

theorem emitted_order_weight_correct (wa wb : Std.I64) (ta tb : Std.U32) (hlt : wa.val < wb.val) :
    order.emitted_ascending .HigherWeight .WinnerLast = ok true ∧
    order.emitted_ascending .HigherWeight .WinnerFirst = ok false ∧
    order.emitted_ascending .LowerWeight .WinnerLast = ok false ∧
    order.emitted_ascending .LowerWeight .WinnerFirst = ok true ∧
    order.compare_emitted_members wa ta wb tb .HigherWeight .WinnerLast = ok .Less ∧
    order.compare_emitted_members wb tb wa ta .HigherWeight .WinnerLast = ok .Greater ∧
    order.compare_emitted_members wa ta wb tb .HigherWeight .WinnerFirst = ok .Greater ∧
    order.compare_emitted_members wb tb wa ta .HigherWeight .WinnerFirst = ok .Less ∧
    order.compare_emitted_members wa ta wb tb .LowerWeight .WinnerLast = ok .Greater ∧
    order.compare_emitted_members wb tb wa ta .LowerWeight .WinnerLast = ok .Less ∧
    order.compare_emitted_members wa ta wb tb .LowerWeight .WinnerFirst = ok .Less ∧
    order.compare_emitted_members wb tb wa ta .LowerWeight .WinnerFirst = ok .Greater := by
  have hne : wa ≠ wb := fun h => by subst h; omega
  have hne' : wb ≠ wa := fun h => hne h.symm
  have hgt : ¬ wb.val < wa.val := by omega
  simp [order.compare_emitted_members, order.emitted_ascending, hne, hne', cmp_i64_eq, hlt, hgt]

private def emitsLE (w : types.WinnerRule) (p : types.PlacementRule)
    (a : Std.I64) (i : Std.U32) (b : Std.I64) (j : Std.U32) : Prop :=
  order.compare_emitted_members a i b j w p = ok .Less ∨
  order.compare_emitted_members a i b j w p = ok .Equal

private theorem i64_ext {a b : Std.I64} : a = b ↔ a.val = b.val :=
  ⟨fun h => h ▸ rfl, IScalar.eq_of_val_eq⟩

/-- Descending keys are negated as mathematical integers, including the minimum signed weight. -/
private theorem compare_view {w : types.WinnerRule} {p : types.PlacementRule} {asc : Bool}
    (dir : order.emitted_ascending w p = ok asc)
    (a : Std.I64) (i : Std.U32) (b : Std.I64) (j : Std.U32) :
    let key := fun x : Std.I64 => if asc then x.val else -x.val
    (emitsLE w p a i b j ↔ key a < key b ∨ (a.val = b.val ∧ i.val ≤ j.val)) ∧
    (order.compare_emitted_members a i b j w p = ok .Equal ↔ a.val = b.val ∧ i.val = j.val) ∧
    (order.compare_emitted_members a i b j w p = ok .Less ↔
      key a < key b ∨ (a.val = b.val ∧ i.val < j.val)) ∧
    (order.compare_emitted_members a i b j w p = ok .Greater ↔
      key b < key a ∨ (a.val = b.val ∧ j.val < i.val)) ∧
    (∃ r, order.compare_emitted_members a i b j w p = ok r) := by
  cases asc <;>
    simp only [emitsLE, order.compare_emitted_members, i64_ext, dir, bind_ok, Bool.false_eq_true,
      ↓reduceIte, cmp_u32_eq, cmp_i64_eq] <;>
    split_ifs <;> simp <;> omega

theorem emitted_order_equal_weight_topo_stable (wa wb : Std.I64) (ta tb : Std.U32)
    (w : types.WinnerRule) (p : types.PlacementRule) :
    (wa = wb → order.compare_emitted_members wa ta wb tb w p =
      ok (if ta.val < tb.val then types.OrderCmp.Less
        else if tb.val < ta.val then types.OrderCmp.Greater else types.OrderCmp.Equal)) ∧
    order.compare_emitted_members wa ta wa ta w p = ok .Equal ∧
    (order.compare_emitted_members wa ta wb tb w p = ok .Equal ↔ wa = wb ∧ ta = tb) ∧
    (order.compare_emitted_members wa ta wb tb w p = ok .Less ↔
      order.compare_emitted_members wb tb wa ta w p = ok .Greater) ∧
    (emitsLE w p wa ta wb tb → emitsLE w p wb tb wa ta → wa = wb ∧ ta = tb) ∧
    (∀ wc tc, emitsLE w p wa ta wb tb → emitsLE w p wb tb wc tc → emitsLE w p wa ta wc tc) ∧
    (∀ wc tc, order.compare_emitted_members wa ta wb tb w p = ok .Less →
      order.compare_emitted_members wb tb wc tc w p = ok .Less →
      order.compare_emitted_members wa ta wc tc w p = ok .Less) ∧
    (emitsLE w p wa ta wb tb ∨ emitsLE w p wb tb wa ta) ∧
    (∃ r, order.compare_emitted_members wa ta wb tb w p = ok r) ∧
    order.compare_emitted_members 4#i64 2#u32 4#i64 3#u32 .LowerWeight .WinnerFirst =
      ok types.OrderCmp.Less ∧
    order.compare_emitted_members 4#i64 3#u32 4#i64 2#u32 .HigherWeight .WinnerLast =
      ok types.OrderCmp.Greater ∧
    order.compare_emitted_members 4#i64 3#u32 4#i64 3#u32 .HigherWeight .WinnerFirst =
      ok types.OrderCmp.Equal := by
  obtain ⟨asc, dir⟩ : ∃ b, order.emitted_ascending w p = ok b := by
    cases w <;> cases p <;> simp [order.emitted_ascending]
  have le := fun a i b j => (compare_view dir a i b j).1
  have lt := fun a i b j => (compare_view dir a i b j).2.2.1
  have ab := compare_view dir wa ta wb tb
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ab.2.2.2.2, ?_, ?_, ?_⟩
  · intro h; simp only [order.compare_emitted_members, h, ↓reduceIte, cmp_u32_eq]
  · exact (compare_view dir wa ta wa ta).2.1.mpr ⟨rfl, rfl⟩
  · rw [ab.2.1, i64_ext, UScalar.eq_equiv]
  · rw [lt, (compare_view dir wb tb wa ta).2.2.2.1, @eq_comm _ wa.val wb.val]
  · rw [le, le, i64_ext, UScalar.eq_equiv]; cases asc <;> simp <;> omega
  · intro wc tc; simp only [le]; cases asc <;> simp <;> omega
  · intro wc tc; simp only [lt]; cases asc <;> simp <;> omega
  · rw [le, le]; cases asc <;> simp <;> omega
  all_goals simp +decide [order.compare_emitted_members, cmp_u32_eq]

private theorem ccj_eq (v : Std.I64) :
    order.check_ccj_int_bounds v =
      ok (if types.MIN_CCJ_SAFE_INT.val ≤ v.val ∧ v.val ≤ types.MAX_CCJ_SAFE_INT.val
        then core.result.Result.Ok ()
        else core.result.Result.Err types.CoreError.CcjNumberOutOfBounds) := by
  have hlo : ((-9007199254740991)#i64 : Std.I64).val = -9007199254740991 := by decide
  have hhi : (9007199254740991#i64 : Std.I64).val = 9007199254740991 := by decide
  unfold order.check_ccj_int_bounds
  simp only [IScalar.le_equiv, hlo, hhi, min_ccj_val, max_ccj_val]
  split_ifs <;> first | rfl | omega

theorem ccj_bounds_sound (v : Std.I64) :
    (order.check_ccj_int_bounds v = ok (core.result.Result.Ok ()) ↔
      types.MIN_CCJ_SAFE_INT.val ≤ v.val ∧ v.val ≤ types.MAX_CCJ_SAFE_INT.val) ∧
    (order.check_ccj_int_bounds v = ok (core.result.Result.Ok ()) ∨
      order.check_ccj_int_bounds v =
        ok (core.result.Result.Err types.CoreError.CcjNumberOutOfBounds)) ∧
    types.MIN_CCJ_SAFE_INT.val = -9007199254740991 ∧
    types.MAX_CCJ_SAFE_INT.val = 9007199254740991 ∧
    order.check_ccj_int_bounds 9007199254740991#i64 = ok (core.result.Result.Ok ()) ∧
    order.check_ccj_int_bounds (-9007199254740991)#i64 = ok (core.result.Result.Ok ()) ∧
    order.check_ccj_int_bounds 9007199254740992#i64 =
      ok (core.result.Result.Err types.CoreError.CcjNumberOutOfBounds) ∧
    order.check_ccj_int_bounds (-9007199254740992)#i64 =
      ok (core.result.Result.Err types.CoreError.CcjNumberOutOfBounds) := by
  refine ⟨?_, ?_, min_ccj_val, max_ccj_val, ?_, ?_, ?_, ?_⟩
  · rw [ccj_eq]
    split <;> rename_i hc <;> simpa using hc
  · rw [ccj_eq]
    split
    · exact Or.inl rfl
    · exact Or.inr rfl
  all_goals rw [ccj_eq, min_ccj_val, max_ccj_val]; simp +decide

/-! Path confinement, identifiers and harnesses. -/
theorem path_confinement_step_safe (d d' : Std.U32) (step : types.PathStepKind)
    (idl pl : Std.U32) (eqb nextSlash : Bool) :
    (∀ cap : Nat, WalkInvariant cap) ∧ WalkInvariant 64 ∧
    (∀ xs, ∃ r, extractedWalk d xs = ok r ∧ depthOf r = pathWalk 64 d.val xs) ∧
    ((ident.path_confinement_step d step = ok (core.result.Result.Ok d') ↔
      d.val ≤ 64 ∧ d'.val ≤ 64 ∧
        ((step = .Normal ∧ d.val < 64 ∧ d'.val = d.val + 1) ∨
         (step = .Dot ∧ d' = d) ∨
         (step = .DotDot ∧ 0 < d.val ∧ d'.val + 1 = d.val))) ∧
    (ident.path_confinement_step d step =
        ok (core.result.Result.Err types.CoreError.PathDepthExceeded) ↔
      d.val > 64 ∨ (d.val = 64 ∧ step = .Normal)) ∧
    (ident.path_confinement_step d step =
        ok (core.result.Result.Err types.CoreError.PathEscapeRefused) ↔
      d.val ≤ 64 ∧ (step = .Absolute ∨ (step = .DotDot ∧ d.val = 0))) ∧
    (ident.path_confinement_step d step =
        ok (core.result.Result.Err types.CoreError.PathInvalidComponent) ↔
      d.val ≤ 64 ∧ step = .ForbiddenByte)) ∧
    (∃ r, ident.path_confinement_step d step = ok r) ∧
    (ident.prefix_match_boundary idl pl eqb nextSlash = ok true ↔
      eqb = true ∧ (idl = pl ∨ (pl.val < idl.val ∧ nextSlash = true))) ∧
    (ident.prefix_match_boundary idl pl eqb nextSlash = ok false ↔
      ¬ (eqb = true ∧ (idl = pl ∨ (pl.val < idl.val ∧ nextSlash = true)))) ∧
    (∃ r, ident.prefix_match_boundary idl pl eqb nextSlash = ok r) ∧
    ident.path_confinement_step 63#u32 .Normal = ok (.Ok 64#u32) ∧
    ident.path_confinement_step 65#u32 .DotDot = ok (.Err .PathDepthExceeded) ∧
    ident.path_confinement_step 0#u32 .Normal = ok (core.result.Result.Ok 1#u32) ∧
    ident.path_confinement_step 64#u32 .Normal =
      ok (core.result.Result.Err types.CoreError.PathDepthExceeded) ∧
    ident.prefix_match_boundary 5#u32 5#u32 true false = ok true ∧
    ident.prefix_match_boundary 9#u32 5#u32 true true = ok true ∧
    ident.prefix_match_boundary 9#u32 5#u32 true false = ok false := by
  obtain ⟨r, hr, _⟩ := path_step_refines d step
  have hpref : ∃ b, ident.prefix_match_boundary idl pl eqb nextSlash = ok b ∧
      (b = true ↔ eqb = true ∧ (idl = pl ∨ (pl.val < idl.val ∧ nextSlash = true))) := by
    unfold ident.prefix_match_boundary
    cases eqb <;> cases nextSlash <;> by_cases heq : idl = pl <;> by_cases hlt : pl.val < idl.val
    all_goals simp [heq, gt_iff_lt, UScalar.lt_equiv, hlt]
  obtain ⟨pb, hpb, hpiff⟩ := hpref
  refine ⟨walk_safe, walk_safe 64, walk_refines d, ?_, ⟨r, hr⟩, ?_, ?_, ⟨pb, hpb⟩, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · cases step <;> simp only [path_success, path_error, pathStep, UScalar.eq_equiv] <;>
      split_ifs <;> simp <;> omega
  · rw [hpb, Result.ok.injEq]; exact hpiff
  · rw [hpb, Result.ok.injEq, ← hpiff]; cases pb <;> simp
  all_goals simp +decide [path_success, path_error, pathStep, ident.prefix_match_boundary]

theorem skill_guards_and_inert_sound (cmd bd hx req pi pe ci ce : Bool) :
    (skills.check_skill_inert cmd bd = ok (core.result.Result.Ok ()) ↔
      cmd = false ∧ bd = false) ∧
    (skills.check_skill_inert cmd bd =
        ok (core.result.Result.Err types.CoreError.UnsupportedExecutableSkill) ↔
      cmd = true ∨ bd = true) ∧
    (skills.decide_skill_file_admission hx req pi pe ci ce =
        ok (core.result.Result.Err types.CoreError.HardExcludedSkillPath) ↔
      hx = true ∧ req = true) ∧
    (skills.decide_skill_file_admission hx req pi pe ci ce =
        ok (core.result.Result.Ok types.FileDecision.Include) ↔
      hx = false ∧ (req = true ∨ (pi = true ∧ pe = false ∧ ci = true ∧ ce = false))) ∧
    (skills.decide_skill_file_admission hx req pi pe ci ce =
        ok (core.result.Result.Ok types.FileDecision.Exclude) ↔
      (hx = true ∧ req = false) ∨
      (hx = false ∧ req = false ∧ ¬ (pi = true ∧ pe = false ∧ ci = true ∧ ce = false))) ∧
    (∃ r, skills.decide_skill_file_admission hx req pi pe ci ce = ok r) ∧
    skills.decide_skill_file_admission false false true false true false =
      ok (core.result.Result.Ok types.FileDecision.Include) ∧
    skills.decide_skill_file_admission false false true false true true =
      ok (core.result.Result.Ok types.FileDecision.Exclude) ∧
    skills.decide_skill_file_admission true true pi pe ci ce =
      ok (core.result.Result.Err types.CoreError.HardExcludedSkillPath) := by
  refine ⟨?_, ?_, ?_⟩
  · cases cmd <;> cases bd <;> simp [skills.check_skill_inert]
  · cases cmd <;> cases bd <;> simp [skills.check_skill_inert]
  · cases hx <;> cases req <;>
      simp [skills.decide_skill_file_admission, skills.decide_hard_excluded,
        skills.producer_selects, skills.consumer_selects]
    cases pi <;> cases pe <;> cases ci <;> cases ce <;> simp

private abbrev isHostByteVal (v : Nat) : Prop :=
  (97 ≤ v ∧ v ≤ 122) ∨ (48 ≤ v ∧ v ≤ 57) ∨ v = 45 ∨ v = 46

private theorem host_byte_eq (b : Std.U8) :
    ident.is_valid_host_byte b = ok (decide (isHostByteVal b.val)) := by
  by_cases h45 : b = 45#u8
  · subst h45; rfl
  by_cases h46 : b = 46#u8
  · subst h46; rfl
  have hv45 : b.val ≠ 45 := fun h => h45 (UScalar.eq_of_val_eq (by rw [h]; decide))
  have hv46 : b.val ≠ 46 := fun h => h46 (UScalar.eq_of_val_eq (by rw [h]; decide))
  unfold ident.is_valid_host_byte
  have h1 : (97#u8 : Std.U8).val = 97 := by decide
  have h2 : (122#u8 : Std.U8).val = 122 := by decide
  have h3 : (48#u8 : Std.U8).val = 48 := by decide
  have h4 : (57#u8 : Std.U8).val = 57 := by decide
  simp only [UScalar.le_equiv, h1, h2, h3, h4]
  split_ifs
  all_goals try
    (split
     · exact absurd rfl h45
     · exact absurd rfl h46
     · simp only [Result.ok.injEq]; symm; exact decide_eq_false (by unfold isHostByteVal; omega))
  all_goals simp only [Result.ok.injEq]
  all_goals symm; exact decide_eq_true (by unfold isHostByteVal; omega)

theorem host_byte_admitted_iff (b : Std.U8) :
    (ident.is_valid_host_byte b = ok true ↔ isHostByteVal b.val) ∧
    (ident.is_valid_host_byte b = ok false ↔ ¬ isHostByteVal b.val) ∧
    ident.is_valid_host_byte 97#u8 = ok true ∧
    ident.is_valid_host_byte 65#u8 = ok false ∧
    ident.is_valid_host_byte 47#u8 = ok false := by
  refine ⟨?_, ?_, rfl, rfl, rfl⟩
  · rw [host_byte_eq]; simp
  · rw [host_byte_eq]; simp

private abbrev isIdentByteVal (v : Nat) : Prop :=
  (97 ≤ v ∧ v ≤ 122) ∨ (65 ≤ v ∧ v ≤ 90) ∨ (48 ≤ v ∧ v ≤ 57) ∨ v = 45 ∨ v = 95 ∨ v = 46

private theorem component_byte_eq (b : Std.U8) :
    ident.is_valid_component_byte b = ok (decide (isIdentByteVal b.val)) := by
  by_cases h45 : b = 45#u8
  · subst h45; rfl
  by_cases h95 : b = 95#u8
  · subst h95; rfl
  by_cases h46 : b = 46#u8
  · subst h46; rfl
  have hv45 : b.val ≠ 45 := fun h => h45 (UScalar.eq_of_val_eq (by rw [h]; decide))
  have hv95 : b.val ≠ 95 := fun h => h95 (UScalar.eq_of_val_eq (by rw [h]; decide))
  have hv46 : b.val ≠ 46 := fun h => h46 (UScalar.eq_of_val_eq (by rw [h]; decide))
  unfold ident.is_valid_component_byte ident.is_valid_ident_byte
  have h1 : (97#u8 : Std.U8).val = 97 := by decide
  have h2 : (122#u8 : Std.U8).val = 122 := by decide
  have h3 : (65#u8 : Std.U8).val = 65 := by decide
  have h4 : (90#u8 : Std.U8).val = 90 := by decide
  have h5 : (48#u8 : Std.U8).val = 48 := by decide
  have h6 : (57#u8 : Std.U8).val = 57 := by decide
  simp only [UScalar.le_equiv, h1, h2, h3, h4, h5, h6]
  split_ifs
  all_goals try
    (split
     · exact absurd rfl h45
     · exact absurd rfl h95
     · exact absurd rfl h46
     · simp only [Result.ok.injEq]; symm; exact decide_eq_false (by unfold isIdentByteVal; omega))
  all_goals simp only [Result.ok.injEq]
  all_goals symm; exact decide_eq_true (by unfold isIdentByteVal; omega)

theorem component_byte_rejects_forbidden (b : Std.U8) :
    (ident.is_valid_component_byte b = ok true ↔ isIdentByteVal b.val) ∧
    (ident.is_valid_component_byte b = ok false ↔ ¬ isIdentByteVal b.val) ∧
    (∃ r, ident.is_valid_component_byte b = ok r) ∧
    (ident.is_valid_component_byte b = ok true →
      b ≠ 47#u8 ∧ b ≠ 92#u8 ∧ b ≠ 58#u8 ∧ b ≠ 0#u8) ∧
    ident.is_valid_component_byte 47#u8 = ok false ∧
    ident.is_valid_component_byte 92#u8 = ok false ∧
    ident.is_valid_component_byte 58#u8 = ok false ∧
    ident.is_valid_component_byte 0#u8 = ok false ∧
    ident.is_valid_component_byte 97#u8 = ok true ∧
    ident.is_valid_component_byte 90#u8 = ok true ∧
    ident.is_valid_component_byte 48#u8 = ok true ∧
    ident.is_valid_component_byte 45#u8 = ok true ∧
    ident.is_valid_component_byte 95#u8 = ok true ∧
    ident.is_valid_component_byte 46#u8 = ok true := by
  refine ⟨?_, ?_, ⟨_, component_byte_eq b⟩, ?_, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  · rw [component_byte_eq]; simp
  · rw [component_byte_eq]; simp
  · intro h
    rw [component_byte_eq] at h
    refine ⟨?_, ?_, ?_, ?_⟩ <;> rintro rfl <;> simp_all +decide

private theorem canonical_length_eq (len : Std.U32) :
    ident.validate_canonical_length len =
      ok (if 1 ≤ len.val ∧ len.val ≤ 4096 then core.result.Result.Ok ()
        else core.result.Result.Err types.CoreError.InvalidSourceIdentity) := by
  unfold ident.validate_canonical_length
  have h1 : (1#u32 : Std.U32).val = 1 := by decide
  have h4096 : (4096#u32 : Std.U32).val = 4096 := by decide
  simp only [UScalar.le_equiv, h1, h4096]
  split_ifs <;> first | rfl | omega

theorem canonical_length_iff (len : Std.U32) :
    (ident.validate_canonical_length len = ok (core.result.Result.Ok ()) ↔
      1 ≤ len.val ∧ len.val ≤ 4096) ∧
    (ident.validate_canonical_length len =
        ok (core.result.Result.Err types.CoreError.InvalidSourceIdentity) ↔
      ¬ (1 ≤ len.val ∧ len.val ≤ 4096)) ∧
    (∃ r, ident.validate_canonical_length len = ok r) ∧
    ident.validate_canonical_length 1#u32 = ok (core.result.Result.Ok ()) ∧
    ident.validate_canonical_length 4096#u32 = ok (core.result.Result.Ok ()) ∧
    ident.validate_canonical_length 0#u32 =
      ok (core.result.Result.Err types.CoreError.InvalidSourceIdentity) ∧
    ident.validate_canonical_length 4097#u32 =
      ok (core.result.Result.Err types.CoreError.InvalidSourceIdentity) := by
  refine ⟨?_, ?_, ⟨_, canonical_length_eq len⟩, ?_, ?_, ?_, ?_⟩
  · rw [canonical_length_eq]; by_cases h : 1 ≤ len.val ∧ len.val ≤ 4096 <;> simp [h]
  · rw [canonical_length_eq]; by_cases h : 1 ≤ len.val ∧ len.val ≤ 4096 <;> simp [h]
  all_goals rw [canonical_length_eq]; simp +decide

theorem repo_rel_component_sound (len : Std.U32) (dot dd bad : Bool) :
    (ident.validate_repo_rel_component len dot dd bad = ok (core.result.Result.Ok ()) ↔
      bad = false ∧ len ≠ 0#u32 ∧ dot = false ∧ dd = false) ∧
    (ident.validate_repo_rel_component len dot dd bad = ok (.Err .PathInvalidComponent) ↔
      bad = true ∨ len = 0#u32 ∨ dot = true) ∧
    (ident.validate_repo_rel_component len dot dd bad = ok (.Err .PathEscapeRefused) ↔
      bad = false ∧ len ≠ 0#u32 ∧ dot = false ∧ dd = true) ∧
    ident.validate_repo_rel_component 0#u32 false true false = ok (.Err .PathInvalidComponent) ∧
    ident.validate_repo_rel_component 2#u32 true true false = ok (.Err .PathInvalidComponent) ∧
    ident.validate_repo_rel_component 2#u32 false true true = ok (.Err .PathInvalidComponent) ∧
    (∃ r, ident.validate_repo_rel_component len dot dd bad = ok r) ∧
    ident.validate_repo_rel_component 0#u32 false false false =
      ok (core.result.Result.Err types.CoreError.PathInvalidComponent) ∧
    ident.validate_repo_rel_component 1#u32 true false false =
      ok (core.result.Result.Err types.CoreError.PathInvalidComponent) ∧
    ident.validate_repo_rel_component 2#u32 false true false =
      ok (core.result.Result.Err types.CoreError.PathEscapeRefused) ∧
    ident.validate_repo_rel_component 2#u32 false false true =
      ok (core.result.Result.Err types.CoreError.PathInvalidComponent) ∧
    ident.validate_repo_rel_component 3#u32 false false false = ok (core.result.Result.Ok ()) := by
  have heq : ident.validate_repo_rel_component len dot dd bad =
      ok (if bad = true then core.result.Result.Err types.CoreError.PathInvalidComponent
        else if len = 0#u32 then core.result.Result.Err types.CoreError.PathInvalidComponent
        else if dot = true then core.result.Result.Err types.CoreError.PathInvalidComponent
        else if dd = true then core.result.Result.Err types.CoreError.PathEscapeRefused
        else core.result.Result.Ok ()) := by
    cases bad <;>
      simp only [ident.validate_repo_rel_component, ident.check_component_bytes,
        Bool.false_eq_true, ↓reduceIte, bind_ok, try_branch_ok, try_branch_err,
        from_residual_err]
    split_ifs <;> rfl
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ⟨_, heq⟩, ?_, ?_, ?_, ?_, ?_⟩
  · rw [heq]; by_cases hl : len = 0#u32 <;> cases bad <;> cases dot <;> cases dd <;> simp [hl]
  · rw [heq]; by_cases hl : len = 0#u32 <;> cases bad <;> cases dot <;> cases dd <;> simp [hl]
  · rw [heq]; by_cases hl : len = 0#u32 <;> cases bad <;> cases dot <;> cases dd <;> simp [hl]
  all_goals simp [ident.validate_repo_rel_component, ident.check_component_bytes,
    try_branch_ok, try_branch_err, from_residual_err]

theorem provider_timeout_bounds (s : Std.U32) :
    (homes_txn.validate_provider_timeout s = ok (core.result.Result.Ok ()) ↔
      1#u32 ≤ s ∧ s ≤ 300#u32) ∧
    (homes_txn.validate_provider_timeout s = ok (core.result.Result.Ok ()) ∨
      homes_txn.validate_provider_timeout s =
        ok (core.result.Result.Err types.CoreError.ProviderTimeoutOutOfBounds)) ∧
    homes_txn.validate_provider_timeout 1#u32 = ok (core.result.Result.Ok ()) ∧
    homes_txn.validate_provider_timeout 300#u32 = ok (core.result.Result.Ok ()) ∧
    homes_txn.validate_provider_timeout 0#u32 =
      ok (core.result.Result.Err types.CoreError.ProviderTimeoutOutOfBounds) ∧
    homes_txn.validate_provider_timeout 301#u32 =
      ok (core.result.Result.Err types.CoreError.ProviderTimeoutOutOfBounds) := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · by_cases h1 : 1#u32 ≤ s <;> by_cases h2 : s ≤ 300#u32 <;>
      simp [homes_txn.validate_provider_timeout, h1, h2]
  · by_cases h1 : 1#u32 ≤ s <;> by_cases h2 : s ≤ 300#u32 <;>
      simp [homes_txn.validate_provider_timeout, h1, h2]
  all_goals simp +decide [homes_txn.validate_provider_timeout]

theorem locked_override_sound (locked same : Bool) :
    (policy.evaluate_locked_override locked same = ok (core.result.Result.Ok ()) ↔
      locked = false ∨ same = true) ∧
    (∃ r, policy.evaluate_locked_override locked same = ok r) ∧
    policy.evaluate_locked_override true false =
      ok (core.result.Result.Err types.CoreError.LockedBySystem) ∧
    policy.evaluate_locked_override true true = ok (core.result.Result.Ok ()) ∧
    policy.evaluate_locked_override false same = ok (core.result.Result.Ok ()) := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> cases locked <;> cases same <;>
    simp [policy.evaluate_locked_override]

private def bitOf : types.Harness → Std.U32
  | .Antigravity => 1#u32
  | .ClaudeCode => 2#u32
  | .CodexCli => 4#u32
  | .KimiCode => 8#u32
  | .Pi => 16#u32

private theorem harness_bit_lit (h : types.Harness) : homes_txn.harness_bit h = ok (bitOf h) := by
  cases h <;> unfold homes_txn.harness_bit bitOf
  · unfold types.HARNESS_ANTIGRAVITY_BIT; rfl
  · unfold types.HARNESS_CLAUDE_CODE_BIT; rfl
  · unfold types.HARNESS_CODEX_CLI_BIT; rfl
  · unfold types.HARNESS_KIMI_CODE_BIT; rfl
  · unfold types.HARNESS_PI_BIT; rfl

private theorem harness_eq (m : homes_txn.HarnessMask) (h : types.Harness) :
    homes_txn.harness_effect_allowed m h =
      ok (if m.bits.val ≤ 31 then
          (if (m.bits &&& bitOf h) = 0#u32
            then core.result.Result.Err types.CoreError.HarnessDisabled
            else core.result.Result.Ok ())
        else core.result.Result.Err types.CoreError.UnsupportedHarness) := by
  unfold homes_txn.harness_effect_allowed homes_txn.check_mask_in_catalog
  simp only [gt_iff_lt, UScalar.lt_equiv, harness_all_val]
  by_cases hm : m.bits.val ≤ 31
  · have hm' : ¬ 31 < m.bits.val := by omega
    simp only [hm, hm', ↓reduceIte, bind_ok, try_branch_ok, harness_bit_lit, lift]
    split_ifs <;> rfl
  · have hm' : 31 < m.bits.val := by omega
    simp only [hm, hm', ↓reduceIte, bind_ok, try_branch_err, from_residual_err]

private theorem harness_from_index_eq (idx : Std.U32) :
    homes_txn.harness_from_index idx =
      ok (if idx = 0#u32 then .Ok .Antigravity
        else if idx = 1#u32 then .Ok .ClaudeCode
        else if idx = 2#u32 then .Ok .CodexCli
        else if idx = 3#u32 then .Ok .KimiCode
        else if idx = 4#u32 then .Ok .Pi
        else .Err .UnsupportedHarness) := by
  unfold homes_txn.harness_from_index
  by_cases h0 : idx = 0#u32; · subst h0; rfl
  by_cases h1 : idx = 1#u32; · subst h1; rfl
  by_cases h2 : idx = 2#u32; · subst h2; rfl
  by_cases h3 : idx = 3#u32; · subst h3; rfl
  by_cases h4 : idx = 4#u32; · subst h4; rfl
  simp only [h0, h1, h2, h3, h4, ↓reduceIte]
  split
  · exact absurd rfl h0
  · exact absurd rfl h1
  · exact absurd rfl h2
  · exact absurd rfl h3
  · exact absurd rfl h4
  · rfl

theorem harness_from_index_iff (idx : Std.U32) (h : types.Harness) :
    (homes_txn.harness_from_index idx = ok (core.result.Result.Ok h) ↔
      (idx = 0#u32 ∧ h = .Antigravity) ∨ (idx = 1#u32 ∧ h = .ClaudeCode) ∨
      (idx = 2#u32 ∧ h = .CodexCli) ∨ (idx = 3#u32 ∧ h = .KimiCode) ∨
      (idx = 4#u32 ∧ h = .Pi)) ∧
    (homes_txn.harness_from_index idx =
        ok (core.result.Result.Err types.CoreError.UnsupportedHarness) ↔
      4 < idx.val) ∧
    (∃ r, homes_txn.harness_from_index idx = ok r) ∧
    homes_txn.harness_from_index 0#u32 = ok (core.result.Result.Ok .Antigravity) ∧
    homes_txn.harness_from_index 4#u32 = ok (core.result.Result.Ok .Pi) ∧
    homes_txn.harness_from_index 5#u32 =
      ok (core.result.Result.Err types.CoreError.UnsupportedHarness) := by
  refine ⟨?_, ?_, ⟨_, harness_from_index_eq idx⟩, rfl, rfl, rfl⟩
  · rw [harness_from_index_eq]
    by_cases h0 : idx = 0#u32; · subst h0; cases h <;> simp
    by_cases h1 : idx = 1#u32; · subst h1; cases h <;> simp
    by_cases h2 : idx = 2#u32; · subst h2; cases h <;> simp
    by_cases h3 : idx = 3#u32; · subst h3; cases h <;> simp
    by_cases h4 : idx = 4#u32; · subst h4; cases h <;> simp
    simp [h0, h1, h2, h3, h4]
  · rw [harness_from_index_eq]
    by_cases h0 : idx = 0#u32; · subst h0; simp +decide
    by_cases h1 : idx = 1#u32; · subst h1; simp +decide
    by_cases h2 : idx = 2#u32; · subst h2; simp +decide
    by_cases h3 : idx = 3#u32; · subst h3; simp +decide
    by_cases h4 : idx = 4#u32; · subst h4; simp +decide
    have hgt : 4 < idx.val := by
      have n0 : idx.val ≠ 0 := fun hc => h0 (UScalar.eq_of_val_eq (by rw [hc]; decide))
      have n1 : idx.val ≠ 1 := fun hc => h1 (UScalar.eq_of_val_eq (by rw [hc]; decide))
      have n2 : idx.val ≠ 2 := fun hc => h2 (UScalar.eq_of_val_eq (by rw [hc]; decide))
      have n3 : idx.val ≠ 3 := fun hc => h3 (UScalar.eq_of_val_eq (by rw [hc]; decide))
      have n4 : idx.val ≠ 4 := fun hc => h4 (UScalar.eq_of_val_eq (by rw [hc]; decide))
      omega
    simp [h0, h1, h2, h3, h4, hgt]

private theorem parse_harness_mask_eq (bits : Std.U32) :
    homes_txn.parse_harness_mask bits =
      ok (if bits.val ≤ 31 then .Ok { bits } else .Err .UnsupportedHarness) := by
  unfold homes_txn.parse_harness_mask
  simp only [gt_iff_lt, UScalar.lt_equiv, harness_all_val]
  split_ifs <;> first | rfl | omega

theorem harness_mask_parse_iff (bits : Std.U32) (m : homes_txn.HarnessMask) :
    (homes_txn.parse_harness_mask bits = ok (core.result.Result.Ok m) ↔
      bits.val ≤ 31 ∧ m.bits = bits) ∧
    (homes_txn.parse_harness_mask bits =
        ok (core.result.Result.Err types.CoreError.UnsupportedHarness) ↔
      31 < bits.val) ∧
    homes_txn.harness_mask_bits m = ok m.bits ∧
    (∃ r, homes_txn.parse_harness_mask bits = ok r) ∧
    homes_txn.parse_harness_mask 0#u32 = ok (core.result.Result.Ok { bits := 0#u32 }) ∧
    homes_txn.parse_harness_mask 31#u32 = ok (core.result.Result.Ok { bits := 31#u32 }) ∧
    homes_txn.parse_harness_mask 32#u32 =
      ok (core.result.Result.Err types.CoreError.UnsupportedHarness) := by
  refine ⟨?_, ?_, rfl, ⟨_, parse_harness_mask_eq bits⟩, ?_, ?_, ?_⟩
  · rw [parse_harness_mask_eq]
    by_cases h : bits.val ≤ 31
    · cases m
      simp only [h, ↓reduceIte, Result.ok.injEq, core.result.Result.Ok.injEq,
        homes_txn.HarnessMask.mk.injEq, true_and]
      exact eq_comm
    · simp [h]
  · rw [parse_harness_mask_eq]
    by_cases h : bits.val ≤ 31
    · simp [h]
    · simp [h]; omega
  all_goals rw [parse_harness_mask_eq]; simp +decide

theorem disabled_harness_no_effect (m : homes_txn.HarnessMask) (h : types.Harness) :
    homes_txn.harness_bit .Antigravity = ok 1#u32 ∧
    homes_txn.harness_bit .ClaudeCode = ok 2#u32 ∧
    homes_txn.harness_bit .CodexCli = ok 4#u32 ∧
    homes_txn.harness_bit .KimiCode = ok 8#u32 ∧
    homes_txn.harness_bit .Pi = ok 16#u32 ∧
    (∀ h1 h2 b1 b2, h1 ≠ h2 → homes_txn.harness_bit h1 = ok b1 →
      homes_txn.harness_bit h2 = ok b2 → (b1 &&& b2) = 0#u32) ∧
    (homes_txn.harness_effect_allowed m h = ok (core.result.Result.Ok ()) ↔
      m.bits.val ≤ types.HARNESS_ALL_MASK.val ∧
        ∃ b, homes_txn.harness_bit h = ok b ∧ (m.bits &&& b) ≠ 0#u32) ∧
    (homes_txn.harness_effect_allowed m h =
        ok (core.result.Result.Err types.CoreError.UnsupportedHarness) ↔
      types.HARNESS_ALL_MASK.val < m.bits.val) ∧
    (homes_txn.harness_effect_allowed m h =
        ok (core.result.Result.Err types.CoreError.HarnessDisabled) ↔
      m.bits.val ≤ types.HARNESS_ALL_MASK.val ∧
        ∃ b, homes_txn.harness_bit h = ok b ∧ (m.bits &&& b) = 0#u32) ∧
    (∃ r, homes_txn.harness_effect_allowed m h = ok r) ∧
    homes_txn.harness_effect_allowed { bits := 31#u32 } h = ok (core.result.Result.Ok ()) ∧
    homes_txn.harness_effect_allowed { bits := 1#u32 } .ClaudeCode =
      ok (core.result.Result.Err types.CoreError.HarnessDisabled) ∧
    homes_txn.harness_effect_allowed { bits := 15#u32 } .Pi =
      ok (core.result.Result.Err types.CoreError.HarnessDisabled) ∧
    homes_txn.harness_effect_allowed { bits := 32#u32 } h =
      ok (core.result.Result.Err types.CoreError.UnsupportedHarness) := by
  refine ⟨harness_bit_lit _, harness_bit_lit _, harness_bit_lit _, harness_bit_lit _, harness_bit_lit _,
    ?_, ?_, ?_, ?_, ⟨_, harness_eq m h⟩, ?_, ?_, ?_, ?_⟩
  · intro h1 h2 b1 b2 hn
    simp only [harness_bit_lit, Result.ok.injEq]
    rintro rfl rfl
    cases h1 <;> cases h2 <;> first | exact absurd rfl hn | decide
  · rw [harness_eq, harness_all_val]
    by_cases hm : m.bits.val ≤ 31
    · by_cases hz : (m.bits &&& bitOf h) = 0#u32
      · simp only [hm, hz, ↓reduceIte, Result.ok.injEq, reduceCtorEq, false_iff, not_and]
        rintro _ ⟨b, hb, hne⟩
        rw [harness_bit_lit] at hb; simp only [Result.ok.injEq] at hb; subst hb; exact hne hz
      · simp only [hm, hz, ↓reduceIte, true_iff, true_and]
        exact ⟨bitOf h, harness_bit_lit h, hz⟩
    · simp [hm]
  · rw [harness_eq, harness_all_val]
    by_cases hm : m.bits.val ≤ 31
    · by_cases hz : (m.bits &&& bitOf h) = 0#u32 <;> simp [hm, hz]
    · simp [hm]; omega
  · rw [harness_eq, harness_all_val]
    by_cases hm : m.bits.val ≤ 31
    · by_cases hz : (m.bits &&& bitOf h) = 0#u32
      · simp only [hm, hz, ↓reduceIte, true_iff, true_and]
        exact ⟨bitOf h, harness_bit_lit h, hz⟩
      · simp only [hm, hz, ↓reduceIte, Result.ok.injEq, reduceCtorEq, false_iff, not_and]
        rintro _ ⟨b, hb, hze⟩
        rw [harness_bit_lit] at hb; simp only [Result.ok.injEq] at hb; subst hb; exact hz hze
    · simp [hm]
  · cases h <;> rw [harness_eq] <;> simp +decide
  · rw [harness_eq]; simp +decide
  · rw [harness_eq]; simp +decide
  · rw [harness_eq]; simp +decide

private theorem lock_v1_val : types.LOCK_SCHEMA_V1.val = 1 := by unfold types.LOCK_SCHEMA_V1; decide
private theorem lock_v2_val : types.LOCK_SCHEMA_V2.val = 2 := by unfold types.LOCK_SCHEMA_V2; decide
private theorem lock_v4_val : types.LOCK_SCHEMA_V4.val = 4 := by unfold types.LOCK_SCHEMA_V4; decide
private theorem lock_v5_val : types.LOCK_SCHEMA_V5.val = 5 := by unfold types.LOCK_SCHEMA_V5; decide
private theorem lock_v6_val : types.LOCK_SCHEMA_V6.val = 6 := by unfold types.LOCK_SCHEMA_V6; decide

private theorem lock_schema_readable_eq (s : Std.U16) :
    homes_txn.lock_schema_readable s =
      ok (if s.val = 1 ∨ s.val = 2 ∨ s.val = 4 ∨ s.val = 5 ∨ s.val = 6
        then .Ok () else .Err .UnsupportedLockSchema) := by
  unfold homes_txn.lock_schema_readable
  simp only [u16_eq_iff, lock_v1_val, lock_v2_val, lock_v4_val, lock_v5_val, lock_v6_val]
  split_ifs <;> simp_all

theorem lock_schema_readable_iff (s : Std.U16) :
    (homes_txn.lock_schema_readable s = ok (core.result.Result.Ok ()) ↔
      s.val = 1 ∨ s.val = 2 ∨ s.val = 4 ∨ s.val = 5 ∨ s.val = 6) ∧
    (homes_txn.lock_schema_readable s =
        ok (core.result.Result.Err types.CoreError.UnsupportedLockSchema) ↔
      ¬ (s.val = 1 ∨ s.val = 2 ∨ s.val = 4 ∨ s.val = 5 ∨ s.val = 6)) ∧
    (∃ r, homes_txn.lock_schema_readable s = ok r) ∧
    homes_txn.lock_schema_readable 1#u16 = ok (core.result.Result.Ok ()) ∧
    homes_txn.lock_schema_readable 6#u16 = ok (core.result.Result.Ok ()) ∧
    homes_txn.lock_schema_readable 3#u16 =
      ok (core.result.Result.Err types.CoreError.UnsupportedLockSchema) := by
  refine ⟨?_, ?_, ⟨_, lock_schema_readable_eq s⟩, ?_, ?_, ?_⟩
  · rw [lock_schema_readable_eq]
    by_cases h : s.val = 1 ∨ s.val = 2 ∨ s.val = 4 ∨ s.val = 5 ∨ s.val = 6 <;> simp [h]
  · rw [lock_schema_readable_eq]
    by_cases h : s.val = 1 ∨ s.val = 2 ∨ s.val = 4 ∨ s.val = 5 ∨ s.val = 6 <;> simp [h]
  all_goals rw [lock_schema_readable_eq]; simp +decide

private theorem marker_schema_readable_eq (s : Std.U16) :
    homes_txn.marker_schema_readable s =
      ok (if (1 ≤ s.val ∧ s.val ≤ 4) ∨ s.val = 7
        then .Ok () else .Err .UnsupportedMarkerSchema) := by
  by_cases hs7 : s = 7#u16
  · subst hs7; rfl
  have hv7 : s.val ≠ 7 := fun hc => hs7 (UScalar.eq_of_val_eq (by rw [hc]; decide))
  unfold homes_txn.marker_schema_readable
  have h1 : (1#u16 : Std.U16).val = 1 := by decide
  have h4 : (4#u16 : Std.U16).val = 4 := by decide
  simp only [UScalar.le_equiv, h1, h4]
  split_ifs
  all_goals try
    (split
     · exact absurd rfl hs7
     · first | omega | simp_all)
  all_goals first | omega | simp_all

theorem marker_schema_readable_iff (s : Std.U16) :
    (homes_txn.marker_schema_readable s = ok (core.result.Result.Ok ()) ↔
      (1 ≤ s.val ∧ s.val ≤ 4) ∨ s.val = 7) ∧
    (homes_txn.marker_schema_readable s =
        ok (core.result.Result.Err types.CoreError.UnsupportedMarkerSchema) ↔
      ¬ ((1 ≤ s.val ∧ s.val ≤ 4) ∨ s.val = 7)) ∧
    (∃ r, homes_txn.marker_schema_readable s = ok r) ∧
    homes_txn.marker_schema_readable 1#u16 = ok (core.result.Result.Ok ()) ∧
    homes_txn.marker_schema_readable 7#u16 = ok (core.result.Result.Ok ()) ∧
    homes_txn.marker_schema_readable 5#u16 =
      ok (core.result.Result.Err types.CoreError.UnsupportedMarkerSchema) ∧
    homes_txn.marker_schema_readable 0#u16 =
      ok (core.result.Result.Err types.CoreError.UnsupportedMarkerSchema) := by
  refine ⟨?_, ?_, ⟨_, marker_schema_readable_eq s⟩, ?_, ?_, ?_, ?_⟩
  · rw [marker_schema_readable_eq]
    by_cases h : (1 ≤ s.val ∧ s.val ≤ 4) ∨ s.val = 7 <;> simp [h]
  · rw [marker_schema_readable_eq]
    by_cases h : (1 ≤ s.val ∧ s.val ≤ 4) ∨ s.val = 7 <;> simp [h]
  all_goals rw [marker_schema_readable_eq]; simp +decide

/-! Publication. -/
theorem begin_staged_publication_requires_admission (a p : Bool)
    (tok : homes_txn.StagedPublication) :
    (homes_txn.begin_staged_publication a p = ok (core.result.Result.Ok tok) ↔
      a = true ∧ p = true ∧ tok.admitted = true ∧ tok.preimage_verified = true) ∧
    (homes_txn.begin_staged_publication a p =
        ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) ↔
      a = false) ∧
    (homes_txn.begin_staged_publication a p =
        ok (core.result.Result.Err types.CoreError.PublicationPreimageMismatch) ↔
      a = true ∧ p = false) ∧
    (∃ r, homes_txn.begin_staged_publication a p = ok r) ∧
    homes_txn.begin_staged_publication true true =
      ok (core.result.Result.Ok { admitted := true, preimage_verified := true }) ∧
    homes_txn.begin_staged_publication true false =
      ok (core.result.Result.Err types.CoreError.PublicationPreimageMismatch) ∧
    homes_txn.begin_staged_publication false p =
      ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) := by
  rcases tok with ⟨ad, pv⟩
  cases a <;> cases p <;> cases ad <;> cases pv <;> simp [begin_staged_eq, beginStagedSpec]

theorem commit_staged_requires_verified_token (tok : homes_txn.StagedPublication) (p : Bool) :
    (homes_txn.commit_staged_publication tok p =
        ok (core.result.Result.Ok types.PublicationPhase.Committed) ↔
      tok.admitted = true ∧ tok.preimage_verified = true ∧ p = true) ∧
    (homes_txn.commit_staged_publication tok p =
        ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) ↔
      tok.admitted = false) ∧
    (homes_txn.commit_staged_publication tok p =
        ok (core.result.Result.Err types.CoreError.PublicationPreimageMismatch) ↔
      tok.admitted = true ∧ (tok.preimage_verified = false ∨ p = false)) ∧
    (∃ r, homes_txn.commit_staged_publication tok p = ok r) ∧
    (do let r ← homes_txn.begin_staged_publication true true
        match r with
        | core.result.Result.Ok t => homes_txn.commit_staged_publication t true
        | core.result.Result.Err e => ok (core.result.Result.Err e)) =
      ok (core.result.Result.Ok types.PublicationPhase.Committed) ∧
    homes_txn.commit_staged_publication { admitted := true, preimage_verified := true } false =
      ok (core.result.Result.Err types.CoreError.PublicationPreimageMismatch) ∧
    homes_txn.commit_staged_publication { admitted := false, preimage_verified := false } p =
      ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) := by
  rcases tok with ⟨ad, pv⟩
  cases ad <;> cases pv <;> cases p <;>
    simp [begin_staged_eq, beginStagedSpec, commit_staged_eq, commitStagedSpec]

theorem publication_requires_admission_and_recovery_idempotent (adm pm : Bool)
    (p q : types.PublicationPhase) :
    (homes_txn.begin_publication adm pm = ok (.Ok q) → PubReachable q) ∧
    (PubReachable p → homes_txn.commit_publication p pm = ok (.Ok q) → PubReachable q) ∧
    (PubReachable p → homes_txn.recover_publication p = ok q → PubReachable q) ∧
    (∀ xs, PubHistory xs .Committed → ∃ later : List PubEvent,
      xs = later ++ [PubEvent.publish true, .stage true true]) ∧
    (PubReachable .Committed →
      ∃ (later : List PubEvent) (a v : Bool), PubHistory (later ++ [PubEvent.publish true, .stage a v]) .Committed ∧
        homes_txn.begin_publication a v = ok (.Ok .Staged) ∧ a = true ∧ v = true) ∧
    (∀ physical,
      (do let r ← homes_txn.begin_staged_publication adm pm
          match r with
          | .Ok t => homes_txn.commit_staged_publication t physical
          | .Err e => ok (.Err e)) =
      (do let r ← homes_txn.begin_publication adm pm
          match r with
          | .Ok s => homes_txn.commit_publication s physical
          | .Err e => ok (.Err e))) ∧
    (homes_txn.begin_publication adm pm = ok (core.result.Result.Ok q) ↔
      adm = true ∧ pm = true ∧ q = types.PublicationPhase.Staged) ∧
    (homes_txn.begin_publication adm pm =
        ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) ↔
      adm = false) ∧
    (homes_txn.begin_publication adm pm =
        ok (core.result.Result.Err types.CoreError.PublicationPreimageMismatch) ↔
      adm = true ∧ pm = false) ∧
    (∃ r, homes_txn.begin_publication adm pm = ok r) ∧
    (homes_txn.commit_publication p pm = ok (core.result.Result.Ok types.PublicationPhase.Committed) ↔
      (p = types.PublicationPhase.Staged ∧ pm = true) ∨ p = types.PublicationPhase.Committed) ∧
    homes_txn.commit_publication .Committed pm =
      ok (core.result.Result.Ok types.PublicationPhase.Committed) ∧
    homes_txn.commit_publication .Planned pm =
      ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) ∧
    homes_txn.commit_publication .Recovered pm =
      ok (core.result.Result.Err types.CoreError.PublicationNotAdmitted) ∧
    (∃ r, homes_txn.commit_publication p pm = ok r) ∧
    (do let r ← homes_txn.recover_publication p; homes_txn.recover_publication r) =
      homes_txn.recover_publication p ∧
    (p ≠ types.PublicationPhase.Committed →
      homes_txn.recover_publication p = ok types.PublicationPhase.Recovered) ∧
    (∃ r, homes_txn.recover_publication p = ok r) ∧
    homes_txn.begin_publication true true = ok (core.result.Result.Ok .Staged) ∧
    homes_txn.commit_publication .Staged true = ok (core.result.Result.Ok .Committed) ∧
    homes_txn.commit_publication .Staged false =
      ok (core.result.Result.Err types.CoreError.PublicationPreimageMismatch) ∧
    homes_txn.recover_publication .Committed = ok .Committed := by
  obtain ⟨hb, hc, hr⟩ := publication_preserves adm pm p q
  refine ⟨hb, hc, hr, fun _ h => h.safe, ?_, publication_differential adm pm, ?_, ?_, ?_, ⟨_, begin_eq adm pm⟩,
    ?_, ?_, ?_, ?_, ⟨_, commit_eq p pm⟩, ?_, ?_, ⟨_, recover_eq p⟩, ?_, ?_, ?_, ?_⟩
  · intro h; simpa only [begin_eq, Result.ok.injEq] using h.authorized
  · cases adm <;> cases pm <;> cases q <;> simp [begin_eq, beginPubSpec]
  · cases adm <;> cases pm <;> simp [begin_eq, beginPubSpec]
  · cases adm <;> cases pm <;> simp [begin_eq, beginPubSpec]
  · cases p <;> cases pm <;> simp [commit_eq, commitPubSpec]
  · exact commit_eq _ _
  · exact commit_eq _ _
  · exact commit_eq _ _
  · simp only [recover_eq, bind_ok, (recover_safe p).1]
  · cases p <;> simp [recover_eq, recoverPubSpec]
  all_goals simp [begin_eq, beginPubSpec, commit_eq, commitPubSpec, recover_eq, recoverPubSpec]

/-! Skill files and runtime. -/
theorem required_file_present_iff (present : Bool) :
    (skills.check_required_file_present present = ok (core.result.Result.Ok ()) ↔
      present = true) ∧
    (skills.check_required_file_present present =
        ok (core.result.Result.Err types.CoreError.RequiredSkillFileMissing) ↔
      present = false) ∧
    (∃ r, skills.check_required_file_present present = ok r) := by
  refine ⟨?_, ?_, ?_⟩ <;> cases present <;> simp [skills.check_required_file_present]

private theorem codex_skill_bounds_eq (nl dl : Std.U32) (nul : Bool) :
    skills.check_codex_skill_bounds nl dl nul =
      ok (if nul = false ∧ 1 ≤ nl.val ∧ nl.val ≤ 64 ∧ 1 ≤ dl.val ∧ dl.val ≤ 1024
        then .Ok () else .Err .SkillBoundsExceeded) := by
  unfold skills.check_codex_skill_bounds skills.check_skill_name_len skills.check_skill_desc_len
  have h1 : (1#u32 : Std.U32).val = 1 := by decide
  have h64 : (64#u32 : Std.U32).val = 64 := by decide
  have h1024 : (1024#u32 : Std.U32).val = 1024 := by decide
  cases nul
  · simp only [Bool.false_eq_true, ↓reduceIte, UScalar.le_equiv, h1, h64, h1024]
    by_cases hn : 1 ≤ nl.val ∧ nl.val ≤ 64
    · simp only [hn.1, hn.2, ↓reduceIte, bind_ok, try_branch_ok, true_and]
      split_ifs <;> first | rfl | omega
    · have hno : ¬ (1 ≤ nl.val ∧ nl.val ≤ 64) := hn
      by_cases hn1 : 1 ≤ nl.val
      · have hn2 : ¬ nl.val ≤ 64 := fun h => hno ⟨hn1, h⟩
        simp [hn1, hn2, try_branch_err, from_residual_err]
      · simp [hn1, try_branch_err, from_residual_err]
  · simp

theorem codex_skill_bounds_iff (nl dl : Std.U32) (nul : Bool) :
    (skills.check_codex_skill_bounds nl dl nul = ok (core.result.Result.Ok ()) ↔
      nul = false ∧ 1 ≤ nl.val ∧ nl.val ≤ 64 ∧ 1 ≤ dl.val ∧ dl.val ≤ 1024) ∧
    (skills.check_codex_skill_bounds nl dl nul =
        ok (core.result.Result.Err types.CoreError.SkillBoundsExceeded) ↔
      ¬ (nul = false ∧ 1 ≤ nl.val ∧ nl.val ≤ 64 ∧ 1 ≤ dl.val ∧ dl.val ≤ 1024)) ∧
    (∃ r, skills.check_codex_skill_bounds nl dl nul = ok r) ∧
    skills.check_codex_skill_bounds 1#u32 1#u32 false = ok (core.result.Result.Ok ()) ∧
    skills.check_codex_skill_bounds 64#u32 1024#u32 false = ok (core.result.Result.Ok ()) ∧
    skills.check_codex_skill_bounds 65#u32 1#u32 false =
      ok (core.result.Result.Err types.CoreError.SkillBoundsExceeded) ∧
    skills.check_codex_skill_bounds 1#u32 1025#u32 false =
      ok (core.result.Result.Err types.CoreError.SkillBoundsExceeded) ∧
    skills.check_codex_skill_bounds 1#u32 1#u32 true =
      ok (core.result.Result.Err types.CoreError.SkillBoundsExceeded) := by
  refine ⟨?_, ?_, ⟨_, codex_skill_bounds_eq nl dl nul⟩, ?_, ?_, ?_, ?_, ?_⟩
  · rw [codex_skill_bounds_eq]
    by_cases h : nul = false ∧ 1 ≤ nl.val ∧ nl.val ≤ 64 ∧ 1 ≤ dl.val ∧ dl.val ≤ 1024 <;> simp [h]
  · rw [codex_skill_bounds_eq]
    by_cases h : nul = false ∧ 1 ≤ nl.val ∧ nl.val ≤ 64 ∧ 1 ≤ dl.val ∧ dl.val ≤ 1024 <;> simp [h]
  all_goals rw [codex_skill_bounds_eq]; simp +decide

theorem skill_capability_set_parse_iff (d e : Std.U32) (set : skills.SkillCapabilitySet) :
    (skills.parse_skill_capability_set d e = ok (core.result.Result.Ok set) ↔
      d.val ≤ 31 ∧ e.val ≤ 31 ∧ set.declared = d ∧ set.enforceable = e) ∧
    (skills.parse_skill_capability_set d e =
        ok (core.result.Result.Err types.CoreError.SkillCapabilityDenied) ↔
      31 < d.val ∨ 31 < e.val) ∧
    (∃ r, skills.parse_skill_capability_set d e = ok r) ∧
    skills.parse_skill_capability_set 31#u32 31#u32 =
      ok (core.result.Result.Ok { declared := 31#u32, enforceable := 31#u32 }) ∧
    skills.parse_skill_capability_set 32#u32 0#u32 =
      ok (core.result.Result.Err types.CoreError.SkillCapabilityDenied) ∧
    skills.parse_skill_capability_set 0#u32 32#u32 =
      ok (core.result.Result.Err types.CoreError.SkillCapabilityDenied) := by
  refine ⟨?_, ?_, ⟨_, cap_set_eq d e⟩, ?_, ?_, ?_⟩
  · cases set
    by_cases h : d.val ≤ 31 ∧ e.val ≤ 31
    · simp only [cap_set_eq, capSetSpec, skillCapSetValid, decide_eq_true_eq, h.1, h.2, true_and,
        ↓reduceIte, Result.ok.injEq, core.result.Result.Ok.injEq, skills.SkillCapabilitySet.mk.injEq]
      exact ⟨fun ⟨a, b⟩ => ⟨a.symm, b.symm⟩, fun ⟨a, b⟩ => ⟨a.symm, b.symm⟩⟩
    · simp only [cap_set_eq, capSetSpec, skillCapSetValid, decide_eq_true_eq, h, ↓reduceIte,
        Result.ok.injEq, reduceCtorEq, false_iff]
      rintro ⟨hd, he, _⟩; exact h ⟨hd, he⟩
  · simp only [cap_set_eq, capSetSpec, skillCapSetValid, decide_eq_true_eq]
    split_ifs <;> simp <;> omega
  all_goals simp +decide [cap_set_eq, capSetSpec]

theorem skill_support_mask_parse_iff (bits : Std.U32) (m : skills.SkillSupportMask) :
    (skills.parse_skill_support_mask bits = ok (.Ok m) ↔ bits.val ≤ 7 ∧ m.bits = bits) ∧
    (skills.parse_skill_support_mask bits = ok (.Err .EvidenceUnavailable) ↔ 7 < bits.val) ∧
    (∀ e, skills.parse_skill_support_mask bits = ok (.Err e) ↔ 7 < bits.val ∧ e = .EvidenceUnavailable) ∧
    (skills.parse_skill_support_mask bits = ok (.Ok m) → skills.skill_support_mask_bits m = ok bits) ∧
    skills.skill_support_mask_bits m = ok m.bits ∧
    (∃ r, skills.parse_skill_support_mask bits = ok r) ∧
    skills.parse_skill_support_mask 0#u32 = ok (.Ok ⟨0#u32⟩) ∧
    skills.parse_skill_support_mask 7#u32 = ok (.Ok ⟨7#u32⟩) ∧
    skills.parse_skill_support_mask 8#u32 = ok (.Err .EvidenceUnavailable) := by
  have iffOk : skills.parse_skill_support_mask bits = ok (.Ok m) ↔ bits.val ≤ 7 ∧ m.bits = bits := by
    cases m
    by_cases h : bits.val ≤ 7 <;>
      simp [support_mask_eq, supportMaskSpec, skillSupportMaskValid, h, eq_comm]
  refine ⟨iffOk, ?_, ?_, ?_, support_bits_eq m, ⟨_, support_mask_eq bits⟩, ?_, ?_, ?_⟩
  · by_cases h : bits.val ≤ 7
    · simp [support_mask_eq, supportMaskSpec, skillSupportMaskValid, h]
    · simp [support_mask_eq, supportMaskSpec, skillSupportMaskValid, h]; omega
  · intro e
    by_cases h : bits.val ≤ 7
    · simp [support_mask_eq, supportMaskSpec, skillSupportMaskValid, h, Nat.not_lt.mpr h]
    · simp [support_mask_eq, supportMaskSpec, skillSupportMaskValid, h, show 7 < bits.val by omega, eq_comm]
  · intro h; rw [support_bits_eq, supportBitsSpec, (iffOk.mp h).2]
  all_goals simp +decide [support_mask_eq, supportMaskSpec]

private abbrev OK : Result (core.result.Result Unit types.CoreError) := ok (.Ok ())
private abbrev ERR (e : types.CoreError) : Result (core.result.Result Unit types.CoreError) :=
  ok (.Err e)

/-- SPEC-023 T1–T3 preserve the default, the admission partition and the build advertisement controls. -/
theorem skill_admission_sound (m : types.SkillRuntimeMode) (h : types.ObservationKind)
    (a : Std.U32) (sv : Bool) :
    ((m ≠ .Inert → skills.evaluate_skill_admission m .Absent a sv = ERR .UnsupportedExecutableSkill
      ∧ skills.evaluate_skill_admission m .Unavailable a sv = ERR .EvidenceUnavailable) ∧
    skills.evaluate_skill_admission .Inert h a sv = OK ∧
    skills.evaluate_skill_admission .ScriptV1 .Present 1#u32 true = OK) ∧
    ((skills.evaluate_skill_admission m h a sv = OK ↔
      m = .Inert ∨
      (h = .Present ∧ a.val ≤ 7 ∧ (a &&& supBit m) ≠ 0#u32 ∧ sv = true)) ∧
    (m ≠ .Inert → a.val > 7 → h = .Present →
      skills.evaluate_skill_admission m h a sv = ERR .EvidenceUnavailable) ∧
    (m ≠ .Inert → h = .Present → a.val ≤ 7 → (a &&& supBit m) ≠ 0#u32 → sv = false →
      skills.evaluate_skill_admission m h a sv = ERR .SignerNotAuthorized) ∧
    (skills.evaluate_skill_admission m h a sv = ERR .UnsupportedExecutableSkill ↔
      m ≠ .Inert ∧ (h = .Absent ∨ (h = .Present ∧ a.val ≤ 7 ∧ (a &&& supBit m) = 0#u32))) ∧
    (skills.evaluate_skill_admission m h a sv = ERR .EvidenceUnavailable ↔
      m ≠ .Inert ∧ (h = .Unavailable ∨ (h = .Present ∧ 7 < a.val))) ∧
    (skills.evaluate_skill_admission m h a sv = ERR .SignerNotAuthorized ↔
      m ≠ .Inert ∧ h = .Present ∧ a.val ≤ 7 ∧ (a &&& supBit m) ≠ 0#u32 ∧ sv = false) ∧
    (∃ r, skills.evaluate_skill_admission m h a sv = ok r) ∧
    skills.evaluate_skill_admission .ScriptV1 .Present 1#u32 false = ERR .SignerNotAuthorized ∧
    skills.evaluate_skill_admission .ScriptV1 .Present 8#u32 true = ERR .EvidenceUnavailable) ∧
    ((∀ (m : types.SkillRuntimeMode) (b : Std.U32),
      (m, b) ∈ [(.BuildGoV1, 2#u32), (.BuildCargoV1, 4#u32)] → (a &&& b) = 0#u32 → a.val ≤ 7 →
      skills.evaluate_skill_admission m .Present a sv = ERR .UnsupportedExecutableSkill)
    ∧ (∀ w ∈ ([(.BuildGoV1, 1#u32, ERR .UnsupportedExecutableSkill),
        (.BuildCargoV1, 1#u32, ERR .UnsupportedExecutableSkill), (.BuildGoV1, 2#u32, OK),
        (.BuildCargoV1, 2#u32, ERR .UnsupportedExecutableSkill),
        (.BuildCargoV1, 4#u32, OK)] : List (types.SkillRuntimeMode × Std.U32 × _)),
      skills.evaluate_skill_admission w.1 .Present w.2.1 true = w.2.2)) := by
  refine ⟨⟨?_, ?_, ?_⟩, ⟨?_, ?_, ?_, ?_, ?_, ?_, ⟨_, admission_eq m h a sv⟩, ?_, ?_⟩, ⟨?_, ?_⟩⟩
  · cases m <;> simp [admission_eq, skillAdmissionSpec, ERR]
  · exact admission_eq .Inert h a sv
  · simp +decide [admission_eq, skillAdmissionSpec, OK]
  · by_cases ha : a.val ≤ 7
    · by_cases hz : (a &&& supBit m) = 0#u32 <;> cases m <;> cases h <;> cases sv <;>
        simp [admission_eq, skillAdmissionSpec, skillSupportMaskValid, ha, hz, OK]
    · cases m <;> cases h <;>
        simp [admission_eq, skillAdmissionSpec, skillSupportMaskValid, ha, OK]
  · intro hm hgt hh
    have hv : skillSupportMaskValid a = false := by simp [skillSupportMaskValid]; omega
    cases m <;> simp_all [admission_eq, skillAdmissionSpec, ERR]
  · intro hm hh hle hnz hsv
    have hv : skillSupportMaskValid a = true := by simp [skillSupportMaskValid, hle]
    cases m <;> simp_all [admission_eq, skillAdmissionSpec, ERR]
  · by_cases ha : a.val ≤ 7
    · by_cases hz : (a &&& supBit m) = 0#u32 <;> cases m <;> cases h <;> cases sv <;>
        simp [admission_eq, skillAdmissionSpec, skillSupportMaskValid, ha, hz, ERR]
    · cases m <;> cases h <;>
        simp [admission_eq, skillAdmissionSpec, skillSupportMaskValid, ha, ERR]
  · by_cases ha : a.val ≤ 7
    · by_cases hz : (a &&& supBit m) = 0#u32 <;> cases m <;> cases h <;> cases sv <;>
        simp [admission_eq, skillAdmissionSpec, skillSupportMaskValid, ha, hz, Nat.not_lt.mpr ha, ERR]
    · cases m <;> cases h <;>
        simp [admission_eq, skillAdmissionSpec, skillSupportMaskValid, ha, show 7 < a.val by omega, ERR]
  · by_cases ha : a.val ≤ 7
    · by_cases hz : (a &&& supBit m) = 0#u32 <;> cases m <;> cases h <;> cases sv <;>
        simp [admission_eq, skillAdmissionSpec, skillSupportMaskValid, ha, hz, ERR]
    · cases m <;> cases h <;>
        simp [admission_eq, skillAdmissionSpec, skillSupportMaskValid, ha, ERR]
  · simp +decide [admission_eq, skillAdmissionSpec, ERR]
  · simp +decide [admission_eq, skillAdmissionSpec, ERR]
  · intro mode b hmb hz ha
    simp only [List.mem_cons, Prod.mk.injEq, List.not_mem_nil, or_false] at hmb
    rcases hmb with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;>
      simp [admission_eq, skillAdmissionSpec, skillSupportMaskValid, ha, supBit, hz, ERR]
  · simp +decide [admission_eq, skillAdmissionSpec, skillSupportMaskValid, supBit, OK, ERR]

/-- SPEC-023 T4–T5 cover each capability, isolation, execution limits and the response budget. -/
theorem skill_capability_undeclared_enforced (s : skills.SkillCapabilitySet)
    (q : types.SkillExecRequest) :
    ((skills.evaluate_skill_capability s q = OK ↔
      1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300 ∧
      q.timeout_seconds.val < q.provider_timeout_seconds.val ∧
      1 ≤ q.max_output_bytes.val ∧ q.max_output_bytes.val ≤ 131072 ∧
      q.isolated = true ∧ s.declared.val ≤ 31 ∧ s.enforceable.val ≤ 31 ∧ capsCovered s) ∧
    (skills.evaluate_skill_capability s q = ERR .SkillCapabilityDenied ↔
      1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300 ∧
      q.timeout_seconds.val < q.provider_timeout_seconds.val ∧
      1 ≤ q.max_output_bytes.val ∧ q.max_output_bytes.val ≤ 131072 ∧
      ¬ (q.isolated = true ∧ s.declared.val ≤ 31 ∧ s.enforceable.val ≤ 31 ∧ capsCovered s)) ∧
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
      skills.evaluate_skill_capability w.1 ⟨30#u32, 31#u32, 1#u32, w.2.1⟩ = w.2.2)) ∧
    ((skills.evaluate_skill_capability s q = ERR .ProviderTimeoutOutOfBounds ↔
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
      skills.evaluate_skill_capability ⟨31#u32, 0#u32⟩ ⟨w.1, w.2.1, w.2.2.1, true⟩ = w.2.2.2)) := by
  refine ⟨⟨?_, ?_, ⟨_, capability_eq s q⟩, ?_⟩, ?_, ?_, ⟨_, capability_eq s q⟩,
    by simp [types.MAX_SKILL_OUTPUT_BYTES, max_resp_val], ?_⟩
  · simp only [capability_eq, skillCapabilitySpec, skillCapSetValid, decide_eq_true_eq, OK]
    split
    · rename_i ht
      simp only [Result.ok.injEq, reduceCtorEq, false_iff]
      rintro ⟨hl, hu, _⟩; exact ht ⟨hl, hu⟩
    · split
      · simp only [Result.ok.injEq, reduceCtorEq, false_iff]
        rintro ⟨_, _, hlt, hlo, hhi, _⟩; omega
      · split
        · rename_i hc
          exact iff_of_true rfl ⟨by omega, by omega, by omega, by omega, by omega,
            hc.1, hc.2.1.1, hc.2.1.2, hc.2.2⟩
        · rename_i hc
          simp only [Result.ok.injEq, reduceCtorEq, false_iff]
          rintro ⟨_, _, _, _, _, hi, hd, he, hcov⟩; exact hc ⟨hi, ⟨hd, he⟩, hcov⟩
  · simp only [capability_eq, skillCapabilitySpec, skillCapSetValid, decide_eq_true_eq, ERR]
    split
    · rename_i ht
      simp only [Result.ok.injEq, core.result.Result.Err.injEq, reduceCtorEq, false_iff]
      rintro ⟨hl, hu, _⟩; exact ht ⟨hl, hu⟩
    · split
      · simp only [Result.ok.injEq, core.result.Result.Err.injEq, reduceCtorEq, false_iff]
        rintro ⟨_, _, hlt, hlo, hhi, _⟩; omega
      · split
        · rename_i hc
          simp only [Result.ok.injEq, reduceCtorEq, false_iff]
          rintro ⟨_, _, _, _, _, hbad⟩; exact hbad ⟨hc.1, hc.2.1.1, hc.2.1.2, hc.2.2⟩
        · rename_i hc
          refine iff_of_true rfl ⟨by omega, by omega, by omega, by omega, by omega, ?_⟩
          rintro ⟨hi, hd, he, hcov⟩; exact hc ⟨hi, ⟨hd, he⟩, hcov⟩
  · simp +decide [capability_eq, skillCapabilitySpec, OK, ERR]
  · simp only [capability_eq, skillCapabilitySpec, ERR]; split_ifs <;> simp <;> omega
  · simp only [capability_eq, skillCapabilitySpec, ERR]; split_ifs <;> simp <;> omega
  · simp +decide [capability_eq, skillCapabilitySpec, OK, ERR]

private theorem and_sub_zero {m k b : Std.U32} (hk : (k &&& b) = b) (h : (m &&& k) = 0#u32) :
    (m &&& b) = 0#u32 := by
  rw [UScalar.eq_equiv] at h hk ⊢
  simp only [UScalar.val_and] at h hk ⊢
  rw [← hk, ← Nat.and_assoc, h]; simp

/-- SPEC-023 T6 checks the combined mask and each individual forbidden bit. -/
theorem inert_file_mode_sound (m : Std.U32) :
    types.INERT_MODE_FORBIDDEN_MASK = 3675#u32 ∧
    (skills.check_inert_file_mode m = OK ↔ (m &&& 3675#u32) = 0#u32) ∧
    (skills.check_inert_file_mode m = ERR .UnsupportedExecutableSkill ↔
      (m &&& 3675#u32) ≠ 0#u32) ∧
    (∃ r, skills.check_inert_file_mode m = ok r) ∧
    (skills.check_inert_file_mode m = OK → ∀ b ∈ [2048#u32, 1024#u32, 512#u32, 64#u32, 16#u32,
      8#u32, 2#u32, 1#u32], (m &&& b) = 0#u32) ∧
    (∀ x ∈ [384#u32, 420#u32], skills.check_inert_file_mode x = OK) ∧
    (∀ b ∈ [2048#u32, 1024#u32, 512#u32, 64#u32, 16#u32, 8#u32, 2#u32, 1#u32],
      skills.check_inert_file_mode b = ERR .UnsupportedExecutableSkill) := by
  have heq : skills.check_inert_file_mode m =
      ok (if (m &&& 3675#u32) = 0#u32 then .Ok () else .Err .UnsupportedExecutableSkill) := by
    exact inert_eq m
  refine ⟨by simp [types.INERT_MODE_FORBIDDEN_MASK], ?_, ?_, ⟨_, heq⟩, ?_, ?_, ?_⟩
  · rw [heq]; by_cases hz : (m &&& 3675#u32) = 0#u32 <;> simp [hz]
  · rw [heq]; by_cases hz : (m &&& 3675#u32) = 0#u32 <;> simp [hz]
  · intro h b hb
    rw [heq] at h
    have hz : (m &&& 3675#u32) = 0#u32 := by by_contra hc; simp [hc] at h
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hb
    rcases hb with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
      exact and_sub_zero (by decide) hz
  all_goals simp +decide [inert_eq, inertFileModeSpec, OK, ERR]

end CuratorCore.Proofs
