import CuratorCore.CuratorCore

/-! FSPEC-001 decisions. Only the data types are shared with the extraction. -/
open Aeneas Aeneas.Std curator_core
namespace CuratorCore.SpecModel

abbrev Decision (α : Type) := core.result.Result α types.CoreError

/-! Source trust (024–026). The first failing check determines the diagnostic. -/
def admitSigAlgSpec (p : types.Posture) : types.SigAlg → Decision Unit
  | .SshEd25519 | .SkSshEd25519 => .Ok ()
  | .Unsigned => .Err .SignerNotAuthorized
  | .ReservedPq | .Unknown => .Err .SignerAlgUnsupported
  | .ClassicalWeak => match p with
    | .Hardened => .Err .SignerAlgUnsupported
    | .Permissive => .Ok ()

def tagCommitBindingSpec (isTag sigVerified targetMatches : Bool) : Decision Unit :=
  if !isTag then .Ok ()
  else if !sigVerified then .Err .SignerNotAuthorized
  else if targetMatches then .Ok () else .Err .TagCommitBindingMismatch

def thenCheck (firstCheck nextCheck : Decision Unit) : Decision Unit :=
  match firstCheck with
  | .Err e => .Err e
  | .Ok _ => nextCheck

def signaturesRequired (p : types.Posture) (required waiver : Bool) : Bool :=
  match p with | .Hardened => required || !waiver | .Permissive => required

def signedSpec (p : types.Posture) (configured listed : Bool) (alg : types.SigAlg)
    (verified tag target : Bool) : Decision Unit :=
  if configured then
    thenCheck (admitSigAlgSpec p alg)
      (if listed && verified then tagCommitBindingSpec tag verified target
       else .Err .SignerNotAuthorized)
  else .Err .SourceSignersMissing

def optionalAlg (p : types.Posture) (alg : types.SigAlg) : Decision Unit :=
  match alg with | .Unsigned => .Ok () | _ => admitSigAlgSpec p alg

def sourceTrustSpec (x : types.SourceTrustInput) : Decision Unit :=
  if !x.source_allowed then .Err .SourceNotAllowed
  else if signaturesRequired x.posture x.require_signers x.system_locked_waiver then
    signedSpec x.posture x.signer_configured x.signer_in_allowlist x.alg x.sig_verified
      x.is_tag x.tag_target_matches
  else thenCheck (optionalAlg x.posture x.alg) (tagCommitBindingSpec x.is_tag true x.tag_target_matches)

def sigAlgAdmitted (p : types.Posture) : types.SigAlg → Prop
  | .SshEd25519 | .SkSshEd25519 => True
  | .ClassicalWeak => p = .Permissive
  | .ReservedPq | .Unknown | .Unsigned => False

private theorem thenCheck_ok (x y : Decision Unit) :
    thenCheck x y = .Ok () ↔ x = .Ok () ∧ y = .Ok () := by
  cases x <;> simp [thenCheck]

private theorem tag_target (t m : Bool) :
    tagCommitBindingSpec t true m = .Ok () ↔ (t = true → m = true) := by
  cases t <;> cases m <;> simp [tagCommitBindingSpec]

private theorem signed_ok (p : types.Posture) (c l : Bool) (alg : types.SigAlg) (v t m : Bool) :
    signedSpec p c l alg v t m = .Ok () ↔
      (t = true → m = true) ∧ c = true ∧ sigAlgAdmitted p alg ∧ l = true ∧ v = true := by
  have algOk : admitSigAlgSpec p alg = .Ok () ↔ sigAlgAdmitted p alg := by
    cases p <;> cases alg <;> simp [admitSigAlgSpec, sigAlgAdmitted]
  cases c <;> cases l <;> cases v <;>
    simp [signedSpec, thenCheck_ok, algOk, tag_target, and_comm]

theorem source_ok (inp : types.SourceTrustInput) :
    sourceTrustSpec inp = .Ok () ↔
      inp.source_allowed = true ∧
      (inp.is_tag = true → inp.tag_target_matches = true) ∧
      (((inp.require_signers = true ∨ (inp.posture = .Hardened ∧ inp.system_locked_waiver = false)) →
        inp.signer_configured = true ∧ sigAlgAdmitted inp.posture inp.alg ∧
          inp.signer_in_allowlist = true ∧ inp.sig_verified = true) ∧
       (¬(inp.require_signers = true ∨ (inp.posture = .Hardened ∧ inp.system_locked_waiver = false)) →
        inp.alg = .Unsigned ∨ sigAlgAdmitted inp.posture inp.alg)) := by
  have optionalOk (p a) : optionalAlg p a = .Ok () ↔ a = .Unsigned ∨ sigAlgAdmitted p a := by
    cases p <;> cases a <;> simp [optionalAlg, admitSigAlgSpec, sigAlgAdmitted]
  cases hs : inp.source_allowed <;> cases hp : inp.posture <;> cases hr : inp.require_signers <;>
    cases hw : inp.system_locked_waiver <;>
    simp [sourceTrustSpec, hs, hp, hr, hw, signaturesRequired, signed_ok, thenCheck_ok, tag_target,
      optionalOk, and_comm]

/-! Publication (046–050). The physical preimage is checked again at commit. -/
open types (PublicationPhase)
def beginPubSpec (admitted preimage : Bool) : Decision PublicationPhase :=
  if !admitted then .Err .PublicationNotAdmitted
  else if preimage then .Ok .Staged else .Err .PublicationPreimageMismatch

def commitPubSpec (phase : PublicationPhase) (preimage : Bool) : Decision PublicationPhase :=
  match phase with
  | .Staged => if preimage then .Ok .Committed else .Err .PublicationPreimageMismatch
  | .Committed => .Ok .Committed
  | .Planned | .Recovered => .Err .PublicationNotAdmitted

def recoverPubSpec : PublicationPhase → PublicationPhase
  | .Committed => .Committed
  | _ => .Recovered

def beginStagedSpec (admitted preimage : Bool) : Decision homes_txn.StagedPublication :=
  if !admitted then .Err .PublicationNotAdmitted
  else if preimage then .Ok ⟨true, true⟩ else .Err .PublicationPreimageMismatch

def commitStagedSpec (t : homes_txn.StagedPublication) (physical : Bool) : Decision PublicationPhase :=
  if !t.admitted then .Err .PublicationNotAdmitted
  else if t.preimage_verified && physical then .Ok .Committed else .Err .PublicationPreimageMismatch

theorem staged_equivalence (a p physical : Bool) :
    (match beginStagedSpec a p with
     | .Ok t => commitStagedSpec t physical
     | .Err e => .Err e) =
    (match beginPubSpec a p with
     | .Ok phase => commitPubSpec phase physical
     | .Err e => .Err e) := by
  cases a <;> cases p <;> cases physical <;> rfl

inductive PubReachable : PublicationPhase → Prop where
  | planned : PubReachable .Planned
  | begin {a p q} : PubReachable .Planned → beginPubSpec a p = .Ok q → PubReachable q
  | commit {s p q} : PubReachable s → commitPubSpec s p = .Ok q → PubReachable q
  | recover {s} : PubReachable s → PubReachable (recoverPubSpec s)

/-- Newest event first. Keeping the inputs distinguishes a step in the actual history
    from the mere existence of some successful call to the staging function. -/
inductive PubEvent where
  | stage (admitted preimage : Bool)
  | publish (physical : Bool)
  | recover

inductive PubHistory : List PubEvent → PublicationPhase → Prop where
  | planned : PubHistory [] .Planned
  | begin {xs a p q} : PubHistory xs .Planned → beginPubSpec a p = .Ok q →
      PubHistory (.stage a p :: xs) q
  | commit {xs s p q} : PubHistory xs s → commitPubSpec s p = .Ok q →
      PubHistory (.publish p :: xs) q
  | recover {xs s} : PubHistory xs s → PubHistory (.recover :: xs) (recoverPubSpec s)

theorem PubReachable.history {s} (h : PubReachable s) : ∃ xs, PubHistory xs s := by
  induction h with
  | planned => exact ⟨[], .planned⟩
  | @begin a p q _ hb ih =>
    obtain ⟨xs, hx⟩ := ih
    exact ⟨_, .begin hx hb⟩
  | @commit s p q _ hc ih =>
    obtain ⟨xs, hx⟩ := ih
    exact ⟨_, .commit hx hc⟩
  | @recover s _ ih =>
    obtain ⟨xs, hx⟩ := ih
    exact ⟨_, .recover hx⟩

def historySafe (xs : List PubEvent) : PublicationPhase → Prop
  | .Planned => xs = []
  | .Staged => xs = [.stage true true]
  | .Committed => ∃ later : List PubEvent, xs = later ++ [PubEvent.publish true, .stage true true]
  | .Recovered => True

private theorem history_extend {xs : List PubEvent} (e : PubEvent)
    (h : historySafe xs .Committed) : historySafe (e :: xs) .Committed := by
  unfold historySafe at h ⊢
  obtain ⟨later, rfl⟩ := h
  exact ⟨e :: later, rfl⟩

theorem PubHistory.safe {xs s} (h : PubHistory xs s) : historySafe xs s := by
  induction h with
  | planned => rfl
  | @begin xs a p q _ hb ih =>
    cases a <;> cases p <;> simp [beginPubSpec] at hb
    subst q
    exact congrArg (List.cons (PubEvent.stage true true)) ih
  | @commit xs s p q _ hc ih =>
    cases s with
    | Planned => simp [commitPubSpec] at hc
    | Recovered => simp [commitPubSpec] at hc
    | Staged =>
      cases p <;> simp [commitPubSpec] at hc
      subst q
      unfold historySafe
      exact ⟨[], congrArg (List.cons (PubEvent.publish true)) ih⟩
    | Committed =>
      simp [commitPubSpec] at hc
      subst q
      exact history_extend _ ih
  | @recover xs s _ ih =>
    cases s with
    | Committed => exact history_extend _ ih
    | Planned => exact True.intro
    | Staged => exact True.intro
    | Recovered => exact True.intro

theorem PubReachable.authorized (h : PubReachable .Committed) :
    ∃ (later : List PubEvent) (a p : Bool), PubHistory (later ++ [PubEvent.publish true, .stage a p]) .Committed ∧
      beginPubSpec a p = .Ok .Staged ∧ a = true ∧ p = true := by
  obtain ⟨xs, hx⟩ := h.history
  have hs := hx.safe
  unfold historySafe at hs
  obtain ⟨later, he⟩ := hs
  exact ⟨later, true, true, he ▸ hx, rfl, rfl, rfl⟩

theorem recover_safe (s : PublicationPhase) :
    recoverPubSpec (recoverPubSpec s) = recoverPubSpec s ∧
    (recoverPubSpec s = .Committed ↔ s = .Committed) := by
  cases s <;> simp [recoverPubSpec]

/-! Skill runtime (058–063). Masks are closed even when the selected bit is known. -/
def skillSupportMaskValid (bits : Std.U32) : Bool := decide (bits.val ≤ 7)
def skillCapSetValid (decl enf : Std.U32) : Bool := decide (decl.val ≤ 0x1F ∧ enf.val ≤ 0x1F)

theorem support_valid_iff (bits : Std.U32) :
    skillSupportMaskValid bits = true ↔ bits ≤ 7#u32 := by
  simp only [skillSupportMaskValid, decide_eq_true_eq, UScalar.le_equiv,
    show (7#u32 : Std.U32).val = 7 by decide]

theorem cap_valid_iff (decl enf : Std.U32) :
    skillCapSetValid decl enf = true ↔ decl ≤ 0x1F#u32 ∧ enf ≤ 0x1F#u32 := by
  simp only [skillCapSetValid, decide_eq_true_eq, UScalar.le_equiv,
    show (0x1F#u32 : Std.U32).val = 31 by decide]

def supportMaskSpec (bits : Std.U32) : Decision skills.SkillSupportMask :=
  if skillSupportMaskValid bits then .Ok ⟨bits⟩ else .Err .EvidenceUnavailable
def supportBitsSpec (m : skills.SkillSupportMask) : Std.U32 := m.bits
def capSetSpec (d e : Std.U32) : Decision skills.SkillCapabilitySet :=
  if skillCapSetValid d e then .Ok ⟨d, e⟩ else .Err .SkillCapabilityDenied

def supBit : types.SkillRuntimeMode → Std.U32
  | .Inert => 0#u32 | .ScriptV1 => 1#u32 | .BuildGoV1 => 2#u32 | .BuildCargoV1 => 4#u32

def skillAdmissionSpec (m : types.SkillRuntimeMode) (h : types.ObservationKind)
    (a : Std.U32) (sv : Bool) : Decision Unit :=
  match m with
  | .Inert => .Ok ()
  | _ => match h with
    | .Unavailable => .Err .EvidenceUnavailable
    | .Absent => .Err .UnsupportedExecutableSkill
    | .Present =>
      if !skillSupportMaskValid a then .Err .EvidenceUnavailable
      else if (a &&& supBit m) = 0#u32 then .Err .UnsupportedExecutableSkill
      else if sv then .Ok () else .Err .SignerNotAuthorized

def capsCovered (s : skills.SkillCapabilitySet) : Prop :=
  ((s.declared &&& 1#u32) ≠ 0#u32 ∨ (s.enforceable &&& 1#u32) ≠ 0#u32) ∧
  ((s.declared &&& 2#u32) ≠ 0#u32 ∨ (s.enforceable &&& 2#u32) ≠ 0#u32) ∧
  ((s.declared &&& 4#u32) ≠ 0#u32 ∨ (s.enforceable &&& 4#u32) ≠ 0#u32) ∧
  ((s.declared &&& 8#u32) ≠ 0#u32 ∨ (s.enforceable &&& 8#u32) ≠ 0#u32) ∧
  ((s.declared &&& 16#u32) ≠ 0#u32 ∨ (s.enforceable &&& 16#u32) ≠ 0#u32)

instance (s : skills.SkillCapabilitySet) : Decidable (capsCovered s) := by
  unfold capsCovered; infer_instance

def skillCapabilitySpec (s : skills.SkillCapabilitySet) (q : types.SkillExecRequest) : Decision Unit :=
  if ¬ (1 ≤ q.timeout_seconds.val ∧ q.timeout_seconds.val ≤ 300) then .Err .ProviderTimeoutOutOfBounds
  else if q.timeout_seconds.val ≥ q.provider_timeout_seconds.val ∨
      q.max_output_bytes.val = 0 ∨ q.max_output_bytes.val > 0x0002_0000 then .Err .SkillExecBoundsExceeded
  else if q.isolated = true ∧ skillCapSetValid s.declared s.enforceable = true ∧ capsCovered s
    then .Ok () else .Err .SkillCapabilityDenied

def inertFileModeSpec (mode : Std.U32) : Decision Unit :=
  if (mode &&& 0x0E5B#u32) = 0#u32 then .Ok () else .Err .UnsupportedExecutableSkill

/-! Path walks (037–038). An error terminates the walk before any remaining step. -/
def pathStep (cap d : Nat) (k : types.PathStepKind) : Decision Nat :=
  if cap < d then .Err .PathDepthExceeded
  else match k with
    | .Normal => if d < cap then .Ok (d + 1) else .Err .PathDepthExceeded
    | .Dot => .Ok d
    | .DotDot => if d = 0 then .Err .PathEscapeRefused else .Ok (d - 1)
    | .Absolute => .Err .PathEscapeRefused
    | .ForbiddenByte => .Err .PathInvalidComponent

def pathWalk (cap d : Nat) : List types.PathStepKind → Decision Nat
  | [] => .Ok d
  | k :: ks => match pathStep cap d k with
    | .Ok n => pathWalk cap n ks
    | .Err e => .Err e

private theorem walk_append (cap d : Nat) (xs ys : List types.PathStepKind) :
    pathWalk cap d (xs ++ ys) =
      match pathWalk cap d xs with
      | .Ok n => pathWalk cap n ys
      | .Err e => .Err e := by
  induction xs generalizing d with
  | nil => rfl
  | cons k ks ih => cases h : pathStep cap d k <;> simp [pathWalk, h, ih]

private theorem walk_bound (cap d : Nat) (xs : List types.PathStepKind) (n : Nat)
    (hd : d ≤ cap) (h : pathWalk cap d xs = .Ok n) : n ≤ cap := by
  induction xs generalizing d with
  | nil => simp [pathWalk] at h; omega
  | cons k ks ih =>
    cases hs : pathStep cap d k with
    | Err e => simp [pathWalk, hs] at h
    | Ok m =>
      refine ih m ?_ (by simpa [pathWalk, hs] using h)
      cases k <;> simp only [pathStep, Nat.not_lt.mpr hd, ↓reduceIte] at hs
      · split at hs <;> simp at hs; omega
      · simp at hs; omega
      · split at hs <;> simp at hs; omega
      · simp at hs
      · simp at hs

def WalkInvariant (cap : Nat) : Prop :=
  (∀ d (xs ys : List types.PathStepKind) n, d ≤ cap → pathWalk cap d (xs ++ ys) = .Ok n →
    n ≤ cap ∧ ∃ m, pathWalk cap d xs = .Ok m ∧ m ≤ cap ∧ pathWalk cap m ys = .Ok n) ∧
  (∀ d (xs ys : List types.PathStepKind) e, pathWalk cap d xs = .Err e → pathWalk cap d (xs ++ ys) = .Err e) ∧
  (0 < cap → pathWalk cap (cap - 1) [.Normal] = .Ok cap) ∧
  pathWalk cap cap [.Dot] = .Ok cap ∧
  pathWalk cap cap [.Normal] = .Err .PathDepthExceeded ∧
  pathWalk cap (cap + 1) [.DotDot] = .Err .PathDepthExceeded

theorem walk_safe (cap : Nat) : WalkInvariant cap := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro d xs ys n hd h
    refine ⟨walk_bound cap d _ n hd h, ?_⟩
    rw [walk_append] at h
    cases hx : pathWalk cap d xs with
    | Err e => simp [hx] at h
    | Ok m => exact ⟨m, rfl, walk_bound cap d xs m hd hx, by simpa [hx] using h⟩
  · intro d xs ys e h; rw [walk_append, h]
  · intro h
    simp [pathWalk, pathStep, show cap - 1 < cap by omega, show ¬ cap < cap - 1 by omega,
      show cap - 1 + 1 = cap by omega]
  all_goals simp [pathWalk, pathStep]

end CuratorCore.SpecModel
