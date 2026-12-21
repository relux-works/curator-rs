use crate::common::*;
use curator_core::*;
use proptest::prelude::*;

fn close(e: CoreError) -> Verdict {
    Verdict::Close(core_error_code(e))
}

// Claim: ALL_ERRORS lists every CoreError variant exactly once (the exhaustive
// `error_index` match keeps the catalog closed at compile time).
#[test]
fn error_catalog_is_complete_and_ordered() {
    for (i, e) in ALL_ERRORS.iter().enumerate() {
        assert_eq!(error_index(*e), i, "{e:?}");
    }
}

// Claim: every error has a non-zero wire code distinct from the admit code and
// from every other error's code.
#[test]
fn error_codes_are_unique_and_nonzero() {
    for (i, a) in ALL_ERRORS.iter().enumerate() {
        assert_ne!(core_error_code(*a), VERDICT_ADMIT_CODE, "{a:?}");
        for b in ALL_ERRORS.iter().skip(i + 1) {
            assert_ne!(core_error_code(*a), core_error_code(*b), "{a:?} vs {b:?}");
        }
    }
}

// Claim: the Close set is exactly the evidence/budget/crypto/trust codes named
// as `Close` in SPEC-021 §4 and SPEC-022 §4 (plus evidence_unavailable); every
// other code, including all spec-listed `Refuse` codes, is Refuse. No error
// maps to Admit.
#[test]
fn error_classification_matches_spec() {
    let close_set = [
        CoreError::PolicyPathUntrusted,
        CoreError::ConfigUnavailable,
        CoreError::ConfigPreimageChanged,
        CoreError::SignerAlgUnsupported,
        CoreError::ClosureBudgetExceeded,
        CoreError::ProviderResponseOverflow,
        CoreError::EvidenceUnavailable,
    ];
    for e in ALL_ERRORS {
        let expected = if close_set.contains(&e) {
            VerdictKind::Close
        } else {
            VerdictKind::Refuse
        };
        assert_eq!(core_error_verdict_kind(e), expected, "{e:?}");
        assert!(!verdict_permits_effect(verdict_from_error(e)), "{e:?}");
    }
    let spec_refuse = [
        CoreError::UnsupportedExecutableSkill,
        CoreError::UnsupportedHarness,
        CoreError::NonRootWeightsForbidden,
        CoreError::TagCommitBindingMismatch,
        CoreError::ProviderEnvOverrideRefused,
        CoreError::InvalidSourceIdentity,
        CoreError::AmbiguousKnobAddress,
        CoreError::UnknownKnob,
        CoreError::InvalidKnobValue,
        CoreError::DuplicateArgument,
        CoreError::LockedBySystem,
        CoreError::HardenedFloorViolation,
    ];
    for e in spec_refuse {
        assert_eq!(core_error_verdict_kind(e), VerdictKind::Refuse, "{e:?}");
    }
}

// Claim (SPEC-023 §4): the two new skill-runtime errors are Refuse verdicts with the
// pinned wire codes 0x0509 and 0x050A.
#[test]
fn skill_runtime_codes_pinned() {
    for (e, code) in [
        (CoreError::SkillCapabilityDenied, 0x0509),
        (CoreError::SkillExecBoundsExceeded, 0x050A),
    ] {
        assert_eq!(verdict_from_error(e), Verdict::Refuse(code), "{e:?}");
    }
}

// Claim: the lattice ranks Admit < Close < Refuse.
#[test]
fn rank_order() {
    assert!(verdict_rank(VerdictKind::Admit) < verdict_rank(VerdictKind::Close));
    assert!(verdict_rank(VerdictKind::Close) < verdict_rank(VerdictKind::Refuse));
}

// Claim: only Admit permits an effect (exhaustive over kinds).
#[test]
fn only_admit_permits_effect() {
    assert!(verdict_permits_effect(verdict_admit()));
    assert!(!verdict_permits_effect(Verdict::Close(0)));
    assert!(!verdict_permits_effect(Verdict::Refuse(0)));
}

// Claim: Ok maps to the canonical admit; Err maps to the error's own verdict.
#[test]
fn verdict_from_result_maps_both_arms() {
    assert_eq!(verdict_from_result(Ok(())), verdict_admit());
    for e in ALL_ERRORS {
        assert_eq!(verdict_from_result(Err(e)), verdict_from_error(e));
    }
}

// Claim: require_observation, exhaustive table. Present admits; Unavailable
// closes even when absence is tolerated; Absent closes only when mandatory.
#[test]
fn require_observation_table() {
    let unavailable = close(CoreError::EvidenceUnavailable);
    for missing_is_close in BOOLS {
        assert_eq!(
            require_observation(ObservationKind::Present, missing_is_close),
            verdict_admit()
        );
        assert_eq!(
            require_observation(ObservationKind::Unavailable, missing_is_close),
            unavailable
        );
    }
    assert_eq!(
        require_observation(ObservationKind::Absent, true),
        unavailable
    );
    assert_eq!(
        require_observation(ObservationKind::Absent, false),
        verdict_admit()
    );
}

// Claim: two mandatory observations admit iff both are Present; otherwise the
// result closes (never refuses, never admits). Exhaustive over 3x3.
#[test]
fn require_two_observations_table() {
    for a in OBSERVATIONS {
        for b in OBSERVATIONS {
            let v = require_two_observations(a, b);
            let both = a == ObservationKind::Present && b == ObservationKind::Present;
            if both {
                assert_eq!(v, verdict_admit(), "{a:?} {b:?}");
            } else {
                assert_eq!(v, close(CoreError::EvidenceUnavailable), "{a:?} {b:?}");
            }
        }
    }
}

proptest! {
    // Claim: Refuse absorbs any right or left operand.
    #[test]
    fn refuse_absorbs(e in any_error(), v in any_verdict()) {
        let r = Verdict::Refuse(core_error_code(e));
        prop_assert_eq!(verdict_kind(combine_verdict(r, v)), VerdictKind::Refuse);
        prop_assert_eq!(verdict_kind(combine_verdict(v, r)), VerdictKind::Refuse);
    }

    // Claim: Close dominates Admit on both sides, and combining with Close
    // never yields Admit (no caller can convert Close into Admit).
    #[test]
    fn close_never_becomes_admit(v in any_verdict()) {
        let c = close(CoreError::EvidenceUnavailable);
        prop_assert_ne!(verdict_kind(combine_verdict(c, v)), VerdictKind::Admit);
        prop_assert_ne!(verdict_kind(combine_verdict(v, c)), VerdictKind::Admit);
        if verdict_kind(v) == VerdictKind::Admit {
            prop_assert_eq!(combine_verdict(c, v), c);
            prop_assert_eq!(combine_verdict(v, c), c);
        }
    }

    // Claim: Admit is an unconditional two-sided identity on ALL verdicts.
    #[test]
    fn admit_is_identity(v in any_verdict()) {
        prop_assert_eq!(combine_verdict(verdict_admit(), v), v);
        prop_assert_eq!(combine_verdict(v, verdict_admit()), v);
    }

    // Claim: combination is associative on arbitrary verdicts (codes included).
    #[test]
    fn combine_is_associative(a in any_verdict(), b in any_verdict(), c in any_verdict()) {
        prop_assert_eq!(
            combine_verdict(combine_verdict(a, b), c),
            combine_verdict(a, combine_verdict(b, c))
        );
    }

    // Claim: the resulting kind is commutative, idempotent, the maximum rank of
    // the operands, and the result is always one of the operands.
    #[test]
    fn combine_kind_is_max(a in any_verdict(), b in any_verdict()) {
        let ab = combine_verdict(a, b);
        prop_assert_eq!(verdict_kind(ab), verdict_kind(combine_verdict(b, a)));
        prop_assert_eq!(combine_verdict(a, a), a);
        prop_assert_eq!(
            verdict_rank(verdict_kind(ab)),
            verdict_rank(verdict_kind(a)).max(verdict_rank(verdict_kind(b)))
        );
        prop_assert!(ab == a || ab == b);
    }

    // Claim: a single observation admits iff Present, or Absent while absence
    // is tolerated; Unavailable never admits.
    #[test]
    fn observation_admission_oracle(obs in any_observation(), missing_is_close in any::<bool>()) {
        let admits = obs == ObservationKind::Present
            || (obs == ObservationKind::Absent && !missing_is_close);
        prop_assert_eq!(verdict_permits_effect(require_observation(obs, missing_is_close)), admits);
    }

    // Claim: a combination permits an effect iff both operands do.
    #[test]
    fn combine_permits_iff_both(a in any_verdict(), b in any_verdict()) {
        prop_assert_eq!(
            verdict_permits_effect(combine_verdict(a, b)),
            verdict_permits_effect(a) && verdict_permits_effect(b)
        );
    }
}
