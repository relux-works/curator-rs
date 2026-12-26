use crate::common::*;
use curator_core::*;
use proptest::prelude::*;

// Claim: algorithm admission, exhaustive 2x5. Ed25519 variants pass under both
// postures; reserved PQ and unknown close under both postures; weak classical
// passes only under permissive.
#[test]
fn sig_algorithm_table() {
    for posture in POSTURES {
        assert_eq!(admit_sig_algorithm(posture, SigAlg::SshEd25519), Ok(()));
        assert_eq!(admit_sig_algorithm(posture, SigAlg::SkSshEd25519), Ok(()));
        for alg in [SigAlg::ReservedPq, SigAlg::Unknown] {
            assert_eq!(
                admit_sig_algorithm(posture, alg),
                Err(CoreError::SignerAlgUnsupported),
                "{posture:?} {alg:?}"
            );
        }
    }
    assert_eq!(
        admit_sig_algorithm(Posture::Permissive, SigAlg::ClassicalWeak),
        Ok(())
    );
    assert_eq!(
        admit_sig_algorithm(Posture::Hardened, SigAlg::ClassicalWeak),
        Err(CoreError::SignerAlgUnsupported)
    );
    assert_eq!(
        core_error_verdict_kind(CoreError::SignerAlgUnsupported),
        VerdictKind::Close
    );
}

// Claim (B14): tag binding, exhaustive 2x2x2. Commits pass; an unverified tag
// is not authorized; a verified tag whose target differs from the selected
// commit is refused as tag_commit_binding_mismatch.
#[test]
fn b14_tag_commit_binding_table() {
    for verified in BOOLS {
        for matches in BOOLS {
            assert_eq!(check_tag_commit_binding(false, verified, matches), Ok(()));
        }
    }
    for matches in BOOLS {
        assert_eq!(
            check_tag_commit_binding(true, false, matches),
            Err(CoreError::SignerNotAuthorized)
        );
    }
    assert_eq!(
        check_tag_commit_binding(true, true, false),
        Err(CoreError::TagCommitBindingMismatch)
    );
    assert_eq!(check_tag_commit_binding(true, true, true), Ok(()));
}

/// `evaluate_source_trust` arguments in declaration order.
type TrustInput = (Posture, bool, bool, bool, bool, SigAlg, bool, bool, bool);

/// Fully trusted hardened inputs (positive control).
fn good() -> TrustInput {
    (
        Posture::Hardened,
        true,
        true,
        true,
        true,
        SigAlg::SshEd25519,
        true,
        true,
        true,
    )
}

fn eval_waived(i: TrustInput, waiver: bool) -> Result<(), CoreError> {
    evaluate_source_trust(SourceTrustInput {
        posture: i.0,
        source_allowed: i.1,
        require_signers: i.2,
        system_locked_waiver: waiver,
        signer_configured: i.3,
        signer_in_allowlist: i.4,
        alg: i.5,
        sig_verified: i.6,
        is_tag: i.7,
        tag_target_matches: i.8,
    })
}
fn eval(i: TrustInput) -> Result<(), CoreError> { eval_waived(i, false) }

// Claim: the fully trusted input passes, and each single fault yields its own
// specific error under hardened posture.
#[test]
fn source_trust_single_faults() {
    assert_eq!(eval(good()), Ok(()));
    let mut i = good();
    i.1 = false;
    assert_eq!(eval(i), Err(CoreError::SourceNotAllowed));
    let mut i = good();
    i.3 = false;
    assert_eq!(eval(i), Err(CoreError::SourceSignersMissing));
    let mut i = good();
    i.4 = false;
    assert_eq!(eval(i), Err(CoreError::SignerNotAuthorized));
    let mut i = good();
    i.5 = SigAlg::ReservedPq;
    assert_eq!(eval(i), Err(CoreError::SignerAlgUnsupported));
    let mut i = good();
    i.6 = false;
    assert_eq!(eval(i), Err(CoreError::SignerNotAuthorized));
    let mut i = good();
    i.8 = false;
    assert_eq!(eval(i), Err(CoreError::TagCommitBindingMismatch));
}

// Claim (B11/B14 + DIR-241): hardened posture requires signers without waiver,
// and with waiver admits unsigned allowed sources while still refusing
// disallowed sources, mismatched tags, weak/PQ/unknown algs, and independently
// required signers.
#[test]
fn hardened_forces_signers() {
    let mut i = good();
    i.2 = false;
    i.3 = false;
    assert_eq!(eval(i), Err(CoreError::SourceSignersMissing));
    let waived_unsigned = (Posture::Hardened, true, false, false, false, SigAlg::Unsigned, false, false, false);
    assert_eq!(eval_waived(waived_unsigned, true), Ok(()));
    assert_eq!(eval_waived((Posture::Hardened, false, false, false, false, SigAlg::Unsigned, false, false, false), true), Err(CoreError::SourceNotAllowed));
    assert_eq!(eval_waived((Posture::Hardened, true, false, false, false, SigAlg::ClassicalWeak, false, false, false), true), Err(CoreError::SignerAlgUnsupported));
    assert_eq!(eval_waived((Posture::Hardened, true, false, false, false, SigAlg::ReservedPq, false, false, false), true), Err(CoreError::SignerAlgUnsupported));
    assert_eq!(eval_waived((Posture::Hardened, true, false, false, false, SigAlg::Unknown, false, false, false), true), Err(CoreError::SignerAlgUnsupported));
    assert_eq!(eval_waived((Posture::Hardened, true, false, false, false, SigAlg::Unsigned, false, true, false), true), Err(CoreError::TagCommitBindingMismatch));
    assert_eq!(eval_waived((Posture::Hardened, true, true, false, false, SigAlg::Unsigned, false, false, false), true), Err(CoreError::SourceSignersMissing));
    assert_eq!(eval_waived((Posture::Hardened, true, true, true, true, SigAlg::Unsigned, false, false, false), true), Err(CoreError::SignerNotAuthorized));
}

// Claim: permissive posture without required signers admits an unsigned
// allowed commit, but still refuses a tag whose target differs from the commit.
#[test]
fn permissive_unsigned_paths() {
    let i = (
        Posture::Permissive,
        true,
        false,
        false,
        false,
        SigAlg::Unsigned,
        false,
        false,
        false,
    );
    assert_eq!(eval(i), Ok(()));
    // ReservedPQ and Unknown ALWAYS fail closed even under Permissive + !require_signers!
    for bad in [SigAlg::ReservedPq, SigAlg::Unknown] {
        let mut supplied = i;
        supplied.5 = bad;
        assert_eq!(eval(supplied), Err(CoreError::SignerAlgUnsupported));
    }
    let tag = (
        Posture::Permissive,
        true,
        false,
        false,
        false,
        SigAlg::Unsigned,
        false,
        true,
        false,
    );
    assert_eq!(eval(tag), Err(CoreError::TagCommitBindingMismatch));
    let tag_ok = (
        Posture::Permissive,
        true,
        false,
        false,
        false,
        SigAlg::Unsigned,
        false,
        true,
        true,
    );
    assert_eq!(eval(tag_ok), Ok(()));
}

proptest! {
    // Claim: an admitted hardened source satisfies all non-waived requirements,
    // and even under waiver preserves source_allowed, tag binding, and algorithm floors.
    #[test]
    fn hardened_admission_implies_all_requirements(
        allowed in any::<bool>(), req in any::<bool>(), waiver in any::<bool>(), conf in any::<bool>(),
        allow in any::<bool>(), alg in any_sig_alg(), ver in any::<bool>(),
        tag in any::<bool>(), tgt in any::<bool>(),
    ) {
        if eval_waived((Posture::Hardened, allowed, req, conf, allow, alg, ver, tag, tgt), waiver).is_ok() {
            prop_assert!(allowed);
            prop_assert!(!tag || tgt);
            prop_assert!(!matches!(alg, SigAlg::ClassicalWeak | SigAlg::ReservedPq | SigAlg::Unknown));
            if req || !waiver {
                prop_assert!(conf && allow && ver);
                prop_assert!(matches!(alg, SigAlg::SshEd25519 | SigAlg::SkSshEd25519));
            }
        }
    }

    // Claim: a disallowed source is refused first, for every other input.
    #[test]
    fn disallowed_source_always_refused(
        posture in any_posture(), req in any::<bool>(), conf in any::<bool>(),
        allow in any::<bool>(), alg in any_sig_alg(), ver in any::<bool>(),
        tag in any::<bool>(), tgt in any::<bool>(),
    ) {
        prop_assert_eq!(
            eval((posture, false, req, conf, allow, alg, ver, tag, tgt)),
            Err(CoreError::SourceNotAllowed)
        );
    }

    // Claim: a tag with a mismatched target is never admitted under any posture
    // or signer configuration.
    #[test]
    fn mismatched_tag_never_admitted(
        posture in any_posture(), allowed in any::<bool>(), req in any::<bool>(),
        conf in any::<bool>(), allow in any::<bool>(), alg in any_sig_alg(), ver in any::<bool>(),
    ) {
        prop_assert!(eval((posture, allowed, req, conf, allow, alg, ver, true, false)).is_err());
    }

    // Claim: reserved PQ and unknown algorithms are never admitted when
    // signers are required, with no classical fallback.
    #[test]
    fn unsupported_alg_never_admitted_when_signed(
        posture in any_posture(), conf in any::<bool>(), allow in any::<bool>(),
        ver in any::<bool>(), tag in any::<bool>(), tgt in any::<bool>(), pq in any::<bool>(),
    ) {
        let alg = if pq { SigAlg::ReservedPq } else { SigAlg::Unknown };
        prop_assert!(eval((posture, true, true, conf, allow, alg, ver, tag, tgt)).is_err());
    }
}
