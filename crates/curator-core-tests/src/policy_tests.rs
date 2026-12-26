use crate::common::*;
use curator_core::*;
use proptest::prelude::*;

// Claim (B11 regression): a legacy schema_version 1 permissive user file does
// not bypass a present hardened system policy, locked or not.
#[test]
fn b11_schema_v1_cannot_bypass_hardened_system() {
    for locked in BOOLS {
        assert_eq!(
            effective_posture(
                Posture::Permissive,
                SCHEMA_V1,
                true,
                Posture::Hardened,
                locked
            ),
            Posture::Hardened
        );
    }
}

// Claim: effective_posture exhaustive table over closed inputs (schema fixed):
// hardened system floor wins, a locked system posture wins, otherwise the user
// posture applies. A locked permissive system policy overrides a hardened user.
#[test]
fn effective_posture_table() {
    for user in POSTURES {
        for present in BOOLS {
            for system in POSTURES {
                for locked in BOOLS {
                    let expected = if present && system == Posture::Hardened {
                        Posture::Hardened
                    } else if present && locked {
                        system
                    } else {
                        user
                    };
                    assert_eq!(
                        effective_posture(user, SCHEMA_V12, present, system, locked),
                        expected,
                        "{user:?} {present} {system:?} {locked}"
                    );
                }
            }
        }
    }
}

// Claim: an absent system policy never changes the user posture, even when the
// unused system fields claim hardened + locked (positive control for the floor).
#[test]
fn absent_system_keeps_user_posture() {
    for user in POSTURES {
        assert_eq!(
            effective_posture(user, SCHEMA_V1, false, Posture::Hardened, true),
            user
        );
    }
}

// Claim (B10): the system policy gate, exhaustive. Only a proven absence reads
// as Ok(Absent); Unavailable and untrusted (non-root or group/world-writable)
// files close as policy_path_untrusted; a trusted file is Ok(Trusted).
#[test]
fn b10_system_policy_gate_table() {
    for root in BOOLS {
        for writable in BOOLS {
            assert_eq!(
                system_policy_gate(ObservationKind::Absent, root, writable),
                Ok(SystemPolicyDecision::Absent)
            );
            assert_eq!(
                system_policy_gate(ObservationKind::Unavailable, root, writable),
                Err(CoreError::PolicyPathUntrusted)
            );
            let present = system_policy_gate(ObservationKind::Present, root, writable);
            if root && !writable {
                assert_eq!(present, Ok(SystemPolicyDecision::Trusted));
            } else {
                assert_eq!(present, Err(CoreError::PolicyPathUntrusted));
            }
        }
    }
    assert_eq!(
        core_error_verdict_kind(CoreError::PolicyPathUntrusted),
        VerdictKind::Close
    );
}

// Claim (B10): hardened posture refuses an env override of the system policy
// path; permissive posture and the no-override case pass.
#[test]
fn b10_system_path_override_table() {
    assert_eq!(
        evaluate_system_path_override(Posture::Hardened, true),
        Err(CoreError::PolicyPathUntrusted)
    );
    assert_eq!(
        evaluate_system_path_override(Posture::Hardened, false),
        Ok(())
    );
    assert_eq!(
        evaluate_system_path_override(Posture::Permissive, true),
        Ok(())
    );
    assert_eq!(
        evaluate_system_path_override(Posture::Permissive, false),
        Ok(())
    );
}

// Claim: a locked key refuses any value other than the system value; unlocked
// keys accept anything.
#[test]
fn locked_override_table() {
    assert_eq!(
        evaluate_locked_override(true, false),
        Err(CoreError::LockedBySystem)
    );
    assert_eq!(evaluate_locked_override(true, true), Ok(()));
    assert_eq!(evaluate_locked_override(false, false), Ok(()));
    assert_eq!(evaluate_locked_override(false, true), Ok(()));
}

// Claim (B11 + DIR-241): require_source_signers, exhaustive 2x2x2x2. Hardened
// rejects explicit false without waiver, admits Ok(false) strictly with
// explicit_present && !explicit_value && system_locked_waiver, and otherwise
// forces true; permissive yields explicit_present && explicit_value.
#[test]
fn b11_require_signers_table() {
    for posture in POSTURES {
        for present in BOOLS {
            for value in BOOLS {
                for waiver in BOOLS {
                    let expected = match posture {
                        Posture::Hardened if present && !value => {
                            if waiver { Ok(false) } else { Err(CoreError::HardenedFloorViolation) }
                        }
                        Posture::Hardened => Ok(true),
                        Posture::Permissive => Ok(present && value),
                    };
                    assert_eq!(
                        evaluate_require_signers(posture, present, value, waiver),
                        expected,
                        "{posture:?} {present} {value} {waiver}"
                    );
                }
            }
        }
    }
}

// Claim (B12): hardened refuses HALIGWARD_*_PROVIDER overrides as Refuse;
// permissive and no-override pass.
#[test]
fn b12_provider_env_override_table() {
    assert_eq!(
        evaluate_provider_env_override(Posture::Hardened, true),
        Err(CoreError::ProviderEnvOverrideRefused)
    );
    assert_eq!(
        evaluate_provider_env_override(Posture::Hardened, false),
        Ok(())
    );
    assert_eq!(
        evaluate_provider_env_override(Posture::Permissive, true),
        Ok(())
    );
    assert_eq!(
        evaluate_provider_env_override(Posture::Permissive, false),
        Ok(())
    );
    assert_eq!(
        core_error_verdict_kind(CoreError::ProviderEnvOverrideRefused),
        VerdictKind::Refuse
    );
}

// Claim (B12): the response cap boundary is inclusive at 1 MiB, one byte more
// closes, and any truncation closes even for an empty response.
#[test]
fn b12_provider_response_cap_boundaries() {
    assert_eq!(evaluate_provider_response_cap(0, false), Ok(()));
    assert_eq!(evaluate_provider_response_cap(0x0010_0000, false), Ok(()));
    assert_eq!(
        evaluate_provider_response_cap(0x0010_0001, false),
        Err(CoreError::ProviderResponseOverflow)
    );
    assert_eq!(
        evaluate_provider_response_cap(0, true),
        Err(CoreError::ProviderResponseOverflow)
    );
    assert_eq!(
        evaluate_provider_response_cap(u64::MAX, false),
        Err(CoreError::ProviderResponseOverflow)
    );
    assert_eq!(
        core_error_verdict_kind(CoreError::ProviderResponseOverflow),
        VerdictKind::Close
    );
}

// Claim: startup verification, exhaustive 2x2x3. Unavailable always closes;
// Absent closes only under hardened; Present passes iff verified.
#[test]
fn startup_verification_table() {
    for posture in POSTURES {
        for verified in BOOLS {
            assert_eq!(
                evaluate_startup_verification(posture, verified, ObservationKind::Unavailable),
                Err(CoreError::EvidenceUnavailable)
            );
            let absent = evaluate_startup_verification(posture, verified, ObservationKind::Absent);
            if posture == Posture::Hardened {
                assert_eq!(absent, Err(CoreError::EvidenceUnavailable));
            } else {
                assert_eq!(absent, Ok(()));
            }
            let present =
                evaluate_startup_verification(posture, verified, ObservationKind::Present);
            if verified {
                assert_eq!(present, Ok(()));
            } else {
                assert_eq!(present, Err(CoreError::StartupVerificationFailed));
            }
        }
    }
}

// Claim: an unsupported credential authority is refused; a supported one passes.
#[test]
fn env_authority() {
    assert_eq!(evaluate_env_authority(true), Ok(()));
    assert_eq!(
        evaluate_env_authority(false),
        Err(CoreError::CredentialAuthorityUnsupported)
    );
}

proptest! {
    // Claim (B11): the user schema version never influences the effective
    // posture, for every u16 schema and every closed input.
    #[test]
    fn effective_posture_ignores_user_schema(
        user in any_posture(),
        s1 in any::<u16>(),
        s2 in any::<u16>(),
        present in any::<bool>(),
        system in any_posture(),
        locked in any::<bool>(),
    ) {
        prop_assert_eq!(
            effective_posture(user, s1, present, system, locked),
            effective_posture(user, s2, present, system, locked)
        );
    }

    // Claim: a present hardened system policy always yields hardened.
    #[test]
    fn hardened_system_is_a_floor(user in any_posture(), schema in any::<u16>(), locked in any::<bool>()) {
        prop_assert_eq!(
            effective_posture(user, schema, true, Posture::Hardened, locked),
            Posture::Hardened
        );
    }

    // Claim (B11 + DIR-241): hardened yields require_source_signers = false ONLY
    // when explicit_present && !explicit_value && system_locked_waiver.
    #[test]
    fn hardened_never_drops_signers(present in any::<bool>(), value in any::<bool>(), waiver in any::<bool>()) {
        let res = evaluate_require_signers(Posture::Hardened, present, value, waiver);
        prop_assert_eq!(res == Ok(false), present && !value && waiver);
        if !waiver {
            prop_assert_ne!(res, Ok(false));
        }
    }

    // Claim (B12): the cap passes iff bytes <= 1 MiB and not truncated.
    #[test]
    fn response_cap_oracle(bytes in any::<u64>(), truncated in any::<bool>()) {
        let ok = bytes <= 1_048_576 && !truncated;
        prop_assert_eq!(evaluate_provider_response_cap(bytes, truncated).is_ok(), ok);
    }
}
