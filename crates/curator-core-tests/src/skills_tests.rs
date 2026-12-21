use crate::common::*;
use curator_core::*;

// Claim (HW-CORE-003): a skill is inert only without build commands and
// without a build driver (exhaustive 2x2).
#[test]
fn skill_inert_table() {
    assert_eq!(check_skill_inert(false, false), Ok(()));
    for (c, d) in [(true, false), (false, true), (true, true)] {
        assert_eq!(
            check_skill_inert(c, d),
            Err(CoreError::UnsupportedExecutableSkill)
        );
    }
    assert_eq!(
        core_error_verdict_kind(CoreError::UnsupportedExecutableSkill),
        VerdictKind::Refuse
    );
}

// Claim: skill file admission, exhaustive over all 64 inputs against the rule
// statement: hard-excluded files are never admitted (refused when required,
// skipped otherwise); required files are always admitted; other files need
// both producer and consumer selection.
#[test]
fn skill_file_admission_exhaustive() {
    for hard in BOOLS {
        for req in BOOLS {
            for pi in BOOLS {
                for pe in BOOLS {
                    for ci in BOOLS {
                        for ce in BOOLS {
                            let got = decide_skill_file_admission(hard, req, pi, pe, ci, ce);
                            let expected = if hard && req {
                                Err(CoreError::HardExcludedSkillPath)
                            } else if hard {
                                Ok(FileDecision::Exclude)
                            } else if req || (pi && !pe && ci && !ce) {
                                Ok(FileDecision::Include)
                            } else {
                                Ok(FileDecision::Exclude)
                            };
                            assert_eq!(got, expected, "{hard} {req} {pi} {pe} {ci} {ce}");
                            if hard {
                                assert_ne!(got, Ok(FileDecision::Include));
                            }
                        }
                    }
                }
            }
        }
    }
}

// Claim: a missing required file is refused; a present one passes.
#[test]
fn required_file_presence() {
    assert_eq!(check_required_file_present(true), Ok(()));
    assert_eq!(
        check_required_file_present(false),
        Err(CoreError::RequiredSkillFileMissing)
    );
}

// Claim: Codex skill bounds: name 1..=64, description 1..=1024, no NUL; each
// boundary is checked on both sides.
#[test]
fn codex_skill_bounds() {
    assert_eq!(check_codex_skill_bounds(1, 1, false), Ok(()));
    assert_eq!(check_codex_skill_bounds(64, 1024, false), Ok(()));
    for (n, d, nul) in [
        (0, 10, false),
        (65, 10, false),
        (10, 0, false),
        (10, 1025, false),
        (10, 10, true),
        (u32::MAX, u32::MAX, false),
    ] {
        assert_eq!(
            check_codex_skill_bounds(n, d, nul),
            Err(CoreError::SkillBoundsExceeded),
            "{n} {d} {nul}"
        );
    }
}

// Claim (HW-CORE-011): over mode x observation x advertised (0..=8, 0x10, u32::MAX) x
// source_verified, Inert admits; else Absent refuses, Unavailable or a mask above 0x7
// closes, a missing support bit (0x1/0x2/0x4) or an unverified source refuses.
#[test]
fn skill_admission_matrix() {
    for (mode, bit) in SKILL_MODES.into_iter().zip([0, 0x1, 0x2, 0x4]) {
        for obs in OBSERVATIONS {
            for adv in (0..=8).chain([0x10, u32::MAX]) {
                for sv in BOOLS {
                    let expected = if mode == SkillRuntimeMode::Inert {
                        Ok(())
                    } else if obs == ObservationKind::Absent {
                        Err(CoreError::UnsupportedExecutableSkill)
                    } else if obs == ObservationKind::Unavailable || adv > 0x7 {
                        Err(CoreError::EvidenceUnavailable)
                    } else if adv & bit == 0 {
                        Err(CoreError::UnsupportedExecutableSkill)
                    } else if !sv {
                        Err(CoreError::SignerNotAuthorized)
                    } else {
                        Ok(())
                    };
                    let got = evaluate_skill_admission(mode, obs, adv, sv);
                    assert_eq!(got, expected, "{mode:?} {obs:?} {adv} {sv}");
                }
            }
        }
    }
}

// Claim (HW-CORE-012): with valid bounds and isolation, a capability set is admitted iff
// both bitmasks stay within 0x1F (stray bits rejected at parse time) AND each of the 5 bits
// is declared or enforceable; a non-isolated request is denied even with every bit declared.
#[test]
fn skill_capability_matrix() {
    let denied = Err(CoreError::SkillCapabilityDenied);
    for declared in 0..0x40 {
        for enforceable in 0..0x40 {
            let parsed = caps(declared, enforceable);
            if declared > SKILL_CAP_ALL_MASK || enforceable > SKILL_CAP_ALL_MASK {
                assert_eq!(parsed, Err(CoreError::SkillCapabilityDenied), "{declared} {enforceable}");
                continue;
            }
            let mask = declared | enforceable;
            let covered = [0x01, 0x02, 0x04, 0x08, 0x10].iter().all(|b| mask & b != 0);
            let expected = if covered { Ok(()) } else { denied };
            let got = parsed.and_then(|set| evaluate_skill_capability(set, req(30, 31, 1, true)));
            assert_eq!(got, expected, "{declared} {enforceable}");
        }
    }
    let open = caps(SKILL_CAP_ALL_MASK, 0)
        .and_then(|set| evaluate_skill_capability(set, req(30, 31, 1, false)));
    assert_eq!(open, denied);
}

// Claim (HW-PROV-011): 1 <= t <= 300 (else provider_timeout_out_of_bounds), t < provider_t
// and 1 <= out <= 0x20000 (else skill_exec_bounds_exceeded), each boundary on both sides;
// bounds are checked before isolation and capabilities; 6 * out + 0x1000 fits 1 MiB.
#[test]
fn skill_exec_bounds_table() {
    let tb = Err(CoreError::ProviderTimeoutOutOfBounds);
    let eb = Err(CoreError::SkillExecBoundsExceeded);
    let max = 0x0002_0000; // pinned spec value, not the constant under test
    for (t, p, out, expected) in [
        (0, 300, 1, tb),
        (1, 2, 1, Ok(())),
        (299, 300, 1, Ok(())),
        (300, 300, 1, eb),
        (300, 301, 1, Ok(())),
        (301, 302, 1, tb),
        (30, 31, 0, eb),
        (30, 31, max, Ok(())),
        (30, 31, max + 1, eb),
    ] {
        let got = caps(SKILL_CAP_ALL_MASK, 0)
            .and_then(|set| evaluate_skill_capability(set, req(t, p, out, true)));
        assert_eq!(got, expected, "{t} {p} {out}");
        let bare = caps(0, 0)
            .and_then(|set| evaluate_skill_capability(set, req(t, p, out, false)));
        assert!(expected.is_ok() || bare == expected, "{t} {p} {out}");
    }
    let budget = 6 * u64::from(MAX_SKILL_OUTPUT_BYTES) + 0x1000;
    assert!(budget <= MAX_PROVIDER_RESPONSE_BYTES);
}

// Claim (HW-SKILL-003): over every mode 0..=0o7777, check_inert_file_mode admits exactly
// the modes without set-id, sticky, group/other write or any execute bit (octal oracle
// summing to the mask); pinned: 0o600/0o644 admit, 0o700/0o755/0o664/0o646/0o4755 refuse.
#[test]
fn inert_file_mode_exhaustive() {
    let forbidden = [0o4000, 0o2000, 0o1000, 0o100, 0o020, 0o010, 0o002, 0o001];
    assert_eq!(forbidden.iter().sum::<u32>(), INERT_MODE_FORBIDDEN_MASK);
    let refused = Err(CoreError::UnsupportedExecutableSkill);
    for mode in 0..=0o7777 {
        let ok = forbidden.iter().all(|b| mode & b == 0);
        let expected = if ok { Ok(()) } else { refused };
        assert_eq!(check_inert_file_mode(mode), expected, "{mode:o}");
    }
    for mode in [0o600, 0o644] {
        assert_eq!(check_inert_file_mode(mode), Ok(()), "{mode:o}");
    }
    for mode in [0o700, 0o755, 0o664, 0o646, 0o4755] {
        assert_eq!(check_inert_file_mode(mode), refused, "{mode:o}");
    }
}

mod props {
    use curator_core::*;
    use proptest::prelude::*;

    proptest! {
        // Claim: Codex bounds agree with the range oracle on all u32 lengths.
        #[test]
        fn codex_bounds_oracle(n in any::<u32>(), d in 0u32..2048, nul in any::<bool>()) {
            let ok = (1..=64).contains(&n) && (1..=1024).contains(&d) && !nul;
            prop_assert_eq!(check_codex_skill_bounds(n, d, nul).is_ok(), ok);
        }
    }
}
