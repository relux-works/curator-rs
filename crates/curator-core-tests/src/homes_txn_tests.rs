use crate::common::*;
use curator_core::*;
use proptest::prelude::*;

// Claim (HW-CORE-005): the closed catalog has exactly five harnesses with
// distinct single-bit masks whose union is HARNESS_ALL_MASK, and index lookup
// round-trips 0..=4 while index 5 and above are unsupported.
#[test]
fn harness_catalog_closed() {
    let mut union = 0u32;
    for (i, h) in HARNESSES.iter().enumerate() {
        let bit = harness_bit(*h);
        assert_eq!(bit.count_ones(), 1, "{h:?}");
        assert_eq!(union & bit, 0, "{h:?}");
        union |= bit;
        let idx = u32::try_from(i).unwrap_or(u32::MAX);
        assert_eq!(harness_from_index(idx), Ok(*h));
    }
    assert_eq!(union, HARNESS_ALL_MASK);
    for idx in [5u32, 6, 255, u32::MAX] {
        assert_eq!(harness_from_index(idx), Err(CoreError::UnsupportedHarness));
    }
    // Legacy 4-harness mask 0x0F leaves Harness::Pi disabled with zero effects.
    let legacy = parse_harness_mask(0x0F);
    assert!(legacy.is_ok());
    if let Ok(legacy) = legacy {
        assert_eq!(harness_effect_allowed(legacy, Harness::Pi), Err(CoreError::HarnessDisabled));
    }
}

// Claim (B8/HW-CORE-005): with no harness enabled, every harness gets zero
// effects; with all enabled, every harness is allowed (positive control).
#[test]
fn disabled_harness_zero_effect() {
    let empty = parse_harness_mask(0);
    assert!(empty.is_ok());
    let all = parse_harness_mask(HARNESS_ALL_MASK);
    assert!(all.is_ok());
    if let (Ok(empty), Ok(all)) = (empty, all) {
        assert_eq!(harness_mask_bits(empty), 0);
        assert_eq!(harness_mask_bits(all), HARNESS_ALL_MASK);
        for h in HARNESSES {
            assert_eq!(
                harness_effect_allowed(empty, h),
                Err(CoreError::HarnessDisabled)
            );
            assert_eq!(harness_effect_allowed(all, h), Ok(()));
            if let Ok(without) = parse_harness_mask(HARNESS_ALL_MASK & !harness_bit(h)) {
                assert_eq!(
                    harness_effect_allowed(without, h),
                    Err(CoreError::HarnessDisabled)
                );
            }
        }
    }
}

// Claim: begin_publication, exhaustive 2x2: only an admitted plan with a
// matching preimage stages; non-admission is reported before preimage drift.
#[test]
fn begin_publication_table() {
    assert_eq!(begin_publication(true, true), Ok(PublicationPhase::Staged));
    assert_eq!(
        begin_publication(true, false),
        Err(CoreError::PublicationPreimageMismatch)
    );
    for pre in BOOLS {
        assert_eq!(
            begin_publication(false, pre),
            Err(CoreError::PublicationNotAdmitted)
        );
    }
}

// Claim: commit_publication, exhaustive 4x2: Staged commits only with a
// matching preimage, Committed is idempotent, Planned/Recovered cannot commit.
#[test]
fn commit_publication_table() {
    for pre in BOOLS {
        assert_eq!(
            commit_publication(PublicationPhase::Committed, pre),
            Ok(PublicationPhase::Committed)
        );
        for p in [PublicationPhase::Planned, PublicationPhase::Recovered] {
            assert_eq!(
                commit_publication(p, pre),
                Err(CoreError::PublicationNotAdmitted)
            );
        }
    }
    assert_eq!(
        commit_publication(PublicationPhase::Staged, true),
        Ok(PublicationPhase::Committed)
    );
    assert_eq!(
        commit_publication(PublicationPhase::Staged, false),
        Err(CoreError::PublicationPreimageMismatch)
    );
}

// Claim: recovery is idempotent, keeps Committed, rolls every other phase back
// to Recovered, and never fabricates a commit (exhaustive over phases).
#[test]
fn recover_publication_table() {
    for p in PHASES {
        let r = recover_publication(p);
        assert_eq!(recover_publication(r), r, "{p:?}");
        if p == PublicationPhase::Committed {
            assert_eq!(r, PublicationPhase::Committed);
        } else {
            assert_eq!(r, PublicationPhase::Recovered, "{p:?}");
        }
    }
}

// Claim (HW-CORE-010): legacy readers accept lock schemas {1,2,4,5,6} and
// marker schemas {1,2,3,4} exactly (exhaustive over 0..=64 plus extremes).
#[test]
fn legacy_reader_schemas() {
    for s in (0u16..=64).chain([u16::MAX]) {
        let lock_ok = [1u16, 2, 4, 5, 6].contains(&s);
        let marker_ok = [1u16, 2, 3, 4, 7].contains(&s);
        assert_eq!(lock_schema_readable(s).is_ok(), lock_ok, "{s}");
        assert_eq!(marker_schema_readable(s).is_ok(), marker_ok, "{s}");
        if !lock_ok {
            assert_eq!(
                lock_schema_readable(s),
                Err(CoreError::UnsupportedLockSchema)
            );
        }
        if !marker_ok {
            assert_eq!(
                marker_schema_readable(s),
                Err(CoreError::UnsupportedMarkerSchema)
            );
        }
    }
}

// Claim: provider timeouts are accepted exactly within 1..=300 seconds.
#[test]
fn provider_timeout_boundaries() {
    assert_eq!(
        validate_provider_timeout(0),
        Err(CoreError::ProviderTimeoutOutOfBounds)
    );
    assert_eq!(validate_provider_timeout(1), Ok(()));
    assert_eq!(validate_provider_timeout(300), Ok(()));
    assert_eq!(
        validate_provider_timeout(301),
        Err(CoreError::ProviderTimeoutOutOfBounds)
    );
}

proptest! {
    // Claim (HW-CORE-005): for in-catalog masks, an effect is allowed iff the
    // harness bit is set; otherwise it is refused as harness_disabled.
    #[test]
    fn effect_allowed_iff_bit_set(mask in 0u32..=0x1F, h in any_harness()) {
        let parsed = parse_harness_mask(mask);
        prop_assert!(parsed.is_ok());
        if let Ok(parsed) = parsed {
            prop_assert_eq!(harness_mask_bits(parsed), mask);
            let r = harness_effect_allowed(parsed, h);
            if mask & harness_bit(h) != 0 {
                prop_assert_eq!(r, Ok(()));
            } else {
                prop_assert_eq!(r, Err(CoreError::HarnessDisabled));
            }
        }
    }

    // Claim: masks with bits outside the closed catalog are refused at parse time.
    #[test]
    fn out_of_catalog_mask_refused(mask in 0x20u32..) {
        prop_assert_eq!(parse_harness_mask(mask), Err(CoreError::UnsupportedHarness));
    }

    // Claim: across any begin/commit attempt followed by a crash and repeated
    // recovery, the final phase is Committed iff the commit succeeded.
    #[test]
    fn crash_recovery_never_fabricates_commit(
        admitted in any::<bool>(), pre1 in any::<bool>(), pre2 in any::<bool>(),
        crash_before_commit in any::<bool>(), rounds in 1usize..4,
    ) {
        let mut phase = PublicationPhase::Planned;
        let mut committed = false;
        if let Ok(p) = begin_publication(admitted, pre1) {
            phase = p;
            let attempt = (!crash_before_commit).then(|| commit_publication(p, pre2));
            if let Some(Ok(c)) = attempt {
                phase = c;
                committed = true;
            }
        }
        for _ in 0..rounds {
            phase = recover_publication(phase);
        }
        prop_assert_eq!(phase == PublicationPhase::Committed, committed);
    }

    // Claim: recovery is idempotent on every phase.
    #[test]
    fn recovery_idempotent(p in any_phase()) {
        prop_assert_eq!(recover_publication(recover_publication(p)), recover_publication(p));
    }

    // Claim: staged publication witness requires admission and preimage match,
    // and commits iff physical preimage recheck passes.
    #[test]
    fn staged_publication_witness_requires_admission_and_recheck(
        admitted in any::<bool>(), pre1 in any::<bool>(), pre2 in any::<bool>(),
    ) {
        match begin_staged_publication(admitted, pre1) {
            Ok(tok) => {
                prop_assert!(admitted && pre1);
                let c = commit_staged_publication(tok, pre2);
                if pre2 {
                    prop_assert_eq!(c, Ok(PublicationPhase::Committed));
                } else {
                    prop_assert_eq!(c, Err(CoreError::PublicationPreimageMismatch));
                }
            }
            Err(e) => {
                prop_assert!(!admitted || !pre1);
                if !admitted {
                    prop_assert_eq!(e, CoreError::PublicationNotAdmitted);
                } else {
                    prop_assert_eq!(e, CoreError::PublicationPreimageMismatch);
                }
            }
        }
    }

    // Claim: timeout validity agrees with the 1..=300 oracle on all u32.
    #[test]
    fn provider_timeout_oracle(s in any::<u32>()) {
        prop_assert_eq!(validate_provider_timeout(s).is_ok(), (1..=300).contains(&s));
    }
}
