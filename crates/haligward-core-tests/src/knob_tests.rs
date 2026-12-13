use crate::common::*;
use haligward_core::*;
use proptest::prelude::*;

fn promote(raw: u16, kind: KnobKind) -> Result<u16, CoreError> {
    parse_supported_config_schema(raw).map(|s| supported_config_schema_raw(promote_schema_monotone(s, kind)))
}

// Claim: KNOBS lists every KnobKind exactly once.
#[test]
fn knob_catalog_is_complete_and_ordered() {
    for (i, k) in KNOBS.iter().enumerate() {
        assert_eq!(knob_index(*k), i, "{k:?}");
    }
}

// Claim: the supported read set is exactly {1, 2, 3, 5, 7, 11, 12}; the
// unallocated neighbours 0, 4, 6, 8, 9, 10, 13 and u16::MAX are rejected.
#[test]
fn supported_read_schemas_exact() {
    for s in SUPPORTED_SCHEMAS {
        assert!(is_supported_read_schema(s), "{s}");
    }
    for s in [0u16, 4, 6, 8, 9, 10, 13, 14, 255, u16::MAX] {
        assert!(!is_supported_read_schema(s), "{s}");
    }
}

// Claim: every knob's minimum schema is itself a supported carrier, and the
// carriers match the Go reader history (v5 credential store/runtimes/providers,
// v11 startup verification, v2 environments knobs).
#[test]
fn knob_min_schemas() {
    for k in KNOBS {
        assert!(is_supported_read_schema(knob_min_schema(k)), "{k:?}");
    }
    assert_eq!(knob_min_schema(KnobKind::AllowedSources), SCHEMA_V1);
    assert_eq!(knob_min_schema(KnobKind::CurrentProfile), SCHEMA_V2);
    assert_eq!(knob_min_schema(KnobKind::SecurityPosture), SCHEMA_V2);
    assert_eq!(knob_min_schema(KnobKind::IsolationFor), SCHEMA_V2);
    assert_eq!(knob_min_schema(KnobKind::CredentialStoreDefault), SCHEMA_V5);
    assert_eq!(knob_min_schema(KnobKind::CredentialStoreProfile), SCHEMA_V5);
    assert_eq!(knob_min_schema(KnobKind::RuntimeEntry), SCHEMA_V5);
    assert_eq!(knob_min_schema(KnobKind::StartupVerification), SCHEMA_V11);
    assert_eq!(knob_min_schema(KnobKind::ProviderRoleEntry), SCHEMA_V12);
}

// Claim (B2 regression): credential_store and runtimes edits on a v12 file keep
// v12 (never demote to v5); on v1 they promote to v5.
#[test]
fn b2_no_demotion_from_v12() {
    for k in [
        KnobKind::CredentialStoreDefault,
        KnobKind::CredentialStoreProfile,
        KnobKind::RuntimeEntry,
    ] {
        assert_eq!(
            promote(SCHEMA_V12, k),
            Ok(SCHEMA_V12),
            "{k:?}"
        );
        assert_eq!(
            promote(SCHEMA_V11, k),
            Ok(SCHEMA_V11),
            "{k:?}"
        );
        assert_eq!(
            promote(SCHEMA_V1, k),
            Ok(SCHEMA_V5),
            "{k:?}"
        );
    }
}

// Claim: promotion refuses an unsupported current schema for every knob.
#[test]
fn promote_rejects_unsupported_current() {
    for k in KNOBS {
        for s in [0u16, 4, 6, 8, 9, 10, 13, u16::MAX] {
            assert_eq!(
                promote(s, k),
                Err(CoreError::UnsupportedSchemaVersion),
                "{k:?} {s}"
            );
        }
    }
}

// Claim (B3 regression): system policy files accept every supported carrier
// including v12 and reject unallocated versions.
#[test]
fn b3_system_schema_accepts_v12() {
    assert_eq!(validate_system_schema(SCHEMA_V12), Ok(()));
    for s in SUPPORTED_SCHEMAS {
        assert_eq!(validate_system_schema(s), Ok(()), "{s}");
    }
    for s in [0u16, 4, 6, 8, 9, 10, 13, u16::MAX] {
        assert_eq!(
            validate_system_schema(s),
            Err(CoreError::UnsupportedSchemaVersion),
            "{s}"
        );
    }
}

// Claim (B9 regression): waiver hash_version is valid on 3, 5, 7, 11 and 12,
// invalid on 1 and 2; absence is valid on every supported schema; unsupported
// schemas are refused before the hash_version check.
#[test]
fn b9_waiver_hash_version() {
    for s in [3u16, 5, 7, 11, 12] {
        assert_eq!(validate_waiver_hash_version(s, true), Ok(()), "{s}");
    }
    for s in [1u16, 2] {
        assert_eq!(
            validate_waiver_hash_version(s, true),
            Err(CoreError::InvalidKnobValue),
            "{s}"
        );
    }
    for s in SUPPORTED_SCHEMAS {
        assert_eq!(validate_waiver_hash_version(s, false), Ok(()), "{s}");
    }
    for has in BOOLS {
        assert_eq!(
            validate_waiver_hash_version(4, has),
            Err(CoreError::UnsupportedSchemaVersion)
        );
    }
}

// Claim (B5 regression): `isolation.*.<harness>` is admitted on unlocked
// machines and refused when locked; named profiles are always addressable.
#[test]
fn b5_isolation_default_star() {
    assert_eq!(
        validate_isolation_profile_sel(ProfileSelKind::DefaultStar, false),
        Ok(())
    );
    assert_eq!(
        validate_isolation_profile_sel(ProfileSelKind::DefaultStar, true),
        Err(CoreError::LockedBySystem)
    );
    for locked in BOOLS {
        assert_eq!(
            validate_isolation_profile_sel(ProfileSelKind::Named, locked),
            Ok(())
        );
    }
}

// Claim: knob edits on a locked key are refused for every knob and schema;
// unlocked edits on supported schemas return the promoted schema (positive
// control).
#[test]
fn knob_edit_lock_and_promotion() {
    for k in KNOBS {
        for s in SUPPORTED_SCHEMAS {
            for dry in BOOLS {
                assert_eq!(
                    validate_knob_edit(k, s, true, dry),
                    Err(CoreError::LockedBySystem)
                );
                assert_eq!(
                    validate_knob_edit(k, s, false, dry).map(supported_config_schema_raw),
                    promote(s, k)
                );
            }
        }
    }
}

proptest! {
    // Claim: is_supported_read_schema agrees with the set oracle on all u16.
    #[test]
    fn supported_schema_oracle(s in any::<u16>()) {
        prop_assert_eq!(is_supported_read_schema(s), SUPPORTED_SCHEMAS.contains(&s));
    }

    // Claim (B2): promotion equals max(current, min_schema), never decreases,
    // stays supported, and is idempotent.
    #[test]
    fn promotion_is_monotone_max(s in any_supported_schema(), k in any_knob()) {
        let p = promote(s, k);
        prop_assert_eq!(p, Ok(s.max(knob_min_schema(k))));
        if let Ok(v) = p {
            prop_assert!(v >= s);
            prop_assert!(is_supported_read_schema(v));
            prop_assert_eq!(promote(v, k), Ok(v));
        }
    }

    // Claim: promotion is order-preserving in the current schema.
    #[test]
    fn promotion_preserves_order(a in any_supported_schema(), b in any_supported_schema(), k in any_knob()) {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let (plo, phi) = (promote(lo, k), promote(hi, k));
        prop_assert!(plo.is_ok() && phi.is_ok());
        prop_assert!(plo.unwrap_or(0) <= phi.unwrap_or(0));
    }

    // Claim: sequential edits commute in their resulting schema.
    #[test]
    fn promotion_commutes(s in any_supported_schema(), k1 in any_knob(), k2 in any_knob()) {
        let a = promote(s, k1).and_then(|v| promote(v, k2));
        let b = promote(s, k2).and_then(|v| promote(v, k1));
        prop_assert_eq!(a, b);
    }

    // Claim (B7): dry-run and apply validation are identical for every knob,
    // every u16 schema (supported or not) and both lock states.
    #[test]
    fn b7_dry_run_parity(k in any_knob(), s in any::<u16>(), locked in any::<bool>()) {
        prop_assert_eq!(validate_knob_edit(k, s, locked, true), validate_knob_edit(k, s, locked, false));
    }
}
