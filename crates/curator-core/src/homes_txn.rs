//! Closed harness catalog, disabled-harness zero effect, publication
//! transactions and legacy reader schema gates (`SPEC-021` `HW-CORE-005`,
//! `HW-CORE-009`, `HW-CORE-010`; `SPEC-022` `HW-KNOB-006`, `HW-KNOB-008`).

use crate::types::{
    CoreError, HARNESS_ALL_MASK, HARNESS_ANTIGRAVITY_BIT, HARNESS_CLAUDE_CODE_BIT,
    HARNESS_CODEX_CLI_BIT, HARNESS_KIMI_CODE_BIT, HARNESS_PI_BIT, Harness, LOCK_SCHEMA_V1,
    LOCK_SCHEMA_V2, LOCK_SCHEMA_V4, LOCK_SCHEMA_V5, LOCK_SCHEMA_V6, MARKER_SCHEMA_V1,
    MARKER_SCHEMA_V4, MARKER_SCHEMA_V7, MAX_PROVIDER_TIMEOUT_SECS, PublicationPhase,
};

/// Single bit of a harness in an enabled-harness mask.
pub fn harness_bit(h: Harness) -> u32 {
    match h {
        Harness::Antigravity => HARNESS_ANTIGRAVITY_BIT,
        Harness::ClaudeCode => HARNESS_CLAUDE_CODE_BIT,
        Harness::CodexCli => HARNESS_CODEX_CLI_BIT,
        Harness::KimiCode => HARNESS_KIMI_CODE_BIT,
        Harness::Pi => HARNESS_PI_BIT,
    }
}

/// Closed catalog lookup by stable index `0..=4`; any other index is
/// `unsupported_harness`.
pub fn harness_from_index(index: u32) -> Result<Harness, CoreError> {
    match index {
        0x0 => Ok(Harness::Antigravity),
        0x1 => Ok(Harness::ClaudeCode),
        0x2 => Ok(Harness::CodexCli),
        0x3 => Ok(Harness::KimiCode),
        0x4 => Ok(Harness::Pi),
        _ => Err(CoreError::UnsupportedHarness),
    }
}

/// Validated enabled-harness bitmask strictly within `HARNESS_ALL_MASK` (`0x001F`).
/// Private field enforces boundary parsing via `parse_harness_mask`.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub struct HarnessMask {
    bits: u32,
}

/// Parses a raw enabled-harness bitmask into a validated `HarnessMask`.
pub fn parse_harness_mask(bits: u32) -> Result<HarnessMask, CoreError> {
    if bits > HARNESS_ALL_MASK {
        Err(CoreError::UnsupportedHarness)
    } else {
        Ok(HarnessMask { bits })
    }
}

/// Returns the raw bitmask carried by a validated `HarnessMask`.
pub fn harness_mask_bits(mask: HarnessMask) -> u32 {
    mask.bits
}

fn check_mask_in_catalog(enabled_mask: u32) -> Result<(), CoreError> {
    if enabled_mask > HARNESS_ALL_MASK {
        Err(CoreError::UnsupportedHarness)
    } else {
        Ok(())
    }
}

/// Gate for every filesystem write, probe, credential read or launch on
/// behalf of a harness: a disabled harness gets zero effects. A mask carrying
/// bits outside the closed catalog is refused.
pub fn harness_effect_allowed(mask: HarnessMask, h: Harness) -> Result<(), CoreError> {
    check_mask_in_catalog(mask.bits)?;
    if (mask.bits & harness_bit(h)) == 0 {
        Err(CoreError::HarnessDisabled)
    } else {
        Ok(())
    }
}

/// Linear, move-only unforgeable staged-publication witness minted strictly by
/// `begin_staged_publication` (`HW-CORE-009`). Private fields and absence of
/// `Copy`/`Clone` prevent forging or reusing a single staged witness twice.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
pub struct StagedPublication {
    admitted: bool,
    preimage_verified: bool,
}

/// Mints a staged-publication witness only when the plan was admitted and its
/// physical preimage matched.
pub fn begin_staged_publication(
    admitted: bool,
    preimage_matches: bool,
) -> Result<StagedPublication, CoreError> {
    if !admitted {
        Err(CoreError::PublicationNotAdmitted)
    } else if !preimage_matches {
        Err(CoreError::PublicationPreimageMismatch)
    } else {
        Ok(StagedPublication {
            admitted: true,
            preimage_verified: true,
        })
    }
}

/// Commits a staged-publication witness after physical preimage recheck.
pub fn commit_staged_publication(
    token: StagedPublication,
    preimage_matches: bool,
) -> Result<PublicationPhase, CoreError> {
    if !token.admitted {
        Err(CoreError::PublicationNotAdmitted)
    } else if !token.preimage_verified || !preimage_matches {
        Err(CoreError::PublicationPreimageMismatch)
    } else {
        Ok(PublicationPhase::Committed)
    }
}

/// Starts a publication from an admitted plan whose preimage still matches;
/// the result is the `Staged` phase.
pub fn begin_publication(
    admitted: bool,
    preimage_matches: bool,
) -> Result<PublicationPhase, CoreError> {
    let _token = begin_staged_publication(admitted, preimage_matches)?;
    Ok(PublicationPhase::Staged)
}

/// Commits a staged publication after the physical preimage recheck.
/// Committing an already committed publication is idempotent; `Planned` and
/// `Recovered` publications cannot be committed.
pub fn commit_publication(
    phase: PublicationPhase,
    preimage_matches: bool,
) -> Result<PublicationPhase, CoreError> {
    match phase {
        PublicationPhase::Staged => {
            if preimage_matches {
                Ok(PublicationPhase::Committed)
            } else {
                Err(CoreError::PublicationPreimageMismatch)
            }
        }
        PublicationPhase::Committed => Ok(PublicationPhase::Committed),
        PublicationPhase::Planned | PublicationPhase::Recovered => {
            Err(CoreError::PublicationNotAdmitted)
        }
    }
}

/// Crash recovery of the rename journal: a committed publication stays
/// committed (roll forward); every other phase rolls back to `Recovered`.
/// Recovery is idempotent and never fabricates a commit.
pub fn recover_publication(phase: PublicationPhase) -> PublicationPhase {
    match phase {
        PublicationPhase::Committed => PublicationPhase::Committed,
        PublicationPhase::Planned | PublicationPhase::Staged | PublicationPhase::Recovered => {
            PublicationPhase::Recovered
        }
    }
}

/// Legacy `context-lock` readers: schemas `{1, 2, 4, 5, 6}`.
pub fn lock_schema_readable(schema: u16) -> Result<(), CoreError> {
    if schema == LOCK_SCHEMA_V1
        || schema == LOCK_SCHEMA_V2
        || schema == LOCK_SCHEMA_V4
        || schema == LOCK_SCHEMA_V5
        || schema == LOCK_SCHEMA_V6
    {
        Ok(())
    } else {
        Err(CoreError::UnsupportedLockSchema)
    }
}

/// Legacy `.agent-environment` marker readers: schemas `{1, 2, 3, 4, 7}`
/// (matching live Go Codex-C v7 managed homes).
pub fn marker_schema_readable(schema: u16) -> Result<(), CoreError> {
    match schema {
        MARKER_SCHEMA_V1..=MARKER_SCHEMA_V4 | MARKER_SCHEMA_V7 => Ok(()),
        _ => Err(CoreError::UnsupportedMarkerSchema),
    }
}

/// Provider timeouts are bounded to `1..=300` seconds.
pub fn validate_provider_timeout(secs: u32) -> Result<(), CoreError> {
    match secs {
        1..=MAX_PROVIDER_TIMEOUT_SECS => Ok(()),
        _ => Err(CoreError::ProviderTimeoutOutOfBounds),
    }
}
