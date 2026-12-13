//! Inert-skill admission and skill file selection (`SPEC-021` `HW-CORE-003`).

use crate::{
    homes_txn::validate_provider_timeout,
    types::{
        CoreError, FileDecision, INERT_MODE_FORBIDDEN_MASK, MAX_SKILL_DESC_LEN, MAX_SKILL_NAME_LEN,
        MAX_SKILL_OUTPUT_BYTES, ObservationKind, SKILL_CAP_ALL_MASK, SKILL_SUPPORT_ALL_MASK,
        SkillExecRequest, SkillRuntimeMode,
    },
};

/// Validated capability bitmasks strictly within `SKILL_CAP_ALL_MASK` (`0x001F`).
/// Private fields prevent constructing unvalidated bitmasks outside `haligward-core`.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub struct SkillCapabilitySet {
    declared: u32,
    enforceable: u32,
}

/// Parses raw declared and enforceable capability bitmasks, refusing any bit
/// outside `SKILL_CAP_ALL_MASK` (`0x001F`) with `SkillCapabilityDenied`.
pub fn parse_skill_capability_set(
    declared: u32,
    enforceable: u32,
) -> Result<SkillCapabilitySet, CoreError> {
    if declared > SKILL_CAP_ALL_MASK || enforceable > SKILL_CAP_ALL_MASK {
        Err(CoreError::SkillCapabilityDenied)
    } else {
        Ok(SkillCapabilitySet {
            declared,
            enforceable,
        })
    }
}

/// Validated skill runtime support bitmask strictly within `SKILL_SUPPORT_ALL_MASK` (`0x0007`).
/// Private field prevents constructing unvalidated support bitmasks outside `haligward-core`.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub struct SkillSupportMask {
    bits: u32,
}

/// Parses raw advertised skill runtime support bits (`<= 0x0007`), closing with
/// `EvidenceUnavailable` on any bit outside `SKILL_SUPPORT_ALL_MASK`.
pub fn parse_skill_support_mask(bits: u32) -> Result<SkillSupportMask, CoreError> {
    if bits > SKILL_SUPPORT_ALL_MASK {
        Err(CoreError::EvidenceUnavailable)
    } else {
        Ok(SkillSupportMask { bits })
    }
}

/// Extracts the validated numeric support bitmask from a `SkillSupportMask`.
pub fn skill_support_mask_bits(mask: SkillSupportMask) -> u32 {
    mask.bits
}

/// A skill manifest declaring build commands or a build driver gains no
/// execution authority: it is refused as `unsupported_executable_skill`.
pub fn check_skill_inert(has_commands: bool, has_build_driver: bool) -> Result<(), CoreError> {
    if has_commands || has_build_driver {
        Err(CoreError::UnsupportedExecutableSkill)
    } else {
        Ok(())
    }
}

fn producer_selects(producer_included: bool, producer_excluded: bool) -> bool {
    producer_included && !producer_excluded
}

/// `consumer_included` must be `true` when the consumer declares no include
/// filter.
fn consumer_selects(consumer_included: bool, consumer_excluded: bool) -> bool {
    consumer_included && !consumer_excluded
}

fn decide_hard_excluded(is_required: bool) -> Result<FileDecision, CoreError> {
    if is_required {
        Err(CoreError::HardExcludedSkillPath)
    } else {
        Ok(FileDecision::Exclude)
    }
}

/// Decides whether one skill file is materialized.
///
/// A hard-excluded path is never admitted: it is skipped (`Exclude`), or
/// refused with `hard_excluded_skill_path` when the skill requires it. A
/// required file that is not hard-excluded is always admitted (`Include`),
/// whatever the filters say. Any other file needs both the producer and the
/// consumer filter to select it.
pub fn decide_skill_file_admission(
    is_hard_excluded: bool,
    is_required: bool,
    producer_included: bool,
    producer_excluded: bool,
    consumer_included: bool,
    consumer_excluded: bool,
) -> Result<FileDecision, CoreError> {
    if is_hard_excluded {
        decide_hard_excluded(is_required)
    } else if is_required {
        Ok(FileDecision::Include)
    } else if producer_selects(producer_included, producer_excluded)
        && consumer_selects(consumer_included, consumer_excluded)
    {
        Ok(FileDecision::Include)
    } else {
        Ok(FileDecision::Exclude)
    }
}

/// Every required skill file must be present.
pub fn check_required_file_present(present: bool) -> Result<(), CoreError> {
    if present {
        Ok(())
    } else {
        Err(CoreError::RequiredSkillFileMissing)
    }
}

/// Codex skill front matter: a name of `1..=64` bytes, a description of
/// `1..=1024` bytes and no NUL byte.
pub fn check_codex_skill_bounds(
    name_len: u32,
    desc_len: u32,
    has_nul: bool,
) -> Result<(), CoreError> {
    if has_nul {
        Err(CoreError::SkillBoundsExceeded)
    } else {
        check_skill_name_len(name_len)?;
        check_skill_desc_len(desc_len)
    }
}

fn check_skill_name_len(name_len: u32) -> Result<(), CoreError> {
    match name_len {
        1..=MAX_SKILL_NAME_LEN => Ok(()),
        _ => Err(CoreError::SkillBoundsExceeded),
    }
}

fn check_skill_desc_len(desc_len: u32) -> Result<(), CoreError> {
    match desc_len {
        1..=MAX_SKILL_DESC_LEN => Ok(()),
        _ => Err(CoreError::SkillBoundsExceeded),
    }
}

fn support_bit(mode: SkillRuntimeMode) -> u32 {
    match mode {
        SkillRuntimeMode::Inert => 0x0000,
        SkillRuntimeMode::ScriptV1 => 0x0001,
        SkillRuntimeMode::BuildGoV1 => 0x0002,
        SkillRuntimeMode::BuildCargoV1 => 0x0004,
    }
}

fn check_handshake(obs: ObservationKind) -> Result<(), CoreError> {
    match obs {
        ObservationKind::Present => Ok(()),
        ObservationKind::Absent => Err(CoreError::UnsupportedExecutableSkill),
        ObservationKind::Unavailable => Err(CoreError::EvidenceUnavailable),
    }
}

fn check_support(mode: SkillRuntimeMode, advertised: u32) -> Result<(), CoreError> {
    let mask = parse_skill_support_mask(advertised)?;
    if (mask.bits & support_bit(mode)) == 0 {
        Err(CoreError::UnsupportedExecutableSkill)
    } else {
        Ok(())
    }
}

fn check_exec_source(verified: bool) -> Result<(), CoreError> {
    if verified {
        Ok(())
    } else {
        Err(CoreError::SignerNotAuthorized)
    }
}

/// Evaluates whether a skill runtime mode is admitted (`SPEC-023` `HW-CORE-011`).
pub fn evaluate_skill_admission(
    mode: SkillRuntimeMode,
    handshake: ObservationKind,
    advertised: u32,
    source_verified: bool,
) -> Result<(), CoreError> {
    match mode {
        SkillRuntimeMode::Inert => Ok(()),
        _ => {
            check_handshake(handshake)?;
            check_support(mode, advertised)?;
            check_exec_source(source_verified)
        }
    }
}

fn check_cap(set: SkillCapabilitySet, bit: u32) -> Result<(), CoreError> {
    if (set.declared & bit) == 0 && (set.enforceable & bit) == 0 {
        Err(CoreError::SkillCapabilityDenied)
    } else {
        Ok(())
    }
}

fn check_caps(set: SkillCapabilitySet) -> Result<(), CoreError> {
    check_cap(set, 0x0001)?;
    check_cap(set, 0x0002)?;
    check_cap(set, 0x0004)?;
    check_cap(set, 0x0008)?;
    check_cap(set, 0x0010)
}

fn check_exec_bounds(req: SkillExecRequest) -> Result<(), CoreError> {
    validate_provider_timeout(req.timeout_seconds)?;
    if req.timeout_seconds >= req.provider_timeout_seconds
        || req.max_output_bytes == 0
        || req.max_output_bytes > MAX_SKILL_OUTPUT_BYTES
    {
        Err(CoreError::SkillExecBoundsExceeded)
    } else {
        Ok(())
    }
}

fn check_isolated(isolated: bool) -> Result<(), CoreError> {
    if isolated {
        Ok(())
    } else {
        Err(CoreError::SkillCapabilityDenied)
    }
}

fn check_cap_mask_valid(set: SkillCapabilitySet) -> Result<(), CoreError> {
    if set.declared > SKILL_CAP_ALL_MASK || set.enforceable > SKILL_CAP_ALL_MASK {
        Err(CoreError::SkillCapabilityDenied)
    } else {
        Ok(())
    }
}

/// Evaluates capability enforcement and execution bounds (`SPEC-023` `HW-CORE-012`).
pub fn evaluate_skill_capability(
    set: SkillCapabilitySet,
    req: SkillExecRequest,
) -> Result<(), CoreError> {
    check_exec_bounds(req)?;
    check_isolated(req.isolated)?;
    check_cap_mask_valid(set)?;
    check_caps(set)
}

/// Refuses set-id, sticky, group/other-write, and execute bits (`0x0E5B`) on inert skill files.
pub fn check_inert_file_mode(mode: u32) -> Result<(), CoreError> {
    if (mode & INERT_MODE_FORBIDDEN_MASK) == 0 {
        Ok(())
    } else {
        Err(CoreError::UnsupportedExecutableSkill)
    }
}
