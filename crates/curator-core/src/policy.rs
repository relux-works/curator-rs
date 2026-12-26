//! System policy trust, hardened floor and provider hardening
//! (`SPEC-022` `HW-KNOB-005`, `HW-KNOB-006`; defects `B10`, `B11`, `B12`).

use crate::types::{
    CoreError, MAX_PROVIDER_RESPONSE_BYTES, ObservationKind, Posture, SystemPolicyDecision,
};

/// Effective security posture after the system overlay.
///
/// A present system policy with `hardened` posture is a floor that always wins.
/// A present system policy that locks `security_posture` wins with its value.
/// Otherwise the user's posture applies. The user's schema version is
/// deliberately not consulted: the legacy `schema_version: 1` exemption that
/// let a v1 user file bypass a system lock is removed (`B11`).
pub fn effective_posture(
    user: Posture,
    _user_schema: u16,
    system_present: bool,
    system_posture: Posture,
    system_locked: bool,
) -> Posture {
    if system_present && matches!(system_posture, Posture::Hardened) {
        Posture::Hardened
    } else if system_present && system_locked {
        system_posture
    } else {
        user
    }
}

/// Trust gate for the system policy file.
///
/// Returns `Ok(SystemPolicyDecision::Trusted)` for a present, root-owned,
/// non-group/world-writable file, `Ok(SystemPolicyDecision::Absent)` only for a
/// proven absence, and `Close(policy_path_untrusted)` for an unavailable
/// observation or an untrusted file (`B10`).
pub fn system_policy_gate(
    obs: ObservationKind,
    root_owned: bool,
    writable_by_others: bool,
) -> Result<SystemPolicyDecision, CoreError> {
    match obs {
        ObservationKind::Absent => Ok(SystemPolicyDecision::Absent),
        ObservationKind::Unavailable => Err(CoreError::PolicyPathUntrusted),
        ObservationKind::Present => {
            check_policy_file_ownership(root_owned, writable_by_others)?;
            Ok(SystemPolicyDecision::Trusted)
        }
    }
}

fn check_policy_file_ownership(
    root_owned: bool,
    writable_by_others: bool,
) -> Result<(), CoreError> {
    if root_owned && !writable_by_others {
        Ok(())
    } else {
        Err(CoreError::PolicyPathUntrusted)
    }
}

/// Hardened posture refuses any environment override of the compile-time
/// system policy path (`B10`).
pub fn evaluate_system_path_override(
    posture: Posture,
    env_override_present: bool,
) -> Result<(), CoreError> {
    if env_override_present && matches!(posture, Posture::Hardened) {
        Err(CoreError::PolicyPathUntrusted)
    } else {
        Ok(())
    }
}

/// A system-locked key accepts only the system's own value.
pub fn evaluate_locked_override(locked: bool, same_as_system: bool) -> Result<(), CoreError> {
    if locked && !same_as_system {
        Err(CoreError::LockedBySystem)
    } else {
        Ok(())
    }
}

/// Effective `require_source_signers`.
///
/// Hardened posture forces `true` and rejects an explicit `false` with
/// `hardened_floor_violation` (`B11`), except when an authenticated
/// system-locked waiver (`system_locked_waiver`) authorizes `Ok(false)`.
/// Permissive posture defaults to `false`.
pub fn evaluate_require_signers(
    posture: Posture,
    explicit_present: bool,
    explicit_value: bool,
    system_locked_waiver: bool,
) -> Result<bool, CoreError> {
    match posture {
        Posture::Hardened => {
            if explicit_present && !explicit_value {
                if system_locked_waiver {
                    Ok(false)
                } else {
                    Err(CoreError::HardenedFloorViolation)
                }
            } else {
                Ok(true)
            }
        }
        Posture::Permissive => Ok(explicit_present && explicit_value),
    }
}

/// Hardened posture refuses `HALIGWARD_*_PROVIDER` overrides (`B12`).
pub fn evaluate_provider_env_override(
    posture: Posture,
    env_override: bool,
) -> Result<(), CoreError> {
    if env_override && matches!(posture, Posture::Hardened) {
        Err(CoreError::ProviderEnvOverrideRefused)
    } else {
        Ok(())
    }
}

/// Provider output above the 1 MiB cap, or any truncated output, closes
/// instead of being parsed (`B12`).
pub fn evaluate_provider_response_cap(bytes: u64, truncated: bool) -> Result<(), CoreError> {
    if truncated || bytes > MAX_PROVIDER_RESPONSE_BYTES {
        Err(CoreError::ProviderResponseOverflow)
    } else {
        Ok(())
    }
}

/// Startup verification gate.
///
/// Unavailable evidence always closes. Absent evidence closes under hardened
/// posture and is tolerated under permissive posture. Present evidence must be
/// verified.
pub fn evaluate_startup_verification(
    posture: Posture,
    verified: bool,
    obs: ObservationKind,
) -> Result<(), CoreError> {
    match obs {
        ObservationKind::Unavailable => Err(CoreError::EvidenceUnavailable),
        ObservationKind::Absent => check_startup_evidence_optional(posture),
        ObservationKind::Present => check_startup_verified(verified),
    }
}

fn check_startup_evidence_optional(posture: Posture) -> Result<(), CoreError> {
    match posture {
        Posture::Hardened => Err(CoreError::EvidenceUnavailable),
        Posture::Permissive => Ok(()),
    }
}

fn check_startup_verified(verified: bool) -> Result<(), CoreError> {
    if verified {
        Ok(())
    } else {
        Err(CoreError::StartupVerificationFailed)
    }
}

/// Credential/environment authority must be a supported one.
pub fn evaluate_env_authority(supported: bool) -> Result<(), CoreError> {
    if supported {
        Ok(())
    } else {
        Err(CoreError::CredentialAuthorityUnsupported)
    }
}
