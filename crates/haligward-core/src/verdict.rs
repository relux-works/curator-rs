//! Three-valued verdict lattice and observation semantics (`SPEC-021` `HW-CORE-004`).
//!
//! Ranking: `Admit < Close < Refuse`. `Refuse` absorbs everything, `Close`
//! dominates `Admit`, and the canonical `Admit` (code `VERDICT_ADMIT_CODE`) is
//! the identity element. Ties keep the left operand, which makes
//! `combine_verdict` associative. No function in this module turns a `Close`
//! into an `Admit`.

use crate::types::{CoreError, ObservationKind, Verdict, VerdictKind};

/// Lattice rank of a verdict kind: `Admit = 0`, `Close = 1`, `Refuse = 2`.
pub fn verdict_rank(kind: VerdictKind) -> u8 {
    match kind {
        VerdictKind::Admit => 0x00,
        VerdictKind::Close => 0x01,
        VerdictKind::Refuse => 0x02,
    }
}

/// Extracts the lattice kind of a verdict.
pub fn verdict_kind(v: Verdict) -> VerdictKind {
    match v {
        Verdict::Admit => VerdictKind::Admit,
        Verdict::Refuse(_) => VerdictKind::Refuse,
        Verdict::Close(_) => VerdictKind::Close,
    }
}

/// The canonical `Admit` verdict (unconditional two-sided identity of `combine_verdict`).
pub fn verdict_admit() -> Verdict {
    Verdict::Admit
}

/// Combines two verdicts: the operand with the strictly higher rank wins; on
/// equal rank the left operand is kept.
pub fn combine_verdict(a: Verdict, b: Verdict) -> Verdict {
    if verdict_rank(verdict_kind(b)) > verdict_rank(verdict_kind(a)) {
        b
    } else {
        a
    }
}

/// Only an `Admit` verdict may lead to a side effect.
pub fn verdict_permits_effect(v: Verdict) -> bool {
    matches!(v, Verdict::Admit)
}

/// Closed classification of every error code into `Refuse` or `Close`
/// (`SPEC-021` §4, `SPEC-022` §4). `Close` is reserved for missing or
/// untrusted evidence, exceeded budgets, and unsupported crypto algorithms.
pub fn core_error_verdict_kind(e: CoreError) -> VerdictKind {
    match e {
        CoreError::PolicyPathUntrusted
        | CoreError::ConfigUnavailable
        | CoreError::ConfigPreimageChanged
        | CoreError::SignerAlgUnsupported
        | CoreError::ClosureBudgetExceeded
        | CoreError::ProviderResponseOverflow
        | CoreError::EvidenceUnavailable => VerdictKind::Close,
        _ => VerdictKind::Refuse,
    }
}

/// Stable, unique, non-zero wire code of every error variant.
pub fn core_error_code(e: CoreError) -> u16 {
    match e {
        CoreError::LockedBySystem => 0x0101,
        CoreError::HardenedFloorViolation => 0x0102,
        CoreError::PolicyPathUntrusted => 0x0103,
        CoreError::ConfigUnavailable => 0x0104,
        CoreError::ConfigPreimageChanged => 0x0105,
        CoreError::InvalidSourceIdentity => 0x0201,
        CoreError::AmbiguousKnobAddress => 0x0202,
        CoreError::UnknownKnob => 0x0203,
        CoreError::InvalidKnobValue => 0x0204,
        CoreError::UnsupportedSchemaVersion => 0x0205,
        CoreError::DuplicateArgument => 0x0206,
        CoreError::SourceNotAllowed => 0x0301,
        CoreError::SourceSignersMissing => 0x0302,
        CoreError::SignerNotAuthorized => 0x0303,
        CoreError::SignerAlgUnsupported => 0x0304,
        CoreError::TagCommitBindingMismatch => 0x0305,
        CoreError::SshSigInvalidNamespace => 0x0306,
        CoreError::SameRepoCommitMismatch => 0x0401,
        CoreError::ClosureCycleDetected => 0x0402,
        CoreError::ClosureBudgetExceeded => 0x0403,
        CoreError::NonRootWeightsForbidden => 0x0404,
        CoreError::PathEscapeRefused => 0x0501,
        CoreError::PathInvalidComponent => 0x0502,
        CoreError::PathDepthExceeded => 0x0503,
        CoreError::UnsupportedExecutableSkill => 0x0504,
        CoreError::HardExcludedSkillPath => 0x0505,
        CoreError::RequiredSkillFileMissing => 0x0506,
        CoreError::SkillBoundsExceeded => 0x0507,
        CoreError::CcjNumberOutOfBounds => 0x0508,
        CoreError::SkillCapabilityDenied => 0x0509,
        CoreError::SkillExecBoundsExceeded => 0x050A,
        CoreError::UnsupportedHarness => 0x0601,
        CoreError::HarnessDisabled => 0x0602,
        CoreError::ProviderDisabled => 0x0603,
        CoreError::ProviderEnvOverrideRefused => 0x0604,
        CoreError::ProviderResponseOverflow => 0x0605,
        CoreError::ProviderTimeoutOutOfBounds => 0x0606,
        CoreError::PublicationNotAdmitted => 0x0607,
        CoreError::PublicationPreimageMismatch => 0x0608,
        CoreError::UnsupportedLockSchema => 0x0609,
        CoreError::UnsupportedMarkerSchema => 0x060A,
        CoreError::EvidenceUnavailable => 0x060B,
        CoreError::StartupVerificationFailed => 0x060C,
        CoreError::CredentialAuthorityUnsupported => 0x060D,
    }
}

/// Maps an error to its non-admitting verdict.
pub fn verdict_from_error(e: CoreError) -> Verdict {
    let code = core_error_code(e);
    match core_error_verdict_kind(e) {
        VerdictKind::Admit => Verdict::Admit,
        VerdictKind::Refuse => Verdict::Refuse(code),
        VerdictKind::Close => Verdict::Close(code),
    }
}

/// Maps a unit result to a verdict: `Ok` admits, `Err` refuses or closes.
pub fn verdict_from_result(r: Result<(), CoreError>) -> Verdict {
    match r {
        Ok(()) => verdict_admit(),
        Err(e) => verdict_from_error(e),
    }
}

/// Evaluates one observation of required evidence.
///
/// `Present` admits. `Unavailable` always closes. `Absent` closes when
/// `missing_is_close` (the evidence is mandatory) and otherwise admits, because
/// a proven absence of optional evidence is a legitimate answer.
pub fn require_observation(obs: ObservationKind, missing_is_close: bool) -> Verdict {
    match obs {
        ObservationKind::Present => verdict_admit(),
        ObservationKind::Absent => {
            if missing_is_close {
                verdict_from_error(CoreError::EvidenceUnavailable)
            } else {
                verdict_admit()
            }
        }
        ObservationKind::Unavailable => verdict_from_error(CoreError::EvidenceUnavailable),
    }
}

/// Both observations are mandatory evidence; admits only when both are present.
pub fn require_two_observations(a: ObservationKind, b: ObservationKind) -> Verdict {
    combine_verdict(require_observation(a, true), require_observation(b, true))
}
