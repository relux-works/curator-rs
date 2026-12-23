//! Closed-domain catalogs and `proptest` strategies shared by the suites.

use curator_core::*;
use proptest::prelude::*;

pub const BOOLS: [bool; 2] = [false, true];

pub const POSTURES: [Posture; 2] = [Posture::Permissive, Posture::Hardened];

pub const OBSERVATIONS: [ObservationKind; 3] = [
    ObservationKind::Present,
    ObservationKind::Absent,
    ObservationKind::Unavailable,
];

pub const HARNESSES: [Harness; 5] = [
    Harness::Antigravity,
    Harness::ClaudeCode,
    Harness::CodexCli,
    Harness::KimiCode,
    Harness::Pi,
];

pub const SIG_ALGS: [SigAlg; 6] = [
    SigAlg::SshEd25519,
    SigAlg::SkSshEd25519,
    SigAlg::ReservedPq,
    SigAlg::ClassicalWeak,
    SigAlg::Unsigned,
    SigAlg::Unknown,
];

pub const WINNERS: [WinnerRule; 2] = [WinnerRule::HigherWeight, WinnerRule::LowerWeight];

pub const PLACEMENTS: [PlacementRule; 2] = [PlacementRule::WinnerLast, PlacementRule::WinnerFirst];

pub const PHASES: [PublicationPhase; 4] = [
    PublicationPhase::Planned,
    PublicationPhase::Staged,
    PublicationPhase::Committed,
    PublicationPhase::Recovered,
];

pub const SUPPORTED_SCHEMAS: [u16; 7] = [1, 2, 3, 5, 7, 11, 12];

pub const KNOBS: [KnobKind; 18] = [
    KnobKind::SourceSignersAll,
    KnobKind::SourceSignersFor,
    KnobKind::RequireSourceSigners,
    KnobKind::AllowedSources,
    KnobKind::SecurityPosture,
    KnobKind::CurrentProfile,
    KnobKind::McpPackageAllowlist,
    KnobKind::PassableEnvNames,
    KnobKind::OverlaysAllowed,
    KnobKind::OverlaysFor,
    KnobKind::PermissionsFor,
    KnobKind::IsolationFor,
    KnobKind::CredentialStoreDefault,
    KnobKind::CredentialStoreProfile,
    KnobKind::NativeHomeFor,
    KnobKind::ProviderRoleEntry,
    KnobKind::RuntimeEntry,
    KnobKind::StartupVerification,
];

/// Exhaustive match: adding a `KnobKind` variant breaks compilation here until
/// `KNOBS` is extended.
pub fn knob_index(k: KnobKind) -> usize {
    match k {
        KnobKind::SourceSignersAll => 0,
        KnobKind::SourceSignersFor => 1,
        KnobKind::RequireSourceSigners => 2,
        KnobKind::AllowedSources => 3,
        KnobKind::SecurityPosture => 4,
        KnobKind::CurrentProfile => 5,
        KnobKind::McpPackageAllowlist => 6,
        KnobKind::PassableEnvNames => 7,
        KnobKind::OverlaysAllowed => 8,
        KnobKind::OverlaysFor => 9,
        KnobKind::PermissionsFor => 10,
        KnobKind::IsolationFor => 11,
        KnobKind::CredentialStoreDefault => 12,
        KnobKind::CredentialStoreProfile => 13,
        KnobKind::NativeHomeFor => 14,
        KnobKind::ProviderRoleEntry => 15,
        KnobKind::RuntimeEntry => 16,
        KnobKind::StartupVerification => 17,
    }
}

pub const SKILL_MODES: [SkillRuntimeMode; 4] = [
    SkillRuntimeMode::Inert,
    SkillRuntimeMode::ScriptV1,
    SkillRuntimeMode::BuildGoV1,
    SkillRuntimeMode::BuildCargoV1,
];

pub const ALL_ERRORS: [CoreError; 44] = [
    CoreError::LockedBySystem,
    CoreError::HardenedFloorViolation,
    CoreError::PolicyPathUntrusted,
    CoreError::ConfigUnavailable,
    CoreError::ConfigPreimageChanged,
    CoreError::InvalidSourceIdentity,
    CoreError::AmbiguousKnobAddress,
    CoreError::UnknownKnob,
    CoreError::InvalidKnobValue,
    CoreError::UnsupportedSchemaVersion,
    CoreError::DuplicateArgument,
    CoreError::SourceNotAllowed,
    CoreError::SourceSignersMissing,
    CoreError::SignerNotAuthorized,
    CoreError::SignerAlgUnsupported,
    CoreError::TagCommitBindingMismatch,
    CoreError::SshSigInvalidNamespace,
    CoreError::SameRepoCommitMismatch,
    CoreError::ClosureCycleDetected,
    CoreError::ClosureBudgetExceeded,
    CoreError::NonRootWeightsForbidden,
    CoreError::PathEscapeRefused,
    CoreError::PathInvalidComponent,
    CoreError::PathDepthExceeded,
    CoreError::UnsupportedExecutableSkill,
    CoreError::HardExcludedSkillPath,
    CoreError::RequiredSkillFileMissing,
    CoreError::SkillBoundsExceeded,
    CoreError::CcjNumberOutOfBounds,
    CoreError::UnsupportedHarness,
    CoreError::HarnessDisabled,
    CoreError::ProviderDisabled,
    CoreError::ProviderEnvOverrideRefused,
    CoreError::ProviderResponseOverflow,
    CoreError::ProviderTimeoutOutOfBounds,
    CoreError::PublicationNotAdmitted,
    CoreError::PublicationPreimageMismatch,
    CoreError::UnsupportedLockSchema,
    CoreError::UnsupportedMarkerSchema,
    CoreError::EvidenceUnavailable,
    CoreError::StartupVerificationFailed,
    CoreError::CredentialAuthorityUnsupported,
    CoreError::SkillCapabilityDenied,
    CoreError::SkillExecBoundsExceeded,
];

/// Exhaustive match: adding a `CoreError` variant breaks compilation here
/// until `ALL_ERRORS` is extended.
pub fn error_index(e: CoreError) -> usize {
    match e {
        CoreError::LockedBySystem => 0,
        CoreError::HardenedFloorViolation => 1,
        CoreError::PolicyPathUntrusted => 2,
        CoreError::ConfigUnavailable => 3,
        CoreError::ConfigPreimageChanged => 4,
        CoreError::InvalidSourceIdentity => 5,
        CoreError::AmbiguousKnobAddress => 6,
        CoreError::UnknownKnob => 7,
        CoreError::InvalidKnobValue => 8,
        CoreError::UnsupportedSchemaVersion => 9,
        CoreError::DuplicateArgument => 10,
        CoreError::SourceNotAllowed => 11,
        CoreError::SourceSignersMissing => 12,
        CoreError::SignerNotAuthorized => 13,
        CoreError::SignerAlgUnsupported => 14,
        CoreError::TagCommitBindingMismatch => 15,
        CoreError::SshSigInvalidNamespace => 16,
        CoreError::SameRepoCommitMismatch => 17,
        CoreError::ClosureCycleDetected => 18,
        CoreError::ClosureBudgetExceeded => 19,
        CoreError::NonRootWeightsForbidden => 20,
        CoreError::PathEscapeRefused => 21,
        CoreError::PathInvalidComponent => 22,
        CoreError::PathDepthExceeded => 23,
        CoreError::UnsupportedExecutableSkill => 24,
        CoreError::HardExcludedSkillPath => 25,
        CoreError::RequiredSkillFileMissing => 26,
        CoreError::SkillBoundsExceeded => 27,
        CoreError::CcjNumberOutOfBounds => 28,
        CoreError::UnsupportedHarness => 29,
        CoreError::HarnessDisabled => 30,
        CoreError::ProviderDisabled => 31,
        CoreError::ProviderEnvOverrideRefused => 32,
        CoreError::ProviderResponseOverflow => 33,
        CoreError::ProviderTimeoutOutOfBounds => 34,
        CoreError::PublicationNotAdmitted => 35,
        CoreError::PublicationPreimageMismatch => 36,
        CoreError::UnsupportedLockSchema => 37,
        CoreError::UnsupportedMarkerSchema => 38,
        CoreError::EvidenceUnavailable => 39,
        CoreError::StartupVerificationFailed => 40,
        CoreError::CredentialAuthorityUnsupported => 41,
        CoreError::SkillCapabilityDenied => 42,
        CoreError::SkillExecBoundsExceeded => 43,
    }
}

pub fn caps(declared: u32, enforceable: u32) -> Result<SkillCapabilitySet, CoreError> {
    parse_skill_capability_set(declared, enforceable)
}

pub fn req(t: u32, provider_t: u32, out: u32, isolated: bool) -> SkillExecRequest {
    SkillExecRequest {
        timeout_seconds: t,
        provider_timeout_seconds: provider_t,
        max_output_bytes: out,
        isolated,
    }
}

pub fn any_posture() -> impl Strategy<Value = Posture> {
    prop::sample::select(POSTURES.to_vec())
}

pub fn any_observation() -> impl Strategy<Value = ObservationKind> {
    prop::sample::select(OBSERVATIONS.to_vec())
}

pub fn any_harness() -> impl Strategy<Value = Harness> {
    prop::sample::select(HARNESSES.to_vec())
}

pub fn any_sig_alg() -> impl Strategy<Value = SigAlg> {
    prop::sample::select(SIG_ALGS.to_vec())
}

pub fn any_winner() -> impl Strategy<Value = WinnerRule> {
    prop::sample::select(WINNERS.to_vec())
}

pub fn any_placement() -> impl Strategy<Value = PlacementRule> {
    prop::sample::select(PLACEMENTS.to_vec())
}

pub fn any_phase() -> impl Strategy<Value = PublicationPhase> {
    prop::sample::select(PHASES.to_vec())
}

pub fn any_knob() -> impl Strategy<Value = KnobKind> {
    prop::sample::select(KNOBS.to_vec())
}

pub fn any_error() -> impl Strategy<Value = CoreError> {
    prop::sample::select(ALL_ERRORS.to_vec())
}

pub fn any_supported_schema() -> impl Strategy<Value = u16> {
    prop::sample::select(SUPPORTED_SCHEMAS.to_vec())
}

pub fn any_verdict_kind() -> impl Strategy<Value = VerdictKind> {
    prop::sample::select(vec![
        VerdictKind::Admit,
        VerdictKind::Close,
        VerdictKind::Refuse,
    ])
}

/// Any verdict; non-canonical `Admit` codes are unrepresentable by construction.
pub fn any_verdict() -> impl Strategy<Value = Verdict> {
    (any_verdict_kind(), any::<u16>()).prop_map(|(kind, code)| match kind {
        VerdictKind::Admit => Verdict::Admit,
        VerdictKind::Close => Verdict::Close(code),
        VerdictKind::Refuse => Verdict::Refuse(code),
    })
}
