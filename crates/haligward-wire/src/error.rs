//! Stable boundary errors; details never contain input documents or credentials.
use haligward_core::types::{CoreError, VerdictKind};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WireError {
    #[error("{}", WireError::from_core(*.0).code())]
    Core(CoreError),
    #[error("locked_by_system")]
    LockedBySystem,
    #[error("hardened_floor_violation")]
    HardenedFloorViolation,
    #[error("policy_path_untrusted")]
    PolicyPathUntrusted,
    #[error("config_unavailable")]
    ConfigUnavailable,
    #[error("config_preimage_changed")]
    ConfigPreimageChanged,
    #[error("invalid_source_identity")]
    InvalidSourceIdentity,
    #[error("ambiguous_knob_address")]
    AmbiguousKnobAddress,
    #[error("unknown_knob")]
    UnknownKnob,
    #[error("invalid_knob_value")]
    InvalidKnobValue,
    #[error("unsupported_schema_version")]
    UnsupportedSchemaVersion,
    #[error("duplicate_argument")]
    DuplicateArgument,
    #[error("source_not_allowed")]
    SourceNotAllowed,
    #[error("source_signers_missing")]
    SourceSignersMissing,
    #[error("signer_not_authorized")]
    SignerNotAuthorized,
    #[error("signer_alg_unsupported")]
    SignerAlgUnsupported,
    #[error("tag_commit_binding_mismatch")]
    TagCommitBindingMismatch,
    #[error("ssh_sig_invalid_namespace")]
    SshSigInvalidNamespace,
    #[error("same_repo_commit_mismatch")]
    SameRepoCommitMismatch,
    #[error("closure_cycle_detected")]
    ClosureCycleDetected,
    #[error("closure_budget_exceeded")]
    ClosureBudgetExceeded,
    #[error("non_root_weights")]
    NonRootWeightsForbidden,
    #[error("path_escape_refused")]
    PathEscapeRefused,
    #[error("path_invalid_component")]
    PathInvalidComponent,
    #[error("path_depth_exceeded")]
    PathDepthExceeded,
    #[error("unsupported_executable_skill")]
    UnsupportedExecutableSkill,
    #[error("hard_excluded_skill_path")]
    HardExcludedSkillPath,
    #[error("required_skill_file_missing")]
    RequiredSkillFileMissing,
    #[error("skill_bounds_exceeded")]
    SkillBoundsExceeded,
    #[error("ccj1_invalid_number")]
    CcjNumberOutOfBounds,
    #[error("skill_capability_denied")]
    SkillCapabilityDenied,
    #[error("skill_exec_bounds_exceeded")]
    SkillExecBoundsExceeded,
    #[error("unsupported_harness")]
    UnsupportedHarness,
    #[error("harness_disabled")]
    HarnessDisabled,
    #[error("provider_disabled")]
    ProviderDisabled,
    #[error("provider_env_override_refused")]
    ProviderEnvOverrideRefused,
    #[error("provider_response_overflow")]
    ProviderResponseOverflow,
    #[error("provider_timeout_out_of_bounds")]
    ProviderTimeoutOutOfBounds,
    #[error("publication_not_admitted")]
    PublicationNotAdmitted,
    #[error("publication_preimage_mismatch")]
    PublicationPreimageMismatch,
    #[error("unsupported_lock_schema")]
    UnsupportedLockSchema,
    #[error("unsupported_marker_schema")]
    UnsupportedMarkerSchema,
    #[error("evidence_unavailable")]
    EvidenceUnavailable,
    #[error("startup_verification_failed")]
    StartupVerificationFailed,
    #[error("credential_authority_unsupported")]
    CredentialAuthorityUnsupported,
    #[error("invalid_json")]
    InvalidJson,
    #[error("duplicate_json_key")]
    DuplicateKey,
    #[error("json_depth_exceeded")]
    DepthExceeded,
    #[error("source_signature_invalid")]
    SignatureInvalid,
    #[error("source_signature_invalid")]
    InvalidSshSig,
    #[error("lock_digest_mismatch")]
    LockDigestMismatch,
    #[error("invalid_query")]
    QuerySyntax,
    #[error("query_budget_exceeded")]
    QueryBudgetExceeded,
    #[error("unknown_provider_role")]
    UnknownProviderRole,
    #[error("invalid_provider_executable")]
    InvalidProviderExecutable,
    #[error("provider_invalid_response")]
    ProviderInvalidResponse,
    #[error("unknown_field")]
    UnknownField,
    #[error("unsupported_signature_format")]
    UnsupportedSignatureFormat,
    #[error("package_revoked")]
    PackageRevoked,
    #[error("unsupported_skill_dependency")]
    UnsupportedSkillDependency,
    #[error("mcp_contribution_policy_refused")]
    McpPolicyRefused,
}

impl WireError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Core(e) => Self::from_core(*e).code(),
            Self::LockedBySystem => "locked_by_system",
            Self::HardenedFloorViolation => "hardened_floor_violation",
            Self::PolicyPathUntrusted => "policy_path_untrusted",
            Self::ConfigUnavailable => "config_unavailable",
            Self::ConfigPreimageChanged => "config_preimage_changed",
            Self::InvalidSourceIdentity => "invalid_source_identity",
            Self::AmbiguousKnobAddress => "ambiguous_knob_address",
            Self::UnknownKnob => "unknown_knob",
            Self::InvalidKnobValue => "invalid_knob_value",
            Self::UnsupportedSchemaVersion => "unsupported_schema_version",
            Self::DuplicateArgument => "duplicate_argument",
            Self::SourceNotAllowed => "source_not_allowed",
            Self::SourceSignersMissing => "source_signers_missing",
            Self::SignerNotAuthorized => "signer_not_authorized",
            Self::SignerAlgUnsupported => "signer_alg_unsupported",
            Self::TagCommitBindingMismatch => "tag_commit_binding_mismatch",
            Self::SshSigInvalidNamespace => "ssh_sig_invalid_namespace",
            Self::SameRepoCommitMismatch => "same_repo_commit_mismatch",
            Self::ClosureCycleDetected => "closure_cycle_detected",
            Self::ClosureBudgetExceeded => "closure_budget_exceeded",
            Self::NonRootWeightsForbidden => "non_root_weights",
            Self::PathEscapeRefused => "path_escape_refused",
            Self::PathInvalidComponent => "path_invalid_component",
            Self::PathDepthExceeded => "path_depth_exceeded",
            Self::UnsupportedExecutableSkill => "unsupported_executable_skill",
            Self::HardExcludedSkillPath => "hard_excluded_skill_path",
            Self::RequiredSkillFileMissing => "required_skill_file_missing",
            Self::SkillBoundsExceeded => "skill_bounds_exceeded",
            Self::CcjNumberOutOfBounds => "ccj1_invalid_number",
            Self::SkillCapabilityDenied => "skill_capability_denied",
            Self::SkillExecBoundsExceeded => "skill_exec_bounds_exceeded",
            Self::UnsupportedHarness => "unsupported_harness",
            Self::HarnessDisabled => "harness_disabled",
            Self::ProviderDisabled => "provider_disabled",
            Self::ProviderEnvOverrideRefused => "provider_env_override_refused",
            Self::ProviderResponseOverflow => "provider_response_overflow",
            Self::ProviderTimeoutOutOfBounds => "provider_timeout_out_of_bounds",
            Self::PublicationNotAdmitted => "publication_not_admitted",
            Self::PublicationPreimageMismatch => "publication_preimage_mismatch",
            Self::UnsupportedLockSchema => "unsupported_lock_schema",
            Self::UnsupportedMarkerSchema => "unsupported_marker_schema",
            Self::EvidenceUnavailable => "evidence_unavailable",
            Self::StartupVerificationFailed => "startup_verification_failed",
            Self::CredentialAuthorityUnsupported => "credential_authority_unsupported",
            Self::InvalidJson => "invalid_json",
            Self::DuplicateKey => "duplicate_json_key",
            Self::DepthExceeded => "json_depth_exceeded",
            Self::SignatureInvalid | Self::InvalidSshSig => "source_signature_invalid",
            Self::LockDigestMismatch => "lock_digest_mismatch",
            Self::QuerySyntax => "invalid_query",
            Self::QueryBudgetExceeded => "query_budget_exceeded",
            Self::UnknownProviderRole => "unknown_provider_role",
            Self::InvalidProviderExecutable => "invalid_provider_executable",
            Self::ProviderInvalidResponse => "provider_invalid_response",
            Self::UnknownField => "unknown_field",
            Self::UnsupportedSignatureFormat => "unsupported_signature_format",
            Self::PackageRevoked => "package_revoked",
            Self::UnsupportedSkillDependency => "unsupported_skill_dependency",
            Self::McpPolicyRefused => "mcp_contribution_policy_refused",
        }
    }

    pub const fn core_error(&self) -> CoreError {
        match self {
            Self::Core(e) => *e,
            Self::LockedBySystem => CoreError::LockedBySystem,
            Self::HardenedFloorViolation | Self::PackageRevoked | Self::McpPolicyRefused => {
                CoreError::HardenedFloorViolation
            }
            Self::PolicyPathUntrusted => CoreError::PolicyPathUntrusted,
            Self::ConfigUnavailable => CoreError::ConfigUnavailable,
            Self::ConfigPreimageChanged => CoreError::ConfigPreimageChanged,
            Self::InvalidSourceIdentity => CoreError::InvalidSourceIdentity,
            Self::AmbiguousKnobAddress => CoreError::AmbiguousKnobAddress,
            Self::UnknownKnob | Self::UnknownProviderRole => CoreError::UnknownKnob,
            Self::InvalidKnobValue
            | Self::InvalidJson
            | Self::DuplicateKey
            | Self::DepthExceeded
            | Self::LockDigestMismatch
            | Self::QuerySyntax
            | Self::QueryBudgetExceeded
            | Self::InvalidProviderExecutable
            | Self::UnknownField
            | Self::UnsupportedSkillDependency => CoreError::InvalidKnobValue,
            Self::UnsupportedSchemaVersion => CoreError::UnsupportedSchemaVersion,
            Self::DuplicateArgument => CoreError::DuplicateArgument,
            Self::SourceNotAllowed => CoreError::SourceNotAllowed,
            Self::SourceSignersMissing => CoreError::SourceSignersMissing,
            Self::SignerNotAuthorized | Self::SignatureInvalid | Self::InvalidSshSig => {
                CoreError::SignerNotAuthorized
            }
            Self::SignerAlgUnsupported | Self::UnsupportedSignatureFormat => {
                CoreError::SignerAlgUnsupported
            }
            Self::TagCommitBindingMismatch => CoreError::TagCommitBindingMismatch,
            Self::SshSigInvalidNamespace => CoreError::SshSigInvalidNamespace,
            Self::SameRepoCommitMismatch => CoreError::SameRepoCommitMismatch,
            Self::ClosureCycleDetected => CoreError::ClosureCycleDetected,
            Self::ClosureBudgetExceeded => CoreError::ClosureBudgetExceeded,
            Self::NonRootWeightsForbidden => CoreError::NonRootWeightsForbidden,
            Self::PathEscapeRefused => CoreError::PathEscapeRefused,
            Self::PathInvalidComponent => CoreError::PathInvalidComponent,
            Self::PathDepthExceeded => CoreError::PathDepthExceeded,
            Self::UnsupportedExecutableSkill => CoreError::UnsupportedExecutableSkill,
            Self::HardExcludedSkillPath => CoreError::HardExcludedSkillPath,
            Self::RequiredSkillFileMissing => CoreError::RequiredSkillFileMissing,
            Self::SkillBoundsExceeded => CoreError::SkillBoundsExceeded,
            Self::CcjNumberOutOfBounds => CoreError::CcjNumberOutOfBounds,
            Self::SkillCapabilityDenied => CoreError::SkillCapabilityDenied,
            Self::SkillExecBoundsExceeded => CoreError::SkillExecBoundsExceeded,
            Self::UnsupportedHarness => CoreError::UnsupportedHarness,
            Self::HarnessDisabled => CoreError::HarnessDisabled,
            Self::ProviderDisabled => CoreError::ProviderDisabled,
            Self::ProviderEnvOverrideRefused => CoreError::ProviderEnvOverrideRefused,
            Self::ProviderResponseOverflow => CoreError::ProviderResponseOverflow,
            Self::ProviderTimeoutOutOfBounds => CoreError::ProviderTimeoutOutOfBounds,
            Self::PublicationNotAdmitted => CoreError::PublicationNotAdmitted,
            Self::PublicationPreimageMismatch => CoreError::PublicationPreimageMismatch,
            Self::UnsupportedLockSchema => CoreError::UnsupportedLockSchema,
            Self::UnsupportedMarkerSchema => CoreError::UnsupportedMarkerSchema,
            Self::EvidenceUnavailable | Self::ProviderInvalidResponse => {
                CoreError::EvidenceUnavailable
            }
            Self::StartupVerificationFailed => CoreError::StartupVerificationFailed,
            Self::CredentialAuthorityUnsupported => CoreError::CredentialAuthorityUnsupported,
        }
    }
}
impl WireError {
    pub fn verdict_kind(&self) -> VerdictKind {
        haligward_core::verdict::core_error_verdict_kind(self.core_error())
    }
}
impl From<WireError> for CoreError {
    fn from(value: WireError) -> Self {
        value.core_error()
    }
}
impl From<serde_json::Error> for WireError {
    fn from(_: serde_json::Error) -> Self {
        Self::InvalidJson
    }
}
pub type Result<T> = std::result::Result<T, WireError>;

impl From<CoreError> for WireError {
    fn from(error: CoreError) -> Self { Self::from_core(error) }
}
impl WireError {
    const fn from_core(error: CoreError) -> Self {
        match error {
            CoreError::LockedBySystem => Self::LockedBySystem,
            CoreError::HardenedFloorViolation => Self::HardenedFloorViolation,
            CoreError::PolicyPathUntrusted => Self::PolicyPathUntrusted,
            CoreError::ConfigUnavailable => Self::ConfigUnavailable,
            CoreError::ConfigPreimageChanged => Self::ConfigPreimageChanged,
            CoreError::InvalidSourceIdentity => Self::InvalidSourceIdentity,
            CoreError::AmbiguousKnobAddress => Self::AmbiguousKnobAddress,
            CoreError::UnknownKnob => Self::UnknownKnob,
            CoreError::InvalidKnobValue => Self::InvalidKnobValue,
            CoreError::UnsupportedSchemaVersion => Self::UnsupportedSchemaVersion,
            CoreError::DuplicateArgument => Self::DuplicateArgument,
            CoreError::SourceNotAllowed => Self::SourceNotAllowed,
            CoreError::SourceSignersMissing => Self::SourceSignersMissing,
            CoreError::SignerNotAuthorized => Self::SignerNotAuthorized,
            CoreError::SignerAlgUnsupported => Self::SignerAlgUnsupported,
            CoreError::TagCommitBindingMismatch => Self::TagCommitBindingMismatch,
            CoreError::SshSigInvalidNamespace => Self::SshSigInvalidNamespace,
            CoreError::SameRepoCommitMismatch => Self::SameRepoCommitMismatch,
            CoreError::ClosureCycleDetected => Self::ClosureCycleDetected,
            CoreError::ClosureBudgetExceeded => Self::ClosureBudgetExceeded,
            CoreError::NonRootWeightsForbidden => Self::NonRootWeightsForbidden,
            CoreError::PathEscapeRefused => Self::PathEscapeRefused,
            CoreError::PathInvalidComponent => Self::PathInvalidComponent,
            CoreError::PathDepthExceeded => Self::PathDepthExceeded,
            CoreError::UnsupportedExecutableSkill => Self::UnsupportedExecutableSkill,
            CoreError::HardExcludedSkillPath => Self::HardExcludedSkillPath,
            CoreError::RequiredSkillFileMissing => Self::RequiredSkillFileMissing,
            CoreError::SkillBoundsExceeded => Self::SkillBoundsExceeded,
            CoreError::CcjNumberOutOfBounds => Self::CcjNumberOutOfBounds,
            CoreError::SkillCapabilityDenied => Self::SkillCapabilityDenied,
            CoreError::SkillExecBoundsExceeded => Self::SkillExecBoundsExceeded,
            CoreError::UnsupportedHarness => Self::UnsupportedHarness,
            CoreError::HarnessDisabled => Self::HarnessDisabled,
            CoreError::ProviderDisabled => Self::ProviderDisabled,
            CoreError::ProviderEnvOverrideRefused => Self::ProviderEnvOverrideRefused,
            CoreError::ProviderResponseOverflow => Self::ProviderResponseOverflow,
            CoreError::ProviderTimeoutOutOfBounds => Self::ProviderTimeoutOutOfBounds,
            CoreError::PublicationNotAdmitted => Self::PublicationNotAdmitted,
            CoreError::PublicationPreimageMismatch => Self::PublicationPreimageMismatch,
            CoreError::UnsupportedLockSchema => Self::UnsupportedLockSchema,
            CoreError::UnsupportedMarkerSchema => Self::UnsupportedMarkerSchema,
            CoreError::EvidenceUnavailable => Self::EvidenceUnavailable,
            CoreError::StartupVerificationFailed => Self::StartupVerificationFailed,
            CoreError::CredentialAuthorityUnsupported => Self::CredentialAuthorityUnsupported,
        }
    }
}
