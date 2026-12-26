//! Pinned shared closed types, hex constants, and refusal/closure codes (`SPEC-021`, `SPEC-022`).
//! Zero external dependencies; Aeneas-clean (`LRL-01`, `LRL-03`).

pub const SCHEMA_V1: u16 = 0x0001;
pub const SCHEMA_V2: u16 = 0x0002;
pub const SCHEMA_V3: u16 = 0x0003;
pub const SCHEMA_V5: u16 = 0x0005;
pub const SCHEMA_V7: u16 = 0x0007;
pub const SCHEMA_V11: u16 = 0x000B;
pub const SCHEMA_V12: u16 = 0x000C;

pub const MAX_CANONICAL_ID_LEN: u32 = 0x1000; // 4096
pub const MAX_CLOSURE_NODES: u32 = 0x0100; // 256
pub const MAX_CLOSURE_EDGES: u32 = 0x0400; // 1024
pub const MAX_PROVIDER_RESPONSE_BYTES: u64 = 0x0010_0000; // 1 MiB
pub const MAX_PROVIDER_TIMEOUT_SECS: u32 = 0x012C; // 300
pub const MAX_PATH_DEPTH: u32 = 0x0040; // 64
pub const MAX_SKILL_NAME_LEN: u32 = 0x0040; // 64
pub const MAX_SKILL_DESC_LEN: u32 = 0x0400; // 1024
pub const MAX_CCJ_SAFE_INT: i64 = 0x001F_FFFF_FFFF_FFFF; // 2^53 - 1
pub const MIN_CCJ_SAFE_INT: i64 = -0x001F_FFFF_FFFF_FFFF; // -(2^53 - 1)

/// Verdict code carried by every canonical `Admit` verdict.
pub const VERDICT_ADMIT_CODE: u16 = 0x0000;

pub const HARNESS_ANTIGRAVITY_BIT: u32 = 0x0001;
pub const HARNESS_CLAUDE_CODE_BIT: u32 = 0x0002;
pub const HARNESS_CODEX_CLI_BIT: u32 = 0x0004;
pub const HARNESS_KIMI_CODE_BIT: u32 = 0x0008;
pub const HARNESS_PI_BIT: u32 = 0x0010;
pub const HARNESS_ALL_MASK: u32 = 0x001F;

pub const LOCK_SCHEMA_V1: u16 = 0x0001;
pub const LOCK_SCHEMA_V2: u16 = 0x0002;
pub const LOCK_SCHEMA_V4: u16 = 0x0004;
pub const LOCK_SCHEMA_V5: u16 = 0x0005;
pub const LOCK_SCHEMA_V6: u16 = 0x0006;

pub const MARKER_SCHEMA_V1: u16 = 0x0001;
pub const MARKER_SCHEMA_V2: u16 = 0x0002;
pub const MARKER_SCHEMA_V3: u16 = 0x0003;
pub const MARKER_SCHEMA_V4: u16 = 0x0004;
pub const MARKER_SCHEMA_V7: u16 = 0x0007;

pub const SKILL_CAP_ALL_MASK: u32 = 0x001F;
pub const SKILL_SUPPORT_ALL_MASK: u32 = 0x0007;
pub const MAX_SKILL_OUTPUT_BYTES: u32 = 0x0002_0000;
pub const INERT_MODE_FORBIDDEN_MASK: u32 = 0x0E5B;

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum VerdictKind {
    Admit,
    Refuse,
    Close,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum ObservationKind {
    Present,
    Absent,
    Unavailable,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum Posture {
    Permissive,
    Hardened,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum Harness {
    Antigravity,
    ClaudeCode,
    CodexCli,
    KimiCode,
    Pi,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum ProviderRole {
    RuntimeProvider,
    SessionHost,
    SeatProvider,
    CapabilityProxy,
    EgressFirewall,
    SkillRuntime,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum SkillRuntimeMode {
    Inert,
    ScriptV1,
    BuildGoV1,
    BuildCargoV1,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum SystemPolicyDecision {
    Absent,
    Trusted,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum PathStepKind {
    Normal,
    Dot,
    DotDot,
    Absolute,
    ForbiddenByte,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum FileDecision {
    Include,
    Exclude,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub struct SourceTrustInput {
    pub posture: Posture,
    pub source_allowed: bool,
    pub require_signers: bool,
    pub system_locked_waiver: bool,
    pub signer_configured: bool,
    pub signer_in_allowlist: bool,
    pub alg: SigAlg,
    pub sig_verified: bool,
    pub is_tag: bool,
    pub tag_target_matches: bool,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub struct SkillExecRequest {
    pub timeout_seconds: u32,
    pub provider_timeout_seconds: u32,
    pub max_output_bytes: u32,
    pub isolated: bool,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum SigAlg {
    SshEd25519,
    SkSshEd25519,
    ReservedPq,
    ClassicalWeak,
    Unsigned,
    Unknown,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum WinnerRule {
    HigherWeight,
    LowerWeight,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum PlacementRule {
    WinnerLast,
    WinnerFirst,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum OrderCmp {
    Less,
    Equal,
    Greater,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum ProfileSelKind {
    DefaultStar,
    Named,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum KnobKind {
    SourceSignersAll,
    SourceSignersFor,
    RequireSourceSigners,
    AllowedSources,
    SecurityPosture,
    CurrentProfile,
    McpPackageAllowlist,
    PassableEnvNames,
    OverlaysAllowed,
    OverlaysFor,
    PermissionsFor,
    IsolationFor,
    CredentialStoreDefault,
    CredentialStoreProfile,
    NativeHomeFor,
    ProviderRoleEntry,
    RuntimeEntry,
    StartupVerification,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum PublicationPhase {
    Planned,
    Staged,
    Committed,
    Recovered,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum CoreError {
    // Policy & verdict refusals/closures
    LockedBySystem,
    HardenedFloorViolation,
    PolicyPathUntrusted,
    ConfigUnavailable,
    ConfigPreimageChanged,
    // Knob & schema errors
    InvalidSourceIdentity,
    AmbiguousKnobAddress,
    UnknownKnob,
    InvalidKnobValue,
    UnsupportedSchemaVersion,
    DuplicateArgument,
    // Source trust & SSHSIG errors
    SourceNotAllowed,
    SourceSignersMissing,
    SignerNotAuthorized,
    SignerAlgUnsupported,
    TagCommitBindingMismatch,
    SshSigInvalidNamespace,
    // Closure & ordering errors
    SameRepoCommitMismatch,
    ClosureCycleDetected,
    ClosureBudgetExceeded,
    NonRootWeightsForbidden,
    // Path & skill errors
    PathEscapeRefused,
    PathInvalidComponent,
    PathDepthExceeded,
    UnsupportedExecutableSkill,
    HardExcludedSkillPath,
    RequiredSkillFileMissing,
    SkillBoundsExceeded,
    CcjNumberOutOfBounds,
    SkillCapabilityDenied,
    SkillExecBoundsExceeded,
    // Harness, provider & publication errors
    UnsupportedHarness,
    HarnessDisabled,
    ProviderDisabled,
    ProviderEnvOverrideRefused,
    ProviderResponseOverflow,
    ProviderTimeoutOutOfBounds,
    PublicationNotAdmitted,
    PublicationPreimageMismatch,
    UnsupportedLockSchema,
    UnsupportedMarkerSchema,
    EvidenceUnavailable,
    StartupVerificationFailed,
    CredentialAuthorityUnsupported,
}

#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub enum Verdict {
    Admit,
    Refuse(u16),
    Close(u16),
}
