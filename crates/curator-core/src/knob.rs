//! Typed knob schema minima, monotone schema promotion and edit validation
//! (`SPEC-022` `HW-KNOB-001`, `HW-KNOB-002`, `HW-KNOB-004`; defects `B2`, `B3`,
//! `B5`, `B7`, `B9`).

use crate::types::{
    CoreError, KnobKind, ProfileSelKind, SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V5, SCHEMA_V7,
    SCHEMA_V11, SCHEMA_V12,
};

/// Minimum machine-config schema that can carry a knob (`SPEC-011`, `SPEC-022`).
///
/// `v1` allowed sources, `v2` environments & security posture, `v5` credential
/// store & runtimes, `v11` startup verification carrier, `v12` provider registry.
pub fn knob_min_schema(kind: KnobKind) -> u16 {
    match kind {
        KnobKind::AllowedSources => SCHEMA_V1,
        KnobKind::CurrentProfile
        | KnobKind::SourceSignersAll
        | KnobKind::SourceSignersFor
        | KnobKind::RequireSourceSigners
        | KnobKind::SecurityPosture
        | KnobKind::McpPackageAllowlist
        | KnobKind::PassableEnvNames
        | KnobKind::OverlaysAllowed
        | KnobKind::OverlaysFor
        | KnobKind::PermissionsFor
        | KnobKind::IsolationFor
        | KnobKind::NativeHomeFor => SCHEMA_V2,
        KnobKind::CredentialStoreDefault
        | KnobKind::CredentialStoreProfile
        | KnobKind::RuntimeEntry => SCHEMA_V5,
        KnobKind::StartupVerification => SCHEMA_V11,
        KnobKind::ProviderRoleEntry => SCHEMA_V12,
    }
}

/// Supported machine-config read carriers: `{1, 2, 3, 5, 7, 11, 12}`.
pub fn is_supported_read_schema(schema: u16) -> bool {
    schema == SCHEMA_V1
        || schema == SCHEMA_V2
        || schema == SCHEMA_V3
        || schema == SCHEMA_V5
        || schema == SCHEMA_V7
        || schema == SCHEMA_V11
        || schema == SCHEMA_V12
}

/// Validated machine-config schema carrier in `{1, 2, 3, 5, 7, 11, 12}`.
/// Private field enforces parsing via `parse_supported_config_schema`.
#[cfg_attr(feature = "debug", derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub struct SupportedConfigSchema {
    raw: u16,
}

/// Parses a raw machine-config schema version into a validated `SupportedConfigSchema`.
pub fn parse_supported_config_schema(raw: u16) -> Result<SupportedConfigSchema, CoreError> {
    if is_supported_read_schema(raw) {
        Ok(SupportedConfigSchema { raw })
    } else {
        Err(CoreError::UnsupportedSchemaVersion)
    }
}

/// Extracts the validated numeric schema version from a `SupportedConfigSchema`.
pub fn supported_config_schema_raw(schema: SupportedConfigSchema) -> u16 {
    schema.raw
}

fn check_supported_schema(schema: u16) -> Result<(), CoreError> {
    let _parsed = parse_supported_config_schema(schema)?;
    Ok(())
}

fn schema_max(a: u16, b: u16) -> u16 {
    if a >= b { a } else { b }
}

/// `schema' = max(schema, knob.min_schema())`; total over `SupportedConfigSchema`, never demotes (`B2`).
pub fn promote_schema_monotone(
    current: SupportedConfigSchema,
    kind: KnobKind,
) -> SupportedConfigSchema {
    SupportedConfigSchema {
        raw: schema_max(current.raw, knob_min_schema(kind)),
    }
}

/// System policy files accept the full supported schema set, including `v12`
/// (`B3`).
pub fn validate_system_schema(schema: u16) -> Result<(), CoreError> {
    check_supported_schema(schema)
}

/// Waiver `hash_version` is valid on every supported schema `>= 3`, including
/// `11` and `12` (`B9`).
pub fn validate_waiver_hash_version(schema: u16, has_hash_version: bool) -> Result<(), CoreError> {
    check_supported_schema(schema)?;
    if has_hash_version && schema < SCHEMA_V3 {
        Err(CoreError::InvalidKnobValue)
    } else {
        Ok(())
    }
}

/// `isolation.<sel>.<harness>`: `Named` is always addressable; the default
/// selector `*` is admitted on unlocked machines and refused when locked (`B5`).
pub fn validate_isolation_profile_sel(sel: ProfileSelKind, locked: bool) -> Result<(), CoreError> {
    match sel {
        ProfileSelKind::Named => Ok(()),
        ProfileSelKind::DefaultStar => check_not_locked(locked),
    }
}

fn check_not_locked(locked: bool) -> Result<(), CoreError> {
    if locked {
        Err(CoreError::LockedBySystem)
    } else {
        Ok(())
    }
}

/// Validates one knob edit and returns the validated promoted schema.
///
/// `dry_run` is intentionally not consulted: a dry run executes exactly the
/// same validation as an apply and only the durable write is skipped by the
/// shell (`B7`).
pub fn validate_knob_edit(
    kind: KnobKind,
    current_schema: u16,
    locked: bool,
    _dry_run: bool,
) -> Result<SupportedConfigSchema, CoreError> {
    check_not_locked(locked)?;
    let cur = parse_supported_config_schema(current_schema)?;
    Ok(promote_schema_monotone(cur, kind))
}
