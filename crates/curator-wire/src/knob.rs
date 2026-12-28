//! Closed addresses with schema-directed values. Strings are never JSON-sniffed.
use crate::{
    Result, WireError,
    ident::{HarnessExt, HarnessRef, PluginId, PresetName, ProfileId, SeatName, ServiceName, SourceId, provider_name, provider_role},
    json_ccj,
    plugins::{HarnessPluginEntry, PluginBindingEntry, VendorPluginEntry, decode_harness_plugin, decode_plugin_binding, decode_vendor_plugin},
    providers_wire::{PresetEntry, SeatServiceBinding, ServiceEntry, decode_seat_service_bindings, decode_service_entry},
};
use curator_core::types::{Harness, ProviderRole};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileSel {
    Default,
    Named(ProfileId),
}
impl ProfileSel {
    pub fn parse(s: &str) -> Result<Self> {
        if s == "*" {
            Ok(Self::Default)
        } else {
            Ok(Self::Named(ProfileId::parse(s)?))
        }
    }
    pub fn as_str(&self) -> &str {
        match self {
            Self::Default => "*",
            Self::Named(p) => p.as_str(),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnobAddress {
    SourceSignersAll,
    SourceSignersFor {
        source: SourceId,
    },
    RequireSourceSigners,
    AllowedSources,
    SecurityPosture,
    CurrentProfile,
    McpPackageAllowlist,
    PassableEnvNames,
    OverlaysAllowed,
    Overlays {
        profile: ProfileId,
    },
    Permissions {
        profile: ProfileId,
    },
    Isolation {
        profile: ProfileSel,
        harness: Harness,
    },
    CredentialStoreDefault {
        harness: Harness,
    },
    CredentialStoreProfile {
        profile: ProfileId,
        harness: Harness,
    },
    NativeHome {
        harness: Harness,
    },
    Preset { name: PresetName },
    Provider {
        role: ProviderRole,
    },
    Attachment {
        slot: String,
    },
    Service { name: ServiceName },
    SeatServices { seat: SeatName },
    PluginVendor { id: PluginId },
    PluginHarness { id: PluginId },
    PluginBinding { harness: HarnessRef },
    Runtime {
        harness: Harness,
    },
    StartupVerification,
}
pub fn parse_knob_string(s: &str) -> Result<KnobAddress> {
    let s = s.strip_prefix("environments.").unwrap_or(s);
    if let Some(source) = s.strip_prefix("source_signers.") {
        return Ok(KnobAddress::SourceSignersFor {
            source: SourceId::parse(source)?,
        });
    }
    if let Some(seat) = s.strip_prefix("seat_services.") { return Ok(KnobAddress::SeatServices { seat: SeatName::parse(seat)? }); }
    let parts: Vec<String> = s.split('.').map(str::to_owned).collect();
    let limit = match parts.first().map(String::as_str) {
        Some("permissions" | "overlays" | "presets" | "services") => 2,
        Some("credential_store" | "isolation" | "plugins") => 3,
        _ => usize::MAX,
    };
    if parts.len() > limit {
        return Err(WireError::AmbiguousKnobAddress);
    }
    // credential_store.<profile>.<harness> has no string ambiguity until a
    // profile itself contains dots; the array form is the lossless spelling.
    parse_knob_path(&parts)
}
pub fn parse_knob_path(segments: &[String]) -> Result<KnobAddress> {
    let parts: Vec<&str> = segments.iter().map(String::as_str).collect();
    use KnobAddress::*;
    Ok(match parts.as_slice() {
        ["environments", tail @ ..] => {
            return parse_knob_path(&tail.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        }
        ["source_signers"] => SourceSignersAll,
        ["source_signers", source] => SourceSignersFor {
            source: SourceId::parse(source)?,
        },
        ["require_source_signers"] => RequireSourceSigners,
        ["allowed_sources"] => AllowedSources,
        ["security_posture"] => SecurityPosture,
        ["current_profile"] => CurrentProfile,
        ["mcp_package_allowlist"] => McpPackageAllowlist,
        ["passable_env_names"] => PassableEnvNames,
        ["overlays_allowed"] => OverlaysAllowed,
        ["startup_verification"] => StartupVerification,
        ["overlays", p] => Overlays {
            profile: ProfileId::parse(p)?,
        },
        ["permissions", p] => Permissions {
            profile: ProfileId::parse(p)?,
        },
        ["isolation", p, h] => Isolation {
            profile: ProfileSel::parse(p)?,
            harness: Harness::parse(h)?,
        },
        ["credential_store", h] | ["credential_store", "*", h] => CredentialStoreDefault {
            harness: Harness::parse(h)?,
        },
        ["credential_store", p, h] => CredentialStoreProfile {
            profile: ProfileId::parse(p)?,
            harness: Harness::parse(h)?,
        },
        ["native_home", h] => NativeHome {
            harness: Harness::parse(h)?,
        },
        ["presets", name] => Preset { name: PresetName::parse(name)? },
        ["providers", role] => Provider {
            role: provider_role(role)?,
        },
        ["attachments", slot] => {
            crate::ident::AttachmentSlot::parse(slot)?;
            Attachment {
                slot: (*slot).to_owned(),
            }
        }
        ["services", name] => Service { name: ServiceName::parse(name)? },
        ["seat_services", seat] => SeatServices { seat: SeatName::parse(seat)? },
        ["plugins", "vendors", id] => PluginVendor { id: PluginId::parse(id)? },
        ["plugins", "harnesses", id] => PluginHarness { id: PluginId::parse(id)? },
        ["plugins", "bindings", h] => PluginBinding { harness: HarnessRef::parse(h)? },
        ["runtimes", h] => Runtime {
            harness: Harness::parse(h)?,
        },
        _ => return Err(WireError::UnknownKnob),
    })
}
pub fn render_knob_path(address: &KnobAddress) -> Vec<String> {
    use KnobAddress::*;
    match address {
        SourceSignersFor { source } => vec!["source_signers".into(), source.to_string()],
        Overlays { profile } => vec!["overlays".into(), profile.to_string()],
        Permissions { profile } => vec!["permissions".into(), profile.to_string()],
        Isolation { profile, harness } => vec![
            "isolation".into(),
            profile.as_str().into(),
            harness.canonical().into(),
        ],
        CredentialStoreDefault { harness } => vec![
            "credential_store".into(),
            "*".into(),
            harness.canonical().into(),
        ],
        CredentialStoreProfile { profile, harness } => {
            vec![
                "credential_store".into(),
                profile.to_string(),
                harness.canonical().into(),
            ]
        }
        NativeHome { harness } => vec!["native_home".into(), harness.canonical().into()],
        Preset { name } => vec!["presets".into(), name.to_string()],
        Provider { role } => vec!["providers".into(), provider_name(*role).into()],
        Attachment { slot } => vec!["attachments".into(), slot.clone()],
        Service { name } => vec!["services".into(), name.to_string()],
        SeatServices { seat } => vec!["seat_services".into(), seat.to_string()],
        PluginVendor { id } => vec!["plugins".into(), "vendors".into(), id.to_string()],
        PluginHarness { id } => vec!["plugins".into(), "harnesses".into(), id.to_string()],
        PluginBinding { harness } => vec!["plugins".into(), "bindings".into(), harness.canonical().into()],
        Runtime { harness } => vec!["runtimes".into(), harness.canonical().into()],
        _ => vec![
            match address {
                SourceSignersAll => "source_signers",
                RequireSourceSigners => "require_source_signers",
                AllowedSources => "allowed_sources",
                SecurityPosture => "security_posture",
                CurrentProfile => "current_profile",
                McpPackageAllowlist => "mcp_package_allowlist",
                PassableEnvNames => "passable_env_names",
                OverlaysAllowed => "overlays_allowed",
                _ => "startup_verification",
            }
            .into(),
        ],
    }
}
impl KnobAddress {
    pub fn kind(&self) -> curator_core::KnobKind {
        use curator_core::KnobKind;
        match self {
            Self::SourceSignersAll => KnobKind::SourceSignersAll,
            Self::SourceSignersFor { .. } => KnobKind::SourceSignersFor,
            Self::RequireSourceSigners => KnobKind::RequireSourceSigners,
            Self::AllowedSources => KnobKind::AllowedSources,
            Self::SecurityPosture => KnobKind::SecurityPosture,
            Self::CurrentProfile => KnobKind::CurrentProfile,
            Self::McpPackageAllowlist => KnobKind::McpPackageAllowlist,
            Self::PassableEnvNames => KnobKind::PassableEnvNames,
            Self::OverlaysAllowed => KnobKind::OverlaysAllowed,
            Self::Overlays { .. } => KnobKind::OverlaysFor,
            Self::Permissions { .. } => KnobKind::PermissionsFor,
            Self::Isolation { .. } => KnobKind::IsolationFor,
            Self::CredentialStoreDefault { .. } => KnobKind::CredentialStoreDefault,
            Self::CredentialStoreProfile { .. } => KnobKind::CredentialStoreProfile,
            Self::NativeHome { .. } => KnobKind::NativeHomeFor,
            Self::Preset { .. } | Self::Provider { .. } | Self::Attachment { .. }
            | Self::Service { .. } | Self::SeatServices { .. }
            | Self::PluginVendor { .. } | Self::PluginHarness { .. } | Self::PluginBinding { .. } => KnobKind::ProviderRoleEntry,
            Self::Runtime { .. } => KnobKind::RuntimeEntry,
            Self::StartupVerification => KnobKind::StartupVerification,
        }
    }
    pub fn min_schema(&self) -> u16 {
        curator_core::knob_min_schema(self.kind())
    }
}
#[derive(Debug, Clone, PartialEq)]
pub enum KnobValue {
    Boolean(bool),
    String(String),
    Strings(Vec<String>),
    Null,
    SourceSigners(Value),
    Overlays(Value),
    Preset(PresetEntry),
    Provider(crate::providers_wire::ProviderEntry),
    Attachment(crate::providers_wire::AttachmentEntry),
    Service(ServiceEntry),
    SeatServices(Vec<SeatServiceBinding>),
    PluginVendor(VendorPluginEntry),
    PluginHarness(HarnessPluginEntry),
    PluginBinding(PluginBindingEntry),
    Runtime(Value),
    StartupVerification(u8),
}
/// The input is already typed (for example the DSL AST). JSON callers use
/// parse_knob_value_json; text adapters must explicitly construct a string.
pub fn parse_knob_value(address: &KnobAddress, value: Value) -> Result<KnobValue> {
    use KnobAddress::*;
    let invalid = WireError::InvalidKnobValue;
    json_ccj::canonical(&value)?;
    match address {
        RequireSourceSigners | OverlaysAllowed => {
            Ok(KnobValue::Boolean(value.as_bool().ok_or(invalid)?))
        }
        CurrentProfile if value.is_null() => Ok(KnobValue::Null),
        PassableEnvNames if value.is_null() => Ok(KnobValue::Null),
        AllowedSources => {
            let list: Vec<String> = serde_json::from_value(value).map_err(|_| invalid.clone())?;
            if list.iter().any(|s| !crate::ident::is_valid_source_prefix(s)) { return Err(invalid); }
            Ok(KnobValue::Strings(list))
        }
        McpPackageAllowlist | PassableEnvNames => Ok(KnobValue::Strings(
            serde_json::from_value(value).map_err(|_| invalid)?,
        )),
        SourceSignersAll | SourceSignersFor { .. } => {
            crate::config::validate_signers(&value, matches!(address, SourceSignersAll))?;
            Ok(KnobValue::SourceSigners(value))
        }
        Overlays { .. } => {
            crate::config::validate_overlays(&value)?;
            Ok(KnobValue::Overlays(value))
        }
        Preset { .. } => Ok(KnobValue::Preset(PresetEntry::parse(value)?)),
        Provider { .. } => {
            let p: crate::providers_wire::ProviderEntry =
                serde_json::from_value(value).map_err(|_| invalid)?;
            p.validate()?;
            Ok(KnobValue::Provider(p))
        }
        Attachment { .. } => {
            let a: crate::providers_wire::AttachmentEntry =
                serde_json::from_value(value).map_err(|_| invalid)?;
            a.validate()?;
            Ok(KnobValue::Attachment(a))
        }
        Service { .. } => Ok(KnobValue::Service(decode_service_entry(&value)?)),
        SeatServices { .. } => Ok(KnobValue::SeatServices(decode_seat_service_bindings(&value)?)),
        PluginVendor { .. } => Ok(KnobValue::PluginVendor(decode_vendor_plugin(&value)?)),
        PluginHarness { .. } => Ok(KnobValue::PluginHarness(decode_harness_plugin(&value)?)),
        PluginBinding { .. } => Ok(KnobValue::PluginBinding(decode_plugin_binding(&value)?)),
        Runtime { harness } => {
            crate::config::validate_runtime_for(*harness, &value)?;
            Ok(KnobValue::Runtime(value))
        }
        StartupVerification => {
            let level = crate::config::validate_startup(&value)?;
            Ok(KnobValue::StartupVerification(level))
        }
        _ => {
            let s = value.as_str().ok_or(invalid.clone())?;
            let valid = match address {
                SecurityPosture => ["permissive", "hardened"].contains(&s),
                Permissions { .. } => ["native", "yolo"].contains(&s),
                Isolation { .. } => ["shared", "isolated"].contains(&s),
                CredentialStoreDefault { .. } | CredentialStoreProfile { .. } => {
                    ["native", "file", "keychain"].contains(&s)
                }
                CurrentProfile => ProfileId::parse(s).is_ok(),
                NativeHome { .. } => !s.is_empty() && !s.chars().any(char::is_control),
                _ => false,
            };
            if !valid {
                return Err(invalid);
            }
            Ok(KnobValue::String(s.to_owned()))
        }
    }
}
pub fn parse_knob_value_json(address: &KnobAddress, bytes: &[u8]) -> Result<KnobValue> {
    parse_knob_value(address, json_ccj::parse(bytes)?)
}
