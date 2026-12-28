//! Lossless config documents: absent, null, false, empty collections, schema,
//! and known extension metadata survive edits without applying load defaults.
//! Only provider-owned audit backends/grants are open JSON sections.
use crate::{
    Result, WireError,
    ident::{HarnessExt, PresetName, ProfileId, SourceId, provider_role},
    json_ccj,
    providers_wire::{MAX_PRESETS, PresetEntry, ProviderEntry},
};
use curator_core::types::Harness;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct ConfigDoc(Value);
impl ConfigDoc {
    pub fn raw(&self) -> &Value {
        &self.0
    }
    pub fn canonical(&self) -> Result<Vec<u8>> {
        json_ccj::canonical(&self.0)
    }
    pub fn schema_version(&self) -> u16 {
        self.0.get("schema_version").and_then(Value::as_u64).unwrap_or(1) as u16
    }
    pub fn from_value(raw: Value, system: bool) -> Result<Self> {
        validate_config(&raw, system)?;
        Ok(Self(raw))
    }
    pub fn parse(bytes: &[u8], system: bool) -> Result<Self> {
        Self::from_value(json_ccj::parse(bytes)?, system)
    }
}
macro_rules! config_type {
    ($name:ident, $system:literal) => {
        #[derive(Debug, Clone, PartialEq, Serialize)]
        #[serde(transparent)]
        pub struct $name(pub ConfigDoc);
        impl $name {
            pub fn parse(bytes: &[u8]) -> Result<Self> {
                Ok(Self(ConfigDoc::parse(bytes, $system)?))
            }
            pub fn canonical(&self) -> Result<Vec<u8>> {
                self.0.canonical()
            }
            pub fn raw(&self) -> &Value {
                self.0.raw()
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
                Self::parse(raw.get().as_bytes()).map_err(serde::de::Error::custom)
            }
        }
    };
}
config_type!(MachineConfig, false);
config_type!(SystemConfig, true);
pub(crate) fn object(v: &Value) -> Result<&Map<String, Value>> {
    v.as_object().ok_or(WireError::InvalidKnobValue)
}
pub(crate) fn array(v: &Value) -> Result<&Vec<Value>> {
    v.as_array().ok_or(WireError::InvalidKnobValue)
}
pub(crate) fn string(v: &Value) -> Result<&str> {
    v.as_str().ok_or(WireError::InvalidKnobValue)
}
pub(crate) fn member<'a>(v: &'a Value, key: &str) -> Result<&'a Value> {
    v.get(key).ok_or(WireError::InvalidKnobValue)
}
pub(crate) fn enumeration(v: &Value, values: &str) -> Result<()> {
    if values.split('|').any(|s| v.as_str() == Some(s)) { Ok(()) } else { Err(WireError::InvalidKnobValue) }
}
/// Compact closed-object schema: s string, b bool, n integer, a array,
/// o object, l string array, ? nullable. A trailing ! requires the field.
pub(crate) fn shape<'a>(v: &'a Value, schema: &str) -> Result<&'a Map<String, Value>> {
    shape_opts(v, schema, false)
}
pub(crate) fn shape_open<'a>(v: &'a Value, schema: &str) -> Result<&'a Map<String, Value>> {
    shape_opts(v, schema, true)
}
fn shape_opts<'a>(v: &'a Value, schema: &str, open: bool) -> Result<&'a Map<String, Value>> {
    let obj = object(v)?;
    if !open {
        for key in obj.keys() {
            if !schema.split_whitespace().any(|f| f.split_once(':').is_some_and(|(k, _)| k.trim_end_matches('!') == key)) {
                return Err(WireError::UnknownField);
            }
        }
    }
    for field in schema.split_whitespace() {
        let (key, kind) = field.split_once(':').ok_or(WireError::InvalidKnobValue)?;
        let Some(v) = obj.get(key.trim_end_matches('!')) else {
            if key.ends_with('!') {
                return Err(WireError::InvalidKnobValue);
            }
            continue;
        };
        if kind.ends_with('?') && v.is_null() {
            continue;
        }
        let valid = match kind.trim_end_matches('?') {
            "s" => v.is_string(),
            "b" => v.is_boolean(),
            "n" => v.as_i64().is_some(),
            "a" => v.is_array(),
            "o" => v.is_object(),
            "l" => v.as_array().is_some_and(|a| a.iter().all(Value::is_string)),
            _ => false,
        };
        if !valid {
            return Err(WireError::InvalidKnobValue);
        }
    }
    Ok(obj)
}
fn harness_key(s: &str) -> Result<()> {
    if Harness::parse(s)?.canonical() != s {
        return Err(WireError::UnsupportedHarness);
    }
    Ok(())
}
fn strings(v: &Value) -> Result<()> {
    for s in array(v)? {
        string(s)?;
    }
    Ok(())
}
pub fn validate_startup(v: &Value) -> Result<u8> {
    shape(v, "level!:n")?;
    let level = member(v, "level")?.as_u64().filter(|n| *n <= 3).ok_or(WireError::InvalidKnobValue)?;
    Ok(level as u8)
}
pub fn validate_signers(v: &Value, all: bool) -> Result<()> {
    if all {
        let mut folded = BTreeSet::new();
        for (source, signers) in object(v)? {
            if SourceId::parse(source)?.as_str() != source || !folded.insert(source.to_ascii_lowercase()) {
                return Err(WireError::InvalidSourceIdentity);
            }
            validate_signers(signers, false)?;
        }
    } else {
        for signer in array(v)? {
            shape(signer, "type!:s key:s fingerprint:s")?;
            match member(signer, "type")?.as_str() {
                Some("ssh") => {
                    if signer.get("fingerprint").is_some() {
                        return Err(WireError::InvalidKnobValue);
                    }
                    crate::sshsig::parse_public_key(string(member(signer, "key")?)?)?;
                }
                Some("gpg") => {
                    let fp = string(member(signer, "fingerprint")?)?;
                    if signer.get("key").is_some()
                        || fp.len() != 40
                        || !fp.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())
                    {
                        return Err(WireError::InvalidKnobValue);
                    }
                }
                _ => return Err(WireError::InvalidKnobValue),
            }
        }
    }
    Ok(())
}
pub fn validate_overlays(v: &Value) -> Result<()> {
    for entry in array(v)? {
        shape(entry, "source!:s range:s tag:s revision:s directory:s weight:n")?;
        if string(member(entry, "source")?)?.is_empty() {
            return Err(WireError::InvalidKnobValue);
        }
    }
    Ok(())
}
pub fn validate_runtime_for(harness: Harness, v: &Value) -> Result<()> {
    validate_runtime(v)?;
    if harness == Harness::Pi
        && v.get("allowed_models").and_then(Value::as_array).into_iter().flatten().any(|m| {
            m.get("reasoning").and_then(Value::as_array).into_iter().flatten().any(|r| r.as_str() != Some("none"))
        })
    {
        return Err(WireError::InvalidKnobValue);
    }
    Ok(())
}
pub fn validate_runtime(v: &Value) -> Result<()> {
    let obj = shape(v, "enabled:b binary:s adapter:s credential_store:s allowed_models:a notes:s")?;
    if ["binary", "adapter"].iter().any(|k| obj.get(*k).and_then(Value::as_str).is_some_and(|s| s.chars().any(char::is_control)))
        || obj.get("notes").and_then(Value::as_str).is_some_and(|s| s.chars().any(crate::providers_wire::hidden)) {
        return Err(WireError::InvalidKnobValue);
    }
    if let Some(v) = v.get("credential_store") {
        enumeration(v, "native|file|keychain")?;
    }
    if let Some(models) = v.get("allowed_models") {
        let mut seen = BTreeSet::new();
        for m in array(models)? {
            shape(m, "id!:s tiers:l reasoning:l notes:s")?;
            let id = string(member(m, "id")?)?;
            if id.is_empty()
                || id.chars().count() > 128
                || id.chars().any(|c| c.is_whitespace() || c.is_control())
                || m.get("notes").and_then(Value::as_str).is_some_and(|s| s.chars().any(crate::providers_wire::hidden))
                || !seen.insert(id)
            {
                return Err(WireError::InvalidKnobValue);
            }
            for (key, allowed) in
                [("tiers", "lead|flagship|heavy|mid|fast"), ("reasoning", "none|minimal|low|medium|high|xhigh|max")]
            {
                if let Some(values) = m.get(key) {
                    let mut unique = BTreeSet::new();
                    for x in array(values)? {
                        enumeration(x, allowed)?;
                        if !unique.insert(string(x)?) {
                            return Err(WireError::InvalidKnobValue);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
fn launcher_reference(v: &Value) -> Result<&str> {
    let s = string(v)?;
    if s.is_empty() || s.len() > 4096 || s.trim() != s || s.chars().any(char::is_control) {
        return Err(WireError::InvalidKnobValue);
    }
    Ok(s)
}
fn valid_grant_endpoint(raw: &str) -> bool {
    if raw.len() > 4096
        || raw.contains(['@', '?', '#', '\\'])
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return false;
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = if let Some(ip) = authority.strip_prefix('[') {
        let Some((host, suffix)) = ip.split_once(']') else {
            return false;
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        let port = if suffix.is_empty() {
            None
        } else {
            let Some(port) = suffix.strip_prefix(':') else {
                return false;
            };
            Some(port)
        };
        (host, port)
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(h, p)| (h, Some(p)));
        if host.len() > 253 || host.split('.').any(|label| {
            label.is_empty() || label.len() > 63
                || !label.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                || !label.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
                || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }) {
            return false;
        }
        (host, port)
    };
    if host.is_empty()
        || port.is_some_and(|p| {
            p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || !p.parse::<u16>().is_ok_and(|n| n > 0)
        })
    {
        return false;
    }
    // Inspect decoded path segments too: percent-encoded dot traversal is still traversal.
    let mut decoded = Vec::new();
    let mut chars = path.bytes();
    while let Some(b) = chars.next() {
        if b == b'%' {
            let Some(a) = chars.next().and_then(|b| (b as char).to_digit(16)) else {
                return false;
            };
            let Some(b) = chars.next().and_then(|b| (b as char).to_digit(16)) else {
                return false;
            };
            decoded.push((a * 16 + b) as u8);
        } else {
            decoded.push(b);
        }
    }
    let Ok(path) = std::str::from_utf8(&decoded) else {
        return false;
    };
    !path.contains('\\')
        && !path.chars().any(char::is_control)
        && !path.split('/').any(|p| p == "." || p == "..")
}
fn validate_extensions(v: &Value) -> Result<()> {
    shape(v, "claude_auth:o grant_service:o proxy:o")?;
    if let Some(p) = v.get("proxy") {
        shape(p, "profile!:s")?;
        launcher_reference(member(p, "profile")?)?;
    }
    if let Some(g) = v.get("grant_service") {
        shape(g, "endpoint!:s")?;
        let ep = string(member(g, "endpoint")?)?;
        if !valid_grant_endpoint(ep) {
            return Err(WireError::InvalidKnobValue);
        }
    }
    if let Some(a) = v.get("claude_auth") {
        shape(a, "type!:s store!:o")?;
        enumeration(member(a, "type")?, "oauth")?;
        let store = member(a, "store")?;
        match member(store, "type")?.as_str() {
            Some("file") => {
                shape(store, "type!:s path!:s")?;
                let path = launcher_reference(member(store, "path")?)?;
                if !path.starts_with('/')
                    || (path != "/"
                        && path
                            .split('/')
                            .skip(1)
                            .any(|p| p.is_empty() || p == "." || p == ".."))
                {
                    return Err(WireError::InvalidKnobValue);
                }
            }
            Some("keychain") => {
                shape(store, "type!:s service!:s account!:s")?;
                launcher_reference(member(store, "service")?)?;
                launcher_reference(member(store, "account")?)?;
            }
            _ => return Err(WireError::InvalidKnobValue),
        }
    }
    Ok(())
}
fn validate_environments(v: &Value, schema: u64) -> Result<()> {
    let obj = shape(
        v,
        "credential_store:o claude_settings_mode:o? current_profile:s? scoped_current:o? overlays:o? overlay_default_weight:n overlays_allowed:b precedence:o? forms:o? system_prompt_files:o? targets:o? isolation:o? xdg_seed_allowlist:l? passable_env_names:l? mcp_package_allowlist:l? shadow_acknowledged:a? secret_material_waivers:a? transitive_system_modules:s system_module_waivers:a backup_retention:n require_current_profile:s? in_place_mode:o? provider_directories:l permissions:o source_signers:o require_source_signers:b native_home:o",
    )?;
    for (key, value) in obj {
        if value.is_null() {
            continue;
        }
        match key.as_str() {
            "current_profile" | "require_current_profile" => {
                ProfileId::parse(string(value)?)?;
            }
            "source_signers" => validate_signers(value, true)?,
            "overlays" => {
                for (p, v) in object(value)? {
                    ProfileId::parse(p)?;
                    validate_overlays(v)?;
                }
            }
            "precedence" => {
                shape(value, "winner!:s placement!:s")?;
                enumeration(member(value, "winner")?, "higher-weight|lower-weight")?;
                enumeration(member(value, "placement")?, "winner-last|winner-first")?;
            }
            "credential_store" | "isolation" => {
                if key == "credential_store" && schema < 5 {
                    return Err(WireError::UnsupportedSchemaVersion);
                }
                for (p, hs) in object(value)? {
                    if p != "*" {
                        ProfileId::parse(p)?;
                    }
                    for (h, mode) in object(hs)? {
                        harness_key(h)?;
                        enumeration(mode, if key == "isolation" { "shared|isolated" } else { "native|file|keychain" })?;
                    }
                }
            }
            "native_home" => for (h, v) in object(value)? {
                harness_key(h)?;
                if string(v)?.chars().any(char::is_control) { return Err(WireError::InvalidKnobValue); }
            },
            "permissions" | "forms" | "claude_settings_mode" | "in_place_mode" | "scoped_current" => {
                for (p, v) in object(value)? {
                    ProfileId::parse(p)?;
                    match key.as_str() {
                        "permissions" => enumeration(v, "native|yolo")?,
                        "forms" => enumeration(v, "monolithic|referenced")?,
                        "claude_settings_mode" => enumeration(v, "native|read-only")?,
                        "in_place_mode" => enumeration(v, "linked|copied")?,
                        _ => {
                            ProfileId::parse(string(v)?)?;
                        }
                    }
                }
            }
            "system_prompt_files" => {
                for (p, v) in object(value)? {
                    ProfileId::parse(p)?;
                    shape(v, "pi!:s")?;
                    enumeration(member(v, "pi")?, "off|append|replace")?;
                }
            }
            "targets" => {
                for (p, v) in object(value)? {
                    ProfileId::parse(p)?;
                    shape(v, "participation:s consented:b")?;
                    if let Some(p) = v.get("participation") {
                        enumeration(p, "auto|off|enabled")?;
                    }
                }
            }
            "shadow_acknowledged" => {
                for v in array(value)? {
                    shape(v, "env!:s path!:s")?;
                }
            }
            "system_module_waivers" => {
                for v in array(value)? {
                    shape(v, "package!:s reason!:s")?;
                }
            }
            "secret_material_waivers" => {
                for v in array(value)? {
                    shape(v, "pin!:s file!:s span!:a reason!:s hash_version:n")?;
                    let schema_u16 =
                        u16::try_from(schema).map_err(|_| WireError::UnsupportedSchemaVersion)?;
                    if let Some(h) = v.get("hash_version") {
                        curator_core::knob::validate_waiver_hash_version(schema_u16, true).map_err(WireError::Core)?;
                        if h.as_u64() != Some(2) { return Err(WireError::UnsupportedSchemaVersion); }
                    }
                    let span = array(member(v, "span")?)?;
                    if span.len() != 2 || !span.iter().all(|n| n.as_u64().is_some()) {
                        return Err(WireError::InvalidKnobValue);
                    }
                }
            }
            "transitive_system_modules" => enumeration(value, "drop|error")?,
            "backup_retention" | "overlay_default_weight" if value.as_u64().is_none() => {
                return Err(WireError::InvalidKnobValue);
            }
            _ => {}
        }
    }
    Ok(())
}
fn validate_config(v: &Value, system: bool) -> Result<()> {
    json_ccj::canonical(v)?;
    // Preset shape errors precede even the schema-one posture restriction.
    if v.get("presets").is_some_and(|p| !p.is_object()) {
        return Err(WireError::InvalidKnobValue);
    }
    if v.get("schema_version").and_then(Value::as_u64) == Some(1)
        && (v.get("security_posture").is_some() || v.get("environments").is_some())
    {
        return Err(WireError::UnsupportedSchemaVersion);
    }
    let obj = shape(
        v,
        "schema_version!:n skills_root:s default_agents:l preferred_locale:s? adapter_mode:s worktree_alias_pattern:s projects:o allowed_sources:l audit:o? security_posture:s audit_registries:a? disable_builtin_registries:b execution:o? build_ssh:o? build_https:o? script_interpreters:o? script_diagnostics_dir:s? environments:o extensions:o runtimes:o providers:o attachments:o services:o seat_services:o presets:o plugins:o ui:o startup_verification:o locked:l",
    )?;
    let raw_schema = member(v, "schema_version")?
        .as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .ok_or(WireError::UnsupportedSchemaVersion)?;
    let parsed_schema = curator_core::knob::parse_supported_config_schema(raw_schema)?;
    let schema = u64::from(curator_core::knob::supported_config_schema_raw(parsed_schema));
    if !system {
        if string(member(v, "skills_root")?)?.is_empty() {
            return Err(WireError::InvalidKnobValue);
        }
        object(member(v, "projects")?)?;
    }
    if !system && obj.contains_key("locked") {
        return Err(WireError::UnknownField);
    }
    if system && obj.contains_key("ui") {
        return Err(WireError::UnknownField);
    }
    for (key, value) in obj {
        if value.is_null() {
            continue;
        }
        match key.as_str() {
            "skills_root" | "worktree_alias_pattern" if string(value)?.chars().any(char::is_control) => return Err(WireError::InvalidKnobValue),
            "preferred_locale" if string(value)?.chars().any(crate::providers_wire::hidden) => return Err(WireError::InvalidKnobValue),
            "adapter_mode" => enumeration(value, "auto|symlink|copy")?,
            "security_posture" => enumeration(value, "permissive|hardened")?,
            "default_agents" => {
                for h in array(value)? {
                    harness_key(string(h)?)?;
                }
            }
            "environments" => validate_environments(value, schema)?,
            "extensions" => {
                if schema < 7 {
                    return Err(WireError::UnsupportedSchemaVersion);
                }
                validate_extensions(value)?;
            }
            "startup_verification" => {
                if schema < 11 {
                    return Err(WireError::UnsupportedSchemaVersion);
                }
                validate_startup(value)?;
            }
            "services" => {
                if schema < 12 { return Err(WireError::UnsupportedSchemaVersion); }
                let map = object(value)?;
                if map.len() > crate::providers_wire::MAX_SERVICES { return Err(WireError::InvalidKnobValue); }
                for (name, entry) in map {
                    crate::ident::ServiceName::parse(name)?;
                    crate::providers_wire::decode_service_entry(entry)?;
                }
            }
            "seat_services" => {
                if schema < 12 { return Err(WireError::UnsupportedSchemaVersion); }
                let map = object(value)?;
                if map.len() > 256 { return Err(WireError::InvalidKnobValue); }
                let mut all = std::collections::BTreeMap::new();
                for (seat, entry) in map {
                    crate::ident::SeatName::parse(seat)?;
                    all.insert(seat.clone(), crate::providers_wire::decode_seat_service_bindings(entry)?);
                }
                crate::providers_wire::validate_seat_services_exclusivity(&all)?;
            }
            "presets" => {
                if schema < 12 { return Err(WireError::UnsupportedSchemaVersion); }
                let map = object(value)?;
                if map.len() > MAX_PRESETS { return Err(WireError::InvalidKnobValue); }
                for (name, entry) in map {
                    PresetName::parse(name)?;
                    PresetEntry::parse(entry.clone())?;
                }
            }
            "plugins" => {
                if schema < 12 { return Err(WireError::UnsupportedSchemaVersion); }
                crate::plugins::PluginsConfig::from_config_value(v)?;
            }
            "ui" => {
                crate::plugins::validate_ui_section(value)?;
            }
            "runtimes" | "providers" | "attachments" => {
                if schema < 5 {
                    return Err(WireError::UnsupportedSchemaVersion);
                }
                for (name, entry) in object(value)? {
                    if key == "runtimes" {
                        harness_key(name)?;
                        validate_runtime_for(Harness::parse(name)?, entry)?;
                    } else if key == "providers" {
                        provider_role(name)?;
                        let entry: ProviderEntry = serde_json::from_value(entry.clone())?;
                        entry.validate()?;
                    } else {
                        crate::ident::AttachmentSlot::parse(name)?;
                        let entry: crate::providers_wire::AttachmentEntry =
                            serde_json::from_value(entry.clone())?;
                        entry.validate()?;
                    }
                }
            }
            // Unwired knobs fail closed when active; their empty legacy carriers stay readable.
            "projects" | "execution" if !object(value)?.is_empty() => return Err(WireError::InvalidKnobValue),
            "audit_registries" if !array(value)?.is_empty() => return Err(WireError::InvalidKnobValue),
            "script_diagnostics_dir" if !string(value)?.is_empty() => return Err(WireError::InvalidKnobValue),
            "disable_builtin_registries" if value.as_bool() != Some(false) => {
                return Err(WireError::InvalidKnobValue);
            }
            "audit" => {
                shape(
                    value,
                    "enabled:b mode:s fail_on:s backend:s model:s? allow_cloud:b max_request_bytes:n backends:o grants:a revocations:l source_policy:o? registry_policy:s snapshot_max_age_seconds:n snapshot_clock_skew_seconds:n cache_ttl_seconds:n offline_grace_seconds:n",
                )?;
                if value.get("source_policy").and_then(Value::as_object).is_some_and(|p| !p.is_empty()) {
                    return Err(WireError::InvalidKnobValue);
                }
                // Go: `[sha256:]<64 hex>` or `source:<non-blank pattern>`.
                for r in value.get("revocations").map(array).transpose()?.into_iter().flatten() {
                    let r = string(r)?;
                    let hash = r.strip_prefix("sha256:").unwrap_or(r);
                    let source = r.strip_prefix("source:").is_some_and(|p| !p.trim().is_empty());
                    if !source && (hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit())) {
                        return Err(WireError::InvalidKnobValue);
                    }
                }
            }
            "build_https" => {
                for entry in object(value)?.values() {
                    shape(entry, "token:s token_env:s username:s")?;
                    if entry.get("token").is_some() == entry.get("token_env").is_some() {
                        return Err(WireError::InvalidKnobValue);
                    }
                }
            }
            "build_ssh" => {
                for entry in object(value)?.values() {
                    let fields = object(entry)?;
                    if fields.keys().any(|k| !["agent", "identity", "known_hosts"].contains(&k.as_str())) {
                        return Err(WireError::UnknownField);
                    }
                    for (k, v) in fields {
                        if !(v.is_string() || k == "agent" && v.is_boolean()) {
                            return Err(WireError::InvalidKnobValue);
                        }
                    }
                    if !fields.contains_key("agent") && !fields.contains_key("identity") {
                        return Err(WireError::InvalidKnobValue);
                    }
                }
            }
            "script_interpreters" => {
                // `node-v1` stays readable so existing v12 configs load; nothing ever runs it.
                for (k, v) in object(value)? {
                    if !["python3-v1", "sh-v1", "node-v1"].contains(&k.as_str()) {
                        return Err(WireError::UnknownField);
                    }
                    if string(v)?.chars().any(char::is_control) { return Err(WireError::InvalidKnobValue); }
                }
            }
            "locked" => {
                strings(value)?;
                let mut seen = BTreeSet::new();
                for key in array(value)? {
                    let key = string(key)?;
                    if !lockable(key) {
                        return Err(WireError::InvalidKnobValue);
                    }
                    let canon = match key.strip_prefix("plugins.bindings.") {
                        Some(h) => format!("plugins.bindings.{}", crate::ident::HarnessRef::parse(h)?.canonical()),
                        None => key.to_owned(),
                    };
                    if !seen.insert(canon) {
                        return Err(WireError::InvalidKnobValue);
                    }
                    let exists = if let Some(seat) = key.strip_prefix("seat_services.") {
                        v.get("seat_services").and_then(|x| x.get(seat)).is_some()
                    } else if let Some(h) = key.strip_prefix("plugins.bindings.") {
                        let target = crate::ident::HarnessRef::parse(h)?;
                        v.get("plugins").and_then(|p| p.get("bindings")).and_then(Value::as_object)
                            .is_some_and(|m| m.keys().any(|k| crate::ident::HarnessRef::parse(k).ok().as_ref() == Some(&target)))
                    } else if key.starts_with("plugins.") {
                        key.split('.').try_fold(v, |cur, seg| cur.get(seg)).is_some()
                    } else if let Some((head, tail)) = key.split_once('.') {
                        v.get(head).and_then(|x| x.get(tail)).is_some()
                    } else {
                        obj.contains_key(key)
                    };
                    if !exists {
                        return Err(WireError::InvalidKnobValue);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}
fn lockable(key: &str) -> bool {
    if key == "presets" || key.strip_prefix("presets.").is_some_and(|n| PresetName::parse(n).is_ok()) {
        return true;
    }
    if key == "services" || key.strip_prefix("services.").is_some_and(|n| crate::ident::ServiceName::parse(n).is_ok())
        || key == "seat_services" || key.strip_prefix("seat_services.").is_some_and(|n| crate::ident::SeatName::parse(n).is_ok()) {
        return true;
    }
    if key == "plugins"
        || key == "plugins.vendors"
        || key.strip_prefix("plugins.vendors.").is_some_and(|id| crate::ident::PluginId::parse(id).is_ok())
        || key == "plugins.harnesses"
        || key.strip_prefix("plugins.harnesses.").is_some_and(|id| crate::ident::PluginId::parse(id).is_ok())
        || key == "plugins.bindings"
        || key.strip_prefix("plugins.bindings.").is_some_and(|h| crate::ident::HarnessRef::parse(h).is_ok())
    {
        return true;
    }
    if let Some(role) = key.strip_prefix("providers.") {
        return provider_role(role).is_ok();
    }
    if let Some(slot) = key.strip_prefix("attachments.") {
        return crate::ident::AttachmentSlot::parse(slot).is_ok();
    }
    "startup_verification audit_registries disable_builtin_registries allowed_sources audit security_posture providers attachments environments.overlays_allowed environments.precedence environments.mcp_package_allowlist environments.passable_env_names environments.require_current_profile environments.isolation environments.transitive_system_modules environments.require_source_signers environments.provider_directories environments.permissions environments.source_signers".split_whitespace().any(|k| k == key)
}
