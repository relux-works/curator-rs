//! External plugin registry DTOs, `"ui"` preservation checks, and canonical preimage hashing (`SPEC-031`).
use crate::{Result, WireError, ident::{HarnessRef, PluginId, VendorRef}, json_ccj, providers_wire::{has_ascii_control, is_s4_forbidden_env_name, valid_env_key}};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_PLUGIN_ENTRIES: usize = 32;
pub const MAX_PLUGIN_ENTRY_BYTES: usize = 16 * 1024;
pub const MAX_PLUGIN_CONFIG_BYTES: usize = 8 * 1024;
pub const MAX_UI_SECTION_BYTES: usize = 64 * 1024;
pub const MAX_GUIDE_REPORT_BYTES: usize = 512 * 1024;
fn some_non_null<'de, D: serde::Deserializer<'de>, T: serde::Deserialize<'de>>(d: D) -> std::result::Result<Option<T>, D::Error> { T::deserialize(d).map(Some) }

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct VendorPluginEntry {
    pub binary: String, pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")] pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")] pub timeout_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub allowed_harnesses: Vec<HarnessRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub allowed_auth_env: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")] pub allow_usage_env: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub config: BTreeMap<String, Value>,
}
impl VendorPluginEntry {
    pub fn is_enabled(&self) -> bool { self.enabled.unwrap_or(true) }
    pub fn effective_timeout(&self) -> i64 { self.timeout_seconds.unwrap_or(10) }
    pub fn allows_usage_env(&self) -> bool { self.allow_usage_env.unwrap_or(false) }
    pub fn validate(&self) -> Result<()> { validate_entry_common(&self.binary, &self.sha256, self.effective_timeout(), &self.allowed_harnesses, &self.allowed_auth_env, &self.config, self) }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct HarnessPluginEntry {
    pub binary: String, pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")] pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")] pub timeout_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub allowed_vendors: Vec<VendorRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub allowed_credential_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub config: BTreeMap<String, Value>,
}
impl HarnessPluginEntry {
    pub fn is_enabled(&self) -> bool { self.enabled.unwrap_or(true) }
    pub fn effective_timeout(&self) -> i64 { self.timeout_seconds.unwrap_or(10) }
    pub fn validate(&self) -> Result<()> { validate_entry_common(&self.binary, &self.sha256, self.effective_timeout(), &self.allowed_vendors, &self.allowed_credential_targets, &self.config, self) }
}
fn validate_entry_common<T: Ord, S: Serialize>(bin: &str, sha: &str, timeout: i64, refs: &[T], envs: &[String], cfg: &BTreeMap<String, Value>, full: &S) -> Result<()> {
    validate_plugin_binary(bin)?; validate_sha256_pin(sha)?;
    if !(1..=60).contains(&timeout) || refs.len() > 16 || envs.len() > 16 || unique_count(refs) != refs.len()
        || unique_count(envs) != envs.len() || envs.iter().any(|k| is_forbidden_auth_grant_env(k)) { return Err(WireError::InvalidKnobValue); }
    validate_non_secret_config(cfg)?;
    if json_ccj::canonical(&serde_json::to_value(full)?)?.len() > MAX_PLUGIN_ENTRY_BYTES { return Err(WireError::InvalidKnobValue); }
    Ok(())
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct PluginBindingEntry {
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")] pub default_vendor: Option<VendorRef>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub model_vendors: BTreeMap<String, VendorRef>,
}
impl PluginBindingEntry {
    pub fn validate(&self) -> Result<()> {
        if (self.default_vendor.is_none() && self.model_vendors.is_empty()) || self.model_vendors.len() > 64
            || self.model_vendors.keys().any(|m| m.is_empty() || m.len() > 128 || m.chars().any(|c| c.is_whitespace() || c.is_control())) { return Err(WireError::InvalidKnobValue); }
        Ok(())
    }
}
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct PluginsConfig {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub vendors: BTreeMap<PluginId, VendorPluginEntry>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub harnesses: BTreeMap<PluginId, HarnessPluginEntry>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub bindings: BTreeMap<HarnessRef, PluginBindingEntry>,
}
impl PluginsConfig {
    pub fn is_empty(&self) -> bool { self.vendors.is_empty() && self.harnesses.is_empty() && self.bindings.is_empty() }
    pub fn from_config_value(raw: &Value) -> Result<Self> {
        let Some(p) = raw.get("plugins") else { return Ok(Self::default()); };
        if !p.is_object() { return Err(WireError::InvalidKnobValue); }
        let raw_b = p.get("bindings").and_then(Value::as_object).map_or(0, Map::len);
        let cfg: Self = serde_json::from_value(p.clone()).map_err(|_| WireError::InvalidKnobValue)?;
        if cfg.bindings.len() != raw_b { return Err(WireError::InvalidKnobValue); }
        cfg.validate_layer()?; Ok(cfg)
    }
    pub fn validate_layer(&self) -> Result<()> {
        if self.vendors.len() > MAX_PLUGIN_ENTRIES || self.harnesses.len() > MAX_PLUGIN_ENTRIES || self.bindings.len() > MAX_PLUGIN_ENTRIES { return Err(WireError::InvalidKnobValue); }
        for v in self.vendors.values() { v.validate()?; }
        for h in self.harnesses.values() { h.validate()?; }
        for b in self.bindings.values() { b.validate()?; }
        Ok(())
    }
    pub fn validate_effective(&self) -> Result<()> {
        self.validate_layer()?;
        for (h, b) in &self.bindings {
            if let HarnessRef::Plugin(id) = h && !self.harnesses.contains_key(id) { return Err(WireError::InvalidKnobValue); }
            if let Some(VendorRef::Plugin(id)) = &b.default_vendor && !self.vendors.contains_key(id) { return Err(WireError::InvalidKnobValue); }
            if b.model_vendors.values().any(|vr| matches!(vr, VendorRef::Plugin(id) if !self.vendors.contains_key(id))) { return Err(WireError::InvalidKnobValue); }
        }
        Ok(())
    }
    /// Canonical SHA-256 matching Go `extplugin.CanonicalPluginsSHA256` byte-for-byte.
    pub fn canonical_sha256(&self) -> Result<String> {
        if self.is_empty() { return Ok(json_ccj::sha256_hex(b"{}")); }
        let mut root = Map::new();
        if !self.bindings.is_empty() {
            root.insert("bindings".into(), Value::Object(self.bindings.iter().map(|(h, b)| {
                let mut e = Map::new();
                if let Some(dv) = &b.default_vendor { e.insert("default_vendor".into(), json!(dv.as_str())); }
                if !b.model_vendors.is_empty() { e.insert("model_vendors".into(), Value::Object(b.model_vendors.iter().map(|(k, v)| (k.clone(), json!(v.as_str()))).collect())); }
                (h.canonical().into(), Value::Object(e))
            }).collect()));
        }
        if !self.harnesses.is_empty() {
            let mut hm = Map::new();
            for (id, h) in &self.harnesses {
                let mut e = common_plugin_map(&h.binary, &h.sha256, h.is_enabled(), h.effective_timeout(), &h.config)?;
                insert_sorted(&mut e, "allowed_credential_targets", h.allowed_credential_targets.iter().map(String::as_str));
                insert_sorted(&mut e, "allowed_vendors", h.allowed_vendors.iter().map(VendorRef::as_str));
                hm.insert(id.as_str().into(), Value::Object(e));
            }
            root.insert("harnesses".into(), Value::Object(hm));
        }
        if !self.vendors.is_empty() {
            let mut vm = Map::new();
            for (id, v) in &self.vendors {
                let mut e = common_plugin_map(&v.binary, &v.sha256, v.is_enabled(), v.effective_timeout(), &v.config)?;
                e.insert("allow_usage_env".into(), json!(v.allows_usage_env()));
                insert_sorted(&mut e, "allowed_auth_env", v.allowed_auth_env.iter().map(String::as_str));
                insert_sorted(&mut e, "allowed_harnesses", v.allowed_harnesses.iter().map(HarnessRef::canonical));
                vm.insert(id.as_str().into(), Value::Object(e));
            }
            root.insert("vendors".into(), Value::Object(vm));
        }
        Ok(json_ccj::sha256_hex(&json_ccj::canonical(&Value::Object(root))?))
    }
    pub fn has_harness_plugin(&self, id: &str) -> bool { PluginId::parse(id).ok().is_some_and(|pid| self.harnesses.contains_key(&pid)) }
    pub fn vendor_allowed_auth_env_keys(&self) -> BTreeSet<String> {
        self.vendors.values().flat_map(|v| v.allowed_auth_env.iter()).cloned().collect()
    }
}
fn common_plugin_map(bin: &str, sha: &str, enabled: bool, timeout: i64, cfg: &BTreeMap<String, Value>) -> Result<Map<String, Value>> {
    let mut e = Map::new();
    e.insert("binary".into(), json!(bin)); e.insert("enabled".into(), json!(enabled));
    e.insert("sha256".into(), json!(sha)); e.insert("timeout_seconds".into(), json!(timeout));
    if !cfg.is_empty() { e.insert("config".into(), serde_json::to_value(cfg)?); }
    Ok(e)
}
fn insert_sorted<'a>(map: &mut Map<String, Value>, key: &str, items: impl Iterator<Item = &'a str>) {
    let mut vals: Vec<&'a str> = items.collect();
    if !vals.is_empty() { vals.sort_unstable(); map.insert(key.into(), json!(vals)); }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct StructuredAdapter { pub protocol: String, pub argv: Vec<String>, pub capabilities: Vec<String> }
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct CredentialBinding { pub vendor_id: String, pub vendor_origin: String, pub source_env: String, pub target_env: String }
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct EffectivePermissions { pub mode: String, pub locked: bool }
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct RuntimeGuideRequest {
    pub protocol: String, pub probe: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub curator_home: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub expected_plugins_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub auth_env_present: BTreeMap<String, bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub aggregate_timeout_ms: Option<u32>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct GuideHarnessRow {
    pub id: String, pub origin: String, pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub display_name: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub version: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub binary: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub wire_protocols: Vec<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub structured_adapter: Option<StructuredAdapter>, #[serde(default, skip_serializing_if = "Option::is_none")] pub error_code: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub detail: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct GuideVendorRow {
    pub id: String, pub origin: String, pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub display_name: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub version: Option<String>, #[serde(default, skip_serializing_if = "Vec::is_empty")] pub wire_protocols: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub compatible_harnesses: Vec<String>, #[serde(default, skip_serializing_if = "Vec::is_empty")] pub missing_auth_env: Vec<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub error_code: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub detail: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct GuideBindingRow {
    pub harness: String, #[serde(default, skip_serializing_if = "Option::is_none")] pub default_vendor: Option<String>, #[serde(default, skip_serializing_if = "BTreeMap::is_empty")] pub model_vendors: BTreeMap<String, String>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct GuideModelRow {
    pub id: String, pub vendor: String, pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub display_name: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub wire_protocol: Option<String>, #[serde(default, skip_serializing_if = "Vec::is_empty")] pub harnesses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub effort_support: Option<String>, #[serde(default, skip_serializing_if = "Vec::is_empty")] pub effort_vocabulary: Vec<String>, #[serde(default, skip_serializing_if = "Vec::is_empty")] pub tiers: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] #[serde(deny_unknown_fields)]
pub struct RuntimeGuideReport {
    pub protocol: String, pub provider: String, pub schema_version: u64, pub probed: bool, pub truncated: bool,
    pub harnesses: Vec<GuideHarnessRow>, pub vendors: Vec<GuideVendorRow>, pub bindings: Vec<GuideBindingRow>, pub models: Vec<GuideModelRow>,
}
impl RuntimeGuideReport {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_GUIDE_REPORT_BYTES { return Err(WireError::ProviderInvalidResponse); }
        let rep: Self = json_ccj::decode(bytes)?;
        let ok_origin = |s: &str| matches!(s, "builtin" | "plugin");
        let ok_status = |s: &str| matches!(s, "ready" | "degraded" | "unavailable" | "disabled" | "unprobed" | "error");
        if rep.protocol != crate::providers_wire::RUNTIME_PROVIDER_PROTOCOL || rep.schema_version != 1
            || rep.harnesses.iter().any(|h| !ok_origin(&h.origin) || !ok_status(&h.status))
            || rep.vendors.iter().any(|v| !ok_origin(&v.origin) || !ok_status(&v.status))
            || rep.models.iter().any(|m| !ok_origin(&m.origin))
        {
            return Err(WireError::ProviderInvalidResponse);
        }
        Ok(rep)
    }
}
fn unique_count<T: Ord>(items: &[T]) -> usize { items.iter().collect::<BTreeSet<_>>().len() }
pub fn validate_plugin_binary(e: &str) -> Result<()> {
    if !e.starts_with('/') || e.len() < 2 || e.ends_with('/') || e.trim() != e || e.len() > 512
        || e.chars().any(|c| c.is_control() || ";&|`$<>\"'*?[]{}()!".contains(c))
        || e.split('/').any(|s| s == "." || s == "..") { return Err(WireError::InvalidProviderExecutable); }
    Ok(())
}
pub fn validate_sha256_pin(s: &str) -> Result<()> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { return Err(WireError::InvalidKnobValue); }
    Ok(())
}
pub fn is_forbidden_auth_grant_env(key: &str) -> bool {
    if !valid_env_key(key) || key.len() > 64 { return true; }
    let u = key.to_ascii_uppercase();
    ["LD_", "DYLD_", "PYTHON", "NODE_", "PERL5", "BASH_FUNC_", "HALIGWARD_", "ARCHON_", "CURATOR_", "GIT_", "PIP_", "UV_"].iter().any(|p| u.starts_with(p))
        || crate::providers_wire::is_pkg_config_env(&u) || u.ends_with("_PROXY")
        || matches!(u.as_str(), "PATH" | "HOME" | "TMPDIR" | "TEMP" | "TMP" | "USER" | "LOGNAME" | "SHELL" | "IFS" | "ENV" | "BASH_ENV" | "SHELLOPTS" | "BASHOPTS" | "PS4" | "PROMPT_COMMAND" | "ZDOTDIR" | "XDG_CONFIG_HOME" | "XDG_CACHE_HOME" | "XDG_DATA_HOME" | "XDG_STATE_HOME" | "RES_OPTIONS" | "HOSTALIASES" | "LOCALDOMAIN" | "USERPROFILE" | "APPDATA" | "LOCALAPPDATA" | "PATHEXT" | "COMSPEC" | "WINDIR" | "SYSTEMROOT" | "__PYVENV_LAUNCHER__" | "RUBYOPT" | "RUBYLIB" | "PERLLIB" | "JAVA_TOOL_OPTIONS" | "_JAVA_OPTIONS" | "GCONV_PATH" | "SSH_AUTH_SOCK" | "SSL_CERT_FILE" | "SSL_CERT_DIR" | "REQUESTS_CA_BUNDLE" | "CURL_CA_BUNDLE" | "CSK_PROJECT_ROOT" | "CLAUDE_CONFIG_DIR" | "CODEX_HOME" | "KIMI_CODE_HOME" | "ANTIGRAVITY_HOME" | "ANTIGRAVITY_APP_DATA_DIR" | "PI_CODING_AGENT_DIR" | "AGY_ADC_AUTH" | "AGY_CLI_FORCE_FILE_TOKEN_STORAGE" | "AGY_CLI_DISABLE_AUTO_UPDATE" | "CLAUDECODE")
}
pub fn is_protected_unset_env(key: &str) -> bool {
    if !valid_env_key(key) || key.len() > 64 { return true; }
    let u = key.to_ascii_uppercase();
    ["CURATOR_", "HALIGWARD_", "ARCHON_"].iter().any(|p| u.starts_with(p))
        || matches!(u.as_str(), "PATH" | "HOME" | "USER" | "LOGNAME" | "TMPDIR" | "TEMP" | "TMP" | "CLAUDE_CONFIG_DIR" | "CODEX_HOME" | "KIMI_CODE_HOME" | "ANTIGRAVITY_HOME" | "ANTIGRAVITY_APP_DATA_DIR" | "PI_CODING_AGENT_DIR" | "AGY_CLI_FORCE_FILE_TOKEN_STORAGE" | "AGY_CLI_DISABLE_AUTO_UPDATE")
}
pub fn is_admitted_credential_target(target: &str, harness_targets: &[String]) -> bool {
    !is_forbidden_auth_grant_env(target) && (target == crate::providers_wire::GOOGLE_GENAI_CREDENTIAL_ENV
        || matches!(target, "OPENAI_API_KEY" | "ANTHROPIC_API_KEY" | "ANTHROPIC_AUTH_TOKEN" | "GOOGLE_API_KEY" | "KIMI_API_KEY" | "MOONSHOT_API_KEY" | "DASHSCOPE_API_KEY")
        || harness_targets.iter().any(|t| t == target))
}
pub fn builtin_vendor_default_auth_env(vendor_id: &str) -> Option<&'static str> {
    match vendor_id { "openai" => Some("OPENAI_API_KEY"), "anthropic" => Some("ANTHROPIC_API_KEY"), "google" => Some(crate::providers_wire::GOOGLE_GENAI_CREDENTIAL_ENV), "moonshot" => Some("MOONSHOT_API_KEY"), "alibaba" => Some("DASHSCOPE_API_KEY"), _ => None }
}
pub fn is_forbidden_overlay_env(key: &str) -> bool {
    is_forbidden_auth_grant_env(key) || is_s4_forbidden_env_name(key) || matches!(key.to_ascii_uppercase().as_str(), "ANTHROPIC_AUTH_TOKEN" | "DASHSCOPE_API_KEY")
}
pub fn validate_non_secret_config(cfg: &BTreeMap<String, Value>) -> Result<()> {
    if cfg.is_empty() { return Ok(()); }
    if cfg.len() > 64 { return Err(WireError::InvalidKnobValue); }
    let v = serde_json::to_value(cfg)?;
    if json_ccj::canonical(&v)?.len() > MAX_PLUGIN_CONFIG_BYTES { return Err(WireError::InvalidKnobValue); }
    walk_json(&v, 0, true)
}
/// Validates explicitly owned top-level `"ui"` object on `MachineConfig` (`HW-PLUG-003`).
pub fn validate_ui_section(v: &Value) -> Result<()> {
    if !v.is_object() || json_ccj::canonical(v)?.len() > MAX_UI_SECTION_BYTES { return Err(WireError::InvalidKnobValue); }
    walk_json(v, 0, false)
}
fn walk_json(v: &Value, depth: usize, reject_secret_keys: bool) -> Result<()> {
    if depth > 8 { return Err(WireError::InvalidKnobValue); }
    match v {
        Value::Object(m) => for (k, child) in m {
            if reject_secret_keys && ["secret", "token", "password", "passwd", "api_key", "apikey", "private_key", "bearer", "credential"].iter().any(|b| k.to_ascii_lowercase().contains(b)) { return Err(WireError::InvalidKnobValue); }
            walk_json(child, depth + 1, reject_secret_keys)?;
        },
        Value::Array(a) => for child in a { walk_json(child, depth + 1, reject_secret_keys)?; },
        Value::String(s) if has_ascii_control(s) => return Err(WireError::InvalidKnobValue),
        _ => {}
    }
    Ok(())
}
fn decode_bounded_entry<T: for<'de> Deserialize<'de>>(v: &Value, bounded: bool) -> Result<T> {
    if !v.is_object() || (bounded && json_ccj::canonical(v)?.len() > MAX_PLUGIN_ENTRY_BYTES) { return Err(WireError::InvalidKnobValue); }
    serde_json::from_value(v.clone()).map_err(|_| WireError::InvalidKnobValue)
}
pub fn decode_vendor_plugin(v: &Value) -> Result<VendorPluginEntry> { let e: VendorPluginEntry = decode_bounded_entry(v, true)?; e.validate()?; Ok(e) }
pub fn decode_harness_plugin(v: &Value) -> Result<HarnessPluginEntry> { let e: HarnessPluginEntry = decode_bounded_entry(v, true)?; e.validate()?; Ok(e) }
pub fn decode_plugin_binding(v: &Value) -> Result<PluginBindingEntry> { let e: PluginBindingEntry = decode_bounded_entry(v, false)?; e.validate()?; Ok(e) }
