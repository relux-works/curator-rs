//! Pinned external DTOs; no provider execution or ambient environment access.
use crate::{Result, WireError, context::CompactionPolicy, ident::{AttachmentSlot, HarnessExt, HarnessRef, SeatName, ServiceName}, json_ccj, plugins::{CredentialBinding, EffectivePermissions, PluginsConfig, StructuredAdapter, is_protected_unset_env}, skill::{FsScope, SkillCapabilities}};
use curator_core::types::{Harness, SkillRuntimeMode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
pub const RUNTIME_PROVIDER_PROTOCOL: &str = "runtime-provider/v1";
pub const SKILL_RUNTIME_PROTOCOL: &str = "skill-runtime/v1";
pub const ATTACHMENT_PROVIDER_PROTOCOL: &str = "attachment-provider/v1";
pub const ATTACHMENTS_RESOLVED_PROTOCOL: &str = "curator-attachments-resolved/v1";
pub const MAX_ATTACHMENT_RESPONSE_BYTES: u64 = 64 * 1024;
pub const MAX_PRESETS: usize = 64;
pub const MAX_PRESET_SEATS: usize = 64;
pub const MAX_PRESET_DESCRIPTION_BYTES: usize = 256;
pub const MAX_LAUNCH_UI_BYTES: usize = 16 * 1024;
const LAUNCH_UI_TOKENS: [&str; 21] = [
    "user_prompt", "user_bar", "external_badge", "assistant_text", "heading", "thought", "tool_running",
    "tool_ok", "tool_err", "code_inline", "code_block", "link", "hairline", "input_prompt", "input_text",
    "task_dot", "task_text", "status_left", "status_right", "slash_popup", "slash_selected",
];
pub fn valid_ui_preset(raw: &str) -> bool { matches!(raw, "antigravity-dark" | "high-contrast" | "light" | "mono") }
fn valid_hex_color(raw: &str) -> bool { raw.strip_prefix('#').is_some_and(|h| h.len() == 6 && h.bytes().all(|b| b.is_ascii_hexdigit())) }
pub fn check_launch_ui_bytes(len: usize) -> Result<()> { if len > MAX_LAUNCH_UI_BYTES { Err(WireError::InvalidKnobValue) } else { Ok(()) } }
pub fn validate_launch_ui(v: &Value) -> Result<()> {
    let Some(obj) = v.as_object() else { return Err(WireError::InvalidKnobValue); };
    for (k, val) in obj {
        let ok = match k.as_str() {
            "preset" => val.as_str().is_some_and(valid_ui_preset),
            "max_input_rows" => val.as_u64().is_some_and(|n| (1..=20).contains(&n)),
            "max_task_rows" => val.as_u64().is_some_and(|n| n <= 10),
            "show_thoughts" => val.as_str().is_some_and(|s| matches!(s, "collapsed" | "expanded" | "hidden")),
            "show_tool_details" => val.as_str().is_some_and(|s| matches!(s, "collapsed" | "expanded")),
            "glyph_set" => val.as_str().is_some_and(|s| matches!(s, "unicode" | "ascii")),
            "tokens" => val.as_object().is_some_and(|t| t.iter().all(|(tk, tv)| LAUNCH_UI_TOKENS.contains(&tk.as_str())
                && tv.as_object().is_some_and(|st| st.iter().all(|(sk, sv)| match sk.as_str() {
                    "fg" | "bg" => sv.is_null() || sv.as_str().is_some_and(valid_hex_color),
                    "bold" | "italic" | "dim" | "underline" => sv.is_boolean(),
                    _ => false,
                })))),
            _ => false,
        };
        if !ok { return Err(WireError::InvalidKnobValue); }
    }
    check_launch_ui_bytes(json_ccj::canonical(v)?.len())?;
    crate::plugins::validate_ui_section(v)?;
    Ok(())
}

pub(crate) fn hidden(c: char) -> bool {
    c.is_control() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202F}'
        | '\u{2060}'..='\u{206F}' | '\u{FEFF}')
}
pub fn sanitize_display(s: &str) -> String {
    s.replace(hidden, "�")
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPresetEntry {
    seats: Vec<String>,
    #[serde(default)]
    description: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "serde_json::Map<String, Value>")]
pub struct PresetEntry {
    pub seats: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}
impl TryFrom<serde_json::Map<String, Value>> for PresetEntry {
    type Error = WireError;
    fn try_from(map: serde_json::Map<String, Value>) -> Result<Self> {
        let raw: RawPresetEntry = serde_json::from_value(Value::Object(map))
            .map_err(|_| WireError::InvalidKnobValue)?;
        let entry = Self { seats: raw.seats, description: raw.description };
        entry.validate()?;
        Ok(entry)
    }
}
impl PresetEntry {
    pub fn validate(&self) -> Result<()> {
        if !(1..=MAX_PRESET_SEATS).contains(&self.seats.len())
            || self.description.as_ref().is_some_and(|d| d.is_empty()
                || d.len() > MAX_PRESET_DESCRIPTION_BYTES || d.chars().any(hidden)) {
            return Err(WireError::InvalidKnobValue);
        }
        let mut seen = std::collections::BTreeSet::new();
        for seat in &self.seats {
            SeatName::parse(seat)?;
            if !seen.insert(seat.to_ascii_lowercase()) { return Err(WireError::InvalidKnobValue); }
        }
        Ok(())
    }
    pub fn parse(value: Value) -> Result<Self> {
        if !value.is_object() { return Err(WireError::InvalidKnobValue); }
        let entry: Self = serde_json::from_value(value).map_err(|_| WireError::InvalidKnobValue)?;
        entry.validate()?;
        Ok(entry)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatAttachment {
    pub slot: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub required: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
}
fn is_none_or_empty<T>(value: &Option<Vec<T>>) -> bool {
    value.as_ref().is_none_or(Vec::is_empty)
}
fn is_none_or_empty_str(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(str::is_empty)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "snake_case")] pub enum CompactionAction { Unsupported, NativeSlash, SessionRotate }
impl<'de> Deserialize<'de> for CompactionAction { fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> { match String::deserialize(d)?.as_str() { "unsupported" => Ok(Self::Unsupported), "native_slash" => Ok(Self::NativeSlash), "session_rotate" => Ok(Self::SessionRotate), _ => Err(serde::de::Error::custom("invalid action")) } } }
#[derive(Debug, Clone, PartialEq, Eq, Serialize)] pub struct LaunchCompaction { #[serde(default, skip_serializing_if = "Option::is_none")] pub policy: Option<CompactionPolicy>, #[serde(default, skip_serializing_if = "Option::is_none")] pub action: Option<CompactionAction>, #[serde(default, skip_serializing_if = "Option::is_none")] pub adapter_id: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] pub verified_release: Option<String> }
impl<'de> Deserialize<'de> for LaunchCompaction { fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
    let v = Value::deserialize(d)?; let m = crate::config::shape(&v, "policy:s action:s adapter_id:s verified_release:s").map_err(serde::de::Error::custom)?;
    let s = |k| m.get(k).and_then(Value::as_str).map(|v| (!v.is_empty()).then_some(v).ok_or_else(|| serde::de::Error::custom("empty field"))).transpose();
    Ok(Self { policy: s("policy")?.map(|v| serde_json::from_value(Value::String(v.into())).map_err(serde::de::Error::custom)).transpose()?, action: s("action")?.map(|v| serde_json::from_value(Value::String(v.into())).map_err(serde::de::Error::custom)).transpose()?, adapter_id: s("adapter_id")?.map(str::to_owned), verified_release: s("verified_release")?.map(str::to_owned) })
} }
impl LaunchCompaction { pub fn validate_for(&self, mode: Option<&str>, backend: Option<&str>, delivery: Option<&str>, is_external: bool) -> Result<()> {
    let ok = self.adapter_id.as_deref().is_some_and(|s| { let b = s.as_bytes(); (1..=64).contains(&b.len()) && b.first().is_some_and(u8::is_ascii_lowercase) && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')) }) && self.verified_release.as_deref().is_some_and(|s| { let b = s.as_bytes(); (1..=64).contains(&b.len()) && !s.eq_ignore_ascii_case("schematic") && !s.contains("..") && b.first().is_some_and(u8::is_ascii_alphanumeric) && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-')) });
    match self.action { None | Some(CompactionAction::Unsupported) if self.adapter_id.is_some() || self.verified_release.is_some() => Err(WireError::InvalidKnobValue), Some(CompactionAction::NativeSlash) if !ok || mode == Some("headless") || matches!(backend, Some("tmux" | "acp")) || delivery == Some("wait_only") => Err(WireError::InvalidKnobValue), Some(CompactionAction::SessionRotate) if is_external => Err(WireError::UnsupportedHarness), Some(CompactionAction::SessionRotate) if !ok || mode != Some("headless") || delivery.is_some() => Err(WireError::InvalidKnobValue), _ => Ok(()) }
} }
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchSpec {
    pub version: String,
    pub seat: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    pub harness: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspaces: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "is_none_or_empty_str")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "is_none_or_empty")]
    pub extra_args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "is_none_or_empty")]
    pub attachments: Option<Vec<SeatAttachment>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interactive_delivery: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
    pub ui: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")] pub compaction: Option<LaunchCompaction>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSnapshot {
    pub version: String,
    pub seat: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_conversation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_rev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_status: Option<i64>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchCompileRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<LaunchSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<RuntimeSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#continue: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_release: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curator_home: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_plugins_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_permissions: Option<EffectivePermissions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_env_present: Option<BTreeMap<String, bool>>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchCompileResult {
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    pub system: String,
    pub binary: String,
    pub argv: Option<Vec<String>>,
    pub env: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_overlay: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_unset: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_release: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_bindings: Option<Vec<CredentialBinding>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_adapter: Option<StructuredAdapter>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionWindow {
    pub system: String,
    pub current_release: String,
    pub min_window_release: String,
    pub feature_floor_release: String,
    pub max_release_exclusive: String,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriftFinding {
    pub code: String,
    pub severity: Severity,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessReport {
    pub system: String,
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_release: Option<String>,
    pub window: VersionWindow,
    pub status: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_flags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_subcommands: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing_flags: Option<Vec<String>>,
    pub findings: Option<Vec<DriftFinding>>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriftReport {
    pub checked_at: String,
    pub healthy: bool,
    pub error_count: i64,
    pub warn_count: i64,
    pub harnesses: Option<Vec<HarnessReport>>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderEntry {
    pub executable: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity { Ok, Warn, Error }
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeOutput { pub executable: String, pub exit_code: i64, pub stdout: String, pub stderr: String }
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomePlanRequest {
    pub harness: String,
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_output: Option<ProbeOutput>,
}
/// Result is operation-specific provider-owned layout data, retained verbatim.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomePlanResult { pub protocol: String, pub harness: String, pub op: String, pub result: Value }
pub fn valid_env_key(key: &str) -> bool {
    key.as_bytes().first().is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
pub const FORBIDDEN_MCP_ENV_NAMES: [&str; 63] = [
    "PATH", "HOME", "TMPDIR", "TEMP", "TMP", "IFS", "ENV", "BASH_ENV", "SHELLOPTS", "BASHOPTS",
    "PS4", "PROMPT_COMMAND", "ZDOTDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME",
    "XDG_STATE_HOME", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "NO_PROXY",
    "RES_OPTIONS", "HOSTALIASES", "LOCALDOMAIN", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
    "PATHEXT", "COMSPEC", "WINDIR", "SYSTEMROOT", "__PYVENV_LAUNCHER__", "RUBYOPT", "RUBYLIB",
    "PERLLIB", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "GCONV_PATH", "SSH_AUTH_SOCK",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "GOOGLE_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_CLOUD_QUOTA_PROJECT", "KIMI_API_KEY", "MOONSHOT_API_KEY", "AGY_ADC_AUTH",
    "AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "AGY_CLI_DISABLE_AUTO_UPDATE", "CLAUDE_CONFIG_DIR",
    "CODEX_HOME", "KIMI_CODE_HOME", "ANTIGRAVITY_HOME", "PI_CODING_AGENT_DIR", "CSK_PROJECT_ROOT",
    "GEMINI_API_KEY",
];
pub const FORBIDDEN_MCP_ENV_PREFIXES: [&str; 13] = [
    "LD_", "DYLD_", "PYTHON", "NODE_", "PERL5", "BASH_FUNC_", "HALIGWARD_", "ARCHON_", "CURATOR_",
    "AWS_", "GIT_", "PIP_", "UV_",
];
pub const GOOGLE_GENAI_CREDENTIAL_ENV: &str = "GEMINI_API_KEY";
pub fn is_pkg_config_env(upper: &str) -> bool { upper.starts_with("NPM_CONFIG") }
pub fn is_s4_forbidden_env_name(name: &str) -> bool {
    let u = name.to_ascii_uppercase();
    !valid_env_key(name) || FORBIDDEN_MCP_ENV_NAMES.contains(&u.as_str())
        || FORBIDDEN_MCP_ENV_PREFIXES.iter().any(|p| u.starts_with(p))
        || is_pkg_config_env(&u) || u.ends_with("_PROXY")
}
const SAFE_LAUNCH_LOOKUP: [&str; 10] = [
    "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TERM", "TERM_PROGRAM", "COLORTERM", "LANG", "LC_ALL",
];
pub fn safe_launch_env(key: &str, value: &str, harness: Harness) -> bool {
    safe_launch_env_ref(key, value, &HarnessRef::BuiltIn(harness))
}
pub fn safe_launch_env_ref(key: &str, value: &str, harness: &HarnessRef) -> bool {
    if !valid_env_key(key) || value.contains('\0') { return false; }
    let own = match harness {
        HarnessRef::BuiltIn(Harness::Antigravity) => matches!(key, "ANTIGRAVITY_HOME" | "ANTIGRAVITY_APP_DATA_DIR" | "AGY_CLI_FORCE_FILE_TOKEN_STORAGE" | "AGY_CLI_DISABLE_AUTO_UPDATE"),
        HarnessRef::BuiltIn(Harness::ClaudeCode) => key == "CLAUDE_CONFIG_DIR",
        HarnessRef::BuiltIn(Harness::CodexCli) => key == "CODEX_HOME",
        HarnessRef::BuiltIn(Harness::KimiCode) => key == "KIMI_CODE_HOME",
        HarnessRef::BuiltIn(Harness::Pi) => key == "PI_CODING_AGENT_DIR",
        HarnessRef::Plugin(_) => false,
    };
    SAFE_LAUNCH_LOOKUP.contains(&key) || own || !is_s4_forbidden_env_name(key)
}
pub const MAX_SERVICE_ENTRY_BYTES: usize = 16_384;
pub const MAX_SERVICES: usize = 64;
pub const MAX_SEAT_SERVICE_BINDINGS: usize = 16;
fn some_non_null<'de, D: serde::Deserializer<'de>, T: serde::Deserialize<'de>>(d: D) -> std::result::Result<Option<T>, D::Error> { T::deserialize(d).map(Some) }
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceEntry {
    pub executable: String,
    pub start_args: Vec<String>,
    pub stop_args: Vec<String>,
    pub status_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")] pub start_timeout_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")] pub stop_timeout_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")] pub status_timeout_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")] pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")] pub allow_extra_args: Option<bool>,
}
fn default_stop_on_down() -> bool { true }
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SeatServiceBinding {
    pub name: ServiceName,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub args: Vec<String>,
    #[serde(default = "default_stop_on_down")] pub stop_on_down: bool,
}
impl<'de> Deserialize<'de> for SeatServiceBinding {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)] #[serde(deny_unknown_fields)]
        struct Raw { name: ServiceName, #[serde(default)] args: Vec<String>, #[serde(default = "default_stop_on_down")] stop_on_down: bool }
        let v = Value::deserialize(d)?;
        if !v.is_object() { return Err(serde::de::Error::custom("binding must be an object")); }
        let r: Raw = serde_json::from_value(v).map_err(serde::de::Error::custom)?;
        validate_service_extra_tokens(&r.args).map_err(|_| serde::de::Error::custom("invalid service args"))?;
        Ok(Self { name: r.name, args: r.args, stop_on_down: r.stop_on_down })
    }
}
pub fn validate_service_extra_tokens(args: &[String]) -> Result<()> {
    if args.len() > 16 || args.iter().any(|t| {
        let b = t.as_bytes();
        b.len() > 64 || !b.first().is_some_and(u8::is_ascii_alphanumeric) || t.contains("..")
            || !b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    }) { return Err(WireError::InvalidKnobValue); }
    Ok(())
}
pub fn validate_service_extra_args(args: &[String], allow: bool) -> Result<()> {
    if !allow { return if args.is_empty() { Ok(()) } else { Err(WireError::InvalidKnobValue) }; }
    validate_service_extra_tokens(args)
}
pub fn decode_service_entry(value: &Value) -> Result<ServiceEntry> {
    if !value.is_object() || json_ccj::canonical(value)?.len() > MAX_SERVICE_ENTRY_BYTES { return Err(WireError::InvalidKnobValue); }
    let entry: ServiceEntry = serde_json::from_value(value.clone()).map_err(|_| WireError::InvalidKnobValue)?;
    entry.validate()?;
    Ok(entry)
}
pub fn decode_seat_service_bindings(value: &Value) -> Result<Vec<SeatServiceBinding>> {
    let arr = value.as_array().ok_or(WireError::InvalidKnobValue)?;
    if arr.iter().any(|v| !v.is_object()) { return Err(WireError::InvalidKnobValue); }
    let list: Vec<SeatServiceBinding> = serde_json::from_value(value.clone()).map_err(|_| WireError::InvalidKnobValue)?;
    validate_seat_service_bindings(&list)?;
    Ok(list)
}
pub fn validate_seat_service_bindings(bindings: &[SeatServiceBinding]) -> Result<()> {
    if bindings.is_empty() || bindings.len() > MAX_SEAT_SERVICE_BINDINGS { return Err(WireError::InvalidKnobValue); }
    let mut seen = std::collections::BTreeSet::new();
    for b in bindings {
        if !seen.insert(b.name.clone()) { return Err(WireError::InvalidKnobValue); }
        validate_service_extra_tokens(&b.args)?;
    }
    Ok(())
}
/// Returns the first service name that violates the 1:1 exclusive `stop_on_down: true` invariant:
/// any service with `stop_on_down: true` on any seat MUST be bound to at most ONE seat (`HW-SVC-001`).
pub fn find_exclusive_service_conflict(
    all: &std::collections::BTreeMap<String, Vec<SeatServiceBinding>>,
) -> Option<String> {
    let mut counts: std::collections::BTreeMap<&str, (usize, bool)> = std::collections::BTreeMap::new();
    for bindings in all.values() {
        for b in bindings {
            let e = counts.entry(b.name.as_str()).or_insert((0, false));
            e.0 += 1;
            e.1 |= b.stop_on_down;
        }
    }
    counts.into_iter().find(|(_, (n, sod))| *n > 1 && *sod).map(|(k, _)| k.to_owned())
}
pub fn validate_seat_services_exclusivity(
    all: &std::collections::BTreeMap<String, Vec<SeatServiceBinding>>,
) -> Result<()> {
    if find_exclusive_service_conflict(all).is_some() { Err(WireError::InvalidKnobValue) } else { Ok(()) }
}
impl ServiceEntry {
    pub fn is_enabled(&self) -> bool { self.enabled.unwrap_or(true) }
    pub fn allows_extra_args(&self) -> bool { self.allow_extra_args.unwrap_or(false) }
    pub fn effective_start_timeout(&self) -> i64 { self.start_timeout_seconds.unwrap_or(30) }
    pub fn effective_stop_timeout(&self) -> i64 { self.stop_timeout_seconds.unwrap_or(15) }
    pub fn effective_status_timeout(&self) -> i64 { self.status_timeout_seconds.unwrap_or(5) }
    pub fn validate(&self) -> Result<()> {
        let e = &self.executable;
        if !e.starts_with('/') || e.ends_with('/') || e.trim() != e || e.chars().count() > 512
            || e.chars().any(|c| c.is_control() || ";&|`$<>\"'*?[]{}()!".contains(c))
            || e.split('/').any(|s| s == "..") { return Err(WireError::InvalidProviderExecutable); }
        if !(1..=600).contains(&self.effective_start_timeout())
            || !(1..=120).contains(&self.effective_stop_timeout())
            || !(1..=30).contains(&self.effective_status_timeout()) { return Err(WireError::InvalidKnobValue); }
        let ok = |v: &[String]| !v.is_empty() && v.len() <= 32 && v.iter().all(|a| !a.is_empty() && a.len() <= 256 && !has_ascii_control(a));
        let prefix_clash = self.allows_extra_args() && [
            (&self.start_args, &self.stop_args), (&self.start_args, &self.status_args),
            (&self.stop_args, &self.start_args), (&self.stop_args, &self.status_args),
            (&self.status_args, &self.start_args), (&self.status_args, &self.stop_args),
        ].iter().any(|(a, b)| b.strip_prefix(a.as_slice()).is_some_and(|t| validate_service_extra_tokens(t).is_ok()));
        if !ok(&self.start_args) || !ok(&self.stop_args) || !ok(&self.status_args) || prefix_clash
            || self.start_args == self.stop_args || self.start_args == self.status_args || self.stop_args == self.status_args
            || json_ccj::canonical(&serde_json::to_value(self)?)?.len() > MAX_SERVICE_ENTRY_BYTES {
            return Err(WireError::InvalidKnobValue);
        }
        Ok(())
    }
    pub fn canonical_digest(&self) -> Result<String> { Ok(json_ccj::sha256_hex(&json_ccj::canonical(&serde_json::to_value(self)?)?)) }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentEntry {
    pub executable: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_env_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentIngressSpec {
    pub slot: String,
    pub provider: String,
    pub executable: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AttachmentStatus {
    Ok,
    Degraded,
    Unavailable,
}
impl AttachmentStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Unavailable => "unavailable",
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentDiagnostic {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentRequest {
    pub protocol: String,
    pub op: String,
    pub slot: String,
    pub seat: String,
    pub profile: String,
    pub workspace: String,
    pub session_dir: String,
    pub params: BTreeMap<String, String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentResponse {
    pub protocol: String,
    pub provider: String,
    pub status: AttachmentStatus,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub warnings: Vec<AttachmentDiagnostic>,
    #[serde(default)]
    pub error: Option<AttachmentDiagnostic>,
    #[serde(default)]
    pub ingress: bool,
}
pub fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}
impl AttachmentEntry {
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }
    pub fn effective_timeout_seconds(&self) -> i64 {
        self.timeout_seconds.unwrap_or(2)
    }
    pub fn ingress_args_slice(&self) -> &[String] {
        self.ingress_args.as_deref().unwrap_or(&[])
    }
    pub fn validate(&self) -> Result<()> {
        let e = &self.executable;
        if !e.starts_with('/')
            || e.trim() != e
            || e.chars().count() > 512
            || e.chars().any(|c| c.is_control() || ";&|`$<>\"'*?[]{}()!".contains(c))
            || e.split('/').any(|s| s == "..") {
            return Err(WireError::InvalidProviderExecutable);
        }
        if !(1..=15).contains(&self.effective_timeout_seconds()) {
            return Err(WireError::ProviderTimeoutOutOfBounds);
        }
        if let Some(args) = &self.args
            && (args.len() > 64 || args.iter().any(|a| a.contains('\0'))) {
            return Err(WireError::InvalidKnobValue);
        }
        if self.allowed_env_keys.len() > 64
            || self.allowed_env_keys.iter().any(|k| !valid_env_key(k))
            || self.allowed_env_keys.iter().collect::<std::collections::BTreeSet<_>>().len()
                != self.allowed_env_keys.len() {
            return Err(WireError::InvalidKnobValue);
        }
        let ingress = self.ingress_args_slice();
        if ingress.len() > 16
            || ingress.iter().any(|a| a.len() > 256 || has_ascii_control(a)) {
            return Err(WireError::InvalidKnobValue);
        }
        Ok(())
    }
}
impl ProviderEntry {
    pub fn is_enabled(&self) -> bool { self.enabled.unwrap_or(true) }
    pub fn effective_timeout_seconds(&self) -> i64 { self.timeout_seconds.unwrap_or(30) }
    pub fn validate(&self) -> Result<()> {
        let e = &self.executable;
        if e.is_empty()
            || e.trim() != e
            || e.chars().count() > 512
            || e.chars().any(|c| c.is_control() || ";&|`$<>\"'*?[]{}()!".contains(c))
            || e.split('/').any(|s| s == "..") {
            return Err(WireError::InvalidProviderExecutable);
        }
        let timeout_u32 = u32::try_from(self.effective_timeout_seconds())
            .map_err(|_| WireError::ProviderTimeoutOutOfBounds)?;
        curator_core::homes_txn::validate_provider_timeout(timeout_u32)?;
        if let Some(args) = &self.args
            && (args.len() > 64 || args.iter().any(|a| a.contains('\0'))) {
            return Err(WireError::InvalidKnobValue);
        }
        if let Some(env) = &self.env
            && (env.len() > 64 || env.iter().any(|(k, v)| !valid_env_key(k) || v.contains('\0'))) {
            return Err(WireError::InvalidKnobValue);
        }
        Ok(())
    }
}
impl LaunchSpec {
    pub fn parse(bytes: &[u8]) -> Result<Self> { Self::parse_inner(bytes, None) }
    pub fn parse_with_plugins(bytes: &[u8], plugins: &PluginsConfig) -> Result<Self> { Self::parse_inner(bytes, Some(plugins)) }
    fn parse_inner(bytes: &[u8], plugins: Option<&PluginsConfig>) -> Result<Self> {
        if bytes.len() > 262_144 { return Err(WireError::InvalidKnobValue); }
        let v = json_ccj::parse(bytes)?; if !v.is_object() { return Err(WireError::InvalidKnobValue); }
        let value: Self = serde_json::from_value(v)?; value.validate_harness_and_body(plugins)?; Ok(value)
    }
    pub fn validate(&self) -> Result<()> { self.validate_harness_and_body(None) }
    pub fn validate_with_plugins(&self, plugins: &PluginsConfig) -> Result<()> { self.validate_harness_and_body(Some(plugins)) }
    fn validate_harness_and_body(&self, plugins: Option<&PluginsConfig>) -> Result<()> {
        if self.version != "launch-spec/v1" { return Err(WireError::UnsupportedSchemaVersion); }
        match plugins {
            None => { Harness::parse(&self.harness)?; }
            Some(p) if Harness::parse(&self.harness).is_err() && !p.has_harness_plugin(&self.harness) => return Err(WireError::UnsupportedHarness),
            Some(_) => {}
        }
        SeatName::parse(&self.seat)?;
        self.supervisor.as_deref().map(SeatName::parse).transpose()?;
        if self.permissions.as_deref().is_some_and(|s| !["", "native", "yolo"].contains(&s))
            || self.backend.as_deref().is_some_and(|s| !["", "native", "tmux", "acp"].contains(&s))
            || self.mode.as_deref().is_some_and(|s| !["", "interactive", "headless"].contains(&s))
            || self.interactive_delivery.as_deref().is_some_and(|s| !["auto", "wait_only"].contains(&s))
            || (self.mode.as_deref() == Some("headless")
                && self.backend.as_deref().is_some_and(|s| !s.is_empty())) {
            return Err(WireError::InvalidKnobValue);
        }
        self.ui.as_ref().map(validate_launch_ui).transpose()?;
        self.compaction.as_ref().map(|c| c.validate_for(self.mode.as_deref(), self.backend.as_deref(), self.interactive_delivery.as_deref(), plugins.is_some() && Harness::parse(&self.harness).is_err())).transpose()?;
        for s in [&self.model, &self.effort, &self.resume, &self.mode].into_iter().flatten() {
            if has_ascii_control(s) {
                return Err(WireError::InvalidKnobValue);
            }
        }
        if let Some(extra) = &self.extra_args
            && extra.iter().any(|s| has_ascii_control(s)) {
            return Err(WireError::InvalidKnobValue);
        }
        if let Some(attachments) = &self.attachments {
            if attachments.len() > 16 {
                return Err(WireError::InvalidKnobValue);
            }
            let mut seen = std::collections::BTreeSet::new();
            for att in attachments {
                if !seen.insert(AttachmentSlot::parse(&att.slot)?)
                    || att.params.len() > 16
                    || att.params.iter().any(|(k, v)| {
                        AttachmentSlot::parse(k).is_err() || v.len() > 512 || has_ascii_control(v)
                    }) {
                    return Err(WireError::InvalidKnobValue);
                }
            }
        }
        if plugins.is_some()
            && Harness::parse(&self.harness).is_err()
            && (self.mode.as_deref() == Some("headless") || self.backend.as_deref() == Some("acp")) {
            return Err(WireError::UnsupportedHarness);
        }
        Ok(())
    }
}
impl RuntimeSnapshot {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value: Self = json_ccj::decode(bytes)?;
        if value.version != "seat-runtime/v1" {
            return Err(WireError::UnsupportedSchemaVersion);
        }
        SeatName::parse(&value.seat)?;
        if let Some(s) = &value.started_at
            && !s.is_empty() {
            time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
                .map_err(|_| WireError::InvalidKnobValue)?;
        }
        Ok(value)
    }
}
pub fn parse_provider_system(s: &str) -> Result<Harness> {
    if s == "claude-code" { Ok(Harness::ClaudeCode) } else { Harness::parse(s) }
}
pub fn parse_provider_system_with_plugins(s: &str, plugins: &PluginsConfig) -> Result<HarnessRef> {
    if let Ok(h) = parse_provider_system(s) { return Ok(HarnessRef::BuiltIn(h)); }
    let pid = crate::ident::PluginId::parse(s).map_err(|_| WireError::UnsupportedHarness)?;
    if plugins.harnesses.contains_key(&pid) { Ok(HarnessRef::Plugin(pid)) } else { Err(WireError::UnsupportedHarness) }
}
impl LaunchCompileResult {
    pub fn parse(bytes: &[u8]) -> Result<Self> { Self::parse_inner(bytes, None) }
    pub fn parse_with_plugins(bytes: &[u8], plugins: &PluginsConfig) -> Result<Self> { Self::parse_inner(bytes, Some(plugins)) }
    fn parse_inner(bytes: &[u8], plugins: Option<&PluginsConfig>) -> Result<Self> {
        let value: Self = json_ccj::decode(bytes)?;
        if value.protocol != RUNTIME_PROVIDER_PROTOCOL || value.binary.is_empty() { return Err(WireError::ProviderInvalidResponse); }
        let harness = match plugins { Some(p) => parse_provider_system_with_plugins(&value.system, p)?, None => HarnessRef::BuiltIn(parse_provider_system(&value.system)?) };
        if value.binary.contains('\0')
            || value.argv.as_ref().is_some_and(|args| args.iter().any(|a| a.contains('\0')))
            || value.env.as_ref().is_some_and(|env| {
                env.iter().any(|e| !e.split_once('=').is_some_and(|(k, v)| safe_launch_env_ref(k, v, &harness)))
            })
            || value.env_overlay.as_ref().is_some_and(|env| env.iter().any(|(k, v)| !safe_launch_env_ref(k, v, &harness)))
            || value.env_unset.as_ref().is_some_and(|u| u.len() > 64 || u.iter().any(|k| is_protected_unset_env(k)))
            || value.home.as_ref()
                .is_some_and(|home| !std::path::Path::new(home).is_absolute() || home.contains('\0'))
            || value.credential_bindings.as_ref().is_some_and(|b| b.len() > 16 || b.iter().any(|c| !valid_env_key(&c.source_env) || !valid_env_key(&c.target_env) || !matches!(c.vendor_origin.as_str(), "builtin" | "plugin")))
            || value.structured_adapter.as_ref().is_some_and(|sa| sa.protocol != "acp/v1" || sa.argv.is_empty() || sa.argv.len() > 32)
        {
            return Err(WireError::ProviderInvalidResponse);
        }
        Ok(value)
    }
}

impl HomePlanResult {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value: Self = json_ccj::decode(bytes)?;
        if value.protocol != RUNTIME_PROVIDER_PROTOCOL {
            return Err(WireError::ProviderInvalidResponse);
        }
        Harness::parse(&value.harness)?;
        let fields = match value.op.as_str() {
            "home" => "environment!:s paths!:l parent_valued!:b",
            "skills" => "paths!:l ignores!:l scope!:s native_discovery!:b mirror!:b",
            "mcp" => "paths!:l format!:s inspect!:b write!:b requires_trust!:b",
            "instructions" => "paths!:l form!:s",
            "parse_release_probe" => "version!:s",
            "release_probe" => "executable!:s arguments:l timeout_ms!:n environment:o",
            "managed_spec" => {
                crate::config::object(&value.result)?;
                return Ok(value);
            }
            _ => return Err(WireError::ProviderInvalidResponse),
        };
        crate::config::shape(&value.result, fields)?;
        Ok(value)
    }
}
/// Closed executable skill modes (`HW-PROV-012`); every other mode string fails to decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SkillMode {
    #[serde(rename = "script-worker-v1")]
    ScriptV1,
    #[serde(rename = "go-v1")]
    BuildGoV1,
    #[serde(rename = "cargo-v1")]
    BuildCargoV1,
}
impl SkillMode {
    pub const fn to_core(self) -> SkillRuntimeMode {
        match self {
            Self::ScriptV1 => SkillRuntimeMode::ScriptV1,
            Self::BuildGoV1 => SkillRuntimeMode::BuildGoV1,
            Self::BuildCargoV1 => SkillRuntimeMode::BuildCargoV1,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuntimeInterpreter { #[serde(rename = "python3-v1")] Python3V1, #[serde(rename = "sh-v1")] ShV1 }
impl RuntimeInterpreter {
    /// The `script_interpreters` key that pins this interpreter.
    pub const fn id(self) -> &'static str { if matches!(self, Self::Python3V1) { "python3-v1" } else { "sh-v1" } }
}
/// `"repo"`, `"home-config"`, or relative paths; an empty list requests no filesystem access.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RuntimeFsScope { Named(String), Paths(Vec<String>) }
/// Declared skill capabilities; an empty category is a denial the provider must enforce.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCapabilities {
    pub network: Vec<String>,
    pub filesystem: RuntimeFsScope,
    pub exec: Vec<String>,
    pub env_read: Vec<String>,
    pub secrets: Vec<String>,
}
/// Bits `0x01..=0x10` in core order: env_read, secrets, exec, network, filesystem (`HW-CORE-012`).
fn mask(bits: [bool; 5]) -> u32 { (0..5).zip(bits).fold(0, |m, (i, on)| if on { m | 1 << i } else { m }) }
fn names_ok(list: &[String]) -> bool {
    let unique = list.iter().collect::<std::collections::BTreeSet<_>>().len() == list.len();
    unique && list.len() <= 64 && list.iter().all(|s| !s.is_empty() && s.len() <= 4096 && !s.contains('\0'))
}
impl RuntimeCapabilities {
    pub fn validate(&self) -> Result<()> {
        let rel = |s: &String| !s.starts_with('/') && s.split('/').all(|c| !["", ".", ".."].contains(&c));
        let fs_ok = match &self.filesystem {
            RuntimeFsScope::Named(s) => s == "repo" || s == "home-config",
            RuntimeFsScope::Paths(p) => names_ok(p) && p.iter().all(rel),
        };
        let lists = [&self.network, &self.exec, &self.env_read, &self.secrets];
        let keys_ok = self.env_read.iter().all(|k| validate_skill_env_key(k));
        let ok = fs_ok && keys_ok && lists.iter().all(|l| names_ok(l));
        ok.then_some(()).ok_or(WireError::InvalidKnobValue)
    }
    /// The locked manifest's declaration (`HW-SKILL-005`); absent lists stay denials.
    pub fn from_declared(declared: SkillCapabilities) -> Self {
        let SkillCapabilities { network, filesystem, exec, secrets, env_read, .. } = declared;
        let filesystem = match filesystem {
            FsScope::Repo => RuntimeFsScope::Named("repo".into()),
            FsScope::HomeConfig => RuntimeFsScope::Named("home-config".into()),
            FsScope::Paths(paths) => RuntimeFsScope::Paths(paths),
        };
        Self { network, filesystem, exec, env_read, secrets }
    }
    /// A non-empty category sets its bit; an empty one must be enforced by the provider.
    pub fn declared_mask(&self) -> u32 {
        let [e, s, x, n] = [&self.env_read, &self.secrets, &self.exec, &self.network].map(|l| !l.is_empty());
        mask([e, s, x, n, self.filesystem != RuntimeFsScope::Paths(Vec::new())])
    }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillRuntimeAttests { pub env_clear: bool, pub cwd_confined: bool, pub argv_only: bool }
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillRuntimeLimits { pub max_timeout_seconds: u32, pub max_output_bytes: u32 }
/// `capabilities` reply of a `skill-runtime/v1` provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillRuntimeCapabilities {
    pub protocol: String,
    pub provider: String,
    pub policies: Vec<String>,
    pub drivers: Vec<String>,
    pub interpreters: Vec<String>,
    pub enforces: Vec<String>,
    pub attests: SkillRuntimeAttests,
    pub limits: SkillRuntimeLimits,
}
impl SkillRuntimeCapabilities {
    /// Support bits `0x1` script, `0x2` go, `0x4` cargo; an unknown policy or driver closes.
    pub fn advertised_mask(&self) -> Result<curator_core::SkillSupportMask> {
        let policies = self.policies.iter().map(|p| (p.as_str(), false));
        let raw = policies.chain(self.drivers.iter().map(|d| (d.as_str(), true))).try_fold(0, |m, name| match name {
            ("script-worker-v1", false) => Ok(m | 0x1),
            ("go-v1", true) => Ok(m | 0x2),
            ("cargo-v1", true) => Ok(m | 0x4),
            _ => Err(WireError::ProviderInvalidResponse),
        })?;
        curator_core::parse_skill_support_mask(raw).map_err(|_| WireError::ProviderInvalidResponse)
    }
    /// Capability bits the provider denies by itself; unknown names grant nothing.
    pub fn enforceable_mask(&self) -> u32 {
        let names = ["env_read", "secrets", "exec", "network", "filesystem"];
        mask(names.map(|n| self.enforces.iter().any(|e| e == n)))
    }
}
/// `check` validates the same request as `exec` without spawning the script.
pub type SkillRuntimeCheckRequest = SkillRuntimeExecRequest;
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillRuntimeExecRequest {
    pub mode: SkillMode,
    pub interpreter: RuntimeInterpreter,
    pub interpreter_path: String,
    pub skill_root: String,
    pub script: String,
    pub script_sha256: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub project_root: String,
    pub env: BTreeMap<String, String>,
    pub capabilities: RuntimeCapabilities,
    pub timeout_seconds: u32,
    pub max_output_bytes: u32,
}
impl SkillRuntimeExecRequest {
    /// Valid capabilities, NUL-free argv, and only `env_read`-allowlisted environment keys.
    pub fn validate(&self) -> Result<()> {
        self.capabilities.validate()?;
        if self.args.len() > 64
            || self.args.iter().chain(self.env.values()).any(|s| s.contains('\0'))
            || self.env.keys().any(|k| !self.capabilities.env_read.contains(k)) {
            return Err(WireError::InvalidKnobValue);
        }
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillRuntimeExecResponse {
    pub protocol: String,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillRuntimeErrorBody { pub code: String, pub message: String }
impl SkillRuntimeErrorBody {
    /// Closed refusal codes a provider may report; any other code is an invalid response.
    pub fn error(&self) -> WireError {
        use WireError::*;
        let refusals = [UnsupportedExecutableSkill, SkillCapabilityDenied, SkillExecBoundsExceeded];
        let refusals = refusals.into_iter().chain([PathEscapeRefused, PublicationPreimageMismatch]);
        refusals.chain([InvalidKnobValue, InvalidProviderExecutable, ProviderTimeoutOutOfBounds])
            .find(|e| e.code() == self.code).unwrap_or(ProviderInvalidResponse)
    }
}
pub fn validate_skill_env_key(key: &str) -> bool {
    !is_s4_forbidden_env_name(key) && !["CDPATH", "GLOBIGNORE", "LOCPATH", "NLSPATH"].contains(&key.to_ascii_uppercase().as_str())
}

/// The replaceable provider owns the compiled model vocabulary.
#[derive(Debug, Deserialize)]
pub struct ModelCatalogCap {
    pub schema_version: u64, pub effort_order: Vec<String>, pub vendors: Value,
    pub compiled_models: Vec<CompiledModel>, pub runtime_declarations: Vec<RuntimeDeclaration>,
}
pub type CompiledCatalog = ModelCatalogCap;
#[derive(Debug, Deserialize)]
pub struct CompiledModel {
    pub vendor: String, #[serde(alias="model", alias="model_id")] pub id: String,
    #[serde(default)] pub alias_of: String,
    #[serde(default)] pub systems: Vec<String>, #[serde(default)] pub aliases: Vec<String>,
    #[serde(default)] pub context_window: u64, #[serde(default)] pub effort: Value,
    #[serde(default)] pub effort_support: Option<String>,
    #[serde(default)] pub vocabulary: Vec<String>,
}
#[derive(Debug, Deserialize)]
pub struct RuntimeDeclaration {
    pub vendor: String, pub system: String,
    #[serde(default)] pub id: String,
    #[serde(default)] pub models: Vec<CompiledModel>,
}
