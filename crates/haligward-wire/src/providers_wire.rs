//! Pinned external DTOs; no provider execution or ambient environment access.
use crate::{Result, WireError, ident::{AttachmentSlot, HarnessExt, SeatName}, json_ccj, skill::{FsScope, SkillCapabilities}};
use haligward_core::types::{Harness, SkillRuntimeMode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
pub const RUNTIME_PROVIDER_PROTOCOL: &str = "runtime-provider/v1";
pub const SKILL_RUNTIME_PROTOCOL: &str = "skill-runtime/v1";
pub const ATTACHMENT_PROVIDER_PROTOCOL: &str = "attachment-provider/v1";
pub const ATTACHMENTS_RESOLVED_PROTOCOL: &str = "haligward-attachments-resolved/v1";
pub const MAX_ATTACHMENT_RESPONSE_BYTES: u64 = 64 * 1024;
pub const MAX_PRESETS: usize = 64;
pub const MAX_PRESET_SEATS: usize = 64;
pub const MAX_PRESET_DESCRIPTION_BYTES: usize = 256;

fn hidden(c: char) -> bool {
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
    pub home: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_release: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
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
fn safe_launch_env(key: &str, value: &str) -> bool {
    valid_env_key(key)
        && !value.contains('\0')
        && !["DYLD_", "LD_", "HALIGWARD_", "ARCHON_", "CURATOR_"].iter().any(|p| key.starts_with(p))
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
        haligward_core::homes_txn::validate_provider_timeout(timeout_u32)?;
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
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value: Self = json_ccj::decode(bytes)?;
        value.validate()?;
        Ok(value)
    }
    pub fn validate(&self) -> Result<()> {
        if self.version != "launch-spec/v1" {
            return Err(WireError::UnsupportedSchemaVersion);
        }
        Harness::parse(&self.harness)?;
        SeatName::parse(&self.seat)?;
        self.supervisor.as_deref().map(SeatName::parse).transpose()?;
        if self.permissions.as_deref().is_some_and(|s| !["", "native", "yolo"].contains(&s))
            || self.backend.as_deref().is_some_and(|s| !["", "native", "tmux"].contains(&s))
            || self.mode.as_deref().is_some_and(|s| !["", "interactive", "headless"].contains(&s))
            || self.interactive_delivery.as_deref().is_some_and(|s| !["auto", "wait_only"].contains(&s))
            || (self.mode.as_deref() == Some("headless")
                && self.backend.as_deref().is_some_and(|s| !s.is_empty())) {
            return Err(WireError::InvalidKnobValue);
        }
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
impl LaunchCompileResult {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value: Self = json_ccj::decode(bytes)?;
        if value.protocol != RUNTIME_PROVIDER_PROTOCOL || value.binary.is_empty() {
            return Err(WireError::ProviderInvalidResponse);
        }
        parse_provider_system(&value.system)?;
        if value.binary.contains('\0')
            || value.argv.as_ref().is_some_and(|args| args.iter().any(|a| a.contains('\0')))
            || value.env.as_ref().is_some_and(|env| {
                env.iter().any(|e| !e.split_once('=').is_some_and(|(k, v)| safe_launch_env(k, v)))
            })
            || value.env_overlay.as_ref().is_some_and(|env| env.iter().any(|(k, v)| !safe_launch_env(k, v)))
            || value.home.as_ref()
                .is_some_and(|home| !std::path::Path::new(home).is_absolute() || home.contains('\0')) {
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
    pub fn advertised_mask(&self) -> Result<haligward_core::SkillSupportMask> {
        let policies = self.policies.iter().map(|p| (p.as_str(), false));
        let raw = policies.chain(self.drivers.iter().map(|d| (d.as_str(), true))).try_fold(0, |m, name| match name {
            ("script-worker-v1", false) => Ok(m | 0x1),
            ("go-v1", true) => Ok(m | 0x2),
            ("cargo-v1", true) => Ok(m | 0x4),
            _ => Err(WireError::ProviderInvalidResponse),
        })?;
        haligward_core::parse_skill_support_mask(raw).map_err(|_| WireError::ProviderInvalidResponse)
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
/// Skill env keys: loader, shell-startup, interpreter-option and control variables are never
/// forwarded (`SHELLOPTS=xtrace` + `PS4='$(cmd)'` alone would run `cmd` before any script).
pub fn validate_skill_env_key(key: &str) -> bool {
    const EXACT: [&str; 16] = ["PATH", "HOME", "TMPDIR", "IFS", "ENV", "BASH_ENV", "SHELLOPTS", "BASHOPTS",
        "PS4", "CDPATH", "GLOBIGNORE", "GCONV_PATH", "LOCPATH", "NLSPATH", "RUBYOPT", "NODE_OPTIONS"];
    const PREFIXES: [&str; 7] = ["LD_", "DYLD_", "HALIGWARD_", "ARCHON_", "CURATOR_", "PYTHON", "PERL5"];
    valid_env_key(key) && !EXACT.contains(&key) && !PREFIXES.iter().any(|p| key.starts_with(p))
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
