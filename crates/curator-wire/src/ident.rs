//! Validated atomic identifiers shared by every wire boundary.
use crate::{Result, WireError, json_ccj::sha256_hex};
use curator_core::types::{Harness, ProviderRole};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

macro_rules! identifier {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);
        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl TryFrom<String> for $name {
            type Error = WireError;
            fn try_from(s: String) -> Result<Self> {
                Self::parse(&s)
            }
        }
        impl From<$name> for String {
            fn from(s: $name) -> Self {
                s.0
            }
        }
        impl FromStr for $name {
            type Err = WireError;
            fn from_str(s: &str) -> Result<Self> {
                Self::parse(s)
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}
identifier!(SourceId);
identifier!(RepoRelPath);
identifier!(ProfileId);
identifier!(SeatName);
identifier!(AttachmentSlot);
identifier!(ServiceName);
identifier!(PresetName);
identifier!(PluginId);
impl PresetName {
    pub fn parse(s: &str) -> Result<Self> {
        if s.contains('.') { return Err(WireError::InvalidKnobValue); }
        SeatName::parse(s).map(|id| Self(id.into()))
    }
}
pub fn is_builtin_vendor(s: &str) -> bool {
    matches!(s, "openai" | "anthropic" | "google" | "moonshot" | "alibaba" | "local-models")
}
impl PluginId {
    /// Strict external plugin ID (`HW-PLUG-001`): 2..=64 ASCII bytes matching
    /// `^[a-z](?:[a-z0-9]|-[a-z0-9]){1,63}$`, disjoint from built-in registries & reserved words.
    pub fn parse(s: &str) -> Result<Self> {
        let b = s.as_bytes();
        let (Some(&first), Some(&last)) = (b.first(), b.last()) else { return Err(WireError::InvalidKnobValue); };
        if !(2..=64).contains(&b.len()) || !first.is_ascii_lowercase() || last == b'-' { return Err(WireError::InvalidKnobValue); }
        let mut prev_dash = false;
        for &ch in b.iter().skip(1) {
            if ch == b'-' { if prev_dash { return Err(WireError::InvalidKnobValue); } prev_dash = true; }
            else if ch.is_ascii_lowercase() || ch.is_ascii_digit() { prev_dash = false; }
            else { return Err(WireError::InvalidKnobValue); }
        }
        if Harness::parse(s).is_ok() || is_builtin_vendor(s) || matches!(s, "default" | "none" | "all" | "builtin" | "built-in" | "system" | "plugin" | "plugins" | "kimi-code" | "claude-code" | "codex-cli" | "kimi-cli" | "qwen" | "qwen-code" | "pi-anthropic" | "pi-openai" | "pi-google" | "pi-native") {
            return Err(WireError::InvalidKnobValue);
        }
        Ok(Self(s.to_owned()))
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HarnessRef { BuiltIn(Harness), Plugin(PluginId) }
impl PartialOrd for HarnessRef { fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(other)) } }
impl Ord for HarnessRef { fn cmp(&self, other: &Self) -> std::cmp::Ordering { self.canonical().cmp(other.canonical()) } }
impl std::hash::Hash for HarnessRef { fn hash<H: std::hash::Hasher>(&self, state: &mut H) { self.canonical().hash(state); } }
impl HarnessRef {
    pub fn parse(s: &str) -> Result<Self> {
        if let Ok(h) = Harness::parse(s) { return Ok(Self::BuiltIn(h)); }
        if s == "claude-code" { return Ok(Self::BuiltIn(Harness::ClaudeCode)); }
        PluginId::parse(s).map(Self::Plugin).map_err(|_| WireError::UnsupportedHarness)
    }
    pub fn canonical(&self) -> &str { match self { Self::BuiltIn(h) => h.canonical(), Self::Plugin(p) => p.as_str() } }
}
impl fmt::Display for HarnessRef { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.canonical()) } }
impl Serialize for HarnessRef { fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> { s.serialize_str(self.canonical()) } }
impl<'de> Deserialize<'de> for HarnessRef {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> { Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom) }
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VendorRef { BuiltIn(String), Plugin(PluginId) }
impl VendorRef {
    pub fn parse(s: &str) -> Result<Self> { if is_builtin_vendor(s) { Ok(Self::BuiltIn(s.to_owned())) } else { PluginId::parse(s).map(Self::Plugin) } }
    pub fn as_str(&self) -> &str { match self { Self::BuiltIn(v) => v.as_str(), Self::Plugin(p) => p.as_str() } }
}
impl fmt::Display for VendorRef { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } }
impl Serialize for VendorRef { fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> { s.serialize_str(self.as_str()) } }
impl<'de> Deserialize<'de> for VendorRef {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> { Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom) }
}
impl SeatName {
    pub fn parse(s: &str) -> Result<Self> {
        if s.len() > 64 || s.contains("..") { return Err(WireError::InvalidKnobValue); }
        ProfileId::parse(s).map(|id| Self(id.into()))
    }
}
fn parse_lower_ident(s: &str) -> Result<String> {
    if s.len() > 32 || !s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        || !s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')) {
        return Err(WireError::InvalidKnobValue);
    }
    Ok(s.to_owned())
}
impl AttachmentSlot {
    pub fn parse(s: &str) -> Result<Self> { parse_lower_ident(s).map(Self) }
}
impl ServiceName {
    pub fn parse(s: &str) -> Result<Self> { parse_lower_ident(s).map(Self) }
}
fn portable_component(s: &str) -> bool {
    let base = s.split('.').next().unwrap_or_default().to_ascii_uppercase();
    let len = u32::try_from(s.len()).unwrap_or(u32::MAX);
    let has_forbidden = s.chars().any(|c| c.is_control() || ":/\\".contains(c));
    curator_core::ident::validate_repo_rel_component(len, s == ".", s == "..", has_forbidden)
        .is_ok()
        && !s.ends_with(['.', ' '])
        && !matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !(base.len() == 4
            && (base.starts_with("COM") || base.starts_with("LPT"))
            && base.ends_with(['1', '2', '3', '4', '5', '6', '7', '8', '9']))
}
impl RepoRelPath {
    pub fn parse(s: &str) -> Result<Self> {
        let char_len = u32::try_from(s.chars().count()).unwrap_or(u32::MAX);
        if curator_core::ident::validate_canonical_length(char_len).is_err()
            || !s.split('/').all(portable_component)
        {
            return Err(WireError::PathInvalidComponent);
        }
        Ok(Self(s.to_owned()))
    }
}
impl ProfileId {
    pub fn parse(s: &str) -> Result<Self> {
        if s.len() > 128
            || !s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            || !portable_component(s)
        {
            return Err(WireError::InvalidKnobValue);
        }
        for b in s.bytes() {
            if !curator_core::ident::is_valid_component_byte(b) {
                return Err(WireError::InvalidKnobValue);
            }
        }
        Ok(Self(s.to_owned()))
    }
}
fn valid_host(s: &str) -> bool {
    !s.is_empty() && s.split('.').all(|l| {
        !l.is_empty()
            && l.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && l.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
            && l.bytes().all(|b| curator_core::ident::is_valid_host_byte(b.to_ascii_lowercase()))
    })
}
fn valid_userinfo(u: &str) -> bool {
    !u.is_empty() && u.len() <= 64
        && u.as_bytes().first().is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && u.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
impl SourceId {
    /// Accepts a canonical ID in addition to Go's network URL/SCP inputs.
    /// Local paths have no SourceId and are refused by this non-optional type.
    pub fn parse(raw: &str) -> Result<Self> {
        let fail = WireError::InvalidSourceIdentity;
        let value = raw.trim();
        if value.is_empty()
            || value.chars().any(|c| c.is_whitespace() || c.is_control())
            || value.contains(['%', '?', '#', '\\'])
        {
            return Err(fail);
        }
        let (host, path) = if let Some((scheme, rest)) = value.split_once("://") {
            if !["ssh", "https", "http", "git"].contains(&scheme.to_ascii_lowercase().as_str()) {
                return Err(fail);
            }
            let (authority, path) = rest.split_once('/').ok_or(fail.clone())?;
            let host = match authority.split_once('@') {
                Some((user, h)) if valid_userinfo(user) => h,
                Some(_) => return Err(fail),
                None => authority,
            };
            (host, path)
        } else if let Some((authority, path)) = value.split_once(':') {
            if authority.len() == 1 && path.starts_with('/') {
                return Err(fail);
            }
            let host = match authority.split_once('@') {
                Some((user, h)) if valid_userinfo(user) => h,
                Some(_) => return Err(fail),
                None => authority,
            };
            (host, path)
        } else {
            value.split_once('/').ok_or(fail.clone())?
        };
        let mut path = path.trim_matches('/');
        while let Some(c) = path.len().checked_sub(4)
            && c > 0
            && path.as_bytes().get(c - 1) != Some(&b'/')
            && path.as_bytes().get(c..).is_some_and(|s| s.eq_ignore_ascii_case(b".git"))
        {
            path = path.get(..c).ok_or(fail.clone())?;
        }
        if !valid_host(host) || RepoRelPath::parse(path).is_err() {
            return Err(fail);
        }
        let canonical = format!("{}/{path}", host.to_ascii_lowercase());
        let char_len = u32::try_from(canonical.chars().count()).unwrap_or(u32::MAX);
        curator_core::ident::validate_canonical_length(char_len)?;
        Ok(Self(canonical))
    }
    /// Manifest sources must explicitly use a network URL or SCP syntax.
    pub fn parse_network_uri(raw: &str) -> Result<Self> {
        if !raw.contains("://") && !raw.split_once(':').is_some_and(|(host, _)| !host.contains('/')) {
            return Err(WireError::InvalidSourceIdentity);
        }
        let id = Self::parse(raw)?;
        if id.as_str().starts_with("local.invalid/") { return Err(WireError::InvalidSourceIdentity); }
        Ok(id)
    }
    pub fn matches_prefix(&self, prefix: &str) -> bool {
        matches_prefix(self.as_str(), prefix)
    }
}
pub fn is_valid_source_prefix(raw: &str) -> bool {
    let trimmed = raw.trim_end_matches('/');
    let len = u32::try_from(trimmed.chars().count()).unwrap_or(u32::MAX);
    if raw != raw.trim() || trimmed.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || raw.contains(['%', '?', '#', '\\', ':']) || curator_core::ident::validate_canonical_length(len).is_err()
    { return false; }
    match trimmed.split_once('/') {
        Some((h, p)) => valid_host(h) && h == h.to_ascii_lowercase() && RepoRelPath::parse(p).is_ok(),
        None => valid_host(trimmed) && trimmed == trimmed.to_ascii_lowercase() && curator_core::ident::validate_canonical_length(len.saturating_add(2)).is_ok(),
    }
}
pub fn matches_prefix(identity: &str, prefix: &str) -> bool {
    let prefix = prefix.trim().trim_end_matches('/');
    if prefix.is_empty() {
        return false;
    }
    let (Ok(id_len), Ok(prefix_len)) = (u32::try_from(identity.len()), u32::try_from(prefix.len()))
    else {
        return false;
    };
    let prefix_equal = identity.starts_with(prefix);
    let next_is_slash = identity
        .as_bytes()
        .get(prefix.len())
        .is_some_and(|b| *b == b'/');
    curator_core::ident::prefix_match_boundary(id_len, prefix_len, prefix_equal, next_is_slash)
}
pub fn repo_cache_key(source: &SourceId) -> String {
    sha256_hex(format!("hw-repo-cache-v1:{source}").as_bytes())
}

pub trait HarnessExt: Sized {
    fn parse(s: &str) -> Result<Self>;
    fn canonical(self) -> &'static str;
}
impl HarnessExt for Harness {
    fn parse(s: &str) -> Result<Self> {
        match s {
            "antigravity" | "agy" => Ok(Self::Antigravity),
            "claude_code" | "claude" => Ok(Self::ClaudeCode),
            "codex_cli" | "codex" => Ok(Self::CodexCli),
            "kimi_code" | "kimi" => Ok(Self::KimiCode),
            "pi" => Ok(Self::Pi),
            _ => Err(WireError::UnsupportedHarness),
        }
    }
    fn canonical(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::ClaudeCode => "claude_code",
            Self::CodexCli => "codex_cli",
            Self::KimiCode => "kimi_code",
            Self::Pi => "pi",
        }
    }
}
pub fn provider_role(s: &str) -> Result<ProviderRole> {
    match s {
        "runtime_provider" => Ok(ProviderRole::RuntimeProvider),
        "session_host" => Ok(ProviderRole::SessionHost),
        "seat_provider" => Ok(ProviderRole::SeatProvider),
        "capability_proxy" => Ok(ProviderRole::CapabilityProxy),
        "egress_firewall" => Ok(ProviderRole::EgressFirewall),
        "skill_runtime" => Ok(ProviderRole::SkillRuntime),
        _ => Err(WireError::UnknownProviderRole),
    }
}
pub fn provider_name(role: ProviderRole) -> &'static str {
    match role {
        ProviderRole::RuntimeProvider => "runtime_provider",
        ProviderRole::SessionHost => "session_host",
        ProviderRole::SeatProvider => "seat_provider",
        ProviderRole::CapabilityProxy => "capability_proxy",
        ProviderRole::EgressFirewall => "egress_firewall",
        ProviderRole::SkillRuntime => "skill_runtime",
    }
}
