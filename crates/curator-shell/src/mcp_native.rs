//! `HW-PARITY-005`: built-in first-install MCP native writers for qualified catalog harnesses.
//! Entries are appended byte-preservingly next to foreign entries, bound by protected ownership
//! records (`mcp-native-v1/ownership/<K>.json`) and gated by the package allowlist, the
//! `passable_env_names` ceiling and the Security Audit S4 forbidden environment names.
#![forbid(unsafe_code)]
use crate::{
    ShellError,
    homes::harness_env_spec,
    profiles::{ProfileError, atomic_write, private_dir, read_file, refusal, reject_symlinks},
};
use curator_core::{CoreError, Harness};
use curator_wire::{
    WireError,
    ident::{HarnessExt, ProfileId, matches_prefix},
    json_ccj::{self, sha256_hex},
    providers_wire::valid_env_key,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

pub const CAPABILITY: &str = "profile-mcp-native-writer-v1";
pub const PUBLISHED: &str = "MCP configuration installed. Authentication not checked.";
/// S4 exact names (compared ASCII-uppercased): shell startup/option hooks, manager and home
/// selectors, resolver, TLS-trust and proxy redirection, and credential variables no profile MCP
/// server may request. Any `*_PROXY` name is refused by suffix as well.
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
/// S4 prefixes (compared ASCII-uppercased): dynamic loaders, interpreter injection, exported shell
/// functions, manager namespaces, cloud credential families, Git hooks (`GIT_SSH`, `GIT_ASKPASS`,
/// `GIT_EXEC_PATH`, `GIT_CONFIG_*`) and package-index redirection (pip, uv and the `npm_config`
/// family, a code-injection route).
pub const FORBIDDEN_MCP_ENV_PREFIXES: [&str; 13] = [
    "LD_", "DYLD_", "PYTHON", "NODE_", "PERL5", "BASH_FUNC_", "HALIGWARD_", "ARCHON_", "CURATOR_",
    "AWS_", "GIT_", "PIP_", "UV_",
];

/// One admitted MCP package server (`stdio` only: no other transport is qualified for writes).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpServerSpec {
    pub name: String,
    pub transport: String,
    pub command: String,
    pub args: Vec<String>,
    pub url: String,
    pub env_names: Vec<String>,
    /// Canonical harness selector; `None` selects every catalog harness.
    pub environments: Option<Vec<String>>,
    /// Package source identity, matched against `environments.mcp_package_allowlist`.
    pub source: String,
    /// Package content identity `sha256:<hex>` from the lock.
    pub content_sha256: String,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpPolicy {
    pub mcp_package_allowlist: Vec<String>,
    /// `None` is the explicit-null (unbounded) ceiling; an absent knob is the empty S4 ceiling.
    pub passable_env_names: Option<BTreeSet<String>>,
    pub hardened: bool,
}
impl McpPolicy {
    /// Reads the `environments` config object; an absent `passable_env_names` bounds to nothing.
    pub fn from_environments(environments: Option<&Value>, hardened: bool) -> Self {
        let strings = |v: &Value| -> Vec<String> {
            v.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_owned).collect()
        };
        let allowlist = environments.and_then(|e| e.get("mcp_package_allowlist"));
        let passable = match environments.and_then(|e| e.get("passable_env_names")) {
            Some(Value::Null) => None,
            Some(list) => Some(strings(list).into_iter().collect()),
            None => Some(BTreeSet::new()),
        };
        Self { mcp_package_allowlist: allowlist.map(strings).unwrap_or_default(), passable_env_names: passable, hardened }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpRow {
    pub name: String,
    pub environment: String,
    pub path: String,
    pub state: String,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpBatchReport {
    pub capability: &'static str,
    pub profile: String,
    pub rows: Vec<McpRow>,
    pub published: bool,
    pub message: Option<&'static str>,
}
/// One batch over a profile's managed homes. `env_root` holds `<harness>/` homes; ownership
/// records live under `manager_home`, never inside a native config file.
pub struct McpBatch<'a> {
    pub manager_home: &'a Path,
    pub env_root: &'a Path,
    pub profile: &'a str,
    pub harnesses: &'a [Harness],
    pub servers: &'a [McpServerSpec],
    pub policy: &'a McpPolicy,
    pub dry_run: bool,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Status,
    Install,
    Repair,
}
fn refuse(detail: String) -> ProfileError {
    ProfileError::Shell(Box::new(ShellError::from(WireError::McpPolicyRefused).with_detail(detail)))
}
fn unreadable() -> ProfileError {
    ProfileError::Invalid("native MCP document cannot be inspected")
}
fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}
fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}
fn valid_name(name: &str) -> bool {
    name.len() <= 128
        && name.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
/// S4 forbidden-env predicate shared by native MCP writers and `attachment-provider/v1`.
/// Names and prefixes match case-insensitively: Python reads `*_proxy` in any case, and the
/// `npm_config` family is read case-insensitively as well.
pub fn is_s4_forbidden_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    !valid_env_key(name)
        || FORBIDDEN_MCP_ENV_NAMES.contains(&upper.as_str())
        || FORBIDDEN_MCP_ENV_PREFIXES.iter().any(|p| upper.starts_with(p))
        || upper.starts_with("NPM_CONFIG")
        || upper.ends_with("_PROXY")
}
/// S4: refuses a forbidden or malformed name, then applies the `passable_env_names` ceiling.
pub fn validate_mcp_env_name(name: &str, policy: &McpPolicy) -> Result<(), ProfileError> {
    if is_s4_forbidden_env_name(name) {
        return Err(refuse(format!("S4 forbidden MCP environment name {name}")));
    }
    match &policy.passable_env_names {
        None if policy.hardened => Err(refuse("passable_env_names is unbounded under hardened posture".into())),
        Some(ceiling) if !ceiling.contains(name) => Err(refuse(format!("{name} is outside passable_env_names"))),
        _ => Ok(()),
    }
}
fn validate_server(server: &McpServerSpec, policy: &McpPolicy) -> Result<(), ProfileError> {
    let name = &server.name;
    if !valid_name(name) {
        return Err(refuse("invalid MCP server name".into()));
    }
    if server.transport != "stdio" || server.command.is_empty() || !server.url.is_empty() {
        return Err(refuse(format!("{name}: native_writer_unqualified transport")));
    }
    if server.command.contains('\0') || server.args.iter().any(|a| a.contains('\0')) {
        return Err(refuse(format!("{name}: NUL in command")));
    }
    if server.source.is_empty()
        || policy.mcp_package_allowlist.is_empty() && policy.hardened
        || !policy.mcp_package_allowlist.is_empty()
            && !policy.mcp_package_allowlist.iter().any(|p| matches_prefix(&server.source, p))
    {
        return Err(refuse(format!("{name}: mcp_package_not_allowed")));
    }
    if !valid_digest(&server.content_sha256) {
        return Err(refuse(format!("{name}: invalid content identity")));
    }
    if server.env_names.iter().collect::<BTreeSet<_>>().len() != server.env_names.len() {
        return Err(refuse(format!("{name}: duplicate environment names")));
    }
    for env in &server.env_names {
        validate_mcp_env_name(env, policy)?;
    }
    for h in server.environments.iter().flatten() {
        Harness::parse(h)?;
    }
    Ok(())
}
fn server_digest(server: &McpServerSpec) -> Result<String, ProfileError> {
    Ok(digest(&json_ccj::canonical(&json!({"transport":server.transport,"command":server.command,
        "args":server.args,"env_names":server.env_names}))?))
}

use curator_wire::toml::{InvalidToml, Kind, key_path, quoted, scan, skip_string, toml_statements, ws};
fn bad() -> ProfileError { ProfileError::Invalid("unreadable TOML") }
impl From<InvalidToml> for ProfileError {
    fn from(_: InvalidToml) -> Self { bad() }
}
/// First keys of an inline table value (`mcp_servers = { a = {...}, b = {...} }`).
fn inline_keys(t: &[u8], mut i: usize) -> Result<Vec<String>, ProfileError> {
    if t.get(i) != Some(&b'{') {
        return Err(bad());
    }
    let mut keys = Vec::new();
    i = ws(t, i + 1, true);
    while t.get(i) != Some(&b'}') {
        let (path, next) = key_path(t, i)?;
        keys.push(path.into_iter().next().ok_or_else(bad)?);
        if t.get(next) != Some(&b'=') {
            return Err(bad());
        }
        i = ws(t, scan(t, ws(t, next + 1, true), b",}")?, true);
        if t.get(i) == Some(&b',') {
            i = ws(t, i + 1, true);
        }
    }
    Ok(keys)
}
fn first(path: &[String]) -> Option<&str> {
    path.first().map(String::as_str)
}
/// `mcp_servers` entry names: `Some(span)` for `[mcp_servers.NAME...]` tables (trailing
/// whitespace excluded), `None` for inline or dotted records without a certified span.
pub(crate) fn toml_mcp_entries(t: &[u8]) -> Result<BTreeMap<String, Option<Vec<u8>>>, ProfileError> {
    let stmts = toml_statements(t)?;
    let mut out: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
    let mut table: Option<&Vec<String>> = None;
    for (index, stmt) in stmts.iter().enumerate() {
        match &stmt.kind {
            Kind::Table(path) => {
                table = Some(path);
                if let (Some("mcp_servers"), Some(name)) = (first(path), path.get(1)) {
                    let end = stmts.iter().skip(index + 1).find(|s| matches!(s.kind, Kind::Table(_))).map_or(t.len(), |s| s.start);
                    let span = t.get(stmt.start..end).ok_or_else(bad)?;
                    let span = span.get(..span.len() - span.iter().rev().take_while(|c| b"\r\n \t".contains(c)).count()).ok_or_else(bad)?;
                    match out.entry(name.clone()).or_insert(None) {
                        Some(existing) => existing.extend_from_slice(span),
                        slot => *slot = Some(span.to_vec()),
                    }
                }
            }
            Kind::KeyValue(path, value) => {
                let names = match table {
                    None if first(path) == Some("mcp_servers") => match path.get(1) {
                        Some(name) => vec![name.clone()],
                        None => inline_keys(t, *value)?,
                    },
                    Some(scope) if scope.len() == 1 && first(scope) == Some("mcp_servers") => path.first().cloned().into_iter().collect(),
                    _ => Vec::new(),
                };
                for name in names {
                    out.entry(name).or_insert(None);
                }
            }
            Kind::Blank => {}
        }
    }
    if out.keys().any(String::is_empty) {
        return Err(bad());
    }
    Ok(out)
}
/// Whether `mcp_servers` is owned by a root key (an inline table, even an empty `{}`, or a dotted
/// key) or an array of tables: an appended `[mcp_servers.NAME]` would be invalid or misplaced TOML.
fn toml_mcp_sealed(t: &[u8]) -> Result<bool, ProfileError> {
    let mut root = true;
    for stmt in toml_statements(t)? {
        match &stmt.kind {
            Kind::Table(path) => {
                root = false;
                let array = t.get(ws(t, stmt.start, false)..).is_some_and(|rest| rest.starts_with(b"[["));
                if array && first(path) == Some("mcp_servers") {
                    return Ok(true);
                }
            }
            Kind::KeyValue(path, _) if root && first(path) == Some("mcp_servers") => return Ok(true),
            _ => {}
        }
    }
    Ok(false)
}
/// Codex seed revision C: drops root `mcp_servers`/`projects` tables and keys byte-exactly,
/// keeping every other statement; returns the sorted native MCP server names.
pub(crate) fn strip_codex_seed(t: &[u8]) -> Result<(Vec<u8>, Vec<String>), ProfileError> {
    let names = toml_mcp_entries(t)?.into_keys().collect();
    let stripped = |path: &[String]| matches!(first(path), Some("mcp_servers" | "projects"));
    let mut out = Vec::new();
    let mut table: Option<Vec<String>> = None;
    for stmt in toml_statements(t)? {
        let drop = match &stmt.kind {
            Kind::Table(path) => {
                table = Some(path.clone());
                stripped(path)
            }
            Kind::KeyValue(path, _) => table.as_deref().map_or(stripped(path), stripped),
            Kind::Blank => table.as_deref().is_some_and(stripped),
        };
        if !drop {
            out.extend_from_slice(t.get(stmt.start..stmt.end).ok_or_else(bad)?);
        }
    }
    Ok((out, names))
}
/// The root `cli_auth_credentials_store` string; absence is the file store.
pub(crate) fn codex_native_store(config: Option<&[u8]>) -> Result<&'static str, ProfileError> {
    let Some(t) = config else { return Ok("file") };
    for stmt in toml_statements(t)? {
        match stmt.kind {
            Kind::Table(_) => break,
            Kind::KeyValue(path, value) if path == ["cli_auth_credentials_store"] => {
                let store = match t.get(value) {
                    Some(b'"' | b'\'') => quoted(t, value)?.0,
                    _ => String::new(),
                };
                return ["file", "keyring", "auto"]
                    .into_iter()
                    .find(|s| *s == store)
                    .ok_or_else(|| CoreError::CredentialAuthorityUnsupported.into());
            }
            _ => {}
        }
    }
    Ok("file")
}
/// Decodes the TOML string spanning exactly `t[start..end]` (basic, literal or either multi-line
/// form, with the basic escapes); any other value, escape or bare control character refuses.
fn toml_string_value(t: &[u8], start: usize, end: usize) -> Result<String, ProfileError> {
    let q = *t.get(start).ok_or_else(bad)?;
    if !matches!(q, b'"' | b'\'') || skip_string(t, start)? != end {
        return Err(bad());
    }
    let n = if t.get(start..start + 3) == Some(&[q, q, q][..]) { 3 } else { 1 };
    let raw = std::str::from_utf8(t.get(start + n..end.saturating_sub(n)).ok_or_else(bad)?).map_err(|_| bad())?;
    let raw = if n == 3 { raw.strip_prefix("\r\n").or_else(|| raw.strip_prefix('\n')).unwrap_or(raw) } else { raw };
    if raw.chars().any(|c| c.is_control() && c != '\t' && !(n == 3 && matches!(c, '\n' | '\r'))) {
        return Err(bad());
    }
    if q == b'\'' {
        return Ok(raw.to_owned());
    }
    let (mut out, mut chars) = (String::new(), raw.chars().peekable());
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next().ok_or_else(bad)? {
            e @ ('"' | '\\') => out.push(e),
            'b' => out.push('\u{8}'),
            't' => out.push('\t'),
            'n' => out.push('\n'),
            'f' => out.push('\u{c}'),
            'r' => out.push('\r'),
            e @ ('u' | 'U') => {
                let len = if e == 'u' { 4 } else { 8 };
                let hex: String = chars.by_ref().take(len).collect();
                let code = u32::from_str_radix(&hex, 16).ok().filter(|_| hex.len() == len && hex.chars().all(|h| h.is_ascii_hexdigit()));
                out.push(code.and_then(char::from_u32).ok_or_else(bad)?);
            }
            // A multi-line line-ending backslash trims the whitespace through the next content.
            w if n == 3 && w.is_ascii_whitespace() => {
                let mut newline = w == '\n';
                while let Some(w) = chars.next_if(char::is_ascii_whitespace) {
                    newline |= w == '\n';
                }
                if !newline {
                    return Err(bad());
                }
            }
            _ => return Err(bad()),
        }
    }
    Ok(out)
}
/// Validates inline tables (`{ k = v, ... }`) and arrays (`[ ... ]`) inside a TOML value span:
/// rejects empty member values and duplicate keys within any inline table.
fn validate_toml_value(t: &[u8], start: usize, end: usize) -> Result<(), ProfileError> {
    let i = ws(t, start, true);
    if i >= end {
        return Err(bad());
    }
    match t.get(i) {
        Some(b'{') => {
            let mut j = ws(t, i + 1, true);
            let mut seen = BTreeSet::<Vec<String>>::new();
            while j < end && t.get(j) != Some(&b'}') {
                let (path, next) = key_path(t, j)?;
                if next >= end || t.get(next) != Some(&b'=') || !seen.insert(path) {
                    return Err(bad());
                }
                let val_start = ws(t, next + 1, true);
                let val_end = scan(t, val_start, b",}")?;
                if val_end > end {
                    return Err(bad());
                }
                let trimmed = val_end - t.get(val_start..val_end).ok_or_else(bad)?.iter().rev().take_while(|c| b" \t\r\n".contains(c)).count();
                validate_toml_value(t, val_start, trimmed)?;
                j = ws(t, val_end, true);
                if t.get(j) == Some(&b',') {
                    j = ws(t, j + 1, true);
                } else if t.get(j) != Some(&b'}') {
                    return Err(bad());
                }
            }
            if t.get(j) != Some(&b'}') {
                return Err(bad());
            }
            Ok(())
        }
        Some(b'[') => {
            let mut j = ws(t, i + 1, true);
            while j < end && t.get(j) != Some(&b']') {
                if t.get(j) == Some(&b'#') {
                    j = ws(t, scan(t, j, b"\n")?, true);
                    continue;
                }
                let elem_end = scan(t, j, b",]")?;
                if elem_end > end {
                    return Err(bad());
                }
                let trimmed = elem_end - t.get(j..elem_end).ok_or_else(bad)?.iter().rev().take_while(|c| b" \t\r\n".contains(c)).count();
                if trimmed > j {
                    validate_toml_value(t, j, trimmed)?;
                }
                j = ws(t, elem_end, true);
                if t.get(j) == Some(&b',') {
                    j = ws(t, j + 1, true);
                } else if t.get(j) != Some(&b']') {
                    return Err(bad());
                }
            }
            if t.get(j) != Some(&b']') {
                return Err(bad());
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
/// Refuses a key or table header defined twice in one table (including inside inline tables) or an
/// inline table with an empty value; each `[[array]]` element opens a fresh scope below its path.
fn toml_unique_keys(t: &[u8]) -> Result<(), ProfileError> {
    let (mut seen, mut scope) = (BTreeSet::<Vec<String>>::new(), Vec::new());
    for stmt in toml_statements(t)? {
        let fresh = match stmt.kind {
            Kind::Table(path) if t.get(ws(t, stmt.start, false)..).is_some_and(|rest| rest.starts_with(b"[[")) => {
                seen.retain(|p| !(p.len() > path.len() && p.starts_with(&path)));
                scope = path;
                true
            }
            Kind::Table(path) => {
                scope = path;
                seen.insert(scope.clone())
            }
            Kind::KeyValue(path, value) => {
                let end = scan(t, value, b"\n#")?;
                let trimmed = end - t.get(value..end).ok_or_else(bad)?.iter().rev().take_while(|c| b" \t\r".contains(c)).count();
                validate_toml_value(t, value, trimmed)?;
                seen.insert([scope.as_slice(), path.as_slice()].concat())
            }
            Kind::Blank => true,
        };
        if !fresh {
            return Err(ProfileError::Invalid("codex config defines a key or table twice"));
        }
    }
    Ok(())
}
/// All `[projects."<path>"]` keys whose `trust_level` decodes to `"untrusted"`.
pub(crate) fn codex_untrusted_projects(t: &[u8]) -> Result<Vec<String>, ProfileError> {
    let mut out = Vec::new();
    let mut table: Option<Vec<String>> = None;
    for stmt in toml_statements(t)? {
        match stmt.kind {
            Kind::Table(path) => table = Some(path),
            Kind::KeyValue(path, value) => {
                if let Some(scope) = table.as_deref()
                    && scope.len() == 2
                    && first(scope) == Some("projects")
                    && path.as_slice() == ["trust_level"]
                    && let Some(project) = scope.get(1)
                {
                    let end = scan(t, value, b"\n#")?;
                    let end = end - t.get(value..end).ok_or_else(bad)?.iter().rev().take_while(|c| b" \t\r".contains(c)).count();
                    if let Ok(decoded) = toml_string_value(t, value, end)
                        && decoded == "untrusted"
                    {
                        out.push(project.clone());
                    }
                }
            }
            Kind::Blank => {}
        }
    }
    Ok(out)
}
/// `HW-ENV-010`: an entry the operator explicitly marked untrusted is only upgraded on request.
pub(crate) fn explicitly_untrusted() -> ProfileError {
    refusal(CoreError::PathEscapeRefused, "workspace is explicitly untrusted in the managed config")
}
/// `HW-ENV-010`: the end of the single `[projects."<cwd>"]` header and its `trust_level` value span
/// with the decoded string. Any other carrier of the entry — a root `projects` key, an inline or
/// dotted entry under `[projects]`, `[[projects...]]`, a duplicate header or key anywhere, a
/// non-string `trust_level` — has no certified table span and refuses.
type TrustSite = (Option<usize>, Option<(usize, usize, String)>);
fn codex_trust_site(t: &[u8], cwd: &str) -> Result<TrustSite, ProfileError> {
    let sealed = || ProfileError::Invalid("codex project trust entry has no certified table span");
    let entry = |path: &[String]| path.len() == 2 && first(path) == Some("projects") && path.get(1).is_some_and(|k| k == cwd);
    toml_unique_keys(t)?;
    let (mut header, mut level, mut table) = (None, None, None::<Vec<String>>);
    for stmt in toml_statements(t)? {
        match stmt.kind {
            Kind::Table(path) => {
                let array = t.get(ws(t, stmt.start, false)..).is_some_and(|rest| rest.starts_with(b"[["));
                let sub_trust = path.len() >= 3
                    && first(&path) == Some("projects")
                    && path.get(1).is_some_and(|k| k == cwd)
                    && path.get(2).is_some_and(|k| k == "trust_level");
                if first(&path) == Some("projects") && array
                    || sub_trust
                    || entry(path.as_slice()) && header.replace(stmt.end).is_some()
                {
                    return Err(sealed());
                }
                table = Some(path);
            }
            Kind::KeyValue(path, value) => match table.as_deref() {
                None if first(&path) == Some("projects") => return Err(sealed()),
                Some(scope) if scope.len() == 1 && first(scope) == Some("projects") && first(&path) == Some(cwd) => return Err(sealed()),
                Some(scope) if entry(scope) && first(&path) == Some("trust_level") => {
                    if path.len() != 1 || level.is_some() {
                        return Err(sealed());
                    }
                    let end = scan(t, value, b"\n#")?;
                    let end = end - t.get(value..end).ok_or_else(bad)?.iter().rev().take_while(|c| b" \t\r".contains(c)).count();
                    let decoded = toml_string_value(t, value, end).map_err(|_| ProfileError::Invalid("codex trust_level is not a TOML string"))?;
                    level = Some((value, end, decoded));
                }
                _ => {}
            },
            Kind::Blank => {}
        }
    }
    Ok((header, level))
}
/// `HW-ENV-010`: trusts exactly `cwd` in a Codex `config.toml`, keeping every other byte: an
/// existing `trust_level` value is replaced in place (an explicit `"untrusted"` only when
/// `upgrade_untrusted`), a header lacking it gains the key, and an absent entry is appended. A
/// decoded `"trusted"` returns the input unchanged. Returns `(changed, bytes)`; the output is
/// re-scanned before use.
pub(crate) fn upsert_codex_project_trust(doc: &[u8], cwd: &str, upgrade_untrusted: bool) -> Result<(bool, Vec<u8>), ProfileError> {
    let splice = |at: usize, end: usize, text: &str| -> Result<Vec<u8>, ProfileError> {
        Ok([doc.get(..at).ok_or_else(bad)?, text.as_bytes(), doc.get(end..).ok_or_else(bad)?].concat())
    };
    let next = match codex_trust_site(doc, cwd)? {
        (_, Some((_, _, level))) if level == "trusted" => return Ok((false, doc.to_vec())),
        (_, Some((_, _, level))) if level == "untrusted" && !upgrade_untrusted => return Err(explicitly_untrusted()),
        (_, Some((start, end, _))) => splice(start, end, "\"trusted\"")?,
        (Some(at), None) => {
            let lf = if doc.get(..at).is_some_and(|head| head.ends_with(b"\n")) { "" } else { "\n" };
            splice(at, at, &format!("{lf}trust_level = \"trusted\"\n"))?
        }
        (None, None) => {
            let mut out = doc.to_vec();
            // One blank line separates the appended table from a non-empty document.
            let gap = if out.is_empty() || out.ends_with(b"\n\n") { 0 } else if out.ends_with(b"\n") { 1 } else { 2 };
            out.extend(std::iter::repeat_n(b'\n', gap));
            out.extend_from_slice(format!("[projects.{}]\ntrust_level = \"trusted\"\n", toml_string(cwd)).as_bytes());
            out
        }
    };
    match codex_trust_site(&next, cwd)? {
        (Some(_), Some((_, _, level))) if level == "trusted" => Ok((true, next)),
        _ => Err(ProfileError::Invalid("codex project trust did not certify")),
    }
}

// ---- JSON member scanner over already-validated documents. ----
struct Member {
    name: String,
    value: (usize, usize),
}
fn jws(b: &[u8], mut i: usize) -> usize {
    while b.get(i).is_some_and(|c| b" \t\r\n".contains(c)) {
        i += 1;
    }
    i
}
fn json_string_end(b: &[u8], mut j: usize) -> Result<usize, ProfileError> {
    j += 1;
    loop {
        match b.get(j).ok_or_else(unreadable)? {
            b'\\' => j += 2,
            b'"' => return Ok(j + 1),
            _ => j += 1,
        }
    }
}
fn json_value_end(b: &[u8], i: usize) -> Result<usize, ProfileError> {
    match b.get(i).ok_or_else(unreadable)? {
        b'"' => json_string_end(b, i),
        b'{' | b'[' => {
            let (mut depth, mut j) = (0usize, i);
            loop {
                match b.get(j).ok_or_else(unreadable)? {
                    b'"' => j = json_string_end(b, j)?,
                    b'{' | b'[' => (depth, j) = (depth + 1, j + 1),
                    b'}' | b']' => {
                        depth = depth.checked_sub(1).ok_or_else(unreadable)?;
                        j += 1;
                        if depth == 0 {
                            return Ok(j);
                        }
                    }
                    _ => j += 1,
                }
            }
        }
        _ => Ok((i..).find(|j| b.get(*j).is_none_or(|c| b",}] \t\r\n".contains(c))).ok_or_else(unreadable)?),
    }
}
/// Members of the object at `i` and the index of its closing brace; duplicate keys refuse.
fn json_object(b: &[u8], i: usize) -> Result<(Vec<Member>, usize), ProfileError> {
    let mut i = jws(b, i);
    if b.get(i) != Some(&b'{') {
        return Err(unreadable());
    }
    let (mut out, mut seen) = (Vec::new(), BTreeSet::new());
    i = jws(b, i + 1);
    if b.get(i) == Some(&b'}') {
        return Ok((out, i));
    }
    loop {
        let key_end = json_string_end(b, i)?;
        let name: String = serde_json::from_slice(b.get(i..key_end).ok_or_else(unreadable)?).map_err(|_| unreadable())?;
        i = jws(b, key_end);
        if b.get(i) != Some(&b':') || !seen.insert(name.clone()) {
            return Err(unreadable());
        }
        let start = jws(b, i + 1);
        let end = json_value_end(b, start)?;
        out.push(Member { name, value: (start, end) });
        i = jws(b, end);
        match b.get(i) {
            Some(b',') => i = jws(b, i + 1),
            Some(b'}') => return Ok((out, i)),
            _ => return Err(unreadable()),
        }
    }
}
/// Refuses a JSON document holding a duplicate object key at any depth; values (floats included)
/// are only delimited, so the bytes must already parse.
pub(crate) fn json_unique_keys(b: &[u8]) -> Result<(), ProfileError> {
    fn value(b: &[u8], i: usize) -> Result<usize, ProfileError> {
        let i = jws(b, i);
        match b.get(i) {
            Some(b'{') => {
                let (members, close) = json_object(b, i)?;
                members.iter().try_for_each(|m| value(b, m.value.0).map(drop))?;
                Ok(close + 1)
            }
            Some(b'[') => {
                let mut j = jws(b, i + 1);
                if b.get(j) == Some(&b']') {
                    return Ok(j + 1);
                }
                loop {
                    j = jws(b, value(b, j)?);
                    match b.get(j) {
                        Some(b',') => j += 1,
                        Some(b']') => return Ok(j + 1),
                        _ => return Err(unreadable()),
                    }
                }
            }
            _ => json_value_end(b, i),
        }
    }
    if jws(b, value(b, 0)?) == b.len() { Ok(()) } else { Err(unreadable()) }
}
fn json_entries(b: &[u8]) -> Result<BTreeMap<String, Option<Vec<u8>>>, ProfileError> {
    json_ccj::validate(b)?;
    let mut out = BTreeMap::new();
    for member in json_object(b, 0)?.0.into_iter().filter(|m| m.name == "mcpServers") {
        for row in json_object(b, member.value.0)?.0 {
            out.insert(row.name, Some(b.get(row.value.0..row.value.1).ok_or_else(unreadable)?.to_vec()));
        }
    }
    Ok(out)
}
fn entries(h: Harness, doc: &[u8]) -> Result<BTreeMap<String, Option<Vec<u8>>>, ProfileError> {
    if doc.is_empty() {
        return Ok(BTreeMap::new());
    }
    if matches!(h, Harness::CodexCli) { toml_mcp_entries(doc) } else { json_entries(doc) }.map_err(|_| unreadable())
}
fn toml_string(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
/// Appends one absent entry, preserving every foreign byte; returns the document and its span.
fn add(h: Harness, doc: &[u8], server: &McpServerSpec) -> Result<(Vec<u8>, Vec<u8>), ProfileError> {
    let mut result;
    if matches!(h, Harness::CodexCli) {
        if entries(h, doc)?.values().any(Option::is_none) || toml_mcp_sealed(doc).map_err(|_| unreadable())? {
            return Err(ProfileError::Invalid("inline, dotted or array native MCP records have no certified table span"));
        }
        let args: Vec<_> = server.args.iter().map(|a| toml_string(a)).collect();
        result = doc.to_vec();
        if result.last().is_some_and(|c| *c != b'\n') {
            result.push(b'\n');
        }
        result.extend_from_slice(
            format!("[mcp_servers.{}]\ncommand = {}\nargs = [{}]\n", server.name, toml_string(&server.command), args.join(", ")).as_bytes(),
        );
    } else {
        let doc: &[u8] = if doc.is_empty() { b"{\"mcpServers\":{}}\n" } else { doc };
        let value = json_ccj::canonical(&json!({"args":server.args,"command":server.command,"type":"stdio"}))?;
        let mut key = serde_json::to_vec(&server.name).map_err(WireError::from)?;
        key.push(b':');
        key.extend_from_slice(&value);
        let (root, root_end) = json_object(doc, 0)?;
        let (at, insert) = match root.iter().find(|m| m.name == "mcpServers") {
            Some(member) => {
                let (rows, close) = json_object(doc, member.value.0)?;
                (close, if rows.is_empty() { key } else { [b",".as_slice(), key.as_slice()].concat() })
            }
            None => {
                let comma: &[u8] = if root.is_empty() { b"" } else { b"," };
                (root_end, [comma, b"\"mcpServers\":{".as_slice(), key.as_slice(), b"}".as_slice()].concat())
            }
        };
        let (head, tail) = doc.split_at_checked(at).ok_or_else(unreadable)?;
        result = [head, insert.as_slice(), tail].concat();
    }
    let span = entries(h, &result)?.remove(&server.name).flatten().ok_or_else(unreadable)?;
    Ok((result, span))
}

// ---- Protected ownership records. ----
fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, ProfileError> {
    reject_symlinks(path)?;
    if path.try_exists()? { Ok(Some(read_file(path)?)) } else { Ok(None) }
}
fn ownership_path(manager_home: &Path, profile: &str, env: &str, rel: &str) -> Result<PathBuf, ProfileError> {
    let key = sha256_hex(&json_ccj::canonical(&[profile, env, rel])?);
    Ok(manager_home.join("mcp-native-v1/ownership").join(format!("{key}.json")))
}
fn read_ownership(path: &Path, bytes: Option<&[u8]>, profile: &str, env: &str, rel: &str) -> Result<BTreeMap<String, Value>, ProfileError> {
    use std::os::unix::fs::MetadataExt;
    let invalid = || ProfileError::Invalid("invalid protected MCP ownership");
    let Some(bytes) = bytes else { return Ok(BTreeMap::new()) };
    if std::fs::symlink_metadata(path)?.mode() & 0o077 != 0 {
        return Err(CoreError::PathEscapeRefused.into());
    }
    let v = json_ccj::require_canonical(bytes).map_err(|_| invalid())?;
    let header = json!({"schema_version":1,"capability":CAPABILITY,"scope":"profile","profile_id":profile,"environment":env,"path":rel});
    let records = v.get("records").and_then(Value::as_array).ok_or_else(invalid)?;
    let mut fields = v.as_object().cloned().ok_or_else(invalid)?;
    fields.remove("records");
    if Value::Object(fields) != header {
        return Err(invalid());
    }
    let mut out = BTreeMap::new();
    for r in records {
        let text = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or_default();
        let name = text("name");
        let preimage = r.get("preimage_sha256").ok_or_else(invalid)?;
        let digests = ["server_sha256", "content_sha256", "installed_sha256"].iter().all(|k| valid_digest(text(k)));
        if r.as_object().map(serde_json::Map::len) != Some(6)
            || !valid_name(name)
            || text("owner") != "curator"
            || !digests
            || !(preimage.is_null() || preimage.as_str().is_some_and(valid_digest))
            || out.keys().next_back().is_some_and(|last: &String| last.as_str() >= name)
        {
            return Err(invalid());
        }
        out.insert(name.to_owned(), r.clone());
    }
    Ok(out)
}

type PlannedWrite = (PathBuf, Vec<u8>, Option<String>);
struct Plan {
    rows: Vec<McpRow>,
    native: Option<PlannedWrite>,
    ownership: Option<PlannedWrite>,
}
fn plan(batch: &McpBatch, h: Harness, mode: Mode) -> Result<Plan, ProfileError> {
    let env = h.canonical();
    let rel = harness_env_spec(h).mcp_path;
    if rel.is_empty() {
        let rows = batch.servers.iter()
            .filter(|s| s.environments.as_ref().is_none_or(|list| list.iter().any(|e| e == env)))
            .map(|s| McpRow { name: s.name.clone(), environment: env.into(), path: String::new(), state: "unqualified".into() })
            .collect();
        return Ok(Plan { rows, native: None, ownership: None });
    }
    let home = batch.env_root.join(env);
    reject_symlinks(&home)?;
    let native_path = home.join(rel);
    // Hash the exact two inputs used to plan the write, before editing either document.
    let preimage = |bytes: &[u8]| format!("file:{}", sha256_hex(bytes));
    let native = read_optional(&native_path)?;
    let native_before = native.as_deref().map(preimage);
    let mut doc = native.unwrap_or_default();
    let current = entries(h, &doc)?;
    let base = match h {
        Harness::CodexCli => match read_optional(&home.join("config.toml"))? {
            Some(config) => toml_mcp_entries(&config).map_err(|_| unreadable())?.into_keys().collect(),
            None => BTreeSet::new(),
        },
        _ => BTreeSet::new(),
    };
    let ownership_path = ownership_path(batch.manager_home, batch.profile, env, rel)?;
    let ownership = read_optional(&ownership_path)?;
    let mut owned = read_ownership(&ownership_path, ownership.as_deref(), batch.profile, env, rel)?;
    let desired: BTreeMap<_, _> = batch
        .servers
        .iter()
        .filter(|s| s.environments.as_ref().is_none_or(|list| list.iter().any(|e| e == env)))
        .map(|s| (s.name.clone(), s))
        .collect();
    let names: BTreeSet<String> = desired.keys().chain(owned.keys()).cloned().collect();
    let (mut rows, mut changed) = (Vec::new(), false);
    for name in names {
        let record = owned.get(&name).cloned();
        let installed = record.as_ref().and_then(|r| r.get("installed_sha256")).and_then(Value::as_str);
        let state = match (desired.get(&name), record.as_ref(), current.get(&name)) {
            (Some(_), _, _) if base.contains(&name) => "conflict",
            (Some(_), None, Some(_)) => "conflict",
            (Some(server), Some(r), Some(span)) => {
                if span.as_deref().map(digest).as_deref() != installed {
                    "drift"
                } else if r.get("server_sha256").and_then(Value::as_str) == Some(server_digest(server)?.as_str()) {
                    "unchanged"
                } else {
                    "replacement-required"
                }
            }
            (Some(server), owner, None) if mode == Mode::Install && owner.is_none() || mode == Mode::Repair => {
                let (next, span) = add(h, &doc, server)?;
                doc = next;
                changed = true;
                owned.insert(name.clone(), json!({"name":name,"owner":"curator","server_sha256":server_digest(server)?,
                    "content_sha256":server.content_sha256,"preimage_sha256":null,"installed_sha256":digest(&span)}));
                if owner.is_none() { "added" } else { "repaired" }
            }
            (Some(_), None, None) => "absent",
            (Some(_), Some(_), None) => "missing",
            (None, _, _) => "removed-declaration",
        };
        if state == "conflict" && mode != Mode::Status {
            return Err(refuse(format!("mcp_native_entry_conflict: foreign same-NAME entry {name} in {env}")));
        }
        let state = if batch.dry_run && matches!(state, "added" | "repaired") { format!("would:{state}") } else { state.into() };
        rows.push(McpRow { name, environment: env.into(), path: rel.into(), state });
    }
    if !changed {
        return Ok(Plan { rows, native: None, ownership: None });
    }
    let record = json!({"schema_version":1,"capability":CAPABILITY,"scope":"profile","profile_id":batch.profile,
        "environment":env,"path":rel,"records":owned.into_values().collect::<Vec<_>>()});
    let owner = (ownership_path, json_ccj::canonical(&record)?, ownership.as_deref().map(preimage));
    Ok(Plan { rows, native: Some((native_path, doc, native_before)), ownership: Some(owner) })
}
/// `stage` redirects writes to `(env_root, manager_home)` stand-ins; every written live path is
/// returned beside the path its bytes went to.
type Staged = Vec<(PathBuf, PathBuf, Option<String>)>;
fn run(batch: &McpBatch, mode: Mode, stage: Option<(&Path, &Path)>) -> Result<(McpBatchReport, Staged), ProfileError> {
    ProfileId::parse(batch.profile)?;
    if mode != Mode::Status {
        for server in batch.servers {
            validate_server(server, batch.policy)?;
        }
    }
    let mut plans = Vec::new();
    for h in batch.harnesses {
        plans.push(plan(batch, *h, mode)?);
    }
    let publish = !batch.dry_run && plans.iter().any(|p| p.native.is_some());
    let (mut rows, mut staged) = (Vec::new(), Vec::new());
    for plan in plans {
        if publish {
            // Ownership first: an interrupted publish leaves a `missing` row that repair restores.
            for (path, bytes, before) in plan.ownership.iter().chain(plan.native.iter()) {
                let dest = match stage {
                    None => path.clone(),
                    Some((env, manager)) => match (path.strip_prefix(batch.env_root), path.strip_prefix(batch.manager_home)) {
                        (Ok(rel), _) => env.join(rel),
                        (_, Ok(rel)) => manager.join(rel),
                        _ => return Err(ProfileError::Invalid("MCP stage path")),
                    },
                };
                if let Some(parent) = dest.parent() {
                    private_dir(parent)?;
                }
                atomic_write(&dest, bytes)?;
                staged.push((path.clone(), dest, before.clone()));
            }
        }
        rows.extend(plan.rows);
    }
    rows.sort_by(|a, b| (&a.name, &a.environment).cmp(&(&b.name, &b.environment)));
    let report = McpBatchReport { capability: CAPABILITY, profile: batch.profile.into(), rows, published: publish, message: publish.then_some(PUBLISHED) };
    Ok((report, staged))
}
/// Read-only: reports `unchanged`, `drift`, `missing`, `absent`, `conflict`,
/// `replacement-required` and `removed-declaration` rows; never writes.
pub fn status_mcp_batch(batch: &McpBatch) -> Result<McpBatchReport, ProfileError> {
    Ok(run(batch, Mode::Status, None)?.0)
}
/// First install of absent entries; any refusal or foreign conflict publishes nothing.
pub fn install_mcp_batch(batch: &McpBatch) -> Result<McpBatchReport, ProfileError> {
    Ok(run(batch, Mode::Install, None)?.0)
}
/// First install planned against the live homes and ownership, written into `(stage_env,
/// stage_manager)` for one journaled profile publication; returns `(live, staged, initial preimage)` triples.
pub(crate) fn stage_install_mcp_batch(batch: &McpBatch, stage_env: &Path, stage_manager: &Path) -> Result<(McpBatchReport, Staged), ProfileError> {
    run(batch, Mode::Install, Some((stage_env, stage_manager)))
}
/// Install plus re-adding owned entries that are missing; drift is preserved, never clobbered.
pub fn repair_mcp_batch(batch: &McpBatch) -> Result<McpBatchReport, ProfileError> {
    Ok(run(batch, Mode::Repair, None)?.0)
}
/// The server of a validated `agent-mcp.json` (`schema_version`, `name`, `version`, `server`),
/// bound to its locked package source and content identity.
pub fn server_from_manifest(manifest: &Value, source: &str, content_sha256: &str) -> Result<McpServerSpec, ProfileError> {
    let name = manifest.get("name").and_then(Value::as_str).unwrap_or_default();
    let invalid = |what: &str| ProfileError::Detail(format!("mcp package '{name}' agent-mcp.json: {what}"));
    let server = manifest.get("server").and_then(Value::as_object).ok_or_else(|| invalid("server is required"))?;
    let text = |key: &str| server.get(key).map(|v| v.as_str().map(str::to_owned).ok_or_else(|| invalid(key))).transpose();
    let list = |key: &str| -> Result<Option<Vec<String>>, ProfileError> {
        let Some(items) = server.get(key) else { return Ok(None) };
        let items = items.as_array().ok_or_else(|| invalid(key))?;
        items.iter().map(|v| v.as_str().map(str::to_owned).ok_or_else(|| invalid(key))).collect::<Result<_, _>>().map(Some)
    };
    Ok(McpServerSpec {
        name: name.to_owned(),
        transport: text("transport")?.unwrap_or_default(),
        command: text("command")?.unwrap_or_default(),
        args: list("args")?.unwrap_or_default(),
        url: text("url")?.unwrap_or_default(),
        env_names: list("env_names")?.unwrap_or_default(),
        environments: list("environments")?,
        source: source.to_owned(),
        content_sha256: content_sha256.to_owned(),
    })
}
