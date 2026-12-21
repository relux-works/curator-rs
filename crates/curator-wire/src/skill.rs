//! Canonical legacy skill DTO (`SPEC-023` `HW-SKILL-001`): `agent-skill.json` and
//! `csk-skill.json` (schemas 1..=9) or `agents/runtime.json` normalize into one inert spec.
//! Parsing types declared commands and roots; it never refuses them and never grants execution.
use crate::{
    Result, WireError,
    config::{array, enumeration, member, object, shape, shape_open, string},
    context::{FileSelection, SkillFile},
    ident::{ProfileId, RepoRelPath, SourceId},
    json_ccj,
    sshsig::object_id,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

macro_rules! wire_enum {
    ($(#[$a:meta])* $name:ident { $($(#[$va:meta])* $variant:ident = $id:literal),* $(,)? }) => {
        $(#[$a])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $($(#[$va])* $variant),* }
        impl $name {
            pub fn parse(s: &str) -> Result<Self> {
                match s { $($id => Ok(Self::$variant),)* _ => Err(WireError::InvalidKnobValue) }
            }
            pub const fn id(self) -> &'static str { match self { $(Self::$variant => $id),* } }
        }
    };
}
wire_enum!(
    /// Manifest file in reader precedence order; `Absent` declares through `SKILL.md` only.
    ManifestSource { AgentSkill = "agent-skill.json", LegacyCsk = "csk-skill.json", RuntimeJson = "agents/runtime.json", Absent = "SKILL.md" }
);
wire_enum!(
    /// Consumer `requires.skills.<name>.mode`; absent means `Full`.
    #[derive(Default)]
    SkillInstallMode { Context = "context", #[default] Full = "full", Runtime = "runtime" }
);
wire_enum!(CompiledDriver { GoV1 = "go-v1", CargoV1 = "cargo-v1", GoRepositoryV1 = "go-repository-v1" });
wire_enum!(
    /// `node-v1` parses only so legacy schema-8 manifests stay diagnosable; it never runs.
    SkillInterpreter { Python3V1 = "python3-v1", ShV1 = "sh-v1", LegacyJsV1 = "node-v1" }
);
/// `capabilities.filesystem`: a keyword or explicit paths (`"none"` is no path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsScope { Repo, HomeConfig, Paths(Vec<String>) }
/// Declared capabilities: an audit surface, never a sandbox grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillCapabilities {
    pub network: Vec<String>, pub filesystem: FsScope, pub exec: Vec<String>,
    pub secrets: Vec<String>, pub env_read: Vec<String>, pub prompt_scope: Option<String>,
}
fn ensure(valid: bool) -> Result<()> { if valid { Ok(()) } else { Err(WireError::InvalidKnobValue) } }
fn word(s: &str) -> bool { !s.contains([' ', '\t', '/', '\\']) }
impl SkillCapabilities {
    /// Absent lists mean none and `filesystem` defaults to `repo`; entries are trimmed and unique.
    pub fn parse(v: &Value) -> Result<Self> {
        if object(v)?.keys().any(|k| !"network filesystem exec secrets env_read prompt_scope".split(' ').any(|f| f == k)) {
            return Err(WireError::UnknownField);
        }
        let list = |key: &str, valid: fn(&str) -> bool| -> Result<Vec<String>> {
            let mut out: Vec<String> = Vec::new();
            for item in v.get(key).filter(|l| *l != "none").map(array).transpose()?.into_iter().flatten() {
                let item = string(item)?.trim();
                ensure(!item.is_empty() && valid(item) && !out.iter().any(|o| o == item))?;
                out.push(item.to_owned());
            }
            Ok(out)
        };
        let filesystem = match v.get("filesystem") {
            Some(f) if f == "home-config" => FsScope::HomeConfig,
            Some(f) if f != "repo" => FsScope::Paths(list("filesystem", |p| {
                !p.starts_with('-') && !p.contains('\0') && (p == "~" || p.starts_with("~/") || p.starts_with('/') || !p.split('/').any(|s| s == ".."))
            })?),
            _ => FsScope::Repo,
        };
        let prompt_scope = v.get("prompt_scope").map(|s| string(s).map(|s| s.trim().to_owned())).transpose()?;
        ensure(prompt_scope.as_deref() != Some(""))?;
        let env = |s: &str| s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        let (network, exec) = (list("network", word)?, list("exec", |s| word(s) && !s.starts_with('-'))?);
        Ok(Self { network, filesystem, exec, secrets: list("secrets", |_| true)?, env_read: list("env_read", env)?, prompt_scope })
    }
}
/// Consumer requirement: `commands` is a non-empty identifier list that requires `mode: "runtime"`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkillRequirement { pub mode: SkillInstallMode, pub commands: Vec<String> }
impl SkillRequirement {
    pub fn parse(v: &Value) -> Result<Self> {
        let mode = v.get("mode").map(|m| string(m).and_then(SkillInstallMode::parse)).transpose()?;
        let list = v.get("commands").map(array).transpose()?;
        let mut commands = list.into_iter().flatten().map(|c| string(c).and_then(ProfileId::parse).map(String::from)).collect::<Result<Vec<_>>>()?;
        ensure(list.is_none() || !commands.is_empty() && mode == Some(SkillInstallMode::Runtime))?;
        commands.sort();
        commands.dedup();
        Ok(Self { mode: mode.unwrap_or_default(), commands })
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillCommandKind {
    System { binary: String, hint: Option<String> },
    Script { unix: Option<RepoRelPath>, windows: Option<RepoRelPath>, policy: Option<SkillInterpreter> },
    Compiled { driver: CompiledDriver },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillCommandSpec { pub name: String, pub kind: SkillCommandKind }
/// One declared command: reported, never installed, compiled, shimmed or executed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct CommandDiag {
    pub skill: String, pub command: String, pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")] pub binary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] pub driver: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")] pub interpreter: Option<&'static str>,
    pub status: &'static str,
}
#[derive(Debug, Clone, PartialEq)]
pub struct SkillRuntimeSpec {
    pub schema: u8, pub source: ManifestSource, pub name: Option<ProfileId>, pub version: Option<String>,
    pub files: FileSelection, pub capabilities: Option<SkillCapabilities>,
    pub commands: Vec<SkillCommandSpec>, pub dependency_commands: Vec<SkillCommandSpec>,
    /// `runtime_roots ∪ build_roots ∪ script command paths`: never projected into a harness.
    pub withheld: Vec<RepoRelPath>,
}
fn under(root: &RepoRelPath, path: &str) -> bool {
    path.strip_prefix(root.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}
/// Closed object at schema 2+; schema 1 keeps its open world (unknown keys ignored, known keys
/// typed). A field typed `x` is refused whenever present.
fn banded<'a>(v: &'a Value, fields: &str, schema: u8) -> Result<&'a Value> {
    if schema == 1 { shape_open(v, fields)?; } else { shape(v, fields)?; }
    Ok(v)
}
/// Entries of an optional object whose keys are portable identifiers.
fn entries<'a>(v: &'a Value, key: &str) -> Result<Vec<(String, &'a Value)>> {
    let map = v.get(key).filter(|m| !m.is_null()).map(object).transpose()?;
    map.into_iter().flatten().map(|(k, v)| Ok((String::from(ProfileId::parse(k)?), v))).collect()
}
fn no_commands(v: &mut Value) {
    if let Some(c) = v.get_mut("commands").filter(|c| c.as_array().is_some_and(Vec::is_empty)) {
        *c = json!({});
    }
}
fn roots(v: &Value, key: &str) -> Result<Vec<RepoRelPath>> {
    let mut out: Vec<RepoRelPath> = Vec::new();
    for root in v.get(key).map(array).transpose()?.into_iter().flatten() {
        let root = RepoRelPath::parse(string(root)?)?;
        ensure(!out.iter().any(|o| under(o, root.as_str()) || under(&root, o.as_str())))?;
        out.push(root);
    }
    Ok(out)
}
impl SkillRuntimeSpec {
    pub fn parse(source: ManifestSource, bytes: &[u8]) -> Result<Self> {
        Self::from_value(source, &json_ccj::parse(bytes)?)
    }
    pub fn from_value(source: ManifestSource, v: &Value) -> Result<Self> {
        let (files, commands, dependency_commands, withheld) = (FileSelection::default(), Vec::new(), Vec::new(), Vec::new());
        let mut spec = Self { schema: 1, source, name: None, version: None, files, capabilities: None, commands, dependency_commands, withheld };
        object(v)?;
        // A legacy empty `"commands": []` declares nothing, exactly like `{}`; a non-empty array
        // is still refused by the object grammar below.
        let needs_norm = v.get("commands").is_some_and(|c| c.as_array().is_some_and(Vec::is_empty))
            || v.pointer("/dependencies/commands").is_some_and(|c| c.as_array().is_some_and(Vec::is_empty));
        let normalized: std::borrow::Cow<'_, Value> = if needs_norm {
            let mut owned = v.clone();
            no_commands(&mut owned);
            if let Some(deps) = owned.get_mut("dependencies") {
                no_commands(deps);
            }
            std::borrow::Cow::Owned(owned)
        } else {
            std::borrow::Cow::Borrowed(v)
        };
        let v = normalized.as_ref();
        if source == ManifestSource::RuntimeJson {
            // `{commands: {name: path}}` script commands; a `.cmd` path also serves Windows.
            for (name, path) in entries(v, "commands")? {
                let unix = RepoRelPath::parse(string(path)?)?;
                let windows = unix.as_str().ends_with(".cmd").then(|| unix.clone());
                spec.withheld.push(unix.clone());
                spec.commands.push(SkillCommandSpec { name, kind: SkillCommandKind::Script { unix: Some(unix), windows, policy: None } });
            }
            return Ok(spec);
        }
        let schema = member(v, "schema_version")?.as_u64().filter(|n| (1..=9).contains(n)).ok_or(WireError::UnsupportedSchemaVersion)?;
        spec.schema = schema as u8;
        let mut fields = String::from("schema_version!:n name:s version:s description:s commands:o files:o include:l exclude:l");
        let bands = [(2, " runtime_roots:l dependencies:o"), (3, " capabilities!:o"), (6, " build_roots:l"), (7, " build_repositories:o")];
        fields.extend(bands.into_iter().filter(|(min, _)| schema >= *min).map(|(_, more)| more));
        fields.push_str(if schema == 1 { " dependencies:x build_repositories:x" } else { "" });
        let top = banded(v, &fields, spec.schema)?;
        ensure(top.get("files").is_none() || top.get("include").is_none() && top.get("exclude").is_none())?;
        let str_list = |k| -> Result<Vec<String>> {
            top.get(k).map(|a| array(a)?.iter().map(|s| Ok(string(s)?.to_owned())).collect()).transpose().map(Option::unwrap_or_default)
        };
        spec.files = match top.get("files") {
            Some(f) => serde_json::from_value(f.clone())?,
            None => FileSelection { include: str_list("include")?, exclude: str_list("exclude")? },
        };
        spec.files.validate()?;
        spec.name = top.get("name").map(|n| string(n).and_then(ProfileId::parse)).transpose()?;
        spec.version = top.get("version").and_then(Value::as_str).map(str::to_owned);
        spec.capabilities = (schema >= 3).then(|| top.get("capabilities")).flatten().map(SkillCapabilities::parse).transpose()?;
        let runtime_roots = if schema >= 2 { roots(top, "runtime_roots")? } else { Vec::new() };
        let build_roots = if schema >= 6 { roots(top, "build_roots")? } else { Vec::new() };
        ensure(!build_roots.iter().any(|b| runtime_roots.iter().any(|r| under(b, r.as_str()) || under(r, b.as_str()))))?;
        let (mut used_roots, mut used_repos) = (BTreeSet::new(), BTreeSet::new());
        for (name, entry) in entries(top, "commands")? {
            let kind = match member(entry, "type")?.as_str() {
                Some("script") => {
                    let policy = if schema >= 8 { " execution_policy:s interpreter:s" } else { "" };
                    let e = banded(entry, &format!("type!:s unix_path:s? win_path:s?{policy}"), spec.schema)?;
                    let path = |k| e.get(k).and_then(Value::as_str).map(RepoRelPath::parse).transpose();
                    let (unix, windows) = (path("unix_path")?, path("win_path")?);
                    let inside = |p: &RepoRelPath| runtime_roots.is_empty() || runtime_roots.iter().any(|r| under(r, p.as_str()));
                    ensure((schema < 2 || unix.is_some() || windows.is_some()) && unix.iter().chain(&windows).all(inside))?;
                    spec.withheld.extend(unix.iter().chain(&windows).cloned());
                    let policy = if schema >= 8 {
                        match (e.get("execution_policy"), e.get("interpreter")) {
                            (None, None) => None,
                            (Some(p), Some(i)) if p == "script-worker-v1" => Some(SkillInterpreter::parse(string(i)?)?),
                            _ => return Err(WireError::InvalidKnobValue),
                        }
                    } else {
                        None
                    };
                    SkillCommandKind::Script { unix, windows, policy }
                }
                Some("system") => {
                    let e = banded(entry, "type!:s command!:s hint:s?", spec.schema)?;
                    let (binary, hint) = (string(member(e, "command")?)?, e.get("hint").and_then(Value::as_str));
                    ensure(!binary.is_empty() && (schema < 6 || ProfileId::parse(binary).is_ok() && hint != Some("")))?;
                    SkillCommandKind::System { binary: binary.into(), hint: hint.map(str::to_owned) }
                }
                Some("build") if schema >= 6 => {
                    let driver = CompiledDriver::parse(string(member(entry, "driver")?)?)?;
                    if driver == CompiledDriver::GoRepositoryV1 {
                        ensure(schema >= 7)?;
                        shape(entry, "type!:s driver!:s repository!:s target!:s")?;
                        ProfileId::parse(string(member(entry, "target")?)?)?;
                        used_repos.insert(string(member(entry, "repository")?)?.to_owned());
                    } else {
                        shape(entry, if schema >= 8 { "type!:s driver!:s source_dir!:s modules:l" } else { "type!:s driver!:s source_dir!:s" })?;
                        let dir = string(member(entry, "source_dir")?)?;
                        RepoRelPath::parse(dir)?;
                        let owners: Vec<_> = build_roots.iter().filter(|r| under(r, dir)).collect();
                        let [owner] = owners.as_slice() else { return Err(WireError::InvalidKnobValue) };
                        used_roots.insert(*owner);
                    }
                    SkillCommandKind::Compiled { driver }
                }
                _ => return Err(WireError::InvalidKnobValue),
            };
            spec.commands.push(SkillCommandSpec { name, kind });
        }
        let repos = if schema >= 7 { entries(top, "build_repositories")? } else { Vec::new() };
        for (_, repo) in &repos {
            shape(repo, "git!:s locked_commit!:o tag:s")?;
            SourceId::parse_network_uri(string(member(repo, "git")?)?)?;
            let commit = member(repo, "locked_commit")?;
            let hex = string(member(shape(commit, "object_format!:s hex!:s").map(|_| commit)?, "hex")?)?;
            ensure(object_id(hex) && member(commit, "object_format")? == if hex.len() == 40 { "sha1" } else { "sha256" })?;
        }
        ensure(build_roots.iter().all(|r| used_roots.contains(r)) && repos.iter().map(|(k, _)| k.clone()).collect::<BTreeSet<_>>() == used_repos)?;
        if schema >= 2 && let Some(deps) = top.get("dependencies") {
            let banded_deps = if schema >= 5 { " skills:o mcp_servers:o" } else if schema >= 4 { " skills:o" } else { "" };
            shape(deps, &format!("commands:o{banded_deps}"))?;
            for (name, d) in entries(deps, "commands")? {
                // A legacy `skill` dependency names another skill's command; it stays inert too.
                let skill = d.get("type").is_some_and(|t| t == "skill");
                shape(d, if skill { "type!:s skill!:s command!:s hint:s?" } else { "type!:s command!:s hint:s?" })?;
                enumeration(member(d, "type")?, "system|skill")?;
                let binary = string(member(d, "command")?)?;
                ensure(!binary.is_empty() && (!skill || ProfileId::parse(binary).is_ok() && ProfileId::parse(string(member(d, "skill")?)?).is_ok()))?;
                let hint = d.get("hint").and_then(Value::as_str).map(str::to_owned);
                spec.dependency_commands.push(SkillCommandSpec { name, kind: SkillCommandKind::System { binary: binary.into(), hint } });
            }
            for (_, s) in entries(deps, "skills")? {
                shape(s, if schema >= 9 { "git!:s ref!:o mode:s commands:l directory:s" } else { "git!:s ref!:o mode:s commands:l" })?;
                let r = member(s, "ref")?;
                enumeration(member(shape(r, "kind!:s value!:s").map(|_| r)?, "kind")?, "tag|revision")?;
                let value = string(member(r, "value")?)?;
                ensure(!string(member(s, "git")?)?.is_empty() && !value.is_empty() && !value.contains(['^', '~', '>', '<', '*', ' ']))?;
                SkillRequirement::parse(s)?;
                s.get("directory").and_then(Value::as_str).filter(|d| *d != ".").map(RepoRelPath::parse).transpose()?;
            }
            for (_, m) in entries(deps, "mcp_servers")? {
                shape(m, "hint!:s transport:s? required_in:s")?;
                ensure(!string(member(m, "hint")?)?.is_empty())?;
                m.get("transport").filter(|t| !t.is_null()).map(|t| enumeration(t, "stdio|http")).transpose()?;
                m.get("required_in").map(|r| enumeration(r, "any|all")).transpose()?;
            }
        }
        spec.withheld.extend(runtime_roots.into_iter().chain(build_roots));
        spec.withheld.sort();
        spec.withheld.dedup();
        Ok(spec)
    }
    /// Binds the declaration to the pinned tree: withheld roots are existing directories and,
    /// from schema 2, declared script paths are existing files.
    pub fn bind<B: std::borrow::Borrow<SkillFile>>(&self, tree: &BTreeMap<String, B>) -> Result<()> {
        let scripts: Vec<&RepoRelPath> = self.commands.iter().flat_map(|c| match &c.kind {
            SkillCommandKind::Script { unix, windows, .. } => unix.iter().chain(windows).collect(),
            _ => Vec::new(),
        }).collect();
        for w in &self.withheld {
            let is_dir = || tree.keys().any(|p| under(w, p) && p != w.as_str());
            ensure(if scripts.contains(&w) { self.schema < 2 || tree.contains_key(w.as_str()) } else { is_dir() })?;
        }
        Ok(())
    }
    /// Sorted diagnostics: `not_requested` for context consumers, else `external_path_expected`.
    pub fn command_diags(&self, skill: &str, mode: SkillInstallMode) -> Vec<CommandDiag> {
        let status = if mode == SkillInstallMode::Context { "not_requested" } else { "external_path_expected" };
        let commands = self.commands.iter().map(|c| (c, "system"));
        let mut out: Vec<_> = commands.chain(self.dependency_commands.iter().map(|c| (c, "dependency"))).map(|(c, system)| {
            let (kind, binary, driver, interpreter) = match &c.kind {
                SkillCommandKind::System { binary, .. } => (system, Some(binary.clone()), None, None),
                SkillCommandKind::Script { policy, .. } => ("script", None, policy.map(|_| "script-worker-v1"), policy.map(SkillInterpreter::id)),
                SkillCommandKind::Compiled { driver } => ("compiled", None, Some(driver.id()), None),
            };
            CommandDiag { skill: skill.into(), command: c.name.clone(), kind, binary, driver, interpreter, status }
        }).collect();
        out.sort();
        out
    }
}

#[derive(Debug)]
pub enum SkillDeclarationError {
    Wire(WireError),
    NameNotString(String),
    NameMismatch,
    AmbiguousManifests,
}
impl SkillDeclarationError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Wire(e) => e.code(),
            Self::NameNotString(_) | Self::NameMismatch | Self::AmbiguousManifests => {
                "invalid_skill_manifest"
            }
        }
    }
}
impl From<WireError> for SkillDeclarationError {
    fn from(value: WireError) -> Self {
        Self::Wire(value)
    }
}

/// Shared `HW-SKILL-001/004` pure skill declaration parser used by both installer and offline
/// validator: parses every present manifest file (`agent-skill.json`, `csk-skill.json`,
/// `agents/runtime.json`), refuses simultaneous `agent-skill.json` + `csk-skill.json`, rejects
/// `dependencies.skills`, validates tree binding via `spec.bind`, and merges secondary withheld
/// roots.
/// Shared per-consumer skill name rule for both installer and offline validator: when the primary
/// declaration carries a `name` field, it must be a string matching `expected_name`; when omitted,
/// frontmatter `name` is not compared against the requirement key.
pub fn check_declared_skill_name(
    raw_name: Option<&Value>,
    expected_name: &str,
) -> std::result::Result<(), SkillDeclarationError> {
    if let Some(declared) = raw_name {
        let Some(declared_name) = declared.as_str() else {
            return Err(SkillDeclarationError::NameNotString(expected_name.to_owned()));
        };
        if declared_name != expected_name {
            return Err(SkillDeclarationError::NameMismatch);
        }
    }
    Ok(())
}

pub fn parse_skill_declaration<B: std::borrow::Borrow<SkillFile>>(
    files: &BTreeMap<String, B>,
    expected_name: Option<&str>,
) -> std::result::Result<(Value, SkillRuntimeSpec), SkillDeclarationError> {
    parse_skill_declaration_inner(files, expected_name, None, true)
        .map(|(raw, _, spec)| (raw.unwrap_or_else(|| json!({"schema_version": 1})), spec))
}

/// Zero-clone declaration parser for offline validation: returns only the optional primary raw
/// `name` field and bound `SkillRuntimeSpec`, borrowing `preparsed_agent_skill` without cloning.
pub fn parse_skill_spec_cached<B: std::borrow::Borrow<SkillFile>>(
    files: &BTreeMap<String, B>,
    preparsed_agent_skill: Option<&Value>,
) -> std::result::Result<(Option<Result<String>>, SkillRuntimeSpec), SkillDeclarationError> {
    parse_skill_declaration_inner(files, None, preparsed_agent_skill, false)
        .map(|(_, primary_raw_name, spec)| (primary_raw_name, spec))
}

#[allow(clippy::type_complexity)]
fn parse_skill_declaration_inner<B: std::borrow::Borrow<SkillFile>>(
    files: &BTreeMap<String, B>,
    expected_name: Option<&str>,
    preparsed_agent_skill: Option<&Value>,
    need_raw: bool,
) -> std::result::Result<(Option<Value>, Option<Result<String>>, SkillRuntimeSpec), SkillDeclarationError> {
    let sources = [
        ManifestSource::AgentSkill,
        ManifestSource::LegacyCsk,
        ManifestSource::RuntimeJson,
    ];
    let mut raws: Vec<(ManifestSource, std::borrow::Cow<'_, Value>)> = Vec::new();
    for source in sources {
        if let Some(file) = files.get(source.id()) {
            let parsed = if source == ManifestSource::AgentSkill {
                match preparsed_agent_skill {
                    Some(v) => std::borrow::Cow::Borrowed(v),
                    None => std::borrow::Cow::Owned(json_ccj::parse(&file.borrow().bytes)?),
                }
            } else {
                std::borrow::Cow::Owned(json_ccj::parse(&file.borrow().bytes)?)
            };
            raws.push((source, parsed));
        }
    }
    let absent = expected_name
        .map_or_else(|| json!({"schema_version": 1}), |n| json!({"schema_version": 1, "name": n}));
    let (source, raw) = raws
        .first()
        .map_or((ManifestSource::Absent, &absent), |(s, r)| (*s, r.as_ref()));
    if let Some(name) = expected_name {
        check_declared_skill_name(raw.get("name"), name)?;
    }
    let primary_raw_name = (source != ManifestSource::Absent).then(|| {
        raw.get("name").map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or(WireError::InvalidKnobValue)
        })
    }).flatten();
    let mut spec = SkillRuntimeSpec::from_value(source, raw)?;
    let mut extra = Vec::new();
    for (extra_source, extra_raw) in raws.iter().skip(1) {
        extra.push(SkillRuntimeSpec::from_value(*extra_source, extra_raw.as_ref())?);
    }
    if [ManifestSource::AgentSkill, ManifestSource::LegacyCsk]
        .iter()
        .all(|s| files.contains_key(s.id()))
    {
        return Err(SkillDeclarationError::AmbiguousManifests);
    }
    spec.bind(files)?;
    spec.withheld
        .extend(extra.into_iter().flat_map(|e| e.withheld));
    spec.withheld.sort();
    spec.withheld.dedup();
    Ok((need_raw.then(|| raw.clone()), primary_raw_name, spec))
}
