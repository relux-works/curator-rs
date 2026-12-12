//! Validate an offline checkout and measure its real Antigravity root documents.
#![forbid(unsafe_code)]

use crate::{
    WireError,
    context::{
        ContextLock, ContextManifest, ContextPackage, DeclaredSelector, FileSelection, LockMember,
        Precedence, RootWeightError, SkillFile, SkillFilter, parse_declared_selector,
        quick_validate_name, render_monolithic_for_harness, resolve_root_weights,
        validate_module_bytes,
    },
    ident::{HarnessExt, RepoRelPath, SourceId},
    json_ccj,
    skill::{
        ManifestSource, SkillDeclarationError, SkillRequirement, SkillRuntimeSpec,
        check_declared_skill_name, parse_skill_spec_cached,
    },
};
use haligward_core::Harness;
use regex::{Regex, RegexBuilder};
use serde::Serialize;
use serde_json::{Map, Value, json, value::RawValue};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

const CATALOG: &str = "catalog.json";
const MANIFEST: &str = "agent-context.json";
const SKILL: &str = "SKILL.md";
const MAX_MODULE_BYTES: usize = 128 * 1024 * 1024;
const MAX_FINDINGS: usize = 512;

#[derive(Default)]
struct Findings {
    items: BTreeSet<Finding>,
    truncated: bool,
}
impl Findings {
    fn add(&mut self, code: &'static str, path: &str, msg: &'static str) {
        self.push(Finding::new(code, path, msg));
    }
    fn push(&mut self, finding: Finding) {
        if self.items.contains(&finding) {
            return;
        }
        if self.items.len() >= MAX_FINDINGS {
            self.truncated = true;
            return;
        }
        self.items.insert(finding);
    }
    fn extend(&mut self, items: Vec<Finding>) {
        for item in items {
            self.push(item);
        }
    }
    fn count(&self) -> usize {
        self.items.len().saturating_add(usize::from(self.truncated))
    }
    fn into_vec(self, rules: &[ScanRule]) -> Vec<Finding> {
        let mut out = BTreeSet::new();
        for mut finding in self.items {
            redact(&mut finding.path, rules);
            out.insert(finding);
        }
        if self.truncated {
            out.insert(Finding::new(
                "diagnostics_truncated",
                ".",
                "Diagnostic limit reached; additional findings omitted",
            ));
        }
        out.into_iter().collect()
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Finding {
    pub path: String,
    pub code: &'static str,
    pub message: &'static str,
}
impl Finding {
    pub fn new(code: &'static str, path: &str, message: &'static str) -> Self {
        Self {
            path: path.into(),
            code,
            message,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Role {
    pub directory: String,
    pub name: String,
    pub tier: &'static str,
    pub own_bytes: usize,
    pub rendered_40_bytes: usize,
    pub target_bytes: u64,
    pub rendered_64_bytes: usize,
    pub hard_cap_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub ok: bool,
    pub manifest_count: usize,
    pub roles: Vec<Role>,
    pub warnings: Vec<Finding>,
    pub errors: Vec<Finding>,
}
impl Report {
    pub fn human_summary(&self) -> String {
        let status = if self.ok { "OK" } else { "FAILED" };
        let mut text = format!("VALIDATION {status} ({} manifests)", self.manifest_count);
        for role in &self.roles {
            let _ = write!(
                text,
                "\nROLE {} [{}] pin40={} B (target<={})  pin64={} B (cap<{})",
                role.directory,
                role.tier,
                role.rendered_40_bytes,
                role.target_bytes,
                role.rendered_64_bytes,
                role.hard_cap_bytes,
            );
        }
        for (severity, findings) in [("warning", &self.warnings), ("error", &self.errors)] {
            for issue in findings {
                let _ = write!(
                    text,
                    "\n{severity} {} [{}] {}",
                    issue.path, issue.code, issue.message
                );
            }
        }
        text
    }
}

const BUILTIN_RULES: [(&str, &str, &str); 3] = [
    (
        "portability_violation",
        "Hardcoded user path, local hostname or project identifier",
        r"(?i:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\|\b[A-Za-z0-9-]+\.local\b)|\bproj_[a-z0-9]{16,}\b",
    ),
    (
        "secret_detected",
        "Private key or credential marker",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_|github_pat_|sk-ant-|sk-proj-|AKIA[0-9A-Z]{16}|xox[baprs]-",
    ),
    (
        "hidden_unicode",
        "Hidden Unicode character",
        r"[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}\x{E0000}-\x{E007F}]",
    ),
];

struct ScanRule {
    code: &'static str,
    message: &'static str,
    regex: Regex,
}

fn portability_rules(value: Option<Value>, errors: &mut Findings) -> Vec<ScanRule> {
    let mut rules: Vec<_> = BUILTIN_RULES.into_iter().filter_map(|(code, message, pattern)| {
        Regex::new(pattern).ok().map(|regex| ScanRule {
            code,
            message,
            regex,
        })
    }).collect();
    if let Some(value) = value {
        let parsed = (|| {
            let config = value.as_object()?;
            let mut patterns = Vec::new();
            if let Some(terms) = config.get("forbidden_terms") {
                for term in terms.as_array()? {
                    let term = term.as_str().filter(|s| !s.is_empty() && s.len() <= 1024)?;
                    patterns.push(regex::escape(term));
                }
            }
            if let Some(entries) = config.get("forbidden_patterns") {
                for entry in entries.as_array()? {
                    entry.get("reason")?.as_str()?;
                    let pattern = entry.get("pattern")?.as_str().filter(|s| !s.is_empty() && s.len() <= 1024)?;
                    patterns.push(pattern.to_owned());
                }
            }
            if patterns.len() > 64 {
                return None;
            }
            patterns.iter().map(|pattern| {
                RegexBuilder::new(pattern).size_limit(1024 * 1024).build().ok().map(|regex| ScanRule {
                    code: "portability_violation",
                    message: "Catalog portability rule matched",
                    regex,
                })
            }).collect::<Option<Vec<_>>>()
        })();
        match parsed {
            Some(extra) => rules.extend(extra),
            None => errors.add("invalid_portability_config", CATALOG, "Invalid or oversized catalog portability rules"),
        }
    }
    rules
}

fn scan(text: &str, path: &str, rules: &[ScanRule], errors: &mut Findings) {
    for rule in rules {
        if rule.regex.is_match(text) {
            errors.add(rule.code, path, rule.message);
        }
    }
}

fn scan_file(file: &SkillFile, path: &str, rules: &[ScanRule], errors: &mut Findings) {
    match std::str::from_utf8(&file.bytes) {
        Ok(text) => scan(text, path, rules, errors),
        Err(_) => errors.add("invalid_scan_text", path, "Expected UTF-8 text"),
    }
}

fn scan_json(value: &Value, rules: &[ScanRule], errors: &mut Findings) {
    match value {
        Value::Object(fields) => {
            for (key, item) in fields {
                scan(key, CATALOG, rules, errors);
                scan_json(item, rules, errors);
            }
        }
        Value::Array(items) => {
            for item in items {
                scan_json(item, rules, errors);
            }
        }
        Value::String(text) => scan(text, CATALOG, rules, errors),
        _ => {}
    }
}

fn catalog_text(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let fields = serde_json::from_str::<BTreeMap<String, &RawValue>>(text).ok()?;
    let Some(raw) = fields.get("portability").map(|value| value.get()) else {
        return Some(text.to_owned());
    };
    // RawValue borrows the source span of the top-level value. Match its key
    // and colon immediately before that span so escaped key spellings work too.
    let value_start = (raw.as_ptr() as usize).checked_sub(text.as_ptr() as usize)?;
    let key = Regex::new(r#""(?:[^"\\]|\\.)*"\s*:\s*\z"#).ok()?;
    let key_start = key.find(text.get(..value_start)?)?.start();
    let before = text.get(..key_start)?;
    let after = text.get(value_start.checked_add(raw.len())?..)?;
    Some(format!("{before}{after}"))
}

fn redact(text: &mut String, rules: &[ScanRule]) {
    if text.chars().any(char::is_control) || rules.iter().any(|rule| rule.regex.is_match(text)) {
        *text = "[redacted]".into();
    }
}

#[derive(Clone, Copy)]
struct Budgets {
    layer: u64,
    capability: u64,
    role_own: u64,
    lean: u64,
    full: u64,
    hard_cap: u64,
}
impl Budgets {
    fn parse(raw: &Value) -> Option<Self> {
        let positive = |key| raw.get(key)?.as_u64().filter(|n| *n > 0);
        let kib = |key| positive(key)?.checked_mul(1024);
        Some(Self {
            layer: kib("layer_max_kb")?,
            capability: kib("capability_max_kb")?,
            role_own: kib("role_own_max_kb")?,
            lean: kib("lean_role_max_kb")?,
            full: kib("full_role_target_kb")?,
            hard_cap: positive("antigravity_hard_cap_bytes")?,
        }).filter(|b| b.full < b.hard_cap)
    }
}

fn profile_kind(directory: &str) -> Option<&'static str> {
    match directory.split_once('/')?.0 {
        "layers" => Some("layer"),
        "capabilities" => Some("capability"),
        "roles" => Some("role"),
        "scoped" => Some("scoped"),
        _ => None,
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn joined(dir: &str, file: &str) -> String {
    if dir.is_empty() {
        file.into()
    } else {
        format!("{dir}/{file}")
    }
}

fn declarations<'a>(value: &'a Value, family: &str) -> Option<&'a Map<String, Value>> {
    value.get("requires")?.get(family)?.as_object()
}

fn valid_weight(value: &Value) -> bool {
    value.as_i64().is_some_and(|n| (0..=i64::from(i32::MAX)).contains(&n))
}

fn invalid_weight(raw: &Value) -> bool {
    raw.get("weight").into_iter().chain(
            raw.get("weights").and_then(Value::as_object).into_iter().flat_map(Map::values),
        ).chain(
            declarations(raw, "contexts").into_iter().flat_map(Map::values)
                .filter_map(|edge| edge.get("weight")),
        ).any(|value| !valid_weight(value))
        || raw.get("weights").is_some_and(|value| !value.is_object())
}

#[derive(Default)]
struct Catalog {
    source: Option<SourceId>,
    budgets: Option<Budgets>,
    profiles: BTreeMap<String, CatalogEntry>,
}

struct CatalogEntry {
    name: String,
    version: String,
    tier: Option<&'static str>,
    composes: Vec<String>,
}
impl CatalogEntry {
    fn parse(raw: &Value) -> Option<Self> {
        let mut composes = Vec::new();
        if let Some(dirs) = raw.get("composes") {
            for value in dirs.as_array()? {
                let path = RepoRelPath::parse(value.as_str()?).ok()?;
                composes.push(path.as_str().to_owned());
            }
            composes.sort_unstable();
        }
        if raw.get("purpose").is_some_and(|value| !value.is_string())
            || raw.get("tier").is_some_and(|value| !value.is_string()) {
            return None;
        }
        Some(Self {
            name: text(raw, "name")?.into(),
            version: text(raw, "version")?.into(),
            tier: match text(raw, "tier") {
                Some("full") => Some("full"),
                Some("lean") => Some("lean"),
                _ => None,
            },
            composes,
        })
    }
}

fn read_catalog(raw: &Value, errors: &mut Findings) -> Catalog {
    if raw.get("schema_version").and_then(Value::as_u64) != Some(1)
        || text(raw, "repository").is_none()
        || !raw.get("taxonomy").is_some_and(Value::is_array) {
        errors.add("invalid_catalog", CATALOG, "Expected catalog schema 1, repository string and taxonomy array");
    }
    let budgets = raw.get("budgets").and_then(Budgets::parse);
    if budgets.is_none() {
        errors.add("invalid_catalog_budgets", CATALOG, "Expected positive integer budgets and a full-role target below the hard cap");
    }
    let source = match text(raw, "repository") {
        Some(raw_source) => match SourceId::parse(raw_source) {
            Ok(id) => Some(id),
            Err(_) => {
                errors.add("invalid_catalog", CATALOG, "Expected a valid catalog repository identity");
                None
            }
        },
        None => None,
    };
    let mut catalog = Catalog {
        source,
        budgets,
        profiles: BTreeMap::new(),
    };
    let Some(entries) = raw.get("profiles").and_then(Value::as_array) else {
        errors.add("invalid_catalog", CATALOG, "Expected profiles array");
        return catalog;
    };
    let mut directories = BTreeSet::new();
    for entry in entries {
        let Some(directory) =
            text(entry, "directory").filter(|dir| RepoRelPath::parse(dir).is_ok()) else {
            errors.add("invalid_catalog_profile", CATALOG, "Expected a portable profile directory");
            continue;
        };
        if !directories.insert(directory) {
            errors.add("duplicate_catalog_directory", directory, "Directory appears more than once in the catalog");
            continue;
        }
        let kind = profile_kind(directory);
        if kind.is_none() || kind != text(entry, "kind") {
            errors.add("catalog_kind_mismatch", directory, "Catalog kind must match the directory taxonomy");
        }
        let Some(entry) = CatalogEntry::parse(entry) else {
            errors.add("invalid_catalog_profile", directory, "Invalid catalog profile fields");
            continue;
        };
        if kind == Some("role") && entry.tier.is_none() {
            errors.add("invalid_role_tier", directory, "Role tier must be full or lean");
        }
        catalog.profiles.insert(directory.to_owned(), entry);
    }
    catalog
}

struct Package {
    manifest: ContextManifest,
    context: Option<ContextPackage>,
    own_bytes: usize,
}
impl Package {
    fn name(&self) -> &str {
        text(self.manifest.raw(), "name").unwrap_or_default()
    }
    fn version(&self) -> &str {
        text(self.manifest.raw(), "version").unwrap_or_default()
    }
    fn edges(&self) -> impl Iterator<Item = (&String, &Value)> {
        declarations(self.manifest.raw(), "contexts").into_iter().flatten()
    }
}

fn dependency_dir(value: &Value) -> Option<&str> {
    text(value, "directory").filter(|dir| RepoRelPath::parse(dir).is_ok())
}

fn pinned(value: &Value) -> bool {
    ["revision", "tag", "range"].iter().any(|key| value.get(key).is_some())
}

fn same_repo(value: &Value) -> bool {
    value.get("git").is_none() || text(value, "git") == Some("self")
}

fn preflight_manifest(
    raw: &Value,
    path: &str,
    source: Option<&SourceId>,
    errors: &mut Findings,
) {
    if raw.get("schema_version").and_then(Value::as_u64) != Some(2) {
        errors.add("invalid_context_schema", path, "Context schema must be the integer 2");
    }
    if invalid_weight(raw) {
        errors.add("weight_invalid", path, "Weights must be integers in 0..=2147483647");
    }
    for module in raw.get("context").and_then(|v| v.get("modules")).and_then(Value::as_array).into_iter()
        .flatten() {
        let mut seen = BTreeSet::new();
        if module.get("environments").and_then(Value::as_array).into_iter().flatten()
            .filter_map(|entry| Harness::parse(entry.as_str()?).ok())
            .any(|harness| !seen.insert(harness.canonical())) {
            errors.add("duplicate_module_environment", path, "A module selects the same harness more than once");
        }
    }
    for family in ["contexts", "skills"] {
        for dep in declarations(raw, family).into_iter().flat_map(Map::values) {
            let relative = same_repo(dep);
            let non_portable = !relative
                && (family == "contexts"
                    || source.is_some_and(|exp| text(dep, "git").and_then(|g| SourceId::parse(g).ok()).as_ref() == Some(exp)));
            if non_portable {
                errors.add("non_portable_same_repo_dep", path, "Dependency must use an unpinned same-repository directory");
            } else if !relative && family == "skills"
                && !matches!(parse_declared_selector(dep), Ok((DeclaredSelector::Revision(_) | DeclaredSelector::Tag(_) | DeclaredSelector::Range(_), _)))
            {
                errors.add("invalid_skill_selector", path, "External skill dependency requires a valid revision, refs/tags/* tag, or SemVer range");
            }
            if relative && pinned(dep) {
                errors.add("same_repo_pin_forbidden", path, "Same-repository dependency cannot declare a revision, tag or range");
            }
            if (relative || dep.get("directory").is_some()) && dependency_dir(dep).is_none() {
                let code = if family == "contexts" { "missing_context_dependency" } else { "invalid_skill_directory" };
                errors.add(code, path, "Dependency requires a valid repository-relative directory");
            }
        }
    }
}

struct SkillInventory<'a> {
    inputs: BTreeMap<String, &'a SkillFile>,
    spec: Option<SkillRuntimeSpec>,
    primary_raw_name: Option<Result<String, WireError>>,
    bounds_ok: bool,
}

fn consumer_selection(value: &Value) -> Result<FileSelection, WireError> {
    let filter = value.get("files").cloned().unwrap_or_else(|| {
        json!({
            "include": value.get("include").cloned().unwrap_or(json!([])),
            "exclude": value.get("exclude").cloned().unwrap_or(json!([]))
        })
    });
    json_ccj::decode(&json_ccj::canonical(&filter)?)
}

fn load_skill_inventory<'a>(
    files: &'a BTreeMap<String, SkillFile>,
    parsed_skills: &BTreeMap<&str, Value>,
    directory: &str,
    rules: &[ScanRule],
    errors: &mut Findings,
) -> SkillInventory<'a> {
    let path = joined(directory, SKILL);
    let prefix = format!("{directory}/");
    let mut bytes = 0usize;
    let mut inputs: BTreeMap<String, &'a SkillFile> = BTreeMap::new();
    for (file_path, file) in files.range(prefix.clone()..) {
        let Some(rel) = file_path.strip_prefix(&prefix) else {
            break;
        };
        bytes = bytes.saturating_add(file.bytes.len());
        if inputs.len() == 16_384 || bytes > 64 * 1024 * 1024 {
            errors.add("skill_bounds_exceeded", &path, "Skill files exceed the filter limits");
            return SkillInventory {
                inputs: BTreeMap::new(),
                spec: None,
                primary_raw_name: None,
                bounds_ok: false,
            };
        }
        inputs.insert(rel.to_owned(), file);
    }
    let sources = [
        ManifestSource::AgentSkill,
        ManifestSource::LegacyCsk,
        ManifestSource::RuntimeJson,
    ];
    let agent_manifest_path = joined(directory, ManifestSource::AgentSkill.id());
    let preparsed_agent = parsed_skills.get(agent_manifest_path.as_str());
    let mut has_manifest_error =
        inputs.contains_key(ManifestSource::AgentSkill.id()) && preparsed_agent.is_none();
    if let Some(raw) = preparsed_agent
        && raw.pointer("/dependencies/skills").and_then(Value::as_object).is_some_and(|d| !d.is_empty()) {
        errors.add("unsupported_skill_dependency", &agent_manifest_path, "Skill-to-skill dependencies are not supported");
    }
    for source in [ManifestSource::LegacyCsk, ManifestSource::RuntimeJson] {
        let Some(file) = inputs.get(source.id()) else {
            continue;
        };
        let manifest_path = joined(directory, source.id());
        match json_ccj::parse(&file.bytes) {
            Ok(raw) => {
                if raw.pointer("/dependencies/skills").and_then(Value::as_object).is_some_and(|d| !d.is_empty())
                {
                    errors.add("unsupported_skill_dependency", &manifest_path, "Skill-to-skill dependencies are not supported");
                }
            }
            Err(error) => {
                has_manifest_error = true;
                errors.add(error.code(), &manifest_path, "Invalid strict skill JSON");
            }
        }
    }
    let mut spec = None;
    let mut primary_raw_name = None;
    if !has_manifest_error {
        match parse_skill_spec_cached(&inputs, preparsed_agent) {
            Ok((raw_name, parsed)) => {
                primary_raw_name = raw_name;
                spec = Some(parsed);
            }
            Err(error) => {
                let target_file = sources.into_iter().find(|s| inputs.contains_key(s.id()))
                    .map_or(SKILL, ManifestSource::id);
                errors.add(error.code(), &joined(directory, target_file), "Skill manifest failed schema or tree-binding validation");
            }
        }
    }
    if let Some(file) = inputs.get(SKILL) {
        scan_file(file, &path, rules, errors);
        if quick_validate_name(&file.bytes).is_none() {
            errors.add("invalid_skill_frontmatter", &path, "SKILL.md must satisfy frontmatter name, description, and bounds checks");
        }
    }
    SkillInventory {
        inputs,
        spec,
        primary_raw_name,
        bounds_ok: true,
    }
}

fn validate_skill_for_consumer(
    inv: &SkillInventory<'_>,
    directory: &str,
    consumer_path: &str,
    key: &str,
    dep: &Value,
    errors: &mut Findings,
    warnings: &mut Findings,
) -> Option<String> {
    if !inv.bounds_ok {
        return None;
    }
    let skill_path = joined(directory, SKILL);
    match SkillRequirement::parse(dep) {
        Ok(req) => {
            if let Some(spec) = &inv.spec
                && req.commands.iter().any(|cmd| !spec.commands.iter().any(|s| &s.name == cmd)) {
                errors.add("invalid_skill_manifest", consumer_path, "Skill requirement names an undeclared command");
            } else if inv.spec.is_none() && !req.commands.is_empty() {
                errors.add("invalid_skill_manifest", consumer_path, "Skill requirement names commands on a skill without a manifest");
            }
        }
        Err(error) => {
            errors.add(error.code(), consumer_path, "Invalid skill requirement declaration");
        }
    }
    let consumer = match consumer_selection(dep) {
        Ok(sel) => sel,
        Err(error) => {
            errors.add(error.code(), consumer_path, "Invalid skill file selection");
            FileSelection::default()
        }
    };
    let (producer, withheld) = match &inv.spec {
        Some(spec) => (spec.files.clone(), spec.withheld.iter().map(|p| p.as_str().to_owned()).collect()),
        None => (FileSelection::default(), Vec::new()),
    };
    let filter = SkillFilter {
        producer,
        consumer,
        withheld,
    };
    let mut selection_digest = None;
    match filter.check_refs(&inv.inputs) {
        Ok(issues) => {
            if let Ok(selected) = filter.select_refs(&inv.inputs) {
                selection_digest = Some(json_ccj::sha256_hex(selected.join("\0").as_bytes()));
            }
            for issue in issues {
                let finding = Finding::new(issue.code, &joined(directory, &issue.path), "Skill filter finding");
                match issue.severity {
                    "error" => errors.push(finding),
                    "warn" => warnings.push(finding),
                    _ => {}
                }
            }
        }
        Err(error) => errors.add(error.code(), &skill_path, "Skill file selection failed"),
    }
    let raw_name_val = inv.primary_raw_name.as_ref().map(|res| match res {
        Ok(name) => Value::String(name.clone()),
        Err(_) => Value::Null,
    });
    if let Err(err) = check_declared_skill_name(raw_name_val.as_ref(), key) {
        let (code, msg) = match err {
            SkillDeclarationError::NameMismatch => (
                "skill_name_mismatch",
                "Skill requirement key differs from the declared name",
            ),
            _ => ("invalid_skill_manifest", "Skill manifest name must be a string"),
        };
        errors.add(code, consumer_path, msg);
    }
    selection_digest
}

struct ModuleLoader<'a> {
    files: &'a BTreeMap<String, SkillFile>,
    rules: &'a [ScanRule],
    scanned: BTreeSet<String>,
    loaded_bytes: usize,
}

fn load_package(
    path: &str,
    file: &SkillFile,
    source: Option<&SourceId>,
    loader: &mut ModuleLoader<'_>,
    errors: &mut Findings,
) -> Option<Package> {
    let first_issue = errors.count();
    let raw = match json_ccj::parse(&file.bytes) {
        Ok(raw) => raw,
        Err(error) => {
            if matches!(error, WireError::CcjNumberOutOfBounds)
                && let Ok(raw) = serde_json::from_slice::<Value>(&file.bytes) {
                // Only diagnose the rejected document. Admission always uses strict JSON.
                preflight_manifest(&raw, path, source, errors);
            }
            if errors.count() == first_issue {
                errors.add(error.code(), path, "Invalid strict context JSON");
            }
            return None;
        }
    };
    preflight_manifest(&raw, path, source, errors);
    let manifest = match ContextManifest::parse(&file.bytes) {
        Ok(manifest) => manifest,
        Err(error) => {
            if errors.count() == first_issue {
                errors.add(error.code(), path, "Context manifest failed schema validation");
            }
            return None;
        }
    };
    let dir = path.strip_suffix(MANIFEST)?.trim_end_matches('/');
    let mut modules = BTreeMap::new();
    for module in raw.get("context").and_then(|value| value.get("modules")).and_then(Value::as_array)
        .into_iter().flatten() {
        let relative = text(module, "path")?;
        let module_path = joined(dir, &format!("context/{relative}"));
        if let Some(file) = loader.files.get(&module_path) {
            if validate_module_bytes(&file.bytes).is_err() {
                errors.add("invalid_module_bytes", &module_path, "Module must be UTF-8 with LF line endings and exactly one trailing LF");
            }
            if loader.scanned.insert(module_path.clone()) {
                scan_file(file, &module_path, loader.rules, errors);
            }
            modules.insert(relative, &file.bytes);
        } else {
            errors.add("missing_module", &module_path, "Declared context module is unavailable");
        }
    }
    let own_bytes = modules.values().map(|bytes| bytes.len()).sum();
    let mut context = None;
    if own_bytes > MAX_MODULE_BYTES - loader.loaded_bytes {
        errors.add("repo_module_limit", path, "Declared modules exceed the repository byte limit");
    } else if let Ok(mut package) = ContextPackage::from_manifest(&manifest, |name| {
        modules.get(name).map(|bytes| (*bytes).clone())
    }) {
        for module in &mut package.modules {
            for environment in &mut module.environments {
                if let Ok(harness) = Harness::parse(environment) {
                    *environment = harness.canonical().into();
                }
            }
        }
        loader.loaded_bytes += own_bytes;
        context = Some(package);
    }
    Some(Package {
        manifest,
        context,
        own_bytes,
    })
}

fn check_catalog(
    catalog: &Catalog,
    discovered: &BTreeSet<&str>,
    packages: &BTreeMap<&str, Package>,
    errors: &mut Findings,
) {
    for dir in catalog.profiles.keys() {
        if !discovered.contains(dir.as_str()) {
            errors.add("stale_catalog_entry", dir, "Catalog profile has no discovered manifest");
        }
    }
    for dir in discovered.iter().copied() {
        let Some(entry) = catalog.profiles.get(dir) else {
            errors.add("missing_catalog_entry", &joined(dir, MANIFEST), "Discovered manifest has no catalog entry");
            continue;
        };
        let Some(pkg) = packages.get(dir) else {
            continue;
        };
        let path = joined(dir, MANIFEST);
        if entry.name != pkg.name() {
            errors.add("catalog_name_mismatch", &path, "Catalog name differs from the manifest");
        }
        if entry.version != pkg.version() {
            errors.add("catalog_version_mismatch", &path, "Catalog version differs from the manifest");
        }
        let mut composes: Vec<_> = pkg.edges().filter_map(|(_, req)| text(req, "directory")).collect();
        composes.sort_unstable();
        if entry.composes != composes {
            errors.add("catalog_composes_mismatch", &path, "Catalog composes differs from direct context requirements");
        }
    }
}

fn check_requirements<'a>(
    files: &'a BTreeMap<String, SkillFile>,
    parsed_skills: &BTreeMap<&str, Value>,
    packages: &'a BTreeMap<&'a str, Package>,
    rules: &[ScanRule],
    errors: &mut Findings,
    warnings: &mut Findings,
) -> BTreeMap<(&'a str, &'a str), String> {
    let mut names = BTreeSet::new();
    let mut by_target: BTreeMap<&'a str, Vec<(&'a str, &'a str, &'a Value)>> = BTreeMap::new();
    let mut queued_edges = 0usize;
    for (&dir, pkg) in packages {
        let path = joined(dir, MANIFEST);
        if !names.insert(pkg.name()) {
            errors.add("duplicate_profile_name", &path, "Profile name appears in multiple manifests");
        }
        for (key, dep) in pkg.edges().filter(|(_, dep)| same_repo(dep)) {
            let Some(target) = dependency_dir(dep) else {
                continue;
            };
            if !files.contains_key(&joined(target, MANIFEST)) {
                errors.add("missing_context_dependency", &path, "Context dependency has no discovered manifest");
            } else if packages.get(target).is_some_and(|pkg| key != pkg.name()) {
                errors.add("dependency_name_mismatch", &path, "Context requirement key differs from the target name");
            }
        }
        for (key, dep) in declarations(pkg.manifest.raw(), "skills").into_iter().flatten() {
            if same_repo(dep)
                && let Some(target) = dependency_dir(dep) {
                if queued_edges >= 16_384 {
                    errors.add("closure_budget_exceeded", &path, "Same-repository skill requirement edges exceed the budget");
                    break;
                }
                queued_edges += 1;
                by_target.entry(target).or_default().push((dir, key.as_str(), dep));
            }
        }
    }
    let mut skill_selections = BTreeMap::new();
    for (target, consumers) in by_target {
        let inv = load_skill_inventory(files, parsed_skills, target, rules, errors);
        for (consumer_dir, key, dep) in consumers {
            let consumer_path = joined(consumer_dir, MANIFEST);
            if let Some(digest) = validate_skill_for_consumer(
                &inv,
                target,
                &consumer_path,
                key,
                dep,
                errors,
                warnings,
            ) {
                skill_selections.insert((consumer_dir, key), digest);
            }
        }
    }
    skill_selections
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SkillPinIdentity {
    SameRepo {
        directory: String,
        selection_digest: String,
    },
    External {
        source: String,
        directory: String,
        selector: DeclaredSelector,
    },
}

fn external_skill_pin(dep: &Value) -> Option<SkillPinIdentity> {
    let (selector, _) = parse_declared_selector(dep).ok()?;
    let raw_git = dep.get("git").and_then(Value::as_str).unwrap_or("");
    let source = SourceId::parse(raw_git).map(|id| id.to_string()).unwrap_or_else(|_| raw_git.to_owned());
    let directory = dep.get("directory").and_then(Value::as_str).unwrap_or("").to_owned();
    Some(SkillPinIdentity::External { source, directory, selector })
}

#[derive(Default)]
struct Closure<'a> {
    active: BTreeSet<&'a str>,
    visited: BTreeMap<&'a str, &'a str>,
    auxiliary_members: BTreeSet<(&'a str, &'a str)>,
    auxiliary_names: BTreeSet<&'a str>,
    skill_pins: BTreeMap<&'a str, SkillPinIdentity>,
    parents: BTreeMap<&'a str, BTreeSet<&'a str>>,
    raw_edge_weights: BTreeMap<&'a str, Vec<&'a Value>>,
    edge_weights: BTreeMap<&'a str, BTreeSet<i64>>,
    edge_count: usize,
}
impl<'a> Closure<'a> {
    fn total_nodes(&self) -> usize {
        self.visited.len().saturating_add(self.auxiliary_members.len())
    }

    fn visit(
        &mut self,
        packages: &'a BTreeMap<&str, Package>,
        skill_selections: &BTreeMap<(&str, &str), String>,
        directory: &'a str,
        root: bool,
    ) -> Result<(), Finding> {
        let issue = |code, message| Finding::new(code, &joined(directory, MANIFEST), message);
        if self.active.contains(directory) {
            return Err(issue("closure_cycle", "Context dependencies contain a cycle"));
        }
        let pkg = packages.get(directory).ok_or_else(|| {
            issue("closure_unavailable", "Context closure contains an unavailable manifest")
        })?;
        if let Some(previous) = self.visited.get(pkg.name()) {
            if *previous == directory {
                return Ok(());
            }
            return Err(issue("duplicate_profile_name", "Closure contains duplicate profile names"));
        }
        let next_nodes = u32::try_from(self.total_nodes().saturating_add(1)).unwrap_or(u32::MAX);
        let cur_edges = u32::try_from(self.edge_count).unwrap_or(u32::MAX);
        if haligward_core::check_closure_budget(next_nodes, cur_edges).is_err() {
            return Err(issue("closure_budget_exceeded", "Context closure exceeds the lock member limit"));
        }
        if pkg.manifest.validate_root(root).is_err() {
            return Err(issue("non_root_weights", "Only the closure root can declare a weights map"));
        }
        self.visited.insert(pkg.name(), directory);
        for family in ["skills", "mcp"] {
            for (name, dep) in declarations(pkg.manifest.raw(), family).into_iter().flatten() {
                let name = name.as_str();
                self.auxiliary_members.insert((family, name));
                self.auxiliary_names.insert(name);
                if family == "skills" {
                    let pin = if same_repo(dep) {
                        Some(SkillPinIdentity::SameRepo {
                            directory: dependency_dir(dep).unwrap_or("").to_owned(),
                            selection_digest: skill_selections.get(&(directory, name)).cloned()
                                .unwrap_or_default(),
                        })
                    } else {
                        external_skill_pin(dep)
                    };
                    if let Some(pin) = pin {
                        if let Some(prev) = self.skill_pins.get(name) {
                            if prev != &pin {
                                return Err(issue(
                                    "conflicting_skill",
                                    "Closure consumers select conflicting skill files or pins",
                                ));
                            }
                        } else {
                            self.skill_pins.insert(name, pin);
                        }
                    }
                }
                self.edge_count = self.edge_count.saturating_add(1);
                let cur_nodes = u32::try_from(self.total_nodes()).unwrap_or(u32::MAX);
                let cur_edges = u32::try_from(self.edge_count).unwrap_or(u32::MAX);
                if haligward_core::check_closure_budget(cur_nodes, cur_edges).is_err() {
                    return Err(issue(
                        "closure_budget_exceeded",
                        "Context closure exceeds the lock member or edge limit",
                    ));
                }
            }
        }
        self.active.insert(directory);
        for (key, edge) in pkg.edges() {
            let target = dependency_dir(edge).filter(|_| same_repo(edge) && !pinned(edge)).and_then(|dir| {
                packages.get(dir).filter(|pkg| pkg.name() == key).map(|_| dir)
            }).ok_or_else(|| {
                issue("closure_unavailable", "Context closure contains an invalid dependency")
            })?;
            self.edge_count = self.edge_count.saturating_add(1);
            let cur_nodes = u32::try_from(self.total_nodes()).unwrap_or(u32::MAX);
            let cur_edges = u32::try_from(self.edge_count).unwrap_or(u32::MAX);
            if haligward_core::check_closure_budget(cur_nodes, cur_edges).is_err() {
                return Err(issue("closure_budget_exceeded", "Context closure exceeds the lock edge limit"));
            }
            self.parents.entry(key).or_default().insert(pkg.name());
            if let Some(weight) = edge.get("weight") {
                self.raw_edge_weights.entry(key).or_default().push(weight);
            }
            self.visit(packages, skill_selections, target, false)?;
        }
        self.active.remove(directory);
        Ok(())
    }

    fn weights(&mut self, root: &Package, path: &str) -> Result<BTreeMap<String, i64>, Finding> {
        let issue = |code, message| Finding::new(code, path, message);
        let mut direct = BTreeMap::new();
        for (key, dep) in root.edges() {
            if let Some(weight) = dep.get("weight") {
                let checked = weight.as_i64().filter(|_| valid_weight(weight)).ok_or_else(|| {
                    issue("weight_invalid", "Weights must be integers in 0..=2147483647")
                })?;
                direct.insert(key.clone(), checked);
            }
        }
        let overrides = resolve_root_weights(
            &direct,
            root.manifest.raw().get("weights").and_then(Value::as_object),
            |name| self.visited.contains_key(name) || self.auxiliary_names.contains(name),
        ).map_err(|err| match err {
            RootWeightError::Duplicate(_) => {
                issue("weights_duplicate", "Root repeats a weight target")
            }
            RootWeightError::Unknown(_) => issue(
                "weight_unknown",
                "Root weight names a package outside the closure",
            ),
            RootWeightError::Invalid(_) => issue(
                "weight_invalid",
                "Weights must be integers in 0..=2147483647",
            ),
        })?;
        for (&name, weights) in &self.raw_edge_weights {
            let entry = self.edge_weights.entry(name).or_default();
            for weight in weights {
                let checked = weight.as_i64().filter(|_| valid_weight(weight))
                    .ok_or_else(|| issue("weight_invalid", "Weights must be integers in 0..=2147483647"))?;
                entry.insert(checked);
            }
            if entry.len() > 1 && !overrides.contains_key(name) {
                return Err(issue("weight_conflict", "Transitive edge weights disagree without a root override"));
            }
        }
        Ok(overrides)
    }
}

fn render_role(
    packages: &BTreeMap<&str, Package>,
    skill_selections: &BTreeMap<(&str, &str), String>,
    directory: &str,
    root: &Package,
    budgets: Option<Budgets>,
    tier: Option<&'static str>,
) -> Result<Option<Role>, Finding> {
    let path = joined(directory, MANIFEST);
    let mut closure = Closure::default();
    closure.visit(packages, skill_selections, directory, true)?;
    let overrides = closure.weights(root, &path)?;
    let (Some(budgets), Some(tier)) = (budgets, tier) else {
        return Ok(None);
    };

    let mut contents = BTreeMap::new();
    let mut members = Vec::new();
    for (&name, &dir) in &closure.visited {
        let pkg = packages.get(dir).and_then(|pkg| pkg.context.as_ref().map(|context| (pkg, context)))
            .ok_or_else(|| {
                Finding::new("closure_unavailable", &path, "Context closure contains unavailable modules")
            })?;
        let weight = overrides.get(name).copied().or_else(|| closure.edge_weights.get(name)?.first().copied())
            .or_else(|| pkg.0.manifest.raw().get("weight")?.as_i64()).unwrap_or(0);
        members.push(LockMember {
            kind: "context".into(),
            name: name.into(),
            source: "local.invalid/repo".into(),
            directory: dir.into(),
            version: pkg.0.version().into(),
            commit: "0".repeat(40),
            state_sha256: String::new(),
            weight,
            required_by: closure.parents.get(name).into_iter().flatten().map(|s| (*s).into()).collect(),
            overlay: false,
        });
        contents.insert(name.to_owned(), pkg.1.clone());
    }
    let precedence = Precedence::default();
    let mut lock = ContextLock {
        schema_version: 6,
        hash_version: Some(2),
        root: root.name().into(),
        members,
        precedence: Some(precedence.clone()),
        codex_settings: Some(BTreeMap::new()),
        codex_settings_contributions: Some(Vec::new()),
        skill_plan: None,
        skill_plan_sha256: None,
        skill_integrity: Some(Vec::new()),
        startup_verification_level: None,
    };
    let render = |lock: &ContextLock| {
        let result = lock.hash().and_then(|hash| {
            render_monolithic_for_harness(lock, &hash, &precedence, Harness::Antigravity, &contents)
        });
        result.map(|bytes| bytes.map_or(0, |bytes| bytes.len()))
            .map_err(|error| Finding::new(error.code(), &path, "Antigravity lock or render failed"))
    };
    let rendered_40_bytes = render(&lock)?;
    for member in &mut lock.members {
        member.commit = "0".repeat(64);
    }
    let rendered_64_bytes = render(&lock)?;
    Ok(Some(Role {
        directory: directory.into(),
        name: root.name().into(),
        tier,
        own_bytes: root.own_bytes,
        rendered_40_bytes,
        target_bytes: if tier == "lean" {
            budgets.lean
        } else {
            budgets.full
        },
        rendered_64_bytes,
        hard_cap_bytes: budgets.hard_cap,
    }))
}

fn check_role_budgets(role: &Role, errors: &mut Findings) {
    let path = joined(&role.directory, MANIFEST);
    for (exceeded, code, message) in [
        (
            role.rendered_40_bytes as u64 >= role.hard_cap_bytes,
            "pin40_hard_cap_exceeded",
            "40-hex render must be below the hard cap",
        ),
        (
            role.rendered_40_bytes as u64 > role.target_bytes,
            "pin40_target_exceeded",
            "40-hex render exceeds the role tier target",
        ),
        (
            role.rendered_64_bytes as u64 >= role.hard_cap_bytes,
            "pin64_hard_cap_exceeded",
            "64-hex render must be below the hard cap",
        ),
    ] {
        if exceeded {
            errors.add(code, &path, message);
        }
    }
}

/// Validate repository-relative, no-follow file evidence collected by the shell.
pub fn validate(files: &BTreeMap<String, SkillFile>, shell_errors: Vec<Finding>) -> Report {
    let mut errors = Findings::default();
    errors.extend(shell_errors);
    let mut warnings = Findings::default();
    let mut catalog_value =
        files.get(CATALOG).and_then(|file| match json_ccj::parse(&file.bytes) {
                Ok(value) => Some(value),
                Err(error) => {
                    errors.add(error.code(), CATALOG, "Invalid strict catalog JSON");
                    None
                }
            });
    if !files.contains_key(CATALOG) {
        errors.add("missing_catalog", CATALOG, "Required repository catalog is missing");
    }
    let portability = catalog_value.as_mut().and_then(Value::as_object_mut)
        .and_then(|obj| obj.remove("portability"));
    let rules = portability_rules(portability, &mut errors);
    if let Some(raw) = &catalog_value {
        if let Some(text) = files.get(CATALOG).and_then(|file| catalog_text(&file.bytes)) {
            scan(&text, CATALOG, &rules, &mut errors);
        }
        scan_json(raw, &rules, &mut errors);
    }
    for (path, file) in files.iter().filter(|(path, _)| path.rsplit('/').next() == Some("README.md")) {
        scan_file(file, path, &rules, &mut errors);
    }
    let catalog = catalog_value.as_ref().map(|raw| read_catalog(raw, &mut errors)).unwrap_or_default();
    let mut loader = ModuleLoader {
        files,
        rules: &rules,
        scanned: BTreeSet::new(),
        loaded_bytes: 0,
    };
    let mut discovered = BTreeSet::new();
    let mut packages = BTreeMap::new();
    let mut parsed_skills: BTreeMap<&str, Value> = BTreeMap::new();
    for (path, file) in files {
        if path == "agent-skill.json" || path.ends_with("/agent-skill.json") {
            match json_ccj::parse(&file.bytes) {
                Ok(raw) => {
                    if let Err(error) = SkillRuntimeSpec::from_value(ManifestSource::AgentSkill, &raw) {
                        errors.add(error.code(), path, "Skill manifest failed schema validation");
                    } else {
                        parsed_skills.insert(path.as_str(), raw);
                    }
                }
                Err(error) => {
                    errors.add(error.code(), path, "Invalid strict skill JSON");
                }
            }
            continue;
        }
        let dir = if path == MANIFEST {
            ""
        } else if let Some(dir) = path.strip_suffix("/agent-context.json") {
            dir
        } else {
            continue;
        };
        discovered.insert(dir);
        if let Some(pkg) = load_package(path, file, catalog.source.as_ref(), &mut loader, &mut errors) {
            packages.insert(dir, pkg);
        }
    }
    if catalog_value.is_some() {
        check_catalog(&catalog, &discovered, &packages, &mut errors);
    }
    let skill_selections = check_requirements(
        files,
        &parsed_skills,
        &packages,
        &rules,
        &mut errors,
        &mut warnings,
    );

    let mut roles = Vec::new();
    for (&dir, pkg) in &packages {
        let kind = profile_kind(dir);
        let own_limit = catalog.budgets.and_then(|budgets| match kind {
            Some("layer") => Some(budgets.layer),
            Some("capability") => Some(budgets.capability),
            Some("role") => Some(budgets.role_own),
            _ => None,
        });
        if own_limit.is_some_and(|limit| pkg.own_bytes as u64 > limit) {
            errors.add("own_budget_exceeded", &joined(dir, MANIFEST), "Declared module bytes exceed the package budget");
        }
        if kind == Some("role") {
            let tier = catalog.profiles.get(dir).and_then(|entry| entry.tier);
            match render_role(&packages, &skill_selections, dir, pkg, catalog.budgets, tier) {
                Ok(Some(mut role)) => {
                    check_role_budgets(&role, &mut errors);
                    redact(&mut role.name, &rules);
                    redact(&mut role.directory, &rules);
                    roles.push(role);
                }
                Ok(None) => {}
                Err(issue) => errors.push(issue),
            }
        } else {
            let mut closure = Closure::default();
            if let Err(issue) = closure.visit(&packages, &skill_selections, dir, true) {
                errors.push(issue);
            } else if let Err(issue) = closure.weights(pkg, &joined(dir, MANIFEST)) {
                errors.push(issue);
            }
        }
    }
    let errors = errors.into_vec(&rules);
    let warnings = warnings.into_vec(&rules);
    Report {
        ok: errors.is_empty(),
        manifest_count: discovered.len(),
        roles,
        warnings,
        errors,
    }
}
