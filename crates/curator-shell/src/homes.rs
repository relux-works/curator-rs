//! Closed-catalog managed homes. Disabled harnesses are gated before path I/O.
//! `HW-PARITY-001`: credential passthrough is symlink-only, seeds are provisioned once.
#![forbid(unsafe_code)]
use crate::{
    mcp_native::{
        codex_native_store, codex_untrusted_projects, explicitly_untrusted, json_unique_keys, strip_codex_seed,
        upsert_codex_project_trust,
    },
    profiles::{ManagedEntry, ProfileError, atomic_write, durable_rename, inspect_managed_entry, open_regular, private_dir, read_file, refusal, reject_symlinks, validate_codex_vendor_skills_dir},
};
use curator_core::{self as core, CoreError, Harness};
use curator_wire::{
    WireError,
    context::{ContextLock, EnvMarker},
    ident::{HarnessExt, ProfileId, RepoRelPath},
    json_ccj::{self, sha256_hex, tree_hash},
};
use nix::{
    fcntl::{Flock, FlockArg},
    unistd::{Uid, User},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{ErrorKind, Read},
    os::{fd::OwnedFd, unix::fs::{MetadataExt, PermissionsExt}},
    path::{Component, Path, PathBuf},
};

pub const CATALOG: [Harness; 5] =
    [Harness::Antigravity, Harness::ClaudeCode, Harness::CodexCli, Harness::KimiCode, Harness::Pi];
pub type ManagedSkills = BTreeMap<String, BTreeMap<String, Vec<u8>>>;
#[derive(Debug, Clone, Default)]
pub struct HomeMaterializeReport {
    pub homes: Vec<HomeInspection>,
}
#[derive(Debug, Clone)]
pub struct HomeInspection {
    pub harness: String,
    pub marker_version: Option<u16>,
    pub drift: Vec<String>,
}

/// Enumerate only an explicitly admitted surface, refusing links and bounded by
/// the same file/byte limits as the skill integrity carrier.
pub(crate) struct SurfaceTree { pub files: BTreeMap<String, Vec<u8>>, pub dirs: BTreeSet<String> }
pub(crate) fn read_surface_tree(root: &Path) -> Result<BTreeMap<String, Vec<u8>>, ProfileError> { Ok(read_surface_tree_with_dirs(root)?.files) }
pub(crate) fn read_surface_tree_with_dirs(root: &Path) -> Result<SurfaceTree, ProfileError> { read_surface_tree_inner(root, false) }
pub(crate) fn read_skills_surface_tree_with_dirs(h: Harness, root: &Path) -> Result<SurfaceTree, ProfileError> { read_surface_tree_inner(root, matches!(h, Harness::CodexCli)) }
pub(crate) fn expected_skill_dirs(files: &BTreeMap<String, Vec<u8>>) -> BTreeSet<String> {
    files.keys().flat_map(|k| std::iter::successors(k.rsplit_once('/'), |(p, _)| p.rsplit_once('/')).map(|(p, _)| p.to_owned())).collect()
}
fn read_surface_tree_inner(root: &Path, allow_codex_system: bool) -> Result<SurfaceTree, ProfileError> {
    fn walk(root: &Path, path: &Path, allow_codex_system: bool, out: &mut BTreeMap<String, Vec<u8>>, dirs: &mut BTreeSet<String>, total: &mut usize, depth: u32) -> Result<(), ProfileError> {
        reject_symlinks(path)?;
        if depth > 64 { return Err(CoreError::PathDepthExceeded.into()); }
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let raw = entry.file_name();
            let name = raw.to_str().ok_or(ProfileError::Invalid("surface UTF-8"))?;
            if name.contains('\\') || name.contains('/') || name.contains('\0') { return Err(CoreError::PathInvalidComponent.into()); }
            let (path, kind) = (entry.path(), entry.file_type()?);
            if kind.is_symlink() { return Err(CoreError::PathEscapeRefused.into()); }
            if allow_codex_system && depth == 0 && name == ".system" {
                if !kind.is_dir() { return Err(ProfileError::Invalid("vendor skills namespace is not a directory")); }
                validate_codex_vendor_skills_dir(&path, false)?; continue;
            }
            let rel = path.strip_prefix(root).map_err(|_| ProfileError::Invalid("surface path"))?.to_str().ok_or(ProfileError::Invalid("surface UTF-8"))?.to_owned();
            RepoRelPath::parse(&rel)?;
            if kind.is_dir() {
                if dirs.len() >= 16384 { return Err(CoreError::ClosureBudgetExceeded.into()); }
                if !dirs.insert(rel) { return Err(CoreError::PathInvalidComponent.into()); }
                walk(root, &path, false, out, dirs, total, depth + 1)?;
            } else if kind.is_file() {
                let bytes = read_file(&path)?; *total += bytes.len();
                if out.len() >= 16384 || *total > 64 * 1024 * 1024 { return Err(CoreError::ClosureBudgetExceeded.into()); }
                if out.insert(rel, bytes).is_some() { return Err(CoreError::PathInvalidComponent.into()); }
            } else { return Err(ProfileError::Invalid("special file refused")); }
        }
        Ok(())
    }
    reject_symlinks(root)?;
    let (mut files, mut dirs) = (BTreeMap::new(), BTreeSet::new());
    walk(root, root, allow_codex_system, &mut files, &mut dirs, &mut 0, 0)?;
    Ok(SurfaceTree { files, dirs })
}
/// `HW-SKILL-003`: an inert skill file carries no execute, set-id, sticky or group/other-write bit.
fn inert_mode(path: &Path) -> Result<(), ProfileError> {
    Ok(core::check_inert_file_mode(fs::symlink_metadata(path)?.mode() & 0o7777)?)
}
/// `HW-SKILL-003` from the installed lock, never the mutable marker: every locked skill file in
/// `skill_root` whose mode carries a forbidden bit is drift (a missing file is reported elsewhere).
pub(crate) fn locked_mode_drift(lock: &ContextLock, skill_root: &Path, drift: &mut Vec<String>) {
    for manifest in lock.skill_integrity.iter().flatten().filter_map(|entry| entry.get("manifest")) {
        let name = manifest.get("name").and_then(Value::as_str).filter(|n| ProfileId::parse(n).is_ok());
        let files = manifest.get("files").and_then(Value::as_array).into_iter().flatten();
        let paths = files.filter_map(|f| f.get("path").and_then(Value::as_str)).filter(|p| RepoRelPath::parse(p).is_ok());
        for path in paths.filter_map(|p| name.map(|n| format!("{n}/{p}"))) {
            if let Err(ProfileError::Core(error)) = inert_mode(&skill_root.join(&path)) {
                drift.push(format!("skills: {path}: mode {error:?}"));
            }
        }
    }
}
fn enabled(mask: u32, h: Harness) -> Result<bool, ProfileError> {
    let parsed = core::parse_harness_mask(mask)?;
    match core::harness_effect_allowed(parsed, h) {
        Ok(()) => Ok(true),
        Err(CoreError::HarnessDisabled) => Ok(false),
        Err(e) => Err(e.into()),
    }
}
pub(crate) fn layout(h: Harness) -> (&'static str, &'static str) {
    match h {
        Harness::Antigravity => ("config/AGENTS.md", "config/skills"),
        Harness::ClaudeCode => ("CLAUDE.md", "skills"),
        Harness::CodexCli | Harness::KimiCode | Harness::Pi => ("AGENTS.md", "skills"),
    }
}
fn surface(paths: Vec<String>, hash: String, root: bool) -> Value {
    if root {
        json!({"paths":paths,"content_sha256":hash,"copies":[],"form":"monolithic"})
    } else {
        json!({"paths":paths,"content_sha256":hash,"copies":[]})
    }
}
fn claude_exclusions() -> Vec<String> {
    // Paths are relative to the final managed home, never staging ancestors or
    // ambient HOME. Explicit relative parents do not match project-local memory.
    [
        "../CLAUDE.md",
        "../../CLAUDE.md",
        "../../../CLAUDE.md",
        "../../../../CLAUDE.md",
        "../../../../.claude/CLAUDE.md",
        "../../../../.claude/rules/**",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}
fn marker_version(marker: &EnvMarker) -> Result<u16, ProfileError> {
    let version = u16::try_from(
        marker.raw().get("version").and_then(Value::as_u64).ok_or(ProfileError::Invalid("marker version"))?,
    )
    .map_err(|_| ProfileError::Invalid("marker version overflow"))?;
    core::marker_schema_readable(version)?;
    Ok(version)
}
/// Validate the LIVE marker and skills root before staging. Legacy markers that
/// name the whole skills root get their admitted entries from the installed lock.
pub(crate) fn managed_paths(
    home: &Path,
    h: Harness,
    legacy_skills: &BTreeSet<String>,
) -> Result<BTreeSet<String>, ProfileError> {
    reject_symlinks(home)?;
    let (context, skills) = layout(h);
    let skill_root = home.join(skills);
    reject_symlinks(&skill_root)?;
    if skill_root.try_exists()? && !skill_root.is_dir() { return Err(ProfileError::Invalid("skills root is not a directory")); }
    if matches!(h, Harness::CodexCli) { validate_codex_vendor_skills_dir(&skill_root.join(".system"), true)?; }
    let marker_path = home.join(".agent-environment.json");
    reject_symlinks(&marker_path)?;
    let mut paths = BTreeSet::new();
    if !marker_path.try_exists()? {
        return Ok(paths);
    }
    let marker = EnvMarker::parse(&read_file(&marker_path)?)?;
    marker_version(&marker)?;
    paths.insert(".agent-environment.json".into());
    for (kind, surface) in marker
        .raw()
        .get("surfaces")
        .and_then(Value::as_object)
        .ok_or(ProfileError::Invalid("marker surfaces"))?
    {
        for path in
            surface.get("paths").and_then(Value::as_array).ok_or(ProfileError::Invalid("marker paths"))?
        {
            let path = path.as_str().ok_or(ProfileError::Invalid("marker path"))?;
            RepoRelPath::parse(path)?;
            if kind == "skills" {
                if path == skills {
                    paths.extend(legacy_skills.iter().map(|name| format!("{skills}/{name}")));
                } else {
                    let alias = path
                        .strip_prefix(&format!("{skills}/"))
                        .ok_or(ProfileError::Invalid("managed skills path"))?;
                    ProfileId::parse(alias)?;
                    paths.insert(path.into());
                }
            } else if kind == "root-context"
                && (path == context
                    || matches!(h, Harness::ClaudeCode)
                        && ["settings.json", ".claudememory.json"].contains(&path))
            {
                paths.insert(path.into());
            } else {
                return Err(ProfileError::Invalid("unrecognized managed surface"));
            }
        }
    }
    Ok(paths)
}
/// `HW-PARITY-007` + `HW-ATT-005` built-in launch table: the managed-home selector, unconditional
/// extra env (empty by default; policy-gated bindings come from [`harness_launch_env`]), and the
/// home-relative context, skills and native MCP paths of each catalog harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HarnessEnvSpec {
    pub env_var: &'static str,
    pub extra_env: &'static [(&'static str, &'static str)],
    pub context_path: &'static str,
    pub skills_path: &'static str,
    pub mcp_path: &'static str,
    /// Native default directory under the operator home; a `managed_spec` `NativeDefaultDir`
    /// override replaces it.
    pub native_dir: Option<&'static str>,
}
pub fn harness_env_spec(h: Harness) -> HarnessEnvSpec {
    let (context_path, skills_path) = layout(h);
    let (env_var, mcp_path, native_dir) = match h {
        Harness::Antigravity => ("ANTIGRAVITY_HOME", "config/mcp_config.json", Some(".gemini")),
        Harness::ClaudeCode => ("CLAUDE_CONFIG_DIR", ".agent-context/mcp/claude_code.json", Some(".claude")),
        Harness::CodexCli => ("CODEX_HOME", "curator-mcp.config.toml", Some(".codex")),
        Harness::KimiCode => ("KIMI_CODE_HOME", "mcp.json", Some(".kimi-code")),
        Harness::Pi => ("PI_CODING_AGENT_DIR", "", Some(".pi/agent")),
    };
    HarnessEnvSpec { env_var, extra_env: &[], context_path, skills_path, mcp_path, native_dir }
}
/// `HW-ATT-005`: policy-gated launch env bindings for one harness.
/// `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` is emitted for Antigravity ONLY when its effective
/// `credential_store` is `"file"` OR its effective `isolation` is `"isolated"` — NEVER when
/// `credential_store == "keychain"` (nor for shared `"native"`).
pub fn harness_launch_env(
    h: Harness,
    credential_store: &str,
    isolated: bool,
) -> &'static [(&'static str, &'static str)] {
    if matches!(h, Harness::Antigravity)
        && credential_store != "keychain"
        && (credential_store == "file" || isolated)
    {
        &[("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "true")]
    } else {
        &[]
    }
}
struct Link {
    path: String,
    target: String,
    strategy: String,
}
/// Effective managed-home spec: the built-in table, optionally overridden by a provider
/// `managed_spec` result (`NativeDefaultDir`, `VerifiedRelease`, `Passthrough`, `LaunchDir`).
struct HomeSpec {
    native_dir: Option<String>,
    release: String,
    links: Vec<Link>,
    launch_dir: Option<PathBuf>,
}
fn home_spec(h: Harness, overrides: Option<&Value>) -> Result<HomeSpec, ProfileError> {
    const CLAUDE: &[(&str, &str)] =
        if cfg!(target_os = "linux") { &[(".credentials.json", "file-link")] } else { &[] };
    let (release, links): (&str, &[(&str, &str)]) = match h {
        Harness::Antigravity => ("1.5.16", &[("antigravity-cli/antigravity-oauth-token", "file-link")]),
        Harness::ClaudeCode => ("2.1.261", CLAUDE),
        Harness::CodexCli => ("0.162.1", &[("auth.json", "keyring-preferred")]),
        Harness::KimiCode => {
            ("2.8.1", &[("credentials", "file-link"), ("config.toml", "file-link"), ("region", "file-link"), ("device_id", "file-link")])
        }
        Harness::Pi => ("0.84.2", &[("auth.json", "file-link"), ("models.json", "file-link")]),
    };
    let link = |path: &str, target: &str, strategy: &str| Link { path: path.into(), target: target.into(), strategy: strategy.into() };
    let mut spec = HomeSpec {
        native_dir: harness_env_spec(h).native_dir.map(str::to_owned),
        release: release.into(),
        links: links.iter().map(|(path, strategy)| link(path, path, strategy)).collect(),
        launch_dir: None,
    };
    let Some(overrides) = overrides else { return Ok(spec) };
    let invalid = || ProfileError::Invalid("managed_spec override");
    let text = |key: &str| overrides.get(key).map(|v| v.as_str().filter(|s| !s.is_empty()).ok_or_else(invalid)).transpose();
    overrides.as_object().ok_or_else(invalid)?;
    if let Some(dir) = text("NativeDefaultDir")? {
        RepoRelPath::parse(dir)?;
        spec.native_dir = Some(dir.into());
    }
    if let Some(release) = text("VerifiedRelease")? {
        spec.release = release.into();
    }
    if let Some(dir) = text("LaunchDir")? {
        spec.launch_dir = Some(PathBuf::from(dir)).filter(|p| p.is_absolute());
        spec.launch_dir.as_ref().ok_or_else(invalid)?;
    }
    if let Some(table) = overrides.get("Passthrough") {
        let table = table.as_object().ok_or_else(invalid)?;
        let os = if cfg!(target_os = "macos") { "darwin" } else { std::env::consts::OS };
        let builtin_paths: Vec<String> = spec.links.iter().map(|l| l.path.clone()).collect();
        spec.links = Vec::new();
        let (ctx, skills) = layout(h);
        let reserved = [".agent-environment.json".to_owned(), ctx.to_ascii_lowercase(), skills.to_ascii_lowercase()];
        let overlaps = |a: &str, b: &str| a == b || a.starts_with(&format!("{b}/")) || b.starts_with(&format!("{a}/"));
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for entry in table.get(os).or_else(|| table.get("default")).map(|l| l.as_array().ok_or_else(invalid)).transpose()?.into_iter().flatten() {
            let field = |k: &str| entry.get(k).and_then(Value::as_str);
            let path = field("Path").ok_or_else(invalid)?;
            let target = field("FileLinkTarget").unwrap_or(path);
            let strategy = field("Strategy").ok_or_else(invalid)?;
            RepoRelPath::parse(path)?; RepoRelPath::parse(target)?;
            let lp = path.to_ascii_lowercase();
            if builtin_paths.iter().any(|b| b.eq_ignore_ascii_case(path) && b != path)
                || reserved.iter().any(|r| overlaps(&lp, r))
                || seen.iter().any(|s| overlaps(&lp, s))
            {
                return Err(CoreError::PathEscapeRefused.into());
            }
            if !["file-link", "keyring-preferred", "ambient"].contains(&strategy) { return Err(CoreError::CredentialAuthorityUnsupported.into()); }
            seen.insert(lp);
            spec.links.push(link(path, target, strategy));
        }
    }
    Ok(spec)
}
/// Reads one native seed: absence is `None`; a link or special file refuses, never absence.
fn read_native(path: &Path) -> Result<Option<Vec<u8>>, ProfileError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
        Ok(meta) if !meta.is_file() => Err(ProfileError::Invalid("native seed is not a regular file")),
        Ok(_) => {
            let mut bytes = Vec::new();
            fs::File::open(path)?.take(1_048_577).read_to_end(&mut bytes)?;
            if bytes.len() > 1_048_576 {
                return Err(ProfileError::Invalid("native seed budget"));
            }
            Ok(Some(bytes))
        }
    }
}
/// Symlinks `home/rel` to the native credential `native_dir/target` (never a copy). An absent
/// native source is skipped; a source resolving outside `native_dir` refuses; an existing
/// non-link entry at `live/rel` is tool-owned state and stays untouched (`false`).
fn link_native(home: &Path, live: &Path, rel: &str, native_dir: &Path, target: &str) -> Result<bool, ProfileError> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    RepoRelPath::parse(rel)?;
    RepoRelPath::parse(target)?;
    let source = native_dir.join(target);
    let real = match fs::canonicalize(&source) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        other => other?,
    };
    if !native_dir.is_absolute() || !real.starts_with(fs::canonicalize(native_dir)?) {
        return Err(CoreError::PathEscapeRefused.into());
    }
    let kind = fs::metadata(&real)?;
    if !kind.is_file() && !kind.is_dir() {
        return Err(ProfileError::Invalid("native credential is not a file or directory"));
    }
    match fs::symlink_metadata(live.join(rel)) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if home == live && fs::read_link(live.join(rel))? == source {
                return Ok(true);
            }
        }
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let dest = home.join(rel);
    private_dir(dest.parent().ok_or(ProfileError::Invalid("link parent"))?)?;
    let temp = dest.with_file_name(format!(".link-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    std::os::unix::fs::symlink(&source, &temp)?;
    fs::rename(&temp, &dest).inspect_err(|_| drop(fs::remove_file(&temp)))?;
    Ok(true)
}
/// One marker `passthrough` record (Go `envmarker.Passthrough`); an isolated record is managed.
fn record(spec: &HomeSpec, isolation: &str, strategy: &str, backend: &str, path: Option<&str>) -> Value {
    let role = if isolation == "isolated" { "managed" } else { "native" };
    let mut r = json!({"isolation":isolation,"strategy":strategy,"source_role":role,"backend":backend,
        "backend_version":spec.release,"provenance":"provisioned"});
    if let (Some(path), Some(map)) = (path, r.as_object_mut()) {
        map.insert("path".into(), json!(path));
    }
    r
}
fn isolated_cred_paths(h: Harness, spec_links: &[Link], extra: &[String]) -> Result<Vec<String>, ProfileError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for path in home_spec(h, None)?.links.into_iter().map(|l| l.path)
        .chain(spec_links.iter().map(|l| l.path.clone()))
        .chain(extra.iter().cloned())
    {
        if seen.insert(path.clone()) { out.push(path); }
    }
    Ok(out)
}
fn verify_isolated_dir(dir: &Path, depth: u32, count: &mut usize) -> Result<(), ProfileError> {
    if depth > 16 { return Err(CoreError::PathDepthExceeded.into()); }
    if !matches!(inspect_managed_entry(dir, false, None)?, (ManagedEntry::Dir, _)) { return Err(CoreError::PathEscapeRefused.into()); }
    for entry in fs::read_dir(dir)? {
        *count += 1;
        if *count > 256 { return Err(CoreError::ClosureBudgetExceeded.into()); }
        let entry = entry?;
        if entry.file_type()?.is_symlink() { return Err(CoreError::PathEscapeRefused.into()); }
        if entry.file_type()?.is_dir() { verify_isolated_dir(&entry.path(), depth + 1, count)?; }
        else { open_regular(&entry.path(), false)?; }
    }
    Ok(())
}
fn verify_isolated_cred(h: Harness, home: &Path, rel: &str, shared_links: &[String], allow_shared_link: bool) -> Result<(), ProfileError> {
    RepoRelPath::parse(rel)?;
    let p = home.join(rel);
    if let Some(parent) = p.parent() { reject_symlinks(parent)?; }
    if matches!(h, Harness::KimiCode) && rel == "credentials"
        && matches!(inspect_managed_entry(&p, false, None), Ok((ManagedEntry::Dir, _)))
    {
        return verify_isolated_dir(&p, 0, &mut 0);
    }
    match open_regular(&p, false) {
        Ok(_) => Ok(()),
        Err(ProfileError::Io(e)) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(nix::libc::ENOENT) => Ok(()),
        Err(ProfileError::Io(e)) if e.raw_os_error() == Some(nix::libc::ELOOP)
            && allow_shared_link && shared_links.iter().any(|r| r == rel) => Ok(()),
        Err(ProfileError::Io(e)) if e.raw_os_error() == Some(nix::libc::ELOOP) => Err(CoreError::PathEscapeRefused.into()),
        Err(e) => Err(e),
    }
}
fn verify_shared_cred_link(home: &Path, rel: &str, native_dir: Option<&Path>) -> Result<(), ProfileError> {
    RepoRelPath::parse(rel)?;
    let p = home.join(rel);
    if let Some(parent) = p.parent() { reject_symlinks(parent)?; }
    match fs::symlink_metadata(&p) {
        Ok(m) if m.file_type().is_symlink() => {
            let nd = native_dir.ok_or(CoreError::PathEscapeRefused)?;
            let (canon_nd, real) = (fs::canonicalize(nd).map_err(|_| CoreError::PathEscapeRefused)?, fs::canonicalize(&p).map_err(|_| CoreError::PathEscapeRefused)?);
            let meta = fs::metadata(&real).map_err(|_| CoreError::PathEscapeRefused)?;
            if !nd.is_absolute() || !real.starts_with(&canon_nd) || (!meta.is_file() && !meta.is_dir()) {
                return Err(CoreError::PathEscapeRefused.into());
            }
            Ok(())
        }
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}
/// `environments.isolation` = `isolated`: nothing native is linked, and a stale passthrough link
/// left in `home` is removed (a staged home has none; publication retires the live ones). The one
/// linkless record states the isolation: Claude on macOS keeps a per-home Keychain item (Go
/// parity), every other harness authenticates inside its managed home.
fn isolated_passthrough(h: Harness, spec: &HomeSpec, home: &Path, shared_links: &[String]) -> Result<Vec<Value>, ProfileError> {
    let builtin: BTreeSet<String> = home_spec(h, None)?.links.into_iter().map(|l| l.path).collect();
    for rel in shared_links {
        let path = home.join(rel);
        reject_symlinks(path.parent().ok_or(ProfileError::Invalid("link parent"))?)?;
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            fs::remove_file(&path)?;
        }
    }
    let keychain = matches!(h, Harness::ClaudeCode) && cfg!(target_os = "macos");
    let (strategy, backend) = if keychain { ("per-home-keychain", "keychain") } else { ("ambient", "ambient") };
    let mut out = vec![record(spec, "isolated", strategy, backend, None)];
    for link in &spec.links {
        if !builtin.contains(&link.path) {
            out.push(record(spec, "isolated", "in-place", "file", Some(&link.path)));
        }
    }
    Ok(out)
}
/// Marker `passthrough` records (Go `envmarker.Passthrough`) for every linked or ambient entry.
fn passthrough(
    spec: &HomeSpec,
    selection: &str,
    native_dir: Option<&Path>,
    native_store: &str,
    (home, live): (&Path, &Path),
) -> Result<Vec<Value>, ProfileError> {
    let shared = |strategy: &str, backend: &str, path: Option<&str>| record(spec, "shared", strategy, backend, path);
    if selection == "keychain" {
        return Ok(if spec.links.is_empty() { Vec::new() } else { vec![shared("ambient", "keychain", None)] });
    }
    let mut out = Vec::new();
    for link in &spec.links {
        let linked = match link.strategy.as_str() {
            "ambient" => {
                out.push(shared("ambient", "ambient", None));
                continue;
            }
            "keyring-preferred" if selection == "native" && native_store == "keyring" => {
                out.push(shared("keyring-preferred", "ambient", None));
                continue;
            }
            _ => match native_dir {
                Some(dir) => link_native(home, live, &link.path, dir, &link.target)?,
                None => false,
            },
        };
        if linked {
            out.push(shared(&link.strategy, "file", Some(&link.path)));
        }
    }
    Ok(out)
}
/// Codex seed revision C, provisioned once: an existing live `config.toml` is tool-owned and
/// never refreshed. Returns the stripped native MCP server names when a seed was written.
fn codex_seed(home: &Path, live: &Path, native_config: Option<&[u8]>) -> Result<Option<Vec<String>>, ProfileError> {
    reject_symlinks(&live.join("config.toml"))?;
    match native_config {
        Some(config) if !live.join("config.toml").try_exists()? => {
            let (stripped, names) = strip_codex_seed(config)?;
            atomic_write(&home.join("config.toml"), &stripped)?;
            Ok(Some(names))
        }
        _ => Ok(None),
    }
}
/// `.claude.json` onboarding and trust seed (Go `prepareClaudeSeed`). Tool-owned keys survive;
/// a satisfied file is not rewritten. A corrupt file refuses unless `repair` moves it aside.
/// Returns whether bytes were written and the sorted seeded project keys.
fn claude_seed(home: &Path, live: &Path, launch_dir: Option<&Path>, repair: bool) -> Result<(bool, Vec<String>), ProfileError> {
    let launch = launch_dir.map(|d| d.to_str().filter(|_| d.is_absolute()).ok_or(ProfileError::Invalid("launch directory")));
    let launch = launch.transpose()?;
    let path = live.join(".claude.json");
    reject_symlinks(&path)?;
    let existing = if path.try_exists()? { Some(read_file(&path)?) } else { None };
    let parsed = existing.as_deref().map(|b| serde_json::from_slice::<Value>(b).ok().filter(Value::is_object));
    let fresh = || json!({"hasCompletedOnboarding": true, "projects": {}});
    let (mut object, mut changed, merged) = match parsed {
        None => (fresh(), true, false),
        Some(Some(object)) => (object, false, true),
        Some(None) if repair => {
            durable_rename(&path, &live.join(".claude.json.corrupt"))?;
            (fresh(), true, false)
        }
        Some(None) => return Err(ProfileError::Invalid("managed .claude.json is not an object")),
    };
    let map = object.as_object_mut().ok_or(ProfileError::Invalid("claude seed"))?;
    if map.get("hasCompletedOnboarding") != Some(&Value::Bool(true)) {
        map.insert("hasCompletedOnboarding".into(), Value::Bool(true));
        changed = true;
    }
    if !map.get("projects").is_some_and(Value::is_object) {
        map.insert("projects".into(), json!({}));
        changed = true;
    }
    let projects = map.get_mut("projects").and_then(Value::as_object_mut).ok_or(ProfileError::Invalid("claude seed"))?;
    if let Some(key) = launch {
        let entry = projects.entry(key).or_insert_with(|| json!({}));
        if !entry.is_object() {
            *entry = json!({});
        }
        if entry.get("hasTrustDialogAccepted") != Some(&Value::Bool(true)) {
            if let Some(entry) = entry.as_object_mut() {
                entry.insert("hasTrustDialogAccepted".into(), Value::Bool(true));
            }
            changed = true;
        }
    }
    let seeded = projects.keys().cloned().collect();
    if changed {
        // Tool-owned state stays ordinary JSON; a manager-authored seed is CCJ-1.
        let mut bytes = if merged { serde_json::to_vec(&object).map_err(WireError::from)? } else { json_ccj::canonical(&object)? };
        bytes.push(b'\n');
        atomic_write(&home.join(".claude.json"), &bytes)?;
    }
    Ok((changed, seeded))
}
/// Exclusive `0o600` `.workspace-trust.lock` shared by every managed-home trust/seed writer.
fn trust_lock(home: &Path) -> Result<Flock<fs::File>, ProfileError> {
    let lock = home.join(".workspace-trust.lock");
    reject_symlinks(&lock)?;
    Ok(Flock::lock(open_regular(&lock, true)?, FlockArg::LockExclusive).map_err(|(_, errno)| errno)?)
}
/// `claude-seed-repair`: idempotently restores a missing or corrupt managed `.claude.json`
/// (the corrupt bytes move to `.claude.json.corrupt`) and trusts `launch_dir`. Returns whether
/// anything was written; a satisfied seed is left byte-identical.
pub fn repair_claude_seed(home: &Path, launch_dir: &Path) -> Result<bool, ProfileError> {
    reject_symlinks(home)?;
    if !home.is_dir() {
        return Err(ProfileError::Invalid("managed home"));
    }
    let _lock = trust_lock(home)?;
    Ok(claude_seed(home, home, Some(launch_dir), true)?.0)
}
/// `HW-ENV-010` result: the canonical workspace and the managed config that carries its trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceTrustReport {
    pub workspace: PathBuf,
    pub harness: String,
    pub written: bool,
    pub config_path: Option<PathBuf>,
}
/// Directories too broad to trust as a workspace, compared ASCII case-insensitively and by
/// `(st_dev, st_ino)`, so neither a case-insensitive volume nor a firmlink or bind mount aliases one.
const BROAD_ROOTS: [&str; 29] = [
    "/", "/tmp", "/private", "/private/tmp", "/var", "/private/var", "/var/folders", "/private/var/folders",
    "/etc", "/private/etc", "/usr", "/bin", "/sbin", "/dev", "/proc", "/sys", "/root", "/opt", "/System",
    "/Library", "/Users", "/home", "/Volumes", "/Applications", "/var/tmp", "/private/var/tmp", "/Users/Shared",
    "/dev/shm", "/System/Volumes/Data",
];
const TIERS: [&str; 3] = [".curator", ".haligward", ".archon"];
fn escape(detail: &str) -> ProfileError {
    refusal(CoreError::PathEscapeRefused, format!("workspace {detail}"))
}
/// `(st_dev, st_ino)` of an existing path, links followed.
fn dir_id(p: &Path) -> Option<(u64, u64)> {
    fs::metadata(p).ok().map(|m| (m.dev(), m.ino()))
}
/// Identities of `p` and every existing ancestor up to `/`.
fn ancestor_ids(p: &Path) -> BTreeSet<(u64, u64)> {
    p.ancestors().filter_map(dir_id).collect()
}
/// `HW-ENV-010`: validates and canonicalizes one operator-approved workspace. Only an absolute,
/// UTF-8, control-free, `..`-free path to an existing directory reached through no symlink (the
/// macOS `/tmp` and `/var` aliases excepted above the leaf), owned by the effective user, not
/// group- or world-writable and not a mount root, is admitted. Broad roots, the temp root and its
/// ancestors, each forbidden home (always with the ambient `HOME` and the passwd home), its
/// ancestors and manager tiers, and the managed home refuse by name and by device and inode.
pub fn canonicalize_trusted_workspace(
    workspace: &Path,
    forbidden_homes: &[&Path],
    managed_home: Option<&Path>,
) -> Result<PathBuf, ProfileError> {
    fn clean(p: &Path) -> bool {
        p.to_str().is_some_and(|s| !s.is_empty() && !s.chars().any(char::is_control))
    }
    fn fold(p: &Path) -> PathBuf {
        PathBuf::from(p.to_string_lossy().to_ascii_lowercase())
    }
    fn canonical(p: &Path) -> PathBuf {
        fold(&fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()))
    }
    if !clean(workspace) || !workspace.is_absolute() || workspace.components().any(|c| c == Component::ParentDir) {
        return Err(escape("is not an absolute, clean UTF-8 path"));
    }
    let parts: Vec<_> = workspace.components().filter_map(|c| if let Component::Normal(p) = c { Some(p) } else { None }).collect();
    let mut normalized = PathBuf::from("/");
    for (index, part) in parts.iter().enumerate() {
        normalized.push(part);
        let meta = fs::symlink_metadata(&normalized).map_err(|_| escape("does not exist"))?;
        let alias = cfg!(target_os = "macos")
            && index == 0
            && index + 1 < parts.len()
            && [("/tmp", "private/tmp"), ("/var", "private/var")].iter().any(|(link, target)| {
                normalized == Path::new(link)
                    && fs::read_link(&normalized).is_ok_and(|t| t == Path::new(target) || t == Path::new("/").join(target))
            });
        if meta.file_type().is_symlink() && !alias {
            return Err(escape("crosses a symlink"));
        }
    }
    if !fs::symlink_metadata(&normalized).is_ok_and(|m| m.is_dir()) {
        return Err(escape("is not a directory"));
    }
    let real = fs::canonicalize(&normalized).map_err(|_| escape("does not resolve"))?;
    let private = cfg!(target_os = "macos")
        && (normalized.starts_with("/tmp") || normalized.starts_with("/var"))
        && normalized.strip_prefix("/").is_ok_and(|rel| real == Path::new("/private").join(rel));
    if !real.is_dir() || !clean(&real) || (real != normalized && !private) {
        return Err(escape("does not resolve to itself"));
    }
    let meta = fs::metadata(&real).map_err(|_| escape("does not resolve"))?;
    let (id, ancestors, folded) = ((meta.dev(), meta.ino()), ancestor_ids(&real), fold(&real));
    let temp = std::env::temp_dir();
    if BROAD_ROOTS.iter().map(Path::new).any(|root| folded == fold(root) || dir_id(root) == Some(id))
        || canonical(&temp).starts_with(&folded)
        || ancestor_ids(&temp).contains(&id)
    {
        return Err(escape("is a broad system root or the temp root"));
    }
    let euid = Uid::effective().as_raw();
    if meta.uid() != euid || meta.mode() & 0o022 != 0 {
        return Err(escape("is not owned by the current user or is group- or world-writable"));
    }
    // Every ancestor above the leaf must prevent another user from replacing the trusted pathname:
    // either root-owned non-group/world-writable, sticky, or owned by the current user without g+w/o+w.
    for anc in real.ancestors().skip(1) {
        let anc_meta = fs::metadata(anc).map_err(|_| escape("ancestor does not resolve"))?;
        let writable = anc_meta.mode() & 0o022 != 0;
        let sticky = anc_meta.mode() & 0o1000 != 0;
        let safe_owner = anc_meta.uid() == 0 || anc_meta.uid() == euid;
        if (!safe_owner && !sticky) || (writable && !sticky) {
            return Err(escape("has an unsafe writable or foreign ancestor directory"));
        }
    }
    if real.parent().and_then(dir_id).is_none_or(|(dev, _)| dev != meta.dev()) {
        return Err(escape("is a mount root"));
    }
    #[cfg(target_os = "linux")]
    if let Ok(mounts) = fs::read_to_string("/proc/self/mountinfo") {
        let target = real.to_string_lossy();
        if mounts.lines().any(|line| line.split(' ').nth(4).is_some_and(|mp| mp == target.as_ref())) {
            return Err(escape("is a mount point"));
        }
    }
    let ambient = std::env::var_os("HOME").map(PathBuf::from);
    let passwd = User::from_uid(Uid::effective())
        .map_err(|_| escape("cannot resolve account home"))?
        .map(|user| user.dir);
    let implicit: Vec<PathBuf> = ambient.into_iter().chain(passwd).filter(|h| h.is_absolute()).collect();
    for home in forbidden_homes.iter().copied().chain(implicit.iter().map(PathBuf::as_path)) {
        let folded_home = canonical(home);
        let tier = TIERS.iter().any(|t| {
            folded.starts_with(folded_home.join(t)) || dir_id(&home.join(t)).is_some_and(|tier| ancestors.contains(&tier))
        });
        if folded_home.starts_with(&folded) || ancestor_ids(home).contains(&id) || tier {
            return Err(escape("is a home, its ancestor or a manager tier"));
        }
    }
    if let Some(managed) = managed_home {
        let folded_managed = canonical(managed);
        if folded.starts_with(&folded_managed)
            || folded_managed.starts_with(&folded)
            || dir_id(managed).is_some_and(|m| ancestors.contains(&m))
            || ancestor_ids(managed).contains(&id)
        {
            return Err(escape("overlaps the managed home"));
        }
    }
    Ok(real)
}
/// `HW-ENV-010` narrow Claude writer: `None` when `cwd` is already trusted, else the next
/// `.claude.json` bytes setting only `projects[cwd].hasTrustDialogAccepted`; every other key,
/// `hasCompletedOnboarding` included, is kept. A non-object document, `projects` or entry, a
/// duplicate key at any depth, or an explicit `false` without `upgrade` refuses.
fn claude_trust(existing: Option<&[u8]>, cwd: &str, upgrade: bool) -> Result<Option<Vec<u8>>, ProfileError> {
    let mut doc = match existing {
        None => json!({"hasCompletedOnboarding": true, "projects": {}}),
        Some(bytes) => {
            let doc = serde_json::from_slice(bytes).map_err(|_| ProfileError::Invalid("managed .claude.json is not JSON"))?;
            json_unique_keys(bytes).map_err(|_| ProfileError::Invalid("managed .claude.json repeats a key"))?;
            doc
        }
    };
    let not_object = || ProfileError::Invalid("managed .claude.json projects entry is not an object");
    let map = doc.as_object_mut().ok_or(ProfileError::Invalid("managed .claude.json is not an object"))?;
    let projects = map.entry("projects").or_insert_with(|| json!({})).as_object_mut().ok_or_else(not_object)?;
    if !upgrade
        && let Some(target_id) = dir_id(Path::new(cwd))
        && projects.iter().any(|(key, value)| {
            value.get("hasTrustDialogAccepted") == Some(&Value::Bool(false)) && dir_id(Path::new(key)) == Some(target_id)
        })
    {
        return Err(explicitly_untrusted());
    }
    let entry = projects.entry(cwd).or_insert_with(|| json!({})).as_object_mut().ok_or_else(not_object)?;
    match entry.get("hasTrustDialogAccepted") {
        Some(Value::Bool(true)) => return Ok(None),
        Some(Value::Bool(false)) if !upgrade => return Err(explicitly_untrusted()),
        _ => {}
    }
    entry.insert("hasTrustDialogAccepted".into(), Value::Bool(true));
    // A manager-authored seed is CCJ-1; tool-owned state stays ordinary JSON.
    let mut bytes = if existing.is_none() { json_ccj::canonical(&doc)? } else { serde_json::to_vec(&doc).map_err(WireError::from)? };
    bytes.push(b'\n');
    Ok(Some(bytes))
}
/// The trust store of `harness` in `managed_home` and, when `real` is not yet trusted, its next
/// bytes; `None` for a harness without a store. An existing store readable or writable by group or
/// others refuses even when it is already satisfied.
type TrustPlan = Option<(PathBuf, Option<Vec<u8>>)>;
fn trust_plan(harness: Harness, managed_home: &Path, real: &Path, upgrade: bool) -> Result<TrustPlan, ProfileError> {
    let name = match harness {
        Harness::ClaudeCode => ".claude.json",
        Harness::CodexCli => "config.toml",
        Harness::Antigravity | Harness::KimiCode | Harness::Pi => return Ok(None),
    };
    let config = managed_home.join(name);
    reject_symlinks(&config)?;
    let existing = match fs::symlink_metadata(&config) {
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
        Ok(meta) if meta.mode() & 0o077 != 0 => {
            return Err(refusal(CoreError::PathEscapeRefused, "trust config has unsafe permissions"));
        }
        Ok(_) => Some(read_file(&config)?),
    };
    let cwd = real.to_str().ok_or_else(|| escape("is not UTF-8"))?;
    let next = match harness {
        Harness::ClaudeCode => claude_trust(existing.as_deref(), cwd, upgrade)?,
        _ => {
            let bytes = existing.as_deref().unwrap_or_default();
            if !upgrade
                && let Some(target_id) = dir_id(real)
                && codex_untrusted_projects(bytes)?.iter().any(|key| dir_id(Path::new(key)) == Some(target_id))
            {
                return Err(explicitly_untrusted());
            }
            let (changed, next) = upsert_codex_project_trust(bytes, cwd, upgrade)?;
            changed.then_some(next)
        }
    };
    Ok(Some((config, next)))
}
fn trust_target(managed_home: &Path, workspace: &Path, forbidden_homes: &[&Path]) -> Result<PathBuf, ProfileError> {
    let real = canonicalize_trusted_workspace(workspace, forbidden_homes, Some(managed_home))?;
    reject_symlinks(managed_home)?;
    if !managed_home.is_dir() {
        return Err(ProfileError::Invalid("managed home"));
    }
    Ok(real)
}
/// `HW-ENV-010` read-only pre-flight: validates the workspace, lock path and that the managed
/// harness config merges cleanly under `upgrade_untrusted`, writing nothing. Returns the canonical workspace.
pub fn check_workspace_trust_plan(
    harness: Harness,
    managed_home: &Path,
    workspace: &Path,
    forbidden_homes: &[&Path],
    upgrade_untrusted: bool,
) -> Result<PathBuf, ProfileError> {
    let real = trust_target(managed_home, workspace, forbidden_homes)?;
    if matches!(harness, Harness::ClaudeCode | Harness::CodexCli) {
        let lock = managed_home.join(".workspace-trust.lock");
        reject_symlinks(&lock)?;
        if lock.try_exists()? && !fs::symlink_metadata(&lock)?.is_file() {
            return Err(CoreError::PathEscapeRefused.into());
        }
    }
    trust_plan(harness, managed_home, &real, upgrade_untrusted)?;
    Ok(real)
}
/// `HW-ENV-010`: [`pre_trust_workspace_with_policy`] upgrading an explicitly untrusted entry.
pub fn pre_trust_workspace(
    harness: Harness,
    managed_home: &Path,
    workspace: &Path,
    forbidden_homes: &[&Path],
) -> Result<WorkspaceTrustReport, ProfileError> {
    pre_trust_workspace_with_policy(harness, managed_home, workspace, forbidden_homes, true)
}
/// `HW-ENV-010`: pre-trusts exactly one canonical workspace in the managed harness config
/// (`claude_code` `.claude.json`, `codex_cli` `config.toml`) under an exclusive `0o600`
/// `.workspace-trust.lock`, with an atomic `0o600` write that keeps every other key, table and
/// project; a satisfied config is not rewritten. An explicitly untrusted entry is upgraded only
/// when `upgrade_untrusted`. Harnesses without a trust store are validated and write nothing.
pub fn pre_trust_workspace_with_policy(
    harness: Harness,
    managed_home: &Path,
    workspace: &Path,
    forbidden_homes: &[&Path],
    upgrade_untrusted: bool,
) -> Result<WorkspaceTrustReport, ProfileError> {
    let real = trust_target(managed_home, workspace, forbidden_homes)?;
    let _lock = match harness {
        Harness::ClaudeCode | Harness::CodexCli => Some(trust_lock(managed_home)?),
        Harness::Antigravity | Harness::KimiCode | Harness::Pi => None,
    };
    let plan = trust_plan(harness, managed_home, &real, upgrade_untrusted)?;
    let written = match &plan {
        Some((config, Some(next))) => atomic_write(config, next).map(|()| true)?,
        _ => false,
    };
    Ok(WorkspaceTrustReport { workspace: real, harness: harness.canonical().into(), written, config_path: plan.map(|(config, _)| config) })
}
/// Legacy entrypoint: one context for every harness and no native home, so no ambient
/// credential or seed source is read. Provisioning callers use
/// [`materialize_managed_homes_per_harness`].
pub fn materialize_managed_homes(
    env_root: &Path,
    profile_name: &str,
    lock: &ContextLock,
    root_context_md: &[u8],
    skills: &ManagedSkills,
    enabled_mask: u32,
    credential_stores: &BTreeMap<String, String>,
) -> Result<HomeMaterializeReport, ProfileError> {
    let contexts = CATALOG.iter().map(|h| (h.canonical().to_owned(), root_context_md.to_vec())).collect();
    let roots = (env_root, env_root, None);
    materialize(roots, profile_name, lock, &contexts, skills, enabled_mask, (credential_stores, &BTreeMap::new()), None)
}
/// Per-harness contexts plus `HW-PARITY-001` provisioning from `native_home`: symlink-only
/// credential passthrough, Codex seed C, the Claude trust seed and marker `v3`/`v7`. Maps are
/// keyed by canonical harness name (a harness without an entry gets no root-context file, Go
/// `Monolithic` `written=false`); `credentials` is `(credential_store, isolation)` per harness
/// (absent: `native`, `shared`); `overrides` holds provider `managed_spec` results.
#[allow(clippy::too_many_arguments)]
pub fn materialize_managed_homes_per_harness(
    stage_root: &Path,
    native_home: &Path,
    profile_name: &str,
    lock: &ContextLock,
    contexts: &BTreeMap<String, Vec<u8>>,
    skills: &ManagedSkills,
    enabled_mask: u32,
    credentials: (&BTreeMap<String, String>, &BTreeMap<String, String>),
    overrides: Option<&BTreeMap<String, Value>>,
) -> Result<HomeMaterializeReport, ProfileError> {
    let roots = (stage_root, stage_root, Some(native_home));
    materialize(roots, profile_name, lock, contexts, skills, enabled_mask, credentials, overrides)
}
/// [`materialize_managed_homes_per_harness`] into a publication stage: tool-owned state (prior
/// marker, seeds, non-link credential entries) is read from `live_root`, bytes go to `stage_root`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn materialize_staged(
    (stage_root, live_root, native_home): (&Path, &Path, Option<&Path>),
    profile_name: &str,
    lock: &ContextLock,
    contexts: &BTreeMap<String, Vec<u8>>,
    skills: &ManagedSkills,
    enabled_mask: u32,
    credentials: (&BTreeMap<String, String>, &BTreeMap<String, String>),
    overrides: Option<&BTreeMap<String, Value>>,
) -> Result<HomeMaterializeReport, ProfileError> {
    materialize((stage_root, live_root, native_home), profile_name, lock, contexts, skills, enabled_mask, credentials, overrides)
}
/// Live passthrough entries a marker records that are still links (stale links are retired on
/// republication; a tool-owned regular file at the same path is never a target).
/// Returns `(all_recorded_paths, shared_symlink_paths)` from a home's marker.
fn live_passthrough_paths(home: &Path) -> Result<(Vec<String>, Vec<String>), ProfileError> {
    let marker = home.join(".agent-environment.json");
    reject_symlinks(&marker)?;
    if !marker.try_exists()? {
        return Ok((Vec::new(), Vec::new()));
    }
    let marker = EnvMarker::parse(&read_file(&marker)?)?;
    let records = marker.raw().get("passthrough").and_then(Value::as_array).into_iter().flatten();
    let (mut all, mut shared_links) = (Vec::new(), Vec::new());
    for rec in records {
        let Some(path) = rec.get("path").and_then(Value::as_str) else { continue; };
        RepoRelPath::parse(path)?;
        all.push(path.to_owned());
        let is_shared_file = rec.get("isolation").and_then(Value::as_str) != Some("isolated")
            && rec.get("backend").and_then(Value::as_str) != Some("ambient");
        if is_shared_file && fs::symlink_metadata(home.join(path)).is_ok_and(|m| m.file_type().is_symlink()) {
            shared_links.push(path.to_owned());
        }
    }
    Ok((all, shared_links))
}
pub(crate) fn live_links(home: &Path) -> Result<Vec<String>, ProfileError> {
    Ok(live_passthrough_paths(home)?.1)
}
#[allow(clippy::too_many_arguments)]
fn materialize(
    (env_root, live_root, native_home): (&Path, &Path, Option<&Path>),
    profile_name: &str,
    lock: &ContextLock,
    contexts: &BTreeMap<String, Vec<u8>>,
    skills: &ManagedSkills,
    enabled_mask: u32,
    (credential_stores, isolation): (&BTreeMap<String, String>, &BTreeMap<String, String>),
    overrides: Option<&BTreeMap<String, Value>>,
) -> Result<HomeMaterializeReport, ProfileError> {
    ProfileId::parse(profile_name)?;
    core::lock_schema_readable(lock.schema_version)?;
    lock.validate()?;
    let mut report = HomeMaterializeReport::default();
    // Preflight: every native read, live-marker check and policy refusal of every enabled
    // harness precedes the first write.
    let mut planned = Vec::new();
    for h in CATALOG {
        if !enabled(enabled_mask, h)? {
            continue;
        }
        let name = h.canonical();
        let (home, live) = (env_root.join(name), live_root.join(name));
        reject_symlinks(&home)?;
        reject_symlinks(&live)?;
        let credential = credential_stores.get(name).map(String::as_str).unwrap_or("native");
        if !["native", "file", "keychain"].contains(&credential) {
            return Err(CoreError::CredentialAuthorityUnsupported.into());
        }
        let isolated = isolation.get(name).is_some_and(|mode| mode == "isolated");
        // Antigravity keychain is operator-global: refuse when isolated; shared uses ambient keychain.
        if isolated && credential == "keychain" && matches!(h, Harness::Antigravity) {
            return Err(CoreError::CredentialAuthorityUnsupported.into());
        }
        let root_context_md = contexts.get(name);
        let spec = home_spec(h, overrides.and_then(|o| o.get(name)))?;
        let native_dir = native_home.zip(spec.native_dir.as_deref()).map(|(n, d)| n.join(d));
        let native_config = match (&native_dir, h) {
            (Some(dir), Harness::CodexCli) => read_native(&dir.join("config.toml"))?,
            _ => None,
        };
        let live_config = if matches!(h, Harness::CodexCli) { read_native(&live.join("config.toml"))? } else { None };
        let native_store = codex_native_store(native_config.as_deref())?;
        let effective_store = codex_native_store(live_config.as_deref().or(native_config.as_deref()))?;
        // Go `environment_isolated_unsupported`: an operator-global keyring identity is shared by
        // every home, so an isolated home cannot honour it (check effective managed config too).
        let keyring = spec.links.iter().any(|l| l.strategy == "keyring-preferred");
        if isolated && keyring && (credential == "keychain" || effective_store != "file") {
            let detail = format!("isolated {name} home cannot isolate an operator-global keyring credential");
            return Err(refusal(CoreError::CredentialAuthorityUnsupported, detail));
        }
        managed_paths(&live, h, &BTreeSet::new())?;
        let shared_links = if isolated {
            let (all_recorded, shared_links) = live_passthrough_paths(&live)?;
            for rel in isolated_cred_paths(h, &spec.links, &all_recorded)? {
                verify_isolated_cred(h, &live, &rel, &shared_links, true)?;
            }
            shared_links
        } else {
            Vec::new()
        };
        planned.push((h, (home, live), (credential, isolated), root_context_md, spec, native_dir, native_config, native_store, shared_links));
    }
    for (h, (home, live), (credential, isolated), root_context_md, spec, native_dir, native_config, native_store, shared_links) in planned {
        let name = h.canonical();
        let (context_path, skills_path) = layout(h);
        let marker_path = home.join(".agent-environment.json");
        let live_marker = live.join(".agent-environment.json");
        let prior = if live_marker.try_exists()? { Some(EnvMarker::parse(&read_file(&live_marker)?)?) } else { None };
        if let Some(bytes) = root_context_md {
            atomic_write(&home.join(context_path), bytes)?;
        }
        let mut skill_files = BTreeMap::new();
        for (skill, files) in skills {
            ProfileId::parse(skill)?;
            for (path, bytes) in files {
                RepoRelPath::parse(path)?;
                skill_files.insert(format!("{skill}/{path}"), bytes.clone());
            }
        }
        let skill_root = home.join(skills_path);
        private_dir(&skill_root)?;
        // Inert skills are written `0o600` whatever executable bit the lock records as provenance.
        for (path, bytes) in &skill_files {
            atomic_write(&skill_root.join(path), bytes)?;
            inert_mode(&skill_root.join(path))?;
        }
        if matches!(h, Harness::ClaudeCode) {
            // Explicit parent exclusions apply regardless of selected config home.
            // Glob patterns avoid probing native memory or persisting personal paths.
            atomic_write(
                &home.join("settings.json"),
                &json_ccj::canonical(
                    &json!({"claudeMdExcludes":claude_exclusions(),"env":{"CLAUDE_CODE_DISABLE_AUTO_MEMORY":"1"}}),
                )?,
            )?;
            atomic_write(
                &home.join(".claudememory.json"),
                &json_ccj::canonical(&json!({"version":1,"managed_parent_memory_exclusion":true}))?,
            )?;
        }
        let mut context_paths: Vec<String> = root_context_md.iter().map(|_| context_path.to_owned()).collect();
        let mut context_files: BTreeMap<String, Vec<u8>> =
            root_context_md.iter().map(|b| (context_path.to_owned(), b.to_vec())).collect();
        if matches!(h, Harness::ClaudeCode) {
            for path in ["settings.json", ".claudememory.json"] {
                context_paths.push(path.into());
                context_files.insert(path.into(), read_file(&home.join(path))?);
            }
        }
        let mut surfaces = serde_json::Map::new();
        if !context_paths.is_empty() {
            surfaces.insert("root-context".into(), surface(context_paths, tree_hash(&context_files, 2)?, true));
        }
        surfaces.insert(
            "skills".into(),
            surface(
                skills.keys().map(|name| format!("{skills_path}/{name}")).collect(),
                tree_hash(&skill_files, 2)?,
                false,
            ),
        );
        let root = lock
            .members
            .iter()
            .find(|m| m.kind == "context" && m.name == lock.root)
            .ok_or(CoreError::EvidenceUnavailable)?;
        let digest = sha256_hex(&lock.canonical()?);
        let profile = if root.commit.is_empty() {
            json!({"name":profile_name,"root":lock.root,"kind":"local","lock_sha256":digest})
        } else {
            let mut profile = json!({"name":profile_name,"root":lock.root,"kind":"git","lock_sha256":digest,
                "source": root.source,"requirement":{"revision": root.commit}});
            if !root.directory.is_empty() {
                profile
                    .as_object_mut()
                    .ok_or(CoreError::EvidenceUnavailable)?
                    .insert("directory".into(), json!(root.directory));
            }
            profile
        };
        let members: Vec<_> = lock.members.iter().filter(|m|m.kind=="context").map(|m| {
            if m.commit.is_empty() {
                json!({"name":m.name,"version":m.version,"weight":m.weight,"overlay":m.overlay,"state_sha256":m.state_sha256})
            } else {
                json!({"name":m.name,"version":m.version,"weight":m.weight,"overlay":m.overlay,"commit":m.commit})
            }
        }).collect();
        let passthrough = if isolated {
            isolated_passthrough(h, &spec, &home, &shared_links)?
        } else {
            passthrough(&spec, credential, native_dir.as_deref(), native_store, (&home, &live))?
        };
        // Seed records survive re-materialization: seeds are tool-owned and never refreshed.
        let prior_raw = prior.as_ref().map(EnvMarker::raw);
        let mut seeds: BTreeSet<String> = prior_raw
            .and_then(|m| m.get("seeds"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        let mut extra = serde_json::Map::new();
        match h {
            Harness::CodexCli => {
                let seeded = codex_seed(&home, &live, native_config.as_deref())?;
                if seeded.is_some() {
                    seeds.insert("config.toml".into());
                }
                let record = prior_raw.and_then(|m| m.get("codex_seed_record")).cloned().unwrap_or_else(|| {
                    json!({"revision":"C","native_mcp_servers":seeded.unwrap_or_default()})
                });
                extra.insert("codex_seed_record".into(), record);
            }
            Harness::ClaudeCode => {
                let (_, projects) = claude_seed(&home, &live, spec.launch_dir.as_deref(), false)?;
                seeds.extend([".claude.json".to_owned(), "settings.json".to_owned()]);
                extra.insert("seeded_projects".into(), json!(projects));
            }
            Harness::Antigravity | Harness::KimiCode | Harness::Pi => {}
        }
        // `HW-PARITY-007`: v7 only for a Codex home carrying its seed record, v3 otherwise.
        let version: u16 = if extra.contains_key("codex_seed_record") { 7 } else { 3 };
        let mut marker = json!({
            "version": version, "hash_version": 2, "profile": profile, "members": members,
            "precedence": lock.precedence.clone().unwrap_or_default(), "mode": "managed-home",
            "surfaces": surfaces, "passthrough": passthrough, "seeds": seeds
        });
        marker.as_object_mut().ok_or(CoreError::EvidenceUnavailable)?.extend(extra);
        let marker = EnvMarker::parse(&json_ccj::canonical(&marker)?)?;
        let mut bytes = serde_json::to_vec_pretty(marker.raw()).map_err(WireError::from)?;
        bytes.push(b'\n');
        atomic_write(&marker_path, &bytes)?;
        report.homes.push(HomeInspection { harness: name.into(), marker_version: Some(version), drift: Vec::new() });
    }
    Ok(report)
}
/// Marker parse, missing files, extra skill files, modified content and symlinks
/// become drift findings. Disabled homes are never probed, including markers.
pub fn inspect_managed_homes(
    env_root: &Path,
    enabled_mask: u32,
) -> Result<HomeMaterializeReport, ProfileError> {
    inspect_managed_homes_with_marker(env_root, enabled_mask, None, None)
}
pub(crate) type InspectPolicy<'a> = (&'a BTreeMap<String, String>, Option<&'a Path>, Option<&'a BTreeMap<String, Value>>);
pub(crate) fn inspect_managed_homes_with_marker(
    env_root: &Path,
    enabled_mask: u32,
    pinned_marker: Option<(Harness, &[u8])>,
    policy: Option<InspectPolicy<'_>>,
) -> Result<HomeMaterializeReport, ProfileError> {
    let mut report = HomeMaterializeReport::default();
    for h in CATALOG {
        if !enabled(enabled_mask, h)? {
            continue;
        }
        let mut inspection =
            HomeInspection { harness: h.canonical().into(), marker_version: None, drift: Vec::new() };
        let home = env_root.join(h.canonical());
        let result = (|| {
            let marker = match pinned_marker {
                Some((ph, bytes)) if ph == h => EnvMarker::parse(bytes)?,
                _ => EnvMarker::parse(&read_file(&home.join(".agent-environment.json"))?)?,
            };
            let version = marker_version(&marker)?;
            inspection.marker_version = Some(version);
            let hash_version = if version < 3 { 1 } else { 2 };
            if matches!(h, Harness::CodexCli) { validate_codex_vendor_skills_dir(&home.join(layout(h).1).join(".system"), true)?; }
            let pt: Vec<&Value> = marker.raw().get("passthrough").and_then(Value::as_array).into_iter().flatten().collect();
            let marker_iso = pt.iter().any(|r| r.get("isolation").and_then(Value::as_str) == Some("isolated"));
            let marker_shared = pt.iter().any(|r| r.get("isolation").and_then(Value::as_str) == Some("shared"));
            let eff_iso = policy.map_or(marker_iso, |(iso, _, _)| iso.get(h.canonical()).is_some_and(|m| m == "isolated"));
            let pt_paths: Vec<String> = pt.iter().filter_map(|r| r.get("path").and_then(Value::as_str).map(str::to_owned)).collect();
            let spec = home_spec(h, policy.and_then(|(_, _, ov)| ov.and_then(|m| m.get(h.canonical()))))?;
            if policy.is_some() && (eff_iso != marker_iso || (eff_iso && marker_shared)) {
                inspection.drift.push("passthrough: isolation policy changed; rematerialize".into());
            }
            if eff_iso || marker_iso {
                for rel in isolated_cred_paths(h, &spec.links, &pt_paths)? {
                    if verify_isolated_cred(h, &home, &rel, &[], false).is_err() {
                        inspection.drift.push(format!("passthrough: invalid isolated credential {rel}"));
                    }
                }
            } else if let Some((_, Some(native_root), _)) = policy {
                let nd = spec.native_dir.as_deref().map(|d| native_root.join(d));
                for rel in isolated_cred_paths(h, &spec.links, &pt_paths)? {
                    if verify_shared_cred_link(&home, &rel, nd.as_deref()).is_err() {
                        inspection.drift.push(format!("passthrough: invalid shared credential link {rel}"));
                    }
                }
            }
            for (surface, value) in marker
                .raw()
                .get("surfaces")
                .and_then(Value::as_object)
                .ok_or(ProfileError::Invalid("marker surfaces"))?
            {
                let mut files = BTreeMap::new();
                for path in value
                    .get("paths")
                    .and_then(Value::as_array)
                    .ok_or(ProfileError::Invalid("surface paths"))?
                {
                    let path = path.as_str().ok_or(ProfileError::Invalid("surface path"))?;
                    RepoRelPath::parse(path)?;
                    let target = home.join(path);
                    reject_symlinks(&target)?;
                    if target.is_dir() {
                        let (_, skills) = layout(h);
                        let tree = if surface == "skills" && path == skills { read_skills_surface_tree_with_dirs(h, &target)?.files } else { read_surface_tree(&target)? };
                        for (relative, bytes) in tree {
                            if surface == "skills"
                                && let Err(error) = inert_mode(&target.join(&relative))
                            {
                                inspection.drift.push(format!("skills: {path}/{relative}: mode {error}"));
                            }
                            let relative = if surface == "skills" {
                                let (_, skills) = layout(h);
                                if path == skills {
                                    relative
                                } else {
                                    let alias = path
                                        .strip_prefix(&format!("{skills}/"))
                                        .ok_or(ProfileError::Invalid("skills surface"))?;
                                    format!("{alias}/{relative}")
                                }
                            } else {
                                relative
                            };
                            if files.insert(relative, bytes).is_some() {
                                return Err(ProfileError::Invalid("overlapping surface paths"));
                            }
                        }
                    } else {
                        files.insert(path.into(), read_file(&target)?);
                    }
                }
                if value.get("content_sha256").and_then(Value::as_str) != Some(tree_hash(&files, hash_version)?.as_str()) {
                    inspection.drift.push(format!("{surface}: digest mismatch"));
                }
                if surface == "skills" {
                    let sroot = home.join(layout(h).1);
                    let ok = match inspect_managed_entry(&sroot, false, None)? {
                        (ManagedEntry::Absent, _) => files.is_empty(),
                        (ManagedEntry::Dir, _) => { let full = read_skills_surface_tree_with_dirs(h, &sroot)?; full.files == files && full.dirs == expected_skill_dirs(&files) }
                        _ => false,
                    };
                    if !ok { inspection.drift.push("skills: unexpected entries".into()); }
                }
            }
            Ok::<(), ProfileError>(())
        })();
        if let Err(error) = result {
            inspection.drift.push(format!("managed home: {error}"));
        }
        report.homes.push(inspection);
    }
    Ok(report)
}
/// Result of zero-symlink per-seat Antigravity home sync.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeatConfigSyncReport {
    pub seat_home: PathBuf,
    pub synced_files: usize,
    pub removed_files: usize,
    pub seeded_dirs: Vec<String>,
}
/// Resolves a seat's Antigravity home and whether per-seat sync applies. Preserves `role_home`
/// ONLY when `seat == profile`, `role_home/antigravity-cli` is a real dir, and `<seat>/antigravity` is absent.
pub fn seat_antigravity_home(role_home: &Path, seat_dir: &Path, seat: &str, profile: &str) -> Result<(PathBuf, bool), ProfileError> {
    let dedicated = seat_dir.join("antigravity");
    match fs::symlink_metadata(&dedicated) {
        Ok(m) if m.file_type().is_symlink() => return Err(CoreError::PathEscapeRefused.into()),
        Ok(m) if m.is_dir() => return Ok((dedicated, true)),
        Ok(_) => return Err(ProfileError::Invalid("seat antigravity path is not a directory")),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    if seat == profile && fs::symlink_metadata(role_home.join("antigravity-cli")).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
        return Ok((role_home.to_path_buf(), false));
    }
    Ok((dedicated, true))
}
fn rel_cfg(root: &Path, path: &Path) -> Result<String, ProfileError> {
    let rel = path.strip_prefix(root).map_err(|_| ProfileError::Invalid("seat config path"))?.to_str().ok_or(ProfileError::Invalid("seat config UTF-8"))?;
    if rel.contains('\\') { return Err(ProfileError::Invalid("backslash refused in seat config path")); }
    RepoRelPath::parse(rel)?;
    Ok(rel.to_owned())
}
fn verify_no_symlinks_tree(path: &Path, depth: u32) -> Result<(), ProfileError> {
    if depth > 64 { return Err(CoreError::PathDepthExceeded.into()); }
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() { return Err(CoreError::PathEscapeRefused.into()); }
    if meta.is_dir() {
        for entry in fs::read_dir(path)? { verify_no_symlinks_tree(&entry?.path(), depth + 1)?; }
    }
    Ok(())
}
fn read_role_antigravity_config(src_cfg: &Path) -> Result<BTreeMap<String, Vec<u8>>, ProfileError> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>, total: &mut usize, depth: u32) -> Result<(), ProfileError> {
        if depth > 64 { return Err(CoreError::PathDepthExceeded.into()); }
        reject_symlinks(dir)?;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if depth == 0 && (name == ".migrated" || name == "projects" || name == "config.json") { continue; }
            let kind = entry.file_type()?;
            if kind.is_symlink() { return Err(CoreError::PathEscapeRefused.into()); }
            let path = entry.path();
            if kind.is_dir() {
                walk(root, &path, out, total, depth + 1)?;
            } else if kind.is_file() {
                let bytes = read_file(&path)?;
                *total += bytes.len();
                if out.len() >= 16384 || *total > 64 * 1024 * 1024 { return Err(CoreError::ClosureBudgetExceeded.into()); }
                out.insert(rel_cfg(root, &path)?, bytes);
            } else {
                return Err(ProfileError::Invalid("special file refused in role config"));
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    walk(src_cfg, src_cfg, &mut out, &mut 0, 0)?;
    Ok(out)
}
fn prune_stale_seat_config(root: &Path, dir: &Path, desired: &BTreeMap<String, Vec<u8>>, mutate: bool, removed: &mut usize, stale_files: &mut BTreeSet<PathBuf>, depth: u32) -> Result<(), ProfileError> {
    if depth > 64 { return Err(CoreError::PathDepthExceeded.into()); }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_symlink() { return Err(CoreError::PathEscapeRefused.into()); }
        let name = entry.file_name();
        let path = entry.path();
        if depth == 0 && (name == ".migrated" || name == "projects" || name == "config.json") {
            verify_no_symlinks_tree(&path, depth + 1)?;
            continue;
        }
        if kind.is_dir() {
            let rel = rel_cfg(root, &path)?;
            if desired.contains_key(&rel) {
                verify_no_symlinks_tree(&path, depth + 1)?;
                if mutate { fs::remove_dir_all(&path)?; }
                *removed += 1;
            } else {
                prune_stale_seat_config(root, &path, desired, mutate, removed, stale_files, depth + 1)?;
                if mutate && fs::read_dir(&path)?.next().is_none() { fs::remove_dir(&path)?; }
            }
        } else if kind.is_file() {
            let rel = rel_cfg(root, &path)?;
            if !desired.contains_key(&rel) {
                if mutate { fs::remove_file(&path)?; } else { stale_files.insert(path); }
                *removed += 1;
            }
        } else {
            return Err(ProfileError::Invalid("special file refused in seat config"));
        }
    }
    Ok(())
}
fn copy_seed_tree(src: &Path, dst: &Path, depth: u32) -> Result<(), ProfileError> {
    if depth > 64 { return Err(CoreError::PathDepthExceeded.into()); }
    reject_symlinks(src)?;
    private_dir(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_symlink() { return Err(CoreError::PathEscapeRefused.into()); }
        let (from, to) = (entry.path(), dst.join(entry.file_name()));
        if kind.is_dir() {
            copy_seed_tree(&from, &to, depth + 1)?;
        } else if kind.is_file() {
            fs::copy(&from, &to)?;
            fs::set_permissions(&to, fs::Permissions::from_mode((fs::symlink_metadata(&from)?.mode() & 0o700) | 0o600))?;
        } else {
            return Err(ProfileError::Invalid("special file refused in seed dir"));
        }
    }
    Ok(())
}
/// Atomically syncs `role_home/config/` into `seat_home/config/` with ZERO symlinks, prunes stale
/// role files, creates real `antigravity-cli/`, and copies (APFS clonefile) `bin` & `builtin` once.
pub fn sync_antigravity_seat_home(role_home: &Path, seat_home: &Path, operator_home: &Path) -> Result<SeatConfigSyncReport, ProfileError> { antigravity_seat_sync_inner(role_home, seat_home, operator_home, true, None) }
pub fn sync_antigravity_seat_home_at(role_home: &Path, seat_home: &Path, operator_home: &Path, session_fd: Option<&OwnedFd>) -> Result<SeatConfigSyncReport, ProfileError> { antigravity_seat_sync_inner(role_home, seat_home, operator_home, true, session_fd) }
pub fn plan_antigravity_seat_sync(role_home: &Path, seat_home: &Path, operator_home: &Path) -> Result<SeatConfigSyncReport, ProfileError> { antigravity_seat_sync_inner(role_home, seat_home, operator_home, false, None) }
fn antigravity_seat_sync_inner(role_home: &Path, seat_home: &Path, operator_home: &Path, apply: bool, session_fd: Option<&OwnedFd>) -> Result<SeatConfigSyncReport, ProfileError> {
    let src_cfg = role_home.join("config");
    reject_symlinks(role_home)?; reject_symlinks(&src_cfg)?;
    if !src_cfg.is_dir() { return Err(ProfileError::Invalid("role antigravity config missing")); }
    let parent = seat_home.parent().ok_or(ProfileError::Invalid("seat home parent"))?;
    reject_symlinks(parent)?;
    let _lock = if !apply { None } else if let Some(dir_fd) = session_fd {
        Some(crate::services::acquire_lock_at(dir_fd, ".antigravity-sync.lock", CoreError::PathEscapeRefused).map_err(|e| ProfileError::Core(e.core_error()))?)
    } else {
        private_dir(parent)?; let lock_path = parent.join(".antigravity-sync.lock"); reject_symlinks(&lock_path)?;
        Some(Flock::lock(open_regular(&lock_path, true)?, FlockArg::LockExclusive).map_err(|(_, e)| e)?)
    };
    let (dst_cfg, dst_cli) = (seat_home.join("config"), seat_home.join("antigravity-cli"));
    for dir in [seat_home, &dst_cfg, &dst_cli] {
        reject_symlinks(dir)?;
        if apply { private_dir(dir)?; } else {
            match fs::symlink_metadata(dir) {
                Ok(m) if m.file_type().is_symlink() => return Err(CoreError::PathEscapeRefused.into()),
                Ok(m) if !m.is_dir() => return Err(ProfileError::Invalid("seat antigravity path is not a directory")),
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    if fs::symlink_metadata(dst_cli.join("antigravity-oauth-token")).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(CoreError::PathEscapeRefused.into());
    }
    let desired = read_role_antigravity_config(&src_cfg)?;
    let (mut removed_files, mut synced_files, mut stale_files) = (0usize, 0usize, BTreeSet::new());
    if apply || dst_cfg.is_dir() { prune_stale_seat_config(&dst_cfg, &dst_cfg, &desired, apply, &mut removed_files, &mut stale_files, 0)?; }
    for (rel, bytes) in &desired {
        let dst = dst_cfg.join(rel);
        if !apply && dst.ancestors().skip(1).take_while(|a| *a != dst_cfg).any(|a| stale_files.contains(a)) { synced_files += 1; continue; }
        for ancestor in dst.ancestors().take_while(|a| *a != dst_cfg) { reject_symlinks(ancestor)?; }
        let differs = match fs::symlink_metadata(&dst) {
            Ok(m) if m.file_type().is_symlink() => return Err(CoreError::PathEscapeRefused.into()),
            Ok(m) if m.is_file() => read_file(&dst)? != *bytes,
            Ok(_) => true,
            Err(e) if e.kind() == ErrorKind::NotFound => true,
            Err(e) => return Err(e.into()),
        };
        if differs {
            if apply { atomic_write(&dst, bytes)?; }
            synced_files += 1;
        }
    }
    let mut seed_roots = vec![role_home.join("antigravity-cli")];
    if let Some(native) = harness_env_spec(Harness::Antigravity).native_dir {
        seed_roots.push(operator_home.join(native).join("antigravity-cli"));
    }
    let mut seeded_dirs = Vec::new();
    for sub in ["bin", "builtin"] {
        let dst = dst_cli.join(sub);
        match fs::symlink_metadata(&dst) {
            Ok(m) if m.file_type().is_symlink() => return Err(CoreError::PathEscapeRefused.into()),
            Ok(_) => { verify_no_symlinks_tree(&dst, 0)?; continue; }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let Some(src) = seed_roots.iter().map(|r| r.join(sub)).find(|p| fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())) else { continue };
        if !apply { verify_no_symlinks_tree(&src, 0)?; seeded_dirs.push(sub.to_owned()); continue; }
        let stage = dst_cli.join(format!(".{sub}.seed-{}", std::process::id()));
        if stage.try_exists()? { let _ = fs::remove_dir_all(&stage); }
        if let Err(err) = copy_seed_tree(&src, &stage, 0) { let _ = fs::remove_dir_all(&stage); return Err(err); }
        match fs::rename(&stage, &dst) {
            Ok(()) => seeded_dirs.push(sub.to_owned()),
            Err(err) => {
                let _ = fs::remove_dir_all(&stage);
                if !fs::symlink_metadata(&dst).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) { return Err(err.into()); }
            }
        }
    }
    Ok(SeatConfigSyncReport { seat_home: seat_home.to_path_buf(), synced_files, removed_files, seeded_dirs })
}
