//! Declarative seat persistence and pure runtime-provider wire helpers.
#![forbid(unsafe_code)]
use crate::{
    homes::CATALOG,
    profiles::{ProfileError, atomic_write, read_file},
};
use curator_core::CoreError;
use curator_wire::{
    config::MachineConfig,
    ident::{HarnessExt, SeatName},
    json_ccj,
    providers_wire::{DriftReport, LaunchCompileRequest, LaunchSpec, RuntimeSnapshot},
};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
};

const SANCTUARY_TIERS: [(&str, &str); 5] = [
    (".curator", "host"),
    (".curator", "session-host"),
    (".curator", "sanctuary"),
    (".haligward", "sanctuary"),
    (".archon", "sanctuary"),
];

#[cfg(unix)]
fn check_owned_dir(meta: &fs::Metadata) -> Result<(), ProfileError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if !meta.is_dir() {
        return Err(ProfileError::Invalid("sanctuary is not a directory"));
    }
    let uid = nix::unistd::Uid::effective().as_raw();
    if meta.uid() != uid || (meta.permissions().mode() & 0o022) != 0 {
        return Err(CoreError::PathEscapeRefused.into());
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_owned_dir(meta: &fs::Metadata) -> Result<(), ProfileError> {
    if !meta.is_dir() {
        return Err(ProfileError::Invalid("sanctuary is not a directory"));
    }
    Ok(())
}

fn resolve_tier_candidate(
    operator_home: &Path,
    allowed_targets: &[PathBuf],
    tier: &str,
    leaf: &str,
) -> Result<Option<PathBuf>, ProfileError> {
    let tier_path = operator_home.join(tier);
    match fs::symlink_metadata(&tier_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::PathEscapeRefused.into());
            }
            check_owned_dir(&meta)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let candidate = tier_path.join(leaf);
    match fs::symlink_metadata(&candidate) {
        Ok(meta) if meta.file_type().is_symlink() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.uid() != nix::unistd::Uid::effective().as_raw() {
                    return Err(CoreError::PathEscapeRefused.into());
                }
            }
            let target = fs::canonicalize(&candidate)
                .map_err(|_| ProfileError::Core(CoreError::PathEscapeRefused))?;
            if !allowed_targets.iter().any(|allowed| allowed == &target) {
                return Err(CoreError::PathEscapeRefused.into());
            }
            if let Some(target_parent) = target.parent() {
                let parent_meta = fs::symlink_metadata(target_parent)
                    .map_err(|_| ProfileError::Core(CoreError::PathEscapeRefused))?;
                if parent_meta.file_type().is_symlink() {
                    return Err(CoreError::PathEscapeRefused.into());
                }
                check_owned_dir(&parent_meta)?;
            }
            let target_meta = fs::symlink_metadata(&target)
                .map_err(|_| ProfileError::Core(CoreError::PathEscapeRefused))?;
            if target_meta.file_type().is_symlink() {
                return Err(CoreError::PathEscapeRefused.into());
            }
            check_owned_dir(&target_meta)?;
            Ok(Some(target))
        }
        Ok(meta) => {
            check_owned_dir(&meta)?;
            Ok(Some(fs::canonicalize(&candidate)?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[derive(Debug, Clone)]
pub struct SeatStore {
    /// All writes use this current-tier root.
    pub sanctuary_home: PathBuf,
    active_root: PathBuf,
    read_roots: Vec<PathBuf>,
    write_root: PathBuf,
}
impl SeatStore {
    pub fn new(sanctuary_home: impl Into<PathBuf>) -> Self {
        let requested = sanctuary_home.into();
        // Normalize even explicit nested legacy paths to the current tier.
        // Choosing the outermost tier prevents a .haligward nested in .archon.
        let home = requested
            .ancestors()
            .filter(|path| {
                path.file_name().is_some_and(|name| {
                    [".curator", ".haligward", ".archon"]
                        .iter()
                        .any(|tier| name == *tier)
                })
            })
            .last()
            .and_then(Path::parent)
            .map(Path::to_owned)
            .unwrap_or_else(|| requested.clone());
        let write_root = home.join(".curator/host");
        let read_roots = SANCTUARY_TIERS
            .iter()
            .map(|(tier, leaf)| home.join(tier).join(leaf))
            .collect();
        Self {
            sanctuary_home: write_root.clone(),
            active_root: write_root.clone(),
            write_root,
            read_roots,
        }
    }
    /// Active Sanctuary root for read-only inspection (`doctor`, session discovery).
    /// Prefers the first discovered existing tier (including migrated `~/.curator/session-host`),
    /// falling back to `sanctuary_home` (`~/.curator/host`) when none exist yet.
    pub fn active_home(&self) -> &Path {
        &self.active_root
    }
    /// All authenticated `SeatStore` tier roots discovered for this operator home.
    pub fn read_roots(&self) -> &[PathBuf] {
        &self.read_roots
    }
    /// Session directory under the active discovered Sanctuary tier for `seat`.
    pub fn active_session_dir(&self, seat: &str) -> Result<PathBuf, ProfileError> {
        SeatName::parse(seat)?;
        Ok(self.active_root.join("sessions").join(seat))
    }
    pub fn list_seat_names(&self) -> Result<Vec<String>, ProfileError> {
        let root = self.active_home().join("sessions");
        match fs::symlink_metadata(&root) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e.into()),
            Ok(m) if !m.is_dir() => return Err(CoreError::PathEscapeRefused.into()),
            Ok(_) => {}
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else { continue };
            if !entry.file_type()?.is_dir() || SeatName::parse(&name).is_err() { continue; }
            match fs::symlink_metadata(entry.path().join("launch.json")) {
                Ok(m) if m.is_file() => names.push(name),
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        names.sort();
        Ok(names)
    }
    pub fn read_launch_in_active(&self, seat: &str) -> Result<(LaunchSpec, String), ProfileError> {
        let bytes = read_file(&self.active_session_dir(seat)?.join("launch.json"))?;
        let spec = LaunchSpec::parse(&bytes)?;
        if spec.seat != seat { return Err(ProfileError::Invalid("launch seat mismatch")); }
        Ok((spec, json_ccj::sha256_hex(&bytes)))
    }
    pub fn read_launch_in_active_with_plugins(&self, seat: &str, plugins: &curator_wire::PluginsConfig) -> Result<(LaunchSpec, String), ProfileError> {
        let bytes = read_file(&self.active_session_dir(seat)?.join("launch.json"))?;
        let spec = LaunchSpec::parse_with_plugins(&bytes, plugins)?;
        if spec.seat != seat { return Err(ProfileError::Invalid("launch seat mismatch")); }
        Ok((spec, json_ccj::sha256_hex(&bytes)))
    }
    pub fn verify_launch_preimage_in_active(&self, seat: &str, expected_sha256: &str) -> Result<(), ProfileError> {
        let path = self.active_session_dir(seat)?.join("launch.json");
        if !read_file(&path).is_ok_and(|bytes| json_ccj::sha256_hex(&bytes) == expected_sha256) {
            return Err(CoreError::ConfigPreimageChanged.into());
        }
        Ok(())
    }
    /// Exact tier session directory holding `sessions/<seat>/launch.json`, falling back to `active_session_dir`.
    pub fn seat_session_dir(&self, seat: &str) -> Result<PathBuf, ProfileError> {
        let active = self.active_session_dir(seat)?;
        for root in &self.read_roots {
            let dir = root.join("sessions").join(seat);
            if fs::symlink_metadata(dir.join("launch.json")).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()) {
                return Ok(dir);
            }
        }
        Ok(active)
    }
    /// Open an explicit Sanctuary home directory (containing `sessions/<seat>/launch.json`)
    /// after verifying it is an operator-owned, non-symlink, non-group/world-writable directory.
    pub fn from_explicit_sanctuary_home(sanctuary_home: &Path) -> Result<Self, ProfileError> {
        let meta = fs::symlink_metadata(sanctuary_home)?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::PathEscapeRefused.into());
        }
        check_owned_dir(&meta)?;
        let root = fs::canonicalize(sanctuary_home)?;
        let canon_meta = fs::symlink_metadata(&root)?;
        if canon_meta.file_type().is_symlink() {
            return Err(CoreError::PathEscapeRefused.into());
        }
        check_owned_dir(&canon_meta)?;
        Ok(Self {
            sanctuary_home: root.clone(),
            active_root: root.clone(),
            write_root: root.clone(),
            read_roots: vec![root],
        })
    }
    /// Reads try the current tier, then read-only legacy tiers (including `~/.curator/session-host`).
    /// Intra-tier migration symlinks (e.g. `~/.archon/sanctuary -> ~/.curator/session-host`) are
    /// admitted ONLY when operator-owned and targeting an exact sibling tier root; all other
    /// symlinks fail closed with `PathEscapeRefused`. Writes always land under `.curator/host`.
    pub fn discover_from(operator_home: &Path) -> Result<Self, ProfileError> {
        let canonical_home = match fs::symlink_metadata(operator_home) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(CoreError::PathEscapeRefused.into());
            }
            Ok(_) => fs::canonicalize(operator_home)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => operator_home.to_path_buf(),
            Err(e) => return Err(e.into()),
        };
        let allowed_targets: Vec<PathBuf> = SANCTUARY_TIERS
            .iter()
            .map(|(tier, leaf)| canonical_home.join(tier).join(leaf))
            .collect();
        let write_root = canonical_home.join(".curator/host");
        let mut active_root = None;
        let mut read_roots = vec![write_root.clone()];
        for (tier, leaf) in SANCTUARY_TIERS {
            if let Some(resolved) =
                resolve_tier_candidate(&canonical_home, &allowed_targets, tier, leaf)?
            {
                if active_root.is_none() {
                    active_root = Some(resolved.clone());
                }
                if !read_roots.iter().any(|existing| existing == &resolved) {
                    read_roots.push(resolved);
                }
            }
        }
        Ok(Self {
            sanctuary_home: write_root.clone(),
            active_root: active_root.unwrap_or_else(|| write_root.clone()),
            write_root,
            read_roots,
        })
    }
    fn read(&self, seat: &str, file: &str) -> Result<Vec<u8>, ProfileError> {
        let relative = self
            .path(seat, file)?
            .strip_prefix(&self.write_root)
            .map_err(|_| ProfileError::Invalid("seat path"))?
            .to_owned();
        for root in &self.read_roots {
            match read_file(&root.join(&relative)) {
                Ok(bytes) => return Ok(bytes),
                Err(ProfileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::from(std::io::ErrorKind::NotFound).into())
    }
    fn path(&self, seat: &str, file: &str) -> Result<PathBuf, ProfileError> {
        SeatName::parse(seat)?;
        Ok(self.write_root.join("sessions").join(seat).join(file))
    }
    pub fn write_launch(&self, spec: &LaunchSpec) -> Result<(), ProfileError> {
        spec.validate()?;
        atomic_write(
            &self.path(&spec.seat, "launch.json")?,
            &json_ccj::canonical(spec)?,
        )
    }
    pub fn write_launch_with_plugins(&self, spec: &LaunchSpec, plugins: &curator_wire::PluginsConfig) -> Result<(), ProfileError> {
        spec.validate_with_plugins(plugins)?;
        atomic_write(&self.path(&spec.seat, "launch.json")?, &json_ccj::canonical(spec)?)
    }
    pub fn read_launch(&self, seat: &str) -> Result<LaunchSpec, ProfileError> {
        let spec = LaunchSpec::parse(&self.read(seat, "launch.json")?)?;
        if spec.seat != seat {
            return Err(ProfileError::Invalid("launch seat mismatch"));
        }
        Ok(spec)
    }
    pub fn read_launch_with_plugins(&self, seat: &str, plugins: &curator_wire::PluginsConfig) -> Result<LaunchSpec, ProfileError> {
        let spec = LaunchSpec::parse_with_plugins(&self.read(seat, "launch.json")?, plugins)?;
        if spec.seat != seat { return Err(ProfileError::Invalid("launch seat mismatch")); }
        Ok(spec)
    }
    pub fn write_runtime(&self, snapshot: &RuntimeSnapshot) -> Result<(), ProfileError> {
        let bytes = json_ccj::canonical(snapshot)?;
        RuntimeSnapshot::parse(&bytes)?;
        atomic_write(&self.path(&snapshot.seat, "runtime.json")?, &bytes)
    }
    pub fn read_runtime(&self, seat: &str) -> Result<RuntimeSnapshot, ProfileError> {
        let runtime = RuntimeSnapshot::parse(&self.read(seat, "runtime.json")?)?;
        if runtime.seat != seat {
            return Err(ProfileError::Invalid("runtime seat mismatch"));
        }
        Ok(runtime)
    }
}
fn cell(value: &str) -> String {
    value.replace('|', "\\|").replace(['\r', '\n'], " ")
}
fn strings(value: Option<&Value>) -> String {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(cell)
        .collect::<Vec<_>>()
        .join(", ")
}
fn enabled_runtime<'a>(config: &'a Value, name: &str) -> Option<&'a Value> {
    config
        .get("runtimes")?
        .get(name)
        .filter(|runtime| runtime.get("enabled").and_then(Value::as_bool) == Some(true))
}
/// SPEC-010 inventory and tier routing, rendered without provider execution.
pub fn render_runtime_guide(config: &MachineConfig) -> String {
    render_runtime_guide_for_profile(config, None)
}
/// Apply wildcard credentials first, then the selected profile override.
pub fn render_runtime_guide_for_profile(config: &MachineConfig, profile: Option<&str>) -> String {
    let mut out = String::from(
        "# Curator Host Runtime Guide\n\n| Harness | Model | Reasoning efforts | Credential store | Tiers |\n| --- | --- | --- | --- | --- |\n",
    );
    let raw = config.raw();
    for h in CATALOG {
        let name = h.canonical();
        let Some(runtime) = enabled_runtime(raw, name) else {
            continue;
        };
        let runtime = Some(runtime);
        let selected = profile.or_else(|| {
            raw.pointer("/environments/current_profile")
                .and_then(Value::as_str)
        });
        let stores = crate::profiles::credential_stores(config, selected.unwrap_or(""));
        let credential = cell(
            stores
                .get(name)
                .map(String::as_str)
                .or_else(|| {
                    runtime
                        .and_then(|v| v.get("credential_store"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("native"),
        );
        let models = runtime
            .and_then(|v| v.get("allowed_models"))
            .and_then(Value::as_array);
        if let Some(models) = models.filter(|a| !a.is_empty()) {
            for model in models {
                out.push_str(&format!(
                    "| {name} | {} | {} | {credential} | {} |\n",
                    cell(model.get("id").and_then(Value::as_str).unwrap_or("")),
                    strings(model.get("reasoning")),
                    strings(model.get("tiers"))
                ));
            }
        } else {
            out.push_str(&format!(
                "| {name} | native default | native default | {credential} | — |\n"
            ));
        }
    }
    out.push_str("\n## Tier routing\n\n| Tier | Harness / model |\n| --- | --- |\n");
    for tier in ["lead", "flagship", "heavy", "mid", "fast"] {
        let mut routes = Vec::new();
        for h in CATALOG {
            let name = h.canonical();
            let Some(runtime) = enabled_runtime(raw, name) else {
                continue;
            };
            let runtime = Some(runtime);
            for model in runtime
                .and_then(|v| v.get("allowed_models"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if model
                    .get("tiers")
                    .and_then(Value::as_array)
                    .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(tier)))
                {
                    routes.push(format!(
                        "{name} / {}",
                        cell(model.get("id").and_then(Value::as_str).unwrap_or(""))
                    ));
                }
            }
        }
        out.push_str(&format!(
            "| {tier} | {} |\n",
            if routes.is_empty() {
                "unassigned".into()
            } else {
                routes.join(", ")
            }
        ));
    }
    out
}
/// Merged runtime guide appending external vendor/harness plugins, bindings,
/// live probe status (or offline unprobed projection), and sanitized warnings.
pub fn render_runtime_guide_merged(
    config: &MachineConfig, profile: Option<&str>, report: Option<&curator_wire::RuntimeGuideReport>, warning: Option<&str>,
) -> String {
    let mut out = render_runtime_guide_for_profile(config, profile);
    let plugins = curator_wire::PluginsConfig::from_config_value(config.raw()).unwrap_or_default();
    let has_rows = !plugins.is_empty()
        || report.is_some_and(|r| !r.harnesses.is_empty() || !r.vendors.is_empty());
    if !has_rows && warning.is_none() { return out; }
    if let Some(w) = warning { out.push_str(&format!("\n> Warning: {}\n", cell(w))); }
    out.push_str("\n## External plugins\n\n| Kind | ID | Origin | Status | Detail |\n| --- | --- | --- | --- | --- |\n");
    if let Some(rep) = report {
        for v in &rep.vendors {
            out.push_str(&format!("| vendor | {} | {} | {} | {} |\n", cell(&v.id), cell(&v.origin), cell(&v.status), cell(v.error_code.as_deref().or(v.detail.as_deref()).unwrap_or("—"))));
        }
        for h in &rep.harnesses {
            out.push_str(&format!("| harness | {} | {} | {} | {} |\n", cell(&h.id), cell(&h.origin), cell(&h.status), cell(h.error_code.as_deref().or(h.detail.as_deref()).unwrap_or("—"))));
        }
        let pm: Vec<_> = rep.models.iter().filter(|m| m.origin == "plugin").collect();
        if !pm.is_empty() {
            out.push_str("\n### Plugin models\n\n| Vendor | Model | Harnesses | Effort | Tiers |\n| --- | --- | --- | --- | --- |\n");
            for m in pm {
                out.push_str(&format!("| {} | {} | {} | {} | {} |\n", cell(&m.vendor), cell(&m.id), cell(&m.harnesses.join(", ")), cell(m.effort_support.as_deref().unwrap_or("none")), cell(&m.tiers.join(", "))));
            }
        }
        if rep.truncated { out.push_str("\n_(runtime catalog report truncated to 512 KiB budget)_\n"); }
    } else {
        for (id, v) in &plugins.vendors { out.push_str(&format!("| vendor | {} | plugin | {} | offline |\n", cell(id.as_str()), if v.is_enabled() { "unprobed" } else { "disabled" })); }
        for (id, h) in &plugins.harnesses { out.push_str(&format!("| harness | {} | plugin | {} | offline |\n", cell(id.as_str()), if h.is_enabled() { "unprobed" } else { "disabled" })); }
    }
    if !plugins.bindings.is_empty() {
        out.push_str("\n### Plugin bindings\n\n| Harness | Default vendor | Model overrides |\n| --- | --- | --- |\n");
        for (h, b) in &plugins.bindings {
            let dv = b.default_vendor.as_ref().map_or("—", |v| v.as_str());
            let mv = if b.model_vendors.is_empty() { "—".to_owned() } else { b.model_vendors.iter().map(|(m, v)| format!("{m}->{v}")).collect::<Vec<_>>().join(", ") };
            out.push_str(&format!("| {} | {} | {} |\n", cell(h.canonical()), cell(dv), cell(&mv)));
        }
    }
    out
}
/// Explicit caller overrides remain wire data. Runtime providers compile them;
/// session hosts consume the result through their own declared provider role.
/// Providers own extensions.claude_auth policy, credential provisioning and
/// environment/argv scrubbing. None here means no caller overrides, never an
/// instruction to inherit ambient credentials or pass unsanitized native args.
pub fn build_launch_compile_request(
    spec: LaunchSpec,
    runtime: Option<RuntimeSnapshot>,
    env_id: Option<String>,
    home: Option<String>,
    work_dir: Option<String>,
) -> LaunchCompileRequest {
    LaunchCompileRequest {
        spec: Some(spec),
        runtime,
        env_id,
        home,
        work_dir,
        fallback_cwd: None,
        model: None,
        effort: None,
        permission_mode: None,
        r#continue: None,
        resume_id: None,
        native_args: None,
        context: None,
        env: None,
        tool_release: None,
        banner_mode: None,
        curator_home: None,
        expected_plugins_sha256: None,
        effective_permissions: None,
        auth_env_present: None,
    }
}
pub fn render_drift_report(report: &DriftReport) -> String {
    let mut out = format!(
        "Runtime drift: {} ({} errors, {} warnings)\nChecked: {}\n",
        if report.healthy {
            "healthy"
        } else {
            "unhealthy"
        },
        report.error_count,
        report.warn_count,
        cell(&report.checked_at)
    );
    for harness in report.harnesses.iter().flatten() {
        out.push_str(&format!(
            "{}: {:?}\n",
            cell(&harness.system),
            harness.status
        ));
        for finding in harness.findings.iter().flatten() {
            out.push_str(&format!(
                "- {}: {}\n",
                cell(&finding.code),
                cell(&finding.detail)
            ));
            if let Some(hint) = &finding.hint {
                out.push_str(&format!("  Hint: {}\n", cell(hint)));
            }
        }
    }
    out
}
