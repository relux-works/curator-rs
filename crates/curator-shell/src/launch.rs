//! Declarative seat persistence and pure runtime-provider wire helpers.
#![forbid(unsafe_code)]
use crate::{
    Result as ShellResult, ShellError, homes::CATALOG,
    profiles::{ProfileError, atomic_write, read_file},
    services::{acquire_lock_at, effective_uid, open_trusted_user_dir},
};
use curator_core::{CoreError, Harness};
use curator_wire::{
    WireError, config::MachineConfig, ident::{HarnessExt, SeatName}, json_ccj,
    providers_wire::{DriftReport, LaunchCompileRequest, LaunchSpec, RuntimeSnapshot, has_ascii_control},
};
use nix::{errno::Errno, fcntl::{AtFlags, Flock, renameat}, sys::stat::{Mode as NMode, fchmod, fstat, fstatat}, unistd::{UnlinkatFlags, fsync, unlinkat}};
use rustix::fs::{Mode as RMode, OFlags, RenameFlags, openat, renameat_with};
use serde_json::{Value, json};
use std::{fs::{self, File}, io::{self, Read, Write}, os::fd::{AsRawFd, OwnedFd}, path::{Path, PathBuf}, sync::atomic::{AtomicU64, Ordering}};

pub const MAX_LAUNCH_FILE_BYTES: usize = 256 * 1024;
pub const MAX_RUNNER_PLAN_BYTES: usize = 65_536;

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
    pub fn write_launch(&self, spec: &LaunchSpec) -> Result<(), ProfileError> { spec.validate()?; self.write_launch_bytes(spec) }
    pub fn write_launch_with_plugins(&self, spec: &LaunchSpec, plugins: &curator_wire::PluginsConfig) -> Result<(), ProfileError> { spec.validate_with_plugins(plugins)?; self.write_launch_bytes(spec) }
    fn write_launch_bytes(&self, spec: &LaunchSpec) -> Result<(), ProfileError> {
        let bytes = json_ccj::canonical(spec)?;
        if bytes.len() > MAX_LAUNCH_FILE_BYTES { return Err(ProfileError::Invalid("launch.json exceeds 256 KiB host limit")); }
        atomic_write(&self.path(&spec.seat, "launch.json")?, &bytes)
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

/// Pinned descriptor for an admitted `0700` seat session directory (`HW-ONBOARD-005`).
pub struct AdmittedSeatDir { pub path: PathBuf, pub fd: OwnedFd, pub dev: u64, pub ino: u64 }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadlessPlanState { Absent, PresentRegular, RunnerOnlyRegular }
fn nix_io(e: Errno) -> io::Error { io::Error::from_raw_os_error(e as i32) }
fn rx_io(e: rustix::io::Errno) -> io::Error { io::Error::from_raw_os_error(e.raw_os_error()) }

impl AdmittedSeatDir {
    pub fn open(session_dir: &Path) -> ShellResult<Self> {
        let (fd, dev, ino) = open_trusted_user_dir(session_dir, 0o077)?.ok_or(CoreError::EvidenceUnavailable)?;
        Ok(Self { path: session_dir.to_path_buf(), fd, dev, ino })
    }
    pub fn verify_same(&self) -> ShellResult<()> {
        let (_, dev, ino) = open_trusted_user_dir(&self.path, 0o077)?.ok_or(CoreError::ConfigPreimageChanged)?;
        if (dev, ino) != (self.dev, self.ino) { return Err(CoreError::ConfigPreimageChanged.into()); }
        Ok(())
    }
    fn read_regular_at(&self, name: &str, cap: usize) -> ShellResult<Vec<u8>> {
        let fd = openat(&self.fd, name, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, RMode::empty()).map_err(|e| match e {
            rustix::io::Errno::NOENT => ShellError::from(CoreError::EvidenceUnavailable),
            rustix::io::Errno::LOOP => ShellError::from(CoreError::PathEscapeRefused),
            other => rx_io(other).into(),
        })?;
        let m = fstat(fd.as_raw_fd()).map_err(nix_io)?;
        if m.st_mode & nix::libc::S_IFMT != nix::libc::S_IFREG || m.st_uid != effective_uid() || m.st_nlink != 1 || m.st_mode & 0o022 != 0 { return Err(CoreError::PathEscapeRefused.into()); }
        let mut buf = Vec::new();
        File::from(fd).take(cap as u64 + 1).read_to_end(&mut buf)?;
        if buf.len() > cap { return Err(ShellError::from(CoreError::InvalidKnobValue).with_detail("launch.json exceeds 256 KiB host limit")); }
        Ok(buf)
    }
    pub fn read_launch_checked(&self, seat: &str, plugins: &curator_wire::PluginsConfig) -> ShellResult<(LaunchSpec, String)> {
        let bytes = self.read_regular_at("launch.json", MAX_LAUNCH_FILE_BYTES)?;
        let spec = LaunchSpec::parse_with_plugins(&bytes, plugins).map_err(|e| match e { WireError::InvalidKnobValue => ShellError::from(CoreError::InvalidKnobValue), other => other.into() })?;
        if spec.seat != seat { return Err(ShellError::from(CoreError::InvalidKnobValue).with_detail("launch seat mismatch")); }
        if spec.mode.as_deref() == Some("headless") && spec.interactive_delivery.as_deref().is_some_and(|s| !s.is_empty()) { return Err(ShellError::from(CoreError::InvalidKnobValue).with_detail("interactive_delivery applies only to interactive seats")); }
        if spec.workspaces.as_deref().unwrap_or_default().iter().any(|w| !w.starts_with('/')) { return Err(ShellError::from(CoreError::InvalidKnobValue).with_detail("workspaces entries must be absolute paths")); }
        Ok((spec, json_ccj::sha256_hex(&bytes)))
    }
    pub fn verify_launch_preimage(&self, expected_sha: &str) -> ShellResult<()> {
        let bytes = self.read_regular_at("launch.json", MAX_LAUNCH_FILE_BYTES).map_err(|_| CoreError::ConfigPreimageChanged)?;
        if json_ccj::sha256_hex(&bytes) != expected_sha { return Err(CoreError::ConfigPreimageChanged.into()); }
        Ok(())
    }
    pub fn lock_onboard(&self) -> ShellResult<Flock<File>> { acquire_lock_at(&self.fd, ".onboard.lock", CoreError::PathEscapeRefused) }
    pub fn lock_host_up(&self) -> ShellResult<Flock<File>> { acquire_lock_at(&self.fd, "up.lock", CoreError::PathEscapeRefused) }
}
fn check_regular_leaf(dir: &AdmittedSeatDir, name: &str) -> ShellResult<bool> {
    match fstatat(Some(dir.fd.as_raw_fd()), Path::new(name), AtFlags::AT_SYMLINK_NOFOLLOW) {
        Err(Errno::ENOENT) => Ok(false),
        Ok(m) if m.st_mode & nix::libc::S_IFMT == nix::libc::S_IFREG && m.st_uid == effective_uid() && m.st_nlink == 1 => Ok(true),
        Ok(_) => Err(CoreError::PathEscapeRefused.into()),
        Err(e) => Err(nix_io(e).into()),
    }
}
pub fn inspect_headless_plan_at(dir: &AdmittedSeatDir) -> ShellResult<HeadlessPlanState> {
    Ok(match (check_regular_leaf(dir, "plan.json")?, check_regular_leaf(dir, "run_lead.sh")?) {
        (true, _) => HeadlessPlanState::PresentRegular, (false, true) => HeadlessPlanState::RunnerOnlyRegular, (false, false) => HeadlessPlanState::Absent,
    })
}
pub fn posix_quote(s: &str) -> ShellResult<String> {
    if has_ascii_control(s) { return Err(CoreError::InvalidKnobValue.into()); }
    Ok(format!("'{}'", s.replace('\'', "'\\''")))
}
fn looks_secret_val(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    ["ghp_", "github_pat_", "sk-ant-", "sk-proj-", "akia", "asia", "xox", "bearer ", "-----begin", "aiza", "1//0", "eyj"].iter().any(|p| l.contains(p)) || l.starts_with("sk-")
}
fn safe_plan_env(operator_home: &Path) -> ShellResult<Vec<String>> {
    let home = operator_home.to_str().filter(|s| !s.is_empty() && !has_ascii_control(s)).ok_or(CoreError::InvalidKnobValue)?;
    let path = std::env::var("PATH").ok().map(|raw| {
        let j = raw.split(':').filter(|s| s.starts_with('/') && !has_ascii_control(s) && !s.contains("/.curator/host/sessions/") && !s.contains("/.curator/environments/")).collect::<Vec<_>>().join(":");
        if !j.is_empty() && j.len() <= 4096 && !looks_secret_val(&j) { j } else { "/usr/local/bin:/usr/bin:/bin".into() }
    }).unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into());
    let mut env = vec![format!("HOME={home}"), format!("PATH={path}")];
    for key in ["USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL"] {
        if let Ok(v) = std::env::var(key) && !v.is_empty() && v.len() <= 512 && !has_ascii_control(&v) && !looks_secret_val(&v) { env.push(format!("{key}={v}")); }
    }
    Ok(env)
}
pub fn render_headless_plan(
    curator_exe: &Path, operator_home: &Path, session_dir: &Path, spec: &LaunchSpec, profile: &str, canonical_cwd: &Path, effective_yolo: bool,
) -> ShellResult<(Vec<u8>, Vec<u8>)> {
    let harness = Harness::parse(&spec.harness).map_err(|_| WireError::UnsupportedHarness)?;
    let (print_flag, resume_clause) = match harness {
        Harness::Antigravity | Harness::ClaudeCode => {
            let r = match spec.resume.as_deref() {
                Some("last") => " --continue".to_owned(),
                None | Some("") | Some("new") => " --resume new".to_owned(),
                Some(id) if !id.starts_with('-') && id == id.trim() => format!(" --resume {}", posix_quote(id)?),
                Some(_) => return Err(CoreError::InvalidKnobValue.into()),
            };
            (if harness == Harness::Antigravity { "--print" } else { "-p" }, r)
        }
        Harness::Pi => {
            if spec.resume.as_deref().is_some_and(|r| !r.is_empty() && r != "new") { return Err(ShellError::from(CoreError::InvalidKnobValue).with_detail("pi headless runner does not support saved continue/resume selectors")); }
            if effective_yolo { return Err(ShellError::from(CoreError::InvalidKnobValue).with_detail("pi does not support yolo permission mode")); }
            ("--print", String::new())
        }
        _ => return Err(ShellError::from(WireError::UnsupportedHarness).with_detail("headless runner synthesis supports antigravity, claude_code, and pi; provide an explicit plan.json")),
    };
    let (exe, home, seat, prof, cwd) = (
        posix_quote(curator_exe.to_str().ok_or(CoreError::InvalidKnobValue)?)?, posix_quote(operator_home.to_str().ok_or(CoreError::InvalidKnobValue)?)?,
        posix_quote(&spec.seat)?, posix_quote(profile)?, posix_quote(canonical_cwd.to_str().ok_or(CoreError::InvalidKnobValue)?)?,
    );
    let script = format!(
        "#!/bin/bash\nset -u\nCURATOR={exe}\nOP_HOME={home}\nSEAT={seat}\nPROFILE={prof}\nWORKSPACE={cwd}\n\
         PAT='\"kind\":\"notice\"'\nREP='\"kind\":\"applied\"'\nprintf '%s\\n' '{{\"kind\":\"ready\"}}'\n\
         while IFS= read -r line; do\n  if [ -n \"$line\" ]; then\n    \
         if \"$CURATOR\" --home \"$OP_HOME\" run {} --seat \"$SEAT\" --once --profile \"$PROFILE\" --workspace \"$WORKSPACE\"{resume_clause} -- {print_flag} \"$line\" < /dev/null >/dev/null 2>&1; then\n      \
         printf '%s\\n' \"${{line/$PAT/$REP}}\"\n    else\n      exit 1\n    fi\n  fi\ndone\n", harness.canonical(),
    );
    let runner_arg = session_dir.join("run_lead.sh").to_str().filter(|s| !has_ascii_control(s)).ok_or(CoreError::InvalidKnobValue)?.to_owned();
    let cwd_str = canonical_cwd.to_str().filter(|s| !has_ascii_control(s)).ok_or(CoreError::InvalidKnobValue)?;
    let plan_bytes = json_ccj::canonical(&json!({"binary": "/bin/bash", "args": [runner_arg], "cwd": cwd_str, "env": safe_plan_env(operator_home)?}))?;
    if plan_bytes.len() > MAX_RUNNER_PLAN_BYTES { return Err(ShellError::from(CoreError::InvalidKnobValue).with_detail("generated plan.json exceeds 65536 byte host frame limit")); }
    Ok((script.into_bytes(), plan_bytes))
}
fn stage_temp_at(dir: &OwnedFd, prefix: &str, bytes: &[u8], mode: u32) -> ShellResult<String> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = format!(".{prefix}-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let mut f = File::from(openat(dir, name.as_str(), OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC, RMode::RUSR | RMode::WUSR).map_err(rx_io)?);
    let res = (|| -> io::Result<()> { f.write_all(bytes)?; fchmod(f.as_raw_fd(), NMode::from_bits_truncate(mode as _)).map_err(nix_io)?; f.sync_all() })();
    if let Err(err) = res { let _ = unlinkat(Some(dir.as_raw_fd()), name.as_str(), UnlinkatFlags::NoRemoveDir); return Err(err.into()); }
    Ok(name)
}
pub fn publish_headless_plan_at(dir: &AdmittedSeatDir, runner_bytes: &[u8], plan_bytes: &[u8], force: bool, fault_after_step: Option<u8>, before_commit: Option<&dyn Fn() -> ShellResult<()>>) -> ShellResult<&'static str> {
    let cur = inspect_headless_plan_at(dir)?;
    if !force && cur != HeadlessPlanState::Absent { return Err(CoreError::PublicationPreimageMismatch.into()); }
    let tmp_run = stage_temp_at(&dir.fd, "run_lead.tmp", runner_bytes, 0o700)?;
    let tmp_plan = match stage_temp_at(&dir.fd, "plan.tmp", plan_bytes, 0o600) {
        Ok(p) => p, Err(e) => { let _ = unlinkat(Some(dir.fd.as_raw_fd()), tmp_run.as_str(), UnlinkatFlags::NoRemoveDir); return Err(e); }
    };
    let map_nr = |e: rustix::io::Errno| -> ShellError { if matches!(e, rustix::io::Errno::EXIST | rustix::io::Errno::NOTEMPTY) { CoreError::PublicationPreimageMismatch.into() } else { rx_io(e).into() } };
    let (mut run_moved, mut plan_moved) = (false, false);
    let res = (|| -> ShellResult<()> {
        if let Some(check) = before_commit { check()?; }
        if force && cur == HeadlessPlanState::PresentRegular {
            unlinkat(Some(dir.fd.as_raw_fd()), "plan.json", UnlinkatFlags::NoRemoveDir).map_err(nix_io)?;
            fsync(dir.fd.as_raw_fd()).map_err(nix_io)?;
            if fault_after_step == Some(1) { return Err(io::Error::other("injected_fault_after_unlink").into()); }
        }
        if force { renameat(Some(dir.fd.as_raw_fd()), tmp_run.as_str(), Some(dir.fd.as_raw_fd()), "run_lead.sh").map_err(nix_io)?; }
        else { renameat_with(&dir.fd, tmp_run.as_str(), &dir.fd, "run_lead.sh", RenameFlags::NOREPLACE).map_err(map_nr)?; }
        run_moved = true; fsync(dir.fd.as_raw_fd()).map_err(nix_io)?;
        if fault_after_step == Some(2) { return Err(io::Error::other("injected_fault_after_runner").into()); }
        renameat_with(&dir.fd, tmp_plan.as_str(), &dir.fd, "plan.json", RenameFlags::NOREPLACE).map_err(map_nr)?;
        plan_moved = true; fsync(dir.fd.as_raw_fd()).map_err(nix_io)?;
        Ok(())
    })();
    if !run_moved { let _ = unlinkat(Some(dir.fd.as_raw_fd()), tmp_run.as_str(), UnlinkatFlags::NoRemoveDir); }
    if !plan_moved { let _ = unlinkat(Some(dir.fd.as_raw_fd()), tmp_plan.as_str(), UnlinkatFlags::NoRemoveDir); }
    res?;
    Ok(if cur == HeadlessPlanState::PresentRegular { "overwritten" } else { "created" })
}
