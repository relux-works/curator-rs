//! Profile closure resolution, content-addressed storage and journaled publication.
#![forbid(unsafe_code)]
use crate::{
    ShellError,
    config_store::{ConfigStore, EffectiveProfileConfig, LoadedConfig, SystemSignersWaiver},
    gitops::{self, ResolvedGitRef, SourcePolicyOutcome, VerifiedObjectProof}, homes,
    mcp_native::{self, McpBatch, McpBatchReport, McpPolicy, McpRow, McpServerSpec},
    providers::ProviderRunner,
};
use curator_core::{self as core, CoreError, Harness, ObservationKind, Posture, PublicationPhase, SkillRuntimeMode};
use curator_wire::{
    WireError,
    config::MachineConfig,
    context::{
        self, ContextLock, ContextManifest, ContextPackage, FileSelection, LockMember, Precedence,
        QuickValidateExit, SkillFile, SkillFilter, TransitiveSystemPolicy,
    },
    ident::{HarnessExt, ProfileId, RepoRelPath, SourceId},
    json_ccj::{self, sha256_hex, tree_hash},
    providers_wire::{HomePlanRequest, RuntimeCapabilities, RuntimeInterpreter, SkillMode, SkillRuntimeExecRequest, SkillRuntimeExecResponse},
    skill::{CommandDiag, CompiledDriver, ManifestSource, SkillCapabilities, SkillCommandKind, SkillInstallMode},
    skill::{SkillInterpreter, SkillRequirement, SkillRuntimeSpec},
    sshsig::{PublicKey, parse_public_key},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("core refusal: {0:?}")]
    Core(CoreError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("confirmation_required")]
    ConfirmationRequired,
    #[error("{0}")]
    Invalid(&'static str),
    #[error("{0}")]
    Detail(String),
    /// A provider/runner refusal or a site-specific refusal detail, kept with its stable code.
    #[error(transparent)]
    Shell(Box<ShellError>),
}
/// A core refusal carrying the detail of the one site that refused it.
pub(crate) fn refusal(error: CoreError, detail: impl Into<String>) -> ProfileError {
    ProfileError::Shell(Box::new(ShellError::from(error).with_detail(detail)))
}
fn shell(error: ShellError) -> ProfileError {
    ProfileError::Shell(Box::new(error))
}
impl From<CoreError> for ProfileError {
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}
impl From<serde_json::Error> for ProfileError {
    fn from(error: serde_json::Error) -> Self {
        Self::Wire(WireError::from(error))
    }
}

// Descriptors are owned `OwnedFd`s (zero `unsafe`), opened via rustix safe wrappers.
struct Descriptor(std::os::fd::OwnedFd);
impl Descriptor {
    fn raw(&self) -> std::os::fd::RawFd {
        std::os::fd::AsRawFd::as_raw_fd(&self.0)
    }
    fn sync(&self) -> Result<(), ProfileError> {
        nix::unistd::fsync(self.raw())?;
        Ok(())
    }
}
impl From<nix::errno::Errno> for ProfileError {
    fn from(error: nix::errno::Errno) -> Self {
        Self::Io(std::io::Error::from_raw_os_error(error as i32))
    }
}
impl From<rustix::io::Errno> for ProfileError {
    fn from(error: rustix::io::Errno) -> Self {
        Self::Io(std::io::Error::from(error))
    }
}
#[cfg(target_os = "macos")]
fn dir_open_flags() -> rustix::fs::OFlags {
    // Open directories for search/traversal (O_SEARCH = O_EXEC | O_DIRECTORY) rather
    // than O_RDONLY so ancestor directories denied `file-read-data` by macOS Seatbelt
    // SBPL (e.g. shared seat roots) can still be safely traversed via openat/fstatat
    // without enabling `readdir` on forbidden ancestors.
    rustix::fs::OFlags::from_bits_retain(nix::libc::O_SEARCH as _)
        | rustix::fs::OFlags::DIRECTORY
        | rustix::fs::OFlags::CLOEXEC
}
#[cfg(not(target_os = "macos"))]
fn dir_open_flags() -> rustix::fs::OFlags {
    rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC
}
fn directory(path: &Path, create: bool) -> Result<Descriptor, ProfileError> {
    directory_stop(path, create, None)?.ok_or(ProfileError::Invalid("directory"))
}
pub(crate) fn open_dir_fd(path: &Path, create: bool) -> Result<std::os::fd::OwnedFd, ProfileError> { directory(path, create).map(|d| d.0) }
fn directory_stop(path: &Path, create: bool, stop_ids: Option<&BTreeSet<FileId>>) -> Result<Option<Descriptor>, ProfileError> {
    use nix::{sys::stat::{Mode, fstat, fstatat, mkdirat}, unistd::Uid};
    use rustix::fs::{CWD, Mode as RMode, OFlags, openat};
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut dir = Descriptor(openat(CWD, "/", dir_open_flags(), RMode::empty())?);
    let mut owned = false;
    for component in absolute.components() {
        let part = match component {
            std::path::Component::RootDir | std::path::Component::CurDir => continue,
            std::path::Component::Normal(part) => Path::new(part),
            _ => return Err(CoreError::PathEscapeRefused.into()),
        };
        let mut flags = dir_open_flags() | OFlags::NOFOLLOW;
        let entry = fstatat(Some(dir.raw()), part, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW);
        match entry {
            // System-owned aliases such as /var and /tmp are trusted only above
            // the first operator-owned directory, never within a managed root.
            Ok(meta)
                if !owned
                    && meta.st_uid == 0
                    && meta.st_mode & nix::libc::S_IFMT == nix::libc::S_IFLNK =>
            {
                flags.remove(OFlags::NOFOLLOW);
            }
            Ok(meta) if meta.st_mode & nix::libc::S_IFMT == nix::libc::S_IFLNK => {
                return Err(CoreError::PathEscapeRefused.into());
            }
            Err(nix::errno::Errno::ENOENT) if create => {
                match mkdirat(Some(dir.raw()), part, Mode::from_bits_truncate(0o700)) {
                    Ok(()) => dir.sync()?,
                    Err(nix::errno::Errno::EEXIST) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            Err(e) => return Err(e.into()),
            _ => {}
        }
        let next = Descriptor(match openat(&dir.0, part, flags, RMode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::LOOP) => return Err(CoreError::PathEscapeRefused.into()),
            Err(rustix::io::Errno::NOTDIR)
                if fstatat(Some(dir.raw()), part, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW)
                    .is_ok_and(|m| m.st_mode & nix::libc::S_IFMT == nix::libc::S_IFLNK) =>
            {
                return Err(CoreError::PathEscapeRefused.into());
            }
            Err(e) => return Err(e.into()),
        });
        let meta = fstat(next.raw())?;
        if owned && meta.st_uid != Uid::effective().as_raw() {
            return Err(CoreError::PathEscapeRefused.into());
        }
        if stop_ids.is_some_and(|ids| ids.contains(&(meta.st_dev as u64, meta.st_ino))) {
            return Ok(None);
        }
        owned |= meta.st_uid == Uid::effective().as_raw();
        dir = next;
    }
    Ok(Some(dir))
}
pub(crate) fn private_dir(path: &Path) -> Result<(), ProfileError> {
    let dir = directory(path, true)?;
    if nix::sys::stat::fstat(dir.raw())?.st_uid != nix::unistd::Uid::effective().as_raw() {
        return Err(CoreError::PathEscapeRefused.into());
    }
    nix::sys::stat::fchmod(dir.raw(), nix::sys::stat::Mode::from_bits_truncate(0o700))?;
    Ok(())
}
pub(crate) fn sync_dir(path: &Path) -> Result<(), ProfileError> {
    directory(path, false)?.sync()
}
pub(crate) fn reject_symlinks(path: &Path) -> Result<(), ProfileError> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    let dir = match directory(parent, false) {
        Ok(dir) => dir,
        Err(ProfileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let name = path.file_name().ok_or(ProfileError::Invalid("file name"))?;
    match nix::sys::stat::fstatat(
        Some(dir.raw()),
        Path::new(name),
        nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
    ) {
        Ok(meta)
            if meta.st_mode & nix::libc::S_IFMT == nix::libc::S_IFLNK
                || meta.st_uid != nix::unistd::Uid::effective().as_raw() =>
        {
            Err(CoreError::PathEscapeRefused.into())
        }
        Ok(_) | Err(nix::errno::Errno::ENOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}
pub(crate) fn open_regular(path: &Path, create: bool) -> Result<File, ProfileError> {
    use rustix::fs::{Mode, OFlags, openat};
    let parent = path.parent().ok_or(ProfileError::Invalid("file parent"))?;
    let dir = directory(parent, create)?;
    let name = path.file_name().ok_or(ProfileError::Invalid("file name"))?;
    let flags = if create { OFlags::RDWR | OFlags::CREATE } else { OFlags::RDONLY }
        | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let mut attempts = 0u8;
    let fd = loop {
        match openat(&dir.0, name, flags, Mode::RUSR | Mode::WUSR) {
            // Darwin/APFS can return spurious ENOENT when two threads race O_CREAT|O_NOFOLLOW.
            Err(rustix::io::Errno::NOENT) if create && attempts < 4 => {
                attempts += 1;
                std::thread::yield_now();
            }
            other => break Descriptor(other?),
        }
    };
    let meta = nix::sys::stat::fstat(fd.raw())?;
    if meta.st_mode & nix::libc::S_IFMT != nix::libc::S_IFREG
        || meta.st_uid != nix::unistd::Uid::effective().as_raw()
        || meta.st_nlink != 1
    {
        return Err(CoreError::PathEscapeRefused.into());
    }
    Ok(File::from(fd.0))
}
enum ManagedRead {
    Present(Vec<u8>, String),
    Absent,
    Untrusted,
    Unavailable,
}
impl ManagedRead {
    fn kind(&self) -> ObservationKind {
        match self {
            Self::Present(_, _) => ObservationKind::Present,
            Self::Absent => ObservationKind::Absent,
            Self::Untrusted | Self::Unavailable => ObservationKind::Unavailable,
        }
    }
}
fn read_managed_observation(path: &Path, limit: u64) -> ManagedRead {
    use std::os::unix::fs::MetadataExt;
    let file = match open_regular(path, false) {
        Ok(file) => file,
        Err(ProfileError::Io(ref err))
            if err.kind() == std::io::ErrorKind::NotFound
                || err.raw_os_error() == Some(nix::libc::ENOENT) =>
        {
            return ManagedRead::Absent;
        }
        Err(ProfileError::Core(CoreError::PathEscapeRefused)) => return ManagedRead::Untrusted,
        Err(ProfileError::Io(ref err)) if err.raw_os_error() == Some(nix::libc::ELOOP) => {
            return ManagedRead::Untrusted;
        }
        Err(_) => return ManagedRead::Unavailable,
    };
    let Ok(meta) = file.metadata() else { return ManagedRead::Unavailable; };
    let mut bytes = Vec::new();
    if file.take(limit.saturating_add(1)).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > limit {
        return ManagedRead::Unavailable;
    }
    let id = format!("{}:{}:{}", sha256_hex(&bytes), meta.dev(), meta.ino());
    ManagedRead::Present(bytes, id)
}
pub(crate) fn read_file(path: &Path) -> Result<Vec<u8>, ProfileError> {
    let mut bytes = Vec::new();
    open_regular(path, false)?
        .take(64 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 64 * 1024 * 1024 {
        return Err(ProfileError::Invalid("file budget"));
    }
    Ok(bytes)
}
/// Descriptor-anchored classification of one managed path without following a final symlink.
pub type FileId = (u64, u64);
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagedEntry { Absent, Dir, File, Symlink(PathBuf) }
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagedFileRead { SkippedAncestor, Redacted { len: u64, mode: u32 }, Bytes { raw: Vec<u8>, mode: u32, id: FileId } }
pub fn inspect_managed_entry(path: &Path, allow_link: bool, skip_ids: Option<&BTreeSet<FileId>>) -> Result<(ManagedEntry, Option<FileId>), ProfileError> {
    let Some(name) = path.file_name() else {
        return match directory_stop(path, false, skip_ids) {
            Ok(Some(d)) => { let m = nix::sys::stat::fstat(d.raw())?; Ok((ManagedEntry::Dir, Some((m.st_dev as u64, m.st_ino)))) }
            Ok(None) => Ok((ManagedEntry::Absent, None)),
            Err(ProfileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok((ManagedEntry::Absent, None)),
            Err(e) => Err(e),
        };
    };
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let dir = match directory_stop(parent, false, skip_ids) { Ok(Some(d)) => d, Ok(None) => return Ok((ManagedEntry::Absent, None)), Err(ProfileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok((ManagedEntry::Absent, None)), Err(e) => return Err(e) };
    let meta = match nix::sys::stat::fstatat(Some(dir.raw()), Path::new(name), nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW) { Ok(m) => m, Err(nix::errno::Errno::ENOENT) => return Ok((ManagedEntry::Absent, None)), Err(e) => return Err(e.into()) };
    if meta.st_uid != nix::unistd::Uid::effective().as_raw() { return Err(CoreError::PathEscapeRefused.into()); }
    let id = Some((meta.st_dev as u64, meta.st_ino));
    match meta.st_mode & nix::libc::S_IFMT {
        nix::libc::S_IFLNK if allow_link => Ok((ManagedEntry::Symlink(PathBuf::from(nix::fcntl::readlinkat(Some(dir.raw()), Path::new(name))?)), id)),
        nix::libc::S_IFDIR => Ok((ManagedEntry::Dir, id)), nix::libc::S_IFREG => Ok((ManagedEntry::File, id)), _ => Err(CoreError::PathEscapeRefused.into()),
    }
}
pub fn read_managed_file_checked(path: &Path, max_bytes: u64, skip_ids: &BTreeSet<FileId>, redact_self: bool) -> Result<ManagedFileRead, ProfileError> {
    use rustix::fs::{Mode, OFlags, openat};
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let Some(dir) = directory_stop(parent, false, Some(skip_ids))? else { return Ok(ManagedFileRead::SkippedAncestor); };
    let name = path.file_name().ok_or(ProfileError::Invalid("file name"))?;
    let fd = match openat(&dir.0, name, OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK, Mode::empty()) {
        Ok(f) => Descriptor(f), Err(rustix::io::Errno::LOOP) => return Err(CoreError::PathEscapeRefused.into()), Err(e) => return Err(e.into()),
    };
    let meta = nix::sys::stat::fstat(fd.raw())?;
    if meta.st_mode & nix::libc::S_IFMT != nix::libc::S_IFREG || meta.st_uid != nix::unistd::Uid::effective().as_raw() || meta.st_nlink != 1 { return Err(CoreError::PathEscapeRefused.into()); }
    let len = u64::try_from(meta.st_size).map_err(|_| ProfileError::Invalid("file size"))?;
    if len > max_bytes { return Err(CoreError::ClosureBudgetExceeded.into()); }
    let (mode, id) = ((meta.st_mode & 0o7777) as u32, (meta.st_dev as u64, meta.st_ino));
    if redact_self || skip_ids.contains(&id) { return Ok(ManagedFileRead::Redacted { len, mode }); }
    let mut bytes = Vec::new();
    File::from(fd.0).take(max_bytes.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes { return Err(CoreError::ClosureBudgetExceeded.into()); }
    Ok(ManagedFileRead::Bytes { raw: bytes, mode, id })
}
fn open_dir_nofollow(dir: &impl std::os::fd::AsFd, dir_raw: std::os::fd::RawFd, name: &std::ffi::OsStr, allow_absent: bool) -> Result<Option<std::os::fd::OwnedFd>, ProfileError> {
    use rustix::fs::{Mode, OFlags, openat};
    match openat(dir, name, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW, Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(rustix::io::Errno::NOENT) if allow_absent => Ok(None),
        Err(rustix::io::Errno::LOOP) => Err(CoreError::PathEscapeRefused.into()),
        Err(rustix::io::Errno::NOTDIR) if nix::sys::stat::fstatat(Some(dir_raw), Path::new(name), nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW).is_ok_and(|m| m.st_mode & nix::libc::S_IFMT == nix::libc::S_IFLNK) => Err(CoreError::PathEscapeRefused.into()),
        Err(rustix::io::Errno::NOTDIR) => Err(ProfileError::Invalid("expected directory")),
        Err(e) => Err(e.into()),
    }
}
pub fn read_managed_dir_names(path: &Path, max_entries: usize, skip_ids: &BTreeSet<FileId>) -> Result<Option<Vec<std::ffi::OsString>>, ProfileError> {
    use std::os::{fd::AsRawFd, unix::ffi::OsStringExt};
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let Some(pdir) = directory_stop(parent, false, Some(skip_ids))? else { return Ok(None); };
    let name = path.file_name().ok_or(ProfileError::Invalid("dir name"))?;
    let Some(fd) = open_dir_nofollow(&pdir.0, pdir.raw(), name, false)? else { return Ok(None); };
    let meta = nix::sys::stat::fstat(fd.as_raw_fd())?;
    if meta.st_uid != nix::unistd::Uid::effective().as_raw() { return Err(CoreError::PathEscapeRefused.into()); }
    if skip_ids.contains(&(meta.st_dev as u64, meta.st_ino)) { return Ok(None); }
    let mut names = Vec::new();
    for entry in nix::dir::Dir::from(fd)?.iter() {
        let raw = entry?.file_name().to_bytes().to_vec();
        if raw != b"." && raw != b".." { if names.len() >= max_entries { return Err(CoreError::ClosureBudgetExceeded.into()); } names.push(std::ffi::OsString::from_vec(raw)); }
    }
    names.sort(); Ok(Some(names))
}
/// Strictly validate `$CODEX_HOME/skills/.system` on a pinned `openat(..., O_NOFOLLOW)` chain.
pub fn validate_codex_vendor_skills_dir(path: &Path, allow_absent: bool) -> Result<(), ProfileError> {
    use nix::{fcntl::AtFlags, sys::stat::{fstat, fstatat}, unistd::Uid};
    use std::os::{fd::AsRawFd, unix::ffi::{OsStrExt, OsStringExt}};
    fn walk(fd: std::os::fd::OwnedFd, uid: u32, entries: &mut usize, depth: u32) -> Result<(), ProfileError> {
        if depth > 64 { return Err(CoreError::PathDepthExceeded.into()); }
        let meta = fstat(fd.as_raw_fd())?;
        if meta.st_mode & nix::libc::S_IFMT != nix::libc::S_IFDIR || meta.st_uid != uid || meta.st_mode & 0o022 != 0 { return Err(CoreError::PathEscapeRefused.into()); }
        let (dir_fd, mut subdirs) = (fd.try_clone()?, Vec::new());
        let dir_raw = dir_fd.as_raw_fd();
        for item in nix::dir::Dir::from(fd)?.iter() {
            let raw = item?.file_name().to_bytes().to_vec();
            if raw == b"." || raw == b".." { continue; }
            if raw.contains(&b'/') || raw.contains(&b'\\') || raw.contains(&0) { return Err(CoreError::PathInvalidComponent.into()); }
            *entries += 1; if *entries > 16_384 { return Err(CoreError::ClosureBudgetExceeded.into()); }
            let m = fstatat(Some(dir_raw), Path::new(<std::ffi::OsStr as OsStrExt>::from_bytes(&raw)), AtFlags::AT_SYMLINK_NOFOLLOW)?;
            if m.st_uid != uid || m.st_mode & 0o022 != 0 { return Err(CoreError::PathEscapeRefused.into()); }
            match m.st_mode & nix::libc::S_IFMT {
                nix::libc::S_IFLNK => return Err(CoreError::PathEscapeRefused.into()),
                nix::libc::S_IFREG if m.st_nlink != 1 => return Err(CoreError::PathEscapeRefused.into()),
                nix::libc::S_IFREG => {}
                nix::libc::S_IFDIR => subdirs.push(std::ffi::OsString::from_vec(raw)),
                _ => return Err(ProfileError::Invalid("special file refused")),
            }
        }
        for sub in subdirs { if let Some(child) = open_dir_nofollow(&dir_fd, dir_raw, sub.as_os_str(), false)? { walk(child, uid, entries, depth + 1)?; } }
        Ok(())
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let pdir = match directory(parent, false) { Ok(d) => d, Err(ProfileError::Io(e)) if allow_absent && e.kind() == std::io::ErrorKind::NotFound => return Ok(()), Err(e) => return Err(e) };
    let Some(fd) = open_dir_nofollow(&pdir.0, pdir.raw(), path.file_name().ok_or(ProfileError::Invalid("vendor skills dir"))?, allow_absent)? else { return Ok(()); };
    walk(fd, Uid::effective().as_raw(), &mut 0, 0)
}
pub struct ResolvedInstallSource { pub name: String, repo: PathBuf, commit: String, object: String, expected_tag: Option<String>, proof: Option<VerifiedObjectProof>, source: String, source_id: String, ref_spec: String, directory: String, policy_key: String }
fn install_policy_key(policy: &EffectiveProfileConfig, source: &SourceId, raw: &str) -> Result<String, ProfileError> {
    let (posture, allowed, explicit, explicit_empty, signers) = source_allow_and_signers(policy.config(), source)?;
    let required = core::evaluate_require_signers(posture, explicit.is_some(), explicit.unwrap_or(false), policy.waiver().is_active())?;
    let path_ok = gitops::is_local_source(raw) && matches!(posture, Posture::Permissive) && allowed && !required && signers.is_empty() && !explicit_empty;
    let fps: Vec<String> = signers.iter().map(|k| k.fingerprint()).collect();
    Ok(sha256_hex(format!("{posture:?}|{allowed}|{required}|{explicit_empty}|{}|{path_ok}|{}", policy.waiver().is_active(), fps.join("\0")).as_bytes()))
}
pub fn preview_resolve_install_source(cache_home: &Path, source: &str, source_id: &SourceId, directory: &str, ref_spec: &str, config: &MachineConfig) -> Result<ResolvedInstallSource, ProfileError> {
    preview_resolve_install_source_effective(cache_home, source, source_id, directory, ref_spec, &EffectiveProfileConfig::unwaived(config.clone()))
}
pub fn preview_resolve_install_source_effective(cache_home: &Path, source: &str, source_id: &SourceId, directory: &str, ref_spec: &str, policy: &EffectiveProfileConfig) -> Result<ResolvedInstallSource, ProfileError> {
    policy.verify_fresh().map_err(unwrap_shell_error)?;
    let policy_key = install_policy_key(policy, source_id, source)?;
    let (repo, commit, object, expected_tag, proof) = if gitops::is_local_source(source) && path_admitted(policy, source_id, source)? {
        (fs::canonicalize(source)?, String::new(), String::new(), None, None)
    } else {
        let (repo, res, proof) = open_source(cache_home, source, source_id, ref_spec, policy)?;
        (repo, res.commit, res.object, res.expected_tag, proof)
    };
    let manifest_bytes = if commit.is_empty() {
        if !directory.is_empty() { RepoRelPath::parse(directory)?; }
        path_tree(&repo.join(directory))?.remove("agent-context.json").ok_or(ProfileError::Invalid("agent-context.json missing"))?
    } else { gitops::extract_tree_files(&repo, &commit, directory)?.into_iter().find(|(p, _)| p.as_str() == "agent-context.json").map(|(_, b)| b).ok_or(ProfileError::Invalid("agent-context.json missing"))? };
    let name = ContextManifest::parse(&manifest_bytes)?.raw().get("name").and_then(Value::as_str).ok_or(ProfileError::Invalid("context manifest name"))?.to_owned();
    ProfileId::parse(&name)?;
    Ok(ResolvedInstallSource { name, repo, commit, object, expected_tag, proof, source: source.to_owned(), source_id: source_id.as_str().to_owned(), ref_spec: ref_spec.to_owned(), directory: directory.to_owned(), policy_key })
}
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), ProfileError> {
    atomic_write_with_sync(path, bytes, Descriptor::sync)
}
fn atomic_write_with_sync(
    path: &Path, bytes: &[u8], sync_parent: impl FnOnce(&Descriptor) -> Result<(), ProfileError>,
) -> Result<(), ProfileError> {
    use nix::{fcntl::renameat, unistd::{UnlinkatFlags, unlinkat}};
    use rustix::fs::{Mode, OFlags, openat};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().ok_or(ProfileError::Invalid("file parent"))?;
    let dir = directory(parent, true)?;
    let name = Path::new(path.file_name().ok_or(ProfileError::Invalid("file name"))?);
    reject_symlinks(path)?;
    let temporary = format!(".write-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let mut file = File::from(openat(
        &dir.0,
        temporary.as_str(),
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
    )?);
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        renameat(Some(dir.raw()), temporary.as_str(), Some(dir.raw()), name)?;
        sync_parent(&dir)
    })();
    if result.is_err() {
        let _ = unlinkat(Some(dir.raw()), temporary.as_str(), UnlinkatFlags::NoRemoveDir);
    }
    result
}
pub(crate) fn durable_rename(source: &Path, target: &Path) -> Result<(), ProfileError> {
    reject_symlinks(source)?;
    reject_symlinks(target)?;
    rename_at(source, target)
}
/// A credential passthrough link moves as itself: `renameat` never follows the final component
/// and [`directory`] refuses links in every parent.
fn rename_entry(source: &Path, target: &Path, link: bool) -> Result<(), ProfileError> {
    if link { rename_at(source, target) } else { durable_rename(source, target) }
}
fn remove_entry(path: &Path) -> Result<(), ProfileError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_dir() => Ok(fs::remove_dir_all(path)?),
        Ok(_) => Ok(fs::remove_file(path)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}
/// Atomic kernel no-replace move (`renameatx_np(RENAME_EXCL)` on Apple, `renameat2(RENAME_NOREPLACE)`
/// on Linux gnu/musl) for files, symlinks, and directories. Never follows final symlinks.
fn rename_entry_noreplace(source: &Path, target: &Path, link: bool) -> Result<(), ProfileError> {
    if !link { reject_symlinks(source)?; reject_symlinks(target)?; }
    let from = directory(source.parent().ok_or(ProfileError::Invalid("rename parent"))?, false)?;
    let to = directory(target.parent().ok_or(ProfileError::Invalid("rename parent"))?, true)?;
    let src_name = source.file_name().ok_or(ProfileError::Invalid("rename name"))?;
    let dst_name = target.file_name().ok_or(ProfileError::Invalid("rename name"))?;
    match rustix::fs::renameat_with(&from.0, src_name, &to.0, dst_name, rustix::fs::RenameFlags::NOREPLACE) {
        Ok(()) => { from.sync()?; to.sync() }
        Err(rustix::io::Errno::EXIST | rustix::io::Errno::NOTEMPTY) => Err(CoreError::PublicationPreimageMismatch.into()),
        Err(err) => Err(std::io::Error::from(err).into()),
    }
}
/// Presence without following a final link (a dangling passthrough link is present).
fn present(path: &Path, link: bool) -> Result<bool, ProfileError> {
    if link {
        return match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        };
    }
    Ok(path.try_exists()?)
}
fn rename_at(source: &Path, target: &Path) -> Result<(), ProfileError> {
    let from = directory(source.parent().ok_or(ProfileError::Invalid("rename parent"))?, false)?;
    let to = directory(target.parent().ok_or(ProfileError::Invalid("rename parent"))?, true)?;
    nix::fcntl::renameat(
        Some(from.raw()),
        Path::new(source.file_name().ok_or(ProfileError::Invalid("rename name"))?),
        Some(to.raw()),
        Path::new(target.file_name().ok_or(ProfileError::Invalid("rename name"))?),
    )?;
    from.sync()?;
    to.sync()
}
#[derive(Debug, Clone)]
pub struct InstallRequest {
    pub name: String,
    pub source: String,
    /// Local repositories require the configured signing authority for this identity.
    pub source_id: String,
    /// `refs/tags/*`, `refs/heads/*`, a full object id, or `range:<semver>`/`range:latest`
    /// (`gitops::RANGE_PREFIX`), re-resolved on every sync. Ignored by an unsigned permissive
    /// local path install, which pins `state_sha256` instead.
    pub ref_spec: String,
    pub directory: String,
    pub config: MachineConfig,
    pub enabled_mask: u32,
}
#[derive(Debug, Clone)]
pub struct InstallReport {
    pub name: String,
    pub lock: ContextLock,
    pub lock_sha256: String,
    pub emitted_order: Vec<String>,
    /// Declared skill commands, reported and never installed (`HW-SKILL-002`).
    pub skill_commands: Vec<CommandDiag>,
    /// `context_system_module_dropped` diagnostics under `transitive_system_modules: drop`.
    pub warnings: Vec<String>,
    /// Built-in native MCP rows of the admitted stdio `requires.mcp` servers (`HW-PARITY-005`).
    pub mcp: Vec<McpRow>,
}
/// `profile mcp` actions over an installed profile's locked `mcp` members.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpAction {
    Status,
    Install,
    Repair,
}
/// `curator skill exec` inputs. None of them carries authority (`HW-CORE-011`): the script,
/// its digest, interpreter and capabilities all come from the installed lock's pinned commit.
#[derive(Debug, Clone, Default)]
pub struct SkillExecInput {
    pub profile: String,
    pub skill: String,
    pub command: String,
    pub project_root: String,
    pub cwd: String,
    pub timeout_seconds: u32,
    pub max_output_bytes: u32,
    pub env: BTreeMap<String, String>,
    pub args: Vec<String>,
}
#[derive(Debug, Clone)]
pub struct SavedInstallInputs {
    pub source: String,
    pub source_id: String,
    pub ref_spec: String,
    pub directory: String,
}
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRequirement {
    #[serde(default)]
    range: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    revision: String,
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyProfileSource {
    kind: String,
    #[serde(default)]
    git: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    directory: String,
    #[serde(default)]
    requirement: LegacyRequirement,
    #[serde(default)]
    #[allow(dead_code)]
    imported_from_native: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    name: String,
    source: String,
    source_id: String,
    ref_spec: String,
    directory: String,
    enabled_mask: u32,
    lock_sha256: String,
    stores: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    objects: BTreeMap<String, (String, Option<String>)>,
}
#[derive(Debug, Clone)]
pub struct ProfileStatus {
    pub name: String,
    pub lock_sha256: String,
    pub homes: homes::HomeMaterializeReport,
}
#[derive(Debug, Clone)]
pub struct ProfileManager {
    pub home: PathBuf,
    /// Source of the opt-in `providers.skill_runtime` decision; without one every skill is inert.
    pub store: Option<ConfigStore>,
    /// Operator home holding the native harness directories (credential passthrough and seed
    /// sources); defaults to the parent of `home`, so a temporary manager never reads `$HOME`.
    pub native_home: Option<PathBuf>,
}
struct Member {
    lock: LockMember,
    files: BTreeMap<String, Vec<u8>>,
    manifest: Value,
    object: Option<(String, Option<String>)>,
}
struct Closure<'a> {
    request: &'a InstallRequest,
    policy: &'a EffectiveProfileConfig,
    store: Option<&'a ConfigStore>,
    loaded: Option<&'a LoadedConfig>,
    ids: context::StringInterner,
    root_pin: (u64, u64),
    pins: BTreeMap<u64, u64>,
    members: BTreeMap<String, Member>,
    active: BTreeSet<String>,
    edges: u32,
    weights: Value,
    /// Explicit `requires.contexts.<name>.weight` per member key, with its requirer; the raw value
    /// is range-checked by `weigh`.
    edge_weights: BTreeMap<String, Vec<(String, Value)>>,
    diags: Vec<CommandDiag>,
}
fn value_string<'a>(v: &'a Value, key: &str, context: &str) -> Result<&'a str, ProfileError> {
    v.get(key).and_then(Value::as_str).ok_or_else(|| {
        ProfileError::Detail(format!(
            "missing required string field '{key}' in {context}"
        ))
    })
}
fn selection(value: &Value) -> Result<FileSelection, ProfileError> {
    let filter = value.get("files").cloned().unwrap_or_else(|| {
        json!({
            "include": value.get("include").cloned().unwrap_or(json!([])),
            "exclude": value.get("exclude").cloned().unwrap_or(json!([]))
        })
    });
    Ok(json_ccj::decode(&json_ccj::canonical(&filter)?)?)
}
fn config_posture(config: &MachineConfig) -> Result<Posture, ProfileError> {
    posture_value(config.raw(), config.0.schema_version())
}
fn posture_value(raw: &Value, schema: u16) -> Result<Posture, ProfileError> {
    match raw.get("security_posture") {
        Some(Value::String(value)) if value == "hardened" => Ok(Posture::Hardened),
        Some(Value::String(value)) if value == "permissive" => Ok(Posture::Permissive),
        None if schema < 2 => Ok(Posture::Permissive),
        None => Ok(Posture::Hardened),
        _ => Err(ProfileError::Invalid("unknown effective security posture")),
    }
}
fn unwrap_shell_error(error: ShellError) -> ProfileError {
    match error {
        ShellError::Core(core_err) => ProfileError::Core(core_err),
        other => ProfileError::Shell(Box::new(other)),
    }
}
/// Merge an already authenticated system policy. Filesystem callers must establish
/// its ownership before calling this pure helper.
pub fn merge_profile_config(
    user: &MachineConfig,
    system: Option<&curator_wire::config::SystemConfig>,
) -> Result<MachineConfig, ProfileError> {
    let empty = json!({});
    let sys_raw = system.map_or(&empty, curator_wire::config::SystemConfig::raw);
    let locks: Vec<String> = sys_raw
        .get("locked")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    crate::config_store::merged(user.raw(), sys_raw, &locks).map_err(unwrap_shell_error)
}
struct SourceVerificationPolicy {
    posture: Posture, allowed: bool, require_signers: bool, waiver: SystemSignersWaiver, signers: Vec<PublicKey>,
}
impl SourceVerificationPolicy {
    fn verifying(&self) -> bool { self.require_signers || (matches!(self.posture, Posture::Hardened) && !self.waiver.is_active()) }
}
type SourceAllowSigners = (Posture, bool, Option<bool>, bool, Vec<PublicKey>);
fn source_allow_and_signers(config: &MachineConfig, source: &SourceId) -> Result<SourceAllowSigners, ProfileError> {
    let raw = config.raw();
    let posture = config_posture(config)?;
    let allowed = match raw.get("allowed_sources").and_then(Value::as_array) {
        Some(items) if !items.is_empty() => items.iter().filter_map(Value::as_str).any(|prefix| source.matches_prefix(prefix)),
        _ => matches!(posture, Posture::Permissive),
    };
    let env = raw.get("environments").unwrap_or(&Value::Null);
    let explicit = env.get("require_source_signers").and_then(Value::as_bool);
    let (mut explicit_empty, mut keys) = (false, Vec::new());
    if let Some(signers) = crate::config_store::source_signers_entry(raw, source.as_str()).and_then(|(_, v)| v.as_array()) {
        if signers.is_empty() { explicit_empty = true; }
        for signer in signers {
            if signer.get("type").and_then(Value::as_str) != Some("ssh") { return Err(CoreError::SignerAlgUnsupported.into()); }
            keys.push(parse_public_key(value_string(signer, "key", "environments.source_signers")?)?);
        }
    }
    Ok((posture, allowed, explicit, explicit_empty, keys))
}
fn source_verification_policy(policy: &EffectiveProfileConfig, source: &SourceId, raw: &str) -> Result<SourceVerificationPolicy, ProfileError> {
    let (posture, allowed, explicit, explicit_empty, signers) = source_allow_and_signers(policy.config(), source)?;
    let waiver = policy.waiver();
    let required = core::evaluate_require_signers(posture, explicit.is_some(), explicit.unwrap_or(false), waiver.is_active())?;
    if !allowed { return Err(CoreError::SourceNotAllowed.into()); }
    let local = gitops::is_local_source(raw);
    let require_signers = required || (local && !waiver.is_active()) || !signers.is_empty() || explicit_empty;
    Ok(SourceVerificationPolicy { posture, allowed, require_signers, waiver, signers })
}
fn evaluate_selected_member_object(
    repo: &Path, commit: &str, rec_obj: Option<&(String, Option<String>)>, legacy_refs: &[&str], pol: &SourceVerificationPolicy,
) -> Result<gitops::SourceTrustReceipt, ProfileError> {
    if let Some((oid, exp_tag)) = rec_obj {
        let mut res = gitops::resolve_commit(repo, oid)?;
        res.expected_tag = exp_tag.clone();
        if res.commit != commit { return Err(CoreError::TagCommitBindingMismatch.into()); }
        return gitops::verify_git_object_trust_with_waiver(repo, &res, pol.posture, pol.allowed, pol.require_signers, pol.waiver, &pol.signers);
    }
    let c_res = gitops::resolve_commit(repo, commit)?;
    let first = gitops::verify_git_object_trust_with_waiver(repo, &c_res, pol.posture, pol.allowed, pol.require_signers, pol.waiver, &pol.signers);
    if matches!(&first, Ok(r) if r.outcome == SourcePolicyOutcome::Verified) { return first; }
    for r in legacy_refs {
        if let Ok(alt) = gitops::resolve_reference(repo, r) && alt.commit == commit && alt.object != c_res.object {
            let second = gitops::verify_git_object_trust_with_waiver(repo, &alt, pol.posture, pol.allowed, pol.require_signers, pol.waiver, &pol.signers);
            if matches!(&second, Ok(r) if r.outcome == SourcePolicyOutcome::Verified) { return second; }
            if first.is_err() && second.is_ok() { return second; }
        }
    }
    first
}
/// Use the same canonical identity for fresh installs and saved CLI sources.
pub fn source_identity(source: &str) -> Result<(String, SourceId), ProfileError> {
    if gitops::is_local_source(source) {
        let path = fs::canonicalize(source)?;
        let source = path.to_str().ok_or(WireError::InvalidKnobValue)?.to_owned();
        let name = path.file_name().and_then(|n| n.to_str()).filter(|n| ProfileId::parse(n).is_ok()).unwrap_or("local");
        let id = SourceId::parse(&format!("local.invalid/{}/{name}", sha256_hex(source.as_bytes())))?;
        return Ok((source, id));
    }
    let id = SourceId::parse(source)?;
    if id.as_str().starts_with("local.invalid/") { return Err(WireError::InvalidSourceIdentity.into()); }
    Ok((source.into(), id))
}
fn open_source(home: &Path, raw: &str, source: &SourceId, reference: &str, policy: &EffectiveProfileConfig) -> Result<(PathBuf, ResolvedGitRef, Option<VerifiedObjectProof>), ProfileError> {
    let pol = source_verification_policy(policy, source, raw)?;
    if (!gitops::is_local_source(raw) || !gitops::is_local_git_repo(raw)) && pol.verifying() && pol.signers.is_empty() {
        return Err(CoreError::SourceSignersMissing.into());
    }
    let repo = gitops::fetch_or_open_repo(&gitops::repo_cache_dir(home, source), raw, source)?;
    gitops::verify_cached_origin(&repo, source)?;
    let resolved = gitops::resolve_reference(&repo, reference)?;
    let receipt = gitops::verify_git_object_trust_with_waiver(&repo, &resolved, pol.posture, pol.allowed, pol.require_signers, pol.waiver, &pol.signers)?;
    Ok((repo, resolved, receipt.into_proof()))
}
fn path_admitted(policy: &EffectiveProfileConfig, source: &SourceId, raw: &str) -> Result<bool, ProfileError> {
    let (posture, allowed, explicit, explicit_empty, signers) = source_allow_and_signers(policy.config(), source)?;
    let required = core::evaluate_require_signers(posture, explicit.is_some(), explicit.unwrap_or(false), policy.waiver().is_active())?;
    if !allowed { return Err(CoreError::SourceNotAllowed.into()); }
    if matches!(posture, Posture::Permissive) && !required && signers.is_empty() && !explicit_empty { return Ok(true); }
    if !raw.is_empty() && gitops::is_local_source(raw) && !gitops::is_local_git_repo(raw) && matches!(posture, Posture::Hardened) {
        return Err(CoreError::HardenedFloorViolation.into());
    }
    Ok(false)
}
/// The working tree of an unsigned path package. `.git` is never content; links, special files,
/// depth and size overflow refuse like any managed surface.
fn path_tree(root: &Path) -> Result<BTreeMap<String, Vec<u8>>, ProfileError> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>, total: &mut usize, depth: u32) -> Result<(), ProfileError> {
        if depth > 64 {
            return Err(CoreError::PathDepthExceeded.into());
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let (path, kind) = (entry.path(), entry.file_type()?);
            if entry.file_name() == ".git" {
                continue;
            } else if kind.is_dir() {
                walk(root, &path, out, total, depth + 1)?;
            } else if kind.is_file() {
                let relative = path.strip_prefix(root).map_err(|_| ProfileError::Invalid("path package"))?;
                let relative = relative.to_str().ok_or(ProfileError::Invalid("path package UTF-8"))?;
                RepoRelPath::parse(relative)?;
                let bytes = read_file(&path)?;
                *total = total.saturating_add(bytes.len());
                if out.len() >= 16384 || *total > 64 * 1024 * 1024 {
                    return Err(CoreError::ClosureBudgetExceeded.into());
                }
                out.insert(relative.to_owned(), bytes);
            } else {
                return Err(CoreError::PathEscapeRefused.into());
            }
        }
        Ok(())
    }
    let mut files = BTreeMap::new();
    walk(root, root, &mut files, &mut 0, 0)?;
    Ok(files)
}
/// One requirement selector: exact `revision`, `refs/tags/*` `tag`, or a SemVer `range`.
fn declared_reference(declaration: &Value) -> Result<Option<String>, ProfileError> {
    context::parse_declared_selector(declaration)
        .map(|(_, reference)| reference)
        .map_err(|msg| {
            if msg == "invalid semver range" {
                refusal(CoreError::InvalidKnobValue, msg)
            } else {
                ProfileError::Invalid(msg)
            }
        })
}
/// One class character (Go `getEsc`): `\c`, or any character except an unescaped `-` or `]`.
fn class_char(p: &[char]) -> Option<(char, &[char])> {
    match p.split_first()? {
        ('\\', rest) => rest.split_first().map(|(c, rest)| (*c, rest)),
        ('-' | ']', _) => None,
        (c, rest) => Some((*c, rest)),
    }
}
/// A non-empty `[...]` body after `[`: whether `c` is in it and the pattern after `]`. Only `^`
/// negates (matching Go `filepath.Match`, where `!` is literal); `lo-hi` is an inclusive range.
fn glob_class(p: &[char], c: char, ci: bool) -> Option<(bool, &[char])> {
    let (negated, mut p) = match p.split_first() {
        Some(('^', rest)) => (true, rest),
        _ => (false, p),
    };
    let (mut hit, mut first) = (false, true);
    loop {
        if let Some((']', rest)) = p.split_first()
            && !first
        {
            return Some((hit != negated, rest));
        }
        let (lo, rest) = class_char(p)?;
        let (hi, rest) = match rest.split_first() {
            Some(('-', rest)) => class_char(rest)?,
            _ => (lo, rest),
        };
        let m = (lo..=hi).contains(&c)
            || (ci && ((lo..=hi).contains(&c.to_ascii_lowercase()) || (lo..=hi).contains(&c.to_ascii_uppercase())));
        (hit, first, p) = (hit || m, false, rest);
    }
}
fn glob(p: &[char], t: &[char], ci: bool) -> bool {
    let (mut pi, mut ti, mut star) = (0usize, 0usize, None::<(usize, usize)>);
    let eq = |a: char, b: char| a == b || (ci && a.eq_ignore_ascii_case(&b));
    let back = |star: &mut Option<(usize, usize)>, pi: &mut usize, ti: &mut usize| -> bool {
        let Some((sp, st)) = (*star).filter(|&(_, st)| t.get(st).is_some_and(|&c| c != '/')) else { return false };
        *star = Some((sp, st + 1)); *pi = sp + 1; *ti = st + 1; true
    };
    while let Some(&tc) = t.get(ti) {
        match p.get(pi) {
            Some('*') => { star = Some((pi, ti)); pi += 1; }
            Some('?') if tc != '/' => { pi += 1; ti += 1; }
            Some('[') => if let Some((true, rest)) = p.get(pi + 1..).and_then(|s| glob_class(s, tc, ci)) { pi = p.len() - rest.len(); ti += 1; } else if !back(&mut star, &mut pi, &mut ti) { return false; }
            Some('\\') if p.get(pi + 1).is_some_and(|&e| eq(e, tc)) => { pi += 2; ti += 1; }
            Some(&e) if !matches!(e, '?' | '[' | '\\') && eq(e, tc) => { pi += 1; ti += 1; }
            _ if !back(&mut star, &mut pi, &mut ti) => return false,
            _ => {}
        }
    }
    while p.get(pi) == Some(&'*') { pi += 1; }
    pi == p.len()
}
fn glob_valid(mut p: &[char]) -> bool {
    while let Some((c, rest)) = p.split_first() {
        p = match c {
            '[' => match glob_class(rest, '\0', false) { Some((_, next)) => next, None => return false },
            '\\' => match rest.split_first() { Some((_, next)) => next, None => return false },
            _ => rest,
        };
    }
    true
}
/// `HW-PARITY-004` (`P0-4`): `audit.revocations` refuses a member when an entry names its content
/// hash (`sha256:<hex>` or bare hex, any listed tree hash), its commit, or `source:<glob>` over any
/// of its identities: the canonical source, a raw clone URL, and for a path package its local id,
/// path and state hash (Go `RevocationFor`). A malformed glob refuses instead of matching nothing.
/// Object entries carry `sha256`/`digest`/`commit`/`source`, optionally narrowed by `name`.
fn check_revoked(config: &MachineConfig, kind: &str, name: &str, sources: &[&str], commit: &str, hashes: &[String]) -> Result<(), ProfileError> {
    let entries = config.raw().pointer("/audit/revocations").and_then(Value::as_array);
    let patterns = entries.into_iter().flatten().filter_map(|e| match e {
        Value::String(entry) => entry.trim().strip_prefix("source:"),
        _ => e.get("source").and_then(Value::as_str),
    });
    for pattern in patterns {
        if !glob_valid(&pattern.trim().chars().collect::<Vec<_>>()) {
            return Err(refusal(CoreError::InvalidKnobValue, "audit.revocations holds a malformed source: glob"));
        }
    }
    let hit = |entry: &str| match entry.trim().strip_prefix("source:") {
        Some(pattern) => {
            let pat: Vec<char> = pattern.trim().chars().collect();
            sources.iter().filter(|s| !s.is_empty()).any(|s| glob(&pat, &s.chars().collect::<Vec<_>>(), true))
        }
        None => {
            let wanted = entry.trim().trim_start_matches("sha256:").to_ascii_lowercase();
            !wanted.is_empty()
                && (hashes.iter().any(|h| h.trim_start_matches("sha256:") == wanted) || wanted == commit)
        }
    };
    for entry in entries.into_iter().flatten() {
        let revoked = match entry {
            Value::String(entry) => hit(entry),
            Value::Object(fields) => {
                let field = |key| fields.get(key).and_then(Value::as_str);
                field("name").is_none_or(|n| n == name)
                    && (["sha256", "digest", "commit"].into_iter().filter_map(field).any(&hit)
                        || field("source").is_some_and(|p| hit(&format!("source:{p}"))))
            }
            _ => false,
        };
        if revoked {
            let detail = format!("{kind} package '{name}' is revoked by audit.revocations");
            return Err(shell(ShellError::from(WireError::PackageRevoked).with_detail(detail)));
        }
    }
    Ok(())
}
#[derive(Debug, Clone)]
enum CachedTrust { Verified, AdmittedUnsigned, Core(CoreError), Wire(WireError), Invalid(&'static str) }
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CommitKey { repo: PathBuf, src: String, commit: String, rec: Option<(String, Option<String>)>, rref: Option<String>, hard: u8, allow: bool, req: bool, waiver: bool, signers: Vec<Vec<u8>> }
type TreeKey = (PathBuf, String, String);
/// In-memory per-invocation cache for `validate_installed_policy_cached` (never persisted).
#[derive(Default, Debug)]
pub struct PolicyVerifyCache {
    verified_commits: BTreeMap<CommitKey, CachedTrust>,
    skill_tree_hashes: BTreeMap<TreeKey, Option<String>>,
}
fn has_non_source_revocations(config: &MachineConfig) -> bool {
    config.raw().pointer("/audit/revocations").and_then(Value::as_array).into_iter().flatten().any(|entry| match entry {
        Value::String(s) => !s.trim().is_empty() && !s.trim().starts_with("source:"),
        Value::Object(f) => ["sha256", "digest", "commit"].into_iter().filter_map(|k| f.get(k).and_then(Value::as_str)).any(|s| !s.trim().is_empty()),
        _ => false,
    })
}
/// `audit.revocations` over one installed member: its source identities (canonical, the raw clone
/// URLs in `raws`, and for a path member the local id and state hash), its commit, its stored
/// content digest (a skill's selected files) and `extra` hashes.
fn check_member_revoked(
    config: &MachineConfig,
    member: &LockMember,
    metadata: Option<&Metadata>,
    raws: &BTreeMap<String, BTreeSet<String>>,
    extra: &[String],
) -> Result<(), ProfileError> {
    let path = member.commit.is_empty();
    let id = if path { metadata.map_or("", |m| m.source_id.as_str()) } else { member.source.as_str() };
    let state = format!("sha256:{}", member.state_sha256);
    let mut sources = vec![id];
    sources.extend(raws.get(id).into_iter().flatten().map(String::as_str));
    let mut hashes = extra.to_vec();
    hashes.extend(metadata.and_then(|m| m.stores.get(&format!("{}:{}", member.kind, member.name))).map(|key| format!("sha256:{key}")));
    if path {
        sources.extend([member.state_sha256.as_str(), state.as_str()]);
        hashes.push(state.clone());
    }
    check_revoked(config, &member.kind, &member.name, &sources, &member.commit, &hashes)
}
/// A core refusal re-issued with the detail of the installed member it concerns.
fn member_refusal(error: ProfileError, detail: &str) -> ProfileError {
    match error {
        ProfileError::Core(error) => refusal(error, detail),
        other => other,
    }
}
/// A pinned skill subtree, Git executable bits kept as provenance only.
fn skill_tree(repo: &Path, commit: &str, directory: &str) -> Result<BTreeMap<String, SkillFile>, ProfileError> {
    let tree = gitops::tree_files(repo, commit, directory)?.into_iter();
    Ok(tree.map(|(p, (bytes, executable))| (p.to_string(), SkillFile { bytes, executable, symlink: false })).collect())
}
fn skill_hash(files: &BTreeMap<String, SkillFile>) -> Result<String, ProfileError> {
    Ok(tree_hash(&files.iter().map(|(p, f)| (p.clone(), f.bytes.clone())).collect(), 2)?)
}
fn runtime_grant(input: &SkillExecInput, repo: &Path, cm: &LockMember, member: &LockMember) -> Result<Option<Value>, ProfileError> {
    let files = gitops::tree_files(repo, &cm.commit, &cm.directory)?;
    let ctx = files.get(&RepoRelPath::parse("agent-context.json")?).ok_or(ProfileError::Invalid("agent-context.json missing"))?;
    let manifest = json_ccj::parse(&ctx.0)?;
    if manifest.get("name").and_then(Value::as_str) != Some(cm.name.as_str()) { return Ok(None); }
    let Some(req) = manifest.get("requires").and_then(|v| v.get("skills")).and_then(|v| v.get(&input.skill)) else { return Ok(None) };
    let grant = SkillRequirement::parse(req)?;
    let binds = match req.get("git").and_then(Value::as_str) {
        None | Some("self") => cm.source == member.source && cm.commit == member.commit,
        Some(url) => SourceId::parse(url)?.as_str() == member.source,
    };
    let allows = grant.mode == SkillInstallMode::Runtime && (grant.commands.is_empty() || grant.commands.contains(&input.command));
    Ok((binds && allows && req.get("directory").and_then(Value::as_str).unwrap_or("") == member.directory).then(|| req.clone()))
}
/// Only a request derived from two verified objects owns a live staging directory.
pub struct BoundSkillRuntimeRequest {
    request: SkillRuntimeExecRequest,
    stage: Option<tempfile::TempDir>,
    tree_hash: String,
}
impl BoundSkillRuntimeRequest {
    pub fn unverified(request: SkillRuntimeExecRequest) -> Self {
        Self { request, stage: None, tree_hash: String::new() }
    }
    pub(crate) fn request(&self) -> &SkillRuntimeExecRequest { &self.request }
    pub fn verified(&self) -> bool { self.stage.is_some() }
    fn from_locked(
        input: &SkillExecInput, (cm, consumer): (&LockMember, &VerifiedObjectProof),
        (member, skill): (&LockMember, &VerifiedObjectProof),
    ) -> Result<Self, ProfileError> {
        if !consumer.matches(&cm.source, &cm.commit) || !skill.matches(&member.source, &member.commit)
            || cm.kind != "context" || member.kind != "skill" || member.name != input.skill
            || !member.required_by.contains(&cm.name) || runtime_grant(input, consumer.repo(), cm, member)?.is_none() {
            return Err(CoreError::SignerNotAuthorized.into());
        }
        let files = skill_tree(skill.repo(), &member.commit, &member.directory)?;
        let mut request = Self::derive(input, &files)?;
        let stage = tempfile::Builder::new().prefix("curator-skill-").tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
        for (path, file) in &files {
            atomic_write(&stage.path().join(path), &file.bytes)?;
        }
        request.skill_root = stage.path().to_str().ok_or(ProfileError::Invalid("stage path"))?.into();
        if !request.script.is_empty() {
            let bytes = read_file(&stage.path().join(&request.script))?;
            if files.get(&request.script).is_none_or(|f| f.bytes != bytes) {
                return Err(CoreError::PublicationPreimageMismatch.into());
            }
            request.script_sha256 = sha256_hex(&bytes);
        }
        Ok(Self { request, stage: Some(stage), tree_hash: skill_hash(&files)? })
    }
    fn derive(input: &SkillExecInput, files: &BTreeMap<String, SkillFile>) -> Result<SkillRuntimeExecRequest, ProfileError> {
        let (_, spec) = skill_declaration(files, Some(&input.skill))?;
        let command = spec.commands.iter().find(|c| c.name == input.command);
        let kind = &command.ok_or(ProfileError::Invalid("skill does not declare the command"))?.kind;
        let (mode, interpreter, script) = match kind {
            SkillCommandKind::Script { unix: Some(path), policy: Some(SkillInterpreter::Python3V1), .. } => {
                (SkillMode::ScriptV1, RuntimeInterpreter::Python3V1, path.as_str())
            }
            SkillCommandKind::Script { unix: Some(path), policy: Some(SkillInterpreter::ShV1), .. } => {
                (SkillMode::ScriptV1, RuntimeInterpreter::ShV1, path.as_str())
            }
            // Phase 1 advertises no driver, so core refuses these at admission (`HW-PROV-012`).
            SkillCommandKind::Compiled { driver: CompiledDriver::CargoV1 } => (SkillMode::BuildCargoV1, RuntimeInterpreter::ShV1, ""),
            SkillCommandKind::Compiled { .. } => (SkillMode::BuildGoV1, RuntimeInterpreter::ShV1, ""),
            _ => {
                let detail = "only script-worker-v1 python3-v1/sh-v1 commands are executable";
                return Err(refusal(CoreError::UnsupportedExecutableSkill, detail));
            }
        };
        let declared = spec.capabilities.map_or_else(|| SkillCapabilities::parse(&json!({})), Ok)?;
        Ok(SkillRuntimeExecRequest {
            mode,
            interpreter,
            interpreter_path: String::new(),
            skill_root: String::new(),
            script: script.into(),
            script_sha256: String::new(),
            args: input.args.clone(),
            cwd: input.cwd.clone(),
            project_root: input.project_root.clone(),
            env: input.env.clone(),
            capabilities: RuntimeCapabilities::from_declared(declared),
            timeout_seconds: input.timeout_seconds,
            max_output_bytes: input.max_output_bytes,
        })
    }
}
/// `HW-SKILL-001/004`: the one declaration of a skill tree, shared by install, exec and `skill
/// check`. A named skill's manifest `name` must match first; then every declaration file present
/// must parse; `agent-skill.json` beside `csk-skill.json` is ambiguous; and a co-present
/// `agents/runtime.json` declares nothing, but its scripts stay withheld.
pub fn skill_declaration(
    files: &BTreeMap<String, SkillFile>,
    name: Option<&str>,
) -> Result<(Value, SkillRuntimeSpec), ProfileError> {
    use curator_wire::skill::{SkillDeclarationError, parse_skill_declaration};
    parse_skill_declaration(files, name).map_err(|err| match err {
        SkillDeclarationError::Wire(e) => ProfileError::Wire(e),
        SkillDeclarationError::NameNotString(n) => {
            ProfileError::Detail(format!("field 'name' must be a string in skill '{n}' manifest"))
        }
        SkillDeclarationError::NameMismatch => ProfileError::Invalid("skill name mismatch"),
        SkillDeclarationError::AmbiguousManifests => {
            ProfileError::Invalid("agent-skill.json and csk-skill.json both declare the skill")
        }
    })
}
const OPT_IN: &str = "skill requests runtime commands without an enabled providers.skill_runtime provider (SPEC-023)";
/// `HW-SKILL-002`: a runtime consumer needs a live handshake with the opt-in provider (absent
/// store, entry or `enabled: false` stays inert), and every requested command the advertised
/// support bit of its mode; `System` commands stay inert.
fn admit_runtime(
    store: Option<&ConfigStore>,
    loaded: Option<&LoadedConfig>,
    spec: &SkillRuntimeSpec,
    req: &SkillRequirement,
    member: &Pin<'_>,
    consumer: &Pin<'_>,
) -> Result<(), ProfileError> {
    let caps = match store.map(|s| {
        let runner = ProviderRunner::new(s.clone());
        match loaded {
            Some(cfg) => runner.skill_runtime_capabilities_loaded(None, cfg),
            None => runner.skill_runtime_capabilities(None),
        }
    }) {
        Some(Ok(caps)) => caps,
        Some(Err(e)) if !matches!(e.core_error(), CoreError::UnsupportedExecutableSkill | CoreError::ProviderDisabled) => {
            return Err(shell(e));
        }
        _ => {
            let has_commands = !spec.commands.is_empty();
            let has_driver = spec
                .commands
                .iter()
                .any(|c| matches!(c.kind, SkillCommandKind::Compiled { .. }));
            core::check_skill_inert(has_commands, has_driver)
                .map_err(|e| refusal(e, OPT_IN))?;
            let absent = core::evaluate_skill_admission(SkillRuntimeMode::ScriptV1, ObservationKind::Absent, 0, false);
            return absent.map_err(|e| refusal(e, OPT_IN));
        }
    };
    let advertised = curator_core::skill_support_mask_bits(caps.advertised_mask()?);
    for command in spec.commands.iter().filter(|c| req.commands.is_empty() || req.commands.contains(&c.name)) {
        let mode = match &command.kind {
            SkillCommandKind::Script { .. } => SkillRuntimeMode::ScriptV1,
            SkillCommandKind::Compiled { driver: CompiledDriver::CargoV1 } => SkillRuntimeMode::BuildCargoV1,
            SkillCommandKind::Compiled { .. } => SkillRuntimeMode::BuildGoV1,
            SkillCommandKind::System { .. } => SkillRuntimeMode::Inert,
        };
        let verified = member.verified() && consumer.verified();
        core::evaluate_skill_admission(mode, ObservationKind::Present, advertised, verified).map_err(|e| match e {
            CoreError::SignerNotAuthorized => ProfileError::Core(e),
            _ => refusal(e, format!("command '{}' needs a mode providers.skill_runtime does not advertise", command.name)),
        })?;
    }
    Ok(())
}
struct ExternalSource {
    source: SourceId, commit: String, object: String, expected_tag: Option<String>, repo: PathBuf, raw: String, proof: Option<VerifiedObjectProof>,
}
struct Pin<'a> {
    proof: Option<&'a VerifiedObjectProof>,
    directory: &'a str,
    source: &'a SourceId,
    commit: &'a str,
    object: &'a str,
    expected_tag: Option<&'a str>,
    repo: &'a Path,
    /// The clone URL or path as written, a revocation identity beside the canonical source.
    raw: &'a str,
}
impl Pin<'_> {
    fn verified(&self) -> bool { self.proof.is_some_and(|p| p.matches(self.source.as_str(), self.commit)) }
}
impl Closure<'_> {
    fn admit_pin(&mut self, source: &SourceId, commit: &str) -> Result<(), ProfileError> {
        let (src, rev) = (self.ids.intern(source.as_str()), self.ids.intern(commit));
        let (root_src, root_rev) = self.root_pin;
        let nodes = (self.members.len() + self.active.len() + 1) as u32;
        core::admit_member_pin(src == root_src, root_src, root_rev, src, rev, nodes, self.edges)?;
        if src != root_src && let Some(first) = self.pins.insert(src, rev) {
            core::admit_same_repo_edge(src, first, src, rev)?;
        }
        Ok(())
    }
    fn visit(
        &mut self,
        home: &Path,
        expected_name: Option<&str>,
        pin: Pin<'_>,
        consumer: Option<&str>,
    ) -> Result<String, ProfileError> {
        if let Some(name) = self.admit_context(expected_name, &pin, consumer)? {
            return Ok(name);
        }
        // Everything not needed across the recursion lives in helper frames (closure depth 256).
        let member = self.read_context(expected_name, &pin, consumer)?;
        let name = member.lock.name.clone();
        let key = format!("context:{name}");
        if self.active.contains(&key) {
            core::check_cycle_detected(0, 1)?;
        }
        self.active.insert(key.clone());
        if consumer.is_none() {
            self.weights = member.manifest.get("weights").cloned().unwrap_or(json!({}));
        }
        if let Some(requires) = member.manifest.get("requires").and_then(Value::as_object) {
            for (family, declarations) in requires {
                for (child, declaration) in declarations
                    .as_object()
                    .ok_or(ProfileError::Invalid("requires"))?
                {
                    let external = self.resolve_child(home, &name, &pin, child, declaration)?;
                    let directory = declaration.get("directory").and_then(Value::as_str).unwrap_or("");
                    let child_pin = match &external {
                        Some(e) => Pin { directory, source: &e.source, commit: &e.commit, object: &e.object, expected_tag: e.expected_tag.as_deref(), repo: &e.repo, raw: &e.raw, proof: e.proof.as_ref() },
                        None => Pin { directory, ..pin },
                    };
                    match family.as_str() {
                        "contexts" => {
                            if let Some(weight) = declaration.get("weight") {
                                let entry = self.edge_weights.entry(format!("context:{child}"));
                                entry.or_default().push((name.clone(), weight.clone()));
                            }
                            self.visit(home, Some(child), child_pin, Some(&name))?;
                        }
                        "skills" => self.skill(child, child_pin, &name, declaration, &pin)?,
                        _ => self.mcp(child, child_pin, &name)?,
                    }
                }
            }
        }
        self.active.remove(&key);
        self.members.insert(key, member);
        Ok(name)
    }
    /// Budget, cycle and same-pin admission; `Some` when the named member is already resolved.
    fn admit_context(&mut self, expected_name: Option<&str>, pin: &Pin<'_>, consumer: Option<&str>) -> Result<Option<String>, ProfileError> {
        let (source, commit) = (pin.source, pin.commit);
        if let Some(expected) = expected_name {
            ProfileId::parse(expected)?;
            if self.active.contains(&format!("context:{expected}")) {
                core::check_cycle_detected(0, 1)?;
            }
            self.edges += u32::from(consumer.is_some());
        }
        self.admit_pin(source, commit)?;
        let Some(member) = expected_name.and_then(|e| self.members.get_mut(&format!("context:{e}"))) else {
            return Ok(None);
        };
        if member.lock.source != source.as_str() || member.lock.commit != commit || member.lock.directory != pin.directory {
            return Err(CoreError::SameRepoCommitMismatch.into());
        }
        if let Some(parent) = consumer {
            member.lock.required_by.push(parent.into());
            member.lock.required_by.sort();
            member.lock.required_by.dedup();
        }
        Ok(Some(member.lock.name.clone()))
    }
    /// One context package read, validated, revocation-checked and locked. An empty commit is an
    /// unsigned `state_sha256` path package rooted at `repo` (`P1-3`).
    fn read_context(&self, expected_name: Option<&str>, pin: &Pin<'_>, consumer: Option<&str>) -> Result<Member, ProfileError> {
        let Pin { directory, source, commit, repo, raw: clone_url, .. } = *pin;
        let files: BTreeMap<_, _> = if commit.is_empty() {
            if !directory.is_empty() {
                RepoRelPath::parse(directory)?;
            }
            path_tree(&repo.join(directory))?
        } else {
            gitops::extract_tree_files(repo, commit, directory)?
                .into_iter()
                .map(|(p, b)| (p.to_string(), b))
                .collect()
        };
        let manifest = ContextManifest::parse(
            files
                .get("agent-context.json")
                .ok_or(ProfileError::Invalid("agent-context.json missing"))?,
        )?;
        let root = consumer.is_none();
        core::check_non_root_weights(root, manifest.raw().get("weights").is_some())?;
        manifest.validate_root(root)?;
        let raw = manifest.raw().clone();
        let name = value_string(&raw, "name", "agent-context.json")?.to_owned();
        ProfileId::parse(&name)?;
        if expected_name.is_some_and(|expected| name != expected) {
            return Err(ProfileError::Invalid("context name mismatch"));
        }
        let content = tree_hash(&files, 2)?;
        let path = commit.is_empty();
        let locked_source = if path { String::new() } else { source.to_string() };
        let state = content.strip_prefix("sha256:").ok_or(ProfileError::Invalid("store digest"))?;
        // A path member's identities include its local id, path and state hash (`P1-3`).
        let sources = if path { vec![source.as_str(), clone_url, state, content.as_str()] } else { vec![source.as_str(), clone_url] };
        check_revoked(&self.request.config, "context", &name, &sources, commit, std::slice::from_ref(&content))?;
        // Effective weights are settled by `weigh` once the closure is complete.
        let lock = LockMember {
            kind: "context".into(),
            name,
            source: locked_source,
            directory: if path { String::new() } else { directory.into() },
            version: value_string(&raw, "version", "agent-context.json")?.into(),
            commit: commit.into(),
            state_sha256: if path { state.into() } else { String::new() },
            weight: raw.get("weight").and_then(Value::as_i64).unwrap_or(0),
            required_by: consumer.into_iter().map(str::to_owned).collect(),
            overlay: false,
        };
        Ok(Member { lock, files, manifest: raw, object: (!commit.is_empty()).then(|| (pin.object.to_owned(), pin.expected_tag.map(str::to_owned))) })
    }
    /// The pin of one `requires` entry: a relative selector (a SemVer range included) must name
    /// the parent's own commit; an external one is opened under full source trust.
    fn resolve_child(&self, home: &Path, parent: &str, pin: &Pin<'_>, child: &str, declaration: &Value) -> Result<Option<ExternalSource>, ProfileError> {
        let same = declaration.get("git").and_then(Value::as_str).is_none_or(|s| s == "self");
        let reference = declared_reference(declaration)?;
        if !same {
            let url = value_string(declaration, "git", "requires declaration")?;
            let id = SourceId::parse_network_uri(url)?;
            let reference = reference.ok_or(ProfileError::Invalid("explicit revision, tag or range required"))?;
            let (repo, res, proof) = open_source(home, url, &id, &reference, self.policy)?;
            return Ok(Some(ExternalSource { source: id, commit: res.commit, object: res.object, expected_tag: res.expected_tag, repo, raw: url.into(), proof }));
        }
        if pin.commit.is_empty() {
            return Err(ProfileError::Detail(format!(
                "unsigned path package '{parent}' requires '{child}' from itself; name an explicit git source"
            )));
        }
        if let Some(reference) = &reference
            && gitops::resolve_reference(pin.repo, reference)?.commit != pin.commit
        {
            return Err(CoreError::SameRepoCommitMismatch.into());
        }
        Ok(None)
    }
    fn skill(
        &mut self,
        name: &str,
        pin: Pin<'_>,
        consumer: &str,
        declaration: &Value,
        parent: &Pin<'_>,
    ) -> Result<(), ProfileError> {
        ProfileId::parse(name)?;
        let Pin { directory, source, commit, repo, raw: clone_url, .. } = pin;
        self.edges += 1;
        self.admit_pin(source, commit)?;
        let files = skill_tree(repo, commit, directory)?;
        let (raw, spec) = skill_declaration(&files, Some(name))?;
        // `HW-PARITY-006` (`P1-10`): a skill-to-skill dependency is never silently dropped.
        if raw.pointer("/dependencies/skills").and_then(Value::as_object).is_some_and(|d| !d.is_empty()) {
            let detail = format!("skill '{name}' declares dependencies.skills, which is not supported");
            return Err(shell(ShellError::from(WireError::UnsupportedSkillDependency).with_detail(detail)));
        }
        let requirement = SkillRequirement::parse(declaration)?;
        if let Some(missing) = requirement.commands.iter().find(|c| !spec.commands.iter().any(|s| &&s.name == c)) {
            return Err(ProfileError::Detail(format!(
                "requires.skills.{name}.commands names '{missing}', which skill '{name}' does not declare"
            )));
        }
        if requirement.mode == SkillInstallMode::Runtime || !requirement.commands.is_empty() {
            admit_runtime(self.store, self.loaded, &spec, &requirement, &pin, parent)?;
        }
        self.diags.extend(spec.command_diags(name, requirement.mode));
        let filter = SkillFilter {
            producer: spec.files.clone(),
            consumer: selection(declaration)?,
            withheld: spec.withheld.iter().map(|p| p.as_str().to_owned()).collect(),
        };
        let issues = filter.check(&files)?;
        if let Some(issue) = issues.iter().find(|i| i.severity == "error") {
            return Err(ProfileError::Detail(format!(
                "skill '{name}' refused by guard {} ({})",
                issue.code, issue.path
            )));
        }
        let skill_md = files
            .get("SKILL.md")
            .ok_or(CoreError::RequiredSkillFileMissing)?;
        if context::quick_validate(&skill_md.bytes) != QuickValidateExit::Valid {
            return Err(ProfileError::Detail(format!(
                "skill '{name}' SKILL.md failed codex-quick-validate-v1"
            )));
        }
        let selected = filter.select(&files)?;
        let selected_files: BTreeMap<_, _> = selected
            .iter()
            .map(|p| {
                Ok((
                    p.clone(),
                    files
                        .get(p)
                        .ok_or(CoreError::RequiredSkillFileMissing)?
                        .bytes
                        .clone(),
                ))
            })
            .collect::<Result<_, ProfileError>>()?;
        let whole: BTreeMap<_, _> = files.iter().map(|(p, f)| (p.clone(), f.bytes.clone())).collect();
        let hashes = [tree_hash(&selected_files, 2)?, tree_hash(&whole, 2)?];
        check_revoked(&self.request.config, "skill", name, &[source.as_str(), clone_url], commit, &hashes)?;
        let records: Vec<_> = selected
            .iter()
            .map(|path| {
                let file = files.get(path).ok_or(CoreError::RequiredSkillFileMissing)?;
                Ok(
                    json!({"path": path, "size": file.bytes.len(), "executable": file.executable,
                "sha256": format!("sha256:{}",sha256_hex(&file.bytes))}),
                )
            })
            .collect::<Result<_, ProfileError>>()?;
        let lock = LockMember {
            kind: "skill".into(),
            name: name.into(),
            source: source.to_string(),
            directory: directory.into(),
            version: spec.version.clone().unwrap_or_default(),
            commit: commit.into(),
            state_sha256: String::new(),
            weight: 0,
            required_by: vec![consumer.into()],
            overlay: false,
        };
        let integrity = json!({
            "schema": "curator.skill-integrity/1", "name": name, "source": source, "commit": commit,
            "state_sha256": "", "directory": directory,
            "manifest_kind": if spec.source == ManifestSource::Absent {"skill-md"} else {"agent-skill"},
            "declaration_path": spec.source.id(),
            "declaration_sha256": format!("sha256:{}",sha256_hex(&json_ccj::canonical(&raw)?)),
            "declaration": raw, "hash_version": 2,
            "content_sha256": tree_hash(&selected_files,2)?, "files": records
        });
        let key = format!("skill:{name}");
        if let Some(prior) = self.members.get_mut(&key) {
            if prior.files != selected_files
                || prior.lock.source != lock.source
                || prior.lock.commit != lock.commit
                || prior.lock.directory != lock.directory
            {
                return Err(ProfileError::Invalid("conflicting skill"));
            }
            prior.lock.required_by.push(consumer.into());
            prior.lock.required_by.sort();
            prior.lock.required_by.dedup();
        } else {
            self.members.insert(
                key,
                Member {
                    lock,
                    files: selected_files,
                    manifest: integrity,
                    object: (!commit.is_empty()).then(|| (pin.object.to_owned(), pin.expected_tag.map(str::to_owned))),
                },
            );
        }
        Ok(())
    }
}
impl Closure<'_> {
    /// `HW-PARITY-005` (`P1-1`): an admitted `requires.mcp` package becomes a pinned `mcp` lock
    /// member whose tree is stored for the native writers; allowlist and revocations apply first.
    fn mcp(&mut self, name: &str, pin: Pin<'_>, consumer: &str) -> Result<(), ProfileError> {
        ProfileId::parse(name)?;
        let Pin { directory, source, commit, repo, raw: clone_url, .. } = pin;
        self.edges += 1;
        self.admit_pin(source, commit)?;
        let config = self.request.config.raw();
        let allowlist: Vec<_> = config
            .pointer("/environments/mcp_package_allowlist")
            .and_then(Value::as_array)
            .map(|items| items.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let refused = if allowlist.is_empty() {
            matches!(config_posture(&self.request.config)?, Posture::Hardened)
                .then_some("the hardened posture requires a non-empty environments.mcp_package_allowlist")
        } else {
            (!allowlist.iter().any(|prefix| source.matches_prefix(prefix)))
                .then_some("its source is outside environments.mcp_package_allowlist")
        };
        if let Some(reason) = refused {
            let detail = format!("mcp package '{name}' refused: {reason}");
            return Err(shell(ShellError::from(WireError::McpPolicyRefused).with_detail(detail)));
        }
        let files: BTreeMap<_, _> = gitops::extract_tree_files(repo, commit, directory)?
            .into_iter()
            .map(|(p, b)| (p.to_string(), b))
            .collect();
        let invalid = |what: &str| ProfileError::Detail(format!("mcp package '{name}' agent-mcp.json: {what}"));
        let manifest = json_ccj::parse(files.get("agent-mcp.json").ok_or_else(|| invalid("missing"))?)?;
        if manifest.get("name").and_then(Value::as_str) != Some(name) {
            return Err(invalid("name must match the requires.mcp key"));
        }
        manifest.get("schema_version").and_then(Value::as_u64).ok_or_else(|| invalid("schema_version is required"))?;
        let version = manifest.get("version").and_then(Value::as_str).ok_or_else(|| invalid("version is required"))?;
        let server = manifest.get("server").ok_or_else(|| invalid("server is required"))?;
        let field = |key| server.get(key).and_then(Value::as_str).unwrap_or("");
        let admitted = match field("transport") {
            "stdio" => {
                let command = field("command");
                !command.is_empty() && command.len() <= 255 && !matches!(command, "." | "..") && !command.contains(['/', '\\', '\0'])
            }
            "http" => field("url").strip_prefix("https://").is_some_and(|rest| !rest.contains(['@', '?', '#']) && !rest.is_empty()),
            _ => false,
        };
        if !admitted {
            return Err(invalid("server must be stdio with a bare command or http with an https URL"));
        }
        check_revoked(&self.request.config, "mcp", name, &[source.as_str(), clone_url], commit, &[tree_hash(&files, 2)?])?;
        let key = format!("mcp:{name}");
        if let Some(prior) = self.members.get_mut(&key) {
            if prior.files != files || prior.lock.source != source.as_str() || prior.lock.commit != commit || prior.lock.directory != directory {
                return Err(ProfileError::Invalid("conflicting mcp package"));
            }
            prior.lock.required_by.push(consumer.into());
            prior.lock.required_by.sort();
            prior.lock.required_by.dedup();
            return Ok(());
        }
        let lock = LockMember {
            kind: "mcp".into(),
            name: name.into(),
            source: source.to_string(),
            directory: directory.into(),
            version: version.into(),
            commit: commit.into(),
            state_sha256: String::new(),
            weight: 0,
            required_by: vec![consumer.into()],
            overlay: false,
        };
        self.members.insert(key, Member { lock, files, manifest, object: (!commit.is_empty()).then(|| (pin.object.to_owned(), pin.expected_tag.map(str::to_owned))) });
        Ok(())
    }
    /// `HW-PARITY-006` (`P1-5`): Go weight rules over the finished closure. Root `weights` keys
    /// must name a member and must not repeat (case-folded) or restate a root edge weight; edge
    /// weights that disagree refuse unless the root names the member; root weights win last. Every
    /// root and edge weight must be an integer in `0..=2147483647` (`weight_invalid`).
    fn weigh(&mut self, root: &str) -> Result<(), ProfileError> {
        let diagnostic = |code: &str, detail: String| refusal(CoreError::InvalidKnobValue, format!("{code}: {detail}"));
        let checked = |what: String, weight: &Value| {
            let range = 0..=i64::from(i32::MAX);
            let detail = || diagnostic("weight_invalid", format!("{what} must be an integer in 0..=2147483647"));
            weight.as_i64().filter(|w| range.contains(w)).ok_or_else(detail)
        };
        let manifest = &self.members.get(&format!("context:{root}")).ok_or(ProfileError::Invalid("root member"))?.manifest;
        let mut direct_map = BTreeMap::new();
        for declarations in manifest.get("requires").and_then(Value::as_object).into_iter().flat_map(|r| r.values()) {
            for (child, declaration) in declarations.as_object().into_iter().flatten() {
                if let Some(weight) = declaration.get("weight") {
                    direct_map.insert(child.clone(), checked(format!("requires weight of '{child}'"), weight)?);
                }
            }
        }
        let root_map = context::resolve_root_weights(
            &direct_map,
            self.weights.as_object(),
            |name| self.members.values().any(|m| m.lock.name == name),
        )
        .map_err(|err| match err {
            context::RootWeightError::Duplicate(name) => {
                diagnostic("weights_duplicate", format!("root weights name '{name}' more than once"))
            }
            context::RootWeightError::Unknown(name) => {
                diagnostic("weight_unknown", format!("root weights name '{name}', which is not in the closure"))
            }
            context::RootWeightError::Invalid(name) => {
                diagnostic("weight_invalid", format!("weight of '{name}' must be an integer in 0..=2147483647"))
            }
        })?;
        for (key, member) in &mut self.members {
            let mut edges = Vec::new();
            for (requirer, weight) in self.edge_weights.get(key).into_iter().flatten() {
                let what = format!("weight of '{}' required by '{requirer}'", member.lock.name);
                edges.push((requirer.clone(), checked(what, weight)?));
            }
            edges.sort();
            if let Some((_, first)) = edges.first() {
                if edges.iter().all(|(_, w)| w == first) {
                    member.lock.weight = *first;
                } else if !root_map.contains_key(&member.lock.name) {
                    let requirers: Vec<_> = edges.iter().map(|(r, w)| format!("{r}={w}")).collect();
                    let detail = format!("'{}' is required with different weights ({})", member.lock.name, requirers.join(", "));
                    return Err(diagnostic("weight_conflict", detail));
                }
            }
            if let Some(weight) = root_map.get(&member.lock.name) {
                member.lock.weight = *weight;
            }
        }
        Ok(())
    }
}
impl ProfileManager {
    pub fn new(home: impl Into<PathBuf>) -> Self {
        Self { home: home.into(), store: None, native_home: None }
    }
    pub fn with_native_home(self, native_home: impl Into<PathBuf>) -> Self {
        Self { native_home: Some(native_home.into()), ..self }
    }
    pub fn with_store(self, store: ConfigStore) -> Self {
        Self { store: Some(store), ..self }
    }
    fn guard(&self) -> Result<nix::fcntl::Flock<File>, ProfileError> {
        reject_symlinks(&self.home)?;
        private_dir(&self.home)?;
        let path = self.home.join(".publication-lock");
        reject_symlinks(&path)?;
        let file = open_regular(&path, true)?;
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
            .map_err(|_| refusal(CoreError::ConfigPreimageChanged, "profile publication busy"))
    }
    pub fn install_profile(&self, req: InstallRequest) -> Result<InstallReport, ProfileError> { self.install_profile_inner(req, None, None, None) }
    pub fn install_profile_effective(&self, mut req: InstallRequest, loaded: &LoadedConfig) -> Result<InstallReport, ProfileError> {
        req.config = loaded.effective().clone();
        self.install_profile_inner(req, None, Some(loaded), None)
    }
    pub fn install_profile_checked(&self, req: InstallRequest, allow_replace: bool, confirmed: bool) -> Result<InstallReport, ProfileError> {
        self.install_profile_inner(req, Some((allow_replace, confirmed)), None, None)
    }
    pub fn install_profile_checked_effective(&self, req: InstallRequest, loaded: &LoadedConfig, allow_replace: bool, confirmed: bool) -> Result<InstallReport, ProfileError> {
        self.install_profile_checked_effective_resolved(req, loaded, allow_replace, confirmed, None)
    }
    pub fn install_profile_checked_effective_resolved(&self, mut req: InstallRequest, loaded: &LoadedConfig, allow_replace: bool, confirmed: bool, pre: Option<ResolvedInstallSource>) -> Result<InstallReport, ProfileError> {
        req.config = loaded.effective().clone();
        self.install_profile_inner(req, Some((allow_replace, confirmed)), Some(loaded), pre)
    }
    fn install_profile_inner(&self, req: InstallRequest, replace_gate: Option<(bool, bool)>, loaded: Option<&LoadedConfig>, pre: Option<ResolvedInstallSource>) -> Result<InstallReport, ProfileError> {
        let guard = self.guard()?;
        self.recover()?;
        self.install_profile_guarded(guard, req, replace_gate, loaded, pre)
    }
    fn install_profile_guarded(
        &self, _guard: nix::fcntl::Flock<File>, mut req: InstallRequest,
        replace_gate: Option<(bool, bool)>, loaded: Option<&LoadedConfig>, pre: Option<ResolvedInstallSource>,
    ) -> Result<InstallReport, ProfileError> {
        let policy = match loaded {
            Some(l) => EffectiveProfileConfig::from_loaded(l),
            None => EffectiveProfileConfig::load_default(&req.config).map_err(unwrap_shell_error)?,
        };
        req.config = policy.config().clone();
        let check_fresh = || policy.verify_fresh().map_err(unwrap_shell_error);
        check_fresh()?;
        let mask = req.enabled_mask;
        let snapshot = |raw: &str| -> Result<_, ProfileError> {
            let name = ProfileId::parse(raw)?;
            if let Some((allow_replace, confirmed)) = replace_gate {
                let existing = self.home.join("profiles").join(name.as_str());
                reject_symlinks(&existing)?;
                if existing.try_exists()? {
                    if !allow_replace {
                        return Err(ProfileError::Invalid(
                            "profile already exists; pass --replace --confirm",
                        ));
                    }
                    if !confirmed {
                        return Err(ProfileError::ConfirmationRequired);
                    }
                }
            }
            // Validate LIVE surfaces before staging; runtime entries are never read.
            let targets = self.publication_targets(name.as_str(), mask, None)?;
            let preimages = self.preimages(&targets)?;
            Ok((targets, preimages))
        };
        let initial_state = (!req.name.is_empty()).then(|| snapshot(&req.name)).transpose()?;
        let source = SourceId::parse(&req.source_id)?;
        let (repo, commit, object, expected_tag, proof) = if let Some(r) = pre {
            if r.source != req.source || r.source_id != source.as_str() || r.ref_spec != req.ref_spec || r.directory != req.directory || r.policy_key != install_policy_key(&policy, &source, &req.source)? {
                return Err(CoreError::ConfigPreimageChanged.into());
            }
            (r.repo, r.commit, r.object, r.expected_tag, r.proof)
        } else if gitops::is_local_source(&req.source) && path_admitted(&policy, &source, &req.source)? {
            (fs::canonicalize(&req.source)?, String::new(), String::new(), None, None)
        } else {
            let (repo, res, proof) = open_source(&self.home, &req.source, &source, &req.ref_spec, &policy)?;
            (repo, res.commit, res.object, res.expected_tag, proof)
        };
        let mut ids = context::StringInterner::default();
        let root_pin = (ids.intern(source.as_str()), ids.intern(&commit));
        let mut closure = Closure {
            request: &req,
            policy: &policy,
            store: self.store.as_ref(),
            loaded,
            ids, root_pin,
            pins: BTreeMap::new(),
            members: BTreeMap::new(),
            active: BTreeSet::new(),
            edges: 0,
            weights: json!({}),
            edge_weights: BTreeMap::new(),
            diags: Vec::new(),
        };
        let root_pkg = closure.visit(
            &self.home,
            None,
            Pin {
                proof: proof.as_ref(),
                directory: &req.directory,
                source: &source,
                commit: &commit,
                object: &object,
                expected_tag: expected_tag.as_deref(),
                repo: &repo,
                raw: &req.source,
            },
            None,
        )?;
        closure.weigh(&root_pkg)?;
        let closure_members = closure.members;
        let closure_edges = closure.edges;
        let mut skill_commands = closure.diags;
        skill_commands.sort();
        // A skill required twice reports once; `external_path_expected` sorts before `not_requested`.
        skill_commands.dedup_by(|a, b| (&a.skill, &a.command, a.kind) == (&b.skill, &b.command, b.kind));
        if req.name.is_empty() {
            req.name = root_pkg.clone();
        }
        let (mut targets, mut initial_preimages) = match initial_state {
            Some(state) => state,
            None => snapshot(&req.name)?,
        };
        core::check_closure_budget(closure_members.len() as u32, closure_edges)?;
        let precedence: Precedence = req
            .config
            .raw()
            .get("environments")
            .and_then(|v| v.get("precedence"))
            .filter(|v| !v.is_null())
            .map(|v| json_ccj::decode(&json_ccj::canonical(v)?))
            .transpose()?
            .unwrap_or_default();
        let integrity: Vec<_> = closure_members
            .values()
            .filter(|m| m.lock.kind == "skill")
            .map(|m| {
                Ok(json!({"manifest": m.manifest,
                "manifest_sha256": format!("sha256:{}",sha256_hex(&json_ccj::canonical(&m.manifest)?))}))
            })
            .collect::<Result<_, ProfileError>>()?;
        let machine_startup_level = req
            .config
            .raw()
            .pointer("/startup_verification/level")
            .and_then(Value::as_u64)
            .and_then(|n| u8::try_from(n).ok())
            .unwrap_or(0);
        let mut startup_verification_level: Option<u8> = None;
        for member in closure_members.values().filter(|m| m.lock.kind == "context") {
            if let Some(level) = member
                .manifest
                .get("startup_verification")
                .and_then(|v| v.get("level"))
                .and_then(Value::as_u64)
                .and_then(|n| u8::try_from(n).ok())
            {
                if machine_startup_level > 0 && level < machine_startup_level {
                    return Err(refusal(
                        CoreError::HardenedFloorViolation,
                        format!(
                            "context '{}' startup_verification level {} cannot weaken machine floor {}",
                            member.lock.name, level, machine_startup_level
                        ),
                    ));
                }
                startup_verification_level =
                    Some(startup_verification_level.map_or(level, |prev| prev.max(level)));
            }
        }
        let lock = ContextLock {
            schema_version: 6,
            hash_version: Some(2),
            root: root_pkg.clone(),
            members: closure_members.values().map(|m| m.lock.clone()).collect(),
            precedence: Some(precedence.clone()),
            codex_settings: Some(BTreeMap::new()),
            codex_settings_contributions: Some(Vec::new()),
            skill_plan: None,
            skill_plan_sha256: None,
            skill_integrity: Some(integrity),
            startup_verification_level,
        };
        let lock_bytes = lock.canonical()?;
        let hash = lock.hash()?;
        let (winner, placement) = precedence.rules()?;
        let order = context::emitted_order(&lock.members, winner, placement)?;
        core::check_cycle_detected(
            order.len() as u32,
            lock.members.iter().filter(|m| m.kind == "context").count() as u32,
        )?;
        let stores = closure_members
            .iter()
            .map(|(key, member)| Ok((key.clone(), self.store(&member.files)?)))
            .collect::<Result<_, ProfileError>>()?;
        let objects = closure_members.iter().filter_map(|(k, m)| m.object.clone().map(|o| (k.clone(), o))).collect();
        let metadata = Metadata {
            name: req.name.clone(),
            source: req.source.clone(),
            source_id: source.to_string(),
            ref_spec: req.ref_spec.clone(),
            directory: req.directory.clone(),
            enabled_mask: req.enabled_mask,
            lock_sha256: hash.clone(),
            stores,
            objects,
        };
        let packages = self.packages(&lock, &metadata)?;
        let warnings = admit_system_modules(&req.config, &lock, &packages, req.enabled_mask)?;
        let contexts = self.render(&lock, &packages, req.enabled_mask)?;
        let skills = self.skills(&lock, &metadata)?;
        let stage = self.home.join(".publication");
        reject_symlinks(&stage)?;
        private_dir(&stage)?;
        atomic_write(&stage.join("profile/lock.json"), &lock_bytes)?;
        atomic_write(&stage.join("profile/metadata.json"), &json_ccj::canonical(&metadata)?)?;
        let native = self.native_home.clone().or_else(|| self.home.parent().map(Path::to_path_buf));
        let live = self.home.join("environments").join(&req.name);
        homes::materialize_staged(
            (&stage.join("environment"), &live, native.as_deref()),
            &req.name,
            &lock,
            &contexts,
            &skills,
            req.enabled_mask,
            (&credential_stores(&req.config, &req.name), &per_harness(&req.config, "isolation", &req.name)),
            self.managed_specs(req.enabled_mask, &req.config, loaded)?.as_ref(),
        )?;
        let servers = closure_members
            .values()
            .filter(|m| m.lock.kind == "mcp")
            .map(|m| mcp_native::server_from_manifest(&m.manifest, &m.lock.source, &tree_hash(&m.files, 2)?))
            .filter(|s| s.as_ref().is_ok_and(|s| s.transport == "stdio") || s.is_err())
            .collect::<Result<Vec<_>, _>>()?;
        let (mcp, mcp_targets) = self.stage_mcp(&req.name, &req.config, req.enabled_mask, &servers, &stage)?;
        let mut planned = self.publication_targets(&req.name, req.enabled_mask, Some(&stage))?;
        for (path, source, before) in mcp_targets {
            let key = sha256_hex(path.as_bytes());
            core::begin_publication(true, initial_preimages.get(&key).is_none_or(|old| *old == before))?;
            initial_preimages.insert(key.clone(), before);
            planned.insert(key, PublicationTarget { path, source: Some(source), link: false, staged_hash: None });
        }
        for (key, target) in planned {
            if !targets.contains_key(&key)
                && target.path.contains("/skills/")
                && self.home.join(&target.path).try_exists()?
            {
                return Err(ProfileError::Invalid("unmanaged skill entry collision"));
            }
            targets.insert(key, target);
        }
        check_fresh().inspect_err(|_| { let _ = remove_entry(&stage); })?;
        let mut admission = self.admit_publication(PublicationOp::Install, &req.name, mask, targets, initial_preimages)?;
        admission.policy = Some(policy);
        self.publish(admission)?;
        Ok(InstallReport {
            name: req.name,
            lock,
            lock_sha256: hash,
            emitted_order: order.iter().map(|m| m.name.clone()).collect(),
            skill_commands,
            warnings,
            mcp,
        })
    }
    pub fn exec_skill_command(&self, input: &SkillExecInput) -> Result<SkillRuntimeExecResponse, ProfileError> {
        let store = self.store.as_ref().ok_or_else(|| refusal(CoreError::UnsupportedExecutableSkill, OPT_IN))?;
        let loaded = store.load_effective().map_err(shell)?;
        let bound = self.prepare_skill_runtime_exec_loaded(input, &loaded)?;
        ProviderRunner::new(store.clone()).skill_runtime_exec(&bound, None).map_err(shell)
    }
    /// `HW-CORE-011`/`HW-SKILL-005`: prepares one declared command of an installed skill. Authority is
    /// the hash-verified lock, a locked consumer's `mode: "runtime"` grant read from its locked Git
    /// tree (never mutable `metadata.stores`), and strict cryptographic source trust (never bypassed
    /// by permissive posture) re-verified at the locked commit or its bound signed tag.
    pub fn prepare_skill_runtime_exec(&self, input: &SkillExecInput) -> Result<BoundSkillRuntimeRequest, ProfileError> {
        let store = self.store.as_ref().ok_or_else(|| refusal(CoreError::UnsupportedExecutableSkill, OPT_IN))?;
        let loaded = store.load_effective().map_err(shell)?;
        self.prepare_skill_runtime_exec_loaded(input, &loaded)
    }
    pub(crate) fn prepare_skill_runtime_exec_loaded(&self, input: &SkillExecInput, loaded: &LoadedConfig) -> Result<BoundSkillRuntimeRequest, ProfileError> {
        let store = self.store.as_ref().ok_or_else(|| refusal(CoreError::UnsupportedExecutableSkill, OPT_IN))?;
        let (lock, metadata) = self.load(&input.profile)?;
        let locked = lock.members.iter().find(|m| m.kind == "skill" && m.name == input.skill);
        let member = locked.ok_or(ProfileError::Invalid("skill is not in the installed profile lock"))?;
        let policy = EffectiveProfileConfig::from_loaded(loaded);
        let config = policy.config();
        let raws = self.raw_sources(&input.profile, &lock, Some(&metadata))?;
        for consumer in lock.members.iter().filter(|m| m.kind == "context" && member.required_by.contains(&m.name)) {
            check_member_revoked(config, consumer, Some(&metadata), &raws, &[])?;
        }
        let member_repo = |m: &LockMember| -> Result<(SourceId, PathBuf), ProfileError> {
            let src = SourceId::parse(&m.source)?;
            let raw = if m.source == metadata.source_id { metadata.source.as_str() } else { m.source.as_str() };
            let repo = if gitops::is_local_source(raw) { gitops::local_cache_dir(&self.home, raw)? } else { gitops::repo_cache_dir(&self.home, &src) };
            gitops::verify_cached_origin(&repo, &src)?;
            Ok((src, repo))
        };
        let verify = |repo: &Path, src: &SourceId, key: &str, commit: &str, refs: &[&str]| -> Result<Option<VerifiedObjectProof>, ProfileError> {
            let (_, allowed, _, explicit_empty, signers) = source_allow_and_signers(config, src)?;
            let pol = SourceVerificationPolicy { posture: Posture::Hardened, allowed, require_signers: !signers.is_empty() || explicit_empty, waiver: policy.waiver(), signers };
            match evaluate_selected_member_object(repo, commit, metadata.objects.get(key), refs, &pol) {
                Ok(r) => Ok(r.into_proof()),
                Err(ProfileError::Core(CoreError::SignerNotAuthorized | CoreError::SourceSignersMissing)) => Ok(None),
                Err(e) => Err(e),
            }
        };
        let (mut granted, mut consumer_proof, mut skill_tags) = (false, None, Vec::new());
        for consumer in &member.required_by {
            let cm = lock.members.iter().find(|m| m.kind == "context" && m.name == *consumer)
                .ok_or(ProfileError::Invalid("context member missing from lock"))?;
            let (csrc, crepo) = member_repo(cm)?;
            let Some(grant) = runtime_grant(input, &crepo, cm, member)? else { continue };
            granted = true;
            let crefs: Vec<&str> = (cm.source == metadata.source_id).then_some(metadata.ref_spec.as_str()).into_iter().collect();
            if let Some(proof) = verify(&crepo, &csrc, &format!("context:{}", cm.name), &cm.commit, &crefs)? {
                consumer_proof = Some((cm, proof));
                if let Some(tag) = grant.get("tag").and_then(Value::as_str) { skill_tags.push(tag.to_owned()); }
            }
        }
        if !granted {
            let detail = format!("no consumer of skill '{}' grants command '{}' mode: runtime", input.skill, input.command);
            return Err(refusal(CoreError::UnsupportedExecutableSkill, detail));
        }
        let (source, repo) = member_repo(member)?;
        let mut refs: Vec<&str> = (member.source == metadata.source_id).then_some(metadata.ref_spec.as_str()).into_iter().collect();
        refs.extend(skill_tags.iter().map(String::as_str));
        let proof = verify(&repo, &source, &format!("skill:{}", member.name), &member.commit, &refs)?;
        let mut bound = match (consumer_proof, proof) {
            (Some((cm, consumer)), Some(skill)) => {
                BoundSkillRuntimeRequest::from_locked(input, (cm, &consumer), (member, &skill))?
            }
            _ => {
                let files = skill_tree(&repo, &member.commit, &member.directory)?;
                let request = BoundSkillRuntimeRequest::derive(input, &files)?;
                let mut denied = BoundSkillRuntimeRequest::unverified(request);
                denied.tree_hash = skill_hash(&files)?;
                denied
            }
        };
        check_member_revoked(config, member, Some(&metadata), &raws, std::slice::from_ref(&bound.tree_hash))?;
        if policy.waiver().is_active() {
            let caps = match ProviderRunner::new(store.clone()).skill_runtime_capabilities_loaded(None, loaded) {
                Ok(c) => Some(c), Err(e) if e.core_error() == CoreError::UnsupportedExecutableSkill => None, Err(e) => return Err(shell(e)),
            };
            let (obs, adv) = match caps {
                Some(c) => (ObservationKind::Present, curator_core::skill_support_mask_bits(c.advertised_mask()?)),
                None => (ObservationKind::Absent, 0),
            };
            core::evaluate_skill_admission(bound.request().mode.to_core(), obs, adv, bound.verified())?;
        }
        let key = format!("/script_interpreters/{}", bound.request.interpreter.id());
        if let Some(pin) = config.raw().pointer(&key).and_then(Value::as_str) {
            bound.request.interpreter_path = pin.into();
        }
        Ok(bound)
    }
    fn store(&self, files: &BTreeMap<String, Vec<u8>>) -> Result<String, ProfileError> {
        let digest = tree_hash(files, 2)?;
        let key = digest
            .strip_prefix("sha256:")
            .ok_or(ProfileError::Invalid("store digest"))?;
        let destination = self.home.join("store").join(key);
        reject_symlinks(&destination)?;
        if destination.exists() {
            if self.read_store(key)? != *files {
                return Err(ProfileError::Invalid("store tampered"));
            }
            return Ok(key.into());
        }
        private_dir(&self.home.join("store"))?;
        let stage = tempfile::tempdir_in(self.home.join("store"))?;
        for (path, bytes) in files {
            RepoRelPath::parse(path)?;
            atomic_write(&stage.path().join(path), bytes)?;
        }
        durable_rename(stage.path(), &destination)?;
        sync_dir(&self.home.join("store"))?;
        Ok(key.into())
    }
    fn read_store(&self, key: &str) -> Result<BTreeMap<String, Vec<u8>>, ProfileError> {
        if key.len() != 64
            || !key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ProfileError::Invalid("store key"));
        }
        let files = homes::read_surface_tree(&self.home.join("store").join(key))?;
        if tree_hash(&files, 2)? != format!("sha256:{key}") {
            return Err(ProfileError::Invalid("store integrity mismatch"));
        }
        Ok(files)
    }
    fn load_lock(&self, name: &str) -> Result<ContextLock, ProfileError> {
        ProfileId::parse(name)?;
        let lock = ContextLock::parse(&read_file(
            &self.home.join("profiles").join(name).join("lock.json"),
        )?)?;
        core::lock_schema_readable(lock.schema_version)?;
        Ok(lock)
    }
    fn load(&self, name: &str) -> Result<(ContextLock, Metadata), ProfileError> {
        let (lock, meta, _, _) = self.load_with_ids(name)?;
        Ok((lock, meta))
    }
    fn load_with_ids(&self, name: &str) -> Result<(ContextLock, Metadata, String, String), ProfileError> {
        ProfileId::parse(name)?;
        let dir = self.home.join("profiles").join(name);
        let lock_path = dir.join("lock.json");
        let meta_path = dir.join("metadata.json");
        reject_symlinks(&lock_path)?;
        reject_symlinks(&meta_path)?;
        let lock_read = read_managed_observation(&lock_path, 64 * 1024 * 1024);
        let meta_read = read_managed_observation(&meta_path, 64 * 1024 * 1024);
        let (lock_obs, meta_obs) = (lock_read.kind(), meta_read.kind());
        let verdict = core::combine_verdict(
            core::verdict_admit(),
            core::require_two_observations(lock_obs, meta_obs),
        );
        if !core::verdict_permits_effect(verdict) {
            if matches!(lock_read, ManagedRead::Untrusted) || matches!(meta_read, ManagedRead::Untrusted) {
                return Err(CoreError::PathEscapeRefused.into());
            }
            return match core::verdict_kind(verdict) {
                core::VerdictKind::Close
                    if !matches!(lock_obs, ObservationKind::Unavailable)
                        && !matches!(meta_obs, ObservationKind::Unavailable) =>
                {
                    Err(ProfileError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "profile metadata absent")))
                }
                core::VerdictKind::Close | core::VerdictKind::Admit => Err(CoreError::EvidenceUnavailable.into()),
                core::VerdictKind::Refuse => Err(ProfileError::Invalid("profile evidence refused")),
            };
        }
        let (ManagedRead::Present(lock_bytes, lock_id), ManagedRead::Present(meta_bytes, meta_id)) = (lock_read, meta_read) else {
            return Err(CoreError::EvidenceUnavailable.into());
        };
        let lock = ContextLock::parse(&lock_bytes)?;
        core::lock_schema_readable(lock.schema_version)?;
        let metadata: Metadata = json_ccj::decode(&meta_bytes)?;
        if metadata.name != name || lock.hash()? != metadata.lock_sha256 {
            return Err(ProfileError::Invalid("profile integrity mismatch"));
        }
        Ok((lock, metadata, lock_id, meta_id))
    }
    /// Read saved install inputs from Rust `metadata.json` or legacy Go `source.json` + `lock.json`.
    pub fn saved_install_inputs(&self, name: &str) -> Result<SavedInstallInputs, ProfileError> {
        ProfileId::parse(name)?;
        let dir = self.home.join("profiles").join(name);
        let meta_path = dir.join("metadata.json");
        reject_symlinks(&meta_path)?;
        if meta_path.try_exists()? {
            let (_, m) = self.load(name)?;
            return Ok(SavedInstallInputs {
                source: m.source,
                source_id: m.source_id,
                ref_spec: m.ref_spec,
                directory: m.directory,
            });
        }
        let source_path = dir.join("source.json");
        reject_symlinks(&source_path)?;
        if !source_path.try_exists()? {
            return Err(CoreError::EvidenceUnavailable.into());
        }
        let lock = self.load_lock(name)?;
        let legacy: LegacyProfileSource = json_ccj::decode(&read_file(&source_path)?)?;
        if !legacy.directory.is_empty() {
            RepoRelPath::parse(&legacy.directory)?;
        }
        match legacy.kind.as_str() {
            "git" => {
                let source_id = SourceId::parse(&legacy.git)?;
                let source = if legacy.git.contains("://")
                    || legacy
                        .git
                        .split_once(':')
                        .is_some_and(|(host, _)| !host.contains('/'))
                {
                    legacy.git
                } else {
                    format!("https://{source_id}")
                };
                let req = legacy.requirement;
                let forms = [
                    !req.revision.is_empty(),
                    !req.tag.is_empty(),
                    !req.range.is_empty(),
                ]
                .into_iter()
                .filter(|b| *b)
                .count();
                if forms > 1 {
                    return Err(ProfileError::Invalid("ambiguous legacy source requirement"));
                }
                let ref_spec = if !req.revision.is_empty() {
                    req.revision
                } else if !req.tag.is_empty() {
                    if req.tag.starts_with("refs/tags/") {
                        req.tag
                    } else {
                        format!("refs/tags/{}", req.tag)
                    }
                } else if !req.range.is_empty() {
                    format!("{}{}", gitops::RANGE_PREFIX, req.range)
                } else {
                    lock.members
                        .iter()
                        .find(|m| m.kind == "context" && m.name == lock.root)
                        .map(|m| m.commit.clone())
                        .filter(|c| !c.is_empty())
                        .ok_or(CoreError::EvidenceUnavailable)?
                };
                Ok(SavedInstallInputs {
                    source,
                    source_id: source_id.to_string(),
                    ref_spec,
                    directory: legacy.directory,
                })
            }
            "path" => {
                if legacy.path.is_empty() {
                    return Err(ProfileError::Invalid("legacy path source missing path"));
                }
                Ok(SavedInstallInputs {
                    source: legacy.path,
                    source_id: String::new(),
                    ref_spec: "refs/heads/main".into(),
                    directory: legacy.directory,
                })
            }
            _ => Err(ProfileError::Invalid(
                "profile source kind cannot be synced",
            )),
        }
    }
    /// Go `Package` per context member from the verified store; a module is read at
    /// `context/<path>`, falling back to the package root.
    fn packages(&self, lock: &ContextLock, metadata: &Metadata) -> Result<BTreeMap<String, ContextPackage>, ProfileError> {
        let mut packages = BTreeMap::new();
        for member in lock.members.iter().filter(|m| m.kind == "context") {
            let key = metadata.stores.get(&format!("context:{}", member.name));
            let files = self.read_store(key.ok_or(ProfileError::Invalid("context store missing"))?)?;
            let manifest = files.get("agent-context.json").ok_or(ProfileError::Invalid("context manifest missing"))?;
            let mut missing = None;
            let package = ContextPackage::from_manifest(&ContextManifest::parse(manifest)?, |path| {
                let bytes = files.get(&format!("context/{path}")).or_else(|| files.get(path)).cloned();
                if bytes.is_none() {
                    missing.get_or_insert_with(|| path.to_owned());
                }
                bytes
            });
            if let Some(path) = missing {
                return Err(refusal(CoreError::EvidenceUnavailable, format!("context '{}' missing module '{path}'", member.name)));
            }
            packages.insert(member.name.clone(), package?);
        }
        Ok(packages)
    }
    /// `HW-PARITY-002`: Go `Monolithic` bytes per enabled harness, keyed by canonical name; a root
    /// without a `context` section renders nothing (no root-context file is written).
    fn render(&self, lock: &ContextLock, packages: &BTreeMap<String, ContextPackage>, mask: u32) -> Result<BTreeMap<String, Vec<u8>>, ProfileError> {
        let (hash, precedence) = (lock.hash()?, lock.precedence.clone().unwrap_or_default());
        let mut rendered = BTreeMap::new();
        for h in enabled_harnesses(mask)? {
            for (name, package) in packages {
                for module in context::applicable_modules(package, "root", h) {
                    context::validate_module_bytes(&module.bytes).map_err(|_| {
                        let detail = format!("context '{name}' module '{}' must be UTF-8, LF-only, with exactly one trailing LF", module.path);
                        refusal(CoreError::InvalidKnobValue, detail)
                    })?;
                }
            }
            if let Some(bytes) = context::render_monolithic_for_harness(lock, &hash, &precedence, h, packages)? {
                rendered.insert(h.canonical().to_owned(), bytes);
            }
        }
        Ok(rendered)
    }
    /// Optional `providers.runtime_provider` `managed_spec` overrides, asked only when the role is
    /// configured; an absent, failing or mismatched provider leaves the built-in table in force.
    fn managed_specs(
        &self,
        mask: u32,
        effective: &MachineConfig,
        loaded: Option<&LoadedConfig>,
    ) -> Result<Option<BTreeMap<String, Value>>, ProfileError> {
        let Some(store) = self.store.as_ref() else {
            return Ok(None);
        };
        if effective.raw().pointer("/providers/runtime_provider").is_none() {
            return Ok(None);
        }
        let runner = ProviderRunner::new(store.clone());
        let specs: BTreeMap<_, _> = enabled_harnesses(mask)?
            .into_iter()
            .filter_map(|h| {
                let request = HomePlanRequest { harness: h.canonical().into(), op: "managed_spec".into(), scope: None, form: None, probe_output: None };
                let plan = match loaded {
                    Some(cfg) => runner.runtime_home_plan_loaded(&request, cfg),
                    None => runner.runtime_home_plan(&request),
                };
                plan.ok().map(|p| (h.canonical().to_owned(), p.result))
            })
            .collect();
        Ok((!specs.is_empty()).then_some(specs))
    }
    /// `HW-PARITY-005`: stdio `requires.mcp` servers planned against the live homes and ownership
    /// records and staged for the same journaled publication, so S4, the allowlist and foreign
    /// conflicts refuse before anything is published. Returns rows and `(target, source, preimage)` paths.
    #[allow(clippy::type_complexity)]
    fn stage_mcp(&self, name: &str, config: &MachineConfig, mask: u32, servers: &[McpServerSpec], stage: &Path) -> Result<(Vec<McpRow>, Vec<StagedMcpTarget>), ProfileError> {
        if servers.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        let (harnesses, policy) = (enabled_harnesses(mask)?, mcp_policy(config)?);
        let env_root = self.home.join("environments").join(name);
        let batch = McpBatch { manager_home: &self.home, env_root: &env_root, profile: name, harnesses: &harnesses, servers, policy: &policy, dry_run: false };
        let (report, staged) = mcp_native::stage_install_mcp_batch(&batch, &stage.join("environment"), &stage.join("mcp"))?;
        let relative = |path: &Path, base: &Path| -> Result<String, ProfileError> {
            Ok(path.strip_prefix(base).ok().and_then(Path::to_str).ok_or(ProfileError::Invalid("MCP target path"))?.to_owned())
        };
        let targets = staged.into_iter().map(|(live, dest, before)| Ok((relative(&live, &self.home)?, relative(&dest, stage)?, before)));
        Ok((report.rows, targets.collect::<Result<_, ProfileError>>()?))
    }
    /// `profile mcp status|install|repair`: the locked `mcp` members of an installed profile, each
    /// revocation-checked against the live config, through the built-in native writers (S4,
    /// `mcp_package_allowlist`, `passable_env_names`). `harnesses` must be enabled for the profile.
    pub fn profile_mcp(
        &self,
        name: &str,
        action: McpAction,
        harnesses: Option<&[Harness]>,
        config: &MachineConfig,
        dry_run: bool,
    ) -> Result<McpBatchReport, ProfileError> {
        let policy = EffectiveProfileConfig::load_default(config).map_err(unwrap_shell_error)?;
        self.profile_mcp_inner(name, action, harnesses, policy.config(), dry_run)
    }
    pub fn profile_mcp_effective(
        &self,
        name: &str,
        action: McpAction,
        harnesses: Option<&[Harness]>,
        loaded: &LoadedConfig,
        dry_run: bool,
    ) -> Result<McpBatchReport, ProfileError> {
        self.profile_mcp_inner(name, action, harnesses, loaded.effective(), dry_run)
    }
    fn profile_mcp_inner(
        &self,
        name: &str,
        action: McpAction,
        harnesses: Option<&[Harness]>,
        config: &MachineConfig,
        dry_run: bool,
    ) -> Result<McpBatchReport, ProfileError> {
        let _guard = if action == McpAction::Status || dry_run { None } else { Some(self.guard()?) };
        if _guard.is_some() {
            self.recover()?;
        }
        let (lock, metadata) = self.load(name)?;
        let selected = match harnesses {
            Some(list) => {
                let parsed = core::parse_harness_mask(metadata.enabled_mask)?;
                list.iter().try_for_each(|h| core::harness_effect_allowed(parsed, *h))?;
                list.to_vec()
            }
            None => enabled_harnesses(metadata.enabled_mask)?,
        };
        let raws = self.raw_sources(name, &lock, Some(&metadata))?;
        let (mut servers, mut unqualified) = (Vec::new(), Vec::new());
        for member in lock.members.iter().filter(|m| m.kind == "mcp") {
            let key = metadata.stores.get(&format!("mcp:{}", member.name)).ok_or(ProfileError::Invalid("mcp store missing"))?;
            let files = self.read_store(key)?;
            check_member_revoked(config, member, Some(&metadata), &raws, &[])?;
            let manifest = json_ccj::parse(files.get("agent-mcp.json").ok_or(ProfileError::Invalid("agent-mcp.json missing"))?)?;
            let server = mcp_native::server_from_manifest(&manifest, &member.source, &format!("sha256:{key}"))?;
            // As at install, only stdio servers reach the native writers (`P1-1`).
            if server.transport == "stdio" { servers.push(server) } else { unqualified.push(server) }
        }
        let policy = mcp_policy(config)?;
        let env_root = self.home.join("environments").join(name);
        let batch = McpBatch { manager_home: &self.home, env_root: &env_root, profile: name, harnesses: &selected, servers: &servers, policy: &policy, dry_run };
        let mut report = match action {
            McpAction::Status => mcp_native::status_mcp_batch(&batch),
            McpAction::Install => mcp_native::install_mcp_batch(&batch),
            McpAction::Repair => mcp_native::repair_mcp_batch(&batch),
        }?;
        for server in &unqualified {
            for h in selected.iter().filter(|h| server.environments.as_ref().is_none_or(|l| l.iter().any(|e| e == h.canonical()))) {
                let path = homes::harness_env_spec(*h).mcp_path.into();
                report.rows.push(McpRow { name: server.name.clone(), environment: h.canonical().into(), path, state: "unqualified".into() });
            }
        }
        report.rows.sort_by(|a, b| (&a.name, &a.environment).cmp(&(&b.name, &b.environment)));
        Ok(report)
    }
    /// Raw clone URLs per canonical source named by an installed closure: the install source (or
    /// legacy `source.json`) and every explicit `requires.*.*.git` of a stored context manifest.
    fn raw_sources(&self, profile: &str, lock: &ContextLock, metadata: Option<&Metadata>) -> Result<BTreeMap<String, BTreeSet<String>>, ProfileError> {
        let mut raws: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let Some(metadata) = metadata else {
            let legacy = self.home.join("profiles").join(profile).join("source.json");
            if legacy.try_exists()?
                && !fs::symlink_metadata(&legacy)?.file_type().is_symlink()
                && let Ok(doc) = json_ccj::parse(&read_file(&legacy)?)
                && let Some(url) = doc.get("source").and_then(Value::as_str)
                && let Ok(id) = SourceId::parse(url)
            {
                raws.entry(id.to_string()).or_default().insert(url.to_owned());
            }
            return Ok(raws);
        };
        raws.entry(metadata.source_id.clone()).or_default().insert(metadata.source.clone());
        for member in lock.members.iter().filter(|m| m.kind == "context") {
            let key = metadata.stores.get(&format!("context:{}", member.name)).ok_or(ProfileError::Invalid("context store missing"))?;
            let files = self.read_store(key)?;
            let manifest = json_ccj::parse(files.get("agent-context.json").ok_or(ProfileError::Invalid("context manifest missing"))?)?;
            let declarations = manifest.get("requires").and_then(Value::as_object).into_iter().flat_map(|r| r.values());
            let urls = declarations.filter_map(Value::as_object).flat_map(|d| d.values()).filter_map(|d| d.get("git").and_then(Value::as_str));
            for (url, id) in urls.filter_map(|url| SourceId::parse(url).ok().map(|id| (url, id))) {
                raws.entry(id.to_string()).or_default().insert(url.to_owned());
            }
        }
        Ok(raws)
    }
    /// `HW-PARITY-004`/`006`: re-admits an installed lock under the live effective policy before
    /// `env resolve`/`launch` hand out a managed home. Any member `audit.revocations` names (incl.
    /// whole-skill tree hashes and legacy `source.json` URLs) refuses `package_revoked`; hardened
    /// refuses an unsigned path member; git members re-verify signatures against live signers when
    /// cached and verification is active.
    pub fn validate_installed_policy(&self, profile: &str, config: &MachineConfig) -> Result<(), ProfileError> {
        self.validate_installed_policy_cached(profile, config, &mut PolicyVerifyCache::default())
    }
    pub fn validate_installed_policy_cached(&self, profile: &str, config: &MachineConfig, cache: &mut PolicyVerifyCache) -> Result<(), ProfileError> {
        let policy = EffectiveProfileConfig::load_default(config).map_err(unwrap_shell_error)?;
        self.validate_installed_policy_inner(profile, &policy, cache)
    }
    pub fn validate_installed_policy_effective_cached(
        &self,
        profile: &str,
        loaded: &LoadedConfig,
        cache: &mut PolicyVerifyCache,
    ) -> Result<(), ProfileError> {
        self.validate_installed_policy_inner(profile, &EffectiveProfileConfig::from_loaded(loaded), cache)
    }
    fn load_installed(&self, name: &str) -> Result<(ContextLock, Option<Metadata>), ProfileError> {
        ProfileId::parse(name)?;
        let meta = self.home.join("profiles").join(name).join("metadata.json");
        reject_symlinks(&meta)?;
        if meta.try_exists()? { let (l, m) = self.load(name)?; Ok((l, Some(m))) } else { Ok((self.load_lock(name)?, None)) }
    }
    fn observed_identity(path: &Path) -> Result<Option<String>, ProfileError> {
        reject_symlinks(path)?;
        match read_managed_observation(path, 64 * 1024 * 1024) {
            ManagedRead::Present(_, id) => Ok(Some(id)),
            ManagedRead::Absent => Ok(None),
            ManagedRead::Untrusted => Err(CoreError::PathEscapeRefused.into()),
            ManagedRead::Unavailable => Err(CoreError::EvidenceUnavailable.into()),
        }
    }
    fn resolve_generation(&self, name: &str, harness: Harness) -> Result<String, ProfileError> {
        let pub_json = self.home.join(".publication.json");
        reject_symlinks(&pub_json)?;
        if pub_json.try_exists()? { return Err(CoreError::EvidenceUnavailable.into()); }
        let dir = self.home.join("profiles").join(name);
        reject_symlinks(&dir)?;
        let has_profile = dir.try_exists()?;
        let (lock_id, meta_id) = if has_profile {
            let l = Self::observed_identity(&dir.join("lock.json"))?.ok_or(CoreError::EvidenceUnavailable)?;
            let m = Self::observed_identity(&dir.join("metadata.json"))?;
            (Some(l), m)
        } else {
            (None, None)
        };
        let marker_path = self.home.join("environments").join(name).join(harness.canonical()).join(".agent-environment.json");
        let marker_id = Self::observed_identity(&marker_path)?;
        Ok(format!("{has_profile}:{lock_id:?}:{meta_id:?}:{marker_id:?}"))
    }
    /// Verify managed home drift and policy admission (installed OR marker-only) under one
    /// read-side publication guard binding the exact parsed lock, metadata, and marker bytes.
    pub fn verify_resolve_home(&self, profile: &str, harness: Harness, fallback_mask: u32, loaded: &LoadedConfig, cache: &mut PolicyVerifyCache) -> Result<(), ProfileError> {
        ProfileId::parse(profile)?;
        let pub_json = self.home.join(".publication.json");
        reject_symlinks(&pub_json)?;
        if pub_json.try_exists()? { return Err(CoreError::EvidenceUnavailable.into()); }
        let dir = self.home.join("profiles").join(profile);
        reject_symlinks(&dir)?;
        let has_profile = dir.try_exists()?;
        let (installed, lock_id, meta_id) = if has_profile {
            let meta_path = dir.join("metadata.json");
            reject_symlinks(&meta_path)?;
            if meta_path.try_exists()? {
                let (lock, metadata, l_id, m_id) = self.load_with_ids(profile)?;
                (Some((lock, Some(metadata))), Some(l_id), Some(m_id))
            } else {
                let lock_path = dir.join("lock.json");
                reject_symlinks(&lock_path)?;
                let (lock_bytes, l_id) = match read_managed_observation(&lock_path, 64 * 1024 * 1024) {
                    ManagedRead::Present(b, id) => (b, id),
                    ManagedRead::Untrusted => return Err(CoreError::PathEscapeRefused.into()),
                    ManagedRead::Absent | ManagedRead::Unavailable => return Err(CoreError::EvidenceUnavailable.into()),
                };
                let lock = ContextLock::parse(&lock_bytes)?;
                core::lock_schema_readable(lock.schema_version)?;
                (Some((lock, None)), Some(l_id), None)
            }
        } else {
            let root = self.home.join("environments").join(profile);
            reject_symlinks(&root)?;
            if !root.try_exists()? { return Err(refusal(CoreError::EvidenceUnavailable, format!("profile '{profile}' not found"))); }
            (None, None, None)
        };
        let marker_path = self.home.join("environments").join(profile).join(harness.canonical()).join(".agent-environment.json");
        reject_symlinks(&marker_path)?;
        let (marker_bytes, marker_id) = match read_managed_observation(&marker_path, 64 * 1024 * 1024) {
            ManagedRead::Present(b, id) => (b, Some(id)),
            ManagedRead::Untrusted => return Err(CoreError::PathEscapeRefused.into()),
            ManagedRead::Absent | ManagedRead::Unavailable => return Err(CoreError::EvidenceUnavailable.into()),
        };
        let inspected_gen = format!("{has_profile}:{lock_id:?}:{meta_id:?}:{marker_id:?}");
        let pinned_marker = Some((harness, marker_bytes.as_slice()));
        let iso = isolations(loaded.effective(), profile);
        let native = self.native_home.clone().or_else(|| self.home.parent().map(Path::to_path_buf));
        let specs = self.managed_specs(core::harness_bit(harness), loaded.effective(), Some(loaded))?;
        let policy = Some((&iso, native.as_deref(), specs.as_ref()));
        if let Some((lock, metadata)) = installed {
            let status = self.profile_status_from_loaded(profile, &lock, metadata.as_ref(), fallback_mask, pinned_marker, policy)?;
            if !status.homes.homes.iter().any(|h| h.harness == harness.canonical() && h.drift.is_empty()) { return Err(CoreError::EvidenceUnavailable.into()); }
            self.validate_installed_policy_loaded(profile, &lock, metadata.as_ref(), &EffectiveProfileConfig::from_loaded(loaded), cache)?;
        } else {
            let root = self.home.join("environments").join(profile);
            let homes = homes::inspect_managed_homes_with_marker(&root, fallback_mask, pinned_marker, policy)?;
            if !homes.homes.iter().any(|h| h.harness == harness.canonical() && h.drift.is_empty()) { return Err(CoreError::EvidenceUnavailable.into()); }
            let machine_level = loaded.effective().raw().pointer("/startup_verification/level").and_then(Value::as_u64).and_then(|n| u8::try_from(n).ok()).unwrap_or(0);
            if machine_level > 0 { core::policy::evaluate_startup_verification(loaded.posture(), false, ObservationKind::Absent)?; }
        }
        if self.resolve_generation(profile, harness)? != inspected_gen { return Err(CoreError::EvidenceUnavailable.into()); }
        Ok(())
    }
    fn validate_installed_policy_inner(&self, profile: &str, policy: &EffectiveProfileConfig, cache: &mut PolicyVerifyCache) -> Result<(), ProfileError> {
        let (lock, metadata) = self.load_installed(profile)?;
        self.validate_installed_policy_loaded(profile, &lock, metadata.as_ref(), policy, cache)
    }
    fn validate_installed_policy_loaded(&self, profile: &str, lock: &ContextLock, metadata: Option<&Metadata>, policy: &EffectiveProfileConfig, cache: &mut PolicyVerifyCache) -> Result<(), ProfileError> {
        let config = policy.config();
        let raws = self.raw_sources(profile, lock, metadata)?;
        let cached_repo = |member: &LockMember| -> Option<(SourceId, PathBuf)> {
            let src = SourceId::parse(&member.source).ok()?;
            let raw = metadata.filter(|m| m.source_id == member.source).map_or(member.source.as_str(), |m| m.source.as_str());
            let repo = if gitops::is_local_source(raw) { gitops::local_cache_dir(&self.home, raw).ok()? } else { gitops::repo_cache_dir(&self.home, &src) };
            repo.is_dir().then_some((src, repo))
        };
        let need_skill_trees = has_non_source_revocations(config);
        for member in &lock.members {
            let mut extra = Vec::new();
            if need_skill_trees && member.kind == "skill" && !member.commit.is_empty()
                && let Some((_, repo)) = cached_repo(member)
            {
                let key = (fs::canonicalize(&repo).unwrap_or_else(|_| repo.clone()), member.commit.clone(), member.directory.clone());
                let whole = cache.skill_tree_hashes.entry(key).or_insert_with(|| {
                    let bytes: BTreeMap<_, _> = skill_tree(&repo, &member.commit, &member.directory).ok()?.into_iter().map(|(k, v)| (k, v.bytes)).collect();
                    tree_hash(&bytes, 2).ok()
                });
                if let Some(whole) = whole { extra.push(whole.clone()); }
            }
            check_member_revoked(config, member, metadata, &raws, &extra)?;
        }
        let hardened = matches!(config_posture(config)?, Posture::Hardened);
        let machine_level = config.raw().pointer("/startup_verification/level").and_then(Value::as_u64).and_then(|n| u8::try_from(n).ok()).unwrap_or(0);
        let startup_level = machine_level.max(lock.startup_verification_level.unwrap_or(0));
        let mut all_members_verified = !lock.members.is_empty();
        let mut evidence_unavailable = false;
        for member in &lock.members {
            let what = format!("installed {} package '{}'", member.kind, member.name);
            if !member.commit.is_empty() {
                let detail = format!("{what} is no longer admitted by the effective source policy");
                let src = SourceId::parse(&member.source)?;
                let raw = metadata.filter(|m| m.source_id == member.source).map_or(member.source.as_str(), |m| m.source.as_str());
                let pol = source_verification_policy(policy, &src, raw).map_err(|e| member_refusal(e, &detail))?;
                if let Some((_, repo)) = cached_repo(member) {
                    let canon = fs::canonicalize(&repo).unwrap_or_else(|_| repo.clone());
                    let mut blobs: Vec<Vec<u8>> = pol.signers.iter().map(|k| k.blob().to_vec()).collect();
                    blobs.sort();
                    let mkey = format!("{}:{}", member.kind, member.name);
                    let rec_obj = metadata.and_then(|m| m.objects.get(&mkey)).cloned();
                    let root_ref = if rec_obj.is_none() { metadata.filter(|m| m.source_id == member.source).map(|m| m.ref_spec.clone()) } else { None };
                    let key = CommitKey { repo: canon, src: src.as_str().to_owned(), commit: member.commit.clone(), rec: rec_obj.clone(), rref: root_ref.clone(), hard: u8::from(matches!(pol.posture, Posture::Hardened)), allow: pol.allowed, req: pol.require_signers, waiver: pol.waiver.is_active(), signers: blobs };
                    let trust_res = if let Some(hit) = cache.verified_commits.get(&key) {
                        hit.clone()
                    } else {
                        gitops::verify_cached_origin(&repo, &src)?;
                        let rrefs: Vec<&str> = root_ref.as_deref().into_iter().collect();
                        let computed = match evaluate_selected_member_object(&repo, &member.commit, rec_obj.as_ref(), &rrefs, &pol) {
                            Ok(r) if r.outcome == SourcePolicyOutcome::Verified => CachedTrust::Verified,
                            Ok(_) => CachedTrust::AdmittedUnsigned,
                            Err(ProfileError::Core(c)) => CachedTrust::Core(c),
                            Err(ProfileError::Wire(w)) => CachedTrust::Wire(w),
                            Err(ProfileError::Invalid(s)) => CachedTrust::Invalid(s),
                            Err(e) => return Err(e),
                        };
                        cache.verified_commits.insert(key, computed.clone());
                        computed
                    };
                    match trust_res {
                        CachedTrust::Verified => {}
                        CachedTrust::AdmittedUnsigned => all_members_verified = false,
                        CachedTrust::Core(c) => return Err(refusal(c, detail)),
                        CachedTrust::Wire(w) => return Err(ProfileError::Wire(w)),
                        CachedTrust::Invalid(s) => return Err(ProfileError::Invalid(s)),
                    }
                } else {
                    if pol.verifying() && pol.signers.is_empty() { return Err(refusal(CoreError::SourceSignersMissing, detail)); }
                    if pol.verifying() || startup_level > 0 { evidence_unavailable = true; }
                    all_members_verified = false;
                }
                continue;
            }
            all_members_verified = false;
            if hardened {
                let detail = format!("{what} is an unsigned path package; the hardened posture admits signed sources only");
                return Err(refusal(CoreError::HardenedFloorViolation, detail));
            }
            let legacy = format!("local.invalid/legacy/{}", member.name);
            let id = SourceId::parse(metadata.map_or(legacy.as_str(), |m| m.source_id.as_str()))?;
            let detail = format!("{what} is an unsigned path package the effective source policy no longer admits");
            if !path_admitted(policy, &id, "").map_err(|e| member_refusal(e, &detail))? {
                return Err(refusal(CoreError::SignerNotAuthorized, detail));
            }
        }
        let profile_level = lock.startup_verification_level;
        if machine_level > 0 && profile_level.is_some_and(|pl| pl < machine_level) {
            return Err(refusal(
                CoreError::HardenedFloorViolation,
                format!("installed profile '{profile}' startup_verification level cannot weaken machine floor {machine_level}"),
            ));
        }
        if startup_level > 0 {
            let obs = if evidence_unavailable {
                ObservationKind::Unavailable
            } else if metadata.is_some() {
                ObservationKind::Present
            } else {
                ObservationKind::Absent
            };
            core::policy::evaluate_startup_verification(config_posture(config)?, all_members_verified, obs)?;
        }
        Ok(())
    }
    fn skills(
        &self,
        lock: &ContextLock,
        metadata: &Metadata,
    ) -> Result<homes::ManagedSkills, ProfileError> {
        let mut skills = BTreeMap::new();
        for member in lock.members.iter().filter(|m| m.kind == "skill") {
            let files = self.read_store(
                metadata
                    .stores
                    .get(&format!("skill:{}", member.name))
                    .ok_or(ProfileError::Invalid("skill store missing"))?,
            )?;
            if lock.schema_version == 6 {
                let manifest = lock
                    .skill_integrity
                    .iter()
                    .flatten()
                    .filter_map(|entry| entry.get("manifest"))
                    .find(|manifest| {
                        manifest.get("name").and_then(Value::as_str) == Some(&member.name)
                    })
                    .ok_or(CoreError::EvidenceUnavailable)?;
                if manifest.get("content_sha256").and_then(Value::as_str)
                    != Some(tree_hash(&files, 2)?.as_str())
                {
                    return Err(WireError::LockDigestMismatch.into());
                }
            }
            skills.insert(member.name.clone(), files);
        }
        Ok(skills)
    }
    /// A legacy tier is eligible only when selected before locking and still unshadowed after recovery.
    pub fn sync_profile_effective(
        &self, name: &str, ref_override: Option<String>, loaded: &LoadedConfig,
        enabled_mask: u32, legacy_source_home: Option<&Path>,
    ) -> Result<InstallReport, ProfileError> {
        ProfileId::parse(name)?;
        let guard = self.guard()?;
        self.recover()?;
        let present_here = |kind: &str| -> Result<bool, ProfileError> {
            let path = self.home.join(kind).join(name);
            reject_symlinks(&path)?;
            Ok(path.try_exists()?)
        };
        let saved = match legacy_source_home {
            Some(home) if !present_here("profiles")? && !present_here("environments")? => {
                Self::new(home).saved_install_inputs(name)?
            }
            _ => self.saved_install_inputs(name)?,
        };
        let (source, source_id) = source_identity(&saved.source)?;
        let ref_spec = ref_override.unwrap_or(saved.ref_spec);
        if ref_spec.is_empty() {
            return Err(ProfileError::Invalid("legacy range profile requires explicit --revision or --tag"));
        }
        self.install_profile_guarded(guard, InstallRequest {
            name: name.into(), source, source_id: source_id.into(), ref_spec, directory: saved.directory,
            config: loaded.effective().clone(), enabled_mask,
        }, None, Some(loaded), None)
    }
    pub fn sync_profile(
        &self,
        name: &str,
        config: MachineConfig,
    ) -> Result<InstallReport, ProfileError> {
        let guard = self.guard()?;
        self.recover()?;
        let (_, m) = self.load(name)?;
        self.install_profile_guarded(guard, InstallRequest {
            name: m.name,
            source: m.source,
            source_id: m.source_id,
            ref_spec: m.ref_spec,
            directory: m.directory,
            enabled_mask: m.enabled_mask,
            config,
        }, None, None, None)
    }
    pub fn list_profiles(&self) -> Result<Vec<String>, ProfileError> {
        let root = self.home.join("profiles");
        reject_symlinks(&root)?;
        if !root.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| ProfileError::Invalid("profile name"))?;
            ProfileId::parse(&name)?;
            if entry.path().join("lock.json").try_exists()? {
                if entry.path().join("metadata.json").try_exists()? {
                    self.load(&name)?;
                } else {
                    self.load_lock(&name)?;
                }
                names.push(name);
            }
        }
        names.sort();
        Ok(names)
    }
    pub fn current_profile(&self) -> Result<Option<String>, ProfileError> {
        match read_file(&self.home.join("current")) {
            Ok(bytes) => {
                let name = String::from_utf8(bytes)
                    .map_err(|_| ProfileError::Invalid("current profile"))?;
                let name = name.trim();
                self.load(name)?;
                Ok(Some(name.into()))
            }
            Err(ProfileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    pub fn use_profile(&self, name: &str) -> Result<(), ProfileError> {
        let _guard = self.guard()?;
        self.recover()?;
        self.load(name)?;
        atomic_write(&self.home.join("current"), format!("{name}\n").as_bytes())
    }
    pub fn remove_profile(&self, name: &str) -> Result<(), ProfileError> {
        let _guard = self.guard()?;
        self.recover()?;
        let (_, metadata) = self.load(name)?;
        if self.current_profile()?.as_deref() == Some(name) {
            return Err(ProfileError::Invalid("current profile cannot be removed"));
        }
        let targets = self.publication_targets(name, metadata.enabled_mask, None)?;
        let preimages = self.preimages(&targets)?;
        private_dir(&self.home.join(".publication"))?;
        let admission = self.admit_publication(PublicationOp::Remove, name, metadata.enabled_mask, targets, preimages)?;
        self.publish(admission)?;
        let _ = fs::remove_dir(self.home.join("profiles").join(name));
        let _ = sync_dir(&self.home.join("profiles"));
        Ok(())
    }
    /// The document of the first enabled harness (`claude_code` when none is enabled).
    pub fn compose_profile(&self, name: &str) -> Result<Vec<u8>, ProfileError> {
        let (_, metadata) = self.load(name)?;
        let harness = enabled_harnesses(metadata.enabled_mask)?
            .into_iter()
            .next()
            .unwrap_or(Harness::ClaudeCode);
        self.compose_profile_for(name, harness)
    }
    /// Offline per-harness render from the verified store; empty when the root has no context.
    pub fn compose_profile_for(&self, name: &str, harness: Harness) -> Result<Vec<u8>, ProfileError> {
        let (lock, metadata) = self.load(name)?;
        let packages = self.packages(&lock, &metadata)?;
        Ok(self.render(&lock, &packages, core::harness_bit(harness))?.remove(harness.canonical()).unwrap_or_default())
    }
    fn profile_status_from_loaded(
        &self,
        name: &str,
        lock: &ContextLock,
        metadata: Option<&Metadata>,
        fallback_mask: u32,
        pinned_marker: Option<(Harness, &[u8])>,
        policy: Option<homes::InspectPolicy<'_>>,
    ) -> Result<ProfileStatus, ProfileError> {
        let mask = metadata.map_or(fallback_mask, |m| m.enabled_mask);
        let full = match metadata {
            Some(m) => {
                let expected_contexts = self.render(lock, &self.packages(lock, m)?, m.enabled_mask)?;
                let expected_skills: BTreeMap<_, _> = self.skills(lock, m)?.into_iter()
                    .flat_map(|(n, files)| files.into_iter().map(move |(p, b)| (format!("{n}/{p}"), b)))
                    .collect();
                Some((expected_contexts, expected_skills, core::parse_harness_mask(m.enabled_mask)?))
            }
            None => None,
        };
        let env_root = self.home.join("environments").join(name);
        let mut homes = homes::inspect_managed_homes_with_marker(&env_root, mask, pinned_marker, policy)?;
        let lock_digest = sha256_hex(&lock.canonical()?);
        for inspection in &mut homes.homes {
            let h = core::Harness::parse(&inspection.harness)?;
            let home = env_root.join(&inspection.harness);
            let (context_path, skills_path) = homes::layout(h);
            if let Some((expected_contexts, expected_skills, parsed_mask)) = &full {
                core::harness_effect_allowed(*parsed_mask, h)?;
                let context_matches = match (read_file(&home.join(context_path)), expected_contexts.get(&inspection.harness)) {
                    (Ok(bytes), Some(expected)) => &bytes == expected,
                    (Err(ProfileError::Io(e)), None) => e.kind() == std::io::ErrorKind::NotFound,
                    _ => false,
                };
                if !context_matches { inspection.drift.push("root-context: differs from installed lock and store".into()); }
                let sroot = home.join(skills_path);
                let skills_match = match inspect_managed_entry(&sroot, false, None) {
                    Ok((ManagedEntry::Absent, _)) => expected_skills.is_empty(),
                    Ok((ManagedEntry::Dir, _)) => homes::read_skills_surface_tree_with_dirs(h, &sroot).is_ok_and(|t| &t.files == expected_skills && t.dirs == homes::expected_skill_dirs(expected_skills)),
                    _ => false,
                };
                if !skills_match { inspection.drift.push("skills: differ from installed lock and store".into()); }
            }
            homes::locked_mode_drift(lock, &home.join(skills_path), &mut inspection.drift);
            let marker_parsed = match pinned_marker {
                Some((ph, bytes)) if ph == h => context::EnvMarker::parse(bytes).map_err(Into::into),
                _ => read_file(&home.join(".agent-environment.json")).and_then(|b| context::EnvMarker::parse(&b).map_err(Into::into)),
            };
            let marker_ok = marker_parsed.is_ok_and(|marker| {
                marker.raw().get("profile").and_then(|v| v.get("lock_sha256")).and_then(Value::as_str) == Some(lock_digest.as_str())
            });
            if !marker_ok {
                inspection.drift.push("marker: installed lock digest mismatch".into());
            }
        }
        Ok(ProfileStatus { name: name.into(), lock_sha256: lock.hash()?, homes })
    }
    pub fn profile_status(&self, name: &str) -> Result<ProfileStatus, ProfileError> {
        let (lock, metadata) = self.load(name)?;
        self.profile_status_from_loaded(name, &lock, Some(&metadata), metadata.enabled_mask, None, None)
    }
    pub fn profile_status_with_mask(&self, name: &str, fallback_mask: u32) -> Result<ProfileStatus, ProfileError> {
        let (lock, metadata) = self.load_installed(name)?;
        self.profile_status_from_loaded(name, &lock, metadata.as_ref(), fallback_mask, None, None)
    }
    pub fn profile_graph(&self, name: &str) -> Result<Vec<u8>, ProfileError> {
        let (_, metadata) = self.load(name)?;
        self.profile_graph_with_mask(name, metadata.enabled_mask)
    }
    pub fn profile_graph_with_mask(
        &self,
        name: &str,
        fallback_mask: u32,
    ) -> Result<Vec<u8>, ProfileError> {
        let meta = self.home.join("profiles").join(name).join("metadata.json");
        reject_symlinks(&meta)?;
        let (lock, enabled_mask) = if meta.try_exists()? {
            let (lock, metadata) = self.load(name)?;
            (lock, metadata.enabled_mask)
        } else {
            (self.load_lock(name)?, fallback_mask)
        };
        let bytes = lock.canonical()?;
        let inputs = json!([{"root":name,"path":"lock.json","sha256":sha256_hex(&bytes),"bytes":bytes.len()}]);
        let id = |tuple: &[String]| {
            let framed: String = tuple.iter().map(|s| format!("{}:{s}", s.len())).collect();
            format!("n:{}", sha256_hex(framed.as_bytes()))
        };
        let mut identities = BTreeMap::new();
        for m in &lock.members {
            let tuple = vec![
                m.kind.clone(),
                m.name.clone(),
                m.source.clone(),
                m.commit.clone(),
                m.directory.clone(),
            ];
            identities.insert(format!("{}:{}", m.kind, m.name), (id(&tuple), tuple));
        }
        let precedence = lock.precedence.clone().unwrap_or_default();
        let (winner, placement) = precedence.rules()?;
        let order = context::emitted_order(&lock.members, winner, placement)?;
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        for m in &lock.members {
            let (node_id, tuple) = identities
                .get(&format!("{}:{}", m.kind, m.name))
                .ok_or(ProfileError::Invalid("graph identity"))?;
            let kind = if m.kind == "skill" {
                "skill"
            } else if m.kind == "mcp" {
                "mcp-package"
            } else if m.name == lock.root {
                "root-package"
            } else {
                "context-package"
            };
            let source = json!({
                "locator": if m.source.is_empty() {"local"} else {&m.source}, "directory": m.directory,
                "version": if m.version.is_empty() {None} else {Some(&m.version)},
                "revision": {"kind": if m.commit.is_empty() {"state-sha256"} else {"commit"},
                    "value": if m.commit.is_empty() {&m.state_sha256} else {&m.commit}},
                "path": null, "authoring_source": null, "ownership": "UNKNOWN"
            });
            let mut node = json!({
                "id": node_id, "identity": tuple, "kind": kind, "label": m.name, "source": source, "layer": null,
                "content": {"status": "unread", "bytes": null, "lines": null, "sha256": null},
                "emissions": [], "loads": []
            });
            let fields = node
                .as_object_mut()
                .ok_or(ProfileError::Invalid("graph node"))?;
            if m.kind == "skill" {
                fields.insert(
                    "skill".into(),
                    json!({"origin":"lock","materialization":"UNKNOWN"}),
                );
            } else if m.kind == "context" {
                let index = order
                    .iter()
                    .position(|item| item.name == m.name)
                    .ok_or(ProfileError::Invalid("graph order"))?;
                fields.insert("composition".into(), json!({
                    "requirement": {"form": "revision", "value": if m.commit.is_empty() {&m.state_sha256} else {&m.commit}},
                    "weight": m.weight, "order": index, "declaration": "lock.json"
                }));
            }
            nodes.push(node);
            for (index, parent) in m.required_by.iter().enumerate() {
                let (parent_id, _) = identities
                    .get(&format!("context:{parent}"))
                    .ok_or(ProfileError::Invalid("graph parent"))?;
                let kind = match m.kind.as_str() { "skill" => "requires-skill", "mcp" => "requires-mcp", _ => "requires-context" };
                edges.push(json!({"from":parent_id,"to":node_id,"kind":kind,"order":index}));
            }
        }
        let mut environments = Vec::new();
        environments.extend(
            enabled_harnesses(enabled_mask)?
                .into_iter()
                .map(|h| h.canonical()),
        );
        if environments.is_empty() {
            environments.push("none");
        }
        Ok(json_ccj::canonical(&json!({
            "schema_version": "curator-profile-graph/1",
            "generator": {"name": "curator", "version": env!("CARGO_PKG_VERSION")},
            "scope": {"profile": name, "mode": "installed", "environments": environments},
            "inputs_digest": sha256_hex(&json_ccj::canonical(&inputs)?),
            "inputs": inputs, "nodes": nodes, "edges": edges, "documents": [],
            "diagnostics": [{"class": "graph_load_unknown", "node": null,
                "message": "Lock projection only; runtime loading and emitted documents were not inspected."}]
        }))?)
    }
}
fn enabled_harnesses(mask: u32) -> Result<Vec<Harness>, ProfileError> {
    let parsed = core::parse_harness_mask(mask)?;
    Ok(homes::CATALOG
        .into_iter()
        .filter(|h| core::harness_effect_allowed(parsed, *h).is_ok())
        .collect())
}
fn mcp_policy(config: &MachineConfig) -> Result<McpPolicy, ProfileError> {
    let hardened = matches!(config_posture(config)?, Posture::Hardened);
    Ok(McpPolicy::from_environments(config.raw().get("environments"), hardened))
}
/// `HW-PARITY-002` (E2): an applicable `class: "system"` module of a transitive, unwaived member
/// refuses under `transitive_system_modules: error` (the hardened default) and is reported as
/// `context_system_module_dropped` under `drop`; system modules never enter the monolithic file.
fn admit_system_modules(
    config: &MachineConfig,
    lock: &ContextLock,
    packages: &BTreeMap<String, ContextPackage>,
    mask: u32,
) -> Result<Vec<String>, ProfileError> {
    let invalid = || refusal(CoreError::InvalidKnobValue, "environments.transitive_system_modules must be \"drop\" or \"error\"");
    let policy = TransitiveSystemPolicy::from_config(config.raw()).map_err(|_| invalid())?;
    let (precedence, waivers) = (lock.precedence.clone().unwrap_or_default(), context::system_module_waivers(config.raw()));
    let mut dropped = BTreeSet::new();
    for h in enabled_harnesses(mask)? {
        let check = |policy| context::check_system_modules_with_waivers(lock, &precedence, h, packages, policy, &waivers);
        match check(policy) {
            Ok(list) => dropped.extend(list.into_iter().map(|(m, p)| format!("context_system_module_dropped: {m} {p}"))),
            Err(WireError::InvalidKnobValue) if policy == TransitiveSystemPolicy::Error => {
                let (member, path) = check(TransitiveSystemPolicy::Drop)?.into_iter().next().unwrap_or_default();
                let detail = format!(
                    "context_system_module_transitive: transitive package '{member}' declares system module '{path}' for {}",
                    h.canonical()
                );
                return Err(refusal(CoreError::HardenedFloorViolation, detail));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(dropped.into_iter().collect())
}
pub fn credential_stores(config: &MachineConfig, name: &str) -> BTreeMap<String, String> {
    per_harness(config, "credential_store", name)
}
pub fn isolations(config: &MachineConfig, name: &str) -> BTreeMap<String, String> {
    per_harness(config, "isolation", name)
}
/// `environments.<knob>.<profile|*>.<harness>`: the profile entry wins over `*` per harness.
fn per_harness(config: &MachineConfig, knob: &str, name: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let all = config.raw().get("environments").and_then(|v| v.get(knob));
    for selector in ["*", name] {
        for (h, value) in all.and_then(|a| a.get(selector)).and_then(Value::as_object).into_iter().flatten() {
            if let Some(value) = value.as_str() {
                out.insert(h.clone(), value.into());
            }
        }
    }
    out
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicationTarget {
    /// Confined paths relative to the managed root, independent of current masks.
    path: String,
    source: Option<String>,
    /// A recorded credential passthrough path: its symlink is hashed and moved as itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    link: bool,
    /// Content digest of the staged artifact for this target, used to prove recovery owns a write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    staged_hash: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    name: String,
    enabled_mask: u32,
    committed: bool,
    preimages: BTreeMap<String, Option<String>>,
    #[serde(default)]
    targets: BTreeMap<String, PublicationTarget>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    track_touched: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    touched: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    atomic_noreplace: bool,
}
type StagedMcpTarget = (String, String, Option<String>);
enum PublicationOp { Install, Remove }
struct PublicationAdmission {
    op: PublicationOp,
    journal: Journal,
    staged: core::StagedPublication,
    policy: Option<EffectiveProfileConfig>,
    #[cfg(test)] hook: tests::PublishHook,
}
impl ProfileManager {
    /// Live managed surfaces and passthrough links (removed unless republished) plus, with a
    /// `stage`, every staged entry: context, marker, Claude settings, seeds, skills and links.
    fn publication_targets(
        &self,
        name: &str,
        mask: u32,
        stage: Option<&Path>,
    ) -> Result<BTreeMap<String, PublicationTarget>, ProfileError> {
        ProfileId::parse(name)?;
        let mut targets = BTreeMap::new();
        let mut add = |path: String, source: Option<String>, link: bool| {
            targets.insert(
                sha256_hex(path.as_bytes()),
                PublicationTarget {
                    path,
                    source,
                    link,
                    staged_hash: None,
                },
            );
        };
        for file in ["lock.json", "metadata.json"] {
            add(format!("profiles/{name}/{file}"), stage.map(|_| format!("profile/{file}")), false);
        }
        let old_skills: BTreeSet<_> = if self
            .home
            .join("profiles")
            .join(name)
            .join("lock.json")
            .try_exists()?
        {
            self.load_lock(name)?
                .members
                .into_iter()
                .filter(|m| m.kind == "skill")
                .map(|m| m.name)
                .collect()
        } else {
            BTreeSet::new()
        };
        for h in enabled_harnesses(mask)? {
            let harness = h.canonical();
            let base = format!("environments/{name}/{harness}");
            let home = self.home.join(&base);
            for path in homes::managed_paths(&home, h, &old_skills)? {
                add(format!("{base}/{path}"), None, false);
            }
            let mut links: BTreeSet<String> = homes::live_links(&home)?.into_iter().collect();
            for path in &links {
                add(format!("{base}/{path}"), None, true);
            }
            let Some(stage) = stage else { continue };
            let staged = stage.join("environment").join(harness);
            links.extend(homes::live_links(&staged)?);
            let (context, skills) = homes::layout(h);
            let seeds = [context, ".agent-environment.json", "settings.json", ".claudememory.json", ".claude.json", "config.toml"];
            let mut paths: BTreeSet<String> = seeds.into_iter().map(str::to_owned).chain(links.iter().cloned()).collect();
            if staged.join(skills).is_dir() {
                for entry in fs::read_dir(staged.join(skills))? {
                    let entry = entry?.file_name().into_string().map_err(|_| ProfileError::Invalid("staged skill name"))?;
                    paths.insert(format!("{skills}/{entry}"));
                }
            }
            for path in paths.into_iter().filter(|p| fs::symlink_metadata(staged.join(p)).is_ok()) {
                let link = links.contains(&path);
                add(format!("{base}/{path}"), Some(format!("environment/{harness}/{path}")), link);
            }
        }
        Ok(targets)
    }
    fn preimage(path: &Path, link: bool) -> Result<Option<String>, ProfileError> {
        if link {
            let parent = path.parent().ok_or(ProfileError::Invalid("link parent"))?;
            reject_symlinks(parent)?;
            if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
                use std::os::unix::ffi::OsStrExt;
                directory(parent, false)?;
                return Ok(Some(format!("link:{}", sha256_hex(fs::read_link(path)?.as_os_str().as_bytes()))));
            }
        }
        reject_symlinks(path)?;
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if meta.file_type().is_dir() {
            let tree = homes::read_surface_tree_with_dirs(path)?;
            let dir_digest = sha256_hex(tree.dirs.into_iter().collect::<Vec<_>>().join("\0").as_bytes());
            Ok(Some(format!("dir:{}:{dir_digest}", tree_hash(&tree.files, 2)?)))
        } else if meta.file_type().is_file() {
            Ok(Some(format!("file:{}", sha256_hex(&read_file(path)?))))
        } else {
            Err(CoreError::PathEscapeRefused.into())
        }
    }
    fn preimages(
        &self,
        targets: &BTreeMap<String, PublicationTarget>,
    ) -> Result<BTreeMap<String, Option<String>>, ProfileError> {
        targets
            .iter()
            .map(|(key, target)| Ok((key.clone(), Self::preimage(&self.home.join(&target.path), target.link)?)))
            .collect()
    }
    fn admit_publication(
        &self, op: PublicationOp, name: &str, mask: u32, mut targets: BTreeMap<String, PublicationTarget>,
        initial: BTreeMap<String, Option<String>>,
    ) -> Result<PublicationAdmission, ProfileError> {
        let mut folded = BTreeSet::new();
        if targets.values().any(|t| !folded.insert(t.path.to_lowercase())) {
            return Err(ProfileError::Invalid("managed surface case-fold collision refused"));
        }
        let stage = self.home.join(".publication");
        private_dir(&stage.join("backup"))?;
        private_dir(&stage.join("graveyard"))?;
        // Persist every staged directory before making the journal visible.
        fn sync_tree(path: &Path) -> Result<(), ProfileError> {
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    sync_tree(&entry.path())?;
                }
            }
            sync_dir(path)
        }
        sync_tree(&stage)?;
        for target in targets.values_mut() {
            if let Some(source) = &target.source {
                target.staged_hash = Some(Self::preimage(&stage.join(source), target.link)?
                    .ok_or(CoreError::PublicationPreimageMismatch)?);
            }
        }
        let parsed_mask = core::parse_harness_mask(mask)?;
        let preimages = self.preimages(&targets)?;
        let matched = initial.iter().all(|(key, value)| preimages.get(key) == Some(value));
        core::begin_publication(true, matched)?;
        let staged = core::begin_staged_publication(true, matched)?;
        let journal = Journal {
            name: name.into(), enabled_mask: core::harness_mask_bits(parsed_mask), committed: false,
            preimages, targets, track_touched: true, touched: BTreeSet::new(), atomic_noreplace: true,
        };
        Ok(PublicationAdmission { op, journal, staged, policy: None, #[cfg(test)] hook: Default::default() })
    }
    fn publish(&self, admission: PublicationAdmission) -> Result<(), ProfileError> {
        if matches!(admission.op, PublicationOp::Install) != admission.journal.targets.values().any(|t| t.source.is_some()) {
            return Err(CoreError::PublicationNotAdmitted.into());
        }
        self.publish_with_hook(admission)
    }
    fn publish_with_hook(&self, admission: PublicationAdmission) -> Result<(), ProfileError> {
        #[cfg(test)] let hook = admission.hook;
        let (mut journal, staged, policy) = (admission.journal, admission.staged, admission.policy);
        let stage = self.home.join(".publication");
        let journal_path = self.home.join(".publication.json");
        let atomic_write_journal = |journal: &Journal| {
            atomic_write_with_sync(&journal_path, &json_ccj::canonical(journal)?, |parent| {
                #[cfg(test)] if journal.committed { hook.sync_journal()?; }
                parent.sync()
            })
        };
        atomic_write_journal(&journal)?;
        let result = (|| {
            #[cfg(test)] hook.before_loop(&self.home)?;
            if let Some(p) = &policy { p.verify_fresh().map_err(unwrap_shell_error)?; }
            let all_targets_match = self.preimages(&journal.targets)? == journal.preimages;
            if !all_targets_match { return Err(CoreError::PublicationPreimageMismatch.into()); }
            let keys: Vec<_> = journal.targets.keys().cloned().collect();
            for key in keys {
                let (path_rel, source, link) = {
                    let target = journal
                        .targets
                        .get(&key)
                        .ok_or(ProfileError::Invalid("journal target"))?;
                    (target.path.clone(), target.source.clone(), target.link)
                };
                let path = self.home.join(&path_rel);
                let live_preimage = Self::preimage(&path, link)?;
                core::commit_publication(
                    PublicationPhase::Staged,
                    journal.preimages.get(&key) == Some(&live_preimage),
                )?;
                if live_preimage.is_none() && source.is_none() {
                    continue;
                }
                journal.touched.insert(key.clone());
                atomic_write_journal(&journal)?;
                if live_preimage.is_some() {
                    let backup = stage.join("backup").join(&key);
                    rename_entry(&path, &backup, link)?;
                    if journal.preimages.get(&key) != Some(&Self::preimage(&backup, link)?) {
                        return Err(CoreError::PublicationPreimageMismatch.into());
                    }
                }
                if let Some(source) = source {
                    rename_entry_noreplace(&stage.join(source), &path, link)?;
                    #[cfg(test)] hook.renamed(&key)?;
                }
            }
            if let Some(p) = &policy { p.verify_fresh().map_err(unwrap_shell_error)?; }
            // A: only a completed swap loop can consume the linear witness.
            let phase = core::commit_staged_publication(staged, true)?;
            if phase != PublicationPhase::Committed { return Err(CoreError::PublicationNotAdmitted.into()); }
            #[cfg(test)] hook.witness(phase)?;
            // B: after rename a failed directory sync is indeterminate. Recover from disk on either result.
            journal.committed = true;
            atomic_write_journal(&journal)?;
            #[cfg(test)] hook.before_cleanup()?;
            self.recover()
        })();
        if result.is_err() {
            #[cfg(test)] if hook.before_recovery(&journal_path)? { return result; }
            self.recover()?;
        }
        result
    }
    /// Recover an interrupted rename journal before any profile mutation.
    pub fn recover_publication(&self) -> Result<(), ProfileError> {
        let _guard = self.guard()?;
        self.recover()
    }
    fn recover(&self) -> Result<(), ProfileError> {
        let stage = self.home.join(".publication");
        let path = self.home.join(".publication.json");
        reject_symlinks(&stage)?;
        if path.try_exists()? {
            let mut journal: Journal = json_ccj::decode(&read_file(&path)?)?;
            ProfileId::parse(&journal.name)?;
            // Old journals recover only their recorded keys, never a new mask.
            let synthesized_legacy = journal.targets.is_empty();
            let targets = if synthesized_legacy {
                let mut synth = BTreeMap::new();
                for key in journal.preimages.keys() {
                    ProfileId::parse(key)?;
                    let target = if key == "profile" { format!("profiles/{}", journal.name) } else { format!("environments/{}/{key}", journal.name) };
                    synth.insert(key.clone(), PublicationTarget { path: target, source: None, link: false, staged_hash: None });
                }
                synth
            } else { journal.targets.clone() };
            let mut seen = BTreeSet::new();
            for (key, target) in &targets {
                ProfileId::parse(key)?;
                RepoRelPath::parse(&target.path)?;
                let (profile, environment) = (format!("profiles/{}", journal.name), format!("environments/{}/", journal.name));
                if !(target.path == profile || target.path.starts_with(&format!("{profile}/")) || target.path.starts_with(&environment) || target.path.starts_with("mcp-native-v1/ownership/"))
                    || !seen.insert(&target.path)
                { return Err(ProfileError::Invalid("journal target path")); }
                if !journal.preimages.contains_key(key) { return Err(ProfileError::Invalid("journal preimage")); }
            }
            let phase = core::recover_publication(if journal.committed { PublicationPhase::Committed } else { PublicationPhase::Staged });
            if matches!(phase, PublicationPhase::Recovered) {
                private_dir(&stage.join("graveyard"))?;
                let trash = stage.join("trash");
                remove_entry(&trash)?; private_dir(&trash)?;
                let dir_layout_ok = |tree: &homes::SurfaceTree, era1_skills: Option<&str>| -> bool {
                    let mut non_empty = BTreeSet::new();
                    for f in tree.files.keys() {
                        let mut cur = f.as_str();
                        while let Some((p, _)) = cur.rsplit_once('/') { if !non_empty.insert(p) { break; } cur = p; }
                    }
                    !tree.files.is_empty()
                        && !tree.dirs.iter().any(|d| !non_empty.contains(d.as_str()) && era1_skills != Some(d.as_str()))
                        && era1_skills.is_none_or(|req| tree.dirs.contains(req))
                };
                let entry_matches_preimage = |entry: &Path, link: bool, exp: &str, allow_r8_staged: bool| -> bool {
                    let Ok(meta) = fs::symlink_metadata(entry) else { return false; };
                    if meta.file_type().is_symlink() { return link && Self::preimage(entry, true).ok().flatten().as_deref() == Some(exp); }
                    if reject_symlinks(entry).is_err() { return false; }
                    if meta.file_type().is_dir() {
                        let Ok(tree) = homes::read_surface_tree_with_dirs(entry) else { return false; };
                        let Ok(th) = tree_hash(&tree.files, 2) else { return false; };
                        let dd = sha256_hex(tree.dirs.iter().map(String::as_str).collect::<Vec<_>>().join("\0").as_bytes());
                        format!("dir:{th}:{dd}") == exp || (allow_r8_staged && dir_layout_ok(&tree, None) && format!("dir:{th}") == exp)
                    } else if meta.file_type().is_file() {
                        let Ok(bytes) = read_file(entry) else { return false; };
                        format!("file:{}", sha256_hex(&bytes)) == exp
                    } else { false }
                };
                let same_restored_backup = |backup: &Path, live: &Path, expected: Option<&str>, link: bool| -> bool {
                    use std::os::unix::fs::MetadataExt;
                    let (Ok(bm), Ok(lm), Some(exp)) = (fs::symlink_metadata(backup), fs::symlink_metadata(live), expected) else { return false; };
                    if bm.file_type().is_dir() && lm.file_type().is_dir() {
                        return fs::read_dir(backup).ok().is_some_and(|mut it| it.next().is_none()) && entry_matches_preimage(live, link, exp, false);
                    }
                    if bm.dev() != lm.dev() || bm.ino() != lm.ino() || bm.file_type().is_dir() || bm.file_type().is_symlink() != lm.file_type().is_symlink() { return false; }
                    if lm.file_type().is_symlink() {
                        return link && bm.nlink() == 2 && lm.nlink() == 2 && Self::preimage(live, true).ok().flatten().as_deref() == Some(exp);
                    }
                    if lm.nlink() != 2 || lm.uid() != nix::unistd::Uid::effective().as_raw() { return false; }
                    let Ok(dir) = directory(live.parent().unwrap_or(Path::new("/")), false) else { return false; };
                    let Some(name) = live.file_name() else { return false; };
                    let Ok(fd) = rustix::fs::openat(&dir.0, name, rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK, rustix::fs::Mode::empty()) else { return false; };
                    let Ok(meta) = nix::sys::stat::fstat(std::os::fd::AsRawFd::as_raw_fd(&fd)) else { return false; };
                    if meta.st_mode & nix::libc::S_IFMT != nix::libc::S_IFREG || meta.st_uid != nix::unistd::Uid::effective().as_raw()
                        || u64::from(meta.st_nlink) != 2 || u64::try_from(meta.st_dev).ok() != Some(bm.dev()) || meta.st_ino != bm.ino()
                    { return false; }
                    let mut bytes = Vec::new();
                    if File::from(fd).take(64 * 1024 * 1024 + 1).read_to_end(&mut bytes).is_err() || bytes.len() > 64 * 1024 * 1024 { return false; }
                    format!("file:{}", sha256_hex(&bytes)) == exp
                };
                for (key, target) in &targets {
                    if journal.track_touched && !journal.touched.contains(key) { continue; }
                    let era1_skills = if synthesized_legacy { match key.as_str() { "antigravity" => Some("config/skills"), "claude_code" | "codex_cli" | "kimi_code" => Some("skills"), _ => None } } else { None };
                    let (backup, link) = (stage.join("backup").join(key), target.link);
                    let (live, grave, trash_slot) = (self.home.join(&target.path), stage.join("graveyard").join(key), trash.join(key));
                    let source_still_staged = target.source.as_ref().is_some_and(|src| present(&stage.join(src), link).unwrap_or(true));
                    let owned = |isolated: &Path| -> bool {
                        !source_still_staged && target.staged_hash.as_ref().is_some_and(|e| entry_matches_preimage(isolated, link, e, true))
                    };
                    let dispose = |src: &Path| -> Result<(), ProfileError> {
                        remove_entry(&trash_slot)?; rename_at(src, &trash_slot)?; remove_entry(&trash_slot)
                    };
                    let mut verified_grave = false;
                    if present(&grave, true)? {
                        if owned(&grave) { verified_grave = true; } else if !journal.atomic_noreplace && fs::symlink_metadata(&grave)?.file_type().is_dir() {
                            if present(&backup, link)? && !present(&live, true)?
                                && journal.preimages.get(key).and_then(Option::as_deref).is_some_and(|exp| entry_matches_preimage(&backup, link, exp, false))
                            { rename_entry_noreplace(&backup, &live, link)?; }
                            return Err(CoreError::PublicationPreimageMismatch.into());
                        } else {
                            if !present(&live, true)? { rename_entry_noreplace(&grave, &live, true)?; }
                            return Err(CoreError::PublicationPreimageMismatch.into());
                        }
                    }
                    if !link { reject_symlinks(&backup)?; reject_symlinks(&live)?; }
                    let can_own = target.source.is_some() && !source_still_staged && target.staged_hash.is_some();
                    let matches_recorded = |entry: &Path, exp: Option<&str>, is_backup: bool| -> Result<bool, ProfileError> {
                        let Some(exp) = exp else { return Ok(false); };
                        let meta = match fs::symlink_metadata(entry) { Ok(m) => m, Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false), Err(e) => return Err(e.into()) };
                        if synthesized_legacy && !meta.file_type().is_dir() { return Ok(false); }
                        if exp == "present" {
                            if !is_backup || journal.atomic_noreplace { return Ok(false); }
                            if synthesized_legacy { reject_symlinks(entry)?; return Ok(dir_layout_ok(&homes::read_surface_tree_with_dirs(entry)?, era1_skills)); }
                            return Ok(!link && meta.file_type().is_file() && read_file(entry).is_ok());
                        }
                        Ok(entry_matches_preimage(entry, link, exp, false))
                    };
                    let expected = journal.preimages.get(key).and_then(Option::as_deref).map(str::to_owned);
                    if present(&backup, link)? {
                        if present(&live, link)? {
                            if !journal.atomic_noreplace && same_restored_backup(&backup, &live, expected.as_deref(), link) {
                                dispose(&backup)?; if verified_grave { dispose(&grave)?; } continue;
                            }
                            if verified_grave || !matches_recorded(&backup, expected.as_deref(), true)? || !can_own { return Err(CoreError::PublicationPreimageMismatch.into()); }
                            rename_entry(&live, &grave, link)?;
                            if !owned(&grave) { rename_entry_noreplace(&grave, &live, true)?; return Err(CoreError::PublicationPreimageMismatch.into()); }
                            verified_grave = true;
                        } else if !matches_recorded(&backup, expected.as_deref(), true)? { return Err(CoreError::PublicationPreimageMismatch.into()); }
                        if expected.as_deref() == Some("present") {
                            let Some(typed) = Self::preimage(&backup, false)? else { return Err(CoreError::PublicationPreimageMismatch.into()); };
                            if (synthesized_legacy && !typed.starts_with("dir:")) || (!synthesized_legacy && !typed.starts_with("file:")) { return Err(CoreError::PublicationPreimageMismatch.into()); }
                            journal.preimages.insert(key.clone(), Some(typed));
                            atomic_write(&path, &json_ccj::canonical(&journal)?)?;
                        }
                        rename_entry_noreplace(&backup, &live, link)?;
                        if verified_grave { dispose(&grave)?; }
                    } else {
                        if expected.is_some() && !matches_recorded(&live, expected.as_deref(), false)? { return Err(CoreError::PublicationPreimageMismatch.into()); }
                        if verified_grave { dispose(&grave)?; }
                        if journal.preimages.get(key) == Some(&None) && present(&live, link)? {
                            if synthesized_legacy || (!journal.atomic_noreplace && target.source.is_some() && target.staged_hash.is_some() && source_still_staged) { return Err(CoreError::PublicationPreimageMismatch.into()); }
                            if can_own {
                                rename_entry(&live, &grave, link)?;
                                if !owned(&grave) { rename_entry_noreplace(&grave, &live, true)?; return Err(CoreError::PublicationPreimageMismatch.into()); }
                                dispose(&grave)?;
                            }
                        }
                    }
                }
            }
            fs::remove_file(&path)?; sync_dir(&self.home)?;
        }
        if stage.try_exists()? { fs::remove_dir_all(&stage)?; sync_dir(&self.home)?; }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::{
        BTreeMap, ContextLock, CoreError, LockMember, MachineConfig, Metadata, ProfileError,
        ProfileManager, PublicationOp, PublicationTarget, atomic_write, core, enabled_harnesses, glob, glob_valid, json, json_ccj, read_file,
        reject_symlinks,
    };
    use std::{fs, os::unix::fs::{PermissionsExt, symlink}};

    #[test]
    fn mismatched_runtime_proof_refuses_either_member() -> Result<(), Box<dyn std::error::Error>> {
        use super::{BoundSkillRuntimeRequest, Posture, SkillExecInput, gitops, parse_public_key, source_identity};
        use std::process::Command;
        let dir = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
        let (repo, key) = (dir.path().join("repo"), dir.path().join("key"));
        fs::create_dir_all(repo.join("skill"))?;
        assert!(Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f"]).arg(&key).status()?.success());
        let keys = [parse_public_key(fs::read_to_string(key.with_extension("pub"))?.trim())?];
        let git = |args: &[&str]| -> std::io::Result<()> {
            let status = Command::new("git").current_dir(&repo).args(args)
                .env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").status()?;
            assert!(status.success(), "{args:?}");
            Ok(())
        };
        git(&["init", "-q", "--initial-branch=main"])?;
        git(&["config", "user.name", "Fixture"])?;
        git(&["config", "user.email", "fixture@example.invalid"])?;
        git(&["config", "gpg.format", "ssh"])?;
        git(&["config", "user.signingkey", key.to_str().ok_or("key")?])?;
        let grant = json!({"schema_version":2,"name":"root","version":"1.0.0",
            "requires":{"skills":{"tool":{"directory":"skill","mode":"runtime","commands":["run"]}}}});
        let manifest = json!({"schema_version":8,"name":"tool","capabilities":{},"commands":{"run":
            {"type":"script","unix_path":"run.sh","execution_policy":"script-worker-v1","interpreter":"sh-v1"}}});
        fs::write(repo.join("agent-context.json"), serde_json::to_vec(&grant)?)?;
        fs::write(repo.join("skill/agent-skill.json"), serde_json::to_vec(&manifest)?)?;
        fs::write(repo.join("skill/run.sh"), "exit 0")?;
        git(&["add", "."])?;
        let (raw, source) = source_identity(repo.to_str().ok_or("repo")?)?;
        let sign = || -> Result<_, Box<dyn std::error::Error>> {
            git(&["commit", "-q", "--allow-empty", "-S", "-m", "fixture"])?;
            let cache = gitops::fetch_or_open_repo(&gitops::repo_cache_dir(dir.path(), &source), &raw, &source)?;
            let head = gitops::resolve_commit(&cache, "refs/heads/main")?;
            let trust = gitops::verify_git_object_trust(&cache, &head, Posture::Hardened, true, true, &keys)?;
            Ok((head.commit, trust.into_proof().ok_or("signed proof")?))
        };
        let ((commit, proof), (_, other)) = (sign()?, sign()?);
        let cm: LockMember = serde_json::from_value(json!({"kind":"context","name":"root","source":source,
            "commit":commit,"version":"1.0.0","required_by":[],"weight":0,"overlay":false}))?;
        let skill = LockMember { kind:"skill".into(), name:"tool".into(), directory:"skill".into(),
            required_by:vec![cm.name.clone()], ..cm.clone() };
        let input = SkillExecInput { skill: skill.name.clone(), command: "run".into(), ..Default::default() };
        assert!(BoundSkillRuntimeRequest::from_locked(&input, (&cm, &proof), (&skill, &proof))?.verified());
        for (consumer, selected) in [(&proof, &other), (&other, &proof)] {
            let result = BoundSkillRuntimeRequest::from_locked(&input, (&cm, consumer), (&skill, selected));
            assert!(matches!(result, Err(ProfileError::Core(CoreError::SignerNotAuthorized))));
        }
        Ok(())
    }
    const NATIVE: &str = "environments/demo/codex_cli/config.toml";
    const OWNER: &str = "mcp-native-v1/ownership/demo.json";
    fn stage_pair(manager: &ProfileManager) -> Result<BTreeMap<String, PublicationTarget>, ProfileError> {
        let mut targets = BTreeMap::new();
        for (key, path) in [("a", NATIVE), ("b", OWNER)] {
            atomic_write(&manager.home.join(path), b"old")?;
            atomic_write(&manager.home.join(".publication").join(key), b"new")?;
            let t = PublicationTarget { path: path.into(), source: Some(key.into()), link: false, staged_hash: None };
            targets.insert(key.to_owned(), t);
        }
        Ok(targets)
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Fault {
        DriftBeforeLoop, FailAfterFirstRename, FailAfterCommitWitnessBeforeJournalWrite,
        FailJournalSyncAfterRename, FailAfterCommitJournalBeforeCleanup,
    }
    use Fault::*;
    #[derive(Default)]
    pub(super) struct PublishHook {
        fault: Option<Fault>,
        crash: bool,
        trace: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
        drift_config_before: Option<std::path::PathBuf>,
        drift_config_after_rename: Option<std::path::PathBuf>,
    }
    impl PublishHook {
        pub(super) fn before_loop(&self, home: &std::path::Path) -> Result<(), ProfileError> {
            if self.fault == Some(DriftBeforeLoop) { atomic_write(&home.join(OWNER), b"drift")?; }
            if let Some(p) = &self.drift_config_before { fs::write(p, b"{\"schema_version\":12,\"skills_root\":\"drifted\",\"projects\":{}}")?; }
            Ok(())
        }
        fn record(&self, event: &str, fault: Fault) -> Result<(), ProfileError> {
            self.trace.borrow_mut().push(event.into());
            if self.fault == Some(fault) {
                let reason = if fault == FailJournalSyncAfterRename { "injected sync_dir failure" } else { event };
                return Err(std::io::Error::other(reason.to_owned()).into());
            }
            Ok(())
        }
        pub(super) fn renamed(&self, key: &str) -> Result<(), ProfileError> {
            if let Some(p) = &self.drift_config_after_rename { fs::write(p, b"{\"schema_version\":12,\"skills_root\":\"drifted\",\"projects\":{}}")?; }
            self.record(key, FailAfterFirstRename)
        }
        pub(super) fn witness(&self, phase: core::PublicationPhase) -> Result<(), ProfileError> {
            assert_eq!(phase, core::PublicationPhase::Committed);
            self.record("commit", FailAfterCommitWitnessBeforeJournalWrite)
        }
        pub(super) fn sync_journal(&self) -> Result<(), ProfileError> { self.record("sync", FailJournalSyncAfterRename) }
        pub(super) fn before_cleanup(&self) -> Result<(), ProfileError> { self.record("cleanup", FailAfterCommitJournalBeforeCleanup) }
        pub(super) fn before_recovery(&self, path: &std::path::Path) -> Result<bool, ProfileError> {
            if let Some(fault) = self.fault {
                let disk: super::Journal = json_ccj::decode(&read_file(path)?)?;
                assert_eq!(disk.committed, matches!(fault, FailJournalSyncAfterRename | FailAfterCommitJournalBeforeCleanup));
                assert_eq!(disk.touched.len(), match fault { DriftBeforeLoop => 0, FailAfterFirstRename => 1, _ => 2 });
                if fault == FailAfterFirstRename {
                    let home = path.parent().ok_or(ProfileError::Invalid("journal parent"))?;
                    assert_eq!(read_file(&home.join(NATIVE))?, b"new");
                    assert_eq!(read_file(&home.join(OWNER))?, b"old");
                }
            }
            Ok(self.crash)
        }
    }
    #[test]
    fn publication_linear_commit_and_dual_side_journal_recovery() -> Result<(), ProfileError> {
        for (fault, crash, events, error, committed) in [
            (DriftBeforeLoop, false, "", "", false),
            (FailAfterFirstRename, false, "a", "a", false),
            (FailAfterCommitWitnessBeforeJournalWrite, true, "a b commit", "commit", false),
            (FailJournalSyncAfterRename, false, "a b commit sync", "injected sync_dir failure", true),
            (FailJournalSyncAfterRename, true, "a b commit sync", "injected sync_dir failure", true),
            (FailAfterCommitJournalBeforeCleanup, true, "a b commit sync cleanup", "cleanup", true),
        ] {
            let dir = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
            let manager = ProfileManager::new(dir.path());
            let guard = manager.guard()?;
            let targets = stage_pair(&manager)?;
            let before = manager.preimages(&targets)?;
            let mut plan = manager.admit_publication(PublicationOp::Install, "demo", core::HARNESS_CODEX_CLI_BIT, targets, before)?;
            plan.hook = PublishHook { fault: Some(fault), crash, ..Default::default() };
            let trace = plan.hook.trace.clone();
            let result = manager.publish(plan);
            drop(guard);
            assert_eq!(trace.borrow().join(" "), events, "{fault:?}");
            if fault == DriftBeforeLoop {
                assert!(matches!(result, Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
            } else {
                assert!(matches!(result, Err(ProfileError::Io(e)) if e.to_string() == error), "{fault:?}");
            }
            let (stage, journal) = (dir.path().join(".publication"), dir.path().join(".publication.json"));
            let check = |new: bool| -> Result<(), ProfileError> {
                let expected = if new { "new" } else { "old" };
                assert_eq!(fs::read_to_string(dir.path().join(NATIVE))?, expected, "{fault:?}");
                assert_eq!(fs::read_to_string(dir.path().join(OWNER))?, if fault == DriftBeforeLoop { "drift" } else { expected });
                Ok(())
            };
            if crash {
                assert_eq!(json_ccj::decode::<super::Journal>(&read_file(&journal)?)?.committed, committed);
            } else {
                assert!(!stage.exists() && !journal.exists());
            }
            check(crash || committed)?;
            let fresh = ProfileManager::new(dir.path());
            for _ in 0..2 {
                fresh.recover_publication()?;
                check(committed)?;
                assert!(!stage.exists() && !journal.exists());
            }
        }
        Ok(())
    }
    #[test]
    fn publication_refuses_mcp_drift_before_admission_and_before_swaps() -> Result<(), ProfileError> {
        use std::os::unix::fs::MetadataExt;
        for fault in ["native", "ownership", "after-admission", "mid-loop"] {
            let root = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
            let manager = ProfileManager::new(root.path());
            let _guard = manager.guard()?;
            manager.recover()?;
            let stage = root.path().join(".publication");
            let targets = stage_pair(&manager)?;
            let before = manager.preimages(&targets)?;
            let first = root.path().join(NATIVE);
            let second = root.path().join(OWNER);
            let original = fs::metadata(&first)?.ino();
            if fault == "native" { atomic_write(&first, b"foreign")?; }
            if fault == "ownership" { atomic_write(&second, b"foreign")?; }
            let plan = manager.admit_publication(PublicationOp::Install, "demo", core::HARNESS_CODEX_CLI_BIT, targets, before);
            if matches!(fault, "native" | "ownership") {
                assert!(matches!(plan, Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
                assert!(!root.path().join(".publication.json").exists());
                continue;
            }
            if fault == "mid-loop" { fs::remove_file(stage.join("b"))?; } else { atomic_write(&second, b"foreign")?; }
            let result = manager.publish(plan?);
            if fault == "mid-loop" {
                assert!(matches!(result, Err(ProfileError::Io(_))));
                assert_eq!(fs::read(&second)?, b"old");
            } else {
                assert!(matches!(result, Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
                assert_eq!(fs::read(&second)?, b"foreign");
            }
            assert_eq!(fs::metadata(&first)?.ino(), original);
            assert_eq!(fs::read(&first)?, b"old");
            assert!(!stage.exists() && !root.path().join(".publication.json").exists());
        }
        Ok(())
    }
    #[test]
    fn reject_symlinks_and_read_file_refuse_symlinks_and_traverse_search_only_parent()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
        let parent = root.path().join("restricted-parent");
        let child = parent.join("seat-a");
        fs::create_dir_all(&child)?;
        let leaf = child.join("launch.json");
        fs::write(&leaf, b"{\"ok\":true}\n")?;
        let link_leaf = child.join("link.json");
        symlink(&leaf, &link_leaf)?;
        let link_dir = child.join("link-dir");
        symlink(&child, &link_dir)?;

        struct RestorePerm(std::path::PathBuf);
        impl Drop for RestorePerm {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            }
        }
        let _guard = RestorePerm(parent.clone());

        #[cfg(target_os = "macos")]
        {
            // Execute-only (0o111) parent denies `readdir` (O_RDONLY) even for owner
            // while still permitting O_SEARCH traversal.
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o111))?;
            assert!(
                fs::read_dir(&parent).is_err(),
                "0o111 parent must deny readdir"
            );
        }

        // Positive: reject_symlinks and read_file succeed across the restricted parent.
        reject_symlinks(&leaf)?;
        assert_eq!(read_file(&leaf)?, b"{\"ok\":true}\n");

        // Negative 1: leaf symlink fails closed with PathEscapeRefused.
        assert!(matches!(
            reject_symlinks(&link_leaf),
            Err(ProfileError::Core(CoreError::PathEscapeRefused))
        ));
        assert!(read_file(&link_leaf).is_err());

        // Negative 2: ancestor symlink fails closed with PathEscapeRefused.
        assert!(matches!(
            reject_symlinks(&link_dir.join("launch.json")),
            Err(ProfileError::Core(CoreError::PathEscapeRefused))
        ));
        assert!(matches!(
            read_file(&link_dir.join("launch.json")),
            Err(ProfileError::Core(CoreError::PathEscapeRefused))
        ));
        Ok(())
    }
    fn chars(text: &str) -> Vec<char> {
        text.chars().collect()
    }
    fn matches(pattern: &str, text: &str) -> bool {
        glob_valid(&chars(pattern)) && glob(&chars(pattern), &chars(text), false)
    }

    // Claim (P1, Go `filepath.Match`): `source:` globs support classes, ranges, `^` negation (`!`
    // is a literal character inside `[...]`, matching Go `filepath.Match`), and `\` escapes per
    // character; `*`/`?` never cross `/` (a class may match it, as in Go); and Go's
    // `ErrBadPattern` cases are malformed. Each operator has a non-matching counterpart.
    #[test]
    fn source_globs_follow_the_go_match_grammar() {
        for (pattern, text) in [
            ("example.com/team/[ab]", "example.com/team/a"),
            ("example.com/team/[a-c]x", "example.com/team/bx"),
            ("example.com/team/[!a]", "example.com/team/!"),
            ("example.com/team/[!a]", "example.com/team/a"),
            ("example.com/team/[^a]", "example.com/team/b"),
            ("example.com/\\*", "example.com/*"),
            ("example.com/*/r", "example.com/t/r"),
            ("a[/]b", "a/b"),
            ("ex?mple", "example"),
            ("[\\]]", "]"),
            ("[a\\-z]", "-"),
            ("[!]", "!"),
        ] {
            assert!(matches(pattern, text), "{pattern} vs {text}");
        }
        for (pattern, text) in [
            ("example.com/team/[ab]", "example.com/team/c"),
            ("example.com/team/[ab]", "example.com/team/ab"),
            ("example.com/team/[!a]", "example.com/team/b"),
            ("example.com/team/[^a]", "example.com/team/a"),
            ("example.com/\\*", "example.com/x"),
            ("example.com/*", "example.com/t/r"),
            ("ex?mple", "ex/mple"),
            ("[a-c]", "d"),
            ("[a\\-z]", "m"),
        ] {
            assert!(!matches(pattern, text), "{pattern} vs {text}");
        }
        for bad in ["[", "[]", "[]a]", "[a", "[a-", "[-a]", "a\\", "[^]"] {
            assert!(!glob_valid(&chars(bad)), "{bad}");
        }
    }

    #[test]
    fn startup_verification_requires_real_evidence_and_enforces_machine_floor()
    -> Result<(), ProfileError> {
        let dir = tempfile::tempdir()?;
        let manager = ProfileManager::new(dir.path().to_path_buf());
        let pdir = dir.path().join("profiles").join("demo");
        fs::create_dir_all(&pdir)?;
        let store_manifest = br#"{"schema_version":2,"name":"demo","version":"1.0.0"}"#;
        let store_key = super::tree_hash(
            &BTreeMap::from([("agent-context.json".into(), store_manifest.to_vec())]),
            2,
        )?;
        let store_hex = store_key.strip_prefix("sha256:").unwrap_or(&store_key);
        let store_dir = dir.path().join("store").join(store_hex);
        fs::create_dir_all(&store_dir)?;
        fs::write(store_dir.join("agent-context.json"), store_manifest)?;
        let member = LockMember {
            kind: "context".into(),
            name: "demo".into(),
            version: "1.0.0".into(),
            source: "github.com/example-org/profiles".into(),
            commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            directory: "roles/demo".into(),
            weight: 0,
            required_by: Vec::new(),
            state_sha256: String::new(),
            overlay: false,
        };
        let write_lock = |startup_level: Option<u8>| -> Result<(), ProfileError> {
            let lock = ContextLock {
                schema_version: 6,
                hash_version: Some(2),
                root: "demo".into(),
                precedence: Some(super::Precedence::default()),
                members: vec![member.clone()],
                codex_settings: Some(BTreeMap::new()),
                codex_settings_contributions: Some(Vec::new()),
                skill_plan: None,
                skill_plan_sha256: None,
                skill_integrity: Some(Vec::new()),
                startup_verification_level: startup_level,
            };
            let lock_bytes = json_ccj::canonical(&lock)?;
            let meta = Metadata {
                name: "demo".into(),
                source: "https://github.com/example-org/profiles.git".into(),
                source_id: "github.com/example-org/profiles".into(),
                ref_spec: "main".into(),
                directory: "roles/demo".into(),
                lock_sha256: lock.hash()?,
                enabled_mask: 1,
                stores: BTreeMap::from([("context:demo".into(), store_hex.to_owned())]),
                objects: BTreeMap::new(),
            };
            fs::write(pdir.join("lock.json"), lock_bytes)?;
            fs::write(pdir.join("metadata.json"), json_ccj::canonical(&meta)?)?;
            Ok(())
        };
        let cfg_with_level = |level: u8| -> Result<MachineConfig, ProfileError> {
            let raw = json!({
                "schema_version": 11,
                "skills_root": "/tmp/example",
                "projects": {},
                "security_posture": "hardened",
                "allowed_sources": ["github.com/example-org/profiles"],
                "environments": {
                    "require_source_signers": true,
                    "source_signers": {
                        "github.com/example-org/profiles": [
                            {
                                "type": "ssh",
                                "key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
                            }
                        ]
                    }
                },
                "startup_verification": {"level": level}
            });
            Ok(MachineConfig::parse(&json_ccj::canonical(&raw)?)?)
        };

        // P1 #1: Missing cached repo means signature verification never ran; startup verification
        // MUST close with EvidenceUnavailable instead of admitting from nonempty commit strings.
        write_lock(Some(1))?;
        let missing_cache = manager.validate_installed_policy("demo", &cfg_with_level(1)?);
        assert!(
            matches!(missing_cache, Err(ProfileError::Core(CoreError::EvidenceUnavailable))),
            "expected EvidenceUnavailable, got {missing_cache:?}"
        );

        // P1 #2: A profile lock with startup_verification_level=0 MUST NOT weaken a positive
        // machine startup_verification floor (level=2).
        write_lock(Some(0))?;
        let weakened = manager.validate_installed_policy("demo", &cfg_with_level(2)?);
        assert!(
            matches!(
                weakened,
                Err(ProfileError::Shell(ref err))
                    if err.stable_code() == core::core_error_code(CoreError::HardenedFloorViolation)
            ),
            "expected HardenedFloorViolation, got {weakened:?}"
        );

        // P2: Invalid persisted harness mask (bit outside 0x1F) must fail closed, not fall back.
        assert!(matches!(
            enabled_harnesses(0x20),
            Err(ProfileError::Core(CoreError::UnsupportedHarness))
        ));
        assert!(!enabled_harnesses(0x0F)?.contains(&core::Harness::Pi));

        // P1 #5: Hardlinked metadata.json (st_nlink == 2) MUST be refused with PathEscapeRefused.
        write_lock(Some(1))?;
        let hardlink = dir.path().join("meta-hardlink");
        fs::hard_link(pdir.join("metadata.json"), &hardlink)?;
        let hardlinked = manager.validate_installed_policy("demo", &cfg_with_level(1)?);
        assert!(
            matches!(hardlinked, Err(ProfileError::Core(CoreError::PathEscapeRefused))),
            "expected PathEscapeRefused for hardlinked metadata, got {hardlinked:?}"
        );
        fs::remove_file(&hardlink)?;

        // P1 #4: Recovery with track_touched preserves concurrently-created live entries for
        // untouched targets (both refusal before first rename and interruption between targets).
        let live1 = dir.path().join("environments/demo/codex_cli/AGENTS.md");
        let live2 = dir.path().join("environments/demo/codex_cli/settings.json");
        fs::create_dir_all(live1.parent().ok_or(ProfileError::Invalid("parent"))?)?;
        let stage = dir.path().join(".publication");
        fs::create_dir_all(stage.join("backup"))?;
        fs::create_dir_all(stage.join("environment/codex_cli"))?;
        fs::write(stage.join("environment/codex_cli/AGENTS.md"), b"staged-1")?;
        fs::write(&live2, b"concurrent-live-2")?;
        let k1 = super::sha256_hex(b"environments/demo/codex_cli/AGENTS.md");
        let k2 = super::sha256_hex(b"environments/demo/codex_cli/settings.json");
        let staged1_hash =
            ProfileManager::preimage(&stage.join("environment/codex_cli/AGENTS.md"), false)?;
        let codex_mask = core::harness_bit(core::Harness::CodexCli);
        let write_journal = |touched: Vec<&str>, pre1: Option<&str>| -> Result<(), ProfileError> {
            let j = json!({
                "name": "demo", "enabled_mask": codex_mask, "committed": false,
                "track_touched": true, "touched": touched, "atomic_noreplace": true,
                "preimages": { &k1: pre1, &k2: null },
                "targets": {
                    &k1: {"path": "environments/demo/codex_cli/AGENTS.md", "source": "environment/codex_cli/AGENTS.md", "staged_hash": staged1_hash},
                    &k2: {"path": "environments/demo/codex_cli/settings.json", "source": "environment/codex_cli/settings.json"}
                }
            });
            fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&j)?)?;
            Ok(())
        };
        // Case A: refused before any rename -> untouched live2 survives recovery intact.
        write_journal(vec![], None)?;
        manager.recover_publication()?;
        assert_eq!(fs::read(&live2)?, b"concurrent-live-2");
        // Case B: interrupted after installing target #1, before touching target #2 ->
        // target #1 (written by this txn) is removed, while untouched live2 survives intact.
        fs::create_dir_all(stage.join("backup"))?;
        fs::write(&live1, b"staged-1")?;
        write_journal(vec![k1.as_str()], None)?;
        manager.recover_publication()?;
        assert!(!live1.exists());
        assert_eq!(fs::read(&live2)?, b"concurrent-live-2");
        // Case C: touched removal-only target (preimage: None, source: None) NEVER deletes a
        // concurrently-created live entry.
        fs::create_dir_all(stage.join("backup"))?;
        let removal_only = json!({
            "name": "demo", "enabled_mask": codex_mask, "committed": false,
            "track_touched": true, "touched": [&k2], "atomic_noreplace": true,
            "preimages": { &k2: null },
            "targets": { &k2: {"path": "environments/demo/codex_cli/settings.json", "source": null} }
        });
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&removal_only)?)?;
        manager.recover_publication()?;
        assert_eq!(fs::read(&live2)?, b"concurrent-live-2");
        // Case D (Round-10 P2 #1): Materialize the Codex stage via production `materialize_staged`
        // (emitting seeded `config.toml`, `AGENTS.md`, and `.agent-environment.json`), enumerate via
        // `publication_targets` + `preimages`, reconcile earlier targets (`lock.json`, `metadata.json`,
        // `config.toml`), and refuse `PublicationPreimageMismatch` at `k1` preserving both
        // `foreign-live-1` and `backup/k1` (`original-1`).
        let (orig_lock, orig_meta) = (fs::read(pdir.join("lock.json"))?, fs::read(pdir.join("metadata.json"))?);
        let demo_lock = manager.load_lock("demo")?;
        let native_d = dir.path().join("native-d");
        fs::create_dir_all(native_d.join(".codex"))?;
        fs::write(native_d.join(".codex/config.toml"), b"model = \"gpt-5\"\n")?;
        fs::create_dir_all(stage.join("backup"))?;
        fs::create_dir_all(stage.join("profile"))?;
        fs::write(stage.join("profile/lock.json"), b"staged-lock")?;
        fs::write(stage.join("profile/metadata.json"), b"staged-meta")?;
        fs::write(&live1, b"original-1")?;
        let orig1_preimage = ProfileManager::preimage(&live1, false)?;
        let (empty_skills_d, empty_map_d) = (BTreeMap::new(), BTreeMap::new());
        crate::homes::materialize_staged(
            (&stage.join("environment"), &dir.path().join("environments/demo"), Some(&native_d)),
            "demo", &demo_lock, &BTreeMap::from([("codex_cli".into(), b"staged-1".to_vec())]),
            &empty_skills_d, codex_mask, (&empty_map_d, &empty_map_d), None,
        )?;
        let mut d_targets = manager.publication_targets("demo", codex_mask, Some(&stage))?;
        let k_cfg = super::sha256_hex(b"environments/demo/codex_cli/config.toml");
        let k_mrk = super::sha256_hex(b"environments/demo/codex_cli/.agent-environment.json");
        assert!(d_targets.contains_key(&k_cfg) && d_targets.contains_key(&k_mrk));
        let d_pre = manager.preimages(&d_targets)?;
        for t in d_targets.values_mut() {
            if let Some(src) = &t.source { t.staged_hash = ProfileManager::preimage(&stage.join(src), t.link)?; }
        }
        let mut d_touched = super::BTreeSet::new();
        for (k, t) in &d_targets {
            let p = dir.path().join(&t.path);
            if p.exists() { fs::rename(&p, stage.join("backup").join(k))?; }
            if let Some(src) = &t.source { fs::rename(stage.join(src), &p)?; }
            d_touched.insert(k.clone());
            if k == &k1 { fs::write(&live1, b"foreign-live-1")?; break; }
        }
        let d_journal = super::Journal {
            name: "demo".into(), enabled_mask: codex_mask, committed: false, preimages: d_pre,
            targets: d_targets, track_touched: true, touched: d_touched, atomic_noreplace: true,
        };
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&d_journal)?)?;
        let conflict = manager.recover_publication();
        assert!(matches!(conflict, Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert_eq!(fs::read(pdir.join("lock.json"))?, orig_lock);
        assert_eq!(fs::read(pdir.join("metadata.json"))?, orig_meta);
        assert!(!dir.path().join("environments/demo/codex_cli/config.toml").exists());
        assert!(!dir.path().join("environments/demo/codex_cli/.agent-environment.json").exists());
        assert_eq!(fs::read(&live1)?, b"foreign-live-1");
        assert_eq!(fs::read(stage.join("backup").join(&k1))?, b"original-1");
        // Case E & F: Legacy upgrade journal format (omitting track_touched & staged_hash,
        // using the exact legacy writer's `tree_hash({"file": bytes}, 2)` digest) preserves BOTH
        // live and backup when ownership cannot be established (backup+live AND absent-preimage+live).
        let legacy_preimage = super::tree_hash(&BTreeMap::from([("file".into(), b"original-1".to_vec())]), 2)?;
        let legacy_backup = json!({
            "name": "demo", "enabled_mask": 1, "committed": false,
            "preimages": { &k1: legacy_preimage },
            "targets": { &k1: {"path": "environments/demo/codex_cli/AGENTS.md", "source": "environment/codex_cli/AGENTS.md"} }
        });
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&legacy_backup)?)?;
        let leg_err = manager.recover_publication();
        assert!(matches!(leg_err, Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert_eq!(fs::read(&live1)?, b"foreign-live-1");
        assert_eq!(fs::read(stage.join("backup").join(&k1))?, b"original-1");
        fs::remove_file(stage.join("backup").join(&k1))?;
        let legacy_absent = json!({
            "name": "demo", "enabled_mask": 1, "committed": false,
            "preimages": { &k2: null },
            "targets": { &k2: {"path": "environments/demo/codex_cli/settings.json", "source": "environment/codex_cli/settings.json"} }
        });
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&legacy_absent)?)?;
        manager.recover_publication()?;
        assert_eq!(fs::read(&live2)?, b"concurrent-live-2");

        // Case G (P1 #4b-4 & Round-7 P1 #4): Occupied unverified graveyard entry restores
        // grave -> live when live is absent (for content mismatch, extra hardlink st_nlink > 1,
        // AND final-component symlink!) and preserves both across retries when live is occupied.
        fs::create_dir_all(stage.join("graveyard"))?;
        fs::create_dir_all(stage.join("backup"))?;
        let _ = fs::remove_file(&live1);
        let grave1 = stage.join("graveyard").join(&k1);
        fs::write(&grave1, b"unverified-grave-1")?;
        write_journal(vec![k1.as_str()], None)?;
        assert!(matches!(
            manager.recover_publication(),
            Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))
        ));
        assert_eq!(fs::read(&live1)?, b"unverified-grave-1");
        assert!(dir.path().join(".publication.json").exists());
        // Extra hardlink on graveyard entry fails open_regular(nlink==1); must STILL restore -> live!
        fs::remove_file(&live1)?;
        fs::write(&grave1, b"staged-1")?;
        let extra_link = dir.path().join("extra-hardlink");
        fs::hard_link(&grave1, &extra_link)?;
        assert!(matches!(
            manager.recover_publication(),
            Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))
        ));
        assert_eq!(fs::read(&live1)?, b"staged-1");
        assert!(!grave1.exists(), "hardlinked graveyard entry must be restored, not stranded");
        assert!(matches!(
            manager.recover_publication(),
            Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))
        ));
        assert_eq!(fs::read(&live1)?, b"staged-1");
        assert!(!grave1.exists());
        fs::remove_file(&extra_link)?;
        // Final-component symlink in graveyard (link=false) must restore opaquely to live!
        fs::remove_file(&live1)?;
        symlink(&live2, &grave1)?;
        assert!(matches!(
            manager.recover_publication(),
            Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))
        ));
        assert!(fs::symlink_metadata(&live1)?.file_type().is_symlink());
        assert!(fs::symlink_metadata(&grave1).is_err());
        fs::remove_file(&live1)?;
        // Retry with BOTH live1 and an unverified graveyard entry preserves both.
        fs::write(&live1, b"staged-1")?;
        fs::write(&grave1, b"still-unverified-grave")?;
        assert!(matches!(
            manager.recover_publication(),
            Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))
        ));
        assert_eq!(fs::read(&live1)?, b"staged-1");
        assert_eq!(fs::read(&grave1)?, b"still-unverified-grave");
        fs::remove_file(&grave1)?;
        fs::remove_file(&live1)?;
        fs::remove_file(dir.path().join(".publication.json"))?;

        // Case G4 (Round-7 P1 #2): literal backslash filename `a\b` collides with `a/b` ->
        // read_surface_tree refuses PathInvalidComponent so recovery never deletes edited dir!
        let bs_dir = dir.path().join("bs-skill");
        fs::create_dir_all(bs_dir.join("a"))?;
        fs::write(bs_dir.join("a/b"), b"staged")?;
        fs::write(bs_dir.join("a\\b"), b"operator-edit")?;
        assert!(matches!(
            crate::homes::read_surface_tree(&bs_dir),
            Err(ProfileError::Core(CoreError::PathInvalidComponent))
        ));

        // Case L1 & L2 (Round-7 P1 #3): Old pre-atomic_noreplace journals retain ambiguous
        // partial-staged absent-preimage states AND reconcile interrupted backup restorations.
        fs::create_dir_all(stage.join("environment/codex_cli"))?;
        fs::write(stage.join("environment/codex_cli/AGENTS.md"), b"partial")?;
        fs::write(&live1, b"staged-1")?;
        let old_ambig = json!({
            "name": "demo", "enabled_mask": 1, "committed": false,
            "track_touched": true, "touched": [&k1],
            "preimages": { &k1: null },
            "targets": { &k1: {"path": "environments/demo/codex_cli/AGENTS.md", "source": "environment/codex_cli/AGENTS.md", "staged_hash": staged1_hash} }
        });
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&old_ambig)?)?;
        assert!(matches!(
            manager.recover_publication(),
            Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))
        ));
        assert!(dir.path().join(".publication.json").exists(), "ambiguous old journal must be retained");
        fs::remove_file(&live1)?;
        fs::remove_dir_all(&stage)?;
        fs::create_dir_all(stage.join("backup"))?;
        fs::write(stage.join("backup").join(&k1), b"original-1")?;
        fs::hard_link(stage.join("backup").join(&k1), &live1)?;
        let old_restore = json!({
            "name": "demo", "enabled_mask": 1, "committed": false,
            "track_touched": true, "touched": [&k1],
            "preimages": { &k1: orig1_preimage },
            "targets": { &k1: {"path": "environments/demo/codex_cli/AGENTS.md", "source": null} }
        });
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&old_restore)?)?;
        manager.recover_publication()?;
        assert_eq!(fs::read(&live1)?, b"original-1");
        assert!(!dir.path().join(".publication.json").exists());
        fs::remove_file(&live1)?;

        // Case H & I (P1 #4a-2): Kernel-atomic rename_entry_noreplace (renameat_with NOREPLACE/EXCL)
        // refuses existing regular files, empty directories, and non-empty directories without
        // replacing them, atomically moves directories when target is absent, and moves
        // symlink-to-directory as a symlink without following it.
        let src_dir = dir.path().join("src-skill");
        let dst_dir = dir.path().join("dst-skill");
        let moved_dir = dir.path().join("moved-skill");
        fs::create_dir_all(&src_dir)?;
        fs::write(src_dir.join("SKILL.md"), b"skill")?;
        fs::create_dir_all(&dst_dir)?;
        assert!(matches!(
            super::rename_entry_noreplace(&src_dir, &dst_dir, false),
            Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))
        ));
        assert!(src_dir.join("SKILL.md").exists());
        assert!(dst_dir.is_dir());
        super::rename_entry_noreplace(&src_dir, &moved_dir, false)?;
        assert!(!src_dir.exists());
        assert_eq!(fs::read(moved_dir.join("SKILL.md"))?, b"skill");
        let link_src = dir.path().join("link-to-dir-src");
        let link_dst = dir.path().join("link-to-dir-dst");
        symlink(&dst_dir, &link_src)?;
        super::rename_entry_noreplace(&link_src, &link_dst, true)?;
        assert!(fs::symlink_metadata(&link_dst)?.file_type().is_symlink());
        assert!(fs::symlink_metadata(&link_src).is_err());

        // Case J (P1 #4b-5 & Round-8 P2 #3): Entry-type + subdir-aware preimage separates regular
        // file from 1-file dir AND detects an added empty subdirectory.
        let same_file = dir.path().join("same-file");
        let same_dir = dir.path().join("same-dir");
        fs::write(&same_file, b"identical")?;
        fs::create_dir_all(&same_dir)?;
        fs::write(same_dir.join("file"), b"identical")?;
        let pf = ProfileManager::preimage(&same_file, false)?.ok_or(ProfileError::Invalid("pf"))?;
        let pd = ProfileManager::preimage(&same_dir, false)?.ok_or(ProfileError::Invalid("pd"))?;
        assert!(pf.starts_with("file:"));
        assert!(pd.starts_with("dir:"));
        assert_ne!(pf, pd);
        fs::create_dir_all(same_dir.join("empty-sub"))?;
        let pd2 = ProfileManager::preimage(&same_dir, false)?.ok_or(ProfileError::Invalid("pd2"))?;
        assert_ne!(pd, pd2, "empty subdirectory must change directory ownership digest");

        // Case L3 & L4 (Round-8 & Round-13 P1 #1 & #2): Unverified legacy grave dir AND completed
        // legacy dir restore (empty residual backup + live) BOTH require exact two-digest `dir:{th}:{dd}`
        // evidence for Era-2 directories (refusing ambiguous file-only digests under both link flags).
        let skill_rel = "environments/demo/codex_cli/skills/demo-skill";
        let ks = super::sha256_hex(skill_rel.as_bytes());
        let skill_live = dir.path().join(skill_rel);
        fs::create_dir_all(skill_live.parent().ok_or(ProfileError::Invalid("parent"))?)?;
        let _ = fs::remove_dir_all(&skill_live);
        fs::create_dir_all(stage.join("backup").join(&ks))?;
        fs::write(stage.join("backup").join(&ks).join("SKILL.md"), b"orig-skill")?;
        let orig_skill_pre = format!("dir:{}", super::tree_hash(&BTreeMap::from([("SKILL.md".into(), b"orig-skill".to_vec())]), 2)?);
        let orig_skill_pre_v2 = ProfileManager::preimage(&stage.join("backup").join(&ks), false)?
            .ok_or(ProfileError::Invalid("orig_skill_pre_v2"))?;
        fs::create_dir_all(stage.join("graveyard").join(&ks))?;
        fs::write(stage.join("graveyard").join(&ks).join("partial.txt"), b"partial")?;
        for link_flag in [false, true] {
            let ambig_grave_dir = json!({
                "name": "demo", "enabled_mask": codex_mask, "committed": false,
                "track_touched": true, "touched": [&ks], "preimages": { &ks: orig_skill_pre },
                "targets": { &ks: {"path": skill_rel, "source": "environment/codex_cli/skills/demo-skill", "link": link_flag, "staged_hash": "dir:sha256:0"} }
            });
            fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&ambig_grave_dir)?)?;
            assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
            assert!(!skill_live.exists(), "file-only Era-2 backup under grave (link={link_flag}) must stay vacant");
            assert!(stage.join("backup").join(&ks).join("SKILL.md").exists());
            assert!(stage.join("graveyard").join(&ks).join("partial.txt").exists());
            assert!(dir.path().join(".publication.json").exists());
        }
        // Two-digest positive control restores `backup` -> `live` while retaining `grave` & journal.
        let leg_grave_dir = json!({
            "name": "demo", "enabled_mask": codex_mask, "committed": false,
            "track_touched": true, "touched": [&ks], "preimages": { &ks: orig_skill_pre_v2 },
            "targets": { &ks: {"path": skill_rel, "source": "environment/codex_cli/skills/demo-skill", "staged_hash": "dir:sha256:0"} }
        });
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&leg_grave_dir)?)?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert_eq!(fs::read(skill_live.join("SKILL.md"))?, b"orig-skill");
        assert!(stage.join("graveyard").join(&ks).join("partial.txt").exists(), "legacy partial grave dir must stay isolated");
        fs::remove_dir_all(&stage)?;
        // Case L4: Empty residual backup + live refuses file-only Era-2 preimage under both link flags,
        // and reconciles cleanly with two-digest directory-layout evidence!
        fs::create_dir_all(stage.join("backup").join(&ks))?;
        for link_flag in [false, true] {
            let ambig_done = json!({
                "name": "demo", "enabled_mask": codex_mask, "committed": false,
                "track_touched": true, "touched": [&ks], "preimages": { &ks: orig_skill_pre },
                "targets": { &ks: {"path": skill_rel, "source": null, "link": link_flag} }
            });
            fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&ambig_done)?)?;
            assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
            assert!(stage.join("backup").join(&ks).is_dir());
            assert_eq!(fs::read(skill_live.join("SKILL.md"))?, b"orig-skill");
            assert!(dir.path().join(".publication.json").exists());
        }
        let leg_dir_done = json!({
            "name": "demo", "enabled_mask": codex_mask, "committed": false,
            "track_touched": true, "touched": [&ks], "preimages": { &ks: orig_skill_pre_v2 },
            "targets": { &ks: {"path": skill_rel, "source": null} }
        });
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&leg_dir_done)?)?;
        manager.recover_publication()?;
        assert_eq!(fs::read(skill_live.join("SKILL.md"))?, b"orig-skill");
        assert!(!dir.path().join(".publication.json").exists());

        // Case L3b (Round-15 P1 #3): Untagged bare `sha256:...` (`tree_hash({"file": bytes}, 2)`)
        // collides between a regular file and a 1-file dir containing `file`, so explicit targets
        // MUST refuse untagged bare digests on BOTH `backup` (with or without grave) AND `live`,
        // while tagged `file:<sha256>` restores cleanly (retaining unverified `grave` & journal).
        fs::remove_dir_all(&skill_live)?;
        fs::create_dir_all(stage.join("backup"))?;
        fs::write(stage.join("backup").join(&ks), b"orig-file")?;
        let base_file_pre = super::tree_hash(&BTreeMap::from([("file".into(), b"orig-file".to_vec())]), 2)?;
        let tagged_file_pre = format!("file:{}", super::sha256_hex(b"orig-file"));
        // 1) Bare digest with regular file in `backup` & vacant `live` (no grave): MUST refuse!
        let bare_bk_only = json!({
            "name": "demo", "enabled_mask": codex_mask, "committed": false, "track_touched": true,
            "touched": [&ks], "preimages": { &ks: base_file_pre },
            "targets": { &ks: {"path": skill_rel, "source": null} }
        });
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&bare_bk_only)?)?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert!(!skill_live.exists(), "bare digest must never restore ambiguous root type from backup");
        assert_eq!(fs::read(stage.join("backup").join(&ks))?, b"orig-file");
        assert!(dir.path().join(".publication.json").exists());
        // 2) Bare digest with regular file at `live` & missing `backup`: MUST refuse!
        fs::rename(stage.join("backup").join(&ks), &skill_live)?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert_eq!(fs::read(&skill_live)?, b"orig-file");
        assert!(dir.path().join(".publication.json").exists());
        // 3) Under unverified `grave`: bare digest refuses, tagged `file:` positive control restores!
        fs::rename(&skill_live, stage.join("backup").join(&ks))?;
        fs::create_dir_all(stage.join("graveyard").join(&ks))?;
        fs::write(stage.join("graveyard").join(&ks).join("partial.txt"), b"partial")?;
        let leg_file_bare = json!({
            "name": "demo", "enabled_mask": codex_mask, "committed": false, "track_touched": true,
            "touched": [&ks], "preimages": { &ks: base_file_pre },
            "targets": { &ks: {"path": skill_rel, "source": "environment/codex_cli/skills/demo-skill", "staged_hash": "dir:sha256:0"} }
        });
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&leg_file_bare)?)?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert!(!skill_live.exists());
        let leg_file_tagged = json!({
            "name": "demo", "enabled_mask": codex_mask, "committed": false, "track_touched": true,
            "touched": [&ks], "preimages": { &ks: tagged_file_pre },
            "targets": { &ks: {"path": skill_rel, "source": "environment/codex_cli/skills/demo-skill", "staged_hash": "dir:sha256:0"} }
        });
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&leg_file_tagged)?)?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert_eq!(fs::read(&skill_live)?, b"orig-file");
        assert!(stage.join("graveyard").join(&ks).join("partial.txt").exists());
        assert!(dir.path().join(".publication.json").exists());
        fs::remove_file(&skill_live)?;
        fs::remove_dir_all(&stage)?;
        // Case L5, L5b, L5c & L5d (Round-9..11 P1 #1 & #2): Partial legacy directory backups,
        // empty residual Era-2 roots matching the empty file-tree digest, AND unreadable legacy
        // backups (metadata/read error before moving verifiable staged `live`) MUST fail closed
        // without restoring partial state or disposing `live`.
        let empty_dir_th = super::tree_hash(&BTreeMap::new(), 2)?;
        for link_flag in [false, true] {
            fs::create_dir_all(stage.join("backup").join(&ks))?;
            fs::write(stage.join("backup").join(&ks).join("partial.txt"), b"incomplete")?;
            let leg_partial_bk = json!({
                "name": "demo", "enabled_mask": codex_mask, "committed": false, "track_touched": true,
                "touched": [&ks], "preimages": { &ks: orig_skill_pre },
                "targets": { &ks: {"path": skill_rel, "source": null, "link": link_flag} }
            });
            fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&leg_partial_bk)?)?;
            assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
            assert!(!skill_live.exists(), "partial legacy backup (link={link_flag}) must never publish");
            assert!(stage.join("backup").join(&ks).join("partial.txt").exists());
            assert!(dir.path().join(".publication.json").exists());
            fs::remove_dir_all(&stage)?;
            // Empty residual Era-2 root AND nonempty Era-2 dir missing an empty child both share a
            // file-only digest and MUST refuse under both link flags, preserving backup & journal!
            let orig_bare_th = super::tree_hash(&BTreeMap::from([("SKILL.md".into(), b"orig-skill".to_vec())]), 2)?;
            for (empty_files, ambig_pre) in [
                (true, format!("dir:{empty_dir_th}")),
                (true, empty_dir_th.clone()),
                (false, orig_skill_pre.clone()),
                (false, orig_bare_th),
            ] {
                fs::create_dir_all(stage.join("backup").join(&ks))?;
                if !empty_files { fs::write(stage.join("backup").join(&ks).join("SKILL.md"), b"orig-skill")?; }
                let leg_ambig_bk = json!({
                    "name": "demo", "enabled_mask": codex_mask, "committed": false, "track_touched": true,
                    "touched": [&ks], "preimages": { &ks: ambig_pre },
                    "targets": { &ks: {"path": skill_rel, "source": null, "link": link_flag} }
                });
                fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&leg_ambig_bk)?)?;
                assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
                assert!(!skill_live.exists(), "ambiguous Era-2 backup must never publish");
                assert!(stage.join("backup").join(&ks).is_dir());
                assert!(dir.path().join(".publication.json").exists());
                fs::remove_dir_all(&stage)?;
            }
        }
        // Unreadable backup (both from `live` AND when verified staged copy is already in `grave`)
        // preserves the verified staged bytes and journal until backup restoration succeeds!
        let r8_staged_hash = format!("dir:{}", super::tree_hash(&BTreeMap::from([("SKILL.md".into(), b"r8-skill".to_vec())]), 2)?);
        fs::create_dir_all(&skill_live)?;
        fs::write(skill_live.join("SKILL.md"), b"r8-skill")?;
        fs::create_dir_all(stage.join("backup").join(&ks))?;
        fs::write(stage.join("backup").join(&ks).join("SKILL.md"), b"orig-skill")?;
        let orig_skill_pre_v2 = ProfileManager::preimage(&stage.join("backup").join(&ks), false)?
            .ok_or(ProfileError::Invalid("orig_skill_pre_v2"))?;
        let leg_unreadable_j = json!({
            "name": "demo", "enabled_mask": codex_mask, "committed": false, "track_touched": true,
            "touched": [&ks], "preimages": { &ks: orig_skill_pre_v2 },
            "targets": { &ks: {"path": skill_rel, "source": "environment/codex_cli/skills/demo-skill", "staged_hash": r8_staged_hash} }
        });
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&leg_unreadable_j)?)?;
        fs::set_permissions(stage.join("backup").join(&ks), fs::Permissions::from_mode(0o000))?;
        let res_unreadable_dir = manager.recover_publication();
        fs::set_permissions(stage.join("backup").join(&ks), fs::Permissions::from_mode(0o700))?;
        assert!(matches!(res_unreadable_dir, Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert_eq!(fs::read(skill_live.join("SKILL.md"))?, b"r8-skill");
        fs::set_permissions(stage.join("backup"), fs::Permissions::from_mode(0o000))?;
        let res_unreadable_parent = manager.recover_publication();
        fs::set_permissions(stage.join("backup"), fs::Permissions::from_mode(0o700))?;
        assert!(res_unreadable_parent.is_err());
        assert_eq!(fs::read(skill_live.join("SKILL.md"))?, b"r8-skill");
        // Round-14 P1 #2: Missing backup slot while staged bytes are still at `live` (`grave` absent)
        // MUST refuse and retain journal so returning the backup permits retry.
        let saved_bk = dir.path().join("saved-bk-l5d");
        fs::rename(stage.join("backup").join(&ks), &saved_bk)?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert_eq!(fs::read(skill_live.join("SKILL.md"))?, b"r8-skill");
        assert!(dir.path().join(".publication.json").exists());
        fs::rename(&saved_bk, stage.join("backup").join(&ks))?;
        // Interruption point with verified staged copy already in `grave` & vacant `live`:
        fs::create_dir_all(stage.join("graveyard"))?;
        fs::rename(&skill_live, stage.join("graveyard").join(&ks))?;
        fs::set_permissions(stage.join("backup"), fs::Permissions::from_mode(0o000))?;
        let res_grave_unreadable = manager.recover_publication();
        fs::set_permissions(stage.join("backup"), fs::Permissions::from_mode(0o700))?;
        assert!(res_grave_unreadable.is_err());
        assert_eq!(fs::read(stage.join("graveyard").join(&ks).join("SKILL.md"))?, b"r8-skill");
        assert!(dir.path().join(".publication.json").exists());
        // Missing backup slot with recorded preimage MUST preserve `grave` & journal (vacant, mismatched,
        // AND Round-8 atomic file-only dir digest where an empty child could be missing), AND wrong-type
        // regular-file backup slot MUST refuse without publishing or disposing `grave`!
        fs::rename(stage.join("backup").join(&ks), &saved_bk)?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert!(!skill_live.exists());
        assert_eq!(fs::read(stage.join("graveyard").join(&ks).join("SKILL.md"))?, b"r8-skill");
        assert!(dir.path().join(".publication.json").exists());
        // Round-14 P1 #3: Wrong-type regular file in backup slot vs directory preimage MUST refuse!
        fs::write(stage.join("backup").join(&ks), b"wrong-type-file")?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert!(!skill_live.exists());
        assert_eq!(fs::read(stage.join("backup").join(&ks))?, b"wrong-type-file");
        assert_eq!(fs::read(stage.join("graveyard").join(&ks).join("SKILL.md"))?, b"r8-skill");
        assert!(dir.path().join(".publication.json").exists());
        fs::remove_file(stage.join("backup").join(&ks))?;
        // Mismatched bytes at `live` with missing backup MUST preserve `grave` & journal.
        fs::create_dir_all(&skill_live)?;
        fs::write(skill_live.join("SKILL.md"), b"wrong-live")?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert_eq!(fs::read(stage.join("graveyard").join(&ks).join("SKILL.md"))?, b"r8-skill");
        assert!(dir.path().join(".publication.json").exists());
        // Round-14 P1 #1: Round-8 atomic journal with file-only `dir:<th_only>` on missing-backup
        // path MUST refuse even when `live/SKILL.md` matches, while exact two-digest control succeeds!
        fs::write(skill_live.join("SKILL.md"), b"orig-skill")?;
        let r8_missing_bk_fo = json!({
            "name": "demo", "enabled_mask": codex_mask, "committed": false, "track_touched": true,
            "touched": [&ks], "atomic_noreplace": true, "preimages": { &ks: orig_skill_pre },
            "targets": { &ks: {"path": skill_rel, "source": "environment/codex_cli/skills/demo-skill", "staged_hash": r8_staged_hash} }
        });
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&r8_missing_bk_fo)?)?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert_eq!(fs::read(stage.join("graveyard").join(&ks).join("SKILL.md"))?, b"r8-skill");
        assert!(dir.path().join(".publication.json").exists());
        let r8_missing_bk_v2 = json!({
            "name": "demo", "enabled_mask": codex_mask, "committed": false, "track_touched": true,
            "touched": [&ks], "atomic_noreplace": true, "preimages": { &ks: orig_skill_pre_v2 },
            "targets": { &ks: {"path": skill_rel, "source": "environment/codex_cli/skills/demo-skill", "staged_hash": r8_staged_hash} }
        });
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&r8_missing_bk_v2)?)?;
        manager.recover_publication()?;
        assert_eq!(fs::read(skill_live.join("SKILL.md"))?, b"orig-skill");
        assert!(!dir.path().join(".publication.json").exists());
        // Restore backup-return positive control as well:
        fs::remove_dir_all(&skill_live)?;
        fs::create_dir_all(stage.join("backup"))?;
        fs::create_dir_all(stage.join("graveyard").join(&ks))?;
        fs::write(stage.join("graveyard").join(&ks).join("SKILL.md"), b"r8-skill")?;
        fs::rename(&saved_bk, stage.join("backup").join(&ks))?;
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&leg_unreadable_j)?)?;
        manager.recover_publication()?;
        assert_eq!(fs::read(skill_live.join("SKILL.md"))?, b"orig-skill");
        assert!(!dir.path().join(".publication.json").exists());
        fs::remove_dir_all(&skill_live)?;
        // Case L6 & L6b (Round-9..15): Round-8 (`atomic_noreplace: true`, `staged_hash: "dir:<th_only>"`)
        // refuses ambiguous file-only `preimages` on `backup` (Round-15 P1 #2), while with exact
        // two-digest `orig_skill_pre_v2` reconciles unchanged staged skills (both `link: false` &
        // `link: true`) and refuses added empty subdirs.
        let write_r8_case = |extra_empty_dir: bool, link_flag: bool, pre: &str| -> Result<(), ProfileError> {
            let _ = fs::remove_dir_all(&skill_live);
            let _ = fs::remove_dir_all(&stage);
            fs::create_dir_all(&skill_live)?;
            fs::write(skill_live.join("SKILL.md"), b"r8-skill")?;
            if extra_empty_dir { fs::create_dir_all(skill_live.join("operator-empty"))?; }
            fs::create_dir_all(stage.join("backup").join(&ks))?;
            fs::write(stage.join("backup").join(&ks).join("SKILL.md"), b"orig-skill")?;
            let r8_j = json!({
                "name": "demo", "enabled_mask": codex_mask, "committed": false, "track_touched": true,
                "touched": [&ks], "atomic_noreplace": true, "preimages": { &ks: pre },
                "targets": { &ks: {"path": skill_rel, "source": "environment/codex_cli/skills/demo-skill", "link": link_flag, "staged_hash": r8_staged_hash} }
            });
            fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&r8_j)?)?;
            Ok(())
        };
        write_r8_case(false, false, &orig_skill_pre)?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert_eq!(fs::read(skill_live.join("SKILL.md"))?, b"r8-skill");
        assert!(stage.join("backup").join(&ks).join("SKILL.md").exists());
        assert!(dir.path().join(".publication.json").exists());
        for link_flag in [false, true] {
            write_r8_case(true, link_flag, &orig_skill_pre_v2)?;
            assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
            assert!(skill_live.join("operator-empty").is_dir());
            write_r8_case(false, link_flag, &orig_skill_pre_v2)?;
            manager.recover_publication()?;
            assert_eq!(fs::read(skill_live.join("SKILL.md"))?, b"orig-skill");
            assert!(!dir.path().join(".publication.json").exists());
        }
        // Round-15 P1 #1 & P2 #1: Explicit legacy `"present"` refuses unverified symlinks, AND
        // durably upgrades accepted regular-file backups to `file:<sha256>` before rename so
        // retry after a later target's refusal completes cleanly!
        let _ = fs::remove_file(&live1);
        fs::create_dir_all(stage.join("backup"))?;
        symlink(&live2, stage.join("backup").join(&k1))?;
        let pres_sym = json!({
            "name": "demo", "enabled_mask": codex_mask, "committed": false,
            "preimages": { &k1: "present" },
            "targets": { &k1: {"path": "environments/demo/codex_cli/AGENTS.md", "source": null, "link": true} }
        });
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&pres_sym)?)?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert!(fs::symlink_metadata(&live1).is_err());
        assert!(fs::symlink_metadata(stage.join("backup").join(&k1))?.file_type().is_symlink());
        fs::remove_file(stage.join("backup").join(&k1))?;
        // Multi-target explicit `"present"` retry: `k2` (`9305...`) restores & durably records `file:<sha>`
        // before `k1` (`b67a...`) refuses; fixing `k1` then completes recovery cleanly!
        let _ = fs::remove_file(&live2);
        fs::write(stage.join("backup").join(&k2), b"pres-orig-2")?;
        fs::write(&live1, b"blocking-live-1")?;
        let pres_retry = json!({
            "name": "demo", "enabled_mask": codex_mask, "committed": false,
            "preimages": { &k2: "present", &k1: orig1_preimage },
            "targets": {
                &k2: {"path": "environments/demo/codex_cli/settings.json", "source": null},
                &k1: {"path": "environments/demo/codex_cli/AGENTS.md", "source": null}
            }
        });
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&pres_retry)?)?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert_eq!(fs::read(&live2)?, b"pres-orig-2");
        assert!(!stage.join("backup").join(&k2).exists());
        assert!(dir.path().join(".publication.json").exists());
        fs::write(&live1, b"original-1")?;
        manager.recover_publication()?;
        assert_eq!(fs::read(&live2)?, b"pres-orig-2");
        assert_eq!(fs::read(&live1)?, b"original-1");
        assert!(!dir.path().join(".publication.json").exists());
        fs::remove_file(&live1)?;
        // Case L7 (Round-10..16): Synthesized Era-1 pre-targets journals:
        // (1) bare file-only digests refuse (ambiguous missing empty child) while two-digest passes;
        // (2) `"present"` is accepted ONLY on backup (never missing-backup `live`), requires each
        //     harness's historical skills dir & directory root, and grants NO exception to `profile`;
        // (3) interrupted first install (absent preimage already moved live) refuses & retains stage/journal!
        let era1_home = dir.path().join("environments/era1/codex_cli");
        let _ = fs::remove_dir_all(&era1_home);
        let era1_bk = stage.join("backup/codex_cli");
        fs::create_dir_all(era1_bk.join("skills"))?;
        fs::write(era1_bk.join("AGENTS.md"), b"era1-root")?;
        let era1_pre = super::tree_hash(&BTreeMap::from([("AGENTS.md".into(), b"era1-root".to_vec())]), 2)?;
        let era1_pre_v2 = ProfileManager::preimage(&era1_bk, false)?.ok_or(ProfileError::Invalid("era1_pre_v2"))?;
        // Round-16 P1 #3: Bare Era-1 file-only digest MUST refuse even when `skills/` is present!
        let era1_bare_j = json!({"name": "era1", "enabled_mask": codex_mask, "committed": false, "preimages": {"codex_cli": era1_pre}});
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&era1_bare_j)?)?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert!(!era1_home.exists());
        assert!(era1_bk.join("AGENTS.md").exists());
        assert!(dir.path().join(".publication.json").exists());
        // Exact two-digest positive control restores cleanly!
        let era1_v2_j = json!({"name": "era1", "enabled_mask": codex_mask, "committed": false, "preimages": {"codex_cli": era1_pre_v2}});
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&era1_v2_j)?)?;
        manager.recover_publication()?;
        assert_eq!(fs::read(era1_home.join("AGENTS.md"))?, b"era1-root");
        assert!(era1_home.join("skills").is_dir());
        assert!(!dir.path().join(".publication.json").exists());
        // Round-16 P1 #2: Missing Era-1 `"present"` backup MUST refuse unrelated/truncated live bytes!
        let era1_prof = dir.path().join("profiles/era1");
        let era1_prof_bk = stage.join("backup/profile");
        let _ = fs::remove_dir_all(&era1_prof);
        fs::create_dir_all(&era1_prof)?;
        fs::write(era1_prof.join("lock.json"), b"{")?;
        let era1_prof_pres_j = json!({"name": "era1", "enabled_mask": codex_mask, "committed": false, "preimages": {"profile": "present"}});
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&era1_prof_pres_j)?)?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert!(dir.path().join(".publication.json").exists());
        // Synthesized `profile` target MUST NOT get the empty `skills/` exception (`"present"`):
        fs::remove_dir_all(&era1_prof)?;
        fs::create_dir_all(era1_prof_bk.join("skills"))?;
        fs::write(era1_prof_bk.join("lock.json"), b"{}")?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert!(!era1_prof.exists());
        fs::remove_dir(era1_prof_bk.join("skills"))?;
        manager.recover_publication()?;
        assert_eq!(fs::read(era1_prof.join("lock.json"))?, b"{}");
        assert!(!dir.path().join(".publication.json").exists());
        // Round-16 P1 #1: Interrupted Era-1 first install (absent preimage already live, staged profile
        // remaining) MUST refuse & retain both journal and still-staged profile!
        fs::create_dir_all(stage.join("profile"))?;
        fs::write(stage.join("profile/lock.json"), b"staged-era1")?;
        let era1_first_j = json!({"name": "era1", "enabled_mask": codex_mask, "committed": false, "preimages": {"codex_cli": null, "profile": null}});
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&era1_first_j)?)?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert!(era1_home.join("AGENTS.md").exists());
        assert_eq!(fs::read(stage.join("profile/lock.json"))?, b"staged-era1");
        assert!(dir.path().join(".publication.json").exists());
        fs::remove_dir_all(&stage)?;
        fs::remove_file(dir.path().join(".publication.json"))?;
        // Synthesized `"present"` on `codex_cli`: regular-file root AND missing `skills/` MUST refuse!
        let _ = fs::remove_dir_all(&era1_home);
        fs::create_dir_all(stage.join("backup"))?;
        fs::write(&era1_bk, b"not-a-directory")?;
        let era1_pres_j = json!({"name": "era1", "enabled_mask": codex_mask, "committed": false, "preimages": {"codex_cli": "present"}});
        fs::write(dir.path().join(".publication.json"), json_ccj::canonical(&era1_pres_j)?)?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert!(!era1_home.exists());
        assert!(dir.path().join(".publication.json").exists());
        fs::remove_file(&era1_bk)?;
        fs::create_dir_all(&era1_bk)?;
        fs::write(era1_bk.join("AGENTS.md"), b"era1-root")?;
        assert!(matches!(manager.recover_publication(), Err(ProfileError::Core(CoreError::PublicationPreimageMismatch))));
        assert!(!era1_home.exists());
        fs::create_dir_all(era1_bk.join("skills"))?;
        manager.recover_publication()?;
        assert_eq!(fs::read(era1_home.join("AGENTS.md"))?, b"era1-root");
        assert!(!dir.path().join(".publication.json").exists());

        // Case K (P1 #2, Round-8 P1 #3 & P2 #4): Materialize a REAL writer-produced Antigravity
        // home via `homes::materialize_managed_homes_per_harness`; verify `verify_resolve_home`
        // succeeds without `.publication.json`, refuses `EvidenceUnavailable` when `.publication.json`
        // is added as the ONLY change, and refuses when the target marker is absent.
        let mut paths = crate::config_store::ConfigPaths::new(dir.path(), Some(dir.path().join("cfg.json")));
        paths.system_config_path = dir.path().join("no-sys.json");
        let loaded = crate::config_store::ConfigStore::new(paths).load_effective().map_err(super::shell)?;
        let mut cache = super::PolicyVerifyCache::default();
        let agy_mask = core::harness_bit(core::Harness::Antigravity);
        let first_root = dir.path().join("environments/first");
        let first_lock = ContextLock {
            schema_version: 6, hash_version: Some(2), root: "first".into(),
            precedence: Some(super::Precedence::default()),
            members: vec![LockMember {
                kind: "context".into(), name: "first".into(), source: String::new(),
                directory: String::new(), version: "1.0.0".into(), commit: String::new(),
                state_sha256: "0".repeat(64), weight: 0, required_by: Vec::new(), overlay: false,
            }],
            codex_settings: Some(BTreeMap::new()), codex_settings_contributions: Some(Vec::new()),
            skill_plan: None, skill_plan_sha256: None, skill_integrity: Some(Vec::new()), startup_verification_level: None,
        };
        let contexts = BTreeMap::from([("antigravity".to_owned(), b"root context\n".to_vec())]);
        let (empty_skills, empty_map) = (BTreeMap::new(), BTreeMap::new());
        crate::homes::materialize_managed_homes_per_harness(
            &first_root, dir.path(), "first", &first_lock, &contexts, &empty_skills, agy_mask, (&empty_map, &empty_map), None,
        )?;
        manager.verify_resolve_home("first", core::Harness::Antigravity, agy_mask, &loaded, &mut cache)?;
        fs::write(dir.path().join(".publication.json"), b"{}")?;
        assert!(matches!(
            manager.verify_resolve_home("first", core::Harness::Antigravity, agy_mask, &loaded, &mut cache),
            Err(ProfileError::Core(CoreError::EvidenceUnavailable))
        ));
        assert!(matches!(
            manager.verify_resolve_home("demo", core::Harness::CodexCli, codex_mask, &loaded, &mut cache),
            Err(ProfileError::Core(CoreError::EvidenceUnavailable))
        ));
        fs::remove_file(dir.path().join(".publication.json"))?;
        fs::remove_file(first_root.join("antigravity/.agent-environment.json"))?;
        assert!(matches!(
            manager.verify_resolve_home("first", core::Harness::Antigravity, agy_mask, &loaded, &mut cache),
            Err(ProfileError::Core(CoreError::EvidenceUnavailable))
        ));
        Ok(())
    }

    #[test]
    fn dir241_waiver_e2e_sigs_2b_freshness_tags_and_runtime_skills() -> Result<(), Box<dyn std::error::Error>> {
        use super::{
            BoundSkillRuntimeRequest, ConfigStore, EffectiveProfileConfig, Harness, InstallRequest,
            LoadedConfig, Pin, PolicyVerifyCache, Posture, SkillExecInput, SkillInstallMode,
            SkillRequirement, SourceId, SourcePolicyOutcome, Value, VerifiedObjectProof, WireError,
            admit_runtime, gitops, parse_public_key, preview_resolve_install_source_effective,
            sha256_hex, shell, skill_declaration, skill_tree, source_identity,
        };
        use std::{io::Write, path::{Path, PathBuf}, process::{Command, Stdio}};
        let dir = tempfile::tempdir()?;
        let root = fs::canonicalize(dir.path())?;
        let run_git = |repo: &Path, args: &[&str]| -> Result<String, Box<dyn std::error::Error>> {
            let out = Command::new("git").arg("-C").arg(repo).args(args)
                .env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").output()?;
            assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
            Ok(String::from_utf8(out.stdout)?.trim().to_owned())
        };
        let hash_obj = |repo: &Path, kind: &str, raw: &[u8]| -> Result<String, Box<dyn std::error::Error>> {
            let mut ch = Command::new("git").arg("-C").arg(repo).args(["hash-object", "-w", "-t", kind, "--stdin"])
                .env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1")
                .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
            ch.stdin.take().ok_or("stdin")?.write_all(raw)?;
            let out = ch.wait_with_output()?;
            assert!(out.status.success());
            Ok(String::from_utf8(out.stdout)?.trim().to_owned())
        };
        let init_repo = |p: &Path| -> Result<(), Box<dyn std::error::Error>> {
            fs::create_dir_all(p.join("context"))?;
            run_git(p, &["init", "-b", "main"])?;
            run_git(p, &["config", "user.name", "Test"])?;
            run_git(p, &["config", "user.email", "test@example.invalid"])?;
            run_git(p, &["config", "commit.gpgsign", "false"])?;
            run_git(p, &["config", "tag.gpgsign", "false"])?;
            Ok(())
        };
        let k1 = root.join("k1");
        let k2 = root.join("k2");
        for k in [&k1, &k2] {
            assert!(Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f"]).arg(k).status()?.success());
        }
        let pub1 = fs::read_to_string(k1.with_extension("pub"))?.trim().to_owned();
        let pub2 = fs::read_to_string(k2.with_extension("pub"))?.trim().to_owned();
        let key1 = parse_public_key(&pub1)?;

        // 1. Unsigned multi-member repo (root + child context) + signed tag + PGP/bad-armor/bad-ssh/k2 commits.
        let main_repo = root.join("main-repo");
        init_repo(&main_repo)?;
        fs::create_dir_all(main_repo.join("dep/context"))?;
        fs::write(main_repo.join("dep/agent-context.json"), serde_json::to_vec(&json!({"schema_version":2,"name":"dep","version":"1.0.0","context":{"modules":[{"path":"DEP.md"}]}}))?)?;
        fs::write(main_repo.join("dep/context/DEP.md"), "Dep content.\n")?;
        fs::write(main_repo.join("agent-context.json"), serde_json::to_vec(&json!({
            "schema_version": 2, "name": "rootpkg", "version": "1.0.0",
            "context": {"modules": [{"path": "ROOT.md"}]},
            "requires": {"contexts": {"dep": {"directory": "dep"}}}
        }))?)?;
        fs::write(main_repo.join("context/ROOT.md"), "Root content.\n")?;
        run_git(&main_repo, &["add", "."])?;
        run_git(&main_repo, &["commit", "-m", "unsigned root"])?;
        let root_oid = run_git(&main_repo, &["rev-parse", "HEAD"])?;
        run_git(&main_repo, &["-c", "gpg.format=ssh", "-c", &format!("user.signingkey={}", k1.display()), "tag", "-s", "v1.0.0", "-m", "signed tag"])?;
        let raw_commit = run_git(&main_repo, &["cat-file", "commit", "HEAD"])?;
        let pgp_oid = hash_obj(&main_repo, "commit", raw_commit.replacen("\n\n", "\ngpgsig -----BEGIN PGP SIGNATURE-----\n fake\n -----END PGP SIGNATURE-----\n\n", 1).as_bytes())?;
        run_git(&main_repo, &["update-ref", "refs/heads/pgp", &pgp_oid])?;
        for (lbl, hdr, end) in [
            ("signedmsg", "-----BEGIN SIGNED MESSAGE-----", "-----END SIGNED MESSAGE-----"),
            ("x509", "-----BEGIN X509 SIGNATURE-----", "-----END X509 SIGNATURE-----"),
            ("pkcs7", "-----BEGIN PKCS7-----", "-----END PKCS7-----"),
        ] {
            let coid = hash_obj(&main_repo, "commit", raw_commit.replacen("\n\n", &format!("\ngpgsig {hdr}\n fake\n {end}\n\n"), 1).as_bytes())?;
            run_git(&main_repo, &["update-ref", &format!("refs/heads/{lbl}"), &coid])?;
        }
        for (lbl, hdr, end) in [
            ("tpgp", "-----BEGIN PGP SIGNATURE-----", "-----END PGP SIGNATURE-----"),
            ("tsignedmsg", "-----BEGIN SIGNED MESSAGE-----", "-----END SIGNED MESSAGE-----"),
            ("tx509", "-----BEGIN X509 SIGNATURE-----", "-----END X509 SIGNATURE-----"),
            ("tpkcs7", "-----BEGIN PKCS7-----", "-----END PKCS7-----"),
        ] {
            let raw_tag = format!("object {root_oid}\ntype commit\ntag {lbl}\ntagger Test <test@example.invalid> 1700000000 +0000\n\nmsg\n{hdr}\nfake\n{end}\n");
            let toid = hash_obj(&main_repo, "tag", raw_tag.as_bytes())?;
            run_git(&main_repo, &["update-ref", &format!("refs/tags/{lbl}"), &toid])?;
        }
        let bad_armor_oid = hash_obj(&main_repo, "commit", raw_commit.replacen("\n\n", "\ngpgsig -----BEGIN GARBAGE-----\n fake\n\n", 1).as_bytes())?;
        run_git(&main_repo, &["update-ref", "refs/heads/badarmor", &bad_armor_oid])?;
        let bare_hdr_oid = hash_obj(&main_repo, "commit", raw_commit.replacen("\n\n", "\ngpgsig\n\n", 1).as_bytes())?;
        run_git(&main_repo, &["update-ref", "refs/heads/barehdr", &bare_hdr_oid])?;
        run_git(&main_repo, &["-c", "gpg.format=ssh", "-c", &format!("user.signingkey={}", k1.display()), "tag", "-s", "v-pgp-signed", "-m", "signed tag over pgp", &pgp_oid])?;
        let k2_oid = run_git(&main_repo, &["-c", "gpg.format=ssh", "-c", &format!("user.signingkey={}", k2.display()), "commit-tree", "-S", "-p", &root_oid, "-m", "k2 signed", "HEAD^{tree}"])?;
        run_git(&main_repo, &["update-ref", "refs/heads/k2signed", &k2_oid])?;
        let bad_ssh_oid = hash_obj(&main_repo, "commit", raw_commit.replacen("\n\n", "\ngpgsig -----BEGIN SSH SIGNATURE-----\n notbase64!!!\n -----END SSH SIGNATURE-----\n\n", 1).as_bytes())?;
        run_git(&main_repo, &["update-ref", "refs/heads/badssh", &bad_ssh_oid])?;
        // External dependency repo pointing to disallowed network URL proves Closure::resolve_child threads waiver + allowed_sources.
        let ext_repo = root.join("ext-repo");
        init_repo(&ext_repo)?;
        fs::write(ext_repo.join("agent-context.json"), serde_json::to_vec(&json!({
            "schema_version": 2, "name": "extpkg", "version": "1.0.0",
            "context": {"modules": [{"path": "E.md"}]},
            "requires": {"contexts": {"remote": {"git": "https://disallowed.invalid/team/dep.git", "revision": root_oid}}}
        }))?)?;
        fs::write(ext_repo.join("context/E.md"), "Ext.\n")?;
        run_git(&ext_repo, &["add", "."])?;
        run_git(&ext_repo, &["commit", "-m", "ext"])?;
        let (ext_src, ext_sid) = source_identity(ext_repo.to_str().ok_or("utf8")?)?;

        let (main_src, main_sid) = source_identity(main_repo.to_str().ok_or("utf8")?)?;
        let sys_waived = json!({
            "schema_version": 12, "security_posture": "hardened",
            "allowed_sources": ["local.invalid"],
            "environments": {"require_source_signers": false},
            "locked": ["environments.require_source_signers", "allowed_sources"]
        });
        let user_base = json!({"schema_version": 12, "skills_root": "skills", "projects": {}, "security_posture": "hardened"});
        let loaded_waived = crate::config_store::tests::test_loaded_with_waiver(user_base.clone(), sys_waived.clone(), None, BTreeMap::new())?;
        let waiver = loaded_waived.system_signers_waiver();
        assert!(waiver.is_active());

        // 2. P0 + 2B + P1-3 + P2-3 direct gitops verification matrix across all 4 recognized non-SSH envelopes on commits & tags.
        let home = root.join("home");
        let cached = gitops::fetch_or_open_repo(&gitops::repo_cache_dir(&home, &main_sid), &main_src, &main_sid)?;
        let res_unsigned = gitops::resolve_commit(&cached, "refs/heads/main")?;
        let res_pgp = gitops::resolve_commit(&cached, "refs/heads/pgp")?;
        let res_badarmor = gitops::resolve_commit(&cached, "refs/heads/badarmor")?;
        let res_k2 = gitops::resolve_commit(&cached, "refs/heads/k2signed")?;
        let res_badssh = gitops::resolve_commit(&cached, "refs/heads/badssh")?;
        assert!(matches!(gitops::verify_git_object_trust(&cached, &res_unsigned, Posture::Hardened, true, false, &[]), Err(ProfileError::Core(CoreError::SourceSignersMissing))));
        for r in [&res_unsigned, &res_k2] {
            let rec = gitops::verify_git_object_trust_with_waiver(&cached, r, Posture::Hardened, true, false, waiver, &[])?;
            assert_eq!(rec.outcome, SourcePolicyOutcome::PermissiveUnsigned);
            assert!(rec.into_proof().is_none());
        }
        for rname in ["refs/heads/pgp", "refs/heads/signedmsg", "refs/heads/x509", "refs/heads/pkcs7", "refs/tags/tpgp", "refs/tags/tsignedmsg", "refs/tags/tx509", "refs/tags/tpkcs7"] {
            let r = gitops::resolve_commit(&cached, rname)?;
            let rec = gitops::verify_git_object_trust_with_waiver(&cached, &r, Posture::Hardened, true, false, waiver, &[])?;
            assert_eq!(rec.outcome, SourcePolicyOutcome::PermissiveUnsigned, "{rname}");
            assert!(rec.into_proof().is_none());
            assert!(matches!(gitops::verify_git_object_trust_with_waiver(&cached, &r, Posture::Hardened, true, false, waiver, std::slice::from_ref(&key1)), Err(ProfileError::Wire(WireError::UnsupportedSignatureFormat))), "{rname}");
            assert!(matches!(gitops::verify_git_object_trust(&cached, &r, Posture::Hardened, true, true, &[]), Err(ProfileError::Wire(WireError::UnsupportedSignatureFormat))), "{rname}");
        }
        assert!(matches!(gitops::verify_git_object_trust_with_waiver(&cached, &res_badarmor, Posture::Hardened, true, false, waiver, &[]), Err(ProfileError::Wire(WireError::UnsupportedSignatureFormat))));
        let res_bare = gitops::resolve_commit(&cached, "refs/heads/barehdr")?;
        assert!(matches!(gitops::verify_git_object_trust_with_waiver(&cached, &res_bare, Posture::Hardened, true, false, waiver, &[]), Err(ProfileError::Wire(WireError::UnsupportedSignatureFormat))));
        assert!(matches!(gitops::verify_git_object_trust_with_waiver(&cached, &res_badssh, Posture::Hardened, true, false, waiver, &[]), Err(ProfileError::Wire(WireError::InvalidSshSig))));
        assert!(matches!(gitops::verify_git_object_trust_with_waiver(&cached, &res_unsigned, Posture::Hardened, false, false, waiver, &[]), Err(ProfileError::Core(CoreError::SourceNotAllowed))));
        let _ = res_pgp;

        // 3. End-to-end waived install (2-member closure) + external dep SourceNotAllowed (P2-2) + validation + startup_verification!
        let pm = ProfileManager::new(&home);
        let mask = core::harness_bit(Harness::CodexCli);
        let req = InstallRequest {
            name: "waived".into(), source: main_src.clone(), source_id: main_sid.as_str().into(),
            ref_spec: "refs/heads/main".into(), directory: String::new(), enabled_mask: mask,
            config: loaded_waived.effective().clone(),
        };
        let rep = pm.install_profile_effective(req, &loaded_waived)?;
        assert_eq!(rep.lock.members.len(), 2);
        assert!(matches!(pm.install_profile_effective(InstallRequest {
            name: "extdeny".into(), source: ext_src, source_id: ext_sid.as_str().into(),
            ref_spec: "refs/heads/main".into(), directory: String::new(), enabled_mask: mask, config: loaded_waived.effective().clone(),
        }, &loaded_waived), Err(ProfileError::Core(CoreError::SourceNotAllowed))));
        let mut cache = PolicyVerifyCache::default();
        pm.validate_installed_policy_effective_cached("waived", &loaded_waived, &mut cache)?;
        let mut user_sv = user_base.clone();
        user_sv.as_object_mut().ok_or("obj")?.insert("startup_verification".into(), json!({"level": 1}));
        let loaded_sv = crate::config_store::tests::test_loaded_with_waiver(user_sv, sys_waived.clone(), None, BTreeMap::new())?;
        assert!(matches!(pm.validate_installed_policy_effective_cached("waived", &loaded_sv, &mut cache), Err(ProfileError::Core(CoreError::StartupVerificationFailed))));
        assert!(matches!(pm.validate_installed_policy_effective_cached("waived", &loaded_sv, &mut cache), Err(ProfileError::Core(CoreError::StartupVerificationFailed))));
        let mut user_ps = user_base.clone();
        user_ps.as_object_mut().ok_or("obj")?.insert("environments".into(), json!({"source_signers": {main_sid.as_str(): [{"type":"ssh","key":pub1}]}}));
        let loaded_ps = crate::config_store::tests::test_loaded_with_waiver(user_ps, sys_waived.clone(), None, BTreeMap::new())?;
        let req_pgp = InstallRequest {
            name: "pgpprof".into(), source: main_src.clone(), source_id: main_sid.as_str().into(),
            ref_spec: "refs/heads/pgp".into(), directory: String::new(), enabled_mask: mask,
            config: loaded_waived.effective().clone(),
        };
        pm.install_profile_effective(req_pgp, &loaded_waived)?;
        assert!(matches!(pm.validate_installed_policy_effective_cached("pgpprof", &loaded_ps, &mut cache), Err(ProfileError::Wire(WireError::UnsupportedSignatureFormat))));
        assert!(matches!(pm.validate_installed_policy_effective_cached("pgpprof", &loaded_ps, &mut cache), Err(ProfileError::Wire(WireError::UnsupportedSignatureFormat))));
        // P1-4 parity: unwaived Hardened WITHOUT configured signers returns UnsupportedSignatureFormat on PGP commit (both install & cached validate) and SourceSignersMissing on unsigned commit!
        let nosig_cfg = root.join("nosig-hard.json");
        fs::write(&nosig_cfg, serde_json::to_vec(&json!({"schema_version":12,"skills_root":"skills","projects":{},"security_posture":"hardened","allowed_sources":["local.invalid"]}))?)?;
        let mut np = crate::config_store::ConfigPaths::new(&root, Some(nosig_cfg));
        np.system_config_path = root.join("absent-sys.json");
        let loaded_nosig = ConfigStore::new(np).load_effective().map_err(shell)?;
        assert!(matches!(pm.install_profile_effective(InstallRequest {
            name: "pgp-nosig".into(), source: main_src.clone(), source_id: main_sid.as_str().into(),
            ref_spec: "refs/heads/pgp".into(), directory: String::new(), enabled_mask: mask, config: loaded_nosig.effective().clone(),
        }, &loaded_nosig), Err(ProfileError::Wire(WireError::UnsupportedSignatureFormat))));
        assert!(matches!(pm.install_profile_effective(InstallRequest {
            name: "u-nosig".into(), source: main_src.clone(), source_id: main_sid.as_str().into(),
            ref_spec: "refs/heads/main".into(), directory: String::new(), enabled_mask: mask, config: loaded_nosig.effective().clone(),
        }, &loaded_nosig), Err(ProfileError::Core(CoreError::SourceSignersMissing))));
        assert!(matches!(pm.validate_installed_policy_effective_cached("pgpprof", &loaded_nosig, &mut cache), Err(ProfileError::Wire(WireError::UnsupportedSignatureFormat))));
        assert!(matches!(pm.validate_installed_policy_effective_cached("pgpprof", &loaded_nosig, &mut cache), Err(ProfileError::Wire(WireError::UnsupportedSignatureFormat))));
        // P1-D: explicit empty per-source source_signers: { src: [] } under unwaived Hardened still reports UnsupportedSignatureFormat on PGP!
        let empty_ss_cfg = root.join("empty-ss-hard.json");
        fs::write(&empty_ss_cfg, serde_json::to_vec(&json!({"schema_version":12,"skills_root":"skills","projects":{},"security_posture":"hardened","allowed_sources":["local.invalid"],"environments":{"source_signers":{main_sid.as_str():[]}}}))?)?;
        let mut ep = crate::config_store::ConfigPaths::new(&root, Some(empty_ss_cfg));
        ep.system_config_path = root.join("absent-sys.json");
        let loaded_empty_ss = ConfigStore::new(ep).load_effective().map_err(shell)?;
        assert!(matches!(pm.validate_installed_policy_effective_cached("pgpprof", &loaded_empty_ss, &mut cache), Err(ProfileError::Wire(WireError::UnsupportedSignatureFormat))));
        // P1-A: legacy profile (no metadata.objects) installed from signed tag over PGP commit still passes validation!
        let pgp_meta_p = home.join("profiles/pgpprof/metadata.json");
        let orig_pgp_meta = fs::read(&pgp_meta_p)?;
        let mut leg_meta: Value = serde_json::from_slice(&orig_pgp_meta)?;
        leg_meta.as_object_mut().ok_or("o")?.remove("objects");
        leg_meta.as_object_mut().ok_or("o")?.insert("ref_spec".into(), json!("refs/tags/v-pgp-signed"));
        fs::write(&pgp_meta_p, json_ccj::canonical(&leg_meta)?)?;
        pm.validate_installed_policy_effective_cached("pgpprof", &loaded_ps, &mut cache)?;
        fs::write(&pgp_meta_p, orig_pgp_meta)?;
        // P1-6 cached InvalidSshSig across miss & hit!
        let badssh_lock_p = home.join("profiles/pgpprof/lock.json");
        let badssh_meta_p = home.join("profiles/pgpprof/metadata.json");
        let saved_lock = fs::read(&badssh_lock_p)?;
        let saved_meta = fs::read(&badssh_meta_p)?;
        let mut bl = ContextLock::parse(&saved_lock)?;
        for m in &mut bl.members { m.commit = bad_ssh_oid.clone(); }
        fs::write(&badssh_lock_p, bl.canonical()?)?;
        let mut bm: Value = serde_json::from_slice(&saved_meta)?;
        bm.as_object_mut().ok_or("o")?.insert("lock_sha256".into(), json!(bl.hash()?));
        if let Some(objs) = bm.get_mut("objects").and_then(Value::as_object_mut) {
            for v in objs.values_mut() { *v = json!([bad_ssh_oid, null]); }
        }
        fs::write(&badssh_meta_p, json_ccj::canonical(&bm)?)?;
        assert!(matches!(pm.validate_installed_policy_effective_cached("pgpprof", &loaded_waived, &mut cache), Err(ProfileError::Wire(WireError::InvalidSshSig))));
        assert!(matches!(pm.validate_installed_policy_effective_cached("pgpprof", &loaded_waived, &mut cache), Err(ProfileError::Wire(WireError::InvalidSshSig))));
        fs::write(&badssh_lock_p, saved_lock)?;
        fs::write(&badssh_meta_p, saved_meta)?;

        // 4. P1-5 immutable tag evidence: signed annotated tag installed via range:latest passes validation under startup_verification!
        let tag_repo = root.join("tag-only");
        init_repo(&tag_repo)?;
        fs::write(tag_repo.join("agent-context.json"), serde_json::to_vec(&json!({"schema_version":2,"name":"tagpkg","version":"1.0.0","context":{"modules":[{"path":"T.md"}]}}))?)?;
        fs::write(tag_repo.join("context/T.md"), "Tag content.\n")?;
        run_git(&tag_repo, &["add", "."])?;
        run_git(&tag_repo, &["commit", "-m", "unsigned commit"])?;
        run_git(&tag_repo, &["-c", "gpg.format=ssh", "-c", &format!("user.signingkey={}", k1.display()), "tag", "-s", "v1.0.0", "-m", "signed tag"])?;
        let (tag_src, tag_sid) = source_identity(tag_repo.to_str().ok_or("utf8")?)?;
        let user_tag = json!({"schema_version":12,"skills_root":"skills","projects":{},"security_posture":"hardened","startup_verification":{"level":1},"environments":{"source_signers":{tag_sid.as_str():[{"type":"ssh","key":pub1}]}}});
        let loaded_tag = crate::config_store::tests::test_loaded_with_waiver(user_tag, sys_waived.clone(), None, BTreeMap::new())?;
        let req_tag = InstallRequest {
            name: "tagprof".into(), source: tag_src, source_id: tag_sid.as_str().into(),
            ref_spec: "range:latest".into(), directory: String::new(), enabled_mask: mask,
            config: loaded_tag.effective().clone(),
        };
        pm.install_profile_effective(req_tag, &loaded_tag)?;
        pm.validate_installed_policy_effective_cached("tagprof", &loaded_tag, &mut cache)?;

        // 5. Raw non-git path package under waived Hardened refuses HardenedFloorViolation!
        let raw_dir = root.join("raw-pkg");
        fs::create_dir_all(raw_dir.join("context"))?;
        fs::write(raw_dir.join("agent-context.json"), serde_json::to_vec(&json!({"schema_version":2,"name":"raw","version":"1.0.0","context":{"modules":[{"path":"R.md"}]}}))?)?;
        fs::write(raw_dir.join("context/R.md"), "Raw.\n")?;
        let (raw_src, raw_sid) = source_identity(raw_dir.to_str().ok_or("utf8")?)?;
        let req_raw = InstallRequest {
            name: "rawprof".into(), source: raw_src, source_id: raw_sid.as_str().into(),
            ref_spec: "range:latest".into(), directory: String::new(), enabled_mask: mask,
            config: loaded_waived.effective().clone(),
        };
        assert!(matches!(pm.install_profile_effective(req_raw, &loaded_waived), Err(ProfileError::Core(CoreError::HardenedFloorViolation))));

        // 6. P1-1 Policy freshness: waived preview rejected under non-waived effective install,
        // AND mid-flight user config edit after load_effective refuses ConfigPreimageChanged!
        let pre = preview_resolve_install_source_effective(&root.join("pcache"), &main_src, &main_sid, "", "refs/heads/main", &EffectiveProfileConfig::from_loaded(&loaded_waived))?;
        let cfg_file = root.join("unwaived.json");
        let cfg_json = json!({"schema_version":12,"skills_root":"skills","projects":{},"security_posture":"hardened","allowed_sources":["local.invalid"],"environments":{"require_source_signers":true,"source_signers":{main_sid.as_str():[{"type":"ssh","key":pub1}]}}});
        fs::write(&cfg_file, serde_json::to_vec(&cfg_json)?)?;
        let mut upaths = crate::config_store::ConfigPaths::new(&root, Some(cfg_file.clone()));
        upaths.system_config_path = root.join("absent-sys.json");
        let ustore = ConfigStore::new(upaths);
        let loaded_unwaived = ustore.load_effective().map_err(shell)?;
        let req_mismatch = InstallRequest {
            name: "rootpkg".into(), source: main_src.clone(), source_id: main_sid.as_str().into(),
            ref_spec: "refs/heads/main".into(), directory: String::new(), enabled_mask: mask,
            config: loaded_unwaived.effective().clone(),
        };
        assert!(matches!(pm.install_profile_checked_effective_resolved(req_mismatch.clone(), &loaded_unwaived, false, false, Some(pre)), Err(ProfileError::Core(CoreError::ConfigPreimageChanged))));
        // P1-1 storeless drift + P1-2 publication-hook commit freshness with clean rollback!
        let mut drifted = cfg_json.clone();
        drifted.as_object_mut().ok_or("obj")?.insert("preferred_locale".into(), json!("en"));
        fs::write(&cfg_file, serde_json::to_vec(&drifted)?)?;
        let pm_storeless = ProfileManager::new(root.join("h-drift-storeless"));
        assert!(matches!(pm_storeless.install_profile_effective(req_mismatch.clone(), &loaded_unwaived), Err(ProfileError::Core(CoreError::ConfigPreimageChanged))));
        assert!(!root.join("h-drift-storeless/.publication").exists());
        let pm_store = ProfileManager::new(root.join("h-drift")).with_store(ustore.clone());
        assert!(matches!(pm_store.install_profile_effective(req_mismatch, &loaded_unwaived), Err(ProfileError::Core(CoreError::ConfigPreimageChanged))));
        for before in [true, false] {
            let hdir = root.join(if before { "pub-drift-before" } else { "pub-drift-mid" });
            fs::write(&cfg_file, serde_json::to_vec(&cfg_json)?)?;
            let fresh_loaded = ustore.load_effective().map_err(shell)?;
            let pm_pub = ProfileManager::new(&hdir);
            let targets = stage_pair(&pm_pub)?;
            let pre_map = pm_pub.preimages(&targets)?;
            let mut adm = pm_pub.admit_publication(PublicationOp::Install, "demo", core::harness_bit(Harness::CodexCli), targets, pre_map)?;
            adm.policy = Some(EffectiveProfileConfig::from_loaded(&fresh_loaded));
            if before { adm.hook.drift_config_before = Some(cfg_file.clone()); } else { adm.hook.drift_config_after_rename = Some(cfg_file.clone()); }
            assert!(matches!(pm_pub.publish_with_hook(adm), Err(ProfileError::Core(CoreError::ConfigPreimageChanged))));
            assert!(!hdir.join(".publication.json").exists() && !hdir.join(".publication").exists());
            assert_eq!(read_file(&hdir.join(NATIVE))?, b"old");
            assert_eq!(read_file(&hdir.join(OWNER))?, b"old");
        }

        // 7. P1-7 Executable skills under active waiver + prepare_skill_runtime_exec (incl. configured-signer PGP refusal)!
        let mk_prov = |name: &str, policies: &str, drivers: &str| -> Result<PathBuf, Box<dyn std::error::Error>> {
            let p = root.join(name);
            let caps = format!(r#"{{"protocol":"skill-runtime/v1","provider":"test","policies":[{policies}],"drivers":[{drivers}],"interpreters":["sh-v1"],"enforces":["env_read","secrets","exec","network","filesystem"],"attests":{{"env_clear":true,"cwd_confined":true,"argv_only":true}},"limits":{{"max_timeout_seconds":30,"max_output_bytes":65536}}}}"#);
            fs::write(&p, format!("#!/bin/sh\nif [ \"$1\" = capabilities ]; then printf '%s\\n' '{caps}'; exit 0; fi\nexit 0\n"))?;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
            Ok(p)
        };
        let prov_ok = mk_prov("prov-ok.sh", "\"script-worker-v1\"", "")?;
        let prov_nomode = mk_prov("prov-nomode.sh", "", "\"go-v1\"")?;

        let make_skill_repo = |label: &str, mode: &str, cmds: Option<Value>, sign: bool| -> Result<(PathBuf, String, SourceId, String), Box<dyn std::error::Error>> {
            let cp = root.join(label);
            init_repo(&cp)?;
            fs::create_dir_all(cp.join("skills/runskill/bin"))?;
            fs::write(cp.join("skills/runskill/SKILL.md"), "---\nname: runskill\ndescription: Test runtime skill\n---\n# Run\n")?;
            fs::write(cp.join("skills/runskill/agent-skill.json"), serde_json::to_vec(&json!({
                "schema_version": 8, "name": "runskill", "capabilities": {},
                "commands": {
                    "ping": {"type": "script", "unix_path": "bin/ping.sh", "execution_policy": "script-worker-v1", "interpreter": "sh-v1"},
                    "sys": {"type": "system", "command": "echo"}
                }
            }))?)?;
            fs::write(cp.join("skills/runskill/bin/ping.sh"), "#!/bin/sh\necho ok\n")?;
            let mut sk_req = json!({"directory": "skills/runskill", "mode": mode});
            if let Some(c) = cmds { sk_req.as_object_mut().ok_or("obj")?.insert("commands".into(), c); }
            fs::write(cp.join("agent-context.json"), serde_json::to_vec(&json!({
                "schema_version": 2, "name": label, "version": "1.0.0",
                "context": {"modules": [{"path": "C.md"}]},
                "requires": {"skills": {"runskill": sk_req}}
            }))?)?;
            fs::write(cp.join("context/C.md"), "Consumer.\n")?;
            run_git(&cp, &["add", "."])?;
            if sign {
                run_git(&cp, &["-c", "gpg.format=ssh", "-c", &format!("user.signingkey={}", k1.display()), "commit", "-S", "-m", "signed"])?;
            } else {
                run_git(&cp, &["commit", "-m", "unsigned"])?;
            }
            let oid = run_git(&cp, &["rev-parse", "HEAD"])?;
            let (s, sid) = source_identity(cp.to_str().ok_or("utf8")?)?;
            Ok((cp, s, sid, oid))
        };
        let (_ri, c_inert, sid_inert, oid_inert) = make_skill_repo("cinert", "full", None, false)?;
        let (css_dir, c_ss, sid_ss, oid_ss) = make_skill_repo("css", "runtime", Some(json!(["ping"])), true)?;
        let css_u_oid = run_git(&css_dir, &["commit-tree", "-m", "unsigned css", "HEAD^{tree}"])?;
        let raw_css_u = run_git(&css_dir, &["cat-file", "commit", &css_u_oid])?;
        let css_pgp_oid = hash_obj(&css_dir, "commit", raw_css_u.replacen("\n\n", "\ngpgsig -----BEGIN PGP SIGNATURE-----\n fake\n -----END PGP SIGNATURE-----\n\n", 1).as_bytes())?;
        run_git(&css_dir, &["update-ref", "refs/heads/pgp", &css_pgp_oid])?;

        pm.install_profile_effective(InstallRequest {
            name: "inertp".into(), source: c_inert, source_id: sid_inert.as_str().into(),
            ref_spec: oid_inert, directory: String::new(), enabled_mask: mask, config: loaded_waived.effective().clone(),
        }, &loaded_waived)?;
        assert!(matches!(pm.install_profile_effective(InstallRequest {
            name: "noprov".into(), source: c_ss.clone(), source_id: sid_ss.as_str().into(),
            ref_spec: oid_ss.clone(), directory: String::new(), enabled_mask: mask, config: loaded_waived.effective().clone(),
        }, &loaded_waived), Err(ProfileError::Shell(e)) if e.core_error() == CoreError::UnsupportedExecutableSkill));

        let css_cached = gitops::fetch_or_open_repo(&gitops::repo_cache_dir(&home, &sid_ss), &c_ss, &sid_ss)?;
        let sk_files = skill_tree(&css_cached, &oid_ss, "skills/runskill")?;
        let (_, sk_spec) = skill_declaration(&sk_files, Some("runskill"))?;
        let css_proof = gitops::verify_git_object_trust(&css_cached, &gitops::resolve_commit(&css_cached, &oid_ss)?, Posture::Hardened, true, true, std::slice::from_ref(&key1))?.into_proof().ok_or("css proof")?;
        let mk_store_loaded = |prov: &Path| -> Result<(ConfigStore, LoadedConfig), Box<dyn std::error::Error>> {
            let sp = root.join(format!("s-{}.json", prov.file_name().ok_or("f")?.to_string_lossy()));
            let u = json!({"schema_version":12,"skills_root":"skills","projects":{},"security_posture":"hardened","providers":{"skill_runtime":{"executable":prov.to_str().ok_or("u")?,"enabled":true}}});
            fs::write(&sp, serde_json::to_vec(&u)?)?;
            let mut cp = crate::config_store::ConfigPaths::new(&root, Some(sp.clone()));
            cp.system_config_path = root.join("absent-sys.json");
            let l = crate::config_store::tests::test_loaded_with_waiver(u, sys_waived.clone(), Some(sp), BTreeMap::new())?;
            Ok((ConfigStore::new(cp), l))
        };
        let (st_nm, l_nm) = mk_store_loaded(&prov_nomode)?;
        let (st_ok, l_ok) = mk_store_loaded(&prov_ok)?;
        let req_ping = SkillRequirement { mode: SkillInstallMode::Runtime, commands: vec!["ping".into()] };
        let req_sys = SkillRequirement { mode: SkillInstallMode::Runtime, commands: vec!["sys".into()] };
        fn mk_pin<'a>(p: Option<&'a VerifiedObjectProof>, src: &'a SourceId, oid: &'a str, repo: &'a Path) -> Pin<'a> {
            Pin { proof: p, directory: "", source: src, commit: oid, object: oid, expected_tag: None, repo, raw: "" }
        }
        assert!(matches!(admit_runtime(Some(&st_nm), Some(&l_nm), &sk_spec, &req_ping, &mk_pin(Some(&css_proof), &sid_ss, &oid_ss, &css_cached), &mk_pin(Some(&css_proof), &sid_ss, &oid_ss, &css_cached)), Err(ProfileError::Shell(e)) if e.core_error() == CoreError::UnsupportedExecutableSkill));
        admit_runtime(Some(&st_ok), Some(&l_ok), &sk_spec, &req_sys, &mk_pin(None, &sid_ss, &css_u_oid, &css_cached), &mk_pin(None, &sid_ss, &css_u_oid, &css_cached))?;
        for (c_p, s_p, expect_ok) in [(None, None, false), (Some(&css_proof), None, false), (None, Some(&css_proof), false), (Some(&css_proof), Some(&css_proof), true)] {
            let res = admit_runtime(Some(&st_ok), Some(&l_ok), &sk_spec, &req_ping, &mk_pin(s_p, &sid_ss, &oid_ss, &css_cached), &mk_pin(c_p, &sid_ss, &oid_ss, &css_cached));
            if expect_ok { res?; } else { assert!(matches!(res, Err(ProfileError::Core(CoreError::SignerNotAuthorized))), "expected SignerNotAuthorized, got {res:?}"); }
        }

        let pgp_exec_home = root.join("h-pgp-exec");
        let perm_store_cfg = root.join("exec-ss.json");
        fs::write(&perm_store_cfg, serde_json::to_vec(&json!({
            "schema_version": 12, "skills_root": "skills", "projects": {}, "security_posture": "hardened",
            "allowed_sources": ["local.invalid"],
            "providers": {"skill_runtime": {"executable": prov_ok.to_str().ok_or("u")?, "enabled": true}},
            "environments": {"require_source_signers": true, "source_signers": {sid_ss.as_str(): [{"type":"ssh","key":pub1}]}}
        }))?)?;
        let mut ss_paths = crate::config_store::ConfigPaths::new(&root, Some(perm_store_cfg));
        ss_paths.system_config_path = root.join("absent-sys.json");
        let ss_store = ConfigStore::new(ss_paths);
        let ss_loaded = ss_store.load_effective().map_err(shell)?;
        let pm_pgp = ProfileManager::new(&pgp_exec_home).with_store(ss_store);
        pm_pgp.install_profile_effective(InstallRequest {
            name: "ss-live".into(), source: c_ss.clone(), source_id: sid_ss.as_str().into(),
            ref_spec: oid_ss, directory: String::new(), enabled_mask: mask, config: ss_loaded.effective().clone(),
        }, &ss_loaded)?;
        let exec_in = SkillExecInput { profile: "ss-live".into(), skill: "runskill".into(), command: "ping".into(), ..Default::default() };
        assert!(pm_pgp.prepare_skill_runtime_exec(&exec_in)?.verified());
        let lock_p = pgp_exec_home.join("profiles/ss-live/lock.json");
        let mut lock_obj = ContextLock::parse(&fs::read(&lock_p)?)?;
        for m in &mut lock_obj.members { m.commit = css_pgp_oid.clone(); }
        if let Some(entries) = &mut lock_obj.skill_integrity {
            for e in entries {
                if let Some(m) = e.get_mut("manifest").and_then(Value::as_object_mut) {
                    m.insert("commit".into(), json!(css_pgp_oid));
                }
                let mh = format!("sha256:{}", sha256_hex(&json_ccj::canonical(e.get("manifest").ok_or("m")?)?));
                e.as_object_mut().ok_or("e")?.insert("manifest_sha256".into(), json!(mh));
            }
        }
        fs::write(&lock_p, lock_obj.canonical()?)?;
        let meta_p = pgp_exec_home.join("profiles/ss-live/metadata.json");
        let mut meta_doc: Value = serde_json::from_slice(&fs::read(&meta_p)?)?;
        meta_doc.as_object_mut().ok_or("obj")?.insert("lock_sha256".into(), json!(lock_obj.hash()?));
        if let Some(objs) = meta_doc.get_mut("objects").and_then(Value::as_object_mut) {
            for k in ["context:css", "skill:runskill"] { objs.insert(k.into(), json!([css_pgp_oid, null])); }
        }
        fs::write(&meta_p, json_ccj::canonical(&meta_doc)?)?;
        let _ = gitops::fetch_or_open_repo(&gitops::repo_cache_dir(&pgp_exec_home, &sid_ss), &c_ss, &sid_ss)?;
        let pgp_err = pm_pgp.prepare_skill_runtime_exec(&exec_in).err();
        assert!(matches!(pgp_err, Some(ProfileError::Wire(WireError::UnsupportedSignatureFormat))), "expected UnsupportedSignatureFormat, got {pgp_err:?}");

        // P1-6 waived prepare_skill_runtime_exec_loaded: provider/mode precedence + all 4 (consumer, skill) proof combos + 2B waived PGP!
        let w_home = root.join("h-waived-exec");
        let ctx_sid = SourceId::parse("example.com/team/ctx")?;
        let sk_sid2 = SourceId::parse("example.com/team/sk")?;
        let seed_remote_mirror = |src_repo: &Path, sid: &SourceId, url: &str| -> Result<PathBuf, Box<dyn std::error::Error>> {
            let dest = gitops::repo_cache_dir(&w_home, sid);
            fs::create_dir_all(dest.parent().ok_or("p")?)?;
            let out = Command::new("git").args(["clone", "--quiet", "--mirror", "--no-local", "--no-hardlinks"]).arg(src_repo).arg(&dest)
                .env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").output()?;
            assert!(out.status.success());
            run_git(&dest, &["config", "curator.sourceId", sid.as_str()])?;
            run_git(&dest, &["config", "remote.origin.url", url])?;
            Ok(dest)
        };
        let sk2_repo = root.join("sk2-src");
        init_repo(&sk2_repo)?;
        fs::create_dir_all(sk2_repo.join("bin"))?;
        fs::write(sk2_repo.join("SKILL.md"), "---\nname: runskill\ndescription: Test\n---\n# Run\n")?;
        fs::write(sk2_repo.join("agent-skill.json"), serde_json::to_vec(&json!({"schema_version":8,"name":"runskill","capabilities":{},"commands":{"ping":{"type":"script","unix_path":"bin/ping.sh","execution_policy":"script-worker-v1","interpreter":"sh-v1"}}}))?)?;
        fs::write(sk2_repo.join("bin/ping.sh"), "#!/bin/sh\necho ok\n")?;
        run_git(&sk2_repo, &["add", "."])?;
        run_git(&sk2_repo, &["-c", "gpg.format=ssh", "-c", &format!("user.signingkey={}", k2.display()), "commit", "-S", "-m", "k2 skill"])?;
        let sk2_oid = run_git(&sk2_repo, &["rev-parse", "HEAD"])?;
        let sk2_u = run_git(&sk2_repo, &["commit-tree", "-m", "u", "HEAD^{tree}"])?;
        let sk2_pgp = hash_obj(&sk2_repo, "commit", run_git(&sk2_repo, &["cat-file", "commit", &sk2_u])?.replacen("\n\n", "\ngpgsig -----BEGIN PGP SIGNATURE-----\n fake\n -----END PGP SIGNATURE-----\n\n", 1).as_bytes())?;
        run_git(&sk2_repo, &["update-ref", "refs/heads/pgp", &sk2_pgp])?;
        let ctx2_repo = root.join("ctx2-src");
        init_repo(&ctx2_repo)?;
        fs::write(ctx2_repo.join("agent-context.json"), serde_json::to_vec(&json!({"schema_version":2,"name":"ctx2","version":"1.0.0","context":{"modules":[{"path":"C.md"}]},"requires":{"skills":{"runskill":{"git":"https://example.com/team/sk.git","revision":sk2_oid,"mode":"runtime","commands":["ping"]}}}}))?)?;
        fs::write(ctx2_repo.join("context/C.md"), "Ctx2.\n")?;
        run_git(&ctx2_repo, &["add", "."])?;
        run_git(&ctx2_repo, &["-c", "gpg.format=ssh", "-c", &format!("user.signingkey={}", k1.display()), "commit", "-S", "-m", "k1 ctx"])?;
        let ctx2_oid = run_git(&ctx2_repo, &["rev-parse", "HEAD"])?;
        seed_remote_mirror(&ctx2_repo, &ctx_sid, "https://example.com/team/ctx.git")?;
        let sk2_cache = seed_remote_mirror(&sk2_repo, &sk_sid2, "https://example.com/team/sk.git")?;
        let sk2_files = skill_tree(&sk2_cache, &sk2_oid, "")?;
        let (sk2_decl_v, _) = skill_declaration(&sk2_files, Some("runskill"))?;
        let sk2_bytes: BTreeMap<String, Vec<u8>> = sk2_files.iter().map(|(k, v)| (k.clone(), v.bytes.clone())).collect();
        let sk2_hash = curator_wire::json_ccj::tree_hash(&sk2_bytes, 2)?;
        let decl_sha = format!("sha256:{}", sha256_hex(&json_ccj::canonical(&sk2_decl_v)?));
        let mut file_entries = Vec::new();
        for (p, f) in &sk2_files { file_entries.push(json!({"path":p,"size":f.bytes.len(),"executable":false,"sha256":format!("sha256:{}", sha256_hex(&f.bytes))})); }
        let write_w_profile = |sk_commit: &str| -> Result<(), Box<dyn std::error::Error>> {
            let im = json!({"schema":"curator.skill-integrity/1","name":"runskill","source":sk_sid2.as_str(),"commit":sk_commit,"state_sha256":"","directory":"","manifest_kind":"agent-skill","declaration_path":"agent-skill.json","declaration_sha256":decl_sha,"declaration":sk2_decl_v,"hash_version":2,"content_sha256":sk2_hash,"files":file_entries});
            let im_sha = format!("sha256:{}", sha256_hex(&json_ccj::canonical(&im)?));
            let lk = ContextLock::parse(&serde_json::to_vec(&json!({
                "schema_version": 6, "hash_version": 2, "root": "ctx2", "precedence": {"winner":"higher-weight","placement":"winner-last"},
                "codex_settings": {}, "codex_settings_contributions": [], "skill_integrity": [{"manifest": im, "manifest_sha256": im_sha}],
                "members": [
                    {"kind":"context","name":"ctx2","source":ctx_sid.as_str(),"commit":ctx2_oid,"directory":"","version":"1.0.0","required_by":[],"weight":0,"overlay":false},
                    {"kind":"skill","name":"runskill","source":sk_sid2.as_str(),"commit":sk_commit,"directory":"","version":"1.0.0","required_by":["ctx2"],"weight":0,"overlay":false}
                ]
            }))?)?;
            let pdir = w_home.join("profiles/wexec");
            fs::create_dir_all(&pdir)?;
            let lbytes = lk.canonical()?;
            fs::write(pdir.join("lock.json"), &lbytes)?;
            let pm_w = ProfileManager::new(&w_home);
            let ctx_files: BTreeMap<String, Vec<u8>> = gitops::tree_files(&gitops::repo_cache_dir(&w_home, &ctx_sid), &ctx2_oid, "")?.into_iter().map(|(k, (b, _))| (k.as_str().to_owned(), b)).collect();
            let c_store = pm_w.store(&ctx_files)?;
            let s_store = pm_w.store(&sk2_bytes)?;
            let md = Metadata {
                name: "wexec".into(), source: "https://example.com/team/ctx.git".into(), source_id: ctx_sid.as_str().into(),
                ref_spec: ctx2_oid.clone(), directory: String::new(), enabled_mask: mask, lock_sha256: lk.hash()?,
                stores: BTreeMap::from([("context:ctx2".into(), c_store), ("skill:runskill".into(), s_store)]),
                objects: BTreeMap::from([("context:ctx2".into(), (ctx2_oid.clone(), None)), ("skill:runskill".into(), (sk_commit.to_owned(), None))]),
            };
            fs::write(pdir.join("metadata.json"), json_ccj::canonical(&md)?)?;
            Ok(())
        };
        write_w_profile(&sk2_oid)?;
        let sys_w2 = json!({"schema_version":12,"security_posture":"hardened","allowed_sources":["example.com/team"],"environments":{"require_source_signers":false},"locked":["environments.require_source_signers","allowed_sources"]});
        let w_in = SkillExecInput { profile: "wexec".into(), skill: "runskill".into(), command: "ping".into(), ..Default::default() };
        let run_w = |prov: Option<&Path>, c_sig: bool, s_sig: bool| -> Result<BoundSkillRuntimeRequest, ProfileError> {
            let mut u = json!({"schema_version":12,"skills_root":"skills","projects":{},"security_posture":"hardened"});
            if let Some(p) = prov { u["providers"] = json!({"skill_runtime":{"executable":p.to_str().unwrap_or(""),"enabled":true}}); }
            let mut ss = serde_json::Map::new();
            if c_sig { ss.insert(ctx_sid.as_str().into(), json!([{"type":"ssh","key":pub1}])); }
            if s_sig { ss.insert(sk_sid2.as_str().into(), json!([{"type":"ssh","key":pub2}])); }
            if !ss.is_empty() { u["environments"] = json!({"source_signers": Value::Object(ss)}); }
            let l = crate::config_store::tests::test_loaded_with_waiver(u, sys_w2.clone(), None, BTreeMap::new()).map_err(shell)?;
            ProfileManager::new(&w_home).with_store(st_ok.clone()).prepare_skill_runtime_exec_loaded(&w_in, &l)
        };
        assert!(matches!(run_w(None, true, true).err(), Some(ProfileError::Core(CoreError::UnsupportedExecutableSkill))));
        assert!(matches!(run_w(Some(&prov_nomode), true, true).err(), Some(ProfileError::Core(CoreError::UnsupportedExecutableSkill))));
        for (cs, ss_b, ok_want) in [(false, false, false), (true, false, false), (false, true, false), (true, true, true)] {
            let r = run_w(Some(&prov_ok), cs, ss_b);
            if ok_want { assert!(r?.verified()); } else { assert!(matches!(r.err(), Some(ProfileError::Core(CoreError::SignerNotAuthorized))), "combo ({cs},{ss_b})"); }
        }
        write_w_profile(&sk2_pgp)?;
        assert!(matches!(run_w(Some(&prov_ok), true, true).err(), Some(ProfileError::Wire(WireError::UnsupportedSignatureFormat))));
        assert!(matches!(run_w(Some(&prov_ok), true, false).err(), Some(ProfileError::Core(CoreError::SignerNotAuthorized))));
        // P1-B: structural/binding diagnostics (TagCommitBindingMismatch) survive preparation without collapsing into SignerNotAuthorized!
        let wrong_tag_raw = format!("object {sk2_oid}\ntype commit\ntag v-wrong\ntagger Test <test@example.invalid> 1700000000 +0000\n\nmsg\n");
        let wrong_tag_oid = hash_obj(&sk2_cache, "tag", wrong_tag_raw.as_bytes())?;
        let wmeta_p = w_home.join("profiles/wexec/metadata.json");
        let mut wmeta: Value = serde_json::from_slice(&fs::read(&wmeta_p)?)?;
        wmeta["objects"]["skill:runskill"] = json!([wrong_tag_oid, "v-wrong"]);
        fs::write(&wmeta_p, json_ccj::canonical(&wmeta)?)?;
        let tag_err = run_w(Some(&prov_ok), true, true).err();
        assert!(matches!(tag_err, Some(ProfileError::Core(CoreError::TagCommitBindingMismatch))), "got {tag_err:?}");
        Ok(())
    }
}
