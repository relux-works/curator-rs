//! Unix filesystem boundary: explicit observations, advisory locks and durable rename.
use crate::{Result, ShellError};
use curator_core::{CoreError, ObservationKind};
use curator_wire::json_ccj::sha256_hex;
use nix::{
    fcntl::{Flock, FlockArg, OFlag},
    unistd::Uid,
};
use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

#[derive(Debug)]
pub enum Observation<T> {
    Present(T),
    Absent,
    Unavailable(io::Error),
}
impl<T> Observation<T> {
    pub fn kind(&self) -> ObservationKind {
        match self {
            Self::Present(_) => ObservationKind::Present,
            Self::Absent => ObservationKind::Absent,
            Self::Unavailable(_) => ObservationKind::Unavailable,
        }
    }
}
fn untrusted() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "untrusted filesystem object")
}

pub fn validate_home_path(home: &Path) -> Result<PathBuf> {
    let raw = if home.is_absolute() { home.to_path_buf() } else { std::env::current_dir()?.join(home) };
    match fs::symlink_metadata(&raw) {
        Ok(m) if m.file_type().is_symlink() => Err(CoreError::PathEscapeRefused.into()),
        Ok(_) => { crate::profiles::reject_symlinks(&raw).map_err(|_| CoreError::PolicyPathUntrusted)?; Ok(fs::canonicalize(&raw)?) }
        Err(_) => { crate::profiles::reject_symlinks(&raw).map_err(|_| CoreError::PolicyPathUntrusted)?; Ok(home.to_path_buf()) }
    }
}
pub fn ensure_private_dir(path: &Path) -> Result<()> { crate::profiles::private_dir(path).map_err(|_| untrusted().into()) }

/// Read-only checks shared by preview and apply. Only a missing managed leaf may be created.
pub(crate) fn check_config_parent(path: &Path, managed: bool) -> Result<()> {
    let target = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound && managed => path.parent().ok_or_else(untrusted)?,
        Err(e) => return Err(e.into()),
        Ok(_) => path,
    };
    let dir = crate::profiles::open_dir_fd(target, false).map_err(|_| untrusted())?;
    let m = nix::sys::stat::fstat(dir.as_raw_fd()).map_err(|_| untrusted())?;
    if m.st_mode & nix::libc::S_IFMT != nix::libc::S_IFDIR || m.st_uid != Uid::effective().as_raw() || m.st_mode & 0o022 != 0 {
        return Err(untrusted().into());
    }
    Ok(())
}

pub const MAX_STATE_FILE_BYTES: u64 = 16 * 1024 * 1024;

fn read_file_capped(file: File, limit: u64) -> io::Result<Vec<u8>> {
    if file.metadata()?.len() > limit { return Err(io::Error::new(io::ErrorKind::InvalidData, "file exceeds size limit")); }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit { return Err(io::Error::new(io::ErrorKind::InvalidData, "file exceeds size limit")); }
    Ok(bytes)
}
fn observe(res: io::Result<Vec<u8>>) -> Observation<Vec<u8>> {
    match res {
        Ok(bytes) => Observation::Present(bytes),
        Err(e) if e.raw_os_error() == Some(nix::libc::ENOENT) => Observation::Absent,
        Err(e) => Observation::Unavailable(e),
    }
}
pub(crate) fn read_user_config_observation(path: &Path) -> Result<Observation<Vec<u8>>> {
    use rustix::fs::{Mode, OFlags, openat};
    let name = path.file_name().ok_or(CoreError::PolicyPathUntrusted)?;
    let dir = match crate::profiles::open_dir_fd(parent_dir(path), false) {
        Ok(fd) => fd,
        Err(crate::profiles::ProfileError::Io(e)) if e.raw_os_error() == Some(nix::libc::ENOENT) => return Ok(Observation::Absent),
        Err(crate::profiles::ProfileError::Core(CoreError::PathEscapeRefused)) => return Err(CoreError::PolicyPathUntrusted.into()),
        Err(e) => return Ok(Observation::Unavailable(io::Error::other(e.to_string()))),
    };
    let (pmeta, euid) = (nix::sys::stat::fstat(dir.as_raw_fd()).map_err(|_| CoreError::PolicyPathUntrusted)?, Uid::effective().as_raw());
    if pmeta.st_uid != euid || pmeta.st_mode & 0o022 != 0 { return Err(CoreError::PolicyPathUntrusted.into()); }
    let fd = match openat(&dir, name, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(Observation::Absent),
        Err(e) => return Ok(Observation::Unavailable(io::Error::from_raw_os_error(e.raw_os_error()))),
    };
    let file = File::from(fd);
    let m = file.metadata()?;
    if !m.is_file() { return Ok(Observation::Unavailable(untrusted())); }
    if m.uid() != euid || m.nlink() > 1 || m.mode() & 0o022 != 0 { return Err(CoreError::PolicyPathUntrusted.into()); }
    Ok(observe(read_file_capped(file, MAX_STATE_FILE_BYTES)))
}

fn read_regular_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() { return Err(untrusted()); }
    let file = OpenOptions::new().read(true).custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits()).open(path)?;
    let opened = file.metadata()?;
    if opened.dev() != meta.dev() || opened.ino() != meta.ino() || !opened.is_file() { return Err(untrusted()); }
    read_file_capped(file, limit)
}
pub fn read_bounded_state_observation(path: &Path, limit: u64) -> Observation<Vec<u8>> { observe(read_regular_bounded(path, limit)) }
pub fn read_state_observation(path: &Path) -> Observation<Vec<u8>> { read_bounded_state_observation(path, MAX_STATE_FILE_BYTES) }
pub fn sha256_file_observation(path: &Path) -> Observation<String> {
    match read_state_observation(path) {
        Observation::Present(bytes) => Observation::Present(sha256_hex(&bytes)),
        Observation::Absent => Observation::Absent,
        Observation::Unavailable(e) => Observation::Unavailable(e),
    }
}
fn validate_lock_meta(meta: &fs::Metadata) -> Result<()> {
    if !meta.is_file() || meta.uid() != Uid::effective().as_raw() || meta.nlink() != 1 || meta.mode() & 0o777 != 0o600 {
        return Err(untrusted().into());
    }
    Ok(())
}
fn open_private(path: &Path, write: bool, create: bool) -> Result<Option<File>> {
    use rustix::fs::{Mode, OFlags, openat};
    let name = path.file_name().ok_or_else(untrusted)?;
    let dir = match crate::profiles::open_dir_fd(parent_dir(path), false) {
        Ok(fd) => fd,
        Err(crate::profiles::ProfileError::Io(e)) if !create && e.raw_os_error() == Some(nix::libc::ENOENT) => return Ok(None),
        Err(_) => return Err(untrusted().into()),
    };
    let mut flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    flags |= if write { OFlags::RDWR } else { OFlags::RDONLY };
    if create { flags |= OFlags::CREATE; }
    let mut attempts = 0u8;
    loop {
        match openat(&dir, name, flags, Mode::RUSR | Mode::WUSR) {
            Ok(fd) => return Ok(Some(File::from(fd))),
            // Darwin/APFS can return spurious ENOENT when threads race O_CREAT|O_NOFOLLOW.
            Err(rustix::io::Errno::NOENT) if create && attempts < 8 => { attempts += 1; std::thread::yield_now(); }
            Err(rustix::io::Errno::NOENT) if !create => return Ok(None),
            Err(e) => return Err(io::Error::from_raw_os_error(e.raw_os_error()).into()),
        }
    }
}
pub fn check_lock_path_readonly(path: &Path) -> Result<()> {
    if let Some(file) = open_private(path, false, false)? { validate_lock_meta(&file.metadata()?)?; }
    Ok(())
}
pub fn acquire_lock_file(path: &Path) -> Result<Flock<File>> {
    let file = open_private(path, true, true)?.ok_or_else(untrusted)?;
    validate_lock_meta(&file.metadata()?)?;
    Flock::lock(file, FlockArg::LockExclusive).map_err(|(_, e)| io::Error::from_raw_os_error(e as i32).into())
}
pub fn read_private_regular_file_bounded(path: &Path, max: usize) -> Result<Option<Vec<u8>>> {
    let Some(file) = open_private(path, false, false)? else { return Ok(None); };
    let m = file.metadata()?;
    if !m.is_file() || m.uid() != Uid::effective().as_raw() || m.mode() & 0o077 != 0 || m.len() > max as u64 {
        return Err(untrusted().into());
    }
    let mut bytes = Vec::new();
    file.take((max as u64).saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() > max { return Err(untrusted().into()); }
    Ok(Some(bytes))
}
fn parent_dir(path: &Path) -> &Path {
    path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."))
}
pub fn sync_dir(parent: &Path) -> Result<()> {
    Ok(OpenOptions::new().read(true).custom_flags(OFlag::O_DIRECTORY.bits()).open(parent)?.sync_all()?)
}
pub fn remove_private_file_split(path: &Path, expected_sha256: &str) -> Result<()> {
    let bytes = read_private_regular_file_bounded(path, curator_wire::json_ccj::MAX_JSON_BYTES)?.ok_or_else(untrusted)?;
    if sha256_hex(&bytes) != expected_sha256 { return Err(CoreError::ConfigPreimageChanged.into()); }
    fs::remove_file(path)?;
    sync_dir(parent_dir(path)).map_err(|_| ShellError::CatalogCommitIncomplete)
}
pub fn atomic_write_file_split(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    replace(path, bytes, mode)?;
    sync_dir(parent_dir(path)).map_err(|_| ShellError::CatalogCommitIncomplete)
}
pub fn atomic_write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    replace(path, bytes, mode)?;
    sync_dir(parent_dir(path))
}
pub fn check_owned_private_dir(dir: &Path) -> Result<()> {
    let euid = Uid::effective().as_raw();
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != euid || meta.mode() & 0o022 != 0 {
        return Err(CoreError::PathEscapeRefused.into());
    }
    Ok(())
}
/// Publish a complete rollback image only if no writer has already replaced it.
pub fn restore_file_if_absent(path: &Path, bytes: &[u8], mode: u32) -> Result<bool> {
    if mode != 0o600 { return Err(CoreError::InvalidKnobValue.into()); }
    let parent = parent_dir(path);
    crate::profiles::reject_symlinks(parent).map_err(|_| CoreError::PathEscapeRefused)?;
    check_owned_private_dir(parent)?;
    let mut tmp = tempfile::Builder::new().make_in(parent, |p| {
        OpenOptions::new().write(true).create_new(true).mode(mode)
            .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC).bits()).open(p)
    })?;
    tmp.as_file().set_permissions(Permissions::from_mode(mode))?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    let linked = fs::hard_link(tmp.path(), path);
    tmp.close()?;
    match linked {
        Ok(()) => { sync_dir(parent)?; Ok(true) }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e.into()),
    }
}
pub use crate::services::validate_external_launch_executable;

fn replace(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    if mode != 0o600 { return Err(CoreError::InvalidKnobValue.into()); }
    crate::profiles::reject_symlinks(path).map_err(|_| CoreError::PathEscapeRefused)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent_dir(path))?;
    temp.as_file().set_permissions(Permissions::from_mode(mode))?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| ShellError::Io(e.error))?;
    Ok(())
}
