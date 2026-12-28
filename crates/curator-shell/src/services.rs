//! `SPEC-030` (`HW-SVC-001..006`) host service OS boundary: descriptor-anchored trust,
//! lifecycle lock, host `up.lock` coordination, nonblocking seat probe, and bounded process-group exec.
#![forbid(unsafe_code)]
use crate::{Result, ShellError, config_store::{ConfigPaths, ConfigStore, LoadedConfig}, fs_safe, providers::run_bounded_service};
use curator_core::{CoreError, Posture};
use curator_wire::{WireError, ident::SeatName, json_ccj};
use nix::{errno::Errno, fcntl::{AtFlags, FcntlArg, FdFlag, Flock, FlockArg, OFlag, fcntl}, sys::stat::{FileStat, fstat, fstatat}, unistd::{Uid, fsync}};
use rustix::{event::{PollFd, PollFlags, Timespec, poll}, fs::{Access, AtFlags as RAtFlags, Mode as RMode, OFlags, accessat, mkdirat, openat, readlinkat}, net::{AddressFamily, SocketAddrUnix, SocketType, connect, socket, sockopt}};
use std::{fs::{self, File}, io::{self, ErrorKind, Read}, os::{fd::{AsRawFd, OwnedFd}, unix::fs::OpenOptionsExt}, path::{Component, Path}, process::{Command, ExitStatus}, thread, time::{Duration, Instant}};

pub const MAX_SERVICE_OUTPUT_BYTES: u64 = 64 * 1024;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeatLiveness { Live, Stopped, Unknown }
fn combine_liveness(a: SeatLiveness, b: SeatLiveness) -> SeatLiveness {
    match (a, b) {
        (SeatLiveness::Unknown, _) | (_, SeatLiveness::Unknown) => SeatLiveness::Unknown,
        (SeatLiveness::Live, _) | (_, SeatLiveness::Live) => SeatLiveness::Live,
        _ => SeatLiveness::Stopped,
    }
}
fn ok_lock_meta(m: &FileStat) -> bool {
    m.st_mode & nix::libc::S_IFMT == nix::libc::S_IFREG && m.st_uid == effective_uid() && m.st_nlink == 1 && m.st_mode & 0o7777 == 0o600
}
fn open_private_lock_at(dir: &OwnedFd, name: &str, bad_meta: CoreError) -> Result<(File, FileStat)> {
    let base = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let mut opened = None;
    for _ in 0..4 {
        match openat(dir, name, base, RMode::empty()) {
            Ok(f) => { opened = Some(f); break; }
            Err(rustix::io::Errno::ISDIR) => return Err(bad_meta.into()),
            Err(rustix::io::Errno::NOENT) => match openat(dir, name, base | OFlags::CREATE | OFlags::EXCL, RMode::RUSR | RMode::WUSR) {
                Ok(f) => { opened = Some(f); break; }
                Err(rustix::io::Errno::EXIST) => continue,
                Err(e) => return Err(map_open_err(e)),
            },
            Err(e) => return Err(map_open_err(e)),
        }
    }
    let fd = opened.ok_or(CoreError::ConfigPreimageChanged)?;
    let m = fstat(fd.as_raw_fd()).map_err(|e| io::Error::from_raw_os_error(e as i32))?;
    if !ok_lock_meta(&m) { return Err(bad_meta.into()); }
    Ok((File::from(fd), m))
}
fn verify_same_lock(dir: &OwnedFd, name: &str, m: &FileStat) -> bool {
    fstatat(Some(dir.as_raw_fd()), Path::new(name), AtFlags::AT_SYMLINK_NOFOLLOW)
        .is_ok_and(|cur| ok_lock_meta(&cur) && cur.st_dev == m.st_dev && cur.st_ino == m.st_ino)
}
pub(crate) fn acquire_lock_at(dir: &OwnedFd, name: &str, bad_meta: CoreError) -> Result<Flock<File>> {
    let (mut f, m) = open_private_lock_at(dir, name, bad_meta)?;
    let dl = Instant::now() + Duration::from_secs(30);
    loop {
        match Flock::lock(f, FlockArg::LockExclusiveNonblock) {
            Ok(g) => return if verify_same_lock(dir, name, &m) { Ok(g) } else { Err(bad_meta.into()) },
            Err((r, e)) if (e == Errno::EAGAIN || e == Errno::EWOULDBLOCK) && Instant::now() < dl => { f = r; thread::sleep(Duration::from_millis(10)); }
            Err(_) => return Err(ShellError::from(CoreError::EvidenceUnavailable).with_detail(format!("timed out waiting for lock {name}"))),
        }
    }
}
pub struct LifecycleLock { _guard: Flock<File> }
impl LifecycleLock {
    pub fn acquire(paths: &ConfigPaths) -> Result<Self> {
        let home_fd = authenticate_operator_home_paths(paths)?;
        let dir_fd = match open_user_subdir(&home_fd, ".curator").map_err(|()| CoreError::PolicyPathUntrusted)? {
            Some(fd) => fd,
            None => {
                if let Err(e) = mkdirat(&home_fd, ".curator", RMode::RWXU) && e != rustix::io::Errno::EXIST { return Err(map_open_err(e)); }
                let _ = fsync(home_fd.as_raw_fd());
                open_user_subdir(&home_fd, ".curator").map_err(|()| CoreError::PolicyPathUntrusted)?.ok_or(CoreError::PolicyPathUntrusted)?
            }
        };
        Ok(Self { _guard: acquire_lock_at(&dir_fd, ".service-lifecycle.lock", CoreError::PolicyPathUntrusted)? })
    }
}
pub fn effective_uid() -> u32 { Uid::effective().as_raw() }
#[cfg(target_os = "macos")] fn dir_flags() -> OFlags { OFlags::from_bits_retain(nix::libc::O_SEARCH as _) | OFlags::DIRECTORY | OFlags::CLOEXEC }
#[cfg(not(target_os = "macos"))] fn dir_flags() -> OFlags { OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC }
fn map_open_err(e: rustix::io::Errno) -> ShellError {
    match e { rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => CoreError::PathEscapeRefused.into(), rustix::io::Errno::NOENT => ShellError::ProviderNotFound, o => io::Error::from_raw_os_error(o.raw_os_error()).into() }
}
fn check_dir_mode(fd: &OwnedFd, euid: u32, root_only: bool, allow_sticky: bool) -> Result<u32> {
    let m = fstat(fd.as_raw_fd()).map_err(|e| io::Error::from_raw_os_error(e as i32))?;
    let owner_ok = if root_only { m.st_uid == 0 } else { m.st_uid == 0 || m.st_uid == euid };
    if !owner_ok || ((m.st_mode & 0o022 != 0) && !(allow_sticky && m.st_uid == 0 && m.st_mode & 0o1000 != 0)) { return Err(CoreError::PolicyPathUntrusted.into()); }
    Ok(m.st_uid)
}
fn open_trusted_dir_chain(dir: &Path, hardened: bool, root_only: bool) -> Result<OwnedFd> {
    if !dir.is_absolute() || dir.components().any(|c| c == Component::ParentDir) { return Err(CoreError::PathEscapeRefused.into()); }
    let (euid, allow_sticky, mut owned) = (effective_uid(), !root_only, false);
    let mut cur = openat(rustix::fs::CWD, "/", dir_flags(), RMode::empty()).map_err(map_open_err)?;
    if hardened || root_only { check_dir_mode(&cur, euid, true, allow_sticky)?; }
    let parts: Vec<_> = dir.components().filter_map(|c| if let Component::Normal(p) = c { Some(p) } else { None }).collect();
    for (idx, part) in parts.iter().enumerate() {
        let mut flags = dir_flags() | OFlags::NOFOLLOW;
        let st = fstatat(Some(cur.as_raw_fd()), Path::new(part), AtFlags::AT_SYMLINK_NOFOLLOW)
            .map_err(|e| if e == Errno::ENOENT { if root_only && idx == 0 { CoreError::PolicyPathUntrusted.into() } else { ShellError::ProviderNotFound } } else { io::Error::from_raw_os_error(e as i32).into() })?;
        if st.st_mode & nix::libc::S_IFMT == nix::libc::S_IFLNK {
            let alias = if root_only { part.to_str() == Some("etc") } else { matches!(part.to_str(), Some("etc" | "tmp" | "var")) };
            let mac_alias = cfg!(target_os = "macos") && !owned && idx == 0 && st.st_uid == 0 && alias
                && readlinkat(&cur, *part, Vec::new()).is_ok_and(|t| { let e = format!("private/{}", part.to_string_lossy()); t.as_bytes() == e.as_bytes() || t.as_bytes() == format!("/{e}").as_bytes() });
            if mac_alias {
                cur = openat(&cur, "private", dir_flags() | OFlags::NOFOLLOW, RMode::empty()).map_err(map_open_err)?;
                if hardened || root_only { check_dir_mode(&cur, euid, true, allow_sticky)?; }
            } else if !hardened && !root_only {
                flags.remove(OFlags::NOFOLLOW);
            } else {
                return Err(if root_only { CoreError::PolicyPathUntrusted.into() } else { CoreError::PathEscapeRefused.into() });
            }
        }
        cur = openat(&cur, *part, flags, RMode::empty()).map_err(map_open_err)?;
        if hardened || root_only { owned |= check_dir_mode(&cur, euid, root_only, allow_sticky)? == euid; }
    }
    Ok(cur)
}
pub(crate) fn open_root_policy_file(path: &Path) -> Result<Option<File>> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else { return Err(CoreError::PolicyPathUntrusted.into()); };
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) { return Err(CoreError::PolicyPathUntrusted.into()); }
    if !path.starts_with("/etc")
        && let Err(e) = fs::OpenOptions::new().read(true).custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits()).open(path)
        && e.raw_os_error() == Some(nix::libc::ENOENT)
    { return Ok(None); }
    let pfd = match open_trusted_dir_chain(parent, true, true) {
        Ok(fd) => fd, Err(ShellError::ProviderNotFound) => return Ok(None), Err(_) => return Err(CoreError::PolicyPathUntrusted.into()),
    };
    match openat(&pfd, name, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, RMode::empty()) {
        Ok(fd) => Ok(Some(File::from(fd))), Err(rustix::io::Errno::NOENT) => Ok(None), Err(_) => Err(CoreError::PolicyPathUntrusted.into()),
    }
}
pub fn open_trusted_user_dir(path: &Path, mode_mask: u32) -> Result<Option<(OwnedFd, u64, u64)>> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else { return Err(CoreError::PolicyPathUntrusted.into()); };
    let pfd = match open_trusted_dir_chain(parent, true, false) { Ok(fd) => fd, Err(ShellError::ProviderNotFound) => return Ok(None), Err(e) => return Err(e) };
    let fd = match openat(&pfd, name, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, RMode::empty()) {
        Ok(fd) => fd, Err(rustix::io::Errno::NOENT) => return Ok(None), Err(e) => return Err(map_open_err(e)),
    };
    let m = fstat(fd.as_raw_fd()).map_err(|e| io::Error::from_raw_os_error(e as i32))?;
    if m.st_uid != effective_uid() || u32::from(m.st_mode) & mode_mask != 0 { return Err(CoreError::PolicyPathUntrusted.into()); }
    Ok(Some((fd, m.st_dev as u64, m.st_ino)))
}
pub fn authenticate_operator_home_paths(paths: &ConfigPaths) -> Result<OwnedFd> {
    let raw = paths.raw_home_dir.as_deref().unwrap_or(&paths.home_dir);
    let (fd, rd, ri) = open_trusted_user_dir(raw, 0o022).ok().flatten().ok_or(CoreError::PolicyPathUntrusted)?;
    if paths.raw_home_dir.is_some() {
        let (_, cd, ci) = open_trusted_user_dir(&paths.home_dir, 0o022).ok().flatten().ok_or(CoreError::PolicyPathUntrusted)?;
        if (rd, ri) != (cd, ci) { return Err(CoreError::PolicyPathUntrusted.into()); }
    }
    Ok(fd)
}
fn check_trusted_file(path: &Path, single_link: bool, root_only: bool, allow_root: bool, hardened: bool, exec: bool, expected_sha: Option<&str>) -> Result<()> {
    let (parent, name) = (path.parent().ok_or(WireError::InvalidProviderExecutable)?, path.file_name().ok_or(WireError::InvalidProviderExecutable)?);
    let pfd = open_trusted_dir_chain(parent, hardened, root_only)?;
    let fd = openat(&pfd, name, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, RMode::empty()).map_err(map_open_err)?;
    let m = fstat(fd.as_raw_fd()).map_err(|e| io::Error::from_raw_os_error(e as i32))?;
    let euid = effective_uid();
    if m.st_mode & nix::libc::S_IFMT != nix::libc::S_IFREG { return Err(if exec { WireError::InvalidProviderExecutable.into() } else { CoreError::PolicyPathUntrusted.into() }); }
    let owner_ok = if root_only { m.st_uid == 0 } else { m.st_uid == euid || (allow_root && m.st_uid == 0) };
    if (single_link && m.st_nlink != 1) || (hardened && (!owner_ok || m.st_mode & 0o022 != 0)) { return Err(CoreError::PolicyPathUntrusted.into()); }
    if exec && !if m.st_uid == euid { m.st_mode & 0o100 != 0 } else {
        m.st_mode & 0o111 != 0 && accessat(&pfd, name, Access::EXEC_OK, RAtFlags::EACCESS).is_ok()
            && fstatat(Some(pfd.as_raw_fd()), Path::new(name), AtFlags::AT_SYMLINK_NOFOLLOW).is_ok_and(|c| c.st_dev == m.st_dev && c.st_ino == m.st_ino)
    } { return Err(WireError::InvalidProviderExecutable.into()); }
    if let Some(exp) = expected_sha {
        let mut bytes = Vec::new();
        File::from(fd).take(fs_safe::MAX_STATE_FILE_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > fs_safe::MAX_STATE_FILE_BYTES || json_ccj::sha256_hex(&bytes) != exp { return Err(CoreError::ConfigPreimageChanged.into()); }
    }
    Ok(())
}
pub fn authenticate_service_registry(store: &ConfigStore, loaded: &LoadedConfig) -> Result<()> {
    let home_fd = authenticate_operator_home_paths(&store.paths)?;
    let _ = open_user_subdir(&home_fd, ".curator").map_err(|()| CoreError::PolicyPathUntrusted)?;
    let map_err = |e: ShellError| if matches!(e, ShellError::Core(CoreError::ConfigPreimageChanged)) { e } else { CoreError::PolicyPathUntrusted.into() };
    if let Some(src) = loaded.source_path() {
        let exp = loaded.preimage_sha256().get(src).and_then(Option::as_deref).ok_or(CoreError::ConfigPreimageChanged)?;
        check_trusted_file(src, true, false, false, true, false, Some(exp)).map_err(map_err)?;
    }
    if let Some(Some(exp)) = loaded.preimage_sha256().get(loaded.system_config_path()) {
        check_trusted_file(loaded.system_config_path(), true, true, true, true, false, Some(exp)).map_err(map_err)?;
    } else {
        for p in store.paths.fixed_system_paths() {
            match fs::symlink_metadata(&p) { Err(e) if e.kind() == ErrorKind::NotFound => {} _ => return Err(CoreError::PolicyPathUntrusted.into()) }
        }
    }
    Ok(())
}
pub fn validate_service_executable(exe: &str, posture: Posture) -> Result<()> {
    let p = Path::new(exe);
    if !p.is_absolute() || exe.ends_with('/') || p.components().any(|c| c == Component::ParentDir) { return Err(WireError::InvalidProviderExecutable.into()); }
    check_trusted_file(p, false, false, true, matches!(posture, Posture::Hardened), true, None)
}
/// Validates an external harness plugin's `plan_launch.binary` with strict non-symlink custody
/// (`nlink == 1`, root/euid ownership, non-group/world-writable, executable, clean absolute path).
pub fn validate_external_launch_executable(exe: &str) -> Result<std::path::PathBuf> {
    let p = Path::new(exe);
    if !p.is_absolute() || exe.ends_with('/') || exe.contains("//")
        || p.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(WireError::InvalidProviderExecutable.into());
    }
    check_trusted_file(p, true, false, true, true, true, None)?;
    Ok(p.to_path_buf())
}
fn check_lock_at(seat_fd: &OwnedFd, name: &str) -> SeatLiveness {
    let fd = match openat(seat_fd, name, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, RMode::empty()) {
        Ok(fd) => fd, Err(rustix::io::Errno::NOENT) => return SeatLiveness::Stopped, Err(_) => return SeatLiveness::Unknown,
    };
    let Ok(m) = fstat(fd.as_raw_fd()) else { return SeatLiveness::Unknown; };
    if !ok_lock_meta(&m) { return SeatLiveness::Unknown; }
    match Flock::lock(File::from(fd), FlockArg::LockExclusiveNonblock) {
        Ok(g) => { let same = verify_same_lock(seat_fd, name, &m); drop(g); if same { SeatLiveness::Stopped } else { SeatLiveness::Unknown } }
        Err((_, e)) if e == Errno::EAGAIN || e == Errno::EWOULDBLOCK => SeatLiveness::Live,
        Err(_) => SeatLiveness::Unknown,
    }
}
fn probe_unix_socket(sock: &Path) -> SeatLiveness {
    let Ok(fd) = socket(AddressFamily::UNIX, SocketType::STREAM, None) else { return SeatLiveness::Unknown; };
    if fcntl(fd.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).is_err() || fcntl(fd.as_raw_fd(), FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).is_err() { return SeatLiveness::Unknown; }
    let Ok(addr) = SocketAddrUnix::new(sock) else { return SeatLiveness::Unknown; };
    match connect(&fd, &addr) {
        Ok(()) => SeatLiveness::Live,
        Err(rustix::io::Errno::CONNREFUSED | rustix::io::Errno::NOENT) => SeatLiveness::Stopped,
        Err(rustix::io::Errno::INPROGRESS | rustix::io::Errno::AGAIN) => {
            let mut fds = [PollFd::new(&fd, PollFlags::OUT)];
            match poll(&mut fds, Some(&Timespec { tv_sec: 0, tv_nsec: 250_000_000 })) {
                Ok(n) if n > 0 => match sockopt::socket_error(&fd) {
                    Ok(Ok(())) => SeatLiveness::Live, Ok(Err(rustix::io::Errno::CONNREFUSED | rustix::io::Errno::NOENT)) => SeatLiveness::Stopped, _ => SeatLiveness::Unknown,
                },
                _ => SeatLiveness::Unknown,
            }
        }
        Err(_) => SeatLiveness::Unknown,
    }
}
fn open_user_subdir(parent: &OwnedFd, name: &str) -> std::result::Result<Option<OwnedFd>, ()> {
    match openat(parent, name, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC, RMode::empty()) {
        Ok(fd) => if fstat(fd.as_raw_fd()).is_ok_and(|m| m.st_uid == effective_uid() && m.st_mode & 0o022 == 0) { Ok(Some(fd)) } else { Err(()) },
        Err(rustix::io::Errno::NOENT) => Ok(None), Err(_) => Err(()),
    }
}
struct SeatDir { home_id: (u64, u64), fd: OwnedFd, meta: FileStat }
fn probe_host_sock(home_dir: &Path, dir: &SeatDir, seat: &str) -> SeatLiveness {
    match fstatat(Some(dir.fd.as_raw_fd()), Path::new("host.sock"), AtFlags::AT_SYMLINK_NOFOLLOW) {
        Err(Errno::ENOENT) => SeatLiveness::Stopped,
        Ok(m) if m.st_mode & nix::libc::S_IFMT == nix::libc::S_IFSOCK && m.st_uid == effective_uid() && m.st_nlink == 1
            && matches!(m.st_mode & 0o7777, 0o600 | 0o660) => {
            let same = open_seat_dir(home_dir, seat).ok().flatten()
                .is_some_and(|s| s.home_id == dir.home_id && s.meta.st_dev == dir.meta.st_dev && s.meta.st_ino == dir.meta.st_ino);
            if !same { return SeatLiveness::Unknown; }
            probe_unix_socket(&home_dir.join("sessions").join(seat).join("host.sock"))
        }
        _ => SeatLiveness::Unknown,
    }
}
fn open_seat_dir(home_dir: &Path, seat: &str) -> Result<Option<SeatDir>> {
    let Some((home_fd, d, i)) = open_trusted_user_dir(home_dir, 0o022)? else { return Ok(None); };
    let Some(sessions_fd) = open_user_subdir(&home_fd, "sessions").map_err(|()| CoreError::PolicyPathUntrusted)? else { return Ok(None); };
    let Some(fd) = open_user_subdir(&sessions_fd, seat).map_err(|()| CoreError::PolicyPathUntrusted)? else { return Ok(None); };
    let meta = fstat(fd.as_raw_fd()).map_err(|e| io::Error::from_raw_os_error(e as i32))?;
    Ok(Some(SeatDir { home_id: (d, i), fd, meta }))
}
pub fn probe_seat_live(home_dir: &Path, seat: &str) -> SeatLiveness {
    if SeatName::parse(seat).is_err() { return SeatLiveness::Unknown; }
    let dir = match open_seat_dir(home_dir, seat) {
        Ok(Some(v)) => v, Ok(None) => return SeatLiveness::Stopped, Err(_) => return SeatLiveness::Unknown,
    };
    let locks = combine_liveness(check_lock_at(&dir.fd, "host.lock"), check_lock_at(&dir.fd, "up.lock"));
    combine_liveness(locks, probe_host_sock(home_dir, &dir, seat))
}
pub fn invoke_service_cmd(exe: &str, base: &[String], extra: &[String], home: &Path, timeout_secs: i64, reap_on_success: bool) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let mut cmd = Command::new(exe);
    cmd.args(base).args(extra).env_clear().current_dir(home).env("HOME", home);
    for key in ["PATH", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL"] {
        if let Some(val) = std::env::var_os(key).filter(|v| !v.to_string_lossy().chars().any(char::is_control)) { cmd.env(key, val); }
    }
    if std::env::var_os("PATH").is_none() { cmd.env("PATH", "/usr/bin:/bin"); }
    run_bounded_service(cmd, Duration::from_secs(u64::try_from(timeout_secs).unwrap_or(15)), MAX_SERVICE_OUTPUT_BYTES, reap_on_success)
}
