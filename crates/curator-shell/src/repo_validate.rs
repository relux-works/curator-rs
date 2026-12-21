//! Bounded, read-only checkout inventory for profile repository validation.
#![forbid(unsafe_code)]

use crate::Result;
use curator_core::CoreError;
use curator_wire::{
    context::SkillFile,
    repo_validate::{self, Finding, Report},
};
use nix::{
    dir::Dir,
    errno::Errno,
    fcntl::{AtFlags, OFlag, openat},
    sys::stat::{FileStat, Mode, SFlag, fstat, fstatat},
    unistd::{close, read},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::OpenOptions,
    os::{
        fd::{AsRawFd, RawFd},
        unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

const MAX_DEPTH: usize = 64;
const MAX_ENTRIES: usize = 32_768;
const MAX_FINDINGS: usize = 512;
const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
const MAX_REPO_BYTES: usize = 128 * 1024 * 1024;
const OPEN_FLAGS: OFlag = OFlag::O_NOFOLLOW
    .union(OFlag::O_NONBLOCK)
    .union(OFlag::O_CLOEXEC);

struct Descriptor(RawFd);
impl Drop for Descriptor {
    fn drop(&mut self) {
        let _ = close(self.0);
    }
}

fn kind(meta: &FileStat) -> SFlag {
    SFlag::from_bits_truncate(meta.st_mode) & SFlag::S_IFMT
}

fn entry_stat(parent: RawFd, name: &OsStr) -> nix::Result<FileStat> {
    fstatat(Some(parent), name, AtFlags::AT_SYMLINK_NOFOLLOW)
}

fn open_entry(parent: RawFd, name: &OsStr, expected: &FileStat) -> nix::Result<Descriptor> {
    let flags = if kind(expected) == SFlag::S_IFDIR {
        OPEN_FLAGS | OFlag::O_DIRECTORY
    } else {
        OPEN_FLAGS
    };
    let fd = Descriptor(openat(Some(parent), name, flags, Mode::empty())?);
    let actual = fstat(fd.0)?;
    if actual.st_dev != expected.st_dev
        || actual.st_ino != expected.st_ino
        || kind(&actual) != kind(expected)
    {
        return Err(Errno::ESTALE);
    }
    Ok(fd)
}

/// Open a fresh directory stream strictly from the held authenticated directory FD
/// (`openat(fd, ".")`), never via pathname, verifying dev/ino identity before streaming.
fn open_dir_stream(fd: RawFd) -> nix::Result<Dir> {
    let expected = fstat(fd)?;
    let dir = Dir::openat(
        Some(fd),
        ".",
        OPEN_FLAGS | OFlag::O_DIRECTORY,
        Mode::empty(),
    )?;
    let actual = fstat(dir.as_raw_fd())?;
    if actual.st_dev != expected.st_dev
        || actual.st_ino != expected.st_ino
        || kind(&actual) != SFlag::S_IFDIR
    {
        return Err(Errno::ESTALE);
    }
    Ok(dir)
}

#[derive(Default)]
struct Inventory {
    files: BTreeMap<String, SkillFile>,
    errors: BTreeSet<Finding>,
    truncated: bool,
    entries: usize,
    bytes: usize,
}
impl Inventory {
    fn issue(&mut self, code: &'static str, path: &str, message: &'static str) {
        let finding = Finding::new(code, path, message);
        if self.errors.contains(&finding) {
            return;
        }
        if self.errors.len() >= MAX_FINDINGS {
            self.truncated = true;
            return;
        }
        self.errors.insert(finding);
    }

    fn unavailable(&mut self, path: &str) {
        self.issue(
            "repo_entry_unavailable",
            path,
            "Could not read repository entry",
        );
    }

    fn walk(&mut self, parent: RawFd, relative: &str, depth: usize, mut stream: Dir) {
        for entry in stream.iter() {
            let Ok(entry) = entry else {
                self.unavailable(relative);
                continue;
            };
            let raw = entry.file_name().to_bytes();
            if raw == b"." || raw == b".." {
                continue;
            }
            if self.entries == MAX_ENTRIES {
                self.issue(
                    "repo_entry_limit",
                    ".",
                    "Repository exceeds the entry limit",
                );
                return;
            }
            self.entries += 1;
            let name = OsStr::from_bytes(raw);
            let ino = entry.ino();
            let Some(text) = name.to_str() else {
                self.issue(
                    "repo_path_invalid",
                    relative,
                    "Repository entry name must be UTF-8",
                );
                continue;
            };
            let rel = if relative.is_empty() {
                text.to_owned()
            } else {
                format!("{relative}/{text}")
            };
            if matches!(text, "__pycache__" | ".DS_Store")
                || text.ends_with(".pyc")
                || text.ends_with(".pyo")
            {
                self.issue("stray_artifact_forbidden", &rel, "Stray generated artifact");
            }
            let Ok(meta) = entry_stat(parent, name) else {
                self.unavailable(&rel);
                continue;
            };
            if ino != meta.st_ino {
                self.unavailable(&rel);
                continue;
            }
            let entry_kind = kind(&meta);
            if !matches!(entry_kind, SFlag::S_IFDIR | SFlag::S_IFREG) {
                self.issue(
                    "repo_symlink_forbidden",
                    &rel,
                    "Symlinks and special entries are forbidden",
                );
                continue;
            }
            if text == ".git" {
                continue;
            }
            if depth == MAX_DEPTH {
                self.issue(
                    "repo_depth_exceeded",
                    &rel,
                    "Repository exceeds the depth limit",
                );
                continue;
            }
            let Ok(fd) = open_entry(parent, name, &meta) else {
                self.unavailable(&rel);
                continue;
            };
            if entry_kind == SFlag::S_IFDIR {
                match open_dir_stream(fd.0) {
                    Ok(child_stream) => self.walk(fd.0, &rel, depth + 1, child_stream),
                    Err(_) => self.unavailable(&rel),
                }
            } else {
                self.read_file(fd.0, &meta, rel);
            }
        }
    }

    fn read_file(&mut self, fd: RawFd, meta: &FileStat, path: String) {
        let limit = MAX_FILE_BYTES.min(MAX_REPO_BYTES - self.bytes);
        if usize::try_from(meta.st_size).map_or(true, |size| size > limit) {
            self.issue(
                "repo_file_limit",
                &path,
                "File exceeds the checkout byte limits",
            );
            return;
        }
        let mut bytes = Vec::new();
        let mut chunk = [0; 8192];
        loop {
            match read(fd, &mut chunk) {
                Ok(0) => break,
                Ok(count) if count <= limit - bytes.len() => {
                    if let Some(part) = chunk.get(..count) {
                        bytes.extend_from_slice(part);
                    }
                }
                Ok(_) => {
                    self.issue(
                        "repo_file_limit",
                        &path,
                        "File exceeds the checkout byte limits",
                    );
                    return;
                }
                Err(Errno::EINTR) => continue,
                Err(_) => {
                    self.unavailable(&path);
                    return;
                }
            }
        }
        self.bytes += bytes.len();
        self.files.insert(
            path,
            SkillFile {
                bytes,
                executable: meta.st_mode & 0o111 != 0,
                symlink: false,
            },
        );
    }

    fn into_errors(self) -> Vec<Finding> {
        let mut out: Vec<Finding> = self.errors.into_iter().collect();
        if self.truncated {
            out.push(Finding::new(
                "diagnostics_truncated",
                ".",
                "Diagnostic limit reached; additional findings omitted",
            ));
        }
        out
    }
}

pub fn validate_repo(root: &Path) -> Result<Report> {
    // Normalize spellings such as a trailing slash, which would bypass a final
    // component's no-follow check on some systems.
    let root: PathBuf = root.components().collect();
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags((OPEN_FLAGS | OFlag::O_DIRECTORY).bits())
        .open(&root)
        .map_err(|_| CoreError::EvidenceUnavailable)?;
    let stream = open_dir_stream(dir.as_raw_fd()).map_err(|_| CoreError::EvidenceUnavailable)?;
    let mut inventory = Inventory::default();
    inventory.walk(dir.as_raw_fd(), "", 0, stream);
    let files = std::mem::take(&mut inventory.files);
    Ok(repo_validate::validate(&files, inventory.into_errors()))
}
