//! Workspace and vector path resolution (`SCARS` `HAR-02`).
//!
//! The compile-time manifest directory is only the last fallback: a binary built on
//! one host and run on another (or from a relocated archive) must resolve its
//! inputs from the runtime environment first.
use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
};

/// Overrides the directory that holds the `*.json` vector suites.
pub const VECTORS_ENV: &str = "CURATOR_VECTORS_DIR";
const MANIFEST_ENV: &str = "CARGO_MANIFEST_DIR";

/// Where the three suites live, relative to the workspace root.
pub const VECTORS_SUBDIR: &str = "conformance/vectors";
/// Marker that identifies a real workspace root.
const WORKSPACE_MARKER: &str = "crates/curator-core/src";

fn workspace_from_manifest(manifest: &Path) -> Option<PathBuf> {
    manifest.ancestors().nth(2).map(Path::to_path_buf)
}

/// Candidate crate directories in resolution order: runtime `CARGO_MANIFEST_DIR`,
/// then the compile-time value.
fn manifest_candidates(runtime: Option<OsString>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(dir) = runtime {
        out.push(PathBuf::from(dir));
    }
    out.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    out
}

/// Workspace root, chosen as the first candidate that really contains the core crate.
pub fn workspace_root() -> PathBuf {
    resolve_workspace_root(env::var_os(MANIFEST_ENV))
}

/// Same as [`workspace_root`] with the runtime value injected (testable without
/// mutating the process environment).
pub fn resolve_workspace_root(runtime_manifest: Option<OsString>) -> PathBuf {
    let candidates: Vec<PathBuf> = manifest_candidates(runtime_manifest)
        .iter()
        .filter_map(|m| workspace_from_manifest(m))
        .collect();
    candidates
        .iter()
        .find(|root| root.join(WORKSPACE_MARKER).is_dir())
        .or_else(|| candidates.first())
        .cloned()
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Vector directory: `CURATOR_VECTORS_DIR`, then the runtime-derived workspace,
/// then the compile-time-derived workspace.
pub fn vectors_dir() -> PathBuf {
    resolve_vectors_dir(env::var_os(VECTORS_ENV), env::var_os(MANIFEST_ENV))
}

/// Pure form of [`vectors_dir`]; the first candidate that exists on disk wins and
/// the first candidate is returned when none exists, so the load error names it.
pub fn resolve_vectors_dir(
    vectors_env: Option<OsString>,
    runtime_manifest: Option<OsString>,
) -> PathBuf {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = vectors_env.filter(|d| !d.is_empty()) {
        candidates.push(PathBuf::from(dir));
    }
    candidates.extend(
        manifest_candidates(runtime_manifest)
            .iter()
            .filter_map(|m| workspace_from_manifest(m))
            .map(|root| root.join(VECTORS_SUBDIR)),
    );
    candidates
        .iter()
        .find(|dir| dir.is_dir())
        .or_else(|| candidates.first())
        .cloned()
        .unwrap_or_else(|| PathBuf::from(VECTORS_SUBDIR))
}

/// File name of each suite, in replay order.
pub const SUITE_FILES: [&str; 3] = [
    "dir036-rust-lean-parity.json",
    "d617-meta-keeper.json",
    "b1-b22-regressions.json",
];
