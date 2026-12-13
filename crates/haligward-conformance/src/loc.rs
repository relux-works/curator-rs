//! Gate 4: owned-LOC ceiling ratchet and strip boundary (`HW-CORE-001`, `HW-CORE-002`).
//!
//! LOC is the number of physical lines (`wc -l`). Production counts `src/` of the owned
//! crates minus inline `#[cfg(test)]` items, plus the owned Lean files; tests count every
//! `tests/` directory, `haligward-core-tests` and the inline test items. The
//! Aeneas-generated `HaligwardCore.lean` is excluded and the conformance runner is
//! reported on its own.
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Owned Rust source roots, relative to the workspace root.
pub const OWNED_CRATES: [&str; 5] = [
    "crates/haligward-core",
    "crates/haligward-wire",
    "crates/haligward-shell",
    "crates/haligward-cli",
    "crates/haligward-configurator",
];

/// Handwritten proofs, axiom checks, specification model and refinement. Excludes generated extraction.
pub const OWNED_LEAN: [&str; 4] = [
    "lean/HaligwardCore/Proofs.lean",
    "lean/HaligwardCore/CheckAxioms.lean",
    "lean/HaligwardCore/SpecModel.lean",
    "lean/HaligwardCore/Refinement.lean",
];

/// Names of `DELETE_FOREVER` subsystems that must not reappear in owned sources.
///
/// `pi` is not scanned: `haligward-wire` keeps the legacy `system_prompt_files.<profile>.pi`
/// config key for reader compatibility, and a two-letter word cannot be matched reliably.
pub const STRIPPED_NAMES: [&str; 25] = [
    "godriver",
    "rustsource",
    "swiftpm",
    "swiftpmsource",
    "npm",
    "npmsource",
    "pnpm",
    "yarn",
    "nodesource",
    "artifactpolicy",
    "closuregraph",
    "closureexec",
    "buildrepo",
    "buildcache",
    "scriptworker",
    "runtimestore",
    "envsnapshot",
    "hookapproval",
    "muse",
    "opencode",
    "cursor",
    "gemini",
    "windsurf",
    "projectadapter",
    "projectcontext",
];

#[derive(Debug, Clone, Copy)]
pub struct Ceilings {
    /// Owned production ceiling (`core + std_side + lean`).
    pub total: usize,
    pub core: usize,
    /// `haligward-shell`, budget under SPEC-027.
    pub shell: usize,
    pub lean: usize,
    /// Owned Rust test ceiling, enforced separately and in the grand total.
    pub tests: usize,
    /// Production + test grand total.
    pub grand_total: usize,
}

impl Ceilings {
    /// Ceilings fixed by `HW-CORE-002` and amended by `SPEC-027` `HW-VREPO-008`
    /// (superseding `SPEC-024` `HW-PARITY-008`).
    pub const SPEC: Self = Self {
        total: 25_000,
        core: 7_490,
        shell: 10_800,
        lean: 5_200,
        tests: 16_500,
        grand_total: 41_500,
    };
}

/// Owned lines, partitioned so that inline tests never count as production.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Measurement {
    pub core: usize,
    /// `haligward-shell` production lines.
    pub shell: usize,
    /// `wire` + `cli` + `configurator` production lines (the rest of the `std` side).
    pub std_other: usize,
    pub lean: usize,
    /// Test lines: `haligward-core-tests`, every owned `tests/` directory and every
    /// inline `#[cfg(test)]` block of an owned crate.
    pub tests: usize,
    /// The conformance runner itself; reported, never counted as unit-test LOC.
    pub conformance: usize,
}

impl Measurement {
    /// Whole `std` side: `wire` + `shell` + `cli` + `configurator`.
    pub const fn std_side(&self) -> usize {
        self.shell + self.std_other
    }
    pub const fn production(&self) -> usize {
        self.core + self.std_side() + self.lean
    }
    pub const fn grand_total(&self) -> usize {
        self.production() + self.tests
    }
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok()).map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            rust_files(&path, out)?;
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

pub fn count_lines(path: &Path) -> Result<usize, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(String::from_utf8_lossy(&bytes).lines().count())
}

fn crate_sources(root: &Path, krate: &str) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    rust_files(&root.join(krate).join("src"), &mut files)?;
    Ok(files)
}

/// Rust files of an optional directory; a missing directory holds none.
fn optional_rust_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    if dir.is_dir() {
        rust_files(dir, &mut files)?;
    }
    Ok(files)
}

/// `(production, test)` physical lines of one Rust source text. A `#[cfg(test)]` item
/// counts as test lines: either the attribute plus a `mod x;` declaration, or the
/// attribute through the closing brace that `rustfmt` places in column 0.
pub fn split_inline_tests(text: &str) -> (usize, usize) {
    let lines: Vec<&str> = text.lines().collect();
    let (mut prod, mut test, mut i) = (0usize, 0usize, 0usize);
    while let Some(line) = lines.get(i) {
        if line.trim() != "#[cfg(test)]" {
            prod += 1;
            i += 1;
            continue;
        }
        // `#[cfg(test)] mod x;` / `use ...;` is one item line; anything else runs to the
        // closing brace `rustfmt` puts in column 0.
        let mut j = i + 1;
        if let Some(first) = lines.get(j)
            && first.trim_end().ends_with(';')
            && !first.contains('{')
        {
            j += 1;
        } else {
            while let Some(item) = lines.get(j) {
                j += 1;
                if *item == "}" {
                    break;
                }
            }
        }
        test += j - i;
        i = j;
    }
    (prod, test)
}

fn production_and_test_lines(files: &[PathBuf]) -> Result<(usize, usize), String> {
    let (mut prod, mut test) = (0, 0);
    for file in files {
        let text = fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
        let (p, t) = split_inline_tests(&text);
        prod += p;
        test += t;
    }
    Ok((prod, test))
}

fn all_lines(files: &[PathBuf]) -> Result<usize, String> {
    files.iter().map(|f| count_lines(f)).sum()
}

/// Every crate directory under `crates/`, so a new test directory cannot escape the count.
fn workspace_crates(root: &Path) -> Result<Vec<String>, String> {
    let dir = root.join("crates");
    let entries = fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .map(|e| format!("crates/{}", e.file_name().to_string_lossy()))
        .collect();
    names.sort();
    Ok(names)
}

const CONFORMANCE_CRATE: &str = "crates/haligward-conformance";
const TEST_ONLY_CRATE: &str = "crates/haligward-core-tests";

pub fn measure(root: &Path) -> Result<Measurement, String> {
    let mut m = Measurement::default();
    for krate in OWNED_CRATES {
        let (prod, inline_tests) = production_and_test_lines(&crate_sources(root, krate)?)?;
        match krate {
            "crates/haligward-core" => m.core += prod,
            "crates/haligward-shell" => m.shell += prod,
            _ => m.std_other += prod,
        }
        m.tests += inline_tests;
    }
    for krate in workspace_crates(root)? {
        let base = root.join(&krate);
        if krate == CONFORMANCE_CRATE {
            m.conformance += all_lines(&crate_sources(root, &krate)?)?;
            m.conformance += all_lines(&optional_rust_files(&base.join("tests"))?)?;
        } else if krate == TEST_ONLY_CRATE {
            m.tests += all_lines(&crate_sources(root, &krate)?)?;
            m.tests += all_lines(&optional_rust_files(&base.join("tests"))?)?;
        } else {
            m.tests += all_lines(&optional_rust_files(&base.join("tests"))?)?;
        }
    }
    for lean in OWNED_LEAN {
        m.lean += count_lines(&root.join(lean))?;
    }
    Ok(m)
}

fn ceiling(label: &str, actual: usize, limit: usize) -> Result<(), String> {
    if actual <= limit {
        Ok(())
    } else {
        Err(format!("{label}: {actual} LOC exceeds ceiling {limit}"))
    }
}

/// Independent per-component, production and grand-total checks plus source boundaries.
pub fn gate(root: &Path, ceilings: Ceilings) -> Vec<(String, Result<(), String>)> {
    let mut checks = Vec::new();
    match measure(root) {
        Ok(m) => {
            checks.push((
                "loc-core".to_owned(),
                ceiling("haligward-core", m.core, ceilings.core),
            ));
            checks.push((
                "loc-shell".to_owned(),
                ceiling("haligward-shell", m.shell, ceilings.shell),
            ));
            checks.push((
                "loc-lean".to_owned(),
                ceiling("owned Lean", m.lean, ceilings.lean),
            ));
            checks.push((
                "loc-total".to_owned(),
                ceiling("owned production", m.production(), ceilings.total),
            ));
            checks.push((
                "loc-tests".to_owned(),
                ceiling("owned tests", m.tests, ceilings.tests),
            ));
            checks.push((
                "loc-grand-total".to_owned(),
                ceiling(
                    "owned production + tests",
                    m.grand_total(),
                    ceilings.grand_total,
                ),
            ));
        }
        Err(e) => {
            for id in [
                "loc-core",
                "loc-shell",
                "loc-lean",
                "loc-total",
                "loc-tests",
                "loc-grand-total",
            ] {
                checks.push((id.to_owned(), Err(format!("cannot measure: {e}"))));
            }
        }
    }
    checks.push(("strip-boundary".to_owned(), strip_boundary(root)));
    checks.push(("core-purity".to_owned(), core_purity(root)));
    checks
}

/// `(path suffix, word)` pairs that name a stripped subsystem only as a documented
/// compatibility carrier. A word is excepted only inside files ending in the suffix
/// (an empty suffix means any file); the same word anywhere else is still a hit.
///
/// `HW-SKILL-006`: no `script_worker` exception exists; the closed skill mode is spelled
/// `ScriptV1` in Rust and `"script-worker-v1"` only as a wire literal.
pub const COMPAT_EXCEPTIONS: [(&str, &str); 5] = [
    // Legacy config knob kept readable; not a package subsystem.
    ("", "mcp_package_allowlist"),
    // A local flag in the config edit path, unrelated to the stripped runtime store.
    (
        "crates/haligward-shell/src/config_store.rs",
        "runtime_store_written",
    ),
    // Built-in native credential directory name for Antigravity (`SPEC-024` `HW-PARITY-001`).
    ("crates/haligward-shell/src/homes.rs", "gemini"),
    // Security Audit S4 forbidden MCP env-name blocklist entries (`SPEC-024` `HW-PARITY-005`).
    ("crates/haligward-shell/src/mcp_native.rs", "npm_config"),
    ("crates/haligward-shell/src/mcp_native.rs", "gemini_api_key"),
];

/// Whether `word`, seen in the file at `path`, is a scoped compatibility word.
pub fn is_excepted(path: &str, word: &str) -> bool {
    let word = snake(word);
    COMPAT_EXCEPTIONS
        .iter()
        .any(|(suffix, excepted)| path.ends_with(suffix) && word == *excepted)
}

/// Identifier-shaped words of a line, original case kept for camel-hump splitting.
fn words(line: &str) -> impl Iterator<Item = &str> + '_ {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
}

/// Lowercased `snake_case` form of an identifier: a hump boundary becomes `_`.
fn snake(word: &str) -> String {
    let mut out = String::with_capacity(word.len() + 4);
    let mut prev_lower = false;
    for c in word.chars() {
        if c.is_ascii_uppercase() && prev_lower {
            out.push('_');
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        out.push(c.to_ascii_lowercase());
    }
    out
}

/// Stems at least this long are specific enough to match inside a compound segment.
const COMPOUND_STEM_LEN: usize = 7;

/// Whether `word` names a stripped subsystem family: `swiftpm_builder`, `NpmRegistry`,
/// `buildcache_dir` and `closure_graph_node` all hit. A stem matches when it begins a
/// `snake_case` segment, when a long stem sits inside one segment, or when whole
/// consecutive segments spell it (`closure` + `graph`). A stem never matches across a
/// partial segment, so `build_repositories` does not hit `buildrepo`.
pub fn family_hit(word: &str, stems: &[&str]) -> bool {
    let snake = snake(word);
    let segments: Vec<&str> = snake.split('_').filter(|s| !s.is_empty()).collect();
    stems.iter().any(|stem| {
        segments.iter().enumerate().any(|(i, segment)| {
            if segment.starts_with(stem)
                || (stem.len() >= COMPOUND_STEM_LEN && segment.contains(stem))
            {
                return true;
            }
            // Whole consecutive segments concatenating to exactly the stem.
            let mut joined = String::new();
            for (n, next) in segments.iter().skip(i).enumerate() {
                joined.push_str(next);
                if joined == *stem {
                    return n >= 1;
                }
                if !stem.starts_with(joined.as_str()) {
                    break;
                }
            }
            false
        })
    })
}

/// Words of `line` that name a stripped subsystem family, minus scoped exceptions in `path`.
fn family_words(path: &str, line: &str, stems: &[&str]) -> Vec<String> {
    words(line)
        .filter(|w| family_hit(w, stems) && !is_excepted(path, w))
        .map(str::to_owned)
        .collect()
}

/// No owned source names a stripped subsystem family.
pub fn strip_boundary(root: &Path) -> Result<(), String> {
    let mut hits = Vec::new();
    for krate in OWNED_CRATES {
        for file in crate_sources(root, krate)? {
            let text = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            for (n, line) in text.lines().enumerate() {
                let lower = line.to_ascii_lowercase();
                let rel = file
                    .strip_prefix(root)
                    .unwrap_or(&file)
                    .display()
                    .to_string();
                let named = family_words(&rel, line, &STRIPPED_NAMES);
                if lower.contains("cmd/curator") || !named.is_empty() {
                    hits.push(format!("{rel}:{} {named:?}", n + 1));
                }
            }
        }
    }
    if hits.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "stripped subsystem referenced at {}",
            hits.join(", ")
        ))
    }
}

/// `B15`: neither the manifest nor the sources of `krate` reach a forbidden subsystem.
pub fn import_boundary(root: &Path, krate: &str, forbidden: &[&str]) -> Result<(), String> {
    let base = root.join("crates").join(krate);
    let manifest = base.join("Cargo.toml");
    let mut files = vec![manifest];
    files.extend(crate_sources(root, &format!("crates/{krate}"))?);
    let mut hits = Vec::new();
    for file in files {
        let text = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        for (n, line) in text.lines().enumerate() {
            let rel = file
                .strip_prefix(root)
                .unwrap_or(&file)
                .display()
                .to_string();
            if !family_words(&rel, line, forbidden).is_empty() {
                hits.push(format!("{rel}:{}", n + 1));
            }
        }
    }
    if hits.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{krate} reaches a forbidden subsystem at {}",
            hits.join(", ")
        ))
    }
}

/// `haligward-core` stays `#![no_std]`, `#![forbid(unsafe_code)]` and free of `std` imports.
pub fn core_purity(root: &Path) -> Result<(), String> {
    let lib = root.join("crates/haligward-core/src/lib.rs");
    let text = fs::read_to_string(&lib).map_err(|e| format!("{}: {e}", lib.display()))?;
    for attr in ["#![no_std]", "#![forbid(unsafe_code)]"] {
        if !text.lines().any(|l| l.trim() == attr) {
            return Err(format!("core lib.rs lacks {attr}"));
        }
    }
    for file in crate_sources(root, "crates/haligward-core")? {
        let body = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        if body.lines().any(|l| {
            let t = l.trim_start();
            t.starts_with("use std::")
                || t.starts_with("extern crate std")
                || t.contains("std::fs")
                || t.contains("std::process")
        }) {
            return Err(format!("{} imports std", file.display()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn owned_lean_excludes_generated_extraction() {
        let names = super::OWNED_LEAN.map(|p| p.strip_prefix("lean/HaligwardCore/"));
        assert_eq!(names, ["Proofs.lean", "CheckAxioms.lean", "SpecModel.lean", "Refinement.lean"].map(Some));
    }
}
