//! `CONF-013` gates. Each gate is a separate test (separate process under nextest), and
//! every checker that gates acceptance has a control that proves it can fail.
use haligward_conformance::{
    Ctx, REQUIRED_DEFECTS, differential, gate1, gate2, gate3_coverage, gate4, gate5, loc, paths,
    record_differential, replay_case, replay_suite,
    report::{Backend, Report, Status},
    vectors::{self, Suite},
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn probe_exe() -> Option<PathBuf> {
    std::env::var_os("CARGO_BIN_EXE_haligward-conformance")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| option_env!("CARGO_BIN_EXE_haligward-conformance").map(PathBuf::from))
}

fn ctx() -> Ctx {
    let mut ctx = Ctx::discover();
    ctx.probe_exe = probe_exe();
    ctx
}

/// Fails with every non-passing line, not just the first one.
fn assert_green(report: &Report) -> TestResult {
    let bad: Vec<String> = report
        .render()
        .into_iter()
        .filter(|l| l.starts_with("VECTOR") && (l.contains("status=FAIL")))
        .collect();
    if !bad.is_empty() {
        return Err(format!("{} failing vector(s):\n{}", bad.len(), bad.join("\n")).into());
    }
    if report.passed() == 0 {
        return Err("nothing was executed".into());
    }
    Ok(())
}

fn suite(ctx: &Ctx, file: &str) -> Result<Suite, Box<dyn std::error::Error>> {
    Ok(vectors::load_suite(&ctx.vectors_dir.join(file))?)
}

// Proves: every vector of the dir036 suite (CCJ-1, EmittedOrder, closure, skills, harnesses, SSHSIG) passes.
#[test]
fn gate1_dir036_rust_lean_parity() -> TestResult {
    let ctx = ctx();
    assert_green(&replay_suite(
        &suite(&ctx, "dir036-rust-lean-parity.json")?,
        &ctx,
    ))
}

// Proves: every vector of the d617 meta-keeper suite (lock v1/v2/v4/v5/v6, markers v1..v4, v7 config, tiers) passes.
#[test]
fn gate1_d617_meta_keeper() -> TestResult {
    let ctx = ctx();
    assert_green(&replay_suite(&suite(&ctx, "d617-meta-keeper.json")?, &ctx))
}

// Proves: every vector of the B1..B22 regression suite passes against the Rust stack.
#[test]
fn gate1_b1_b22_regressions() -> TestResult {
    let ctx = ctx();
    assert_green(&replay_suite(
        &suite(&ctx, "b1-b22-regressions.json")?,
        &ctx,
    ))
}

// Proves: all three suite files parse strictly and carry the ids the spec's vector paths promise.
#[test]
fn gate1_all_three_suites_load() -> TestResult {
    let ctx = ctx();
    let (report, suites) = gate1(&ctx);
    assert_eq!(suites.len(), 3, "suites loaded");
    assert!(
        report.render().iter().all(|l| !l.contains("id=load:")),
        "a suite failed to load"
    );
    Ok(())
}

// Proves: all five mock provider roles answer through ProviderRunner with their protocol envelope, disabled
// roles are refused, hardened env overrides are refused and >1 MiB output closes.
#[test]
fn gate2_mock_provider_replaceability() -> TestResult {
    let report = gate2(&ctx());
    assert_green(&report)?;
    assert!(
        report
            .results
            .iter()
            .all(|r| r.backend == Backend::MockProviders)
    );
    Ok(())
}

// Proves: every required defect id has at least one witness vector and every witness passes.
#[test]
fn gate3_b_regressions_cover_every_required_defect() -> TestResult {
    let ctx = ctx();
    let s = suite(&ctx, "b1-b22-regressions.json")?;
    let replayed = replay_suite(&s, &ctx);
    let coverage = gate3_coverage(&[s], &replayed);
    assert_eq!(coverage.results.len(), REQUIRED_DEFECTS.len());
    assert_green(&replayed)?;
    assert_green(&coverage)
}

// Proves: SPEC-022 §6 `B1..B19` and `B22` are all required, so B15 and B19 cannot be left unwitnessed.
#[test]
fn gate3_requires_b1_through_b19_and_b22() -> TestResult {
    for id in (1..=19).map(|n| format!("B{n}")).chain(["B22".to_owned()]) {
        assert!(REQUIRED_DEFECTS.contains(&id.as_str()), "{id} not required");
    }
    for sub in ["B1a", "B1b"] {
        assert!(REQUIRED_DEFECTS.contains(&sub), "{sub} not required");
    }
    // B20 and B21 belong to other CONF documents.
    assert!(!REQUIRED_DEFECTS.contains(&"B20") && !REQUIRED_DEFECTS.contains(&"B21"));
    Ok(())
}

fn failing_coverage(strip: &[&str]) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let ctx = ctx();
    let mut s = suite(&ctx, "b1-b22-regressions.json")?;
    for v in &mut s.vectors {
        v.refs.retain(|r| !strip.contains(&r.as_str()));
    }
    let replayed = replay_suite(&s, &ctx);
    let coverage = gate3_coverage(&[s], &replayed);
    Ok(coverage
        .results
        .iter()
        .filter(|r| r.status == Status::Fail)
        .map(|r| r.id.clone())
        .collect())
}

// Proves: the coverage checker fails exactly the defects whose witnesses are missing (control for the
// checker itself), including the newly required B15 and B19; limit: it reads the real suite, minus refs.
#[test]
fn gate3_control_missing_witness_is_detected() -> TestResult {
    assert_eq!(failing_coverage(&["B14"])?, ["coverage:B14"]);
    assert_eq!(
        failing_coverage(&["B15", "B19"])?,
        ["coverage:B15", "coverage:B19"]
    );
    Ok(())
}

// Proves: B19 has both directions: differing weights reorder a dependent ahead of its dependency and equal
// weights keep the dependency first; B15 is witnessed by the import boundary and by pure parsing.
#[test]
fn gate3_b15_and_b19_witnesses_cover_both_directions() -> TestResult {
    let ctx = ctx();
    let s = suite(&ctx, "b1-b22-regressions.json")?;
    let witnesses = |id: &str| -> Vec<&vectors::Vector> {
        s.vectors
            .iter()
            .filter(|v| v.refs.iter().any(|r| r == id))
            .collect()
    };
    let b19: Vec<_> = witnesses("B19")
        .into_iter()
        .filter_map(|v| match &v.case {
            vectors::Case::EmittedOrder { members, order, .. } => Some((members, order)),
            _ => None,
        })
        .collect();
    let dependents_first = b19.iter().any(|(members, order)| {
        members.iter().any(|m| {
            m.required_by.iter().any(|dependent| {
                let at = |n: &str| order.iter().position(|o| o == n);
                at(dependent) < at(&m.name)
            })
        })
    });
    let dependency_first = b19.iter().any(|(members, order)| {
        let weights: std::collections::BTreeSet<_> = members.iter().map(|m| m.weight).collect();
        weights.len() == 1
            && members.iter().any(|m| {
                m.required_by.iter().any(|dependent| {
                    let at = |n: &str| order.iter().position(|o| o == n);
                    at(&m.name) < at(dependent)
                })
            })
    });
    assert!(dependents_first, "no B19 witness reorders by weight");
    assert!(
        dependency_first,
        "no B19 witness keeps equal weights dependency-first"
    );
    assert!(
        witnesses("B15")
            .iter()
            .any(|v| matches!(v.case, vectors::Case::ImportBoundary { .. }))
    );
    Ok(())
}

// Proves: the real workspace is within the HW-CORE-002 ceilings and keeps the strip boundary.
#[test]
fn gate4_owned_loc_ceiling_and_strip_boundary() -> TestResult {
    let ctx = ctx();
    let report = gate4(&ctx);
    assert_green(&report)?;
    let m = loc::measure(&ctx.workspace_root)?;
    assert!(
        m.core > 0 && m.std_side() > 0 && m.lean > 0,
        "measured {m:?}"
    );
    let c = loc::Ceilings::SPEC;
    assert!(
        m.production() <= c.total && m.core <= c.core && m.shell <= c.shell && m.lean <= c.lean && m.tests <= c.tests,
        "measured {m:?}"
    );
    assert!(m.grand_total() <= c.grand_total, "measured {m:?}");
    // The partition is real: tests are measured separately and are not production.
    assert!(m.tests > 0 && m.conformance > 0, "measured {m:?}");
    assert_eq!(m.production() + m.tests, m.grand_total());
    Ok(())
}

#[derive(Clone, Copy, Default)]
struct Plant {
    core: usize,
    shell: usize,
    wire: usize,
    lean: usize,
    /// `haligward-core-tests/src` lines.
    core_tests: usize,
    /// `crates/haligward-cli/tests` lines.
    cli_tests: usize,
    /// Inline `#[cfg(test)]` module lines appended to the shell crate.
    inline_tests: usize,
    /// Conformance runner lines.
    conformance: usize,
}

fn plant_tree(root: &Path, plant: Plant) -> TestResult {
    let put = |rel: &str, lines: usize, head: &str| -> TestResult {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().ok_or("parent")?)?;
        fs::write(path, format!("{head}{}", "x\n".repeat(lines)))?;
        Ok(())
    };
    put(
        "crates/haligward-core/src/lib.rs",
        plant.core,
        "#![no_std]\n#![forbid(unsafe_code)]\n",
    )?;
    let inline = if plant.inline_tests == 0 {
        String::new()
    } else {
        format!(
            "#[cfg(test)]\nmod tests {{\n{}}}\n",
            "    // t\n".repeat(plant.inline_tests.saturating_sub(3))
        )
    };
    for (krate, lines) in [
        ("wire", plant.wire),
        ("shell", plant.shell),
        ("cli", 1),
        ("configurator", 1),
    ] {
        let tail = if krate == "shell" {
            inline.as_str()
        } else {
            ""
        };
        put(&format!("crates/haligward-{krate}/src/lib.rs"), lines, "")?;
        if !tail.is_empty() {
            let path = root.join("crates/haligward-shell/src/lib.rs");
            let mut text = fs::read_to_string(&path)?;
            text.push_str(tail);
            fs::write(path, text)?;
        }
    }
    put("lean/HaligwardCore/Proofs.lean", plant.lean, "")?;
    put("lean/HaligwardCore/CheckAxioms.lean", 1, "")?;
    put("lean/HaligwardCore/SpecModel.lean", 1, "")?;
    put("lean/HaligwardCore/Refinement.lean", 1, "")?;
    // Generated extraction output is excluded by contract.
    put("lean/HaligwardCore/HaligwardCore.lean", 100_000, "")?;
    if plant.core_tests > 0 {
        put(
            "crates/haligward-core-tests/src/lib.rs",
            plant.core_tests,
            "",
        )?;
    }
    if plant.cli_tests > 0 {
        put("crates/haligward-cli/tests/cli.rs", plant.cli_tests, "")?;
    }
    if plant.conformance > 0 {
        put(
            "crates/haligward-conformance/src/lib.rs",
            plant.conformance,
            "",
        )?;
    }
    Ok(())
}

fn failing(results: Vec<(String, Result<(), String>)>) -> Vec<String> {
    results
        .into_iter()
        .filter(|(_, r)| r.is_err())
        .map(|(id, _)| id)
        .collect()
}

const SMALL: loc::Ceilings = loc::Ceilings {
    total: 100,
    core: 30,
    shell: 30,
    lean: 30,
    tests: 40,
    grand_total: 130,
};

fn plant_failures(plant: Plant) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    plant_tree(dir.path(), plant)?;
    Ok(failing(loc::gate(dir.path(), SMALL)))
}

// Proves: each production ceiling (core, shell, Lean, production total) and the grand total fails on
// exactly its own overflow, with a passing plant as control (control plants, not the real workspace).
#[test]
fn gate4_control_ceilings_detect_overflow() -> TestResult {
    let base = Plant {
        core: 10,
        shell: 10,
        wire: 10,
        lean: 10,
        ..Plant::default()
    };
    assert_eq!(plant_failures(base)?, Vec::<String>::new());
    assert_eq!(plant_failures(Plant { core: 31, ..base })?, ["loc-core"]);
    assert_eq!(plant_failures(Plant { shell: 31, ..base })?, ["loc-shell"]);
    assert_eq!(plant_failures(Plant { lean: 31, ..base })?, ["loc-lean"]);
    // 30 + 30 + 30 + 11 std lines is over 100 with no part over its own ceiling.
    assert_eq!(
        plant_failures(Plant {
            core: 28,
            shell: 30,
            wire: 9,
            lean: 27,
            ..Plant::default()
        })?,
        ["loc-total"]
    );
    // Production stays under every ceiling; only test LOC exceeds `tests` (`40`).
    assert_eq!(
        plant_failures(Plant {
            core_tests: 41,
            ..base
        })?,
        ["loc-tests"]
    );
    // Production and tests each stay under their own ceilings; their sum exceeds `grand_total` (`130`).
    assert_eq!(
        plant_failures(Plant {
            core: 28,
            shell: 30,
            lean: 27,
            wire: 0,
            core_tests: 40,
            ..Plant::default()
        })?,
        ["loc-grand-total"]
    );
    Ok(())
}

// Proves: inline `#[cfg(test)]` modules count as tests and not as production, every tests/ directory and the
// core-tests crate count as tests, the generated Lean file does not count, and the conformance runner is
// reported on its own rather than counted.
#[test]
fn gate4_control_partitions_production_tests_and_runner() -> TestResult {
    let dir = tempfile::tempdir()?;
    plant_tree(
        dir.path(),
        Plant {
            core: 10,
            shell: 5,
            wire: 7,
            lean: 9,
            core_tests: 100,
            cli_tests: 50,
            inline_tests: 40,
            conformance: 1_000,
        },
    )?;
    let m = loc::measure(dir.path())?;
    assert_eq!(m.core, 12, "{m:?}"); // no_std + forbid(unsafe_code) head + 10
    assert_eq!(m.shell, 5, "inline tests must not be production: {m:?}");
    assert_eq!(m.std_other, 7 + 1 + 1, "{m:?}");
    assert_eq!(m.lean, 9 + 1 + 1 + 1, "{m:?}");
    assert_eq!(m.tests, 100 + 50 + 40, "{m:?}");
    assert_eq!(m.conformance, 1_000, "{m:?}");
    assert_eq!(m.grand_total(), m.production() + 190);
    Ok(())
}

// Proves: the inline-test splitter counts a `#[cfg(test)]` module, a `mod x;` declaration and a free item as
// tests, and leaves `cfg(not(test))` and `cfg_attr` items in production.
#[test]
fn loc_inline_test_splitter() {
    let text = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\nfn b() {}\n";
    assert_eq!(loc::split_inline_tests(text), (2, 4));
    assert_eq!(
        loc::split_inline_tests("fn a() {}\n#[cfg(test)]\nmod tests;\nfn b() {}\n"),
        (2, 2)
    );
    assert_eq!(
        loc::split_inline_tests("#[cfg(test)]\nfn h() {\n    1;\n}\nfn p() {}\n"),
        (1, 4)
    );
    let prod =
        "#[cfg(not(test))]\nfn a() {}\n#[cfg_attr(not(test), allow(dead_code))]\nfn b() {}\n";
    assert_eq!(loc::split_inline_tests(prod), (4, 0));
}

// Proves: a scoped compatibility word is excepted only in its own file; the same word elsewhere is a hit,
// and `HW-SKILL-006` removed the `script_worker` exception from every file, its former wire file included.
// The `SPEC-024` words (`gemini` in `homes.rs`, `npm_config` and `gemini_api_key` in `mcp_native.rs`) are
// excepted in their file and are hits in every other owned file checked.
#[test]
fn loc_scoped_exceptions_apply_only_in_their_file() {
    for file in [
        "crates/haligward-wire/src/context.rs",
        "crates/haligward-wire/src/skill.rs",
        "crates/haligward-cli/src/main.rs",
    ] {
        assert!(!loc::is_excepted(file, "script_worker"), "{file}");
        assert!(!loc::is_excepted(file, "ScriptWorker"), "{file}");
    }
    assert!(
        !loc::COMPAT_EXCEPTIONS
            .iter()
            .any(|(_, word)| loc::family_hit(word, &["scriptworker"])),
        "no exception may shield the script worker family"
    );
    // Positive controls: the two remaining scoped words are still excepted where they belong.
    assert!(loc::is_excepted("anywhere.rs", "mcp_package_allowlist"));
    assert!(loc::is_excepted(
        "crates/haligward-shell/src/config_store.rs",
        "runtime_store_written"
    ));
    assert!(!loc::is_excepted(
        "crates/haligward-wire/src/context.rs",
        "runtime_store_written"
    ));
    // `SPEC-024`: the Antigravity native directory and the S4 blocklist words, each in its own file.
    assert!(loc::is_excepted(
        "crates/haligward-shell/src/homes.rs",
        "gemini"
    ));
    assert!(!loc::is_excepted(
        "crates/haligward-cli/src/main.rs",
        "gemini"
    ));
    assert!(loc::is_excepted(
        "crates/haligward-shell/src/mcp_native.rs",
        "npm_config"
    ));
    assert!(!loc::is_excepted(
        "crates/haligward-wire/src/context.rs",
        "npm_config"
    ));
    assert!(loc::is_excepted(
        "crates/haligward-shell/src/mcp_native.rs",
        "gemini_api_key"
    ));
    assert!(!loc::is_excepted(
        "crates/haligward-shell/src/profiles.rs",
        "gemini_api_key"
    ));
    // Each exception is word-scoped too: `homes.rs` does not shield the S4 words, `mcp_native.rs`
    // does not shield a bare `gemini`.
    assert!(!loc::is_excepted(
        "crates/haligward-shell/src/homes.rs",
        "npm_config"
    ));
    assert!(!loc::is_excepted(
        "crates/haligward-shell/src/mcp_native.rs",
        "gemini"
    ));
}

// Proves (`CONF-014` `M10`): a planted `ScriptWorkerV1` (or `script_worker_v1`) in an owned source trips
// `strip-boundary`, while the closed mode spellings `ScriptV1`, `"script-worker-v1"`, `BuildGoV1`,
// `BuildCargoV1` and `skill_runtime` stay green. Limit: control plants, not the real workspace.
#[test]
fn loc_script_worker_v1_trips_while_script_v1_passes() -> TestResult {
    for hit in ["ScriptWorkerV1", "script_worker_v1", "ScriptWorker"] {
        assert!(loc::family_hit(hit, &loc::STRIPPED_NAMES), "{hit} must hit");
    }
    for miss in [
        "ScriptV1",
        "script",
        "worker",
        "v1",
        "BuildGoV1",
        "BuildCargoV1",
        "skill_runtime",
        "SkillRuntime",
    ] {
        assert!(
            !loc::family_hit(miss, &loc::STRIPPED_NAMES),
            "{miss} must not hit"
        );
    }
    let big = loc::Ceilings {
        total: 10_000,
        core: 10_000,
        shell: 10_000,
        lean: 10_000,
        tests: 10_000,
        grand_total: 10_000,
    };
    let small = Plant {
        core: 3,
        shell: 3,
        wire: 3,
        lean: 3,
        ..Plant::default()
    };
    for (text, red) in [
        ("pub enum SkillMode { ScriptWorkerV1 }\n", true),
        ("let mode = SkillMode::script_worker_v1;\n", true),
        (
            "pub enum SkillMode {\n    #[serde(rename = \"script-worker-v1\")]\n    ScriptV1,\n    BuildGoV1,\n    BuildCargoV1,\n}\n",
            false,
        ),
    ] {
        let dir = tempfile::tempdir()?;
        plant_tree(dir.path(), small)?;
        fs::write(
            dir.path().join("crates/haligward-wire/src/context.rs"),
            text,
        )?;
        let expect: &[&str] = if red { &["strip-boundary"] } else { &[] };
        assert_eq!(failing(loc::gate(dir.path(), big)), expect, "{text}");
    }
    Ok(())
}

// Proves: forbidden subsystem families match as families (`swiftpm_builder`, `NpmRegistry`, `buildcache_dir`)
// while unrelated words and the scoped `mcp_package_allowlist` compatibility word do not.
#[test]
fn loc_family_matching() {
    for hit in [
        "swiftpm_builder",
        "swiftpm",
        "npm_registry",
        "NpmRegistry",
        "pnpm_store",
        "yarn_lock",
        "buildcache_dir",
        "ClosureGraphNode",
        "rustsource_cache",
        "godriver_exec",
        "cursor_adapter",
        "closure_graph_node",
        "ScriptWorker",
    ] {
        assert!(loc::family_hit(hit, &loc::STRIPPED_NAMES), "{hit} must hit");
    }
    for miss in [
        "mcp_package_allowlist",
        "build_repositories",
        "package_allowlist",
        "source_id",
        "build_ssh",
        "closure_budget",
        "scursor_not_a_word",
        "install_root",
    ] {
        assert!(
            !loc::family_hit(miss, &loc::STRIPPED_NAMES),
            "{miss} must not hit"
        );
    }
}

// Proves: the strip-boundary and no_std checks fail on a planted stripped-subsystem reference, a missing
// `#![no_std]`, and a `std` import in core.
#[test]
fn gate4_control_strip_boundary_and_core_purity_detect_violations() -> TestResult {
    let big = loc::Ceilings {
        total: 10_000,
        core: 10_000,
        shell: 10_000,
        lean: 10_000,
        tests: 10_000,
        grand_total: 10_000,
    };
    let small = Plant {
        core: 3,
        shell: 3,
        wire: 3,
        lean: 3,
        ..Plant::default()
    };
    let clean = tempfile::tempdir()?;
    plant_tree(clean.path(), small)?;
    assert!(failing(loc::gate(clean.path(), big)).is_empty());
    let planted = tempfile::tempdir()?;
    plant_tree(planted.path(), small)?;
    fs::write(
        planted.path().join("crates/haligward-shell/src/lib.rs"),
        "use crate::scriptworker::run;\n",
    )?;
    assert_eq!(failing(loc::gate(planted.path(), big)), ["strip-boundary"]);
    // A family member (not an exact token) is caught too; the scoped compatibility word is not.
    for (text, red) in [
        ("fn swiftpm_builder() {}\n", true),
        ("struct NpmRegistry;\n", true),
        ("let mcp_package_allowlist = 1;\n", false),
    ] {
        let dir = tempfile::tempdir()?;
        plant_tree(dir.path(), small)?;
        fs::write(dir.path().join("crates/haligward-wire/src/lib.rs"), text)?;
        let expect: &[&str] = if red { &["strip-boundary"] } else { &[] };
        assert_eq!(failing(loc::gate(dir.path(), big)), expect, "{text}");
    }
    let planted_path = tempfile::tempdir()?;
    plant_tree(planted_path.path(), small)?;
    fs::write(
        planted_path.path().join("crates/haligward-cli/src/lib.rs"),
        "// see cmd/curator\n",
    )?;
    assert_eq!(
        failing(loc::gate(planted_path.path(), big)),
        ["strip-boundary"]
    );
    let impure = tempfile::tempdir()?;
    plant_tree(impure.path(), small)?;
    fs::write(
        impure.path().join("crates/haligward-core/src/lib.rs"),
        "#![no_std]\n#![forbid(unsafe_code)]\nuse std::fs;\n",
    )?;
    assert_eq!(failing(loc::gate(impure.path(), big)), ["core-purity"]);
    let std_core = tempfile::tempdir()?;
    plant_tree(std_core.path(), small)?;
    fs::write(
        std_core.path().join("crates/haligward-core/src/lib.rs"),
        "#![forbid(unsafe_code)]\n",
    )?;
    assert_eq!(failing(loc::gate(std_core.path(), big)), ["core-purity"]);
    Ok(())
}

// Proves: without both binaries configured the live differential is not run and is reported as skipped,
// never as passed; a single configured binary is not enough.
#[test]
fn gate5_is_skipped_unless_both_binaries_are_configured() -> TestResult {
    use std::ffi::OsString;
    let some = |s: &str| Some(OsString::from(s));
    assert!(differential::plan_from(None, None, None).is_none());
    assert!(differential::plan_from(some("go"), None, None).is_none());
    assert!(differential::plan_from(None, some("rust"), None).is_none());
    assert!(differential::plan_from(some(""), some("rust"), None).is_none());
    let plan =
        differential::plan_from(some("go"), some("rust"), some("config.json")).ok_or("plan")?;
    assert_eq!(plan.config, Some(PathBuf::from("config.json")));
    let report = gate5();
    assert!(
        report
            .render()
            .iter()
            .all(|l| l.contains("[backend=differential-go]"))
    );
    if differential::plan_from_env().is_none() {
        assert_eq!(report.passed() + report.failed(), 0);
        assert_eq!(report.count(Status::Skip), 1);
    } else {
        // Both binaries are configured: the live differential must really run and be green.
        assert_eq!(
            report.count(Status::Skip),
            0,
            "configured gate 5 was skipped"
        );
        assert_eq!(report.results.len(), 8);
        assert_green(&report)?;
    }
    Ok(())
}

fn build_rust_configurator(root: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args([
            "build",
            "-p",
            "haligward-configurator",
            "--message-format=json-render-diagnostics",
        ])
        .current_dir(root)
        .stderr(Stdio::inherit())
        .output()?;
    if !output.status.success() {
        return Err("cargo build -p haligward-configurator failed".into());
    }
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let is_bin =
            v.pointer("/target/name").and_then(|n| n.as_str()) == Some("haligward-configurator");
        if let (true, Some(exe)) = (is_bin, v.get("executable").and_then(|e| e.as_str())) {
            return Ok(PathBuf::from(exe));
        }
    }
    Err("cargo did not report the configurator executable".into())
}

// Proves: the differential hook runs identical commands on two binaries over cloned configs, finds parity when
// both sides are the real Rust configurator, and verifies Rust fixes B1/B2/B7 (Rust stands in for both sides;
// this validates the hook, not Go).
#[test]
fn gate5_hook_passes_with_real_configurator_on_both_sides() -> TestResult {
    let exe = build_rust_configurator(&ctx().workspace_root)?;
    let plan = differential::Plan {
        go: exe.clone(),
        rust: exe,
        config: None,
    };
    let mut report = Report::default();
    record_differential(&mut report, &plan);
    assert_eq!(report.results.len(), 8);
    assert_green(&report)?;
    let notes: Vec<_> = report
        .results
        .iter()
        .filter(|r| r.id.starts_with("rust-fixes"))
        .map(|r| r.detail.as_str())
        .collect();
    assert_eq!(notes, ["go-also-correct"; 3]);
    Ok(())
}

// Proves: the differential hook FAILS when the "Go" side diverges (control with a scripted fake that accepts
// everything and mutates nothing), so a green gate 5 is not vacuous.
#[test]
fn gate5_control_diverging_go_side_is_detected() -> TestResult {
    let exe = build_rust_configurator(&ctx().workspace_root)?;
    let dir = tempfile::tempdir()?;
    let fake = dir.path().join("fake-go-configurator");
    fs::write(&fake, "#!/bin/sh\necho '{\"ok\":true}'\nexit 0\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700))?;
    }
    let plan = differential::Plan {
        go: fake,
        rust: exe,
        config: None,
    };
    let mut report = Report::default();
    record_differential(&mut report, &plan);
    let failed: Vec<_> = report
        .results
        .iter()
        .filter(|r| r.status == Status::Fail)
        .map(|r| r.id.as_str())
        .collect();
    // Commands the fake wrongly accepts (it exits 0 without touching the config) must be flagged.
    assert!(
        failed.contains(&"parity-unset-requires-confirm"),
        "failed: {failed:?}"
    );
    assert!(
        failed.contains(&"parity-invalid-enum-refused"),
        "failed: {failed:?}"
    );
    assert!(
        failed.contains(&"parity-set-overlays-allowed"),
        "failed: {failed:?}"
    );
    assert!(
        failed.contains(&"parity-credential-store-set"),
        "failed: {failed:?}"
    );
    // The Rust-fixes cases still pass and report that this "Go" reproduces the defects.
    assert!(
        report
            .results
            .iter()
            .any(|r| r.id == "rust-fixes-b1-source-signers-dots"
                && r.detail == "go-defect-reproduced")
    );
    Ok(())
}

// Proves: with both gate-5 binaries configured the shipped binary really runs the live differential (no SKIP
// line, eight tagged PASS vectors) and exits 0; unlike the in-process skip test this does not depend on the
// ambient environment of the test process.
#[test]
fn gate5_binary_runs_the_live_differential_when_configured() -> TestResult {
    let exe = build_rust_configurator(&ctx().workspace_root)?;
    let (ok, lines) = run_binary_with(None, Some((&exe, &exe)))?;
    let gate5: Vec<_> = lines.iter().filter(|l| l.contains("suite=gate5")).collect();
    assert_eq!(gate5.len(), 8, "gate 5 lines: {gate5:?}");
    assert!(
        gate5
            .iter()
            .all(|l| l.contains("status=PASS") && l.contains("[backend=differential-go]")),
        "gate 5 not green: {gate5:?}"
    );
    assert!(!lines.iter().any(|l| l.contains("status=SKIP")));
    assert!(ok, "binary failed: {lines:?}");
    Ok(())
}

/// A scripted "Go" side that runs the real configurator and then rewrites how it ended.
fn wrapper(
    dir: &Path,
    name: &str,
    real: &Path,
    after: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(
        &path,
        format!(
            "#!/bin/sh\n\"{}\" \"$@\"\nrc=$?\n{after}\nexit $rc\n",
            real.display()
        ),
    )?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

fn failed_ids(go: PathBuf, rust: PathBuf) -> Vec<(String, String)> {
    let plan = differential::Plan {
        go,
        rust,
        config: None,
    };
    let mut report = Report::default();
    record_differential(&mut report, &plan);
    report
        .results
        .iter()
        .filter(|r| r.status == Status::Fail)
        .map(|r| (r.id.clone(), r.detail.clone()))
        .collect()
}

// Proves: gate 5 compares exact exit codes, signal terminations and response envelopes, not a success boolean:
// a side that only changes exit code 1 to 3, one that dies by signal instead of exiting 1, and one that
// prints a different envelope with the same exit code are each reported on the refusal/status cases;
// the pass-through wrapper (control) stays green, so the checks do not reject everything.
#[test]
fn gate5_control_exact_exit_and_envelope_parity() -> TestResult {
    let exe = build_rust_configurator(&ctx().workspace_root)?;
    let dir = tempfile::tempdir()?;
    let same = wrapper(dir.path(), "same", &exe, "")?;
    assert_eq!(
        failed_ids(same, exe.clone()),
        Vec::<(String, String)>::new()
    );

    let code3 = wrapper(dir.path(), "code3", &exe, "[ $rc -eq 1 ] && rc=3")?;
    let failed = failed_ids(code3, exe.clone());
    assert!(
        failed
            .iter()
            .any(|(id, d)| id == "parity-invalid-enum-refused" && d.contains("exit status differs")),
        "{failed:?}"
    );

    let signal = wrapper(dir.path(), "signal", &exe, "[ $rc -eq 1 ] && kill -9 $$")?;
    let failed = failed_ids(signal, exe.clone());
    assert!(
        failed
            .iter()
            .any(|(id, d)| id == "parity-invalid-enum-refused" && d.contains("Signal")),
        "{failed:?}"
    );

    // Same exit status and same config, different success envelope on stdout.
    let envelope = wrapper(
        dir.path(),
        "envelope",
        &exe,
        "[ $rc -eq 0 ] && printf '%s\\n' '{\"ok\":true,\"extra\":1}'",
    )?;
    let failed = failed_ids(envelope, exe);
    assert!(
        failed
            .iter()
            .any(|(id, d)| id == "parity-status" && d.contains("stdout envelope differs")),
        "{failed:?}"
    );
    Ok(())
}

// Proves: an explicit JSON `"source": null` is kept distinct from an omitted `source`, so the "no config was
// selected" assertion is reachable and an omitted key asserts nothing.
#[test]
fn vectors_presence_distinguishes_null_from_omitted() -> TestResult {
    use vectors::{Presence, Step};
    let omitted: Step = serde_json::from_str("{}")?;
    assert_eq!(omitted.source, Presence::Omitted);
    let null: Step = serde_json::from_str(r#"{"source":null}"#)?;
    assert_eq!(null.source, Presence::Null);
    let value: Step = serde_json::from_str(r#"{"source":".haligward/config.json"}"#)?;
    assert_eq!(
        value.source,
        Presence::Value(".haligward/config.json".into())
    );
    Ok(())
}

fn script(doc: &str) -> Result<vectors::Vector, Box<dyn std::error::Error>> {
    Ok(serde_json::from_str(doc)?)
}

const SEED: &str = r#""files":{".haligward/config.json":{"schema_version":12,"skills_root":"/tmp/example-skills","projects":{}}}"#;

// Proves: `"source": null` fails when a source was selected and passes when none was, an omitted source asserts
// nothing, and `written` means the destination bytes changed: a seeded destination alone, or a no-op edit,
// does not satisfy `written: true`, while an effective edit does (positive control).
#[test]
fn control_step_source_and_written_assertions() -> TestResult {
    let ctx = ctx();
    let run = |steps: &str, seed: &str| -> Result<(), String> {
        let vector = script(&format!(
            r#"{{"id":"c","refs":["X"],"kind":"agent_script",{seed},"steps":{steps}}}"#
        ))
        .map_err(|e| e.to_string())?;
        replay_case(&vector, &ctx)
    };
    let edit = r#""mutate":"set_env(knob=overlays_allowed,value=true)""#;
    // Positive controls.
    assert!(run(&format!(r#"[{{{edit},"written":true}}]"#), SEED).is_ok());
    assert!(
        run(
            r#"[{"query":"status() { exists }","source":null}]"#,
            r#""files":{}"#
        )
        .is_ok()
    );
    assert!(run(r#"[{"query":"status() { exists }"}]"#, SEED).is_ok());
    // Negative: null asserts nothing was selected, but the seeded file was.
    assert!(run(r#"[{"query":"status() { exists }","source":null}]"#, SEED).is_err());
    // Negative: the repeated edit is a no-op, so the destination bytes did not change.
    assert!(run(&format!(r#"[{{{edit}}},{{{edit},"written":true}}]"#), SEED).is_err());
    // Negative: `written:false` on an edit that changes the destination.
    assert!(run(&format!(r#"[{{{edit},"written":false}}]"#), SEED).is_err());
    // A refused edit leaves the seeded bytes identical (checked without being stated).
    assert!(
        run(
            r#"[{"mutate":"set_env(knob=overlays_allowed,value=\"x\")","expect":{"verdict":"Refuse","code":"invalid_knob_value"},"written":false}]"#,
            SEED
        )
        .is_ok()
    );
    Ok(())
}

// Proves: the snapshot comparison behind the "non-durable step touches nothing" check reports a changed byte,
// a created entry and a removed entry, and reports nothing for an identical tree (control for that check).
#[test]
fn control_tree_snapshot_detects_changes() -> TestResult {
    use haligward_conformance::shell_cases::{snapshot, tree_diff};
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("a"), b"one")?;
    let before = snapshot(dir.path())?;
    assert_eq!(tree_diff(dir.path(), &before, &snapshot(dir.path())?), None);
    fs::write(dir.path().join("a"), b"two")?;
    assert!(
        tree_diff(dir.path(), &before, &snapshot(dir.path())?)
            .is_some_and(|d| d.contains("bytes changed"))
    );
    fs::write(dir.path().join("a"), b"one")?;
    fs::write(dir.path().join("b"), b"")?;
    assert!(
        tree_diff(dir.path(), &before, &snapshot(dir.path())?)
            .is_some_and(|d| d.contains("created"))
    );
    fs::remove_file(dir.path().join("b"))?;
    fs::remove_file(dir.path().join("a"))?;
    assert!(
        tree_diff(dir.path(), &before, &snapshot(dir.path())?)
            .is_some_and(|d| d.contains("removed"))
    );
    Ok(())
}

// Proves: the replace observer accepts the real atomic writer and reports a delete-then-create writer (the
// ordering the B17/B22 vectors forbid) as a vanished destination; limit: the injected writer widens the
// unlink window with a short sleep so the detector's reaction is deterministic.
#[test]
fn control_replace_observer_detects_delete_before_create() -> TestResult {
    use haligward_conformance::shell_cases::observe_replace;
    let real = |p: &Path, b: &[u8]| {
        haligward_shell::fs_safe::atomic_write_file(p, b, 0o600).map_err(|e| e.code().to_owned())
    };
    assert_eq!(observe_replace(&real, 200), Ok(()));
    let naive = |p: &Path, b: &[u8]| -> Result<(), String> {
        let _ = fs::remove_file(p);
        std::thread::sleep(std::time::Duration::from_millis(2));
        fs::write(p, b).map_err(|e| e.to_string())
    };
    let verdict = observe_replace(&naive, 200);
    assert!(
        verdict.is_err_and(|e| e.contains("vanished")),
        "a delete-before-create writer must be reported"
    );
    // A writer that truncates in place exposes partial bytes.
    let in_place = |p: &Path, b: &[u8]| -> Result<(), String> {
        fs::write(p, b"")
            .and_then(|()| {
                std::thread::sleep(std::time::Duration::from_millis(2));
                fs::write(p, b)
            })
            .map_err(|e| e.to_string())
    };
    assert!(observe_replace(&in_place, 200).is_err());
    Ok(())
}

// Proves: the B15 import-boundary check passes the real wire and core crates and fails on a planted forbidden
// family in a source file and in a manifest dependency (control plants in a scratch tree).
#[test]
fn control_import_boundary_detects_planted_imports() -> TestResult {
    let forbidden = ["buildrepo", "buildcache", "closureexec", "closuregraph"];
    let ctx = ctx();
    for krate in ["haligward-wire", "haligward-core"] {
        loc::import_boundary(&ctx.workspace_root, krate, &forbidden)?;
    }
    let dir = tempfile::tempdir()?;
    let krate = dir.path().join("crates/demo");
    fs::create_dir_all(krate.join("src"))?;
    fs::write(krate.join("Cargo.toml"), "[dependencies]\nserde = \"1\"\n")?;
    fs::write(krate.join("src/lib.rs"), "pub fn parse() {}\n")?;
    assert!(loc::import_boundary(dir.path(), "demo", &forbidden).is_ok());
    fs::write(krate.join("src/lib.rs"), "use crate::buildrepo::Cache;\n")?;
    assert!(loc::import_boundary(dir.path(), "demo", &forbidden).is_err());
    fs::write(krate.join("src/lib.rs"), "pub fn parse() {}\n")?;
    fs::write(
        krate.join("Cargo.toml"),
        "[dependencies]\nhaligward-closuregraph = { path = \"../x\" }\n",
    )?;
    assert!(loc::import_boundary(dir.path(), "demo", &forbidden).is_err());
    Ok(())
}

// Proves: path resolution prefers HALIGWARD_VECTORS_DIR, then the runtime manifest dir, then the compile-time
// one, and never trusts a runtime directory that holds no vectors (HAR-02).
#[test]
fn path_resolution_prefers_runtime_over_compile_time() -> TestResult {
    use std::ffi::OsString;
    let ws = tempfile::tempdir()?;
    let vectors = ws.path().join("conformance/vectors");
    fs::create_dir_all(&vectors)?;
    fs::create_dir_all(ws.path().join("crates/haligward-core/src"))?;
    let manifest = ws.path().join("crates/haligward-conformance");
    let rt = Some(OsString::from(&manifest));
    assert_eq!(paths::resolve_vectors_dir(None, rt.clone()), vectors);
    let custom = tempfile::tempdir()?;
    assert_eq!(
        paths::resolve_vectors_dir(Some(custom.path().into()), rt.clone()),
        custom.path()
    );
    // An override that does not exist falls through to the runtime workspace.
    assert_eq!(
        paths::resolve_vectors_dir(Some("/nonexistent-example-dir".into()), rt.clone()),
        vectors
    );
    assert_eq!(paths::resolve_workspace_root(rt), ws.path());
    // A stale runtime manifest dir falls back to the compile-time workspace, which really has the vectors.
    let stale = Some(OsString::from(
        "/nonexistent-example/crates/haligward-conformance",
    ));
    let resolved = paths::resolve_vectors_dir(None, stale.clone());
    assert!(resolved.is_dir(), "{} must exist", resolved.display());
    assert!(
        paths::resolve_workspace_root(stale)
            .join("crates/haligward-core/src")
            .is_dir()
    );
    Ok(())
}

fn run_binary(dir: Option<&Path>) -> Result<(bool, Vec<String>), Box<dyn std::error::Error>> {
    run_binary_with(dir, None)
}

/// Runs the conformance binary; `differential` configures both gate-5 binaries.
fn run_binary_with(
    dir: Option<&Path>,
    differential: Option<(&Path, &Path)>,
) -> Result<(bool, Vec<String>), Box<dyn std::error::Error>> {
    let exe = probe_exe().ok_or("binary path unavailable")?;
    let mut command = Command::new(exe);
    command.arg("run");
    match differential {
        Some((go, rust)) => command
            .env("HALIGWARD_GO_CONFIGURATOR_BIN", go)
            .env("HALIGWARD_RUST_CONFIGURATOR_BIN", rust),
        None => command
            .env_remove("HALIGWARD_GO_CONFIGURATOR_BIN")
            .env_remove("HALIGWARD_RUST_CONFIGURATOR_BIN"),
    };
    match dir {
        Some(d) => command.env("HALIGWARD_VECTORS_DIR", d),
        None => command.env_remove("HALIGWARD_VECTORS_DIR"),
    };
    let out = command.output()?;
    let lines = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    Ok((out.status.success(), lines))
}

// Proves: the binary exits 0, every VECTOR/SUMMARY line carries exactly one backend tag, and all three
// backends report a SUMMARY (HAR-06). Limit: gate 5 is reported SKIP because no Go binary is configured.
#[test]
fn binary_tags_every_vector_and_summary_line_with_a_backend() -> TestResult {
    let (ok, lines) = run_binary(None)?;
    let tagged = [
        "[backend=rust-core]",
        "[backend=differential-go]",
        "[backend=mock-providers]",
    ];
    let mut summaries = 0;
    for line in lines
        .iter()
        .filter(|l| l.starts_with("VECTOR") || l.starts_with("SUMMARY"))
    {
        assert_eq!(
            tagged.iter().filter(|t| line.contains(*t)).count(),
            1,
            "untagged line: {line}"
        );
        if line.starts_with("SUMMARY") {
            summaries += 1;
        }
    }
    assert!(
        lines
            .iter()
            .all(|l| l.starts_with("VECTOR") || l.starts_with("SUMMARY")),
        "unexpected stdout line"
    );
    assert_eq!(summaries, 3, "one SUMMARY per backend: {lines:?}");
    assert!(
        ok,
        "binary failed:\n{}",
        lines
            .iter()
            .filter(|l| l.contains("FAIL"))
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    Ok(())
}

// Proves: one corrupted vector makes the binary exit non-zero and print a FAIL line for exactly that vector,
// while every other lane and vector still runs and reports (no stop at the first red lane).
#[test]
fn control_binary_reports_every_lane_when_one_vector_is_red() -> TestResult {
    let ctx = ctx();
    let dir = tempfile::tempdir()?;
    for file in paths::SUITE_FILES {
        let text = fs::read_to_string(ctx.vectors_dir.join(file))?;
        let text = if file == "dir036-rust-lean-parity.json" {
            let mut doc: serde_json::Value = serde_json::from_str(&text)?;
            let vector = doc
                .get_mut("vectors")
                .and_then(|v| v.as_array_mut())
                .and_then(|vs| {
                    vs.iter_mut().find(|v| {
                        v.get("id").and_then(|i| i.as_str()) == Some("ccj1-sorted-keys-nested")
                    })
                })
                .ok_or("control target vector not found")?;
            // Plant: pin an unsorted (wrong) canonical form for this vector.
            vector["canonical"] = serde_json::json!("{\"b\":1,\"a\":{\"c\":null,\"d\":[3,2,1]}}");
            serde_json::to_string(&doc)?
        } else {
            text
        };
        fs::write(dir.path().join(file), text)?;
    }
    let (ok, lines) = run_binary(Some(dir.path()))?;
    assert!(!ok, "a red vector must fail the run");
    let red: Vec<_> = lines.iter().filter(|l| l.contains("status=FAIL")).collect();
    assert_eq!(red.len(), 1, "exactly one red vector: {red:?}");
    assert!(red.iter().all(|l| l.contains("id=ccj1-sorted-keys-nested")));
    for backend in ["[backend=rust-core]", "[backend=mock-providers]"] {
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("SUMMARY") && l.contains(backend)),
            "{backend} lane did not run"
        );
    }
    Ok(())
}

// Proves: a vector that claims the wrong verdict is reported FAIL by the replay engine (so green means the
// claim matched), and a refusal pinned without a code is rejected as malformed rather than accepted.
#[test]
fn control_replay_detects_wrong_claims() -> TestResult {
    let ctx = ctx();
    let make = |expect: &str| -> Result<Suite, Box<dyn std::error::Error>> {
        let doc = format!(
            r#"{{"schema":"haligward-conformance-vectors/v1","suite":"control","description":"d","requirements":["X"],"vectors":[
            {{"id":"c1","refs":["X"],"kind":"core","op":"closure_budget","args":{{"nodes":257,"edges":0}},"expect":{expect}}}]}}"#
        );
        Ok(serde_json::from_str(&doc)?)
    };
    let right = replay_suite(
        &make(r#"{"verdict":"Close","code":"closure_budget_exceeded"}"#)?,
        &ctx,
    );
    assert_eq!(right.passed(), 1);
    for wrong in [
        r#"{"verdict":"Admit"}"#,
        r#"{"verdict":"Refuse","code":"closure_budget_exceeded"}"#,
        r#"{"verdict":"Close","code":"other"}"#,
        r#"{"verdict":"Close"}"#,
    ] {
        let report = replay_suite(&make(wrong)?, &ctx);
        assert_eq!(report.failed(), 1, "claim {wrong} must fail");
    }
    let unknown_op = vectors::Vector {
        id: "u".into(),
        refs: vec!["X".into()],
        case: serde_json::from_str(r#"{"kind":"core","op":"no_such_op","args":{}}"#)?,
    };
    assert!(replay_case(&unknown_op, &ctx).is_err());
    Ok(())
}

// Proves: a suite with duplicate JSON keys, a duplicate vector id, a wrong schema tag or an unknown case kind
// is refused at load time instead of being replayed leniently.
#[test]
fn control_vector_loader_is_strict() -> TestResult {
    let dir = tempfile::tempdir()?;
    let write = |name: &str, body: &str| -> Result<PathBuf, Box<dyn std::error::Error>> {
        let p = dir.path().join(name);
        fs::write(&p, body)?;
        Ok(p)
    };
    let head = r#""schema":"haligward-conformance-vectors/v1","suite":"s","description":"d","requirements":["X"]"#;
    let v = r#"{"id":"a","refs":["X"],"kind":"core","op":"cycle","args":{"emitted":1,"total":1}}"#;
    assert!(
        vectors::load_suite(&write("ok.json", &format!("{{{head},\"vectors\":[{v}]}}"))?).is_ok(),
        "control: valid suite loads"
    );
    assert!(
        vectors::load_suite(&write(
            "dupkey.json",
            &format!("{{{head},\"suite\":\"t\",\"vectors\":[{v}]}}")
        )?)
        .is_err()
    );
    assert!(
        vectors::load_suite(&write(
            "dupid.json",
            &format!("{{{head},\"vectors\":[{v},{v}]}}")
        )?)
        .is_err()
    );
    assert!(
        vectors::load_suite(&write(
            "schema.json",
            &format!(
                "{{{},\"vectors\":[]}}",
                head.replace("vectors/v1", "vectors/v9")
            )
        )?)
        .is_err()
    );
    let unknown = v.replace("\"core\"", "\"teleport\"");
    assert!(
        vectors::load_suite(&write(
            "kind.json",
            &format!("{{{head},\"vectors\":[{unknown}]}}")
        )?)
        .is_err()
    );
    let norefs = v.replace("\"refs\":[\"X\"]", "\"refs\":[]");
    assert!(
        vectors::load_suite(&write(
            "refs.json",
            &format!("{{{head},\"vectors\":[{norefs}]}}")
        )?)
        .is_err()
    );
    Ok(())
}
