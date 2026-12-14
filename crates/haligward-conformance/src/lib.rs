//! `CONF-013` conformance harness for the Haligward Rust + Lean 4 stack.
//!
//! Five gates, each reporting through [`report::Report`] so that every printed
//! `VECTOR` / `SUMMARY` line carries an explicit backend tag.
#![forbid(unsafe_code)]

pub mod core_ops;
pub mod differential;
pub mod loc;
pub mod mock;
pub mod outcome;
pub mod paths;
pub mod probe;
pub mod report;
pub mod sandbox;
pub mod shell_cases;
pub mod sshsig_cases;
pub mod vectors;
pub mod wire_cases;

use report::{Backend, Report};
use std::path::PathBuf;
use vectors::{Case, Suite, Vector};

/// Defects `CONF-013` requires a passing vector for (`SPEC-022` §6: `B1..B19` and `B22`).
/// `B20` and `B21` belong to `CONF-011/012`.
pub const REQUIRED_DEFECTS: [&str; 22] = [
    "B1", "B1a", "B1b", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "B9", "B10", "B11", "B12", "B13",
    "B14", "B15", "B16", "B17", "B18", "B19", "B22",
];

/// Where a run finds its inputs.
#[derive(Debug, Clone)]
pub struct Ctx {
    pub vectors_dir: PathBuf,
    pub workspace_root: PathBuf,
    /// Executable used for child-process environment probes.
    pub probe_exe: Option<PathBuf>,
}

impl Ctx {
    pub fn discover() -> Self {
        Self {
            vectors_dir: paths::vectors_dir(),
            workspace_root: paths::workspace_root(),
            probe_exe: mock::default_probe_exe(),
        }
    }
}

/// Replays one vector; `Err` carries the reason it failed.
pub fn replay_case(vector: &Vector, ctx: &Ctx) -> Result<(), String> {
    match &vector.case {
        Case::Ccj1 {
            input,
            require_canonical,
            canonical,
            expect,
        } => wire_cases::ccj1(input, *require_canonical, canonical.as_deref(), expect),
        Case::EmittedOrder {
            members,
            winner,
            placement,
            order,
            expect,
        } => wire_cases::emitted(members, winner, placement, order, expect),
        Case::Core { op, args, expect } => core_ops::replay(op, args, expect),
        Case::LockValidate { lock, expect } => wire_cases::lock_validate(lock, expect),
        Case::LockRead {
            lock,
            schema,
            canonical,
            sha256,
            emitted_order,
            header,
            precedence,
            upgrade,
        } => wire_cases::lock_read(
            lock,
            *schema,
            canonical,
            sha256,
            emitted_order,
            header.as_deref(),
            precedence.as_ref(),
            upgrade,
        ),
        Case::ComposeRender {
            lock,
            precedence,
            harness,
            transitive_system_modules,
            packages,
            expected_text,
            expected_sha256,
            dropped,
            expect,
        } => wire_cases::compose_render(
            &wire_cases::ComposeCase {
                lock,
                precedence: precedence.as_ref(),
                harness,
                policy: transitive_system_modules.as_deref(),
                packages,
            },
            expected_text,
            expected_sha256.as_deref(),
            dropped,
            expect,
        ),
        Case::ContextManifest {
            manifest,
            is_root,
            expect,
        } => wire_cases::context_manifest(manifest, *is_root, expect),
        Case::SkillManifest { manifest, expect } => wire_cases::skill_manifest(manifest, expect),
        Case::SkillGuard {
            files,
            issues,
            expect,
        } => wire_cases::skill_guard(files, issues, expect),
        Case::QuickValidate { parts, valid } => wire_cases::quick_validate_case(parts, *valid),
        Case::MarkerRead {
            marker,
            version,
            readable,
            upgrade,
            parse,
        } => wire_cases::marker_read(marker, *version, readable, upgrade, parse),
        Case::ManagedHomes {
            mask,
            present,
            absent,
            expect,
        } => shell_cases::managed_homes(*mask, present, absent, expect),
        Case::Sshsig {
            seed_hex,
            object,
            trust,
            mutation,
            hash_alg,
            expect,
        } => sshsig_cases::replay(seed_hex, object, trust, mutation, hash_alg, expect),
        Case::SshsigOpenssh {
            key,
            armor,
            message,
            namespace,
            expect,
        } => sshsig_cases::openssh(key, armor, message, namespace, expect),
        Case::SshKeyLine { line, expect } => sshsig_cases::key_line(line, expect),
        Case::AgentScript {
            files,
            config_path,
            steps,
        } => shell_cases::agent_script(files, config_path.as_deref(), steps),
        Case::ImportBoundary {
            crates,
            forbidden,
            sources,
            refused,
        } => wire_cases::import_boundary(&ctx.workspace_root, crates, forbidden, sources, refused),
        Case::DryRunParity { files, commands } => shell_cases::dry_run_parity(files, commands),
        Case::CacheKeys { a, b } => shell_cases::cache_keys(a, b),
        Case::Provider { scenario } => mock::scenario(scenario, ctx.probe_exe.as_deref()),
        Case::Rmw { scenario } => shell_cases::rmw(scenario),
        Case::SystemFile { scenario } => shell_cases::system_file(scenario),
    }
}

/// Replays every vector of one suite.
pub fn replay_suite(suite: &Suite, ctx: &Ctx) -> Report {
    let mut report = Report::default();
    for vector in &suite.vectors {
        report.record(
            vector.case.backend(),
            &suite.suite,
            &vector.id,
            replay_case(vector, ctx),
        );
    }
    report
}

/// Gate 1: parse and replay all three suites.
pub fn gate1(ctx: &Ctx) -> (Report, Vec<Suite>) {
    let mut report = Report::default();
    let mut suites = Vec::new();
    for file in paths::SUITE_FILES {
        let path = ctx.vectors_dir.join(file);
        match vectors::load_suite(&path) {
            Ok(suite) => {
                report.extend(replay_suite(&suite, ctx));
                suites.push(suite);
            }
            Err(e) => report.record(
                Backend::RustCore,
                "gate1",
                &format!("load:{file}"),
                Err(format!("{e:#}")),
            ),
        }
    }
    (report, suites)
}

/// Gate 2: all six mock provider roles, disabled-role refusal, env hardening, overflow, and the
/// opt-in `skill-runtime/v1` role with its drop-in `figaruntime` mock.
pub fn gate2(ctx: &Ctx) -> Report {
    let mut report = Report::default();
    for name in mock::SCENARIOS {
        report.record(
            Backend::MockProviders,
            "gate2",
            name,
            mock::scenario(name, ctx.probe_exe.as_deref()),
        );
    }
    report
}

/// Gate 3: every required defect is witnessed by at least one vector, and every
/// vector witnessing it passed.
pub fn gate3_coverage(suites: &[Suite], replayed: &Report) -> Report {
    let mut report = Report::default();
    let Some(suite) = suites.iter().find(|s| s.suite == "b1-b22-regressions") else {
        report.record(
            Backend::RustCore,
            "gate3",
            "suite-present",
            Err("b1-b22-regressions suite not loaded".into()),
        );
        return report;
    };
    for defect in REQUIRED_DEFECTS {
        let witnesses: Vec<&Vector> = suite
            .vectors
            .iter()
            .filter(|v| v.refs.iter().any(|r| r == defect))
            .collect();
        let outcome = if witnesses.is_empty() {
            Err(format!("no vector witnesses {defect}"))
        } else {
            let failing: Vec<&str> = witnesses
                .iter()
                .filter(|v| {
                    !replayed.results.iter().any(|r| {
                        r.suite == suite.suite && r.id == v.id && r.status == report::Status::Pass
                    })
                })
                .map(|v| v.id.as_str())
                .collect();
            if failing.is_empty() {
                Ok(())
            } else {
                Err(format!("{defect} witnesses not passing: {failing:?}"))
            }
        };
        report.record(
            Backend::RustCore,
            "gate3",
            &format!("coverage:{defect}"),
            outcome,
        );
    }
    report
}

/// `CONF-014` (`SPEC-023`) vector suite. It is replayed by [`conf014`] rather than by
/// [`gate1`], whose three `CONF-013` suites keep their own fixed file list.
pub const CONF014_SUITE: &str = "dir050-skill-runtime.json";

/// `CONF-014`: loads and replays [`CONF014_SUITE`]; a load failure is one failing line.
pub fn conf014(ctx: &Ctx) -> (Report, Option<Suite>) {
    let mut report = Report::default();
    match vectors::load_suite(&ctx.vectors_dir.join(CONF014_SUITE)) {
        Ok(suite) => {
            report.extend(replay_suite(&suite, ctx));
            (report, Some(suite))
        }
        Err(e) => {
            let id = format!("load:{CONF014_SUITE}");
            report.record(Backend::RustCore, "conf014", &id, Err(format!("{e:#}")));
            (report, None)
        }
    }
}

/// Gate 4: owned-LOC ceilings and strip boundary.
pub fn gate4(ctx: &Ctx) -> Report {
    let mut report = Report::default();
    let c = loc::Ceilings::SPEC;
    for (id, result) in loc::gate(&ctx.workspace_root, c) {
        report.record(Backend::RustCore, "gate4", &id, result);
    }
    match loc::measure(&ctx.workspace_root) {
        Ok(m) => report.pass_with_note(
            Backend::RustCore,
            "gate4",
            "loc-measured",
            &format!(
                "production core={} shell={} std_side={} lean={} total={} (ceilings core<={} shell<={} lean<={} total<={}) tests={} (ceiling {}) grand_total={} (ceiling {}) conformance_runner={} (excluded)",
                m.core, m.shell, m.std_side(), m.lean, m.production(),
                c.core, c.shell, c.lean, c.total, m.tests, c.tests, m.grand_total(), c.grand_total,
                m.conformance
            ),
        ),
        Err(e) => report.record(Backend::RustCore, "gate4", "loc-measured", Err(e)),
    }
    report
}

/// Gate 5: live differential, skipped unless both binaries are configured.
pub fn gate5() -> Report {
    let mut report = Report::default();
    match differential::plan_from_env() {
        None => report.skip(
            Backend::DifferentialGo,
            "gate5",
            "live-differential",
            "HALIGWARD_GO_CONFIGURATOR_BIN and HALIGWARD_RUST_CONFIGURATOR_BIN are not both set",
        ),
        Some(plan) => record_differential(&mut report, &plan),
    }
    report
}

pub fn record_differential(report: &mut Report, plan: &differential::Plan) {
    for (id, _refs, outcome) in differential::run(plan) {
        match outcome {
            Ok(note) if note.is_empty() => {
                report.record(Backend::DifferentialGo, "gate5", &id, Ok(()))
            }
            Ok(note) => report.pass_with_note(Backend::DifferentialGo, "gate5", &id, &note),
            Err(e) => report.record(Backend::DifferentialGo, "gate5", &id, Err(e)),
        }
    }
}

/// All five gates.
pub fn run_all(ctx: &Ctx) -> Report {
    let (mut report, suites) = gate1(ctx);
    let coverage = gate3_coverage(&suites, &report);
    report.extend(gate2(ctx));
    report.extend(coverage);
    report.extend(gate4(ctx));
    report.extend(gate5());
    report
}
