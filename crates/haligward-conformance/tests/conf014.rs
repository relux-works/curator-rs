//! `CONF-014` (`SPEC-023`): the `dir050-skill-runtime.json` vectors, the drop-in `figaruntime`
//! `skill-runtime/v1` mock and the `M10` strip-boundary plant. Every checker that gates
//! acceptance here has a control proving it can fail.
use haligward_conformance::{
    CONF014_SUITE, Ctx, conf014, loc, mock, replay_case,
    report::Report,
    vectors::{self, Case, Suite, Vector},
};
use haligward_core::ProviderRole;
use serde_json::{Value, json};
use std::{collections::BTreeSet, fs, path::PathBuf};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn ctx() -> Ctx {
    let mut ctx = Ctx::discover();
    ctx.probe_exe = std::env::var_os("CARGO_BIN_EXE_haligward-conformance")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| option_env!("CARGO_BIN_EXE_haligward-conformance").map(PathBuf::from));
    ctx
}

fn suite() -> Result<Suite, Box<dyn std::error::Error>> {
    Ok(vectors::load_suite(&ctx().vectors_dir.join(CONF014_SUITE))?)
}

/// Fails with every non-passing line, not just the first one.
fn assert_green(report: &Report) -> TestResult {
    let bad: Vec<String> = report
        .render()
        .into_iter()
        .filter(|l| l.starts_with("VECTOR") && l.contains("status=FAIL"))
        .collect();
    if !bad.is_empty() {
        return Err(format!("{} failing vector(s):\n{}", bad.len(), bad.join("\n")).into());
    }
    if report.passed() == 0 {
        return Err("nothing was executed".into());
    }
    Ok(())
}

/// `(op, args, expect verdict)` of every `core` vector.
fn core_vectors(suite: &Suite) -> Vec<(&str, &Value, &str)> {
    suite
        .vectors
        .iter()
        .filter_map(|v| match &v.case {
            Case::Core { op, args, expect } => Some((op.as_str(), args, expect.verdict.as_str())),
            _ => None,
        })
        .collect()
}

// Proves: every vector of `dir050-skill-runtime.json` (core admission/capability/inert-mode
// decisions, legacy v1..9 manifests, withheld-root selection, lock `allow_exec`, the closed mode
// set, config/role knobs and the executable mocks) passes against the Rust stack.
#[test]
fn conf014_dir050_skill_runtime_vectors_pass() -> TestResult {
    let (report, loaded) = conf014(&ctx());
    assert_green(&report)?;
    let loaded = loaded.ok_or("suite did not load")?;
    assert_eq!(report.passed(), loaded.vectors.len());
    Ok(())
}

// Proves: the suite witnesses every SPEC-023 rule it lists, uses every new op and both
// skill-runtime scenarios, pins the closed mode set in both directions, and admits legacy
// `agent-skill.json` schemas 1..=9, `csk-skill.json`, `agents/runtime.json` and
// `agent-context.json` 1..=5. Limit: coverage of categories, not of every input.
#[test]
fn conf014_suite_covers_every_category() -> TestResult {
    let suite = suite()?;
    let rules = [
        "HW-SKILL-001",
        "HW-SKILL-002",
        "HW-SKILL-003",
        "HW-SKILL-004",
        "HW-SKILL-005",
        "HW-PROV-010",
        "HW-PROV-011",
        "HW-PROV-012",
        "HW-CORE-011",
        "HW-CORE-012",
    ];
    assert_eq!(suite.requirements, rules);
    for rule in rules {
        assert!(
            suite
                .vectors
                .iter()
                .any(|v| v.refs.iter().any(|r| r == rule)),
            "{rule} has no witness"
        );
    }
    let cores = core_vectors(&suite);
    let ops: BTreeSet<&str> = cores.iter().map(|(op, ..)| *op).collect();
    for op in [
        "skill_admission",
        "skill_capability",
        "inert_file_mode",
        "skill_runtime_spec",
        "skill_select",
        "skill_lock",
        "skill_mode",
        "skill_advertised",
        "machine_config",
        "system_config",
        "provider_role",
    ] {
        assert!(ops.contains(op), "op {op} unused");
    }
    let scenarios: BTreeSet<&str> = suite
        .vectors
        .iter()
        .filter_map(|v| match &v.case {
            Case::Provider { scenario } => Some(scenario.as_str()),
            _ => None,
        })
        .collect();
    for name in ["skill_runtime_opt_in", "figaruntime_drop_in", "five_roles"] {
        assert!(scenarios.contains(name), "scenario {name} unused");
    }
    let modes = |verdict: &str| -> BTreeSet<&str> {
        cores
            .iter()
            .filter(|(op, _, v)| *op == "skill_mode" && *v == verdict)
            .filter_map(|(_, args, _)| args.get("mode").and_then(Value::as_str))
            .collect()
    };
    assert_eq!(
        modes("Admit"),
        BTreeSet::from(["script-worker-v1", "go-v1", "cargo-v1"])
    );
    assert!(modes("Refuse").is_superset(&BTreeSet::from(["npm-v1", "swift-v1", "node-v1"])));
    let admitted = |op: &str, source: Option<&str>| -> BTreeSet<u64> {
        cores
            .iter()
            .filter(|(o, args, v)| {
                *o == op
                    && *v == "Admit"
                    && source.is_none_or(|s| args.get("source") == Some(&json!(s)))
            })
            .filter_map(|(_, args, _)| args.pointer("/manifest/schema_version")?.as_u64())
            .collect()
    };
    let spec = admitted("skill_runtime_spec", Some("agent-skill.json"));
    assert_eq!(spec, (1..=9).collect(), "agent-skill.json schemas");
    for source in ["csk-skill.json", "agents/runtime.json"] {
        assert!(
            cores.iter().any(|(op, args, v)| *op == "skill_runtime_spec"
                && *v == "Admit"
                && args.get("source") == Some(&json!(source))),
            "{source} has no admitted vector"
        );
    }
    let contexts: BTreeSet<u64> = suite
        .vectors
        .iter()
        .filter_map(|v| match &v.case {
            Case::ContextManifest {
                manifest, expect, ..
            } if expect.verdict == "Admit" => manifest.get("schema_version")?.as_u64(),
            _ => None,
        })
        .collect();
    assert_eq!(contexts, (1..=5).collect(), "agent-context.json schemas");
    Ok(())
}

// Proves (control): every verdict, code and pinned value claimed by a non-mock vector is
// load-bearing. Flipping Admit to Refuse, Refuse/Close to Admit, the code, or a pinned value makes
// that vector's replay fail, so a green suite cannot come from claims that accept anything.
// Limit: mock-scenario vectors pin no expectation; their own refusals are checked inside each
// scenario and by `conf014_cargo_v1_admitted_once_advertised`.
#[test]
fn conf014_control_every_vector_claim_is_falsifiable() -> TestResult {
    let ctx = ctx();
    let raw: Value = serde_json::from_slice(&fs::read(ctx.vectors_dir.join(CONF014_SUITE))?)?;
    let all = raw
        .get("vectors")
        .and_then(Value::as_array)
        .ok_or("no vectors")?;
    let mut flipped = 0;
    for vector in all
        .iter()
        .filter(|v| v.get("kind") != Some(&json!("provider")))
    {
        let id = vector.get("id").cloned().unwrap_or(Value::Null);
        let expect = vector.get("expect").cloned().unwrap_or_else(|| json!({}));
        let verdict = expect
            .get("verdict")
            .cloned()
            .unwrap_or_else(|| json!("Admit"));
        let mut wrong = Vec::new();
        if verdict == "Admit" {
            wrong.push(json!({"verdict": "Refuse", "code": "control_flip"}));
            if expect.get("value").is_some() {
                wrong.push(json!({"value": {"control": "wrong value"}}));
            }
        } else {
            wrong.push(json!({"verdict": "Admit"}));
            wrong.push(json!({"verdict": verdict, "code": "control_flip"}));
        }
        for claim in wrong {
            let mut planted = vector.clone();
            planted
                .as_object_mut()
                .ok_or("vector is not an object")?
                .insert("expect".into(), claim.clone());
            let planted: Vector = serde_json::from_value(planted)?;
            assert!(
                replay_case(&planted, &ctx).is_err(),
                "{id} still passes when it claims {claim}"
            );
            flipped += 1;
        }
    }
    assert!(flipped > all.len(), "only {flipped} claims were flipped");
    Ok(())
}

// Proves: both skill-runtime scenarios pass by name (they also run in Gate 2 and in the suite),
// and an unknown scenario name is refused rather than silently skipped.
#[test]
fn conf014_figaruntime_drop_in_and_opt_in_scenarios() -> TestResult {
    let ctx = ctx();
    for name in ["figaruntime_drop_in", "skill_runtime_opt_in"] {
        assert!(mock::SCENARIOS.contains(&name), "{name} not in Gate 2");
        mock::scenario(name, ctx.probe_exe.as_deref())?;
    }
    assert!(mock::scenario("figaruntime_unknown", None).is_err());
    Ok(())
}

// Proves (`CONF-014-05 (h)`, positive control of the drop-in refusal): the same `figaruntime` that
// is refused for `cargo-v1` while advertising only `go-v1` admits and reaches `cargo-v1` once it
// advertises driver bit `0x4`, so that refusal comes from the advertisement, not a blanket rule.
#[test]
fn conf014_cargo_v1_admitted_once_advertised() -> TestResult {
    let lab = mock::Lab::new()?;
    let caps = mock::skill_caps(
        &["script-worker-v1"],
        &["go-v1", "cargo-v1"],
        &mock::ALL_ENFORCES,
    );
    let (path, log) = mock::figaruntime(&lab, "figaruntime", &caps)?;
    lab.register(
        ProviderRole::SkillRuntime,
        json!({"executable": path, "timeout_seconds": 30}),
    )?;
    let reply = lab
        .runner()
        .skill_runtime_exec(&mock::bound_skill("cargo-v1")?, None)
        .map_err(|e| e.code().to_owned())?;
    assert_eq!(reply.stdout, "figaruntime-ok");
    assert_eq!(
        mock::logged(&log)?,
        [("exec".to_owned(), "cargo-v1".to_owned())]
    );
    Ok(())
}

// Proves (`M10`, `HW-SKILL-006`): the real owned sources name no stripped subsystem, and the former
// exception file `crates/haligward-wire/src/context.rs` is no longer shielded: a copy of it with a
// planted `ScriptWorkerV1` or `script_worker` trips `strip-boundary`, while the unchanged copy and
// one adding `ScriptV1` / `"script-worker-v1"` pass.
#[test]
fn conf014_m10_strip_boundary_plant_on_former_exception_file() -> TestResult {
    let root = ctx().workspace_root;
    loc::strip_boundary(&root)?;
    let former = "crates/haligward-wire/src/context.rs";
    let real = fs::read_to_string(root.join(former))?;
    for (plant, red) in [
        ("", false),
        (
            "\n// ScriptV1 speaks \"script-worker-v1\" on the wire.\n",
            false,
        ),
        ("\npub enum Legacy {\n    ScriptWorkerV1,\n}\n", true),
        ("\nconst KEY: &str = \"script_worker\";\n", true),
    ] {
        let dir = tempfile::tempdir()?;
        for krate in loc::OWNED_CRATES {
            fs::create_dir_all(dir.path().join(krate).join("src"))?;
        }
        fs::write(dir.path().join(former), format!("{real}{plant}"))?;
        let result = loc::strip_boundary(dir.path());
        assert_eq!(result.is_err(), red, "{plant:?}: {result:?}");
        if let Err(hits) = result {
            assert!(hits.contains(former), "{hits}");
        }
    }
    Ok(())
}
