//! Repository validation through the shell and the real operator binary.
#![forbid(unsafe_code)]

use curator_shell::repo_validate::validate_repo;
use curator_wire::repo_validate::Report;
use nix::{sys::stat::Mode, unistd::mkfifo};
use serde_json::{Value, json};
use std::{
    error::Error,
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
};

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;
const ROOT: &str = "roles/operator/agent-context.json";
const BASE: &str = "layers/base/agent-context.json";
const CATALOG: &str = "catalog.json";
const MODULE: &str = "roles/operator/context/main.md";

struct Checkout(tempfile::TempDir);
impl Checkout {
    fn new() -> Result<Self> {
        Ok(Self(tempfile::tempdir()?))
    }

    fn root(&self) -> &Path {
        self.0.path()
    }

    fn put(&self, at: &str, bytes: impl AsRef<[u8]>) -> Result {
        let path = self.root().join(at);
        fs::create_dir_all(path.parent().ok_or("missing parent")?)?;
        fs::write(path, bytes)?;
        Ok(())
    }

    fn json(&self, at: &str, value: &Value) -> Result {
        self.put(at, serde_json::to_vec(value)?)
    }

    fn edit(&self, at: &str, edit: impl FnOnce(&mut Value) -> Result) -> Result {
        let mut value = serde_json::from_slice(&fs::read(self.root().join(at))?)?;
        edit(&mut value)?;
        self.json(at, &value)
    }

    fn report(&self) -> Result<Report> {
        Ok(validate_repo(self.root())?)
    }

    fn expect_errors(&self, codes: &[&str]) -> Result<Report> {
        let report = self.report()?;
        assert!(!report.ok);
        for code in codes {
            assert!(
                report.errors.iter().any(|finding| finding.code == *code),
                "{code}: {:?}",
                report.errors
            );
        }
        Ok(report)
    }

    fn basic() -> Result<Self> {
        let repo = Self::new()?;
        repo.json(
            CATALOG,
            &catalog(json!([
                entry("roles/operator", "operator", "role", &["layers/base"]),
                entry("layers/base", "base", "layer", &[])
            ])),
        )?;
        repo.json(
            ROOT,
            &json!({
                "schema_version": 2, "name": "operator", "version": "1.0.0",
                "context": {"modules": [
                    {"path": "main.md", "environments": ["agy"]},
                    {"path": "settings.md", "class": "system"},
                    {"path": "other.md", "environments": ["claude"]}
                ]},
                "requires": {
                    "contexts": {"base": {"directory": "layers/base", "weight": 12}},
                    "skills": {
                        "helper": {"git": "self", "directory": "skills/helper"},
                        "external": {"git": "https://other.example.invalid/tools", "tag": "refs/tags/v1.0.0"}
                    }
                }
            }),
        )?;
        repo.json(
            BASE,
            &json!({
                "schema_version": 2, "name": "base", "version": "1.0.0",
                "context": {"modules": [{"path": "base.md"}]}
            }),
        )?;
        repo.put(MODULE, "Main instructions.\n")?;
        repo.put(
            "roles/operator/context/settings.md",
            "System instructions.\n",
        )?;
        repo.put("roles/operator/context/other.md", "Other instructions.\n")?;
        repo.put("layers/base/context/base.md", "Base instructions.\n")?;
        repo.put(
            "skills/helper/SKILL.md",
            "---\nname: helper\ndescription: Helper skill guidance\n---\n[Reference](missing.md)\n",
        )?;
        Ok(repo)
    }
}

fn catalog(entries: Value) -> Value {
    json!({
        "schema_version": 1, "repository": "https://example.invalid/profiles.git",
        "taxonomy": ["layers", "capabilities", "roles", "scoped"],
        "budgets": {
            "layer_max_kb": 4, "capability_max_kb": 4, "role_own_max_kb": 4,
            "lean_role_max_kb": 2, "full_role_target_kb": 3, "antigravity_hard_cap_bytes": 4000
        },
        "profiles": entries
    })
}

fn entry(dir: &str, name: &str, kind: &str, deps: &[&str]) -> Value {
    let mut entry = json!({
        "directory": dir, "name": name, "version": "1.0.0", "kind": kind, "composes": deps
    });
    if kind == "role"
        && let Some(fields) = entry.as_object_mut()
    {
        fields.insert("tier".into(), json!("lean"));
    }
    entry
}

fn set(doc: &mut Value, pointer: &str, key: &str, value: Value) -> Result {
    doc.pointer_mut(pointer)
        .and_then(Value::as_object_mut)
        .ok_or("expected object")?
        .insert(key.into(), value);
    Ok(())
}

#[test]
fn renders_aliases_and_both_pins_from_a_linked_checkout() -> Result {
    let repo = Checkout::basic()?;
    repo.put(".git", "gitdir: example\n")?;
    fs::hard_link(repo.root().join(MODULE), repo.root().join("copy.md"))?;
    let result = repo.report()?;
    assert!(result.ok, "{:?}", result.errors);
    assert_eq!(result.manifest_count, 2);
    let role = result.roles.first().ok_or("missing role")?;
    assert_eq!(
        (&*role.directory, &*role.name, role.tier),
        ("roles/operator", "operator", "lean")
    );
    assert_eq!(
        role.own_bytes,
        "Main instructions.\nSystem instructions.\nOther instructions.\n".len()
    );
    assert_eq!(role.rendered_64_bytes - role.rendered_40_bytes, 72);
    assert_eq!((role.target_bytes, role.hard_cap_bytes), (2048, 4000));
    assert_eq!(
        result.warnings.first().ok_or("missing warning")?.code,
        "skill.broken_relative_reference"
    );

    let original = role.rendered_40_bytes;
    repo.put(
        "roles/operator/context/settings.md",
        "Larger ignored system instructions.\n",
    )?;
    repo.put(
        "roles/operator/context/other.md",
        "Larger instructions for another harness.\n",
    )?;
    assert_eq!(
        repo.report()?
            .roles
            .first()
            .ok_or("role")?
            .rendered_40_bytes,
        original
    );
    repo.put(MODULE, "Additional instructions.\n")?;
    assert_eq!(
        repo.report()?
            .roles
            .first()
            .ok_or("role")?
            .rendered_40_bytes,
        original + "Additional instructions.\n".len() - "Main instructions.\n".len()
    );
    Ok(())
}

#[test]
fn filesystem_refuses_links_special_entries_and_artifacts() -> Result {
    let repo = Checkout::basic()?;
    repo.put(".git/ignored.pyc", "")?;
    assert!(repo.report()?.ok);
    repo.put("layers/__pycache__/a.pyc", "")?;
    repo.put("elsewhere/a.pyo", "")?;
    repo.put(".DS_Store", "")?;
    symlink("roles/operator", repo.root().join("link"))?;
    mkfifo(&repo.root().join("pipe"), Mode::S_IRUSR)?;
    let report = repo.expect_errors(&["repo_symlink_forbidden", "stray_artifact_forbidden"])?;
    assert_eq!(
        report
            .errors
            .iter()
            .filter(|issue| issue.code == "repo_symlink_forbidden")
            .count(),
        2
    );
    assert_eq!(
        report
            .errors
            .iter()
            .filter(|issue| issue.code == "stray_artifact_forbidden")
            .count(),
        4
    );
    assert!(
        report
            .errors
            .iter()
            .all(|issue| !issue.path.contains(".git/"))
    );
    Ok(())
}

#[test]
fn filesystem_limits_size_and_depth() -> Result {
    let repo = Checkout::basic()?;
    let depth = "d/".repeat(64) + "too-deep";
    repo.put(&depth, "")?;
    fs::File::create(repo.root().join("oversize.dat"))?.set_len(8 * 1024 * 1024 + 1)?;
    repo.expect_errors(&["repo_depth_exceeded", "repo_file_limit"])?;
    Ok(())
}

#[test]
fn validates_all_modules_and_catalog_parity() -> Result {
    let repo = Checkout::basic()?;
    repo.edit(ROOT, |raw| {
        set(
            raw,
            "/context/modules/0",
            "environments",
            json!(["agy", "antigravity"]),
        )
    })?;
    repo.put("roles/operator/context/settings.md", "Invalid\r\n")?;
    repo.put("roles/operator/context/other.md", "Invalid\n\n")?;
    fs::remove_file(repo.root().join(MODULE))?;
    repo.edit(CATALOG, |raw| {
        set(raw, "/profiles/0", "name", json!("another"))?;
        set(raw, "/profiles/0", "version", json!("1.1.0"))?;
        set(raw, "/profiles/0", "kind", json!("layer"))?;
        set(raw, "/profiles/0", "composes", json!([]))?;
        set(raw, "/profiles/0", "tier", json!("invalid"))?;
        set(raw, "/profiles/1", "directory", json!("layers/stale"))
    })?;
    let report = repo.expect_errors(&[
        "duplicate_module_environment",
        "invalid_module_bytes",
        "missing_module",
        "catalog_name_mismatch",
        "catalog_version_mismatch",
        "catalog_kind_mismatch",
        "catalog_composes_mismatch",
        "invalid_role_tier",
        "missing_catalog_entry",
        "stale_catalog_entry",
    ])?;
    assert_eq!(
        report
            .errors
            .iter()
            .filter(|issue| issue.code == "invalid_module_bytes")
            .count(),
        2
    );
    Ok(())
}

#[test]
fn rejects_bad_catalogs_and_strict_json_in_all_three_inputs() -> Result {
    let repo = Checkout::basic()?;
    repo.edit(CATALOG, |raw| {
        set(
            raw,
            "/budgets",
            "full_role_target_kb",
            json!(9_007_199_254_740_991_u64),
        )
    })?;
    repo.expect_errors(&["invalid_catalog_budgets"])?;
    repo.json(
        CATALOG,
        &catalog(json!([
            entry("layers/base", "base", "layer", &[]),
            entry("layers/base", "base", "layer", &[]),
        ])),
    )?;
    repo.expect_errors(&["duplicate_catalog_directory"])?;
    repo.put(CATALOG, r#"{"schema_version":1,"schema_version":1}"#)?;
    repo.put(
        BASE,
        r#"{"schema_version":2,"name":"base","name":"repeat"}"#,
    )?;
    repo.put(
        "skills/helper/agent-skill.json",
        r#"{"name":"helper","name":"helper"}"#,
    )?;
    let report = repo.expect_errors(&["duplicate_json_key"])?;
    assert_eq!(
        report
            .errors
            .iter()
            .filter(|issue| issue.code == "duplicate_json_key")
            .count(),
        3
    );
    fs::remove_file(repo.root().join(CATALOG))?;
    repo.expect_errors(&["missing_catalog"])?;
    repo.put(BASE, r#"{"schema_version":2.0}"#)?;
    repo.expect_errors(&["invalid_context_schema"])?;
    repo.put(
        BASE,
        format!("{{\"a\":{}0{}}}", "[".repeat(65), "]".repeat(65)),
    )?;
    repo.expect_errors(&["json_depth_exceeded"])?;
    Ok(())
}

#[test]
fn checks_dependency_sources_pins_keys_and_directories() -> Result {
    let repo = Checkout::basic()?;
    repo.edit(ROOT, |raw| {
        set(
            raw,
            "/requires/contexts",
            "base",
            json!({"directory": "layers/base", "revision": "ignored"}),
        )?;
        set(
            raw,
            "/requires/contexts",
            "wrong-name",
            json!({"directory": "layers/base"}),
        )?;
        set(
            raw,
            "/requires/contexts",
            "missing",
            json!({"directory": "layers/missing"}),
        )?;
        set(
            raw,
            "/requires/contexts",
            "external",
            json!({"git":"https://other.example.invalid/profiles", "tag":"v1"}),
        )?;
        set(
            raw,
            "/requires/skills",
            "external",
            json!({"git":"git@EXAMPLE.invalid:profiles.git", "tag":"v1"}),
        )
    })?;
    repo.expect_errors(&[
        "same_repo_pin_forbidden",
        "non_portable_same_repo_dep",
        "dependency_name_mismatch",
        "missing_context_dependency",
    ])?;
    let repo = Checkout::basic()?;
    repo.edit(ROOT, |raw| {
        set(
            raw,
            "/requires/contexts",
            "base",
            json!({"directory":"../base"}),
        )
    })?;
    repo.expect_errors(&["missing_context_dependency"])?;
    let repo = Checkout::basic()?;
    repo.edit(ROOT, |raw| {
        set(
            raw,
            "/requires/skills",
            "helper",
            json!({"directory": "skills/helper", "tag": "v1"}),
        )
    })?;
    repo.put(
        "skills/helper/agent-skill.json",
        r#"{"schema_version":1,"name":"different"}"#,
    )?;
    repo.expect_errors(&["same_repo_pin_forbidden", "skill_name_mismatch"])?;
    Ok(())
}

#[test]
fn guards_cycles_and_checks_weight_diagnostics() -> Result {
    let repo = Checkout::basic()?;
    repo.edit(BASE, |raw| {
        set(
            raw,
            "",
            "requires",
            json!({"contexts": {"operator": {"directory": "roles/operator"}}}),
        )
    })?;
    repo.expect_errors(&["closure_cycle"])?;
    repo.edit(BASE, |raw| set(raw, "", "weights", json!({})))?;
    repo.expect_errors(&["non_root_weights"])?;

    for weight in [json!(-1), json!(2_147_483_648_u64), json!("1"), json!(1.0)] {
        let repo = Checkout::basic()?;
        repo.edit(ROOT, |raw| {
            set(raw, "/requires/contexts/base", "weight", weight)
        })?;
        repo.expect_errors(&["weight_invalid"])?;
    }
    for (weights, code) in [
        (json!({"base": 12, "BASE": 13}), "weights_duplicate"),
        (json!({"Operator": 3, "operator": 4}), "weights_duplicate"),
        (json!({"BASE": 13}), "weight_unknown"),
        (json!({"different": 12}), "weight_unknown"),
    ] {
        let repo = Checkout::basic()?;
        repo.edit(ROOT, |raw| set(raw, "", "weights", weights))?;
        repo.expect_errors(&[code])?;
    }
    let repo = Checkout::basic()?;
    repo.edit(BASE, |raw| set(raw, "", "name", json!("operator")))?;
    repo.expect_errors(&["duplicate_profile_name"])?;
    // Non-role orphan cycle (layers/a <-> layers/b with no role composing them) is still refused.
    let repo = Checkout::basic()?;
    repo.json(
        "layers/a/agent-context.json",
        &json!({"schema_version": 2, "name": "layer-a", "version": "1.0.0", "requires": {"contexts": {"layer-b": {"directory": "layers/b"}}}}),
    )?;
    repo.json(
        "layers/b/agent-context.json",
        &json!({"schema_version": 2, "name": "layer-b", "version": "1.0.0", "requires": {"contexts": {"layer-a": {"directory": "layers/a"}}}}),
    )?;
    repo.edit(CATALOG, |raw| {
        if let Some(arr) = raw.get_mut("profiles").and_then(Value::as_array_mut) {
            arr.push(entry("layers/a", "layer-a", "layer", &["layers/b"]));
            arr.push(entry("layers/b", "layer-b", "layer", &["layers/a"]));
        }
        Ok(())
    })?;
    repo.expect_errors(&["closure_cycle"])?;
    // Combined weight fault (root duplicate + transitive -1 edge) reports `weights_duplicate`
    // first, matching installer `profiles::weigh` precedence (P2 #2).
    let repo = Checkout::basic()?;
    repo.json(
        "layers/leaf/agent-context.json",
        &json!({"schema_version": 2, "name": "leaf", "version": "1.0.0", "context": {"modules": [{"path": "leaf.md"}]}}),
    )?;
    repo.put("layers/leaf/context/leaf.md", "leaf\n")?;
    repo.edit(BASE, |raw| {
        set(raw, "", "requires", json!({"contexts": {"leaf": {"directory": "layers/leaf", "weight": -1}}}))
    })?;
    repo.edit(ROOT, |raw| set(raw, "", "weights", json!({"base": 12})))?;
    repo.edit(CATALOG, |raw| {
        if let Some(arr) = raw.get_mut("profiles").and_then(Value::as_array_mut) {
            arr.push(entry("layers/leaf", "leaf", "layer", &[]));
            if let Some(base_entry) = arr.iter_mut().find(|e| e.get("directory") == Some(&json!("layers/base"))) {
                base_entry["composes"] = json!(["layers/leaf"]);
            }
        }
        Ok(())
    })?;
    let comb = repo.report()?;
    assert!(!comb.ok);
    assert!(
        comb.errors
            .iter()
            .any(|e| e.code == "weights_duplicate" && e.path == ROOT),
        "{:?}",
        comb.errors
    );
    // Combined transitive fault on one root (P2 #2): alphabetically earlier member `alpha` has
    // conflicting valid weights while later member `zeta` has an invalid weight -> root reports
    // `weight_conflict` first, matching installer `profiles::weigh` member-by-member order.
    let repo = Checkout::basic()?;
    for (dir, name) in [
        ("layers/alpha", "alpha"),
        ("layers/zeta", "zeta"),
        ("layers/p1", "p1"),
        ("layers/p2", "p2"),
    ] {
        repo.put(&format!("{dir}/context/{name}.md"), format!("{name}\n"))?;
    }
    repo.json("layers/alpha/agent-context.json", &json!({"schema_version": 2, "name": "alpha", "version": "1.0.0", "context": {"modules": [{"path": "alpha.md"}]}}))?;
    repo.json("layers/zeta/agent-context.json", &json!({"schema_version": 2, "name": "zeta", "version": "1.0.0", "context": {"modules": [{"path": "zeta.md"}]}}))?;
    repo.json("layers/p1/agent-context.json", &json!({"schema_version": 2, "name": "p1", "version": "1.0.0", "context": {"modules": [{"path": "p1.md"}]}, "requires": {"contexts": {"alpha": {"directory": "layers/alpha", "weight": 10}, "zeta": {"directory": "layers/zeta", "weight": -1}}}}))?;
    repo.json("layers/p2/agent-context.json", &json!({"schema_version": 2, "name": "p2", "version": "1.0.0", "context": {"modules": [{"path": "p2.md"}]}, "requires": {"contexts": {"alpha": {"directory": "layers/alpha", "weight": 20}}}}))?;
    repo.edit(ROOT, |raw| {
        set(raw, "/requires/contexts", "p1", json!({"directory": "layers/p1"}))?;
        set(raw, "/requires/contexts", "p2", json!({"directory": "layers/p2"}))
    })?;
    repo.edit(CATALOG, |raw| {
        if let Some(arr) = raw.get_mut("profiles").and_then(Value::as_array_mut) {
            arr.push(entry("layers/alpha", "alpha", "layer", &[]));
            arr.push(entry("layers/zeta", "zeta", "layer", &[]));
            arr.push(entry("layers/p1", "p1", "layer", &["layers/alpha", "layers/zeta"]));
            arr.push(entry("layers/p2", "p2", "layer", &["layers/alpha"]));
            if let Some(op) = arr.iter_mut().find(|e| e.get("directory") == Some(&json!("roles/operator"))) {
                op["composes"] = json!(["layers/base", "layers/p1", "layers/p2"]);
            }
        }
        Ok(())
    })?;
    let order = repo.report()?;
    assert!(!order.ok);
    assert!(
        order.errors.iter().any(|e| e.code == "weight_conflict" && e.path == ROOT),
        "expected root weight_conflict before later zeta weight_invalid, got {:?}",
        order.errors
    );
    assert!(
        !order.errors.iter().any(|e| e.code == "weight_invalid" && e.path == ROOT),
        "root must not skip earlier weight_conflict for later zeta weight_invalid: {:?}",
        order.errors
    );
    Ok(())
}

#[test]
fn root_weight_overrides_conflicting_transitive_weights() -> Result {
    let repo = Checkout::basic()?;
    for (dir, name, weight) in [("layers/one", "one", 4), ("layers/two", "two", 5)] {
        repo.json(
            &format!("{dir}/agent-context.json"),
            &json!({
                "schema_version": 2, "name": name, "version": "1.0.0",
                "requires": {"contexts": {"base": {"directory": "layers/base", "weight": weight}}}
            }),
        )?;
        repo.edit(ROOT, |raw| {
            set(raw, "/requires/contexts", name, json!({"directory": dir}))
        })?;
    }
    repo.json(
        CATALOG,
        &catalog(json!([
            entry("layers/base", "base", "layer", &[]),
            entry("layers/one", "one", "layer", &["layers/base"]),
            entry("layers/two", "two", "layer", &["layers/base"]),
            entry(
                "roles/operator",
                "operator",
                "role",
                &["layers/two", "layers/one", "layers/base"]
            )
        ])),
    )?;
    // Remove direct edge weight so only the two conflicting transitive weights (4, 5) remain.
    repo.edit(ROOT, |raw| {
        set(
            raw,
            "/requires/contexts",
            "base",
            json!({"directory": "layers/base"}),
        )
    })?;
    repo.expect_errors(&["weight_conflict"])?;

    // Explicit root `weights` map resolves the conflict deterministically.
    repo.edit(ROOT, |raw| set(raw, "", "weights", json!({"base": 12})))?;
    let report = repo.report()?;
    assert!(report.ok, "{:?}", report.errors);
    let role = report.roles.first().ok_or("missing role")?;

    // Declaring both a direct edge weight AND a `weights` entry for `base` refuses `weights_duplicate`
    // (1:1 parity with installer `profiles::weigh`).
    repo.edit(ROOT, |raw| {
        set(
            raw,
            "/requires/contexts",
            "base",
            json!({"directory": "layers/base", "weight": 12}),
        )
    })?;
    repo.expect_errors(&["weights_duplicate"])?;

    // Removing the `weights` map leaves the direct edge weight as root override with identical render.
    repo.edit(ROOT, |raw| {
        raw.as_object_mut().ok_or("root object")?.remove("weights");
        Ok(())
    })?;
    assert_eq!(
        repo.report()?
            .roles
            .first()
            .ok_or("role")?
            .rendered_40_bytes,
        role.rendered_40_bytes
    );
    Ok(())
}

#[test]
fn validates_skill_installer_parity_and_consumer_filters() -> Result {
    // Name-only SKILL.md (missing description) must fail quick_validate parity even with agent-skill.json.
    let repo = Checkout::basic()?;
    repo.put("skills/helper/SKILL.md", "---\nname: helper\n---\nGuide\n")?;
    repo.put(
        "skills/helper/agent-skill.json",
        r#"{"schema_version":1,"name":"helper"}"#,
    )?;
    repo.expect_errors(&["invalid_skill_frontmatter"])?;

    // Consumer-specific filter exclusion of SKILL.md must fail even when another consumer accepts the same skill.
    let repo = Checkout::basic()?;
    repo.edit(BASE, |raw| {
        set(
            raw,
            "",
            "requires",
            json!({"skills": {"helper": {"git": "self", "directory": "skills/helper", "exclude": ["SKILL.md"]}}}),
        )
    })?;
    repo.expect_errors(&["required_skill_file_missing"])?;

    // Simultaneous agent-skill.json + csk-skill.json must fail installer parity.
    let repo = Checkout::basic()?;
    repo.put("skills/helper/agent-skill.json", r#"{"schema_version":1,"name":"helper"}"#)?;
    repo.put("skills/helper/csk-skill.json", r#"{"schema_version":1,"name":"helper"}"#)?;
    repo.expect_errors(&["invalid_skill_manifest"])?;

    // Missing runtime_roots target must fail spec.bind parity.
    let repo = Checkout::basic()?;
    repo.put(
        "skills/helper/agent-skill.json",
        r#"{"schema_version":2,"name":"helper","runtime_roots":["missing-dir"]}"#,
    )?;
    repo.expect_errors(&["invalid_knob_value"])?;

    // Unreferenced malformed agent-skill.json must fail HW-VREPO-002 strict discovery.
    let repo = Checkout::basic()?;
    repo.put("skills/orphan/agent-skill.json", r#"{"schema_version":1,"schema_version":1}"#)?;
    repo.expect_errors(&["duplicate_json_key"])?;

    // Many broken relative links in SKILL.md deduplicate in place without unbounded diagnostics.
    let repo = Checkout::basic()?;
    let mut body = String::from("---\nname: helper\ndescription: many links\n---\n");
    for i in 0..800 {
        body.push_str(&format!("[b{i}](missing-{i}.md)\n"));
    }
    repo.put("skills/helper/SKILL.md", &body)?;
    let report = repo.report()?;
    assert!(report.ok, "{:?}", report.errors);
    assert_eq!(
        report.warnings.iter().filter(|w| w.code == "skill.broken_relative_reference").count(),
        1
    );

    // Warning flood (> 512 non-executable scripts) must NEVER drop a later error (P1 #9).
    let repo = Checkout::basic()?;
    for i in 0..520 {
        repo.put(&format!("skills/helper/scripts/a{i:03}.sh"), "echo hi\n")?;
    }
    repo.put("skills/helper/templates/zzz.md", "key: ghp_0123456789abcdef0123456789abcdef0123\n")?;
    repo.expect_errors(&["skill.secret_detected"])?;

    // Unnamed AND named agent-skill.json (matching requirement key `helper`) with folded YAML
    // SKILL.md frontmatter named `guide` are both admitted under key `helper` (exact installer
    // parity, P1 #7a), while primary agents/runtime.json raw `name` mismatch is refused.
    let repo = Checkout::basic()?;
    repo.put("skills/helper/agent-skill.json", r#"{"schema_version":1}"#)?;
    repo.put(
        "skills/helper/SKILL.md",
        "---\nname: >-\n  guide\ndescription: valid guide frontmatter\n---\nBody.\n",
    )?;
    assert!(repo.report()?.ok);
    let repo = Checkout::basic()?;
    repo.put("skills/helper/agent-skill.json", r#"{"schema_version":1,"name":"helper"}"#)?;
    repo.put(
        "skills/helper/SKILL.md",
        "---\nname: >-\n  guide\ndescription: valid guide frontmatter\n---\nBody.\n",
    )?;
    assert!(repo.report()?.ok);
    let repo = Checkout::basic()?;
    repo.put("skills/helper/agents/runtime.json", r#"{"name":"other","commands":{}}"#)?;
    repo.expect_errors(&["skill_name_mismatch"])?;

    // Two consumers in one closure selecting different files for the same skill refuse
    // `conflicting_skill` (installer parity, P1 #7b).
    let repo = Checkout::basic()?;
    repo.put("skills/helper/references/extra.txt", "optional\n")?;
    repo.edit(BASE, |raw| {
        set(
            raw,
            "",
            "requires",
            json!({"skills": {"helper": {"git": "self", "directory": "skills/helper", "exclude": ["references/extra.txt"]}}}),
        )
    })?;
    repo.expect_errors(&["conflicting_skill"])?;

    // External skill selector parity (P1 #7b): `1.x` vs `2.x` refuses `conflicting_skill`,
    // normalized `1.x` vs `1.X` succeeds, equivalent Git URL spellings (`tools` vs `tools.git`)
    // with `refs/tags/v1.0.0` succeed, and short `tag: "v1.0.0"` refuses `invalid_skill_selector`.
    let repo = Checkout::basic()?;
    repo.edit(ROOT, |raw| {
        set(
            raw,
            "/requires/skills",
            "external",
            json!({"git": "https://other.example.invalid/tools", "range": "1.x"}),
        )
    })?;
    repo.edit(BASE, |raw| {
        set(
            raw,
            "",
            "requires",
            json!({"skills": {"external": {"git": "https://other.example.invalid/tools", "range": "2.x"}}}),
        )
    })?;
    repo.expect_errors(&["conflicting_skill"])?;
    let repo = Checkout::basic()?;
    repo.edit(ROOT, |raw| {
        set(
            raw,
            "/requires/skills",
            "external",
            json!({"git": "https://other.example.invalid/tools", "range": "1.x"}),
        )
    })?;
    repo.edit(BASE, |raw| {
        set(
            raw,
            "",
            "requires",
            json!({"skills": {"external": {"git": "https://other.example.invalid/tools.git", "range": "1.X"}}}),
        )
    })?;
    let norm = repo.report()?;
    assert!(norm.ok, "{:?}", norm.errors);
    let repo = Checkout::basic()?;
    repo.edit(BASE, |raw| {
        set(
            raw,
            "",
            "requires",
            json!({"skills": {"external": {"git": "https://other.example.invalid/tools.git", "tag": "refs/tags/v1.0.0"}}}),
        )
    })?;
    let equiv = repo.report()?;
    assert!(equiv.ok, "{:?}", equiv.errors);
    for (a, b) in [
        (">=1.0.0 <2.0.0", "<2.0.0 >=1.0.0"),
        ("=1.2.3", ">=1.2.3 <=1.2.3"),
        ("1.x || 2.x", ">=1.0.0 <3.0.0"),
        (">1.2.3-alpha || >=1.2.3-alpha", ">=1.2.3-alpha"),
        (">=1.0.0-alpha || >=1.0.0", ">=1.0.0-alpha"),
        ("<0.0.0 || >=1.0.0", ">=1.0.0"),
        ("=18446744073709551615.0.0", ">=18446744073709551615.0.0 <=18446744073709551615.0.0"),
        ("=18446744073709551615.18446744073709551615.18446744073709551615", ">=18446744073709551615.18446744073709551615.18446744073709551615"),
    ] {
        let repo = Checkout::basic()?;
        repo.edit(ROOT, |raw| {
            set(raw, "/requires/skills", "external", json!({"git": "https://other.example.invalid/tools", "range": a}))
        })?;
        repo.edit(BASE, |raw| {
            set(raw, "", "requires", json!({"skills": {"external": {"git": "https://other.example.invalid/tools.git", "range": b}}}))
        })?;
        let eq = repo.report()?;
        assert!(eq.ok, "{a} vs {b}: {:?}", eq.errors);
    }
    // Prerelease eligibility & endpoint inclusivity differences must STILL refuse conflicting_skill.
    for (a, b) in [
        (">=1.2.3-alpha.1 <1.2.4", ">=1.2.3 <1.2.4"),
        (">1.2.3-alpha || >=1.2.3-alpha", ">1.2.3-alpha"),
    ] {
        let repo = Checkout::basic()?;
        repo.edit(ROOT, |raw| {
            set(raw, "/requires/skills", "external", json!({"git": "https://other.example.invalid/tools", "range": a}))
        })?;
        repo.edit(BASE, |raw| {
            set(raw, "", "requires", json!({"skills": {"external": {"git": "https://other.example.invalid/tools", "range": b}}}))
        })?;
        repo.expect_errors(&["conflicting_skill"])?;
    }
    for bad in [
        json!({"git": "https://other.example.invalid/tools", "tag": "v1.0.0"}),
        json!({"git": "https://other.example.invalid/tools", "tag": "refs/tags/v..1"}),
        json!({"git": "https://other.example.invalid/tools", "revision": "main"}),
    ] {
        let repo = Checkout::basic()?;
        repo.edit(ROOT, |raw| set(raw, "/requires/skills", "external", bad))?;
        repo.expect_errors(&["invalid_skill_selector"])?;
    }
    // Catalog between 1 MiB strict CCJ-1 limit and 8 MiB shell traversal cap reports
    // `provider_response_overflow` (governed by SPEC-027).
    let repo = Checkout::basic()?;
    repo.put(CATALOG, format!("{{\"pad\":\"{}\"}}", "a".repeat(1_100_000)))?;
    repo.expect_errors(&["provider_response_overflow"])?;
    Ok(())
}

#[test]
fn bounds_retained_diagnostics_and_rejects_bad_catalog_identity() -> Result {
    let repo = Checkout::basic()?;
    repo.edit(CATALOG, |raw| {
        set(raw, "", "repository", json!("not a valid source id"))
    })?;
    repo.expect_errors(&["invalid_catalog"])?;

    // > 512 distinct findings are bounded and marked with `diagnostics_truncated`.
    let repo = Checkout::basic()?;
    for i in 0..550 {
        repo.put(&format!("layers/base/junk-{i}.pyc"), "")?;
    }
    let report = repo.report()?;
    assert!(!report.ok);
    assert!(report.errors.len() <= 513);
    assert!(report.errors.iter().any(|e| e.code == "diagnostics_truncated"));
    Ok(())
}

#[test]
fn enforces_inclusive_targets_and_exclusive_hard_caps() -> Result {
    let repo = Checkout::basic()?;
    let baseline = repo.report()?;
    let role = baseline.roles.first().ok_or("role")?;
    let added = 3072 - role.rendered_40_bytes;
    repo.put(MODULE, format!("{}Main instructions.\n", "a".repeat(added)))?;
    repo.edit(CATALOG, |raw| {
        set(raw, "/profiles/0", "tier", json!("full"))?;
        set(
            raw,
            "/budgets",
            "antigravity_hard_cap_bytes",
            json!(3072 + 72),
        )
    })?;
    let result = repo.expect_errors(&["pin64_hard_cap_exceeded"])?;
    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
    repo.edit(CATALOG, |raw| {
        set(
            raw,
            "/budgets",
            "antigravity_hard_cap_bytes",
            json!(3072 + 73),
        )
    })?;
    assert!(repo.report()?.ok);
    repo.put(MODULE, format!("{}Main instructions.\n", "a".repeat(4097)))?;
    repo.expect_errors(&[
        "own_budget_exceeded",
        "pin40_target_exceeded",
        "pin40_hard_cap_exceeded",
        "pin64_hard_cap_exceeded",
    ])?;
    Ok(())
}

#[test]
fn scans_portability_rules_and_never_echoes_matched_secrets() -> Result {
    let repo = Checkout::basic()?;
    let fake = ["ghp", "_", &"A".repeat(40)].concat();
    repo.edit(CATALOG, |raw| {
        set(
            raw,
            "",
            "portability",
            json!({
                "forbidden_terms": ["fixture-cloud"],
                "forbidden_patterns": [{"pattern":"found-[0-9]+", "reason": fake}]
            }),
        )
    })?;
    assert!(repo.report()?.ok);
    repo.put(
        "README.md",
        ["Windows ", "Z:", "\\", "Users", "\\", "sample\n"].concat(),
    )?;
    repo.put("layers/base/README.md", "Nested check: fixture-cloud\n")?;
    repo.edit(CATALOG, |raw| {
        set(raw, "/profiles/0", "purpose", json!("found-42\u{200B}"))
    })?;
    repo.put(
        "roles/operator/context/settings.md",
        format!("Private marker: {fake}\n"),
    )?;
    repo.put(
        "skills/helper/SKILL.md",
        format!("---\nname: helper\n---\n{fake}\n"),
    )?;
    symlink("absent", repo.root().join(&fake))?;
    let report = repo.expect_errors(&[
        "portability_violation",
        "hidden_unicode",
        "secret_detected",
        "skill.secret_detected",
        "repo_symlink_forbidden",
    ])?;
    assert!(!serde_json::to_string(&report)?.contains(&fake));
    assert!(!report.human_summary().contains(&fake));
    assert!(report.errors.iter().any(|issue| issue.path == "README.md"));
    assert!(
        report
            .errors
            .iter()
            .any(|issue| issue.path == "layers/base/README.md")
    );
    Ok(())
}

/// Use the real workspace binary in the directory populated by the test lane.
fn binary() -> Result<PathBuf> {
    let runner = Path::new(env!("CARGO_BIN_EXE_curator-skill-runtime"));
    let binary = runner.with_file_name("curator");
    if binary.is_file() {
        Ok(binary)
    } else {
        Err("curator binary missing from workspace test lane".into())
    }
}

fn cli(repo: &Checkout, prefix: &[&str], flags: &[&str], with_home: bool) -> Result<Output> {
    let mut cmd = Command::new(binary()?);
    cmd.env_remove("HOME")
        .args(prefix)
        .args(["profile", "validate-repo"])
        .arg(repo.root())
        .args(flags);
    if with_home {
        cmd.env("HOME", repo.root().join("nonexistent-home"));
    }
    Ok(cmd.output()?)
}

#[test]
fn cli_contract_accepts_both_formats_without_home() -> Result {
    let repo = Checkout::basic()?;
    for (prefix, flags, with_home) in [
        (&[][..], &["--json"][..], false),
        (&["--json"][..], &[][..], true),
        (&["--format", "json"][..], &[][..], false),
    ] {
        let result = cli(&repo, prefix, flags, with_home)?;
        assert_eq!(result.status.code(), Some(0), "{:?}", result.stderr);
        let actual: Value = serde_json::from_slice(&result.stdout)?;
        assert_eq!(actual, serde_json::to_value(repo.report()?)?);
    }
    let human = cli(&repo, &["--format", "compact"], &[], false)?;
    assert_eq!(human.status.code(), Some(0));
    let text = String::from_utf8(human.stdout)?;
    assert!(text.contains("pin40=") && text.contains("pin64=") && text.contains("target<="));
    let help = cli(&repo, &[], &["--help"], false)?;
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8(help.stdout)?.contains("validate-repo <dir> [--json]"));

    repo.put("layers/junk.pyc", "")?;
    let findings = cli(&repo, &[], &["--json"], false)?;
    assert_eq!(findings.status.code(), Some(1));
    let actual: Value = serde_json::from_slice(&findings.stdout)?;
    assert_eq!(actual, serde_json::to_value(repo.report()?)?);
    Ok(())
}

#[test]
fn cli_contract_distinguishes_usage_and_unavailable() -> Result {
    let repo = Checkout::basic()?;
    let exe = binary()?;
    let absent_dir = Command::new(&exe)
        .env_remove("HOME")
        .args(["profile", "validate-repo"])
        .output()?;
    assert_eq!(absent_dir.status.code(), Some(2));
    for flags in [
        &["--json", "--json"][..],
        &["--bogus"][..],
        &["-x"][..],
        &["extra"][..],
    ] {
        assert_eq!(cli(&repo, &[], flags, false)?.status.code(), Some(2));
    }
    assert_eq!(
        cli(&repo, &["--json"], &["--json"], false)?.status.code(),
        Some(2)
    );
    let link = repo.root().join("symlink");
    symlink(repo.root(), &link)?;
    for path in [
        repo.root().join("absent"),
        repo.root().join(CATALOG),
        link.clone(),
        link.join(""),
        link.join("."),
    ] {
        let result = Command::new(&exe)
            .env_remove("HOME")
            .args(["profile", "validate-repo"])
            .arg(path)
            .arg("--json")
            .output()?;
        assert_eq!(result.status.code(), Some(3));
        let value: Value = serde_json::from_slice(&result.stderr)?;
        assert_eq!(
            value.pointer("/error/code"),
            Some(&json!("evidence_unavailable"))
        );
        assert_eq!(value.pointer("/error/verdict"), Some(&json!("Close")));
    }

    let blocked = Checkout::new()?;
    fs::set_permissions(blocked.root(), fs::Permissions::from_mode(0o000))?;
    let result = cli(&blocked, &[], &["--json"], false);
    fs::set_permissions(blocked.root(), fs::Permissions::from_mode(0o700))?;
    if !nix::unistd::Uid::effective().is_root() {
        assert_eq!(result?.status.code(), Some(3));
    }
    Ok(())
}

#[test]
fn cli_contract_validates_exits_traversal_and_home_free() -> Result {
    let repo = Checkout::basic()?;
    // Positive exit 0 without HOME in both text and JSON modes.
    let ok_json = cli(&repo, &[], &["--json"], false)?;
    assert_eq!(ok_json.status.code(), Some(0), "{:?}", ok_json.stderr);
    let ok_human = cli(&repo, &["--format", "compact"], &[], false)?;
    assert_eq!(ok_human.status.code(), Some(0));

    // Exit 2 usage error redacts secret-looking tokens passed as unknown flags.
    let secret_flag = "--ghp_0123456789abcdefghijklmnopqrstuvwxyz";
    let bad_flag = cli(&repo, &[], &[secret_flag], false)?;
    assert_eq!(bad_flag.status.code(), Some(2));
    let bad_stderr = String::from_utf8_lossy(&bad_flag.stderr);
    assert!(!bad_stderr.contains("ghp_0123456789"));

    // Exit 1 on symlink & stray bytecode under real descriptor-bound traversal.
    symlink(repo.root().join(MODULE), repo.root().join("layers/escape.md"))?;
    repo.put("layers/stray.pyc", "")?;
    let fail = cli(&repo, &[], &["--json"], false)?;
    assert_eq!(fail.status.code(), Some(1));
    let parsed: Value = serde_json::from_slice(&fail.stdout)?;
    let codes: std::collections::BTreeSet<&str> = parsed["errors"]
        .as_array()
        .ok_or("errors array")?
        .iter()
        .filter_map(|e| e["code"].as_str())
        .collect();
    assert!(codes.contains("repo_symlink_forbidden"));
    assert!(codes.contains("stray_artifact_forbidden"));

    // Exit 3 on missing root and symlink root.
    let exe = binary()?;
    let link = repo.root().join("root-link");
    symlink(repo.root(), &link)?;
    for path in [repo.root().join("does-not-exist"), link] {
        let res = Command::new(&exe)
            .env_remove("HOME")
            .args(["profile", "validate-repo"])
            .arg(path)
            .arg("--json")
            .output()?;
        assert_eq!(res.status.code(), Some(3));
    }
    Ok(())
}

#[test]
fn runtime_compaction_validate_repo_zero_byte_budget_and_refusals() -> Result {
    let repo = Checkout::basic()?;
    let base = repo.report()?;
    assert!(base.ok && base.errors.is_empty(), "{:?}", base.errors);
    let base_bytes = (base.roles[0].rendered_40_bytes, base.roles[0].rendered_64_bytes);

    repo.edit(ROOT, |v| {
        v.as_object_mut().ok_or("obj")?.insert("runtime".into(), json!({"compaction": "after_goal"}));
        Ok(())
    })?;
    let after = repo.report()?;
    assert!(after.ok && after.errors.is_empty(), "{:?}", after.errors);
    assert_eq!(
        (after.roles[0].rendered_40_bytes, after.roles[0].rendered_64_bytes),
        base_bytes,
        "runtime.compaction must add strictly 0 B to role prompt budgets"
    );

    // Invalid compaction enum & unknown field under runtime must fail repo validation.
    repo.edit(ROOT, |v| {
        v.as_object_mut().ok_or("obj")?.insert("runtime".into(), json!({"compaction": "after_turns"}));
        Ok(())
    })?;
    repo.expect_errors(&["invalid_knob_value"])?;
    repo.edit(ROOT, |v| {
        v.as_object_mut().ok_or("obj")?.insert("runtime".into(), json!({"compaction": "manual", "extra": 1}));
        Ok(())
    })?;
    repo.expect_errors(&["unknown_field"])?;
    Ok(())
}
