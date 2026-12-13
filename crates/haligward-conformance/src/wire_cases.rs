//! Replay of the pure wire-level cases: CCJ-1, closure order, locks, manifests,
//! skill guards and `.agent-environment` markers.
use crate::{
    loc, mock,
    outcome::{Expect, check_outcome, outcome},
    vectors::{ComposePackage, GuardFile, OrderMember, PrecedenceSpec, Presence, SourceParse},
};
use haligward_core as hc;
use haligward_wire::{
    WireError,
    context::{
        ContextLock, ContextManifest, ContextPackage, EnvMarker, FileSelection, LockMember,
        Precedence, QuickValidateExit, SkillFile, SkillFilter, SkillManifest,
        TransitiveSystemPolicy, check_system_modules, emitted_order, quick_validate,
        render_monolithic_for_harness, render_root_context_v2,
    },
    ident::{HarnessExt, SourceId},
    json_ccj,
    providers_wire::{SkillRuntimeCapabilities, SkillRuntimeExecRequest},
    skill::{ManifestSource, SkillInstallMode, SkillRuntimeSpec},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

fn bytes_of(value: &Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|e| format!("vector is not serialisable: {e}"))
}

pub fn ccj1(
    input: &str,
    require_canonical: bool,
    canonical: Option<&str>,
    expect: &Expect,
) -> Result<(), String> {
    let parsed = if require_canonical {
        json_ccj::require_canonical(input.as_bytes())
    } else {
        json_ccj::parse(input.as_bytes())
    };
    let result = parsed.and_then(|v| json_ccj::canonical(&v));
    check_outcome(&outcome(&result), expect)?;
    match (&result, canonical) {
        (Ok(bytes), Some(want)) if bytes.as_slice() != want.as_bytes() => Err(format!(
            "canonical bytes {:?} != pinned {:?}",
            String::from_utf8_lossy(bytes),
            want
        )),
        _ => Ok(()),
    }
}

fn lock_member(m: &OrderMember, weight: i64) -> LockMember {
    LockMember {
        kind: "context".into(),
        name: m.name.clone(),
        source: String::new(),
        directory: String::new(),
        version: "1.0.0".into(),
        commit: String::new(),
        state_sha256: String::new(),
        weight,
        required_by: m.required_by.clone(),
        overlay: false,
    }
}

fn names(order: &[LockMember]) -> Vec<String> {
    order.iter().map(|m| m.name.clone()).collect()
}

pub fn emitted(
    members: &[OrderMember],
    winner: &str,
    placement: &str,
    order: &[String],
    expect: &Expect,
) -> Result<(), String> {
    let rules = Precedence {
        winner: winner.into(),
        placement: placement.into(),
    }
    .rules();
    let (w, p) = match rules {
        Ok(pair) => pair,
        // An unknown precedence word is a legitimate refusal, not a malformed vector.
        Err(e) => {
            let refused: Result<(), WireError> = Err(e);
            return check_outcome(&outcome(&refused), expect);
        }
    };
    let real: Vec<LockMember> = members.iter().map(|m| lock_member(m, m.weight)).collect();
    let result = emitted_order(&real, w, p);
    check_outcome(&outcome(&result), expect)?;
    let Ok(out) = result else { return Ok(()) };
    if names(&out) != order {
        return Err(format!("order {:?} != pinned {:?}", names(&out), order));
    }
    // Independent oracle: with every weight equal the order is the pure Kahn order,
    // so each adjacent pair must satisfy the core comparator built on it.
    let flat: Vec<LockMember> = members.iter().map(|m| lock_member(m, 0)).collect();
    let topo =
        names(&emitted_order(&flat, w, p).map_err(|e| format!("topological probe: {}", e.code()))?);
    let weight_of: BTreeMap<&str, i64> = members
        .iter()
        .map(|m| (m.name.as_str(), m.weight))
        .collect();
    let index_of = |n: &str| {
        topo.iter()
            .position(|t| t == n)
            .and_then(|i| u32::try_from(i).ok())
    };
    for pair in out.windows(2) {
        let [a, b] = pair else { continue };
        let (Some(ta), Some(tb)) = (index_of(&a.name), index_of(&b.name)) else {
            return Err("member missing from topological probe".into());
        };
        let cmp = hc::compare_emitted_members(
            weight_of.get(a.name.as_str()).copied().unwrap_or_default(),
            ta,
            weight_of.get(b.name.as_str()).copied().unwrap_or_default(),
            tb,
            w,
            p,
        );
        if !matches!(cmp, hc::OrderCmp::Less) {
            return Err(format!(
                "core comparator disagrees on {} before {}",
                a.name, b.name
            ));
        }
    }
    Ok(())
}

pub fn lock_validate(lock: &Value, expect: &Expect) -> Result<(), String> {
    let result = ContextLock::parse(&bytes_of(lock)?);
    check_outcome(&outcome(&result), expect)
}

#[allow(clippy::too_many_arguments)]
pub fn lock_read(
    lock: &Value,
    schema: u16,
    canonical: &str,
    sha256: &str,
    emitted_names: &[String],
    header: Option<&str>,
    precedence: Option<&PrecedenceSpec>,
    upgrade: &Expect,
) -> Result<(), String> {
    check_outcome(
        &outcome(&hc::lock_schema_readable(schema)),
        &Expect::default(),
    )?;
    let parsed =
        ContextLock::parse(&bytes_of(lock)?).map_err(|e| format!("lock refused: {}", e.code()))?;
    if parsed.schema_version != schema {
        return Err(format!("schema {} != {}", parsed.schema_version, schema));
    }
    let bytes = parsed
        .canonical()
        .map_err(|e| format!("canonical: {}", e.code()))?;
    if bytes.as_slice() != canonical.as_bytes() {
        return Err(format!(
            "canonical bytes differ from pinned form: {}",
            String::from_utf8_lossy(&bytes)
        ));
    }
    let digest = hex::encode(Sha256::digest(canonical.as_bytes()));
    if digest != sha256 {
        return Err(format!(
            "pinned digest {sha256} != independent digest {digest}"
        ));
    }
    let lock_hash = parsed.hash().map_err(|e| format!("hash: {}", e.code()))?;
    if lock_hash != format!("sha256:{sha256}") {
        return Err(format!(
            "lock integrity digest {lock_hash} != sha256:{sha256}"
        ));
    }
    let prec = parsed.precedence.clone().unwrap_or_default();
    let (w, p) = prec.rules().map_err(|e| e.code().to_owned())?;
    let order = emitted_order(&parsed.members, w, p).map_err(|e| e.code().to_owned())?;
    if names(&order) != emitted_names {
        return Err(format!(
            "emitted order {:?} != pinned {:?}",
            names(&order),
            emitted_names
        ));
    }
    if let Some(want) = header {
        let precedence = precedence
            .map(|s| Precedence {
                winner: s.winner.clone(),
                placement: s.placement.clone(),
            })
            .unwrap_or(prec);
        let rendered = render_root_context_v2(&parsed, &lock_hash, &precedence)
            .map_err(|e| e.code().to_owned())?;
        if rendered != want {
            return Err(format!("root context header differs:\n{rendered}"));
        }
    }
    let upgraded = parsed.canonical_v6(Vec::new());
    check_outcome(&outcome(&upgraded), upgrade)?;
    if let Ok(bytes) = upgraded {
        let again = ContextLock::parse(&bytes).map_err(|e| e.code().to_owned())?;
        if again.schema_version != 6 || again.hash_version != Some(2) {
            return Err("writer did not emit the current schema".into());
        }
    }
    Ok(())
}

pub fn context_manifest(manifest: &Value, is_root: bool, expect: &Expect) -> Result<(), String> {
    let parsed = ContextManifest::parse(&bytes_of(manifest)?);
    let result = parsed.and_then(|m| {
        m.validate_root(is_root)?;
        Ok(m)
    });
    check_outcome(&outcome(&result), expect)?;
    // The core scalar rule must agree with the wire decision whenever the wire
    // layer got far enough to evaluate the rule at all.
    let declares = manifest.get("weights").is_some();
    let core_refuses = hc::check_non_root_weights(is_root, declares).is_err();
    let wire_refuses = matches!(&result, Err(WireError::NonRootWeightsForbidden));
    if (result.is_ok() || wire_refuses) && core_refuses != wire_refuses {
        return Err("core and wire disagree on non-root weights".into());
    }
    Ok(())
}

/// Inputs of one `compose_render` vector.
pub struct ComposeCase<'a> {
    pub lock: &'a Value,
    pub precedence: Option<&'a PrecedenceSpec>,
    pub harness: &'a str,
    pub policy: Option<&'a str>,
    pub packages: &'a BTreeMap<String, ComposePackage>,
}

type Composed = (Vec<(String, String)>, Option<Vec<u8>>);

fn compose(case: &ComposeCase<'_>) -> Result<Result<Composed, WireError>, String> {
    let policy = match case.policy {
        None | Some("drop") => TransitiveSystemPolicy::Drop,
        Some("error") => TransitiveSystemPolicy::Error,
        Some("allow") => TransitiveSystemPolicy::Allow,
        Some(other) => return Err(format!("unknown transitive_system_modules {other:?}")),
    };
    let lock = ContextLock::parse(&bytes_of(case.lock)?).map_err(|e| format!("lock refused: {}", e.code()))?;
    let hash = lock.hash().map_err(|e| format!("hash: {}", e.code()))?;
    let precedence = match case.precedence {
        Some(s) => Precedence { winner: s.winner.clone(), placement: s.placement.clone() },
        None => lock.precedence.clone().unwrap_or_default(),
    };
    let harness = hc::Harness::parse(case.harness).map_err(|e| format!("harness: {}", e.code()))?;
    let mut packages = BTreeMap::new();
    for (name, p) in case.packages {
        let built = ContextManifest::parse(&bytes_of(&p.manifest)?).and_then(|m| {
            ContextPackage::from_manifest(&m, |path| p.files.get(path).map(|t| t.clone().into_bytes()))
        });
        match built {
            Ok(pkg) => packages.insert(name.clone(), pkg),
            Err(e) => return Ok(Err(e)),
        };
    }
    Ok(check_system_modules(&lock, &precedence, harness, &packages, policy).and_then(|dropped| {
        Ok((dropped, render_monolithic_for_harness(&lock, &hash, &precedence, harness, &packages)?))
    }))
}

/// `HW-PARITY-002`: the rendered bytes, the "no document" case and the dropped system modules
/// equal the pinned Go oracle output; the pinned digest is re-derived from the pinned text.
pub fn compose_render(
    case: &ComposeCase<'_>,
    expected_text: &Presence<String>,
    expected_sha256: Option<&str>,
    dropped: &[(String, String)],
    expect: &Expect,
) -> Result<(), String> {
    let result = compose(case)?;
    check_outcome(&outcome(&result), expect)?;
    let Ok((got_dropped, document)) = result else { return Ok(()) };
    if got_dropped != dropped {
        return Err(format!("dropped {got_dropped:?} != pinned {dropped:?}"));
    }
    match (expected_text, &document) {
        (Presence::Omitted, _) => Err("admitting compose_render vector pins no expected_text".into()),
        (Presence::Null, None) => Ok(()),
        (Presence::Null, Some(_)) => Err("a document was rendered where none is pinned".into()),
        (Presence::Value(_), None) => Err("no document was rendered".into()),
        (Presence::Value(want), Some(got)) => {
            let digest = hex::encode(Sha256::digest(want.as_bytes()));
            if expected_sha256.is_some_and(|pinned| pinned != digest) {
                return Err(format!("pinned sha256 does not match the pinned text ({digest})"));
            }
            if got.as_slice() != want.as_bytes() {
                return Err(format!("rendered bytes differ:\n{}", String::from_utf8_lossy(got)));
            }
            Ok(())
        }
    }
}

pub fn skill_manifest(manifest: &Value, expect: &Expect) -> Result<(), String> {
    let result = SkillManifest::parse(&bytes_of(manifest)?);
    check_outcome(&outcome(&result), expect)
}

fn guard_bytes(file: &GuardFile) -> Vec<u8> {
    let mut text = file.parts.concat();
    if let Some(r) = &file.repeat {
        text.push_str(&r.unit.repeat(r.count));
    }
    text.into_bytes()
}

pub fn skill_guard(files: &[GuardFile], issues: &[String], expect: &Expect) -> Result<(), String> {
    let map: BTreeMap<String, SkillFile> = files
        .iter()
        .map(|f| {
            (
                f.path.clone(),
                SkillFile {
                    bytes: guard_bytes(f),
                    executable: f.executable,
                    symlink: false,
                },
            )
        })
        .collect();
    let result = SkillFilter::default().check(&map);
    check_outcome(&outcome(&result), expect)?;
    if let Ok(found) = result {
        let mut got: Vec<String> = found.iter().map(|i| i.code.to_owned()).collect();
        let mut want = issues.to_vec();
        got.sort();
        want.sort();
        if got != want {
            return Err(format!("guard issues {got:?} != pinned {want:?}"));
        }
    }
    Ok(())
}

pub fn quick_validate_case(parts: &[String], valid: bool) -> Result<(), String> {
    let exit = quick_validate(parts.concat().as_bytes());
    let want = if valid {
        QuickValidateExit::Valid
    } else {
        QuickValidateExit::Invalid
    };
    if exit == want {
        Ok(())
    } else {
        Err(format!("quick-validate exit {exit:?}, wanted {want:?}"))
    }
}

pub fn marker_read(
    marker: &Value,
    version: u16,
    readable: &Expect,
    upgrade: &Expect,
    parse: &Expect,
) -> Result<(), String> {
    check_outcome(&outcome(&hc::marker_schema_readable(version)), readable)?;
    let parsed = EnvMarker::parse(&bytes_of(marker)?);
    check_outcome(&outcome(&parsed), parse)?;
    let Ok(parsed) = parsed else { return Ok(()) };
    let written = parsed.write_v4();
    check_outcome(&outcome(&written), upgrade)?;
    if let Ok(bytes) = written {
        let again = EnvMarker::parse(&bytes).map_err(|e| e.code().to_owned())?;
        let keys: BTreeSet<_> = again
            .raw()
            .as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default();
        let current = again.raw().get("version").and_then(Value::as_u64) == Some(4)
            && again.raw().get("hash_version").and_then(Value::as_u64) == Some(2);
        if !current || !keys.contains("surfaces") {
            return Err("writer did not emit the current marker schema".into());
        }
    }
    Ok(())
}

/// `B15`: `SourceId` parsing is pure. The crates that own it name no forbidden build
/// subsystem in their manifests or sources, and the parse itself behaves as pinned.
pub fn import_boundary(
    root: &std::path::Path,
    crates: &[String],
    forbidden: &[String],
    sources: &[SourceParse],
    refused: &[String],
) -> Result<(), String> {
    if crates.is_empty() || forbidden.is_empty() {
        return Err("import boundary vector needs crates and forbidden families".into());
    }
    let stems: Vec<&str> = forbidden.iter().map(String::as_str).collect();
    // Detector control: a planted family member must be reported for every stem, and an
    // unrelated identifier must not be.
    for stem in &stems {
        for planted in [
            format!("{stem}_adapter"),
            format!("My{}", stem.to_ascii_uppercase()),
        ] {
            if !loc::family_hit(&planted, &stems) {
                return Err(format!("import detector missed planted {planted:?}"));
            }
        }
    }
    if loc::family_hit("source_id_parse", &stems) {
        return Err("import detector flags an unrelated identifier".into());
    }
    for krate in crates {
        loc::import_boundary(root, krate, &stems)?;
    }
    for case in sources {
        let id =
            SourceId::parse(&case.input).map_err(|e| format!("{:?}: {}", case.input, e.code()))?;
        if id.as_str() != case.canonical {
            return Err(format!(
                "{:?} parsed to {:?}, pinned {:?}",
                case.input,
                id.as_str(),
                case.canonical
            ));
        }
    }
    for input in refused {
        if SourceId::parse(input).is_ok() {
            return Err(format!("{input:?} must be refused"));
        }
    }
    Ok(())
}

/// A `SPEC-023` wire op replayed through a `core` vector: the outer `Err` is a malformed
/// vector, the inner `Err` is the wire layer's own refusal.
pub type WireOp = Result<Result<Value, WireError>, String>;

fn arg<'a>(args: &'a Value, key: &str) -> Result<&'a Value, String> {
    args.get(key)
        .ok_or_else(|| format!("missing argument {key:?}"))
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    arg(args, key)?
        .as_str()
        .ok_or_else(|| format!("argument {key:?} is not a string"))
}

fn arg_list<'a>(args: &'a Value, key: &str) -> Result<Vec<&'a str>, String> {
    arg(args, key)?
        .as_array()
        .ok_or_else(|| format!("argument {key:?} is not an array"))?
        .iter()
        .map(|v| {
            v.as_str()
                .ok_or_else(|| format!("{key:?} holds a non-string"))
        })
        .collect()
}

/// `{source, manifest}` through the real `SkillRuntimeSpec` reader.
fn parse_spec(args: &Value) -> Result<Result<SkillRuntimeSpec, WireError>, String> {
    let id = arg_str(args, "source")?;
    let source =
        ManifestSource::parse(id).map_err(|_| format!("unknown manifest source {id:?}"))?;
    Ok(SkillRuntimeSpec::parse(
        source,
        &bytes_of(arg(args, "manifest")?)?,
    ))
}

/// `tree`: the pinned file paths of the skill (contents are irrelevant to binding and selection).
fn tree(args: &Value) -> Result<BTreeMap<String, SkillFile>, String> {
    let file = || SkillFile {
        bytes: b"example\n".to_vec(),
        executable: false,
        symlink: false,
    };
    Ok(arg_list(args, "tree")?
        .into_iter()
        .map(|p| (p.to_owned(), file()))
        .collect())
}

/// `HW-SKILL-001` / `HW-SKILL-002`: one legacy manifest normalized into its canonical inert summary
/// (`schema`, `source`, `name`, the `withheld` set, sorted `skill_commands` for the consumer
/// `mode`, default `full`). With `tree`, the declaration is also bound to the pinned files.
pub fn skill_runtime_spec(args: &Value) -> WireOp {
    let spec = match parse_spec(args)? {
        Ok(spec) => spec,
        Err(e) => return Ok(Err(e)),
    };
    if args.get("tree").is_some()
        && let Err(e) = spec.bind(&tree(args)?)
    {
        return Ok(Err(e));
    }
    let mode = match args.get("mode") {
        None => SkillInstallMode::Full,
        Some(m) => m
            .as_str()
            .and_then(|m| SkillInstallMode::parse(m).ok())
            .ok_or_else(|| format!("unknown install mode {m}"))?,
    };
    let name = spec.name.as_ref().map(|n| n.as_str().to_owned());
    let diags = spec.command_diags(name.as_deref().unwrap_or("skill"), mode);
    // `withheld` is a set; the summary reports it sorted whatever order the reader kept.
    let withheld: BTreeSet<&str> = spec.withheld.iter().map(|w| w.as_str()).collect();
    Ok(Ok(json!({
        "schema": spec.schema,
        "source": spec.source.id(),
        "name": name,
        "withheld": withheld,
        "skill_commands": serde_json::to_value(diags).map_err(|e| e.to_string())?,
    })))
}

/// `HW-SKILL-004`: the files `SkillFilter::select` materializes from `tree` when the producer
/// selection is the manifest's own and the consumer selection is `consumer`; the spec's
/// withheld roots are hard exclusions no include can resurrect.
pub fn skill_select(args: &Value) -> WireOp {
    let spec = match parse_spec(args)? {
        Ok(spec) => spec,
        Err(e) => return Ok(Err(e)),
    };
    let consumer: FileSelection = match args.get("consumer") {
        None => FileSelection::default(),
        Some(c) => serde_json::from_value(c.clone()).map_err(|e| format!("consumer: {e}"))?,
    };
    let filter = SkillFilter {
        producer: spec.files.clone(),
        consumer,
        withheld: spec
            .withheld
            .iter()
            .map(|w| w.as_str().to_owned())
            .collect(),
    };
    Ok(filter.select(&tree(args)?).map(|selected| json!(selected)))
}

fn ccj_digest(value: &Value) -> Result<String, String> {
    let bytes = json_ccj::canonical(value).map_err(|e| format!("canonical: {}", e.code()))?;
    Ok(format!("sha256:{}", hex::encode(Sha256::digest(&bytes))))
}

/// `HW-SKILL-005`: a schema-6 lock whose single skill member carries `declaration` (read from
/// `declaration_path`) and, when given, `allow_exec`. The integrity digests are computed here,
/// independently of the reader; `tamper: true` pins a wrong manifest digest as a control.
pub fn skill_lock(args: &Value) -> WireOp {
    let declaration = arg(args, "declaration")?.clone();
    let (source, commit) = ("github.com/example-org/skills", "1".repeat(40));
    let mut manifest = json!({
        "schema": "curator.skill-integrity/1", "name": "tool", "source": source,
        "commit": commit, "state_sha256": "", "directory": "skills/tool",
        "manifest_kind": "skill", "declaration_path": arg_str(args, "declaration_path")?,
        "declaration_sha256": ccj_digest(&declaration)?, "declaration": declaration,
        "hash_version": 2, "content_sha256": format!("sha256:{}", "a".repeat(64)),
        "files": [{"path": "SKILL.md", "size": 8, "executable": false,
                   "sha256": format!("sha256:{}", "b".repeat(64))}],
    });
    if let Some(allow) = args.get("allow_exec")
        && let Some(object) = manifest.as_object_mut()
    {
        object.insert("allow_exec".into(), allow.clone());
    }
    let tamper = args.get("tamper").and_then(Value::as_bool).unwrap_or(false);
    let manifest_sha256 = if tamper {
        format!("sha256:{}", "c".repeat(64))
    } else {
        ccj_digest(&manifest)?
    };
    let lock = json!({
        "schema_version": 6, "hash_version": 2, "root": "root-ctx",
        "members": [
            {"kind": "context", "name": "root-ctx", "source": source, "commit": commit,
             "directory": "contexts/root-ctx", "version": "1.0.0", "weight": 0,
             "required_by": [], "overlay": false},
            {"kind": "skill", "name": "tool", "source": source, "commit": commit,
             "directory": "skills/tool", "weight": 0, "required_by": ["root-ctx"],
             "overlay": false}
        ],
        "precedence": {"winner": "higher-weight", "placement": "winner-last"},
        "codex_settings": {}, "codex_settings_contributions": [],
        "skill_integrity": [{"manifest": manifest, "manifest_sha256": manifest_sha256}],
    });
    Ok(ContextLock::parse(&bytes_of(&lock)?).map(|_| Value::Null))
}

/// `HW-PROV-012`: a full `skill-runtime/v1` request in `mode`, decoded by the same reader the
/// runner uses; an admitted mode returns the single core support bit it requires.
pub fn skill_mode(mode: &str) -> WireOp {
    let mut request = serde_json::to_value(mock::skill_request("script-worker-v1")?)
        .map_err(|e| e.to_string())?;
    request
        .as_object_mut()
        .ok_or("request is not an object")?
        .insert("mode".into(), json!(mode));
    let decoded: SkillRuntimeExecRequest = match json_ccj::decode(&bytes_of(&request)?) {
        Ok(decoded) => decoded,
        Err(e) => return Ok(Err(e)),
    };
    let core = decoded.mode.to_core();
    let bits: Vec<u32> = [0x1, 0x2, 0x4]
        .into_iter()
        .filter(|bit| {
            hc::evaluate_skill_admission(core, hc::ObservationKind::Present, *bit, true).is_ok()
        })
        .collect();
    match bits.as_slice() {
        [bit] => Ok(Ok(json!(bit))),
        other => Err(format!(
            "{mode} maps to support bits {other:?}, wanted exactly one"
        )),
    }
}

/// `HW-PROV-012` / `HW-CORE-012`: a provider `capabilities` reply decoded and reduced to the
/// advertised support mask and the enforceable capability mask.
pub fn skill_advertised(args: &Value) -> WireOp {
    let caps = mock::skill_caps(
        &arg_list(args, "policies")?,
        &arg_list(args, "drivers")?,
        &arg_list(args, "enforces")?,
    );
    let decoded: SkillRuntimeCapabilities = match json_ccj::decode(&bytes_of(&caps)?) {
        Ok(decoded) => decoded,
        Err(e) => return Ok(Err(e)),
    };
    Ok(decoded
        .advertised_mask()
        .map(haligward_core::skill_support_mask_bits)
        .map(|adv| json!({"advertised": adv, "enforceable": decoded.enforceable_mask()})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{paths, vectors::{Case, load_suite}};

    // Claim: the compose_render checker passes the pinned d617 vector and fails each planted
    // violation with its own reason: one changed byte, a wrong digest, a wrong dropped list, an
    // omitted or null expectation for a written document, and a wrong verdict.
    #[test]
    fn compose_render_checker_detects_planted_violations() -> Result<(), String> {
        let suite = load_suite(&paths::vectors_dir().join("d617-meta-keeper.json")).map_err(|e| format!("{e:#}"))?;
        let found = suite.vectors.iter().find_map(|v| match &v.case {
            Case::ComposeRender { lock, precedence, harness, transitive_system_modules, packages, expected_text: Presence::Value(text), expected_sha256, dropped, expect } if !dropped.is_empty() => {
                Some((ComposeCase { lock, precedence: precedence.as_ref(), harness, policy: transitive_system_modules.as_deref(), packages }, text, expected_sha256, dropped, expect))
            }
            _ => None,
        });
        let (case, text, sha, dropped, expect) = found.ok_or("no admitting compose_render vector with dropped modules")?;
        compose_render(&case, &Presence::Value(text.clone()), sha.as_deref(), dropped, expect)?;
        let fails = |text: Presence<String>, sha: Option<&str>, dropped: &[(String, String)], expect: &Expect, why: &str| {
            match compose_render(&case, &text, sha, dropped, expect) {
                Err(e) if e.contains(why) => Ok(()),
                other => Err(format!("planted violation {why:?} not detected: {other:?}")),
            }
        };
        fails(Presence::Value(format!("{text} ")), None, dropped, expect, "rendered bytes differ")?;
        fails(Presence::Value(text.clone()), Some(&"0".repeat(64)), dropped, expect, "pinned sha256")?;
        fails(Presence::Value(text.clone()), None, &[], expect, "dropped")?;
        fails(Presence::Omitted, None, dropped, expect, "pins no expected_text")?;
        fails(Presence::Null, None, dropped, expect, "none is pinned")?;
        let refuse = Expect { verdict: "Refuse".into(), code: Some("invalid_knob_value".into()), value: None };
        fails(Presence::Value(text.clone()), None, dropped, &refuse, "expected Refuse")
    }
}
