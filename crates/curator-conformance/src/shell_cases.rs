//! Replay of the shell-level cases: scripted `AgentApi` sessions, dry-run parity,
//! cache keys, managed homes and read-modify-write atomicity.
use crate::{
    outcome::{Expect, check_outcome, outcome},
    sandbox::{Sandbox, options, temp_dir},
    vectors::{ParityCommand, Presence, Step},
};
use curator_core::{HARNESS_ALL_MASK, Harness};
use curator_shell::{
    config_store::{ConfigOp, ConfigPaths, ConfigStore},
    fs_safe, gitops, homes,
    providers::ProviderRunner,
};
use curator_wire::{
    context::ContextLock,
    ident::{HarnessExt, SourceId, repo_cache_key},
    knob::{parse_knob_string, parse_knob_value},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

/// One filesystem entry as a step sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    File(Vec<u8>),
    Dir,
    Link(PathBuf),
}

pub type Tree = BTreeMap<PathBuf, Entry>;

/// Byte-exact picture of everything below `root`; symlinks are recorded, not followed.
pub fn snapshot(root: &Path) -> Result<Tree, String> {
    fn walk(dir: &Path, out: &mut Tree) -> Result<(), String> {
        let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let path = entry.map_err(|e| e.to_string())?.path();
            let meta =
                fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).map_err(|e| e.to_string())?;
                out.insert(path, Entry::Link(target));
            } else if meta.is_dir() {
                out.insert(path.clone(), Entry::Dir);
                walk(&path, out)?;
            } else {
                let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                out.insert(path, Entry::File(bytes));
            }
        }
        Ok(())
    }
    let mut out = Tree::new();
    walk(root, &mut out)?;
    Ok(out)
}

/// First difference between two snapshots, rendered relative to `root`.
pub fn tree_diff(root: &Path, before: &Tree, after: &Tree) -> Option<String> {
    let rel = |p: &Path| p.strip_prefix(root).unwrap_or(p).display().to_string();
    for (path, old) in before {
        match after.get(path) {
            None => return Some(format!("{} was removed", rel(path))),
            Some(new) if new != old => return Some(format!("{} bytes changed", rel(path))),
            Some(_) => {}
        }
    }
    after
        .keys()
        .find(|p| !before.contains_key(*p))
        .map(|p| format!("{} was created", rel(p)))
}

fn pointer_checks(
    label: &str,
    doc: &Value,
    expected: &BTreeMap<String, Value>,
) -> Result<(), String> {
    for (ptr, want) in expected {
        let got = doc.pointer(ptr);
        if got != Some(want) {
            return Err(format!("{label} {ptr}: expected {want}, observed {got:?}"));
        }
    }
    Ok(())
}

fn check_source(loaded_source: Option<&Path>, expected: &Presence<String>) -> Result<(), String> {
    match expected {
        Presence::Omitted => Ok(()),
        Presence::Null => match loaded_source {
            None => Ok(()),
            Some(p) => Err(format!(
                "no config source was expected, {} was selected",
                p.display()
            )),
        },
        Presence::Value(suffix) => {
            if loaded_source.is_some_and(|p| p.ends_with(suffix)) {
                Ok(())
            } else {
                Err(format!(
                    "config source {loaded_source:?} does not end with {suffix}"
                ))
            }
        }
    }
}

/// Where the next edit lands: the selected source, otherwise the default destination.
fn destination(sb: &Sandbox) -> PathBuf {
    sb.store
        .load_effective()
        .ok()
        .and_then(|loaded| loaded.source_path().map(Path::to_path_buf))
        .unwrap_or_else(|| sb.store.paths.write_path())
}

fn run_step(sb: &Sandbox, step: &Step) -> Result<(), String> {
    let root = sb.temp.path();
    let before = snapshot(root)?;
    let mut result: Option<Value> = None;
    let dsl = step.mutate.as_ref().or(step.query.as_ref());
    if let Some(dsl) = dsl {
        let api = sb.api();
        let opts = options(step.dry_run, step.confirm);
        let r = if step.mutate.is_some() {
            api.mutate(dsl, opts)
        } else {
            api.query(dsl, opts)
        };
        check_outcome(&outcome(&r), &step.expect).map_err(|e| format!("`{dsl}`: {e}"))?;
        result = r.ok();
    }
    if !step.json.is_empty() {
        let doc = result
            .as_ref()
            .ok_or("json checks need an admitted result")?;
        pointer_checks("result", doc, &step.json)?;
    }
    let wants_state = !step.user.is_empty()
        || !step.user_absent.is_empty()
        || !step.effective.is_empty()
        || step.source != Presence::Omitted;
    if wants_state {
        let loaded = sb
            .store
            .load_effective()
            .map_err(|e| format!("reload: {}", e.code()))?;
        pointer_checks("user", loaded.user_raw(), &step.user)?;
        pointer_checks("effective", loaded.effective().raw(), &step.effective)?;
        for ptr in &step.user_absent {
            if loaded.user_raw().pointer(ptr).is_some() {
                return Err(format!("user {ptr} must be absent"));
            }
        }
        check_source(loaded.source_path(), &step.source)?;
    }
    for rel in &step.unchanged {
        let want = sb
            .seeded()
            .get(rel)
            .ok_or_else(|| format!("{rel} was not seeded"))?;
        let now = fs::read(root.join(rel)).map_err(|e| format!("{rel}: {e}"))?;
        if &now != want {
            return Err(format!("{rel} was modified"));
        }
    }
    for rel in &step.absent {
        if fs::symlink_metadata(root.join(rel)).is_ok() {
            return Err(format!("{rel} must not exist"));
        }
    }
    let after = snapshot(root)?;
    // Only an admitted, durable mutation may touch the filesystem. A refused edit, a
    // dry run and a query must leave every byte and every entry exactly as it was.
    let durable = step.mutate.is_some() && !step.dry_run && step.expect.verdict == "Admit";
    if dsl.is_some()
        && !durable
        && let Some(diff) = tree_diff(root, &before, &after)
    {
        return Err(format!("a non-durable step touched the filesystem: {diff}"));
    }
    if let Some(written) = step.written {
        let dest = destination(sb);
        let changed = before.get(&dest) != after.get(&dest);
        match (written, after.get(&dest)) {
            (true, Some(Entry::File(bytes))) if changed => {
                curator_wire::config::MachineConfig::parse(bytes)
                    .map_err(|e| format!("persisted candidate is unreadable: {}", e.code()))?;
            }
            (true, _) => {
                return Err(format!(
                    "{} did not receive the accepted edit",
                    dest.strip_prefix(root).unwrap_or(&dest).display()
                ));
            }
            (false, _) if changed => {
                return Err(format!(
                    "{} changed although no write was expected",
                    dest.strip_prefix(root).unwrap_or(&dest).display()
                ));
            }
            (false, _) => {}
        }
    }
    Ok(())
}

pub fn agent_script(
    files: &BTreeMap<String, Value>,
    config_path: Option<&str>,
    steps: &[Step],
) -> Result<(), String> {
    let sb = Sandbox::with_config_path(files, config_path)?;
    for (i, step) in steps.iter().enumerate() {
        run_step(&sb, step).map_err(|e| format!("step {}: {e}", i + 1))?;
    }
    Ok(())
}

/// `HW-KNOB-004`: dry run and apply run the same pipeline and differ only in the write.
pub fn dry_run_parity(
    files: &BTreeMap<String, Value>,
    commands: &[ParityCommand],
) -> Result<(), String> {
    for cmd in commands {
        let (dry_box, apply_box) = (Sandbox::new(files)?, Sandbox::new(files)?);
        let had_destination = dry_box.store.paths.write_path().exists();
        let dry = dry_box.api().mutate(&cmd.dsl, options(true, true));
        let apply = apply_box.api().mutate(&cmd.dsl, options(false, true));
        check_outcome(&outcome(&dry), &cmd.expect)
            .map_err(|e| format!("dry-run `{}`: {e}", cmd.dsl))?;
        check_outcome(&outcome(&apply), &cmd.expect)
            .map_err(|e| format!("apply `{}`: {e}", cmd.dsl))?;
        dry_box.seed_intact()?;
        if dry_box.store.paths.write_path().exists() != had_destination {
            return Err(format!(
                "dry-run `{}` changed the write destination",
                cmd.dsl
            ));
        }
        match (&dry, &apply) {
            (Ok(d), Ok(a)) => {
                if d.get("config") != a.get("config") {
                    return Err(format!(
                        "dry-run result differs from apply for `{}`",
                        cmd.dsl
                    ));
                }
                if !apply_box.store.paths.write_path().exists() {
                    return Err(format!(
                        "apply `{}` wrote nothing (no positive control)",
                        cmd.dsl
                    ));
                }
            }
            _ => {
                if apply_box.store.paths.write_path().exists() != had_destination {
                    return Err(format!("refused apply `{}` left a partial write", cmd.dsl));
                }
            }
        }
    }
    Ok(())
}

/// `HW-KNOB-010` / `B13`: domain-separated hashed cache keys.
pub fn cache_keys(a: &str, b: &str) -> Result<(), String> {
    let (ida, idb) = (
        SourceId::parse(a).map_err(|e| e.code().to_owned())?,
        SourceId::parse(b).map_err(|e| e.code().to_owned())?,
    );
    let (ka, kb) = (repo_cache_key(&ida), repo_cache_key(&idb));
    let independent = hex::encode(Sha256::digest(
        format!("hw-repo-cache-v1:{}", ida.as_str()).as_bytes(),
    ));
    if ka != independent {
        return Err(format!(
            "cache key {ka} is not SHA-256(hw-repo-cache-v1:<id>) = {independent}"
        ));
    }
    let home = Path::new("/example-home");
    let (da, db) = (
        gitops::repo_cache_dir(home, &ida),
        gitops::repo_cache_dir(home, &idb),
    );
    if da != home.join("repos").join(&ka) {
        return Err("cache directory is not keyed by the hashed identity".into());
    }
    match (ida == idb, ka == kb, da == db) {
        (true, true, true) | (false, false, false) => Ok(()),
        _ => Err(format!("cache identity relation broken for {a} vs {b}")),
    }
}

fn catalog_lock() -> Result<ContextLock, String> {
    let lock = json!({"schema_version":6,"hash_version":2,"root":"root","members":[{"kind":"context","name":"root","version":"1.0.0","state_sha256":"a".repeat(64),"weight":0,"overlay":false,"required_by":[]}],"precedence":{"winner":"higher-weight","placement":"winner-last"},"codex_settings":{},"codex_settings_contributions":[],"skill_integrity":[]});
    let bytes = serde_json::to_vec(&lock).map_err(|e| e.to_string())?;
    ContextLock::parse(&bytes).map_err(|e| e.code().to_owned())
}

/// `HW-CORE-005`: disabled harnesses get zero filesystem effect.
pub fn managed_homes(
    mask: u32,
    present: &[String],
    absent: &[String],
    expect: &Expect,
) -> Result<(), String> {
    let temp = temp_dir()?;
    let env_root = temp.path().join("environments/example");
    let lock = catalog_lock()?;
    let result = homes::materialize_managed_homes(
        &env_root,
        "example",
        &lock,
        b"root context\n",
        &BTreeMap::new(),
        mask,
        &BTreeMap::new(),
    );
    check_outcome(&outcome(&result), expect)?;
    for name in present {
        Harness::parse(name).map_err(|e| e.code().to_owned())?;
        if !env_root
            .join(name)
            .join(".agent-environment.json")
            .is_file()
        {
            return Err(format!("enabled harness {name} has no managed home"));
        }
    }
    for name in absent {
        if env_root.join(name).exists() {
            return Err(format!("disabled harness {name} was touched"));
        }
    }
    let created: Vec<String> = match fs::read_dir(&env_root) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    };
    let mut want = present.to_vec();
    want.sort();
    let mut got = created;
    got.sort();
    if got != want {
        return Err(format!(
            "environment root holds {got:?}, expected exactly {want:?}"
        ));
    }
    if mask & !HARNESS_ALL_MASK == 0 && result.is_err() {
        return Err("an in-catalog mask must materialise".into());
    }
    Ok(())
}

fn fresh_store(files: &BTreeMap<String, Value>) -> Result<Sandbox, String> {
    Sandbox::new(files)
}

fn set_env(store: &ConfigStore, knob: &str, value: Value) -> Result<(), String> {
    let address = parse_knob_string(knob).map_err(|e| e.code().to_owned())?;
    let value = parse_knob_value(&address, value).map_err(|e| e.code().to_owned())?;
    store
        .apply_edit(ConfigOp::SetEnv(address, value), false)
        .map(|_| ())
        .map_err(|e| e.code().to_owned())
}

fn base_config(version: u16) -> Value {
    json!({"schema_version":version,"skills_root":"/tmp/example-skills","projects":{}})
}

fn expect_code<T: std::fmt::Debug, E: crate::outcome::Coded>(
    r: Result<T, E>,
    verdict: &str,
    code: &str,
) -> Result<(), String> {
    check_outcome(
        &outcome(&r),
        &Expect {
            verdict: verdict.into(),
            code: Some(code.into()),
            value: None,
        },
    )
}

/// Replaces the file at a path with the given bytes.
pub type Writer = dyn Fn(&Path, &[u8]) -> Result<(), String> + Sync;

/// Replaces one file many times while a second thread keeps reading it. A writer that
/// unlinks the old file before the new one is in place exposes a missing entry; one
/// that writes in place exposes partial bytes. Either is reported.
pub fn observe_replace(write: &Writer, rounds: usize) -> Result<(), String> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let temp = temp_dir()?;
    let path = temp.path().join("state");
    let payloads = [vec![b'a'; 4096], vec![b'b'; 4096]];
    let first = payloads.first().ok_or("payloads")?;
    write(&path, first)?;
    let (stop, reads) = (AtomicBool::new(false), AtomicUsize::new(0));
    let observed: Result<(), String> = std::thread::scope(|scope| {
        let watcher = scope.spawn(|| -> Result<(), String> {
            while !stop.load(Ordering::Acquire) {
                match fs::read(&path) {
                    Ok(bytes) if payloads.contains(&bytes) => {
                        reads.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(bytes) => return Err(format!("observed {} foreign bytes", bytes.len())),
                    Err(e) => return Err(format!("destination vanished during replace: {e}")),
                }
            }
            Ok(())
        });
        let mut written = Ok(());
        for round in 0..rounds {
            let payload = payloads.get(round % 2).ok_or("payloads")?;
            written = write(&path, payload);
            if written.is_err() || watcher.is_finished() {
                break;
            }
        }
        stop.store(true, Ordering::Release);
        let watched = watcher
            .join()
            .unwrap_or_else(|_| Err("observer thread panicked".into()));
        watched.and(written)
    });
    observed?;
    if reads.load(Ordering::Relaxed) == 0 {
        return Err("the observer never read the destination (no evidence)".into());
    }
    let leftovers: Vec<String> = fs::read_dir(temp.path())
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n != "state")
        .collect();
    if leftovers.is_empty() {
        Ok(())
    } else {
        Err(format!("replace left stray entries {leftovers:?}"))
    }
}

/// `B17` / `B22`: the replacement is a rename, never delete-then-create.
fn no_delete_before_rename() -> Result<(), String> {
    let temp = temp_dir()?;
    let path = temp.path().join("state");
    fs_safe::atomic_write_file(&path, b"old", 0o600).map_err(|e| e.code().to_owned())?;
    let mut open_old = fs::File::open(&path).map_err(|e| e.to_string())?;
    fs_safe::atomic_write_file(&path, b"new", 0o600).map_err(|e| e.code().to_owned())?;
    let mut old = String::new();
    open_old
        .read_to_string(&mut old)
        .map_err(|e| e.to_string())?;
    let mode = fs::metadata(&path)
        .map_err(|e| e.to_string())?
        .permissions()
        .mode()
        & 0o777;
    if old != "old" || fs::read(&path).map_err(|e| e.to_string())? != b"new" || mode != 0o600 {
        return Err("atomic write did not replace the inode with mode 0600".into());
    }
    // An open descriptor survives an unlink as well, so it cannot show the ordering; a
    // reader of the path can: the entry must never be missing or partial while replaced.
    observe_replace(
        &|p, bytes| fs_safe::atomic_write_file(p, bytes, 0o600).map_err(|e| e.code().to_owned()),
        400,
    )?;
    // A failing rename must leave the destination, and the directory around it, untouched.
    let dir = temp.path().join("directory");
    fs::create_dir(&dir).map_err(|e| e.to_string())?;
    fs::write(dir.join("keep"), b"unchanged").map_err(|e| e.to_string())?;
    let before = snapshot(temp.path())?;
    if fs_safe::atomic_write_file(&dir, b"new", 0o600).is_ok() {
        return Err("rename over a directory succeeded".into());
    }
    match tree_diff(temp.path(), &before, &snapshot(temp.path())?) {
        None => Ok(()),
        Some(diff) => Err(format!("failed replace damaged the destination: {diff}")),
    }
}

/// `B17` / `B22`: lock + preimage digests + atomic rename, no stale reload.
pub fn rmw(scenario: &str) -> Result<(), String> {
    match scenario {
        "preimage_changed" => {
            let sb = fresh_store(&BTreeMap::from([(
                ".curator/config.json".into(),
                base_config(12),
            )]))?;
            set_env(&sb.store, "overlays_allowed", json!(true))?;
            let loaded = sb.store.load_effective().map_err(|e| e.code().to_owned())?;
            // Positive control: an untouched file verifies.
            sb.store
                .verify_preimages(&loaded)
                .map_err(|e| format!("control: {}", e.code()))?;
            fs::write(
                sb.store.paths.write_path(),
                serde_json::to_vec(&base_config(12)).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            expect_code(
                sb.store.verify_preimages(&loaded),
                "Close",
                "config_preimage_changed",
            )
        }
        "discovery_preimage" => {
            let sb = fresh_store(&BTreeMap::from([(
                ".curator/config.json".into(),
                base_config(7),
            )]))?;
            let loaded = sb.store.load_effective().map_err(|e| e.code().to_owned())?;
            sb.store
                .verify_preimages(&loaded)
                .map_err(|e| format!("control: {}", e.code()))?;
            crate::sandbox::write_file(
                sb.temp.path(),
                ".curator/config.json",
                &serde_json::to_vec(&base_config(12)).map_err(|e| e.to_string())?,
            )?;
            expect_code(
                sb.store.verify_preimages(&loaded),
                "Close",
                "config_preimage_changed",
            )
        }
        "no_delete_before_rename" => no_delete_before_rename(),
        "reload_failure_unavailable" => {
            let sb = fresh_store(&BTreeMap::from([(
                ".curator/config.json".into(),
                base_config(12),
            )]))?;
            let api = sb.api();
            api.query("status() { exists }", options(false, true))
                .map_err(|e| format!("control: {}", e.code()))?;
            let path = sb.store.paths.write_path();
            fs::write(&path, b"{broken").map_err(|e| e.to_string())?;
            if api
                .query("status() { exists }", options(false, true))
                .is_ok()
            {
                return Err("corrupt config answered from stale state".into());
            }
            fs::remove_file(&path).map_err(|e| e.to_string())?;
            fs::create_dir(&path).map_err(|e| e.to_string())?;
            expect_code(
                api.query("status() { exists }", options(false, true)),
                "Close",
                "config_unavailable",
            )?;
            let runner = ProviderRunner::new(sb.store.clone());
            expect_code(
                runner.resolve(curator_core::ProviderRole::RuntimeProvider, None),
                "Close",
                "config_unavailable",
            )
        }
        "threads_no_lost_update" => {
            let sb = fresh_store(&BTreeMap::from([(
                ".curator/config.json".into(),
                base_config(12),
            )]))?;
            let edits: [(&str, Value); 5] = [
                ("overlays_allowed", json!(true)),
                ("passable_env_names", json!(["EXAMPLE_SETTING"])),
                ("mcp_package_allowlist", json!(["example-package"])),
                ("current_profile", json!("team.prod")),
                ("native_home.codex", json!("/tmp/example-native")),
            ];
            let results: Vec<Result<(), String>> = std::thread::scope(|scope| {
                let handles: Vec<_> = edits
                    .iter()
                    .map(|(knob, value)| {
                        let store = sb.store.clone();
                        scope.spawn(move || set_env(&store, knob, value.clone()))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err("writer thread panicked".into()))
                    })
                    .collect()
            });
            if let Some(Err(e)) = results.iter().find(|r| r.is_err()) {
                return Err(format!("a concurrent writer failed: {e}"));
            }
            let loaded = sb.store.load_effective().map_err(|e| e.code().to_owned())?;
            for (ptr, want) in [
                ("/environments/overlays_allowed", json!(true)),
                (
                    "/environments/passable_env_names",
                    json!(["EXAMPLE_SETTING"]),
                ),
                (
                    "/environments/mcp_package_allowlist",
                    json!(["example-package"]),
                ),
                ("/environments/current_profile", json!("team.prod")),
                (
                    "/environments/native_home/codex_cli",
                    json!("/tmp/example-native"),
                ),
            ] {
                if loaded.user_raw().pointer(ptr) != Some(&want) {
                    return Err(format!("lost update at {ptr}"));
                }
            }
            Ok(())
        }
        other => Err(format!("unknown rmw scenario {other:?}")),
    }
}

/// Builds a store rooted at `root` with the system policy path inside it.
pub fn store_at(root: &Path) -> ConfigStore {
    let mut paths = ConfigPaths::new(root, None);
    paths.system_config_path = root.join("system.json");
    ConfigStore::new(paths)
}

/// `B10`: any system-policy observation other than proven absence closes.
pub fn system_file(scenario: &str) -> Result<(), String> {
    let sb = Sandbox::new(&BTreeMap::new())?;
    let system = sb.store.paths.system_config_path.clone();
    match scenario {
        // Positive control: a proven ENOENT is "no system policy", not an error.
        "absent_is_not_an_error" => sb
            .store
            .load_effective()
            .map(|_| ())
            .map_err(|e| format!("absent system policy: {}", e.code())),
        "world_writable" => {
            fs::write(&system, b"{}").map_err(|e| e.to_string())?;
            fs::set_permissions(&system, fs::Permissions::from_mode(0o666))
                .map_err(|e| e.to_string())?;
            expect_code(sb.store.load_effective(), "Close", "policy_path_untrusted")
        }
        "not_root_owned" => {
            fs::write(&system, b"{}").map_err(|e| e.to_string())?;
            fs::set_permissions(&system, fs::Permissions::from_mode(0o644))
                .map_err(|e| e.to_string())?;
            if effective_uid_is_root(sb.temp.path())? {
                // Root creates the fixture and hands it to an unprivileged owner, so the
                // ownership gate is exercised instead of skipped.
                std::os::unix::fs::chown(&system, Some(UNPRIVILEGED_ID), Some(UNPRIVILEGED_ID))
                    .map_err(|e| format!("cannot build a non-root-owned fixture as root: {e}"))?;
            }
            let owner = fs::metadata(&system).map_err(|e| e.to_string())?.uid();
            if owner == 0 {
                return Err("fixture is root-owned; the ownership gate was not exercised".into());
            }
            expect_code(sb.store.load_effective(), "Close", "policy_path_untrusted")
        }
        "dangling_symlink" => {
            std::os::unix::fs::symlink(sb.temp.path().join("missing"), &system)
                .map_err(|e| e.to_string())?;
            expect_code(sb.store.load_effective(), "Close", "policy_path_untrusted")
        }
        "parent_not_directory" => {
            fs::write(sb.temp.path().join("not-directory"), b"x").map_err(|e| e.to_string())?;
            let mut paths = sb.store.paths.clone();
            paths.system_config_path = sb.temp.path().join("not-directory/config.json");
            expect_code(
                ConfigStore::new(paths).load_effective(),
                "Close",
                "policy_path_untrusted",
            )
        }
        other => Err(format!("unknown system_file scenario {other:?}")),
    }
}

/// Owner id handed to the root-run fixture; any non-zero id proves the same gate.
const UNPRIVILEGED_ID: u32 = 65_534;

/// Whether this process runs as root, read from the owner of a file it just created:
/// the effective user owns what it creates, unlike the `USER` variable.
fn effective_uid_is_root(dir: &Path) -> Result<bool, String> {
    let probe = dir.join("effective-uid-probe");
    fs::write(&probe, b"").map_err(|e| e.to_string())?;
    let uid = fs::metadata(&probe).map_err(|e| e.to_string())?.uid();
    fs::remove_file(&probe).map_err(|e| e.to_string())?;
    Ok(uid == 0)
}
