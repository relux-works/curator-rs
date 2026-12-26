#![forbid(unsafe_code)]
use curator_core::{Harness, ProviderRole, VerdictKind};
use curator_shell::{
    Result,
    agentapi::{AgentApi, ApiOptions},
    config_store::{ConfigOp, ConfigPaths, ConfigStore},
    fs_safe::{self, Observation},
    providers::{BoundSkillRuntimeRequest, ProviderRunner},
};
use curator_wire::{
    agentquery::OutputFormat,
    config::MachineConfig,
    ident::HarnessExt,
    json_ccj,
    knob::{parse_knob_string, parse_knob_value},
    providers_wire::{HomePlanRequest, LaunchCompileRequest, SkillRuntimeExecRequest},
};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::{PermissionsExt, symlink}, path::Path, process::Command, time::{Duration, Instant}};
use tempfile::TempDir;

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;
fn setup() -> std::result::Result<(TempDir, ConfigStore), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let mut paths = ConfigPaths::new(temp.path(), None);
    paths.system_config_path = temp.path().join("system.json");
    Ok((temp, ConfigStore::new(paths)))
}
fn seed(store: &ConfigStore, raw: &Value) -> TestResult {
    let path = store.paths.write_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_vec(raw)?)?;
    Ok(())
}
fn base(version: u16) -> Value { json!({"schema_version":version,"skills_root":"/tmp/example-skills","projects":{}}) }
fn options() -> ApiOptions { ApiOptions { confirm: true, format: OutputFormat::Json, ..ApiOptions::default() } }
fn edit(
    store: &ConfigStore,
    knob: &str,
    value: Value,
    dry: bool,
) -> Result<curator_shell::config_store::EditOutcome> {
    let address = parse_knob_string(knob)?;
    let value = parse_knob_value(&address, value)?;
    store.apply_edit(ConfigOp::SetEnv(address, value), dry)
}
fn refusal<T: std::fmt::Debug>(result: Result<T>, code: &str) {
    assert_eq!(result.err().map(|e| e.code()), Some(code));
}
fn script(temp: &TempDir, name: &str, body: &str) -> std::io::Result<String> {
    let path = temp.path().join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path.to_string_lossy().into_owned())
}
fn provider(store: &ConfigStore, role: ProviderRole, exe: &str, timeout: i64) -> TestResult {
    let entry = serde_json::from_value(json!({"executable":exe,"timeout_seconds":timeout}))?;
    store.apply_edit(ConfigOp::SetProvider(role, entry), false)?;
    Ok(())
}
#[test]
fn source_identity_all_surfaces_b1_b1a_b1b() -> TestResult {
    let (_temp, store) = setup()?;
    let api = AgentApi::new(store.clone());
    let signers = json!([{"type":"gpg","fingerprint":"0123456789ABCDEF0123456789ABCDEF01234567"}]);
    for source in ["github.com/example-org/repo", "gitlab.example.net/a/b/c"] {
        let set = format!("set_env(knob=\"source_signers.{source}\",value={signers})");
        api.mutate(&set, options())?;
        let shown = api.query(&format!("env_configured(knob=\"source_signers.{source}\")"), options())?;
        assert_eq!(shown.get("value"), Some(&signers));
        api.mutate(&format!("unset_env(knob=\"source_signers.{source}\")"), options())?;
        assert_eq!(
            api.query(&format!("get_source_signers(source=\"{source}\")"), options())?
            .get("observation"),
            Some(&json!("absent"))
        );
        api.mutate(&format!("set_source_signers(source=\"{source}\",signers={signers})"), options())?;
        assert_eq!(
            api.query(&format!("get_source_signers(source=\"{source}\")"), options())?
            .get("value"),
            Some(&signers)
        );
        api.mutate(&format!("unset_source_signer(source=\"{source}\")"), options())?;
    }
    Ok(())
}
#[test]
fn schema_twelve_dotted_profiles_and_aliases_b2_b4_b5_b8() -> TestResult {
    let (_temp, store) = setup()?;
    seed(&store, &base(12))?;
    let api = AgentApi::new(store.clone());
    api.mutate("set_env(path=[\"permissions\",\"team.prod\"],value=\"yolo\")", options())?;
    api.mutate("set_env(path=[\"overlays\",\"team.prod\"],value=[])", options())?;
    for (alias, canonical) in [
        ("agy", "antigravity"),
        ("claude", "claude_code"),
        ("codex", "codex_cli"),
        ("kimi", "kimi_code"),
    ] {
        api.mutate(&format!("set_env(path=[\"isolation\",\"*\",\"{alias}\"],value=\"isolated\")"), options())?;
        api.mutate(&format!("set_env(path=[\"isolation\",\"team.prod\",\"{alias}\"],value=\"shared\")"), options())?;
        api.mutate(
            &format!("set_credential_store(harness=\"{alias}\",profile=\"team.prod\",store=\"file\")"),
            options(),
        )?;
        api.mutate(&format!("set_env(knob=\"native_home.{alias}\",value=\"/tmp/example-native\")"), options())?;
        api.mutate(&format!("set_runtime(harness=\"{alias}\",enabled=true,credential_store=\"keychain\")"), options())?;
        let raw = store.load_effective()?.user_raw().clone();
        assert_eq!(raw.get("schema_version"), Some(&json!(12)));
        assert_eq!(raw.pointer(&format!("/environments/isolation/*/{canonical}")), Some(&json!("isolated")));
        assert_eq!(raw.pointer(&format!("/environments/credential_store/team.prod/{canonical}")), Some(&json!("file")));
    }
    refusal(api.mutate("set_env(knob=\"permissions.team.prod\",value=\"yolo\")", options()), "ambiguous_knob_address");
    Ok(())
}
#[test]
fn strict_types_duplicate_arguments_and_truthful_dry_run_b6_b7_b18() -> TestResult {
    let (temp, store) = setup()?;
    let api = AgentApi::new(store.clone());
    let dry = ApiOptions { dry_run: true, ..options() };
    for (dsl, code) in [
        ("set_env(knob=\"require_source_signers\",value=\"banana\")", "invalid_knob_value"),
        ("set_env(knob=\"source_signers.bad\",value=[])", "invalid_source_identity"),
        ("set_env(knob=\"source_signers.github.com/example-org/repo\",value={})", "invalid_knob_value"),
        ("set_runtime(harness=codex,enabled=\"banana\")", "invalid_knob_value"),
        ("set_runtime(harness=codex,enabled=1)", "invalid_knob_value"),
        ("set_env(knob=overlays_allowed,knob=overlays_allowed,value=true)", "duplicate_argument"),
        ("set_env(overlays_allowed,knob=overlays_allowed,value=true)", "duplicate_argument"),
        ("set_env(path=[\"overlays_allowed\"],knob=overlays_allowed,value=true)", "duplicate_argument"),
        (
            "set_provider(role=runtime_provider,entry={executable:\"x\",enabled:false,enabled:true})",
            "duplicate_json_key",
        ),
    ] {
        refusal(api.mutate(dsl, dry), code);
        refusal(api.mutate(dsl, options()), code);
    }
    assert!(!store.paths.write_path().exists());
    let dry_result = edit(&store, "native_home.codex", json!("2024"), true)?;
    assert!(!temp.path().join(".curator").exists());
    let applied = edit(&store, "native_home.codex", json!("2024"), false)?;
    assert_eq!(dry_result, applied);
    assert_eq!(applied.user_raw.pointer("/environments/native_home/codex_cli"), Some(&json!("2024")));
    Ok(())
}
#[test]
fn confirmation_is_checked_before_any_batch_effect() -> TestResult {
    let (_temp, store) = setup()?;
    let api = AgentApi::new(store.clone());
    refusal(
        api.mutate(
            "set_env(knob=overlays_allowed,value=true); unset_env(knob=overlays_allowed)",
            ApiOptions::default(),
        ),
        "confirmation_required",
    );
    assert!(!store.paths.write_path().exists());
    refusal(api.query("set_env(knob=overlays_allowed,value=true)", options()), "unknown_knob");
    assert_eq!(api.schema().get("batch_atomic"), Some(&json!(true)));
    Ok(())
}
#[test]
fn credential_mirror_has_one_authority() -> TestResult {
    let (_temp, store) = setup()?;
    let api = AgentApi::new(store.clone());
    for (dsl, expected) in [
        ("set_credential_store(harness=codex,store=file)", Some(json!("file"))),
        ("set_runtime(harness=codex,enabled=false)", Some(json!("file"))),
        ("set_runtime(harness=codex,credential_store=keychain)", Some(json!("keychain"))),
        ("unset_credential_store(harness=codex)", None),
    ] {
        api.mutate(dsl, options())?;
        let raw = store.load_effective()?.user_raw().clone();
        assert_eq!(raw.pointer("/environments/credential_store/*/codex_cli"), expected.as_ref());
        assert_eq!(raw.pointer("/runtimes/codex_cli/credential_store"), expected.as_ref());
    }
    api.mutate("set_credential_store(harness=codex,store=native); unset_runtime(harness=codex)", options())?;
        assert_eq!(
        store
            .load_effective()?
            .user_raw()
            .pointer("/environments/credential_store/*/codex_cli"),
        Some(&json!("native"))
    );
    Ok(())
}
#[test]
fn legacy_discovery_and_synthetic_v7_are_lossless() -> TestResult {
    let (temp, store) = setup()?;
    let mut raw = base(7);
    let fields = json!({"preferred_locale":null,"default_agents":["claude_code","codex_cli"],"security_posture":"permissive","audit":{"enabled":false,"backends":{},"grants":[]},"build_ssh":{"git.example.net":{"agent":true}},"environments":{"current_profile":"team.prod","passable_env_names":null,"overlays":{"team.prod":[]},"secret_material_waivers":[{"pin":"example","file":"example.txt","span":[1,2],"reason":"synthetic","hash_version":2}],"credential_store":{"*":{"claude_code":"keychain"}}},"extensions":{"claude_auth":{"type":"oauth","store":{"type":"keychain","service":"example.auth","account":"example"}}},"runtimes":{"claude_code":{"enabled":true,"adapter":"native","credential_store":"keychain","notes":"synthetic fixture"}}});
    if let (Some(a), Some(b)) = (raw.as_object_mut(), fields.as_object()) {
        a.extend(b.clone());
    }
    MachineConfig::parse(&serde_json::to_vec(&raw)?)?;
    let legacy = temp.path().join(".haligward/config.json");
    fs::create_dir_all(temp.path().join(".haligward"))?;
    fs::create_dir_all(temp.path().join(".archon"))?;
    fs::write(&legacy, serde_json::to_vec(&raw)?)?;
    fs::write(temp.path().join(".archon/config.json"), serde_json::to_vec(&base(1))?)?;
    assert_eq!(store.load_effective()?.source_path(), Some(legacy.as_path()));
    let outcome = edit(&store, "overlays_allowed", json!(true), false)?;
    let mut expected = raw.clone();
    if let Some(env) = expected
        .get_mut("environments")
        .and_then(Value::as_object_mut)
    {
        env.insert("overlays_allowed".into(), json!(true));
    }
    assert_eq!(outcome.user_raw, expected);
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(&legacy)?)?, expected);
    assert_eq!(store.load_effective()?.source_path(), Some(legacy.as_path()));
    let after = fs::read(&legacy)?;
    let mut paths = store.paths.clone();
    paths.config_path = Some(temp.path().join("explicit.json"));
    let explicit = ConfigStore::new(paths);
    assert!(explicit.load_effective()?.source_path().is_none());
    edit(&explicit, "overlays_allowed", json!(false), false)?;
    assert_eq!(fs::read(&legacy)?, after);
    Ok(())
}
#[test]
fn observations_permissions_atomic_rename_and_no_stale_reload_b17() -> TestResult {
    let (temp, store) = setup()?;
    assert!(matches!(fs_safe::read_state_observation(&temp.path().join("absent")), Observation::Absent));
    assert!(matches!(fs_safe::read_state_observation(temp.path()), Observation::Unavailable(_)));
    let path = temp.path().join("state");
    fs_safe::atomic_write_file(&path, b"old", 0o600)?;
    let open_old = fs::File::open(&path)?;
    fs_safe::atomic_write_file(&path, b"new", 0o600)?;
    assert_eq!(fs::read(&path)?, b"new");
    let mut old = String::new();
    std::io::Read::read_to_string(&mut &open_old, &mut old)?;
    assert_eq!(old, "old");
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    symlink(&path, temp.path().join("link"))?;
    assert!(matches!(fs_safe::read_state_observation(&temp.path().join("link")), Observation::Unavailable(_)));
    assert!(fs_safe::ensure_private_dir(&temp.path().join("link")).is_err());
    edit(&store, "overlays_allowed", json!(true), false)?;
    let loaded = store.load_effective()?;
    fs::write(store.paths.write_path(), serde_json::to_vec(&base(12))?)?;
    refusal(store.verify_preimages(&loaded), "config_preimage_changed");
    fs::write(store.paths.write_path(), b"{broken")?;
    assert!(store.show_status().is_err());
    refusal(ProviderRunner::new(store).resolve(ProviderRole::RuntimeProvider, None), "config_unavailable");
    Ok(())
}
#[test]
fn discovery_preimages_detect_new_primary_file() -> TestResult {
    let (temp, store) = setup()?;
    fs::create_dir_all(temp.path().join(".curator"))?;
    fs::write(temp.path().join(".curator/config.json"), serde_json::to_vec(&base(7))?)?;
    let loaded = store.load_effective()?;
    seed(&store, &base(12))?;
    refusal(store.verify_preimages(&loaded), "config_preimage_changed");
    Ok(())
}
#[test]
fn system_errors_and_hardened_floor_b10_b11() -> TestResult {
    let (temp, store) = setup()?;
    fs::write(&store.paths.system_config_path, b"{}")?;
    fs::set_permissions(&store.paths.system_config_path, fs::Permissions::from_mode(0o666))?;
    refusal(store.load_effective(), "policy_path_untrusted");
    fs::remove_file(&store.paths.system_config_path)?;
    symlink(temp.path().join("missing"), &store.paths.system_config_path)?;
    refusal(store.load_effective(), "policy_path_untrusted");
    fs::remove_file(&store.paths.system_config_path)?;
    fs::write(temp.path().join("not-directory"), b"x")?;
    let mut paths = store.paths.clone();
    paths.system_config_path = temp.path().join("not-directory/config.json");
    refusal(ConfigStore::new(paths).load_effective(), "policy_path_untrusted");
    edit(&store, "security_posture", json!("hardened"), false)?;
    refusal(edit(&store, "require_source_signers", json!(false), true), "hardened_floor_violation");
    refusal(edit(&store, "require_source_signers", json!(false), false), "hardened_floor_violation");
    Ok(())
}
#[test]
fn provider_replaceability_typed_contracts_and_no_fallback_b12() -> TestResult {
    let (temp, store) = setup()?;
    let exe = script(
        &temp,
        "figantheon",
        r#"case "$1" in
capabilities) printf '%s' '{"protocol":"runtime-provider/v1","harnesses":[]}' ;;
drift) printf '%s' '{"protocol":"runtime-provider/v1","report":{"checked_at":"example","healthy":true,"error_count":0,"warn_count":0,"harnesses":[]}}' ;;
home-plan) cat >/dev/null; printf '%s' '{"protocol":"runtime-provider/v1","harness":"codex_cli","op":"home","result":{"environment":"HOME","paths":[],"parent_valued":false}}' ;;
launch-compile) cat >/dev/null; printf '%s' '{"protocol":"runtime-provider/v1","system":"codex_cli","binary":"example-runtime","argv":[],"env":[]}' ;;
esac"#,
    )?;
    provider(&store, ProviderRole::RuntimeProvider, &exe, 10)?;
    let runner = ProviderRunner::new(store.clone());
    assert!(runner.runtime_capabilities(Some(Harness::CodexCli)).is_ok());
    assert!(runner.runtime_drift(None, true)?.healthy);
    let request: HomePlanRequest = serde_json::from_value(json!({"harness":"codex","op":"home"}))?;
    assert_eq!(runner.runtime_home_plan(&request)?.harness, "codex_cli");
    let request: LaunchCompileRequest = serde_json::from_value(json!({}))?;
    assert_eq!(runner.runtime_launch_compile(&request)?.binary, "example-runtime");
    let exe = script(&temp, "figantuary", r#"printf '%s' '{"protocol":"session-host/v1","ok":true}'"#)?;
    provider(&store, ProviderRole::SessionHost, &exe, 10)?;
    assert_eq!(runner.invoke_role(ProviderRole::SessionHost, &["status".into()], &[])?.get("ok"), Some(&json!(true)));
    let entry = serde_json::from_value(json!({"executable":exe,"enabled":false}))?;
    store.apply_edit(ConfigOp::SetProvider(ProviderRole::SessionHost, entry), false)?;
    refusal(runner.invoke_role(ProviderRole::SessionHost, &[], &[]), "provider_disabled");
    provider(&store, ProviderRole::RuntimeProvider, "/nonexistent/example-provider", 2)?;
    refusal(runner.runtime_capabilities(None), "provider_not_found");
    Ok(())
}
#[test]
fn stdout_stderr_overflow_deadline_and_invalid_json_close() -> TestResult {
    let (temp, store) = setup()?;
    for body in ["head -c 1048577 /dev/zero", "head -c 1048577 /dev/zero >&2"] {
        let exe = script(&temp, "overflow", body)?;
        provider(&store, ProviderRole::RuntimeProvider, &exe, 10)?;
        let result =
            ProviderRunner::new(store.clone()).invoke_role(ProviderRole::RuntimeProvider, &[], &[]);
        match result {
            Err(e) => {
                assert_eq!(e.code(), "provider_response_overflow");
                assert_eq!(e.verdict_kind(), VerdictKind::Close);
            }
            Ok(_) => return Err("overflow accepted".into()),
        }
    }
    let exe = script(&temp, "slow", "sleep 10")?;
    provider(&store, ProviderRole::RuntimeProvider, &exe, 1)?;
    let start = Instant::now();
    refusal(
        ProviderRunner::new(store.clone()).invoke_role(
            ProviderRole::RuntimeProvider,
            &[],
            &vec![b'x'; 2_000_000],
        ),
        "provider_timeout",
    );
    assert!(start.elapsed() < Duration::from_secs(4));
    let exe = script(&temp, "invalid", "printf '{bad'")?;
    provider(&store, ProviderRole::RuntimeProvider, &exe, 10)?;
    refusal(ProviderRunner::new(store).runtime_capabilities(None), "provider_invalid_response");
    Ok(())
}
#[test]
fn environment_probe_child() -> TestResult {
    let Ok(root) = std::env::var("SHELL_CONTRACT_CHILD") else {
        return Ok(());
    };
    let mut paths = ConfigPaths::new(&root, None);
    paths.system_config_path = std::path::Path::new(&root).join("system.json");
    let store = ConfigStore::new(paths);
    match std::env::var("SHELL_CONTRACT_MODE")?.as_str() {
        "system" => refusal(store.load_effective(), "policy_path_untrusted"),
        "provider" => refusal(
            ProviderRunner::new(store).resolve(ProviderRole::RuntimeProvider, None),
            "provider_env_override_refused",
        ),
        "skill" => refusal(
            ProviderRunner::new(store).resolve(ProviderRole::SkillRuntime, None),
            &std::env::var("SHELL_CONTRACT_EXPECT")?,
        ),
        "allowlist" => {
            assert_eq!(
                ProviderRunner::new(store)
                    .invoke_role(ProviderRole::SessionHost, &[], &[])?
                    .get("ok"),
                Some(&json!(true))
            );
        }
        _ => return Err("unknown test mode".into()),
    }
    Ok(())
}
#[test]
fn hardened_environment_override_and_secret_allowlist_b10_b12() -> TestResult {
    let (temp, store) = setup()?;
    edit(&store, "security_posture", json!("hardened"), false)?;
    for key in [
        "CURATOR_SYSTEM_CONFIG",
        "ARCHON_SYSTEM_CONFIG",
        "CURATOR_SYSTEM_CONFIG",
        "CURATOR_RUNTIME_PROVIDER",
        "CURATOR_SKILL_RUNTIME",
    ] {
        let mode = match key {
            "CURATOR_SKILL_RUNTIME" => "skill",
            _ if key.ends_with("SYSTEM_CONFIG") => "system",
            _ => "provider",
        };
        let status = Command::new(std::env::current_exe()?)
            .args(["--exact", "environment_probe_child", "--nocapture"])
            .env("SHELL_CONTRACT_CHILD", temp.path())
            .env("SHELL_CONTRACT_MODE", mode)
            .env("SHELL_CONTRACT_EXPECT", "provider_env_override_refused")
            .env(key, "/tmp/ignored-example")
            .status()?;
        assert!(status.success());
    }
    let exe = script(
        &temp,
        "figantuary",
        r#"test -z "${EXAMPLE_SECRET_SENTINEL+x}" || exit 8
test "$STATIC_SETTING" = example || exit 9
printf '%s' '{"ok":true}'"#,
    )?;
    let entry =
        serde_json::from_value(json!({"executable":exe,"env":{"STATIC_SETTING":"example"}}))?;
    store.apply_edit(ConfigOp::SetProvider(ProviderRole::SessionHost, entry), false)?;
    let status = Command::new(std::env::current_exe()?)
        .args(["--exact", "environment_probe_child"])
        .env("SHELL_CONTRACT_CHILD", temp.path())
        .env("SHELL_CONTRACT_MODE", "allowlist")
        .env("EXAMPLE_SECRET_SENTINEL", "synthetic-not-a-secret")
        .status()?;
    assert!(status.success());
    Ok(())
}
#[test]
fn schema_guide_projection_and_secret_free_config() -> TestResult {
    let (temp, store) = setup()?;
    let api = AgentApi::new(store.clone());
    assert_eq!(api.guide()?.pointer("/config/exists"), Some(&json!(false)));
    assert!(!temp.path().join(".curator").exists());
    let mut raw = base(7);
    if let Some(obj) = raw.as_object_mut() {
        obj.insert("build_https".into(), json!({"example.net":{"token":"synthetic-redact-me"}}));
    }
    seed(&store, &raw)?;
    let value = api.query("config()", options())?;
    assert!(value.get("build_https").is_none());
    assert_eq!(api.query("status() { exists schema_version }", options())?, json!({"exists":true,"schema_version":7}));
    assert!(api.render(&api.schema(), OutputFormat::Compact)?.contains("batch_atomic:true"));
    for alias in ["agy", "claude", "codex", "kimi"] {
        Harness::parse(alias)?;
    }
    Ok(())
}

#[test]
fn flock_probe_child() -> TestResult {
    let Ok(root) = std::env::var("SHELL_LOCK_CHILD") else {
        return Ok(());
    };
    let root = std::path::PathBuf::from(root);
    let _lock = fs_safe::acquire_lock_file(&root.join("lock"))?;
    fs::write(root.join("acquired"), b"yes")?;
    Ok(())
}
#[test]
fn advisory_file_lock_serializes_processes() -> TestResult {
    let temp = tempfile::tempdir()?;
    let lock = fs_safe::acquire_lock_file(&temp.path().join("lock"))?;
    let mut child = Command::new(std::env::current_exe()?)
        .args(["--exact", "flock_probe_child"])
        .env("SHELL_LOCK_CHILD", temp.path())
        .stdout(std::process::Stdio::null())
        .spawn()?;
    std::thread::sleep(Duration::from_millis(150));
    assert!(!temp.path().join("acquired").exists());
    assert!(child.try_wait()?.is_none());
    drop(lock);
    assert!(child.wait()?.success());
    assert!(temp.path().join("acquired").exists());
    Ok(())
}
#[test]
fn writer_probe_child() -> TestResult {
    let Ok(root) = std::env::var("SHELL_WRITER_CHILD") else {
        return Ok(());
    };
    let mut paths = ConfigPaths::new(&root, None);
    paths.system_config_path = std::path::Path::new(&root).join("system.json");
    let store = ConfigStore::new(paths);
    let key = std::env::var("SHELL_WRITER_KEY")?;
    let value = if key == "overlays_allowed" { json!(false) } else { json!(["EXAMPLE_SETTING"]) };
    edit(&store, &key, value, false)?;
    Ok(())
}
#[test]
fn config_transactions_serialize_across_processes_without_lost_updates() -> TestResult {
    let (temp, store) = setup()?;
    seed(&store, &base(12))?;
    let mut lock_path = store.paths.write_path().as_os_str().to_os_string();
    lock_path.push(".lock");
    let lock = fs_safe::acquire_lock_file(std::path::Path::new(&lock_path))?;
    let before = fs::read(store.paths.write_path())?;
    let mut children = Vec::new();
    for key in ["overlays_allowed", "passable_env_names"] {
        children.push(
            Command::new(std::env::current_exe()?)
                .args(["--exact", "writer_probe_child"])
                .env("SHELL_WRITER_CHILD", temp.path())
                .env("SHELL_WRITER_KEY", key)
                .stdout(std::process::Stdio::null())
                .spawn()?,
        );
    }
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(fs::read(store.paths.write_path())?, before);
    for child in &mut children {
        assert!(child.try_wait()?.is_none());
    }
    drop(lock);
    for mut child in children {
        assert!(child.wait()?.success());
    }
    let raw = store.load_effective()?.user_raw().clone();
    assert_eq!(raw.pointer("/environments/overlays_allowed"), Some(&json!(false)));
    assert_eq!(raw.pointer("/environments/passable_env_names"), Some(&json!(["EXAMPLE_SETTING"])));
    Ok(())
}
#[test]
fn preexisting_mirror_disagreement_is_resolved_without_rewriting_raw() -> TestResult {
    let (_temp, store) = setup()?;
    let mut raw = base(7);
    if let Some(obj) = raw.as_object_mut() {
        obj.insert("environments".into(), json!({"credential_store":{"*":{"codex_cli":"file"}}}));
        obj.insert("runtimes".into(), json!({"codex_cli":{"credential_store":"keychain","enabled":true}}));
    }
    seed(&store, &raw)?;
    let loaded = store.load_effective()?;
    assert_eq!(loaded.user_raw(), &raw);
    assert_eq!(loaded.effective().raw().pointer("/runtimes/codex_cli/credential_store"), Some(&json!("file")));
    Ok(())
}
#[test]
fn refused_projection_never_commits_and_failed_rename_preserves_destination() -> TestResult {
    let (temp, store) = setup()?;
    let api = AgentApi::new(store.clone());
    refusal(api.mutate("set_env(knob=overlays_allowed,value=true) { nonexistent }", options()), "unknown_field");
    assert!(!store.paths.write_path().exists());
    let destination = temp.path().join("directory");
    fs::create_dir(&destination)?;
    fs::write(destination.join("keep"), b"unchanged")?;
    assert!(fs_safe::atomic_write_file(&destination, b"new", 0o600).is_err());
    assert_eq!(fs::read(destination.join("keep"))?, b"unchanged");
    Ok(())
}

#[test]
fn permission_denied_is_unavailable_and_system_path_closes() -> TestResult {
    // Root can read mode-000 files; the ordinary-operator case exercises EACCES.
    if nix::unistd::Uid::effective().is_root() {
        return Ok(());
    }
    let (temp, store) = setup()?;
    let path = temp.path().join("unreadable");
    fs::write(&path, b"state")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000))?;
    assert!(matches!(fs_safe::read_state_observation(&path), Observation::Unavailable(_)));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let directory = temp.path().join("unsearchable");
    fs::create_dir(&directory)?;
    let mut paths = store.paths;
    paths.system_config_path = directory.join("system.json");
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o000))?;
    let result = ConfigStore::new(paths).load_effective();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    refusal(result, "policy_path_untrusted");
    Ok(())
}
#[test]
fn provider_exact_cap_is_accepted_and_wrong_protocol_is_closed() -> TestResult {
    let (temp, store) = setup()?;
    let exe = script(&temp, "cap-boundary", r#"printf '{}'; head -c 1048574 /dev/zero | tr '\000' ' '"#)?;
    provider(&store, ProviderRole::SessionHost, &exe, 10)?;
    assert_eq!(ProviderRunner::new(store.clone()).invoke_role(ProviderRole::SessionHost, &[], &[])?, json!({}));
    let exe = script(&temp, "wrong-protocol", r#"printf '%s' '{"protocol":"wrong/v1"}'"#)?;
    provider(&store, ProviderRole::RuntimeProvider, &exe, 10)?;
    refusal(ProviderRunner::new(store).runtime_capabilities(None), "provider_invalid_response");
    Ok(())
}
#[path = "../../curator-conformance/src/mock/signed.rs"]
mod signed;
fn bound(req: &SkillRuntimeExecRequest) -> Boxed<BoundSkillRuntimeRequest> {
    signed::bind(req, &fs::read(Path::new(&req.skill_root).join(&req.script))?)
}
const SKILL_RUNNER: &str = env!("CARGO_BIN_EXE_curator-skill-runtime");
type Boxed<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn pins(store: &ConfigStore, pins: Value) -> Result<()> {
    store.apply_edit(ConfigOp::SetTop("script_interpreters".into(), pins), false).map(drop)
}
/// `<temp>/skill` holds `files`, `<temp>/project/sub` exists, the builtin runner is the configured
/// `providers.skill_runtime` with a secret planted in its own provider env, and `/bin/sh` and
/// `/usr/bin/python3` are the operator's interpreter pins.
fn skill_setup(files: &[(&str, &str)]) -> Boxed<(TempDir, ConfigStore, ProviderRunner)> {
    let (temp, store) = setup()?;
    fs::create_dir_all(temp.path().join("project/sub"))?;
    fs::create_dir_all(temp.path().join("skill"))?;
    for (name, body) in files {
        fs::write(temp.path().join("skill").join(name), body)?;
    }
    let entry = json!({"executable":SKILL_RUNNER,"timeout_seconds":10,"env":{"HALIGWARD_PLANT_SECRET":"planted"}});
    let entry = serde_json::from_value(entry)?;
    store.apply_edit(ConfigOp::SetProvider(ProviderRole::SkillRuntime, entry), false)?;
    pins(&store, json!({"sh-v1": fs::canonicalize("/bin/sh")?, "python3-v1": fs::canonicalize("/usr/bin/python3")?}))?;
    let runner = ProviderRunner::new(store.clone());
    Ok((temp, store, runner))
}
/// A valid `sh-v1` request for `<temp>/skill/<script>`; `patch` overrides top-level fields.
fn skill_req(temp: &TempDir, script: &str, patch: Value) -> serde_json::Result<SkillRuntimeExecRequest> {
    let root = temp.path().join("skill");
    let sha = fs::read(root.join(script)).map(|b| json_ccj::sha256_hex(&b)).unwrap_or_default();
    let sh = fs::canonicalize("/bin/sh").unwrap_or_default();
    let mut req = json!({"mode":"script-worker-v1","interpreter":"sh-v1","interpreter_path":sh,"skill_root":root,"script":script,"script_sha256":sha,"args":[],"cwd":".","project_root":temp.path().join("project"),"env":{},"capabilities":{"network":["*"],"filesystem":"repo","exec":["*"],"env_read":[],"secrets":[]},"timeout_seconds":5,"max_output_bytes":131072});
    if let (Some(req), Some(patch)) = (req.as_object_mut(), patch.as_object()) {
        req.extend(patch.clone());
    }
    serde_json::from_value(req)
}
/// The builtin binary's raw `exec` reply, bypassing the shell gate.
fn raw_exec(temp: &TempDir, req: &SkillRuntimeExecRequest) -> Boxed<Value> {
    raw_call(temp, "exec", req)
}
fn raw_call(temp: &TempDir, op: &str, req: &SkillRuntimeExecRequest) -> Boxed<Value> {
    let path = temp.path().join("request.json");
    fs::write(&path, serde_json::to_vec(req)?)?;
    let output = Command::new(SKILL_RUNNER).arg(op).stdin(fs::File::open(path)?).output()?;
    assert!(output.stdout.len() < 256 && output.stderr.is_empty());
    Ok(serde_json::from_slice(&output.stdout)?)
}
// Proves `HW-PROV-010` opt-in: without a `providers.skill_runtime` entry nothing resolves, even with
// the builtin binary on `PATH` (child process), so check/exec refuse `1284`; re-adding the entry is
// the only switch, after which the same request runs (and still needs a verified source).
#[test]
fn skill_runtime_is_opt_in_even_when_installed() -> TestResult {
    let (temp, store, runner) = skill_setup(&[("ok.sh", "printf ok")])?;
    store.apply_edit(ConfigOp::UnsetProvider(ProviderRole::SkillRuntime), false)?;
    let req = skill_req(&temp, "ok.sh", json!({}))?;
    assert!(!runner.is_skill_runtime_configured()?);
    refusal(runner.skill_runtime_exec(&BoundSkillRuntimeRequest::unverified(req.clone()), None), "unsupported_executable_skill");
    refusal(runner.skill_runtime_exec(&bound(&req)?, None), "unsupported_executable_skill");
    refusal(runner.skill_runtime_check(&bound(&req)?, None), "unsupported_executable_skill");
    let status = Command::new(std::env::current_exe()?)
        .args(["--exact", "environment_probe_child"])
        .env("SHELL_CONTRACT_CHILD", temp.path())
        .env("SHELL_CONTRACT_MODE", "skill")
        .env("SHELL_CONTRACT_EXPECT", "unsupported_executable_skill")
        .env("PATH", Path::new(SKILL_RUNNER).parent().ok_or("bin dir")?)
        .status()?;
    assert!(status.success());
    provider(&store, ProviderRole::SkillRuntime, SKILL_RUNNER, 10)?;
    assert!(runner.is_skill_runtime_configured()?);
    assert_eq!(runner.skill_runtime_exec(&bound(&req)?, None)?.stdout, "ok");
    refusal(runner.skill_runtime_exec(&BoundSkillRuntimeRequest::unverified(req), None), "signer_not_authorized");
    Ok(())
}
// Proves `HW-PROV-011` env and argv on the real builtin binary for `sh-v1` and `python3-v1`: an
// `env_read` key is visible, the secret planted in the provider's own env is hidden, `"; touch pwn"`
// stays one literal argv element (no `pwn` file), and a key outside `env_read` or a reserved key
// (loader, interpreter, or shell-startup such as `SHELLOPTS`/`PS4`) is refused before spawn.
#[test]
fn builtin_runtime_env_allowlist_and_literal_argv() -> TestResult {
    let (temp, _store, runner) = skill_setup(&[
        ("run.sh", r#"printf '%s|%s|%s' "$ALLOWED_VAR" "${HALIGWARD_PLANT_SECRET-hidden}" "$1""#),
        ("run.py", "import os,sys\nprint(os.environ.get('ALLOWED_VAR'), os.environ.get('HALIGWARD_PLANT_SECRET', 'hidden'), sys.argv[1:], end='')"),
    ])?;
    let python = json!({"interpreter":"python3-v1","interpreter_path":fs::canonicalize("/usr/bin/python3")?});
    for (script, patch, expected) in [
        ("run.sh", json!({}), "visible|hidden|; touch pwn"),
        ("run.py", python, "visible hidden ['; touch pwn']"),
    ] {
        let mut req = skill_req(&temp, script, patch)?;
        req.args = vec!["; touch pwn".into()];
        req.capabilities.env_read = vec!["ALLOWED_VAR".into()];
        req.env.insert("ALLOWED_VAR".into(), "visible".into());
        let out = runner.skill_runtime_exec(&bound(&req)?, None)?;
        assert_eq!((out.stdout.as_str(), out.exit_code, out.timed_out), (expected, Some(0), false));
        assert!(!temp.path().join("project/pwn").exists());
        req.env.insert("UNLISTED".into(), "x".into());
        refusal(runner.skill_runtime_exec(&bound(&req)?, None), "invalid_knob_value");
    }
    for key in ["LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "HALIGWARD_PLANT_SECRET", "PYTHONPATH", "PATH", "SHELLOPTS", "PS4", "PERL5OPT"] {
        let mut req = skill_req(&temp, "run.sh", json!({"env":{key:"x"}}))?;
        req.capabilities.env_read = vec![key.into()];
        refusal(runner.skill_runtime_exec(&bound(&req)?, None), "invalid_knob_value");
    }
    Ok(())
}
// Proves `HW-PROV-011` bounds: output exactly at `max_output_bytes` passes, 2x overflows to
// `skill_exec_bounds_exceeded` with zero output bytes in the raw provider reply, and a timeout
// SIGKILLs the script and its background grandchild (both PIDs gone).
#[test]
fn builtin_runtime_overflow_withholds_output_and_timeout_kills_tree() -> TestResult {
    let (temp, _store, runner) = skill_setup(&[
        ("cap.sh", "head -c 131072 /dev/zero | tr '\\000' x"),
        ("flood.sh", "head -c 262144 /dev/zero | tr '\\000' x"),
        ("hang.sh", "sleep 30 & echo $! > \"$1\"; echo $$ >> \"$1\"; sleep 30"),
    ])?;
    let cap = skill_req(&temp, "cap.sh", json!({}))?;
    assert_eq!(runner.skill_runtime_exec(&bound(&cap)?, None)?.stdout.len(), 131_072);
    let flood = skill_req(&temp, "flood.sh", json!({}))?;
    refusal(runner.skill_runtime_exec(&bound(&flood)?, None), "skill_exec_bounds_exceeded");
    let reply = raw_exec(&temp, &flood)?;
    assert_eq!(reply.pointer("/error/code"), Some(&json!("skill_exec_bounds_exceeded")));
    let pids = temp.path().join("pids");
    let hang = skill_req(&temp, "hang.sh", json!({"timeout_seconds":1,"args":[pids]}))?;
    let signed = bound(&hang)?;
    let started = Instant::now();
    refusal(runner.skill_runtime_exec(&signed, None), "provider_timeout");
    assert!(started.elapsed() < Duration::from_secs(5));
    let listed = fs::read_to_string(&pids)?;
    assert_eq!(listed.split_whitespace().count(), 2);
    for pid in listed.split_whitespace() {
        let pid = nix::unistd::Pid::from_raw(pid.parse()?);
        let gone = (0..200).any(|_| {
            std::thread::sleep(Duration::from_millis(10));
            nix::sys::signal::kill(pid, None).is_err()
        });
        assert!(gone, "pid {pid} survived the timeout");
    }
    Ok(())
}
// Proves `HW-PROV-011`/`HW-CORE-012` on `check` and `exec`: `../` and symlink script escapes and a
// `cwd` outside the project refuse `path_escape_refused`, a digest mismatch
// `publication_preimage_mismatch`, a denied network/filesystem the builtin cannot enforce
// `skill_capability_denied`, and out-of-range bounds `skill_exec_bounds_exceeded`; a device or FIFO
// "script" is refused without blocking and one over 1 MiB is a bounds refusal; the same tree with a
// valid request and a nested `cwd` runs there.
#[test]
fn builtin_runtime_refuses_escapes_digest_unenforceable_caps_and_bounds() -> TestResult {
    let big = "#".repeat(1024 * 1024 + 1);
    let (temp, _store, runner) = skill_setup(&[("ok.sh", "pwd"), ("big.sh", big.as_str())])?;
    let fifo = skill_req(&temp, "fifo.sh", json!({}))?;
    nix::unistd::mkfifo(&temp.path().join("skill/fifo.sh"), nix::sys::stat::Mode::S_IRWXU)?;
    let caps = |network: Value, fs: Value| json!({"capabilities":{"network":network,"filesystem":fs,"exec":["*"],"env_read":[],"secrets":[]}});
    fs::write(temp.path().join("outside.sh"), "echo escaped")?;
    symlink(temp.path().join("outside.sh"), temp.path().join("skill/link.sh"))?;
    for (script, patch, code) in [
        ("../outside.sh", json!({}), "path_escape_refused"),
        ("link.sh", json!({}), "path_escape_refused"),
        ("ok.sh", json!({"cwd": ".."}), "path_escape_refused"),
        ("ok.sh", json!({"cwd": temp.path()}), "path_escape_refused"),
        ("ok.sh", json!({"script_sha256": "0".repeat(64)}), "publication_preimage_mismatch"),
        ("ok.sh", caps(json!([]), json!("repo")), "skill_capability_denied"),
        ("ok.sh", caps(json!(["*"]), json!([])), "skill_capability_denied"),
        ("ok.sh", json!({"max_output_bytes": 131_073}), "skill_exec_bounds_exceeded"),
        ("ok.sh", json!({"timeout_seconds": 10}), "skill_exec_bounds_exceeded"),
        ("zero", json!({"skill_root": "/dev", "script_sha256": "0".repeat(64)}), "path_escape_refused"),
        ("big.sh", json!({}), "skill_exec_bounds_exceeded"),
    ] {
        let req = skill_req(&temp, script, patch)?;
        // Malformed paths and forged digests cannot come from the signed constructor.
        if script != "ok.sh" && script != "big.sh" || code == "publication_preimage_mismatch" {
            for op in ["check", "exec"] {
                assert_eq!(raw_call(&temp, op, &req)?.pointer("/error/code"), Some(&json!(code)));
            }
            continue;
        }
        let request = bound(&req)?;
        refusal(runner.skill_runtime_check(&request, None), code);
        refusal(runner.skill_runtime_exec(&request, None), code);
    }
    assert_eq!(raw_exec(&temp, &fifo)?.pointer("/error/code"), Some(&json!("path_escape_refused")));
    let req = skill_req(&temp, "ok.sh", json!({"cwd": "sub"}))?;
    assert!(runner.skill_runtime_check(&bound(&req)?, None).is_ok());
    let out = runner.skill_runtime_exec(&bound(&req)?, None)?;
    assert!(out.stdout.trim_end().ends_with("/project/sub"));
    Ok(())
}
// Proves `HW-PROV-012` and the handshake: the builtin (`drivers: []`) refuses `go-v1`/`cargo-v1`
// behind the shell and at its own wire, the wire rejects other mode strings, a wrong protocol or an
// unknown driver closes, a provider not attesting isolation is denied, and a mock advertising
// `go-v1` admits `BuildGoV1` while still refusing `BuildCargoV1`.
#[test]
fn skill_runtime_phase_two_hook_and_handshake_envelope() -> TestResult {
    let (temp, store, runner) = skill_setup(&[("ok.sh", "true")])?;
    for mode in ["go-v1", "cargo-v1"] {
        let req = skill_req(&temp, "ok.sh", json!({"mode": mode}))?;
        refusal(runner.skill_runtime_exec(&bound(&req)?, None), "unsupported_executable_skill");
        let reply = raw_exec(&temp, &req)?;
        assert_eq!(reply.pointer("/error/code"), Some(&json!("unsupported_executable_skill")));
        refusal(runner.skill_runtime_exec(&BoundSkillRuntimeRequest::unverified(req), None), "unsupported_executable_skill");
    }
    for mode in ["npm-v1", "swift-v1", "node-v1"] {
        assert!(skill_req(&temp, "ok.sh", json!({"mode": mode})).is_err());
    }
    let mock = |protocol: &str, env_clear: bool, driver: &str| {
        format!(
            r#"case "$1" in
capabilities) printf '%s' '{{"protocol":"{protocol}","provider":"mock","policies":["script-worker-v1"],"drivers":["{driver}"],"interpreters":[],"enforces":["env_read","secrets","exec","network","filesystem"],"attests":{{"env_clear":{env_clear},"cwd_confined":true,"argv_only":true}},"limits":{{"max_timeout_seconds":300,"max_output_bytes":131072}}}}' ;;
exec) cat >/dev/null; printf '%s' '{{"protocol":"skill-runtime/v1","exit_code":0,"timed_out":false,"stdout":"built","stderr":"","duration_ms":1}}' ;;
esac"#
        )
    };
    let close = Some(("provider_invalid_response", VerdictKind::Close));
    let go = skill_req(&temp, "ok.sh", json!({"mode": "go-v1"}))?;
    for (body, outcome) in [
        (mock("runtime-provider/v1", true, "go-v1"), close),
        (mock("skill-runtime/v1", true, "npm-v1"), close),
        (mock("skill-runtime/v1", false, "go-v1"), Some(("skill_capability_denied", VerdictKind::Refuse))),
        (mock("skill-runtime/v1", true, "go-v1"), None),
    ] {
        provider(&store, ProviderRole::SkillRuntime, &script(&temp, "mock", &body)?, 10)?;
        let result = runner.skill_runtime_exec(&bound(&go)?, None);
        assert_eq!(result.as_ref().err().map(|e| (e.code(), e.verdict_kind())), outcome);
    }
    assert_eq!(runner.skill_runtime_exec(&bound(&go)?, None)?.stdout, "built");
    let cargo = skill_req(&temp, "ok.sh", json!({"mode": "cargo-v1"}))?;
    refusal(runner.skill_runtime_exec(&bound(&cargo)?, None), "unsupported_executable_skill");
    Ok(())
}
// Proves `HW-PROV-011` pins at the shared library gate: an unpinned interpreter (even one the caller
// names), a caller path other than the pin, and a pin that is not an executable regular file all
// refuse `invalid_provider_executable` before spawn; an empty caller path runs the pin (control).
#[test]
fn interpreter_pins_are_mandatory_and_exact_at_the_library_gate() -> TestResult {
    let (temp, store, runner) = skill_setup(&[("ok.sh", "printf ok")])?;
    let req = skill_req(&temp, "ok.sh", json!({"interpreter_path": ""}))?;
    assert_eq!(runner.skill_runtime_exec(&bound(&req)?, None)?.stdout, "ok");
    let zsh = skill_req(&temp, "ok.sh", json!({"interpreter_path": fs::canonicalize("/bin/zsh")?}))?;
    refusal(runner.skill_runtime_exec(&bound(&zsh)?, None), "invalid_provider_executable");
    fs::write(temp.path().join("plain"), "not executable")?;
    for pin in [json!({}), json!({"sh-v1": "bin/sh"}), json!({"sh-v1": temp.path().join("plain")}), json!({"sh-v1": temp.path()})] {
        pins(&store, pin)?;
        refusal(runner.skill_runtime_exec(&bound(&skill_req(&temp, "ok.sh", json!({}))?)?, None), "invalid_provider_executable");
        refusal(runner.skill_runtime_check(&bound(&req)?, None), "invalid_provider_executable");
    }
    Ok(())
}
/// Polls until `pid` no longer exists (reaped); `false` if it is still alive after ~4 s.
fn gone(pid: &str) -> Boxed<bool> {
    let pid = nix::unistd::Pid::from_raw(pid.trim().parse()?);
    Ok((0..400).any(|_| {
        std::thread::sleep(Duration::from_millis(10));
        nix::sys::signal::kill(pid, None).is_err()
    }))
}
// Proves `HW-PROV-011` host reaping: a script that SIGSTOPs its own runner is still ended by the
// outer provider deadline (`provider_timeout`) with runner AND interpreter dead, and a detached
// background `sleep` of a script that exits 0 is dead once the call returns (the reply is kept).
#[test]
fn host_reaps_stopped_runner_and_detached_grandchild() -> TestResult {
    let stop = "import os,signal,sys,time\nopen(sys.argv[1],'w').write(f'{os.getppid()} {os.getpid()}')\nos.kill(os.getppid(),signal.SIGSTOP)\ntime.sleep(30)";
    let detach = "sleep 60 </dev/null >/dev/null 2>&1 & echo $!; echo ok";
    let (temp, store, runner) = skill_setup(&[("stop.py", stop), ("detach.sh", detach)])?;
    let out = runner.skill_runtime_exec(&bound(&skill_req(&temp, "detach.sh", json!({}))?)?, None)?;
    let (pid, rest) = out.stdout.split_once('\n').ok_or("no pid")?;
    assert_eq!((rest, out.exit_code), ("ok\n", Some(0)));
    assert!(gone(pid)?, "detached grandchild {pid} outlived a clean exit");
    provider(&store, ProviderRole::SkillRuntime, SKILL_RUNNER, 2)?;
    let pids = temp.path().join("pids");
    let python = json!({"interpreter":"python3-v1","interpreter_path":"","timeout_seconds":1,"args":[pids]});
    let signed = bound(&skill_req(&temp, "stop.py", python)?)?;
    let started = Instant::now();
    refusal(runner.skill_runtime_exec(&signed, None), "provider_timeout");
    assert!(started.elapsed() < Duration::from_secs(6));
    let listed = fs::read_to_string(&pids)?;
    assert_eq!(listed.split_whitespace().count(), 2);
    for pid in listed.split_whitespace() {
        assert!(gone(pid)?, "pid {pid} survived the outer timeout");
    }
    Ok(())
}

fn clean_model_env(cmd: &mut Command, home: &Path) {
    for prefix in ["HALIGWARD", "ARCHON", "CURATOR"] {
        for key in ["HOME", "CONFIG", "SYSTEM_CONFIG", "RUNTIME_PROVIDER"] { cmd.env_remove(format!("{prefix}_{key}")); }
    }
    cmd.env("HOME", home);
}
#[test]
fn catalog_child() -> TestResult {
    let Ok(dsl) = std::env::var("MODEL_TEST_DSL") else { return Ok(()); };
    let home = std::env::var("HOME")?;
    let mut paths = ConfigPaths::new(std::env::var("MODEL_TEST_HOME").unwrap_or(home.clone()), None);
    paths.system_config_path = Path::new(&home).join("system.json");
    let dry_run = std::env::var_os("MODEL_TEST_PREVIEW").is_some();
    let api = AgentApi::new(ConfigStore::new(paths));
    let result = api.mutate(&dsl, ApiOptions { dry_run, ..options() });
    match std::env::var("MODEL_TEST_ERROR").as_deref() {
        Ok("*") => assert!(result.is_err()),
        Ok("catalog_commit_incomplete") => {
            let e = result.err().ok_or("unexpected commit")?;
            assert_eq!(e.code(), "catalog_commit_incomplete");
            assert_eq!(e.verdict_kind(), VerdictKind::Refuse);
            assert!(e.detail().is_some_and(|s| s.contains("re-run")));
        }
        Ok(code) => refusal(result, code),
        Err(_) => { let v = result?; if std::env::var_os("MODEL_TEST_PRINT").is_some() { println!("MODEL_OUT={v}"); } }
    }
    Ok(())
}
fn model_call(home: &Path, dsl: &str, expected: &str, limited: bool) -> Boxed<Command> {
    let mut cmd = if limited {
        let mut shell = Command::new("/bin/sh");
        shell.args(["-c", "trap '' XFSZ; ulimit -f 8 || exit 8; exec \"$@\"", "limit"]).arg(std::env::current_exe()?);
        shell
    } else { Command::new(std::env::current_exe()?) };
    clean_model_env(&mut cmd, home);
    cmd.args(["--exact","catalog_child","--nocapture"]).env("MODEL_TEST_DSL", dsl);
    if !expected.is_empty() { cmd.env("MODEL_TEST_ERROR", expected); }
    Ok(cmd)
}
fn check_call(cmd: &mut Command) -> TestResult {
    let out = cmd.output()?;
    assert!(out.status.success(), "{} {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    Ok(())
}
const ADD: &str = "add_runtime_model(codex,future,efforts=[high])";
const REMOVE: &str = "remove_runtime_model(codex,future)";
fn model_seed(store: &ConfigStore, exe: &str, enabled: bool) -> TestResult {
    seed(store, &json!({"schema_version":12,"projects":{},"skills_root":"skills",
        "providers":{"runtime_provider":{"enabled":enabled,"executable":exe}}}))
}
#[test]
fn canonical_origin_lock_preview_and_standalone() -> TestResult {
    let (temp, store) = setup()?;
    let root = temp.path();
    let cfg = store.paths.write_path();
    let lock = cfg.with_file_name("config.json.lock");
    let catalog = cfg.with_file_name("catalog.toml");
    let preview = |expected| -> Boxed<Command> {
        let mut cmd = model_call(root, ADD, expected, false)?;
        cmd.env("MODEL_TEST_PREVIEW","1");
        Ok(cmd)
    };
    check_call(preview("provider_env_override_refused")?.env("CURATOR_RUNTIME_PROVIDER", "/bin/sh"))?;
    assert!(!root.join(".curator").exists());
    model_seed(&store, "absent-provider", false)?;
    check_call(preview("policy_path_untrusted")?.env("CURATOR_CONFIG", &cfg))?;
    check_call(preview("policy_path_untrusted")?.env("ARCHON_HOME", cfg.parent().ok_or("parent")?))?;
    let other = tempfile::tempdir()?;
    check_call(preview("policy_path_untrusted")?.env("MODEL_TEST_HOME", other.path()))?;
    let legacy = root.join(".archon/config.json");
    fs::create_dir(root.join(".archon"))?;
    fs::rename(&cfg, &legacy)?;
    check_call(&mut preview("policy_path_untrusted")?)?;
    fs::rename(&legacy, &cfg)?;
    fs::create_dir(root.join(".haligward"))?;
    for legacy_toml in ["catalog.toml", "runtimes.toml", "engines.toml"] {
        symlink("missing", root.join(".haligward").join(legacy_toml))?;
        check_call(&mut preview("policy_path_untrusted")?)?;
        fs::remove_file(root.join(".haligward").join(legacy_toml))?;
    }
    check_call(&mut preview("")?)?;
    assert!(!catalog.exists() && !lock.exists());
    fs::write(&lock, b"unchanged")?;
    for mode in [0o400,0o200,0] {
        fs::set_permissions(&lock, fs::Permissions::from_mode(mode))?;
        check_call(&mut preview("evidence_unavailable")?)?;
        check_call(&mut model_call(root, ADD, "evidence_unavailable", false)?)?;
        assert_eq!(fs::metadata(&lock)?.permissions().mode() & 0o777, mode);
    }
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600))?;
    check_call(&mut preview("")?)?;
    assert_eq!(fs::read(&lock)?, b"unchanged");
    fs::rename(&lock, root.join("real"))?;
    symlink("real", &lock)?;
    check_call(&mut preview("evidence_unavailable")?)?;
    check_call(&mut model_call(root, ADD, "evidence_unavailable", false)?)?;
    fs::remove_file(&lock)?;
    fs::rename(root.join("real"), &lock)?;
    fs::hard_link(&lock, root.join("second"))?;
    check_call(&mut preview("*")?)?;
    fs::remove_file(root.join("second"))?;
    let before = fs::read(&cfg)?;
    for op in ["set_env(path=[environments,security_posture],value=hardened)", "unset_env(knob=providers.runtime_provider)",
        "set_env(path=[providers,runtime_provider],value={executable:missing,enabled:false})", "set_top(security_posture,hardened)",
        "set_provider(role=session_host,executable=example)", "unset_provider(runtime_provider)", "unset_top(providers)"] {
        check_call(&mut model_call(root, &format!("{op};{ADD}"), "invalid_knob_value", false)?)?;
    }
    check_call(&mut model_call(root, &format!("{ADD} {{ catalog_toml }}"), "unknown_field", false)?)?;
    assert_eq!(fs::read(&cfg)?, before);
    check_call(&mut model_call(root, ADD, "", false)?)?;
    assert!(fs::read_to_string(&catalog)?.contains("vendors.openai.models"));
    let text = format!("{}aliases = [\"nickname\"]\n", fs::read_to_string(&catalog)?);
    fs::write(&catalog, &text)?;
    let op = format!("set_env(knob=runtimes.codex,value={{allowed_models:[{{id:nickname}}]}});{REMOVE}");
    check_call(&mut model_call(root, &op, "invalid_knob_value", false)?)?;
    assert_eq!(fs::read_to_string(&catalog)?, text);
    check_call(&mut model_call(root, REMOVE, "", false)?)?;
    assert!(!catalog.exists());
    // Standalone incompatibility, shared-window validation, legacy mixed-none readability, and projection fidelity.
    check_call(&mut model_call(root, "add_runtime_model(codex,future,efforts=[none,high])", "invalid_knob_value", false)?)?;
    check_call(&mut model_call(root, "add_runtime_model(codex,future,efforts=[low])", "", false)?)?;
    check_call(&mut model_call(root, "add_runtime_model(codex,future,efforts=[high])", "invalid_knob_value", false)?)?;
    check_call(&mut model_call(root, "add_runtime_model(claude,future,vendor=openai,efforts=[high])", "invalid_knob_value", false)?)?;
    let swap = "remove_runtime_model(codex,future,vendor=openai);add_runtime_model(codex,future,vendor=anthropic,efforts=[low],notes=v2)";
    check_call(model_call(root, swap, "invalid_knob_value", false)?.env("MODEL_TEST_PREVIEW", "1"))?;
    check_call(&mut model_call(root, swap, "invalid_knob_value", false)?)?;
    check_call(&mut model_call(root, "add_runtime_model(claude,shared,efforts=[high],context_window=200000)", "", false)?)?;
    check_call(&mut model_call(root, "add_runtime_model(codex,shared,vendor=anthropic,efforts=[high],context_window=42)", "invalid_knob_value", false)?)?;
    check_call(&mut model_call(root, "remove_runtime_model(claude,shared)", "", false)?)?;
    let mut mixed = store.load_effective()?.user_raw().clone();
    mixed.pointer_mut("/runtimes/codex_cli/allowed_models").and_then(Value::as_array_mut).ok_or("arr")?.push(json!({"id":"legacy","reasoning":["none","high"]}));
    seed(&store, &mixed)?;
    check_call(&mut model_call(root, "remove_runtime_model(codex,legacy)", "", false)?)?;
    let proj = model_call(root, "add_runtime_model(codex,future,efforts=[low]) { ok }", "", false)?.env("MODEL_TEST_PREVIEW", "1").env("MODEL_TEST_PRINT", "1").output()?;
    assert!(proj.status.success() && String::from_utf8_lossy(&proj.stdout).contains(r#"MODEL_OUT={"ok":true}"#));
    check_call(&mut model_call(root, REMOVE, "", false)?)?;
    Ok(())
}
#[test]
fn recovery_retries_only_unfinished_file_and_bounds_output_before_commit() -> TestResult {
    use std::os::unix::fs::MetadataExt;
    let (temp, store) = setup()?;
    let cfg = store.paths.write_path();
    let catalog = cfg.with_file_name("catalog.toml");
    model_seed(&store, "absent-provider", false)?;
    // Both catalog-first and config-first replay preflights refuse batches whose recovery exceeds 1 MiB.
    let big_add = format!("{ADD};{}set_top(preferred_locale,\"{}\")", "enable_runtime(codex);".repeat(30), "x".repeat(40000));
    check_call(&mut model_call(temp.path(), &big_add, "*", false)?)?;
    assert!(!catalog.exists());
    check_call(&mut model_call(temp.path(), ADD, "", false)?)?;
    let (pre_cfg, pre_cat) = (fs::read(&cfg)?, fs::read(&catalog)?);
    let big_replay = format!("{REMOVE};{}set_top(preferred_locale,\"{}\")", "enable_runtime(codex);".repeat(30), "x".repeat(40000));
    check_call(&mut model_call(temp.path(), &big_replay, "*", false)?)?;
    assert_eq!((fs::read(&cfg)?, fs::read(&catalog)?), (pre_cfg, pre_cat));
    check_call(&mut model_call(temp.path(), REMOVE, "", false)?)?;
    let mut raw = store.load_effective()?.user_raw().clone();
    raw.as_object_mut().ok_or("object")?.insert("preferred_locale".into(), json!("x".repeat(40000)));
    seed(&store, &raw)?;
    let before = fs::read(&cfg)?;
    check_call(&mut model_call(temp.path(), &format!("{ADD};{}", "enable_runtime(codex);".repeat(30)), "*", false)?)?;
    assert_eq!(fs::read(&cfg)?, before);
    assert!(!catalog.exists());
    check_call(&mut model_call(temp.path(), ADD, "catalog_commit_incomplete", true)?)?;
    let inode = fs::metadata(&catalog)?.ino();
    assert_eq!(fs::read(&cfg)?, before);
    for _ in 0..2 { check_call(&mut model_call(temp.path(), ADD, "", false)?)?; }
    assert_eq!(fs::metadata(&catalog)?.ino(), inode);
    assert_ne!(fs::read(&cfg)?, before);
    Ok(())
}

#[test]
fn provider_oracle_orders_both_ways_and_authenticates_graduation() -> TestResult {
    let (temp, store) = setup()?;
    let root = temp.path();
    let cfg = store.paths.write_path();
    let catalog = cfg.with_file_name("catalog.toml");
    let exe = script(&temp, "provider", r#"exec python3 -B "$(dirname "$0")/fixture.py" "$@""#)?;
    fs::write(root.join("fixture.py"), r#"import sys, json, os
from pathlib import Path
p = 'runtime-provider/v1'
def emit(**kw): print(json.dumps(dict(protocol=p, **kw)))
def conflict(subject):
    fault = Path(__file__).with_name('fault')
    mode = fault.read_text() if fault.exists() else ''
    if mode == 'text': print('catalog_conflicting')
    else: print(json.dumps(dict(protocol='other' if mode=='protocol' else p, padding='x'*65536 if mode=='size' else '',
              error=dict(code='catalog_conflicting',subject='foreign' if mode=='subject' else subject))))
    sys.exit(2 if mode=='status' else 1)
if sys.argv[1]=='capabilities':
    models = [dict(vendor='openai',id=i,alias_of='',systems=['codex'],context_window=w,effort_support='required',vocabulary=['low','high','max']) for i,w in [('graduate',0),('other',200000)]]
    models.append(dict(vendor='moonshot',id='kimi-only',alias_of='',systems=['kimi'],context_window=0,effort_support='none',vocabulary=[]))
    emit(model_catalog=dict(schema_version=1,effort_order=['low','high','max'],vendors=['openai','moonshot'],
         compiled_models=models,runtime_declarations=[
             dict(id='codex',system='codex',vendor='openai',models=[dict(vendor='openai',id='owned',alias_of='',systems=['codex'],effort_support='none',vocabulary=[],context_window=0)]),
             dict(id='other-rt',system='other-rt',vendor='',models=[dict(vendor='',id='vendorless-only',alias_of='',systems=['other-rt'],effort_support='none',vocabulary=[],context_window=0)])]))
    sys.exit(0)
r = json.load(sys.stdin)
home = Path(r['work_dir'])
assert r['env']==['HOME='+str(home),'PATH='+str(home/'bin')]
assert str(home)==os.environ['HOME'] and home.stat().st_mode & 0o777 == 0o700
assert r['permission_mode']=='native' and r['tool_release']=='1.5.16' and Path(r['home']).is_absolute()
assert all((home/'bin'/b).stat().st_mode & 0o777 == 0o700 for b in ['codex','claude','kimi','agy'])
assert not any(k in home.parts for k in ['.haligward','.archon','.curator'])
Path(__file__).with_name('oracle-path').write_text(str(home))
f = home/'.curator/catalog.toml'
t = f.read_text() if f.exists() else ''
m, effort = r['model'], r.get('effort')
if 'models."graduate"' in t: conflict('graduate')
if 'models."other"' in t: conflict('other')
if 'aliases = ["other"]' in t: conflict('alias')
bi = Path(__file__).with_name('bad-inter')
if bi.exists() and m=='future':
    mode, n = bi.read_text().split(':')
    n = int(n) - 1
    bi.write_text(f'{mode}:{n}')
    if n == 0:
        if mode == 'read': emit(error=dict(code='catalog_read_failed',subject='catalog.toml')); sys.exit(1)
        print('not-json'); sys.exit(0)
if m=='future' and effort=='max' and '"max"' not in t: sys.exit(1)
if m=='fresh' and 'models."fresh"' not in t: sys.exit(1)
if effort=='none': sys.exit(1)
if m=='window':
    emit(system='claude-code',binary='claude',argv=['--model',m],env=['CLAUDE_CODE_AUTO_COMPACT_WINDOW=500000'])
    sys.exit(0)
if m=='swapped': m='another'
sys_id = 'claude-code' if r['env_id']=='claude_code' else 'codex'
emit(system=sys_id,binary='claude' if sys_id=='claude-code' else 'codex',argv=['--model',m] if m else [],env=[])
"#)?;
    model_seed(&store, &exe, true)?;
    let initial = fs::read(&cfg)?;
    for tier in [".haligward",".archon",".curator"] {
        fs::create_dir_all(root.join(tier))?;
        check_call(model_call(root, "add_runtime_model(codex,fresh,efforts=[none])", "", false)?
            .env("MODEL_TEST_PREVIEW","1").env("TMPDIR",root.join(tier)))?;
        assert!(!Path::new(&fs::read_to_string(root.join("oracle-path"))?).exists());
    }
    for dsl in ["add_runtime_model(codex,graduate,context_window=200000)", "add_runtime_model(codex,other,context_window=100000)",
        "remove_runtime_model(codex,owned,vendor=alibaba)", "remove_runtime_model(codex,graduate,vendor=alibaba)",
        "add_runtime_model(codex,fresh)", "add_runtime_model(codex,graduate,efforts=[none])",
        "add_runtime_model(codex,kimi-only,efforts=[none])", "add_runtime_model(codex,vendorless-only,efforts=[high])"] {
        check_call(&mut model_call(root,dsl,"invalid_knob_value",false)?)?;
    }
    for dsl in ["add_runtime_model(codex,swapped,efforts=[high])", "add_runtime_model(claude,window,vendor=anthropic,efforts=[none],context_window=200000)"] {
        check_call(&mut model_call(root,dsl,"provider_invalid_response",false)?)?;
    }
    assert_eq!(fs::read(&cfg)?, initial);
    check_call(&mut model_call(root,"add_runtime_model(codex,future,efforts=[high,max])","",false)?)?;
    let before = fs::read(&cfg)?;
    let text = fs::read_to_string(&catalog)?;
    let mixed = format!("{ADD};add_runtime_model(codex,fresh,efforts=[none])");
    check_call(&mut model_call(root,&mixed,"*",false)?)?;
    assert_eq!(fs::read(&cfg)?, before);
    assert_eq!(fs::read_to_string(&catalog)?, text);
    // A large config fails before rename on narrowing. A catalog-first order would leave changed bytes.
    let mut raw = store.load_effective()?.user_raw().clone();
    raw.as_object_mut().ok_or("object")?.insert("preferred_locale".into(), json!("x".repeat(40000)));
    seed(&store, &raw)?;
    check_call(&mut model_call(root, ADD, "evidence_unavailable", true)?)?;
    assert_eq!(fs::read_to_string(&catalog)?, text);
    assert_eq!(store.load_effective()?.user_raw(), &raw);
    // Protocol and structured infrastructure failures during intermediate validation propagate cleanly.
    for (spec, code) in [("json:3", "invalid_json"), ("read:3", "provider_exec_failed")] {
        fs::write(root.join("bad-inter"), spec)?;
        check_call(&mut model_call(root, "add_runtime_model(codex,future,efforts=[high,max],notes=n,context_window=200000)", code, false)?)?;
    }
    fs::remove_file(root.join("bad-inter"))?;
    check_call(&mut model_call(root, ADD, "", false)?)?;
    let stale = |id| format!("[vendors.openai.models.\"{id}\"]\nsystems=[\"codex\"]\neffort={{support=\"none\"}}\n");
    let graduated = format!("schema_version=1\n{}{}", stale("graduate"), stale("other"));
    let repair = "add_runtime_model(codex,graduate,efforts=[high]);remove_runtime_model(codex,other)";
    let mut bad_grad = store.load_effective()?.user_raw().clone();
    bad_grad.pointer_mut("/runtimes/codex_cli/allowed_models").and_then(Value::as_array_mut).ok_or("arr")?.push(json!({"id":"graduate","reasoning":["minimal"]}));
    seed(&store, &bad_grad)?;
    fs::write(&catalog, &graduated)?;
    check_call(&mut model_call(root, "add_runtime_model(codex,graduate,efforts=[high])", "invalid_knob_value", false)?)?;
    assert_eq!(fs::read_to_string(&catalog)?, graduated);
    bad_grad.pointer_mut("/runtimes/codex_cli/allowed_models").and_then(Value::as_array_mut).ok_or("arr")?.pop();
    seed(&store, &bad_grad)?;
    fs::remove_file(&catalog)?;
    let fresh = "add_runtime_model(codex,fresh,efforts=[none])";
    check_call(&mut model_call(root, fresh, "catalog_commit_incomplete", true)?)?;
    assert!(fs::read_to_string(&catalog)?.contains("models.\"fresh\""));
    check_call(&mut model_call(root, fresh, "", false)?)?;
    let bad = format!("{graduated}{}aliases = [\"other\"]\n",stale("fresh"));
    fs::write(&catalog, &bad)?;
    check_call(&mut model_call(root,&format!("{repair};remove_runtime_model(codex,fresh)"),"*",false)?)?;
    assert_eq!(fs::read_to_string(&catalog)?,bad);
    fs::write(&catalog,&graduated)?;
    let fault = root.join("fault");
    for mode in ["text","status","protocol","size","subject"] {
        fs::write(&fault,mode)?;
        check_call(&mut model_call(root,repair,if mode=="subject" { "invalid_knob_value" } else { "provider_exec_failed" },false)?)?;
        assert_eq!(fs::read_to_string(&catalog)?,graduated);
    }
    fs::remove_file(fault)?;
    check_call(&mut model_call(root,repair,"",false)?)?;
    assert!(!catalog.exists());
    let (zero, bin) = (tempfile::tempdir()?, tempfile::tempdir()?);
    fs::copy(&exe, bin.path().join("curator-runtime"))?;
    fs::copy(root.join("fixture.py"), bin.path().join("fixture.py"))?;
    let path_env = format!("{}:{}", bin.path().display(), std::env::var("PATH").unwrap_or_default());
    check_call(model_call(zero.path(), ADD, "", false)?.env("PATH", &path_env).env("MODEL_TEST_PREVIEW", "1"))?;
    check_call(model_call(zero.path(), ADD, "", false)?.env("PATH", &path_env))?;
    let claude_only = script(&temp, "claude-only", r#"if [ "$1" = capabilities ]; then printf '%s' '{"protocol":"runtime-provider/v1","model_catalog":{"schema_version":1,"effort_order":["high"],"vendors":["anthropic"],"compiled_models":[],"runtime_declarations":[{"id":"claude-code","system":"claude-code","vendor":"anthropic","models":[]}]}}'; exit 0; fi
cat | grep -q '"env_id":"claude_code"' || exit 1; printf '%s' '{"protocol":"runtime-provider/v1","system":"claude-code","binary":"claude","argv":["--model","claude-x"],"env":[]}'"#)?;
    model_seed(&store, &claude_only, true)?;
    check_call(model_call(root, "add_runtime_model(claude,claude-x,efforts=[high])", "", false)?.env("MODEL_TEST_PREVIEW", "1"))?;
    Ok(())
}
#[test]
fn launch_home_config_authority_and_explicit_none() -> TestResult {
    let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let home = temp.path().join("selected");
    let store = ConfigStore::new(ConfigPaths::new(&home, None));
    let cfg = store.paths.write_path();
    let exe = script(&temp,"compile","cat > \"$(dirname \"$0\")/request\"\nprintf '%s' '{\"protocol\":\"runtime-provider/v1\",\"system\":\"codex\",\"binary\":\"/bin/sh\",\"argv\":[],\"env\":[]}'")?;
    seed(&store, &json!({"schema_version":12,"projects":{},"skills_root":"skills","runtimes":{"codex_cli":{"enabled":true}},"providers":{"runtime_provider":{"executable":exe}}}))?;
    let lock = curator_wire::context::ContextLock::parse(&serde_json::to_vec(&json!({"schema_version":6,"hash_version":2,"root":"starter","members":[{"kind":"context","name":"starter","version":"1.0.0","state_sha256":"a".repeat(64),"weight":0,"overlay":false,"required_by":[]}],"precedence":{"winner":"higher-weight","placement":"winner-last"},"codex_settings":{},"codex_settings_contributions":[],"skill_integrity":[]}))?)?;
    curator_shell::homes::materialize_managed_homes(&home.join(".curator/environments/starter"), "starter", &lock, b"# Context\n", &Default::default(), curator_core::HARNESS_ALL_MASK, &Default::default())?;
    let seat = home.join(".curator/host/sessions/demo");
    fs::create_dir_all(&seat)?;
    fs::write(seat.join("launch.json"),br#"{"version":"launch-spec/v1","seat":"demo","harness":"codex_cli","effort":"high"}"#)?;
    let cli = Path::new(env!("CARGO_BIN_EXE_curator-skill-runtime")).with_file_name("curator");
    let run = |path: &Path| { let mut cmd = Command::new(&cli); clean_model_env(&mut cmd, temp.path()); cmd.arg("--home").arg(&home).arg("--config").arg(path).args(["--dry-run","--json","run","codex","--profile","starter","--seat","demo","--reasoning","none"]).output() };
    for path in [cfg.with_file_name("alternate.json"),temp.path().join(".curator/config.json")] {
        fs::create_dir_all(path.parent().ok_or("path")?)?;
        fs::copy(&cfg,&path)?;
        assert!(!run(&path)?.status.success());
    }
    assert!(!temp.path().join("request").exists());
    let out = run(&cfg)?;
    assert!(out.status.success(), "{}",String::from_utf8_lossy(&out.stderr));
    let req: Value = serde_json::from_slice(&fs::read(temp.path().join("request"))?)?;
    assert!(req.pointer("/spec/effort").is_none() && req.get("effort").is_none() && req.get("env").and_then(Value::as_array).ok_or("env")?.contains(&json!(format!("HOME={}",home.display()))));
    Ok(())
}
#[test]
fn real_catalog_provider_contract_when_provisioned() -> TestResult {
    let Ok(exe) = std::env::var("CURATOR_TEST_RUNTIME_PROVIDER") else { return Ok(()); };
    let (temp,store) = setup()?;
    let catalog = store.paths.write_path().with_file_name("catalog.toml");
    model_seed(&store,&exe,true)?;
    check_call(model_call(temp.path(), ADD, "", false)?.env("MODEL_TEST_PREVIEW","1"))?;
    check_call(&mut model_call(temp.path(),"remove_runtime_model(codex,gpt-6.3-astra,vendor=alibaba)","*",false)?)?;
    check_call(&mut model_call(temp.path(),"add_runtime_model(codex,kimi-code/k3-256k,efforts=[none])","invalid_knob_value",false)?)?;
    check_call(&mut model_call(temp.path(),"add_runtime_model(codex,future,efforts=[high,max])","",false)?)?;
    let (cfg_before, cat_before) = (fs::read(store.paths.write_path())?, fs::read(&catalog)?);
    check_call(&mut model_call(temp.path(),&format!("{ADD};add_runtime_model(codex,fresh,efforts=[none])"),"invalid_knob_value",false)?)?;
    assert_eq!((fs::read(store.paths.write_path())?, fs::read(&catalog)?), (cfg_before, cat_before.clone()));
    let mut raw = store.load_effective()?.user_raw().clone();
    raw.as_object_mut().ok_or("object")?.insert("preferred_locale".into(), json!("x".repeat(40000)));
    seed(&store, &raw)?;
    check_call(&mut model_call(temp.path(), REMOVE, "evidence_unavailable", true)?)?;
    assert_eq!(fs::read(&catalog)?, cat_before);
    check_call(&mut model_call(temp.path(), REMOVE, "", false)?)?;
    assert!(!catalog.exists());
    let write_cat = |s: &str| -> TestResult { fs::write(&catalog, s)?; fs::set_permissions(&catalog, fs::Permissions::from_mode(0o600))?; Ok(()) };
    let caps: Value = serde_json::from_slice(&Command::new(&exe).arg("capabilities").output()?.stdout)?;
    if let Some(id) = caps.pointer("/model_catalog/runtime_declarations").and_then(Value::as_array).into_iter().flatten()
        .filter(|d| d.get("vendor").and_then(Value::as_str) == Some("") && d.get("system").and_then(Value::as_str) != Some("codex"))
        .flat_map(|d| d.get("models").and_then(Value::as_array).into_iter().flatten()).find_map(|m| m.get("id").and_then(Value::as_str)) {
        check_call(&mut model_call(temp.path(), &format!("add_runtime_model(codex,{id},efforts=[high])"), "invalid_knob_value", false)?)?;
        let aliased = format!("schema_version = 1\n[vendors.openai.models.future]\nsystems = [\"claude-code\"]\naliases = [\"{id}\"]\neffort = {{ support = \"required\", accepts = [\"high\"], recommended = \"high\" }}\n");
        write_cat(&aliased)?;
        let cfg_snap = fs::read(store.paths.write_path())?;
        check_call(&mut model_call(temp.path(), &format!("set_env(knob=runtimes.codex,value={{allowed_models:[{{id:\"{id}\",reasoning:[high]}}]}});add_runtime_model(codex,future,efforts=[high])"), "invalid_knob_value", false)?)?;
        assert_eq!((fs::read(store.paths.write_path())?, fs::read_to_string(&catalog)?), (cfg_snap, aliased));
        fs::remove_file(&catalog)?;
    }
    write_cat("schema_version = 1\n[vendors.openai.models.astra]\neffort = { accepts = [\"minimal\"] }\n")?;
    check_call(model_call(temp.path(), "add_runtime_model(codex,gpt-6-astra,efforts=[minimal])", "", false)?.env("MODEL_TEST_PREVIEW", "1"))?;
    fs::remove_file(&catalog)?;
    for dsl in ["add_runtime_model(claude,c-win,efforts=[high],context_window=200000)", "add_runtime_model(claude,c-win,efforts=[high],context_window=250000)", "remove_runtime_model(claude,c-win)"] {
        check_call(&mut model_call(temp.path(), dsl, "", false)?)?;
    }
    assert!(!catalog.exists());
    Ok(())
}

// Claim (DIR-228, Gate-1 P1-1/P1-2/P1-4): `pi` credential_store reconciles runtime vs wildcard,
// config-only `pi` models never touch `catalog.toml` and never pollute non-Pi probes in either batch order.
#[test]
fn pi_credential_reconcile_and_order_independent_mixed_model_batches() -> TestResult {
    use curator_shell::config_store::merged;
    let (_t, store) = setup()?;
    let rt_only = json!({"schema_version":12,"skills_root":"/tmp/s","projects":{},"runtimes":{"pi":{"enabled":true,"credential_store":"keychain"}}});
    let wc_only = json!({"schema_version":12,"skills_root":"/tmp/s","projects":{},"environments":{"credential_store":{"*":{"pi":"file"}}}});
    let both = json!({"schema_version":12,"skills_root":"/tmp/s","projects":{},"runtimes":{"pi":{"enabled":true,"credential_store":"keychain"}},"environments":{"credential_store":{"*":{"pi":"file"}}}});
    assert_eq!(merged(&rt_only, &json!({}), &[])?.raw().pointer("/environments/credential_store/*/pi"), Some(&json!("keychain")));
    assert_eq!(merged(&wc_only, &json!({}), &[])?.raw().pointer("/runtimes/pi/credential_store"), Some(&json!("file")));
    assert_eq!(merged(&both, &json!({}), &[])?.raw().pointer("/runtimes/pi/credential_store"), Some(&json!("file")));
    assert_eq!(merged(&both, &json!({}), &[])?.raw().pointer("/environments/credential_store/*/pi"), Some(&json!("file")));
    assert!(AgentApi::new(store).guide()?.pointer("/vocabularies/harnesses").and_then(Value::as_array).is_some_and(|a| a.contains(&json!("pi"))));

    // Gate-2 P2-2: library ModelEdit(remove=true) under matching HOME asserts exact `invalid_knob_value` + valid control, and `set_env(runtimes.pi)` rejects non-"none" reasoning.
    assert!(curator_wire::knob::parse_knob_value(
        &curator_wire::knob::KnobAddress::Runtime { harness: Harness::Pi },
        json!({"enabled":true,"allowed_models":[{"id":"m1","reasoning":["high"]}]})
    ).is_err());
    let (temp_rm, st_rm) = setup()?;
    seed(&st_rm, &json!({"schema_version":12,"projects":{},"skills_root":"skills","runtimes":{"pi":{"enabled":true,"allowed_models":[{"id":"m1","reasoning":["none"]}]}}}))?;
    let mut rm_cmd = Command::new(std::env::current_exe()?);
    clean_model_env(&mut rm_cmd, temp_rm.path());
    rm_cmd.args(["--exact", "pi_remove_model_edit_child", "--nocapture"]).env("MODEL_TEST_PI_REMOVE", "1");
    check_call(&mut rm_cmd)?;

    // Mixed batches in both 2-harness & 3-harness orders: assert observed baseline probes + refusal controls.
    let probe_script = |temp: &TempDir, name: &str, extra_guard: &str| -> std::io::Result<(String, std::path::PathBuf)> {
        let log = temp.path().join("probes.log");
        let body = format!(
            "if [ \"$1\" = capabilities ]; then printf '%s\\n' '{{\"protocol\":\"runtime-provider/v1\",\"model_catalog\":{{\"schema_version\":1,\"effort_order\":[\"low\",\"medium\",\"high\"],\"vendors\":{{}},\"compiled_models\":[],\"runtime_declarations\":[{{\"vendor\":\"openai\",\"system\":\"codex\",\"id\":\"codex\",\"models\":[]}},{{\"vendor\":\"moonshot\",\"system\":\"kimi\",\"id\":\"kimi\",\"models\":[]}}]}}}}'; exit 0; fi\n\
body=$(cat); sys=$(printf '%s' \"$body\" | sed -n 's/.*\"env_id\":\"\\([^\"]*\\)\".*/\\1/p'); mod=$(printf '%s' \"$body\" | sed -n 's/.*\"model\":\"\\([^\"]*\\)\".*/\\1/p')\n\
[ \"$sys\" = codex_cli ] && sys=codex; [ \"$sys\" = kimi_code ] && sys=kimi\n\
catf=\"$HOME/.curator/catalog.toml\"; printf '%s:%s\\n' \"$sys\" \"$mod\" >> '{}'\n\
{extra_guard}\n\
if [ -n \"$mod\" ]; then argv=\"[\\\"--model\\\",\\\"$mod\\\"]\"; else argv=null; fi\n\
printf '{{\"protocol\":\"runtime-provider/v1\",\"system\":\"%s\",\"binary\":\"/bin/true\",\"argv\":%s,\"env\":[]}}\\n' \"$sys\" \"$argv\"",
            log.display()
        );
        Ok((script(temp, name, &body)?, log))
    };
    for order in [
        r#"add_runtime_model(harness="pi",id="shared-id",tiers=["fast"],reasoning=["none"]);add_runtime_model(harness="codex_cli",id="other-m",tiers=["mid"],reasoning=["high"])"#,
        r#"add_runtime_model(harness="codex_cli",id="other-m",tiers=["mid"],reasoning=["high"]);add_runtime_model(harness="pi",id="shared-id",tiers=["fast"],reasoning=["none"])"#,
    ] {
        let (temp, st) = setup()?;
        let (mock, log) = probe_script(&temp, "rt-pi", "")?;
        model_seed(&st, &mock, true)?;
        check_call(&mut model_call(temp.path(), order, "", false)?)?;
        let probes = fs::read_to_string(&log)?;
        assert!(probes.contains("pi:\n") && probes.contains("codex:\n"), "missing baseline probes: {probes}");
        let cat = fs::read_to_string(st.paths.write_path().with_file_name("catalog.toml"))?;
        assert!(cat.contains("other-m") && !cat.contains("shared-id") && !cat.contains("\"pi\""), "{cat}");
        assert_eq!(st.load_effective()?.user_raw().pointer("/runtimes/pi/allowed_models/0/id"), Some(&json!("shared-id")));
    }
    // Gate-2 P2-1: 3-harness permutation (Pi + Codex + Kimi) where provider rejects only Kimi baseline refuses identically in BOTH orders.
    for order in [
        r#"add_runtime_model(harness="pi",id="p1",reasoning=["none"]);remove_runtime_model(harness="codex_cli",id="c1",vendor="openai");remove_runtime_model(harness="kimi_code",id="k1",vendor="moonshot")"#,
        r#"add_runtime_model(harness="pi",id="p1",reasoning=["none"]);remove_runtime_model(harness="kimi_code",id="k1",vendor="moonshot");remove_runtime_model(harness="codex_cli",id="c1",vendor="openai")"#,
    ] {
        let (temp, st) = setup()?;
        let (mock, log) = probe_script(&temp, "rt-kimi-fail", r#"if [ "$sys" = kimi ] && [ -z "$mod" ]; then printf '{"protocol":"runtime-provider/v1","error":{"code":"model_not_supported"}}\n'; exit 1; fi"#)?;
        model_seed(&st, &mock, true)?;
        let before_cfg = fs::read_to_string(st.paths.write_path())?;
        check_call(&mut model_call(temp.path(), order, "*", false)?)?;
        assert!(fs::read_to_string(&log)?.contains("kimi:\n"));
        assert_eq!(fs::read_to_string(st.paths.write_path())?, before_cfg);
    }
    // Gate-2 P1-5: mixed config_first (via add_runtime_model OR equivalent set_env(runtimes.pi)) MUST reject if prior catalog rejects Pi baseline!
    for pi_batch in [
        r#"remove_runtime_model(harness="codex_cli",id="old-codex");add_runtime_model(harness="pi",id="p1",reasoning=["none"])"#,
        r#"remove_runtime_model(harness="codex_cli",id="old-codex");set_env(knob="runtimes.pi",value={"enabled":true,"allowed_models":[{"id":"p1","reasoning":["none"]}]})"#,
    ] {
        let (temp, st) = setup()?;
        let (mock, _log) = probe_script(&temp, "rt-prior-pi", r#"if [ "$sys" = pi ] && [ -z "$mod" ] && grep -q 'old-codex' "$catf" 2>/dev/null; then printf '{"protocol":"runtime-provider/v1","error":{"code":"model_not_supported"}}\n'; exit 1; fi"#)?;
        model_seed(&st, &mock, true)?;
        check_call(&mut model_call(temp.path(), r#"add_runtime_model(harness="codex_cli",id="old-codex",reasoning=["high"])"#, "", false)?)?;
        let (before_cfg, before_cat) = (fs::read_to_string(st.paths.write_path())?, fs::read_to_string(st.paths.write_path().with_file_name("catalog.toml"))?);
        check_call(&mut model_call(temp.path(), pi_batch, "*", false)?)?;
        assert_eq!(fs::read_to_string(st.paths.write_path())?, before_cfg);
        assert_eq!(fs::read_to_string(st.paths.write_path().with_file_name("catalog.toml"))?, before_cat);
    }
    Ok(())
}

#[test]
fn pi_remove_model_edit_child() -> TestResult {
    if std::env::var_os("MODEL_TEST_PI_REMOVE").is_none() { return Ok(()); }
    let home = std::path::PathBuf::from(std::env::var("HOME")?);
    let mut paths = ConfigPaths::new(&home, None);
    paths.system_config_path = home.join("system.json");
    let st = ConfigStore::new(paths);
    let err = st.apply_edit(ConfigOp::Model(curator_shell::config_store::ModelEdit {
        harness: Harness::Pi, id: "m1".into(), remove: true, vendor: None, tiers: None,
        reasoning: vec!["high".into()], recommended: None, notes: None, window: None,
    }), true).err().ok_or("non-none remove must fail")?;
    assert_eq!(err.code(), "invalid_knob_value");
    st.apply_edit(ConfigOp::Model(curator_shell::config_store::ModelEdit {
        harness: Harness::Pi, id: "m1".into(), remove: true, vendor: None, tiers: None,
        reasoning: vec![], recommended: None, notes: None, window: None,
    }), true)?;
    Ok(())
}
