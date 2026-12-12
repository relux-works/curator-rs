#![forbid(unsafe_code)]
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};
type TestResult = Result<(), Box<dyn std::error::Error>>;
static COUNTER: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> std::io::Result<Self> {
        let root = std::env::temp_dir().join(format!(
            "haligward-cli-contract-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root)?;
        Ok(Self(root))
    }
    fn run(&self, args: &[&str]) -> std::io::Result<Output> {
        let (flags, rest): (Vec<&str>, Vec<&str>) = args
            .iter()
            .copied()
            .partition(|a| ["--dry-run", "--confirm"].contains(a));
        Command::new(env!("CARGO_BIN_EXE_haligward-configurator"))
            .args(["--home"])
            .arg(&self.0)
            .args(["--format", "json"])
            .args(flags)
            .args(rest)
            .env_remove("HALIGWARD_SYSTEM_CONFIG")
            .env_remove("ARCHON_SYSTEM_CONFIG")
            .env_remove("CURATOR_SYSTEM_CONFIG")
            .output()
    }
    fn ok(&self, args: &[&str]) -> Result<Value, Box<dyn std::error::Error>> {
        let out = self.run(args)?;
        assert!(
            out.status.success(),
            "{:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(serde_json::from_slice(&out.stdout)?)
    }
    fn refused(&self, args: &[&str], code: &str) -> TestResult {
        let out = self.run(args)?;
        assert!(!out.status.success(), "{:?}", args);
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr)?.pointer("/error/code"),
            Some(&json!(code))
        );
        Ok(())
    }
    fn config(&self) -> PathBuf {
        self.0.join(".haligward/config.json")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn zero_config_guide_schema_status_version_and_formats() -> TestResult {
    let f = Fixture::new()?;
    assert_eq!(f.ok(&["guide"])?.pointer("/config/exists"), Some(&json!(false)));
    assert_eq!(f.ok(&["schema"])?.get("batch_atomic"), Some(&json!(true)));
    assert_eq!(f.ok(&["status"])?.get("exists"), Some(&json!(false)));
    let out = f.run(&["--version"])?;
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)?.starts_with("haligward-configurator "));
    let out = Command::new(env!("CARGO_BIN_EXE_haligward-configurator"))
        .arg("--home")
        .arg(&f.0)
        .args(["--format", "compact", "status"])
        .output()?;
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)?.contains("exists:false"));
    assert!(!f.config().exists());
    Ok(())
}
#[test]
fn source_signers_cli_and_dsl_b1_b1a_b1b() -> TestResult {
    let f = Fixture::new()?;
    for source in ["github.com/example-org/repo", "gitlab.example.net/a/b/c"] {
        let knob = format!("source_signers.{source}");
        f.ok(&["--confirm", "env", "set", &knob, "[]"])?;
        assert_eq!(f.ok(&["env", "get", &knob])?.get("value"), Some(&json!([])));
        f.ok(&["env", "unset", &knob, "--confirm"])?;
        assert_eq!(
            f.ok(&["q", &format!("env_configured(knob=\"{knob}\")")])?
                .get("observation"),
            Some(&json!("absent"))
        );
        f.ok(&["--confirm", "source-signers", "set", source, "[]"])?;
        assert_eq!(
            f.ok(&["source-signers", "get", source])?.get("value"),
            Some(&json!([]))
        );
        f.ok(&["source-signers", "unset", source, "--confirm"])?;
        f.ok(&[
            "m",
            &format!("set_source_signers(source=\"{source}\",signers=[])"),
            "--confirm",
        ])?;
        f.ok(&[
            "m",
            &format!("unset_source_signer(source=\"{source}\")"),
            "--confirm",
        ])?;
    }
    Ok(())
}
#[test]
fn dry_run_parity_strict_types_and_no_disk_change_b6_b7_b18() -> TestResult {
    let f = Fixture::new()?;
    for (args, code) in [
        (
            vec![
                "m",
                "set_env(knob=\"source_signers.github.com/example-org/repo\",value={})",
                "--dry-run",
            ],
            "invalid_knob_value",
        ),
        (
            vec!["m", "set_runtime(harness=codex,enabled=\"banana\")", "--dry-run"],
            "invalid_knob_value",
        ),
        (
            vec!["env", "set", "overlays_allowed", "banana", "--dry-run"],
            "invalid_json",
        ),
        (
            vec![
                "m",
                "set_env(knob=overlays_allowed,knob=overlays_allowed,value=true)",
                "--dry-run",
            ],
            "duplicate_argument",
        ),
        (
            vec![
                "provider",
                "set",
                "runtime_provider",
                "example",
                "--enabled",
                "banana",
                "--dry-run",
            ],
            "invalid_json",
        ),
    ] {
        f.refused(&args, code)?;
    }
    f.ok(&["env", "set", "overlays_allowed", "true", "--dry-run"])?;
    assert!(!f.0.join(".haligward").exists());
    f.ok(&["env", "set", "overlays_allowed", "true"])?;
    let before = fs::read(f.config())?;
    f.refused(&["env", "unset", "overlays_allowed"], "confirmation_required")?;
    f.refused(
        &["m", "set_env(knob=overlays_allowed,value=\"false\")", "--dry-run"],
        "invalid_knob_value",
    )?;
    f.refused(
        &[
            "runtime",
            "set",
            "codex",
            "--enabled",
            "false",
            "--enabled",
            "true",
        ],
        "duplicate_argument",
    )?;
    assert_eq!(fs::read(f.config())?, before);
    Ok(())
}
#[test]
fn profile_paths_aliases_and_runtime_credential_provider_surface() -> TestResult {
    let f = Fixture::new()?;
    f.ok(&[
        "env",
        "set",
        "--path",
        "[\"permissions\",\"team.prod\"]",
        "--value",
        "yolo",
    ])?;
    for (alias, canonical) in [
        ("agy", "antigravity"),
        ("claude", "claude_code"),
        ("codex", "codex_cli"),
        ("kimi", "kimi_code"),
    ] {
        f.ok(&[
            "runtime",
            "set",
            alias,
            "--enabled",
            "true",
            "--binary",
            "example-runtime",
            "--notes",
            "2024",
        ])?;
        assert_eq!(
            f.ok(&["runtime", "list"])?
                .get(canonical)
                .and_then(|v| v.get("enabled")),
            Some(&json!(true))
        );
        f.ok(&["credential-store", "set", alias, "file"])?;
        assert_eq!(
            f.ok(&["credential-store", "get", alias])?.get("value"),
            Some(&json!("file"))
        );
        f.ok(&["runtime", "disable", alias])?;
        f.ok(&["runtime", "enable", alias])?;
        f.ok(&["credential-store", "unset", alias, "--confirm"])?;
        f.ok(&["runtime", "unset", alias, "--confirm"])?;
    }
    f.ok(&[
        "provider",
        "set",
        "runtime_provider",
        "figantheon",
        "--timeout-seconds",
        "2",
        "--args",
        "[\"example\"]",
    ])?;
    assert_eq!(
        f.ok(&["provider", "list"])?
            .pointer("/runtime_provider/executable"),
        Some(&json!("figantheon"))
    );
    f.ok(&["provider", "unset", "runtime_provider", "--confirm"])?;
    f.ok(&["m", "set_startup_verification(level=2)"])?;
    f.ok(&["m", "use_profile(profile=\"team.prod\")"])?;
    assert_eq!(f.ok(&["status"])?.get("schema_version"), Some(&json!(12)));
    Ok(())
}
#[test]
fn explicit_config_and_failed_reload_are_never_stale() -> TestResult {
    let f = Fixture::new()?;
    let path = f.0.join("custom.json");
    let path = path.to_str().ok_or("non-UTF8 test path")?;
    f.ok(&["--config", path, "env", "set", "overlays_allowed", "true"])?;
    assert!(!f.config().exists());
    assert_eq!(
        f.ok(&["--config", path, "env", "get", "overlays_allowed"])?
            .get("value"),
        Some(&json!(true))
    );
    fs::write(path, b"{bad")?;
    f.refused(&["--config", path, "status"], "invalid_json")?;
    f.refused(&["--format", "yaml", "status"], "duplicate_argument")?;
    f.refused(&["status", "--mystery"], "unknown_field")?;
    Ok(())
}

impl Fixture {
    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_haligward-configurator"));
        cmd.arg("--home").arg(&self.0).args(["--format", "json"]);
        for prefix in ["HALIGWARD", "ARCHON", "CURATOR"] {
            for suffix in ["CONFIG", "HOME", "SYSTEM_CONFIG", "RUNTIME_PROVIDER"] {
                cmd.env_remove(format!("{prefix}_{suffix}"));
            }
        }
        cmd
    }
    fn seed(&self, path: &std::path::Path, posture: Option<&str>) -> TestResult {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut value = json!({"schema_version":7,"skills_root":"/tmp/skills","projects":{}});
        if let Some(posture) = posture {
            value
                .as_object_mut()
                .ok_or("object")?
                .insert("security_posture".into(), json!(posture));
        }
        fs::write(path, serde_json::to_vec(&value)?)?;
        Ok(())
    }
}
#[test]
fn review_user_env_precedence_legacy_writeback_and_untrusted_system_override() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};
    for prefix in ["HALIGWARD", "ARCHON", "CURATOR"] {
        for suffix in ["CONFIG", "HOME"] {
            let f = Fixture::new()?;
            let dir = f.0.join("selected");
            let path = dir.join("config.json");
            f.seed(&path, None)?;
            let override_path = if suffix == "HOME" { &dir } else { &path };
            let output = f
                .command()
                .env(format!("{prefix}_{suffix}"), override_path)
                .args(["m", "use_profile(profile=example)"])
                .output()?;
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&fs::read(&path)?)?.pointer("/environments/current_profile"),
                Some(&json!("example"))
            );
            assert!(!f.config().exists());
        }
        for posture in ["permissive", "hardened"] {
            let f = Fixture::new()?;
            f.seed(&f.config(), Some(posture))?;
            let policy = f.0.join("policy.json");
            fs::write(&policy, br#"{"schema_version":7,"security_posture":"hardened"}"#)?;
            fs::set_permissions(&policy, fs::Permissions::from_mode(0o666))?;
            let output = f
                .command()
                .env(format!("{prefix}_SYSTEM_CONFIG"), &policy)
                .arg("status")
                .output()?;
            assert!(!output.status.success());
            assert_eq!(
                serde_json::from_slice::<Value>(&output.stderr)?.pointer("/error/code"),
                Some(&json!("policy_path_untrusted"))
            );
            let link = f.0.join("policy-link.json");
            symlink(&policy, &link)?;
            let output = f
                .command()
                .env(format!("{prefix}_SYSTEM_CONFIG"), &link)
                .arg("status")
                .output()?;
            assert!(!output.status.success());
        }
    }
    for legacy in [".archon", ".curator"] {
        let f = Fixture::new()?;
        let path = f.0.join(legacy).join("config.json");
        f.seed(&path, None)?;
        let output = f.command().args(["m", "use_profile(profile=example)"]).output()?;
        assert!(output.status.success());
        assert!(!f.config().exists());
        assert!(path.with_file_name("config.json.lock").exists());
    }
    let f = Fixture::new()?;
    let high = f.0.join("high/config.json");
    let low = f.0.join("low/config.json");
    f.seed(&high, None)?;
    f.seed(&low, Some("permissive"))?;
    let output = f
        .command()
        .env("HALIGWARD_HOME", high.parent().ok_or("parent")?)
        .env("ARCHON_CONFIG", &low)
        .arg("status")
        .output()?;
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout)?.get("source_path"),
        Some(&json!(high.to_str().ok_or("path")?))
    );
    Ok(())
}
#[test]
fn review_flags_are_values_after_subcommand_and_non_utf8_is_closed() -> TestResult {
    use std::os::unix::ffi::OsStringExt;
    let f = Fixture::new()?;
    let output = f
        .command()
        .args(["runtime", "set", "claude", "--notes", "--dry-run"])
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(f.config())?)?.pointer("/runtimes/claude_code/notes"),
        Some(&json!("--dry-run"))
    );
    let output = f
        .command()
        .args(["--", "runtime", "set", "claude", "--notes", "--confirm"])
        .output()?;
    assert!(output.status.success());
    let bad = std::ffi::OsString::from_vec(vec![0xff]);
    for args in [
        vec![bad.clone()],
        vec!["--config".into(), bad.clone(), "status".into()],
        vec!["--home".into(), bad, "status".into()],
    ] {
        let output = f.command().args(args).output()?;
        assert!(!output.status.success());
        assert_ne!(output.status.code(), Some(101));
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr)?.pointer("/error/code"),
            Some(&json!("config_unavailable"))
        );
    }
    Ok(())
}
#[test]
fn review_closed_stdout_does_not_panic() -> TestResult {
    use std::process::Stdio;
    let f = Fixture::new()?;
    // A Unix socket whose reader is already gone reliably produces EPIPE on the first write.
    let (writer, reader) = std::os::unix::net::UnixStream::pair()?;
    drop(reader);
    let fd: std::os::fd::OwnedFd = writer.into();
    let output = f.command().arg("config").stdout(Stdio::from(fd)).output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
// Proves: `skill_runtime` is a settable sixth provider role and `script_interpreters` takes the closed
// `python3-v1`/`sh-v1` keys; an unknown role or interpreter key is refused without touching the config,
// and a user-level `locked` list (system-only) is refused. Limit: no root-owned system file here.
#[test]
fn skill_runtime_role_script_interpreters_and_user_locks() -> TestResult {
    let f = Fixture::new()?;
    let argv = |cmd: &'static str| cmd.split(' ').collect::<Vec<_>>();
    let set = r#"set script_interpreters {"python3-v1":"/usr/bin/python3","sh-v1":"/bin/sh"}"#;
    f.ok(&argv("provider set skill_runtime figaruntime"))?;
    f.ok(&argv(set))?;
    let listed = f.ok(&argv("provider list"))?;
    let exe = listed.pointer("/skill_runtime/executable");
    assert_eq!(exe, Some(&json!("figaruntime")));
    let before = fs::read(f.config())?;
    let role = argv("provider set skill_runner figaruntime");
    f.refused(&role, "unknown_provider_role")?;
    let node = argv(r#"set script_interpreters {"node-v1":"/bin/node"}"#);
    f.refused(&node, "unknown_field")?;
    assert_eq!(fs::read(f.config())?, before);
    let mut doc: Value = serde_json::from_slice(&before)?;
    doc["locked"] = json!(["providers.skill_runtime"]);
    fs::write(f.config(), serde_json::to_vec(&doc)?)?;
    f.refused(&["status"], "unknown_field")?;
    Ok(())
}

#[test]
fn model_raw_argv_flag_positions_types_confirmation_and_redaction() -> TestResult {
    let f = Fixture::new()?;
    fs::create_dir_all(f.0.join(".haligward"))?;
    fs::write(f.config(), serde_json::to_vec(&json!({"schema_version":12,"projects":{},"skills_root":"skills",
        "providers":{"runtime_provider":{"enabled":false,"executable":"missing","env":{"KEY":"hidden-value"}}}}))?)?;
    let run = |args: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_haligward-configurator"));
        for prefix in ["HALIGWARD", "ARCHON", "CURATOR"] {
            for key in ["HOME","CONFIG","SYSTEM_CONFIG","RUNTIME_PROVIDER"] { cmd.env_remove(format!("{prefix}_{key}")); }
        }
        cmd.env("HOME", &f.0).args(args).output()
    };
    let add = ["runtime","add-model","claude","future","--tiers","fast,mid","--efforts","low,high",
        "--recommended","high","--context-window","250000","--notes","--dry-run"];
    let out = run(&[&add[..], &["--dry-run","--format","json"]].concat())?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let data: Value = serde_json::from_slice(&out.stdout)?;
    assert!(!data.to_string().contains("hidden-value"));
    let m = data.pointer("/config/runtimes/claude_code/allowed_models/0").ok_or("model")?;
    assert_eq!(m, &json!({"id":"future","tiers":["fast","mid"],"reasoning":["low","high"],"notes":"--dry-run"}));
    assert!(data.get("catalog_toml").and_then(Value::as_str).is_some_and(|s| s.contains("context_window = 250000")));
    assert!(!f.config().with_file_name("config.json.lock").exists());
    for extra in [vec!["--dry-run","--dry-run"],vec!["--confirm","--confirm"],vec!["--json","--format","json"],vec!["--reasoning","high"]] {
        assert!(!run(&[&add[..], extra.as_slice()].concat())?.status.success());
    }
    for (k,v) in [("--context-window","0"),("--context-window","+1"),("--tiers","mid,"),("--reasoning","low,,high")] {
        assert!(!run(&["runtime","add-model","claude","future",k,v])?.status.success());
    }
    let out = run(&[&add[..], &["--json"]].concat())?;
    assert!(out.status.success() && !String::from_utf8(out.stdout)?.contains("catalog_toml"));
    let rm = ["runtime","remove-model","claude","future"];
    let denied = run(&rm)?;
    assert_eq!(serde_json::from_slice::<Value>(&denied.stderr)?.pointer("/error/code"), Some(&json!("confirmation_required")));
    assert!(run(&[&rm[..], &["--confirm","--format","compact"]].concat())?.status.success());
    assert!(!f.config().with_file_name("catalog.toml").exists());
    Ok(())
}
