#![forbid(unsafe_code)]
use anyhow::Context;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::{ffi::OsStringExt, fs::{PermissionsExt, symlink}, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};
type Result<T = ()> = anyhow::Result<T>;
static COUNTER: AtomicU64 = AtomicU64::new(0);
// HAR-02: Cargo supplies the actual artifact path; no target-directory assumptions.
const BINARY: &str = env!("CARGO_BIN_EXE_curator");
struct Fixture { root: PathBuf }
impl Fixture {
    fn new() -> Result<Self> {
        let root = fs::canonicalize(std::env::temp_dir())?.join(format!(
            "haligward-contract-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root)?;
        fs::create_dir(root.join("home"))?;
        Ok(Self { root })
    }
    fn home(&self) -> PathBuf { self.root.join("home") }
    fn state(&self) -> PathBuf { self.home().join(".curator") }
    fn config(&self) -> PathBuf { self.state().join("config.json") }
    fn command(&self) -> Command {
        let mut command = Command::new(BINARY);
        command
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.home())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["--home"])
            .arg(self.home())
            .args(["--format", "json"]);
        command
    }
    fn run(&self, args: &[&str]) -> Result<Output> { Ok(self.command().args(args).output()?) }
    fn ok(&self, args: &[&str]) -> Result<Value> {
        let out = self.run(args)?;
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        Ok(serde_json::from_slice(&out.stdout)?)
    }
    fn refused(&self, args: &[&str], code: &str) -> Result {
        let out = self.run(args)?;
        assert!(!out.status.success(), "{args:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr)?.pointer("/error/code"),
            Some(&json!(code)),
            "{args:?}"
        );
        Ok(())
    }
    fn write_config(&self, config: Value) -> Result {
        fs::create_dir_all(self.state())?;
        fs::write(self.config(), serde_json::to_vec(&config)?)?;
        Ok(())
    }
    fn git(&self, args: &[&str]) -> Result<String> {
        let out = Command::new("git")
            .arg("-C")
            .arg(self.root.join("repo"))
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env_remove("GIT_CONFIG_COUNT")
            .output()?;
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        Ok(String::from_utf8(out.stdout)?.trim().into())
    }
    fn signed(&self, enabled: &[&str]) -> Result {
        let repo = self.root.join("repo");
        fs::create_dir(&repo)?;
        self.git(&["init", "-q", "--initial-branch=main"])?;
        let key = self.root.join("signer");
        let out = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f"])
            .arg(&key)
            .output()?;
        assert!(out.status.success());
        self.git(&["config", "user.name", "Fixture"])?;
        self.git(&["config", "user.email", "fixture@example.invalid"])?;
        self.git(&["config", "gpg.format", "ssh"])?;
        self.git(&["config", "user.signingkey", utf8(&key)?])?;
        self.git(&["config", "commit.gpgsign", "true"])?;
        self.git(&["remote", "add", "origin", "https://example.invalid/team/profile.git"])?;
        fs::write(
            repo.join("agent-context.json"),
            serde_json::to_vec(
                &json!({"schema_version":1,"name":"starter","version":"1.0.0","context":{"modules":[{"path":"ROOT.md"}]},"requires":{"skills":{"helper":{"directory":"skills/helper"}}}}),
            )?,
        )?;
        fs::write(repo.join("ROOT.md"), "Trusted root chapter.\n")?;
        fs::create_dir_all(repo.join("skills/helper"))?;
        fs::write(
            repo.join("skills/helper/SKILL.md"),
            "---\nname: helper\ndescription: An inert helper\n---\n\nReference text.\n",
        )?;
        self.git(&["add", "."])?;
        self.git(&["commit", "-q", "-m", "signed fixture"])?;
        let runtimes: serde_json::Map<String, Value> = enabled
            .iter()
            .map(|name| ((*name).into(), json!({"enabled":true})))
            .collect();
        let local_id = local_id(&repo)?;
        self.write_config(json!({"schema_version":12,"skills_root":"skills","projects":{},"security_posture":"hardened","allowed_sources":["local.invalid"],"runtimes":runtimes,"environments":{"require_source_signers":true,"source_signers":{local_id:[{"type":"ssh","key":fs::read_to_string(key.with_extension("pub"))?.trim()}]}}}))?;
        Ok(())
    }
    fn install(&self) -> Result<Value> {
        self.ok(&[
            "profile",
            "install",
            utf8(&self.root.join("repo"))?,
            "--name",
            "starter",
            "--ref",
            "refs/heads/main",
        ])
    }
    fn compile_response(&self, change: impl FnOnce(&mut Value) -> Result) -> Result {
        let path = self.root.join("figantheon");
        let script_text = fs::read_to_string(&path)?;
        let prefix = "launch-compile) printf '%s\\n' '";
        let line = script_text
            .lines()
            .find(|line| line.starts_with(prefix))
            .context("compile fixture")?;
        let encoded = line
            .strip_prefix(prefix)
            .and_then(|s| s.strip_suffix("' ;;"))
            .context("compile JSON")?;
        let mut value: Value = serde_json::from_str(encoded)?;
        change(&mut value)?;
        script(&path, &script_text.replace(line, &format!("{prefix}{value}' ;;")))
    }
    fn providers(&self) -> Result {
        let log = self.root.join("provider-log");
        fs::create_dir(&log)?;
        let child = self.root.join("child");
        script(
            &child,
            "#!/bin/sh\nprintf '%s\\n' \"$MANAGED_FLAG:$1\" > \"$CHILD_LOG\"\nenv > \"$CHILD_LOG.env\"\n[ -z \"$AMBIENT_SECRET\" ]\n",
        )?;
        let compile = json!({"protocol":"runtime-provider/v1","system":"codex_cli","binary":child,"argv":["compiled"],"env":["MANAGED_FLAG=admitted"],"env_overlay":{"CHILD_LOG":self.root.join("child-log")}});
        let home = json!({"protocol":"runtime-provider/v1","harness":"codex_cli","op":"home","result":{"environment":"CODEX_HOME","paths":[],"parent_valued":false}});
        let drift = json!({"protocol":"runtime-provider/v1","report":{"checked_at":"2026-12-04T00:00:00Z","healthy":true,"error_count":0,"warn_count":0,"harnesses":[]}});
        let runtime = self.root.join("figantheon");
        script(
            &runtime,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$LOG/runtime-args\"\ncat > \"$LOG/request-$1\"\ncase \"$1\" in\nhome-plan) printf '%s\\n' '{home}' ;;\nlaunch-compile) printf '%s\\n' '{compile}' ;;\ndrift) printf '%s\\n' '{drift}' ;;\ncapabilities) printf '%s\\n' '{{\"protocol\":\"runtime-provider/v1\",\"provider\":\"figantheon\"}}' ;;\n*) exit 9 ;;\nesac\n"
            ),
        )?;
        let session = self.root.join("figantuary");
        script(
            &session,
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$LOG/session-args\"\ncat > \"$LOG/session-$1\"\nprintf '%s\\n' '{\"ok\":true,\"provider\":\"figantuary\"}'\n",
        )?;
        for (role, path) in [("runtime_provider", runtime), ("session_host", session)] {
            self.ok(&[
                "provider",
                "set",
                role,
                utf8(&path)?,
                "--env",
                &json!({"LOG":log}).to_string(),
                "--timeout-seconds",
                "30",
            ])?;
        }
        Ok(())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn utf8(path: &Path) -> Result<&str> { path.to_str().context("non-UTF8 fixture path") }
fn set(value: &mut Value, pointer: &str, replacement: Value) -> Result {
    let (parent, key) = pointer.rsplit_once('/').context("JSON pointer")?;
    value
        .pointer_mut(parent)
        .and_then(Value::as_object_mut)
        .context("JSON object")?
        .insert(key.into(), replacement);
    Ok(())
}
fn local_id(path: &Path) -> Result<String> {
    let path = fs::canonicalize(path)?;
    Ok(format!(
        "local.invalid/{}/{}",
        curator_wire::json_ccj::sha256_hex(utf8(&path)?.as_bytes()),
        path.file_name()
            .and_then(|n| n.to_str())
            .context("local name")?
    ))
}
fn script(path: &Path, text: &str) -> Result {
    fs::write(path, text)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
const ALL: &[&str] = &["antigravity", "claude_code", "codex_cli", "kimi_code", "pi"];
// Claim: discovery version help alias and zero config are read only.
#[test]
fn discovery_version_help_alias_and_zero_config_are_read_only() -> Result {
    let f = Fixture::new()?;
    for flag in ["--version", "-V"] {
        let out = f.run(&[flag])?;
        assert!(out.status.success());
        assert_eq!(String::from_utf8(out.stdout)?, format!("curator {}\n", env!("CARGO_PKG_VERSION")));
    }
    for flag in ["--help", "-h"] {
        assert!(String::from_utf8(f.run(&[flag])?.stdout)?.contains("profile install"));
    }
    assert_eq!(f.ok(&["guide"])?.pointer("/config/exists"), Some(&json!(false)));
    assert!(f.ok(&["schema"])?.get("operations").and_then(Value::as_array).is_some_and(|ops| ops.len() > 20));
    assert_eq!(f.ok(&["q", "status()"])?.get("exists"), Some(&json!(false)));
    assert!(f.ok(&["runtime", "guide"])?.as_str().is_some_and(|s| s.contains("Tier routing")));
    let status = f.ok(&["env", "status"])?;
    assert_eq!(status.get("security_posture"), Some(&json!("permissive")));
    assert_eq!(status.get("require_source_signers"), Some(&json!(false)));
    assert_eq!(status.get("homes"), Some(&json!([])));
    let mut alias = f.command();
    alias.arg0("/a/compat/path/curator").args(["q", "status()"]);
    assert!(alias.output()?.status.success());
    let alias_path = f.root.join("curator");
    symlink(BINARY, &alias_path)?;
    assert!(Command::new(alias_path).arg("--home").arg(f.home()).arg("-V").output()?.status.success());
    assert!(!f.state().exists());
    Ok(())
}
// Claim: agent mutation dry run apply and transactional refusal.
#[test]
fn agent_mutation_dry_run_apply_and_transactional_refusal() -> Result {
    let f = Fixture::new()?;
    let dsl = "set_env(knob=overlays_allowed,value=true)";
    assert_eq!(f.ok(&["--dry-run", "m", dsl])?.get("dry_run"), Some(&json!(true)));
    assert!(!f.state().exists());
    f.ok(&["m", dsl])?;
    assert_eq!(f.ok(&["q", "env(knob=overlays_allowed)"])?.get("value"), Some(&json!(true)));
    let before = fs::read(f.config())?;
    for dry in [
        vec!["--dry-run", "m", "set_env(knob=overlays_allowed,value=\"banana\")"],
        vec!["m", "set_env(knob=overlays_allowed,value=\"banana\")"],
    ] {
        f.refused(&dry, "invalid_knob_value")?;
    }
    f.refused(&["m", "unset_env(knob=overlays_allowed)"], "confirmation_required")?;
    assert_eq!(fs::read(f.config())?, before);
    f.ok(&["--confirm", "m", "unset_env(knob=overlays_allowed)"])?;
    assert_eq!(f.ok(&["q", "env_configured(knob=overlays_allowed)"])?.get("observation"), Some(&json!("absent")));
    Ok(())
}
// Claim: registry and environment config share typed engine.
#[test]
fn registry_and_environment_config_share_typed_engine() -> Result {
    let f = Fixture::new()?;
    f.ok(&["--confirm", "env", "config", "set", "source_signers.example.invalid/team/profile", "[]"])?;
    assert_eq!(
        f.ok(&["env", "config", "get", "source_signers.example.invalid/team/profile"])?
        .get("value"),
        Some(&json!([]))
    );
    for (alias, canonical) in [
        ("agy", "antigravity"),
        ("claude", "claude_code"),
        ("codex", "codex_cli"),
        ("kimi", "kimi_code"),
    ] {
        f.ok(&["runtime", "set", alias, "--enabled", "true", "--binary", "example-runtime", "--notes", "2024"])?;
        assert_eq!(f.ok(&["runtime", "list"])?.get(canonical).and_then(|v| v.get("notes")), Some(&json!("2024")));
        f.ok(&["runtime", "disable", alias])?;
        f.ok(&["runtime", "enable", alias])?;
        f.refused(&["runtime", "unset", alias], "confirmation_required")?;
        f.ok(&["--confirm", "runtime", "unset", alias])?;
    }
    f.providers()?;
    assert_eq!(f.ok(&["provider", "check", "runtime_provider"])?.get("provider"), Some(&json!("figantheon")));
    assert!(f.ok(&["provider", "list"])?.get("session_host").is_some());
    f.ok(&["--confirm", "provider", "unset", "runtime_provider"])?;
    f.ok(&["--confirm", "env", "config", "unset", "source_signers.example.invalid/team/profile"])?;
    Ok(())
}
// Claim: signed profile install list use compose graph status and drift.
#[test]
fn signed_profile_install_list_use_compose_graph_status_and_drift() -> Result {
    let f = Fixture::new()?;
    f.signed(ALL)?;
    f.providers()?;
    f.install()?;
    assert_eq!(f.ok(&["profile", "list"])?, json!(["starter"]));
    for harness in ALL {
        assert!(f.state().join("environments/starter").join(harness).join(".agent-environment.json").is_file());
    }
    f.ok(&["profile", "use", "starter"])?;
    let composed = f.ok(&["profile", "compose"])?;
    assert!(composed.as_str().is_some_and(|s| s.contains("Trusted root chapter.")));
    assert_eq!(f.ok(&["profile", "graph"])?.pointer("/scope/profile"), Some(&json!("starter")));
    let status = f.ok(&["profile", "status"])?;
    assert_eq!(status.get("homes").and_then(Value::as_array).map(Vec::len), Some(ALL.len()));
    assert!(
        status
            .get("homes")
            .and_then(Value::as_array)
            .is_some_and(|homes| homes.iter().all(|h| h.get("drift") == Some(&json!([]))))
    );
    let status = f.ok(&["env", "status"])?;
    assert_eq!(status.get("current_profile"), Some(&json!("starter")));
    assert_eq!(status.get("security_posture"), Some(&json!("hardened")));
    let resolved = f.ok(&["env", "resolve", "--harness", "codex"])?;
    assert_eq!(resolved.get("home"), resolved.pointer("/env/CODEX_HOME"));
    fs::write(f.state().join("environments/starter/codex_cli/AGENTS.md"), "tampered")?;
    assert!(
        f.ok(&["env", "status"])?
            .get("homes")
            .and_then(Value::as_array)
            .is_some_and(|homes| {
                homes.iter().any(|h| {
                    h.get("drift")
                        .and_then(Value::as_array)
                        .is_some_and(|drift| !drift.is_empty())
                })
            })
    );
    assert!(!f.run(&["env", "resolve", "--harness", "codex"])?.status.success());
    Ok(())
}
// Claim: disabled homes are never touched and unknown harnesses refuse.
#[test]
fn disabled_homes_are_never_touched_and_unknown_harnesses_refuse() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    let disabled = f.state().join("environments/starter/claude_code");
    fs::create_dir_all(disabled.parent().context("parent")?)?;
    symlink(f.root.join("absent-target"), &disabled)?;
    f.install()?;
    assert!(fs::symlink_metadata(&disabled)?.file_type().is_symlink());
    assert!(!f.state().join("environments/starter/antigravity").exists());
    assert_eq!(
        f.ok(&["env", "status", "--profile", "starter"])?
            .get("homes")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );
    f.refused(&["env", "resolve", "--profile", "starter", "--harness", "claude"], "harness_disabled")?;
    f.refused(&["run", "pi", "--profile", "starter"], "harness_disabled")?;
    f.refused(&["run", "opencode", "--profile", "starter"], "unsupported_harness")?;
    Ok(())
}
// Claim: signed profile sync revision replace subdir and preview.
#[test]
fn signed_profile_sync_revision_replace_subdir_and_preview() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    let repo = f.root.join("repo");
    let args = ["--dry-run", "profile", "install", utf8(&repo)?, "--name", "starter", "--ref", "refs/heads/main"];
    let before = fs::read(f.config())?;
    assert_eq!(f.ok(&args)?.get("dry_run"), Some(&json!(true)));
    assert!(!f.state().join("profiles").exists());
    assert!(!f.state().join("repos").exists());
    assert_eq!(fs::read(f.config())?, before);
    f.install()?;
    assert!(!f.run(&["profile", "install", utf8(&repo)?, "--name", "starter"])?.status.success());
    fs::write(repo.join("ROOT.md"), "Second chapter.\n")?;
    f.git(&["add", "."])?;
    f.git(&["commit", "-q", "-m", "update"])?;
    let rev = f.git(&["rev-parse", "HEAD"])?;
    f.ok(&["profile", "sync", "starter", "--ref", &rev])?;
    assert!(f.ok(&["profile", "compose", "starter"])?.as_str().is_some_and(|s| s.contains("Second chapter.")));
    f.ok(&[
        "profile",
        "install",
        utf8(&repo)?,
        "--name",
        "starter",
        "--ref",
        "refs/heads/main",
        "--replace",
        "--confirm",
    ])?;
    let subdir = repo.join("nested");
    fs::create_dir(&subdir)?;
    fs::write(subdir.join("agent-context.json"), serde_json::to_vec(&json!({"schema_version":1,"name":"nested","version":"1.0.0"}))?)?;
    f.git(&["add", "."])?;
    f.git(&["commit", "-q", "-m", "nested"])?;
    f.ok(&["profile", "install", utf8(&repo)?, "--name", "nested", "--subdir", "nested", "--ref", "refs/heads/main"])?;
    f.refused(&["profile", "remove", "nested"], "confirmation_required")?;
    f.ok(&["--confirm", "--dry-run", "profile", "remove", "nested"])?;
    assert!(f.state().join("profiles/nested").exists());
    f.ok(&["profile", "remove", "nested", "--confirm"])?;
    assert!(!f.state().join("profiles/nested").exists());
    Ok(())
}
// Claim: source policy and signature fail closed before publication.
#[test]
fn source_policy_and_signature_fail_closed_before_publication() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    let mut config: Value = serde_json::from_slice(&fs::read(f.config())?)?;
    config.as_object_mut().context("config object")?.insert("allowed_sources".into(), json!([]));
    f.write_config(config.clone())?;
    f.refused(&["profile", "install", utf8(&f.root.join("repo"))?, "--name", "starter"], "source_not_allowed")?;
    assert!(!f.state().join("repos").exists());
    config
        .as_object_mut()
        .context("config object")?
        .insert("allowed_sources".into(), json!(["local.invalid"]));
    config
        .pointer_mut("/environments/source_signers")
        .and_then(Value::as_object_mut)
        .context("signers")?
        .clear();
    f.write_config(config)?;
    f.refused(&["profile", "install", utf8(&f.root.join("repo"))?, "--name", "starter"], "source_signers_missing")?;
    assert!(!f.state().join("profiles").exists());
    f.refused(
        &["--dry-run", "profile", "install", utf8(&f.root.join("repo"))?, "--name", "starter"],
        "source_signers_missing",
    )?;
    let g = Fixture::new()?;
    g.signed(&["codex_cli"])?;
    g.git(&["-c", "commit.gpgsign=false", "commit", "--allow-empty", "-q", "-m", "unsigned"])?;
    assert!(!g.run(&["profile", "install", utf8(&g.root.join("repo"))?, "--name", "starter"])?.status.success());
    assert!(!g.state().join("profiles").exists());
    Ok(())
}
// Claim: skill check runs quick-validate and all four guards; inert scripts without shebang or +x are
// warnings (HW-SKILL-003); a declared script command is reported in `commands` and withheld from the
// guards (HW-SKILL-002/004); a malformed command or a missing declared script is refused.
#[test]
fn skill_inert_quick_validate_and_all_four_security_guards() -> Result {
    let f = Fixture::new()?;
    let skill = f.root.join("skill");
    fs::create_dir(&skill)?;
    let markdown =
        "---\nname: helper\ndescription: An inert helper\n---\n\nSee [reference](missing.md).\n";
    fs::write(skill.join("SKILL.md"), markdown)?;
    let result = f.ok(&["skill", "check", utf8(&skill)?])?;
    assert_eq!(result.get("quick_validate"), Some(&json!(0)));
    assert!(
        result
            .get("issues")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|v| v.get("code") == Some(&json!("skill.broken_relative_reference"))))
    );
    for (text, code) in [
        (format!("{markdown}{}", "x".repeat(24577)), "skill.skill_md_size_exceeded"),
        (format!("{markdown}\u{202e}"), "skill.hidden_unicode_injection"),
    ] {
        fs::write(skill.join("SKILL.md"), text)?;
        let out = f.run(&["skill", "check", utf8(&skill)?])?;
        assert!(!out.status.success());
        assert!(
            serde_json::from_slice::<Value>(&out.stdout)?
                .get("issues")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|v| v.get("code") == Some(&json!(code))))
        );
    }
    fs::write(skill.join("SKILL.md"), format!("{markdown}sk-proj-{}", "a".repeat(32)))?;
    let out = f.run(&["skill", "check", utf8(&skill)?])?;
    assert!(!out.status.success());
    assert!(
        serde_json::from_slice::<Value>(&out.stdout)?
            .get("issues")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|v| v.get("code") == Some(&json!("skill.secret_detected"))))
    );
    fs::write(skill.join("SKILL.md"), markdown)?;
    fs::create_dir(skill.join("scripts"))?;
    fs::write(skill.join("scripts/helper.sh"), "echo inert")?;
    let issues = |r: &Value| r.get("issues").and_then(Value::as_array).cloned().unwrap_or_default();
    let result = f.ok(&["skill", "check", utf8(&skill)?])?;
    for code in ["skill.script_missing_shebang", "skill.script_not_executable"] {
        assert!(issues(&result).iter().any(|v| v.get("code") == Some(&json!(code)) && v.get("severity") == Some(&json!("warn"))));
    }
    fs::write(
        skill.join("agent-skill.json"),
        r#"{"schema_version":8,"name":"helper","capabilities":{},"commands":{"run":{"type":"script","unix_path":"scripts/helper.sh","execution_policy":"script-worker-v1","interpreter":"sh-v1"}}}"#,
    )?;
    let result = f.ok(&["skill", "check", utf8(&skill)?])?;
    let diag = json!([{"skill":"helper","command":"run","kind":"script","driver":"script-worker-v1","interpreter":"sh-v1","status":"external_path_expected"}]);
    assert_eq!(result.get("commands"), Some(&diag));
    assert!(issues(&result).iter().all(|v| v.get("path") != Some(&json!("scripts/helper.sh"))));
    fs::remove_dir_all(skill.join("scripts"))?;
    f.refused(&["skill", "check", utf8(&skill)?], "invalid_knob_value")?;
    fs::write(
        skill.join("agent-skill.json"),
        r#"{"schema_version":1,"name":"helper","commands":{"bad":{"run":"echo refused"}}}"#,
    )?;
    f.refused(&["skill", "check", utf8(&skill)?], "invalid_knob_value")?;
    fs::remove_file(skill.join("agent-skill.json"))?;
    fs::write(skill.join("SKILL.md"), "missing frontmatter")?;
    assert!(!f.run(&["skill", "check", utf8(&skill)?])?.status.success());
    symlink(f.root.join("absent"), skill.join("link"))?;
    f.refused(&["skill", "check", utf8(&skill)?], "path_escape_refused")?;
    Ok(())
}
// Claim: provider run compiles and executes with secret free environment.
#[test]
fn provider_run_compiles_and_executes_with_secret_free_environment() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    f.install()?;
    f.ok(&["profile", "use", "starter"])?;
    let workspace = f.root.join("workspace");
    fs::create_dir(&workspace)?;
    let plan = f.ok(&[
        "--dry-run",
        "run",
        "codex",
        "--model",
        "fixture-model",
        "--reasoning",
        "high",
        "--workspace",
        utf8(&workspace)?,
        "--",
        "--format",
        "native",
        "--dry-run",
        "--help",
    ])?;
    assert_eq!(plan.get("system"), Some(&json!("codex_cli")));
    assert!(!f.root.join("child-log").exists());
    let request: Value = serde_json::from_slice(&fs::read(f.root.join("provider-log/request-launch-compile"))?)?;
    assert_eq!(request.pointer("/spec/model"), Some(&json!("fixture-model")));
    assert_eq!(request.pointer("/spec/effort"), Some(&json!("high")));
    assert_eq!(request.get("native_args"), Some(&json!(["--format", "native", "--dry-run", "--help"])));
    assert_eq!(request.get("work_dir"), Some(&json!(workspace)));
    let req_env = request
        .get("env")
        .and_then(Value::as_array)
        .ok_or_else(|| std::io::Error::other("launch-compile env"))?;
    let codex_binding = format!(
        "CODEX_HOME={}",
        f.state().join("environments/starter/codex_cli").display()
    );
    assert!(req_env.iter().any(|v| v.as_str() == Some(codex_binding.as_str())));
    assert!(req_env.iter().any(|v| v.as_str().is_some_and(|s| s.starts_with("PATH="))));
    assert!(!req_env.iter().any(|v| v.as_str().is_some_and(|s| s.starts_with("AMBIENT_SECRET="))));
    let out = f
        .command()
        .env("AMBIENT_SECRET", "must-not-propagate")
        .args(["run", "codex", "--seat", "desk"])
        .output()?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(fs::read_to_string(f.root.join("child-log"))?, "admitted:compiled\n");
    let launch = f.state().join("host/sessions/desk/launch.json");
    assert_eq!(fs::metadata(&launch)?.permissions().mode() & 0o777, 0o600);
    let spec: Value = serde_json::from_slice(&fs::read(launch)?)?;
    assert_eq!(spec.get("harness"), Some(&json!("codex_cli")));
    Ok(())
}
// Claim: up uses seat store launch specs and doctor checks both providers.
#[test]
fn up_uses_seat_store_launch_specs_and_doctor_checks_both_providers() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    let seats = curator_shell::launch::SeatStore::new(f.state().join("host"));
    for seat in ["desk", "review"] {
        seats.write_launch(&curator_wire::providers_wire::LaunchSpec::parse(&serde_json::to_vec(
            &json!({"version":"launch-spec/v1","seat":seat,"harness":"codex_cli","environment":"starter"}),
        )?)?)?;
    }
    f.ok(&["up", "desk"])?;
    let input: Value = serde_json::from_slice(&fs::read(f.root.join("provider-log/session-up"))?)?;
    assert_eq!(input.pointer("/launch_specs/0/seat"), Some(&json!("desk")));
    f.ok(&["--dry-run", "up", "--all"])?;
    let input: Value = serde_json::from_slice(&fs::read(f.root.join("provider-log/session-up"))?)?;
    assert_eq!(input.get("launch_specs").and_then(Value::as_array).map(Vec::len), Some(2));
    let report = f.ok(&["doctor", "--harness", "codex", "--strict"])?;
    assert_eq!(report.pointer("/runtime_provider/healthy"), Some(&json!(true)));
    assert_eq!(report.pointer("/session_host/provider"), Some(&json!("figantuary")));
    let args = fs::read_to_string(f.root.join("provider-log/runtime-args"))?;
    assert!(args.contains("drift\n--harness\ncodex_cli\n--strict"));
    let session_args = fs::read_to_string(f.root.join("provider-log/session-args"))?;
    assert!(session_args.contains("doctor"));
    assert!(!session_args.contains("enqueue"));
    assert!(!f.run(&["up", "desk", "--all"])?.status.success());
    assert!(!f.run(&["up", "missing"])?.status.success());
    Ok(())
}
// Claim: hardened runtime provider override is refused and never executed.
#[test]
fn hardened_runtime_provider_override_is_refused_and_never_executed() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    let impostor = f.root.join("impostor");
    script(&impostor, "#!/bin/sh\nexit 77\n")?;
    let out = f
        .command()
        .env("CURATOR_RUNTIME_PROVIDER", &impostor)
        .args(["provider", "check", "runtime_provider"])
        .output()?;
    assert!(!out.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stderr)?.pointer("/error/code"),
        Some(&json!("provider_env_override_refused"))
    );
    let out = f
        .command()
        .env("CURATOR_RUNTIME_PROVIDER", &impostor)
        .arg("doctor")
        .output()?;
    assert!(!out.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout)?.pointer("/runtime_provider/error/code"),
        Some(&json!("provider_env_override_refused"))
    );
    assert!(f.root.join("provider-log/session-doctor").exists());
    assert!(!f.root.join("provider-log/runtime-args").exists());
    Ok(())
}
// Claim: malformed arguments config and unsupported harnesses never mutate.
#[test]
fn malformed_arguments_config_and_unsupported_harnesses_never_mutate() -> Result {
    let f = Fixture::new()?;
    for args in [
        vec!["--format", "yaml", "guide"],
        vec!["runtime", "set", "codex", "--enabled", "true", "--enabled", "false"],
        vec!["run", "codex", "--profile"],
        vec!["schema", "extra"],
    ] {
        assert!(!f.run(&args)?.status.success(), "{args:?}");
    }
    assert!(!f.state().exists());
    f.refused(&["runtime", "enable", "opencode"], "unsupported_harness")?;
    f.refused(&["runtime", "enable", "pi-native"], "unsupported_harness")?;
    assert!(!f.config().exists());
    let custom = f.root.join("custom.json");
    f.ok(&["--config", utf8(&custom)?, "env", "config", "set", "overlays_allowed", "true"])?;
    assert!(custom.exists());
    assert!(!f.config().exists());
    let before = fs::read(&custom)?;
    f.refused(
        &["--config", utf8(&custom)?, "--dry-run", "env", "config", "set", "overlays_allowed", "banana"],
        "invalid_json",
    )?;
    assert_eq!(fs::read(&custom)?, before);
    fs::write(&custom, "{malformed")?;
    f.refused(&["--config", utf8(&custom)?, "q", "status()"], "invalid_json")?;
    Ok(())
}

// Claim: doctor reports provider failure strict warnings and human output.
#[test]
fn doctor_reports_provider_failure_strict_warnings_and_human_output() -> Result {
    let f = Fixture::new()?;
    f.providers()?;
    let out = Command::new(BINARY)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .arg("--home")
        .arg(f.home())
        .args(["--format", "compact", "doctor"])
        .output()?;
    assert!(
        out.status.success(),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8(out.stdout)?.contains("Runtime drift: healthy"));
    let runtime = f.root.join("figantheon");
    let original = fs::read_to_string(&runtime)?;
    script(&runtime, &original.replace("\"warn_count\":0", "\"warn_count\":1"))?;
    f.ok(&["doctor"])?;
    let out = f.run(&["doctor", "--strict"])?;
    assert!(!out.status.success());
    assert_eq!(serde_json::from_slice::<Value>(&out.stdout)?.pointer("/runtime_provider/warn_count"), Some(&json!(1)));
    script(&runtime, "#!/bin/sh\nexit 9\n")?;
    let out = f.run(&["doctor"])?;
    assert!(!out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report.pointer("/runtime_provider/error/code"), Some(&json!("provider_exec_failed")));
    assert_eq!(report.pointer("/session_host/ok"), Some(&json!(true)));
    Ok(())
}
// Claim: disabled providers and invalid launch selectors refuse without execution.
#[test]
fn disabled_providers_and_invalid_launch_selectors_refuse_without_execution() -> Result {
    let f = Fixture::new()?;
    f.providers()?;
    f.ok(&[
        "--confirm",
        "provider",
        "set",
        "runtime_provider",
        "--executable",
        utf8(&f.root.join("figantheon"))?,
        "--enabled",
        "false",
    ])?;
    f.refused(&["provider", "check", "runtime_provider"], "provider_disabled")?;
    assert!(!f.root.join("provider-log/runtime-args").exists());
    f.ok(&["runtime", "enable", "codex"])?;
    for flags in [
        vec!["run", "codex", "--continue", "--resume", "last"],
        vec!["run", "codex", "--effort", "low", "--reasoning", "high"],
    ] {
        f.refused(&flags, "invalid_knob_value")?;
    }
    f.refused(&["profile", "use"], "invalid_knob_value")?;
    f.refused(&["--confirm", "profile", "remove"], "invalid_knob_value")?;
    Ok(())
}

// Claim: legacy environment-only profiles remain readable without creating or modifying legacy state.
#[test]
fn legacy_environment_only_fallback_and_tier_precedence() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    f.install()?;
    f.ok(&["profile", "use", "starter"])?;
    let mut config: Value = serde_json::from_slice(&fs::read(f.config())?)?;
    config
        .get_mut("environments")
        .and_then(Value::as_object_mut)
        .context("environments")?
        .remove("current_profile");
    f.write_config(config)?;
    let legacy = f.home().join(".archon");
    fs::rename(f.state(), &legacy)?;
    fs::remove_dir_all(legacy.join("profiles"))?;
    let before = tree_snapshot(&legacy)?;
    assert_eq!(f.ok(&["profile", "list"])?, json!(["starter"]));
    assert_eq!(f.ok(&["env", "status"])?.get("current_profile"), Some(&json!("starter")));
    assert_eq!(f.ok(&["profile", "status", "starter"])?.get("homes").and_then(Value::as_array).map(Vec::len), Some(1));
    assert_eq!(f.ok(&["env", "resolve"])?.get("home"), Some(&json!(legacy.join("environments/starter/codex_cli"))));
    assert_eq!(tree_snapshot(&legacy)?, before);
    assert!(!f.state().exists());
    fs::create_dir_all(f.state().join("environments/starter"))?;
    fs::create_dir_all(f.home().join(".curator/environments/older"))?;
    assert_eq!(f.ok(&["profile", "list"])?, json!(["older", "starter"]));
    assert!(!f.run(&["env", "resolve", "--harness", "codex"])?.status.success());
    let before_envs = tree_snapshot(&legacy.join("environments"))?;
    f.ok(&["runtime", "set", "codex", "--notes", "write-primary"])?;
    assert!(!f.config().exists());
    let updated: Value = serde_json::from_slice(&fs::read(legacy.join("config.json"))?)?;
    assert_eq!(updated.pointer("/runtimes/codex_cli/notes"), Some(&json!("write-primary")));
    assert_eq!(tree_snapshot(&legacy.join("environments"))?, before_envs);
    Ok(())
}

// Claim: third-tier profiles/environments stay readable while profile/environment writes land in primary ~/.curator (ordinary config edits follow d617 selected-source no-split-brain).
#[test]
fn curator_profiles_are_readable_and_mutations_stay_primary() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.install()?;
    f.ok(&["profile", "use", "starter"])?;
    let mut config: Value = serde_json::from_slice(&fs::read(f.config())?)?;
    config
        .get_mut("environments")
        .and_then(Value::as_object_mut)
        .context("environments")?
        .remove("current_profile");
    f.write_config(config)?;
    let legacy = f.home().join(".haligward");
    fs::rename(f.state(), &legacy)?;
    let before = tree_snapshot(&legacy)?;
    assert_eq!(f.ok(&["profile", "list"])?, json!(["starter"]));
    assert_eq!(f.ok(&["profile", "status"])?.get("name"), Some(&json!("starter")));
    assert!(f.ok(&["profile", "compose"])?.as_str().is_some_and(|s| s.contains("Trusted root chapter.")));
    assert_eq!(f.ok(&["profile", "graph"])?.pointer("/scope/profile"), Some(&json!("starter")));
    assert!(!f.state().exists());
    f.ok(&["profile", "sync"])?;
    assert_eq!(tree_snapshot(&legacy)?, before);
    assert!(f.state().join("profiles/starter/metadata.json").is_file());
    assert!(!f.config().exists());
    let before_profiles = tree_snapshot(&legacy.join("profiles"))?;
    let before_envs = tree_snapshot(&legacy.join("environments"))?;
    f.ok(&["profile", "use", "starter"])?;
    assert!(!f.config().exists());
    let updated: Value = serde_json::from_slice(&fs::read(legacy.join("config.json"))?)?;
    assert_eq!(updated.pointer("/environments/current_profile"), Some(&json!("starter")));
    assert_eq!(fs::read(f.state().join("current"))?, b"starter\n");
    let repo = f.root.join("repo");
    fs::create_dir(repo.join("side"))?;
    fs::write(
        repo.join("side/agent-context.json"),
        serde_json::to_vec(&json!({"schema_version":1,"name":"side","version":"1.0.0"}))?,
    )?;
    f.git(&["add", "."])?;
    f.git(&["commit", "-q", "-m", "side profile"])?;
    f.ok(&["profile", "install", utf8(&repo)?, "--name", "side", "--subdir", "side", "--ref", "refs/heads/main"])?;
    f.ok(&["profile", "remove", "side", "--confirm"])?;
    assert!(!f.state().join("profiles/side").exists());
    assert!(!f.home().join(".archon").exists());
    assert_eq!(tree_snapshot(&legacy.join("profiles"))?, before_profiles);
    assert_eq!(tree_snapshot(&legacy.join("environments"))?, before_envs);
    Ok(())
}

fn tree_snapshot(root: &Path) -> Result<std::collections::BTreeMap<PathBuf, Vec<u8>>> {
    fn walk(
        root: &Path,
        path: &Path,
        out: &mut std::collections::BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result {
        for entry in fs::read_dir(path)? {
            let path = entry?.path();
            if path.is_dir() {
                walk(root, &path, out)?;
            } else {
                out.insert(path.strip_prefix(root)?.into(), fs::read(path)?);
            }
        }
        Ok(())
    }
    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out)?;
    Ok(out)
}

// Claim: neither an origin URL nor ambient Git configuration can grant local content network trust.
#[test]
fn local_origin_spoof_is_refused_and_relative_sync_is_stable() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    let mut config: Value = serde_json::from_slice(&fs::read(f.config())?)?;
    set(&mut config, "/allowed_sources", json!(["example.invalid/team"]))?;
    f.write_config(config.clone())?;
    let out = f
        .command()
        .env("GIT_DIR", f.root.join("absent"))
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "remote.origin.url")
        .env("GIT_CONFIG_VALUE_0", "https://example.invalid/team/profile")
        .args(["profile", "install", utf8(&f.root.join("repo"))?, "--name", "starter"])
        .output()?;
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stderr)?.pointer("/error/code"),
        Some(&json!("source_not_allowed"))
    );
    assert!(!f.state().join("repos").exists());
    set(&mut config, "/allowed_sources", json!(["local.invalid"]))?;
    f.write_config(config)?;
    let out = f
        .command()
        .current_dir(&f.root)
        .env("GIT_DIR", f.root.join("absent"))
        .env("GIT_CONFIG_PARAMETERS", "invalid")
        .args(["profile", "install", "./repo", "--name", "starter", "--ref", "refs/heads/main"])
        .output()?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let metadata: Value =
        serde_json::from_slice(&fs::read(f.state().join("profiles/starter/metadata.json"))?)?;
    assert_eq!(metadata.get("source"), Some(&json!(fs::canonicalize(f.root.join("repo"))?)));
    assert_eq!(metadata.get("source_id"), Some(&json!(local_id(&f.root.join("repo"))?)));
    let network = curator_wire::ident::SourceId::parse("example.invalid/team/profile")?;
    assert!(!f.state().join("repos").join(curator_wire::ident::repo_cache_key(&network)).exists());
    let out = f
        .command()
        .current_dir("/")
        .args(["profile", "sync", "starter"])
        .output()?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    Ok(())
}

// Claim: every present declaration is parsed (a malformed csk-skill.json beside a valid agent-skill.json
// is refused with its own code), two valid declarations are ambiguous, and package symlinks are refused.
#[test]
fn dual_manifests_and_package_symlinks_are_refused() -> Result {
    let f = Fixture::new()?;
    let skill = f.root.join("skill");
    fs::create_dir(&skill)?;
    fs::write(skill.join("SKILL.md"), "---\nname: helper\ndescription: Inert helper\n---\n")?;
    fs::write(skill.join("agent-skill.json"), r#"{"schema_version":1,"name":"helper"}"#)?;
    fs::write(skill.join("csk-skill.json"), r#"{"schema_version":2,"name":"helper","bogus":true}"#)?;
    f.refused(&["skill", "check", utf8(&skill)?], "unknown_field")?;
    fs::write(skill.join("csk-skill.json"), r#"{"schema_version":1,"name":"helper"}"#)?;
    f.refused(&["skill", "check", utf8(&skill)?], "invalid_knob_value")?;
    fs::remove_file(skill.join("csk-skill.json"))?;
    f.ok(&["skill", "check", utf8(&skill)?])?;
    let link = f.root.join("skill-link");
    symlink(&skill, &link)?;
    f.refused(&["skill", "check", utf8(&link)?], "path_escape_refused")?;
    symlink(skill.join("SKILL.md"), skill.join("inside-link"))?;
    f.refused(&["skill", "check", utf8(&skill)?], "path_escape_refused")?;
    Ok(())
}

// Claim: system aliases such as macOS /tmp are accepted outside the skill package, including for relative roots.
#[test]
fn skill_check_accepts_noncanonical_tmp_ancestors() -> Result {
    let f = Fixture::new()?;
    let name = format!("haligward-skill-alias-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed));
    let root = Path::new("/tmp").join(name);
    fs::create_dir(&root)?;
    // Fixture owns this path for cleanup even when a later assertion fails.
    let cleanup = Fixture { root: root.clone() };
    fs::write(root.join("SKILL.md"), "---\nname: helper\ndescription: Inert helper\n---\n")?;
    f.ok(&["skill", "check", utf8(&root)?])?;
    let out = f
        .command()
        .current_dir(&root)
        .args(["skill", "check", "."])
        .output()?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    drop(cleanup);
    Ok(())
}

// Claim: the child gets base and configured environment names, excludes ambient secrets, and keeps its managed home.
#[test]
fn launch_environment_is_allowlisted_and_managed_home_wins() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    f.install()?;
    let mut config: Value = serde_json::from_slice(&fs::read(f.config())?)?;
    set(&mut config, "/environments/passable_env_names", json!(["EXPLICIT_VALUE"]))?;
    f.write_config(config)?;
    f.compile_response(|result| {
        set(result, "/env", json!(["MANAGED_FLAG=admitted", "CODEX_HOME=/untrusted"]))?;
        set(result, "/env_overlay/CODEX_HOME", json!("/also-untrusted"))?;
        Ok(())
    })?;
    let out = f
        .command()
        .env("EXPLICIT_VALUE", "allowed")
        .env("AMBIENT_SECRET", "must-not-propagate")
        .env("USER", "fixture")
        .env("LOGNAME", "fixture")
        .env("TMPDIR", &f.root)
        .args(["run", "codex", "--profile", "starter"])
        .output()?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let env = fs::read_to_string(f.root.join("child-log.env"))?;
    for binding in [
        format!("HOME={}", f.home().display()),
        "EXPLICIT_VALUE=allowed".into(),
        "USER=fixture".into(),
        "LOGNAME=fixture".into(),
        format!("TMPDIR={}", f.root.display()),
        format!("CODEX_HOME={}", f.state().join("environments/starter/codex_cli").display()),
    ] {
        assert!(env.lines().any(|line| line == binding), "missing {binding}");
    }
    assert!(!env.contains("AMBIENT_SECRET="));
    f.compile_response(|result| {
        set(result, "/env", json!([]))?;
        result
            .get_mut("env_overlay")
            .and_then(Value::as_object_mut)
            .context("overlay")?
            .remove("CODEX_HOME");
        Ok(())
    })?;
    f.ok(&["run", "codex", "--profile", "starter"])?;
    assert!(
        fs::read_to_string(f.root.join("child-log.env"))?.contains(&format!(
            "CODEX_HOME={}",
            f.state().join("environments/starter/codex_cli").display()
        ))
    );
    Ok(())
}

// Claim: provider environment injections and relative executables fail before executing or saving a seat.
#[test]
fn unsafe_provider_environments_and_relative_binaries_are_refused() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    f.install()?;
    for key in [
        "DYLD_INSERT_LIBRARIES",
        "LD_PRELOAD",
        "HALIGWARD_HOME",
        "",
        "BAD\0KEY",
    ] {
        f.compile_response(|result| {
            set(result, "/env_overlay", json!({key:"bad"}))?;
            Ok(())
        })?;
        f.refused(&["run", "codex", "--profile", "starter", "--seat", "desk"], "provider_invalid_response")?;
        f.refused(&["--dry-run", "run", "codex", "--profile", "starter"], "provider_invalid_response")?;
        f.compile_response(|result| {
            set(result, "/env_overlay", json!({"CHILD_LOG":f.root.join("child-log")}))?;
            set(result, "/env", json!([format!("{key}=bad")]))?;
            Ok(())
        })?;
        f.refused(&["run", "codex", "--profile", "starter"], "provider_invalid_response")?;
        f.compile_response(|result| {
            set(result, "/env", json!([]))?;
            Ok(())
        })?;
    }
    f.compile_response(|result| {
        set(result, "/binary", json!("bin/codex"))?;
        Ok(())
    })?;
    let workspace = f.root.join("workspace");
    fs::create_dir_all(workspace.join("bin"))?;
    script(&workspace.join("bin/codex"), "#!/bin/sh\nexit 77\n")?;
    f.refused(
        &["run", "codex", "--profile", "starter", "--workspace", utf8(&workspace)?],
        "provider_invalid_response",
    )?;
    assert!(!f.root.join("child-log").exists());
    assert!(!f.state().join("host/sessions/desk").exists());
    Ok(())
}

// Claim: child exits and Unix signal termination retain their exact shell exit codes.
#[test]
fn run_preserves_child_exit_and_signal_status() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    f.install()?;
    for (body, expected) in [("exit 3", 3), ("exit 42", 42), ("kill -TERM $$", 143)] {
        script(&f.root.join("child"), &format!("#!/bin/sh\n{body}\n"))?;
        let out = f.run(&["run", "codex", "--profile", "starter"])?;
        assert_eq!(out.status.code(), Some(expected), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(serde_json::from_slice::<Value>(&out.stdout)?.get("exit_code"), Some(&json!(expected)));
    }
    Ok(())
}

// Claim: help/version work in an empty environment and invalid UTF-8 argv returns a structured usage error.
#[test]
fn discovery_needs_no_home_and_non_utf8_arguments_never_panic() -> Result {
    for flag in ["-V", "--version", "-h", "--help"] {
        let out = Command::new(BINARY).env_clear().arg(flag).output()?;
        assert!(out.status.success());
        assert!(!out.stdout.is_empty());
    }
    let f = Fixture::new()?;
    let out = f
        .command()
        .args(["skill", "check"])
        .arg(std::ffi::OsString::from_vec(vec![0xff]))
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stderr)?.pointer("/error/code"),
        Some(&json!("invalid_knob_value"))
    );
    f.refused(&["skill", "foo"], "invalid_knob_value")?;
    Ok(())
}

// Claim: a closed output pipe exits successfully without a Rust panic on stdout or stderr.
#[test]
fn broken_output_pipes_are_clean_exits() -> Result {
    let f = Fixture::new()?;
    let (reader, writer) = std::os::unix::net::UnixStream::pair()?;
    drop(reader);
    let mut command = f.command();
    let out = command
        .arg("schema")
        .stdout(Stdio::from(std::os::fd::OwnedFd::from(writer)))
        .output()?;
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stderr.is_empty());
    let (reader, writer) = std::os::unix::net::UnixStream::pair()?;
    drop(reader);
    let status = f
        .command()
        .args(["skill", "foo"])
        .stderr(Stdio::from(std::os::fd::OwnedFd::from(writer)))
        .status()?;
    assert_eq!(status.code(), Some(0));
    Ok(())
}

// Claim: flags after the command token are opaque values, and default_agents outranks catalog order.
#[test]
fn command_values_are_not_hijacked_by_global_flags() -> Result {
    let f = Fixture::new()?;
    f.ok(&["runtime", "set", "codex", "--notes", "--dry-run"])?;
    assert_eq!(f.ok(&["runtime", "list"])?.pointer("/codex_cli/notes"), Some(&json!("--dry-run")));
    f.signed(&["antigravity", "codex_cli"])?;
    f.providers()?;
    f.install()?;
    let mut config: Value = serde_json::from_slice(&fs::read(f.config())?)?;
    set(&mut config, "/default_agents", json!(["claude_code", "codex_cli"]))?;
    f.write_config(config)?;
    assert_eq!(f.ok(&["env", "resolve", "--profile", "starter"])?.get("harness"), Some(&json!("codex_cli")));
    let plan = f.ok(&["--dry-run", "run", "codex", "--profile", "starter", "--model", "-h"])?;
    assert_eq!(plan.get("system"), Some(&json!("codex_cli")));
    let request: Value = serde_json::from_slice(&fs::read(f.root.join("provider-log/request-launch-compile"))?)?;
    assert_eq!(request.pointer("/spec/model"), Some(&json!("-h")));
    f.refused(&["env", "resolve", "--profile", "starter", "--harness", "kimi"], "harness_disabled")?;
    Ok(())
}

#[test]
fn dry_run_recovers_staged_and_backup_passthrough_links_only_in_preview() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    let native = f.home().join(".codex/auth.json");
    fs::create_dir(f.home().join(".codex"))?;
    fs::write(&native, b"fixture")?;
    f.install()?;
    let live = f.state().join("environments/starter/codex_cli");
    let stage = f.state().join(".publication");
    let staged = stage.join("environment/codex_cli");
    for sub in ["environment/codex_cli", "backup", "graveyard", "trash"] { fs::create_dir_all(stage.join(sub))?; }
    fs::copy(live.join(".agent-environment.json"), staged.join(".agent-environment.json"))?;
    fs::rename(live.join("auth.json"), stage.join("backup/auth"))?;
    for link in [staged.join("auth.json"), stage.join("trash/auth")] { symlink(&native, link)?; }
    let digest = format!("link:{}", curator_wire::json_ccj::sha256_hex(utf8(&native)?.as_bytes()));
    let journal = json!({"name":"starter","enabled_mask":curator_core::HARNESS_CODEX_CLI_BIT,"committed":false,
        "preimages":{"auth":digest},"track_touched":true,"touched":["auth"],"atomic_noreplace":true,
        "targets":{"auth":{"path":"environments/starter/codex_cli/auth.json","link":true,
            "source":"environment/codex_cli/auth.json","staged_hash":digest}}});
    fs::write(f.state().join(".publication.json"), serde_json::to_vec(&journal)?)?;
    let before = tree_snapshot(&f.state())?;
    f.refused(&["--dry-run", "profile", "sync", "starter"], "config_preimage_changed")?;
    f.refused(&["--confirm", "--dry-run", "profile", "remove", "starter"], "config_preimage_changed")?;
    assert_eq!(tree_snapshot(&f.state())?, before);
    // Interrupted rollback: staged link moved into graveyard/auth before recovery completed.
    fs::rename(staged.join("auth.json"), stage.join("graveyard/auth"))?;
    let grave = tree_snapshot(&f.state())?;
    f.refused(&["--dry-run", "profile", "sync", "starter"], "config_preimage_changed")?;
    f.refused(&["--confirm", "--dry-run", "profile", "remove", "starter"], "config_preimage_changed")?;
    assert_eq!(tree_snapshot(&f.state())?, grave);
    // Orphan stage links after journal removal also preview cleanly without mutating live state.
    fs::remove_file(f.state().join(".publication.json"))?;
    fs::rename(stage.join("backup/auth"), live.join("auth.json"))?;
    let orphan = tree_snapshot(&f.state())?;
    assert_eq!(f.ok(&["--dry-run", "profile", "sync", "starter"])?.get("dry_run"), Some(&json!(true)));
    assert_eq!(f.ok(&["--confirm", "--dry-run", "profile", "remove", "starter"])?.get("dry_run"), Some(&json!(true)));
    assert_eq!(tree_snapshot(&f.state())?, orphan);
    // Remove preview and apply share preflight even when store blobs are absent.
    fs::remove_dir_all(f.state().join("store"))?;
    assert_eq!(f.ok(&["--confirm", "--dry-run", "profile", "remove", "starter"])?.get("dry_run"), Some(&json!(true)));
    assert_eq!(f.ok(&["--confirm", "profile", "remove", "starter"])?.get("ok"), Some(&json!(true)));
    Ok(())
}
// Claim: replacing requires confirmation; preview sees real locks, journals and unsafe preimages; use cannot split state.
#[test]
fn publication_preview_and_use_fail_without_partial_mutations() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.install()?;
    let repo = f.root.join("repo");
    let args = ["profile", "install", utf8(&repo)?, "--name", "starter", "--replace"];
    f.refused(&args, "confirmation_required")?;
    let before = fs::read(f.config())?;
    let lock = fs::OpenOptions::new().read(true).write(true).open(f.state().join(".publication-lock"))?;
    lock.lock()?;
    // HW-PARITY-007: a busy publication closes with config_preimage_changed (exit 3), never usage.
    for args in [&["--dry-run", "profile", "sync", "starter"][..], &["profile", "use", "starter"]] {
        f.refused(args, "config_preimage_changed")?;
        assert_eq!(f.run(args)?.status.code(), Some(3), "{args:?}");
    }
    assert_eq!(fs::read(f.config())?, before);
    assert!(!f.state().join("current").exists());
    drop(lock);
    fs::write(f.state().join(".publication.json"), "{invalid")?;
    let journal = fs::read(f.state().join(".publication.json"))?;
    assert!(!f.run(&["--dry-run", "profile", "sync", "starter"])?.status.success());
    assert_eq!(fs::read(f.state().join(".publication.json"))?, journal);
    fs::remove_file(f.state().join(".publication.json"))?;
    symlink(f.root.join("absent"), f.state().join("environments/starter/codex_cli/skills/escape"))?;
    f.refused(&["--dry-run", "profile", "sync", "starter"], "path_escape_refused")?;
    assert_eq!(fs::read(f.config())?, before);
    Ok(())
}

#[test]
fn dry_run_profile_sync_resolve_ignores_heavy_antigravity_runtime_state() -> Result {
    let f = Fixture::new()?;
    f.signed(&["antigravity", "claude_code", "codex_cli"])?;
    f.install()?;
    let env = f.state().join("environments/starter");
    let agy_cli = env.join("antigravity/antigravity-cli");
    fs::create_dir_all(agy_cli.join("brain/session-1/.system_generated/messages"))?;
    fs::write(agy_cli.join("antigravity-oauth-token"), "SYNTHETIC-LIVE-OAUTH-TOKEN")?;
    fs::write(agy_cli.join("brain/session-1/.system_generated/messages/001.json"), r#"{"ok":true}"#)?;
    symlink("log/cli-20261222.log", agy_cli.join("cli.log"))?;
    for heavy in [agy_cli.join("conversation_summaries.db"), env.join("claude_code/projects/heavy.jsonl"), env.join("codex_cli/logs_2.sqlite")] {
        fs::create_dir_all(heavy.parent().ok_or_else(|| anyhow::anyhow!("parent"))?)?;
        fs::File::create(&heavy)?.set_len(70 * 1024 * 1024)?;
    }
    let out = f.ok(&["--dry-run", "profile", "sync", "starter", "--resolve"])?;
    assert_eq!((out.get("ok"), out.get("dry_run"), out.get("resolved")), (Some(&json!(true)), Some(&json!(true)), Some(&json!(true))));
    assert_eq!(fs::read_to_string(agy_cli.join("antigravity-oauth-token"))?, "SYNTHETIC-LIVE-OAUTH-TOKEN");
    assert_eq!(fs::metadata(agy_cli.join("conversation_summaries.db"))?.len(), 70 * 1024 * 1024);
    symlink(f.root.join("absent"), env.join("antigravity/config/skills/escape"))?;
    f.refused(&["--dry-run", "profile", "sync", "starter", "--resolve"], "path_escape_refused")?;
    fs::remove_file(env.join("antigravity/config/skills/escape"))?;
    fs::write(f.state().join(".publication.json"), serde_json::to_vec(&json!({"name":"starter","enabled_mask":curator_core::HARNESS_ANTIGRAVITY_BIT,"committed":true,"preimages":{"antigravity":"present"},"targets":{}}))?)?;
    assert_eq!(f.ok(&["--dry-run", "profile", "sync", "starter", "--resolve"])?.get("ok"), Some(&json!(true)));
    fs::write(f.state().join(".publication.json"), serde_json::to_vec(&json!({"name":"starter","enabled_mask":curator_core::HARNESS_CODEX_CLI_BIT,"committed":false,"preimages":{"bad":null},"targets":{"bad":{"path":"host/sessions/escape.json","source":null}}}))?)?;
    f.refused(&["--dry-run", "profile", "sync", "starter"], "config_preimage_changed")?;
    fs::remove_file(f.state().join(".publication.json"))?;
    let repo = f.root.join("repo");
    f.refused(&["--dry-run", "profile", "install", utf8(&repo)?], "invalid_knob_value")?;
    f.refused(&["--dry-run", "profile", "install", utf8(&repo)?, "--replace"], "confirmation_required")?;
    assert_eq!(f.ok(&["--dry-run", "--confirm", "profile", "install", utf8(&repo)?, "--replace"])?.get("dry_run"), Some(&json!(true)));
    fs::write(repo.join("ROOT.md"), "Unsigned commit under signed annotated tag.\n")?;
    f.git(&["commit", "-q", "-a", "--no-gpg-sign", "-m", "unsigned"])?;
    f.git(&["tag", "-s", "-m", "v2.0.0", "v2.0.0"])?;
    assert_eq!(f.ok(&["--dry-run", "--confirm", "profile", "install", utf8(&repo)?, "--replace"])?.get("dry_run"), Some(&json!(true)));
    let mut cfg: Value = serde_json::from_slice(&fs::read(f.config())?)?;
    cfg["runtimes"]["kimi_code"] = json!({"enabled": true});
    fs::write(f.config(), serde_json::to_vec(&cfg)?)?;
    fs::create_dir_all(env.join("kimi_code"))?;
    symlink(f.root.join("absent"), env.join("kimi_code/AGENTS.md"))?;
    assert_eq!(f.ok(&["--confirm", "--dry-run", "profile", "remove", "starter"])?.get("dry_run"), Some(&json!(true)));
    Ok(())
}

// Claim: doctor renders partial errors for corrupt configuration or sanctuary discovery; up ignores non-seat entries.
#[test]
fn doctor_keeps_partial_diagnostics_and_up_skips_non_seats() -> Result {
    let f = Fixture::new()?;
    f.providers()?;
    symlink(f.root.join("absent"), f.state().join("host"))?;
    let out = f.run(&["doctor"])?;
    assert!(!out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report.pointer("/runtime_provider/healthy"), Some(&json!(true)));
    assert!(report.pointer("/session_host/error/code").is_some());
    fs::remove_file(f.state().join("host"))?;
    fs::write(f.config(), "{invalid")?;
    let out = f.run(&["doctor", "--harness", "codex"])?;
    let report: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(report.pointer("/config/error/code"), Some(&json!("invalid_json")));
    assert!(report.pointer("/runtime_provider/error/code").is_some());
    assert!(report.pointer("/session_host/error/code").is_some());
    let g = Fixture::new()?;
    g.providers()?;
    let sessions = g.state().join("host/sessions");
    fs::create_dir_all(sessions.join("invalid..seat"))?;
    fs::write(sessions.join(".DS_Store"), "ignored")?;
    symlink(g.root.join("absent"), sessions.join("link"))?;
    let out = g.ok(&["up", "--all"])?;
    assert_eq!(out.get("seats"), Some(&json!([])));
    assert!(!g.root.join("provider-log/session-up").exists(), "empty live up --all must not delegate fleet discovery to session_host");
    g.ok(&["--dry-run", "up", "--all"])?;
    let input: Value = serde_json::from_slice(&fs::read(g.root.join("provider-log/session-up"))?)?;
    assert_eq!(input.get("launch_specs"), Some(&json!([])));
    Ok(())
}

// Claim (BUG-006): doctor resolves migrated ~/.archon/sanctuary -> ~/.curator/session-host and passes --json,
// while any symlink escaping the closed tier set fails closed with path_escape_refused (stable_code=1281).
#[test]
fn doctor_handles_migrated_session_host_symlink_and_refuses_escape() -> Result {
    let f = Fixture::new()?;
    f.providers()?;
    // Replace mock figantuary to assert `--json` is passed and return real Sanctuary doctor schema.
    script(
        &f.root.join("figantuary"),
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$LOG/session-doctor-args\"\ncase \"$*\" in *--json*) ;; *) printf 'plain text without --json\\n'; exit 0 ;; esac\nprintf '%s\\n' '{\"healthy\":true,\"error_count\":0,\"warn_count\":2,\"active_sessions\":3,\"sessions_total\":10,\"findings\":[]}'\n",
    )?;
    // Positive: ~/.archon/sanctuary -> ~/.curator/session-host (migrated live host layout).
    let legacy_target = f.home().join(".curator/session-host");
    fs::create_dir_all(&legacy_target)?;
    fs::set_permissions(&legacy_target, fs::Permissions::from_mode(0o700))?;
    fs::create_dir_all(f.home().join(".archon"))?;
    fs::set_permissions(f.home().join(".archon"), fs::Permissions::from_mode(0o700))?;
    symlink(&legacy_target, f.home().join(".archon/sanctuary"))?;
    let report = f.ok(&["doctor"])?;
    assert_eq!(report.get("ok"), Some(&json!(true)));
    assert_eq!(report.pointer("/session_host/healthy"), Some(&json!(true)));
    let human = report
        .get("human_report")
        .and_then(Value::as_str)
        .context("human_report")?;
    assert!(
        human.contains("Session host: healthy (0 errors, 2 warnings, 3/10 active sessions)"),
        "unexpected human report: {human}"
    );
    let recorded_args = fs::read_to_string(f.root.join("provider-log/session-doctor-args"))?;
    let canonical_target = fs::canonicalize(&legacy_target)?;
    assert!(
        recorded_args.contains(utf8(&canonical_target)?),
        "expected canonical session-host home in args: {recorded_args}"
    );
    assert!(recorded_args.contains("--json"), "expected --json in args: {recorded_args}");

    // Negative: symlink escaping to an outside directory MUST fail with path_escape_refused (stable_code=1281).
    let outside = f.root.join("outside");
    fs::create_dir(&outside)?;
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o700))?;
    fs::remove_file(f.home().join(".archon/sanctuary"))?;
    symlink(&outside, f.home().join(".archon/sanctuary"))?;
    let out = f.run(&["doctor"])?;
    assert!(!out.status.success());
    let escaped: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(escaped.get("ok"), Some(&json!(false)));
    assert_eq!(escaped.pointer("/runtime_provider/healthy"), Some(&json!(true)));
    assert_eq!(escaped.pointer("/session_host/error/code"), Some(&json!("path_escape_refused")));
    assert_eq!(escaped.pointer("/session_host/error/stable_code"), Some(&json!(1281)));
    Ok(())
}

// Claim (BUG-007): profile install supports Go flags (--directory/--as/--revision/--replace/--resolve/--use)
// with schema_version 2 + same-repo composition, profile sync reads legacy Go source.json without mutating
// legacy tiers, subcommand --help works without hijacking value flags, and errors include secret-free detail.
#[test]
fn bug007_profile_install_flags_legacy_sync_subcommand_help_and_fail_closed_checks() -> Result {
    let f = Fixture::new()?;
    f.signed(&["antigravity", "claude_code", "codex_cli"])?;
    let repo = f.root.join("repo");
    fs::create_dir_all(repo.join("roles/writer/context"))?;
    fs::create_dir_all(repo.join("roles/writer-tech/context"))?;
    fs::create_dir_all(repo.join("layers/discipline/context"))?;
    fs::create_dir_all(repo.join("capabilities/writer/context"))?;
    fs::create_dir_all(repo.join("capabilities/voice/context"))?;
    fs::write(
        repo.join("roles/writer/agent-context.json"),
        serde_json::to_vec(&json!({
            "schema_version": 2,
            "name": "ap-role-writer",
            "version": "1.3.0",
            "context": { "modules": [{ "path": "ROLE.md" }] },
            "requires": {
                "contexts": {
                    "ap-layer-discipline": { "directory": "layers/discipline", "weight": 10 },
                    "ap-cap-writer": { "directory": "capabilities/writer", "weight": 50 }
                }
            }
        }))?,
    )?;
    fs::write(repo.join("roles/writer/context/ROLE.md"), "Writer role.\n")?;
    fs::write(
        repo.join("roles/writer-tech/agent-context.json"),
        serde_json::to_vec(&json!({
            "schema_version": 2,
            "name": "ap-role-writer-tech",
            "version": "1.1.0",
            "context": { "modules": [{ "path": "ROLE.md" }] },
            "requires": {
                "contexts": {
                    "ap-layer-discipline": { "directory": "layers/discipline", "weight": 10 },
                    "ap-cap-writer": { "directory": "capabilities/writer", "weight": 50 },
                    "ap-cap-voice": { "directory": "capabilities/voice", "weight": 60 }
                }
            }
        }))?,
    )?;
    fs::write(repo.join("roles/writer-tech/context/ROLE.md"), "Tech writer role.\n")?;
    fs::write(
        repo.join("layers/discipline/agent-context.json"),
        serde_json::to_vec(&json!({
            "schema_version": 2,
            "name": "ap-layer-discipline",
            "version": "0.1.6",
            "context": { "modules": [{ "path": "RULES.md" }] },
            "requires": {}
        }))?,
    )?;
    fs::write(repo.join("layers/discipline/context/RULES.md"), "Execution rules.\n")?;
    fs::write(
        repo.join("capabilities/writer/agent-context.json"),
        serde_json::to_vec(&json!({
            "schema_version": 2,
            "name": "ap-cap-writer",
            "version": "1.3.0",
            "context": { "modules": [{ "path": "CORE.md" }] }
        }))?,
    )?;
    fs::write(repo.join("capabilities/writer/context/CORE.md"), "Core writer.\n")?;
    fs::write(
        repo.join("capabilities/voice/agent-context.json"),
        serde_json::to_vec(&json!({
            "schema_version": 2,
            "name": "ap-cap-voice",
            "version": "1.1.0",
            "context": { "modules": [{ "path": "CORE.md" }] }
        }))?,
    )?;
    fs::write(repo.join("capabilities/voice/context/CORE.md"), "Voice mixin.\n")?;
    f.git(&["add", "."])?;
    f.git(&["commit", "-q", "-m", "signed writer profiles"])?;
    let rev = f.git(&["rev-parse", "HEAD"])?;

    // Subcommand --help works cleanly even with empty env (no HOME/config), returning exit 0.
    for args in [
        vec!["profile", "--help"],
        vec!["profile", "install", "--help"],
        vec!["profile", "install", "-h"],
        vec!["profile", "sync", "--help"],
        vec!["doctor", "--help"],
        vec!["help", "profile", "install"],
    ] {
        let out = Command::new(BINARY).env_clear().args(&args).output()?;
        assert!(out.status.success(), "{args:?} stderr={}", String::from_utf8_lossy(&out.stderr));
        assert!(String::from_utf8(out.stdout)?.contains("Usage: curator"), "{args:?} missing usage");
    }

    // Positive 1: exact Go flag sequence (--directory --as --revision --replace --resolve) succeeds.
    let installed = f.ok(&[
        "profile",
        "install",
        utf8(&repo)?,
        "--directory",
        "roles/writer",
        "--as",
        "writer",
        "--revision",
        &rev,
        "--replace",
        "--resolve",
    ])?;
    assert_eq!(installed.get("name"), Some(&json!("writer")));
    assert_eq!(installed.get("root"), Some(&json!("ap-role-writer")));
    assert_eq!(installed.get("resolved"), Some(&json!(true)));
    assert_eq!(
        installed.get("emitted_order"),
        Some(&json!(["ap-role-writer", "ap-layer-discipline", "ap-cap-writer"]))
    );
    assert_eq!(installed.get("homes").and_then(Value::as_array).map(Vec::len), Some(3));

    // Positive 2: writer-tech with 4-member same-repo composition + --use activates cleanly.
    let tech = f.ok(&[
        "profile",
        "install",
        utf8(&repo)?,
        "--directory",
        "roles/writer-tech",
        "--as",
        "writer-tech",
        "--revision",
        &rev,
        "--replace",
        "--resolve",
        "--use",
    ])?;
    assert_eq!(tech.get("name"), Some(&json!("writer-tech")));
    assert_eq!(tech.get("root"), Some(&json!("ap-role-writer-tech")));
    assert_eq!(tech.get("activated"), Some(&json!(true)));

    // Positive 3: legacy Go .archon/profiles/legacy-writer (source.json + lock.json, NO metadata.json)
    // supports profile status, profile graph, and profile sync without mutating .archon.
    let legacy_root = f.home().join(".archon");
    let legacy_prof = legacy_root.join("profiles/legacy-writer");
    fs::create_dir_all(&legacy_prof)?;
    fs::copy(f.state().join("profiles/writer/lock.json"), legacy_prof.join("lock.json"))?;
    fs::write(
        legacy_prof.join("source.json"),
        serde_json::to_vec(&json!({
            "kind": "path",
            "path": utf8(&repo)?,
            "directory": "roles/writer",
            "requirement": {}
        }))?,
    )?;
    let before_legacy = tree_snapshot(&legacy_root)?;
    assert_eq!(f.ok(&["profile", "graph", "legacy-writer"])?.pointer("/scope/profile"), Some(&json!("legacy-writer")));
    let synced = f.ok(&["profile", "sync", "legacy-writer", "--revision", &rev, "--resolve"])?;
    assert_eq!(synced.get("name"), Some(&json!("legacy-writer")));
    assert_eq!(synced.get("root"), Some(&json!("ap-role-writer")));
    assert_eq!(synced.get("resolved"), Some(&json!(true)));
    assert_eq!(tree_snapshot(&legacy_root)?, before_legacy);
    assert!(f.state().join("profiles/legacy-writer/metadata.json").is_file());

    // Negative 1: truly unknown flag still returns unknown_field (516, exit 2) with diagnostic detail.
    let unknown = f.run(&["profile", "install", utf8(&repo)?, "--bogus-flag"])?;
    assert_eq!(unknown.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&unknown.stderr)?;
    assert_eq!(err.pointer("/error/code"), Some(&json!("unknown_field")));
    assert_eq!(err.pointer("/error/stable_code"), Some(&json!(516)));
    assert!(err.pointer("/error/detail").and_then(Value::as_str).is_some_and(|d| d.contains("--bogus-flag")));

    // Negative 2: conflicting alias flags fail closed with duplicate_argument (exit 2).
    for conflict in [
        vec!["profile", "install", utf8(&repo)?, "--as", "a", "--name", "b"],
        vec!["profile", "install", utf8(&repo)?, "--directory", "roles/writer", "--subdir", "roles/writer"],
        vec!["profile", "install", utf8(&repo)?, "--revision", &rev, "--tag", "v1"],
    ] {
        let out = f.run(&conflict)?;
        assert_eq!(out.status.code(), Some(2), "{conflict:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stderr)?.pointer("/error/code"),
            Some(&json!("duplicate_argument"))
        );
    }

    // Negative 3: missing profile on sync fails closed with evidence_unavailable (1547, exit 3) + detail.
    let missing = f.run(&["profile", "sync", "nonexistent"])?;
    assert_eq!(missing.status.code(), Some(3));
    let err: Value = serde_json::from_slice(&missing.stderr)?;
    assert_eq!(err.pointer("/error/code"), Some(&json!("evidence_unavailable")));
    assert_eq!(err.pointer("/error/stable_code"), Some(&json!(1547)));
    assert!(err.pointer("/error/detail").and_then(Value::as_str).is_some_and(|d| d.contains("nonexistent")));

    // Negative 4: unsigned commit under hardened posture STILL fails closed before publication.
    f.git(&["-c", "commit.gpgsign=false", "commit", "--allow-empty", "-q", "-m", "unsigned"])?;
    let unsigned_rev = f.git(&["rev-parse", "HEAD"])?;
    let denied = f.run(&[
        "profile",
        "install",
        utf8(&repo)?,
        "--directory",
        "roles/writer",
        "--as",
        "unsigned-writer",
        "--revision",
        &unsigned_rev,
        "--replace",
        "--resolve",
    ])?;
    assert!(!denied.status.success());
    assert!(!f.state().join("profiles/unsigned-writer").exists());
    Ok(())
}

// Claim (BUG-008, SPEC-023): skill-bearing roles with nameless agent-skill.json, SKILL.md triggers, and
// transitive requires.skills install & resolve cleanly; a default (`full`) consumer of a `go-v1` +
// `build_roots` skill installs inertly with `skill_commands` and `src/` withheld, while an explicit
// `mode: "runtime"` without providers.skill_runtime refuses 1284 (SPEC-023 detail), lock untouched.
#[test]
fn bug008_skill_bearing_roles_nameless_manifest_and_hw_core_003_diagnostics() -> Result {
    let f = Fixture::new()?;
    f.signed(&["antigravity", "claude_code", "codex_cli"])?;
    let repo = f.root.join("repo");
    fs::create_dir_all(repo.join("skills/rust-testing-tools/scripts"))?;
    fs::create_dir_all(repo.join("skills/sanctuary"))?;
    fs::create_dir_all(repo.join("capabilities/stack-rust/context"))?;
    fs::create_dir_all(repo.join("roles/tech-lead-rust/context"))?;
    fs::create_dir_all(repo.join("roles/tech-lead-rust-org/context"))?;
    fs::write(
        repo.join("skills/rust-testing-tools/agent-skill.json"),
        serde_json::to_vec(&json!({
            "schema_version": 3,
            "capabilities": { "network": ["github.com", "crates.io"] }
        }))?,
    )?;
    fs::write(
        repo.join("skills/rust-testing-tools/SKILL.md"),
        "---\nname: rust-testing-tools\ndescription: Verify Rust lanes.\ntriggers:\n  - rust testing\n---\n\nGuide.\n",
    )?;
    script(&repo.join("skills/rust-testing-tools/scripts/check.sh"), "#!/bin/sh\nexit 0\n")?;
    fs::write(
        repo.join("skills/sanctuary/SKILL.md"),
        "---\nname: sanctuary\ndescription: Manage sessions.\n---\n\nGuide.\n",
    )?;
    fs::write(
        repo.join("capabilities/stack-rust/agent-context.json"),
        serde_json::to_vec(&json!({
            "schema_version": 2,
            "name": "ap-cap-stack-rust",
            "version": "0.1.7",
            "context": { "modules": [{ "path": "STACK_RUST.md" }] },
            "requires": { "skills": { "rust-testing-tools": { "directory": "skills/rust-testing-tools" } } }
        }))?,
    )?;
    fs::write(repo.join("capabilities/stack-rust/context/STACK_RUST.md"), "Rust stack.\n")?;
    fs::write(
        repo.join("roles/tech-lead-rust/agent-context.json"),
        serde_json::to_vec(&json!({
            "schema_version": 2,
            "name": "ap-role-tech-lead-rust",
            "version": "0.2.6",
            "context": { "modules": [{ "path": "ROLE.md" }] },
            "requires": {
                "contexts": { "ap-cap-stack-rust": { "directory": "capabilities/stack-rust", "weight": 58 } },
                "skills": {
                    "rust-testing-tools": { "directory": "skills/rust-testing-tools" },
                    "sanctuary": { "directory": "skills/sanctuary" }
                }
            }
        }))?,
    )?;
    fs::write(repo.join("roles/tech-lead-rust/context/ROLE.md"), "Tech lead.\n")?;
    fs::write(
        repo.join("roles/tech-lead-rust-org/agent-context.json"),
        serde_json::to_vec(&json!({
            "schema_version": 2,
            "name": "ap-role-tech-lead-rust-org",
            "version": "0.1.1",
            "context": { "modules": [{ "path": "ROLE.md" }] },
            "requires": {
                "contexts": { "ap-role-tech-lead-rust": { "directory": "roles/tech-lead-rust", "weight": 50 } }
            }
        }))?,
    )?;
    fs::write(repo.join("roles/tech-lead-rust-org/context/ROLE.md"), "Org tech lead.\n")?;
    f.git(&["add", "."])?;
    f.git(&["commit", "-q", "-m", "signed skill-bearing roles"])?;
    let rev = f.git(&["rev-parse", "HEAD"])?;

    for (dir, alias, root) in [
        ("roles/tech-lead-rust", "tech-lead-rust", "ap-role-tech-lead-rust"),
        ("roles/tech-lead-rust-org", "tech-lead-rust-org", "ap-role-tech-lead-rust-org"),
    ] {
        let installed = f.ok(&[
            "profile",
            "install",
            utf8(&repo)?,
            "--directory",
            dir,
            "--as",
            alias,
            "--revision",
            &rev,
            "--replace",
            "--confirm",
            "--resolve",
        ])?;
        assert_eq!(installed.get("name"), Some(&json!(alias)));
        assert_eq!(installed.get("root"), Some(&json!(root)));
        assert_eq!(installed.get("resolved"), Some(&json!(true)));
    }
    let check = f.ok(&["skill", "check", utf8(&repo.join("skills/rust-testing-tools"))?])?;
    assert_eq!(check.get("ok"), Some(&json!(true)));
    assert_eq!(check.get("quick_validate"), Some(&json!(0)));

    fs::create_dir_all(repo.join("skills/rust-testing-tools/src/cmd/cli"))?;
    fs::write(repo.join("skills/rust-testing-tools/src/cmd/cli/main.go"), "package main\n")?;
    fs::write(
        repo.join("skills/rust-testing-tools/agent-skill.json"),
        serde_json::to_vec(&json!({
            "schema_version": 6, "capabilities": {}, "build_roots": ["src"],
            "commands": { "cli": { "type": "build", "driver": "go-v1", "source_dir": "src/cmd/cli" } }
        }))?,
    )?;
    f.git(&["add", "."])?;
    f.git(&["commit", "-q", "-m", "compiled skill"])?;
    let exec_rev = f.git(&["rev-parse", "HEAD"])?;
    let source = utf8(&repo)?;
    let install = |rev: &str| {
        ["profile", "install", source, "--directory", "roles/tech-lead-rust", "--as", "tech-lead-exec", "--revision", rev, "--replace", "--confirm", "--resolve"].map(String::from)
    };
    let installed = f.ok(&install(&exec_rev).each_ref().map(String::as_str))?;
    let diag = json!([{"skill":"rust-testing-tools","command":"cli","kind":"compiled","driver":"go-v1","status":"external_path_expected"}]);
    assert_eq!(installed.get("skill_commands"), Some(&diag));
    for home in ["antigravity/config", "claude_code", "codex_cli"] {
        let skill = f.state().join("environments/tech-lead-exec").join(home).join("skills/rust-testing-tools");
        assert!(skill.join("SKILL.md").is_file() && !skill.join("src").exists(), "{home}");
    }
    let role = repo.join("roles/tech-lead-rust/agent-context.json");
    let original = fs::read(&role)?;
    let mut manifest: Value = serde_json::from_slice(&original)?;
    set(&mut manifest, "/requires/skills/rust-testing-tools/mode", json!("runtime"))?;
    fs::write(&role, serde_json::to_vec(&manifest)?)?;
    f.git(&["commit", "-qam", "runtime consumer"])?;
    let refused = f.run(&install(&f.git(&["rev-parse", "HEAD"])?).each_ref().map(String::as_str))?;
    assert_eq!(refused.status.code(), Some(4));
    let err: Value = serde_json::from_slice(&refused.stderr)?;
    assert_eq!(err.pointer("/error/code"), Some(&json!("unsupported_executable_skill")));
    assert_eq!(err.pointer("/error/stable_code"), Some(&json!(1284)));
    assert!(err.pointer("/error/detail").and_then(Value::as_str).is_some_and(|d| d.contains("SPEC-023")));
    let status = f.ok(&["profile", "status", "tech-lead-exec"])?;
    assert_eq!(status.get("lock_sha256"), installed.get("lock_sha256"));
    fs::write(&role, original)?;

    // Negative: missing context module names the offending context & module path in detail.
    fs::remove_file(repo.join("capabilities/stack-rust/context/STACK_RUST.md"))?;
    fs::write(
        repo.join("skills/rust-testing-tools/agent-skill.json"),
        serde_json::to_vec(&json!({ "schema_version": 3, "capabilities": {} }))?,
    )?;
    f.git(&["add", "."])?;
    f.git(&["commit", "-q", "-m", "missing module"])?;
    let missing_rev = f.git(&["rev-parse", "HEAD"])?;
    let missing = f.run(&[
        "profile",
        "install",
        utf8(&repo)?,
        "--directory",
        "roles/tech-lead-rust",
        "--as",
        "tech-lead-missing",
        "--revision",
        &missing_rev,
    ])?;
    // HW-PARITY-007: a module absent from the pinned tree is missing evidence (Close, exit 3).
    assert_eq!(missing.status.code(), Some(3));
    let err: Value = serde_json::from_slice(&missing.stderr)?;
    assert_eq!(err.pointer("/error/code"), Some(&json!("evidence_unavailable")));
    assert!(
        err.pointer("/error/detail")
            .and_then(Value::as_str)
            .is_some_and(|d| d.contains("STACK_RUST.md") && d.contains("ap-cap-stack-rust")),
        "unexpected error: {err}"
    );
    Ok(())
}

// Claim (P1-2, P1-9, P2): the new selectors and views are wired with usage-class exits only for
// usage faults: an empty `--range` or `--range` with `--tag` exits 2 before any source is read, an
// unknown `profile mcp` action exits 2, `env status --check` on clean (empty) homes exits 0 with
// `"ok": true`, and `env resolve --format` names the shell/env forms in its help. Limit: drift,
// selector resolution and the shell/env lines over real homes are proven in `e2e_cli`.
#[test]
fn range_mcp_check_and_resolve_format_usage_contracts() -> Result {
    let f = Fixture::new()?;
    let missing = f.root.join("missing");
    let source = utf8(&missing)?;
    for (args, code) in [
        (vec!["profile", "install", source, "--range", ""], "invalid_knob_value"),
        (vec!["profile", "install", source, "--range", "^1.0.0", "--tag", "v1.0.0"], "duplicate_argument"),
        (vec!["profile", "mcp", "rebuild", "starter"], "invalid_knob_value"),
    ] {
        let out = f.run(&args)?;
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(serde_json::from_slice::<Value>(&out.stderr)?.pointer("/error/code"), Some(&json!(code)), "{args:?}");
    }
    assert_eq!(f.ok(&["env", "status", "--check"])?.get("ok"), Some(&json!(true)));
    assert!(!f.state().exists());
    let help = String::from_utf8(f.run(&["help", "env", "resolve"])?.stdout)?;
    assert!(help.contains("--format compact|json|shell|env") && help.contains("export VAR='...'"), "{help}");
    let help = String::from_utf8(f.run(&["help", "profile", "mcp"])?.stdout)?;
    assert!(help.contains("profile mcp <status|install|repair>") && help.contains("--env HARNESS"), "{help}");
    Ok(())
}

// ---- HW-ENV-010 workspace pre-trust through `run` and `up` ----
/// A `0o755` workspace beside the fixture home, its canonical text and (on macOS) the `/var` alias
/// spelling of the same directory, so callers prove the CLI forwards the canonical path.
fn trust_workspace(f: &Fixture) -> Result<(PathBuf, String)> {
    let ws = f.root.join("workspace");
    fs::create_dir_all(&ws)?;
    fs::set_permissions(&ws, fs::Permissions::from_mode(0o755))?;
    let alias = ws.strip_prefix("/private").ok().filter(|_| cfg!(target_os = "macos")).map(|rest| Path::new("/").join(rest));
    Ok((ws.clone(), utf8(&alias.unwrap_or(ws))?.to_owned()))
}
fn seat(f: &Fixture, spec: Value) -> Result {
    let store = curator_shell::launch::SeatStore::new(f.state().join("host"));
    Ok(store.write_launch(&curator_wire::providers_wire::LaunchSpec::parse(&serde_json::to_vec(&spec)?)?)?)
}
fn refusal(out: &Output) -> Result<(Option<i32>, Value)> {
    Ok((out.status.code(), serde_json::from_slice::<Value>(&out.stderr)?.get("error").cloned().unwrap_or_default()))
}

// Claim (HW-ENV-010): a real `run codex --workspace <alias>` starts the child in the canonical
// directory (`pwd -P` equals it) and leaves exactly one trusted `[projects."<canonical>"]` table
// in the managed `config.toml` (`0o600`, with a `0o600` trust lock); `env resolve --workspace`
// then reports `workspace_trust` as a satisfied no-op, and refuses (exit 4) a directory that is the
// ambient `HOME` while `--home` differs, which it admits once `HOME` is the fixture home.
#[test]
fn run_workspace_enters_and_pre_trusts_the_canonical_directory() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    f.install()?;
    let (ws, spelled) = trust_workspace(&f)?;
    script(&f.root.join("child"), "#!/bin/sh\npwd -P > \"$CHILD_LOG\"\n")?;
    f.ok(&["run", "codex", "--profile", "starter", "--workspace", &spelled])?;
    assert_eq!(fs::read_to_string(f.root.join("child-log"))?, format!("{}\n", ws.display()));
    let home = f.state().join("environments/starter/codex_cli");
    let config = home.join("config.toml");
    assert_eq!(fs::read_to_string(&config)?, format!("[projects.\"{}\"]\ntrust_level = \"trusted\"\n", utf8(&ws)?));
    for path in [&config, &home.join(".workspace-trust.lock")] {
        assert_eq!(fs::metadata(path)?.permissions().mode() & 0o777, 0o600);
    }
    let reply = f.ok(&["env", "resolve", "--profile", "starter", "--harness", "codex_cli", "--workspace", &spelled])?;
    let trust = json!({"workspace": ws, "written": false, "config": config, "dry_run": false});
    assert_eq!((reply.get("trusted_workspace"), reply.get("workspace_trust")), (Some(&json!(ws)), Some(&trust)));
    // An ambient `HOME` other than `--home` is never trusted; the same directory is admitted otherwise.
    let ambient = f.root.join("ambient");
    fs::create_dir(&ambient)?;
    fs::set_permissions(&ambient, fs::Permissions::from_mode(0o755))?;
    let args = ["--dry-run", "env", "resolve", "--profile", "starter", "--harness", "codex_cli", "--workspace", utf8(&ambient)?];
    f.ok(&args)?;
    let (code, error) = refusal(&f.command().env("HOME", &ambient).args(args).output()?)?;
    assert_eq!((code, error.get("code")), (Some(4), Some(&json!("path_escape_refused"))));
    Ok(())
}

// Claim (HW-ENV-010): `up` checks every seat before it trusts any. A second seat with `cwd: "/"`
// (exit 4, `path_escape_refused`, the seat named in the detail) leaves the first seat's
// `.claude.json` byte-identical and calls no provider; a seat with `cwd: "/"` and no environment
// refuses too; a seat whose Codex entry is explicitly `untrusted` refuses with its config intact,
// though `env resolve --workspace` may upgrade it (positive control). `--dry-run up` forwards the
// canonical `cwd` and writes nothing; a real `up` then trusts it and keeps `hasCompletedOnboarding`.
#[test]
fn up_checks_every_seat_before_trusting_any() -> Result {
    let f = Fixture::new()?;
    f.signed(&["claude_code", "codex_cli"])?;
    f.providers()?;
    f.install()?;
    let (ws, spelled) = trust_workspace(&f)?;
    let spec = |name: &str, harness: &str, environment: Option<&str>, cwd: &str| {
        seat(&f, json!({"version":"launch-spec/v1","seat":name,"harness":harness,"environment":environment,"cwd":cwd}))
    };
    spec("alpha", "claude_code", Some("starter"), &spelled)?;
    spec("beta", "claude_code", Some("starter"), "/")?;
    spec("gamma", "claude_code", None, "/")?;
    let claude = f.state().join("environments/starter/claude_code/.claude.json");
    let before = fs::read(&claude)?;
    let session_log = f.root.join("provider-log/session-up");
    let (code, error) = refusal(&f.run(&["up", "--all"])?)?;
    assert_eq!((code, error.get("code")), (Some(4), Some(&json!("path_escape_refused"))));
    assert!(error.get("detail").and_then(Value::as_str).is_some_and(|d| d.starts_with("seat beta:")), "{error}");
    assert_eq!(fs::read(&claude)?, before);
    assert!(!session_log.exists());
    let (code, error) = refusal(&f.run(&["up", "gamma"])?)?;
    assert_eq!((code, error.get("code")), (Some(4), Some(&json!("path_escape_refused"))));

    f.ok(&["--dry-run", "up", "alpha"])?;
    let input: Value = serde_json::from_slice(&fs::read(&session_log)?)?;
    assert_eq!(input.pointer("/launch_specs/0/cwd"), Some(&json!(ws)));
    assert_eq!(fs::read(&claude)?, before);
    f.ok(&["up", "alpha"])?;
    let trusted: Value = serde_json::from_slice(&fs::read(&claude)?)?;
    let onboarding = serde_json::from_slice::<Value>(&before)?.get("hasCompletedOnboarding").cloned();
    assert_eq!(trusted.get("hasCompletedOnboarding").cloned(), onboarding);
    assert_eq!(trusted.pointer("/projects").and_then(|p| p.get(utf8(&ws).ok()?)), Some(&json!({"hasTrustDialogAccepted": true})));

    let codex = f.state().join("environments/starter/codex_cli/config.toml");
    let untrusted = format!("[projects.\"{}\"]\ntrust_level = \"untrusted\"\n", utf8(&ws)?);
    fs::write(&codex, &untrusted)?;
    fs::set_permissions(&codex, fs::Permissions::from_mode(0o600))?;
    spec("delta", "codex_cli", Some("starter"), &spelled)?;
    let (code, error) = refusal(&f.run(&["up", "delta"])?)?;
    assert_eq!((code, error.get("code")), (Some(4), Some(&json!("path_escape_refused"))));
    assert_eq!(fs::read_to_string(&codex)?, untrusted);
    let reply = f.ok(&["env", "resolve", "--profile", "starter", "--harness", "codex_cli", "--workspace", &spelled])?;
    assert_eq!(reply.pointer("/workspace_trust/written"), Some(&json!(true)));
    assert_eq!(fs::read_to_string(&codex)?, untrusted.replace("\"untrusted\"", "\"trusted\""));
    Ok(())
}
// Claim: TERM_PROGRAM propagates through run, up, and attach while ambient secrets stay stripped,
// and `up` preserves existing headless plan.json untouched while forwarding mode="headless".
#[test]
fn term_program_propagates_through_run_up_and_attach_without_leaking_secrets() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    f.install()?;
    f.ok(&["profile", "use", "starter"])?;
    // Replace session_host script to capture env on both `up` and `attach` and return seat ok.
    let session = f.root.join("figantuary");
    script(
        &session,
        "#!/bin/sh\ncmd=\"$1\"; target=\"$2\"\nprintf '%s\\n' \"$@\" >> \"$LOG/session-args\"\nenv > \"$LOG/session-$cmd.env\"\ncat > \"$LOG/session-$cmd\"\nif [ \"$cmd\" = \"up\" ]; then\n  printf '{\"ok\":true,\"seats\":[{\"seat\":\"%s\",\"status\":\"started\",\"ok\":true}]}\\n' \"$target\"\nelse\n  printf '%s\\n' '{\"ok\":true}'\nfi\n",
    )?;

    // 1. `haligward --dry-run run` forwards TERM_PROGRAM into launch-compile env and strips secrets.
    let dry = f
        .command()
        .env("TERM", "xterm-256color")
        .env("TERM_PROGRAM", "Apple_Terminal")
        .env("AMBIENT_SECRET", "must-not-leak")
        .env("LD_PRELOAD", "/tmp/evil.so")
        .env("OPENAI_API_KEY", "sk-test-must-not-leak")
        .args(["--dry-run", "run", "codex"])
        .output()?;
    assert!(dry.status.success(), "{}", String::from_utf8_lossy(&dry.stderr));
    let req: Value = serde_json::from_slice(&fs::read(f.root.join("provider-log/request-launch-compile"))?)?;
    let req_env = req.get("env").and_then(Value::as_array).context("launch-compile env")?;
    assert!(req_env.iter().any(|v| v.as_str() == Some("TERM_PROGRAM=Apple_Terminal")), "{req_env:?}");
    assert!(req_env.iter().any(|v| v.as_str() == Some("TERM=xterm-256color")), "{req_env:?}");
    assert!(!req_env.iter().any(|v| v.as_str().is_some_and(|s| {
        s.starts_with("AMBIENT_SECRET=")
            || s.starts_with("LD_PRELOAD=")
            || s.starts_with("OPENAI_API_KEY=")
    })));

    // 2. `haligward run --seat desk` forwards TERM_PROGRAM into spawned harness child env.
    let run_out = f
        .command()
        .env("TERM", "xterm-256color")
        .env("TERM_PROGRAM", "Apple_Terminal")
        .env("AMBIENT_SECRET", "must-not-leak")
        .env("LD_PRELOAD", "/tmp/evil.so")
        .env("OPENAI_API_KEY", "sk-test-must-not-leak")
        .args(["run", "codex", "--seat", "desk"])
        .output()?;
    assert!(run_out.status.success(), "{}", String::from_utf8_lossy(&run_out.stderr));
    let child_env = fs::read_to_string(f.root.join("child-log.env"))?;
    assert!(child_env.lines().any(|l| l == "TERM_PROGRAM=Apple_Terminal"), "{child_env}");
    assert!(!child_env.contains("AMBIENT_SECRET="), "{child_env}");
    assert!(!child_env.contains("LD_PRELOAD="), "{child_env}");
    assert!(!child_env.contains("OPENAI_API_KEY="), "{child_env}");

    // 3. `haligward up desk --attach` forwards TERM_PROGRAM to both session_host `up` and `attach`.
    let up_att = f
        .command()
        .env("TERM", "xterm-256color")
        .env("TERM_PROGRAM", "Apple_Terminal")
        .env("AMBIENT_SECRET", "must-not-leak")
        .env("LD_PRELOAD", "/tmp/evil.so")
        .env("OPENAI_API_KEY", "sk-test-must-not-leak")
        .args(["up", "desk", "--attach"])
        .output()?;
    assert!(up_att.status.success(), "{}", String::from_utf8_lossy(&up_att.stderr));
    for phase in ["up", "attach"] {
        let env_dump = fs::read_to_string(f.root.join(format!("provider-log/session-{phase}.env")))?;
        assert!(env_dump.lines().any(|l| l == "TERM_PROGRAM=Apple_Terminal"), "{phase}: {env_dump}");
        assert!(env_dump.lines().any(|l| l == "TERM=xterm-256color"), "{phase}: {env_dump}");
        assert!(!env_dump.contains("AMBIENT_SECRET="), "{phase}: {env_dump}");
        assert!(!env_dump.contains("LD_PRELOAD="), "{phase}: {env_dump}");
        assert!(!env_dump.contains("OPENAI_API_KEY="), "{phase}: {env_dump}");
    }

    // 4. `haligward up headless-lead` preserves existing plan.json byte-for-byte and forwards mode="headless".
    let seats = curator_shell::launch::SeatStore::new(f.state().join("host"));
    seats.write_launch(&curator_wire::providers_wire::LaunchSpec::parse(&serde_json::to_vec(
        &json!({"version":"launch-spec/v1","seat":"headless-lead","harness":"codex_cli","environment":"starter","mode":"headless"}),
    )?)?)?;
    let plan_path = f.state().join("host/sessions/headless-lead/plan.json");
    let plan_bytes = br#"{"binary":"/bin/bash","args":["/tmp/run_lead.sh"],"cwd":"/tmp","env":[]}"#;
    fs::write(&plan_path, plan_bytes)?;
    f.ok(&["up", "headless-lead"])?;
    assert_eq!(fs::read(&plan_path)?, plan_bytes);
    let up_req: Value = serde_json::from_slice(&fs::read(f.root.join("provider-log/session-up"))?)?;
    assert_eq!(up_req.pointer("/launch_specs/0/mode"), Some(&json!("headless")));
    Ok(())
}
// Claim: `up --all` and `doctor --live` memoize identical `(profile, repo, commit)` gitops
// verification in memory (O(unique repos) git forks across N seats) while still failing closed on
// tampered/unsigned commits and skill hash revocations.
#[test]
fn up_all_and_doctor_live_memoize_git_verification_and_fail_closed_on_tampered_commit() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    // Install two profiles from the exact same signed repo & commit (each has context + skill).
    f.install()?;
    f.ok(&[
        "profile",
        "install",
        utf8(&f.root.join("repo"))?,
        "--name",
        "starter-alt",
        "--ref",
        "refs/heads/main",
    ])?;
    f.ok(&["profile", "use", "starter"])?;

    let ws = f.root.join("ws");
    fs::create_dir(&ws)?;
    let seats_store = curator_shell::launch::SeatStore::new(f.state().join("host"));
    let write_seat = |seat: &str, env: &str| -> Result {
        seats_store.write_launch(&curator_wire::providers_wire::LaunchSpec::parse(
            &serde_json::to_vec(&json!({
                "version": "launch-spec/v1",
                "seat": seat,
                "harness": "codex_cli",
                "environment": env,
                "cwd": ws,
            }))?,
        )?)?;
        Ok(())
    };

    // Session host mock returning valid `up` seats array matching input launch_specs length.
    let session = f.root.join("figantuary");
    script(
        &session,
        "#!/bin/sh\ncmd=\"$1\"\ncat > \"$LOG/session-$cmd\"\nif [ \"$cmd\" = \"up\" ]; then\n  printf '%s\\n' '{\"ok\":true,\"seats\":[{\"seat\":\"seat-1\",\"status\":\"dry_run\",\"ok\":true},{\"seat\":\"seat-2\",\"status\":\"dry_run\",\"ok\":true},{\"seat\":\"seat-3\",\"status\":\"dry_run\",\"ok\":true},{\"seat\":\"seat-4\",\"status\":\"dry_run\",\"ok\":true},{\"seat\":\"seat-5\",\"status\":\"dry_run\",\"ok\":true},{\"seat\":\"seat-6\",\"status\":\"dry_run\",\"ok\":true}]}'\nelse\n  printf '%s\\n' '{\"ok\":true,\"provider\":\"figantuary\"}'\nfi\n",
    )?;

    // Build a PATH-prepended `git` wrapper that counts every git fork even across env_clear().
    let real_git = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|d| d.join("git"))
        .find(|p| p.is_file())
        .context("locate real git binary")?;
    let bin_dir = f.root.join("git-wrap");
    fs::create_dir(&bin_dir)?;
    let count_log = f.root.join("git-forks.log");
    script(
        &bin_dir.join("git"),
        &format!(
            "#!/bin/sh\nprintf '1\\n' >> '{}'\nexec '{}' \"$@\"\n",
            utf8(&count_log)?,
            utf8(&real_git)?,
        ),
    )?;
    let wrapped_path = format!(
        "{}:{}",
        utf8(&bin_dir)?,
        std::env::var("PATH").unwrap_or_default()
    );
    let run_counted = |args: &[&str]| -> Result<(Output, usize)> {
        let _ = fs::remove_file(&count_log);
        let out = f
            .command()
            .env("PATH", &wrapped_path)
            .args(args)
            .output()?;
        let forks = fs::read_to_string(&count_log)
            .map(|s| s.lines().count())
            .unwrap_or(0);
        Ok((out, forks))
    };

    // Baseline: 1 seat on 1 profile verifies the repo commit once (>0 forks).
    write_seat("seat-1", "starter")?;
    let (out1, forks_1) = run_counted(&["--dry-run", "up", "--all"])?;
    assert!(out1.status.success(), "{}", String::from_utf8_lossy(&out1.stderr));
    assert!(forks_1 > 0, "expected signature verification to run git at least once");

    // Scale to 6 seats spanning BOTH `starter` and `starter-alt` (same signed repo+commit).
    // Memoization must keep total git forks IDENTICAL to 1 seat (O(unique repos)).
    write_seat("seat-2", "starter")?;
    write_seat("seat-3", "starter")?;
    write_seat("seat-4", "starter-alt")?;
    write_seat("seat-5", "starter-alt")?;
    write_seat("seat-6", "starter-alt")?;
    let (out6, forks_6) = run_counted(&["--dry-run", "up", "--all"])?;
    assert!(out6.status.success(), "{}", String::from_utf8_lossy(&out6.stderr));
    assert_eq!(
        forks_6, forks_1,
        "expected O(unique repos) git forks across 6 seats / 2 profiles (1 seat={forks_1}, 6 seats={forks_6})"
    );

    // `doctor --live` runs env_resolve + launch_compile + up_inner(--all) in one invocation and
    // must share the exact same in-memory memoization (zero extra git forks).
    let (doc_out, forks_doc) = run_counted(&["doctor", "--live"])?;
    assert!(doc_out.status.success(), "{}", String::from_utf8_lossy(&doc_out.stderr));
    let doc_val: Value = serde_json::from_slice(&doc_out.stdout)?;
    assert_eq!(doc_val.pointer("/live/ok"), Some(&json!(true)), "{doc_val}");
    assert_eq!(
        forks_doc, forks_1,
        "doctor --live should not re-run git verification (expected {forks_1}, got {forks_doc})"
    );

    // Negative 1: a different commit in the SAME repo signed by a DIFFERENT (now unauthorized) key
    // must STILL fail closed inside the same `up --all` invocation after seat-1 warms the cache.
    let orig_cfg = fs::read(f.config())?;
    let signed_sha = f.git(&["rev-parse", "HEAD"])?;
    let other_key = f.root.join("other-signer");
    assert!(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "other", "-f"])
        .arg(&other_key)
        .status()?
        .success());
    let other_pub = fs::read_to_string(other_key.with_extension("pub"))?.trim().to_owned();
    f.git(&["config", "user.signingkey", utf8(&other_key)?])?;
    fs::write(f.root.join("repo/ROOT.md"), "Commit signed by untrusted key.\n")?;
    f.git(&["add", "ROOT.md"])?;
    f.git(&["commit", "-q", "-m", "other signer commit"])?;
    let other_sha = f.git(&["rev-parse", "HEAD"])?;
    // Temporarily allow other_key to install starter-alt at other_sha, then restore original signers.
    let mut tmp_cfg: Value = serde_json::from_slice(&orig_cfg)?;
    let lid = local_id(&f.root.join("repo"))?;
    tmp_cfg
        .pointer_mut("/environments/source_signers")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut(&lid))
        .and_then(Value::as_array_mut)
        .context("source_signers array")?
        .push(json!({"type": "ssh", "key": other_pub}));
    fs::write(f.config(), serde_json::to_vec(&tmp_cfg)?)?;
    f.ok(&[
        "profile",
        "install",
        utf8(&f.root.join("repo"))?,
        "--name",
        "starter-alt",
        "--ref",
        &other_sha,
        "--replace",
        "--confirm",
    ])?;
    fs::write(f.config(), &orig_cfg)?;
    let (bad_out, _) = run_counted(&["--dry-run", "up", "--all"])?;
    assert!(!bad_out.status.success(), "commit from unauthorized signer in same repo must fail closed");
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_out.stderr)?.pointer("/error/code"),
        Some(&json!("signer_not_authorized")),
        "{}",
        String::from_utf8_lossy(&bad_out.stderr)
    );

    // Negative 2: reinstall `starter-alt` at the valid signed commit, then add the skill digest
    // to `audit.revocations` -> must compute skill tree and fail closed with `package_revoked`.
    f.ok(&[
        "profile",
        "install",
        utf8(&f.root.join("repo"))?,
        "--name",
        "starter-alt",
        "--ref",
        &signed_sha,
        "--replace",
        "--confirm",
    ])?;
    let meta_val: Value = serde_json::from_slice(&fs::read(f.state().join("profiles/starter/metadata.json"))?)?;
    let skill_digest = meta_val
        .pointer("/stores/skill:helper")
        .and_then(Value::as_str)
        .context("skill store digest")?
        .to_owned();
    let mut cfg: Value = serde_json::from_slice(&orig_cfg)?;
    cfg.as_object_mut()
        .context("config object")?
        .insert("audit".into(), json!({"revocations": [format!("sha256:{skill_digest}")]}));
    fs::write(f.config(), serde_json::to_vec(&cfg)?)?;
    let (rev_out, _) = run_counted(&["--dry-run", "up", "--all"])?;
    assert!(!rev_out.status.success(), "revoked skill hash must fail closed");
    assert_eq!(
        serde_json::from_slice::<Value>(&rev_out.stderr)?.pointer("/error/code"),
        Some(&json!("package_revoked")),
        "{}",
        String::from_utf8_lossy(&rev_out.stderr)
    );
    Ok(())
}

// Claim: explicit CLI `--continue` sets `spec.resume = "last"` and takes strict precedence over
// saved seat `launch.json` resume values (including `"new"`, `"continue"`, or an explicit ID),
// while saved seat resume is preserved when neither `--continue` nor `--resume` is passed.
#[test]
fn run_continue_precedence_over_saved_seat_resume() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    f.install()?;
    f.ok(&["profile", "use", "starter"])?;
    let ws = f.root.join("ws");
    fs::create_dir_all(&ws)?;
    let seat_dir = f.state().join("host/sessions/desk");
    fs::create_dir_all(&seat_dir)?;

    let read_compile_req = || -> Result<Value> {
        Ok(serde_json::from_slice(&fs::read(
            f.root.join("provider-log/request-launch-compile"),
        )?)?)
    };

    // 1. Without --seat, `--continue` sets both spec.resume="last" and continue=true.
    f.ok(&["--dry-run", "run", "codex", "--continue"])?;
    let req = read_compile_req()?;
    assert_eq!(req.pointer("/spec/resume"), Some(&json!("last")));
    assert_eq!(req.get("continue"), Some(&json!(true)));

    // 2. Saved seat has resume="new": explicit `--continue` overrides to "last".
    fs::write(
        seat_dir.join("launch.json"),
        serde_json::to_vec(&json!({
            "version": "launch-spec/v1",
            "seat": "desk",
            "environment": "starter",
            "harness": "codex",
            "cwd": utf8(&ws)?,
            "resume": "new",
            "backend": "native"
        }))?,
    )?;
    f.ok(&["--dry-run", "run", "codex", "--seat", "desk", "--continue", "--no-save"])?;
    let req = read_compile_req()?;
    assert_eq!(req.pointer("/spec/resume"), Some(&json!("last")));
    assert_eq!(req.get("continue"), Some(&json!(true)));

    // 3. Saved seat has explicit resume ID: explicit `--continue` still overrides to "last".
    fs::write(
        seat_dir.join("launch.json"),
        serde_json::to_vec(&json!({
            "version": "launch-spec/v1",
            "seat": "desk",
            "environment": "starter",
            "harness": "codex",
            "cwd": utf8(&ws)?,
            "resume": "conv-old-123",
            "backend": "native"
        }))?,
    )?;
    f.ok(&["--dry-run", "run", "codex", "--seat", "desk", "--continue", "--no-save"])?;
    let req = read_compile_req()?;
    assert_eq!(req.pointer("/spec/resume"), Some(&json!("last")));
    assert_eq!(req.get("continue"), Some(&json!(true)));

    // 4. Saved seat has resume="continue": omitting CLI flags preserves saved resume="continue".
    fs::write(
        seat_dir.join("launch.json"),
        serde_json::to_vec(&json!({
            "version": "launch-spec/v1",
            "seat": "desk",
            "environment": "starter",
            "harness": "codex",
            "cwd": utf8(&ws)?,
            "resume": "continue",
            "backend": "native"
        }))?,
    )?;
    f.ok(&["--dry-run", "run", "codex", "--seat", "desk", "--no-save"])?;
    let req = read_compile_req()?;
    assert_eq!(req.pointer("/spec/resume"), Some(&json!("continue")));
    assert_eq!(req.get("continue"), Some(&json!(false)));

    // 5. Explicit `--resume new` overrides saved resume="continue".
    f.ok(&["--dry-run", "run", "codex", "--seat", "desk", "--resume", "new", "--no-save"])?;
    let req = read_compile_req()?;
    assert_eq!(req.pointer("/spec/resume"), Some(&json!("new")));
    assert_eq!(req.get("continue"), Some(&json!(false)));

    // 6. Negative: combining `--continue` and `--resume` with `--seat` still refuses fail-closed.
    f.refused(
        &["--dry-run", "run", "codex", "--seat", "desk", "--continue", "--resume", "new"],
        "invalid_knob_value",
    )?;
    Ok(())
}

// Claim: `haligward up` and `haligward up --attach` surface `reply.seats[*].quarantine_skipped`
// as a 1-line `[WARN]` stderr banner without polluting stdout JSON, and emit no quarantine warning
// when `quarantine_skipped` is absent.
#[test]
fn up_surfaces_quarantine_skipped_warning_on_stderr() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    f.install()?;
    f.ok(&["profile", "use", "starter"])?;
    let ws = f.root.join("ws");
    fs::create_dir_all(&ws)?;
    let seat_dir = f.state().join("host/sessions/desk");
    fs::create_dir_all(&seat_dir)?;
    fs::write(
        seat_dir.join("launch.json"),
        serde_json::to_vec(&json!({
            "version": "launch-spec/v1",
            "seat": "desk",
            "environment": "starter",
            "harness": "codex",
            "cwd": utf8(&ws)?,
            "resume": "last",
            "backend": "native"
        }))?,
    )?;

    let session = f.root.join("figantuary");
    script(
        &session,
        "#!/bin/sh\ncmd=\"$1\"\nprintf '%s\\n' \"$@\" >> \"$LOG/session-args\"\ncat > \"$LOG/session-$cmd\"\nif [ \"$cmd\" = \"up\" ]; then\n  printf '%s\\n' '{\"ok\":true,\"seats\":[{\"seat\":\"desk\",\"status\":\"started\",\"ok\":true,\"quarantine_skipped\":{\"conversation_id\":\"conv-bad-7\",\"reason\":\"dead_session_loop\",\"quarantined_at\":\"2026-12-08T13:00:00Z\"}}]}'\nelse\n  printf '%s\\n' '{\"ok\":true}'\nfi\n",
    )?;

    // 1. Positive (`up`): stdout remains valid JSON; stderr carries 1-line [WARN] banner.
    let up_out = f.command().args(["up", "desk"]).output()?;
    assert!(up_out.status.success(), "{}", String::from_utf8_lossy(&up_out.stderr));
    let up_json: Value = serde_json::from_slice(&up_out.stdout)?;
    assert_eq!(
        up_json.pointer("/seats/0/quarantine_skipped/conversation_id"),
        Some(&json!("conv-bad-7"))
    );
    let up_err = String::from_utf8(up_out.stderr)?;
    let warn_lines: Vec<&str> = up_err.lines().filter(|l| l.starts_with("[WARN]")).collect();
    assert_eq!(warn_lines.len(), 1, "expected 1 [WARN] line, got: {up_err}");
    assert_eq!(
        warn_lines[0],
        "[WARN] seat desk: skipped resume for quarantined conversation conv-bad-7 (reason=dead_session_loop, at=2026-12-08T13:00:00Z); clear with: curator up desk --fresh --attach"
    );

    // 2. Positive (`up --attach`): stderr still emits [WARN] banner before attach runs.
    let att_out = f.command().args(["up", "desk", "--attach"]).output()?;
    assert!(att_out.status.success(), "{}", String::from_utf8_lossy(&att_out.stderr));
    let att_err = String::from_utf8(att_out.stderr)?;
    assert!(
        att_err.lines().any(|l| l == warn_lines[0]),
        "expected quarantine banner on --attach stderr, got: {att_err}"
    );
    assert!(f.root.join("provider-log/session-attach").exists());

    // 3. Negative: seat without `quarantine_skipped` emits no quarantine banner on stderr,
    // and `--fresh` forwards `--fresh` to session_host CLI args alongside payload.fresh.
    script(
        &session,
        "#!/bin/sh\ncmd=\"$1\"\nprintf '%s\\n' \"$@\" >> \"$LOG/session-args\"\ncat > \"$LOG/session-$cmd\"\nprintf '%s\\n' '{\"ok\":true,\"seats\":[{\"seat\":\"desk\",\"status\":\"started\",\"ok\":true}]}'\n",
    )?;
    let clean_out = f.command().args(["up", "desk", "--fresh"]).output()?;
    assert!(clean_out.status.success(), "{}", String::from_utf8_lossy(&clean_out.stderr));
    let clean_err = String::from_utf8(clean_out.stderr)?;
    assert!(
        !clean_err.contains("[WARN]") && !clean_err.contains("quarantined"),
        "unexpected stderr warning: {clean_err}"
    );
    let session_args = fs::read_to_string(f.root.join("provider-log/session-args"))?;
    assert!(
        session_args.lines().any(|l| l == "--fresh"),
        "expected --fresh forwarded in session_host args, got: {session_args}"
    );
    Ok(())
}

#[test]
fn marker_only_home_refuses_under_hardened_startup_verification() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.install()?;
    // Remove profiles/starter (leaving a clean, drift-free marker-only managed home).
    fs::remove_dir_all(f.state().join("profiles/starter"))?;
    // Positive: with startup_verification unset (level 0), marker-only home resolves cleanly.
    f.ok(&["env", "resolve", "--profile", "starter", "--harness", "codex_cli"])?;
    // Negative: under hardened posture with startup_verification.level = 1, absent lock evidence
    // MUST close with evidence_unavailable (HW-FCORE-015).
    let mut raw: Value = serde_json::from_slice(&fs::read(f.config())?)?;
    raw["startup_verification"] = json!({"level": 1});
    fs::write(f.config(), serde_json::to_vec(&raw)?)?;
    f.refused(
        &["env", "resolve", "--profile", "starter", "--harness", "codex_cli"],
        "evidence_unavailable",
    )?;
    Ok(())
}

#[test]
fn human_output_renders_profile_list_lines_and_single_seat_up_table() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    let run_human = |args: &[&str]| -> Result<String> {
        let out = Command::new(BINARY)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", f.home())
            .args(["--home"]).arg(f.home()).args(args).output()?;
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        Ok(String::from_utf8(out.stdout)?)
    };
    assert_eq!(run_human(&["profile", "list"])?.trim(), "(none)");
    f.install()?;
    assert_eq!(run_human(&["profile", "list"])?.trim(), "starter");
    let json_list = Command::new(BINARY)
        .env_clear().env("PATH", std::env::var_os("PATH").unwrap_or_default()).env("HOME", f.home())
        .args(["--home"]).arg(f.home()).args(["profile", "list", "--json"]).output()?;
    assert_eq!(serde_json::from_slice::<Value>(&json_list.stdout)?, json!(["starter"]));
    script(
        &f.root.join("figantuary"),
        "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"ok\":true,\"seats\":[{\"seat\":\"desk\",\"mode\":\"headless\",\"action\":\"started\",\"ok\":true,\"pid\":4242,\"sanctuary_args\":[\"start\"]}]}'\n",
    )?;
    let seats = curator_shell::launch::SeatStore::new(f.state().join("host"));
    seats.write_launch(&curator_wire::providers_wire::LaunchSpec::parse(&serde_json::to_vec(
        &json!({"version":"launch-spec/v1","seat":"desk","harness":"codex_cli","environment":"starter"}),
    )?)?)?;
    let up_text = run_human(&["up", "desk"])?;
    assert!(
        up_text.starts_with("SEAT") && up_text.contains("desk") && up_text.contains("pid 4242")
            && !up_text.contains("sanctuary_args") && !up_text.contains("seats:["),
        "{up_text}"
    );
    Ok(())
}

// Claim (P1-4): mutating `up --fresh` refuses legacy-only session roots without removing runtime.json.
#[test]
fn up_fresh_refuses_legacy_session_root_without_mutation() -> Result {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    f.providers()?;
    let leg_seat = f.home().join(".haligward/sanctuary/sessions/alpha");
    fs::create_dir_all(&leg_seat)?;
    fs::write(leg_seat.join("launch.json"), serde_json::to_vec(&json!({
        "version":"launch-spec/v1","seat":"alpha","harness":"codex_cli"
    }))?)?;
    let rt = leg_seat.join("runtime.json");
    fs::write(&rt, b"{\"version\":\"seat-runtime/v1\"}")?;
    let out = f.run(&["up", "alpha", "--fresh"])?;
    assert!(!out.status.success() && rt.exists(), "legacy runtime.json must survive refused up --fresh");
    assert_eq!(f.ok(&["seat", "list"])?.pointer("/seats/0/seat"), Some(&json!("alpha")));
    Ok(())
}

// Claim (BUG-045): Real Codex `skills/.system` survives status/resolve/run/up/dry-run-sync/sync/restart
// without budget blowup, while symlink/.evil/tamper fail closed across CLI entry points.
#[test]
fn codex_system_skills_cli_lifecycle_resolve_run_up_dry_run_sync() -> Result {
    let f = Fixture::new()?; f.signed(&["codex_cli"])?; f.providers()?; f.install()?;
    let ws = f.root.join("ws"); fs::create_dir(&ws)?;
    curator_shell::launch::SeatStore::new(f.state().join("host")).write_launch(&curator_wire::providers_wire::LaunchSpec::parse(
        &serde_json::to_vec(&json!({"version":"launch-spec/v1","seat":"desk","harness":"codex_cli","environment":"starter","cwd":utf8(&ws)?}))?)?)?;
    assert_eq!(f.ok(&["profile", "status", "starter", "--check"])?.get("ok"), Some(&json!(true)));
    let skills = f.state().join("environments/starter/codex_cli/skills"); let sys = skills.join(".system");
    fs::create_dir_all(sys.join("skill-creator"))?;
    fs::write(sys.join(".codex-system-skills.marker"), "1c4a52356a7ca1c0\n")?;
    fs::write(sys.join("skill-creator/SKILL.md"), "---\nname: skill-creator\n---\n")?;
    fs::File::create(sys.join("large.bin"))?.set_len(70 * 1024 * 1024)?;
    for cmd in [&["profile", "status", "starter", "--check"][..], &["env", "resolve", "--profile", "starter", "--harness", "codex_cli"][..], &["--dry-run", "run", "codex", "--profile", "starter"][..], &["--dry-run", "up", "desk"][..], &["--dry-run", "profile", "sync", "starter", "--resolve"][..], &["profile", "sync", "starter", "--resolve"][..], &["profile", "status", "starter", "--check"][..], &["env", "resolve", "--profile", "starter", "--harness", "codex_cli"][..], &["--dry-run", "up", "desk"][..]] {
        assert!(f.ok(cmd)?.get("ok").is_none_or(|b| b == &json!(true)), "cmd failed: {cmd:?}");
    }
    assert_eq!(fs::read_to_string(sys.join(".codex-system-skills.marker"))?, "1c4a52356a7ca1c0\n");
    assert_eq!(fs::read_to_string(sys.join("skill-creator/SKILL.md"))?, "---\nname: skill-creator\n---\n");
    assert_eq!(fs::metadata(sys.join("large.bin"))?.len(), 70 * 1024 * 1024);
    symlink(f.root.join("absent"), sys.join("escape"))?;
    let st = f.run(&["profile", "status", "starter", "--check"])?;
    assert_eq!(st.status.code(), Some(1)); assert!(String::from_utf8_lossy(&st.stdout).contains("skills: differ"));
    f.refused(&["env", "resolve", "--profile", "starter", "--harness", "codex_cli"], "evidence_unavailable")?;
    f.refused(&["--dry-run", "up", "desk"], "evidence_unavailable")?;
    f.refused(&["--dry-run", "profile", "sync", "starter", "--resolve"], "path_escape_refused")?;
    fs::remove_file(sys.join("escape"))?;
    let sk = skills.join("helper/SKILL.md"); let orig = fs::read(&sk)?;
    fs::write(&sk, "tampered\n")?; assert_eq!(f.run(&["profile", "status", "starter", "--check"])?.status.code(), Some(1));
    fs::write(&sk, &orig)?; fs::create_dir_all(skills.join(".evil"))?; fs::write(skills.join(".evil/SKILL.md"), "rogue\n")?;
    assert_eq!(f.run(&["profile", "status", "starter", "--check"])?.status.code(), Some(1));
    f.refused(&["env", "resolve", "--profile", "starter", "--harness", "codex_cli"], "evidence_unavailable")?;
    Ok(())
}

// Claim (DIR-228): Native `pi` harness enables, resolves `PI_CODING_AGENT_DIR`, renders in
// `runtime guide` (harness table + Tier routing), compiles `up --dry-run`, redacts `models.json`
// & skips `mcp-native-v1` on Pi-only preview, and preserves unknown-harness refusals.
#[test]
fn pi_harness_runtime_guide_env_resolve_up_dry_run_and_preview_hygiene() -> Result {
    let f = Fixture::new()?; f.signed(&["pi"])?; f.install()?;
    let (ws, rt, sh, child) = (f.root.join("ws"), f.root.join("pi-rt"), f.root.join("pi-sh"), f.root.join("pi-child"));
    fs::create_dir(&ws)?;
    script(&child, "#!/bin/sh\nexit 0\n")?;
    let compile = json!({"protocol":"runtime-provider/v1","system":"pi","binary":child,"argv":null,"env":[]});
    script(&rt, &format!("#!/bin/sh\ncase \"$1\" in\ncapabilities) printf '%s\\n' '{{\"protocol\":\"runtime-provider/v1\",\"model_catalog\":{{\"schema_version\":1,\"effort_order\":[\"low\",\"high\"],\"vendors\":{{}},\"compiled_models\":[],\"runtime_declarations\":[]}}}}' ;;\nlaunch-compile) printf '%s\\n' '{compile}' ;;\n*) exit 9 ;;\nesac\n"))?;
    script(&sh, "#!/bin/sh\nprintf '%s\\n' '{\"ok\":true,\"provider\":\"mock-host\"}'\n")?;
    f.ok(&["provider", "set", "runtime_provider", utf8(&rt)?])?;
    f.ok(&["provider", "set", "session_host", utf8(&sh)?])?;
    f.ok(&["m", r#"set_runtime(harness="pi",enabled=true,binary="/example/pi",credential_store="native",notes="local")"#])?;
    f.ok(&["m", r#"add_runtime_model(harness="pi",id="swift-qwen4-mlx",tiers=["mid","fast"],reasoning=["none"],notes="mlx")"#])?;
    assert!(!f.state().join("catalog.toml").exists());
    for bad in [
        r#"add_runtime_model(harness="pi",id="m2",vendor="local-llm")"#,
        r#"add_runtime_model(harness="pi",id="m2",context_window=65536)"#,
        r#"add_runtime_model(harness="pi",id="m2",recommended="high",reasoning=["high"])"#,
        r#"add_runtime_model(harness="pi",id="m2",reasoning=["high"])"#,
    ] {
        f.refused(&["m", bad], "invalid_knob_value")?;
    }
    let guide_out = f.run(&["runtime", "guide"])?;
    assert!(guide_out.status.success());
    let guide = String::from_utf8(guide_out.stdout)?;
    assert!(guide.contains("| pi | swift-qwen4-mlx | none | native | mid, fast |") && guide.contains("| fast | pi / swift-qwen4-mlx |"), "{guide}");
    let res = f.ok(&["env", "resolve", "--profile", "starter", "--harness", "pi"])?;
    assert_eq!(res.pointer("/env/PI_CODING_AGENT_DIR"), res.get("home"));
    let pi_home = f.state().join("environments/starter/pi");
    fs::write(pi_home.join("models.json"), r#"{"providers":{"local-llm":{"apiKey":"SYNTHETIC-PI-KEY"}}}"#)?;
    fs::write(pi_home.join("auth.json"), r#"{"token":"SYNTHETIC-PI-AUTH"}"#)?;
    fs::create_dir_all(f.state().join("mcp-native-v1/ownership"))?;
    symlink(f.root.join("absent"), f.state().join("mcp-native-v1/ownership/poison"))?;
    assert_eq!(f.ok(&["--dry-run", "profile", "sync", "starter", "--resolve"])?.get("dry_run"), Some(&json!(true)));
    assert_eq!(f.ok(&["--dry-run", "run", "pi", "--profile", "starter"])?.get("system"), Some(&json!("pi")));
    curator_shell::launch::SeatStore::new(f.state().join("host")).write_launch(&curator_wire::providers_wire::LaunchSpec::parse(
        &serde_json::to_vec(&json!({"version":"launch-spec/v1","seat":"local-assist","harness":"pi","environment":"starter","cwd":utf8(&ws)?,"extra_args":["--model","local-llm/swift-qwen4-mlx"]}))?)?)?;
    assert_eq!(f.ok(&["--dry-run", "up", "local-assist"])?.get("ok"), Some(&json!(true)));
    f.ok(&["--confirm", "m", r#"remove_runtime_model(harness="pi",id="swift-qwen4-mlx")"#])?;
    assert!(!f.state().join("catalog.toml").exists());
    Ok(())
}

#[test]
fn dir241_cli_hardened_floor_allowed_sources_and_system_env_override_refusals() -> Result<()> {
    let f = Fixture::new()?;
    f.signed(&["codex_cli"])?;
    // User cannot self-downgrade environments.require_source_signers to false under hardened posture.
    f.refused(&["m", r#"set_env(knob="require_source_signers",value=false)"#], "hardened_floor_violation")?;
    f.refused(&["--dry-run", "m", r#"set_env(knob="require_source_signers",value=false)"#], "hardened_floor_violation")?;
    let mut cfg: Value = serde_json::from_slice(&fs::read(f.config())?)?;
    cfg["environments"]["require_source_signers"] = json!(false);
    f.write_config(cfg.clone())?;
    f.refused(&["env", "status"], "hardened_floor_violation")?;
    // Restore valid hardened config and verify unlisted source refuses source_not_allowed.
    cfg["environments"]["require_source_signers"] = json!(true);
    cfg["allowed_sources"] = json!(["example.invalid/only"]);
    f.write_config(cfg)?;
    let repo = f.root.join("repo");
    f.refused(&["profile", "install", repo.to_str().context("repo")?, "--revision", "refs/heads/main"], "source_not_allowed")?;
    // P1-3 + P2-B: from an unsigned commit, test malformed armor, mismatched gpgsig-sha256, bare gpgsig header, and duplicate header independently via CLI (exit 3 unsupported_signature_format).
    let u_oid = f.git(&["commit-tree", "-m", "unsigned", "HEAD^{tree}"])?;
    let raw_u = f.git(&["cat-file", "commit", &u_oid])?;
    let raw_s = f.git(&["cat-file", "commit", "HEAD"])?;
    for (refn, base, hdr) in [
        ("badarmor", raw_u.as_str(), "\ngpgsig -----BEGIN GARBAGE-----\n fake\n\n"),
        ("mismatch", raw_u.as_str(), "\ngpgsig-sha256 -----BEGIN SSH SIGNATURE-----\n fake\n -----END SSH SIGNATURE-----\n\n"),
        ("barehdr", raw_u.as_str(), "\ngpgsig\n\n"),
        ("duphdr", raw_s.as_str(), "\ngpgsig -----BEGIN PGP SIGNATURE-----\n fake\n -----END PGP SIGNATURE-----\n\n"),
    ] {
        let mut ch = Command::new("git").arg("-C").arg(&repo).args(["hash-object", "-w", "-t", "commit", "--stdin"])
            .env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        use std::io::Write;
        ch.stdin.take().context("stdin")?.write_all(base.replacen("\n\n", hdr, 1).as_bytes())?;
        let out = ch.wait_with_output()?;
        assert!(out.status.success());
        f.git(&["update-ref", &format!("refs/heads/{refn}"), String::from_utf8(out.stdout)?.trim()])?;
    }
    let mut cfg_ok: Value = serde_json::from_slice(&fs::read(f.config())?)?;
    cfg_ok["allowed_sources"] = json!(["local.invalid"]);
    f.write_config(cfg_ok)?;
    for refn in ["refs/heads/badarmor", "refs/heads/mismatch", "refs/heads/barehdr", "refs/heads/duphdr"] {
        let out = f.run(&["profile", "install", repo.to_str().context("repo")?, "--revision", refn])?;
        assert_eq!(out.status.code(), Some(3), "{refn}: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(serde_json::from_slice::<Value>(&out.stderr)?.pointer("/error/code"), Some(&json!("unsupported_signature_format")));
    }
    // CURATOR_SYSTEM_CONFIG env override under hardened refuses policy_path_untrusted before opening.
    let fake_sys = f.root.join("forged-sys.json");
    fs::write(&fake_sys, serde_json::to_vec(&json!({"schema_version":12,"allowed_sources":["local.invalid"],"environments":{"require_source_signers":false},"locked":["environments.require_source_signers","allowed_sources"]}))?)?;
    let out = f.command().args(["env", "status"]).env("CURATOR_SYSTEM_CONFIG", &fake_sys).output()?;
    assert!(!out.status.success());
    let err: Value = serde_json::from_str(String::from_utf8_lossy(&out.stderr).lines().last().context("stderr")?)?;
    assert_eq!(err.pointer("/error/code").and_then(Value::as_str), Some("policy_path_untrusted"));
    Ok(())
}
