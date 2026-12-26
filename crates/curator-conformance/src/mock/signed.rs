//! Real signed consumer and skill objects shared by provider integration tests.
use curator_shell::{
    config_store::{ConfigPaths, ConfigStore},
    profiles::{BoundSkillRuntimeRequest, InstallRequest, ProfileManager, SkillExecInput, source_identity},
};
use curator_wire::providers_wire::{SkillMode, SkillRuntimeExecRequest};
use serde_json::json;
use std::{error::Error, fs, os::unix::fs::PermissionsExt, path::Path, process::Command, sync::OnceLock};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn git(repo: &Path, args: &[&str]) -> Result<()> {
    let status = Command::new("git").current_dir(repo).args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").status()?;
    if !status.success() { return Err("signed fixture git operation failed".into()); }
    Ok(())
}

fn init() -> Result<tempfile::TempDir> {
    let home = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let repo = home.path().join("repo");
    fs::create_dir_all(repo.join("skill/src"))?;
    git(&repo, &["init", "-q", "--initial-branch=main"])?;
    git(&repo, &["config", "user.name", "Fixture"])?;
    git(&repo, &["config", "user.email", "fixture@example.invalid"])?;
    git(&repo, &["config", "gpg.format", "ssh"])?;
    let key = home.path().join("key");
    if !Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f"])
        .arg(&key).status()?.success() { return Err("fixture signing key".into()); }
    git(&repo, &["config", "user.signingkey", key.to_str().ok_or("key path")?])?;
    let grant = json!({"schema_version":2,"name":"consumer","version":"1.0.0",
        "requires":{"skills":{"tool":{"directory":"skill","mode":"runtime","commands":["run"]}}}});
    fs::write(repo.join("agent-context.json"), serde_json::to_vec(&grant)?)?;
    fs::write(repo.join("skill/SKILL.md"), "---\nname: tool\ndescription: Signed test skill\n---\n\nRun the tool.\n")?;
    // Admission needs a capabilities handshake even for modes the runner under test will refuse.
    let provider = home.path().join("admission");
    let caps = json!({
        "protocol":"skill-runtime/v1", "provider":"fixture", "policies":["script-worker-v1"],
        "drivers":["go-v1","cargo-v1"], "interpreters":["python3-v1","sh-v1"],
        "enforces":["env_read","secrets","exec","network","filesystem"],
        "attests":{"env_clear":true,"cwd_confined":true,"argv_only":true},
        "limits":{"max_timeout_seconds":300,"max_output_bytes":131072}
    });
    fs::write(&provider, format!("#!/bin/sh\n[ \"$1\" = capabilities ] || exit 1\nprintf '%s' '{caps}'\n"))?;
    fs::set_permissions(provider, fs::Permissions::from_mode(0o700))?;
    Ok(home)
}

/// Reuse the repository within a test thread and remove it when that thread exits.
pub fn bind(req: &SkillRuntimeExecRequest, bytes: &[u8]) -> Result<BoundSkillRuntimeRequest> {
    thread_local! {
        static REPO: OnceLock<std::result::Result<tempfile::TempDir, String>> = const { OnceLock::new() };
    }
    REPO.with(|cell| {
        let home = cell.get_or_init(|| init().map_err(|e| e.to_string())).as_ref().map_err(String::clone)?;
        sign(home, req, bytes)
    })
}

fn sign(home: &tempfile::TempDir, req: &SkillRuntimeExecRequest, bytes: &[u8]) -> Result<BoundSkillRuntimeRequest> {
    let repo = home.path().join("repo");
    let key = home.path().join("key");
    let command = match req.mode {
        SkillMode::ScriptV1 => json!({"type":"script","unix_path":"src/run","execution_policy":"script-worker-v1","interpreter":req.interpreter.id()}),
        driver => json!({"type":"build","driver":driver,"source_dir":"src"}),
    };
    let mut manifest = json!({"schema_version":8,"name":"tool","capabilities":req.capabilities,"commands":{"run":command}});
    if req.mode != SkillMode::ScriptV1 {
        manifest.as_object_mut().ok_or("manifest")?.insert("build_roots".into(), json!(["src"]));
    }
    fs::write(repo.join("skill/src/run"), bytes)?;
    fs::write(repo.join("skill/agent-skill.json"), serde_json::to_vec(&manifest)?)?;
    git(&repo, &["add", "."])?;
    git(&repo, &["commit", "-q", "--allow-empty", "-S", "-m", "fixture"])?;
    let (source, id) = source_identity(repo.to_str().ok_or("repo")?)?;
    let signer = fs::read_to_string(key.with_extension("pub"))?;
    let config = json!({
        "schema_version":12, "skills_root":"skills", "projects":{}, "security_posture":"hardened",
        "allowed_sources":["local.invalid"],
        "environments":{"require_source_signers":true,"source_signers":{(id.as_str()):[{"type":"ssh","key":signer.trim()}]}},
        "providers":{"skill_runtime":{"executable":home.path().join("admission")}},
        "script_interpreters":{(req.interpreter.id()):req.interpreter_path}
    });
    let path = home.path().join("config.json");
    fs::write(&path, serde_json::to_vec(&config)?)?;
    let mut paths = ConfigPaths::new(home.path(), Some(path));
    paths.system_config_path = home.path().join("system.json");
    let store = ConfigStore::new(paths);
    let config = store.load_effective()?.effective().clone();
    let manager = ProfileManager::new(home.path().join("state")).with_store(store);
    let report = manager.install_profile(InstallRequest {
        name: "fixture".into(), source, source_id: id.into(), ref_spec: "refs/heads/main".into(),
        directory: String::new(), config, enabled_mask: 0,
    })?;
    let input = SkillExecInput {
        profile: report.name, skill: "tool".into(), command: "run".into(),
        args: req.args.clone(), cwd: req.cwd.clone(), project_root: req.project_root.clone(),
        env: req.env.clone(), timeout_seconds: req.timeout_seconds, max_output_bytes: req.max_output_bytes,
    };
    Ok(manager.prepare_skill_runtime_exec(&input)?)
}
