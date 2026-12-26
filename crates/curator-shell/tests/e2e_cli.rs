//! Real black-box E2E (`CONF-014`): the compiled `haligward` and `curator-skill-runtime`
//! binaries against an ephemeral Ed25519-signed Git repository and an isolated `$HOME`.
#![forbid(unsafe_code)]
use curator_shell::homes::{CATALOG, harness_env_spec};
use curator_wire::ident::HarnessExt;
use serde_json::{Value, json};
use std::{collections::BTreeMap, error::Error, fs, os::unix::fs::PermissionsExt, path::{Path, PathBuf}, process::{Command, Output, Stdio}};
type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;
const SKILL_RUNNER: &str = env!("CARGO_BIN_EXE_curator-skill-runtime");
const HARNESSES: [&str; 5] = ["antigravity", "claude_code", "codex_cli", "kimi_code", "pi"];
const SKILLS: [&str; 3] = ["gotool", "legacy", "worker"];

/// `haligward` from the same Cargo target directory (`cargo build --bins`); never a `PATH` lookup.
fn haligward() -> Result<PathBuf> {
    let beside_test = std::env::current_exe()?.parent().and_then(Path::parent).map(|d| d.join("curator"));
    let found = [Some(Path::new(SKILL_RUNNER).with_file_name("curator")), option_env!("CARGO_BIN_EXE_curator").map(PathBuf::from), beside_test];
    found.into_iter().flatten().find(|p| p.is_file()).ok_or_else(|| "curator binary missing: run `cargo build --bins`".into())
}
struct E2e { root: PathBuf, bin: PathBuf, key: String, _temp: tempfile::TempDir }
impl E2e {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
        let root = temp.path().to_path_buf();
        ["home", "repo", "project"].into_iter().try_for_each(|dir| fs::create_dir(root.join(dir)))?;
        let keygen = Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C", "e2e", "-f"]).arg(root.join("signer")).status()?;
        assert!(keygen.success());
        let key = fs::read_to_string(root.join("signer.pub"))?.trim().to_owned();
        let e2e = Self { bin: haligward()?, key, root, _temp: temp };
        e2e.git(&["init", "-q", "--initial-branch=main"])?;
        Ok(e2e)
    }
    fn git(&self, args: &[&str]) -> Result<String> {
        let signing = format!("user.signingkey={}", self.root.join("signer").display());
        let identity = ["-c", "user.name=E2E", "-c", "user.email=e2e@example.invalid", "-c", "gpg.format=ssh", "-c", signing.as_str()];
        let out = Command::new("git").arg("-C").arg(self.root.join("repo")).args(identity).args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").output()?;
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        Ok(String::from_utf8(out.stdout)?.trim().to_owned())
    }
    /// Writes `(path, body, mode)` into the repository and records one SSH-signed commit.
    fn commit(&self, files: &[(&str, String, u32)]) -> Result {
        for (path, body, mode) in files {
            let path = self.root.join("repo").join(path);
            fs::create_dir_all(path.parent().ok_or("parent")?)?;
            fs::write(&path, body)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(*mode))?;
        }
        self.git(&["add", "."])?;
        self.git(&["commit", "-S", "-q", "-m", "e2e"]).map(drop)
    }
    /// Hardened config trusting the local signer, all four harnesses on, mock runtime/session providers.
    fn config(&self, extra: Value) -> Result {
        let repo = fs::canonicalize(self.root.join("repo"))?;
        let id = format!("local.invalid/{}/repo", curator_wire::json_ccj::sha256_hex(repo.to_str().ok_or("utf8")?.as_bytes()));
        let runtimes: serde_json::Map<_, _> = HARNESSES.iter().map(|h| ((*h).to_owned(), json!({"enabled": true}))).collect();
        let provider = |name: &str| json!({"executable": self.root.join(name), "timeout_seconds": 30});
        let providers = json!({"runtime_provider": provider("mock-runtime"), "session_host": provider("mock-session")});
        let mut config = json!({"schema_version":12,"skills_root":"skills","projects":{},"security_posture":"hardened","allowed_sources":["local.invalid"],"runtimes":runtimes,"providers":providers,"environments":{"require_source_signers":true,"source_signers":{id:[{"type":"ssh","key":self.key}]}}});
        for (pointer, value) in extra.as_object().into_iter().flatten() {
            let (parent, key) = pointer.rsplit_once('/').ok_or("pointer")?;
            config.pointer_mut(parent).and_then(Value::as_object_mut).ok_or("object")?.insert(key.into(), value.clone());
        }
        fs::create_dir_all(self.root.join("home/.curator"))?;
        Ok(fs::write(self.root.join("home/.curator/config.json"), serde_json::to_vec(&config)?)?)
    }
    fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(&self.bin);
        cmd.env_clear().env("PATH", std::env::var_os("PATH").unwrap_or_default()).env("HOME", self.root.join("home"));
        cmd.env("AMBIENT_SECRET", "ambient").env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1");
        cmd.arg("--home").arg(self.root.join("home")).args(["--format", "json"]).args(args);
        cmd
    }
    fn ok(&self, args: &[&str]) -> Result<Value> {
        let out = self.cmd(args).output()?;
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        Ok(serde_json::from_slice(&out.stdout)?)
    }
    /// `skill exec` of `skill`/`command` in the installed `starter` profile, `<root>/project` as root.
    fn exec(&self, skill: &str, command: &str, extra: &[&str]) -> Result<Output> {
        let project = self.root.join("project");
        let base = ["skill", "exec", "--profile", "starter", "--skill", skill, "--command", command, "--project-root", project.to_str().ok_or("utf8")?];
        Ok(self.cmd(&[&base[..], extra].concat()).output()?)
    }
    fn skill_dir(&self, harness: &str, skill: &str) -> PathBuf {
        let home = self.root.join("home/.curator/environments/starter").join(harness);
        if harness == "antigravity" { home.join("config/skills").join(skill) } else { home.join("skills").join(skill) }
    }
}
/// A refusal is exit 4 with nothing on stdout and the closed code and stable code on stderr.
fn refused(out: Output, code: &str, stable: u16) -> Result<Value> {
    assert_eq!((out.status.code(), out.stdout.is_empty()), (Some(4), true), "{}", String::from_utf8_lossy(&out.stderr));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!((err.pointer("/error/code"), err.pointer("/error/stable_code")), (Some(&json!(code)), Some(&json!(stable))), "{err}");
    Ok(err)
}
fn files(dir: &Path, base: &Path, out: &mut Vec<(String, u32)>) -> Result {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let mode = fs::symlink_metadata(&path)?.permissions().mode() & 0o7777;
        if path.is_dir() { files(&path, base, out)? } else { out.push((path.strip_prefix(base)?.display().to_string(), mode)) }
    }
    out.sort();
    Ok(())
}
/// Root v5 (`codex_settings: {}`), `go-v1` + `build_roots` (v6), `script-worker-v1` +
/// `runtime_roots` (v8, consumed as context) and an `agents/runtime.json` skill whose Git
/// `100755` files include `scripts/check.sh` and `references/note.md`.
fn seed(e: &E2e, worker_mode: &str) -> Result {
    let skill_md = |name: &str| format!("---\nname: {name}\ndescription: Inert {name} notes\n---\n\nReference only.\n");
    let root = json!({"schema_version":5,"name":"starter","version":"1.0.0","codex_settings":{},"context":{"modules":[{"path":"ROOT.md"}]},
        "requires":{"skills":{"gotool":{"directory":"skills/gotool"},"legacy":{"directory":"skills/legacy"},"worker":{"directory":"skills/worker","mode":worker_mode}}}});
    let gotool = json!({"schema_version":6,"name":"gotool","capabilities":{},"build_roots":["src"],"commands":{"gocli":{"type":"build","driver":"go-v1","source_dir":"src/cmd"}}});
    let worker = json!({"schema_version":8,"name":"worker","capabilities":{"env_read":["ALLOWED_VAR"]},"runtime_roots":["runtime"],
        "commands":{"run":{"type":"script","unix_path":"runtime/run.py","execution_policy":"script-worker-v1","interpreter":"python3-v1"}}});
    let run_py = "import os,sys\nprint(os.environ.get('ALLOWED_VAR'), os.environ.get('AMBIENT_SECRET', 'hidden'), os.environ.get('PLANTED_SECRET', 'hidden'), sys.argv[1:], end='')\n";
    let lint = r#"printf '%s|%s|%s' "$ALLOWED_VAR" "${AMBIENT_SECRET-hidden}" "$1""#;
    e.commit(&[
        ("agent-context.json", root.to_string(), 0o644), ("ROOT.md", "Root chapter.\n".into(), 0o644),
        ("skills/gotool/SKILL.md", skill_md("gotool"), 0o644), ("skills/gotool/agent-skill.json", gotool.to_string(), 0o644),
        ("skills/gotool/src/cmd/main.go", "package main\n".into(), 0o644),
        ("skills/worker/SKILL.md", skill_md("worker"), 0o644), ("skills/worker/agent-skill.json", worker.to_string(), 0o644),
        ("skills/worker/runtime/run.py", run_py.into(), 0o755),
        ("skills/legacy/SKILL.md", skill_md("legacy"), 0o644),
        ("skills/legacy/agents/runtime.json", json!({"commands":{"lint":"tools/lint.sh","flood":"tools/flood.sh"}}).to_string(), 0o644),
        ("skills/legacy/tools/lint.sh", format!("#!/bin/sh\n{lint}\n"), 0o755),
        ("skills/legacy/tools/flood.sh", "#!/bin/sh\nhead -c 64 /dev/zero | tr '\\000' x\n".into(), 0o755),
        ("skills/legacy/scripts/check.sh", "#!/bin/sh\nexit 0\n".into(), 0o755),
        ("skills/legacy/references/note.md", "Committed 100755 on purpose.\n".into(), 0o755),
    ])
}
// Claim (HW-SKILL-001..004, CONF-014-03/04): real `profile install` + `profile sync` admit legacy
// Curator v5/v6/v8/runtime.json manifests inertly with sorted `skill_commands`, project exactly the
// non-withheld files at `0o600` in every enabled harness (Git `100755` included), refuse an explicit
// `mode: "runtime"` consumer with 1284 while the installed lock survives, and report an out-of-band
// `chmod 0o700` as drift in that harness only (the untouched harnesses are the positive control).
#[test]
fn legacy_manifests_install_inert_0o600_withheld_and_runtime_mode_refused() -> Result {
    let e = E2e::new()?;
    seed(&e, "context")?;
    e.config(json!({}))?;
    let modes = e.git(&["ls-files", "-s", "skills/legacy/scripts/check.sh", "skills/legacy/references/note.md"])?;
    assert_eq!(modes.lines().filter(|l| l.starts_with("100755 ")).count(), 2, "{modes}");
    let repo = e.root.join("repo");
    let repo = repo.to_str().ok_or("utf8")?;
    let installed = e.ok(&["profile", "install", repo, "--name", "starter", "--ref", "refs/heads/main"])?;
    let diags = json!([
        {"skill":"gotool","command":"gocli","kind":"compiled","driver":"go-v1","status":"external_path_expected"},
        {"skill":"legacy","command":"flood","kind":"script","status":"external_path_expected"},
        {"skill":"legacy","command":"lint","kind":"script","status":"external_path_expected"},
        {"skill":"worker","command":"run","kind":"script","driver":"script-worker-v1","interpreter":"python3-v1","status":"not_requested"}]);
    assert_eq!(installed.get("skill_commands"), Some(&diags));
    let synced = e.ok(&["profile", "sync", "starter"])?;
    assert_eq!((synced.get("skill_commands"), synced.get("lock_sha256")), (Some(&diags), installed.get("lock_sha256")));
    let expected = ["gotool/SKILL.md", "gotool/agent-skill.json", "legacy/SKILL.md", "legacy/agents/runtime.json",
        "legacy/references/note.md", "legacy/scripts/check.sh", "worker/SKILL.md", "worker/agent-skill.json"];
    for harness in HARNESSES {
        let mut seen = Vec::new();
        for skill in SKILLS {
            files(&e.skill_dir(harness, skill), &e.skill_dir(harness, ""), &mut seen)?;
        }
        assert_eq!(seen, expected.iter().map(|p| ((*p).to_owned(), 0o600)).collect::<Vec<_>>(), "{harness}");
    }
    seed(&e, "runtime")?;
    let err = refused(e.cmd(&["profile", "install", repo, "--name", "starter", "--replace", "--confirm"]).output()?, "unsupported_executable_skill", 1284)?;
    assert!(err.pointer("/error/detail").and_then(Value::as_str).is_some_and(|d| d.contains("providers.skill_runtime")));
    let status = e.ok(&["profile", "status", "starter"])?;
    assert_eq!(status.get("lock_sha256"), installed.get("lock_sha256"));
    let drift = |status: &Value| -> Vec<(String, bool)> {
        let homes = status.get("homes").and_then(Value::as_array).into_iter().flatten();
        homes.map(|h| (h.get("harness").and_then(Value::as_str).unwrap_or_default().to_owned(), h.get("drift").and_then(Value::as_array).is_some_and(|d| !d.is_empty()))).collect()
    };
    assert!(drift(&status).iter().all(|(_, drifted)| !drifted));
    fs::set_permissions(e.skill_dir("codex_cli", "legacy/scripts/check.sh"), fs::Permissions::from_mode(0o700))?;
    let after = drift(&e.ok(&["profile", "status", "starter"])?);
    assert_eq!(after.len(), 5);
    assert!(after.iter().all(|(harness, drifted)| *drifted == (harness == "codex_cli")), "{after:?}");
    Ok(())
}
/// `worker` declares network/exec/env_read and runs `run` (python3-v1), `lint`/`flood` (sh-v1) and
/// builds `gocli` (go-v1); `narrow` declares only exec; `inert` is consumed `mode: "full"`.
fn seed_runtime(e: &E2e) -> Result {
    let md = |name: &str| format!("---\nname: {name}\ndescription: Runtime {name} fixture\n---\n\nRuns.\n");
    let script = |path: &str, interpreter: &str| json!({"type":"script","unix_path":path,"execution_policy":"script-worker-v1","interpreter":interpreter});
    let commands = json!({"run": script("runtime/run.py", "python3-v1"), "lint": script("runtime/lint.sh", "sh-v1"),
        "flood": script("runtime/flood.sh", "sh-v1"), "gocli": {"type":"build","driver":"go-v1","source_dir":"src/cmd"}});
    let worker = json!({"schema_version":8,"name":"worker","capabilities":{"network":["*"],"exec":["*"],"env_read":["ALLOWED_VAR"]},
        "runtime_roots":["runtime"],"build_roots":["src"],"commands":commands});
    let other = |name: &str| json!({"schema_version":8,"name":name,"capabilities":{"exec":["*"]},"runtime_roots":["runtime"],"commands":{"run":script("runtime/run.sh", "sh-v1")}}).to_string();
    let root = json!({"schema_version":5,"name":"starter","version":"1.0.0","context":{"modules":[{"path":"ROOT.md"}]},"requires":{"skills":{
        "worker":{"directory":"skills/worker","mode":"runtime"},"narrow":{"directory":"skills/narrow","mode":"runtime"},"inert":{"directory":"skills/inert"}}}});
    let run_py = "import os,sys\nprint(os.environ.get('ALLOWED_VAR'), os.environ.get('AMBIENT_SECRET', 'hidden'), os.environ.get('PLANTED_SECRET', 'hidden'), sys.argv[1:], end='')\n";
    let lint = r#"printf '%s|%s|%s' "$ALLOWED_VAR" "${AMBIENT_SECRET-hidden}" "$1""#;
    e.commit(&[
        ("agent-context.json", root.to_string(), 0o644), ("ROOT.md", "Root chapter.\n".into(), 0o644),
        ("skills/worker/SKILL.md", md("worker"), 0o644), ("skills/worker/agent-skill.json", worker.to_string(), 0o644),
        ("skills/worker/runtime/run.py", run_py.into(), 0o644), ("skills/worker/runtime/lint.sh", lint.into(), 0o644),
        ("skills/worker/runtime/flood.sh", "head -c 64 /dev/zero | tr '\\000' x\n".into(), 0o644),
        ("skills/worker/src/cmd/main.go", "package main\n".into(), 0o644),
        ("skills/narrow/SKILL.md", md("narrow"), 0o644), ("skills/narrow/agent-skill.json", other("narrow"), 0o644),
        ("skills/narrow/runtime/run.sh", "echo narrow\n".into(), 0o644),
        ("skills/inert/SKILL.md", md("inert"), 0o644), ("skills/inert/agent-skill.json", other("inert"), 0o644),
        ("skills/inert/runtime/run.sh", "echo inert\n".into(), 0o644),
    ])
}
// Claim (HW-CORE-011, HW-SKILL-005, HW-PROV-010..012, CONF-014-05): `skill exec` names only an
// installed command (`--verified` is gone). Unconfigured, `provider check` refuses 1284 and `doctor`
// stays healthy-inert. Install admission needs the live handshake and each command's advertised
// mode, so the builtin refuses the `go-v1` consumer (1284) and a go-advertising mock admits it. Under
// the builtin with pins, the signed lock's python3-v1 and sh-v1 commands run from the locked commit
// with only allowlisted env and `"; touch pwn"` as literal argv; the locked declaration refuses
// `go-v1` (1284), undeclared network (1289) and an overflow (1290, zero bytes leaked); a `mode: full`
// consumer grants nothing (1284); a missing or non-executable pin is `invalid_provider_executable`;
// and with the signer revoked in the live config the same command refuses 771.
#[test]
fn skill_exec_runs_only_locked_signed_runtime_commands() -> Result {
    let e = E2e::new()?;
    seed_runtime(&e)?;
    let go_caps = r#"{"protocol":"skill-runtime/v1","provider":"mock","policies":["script-worker-v1"],"drivers":["go-v1"],"interpreters":["sh-v1"],"enforces":[],"attests":{"env_clear":true,"cwd_confined":true,"argv_only":true},"limits":{"max_timeout_seconds":300,"max_output_bytes":131072}}"#;
    for (name, body) in [
        ("mock-runtime", r#"[ "$1" = drift ] && printf '%s' '{"protocol":"runtime-provider/v1","report":{"checked_at":"2026-12-05T00:00:00Z","healthy":true,"error_count":0,"warn_count":0,"harnesses":[]}}'"#.to_owned()),
        ("mock-session", r#"printf '%s' '{"ok":true}'"#.to_owned()),
        ("mock-go", format!("printf '%s' '{go_caps}'")),
    ] {
        fs::write(e.root.join(name), format!("#!/bin/sh\n{body}\n"))?;
        fs::set_permissions(e.root.join(name), fs::Permissions::from_mode(0o700))?;
    }
    e.config(json!({}))?;
    let doctor = e.ok(&["doctor"])?;
    assert_eq!((doctor.get("ok"), doctor.get("skill_runtime")), (Some(&json!(true)), Some(&json!({"configured":false,"mode":"inert"}))));
    refused(e.cmd(&["provider", "check", "skill_runtime"]).output()?, "unsupported_executable_skill", 1284)?;
    let pins = json!({"sh-v1": fs::canonicalize("/bin/sh")?, "python3-v1": fs::canonicalize("/usr/bin/python3")?});
    let runner = json!({"executable": SKILL_RUNNER, "timeout_seconds": 10, "env": {"PLANTED_SECRET": "planted"}});
    e.config(json!({"/providers/skill_runtime": runner, "/script_interpreters": pins}))?;
    let repo = e.root.join("repo");
    let install = ["profile", "install", repo.to_str().ok_or("utf8")?, "--name", "starter", "--ref", "refs/heads/main"];
    let err = refused(e.cmd(&install).output()?, "unsupported_executable_skill", 1284)?;
    assert!(err.pointer("/error/detail").and_then(Value::as_str).is_some_and(|d| d.contains("'gocli'")), "{err}");
    e.config(json!({"/providers/skill_runtime": {"executable": e.root.join("mock-go")}, "/script_interpreters": pins}))?;
    e.ok(&install)?;
    e.config(json!({"/providers/skill_runtime": runner, "/script_interpreters": pins}))?;
    let caps = e.ok(&["provider", "check", "skill_runtime"])?;
    assert_eq!((caps.get("protocol"), caps.get("enforces")), (Some(&json!("skill-runtime/v1")), Some(&json!(["env_read", "secrets"]))));
    let doctor = e.ok(&["doctor"])?;
    assert_eq!((doctor.get("ok"), doctor.pointer("/skill_runtime/capabilities")), (Some(&json!(true)), Some(&caps)));
    let argv = ["--env", "ALLOWED_VAR=visible", "--", "; touch pwn"];
    for (command, expected) in [("run", "visible hidden hidden ['; touch pwn']"), ("lint", "visible|hidden|; touch pwn")] {
        let out = e.exec("worker", command, &argv)?;
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let reply: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!((reply.pointer("/exec/stdout"), reply.pointer("/exec/exit_code")), (Some(&json!(expected)), Some(&json!(0))));
        assert!(!e.root.join("project/pwn").exists());
    }
    // P0-4: a revocation added after install stops execution — the skill by its selected or
    // whole-tree hash, or its granting consumer by source — where the same command just ran.
    let meta = read_json(&e.root.join("home/.curator/profiles/starter/metadata.json"))?;
    let selected = meta.pointer("/stores/skill:worker").and_then(Value::as_str).ok_or("worker store")?.to_owned();
    let worker_dir = e.root.join("repo/skills/worker");
    let mut listed = Vec::new();
    files(&worker_dir, &worker_dir, &mut listed)?;
    let tree = listed.iter().map(|(path, _)| Ok((path.clone(), fs::read(worker_dir.join(path))?))).collect::<Result<BTreeMap<_, _>>>()?;
    let whole = curator_wire::json_ccj::tree_hash(&tree, 2)?;
    assert_ne!(whole, format!("sha256:{selected}"));
    for entry in [format!("sha256:{selected}"), whole, "source:local.invalid/*/repo".to_owned()] {
        e.config(json!({"/providers/skill_runtime": runner, "/script_interpreters": pins, "/audit": {"revocations": [entry]}}))?;
        failed(e.exec("worker", "lint", &argv)?, 4, "package_revoked")?;
    }
    e.config(json!({"/providers/skill_runtime": runner, "/script_interpreters": pins}))?;
    let verified = e.cmd(&["skill", "exec", "--skill", "worker", "--command", "run", "--verified"]).output()?;
    assert!(String::from_utf8_lossy(&verified.stderr).contains("unknown flag '--verified'"));
    refused(e.exec("worker", "gocli", &[])?, "unsupported_executable_skill", 1284)?;
    refused(e.exec("narrow", "run", &[])?, "skill_capability_denied", 1289)?;
    let flood = e.exec("worker", "flood", &["--max-output", "16"])?;
    assert!(!String::from_utf8_lossy(&flood.stderr).contains("xxxx"));
    refused(flood, "skill_exec_bounds_exceeded", 1290)?;
    refused(e.exec("inert", "run", &[])?, "unsupported_executable_skill", 1284)?;
    fs::write(e.root.join("plain"), "not executable")?;
    let sh = fs::canonicalize("/bin/sh")?;
    for partial in [json!({"sh-v1": sh}), json!({"sh-v1": sh, "python3-v1": e.root.join("plain")})] {
        e.config(json!({"/providers/skill_runtime": runner, "/script_interpreters": partial}))?;
        refused(e.exec("worker", "run", &argv)?, "invalid_provider_executable", 0x0204)?;
    }
    e.config(json!({"/providers/skill_runtime": runner, "/script_interpreters": pins, "/environments/source_signers": {}}))?;
    refused(e.exec("worker", "lint", &argv)?, "signer_not_authorized", 771)?;
    // Permissive posture with optional signers still requires a verified signature for execution.
    e.config(json!({"/providers/skill_runtime": runner, "/script_interpreters": pins, "/security_posture": "permissive", "/environments/require_source_signers": false, "/environments/source_signers": {}}))?;
    refused(e.exec("worker", "lint", &argv)?, "signer_not_authorized", 771)?;
    // Forging a validly hashed store under metadata.stores cannot escalate an inert skill to runtime.
    let meta_path = e.root.join("home/.curator/profiles/starter/metadata.json");
    let mut meta: Value = serde_json::from_slice(&fs::read(&meta_path)?)?;
    let forged = json!({"schema_version":5,"name":"starter","version":"1.0.0","context":{"modules":[{"path":"ROOT.md"}]},"requires":{"skills":{"inert":{"directory":"skills/inert","mode":"runtime"}}}}).to_string();
    let fake_hash = curator_wire::json_ccj::tree_hash(&std::collections::BTreeMap::from([("agent-context.json".into(), forged.as_bytes().to_vec())]), 2)?;
    let fake_key = fake_hash.strip_prefix("sha256:").ok_or("prefix")?;
    let fake_dir = e.root.join("home/.curator/store").join(fake_key);
    fs::create_dir_all(&fake_dir)?;
    fs::write(fake_dir.join("agent-context.json"), forged)?;
    meta.pointer_mut("/stores").and_then(Value::as_object_mut).ok_or("stores")?.insert("context:starter".into(), json!(fake_key));
    fs::write(&meta_path, serde_json::to_vec(&meta)?)?;
    e.config(json!({"/providers/skill_runtime": runner, "/script_interpreters": pins}))?;
    refused(e.exec("inert", "run", &[])?, "unsupported_executable_skill", 1284)?;
    Ok(())
}

// ---- SPEC-024 parity (P0/P1/P2) over the compiled CLI ----------------------------------------

/// A failure exits `exit` with nothing on stdout and the closed `code` on stderr; returns the detail.
fn failed(out: Output, exit: i32, code: &str) -> Result<String> {
    assert_eq!((out.status.code(), out.stdout.is_empty()), (Some(exit), true), "{}", String::from_utf8_lossy(&out.stderr));
    let err: Value = serde_json::from_slice(&out.stderr)?;
    assert_eq!(err.pointer("/error/code"), Some(&json!(code)), "{err}");
    Ok(err.pointer("/error/detail").and_then(Value::as_str).unwrap_or_default().to_owned())
}
fn put(path: &Path, body: &str) -> Result {
    fs::create_dir_all(path.parent().ok_or("parent")?)?;
    Ok(fs::write(path, body)?)
}
fn read_json(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
fn ctx(name: &str, modules: Value, requires: Value) -> String {
    json!({"schema_version":2,"name":name,"version":"1.0.0","context":{"modules":modules},"requires":requires}).to_string()
}
fn env_dir(e: &E2e, profile: &str) -> PathBuf {
    e.root.join("home/.curator/environments").join(profile)
}
fn install(e: &E2e, name: &str, extra: &[&str]) -> Result<Output> {
    let repo = e.root.join("repo");
    let base = ["profile", "install", repo.to_str().ok_or("utf8")?, "--name", name];
    Ok(e.cmd(&[&base[..], extra].concat()).output()?)
}
fn compose(e: &E2e, name: &str, harness: &str) -> Result<String> {
    Ok(e.ok(&["profile", "compose", name, "--harness", harness])?.as_str().ok_or("document")?.to_owned())
}
/// `(environment, state)` of every `mcp` row in a CLI reply.
fn states(reply: &Value, key: &str) -> Vec<(String, String)> {
    let rows = reply.get(key).and_then(Value::as_array).into_iter().flatten();
    rows.map(|r| [r.get("environment"), r.get("state")].map(|v| v.and_then(Value::as_str).unwrap_or_default().to_owned()).into()).collect()
}

// Claim (P0-1, P1-9, P2): with native files under the isolated `$HOME`, `profile install` links
// (never copies) the Antigravity token from the built-in `.gemini` dir, the four Kimi files and the
// Codex `auth.json`; seeds Codex `config.toml` once (Seed C: native `[mcp_servers]`/`[projects]`
// stripped, marker v7) and Claude `.claude.json`; every other marker is v3, never v4. Tool edits to
// both seeds survive `sync`, a `--dry-run` sync changes no live lock, `env resolve` prints the
// selector plus the forced Antigravity token storage as `shell`/`env` lines, and `profile remove`
// drops the managed links but never the native files. Limit: Claude has no macOS link by design.
#[test]
fn native_credentials_link_and_seeds_provision_once() -> Result {
    let e = E2e::new()?;
    seed(&e, "context")?;
    e.config(json!({}))?;
    let native = e.root.join("home");
    let links = [
        ("antigravity", "antigravity-cli/antigravity-oauth-token", ".gemini/antigravity-cli/antigravity-oauth-token"),
        ("codex_cli", "auth.json", ".codex/auth.json"),
        ("kimi_code", "credentials", ".kimi-code/credentials"),
        ("kimi_code", "config.toml", ".kimi-code/config.toml"),
        ("kimi_code", "region", ".kimi-code/region"),
        ("kimi_code", "device_id", ".kimi-code/device_id"),
    ];
    for (_, _, target) in links {
        put(&native.join(target), target)?;
    }
    let codex_native = "model = \"m1\"\n\n[mcp_servers.native]\ncommand = \"native-mcp\"\n\n[projects.\"/w\"]\ntrust_level = \"trusted\"\n";
    put(&native.join(".codex/config.toml"), codex_native)?;
    let installed = e.ok(&["profile", "install", e.root.join("repo").to_str().ok_or("utf8")?, "--name", "starter"])?;
    let env = env_dir(&e, "starter");
    let linked = || -> Result {
        for (h, rel, target) in links {
            let path = env.join(h).join(rel);
            assert!(fs::symlink_metadata(&path)?.file_type().is_symlink(), "{h}/{rel}");
            assert_eq!(fs::read_link(&path)?, native.join(target));
        }
        Ok(())
    };
    linked()?;
    let codex = fs::read_to_string(env.join("codex_cli/config.toml"))?;
    assert!(codex.starts_with("model = \"m1\"\n") && !codex.contains("mcp_servers") && !codex.contains("projects"), "{codex}");
    for h in HARNESSES {
        let marker = read_json(&env.join(h).join(".agent-environment.json"))?;
        assert_eq!(marker.get("version"), Some(&json!(if h == "codex_cli" { 7 } else { 3 })), "{h}");
    }
    let codex_marker = read_json(&env.join("codex_cli/.agent-environment.json"))?;
    assert_eq!(codex_marker.get("codex_seed_record"), Some(&json!({"revision":"C","native_mcp_servers":["native"]})));
    let agy_marker = read_json(&env.join("antigravity/.agent-environment.json"))?;
    assert_eq!(agy_marker.pointer("/passthrough/0/path"), Some(&json!("antigravity-cli/antigravity-oauth-token")));
    let mut claude = read_json(&env.join("claude_code/.claude.json"))?;
    assert_eq!(claude.get("hasCompletedOnboarding"), Some(&json!(true)));
    let versions = e.ok(&["env", "status", "--profile", "starter"])?;
    let homes = versions.get("homes").and_then(Value::as_array).ok_or("homes")?;
    assert!(homes.iter().all(|h| h.get("marker_version") != Some(&json!(4))) && homes.len() == 5);
    fs::write(env.join("codex_cli/config.toml"), format!("{codex}approval = \"never\"\n"))?;
    claude.as_object_mut().ok_or("claude")?.insert("toolOwned".into(), json!(1));
    fs::write(env.join("claude_code/.claude.json"), serde_json::to_vec(&claude)?)?;
    e.commit(&[("ROOT.md", "Root chapter, revised.\n".into(), 0o644)])?;
    let dry = e.ok(&["--dry-run", "profile", "sync", "starter"])?;
    assert_eq!(dry.get("dry_run"), Some(&json!(true)));
    assert_ne!(dry.get("lock_sha256"), installed.get("lock_sha256"));
    assert_eq!(e.ok(&["profile", "status", "starter"])?.get("lock_sha256"), installed.get("lock_sha256"));
    let synced = e.ok(&["profile", "sync", "starter"])?;
    assert_eq!(synced.get("lock_sha256"), dry.get("lock_sha256"));
    assert!(fs::read_to_string(env.join("codex_cli/config.toml"))?.ends_with("approval = \"never\"\n"));
    assert_eq!(read_json(&env.join("claude_code/.claude.json"))?.get("toolOwned"), Some(&json!(1)));
    linked()?;
    let resolve = |format: &str| -> Result<Vec<String>> {
        let out = e.cmd(&["env", "resolve", "--profile", "starter", "--harness", "antigravity", "--format", format]).output()?;
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        Ok(String::from_utf8(out.stdout)?.lines().map(str::to_owned).collect())
    };
    let home = env.join("antigravity");
    let home = home.to_str().ok_or("utf8")?;
    // Default shared `native` credential store omits `AGY_CLI_FORCE_FILE_TOKEN_STORAGE`.
    assert_eq!(resolve("shell")?, [format!("export ANTIGRAVITY_HOME='{home}'")]);
    assert_eq!(resolve("env")?, [format!("ANTIGRAVITY_HOME={home}")]);
    // Explicit `file` credential store emits `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true`.
    e.ok(&["env", "config", "set", "credential_store.*.antigravity", "file"])?;
    let shell = ["export AGY_CLI_FORCE_FILE_TOKEN_STORAGE='true'".to_owned(), format!("export ANTIGRAVITY_HOME='{home}'")];
    assert_eq!(resolve("shell")?, shell);
    assert_eq!(resolve("env")?, ["AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true".to_owned(), format!("ANTIGRAVITY_HOME={home}")]);
    // Explicit `keychain` credential store MUST NEVER emit `AGY_CLI_FORCE_FILE_TOKEN_STORAGE`.
    e.ok(&["env", "config", "set", "credential_store.*.antigravity", "keychain"])?;
    assert_eq!(resolve("shell")?, [format!("export ANTIGRAVITY_HOME='{home}'")]);
    assert_eq!(resolve("env")?, [format!("ANTIGRAVITY_HOME={home}")]);
    let json_reply = e.ok(&["env", "resolve", "--profile", "starter", "--harness", "codex_cli", "--format", "json"])?;
    assert_eq!(json_reply.get("env"), Some(&json!({"CODEX_HOME": env.join("codex_cli")})));
    failed(e.cmd(&["env", "resolve", "--profile", "starter", "--harness", "antigravity", "--format", "yaml"]).output()?, 2, "invalid_knob_value")?;
    e.ok(&["profile", "remove", "starter", "--confirm"])?;
    for (h, rel, target) in links {
        assert!(fs::symlink_metadata(env.join(h).join(rel)).is_err(), "{h}/{rel}");
        assert_eq!(fs::read_to_string(native.join(target))?, target);
    }
    assert_eq!(fs::read_to_string(native.join(".codex/config.toml"))?, codex_native);
    Ok(())
}

// Claim (P0-2): install renders one E2 document per harness: an `environments` selector reaches
// only the named harnesses, each member with applicable modules opens with its `## Context: <name>
// <version>` ChapterPart, `class: system` bytes never reach a document, and every live context file
// equals `profile compose --harness`. A transitive (non-direct) system module refuses
// `hardened_floor_violation` under the hardened default before anything is published, while
// `transitive_system_modules: "drop"` installs and reports it in `warnings`; a CRLF module refuses.
#[test]
fn per_harness_documents_and_transitive_system_modules() -> Result {
    let e = E2e::new()?;
    let modules = json!([{"path":"ROOT.md"},{"path":"CLAUDE_ONLY.md","environments":["claude_code"]},{"path":"CODEX_ONLY.md","environments":["codex_cli","kimi_code"]}]);
    e.commit(&[
        ("agent-context.json", ctx("starter", modules, json!({"contexts":{"child":{"directory":"ctx/child"}}})), 0o644),
        ("ROOT.md", "Root chapter.\n".into(), 0o644),
        ("CLAUDE_ONLY.md", "Claude only.\n".into(), 0o644),
        ("CODEX_ONLY.md", "Codex only.\n".into(), 0o644),
        ("ctx/child/agent-context.json", ctx("child", json!([{"path":"CHILD.md"}]), json!({"contexts":{"deep":{"directory":"ctx/deep"}}})), 0o644),
        ("ctx/child/CHILD.md", "Child chapter.\n".into(), 0o644),
        ("ctx/deep/agent-context.json", ctx("deep", json!([{"path":"DEEP.md"},{"path":"SYS.md","class":"system"}]), json!({})), 0o644),
        ("ctx/deep/DEEP.md", "Deep chapter.\n".into(), 0o644),
        ("ctx/deep/SYS.md", "System rule.\n".into(), 0o644),
    ])?;
    e.config(json!({}))?;
    let detail = failed(install(&e, "starter", &[])?, 4, "hardened_floor_violation")?;
    assert!(detail.starts_with("context_system_module_transitive: transitive package 'deep' declares system module 'SYS.md'"), "{detail}");
    assert!(!e.root.join("home/.curator/profiles/starter").exists() && !env_dir(&e, "starter").exists());
    e.config(json!({"/environments/transitive_system_modules": "drop"}))?;
    let installed = e.ok(&["profile", "install", e.root.join("repo").to_str().ok_or("utf8")?, "--name", "starter"])?;
    assert_eq!(installed.get("warnings"), Some(&json!(["context_system_module_dropped: deep SYS.md"])));
    for h in CATALOG {
        let doc = compose(&e, "starter", h.canonical())?;
        assert_eq!(doc, fs::read_to_string(env_dir(&e, "starter").join(h.canonical()).join(harness_env_spec(h).context_path))?);
        for (name, body) in [("starter", "Root chapter."), ("child", "Child chapter."), ("deep", "Deep chapter.")] {
            assert!(doc.contains(&format!("---\n\n## Context: {name} 1.0.0\n\n{body}\n")), "{}: {doc}", h.canonical());
        }
        assert_eq!(doc.contains("Claude only."), h.canonical() == "claude_code");
        assert_eq!(doc.contains("Codex only."), ["codex_cli", "kimi_code"].contains(&h.canonical()));
        assert!(!doc.contains("System rule."));
    }
    e.commit(&[("ctx/child/CHILD.md", "Child chapter.\r\n".into(), 0o644)])?;
    let detail = failed(e.cmd(&["profile", "sync", "starter"]).output()?, 4, "invalid_knob_value")?;
    assert!(detail.contains("'CHILD.md' must be UTF-8, LF-only"), "{detail}");
    assert!(compose(&e, "starter", "claude_code")?.contains("Child chapter.\n"));
    Ok(())
}

// Claim (P0-3, P0-4, P1-3, P1-4): a PGP-armored commit refuses `unsupported_signature_format`
// (Close, exit 3) under hardened signer policy while the SSH-signed head installs (control).
// Unwired knobs (`audit_registries`, non-empty `projects`, `audit.source_policy`) fail closed with
// exit 2; a `source:` revocation glob over the source refuses `package_revoked` (exit 4) and a
// non-matching glob admits. An empty `allowed_sources` refuses `source_not_allowed` under hardened
// and admits under permissive. Without signers, a permissive local directory installs as an
// unsigned path member pinned by `state_sha256` only after full source admission: an explicit
// `require_source_signers: true` refuses `source_signers_missing` and an allowlist without its
// identity `source_not_allowed`. `env resolve` re-admits the installed member, so the same profile
// resolves under permissive and refuses `hardened_floor_violation` once the config is hardened;
// hardened refuses a new install of it `hardened_floor_violation`.
// Limit: the permissive pass of an unparsed PGP signature needs no signer authority, which the CLI
// always enforces for local Git sources, so that half is covered in `profile_homes`.
#[test]
fn trust_knob_allowlist_and_path_policies_fail_closed() -> Result {
    let e = E2e::new()?;
    seed(&e, "context")?;
    let tree = e.git(&["rev-parse", "HEAD^{tree}"])?;
    let head = e.git(&["rev-parse", "HEAD"])?;
    let unsigned = e.git(&["commit-tree", &tree, "-p", &head, "-m", "web merge"])?;
    let armor = "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n iQEzBAABCAAdFiEE\n -----END PGP SIGNATURE-----\n\n";
    let raw = e.git(&["cat-file", "commit", &unsigned])?.replacen("\n\n", armor, 1) + "\n";
    fs::write(e.root.join("pgp-object"), raw)?;
    let object = e.git(&["hash-object", "-w", "-t", "commit", e.root.join("pgp-object").to_str().ok_or("utf8")?])?;
    e.git(&["update-ref", "refs/heads/pgp", &object])?;
    e.config(json!({}))?;
    failed(install(&e, "pgp", &["--ref", "refs/heads/pgp"])?, 3, "unsupported_signature_format")?;
    assert!(!e.root.join("home/.curator/profiles/pgp").exists());
    assert!(install(&e, "signed", &["--ref", "refs/heads/main"])?.status.success());
    for knob in [json!({"/audit_registries": ["https://registry.example.invalid"]}), json!({"/projects": {"demo": {}}}), json!({"/audit": {"source_policy": {"mode": "strict"}}})] {
        e.config(knob.clone())?;
        failed(e.cmd(&["env", "status"]).output()?, 2, "invalid_knob_value")?;
        assert!(!install(&e, "knob", &[])?.status.success(), "{knob}");
    }
    e.config(json!({"/audit": {"revocations": ["source:local.invalid/*/repo"]}}))?;
    let detail = failed(install(&e, "revoked", &[])?, 4, "package_revoked")?;
    assert_eq!(detail, "context package 'starter' is revoked by audit.revocations");
    e.config(json!({"/audit": {"revocations": ["source:example.invalid/*"]}}))?;
    assert!(install(&e, "kept", &[])?.status.success());
    e.config(json!({"/allowed_sources": []}))?;
    failed(install(&e, "open", &[])?, 4, "source_not_allowed")?;
    e.config(json!({"/allowed_sources": ["example.invalid"]}))?;
    failed(install(&e, "open", &[])?, 4, "source_not_allowed")?;
    e.config(json!({"/allowed_sources": [], "/security_posture": "permissive"}))?;
    assert!(install(&e, "open", &[])?.status.success());
    let plain = e.root.join("plain");
    let manifest = ctx("plain", json!([{"path":"PLAIN.md"}]), json!({}));
    put(&plain.join("agent-context.json"), &manifest)?;
    put(&plain.join("PLAIN.md"), "Plain chapter.\n")?;
    let path = plain.to_str().ok_or("utf8")?;
    e.config(json!({"/security_posture": "permissive", "/environments/source_signers": {}}))?;
    failed(e.cmd(&["profile", "install", path, "--name", "plain"]).output()?, 4, "source_signers_missing")?;
    let permissive = json!({"/security_posture": "permissive", "/environments/source_signers": {}, "/environments/require_source_signers": false});
    let mut narrowed = permissive.clone();
    narrowed.as_object_mut().ok_or("config")?.insert("/allowed_sources".into(), json!(["github.com/example"]));
    e.config(narrowed)?;
    failed(e.cmd(&["profile", "install", path, "--name", "plain"]).output()?, 4, "source_not_allowed")?;
    assert!(!e.root.join("home/.curator/profiles/plain").exists());
    e.config(permissive)?;
    e.ok(&["profile", "install", path, "--name", "plain"])?;
    let lock = read_json(&e.root.join("home/.curator/profiles/plain/lock.json"))?;
    let member = lock.pointer("/members/0").ok_or("member")?;
    let state = curator_wire::json_ccj::tree_hash(&BTreeMap::from([("PLAIN.md".into(), b"Plain chapter.\n".to_vec()), ("agent-context.json".into(), manifest.into_bytes())]), 2)?;
    assert_eq!(member.get("state_sha256").and_then(Value::as_str).map(|s| format!("sha256:{s}")), Some(state));
    assert!(member.get("commit").and_then(Value::as_str).is_none_or(str::is_empty));
    assert!(compose(&e, "plain", "claude_code")?.contains("Plain chapter.\n"));
    let resolve = || e.cmd(&["env", "resolve", "--profile", "plain", "--harness", "codex_cli"]).output();
    assert!(resolve()?.status.success());
    e.config(json!({"/environments/source_signers": {}}))?;
    let detail = failed(resolve()?, 4, "hardened_floor_violation")?;
    assert!(detail.starts_with("installed context package 'plain' is an unsigned path package"), "{detail}");
    failed(e.cmd(&["profile", "install", path, "--name", "hardened-plain"]).output()?, 4, "hardened_floor_violation")?;
    Ok(())
}

/// Root requiring the `tools` stdio MCP package whose server passes `env_names`.
fn seed_mcp(e: &E2e, env_names: &[&str]) -> Result {
    let root = json!({"schema_version":2,"name":"starter","version":"1.0.0","context":{"modules":[{"path":"ROOT.md"}]},"requires":{"mcp":{"tools":{"directory":"mcp/tools"}}}});
    let server = json!({"schema_version":1,"name":"tools","version":"1.0.0","server":{"transport":"stdio","command":"tools-mcp","args":["--stdio"],"env_names":env_names}});
    e.commit(&[("agent-context.json", root.to_string(), 0o644), ("ROOT.md", "Root chapter.\n".into(), 0o644), ("mcp/tools/agent-mcp.json", server.to_string(), 0o644)])
}
// Claim (P1-1): an allowlisted stdio `requires.mcp` server is written by the built-in native
// writers into all four managed homes during install, with one `0o600` ownership record per home
// in the same publication. `profile mcp status` reports `unchanged`; a deleted native file is
// `missing`, a hand-edited entry `drift`; `repair --dry-run` only plans (`would:repaired`), and
// `repair --env` restores that harness alone while drift is never clobbered. Hardened without an
// allowlist refuses, and S4 refuses `LD_PRELOAD`, `NPM_CONFIG_USERCONFIG`, `npm_config_registry`
// and `GEMINI_API_KEY` even when passable; each refused install publishes nothing.
#[test]
fn requires_mcp_native_writers_status_repair_and_s4() -> Result {
    let e = E2e::new()?;
    seed_mcp(&e, &["TOOLS_TOKEN"])?;
    e.config(json!({"/environments/passable_env_names": ["TOOLS_TOKEN"]}))?;
    let detail = failed(install(&e, "starter", &[])?, 4, "mcp_contribution_policy_refused")?;
    assert!(detail.contains("non-empty environments.mcp_package_allowlist"), "{detail}");
    e.config(json!({"/environments/mcp_package_allowlist": ["local.invalid"], "/environments/passable_env_names": ["TOOLS_TOKEN"]}))?;
    let installed = e.ok(&["profile", "install", e.root.join("repo").to_str().ok_or("utf8")?, "--name", "starter"])?;
    let all = |state: &str| HARNESSES.map(|h| (h.to_owned(), if h == "pi" { "unqualified".to_owned() } else { state.to_owned() })).to_vec();
    assert_eq!(states(&installed, "mcp"), all("added"));
    let env = env_dir(&e, "starter");
    let native = |h: curator_core::Harness| env.join(h.canonical()).join(harness_env_spec(h).mcp_path);
    for h in CATALOG.into_iter().filter(|h| !harness_env_spec(*h).mcp_path.is_empty()) {
        assert!(fs::read_to_string(native(h))?.contains("tools-mcp"), "{}", h.canonical());
    }
    let mut owners = Vec::new();
    files(&e.root.join("home/.curator/mcp-native-v1/ownership"), &e.root.join("home"), &mut owners)?;
    assert_eq!((owners.len(), owners.iter().all(|(_, mode)| *mode == 0o600)), (4, true), "{owners:?}");
    let status = || e.ok(&["profile", "mcp", "status", "starter"]);
    assert_eq!(states(&status()?, "rows"), all("unchanged"));
    let [_, claude, _, kimi, _] = CATALOG;
    fs::remove_file(native(claude))?;
    let edited = fs::read_to_string(native(kimi))?.replace("--stdio", "--edited");
    fs::write(native(kimi), &edited)?;
    let expected = |claude_state: &str| vec![("antigravity".into(), "unchanged".into()), ("claude_code".into(), claude_state.into()), ("codex_cli".into(), "unchanged".into()), ("kimi_code".into(), "drift".into()), ("pi".into(), "unqualified".into())];
    assert_eq!(states(&status()?, "rows"), expected("missing"));
    let dry = e.ok(&["profile", "mcp", "repair", "starter", "--dry-run"])?;
    assert_eq!((states(&dry, "rows"), dry.get("published")), (expected("would:repaired"), Some(&json!(false))));
    assert!(!native(claude).exists());
    let repaired = e.ok(&["profile", "mcp", "repair", "starter", "--env", "claude_code"])?;
    assert_eq!((states(&repaired, "rows"), repaired.get("published")), (vec![("claude_code".into(), "repaired".into())], Some(&json!(true))));
    assert_eq!(states(&status()?, "rows"), expected("unchanged"));
    assert_eq!(fs::read_to_string(native(kimi))?, edited);
    failed(e.cmd(&["profile", "mcp", "rebuild", "starter"]).output()?, 2, "invalid_knob_value")?;
    for name in ["LD_PRELOAD", "NPM_CONFIG_USERCONFIG", "npm_config_registry", "GEMINI_API_KEY", "PI_CODING_AGENT_DIR", "pi_coding_agent_dir"] {
        seed_mcp(&e, &[name])?;
        e.config(json!({"/environments/mcp_package_allowlist": ["local.invalid"], "/environments/passable_env_names": [name]}))?;
        let detail = failed(install(&e, "s4", &[])?, 4, "mcp_contribution_policy_refused")?;
        assert_eq!(detail, format!("S4 forbidden MCP environment name {name}"));
        assert!(!e.root.join("home/.curator/profiles/s4").exists() && !env_dir(&e, "s4").exists());
    }
    Ok(())
}

// Claim (P1-2, P2): `--range "^1.0.0"` pins the highest matching tag (v1.2.0, not v2.0.0) and no
// selector means `range:latest` (v2.0.0); an unsatisfiable range refuses `range_conflict` (exit 4),
// an empty one or two selectors are usage errors (exit 2), and a missing ref is a sanitized Git
// failure (`evidence_unavailable`, exit 3, never 2). `status --check` exits 1 on drift while the
// same view without `--check` exits 0 with `"ok": false`; clean homes pass `--check` (control).
#[test]
fn semver_ranges_git_failures_and_status_check() -> Result {
    let e = E2e::new()?;
    for (tag, body) in [("v1.0.0", "One zero."), ("v1.2.0", "One two."), ("v2.0.0", "Two zero.")] {
        e.commit(&[("agent-context.json", ctx("starter", json!([{"path":"ROOT.md"}]), json!({})), 0o644), ("ROOT.md", format!("{body}\n"), 0o644)])?;
        e.git(&["tag", "-s", tag, "-m", tag])?;
    }
    e.config(json!({}))?;
    assert!(install(&e, "pinned", &["--range", "^1.0.0"])?.status.success());
    assert!(compose(&e, "pinned", "codex_cli")?.contains("One two.\n"));
    assert!(install(&e, "latest", &[])?.status.success());
    assert!(compose(&e, "latest", "codex_cli")?.contains("Two zero.\n"));
    let detail = failed(install(&e, "none", &["--range", "^3.0.0"])?, 4, "invalid_knob_value")?;
    assert!(detail.starts_with("range_conflict: no version tag satisfies '^3.0.0'"), "{detail}");
    failed(install(&e, "none", &["--range", ""])?, 2, "invalid_knob_value")?;
    failed(install(&e, "none", &["--range", "^1.0.0", "--tag", "v1.0.0"])?, 2, "duplicate_argument")?;
    let detail = failed(install(&e, "none", &["--ref", "refs/heads/absent"])?, 3, "evidence_unavailable")?;
    assert!(detail.starts_with("git failed (exit ") && detail.chars().all(|c| matches!(c, ' '..='~')), "{detail}");
    assert!(!e.root.join("home/.curator/profiles/none").exists());
    let views: [&[&str]; 2] = [&["profile", "status", "latest"], &["env", "status", "--profile", "latest"]];
    for view in views {
        assert_eq!(e.ok(&[view, &["--check"]].concat())?.get("ok"), Some(&json!(true)));
    }
    let codex = env_dir(&e, "latest").join("codex_cli").join(harness_env_spec(curator_core::Harness::CodexCli).context_path);
    fs::write(&codex, "tampered\n")?;
    for view in views {
        let checked = e.cmd(&[view, &["--check"]].concat()).output()?;
        assert_eq!(checked.status.code(), Some(1), "{view:?}");
        assert_eq!(serde_json::from_slice::<Value>(&checked.stdout)?.get("ok"), Some(&json!(false)));
        assert_eq!(e.ok(view)?.get("ok"), Some(&json!(false)));
    }
    Ok(())
}

// Claim (P1-5, P1-10, P2): root `weights` naming a non-member (`weight_unknown`) or restating a
// root edge weight (`weights_duplicate`), and two requirers giving one member different weights
// (`weight_conflict`), refuse `invalid_knob_value` (exit 4) before publication; the root naming
// that member settles the conflict (control). A skill with a non-empty `dependencies.skills`
// refuses `unsupported_skill_dependency`; an empty map installs, and so does the legacy empty
// manifest `commands: []`, which declares nothing (control).
#[test]
fn weights_and_skill_dependencies_refuse_explicitly() -> Result {
    let e = E2e::new()?;
    e.config(json!({}))?;
    let shared = |weight: i64| json!({"contexts":{"shared":{"directory":"ctx/shared","weight":weight}}});
    let cases = [
        (json!({"ghost": 1}), json!({"directory":"ctx/a"}), 1, Some("weight_unknown")),
        (json!({"a": 3}), json!({"directory":"ctx/a","weight":2}), 1, Some("weights_duplicate")),
        (json!({}), json!({"directory":"ctx/a"}), 2, Some("weight_conflict")),
        (json!({"shared": 5}), json!({"directory":"ctx/a"}), 2, None),
    ];
    for (weights, a, b_weight, refusal) in cases {
        let root = json!({"schema_version":2,"name":"starter","version":"1.0.0","weights":weights,"context":{"modules":[{"path":"ROOT.md"}]},
            "requires":{"contexts":{"a":a,"b":{"directory":"ctx/b"}}}});
        e.commit(&[
            ("agent-context.json", root.to_string(), 0o644), ("ROOT.md", "Root chapter.\n".into(), 0o644),
            ("ctx/a/agent-context.json", ctx("a", json!([{"path":"BODY.md"}]), shared(1)), 0o644), ("ctx/a/BODY.md", "A.\n".into(), 0o644),
            ("ctx/b/agent-context.json", ctx("b", json!([{"path":"BODY.md"}]), shared(b_weight)), 0o644), ("ctx/b/BODY.md", "B.\n".into(), 0o644),
            ("ctx/shared/agent-context.json", ctx("shared", json!([{"path":"BODY.md"}]), json!({})), 0o644), ("ctx/shared/BODY.md", "Shared.\n".into(), 0o644),
        ])?;
        let out = install(&e, "weighted", &[])?;
        match refusal {
            Some(code) => {
                let detail = failed(out, 4, "invalid_knob_value")?;
                assert!(detail.starts_with(&format!("{code}: ")), "{detail}");
                assert!(!e.root.join("home/.curator/profiles/weighted").exists());
            }
            None => assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr)),
        }
    }
    let root = json!({"schema_version":2,"name":"starter","version":"1.0.0","context":{"modules":[{"path":"ROOT.md"}]},
        "requires":{"skills":{"helper":{"directory":"skills/helper"}}}});
    let peer = json!({"peer":{"git":"https://example.com/team/peer","ref":{"kind":"tag","value":"v1.0.0"}}});
    for (deps, refused) in [(peer, true), (json!({}), false)] {
        let helper = json!({"schema_version":4,"name":"helper","capabilities":{},"commands":[],"dependencies":{"skills":deps}});
        e.commit(&[
            ("agent-context.json", root.to_string(), 0o644),
            ("skills/helper/SKILL.md", "---\nname: helper\ndescription: Helper notes\n---\n\nReference only.\n".into(), 0o644),
            ("skills/helper/agent-skill.json", helper.to_string(), 0o644),
        ])?;
        let out = install(&e, "skilled", &[])?;
        if refused {
            let detail = failed(out, 4, "unsupported_skill_dependency")?;
            assert_eq!(detail, "skill 'helper' declares dependencies.skills, which is not supported");
            assert!(!e.root.join("home/.curator/profiles/skilled").exists());
        } else {
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        }
    }
    Ok(())
}

// Claim (P0-4, P1): `env resolve` — the managed-home hand-out `launch` also goes through —
// re-admits the installed lock under the live config: a `source:` glob, or the stored content hash
// of an installed context or skill, added to `audit.revocations` after install refuses
// `package_revoked`; without it, or with an unrelated entry, the same profile resolves (controls).
#[test]
fn env_resolve_revalidates_installed_members_against_revocations() -> Result {
    let e = E2e::new()?;
    seed(&e, "context")?;
    e.config(json!({}))?;
    e.ok(&["profile", "install", e.root.join("repo").to_str().ok_or("utf8")?, "--name", "starter"])?;
    let resolve = || e.cmd(&["env", "resolve", "--profile", "starter", "--harness", "codex_cli"]).output();
    assert!(resolve()?.status.success());
    let meta = read_json(&e.root.join("home/.curator/profiles/starter/metadata.json"))?;
    let store = |key: &str| -> Result<String> { Ok(meta.pointer(&format!("/stores/{key}")).and_then(Value::as_str).ok_or("store")?.to_owned()) };
    let cases = [
        ("source:local.invalid/*/repo".to_owned(), "context package 'starter'"),
        (format!("sha256:{}", store("context:starter")?), "context package 'starter'"),
        (format!("sha256:{}", store("skill:legacy")?), "skill package 'legacy'"),
    ];
    for (entry, site) in cases {
        e.config(json!({"/audit": {"revocations": [entry]}}))?;
        assert_eq!(failed(resolve()?, 4, "package_revoked")?, format!("{site} is revoked by audit.revocations"));
    }
    e.config(json!({"/audit": {"revocations": ["source:example.invalid/*"]}}))?;
    assert!(resolve()?.status.success());
    Ok(())
}

// ---- HW-ENV-010 explicit path-scoped workspace pre-trust over the compiled CLI ----------------

/// A failed `haligward --home <tmp> [--dry-run] env resolve` of `harness` with `--workspace path`.
fn untrusted(e: &E2e, dry_run: bool, harness: &str, path: &Path) -> Result {
    let dry: &[&str] = if dry_run { &["--dry-run"] } else { &[] };
    let args = ["env", "resolve", "--profile", "starter", "--harness", harness, "--workspace", path.to_str().ok_or("utf8")?];
    failed(e.cmd(&[dry, &args[..]].concat()).output()?, 4, "path_escape_refused").map(drop)
}

// Claim (HW-ENV-010): `env resolve --workspace` on the real binary pre-trusts only the canonical
// workspace. `--dry-run` validates without touching `.claude.json` (reporting `workspace_trust` with
// `written: false` and no config) and still refuses `/`, `$HOME` and a symlink (exit 4); the real
// claude_code run writes a `0o600` seed trusting the workspace but not its sibling, reports
// `trusted_workspace` and the written config, keeps `profile status --check` at exit 0, and a
// relative spelling resolves against the cwd. A `0o644` codex `config.toml` refuses unchanged; at
// `0o600` the codex_cli `--format shell` run prints the clean
// `export CODEX_HOME=` line and appends one `[projects."<canonical>"]` table after the existing
// `config.toml` bytes; a symlink, a file, `/`, `$HOME` and `..` refuse with the config unchanged,
// a resolve without `--workspace` writes nothing and reports no `trusted_workspace`, and a
// `--dry-run run --workspace /` refuses before any provider call.
#[test]
fn env_resolve_workspace_pre_trusts_only_the_canonical_workspace() -> Result {
    let e = E2e::new()?;
    seed(&e, "context")?;
    e.config(json!({}))?;
    e.ok(&["profile", "install", e.root.join("repo").to_str().ok_or("utf8")?, "--name", "starter"])?;
    let env = env_dir(&e, "starter");
    let (ws, sibling, home) = (e.root.join("project"), e.root.join("sibling"), e.root.join("home"));
    fs::create_dir(&sibling)?;
    fs::write(e.root.join("file.txt"), "x")?;
    std::os::unix::fs::symlink(&ws, e.root.join("project-link"))?;
    let ws_text = ws.to_str().ok_or("utf8")?;
    let seed_path = env.join("claude_code/.claude.json");
    let before = fs::read(&seed_path)?;

    fs::set_permissions(&ws, fs::Permissions::from_mode(0o755))?;
    let dry = e.ok(&["--dry-run", "env", "resolve", "--profile", "starter", "--harness", "claude_code", "--workspace", ws_text])?;
    assert_eq!(dry.get("trusted_workspace"), Some(&json!(ws_text)));
    assert_eq!(dry.get("workspace_trust"), Some(&json!({"workspace": ws_text, "written": false, "config": null, "dry_run": true})));
    for bad in [PathBuf::from("/"), home.clone(), e.root.join("project-link")] {
        untrusted(&e, true, "claude_code", &bad)?;
    }
    assert_eq!(fs::read(&seed_path)?, before, "dry-run never writes");

    let reply = e.ok(&["env", "resolve", "--profile", "starter", "--harness", "claude_code", "--workspace", ws_text, "--format", "json"])?;
    assert_eq!(reply.get("trusted_workspace"), Some(&json!(ws_text)));
    assert_eq!(reply.get("workspace_trust"), Some(&json!({"workspace": ws_text, "written": true, "config": seed_path, "dry_run": false})));
    assert_eq!(reply.get("env"), Some(&json!({"CLAUDE_CONFIG_DIR": env.join("claude_code")})));
    let mode = fs::symlink_metadata(&seed_path)?.permissions().mode() & 0o777;
    let seeded = read_json(&seed_path)?;
    assert_eq!((mode, seeded.pointer("/projects")), (0o600, Some(&json!({ws_text: {"hasTrustDialogAccepted": true}}))));
    assert!(seeded.pointer("/projects").and_then(|p| p.get(sibling.to_str()?)).is_none());
    assert!(e.cmd(&["profile", "status", "starter", "--check"]).output()?.status.success(), "trust is not drift");
    let relative = e.cmd(&["env", "resolve", "--profile", "starter", "--harness", "claude_code", "--workspace", "project"]).current_dir(&e.root).output()?;
    assert!(relative.status.success(), "{}", String::from_utf8_lossy(&relative.stderr));
    assert_eq!(serde_json::from_slice::<Value>(&relative.stdout)?.get("trusted_workspace"), Some(&json!(ws_text)));

    let config = env.join("codex_cli/config.toml");
    let existing = "model = \"m1\"  # keep\n[tui]\ntheme = \"dark\"\n";
    put(&config, existing)?;
    let shell_args = ["env", "resolve", "--profile", "starter", "--harness", "codex_cli", "--workspace", ws_text, "--format", "shell"];
    let detail = failed(e.cmd(&shell_args).output()?, 4, "path_escape_refused")?;
    assert_eq!((detail.as_str(), fs::read_to_string(&config)?.as_str()), ("trust config has unsafe permissions", existing));
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
    let plain = e.ok(&["env", "resolve", "--profile", "starter", "--harness", "codex_cli"])?;
    assert!(plain.get("trusted_workspace").is_none());
    assert_eq!(fs::read_to_string(&config)?, existing, "resolve without --workspace is read-only");
    let shell = e.cmd(&shell_args).output()?;
    assert!(shell.status.success(), "{}", String::from_utf8_lossy(&shell.stderr));
    assert_eq!(String::from_utf8(shell.stdout)?, format!("export CODEX_HOME='{}'\n", env.join("codex_cli").display()));
    let trusted = format!("{existing}\n[projects.\"{ws_text}\"]\ntrust_level = \"trusted\"\n");
    assert_eq!(fs::read_to_string(&config)?, trusted);
    assert_eq!(fs::symlink_metadata(&config)?.permissions().mode() & 0o777, 0o600);
    for bad in [e.root.join("project-link"), e.root.join("file.txt"), PathBuf::from("/"), home.clone(), ws.join("../sibling")] {
        untrusted(&e, false, "codex_cli", &bad)?;
    }
    assert_eq!(fs::read_to_string(&config)?, trusted);
    assert!(e.cmd(&["profile", "status", "starter", "--check"]).output()?.status.success());
    failed(e.cmd(&["--dry-run", "run", "claude_code", "--profile", "starter", "--workspace", "/"]).output()?, 4, "path_escape_refused")?;
    Ok(())
}

// Claim (DIR-060 DX): `curator-skill-runtime --help/-h/--version/-V`, `capabilities`, missing
// op and unknown ops return immediately without reading stdin, even when stdin is an open pipe
// that never delivers EOF (SSH without `</dev/null`).
#[test]
fn skill_runtime_help_version_and_non_stdin_ops_never_block_on_open_stdin() -> Result {
    use std::io::Read;
    use std::time::{Duration, Instant};

    let run_open_stdin = |args: &[&str]| -> Result<(i32, String, String)> {
        let mut child = Command::new(SKILL_RUNNER)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let _keep_stdin_open = child.stdin.take();
        let deadline = Instant::now() + Duration::from_secs(2);
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("curator-skill-runtime {args:?} blocked on open stdin").into());
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut stdout = String::new();
        let mut stderr = String::new();
        if let Some(mut out) = child.stdout.take() {
            out.read_to_string(&mut stdout)?;
        }
        if let Some(mut err) = child.stderr.take() {
            err.read_to_string(&mut stderr)?;
        }
        Ok((status.code().unwrap_or(-1), stdout, stderr))
    };

    for flag in ["--help", "-h", "help"] {
        let (code, out, err) = run_open_stdin(&[flag])?;
        assert_eq!((code, err.as_str()), (0, ""), "{flag}");
        assert!(out.contains("Usage: curator-skill-runtime") && out.contains("capabilities") && out.contains("exec"), "{flag}: {out}");
    }
    let expected_ver = format!("curator-skill-runtime {} (skill-runtime/v1)\n", env!("CARGO_PKG_VERSION"));
    for flag in ["--version", "-V", "version"] {
        let (code, out, err) = run_open_stdin(&[flag])?;
        assert_eq!((code, out, err), (0, expected_ver.clone(), String::new()), "{flag}");
    }
    let (code, out, err) = run_open_stdin(&["capabilities"])?;
    assert_eq!((code, err.as_str()), (0, ""));
    let caps: Value = serde_json::from_str(&out)?;
    assert_eq!(caps.get("provider"), Some(&json!("curator-skill-runtime")));

    for args in [&[][..], &["bogus"][..]] {
        let (code, out, err) = run_open_stdin(args)?;
        assert_eq!((code, err.as_str()), (0, ""), "{args:?}");
        let body: Value = serde_json::from_str(&out)?;
        assert_eq!(body.pointer("/error/code"), Some(&json!("unknown_field")), "{args:?}: {out}");
    }
    Ok(())
}
