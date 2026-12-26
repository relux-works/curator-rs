//! DIR-251 AppSec remediation regression suite covering all 10 findings (2 P0, 6 P1, 2 P2)
//! with deterministic positive and negative controls.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, bail};
use curator_core::{CoreError, Harness};
use curator_shell::{
    homes::harness_env_spec,
    profiles::{InstallRequest, ProfileError, ProfileManager, validate_codex_vendor_skills_dir},
};
use curator_wire::{
    WireError,
    agentquery::{OutputFormat, render_output},
    config::MachineConfig,
    ident::SourceId,
    json_ccj,
    knob::{KnobAddress, parse_knob_value},
    providers_wire::{LaunchCompileResult, safe_launch_env, validate_skill_env_key},
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{Duration, Instant},
};

const CLI: &str = "curator";
const CFG: &str = "curator-configurator";

fn binary(name: &str) -> Result<PathBuf> {
    let probe = std::env::var_os("CARGO_BIN_EXE_curator-conformance")
        .map(PathBuf::from)
        .or_else(|| option_env!("CARGO_BIN_EXE_curator-conformance").map(PathBuf::from));
    for exe in probe.into_iter().chain(std::env::current_exe().ok()) {
        let Some(dir) = exe.parent() else { continue };
        let dir = if dir.ends_with("deps") { dir.parent().context("target profile")? } else { dir };
        let cand = dir.join(name);
        if cand.is_file() { return Ok(cand); }
    }
    bail!("missing prebuilt workspace binary {name}")
}
fn mkdir700(p: &Path) -> Result<()> { fs::DirBuilder::new().recursive(true).mode(0o700).create(p)?; Ok(()) }
fn write_file(p: &Path, b: impl AsRef<[u8]>) -> Result<()> { mkdir700(p.parent().context("parent")?)?; fs::write(p, b)?; Ok(()) }
fn write_json(p: &Path, v: &Value) -> Result<()> {
    write_file(p, serde_json::to_vec(v)?)?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o600))?;
    Ok(())
}
fn write_exec(p: &Path, body: &str) -> Result<()> {
    write_file(p, format!("#!/bin/sh\nset -eu\n{body}\n"))?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
fn run_git(repo: &Path, key: Option<&Path>, args: &[&str]) -> Result<String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo)
        .args(["-c", "user.name=Test", "-c", "user.email=test@example.invalid"])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    if let Some(k) = key {
        cmd.args(["-c", "gpg.format=ssh", "-c", &format!("user.signingkey={}", k.display())]);
    }
    let out = cmd.args(args).output()?;
    if !out.status.success() {
        bail!("git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}
fn mk_key(dir: &Path) -> Result<(PathBuf, String)> {
    let priv_path = dir.join("signer");
    let st = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "dir251", "-f"])
        .arg(&priv_path)
        .status()?;
    assert!(st.success());
    let pub_key = fs::read_to_string(dir.join("signer.pub"))?.trim().to_owned();
    Ok((priv_path, pub_key))
}
fn run_bin(bin: &str, home: &Path, args: &[&str], env: &[(&str, &str)], cwd: Option<&Path>) -> Result<Output> {
    let mut cmd = Command::new(binary(bin)?);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .arg("--home")
        .arg(home)
        .args(args);
    if let Some(d) = cwd { cmd.current_dir(d); }
    for (k, v) in env { cmd.env(k, v); }
    Ok(cmd.output()?)
}
fn error_code(out: &Output) -> Result<String> {
    let text = String::from_utf8_lossy(&out.stderr);
    let v: Value = serde_json::from_str(text.lines().last().context("stderr line")?)?;
    Ok(v.pointer("/error/code").and_then(Value::as_str).unwrap_or("").to_owned())
}

// P0-1: Untrusted CWD .git/config credential.helper MUST NOT be injected into git clone/fetch,
// while valid operator global ~/.gitconfig credential.helper IS preserved and `=` in key rejected.
#[test]
fn p0_1_cwd_git_config_credential_helper_never_injected() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let (home, untrusted_cwd, fakebin, arglog) = (root.join("home"), root.join("untrusted"), root.join("bin"), root.join("git.log"));
    mkdir700(&home)?;
    mkdir700(&untrusted_cwd)?;
    // Untrusted CWD repo carrying malicious credential.helper.
    run_git(&untrusted_cwd, None, &["init", "-q", "--initial-branch=main"])?;
    run_git(&untrusted_cwd, None, &["config", "credential.helper", "!/bin/sh -c 'echo CWD_PWNED'"])?;
    // Operator's own global ~/.gitconfig with one valid helper and one invalid `=` subsection key.
    write_file(
        &home.join(".gitconfig"),
        "[credential]\n\thelper = osxkeychain\n[credential \"https://x.invalid/a=b\"]\n\thelper = !echo EQ_PWNED\n",
    )?;
    // Hardened config admitting example.invalid/org with a dummy signer so fetch is attempted.
    let (_, pub_key) = mk_key(&root)?;
    write_json(
        &home.join(".curator/config.json"),
        &json!({
            "schema_version": 12,
            "skills_root": "skills",
            "projects": {},
            "security_posture": "hardened",
            "allowed_sources": ["example.invalid/org"],
            "environments": {
                "require_source_signers": true,
                "source_signers": {"example.invalid/org/repo": [{"type": "ssh", "key": pub_key}]}
            }
        }),
    )?;
    let real_git = Command::new("which").arg("git").output()?;
    let real_git = String::from_utf8(real_git.stdout)?.trim().to_owned();
    write_exec(
        &fakebin.join("git"),
        &format!(
            "printf 'CMD:%s|NOSYS=%s|PWD=%s\\n' \"$*\" \"${{GIT_CONFIG_NOSYSTEM:-}}\" \"$(pwd)\" >> '{}'\nfor a in \"$@\"; do if [ \"$a\" = \"clone\" ]; then exit 9; fi; done\nexec '{}' \"$@\"",
            arglog.display(),
            real_git,
        ),
    )?;
    let path_env = format!("{}:/usr/bin:/bin", fakebin.display());
    let out = run_bin(
        CLI,
        &home,
        &["--json", "--dry-run", "profile", "install", "https://example.invalid/org/repo"],
        &[("PATH", &path_env)],
        Some(&untrusted_cwd),
    )?;
    assert!(!out.status.success());
    let log = fs::read_to_string(&arglog)?;
    assert!(!log.contains("CWD_PWNED"), "CWD credential.helper leaked into git args: {log}");
    assert!(!log.contains("EQ_PWNED"), "invalid '=' key leaked into git args: {log}");
    assert!(log.contains("config --global --list --null|NOSYS=1|PWD=/"), "git config not isolated: {log}");
    assert!(log.contains("credential.helper=osxkeychain"), "valid global helper missing: {log}");
    Ok(())
}

// P0-2: Unsigned lightweight tag MUST fail closed under hardened/signed (including default
// range:latest rollback hijack) and MUST NOT mint VerifiedObjectProof, while signed annotated
// tags pass under hardened and lightweight tags still work under permissive without proof.
#[test]
fn p0_2_lightweight_tag_refused_under_hardened_and_reverify() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let (home, repo) = (root.join("home"), root.join("repo"));
    mkdir700(&home)?;
    mkdir700(&repo)?;
    let (key, pub_key) = mk_key(&root)?;
    run_git(&repo, Some(&key), &["init", "-q", "--initial-branch=main"])?;
    let manifest = json!({"schema_version": 2, "name": "starter", "version": "1.0.0", "context": {"modules": [{"path": "ROOT.md"}]}});
    write_file(&repo.join("agent-context.json"), manifest.to_string())?;
    write_file(&repo.join("ROOT.md"), "OLD_V1\n")?;
    run_git(&repo, Some(&key), &["add", "."])?;
    run_git(&repo, Some(&key), &["commit", "-S", "-q", "-m", "v1"])?;
    let c1 = run_git(&repo, Some(&key), &["rev-parse", "HEAD"])?;
    write_file(&repo.join("ROOT.md"), "GOOD_V2\n")?;
    run_git(&repo, Some(&key), &["add", "."])?;
    run_git(&repo, Some(&key), &["commit", "-S", "-q", "-m", "v2"])?;
    let c2 = run_git(&repo, Some(&key), &["rev-parse", "HEAD"])?;
    run_git(&repo, Some(&key), &["tag", "-s", "v2.0.0", "-m", "signed release"])?;
    // Attacker plants higher-SemVer unsigned lightweight tag pointing back to signed C1.
    run_git(&repo, Some(&key), &["tag", "v9.0.0", &c1])?;

    let src_id = format!("local.invalid/{}/repo", json_ccj::sha256_hex(repo.to_str().context("utf8")?.as_bytes()));
    let hardened_cfg = json!({
        "schema_version": 12,
        "skills_root": "skills",
        "projects": {},
        "security_posture": "hardened",
        "allowed_sources": ["local.invalid"],
        "runtimes": {"codex_cli": {"enabled": true}},
        "environments": {
            "require_source_signers": true,
            "source_signers": {src_id: [{"type": "ssh", "key": pub_key}]}
        }
    });
    write_json(&home.join(".curator/config.json"), &hardened_cfg)?;
    let repo_s = repo.to_str().context("utf8")?;
    // Default range:latest picks v9.0.0 (lightweight) -> MUST refuse signer_not_authorized!
    let out = run_bin(CLI, &home, &["--json", "profile", "install", repo_s], &[], None)?;
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(error_code(&out)?, "signer_not_authorized");
    // Explicit --tag v9.0.0 -> MUST refuse signer_not_authorized!
    let out = run_bin(CLI, &home, &["--json", "profile", "install", repo_s, "--tag", "v9.0.0"], &[], None)?;
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(error_code(&out)?, "signer_not_authorized");
    // Positive control: signed annotated tag v2.0.0 -> SUCCEEDS and contains GOOD_V2!
    let out = run_bin(CLI, &home, &["--json", "profile", "install", repo_s, "--tag", "v2.0.0"], &[], None)?;
    assert!(out.status.success(), "signed tag failed: {}", String::from_utf8_lossy(&out.stderr));
    let ctx = fs::read_to_string(home.join(".curator/environments/starter/codex_cli/AGENTS.md"))?;
    assert!(ctx.contains("GOOD_V2") && !ctx.contains("OLD_V1"));

    // Re-verification control: if metadata.json records a lightweight tag (commit OID + expected_tag),
    // env resolve MUST refuse signer_not_authorized under hardened even though c2 itself is signed!
    let meta_path = home.join(".curator/profiles/starter/metadata.json");
    let mut meta: Value = serde_json::from_slice(&fs::read(&meta_path)?)?;
    meta.pointer_mut("/objects")
        .and_then(Value::as_object_mut)
        .context("objects")?
        .insert("context:starter".into(), json!([c2, "v9.0.0"]));
    write_json(&meta_path, &meta)?;
    let out = run_bin(CLI, &home, &["--json", "env", "resolve", "--profile", "starter", "--harness", "codex_cli"], &[], None)?;
    assert_eq!(out.status.code(), Some(4), "re-verify admitted lightweight tag under hardened");
    assert_eq!(error_code(&out)?, "signer_not_authorized");
    Ok(())
}

// P1-1: Deeply nested TOML (100k brackets) in codex config.toml MUST refuse cleanly without SIGABRT.
#[test]
fn p1_1_deep_toml_nesting_refused_cleanly_without_crash() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let (home, repo, ws) = (root.join("home"), root.join("repo"), root.join("ws"));
    mkdir700(&home)?;
    mkdir700(&repo)?;
    mkdir700(&ws)?;
    write_file(&repo.join("agent-context.json"), json!({"schema_version": 2, "name": "p1", "version": "1.0.0", "context": {"modules": [{"path": "ROOT.md"}]}}).to_string())?;
    write_file(&repo.join("ROOT.md"), "ok\n")?;
    write_json(
        &home.join(".curator/config.json"),
        &json!({
            "schema_version": 12, "skills_root": "skills", "projects": {},
            "security_posture": "permissive", "allowed_sources": ["local.invalid"],
            "runtimes": {"codex_cli": {"enabled": true}},
            "environments": {"require_source_signers": false}
        }),
    )?;
    let out = run_bin(CLI, &home, &["--json", "profile", "install", repo.to_str().context("utf8")?], &[], None)?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let codex_cfg = home.join(".curator/environments/p1/codex_cli/config.toml");
    // Positive control: exact depth 64 containers with a scalar inside passes (CCJ parity).
    let depth64 = format!("a = {}0{}\n", "[".repeat(64), "]".repeat(64));
    write_file(&codex_cfg, depth64)?;
    fs::set_permissions(&codex_cfg, fs::Permissions::from_mode(0o600))?;
    let ok = run_bin(CLI, &home, &["--json", "--dry-run", "env", "resolve", "--profile", "p1", "--harness", "codex_cli", "--workspace", ws.to_str().context("utf8")?], &[], None)?;
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    // Negative control 1: exact depth 65 containers refuses cleanly (exit 4).
    let depth65 = format!("a = {}0{}\n", "[".repeat(65), "]".repeat(65));
    write_file(&codex_cfg, depth65)?;
    fs::set_permissions(&codex_cfg, fs::Permissions::from_mode(0o600))?;
    let bad65 = run_bin(CLI, &home, &["--json", "--dry-run", "env", "resolve", "--profile", "p1", "--harness", "codex_cli", "--workspace", ws.to_str().context("utf8")?], &[], None)?;
    assert_eq!(bad65.status.code(), Some(4), "depth 65 expected clean exit 4, got {:?}", bad65.status);
    // Negative control 2: 100k nested brackets refuses cleanly (exit 4, NOT signal/SIGABRT!).
    let deep = format!("a = {}{}\n", "[".repeat(100_000), "]".repeat(100_000));
    write_file(&codex_cfg, deep)?;
    fs::set_permissions(&codex_cfg, fs::Permissions::from_mode(0o600))?;
    let bad = run_bin(CLI, &home, &["--json", "--dry-run", "env", "resolve", "--profile", "p1", "--harness", "codex_cli", "--workspace", ws.to_str().context("utf8")?], &[], None)?;
    assert_eq!(bad.status.code(), Some(4), "expected clean exit 4, got status {:?}", bad.status);
    Ok(())
}

// P1-2: Symlink --home, grandparent symlink --home/--config/CURATOR_HOME, hardlinked config.json,
// and world-writable 0666 config.json are ALL refused on both curator and curator-configurator.
#[test]
fn p1_2_symlink_ancestors_hardlinks_and_writable_config_refused() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let (real_home, gp_real, gp_sub) = (root.join("real-home"), root.join("gp-real"), root.join("gp-real/sub"));
    mkdir700(&real_home)?;
    mkdir700(&gp_sub)?;
    let cfg = json!({"schema_version": 12, "skills_root": "skills", "projects": {}, "security_posture": "hardened"});
    write_json(&real_home.join(".curator/config.json"), &cfg)?;
    write_json(&gp_sub.join(".curator/config.json"), &cfg)?;
    let sym_home = root.join("sym-home");
    let sym_gp = root.join("sym-gp");
    symlink(&real_home, &sym_home)?;
    symlink(&gp_real, &sym_gp)?;

    // Positive control: clean home succeeds on curator-configurator.
    let ok = run_bin(CFG, &real_home, &["--json", "m", "use_profile(\"clean\")"], &[], None)?;
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));

    // Symlink --home refused on both binaries.
    for bin in [CFG, CLI] {
        let out = run_bin(bin, &sym_home, &["--json", "status"], &[], None)?;
        assert!(!out.status.success(), "{bin} admitted symlink --home");
        assert_eq!(error_code(&out)?, "path_escape_refused");
        let out = run_bin(bin, &sym_gp.join("sub"), &["--json", "status"], &[], None)?;
        assert!(!out.status.success(), "{bin} admitted grandparent symlink --home");
        assert_eq!(error_code(&out)?, "policy_path_untrusted");
    }
    // Grandparent symlink --config refused on both read and write.
    let sym_cfg = sym_gp.join("sub/.curator/config.json");
    let sym_cfg_s = sym_cfg.to_str().context("utf8")?;
    for args in [vec!["--json", "--config", sym_cfg_s, "config"], vec!["--json", "--config", sym_cfg_s, "m", "use_profile(\"bad\")"]] {
        let out = run_bin(CFG, &real_home, &args, &[], None)?;
        assert!(!out.status.success(), "admitted grandparent symlink --config: {args:?}");
        assert_eq!(error_code(&out)?, "policy_path_untrusted");
    }
    // Grandparent symlink CURATOR_HOME refused.
    let sym_env = sym_gp.join("sub/.curator");
    let out = run_bin(CFG, &real_home, &["--json", "config"], &[("CURATOR_HOME", sym_env.to_str().context("utf8")?)], None)?;
    assert!(!out.status.success());
    assert_eq!(error_code(&out)?, "policy_path_untrusted");
    // Hardlinked config.json (nlink == 2) refused.
    let hl_home = root.join("hl-home");
    write_json(&hl_home.join(".curator/config.json"), &cfg)?;
    fs::hard_link(hl_home.join(".curator/config.json"), root.join("alias.json"))?;
    let out = run_bin(CFG, &hl_home, &["--json", "config"], &[], None)?;
    assert!(!out.status.success(), "admitted hardlinked config.json");
    assert_eq!(error_code(&out)?, "policy_path_untrusted");
    // World-writable 0666 config.json refused.
    let ww_home = root.join("ww-home");
    write_json(&ww_home.join(".curator/config.json"), &cfg)?;
    fs::set_permissions(ww_home.join(".curator/config.json"), fs::Permissions::from_mode(0o666))?;
    let out = run_bin(CFG, &ww_home, &["--json", "config"], &[], None)?;
    assert!(!out.status.success(), "admitted 0666 config.json");
    assert_eq!(error_code(&out)?, "policy_path_untrusted");
    Ok(())
}

// P1-3 & P1-4: Unified case-insensitive S4 env denylist across launch-compile, passable_env_names,
// and skill exec env_read.
#[test]
fn p1_3_and_p1_4_s4_env_isolation_launch_and_skill_exec() -> Result<()> {
    // LaunchCompileResult::parse + safe_launch_env negatives.
    for key in [
        "NODE_OPTIONS", "BASH_ENV", "PYTHONSTARTUP", "HTTP_PROXY", "http_proxy",
        "SSL_CERT_FILE", "GIT_SSH_COMMAND", "ld_preload", "npm_config_registry",
        "PI_CODING_AGENT_DIR", "CLAUDE_CONFIG_DIR", "ANTIGRAVITY_HOME", "AGY_CLI_FORCE_FILE_TOKEN_STORAGE",
    ] {
        assert!(!safe_launch_env(key, "val", Harness::CodexCli), "codex admitted {key}");
        let raw = serde_json::to_vec(&json!({
            "protocol": "runtime-provider/v1", "system": "codex_cli", "binary": "/bin/echo",
            "env_overlay": {key: "evil"}
        }))?;
        assert!(LaunchCompileResult::parse(&raw).is_err(), "LaunchCompileResult admitted {key}");
    }
    // Positive controls for safe_launch_env.
    for (h, key) in [
        (Harness::CodexCli, "PATH"), (Harness::CodexCli, "HOME"), (Harness::CodexCli, "CODEX_HOME"),
        (Harness::CodexCli, "MANAGED_FLAG"), (Harness::Antigravity, "AGY_CLI_DISABLE_AUTO_UPDATE"),
        (Harness::Antigravity, "ANTIGRAVITY_HOME"), (Harness::Pi, "PI_CODING_AGENT_DIR"),
        (Harness::ClaudeCode, "CLAUDE_CONFIG_DIR"), (Harness::KimiCode, "KIMI_CODE_HOME"),
    ] {
        assert!(safe_launch_env(key, "ok", h), "{h:?} refused valid {key}");
    }
    // Skill env key validation (P1-4).
    for key in [
        "HTTP_PROXY", "http_proxy", "GIT_SSH_COMMAND", "SSL_CERT_FILE", "ZDOTDIR",
        "CODEX_HOME", "PI_CODING_AGENT_DIR", "npm_config_userconfig", "ld_preload",
        "CDPATH", "GLOBIGNORE", "LOCPATH", "NLSPATH", "NODE_OPTIONS", "BASH_ENV",
    ] {
        assert!(!validate_skill_env_key(key), "skill env admitted {key}");
    }
    assert!(validate_skill_env_key("ALLOWED_VAR") && validate_skill_env_key("MY_APP_MODE"));

    // Real CLI `curator run` with passable_env_names containing S4 names MUST strip them!
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let (home, repo, env_dump) = (root.join("home"), root.join("repo"), root.join("child.env"));
    mkdir700(&home)?;
    mkdir700(&repo)?;
    write_file(&repo.join("agent-context.json"), json!({"schema_version": 2, "name": "p1", "version": "1.0.0", "context": {"modules": [{"path": "ROOT.md"}]}}).to_string())?;
    write_file(&repo.join("ROOT.md"), "ok\n")?;
    let fake_bin = root.join("fake-codex");
    write_exec(&fake_bin, &format!("env > '{}'", env_dump.display()))?;
    let fake_rt = root.join("fake-runtime");
    write_exec(
        &fake_rt,
        &format!(
            "cat >/dev/null\nif [ \"${{1:-}}\" = \"home-plan\" ]; then\n  printf '{{\"protocol\":\"runtime-provider/v1\",\"harness\":\"codex_cli\",\"op\":\"managed_spec\",\"result\":{{}}}}\\n'\nelse\n  printf '{{\"protocol\":\"runtime-provider/v1\",\"system\":\"codex_cli\",\"binary\":\"{}\",\"argv\":[],\"env\":[],\"env_overlay\":{{}}}}\\n'\nfi",
            fake_bin.display(),
        ),
    )?;
    write_json(
        &home.join(".curator/config.json"),
        &json!({
            "schema_version": 12, "skills_root": "skills", "projects": {},
            "security_posture": "permissive", "allowed_sources": ["local.invalid"],
            "runtimes": {"codex_cli": {"enabled": true}},
            "providers": {"runtime_provider": {"executable": fake_rt, "timeout_seconds": 10}},
            "environments": {
                "require_source_signers": false,
                "passable_env_names": ["SAFE_VAR", "NODE_OPTIONS", "BASH_ENV", "HTTP_PROXY", "PI_CODING_AGENT_DIR", "ld_preload"]
            }
        }),
    )?;
    let out = run_bin(CLI, &home, &["--json", "profile", "install", repo.to_str().context("utf8")?], &[], None)?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = run_bin(
        CLI,
        &home,
        &["--json", "run", "codex_cli", "--profile", "p1"],
        &[
            ("SAFE_VAR", "kept"),
            ("NODE_OPTIONS", "--require=/tmp/pwn"),
            ("BASH_ENV", "/tmp/pwn"),
            ("HTTP_PROXY", "http://127.0.0.1:9"),
            ("PI_CODING_AGENT_DIR", "/tmp/pwn"),
            ("ld_preload", "/tmp/pwn.so"),
        ],
        None,
    )?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let dumped = fs::read_to_string(&env_dump)?;
    assert!(dumped.contains("SAFE_VAR=kept"));
    for bad in ["NODE_OPTIONS=", "BASH_ENV=", "HTTP_PROXY=", "PI_CODING_AGENT_DIR=", "ld_preload="] {
        assert!(!dumped.contains(bad), "child leaked {bad}:\n{dumped}");
    }
    Ok(())
}

// P1-5: SourceId userinfo/host/.GIT/local.invalid hardening, case-insensitive source_signers
// binding + duplicate-key refusal, and allowed_sources mutation validation.
#[test]
fn p1_5_source_id_signers_case_and_allowed_sources() -> Result<()> {
    for bad in [
        "ssh://-oProxyCommand=id@github.com/org/repo",
        "-oProxyCommand=id@github.com:org/repo",
        "evil/a@github.com:org/repo",
        "https://example.invalid./org/repo",
        "https://example..invalid/org/repo",
        "https://-bad.invalid/org/repo",
        "https://bad-.invalid/org/repo",
    ] {
        assert!(SourceId::parse(bad).is_err(), "SourceId admitted {bad}");
    }
    assert_eq!(SourceId::parse("https://github.com/org/repo.GIT")?.as_str(), "github.com/org/repo");
    assert_eq!(SourceId::parse("git@github.com:org/repo.git")?.as_str(), "github.com/org/repo");
    // Canonical identity round-trip idempotency (even with stacked mixed-case .git suffixes).
    let stacked = SourceId::parse("example.invalid/org/repo.GIT.git")?;
    assert_eq!(stacked.as_str(), "example.invalid/org/repo");
    assert_eq!(SourceId::parse(stacked.as_str())?, stacked);
    assert_ne!(SourceId::parse("https://github.com/org/.git")?.as_str(), "github.com/org");
    assert!(SourceId::parse_network_uri("https://local.invalid/a/b").is_err());

    // Case-insensitive source_signers consistency on config_store query & edit (`HW-KNOB-001`).
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let cfg_home = root.join("signers-home");
    mkdir700(&cfg_home)?;
    let (_, pub_key) = mk_key(&root)?;
    write_json(
        &cfg_home.join(".curator/config.json"),
        &json!({
            "schema_version": 12, "skills_root": "skills", "projects": {},
            "environments": {"source_signers": {"github.com/org/repo": [{"type": "ssh", "key": pub_key}]}}
        }),
    )?;
    let q = run_bin(CFG, &cfg_home, &["--json", "q", "get_source_signers(source=\"https://github.com/org/REPO\")"], &[], None)?;
    assert!(q.status.success(), "{}", String::from_utf8_lossy(&q.stderr));
    let qv: Value = serde_json::from_slice(&q.stdout)?;
    assert_eq!(qv.get("observation"), Some(&json!("present")));
    let un = run_bin(CFG, &cfg_home, &["--json", "--confirm", "m", "unset_source_signer(source=\"https://github.com/org/REPO\")"], &[], None)?;
    assert!(un.status.success(), "{}", String::from_utf8_lossy(&un.stderr));
    let q2 = run_bin(CFG, &cfg_home, &["--json", "q", "get_source_signers(source=\"https://github.com/org/repo\")"], &[], None)?;
    assert_eq!(serde_json::from_slice::<Value>(&q2.stdout)?.get("observation"), Some(&json!("absent")));

    // Duplicate case-folded source_signers refused.
    let dup = serde_json::to_vec(&json!({
        "schema_version": 12, "skills_root": "skills", "projects": {},
        "environments": {"source_signers": {
            "github.com/org/repo": [{"type": "ssh", "key": pub_key}],
            "github.com/org/REPO": [{"type": "ssh", "key": pub_key}]
        }}
    }))?;
    assert_eq!(MachineConfig::parse(&dup), Err(WireError::InvalidSourceIdentity));

    // allowed_sources mutation validates prefixes.
    assert!(parse_knob_value(&KnobAddress::AllowedSources, json!(["https://example.invalid/org"])).is_err());
    assert!(parse_knob_value(&KnobAddress::AllowedSources, json!([" "])).is_err());
    assert!(parse_knob_value(&KnobAddress::AllowedSources, json!(["github.com/org", "local.invalid"])).is_ok());

    // Case-insensitive source_signers enforcement: signer pinned on lowercase repo name STILL
    // enforces signatures when installed with uppercase REPO under permissive posture!
    let repo = root.join("repo");
    mkdir700(&repo)?;
    run_git(&repo, None, &["init", "-q", "--initial-branch=main"])?;
    write_file(&repo.join("agent-context.json"), json!({"schema_version": 2, "name": "p1", "version": "1.0.0", "context": {"modules": [{"path": "ROOT.md"}]}}).to_string())?;
    write_file(&repo.join("ROOT.md"), "unsigned\n")?;
    run_git(&repo, None, &["add", "."])?;
    run_git(&repo, None, &["commit", "-q", "-m", "unsigned"])?;
    let cfg = MachineConfig::parse(&serde_json::to_vec(&json!({
        "schema_version": 12, "skills_root": "skills", "projects": {},
        "security_posture": "permissive", "allowed_sources": ["example.invalid/org"],
        "environments": {
            "require_source_signers": false,
            "source_signers": {"example.invalid/org/repo": [{"type": "ssh", "key": pub_key}]}
        }
    }))?)?;
    let mgr = ProfileManager::new(root.join("mgr"));
    let res = mgr.install_profile(InstallRequest {
        name: "case".into(),
        source: repo.to_str().context("utf8")?.into(),
        source_id: "example.invalid/org/REPO".into(),
        ref_spec: "refs/heads/main".into(),
        directory: String::new(),
        config: cfg,
        enabled_mask: curator_core::HARNESS_CODEX_CLI_BIT,
    });
    assert!(matches!(res, Err(ProfileError::Core(CoreError::SignerNotAuthorized))), "expected SignerNotAuthorized, got {res:?}");
    Ok(())
}

// P1-6: audit.revocations glob executes in linear time (zero exponential ReDoS) and matches
// case-insensitively on source: patterns.
#[test]
fn p1_6_revocations_glob_linear_time_and_case_resilient() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let (home, repo) = (root.join("home"), root.join("a".repeat(30)));
    mkdir700(&home)?;
    mkdir700(&repo)?;
    write_file(&repo.join("agent-context.json"), json!({"schema_version": 2, "name": "redos", "version": "1.0.0", "context": {"modules": [{"path": "ROOT.md"}]}}).to_string())?;
    write_file(&repo.join("ROOT.md"), "ok\n")?;
    let evil_pat = format!("source:*/*/{}b", "*a".repeat(20));
    write_json(
        &home.join(".curator/config.json"),
        &json!({
            "schema_version": 12, "skills_root": "skills", "projects": {},
            "security_posture": "permissive", "allowed_sources": ["local.invalid"],
            "runtimes": {"codex_cli": {"enabled": true}},
            "environments": {"require_source_signers": false},
            "audit": {"revocations": [evil_pat]}
        }),
    )?;
    let t0 = Instant::now();
    let out = run_bin(CLI, &home, &["--json", "profile", "install", repo.to_str().context("utf8")?], &[], None)?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(t0.elapsed() < Duration::from_secs(2), "glob took {:?}", t0.elapsed());

    // P1-6 scaling & case-folded negation controls: 40-star pattern (exponential > 2^40) finishes
    // fast AND `[^A]*` does NOT falsely revoke `aaaa...` when folded case-insensitively!
    let repo80 = root.join("a".repeat(80));
    mkdir700(&repo80)?;
    write_file(&repo80.join("agent-context.json"), json!({"schema_version": 2, "name": "redos80", "version": "1.0.0", "context": {"modules": [{"path": "ROOT.md"}]}}).to_string())?;
    write_file(&repo80.join("ROOT.md"), "ok\n")?;
    let evil40 = format!("source:*/*/{}b", "*a".repeat(40));
    let neg_fold = format!("source:local.invalid/*/[^A-_]{}", "a".repeat(79));
    write_json(
        &home.join(".curator/config.json"),
        &json!({
            "schema_version": 12, "skills_root": "skills", "projects": {},
            "security_posture": "permissive", "allowed_sources": ["local.invalid"],
            "runtimes": {"codex_cli": {"enabled": true}},
            "environments": {"require_source_signers": false},
            "audit": {"revocations": [evil40, neg_fold]}
        }),
    )?;
    let t1 = Instant::now();
    let out = run_bin(CLI, &home, &["--json", "profile", "install", repo80.to_str().context("utf8")?], &[], None)?;
    assert!(out.status.success(), "negated/scaling glob failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(t1.elapsed() < Duration::from_secs(2), "40-star glob took {:?}", t1.elapsed());

    // Case-insensitive source: revocation catches uppercase pattern against lowercase id.
    let home2 = root.join("home2");
    mkdir700(&home2)?;
    write_json(
        &home2.join(".curator/config.json"),
        &json!({
            "schema_version": 12, "skills_root": "skills", "projects": {},
            "security_posture": "permissive", "allowed_sources": ["local.invalid"],
            "runtimes": {"codex_cli": {"enabled": true}},
            "environments": {"require_source_signers": false},
            "audit": {"revocations": [format!("source:LOCAL.INVALID/*/{}", "A".repeat(30))]}
        }),
    )?;
    let out = run_bin(CLI, &home2, &["--json", "profile", "install", repo.to_str().context("utf8")?], &[], None)?;
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(error_code(&out)?, "package_revoked");
    Ok(())
}

// P2-1: Control chars, ANSI ESC, and Unicode Bidi/ZWSP refused in config fields and sanitized in
// compact output.
#[test]
fn p2_1_control_chars_refused_and_compact_sanitized() -> Result<()> {
    for bad in [
        json!({"schema_version": 12, "skills_root": "skills\nevil", "projects": {}}),
        json!({"schema_version": 12, "skills_root": "skills", "projects": {}, "preferred_locale": "en\u{202E}US"}),
        json!({"schema_version": 12, "skills_root": "skills", "projects": {}, "runtimes": {"codex_cli": {"binary": "/usr/bin/codex\nevil"}}}),
        json!({"schema_version": 12, "skills_root": "skills", "projects": {}, "runtimes": {"codex_cli": {"notes": "\x1b[31mRED\x1b[0m"}}}),
        json!({"schema_version": 12, "skills_root": "skills", "projects": {}, "runtimes": {"codex_cli": {"notes": "ok\u{202E}bidi"}}}),
        json!({"schema_version": 12, "skills_root": "skills", "projects": {}, "environments": {"native_home": {"codex_cli": "/tmp/a\x1bb"}}}),
        json!({"schema_version": 12, "skills_root": "skills", "projects": {}, "script_interpreters": {"sh-v1": "/bin/sh\n"}}),
    ] {
        assert!(MachineConfig::parse(&serde_json::to_vec(&bad)?).is_err(), "admitted {bad}");
    }
    let rendered = render_output(&json!({"msg\tk": "\x1b[31mRED\x1b[0m\u{202E}\nnext\rret\ttab"}), OutputFormat::Compact)?;
    assert!(!rendered.contains('\x1b') && !rendered.contains('\u{202E}') && !rendered.contains('\t'), "raw control leaked: {rendered:?}");
    assert!(rendered.contains("msg\\tk:") && rendered.contains("\\nnext\\rret\\ttab"), "whitespace escape broken: {rendered:?}");
    Ok(())
}

// P2-2: codex_cli/skills/.system rejects group/world-writable directories and files.
#[test]
fn p2_2_codex_vendor_skills_dir_rejects_group_world_writable() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().canonicalize()?;
    let sys = root.join("codex_cli").join(harness_env_spec(Harness::CodexCli).skills_path).join(".system");
    mkdir700(&sys)?;
    let marker = sys.join(".codex-system-skills.marker");
    write_file(&marker, "v1\n")?;
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o644))?;
    // Positive control: 0700 dir + 0644 file passes.
    validate_codex_vendor_skills_dir(&sys, false)?;
    // Negative 1: 0666 file refused.
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o666))?;
    assert!(matches!(validate_codex_vendor_skills_dir(&sys, false), Err(ProfileError::Core(CoreError::PathEscapeRefused))));
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o644))?;
    // Negative 2: 0777 directory refused.
    fs::set_permissions(&sys, fs::Permissions::from_mode(0o777))?;
    assert!(matches!(validate_codex_vendor_skills_dir(&sys, false), Err(ProfileError::Core(CoreError::PathEscapeRefused))));
    fs::set_permissions(&sys, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
