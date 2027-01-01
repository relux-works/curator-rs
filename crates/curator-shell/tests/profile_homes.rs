//! Real Git + OpenSSH integration tests. All state lives under temporary roots.
use curator_core::{CoreError, HARNESS_ALL_MASK, HARNESS_CODEX_CLI_BIT, Posture, VerdictKind};
use curator_shell::{
    ShellError,
    config_store::{ConfigPaths, ConfigStore},
    gitops, homes,
    launch::{self, SeatStore},
    profiles::{InstallRequest, McpAction, ProfileError, ProfileManager},
};
use curator_wire::{
    WireError,
    config::MachineConfig,
    context::{ContextLock, EnvMarker},
    ident::{HarnessExt, SourceId},
    json_ccj,
    providers_wire::{DriftReport, LaunchSpec, RuntimeSnapshot},
    sshsig::parse_public_key,
};
use serde_json::{Value, json};
use std::{collections::BTreeMap, error::Error, fs, io::Write, path::{Path, PathBuf}, process::{Command, Stdio}};
type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;
fn set(value: &mut Value, path: &str, item: Value) -> Result {
    let (parent, key) = path.rsplit_once('/').ok_or("JSON path")?;
    value
        .pointer_mut(parent)
        .and_then(Value::as_object_mut)
        .ok_or("JSON object")?
        .insert(key.replace("~1", "/").replace("~0", "~"), item);
    Ok(())
}
/// `code|detail` of a refusal (`ok` on success), so assertions pin the stable code and its site.
fn outcome<T>(result: std::result::Result<T, ProfileError>) -> String {
    match result {
        Ok(_) => "ok".into(),
        Err(ProfileError::Shell(e)) => format!("{}|{}", e.code(), e.detail().unwrap_or("")),
        Err(ProfileError::Wire(e)) => e.code().into(),
        Err(other) => format!("{other:?}"),
    }
}
fn edit(config: &MachineConfig, edits: &[(&str, Value)]) -> Result<MachineConfig> {
    let mut raw = config.raw().clone();
    for (path, value) in edits {
        set(&mut raw, path, value.clone())?;
    }
    Ok(MachineConfig::parse(&serde_json::to_vec(&raw)?)?)
}
fn temp() -> Result<tempfile::TempDir> { Ok(tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?) }
fn run(dir: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(format!("git failed: {}", String::from_utf8_lossy(&output.stderr)).into());
    }
    Ok(String::from_utf8(output.stdout)?.trim_end_matches('\n').into())
}
fn write(root: &Path, path: &str, value: impl AsRef<[u8]>) -> Result {
    let destination = root.join(path);
    fs::create_dir_all(destination.parent().ok_or("parent")?)?;
    fs::write(destination, value)?;
    Ok(())
}
struct Fixture { _temp: tempfile::TempDir, repo: PathBuf, home: PathBuf, key: String }
impl Fixture {
    fn new() -> Result<Self> {
        let temporary = temp()?;
        let repo = temporary.path().join("source");
        let home = temporary.path().join("home");
        fs::create_dir_all(&repo)?;
        run(&repo, &["init", "-q", "--initial-branch=main"])?;
        let key_path = temporary.path().join("signer");
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "integration-test", "-f"])
            .arg(&key_path)
            .status()?;
        assert!(status.success());
        let key = fs::read_to_string(key_path.with_extension("pub"))?.trim().to_owned();
        run(&repo, &["config", "user.name", "Integration Test"])?;
        run(&repo, &["config", "user.email", "test@example.invalid"])?;
        run(&repo, &["config", "gpg.format", "ssh"])?;
        run(&repo, &["config", "user.signingkey", key_path.to_str().ok_or("key path")?])?;
        run(&repo, &["config", "commit.gpgsign", "true"])?;
        let root = json!({"schema_version":2,"name":"starter","version":"1.0.0","weights":{"starter":10,"base":20},"context":{"modules":[{"path":"ROOT.md"}]},"requires":{"contexts":{"base":{"directory":"contexts/base"}},"skills":{"helper":{"directory":"skills/helper","files":{"include":["SKILL.md","references"]}}}}});
        let fixture = Self { _temp: temporary, repo, home, key };
        fixture.manifest("agent-context.json", root)?;
        write(&fixture.repo, "ROOT.md", "Root chapter.\n")?;
        fixture.manifest("contexts/base/agent-context.json", json!({"schema_version":1,"name":"base",
            "version":"1.0.0","context":{"modules":[{"path":"BASE.md"}]}}))?;
        write(&fixture.repo, "contexts/base/BASE.md", "Base chapter.\n")?;
        let skill = fixture.repo.join("skills/helper");
        write(&skill, "SKILL.md", "---\nname: helper\ndescription: A useful inert helper\n---\n\nUse the reference.\n")?;
        fixture.manifest("skills/helper/agent-skill.json", json!({"schema_version":2,"name":"helper",
            "files":{"include":["SKILL.md","references"],"exclude":["references/private.txt"]}}))?;
        write(&skill, "references/public.txt", "public reference\n")?;
        write(&skill, "references/private.txt", "producer excluded\n")?;
        write(&skill, "tests/ignored.txt", "hard excluded\n")?;
        fixture.commit()?;
        Ok(fixture)
    }
    fn manifest(&self, path: &str, value: Value) -> Result {
        write(&self.repo, path, serde_json::to_vec(&value)?)
    }
    fn commit(&self) -> Result<String> {
        run(&self.repo, &["add", "."])?;
        run(&self.repo, &["commit", "-q", "--allow-empty", "-m", "fixture"])?;
        run(&self.repo, &["rev-parse", "HEAD"])
    }
    fn config(&self) -> Result<MachineConfig> {
        Ok(MachineConfig::parse(&serde_json::to_vec(
            &json!({"schema_version":12,"skills_root":"skills","projects":{},"allowed_sources":["example.com/team"],"security_posture":"hardened","environments":{"require_source_signers":true,"source_signers":{"example.com/team/profile":[{"type":"ssh","key":self.key}]}}}),
        )?)?)
    }
    fn request(&self) -> Result<InstallRequest> {
        Ok(InstallRequest {
            name: "starter".into(), source: self.repo.to_str().ok_or("repo path")?.into(),
            source_id: "example.com/team/profile".into(), ref_spec: "refs/heads/main".into(),
            directory: String::new(), config: self.config()?, enabled_mask: HARNESS_ALL_MASK,
        })
    }
    fn store(&self) -> ConfigStore {
        let dir = self._temp.path();
        let mut paths = ConfigPaths::new(dir, Some(dir.join("config.json")));
        paths.system_config_path = dir.join("system.json");
        ConfigStore::new(paths)
    }
    fn installed() -> Result<Self> {
        let f = Self::new()?;
        f.manager().install_profile(f.request()?)?;
        Ok(f)
    }
    fn manager(&self) -> ProfileManager { ProfileManager::new(&self.home) }
    fn root(&self) -> Result<Value> { Ok(serde_json::from_slice(&fs::read(self.repo.join("agent-context.json"))?)?) }
    fn set_root(&self, value: Value) -> Result {
        write(&self.repo, "agent-context.json", serde_json::to_vec(&value)?)?;
        self.commit()?;
        Ok(())
    }
    fn cached(&self) -> Result<PathBuf> {
        let id = SourceId::parse("example.com/team/profile")?;
        Ok(gitops::fetch_or_open_repo(
            &gitops::repo_cache_dir(&self.home, &id),
            self.repo.to_str().ok_or("repo path")?,
            &id,
        )?)
    }
}
#[test]
fn signed_install_closure_filters_order_and_offline_compose() -> Result {
    let f = Fixture::new()?;
    let manager = f.manager();
    let report = manager.install_profile(f.request()?)?;
    assert_eq!(report.lock.schema_version, 6);
    assert_eq!(report.emitted_order, vec!["starter", "base"]);
    assert_eq!(report.lock.members.len(), 3);
    let pins: Vec<_> = report
        .lock
        .members
        .iter()
        .map(|m| m.commit.as_str())
        .collect();
    assert!(pins.iter().all(|pin| Some(pin) == pins.first()));
    let bytes = manager.compose_profile("starter")?;
    let text = String::from_utf8(bytes.clone())?;
    assert!(text.contains("curator-root-context-v2"));
    assert!(text.find("Root chapter.") < text.find("Base chapter."));
    assert_eq!(ContextLock::parse(&fs::read(f.home.join("profiles/starter/lock.json"))?)?.hash()?, report.lock_sha256);
    let skill = f.home.join("environments/codex_cli");
    let skill = skill.join("starter");
    assert!(!skill.exists());
    for h in homes::CATALOG {
        let home = f.home.join("environments/starter").join(h.canonical());
        let marker = EnvMarker::parse(&fs::read(home.join(".agent-environment.json"))?)?;
        // `HW-PARITY-007`: v7 only for the Codex home carrying its seed record, v3 otherwise.
        let version = if h.canonical() == "codex_cli" { 7 } else { 3 };
        assert_eq!(marker.raw().get("version"), Some(&json!(version)));
        let skill_root = if h.canonical() == "antigravity" {
            home.join("config/skills/helper")
        } else {
            home.join("skills/helper")
        };
        assert!(skill_root.join("SKILL.md").is_file());
        assert!(skill_root.join("references/public.txt").is_file());
        assert!(!skill_root.join("references/private.txt").exists());
        assert!(!skill_root.join("tests").exists());
    }
    assert!(f.home.join("environments/starter/claude_code/.claudememory.json").is_file());
    let settings: Value = serde_json::from_slice(&fs::read(
        f.home
            .join("environments/starter/claude_code/settings.json"),
    )?)?;
    assert!(settings.get("claudeMdExcludes").is_some());
    let status = manager.profile_status("starter")?;
    assert_eq!(status.homes.homes.len(), 5);
    assert!(status.homes.homes.iter().all(|h| h.drift.is_empty()));
    assert_eq!(manager.list_profiles()?, vec!["starter"]);
    assert_eq!(manager.current_profile()?, None);
    manager.use_profile("starter")?;
    assert_eq!(manager.current_profile()?.as_deref(), Some("starter"));
    assert!(manager.remove_profile("starter").is_err());
    let graph = json_ccj::parse(&manager.profile_graph("starter")?)?;
    assert_eq!(graph.get("schema_version"), Some(&json!("curator-profile-graph/1")));
    fs::remove_dir_all(&f.repo)?;
    assert_eq!(manager.compose_profile("starter")?, bytes);
    Ok(())
}
#[test]
fn unknown_signer_and_disallowed_sources_fail_before_publication() -> Result {
    let f = Fixture::new()?;
    let mut request = f.request()?;
    let other = Fixture::new()?;
    let mut config = request.config.raw().clone();
    set(
        &mut config,
        "/environments/source_signers/example.com~1team~1profile",
        json!([{"type":"ssh","key":other.key}]),
    )?;
    request.config = MachineConfig::parse(&serde_json::to_vec(&config)?)?;
    assert!(matches!(f.manager().install_profile(request), Err(ProfileError::Core(CoreError::SignerNotAuthorized))));
    assert!(!f.home.join("profiles/starter").exists());
    let mut request = f.request()?;
    let mut config = request.config.raw().clone();
    set(&mut config, "/allowed_sources", json!(["example.com/other"]))?;
    request.config = MachineConfig::parse(&serde_json::to_vec(&config)?)?;
    assert!(matches!(f.manager().install_profile(request), Err(ProfileError::Core(CoreError::SourceNotAllowed))));
    Ok(())
}
#[test]
fn signed_annotated_tag_binds_exact_commit() -> Result {
    let f = Fixture::new()?;
    run(&f.repo, &["tag", "-s", "v1", "-m", "signed tag"])?;
    let mut req = f.request()?;
    req.ref_spec = "refs/tags/v1".into();
    f.manager().install_profile(req)?;
    let repo = f.cached()?;
    let mut tag = gitops::resolve_commit(&repo, "refs/tags/v1")?;
    assert!(tag.is_tag);
    let new_commit = f.commit()?;
    f.cached()?;
    tag.commit = new_commit;
    let key = parse_public_key(&f.key)?;
    assert!(matches!(
        gitops::verify_git_object_trust(&repo, &tag, Posture::Hardened, true, true, &[key]),
        Err(ProfileError::Core(CoreError::TagCommitBindingMismatch))
    ));
    Ok(())
}
#[test]
fn tag_binding_and_signature_precedence_agree_across_git_and_wire() -> Result {
    use curator_wire::sshsig::verify_git_tag;
    let f = Fixture::new()?;
    run(&f.repo, &["tag", "-s", "release", "-m", "signed message"])?;
    let repo = f.cached()?;
    let mut tag = gitops::resolve_commit(&repo, "refs/tags/release")?;
    let keys = [parse_public_key(&f.key)?];
    let check = |tag: &gitops::ResolvedGitRef, keys: &[curator_wire::sshsig::PublicKey]| {
        gitops::verify_git_object_trust(&repo, tag, Posture::Hardened, true, true, keys)
    };
    verify_git_tag(&tag.raw_object, &tag.commit, &keys)?;
    let proof = check(&tag, &keys)?.into_proof().ok_or("verified tag")?;
    assert!(proof.matches("example.com/team/profile", &tag.commit));
    let errors = |tag: &gitops::ResolvedGitRef, keys: &[curator_wire::sshsig::PublicKey]| -> Result<(WireError, ShellError)> {
        let wire = verify_git_tag(&tag.raw_object, &tag.commit, keys).err().ok_or("wire accepted tag")?;
        let Err(ProfileError::Core(code)) = check(tag, keys) else { return Err("expected Git core refusal".into()); };
        Ok((wire, ShellError::Core(code)))
    };
    // Only the Git policy boundary can diagnose a missing signer configuration.
    let (wire_err, git_err) = errors(&tag, &[])?;
    assert_eq!(wire_err, WireError::SignerNotAuthorized);
    assert_eq!(wire_err.core_error(), CoreError::SignerNotAuthorized);
    assert_eq!(git_err.core_error(), CoreError::SourceSignersMissing);
    let wrong = f.commit()?;
    tag.commit = wrong.clone();
    let (wire_err, git_err) = errors(&tag, &keys)?;
    assert_eq!(wire_err, WireError::TagCommitBindingMismatch);
    assert_eq!(git_err.core_error(), CoreError::TagCommitBindingMismatch);
    assert_eq!(wire_err.core_error(), git_err.core_error());
    let bad = String::from_utf8(tag.raw_object)?.replace("signed message", "changed message");
    let oid = git_object(&f.repo, "tag", bad.as_bytes())?;
    run(&f.repo, &["update-ref", "refs/tags/release", &oid])?;
    f.cached()?;
    let mut forged = gitops::resolve_commit(&repo, "refs/tags/release")?;
    forged.commit = wrong;
    let (wire_err, git_err) = errors(&forged, &keys)?;
    assert_eq!(wire_err, WireError::SignatureInvalid);
    assert_eq!(git_err.core_error(), CoreError::SignerNotAuthorized);
    assert_eq!(wire_err.core_error(), git_err.core_error());
    Ok(())
}
#[test]
fn mismatched_runtime_proof_refuses_the_wrong_member() -> Result {
    use curator_shell::profiles::SkillExecInput;
    let f = Fixture::new()?;
    let mut root = f.root()?;
    set(&mut root, "/requires/skills/helper/mode", json!("runtime"))?;
    f.manifest("skills/helper/agent-skill.json", json!({"schema_version":8,"name":"helper","capabilities":{},
        "commands":{"run":{"type":"script","unix_path":"run.sh","execution_policy":"script-worker-v1","interpreter":"sh-v1"}}}))?;
    write(&f.repo, "skills/helper/run.sh", "exit 0")?;
    f.set_root(root)?;
    let store = f.store();
    let path = store.paths.write_path();
    let manager = f.manager().with_store(store);
    let mut req = f.request()?;
    let provider = json!({"skill_runtime":{"executable":env!("CARGO_BIN_EXE_curator-skill-runtime")}});
    req.config = edit(&req.config, &[("/providers", provider)])?;
    fs::write(&path, serde_json::to_vec(req.config.raw())?)?;
    let mut lock = manager.install_profile(req)?.lock;
    let input = SkillExecInput { profile: "starter".into(), skill: "helper".into(), command: "run".into(), ..Default::default() };
    assert!(manager.prepare_skill_runtime_exec(&input)?.verified());
    let mut config: Value = serde_json::from_slice(&fs::read(&path)?)?;
    set(&mut config, "/environments/source_signers", json!({}))?;
    fs::write(path, serde_json::to_vec(&config)?)?;
    assert!(!manager.prepare_skill_runtime_exec(&input)?.verified());
    assert!(matches!(manager.exec_skill_command(&input), Err(ProfileError::Shell(e)) if e.core_error() == CoreError::SignerNotAuthorized));
    let different = f.commit()?;
    lock.members.iter_mut().find(|m| m.kind == "skill").ok_or("skill")?.commit = different;
    assert_eq!(lock.validate(), Err(WireError::SameRepoCommitMismatch));
    Ok(())
}
#[test]
fn tampered_tag_signature_and_unsigned_tag_are_refused() -> Result {
    let f = Fixture::new()?;
    run(&f.repo, &["tag", "-s", "v1", "-m", "signed tag"])?;
    let mut raw = run(&f.repo, &["cat-file", "tag", "v1"])?;
    raw = raw.replace("signed tag", "forged tag");
    raw.push('\n');
    let output = git_input(&f.repo, &["hash-object", "-w", "-t", "tag", "--stdin"], raw.as_bytes())?;
    assert!(output.status.success());
    let id = String::from_utf8(output.stdout)?;
    run(&f.repo, &["update-ref", "refs/tags/forged", id.trim()])?;
    let mut req = f.request()?;
    req.ref_spec = "refs/tags/forged".into();
    assert!(f.manager().install_profile(req).is_err());
    run(&f.repo, &["-c", "tag.gpgsign=false", "tag", "-a", "unsigned", "-m", "unsigned"])?;
    let mut req = f.request()?;
    req.ref_spec = "refs/tags/unsigned".into();
    assert!(f.manager().install_profile(req).is_err());
    Ok(())
}
// Claim (HW-SKILL-002): `mode: "runtime"` without an enabled `providers.skill_runtime` in the
// manager's config store (absent, `enabled: false`), or named only by the passed config of a
// store-less manager, refuses 1284; a configured provider must also answer the live handshake (a
// missing executable closes `provider_not_found`) and advertise each requested command's mode, so
// the builtin runner (`0x1`) refuses a `go-v1` command with 1284. The installed lock survives every
// refusal, and the builtin admits a requested `script-worker-v1` command (positive control).
#[test]
fn runtime_skill_request_needs_live_handshake_and_advertised_mode() -> Result {
    let f = Fixture::new()?;
    let manager = f.manager();
    let original = manager.install_profile(f.request()?)?;
    let run = json!({"type":"script","unix_path":"runtime/run.sh","execution_policy":"script-worker-v1","interpreter":"sh-v1"});
    let skill = json!({"schema_version":8,"name":"helper","capabilities":{},"build_roots":["src"],"runtime_roots":["runtime"],
        "commands":{"cli":{"type":"build","driver":"go-v1","source_dir":"src/cli"},"run":run}});
    write(&f.repo, "skills/helper/agent-skill.json", serde_json::to_vec(&skill)?)?;
    write(&f.repo, "skills/helper/src/cli/main.go", "package main\n")?;
    write(&f.repo, "skills/helper/runtime/run.sh", "echo run\n")?;
    let mut root = f.root()?;
    set(&mut root, "/requires/skills/helper/mode", json!("runtime"))?;
    set(&mut root, "/requires/skills/helper/commands", json!(["cli"]))?;
    f.set_root(root.clone())?;
    let (mut config, dir) = (f.config()?.raw().clone(), f._temp.path());
    let stored = manager.clone().with_store(f.store());
    let (builtin, opt_in) = (json!({"executable": env!("CARGO_BIN_EXE_curator-skill-runtime")}), "unsupported_executable_skill");
    for (provider, target, code) in [
        (None, &stored, opt_in),
        (Some(json!({"executable":"skill-runtime","enabled":false})), &stored, opt_in),
        (Some(builtin.clone()), &manager, opt_in),
        (Some(json!({"executable":"/nonexistent/skill-runtime"})), &stored, "provider_not_found"),
        (Some(builtin), &stored, opt_in),
    ] {
        if let Some(provider) = provider {
            set(&mut config, "/providers", json!({ "skill_runtime": provider }))?;
        }
        fs::write(dir.join("config.json"), serde_json::to_vec(&config)?)?;
        let result = target.sync_profile("starter", MachineConfig::parse(&serde_json::to_vec(&config)?)?);
        assert!(matches!(&result, Err(ProfileError::Shell(e)) if e.code() == code), "{code}: {result:?}");
        assert_eq!(manager.profile_status("starter")?.lock_sha256, original.lock_sha256);
    }
    set(&mut root, "/requires/skills/helper/commands", json!(["run"]))?;
    f.set_root(root)?;
    let report = stored.sync_profile("starter", MachineConfig::parse(&serde_json::to_vec(&config)?)?)?;
    let diags: Vec<_> = report.skill_commands.iter().map(|d| (d.command.as_str(), d.status)).collect();
    assert_eq!(diags, vec![("cli", "external_path_expected"), ("run", "external_path_expected")]);
    Ok(())
}
// Claim (HW-SKILL-001/004): install reads a skill as `skill check` does: an `agents/runtime.json`
// beside `agent-skill.json` declares no command, yet its script stays withheld although producer and
// consumer include its directory (a sibling file still projects), and `agent-skill.json` beside
// `csk-skill.json` is refused as ambiguous.
#[test]
fn co_present_skill_declarations_withhold_or_refuse() -> Result {
    let f = Fixture::new()?;
    write(&f.repo, "skills/helper/agent-skill.json", r#"{"schema_version":2,"name":"helper","files":{"include":["SKILL.md","agents","tools"]}}"#)?;
    write(&f.repo, "skills/helper/agents/runtime.json", r#"{"commands":{"x":"tools/x.sh"}}"#)?;
    write(&f.repo, "skills/helper/tools/x.sh", "#!/bin/sh\n")?;
    write(&f.repo, "skills/helper/tools/notes.md", "context\n")?;
    let mut root = f.root()?;
    set(&mut root, "/requires/skills/helper/files/include", json!(["SKILL.md", "agents", "tools"]))?;
    f.set_root(root)?;
    assert!(f.manager().install_profile(f.request()?)?.skill_commands.is_empty());
    let skill = f.home.join("environments/starter/codex_cli/skills/helper");
    assert!(skill.join("tools/notes.md").exists() && skill.join("agents/runtime.json").exists());
    assert!(!skill.join("tools/x.sh").exists());
    write(&f.repo, "skills/helper/csk-skill.json", r#"{"schema_version":1,"name":"helper"}"#)?;
    f.commit()?;
    let refused = f.manager().install_profile(f.request()?);
    assert!(matches!(refused, Err(ProfileError::Invalid(m)) if m.contains("csk-skill.json")));
    Ok(())
}
// Claim: without agent-skill.json, agents/runtime.json script paths are reported and withheld even
// when the consumer includes their directory; sibling context files and the manifest still project.
#[test]
fn runtime_json_commands_are_withheld_and_reported() -> Result {
    let f = Fixture::new()?;
    fs::remove_file(f.repo.join("skills/helper/agent-skill.json"))?;
    write(&f.repo, "skills/helper/agents/runtime.json", r#"{"commands":{"check":"scripts/check.sh"}}"#)?;
    write(&f.repo, "skills/helper/scripts/check.sh", "#!/bin/sh\n")?;
    write(&f.repo, "skills/helper/scripts/notes.md", "context\n")?;
    let mut root = f.root()?;
    set(&mut root, "/requires/skills/helper/files/include", json!(["SKILL.md", "agents", "scripts"]))?;
    f.set_root(root)?;
    let report = f.manager().install_profile(f.request()?)?;
    let diags: Vec<_> = report.skill_commands.iter().map(|d| (d.command.as_str(), d.kind)).collect();
    assert_eq!(diags, vec![("check", "script")]);
    let skill = f.home.join("environments/starter/codex_cli/skills/helper");
    assert!(skill.join("agents/runtime.json").exists() && skill.join("scripts/notes.md").exists());
    assert!(!skill.join("scripts/check.sh").exists());
    Ok(())
}
#[test]
fn non_root_weights_and_cycles_and_mismatched_pin_fail() -> Result {
    let f = Fixture::new()?;
    let child = f.repo.join("contexts/base/agent-context.json");
    let original = fs::read(&child)?;
    let mut manifest: Value = serde_json::from_slice(&original)?;
    set(&mut manifest, "/weights", json!({"base":1}))?;
    fs::write(&child, serde_json::to_vec(&manifest)?)?;
    f.commit()?;
    assert!(matches!(
        f.manager().install_profile(f.request()?),
        Err(ProfileError::Core(CoreError::NonRootWeightsForbidden))
    ));
    fs::write(&child, original)?;
    f.commit()?;
    let old = run(&f.repo, &["rev-parse", "HEAD"])?;
    let mut root = f.root()?;
    set(&mut root, "/requires/contexts/base/revision", json!(old))?;
    f.set_root(root)?;
    assert!(matches!(
        f.manager().install_profile(f.request()?),
        Err(ProfileError::Core(CoreError::SameRepoCommitMismatch))
    ));
    let mut root = f.root()?;
    set(&mut root, "/requires/contexts/starter", json!({"directory":"contexts/base"}))?;
    root.pointer_mut("/requires/contexts")
        .ok_or("contexts")?
        .as_object_mut()
        .ok_or("contexts")?
        .remove("base");
    f.set_root(root)?;
    assert!(matches!(f.manager().install_profile(f.request()?), Err(ProfileError::Core(CoreError::ClosureCycleDetected))));
    Ok(())
}
#[test]
fn cache_keys_and_origin_are_collision_safe() -> Result {
    let temporary = temp()?;
    let a = SourceId::parse("example.com/a_b/c")?;
    let b = SourceId::parse("example.com/a/b_c")?;
    assert_ne!(gitops::repo_cache_dir(temporary.path(), &a), gitops::repo_cache_dir(temporary.path(), &b));
    let f = Fixture::new()?;
    let cache = gitops::fetch_or_open_repo(&gitops::repo_cache_dir(&f.home, &a), f.repo.to_str().ok_or("path")?, &a)?;
    gitops::verify_cached_origin(&cache, &a)?;
    assert!(gitops::verify_cached_origin(&cache, &b).is_err());
    run(&cache, &["config", "remote.origin.url", b.as_str()])?;
    assert!(gitops::resolve_commit(&cache, "refs/heads/main").is_err());
    assert!(gitops::extract_tree_files(&cache, &run(&f.repo, &["rev-parse", "HEAD"])?, "").is_err());
    Ok(())
}
#[test]
fn bare_local_repository_and_lightweight_tag_work() -> Result {
    let f = Fixture::new()?;
    run(&f.repo, &["tag", "light"])?;
    run(&f.repo, &["tag", "-s", "signed", "-m", "release"])?;
    let bare = f._temp.path().join("bare.git");
    run(&f.repo, &["clone", "--bare", f.repo.to_str().ok_or("source")?, bare.to_str().ok_or("bare")?])?;
    let mut req = f.request()?;
    req.source = bare.to_str().ok_or("bare")?.into();
    req.ref_spec = "refs/tags/light".into();
    assert!(matches!(f.manager().install_profile(req.clone()), Err(ProfileError::Core(CoreError::SignerNotAuthorized))));
    req.ref_spec = "refs/tags/signed".into();
    let report = f.manager().install_profile(req)?;
    assert_eq!(report.lock.members.len(), 3);
    let cached = gitops::local_cache_dir(&f.home, bare.to_str().ok_or("bare")?)?;
    let light = gitops::resolve_reference(&cached, "refs/tags/light")?;
    let receipt = gitops::verify_git_object_trust(&cached, &light, Posture::Permissive, true, false, &[])?;
    assert_eq!(receipt.outcome, gitops::SourcePolicyOutcome::PermissiveUnsigned);
    assert!(receipt.into_proof().is_none());
    Ok(())
}
#[test]
fn disabled_homes_and_legacy_directories_have_zero_effect() -> Result {
    let f = Fixture::new()?;
    let env = f.home.join("environments/starter");
    write(&env, "opencode/keep", "legacy one")?;
    write(&env, "pi/keep", "legacy two")?;
    write(&env, "claude_code/.agent-environment.json", "invalid marker must never be read")?;
    let mut req = f.request()?;
    req.enabled_mask = HARNESS_CODEX_CLI_BIT;
    f.manager().install_profile(req.clone())?;
    assert_eq!(fs::read(env.join("opencode/keep"))?, b"legacy one");
    assert_eq!(fs::read(env.join("pi/keep"))?, b"legacy two");
    assert_eq!(fs::read(env.join("claude_code/.agent-environment.json"))?, b"invalid marker must never be read");
    assert!(!env.join("antigravity").exists());
    assert!(!env.join("kimi_code").exists());
    let report = homes::inspect_managed_homes(&env, HARNESS_CODEX_CLI_BIT)?;
    assert_eq!(report.homes.len(), 1);
    assert!(report.homes.iter().all(|h| h.drift.is_empty()));
    f.manager().install_profile(req)?;
    assert!(env.join("pi/keep").exists());
    let absent = f._temp.path().join("absent");
    let lock = ContextLock::parse(&fs::read(f.home.join("profiles/starter/lock.json"))?)?;
    let report = homes::materialize_managed_homes(
        &absent,
        "starter",
        &lock,
        b"context",
        &BTreeMap::new(),
        0,
        &BTreeMap::from([("claude_code".into(), "invalid disabled credential".into())]),
    )?;
    assert!(report.homes.is_empty());
    assert!(!absent.exists());
    assert!(homes::inspect_managed_homes(&absent, 0)?.homes.is_empty());
    Ok(())
}
#[test]
fn modified_and_added_surfaces_are_drift() -> Result {
    let f = Fixture::installed()?;
    let env = f.home.join("environments/starter");
    write(&env, "codex_cli/AGENTS.md", "tampered")?;
    write(&env, "kimi_code/skills/helper/extra.txt", "injected")?;
    write(&env, "claude_code/settings.json", "{}")?;
    let status = f.manager().profile_status("starter")?;
    assert_eq!(status.homes.homes.iter().filter(|h| !h.drift.is_empty()).count(), 3);
    Ok(())
}
#[test]
fn legacy_markers_read_versions_one_through_four() -> Result {
    let f = Fixture::new()?;
    let report = f.manager().install_profile(f.request()?)?;
    let env = f.home.join("environments/starter");
    for version in 1..=4 {
        let path = env.join("codex_cli/.agent-environment.json");
        let mut marker = json_ccj::parse(&fs::read(&path)?)?;
        set(&mut marker, "/version", json!(version))?;
        if version < 3 {
            marker
                .as_object_mut()
                .ok_or("marker")?
                .remove("hash_version");
        } else {
            set(&mut marker, "/hash_version", json!(2))?;
        }
        let home = env.join("codex_cli");
        let roots = BTreeMap::from([("AGENTS.md".into(), fs::read(home.join("AGENTS.md"))?)]);
        let skills = ["helper/SKILL.md", "helper/references/public.txt"]
            .into_iter()
            .map(|path| Ok((path.into(), fs::read(home.join("skills").join(path))?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        set(&mut marker, "/surfaces/skills/paths", json!(["skills"]))?;
        let hash_version = if version < 3 { 1 } else { 2 };
        set(&mut marker, "/surfaces/root-context/content_sha256", json!(json_ccj::tree_hash(&roots, hash_version)?))?;
        set(&mut marker, "/surfaces/skills/content_sha256", json!(json_ccj::tree_hash(&skills, hash_version)?))?;
        EnvMarker::parse(&serde_json::to_vec(&marker)?)?;
        fs::write(&path, serde_json::to_vec(&marker)?)?;
        let inspected = homes::inspect_managed_homes(&env, HARNESS_CODEX_CLI_BIT)?;
        assert_eq!(inspected.homes.first().ok_or("home")?.marker_version, Some(version));
        assert!(inspected.homes.first().ok_or("home")?.drift.is_empty());
    }
    assert_eq!(report.lock.schema_version, 6);
    Ok(())
}
#[test]
fn skill_guards_refuse_hidden_unicode_secrets_size_and_bad_frontmatter() -> Result {
    for payload in [
        "---\nname: helper\ndescription: Useful\n---\n\u{202e}attack",
        "---\nname: helper\ndescription: Useful\n---\n-----BEGIN OPENSSH PRIVATE KEY-----",
        "---\nname: Bad_Name\ndescription: Useful\n---\n",
    ] {
        let f = Fixture::new()?;
        write(&f.repo, "skills/helper/SKILL.md", payload)?;
        f.commit()?;
        assert!(f.manager().install_profile(f.request()?).is_err());
    }
    let f = Fixture::new()?;
    write(&f.repo, "skills/helper/SKILL.md", "x".repeat(24577))?;
    f.commit()?;
    assert!(f.manager().install_profile(f.request()?).is_err());
    Ok(())
}
#[cfg(unix)]
#[test]
fn git_symlinks_and_local_surface_symlinks_are_refused() -> Result {
    use std::os::unix::fs::symlink;
    let f = Fixture::new()?;
    symlink("ROOT.md", f.repo.join("escape"))?;
    f.commit()?;
    assert!(f.manager().install_profile(f.request()?).is_err());
    fs::remove_file(f.repo.join("escape"))?;
    f.commit()?;
    f.manager().install_profile(f.request()?)?;
    let path = f.home.join("environments/starter/codex_cli/AGENTS.md");
    fs::remove_file(&path)?;
    symlink(f.repo.join("ROOT.md"), path)?;
    assert!(f.manager().profile_status("starter")?.homes.homes.iter().any(|h| !h.drift.is_empty()));
    Ok(())
}
#[test]
fn launch_runtime_roundtrip_fallback_and_provider_helpers() -> Result {
    let temporary = temp()?;
    let root = temporary.path();
    fs::create_dir_all(root.join(".archon/sanctuary"))?;
    assert_eq!(SeatStore::discover_from(root)?.sanctuary_home, root.join(".curator/host"));
    fs::create_dir_all(root.join(".haligward/sanctuary"))?;
    assert_eq!(SeatStore::discover_from(root)?.sanctuary_home, root.join(".curator/host"));
    fs::create_dir_all(root.join(".curator/host"))?;
    let store = SeatStore::discover_from(root)?;
    assert_eq!(store.sanctuary_home, root.join(".curator/host"));
    let spec = LaunchSpec::parse(&serde_json::to_vec(
        &json!({"version":"launch-spec/v1","seat":"desk","environment":"starter","harness":"codex_cli","model":"model-one","effort":"high","permissions":"native","backend":"tmux"}),
    )?)?;
    let runtime = RuntimeSnapshot::parse(&serde_json::to_vec(
        &json!({"version":"seat-runtime/v1","seat":"desk","profile_rev":"sha256:abc","started_at":"2026-12-04T10:00:00Z","exit_status":0}),
    )?)?;
    store.write_launch(&spec)?;
    store.write_runtime(&runtime)?;
    assert_eq!(store.read_launch("desk")?, spec);
    assert_eq!(store.read_runtime("desk")?, runtime);
    assert!(store.read_launch("../outside").is_err());
    let req = launch::build_launch_compile_request(spec.clone(), Some(runtime), Some("starter".into()), None, None);
    assert_eq!(req.spec, Some(spec));
    assert_eq!(req.env_id.as_deref(), Some("starter"));
    let drift: DriftReport = serde_json::from_value(
        json!({"checked_at":"2026-12-04T10:00:00Z","healthy":false,"error_count":1,"warn_count":0,"harnesses":null}),
    )?;
    assert!(launch::render_drift_report(&drift).contains("1 errors"));
    Ok(())
}
#[test]
fn runtime_guide_is_deterministic_with_models_reasoning_credentials_and_tiers() -> Result {
    let config = MachineConfig::parse(&serde_json::to_vec(
        &json!({"schema_version":12,"skills_root":"skills","projects":{},"runtimes":{"codex_cli":{"enabled":true,"credential_store":"native","allowed_models":[{"id":"model-one","tiers":["lead","heavy"],"reasoning":["high","xhigh"]}]},"claude_code":{"enabled":false,"allowed_models":[{"id":"hidden","tiers":["fast"]}]}},"environments":{"credential_store":{"*":{"codex_cli":"keychain"}}}}),
    )?)?;
    let guide = launch::render_runtime_guide(&config);
    assert_eq!(guide, launch::render_runtime_guide(&config));
    assert!(guide.contains("model-one"));
    assert!(guide.contains("high, xhigh"));
    assert!(guide.contains("keychain"));
    assert!(guide.contains("| lead | codex_cli / model-one |"));
    assert!(!guide.contains("hidden"));
    Ok(())
}
#[test]
fn store_tampering_is_detected_offline() -> Result {
    let f = Fixture::installed()?;
    for entry in fs::read_dir(f.home.join("store"))? {
        let path = entry?.path().join("ROOT.md");
        if path.is_file() {
            fs::write(path, "forged")?;
        }
    }
    assert!(f.manager().compose_profile("starter").is_err());
    Ok(())
}

// Claim: script guards only warn (a shebang-less, non-executable script installs); a Git 100755
// script and a 100755 reference both materialize `0o600` in every enabled harness, and an
// out-of-band `chmod 0o700` is drift in that home only, still found from the lock after the
// marker's `surfaces.skills` (the only marker-driven mode check) is deleted (HW-SKILL-003).
#[cfg(unix)]
#[test]
fn inert_skill_files_materialize_0o600_and_exec_bit_is_drift() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new()?;
    let mut root = f.root()?;
    set(&mut root, "/requires/skills/helper/files/include", json!(["SKILL.md", "references", "scripts"]))?;
    f.set_root(root)?;
    write(
        &f.repo,
        "skills/helper/agent-skill.json",
        serde_json::to_vec(
            &json!({"schema_version":2,"name":"helper","files":{"include":["SKILL.md","references","scripts"],"exclude":["references/private.txt"]}}),
        )?,
    )?;
    write(&f.repo, "skills/helper/scripts/check.sh", "echo missing-shebang\n")?;
    f.commit()?;
    f.manager().install_profile(f.request()?)?;
    write(&f.repo, "skills/helper/scripts/check.sh", "#!/bin/sh\necho inert-fixture\n")?;
    for path in ["scripts/check.sh", "references/public.txt"] {
        fs::set_permissions(f.repo.join("skills/helper").join(path), fs::Permissions::from_mode(0o755))?;
    }
    f.commit()?;
    f.manager().install_profile(f.request()?)?;
    let env = f.home.join("environments/starter");
    for home in ["antigravity/config", "claude_code", "codex_cli", "kimi_code", "pi"] {
        for path in ["scripts/check.sh", "references/public.txt"] {
            let mode = fs::metadata(env.join(home).join("skills/helper").join(path))?.permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{home}/{path}");
        }
    }
    fs::set_permissions(env.join("codex_cli/skills/helper/scripts/check.sh"), fs::Permissions::from_mode(0o700))?;
    let status = f.manager().profile_status("starter")?;
    let drifted: Vec<_> = status.homes.homes.iter().filter(|h| !h.drift.is_empty()).map(|h| h.harness.as_str()).collect();
    assert_eq!(drifted, vec!["codex_cli"]);
    let marker = env.join("codex_cli/.agent-environment.json");
    let mut tampered: Value = serde_json::from_slice(&fs::read(&marker)?)?;
    tampered.pointer_mut("/surfaces").and_then(Value::as_object_mut).ok_or("surfaces")?.remove("skills");
    fs::write(&marker, serde_json::to_vec(&tampered)?)?;
    let status = f.manager().profile_status("starter")?;
    let codex = status.homes.homes.iter().find(|h| h.harness == "codex_cli").ok_or("codex_cli")?;
    assert!(codex.drift.iter().any(|d| d == "skills: helper/scripts/check.sh: mode UnsupportedExecutableSkill"), "{:?}", codex.drift);
    Ok(())
}
#[test]
fn interrupted_rename_journal_rolls_back_and_recovery_is_idempotent() -> Result {
    let f = Fixture::new()?;
    let mut req = f.request()?;
    req.enabled_mask = HARNESS_CODEX_CLI_BIT;
    f.manager().install_profile(req)?;
    let lock = fs::read(f.home.join("profiles/starter/lock.json"))?;
    let stage = f.home.join(".publication");
    fs::create_dir_all(stage.join("backup"))?;
    fs::rename(f.home.join("profiles/starter"), stage.join("backup/profile"))?;
    fs::rename(f.home.join("environments/starter/codex_cli"), stage.join("backup/codex_cli"))?;
    write(&f.home, "environments/starter/pi/keep", "legacy")?;
    let record = json!({"name":"starter","enabled_mask":HARNESS_CODEX_CLI_BIT,"committed":false,"preimages":{"profile":"present","codex_cli":"present"}});
    write(&f.home, ".publication.json", serde_json::to_vec(&record)?)?;
    f.manager().recover_publication()?;
    f.manager().recover_publication()?;
    assert_eq!(fs::read(f.home.join("profiles/starter/lock.json"))?, lock);
    assert_eq!(fs::read(f.home.join("environments/starter/pi/keep"))?, b"legacy");
    assert!(f.manager().profile_status("starter")?.homes.homes.iter().all(|h| h.drift.is_empty()));
    assert!(!stage.exists());
    assert!(!f.home.join(".publication.json").exists());
    Ok(())
}
#[test]
fn closure_budget_stops_resolution_before_publication() -> Result {
    let f = Fixture::new()?;
    for index in 0..256 {
        let name = format!("node-{index:03}");
        let next = if index < 255 {
            json!({"contexts":{format!("node-{:03}",index+1):{"directory":format!("nodes/{:03}",index+1)}}})
        } else {
            json!({})
        };
        f.manifest(&format!("nodes/{index:03}/agent-context.json"), json!({"schema_version":1,"name":name,"version":"1.0.0","requires":next}))?;
    }
    let mut root = f.root()?;
    set(&mut root, "/requires", json!({"contexts":{"node-000":{"directory":"nodes/000"}}}))?;
    f.set_root(root)?;
    assert!(matches!(f.manager().install_profile(f.request()?), Err(ProfileError::Core(CoreError::ClosureBudgetExceeded))));
    assert!(!f.home.join("profiles/starter").exists());
    Ok(())
}

#[test]
fn sync_and_remove_recover_before_loading_metadata() -> Result {
    let f = Fixture::installed()?;
    let path = "profiles/starter/metadata.json";
    for remove in [false, true] {
        let hash = format!("file:{}", json_ccj::sha256_hex(&fs::read(f.home.join(path))?));
        fs::create_dir_all(f.home.join(".publication/backup"))?;
        fs::rename(f.home.join(path), f.home.join(".publication/backup/meta"))?;
        let journal = json!({"name":"starter","enabled_mask":HARNESS_ALL_MASK,"committed":false,"preimages":{"meta":hash},
            "targets":{"meta":{"path":path,"source":null}},"track_touched":true,"touched":["meta"],"atomic_noreplace":true});
        write(&f.home, ".publication.json", json_ccj::canonical(&journal)?)?;
        if remove { f.manager().remove_profile("starter")?; } else { f.manager().sync_profile("starter", f.config()?)?; }
        assert_eq!(f.home.join(path).exists(), !remove);
        assert!(!f.home.join(".publication.json").exists());
    }
    Ok(())
}
#[test]
fn effective_sync_after_removal_does_not_recreate_the_profile() -> Result {
    let f = Fixture::installed()?;
    let loaded = f.store().load_effective()?;
    let manager = f.manager();
    manager.remove_profile("starter")?;
    let result = manager.sync_profile_effective("starter", None, &loaded, HARNESS_ALL_MASK, None);
    assert!(matches!(result, Err(ProfileError::Core(CoreError::EvidenceUnavailable))));
    assert!(!f.home.join("profiles/starter").exists());
    Ok(())
}
#[test]
fn sync_tracks_new_signed_revision_and_remove_preserves_legacy() -> Result {
    let f = Fixture::new()?;
    let manager = f.manager();
    let before = manager.install_profile(f.request()?)?;
    for harness in ["claude_code", "codex_cli", "antigravity", "kimi_code", "pi"] {
        write(&f.home, &format!("environments/starter/{harness}/auth.json"), "runtime-secret-sentinel")?;
        write(&f.home, &format!("environments/starter/{harness}/sessions/s1.json"), "runtime-session-sentinel")?;
    }
    write(&f.home, "environments/starter/codex_cli/skills/unmanaged/keep", "unmanaged skill")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink("/absent-runtime-link", f.home.join("environments/starter/claude_code/runtime-link"))?;

    write(&f.repo, "ROOT.md", "Updated signed root.\n")?;
    f.commit()?;
    let after = manager.sync_profile("starter", f.config()?)?;
    assert_ne!(before.lock_sha256, after.lock_sha256);
    for harness in ["claude_code", "codex_cli", "antigravity", "kimi_code", "pi"] {
        let home = f.home.join("environments/starter").join(harness);
        assert_eq!(fs::read(home.join("auth.json"))?, b"runtime-secret-sentinel");
        assert_eq!(fs::read(home.join("sessions/s1.json"))?, b"runtime-session-sentinel");
    }

    assert!(String::from_utf8(manager.compose_profile("starter")?)?.contains("Updated signed root."));
    write(&f.home, "environments/starter/opencode/keep", "legacy")?;
    write(&f.home, "environments/starter/pi/keep", "legacy")?;
    manager.remove_profile("starter")?;
    for harness in ["claude_code", "codex_cli", "antigravity", "kimi_code", "pi"] {
        let home = f.home.join("environments/starter").join(harness);
        assert_eq!(fs::read(home.join("auth.json"))?, b"runtime-secret-sentinel");
        assert_eq!(fs::read(home.join("sessions/s1.json"))?, b"runtime-session-sentinel");
    }
    assert_eq!(fs::read(f.home.join("environments/starter/codex_cli/skills/unmanaged/keep"))?, b"unmanaged skill");

    assert!(manager.list_profiles()?.is_empty());
    assert!(!f.home.join("environments/starter/codex_cli/.agent-environment.json").exists());
    assert!(f.home.join("environments/starter/opencode/keep").exists());
    assert!(f.home.join("environments/starter/pi/keep").exists());
    Ok(())
}
#[test]
fn forged_surface_marker_cannot_hide_installed_context_drift() -> Result {
    let f = Fixture::installed()?;
    let home = f.home.join("environments/starter/codex_cli");
    let changed = b"forged content\n";
    fs::write(home.join("AGENTS.md"), changed)?;
    let path = home.join(".agent-environment.json");
    let mut marker = json_ccj::parse(&fs::read(&path)?)?;
    set(
        &mut marker,
        "/surfaces/root-context/content_sha256",
        json!(json_ccj::tree_hash(&BTreeMap::from([("AGENTS.md".into(), changed.to_vec())]), 2)?),
    )?;
    fs::write(path, json_ccj::canonical(&marker)?)?;
    assert!(
        f.manager()
            .profile_status("starter")?
            .homes
            .homes
            .iter()
            .any(|h| h.harness == "codex_cli" && !h.drift.is_empty())
    );
    Ok(())
}

// Claim: an unsigned local install never borrows the network cache of the identity it names:
// the permissive path route pins working-tree state and creates no Git cache at all, the
// hardened route refuses without signers, and a signed local fetch uses its own path-keyed cache.
#[test]
fn local_source_cannot_borrow_unsigned_network_authority_or_cache() -> Result {
    let f = Fixture::new()?;
    let mut req = f.request()?;
    let mut config = req.config.raw().clone();
    set(&mut config, "/security_posture", json!("permissive"))?;
    set(&mut config, "/environments/require_source_signers", json!(false))?;
    set(&mut config, "/environments/source_signers", json!({}))?;
    set(&mut config, "/allowed_sources", json!(["example.com/team"]))?;
    req.config = MachineConfig::parse(&serde_json::to_vec(&config)?)?;
    let mut root = f.root()?;
    set(&mut root, "/requires", json!({}))?;
    set(&mut root, "/weights", json!({}))?;
    f.set_root(root)?;
    let report = f.manager().install_profile(req.clone())?;
    let member = report.lock.members.first().ok_or("root member")?;
    assert_eq!((member.commit.as_str(), member.source.as_str(), member.state_sha256.len()), ("", "", 64));
    assert!(!f.home.join("repos").exists() && !f.home.join("local-repos").exists());
    let mut hardened = req.config.raw().clone();
    set(&mut hardened, "/security_posture", json!("hardened"))?;
    set(&mut hardened, "/environments/require_source_signers", json!(true))?;
    req.config = MachineConfig::parse(&serde_json::to_vec(&hardened)?)?;
    let other = temp()?;
    let refused = ProfileManager::new(other.path().join("home")).install_profile(req);
    assert!(matches!(refused, Err(ProfileError::Core(CoreError::SourceSignersMissing))));
    let id = SourceId::parse("example.com/team/profile")?;
    let network = gitops::repo_cache_dir(&f.home, &id);
    assert!(!network.exists());
    let local = f.cached()?;
    assert_eq!(local, gitops::local_cache_dir(&f.home, f.repo.to_str().ok_or("path")?)?);
    assert_ne!(network, local);
    assert!(!network.exists());
    assert_eq!(run(&local, &["config", "--get", "remote.origin.url"])?, f.repo.to_str().ok_or("path")?);
    // Local clones must not retain alternates or hardlink the original objects.
    assert!(!local.join("objects/info/alternates").exists());
    Ok(())
}

#[test]
fn only_explicit_refs_are_admitted_and_deleted_refs_are_pruned() -> Result {
    let f = Fixture::new()?;
    run(&f.repo, &["tag", "obsolete"])?;
    run(&f.repo, &["branch", "obsolete"])?;
    let repo = f.cached()?;
    let commit = run(&f.repo, &["rev-parse", "HEAD"])?;
    assert_eq!(gitops::resolve_commit(&repo, &commit)?.commit, commit);
    for reference in [
        "main",
        "HEAD",
        "FETCH_HEAD",
        "HEAD~1",
        "@{0}",
        ":/fixture",
        "refs/heads/main~0",
        "refs/tags/../main",
    ] {
        assert!(gitops::resolve_commit(&repo, reference).is_err(), "{reference}");
    }
    assert!(gitops::resolve_commit(&repo, commit.get(..12).ok_or("short oid")?).is_err());
    run(&f.repo, &["tag", "-d", "obsolete"])?;
    run(&f.repo, &["branch", "-D", "obsolete"])?;
    f.cached()?;
    assert!(gitops::resolve_commit(&repo, "refs/tags/obsolete").is_err());
    assert!(gitops::resolve_commit(&repo, "refs/heads/obsolete").is_err());
    assert!(gitops::resolve_commit(&repo, "refs/tags/main").is_err());
    Ok(())
}

#[test]
fn signed_tag_object_cannot_be_replayed_under_another_tag_name() -> Result {
    let f = Fixture::new()?;
    run(&f.repo, &["tag", "-s", "v1", "-m", "release"])?;
    let original = run(&f.repo, &["rev-parse", "refs/tags/v1"])?;
    run(&f.repo, &["update-ref", "refs/tags/v2", &original])?;
    let repo = f.cached()?;
    assert!(matches!(
        gitops::resolve_commit(&repo, "refs/tags/v2"),
        Err(ProfileError::Invalid("tag name binding mismatch"))
    ));
    let mut replay = gitops::resolve_commit(&repo, "refs/tags/v1")?;
    replay.expected_tag = Some("v2".into());
    let key = parse_public_key(&f.key)?;
    assert!(matches!(
        gitops::verify_git_object_trust(&repo, &replay, Posture::Hardened, true, true, &[key]),
        Err(ProfileError::Invalid("tag name binding mismatch"))
    ));
    Ok(())
}

fn git_input(repo: &Path, args: &[&str], raw: &[u8]) -> Result<std::process::Output> {
    let mut child = Command::new("git").arg("-C").arg(repo).args(args)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    child.stdin.take().ok_or("stdin")?.write_all(raw)?;
    Ok(child.wait_with_output()?)
}
fn git_object(repo: &Path, kind: &str, raw: &[u8]) -> Result<String> {
    let output = git_input(repo, &["hash-object", "-w", "-t", kind, "--stdin"], raw)?;
    assert!(output.status.success());
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

#[test]
fn signature_headers_stop_at_message_and_unsigned_tags_follow_posture() -> Result {
    let f = Fixture::new()?;
    run(&f.repo, &["-c", "commit.gpgsign=false", "commit", "--allow-empty", "-m", "message contains gpgsig text"])?;
    run(&f.repo, &["-c", "tag.gpgsign=false", "tag", "-a", "unsigned", "-m", "unsigned tag"])?;
    let repo = f.cached()?;
    for reference in ["refs/heads/main", "refs/tags/unsigned"] {
        let resolved = gitops::resolve_commit(&repo, reference)?;
        let receipt = gitops::verify_git_object_trust(&repo, &resolved, Posture::Permissive, true, false, &[])?;
        assert_eq!(receipt.outcome, gitops::SourcePolicyOutcome::PermissiveUnsigned);
        assert!(receipt.into_proof().is_none());
        assert!(gitops::verify_git_object_trust(&repo, &resolved, Posture::Hardened, true, true, &[]).is_err());
    }
    let raw = run(&f.repo, &["cat-file", "commit", "HEAD"])?;
    // `HW-PARITY-003`: a matching header is never parsed without signer authority, but refuses as
    // a non-SSH format once verification is active; a mismatched header kind always refuses.
    let key = parse_public_key(&f.key)?;
    for (header, permissive_ok) in [("gpgsig broken", true), ("gpgsig-sha256 broken", false)] {
        let malformed = raw.replacen("\n\n", &format!("\n{header}\n\n"), 1);
        let object = git_object(&f.repo, "commit", malformed.as_bytes())?;
        run(&f.repo, &["update-ref", "refs/heads/malformed", &object])?;
        f.cached()?;
        let resolved = gitops::resolve_commit(&repo, "refs/heads/malformed")?;
        let permissive = gitops::verify_git_object_trust(&repo, &resolved, Posture::Permissive, true, false, &[]);
        assert_eq!(permissive.is_ok(), permissive_ok, "{header}");
        let hardened = gitops::verify_git_object_trust(&repo, &resolved, Posture::Hardened, true, true, std::slice::from_ref(&key));
        assert!(hardened.is_err(), "{header}");
    }
    let raw_tag = run(&f.repo, &["cat-file", "tag", "refs/tags/unsigned"])?;
    for header in [
        "tag unsigned",
        "tagger Duplicate <test@example.invalid> 0 +0000",
    ] {
        let malformed = raw_tag.replacen("\n\n", &format!("\n{header}\n\n"), 1);
        let object = git_object(&f.repo, "tag", malformed.as_bytes())?;
        run(&f.repo, &["update-ref", "refs/tags/unsigned", &object])?;
        f.cached()?;
        assert!(matches!(gitops::resolve_commit(&repo, "refs/tags/unsigned"), Err(ProfileError::Invalid("tag headers"))));
    }
    Ok(())
}

#[test]
fn existing_live_marker_overflow_and_invalid_skills_root_close_before_replacement() -> Result {
    let f = Fixture::installed()?;
    let home = f.home.join("environments/starter/codex_cli");
    let marker = home.join(".agent-environment.json");
    let original = fs::read(&marker)?;
    let mut invalid: Value = serde_json::from_slice(&original)?;
    set(&mut invalid, "/version", json!(65540))?;
    fs::write(&marker, serde_json::to_vec(&invalid)?)?;
    write(&home, "auth.json", "keep")?;
    assert!(f.manager().sync_profile("starter", f.config()?).is_err());
    assert!(f.manager().remove_profile("starter").is_err());
    assert_eq!(fs::read(home.join("auth.json"))?, b"keep");
    fs::write(&marker, original)?;
    fs::remove_dir_all(home.join("skills"))?;
    write(&home, "skills", "not a directory")?;
    assert!(f.manager().sync_profile("starter", f.config()?).is_err());
    assert_eq!(fs::read(home.join("skills"))?, b"not a directory");
    Ok(())
}

#[test]
fn missing_posture_on_modern_schema_still_requires_signers() -> Result {
    let f = Fixture::new()?;
    let mut req = f.request()?;
    let mut config = req.config.raw().clone();
    config
        .as_object_mut()
        .ok_or("config")?
        .remove("security_posture");
    set(&mut config, "/environments/require_source_signers", json!(false))?;
    req.config = MachineConfig::parse(&serde_json::to_vec(&config)?)?;
    assert!(matches!(f.manager().install_profile(req), Err(ProfileError::Core(CoreError::HardenedFloorViolation))));
    set(&mut config, "/security_posture", json!("hardend"))?;
    assert!(MachineConfig::parse(&serde_json::to_vec(&config)?).is_err());
    Ok(())
}

#[test]
fn skill_manifest_name_must_match_valid_alias() -> Result {
    let f = Fixture::new()?;
    f.manifest("skills/helper/agent-skill.json", json!({"schema_version":2,"name":"different"}))?;
    f.commit()?;
    assert!(matches!(f.manager().install_profile(f.request()?), Err(ProfileError::Invalid("skill name mismatch"))));
    Ok(())
}

#[cfg(unix)]
#[test]
fn non_utf8_paths_outside_selected_tree_are_ignored() -> Result {
    let f = Fixture::new()?;
    // APFS rejects non-UTF-8 filenames at the filesystem boundary. Construct the
    // immutable tree directly so this test covers Git bytes on every host.
    let output = Command::new("git")
        .arg("-C")
        .arg(&f.repo)
        .args(["ls-tree", "-z", "HEAD"])
        .output()?;
    assert!(output.status.success());
    let blob = git_object(&f.repo, "blob", b"unrelated")?;
    let mut listing = output.stdout;
    listing.extend(format!("100644 blob {blob}\t").as_bytes());
    listing.extend([0xff, 0xfe, 0]);
    let output = git_input(&f.repo, &["mktree", "-z"], &listing)?;
    assert!(output.status.success());
    let tree = String::from_utf8(output.stdout)?;
    let commit = git_object(&f.repo, "commit", format!("tree {}\nauthor Test <test@example.invalid> 0 +0000\ncommitter Test <test@example.invalid> 0 +0000\n\nraw paths\n", tree.trim()).as_bytes())?;
    run(&f.repo, &["update-ref", "refs/heads/raw-tree", &commit])?;
    let repo = f.cached()?;
    let files = gitops::extract_tree_files(&repo, &commit, "contexts/base")?;
    assert_eq!(files.len(), 2);
    assert!(gitops::extract_tree_files(&repo, &commit, "").is_err());
    Ok(())
}

#[test]
fn tree_case_fold_collision_is_refused_explicitly() -> Result {
    let f = Fixture::new()?;
    // mktree constructs a collision even on a case-insensitive worktree.
    let blob = git_object(&f.repo, "blob", b"data")?;
    let listing = format!("100644 blob {blob}\tSKILL.md\n100644 blob {blob}\tskill.md\n");
    let output = git_input(&f.repo, &["mktree"], listing.as_bytes())?;
    assert!(output.status.success());
    let tree = String::from_utf8(output.stdout)?;
    let commit = git_object(&f.repo, "commit", format!("tree {}\nauthor Test <test@example.invalid> 0 +0000\ncommitter Test <test@example.invalid> 0 +0000\n\ncollision\n", tree.trim()).as_bytes())?;
    run(&f.repo, &["update-ref", "refs/heads/collision", &commit])?;
    let repo = f.cached()?;
    assert!(matches!(
        gitops::extract_tree_files(&repo, &commit, ""),
        Err(ProfileError::Invalid("git tree case-fold collision refused"))
    ));
    Ok(())
}

#[test]
fn legacy_seat_tiers_remain_read_only_with_per_file_fallback() -> Result {
    let temporary = temp()?;
    let root = temporary.path();
    let spec = LaunchSpec::parse(&serde_json::to_vec(&json!({
        "version":"launch-spec/v1","seat":"desk","environment":"starter",
        "harness":"codex_cli","model":"one","effort":"high","permissions":"native","backend":"tmux"
    }))?)?;
    let runtime = RuntimeSnapshot::parse(&serde_json::to_vec(&json!({
        "version":"seat-runtime/v1","seat":"desk","profile_rev":"sha256:abc",
        "started_at":"2026-12-04T10:00:00Z","exit_status":0
    }))?)?;
    write(root, ".haligward/sanctuary/sessions/desk/launch.json", json_ccj::canonical(&spec)?)?;
    write(root, ".archon/sanctuary/sessions/desk/runtime.json", json_ccj::canonical(&runtime)?)?;
    let store = SeatStore::discover_from(root)?;
    assert_eq!(store.read_launch("desk")?, spec);
    assert_eq!(store.read_runtime("desk")?, runtime);
    store.write_launch(&spec)?;
    store.write_runtime(&runtime)?;
    assert!(root.join(".curator/host/sessions/desk/launch.json").exists());
    assert!(root.join(".curator/host/sessions/desk/runtime.json").exists());
    assert!(!root.join(".archon/sanctuary/sessions/desk/launch.json").exists());
    assert!(!root.join(".haligward/sanctuary/sessions/desk/runtime.json").exists());
    for tier in [".archon", ".haligward"] {
        for suffix in ["", "sanctuary", "sanctuary/nested/.haligward/sanctuary"] {
            let mut explicit = SeatStore::new(root.join(tier).join(suffix));
            // This public discovery field does not grant write authority.
            explicit.sanctuary_home = root.join(tier).join("sanctuary");
            explicit.write_launch(&spec)?;
            explicit.write_runtime(&runtime)?;
        }
        assert!(!root.join(tier).join(".curator").exists());
    }
    assert!(!root.join(".archon/sanctuary/sessions/desk/launch.json").exists());
    assert!(!root.join(".haligward/sanctuary/sessions/desk/runtime.json").exists());
    Ok(())
}

#[test]
fn runtime_guide_profile_credentials_override_wildcard_and_escape_cells() -> Result {
    let config = MachineConfig::parse(&serde_json::to_vec(&json!({
        "schema_version":12,"skills_root":"skills","projects":{},
        "runtimes":{"codex_cli":{"enabled":true,"credential_store":"native"}},
        "environments":{"current_profile":"starter",
            "credential_store":{"*":{"codex_cli":"file"},"starter":{"codex_cli":"keychain"}}}
    }))?)?;
    assert!(launch::render_runtime_guide(&config).contains("| keychain |"));
    assert!(launch::render_runtime_guide_for_profile(&config, Some("different")).contains("| file |"));
    // Provider compilation has no environment/argv overrides supplied by this boundary.
    let spec = LaunchSpec::parse(&serde_json::to_vec(&json!({
        "version":"launch-spec/v1","seat":"desk","environment":"starter","harness":"claude_code"
    }))?)?;
    let request = launch::build_launch_compile_request(spec, None, None, None, None);
    assert!(request.native_args.is_none());
    assert!(request.env.is_none());
    Ok(())
}

#[test]
fn effective_profile_policy_keeps_system_floor_and_locked_source_authority() -> Result {
    use curator_shell::profiles::merge_profile_config;
    use curator_wire::config::SystemConfig;
    let user = MachineConfig::parse(&serde_json::to_vec(&json!({
        "schema_version":2, "skills_root":"skills", "projects":{}, "security_posture":"permissive", "allowed_sources":["example.com/untrusted"]
    }))?)?;
    let system = SystemConfig::parse(&serde_json::to_vec(&json!({
        "schema_version":12, "security_posture":"hardened", "allowed_sources":["example.com/trusted"],
        "environments":{"credential_store":{"*":{"codex_cli":"keychain"}}},
        "locked":["allowed_sources"]
    }))?)?;
    let effective = merge_profile_config(&user, Some(&system))?;
    assert_eq!(effective.raw().get("security_posture"), Some(&json!("hardened")));
    assert_eq!(effective.raw().get("allowed_sources"), Some(&json!(["example.com/trusted"])));
    assert_eq!(effective.raw().pointer("/environments/credential_store/*/codex_cli"), Some(&json!("keychain")));
    let modern = MachineConfig::parse(b"{\"schema_version\":12,\"skills_root\":\"skills\",\"projects\":{}}")?;
    assert_eq!(merge_profile_config(&modern, None)?.raw().get("security_posture"), Some(&json!("hardened")));
    let default_system = SystemConfig::parse(b"{\"schema_version\":12}")?;
    assert_eq!(merge_profile_config(&user, Some(&default_system))?.raw().get("security_posture"), Some(&json!("hardened")));
    Ok(())
}

#[test]
fn recovery_uses_recorded_paths_even_when_mask_or_catalog_no_longer_matches() -> Result {
    for committed in [false, true] {
        let f = Fixture::new()?;
        let relative = "environments/starter/retired_harness/AGENTS.md";
        let key = json_ccj::sha256_hex(relative.as_bytes());
        write(&f.home, relative, "old")?;
        write(&f.home, "environments/starter/retired_harness/auth.json", "runtime")?;
        fs::create_dir_all(f.home.join(".publication/backup"))?;
        fs::rename(f.home.join(relative), f.home.join(".publication/backup").join(&key))?;
        write(
            &f.home,
            ".publication.json",
            serde_json::to_vec(&json!({
                "name":"starter","enabled_mask":0,"committed":committed,
                "preimages":{&key:"present"},
                "targets":{&key:{"path":relative,"source":null}}
            }))?,
        )?;
        f.manager().recover_publication()?;
        f.manager().recover_publication()?;
        if committed {
            assert!(!f.home.join(relative).exists());
        } else {
            assert_eq!(fs::read(f.home.join(relative))?, b"old");
        }
        assert_eq!(fs::read(f.home.join("environments/starter/retired_harness/auth.json"))?, b"runtime");
        assert!(!f.home.join(".publication.json").exists());
        assert!(!f.home.join(".publication").exists());
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_io_refuses_links_below_root_and_uses_private_permissions() -> Result {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let f = Fixture::installed()?;
    for relative in [
        "",
        "profiles",
        "profiles/starter",
        "environments/starter/codex_cli",
        "store",
    ] {
        assert_eq!(fs::metadata(f.home.join(relative))?.permissions().mode() & 0o777, 0o700);
    }
    let outside = f._temp.path().join("outside");
    fs::create_dir(&outside)?;
    write(&outside, "keep", "outside")?;
    let skill_root = f.home.join("environments/starter/codex_cli/skills");
    fs::remove_dir_all(&skill_root)?;
    symlink(&outside, &skill_root)?;
    assert!(f.manager().sync_profile("starter", f.config()?).is_err());
    assert!(f.manager().remove_profile("starter").is_err());
    assert_eq!(fs::read(outside.join("keep"))?, b"outside");
    Ok(())
}

#[test]
fn managed_settings_have_no_ambient_or_staging_paths() -> Result {
    let f = Fixture::installed()?;
    let settings = fs::read_to_string(f.home.join("environments/starter/claude_code/settings.json"))?;
    assert!(!settings.contains(".publication"));
    assert!(!settings.contains(f._temp.path().to_str().ok_or("temporary path")?));
    assert!(!settings.contains("**/environments"));
    let value: Value = serde_json::from_str(&settings)?;
    for path in value
        .get("claudeMdExcludes")
        .and_then(Value::as_array)
        .ok_or("exclusions")?
    {
        assert!(path.as_str().ok_or("path")?.starts_with("../"));
    }
    Ok(())
}

#[test]
fn replacing_and_removing_old_skill_entries_preserves_unmanaged_skills() -> Result {
    let f = Fixture::installed()?;
    let home = f.home.join("environments/starter/codex_cli");
    write(&home, "skills/local/keep", "unmanaged")?;
    let mut root = f.root()?;
    root.pointer_mut("/requires/skills")
        .and_then(Value::as_object_mut)
        .ok_or("skills")?
        .remove("helper");
    f.set_root(root)?;
    f.manager().sync_profile("starter", f.config()?)?;
    assert!(!home.join("skills/helper").exists());
    assert_eq!(fs::read(home.join("skills/local/keep"))?, b"unmanaged");
    f.manager().remove_profile("starter")?;
    assert_eq!(fs::read(home.join("skills/local/keep"))?, b"unmanaged");
    Ok(())
}

#[cfg(unix)]
#[test]
fn git_timeout_probe() -> Result {
    if std::env::var_os("CURATOR_TEST_TIMEOUT_PROBE").is_none() {
        return Ok(());
    }
    let source = SourceId::parse("example.com/team/profile")?;
    // A timeout is missing evidence (Close), never a usage error.
    let outcome = outcome(gitops::verify_cached_origin(Path::new("."), &source));
    assert_eq!(outcome, "evidence_unavailable|git timeout");
    Ok(())
}

#[cfg(unix)]
#[test]
fn git_timeout_kills_child_group_and_joins_pipe_readers() -> Result {
    use std::{os::unix::fs::PermissionsExt, time::{Duration, Instant}};
    let temporary = temp()?;
    let script = temporary.path().join("git");
    fs::write(&script, "#!/bin/sh\n/bin/sleep 30 &\nwait\n")?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700))?;
    let start = Instant::now();
    let probe = Command::new(std::env::current_exe()?)
        .args(["--exact", "git_timeout_probe", "--nocapture"])
        .env("CURATOR_TEST_TIMEOUT_PROBE", "1")
        .env("CURATOR_GIT_TIMEOUT_SECS", "3")
        .env("PATH", format!("{}:/usr/bin:/bin", temporary.path().display()))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let probe_pid = probe.id();
    // Observe the child before it is reaped, including a process still starting
    // its interpreter. No PID file depends on the mock reaching shell startup.
    let mut group = None;
    while group.is_none() && start.elapsed() < Duration::from_secs(5) {
        let snapshot = Command::new("/bin/ps")
            .args(["-axo", "pid=,ppid=,pgid="])
            .output()?;
        assert!(snapshot.status.success());
        for line in String::from_utf8(snapshot.stdout)?.lines() {
            let mut fields = line.split_whitespace();
            let pid = fields.next().and_then(|value| value.parse::<i32>().ok());
            let parent = fields.next().and_then(|value| value.parse::<u32>().ok());
            let pgid = fields.next().and_then(|value| value.parse::<i32>().ok());
            if parent == Some(probe_pid) && pid == pgid {
                group = pgid;
                break;
            }
        }
        if group.is_none() {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let output = probe.wait_with_output()?;
    assert!(
        output.status.success(),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(start.elapsed() < Duration::from_secs(15));
    let pgid = nix::unistd::Pid::from_raw(group.ok_or("Git process group was not observed")?);
    let deadline = Instant::now() + Duration::from_secs(3);
    while nix::sys::signal::killpg(pgid, None).is_ok() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(nix::sys::signal::killpg(pgid, None), Err(nix::errno::Errno::ESRCH));
    Ok(())
}

#[test]
fn sha256_commits_require_the_matching_signature_header() -> Result {
    let f = Fixture::new()?;
    let source = f._temp.path().join("sha256");
    fs::create_dir(&source)?;
    run(&source, &["init", "-q", "--object-format=sha256", "--initial-branch=main"])?;
    let tree = run(&source, &["mktree"])?;
    let payload = format!(
        "tree {tree}\nauthor Test <test@example.invalid> 0 +0000\ncommitter Test <test@example.invalid> 0 +0000\n\nunsigned message mentioning gpgsig\n"
    );
    let id = SourceId::parse("example.com/team/sha256")?;
    let cache = gitops::repo_cache_dir(&f.home, &id);
    for header in [None, Some("gpgsig broken"), Some("gpgsig-sha256 broken")] {
        let raw = if let Some(header) = header {
            payload.replacen("\n\n", &format!("\n{header}\n\n"), 1)
        } else {
            payload.clone()
        };
        let commit = git_object(&source, "commit", raw.as_bytes())?;
        assert_eq!(commit.len(), 64);
        run(&source, &["update-ref", "refs/heads/main", &commit])?;
        let repo = gitops::fetch_or_open_repo(&cache, source.to_str().ok_or("source")?, &id)?;
        let resolved = gitops::resolve_commit(&repo, "refs/heads/main")?;
        assert!(gitops::resolve_commit(&repo, commit.get(..40).ok_or("abbreviated sha256 oid")?).is_err());
        assert_eq!(gitops::resolve_commit(&repo, &commit)?.object, commit);
        // Without signer authority the matching `gpgsig-sha256` header is not parsed; the
        // SHA-1 `gpgsig` header on a SHA-256 object is still a malformed object.
        let trust = gitops::verify_git_object_trust(&repo, &resolved, Posture::Permissive, true, false, &[]);
        assert_eq!(trust.is_ok(), header != Some("gpgsig broken"), "{header:?}");
        if header.is_some() {
            let key = parse_public_key(&f.key)?;
            assert!(gitops::verify_git_object_trust(&repo, &resolved, Posture::Hardened, true, true, &[key]).is_err());
        }
    }
    let mut signer = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-n", "git", "-f"])
        .arg(f._temp.path().join("signer"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    signer
        .stdin
        .take()
        .ok_or("stdin")?
        .write_all(payload.as_bytes())?;
    let output = signer.wait_with_output()?;
    assert!(output.status.success());
    let signature = String::from_utf8(output.stdout)?;
    let mut lines = signature.lines();
    let mut header = format!("gpgsig-sha256 {}\n", lines.next().ok_or("signature")?);
    for line in lines {
        header.push_str(&format!(" {line}\n"));
    }
    let raw = payload.replacen("\n\n", &format!("\n{header}\n"), 1);
    let commit = git_object(&source, "commit", raw.as_bytes())?;
    run(&source, &["update-ref", "refs/heads/main", &commit])?;
    let repo = gitops::fetch_or_open_repo(&cache, source.to_str().ok_or("source")?, &id)?;
    let resolved = gitops::resolve_commit(&repo, "refs/heads/main")?;
    gitops::verify_git_object_trust(&repo, &resolved, Posture::Hardened, true, true, &[parse_public_key(&f.key)?])?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn system_temporary_alias_is_accepted_above_the_managed_root() -> Result {
    let temporary = tempfile::tempdir_in("/tmp")?;
    let manager = ProfileManager::new(temporary.path().join("managed"));
    manager.recover_publication()?;
    assert!(manager.home.is_dir());
    Ok(())
}

#[cfg(unix)]
#[test]
fn seat_store_admits_intra_tier_migration_symlink_and_refuses_escapes() -> Result {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let temporary = temp()?;
    let root = temporary.path();
    let canonical_root = fs::canonicalize(root)?;
    let spec = LaunchSpec::parse(&serde_json::to_vec(&json!({
        "version":"launch-spec/v1","seat":"desk","environment":"starter",
        "harness":"codex_cli","model":"one","effort":"high","permissions":"native","backend":"tmux"
    }))?)?;

    // Positive 1: migrated ~/.archon/sanctuary -> ~/.curator/session-host (owned by operator).
    let legacy_target = root.join(".curator/session-host");
    fs::create_dir_all(legacy_target.join("sessions/desk"))?;
    fs::set_permissions(&legacy_target, fs::Permissions::from_mode(0o700))?;
    write(root, ".curator/session-host/sessions/desk/launch.json", json_ccj::canonical(&spec)?)?;
    fs::create_dir_all(root.join(".archon"))?;
    fs::set_permissions(root.join(".archon"), fs::Permissions::from_mode(0o700))?;
    symlink(&legacy_target, root.join(".archon/sanctuary"))?;

    let store = SeatStore::discover_from(root)?;
    assert_eq!(store.active_home(), canonical_root.join(".curator/session-host"));
    assert_eq!(store.sanctuary_home, canonical_root.join(".curator/host"));
    assert_eq!(store.read_launch("desk")?, spec);
    // Writes stay strictly in .curator/host.
    store.write_launch(&spec)?;
    assert!(root.join(".curator/host/sessions/desk/launch.json").is_file());

    // Positive 2: direct ~/.curator/session-host without ~/.archon/sanctuary symlink.
    fs::remove_dir_all(root.join(".curator/host"))?;
    fs::remove_file(root.join(".archon/sanctuary"))?;
    let direct = SeatStore::discover_from(root)?;
    assert_eq!(direct.active_home(), canonical_root.join(".curator/session-host"));
    assert_eq!(direct.read_launch("desk")?, spec);

    // Negative 1: symlink pointing outside the closed 4-tier set -> PathEscapeRefused.
    let outside = tempfile::tempdir()?;
    fs::set_permissions(outside.path(), fs::Permissions::from_mode(0o700))?;
    symlink(outside.path(), root.join(".archon/sanctuary"))?;
    assert!(matches!(
        SeatStore::discover_from(root),
        Err(ProfileError::Core(curator_core::CoreError::PathEscapeRefused))
    ));
    fs::remove_file(root.join(".archon/sanctuary"))?;

    // Negative 2: relative traversal symlink outside operator_home -> PathEscapeRefused.
    symlink("../../outside-nonexistent-or-other", root.join(".archon/sanctuary"))?;
    assert!(matches!(
        SeatStore::discover_from(root),
        Err(ProfileError::Core(curator_core::CoreError::PathEscapeRefused))
    ));
    fs::remove_file(root.join(".archon/sanctuary"))?;

    // Negative 3: symlink to a subdirectory inside a legacy tier (not an exact tier root) -> PathEscapeRefused.
    symlink(legacy_target.join("sessions"), root.join(".archon/sanctuary"))?;
    assert!(matches!(
        SeatStore::discover_from(root),
        Err(ProfileError::Core(curator_core::CoreError::PathEscapeRefused))
    ));
    fs::remove_file(root.join(".archon/sanctuary"))?;

    // Negative 4: world-writable target directory (0o777) -> PathEscapeRefused.
    fs::set_permissions(&legacy_target, fs::Permissions::from_mode(0o777))?;
    assert!(matches!(
        SeatStore::discover_from(root),
        Err(ProfileError::Core(curator_core::CoreError::PathEscapeRefused))
    ));
    fs::set_permissions(&legacy_target, fs::Permissions::from_mode(0o700))?;

    // Negative 5: symlinked tier parent (.archon -> real dir) -> PathEscapeRefused.
    fs::remove_dir(root.join(".archon"))?;
    symlink(outside.path(), root.join(".archon"))?;
    assert!(matches!(
        SeatStore::discover_from(root),
        Err(ProfileError::Core(curator_core::CoreError::PathEscapeRefused))
    ));
    Ok(())
}

#[test]
fn alias_differs_from_root_package_and_legacy_source_json_reads_cleanly() -> Result {
    let f = Fixture::new()?;
    f.manifest("roles/writer/agent-context.json", json!({
        "schema_version": 2, "name": "ap-role-writer", "version": "1.3.0",
        "context": { "modules": [{ "path": "ROLE.md" }] },
        "requires": {
            "contexts": {
                "ap-layer-discipline": { "directory": "layers/discipline", "weight": 10 },
                "ap-cap-writer": { "directory": "capabilities/writer", "weight": 50 }
            }
        }
    }))?;
    write(&f.repo, "roles/writer/context/ROLE.md", "Role instructions.\n")?;
    f.manifest("layers/discipline/agent-context.json", json!({
        "schema_version": 2, "name": "ap-layer-discipline", "version": "0.1.6",
        "context": { "modules": [{ "path": "SHORT.md" }] },
        "requires": {}
    }))?;
    write(&f.repo, "layers/discipline/context/SHORT.md", "Discipline rules.\n")?;
    f.manifest("capabilities/writer/agent-context.json", json!({
        "schema_version": 2, "name": "ap-cap-writer", "version": "1.3.0",
        "context": { "modules": [{ "path": "CORE.md" }] }
    }))?;
    write(&f.repo, "capabilities/writer/context/CORE.md", "Writer craft.\n")?;
    let rev = f.commit()?;

    // Positive 1: profile alias ("writer") differs from root manifest name ("ap-role-writer").
    let mut req = f.request()?;
    req.name = "writer".into();
    req.directory = "roles/writer".into();
    req.ref_spec = rev.clone();
    let manager = f.manager();
    let report = manager.install_profile(req)?;
    assert_eq!(report.name, "writer");
    assert_eq!(report.lock.root, "ap-role-writer");
    assert_eq!(report.emitted_order, vec!["ap-role-writer", "ap-layer-discipline", "ap-cap-writer"]);
    let status = manager.profile_status("writer")?;
    assert!(status.homes.homes.iter().all(|h| h.drift.is_empty()));
    let composed = String::from_utf8(manager.compose_profile("writer")?)?;
    assert!(composed.contains("root: ap-role-writer 1.3.0 commit"));
    assert!(composed.find("Role instructions.") < composed.find("Discipline rules."));
    assert!(composed.find("Discipline rules.") < composed.find("Writer craft."));

    // Positive 2: empty req.name defaults to root manifest name ("ap-role-writer").
    let mut default_req = f.request()?;
    default_req.name = String::new();
    default_req.directory = "roles/writer".into();
    default_req.ref_spec = rev.clone();
    let default_report = manager.install_profile(default_req)?;
    assert_eq!(default_report.name, "ap-role-writer");
    assert_eq!(default_report.lock.root, "ap-role-writer");

    // Positive 3: legacy Go source.json + lock.json (without metadata.json) resolves cleanly.
    let legacy_dir = f.home.join("profiles/legacy-writer");
    fs::create_dir_all(&legacy_dir)?;
    fs::copy(f.home.join("profiles/writer/lock.json"), legacy_dir.join("lock.json"))?;
    fs::write(
        legacy_dir.join("source.json"),
        serde_json::to_vec(&json!({
            "kind": "git",
            "git": "example.com/team/profile",
            "directory": "roles/writer",
            "requirement": { "revision": rev }
        }))?,
    )?;
    let saved = manager.saved_install_inputs("legacy-writer")?;
    assert_eq!(saved.source, "https://example.com/team/profile");
    assert_eq!(saved.source_id, "example.com/team/profile");
    assert_eq!(saved.directory, "roles/writer");
    assert_eq!(saved.ref_spec, rev);
    assert!(manager.profile_graph_with_mask("legacy-writer", HARNESS_CODEX_CLI_BIT).is_ok());

    // Negative 1: ambiguous legacy source.json (both revision and tag) is refused.
    fs::write(
        legacy_dir.join("source.json"),
        serde_json::to_vec(&json!({
            "kind": "git",
            "git": "example.com/team/profile",
            "requirement": { "revision": rev, "tag": "v1.0.0" }
        }))?,
    )?;
    assert!(manager.saved_install_inputs("legacy-writer").is_err());

    // Negative 2: missing both metadata.json and source.json -> EvidenceUnavailable.
    fs::remove_file(legacy_dir.join("source.json"))?;
    assert!(matches!(
        manager.saved_install_inputs("legacy-writer"),
        Err(ProfileError::Core(CoreError::EvidenceUnavailable))
    ));

    // Negative 3: child dependency name mismatch is still refused strictly.
    f.manifest("capabilities/writer/agent-context.json", json!({
        "schema_version": 2, "name": "wrong-child-name", "version": "1.3.0",
        "context": { "modules": [{ "path": "CORE.md" }] }
    }))?;
    let bad_rev = f.commit()?;
    let mut bad_req = f.request()?;
    bad_req.name = "writer".into();
    bad_req.directory = "roles/writer".into();
    bad_req.ref_spec = bad_rev;
    assert!(matches!(manager.install_profile(bad_req), Err(ProfileError::Invalid("context name mismatch"))));
    Ok(())
}

#[test]
fn bug008_nameless_skill_manifest_triggers_transitive_skills_and_field_diagnostics() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new()?;
    // Inert v3 skill WITHOUT "name" in agent-skill.json, WITH triggers: in SKILL.md and executable script.
    f.manifest("skills/rust-testing-tools/agent-skill.json", json!({
        "schema_version": 3,
        "capabilities": { "network": ["github.com", "crates.io"] }
    }))?;
    write(
        &f.repo,
        "skills/rust-testing-tools/SKILL.md",
        "---\nname: rust-testing-tools\ndescription: Verify Rust lanes.\ntriggers:\n  - rust testing\n  - lean proof gate\n---\n\nRun focused verification.\n",
    )?;
    write(&f.repo, "skills/rust-testing-tools/scripts/check.sh", "#!/bin/sh\nexit 0\n")?;
    fs::set_permissions(f.repo.join("skills/rust-testing-tools/scripts/check.sh"), fs::Permissions::from_mode(0o755))?;
    // Inert manifestless skill (SKILL.md only).
    write(
        &f.repo,
        "skills/sanctuary/SKILL.md",
        "---\nname: sanctuary\ndescription: Manage sessions.\n---\n\nSession guide.\n",
    )?;
    // Transitive capability requiring rust-testing-tools.
    f.manifest("capabilities/stack-rust/agent-context.json", json!({
        "schema_version": 2, "name": "ap-cap-stack-rust", "version": "0.1.7",
        "context": { "modules": [{ "path": "STACK_RUST.md" }] },
        "requires": { "skills": { "rust-testing-tools": { "directory": "skills/rust-testing-tools" } } }
    }))?;
    write(&f.repo, "capabilities/stack-rust/context/STACK_RUST.md", "Rust stack rules.\n")?;
    // Role requiring both skills directly AND composing ap-cap-stack-rust transitively.
    f.manifest("roles/tech-lead-rust/agent-context.json", json!({
        "schema_version": 2, "name": "ap-role-tech-lead-rust", "version": "0.2.6",
        "context": { "modules": [{ "path": "ROLE.md" }] },
        "requires": {
            "contexts": { "ap-cap-stack-rust": { "directory": "capabilities/stack-rust", "weight": 58 } },
            "skills": {
                "rust-testing-tools": { "directory": "skills/rust-testing-tools" },
                "sanctuary": { "directory": "skills/sanctuary" }
            }
        }
    }))?;
    write(&f.repo, "roles/tech-lead-rust/context/ROLE.md", "Tech lead role.\n")?;
    // Wrapper role composing tech-lead-rust + org overlay.
    f.manifest("scoped/org/agent-context.json", json!({
        "schema_version": 2, "name": "ap-scoped-org", "version": "0.1.0",
        "context": { "modules": [{ "path": "ORG.md" }] }
    }))?;
    write(&f.repo, "scoped/org/context/ORG.md", "Org overlay.\n")?;
    f.manifest("roles/tech-lead-rust-org/agent-context.json", json!({
        "schema_version": 2, "name": "ap-role-tech-lead-rust-org", "version": "0.1.1",
        "context": { "modules": [{ "path": "ROLE.md" }] },
        "requires": {
            "contexts": {
                "ap-role-tech-lead-rust": { "directory": "roles/tech-lead-rust", "weight": 50 },
                "ap-scoped-org": { "directory": "scoped/org", "weight": 65 }
            }
        }
    }))?;
    write(&f.repo, "roles/tech-lead-rust-org/context/ROLE.md", "Org tech lead.\n")?;
    let rev = f.commit()?;

    // Positive: both roles install with direct + transitive nameless v3 skills and zero drift.
    let manager = f.manager();
    for (alias, dir, expected_root) in [
        ("tech-lead-rust", "roles/tech-lead-rust", "ap-role-tech-lead-rust"),
        ("tech-lead-rust-org", "roles/tech-lead-rust-org", "ap-role-tech-lead-rust-org"),
    ] {
        let mut req = f.request()?;
        req.name = alias.into();
        req.directory = dir.into();
        req.ref_spec = rev.clone();
        let report = manager.install_profile(req)?;
        assert_eq!(report.name, alias);
        assert_eq!(report.lock.root, expected_root);
        let skills: Vec<_> = report
            .lock
            .members
            .iter()
            .filter(|m| m.kind == "skill")
            .map(|m| m.name.as_str())
            .collect();
        assert_eq!(skills, vec!["rust-testing-tools", "sanctuary"]);
        let status = manager.profile_status(alias)?;
        assert!(status.homes.homes.iter().all(|h| h.drift.is_empty()));
    }

    // Negative 1: explicit wrong "name" in agent-skill.json still refuses as skill name mismatch,
    // and non-string "name" returns a field-named Detail diagnostic.
    f.manifest("skills/rust-testing-tools/agent-skill.json", json!({ "schema_version": 3, "name": "wrong-skill" }))?;
    let wrong_rev = f.commit()?;
    let mut bad_req = f.request()?;
    bad_req.name = "bad-skill-name".into();
    bad_req.directory = "roles/tech-lead-rust".into();
    bad_req.ref_spec = wrong_rev;
    assert!(matches!(manager.install_profile(bad_req), Err(ProfileError::Invalid("skill name mismatch"))));
    f.manifest("skills/rust-testing-tools/agent-skill.json", json!({ "schema_version": 3, "name": 42 }))?;
    let type_rev = f.commit()?;
    let mut type_req = f.request()?;
    type_req.name = "bad-skill-type".into();
    type_req.directory = "roles/tech-lead-rust".into();
    type_req.ref_spec = type_rev;
    match manager.install_profile(type_req) {
        Err(ProfileError::Detail(msg)) => {
            assert!(msg.contains("field 'name'") && msg.contains("rust-testing-tools"), "{msg}");
        }
        other => {
            return Err(format!("expected Detail naming field 'name', got {other:?}").into());
        }
    }

    // Claim (HW-SKILL-002): default mode=full admits a legacy go-v1 skill inertly, withholding the
    // included `src/` build root while command-less `scripts/` stays context, and reports the command;
    // mode=runtime without a provider refuses 1284 and creates no profile.
    f.manifest("skills/rust-testing-tools/agent-skill.json", json!({
        "schema_version": 6,
        "capabilities": {},
        "include": ["SKILL.md", "scripts", "src"],
        "build_roots": ["src"],
        "commands": { "cli": { "type": "build", "driver": "go-v1", "source_dir": "src/cmd/cli" } }
    }))?;
    write(&f.repo, "skills/rust-testing-tools/src/cmd/cli/main.go", "package main\n")?;
    let mut exec_req = f.request()?;
    exec_req.name = "legacy-build-skill".into();
    exec_req.directory = "roles/tech-lead-rust".into();
    exec_req.ref_spec = f.commit()?;
    let report = manager.install_profile(exec_req)?;
    let diags: Vec<_> = report.skill_commands.iter().map(|d| (d.skill.as_str(), d.command.as_str(), d.driver, d.status)).collect();
    assert_eq!(diags, vec![("rust-testing-tools", "cli", Some("go-v1"), "external_path_expected")]);
    let skill = f.home.join("environments/legacy-build-skill/codex_cli/skills/rust-testing-tools");
    assert!(skill.join("scripts/check.sh").exists() && !skill.join("src").exists());
    let mut role: Value = serde_json::from_slice(&fs::read(f.repo.join("roles/tech-lead-rust/agent-context.json"))?)?;
    set(&mut role, "/requires/skills/rust-testing-tools/mode", json!("runtime"))?;
    write(&f.repo, "roles/tech-lead-rust/agent-context.json", serde_json::to_vec(&role)?)?;
    let mut runtime_req = f.request()?;
    runtime_req.name = "runtime-skill-refused".into();
    runtime_req.directory = "roles/tech-lead-rust".into();
    runtime_req.ref_spec = f.commit()?;
    let refused = manager.install_profile(runtime_req);
    assert!(matches!(&refused, Err(ProfileError::Shell(e)) if e.code() == "unsupported_executable_skill"));
    assert!(manager.profile_status("runtime-skill-refused").is_err());
    Ok(())
}

// ---- SPEC-024 parity (HW-PARITY-003..007) -------------------------------------------------

/// A commit or tag object carrying a non-SSH armored signature, published under `reference`.
fn armored_object(f: &Fixture, kind: &str, reference: &str, begin: &str) -> Result<String> {
    let end = begin.replace("BEGIN", "END");
    let raw = if kind == "commit" {
        let tree = run(&f.repo, &["rev-parse", "HEAD^{tree}"])?;
        let unsigned = run(&f.repo, &["-c", "commit.gpgsign=false", "commit-tree", &tree, "-m", "web merge"])?;
        let raw = run(&f.repo, &["cat-file", "commit", &unsigned])?;
        raw.replacen("\n\n", &format!("\ngpgsig {begin}\n \n iQEzBAABCAAdFiEE\n {end}\n\n"), 1) + "\n"
    } else {
        let name = reference.trim_start_matches("refs/tags/");
        run(&f.repo, &["-c", "tag.gpgsign=false", "tag", "-a", name, "-m", "web release"])?;
        let raw = run(&f.repo, &["cat-file", "tag", reference])?;
        format!("{raw}\n{begin}\n\niQEzBAABCAAdFiEE\n{end}\n")
    };
    let object = git_object(&f.repo, kind, raw.as_bytes())?;
    run(&f.repo, &["update-ref", reference, &object])?;
    Ok(object)
}

// Claim (P0-3): PGP- and x509-armored commits and tags pass trust unparsed when no signer
// authority is in play, and refuse `unsupported_signature_format` (Close) as soon as any
// authority is active: hardened posture, required signers, or configured signers. An install
// through hardened policy refuses before publication; the SSH-signed head still verifies.
#[test]
fn non_ssh_signatures_pass_permissive_unparsed_and_refuse_under_active_verification() -> Result {
    let f = Fixture::new()?;
    let key = parse_public_key(&f.key)?;
    let cases = [
        ("commit", "refs/heads/pgp", "-----BEGIN PGP SIGNATURE-----"),
        ("commit", "refs/heads/x509", "-----BEGIN SIGNED MESSAGE-----"),
        ("tag", "refs/tags/pgp-release", "-----BEGIN PGP SIGNATURE-----"),
    ];
    for (kind, reference, begin) in cases {
        armored_object(&f, kind, reference, begin)?;
    }
    let repo = f.cached()?;
    for (_, reference, _) in cases {
        let resolved = gitops::resolve_commit(&repo, reference)?;
        gitops::verify_git_object_trust(&repo, &resolved, Posture::Permissive, true, false, &[])?;
        for (posture, required, signers) in [
            (Posture::Hardened, true, vec![key.clone()]),
            (Posture::Permissive, true, Vec::new()),
            (Posture::Permissive, false, vec![key.clone()]),
        ] {
            let result = gitops::verify_git_object_trust(&repo, &resolved, posture, true, required, &signers);
            assert_eq!(outcome(result), "unsupported_signature_format", "{reference}");
        }
    }
    assert!(matches!(WireError::UnsupportedSignatureFormat.verdict_kind(), VerdictKind::Close));
    let mut req = f.request()?;
    req.ref_spec = "refs/heads/pgp".into();
    assert_eq!(outcome(f.manager().install_profile(req)), "unsupported_signature_format");
    assert!(!f.home.join("profiles/starter").exists());
    let main = gitops::resolve_commit(&repo, "refs/heads/main")?;
    gitops::verify_git_object_trust(&repo, &main, Posture::Hardened, true, true, &[key])?;
    Ok(())
}

// Claim (P0-4): `audit.revocations` refuses a context by content hash (prefixed or bare,
// case-insensitive), a skill by its selected-content hash, the root by commit id, and any member
// by `source:<glob>` — always before publication; unrelated entries leave the install admitted.
#[test]
fn audit_revocations_block_matching_packages_before_publication() -> Result {
    let f = Fixture::new()?;
    let report = f.manager().install_profile(f.request()?)?;
    let metadata = json_ccj::parse(&fs::read(f.home.join("profiles/starter/metadata.json"))?)?;
    let store = |key: &str| -> Result<String> {
        Ok(metadata.pointer(&format!("/stores/{key}")).and_then(Value::as_str).ok_or("store key")?.to_owned())
    };
    let (base, helper) = (store("context:base")?, store("skill:helper")?);
    let commit = report.lock.members.first().ok_or("member")?.commit.clone();
    let cases = [
        (format!("sha256:{base}"), "context package 'base'"),
        (base.to_uppercase(), "context package 'base'"),
        (format!("sha256:{helper}"), "skill package 'helper'"),
        ("source:example.com/team/*".into(), "context package 'starter'"),
    ];
    // Go parity: an entry is `[sha256:]<64 hex>` or `source:<glob>`, so a 40-hex SHA-1 commit is
    // refused by config validation before any install (commit blocking needs a 64-hex object id).
    assert_eq!(commit.len(), 40);
    assert!(edit(&f.config()?, &[("/audit", json!({"revocations": [commit]}))]).is_err());
    for (entry, site) in cases {
        let home = temp()?;
        let mut req = f.request()?;
        req.config = edit(&req.config, &[("/audit", json!({"revocations": [entry]}))])?;
        let result = ProfileManager::new(home.path().join("home")).install_profile(req);
        assert_eq!(outcome(result), format!("package_revoked|{site} is revoked by audit.revocations"));
        assert!(!home.path().join("home/profiles/starter").exists());
    }
    let unrelated = json!([format!("sha256:{}", "0".repeat(64)), "source:example.com/other/*", "source:example.com"]);
    let mut req = f.request()?;
    req.config = edit(&req.config, &[("/audit", json!({"revocations": unrelated}))])?;
    let home = temp()?;
    ProfileManager::new(home.path().join("home")).install_profile(req)?;
    Ok(())
}

// Claim (P1-2): SemVer selectors follow the Go range grammar over v-prefixed and bare tags —
// caret, tilde, x-ranges, comparator sets (space or comma), `||`, `latest` as the highest stable
// tag, prereleases only when a comparator names one on the same version, `v` preferred on a tie —
// and pin the exact tag commit; unmatched and malformed ranges refuse.
#[test]
fn semver_ranges_select_the_highest_matching_tag() -> Result {
    let f = Fixture::new()?;
    let mut commits = BTreeMap::new();
    for tag in ["v1.0.0", "1.0.0", "v1.2.0", "1.2.5", "v2.0.0", "v2.1.0-beta.1", "release-3", "v9.0.0+build"] {
        write(&f.repo, "ROOT.md", format!("Root {tag}.\n"))?;
        commits.insert(tag, f.commit()?);
        run(&f.repo, &["tag", tag])?;
    }
    let repo = f.cached()?;
    let cases = [
        ("^1.0.0", "1.2.5"), ("~1.2", "1.2.5"), ("~1.2.0", "1.2.5"), ("1.x", "1.2.5"), ("<=1.2", "1.2.5"),
        ("1.2.0", "v1.2.0"), ("=1.2.0", "v1.2.0"), ("=1.0.0", "v1.0.0"), (">=1.0.0 <1.2.0", "v1.0.0"),
        (">=1.0.0, <1.2.0", "v1.0.0"), ("<1.2", "v1.0.0"), (">1", "v2.0.0"), ("^1 || ^2", "v2.0.0"),
        ("*", "v2.0.0"), ("^x", "v2.0.0"), ("latest", "v2.0.0"), (">=2.1.0-beta.0", "v2.1.0-beta.1"), ("^0 || ^1.2.1", "1.2.5"),
    ];
    for (range, tag) in cases {
        let resolved = gitops::resolve_semver_range(&repo, range)?;
        assert_eq!(Some(&resolved.commit), commits.get(tag), "{range}");
        assert_eq!(resolved.expected_tag.as_deref(), Some(tag), "{range}");
        let prefixed = gitops::resolve_reference(&repo, &format!("{}{range}", gitops::RANGE_PREFIX))?;
        assert_eq!(prefixed.commit, resolved.commit, "{range}");
    }
    for range in ["^3.0.0", ">=9", "~2.1"] {
        let result = gitops::resolve_semver_range(&repo, range);
        assert!(outcome(result).starts_with("invalid_knob_value|range_conflict:"), "{range}");
    }
    for range in ["", " ^1", "^1.y.z", "1.2.3.4", "01.2.3", ">x", "<*", "1.2.3-", "v^1", "^1.2.3+build", "1.2.x-beta"] {
        let result = gitops::resolve_semver_range(&repo, range);
        assert!(outcome(result).starts_with("invalid_knob_value|invalid semver range"), "{range:?}");
    }
    let untagged = Fixture::new()?;
    let repo = untagged.cached()?;
    let head = run(&untagged.repo, &["rev-parse", "HEAD"])?;
    let latest = gitops::resolve_semver_range(&repo, "latest")?;
    assert_eq!((latest.commit.as_str(), latest.is_tag), (head.as_str(), false));
    assert!(outcome(gitops::resolve_semver_range(&repo, "^1")).contains("range_conflict"));
    Ok(())
}

// Claim (P1-2): an install by `range:` pins the resolved tag commit for every member, a sync
// re-resolves the stored range to a newer matching tag (never past it), a legacy `source.json`
// range is carried into sync, and a relative `requires` range must bind the parent's own commit.
#[test]
fn range_install_pins_the_commit_and_sync_re_resolves() -> Result {
    let f = Fixture::new()?;
    run(&f.repo, &["tag", "-s", "v1.0.0", "-m", "release"])?;
    let first = run(&f.repo, &["rev-parse", "HEAD"])?;
    write(&f.repo, "ROOT.md", "Major two.\n")?;
    f.commit()?;
    run(&f.repo, &["tag", "-s", "v2.0.0", "-m", "release"])?;
    let mut req = f.request()?;
    req.ref_spec = "range:^1.0.0".into();
    let manager = f.manager();
    let report = manager.install_profile(req)?;
    assert!(report.lock.members.iter().all(|m| m.commit == first));
    write(&f.repo, "ROOT.md", "Minor one.\n")?;
    let minor = f.commit()?;
    run(&f.repo, &["tag", "-s", "v1.1.0", "-m", "release"])?;
    let synced = manager.sync_profile("starter", f.config()?)?;
    assert!(synced.lock.members.iter().all(|m| m.commit == minor));
    assert!(String::from_utf8(manager.compose_profile("starter")?)?.contains("Minor one."));
    fs::remove_file(f.home.join("profiles/starter/metadata.json"))?;
    let legacy = json!({"kind":"git","git":"example.com/team/profile","requirement":{"range":"^1.0.0"}});
    fs::write(f.home.join("profiles/starter/source.json"), serde_json::to_vec(&legacy)?)?;
    assert_eq!(manager.saved_install_inputs("starter")?.ref_spec, "range:^1.0.0");
    let mut root = f.root()?;
    set(&mut root, "/requires/contexts/base/range", json!("^1.0.0"))?;
    f.set_root(root)?;
    run(&f.repo, &["tag", "-s", "v1.2.0", "-m", "release"])?;
    let mut req = f.request()?;
    req.ref_spec = "range:~1.2".into();
    let bound = temp()?;
    ProfileManager::new(bound.path().join("home")).install_profile(req.clone())?;
    write(&f.repo, "ROOT.md", "Minor three.\n")?;
    f.commit()?;
    run(&f.repo, &["tag", "-s", "v1.3.0", "-m", "release"])?;
    let mismatch = temp()?;
    let refused = ProfileManager::new(mismatch.path().join("home")).install_profile(req);
    assert!(matches!(refused, Err(ProfileError::Core(CoreError::SameRepoCommitMismatch))));
    Ok(())
}

fn path_request(f: &Fixture, dir: &Path, config: MachineConfig) -> Result<InstallRequest> {
    Ok(InstallRequest {
        name: "plain".into(),
        source: dir.to_str().ok_or("path")?.into(),
        source_id: format!("local.invalid/{}/plain", "0".repeat(64)),
        ref_spec: "refs/heads/main".into(),
        directory: String::new(),
        config: edit(&config, &[("/allowed_sources", json!(["example.com/team", "local.invalid"]))])?,
        enabled_mask: f.request()?.enabled_mask,
    })
}

// Claim (P1-3): under `permissive`, with no signer for its identity, a plain local directory
// installs as an unsigned member pinned by `state_sha256` (`.git` excluded, no Git cache) and is
// re-read on sync, while a sync whose allowlist omits its identity refuses `source_not_allowed`;
// `hardened` refuses the same directory with `source_signers_missing`. Path
// packages refuse self-relative requires, links, and revoked state like any other member.
#[test]
fn unsigned_local_path_profiles_are_permissive_only() -> Result {
    let f = Fixture::new()?;
    let dir = f._temp.path().join("plain");
    let manifest = serde_json::to_vec(&json!({"schema_version":2,"name":"plain","version":"1.0.0","context":{"modules":[{"path":"PLAIN.md"}]}}))?;
    write(&dir, "agent-context.json", &manifest)?;
    write(&dir, "PLAIN.md", "Plain chapter.\n")?;
    write(&dir, ".git/HEAD", "ref: refs/heads/main\n")?;
    let permissive = edit(&f.config()?, &[
        ("/security_posture", json!("permissive")),
        ("/environments/require_source_signers", json!(false)),
        ("/environments/source_signers", json!({})),
        ("/allowed_sources", json!(["example.com/team", "local.invalid"])),
    ])?;
    let manager = f.manager();
    let report = manager.install_profile(path_request(&f, &dir, permissive.clone())?)?;
    let member = report.lock.members.first().ok_or("member")?;
    assert_eq!((member.commit.as_str(), member.source.as_str(), member.directory.as_str()), ("", "", ""));
    let state = json_ccj::tree_hash(&BTreeMap::from([
        ("PLAIN.md".into(), b"Plain chapter.\n".to_vec()),
        ("agent-context.json".into(), manifest.clone()),
    ]), 2)?;
    assert_eq!(format!("sha256:{}", member.state_sha256), state);
    assert!(String::from_utf8(manager.compose_profile("plain")?)?.contains("Plain chapter."));
    assert!(!f.home.join("repos").exists() && !f.home.join("local-repos").exists());
    write(&dir, "PLAIN.md", "Edited chapter.\n")?;
    let synced = manager.sync_profile("plain", permissive.clone())?;
    assert_ne!(synced.lock_sha256, report.lock_sha256);
    assert!(String::from_utf8(manager.compose_profile("plain")?)?.contains("Edited chapter."));
    let narrowed = edit(&permissive, &[("/allowed_sources", json!(["example.com/team"]))])?;
    assert!(matches!(manager.sync_profile("plain", narrowed), Err(ProfileError::Core(CoreError::SourceNotAllowed))));
    let hardened = temp()?;
    let refused = ProfileManager::new(hardened.path().join("home")).install_profile(path_request(&f, &dir, f.config()?)?);
    assert!(matches!(refused, Err(ProfileError::Core(CoreError::HardenedFloorViolation))));
    let revoked = edit(&permissive, &[("/audit", json!({"revocations": [format!("sha256:{}", synced.lock.members.first().ok_or("member")?.state_sha256)]}))])?;
    let home = temp()?;
    let result = ProfileManager::new(home.path().join("home")).install_profile(path_request(&f, &dir, revoked)?);
    assert!(outcome(result).starts_with("package_revoked|context package 'plain'"));
    let relative = f._temp.path().join("relative");
    write(&relative, "agent-context.json", serde_json::to_vec(&json!({"schema_version":2,"name":"plain","version":"1.0.0","requires":{"contexts":{"inner":{"directory":"inner"}}}}))?)?;
    let home = temp()?;
    let result = ProfileManager::new(home.path().join("home")).install_profile(path_request(&f, &relative, permissive.clone())?);
    assert!(outcome(result).contains("requires 'inner' from itself"));
    let linked = f._temp.path().join("linked");
    write(&linked, "agent-context.json", &manifest)?;
    std::os::unix::fs::symlink("/etc/hosts", linked.join("PLAIN.md"))?;
    let home = temp()?;
    let result = ProfileManager::new(home.path().join("home")).install_profile(path_request(&f, &linked, permissive)?);
    assert!(matches!(result, Err(ProfileError::Core(CoreError::PathEscapeRefused))));
    Ok(())
}

// Claim (P1-4): an empty or absent `allowed_sources` admits a signed source only under
// `permissive`; under `hardened` both refuse `source_not_allowed` before any fetch.
#[test]
fn empty_allowlist_admits_only_under_permissive() -> Result {
    let f = Fixture::new()?;
    for allowlist in [Some(json!([])), None] {
        for (posture, admitted) in [("permissive", true), ("hardened", false)] {
            let mut raw = f.config()?.raw().clone();
            set(&mut raw, "/security_posture", json!(posture))?;
            let object = raw.as_object_mut().ok_or("config")?;
            match &allowlist {
                Some(value) => object.insert("allowed_sources".into(), value.clone()),
                None => object.remove("allowed_sources"),
            };
            let mut req = f.request()?;
            req.config = MachineConfig::parse(&serde_json::to_vec(&raw)?)?;
            let home = temp()?;
            let result = ProfileManager::new(home.path().join("home")).install_profile(req);
            if admitted {
                result?;
            } else {
                assert!(matches!(result, Err(ProfileError::Core(CoreError::SourceNotAllowed))), "{allowlist:?}");
                assert!(!home.path().join("home/local-repos").exists());
            }
        }
    }
    Ok(())
}

// Claim (P1-5): the weight diagnostics refuse instead of picking a weight silently — a root
// `weights` key restating a root edge weight (`weights_duplicate`), a key naming no closure member
// (`weight_unknown`), and disagreeing edge weights the root does not settle (`weight_conflict`);
// agreeing edges and a root override resolve deterministically (positive controls). Non-root
// `weights` stays covered by `non_root_weights_and_cycles_and_mismatched_pin_fail`.
#[test]
fn weight_diagnostics_refuse_duplicate_unknown_and_conflicting_weights() -> Result {
    let f = Fixture::new()?;
    let context = |name: &str, requires: Value| json!({"schema_version":1,"name":name,"version":"1.0.0","requires":requires});
    let leaf = |weight: u64| json!({"contexts":{"leaf":{"directory":"contexts/leaf","weight":weight}}});
    write(&f.repo, "contexts/leaf/agent-context.json", serde_json::to_vec(&context("leaf", json!({})))?)?;
    write(&f.repo, "contexts/other/agent-context.json", serde_json::to_vec(&context("other", leaf(9)))?)?;
    let mut base: Value = serde_json::from_slice(&fs::read(f.repo.join("contexts/base/agent-context.json"))?)?;
    set(&mut base, "/requires", leaf(7))?;
    write(&f.repo, "contexts/base/agent-context.json", serde_json::to_vec(&base)?)?;
    let mut root = f.root()?;
    set(&mut root, "/requires/contexts/other", json!({"directory":"contexts/other"}))?;
    f.set_root(root.clone())?;
    let refused = outcome(f.manager().install_profile(f.request()?));
    assert_eq!(refused, "invalid_knob_value|weight_conflict: 'leaf' is required with different weights (base=7, other=9)");
    assert!(!f.home.join("profiles/starter").exists());
    let weight = |report: &curator_shell::profiles::InstallReport, name: &str| {
        report.lock.members.iter().find(|m| m.name == name).map(|m| m.weight)
    };
    set(&mut root, "/weights/leaf", json!(30))?;
    f.set_root(root.clone())?;
    assert_eq!(weight(&f.manager().install_profile(f.request()?)?, "leaf"), Some(30));
    write(&f.repo, "contexts/other/agent-context.json", serde_json::to_vec(&context("other", leaf(7)))?)?;
    root.pointer_mut("/weights").and_then(Value::as_object_mut).ok_or("weights")?.remove("leaf");
    f.set_root(root.clone())?;
    assert_eq!(weight(&f.manager().install_profile(f.request()?)?, "leaf"), Some(7));
    let mut unknown = root.clone();
    set(&mut unknown, "/weights/ghost", json!(1))?;
    f.set_root(unknown)?;
    assert_eq!(outcome(f.manager().install_profile(f.request()?)), "invalid_knob_value|weight_unknown: root weights name 'ghost', which is not in the closure");
    let mut duplicate = root;
    set(&mut duplicate, "/requires/contexts/base/weight", json!(5))?;
    f.set_root(duplicate)?;
    assert_eq!(outcome(f.manager().install_profile(f.request()?)), "invalid_knob_value|weights_duplicate: root weights name 'base' more than once");
    for code in ["weight_conflict", "weight_unknown", "weights_duplicate"] {
        let error = ShellError::from(CoreError::InvalidKnobValue).with_detail(code);
        assert!(matches!(error.verdict_kind(), VerdictKind::Refuse));
    }
    Ok(())
}

// Claim (P1-10): a skill declaring a non-empty `dependencies.skills` refuses explicitly with
// `unsupported_skill_dependency` before publication; an empty map stays admitted (control).
#[test]
fn skill_dependency_on_skills_is_refused_explicitly() -> Result {
    let f = Fixture::new()?;
    let manifest = |skills: Value| json!({"schema_version":4,"name":"helper","capabilities":{},"files":{"include":["SKILL.md","references"]},"dependencies":{"skills":skills}});
    let peer = json!({"peer":{"git":"https://example.com/team/peer","ref":{"kind":"tag","value":"v1.0.0"}}});
    write(&f.repo, "skills/helper/agent-skill.json", serde_json::to_vec(&manifest(peer))?)?;
    f.commit()?;
    let refused = outcome(f.manager().install_profile(f.request()?));
    assert_eq!(refused, "unsupported_skill_dependency|skill 'helper' declares dependencies.skills, which is not supported");
    assert!(!f.home.join("profiles/starter").exists());
    write(&f.repo, "skills/helper/agent-skill.json", serde_json::to_vec(&manifest(json!({})))?)?;
    f.commit()?;
    f.manager().install_profile(f.request()?)?;
    Ok(())
}

// Claim (P2): a Git failure is `evidence_unavailable` (Close, CLI exit 3) carrying bounded,
// printable, credential-free stderr; a held publication lock is a Close refusal as well, and the
// same install succeeds once the lock is released (control).
#[test]
fn git_failures_and_busy_publication_close_with_sanitized_detail() -> Result {
    let f = Fixture::new()?;
    let repo = f.cached()?;
    let Err(ProfileError::Shell(error)) = gitops::resolve_commit(&repo, "refs/tags/absent") else {
        return Err("missing tag must fail as a shell refusal".into());
    };
    assert_eq!(error.code(), "evidence_unavailable");
    assert!(matches!(error.verdict_kind(), VerdictKind::Close));
    assert!(error.detail().is_some_and(|d| d.starts_with("git failed (exit 128): fatal:")), "{:?}", error.detail());
    let mut noisy = b"fatal: unable to access 'https://alice:s3cr3t@example.com/team/repo.git/': Authorization: Bearer abc.def ghp_0123456789abcdefABCDEF0123456789abcd token=xyz \xff\x1b[31m".to_vec();
    noisy.extend(b"tail ".repeat(200));
    let clean = gitops::sanitize_git_stderr(&noisy);
    assert!(clean.len() <= 240 && clean.chars().all(|c| matches!(c, ' '..='~')));
    assert!(clean.contains("'https://***@example.com/team/repo.git/':"), "{clean}");
    for secret in ["alice", "s3cr3t", "abc.def", "ghp_", "xyz"] {
        assert!(!clean.contains(secret), "{secret} leaked: {clean}");
    }
    assert_eq!(gitops::sanitize_git_stderr(b"fatal: Needed a single revision\n"), "fatal: Needed a single revision");
    // P1: query/fragment secrets, `/` or `'` inside userinfo and space-free `Authorization:` values.
    let cases: [(&str, &[&str], &str); 6] = [
        ("fatal: unable to access 'https://example.com/team/r.git?access_token=SYNTHETIC_SECRET#frag': 403", &["SYNTHETIC_SECRET", "access_token", "frag"], "fatal: unable to access 'https://example.com/team/r.git': 403"),
        ("fatal: 'https://u:p/x@example.com/team/r.git' not found", &["u:p", "p/x"], "fatal: 'https://***@example.com/team/r.git' not found"),
        ("fatal: unable to access 'https://u:p'x@example.com/team/r.git': 403", &["u:p", "p'x"], "fatal: unable to access 'https://***@example.com/team/r.git': 403"),
        ("> Authorization:Basic dXNlcjpwYXNz next", &["dXNlcjpwYXNz", "Basic"], "> [redacted] [redacted] next"),
        ("< authorization:   Bearer   SYNTHETIC_SECRET tail", &["SYNTHETIC_SECRET", "Bearer"], "< [redacted] [redacted] [redacted] tail"),
        ("ssh://git:hunter2@example.com/r git://example.com/r?sig=abc", &["hunter2", "sig=abc"], "ssh://***@example.com/r git://example.com/r"),
    ];
    for (noisy, secrets, expected) in cases {
        let clean = gitops::sanitize_git_stderr(noisy.as_bytes());
        assert_eq!(clean, expected, "{noisy}");
        for secret in secrets {
            assert!(!clean.contains(secret), "{secret} leaked: {clean}");
        }
    }
    f.manager().install_profile(f.request()?)?;
    let lock = fs::OpenOptions::new().read(true).write(true).open(f.home.join(".publication-lock"))?;
    let held = nix::fcntl::Flock::lock(lock, nix::fcntl::FlockArg::LockExclusiveNonblock).map_err(|_| "flock")?;
    let Err(ProfileError::Shell(busy)) = f.manager().install_profile(f.request()?) else {
        return Err("held publication lock must refuse".into());
    };
    assert_eq!((busy.code(), busy.detail()), ("config_preimage_changed", Some("profile publication busy")));
    assert!(matches!(busy.verdict_kind(), VerdictKind::Close));
    drop(held);
    f.manager().install_profile(f.request()?)?;
    Ok(())
}

// Claim (P1-1): `requires.mcp` resolves to a pinned, content-stored `mcp` lock member when its
// source matches `environments.mcp_package_allowlist`; it refuses before publication when the
// hardened allowlist is empty or misses the source, the manifest is malformed, or the package is
// revoked.
#[test]
fn mcp_requirements_lock_admitted_packages_and_refuse_policy_violations() -> Result {
    let f = Fixture::new()?;
    let server = json!({"transport":"stdio","command":"tooling-server","args":[],"env_names":[]});
    let mcp = |name: &str, server: &Value| json!({"schema_version":1,"name":name,"version":"1.0.0","server":server});
    write(&f.repo, "mcp/tooling/agent-mcp.json", serde_json::to_vec(&mcp("tooling", &server))?)?;
    let mut root = f.root()?;
    set(&mut root, "/requires/mcp", json!({"tooling":{"directory":"mcp/tooling"}}))?;
    f.set_root(root)?;
    let install = |allowlist: Option<Value>, revocations: Value| -> Result<String> {
        let mut req = f.request()?;
        req.config = edit(&req.config, &[("/audit", json!({"revocations": revocations}))])?;
        if let Some(allowlist) = allowlist {
            req.config = edit(&req.config, &[("/environments/mcp_package_allowlist", allowlist)])?;
        }
        let home = temp()?;
        let result = outcome(ProfileManager::new(home.path().join("home")).install_profile(req));
        assert!(result == "ok" || !home.path().join("home/profiles/starter").exists());
        Ok(result)
    };
    let refused = "mcp_contribution_policy_refused|mcp package 'tooling' refused:";
    assert_eq!(install(None, json!([]))?, format!("{refused} the hardened posture requires a non-empty environments.mcp_package_allowlist"));
    assert_eq!(install(Some(json!(["example.com/other"])), json!([]))?, format!("{refused} its source is outside environments.mcp_package_allowlist"));
    let report = f.manager().install_profile(InstallRequest {
        config: edit(&f.config()?, &[("/environments/mcp_package_allowlist", json!(["example.com/team"]))])?,
        ..f.request()?
    })?;
    let member = report.lock.members.iter().find(|m| m.kind == "mcp").ok_or("mcp member")?;
    let root_commit = report.lock.members.iter().find(|m| m.name == "starter").map(|m| m.commit.clone());
    assert_eq!((member.name.as_str(), member.version.as_str(), Some(member.commit.clone())), ("tooling", "1.0.0", root_commit));
    let metadata = json_ccj::parse(&fs::read(f.home.join("profiles/starter/metadata.json"))?)?;
    let stored = metadata.pointer("/stores/mcp:tooling").and_then(Value::as_str).ok_or("mcp store")?.to_owned();
    assert!(f.home.join("store").join(&stored).join("agent-mcp.json").is_file());
    let allowed = Some(json!(["example.com/team"]));
    assert_eq!(install(allowed.clone(), json!([format!("sha256:{stored}")]))?, "package_revoked|mcp package 'tooling' is revoked by audit.revocations");
    for (name, server) in [("other", server.clone()), ("tooling", json!({"transport":"stdio","command":"/bin/sh"})), ("tooling", json!({"transport":"http","url":"http://example.com/mcp"}))] {
        write(&f.repo, "mcp/tooling/agent-mcp.json", serde_json::to_vec(&mcp(name, &server))?)?;
        f.commit()?;
        assert!(install(allowed.clone(), json!([]))?.contains("mcp package 'tooling' agent-mcp.json:"), "{name} {server}");
    }
    Ok(())
}

// Claim (P1-3/P1-4): an unsigned local path install passes full source admission first. Under
// permissive, a non-empty `allowed_sources` without its identity refuses `source_not_allowed` and an
// explicit `require_source_signers: true` refuses `source_signers_missing`, both before publication;
// an empty allowlist with signers optional installs it (positive control).
#[test]
fn unsigned_path_install_passes_full_source_admission() -> Result {
    let f = Fixture::new()?;
    let dir = f._temp.path().join("plain");
    write(&dir, "agent-context.json", serde_json::to_vec(&json!({"schema_version":2,"name":"plain","version":"1.0.0","context":{"modules":[{"path":"PLAIN.md"}]}}))?)?;
    write(&dir, "PLAIN.md", "Plain chapter.\n")?;
    let permissive = edit(&f.config()?, &[
        ("/security_posture", json!("permissive")),
        ("/environments/require_source_signers", json!(false)),
        ("/environments/source_signers", json!({})),
    ])?;
    let install = |edits: &[(&str, Value)]| -> Result<String> {
        let mut req = path_request(&f, &dir, permissive.clone())?;
        req.config = edit(&req.config, edits)?;
        let home = temp()?;
        let result = outcome(ProfileManager::new(home.path().join("home")).install_profile(req));
        assert!(result == "ok" || !home.path().join("home/profiles/plain").exists(), "{result}");
        Ok(result)
    };
    assert_eq!(install(&[("/allowed_sources", json!(["github.com/example"]))])?, "Core(SourceNotAllowed)");
    assert_eq!(install(&[("/environments/require_source_signers", json!(true))])?, "Core(SourceSignersMissing)");
    assert_eq!(install(&[("/allowed_sources", json!([]))])?, "ok");
    Ok(())
}

// Claim (P1, HW-PARITY-003): a signer configured for a source demands a verified SSH signature even
// under permissive with `require_source_signers: false`: an unsigned commit and a commit signed by
// an unlisted key refuse `signer_not_authorized`. Controls: the listed key verifies, and with no
// signer configured the same unsigned commit still passes unparsed (P0-3).
#[test]
fn configured_signers_bind_even_when_signatures_are_optional() -> Result {
    let f = Fixture::new()?;
    let other = f._temp.path().join("other-signer");
    let status = Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C", "other", "-f"]).arg(&other).status()?;
    assert!(status.success());
    let tree = run(&f.repo, &["rev-parse", "HEAD^{tree}"])?;
    let unsigned = run(&f.repo, &["commit-tree", "--no-gpg-sign", "-p", "HEAD", "-m", "unsigned", &tree])?;
    let signing = format!("user.signingkey={}", other.display());
    let foreign = run(&f.repo, &["-c", &signing, "commit-tree", "-S", "-p", "HEAD", "-m", "foreign", &tree])?;
    run(&f.repo, &["update-ref", "refs/heads/unsigned", &unsigned])?;
    run(&f.repo, &["update-ref", "refs/heads/foreign", &foreign])?;
    let repo = f.cached()?;
    let key = parse_public_key(&f.key)?;
    for reference in ["refs/heads/unsigned", "refs/heads/foreign"] {
        let resolved = gitops::resolve_commit(&repo, reference)?;
        let result = gitops::verify_git_object_trust(&repo, &resolved, Posture::Permissive, true, false, std::slice::from_ref(&key));
        assert!(matches!(result, Err(ProfileError::Core(CoreError::SignerNotAuthorized))), "{reference}");
    }
    let unsigned = gitops::resolve_commit(&repo, "refs/heads/unsigned")?;
    gitops::verify_git_object_trust(&repo, &unsigned, Posture::Permissive, true, false, &[])?;
    let main = gitops::resolve_commit(&repo, "refs/heads/main")?;
    gitops::verify_git_object_trust(&repo, &main, Posture::Permissive, true, false, &[key])?;
    Ok(())
}

// Claim (P0-4, Go `RevocationFor`): a `source:` revocation matches every identity of a member — the
// canonical source, the raw clone path, and for an unsigned path package its local id and state
// hash — through classes, negation and escapes; non-matching classes and other ids admit (controls)
// and a malformed glob refuses instead of silently matching nothing.
#[test]
fn revocation_globs_match_every_member_identity() -> Result {
    let f = Fixture::new()?;
    let revoked = |req: InstallRequest, entry: String| -> Result<String> {
        let mut req = req;
        req.config = edit(&req.config, &[("/audit", json!({"revocations": [entry]}))])?;
        let home = temp()?;
        let result = outcome(ProfileManager::new(home.path().join("home")).install_profile(req));
        assert!(result == "ok" || !home.path().join("home/profiles").exists(), "{result}");
        Ok(result)
    };
    let starter = "package_revoked|context package 'starter' is revoked by audit.revocations";
    let raw = f.repo.to_str().ok_or("repo path")?;
    for entry in ["source:example.com/team/[op]rofile", "source:example.com/team/[^a-o]rofile", "source:example.com/team/[!p]rofile", "source:example.com/team/pro\\file", "source:example.com/team/[a-z]*"] {
        assert_eq!(revoked(f.request()?, entry.into())?, starter, "{entry}");
    }
    assert_eq!(revoked(f.request()?, format!("source:{raw}"))?, starter);
    for entry in ["source:example.com/team/[^p]rofile", "source:example.com/team/[a-n]rofile", "source:example.com/team/\\*"] {
        assert_eq!(revoked(f.request()?, entry.into())?, "ok", "{entry}");
    }
    let malformed = revoked(f.request()?, "source:example.com/team/[".into())?;
    assert_eq!(malformed, "invalid_knob_value|audit.revocations holds a malformed source: glob");
    let dir = f._temp.path().join("plain");
    write(&dir, "agent-context.json", serde_json::to_vec(&json!({"schema_version":2,"name":"plain","version":"1.0.0","context":{"modules":[{"path":"PLAIN.md"}]}}))?)?;
    write(&dir, "PLAIN.md", "Plain chapter.\n")?;
    let permissive = edit(&f.config()?, &[("/security_posture", json!("permissive")), ("/environments/require_source_signers", json!(false)), ("/environments/source_signers", json!({}))])?;
    let state = f.manager().install_profile(path_request(&f, &dir, permissive.clone())?)?.lock.members.first().ok_or("member")?.state_sha256.clone();
    let plain = "package_revoked|context package 'plain' is revoked by audit.revocations";
    let dir_text = dir.to_str().ok_or("path")?;
    for entry in ["source:local.invalid/*/plain".to_owned(), format!("source:{state}"), format!("source:sha256:{state}"), format!("source:{dir_text}")] {
        assert_eq!(revoked(path_request(&f, &dir, permissive.clone())?, entry.clone())?, plain, "{entry}");
    }
    assert_eq!(revoked(path_request(&f, &dir, permissive)?, "source:local.invalid/*/other".into())?, "ok");
    Ok(())
}

// Claim (P0-4, P1-3, P1-4): `validate_installed_policy` re-admits an installed lock under the live
// config. Revocations added after install refuse `package_revoked` by source glob, by a recorded raw
// https clone URL and by stored content hash; a permissive unsigned path member refuses under
// hardened (`hardened_floor_violation`), outside a new allowlist (`source_not_allowed`) and once its
// identity gains a signer (`signer_not_authorized`). The unchanged policies admit (controls).
#[test]
fn installed_profiles_are_revalidated_against_live_policy() -> Result {
    let f = Fixture::new()?;
    let manager = f.manager();
    manager.install_profile(f.request()?)?;
    manager.validate_installed_policy("starter", &f.config()?)?;
    let metadata_path = f.home.join("profiles/starter/metadata.json");
    let mut metadata = json_ccj::parse(&fs::read(&metadata_path)?)?;
    let base = metadata.pointer("/stores/context:base").and_then(Value::as_str).ok_or("base store")?.to_owned();
    set(&mut metadata, "/source", json!("https://example.com/team/profile.git"))?;
    fs::write(&metadata_path, json_ccj::canonical(&metadata)?)?;
    manager.validate_installed_policy("starter", &f.config()?)?;
    let revoked = |entry: String| -> Result<String> {
        let config = edit(&f.config()?, &[("/audit", json!({"revocations": [entry]}))])?;
        Ok(outcome(manager.validate_installed_policy("starter", &config)))
    };
    assert_eq!(revoked("source:https://example.com/team/*".into())?, "package_revoked|context package 'base' is revoked by audit.revocations");
    assert_eq!(revoked(format!("sha256:{base}"))?, "package_revoked|context package 'base' is revoked by audit.revocations");
    assert_eq!(revoked("source:https://example.com/other/*".into())?, "ok");
    let dir = f._temp.path().join("plain");
    write(&dir, "agent-context.json", serde_json::to_vec(&json!({"schema_version":2,"name":"plain","version":"1.0.0","context":{"modules":[{"path":"PLAIN.md"}]}}))?)?;
    write(&dir, "PLAIN.md", "Plain chapter.\n")?;
    let permissive = edit(&f.config()?, &[("/security_posture", json!("permissive")), ("/environments/require_source_signers", json!(false)), ("/environments/source_signers", json!({}))])?;
    let req = path_request(&f, &dir, permissive.clone())?;
    manager.install_profile(req.clone())?;
    manager.validate_installed_policy("plain", &req.config)?;
    let hardened = edit(
        &req.config,
        &[("/security_posture", json!("hardened")), ("/environments/require_source_signers", json!(true))],
    )?;
    assert!(outcome(manager.validate_installed_policy("plain", &hardened)).starts_with("hardened_floor_violation|installed context package 'plain' is an unsigned path package"));
    let narrowed = edit(&req.config, &[("/allowed_sources", json!(["example.com/team"]))])?;
    assert!(outcome(manager.validate_installed_policy("plain", &narrowed)).starts_with("source_not_allowed|installed context package 'plain'"));
    let signer = json!({req.source_id.clone(): [{"type":"ssh","key":f.key}]});
    let signed = edit(&req.config, &[("/environments/source_signers", signer)])?;
    assert!(outcome(manager.validate_installed_policy("plain", &signed)).starts_with("signer_not_authorized|installed context package 'plain'"));
    Ok(())
}

// Claim (P1-5): a `requires` edge weight outside `0..=2147483647` refuses `weight_invalid` at
// `weigh`, naming the edge, before publication; a root `weights` value out of range is refused
// earlier by manifest validation (`invalid_knob_value`). Both bounds are admitted (controls).
#[test]
fn out_of_range_weights_refuse_weight_invalid() -> Result {
    let f = Fixture::new()?;
    let mut root = f.root()?;
    set(&mut root, "/weights", json!({"starter": 10}))?;
    let install = |root: &Value| -> Result<String> {
        f.set_root(root.clone())?;
        let home = temp()?;
        let result = outcome(ProfileManager::new(home.path().join("home")).install_profile(f.request()?));
        assert!(result == "ok" || !home.path().join("home/profiles/starter").exists(), "{result}");
        Ok(result)
    };
    let invalid = |what: &str| format!("invalid_knob_value|weight_invalid: {what} must be an integer in 0..=2147483647");
    for weight in [json!(-1), json!(2_147_483_648_i64)] {
        let mut edge = root.clone();
        set(&mut edge, "/requires/contexts/base/weight", weight.clone())?;
        assert_eq!(install(&edge)?, invalid("requires weight of 'base'"), "{weight}");
        let mut weights = root.clone();
        set(&mut weights, "/weights/starter", weight.clone())?;
        assert_eq!(install(&weights)?, "invalid_knob_value", "{weight}");
    }
    let leaf = json!({"schema_version":1,"name":"leaf","version":"1.0.0"});
    write(&f.repo, "contexts/leaf/agent-context.json", serde_json::to_vec(&leaf)?)?;
    let mut base: Value = serde_json::from_slice(&fs::read(f.repo.join("contexts/base/agent-context.json"))?)?;
    set(&mut base, "/requires", json!({"contexts":{"leaf":{"directory":"contexts/leaf","weight":-3}}}))?;
    write(&f.repo, "contexts/base/agent-context.json", serde_json::to_vec(&base)?)?;
    assert_eq!(install(&root)?, invalid("weight of 'leaf' required by 'base'"));
    set(&mut base, "/requires/contexts/leaf/weight", json!(0))?;
    write(&f.repo, "contexts/base/agent-context.json", serde_json::to_vec(&base)?)?;
    for weight in [0, 2_147_483_647_i64] {
        let mut edge = root.clone();
        set(&mut edge, "/requires/contexts/base/weight", json!(weight))?;
        assert_eq!(install(&edge)?, "ok", "{weight}");
    }
    Ok(())
}

// Claim (P1-1/P2): `profile mcp` treats a co-present http `requires.mcp` member as install does —
// never written, reported `unqualified` per harness — so `status`, `install` and `repair` keep
// serving the admitted stdio member instead of refusing the whole batch.
#[test]
fn profile_mcp_reports_http_members_unqualified_and_repairs_stdio() -> Result {
    let f = Fixture::new()?;
    let manifest = |name: &str, server: Value| json!({"schema_version":1,"name":name,"version":"1.0.0","server":server});
    write(&f.repo, "mcp/tooling/agent-mcp.json", serde_json::to_vec(&manifest("tooling", json!({"transport":"stdio","command":"tooling-server"})))?)?;
    write(&f.repo, "mcp/remote/agent-mcp.json", serde_json::to_vec(&manifest("remote", json!({"transport":"http","url":"https://example.com/mcp"})))?)?;
    let mut root = f.root()?;
    set(&mut root, "/requires/mcp", json!({"tooling":{"directory":"mcp/tooling"},"remote":{"directory":"mcp/remote"}}))?;
    f.set_root(root)?;
    let config = edit(&f.config()?, &[("/environments/mcp_package_allowlist", json!(["example.com/team"]))])?;
    let manager = f.manager();
    manager.install_profile(InstallRequest { config: config.clone(), ..f.request()? })?;
    let rows = |action| -> Result<Vec<(String, String)>> {
        let report = manager.profile_mcp("starter", action, None, &config, false)?;
        Ok(report.rows.iter().map(|r| (r.name.clone(), r.state.clone())).collect())
    };
    let expected = |stdio: &str| -> Vec<(String, String)> {
        let mut rows: Vec<_> = (0..5).map(|_| ("remote".to_owned(), "unqualified".to_owned())).collect();
        rows.extend((0..4).map(|_| ("tooling".to_owned(), stdio.to_owned())));
        rows.push(("tooling".to_owned(), "unqualified".to_owned()));
        rows
    };
    assert_eq!(rows(McpAction::Status)?, expected("unchanged"));
    assert_eq!(rows(McpAction::Repair)?, expected("unchanged"));
    fs::remove_file(f.home.join("environments/starter/kimi_code/mcp.json"))?;
    let repaired = rows(McpAction::Repair)?;
    assert!(repaired.contains(&("tooling".to_owned(), "repaired".to_owned())), "{repaired:?}");
    assert!(fs::read_to_string(f.home.join("environments/starter/kimi_code/mcp.json"))?.contains("tooling-server"));
    assert!(!fs::read_to_string(f.home.join("environments/starter/kimi_code/mcp.json"))?.contains("remote"));
    Ok(())
}

// Claim (P1, HW-PARITY-001): `environments.isolation` reaches provisioning per harness, the profile
// entry over `*`: an isolated Codex home links no native `auth.json` (the link of an earlier shared
// install is retired) and records `isolation: isolated`; `shared`, the default, links it (controls).
// The native credential itself is never touched.
#[test]
fn isolation_config_reaches_managed_home_provisioning() -> Result {
    let f = Fixture::new()?;
    let native = f._temp.path().join(".codex/auth.json");
    write(f._temp.path(), ".codex/auth.json", "SYNTHETIC-NATIVE")?;
    let auth = f.home.join("environments/starter/codex_cli/auth.json");
    let marker = || -> Result<Value> { Ok(json_ccj::parse(&fs::read(f.home.join("environments/starter/codex_cli/.agent-environment.json"))?)?) };
    let manager = f.manager();
    manager.install_profile(f.request()?)?;
    assert_eq!(fs::read_link(&auth)?, native);
    let isolated = edit(&f.config()?, &[("/environments/isolation", json!({"starter": {"codex_cli": "isolated"}}))])?;
    manager.sync_profile("starter", isolated)?;
    assert!(fs::symlink_metadata(&auth).is_err());
    let record = json!([{"backend":"ambient","backend_version":"0.162.1","isolation":"isolated","provenance":"provisioned","source_role":"managed","strategy":"ambient"}]);
    assert_eq!(marker()?.get("passthrough"), Some(&record));
    let wildcard = edit(&f.config()?, &[("/environments/isolation", json!({"*": {"codex_cli": "isolated"}}))])?;
    manager.sync_profile("starter", wildcard)?;
    assert!(fs::symlink_metadata(&auth).is_err());
    let profile_wins = edit(&f.config()?, &[("/environments/isolation", json!({"*": {"codex_cli": "isolated"}, "starter": {"codex_cli": "shared"}}))])?;
    manager.sync_profile("starter", profile_wins)?;
    assert_eq!(fs::read_link(&auth)?, native);
    assert_eq!(marker()?.pointer("/passthrough/0/isolation"), Some(&json!("shared")));
    assert_eq!(fs::read_to_string(&native)?, "SYNTHETIC-NATIVE");
    // Gate-2 P1-1: flipping effective isolation without rematerializing, or redirecting a shared link, refuses verify_resolve_home.
    write(f._temp.path(), ".pi/agent/auth.json", "SYNTHETIC-PI")?;
    manager.sync_profile("starter", f.config()?)?;
    let mut cache = curator_shell::profiles::PolicyVerifyCache::default();
    let cfg_path = f._temp.path().join("cfg.json");
    let load_cfg = |cfg: &curator_wire::config::MachineConfig| -> Result<curator_shell::config_store::LoadedConfig> {
        fs::write(&cfg_path, serde_json::to_vec(cfg.raw())?)?;
        let mut p = curator_shell::config_store::ConfigPaths::new(f._temp.path(), Some(cfg_path.clone()));
        p.system_config_path = f._temp.path().join("no-sys.json");
        Ok(curator_shell::config_store::ConfigStore::new(p).load_effective()?)
    };
    let shared_loaded = load_cfg(&f.config()?)?;
    let iso_pi = load_cfg(&edit(&f.config()?, &[("/environments/isolation", json!({"starter": {"pi": "isolated"}}))])?)?;
    manager.verify_resolve_home("starter", curator_core::Harness::Pi, HARNESS_ALL_MASK, &shared_loaded, &mut cache)?;
    assert!(manager.verify_resolve_home("starter", curator_core::Harness::Pi, HARNESS_ALL_MASK, &iso_pi, &mut cache).is_err());
    let pi_auth = f.home.join("environments/starter/pi/auth.json");
    fs::remove_file(&pi_auth)?;
    std::os::unix::fs::symlink(f._temp.path().join(".codex/auth.json"), &pi_auth)?;
    assert!(manager.verify_resolve_home("starter", curator_core::Harness::Pi, HARNESS_ALL_MASK, &shared_loaded, &mut cache).is_err());
    // Gate-2 R2 P1-1: shared resolve honors provider NativeDefaultDir override (`alt`) and rejects redirect to default `.kimi-code`.
    use std::os::unix::fs::PermissionsExt;
    let rt = f._temp.path().join("rt-spec");
    fs::write(&rt, "#!/bin/sh\nprintf '%s\\n' '{\"protocol\":\"runtime-provider/v1\",\"harness\":\"kimi_code\",\"op\":\"managed_spec\",\"result\":{\"NativeDefaultDir\":\"alt\",\"VerifiedRelease\":\"9.9.9\",\"Passthrough\":{\"default\":[{\"Path\":\"token.json\",\"Strategy\":\"file-link\",\"FileLinkTarget\":\"nested/token.json\"}]}}}'\n")?;
    fs::set_permissions(&rt, fs::Permissions::from_mode(0o700))?;
    write(f._temp.path(), "alt/nested/token.json", "OK")?;
    write(f._temp.path(), ".kimi-code/credentials", "OLD")?;
    let ov_cfg = edit(&f.config()?, &[("/providers", json!({"runtime_provider":{"enabled":true,"executable":rt}}))])?;
    let ov_loaded = load_cfg(&ov_cfg)?;
    let mut ov_paths = ConfigPaths::new(f._temp.path(), Some(cfg_path.clone()));
    ov_paths.system_config_path = f._temp.path().join("no-sys.json");
    let ov_mgr = f.manager().with_store(ConfigStore::new(ov_paths));
    ov_mgr.sync_profile("starter", ov_cfg)?;
    ov_mgr.verify_resolve_home("starter", curator_core::Harness::KimiCode, HARNESS_ALL_MASK, &ov_loaded, &mut cache)?;
    let tok = f.home.join("environments/starter/kimi_code/token.json");
    fs::remove_file(&tok)?;
    std::os::unix::fs::symlink(f._temp.path().join(".kimi-code/credentials"), &tok)?;
    assert!(ov_mgr.verify_resolve_home("starter", curator_core::Harness::KimiCode, HARNESS_ALL_MASK, &ov_loaded, &mut cache).is_err());
    Ok(())
}

// Claim: `validate_installed_policy_cached` reuses verified commit state on identical policy
// while failing closed when signers, allowlist, or revocations change on the same cache instance.
#[test]
fn policy_verify_cache_fails_closed_on_signer_or_revocation_change() -> Result {
    let f = Fixture::new()?;
    let manager = f.manager();
    manager.install_profile(f.request()?)?;
    let mut cache = curator_shell::profiles::PolicyVerifyCache::default();
    let cfg = f.config()?;
    manager.validate_installed_policy_cached("starter", &cfg, &mut cache)?;
    manager.validate_installed_policy_cached("starter", &cfg, &mut cache)?;
    // Replace authorized signer with a different Ed25519 key -> must miss cache and fail closed!
    let other_key_path = f._temp.path().join("other-signer");
    assert!(Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&other_key_path).status()?.success());
    let other_pub = fs::read_to_string(other_key_path.with_extension("pub"))?.trim().to_owned();
    let wrong_signer = edit(&cfg, &[("/environments/source_signers", json!({"example.com/team/profile": [{"type":"ssh","key":other_pub}]}))])?;
    assert!(outcome(manager.validate_installed_policy_cached("starter", &wrong_signer, &mut cache)).starts_with("signer_not_authorized|"));
    let disallowed = edit(&cfg, &[("/allowed_sources", json!(["other.invalid"]))])?;
    assert!(outcome(manager.validate_installed_policy_cached("starter", &disallowed, &mut cache)).starts_with("source_not_allowed|"));
    let revoked = edit(&cfg, &[("/audit", json!({"revocations": ["source:example.com/team/*"]}))])?;
    assert!(outcome(manager.validate_installed_policy_cached("starter", &revoked, &mut cache)).starts_with("package_revoked|"));
    Ok(())
}

#[test]
fn transitive_context_startup_verification_enforces_floor_and_persists_max() -> Result {
    let f = Fixture::new()?;
    f.manifest("base/agent-context.json", json!({
        "schema_version": 3, "name": "base", "version": "1.0.0",
        "startup_verification": {"level": 3},
        "context": {"modules": [{"path": "BASE.md"}]}
    }))?;
    write(&f.repo, "base/BASE.md", "base\n")?;
    f.manifest("agent-context.json", json!({
        "schema_version": 3, "name": "starter", "version": "1.0.0",
        "startup_verification": {"level": 2},
        "context": {"modules": [{"path": "ROOT.md"}]},
        "requires": {"contexts": {"base": {"directory": "base"}}}
    }))?;
    write(&f.repo, "ROOT.md", "root\n")?;
    f.commit()?;
    let mut req = f.request()?;
    req.config = edit(&f.config()?, &[("/startup_verification", json!({"level": 2}))])?;
    let report = f.manager().install_profile(req)?;
    assert_eq!(report.lock.startup_verification_level, Some(3));

    // A transitive context level below machine floor (1 < 2) MUST refuse HardenedFloorViolation.
    f.manifest("base/agent-context.json", json!({
        "schema_version": 3, "name": "base", "version": "1.0.0",
        "startup_verification": {"level": 1},
        "context": {"modules": [{"path": "BASE.md"}]}
    }))?;
    f.commit()?;
    let mut lower = f.request()?;
    lower.config = edit(&f.config()?, &[("/startup_verification", json!({"level": 2}))])?;
    assert!(outcome(f.manager().install_profile(lower)).starts_with("hardened_floor_violation|"));
    // Shared per-consumer skill name rule (P1 #7a): both unnamed AND named (`name: "helper"`)
    // agent-skill.json with folded YAML SKILL.md frontmatter named `guide` are admitted under key
    // `helper` (matches offline validator).
    for manifest in [br#"{"schema_version":1}"#.as_slice(), br#"{"schema_version":1,"name":"helper"}"#.as_slice()] {
        let g = Fixture::new()?;
        write(&g.repo, "skills/helper/agent-skill.json", manifest)?;
        write(
            &g.repo,
            "skills/helper/SKILL.md",
            b"---\nname: >-\n  guide\ndescription: valid guide frontmatter\n---\nBody.\n",
        )?;
        g.commit()?;
        g.manager().install_profile(g.request()?)?;
    }
    Ok(())
}

// Claim (BUG-045 / SPEC-006): Codex vendor-owned `skills/.system` is tolerated ONLY for `codex_cli`
// top-level real dirs with zero symlinks/hardlinks; tampering & non-Codex paths fail closed.
#[test]
fn codex_vendor_system_skills_namespace_ownership_and_fail_closed() -> Result {
    use curator_core::{HARNESS_ALL_MASK, Harness};
    use curator_shell::profiles::validate_codex_vendor_skills_dir;
    let f = Fixture::new()?;
    let mut req = f.request()?; req.enabled_mask = HARNESS_ALL_MASK;
    f.manager().install_profile(req)?;
    let is_clean = || -> Result<bool> { Ok(f.manager().profile_status("starter")?.homes.homes.iter().all(|h| h.drift.is_empty())) };
    assert!(is_clean()? && curator_wire::ident::ProfileId::parse(".system").is_err());
    let (skills, sys) = (f.home.join("environments/starter/codex_cli/skills"), f.home.join("environments/starter/codex_cli/skills/.system"));
    write(&sys, ".codex-system-skills.marker", "1c4a52356a7ca1c0\n")?;
    write(&sys, "skill-creator/SKILL.md", "---\nname: skill-creator\n---\n")?;
    assert!(is_clean()?);
    f.manager().sync_profile("starter", f.config()?)?;
    assert!(sys.join(".codex-system-skills.marker").exists() && is_clean()?);
    let helper = skills.join("helper/SKILL.md"); let orig = fs::read(&helper)?;
    fs::write(&helper, "tampered\n")?; assert!(!is_clean()?);
    fs::write(&helper, &orig)?; assert!(is_clean()?);
    fs::remove_dir_all(skills.join("helper"))?; assert!(!is_clean()?);
    f.manager().sync_profile("starter", f.config()?)?; assert!(sys.join(".codex-system-skills.marker").exists() && is_clean()?);
    for (p, is_dir) in [(skills.join(".other/SKILL.md"), false), (skills.join(".evil"), true), (skills.join("stray.txt"), false), (skills.join("helper/.system/x"), false)] {
        if is_dir { fs::create_dir_all(&p)?; } else { write(&skills, p.strip_prefix(&skills)?.to_str().unwrap_or_default(), "x")?; }
        assert!(!is_clean()?, "expected drift for {}", p.display());
        if p.is_dir() { fs::remove_dir_all(&p)?; } else { let _ = fs::remove_file(&p); if let Some(par) = p.parent().filter(|q| *q != skills && *q != skills.join("helper")) { let _ = fs::remove_dir_all(par); } }
    }
    for h in [Harness::Antigravity, Harness::ClaudeCode, Harness::KimiCode, Harness::Pi] {
        let h_sys = f.home.join("environments/starter").join(h.canonical()).join(curator_shell::homes::harness_env_spec(h).skills_path).join(".system");
        fs::create_dir_all(&h_sys)?; assert!(!is_clean()?, "non-codex {} must fail on .system", h.canonical()); fs::remove_dir_all(&h_sys)?;
    }
    let ext = f._temp.path().join("outside.txt"); fs::write(&ext, "x")?;
    std::os::unix::fs::symlink(&ext, sys.join("escape"))?; assert!(!is_clean()? && f.manager().sync_profile("starter", f.config()?).is_err());
    fs::remove_file(sys.join("escape"))?;
    fs::hard_link(&ext, sys.join("hard"))?; assert!(!is_clean()? && validate_codex_vendor_skills_dir(&sys, true).is_err());
    fs::remove_file(sys.join("hard"))?; fs::remove_dir_all(&sys)?; fs::write(&sys, "not-a-dir")?;
    assert!(!is_clean()? && validate_codex_vendor_skills_dir(&sys, true).is_err());
    fs::remove_file(&sys)?; std::os::unix::fs::symlink(f._temp.path().join("dangling"), &sys)?;
    assert!(!is_clean()? && matches!(validate_codex_vendor_skills_dir(&sys, true), Err(ProfileError::Core(curator_core::CoreError::PathEscapeRefused))) && f.manager().sync_profile("starter", f.config()?).is_err());
    fs::remove_file(&sys)?;
    // Depth > 64 inside `.system` fails closed (`PathDepthExceeded`), and marker-only `.evil` fails `inspect_managed_homes`.
    let mut deep = sys.clone(); for i in 0..66 { deep.push(format!("d{i}")); }
    fs::create_dir_all(&deep)?; assert!(matches!(validate_codex_vendor_skills_dir(&sys, true), Err(ProfileError::Core(curator_core::CoreError::PathDepthExceeded))));
    fs::remove_dir_all(&sys)?; fs::create_dir_all(skills.join(".evil"))?;
    assert!(homes::inspect_managed_homes(&f.home.join("environments/starter"), curator_core::HARNESS_CODEX_CLI_BIT)?.homes[0].drift.iter().any(|d| d.contains("unexpected entries")));
    Ok(())
}

// Claim (ADR-010 Phase 1): adding `"runtime": {"compaction": "after_goal"}` to root
// `agent-context.json` emits strictly 0 B into every compiled harness prompt file.
#[test]
fn runtime_compaction_metadata_emits_zero_prompt_bytes_across_all_harnesses() -> Result {
    use curator_core::{HARNESS_ALL_MASK, Harness};
    let f = Fixture::new()?;
    let mut req = f.request()?;
    req.enabled_mask = HARNESS_ALL_MASK;
    f.manager().install_profile(req)?;
    let read_prompts = || -> Result<BTreeMap<&'static str, String>> {
        let mut out = BTreeMap::new();
        for h in [Harness::Antigravity, Harness::ClaudeCode, Harness::CodexCli, Harness::KimiCode, Harness::Pi] {
            let rel = curator_shell::homes::harness_env_spec(h).context_path;
            let p = f.home.join("environments/starter").join(h.canonical()).join(rel);
            out.insert(h.canonical(), fs::read_to_string(&p)?);
        }
        Ok(out)
    };
    let before = read_prompts()?;

    // Add 1-line `"runtime": {"compaction": "after_goal"}` to root agent-context.json and sync.
    let mut root: Value = serde_json::from_slice(&fs::read(f.repo.join("agent-context.json"))?)?;
    root.as_object_mut().ok_or("obj")?.insert("runtime".into(), json!({"compaction": "after_goal"}));
    f.manifest("agent-context.json", root)?;
    f.commit()?;
    f.manager().sync_profile("starter", f.config()?)?;
    let after = read_prompts()?;

    for (harness, b_text) in &before {
        let a_text = after.get(harness).ok_or("missing harness")?;
        assert_eq!(b_text.len(), a_text.len(), "0 B prompt growth violated on {harness}");
        let (_, b_body) = b_text.split_once("-->\n").ok_or("header")?;
        let (_, a_body) = a_text.split_once("-->\n").ok_or("header")?;
        assert_eq!(b_body, a_body, "prompt body diverged on {harness}");
        assert!(!a_text.contains("after_goal") && !a_text.contains("compaction") && !a_text.contains("\"runtime\""));
    }
    Ok(())
}
