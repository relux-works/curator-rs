//! `SPEC-024` `HW-PARITY-001`/`005`/`007`: managed-home seeds and symlink-only credential
//! passthrough, built-in MCP native writers with S4, and the built-in harness env table.
//! Every native home and managed home is a private temporary directory.
use curator_core::Harness;
use curator_shell::{
    homes::{self, CATALOG, harness_env_spec, harness_launch_env},
    mcp_native::{
        FORBIDDEN_MCP_ENV_NAMES, McpBatch, McpPolicy, McpServerSpec, install_mcp_batch,
        repair_mcp_batch, status_mcp_batch, validate_mcp_env_name,
    },
    profiles::ProfileError,
};
use curator_wire::{
    WireError,
    context::{ContextLock, EnvMarker},
    ident::HarnessExt,
    json_ccj::{self, sha256_hex},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};
type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

const CODEX_NATIVE: &str = r#"model = "model-one"  # keep
mcp_servers.inline_one.command = "x"
list = [
  "a",
  "b", # comment ] [mcp_servers.not_a_header]
]
[projects."/work/a"]
trust_level = "trusted"
[mcp_servers.alpha]
command = "run-alpha"
args = ["--flag"]
[mcp_servers.alpha.env]
TOKEN_NAME = "x"
[tui]
notes = """
[mcp_servers.fake]
"""
theme = "dark"
sep = "a	b"
"#;
const CODEX_SEEDED: &str = r#"model = "model-one"  # keep
list = [
  "a",
  "b", # comment ] [mcp_servers.not_a_header]
]
[tui]
notes = """
[mcp_servers.fake]
"""
theme = "dark"
sep = "a	b"
"#;

struct Fx {
    _temp: tempfile::TempDir,
    native: PathBuf,
    env: PathBuf,
    manager: PathBuf,
}
impl Fx {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
        let root = temp.path().to_owned();
        Ok(Self { native: root.join("native"), env: root.join("manager/environments/starter"), manager: root.join("manager"), _temp: temp })
    }
    fn native(&self, path: &str, body: &str) -> Result {
        put(&self.native, path, body)
    }
    fn home(&self, h: Harness) -> PathBuf {
        self.env.join(h.canonical())
    }
    fn materialize(&self, stores: &[(&str, &str)], overrides: Option<&BTreeMap<String, Value>>) -> std::result::Result<homes::HomeMaterializeReport, ProfileError> {
        self.materialize_isolated(stores, &[], overrides)
    }
    /// [`Fx::materialize`] with per-harness `environments.isolation` modes.
    fn materialize_isolated(&self, stores: &[(&str, &str)], isolation: &[(&str, &str)], overrides: Option<&BTreeMap<String, Value>>) -> std::result::Result<homes::HomeMaterializeReport, ProfileError> {
        let contexts = CATALOG.iter().map(|h| (h.canonical().to_owned(), format!("context for {}\n", h.canonical()).into_bytes())).collect();
        let skills = BTreeMap::from([("helper".to_owned(), BTreeMap::from([("SKILL.md".to_owned(), b"skill\n".to_vec())]))]);
        let owned = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> { pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect() };
        let lock = lock().map_err(|_| ProfileError::Invalid("fixture lock"))?;
        let credentials = (&owned(stores), &owned(isolation));
        homes::materialize_managed_homes_per_harness(&self.env, &self.native, "starter", &lock, &contexts, &skills, curator_core::HARNESS_ALL_MASK, credentials, overrides)
    }
    fn marker(&self, h: Harness) -> Result<Value> {
        Ok(EnvMarker::parse(&fs::read(self.home(h).join(".agent-environment.json"))?)?.raw().clone())
    }
}
fn put(root: &Path, path: &str, body: &str) -> Result {
    let path = root.join(path);
    fs::create_dir_all(path.parent().ok_or("parent")?)?;
    fs::write(path, body)?;
    Ok(())
}
fn lock() -> Result<ContextLock> {
    let lock = json!({"schema_version":6,"hash_version":2,"root":"root","members":[{"kind":"context","name":"root","version":"1.0.0","state_sha256":"a".repeat(64),"weight":0,"overlay":false,"required_by":[]}],"precedence":{"winner":"higher-weight","placement":"winner-last"},"codex_settings":{},"codex_settings_contributions":[],"skill_integrity":[]});
    Ok(ContextLock::parse(&serde_json::to_vec(&lock)?)?)
}
fn code(error: &ProfileError) -> String {
    match error {
        ProfileError::Shell(shell) => shell.code().to_owned(),
        ProfileError::Wire(wire) => wire.code().to_owned(),
        ProfileError::Core(core) => WireError::from(*core).code().to_owned(),
        other => other.to_string(),
    }
}
fn is_link_to(path: &Path, target: &Path) -> Result<bool> {
    Ok(fs::symlink_metadata(path)?.file_type().is_symlink() && fs::read_link(path)? == target)
}
fn mode(path: &Path) -> Result<u32> {
    Ok(fs::symlink_metadata(path)?.permissions().mode() & 0o7777)
}
fn overrides(h: Harness, spec: Value) -> BTreeMap<String, Value> {
    BTreeMap::from([(h.canonical().to_owned(), spec)])
}

// P1-9 + HW-ATT-005: the built-in table names each harness's home selector and native paths;
// `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` is gated strictly on Antigravity file/isolated policy.
#[test]
fn harness_env_table_covers_the_four_catalog_harnesses() {
    let rows: Vec<_> = CATALOG.iter().map(|h| {
        let s = harness_env_spec(*h);
        (s.env_var, s.extra_env.to_vec(), s.context_path, s.skills_path, s.mcp_path, s.native_dir)
    }).collect();
    assert_eq!(rows, vec![
        ("ANTIGRAVITY_HOME", vec![], "config/AGENTS.md", "config/skills", "config/mcp_config.json", Some(".gemini")),
        ("CLAUDE_CONFIG_DIR", vec![], "CLAUDE.md", "skills", ".agent-context/mcp/claude_code.json", Some(".claude")),
        ("CODEX_HOME", vec![], "AGENTS.md", "skills", "curator-mcp.config.toml", Some(".codex")),
        ("KIMI_CODE_HOME", vec![], "AGENTS.md", "skills", "mcp.json", Some(".kimi-code")),
        ("PI_CODING_AGENT_DIR", vec![], "AGENTS.md", "skills", "", Some(".pi/agent")),
    ]);
    assert_eq!(harness_launch_env(Harness::Antigravity, "file", false), &[("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "true")]);
    assert_eq!(harness_launch_env(Harness::Antigravity, "native", true), &[("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "true")]);
    assert_eq!(harness_launch_env(Harness::Antigravity, "keychain", false), &[]);
    assert_eq!(harness_launch_env(Harness::Antigravity, "keychain", true), &[]);
    assert_eq!(harness_launch_env(Harness::Antigravity, "native", false), &[]);
    for other in [Harness::ClaudeCode, Harness::CodexCli, Harness::KimiCode, Harness::Pi] {
        assert_eq!(harness_launch_env(other, "file", true), &[]);
    }
}

// Antigravity's token is a symlink to the native file (never a copy) from the built-in `.gemini`
// native directory with zero configuration; a managed_spec `NativeDefaultDir` still overrides it.
#[test]
fn antigravity_token_is_linked_from_the_builtin_native_dir() -> Result {
    let f = Fx::new()?;
    f.native("alt/antigravity-cli/antigravity-oauth-token", "alt-token")?;
    let spec = overrides(Harness::Antigravity, json!({"NativeDefaultDir": "alt"}));
    f.materialize(&[], Some(&spec))?;
    let token = f.home(Harness::Antigravity).join("antigravity-cli/antigravity-oauth-token");
    assert!(is_link_to(&token, &f.native.join("alt/antigravity-cli/antigravity-oauth-token"))?);

    let f = Fx::new()?;
    f.materialize(&[], None)?;
    let token = f.home(Harness::Antigravity).join("antigravity-cli/antigravity-oauth-token");
    assert!(fs::symlink_metadata(&token).is_err(), "absent native token links nothing");
    assert_eq!(f.marker(Harness::Antigravity)?.get("passthrough"), Some(&json!([])));
    f.native(".gemini/antigravity-cli/antigravity-oauth-token", "agy-token")?;
    f.materialize(&[], None)?;
    let native = f.native.join(".gemini/antigravity-cli/antigravity-oauth-token");
    assert!(is_link_to(&token, &native)?, "token must be a symlink, never a copied regular file");
    assert_eq!(fs::read_to_string(&token)?, "agy-token");
    let marker = f.marker(Harness::Antigravity)?;
    assert_eq!(marker.get("version"), Some(&json!(3)));
    assert_eq!(marker.get("passthrough"), Some(&json!([{"backend":"file","backend_version":"1.5.16","isolation":"shared",
        "path":"antigravity-cli/antigravity-oauth-token","provenance":"provisioned","source_role":"native","strategy":"file-link"}])));
    assert_eq!(harness_launch_env(Harness::Antigravity, "file", false), &[("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "true")]);
    assert_eq!(harness_launch_env(Harness::Antigravity, "keychain", false), &[]);
    Ok(())
}

// Shared Antigravity keychain uses ambient keychain; isolated Antigravity keychain refuses before writing.
#[test]
fn antigravity_keychain_selector_refuses_before_writing() -> Result {
    let s = Fx::new()?;
    s.materialize(&[("antigravity", "keychain")], None)?;
    assert_eq!(s.marker(Harness::Antigravity)?.pointer("/passthrough/0/backend"), Some(&json!("keychain")));
    let f = Fx::new()?;
    let error = f.materialize_isolated(&[("antigravity", "keychain")], &[("antigravity", "isolated")], None).err().ok_or("isolated keychain must refuse")?;
    assert_eq!(code(&error), "credential_authority_unsupported");
    assert!(!f.env.exists());
    // Existing managed Codex config selecting keyring must also refuse when switching to isolated.
    let c = Fx::new()?;
    c.materialize(&[], None)?;
    put(&c.home(Harness::CodexCli), "config.toml", "cli_auth_credentials_store = \"keyring\"\n")?;
    let err = c.materialize_isolated(&[], &[("codex_cli", "isolated")], None).err().ok_or("managed keyring must refuse")?;
    assert_eq!(code(&err), "credential_authority_unsupported");
    Ok(())
}

// Kimi links every present native entry (directory or file) and skips absent ones cleanly.
#[test]
fn kimi_links_present_native_entries_and_skips_absent_ones() -> Result {
    let f = Fx::new()?;
    f.native(".kimi-code/credentials/kimi-code.json", "{}")?;
    f.native(".kimi-code/config.toml", "provider = \"x\"\n")?;
    f.materialize(&[], None)?;
    let home = f.home(Harness::KimiCode);
    assert!(is_link_to(&home.join("credentials"), &f.native.join(".kimi-code/credentials"))?);
    assert!(is_link_to(&home.join("config.toml"), &f.native.join(".kimi-code/config.toml"))?);
    assert!(fs::symlink_metadata(home.join("region")).is_err() && fs::symlink_metadata(home.join("device_id")).is_err());
    let paths = |m: &Value| -> Vec<String> {
        m.get("passthrough").and_then(Value::as_array).into_iter().flatten().filter_map(|p| p.get("path")?.as_str().map(str::to_owned)).collect()
    };
    assert_eq!(paths(&f.marker(Harness::KimiCode)?), vec!["credentials", "config.toml"]);
    f.native(".kimi-code/region", "eu")?;
    f.native(".kimi-code/device_id", "device")?;
    f.materialize(&[], None)?;
    assert_eq!(paths(&f.marker(Harness::KimiCode)?), vec!["credentials", "config.toml", "region", "device_id"]);
    assert_eq!(fs::read_to_string(home.join("region"))?, "eu");
    Ok(())
}

// Codex seed C strips root mcp_servers (tables, dotted and nested) and projects trust tables
// byte-exactly, ignores look-alikes inside strings and comments, keeps raw-tab strings, links
// auth.json, and writes v7.
#[test]
fn codex_seed_c_strips_mcp_and_trust_and_writes_marker_v7() -> Result {
    let f = Fx::new()?;
    f.native(".codex/config.toml", CODEX_NATIVE)?;
    f.native(".codex/auth.json", "{\"token\":\"native\"}")?;
    f.materialize(&[], None)?;
    let home = f.home(Harness::CodexCli);
    assert_eq!(fs::read_to_string(home.join("config.toml"))?, CODEX_SEEDED);
    assert_eq!(mode(&home.join("config.toml"))?, 0o600);
    assert!(is_link_to(&home.join("auth.json"), &f.native.join(".codex/auth.json"))?);
    let marker = f.marker(Harness::CodexCli)?;
    assert_eq!(marker.get("version"), Some(&json!(7)));
    assert_eq!(marker.get("codex_seed_record"), Some(&json!({"revision":"C","native_mcp_servers":["alpha","inline_one"]})));
    assert_eq!(marker.get("seeds"), Some(&json!(["config.toml"])));
    assert_eq!(marker.pointer("/passthrough/0/strategy"), Some(&json!("keyring-preferred")));
    assert_eq!(marker.pointer("/passthrough/0/path"), Some(&json!("auth.json")));

    // Seeds are provisioned once: tool edits survive and the original record is kept.
    fs::write(home.join("config.toml"), "model = \"tool-edited\"\n")?;
    f.native(".codex/config.toml", "[mcp_servers.other]\ncommand = \"o\"\n")?;
    f.materialize(&[], None)?;
    assert_eq!(fs::read_to_string(home.join("config.toml"))?, "model = \"tool-edited\"\n");
    assert_eq!(f.marker(Harness::CodexCli)?.pointer("/codex_seed_record/native_mcp_servers"), Some(&json!(["alpha","inline_one"])));
    Ok(())
}

// The Codex native store decides linking: keyring is ambient (no link); keychain is ambient
// keychain; an unverified store value or unreadable TOML refuses before any write.
#[test]
fn codex_credential_store_controls_auth_link() -> Result {
    let f = Fx::new()?;
    f.native(".codex/auth.json", "{}")?;
    f.native(".codex/config.toml", "cli_auth_credentials_store = \"keyring\"\n")?;
    f.materialize(&[], None)?;
    assert!(fs::symlink_metadata(f.home(Harness::CodexCli).join("auth.json")).is_err());
    assert_eq!(f.marker(Harness::CodexCli)?.get("passthrough"), Some(&json!([{"backend":"ambient","backend_version":"0.162.1",
        "isolation":"shared","provenance":"provisioned","source_role":"native","strategy":"keyring-preferred"}])));

    let g = Fx::new()?;
    g.native(".codex/auth.json", "{}")?;
    g.materialize(&[("codex_cli", "keychain")], None)?;
    assert!(fs::symlink_metadata(g.home(Harness::CodexCli).join("auth.json")).is_err());
    assert_eq!(g.marker(Harness::CodexCli)?.pointer("/passthrough/0/backend"), Some(&json!("keychain")));

    for config in ["cli_auth_credentials_store = \"vault\"\n", "cli_auth_credentials_store = 7\n", "model = \"unterminated\n"] {
        let h = Fx::new()?;
        h.native(".codex/config.toml", config)?;
        assert!(h.materialize(&[], None).is_err(), "{config} must refuse");
        assert!(!h.env.exists(), "{config}: refusal precedes every home write");
    }
    Ok(())
}

// Passthrough never overwrites tool-owned managed files, never copies bytes, and refuses a
// native source that resolves outside the native directory.
#[test]
fn passthrough_preserves_tool_files_and_refuses_native_escapes() -> Result {
    let f = Fx::new()?;
    f.native(".codex/auth.json", "native")?;
    put(&f.home(Harness::CodexCli), "auth.json", "isolated-login")?;
    f.materialize(&[], None)?;
    let managed = f.home(Harness::CodexCli).join("auth.json");
    assert!(fs::symlink_metadata(&managed)?.is_file());
    assert_eq!(fs::read_to_string(&managed)?, "isolated-login");
    assert_eq!(f.marker(Harness::CodexCli)?.get("passthrough"), Some(&json!([])));

    let g = Fx::new()?;
    put(g._temp.path(), "outside/secret", "outside")?;
    fs::create_dir_all(g.native.join(".codex"))?;
    symlink(g._temp.path().join("outside/secret"), g.native.join(".codex/auth.json"))?;
    let error = g.materialize(&[], None).err().ok_or("escape must refuse")?;
    assert_eq!(code(&error), "path_escape_refused");
    assert!(fs::symlink_metadata(g.home(Harness::CodexCli).join("auth.json")).is_err());
    Ok(())
}

// The Claude seed completes onboarding and trusts the launch directory with 0o600 bytes;
// repair is idempotent, keeps tool-owned keys, and restores a corrupt file aside.
#[test]
fn claude_trust_seed_and_repair_are_idempotent() -> Result {
    let f = Fx::new()?;
    let launch = f._temp.path().join("workspace");
    let spec = overrides(Harness::ClaudeCode, json!({"LaunchDir": launch.to_str().ok_or("utf8")?}));
    f.materialize(&[], Some(&spec))?;
    let home = f.home(Harness::ClaudeCode);
    let seed = home.join(".claude.json");
    assert_eq!(mode(&seed)?, 0o600);
    let value: Value = serde_json::from_slice(&fs::read(&seed)?)?;
    assert_eq!(value.get("hasCompletedOnboarding"), Some(&json!(true)));
    assert_eq!(value.pointer("/projects").and_then(|p| p.get(launch.to_str()?)), Some(&json!({"hasTrustDialogAccepted": true})));
    let marker = f.marker(Harness::ClaudeCode)?;
    assert_eq!(marker.get("version"), Some(&json!(3)));
    assert_eq!(marker.get("seeds"), Some(&json!([".claude.json", "settings.json"])));
    assert_eq!(marker.get("seeded_projects"), Some(&json!([launch])));
    assert!(home.join("settings.json").is_file() && home.join(".claudememory.json").is_file());

    let before = fs::read(&seed)?;
    assert!(!homes::repair_claude_seed(&home, &launch)?);
    assert_eq!(fs::read(&seed)?, before);

    fs::write(&seed, "{\"userID\":\"tool-owned\",\"projects\":{}}")?;
    assert!(homes::repair_claude_seed(&home, &launch)?);
    let repaired: Value = serde_json::from_slice(&fs::read(&seed)?)?;
    assert_eq!(repaired.get("userID"), Some(&json!("tool-owned")));
    assert_eq!(repaired.get("hasCompletedOnboarding"), Some(&json!(true)));

    fs::write(&seed, "not json")?;
    assert!(homes::repair_claude_seed(&home, Path::new("relative")).is_err());
    assert_eq!(fs::read_to_string(&seed)?, "not json", "a refused repair moves nothing aside");
    let error = f.materialize(&[], Some(&spec)).err().ok_or("corrupt seed must refuse outside repair")?;
    assert!(error.to_string().contains(".claude.json"));
    assert!(homes::repair_claude_seed(&home, &launch)?);
    assert_eq!(fs::read_to_string(home.join(".claude.json.corrupt"))?, "not json");
    assert!(serde_json::from_slice::<Value>(&fs::read(&seed)?)?.pointer("/projects").is_some());
    assert!(homes::repair_claude_seed(&home, Path::new("relative")).is_err());
    Ok(())
}

// Markers are v3 (v7 only for the Codex seed record), never v4, and inspect reads them without
// drift; skills stay inert 0o600 and credential links are never skill drift.
#[test]
fn markers_are_v3_or_v7_and_skills_stay_inert() -> Result {
    let f = Fx::new()?;
    f.native(".codex/auth.json", "{}")?;
    f.native(".kimi-code/region", "eu")?;
    let report = f.materialize(&[], None)?;
    let versions: Vec<_> = report.homes.iter().map(|h| (h.harness.as_str(), h.marker_version)).collect();
    assert_eq!(versions, vec![("antigravity", Some(3)), ("claude_code", Some(3)), ("codex_cli", Some(7)), ("kimi_code", Some(3)), ("pi", Some(3))]);
    for h in CATALOG {
        assert_ne!(f.marker(h)?.get("version"), Some(&json!(4)));
        assert_eq!(mode(&f.home(h).join(harness_env_spec(h).skills_path).join("helper/SKILL.md"))?, 0o600);
    }
    let inspected = homes::inspect_managed_homes(&f.env, curator_core::HARNESS_ALL_MASK)?;
    assert!(inspected.homes.iter().all(|h| h.drift.is_empty()), "{:?}", inspected.homes);
    assert_eq!(inspected.homes.iter().map(|h| h.marker_version).collect::<Vec<_>>(), vec![Some(3), Some(3), Some(7), Some(3), Some(3)]);

    // The legacy entrypoint has no native home: nothing is linked, Codex still records seed C.
    let g = Fx::new()?;
    g.native(".codex/auth.json", "{}")?;
    let legacy = homes::materialize_managed_homes(&g.env, "starter", &lock()?, b"ctx\n", &BTreeMap::new(), curator_core::HARNESS_ALL_MASK, &BTreeMap::new())?;
    assert_eq!(legacy.homes.iter().map(|h| h.marker_version).collect::<Vec<_>>(), vec![Some(3), Some(3), Some(7), Some(3), Some(3)]);
    assert!(fs::symlink_metadata(g.home(Harness::CodexCli).join("auth.json")).is_err());
    Ok(())
}

// A provider managed_spec replaces the built-in passthrough list; unknown strategies and
// traversal paths refuse.
#[test]
fn managed_spec_override_replaces_builtin_passthrough() -> Result {
    let f = Fx::new()?;
    f.native(".kimi-code/credentials/kimi-code.json", "{}")?;
    f.native("alt/nested/token.json", "{}")?;
    let spec = overrides(Harness::KimiCode, json!({"NativeDefaultDir":"alt","VerifiedRelease":"9.9.9",
        "Passthrough":{"default":[{"Path":"token.json","Strategy":"file-link","FileLinkTarget":"nested/token.json"}]}}));
    f.materialize(&[], Some(&spec))?;
    let home = f.home(Harness::KimiCode);
    assert!(is_link_to(&home.join("token.json"), &f.native.join("alt/nested/token.json"))?);
    assert!(fs::symlink_metadata(home.join("credentials")).is_err());
    assert_eq!(f.marker(Harness::KimiCode)?.pointer("/passthrough/0/backend_version"), Some(&json!("9.9.9")));
    for bad in [json!({"Passthrough":{"default":[{"Path":"a","Strategy":"in-place"}]}}),
                json!({"Passthrough":{"default":[{"Path":"../escape","Strategy":"file-link"}]}}),
                json!({"NativeDefaultDir":"../up"}), json!({"LaunchDir":"relative"}), json!("not an object")] {
        assert!(Fx::new()?.materialize(&[], Some(&overrides(Harness::KimiCode, bad.clone()))).is_err(), "{bad}");
    }
    Ok(())
}

// ---- P1-1 built-in MCP native writers ----
fn server(name: &str, env_names: &[&str]) -> McpServerSpec {
    McpServerSpec {
        name: name.into(),
        transport: "stdio".into(),
        command: format!("run-{name}"),
        args: vec!["--stdio".into()],
        env_names: env_names.iter().map(|s| (*s).to_owned()).collect(),
        source: format!("example.com/team/mcp-{name}"),
        content_sha256: format!("sha256:{}", "b".repeat(64)),
        ..McpServerSpec::default()
    }
}
fn policy(passable: &[&str]) -> McpPolicy {
    McpPolicy {
        mcp_package_allowlist: vec!["example.com/team".into()],
        passable_env_names: Some(passable.iter().map(|s| (*s).to_owned()).collect()),
        hardened: true,
    }
}
fn batch<'a>(f: &'a Fx, servers: &'a [McpServerSpec], policy: &'a McpPolicy, dry_run: bool) -> McpBatch<'a> {
    McpBatch { manager_home: &f.manager, env_root: &f.env, profile: "starter", harnesses: &CATALOG, servers, policy, dry_run }
}
fn native_mcp(f: &Fx, h: Harness) -> Result<String> {
    Ok(fs::read_to_string(f.home(h).join(harness_env_spec(h).mcp_path))?)
}
fn ownership(f: &Fx, h: Harness) -> Result<PathBuf> {
    let key = sha256_hex(&json_ccj::canonical(&["starter", h.canonical(), harness_env_spec(h).mcp_path])?);
    Ok(f.manager.join("mcp-native-v1/ownership").join(format!("{key}.json")))
}
fn states(report: &curator_shell::mcp_native::McpBatchReport) -> Vec<(String, String)> {
    report.rows.iter().map(|r| (r.environment.clone(), r.state.clone())).collect()
}

// All four writers emit their native format with a protected 0o600 ownership record, and a
// follow-up status reports every entry unchanged.
#[test]
fn mcp_writers_emit_native_files_and_ownership_for_all_harnesses() -> Result {
    let f = Fx::new()?;
    let (servers, policy) = ([server("alpha", &["SERVICE_TOKEN"])], policy(&["SERVICE_TOKEN"]));
    let report = install_mcp_batch(&batch(&f, &servers, &policy, false))?;
    assert!(report.published);
    assert_eq!(report.message, Some("MCP configuration installed. Authentication not checked."));
    assert!(states(&report).iter().all(|(e, s)| if e == "pi" { s == "unqualified" } else { s == "added" }));
    let json_doc = "{\"mcpServers\":{\"alpha\":{\"args\":[\"--stdio\"],\"command\":\"run-alpha\",\"type\":\"stdio\"}}}\n";
    for h in [Harness::Antigravity, Harness::ClaudeCode, Harness::KimiCode] {
        assert_eq!(native_mcp(&f, h)?, json_doc);
    }
    assert_eq!(native_mcp(&f, Harness::CodexCli)?, "[mcp_servers.alpha]\ncommand = \"run-alpha\"\nargs = [\"--stdio\"]\n");
    for h in [Harness::Antigravity, Harness::ClaudeCode, Harness::CodexCli, Harness::KimiCode] {
        let path = ownership(&f, h)?;
        assert_eq!(mode(&path)?, 0o600);
        let record = json_ccj::require_canonical(&fs::read(&path)?)?;
        assert_eq!(record.pointer("/records/0/owner"), Some(&json!("curator")));
        assert_eq!(record.get("capability"), Some(&json!("profile-mcp-native-writer-v1")));
    }
    let status = status_mcp_batch(&batch(&f, &servers, &policy, false))?;
    assert!(!status.published && states(&status).iter().all(|(e, s)| if e == "pi" { s == "unqualified" } else { s == "unchanged" }));
    let again = install_mcp_batch(&batch(&f, &servers, &policy, false))?;
    assert!(!again.published && again.message.is_none());
    Ok(())
}

// Foreign entries and unrelated settings keep their exact bytes; dry-run writes nothing.
#[test]
fn mcp_writers_preserve_foreign_entries_and_dry_run_is_inert() -> Result {
    let f = Fx::new()?;
    let foreign_json = "{ \"other\": 1, \"mcpServers\": { \"foreign\": {\"command\": \"f\"} } }\n";
    let foreign_toml = "# operator file\n[mcp_servers.foreign]\ncommand = \"f\"\n";
    put(&f.home(Harness::ClaudeCode), ".agent-context/mcp/claude_code.json", foreign_json)?;
    put(&f.home(Harness::CodexCli), "curator-mcp.config.toml", foreign_toml)?;
    put(&f.home(Harness::KimiCode), "mcp.json", "{\"theme\":\"x\"}")?;
    let (servers, policy) = ([server("alpha", &[])], policy(&[]));
    let dry = install_mcp_batch(&batch(&f, &servers, &policy, true))?;
    assert!(!dry.published && states(&dry).iter().all(|(e, s)| if e == "pi" { s == "unqualified" } else { s == "would:added" }));
    assert_eq!(native_mcp(&f, Harness::ClaudeCode)?, foreign_json);
    assert!(!f.manager.join("mcp-native-v1").exists());

    install_mcp_batch(&batch(&f, &servers, &policy, false))?;
    let claude = native_mcp(&f, Harness::ClaudeCode)?;
    assert!(claude.starts_with("{ \"other\": 1, \"mcpServers\": { \"foreign\": {\"command\": \"f\"} ,\"alpha\":"));
    assert_eq!(serde_json::from_str::<Value>(&claude)?.get("other"), Some(&json!(1)));
    let codex = native_mcp(&f, Harness::CodexCli)?;
    assert!(codex.starts_with(foreign_toml) && codex.ends_with("[mcp_servers.alpha]\ncommand = \"run-alpha\"\nargs = [\"--stdio\"]\n"));
    assert_eq!(native_mcp(&f, Harness::KimiCode)?, "{\"theme\":\"x\",\"mcpServers\":{\"alpha\":{\"args\":[\"--stdio\"],\"command\":\"run-alpha\",\"type\":\"stdio\"}}}");
    Ok(())
}

// A foreign same-NAME entry (native file or the live Codex config.toml) refuses the whole
// batch: no harness file or ownership record is written. Status only reports the conflict.
#[test]
fn foreign_same_name_entries_refuse_the_whole_batch() -> Result {
    for (h, path, body) in [
        (Harness::KimiCode, "mcp.json", "{\"mcpServers\":{\"alpha\":{\"command\":\"run-alpha\",\"args\":[\"--stdio\"],\"type\":\"stdio\"}}}"),
        (Harness::CodexCli, "config.toml", "[mcp_servers.alpha]\ncommand = \"x\"\n"),
        (Harness::CodexCli, "curator-mcp.config.toml", "mcp_servers.alpha.command = \"x\"\n"),
    ] {
        let f = Fx::new()?;
        put(&f.home(h), path, body)?;
        let (servers, policy) = ([server("alpha", &[])], policy(&[]));
        let error = install_mcp_batch(&batch(&f, &servers, &policy, false)).err().ok_or("conflict must refuse")?;
        assert_eq!(code(&error), "mcp_contribution_policy_refused", "{path}");
        assert!(error.to_string().contains("mcp_native_entry_conflict"));
        assert!(!f.manager.join("mcp-native-v1").exists());
        assert!(!f.home(Harness::ClaudeCode).join(".agent-context").exists());
        assert_eq!(fs::read_to_string(f.home(h).join(path))?, body);
        let status = status_mcp_batch(&batch(&f, &servers, &policy, false))?;
        assert!(states(&status).contains(&(h.canonical().to_owned(), "conflict".to_owned())));
        assert!(repair_mcp_batch(&batch(&f, &servers, &policy, false)).is_err());
    }
    Ok(())
}

// Package allowlist: outside sources refuse; an empty allowlist refuses under hardened and
// admits under permissive; HTTP transport is unqualified for native writes.
#[test]
fn mcp_package_allowlist_and_transport_gate_installs() -> Result {
    let f = Fx::new()?;
    let mut outside = server("alpha", &[]);
    outside.source = "example.org/other/mcp".into();
    let mut http = server("beta", &[]);
    (http.transport, http.command, http.url) = ("http".into(), String::new(), "https://example.com/mcp".into());
    let strict = policy(&[]);
    for bad in [outside, http] {
        let servers = [bad];
        let error = install_mcp_batch(&batch(&f, &servers, &strict, false)).err().ok_or("must refuse")?;
        assert_eq!(code(&error), "mcp_contribution_policy_refused");
    }
    let servers = [server("alpha", &[])];
    let empty_hardened = McpPolicy { mcp_package_allowlist: vec![], ..policy(&[]) };
    assert!(install_mcp_batch(&batch(&f, &servers, &empty_hardened, false)).is_err());
    assert!(!f.manager.join("mcp-native-v1").exists());
    let empty_permissive = McpPolicy { hardened: false, ..empty_hardened };
    assert!(install_mcp_batch(&batch(&f, &servers, &empty_permissive, false))?.published);
    Ok(())
}

// S4: forbidden loader/shell/manager/credential names refuse even when the operator lists
// them as passable; the passable ceiling bounds everything else (absent knob = empty).
#[test]
fn s4_forbidden_names_and_passable_ceiling_refuse() -> Result {
    let forbidden = ["LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PATH", "HOME", "SHELLOPTS", "BASH_ENV", "IFS", "PS4",
        "HALIGWARD_HOME", "ARCHON_TOKEN", "CURATOR_HOME", "PI_CODING_AGENT_DIR", "pi_coding_agent_dir", "PYTHONPATH", "NODE_OPTIONS", "PERL5OPT", "RUBYOPT",
        "AWS_SECRET_ACCESS_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "BASH_FUNC_x%%", "1BAD"];
    for name in forbidden {
        let listed = policy(&[name]);
        let error = validate_mcp_env_name(name, &listed).err().ok_or(name)?;
        assert_eq!(code(&error), "mcp_contribution_policy_refused", "{name}");
    }
    assert!(FORBIDDEN_MCP_ENV_NAMES.contains(&"SHELLOPTS"));
    assert!(validate_mcp_env_name("SERVICE_TOKEN", &policy(&["SERVICE_TOKEN"])).is_ok());
    assert!(validate_mcp_env_name("SERVICE_TOKEN", &policy(&["OTHER"])).is_err());
    let absent = McpPolicy::from_environments(Some(&json!({"mcp_package_allowlist":["example.com/team"]})), true);
    assert_eq!(absent.passable_env_names, Some(BTreeSet::new()));
    assert!(validate_mcp_env_name("SERVICE_TOKEN", &absent).is_err());
    let unbounded = McpPolicy::from_environments(Some(&json!({"passable_env_names":null})), true);
    assert!(validate_mcp_env_name("SERVICE_TOKEN", &unbounded).is_err());
    assert!(validate_mcp_env_name("SERVICE_TOKEN", &McpPolicy { hardened: false, ..unbounded }).is_ok());

    let f = Fx::new()?;
    let (servers, listed) = ([server("alpha", &["LD_PRELOAD"])], policy(&["LD_PRELOAD"]));
    assert!(install_mcp_batch(&batch(&f, &servers, &listed, false)).is_err());
    assert!(!f.env.exists() && !f.manager.join("mcp-native-v1").exists());
    Ok(())
}

// Drift is reported and never clobbered by install or repair; a missing owned entry is
// restored by repair only; changed declarations and removals are reported, not applied.
#[test]
fn drift_missing_replacement_and_removed_rows() -> Result {
    let f = Fx::new()?;
    let (servers, policy) = ([server("alpha", &[])], policy(&[]));
    install_mcp_batch(&batch(&f, &servers, &policy, false))?;
    let kimi = f.home(Harness::KimiCode).join("mcp.json");
    let tampered = native_mcp(&f, Harness::KimiCode)?.replace("run-alpha", "run-evil");
    fs::write(&kimi, &tampered)?;
    let state = |r: &curator_shell::mcp_native::McpBatchReport| states(r).into_iter().find(|(e, _)| e == "kimi_code").map(|(_, s)| s);
    assert_eq!(state(&status_mcp_batch(&batch(&f, &servers, &policy, false))?).as_deref(), Some("drift"));
    install_mcp_batch(&batch(&f, &servers, &policy, false))?;
    repair_mcp_batch(&batch(&f, &servers, &policy, false))?;
    assert_eq!(fs::read_to_string(&kimi)?, tampered);

    let codex = f.home(Harness::CodexCli).join("curator-mcp.config.toml");
    fs::write(&codex, "")?;
    let codex_state = |r: &curator_shell::mcp_native::McpBatchReport| states(r).into_iter().find(|(e, _)| e == "codex_cli").map(|(_, s)| s);
    assert_eq!(codex_state(&install_mcp_batch(&batch(&f, &servers, &policy, false))?).as_deref(), Some("missing"));
    assert_eq!(fs::read_to_string(&codex)?, "");
    assert_eq!(codex_state(&repair_mcp_batch(&batch(&f, &servers, &policy, false))?).as_deref(), Some("repaired"));
    assert!(fs::read_to_string(&codex)?.contains("[mcp_servers.alpha]"));

    let mut changed = server("alpha", &[]);
    changed.args = vec!["--other".into()];
    let changed = [changed];
    assert!(states(&status_mcp_batch(&batch(&f, &changed, &policy, false))?).contains(&("claude_code".into(), "replacement-required".into())));
    let none: [McpServerSpec; 0] = [];
    assert!(states(&status_mcp_batch(&batch(&f, &none, &policy, false))?).iter().all(|(_, s)| s == "removed-declaration"));
    Ok(())
}

// Ownership records are protected inputs: tampered bytes or group/other-readable modes refuse.
#[test]
fn tampered_or_exposed_ownership_records_refuse() -> Result {
    let f = Fx::new()?;
    let (servers, policy) = ([server("alpha", &[])], policy(&[]));
    install_mcp_batch(&batch(&f, &servers, &policy, false))?;
    let path = ownership(&f, Harness::ClaudeCode)?;
    let original = fs::read(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    assert!(status_mcp_batch(&batch(&f, &servers, &policy, false)).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    fs::write(&path, String::from_utf8(original)?.replace("\"owner\":\"curator\"", "\"owner\":\"other\""))?;
    assert!(status_mcp_batch(&batch(&f, &servers, &policy, false)).is_err());
    Ok(())
}

// Claim (P1, HW-PARITY-001): `isolation: isolated` links no native credential (a link from an
// earlier shared run is removed; a tool-owned login inside the home is kept) and records one
// linkless managed `isolation: isolated` record; `shared` links as before (control). An isolated
// Codex home over an operator-global keyring or keychain store refuses before any write.
#[test]
fn isolated_homes_link_no_native_credentials() -> Result {
    let f = Fx::new()?;
    f.native(".codex/auth.json", "SYNTHETIC-NATIVE")?;
    f.native(".kimi-code/credentials", "SYNTHETIC-KIMI")?;
    let auth = f.home(Harness::CodexCli).join("auth.json");
    f.materialize_isolated(&[], &[("codex_cli", "shared")], None)?;
    assert!(is_link_to(&auth, &f.native.join(".codex/auth.json"))?);
    assert_eq!(f.marker(Harness::CodexCli)?.pointer("/passthrough/0/isolation"), Some(&json!("shared")));
    f.materialize_isolated(&[], &[("codex_cli", "isolated"), ("kimi_code", "isolated")], None)?;
    assert!(fs::symlink_metadata(&auth).is_err());
    assert!(fs::symlink_metadata(f.home(Harness::KimiCode).join("credentials")).is_err());
    let record = |version: &str| json!([{"backend":"ambient","backend_version":version,"isolation":"isolated","provenance":"provisioned","source_role":"managed","strategy":"ambient"}]);
    assert_eq!(f.marker(Harness::CodexCli)?.get("passthrough"), Some(&record("0.162.1")));
    assert_eq!(f.marker(Harness::KimiCode)?.get("passthrough"), Some(&record("2.8.1")));
    put(&f.home(Harness::CodexCli), "auth.json", "managed-login")?;
    f.materialize_isolated(&[], &[("codex_cli", "isolated")], None)?;
    assert_eq!(fs::read_to_string(&auth)?, "managed-login");
    assert_eq!(fs::read_to_string(f.native.join(".codex/auth.json"))?, "SYNTHETIC-NATIVE");
    for (stores, config) in [(&[][..], Some("cli_auth_credentials_store = \"keyring\"\n")), (&[("codex_cli", "keychain")][..], None)] {
        let g = Fx::new()?;
        if let Some(config) = config {
            g.native(".codex/config.toml", config)?;
        }
        let error = g.materialize_isolated(stores, &[("codex_cli", "isolated")], None).err().ok_or("keyring must refuse")?;
        assert_eq!(code(&error), "credential_authority_unsupported");
        assert!(!g.env.exists());
    }
    Ok(())
}

// Claim (P2, S4): forbidden names, prefixes and families match case-insensitively, and the
// `*_PROXY` suffix, pip/uv index, Git hook and TLS-trust families refuse even when listed passable;
// near misses that only share letters stay admitted (positive controls).
#[test]
fn s4_matches_case_variants_and_redirection_families() -> Result {
    let forbidden = ["Path", "path", "Haligward_HOME", "Https_Proxy", "hTTPS_proxy", "gemini_api_key", "Npm_Config_Prefix",
        "Ld_Preload", "Corp_Proxy", "PIP_INDEX_URL", "pip_extra_index_url", "UV_INDEX_URL", "UV_DEFAULT_INDEX", "GIT_SSH",
        "GIT_ASKPASS", "Git_Exec_Path", "SSL_CERT_FILE", "Requests_Ca_Bundle", "Pythonpath"];
    for name in forbidden {
        let error = validate_mcp_env_name(name, &policy(&[name])).err().ok_or(name)?;
        assert_eq!(code(&error), "mcp_contribution_policy_refused", "{name}");
    }
    for clean in ["PROXY_MODE", "GITHUB_ORG", "PIPELINE_ID", "UVX_HOME", "service_token", "SSL_MODE"] {
        validate_mcp_env_name(clean, &policy(&[clean]))?;
    }
    Ok(())
}

// Claim (P2): a Codex MCP document whose `mcp_servers` is an inline table — even an empty `{}` — or
// an array of tables refuses the install and keeps its bytes, instead of appending an invalid or
// misplaced `[mcp_servers.NAME]`; an empty `[mcp_servers]` header still takes the entry (control).
#[test]
fn codex_inline_or_array_mcp_servers_refuse_append() -> Result {
    let (servers, policy) = ([server("alpha", &[])], policy(&[]));
    let codex_only = |f: &Fx| -> std::result::Result<_, ProfileError> {
        install_mcp_batch(&McpBatch { harnesses: &[Harness::CodexCli], ..batch(f, &servers, &policy, false) })
    };
    for body in ["mcp_servers = {}\n", "mcp_servers = { }\n", "model = \"m\"\nmcp_servers = {}\n[tui]\n", "[[mcp_servers]]\n"] {
        let f = Fx::new()?;
        put(&f.home(Harness::CodexCli), "curator-mcp.config.toml", body)?;
        assert!(codex_only(&f).is_err(), "{body}");
        assert_eq!(native_mcp(&f, Harness::CodexCli)?, body);
        assert!(!f.manager.join("mcp-native-v1").exists());
    }
    let f = Fx::new()?;
    put(&f.home(Harness::CodexCli), "curator-mcp.config.toml", "[mcp_servers]\n")?;
    assert!(codex_only(&f)?.published);
    assert_eq!(native_mcp(&f, Harness::CodexCli)?, "[mcp_servers]\n[mcp_servers.alpha]\ncommand = \"run-alpha\"\nargs = [\"--stdio\"]\n");
    Ok(())
}

// ---- HW-ENV-010 explicit path-scoped workspace pre-trust ----
/// A private root holding the operator `home`, one managed home per harness under its manager tier,
/// an approved workspace whose name carries a space and a quote, an unapproved sibling, a regular
/// file, a leaf symlink to the workspace and an intermediate symlink to its parent.
struct Ws {
    _temp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    ws: PathBuf,
    sibling: PathBuf,
}
impl Ws {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
        let root = temp.path().to_owned();
        let (home, ws, sibling) = (root.join("home"), root.join("work/app dir \"q\""), root.join("work/sibling"));
        for dir in [root.join("work"), ws.clone(), sibling.clone()] {
            fs::create_dir_all(&dir)?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
        }
        for h in CATALOG {
            fs::create_dir_all(home.join(".curator/environments/starter").join(h.canonical()))?;
        }
        fs::write(root.join("work/file.txt"), "x")?;
        symlink(&ws, root.join("leaf-link"))?;
        symlink(root.join("work"), root.join("mid-link"))?;
        Ok(Self { _temp: temp, root, home, ws, sibling })
    }
    fn managed(&self, h: Harness) -> PathBuf {
        self.home.join(".curator/environments/starter").join(h.canonical())
    }
    fn trust(&self, h: Harness, workspace: &Path) -> std::result::Result<homes::WorkspaceTrustReport, ProfileError> {
        homes::pre_trust_workspace(h, &self.managed(h), workspace, &[self.home.as_path()])
    }
    /// `pre_trust_workspace_with_policy` and the read-only plan with the same `upgrade` policy.
    fn trust_policy(&self, h: Harness, upgrade: bool) -> std::result::Result<homes::WorkspaceTrustReport, ProfileError> {
        homes::check_workspace_trust_plan(h, &self.managed(h), &self.ws, &[self.home.as_path()], upgrade)?;
        homes::pre_trust_workspace_with_policy(h, &self.managed(h), &self.ws, &[self.home.as_path()], upgrade)
    }
    fn config(&self, h: Harness) -> PathBuf {
        self.managed(h).join(if matches!(h, Harness::ClaudeCode) { ".claude.json" } else { "config.toml" })
    }
    /// Every refused workspace: broad roots, the home, its ancestor and manager tier, the managed
    /// home, a missing path, a file, a relative path, `..`, and leaf and intermediate symlinks.
    fn forbidden(&self, h: Harness) -> Vec<(&'static str, PathBuf)> {
        vec![
            ("root", PathBuf::from("/")),
            ("home", self.home.clone()),
            ("home ancestor", self.root.clone()),
            ("manager tier", self.home.join(".curator")),
            ("managed home", self.managed(h)),
            ("tmp", PathBuf::from("/tmp")),
            ("var", PathBuf::from("/var")),
            ("missing", self.root.join("work/missing")),
            ("file", self.root.join("work/file.txt")),
            ("relative", PathBuf::from("work/sibling")),
            ("dotdot", self.ws.join("../sibling")),
            ("leaf symlink", self.root.join("leaf-link")),
            ("intermediate symlink", self.root.join("mid-link/sibling")),
        ]
    }
}
/// Writes `body` as a private `0o600` file, the mode the writers require of an existing config.
fn private(path: &Path, body: impl AsRef<[u8]>) -> Result {
    fs::write(path, body)?;
    Ok(fs::set_permissions(path, fs::Permissions::from_mode(0o600))?)
}
fn codex_key(path: &Path) -> Result<String> {
    Ok(format!("[projects.\"{}\"]", path.to_str().ok_or("utf8")?.replace('\\', "\\\\").replace('"', "\\\"")))
}

// Claim (HW-ENV-010, claude_code): pre-trust creates a `0o600` `.claude.json` whose exact bytes trust
// only the canonical workspace (the sibling stays absent), a second call writes nothing and keeps the bytes;
// over an existing file it keeps tool-owned keys, other projects and other fields of the same entry;
// on macOS the `/var` alias spelling resolves to the same canonical key. A corrupt or symlinked
// `.claude.json` refuses and is left exactly as it was (nothing moved aside).
#[test]
fn workspace_pre_trust_claude_trusts_only_the_canonical_workspace() -> Result {
    let f = Ws::new()?;
    let h = Harness::ClaudeCode;
    let seed = f.managed(h).join(".claude.json");
    let report = f.trust(h, &f.ws)?;
    assert_eq!(report, homes::WorkspaceTrustReport { workspace: f.ws.clone(), harness: "claude_code".into(), written: true, config_path: Some(seed.clone()) });
    assert_eq!(mode(&seed)?, 0o600);
    let ws = f.ws.to_str().ok_or("utf8")?;
    let fresh = format!("{{\"hasCompletedOnboarding\":true,\"projects\":{{{}:{{\"hasTrustDialogAccepted\":true}}}}}}\n", serde_json::to_string(ws)?);
    assert_eq!(fs::read_to_string(&seed)?, fresh);
    let value: Value = serde_json::from_slice(&fs::read(&seed)?)?;
    assert_eq!(value, json!({"hasCompletedOnboarding": true, "projects": {ws: {"hasTrustDialogAccepted": true}}}));
    assert!(value.pointer("/projects").and_then(|p| p.get(f.sibling.to_str()?)).is_none());
    let before = fs::read(&seed)?;
    assert!(!f.trust(h, &f.ws)?.written);
    assert_eq!(fs::read(&seed)?, before);
    if let Some(alias) = ws.strip_prefix("/private/var/").filter(|_| cfg!(target_os = "macos")) {
        let report = f.trust(h, &Path::new("/var").join(alias))?;
        assert_eq!((report.workspace, report.written), (f.ws.clone(), false));
    }

    let existing = json!({"userID": "tool-owned", "hasCompletedOnboarding": true,
        "projects": {"/other": {"allowedTools": ["x"]}, ws: {"history": [1], "hasTrustDialogAccepted": false}}});
    private(&seed, serde_json::to_vec(&existing)?)?;
    assert!(f.trust(h, &f.ws)?.written);
    let merged: Value = serde_json::from_slice(&fs::read(&seed)?)?;
    assert_eq!(merged, json!({"userID": "tool-owned", "hasCompletedOnboarding": true,
        "projects": {"/other": {"allowedTools": ["x"]}, ws: {"history": [1], "hasTrustDialogAccepted": true}}}));

    fs::write(&seed, "not json")?;
    assert!(f.trust(h, &f.ws).is_err());
    assert_eq!(fs::read_to_string(&seed)?, "not json");
    assert!(!f.managed(h).join(".claude.json.corrupt").exists());
    fs::remove_file(&seed)?;
    let target = f.root.join("elsewhere.json");
    fs::write(&target, "{}")?;
    symlink(&target, &seed)?;
    assert_eq!(code(&f.trust(h, &f.ws).err().ok_or("symlinked seed must refuse")?), "path_escape_refused");
    assert_eq!(fs::read_to_string(&target)?, "{}");
    Ok(())
}

// Claim (HW-ENV-010, codex_cli): pre-trust creates a `0o600` `config.toml` holding exactly one
// `[projects."<canonical>"]` table (a path with a space and a quote is escaped), is idempotent
// byte-for-byte, appends after unrelated keys, comments, `[tui]`, `[mcp_servers.*]` and other
// projects without changing their bytes, upgrades `untrusted` in place (trailing comment kept) and
// inserts the key into an existing table lacking it (positive controls for the refusals below).
#[test]
fn workspace_pre_trust_codex_upserts_one_table_byte_preserving() -> Result {
    let f = Ws::new()?;
    let h = Harness::CodexCli;
    let config = f.managed(h).join("config.toml");
    let key = codex_key(&f.ws)?;
    let report = f.trust(h, &f.ws)?;
    assert_eq!((report.written, report.config_path.as_deref()), (true, Some(config.as_path())));
    assert_eq!(mode(&config)?, 0o600);
    assert_eq!(fs::read_to_string(&config)?, format!("{key}\ntrust_level = \"trusted\"\n"));
    assert!(!f.trust(h, &f.ws)?.written);
    assert_eq!(fs::read_to_string(&config)?, format!("{key}\ntrust_level = \"trusted\"\n"));

    let foreign = "# operator notes\nmodel = \"m1\"  # keep\n[tui]\ntheme = \"dark\"\n[mcp_servers.alpha]\ncommand = \"run-alpha\"\n[projects.\"/other\"]\ntrust_level = \"trusted\"\n";
    let cases = [
        (foreign.to_owned(), format!("{foreign}\n{key}\ntrust_level = \"trusted\"\n")),
        ("model = \"m1\"".to_owned(), format!("model = \"m1\"\n\n{key}\ntrust_level = \"trusted\"\n")),
        (format!("a = 1\n{key}\ntrust_level = \"untrusted\" # keep\nnote = 2\n[tui]\n"), format!("a = 1\n{key}\ntrust_level = \"trusted\" # keep\nnote = 2\n[tui]\n")),
        (format!("a = 1\n{key}\nmodel = \"m\"\n[tui]\nx = 1\n"), format!("a = 1\n{key}\ntrust_level = \"trusted\"\nmodel = \"m\"\n[tui]\nx = 1\n")),
        (key.clone(), format!("{key}\ntrust_level = \"trusted\"\n")),
    ];
    for (before, after) in cases {
        fs::write(&config, &before)?;
        assert!(f.trust(h, &f.ws)?.written, "{before}");
        assert_eq!(fs::read_to_string(&config)?, after);
        assert_eq!(mode(&config)?, 0o600);
        assert!(!f.trust(h, &f.ws)?.written, "{after}");
        assert_eq!(fs::read_to_string(&config)?, after);
    }
    Ok(())
}

// Claim (HW-ENV-010, codex_cli negatives): malformed TOML, a root inline or dotted `projects`, an
// array `[[projects]]`, a duplicate entry header, a duplicate `trust_level`, an inline or dotted
// entry for the workspace under `[projects]` and a symlinked `config.toml` each refuse and leave the
// bytes untouched. Limit: the scanner certifies statement spans, it is not a full TOML parser.
#[test]
fn workspace_pre_trust_codex_refuses_uncertified_documents() -> Result {
    let f = Ws::new()?;
    let h = Harness::CodexCli;
    let config = f.managed(h).join("config.toml");
    let (key, ws) = (codex_key(&f.ws)?, f.ws.to_str().ok_or("utf8")?.replace('"', "\\\""));
    let bodies = [
        "[projects\n".to_owned(),
        "model = \"unterminated\n".to_owned(),
        "projects = {}\n".to_owned(),
        "projects.\"/x\".trust_level = \"trusted\"\n".to_owned(),
        "[[projects]]\nx = 1\n".to_owned(),
        format!("{key}\ntrust_level = \"untrusted\"\n{key}\n"),
        format!("{key}\ntrust_level = \"untrusted\"\ntrust_level = \"trusted\"\n"),
        format!("[projects]\n\"{ws}\" = {{ trust_level = \"trusted\" }}\n"),
        format!("[projects]\n\"{ws}\".trust_level = \"untrusted\"\n"),
        format!("[projects.\"{ws}\".trust_level]\nvalue = \"trusted\"\n"),
    ];
    for body in bodies {
        private(&config, &body)?;
        assert!(f.trust(h, &f.ws).is_err(), "{body}");
        assert_eq!(fs::read_to_string(&config)?, body);
    }
    fs::remove_file(&config)?;
    let target = f.root.join("elsewhere.toml");
    fs::write(&target, "model = \"m\"\n")?;
    symlink(&target, &config)?;
    assert_eq!(code(&f.trust(h, &f.ws).err().ok_or("symlinked config must refuse")?), "path_escape_refused");
    assert_eq!(fs::read_to_string(&target)?, "model = \"m\"\n");
    Ok(())
}

// Claim (HW-ENV-010 negatives): `/`, `$HOME`, an ancestor of `$HOME`, its `.haligward` tier, the
// managed home, `/tmp`, `/var`, a missing path, a regular file, a relative path, `..`, and leaf and
// intermediate symlinks to valid directories refuse `path_escape_refused` in both the validator and
// the writers, and the pre-seeded Claude and Codex configs keep their bytes; the approved workspace
// passes the same validator (positive control).
#[test]
fn workspace_pre_trust_refuses_forbidden_paths_without_writing() -> Result {
    let f = Ws::new()?;
    let homes = [f.home.as_path()];
    for h in [Harness::ClaudeCode, Harness::CodexCli] {
        let managed = f.managed(h);
        assert_eq!(homes::canonicalize_trusted_workspace(&f.ws, &homes, Some(&managed))?, f.ws);
        let (name, body) = if matches!(h, Harness::ClaudeCode) { (".claude.json", "{\"projects\":{}}\n") } else { ("config.toml", "model = \"m\"\n") };
        private(&managed.join(name), body)?;
        for (label, path) in f.forbidden(h) {
            let refused = homes::canonicalize_trusted_workspace(&path, &homes, Some(&managed)).err().ok_or(label)?;
            assert_eq!(code(&refused), "path_escape_refused", "{label}");
            assert_eq!(code(&f.trust(h, &path).err().ok_or(label)?), "path_escape_refused", "{label}");
            assert_eq!(fs::read_to_string(managed.join(name))?, body, "{label}");
        }
    }
    Ok(())
}

// Claim (HW-ENV-010): antigravity and kimi_code have no trust store, so a valid workspace is
// validated and reported with `written: false` and no config path while their homes stay empty;
// `/`, `$HOME` and a leaf symlink still refuse, and so does a managed home reached through a link.
#[test]
fn workspace_pre_trust_other_harnesses_validate_and_write_nothing() -> Result {
    let f = Ws::new()?;
    for h in [Harness::Antigravity, Harness::KimiCode] {
        let report = f.trust(h, &f.ws)?;
        assert_eq!(report, homes::WorkspaceTrustReport { workspace: f.ws.clone(), harness: h.canonical().into(), written: false, config_path: None });
        assert_eq!(fs::read_dir(f.managed(h))?.count(), 0);
        for path in [PathBuf::from("/"), f.home.clone(), f.root.join("leaf-link")] {
            assert_eq!(code(&f.trust(h, &path).err().ok_or("forbidden")?), "path_escape_refused", "{path:?}");
        }
        let link = f.root.join(format!("{}-home-link", h.canonical()));
        symlink(f.managed(h), &link)?;
        assert!(homes::pre_trust_workspace(h, &link, &f.ws, &[f.home.as_path()]).is_err());
    }
    Ok(())
}

fn refused(result: std::result::Result<PathBuf, ProfileError>, label: &str) -> Result {
    assert_eq!(code(&result.err().ok_or(format!("{label} must refuse"))?), "path_escape_refused", "{label}");
    Ok(())
}
// Claim (HW-ENV-010 structural negatives): a `0o777` or `0o775` workspace, `/var/tmp`, the temp root
// and its parent, the `.archon`/`.curator` tiers and a path inside them, a mis-cased `/TMP/...`
// spelling, the ambient `HOME` and the passwd home (even when the caller passes no forbidden
// home), and on macOS the Data-volume firmlink spelling of `HOME` all refuse `path_escape_refused`.
// Positive controls: the same directory at `0o755`, a plain directory inside the home and the
// correctly cased `/tmp/...` spelling are admitted. Limit: bind mounts are not constructible here.
#[test]
fn workspace_pre_trust_refuses_unsafe_and_aliased_directories() -> Result {
    let f = Ws::new()?;
    let homes = [f.home.as_path()];
    let check = |path: &Path| homes::canonicalize_trusted_workspace(path, &homes, None);
    let open = f.root.join("work/open");
    fs::create_dir(&open)?;
    for (bits, label) in [(0o777, "world-writable"), (0o775, "group-writable")] {
        fs::set_permissions(&open, fs::Permissions::from_mode(bits))?;
        refused(check(&open), label)?;
    }
    fs::set_permissions(&open, fs::Permissions::from_mode(0o755))?;
    assert_eq!(check(&open)?, open);
    let temp = fs::canonicalize(std::env::temp_dir())?;
    for (label, path) in [("/var/tmp", PathBuf::from("/var/tmp")), ("$TMPDIR", temp.clone()), ("dirname($TMPDIR)", temp.parent().ok_or("parent")?.to_owned())] {
        refused(check(&path), label)?;
    }
    for tier in [".archon", ".curator"] {
        fs::create_dir_all(f.home.join(tier).join("inner"))?;
        refused(check(&f.home.join(tier)), tier)?;
        refused(check(&f.home.join(tier).join("inner")), tier)?;
    }
    fs::create_dir(f.home.join("project"))?;
    fs::set_permissions(f.home.join("project"), fs::Permissions::from_mode(0o755))?;
    assert_eq!(check(&f.home.join("project"))?, f.home.join("project"));
    let under_tmp = tempfile::tempdir_in("/tmp")?;
    let name = under_tmp.path().file_name().ok_or("name")?;
    assert!(homes::canonicalize_trusted_workspace(&Path::new("/tmp").join(name), &[], None).is_ok());
    refused(homes::canonicalize_trusted_workspace(&Path::new("/TMP").join(name), &[], None), "mis-cased /TMP")?;
    let passwd = nix::unistd::User::from_uid(nix::unistd::Uid::effective())?.map(|user| user.dir);
    for home in std::env::var_os("HOME").map(PathBuf::from).into_iter().chain(passwd).filter(|h| h.is_dir()) {
        refused(homes::canonicalize_trusted_workspace(&home, &[], None), "implicit home")?;
        let firmlink = Path::new("/System/Volumes/Data").join(home.strip_prefix("/")?);
        if cfg!(target_os = "macos") && firmlink.is_dir() {
            refused(homes::canonicalize_trusted_workspace(&firmlink, &[], None), "firmlinked home")?;
        }
    }
    Ok(())
}

// Claim (HW-ENV-010): an existing `.claude.json` or `config.toml` readable or writable by group or
// others (`0o644`, `0o666`) refuses `path_escape_refused` in the plan and the writer even when it
// already trusts the workspace, keeping bytes and mode; at `0o600` the same file is a no-op.
#[test]
fn workspace_pre_trust_refuses_unsafe_config_permissions() -> Result {
    let f = Ws::new()?;
    for h in [Harness::ClaudeCode, Harness::CodexCli] {
        assert!(f.trust(h, &f.ws)?.written);
        let config = f.config(h);
        let before = fs::read(&config)?;
        for bits in [0o644, 0o666] {
            fs::set_permissions(&config, fs::Permissions::from_mode(bits))?;
            assert_eq!(code(&f.trust_policy(h, true).err().ok_or("unsafe config must refuse")?), "path_escape_refused");
            assert_eq!(code(&f.trust(h, &f.ws).err().ok_or("unsafe config must refuse")?), "path_escape_refused");
            assert_eq!((fs::read(&config)?, mode(&config)?), (before.clone(), bits));
        }
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
        assert!(!f.trust(h, &f.ws)?.written);
        assert_eq!(mode(&f.managed(h).join(".workspace-trust.lock"))?, 0o600);
        // A directory planted at `.workspace-trust.lock` must refuse at preflight before any write.
        let lock = f.managed(h).join(".workspace-trust.lock");
        fs::remove_file(&lock)?;
        fs::create_dir(&lock)?;
        assert_eq!(
            code(&homes::check_workspace_trust_plan(h, &f.managed(h), &f.ws, &[f.home.as_path()], false).err().ok_or("lock dir must refuse")?),
            "path_escape_refused"
        );
        fs::remove_dir(&lock)?;
    }
    // Non-sticky group-writable parent directory must refuse even when the leaf itself is 0o755.
    let bad_parent = f.root.join("group-writable-parent");
    let leaf = bad_parent.join("leaf");
    fs::create_dir_all(&leaf)?;
    fs::set_permissions(&leaf, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(&bad_parent, fs::Permissions::from_mode(0o775))?;
    assert_eq!(
        code(&homes::canonicalize_trusted_workspace(&leaf, &[f.home.as_path()], Some(&f.managed(Harness::ClaudeCode))).err().ok_or("group-writable parent must refuse")?),
        "path_escape_refused"
    );
    Ok(())
}

// Claim (HW-ENV-010, narrow Claude writer): only `projects[cwd].hasTrustDialogAccepted` changes, so
// `hasCompletedOnboarding: false` and a float survive; a satisfied entry keeps bytes and inode; an
// explicit `false` refuses without `upgrade` (plan and writer) and is upgraded with it; a non-object
// document, `projects` or entry and a duplicate key at the root or nested refuse with bytes kept.
#[test]
fn workspace_pre_trust_claude_narrow_merge_and_refusals() -> Result {
    let f = Ws::new()?;
    let h = Harness::ClaudeCode;
    let (seed, ws) = (f.config(h), f.ws.to_str().ok_or("utf8")?);
    private(&seed, serde_json::to_vec(&json!({"hasCompletedOnboarding": false, "ratio": 1.5, "projects": {ws: {"hasTrustDialogAccepted": false}}}))?)?;
    assert_eq!(code(&f.trust_policy(h, false).err().ok_or("explicit false must refuse")?), "path_escape_refused");
    assert!(f.trust_policy(h, true)?.written);
    let merged: Value = serde_json::from_slice(&fs::read(&seed)?)?;
    assert_eq!(merged, json!({"hasCompletedOnboarding": false, "ratio": 1.5, "projects": {ws: {"hasTrustDialogAccepted": true}}}));
    let (bytes, inode) = (fs::read(&seed)?, fs::metadata(&seed)?.ino());
    assert!(!f.trust_policy(h, false)?.written);
    assert_eq!((fs::read(&seed)?, fs::metadata(&seed)?.ino()), (bytes, inode));
    let entry = "managed .claude.json projects entry is not an object";
    let bad = [
        ("[]".to_owned(), "managed .claude.json is not an object"),
        ("{\"projects\":[]}".to_owned(), entry),
        (serde_json::to_string(&json!({"projects": {ws: true}}))?, entry),
        ("{\"a\":1,\"a\":2}".to_owned(), "managed .claude.json repeats a key"),
        ("{\"projects\":{\"/o\":{\"k\":[{\"x\":1e3,\"x\":2}]}}}".to_owned(), "managed .claude.json repeats a key"),
    ];
    for (body, why) in bad {
        private(&seed, &body)?;
        assert_eq!(code(&f.trust(h, &f.ws).err().ok_or("must refuse")?), why, "{body}");
        assert_eq!(fs::read_to_string(&seed)?, body);
    }
    Ok(())
}

// Claim (HW-ENV-010, codex_cli): a duplicate root key, table header or key in one table, an empty
// value, a non-string or badly escaped `trust_level` refuse with bytes kept, while repeated
// `[[array]]` elements are admitted (positive control). Every TOML string form decoding to
// `trusted` is a no-op keeping bytes and inode; a decoded `untrusted` refuses without `upgrade`.
#[test]
fn workspace_pre_trust_codex_decodes_trust_and_refuses_duplicates() -> Result {
    let f = Ws::new()?;
    let h = Harness::CodexCli;
    let (config, key) = (f.config(h), codex_key(&f.ws)?);
    let (twice, string) = ("codex config defines a key or table twice", "codex trust_level is not a TOML string");
    let refusals = [
        ("model = \"a\"\nmodel = \"b\"\n".to_owned(), twice),
        ("[tui]\nx = 1\n[tui]\n".to_owned(), twice),
        ("[tui]\nx = 1\nx = 2\n".to_owned(), twice),
        ("foo = \n".to_owned(), "unreadable TOML"),
        ("foo = # nothing\n".to_owned(), "unreadable TOML"),
        ("tui = { mode = 1, mode = 2 }\n".to_owned(), "unreadable TOML"),
        ("tui = { mode = }\n".to_owned(), "unreadable TOML"),
        (format!("{key}\ntrust_level = 1\n"), string),
        (format!("{key}\ntrust_level = true\n"), string),
        (format!("{key}\ntrust_level = [\"trusted\"]\n"), string),
        (format!("{key}\ntrust_level = \"tr\\qusted\"\n"), string),
    ];
    for (body, why) in refusals {
        private(&config, &body)?;
        assert_eq!(code(&f.trust(h, &f.ws).err().ok_or("must refuse")?), why, "{body}");
        assert_eq!(fs::read_to_string(&config)?, body);
    }
    private(&config, "[[arr]]\nname = \"a\"\n[[arr]]\nname = \"b\"\n")?;
    assert!(f.trust(h, &f.ws)?.written);
    for level in ["\"\"\"trusted\"\"\"", "\"\"\"\ntrusted\"\"\"", "'''trusted'''", "'trusted'", "\"tr\\u0075sted\""] {
        let body = format!("{key}\ntrust_level = {level} # kept\n");
        private(&config, &body)?;
        let inode = fs::metadata(&config)?.ino();
        assert!(!f.trust_policy(h, false)?.written, "{level}");
        assert_eq!((fs::read_to_string(&config)?, fs::metadata(&config)?.ino()), (body, inode));
    }
    for level in ["\"untrusted\"", "'''untrusted'''", "\"\\u0075ntrusted\""] {
        let body = format!("{key}\ntrust_level = {level}\n");
        private(&config, &body)?;
        assert_eq!(code(&f.trust_policy(h, false).err().ok_or("explicit untrusted must refuse")?), "path_escape_refused");
        assert_eq!(fs::read_to_string(&config)?, body);
        assert!(f.trust_policy(h, true)?.written);
        assert_eq!(fs::read_to_string(&config)?, format!("{key}\ntrust_level = \"trusted\"\n"));
    }
    Ok(())
}

// Claim (HW-ENV-010): two threads pre-trusting workspaces A and B at once in the same managed home
// both survive in `.claude.json` and `config.toml` (the exclusive `.workspace-trust.lock` serializes
// the read-modify-write); a re-run of either writes nothing. Limit: a lost update is a race, so
// every round starts from an absent config to widen the window.
#[test]
fn workspace_pre_trust_concurrent_writers_keep_both_workspaces() -> Result {
    let f = Ws::new()?;
    for h in [Harness::ClaudeCode, Harness::CodexCli] {
        for _ in 0..16 {
            let _ = fs::remove_file(f.config(h));
            let barrier = std::sync::Barrier::new(2);
            let results: Vec<std::result::Result<bool, String>> = std::thread::scope(|scope| {
                let runs: Vec<_> = [&f.ws, &f.sibling]
                    .map(|ws| {
                        let barrier = &barrier;
                        let f = &f;
                        scope.spawn(move || {
                            barrier.wait();
                            f.trust(h, ws).map(|report| report.written).map_err(|e| e.to_string())
                        })
                    })
                    .into_iter()
                    .collect();
                runs.into_iter().map(|run| run.join().unwrap_or_else(|_| Err("panic".into()))).collect()
            });
            assert_eq!(results, vec![Ok(true), Ok(true)], "{h:?}");
            for ws in [&f.ws, &f.sibling] {
                assert!(!f.trust(h, ws)?.written, "{h:?} lost {ws:?}");
            }
        }
    }
    Ok(())
}

// Claim (DIR-228, Gate-1 P1-3/P2-4): `pi` links ~/.pi/agent/{auth.json,models.json} in shared
// mode, retires recorded links on isolated, refuses unrecorded/dangling symlinks in isolated mode
// and at inspect time, preserves regular files, and rejects colliding managed_spec overrides.
#[test]
fn pi_passthrough_isolation_unrecorded_symlink_and_override_guards() -> Result {
    let f = Fx::new()?;
    f.native(".pi/agent/auth.json", "{\"k\":\"a\"}")?;
    f.native(".pi/agent/models.json", "{\"providers\":{}}")?;
    f.materialize(&[], None)?;
    let home = f.home(Harness::Pi);
    assert!(is_link_to(&home.join("auth.json"), &f.native.join(".pi/agent/auth.json"))?);
    assert!(is_link_to(&home.join("models.json"), &f.native.join(".pi/agent/models.json"))?);
    assert_eq!(f.marker(Harness::Pi)?.get("version"), Some(&json!(3)));
    // Shared -> isolated retires recorded links cleanly; post-isolation symlink fails inspect.
    f.materialize_isolated(&[], &[("pi", "isolated")], None)?;
    assert!(fs::symlink_metadata(home.join("auth.json")).is_err() && fs::symlink_metadata(home.join("models.json")).is_err());
    assert!(homes::inspect_managed_homes(&f.env, curator_core::HARNESS_PI_BIT)?.homes[0].drift.is_empty());
    std::os::unix::fs::symlink(f.native.join(".pi/agent/models.json"), home.join("models.json"))?;
    assert!(homes::inspect_managed_homes(&f.env, curator_core::HARNESS_PI_BIT)?.homes[0].drift.iter().any(|d| d.contains("invalid isolated credential models.json")));
    // Unrecorded live symlink refuses fail-closed on isolated materialization — even under empty Passthrough override.
    for ov in [None, Some(overrides(Harness::Pi, json!({"Passthrough":{"default":[]}})))] {
        let err = f.materialize_isolated(&[], &[("pi", "isolated")], ov.as_ref()).err().ok_or("unrecorded link must refuse")?;
        assert_eq!(code(&err), "path_escape_refused");
    }
    fs::remove_file(home.join("models.json"))?;
    // Hard-linked credential file (sharing native inode) refuses fail-closed in BOTH preflight and inspect.
    fs::hard_link(f.native.join(".pi/agent/auth.json"), home.join("auth.json"))?;
    assert!(homes::inspect_managed_homes(&f.env, curator_core::HARNESS_PI_BIT)?.homes[0].drift.iter().any(|d| d.contains("invalid isolated credential auth.json")));
    assert_eq!(code(&f.materialize_isolated(&[], &[("pi", "isolated")], None).err().ok_or("hard link must refuse")?), "path_escape_refused");
    fs::remove_file(home.join("auth.json"))?;
    // Tool-owned single-link regular file survives isolated materialization cleanly; custom override path is inspected.
    fs::write(home.join("auth.json"), "tool-owned")?;
    let custom = overrides(Harness::Pi, json!({"Passthrough":{"default":[{"Path":"extra.json","Strategy":"file-link"}]}}));
    f.materialize_isolated(&[], &[("pi", "isolated")], Some(&custom))?;
    assert_eq!(fs::read_to_string(home.join("auth.json"))?, "tool-owned");
    std::os::unix::fs::symlink(f.native.join(".pi/agent/models.json"), home.join("extra.json"))?;
    assert!(homes::inspect_managed_homes(&f.env, curator_core::HARNESS_PI_BIT)?.homes[0].drift.iter().any(|d| d.contains("extra.json")));
    // Gate-2 R2 P1-3: `in-place` isolated record must NOT authorize symlink retirement, and historical hard link refuses even without override.
    assert_eq!(code(&f.materialize_isolated(&[], &[("pi", "isolated")], None).err().ok_or("in-place symlink must refuse")?), "path_escape_refused");
    fs::remove_file(home.join("extra.json"))?;
    fs::hard_link(f.native.join(".pi/agent/auth.json"), home.join("extra.json"))?;
    assert_eq!(code(&f.materialize_isolated(&[], &[("pi", "isolated")], None).err().ok_or("historical hard link must refuse")?), "path_escape_refused");
    fs::remove_file(home.join("extra.json"))?;
    // Gate-2 R2 P1-4: isolated Kimi `credentials/` directory with regular file passes; hard-linked inner file refuses.
    let kf = Fx::new()?; kf.native(".kimi-code/credentials/kimi-code.json", "{}")?;
    kf.materialize_isolated(&[], &[("kimi_code", "isolated")], None)?;
    let kc = kf.home(Harness::KimiCode).join("credentials"); fs::create_dir_all(&kc)?;
    fs::write(kc.join("kimi-code.json"), "{}")?;
    assert!(homes::inspect_managed_homes(&kf.env, curator_core::HARNESS_KIMI_CODE_BIT)?.homes[0].drift.is_empty());
    kf.materialize_isolated(&[], &[("kimi_code", "isolated")], None)?;
    fs::hard_link(kf.native.join(".kimi-code/credentials/kimi-code.json"), kc.join("linked.json"))?;
    assert!(!homes::inspect_managed_homes(&kf.env, curator_core::HARNESS_KIMI_CODE_BIT)?.homes[0].drift.is_empty());
    assert_eq!(code(&kf.materialize_isolated(&[], &[("kimi_code", "isolated")], None).err().ok_or("kimi inner hard link must refuse")?), "path_escape_refused");
    // Managed-spec override colliding with managed surfaces, built-in spelling, or duplicate/overlapping destinations refuses.
    for list in [
        json!([{"Path":"AGENTS.md","Strategy":"file-link"}]),
        json!([{"Path":"AGENTS.md/child","Strategy":"file-link"}]),
        json!([{"Path":".agent-environment.json","Strategy":"file-link"}]),
        json!([{"Path":".agent-environment.json/child","Strategy":"file-link"}]),
        json!([{"Path":"skills/rogue","Strategy":"file-link"}]),
        json!([{"Path":"AUTH.JSON","Strategy":"file-link"}]),
        json!([{"Path":"auth.json","FileLinkTarget":"auth.json","Strategy":"file-link"},{"Path":"auth.json","FileLinkTarget":"models.json","Strategy":"file-link"}]),
        json!([{"Path":"auth.json","Strategy":"file-link"},{"Path":"AUTH.JSON","Strategy":"file-link"}]),
        json!([{"Path":"creds","Strategy":"file-link"},{"Path":"creds/sub","Strategy":"file-link"}]),
    ] {
        let bad = overrides(Harness::Pi, json!({"Passthrough":{"default":list}}));
        assert_eq!(code(&Fx::new()?.materialize(&[], Some(&bad)).err().ok_or("collision must refuse")?), "path_escape_refused");
    }
    Ok(())
}
