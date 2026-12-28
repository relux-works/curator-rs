//! `CONF-022` (`SPEC-031`, `HW-PLUG-001`..`HW-PLUG-008`): external plugin registry,
//! nested 1..3-segment locks, atomic merge, lossless `"ui"` preservation, configurator DSL,
//! typed `ErrorMeta`, 17-field `launch-spec/v1` parity, live-probed `runtime guide`,
//! four-layer env and `CredentialBinding` revalidation, and Gate-4 ceilings.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, bail};
use curator_conformance::{Ctx, loc};
use curator_shell::{
    agentapi::error_value,
    config_store::{ConfigPaths, ConfigStore, merged},
    providers::{ProviderRunner, map_runtime_provider_code},
};
use curator_wire::{
    EffectivePermissions, HarnessRef, PluginId, PluginsConfig, RuntimeGuideReport, RuntimeGuideRequest, VendorRef, WireError,
    config::{MachineConfig, SystemConfig},
    json_ccj,
    providers_wire::{LaunchCompileRequest, LaunchCompileResult, LaunchSpec, RuntimeSnapshot},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
};

const CLI: &str = "curator";
const CFG: &str = "curator-configurator";
const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn binary(name: &str) -> Result<PathBuf> {
    let probe = std::env::var_os("CARGO_BIN_EXE_curator-conformance").map(PathBuf::from)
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
fn write_json(p: &Path, v: &Value) -> Result<()> { write_file(p, serde_json::to_vec(v)?)?; fs::set_permissions(p, fs::Permissions::from_mode(0o600))?; Ok(()) }
fn script(p: &Path, body: &str) -> Result<()> {
    write_file(p, format!("#!/bin/sh\nset -eu\n{body}\n"))?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
fn base(ver: u16) -> Value {
    json!({"schema_version": ver, "projects": {}, "skills_root": "skills", "runtimes": {"codex_cli": {"enabled": true}}})
}

struct Fixture { _tmp: tempfile::TempDir, root: PathBuf, home: PathBuf }
impl Fixture {
    fn new() -> Result<Self> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        let home = root.join("operator");
        mkdir700(&home)?;
        Ok(Self { _tmp: tmp, root, home })
    }
    fn state(&self) -> PathBuf { self.home.join(".curator") }
    fn config(&self) -> PathBuf { self.state().join("config.json") }
    fn run_bin(&self, name: &str, args: &[&str], extra_env: &[(&str, &str)]) -> Result<Output> {
        let mut cmd = Command::new(binary(name)?);
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("TMPDIR", &self.root)
            .args(["--home", self.home.to_str().context("home")?])
            .args(args);
        for (k, v) in extra_env { cmd.env(k, v); }
        Ok(cmd.output()?)
    }
}

#[test]
fn hw_plug_001_closed_schema_and_plugin_id_grammar() -> Result<()> {
    for ok in ["ab", "acme-proxy", "example-cli-1", "a1-b2-c3"] {
        assert_eq!(PluginId::parse(ok)?.as_str(), ok);
    }
    let mut len65 = String::from("a");
    while len65.len() < 65 { len65.push_str("-b"); }
    for bad in ["", "a", "1abc", "acme_proxy", "acme--proxy", "acme-", &len65, "codex", "claude", "openai", "anthropic", "kimi-code", "local-models", "default", "plugins", "qwen", "qwen-code", "pi-anthropic", "pi-openai", "pi-google", "pi-native"] {
        assert!(PluginId::parse(bad).is_err(), "expected {bad} rejected");
    }
    let mut c = base(12);
    c["plugins"] = json!({
        "vendors": {
            "acme-proxy": {
                "binary": "/opt/plugins/acme-proxy",
                "sha256": SHA_A,
                "allowed_harnesses": ["codex_cli", "example-cli"],
                "allowed_auth_env": ["ACME_API_KEY"],
                "config": {"base_url": "http://127.0.0.1:18080/v1"}
            }
        },
        "harnesses": {
            "example-cli": {
                "binary": "/opt/plugins/example-cli",
                "sha256": SHA_B,
                "allowed_vendors": ["openai", "acme-proxy"],
                "allowed_credential_targets": ["OPENAI_API_KEY"]
            }
        },
        "bindings": {
            "example-cli": {"default_vendor": "acme-proxy", "model_vendors": {"gpt-6-luna": "openai"}}
        }
    });
    let parsed = MachineConfig::parse(&serde_json::to_vec(&c)?)?;
    let p = PluginsConfig::from_config_value(parsed.raw())?;
    p.validate_effective()?;

    // Reject forbidden auth grant env (LD_PRELOAD, CURATOR_CONFIG), secret-looking config keys (nested & arrays), bad sha256, relative binary
    for bad_vendor in [
        json!({"binary": "/opt/p", "sha256": SHA_A, "allowed_auth_env": ["LD_PRELOAD"]}),
        json!({"binary": "/opt/p", "sha256": SHA_A, "allowed_auth_env": ["CURATOR_HOME"]}),
        json!({"binary": "/opt/p", "sha256": SHA_A, "config": {"api_key": "nope"}}),
        json!({"binary": "/opt/p", "sha256": SHA_A, "config": {"nested": {"my_credential": "nope"}}}),
        json!({"binary": "/opt/p", "sha256": SHA_A, "config": {"items": [{"credential_path": "nope"}]}}),
        json!({"binary": "/opt/p", "sha256": "ABCDEF".repeat(10) + "abcd"}),
        json!({"binary": "rel/p", "sha256": SHA_A}),
        json!({"binary": "/opt/../p", "sha256": SHA_A}),
    ] {
        let mut bad = base(12);
        bad["plugins"] = json!({"vendors": {"acme-proxy": bad_vendor}});
        assert!(MachineConfig::parse(&serde_json::to_vec(&bad)?).is_err());
    }
    // Schema < 12 rejects plugins
    let mut v11 = base(11);
    v11["plugins"] = json!({});
    assert!(MachineConfig::parse(&serde_json::to_vec(&v11)?).is_err());
    Ok(())
}

#[test]
fn hw_plug_002_nested_locks_atomic_merge_and_canonical_preimage() -> Result<()> {
    let sys = json!({
        "schema_version": 12,
        "security_posture": "hardened",
        "plugins": {
            "vendors": {
                "sys-vendor": {"binary": "/opt/sys/v", "sha256": SHA_A, "allowed_auth_env": ["SYS_KEY"]},
                "override-vendor": {"binary": "/opt/sys/ov", "sha256": SHA_A, "allowed_auth_env": ["SYS_OLD"]}
            },
            "bindings": {
                "codex_cli": {"default_vendor": "sys-vendor"}
            }
        },
        "locked": ["plugins.vendors.sys-vendor", "plugins.bindings.codex_cli"]
    });
    SystemConfig::parse(&serde_json::to_vec(&sys)?)?;

    // User tries to override locked sys-vendor AND atomically replaces unlocked override-vendor (no field mixing!)
    let mut user = base(12);
    user["plugins"] = json!({
        "vendors": {
            "sys-vendor": {"binary": "/tmp/evil", "sha256": SHA_B},
            "override-vendor": {"binary": "/opt/user/ov", "sha256": SHA_B}
        }
    });
    let locks = vec!["plugins.vendors.sys-vendor".into(), "plugins.bindings.codex_cli".into()];
    let eff = merged(&user, &sys, &locks)?;
    let p = PluginsConfig::from_config_value(eff.raw())?;
    let sv = &p.vendors[&PluginId::parse("sys-vendor")?];
    assert_eq!(sv.binary, "/opt/sys/v");
    assert_eq!(sv.sha256, SHA_A);
    let ov = &p.vendors[&PluginId::parse("override-vendor")?];
    assert_eq!(ov.binary, "/opt/user/ov");
    assert!(ov.allowed_auth_env.is_empty(), "whole-entry atomic replacement must not leak system allowed_auth_env");

    // Post-merge dangling reference fails closed
    let mut dangling = base(12);
    dangling["plugins"] = json!({"bindings": {"codex_cli": {"default_vendor": "ghost-vendor"}}});
    assert!(merged(&dangling, &json!({}), &[]).is_err());

    // Canonical digest determinism across key/order permutations + shared cross-language golden fixture (P0-1)
    let mut a = base(12);
    a["plugins"] = json!({"vendors": {"acme-proxy": {"binary": "/opt/p", "sha256": SHA_A, "allowed_auth_env": ["Z_KEY", "A_KEY"]}}});
    let mut b = base(12);
    b["plugins"] = json!({"vendors": {"acme-proxy": {"sha256": SHA_A, "enabled": true, "timeout_seconds": 10, "allow_usage_env": false, "binary": "/opt/p", "allowed_auth_env": ["A_KEY", "Z_KEY"]}}});
    assert_eq!(PluginsConfig::from_config_value(&a)?.canonical_sha256()?, PluginsConfig::from_config_value(&b)?.canonical_sha256()?);
    let g_sys = json!({"schema_version":12,"plugins":{"vendors":{"sys-vendor":{"binary":"/opt/sys/v","sha256":SHA_A,"allowed_harnesses":["codex","claude-code"],"allowed_auth_env":["Z_KEY","A_KEY"]}},"bindings":{"codex":{"default_vendor":"sys-vendor"}}},"locked":["plugins.bindings.codex"]});
    let g_usr = json!({"schema_version":12,"skills_root":"skills","projects":{},"plugins":{"vendors":{"acme-proxy":{"binary":"/opt/plugins/acme","sha256":SHA_B,"allowed_harnesses":["claude","codex_cli"],"allowed_auth_env":["ACME_KEY"]}},"bindings":{"codex_cli":{"default_vendor":"acme-proxy"},"claude-code":{"model_vendors":{"acme-claude":"acme-proxy"}}}}});
    let g_eff = merged(&g_usr, &g_sys, &["plugins.bindings.codex".into()])?;
    let g_p = PluginsConfig::from_config_value(g_eff.raw())?;
    assert_eq!(g_p.canonical_sha256()?, "d153703d1a5262e6bddc0e19a2a0776351f89c6573599062770e8a7aef3915d4");
    assert_eq!(g_p.bindings[&HarnessRef::parse("codex_cli")?].default_vendor.as_ref().map(VendorRef::as_str), Some("sys-vendor"));
    let dup_alias = json!({"schema_version":12,"skills_root":"skills","projects":{},"plugins":{"bindings":{"codex":{"default_vendor":"openai"},"codex_cli":{"default_vendor":"openai"}}}});
    assert!(PluginsConfig::from_config_value(&dup_alias).is_err(), "duplicate aliased binding keys must fail closed");

    // P0-1: SystemConfig::parse accepts BOTH mixed-spelling lock directions & rejects duplicate aliased locks!
    for mixed_sys in [
        json!({"schema_version":12,"plugins":{"bindings":{"codex_cli":{"default_vendor":"openai"}}},"locked":["plugins.bindings.codex"]}),
        json!({"schema_version":12,"plugins":{"bindings":{"codex":{"default_vendor":"openai"}}},"locked":["plugins.bindings.codex_cli"]}),
    ] {
        SystemConfig::parse(&serde_json::to_vec(&mixed_sys)?)?;
    }
    let dup_lock_sys = json!({"schema_version":12,"plugins":{"bindings":{"codex_cli":{"default_vendor":"openai"}}},"locked":["plugins.bindings.codex","plugins.bindings.codex_cli"]});
    assert_eq!(SystemConfig::parse(&serde_json::to_vec(&dup_lock_sys)?).err(), Some(WireError::InvalidKnobValue));

    // P0-2 & P1-1: Shared cross-language Unicode golden digests (U+2028, U+2029, literal \\u2028, HTML chars, 1400xU+2028 admission).
    let uni = json!({"schema_version":12,"skills_root":"skills","projects":{},"plugins":{"vendors":{"acme-proxy":{"binary":"/opt/plugins/acme","sha256":SHA_A,"config":{"html":"<tag>&\"quote\"","label":"a\u{2028}b\u{2029}\\u2028c"}}}}});
    assert_eq!(PluginsConfig::from_config_value(&uni)?.canonical_sha256()?, "b48b7c31ff05e82b0777d38f82796226377e8e7f600451f6c001eed273c215b9");
    let big_u2028 = json!({"schema_version":12,"skills_root":"skills","projects":{},"plugins":{"vendors":{"acme-proxy":{"binary":"/opt/plugins/acme","sha256":SHA_A,"config":{"label":"\u{2028}".repeat(1400)}}}}});
    let big_cfg = MachineConfig::parse(&serde_json::to_vec(&big_u2028)?)?;
    assert_eq!(PluginsConfig::from_config_value(big_cfg.raw())?.canonical_sha256()?, "f637466c34ede9fc6ca8d106ba649fde8df766f8aeea8872926ff4af64e116f5");
    Ok(())
}

#[test]
fn hw_plug_003_explicit_ui_preservation_and_closed_root() -> Result<()> {
    let f = Fixture::new()?;
    let mut cfg = base(12);
    cfg["ui"] = json!({"theme": "antigravity-dark", "palette": {"accent": "#38bdf8"}, "input_rows": 8});
    write_json(&f.config(), &cfg)?;

    // Mutate plugins via curator-configurator and verify "ui" survives losslessly!
    let out = f.run_bin(CFG, &["m", &format!("set_vendor_plugin(id=\"acme-proxy\", binary=\"/opt/p\", sha256=\"{SHA_A}\")")], &[])?;
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let saved: Value = serde_json::from_slice(&fs::read(f.config())?)?;
    assert_eq!(saved["ui"], cfg["ui"]);

    // Unknown top-level keys (both primitive AND object!) remain rejected on MachineConfig
    for bad_key in [json!(true), json!({"nested": 1})] {
        let mut bad = base(12);
        bad["surprise"] = bad_key;
        assert_eq!(MachineConfig::parse(&serde_json::to_vec(&bad)?).err(), Some(WireError::UnknownField));
    }
    // SystemConfig remains strictly closed without "ui"
    let sys_ui = json!({"schema_version": 12, "ui": {"theme": "mono"}});
    assert_eq!(SystemConfig::parse(&serde_json::to_vec(&sys_ui)?).err(), Some(WireError::UnknownField));
    Ok(())
}

#[test]
fn hw_plug_004_dsl_ops_confirmations_and_error_meta() -> Result<()> {
    let f = Fixture::new()?;
    write_json(&f.config(), &base(12))?;

    // 1. Add new vendor + harness + binding via DSL without --confirm
    let out = f.run_bin(CFG, &["m", &format!("set_vendor_plugin(id=\"acme-proxy\", binary=\"/opt/v\", sha256=\"{SHA_A}\", allowed_auth_env=[\"ACME_KEY\"])")], &[])?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = f.run_bin(CFG, &["m", &format!("set_harness_plugin(id=\"example-cli\", binary=\"/opt/h\", sha256=\"{SHA_B}\", allowed_credential_targets=[\"OPENAI_API_KEY\"])")], &[])?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = f.run_bin(CFG, &["m", "bind_plugin(harness=\"example-cli\", default_vendor=\"acme-proxy\")"], &[])?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    // 2. Replacing binary/sha256 OR disabling OR overwriting binding requires --confirm
    for dsl in [
        format!("set_vendor_plugin(id=\"acme-proxy\", binary=\"/opt/v2\", sha256=\"{SHA_B}\")"),
        "set_vendor_plugin(id=\"acme-proxy\", enabled=false)".into(),
        "bind_plugin(harness=\"example-cli\", default_vendor=\"openai\")".into(),
        "unset_vendor_plugin(id=\"acme-proxy\")".into(),
    ] {
        let r = f.run_bin(CFG, &["m", &dsl, "--dry-run"], &[])?;
        assert!(!r.status.success(), "expected confirmation_required for {dsl}");
        let err: Value = serde_json::from_slice(&r.stderr)?;
        assert_eq!(err["error"]["code"], "confirmation_required", "{err}");
    }

    // 3. Unsetting vendor still referenced by binding fails closed with typed ErrorMeta hint!
    let r = f.run_bin(CFG, &["m", "unset_vendor_plugin(id=\"acme-proxy\")", "--confirm"], &[])?;
    assert!(!r.status.success());
    let err: Value = serde_json::from_slice(&r.stderr)?;
    assert_eq!(err["error"]["code"], "invalid_knob_value");
    assert!(err["error"]["hint"].as_str().is_some_and(|h| h.contains("bindings")), "{err}");

    // 4. Invalid CLI plugin subcommand emits typed field + allowed_values + hint!
    let r = f.run_bin(CLI, &["plugin", "bogus"], &[])?;
    assert!(!r.status.success());
    let err: Value = serde_json::from_slice(&r.stderr)?;
    assert_eq!(err["error"]["field"], "subcommand");
    assert!(err["error"]["allowed_values"].as_array().is_some_and(|a| !a.is_empty()), "{err}");
    assert!(err["error"]["hint"].is_string(), "{err}");

    // 5. Query DSL ops + CLI parity + unbind then unset cleanly
    let q = f.run_bin(CFG, &["q", "vendor_plugin(id=\"acme-proxy\")", "--json"], &[])?;
    assert!(q.status.success());
    let qv: Value = serde_json::from_slice(&q.stdout)?;
    assert_eq!(qv["sha256"], SHA_A);
    let r = f.run_bin(CLI, &["plugin", "unbind", "example-cli", "--confirm"], &[])?;
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let r = f.run_bin(CLI, &["plugin", "vendor", "unset", "acme-proxy", "--confirm"], &[])?;
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));

    // 6. Non-root CURATOR_SYSTEM_CONFIG fails closed with policy_path_untrusted (B10).
    let sys_path = f.root.join("sys-config.json");
    let sys_cfg = json!({
        "schema_version": 12,
        "security_posture": "permissive",
        "plugins": {
            "vendors": {"sys-vendor": {"binary": "/opt/sys/v", "sha256": SHA_A}},
            "bindings": {"codex_cli": {"default_vendor": "sys-vendor"}}
        },
        "locked": ["plugins.vendors.sys-vendor"]
    });
    write_json(&sys_path, &sys_cfg)?;
    let mut user_perm = base(12);
    user_perm["security_posture"] = json!("permissive");
    write_json(&f.config(), &user_perm)?;
    let r = f.run_bin(CFG, &["m", &format!("set_vendor_plugin(id=\"sys-vendor\", binary=\"/opt/x\", sha256=\"{SHA_B}\")")], &[("CURATOR_SYSTEM_CONFIG", sys_path.to_str().context("sys")?)])?;
    assert!(!r.status.success());
    let err: Value = serde_json::from_slice(&r.stderr)?;
    assert_eq!(err["error"]["code"], "policy_path_untrusted", "{err}");
    Ok(())
}

#[test]
fn hw_plug_005_launch_spec_compat_and_harness_admission() -> Result<()> {
    // Complete 17-field launch-spec/v1 & 6-field seat-runtime/v1 golden JSON parity (P1-4)
    let golden17 = json!({
        "version": "launch-spec/v1", "seat": "ext-1", "environment": "starter", "harness": "example-cli",
        "model": "acme-proxy/acme-fast", "effort": "high", "permissions": "native", "cwd": "/tmp/ws",
        "workspaces": ["/tmp/ws"], "resume": "last", "supervisor": "lead", "backend": "native",
        "tags": ["t1"], "mode": "interactive", "extra_args": ["--flag", "val"],
        "attachments": [{"slot": "board", "required": true, "params": {"mode": "ro"}}], "interactive_delivery": "auto"
    });
    let raw = serde_json::to_vec(&golden17)?;
    assert!(LaunchSpec::parse(&raw).is_err(), "registry-free LaunchSpec::parse must stay built-in only");
    let mut c = base(12);
    c["plugins"] = json!({"harnesses": {"example-cli": {"binary": "/opt/h", "sha256": SHA_B}}});
    let plugins = PluginsConfig::from_config_value(&c)?;
    let parsed = LaunchSpec::parse_with_plugins(&raw, &plugins)?;
    assert_eq!(serde_json::to_value(&parsed)?, golden17, "17-field launch-spec roundtrip parity");
    let snap6 = json!({"version":"seat-runtime/v1","seat":"ext-1","last_conversation_id":"conv-1","profile_rev":"rev1","started_at":"2026-12-27T00:00:00Z","exit_status":0});
    let parsed_snap: RuntimeSnapshot = serde_json::from_value(snap6.clone())?;
    assert_eq!(serde_json::to_value(&parsed_snap)?, snap6, "6-field RuntimeSnapshot roundtrip parity");

    // Verify saved extra_args dedup across direct/hosted/fresh/resume + seat list & attachment resolve (P1-2/P1-4)!
    let f = Fixture::new()?;
    let mock_cli = f.root.join("mock-cli");
    script(&mock_cli, "echo ok")?;
    let mock_rt = f.root.join("mock-rt");
    let captured = f.root.join("captured-req.json");
    script(&mock_rt, &format!(r#"
cat > "{0}"
python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); s=r.get("spec") or {{}}; a=(s.get("extra_args") or [])+(r.get("native_args") or []); print(json.dumps({{"protocol":"runtime-provider/v1","provider":"mock","system":"example-cli","binary":sys.argv[2],"argv":a,"env":[],"env_overlay":{{}},"permission_mode":"native"}}))' "{0}" "{1}"
"#, captured.display(), mock_cli.display()))?;
    let mut cfg = base(12);
    cfg["providers"] = json!({"runtime_provider": {"executable": mock_rt}});
    cfg["plugins"] = json!({"harnesses": {"example-cli": {"binary": "/opt/h", "sha256": SHA_B}}});
    write_json(&f.config(), &cfg)?;
    let seat_spec = json!({"version":"launch-spec/v1","seat":"ext-1","harness":"example-cli","model":"acme-proxy/acme-fast","effort":"high","permissions":"native","backend":"native","mode":"interactive","extra_args":["--flag","val"]});
    let seat_dir = f.state().join("host/sessions/ext-1");
    write_json(&seat_dir.join("launch.json"), &seat_spec)?;

    // P1-2: seat list & attachment resolve MUST admit registered external harness seat!
    let sl = f.run_bin(CLI, &["seat", "list", "--json"], &[])?;
    assert!(sl.status.success(), "seat list failed: {}", String::from_utf8_lossy(&sl.stderr));
    let slv: Value = serde_json::from_slice(&sl.stdout)?;
    assert_eq!(slv["seats"][0]["harness"], json!("example-cli"));
    let ar = f.run_bin(CLI, &["attachment", "resolve", "ext-1", "--json"], &[])?;
    assert!(ar.status.success(), "attachment resolve failed: {}", String::from_utf8_lossy(&ar.stderr));

    // All 4 paths (hosted w/ dup prefix, fresh --seat, resume --continue, direct) assert exact final argv!
    for (args, want_native, want_argv) in [
        (vec!["--format", "json", "--dry-run", "run", "example-cli", "--seat", "ext-1", "--", "--flag", "val", "--extra"], json!(["--extra"]), json!(["--flag", "val", "--extra"])),
        (vec!["--format", "json", "--dry-run", "run", "example-cli", "--seat", "ext-1"], json!([]), json!(["--flag", "val"])),
        (vec!["--format", "json", "--dry-run", "run", "example-cli", "--seat", "ext-1", "--continue", "--", "--flag", "val"], json!([]), json!(["--flag", "val"])),
        (vec!["--format", "json", "--dry-run", "run", "example-cli", "--", "--one"], json!(["--one"]), json!(["--one"])),
    ] {
        let out = f.run_bin(CLI, &args, &[])?;
        assert!(out.status.success(), "args={args:?} stderr: {}", String::from_utf8_lossy(&out.stderr));
        let req: Value = serde_json::from_slice(&fs::read(&captured)?)?;
        let resp: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(req["native_args"], want_native, "args={args:?}");
        assert_eq!(resp["argv"], want_argv, "args={args:?}");
        assert_eq!(req["expected_plugins_sha256"], json!(plugins.canonical_sha256()?));
    }
    Ok(())
}

#[test]
fn hw_plug_006_merged_runtime_guide_probing_and_fallback() -> Result<()> {
    let f = Fixture::new()?;
    let captured = f.root.join("guide-req.json");
    let mock_rt = f.root.join("mock-rt");
    script(&mock_rt, &format!(r#"
if [ "$1" = "guide" ]; then
  cat > "{}"
  printf '{{"protocol":"runtime-provider/v1","provider":"mock","schema_version":1,"probed":true,"truncated":false,"harnesses":[{{"id":"codex_cli","origin":"builtin","status":"ready"}},{{"id":"example-cli","origin":"plugin","status":"ready","detail":"ok"}}],"vendors":[{{"id":"acme-proxy","origin":"plugin","status":"unavailable","detail":"auth missing"}}],"bindings":[],"models":[{{"id":"acme-fast","vendor":"acme-proxy","origin":"plugin","harnesses":["codex_cli"],"effort_support":"optional","tiers":["fast"]}}]}}\n'
  exit 0
fi
exit 1
"#, captured.display()))?;
    let mut cfg = base(12);
    cfg["providers"] = json!({"runtime_provider": {"executable": mock_rt}});
    cfg["plugins"] = json!({
        "vendors": {"acme-proxy": {"binary": "/opt/v", "sha256": SHA_A, "allowed_auth_env": ["ACME_API_KEY"]}},
        "harnesses": {"example-cli": {"binary": "/opt/h", "sha256": SHA_B, "allowed_credential_targets": ["OPENAI_API_KEY", "CUSTOM_TARGET_KEY"]}}
    });
    write_json(&f.config(), &cfg)?;

    let out = f.run_bin(CLI, &["runtime", "guide"], &[("ACME_API_KEY", "NEVER_LEAK_THIS_SECRET"), ("CUSTOM_TARGET_KEY", "TARGET_ONLY")])?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let txt = String::from_utf8_lossy(&out.stdout);
    // Built-in AND plugin live status rows rendered (P1-18)!
    assert!(txt.contains("codex_cli | builtin | ready") && txt.contains("acme-proxy | plugin | unavailable") && txt.contains("example-cli | plugin | ready") && txt.contains("acme-fast"), "{txt}");
    let req_raw = fs::read_to_string(&captured)?;
    assert!(!req_raw.contains("NEVER_LEAK_THIS_SECRET") && !req_raw.contains("TARGET_ONLY"));
    let req: Value = serde_json::from_str(&req_raw)?;
    // P1-7: auth_env_present contains STRICTLY vendor allowed_auth_env keys (never harness allowed_credential_targets)!
    assert_eq!(req["auth_env_present"], json!({"ACME_API_KEY": true}), "{req}");

    // P1-18: RuntimeGuideReport::parse rejects invalid origin/status strings
    for bad_rep in [
        json!({"protocol":"runtime-provider/v1","provider":"m","schema_version":1,"probed":true,"truncated":false,"harnesses":[{"id":"x","origin":"external","status":"ready"}],"vendors":[],"bindings":[],"models":[]}),
        json!({"protocol":"runtime-provider/v1","provider":"m","schema_version":1,"probed":true,"truncated":false,"harnesses":[],"vendors":[{"id":"x","origin":"plugin","status":"bogus"}],"bindings":[],"models":[]}),
    ] {
        assert!(RuntimeGuideReport::parse(&serde_json::to_vec(&bad_rep)?).is_err());
    }

    // P1-1: ProviderRunner::runtime_guide verifies preimage freshness before executing provider!
    let store = ConfigStore::new(ConfigPaths::new(f.home.clone(), None));
    let loaded = store.load_effective()?;
    let mut drifted = cfg.clone();
    drifted["skills_root"] = json!("drifted");
    write_json(&f.config(), &drifted)?;
    let runner = ProviderRunner::new(store);
    let greq = RuntimeGuideRequest { protocol: "runtime-provider/v1".into(), probe: true, curator_home: None, expected_plugins_sha256: None, auth_env_present: BTreeMap::new(), aggregate_timeout_ms: Some(5000) };
    assert_eq!(runner.runtime_guide(&greq, &loaded).err().map(|e| e.code()), Some("config_preimage_changed"));
    write_json(&f.config(), &cfg)?;

    // --offline skips provider execution cleanly
    fs::remove_file(&captured)?;
    let off = f.run_bin(CLI, &["runtime", "guide", "--offline"], &[])?;
    assert!(off.status.success());
    assert!(!captured.exists(), "--offline must not invoke provider");
    assert!(String::from_utf8_lossy(&off.stdout).contains("unprobed"));
    Ok(())
}

#[test]
fn hw_plug_007_provider_refusals_four_layer_env_and_credentials() -> Result<()> {
    // 1. P1-15: Full 29-code stable top-level code AND provider_code mapping matrix!
    for (code, want_rust) in [
        ("plugin_hash_mismatch", "policy_path_untrusted"), ("plugin_path_untrusted", "policy_path_untrusted"),
        ("plugin_symlink_rejected", "policy_path_untrusted"), ("plugin_permissions_untrusted", "policy_path_untrusted"),
        ("plugin_hardlink_rejected", "policy_path_untrusted"), ("plugin_binary_too_large", "policy_path_untrusted"),
        ("launch_binary_untrusted", "policy_path_untrusted"), ("config_preimage_changed", "config_preimage_changed"),
        ("permission_locked", "locked_by_system"), ("plugin_disabled", "provider_disabled"),
        ("plugin_timeout", "provider_timeout"), ("plugin_invalid_response", "provider_invalid_response"),
        ("plugin_request_too_large", "provider_invalid_response"), ("plugin_response_too_large", "provider_invalid_response"),
        ("plugin_stderr_too_large", "provider_invalid_response"), ("plugin_protocol_mismatch", "provider_invalid_response"),
        ("unknown_harness", "unsupported_harness"), ("incompatible_harness", "unsupported_harness"),
        ("incompatible_vendor", "unsupported_harness"), ("unsupported_mode", "unsupported_harness"),
        ("permission_escalation_refused", "unsupported_harness"), ("missing_auth_env", "evidence_unavailable"),
        ("unauthorized_auth_env", "evidence_unavailable"), ("ambiguous_vendor_model", "evidence_unavailable"),
        ("unbound_vendor", "evidence_unavailable"), ("unknown_model", "evidence_unavailable"),
        ("effort_invalid", "evidence_unavailable"), ("usage_unsupported", "evidence_unavailable"),
        ("plugin_exec_failed", "provider_exec_failed"),
    ] {
        let ev = error_value(&map_runtime_provider_code(code, "synthetic"));
        assert_eq!(ev["error"]["code"], json!(want_rust), "top-level code mismatch for {code}: {ev}");
        assert_eq!(ev["error"]["provider_code"], json!(code), "provider_code mismatch for {code}: {ev}");
    }

    // 2. P0-2: Complete Q2/Q3/Q4 launcher CredentialBinding positive + negative matrix & closed DTO checks!
    let f = Fixture::new()?;
    let env_dump = f.root.join("child-env.txt");
    let target_cli = f.root.join("target-cli");
    script(&target_cli, &format!("env > \"{}\"", env_dump.display()))?;
    let lock = curator_wire::context::ContextLock::parse(&serde_json::to_vec(&json!({
        "schema_version": 6, "hash_version": 2, "root": "starter",
        "members": [{"kind": "context", "name": "starter", "version": "1.0.0", "state_sha256": SHA_A, "weight": 0, "overlay": false, "required_by": []}],
        "precedence": {"winner": "higher-weight", "placement": "winner-last"},
        "codex_settings": {}, "codex_settings_contributions": [], "skill_integrity": []
    }))?)?;
    curator_shell::homes::materialize_managed_homes(
        &f.state().join("environments/starter"), "starter", &lock, b"# Starter\n", &BTreeMap::new(), curator_core::HARNESS_ALL_MASK, &BTreeMap::new(),
    )?;
    let mock_rt = f.root.join("mock-rt");
    let rt_payload_file = f.root.join("rt-reply.json");
    script(&mock_rt, &format!("cat >/dev/null\ncat \"{}\"\n", rt_payload_file.display()))?;
    let mut cfg = base(12);
    cfg["environments"] = json!({"current_profile": "starter", "passable_env_names": ["CLAUDECODE"]});
    cfg["providers"] = json!({"runtime_provider": {"executable": mock_rt}});
    cfg["plugins"] = json!({
        "vendors": {
            "acme-proxy": {"binary": "/opt/v", "sha256": SHA_A, "allowed_auth_env": ["ACME_API_KEY"]},
            "off-vendor": {"binary": "/opt/v", "sha256": SHA_A, "enabled": false, "allowed_auth_env": ["ACME_API_KEY"]}
        },
        "harnesses": {"example-cli": {"binary": "/opt/h", "sha256": SHA_B, "allowed_credential_targets": ["OPENAI_API_KEY"]}}
    });
    write_json(&f.config(), &cfg)?;
    let set_reply = |sys: &str, bin: &Path, bindings: Value, unset: Value| -> Result<()> {
        write_json(&rt_payload_file, &json!({"protocol":"runtime-provider/v1","provider":"mock","system":sys,"binary":bin,"argv":[],"env":[],"env_overlay":{"EXAMPLE_BASE":"1"},"env_unset":unset,"permission_mode":"native","credential_bindings":bindings}))
    };

    // Q4 positive: dry-run redacts, live injects OPENAI_API_KEY & strips CLAUDECODE; missing secret fails live!
    set_reply("example-cli", &target_cli, json!([{"vendor_id":"acme-proxy","vendor_origin":"plugin","source_env":"ACME_API_KEY","target_env":"OPENAI_API_KEY"}]), json!(["CLAUDECODE"]))?;
    let dry = f.run_bin(CLI, &["--dry-run", "run", "example-cli"], &[("ACME_API_KEY", "TOP_SECRET_999"), ("CLAUDECODE", "1")])?;
    assert!(dry.status.success() && !String::from_utf8_lossy(&dry.stdout).contains("TOP_SECRET_999"));
    let live = f.run_bin(CLI, &["run", "example-cli"], &[("ACME_API_KEY", "TOP_SECRET_999"), ("CLAUDECODE", "1")])?;
    assert!(live.status.success(), "{}", String::from_utf8_lossy(&live.stderr));
    let dumped = fs::read_to_string(&env_dump)?;
    assert!(dumped.contains("OPENAI_API_KEY=TOP_SECRET_999\n") && !dumped.contains("CLAUDECODE="), "{dumped}");
    let miss = f.run_bin(CLI, &["run", "example-cli"], &[])?;
    assert!(!miss.status.success() && String::from_utf8_lossy(&miss.stderr).contains("missing_auth_env"));

    // Q2 positive (codex_cli + plugin vendor) + Q3 positive (example-cli + builtin openai)
    set_reply("codex", &target_cli, json!([{"vendor_id":"acme-proxy","vendor_origin":"plugin","source_env":"ACME_API_KEY","target_env":"OPENAI_API_KEY"}]), json!([]))?;
    assert!(f.run_bin(CLI, &["run", "codex_cli", "--profile", "starter"], &[("ACME_API_KEY", "Q2_SECRET")])?.status.success());
    assert!(fs::read_to_string(&env_dump)?.contains("OPENAI_API_KEY=Q2_SECRET\n"));
    set_reply("example-cli", &target_cli, json!([{"vendor_id":"openai","vendor_origin":"builtin","source_env":"OPENAI_API_KEY","target_env":"OPENAI_API_KEY"}]), json!([]))?;
    assert!(f.run_bin(CLI, &["run", "example-cli"], &[("OPENAI_API_KEY", "Q3_SECRET")])?.status.success());
    assert!(fs::read_to_string(&env_dump)?.contains("OPENAI_API_KEY=Q3_SECRET\n"));

    // Q2/Q3/Q4 negative launcher revalidation matrix (all MUST fail with policy_path_untrusted!)
    for (run_args, sys, bad_bind) in [
        (vec!["--dry-run", "run", "codex_cli", "--profile", "starter"], "codex", json!([{"vendor_id":"acme-proxy","vendor_origin":"plugin","source_env":"ACME_API_KEY","target_env":"ANTHROPIC_API_KEY"}])),
        (vec!["--dry-run", "run", "codex_cli", "--profile", "starter"], "codex", json!([{"vendor_id":"acme-proxy","vendor_origin":"plugin","source_env":"UNAPPROVED_KEY","target_env":"OPENAI_API_KEY"}])),
        (vec!["--dry-run", "run", "codex_cli", "--profile", "starter"], "codex", json!([{"vendor_id":"off-vendor","vendor_origin":"plugin","source_env":"ACME_API_KEY","target_env":"OPENAI_API_KEY"}])),
        (vec!["--dry-run", "run", "example-cli"], "example-cli", json!([{"vendor_id":"openai","vendor_origin":"builtin","source_env":"ACME_API_KEY","target_env":"OPENAI_API_KEY"}])),
        (vec!["--dry-run", "run", "example-cli"], "example-cli", json!([{"vendor_id":"anthropic","vendor_origin":"builtin","source_env":"ANTHROPIC_API_KEY","target_env":"ANTHROPIC_API_KEY"}])),
        (vec!["--dry-run", "run", "example-cli"], "example-cli", json!([{"vendor_id":"acme-proxy","vendor_origin":"plugin","source_env":"ACME_API_KEY","target_env":"ANTHROPIC_API_KEY"}])),
        (vec!["--dry-run", "run", "example-cli"], "example-cli", json!([{"vendor_id":"acme-proxy","vendor_origin":"plugin","source_env":"ACME_API_KEY","target_env":"LD_PRELOAD"}])),
        (vec!["--dry-run", "run", "example-cli"], "example-cli", json!([{"vendor_id":"off-vendor","vendor_origin":"plugin","source_env":"ACME_API_KEY","target_env":"OPENAI_API_KEY"}])),
    ] {
        set_reply(sys, &target_cli, bad_bind.clone(), json!([]))?;
        let r = f.run_bin(CLI, &run_args, &[("ACME_API_KEY", "S"), ("OPENAI_API_KEY", "S")])?;
        assert!(!r.status.success(), "expected refusal for {bad_bind}");
        let err: Value = serde_json::from_slice(&r.stderr)?;
        assert_eq!(err["error"]["code"], json!("policy_path_untrusted"), "bad_bind={bad_bind} err={err}");
    }
    // Closed CredentialBinding DTO validation: unknown field & bad vendor_origin rejected
    let plugins = PluginsConfig::from_config_value(&cfg)?;
    for bad_dto in [
        json!({"protocol":"runtime-provider/v1","system":"example-cli","binary":target_cli,"argv":[],"env":[],"env_overlay":{},"credential_bindings":[{"vendor_id":"acme-proxy","vendor_origin":"plugin","source_env":"ACME_API_KEY","target_env":"OPENAI_API_KEY","extra":1}]}),
        json!({"protocol":"runtime-provider/v1","system":"example-cli","binary":target_cli,"argv":[],"env":[],"env_overlay":{},"credential_bindings":[{"vendor_id":"acme-proxy","vendor_origin":"external","source_env":"ACME_API_KEY","target_env":"OPENAI_API_KEY"}]}),
        json!({"protocol":"runtime-provider/v1","system":"example-cli","binary":target_cli,"argv":[],"env":[],"env_overlay":{},"env_unset":["PATH"]}),
    ] {
        assert!(LaunchCompileResult::parse_with_plugins(&serde_json::to_vec(&bad_dto)?, &plugins).is_err());
    }

    // 3. External harness binary symlink/hardlink/world-writable rejected; Q1 symlinked built-in binary preserved!
    let sym_cli = f.root.join("sym-cli");
    symlink(&target_cli, &sym_cli)?;
    assert!(curator_shell::fs_safe::validate_external_launch_executable(sym_cli.to_str().context("sym")?).is_err());
    let hl_cli = f.root.join("hl-cli");
    fs::hard_link(&target_cli, &hl_cli)?;
    assert!(curator_shell::fs_safe::validate_external_launch_executable(hl_cli.to_str().context("hl")?).is_err());
    fs::remove_file(&hl_cli)?;
    let ww_cli = f.root.join("ww-cli");
    script(&ww_cli, "echo ok")?;
    fs::set_permissions(&ww_cli, fs::Permissions::from_mode(0o777))?;
    assert!(curator_shell::fs_safe::validate_external_launch_executable(ww_cli.to_str().context("ww")?).is_err());
    set_reply("codex", &sym_cli, json!([]), json!([]))?;
    assert!(f.run_bin(CLI, &["--dry-run", "run", "codex_cli", "--profile", "starter"], &[])?.status.success());

    // 4. P0-3: Transmitted effective_permissions for BOTH built-in AND external harnesses (explicit --profile, saved seat environment, current_profile)!
    let perm_cap = f.root.join("perm-cap.json");
    let perm_rt = f.root.join("perm-rt");
    script(&perm_rt, &format!(r#"
if [ "${{1:-}}" = "drift" ]; then
  printf '{{"protocol":"runtime-provider/v1","provider":"mock","report":{{"checked_at":"2026-12-28T00:00:00Z","healthy":true,"error_count":0,"warn_count":0,"harnesses":[]}}}}\n'
  exit 0
fi
cat > "{0}"
python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); s=r.get("spec") or {{}}; sys_id=s.get("harness") or r.get("env_id") or "codex"; sys_id="codex" if sys_id=="codex_cli" else sys_id; pm=(r.get("effective_permissions") or {{}}).get("mode","native"); print(json.dumps({{"protocol":"runtime-provider/v1","provider":"mock","system":sys_id,"binary":sys.argv[2],"argv":[],"env":[],"env_overlay":{{}},"permission_mode":pm}}))' "{0}" "{1}"
"#, perm_cap.display(), target_cli.display()))?;
    let mut cfg_yolo = base(12);
    cfg_yolo["environments"] = json!({"permissions": {"starter": "yolo"}});
    cfg_yolo["providers"] = json!({"runtime_provider": {"executable": perm_rt}});
    cfg_yolo["plugins"] = json!({"harnesses": {"example-cli": {"binary": "/opt/h", "sha256": SHA_B}}});
    write_json(&f.config(), &cfg_yolo)?;
    // (a) Built-in with --profile starter
    let yolo_run = f.run_bin(CLI, &["--dry-run", "run", "codex_cli", "--profile", "starter"], &[])?;
    assert!(yolo_run.status.success(), "yolo policy run failed: {}", String::from_utf8_lossy(&yolo_run.stderr));
    let cap_req: Value = serde_json::from_slice(&fs::read(&perm_cap)?)?;
    assert_eq!(cap_req["effective_permissions"], json!({"mode": "yolo", "locked": false}), "{cap_req}");
    // (b) External harness with explicit --profile starter (no current_profile configured!)
    let ext_prof = f.run_bin(CLI, &["--dry-run", "run", "example-cli", "--profile", "starter"], &[])?;
    assert!(ext_prof.status.success(), "ext --profile failed: {}", String::from_utf8_lossy(&ext_prof.stderr));
    let ext_req: Value = serde_json::from_slice(&fs::read(&perm_cap)?)?;
    assert_eq!(ext_req["effective_permissions"], json!({"mode": "yolo", "locked": false}), "{ext_req}");
    assert_eq!(ext_req["spec"]["environment"], json!("starter"), "{ext_req}");
    // (c) External harness inheriting saved seat launch.json environment="starter" without --profile!
    let saved_ext_spec = json!({"version":"launch-spec/v1","seat":"ext-prof","environment":"starter","harness":"example-cli","backend":"native","mode":"interactive"});
    write_json(&f.state().join("host/sessions/ext-prof/launch.json"), &saved_ext_spec)?;
    let ext_saved = f.run_bin(CLI, &["--dry-run", "run", "example-cli", "--seat", "ext-prof"], &[])?;
    assert!(ext_saved.status.success(), "ext saved seat failed: {}", String::from_utf8_lossy(&ext_saved.stderr));
    let ext_saved_req: Value = serde_json::from_slice(&fs::read(&perm_cap)?)?;
    assert_eq!(ext_saved_req["effective_permissions"], json!({"mode": "yolo", "locked": false}), "{ext_saved_req}");
    assert_eq!(ext_saved_req["spec"]["environment"], json!("starter"), "{ext_saved_req}");
    // (d) External harness falling back to config environments.current_profile="starter"
    cfg_yolo["environments"] = json!({"current_profile": "starter", "permissions": {"starter": "yolo"}});
    write_json(&f.config(), &cfg_yolo)?;
    let ext_cur = f.run_bin(CLI, &["--dry-run", "run", "example-cli"], &[])?;
    assert!(ext_cur.status.success(), "ext current_profile failed: {}", String::from_utf8_lossy(&ext_cur.stderr));
    let ext_cur_req: Value = serde_json::from_slice(&fs::read(&perm_cap)?)?;
    assert_eq!(ext_cur_req["effective_permissions"], json!({"mode": "yolo", "locked": false}), "{ext_cur_req}");

    // (e) R2 P0 closure: default unlocked empty-registry Q1 run AND doctor --live ALWAYS emit
    // curator_home, expected_plugins_sha256 == sha256("{}"), and effective_permissions!
    let mut cfg_empty = base(12);
    cfg_empty["environments"] = json!({"current_profile": "starter"});
    cfg_empty["providers"] = json!({"runtime_provider": {"executable": perm_rt}});
    write_json(&f.config(), &cfg_empty)?;
    let empty_sha = json_ccj::sha256_hex(b"{}");
    let q1_empty = f.run_bin(CLI, &["--dry-run", "run", "codex_cli", "--profile", "starter"], &[])?;
    assert!(q1_empty.status.success(), "empty Q1 run failed: {}", String::from_utf8_lossy(&q1_empty.stderr));
    let q1_empty_req: Value = serde_json::from_slice(&fs::read(&perm_cap)?)?;
    assert_eq!(q1_empty_req["curator_home"], json!(f.state().to_str().context("state")?));
    assert_eq!(q1_empty_req["expected_plugins_sha256"], json!(empty_sha));
    assert_eq!(q1_empty_req["effective_permissions"], json!({"mode": "native", "locked": false}));
    fs::remove_file(&perm_cap)?;
    let doc_live = f.run_bin(CLI, &["--format", "json", "doctor", "--live", "--harness", "codex_cli"], &[])?;
    let doc_json: Value = serde_json::from_slice(&doc_live.stdout).with_context(|| format!("doctor stdout={} stderr={}", String::from_utf8_lossy(&doc_live.stdout), String::from_utf8_lossy(&doc_live.stderr)))?;
    assert_eq!(doc_json["live"]["launch_compile"]["ok"], json!(true), "{doc_json}");
    let doc_req: Value = serde_json::from_slice(&fs::read(&perm_cap)?)?;
    assert_eq!(doc_req["curator_home"], json!(f.state().to_str().context("state")?));
    assert_eq!(doc_req["expected_plugins_sha256"], json!(empty_sha));
    assert_eq!(doc_req["effective_permissions"], json!({"mode": "native", "locked": false}));

    assert_eq!(HarnessRef::parse("example-cli")?.canonical(), "example-cli");
    assert_eq!(VendorRef::parse("acme-proxy")?.as_str(), "acme-proxy");
    assert_eq!(VendorRef::parse("openai")?.as_str(), "openai");
    assert_eq!(json_ccj::sha256_hex(b"{}"), PluginsConfig::default().canonical_sha256()?);
    Ok(())
}

#[test]
fn conf022_real_go_runtime_locked_native_q1_q2() -> Result<()> {
    let required = std::env::var_os("CURATOR_REQUIRE_REAL_RUNTIME").is_some_and(|v| v == "1");
    let Some(real_rt) = std::env::var_os("CURATOR_TEST_RUNTIME_BIN").map(PathBuf::from).filter(|p| p.is_file()) else {
        if required {
            bail!("CURATOR_REQUIRE_REAL_RUNTIME=1 but CURATOR_TEST_RUNTIME_BIN is unset or missing");
        }
        return Ok(());
    };
    let f = Fixture::new()?;
    let v_stub = f.root.join("v-stub");
    script(&v_stub, r#"read -r r; printf '{"protocol":"curator-vendor-plugin/v1","op":"manifest","ok":true,"result":{"id":"acme-proxy","display_name":"Acme","version":"1.0.0","wire_protocols":["openai_responses"],"compatible_harnesses":["codex_cli"],"models":[{"id":"acme-fast","wire_protocol":"openai_responses","effort_support":"none"}],"supports_usage":false}}\n'"#)?;
    let v_sha = json_ccj::sha256_hex(&fs::read(&v_stub)?);
    let mut cfg_real = base(12);
    cfg_real["environments"] = json!({"current_profile": "starter"});
    cfg_real["providers"] = json!({"runtime_provider": {"executable": real_rt}});
    cfg_real["plugins"] = json!({"vendors": {"acme-proxy": {"binary": v_stub, "sha256": v_sha}}});
    write_json(&f.config(), &cfg_real)?;
    let store = ConfigStore::new(ConfigPaths::new(f.home.clone(), None));
    let loaded = store.load_effective()?;
    let p_real = PluginsConfig::from_config_value(loaded.effective().raw())?;
    let runner = ProviderRunner::new(store);
    let fake_codex_dir = f.root.join("fake-codex");
    script(&fake_codex_dir.join("codex"), "echo codex 0.179.0")?;
    for (label, model, effort) in [("Q1", "gpt-6-luna", Some("high")), ("Q2", "acme-proxy/acme-fast", None)] {
        let req = LaunchCompileRequest {
            spec: None, runtime: None, env_id: Some("codex_cli".into()), home: None, work_dir: None, fallback_cwd: None,
            model: Some(model.into()), effort: effort.map(str::to_owned), permission_mode: Some("yolo".into()), r#continue: None, resume_id: None,
            native_args: None, context: None, env: Some(vec![format!("PATH={}:/usr/bin:/bin", fake_codex_dir.display()), format!("HOME={}", f.home.display())]),
            tool_release: Some("0.179.0".into()), banner_mode: None, curator_home: f.state().to_str().map(str::to_owned),
            expected_plugins_sha256: Some(p_real.canonical_sha256()?),
            effective_permissions: Some(EffectivePermissions { mode: "native".into(), locked: true }),
            auth_env_present: None,
        };
        let Err(err) = runner.runtime_launch_compile_with_plugins(&req, &p_real, &loaded) else {
            bail!("{label} real Go runtime must refuse locked-native yolo");
        };
        let ev = error_value(&err);
        assert_eq!(ev["error"]["code"], json!("locked_by_system"), "{label} real Go refusal: {ev}");
        assert_eq!(ev["error"]["provider_code"], json!("permission_locked"), "{label} real Go refusal: {ev}");
        println!("REAL_GO_{label}_LOCKED_NATIVE=ok");
    }
    Ok(())
}

#[test]
fn hw_plug_008_gate4_ceilings_and_strip_boundary() -> Result<()> {
    let c = loc::Ceilings::SPEC;
    assert_eq!(
        (c.total, c.tests, c.grand_total, c.core, c.shell, c.lean),
        (28_350, 18_350, 46_700, 7_490, 12_250, 5_200)
    );
    let root = Ctx::discover().workspace_root;
    for (name, result) in loc::gate(&root, c) {
        assert!(result.is_ok(), "{name}: {result:?}");
    }
    Ok(())
}
