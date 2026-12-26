//! SPEC-028. Drive both workspace binaries in disposable operator homes.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, bail};
use curator_conformance::{Ctx, loc};
use curator_core::{Harness, KnobKind};
use curator_shell::config_store::{TOP_KEYS, address_path, merged};
use curator_wire::{
    MAX_PRESETS, MAX_PRESET_DESCRIPTION_BYTES, MAX_PRESET_SEATS, PresetEntry, PresetName,
    WireError, config::{MachineConfig, SystemConfig}, ident::HarnessExt, json_ccj,
    knob::{KnobAddress, KnobValue, parse_knob_path, parse_knob_string, parse_knob_value, render_knob_path},
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
};

const CLI: &str = "curator";
const CFG: &str = "curator-configurator";
const HARNESS: Harness = Harness::CodexCli;

fn binary(name: &str) -> Result<PathBuf> {
    // Cargo only provides BIN_EXE for the current package. The other two crates
    // are prebuilt in the same target/profile directory by the proof manifest.
    let probe = std::env::var_os("CARGO_BIN_EXE_curator-conformance")
        .map(PathBuf::from)
        .or_else(|| option_env!("CARGO_BIN_EXE_curator-conformance").map(PathBuf::from));
    for exe in probe.into_iter().chain(std::env::current_exe().ok()) {
        let Some(dir) = exe.parent() else { continue };
        let dir = if dir.ends_with("deps") { dir.parent().context("target profile")? } else { dir };
        let candidate = dir.join(name);
        if candidate.is_file() { return Ok(candidate); }
    }
    bail!("missing prebuilt workspace binary {name}")
}

fn directory(path: &Path) -> Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    Ok(())
}

fn write(path: &Path, contents: impl AsRef<[u8]>) -> Result<()> {
    directory(path.parent().context("parent")?)?;
    fs::write(path, contents)?;
    Ok(())
}

fn write_json(path: &Path, value: &Value) -> Result<()> {
    write(path, serde_json::to_vec(value)?)
}

fn read_json(path: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn script(path: &Path, contents: &str) -> Result<()> {
    write(path, format!("#!/bin/sh\nset -eu\n{contents}\n"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn base(version: u16) -> Value {
    json!({"schema_version":version,"projects":{},"skills_root":"skills"})
}

fn replace(v: &mut Value, key: &str, value: Value) -> Result<()> {
    v.as_object_mut().context("object")?.insert(key.into(), value);
    Ok(())
}

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
}

impl Fixture {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let home = root.join("operator");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        directory(&home)?;
        directory(&root.join("ambient"))?;
        Ok(Self { _temp: temp, root, home })
    }
    fn state(&self) -> PathBuf { self.home.join(".curator") }
    fn config(&self) -> PathBuf { self.state().join("config.json") }
    fn active(&self) -> PathBuf { self.state().join("host") }
    fn dir(&self, name: &str) -> PathBuf { self.active().join("sessions").join(name) }
    fn runtime(&self, name: &str) -> PathBuf { self.dir(name).join("runtime.json") }
    fn launch(&self, name: &str, spec: &Value) -> Result<()> {
        write_json(&self.dir(name).join("launch.json"), spec)
    }
    fn run_env(&self, bin: &str, args: &[&str], env: &[(&str, &Path)]) -> Result<Output> {
        let mut cmd = Command::new(binary(bin)?);
        cmd.current_dir(&self.root)
            .env_clear()
            .env("PATH", std::env::join_paths([self.root.as_path(), Path::new("/usr/bin"), Path::new("/bin")])?)
            .env("HOME", self.root.join("ambient"))
            .arg("--home").arg(&self.home).args(args);
        for (k, v) in env { cmd.env(k, v); }
        Ok(cmd.output()?)
    }
    fn run(&self, bin: &str, args: &[&str]) -> Result<Output> {
        self.run_env(bin, args, &[])
    }
    fn success(&self, bin: &str, args: &[&str]) -> Result<Value> {
        let out = self.run(bin, args)?;
        assert!(out.status.success(), "{bin} {args:?} {out:?}");
        Ok(serde_json::from_slice(&out.stdout)?)
    }
    fn refuse_env(&self, bin: &str, args: &[&str], env: &[(&str, &Path)], exit: i32, code: &str) -> Result<String> {
        let out = self.run_env(bin, args, env)?;
        assert_eq!(out.status.code(), Some(exit), "{bin} {args:?} {out:?}");
        assert!(out.stdout.is_empty(), "unexpected stdout on refusal");
        let err = String::from_utf8(out.stderr)?;
        let value: Value = serde_json::from_str(err.lines().last().context("error line")?)?;
        assert_eq!(value.pointer("/error/code"), Some(&json!(code)), "{args:?} {err}");
        Ok(err)
    }
    fn refuse(&self, bin: &str, args: &[&str], exit: i32, code: &str) -> Result<String> {
        self.refuse_env(bin, args, &[], exit, code)
    }
}

#[test]
fn hw_preset_001_schema_compat_locks_and_merge() -> Result<()> {
    assert!(!TOP_KEYS.contains(&"presets"));
    for schema in [1, 2, 3, 5, 7, 11, 12] {
        let f = Fixture::new()?;
        let mut raw = base(schema);
        write_json(&f.config(), &raw)?;
        let original = fs::read(f.config())?;
        assert_eq!(f.success(CLI, &["preset", "--json"])?, json!({}));
        let unset = f.success(CLI, &["preset","unset","alpha","--confirm","--json"])?;
        assert_eq!(unset.pointer("/config/schema_version"), Some(&json!(schema)));
        assert_eq!(fs::read(f.config())?, original);
        let preview = f.success(CLI, &["preset","set","alpha","--seat","seat-a","--dry-run","--json"])?;
        assert_eq!(preview.pointer("/config/schema_version"), Some(&json!(12)));
        if schema == 1 {
            assert_eq!(preview.pointer("/config/security_posture"), Some(&json!("hardened")));
        }
        assert_eq!(fs::read(f.config())?, original);
        f.success(CLI, &["preset","set","alpha","--seat=seat-a","--json"])?;
        assert_eq!(read_json(&f.config())?.get("schema_version"), Some(&json!(12)));
        for bad in [Value::Null, json!(false), json!([]), json!("alpha")] {
            replace(&mut raw, "presets", bad)?;
            assert_eq!(MachineConfig::parse(&serde_json::to_vec(&raw)?), Err(WireError::InvalidKnobValue));
        }
        replace(&mut raw, "presets", json!({}))?;
        let parsed = MachineConfig::parse(&serde_json::to_vec(&raw)?);
        if schema < 12 { assert_eq!(parsed, Err(WireError::UnsupportedSchemaVersion)); }
        else { parsed?; }
    }
    for schema in [4, 6, 8, 9, 10, 13, u16::MAX] {
        assert_eq!(MachineConfig::parse(&serde_json::to_vec(&base(schema))?), Err(WireError::UnsupportedSchemaVersion));
    }
    for tier in [".haligward", ".archon"] {
        let f = Fixture::new()?;
        let path = f.home.join(tier).join("config.json");
        write_json(&path, &base(11))?;
        let original = fs::read(&path)?;
        for args in [
            vec!["preset","set","alpha","--seat","seat-a"],
            vec!["preset","unset","alpha","--confirm"],
            vec!["m",r#"set_env(knob="presets.alpha",value={seats:["seat-a"]})"#],
            vec!["--dry-run","m",r#"unset_env(path=["presets","alpha"],confirm=true)"#],
        ] {
            let err = f.refuse(CLI, &args, 3, "evidence_unavailable")?;
            assert!(err.contains("migrate legacy config first"));
        }
        let err = f.refuse_env(CLI, &["preset","set","alpha","--seat","seat-a"],
            &[("ARCHON_HOME", &f.home.join(tier))], 3, "evidence_unavailable")?;
        assert!(err.contains("migrate legacy config first"));
        assert_eq!(fs::read(&path)?, original);
        assert!(!f.state().exists());
        let target = f.home.join("chosen.json");
        f.success(CFG, &["--config",target.to_str().context("path")?,"preset","set","alpha","--seat=seat-a","--json"])?;
        assert!(target.is_file());
        assert_eq!(fs::read(&path)?, original);
    }
    // Exercise the actual layer combiner without requiring root-owned policy files.
    let mut user = base(12);
    let mut system = json!({"schema_version":12,"presets":{"alpha":{"seats":["seat-a"],"description":"system"}}});
    replace(&mut user, "presets", json!({"alpha":{"seats":["seat-b"]},"beta":{"seats":["seat-b"]}}))?;
    assert_eq!(merged(&user, &system, &[])?.raw().get("presets"), user.get("presets"));
    for key in ["presets", "presets.alpha"] {
        replace(&mut system, "locked", json!([key]))?;
        SystemConfig::parse(&serde_json::to_vec(&system)?)?;
        let effective = merged(&user, &system, &[key.into()])?;
        assert_eq!(effective.raw().pointer("/presets/alpha"), system.pointer("/presets/alpha"));
        assert_eq!(effective.raw().pointer("/presets/beta").is_some(), key == "presets.alpha");
    }
    replace(&mut system, "locked", json!(["presets.alpha.extra"]))?;
    assert!(SystemConfig::parse(&serde_json::to_vec(&system)?).is_err());
    replace(&mut system, "locked", json!([]))?;
    let f = Fixture::new()?;
    write_json(&f.config(), &user)?;
    f.success(CLI, &["preset","unset","alpha","--confirm","--json"])?;
    let fallback = merged(&read_json(&f.config())?, &system, &[])?;
    assert_eq!(fallback.raw().pointer("/presets/alpha"), system.pointer("/presets/alpha"));
    let full: serde_json::Map<_,_> = (0..MAX_PRESETS).map(|i| (format!("p{i}"), json!({"seats":["seat-a"]}))).collect();
    replace(&mut user, "presets", Value::Object(full))?;
    MachineConfig::parse(&serde_json::to_vec(&user)?)?;
    assert_eq!(merged(&user, &system, &[]).err().context("merged limit")?.code(), "invalid_knob_value");
    write_json(&f.config(), &user)?;
    f.refuse(CLI, &["preset","set","alpha","--seat=seat-a"], 2, "invalid_knob_value")?;
    assert_eq!(read_json(&f.config())?, user);
    Ok(())
}

#[test]
fn hw_preset_002_refined_types_and_bounds() -> Result<()> {
    assert_eq!((MAX_PRESETS, MAX_PRESET_SEATS, MAX_PRESET_DESCRIPTION_BYTES), (64,64,256));
    for name in ["alpha","core-team","0_A-9","COM0","LPT10",&"a".repeat(64)] {
        let parsed = PresetName::parse(name)?;
        assert_eq!(parsed.as_str(), name);
        assert_eq!(parsed.to_string(), name);
        assert_eq!(serde_json::from_value::<PresetName>(json!(name))?, parsed);
    }
    for name in ["", &"a".repeat(65), "-a", "_a", ".", "a.b", "a/b", "a\\b","a:b", "a b","ß","a\n",
        "a\0","a\u{7f}","CON","pRn","Aux","nul","com1","COM9","lpt1","LpT9"] {
        assert_eq!(PresetName::parse(name), Err(WireError::InvalidKnobValue), "{name:?}");
        assert!(serde_json::from_value::<PresetName>(json!(name)).is_err());
    }
    let mut seats: Vec<_> = (0..MAX_PRESET_SEATS).rev().map(|n| format!("seat-{n}")).collect();
    let entry = PresetEntry::parse(json!({"seats":seats,"description":"é".repeat(128)}))?;
    assert_eq!(entry.seats, seats);
    seats.push("seat-a".into());
    for bad in [
        json!({}), json!([["a"]]), json!({"seats":seats}), json!({"seats":[]}), json!({"seats":"a,b"}),
        json!({"seats":["a",1]}), json!({"seats":["a","a"]}), json!({"seats":["seat-a","SEAT-A"]}),
        json!({"seats":["a/b"]}), json!({"seats":["NUL"]}), json!({"seats":["a"],"unknown":true}),
        json!({"seats":["a"],"description":true}), json!({"seats":["a"],"description":""}),
        json!({"seats":["a"],"description":"é".repeat(129)}),
    ] {
        assert_eq!(PresetEntry::parse(bad.clone()), Err(WireError::InvalidKnobValue), "{bad}");
        assert!(serde_json::from_value::<PresetEntry>(bad.clone()).is_err(), "direct Deserialize must reject {bad}");
        let mut raw = base(12);
        replace(&mut raw, "presets", json!({"alpha":bad}))?;
        assert_eq!(MachineConfig::parse(&serde_json::to_vec(&raw)?), Err(WireError::InvalidKnobValue));
    }
    for c in ['\0','\t','\r','\n','\x1b','\u{85}','\u{200b}','\u{200f}','\u{2028}','\u{202e}',
        '\u{202f}','\u{2060}','\u{206f}','\u{feff}'] {
        assert!(PresetEntry::parse(json!({"seats":["a"],"description":format!("a{c}b")})).is_err());
    }
    let entry = PresetEntry::parse(json!({"seats":["b","a"],"description":null}))?;
    assert_eq!(serde_json::to_value(entry)?, json!({"seats":["b","a"]}));
    let f = Fixture::new()?;
    let mut raw = base(12);
    replace(&mut raw, "presets", json!({"alpha":{"seats":["b","a"],"description":null}}))?;
    write_json(&f.config(), &raw)?;
    assert_eq!(f.success(CLI, &["preset","list","--json"])?, json!({"alpha":{"seats":["b","a"]}}));
    assert_eq!(f.success(CLI, &["preset","get","alpha","--json"])?, json!({"seats":["b","a"]}));
    Ok(())
}

#[test]
fn hw_preset_003_crud_and_configurator_parity() -> Result<()> {
    let address = parse_knob_string("presets.alpha")?;
    assert!(matches!(&address, KnobAddress::Preset { name } if name.as_str() == "alpha"));
    let path = vec!["presets".to_owned(), "alpha".to_owned()];
    assert_eq!(parse_knob_path(&path)?, address);
    assert_eq!(render_knob_path(&address), path);
    assert_eq!(address_path(&address), path);
    assert_eq!(address.kind(), KnobKind::ProviderRoleEntry);
    assert_eq!(address.min_schema(), 12);
    assert!(parse_knob_string("presets.a.b").is_err());
    assert!(parse_knob_path(&["presets".into(),"a.b".into()]).is_err());
    assert!(matches!(parse_knob_value(&address, json!({"seats":["b","a"]}))?, KnobValue::Preset(_)));
    assert!(parse_knob_value(&address, json!({"seats":["b","B"]})).is_err());

    for (bin, usage, missing, confirm) in [(CLI,2,3,4), (CFG,1,1,1)] {
        let f = Fixture::new()?;
        assert_eq!(f.success(bin, &["preset","--json"])?, json!({}));
        f.refuse(bin, &["preset","get","alpha"], missing, "evidence_unavailable")?;
        f.refuse(bin, &["preset","get","a.b"], usage, "invalid_knob_value")?;
        f.refuse(bin, &["preset","unset","alpha"], confirm, "confirmation_required")?;
        for tail in [
            vec![], vec!["--seats",""], vec!["--seats=a,,b"], vec!["--seats","a,"],
            vec!["--seat="], vec!["--seat","a","--seat=A"], vec!["--seat=a","--description",""],
            vec!["--seat","a","--description=\u{202e}"], vec!["--seat=a","--description"],
        ] {
            let mut argv = vec!["preset","set","alpha"];
            argv.extend(tail);
            f.refuse(bin, &argv, usage, "invalid_knob_value")?;
        }
        for pair in [["--seats=a,b","--seat=c"],["--seat=a","--seats=b"],["--seats=a","--seats=b"]] {
            let mut argv = vec!["preset","set","alpha"];
            argv.extend(pair);
            f.refuse(bin, &argv, usage, "duplicate_argument")?;
        }
        let dry = f.success(bin, &["preset","set","alpha","--seats=b,a","--description","--help","--dry-run","--json"])?;
        assert_eq!(dry.pointer("/config/presets/alpha/description"), Some(&json!("--help")));
        assert!(!f.state().exists());
        let entry = json!({"seats":["b","a"],"description":"--note"});
        f.success(bin, &["preset","set","alpha","--seats","b,a","--description","--note","--json"])?;
        let saved = fs::read(f.config())?;
        assert_eq!(f.success(bin, &["preset","get","alpha","--json"])?, entry);
        assert_eq!(f.success(bin, &["preset","--json"])?, json!({"alpha":entry}));
        f.success(bin, &["preset","set","alpha","--seat=b","--description=--note","--seat","a","--json"])?;
        assert_eq!(fs::read(f.config())?, saved);
        f.success(bin, &["preset","set","alpha","--seat","a","--seat","b","--json"])?;
        assert_eq!(f.success(bin, &["preset","list","--json"])?, json!({"alpha":{"seats":["a","b"]}}));
        f.refuse(bin, &["preset","unset","alpha"], confirm, "confirmation_required")?;
        f.success(bin, &["preset","unset","alpha","--confirm","--dry-run","--json"])?;
        assert!(f.success(bin, &["preset","--json"])?.get("alpha").is_some());
        f.success(bin, &["preset","unset","alpha","--confirm","--json"])?;
        let saved = fs::read(f.config())?;
        f.success(bin, &["preset","unset","alpha","--confirm","--json"])?;
        assert_eq!(fs::read(f.config())?, saved);
        assert!(!f.active().exists());
    }

    let f = Fixture::new()?;
    let schema = f.success(CFG, &["--json","schema"])?;
    let ops = schema.get("operations").and_then(Value::as_array).context("operations")?;
    for name in ["presets","get_preset","set_preset","unset_preset"] {
        let op = ops.iter().find(|op| op.get("name") == Some(&json!(name))).context("preset op")?;
        assert_eq!(op.get("destructive"), Some(&json!(name == "unset_preset")));
    }
    for dsl in [
        r#"set_preset(name="alpha",seats="a,b")"#, r#"set_preset(name="alpha",seats=[1])"#,
        r#"set_preset(name="alpha",seats=["a"],description=false)"#,
        r#"set_preset(name="alpha",seats=["a"],description=[])"#,
    ] {
        f.refuse(CFG, &["m",dsl], 1, "invalid_knob_value")?;
    }
    f.success(CFG, &["--json","m",r#"set_preset(name="alpha",seats=["a","b"],description=null)"#])?;
    assert_eq!(f.success(CFG, &["q","presets()","--json"])?, json!({"alpha":{"seats":["a","b"]}}));
    assert_eq!(f.success(CLI, &["--json","q",r#"get_preset(name="alpha")"#])?, json!({"seats":["a","b"]}));
    f.refuse(CFG, &["m","unset_preset(name=alpha)"], 1, "confirmation_required")?;
    f.success(CFG, &["m","unset_preset(name=alpha,confirm=true)","--json"])?;
    f.refuse(CFG, &["q","get_preset(name=alpha)"], 1, "evidence_unavailable")?;
    f.success(CFG, &["m",r#"set_env(path=["presets","alpha"],value={seats:["b","a"]})"#,"--json"])?;
    for dsl in [r#"env_effective(knob="presets.alpha")"#,r#"env_configured(path=["presets","alpha"])"#] {
        assert_eq!(f.success(CFG, &["q",dsl,"--json"])?, json!({"observation":"present","value":{"seats":["b","a"]}}));
    }
    f.refuse(CFG, &["m","unset_env(knob=presets.alpha)"], 1, "confirmation_required")?;
    f.success(CFG, &["env","unset","presets.alpha","--confirm","--json"])?;
    assert_eq!(f.success(CFG, &["q","env_effective(knob=presets.alpha)","--json"])?, json!({"observation":"absent"}));
    f.success(CFG, &["env","set","presets.alpha",r#"{"seats":["a"]}"#,"--json"])?;
    f.success(CFG, &["m",r#"unset_env(path=["presets","alpha"])"#,"--confirm","--json"])?;
    assert_eq!(f.success(CLI, &["preset","--json"])?, json!({}));

    // A legal document near the cap still needs room for the complete mutation response.
    let mut large = base(12);
    replace(&mut large, "skills_root", json!("x".repeat(json_ccj::MAX_JSON_BYTES - 240)))?;
    write_json(&f.config(), &large)?;
    let saved = fs::read(f.config())?;
    assert!(saved.len() < json_ccj::MAX_JSON_BYTES);
    let mut candidate = large.clone();
    replace(&mut candidate, "presets", json!({"alpha":{"seats":["a"]}}))?;
    merged(&candidate, &json!({}), &[])?;
    for (bin, status) in [(CLI,3), (CFG,1)] {
        f.refuse(bin, &["preset","set","alpha","--seat=a","--json"], status, "provider_response_overflow")?;
        assert_eq!(fs::read(f.config())?, saved);
    }
    Ok(())
}

fn headless(name: &str) -> Value {
    json!({"version":"launch-spec/v1","seat":name,"harness":HARNESS.canonical(),"mode":"headless"})
}

fn seat_names(reply: &Value) -> Result<Vec<&str>> {
    reply.get("seats").and_then(Value::as_array).context("seat array")?.iter()
        .map(|r| r.get("seat").and_then(Value::as_str).context("seat name")).collect()
}

#[test]
fn hw_preset_004_seat_list_and_preset_filter() -> Result<()> {
    let f = Fixture::new()?;
    assert_eq!(f.success(CLI, &["seat","--json"])?, json!({"ok":true,"seats":[]}));
    f.success(CLI, &["preset","set","alpha","--seats=seat-b,gamma,seat-a,beta","--json"])?;
    let mut first = headless("seat-b");
    replace(&mut first, "cwd", json!("w\u{202e}ork\x1b[31m"))?;
    replace(&mut first, "environment", json!("co\u{200b}re\nteam"))?;
    f.launch("seat-b", &first)?;
    f.launch("seat-a", &headless("seat-a"))?;
    f.launch("delta", &headless("delta"))?;
    f.launch("_invalid", &headless("delta"))?;
    directory(&f.dir("empty"))?;
    symlink(f.dir("seat-a"), f.dir("alias"))?;
    let link = f.dir("empty").join("launch.json");
    symlink(f.dir("seat-a").join("launch.json"), &link)?;
    let legacy = f.home.join(".archon/sanctuary/sessions/gamma/launch.json");
    write_json(&legacy, &headless("gamma"))?;
    let listed = f.success(CLI, &["seat","list","--json"])?;
    assert_eq!(seat_names(&listed)?, ["delta","seat-a","seat-b"]);
    assert_eq!(listed.pointer("/seats/2/cwd"), first.get("cwd"));
    assert_eq!(listed.pointer("/seats/0"), Some(&json!({"seat":"delta","environment":null,
        "mode":"headless","harness":HARNESS.canonical(),"cwd":null})));
    for args in [
        vec!["seat","list","--preset","alpha","--json"],
        vec!["seat","--preset=alpha","--json"],
        vec!["seat","list","--home", f.home.to_str().context("home")?, "--preset=alpha","--json"],
    ] {
        let filtered = f.success(CLI, &args)?;
        assert_eq!(filtered.get("preset"), Some(&json!("alpha")));
        assert_eq!(seat_names(&filtered)?, ["seat-b","seat-a"]);
        assert_eq!(filtered.get("missing_seats"), Some(&json!(["gamma","beta"])));
    }
    let compact = f.run(CLI, &["seat","list","--preset=alpha"])?;
    assert!(compact.status.success());
    let display = String::from_utf8(compact.stdout)?;
    assert!(display.starts_with("Preset: alpha\nSEAT"));
    assert!(display.contains("seat-b") && display.contains("Missing seats: gamma, beta"));
    assert!(!display.contains("seats:[") && !display.contains(['\x1b','\u{202e}','\u{200b}']));
    let preset_cli = String::from_utf8(f.run(CLI, &["preset","get","alpha"])?.stdout)?;
    let preset_cfg = String::from_utf8(f.run(CFG, &["preset","get","alpha"])?.stdout)?;
    assert_eq!(preset_cli, preset_cfg);
    assert!(preset_cli.starts_with("Preset: alpha\nSeats (4):\n  1. seat-b\n"));
    let list_cli = String::from_utf8(f.run(CLI, &["preset","list"])?.stdout)?;
    let list_cfg = String::from_utf8(f.run(CFG, &["preset","list"])?.stdout)?;
    assert_eq!(list_cli, list_cfg);
    assert!(list_cli.starts_with("PRESET  SEATS  DESCRIPTION\nalpha   4      -"));
    f.refuse(CLI, &["seat","list","--preset=bad.name"], 2, "invalid_knob_value")?;
    f.refuse(CLI, &["seat","list","--preset=unknown"], 3, "evidence_unavailable")?;
    let filter = ["seat","list","--preset=alpha","--json"];
    f.launch("gamma", &headless("beta"))?;
    f.refuse(CLI, &filter, 4, "invalid_knob_value")?;
    let launch = f.dir("gamma").join("launch.json");
    fs::write(&launch, b"{")?;
    for args in [filter.as_slice(), &["seat","--json"]] {
        assert!(!f.run(CLI, args)?.status.success());
    }
    fs::remove_file(&launch)?;
    symlink(&legacy, &launch)?;
    assert!(!f.run(CLI, &filter)?.status.success());
    let sessions = f.active().join("sessions");
    let moved = f.active().join("moved");
    fs::rename(&sessions, &moved)?;
    symlink(&moved, &sessions)?;
    for args in [vec!["seat","--json"],vec!["up","--all"],filter.to_vec()] {
        f.refuse(CLI, &args, 4, "path_escape_refused")?;
    }
    fs::remove_file(&sessions)?;
    fs::write(sessions, b"")?;
    f.refuse(CLI, &["seat","list"], 4, "path_escape_refused")?;
    Ok(())
}

// The session host records the actual request before returning a per-seat reply.
// Each invocation can also publish state or change evidence for the next seat.
const HOST: &str = r#"
printf '%s\n' "$2" >> "$LOG/order"
printf '%s\n' "$@" > "$LOG/$2.argv"
printf '%s\n' "$HOME" > "$LOG/$2.home"
cat > "$LOG/$2.input"
if test -f "$4/sessions/$2/runtime.json"; then
    printf '%s\n' "$2" >> "$LOG/present"
fi
if test -f "$LOG/$2.effect"; then . "$LOG/$2.effect"; fi
cat "$LOG/$2.reply"
exit "$(cat "$LOG/$2.exit")"
"#;

impl Fixture {
    fn host(&self) -> PathBuf { self.root.join("alpha-session-fixture") }
    fn host_config(&self) -> Value {
        let mut cfg = base(12);
        if let Some(obj) = cfg.as_object_mut() {
            obj.insert("runtimes".into(), json!({(HARNESS.canonical()):{"enabled":true}}));
            obj.insert("providers".into(), json!({"session_host":{"executable":"alpha-session-fixture",
                "env":{"LOG":self.root,"HOME":self.root.join("ambient")},"timeout_seconds":3}}));
            obj.insert("presets".into(), json!({"alpha":{"seats":["seat-b","seat-a"]}}));
        }
        cfg
    }
    fn respond(&self, name: &str, exit: u8, body: &Value) -> Result<()> {
        write_json(&self.root.join(format!("{name}.reply")), body)?;
        write(&self.root.join(format!("{name}.exit")), exit.to_string())
    }
    fn effect(&self, name: &str, effect: &str) -> Result<()> {
        write(&self.root.join(format!("{name}.effect")), effect)
    }
    fn pair() -> Result<Self> {
        let f = Self::new()?;
        write_json(&f.config(), &f.host_config())?;
        script(&f.host(), HOST)?;
        for seat in ["seat-a","seat-b"] {
            f.launch(seat, &headless(seat))?;
            f.respond(seat, 0, &json!({"ok":true,"seats":[{"seat":seat,"action":"started"}]}))?;
            write(&f.runtime(seat), format!("old-{seat}"))?;
        }
        Ok(f)
    }
    fn calls(&self) -> Result<String> { Ok(fs::read_to_string(self.root.join("order"))?) }
    fn no_launch(&self) -> Result<()> {
        assert!(!self.root.join("order").exists());
        assert_eq!(fs::read(self.runtime("seat-b"))?, b"old-seat-b");
        Ok(())
    }
    fn managed(&self) -> Result<PathBuf> {
        let managed = self.state().join("environments/core-team").join(HARNESS.canonical());
        let hash = "a".repeat(64);
        let marker = json!({
            "version":4,"hash_version":2,"mode":"managed-home","surfaces":{},"passthrough":[],"seeds":[],
            "profile":{"name":"core-team","root":"alpha","kind":"local","lock_sha256":hash},
            "members":[{"name":"alpha","version":"1.0.0","state_sha256":hash,"weight":0,"overlay":false}],
            "precedence":{"winner":"higher-weight","placement":"winner-last"}
        });
        write_json(&managed.join(".agent-environment.json"), &marker)?;
        Ok(managed.join("config.toml"))
    }
}

#[test]
fn hw_preset_005_up_exclusivity_and_preflight() -> Result<()> {
    // Discovery would refuse this tier. Invalid combinations must win first.
    let bad = Fixture::new()?;
    symlink(bad.root.join("ambient"), bad.state())?;
    for args in [
        vec!["up","seat-a","--preset=alpha"], vec!["up","--preset","alpha","--all"],
        vec!["up","--attach","--preset=alpha"], vec!["up","--preset=a.b"],
        vec!["up","--preset="], vec!["--config","alternate.json","up","--preset","alpha"],
    ] {
        bad.refuse(CLI, &args, 2, "invalid_knob_value")?;
    }
    bad.refuse_env(CLI, &["up","--preset=alpha"],
        &[("CURATOR_CONFIG", &bad.root.join("alt.json"))], 2, "invalid_knob_value")?;
    bad.refuse_env(CLI, &["up","--preset=alpha"],
        &[("CURATOR_CONFIG", &bad.config())], 2, "invalid_knob_value")?;
    for selector in ["HALIGWARD_CONFIG", "HALIGWARD_SYSTEM_CONFIG", "ARCHON_SYSTEM_CONFIG", "CURATOR_SYSTEM_CONFIG"] {
        let f = Fixture::pair()?;
        let mut env_cfg = f.host_config();
        replace(&mut env_cfg, "providers", json!({"session_host":{"executable":f.host(),"env":{selector:"/tmp/other.json"}}}))?;
        write_json(&f.config(), &env_cfg)?;
        f.refuse(CLI, &["up","--preset=alpha"], 2, "invalid_knob_value")?;
    }
    let f = Fixture::pair()?;
    let fresh = ["up","--preset=alpha","--fresh","--json"];
    f.refuse(CLI, &["up","--preset","unknown"], 3, "evidence_unavailable")?;
    fs::remove_file(f.dir("seat-a").join("launch.json"))?;
    write_json(&f.home.join(".archon/sanctuary/sessions/seat-a/launch.json"), &headless("seat-a"))?;
    f.refuse(CLI, &fresh, 3, "evidence_unavailable")?;
    f.launch("seat-a", &headless("gamma"))?;
    f.refuse(CLI, &fresh, 4, "invalid_knob_value")?;
    let mut second = headless("seat-a");
    replace(&mut second, "harness", json!(Harness::ClaudeCode.canonical()))?;
    f.launch("seat-a", &second)?;
    f.refuse(CLI, &fresh, 4, "harness_disabled")?;
    let mut second = headless("seat-a");
    replace(&mut second, "environment", json!("missing"))?;
    f.launch("seat-a", &second)?;
    f.refuse(CLI, &fresh, 3, "evidence_unavailable")?;
    f.launch("seat-a", &json!({"version":"launch-spec/v1","seat":"seat-a","harness":HARNESS.canonical()}))?;
    f.refuse(CLI, &fresh, 3, "evidence_unavailable")?;
    let mut second = headless("seat-a");
    replace(&mut second, "cwd", json!("/"))?;
    f.launch("seat-a", &second)?;
    f.refuse(CLI, &fresh, 4, "path_escape_refused")?;
    let mut second = headless("seat-a");
    replace(&mut second, "attachments", json!([{"slot":"alpha","required":true}]))?;
    f.launch("seat-a", &second)?;
    let log = f.dir("seat-a").join("startup.log");
    let warn = f.refuse(CLI, &["up","--preset=alpha","--dry-run"], 3, "evidence_unavailable")?;
    assert!(warn.contains("[WARN]"));
    assert!(!log.exists());
    let warn = f.refuse(CLI, &fresh, 3, "evidence_unavailable")?;
    assert!(warn.contains("[WARN]") && warn.contains("slot_unbound"));
    assert_eq!(fs::metadata(&log)?.permissions().mode() & 0o777, 0o600);
    assert_eq!(read_json(&log)?.get("seat"), Some(&json!("seat-a")));
    f.no_launch()?;

    // A valid current profile and a writable workspace make a premature trust
    // commit observable. Missing or non-executable providers may never reach it.
    let f = Fixture::pair()?;
    let managed = f.managed()?;
    let workspace = f.root.join("workspace");
    directory(&workspace)?;
    let mut cfg = f.host_config();
    replace(&mut cfg, "environments", json!({"current_profile":"core-team"}))?;
    write_json(&f.config(), &cfg)?;
    f.launch("seat-b", &json!({"version":"launch-spec/v1","seat":"seat-b",
        "harness":HARNESS.canonical(),"mode":"interactive","cwd":workspace}))?;
    let untrusted = format!("[projects.\"{}\"]\ntrust_level = \"untrusted\"\n",workspace.display());
    write(&managed, &untrusted)?;
    fs::set_permissions(&managed, fs::Permissions::from_mode(0o600))?;
    f.refuse(CLI, &fresh, 4, "path_escape_refused")?;
    assert_eq!(fs::read_to_string(&managed)?, untrusted);
    fs::remove_file(&managed)?;
    fs::set_permissions(f.host(), fs::Permissions::from_mode(0o641))?;
    f.refuse(CLI, &fresh, 3, "provider_not_found")?;
    fs::remove_file(f.host())?;
    f.refuse(CLI, &fresh, 3, "provider_not_found")?;
    assert!(!managed.exists());
    f.no_launch()?;
    script(&f.host(), HOST)?;

    // Have the last attachment probe change one byte of an otherwise valid
    // document. Both preimages must be checked after the final probe.
    let probe = f.root.join("probe");
    replace(&mut cfg, "attachments", json!({"alpha":{"executable":probe}}))?;
    f.launch("seat-a", &second)?;
    for target in [f.config(), f.dir("seat-b").join("launch.json")] {
        write_json(&f.config(), &cfg)?;
        let original = fs::read(&target)?;
        script(&probe, r#"
parent=$(dirname "$0")
cat > "$parent/probe.input"
printf ' ' >> "$(cat "$parent/change")"
printf '%s\n' '{"protocol":"attachment-provider/v1","provider":"alpha","status":"ok"}'
"#)?;
        write(&f.root.join("change"), target.to_str().context("path")?)?;
        f.refuse(CLI, &fresh, 3, "config_preimage_changed")?;
        assert_eq!(read_json(&f.root.join("probe.input"))?.get("op"), Some(&json!("check")));
        assert!(!managed.exists());
        f.no_launch()?;
        fs::write(&target, original)?;
    }
    f.launch("seat-a", &headless("seat-a"))?;
    f.success(CLI, &["up","--preset","alpha","--dry-run","--json"])?;
    assert!(!managed.exists());
    f.success(CLI, &["up","--preset","alpha","--json"])?;
    let trusted = fs::read_to_string(&managed)?;
    assert!(trusted.contains("trusted") && trusted.contains(workspace.to_str().context("workspace")?));

    // An earlier dispatch may change the next seat or the machine snapshot.
    for effect in [r#"printf ' ' >> "$HOME/.curator/config.json""#,
                   r#"printf ' ' >> "$4/sessions/seat-a/launch.json""#,
                   r#"rm "$4/sessions/seat-a/launch.json""#] {
        let f = Fixture::pair()?;
        f.effect("seat-b", effect)?;
        f.refuse(CLI, &fresh, 3, "config_preimage_changed")?;
        assert_eq!(f.calls()?, "seat-b\n");
        assert_eq!(fs::read(f.runtime("seat-a"))?, b"old-seat-a");
    }
    // In a three-seat preset, dispatch 1 mutating seat 3's launch must abort before seat 2 runs.
    let f = Fixture::pair()?;
    f.launch("gamma", &headless("gamma"))?;
    write(&f.runtime("gamma"), b"old-gamma")?;
    let mut three_cfg = f.host_config();
    replace(&mut three_cfg, "presets", json!({"alpha":{"seats":["seat-b","seat-a","gamma"]}}))?;
    write_json(&f.config(), &three_cfg)?;
    f.effect("seat-b", r#"printf ' ' >> "$4/sessions/gamma/launch.json""#)?;
    f.refuse(CLI, &fresh, 3, "config_preimage_changed")?;
    assert_eq!(f.calls()?, "seat-b\n");
    assert_eq!(fs::read(f.runtime("seat-a"))?, b"old-seat-a");
    assert_eq!(fs::read(f.runtime("gamma"))?, b"old-gamma");
    Ok(())
}

#[test]
fn hw_preset_006_ordered_launch_rollback_and_aggregation() -> Result<()> {
    let up = ["up","--preset","alpha","--json"];
    let fresh = ["up","--preset=alpha","--fresh","--json"];
    let f = Fixture::pair()?;
    let mut spec = headless("seat-b");
    replace(&mut spec, "attachments", json!([{"slot":"alpha"}]))?;
    f.launch("seat-b", &spec)?;
    f.respond("seat-b", 0, &json!({"seats":[{"seat":"seat-b","action":"dry_run"}]}))?;
    let dry = f.success(CLI, &["up","--preset=alpha","--fresh","--dry-run","--json"])?;
    assert_eq!(dry.get("dry_run"), Some(&json!(true)));
    assert_eq!(dry.get("preset"), Some(&json!("alpha")));
    assert_eq!(seat_names(&dry)?, ["seat-b","seat-a"]);
    assert_eq!(f.calls()?, "seat-b\nseat-a\n");
    for name in ["seat-b","seat-a"] {
        assert_eq!(fs::read_to_string(f.runtime(name))?, format!("old-{name}"));
        let argv = fs::read_to_string(f.root.join(format!("{name}.argv")))?;
        assert_eq!(argv, format!("up\n{name}\n--home\n{}\n--json\n--fresh\n--restart\n--dry-run\n", f.active().display()));
        assert_eq!(fs::read_to_string(f.root.join(format!("{name}.home")))?.trim(), f.home.to_str().context("home")?);
        let input = read_json(&f.root.join(format!("{name}.input")))?;
        assert_eq!(input.get("fresh"), Some(&json!(true)));
        assert_eq!(input.get("launch_specs").and_then(Value::as_array).map(Vec::len), Some(1));
        assert_eq!(input.pointer("/launch_specs/0/seat"), Some(&json!(name)));
        assert_eq!(input.pointer("/launch_specs/0/resume"), Some(&json!("new")));
        assert_eq!(input.get("startup_attachments").is_some(), name == "seat-b");
        assert!(!f.dir(name).join("startup.log").exists());
    }
    assert!(dry.pointer("/startup_attachments/seat-b/overall_status").is_some());
    f.respond("seat-b", 0, &json!({"ok":true,"seats":[{"seat":"seat-b","status":"already_running"}]}))?;
    let retry = f.success(CLI, &up)?;
    assert_eq!(retry.pointer("/seats/0/status"), Some(&json!("already_running")));
    assert_eq!(retry.pointer("/seats/1/action"), Some(&json!("started")));
    assert_eq!(f.calls()?, "seat-b\nseat-a\nseat-b\nseat-a\n");
    assert_eq!(read_json(&f.root.join("seat-a.input"))?, json!({"launch_specs":[headless("seat-a")]}));
    let dry_human = f.run(CLI, &["up","--preset=alpha","--dry-run"])?;
    assert!(dry_human.status.success());
    let dry_text = String::from_utf8(dry_human.stdout)?;
    assert!(dry_text.starts_with("Preset: alpha (2 seats, dry-run)\nSEAT"));
    assert!(dry_text.contains("seat-b") && dry_text.contains("already_running") && !dry_text.contains("seats:["));

    for (exit, action, code) in [(1,"started","daemon_start_failed"), (0,"restarted","daemon_start_failed"),
                                  (1,"restarted","daemon_start_failed"), (1,"error","headless_plan_not_found")] {
        let f = Fixture::pair()?;
        let row = json!({"seat":"seat-b","ok":false,"action":action,"code":code,
            "quarantine_skipped":{"reason":"unavailable"}});
        f.respond("seat-b", exit, &json!({"ok":false,"seats":[row],"exit_code":0,"attached":"seat-b","quick_validate":7}))?;
        f.effect("seat-b", r#"test -f "$4/sessions/seat-a/runtime.json""#)?;
        let out = f.run(CLI, &fresh)?;
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let reply: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(reply.get("ok"), Some(&json!(false)));
        assert_eq!(reply.pointer("/seats/0"), Some(&row));
        assert_eq!(seat_names(&reply)?, ["seat-b","seat-a"]);
        assert!(String::from_utf8(out.stderr)?.contains("[WARN]"));
        assert_eq!(f.calls()?, "seat-b\nseat-a\n");
        assert!(!f.root.join("present").exists());
        assert!(!f.runtime("seat-a").exists());
        if code == "headless_plan_not_found" {
            assert_eq!(fs::read(f.runtime("seat-b"))?, b"old-seat-b");
            assert_eq!(fs::metadata(f.runtime("seat-b"))?.permissions().mode() & 0o777, 0o600);
        } else {
            assert!(!f.runtime("seat-b").exists());
        }
    }

    // A single-seat provider cannot set local attach or skill-check status, and exit-1 domain failures propagate.
    let f = Fixture::pair()?;
    f.respond("seat-b", 0, &json!({"ok":true,"attached":true,"exit_code":0,"quick_validate":7,
        "seats":[{"seat":"seat-b","ok":false}]}))?;
    let out = f.run(CLI, &["up","seat-b","--json"])?;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(serde_json::from_slice::<Value>(&out.stdout)?.get("ok"), Some(&json!(false)));
    f.respond("seat-b", 1, &json!({"ok":false,"seats":[{"seat":"seat-b","action":"started","ok":false,"code":"daemon_start_failed"}]}))?;
    let out = f.run(CLI, &["up","seat-b","--json"])?;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(serde_json::from_slice::<Value>(&out.stdout)?.get("ok"), Some(&json!(false)));
    // Boundary: exit-1 domain failure (<= 1 MiB raw) whose normalized reply crosses 1 MiB compacts cleanly.
    f.respond("seat-b", 1, &json!({"seats":[{"seat":"seat-b","action":"error","extra":"x".repeat(1_048_515)}]}))?;
    let out = f.run(CLI, &["up","seat-b","--json"])?;
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let compacted: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(compacted.get("ok"), Some(&json!(false)));
    assert_eq!(compacted.get("truncated"), Some(&json!(true)));
    assert_eq!(compacted.pointer("/seats/0/action"), Some(&json!("error")));
    assert!(compacted.pointer("/seats/0/extra").is_none());
    assert!(String::from_utf8(out.stderr)?.contains("[WARN]"));
    f.respond("seat-b", 0, &json!({"ok":true,"attached":true,"exit_code":8,
        "seats":[{"seat":"seat-b","ok":true}]}))?;
    f.success(CLI, &["up","seat-b","--json"])?;

    for reply in [
        json!(null), json!([]), json!({"ok":true}), json!({"seats":[]}),
        json!({"seats":[{"seat":"seat-a","ok":true}]}),
        json!({"seats":[{"seat":"seat-b","ok":true},{"seat":"seat-a","ok":true}]}),
        json!({"seats":[{"seat":"seat-b"}]}), json!({"seats":[{"seat":"seat-b","ok":"true"}]}),
        json!({"seats":[{"seat":"seat-b","ok":true,"action":0}]}),
        json!({"seats":[{"seat":"seat-b","ok":true,"status":false}]}),
        json!({"seats":[{"seat":"seat-b","ok":true,"action":"error"}]}),
        json!({"seats":[{"seat":"seat-b","status":"started","action":"error"}]}),
        json!({"seats":[{"seat":"seat-b","action":"unknown"}]}),
        json!({"ok":false,"seats":[{"seat":"seat-b","ok":true}]}),
    ] {
        let f = Fixture::pair()?;
        f.respond("seat-b", 0, &reply)?;
        f.refuse(CLI, &fresh, 3, "provider_invalid_response")?;
        assert_eq!(f.calls()?, "seat-b\n");
        assert_eq!(fs::read(f.runtime("seat-b"))?, b"old-seat-b");
        assert_eq!(fs::read(f.runtime("seat-a"))?, b"old-seat-a");
    }
    for (exit, body, code) in [
        (0,"{","provider_invalid_response"),
        (0,r#"{"seats":[{"seat":"seat-b","ok":false,"ok":true}]}"#,"provider_invalid_response"),
        (1,"","provider_exec_failed"),
        (1,r#"{"seats":[{"seat":"seat-b","action":"error","ok":true}]}"#,"provider_invalid_response"),
        (1,r#"{"seats":[{"seat":"seat-b","ok":false},{"seat":"seat-a","ok":false}]}"#,"provider_invalid_response"),
        (1,r#"{"seats":[{"seat":"seat-b","ok":true}]}"#,"provider_invalid_response"),
        (1,r#"{"seats":[{"seat":"seat-a","ok":false}]}"#,"provider_invalid_response"),
        (2,r#"{"seats":[{"seat":"seat-b","ok":false}]}"#,"provider_exec_failed"),
    ] {
        let f = Fixture::pair()?;
        f.respond("seat-b", exit, &Value::Null)?;
        write(&f.root.join("seat-b.reply"), body)?;
        f.refuse(CLI, &fresh, 3, code)?;
        assert_eq!(f.calls()?, "seat-b\n");
        assert_eq!(fs::read(f.runtime("seat-b"))?, b"old-seat-b");
        assert_eq!(fs::metadata(f.runtime("seat-b"))?.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(f.runtime("seat-a"))?, b"old-seat-a");
    }
    // Failure in the middle must neither roll back a completed seat nor touch the next one.
    let f = Fixture::pair()?;
    f.launch("gamma", &headless("gamma"))?;
    write(&f.runtime("gamma"), b"old-gamma")?;
    let mut cfg = f.host_config();
    replace(&mut cfg, "presets", json!({"alpha":{"seats":["seat-b","seat-a","gamma"]}}))?;
    write_json(&f.config(), &cfg)?;
    f.respond("seat-a", 9, &Value::Null)?;
    f.refuse(CLI, &fresh, 3, "provider_exec_failed")?;
    assert_eq!(f.calls()?, "seat-b\nseat-a\n");
    assert!(!f.runtime("seat-b").exists());
    assert_eq!(fs::read(f.runtime("seat-a"))?, b"old-seat-a");
    assert_eq!(fs::read(f.runtime("gamma"))?, b"old-gamma");
    for refusal in [false, true] {
        let f = Fixture::pair()?;
        f.effect("seat-b", r#"printf newer > "$4/sessions/seat-b/runtime.json""#)?;
        if refusal {
            f.respond("seat-b", 1, &json!({"seats":[{"seat":"seat-b","action":"error","code":"headless_plan_not_found"}]}))?;
            let out = f.run(CLI, &fresh)?;
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(f.calls()?, "seat-b\nseat-a\n");
        } else {
            f.respond("seat-b", 9, &Value::Null)?;
            f.refuse(CLI, &fresh, 3, "provider_exec_failed")?;
            assert_eq!(f.calls()?, "seat-b\n");
        }
        assert_eq!(fs::read(f.runtime("seat-b"))?, b"newer");
    }
    let f = Fixture::pair()?;
    f.effect("seat-b", r#"chmod 0777 "$4/sessions/seat-b"; exit 9"#)?;
    assert!(f.refuse(CLI, &fresh, 3, "provider_exec_failed")?.contains("runtime_restore_failed"));
    let f = Fixture::pair()?;
    f.effect("seat-b", "sleep 6")?;
    f.refuse(CLI, &fresh, 3, "provider_timeout")?;
    assert_eq!(fs::read(f.runtime("seat-b"))?, b"old-seat-b");
    assert_eq!(f.calls()?, "seat-b\n");
    let f = Fixture::pair()?;
    write(&f.root.join("seat-b.reply"), vec![b' '; json_ccj::MAX_JSON_BYTES+1])?;
    f.refuse(CLI, &fresh, 3, "provider_response_overflow")?;
    assert_eq!(fs::read(f.runtime("seat-b"))?, b"old-seat-b");
    assert_eq!(f.calls()?, "seat-b\n");

    // Neither a symlink nor a second hard link is eligible for staging.
    for hard in [true,false] {
        let f = Fixture::pair()?;
        let path = f.runtime("seat-b");
        let other = f.root.join("other");
        fs::rename(&path, &other)?;
        if hard { fs::hard_link(&other, &path)?; } else { symlink(&other, &path)?; }
        f.refuse(CLI, &fresh, 4, "path_escape_refused")?;
        f.no_launch()?;
        assert_eq!(fs::read(other)?, b"old-seat-b");
    }

    for field in ["extra","error"] {
        let f = Fixture::pair()?;
        f.launch("seat-b", &spec)?;
        for name in ["seat-b","seat-a"] {
            f.respond(name, 0, &json!({"seats":[{"seat":name,"status":"started",(field):"x".repeat(550_000)}]}))?;
        }
        let out = f.run(CLI, &up)?;
        assert!(out.status.success(), "{field}: {out:?}");
        assert!(String::from_utf8(out.stderr)?.contains("[WARN]"));
        let compact: Value = serde_json::from_slice(&out.stdout)?;
        assert!(json_ccj::canonical(&compact).is_ok(), "compacted {field} must stay <= 1 MiB");
        assert_eq!(compact.get("truncated"), Some(&json!(true)));
        assert_eq!(compact.pointer("/seats/0/ok"), Some(&json!(true)));
        assert_eq!(seat_names(&compact)?, ["seat-b","seat-a"]);
        if field == "extra" {
            assert!(compact.pointer("/seats/0/extra").is_none());
            let summary = compact.pointer("/startup_attachments/seat-b").and_then(Value::as_object).context("summary")?;
            assert_eq!(summary.len(), 1);
            assert!(summary.contains_key("overall_status"));
        } else {
            assert!(compact.pointer("/seats/0/error").and_then(Value::as_str).is_some_and(|s| s.len() <= 512));
        }
        assert_eq!(f.calls()?, "seat-b\nseat-a\n");
    }
    Ok(())
}

#[test]
fn hw_preset_007_amended_gate4_ceilings() -> Result<()> {
    let c = loc::Ceilings::SPEC;
    assert_eq!((c.total,c.tests,c.grand_total,c.core,c.shell,c.lean),
               (27_350,18_150,45_500,7_490,11_750,5_200));
    let root = Ctx::discover().workspace_root;
    let checks = loc::gate(&root, c);
    for id in ["loc-core","loc-shell","loc-lean","loc-total","loc-tests","loc-grand-total","strip-boundary","core-purity"] {
        assert!(checks.iter().any(|(name,_)| name == id), "missing {id}");
    }
    for (name, result) in checks {
        assert!(result.is_ok(), "{name} {result:?}");
    }
    Ok(())
}
