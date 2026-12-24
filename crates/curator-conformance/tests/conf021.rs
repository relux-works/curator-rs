//! `CONF-021` (`SPEC-030` rev6, `HW-SVC-001..007`): host services registry, exclusive
//! `seat_services` bindings, safe args, descriptor-anchored trust & process-group isolation,
//! explicit `service start|stop|status`, idempotent `up`, and symmetric `down` seat-stop.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, bail};
use curator_conformance::{Ctx, loc};
use curator_shell::config_store::{address_path, merged};
use curator_wire::{
    WireError, config::{MachineConfig, SystemConfig},
    ident::{SeatName, ServiceName},
    knob::{KnobAddress, parse_knob_path, parse_knob_string, parse_knob_value, render_knob_path},
    providers_wire::{MAX_SERVICE_ENTRY_BYTES, SeatServiceBinding, ServiceEntry, decode_service_entry, validate_service_extra_args},
};
use serde_json::{Value, json};
use std::{
    fs, os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::{Path, PathBuf}, process::{Command, Output}, thread, time::Duration,
};

const CLI: &str = "curator";
const CFG: &str = "curator-configurator";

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
fn base(ver: u16) -> Value { json!({"schema_version": ver, "projects": {}, "skills_root": "skills", "runtimes": {"codex_cli": {"enabled": true}}}) }

struct Fixture { _tmp: tempfile::TempDir, root: PathBuf, home: PathBuf }
impl Fixture {
    fn new() -> Result<Self> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        let home = root.join("operator");
        mkdir700(&home)?;
        mkdir700(&root.join("ambient"))?;
        Ok(Self { _tmp: tmp, root, home })
    }
    fn state(&self) -> PathBuf { self.home.join(".curator") }
    fn config(&self) -> PathBuf { self.state().join("config.json") }
    fn active(&self) -> PathBuf { self.state().join("host") }
    fn seat_dir(&self, s: &str) -> PathBuf { self.active().join("sessions").join(s) }
    fn launch(&self, seat: &str, backend: Option<&str>) -> Result<()> {
        let mut spec = json!({"version": "launch-spec/v1", "seat": seat, "harness": "codex_cli", "mode": if backend.is_some() { "interactive" } else { "headless" }});
        if let Some(b) = backend { spec.as_object_mut().context("obj")?.insert("backend".into(), json!(b)); }
        write_json(&self.seat_dir(seat).join("launch.json"), &spec)
    }
    fn install_profile(&self, name: &str) -> Result<()> {
        let h = "a".repeat(64);
        let m = json!({"version": 4, "hash_version": 2, "mode": "managed-home", "surfaces": {}, "passthrough": [], "seeds": [],
            "profile": {"name": name, "root": "alpha", "kind": "local", "lock_sha256": h},
            "members": [{"name": "alpha", "version": "1.0.0", "state_sha256": h, "weight": 0, "overlay": false}],
            "precedence": {"winner": "higher-weight", "placement": "winner-last"}});
        write_json(&self.state().join("environments").join(name).join("codex_cli/.agent-environment.json"), &m)
    }
    fn run_env(&self, bin: &str, args: &[&str], env: &[(&str, &str)]) -> Result<Output> {
        let mut cmd = Command::new(binary(bin)?);
        cmd.current_dir(&self.root).env_clear()
            .env("PATH", std::env::join_paths([self.root.as_path(), Path::new("/usr/bin"), Path::new("/bin")])?)
            .env("HOME", self.root.join("ambient")).arg("--home").arg(&self.home).args(args);
        for (k, v) in env { cmd.env(k, v); }
        Ok(cmd.output()?)
    }
    fn run(&self, bin: &str, args: &[&str]) -> Result<Output> { self.run_env(bin, args, &[]) }
    fn ok_json(&self, bin: &str, args: &[&str]) -> Result<Value> {
        let out = self.run(bin, args)?;
        assert!(out.status.success(), "{bin} {args:?} => status={:?} out={} err={}", out.status, String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        Ok(serde_json::from_slice(&out.stdout)?)
    }
    fn refuse(&self, bin: &str, args: &[&str], code: &str) -> Result<String> {
        let out = self.run(bin, args)?;
        assert!(!out.status.success(), "expected refusal for {bin} {args:?}, got success: {}", String::from_utf8_lossy(&out.stdout));
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        let v: Value = serde_json::from_str(err.lines().last().context("err line")?)?;
        assert_eq!(v.pointer("/error/code").and_then(Value::as_str), Some(code), "err={err}");
        Ok(err)
    }
}

fn svc_json(exe: &Path, allow: bool) -> Value {
    json!({"executable": exe.to_string_lossy(), "start_args": ["start"], "stop_args": ["stop"], "status_args": ["status"], "allow_extra_args": allow})
}

#[test]
fn hw_svc_001_schema_locks_dotted_seats_and_confirm() -> Result<()> {
    assert!(ServiceName::parse("local_llm-1").is_ok());
    for bad in ["", "1svc", "Bad", "a.b", "a/b", &"a".repeat(33)] { assert!(ServiceName::parse(bad).is_err(), "{bad}"); }
    let f = Fixture::new()?;
    let exe = f.root.join("svc.sh");
    script(&exe, "exit 0")?;

    // Pairwise-distinct args, timeout bounds, path-independent 16 KiB boundary (`enabled:null`), reachable-only prefix validation.
    let mut dup_args: ServiceEntry = serde_json::from_value(svc_json(&exe, false))?;
    dup_args.stop_args = dup_args.start_args.clone();
    assert_eq!(dup_args.validate(), Err(WireError::InvalidKnobValue));
    let mut big: ServiceEntry = serde_json::from_value(svc_json(&exe, false))?;
    big.start_args = (0..32).map(|_| "x".repeat(256)).collect();
    big.stop_args = (0..32).map(|_| "y".repeat(256)).collect();
    big.status_args = (0..32).map(|_| "z".repeat(256)).collect();
    assert!(serde_json::to_vec(&big)?.len() > MAX_SERVICE_ENTRY_BYTES);
    assert_eq!(big.validate(), Err(WireError::InvalidKnobValue));

    // Path-independent 16 KiB boundary, explicit null rejection, and zero timeout -> InvalidKnobValue.
    let mut padded = json!({"executable": "/usr/local/bin/svc", "start_args": (0..32).map(|_| "a".repeat(240)).collect::<Vec<_>>(), "stop_args": (0..32).map(|_| "b".repeat(240)).collect::<Vec<_>>(), "status_args": ["status"], "allow_extra_args": false});
    let base_len = curator_wire::json_ccj::canonical(&padded)?.len();
    let rem = MAX_SERVICE_ENTRY_BYTES - base_len;
    let mut sargs = vec!["status".to_owned()];
    let mut left = rem - 6;
    while left > 250 { sargs.push("s".repeat(240)); left -= 243; }
    if left > 4 { sargs.push("s".repeat(left - 3)); }
    padded.as_object_mut().context("o")?.insert("status_args".into(), json!(sargs));
    let exact = curator_wire::json_ccj::canonical(&padded)?.len();
    assert!((MAX_SERVICE_ENTRY_BYTES - 12..=MAX_SERVICE_ENTRY_BYTES).contains(&exact), "exact={exact}");
    assert!(decode_service_entry(&padded).is_ok());
    padded.as_object_mut().context("o")?.insert("enabled".into(), json!(true));
    assert!(curator_wire::json_ccj::canonical(&padded)?.len() > MAX_SERVICE_ENTRY_BYTES);
    assert_eq!(decode_service_entry(&padded), Err(WireError::InvalidKnobValue));
    let mut null_to = svc_json(&exe, false);
    null_to.as_object_mut().context("o")?.insert("start_timeout_seconds".into(), Value::Null);
    assert_eq!(decode_service_entry(&null_to), Err(WireError::InvalidKnobValue));
    let mut zero_to = svc_json(&exe, false);
    zero_to.as_object_mut().context("o")?.insert("start_timeout_seconds".into(), json!(0));
    assert_eq!(decode_service_entry(&zero_to), Err(WireError::InvalidKnobValue));

    // Reachable-only argv prefix validation across all 6 ordered pairs; unreachable flag suffix allowed!
    for (sa, stp, sts) in [
        (vec!["ctl", "start"], vec!["ctl", "stop"], vec!["ctl"]),
        (vec!["ctl", "go"], vec!["ctl"], vec!["check"]),
        (vec!["run"], vec!["ctl"], vec!["ctl", "go"]),
        (vec!["ctl"], vec!["ctl", "go"], vec!["check"]),
        (vec!["ctl"], vec!["halt"], vec!["ctl", "go"]),
    ] {
        let clash = json!({"executable": "/usr/local/bin/svc", "start_args": sa, "stop_args": stp, "status_args": sts, "allow_extra_args": true});
        assert_eq!(decode_service_entry(&clash), Err(WireError::InvalidKnobValue));
    }
    let safe_flag = json!({"executable": "/usr/local/bin/svc", "start_args": ["ctl", "--start"], "stop_args": ["ctl", "--stop"], "status_args": ["ctl"], "allow_extra_args": true});
    assert!(decode_service_entry(&safe_flag).is_ok(), "unreachable flag suffix must be allowed");

    // Direct SeatServiceBinding DTO rejects positional arrays, unrefined names, null fields, and unsafe args.
    for bad_bind in [
        json!(["llm", [], false]), json!({"name": "../BAD"}), json!({"name": "llm", "stop_on_down": null}),
        json!({"name": "llm", "args": ["--flag"]}),
    ] {
        assert!(serde_json::from_value::<SeatServiceBinding>(bad_bind.clone()).is_err(), "{bad_bind}");
    }
    let mut pos_cfg = base(12);
    pos_cfg.as_object_mut().context("o")?.insert("seat_services".into(), json!({"team.one": [["llm", [], false]]}));
    assert_eq!(MachineConfig::parse(&serde_json::to_vec(&pos_cfg)?).err(), Some(WireError::InvalidKnobValue));
    assert!(parse_knob_value(&parse_knob_string("seat_services.team.one")?, json!([["llm", [], false]])).is_err());

    // Static 1:1 exclusive `stop_on_down: true` invariant enforced in MachineConfig, merged, bind, and set_env!
    let mut bad_excl = base(12);
    bad_excl.as_object_mut().context("o")?.insert("seat_services".into(), json!({"seat-a": [{"name": "llm", "stop_on_down": true}], "seat-b": [{"name": "llm", "stop_on_down": false}]}));
    assert_eq!(MachineConfig::parse(&serde_json::to_vec(&bad_excl)?).err(), Some(WireError::InvalidKnobValue));
    let mut shared_ok = base(12);
    shared_ok.as_object_mut().context("o")?.insert("seat_services".into(), json!({"seat-a": [{"name": "llm", "stop_on_down": false}], "seat-b": [{"name": "llm", "stop_on_down": false}]}));
    assert!(MachineConfig::parse(&serde_json::to_vec(&shared_ok)?).is_ok());

    // Schema v11 / v13 refused.
    let mut v11 = base(11);
    v11.as_object_mut().context("o")?.insert("services".into(), json!({"llm": svc_json(&exe, false)}));
    assert_eq!(MachineConfig::parse(&serde_json::to_vec(&v11)?).err(), Some(WireError::UnsupportedSchemaVersion));
    let mut v13 = base(13);
    v13.as_object_mut().context("o")?.insert("services".into(), json!({"llm": svc_json(&exe, false)}));
    assert_eq!(MachineConfig::parse(&serde_json::to_vec(&v13)?).err(), Some(WireError::UnsupportedSchemaVersion));

    // Dotted seat `team.one` parsed as ONE validated SeatName segment across knob & locks.
    let addr = parse_knob_string("seat_services.team.one")?;
    assert_eq!(addr, KnobAddress::SeatServices { seat: SeatName::parse("team.one")? });
    assert_eq!(render_knob_path(&addr), vec!["seat_services", "team.one"]);
    assert_eq!(address_path(&addr), vec!["seat_services", "team.one"]);
    assert_eq!(parse_knob_path(&["seat_services".into(), "team.one".into()])?, addr);

    // System lock enforcement + cross-layer static exclusivity check.
    let mut sys = base(12);
    sys.as_object_mut().context("o")?.insert("locked".into(), json!(["services.llm", "seat_services.team.one"]));
    sys.as_object_mut().context("o")?.insert("services".into(), json!({"llm": svc_json(&exe, true)}));
    sys.as_object_mut().context("o")?.insert("seat_services".into(), json!({"team.one": [{"name": "llm", "args": ["m1"], "stop_on_down": true}]}));
    SystemConfig::parse(&serde_json::to_vec(&sys)?)?;
    let mut usr = base(12);
    usr.as_object_mut().context("o")?.insert("seat_services".into(), json!({"team.one": [{"name": "llm", "args": ["m2"], "stop_on_down": false}]}));
    let eff = merged(&usr, &sys, &["services.llm".into(), "seat_services.team.one".into()])?;
    assert_eq!(eff.raw().pointer("/seat_services/team.one/0/args/0"), Some(&json!("m1")));
    let mut usr_conflict = base(12);
    usr_conflict.as_object_mut().context("o")?.insert("seat_services".into(), json!({"seat-two": [{"name": "llm", "stop_on_down": false}]}));
    assert!(merged(&usr_conflict, &sys, &[]).is_err(), "user+system combined stop_on_down:true conflict must fail");

    // Confirmation parity + CLI bind exclusivity refusal with clear operator hint + zero catalog.toml writes.
    write_json(&f.config(), &base(11))?;
    let exe_s = exe.to_string_lossy().into_owned();
    f.ok_json(CLI, &["service", "set", "llm", "--executable", &exe_s, "--start-arg", "start", "--stop-arg", "stop", "--status-arg", "status", "--allow-extra-args", "--json"])?;
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(f.config())?)?.get("schema_version"), Some(&json!(12)));
    f.ok_json(CLI, &["service", "bind", "team.one", "llm", "--arg", "m1", "--json"])?;
    let excl_err = f.refuse(CLI, &["service", "bind", "seat-b", "llm", "--arg", "m1", "--no-stop-on-down", "--json"], "invalid_knob_value")?;
    assert!(excl_err.contains("curator service stop llm"), "excl_err={excl_err}");
    f.refuse(CFG, &["--json", "m", "set_env(knob=\"seat_services.seat-b\", value=[{\"name\":\"llm\",\"stop_on_down\":false}])"], "invalid_knob_value")?;
    f.refuse(CLI, &["service", "set", "llm", "--enabled", "false", "--json"], "confirmation_required")?;
    f.refuse(CLI, &["service", "unset", "llm", "--json"], "confirmation_required")?;
    f.refuse(CLI, &["service", "unbind", "team.one", "llm", "--json"], "confirmation_required")?;
    f.refuse(CFG, &["m", &format!("set_env(knob=\"services.llm\", value={{\"executable\":\"{exe_s}\",\"start_args\":[\"start\"],\"stop_args\":[\"stop\"],\"status_args\":[\"status\"],\"enabled\":false}})")], "confirmation_required")?;
    f.ok_json(CLI, &["service", "set", "llm", "--enabled", "false", "--confirm", "--json"])?;
    // Updating OR re-enabling a previously disabled service requires --confirm across ALL mutation paths!
    f.refuse(CLI, &["service", "set", "llm", "--start-timeout", "20", "--json"], "confirmation_required")?;
    f.refuse(CLI, &["service", "set", "llm", "--enabled", "true", "--start-timeout", "20", "--json"], "confirmation_required")?;
    f.refuse(CFG, &["m", &format!("set_service(name=\"llm\", entry={{\"executable\":\"{exe_s}\",\"start_args\":[\"start\"],\"stop_args\":[\"stop\"],\"status_args\":[\"status\"]}})")], "confirmation_required")?;
    f.refuse(CFG, &["m", &format!("set_env(knob=\"services.llm\", value={{\"executable\":\"{exe_s}\",\"start_args\":[\"start\"],\"stop_args\":[\"stop\"],\"status_args\":[\"status\"]}})")], "confirmation_required")?;
    f.ok_json(CLI, &["service", "set", "llm", "--start-timeout", "20", "--confirm", "--json"])?;
    // Nonempty binding args for an unregistered service fail closed with `evidence_unavailable`.
    f.refuse(CLI, &["service", "bind", "seat-a", "missing", "--arg", "m1", "--json"], "evidence_unavailable")?;
    f.refuse(CFG, &["--json", "m", "set_env(knob=\"seat_services.seat-a\", value=[{\"name\":\"missing\",\"args\":[\"m1\"]}])"], "evidence_unavailable")?;
    f.ok_json(CLI, &["service", "unbind", "team.one", "llm", "--confirm", "--json"])?;
    f.ok_json(CLI, &["service", "unset", "llm", "--confirm", "--json"])?;
    assert!(!f.state().join("catalog.toml").exists(), "service mutations must never touch catalog.toml");
    Ok(())
}

#[test]
fn hw_svc_002_safe_args_and_clean_env() -> Result<()> {
    assert!(validate_service_extra_args(&["ok".into()], false).is_err());
    assert!(validate_service_extra_args(&["swift-qwen4-mlx".into(), "v1.2_ok".into()], true).is_ok());
    for bad in ["", "-flag", "--flag", "@resp", "/abs", "a..b", "a b", "a\x07b", &"a".repeat(65)] {
        assert!(validate_service_extra_args(&[bad.into()], true).is_err(), "{bad:?}");
    }
    let f = Fixture::new()?;
    let dump = f.root.join("env.out");
    let exe = f.root.join("envsvc.sh");
    script(&exe, &format!("printf 'HOME=%s|CWD=%s|SEC=%s|ARGS=%s\\n' \"$HOME\" \"$(pwd)\" \"${{AMBIENT_SECRET:-}}\" \"$*\" > '{}'", dump.display()))?;
    write_json(&f.config(), &base(12))?;
    let exe_s = exe.to_string_lossy().into_owned();
    f.ok_json(CLI, &["service", "set", "envsvc", "--executable", &exe_s, "--start-arg", "start", "--stop-arg", "stop", "--status-arg", "status", "--json"])?;
    f.refuse(CLI, &["service", "bind", "seat-a", "envsvc", "--arg", "m1", "--json"], "invalid_knob_value")?;
    f.refuse(CFG, &["--json", "m", "set_env(knob=\"seat_services.seat-a\", value=[{\"name\":\"envsvc\",\"args\":[\"m1\"]}])"], "invalid_knob_value")?;
    f.refuse(CLI, &["service", "status", "envsvc", "m1", "--json"], "invalid_knob_value")?;
    f.ok_json(CLI, &["service", "set", "envsvc", "--allow-extra-args", "--json"])?;
    f.refuse(CLI, &["service", "status", "envsvc", "--", "--evil", "--json"], "invalid_knob_value")?;
    let out = f.run_env(CLI, &["service", "status", "envsvc", "m1", "--json"], &[("AMBIENT_SECRET", "topsecret")])?;
    assert!(out.status.success(), "{out:?}");
    let got = fs::read_to_string(&dump)?;
    assert!(got.contains(&format!("HOME={}|CWD={}|SEC=|ARGS=status m1", f.home.display(), f.home.display())), "got={got}");
    Ok(())
}

#[test]
fn hw_svc_003_trust_and_process_group_runner() -> Result<()> {
    let f = Fixture::new()?;
    let pid_file = f.root.join("daemon.pid");
    let leak_pid = f.root.join("leak.pid");
    let exe = f.root.join("daemon.sh");
    // `start` sleeps 0.98s so exit + 50ms post-exit drain crosses the 1s running deadline while detached child keeps stdout open!
    script(&exe, &format!(
        "case \"$1\" in\n\
         start) sleep 5 & echo $! > '{}'; exit 0 ;;\n\
         failstart) sleep 5 & echo $! > '{}'; exit 1 ;;\n\
         status) sleep 5 & echo $! > '{}'; exit 0 ;;\n\
         stop) [ -f '{}' ] && kill $(cat '{}') 2>/dev/null || true; rm -f '{}'; exit 0 ;;\n\
         esac",
        pid_file.display(), leak_pid.display(), leak_pid.display(), pid_file.display(), pid_file.display(), pid_file.display()
    ))?;
    write_json(&f.config(), &base(12))?;
    let exe_s = exe.to_string_lossy().into_owned();
    f.ok_json(CLI, &["service", "set", "d", "--executable", &exe_s, "--start-arg", "start", "--stop-arg", "stop", "--status-arg", "status", "--start-timeout", "1", "--json"])?;
    // Untrusted 0660 config refused.
    fs::set_permissions(f.config(), fs::Permissions::from_mode(0o660))?;
    f.refuse(CLI, &["service", "status", "d", "--json"], "policy_path_untrusted")?;
    fs::set_permissions(f.config(), fs::Permissions::from_mode(0o600))?;
    // Untrusted 0777 operator --home AND intermediate symlinked ancestor in --home refused!
    let bad_home = f.root.join("world_home");
    mkdir700(&bad_home)?;
    fs::set_permissions(&bad_home, fs::Permissions::from_mode(0o777))?;
    let out_bh = Command::new(binary(CLI)?).env_clear().env("PATH", "/usr/bin:/bin")
        .args(["--home"]).arg(&bad_home).args(["--config"]).arg(f.config()).args(["service", "status", "d", "--json"]).output()?;
    assert!(!out_bh.status.success());
    assert!(String::from_utf8_lossy(&out_bh.stderr).contains("policy_path_untrusted"));
    let real_parent = f.root.join("real_parent");
    let real_leaf = real_parent.join("leaf_home");
    mkdir700(&real_leaf)?;
    let sym_parent = f.root.join("sym_parent");
    symlink(&real_parent, &sym_parent)?;
    let out_sym = Command::new(binary(CLI)?).env_clear().env("PATH", "/usr/bin:/bin")
        .args(["--home"]).arg(sym_parent.join("leaf_home")).args(["--config"]).arg(f.config())
        .args(["service", "status", "d", "--json"]).output()?;
    assert!(!out_sym.status.success());
    assert!(String::from_utf8_lossy(&out_sym.stderr).contains("policy_path_untrusted"), "{}", String::from_utf8_lossy(&out_sym.stderr));
    // Existing 0777 .curator dir refused by status (even with external --config!), start, and stop BEFORE chmod or lock creation!
    let ext_cfg = f.root.join("ext_status.json");
    fs::copy(f.config(), &ext_cfg)?;
    fs::set_permissions(&ext_cfg, fs::Permissions::from_mode(0o600))?;
    fs::set_permissions(f.state(), fs::Permissions::from_mode(0o777))?;
    f.refuse(CLI, &["--config", &ext_cfg.to_string_lossy(), "service", "status", "d", "--json"], "policy_path_untrusted")?;
    for act in ["start", "stop"] {
        f.refuse(CLI, &["service", act, "d", "--json"], "policy_path_untrusted")?;
        assert_eq!(fs::metadata(f.state())?.permissions().mode() & 0o777, 0o777, "must not chmod .curator");
        assert!(!f.state().join(".service-lifecycle.lock").exists(), "must not create lock in untrusted .curator");
    }
    fs::set_permissions(f.state(), fs::Permissions::from_mode(0o700))?;
    // Symlink executable, owner 0601 (POSIX owner permission-class precedence!), and hardened 0775 refused.
    let link = f.root.join("link.sh");
    symlink(&exe, &link)?;
    f.ok_json(CLI, &["service", "set", "l", "--executable", &link.to_string_lossy(), "--start-arg", "start", "--stop-arg", "stop", "--status-arg", "status", "--json"])?;
    f.refuse(CLI, &["service", "status", "l", "--json"], "path_escape_refused")?;
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o601))?;
    f.refuse(CLI, &["service", "status", "d", "--json"], "invalid_provider_executable")?;
    f.ok_json(CLI, &["--json", "m", "set_top(key=\"security_posture\", value=\"hardened\")"])?;
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o775))?;
    f.refuse(CLI, &["service", "status", "d", "--json"], "policy_path_untrusted")?;
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o700))?;
    // `status` reaps leaked background sleeper immediately (`killpg`).
    let st = f.ok_json(CLI, &["service", "status", "d", "--json"])?;
    assert_eq!(st.get("running"), Some(&json!(true)));
    let leaked: i32 = fs::read_to_string(&leak_pid)?.trim().parse()?;
    thread::sleep(Duration::from_millis(80));
    assert!(!Command::new("kill").args(["-0", &leaked.to_string()]).status()?.success(), "status leaked child {leaked}");
    // Detached `start` daemon survives deadline-edge post-exit drain AND `service stop` stops it; failing `start` reaps leaked child!
    let up = f.ok_json(CLI, &["service", "start", "d", "--json"])?;
    assert_eq!(up.get("action"), Some(&json!("started")));
    let dpid: i32 = fs::read_to_string(&pid_file)?.trim().parse()?;
    assert!(Command::new("kill").args(["-0", &dpid.to_string()]).status()?.success(), "detached daemon died on deadline-edge drain");
    f.ok_json(CLI, &["service", "stop", "d", "--json"])?;
    thread::sleep(Duration::from_millis(80));
    assert!(!Command::new("kill").args(["-0", &dpid.to_string()]).status()?.success(), "service stop must stop daemon");
    // Deterministic zero-deadlock file-barrier deadline-edge 50ms drain test: run via signed `/bin/sh -c`
    // (avoiding macOS XProtect first-run delay on newly written scripts!), spawn detached sleeper FIRST,
    // poll in 5ms steps until 220ms before the 250ms deadline, then exit cleanly so 50ms drain crosses 250ms!
    let edge_pid = f.root.join("edge.pid");
    let edge_ready = f.root.join("edge.ready");
    let edge_go = f.root.join("edge.go");
    let mut edge_cmd = Command::new("/bin/sh");
    edge_cmd.args(["-c", &format!("sleep 5 & echo $! > '{}'; echo 1 > '{}'; while [ ! -f '{}' ]; do :; done; exit 0", edge_pid.display(), edge_ready.display(), edge_go.display())]);
    let t0 = std::time::Instant::now();
    let (r_clone, g_clone) = (edge_ready.clone(), edge_go.clone());
    let releaser = thread::spawn(move || {
        while (!r_clone.exists() || t0.elapsed() < Duration::from_millis(220)) && t0.elapsed() < Duration::from_millis(230) {
            thread::sleep(Duration::from_millis(5));
        }
        let _ = fs::write(&g_clone, b"1");
    });
    let (est, _, _) = curator_shell::providers::run_bounded_service(edge_cmd, Duration::from_millis(250), 65_536, false)?;
    let _ = releaser.join();
    assert!(est.success() && t0.elapsed() >= Duration::from_millis(250), "50ms drain must survive past running deadline");
    let epid: i32 = fs::read_to_string(&edge_pid)?.trim().parse()?;
    assert!(Command::new("kill").args(["-0", &epid.to_string()]).status()?.success(), "detached child must survive deadline-edge drain");
    let _ = Command::new("kill").args(["-9", &epid.to_string()]).status();
    let _ = fs::remove_file(&leak_pid);
    f.ok_json(CLI, &["service", "set", "d", "--start-arg", "failstart", "--json"])?;
    assert!(!f.run(CLI, &["service", "start", "d", "--json"])?.status.success());
    let fpid: i32 = fs::read_to_string(&leak_pid)?.trim().parse()?;
    thread::sleep(Duration::from_millis(80));
    assert!(!Command::new("kill").args(["-0", &fpid.to_string()]).status()?.success(), "failed start leaked child {fpid}");
    // Mixed-stream overflow (40 KiB stdout + 40 KiB stderr = 80 KiB > 64 KiB cap) fails closed and kills group!
    let mix_pid = f.root.join("mix.pid");
    let mix_sh = f.root.join("mix.sh");
    script(&mix_sh, &format!("sleep 5 & echo $! > '{}'; head -c 40960 /dev/zero | tr '\\0' 'a'; head -c 40960 /dev/zero | tr '\\0' 'b' >&2; exit 0", mix_pid.display()))?;
    let mix_err = curator_shell::providers::run_bounded_service(Command::new(&mix_sh), Duration::from_secs(5), 65_536, false)
        .expect_err("80 KiB combined stdout+stderr must overflow 64 KiB cap");
    assert_eq!(mix_err.code(), "provider_response_overflow");
    let mpid: i32 = fs::read_to_string(&mix_pid)?.trim().parse()?;
    thread::sleep(Duration::from_millis(80));
    assert!(!Command::new("kill").args(["-0", &mpid.to_string()]).status()?.success(), "mixed overflow leaked child {mpid}");
    Ok(())
}

#[test]
fn hw_svc_004_cli_configurator_and_status_parity() -> Result<()> {
    let f = Fixture::new()?;
    let exe = f.root.join("status.sh");
    let flag_file = f.root.join("running.flag");
    script(&exe, &format!(
        "case \"$1\" in\n\
         start) echo \"$*\" > '{}'; printf 'started %s' \"$*\"; exit 0 ;;\n\
         stop) rm -f '{}'; printf 'stopped'; exit 0 ;;\n\
         status) printf '\\033[31mREADY\\033[0m %s\\n' \"$*\"; printf 'err\\007line' >&2; [ \"${{2:-ok}}\" = \"down\" ] && exit 3; [ -f '{}' ] && exit 0 || exit 3 ;;\n\
         esac",
        flag_file.display(), flag_file.display(), flag_file.display()
    ))?;
    // Shared service help works across BOTH binaries and subcommands WITHOUT loading config (even with corrupt config)!
    write_file(&f.config(), b"{corrupt")?;
    for (bin, args) in [
        (CLI, vec!["service", "--help"]),
        (CLI, vec!["service", "help"]),
        (CLI, vec!["service", "set", "--allow-extra-args", "--help"]),
        (CFG, vec!["service", "--help"]),
        (CFG, vec!["service", "help"]),
        (CFG, vec!["service", "set", "--help"]),
    ] {
        let out = f.run(bin, &args)?;
        assert!(out.status.success(), "{bin} {args:?}: {out:?}");
        let s = String::from_utf8(out.stdout)?;
        assert!(s.contains("start NAME") && s.contains("stop NAME") && s.contains("does not accept --dry-run"), "{s}");
    }
    let gh = String::from_utf8(f.run(CLI, &["--help"])?.stdout)?;
    assert!(gh.lines().any(|l| l.contains("service <start NAME") && !l.contains("--dry-run")), "global help: {gh}");
    let dh = String::from_utf8(f.run(CLI, &["down", "--help"])?.stdout)?;
    assert!(dh.contains("curator service stop") && !dh.contains("claimed"), "down help: {dh}");
    write_json(&f.config(), &base(12))?;
    let exe_s = exe.to_string_lossy().into_owned();
    // Value-aware help scanner: service named `help` and `--status-arg --help` are NOT hijacked in either binary!
    for bin in [CFG, CLI] {
        f.ok_json(bin, &["service", "set", "help", "--executable", &exe_s, "--start-arg", "start", "--stop-arg", "stop", "--status-arg", "--help", "--json"])?;
        assert_eq!(f.ok_json(bin, &["service", "get", "help", "--json"])?.pointer("/status_args/0"), Some(&json!("--help")));
        f.ok_json(bin, &["service", "unset", "help", "--confirm", "--json"])?;
        assert_eq!(f.ok_json(bin, &["service", "list", "--json"])?, json!({}));
    }
    f.ok_json(CFG, &["service", "set", "api", "--executable", &exe_s, "--start-arg", "start", "--stop-arg", "stop", "--status-arg", "status", "--allow-extra-args", "--json"])?;
    f.ok_json(CFG, &["service", "bind", "seat-a", "api", "--arg", "ok", "--json"])?;
    assert_eq!(f.ok_json(CLI, &["service", "get", "api", "--json"])?, f.ok_json(CFG, &["service", "get", "api", "--json"])?);
    assert_eq!(f.ok_json(CLI, &["service", "list", "--json"])?, f.ok_json(CFG, &["q", "services()", "--json"])?);
    assert_eq!(f.ok_json(CFG, &["q", "seat_services(seat=\"seat-a\")", "--json"])?.pointer("/0/name"), Some(&json!("api")));
    assert_eq!(f.ok_json(CFG, &["q", "get_seat_services(seat=\"seat-a\")", "--json"])?.pointer("/0/name"), Some(&json!("api")));
    // `--dry-run` refused consistently in both flag positions for start/stop/status without executing!
    for sub in ["start", "stop", "status"] {
        f.refuse(CLI, &["--dry-run", "service", sub, "api", "--json"], "invalid_knob_value")?;
        f.refuse(CLI, &["service", sub, "api", "--dry-run", "--json"], "invalid_knob_value")?;
    }
    assert!(!flag_file.exists(), "dry-run refusal must not run service start");
    // Explicit start -> status (running:true) -> stop -> status (running:false).
    assert_eq!(f.ok_json(CLI, &["service", "start", "api", "ok", "--json"])?.get("action"), Some(&json!("started")));
    let st_ok = f.ok_json(CLI, &["service", "status", "api", "ok", "--json"])?;
    assert_eq!(st_ok.get("running"), Some(&json!(true)));
    let out_s = st_ok.get("stdout").and_then(Value::as_str).context("stdout")?;
    let err_s = st_ok.get("stderr").and_then(Value::as_str).context("stderr")?;
    assert!(!out_s.contains('\x1b') && !out_s.chars().any(char::is_control) && out_s.len() <= 512 && out_s.contains("READY"));
    assert!(!err_s.contains('\x07') && err_s.contains("errline"));
    assert_eq!(f.ok_json(CLI, &["service", "stop", "api", "--json"])?.get("action"), Some(&json!("stopped")));
    assert_eq!(f.ok_json(CLI, &["service", "status", "api", "ok", "--json"])?.get("running"), Some(&json!(false)));
    // Multi-byte UTF-8 status output truncated strictly <= 512 bytes with zero control chars.
    let utf8_exe = f.root.join("utf8.sh");
    script(&utf8_exe, "printf 'line1\\n'; i=0; while [ $i -lt 200 ]; do printf '\\360\\237\\224\\245'; i=$((i+1)); done")?;
    f.ok_json(CLI, &["service", "set", "utf8", "--executable", &utf8_exe.to_string_lossy(), "--start-arg", "a", "--stop-arg", "b", "--status-arg", "c", "--json"])?;
    let su = f.ok_json(CLI, &["service", "status", "utf8", "--json"])?;
    let su_out = su.get("stdout").and_then(Value::as_str).context("utf8 out")?;
    assert!(su_out.len() <= 512 && !su_out.chars().any(char::is_control), "len={}", su_out.len());
    f.ok_json(CFG, &["service", "set", "api", "--enabled", "false", "--confirm", "--json"])?;
    f.refuse(CLI, &["service", "status", "api", "--json"], "provider_disabled")?;
    f.refuse(CLI, &["service", "start", "api", "--json"], "provider_disabled")?;
    f.refuse(CLI, &["service", "stop", "api", "--json"], "provider_disabled")?;
    f.refuse(CLI, &["service", "status", "missing", "--json"], "evidence_unavailable")?;
    Ok(())
}

#[test]
fn hw_svc_005_up_ensure_and_dry_run() -> Result<()> {
    let f = Fixture::new()?;
    let svc_log = f.root.join("svc.log");
    let host_log = f.root.join("host.log");
    let mode_file = f.root.join("host.mode");
    let svc = f.root.join("svc.sh");
    let svc2 = f.root.join("svc2.sh");
    let host = f.root.join("host.sh");
    write_file(&mode_file, "ok")?;
    script(&svc, &format!("echo \"$*\" >> '{}'; exit 0", svc_log.display()))?;
    script(&svc2, &format!("echo \"svc2:$*\" >> '{}'; exit 1", svc_log.display()))?;
    script(&host, &format!(
        "echo \"$*\" >> '{}'\n\
         if [ \"$1\" = \"attach\" ]; then exit 0; fi\n\
         mode=$(cat '{}')\n\
         case \"$*\" in *--dry-run*) printf '{{\"ok\":true,\"seats\":[{{\"seat\":\"%s\",\"action\":\"dry_run\",\"ok\":true}}]}}' \"$2\"; exit 0 ;; esac\n\
         case \"$mode\" in\n\
           ok) printf '{{\"ok\":true,\"seats\":[{{\"seat\":\"%s\",\"status\":\"started\",\"ok\":true}}]}}' \"$2\" ;;\n\
           refuse:*) c=\"${{mode#refuse:}}\"; printf '{{\"ok\":false,\"seats\":[{{\"seat\":\"%s\",\"action\":\"error\",\"ok\":false,\"code\":\"%s\"}}]}}' \"$2\" \"$c\"; exit 1 ;;\n\
           badbin) printf '{{\"ok\":false,\"seats\":[{{\"seat\":\"%s\",\"action\":\"started\",\"ok\":false,\"code\":\"invalid_haligward_bin\"}}]}}' \"$2\"; exit 1 ;;\n\
           startfail_no_ok) printf '{{\"seats\":[{{\"seat\":\"%s\",\"action\":\"started\",\"code\":\"daemon_start_failed\"}}]}}' \"$2\"; exit 1 ;;\n\
           contradict_ok_code) printf '{{\"ok\":true,\"seats\":[{{\"seat\":\"%s\",\"action\":\"started\",\"ok\":true,\"code\":\"daemon_start_failed\"}}]}}' \"$2\"; exit 0 ;;\n\
           contradict_top_code) printf '{{\"ok\":true,\"code\":\"daemon_start_failed\",\"seats\":[{{\"seat\":\"%s\",\"action\":\"started\",\"ok\":true}}]}}' \"$2\"; exit 0 ;;\n\
           contradict_legacy) printf '{{\"ok\":true,\"seat\":\"wrong\",\"action\":\"error\"}}'; exit 0 ;;\n\
           wrong_seat) printf '{{\"ok\":true,\"seats\":[{{\"seat\":\"wrong-seat\",\"action\":\"started\",\"ok\":true}}]}}'; exit 0 ;;\n\
           notag) printf '{{\"ok\":true,\"seats\":[{{\"seat\":\"%s\",\"ok\":true}}]}}' \"$2\"; exit 0 ;;\n\
           fakedry) printf '{{\"ok\":true,\"dry_run\":true,\"seats\":[{{\"seat\":\"%s\",\"action\":\"already_running\",\"ok\":true}}]}}' \"$2\"; exit 0 ;;\n\
           bigerr) printf '{{\"ok\":false,\"seats\":[{{\"seat\":\"%s\",\"action\":\"error\",\"ok\":false,\"error\":\"' \"$2\"; head -c 1048460 /dev/zero | tr '\\0' 'x'; printf '\"}}]}}'; exit 1 ;;\n\
           bigcode) printf '{{\"ok\":false,\"code\":\"'; head -c 1048460 /dev/zero | tr '\\0' 'c'; printf '\",\"seats\":[{{\"seat\":\"%s\",\"action\":\"error\",\"ok\":false}}]}}' \"$2\"; exit 1 ;;\n\
           bigpreset) printf '{{\"ok\":true,\"preset\":\"'; head -c 1048480 /dev/zero | tr '\\0' 'p'; printf '\",\"seats\":[{{\"seat\":\"%s\",\"action\":\"started\",\"ok\":true}}]}}' \"$2\"; exit 0 ;;\n\
           bigattach) printf '{{\"ok\":true,\"extra\":\"'; head -c 1048470 /dev/zero | tr '\\0' 'a'; printf '\",\"seats\":[{{\"seat\":\"%s\",\"action\":\"started\",\"ok\":true}}]}}' \"$2\"; exit 0 ;;\n\
         esac",
        host_log.display(), mode_file.display()
    ))?;
    write_json(&f.config(), &base(12))?;
    f.install_profile("starter")?;
    f.ok_json(CLI, &["--json", "m", "use_profile(profile=\"starter\")"])?;
    f.launch("seat-a", None)?;
    f.launch("seat-b", None)?;
    f.launch("seat-free", None)?;
    f.ok_json(CLI, &["--json", "provider", "set", "session_host", "--executable", &host.to_string_lossy()])?;
    f.ok_json(CLI, &["service", "set", "llm", "--executable", &svc.to_string_lossy(), "--start-arg", "start", "--stop-arg", "stop", "--status-arg", "status", "--allow-extra-args", "--json"])?;
    f.ok_json(CLI, &["service", "set", "bad", "--executable", &svc2.to_string_lossy(), "--start-arg", "start", "--stop-arg", "stop", "--status-arg", "status", "--json"])?;
    // Shared bindings (`--no-stop-on-down`) allow multiple seats to reference `llm` cleanly!
    f.ok_json(CLI, &["service", "bind", "seat-a", "llm", "--arg", "m1", "--no-stop-on-down", "--json"])?;
    f.ok_json(CLI, &["service", "bind", "seat-b", "llm", "--arg", "m1", "--no-stop-on-down", "--json"])?;
    f.ok_json(CLI, &["preset", "set", "duo", "--seats", "seat-a,seat-b", "--json"])?;

    // Service-bound `up` refuses non-canonical `--config` selector fail-closed!
    let alt_cfg = f.root.join("alt.json");
    fs::copy(f.config(), &alt_cfg)?;
    fs::set_permissions(&alt_cfg, fs::Permissions::from_mode(0o600))?;
    f.refuse(CLI, &["--config", &alt_cfg.to_string_lossy(), "up", "seat-a", "--json"], "policy_path_untrusted")?;

    // `up --dry-run`: zero service subprocesses, zero lock, preserves session_host --dry-run.
    let dry = f.ok_json(CLI, &["up", "seat-a", "--dry-run", "--json"])?;
    assert_eq!(dry.pointer("/services/0/action"), Some(&json!("would_ensure")));
    assert!(!svc_log.exists(), "up --dry-run must execute zero service subprocesses");
    assert!(!f.state().join(".service-lifecycle.lock").exists(), "up --dry-run must not create lock");
    assert!(fs::read_to_string(&host_log)?.contains("--dry-run"));
    // Service-free `up --all --dry-run` works cleanly even when host ignores stdin completely (tolerant host path).
    f.ok_json(CLI, &["up", "--all", "--dry-run", "--json"])?;

    // Interactive launch with empty `environment: ""` normalizes to implicit `current_profile` (`starter`)!
    write_json(&f.seat_dir("seat-empty-env").join("launch.json"), &json!({"version": "launch-spec/v1", "seat": "seat-empty-env", "harness": "codex_cli", "mode": "interactive", "environment": ""}))?;
    f.ok_json(CLI, &["service", "bind", "seat-empty-env", "llm", "--arg", "m1", "--no-stop-on-down", "--json"])?;
    f.ok_json(CLI, &["up", "seat-empty-env", "--dry-run", "--json"])?;
    f.ok_json(CLI, &["service", "unbind", "seat-empty-env", "--confirm", "--json"])?;
    let _ = fs::remove_dir_all(f.seat_dir("seat-empty-env"));

    // Batch dedup: `up --preset duo` starts `llm` ONCE for 2 seats; zero claim files ever created!
    let up = f.ok_json(CLI, &["up", "--preset", "duo", "--json"])?;
    assert_eq!(up.pointer("/services/0/action"), Some(&json!("ensured")));
    assert_eq!(fs::read_to_string(&svc_log)?.lines().count(), 1, "expected 1 deduped start");
    assert!(!f.state().join("service-claims").exists(), "Option 2-Exclusive must not create service-claims/");

    // Conflicting args in one `up` batch refused before invoking start.
    f.ok_json(CLI, &["service", "bind", "seat-a", "llm", "--arg", "m2", "--no-stop-on-down", "--json"])?;
    let prev_lines = fs::read_to_string(&svc_log)?.lines().count();
    f.refuse(CLI, &["up", "--preset", "duo", "--json"], "invalid_knob_value")?;
    assert_eq!(fs::read_to_string(&svc_log)?.lines().count(), prev_lines);
    f.ok_json(CLI, &["service", "bind", "seat-a", "llm", "--arg", "m1", "--no-stop-on-down", "--json"])?;

    // `--fresh` restores runtime.json across ALL 9 established pre-launch refusal codes!
    for code in [
        "invalid_seat_launch_spec", "seat_launch_spec_not_found", "invalid_interactive_backend",
        "invalid_seat_name", "headless_plan_not_found", "invalid_request",
        "invalid_haligward_bin", "up_lock_failed", "up_in_progress",
    ] {
        write_file(&f.seat_dir("seat-a").join("runtime.json"), b"old-rt")?;
        fs::set_permissions(f.seat_dir("seat-a").join("runtime.json"), fs::Permissions::from_mode(0o600))?;
        write_file(&mode_file, format!("refuse:{code}"))?;
        let out = f.run(CLI, &["up", "seat-a", "--fresh", "--json"])?;
        assert_eq!(out.status.code(), Some(1), "code={code}");
        assert_eq!(fs::read(f.seat_dir("seat-a").join("runtime.json"))?, b"old-rt", "code={code} must restore runtime.json");
    }
    write_file(&f.seat_dir("seat-a").join("runtime.json"), b"old-rt")?;
    fs::set_permissions(f.seat_dir("seat-a").join("runtime.json"), fs::Permissions::from_mode(0o600))?;
    write_file(&mode_file, "badbin")?;
    assert_eq!(f.run(CLI, &["up", "seat-a", "--fresh", "--json"])?.status.code(), Some(1));
    assert_eq!(fs::read(f.seat_dir("seat-a").join("runtime.json"))?, b"old-rt");
    let _ = fs::remove_file(f.seat_dir("seat-a").join("runtime.json"));

    // Contradictory exit-0 envelopes rejected fail-closed on BOTH service-bearing AND service-free paths!
    for bad_m in ["notag", "fakedry", "contradict_ok_code", "contradict_top_code"] {
        write_file(&mode_file, bad_m)?;
        f.refuse(CLI, &["up", "seat-a", "--json"], "provider_invalid_response")?;
    }
    for bad_free in ["wrong_seat", "contradict_ok_code", "contradict_top_code", "contradict_legacy"] {
        write_file(&mode_file, bad_free)?;
        f.refuse(CLI, &["up", "seat-free", "--json"], "provider_invalid_response")?;
    }
    write_file(&mode_file, "startfail_no_ok")?;
    assert_eq!(f.run(CLI, &["up", "seat-a", "--json"])?.status.code(), Some(1));

    // Bounded <= 1 MiB envelopes across single-seat error, failed --attach, multi-seat preset aggregate, oversized top-level code/preset, AND success --attach wrapper!
    write_file(&mode_file, "bigerr")?;
    let be = f.run(CLI, &["up", "seat-a", "--json"])?;
    assert_eq!(be.status.code(), Some(1));
    let bev: Value = serde_json::from_slice(&be.stdout)?;
    assert!(curator_wire::json_ccj::canonical(&bev).is_ok() && bev.get("truncated") == Some(&json!(true)));
    assert!(bev.pointer("/seats/0/error").and_then(Value::as_str).is_some_and(|s| s.len() <= 512));
    let be_att = f.run(CLI, &["up", "seat-a", "--attach", "--json"])?;
    assert_eq!(be_att.status.code(), Some(1));
    let be_att_v: Value = serde_json::from_slice(&be_att.stdout)?;
    assert!(curator_wire::json_ccj::canonical(&be_att_v).is_ok() && be_att_v.get("truncated") == Some(&json!(true)), "failed --attach must stay <= 1 MiB");
    let be_duo = f.run(CLI, &["up", "--preset", "duo", "--json"])?;
    assert_eq!(be_duo.status.code(), Some(1));
    let be_duo_v: Value = serde_json::from_slice(&be_duo.stdout)?;
    assert!(curator_wire::json_ccj::canonical(&be_duo_v).is_ok() && be_duo_v.get("truncated") == Some(&json!(true)));
    write_file(&mode_file, "bigcode")?;
    let bc = f.run(CLI, &["up", "seat-a", "--json"])?;
    assert_eq!(bc.status.code(), Some(1));
    let bcv: Value = serde_json::from_slice(&bc.stdout)?;
    assert!(curator_wire::json_ccj::canonical(&bcv).is_ok() && bcv.get("truncated") == Some(&json!(true)));
    assert!(bcv.get("code").and_then(Value::as_str).is_some_and(|s| s.len() <= 512));
    write_file(&mode_file, "bigpreset")?;
    let bp = f.ok_json(CLI, &["up", "seat-a", "--json"])?;
    assert!(curator_wire::json_ccj::canonical(&bp).is_ok() && bp.get("truncated") == Some(&json!(true)));
    write_file(&mode_file, "bigattach")?;
    let ba = f.ok_json(CLI, &["up", "seat-a", "--attach", "--json"])?;
    assert!(curator_wire::json_ccj::canonical(&ba).is_ok() && ba.get("truncated") == Some(&json!(true)), "attach wrapper must stay <= 1 MiB");
    write_file(&mode_file, "ok")?;

    // Strict provider exiting 0 after reading only a prefix of large stdin while helper retains fd 0 MUST fail closed!
    let strict_sh = f.root.join("strict_short.sh");
    script(&strict_sh, "dd bs=1 count=16 >/dev/null 2>&1; (sleep 2 <&0 >/dev/null 2>&1) & exit 0")?;
    let big_in = vec![b'z'; 256 * 1024];
    let serr = curator_shell::providers::run_bounded(Command::new(&strict_sh), &big_in, Duration::from_secs(5), 65_536, true)
        .expect_err("incomplete stdin write on strict provider must fail closed");
    assert_eq!(serr.code(), "provider_exec_failed");

    // Explicit missing interactive profile on service-bearing seat fails before `start_args`.
    write_json(&f.seat_dir("seat-env").join("launch.json"), &json!({"version": "launch-spec/v1", "seat": "seat-env", "harness": "codex_cli", "mode": "interactive", "environment": "missing-prof"}))?;
    f.ok_json(CLI, &["service", "bind", "seat-env", "llm", "--arg", "m1", "--no-stop-on-down", "--json"])?;
    let svc_before = fs::read_to_string(&svc_log)?.lines().count();
    f.refuse(CLI, &["up", "seat-env", "--json"], "evidence_unavailable")?;
    assert_eq!(fs::read_to_string(&svc_log)?.lines().count(), svc_before);
    f.ok_json(CLI, &["service", "unbind", "seat-env", "--confirm", "--json"])?;
    let _ = fs::remove_dir_all(f.seat_dir("seat-env"));

    // Partial service start failure reports ensured + failed (with machine-readable code) without invoking session_host.
    f.ok_json(CLI, &["service", "bind", "seat-a", "bad", "--json"])?;
    let host_before = fs::read_to_string(&host_log)?.lines().count();
    let part = f.run(CLI, &["up", "seat-a", "--json"])?;
    assert_eq!(part.status.code(), Some(1));
    let pv: Value = serde_json::from_slice(&part.stdout)?;
    assert_eq!(pv.pointer("/services/0/action"), Some(&json!("ensured")));
    assert_eq!(pv.pointer("/services/1/action"), Some(&json!("failed")));
    assert_eq!(pv.pointer("/services/1/code"), Some(&json!("provider_exec_failed")));
    assert_eq!(fs::read_to_string(&host_log)?.lines().count(), host_before);
    f.ok_json(CLI, &["service", "unbind", "seat-a", "bad", "--confirm", "--json"])?;

    // Live `up --all` ALWAYS dispatches captured seats per-seat, and empty live `up --all` NEVER delegates to host!
    let _ = fs::remove_file(&host_log);
    f.ok_json(CLI, &["up", "--all", "--json"])?;
    assert!(!fs::read_to_string(&host_log)?.contains("up --all"));
    for s in ["seat-a", "seat-b", "seat-free"] { let _ = fs::remove_dir_all(f.seat_dir(s)); }
    let _ = fs::remove_file(&host_log);
    let empty_all = f.ok_json(CLI, &["up", "--all", "--json"])?;
    assert_eq!(empty_all.get("seats"), Some(&json!([])));
    assert!(!host_log.exists(), "empty live up --all must not invoke session_host");

    // Profile-free interactive `pi` seat with bound host service and NO `current_profile` in config:
    // both `environment` omitted and `environment: ""` succeed on `--dry-run` and live `up`, while
    // `canonicalize_trusted_workspace` still enforces workspace trust fail-closed before `start_args`.
    let pf = Fixture::new()?;
    let pf_ws = pf.root.join("ws");
    fs::create_dir_all(&pf_ws)?;
    let pf_svc_log = pf.root.join("pf_svc.log");
    let pf_svc = pf.root.join("pf_svc.sh");
    let pf_host = pf.root.join("pf_host.sh");
    script(&pf_svc, &format!("echo \"$*\" >> '{}'; exit 0", pf_svc_log.display()))?;
    script(&pf_host, "printf '{\"ok\":true,\"seats\":[{\"seat\":\"%s\",\"action\":\"started\",\"ok\":true}]}' \"$2\"; exit 0")?;
    write_json(&pf.config(), &json!({"schema_version": 12, "projects": {}, "skills_root": "skills", "runtimes": {"pi": {"enabled": true}}}))?;
    pf.ok_json(CLI, &["--json", "provider", "set", "session_host", "--executable", &pf_host.to_string_lossy()])?;
    pf.ok_json(CLI, &["service", "set", "llm", "--executable", &pf_svc.to_string_lossy(), "--start-arg", "start", "--stop-arg", "stop", "--status-arg", "status", "--allow-extra-args", "--json"])?;
    for (seat, empty_env) in [("seat-pi", false), ("seat-pi-empty", true)] {
        let mut spec = json!({"version": "launch-spec/v1", "seat": seat, "harness": "pi", "mode": "interactive", "cwd": pf_ws.to_string_lossy()});
        if empty_env { spec.as_object_mut().context("obj")?.insert("environment".into(), json!("")); }
        write_json(&pf.seat_dir(seat).join("launch.json"), &spec)?;
        pf.ok_json(CLI, &["service", "bind", seat, "llm", "--arg", "m1", "--no-stop-on-down", "--json"])?;
        let before = fs::read_to_string(&pf_svc_log).unwrap_or_default().lines().count();
        let d = pf.ok_json(CLI, &["up", seat, "--dry-run", "--json"])?;
        assert_eq!(d.pointer("/services/0/action"), Some(&json!("would_ensure")));
        assert_eq!(fs::read_to_string(&pf_svc_log).unwrap_or_default().lines().count(), before);
        let u = pf.ok_json(CLI, &["up", seat, "--json"])?;
        assert_eq!(u.pointer("/services/0/action"), Some(&json!("ensured")));
        let log = fs::read_to_string(&pf_svc_log)?;
        assert_eq!(log.lines().count(), before + 1);
        assert_eq!(log.lines().last(), Some("start m1"));
    }
    // Negative control: untrusted workspace (`cwd` pointing at operator home) still fails before `start_args`.
    write_json(&pf.seat_dir("seat-pi-badws").join("launch.json"), &json!({"version": "launch-spec/v1", "seat": "seat-pi-badws", "harness": "pi", "mode": "interactive", "cwd": pf.home.to_string_lossy()}))?;
    pf.ok_json(CLI, &["service", "bind", "seat-pi-badws", "llm", "--arg", "m1", "--no-stop-on-down", "--json"])?;
    let before = fs::read_to_string(&pf_svc_log)?.lines().count();
    let bad = pf.run(CLI, &["up", "seat-pi-badws", "--json"])?;
    assert!(!bad.status.success(), "untrusted cwd on profile-free service-bound seat must fail closed");
    assert_eq!(fs::read_to_string(&pf_svc_log)?.lines().count(), before);
    Ok(())
}

#[test]
fn hw_svc_006_down_exclusive_and_truth_table() -> Result<()> {
    let f = Fixture::new()?;
    let svc_log = f.root.join("svc.log");
    let host_log = f.root.join("host.log");
    let stop_mode = f.root.join("stop.mode");
    let svc = f.root.join("svc.sh");
    let host = f.root.join("host.sh");
    let mock_host_pid = f.root.join("mock_host.pid");
    write_file(&stop_mode, "ok")?;
    let seat_a_dir = f.seat_dir("seat-a");
    script(&svc, &format!("echo \"$*\" >> '{}'; exit 0", svc_log.display()))?;
    script(&host, &format!(
        "echo \"$*\" >> '{}'\n\
         cmd=\"$1\"; seat=\"$5\"\n\
         if [ \"$cmd\" = \"stop\" ]; then\n\
           sm=$(cat '{}')\n\
           case \"$sm\" in\n\
             ok) [ -f '{}' ] && kill $(cat '{}') 2>/dev/null || true; rm -f '{}'; printf '{{\"code\":\"ok\",\"state\":{{\"execution\":\"%s\",\"stop_requested\":true}},\"runner\":{{\"code\":\"stopped\"}}}}' \"$seat\"; exit 0 ;;\n\
             missing_state) printf '{{\"code\":\"ok\"}}'; exit 0 ;;\n\
             wrong_exec) printf '{{\"code\":\"ok\",\"state\":{{\"execution\":\"wrong-seat\"}}}}'; exit 0 ;;\n\
             stop_false) printf '{{\"code\":\"ok\",\"state\":{{\"execution\":\"%s\",\"stop_requested\":false}}}}' \"$seat\"; exit 0 ;;\n\
             runner_unknown) printf '{{\"code\":\"ok\",\"state\":{{\"execution\":\"%s\",\"stop_requested\":true}},\"runner\":{{\"code\":\"stop_unknown\"}}}}' \"$seat\"; exit 0 ;;\n\
             exec_fail) printf 'rpc broken\\n' >&2; exit 2 ;;\n\
             unavail) printf 'host_unavailable: socket absent\\n' >&2; exit 1 ;;\n\
             unavail_json) printf '{{\"code\":\"host_unavailable\"}}'; exit 1 ;;\n\
             unavail_ws) printf ' host_unavailable: padded\\n' >&2; exit 1 ;;\n\
           esac\n\
         fi",
        host_log.display(), stop_mode.display(), mock_host_pid.display(), mock_host_pid.display(), mock_host_pid.display()
    ))?;
    write_json(&f.config(), &base(12))?;
    f.install_profile("core-team")?;
    f.ok_json(CLI, &["--json", "m", "use_profile(profile=\"core-team\")"])?;
    f.launch("seat-a", Some("native"))?;
    f.launch("seat-b", None)?;
    f.ok_json(CLI, &["--json", "provider", "set", "session_host", "--executable", &host.to_string_lossy()])?;
    f.ok_json(CLI, &["service", "set", "llm", "--executable", &svc.to_string_lossy(), "--start-arg", "start", "--stop-arg", "stop", "--status-arg", "status", "--allow-extra-args", "--json"])?;
    f.ok_json(CLI, &["service", "set", "shared", "--executable", &svc.to_string_lossy(), "--start-arg", "start", "--stop-arg", "stop", "--status-arg", "status", "--json"])?;
    f.ok_json(CLI, &["service", "bind", "seat-a", "llm", "--arg", "m1", "--json"])?;
    f.ok_json(CLI, &["service", "bind", "seat-a", "shared", "--no-stop-on-down", "--json"])?;
    f.ok_json(CLI, &["service", "bind", "seat-b", "shared", "--no-stop-on-down", "--json"])?;
    f.ok_json(CLI, &["preset", "set", "p", "--seats", "seat-a,seat-b", "--json"])?;

    // Selector exclusivity & bare `down` refusal.
    f.refuse(CLI, &["down", "--json"], "invalid_knob_value")?;
    f.refuse(CLI, &["down", "seat-a", "--all", "--json"], "invalid_knob_value")?;
    f.refuse(CLI, &["down", "--preset", "p", "--all", "--json"], "invalid_knob_value")?;

    // `down --dry-run`: ZERO RPCs, ZERO lock, ZERO service subprocesses!
    let dr_idle = f.ok_json(CLI, &["down", "seat-a", "--dry-run", "--json"])?;
    assert_eq!(dr_idle.pointer("/seats/0/action"), Some(&json!("already_stopped")));
    assert_eq!(dr_idle.pointer("/services/0/action"), Some(&json!("manual_stop_required")));
    assert_eq!(dr_idle.pointer("/services/0/hint"), Some(&json!("curator service stop llm")));
    assert_eq!(dr_idle.pointer("/services/1/action"), Some(&json!("manual_stop_required")));
    let ga = curator_shell::fs_safe::acquire_lock_file(&seat_a_dir.join("host.lock"))?;
    let dr_live = f.ok_json(CLI, &["down", "seat-a", "--dry-run", "--json"])?;
    assert_eq!(dr_live.pointer("/seats/0/action"), Some(&json!("would_stop")));
    // Untrusted liveness evidence dominates `Live` AND `Stopped`!
    write_file(&seat_a_dir.join("up.lock"), b"")?;
    fs::set_permissions(seat_a_dir.join("up.lock"), fs::Permissions::from_mode(0o666))?;
    let dr_dom_out = f.run(CLI, &["down", "seat-a", "--dry-run", "--json"])?;
    assert_eq!(dr_dom_out.status.code(), Some(1));
    assert_eq!(serde_json::from_slice::<Value>(&dr_dom_out.stdout)?.pointer("/seats/0/action"), Some(&json!("would_stop_unknown")));
    drop(ga);
    let _ = fs::remove_file(seat_a_dir.join("host.lock"));
    let _ = fs::remove_file(seat_a_dir.join("up.lock"));
    write_file(&seat_a_dir.join("host.lock"), b"")?;
    fs::set_permissions(seat_a_dir.join("host.lock"), fs::Permissions::from_mode(0o666))?;
    let u1 = f.run(CLI, &["down", "seat-a", "--dry-run", "--json"])?;
    assert_eq!(u1.status.code(), Some(1));
    assert_eq!(serde_json::from_slice::<Value>(&u1.stdout)?.pointer("/seats/0/action"), Some(&json!("would_stop_unknown")));
    let _ = fs::remove_file(seat_a_dir.join("host.lock"));
    write_file(&seat_a_dir.join("up.lock"), b"")?;
    fs::set_permissions(seat_a_dir.join("up.lock"), fs::Permissions::from_mode(0o600))?;
    fs::hard_link(seat_a_dir.join("up.lock"), f.root.join("up.lock.alias"))?;
    let u2 = f.run(CLI, &["down", "seat-a", "--dry-run", "--json"])?;
    assert_eq!(u2.status.code(), Some(1));
    assert_eq!(serde_json::from_slice::<Value>(&u2.stdout)?.pointer("/seats/0/action"), Some(&json!("would_stop_unknown")));
    let _ = fs::remove_file(seat_a_dir.join("up.lock"));
    let _ = fs::remove_file(f.root.join("up.lock.alias"));
    // Untrusted `0666` `host.sock` classifies as Unknown (short /tmp path stays < SUN_LEN 104 bytes)!
    let short_tmp = tempfile::Builder::new().prefix("cs").tempdir_in("/tmp")?;
    let short_root = short_tmp.path().canonicalize()?;
    fs::set_permissions(&short_root, fs::Permissions::from_mode(0o700))?;
    let short_seat = short_root.join("sessions/seat-a");
    mkdir700(&short_seat)?;
    let bad_sock_path = short_seat.join("host.sock");
    let _sock_l = std::os::unix::net::UnixListener::bind(&bad_sock_path)?;
    fs::set_permissions(&bad_sock_path, fs::Permissions::from_mode(0o666))?;
    assert_eq!(curator_shell::services::probe_seat_live(&short_root, "seat-a"), curator_shell::services::SeatLiveness::Unknown);
    drop(_sock_l);
    assert!(!host_log.exists() && !svc_log.exists() && !f.state().join(".service-lifecycle.lock").exists());

    // Untrusted `0660` config refuses BEFORE first `session_host stop` RPC!
    fs::set_permissions(f.config(), fs::Permissions::from_mode(0o660))?;
    f.refuse(CLI, &["down", "seat-a", "--json"], "policy_path_untrusted")?;
    assert!(!host_log.exists());
    fs::set_permissions(f.config(), fs::Permissions::from_mode(0o600))?;

    // Live `down` on ALREADY-STOPPED seat (`host_unavailable:` on stderr) succeeds and NEVER invokes `stop_args`!
    write_file(&stop_mode, "unavail")?;
    let d_already = f.ok_json(CLI, &["down", "seat-a", "--json"])?;
    assert_eq!(d_already.pointer("/seats/0/action"), Some(&json!("already_stopped")));
    assert_eq!(d_already.pointer("/services/0/action"), Some(&json!("manual_stop_required")));
    assert_eq!(d_already.pointer("/services/0/hint"), Some(&json!("curator service stop llm")));
    assert!(!svc_log.exists());

    // Non-anchored `host_unavailable` & failing host RPC emit machine-readable `provider_exec_failed`!
    for bad_u in ["unavail_json", "unavail_ws", "exec_fail"] {
        write_file(&stop_mode, bad_u)?;
        let du = f.run(CLI, &["down", "seat-a", "--json"])?;
        assert_eq!(du.status.code(), Some(1), "{bad_u}");
        assert_eq!(serde_json::from_slice::<Value>(&du.stdout)?.pointer("/seats/0/code"), Some(&json!("provider_exec_failed")), "{bad_u}");
    }

    // Contradictory stop responses (`missing_state`, `wrong_exec`, `stop_requested:false`, `runner.code:"stop_unknown"`) fail closed with `provider_invalid_response`!
    for inv in ["missing_state", "wrong_exec", "stop_false", "runner_unknown"] {
        write_file(&stop_mode, inv)?;
        let di = f.run(CLI, &["down", "seat-a", "--json"])?;
        assert_eq!(di.status.code(), Some(1), "{inv}");
        assert_eq!(serde_json::from_slice::<Value>(&di.stdout)?.pointer("/seats/0/code"), Some(&json!("provider_invalid_response")), "{inv}");
        assert!(!svc_log.exists());
    }

    // `host_unavailable:` while `host.lock` is STILL held must fail closed!
    let ga2 = curator_shell::fs_safe::acquire_lock_file(&seat_a_dir.join("host.lock"))?;
    write_file(&stop_mode, "unavail")?;
    let d_busy = f.run(CLI, &["down", "seat-a", "--json"])?;
    assert_eq!(d_busy.status.code(), Some(1));
    assert_eq!(serde_json::from_slice::<Value>(&d_busy.stdout)?.pointer("/seats/0/code"), Some(&json!("evidence_unavailable")));
    drop(ga2);
    let _ = fs::remove_file(seat_a_dir.join("host.lock"));

    // Live seat with REAL held-to-free `host.lock` transition stops seat cleanly, reports `manual_stop_required` (ZERO automatic `stop_args`), and explicit `curator service stop` stops services!
    write_file(&stop_mode, "ok")?;
    let lock_ready = f.root.join("mock_host.ready");
    let mut mock_host = Command::new("python3").args(["-c", &format!(
        "import fcntl,os,time; fd=os.open('{}', os.O_CREAT|os.O_RDWR, 0o600); os.fchmod(fd, 0o600); fcntl.flock(fd, fcntl.LOCK_EX); open('{}','w').write('1'); time.sleep(10)",
        seat_a_dir.join("host.lock").display(), lock_ready.display()
    )]).spawn()?;
    write_file(&mock_host_pid, mock_host.id().to_string())?;
    for _ in 0..50 { if lock_ready.exists() { break; } thread::sleep(Duration::from_millis(20)); }
    assert_eq!(curator_shell::services::probe_seat_live(&f.active(), "seat-a"), curator_shell::services::SeatLiveness::Live);
    let d_live = f.run(CLI, &["down", "seat-a"])?;
    let _ = mock_host.kill();
    let _ = mock_host.wait();
    assert!(d_live.status.success(), "{d_live:?}");
    let human = String::from_utf8(d_live.stdout)?;
    assert!(human.contains("stopped") && human.contains("manual_stop_required") && human.contains("curator service stop llm"), "human={human}");
    assert!(!svc_log.exists(), "Option 2 down must NEVER invoke stop_args automatically");
    f.ok_json(CLI, &["service", "stop", "llm", "--json"])?;
    f.ok_json(CLI, &["service", "stop", "shared", "--json"])?;
    assert_eq!(fs::read_to_string(&svc_log)?.lines().count(), 2);
    Ok(())
}

#[test]
fn hw_svc_007_amended_gate4_ceilings() -> Result<()> {
    let c = loc::Ceilings::SPEC;
    assert_eq!((c.total, c.tests, c.grand_total, c.core, c.shell, c.lean), (27_150, 18_150, 45_300, 7_490, 11_650, 5_200));
    let root = Ctx::discover().workspace_root;
    for (name, result) in loc::gate(&root, c) { assert!(result.is_ok(), "{name}: {result:?}"); }
    Ok(())
}
