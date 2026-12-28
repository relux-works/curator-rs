//! `CONF-023` (`SPEC-032`, `HW-ONBOARD-001`..`HW-ONBOARD-007`): per-seat ACP multiplexer toggle,
//! closed `LaunchSpec.ui` validation & `--ui-theme` attach pass-through, `seat --help` repair,
//! explicit descriptor-bound `curator seat onboard`, truthful headless delivery, crash-recovery
//! fault injection, `curator up` non-mutation invariant, and Gate-4 ceilings.
#![forbid(unsafe_code)]
use anyhow::{Context, Result, bail};
use curator_conformance::{Ctx, loc};
use curator_core::CoreError;
use curator_shell::{
    ShellError,
    launch::{
        AdmittedSeatDir, HeadlessPlanState, inspect_headless_plan_at, posix_quote,
        publish_headless_plan_at, render_headless_plan,
    },
};
use curator_wire::{
    PluginsConfig, WireError, json_ccj,
    providers_wire::{
        LaunchSpec, MAX_LAUNCH_UI_BYTES, check_launch_ui_bytes, valid_ui_preset, validate_launch_ui,
    },
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{Arc, Barrier, mpsc},
    thread,
    time::{Duration, Instant},
};

const CLI: &str = "curator";
const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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
fn script(p: &Path, body: &str) -> Result<()> {
    write_file(p, format!("#!/bin/sh\nset -eu\n{body}\n"))?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
fn parse_json(bytes: &[u8]) -> Result<Value> { Ok(serde_json::from_slice(bytes)?) }
fn snap_tree(dir: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    fn walk(root: &Path, cur: &Path, out: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
        let mut entries: Vec<_> = fs::read_dir(cur)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let rel = p.strip_prefix(root)?.to_string_lossy().into_owned();
            if e.file_type()?.is_dir() { out.push((format!("{rel}/"), vec![])); walk(root, &p, out)?; }
            else { out.push((rel, fs::read(&p)?)); }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out)?;
    Ok(out)
}

struct Fixture { _tmp: tempfile::TempDir, root: PathBuf, home: PathBuf }
impl Fixture {
    fn new() -> Result<Self> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        let home = root.join("operator");
        mkdir700(&home)?;
        mkdir700(&home.join(".curator/host/sessions"))?;
        Ok(Self { _tmp: tmp, root, home })
    }
    fn state(&self) -> PathBuf { self.home.join(".curator") }
    fn config(&self) -> PathBuf { self.state().join("config.json") }
    fn seat_dir(&self, seat: &str) -> PathBuf { self.state().join("host/sessions").join(seat) }
    fn write_seat(&self, seat: &str, v: &Value) -> Result<PathBuf> {
        let dir = self.seat_dir(seat);
        mkdir700(&dir)?;
        write_json(&dir.join("launch.json"), v)?;
        Ok(dir)
    }
    fn run_raw(&self, args: &[&str], extra_env: &[(&str, &str)]) -> Result<Output> {
        let mut cmd = Command::new(binary(CLI)?);
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("TMPDIR", &self.root)
            .args(args);
        for (k, v) in extra_env { cmd.env(k, v); }
        Ok(cmd.output()?)
    }
    fn run(&self, args: &[&str], extra_env: &[(&str, &str)]) -> Result<Output> {
        let h = self.home.to_str().context("home")?;
        let mut full = vec!["--home", h];
        full.extend_from_slice(args);
        self.run_raw(&full, extra_env)
    }
    fn ok_json(&self, args: &[&str], extra_env: &[(&str, &str)]) -> Result<Value> {
        let out = self.run(args, extra_env)?;
        if !out.status.success() {
            bail!("cmd {:?} failed ({:?}): stdout={} stderr={}", args, out.status.code(),
                String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        }
        parse_json(&out.stdout)
    }
    fn seed_profile(&self, name: &str) -> Result<PathBuf> {
        let env_root = self.state().join("environments").join(name);
        let h = "a".repeat(64);
        let marker = json!({
            "version": 4, "hash_version": 2, "mode": "managed-home", "surfaces": {}, "passthrough": [], "seeds": [],
            "profile": {"name": name, "root": "alpha", "kind": "local", "lock_sha256": h},
            "members": [{"name": "alpha", "version": "1.0.0", "state_sha256": h, "weight": 0, "overlay": false}],
            "precedence": {"winner": "higher-weight", "placement": "winner-last"}
        });
        for harness in ["antigravity", "claude_code", "codex_cli", "kimi_code", "pi"] {
            write_json(&env_root.join(harness).join(".agent-environment.json"), &marker)?;
        }
        let agy_cfg = env_root.join("antigravity/config");
        mkdir700(&agy_cfg)?;
        write_file(&agy_cfg.join("GEMINI.md"), format!("# profile {name}\n"))?;
        mkdir700(&env_root.join("antigravity/antigravity-cli/bin"))?;
        write_file(&env_root.join("antigravity/antigravity-cli/bin/helper"), b"bin-data")?;
        Ok(env_root)
    }
    fn base_config(&self) -> Value {
        json!({
            "schema_version": 12,
            "projects": {},
            "skills_root": "skills",
            "security_posture": "permissive",
            "environments": {"current_profile": "starter"},
            "runtimes": {
                "antigravity": {"enabled": true},
                "claude_code": {"enabled": true},
                "codex_cli": {"enabled": true},
                "kimi_code": {"enabled": true},
                "pi": {"enabled": true}
            }
        })
    }
}

#[test]
fn hw_onboard_001_acp_backend_headless_and_plugin_custody() -> Result<()> {
    // Valid interactive ACP, native, tmux, omitted, and legacy headless exact canonical roundtrips.
    for raw in [
        json!({"version":"launch-spec/v1","seat":"s1","harness":"codex_cli","backend":"acp"}),
        json!({"version":"launch-spec/v1","seat":"s2","harness":"antigravity","backend":"native"}),
        json!({"version":"launch-spec/v1","seat":"s3","harness":"claude_code","backend":"tmux"}),
        json!({"version":"launch-spec/v1","seat":"s4","harness":"pi"}),
        json!({"version":"launch-spec/v1","seat":"s5","harness":"antigravity","mode":"headless"}),
    ] {
        let parsed = LaunchSpec::parse(&serde_json::to_vec(&raw)?)?;
        assert_eq!(json_ccj::canonical(&serde_json::to_value(&parsed)?)?, json_ccj::canonical(&raw)?);
    }
    // Headless + any non-empty backend MUST fail closed (`InvalidKnobValue`).
    for b in ["acp", "native", "tmux"] {
        let bad = json!({"version":"launch-spec/v1","seat":"h1","harness":"codex_cli","mode":"headless","backend":b});
        assert_eq!(LaunchSpec::parse(&serde_json::to_vec(&bad)?).err(), Some(WireError::InvalidKnobValue));
    }
    // Unknown backend refused.
    let bogus = json!({"version":"launch-spec/v1","seat":"s1","harness":"codex_cli","backend":"screen"});
    assert_eq!(LaunchSpec::parse(&serde_json::to_vec(&bogus)?).err(), Some(WireError::InvalidKnobValue));

    // Shared wire validation rejects registered plugin + acp or headless across EVERY reader!
    let cfg = json!({
        "schema_version": 12, "projects": {}, "skills_root": "skills",
        "runtimes": {"codex_cli": {"enabled": true}},
        "plugins": {"harnesses": {"ext-cli": {"binary": "/opt/ext-cli", "sha256": SHA_A}}}
    });
    let plugins = PluginsConfig::from_config_value(&cfg)?;
    let valid_plug = json!({"version":"launch-spec/v1","seat":"p-ok","harness":"ext-cli","backend":"native"});
    let parsed_plug = LaunchSpec::parse_with_plugins(&serde_json::to_vec(&valid_plug)?, &plugins)?;
    assert_eq!(json_ccj::canonical(&serde_json::to_value(&parsed_plug)?)?, json_ccj::canonical(&valid_plug)?);

    let plug_acp = json!({"version":"launch-spec/v1","seat":"p-acp","harness":"ext-cli","backend":"acp"});
    let plug_hl = json!({"version":"launch-spec/v1","seat":"p-hl","harness":"ext-cli","mode":"headless"});
    let plug_both = json!({"version":"launch-spec/v1","seat":"p-both","harness":"ext-cli","mode":"headless","backend":"acp"});
    assert_eq!(LaunchSpec::parse_with_plugins(&serde_json::to_vec(&plug_acp)?, &plugins).err(), Some(WireError::UnsupportedHarness));
    assert_eq!(LaunchSpec::parse_with_plugins(&serde_json::to_vec(&plug_hl)?, &plugins).err(), Some(WireError::UnsupportedHarness));
    // Precedence: headless+backend syntax rule fires before plugin mode/backend check!
    assert_eq!(LaunchSpec::parse_with_plugins(&serde_json::to_vec(&plug_both)?, &plugins).err(), Some(WireError::InvalidKnobValue));

    // Complete CLI reader matrix (`seat list`, `attachment resolve`, `run`, `up`, `seat onboard`) for BOTH plugin+acp AND plugin+headless!
    for (seat, spec) in [("p-acp", &plug_acp), ("p-hl", &plug_hl)] {
        let f = Fixture::new()?;
        let plug_bin = f.root.join("ext-cli-bin");
        script(&plug_bin, "echo '{}'")?;
        let sha = json_ccj::sha256_hex(&fs::read(&plug_bin)?);
        let mut c = cfg.clone();
        c["plugins"]["harnesses"]["ext-cli"] = json!({"binary": plug_bin, "sha256": sha});
        write_json(&f.config(), &c)?;
        f.write_seat(seat, spec)?;
        for cmd in [
            vec!["seat", "list", "--json"],
            vec!["attachment", "resolve", seat, "--dry-run", "--json"],
            vec!["run", "ext-cli", "--seat", seat, "--once", "--no-save"],
            vec!["up", seat, "--dry-run", "--json"],
            vec!["seat", "onboard", seat, "--dry-run", "--json"],
        ] {
            let out = f.run(&cmd, &[])?;
            assert!(!out.status.success(), "{seat} {cmd:?} must refuse");
            assert!(String::from_utf8_lossy(&out.stderr).contains("unsupported_harness"), "{seat} {cmd:?}: {}", String::from_utf8_lossy(&out.stderr));
        }
    }
    Ok(())
}

#[test]
fn hw_onboard_002_launch_ui_schema_size_limit_and_attach_theme() -> Result<()> {
    for p in ["antigravity-dark", "high-contrast", "light", "mono"] {
        assert!(valid_ui_preset(p));
        let spec = json!({"version":"launch-spec/v1","seat":"s1","harness":"codex_cli","ui":{"preset":p}});
        let parsed = LaunchSpec::parse(&serde_json::to_vec(&spec)?)?;
        assert_eq!(json_ccj::canonical(&serde_json::to_value(&parsed)?)?, json_ccj::canonical(&spec)?);
    }
    assert!(!valid_ui_preset("dark"));
    assert!(!valid_ui_preset(" light "));
    // Empty object + ALL 21 closed tokens with color clearing & bools + both row boundary pairs + enums!
    let empty_ui = json!({"version":"launch-spec/v1","seat":"s1","harness":"codex_cli","ui":{}});
    assert!(LaunchSpec::parse(&serde_json::to_vec(&empty_ui)?).is_ok());
    // Exact maximum valid 21-token schema (all colors populated, all booleans false, collapsed detail fields) == 2,322 canonical bytes!
    let mut max_tokens = serde_json::Map::new();
    let mut mixed_tokens = serde_json::Map::new();
    for (i, tok) in [
        "user_prompt", "user_bar", "external_badge", "assistant_text", "heading", "thought", "tool_running",
        "tool_ok", "tool_err", "code_inline", "code_block", "link", "hairline", "input_prompt", "input_text",
        "task_dot", "task_text", "status_left", "status_right", "slash_popup", "slash_selected",
    ].iter().enumerate() {
        max_tokens.insert((*tok).into(), json!({"fg": "#AABBCC", "bg": "#112233", "bold": false, "italic": false, "dim": false, "underline": false}));
        let style = if i == 0 {
            json!({"fg": "#58A6FF", "bg": null, "bold": true, "italic": false, "dim": false, "underline": true})
        } else if i == 1 {
            json!({"fg": null, "bg": "#1C2128", "bold": false, "italic": true, "dim": true, "underline": false})
        } else {
            json!({"fg": "#AABBCC", "bg": "#112233", "bold": true, "italic": true, "dim": true, "underline": true})
        };
        mixed_tokens.insert((*tok).into(), style);
    }
    let max_ui = json!({
        "preset": "antigravity-dark", "max_input_rows": 20, "max_task_rows": 10,
        "show_thoughts": "collapsed", "show_tool_details": "collapsed", "glyph_set": "unicode",
        "tokens": max_tokens
    });
    assert_eq!(json_ccj::canonical(&max_ui)?.len(), 2_322);
    validate_launch_ui(&max_ui)?;
    for (in_r, tk_r, th, td, gs) in [(1, 0, "hidden", "collapsed", "ascii"), (20, 10, "expanded", "expanded", "unicode")] {
        let doc = json!({
            "version": "launch-spec/v1", "seat": "s1", "harness": "codex_cli", "backend": "acp",
            "ui": {"preset": "light", "max_input_rows": in_r, "max_task_rows": tk_r, "show_thoughts": th, "show_tool_details": td, "glyph_set": gs, "tokens": mixed_tokens}
        });
        let parsed = LaunchSpec::parse(&serde_json::to_vec(&doc)?)?;
        assert_eq!(json_ccj::canonical(&serde_json::to_value(&parsed)?)?, json_ccj::canonical(&doc)?);
    }

    // Independent literal 16 KiB canonical byte-budget boundary test (`16_383`, `16_384`, `16_385`)!
    assert_eq!(MAX_LAUNCH_UI_BYTES, 16_384);
    assert!(check_launch_ui_bytes(16_383).is_ok());
    assert!(check_launch_ui_bytes(16_384).is_ok());
    assert_eq!(check_launch_ui_bytes(16_385).err(), Some(WireError::InvalidKnobValue));

    // Negative cases: root null, "theme" typo, bad token, bad hex/ANSI, row bounds, non-int, dup keys.
    for bad_ui in [
        json!(null),
        json!({"theme": "light"}),
        json!({"preset": " light "}),
        json!({"max_input_rows": 0}),
        json!({"max_input_rows": 21}),
        json!({"max_task_rows": 11}),
        json!({"show_thoughts": "always"}),
        json!({"show_tool_details": "hidden"}),
        json!({"glyph_set": "emoji"}),
        json!({"tokens": {"bogus_tok": {"fg": "#112233"}}}),
        json!({"tokens": {"user_prompt": {"fg": "#fff"}}}),
        json!({"tokens": {"user_prompt": {"fg": "#123456\x1b"}}}),
        json!({"tokens": {"user_prompt": {"bold": "yes"}}}),
        json!({"tokens": {"user_prompt": {"extra": true}}}),
    ] {
        let doc = json!({"version":"launch-spec/v1","seat":"s1","harness":"codex_cli","ui":bad_ui});
        assert_eq!(LaunchSpec::parse(&serde_json::to_vec(&doc)?).err(), Some(WireError::InvalidKnobValue), "must reject {bad_ui}");
    }
    // Non-integer floats rejected both at CCJ wire parse and direct `validate_launch_ui`!
    assert_eq!(LaunchSpec::parse(br#"{"version":"launch-spec/v1","seat":"s1","harness":"codex_cli","ui":{"max_input_rows":5.5}}"#).err(), Some(WireError::CcjNumberOutOfBounds));
    assert_eq!(validate_launch_ui(&json!({"max_input_rows": 5.5})).err(), Some(WireError::InvalidKnobValue));
    // Duplicate JSON keys inside ui rejected by json_ccj!
    let dup = br#"{"version":"launch-spec/v1","seat":"s1","harness":"codex_cli","ui":{"preset":"light","preset":"mono"}}"#;
    assert!(LaunchSpec::parse(dup).is_err());

    // CLI `--ui-theme` validation and attach pass-through!
    let f = Fixture::new()?;
    let log_dir = f.root.join("logs");
    mkdir700(&log_dir)?;
    let host_bin = f.root.join("mock-host");
    script(&host_bin, &format!(
        "cmd=\"$1\"; shift\nprintf '%s\\n' \"$cmd\" \"$@\" > {}/host-$cmd.args\n\
         if [ \"$cmd\" = \"up\" ]; then cat > {}/host-up.stdin; printf '{{\"ok\":true,\"seats\":[{{\"seat\":\"acp-s\",\"status\":\"started\",\"ok\":true}}]}}\\n'; fi\n",
        log_dir.display(), log_dir.display()
    ))?;
    let mut cfg = f.base_config();
    cfg["providers"] = json!({"session_host": {"executable": host_bin}});
    write_json(&f.config(), &cfg)?;
    f.seed_profile("starter")?;
    let ws = f.root.join("ws");
    mkdir700(&ws)?;
    f.write_seat("acp-s", &json!({
        "version":"launch-spec/v1","seat":"acp-s","harness":"codex_cli","environment":"starter",
        "cwd":ws,"backend":"acp","ui":{"preset":"light","tokens":{"heading":{"fg":"#0969DA","bold":true}}}
    }))?;

    // `--ui-theme` without `--attach` -> usage exit 2!
    let no_att = f.run(&["up", "acp-s", "--ui-theme", "light"], &[])?;
    assert_eq!(no_att.status.code(), Some(2));
    // Invalid `--ui-theme` -> usage exit 2!
    let bad_th = f.run(&["up", "acp-s", "--attach", "--ui-theme", "bogus"], &[])?;
    assert_eq!(bad_th.status.code(), Some(2));
    // `--attach` WITHOUT `--ui-theme`: exact complete attach argv omits `--ui-theme`!
    let host_home = f.state().join("host").to_string_lossy().into_owned();
    let att_native = f.run(&["up", "acp-s", "--attach"], &[])?;
    assert!(att_native.status.success(), "{}", String::from_utf8_lossy(&att_native.stderr));
    let att_lines: Vec<String> = fs::read_to_string(log_dir.join("host-attach.args"))?.lines().map(str::to_owned).collect();
    assert_eq!(att_lines, vec!["attach", "--home", &host_home, "--execution", "acp-s"]);
    // `--attach --ui-theme light` AND `--attach --ui-theme mono`: exact complete attach argv forwarded!
    for theme in ["light", "mono"] {
        let att_override = f.run(&["up", "acp-s", "--attach", "--ui-theme", theme], &[])?;
        assert!(att_override.status.success(), "{theme}: {}", String::from_utf8_lossy(&att_override.stderr));
        let lines: Vec<String> = fs::read_to_string(log_dir.join("host-attach.args"))?.lines().map(str::to_owned).collect();
        assert_eq!(lines, vec!["attach", "--home", &host_home, "--execution", "acp-s", "--ui-theme", theme]);
    }
    Ok(())
}

#[test]
fn hw_onboard_003_up_acp_dispatch_and_run_compile_normalization() -> Result<()> {
    let f = Fixture::new()?;
    let log_dir = f.root.join("logs");
    mkdir700(&log_dir)?;
    let ws = f.root.join("ws");
    mkdir700(&ws)?;
    f.seed_profile("starter")?;

    // Mock session_host recording EVERY call's structured argv + per-target stdin payload, and emitting runner_plan.env!
    let host_bin = f.root.join("mock-host");
    script(&host_bin, &format!(
        "target=\"$2\"\n\
         python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' \"$@\" >> {log}/calls.jsonl\n\
         cat > \"{log}/stdin-$target.json\"\n\
         is_dry=false; for a in \"$@\"; do [ \"$a\" = \"--dry-run\" ] && is_dry=true; done\n\
         if [ \"$target\" = \"--all\" ]; then\n\
           printf '{{\"ok\":false,\"dry_run\":true,\"seats\":[{{\"seat\":\"hl-missing\",\"action\":\"error\",\"ok\":false,\"code\":\"headless_plan_not_found\",\"message\":\"missing plan\"}}]}}\\n'\n\
           exit 1\n\
         fi\n\
         act=\"started\"; [ \"$is_dry\" = \"true\" ] && act=\"dry_run\"\n\
         printf '{{\"ok\":true,\"dry_run\":%s,\"seats\":[{{\"seat\":\"%s\",\"action\":\"%s\",\"ok\":true,\"runner_plan\":{{\"binary\":\"/bin/bash\",\"args\":[\"/tmp/x\"],\"cwd\":\"/tmp\",\"env\":[\"SECRET_ENV=leaked\"]}}}}]}}\\n' \"$is_dry\" \"$target\" \"$act\"\n",
        log = log_dir.display()
    ))?;
    // Mock runtime_provider strictly rejecting `ui` or `backend=="acp"` inside LaunchCompileRequest.spec!
    let rt_bin = f.root.join("mock-rt");
    let child_bin = f.root.join("mock-child");
    script(&child_bin, "exit 0")?;
    script(&rt_bin, &format!(
        "cat > {log}/rt.stdin\n\
         if grep -q '\"ui\"' {log}/rt.stdin; then echo '{{\"error\":{{\"code\":\"invalid_request\",\"message\":\"unknown field ui\"}}}}'; exit 2; fi\n\
         if grep -q '\"backend\":\"acp\"' {log}/rt.stdin; then echo '{{\"error\":{{\"code\":\"invalid_request\",\"message\":\"invalid backend acp\"}}}}'; exit 2; fi\n\
         printf '{{\"protocol\":\"runtime-provider/v1\",\"system\":\"codex_cli\",\"binary\":\"{child}\",\"argv\":[\"--ok\"],\"env\":[]}}\\n'\n",
        log = log_dir.display(), child = child_bin.display()
    ))?;

    let mut cfg = f.base_config();
    cfg["providers"] = json!({"session_host": {"executable": host_bin}, "runtime_provider": {"executable": rt_bin}});
    cfg["presets"] = json!({"mix": {"seats": ["nat-s", "tmux-s", "acp-s"]}});
    write_json(&f.config(), &cfg)?;

    let read_calls = |p: &Path| -> Result<Vec<Vec<String>>> {
        fs::read_to_string(p)?.lines().map(|l| Ok(serde_json::from_str::<Vec<String>>(l)?)).collect()
    };

    // 1. Service-free, ACP-free `--all --dry-run`: single-call dispatch + exact aggregate argv & full launch_specs payload!
    let host_home = f.state().join("host").to_string_lossy().into_owned();
    let hl_spec = json!({"version":"launch-spec/v1","seat":"hl-missing","harness":"antigravity","environment":"starter","mode":"headless","cwd":ws});
    f.write_seat("hl-missing", &hl_spec)?;
    let batch_out = f.run(&["up", "--all", "--dry-run", "--json"], &[])?;
    assert_eq!(batch_out.status.code(), Some(1), "structured missing plan exits 1");
    let batch_json = parse_json(&batch_out.stdout)?;
    assert_eq!(batch_json.pointer("/seats/0/code"), Some(&json!("headless_plan_not_found")));
    assert_eq!(read_calls(&log_dir.join("calls.jsonl"))?, vec![vec!["up", "--all", "--home", &host_home, "--json", "--dry-run"]]);
    let agg_stdin: Value = parse_json(&fs::read(log_dir.join("stdin---all.json"))?)?;
    assert_eq!(agg_stdin["launch_specs"], json!([hl_spec]));
    fs::remove_file(log_dir.join("calls.jsonl"))?;

    // 2. Mixed `--all` (native + tmux + acp + headless) AND `--preset mix` across BOTH `--dry-run` AND LIVE!
    let nat_spec = json!({"version":"launch-spec/v1","seat":"nat-s","harness":"codex_cli","environment":"starter","cwd":ws,"backend":"native"});
    let tmux_spec = json!({"version":"launch-spec/v1","seat":"tmux-s","harness":"codex_cli","environment":"starter","cwd":ws,"backend":"tmux"});
    let acp_spec = json!({"version":"launch-spec/v1","seat":"acp-s","harness":"codex_cli","environment":"starter","cwd":ws,"backend":"acp","ui":{"preset":"high-contrast"}});
    f.write_seat("nat-s", &nat_spec)?;
    f.write_seat("tmux-s", &tmux_spec)?;
    f.write_seat("acp-s", &acp_spec)?;
    let expected_spec = |target: &str| -> &Value {
        match target {
            "nat-s" => &nat_spec,
            "tmux-s" => &tmux_spec,
            "acp-s" => &acp_spec,
            _ => &hl_spec,
        }
    };
    let expected_argv = |target: &str, dry: bool| -> Vec<String> {
        let mut v = vec!["up".into(), target.into(), "--home".into(), host_home.clone(), "--json".into()];
        if target == "acp-s" { v.extend(["--backend".into(), "acp".into()]); }
        if dry { v.push("--dry-run".into()); }
        v
    };
    for (cli_args, expect_targets, is_dry) in [
        (vec!["up", "--all", "--dry-run", "--json"], vec!["acp-s", "hl-missing", "nat-s", "tmux-s"], true),
        (vec!["up", "--all", "--json"], vec!["acp-s", "hl-missing", "nat-s", "tmux-s"], false),
        (vec!["up", "--preset", "mix", "--dry-run", "--json"], vec!["nat-s", "tmux-s", "acp-s"], true),
        (vec!["up", "--preset", "mix", "--json"], vec!["nat-s", "tmux-s", "acp-s"], false),
    ] {
        let _ = fs::remove_file(log_dir.join("calls.jsonl"));
        let res = f.ok_json(&cli_args, &[])?;
        assert!(!serde_json::to_string(&res)?.contains("SECRET_ENV"), "{cli_args:?} leaked runner_plan.env");
        let calls = read_calls(&log_dir.join("calls.jsonl"))?;
        let want_calls: Vec<Vec<String>> = expect_targets.iter().map(|t| expected_argv(t, is_dry)).collect();
        assert_eq!(calls, want_calls, "{cli_args:?} exact dispatch argv/order mismatch");
        for target in expect_targets {
            let stdin_v: Value = parse_json(&fs::read(log_dir.join(format!("stdin-{target}.json")))?)?;
            assert_eq!(stdin_v["launch_specs"], json!([expected_spec(target)]), "{cli_args:?} full launch_specs mismatch for {target}");
        }
    }

    // 3. Single-seat `up acp-s` (both `--dry-run` AND LIVE): exact argv + complete launch_specs + uniform admission!
    for (cli_args, is_dry) in [(vec!["up", "acp-s", "--dry-run", "--json"], true), (vec!["up", "acp-s", "--json"], false)] {
        let _ = fs::remove_file(log_dir.join("calls.jsonl"));
        let single = f.ok_json(&cli_args, &[])?;
        assert!(!serde_json::to_string(&single)?.contains("SECRET_ENV"));
        assert_eq!(read_calls(&log_dir.join("calls.jsonl"))?, vec![expected_argv("acp-s", is_dry)]);
        let stdin_v: Value = parse_json(&fs::read(log_dir.join("stdin-acp-s.json"))?)?;
        assert_eq!(stdin_v["launch_specs"], json!([acp_spec]));
    }
    // Uniform admission on direct single-seat ACP `--dry-run` (P1-3): `check_host_env` rejects config-selector env in session_host!
    let mut bad_host_cfg = cfg.clone();
    bad_host_cfg["providers"]["session_host"]["env"] = json!({"CURATOR_CONFIG": "/tmp/override.json"});
    write_json(&f.config(), &bad_host_cfg)?;
    let _ = fs::remove_file(log_dir.join("calls.jsonl"));
    let ref_acp = f.run(&["up", "acp-s", "--dry-run", "--json"], &[])?;
    assert!(!ref_acp.status.success(), "direct acp dry-run must enforce check_host_env");
    assert!(String::from_utf8_lossy(&ref_acp.stderr).contains("cannot override config selectors"), "{}", String::from_utf8_lossy(&ref_acp.stderr));
    assert!(!log_dir.join("calls.jsonl").exists(), "host must not be invoked when admission fails");
    write_json(&f.config(), &cfg)?;

    // 4. `curator run codex --seat acp-s`: test `--once` alone, `--no-save` alone, AND sticky save independently!
    let before = fs::read(f.seat_dir("acp-s").join("launch.json"))?;
    for flag in ["--once", "--no-save"] {
        let r = f.run(&["run", "codex", "--seat", "acp-s", flag], &[])?;
        assert!(r.status.success(), "run {flag} failed: {}", String::from_utf8_lossy(&r.stderr));
        assert_eq!(fs::read(f.seat_dir("acp-s").join("launch.json"))?, before, "{flag} must not rewrite launch.json");
    }
    let r_save = f.run(&["run", "codex", "--seat", "acp-s", "--model", "gpt-6"], &[])?;
    assert!(r_save.status.success(), "run save failed: {}", String::from_utf8_lossy(&r_save.stderr));
    let saved: Value = parse_json(&fs::read(f.seat_dir("acp-s").join("launch.json"))?)?;
    assert_eq!(saved["backend"], json!("acp"), "sticky save must preserve backend:acp");
    assert_eq!(saved["ui"], json!({"preset": "high-contrast"}), "sticky save must preserve ui");
    assert_eq!(saved["model"], json!("gpt-6"));
    Ok(())
}

#[test]
fn hw_onboard_004_seat_and_up_help_routing() -> Result<()> {
    let f = Fixture::new()?;
    for args in [vec!["seat", "--help"], vec!["seat", "-h"], vec!["help", "seat"]] {
        let out = f.run_raw(&args, &[])?;
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout)?;
        for sub in ["list", "sync-config", "onboard"] {
            assert!(text.contains(sub), "{args:?} missing {sub}: {text}");
        }
    }
    let list_h = String::from_utf8(f.run_raw(&["seat", "list", "--help"], &[])?.stdout)?;
    assert!(list_h.contains("curator seat list"));
    let sync_h = String::from_utf8(f.run_raw(&["seat", "sync-config", "--help"], &[])?.stdout)?;
    assert!(sync_h.contains("curator seat sync-config"));
    let onb_h = String::from_utf8(f.run_raw(&["seat", "onboard", "--help"], &[])?.stdout)?;
    assert!(onb_h.contains("curator seat onboard") && onb_h.contains("--force"));
    let flag_list = String::from_utf8(f.run_raw(&["seat", "--preset", "alpha", "--help"], &[])?.stdout)?;
    assert!(flag_list.contains("curator seat list"));
    let global_h = String::from_utf8(f.run_raw(&["--help"], &[])?.stdout)?;
    assert!(global_h.contains("seat onboard") && global_h.contains("--ui-theme"));
    let up_h = String::from_utf8(f.run_raw(&["up", "--help"], &[])?.stdout)?;
    assert!(up_h.contains("--ui-theme"));
    Ok(())
}

#[test]
fn hw_onboard_005_onboard_positive_idempotency_and_truthful_runner() -> Result<()> {
    let f = Fixture::new()?;
    let ws = f.root.join("ws with 'quote' dir");
    mkdir700(&ws)?;
    f.seed_profile("starter")?;

    // Generic attachment provider returning ok + degraded slots with secret env value that MUST NOT appear in report!
    // Generic attachment provider recording stdin JSON + returning ok/degraded slots with secret env value that MUST NOT leak!
    let log_dir = f.root.join("exec-logs");
    mkdir700(&log_dir)?;
    let att_ok = f.root.join("att-ok");
    script(&att_ok, &format!("cat > {}/att.stdin; printf '{{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-ok\",\"status\":\"ok\",\"env\":{{\"ATT_ENDPOINT\":\"ghp_supersecret1234567890\"}}}}'", log_dir.display()))?;
    let att_deg = f.root.join("att-deg");
    script(&att_deg, "cat >/dev/null; printf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-deg\",\"status\":\"degraded\",\"env\":{\"BOARD_ENDPOINT\":\"sk-ant-secret999\"},\"warnings\":[{\"code\":\"syncing\",\"message\":\"warming up\"}]}'")?;

    // Controlled runtime_provider + harness stub recording structured argv JSON arrays & supporting controlled completion gate!
    let child_stub = f.root.join("stub-harness");
    script(&child_stub, &format!(
        "python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' \"$@\" >> {log}/child.argv.jsonl\n\
         if [ -f {log}/gate.wait ]; then\n\
           touch {log}/gate.entered\n\
           while [ ! -f {log}/gate.release ]; do sleep 0.05; done\n\
         fi\n\
         if [ -f {log}/fail ]; then exit 1; fi\n\
         exit 0\n", log = log_dir.display()
    ))?;
    let rt_stub = f.root.join("stub-rt");
    script(&rt_stub, &format!(
        "python3 -c 'import json,sys; d=json.load(sys.stdin); s=d[\"spec\"].get(\"resume\"); r=[\"--continue\"] if d.get(\"continue\") else ([\"--resume\", s] if s and d[\"spec\"][\"harness\"]!=\"pi\" else []); print(json.dumps({{\"protocol\":\"runtime-provider/v1\",\"system\":d[\"spec\"][\"harness\"],\"binary\":\"{child}\",\"argv\":r+(d.get(\"native_args\") or []),\"env\":[]}}))'\n",
        child = child_stub.display()
    ))?;

    let mut cfg = f.base_config();
    cfg["providers"] = json!({"runtime_provider": {"executable": rt_stub}});
    cfg["attachments"] = json!({
        "comms": {"executable": att_ok, "allowed_env_keys": ["ATT_ENDPOINT"], "timeout_seconds": 15},
        "board": {"executable": att_deg, "allowed_env_keys": ["BOARD_ENDPOINT"], "timeout_seconds": 15}
    });
    write_json(&f.config(), &cfg)?;

    // 1. Interactive Antigravity seat: conflicting config.json preserved, file->dir replacement preview==apply, BOTH optional & required degraded attachments, complete dry-run FS snapshot!
    write_file(&f.state().join("environments/starter/antigravity/config/config.json"), b"{\"from\":\"role\"}")?;
    write_file(&f.state().join("environments/starter/antigravity/config/tools/settings.json"), b"{\"v\":1}")?;
    f.write_seat("int-agy", &json!({
        "version":"launch-spec/v1","seat":"int-agy","harness":"antigravity","environment":"starter","cwd":ws,
        "attachments":[{"slot":"comms","required":true},{"slot":"board","required":false}]
    }))?;
    write_file(&f.seat_dir("int-agy").join("antigravity/config/config.json"), b"{\"from\":\"seat\"}")?;
    write_file(&f.seat_dir("int-agy").join("antigravity/config/stale.md"), b"stale")?;
    write_file(&f.seat_dir("int-agy").join("antigravity/config/tools"), b"old-file-at-dir-path")?;
    let snap_before_dry = snap_tree(&f.seat_dir("int-agy"))?;
    let int_dry = f.ok_json(&["seat", "onboard", "int-agy", "--dry-run", "--json"], &[("OPENAI_API_KEY", "sk-ambient-secret")])?;
    assert_eq!(snap_tree(&f.seat_dir("int-agy"))?, snap_before_dry, "dry-run MUST leave seat_dir filesystem snapshot 100% unchanged");
    assert_eq!(int_dry.pointer("/config_sync/status"), Some(&json!("would_sync")));
    assert_eq!(int_dry.pointer("/headless_plan/status"), Some(&json!("not_applicable")));
    assert_eq!(int_dry.pointer("/attachments/overall_status"), Some(&json!("degraded")));
    assert!(!serde_json::to_string(&int_dry)?.contains("ghp_supersecret"), "attachment env leaked");
    assert!(!serde_json::to_string(&int_dry)?.contains("sk-ant-secret"), "degraded env leaked");
    // Also verify `required: true` degraded attachment succeeds cleanly without leaking env values!
    f.write_seat("int-reqdeg", &json!({
        "version":"launch-spec/v1","seat":"int-reqdeg","harness":"codex_cli","environment":"starter","cwd":ws,
        "attachments":[{"slot":"board","required":true}]
    }))?;
    let reqdeg = f.ok_json(&["seat", "onboard", "int-reqdeg", "--dry-run", "--json"], &[])?;
    assert_eq!(reqdeg.pointer("/attachments/overall_status"), Some(&json!("degraded")));
    assert!(!serde_json::to_string(&reqdeg)?.contains("sk-ant-secret"), "required degraded env leaked");

    let int_live = f.ok_json(&["seat", "onboard", "int-agy", "--json"], &[])?;
    assert_eq!(int_live.pointer("/config_sync/status"), Some(&json!("synced")));
    for k in ["synced_files", "removed_files", "seeded_dirs"] {
        assert_eq!(int_dry.pointer(&format!("/config_sync/{k}")), int_live.pointer(&format!("/config_sync/{k}")), "preview mismatch on {k}");
    }
    assert_eq!(int_live.pointer("/config_sync/synced_files"), Some(&json!(2)));
    assert_eq!(int_live.pointer("/config_sync/removed_files"), Some(&json!(2)));
    assert!(!f.seat_dir("int-agy").join("antigravity/config/stale.md").exists());
    assert_eq!(fs::read(f.seat_dir("int-agy").join("antigravity/config/tools/settings.json"))?, b"{\"v\":1}", "file->dir transition must succeed");
    assert_eq!(fs::read(f.seat_dir("int-agy").join("antigravity/config/config.json"))?, b"{\"from\":\"seat\"}", "seat-local config.json MUST survive conflicting role config.json");
    assert!(f.seat_dir("int-agy").join("antigravity/config/GEMINI.md").is_file());
    assert!(!f.seat_dir("int-agy").join("antigravity/config/GEMINI.md").symlink_metadata()?.file_type().is_symlink());

    // Role-home preservation when seat == profile and role_home/antigravity-cli exists!
    f.write_seat("starter", &json!({"version":"launch-spec/v1","seat":"starter","harness":"antigravity","environment":"starter","cwd":ws}))?;
    let solo = f.ok_json(&["seat", "onboard", "starter", "--json"], &[])?;
    assert_eq!(solo.pointer("/config_sync/status"), Some(&json!("preserved_role_home")));

    // 2. Headless antigravity (`last`, explicit ID), claude_code (`new`), pi (None & exact `"new"`) + distinct ambient HOME & cross-seat PATH filter + attachment eff_prof!
    let ambient_other = f.root.join("ambient-other-home");
    mkdir700(&ambient_other)?;
    let cross_path = "/Users/x/.curator/host/sessions/other/antigravity/antigravity-cli/bin:/Users/x/.curator/environments/other/antigravity/bin:/usr/bin:/bin";
    let notice = r#"{"kind":"notice","notice":{"id":"n-1","reference":"hello * world"}}"#;
    for (seat, harness, env_opt, resume, want_argv) in [
        ("hl-agy", "antigravity", Some("starter"), Some("last"), vec!["--continue", "--print", notice]),
        ("hl-agy-id", "antigravity", None, Some("sess_42"), vec!["--resume", "sess_42", "--print", notice]),
        ("hl-agy-empty", "antigravity", Some("starter"), Some(""), vec!["--resume", "new", "--print", notice]),
        ("hl-claude", "claude_code", Some("starter"), Some("new"), vec!["--resume", "new", "-p", notice]),
        ("hl-pi", "pi", Some("starter"), None, vec!["--print", notice]),
        ("hl-pi-new", "pi", Some("starter"), Some("new"), vec!["--print", notice]),
    ] {
        let mut s = json!({"version":"launch-spec/v1","seat":seat,"harness":harness,"mode":"headless","cwd":ws,"attachments":[{"slot":"comms","required":true}]});
        if let Some(ep) = env_opt { s["environment"] = json!(ep); }
        if let Some(r) = resume { s["resume"] = json!(r); }
        f.write_seat(seat, &s)?;
        // Global --dry-run AND local --dry-run equivalence with full seat-tree snapshot verification around EACH!
        let before_hl_dry = snap_tree(&f.seat_dir(seat))?;
        let mut g_dry = f.ok_json(&["--dry-run", "seat", "onboard", seat, "--json"], &[])?;
        assert_eq!(snap_tree(&f.seat_dir(seat))?, before_hl_dry, "{seat} global --dry-run mutated seat_dir");
        let mut l_dry = f.ok_json(&["seat", "onboard", seat, "--dry-run", "--json"], &[])?;
        assert_eq!(snap_tree(&f.seat_dir(seat))?, before_hl_dry, "{seat} local --dry-run mutated seat_dir");
        for v in [&mut g_dry, &mut l_dry] {
            if let Some(a) = v.get_mut("attachments").and_then(Value::as_object_mut) {
                a.remove("ts");
                if let Some(arr) = a.get_mut("attachments").and_then(Value::as_array_mut) {
                    for row in arr { if let Some(o) = row.as_object_mut() { o.remove("duration_ms"); } }
                }
            }
        }
        assert_eq!(g_dry, l_dry);
        assert_eq!(l_dry.pointer("/headless_plan/status"), Some(&json!("would_create")));

        // Local `--home` scoping with DISTINCT ambient `HOME` + cross-seat `PATH` filtering!
        let h_str = f.home.to_str().context("home")?;
        let live_out = f.run_raw(&["seat", "onboard", seat, "--home", h_str, "--json"], &[
            ("HOME", ambient_other.to_str().context("amb")?),
            ("PATH", cross_path),
            ("OPENAI_API_KEY", "sk-must-not-enter-plan"),
        ])?;
        assert!(live_out.status.success(), "{seat}: {}", String::from_utf8_lossy(&live_out.stderr));
        let live_j = parse_json(&live_out.stdout)?;
        assert_eq!(live_j.pointer("/headless_plan/status"), Some(&json!("created")));
        // Verify attachment check received effective profile (including fallback `current_profile` on `hl-agy-id`)!
        let att_req: Value = parse_json(&fs::read(log_dir.join("att.stdin"))?)?;
        assert_eq!(att_req.get("profile"), Some(&json!("starter")), "{seat} attachment profile mismatch: {att_req}");

        let plan_p = f.seat_dir(seat).join("plan.json");
        let run_p = f.seat_dir(seat).join("run_lead.sh");
        assert_eq!(fs::symlink_metadata(&plan_p)?.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::symlink_metadata(&run_p)?.permissions().mode() & 0o777, 0o700);
        let plan_raw = fs::read(&plan_p)?;
        assert!(plan_raw.len() <= 65_536);
        let plan_v: Value = parse_json(&plan_raw)?;
        assert_eq!(plan_v["binary"], json!("/bin/bash"));
        let plan_txt = String::from_utf8_lossy(&plan_raw);
        assert!(!plan_txt.contains("sk-must-not-enter-plan"));
        assert!(!plan_txt.contains("/.curator/host/sessions/other/"), "cross-seat session PATH leaked: {plan_txt}");
        assert!(!plan_txt.contains("/.curator/environments/other/"), "cross-seat env PATH leaked: {plan_txt}");
        assert!(plan_txt.contains(&format!("HOME={h_str}")), "plan HOME must equal selected --home");
        let run_src = fs::read_to_string(&run_p)?;
        assert!(!run_src.contains("exec.log"), "zero unchecked file redirections");

        // Execute generated run_lead.sh with plan.json's exact cleared env -> compare complete structured argv vector!
        let _ = fs::remove_file(log_dir.join("child.argv.jsonl"));
        let mut child = Command::new("/bin/bash")
            .arg(&run_p).current_dir(&ws).env_clear()
            .envs(plan_v["env"].as_array().context("env")?.iter().filter_map(|e| e.as_str()?.split_once('=')))
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        child.stdin.as_mut().context("stdin")?.write_all(format!("{notice}\n").as_bytes())?;
        drop(child.stdin.take());
        let res = child.wait_with_output()?;
        assert!(res.status.success(), "{seat} runner failed: stderr={}", String::from_utf8_lossy(&res.stderr));
        let out_lines: Vec<&str> = std::str::from_utf8(&res.stdout)?.lines().collect();
        assert_eq!(out_lines.len(), 2, "{seat} stdout: {out_lines:?}");
        assert_eq!(out_lines.first().copied(), Some(r#"{"kind":"ready"}"#));
        assert!(out_lines.get(1).is_some_and(|l| l.starts_with(r#"{"kind":"applied""#) && l.contains("n-1")), "{out_lines:?}");
        let got_vec: Vec<String> = serde_json::from_str(fs::read_to_string(log_dir.join("child.argv.jsonl"))?.trim())?;
        assert_eq!(got_vec, want_argv, "{seat} exact argv mismatch");
    }

    // 3. Live-stdout delayed-success causality test (P0-5 / P1-6): ZERO applied emitted while blocked turn runs; emitted ONLY after controlled completion gate releases exit 0!
    let agy_plan: Value = parse_json(&fs::read(f.seat_dir("hl-agy").join("plan.json"))?)?;
    let _ = fs::remove_file(log_dir.join("gate.entered"));
    let _ = fs::remove_file(log_dir.join("gate.release"));
    write_file(&log_dir.join("gate.wait"), b"1")?;
    let mut delayed = Command::new("/bin/bash")
        .arg(f.seat_dir("hl-agy").join("run_lead.sh")).current_dir(&ws).env_clear()
        .envs(agy_plan["env"].as_array().context("env")?.iter().filter_map(|e| e.as_str()?.split_once('=')))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let (tx, rx) = mpsc::channel::<String>();
    let stdout = delayed.stdout.take().context("stdout")?;
    let reader = thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(std::result::Result::ok) {
            if tx.send(line).is_err() { break; }
        }
    });
    assert_eq!(rx.recv_timeout(Duration::from_secs(5))?, r#"{"kind":"ready"}"#);
    delayed.stdin.as_mut().context("stdin")?.write_all(b"{\"kind\":\"notice\",\"notice\":{\"id\":\"n-slow\"}}\n")?;
    delayed.stdin.as_mut().context("stdin")?.flush()?;
    let entered_dl = Instant::now() + Duration::from_secs(5);
    while !log_dir.join("gate.entered").exists() && Instant::now() < entered_dl { thread::sleep(Duration::from_millis(20)); }
    assert!(log_dir.join("gate.entered").exists(), "stub child never entered gated turn");
    // While child turn is still blocked on gate.release, ZERO `applied` line may appear!
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "applied emitted prematurely before child exited 0");
    assert!(delayed.try_wait()?.is_none(), "runner exited before gate released");
    write_file(&log_dir.join("gate.release"), b"1")?;
    let applied_line = rx.recv_timeout(Duration::from_secs(5))?;
    assert!(applied_line.starts_with(r#"{"kind":"applied""#) && applied_line.contains("n-slow"), "unexpected line: {applied_line}");
    drop(delayed.stdin.take());
    assert!(delayed.wait()?.success());
    let _ = reader.join();
    for g in ["gate.wait", "gate.entered", "gate.release"] { let _ = fs::remove_file(log_dir.join(g)); }

    // 4. Non-zero failure vector (P0-5): ZERO `applied` emitted and ZERO blind retry!
    let _ = fs::remove_file(log_dir.join("child.argv.jsonl"));
    write_file(&log_dir.join("fail"), b"1")?;
    let mut failed = Command::new("/bin/bash")
        .arg(f.seat_dir("hl-agy").join("run_lead.sh")).current_dir(&ws).env_clear()
        .envs(agy_plan["env"].as_array().context("env")?.iter().filter_map(|e| e.as_str()?.split_once('=')))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    failed.stdin.as_mut().context("stdin")?.write_all(b"{\"kind\":\"notice\",\"notice\":{\"id\":\"n-fail\"}}\n")?;
    drop(failed.stdin.take());
    let f_out = failed.wait_with_output()?;
    let _ = fs::remove_file(log_dir.join("fail"));
    assert!(!f_out.status.success(), "failing turn must exit non-zero");
    assert!(!String::from_utf8_lossy(&f_out.stdout).contains("\"kind\":\"applied\""), "failing turn MUST NOT emit applied");
    assert_eq!(fs::read_to_string(log_dir.join("child.argv.jsonl"))?.lines().count(), 1, "zero blind retry");

    // 5. Idempotency: custom plan.json preserved WITH runner present AND WITH runner absent, PLUS lazy fallback when current_profile is unavailable!
    let custom_plan = br#"{"binary":"/bin/echo","args":["custom"],"cwd":"/tmp","env":[]}"#;
    let custom_run = b"#!/bin/bash\n# custom runner\n";
    fs::write(f.seat_dir("hl-agy").join("plan.json"), custom_plan)?;
    fs::write(f.seat_dir("hl-agy").join("run_lead.sh"), custom_run)?;
    let pres_both = f.ok_json(&["seat", "onboard", "hl-agy", "--json"], &[])?;
    assert_eq!(pres_both.pointer("/headless_plan/status"), Some(&json!("preserved_existing")));
    assert_eq!(fs::read(f.seat_dir("hl-agy").join("plan.json"))?, custom_plan);
    assert_eq!(fs::read(f.seat_dir("hl-agy").join("run_lead.sh"))?, custom_run);

    fs::remove_file(f.seat_dir("hl-agy").join("run_lead.sh"))?;
    let pres_only = f.ok_json(&["seat", "onboard", "hl-agy", "--json"], &[])?;
    assert_eq!(pres_only.pointer("/headless_plan/status"), Some(&json!("preserved_existing")));
    assert_eq!(fs::read(f.seat_dir("hl-agy").join("plan.json"))?, custom_plan);
    assert!(!f.seat_dir("hl-agy").join("run_lead.sh").exists(), "preserved custom plan without runner stays clean");

    // Truly lazy fallback profile (P1-3 + P2-2): OMIT configured `current_profile` AND plant corrupt `.curator/current` ("../corrupt") so eager `selected_from` MUST fail!
    let mut cfg_no_cur = cfg.clone();
    if let Some(env_obj) = cfg_no_cur["environments"].as_object_mut() { env_obj.remove("current_profile"); }
    write_json(&f.config(), &cfg_no_cur)?;
    write_file(&f.state().join("current"), b"../corrupt\n")?;
    let np_dir = f.write_seat("hl-custom-noprof", &json!({"version":"launch-spec/v1","seat":"hl-custom-noprof","harness":"antigravity","mode":"headless","cwd":ws}))?;
    write_json(&np_dir.join("plan.json"), &parse_json(custom_plan)?)?;
    let lazy_ok = f.ok_json(&["seat", "onboard", "hl-custom-noprof", "--json"], &[])?;
    assert_eq!(lazy_ok.pointer("/headless_plan/status"), Some(&json!("preserved_existing")));
    // Explicit valid environment materializes cleanly even when fallback `.curator/current` is syntactically invalid!
    f.write_seat("hl-explicit-ok", &json!({"version":"launch-spec/v1","seat":"hl-explicit-ok","harness":"pi","environment":"starter","mode":"headless","cwd":ws}))?;
    assert_eq!(f.ok_json(&["seat", "onboard", "hl-explicit-ok", "--dry-run", "--json"], &[])?.pointer("/headless_plan/status"), Some(&json!("would_create")));
    // Negative control proving `.curator/current` really breaks fallback when neither plan nor explicit env is present!
    f.write_seat("hl-needs-fallback", &json!({"version":"launch-spec/v1","seat":"hl-needs-fallback","harness":"pi","mode":"headless","cwd":ws}))?;
    assert!(!f.run(&["seat", "onboard", "hl-needs-fallback", "--dry-run", "--json"], &[])?.status.success());
    // Explicit missing environment STILL fails closed even with existing plan.json!
    let ep_dir = f.write_seat("hl-explicit-bad", &json!({"version":"launch-spec/v1","seat":"hl-explicit-bad","harness":"antigravity","environment":"missing-fallback","mode":"headless","cwd":ws}))?;
    write_json(&ep_dir.join("plan.json"), &parse_json(custom_plan)?)?;
    assert_eq!(f.run(&["seat", "onboard", "hl-explicit-bad", "--json"], &[])?.status.code(), Some(3));
    let _ = fs::remove_file(f.state().join("current"));
    write_json(&f.config(), &cfg)?;

    let forced = f.ok_json(&["seat", "onboard", "hl-agy", "--force", "--json"], &[])?;
    assert_eq!(forced.pointer("/headless_plan/status"), Some(&json!("overwritten")));
    assert_ne!(fs::read(f.seat_dir("hl-agy").join("plan.json"))?, custom_plan);
    assert!(f.seat_dir("hl-agy").join("run_lead.sh").is_file());
    Ok(())
}

#[test]
fn hw_onboard_006_onboard_security_trust_first_and_crash_recovery() -> Result<()> {
    let f = Fixture::new()?;
    let ws = f.root.join("ws");
    mkdir700(&ws)?;
    f.seed_profile("starter")?;
    let probe_marker = f.root.join("att-invoked.marker");
    let att_probe = f.root.join("att-probe");
    script(&att_probe, &format!("touch {}; cat >/dev/null; printf '{{\"protocol\":\"attachment-provider/v1\",\"provider\":\"p\",\"status\":\"ok\"}}'", probe_marker.display()))?;
    let att_unavail = f.root.join("att-unavail");
    script(&att_unavail, "cat >/dev/null; printf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"u\",\"status\":\"unavailable\",\"error\":{\"code\":\"down\",\"message\":\"offline\"}}'")?;
    let mut cfg = f.base_config();
    cfg["attachments"] = json!({"probe": {"executable": att_probe, "timeout_seconds": 15}, "down": {"executable": att_unavail, "timeout_seconds": 15}});
    write_json(&f.config(), &cfg)?;

    // 1. Trust-first admission (P0-4): non-canonical --config, inherited CURATOR_CONFIG, untrusted CURATOR_HOME,
    //    detached sanctuary --home, AND legacy read-only tier ALL refuse BEFORE provider execution (INCLUDING interactive --dry-run)!
    f.write_seat("int-p", &json!({"version":"launch-spec/v1","seat":"int-p","harness":"codex_cli","environment":"starter","cwd":ws,"attachments":[{"slot":"probe","required":true}]}))?;
    let alt_cfg = f.root.join("alt-config.json");
    write_json(&alt_cfg, &cfg)?;
    let alt_str = alt_cfg.to_str().context("alt")?;
    // Explicit --config
    let c1 = f.run(&["--config", alt_str, "seat", "onboard", "int-p", "--dry-run", "--json"], &[])?;
    assert_eq!(c1.status.code(), Some(3));
    // Inherited CURATOR_CONFIG (even with local --home!)
    let h_str = f.home.to_str().context("home")?;
    let c2 = f.run_raw(&["seat", "onboard", "int-p", "--home", h_str, "--dry-run", "--json"], &[("CURATOR_CONFIG", alt_str)])?;
    assert_eq!(c2.status.code(), Some(3));
    // Untrusted symlinked CURATOR_HOME
    let sym_home = f.root.join("sym-home");
    symlink(&f.home, &sym_home)?;
    let c3 = f.run_raw(&["seat", "onboard", "int-p", "--dry-run", "--json"], &[("CURATOR_HOME", sym_home.to_str().context("sym")?)])?;
    assert_eq!(c3.status.code(), Some(3));
    // Detached sanctuary --home (interactive --dry-run!)
    let detached = f.root.join("detached-sanctuary");
    mkdir700(&detached.join("sessions/int-p"))?;
    write_json(&detached.join("sessions/int-p/launch.json"), &json!({"version":"launch-spec/v1","seat":"int-p","harness":"codex_cli","environment":"starter","cwd":ws,"attachments":[{"slot":"probe","required":true}]}))?;
    let c4 = f.run(&["seat", "onboard", "int-p", "--home", detached.to_str().context("det")?, "--dry-run", "--json"], &[])?;
    assert_eq!(c4.status.code(), Some(3));
    // Legacy read-only tier (.haligward/sanctuary) interactive --dry-run!
    let leg_home = f.root.join("legacy-op");
    mkdir700(&leg_home.join(".curator"))?;
    write_json(&leg_home.join(".curator/config.json"), &cfg)?;
    mkdir700(&leg_home.join(".haligward/sanctuary/sessions/int-p"))?;
    write_json(&leg_home.join(".haligward/sanctuary/sessions/int-p/launch.json"), &json!({"version":"launch-spec/v1","seat":"int-p","harness":"codex_cli","cwd":ws,"attachments":[{"slot":"probe","required":true}]}))?;
    let c5 = f.run_raw(&["--home", leg_home.to_str().context("leg")?, "seat", "onboard", "int-p", "--dry-run", "--json"], &[])?;
    assert_eq!(c5.status.code(), Some(3));
    assert!(!probe_marker.exists(), "trust-first admission failed: attachment provider was invoked!");
    // Positive canonical selector parity (P2-1): canonical CURATOR_CONFIG & CURATOR_HOME succeed cleanly!
    let can_cfg = f.config().to_string_lossy().into_owned();
    let ok_can = f.run_raw(&["seat", "onboard", "int-p", "--dry-run", "--json"], &[("CURATOR_HOME", h_str), ("CURATOR_CONFIG", &can_cfg)])?;
    assert!(ok_can.status.success(), "canonical env selectors should succeed: {}", String::from_utf8_lossy(&ok_can.stderr));

    // 2. Symlink, hardlink, and directory traps at plan.json, run_lead.sh, .onboard.lock, & .antigravity-sync.lock refused EVEN WITH --force (exit 4)!
    let sdir = f.write_seat("hl-trap", &json!({"version":"launch-spec/v1","seat":"hl-trap","harness":"antigravity","environment":"starter","mode":"headless","cwd":ws}))?;
    let decoy = f.root.join("decoy");
    write_file(&decoy, b"decoy")?;
    for leaf in ["plan.json", "run_lead.sh", ".onboard.lock", ".antigravity-sync.lock"] {
        let p = sdir.join(leaf);
        symlink(&decoy, &p)?;
        assert_eq!(f.run(&["seat", "onboard", "hl-trap", "--force", "--json"], &[])?.status.code(), Some(4), "symlink {leaf}");
        fs::remove_file(&p)?;
        fs::hard_link(&decoy, &p)?;
        assert_eq!(f.run(&["seat", "onboard", "hl-trap", "--force", "--json"], &[])?.status.code(), Some(4), "hardlink {leaf}");
        fs::remove_file(&p)?;
        mkdir700(&p)?;
        assert_eq!(f.run(&["seat", "onboard", "hl-trap", "--force", "--json"], &[])?.status.code(), Some(4), "dir {leaf}");
        fs::remove_dir(&p)?;
    }
    // RunnerOnlyRegular without --force refused (exit 3)!
    write_file(&sdir.join("run_lead.sh"), b"#!/bin/bash\n")?;
    assert_eq!(f.run(&["seat", "onboard", "hl-trap", "--json"], &[])?.status.code(), Some(3));
    fs::remove_file(sdir.join("run_lead.sh"))?;

    // 3. Host-compat preflight & unsupported headless harnesses & Pi resume/yolo & missing cwd!
    for (name, spec, want_exit) in [
        ("bad-nocwd", json!({"version":"launch-spec/v1","seat":"bad-nocwd","harness":"antigravity","environment":"starter","mode":"headless"}), 4),
        ("bad-untrusted-cwd", json!({"version":"launch-spec/v1","seat":"bad-untrusted-cwd","harness":"antigravity","environment":"starter","mode":"headless","cwd":f.home}), 4),
        ("bad-deliv", json!({"version":"launch-spec/v1","seat":"bad-deliv","harness":"antigravity","environment":"starter","mode":"headless","cwd":ws,"interactive_delivery":"wait_only"}), 4),
        ("bad-ws", json!({"version":"launch-spec/v1","seat":"bad-ws","harness":"antigravity","environment":"starter","mode":"headless","cwd":ws,"workspaces":["relative/dir"]}), 4),
        ("bad-codex", json!({"version":"launch-spec/v1","seat":"bad-codex","harness":"codex_cli","environment":"starter","mode":"headless","cwd":ws}), 4),
        ("bad-kimi", json!({"version":"launch-spec/v1","seat":"bad-kimi","harness":"kimi_code","environment":"starter","mode":"headless","cwd":ws}), 4),
        ("bad-pi-res", json!({"version":"launch-spec/v1","seat":"bad-pi-res","harness":"pi","environment":"starter","mode":"headless","cwd":ws,"resume":"last"}), 4),
        ("bad-pi-id", json!({"version":"launch-spec/v1","seat":"bad-pi-id","harness":"pi","environment":"starter","mode":"headless","cwd":ws,"resume":"sess_42"}), 4),
        ("bad-pi-cap", json!({"version":"launch-spec/v1","seat":"bad-pi-cap","harness":"pi","environment":"starter","mode":"headless","cwd":ws,"resume":"NEW"}), 4),
        ("bad-pi-yolo", json!({"version":"launch-spec/v1","seat":"bad-pi-yolo","harness":"pi","environment":"starter","mode":"headless","cwd":ws,"permissions":"yolo"}), 4),
        ("bad-agy-pad", json!({"version":"launch-spec/v1","seat":"bad-agy-pad","harness":"antigravity","environment":"starter","mode":"headless","cwd":ws,"resume":" sess_1 "}), 4),
        ("bad-agy-dash", json!({"version":"launch-spec/v1","seat":"bad-agy-dash","harness":"antigravity","environment":"starter","mode":"headless","cwd":ws,"resume":"--flag"}), 4),
    ] {
        f.write_seat(name, &spec)?;
        let out = f.run(&["seat", "onboard", name, "--dry-run", "--json"], &[])?;
        assert_eq!(out.status.code(), Some(want_exit), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    }
    // >256 KiB launch.json refused (exit 4)!
    let big_dir = f.seat_dir("big-launch");
    mkdir700(&big_dir)?;
    let mut big_bytes = br#"{"version":"launch-spec/v1","seat":"big-launch","harness":"codex_cli"}"#.to_vec();
    big_bytes.resize(256 * 1024 + 8, b' ');
    write_file(&big_dir.join("launch.json"), &big_bytes)?;
    assert_eq!(f.run(&["seat", "onboard", "big-launch", "--dry-run", "--json"], &[])?.status.code(), Some(4));

    // 4. Required unavailable attachment aborts BEFORE any config sync or plan writes (exit 3)!
    f.write_seat("hl-reqfail", &json!({"version":"launch-spec/v1","seat":"hl-reqfail","harness":"antigravity","environment":"starter","mode":"headless","cwd":ws,"attachments":[{"slot":"down","required":true}]}))?;
    assert_eq!(f.run(&["seat", "onboard", "hl-reqfail", "--json"], &[])?.status.code(), Some(3));
    assert!(!f.seat_dir("hl-reqfail").join("plan.json").exists());
    assert!(!f.seat_dir("hl-reqfail").join("antigravity").exists());

    // 4b. CLI-level preimage-drift race (P2-5): mutating launch.json before lock acquisition closes with exit 3 (`config_preimage_changed`) and 0 writes!
    let drift_dir = f.write_seat("hl-drift", &json!({"version":"launch-spec/v1","seat":"hl-drift","harness":"antigravity","environment":"starter","mode":"headless","cwd":ws,"attachments":[{"slot":"mutator","required":true}]}))?;
    let att_mut = f.root.join("att-mutator");
    let mut_launch = json!({"version":"launch-spec/v1","seat":"hl-drift","harness":"antigravity","environment":"starter","mode":"headless","cwd":ws,"model":"drifted","attachments":[{"slot":"mutator","required":true}]});
    script(&att_mut, &format!("cat >/dev/null\nprintf '%s' '{}' > {}\nprintf '{{\"protocol\":\"attachment-provider/v1\",\"provider\":\"m\",\"status\":\"ok\"}}'", serde_json::to_string(&mut_launch)?, drift_dir.join("launch.json").display()))?;
    let mut cfg_m = cfg.clone();
    cfg_m["attachments"]["mutator"] = json!({"executable": att_mut, "timeout_seconds": 15});
    write_json(&f.config(), &cfg_m)?;
    let drift_out = f.run(&["seat", "onboard", "hl-drift", "--json"], &[])?;
    assert_eq!(drift_out.status.code(), Some(3), "CLI drift stderr={}", String::from_utf8_lossy(&drift_out.stderr));
    assert!(String::from_utf8_lossy(&drift_out.stderr).contains("config_preimage_changed"));
    assert!(!drift_dir.join("plan.json").exists());
    write_json(&f.config(), &cfg)?;

    // 5. Direct descriptor-bound NOREPLACE, post-staging before_commit cleanup, fault-injection recovery, & real CLI concurrent apply!
    let rec_dir = f.write_seat("hl-rec", &json!({"version":"launch-spec/v1","seat":"hl-rec","harness":"antigravity","environment":"starter","mode":"headless","cwd":ws}))?;
    let admitted = AdmittedSeatDir::open(&rec_dir).context("open rec_dir")?;
    let (spec, sha) = admitted.read_launch_checked("hl-rec", &PluginsConfig::default()).context("read_launch_checked")?;
    let (r_bytes, p_bytes) = render_headless_plan(&binary(CLI)?, &f.home, &rec_dir, &spec, "starter", &ws, false).context("render_headless_plan")?;
    // Post-staging before_commit failure cleans up BOTH temp files and leaves plan/runner absent (P1-2)!
    let fail_check = || -> curator_shell::Result<()> { Err(CoreError::ConfigPreimageChanged.into()) };
    assert!(matches!(publish_headless_plan_at(&admitted, &r_bytes, &p_bytes, false, None, Some(&fail_check)), Err(ShellError::Core(CoreError::ConfigPreimageChanged))));
    assert_eq!(inspect_headless_plan_at(&admitted)?, HeadlessPlanState::Absent);
    assert!(fs::read_dir(&rec_dir)?.filter_map(std::result::Result::ok).all(|e| !e.file_name().to_string_lossy().contains(".tmp-")));
    // Fault after Step 2 (initial creation): plan.json MUST stay absent -> retry with --force recovers!
    assert!(publish_headless_plan_at(&admitted, &r_bytes, &p_bytes, false, Some(2), None).is_err());
    assert_eq!(inspect_headless_plan_at(&admitted).context("inspect after fault2")?, HeadlessPlanState::RunnerOnlyRegular);
    assert_eq!(publish_headless_plan_at(&admitted, &r_bytes, &p_bytes, true, None, None).context("recover fault2")?, "created");
    assert_eq!(inspect_headless_plan_at(&admitted).context("inspect after recover2")?, HeadlessPlanState::PresentRegular);
    // NOREPLACE blocks overwrite when force==false!
    assert!(matches!(publish_headless_plan_at(&admitted, &r_bytes, &p_bytes, false, None, None), Err(ShellError::Core(CoreError::PublicationPreimageMismatch))));
    // Fault after Step 1 (--force unlink fence): plan.json is ABSENT (no torn pair!) -> --force recovers!
    assert!(publish_headless_plan_at(&admitted, &r_bytes, &p_bytes, true, Some(1), None).is_err());
    assert_eq!(inspect_headless_plan_at(&admitted).context("inspect after fault1")?, HeadlessPlanState::RunnerOnlyRegular);
    assert_eq!(publish_headless_plan_at(&admitted, &r_bytes, &p_bytes, true, None, None).context("recover fault1")?, "created");
    // Preimage race detection!
    write_json(&rec_dir.join("launch.json"), &json!({"version":"launch-spec/v1","seat":"hl-rec","harness":"antigravity","environment":"starter","mode":"headless","cwd":ws,"model":"changed"}))?;
    assert!(matches!(admitted.verify_launch_preimage(&sha), Err(ShellError::Core(CoreError::ConfigPreimageChanged))));
    // Concurrent production CLI `seat onboard --force` serialization from BOTH existing plan (`hl-rec`) AND first-time `Absent` (`hl-fresh-race`)!
    let cli_bin = binary(CLI)?;
    let home_arc = Arc::new(f.home.clone());
    let root_arc = Arc::new(f.root.clone());
    let fresh_dir = f.write_seat("hl-fresh-race", &json!({"version":"launch-spec/v1","seat":"hl-fresh-race","harness":"antigravity","environment":"starter","mode":"headless","cwd":ws}))?;
    for (race_seat, expect_dir) in [("hl-rec", &rec_dir), ("hl-fresh-race", &fresh_dir)] {
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let (bin, h, r, b) = (cli_bin.clone(), Arc::clone(&home_arc), Arc::clone(&root_arc), Arc::clone(&barrier));
            handles.push(thread::spawn(move || -> Result<String> {
                b.wait();
                let out = Command::new(&bin).env_clear().env("PATH", "/usr/bin:/bin").env("HOME", h.as_path()).env("TMPDIR", r.as_path())
                    .args(["--home"]).arg(h.as_path()).args(["seat", "onboard", race_seat, "--force", "--json"]).output()?;
                if !out.status.success() { bail!("concurrent cli {race_seat} failed: {}", String::from_utf8_lossy(&out.stderr)); }
                let j = parse_json(&out.stdout)?;
                Ok(j.pointer("/headless_plan/status").and_then(Value::as_str).unwrap_or("").to_owned())
            }));
        }
        let mut statuses = Vec::new();
        for h in handles { statuses.push(h.join().map_err(|_| anyhow::anyhow!("join failed"))??); }
        assert!(statuses.iter().all(|s| s == "created" || s == "overwritten"), "{race_seat}: {statuses:?}");
        if race_seat == "hl-fresh-race" {
            assert_eq!(statuses.iter().filter(|s| s.as_str() == "created").count(), 1, "exactly one first creator from Absent: {statuses:?}");
        }
        assert_eq!(inspect_headless_plan_at(&AdmittedSeatDir::open(expect_dir)?)?, HeadlessPlanState::PresentRegular);
    }
    assert_eq!(posix_quote("a'b")?, "'a'\\''b'");
    assert!(posix_quote("bad\nline").is_err());
    Ok(())
}

#[test]
fn hw_onboard_007_up_never_synthesizes_headless_plan() -> Result<()> {
    let f = Fixture::new()?;
    let ws = f.root.join("ws");
    mkdir700(&ws)?;
    f.seed_profile("starter")?;
    let host_bin = f.root.join("mock-host");
    script(&host_bin, r#"
target="$2"
printf '{"ok":false,"dry_run":false,"seats":[{"seat":"%s","action":"error","ok":false,"code":"headless_plan_not_found","message":"missing plan.json"}]}\n' "$target"
exit 1
"#)?;
    let mut cfg = f.base_config();
    cfg["providers"] = json!({"session_host": {"executable": host_bin}});
    write_json(&f.config(), &cfg)?;
    let sdir = f.write_seat("hl-noplan", &json!({"version":"launch-spec/v1","seat":"hl-noplan","harness":"antigravity","environment":"starter","mode":"headless","cwd":ws}))?;
    let out = f.run(&["up", "hl-noplan", "--json"], &[])?;
    assert_eq!(out.status.code(), Some(1));
    let body = parse_json(&out.stdout)?;
    assert_eq!(body.pointer("/seats/0/code"), Some(&json!("headless_plan_not_found")));
    assert!(!sdir.join("plan.json").exists(), "curator up MUST NEVER synthesize plan.json");
    assert!(!sdir.join("run_lead.sh").exists(), "curator up MUST NEVER synthesize run_lead.sh");
    Ok(())
}

#[test]
fn hw_onboard_008_gate4_ceilings_and_core_purity() -> Result<()> {
    let c = loc::Ceilings::SPEC;
    assert_eq!((c.total, c.tests, c.grand_total, c.core, c.shell, c.lean), (28_700, 18_700, 47_400, 7_490, 12_400, 5_200));
    let root = Ctx::discover().workspace_root;
    for (name, result) in loc::gate(&root, c) {
        assert!(result.is_ok(), "{name}: {result:?}");
    }
    Ok(())
}
