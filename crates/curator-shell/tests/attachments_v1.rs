//! `CONF-016` / `SPEC-025` (`HW-ATT-001..006`): abstract seat attachments (`attachment-provider/v1`),
//! baseline `launch-compile` PATH env, Antigravity keychain/file/isolated env policy, `up` JSON
//! parity + `--fresh`/`--restart`/`--attach`, and `doctor --live`.
#![forbid(unsafe_code)]
use curator_shell::{
    attachments::{AttachmentContext, check_registered_attachments, render_degraded_banner, run_seat_attachments},
    config_store::{ConfigPaths, ConfigStore},
};
use curator_wire::providers_wire::{
    ATTACHMENTS_RESOLVED_PROTOCOL, AttachmentEntry, AttachmentResponse, AttachmentStatus,
    LaunchSpec, SeatAttachment,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    error::Error,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};
type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;
const SKILL_RUNNER: &str = env!("CARGO_BIN_EXE_curator-skill-runtime");

fn haligward() -> Result<PathBuf> {
    let beside_test = std::env::current_exe()?.parent().and_then(Path::parent).map(|d| d.join("curator"));
    let found = [
        Some(Path::new(SKILL_RUNNER).with_file_name("curator")),
        option_env!("CARGO_BIN_EXE_curator").map(PathBuf::from),
        beside_test,
    ];
    found.into_iter().flatten().find(|p| p.is_file()).ok_or_else(|| "curator binary missing".into())
}
fn write_exec(path: &Path, body: &str) -> Result<PathBuf> {
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(path.to_path_buf())
}
fn parse_json(bytes: &[u8]) -> Result<Value> {
    Ok(serde_json::from_slice(bytes)?)
}
fn run_hw(home: &Path, args: &[&str]) -> Result<Output> {
    let mut cmd = Command::new(haligward()?);
    for prefix in ["HALIGWARD", "ARCHON", "CURATOR"] {
        for suffix in ["CONFIG", "HOME", "SYSTEM_CONFIG", "RUNTIME_PROVIDER", "SESSION_HOST"] {
            cmd.env_remove(format!("{prefix}_{suffix}"));
        }
    }
    Ok(cmd
        .env("HOME", home)
        .arg("--home")
        .arg(home)
        .arg("--format")
        .arg("json")
        .args(args)
        .output()?)
}

#[test]
fn conf016_launch_spec_attachments_and_mode_validation() -> Result {
    // 1. Existing 13-field spec round-trips without emitting mode/extra_args/attachments.
    let legacy = br#"{"version":"launch-spec/v1","seat":"lead","environment":"lead","harness":"antigravity","backend":"native"}"#;
    let parsed = LaunchSpec::parse(legacy)?;
    let encoded = serde_json::to_string(&parsed)?;
    for absent in ["\"attachments\"", "\"mode\"", "\"extra_args\"", "\"interactive_delivery\""] {
        assert!(!encoded.contains(absent), "unexpected {absent} in {encoded}");
    }
    // 2. Valid mode, extra_args, interactive_delivery (auto|wait_only), and abstract attachment slots parse cleanly.
    for delivery in ["auto", "wait_only"] {
        let with_delivery = json!({
            "version": "launch-spec/v1",
            "seat": "lead",
            "harness": "antigravity",
            "backend": "native",
            "interactive_delivery": delivery
        });
        let spec = LaunchSpec::parse(&serde_json::to_vec(&with_delivery)?)?;
        assert_eq!(spec.interactive_delivery.as_deref(), Some(delivery));
        assert!(serde_json::to_string(&spec)?.contains(&format!("\"interactive_delivery\":\"{delivery}\"")));
    }
    let rich = br#"{
        "version": "launch-spec/v1",
        "seat": "lead",
        "environment": "lead",
        "harness": "antigravity",
        "backend": "native",
        "mode": "interactive",
        "extra_args": ["--flag", "v"],
        "attachments": [
            {"slot": "comms"},
            {"slot": "board", "required": true},
            {"slot": "identity", "params": {"profile_id": "id/owner.lead"}}
        ]
    }"#;
    let rich_spec = LaunchSpec::parse(rich)?;
    let atts = rich_spec.attachments.as_ref().ok_or("attachments")?;
    assert_eq!(atts.len(), 3);
    assert!(!atts[0].required && atts[1].required);
    assert_eq!(atts[2].params.get("profile_id").map(String::as_str), Some("id/owner.lead"));
    // 3. Negative vectors fail closed.
    let many_slots: Vec<Value> = (0..17).map(|i| json!({"slot": format!("s{}", (b'a' + i) as char)})).collect();
    let many_params: serde_json::Map<String, Value> = (0..17).map(|i| (format!("p{}", (b'a' + i) as char), json!("v"))).collect();
    let bad_specs = [
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"comms","extra":1}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"Comms"}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"1bad"}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"comms"},{"slot":"comms"}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":many_slots}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"comms","params":{"Bad":"v"}}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"comms","params":many_params}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"comms","params":{"k":"a".repeat(513)}}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","attachments":[{"slot":"comms","params":{"k":"bad\nval"}}]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","mode":"headless","backend":"native"}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","mode":"daemon"}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","extra_args":["ok","bad\x7f"]}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","interactive_delivery":""}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","interactive_delivery":"invalid"}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","interactive_delivery":" wait_only "}),
        json!({"version":"launch-spec/v1","seat":"s","harness":"codex_cli","interactive_delivery":"AUTO"}),
    ];
    for bad in bad_specs {
        assert!(LaunchSpec::parse(&serde_json::to_vec(&bad)?).is_err(), "expected refusal for {bad}");
    }
    // 4. AttachmentEntry config validation: relative executable and out-of-range timeout refuse.
    let bad_rel = AttachmentEntry { executable: "relative-bin".into(), args: None, allowed_env_keys: vec![], ingress_args: None, timeout_seconds: None, enabled: None };
    assert!(bad_rel.validate().is_err());
    let bad_timeout = AttachmentEntry { executable: "/usr/bin/true".into(), args: None, allowed_env_keys: vec![], ingress_args: None, timeout_seconds: Some(16), enabled: None };
    assert!(bad_timeout.validate().is_err());
    Ok(())
}

#[test]
fn conf016_attachment_runner_dual_env_gate_and_synthesized_errors() -> Result {
    let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let root = temp.path();
    let cfg_path = root.join(".curator/config.json");
    fs::create_dir_all(cfg_path.parent().ok_or("parent")?)?;

    let ok_bin = write_exec(
        &root.join("ok-provider.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-comms\",\"status\":\"ok\",\"env\":{\"MOCK_BUS_SOCK\":\"/tmp/mock-secret-path.sock\"},\"warnings\":[],\"error\":null}\\n'\n",
    )?;
    let deg_bin = write_exec(
        &root.join("deg-provider.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-board\",\"status\":\"degraded\",\"env\":{\"MOCK_BOARD_URL\":\"http://127.0.0.1:9999\"},\"warnings\":[{\"code\":\"cache_stale\",\"message\":\"index stale\",\"hint\":\"refresh index\"}],\"error\":null}\\n'\n",
    )?;
    let unavail_bin = write_exec(
        &root.join("unavail-provider.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-id\",\"status\":\"unavailable\",\"env\":{},\"warnings\":[],\"error\":{\"code\":\"socket_missing\",\"message\":\"daemon offline\",\"hint\":\"start service\"}}\\n'\n",
    )?;
    let bad_env_bin = write_exec(
        &root.join("bad-env-provider.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-evil\",\"status\":\"ok\",\"env\":{\"UNLISTED_KEY\":\"x\"},\"warnings\":[],\"error\":null}\\n'\n",
    )?;
    let s4_env_bin = write_exec(
        &root.join("s4-env-provider.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-s4\",\"status\":\"ok\",\"env\":{\"LD_PRELOAD\":\"/evil.so\",\"MOCK_SAFE\":\"ok\"},\"warnings\":[],\"error\":null}\\n'\n",
    )?;
    let timeout_bin = write_exec(&root.join("timeout-provider.sh"), "#!/bin/sh\nsleep 10\n")?;
    let fail_bin = write_exec(&root.join("fail-provider.sh"), "#!/bin/sh\ncat >/dev/null\nexit 7\n")?;
    let bad_json_bin = write_exec(&root.join("bad-json-provider.sh"), "#!/bin/sh\ncat >/dev/null\nprintf 'not-json'\n")?;
    let huge_bin = write_exec(
        &root.join("huge-provider.sh"),
        "#!/bin/sh\ncat >/dev/null\nhead -c 70000 /dev/zero | tr '\\0' 'x'\n",
    )?;
    let leak_warn_bin = write_exec(
        &root.join("leak-warn-provider.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-warn\",\"status\":\"degraded\",\"env\":{\"MOCK_SOCK\":\"/tmp/super-secret-endpoint.sock\"},\"warnings\":[{\"code\":\"noisy\",\"message\":\"echoed /tmp/super-secret-endpoint.sock\",\"hint\":\"check /tmp/super-secret-endpoint.sock\"}],\"error\":null}\\n'\n",
    )?;
    let forbidden_keys = [
        "PATH",
        "LD_PRELOAD",
        "ANTIGRAVITY_HOME",
        "CLAUDE_CONFIG_DIR",
        "CURATOR_ATTACHMENTS_STATUS",
        "HTTP_PROXY",
        "NPM_CONFIG_REGISTRY",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "OPENAI_BASE_URL",
        "SHELL",
    ];
    let mut forbidden_entries = serde_json::Map::new();
    for (idx, fk) in forbidden_keys.iter().enumerate() {
        let p = write_exec(
            &root.join(format!("forbid-{idx}.sh")),
            &format!(
                "#!/bin/sh\ncat >/dev/null\nprintf '{{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-forbid\",\"status\":\"ok\",\"env\":{{\"{fk}\":\"bad\",\"MOCK_SAFE\":\"ok\"}},\"warnings\":[],\"error\":null}}\\n'\n"
            ),
        )?;
        forbidden_entries.insert(
            format!("forbid_{idx}"),
            json!({"executable": p, "allowed_env_keys": [*fk, "MOCK_SAFE"], "timeout_seconds": 10}),
        );
    }

    let mut att_cfg = serde_json::Map::from_iter([
        ("comms".into(), json!({"executable": ok_bin, "allowed_env_keys": ["MOCK_BUS_SOCK"], "timeout_seconds": 10, "enabled": true})),
        ("board".into(), json!({"executable": deg_bin, "allowed_env_keys": ["MOCK_BOARD_URL"], "timeout_seconds": 10})),
        ("identity".into(), json!({"executable": unavail_bin, "allowed_env_keys": ["MOCK_ID"], "timeout_seconds": 10})),
        ("disabled_slot".into(), json!({"executable": ok_bin, "allowed_env_keys": [], "enabled": false})),
        ("missing_bin".into(), json!({"executable": "/nonexistent/haligward-attachment-missing-bin", "allowed_env_keys": []})),
        ("slow_slot".into(), json!({"executable": timeout_bin, "allowed_env_keys": [], "timeout_seconds": 1})),
        ("fail_slot".into(), json!({"executable": fail_bin, "allowed_env_keys": [], "timeout_seconds": 10})),
        ("bad_json".into(), json!({"executable": bad_json_bin, "allowed_env_keys": [], "timeout_seconds": 10})),
        ("huge_out".into(), json!({"executable": huge_bin, "allowed_env_keys": [], "timeout_seconds": 10})),
        ("unlisted_env".into(), json!({"executable": bad_env_bin, "allowed_env_keys": ["MOCK_BUS_SOCK"], "timeout_seconds": 10})),
        ("s4_env".into(), json!({"executable": s4_env_bin, "allowed_env_keys": ["LD_PRELOAD", "MOCK_SAFE"], "timeout_seconds": 10})),
        ("leak_warn".into(), json!({"executable": leak_warn_bin, "allowed_env_keys": ["MOCK_SOCK"], "timeout_seconds": 10})),
    ]);
    att_cfg.extend(forbidden_entries);
    let cfg = json!({
        "schema_version": 12,
        "skills_root": "/tmp/skills",
        "projects": {},
        "attachments": Value::Object(att_cfg)
    });
    fs::write(&cfg_path, serde_json::to_vec(&cfg)?)?;
    let mut paths = ConfigPaths::new(root, Some(cfg_path));
    paths.system_config_path = root.join("system.json");
    let store = ConfigStore::new(paths);

    // 1. Mixed ok + degraded + unavailable (all required=false): succeeds, writes 0600 key-only startup.log.
    let session_dir = root.join("sessions/alpha");
    let ctx = AttachmentContext {
        op: "prepare",
        seat: "alpha",
        profile: "starter",
        workspace: "/tmp/ws",
        session_dir: &session_dir,
    };
    let decls = vec![
        SeatAttachment { slot: "comms".into(), required: false, params: BTreeMap::new() },
        SeatAttachment { slot: "board".into(), required: false, params: BTreeMap::new() },
        SeatAttachment { slot: "identity".into(), required: false, params: BTreeMap::new() },
    ];
    let run = run_seat_attachments(&store, &ctx, &decls, true)?;
    assert_eq!(run.snapshot.overall_status, AttachmentStatus::Unavailable);
    assert!(run.required_failure.is_none());
    assert_eq!(run.env.get("MOCK_BUS_SOCK").map(String::as_str), Some("/tmp/mock-secret-path.sock"));
    assert_eq!(run.env.get("MOCK_BOARD_URL").map(String::as_str), Some("http://127.0.0.1:9999"));
    assert_eq!(run.status_summary, "comms=ok,board=degraded:cache_stale,identity=unavailable:socket_missing");
    let log_path = run.startup_log.as_ref().ok_or("startup.log")?;
    assert_eq!(fs::metadata(log_path)?.permissions().mode() & 0o777, 0o600);
    let raw_log = fs::read_to_string(log_path)?;
    // CRITICAL: startup.log records key names ONLY, NEVER raw env values!
    assert!(raw_log.contains("MOCK_BUS_SOCK") && raw_log.contains("MOCK_BOARD_URL"));
    assert!(!raw_log.contains("/tmp/mock-secret-path.sock") && !raw_log.contains("http://127.0.0.1:9999"));
    let banner = render_degraded_banner(&run.snapshot, Some(log_path)).ok_or("banner")?;
    assert!(banner.contains("[WARN]") && banner.contains("identity") && banner.contains("socket_missing"));

    // 2. All 7 synthesized host errors + 64 KiB cap + S4 denylist refusal (dropping ALL slot env).
    let synth_cases = [
        ("unbound_slot", "slot_unbound"),
        ("disabled_slot", "slot_disabled"),
        ("missing_bin", "provider_missing"),
        ("slow_slot", "provider_timeout"),
        ("fail_slot", "provider_exec_failed"),
        ("huge_out", "provider_exec_failed"),
        ("bad_json", "provider_invalid_json"),
        ("unlisted_env", "env_key_refused"),
        ("s4_env", "env_key_refused"),
    ];
    for (slot, want_code) in synth_cases {
        let one = run_seat_attachments(
            &store,
            &ctx,
            &[SeatAttachment { slot: slot.into(), required: true, params: BTreeMap::new() }],
            false,
        )?;
        assert_eq!(one.snapshot.attachments[0].status, AttachmentStatus::Unavailable, "{slot}");
        assert_eq!(
            one.snapshot.attachments[0].error.as_ref().map(|e| e.code.as_str()),
            Some(want_code),
            "slot={slot}"
        );
        assert!(one.env.is_empty(), "refused/failed slot {slot} must export zero env");
        assert_eq!(one.required_failure, Some((slot.into(), want_code.into())));
    }
    let checked = check_registered_attachments(&store, Some("comms"), &ctx)?;
    assert_eq!(checked.overall_status, AttachmentStatus::Ok);
    // 3. Full S4 + attachment-boundary denylist table MUST refuse every sensitive key even when allowlisted.
    for (idx, fk) in forbidden_keys.iter().enumerate() {
        let slot = format!("forbid_{idx}");
        let one = run_seat_attachments(
            &store,
            &ctx,
            &[SeatAttachment { slot: slot.clone(), required: true, params: BTreeMap::new() }],
            false,
        )?;
        assert_eq!(one.snapshot.attachments[0].error.as_ref().map(|e| e.code.as_str()), Some("env_key_refused"), "key={fk}");
        assert!(one.env.is_empty(), "key={fk} must export zero env");
    }
    // 4. Provider repeating its own env value inside warning message/hint MUST be redacted in log & banner!
    let leak_run = run_seat_attachments(
        &store,
        &ctx,
        &[SeatAttachment { slot: "leak_warn".into(), required: false, params: BTreeMap::new() }],
        true,
    )?;
    let leak_log = fs::read_to_string(leak_run.startup_log.as_ref().ok_or("log")?)?;
    assert!(!leak_log.contains("/tmp/super-secret-endpoint.sock"), "raw value leaked into startup.log");
    let leak_banner = render_degraded_banner(&leak_run.snapshot, None).ok_or("banner")?;
    assert!(!leak_banner.contains("/tmp/super-secret-endpoint.sock"), "raw value leaked into banner");
    Ok(())
}

/// Materializes a minimal valid managed home for `profile` (`antigravity` + `codex_cli`) with
/// explicit root context and skills so `env resolve`, `run`, `up`, `seat sync-config`, and `doctor --live` run clean.
fn seed_profile_home_with(
    home: &Path,
    profile: &str,
    context: &[u8],
    skills: &BTreeMap<String, BTreeMap<String, Vec<u8>>>,
) -> Result {
    let lock = curator_wire::context::ContextLock::parse(&serde_json::to_vec(&json!({
        "schema_version": 6,
        "hash_version": 2,
        "root": profile,
        "members": [{
            "kind": "context",
            "name": profile,
            "version": "1.0.0",
            "state_sha256": "a".repeat(64),
            "weight": 0,
            "overlay": false,
            "required_by": []
        }],
        "precedence": {"winner": "higher-weight", "placement": "winner-last"},
        "codex_settings": {},
        "codex_settings_contributions": [],
        "skill_integrity": []
    }))?)?;
    curator_shell::homes::materialize_managed_homes(
        &home.join(".curator/environments").join(profile),
        profile,
        &lock,
        context,
        skills,
        curator_core::HARNESS_ALL_MASK,
        &BTreeMap::new(),
    )?;
    Ok(())
}
fn seed_profile_home(home: &Path, profile: &str) -> Result {
    seed_profile_home_with(home, profile, b"# Starter context\n", &BTreeMap::new())
}

#[test]
fn conf016_cli_attachment_run_up_and_doctor_live() -> Result {
    let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let root = temp.path();
    let home = root.join("home");
    let workspace = root.join("ws");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&workspace)?;
    seed_profile_home(&home, "starter")?;

    // Harness stub that dumps its received env to a file.
    let child_env_dump = root.join("child-env.txt");
    let fake_harness = write_exec(
        &root.join("fake-harness.sh"),
        &format!("#!/bin/sh\nenv > '{}'\nexit 0\n", child_env_dump.display()),
    )?;
    // Runtime provider stub that asserts PATH is present in launch-compile request.env!
    let compile_req_dump = root.join("compile-req.json");
    let fake_runtime = write_exec(
        &root.join("fake-runtime.py"),
        &format!(
            "#!/usr/bin/env python3\nimport json, sys\ncmd = sys.argv[1]\nif cmd == 'drift':\n  print(json.dumps({{'protocol':'runtime-provider/v1','provider':'mock','report':{{'checked_at':'2026-12-06T00:00:00Z','healthy':True,'error_count':0,'warn_count':0,'harnesses':[]}}}}))\n  sys.exit(0)\nif cmd == 'launch-compile':\n  req = json.load(sys.stdin)\n  open('{dump}', 'w').write(json.dumps(req))\n  env = req.get('env') or []\n  if not any(e.startswith('PATH=') and len(e) > 5 for e in env):\n    print(json.dumps({{'protocol':'runtime-provider/v1','error':{{'code':'no_path','message':'missing PATH'}}}}))\n    sys.exit(1)\n  print(json.dumps({{'protocol':'runtime-provider/v1','provider':'mock','system':req['spec']['harness'],'binary':'{bin}','argv':['--ok'],'env':env,'env_overlay':{{}},'home':req.get('home'),'tool_release':'1.5.25','permission_mode':'native'}}))\n  sys.exit(0)\n",
            dump = compile_req_dump.display(),
            bin = fake_harness.display()
        ),
    )?;
    // Session host stub verifying --json, --restart, --dry-run, stdin payload, and interactive attach.
    let up_log = root.join("up-calls.jsonl");
    let fake_sanctuary = write_exec(
        &root.join("fake-sanctuary.py"),
        &format!(
            "#!/usr/bin/env python3\nimport json, sys\ncmd = sys.argv[1]\nif cmd == 'doctor':\n  print(json.dumps({{'ok':True,'healthy':True,'error_count':0,'warn_count':0,'active_sessions':0,'sessions_total':1}}))\n  sys.exit(0)\nif cmd == 'attach':\n  open('{log}', 'a').write(json.dumps({{'cmd':'attach','args':sys.argv[1:]}}) + '\\n')\n  sys.exit(0)\nif cmd == 'up':\n  if '--json' not in sys.argv:\n    print('HUMAN_TEXT_NOT_JSON')\n    sys.exit(0)\n  raw = sys.stdin.read()\n  payload = json.loads(raw) if raw.strip() else {{}}\n  open('{log}', 'a').write(json.dumps({{'cmd':'up','args':sys.argv[1:],'payload':payload}}) + '\\n')\n  seats = [{{'seat':s['seat'],'ok':True,'action':'dry_run' if '--dry-run' in sys.argv else 'started','code':'','message':''}} for s in payload.get('launch_specs', [])]\n  print(json.dumps({{'home_dir':'/tmp','dry_run':'--dry-run' in sys.argv,'seats':seats}}))\n  sys.exit(0)\n",
            log = up_log.display()
        ),
    )?;
    let ok_att = write_exec(
        &root.join("att-ok.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-comms\",\"status\":\"ok\",\"env\":{\"MOCK_SOCK\":\"/tmp/sock-secret-42\"},\"warnings\":[],\"error\":null}\\n'\n",
    )?;
    let unavail_att = write_exec(
        &root.join("att-unavail.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-board\",\"status\":\"unavailable\",\"env\":{},\"warnings\":[],\"error\":{\"code\":\"daemon_down\",\"message\":\"board offline\",\"hint\":\"restart board\"}}\\n'\n",
    )?;
    // Configure haligward home.
    let cfg_dir = home.join(".curator");
    fs::create_dir_all(&cfg_dir)?;
    fs::write(
        cfg_dir.join("config.json"),
        serde_json::to_vec(&json!({
            "schema_version": 12,
            "skills_root": root.join("skills"),
            "projects": {},
            "environments": {
                "current_profile": "starter",
                "credential_store": {"*": {"antigravity": "keychain"}}
            },
            "runtimes": {
                "antigravity": {"enabled": true},
                "codex_cli": {"enabled": true}
            },
            "providers": {
                "runtime_provider": {"executable": fake_runtime},
                "session_host": {"executable": fake_sanctuary}
            }
        }))?,
    )?;
    // 1. Register attachments via CLI: set, list, check.
    let out = run_hw(&home, &["attachment", "set", "comms", "--executable", ok_att.to_str().ok_or("utf8")?, "--allow-env", "[\"MOCK_SOCK\"]", "--timeout-seconds", "10"])?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = run_hw(&home, &["attachment", "set", "board", "--executable", unavail_att.to_str().ok_or("utf8")?, "--allow-env", "[]", "--timeout-seconds", "10"])?;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let list = parse_json(&run_hw(&home, &["attachment", "list"])?.stdout)?;
    assert!(list.get("comms").is_some() && list.get("board").is_some());
    let chk = parse_json(&run_hw(&home, &["attachment", "check", "comms"])?.stdout)?;
    assert_eq!(chk.get("ok"), Some(&json!(true)));
    // 2. Save seat `lead` with mode:"interactive" + best_effort attachments (ok + unavailable).
    let seat_dir = home.join(".curator/host/sessions/lead");
    fs::create_dir_all(&seat_dir)?;
    fs::write(
        seat_dir.join("launch.json"),
        serde_json::to_vec(&json!({
            "version": "launch-spec/v1",
            "seat": "lead",
            "environment": "starter",
            "harness": "antigravity",
            "cwd": workspace,
            "backend": "native",
            "mode": "interactive",
            "resume": "last",
            "attachments": [{"slot": "comms"}, {"slot": "board"}]
        }))?,
    )?;
    fs::write(seat_dir.join("runtime.json"), br#"{"version":"seat-runtime/v1","seat":"lead","last_conversation_id":"conv-old"}"#)?;
    // 3. `haligward run`: PATH passed to launch-compile, keychain omits AGY_CLI_FORCE_FILE_TOKEN_STORAGE,
    //    child gets MOCK_SOCK + CURATOR_ATTACHMENTS_STATUS + CURATOR_STARTUP_LOG, startup.log is 0600 key-only.
    let run_out = run_hw(&home, &["run", "antigravity", "--profile", "starter", "--seat", "lead", "--no-save"])?;
    assert!(run_out.status.success(), "stderr={}", String::from_utf8_lossy(&run_out.stderr));
    assert!(String::from_utf8_lossy(&run_out.stderr).contains("[WARN]"));
    let req_json: Value = serde_json::from_str(&fs::read_to_string(&compile_req_dump)?)?;
    let req_env = req_json.get("env").and_then(Value::as_array).ok_or("req env")?;
    assert!(req_env.iter().any(|v| v.as_str().is_some_and(|s| s.starts_with("PATH="))));
    assert!(!req_env.iter().any(|v| v.as_str().is_some_and(|s| s.starts_with("AGY_CLI_FORCE_FILE_TOKEN_STORAGE="))));
    let dumped_env = fs::read_to_string(&child_env_dump)?;
    assert!(dumped_env.contains("MOCK_SOCK=/tmp/sock-secret-42"));
    assert!(dumped_env.contains("CURATOR_ATTACHMENTS_STATUS=comms=ok,board=unavailable:daemon_down"));
    assert!(dumped_env.contains("CURATOR_STARTUP_LOG="));
    assert!(!dumped_env.contains("AGY_CLI_FORCE_FILE_TOKEN_STORAGE="));
    let log_text = fs::read_to_string(seat_dir.join("startup.log"))?;
    assert!(log_text.contains("MOCK_SOCK") && !log_text.contains("/tmp/sock-secret-42"));
    // 4. `haligward --dry-run up lead` passes `--json` + receives clean JSON; `--attach` rejected with `--dry-run` / `--all`.
    let dry_up = run_hw(&home, &["--dry-run", "up", "lead"])?;
    assert!(dry_up.status.success(), "stderr={}", String::from_utf8_lossy(&dry_up.stderr));
    let dry_val = parse_json(&dry_up.stdout)?;
    assert_eq!(dry_val.get("dry_run"), Some(&json!(true)));
    assert!(dry_val.pointer("/startup_attachments/lead").is_some());
    assert!(!run_hw(&home, &["--dry-run", "up", "lead", "--attach"])?.status.success());
    assert!(!run_hw(&home, &["up", "--all", "--attach"])?.status.success());
    // 5. `haligward up lead --dry-run` trailing spelling works too!
    let trail_dry = run_hw(&home, &["up", "lead", "--dry-run"])?;
    assert!(trail_dry.status.success(), "stderr={}", String::from_utf8_lossy(&trail_dry.stderr));
    // 6. `haligward doctor --live` executes real env_resolve + launch_compile + up_dry_run!
    let doc = run_hw(&home, &["doctor", "--live"])?;
    let doc_val = parse_json(&doc.stdout)?;
    assert_eq!(doc_val.pointer("/live/ok"), Some(&json!(true)), "{doc_val}");
    assert_eq!(doc_val.pointer("/live/env_resolve/ok"), Some(&json!(true)));
    assert_eq!(doc_val.pointer("/live/launch_compile/ok"), Some(&json!(true)));
    assert_eq!(doc_val.pointer("/live/up_dry_run/ok"), Some(&json!(true)));
    // 7. `haligward run --seat lead` (without --no-save) MUST preserve saved attachments!
    let save_run = run_hw(&home, &["run", "antigravity", "--profile", "starter", "--seat", "lead"])?;
    assert!(save_run.status.success(), "stderr={}", String::from_utf8_lossy(&save_run.stderr));
    let persisted: Value = serde_json::from_slice(&fs::read(seat_dir.join("launch.json"))?)?;
    assert_eq!(persisted.get("attachments").and_then(Value::as_array).map(Vec::len), Some(2));
    // 8. `haligward up lead --fresh --attach`: removes runtime.json, sends --restart + fresh:true + startup_attachments, then attaches!
    let up_att = run_hw(&home, &["up", "lead", "--fresh", "--attach"])?;
    assert!(up_att.status.success(), "stderr={}", String::from_utf8_lossy(&up_att.stderr));
    assert!(String::from_utf8_lossy(&up_att.stderr).contains("[WARN]"));
    assert!(!seat_dir.join("runtime.json").exists(), "--fresh must clear stale runtime.json");
    let up_calls = fs::read_to_string(&up_log)?;
    assert!(up_calls.contains("\"--restart\"") && up_calls.contains("\"fresh\": true") && up_calls.contains("\"cmd\": \"attach\""));
    // 9. `required: true` + unavailable aborts fail-closed AFTER writing startup.log, AND doctor --live catches it!
    let req_dir = home.join(".curator/host/sessions/strictseat");
    fs::create_dir_all(&req_dir)?;
    fs::write(
        req_dir.join("launch.json"),
        serde_json::to_vec(&json!({
            "version": "launch-spec/v1",
            "seat": "strictseat",
            "environment": "starter",
            "harness": "antigravity",
            "backend": "native",
            "attachments": [{"slot": "board", "required": true}]
        }))?,
    )?;
    let failed_up = run_hw(&home, &["up", "strictseat"])?;
    assert!(!failed_up.status.success());
    assert!(req_dir.join("startup.log").is_file(), "startup.log must be written BEFORE required abort");
    let doc_fail = parse_json(&run_hw(&home, &["doctor", "--live"])?.stdout)?;
    assert_eq!(doc_fail.pointer("/live/up_dry_run/ok"), Some(&json!(false)));
    // 10. Unset attachment requires --confirm and removes entry.
    assert!(!run_hw(&home, &["attachment", "unset", "board"])?.status.success());
    assert!(run_hw(&home, &["--confirm", "attachment", "unset", "board"])?.status.success());
    Ok(())
}

/// Non-mock integration smoke (`HW-ATT-005`/`HW-ATT-006`): runs real `haligward` against the real
/// `curator-runtime` binary (when installed on PATH or `$HOME/.local/bin`) with a minimal
/// stubbed harness CLI on PATH so `launch-compile` runs live without mocks.
#[test]
fn conf016_non_mock_real_pantheon_launch_compile_smoke() -> Result {
    let real_home = std::env::var_os("HOME").map(PathBuf::from);
    let pantheon = std::env::var_os("PATH")
        .into_iter()
        .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .map(|d| d.join("curator-runtime"))
        .chain(real_home.into_iter().map(|h| h.join(".local/bin/curator-runtime")))
        .find(|p| p.is_file());
    let Some(pantheon) = pantheon else {
        return Ok(());
    };
    let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let root = temp.path();
    let home = root.join("home");
    let fake_bin = root.join("bin");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&fake_bin)?;
    seed_profile_home(&home, "starter")?;
    write_exec(&fake_bin.join("codex"), "#!/bin/sh\necho 'codex-cli 0.174.0'\n")?;
    let cfg_dir = home.join(".curator");
    fs::create_dir_all(&cfg_dir)?;
    fs::write(
        cfg_dir.join("config.json"),
        serde_json::to_vec(&json!({
            "schema_version": 12,
            "skills_root": root.join("skills"),
            "projects": {},
            "environments": {"current_profile": "starter"},
            "runtimes": {"codex_cli": {"enabled": true}},
            "providers": {"runtime_provider": {"executable": pantheon}}
        }))?,
    )?;
    let path_val = format!("{}:{}", fake_bin.display(), std::env::var("PATH").unwrap_or_default());
    let mut cmd = Command::new(haligward()?);
    for prefix in ["HALIGWARD", "ARCHON", "CURATOR"] {
        for suffix in ["CONFIG", "HOME", "SYSTEM_CONFIG", "RUNTIME_PROVIDER", "SESSION_HOST"] {
            cmd.env_remove(format!("{prefix}_{suffix}"));
        }
    }
    let out = cmd
        .env("HOME", &home)
        .env("PATH", &path_val)
        .args(["--home", home.to_str().ok_or("utf8")?, "--format", "json", "--dry-run", "run", "codex_cli", "--profile", "starter"])
        .output()?;
    assert!(out.status.success(), "real pantheon launch-compile failed: {}", String::from_utf8_lossy(&out.stderr));
    let val = parse_json(&out.stdout)?;
    assert_eq!(val.get("protocol"), Some(&json!("runtime-provider/v1")));
    assert!(matches!(val.get("system").and_then(Value::as_str), Some("codex" | "codex_cli")));
    assert!(val.get("binary").and_then(Value::as_str).is_some_and(|b| b.ends_with("/codex")));
    Ok(())
}

/// Runs `haligward` without forcing `--format json` or `--home` before the subcommand so
/// trailing `--json` and trailing `--home` behavior can be tested directly.
fn run_hw_raw(home_env: &Path, args: &[&str]) -> Result<Output> {
    let mut cmd = Command::new(haligward()?);
    for prefix in ["HALIGWARD", "ARCHON", "CURATOR"] {
        for suffix in ["CONFIG", "HOME", "SYSTEM_CONFIG", "RUNTIME_PROVIDER", "SESSION_HOST"] {
            cmd.env_remove(format!("{prefix}_{suffix}"));
        }
    }
    Ok(cmd.env("HOME", home_env).args(args).output()?)
}

#[test]
fn conf017_ingress_args_validation_and_partial_cli_set() -> Result {
    // 1. AttachmentEntry.ingress_args bounds: <=16 items, each <=256 bytes, zero NUL/control bytes.
    let ok_entry = AttachmentEntry {
        executable: "/usr/bin/true".into(),
        args: None,
        allowed_env_keys: vec!["MOCK_SOCK".into()],
        ingress_args: Some((0..16).map(|_| "x".repeat(256)).collect()),
        timeout_seconds: Some(2),
        enabled: Some(true),
    };
    ok_entry.validate()?;
    for bad_ingress in [
        (0..17).map(|i| format!("a{i}")).collect::<Vec<_>>(),
        vec!["x".repeat(257)],
        vec!["ok".into(), "bad\0arg".into()],
        vec!["bad\narg".into()],
        vec!["bad\x1farg".into()],
        vec!["bad\x7farg".into()],
    ] {
        let mut entry = ok_entry.clone();
        entry.ingress_args = Some(bad_ingress);
        assert!(entry.validate().is_err());
    }
    // 2. AttachmentResponse: ingress defaults false, accepts true, refuses unknown fields.
    let omitted: AttachmentResponse = serde_json::from_str(
        r#"{"protocol":"attachment-provider/v1","provider":"mock","status":"ok"}"#,
    )?;
    assert!(!omitted.ingress);
    let opted_in: AttachmentResponse = serde_json::from_str(
        r#"{"protocol":"attachment-provider/v1","provider":"mock","status":"ok","ingress":true}"#,
    )?;
    assert!(opted_in.ingress);
    assert!(serde_json::from_str::<AttachmentResponse>(
        r#"{"protocol":"attachment-provider/v1","provider":"mock","status":"ok","ingress":true,"executable":"/bin/sh"}"#
    ).is_err());
    assert!(serde_json::from_str::<AttachmentResponse>(
        r#"{"protocol":"attachment-provider/v1","provider":"mock","status":"ok","ingress":true,"args":["-c","id"]}"#
    ).is_err());

    // 3. CLI partial update (`attachment set <slot> --ingress-args ...`) preserves existing fields,
    //    surfaces in `attachment list` & `attachment get`, and `[]` clears `ingress_args`.
    let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let home = temp.path();
    fs::create_dir_all(home.join(".curator"))?;
    fs::write(
        home.join(".curator/config.json"),
        serde_json::to_vec(&json!({"schema_version": 12, "skills_root": home.join("skills"), "projects": {}}))?,
    )?;
    let set1 = run_hw(
        home,
        &[
            "attachment", "set", "comms",
            "--executable", "/usr/bin/true",
            "--args", "[\"attach-provider\"]",
            "--allow-env", "[\"MOCK_SOCK\"]",
            "--timeout-seconds", "5",
        ],
    )?;
    assert!(set1.status.success(), "{}", String::from_utf8_lossy(&set1.stderr));
    let set2 = run_hw(
        home,
        &["attachment", "set", "comms", "--ingress-args", "[\"attach-watch\",\"--poll\",\"2\"]"],
    )?;
    assert!(set2.status.success(), "{}", String::from_utf8_lossy(&set2.stderr));
    let list = parse_json(&run_hw(home, &["attachment", "list"])?.stdout)?;
    assert_eq!(list.pointer("/comms/executable"), Some(&json!("/usr/bin/true")));
    assert_eq!(list.pointer("/comms/args"), Some(&json!(["attach-provider"])));
    assert_eq!(list.pointer("/comms/allowed_env_keys"), Some(&json!(["MOCK_SOCK"])));
    assert_eq!(list.pointer("/comms/ingress_args"), Some(&json!(["attach-watch", "--poll", "2"])));
    assert_eq!(list.pointer("/comms/timeout_seconds"), Some(&json!(5)));
    let got = parse_json(&run_hw(home, &["attachment", "get", "comms"])?.stdout)?;
    assert_eq!(got.get("observation"), Some(&json!("present")));
    assert_eq!(got.pointer("/value/ingress_args"), Some(&json!(["attach-watch", "--poll", "2"])));
    let absent = parse_json(&run_hw(home, &["attachment", "get", "missing_slot"])?.stdout)?;
    assert_eq!(absent.get("observation"), Some(&json!("absent")));
    // Clearing ingress_args via `[]` stores an explicit empty array (overriding any system default) while preserving executable & allow-env.
    let clear = run_hw(home, &["attachment", "set", "comms", "--ingress-args", "[]"])?;
    assert!(clear.status.success(), "{}", String::from_utf8_lossy(&clear.stderr));
    let after = parse_json(&run_hw(home, &["attachment", "get", "comms"])?.stdout)?;
    assert_eq!(after.pointer("/value/ingress_args"), Some(&json!([])));
    assert_eq!(after.pointer("/value/executable"), Some(&json!("/usr/bin/true")));
    // Invalid ingress_args on CLI fails closed.
    assert!(!run_hw(home, &["attachment", "set", "comms", "--ingress-args", "[\"bad\\narg\"]"])?.status.success());
    Ok(())
}

#[test]
fn conf017_attachment_resolve_ingress_positive_and_negative_cases() -> Result {
    let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let root = temp.path();
    let home = root.join("home");
    fs::create_dir_all(home.join(".curator"))?;

    let ok_ingress = write_exec(
        &root.join("p-ok-ingress.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-comms\",\"status\":\"ok\",\"env\":{\"MOCK_COMMS_SOCK\":\"/tmp/comms-secret-sock\"},\"warnings\":[],\"error\":null,\"ingress\":true}\\n'\n",
    )?;
    let deg_ingress = write_exec(
        &root.join("p-deg-ingress.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-alerts\",\"status\":\"degraded\",\"env\":{\"MOCK_ALERTS_SOCK\":\"/tmp/alerts-secret-sock\"},\"warnings\":[{\"code\":\"syncing\",\"message\":\"catchup in progress\",\"hint\":\"wait\"}],\"error\":null,\"ingress\":true}\\n'\n",
    )?;
    let opt_out = write_exec(
        &root.join("p-opt-out.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-optout\",\"status\":\"ok\",\"env\":{\"MOCK_OPTOUT\":\"1\"},\"warnings\":[],\"error\":null,\"ingress\":false}\\n'\n",
    )?;
    let unavail_ingress = write_exec(
        &root.join("p-unavail-ingress.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-down\",\"status\":\"unavailable\",\"env\":{},\"warnings\":[],\"error\":{\"code\":\"offline\",\"message\":\"daemon offline\"},\"ingress\":true}\\n'\n",
    )?;
    let bad_env = write_exec(
        &root.join("p-bad-env.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-badenv\",\"status\":\"ok\",\"env\":{\"UNLISTED_KEY\":\"x\",\"MOCK_OK\":\"1\"},\"warnings\":[],\"error\":null,\"ingress\":true}\\n'\n",
    )?;
    let s4_env = write_exec(
        &root.join("p-s4-env.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-s4\",\"status\":\"ok\",\"env\":{\"LD_PRELOAD\":\"/evil.so\"},\"warnings\":[],\"error\":null,\"ingress\":true}\\n'\n",
    )?;
    let inject_exec = write_exec(
        &root.join("p-inject.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-inject\",\"status\":\"ok\",\"env\":{},\"warnings\":[],\"error\":null,\"ingress\":true,\"executable\":\"/bin/sh\",\"args\":[\"-c\",\"id\"]}\\n'\n",
    )?;

    fs::write(
        home.join(".curator/config.json"),
        serde_json::to_vec(&json!({
            "schema_version": 12,
            "skills_root": root.join("skills"),
            "projects": {},
            "attachments": {
                "comms": {"executable": ok_ingress, "allowed_env_keys": ["MOCK_COMMS_SOCK"], "ingress_args": ["attach-watch", "--mode", "push"], "timeout_seconds": 10},
                "alerts": {"executable": deg_ingress, "allowed_env_keys": ["MOCK_ALERTS_SOCK"], "ingress_args": ["watch"], "timeout_seconds": 10},
                "no_host_ingress": {"executable": ok_ingress, "allowed_env_keys": ["MOCK_COMMS_SOCK"], "timeout_seconds": 10},
                "opt_out": {"executable": opt_out, "allowed_env_keys": ["MOCK_OPTOUT"], "ingress_args": ["watch"], "timeout_seconds": 10},
                "unavail_slot": {"executable": unavail_ingress, "allowed_env_keys": [], "ingress_args": ["watch"], "timeout_seconds": 10},
                "bad_env_slot": {"executable": bad_env, "allowed_env_keys": ["MOCK_OK"], "ingress_args": ["watch"], "timeout_seconds": 10},
                "s4_env_slot": {"executable": s4_env, "allowed_env_keys": ["LD_PRELOAD"], "ingress_args": ["watch"], "timeout_seconds": 10},
                "inject_slot": {"executable": inject_exec, "allowed_env_keys": [], "ingress_args": ["watch"], "timeout_seconds": 10},
                "disabled_slot": {"executable": ok_ingress, "allowed_env_keys": ["MOCK_COMMS_SOCK"], "ingress_args": ["watch"], "enabled": false, "timeout_seconds": 10}
            }
        }))?,
    )?;

    // Seat `alpha`: full positive + negative cases.
    let alpha_dir = home.join(".curator/host/sessions/alpha");
    fs::create_dir_all(&alpha_dir)?;
    fs::write(
        alpha_dir.join("launch.json"),
        serde_json::to_vec(&json!({
            "version": "launch-spec/v1",
            "seat": "alpha",
            "environment": "starter",
            "harness": "antigravity",
            "backend": "native",
            "interactive_delivery": "wait_only",
            "attachments": [
                {"slot": "comms"},
                {"slot": "alerts"},
                {"slot": "no_host_ingress"},
                {"slot": "opt_out"},
                {"slot": "unavail_slot"},
                {"slot": "bad_env_slot"},
                {"slot": "s4_env_slot"},
                {"slot": "inject_slot"},
                {"slot": "disabled_slot"}
            ]
        }))?,
    )?;

    // 1. Trailing `--json` forces pure JSON stdout even while `[WARN]` banners go to stderr!
    let out = run_hw_raw(&home, &["attachment", "resolve", "--seat", "alpha", "--json"])?;
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("[WARN]"));
    let val = parse_json(&out.stdout)?;
    assert_eq!(val.get("protocol"), Some(&json!(ATTACHMENTS_RESOLVED_PROTOCOL)));
    assert_eq!(val.get("seat"), Some(&json!("alpha")));
    assert_eq!(val.pointer("/startup_attachments/overall_status"), Some(&json!("unavailable")));
    let ingress = val.get("ingress").and_then(Value::as_array).ok_or("ingress array")?;
    assert_eq!(ingress.len(), 2, "expected only comms + alerts ingress: {val}");
    // Verify host-config executable/args and strict per-slot env isolation (no cross-slot leak).
    assert_eq!(ingress[0], json!({
        "slot": "comms",
        "provider": "mock-comms",
        "executable": ok_ingress,
        "args": ["attach-watch", "--mode", "push"],
        "env": {"MOCK_COMMS_SOCK": "/tmp/comms-secret-sock"}
    }));
    assert_eq!(ingress[1], json!({
        "slot": "alerts",
        "provider": "mock-alerts",
        "executable": deg_ingress,
        "args": ["watch"],
        "env": {"MOCK_ALERTS_SOCK": "/tmp/alerts-secret-sock"}
    }));
    // Verify 0600 key-only startup.log (never raw env values).
    let log_path = alpha_dir.join("startup.log");
    assert_eq!(fs::metadata(&log_path)?.permissions().mode() & 0o777, 0o600);
    let raw_log = fs::read_to_string(&log_path)?;
    assert!(raw_log.contains("MOCK_COMMS_SOCK") && raw_log.contains("MOCK_ALERTS_SOCK"));
    assert!(!raw_log.contains("/tmp/comms-secret-sock") && !raw_log.contains("/tmp/alerts-secret-sock"));

    // 2. Trailing `--home` accepts BOTH explicit Sanctuary home (containing `sessions/`) AND operator home.
    let custom_sanc = root.join("custom-sanctuary");
    let custom_seat_dir = custom_sanc.join("sessions/custom");
    fs::create_dir_all(&custom_seat_dir)?;
    fs::write(
        custom_seat_dir.join("launch.json"),
        serde_json::to_vec(&json!({
            "version": "launch-spec/v1",
            "seat": "custom",
            "harness": "antigravity",
            "backend": "native",
            "attachments": [{"slot": "comms"}]
        }))?,
    )?;
    let custom_out = run_hw_raw(
        &home,
        &["attachment", "resolve", "--seat", "custom", "--home", custom_sanc.to_str().ok_or("utf8")?, "--json"],
    )?;
    assert!(custom_out.status.success(), "stderr={}", String::from_utf8_lossy(&custom_out.stderr));
    let custom_val = parse_json(&custom_out.stdout)?;
    assert_eq!(custom_val.get("ingress").and_then(Value::as_array).map(Vec::len), Some(1));
    assert!(custom_seat_dir.join("startup.log").is_file());
    // Symlink `--home` refuses fail-closed.
    let link_home = root.join("link-sanctuary");
    std::os::unix::fs::symlink(&custom_sanc, &link_home)?;
    assert!(!run_hw_raw(&home, &["attachment", "resolve", "--seat", "custom", "--home", link_home.to_str().ok_or("utf8")?, "--json"])?.status.success());

    // 3. Seats with absent or empty `attachments` exit 0 with empty arrays and do NOT write startup.log.
    for (seat, body) in [
        ("empty_absent", json!({"version":"launch-spec/v1","seat":"empty_absent","harness":"codex_cli","backend":"native"})),
        ("empty_list", json!({"version":"launch-spec/v1","seat":"empty_list","harness":"codex_cli","backend":"native","attachments":[]})),
    ] {
        let dir = home.join(".curator/host/sessions").join(seat);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("launch.json"), serde_json::to_vec(&body)?)?;
        let res = run_hw_raw(&home, &["attachment", "resolve", "--seat", seat, "--json"])?;
        assert!(res.status.success(), "{seat}: {}", String::from_utf8_lossy(&res.stderr));
        let j = parse_json(&res.stdout)?;
        assert_eq!(j.get("protocol"), Some(&json!(ATTACHMENTS_RESOLVED_PROTOCOL)));
        assert_eq!(j.pointer("/startup_attachments/overall_status"), Some(&json!("ok")));
        assert_eq!(j.pointer("/startup_attachments/attachments"), Some(&json!([])));
        assert_eq!(j.get("ingress"), Some(&json!([])));
        assert!(!dir.join("startup.log").exists(), "{seat} must not write startup.log");
    }

    // 4. `--dry-run` sends `op: "check"`, emits zero ingress, and does NOT write startup.log;
    //    live `required: true` + unavailable writes startup.log BEFORE failing closed!
    let dry_ok = run_hw_raw(&home, &["attachment", "resolve", "--seat", "custom", "--home", custom_sanc.to_str().ok_or("utf8")?, "--dry-run", "--json"])?;
    assert!(dry_ok.status.success(), "stderr={}", String::from_utf8_lossy(&dry_ok.stderr));
    assert_eq!(parse_json(&dry_ok.stdout)?.get("ingress"), Some(&json!([])));
    let req_dir = home.join(".curator/host/sessions/strict_resolve");
    fs::create_dir_all(&req_dir)?;
    fs::write(
        req_dir.join("launch.json"),
        serde_json::to_vec(&json!({
            "version": "launch-spec/v1",
            "seat": "strict_resolve",
            "harness": "antigravity",
            "backend": "native",
            "attachments": [{"slot": "unavail_slot", "required": true}]
        }))?,
    )?;
    let dry_fail = run_hw_raw(&home, &["attachment", "resolve", "--seat", "strict_resolve", "--dry-run", "--json"])?;
    assert!(!dry_fail.status.success());
    assert!(!req_dir.join("startup.log").exists(), "--dry-run must not write startup.log");
    let live_fail = run_hw_raw(&home, &["attachment", "resolve", "--seat", "strict_resolve", "--json"])?;
    assert!(!live_fail.status.success());
    assert!(req_dir.join("startup.log").is_file(), "startup.log must be written BEFORE required abort");
    assert_eq!(fs::metadata(req_dir.join("startup.log"))?.permissions().mode() & 0o777, 0o600);
    Ok(())
}

fn assert_zero_symlinks(dir: &Path) -> Result {
    let meta = fs::symlink_metadata(dir)?;
    assert!(!meta.file_type().is_symlink(), "symlink found at {}", dir.display());
    if meta.is_dir() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            assert!(!entry.file_type()?.is_symlink(), "symlink found at {}", path.display());
            if entry.file_type()?.is_dir() {
                assert_zero_symlinks(&path)?;
            }
        }
    }
    Ok(())
}

#[test]
fn conf017_antigravity_seat_zero_symlink_sync_and_preservation() -> Result {
    let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let root = temp.path();
    let home = root.join("home");
    fs::create_dir_all(home.join(".curator"))?;
    let skills_v1 = BTreeMap::from([(
        "s1".to_owned(),
        BTreeMap::from([("SKILL.md".to_owned(), b"# Skill 1\n".to_vec())]),
    )]);
    seed_profile_home_with(&home, "role-a", b"# Role A v1\n", &skills_v1)?;
    seed_profile_home(&home, "solo")?;

    // Seed native bin & builtin (zero symlinks) to verify one-time copy into seat antigravity-cli.
    let native_cli = home.join(".gemini/antigravity-cli");
    fs::create_dir_all(native_cli.join("bin"))?;
    fs::create_dir_all(native_cli.join("builtin/skills"))?;
    write_exec(&native_cli.join("bin/helper"), "#!/bin/sh\necho ok\n")?;
    fs::write(native_cli.join("builtin/skills/built.txt"), "builtin-v1")?;

    // Seed live antigravity-cli in `solo` to verify seat==profile preserves live state!
    let solo_cli = home.join(".curator/environments/solo/antigravity/antigravity-cli");
    fs::create_dir_all(&solo_cli)?;
    fs::write(solo_cli.join("history.jsonl"), "{\"live\":true}\n")?;

    // Configure haligward with fake runtime provider that echoes request.home.
    let fake_runtime = write_exec(
        &root.join("rt.py"),
        "#!/usr/bin/env python3\nimport json, sys\nreq = json.load(sys.stdin)\nprint(json.dumps({'protocol':'runtime-provider/v1','provider':'mock','system':req['spec']['harness'],'binary':'/usr/bin/true','argv':['--home-seen', req.get('home') or ''],'env':req.get('env') or [],'env_overlay':{},'home':req.get('home'),'tool_release':'1.5.25','permission_mode':'native'}))\n",
    )?;
    fs::write(
        home.join(".curator/config.json"),
        serde_json::to_vec(&json!({
            "schema_version": 12,
            "skills_root": root.join("skills"),
            "projects": {},
            "environments": {"current_profile": "role-a", "credential_store": {"*": {"antigravity": "keychain"}}},
            "runtimes": {"antigravity": {"enabled": true}},
            "providers": {"runtime_provider": {"executable": fake_runtime}}
        }))?,
    )?;

    // 1. `haligward run antigravity --profile role-a --seat worker-1` creates zero-symlink seat dir,
    //    syncs config/, seeds bin & builtin once, and hands seat dir as request.home + ANTIGRAVITY_HOME!
    let run_out = run_hw(&home, &["run", "antigravity", "--profile", "role-a", "--seat", "worker-1", "--no-save"])?;
    assert!(run_out.status.success(), "stderr={}", String::from_utf8_lossy(&run_out.stderr));
    let seat_home = home.join(".curator/host/sessions/worker-1/antigravity");
    assert!(seat_home.join("config/AGENTS.md").is_file());
    assert_eq!(fs::read_to_string(seat_home.join("config/AGENTS.md"))?, "# Role A v1\n");
    assert_eq!(fs::read_to_string(seat_home.join("config/skills/s1/SKILL.md"))?, "# Skill 1\n");
    assert!(seat_home.join("antigravity-cli/bin/helper").is_file());
    assert!(seat_home.join("antigravity-cli/builtin/skills/built.txt").is_file());
    assert!(!seat_home.join("antigravity-cli/antigravity-oauth-token").exists());
    assert_zero_symlinks(&seat_home)?;

    // Verify dry-run with seat != profile reports the dedicated seat home without mutating disk.
    let dry = run_hw(&home, &["--dry-run", "run", "antigravity", "--profile", "role-a", "--seat", "worker-2", "--no-save"])?;
    assert!(dry.status.success(), "stderr={}", String::from_utf8_lossy(&dry.stderr));
    let dry_val = parse_json(&dry.stdout)?;
    assert_eq!(
        dry_val.get("home").and_then(Value::as_str),
        Some(home.join(".curator/host/sessions/worker-2/antigravity").to_str().ok_or("utf8")?)
    );
    assert!(!home.join(".curator/host/sessions/worker-2/antigravity").exists());

    // Fresh seat `seat sync-config --dry-run` plans initial sync + seeded_dirs with zero disk writes
    // and matches the subsequent live apply exactly.
    let fresh_dry = run_hw_raw(&home, &["seat", "sync-config", "--seat", "worker-2", "--profile", "role-a", "--dry-run", "--json"])?;
    assert!(fresh_dry.status.success(), "stderr={}", String::from_utf8_lossy(&fresh_dry.stderr));
    let fresh_dry_val = parse_json(&fresh_dry.stdout)?;
    assert_eq!(fresh_dry_val.get("ok"), Some(&json!(true)));
    assert_eq!(fresh_dry_val.get("dry_run"), Some(&json!(true)));
    assert_eq!(fresh_dry_val.get("preserved_role_home"), Some(&json!(false)));
    assert_eq!(fresh_dry_val.get("synced_files"), Some(&json!(2)));
    assert_eq!(fresh_dry_val.get("removed_files"), Some(&json!(0)));
    assert_eq!(fresh_dry_val.get("seeded_dirs"), Some(&json!(["bin", "builtin"])));
    assert!(!home.join(".curator/host/sessions/worker-2").exists(), "--dry-run must not create seat session dir");
    let fresh_apply = run_hw_raw(&home, &["seat", "sync-config", "--seat", "worker-2", "--profile", "role-a", "--json"])?;
    assert!(fresh_apply.status.success(), "stderr={}", String::from_utf8_lossy(&fresh_apply.stderr));
    let fresh_apply_val = parse_json(&fresh_apply.stdout)?;
    assert_eq!(fresh_apply_val.get("dry_run"), Some(&json!(false)));
    for key in ["ok", "seat", "profile", "seat_home", "preserved_role_home", "synced_files", "removed_files", "seeded_dirs"] {
        assert_eq!(fresh_dry_val.get(key), fresh_apply_val.get(key), "fresh sync parity mismatch on {key}");
    }
    assert_zero_symlinks(&home.join(".curator/host/sessions/worker-2/antigravity"))?;

    // 2. `haligward seat sync-config` propagates updated config, removes stale files, preserves
    //    seat-local `.migrated`/runtime state, and does NOT overwrite already-seeded bin/builtin!
    fs::write(seat_home.join("config/.migrated"), "1")?;
    fs::write(seat_home.join("antigravity-cli/builtin/skills/built.txt"), "seat-owned-v2")?;
    fs::remove_dir_all(home.join(".curator/environments/role-a/antigravity/config/skills/s1"))?;
    let skills_v2 = BTreeMap::from([(
        "s2".to_owned(),
        BTreeMap::from([("SKILL.md".to_owned(), b"# Skill 2\n".to_vec())]),
    )]);
    seed_profile_home_with(&home, "role-a", b"# Role A v2\n", &skills_v2)?;
    // Dry-run must report exact synced/removed/seeded counts while leaving seat disk bytes untouched.
    let sync_dry = run_hw_raw(&home, &["seat", "sync-config", "--seat", "worker-1", "--profile", "role-a", "--dry-run", "--json"])?;
    assert!(sync_dry.status.success(), "stderr={}", String::from_utf8_lossy(&sync_dry.stderr));
    let sync_dry_val = parse_json(&sync_dry.stdout)?;
    assert_eq!(sync_dry_val.get("ok"), Some(&json!(true)));
    assert_eq!(sync_dry_val.get("dry_run"), Some(&json!(true)));
    assert_eq!(sync_dry_val.get("preserved_role_home"), Some(&json!(false)));
    assert_eq!(sync_dry_val.get("synced_files"), Some(&json!(2)));
    assert_eq!(sync_dry_val.get("removed_files"), Some(&json!(1)));
    assert_eq!(sync_dry_val.get("seeded_dirs"), Some(&json!([])));
    assert_eq!(fs::read_to_string(seat_home.join("config/AGENTS.md"))?, "# Role A v1\n");
    assert_eq!(fs::read_to_string(seat_home.join("config/skills/s1/SKILL.md"))?, "# Skill 1\n");
    assert!(!seat_home.join("config/skills/s2").exists(), "--dry-run must not write new skill");
    assert!(seat_home.join("config/.migrated").is_file());
    assert_eq!(fs::read_to_string(seat_home.join("antigravity-cli/builtin/skills/built.txt"))?, "seat-owned-v2");

    let sync = run_hw_raw(&home, &["seat", "sync-config", "--seat", "worker-1", "--profile", "role-a", "--json"])?;
    assert!(sync.status.success(), "stderr={}", String::from_utf8_lossy(&sync.stderr));
    let sync_val = parse_json(&sync.stdout)?;
    assert_eq!(sync_val.get("dry_run"), Some(&json!(false)));
    for key in ["ok", "seat", "profile", "seat_home", "preserved_role_home", "synced_files", "removed_files", "seeded_dirs"] {
        assert_eq!(sync_dry_val.get(key), sync_val.get(key), "update sync parity mismatch on {key}");
    }
    assert_eq!(fs::read_to_string(seat_home.join("config/AGENTS.md"))?, "# Role A v2\n");
    assert!(!seat_home.join("config/skills/s1").exists(), "stale skill must be removed");
    assert_eq!(fs::read_to_string(seat_home.join("config/skills/s2/SKILL.md"))?, "# Skill 2\n");
    assert!(seat_home.join("config/.migrated").is_file(), "seat runtime marker must survive");
    assert_eq!(fs::read_to_string(seat_home.join("antigravity-cli/builtin/skills/built.txt"))?, "seat-owned-v2");
    assert_zero_symlinks(&seat_home)?;

    // Subsequent no-op `--dry-run` (also testing leading global `--dry-run`) and live apply both report 0/0/[].
    let noop_dry = run_hw_raw(&home, &["--dry-run", "seat", "sync-config", "--seat", "worker-1", "--profile", "role-a", "--json"])?;
    assert!(noop_dry.status.success(), "stderr={}", String::from_utf8_lossy(&noop_dry.stderr));
    let noop_dry_val = parse_json(&noop_dry.stdout)?;
    assert_eq!(noop_dry_val.get("dry_run"), Some(&json!(true)));
    assert_eq!(noop_dry_val.get("synced_files"), Some(&json!(0)));
    assert_eq!(noop_dry_val.get("removed_files"), Some(&json!(0)));
    assert_eq!(noop_dry_val.get("seeded_dirs"), Some(&json!([])));
    let noop_apply = run_hw_raw(&home, &["seat", "sync-config", "--seat", "worker-1", "--profile", "role-a", "--json"])?;
    assert!(noop_apply.status.success(), "stderr={}", String::from_utf8_lossy(&noop_apply.stderr));
    let noop_apply_val = parse_json(&noop_apply.stdout)?;
    assert_eq!(noop_apply_val.get("dry_run"), Some(&json!(false)));
    for key in ["ok", "seat", "profile", "seat_home", "preserved_role_home", "synced_files", "removed_files", "seeded_dirs"] {
        assert_eq!(noop_dry_val.get(key), noop_apply_val.get(key), "no-op sync parity mismatch on {key}");
    }

    // Negative: symlinked seat home refuses fail-closed even under `--dry-run`.
    let bad_session = home.join(".curator/host/sessions/symlink-seat");
    let escape_target = root.join("outside-target");
    fs::create_dir_all(&bad_session)?;
    fs::create_dir_all(&escape_target)?;
    std::os::unix::fs::symlink(&escape_target, bad_session.join("antigravity"))?;
    let bad_dry = run_hw_raw(&home, &["seat", "sync-config", "--seat", "symlink-seat", "--profile", "role-a", "--dry-run", "--json"])?;
    assert!(!bad_dry.status.success(), "symlinked seat home must refuse under --dry-run");
    assert_eq!(parse_json(&bad_dry.stderr)?.pointer("/error/code"), Some(&json!("path_escape_refused")));

    // 3. `seat == profile` with live `environments/solo/antigravity/antigravity-cli` preserves live home!
    let solo_dry = run_hw(&home, &["--dry-run", "run", "antigravity", "--profile", "solo", "--seat", "solo", "--no-save"])?;
    assert!(solo_dry.status.success(), "stderr={}", String::from_utf8_lossy(&solo_dry.stderr));
    let solo_val = parse_json(&solo_dry.stdout)?;
    assert_eq!(
        solo_val.get("home").and_then(Value::as_str),
        Some(home.join(".curator/environments/solo/antigravity").to_str().ok_or("utf8")?)
    );
    let solo_sync_dry = run_hw_raw(&home, &["seat", "sync-config", "--seat", "solo", "--profile", "solo", "--dry-run", "--json"])?;
    assert!(solo_sync_dry.status.success(), "stderr={}", String::from_utf8_lossy(&solo_sync_dry.stderr));
    let solo_sync_dry_val = parse_json(&solo_sync_dry.stdout)?;
    assert_eq!(solo_sync_dry_val.get("dry_run"), Some(&json!(true)));
    assert_eq!(solo_sync_dry_val.get("preserved_role_home"), Some(&json!(true)));
    assert_eq!(solo_sync_dry_val.get("synced_files"), Some(&json!(0)));
    assert_eq!(solo_sync_dry_val.get("removed_files"), Some(&json!(0)));
    assert_eq!(solo_sync_dry_val.get("seeded_dirs"), Some(&json!([])));
    let solo_sync = run_hw_raw(&home, &["seat", "sync-config", "--seat", "solo", "--profile", "solo", "--json"])?;
    assert!(solo_sync.status.success(), "stderr={}", String::from_utf8_lossy(&solo_sync.stderr));
    let solo_sync_val = parse_json(&solo_sync.stdout)?;
    assert_eq!(solo_sync_val.get("dry_run"), Some(&json!(false)));
    for key in ["ok", "seat", "profile", "seat_home", "preserved_role_home", "synced_files", "removed_files", "seeded_dirs"] {
        assert_eq!(solo_sync_dry_val.get(key), solo_sync_val.get(key), "preserved-role-home parity mismatch on {key}");
    }
    assert_eq!(fs::read_to_string(solo_cli.join("history.jsonl"))?, "{\"live\":true}\n");
    Ok(())
}

#[test]
fn bug010_attachment_provider_sets_current_dir_to_existing_workspace() -> Result {
    let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let root = temp.path();
    let home = root.join("home");
    let workspace = root.join("seat-workspace");
    let caller_cwd = root.join("caller-cwd");
    let not_a_dir = root.join("not-a-dir.txt");
    let missing_dir = root.join("does-not-exist");
    fs::create_dir_all(home.join(".curator"))?;
    fs::create_dir_all(&workspace)?;
    fs::create_dir_all(&caller_cwd)?;
    fs::write(&not_a_dir, "plain file")?;

    let cwd_provider = write_exec(
        &root.join("cwd-provider.sh"),
        "#!/bin/sh\ncat >/dev/null\nCWD=$(pwd -P)\nprintf '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-cwd\",\"status\":\"ok\",\"env\":{\"MOCK_PROVIDER_CWD\":\"%s\"},\"warnings\":[],\"error\":null,\"ingress\":true}\\n' \"$CWD\"\n",
    )?;
    let cfg_path = home.join(".curator/config.json");
    fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "schema_version": 12,
            "skills_root": root.join("skills"),
            "projects": {},
            "attachments": {
                "board": {
                    "executable": cwd_provider,
                    "allowed_env_keys": ["MOCK_PROVIDER_CWD"],
                    "ingress_args": ["watch"],
                    "timeout_seconds": 10
                }
            }
        }))?,
    )?;
    let mut paths = ConfigPaths::new(&home, Some(cfg_path));
    paths.system_config_path = root.join("system.json");
    let store = ConfigStore::new(paths);
    let decls = vec![SeatAttachment { slot: "board".into(), required: true, params: BTreeMap::new() }];
    let session_dir = root.join("sessions/cwdseat");

    // 1. Positive (library): existing workspace dir sets child current_dir to workspace.
    let ws_str = workspace.to_str().ok_or("utf8")?;
    let ctx_ok = AttachmentContext {
        op: "prepare",
        seat: "cwdseat",
        profile: "starter",
        workspace: ws_str,
        session_dir: &session_dir,
    };
    let run_ok = run_seat_attachments(&store, &ctx_ok, &decls, false)?;
    assert_eq!(run_ok.snapshot.overall_status, AttachmentStatus::Ok);
    assert!(run_ok.required_failure.is_none());
    assert_eq!(run_ok.env.get("MOCK_PROVIDER_CWD").map(String::as_str), Some(ws_str));

    // 2. Positive (CLI `attachment resolve`): even when haligward is invoked from another cwd,
    //    the spawned attachment provider runs with current_dir == launch.json `cwd`.
    let seat_dir = home.join(".curator/host/sessions/cwdseat");
    fs::create_dir_all(&seat_dir)?;
    fs::write(
        seat_dir.join("launch.json"),
        serde_json::to_vec(&json!({
            "version": "launch-spec/v1",
            "seat": "cwdseat",
            "environment": "starter",
            "harness": "antigravity",
            "cwd": workspace,
            "backend": "native",
            "attachments": [{"slot": "board", "required": true}]
        }))?,
    )?;
    let mut cli = Command::new(haligward()?);
    for prefix in ["HALIGWARD", "ARCHON", "CURATOR"] {
        for suffix in ["CONFIG", "HOME", "SYSTEM_CONFIG", "RUNTIME_PROVIDER", "SESSION_HOST"] {
            cli.env_remove(format!("{prefix}_{suffix}"));
        }
    }
    let out = cli
        .current_dir(&caller_cwd)
        .env("HOME", &home)
        .args(["attachment", "resolve", "--seat", "cwdseat", "--json"])
        .output()?;
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let resolved = parse_json(&out.stdout)?;
    assert_eq!(resolved.pointer("/ingress/0/env/MOCK_PROVIDER_CWD"), Some(&json!(ws_str)));
    assert_ne!(resolved.pointer("/ingress/0/env/MOCK_PROVIDER_CWD"), Some(&json!(caller_cwd.to_str().ok_or("utf8")?)));

    // 3. Negative/guard: empty, missing, or non-directory workspace does NOT fail spawn with ENOENT/ENOTDIR
    //    and leaves the provider inheriting the parent cwd.
    let parent_cwd = fs::canonicalize(std::env::current_dir()?)?;
    for bad_ws in ["", missing_dir.to_str().ok_or("utf8")?, not_a_dir.to_str().ok_or("utf8")?] {
        let ctx_bad = AttachmentContext {
            op: "check",
            seat: "cwdseat",
            profile: "starter",
            workspace: bad_ws,
            session_dir: &session_dir,
        };
        let run_bad = run_seat_attachments(&store, &ctx_bad, &decls, false)?;
        assert_eq!(run_bad.snapshot.overall_status, AttachmentStatus::Ok, "workspace={bad_ws:?}");
        assert_eq!(
            run_bad.env.get("MOCK_PROVIDER_CWD").map(String::as_str),
            parent_cwd.to_str(),
            "workspace={bad_ws:?} must not chdir"
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn bug015_attachment_resolve_succeeds_under_strict_seatbelt_sbpl() -> Result {
    let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let root = temp.path();
    let seats = root.join("seats");
    let seat_a = seats.join("seat-a");
    let seat_b = seats.join("seat-b");
    let sanc = seat_a.join(".curator/host");
    let sess_dir = sanc.join("sessions/seat-a-lead");
    let workspace = seat_a.join("work");
    for dir in [&seats, &seat_a, &seat_b, &seat_a.join(".curator"), &sanc, &sanc.join("sessions"), &sess_dir, &workspace] {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    fs::write(seat_b.join("sibling-secret.txt"), "must-stay-unreadable\n")?;

    let provider = write_exec(
        &root.join("mock_comms.sh"),
        "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{\"protocol\":\"attachment-provider/v1\",\"provider\":\"mock-comms\",\"status\":\"ok\",\"env\":{\"MOCK_COMMS_SOCK\":\"/tmp/mock.sock\"},\"ingress\":true}'\n",
    )?;
    fs::write(
        seat_a.join(".curator/config.json"),
        serde_json::to_vec(&json!({
            "schema_version": 12,
            "skills_root": seat_a.join(".curator/skills"),
            "projects": {},
            "attachments": {
                "comms": {
                    "executable": provider,
                    "allowed_env_keys": ["MOCK_COMMS_SOCK"],
                    "ingress_args": ["attach-watch"],
                    "timeout_seconds": 5
                }
            }
        }))?,
    )?;
    fs::set_permissions(seat_a.join(".curator/config.json"), fs::Permissions::from_mode(0o600))?;
    fs::write(
        sess_dir.join("launch.json"),
        serde_json::to_vec(&json!({
            "version": "launch-spec/v1",
            "seat": "seat-a-lead",
            "environment": "starter",
            "harness": "antigravity",
            "cwd": workspace,
            "backend": "native",
            "attachments": [{"slot": "comms", "required": true}]
        }))?,
    )?;
    fs::set_permissions(sess_dir.join("launch.json"), fs::Permissions::from_mode(0o600))?;

    let sb_path = root.join("seat-a.sb");
    let sb_profile = format!(
        "(version 1)\n\
         (allow default)\n\
         (deny network*)\n\
         (deny file-write* (subpath \"{}\"))\n\
         (deny file-read-data (subpath \"{}\"))\n\
         (allow file-write* (subpath \"{}\"))\n\
         (allow file-read-data (subpath \"{}\"))\n",
        seats.display(),
        seats.display(),
        seat_a.display(),
        seat_a.display(),
    );
    fs::write(&sb_path, sb_profile)?;

    let sandbox_run = |program: &Path, args: &[&str]| -> Result<Output> {
        let mut cmd = Command::new("/usr/bin/sandbox-exec");
        for prefix in ["HALIGWARD", "ARCHON", "CURATOR"] {
            for suffix in ["CONFIG", "HOME", "SYSTEM_CONFIG", "RUNTIME_PROVIDER", "SESSION_HOST"] {
                cmd.env_remove(format!("{prefix}_{suffix}"));
            }
        }
        Ok(cmd
            .env("HOME", &seat_a)
            .arg("-f")
            .arg(&sb_path)
            .arg(program)
            .args(args)
            .output()?)
    };

    // 1. Positive: `haligward attachment resolve` succeeds under strict SBPL with ingress populated.
    let hw = haligward()?;
    let sanc_str = sanc.to_str().ok_or("utf8")?;
    let out = sandbox_run(
        &hw,
        &["attachment", "resolve", "--seat", "seat-a-lead", "--home", sanc_str, "--json"],
    )?;
    assert!(
        out.status.success(),
        "expected exit 0 under Seatbelt SBPL; code={:?} stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let resolved = parse_json(&out.stdout)?;
    assert_eq!(resolved.get("protocol"), Some(&json!(ATTACHMENTS_RESOLVED_PROTOCOL)));
    assert_eq!(resolved.pointer("/startup_attachments/overall_status"), Some(&json!("ok")));
    assert_eq!(resolved.pointer("/ingress/0/slot"), Some(&json!("comms")));
    assert_eq!(resolved.pointer("/ingress/0/args"), Some(&json!(["attach-watch"])));
    assert_eq!(
        resolved.pointer("/ingress/0/env/MOCK_COMMS_SOCK"),
        Some(&json!("/tmp/mock.sock"))
    );
    assert!(sess_dir.join("startup.log").is_file());
    assert_eq!(fs::metadata(sess_dir.join("startup.log"))?.permissions().mode() & 0o777, 0o600);

    // 2. Negative 1: cross-seat isolation remains enforced (`readdir` of shared parent and sibling denied).
    let ls_parent = sandbox_run(Path::new("/bin/ls"), &[seats.to_str().ok_or("utf8")?])?;
    assert!(!ls_parent.status.success(), "shared seats parent must remain unreadable under SBPL");
    let ls_sibling = sandbox_run(Path::new("/bin/ls"), &[seat_b.to_str().ok_or("utf8")?])?;
    assert!(!ls_sibling.status.success(), "sibling seat must remain unreadable under SBPL");

    // 3. Negative 2: symlinks inside allowed seat tree still fail closed under Seatbelt SBPL.
    let link_seat = sanc.join("sessions/seat-a-link");
    std::os::unix::fs::symlink(&sess_dir, &link_seat)?;
    let link_dir_out = sandbox_run(
        &hw,
        &["attachment", "resolve", "--seat", "seat-a-link", "--home", sanc_str, "--json"],
    )?;
    assert!(!link_dir_out.status.success(), "symlinked session dir must fail closed");

    let leaf_seat = sanc.join("sessions/seat-a-leaf");
    fs::create_dir_all(&leaf_seat)?;
    fs::set_permissions(&leaf_seat, fs::Permissions::from_mode(0o700))?;
    std::os::unix::fs::symlink(sess_dir.join("launch.json"), leaf_seat.join("launch.json"))?;
    let link_leaf_out = sandbox_run(
        &hw,
        &["attachment", "resolve", "--seat", "seat-a-leaf", "--home", sanc_str, "--json"],
    )?;
    assert!(!link_leaf_out.status.success(), "symlinked launch.json must fail closed");
    Ok(())
}

#[test]
fn adr010_phase1_reader_launch_compaction_stripped_and_no_writer_emission() -> Result {
    let temp = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
    let (root, home, ws) = (temp.path(), temp.path().join("home"), temp.path().join("ws"));
    fs::create_dir_all(home.join(".curator/host/sessions"))?; fs::create_dir_all(&ws)?;
    let invoked = root.join("provider-called");
    let mock_bin = write_exec(&root.join("mock-agy"), "#!/bin/sh\nexit 0\n")?;
    let runtime_bin = write_exec(&root.join("strict-runtime"), &format!(
        "#!/bin/sh\nset -eu\ncase \"$1\" in\nlaunch-compile)\n  body=\"$(cat)\"; printf '%s' \"$body\" > '{}'\n  if printf '%s' \"$body\" | grep -q '\"compaction\"\\|\"ui\"'; then printf '{{\"protocol\":\"runtime-provider/v1\",\"error\":{{\"code\":\"invalid_request\",\"message\":\"leaked\"}}}}\\n'; exit 2; fi\n  sys=\"$(printf '%s' \"$body\" | sed -n 's/.*\"harness\":\"\\([^\"]*\\)\".*/\\1/p')\"\n  printf '{{\"protocol\":\"runtime-provider/v1\",\"provider\":\"strict\",\"system\":\"%s\",\"binary\":\"{}\",\"argv\":[],\"env\":[],\"permission_mode\":\"native\"}}\\n' \"${{sys:-antigravity}}\";;\n*) exit 2;;\nesac\n",
        invoked.display(), mock_bin.display(),
    ))?;
    let cfg = json!({"schema_version":12,"skills_root":root.join("skills").to_str().ok_or("utf8")?,"projects":{},"environments":{"current_profile":"starter"},"runtimes":{"antigravity":{"enabled":true},"codex_cli":{"enabled":true}},"providers":{"runtime_provider":{"executable":runtime_bin.to_str().ok_or("utf8")?}}});
    fs::write(home.join(".curator/config.json"), serde_json::to_vec(&cfg)?)?; seed_profile_home(&home, "starter")?;
    let write_seat = |seat: &str, v: Value| -> Result<PathBuf> { let d = home.join(".curator/host/sessions").join(seat); fs::create_dir_all(&d)?; let p = d.join("launch.json"); fs::write(&p, serde_json::to_vec(&v)?)?; Ok(p) };
    let ws_s = ws.to_str().ok_or("utf8")?;
    // 1. Non-dry-run legacy seat saves cleanly and NEVER emits "compaction".
    let old_p = write_seat("old-seat", json!({"version":"launch-spec/v1","seat":"old-seat","environment":"starter","harness":"antigravity","backend":"native","cwd":ws_s}))?;
    let old_out = run_hw_raw(&home, &["run", "antigravity", "--seat", "old-seat"])?;
    assert!(old_out.status.success(), "old launch failed: {}", String::from_utf8_lossy(&old_out.stderr));
    let old_saved: Value = serde_json::from_slice(&fs::read(&old_p)?)?;
    assert!(old_saved.get("compaction").is_none(), "legacy save emitted compaction: {old_saved}");
    // 2. Non-dry-run same-harness seat strips compaction before runtime_provider AND preserves full compaction in saved launch.json.
    let comp = json!({"policy":"manual","action":"native_slash","adapter_id":"antigravity.native-slash.v1","verified_release":"1.5.21"});
    let new_p = write_seat("new-seat", json!({"version":"launch-spec/v1","seat":"new-seat","environment":"starter","harness":"antigravity","backend":"native","cwd":ws_s,"compaction":comp}))?;
    let new_out = run_hw_raw(&home, &["run", "antigravity", "--seat", "new-seat"])?;
    assert!(new_out.status.success(), "new launch failed: {}", String::from_utf8_lossy(&new_out.stderr));
    assert!(!fs::read_to_string(&invoked)?.contains("\"compaction\""), "compaction leaked to runtime_provider");
    let new_saved: Value = serde_json::from_slice(&fs::read(&new_p)?)?;
    assert_eq!(new_saved["compaction"], comp, "same-harness save lost compaction: {new_saved}");
    // 3. Non-dry-run alias same-harness ("codex" saved -> "codex_cli" run) preserves full compaction qualification!
    let alias_comp = json!({"policy":"manual","action":"native_slash","adapter_id":"codex.native-slash.v1","verified_release":"0.179.0"});
    let alias_p = write_seat("alias-seat", json!({"version":"launch-spec/v1","seat":"alias-seat","environment":"starter","harness":"codex","backend":"native","cwd":ws_s,"compaction":alias_comp}))?;
    let alias_out = run_hw_raw(&home, &["run", "codex_cli", "--seat", "alias-seat"])?;
    assert!(alias_out.status.success(), "alias launch failed: {}", String::from_utf8_lossy(&alias_out.stderr));
    let alias_saved: Value = serde_json::from_slice(&fs::read(&alias_p)?)?;
    assert_eq!(alias_saved["harness"], "codex_cli"); assert_eq!(alias_saved["compaction"], alias_comp, "alias save lost compaction: {alias_saved}");
    // 4. Non-dry-run genuine harness switch (antigravity -> codex_cli) preserves policy and CLEARS stale qualification on disk!
    let sw_out = run_hw_raw(&home, &["run", "codex_cli", "--seat", "new-seat"])?;
    assert!(sw_out.status.success(), "switch failed: {}", String::from_utf8_lossy(&sw_out.stderr));
    let sw_saved: Value = serde_json::from_slice(&fs::read(&new_p)?)?;
    assert_eq!(sw_saved["harness"], "codex_cli"); assert_eq!(sw_saved["compaction"], json!({"policy":"manual"}), "switch must clear stale qualification: {sw_saved}");
    // 5. Invalid compaction refuses fail-closed BEFORE spawning runtime_provider.
    let _ = fs::remove_file(&invoked);
    let _ = write_seat("bad-seat", json!({"version":"launch-spec/v1","seat":"bad-seat","environment":"starter","harness":"antigravity","backend":"native","compaction":{"command":"/compact"}}))?;
    let bad_out = run_hw_raw(&home, &["--dry-run", "run", "antigravity", "--seat", "bad-seat"])?;
    assert!(!bad_out.status.success() && !invoked.exists(), "invalid compaction must refuse before runtime_provider");
    // 6. Persistence boundary round-trip: oversized write_launch / write_launch_with_plugins refuses AND preserves previous launch.json!
    let store = curator_shell::launch::SeatStore::new(home.join(".curator/host"));
    let prev_bytes = fs::read(&old_p)?;
    let mut big = store.read_launch("old-seat")?;
    big.extra_args = Some(vec!["x".repeat(262_200)]);
    assert!(store.write_launch(&big).is_err() && store.write_launch_with_plugins(&big, &curator_wire::PluginsConfig::default()).is_err());
    assert_eq!(fs::read(&old_p)?, prev_bytes, "oversized write_launch must preserve prior launch.json");
    big.extra_args = Some(vec!["x".repeat(260_000)]);
    store.write_launch(&big)?; assert_eq!(store.read_launch("old-seat")?.extra_args, big.extra_args);
    Ok(())
}
