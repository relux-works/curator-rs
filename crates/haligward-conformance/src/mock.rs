//! Gate 2: executable mock providers for all six roles behind `ProviderRunner`, including the
//! drop-in `skill-runtime/v1` mock `figaruntime` (`SPEC-023` `HW-PROV-010..012`).
mod signed;
use crate::{
    outcome::{Expect, check_outcome, outcome},
    probe,
    sandbox::{temp_dir, write_file},
    shell_cases::store_at,
};
use haligward_core::{Harness, ProviderRole};
use haligward_shell::{
    config_store::{ConfigOp, ConfigStore},
    providers::{BoundSkillRuntimeRequest, ProviderRunner},
};
use haligward_wire::providers_wire::{SKILL_RUNTIME_PROTOCOL, SkillRuntimeExecRequest};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tempfile::TempDir;

/// `(role, mock executable, protocol identifier)`.
pub const ROLES: [(ProviderRole, &str, &str); 6] = [
    (
        ProviderRole::RuntimeProvider,
        "figantheon",
        "runtime-provider/v1",
    ),
    (ProviderRole::SessionHost, "figantuary", "session-host/v1"),
    (ProviderRole::SeatProvider, "figaseat", "seat-provider/v1"),
    (
        ProviderRole::CapabilityProxy,
        "figaproxy",
        "capability-proxy/v1",
    ),
    (ProviderRole::EgressFirewall, "figafw", "egress-firewall/v1"),
    (
        ProviderRole::SkillRuntime,
        "figaruntime",
        "skill-runtime/v1",
    ),
];

/// Every scenario Gate 2 executes; JSON vectors may only name these.
pub const SCENARIOS: [&str; 11] = [
    // Historical id kept stable for existing vectors; it covers every role in [`ROLES`].
    "five_roles",
    "disabled_roles",
    "env_override_hardened",
    "overflow_stdout",
    "overflow_stderr",
    "exact_cap_accepted",
    "allowlist",
    "wrong_protocol",
    "config_error_closes",
    "skill_runtime_opt_in",
    "figaruntime_drop_in",
];

pub struct Lab {
    pub temp: TempDir,
    pub store: ConfigStore,
}

impl Lab {
    pub fn new() -> Result<Self, String> {
        let temp = temp_dir()?;
        let store = store_at(temp.path());
        Ok(Self { temp, store })
    }

    pub fn script(&self, name: &str, body: &str) -> Result<String, String> {
        let path = self.temp.path().join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n"))
            .map_err(|e| format!("script {name}: {e}"))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
        Ok(path.to_string_lossy().into_owned())
    }

    /// Registers `role`; a skill runtime also gets the operator `script_interpreters.sh-v1` pin
    /// that [`skill_request`] names, since `HW-PROV-011` refuses every unpinned interpreter.
    pub fn register(&self, role: ProviderRole, entry: Value) -> Result<(), String> {
        let entry = serde_json::from_value(entry).map_err(|e| format!("entry: {e}"))?;
        self.store
            .apply_edit(ConfigOp::SetProvider(role, entry), false)
            .map_err(|e| format!("register: {}", e.code()))?;
        if matches!(role, ProviderRole::SkillRuntime) {
            let pin = ConfigOp::SetTop("script_interpreters".into(), json!({"sh-v1": "/bin/sh"}));
            self.store
                .apply_edit(pin, false)
                .map_err(|e| format!("pin: {}", e.code()))?;
        }
        Ok(())
    }

    pub fn runner(&self) -> ProviderRunner {
        ProviderRunner::new(self.store.clone())
    }
}

fn echo_script(proto: &str, role: &str) -> String {
    format!(
        "n=$(cat | wc -c | tr -d ' ')\nprintf '{{\"protocol\":\"%s\",\"role\":\"%s\",\"argv\":\"%s\",\"stdin_bytes\":%s}}' '{proto}' '{role}' \"$*\" \"$n\""
    )
}

fn refusal<T: std::fmt::Debug, E: crate::outcome::Coded>(
    r: Result<T, E>,
    verdict: &str,
    code: &str,
) -> Result<(), String> {
    check_outcome(
        &outcome(&r),
        &Expect {
            verdict: verdict.into(),
            code: Some(code.into()),
            value: None,
        },
    )
}

/// Every role in [`ROLES`] answers through `ProviderRunner` once configured.
fn every_role() -> Result<(), String> {
    let lab = Lab::new()?;
    for (role, exe, proto) in ROLES {
        let path = lab.script(exe, &echo_script(proto, exe))?;
        lab.register(role, json!({"executable": path, "timeout_seconds": 10}))?;
        let args = vec!["status".to_owned(), "--probe".to_owned()];
        let input = b"conformance-input";
        let answer = lab
            .runner()
            .invoke_role(role, &args, input)
            .map_err(|e| format!("{exe}: {}", e.code()))?;
        let want = json!({"protocol": proto, "role": exe, "argv": "status --probe", "stdin_bytes": input.len()});
        if answer != want {
            return Err(format!("{exe}: envelope {answer} != {want}"));
        }
    }
    // The typed runtime-provider surface accepts the same executable.
    let runtime = lab
        .runner()
        .runtime_capabilities(Some(Harness::CodexCli))
        .map_err(|e| e.code().to_owned())?;
    if runtime.get("protocol") != Some(&json!("runtime-provider/v1")) {
        return Err("runtime provider envelope lost its protocol".into());
    }
    Ok(())
}

fn disabled_roles() -> Result<(), String> {
    let lab = Lab::new()?;
    for (role, exe, proto) in ROLES {
        let path = lab.script(exe, &echo_script(proto, exe))?;
        lab.register(role, json!({"executable": path, "enabled": false}))?;
        refusal(
            lab.runner().invoke_role(role, &[], &[]),
            "Refuse",
            "provider_disabled",
        )?;
        // Positive control: re-enabling the same executable works, so the refusal is not blanket.
        lab.register(role, json!({"executable": path, "enabled": true}))?;
        lab.runner()
            .invoke_role(role, &[], &[])
            .map_err(|e| format!("{exe} re-enabled: {}", e.code()))?;
    }
    Ok(())
}

/// Deadline of the 1 MiB stream scenarios. `run_bounded` empties each pipe per 1 ms poll, but a
/// loaded host can still stall the writer; these scenarios assert the byte cap, never the deadline.
const STREAM_TIMEOUT_SECONDS: u32 = 120;

fn overflow(stream: &str) -> Result<(), String> {
    let lab = Lab::new()?;
    let redirect = if stream == "stderr" { " >&2" } else { "" };
    let path = lab.script("overflow", &format!("head -c 1048577 /dev/zero{redirect}"))?;
    lab.register(
        ProviderRole::RuntimeProvider,
        json!({"executable": path, "timeout_seconds": STREAM_TIMEOUT_SECONDS}),
    )?;
    refusal(
        lab.runner()
            .invoke_role(ProviderRole::RuntimeProvider, &[], &[]),
        "Close",
        "provider_response_overflow",
    )
}

fn exact_cap() -> Result<(), String> {
    let lab = Lab::new()?;
    let path = lab.script(
        "cap",
        "printf '{}'; head -c 1048574 /dev/zero | tr '\\000' ' '",
    )?;
    lab.register(
        ProviderRole::SessionHost,
        json!({"executable": path, "timeout_seconds": STREAM_TIMEOUT_SECONDS}),
    )?;
    let value = lab
        .runner()
        .invoke_role(ProviderRole::SessionHost, &[], &[])
        .map_err(|e| e.code().to_owned())?;
    if value == json!({}) {
        Ok(())
    } else {
        Err("exactly 1 MiB must be accepted unchanged".into())
    }
}

fn wrong_protocol() -> Result<(), String> {
    let lab = Lab::new()?;
    let path = lab.script("wrong", "printf '%s' '{\"protocol\":\"wrong/v1\"}'")?;
    lab.register(
        ProviderRole::RuntimeProvider,
        json!({"executable": path, "timeout_seconds": 10}),
    )?;
    refusal(
        lab.runner().runtime_capabilities(None),
        "Close",
        "provider_invalid_response",
    )?;
    // `CONF-014-05 (j)`: a skill runtime answering with a foreign envelope closes too.
    lab.register(
        ProviderRole::SkillRuntime,
        json!({"executable": path, "timeout_seconds": 10}),
    )?;
    refusal(
        lab.runner().skill_runtime_capabilities(None),
        "Close",
        "provider_invalid_response",
    )
}

fn config_error() -> Result<(), String> {
    let lab = Lab::new()?;
    write_file(lab.temp.path(), ".haligward/config.json", b"{broken")?;
    refusal(
        lab.runner().resolve(ProviderRole::RuntimeProvider, None),
        "Close",
        "config_unavailable",
    )
}

/// Every capability bit a `skill-runtime/v1` provider can enforce (`HW-CORE-012`).
pub const ALL_ENFORCES: [&str; 5] = ["env_read", "secrets", "exec", "network", "filesystem"];

/// A `capabilities` reply advertising `policies`, `drivers` and `enforces`.
pub fn skill_caps(policies: &[&str], drivers: &[&str], enforces: &[&str]) -> Value {
    json!({
        "protocol": SKILL_RUNTIME_PROTOCOL, "provider": "figaruntime", "policies": policies,
        "drivers": drivers, "interpreters": ["python3-v1", "sh-v1"], "enforces": enforces,
        "attests": {"env_clear": true, "cwd_confined": true, "argv_only": true},
        "limits": {"max_timeout_seconds": 300, "max_output_bytes": 131072}
    })
}

/// Writes a drop-in `skill-runtime/v1` mock answering `capabilities` with `caps`. Every
/// `check`/`exec` appends `"<op> <request>"` to the returned log, so a test can prove which
/// requests reached the provider and that refused ones never did.
pub fn figaruntime(lab: &Lab, name: &str, caps: &Value) -> Result<(String, PathBuf), String> {
    let log = lab.temp.path().join(format!("{name}.log"));
    let done = json!({"protocol": SKILL_RUNTIME_PROTOCOL, "exit_code": 0, "signal": null,
        "timed_out": false, "stdout": "figaruntime-ok", "stderr": "", "duration_ms": 1});
    let checked = json!({"protocol": SKILL_RUNTIME_PROTOCOL, "ok": true});
    let body = [
        format!("log='{}'", log.display()),
        "case \"$1\" in".to_owned(),
        format!("capabilities) printf '%s' '{caps}' ;;"),
        "check|exec) printf '%s ' \"$1\" >> \"$log\"; cat >> \"$log\"; echo >> \"$log\"".to_owned(),
        format!(
            "  if [ \"$1\" = check ]; then printf '%s' '{checked}'; else printf '%s' '{done}'; fi ;;"
        ),
        "*) exit 3 ;;".to_owned(),
        "esac".to_owned(),
    ];
    Ok((lab.script(name, &body.join("\n"))?, log))
}

/// One `exec`/`check` request in `mode`; it declares no capability, so the provider must
/// enforce all five bits. Its argv (`; touch pwn`) is opaque request data to the gate.
pub fn skill_request(mode: &str) -> Result<SkillRuntimeExecRequest, String> {
    serde_json::from_value(json!({
        "mode": mode, "interpreter": "sh-v1", "interpreter_path": "/bin/sh",
        "skill_root": "/opt/example/skills/tool", "script": "scripts/run.sh",
        "script_sha256": "0".repeat(64), "args": ["; touch pwn"], "cwd": "/opt/example/project",
        "project_root": "/opt/example/project", "env": {},
        "capabilities": {"network": [], "filesystem": [], "exec": [], "env_read": [], "secrets": []},
        "timeout_seconds": 10, "max_output_bytes": 4096
    }))
    .map_err(|e| format!("skill request {mode:?}: {e}"))
}

pub fn bound_skill(mode: &str) -> Result<BoundSkillRuntimeRequest, String> {
    signed::bind(&skill_request(mode)?, b"exit 0").map_err(|e| e.to_string())
}

fn exec(lab: &Lab, mode: &str) -> Result<(), String> {
    let response = lab
        .runner()
        .skill_runtime_exec(&bound_skill(mode)?, None)
        .map_err(|e| format!("{mode}: {}", e.code()))?;
    if response.stdout == "figaruntime-ok" && response.exit_code == Some(0) {
        Ok(())
    } else {
        Err(format!("{mode}: unexpected exec reply {response:?}"))
    }
}

fn refused_exec(
    lab: &Lab,
    mode: &str,
    verdict: &str,
    code: &str,
) -> Result<(), String> {
    let r = lab.runner().skill_runtime_exec(&bound_skill(mode)?, None);
    refusal(r, verdict, code).map_err(|e| format!("{mode}: {e}"))
}

/// `(op, mode)` of every request a [`figaruntime`] mock logged, in order.
pub fn logged(log: &Path) -> Result<Vec<(String, String)>, String> {
    let text = match fs::read_to_string(log) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("mock log: {e}")),
    };
    text.lines()
        .map(|line| {
            let (op, request) = line.split_once(' ').ok_or("mock log line without op")?;
            let request: Value =
                serde_json::from_str(request).map_err(|e| format!("mock log: {e}"))?;
            let mode = request
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or_default();
            Ok((op.to_owned(), mode.to_owned()))
        })
        .collect()
}

/// `HW-PROV-010`: the skill runtime is opt-in. Zero config refuses `unsupported_executable_skill`
/// even with a runtime binary at the documented home-bin fallback, while a non-opt-in role
/// resolves zero-config (positive control). Config, or an explicit executable, opts in; a
/// disabled entry is not configured. No refused path ever spawns the provider.
fn skill_runtime_opt_in() -> Result<(), String> {
    let lab = Lab::new()?;
    let caps = skill_caps(&["script-worker-v1"], &[], &ALL_ENFORCES);
    let (path, log) = figaruntime(&lab, "figaruntime", &caps)?;
    let home_bin = lab.temp.path().join(".local/bin");
    fs::create_dir_all(&home_bin).map_err(|e| format!("home bin: {e}"))?;
    let fallback = home_bin.join("haligward-skill-runtime");
    fs::copy(&path, &fallback).map_err(|e| format!("home bin copy: {e}"))?;
    let (role, opt_in) = (ProviderRole::SkillRuntime, "unsupported_executable_skill");
    refusal(lab.runner().resolve(role, None), "Refuse", opt_in)?;
    refusal(
        lab.runner().skill_runtime_capabilities(None),
        "Refuse",
        opt_in,
    )?;
    refused_exec(&lab, "script-worker-v1", "Refuse", opt_in)?;
    if !matches!(lab.runner().is_skill_runtime_configured(), Ok(false)) {
        return Err("zero-config skill runtime reported as configured".into());
    }
    lab.runner()
        .resolve(ProviderRole::SessionHost, None)
        .map_err(|e| format!("zero-config session host: {}", e.code()))?;
    let explicit = lab
        .runner()
        .resolve(role, Some(&path))
        .map_err(|e| format!("explicit skill runtime: {}", e.code()))?;
    if explicit.executable != path {
        return Err(format!(
            "explicit executable became {}",
            explicit.executable
        ));
    }
    lab.register(role, json!({"executable": path, "timeout_seconds": 30}))?;
    if !matches!(lab.runner().is_skill_runtime_configured(), Ok(true)) {
        return Err("configured skill runtime reported as absent".into());
    }
    exec(&lab, "script-worker-v1")?;
    lab.register(role, json!({"executable": path, "enabled": false}))?;
    if !matches!(lab.runner().is_skill_runtime_configured(), Ok(false)) {
        return Err("disabled skill runtime reported as configured".into());
    }
    refused_exec(
        &lab,
        "script-worker-v1",
        "Refuse",
        "provider_disabled",
    )?;
    let ops = logged(&log)?;
    let want = [("exec".to_owned(), "script-worker-v1".to_owned())];
    if ops != want {
        return Err(format!(
            "provider saw {ops:?}, wanted only the configured exec"
        ));
    }
    Ok(())
}

/// `CONF-014-05 (h)`: the third-party drop-in `figaruntime`, advertising `script-worker-v1`,
/// `go-v1` and all five enforcement bits, is admitted for `ScriptV1` and `BuildGoV1` with zero
/// core change, while `cargo-v1` (not advertised), an unverified source, a partial enforcer
/// and an unknown advertised driver are refused before `exec`; unconfigured, it refuses `1284`.
fn figaruntime_drop_in() -> Result<(), String> {
    let lab = Lab::new()?;
    let (script, go, cargo) = ("script-worker-v1", "go-v1", "cargo-v1");
    let caps = skill_caps(&[script], &[go], &ALL_ENFORCES);
    let (path, log) = figaruntime(&lab, "figaruntime", &caps)?;
    let opt_in = "unsupported_executable_skill";
    for mode in [script, go, cargo] {
        refused_exec(&lab, mode, "Refuse", opt_in)?;
    }
    let role = ProviderRole::SkillRuntime;
    lab.register(role, json!({"executable": path, "timeout_seconds": 30}))?;
    let advertised = lab
        .runner()
        .skill_runtime_capabilities(None)
        .map_err(|e| format!("capabilities: {}", e.code()))?;
    if !matches!(advertised.advertised_mask().map(haligward_core::skill_support_mask_bits), Ok(0x3)) || advertised.enforceable_mask() != 0x1F {
        return Err(format!(
            "figaruntime capabilities decoded as {advertised:?}"
        ));
    }
    for mode in [script, go] {
        lab.runner()
            .skill_runtime_check(&bound_skill(mode)?, None)
            .map_err(|e| format!("check {mode}: {}", e.code()))?;
        exec(&lab, mode)?;
    }
    refused_exec(&lab, cargo, "Refuse", opt_in)?;
    let unverified = BoundSkillRuntimeRequest::unverified(skill_request(script)?);
    refusal(lab.runner().skill_runtime_exec(&unverified, None), "Refuse", "signer_not_authorized")?;
    let partial = skill_caps(&[script], &[go], &["env_read", "secrets"]);
    let (partial, partial_log) = figaruntime(&lab, "figaruntime-partial", &partial)?;
    lab.register(role, json!({"executable": partial, "timeout_seconds": 30}))?;
    refused_exec(&lab, script, "Refuse", "skill_capability_denied")?;
    let banned = skill_caps(&[script], &["node-v1"], &ALL_ENFORCES);
    let (banned, banned_log) = figaruntime(&lab, "figaruntime-banned", &banned)?;
    lab.register(role, json!({"executable": banned, "timeout_seconds": 30}))?;
    refused_exec(&lab, script, "Close", "provider_invalid_response")?;
    lab.store
        .apply_edit(ConfigOp::UnsetProvider(role), false)
        .map_err(|e| format!("unset: {}", e.code()))?;
    refused_exec(&lab, go, "Refuse", opt_in)?;
    let want: Vec<(String, String)> = [
        ("check", script),
        ("exec", script),
        ("check", go),
        ("exec", go),
    ]
    .iter()
    .map(|(op, mode)| ((*op).to_owned(), (*mode).to_owned()))
    .collect();
    let seen = logged(&log)?;
    if seen != want {
        return Err(format!("figaruntime saw {seen:?}, wanted {want:?}"));
    }
    for refused in [partial_log, banned_log] {
        if !logged(&refused)?.is_empty() {
            return Err(format!(
                "{} was spawned for a refused request",
                refused.display()
            ));
        }
    }
    Ok(())
}

/// Spawns this crate's binary as a probe with a controlled environment.
fn spawn_probe(
    probe_exe: &Path,
    mode: &str,
    root: &Path,
    env: &[(&str, &str)],
) -> Result<crate::outcome::Outcome, String> {
    let mut command = Command::new(probe_exe);
    command
        .args(["probe", mode])
        .arg(root)
        .env_clear()
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    for (k, v) in env {
        command.env(k, v);
    }
    let output = command
        .output()
        .map_err(|e| format!("spawn {}: {e}", probe_exe.display()))?;
    if !output.status.success() {
        return Err(format!(
            "probe exited {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    probe::parse_line(&String::from_utf8_lossy(&output.stdout))
}

fn seed_posture(root: &Path, posture: &str) -> Result<(), String> {
    let doc = json!({"schema_version":12,"skills_root":"skills","projects":{},"security_posture":posture});
    write_file(
        root,
        ".haligward/config.json",
        &serde_json::to_vec(&doc).map_err(|e| e.to_string())?,
    )
}

fn expect_probe(
    exe: &Path,
    mode: &str,
    root: &Path,
    env: &[(&str, &str)],
    want: &Expect,
    label: &str,
) -> Result<(), String> {
    let got = spawn_probe(exe, mode, root, env)?;
    check_outcome(&got, want).map_err(|e| format!("{label}: {e}"))
}

fn refusal_expect(verdict: &str, code: &str) -> Expect {
    Expect {
        verdict: verdict.into(),
        code: Some(code.into()),
        value: None,
    }
}

/// `B10` / `B12`: environment overrides of policy and provider.
///
/// * `HALIGWARD_RUNTIME_PROVIDER` is refused under hardened posture and tolerated under
///   permissive posture (the permissive override is the positive control).
/// * A nonempty `HALIGWARD_SYSTEM_CONFIG` whose target is not a trusted system file
///   closes with `policy_path_untrusted` under every posture: an environment variable
///   can never swap in, or drop, the system policy.
fn env_override(probe_exe: Option<&Path>) -> Result<(), String> {
    let exe = probe_exe.ok_or("probe executable unavailable")?;
    let hardened = temp_dir()?;
    seed_posture(hardened.path(), "hardened")?;
    let permissive = temp_dir()?;
    seed_posture(permissive.path(), "permissive")?;
    let admit = Expect::default();

    let provider = "HALIGWARD_RUNTIME_PROVIDER";
    expect_probe(
        exe,
        "provider_override",
        hardened.path(),
        &[(provider, "/tmp/ignored-example")],
        &refusal_expect("Refuse", "provider_env_override_refused"),
        "provider override under hardened",
    )?;
    expect_probe(
        exe,
        "provider_override",
        permissive.path(),
        &[(provider, "example-provider")],
        &admit,
        "provider override under permissive",
    )?;
    expect_probe(
        exe,
        "provider_override",
        hardened.path(),
        &[],
        &admit,
        "provider override absent",
    )?;

    let system = "HALIGWARD_SYSTEM_CONFIG";
    let untrusted = refusal_expect("Close", "policy_path_untrusted");
    for (posture, root) in [("hardened", &hardened), ("permissive", &permissive)] {
        expect_probe(
            exe,
            "system_config",
            root.path(),
            &[(system, "/tmp/ignored-example")],
            &untrusted,
            &format!("{system} to an absent path under {posture}"),
        )?;
    }
    // Positive control: without the variable the same homes load.
    for (posture, root) in [("hardened", &hardened), ("permissive", &permissive)] {
        expect_probe(
            exe,
            "system_config",
            root.path(),
            &[],
            &admit,
            &format!("{system} absent under {posture}"),
        )?;
    }
    // An empty value is "not set", so it must not close.
    expect_probe(
        exe,
        "system_config",
        hardened.path(),
        &[(system, "")],
        &admit,
        &format!("{system} empty"),
    )
}

fn allowlist(probe_exe: Option<&Path>) -> Result<(), String> {
    let exe = probe_exe.ok_or("probe executable unavailable")?;
    let lab = Lab::new()?;
    let path = lab.script(
        "figantuary",
        "test -z \"${EXAMPLE_SECRET_SENTINEL+x}\" || exit 8\ntest \"$STATIC_SETTING\" = example || exit 9\nprintf '%s' '{\"ok\":true}'",
    )?;
    lab.register(
        ProviderRole::SessionHost,
        json!({"executable": path, "env": {"STATIC_SETTING": "example"}}),
    )?;
    let got = spawn_probe(
        exe,
        "session_host",
        lab.temp.path(),
        &[("EXAMPLE_SECRET_SENTINEL", "synthetic-not-a-secret")],
    )?;
    check_outcome(&got, &Expect::default())
        .map_err(|e| format!("secret reached the child or static env lost: {e}"))
}

/// Runs one named scenario.
pub fn scenario(name: &str, probe_exe: Option<&Path>) -> Result<(), String> {
    match name {
        "five_roles" => every_role(),
        "disabled_roles" => disabled_roles(),
        "env_override_hardened" => env_override(probe_exe),
        "overflow_stdout" => overflow("stdout"),
        "overflow_stderr" => overflow("stderr"),
        "exact_cap_accepted" => exact_cap(),
        "allowlist" => allowlist(probe_exe),
        "wrong_protocol" => wrong_protocol(),
        "config_error_closes" => config_error(),
        "skill_runtime_opt_in" => skill_runtime_opt_in(),
        "figaruntime_drop_in" => figaruntime_drop_in(),
        other => Err(format!("unknown provider scenario {other:?}")),
    }
}

/// Resolves the probe executable: explicit override, runtime Cargo variable,
/// compile-time Cargo variable, then the current executable.
pub fn default_probe_exe() -> Option<PathBuf> {
    std::env::var_os("CARGO_BIN_EXE_haligward-conformance")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| std::env::current_exe().ok())
}
