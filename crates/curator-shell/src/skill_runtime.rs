//! Builtin Phase-1 `skill-runtime/v1` provider (`HW-PROV-011`): runs `python3-v1`/`sh-v1`
//! scripts argv-only with a cleared environment, confined paths, and bounded output. Without
//! `unsafe` it cannot sandbox network, filesystem, or exec, so it enforces only `env_read` and
//! `secrets` and advertises exactly that. Spawned by the host (`HALIGWARD_HOST_PGID_OWNED`), the
//! script stays in this runner's process group, which the host reaps even if this runner is
//! stopped; run standalone, the script gets its own group, reaped on every return.
use crate::{Result, ShellError, providers::{HOST_PGID_OWNED, run_bounded}};
use curator_core::{
    CoreError, SkillExecRequest, evaluate_skill_capability, parse_skill_capability_set,
};
use curator_wire::providers_wire::{RuntimeInterpreter, SKILL_RUNTIME_PROTOCOL, SkillMode};
use curator_wire::providers_wire::{SkillRuntimeExecRequest, SkillRuntimeExecResponse};
use curator_wire::{WireError, json_ccj};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::{fs, os::unix::{fs::OpenOptionsExt, process::ExitStatusExt}, path::{Path, PathBuf}, process::{Command, ExitCode}};
use std::time::{Duration, Instant};

const USAGE: &str = "curator-skill-runtime (skill-runtime/v1)\n\
Usage: curator-skill-runtime <capabilities|check|exec|--help|-h|--version|-V>\n\
  capabilities  Emit provider capability & limits JSON (no stdin)\n\
  check         Validate one skill-runtime/v1 JSON request on stdin without spawning\n\
  exec          Validate and run one script-worker-v1 request on stdin\n\
  --version, -V Print version and protocol identifier\n\
  --help, -h    Print this usage summary\n";

/// Serves one op: handles help/version/capabilities/unknown ops immediately without blocking on
/// stdin, and reads bounded stdin strictly for `check` and `exec`.
pub fn run(op: Option<&str>) -> ExitCode {
    match op {
        Some("--help" | "-h" | "help") => {
            return match std::io::stdout().write_all(USAGE.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            };
        }
        Some("--version" | "-V" | "version") => {
            let line = format!(
                "curator-skill-runtime {} ({})\n",
                env!("CARGO_PKG_VERSION"),
                SKILL_RUNTIME_PROTOCOL
            );
            return match std::io::stdout().write_all(line.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            };
        }
        _ => {}
    }
    let reply = match op {
        Some("capabilities") => serve("capabilities", &[]),
        Some(op @ ("check" | "exec")) => {
            let mut input = Vec::new();
            let limit = json_ccj::MAX_JSON_BYTES as u64 + 1;
            match std::io::stdin().take(limit).read_to_end(&mut input) {
                Ok(_) => serve(op, &input),
                Err(e) => Err(e.into()),
            }
        }
        _ => Err(WireError::UnknownField.into()),
    }
    .unwrap_or_else(|e| {
        json!({"protocol": SKILL_RUNTIME_PROTOCOL, "error": {"code": e.code(), "message": "refused"}})
    });
    match serde_json::to_vec(&reply).map(|bytes| std::io::stdout().write_all(&bytes)) {
        Ok(Ok(())) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}
fn serve(op: &str, input: &[u8]) -> Result<Value> {
    match op {
        "capabilities" => Ok(json!({
            "protocol": SKILL_RUNTIME_PROTOCOL, "provider": "curator-skill-runtime",
            "policies": ["script-worker-v1"], "drivers": [], "interpreters": ["python3-v1", "sh-v1"],
            "enforces": ["env_read", "secrets"],
            "attests": {"env_clear": true, "cwd_confined": true, "argv_only": true},
            "limits": {"max_timeout_seconds": 300, "max_output_bytes": 131_072}})),
        "check" => prepare(&json_ccj::decode(input)?)
            .map(|_| json!({"protocol": SKILL_RUNTIME_PROTOCOL, "verdict": "admit"})),
        "exec" => exec(&json_ccj::decode(input)?),
        _ => Err(WireError::UnknownField.into()),
    }
}
/// Dry validation shared by `check` and `exec`; never spawns a process.
fn prepare(req: &SkillRuntimeExecRequest) -> Result<(PathBuf, PathBuf, PathBuf)> {
    if req.mode != SkillMode::ScriptV1 {
        return Err(CoreError::UnsupportedExecutableSkill.into());
    }
    req.validate()?;
    // Only `env_read` (0x01) and `secrets` (0x02) are enforced here; no provider timeout applies.
    let (declared, enforceable) = (req.capabilities.declared_mask(), 0x03);
    let &SkillRuntimeExecRequest { timeout_seconds, max_output_bytes, .. } = req;
    let (provider_timeout_seconds, isolated) = (301, true);
    let bounds = SkillExecRequest { timeout_seconds, provider_timeout_seconds, max_output_bytes, isolated };
    let caps_set = parse_skill_capability_set(declared, enforceable)?;
    evaluate_skill_capability(caps_set, bounds)?;
    let interpreter = Path::new(&req.interpreter_path);
    if !interpreter.is_absolute()
        || fs::canonicalize(interpreter).ok().as_deref() != Some(interpreter)
        || !interpreter.is_file()
    {
        return Err(WireError::InvalidProviderExecutable.into());
    }
    let script = confined(&req.skill_root, &req.script)?;
    if json_ccj::sha256_hex(&script_bytes(&script)?) != req.script_sha256 {
        return Err(CoreError::PublicationPreimageMismatch.into());
    }
    let cwd = confined(&req.project_root, &req.cwd)?;
    Ok((interpreter.to_path_buf(), script, cwd))
}
/// Largest script the runner hashes.
pub const MAX_SCRIPT_BYTES: u64 = 1024 * 1024;
/// Script bytes through `O_NOFOLLOW | O_NONBLOCK`: a symlink, FIFO or device is refused before any
/// read can block or grow, and more than `MAX_SCRIPT_BYTES` is `skill_exec_bounds_exceeded`.
fn script_bytes(path: &Path) -> Result<Vec<u8>> {
    let flags = nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK;
    let file = fs::OpenOptions::new().read(true).custom_flags(flags.bits()).open(path);
    let file = file.ok().filter(|f| f.metadata().is_ok_and(|m| m.is_file())).ok_or(WireError::PathEscapeRefused)?;
    let mut bytes = Vec::new();
    file.take(MAX_SCRIPT_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SCRIPT_BYTES {
        return Err(CoreError::SkillExecBoundsExceeded.into());
    }
    Ok(bytes)
}
/// Canonical `base/rel`, refused unless it stays inside the canonical `base` (`..`, symlinks).
fn confined(base: &str, rel: &str) -> Result<PathBuf> {
    let base = fs::canonicalize(base)?;
    match fs::canonicalize(base.join(rel)) {
        Ok(path) if path.starts_with(&base) => Ok(path),
        _ => Err(WireError::PathEscapeRefused.into()),
    }
}
fn exec(req: &SkillRuntimeExecRequest) -> Result<Value> {
    let (interpreter, script, cwd) = prepare(req)?;
    let private = tempfile::tempdir()?;
    let mut command = Command::new(interpreter);
    if req.interpreter == RuntimeInterpreter::Python3V1 {
        command.arg("-I");
    }
    command.arg(script).args(&req.args).current_dir(cwd).env_clear().envs(&req.env);
    command.env("PATH", "/usr/bin:/bin").env("LANG", "C.UTF-8");
    command.env("HOME", private.path()).env("TMPDIR", private.path());
    let started = Instant::now();
    let deadline = Duration::from_secs(req.timeout_seconds.into());
    let own_group = std::env::var_os(HOST_PGID_OWNED).is_none();
    let (status, out, err) = match run_bounded(command, &[], deadline, req.max_output_bytes.into(), own_group) {
        Ok((status, out, err)) => (Some(status), out, err),
        Err(ShellError::ProviderTimeout) => (None, Vec::new(), Vec::new()),
        Err(ShellError::Core(CoreError::ProviderResponseOverflow)) => {
            return Err(CoreError::SkillExecBoundsExceeded.into());
        }
        Err(e) => return Err(e),
    };
    Ok(serde_json::to_value(SkillRuntimeExecResponse {
        protocol: SKILL_RUNTIME_PROTOCOL.into(),
        exit_code: status.and_then(|s| s.code()),
        signal: status.map_or(Some(9), |s| s.signal()),
        timed_out: status.is_none(),
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::from_utf8_lossy(&err).into_owned(),
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })?)
}
