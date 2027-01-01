//! Closed provider registry. Executables are replaceable; policy decisions remain in core.
pub use crate::profiles::BoundSkillRuntimeRequest;
use crate::{
    Result, ShellError,
    config_store::{ConfigStore, LoadedConfig},
};
use curator_core::{
    CoreError, Harness, MAX_PROVIDER_RESPONSE_BYTES, ObservationKind, ProviderRole,
    SkillExecRequest, evaluate_skill_admission, evaluate_skill_capability,
    homes_txn::validate_provider_timeout, parse_skill_capability_set, policy,
};
use curator_wire::{
    WireError,
    ident::{HarnessExt, provider_name},
    json_ccj,
    plugins::{PluginsConfig, RuntimeGuideReport, RuntimeGuideRequest},
    providers_wire::{
        DriftReport, HomePlanRequest, HomePlanResult, LaunchCompileRequest, LaunchCompileResult,
        ProviderEntry, RUNTIME_PROVIDER_PROTOCOL, SKILL_RUNTIME_PROTOCOL,
        SkillRuntimeCapabilities, SkillRuntimeErrorBody,
        SkillMode, SkillRuntimeExecRequest, SkillRuntimeExecResponse, sanitize_display,
    },
};
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::{fs::PermissionsExt, process::CommandExt}},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone)]
pub struct ProviderRunner {
    pub store: ConfigStore,
}
fn role_defaults(role: ProviderRole) -> (&'static str, &'static str) {
    match role {
        ProviderRole::RuntimeProvider => ("CURATOR_RUNTIME_PROVIDER", "curator-runtime"),
        ProviderRole::SessionHost => ("CURATOR_SESSION_HOST", "curator-host"),
        ProviderRole::SeatProvider => ("CURATOR_SEAT_PROVIDER", "curator-seat"),
        ProviderRole::CapabilityProxy => ("CURATOR_CAPABILITY_PROXY", "curator-proxy"),
        ProviderRole::EgressFirewall => ("CURATOR_EGRESS_FIREWALL", "curator-firewall"),
        ProviderRole::SkillRuntime => ("CURATOR_SKILL_RUNTIME", "curator-skill-runtime"),
    }
}
impl ProviderRunner {
    pub fn new(store: ConfigStore) -> Self {
        Self { store }
    }
    pub fn resolve(&self, role: ProviderRole, explicit: Option<&str>) -> Result<ProviderEntry> {
        let loaded = self.store.load_effective().map_err(|_| CoreError::ConfigUnavailable)?;
        self.resolve_loaded(role, explicit, &loaded)
    }
    pub fn resolve_loaded(
        &self,
        role: ProviderRole,
        explicit: Option<&str>,
        loaded: &LoadedConfig,
    ) -> Result<ProviderEntry> {
        let (env_key, default) = role_defaults(role);
        let env = std::env::var_os(env_key);
        policy::evaluate_provider_env_override(loaded.posture(), env.is_some())?;
        let raw = loaded.effective().raw().get("providers").and_then(|v| v.get(provider_name(role)));
        let zero_config = raw.is_none() && explicit.is_none() && env.is_none();
        // `HW-PROV-010`: the skill runtime is opt-in and never resolves from `PATH` or home-bin.
        if zero_config && matches!(role, ProviderRole::SkillRuntime) {
            return Err(CoreError::UnsupportedExecutableSkill.into());
        }
        let mut entry: ProviderEntry = match raw {
            Some(v) => serde_json::from_value(v.clone())?,
            None => ProviderEntry {
                executable: default.into(),
                args: None,
                timeout_seconds: None,
                env: None,
                enabled: None,
            },
        };
        if !entry.is_enabled() {
            return Err(CoreError::ProviderDisabled.into());
        }
        let replacement = explicit.map(str::to_owned)
            .or_else(|| env.as_ref().and_then(|s| s.to_str()).map(str::to_owned));
        if env.as_ref().is_some_and(|s| s.to_str().is_none()) {
            return Err(WireError::InvalidProviderExecutable.into());
        }
        if let Some(executable) = replacement {
            let locked = loaded.system_locks().iter()
                .any(|k| k == "providers" || k == &format!("providers.{}", provider_name(role)));
            policy::evaluate_locked_override(locked, executable == entry.executable)?;
            entry.executable = executable;
        }
        entry.validate()?;
        if loaded.posture() == curator_core::Posture::Hardened
            && entry.env.as_ref().is_some_and(|env| {
                env.keys().any(|k| k == "PATH" || k.starts_with("DYLD_") || k.starts_with("LD_"))
            }) {
            return Err(WireError::InvalidKnobValue.into());
        }
        let seconds = u32::try_from(entry.effective_timeout_seconds())
            .map_err(|_| CoreError::ProviderTimeoutOutOfBounds)?;
        validate_provider_timeout(seconds)?;
        // Only zero-config defaults receive the documented home-bin lookup.
        if zero_config && resolve_executable_path(&entry.executable, None).is_none() {
            let fallback = self.store.paths.home_dir.join(".local/bin").join(default);
            if fallback.is_file() {
                entry.executable = fallback.to_string_lossy().into_owned();
            }
        }
        Ok(entry)
    }
    pub fn admit_role(&self, role: ProviderRole, loaded: &LoadedConfig) -> Result<ProviderEntry> {
        let mut entry = self.resolve_loaded(role, None, loaded)?;
        let path = entry.env.as_ref().and_then(|e| e.get("PATH")).map(String::as_str);
        let exe = resolve_executable_path(&entry.executable, path).ok_or(ShellError::ProviderNotFound)?;
        entry.executable = crate::config_store::path_text(&exe)?.into();
        Ok(entry)
    }
    pub fn invoke_entry_status(&self, entry: &ProviderEntry, args: &[String], input: &[u8], reap_group: bool)
        -> Result<(ExitStatus, Vec<u8>)> {
        let (status, out, _) = execute_status(entry, args, input, reap_group, Some(&self.store.paths.home_dir), true)?;
        Ok((status, out))
    }
    pub fn invoke_entry_split(&self, entry: &ProviderEntry, args: &[String], input: &[u8], reap_group: bool)
        -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
        execute_status(entry, args, input, reap_group, Some(&self.store.paths.home_dir), true)
    }
    pub fn invoke_role(&self, role: ProviderRole, args: &[String], stdin: &[u8]) -> Result<Value> {
        self.invoke_role_with_executable(role, None, args, stdin)
    }
    pub fn invoke_role_with_executable(
        &self,
        role: ProviderRole,
        explicit: Option<&str>,
        args: &[String],
        stdin: &[u8],
    ) -> Result<Value> {
        let entry = self.resolve(role, explicit)?;
        let (status, bytes, _) = execute_status(&entry, args, stdin, matches!(role, ProviderRole::SkillRuntime), None, matches!(role, ProviderRole::SessionHost))?;
        if !status.success() { return Err(ShellError::ProviderExecFailed); }
        json_ccj::parse(&bytes).map_err(|_| WireError::ProviderInvalidResponse.into())
    }
    pub fn runtime_capabilities(&self, harness: Option<Harness>) -> Result<Value> {
        let value = self.invoke_role(ProviderRole::RuntimeProvider, &harness_args("capabilities", harness), &[])?;
        envelope(&value, RUNTIME_PROVIDER_PROTOCOL)?;
        Ok(value)
    }
    pub fn runtime_capabilities_entry(&self, entry: &ProviderEntry) -> Result<Value> {
        let v = json_ccj::parse(&execute(entry, &["capabilities".into()], &[], false)?)
            .map_err(|_| WireError::ProviderInvalidResponse)?;
        envelope(&v, RUNTIME_PROVIDER_PROTOCOL)?;
        Ok(v)
    }
    pub fn runtime_launch_compile_entry(&self, entry: &ProviderEntry, req: &LaunchCompileRequest)
        -> std::result::Result<LaunchCompileResult, ProviderCallError> {
        if let Some(s) = &req.spec { s.validate().map_err(ShellError::from)?; }
        if req.curator_home.as_deref().is_none_or(str::is_empty)
            || req.expected_plugins_sha256.as_deref().is_none_or(|s| curator_wire::plugins::validate_sha256_pin(s).is_err())
            || req.effective_permissions.as_ref().is_none_or(|p| !matches!(p.mode.as_str(), "native" | "yolo"))
        {
            return Err(ShellError::from(CoreError::EvidenceUnavailable).into());
        }
        let mut wire_req = req.clone(); if let Some(s) = &mut wire_req.spec { s.ui = None; s.compaction = None; }
        let bytes = serde_json::to_vec(&wire_req).map_err(ShellError::from)?;
        let (status, out, err) = execute_status(entry, &["launch-compile".into()], &bytes, false, None, false)?;
        if !status.success() {
            let body = if out.is_empty() { &err } else { &out };
            if status.code() == Some(1) && body.len() <= 65_536 && let Ok(v) = json_ccj::parse(body)
                && v.get("protocol").and_then(Value::as_str) == Some(RUNTIME_PROVIDER_PROTOCOL)
                && let Ok(e) = serde_json::from_value::<ProviderDomainError>(v.get("error").unwrap_or(&v).clone())
                && !e.code.is_empty() {
                return Err(ProviderCallError::Domain(e));
            }
            return Err(ShellError::ProviderExecFailed.into());
        }
        Ok(LaunchCompileResult::parse(&out).map_err(ShellError::from)?)
    }
    pub(crate) fn fingerprint(&self, loaded: &LoadedConfig) -> Result<Option<ProviderFingerprint>> {
        let mut entry = match self.resolve_loaded(ProviderRole::RuntimeProvider, None, loaded) {
            Err(ShellError::Core(CoreError::ProviderDisabled)) => return Ok(None),
            other => other?,
        };
        let exe = Path::new(&entry.executable);
        let path = if entry.executable.contains('/') { exe.to_owned() } else {
            let dirs = entry.env.as_ref().and_then(|e| e.get("PATH")).map(std::ffi::OsString::from)
                .or_else(|| std::env::var_os("PATH")).ok_or(ShellError::ProviderNotFound)?;
            std::env::split_paths(&dirs).map(|d| d.join(exe)).find(|p| fs::metadata(p)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)).ok_or(ShellError::ProviderNotFound)?
        }.canonicalize()?;
        let meta = fs::metadata(&path)?;
        if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 { return Err(ShellError::ProviderNotFound); }
        entry.executable = crate::config_store::path_text(&path)?.into();
        let (mut file, mut hash, mut buf) = (fs::File::open(path)?, Sha256::new(), [0; 32768]);
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 { break; }
            hash.update(buf.get(..n).ok_or(CoreError::EvidenceUnavailable)?);
        }
        Ok(Some(ProviderFingerprint { entry, digest: hex::encode(hash.finalize()), posture: loaded.posture() }))
    }
    pub fn runtime_drift(&self, harness: Option<Harness>, strict: bool) -> Result<DriftReport> {
        let mut args = harness_args("drift", harness);
        if strict {
            args.push("--strict".into());
        }
        let value = self.invoke_role(ProviderRole::RuntimeProvider, &args, &[])?;
        envelope(&value, RUNTIME_PROVIDER_PROTOCOL)?;
        let report = value.get("report").ok_or(WireError::ProviderInvalidResponse)?;
        json_ccj::decode(&json_ccj::canonical(report)?).map_err(|_| WireError::ProviderInvalidResponse.into())
    }
    pub fn runtime_home_plan(&self, request: &HomePlanRequest) -> Result<HomePlanResult> {
        let loaded = self.store.load_effective().map_err(|_| CoreError::ConfigUnavailable)?;
        self.runtime_home_plan_loaded(request, &loaded)
    }
    pub fn runtime_home_plan_loaded(
        &self,
        request: &HomePlanRequest,
        loaded: &LoadedConfig,
    ) -> Result<HomePlanResult> {
        Harness::parse(&request.harness)?;
        let entry = self.resolve_loaded(ProviderRole::RuntimeProvider, None, loaded)?;
        let value = json_ccj::parse(&execute(&entry, &["home-plan".into()], &serde_json::to_vec(request)?, false)?)
        .map_err(|_| WireError::ProviderInvalidResponse)?;
        let result = HomePlanResult::parse(&json_ccj::canonical(&value)?)?;
        if Harness::parse(&result.harness)? != Harness::parse(&request.harness)?
            || result.op != request.op {
            return Err(WireError::ProviderInvalidResponse.into());
        }
        Ok(result)
    }
    pub fn runtime_launch_compile(&self, request: &LaunchCompileRequest) -> Result<LaunchCompileResult> {
        let loaded = self.store.load_effective().map_err(|_| CoreError::ConfigUnavailable)?;
        let plugins = PluginsConfig::from_config_value(loaded.effective().raw())?;
        self.runtime_launch_compile_with_plugins(request, &plugins, &loaded)
    }
    pub fn runtime_launch_compile_with_plugins(
        &self,
        request: &LaunchCompileRequest,
        plugins: &PluginsConfig,
        loaded: &LoadedConfig,
    ) -> Result<LaunchCompileResult> {
        self.store.verify_preimages(loaded)?;
        if let Some(spec) = &request.spec {
            spec.validate_with_plugins(plugins)?;
        }
        let mut req = request.clone();
        if let Some(spec) = &mut req.spec { spec.ui = None; spec.compaction = None; }
        populate_compile_authority(&mut req, &self.store, loaded, plugins)?;
        let entry = self.resolve_loaded(ProviderRole::RuntimeProvider, None, loaded)?;
        let (status, out, err) = execute_status(&entry, &["launch-compile".into()], &serde_json::to_vec(&req)?, false, None, false)?;
        if !status.success() {
            return Err(decode_runtime_provider_error(status, &out, &err));
        }
        Ok(LaunchCompileResult::parse_with_plugins(&out, plugins)?)
    }
    pub fn runtime_guide(&self, request: &RuntimeGuideRequest, loaded: &LoadedConfig) -> Result<RuntimeGuideReport> {
        self.store.verify_preimages(loaded)?;
        let entry = self.resolve_loaded(ProviderRole::RuntimeProvider, None, loaded)?;
        let (status, out, err) = execute_status(&entry, &["guide".into(), "--input".into(), "-".into()], &serde_json::to_vec(request)?, false, None, false)?;
        if !status.success() {
            return Err(decode_runtime_provider_error(status, &out, &err));
        }
        Ok(RuntimeGuideReport::parse(&out)?)
    }
    /// `false` when `providers.skill_runtime` is absent or disabled (inert skills only).
    pub fn is_skill_runtime_configured(&self) -> Result<bool> {
        match self.resolve(ProviderRole::SkillRuntime, None) {
            Ok(_) => Ok(true),
            Err(e) => match e.core_error() {
                CoreError::UnsupportedExecutableSkill | CoreError::ProviderDisabled => Ok(false),
                _ => Err(e),
            },
        }
    }
    pub fn skill_runtime_capabilities(&self, explicit: Option<&str>) -> Result<SkillRuntimeCapabilities> {
        skill_capabilities(&self.resolve(ProviderRole::SkillRuntime, explicit)?)
    }
    pub fn skill_runtime_capabilities_loaded(
        &self,
        explicit: Option<&str>,
        loaded: &LoadedConfig,
    ) -> Result<SkillRuntimeCapabilities> {
        skill_capabilities(&self.resolve_loaded(ProviderRole::SkillRuntime, explicit, loaded)?)
    }
    pub fn skill_runtime_check(
        &self,
        req: &BoundSkillRuntimeRequest,
        explicit: Option<&str>,
    ) -> Result<Value> {
        let (entry, req) = self.skill_gate(req, explicit)?;
        skill_call(&entry, "check", &serde_json::to_vec(&req)?)
    }
    pub fn skill_runtime_exec(
        &self,
        req: &BoundSkillRuntimeRequest,
        explicit: Option<&str>,
    ) -> Result<SkillRuntimeExecResponse> {
        let (entry, req) = self.skill_gate(req, explicit)?;
        let value = skill_call(&entry, "exec", &serde_json::to_vec(&req)?)?;
        let response: SkillRuntimeExecResponse =
            serde_json::from_value(value).map_err(|_| WireError::ProviderInvalidResponse)?;
        if response.timed_out {
            return Err(ShellError::ProviderTimeout);
        }
        Ok(response)
    }
    /// Handshake + core admission + capability gate + operator interpreter pin, re-run before
    /// every op (`HW-CORE-011`, `HW-PROV-011`); the request returned carries the canonical pin.
    fn skill_gate(
        &self,
        bound: &BoundSkillRuntimeRequest,
        exe: Option<&str>,
    ) -> Result<(ProviderEntry, SkillRuntimeExecRequest)> {
        let found = match self.resolve(ProviderRole::SkillRuntime, exe) {
            Ok(entry) => Some((skill_capabilities(&entry)?, entry)),
            Err(ShellError::Core(CoreError::UnsupportedExecutableSkill)) => None,
            Err(e) => return Err(e),
        };
        let (observation, advertised) = match &found {
            Some((caps, _)) => (ObservationKind::Present, curator_core::skill_support_mask_bits(caps.advertised_mask()?)),
            None => (ObservationKind::Absent, 0),
        };
        let req = bound.request();
        evaluate_skill_admission(req.mode.to_core(), observation, advertised, bound.verified())?;
        let (caps, entry) = found.ok_or(CoreError::UnsupportedExecutableSkill)?;
        req.validate()?;
        if req.mode == SkillMode::ScriptV1 && !caps.interpreters.iter().any(|i| i == req.interpreter.id()) {
            return Err(CoreError::UnsupportedExecutableSkill.into());
        }
        if req.timeout_seconds > caps.limits.max_timeout_seconds || req.max_output_bytes > caps.limits.max_output_bytes {
            return Err(CoreError::SkillExecBoundsExceeded.into());
        }
        let (declared, enforceable) = (req.capabilities.declared_mask(), caps.enforceable_mask());
        let &SkillRuntimeExecRequest { timeout_seconds, max_output_bytes, .. } = req;
        // `resolve` already bounded the provider timeout to `1..=300`; `0` would refuse.
        let provider_timeout_seconds = u32::try_from(entry.effective_timeout_seconds()).unwrap_or(0);
        let isolated = caps.attests.env_clear && caps.attests.cwd_confined && caps.attests.argv_only;
        let bounds =
            SkillExecRequest { timeout_seconds, provider_timeout_seconds, max_output_bytes, isolated };
        let caps_set = parse_skill_capability_set(declared, enforceable)?;
        evaluate_skill_capability(caps_set, bounds)?;
        let mut bound = req.clone();
        bound.interpreter_path = self.interpreter_pin(req)?;
        Ok((entry, bound))
    }
    /// The operator's `script_interpreters` pin: mandatory, canonical, a regular executable file,
    /// and equal to any interpreter the caller names; anything else is `invalid_provider_executable`.
    fn interpreter_pin(&self, req: &SkillRuntimeExecRequest) -> Result<String> {
        let loaded = self.store.load_effective().map_err(|_| CoreError::ConfigUnavailable)?;
        let key = format!("/script_interpreters/{}", req.interpreter.id());
        let pin = loaded.effective().raw().pointer(&key).and_then(Value::as_str).unwrap_or_default();
        let canonical = fs::canonicalize(pin).ok().filter(|_| Path::new(pin).is_absolute());
        let exec_file = |p: &Path| fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
        let given = req.interpreter_path.as_str();
        match canonical.as_deref().filter(|p| exec_file(p)).and_then(Path::to_str) {
            Some(path) if given.is_empty() || given == pin || given == path => Ok(path.to_owned()),
            _ => Err(WireError::InvalidProviderExecutable.into()),
        }
    }
}
fn skill_capabilities(entry: &ProviderEntry) -> Result<SkillRuntimeCapabilities> {
    let value = skill_call(entry, "capabilities", &[])?;
    serde_json::from_value(value).map_err(|_| WireError::ProviderInvalidResponse.into())
}
/// One `skill-runtime/v1` op: a wrong envelope closes; a structured refusal keeps its code.
fn skill_call(entry: &ProviderEntry, op: &str, input: &[u8]) -> Result<Value> {
    let value = json_ccj::parse(&execute(entry, &[op.into()], input, true)?)
        .map_err(|_| WireError::ProviderInvalidResponse)?;
    envelope(&value, SKILL_RUNTIME_PROTOCOL)?;
    match value.get("error").cloned().map(serde_json::from_value::<SkillRuntimeErrorBody>) {
        Some(body) => Err(body.map_or(WireError::ProviderInvalidResponse, |b| b.error()).into()),
        None => Ok(value),
    }
}
fn envelope(value: &Value, protocol: &str) -> Result<()> {
    if value.get("protocol").and_then(Value::as_str) != Some(protocol) {
        return Err(WireError::ProviderInvalidResponse.into());
    }
    Ok(())
}
fn harness_args(op: &str, harness: Option<Harness>) -> Vec<String> {
    let mut args = vec![op.into()];
    if let Some(h) = harness {
        args.extend(["--harness".into(), h.canonical().into()]);
    }
    args
}
fn resolve_executable_path(exe: &str, path_env: Option<&str>) -> Option<PathBuf> {
    use nix::unistd::{AccessFlags, Uid, access};
    use std::os::unix::fs::MetadataExt;
    let executable = |p: &PathBuf| {
        fs::metadata(p).is_ok_and(|m| m.is_file()
            && (m.uid() != Uid::effective().as_raw() || m.mode() & 0o100 != 0))
            && access(p, AccessFlags::X_OK).is_ok()
    };
    let path = if exe.contains('/') {
        Some(PathBuf::from(exe)).filter(executable)?
    } else {
        let dirs = path_env.map(std::ffi::OsString::from).or_else(|| std::env::var_os("PATH"))?;
        std::env::split_paths(&dirs).map(|d| d.join(exe)).find(executable)?
    };
    std::path::absolute(path).ok()
}
fn nonblocking(pipe: &impl AsRawFd) -> Result<()> {
    fcntl(pipe.as_raw_fd(), FcntlArg::F_SETFL(OFlag::O_NONBLOCK))
        .map_err(|e| io::Error::from_raw_os_error(e as i32))?;
    Ok(())
}
/// Set by the host on every provider it spawns: the provider's process group is reaped by the
/// host, so the builtin skill runtime keeps its interpreter (and any grandchild) inside it.
pub const HOST_PGID_OWNED: &str = "CURATOR_HOST_PGID_OWNED";
/// `(child, reaped, owns its process group, killpg on clean exit too)`.
struct Running(Child, bool, bool, bool);
impl Drop for Running {
    fn drop(&mut self) {
        // Send SIGTERM + bounded 2.5s grace before SIGKILL on abnormal exit so child runtime
        // providers finish reaping nested plugin groups & unlinking staged binaries (P1-13).
        if self.2
            && (!self.1 || self.3)
            && let Ok(id) = i32::try_from(self.0.id()) {
            let pgid = Pid::from_raw(id);
            if !self.1 {
                let _ = killpg(pgid, Signal::SIGTERM);
                let deadline = Instant::now() + Duration::from_millis(2500);
                while Instant::now() < deadline {
                    if self.0.try_wait().ok().flatten().is_some() {
                        self.1 = true;
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
            let _ = killpg(pgid, Signal::SIGKILL);
        }
        if !self.1 {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
pub fn map_runtime_provider_code(code: &str, msg: &str) -> ShellError {
    let base: ShellError = match code {
        "plugin_hash_mismatch" | "plugin_path_untrusted" | "plugin_symlink_rejected" | "plugin_permissions_untrusted"
        | "plugin_hardlink_rejected" | "plugin_binary_too_large" | "launch_binary_untrusted" | "policy_path_untrusted" => CoreError::PolicyPathUntrusted.into(),
        "config_preimage_changed" => CoreError::ConfigPreimageChanged.into(),
        "permission_locked" => CoreError::LockedBySystem.into(),
        "plugin_disabled" => CoreError::ProviderDisabled.into(),
        "plugin_timeout" => ShellError::ProviderTimeout,
        "plugin_invalid_response" | "plugin_request_too_large" | "plugin_response_too_large" | "plugin_stderr_too_large" | "plugin_protocol_mismatch" => WireError::ProviderInvalidResponse.into(),
        "unknown_harness" | "unknown_system" | "incompatible_harness" | "incompatible_vendor" | "unsupported_mode" | "permission_escalation_refused" => WireError::UnsupportedHarness.into(),
        "missing_auth_env" | "unauthorized_auth_env" | "ambiguous_vendor_model" | "unbound_vendor" | "unknown_model" | "effort_invalid" | "usage_unsupported" | "effort_not_transportable" | "effort_missing" | "effort_not_in_vocabulary" => CoreError::EvidenceUnavailable.into(),
        _ => ShellError::ProviderExecFailed,
    };
    let clean_msg = sanitize_display(msg).chars().take(256).collect::<String>();
    let detail = if clean_msg.is_empty() { code.to_owned() } else { format!("{code}: {clean_msg}") };
    base.with_detail(detail).with_meta(crate::ErrorMeta { provider_code: Some(code.to_owned()), ..Default::default() })
}
fn decode_runtime_provider_error(status: ExitStatus, out: &[u8], err: &[u8]) -> ShellError {
    let body = if out.is_empty() { err } else { out };
    if status.code() == Some(1) && body.len() <= 65_536 && let Ok(v) = json_ccj::parse(body)
        && v.get("protocol").and_then(Value::as_str) == Some(RUNTIME_PROVIDER_PROTOCOL)
        && let Some(e) = v.get("error") && let Some(code) = e.get("code").and_then(Value::as_str).filter(|c| !c.is_empty()) {
        return map_runtime_provider_code(code, e.get("message").and_then(Value::as_str).unwrap_or(""));
    }
    ShellError::ProviderExecFailed
}
fn drain(pipe: &mut impl Read, output: &mut Vec<u8>, total: &mut u64, cap: u64) -> Result<bool> {
    let mut buffer = [0u8; 8192];
    // Empty the pipe each tick; `cap` (at most 1 MiB), not a per-tick quota, bounds this loop.
    loop {
        match pipe.read(&mut buffer) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                *total = total.saturating_add(n as u64);
                policy::evaluate_provider_response_cap(*total, *total > cap)?;
                output.extend_from_slice(buffer.get(..n).ok_or(CoreError::EvidenceUnavailable)?);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err(e.into()),
        }
    }
}
fn execute(
    entry: &ProviderEntry,
    args: &[String],
    input: &[u8],
    reap_group_on_success: bool,
) -> Result<Vec<u8>> {
    let (status, out, _) = execute_status(entry, args, input, reap_group_on_success, None, false)?;
    if !status.success() { return Err(ShellError::ProviderExecFailed); }
    Ok(out)
}
fn execute_status(entry: &ProviderEntry, args: &[String], input: &[u8], reap_group_on_success: bool, home: Option<&Path>, allow_early_stdin_close: bool)
    -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let mut command = Command::new(&entry.executable);
    command.args(entry.args.as_deref().unwrap_or_default()).args(args).env_clear();
    for key in [
        "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TERM", "TERM_PROGRAM", "COLORTERM", "LANG",
        "LC_ALL",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    if let Some(env) = &entry.env {
        command.envs(env);
    }
    if let Some(dir) = home { command.env("HOME", dir); }
    if reap_group_on_success {
        command.env(HOST_PGID_OWNED, "1");
    }
    let seconds = u64::try_from(entry.effective_timeout_seconds())
        .map_err(|_| CoreError::ProviderTimeoutOutOfBounds)?;
    let deadline = Duration::from_secs(seconds);
    run_bounded_caps(command, input, deadline, (MAX_PROVIDER_RESPONSE_BYTES, None), true, reap_group_on_success, allow_early_stdin_close)
}
/// Runs `command`, in its own process group when `group`. Combined stdout+stderr above `cap`
/// closes `provider_response_overflow` and the deadline `provider_timeout`, discarding all
/// partial output.
pub fn run_bounded(
    command: Command,
    input: &[u8],
    deadline: Duration,
    cap: u64,
    group: bool,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    run_bounded_inner(command, input, deadline, cap, group, group)
}
/// Runs `command` with independent `stdout_cap` and `stderr_cap` byte budgets so stderr never
/// steals from stdout's protocol allowance (`HW-ATT-003`).
pub fn run_bounded_split_cap(
    command: Command,
    input: &[u8],
    deadline: Duration,
    stdout_cap: u64,
    stderr_cap: u64,
    group: bool,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    run_bounded_caps(command, input, deadline, (stdout_cap, Some(stderr_cap)), group, group, false)
}
/// Runs a host service command in its own process group (`HW-SVC-003`): kills the group ONCE
/// on timeout/overflow/I/O error/non-zero exit or `reap_on_success`; preserves detached daemons
/// ONLY on confirmed exit `0` of `start`, with a bounded `50ms` post-exit drain separate from `deadline`.
pub fn run_bounded_service(
    mut command: Command, deadline: Duration, cap: u64, reap_on_success: bool,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    struct Guard { child: Child, pgid: Option<i32>, keep: bool, reaped: bool }
    impl Drop for Guard {
        fn drop(&mut self) {
            if !self.keep {
                if let Some(pg) = self.pgid.take() { let _ = killpg(Pid::from_raw(pg), Signal::SIGKILL); }
                if !self.reaped { let _ = self.child.kill(); let _ = self.child.wait(); }
            }
        }
    }
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
    let started = Instant::now();
    let child = command.spawn().map_err(|e| if e.kind() == io::ErrorKind::NotFound { ShellError::ProviderNotFound } else { ShellError::ProviderExecFailed })?;
    let pgid = i32::try_from(child.id()).ok();
    let mut g = Guard { child, pgid, keep: false, reaped: false };
    let mut stdout = g.child.stdout.take().ok_or(CoreError::EvidenceUnavailable)?;
    let mut stderr = g.child.stderr.take().ok_or(CoreError::EvidenceUnavailable)?;
    nonblocking(&stdout)?; nonblocking(&stderr)?;
    let (mut out, mut err, mut od, mut ed, mut total) = (Vec::new(), Vec::new(), false, false, 0);
    let mut exited: Option<(ExitStatus, Instant)> = None;
    loop {
        if exited.is_none() && started.elapsed() >= deadline { return Err(ShellError::ProviderTimeout); }
        if !od { od = drain(&mut stdout, &mut out, &mut total, cap)?; }
        if !ed { ed = drain(&mut stderr, &mut err, &mut total, cap)?; }
        if exited.is_none() && let Some(st) = g.child.try_wait()? {
            g.reaped = true;
            if (reap_on_success || !st.success()) && let Some(pg) = g.pgid.take() {
                let _ = killpg(Pid::from_raw(pg), Signal::SIGKILL);
            }
            exited = Some((st, Instant::now()));
        }
        if let Some((st, at)) = exited && ((od && ed) || at.elapsed() >= Duration::from_millis(50)) {
            g.keep = true;
            return Ok((st, out, err));
        }
        thread::sleep(Duration::from_millis(1));
    }
}
fn run_bounded_inner(
    command: Command,
    input: &[u8],
    deadline: Duration,
    cap: u64,
    group: bool,
    reap_on_success: bool,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    run_bounded_caps(command, input, deadline, (cap, None), group, reap_on_success, false)
}
fn run_bounded_caps(
    mut command: Command,
    input: &[u8],
    deadline: Duration,
    (cap, stderr_cap): (u64, Option<u64>),
    group: bool,
    reap_on_success: bool,
    allow_early_stdin_close: bool,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if group {
        command.process_group(0);
    }
    let started = Instant::now();
    let child = command.spawn().map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            ShellError::ProviderNotFound
        } else {
            ShellError::ProviderExecFailed
        }
    })?;
    let mut child = Running(child, false, group, reap_on_success);
    let mut stdin = child.0.stdin.take();
    let mut stdout = child
        .0.stdout.take().ok_or(CoreError::EvidenceUnavailable)?;
    let mut stderr = child
        .0.stderr.take().ok_or(CoreError::EvidenceUnavailable)?;
    if let Some(pipe) = &stdin {
        nonblocking(pipe)?;
    }
    nonblocking(&stdout)?;
    nonblocking(&stderr)?;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let (mut out_done, mut err_done, mut written, mut out_total, mut err_total) =
        (false, false, 0, 0, 0);
    loop {
        if started.elapsed() >= deadline {
            return Err(ShellError::ProviderTimeout);
        }
        if let Some(pipe) = &mut stdin {
            if let Some(remaining) = input.get(written..).filter(|v| !v.is_empty()) {
                match pipe.write(remaining) {
                    Ok(0) => return Err(ShellError::ProviderExecFailed),
                    Ok(n) => written += n,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(e) if allow_early_stdin_close && e.kind() == io::ErrorKind::BrokenPipe => { stdin = None; }
                    Err(_) => return Err(ShellError::ProviderExecFailed),
                }
            } else {
                stdin = None;
            }
        }
        if !out_done {
            out_done = drain(&mut stdout, &mut out, &mut out_total, cap)?;
        }
        if !err_done {
            err_done = match stderr_cap {
                Some(ecap) => drain(&mut stderr, &mut err, &mut err_total, ecap)?,
                None => drain(&mut stderr, &mut err, &mut out_total, cap)?,
            };
        }
        if let Some(status) = child.0.try_wait()? {
            if !out_done || !err_done {
                thread::sleep(Duration::from_millis(1));
                continue;
            }
            if !allow_early_stdin_close && status.success() && written < input.len() {
                return Err(ShellError::ProviderExecFailed);
            }
            child.1 = true;
            return Ok((status, out, err));
        }
        thread::sleep(Duration::from_millis(1));
    }
}

#[derive(Debug, serde::Deserialize)]
pub struct ProviderDomainError { pub code: String, pub subject: Option<String> }
#[derive(Debug)]
pub enum ProviderCallError { Domain(ProviderDomainError), Shell(ShellError) }
impl From<ShellError> for ProviderCallError {
    fn from(e: ShellError) -> Self { Self::Shell(e) }
}
impl From<ProviderCallError> for ShellError {
    fn from(e: ProviderCallError) -> Self {
        match e { ProviderCallError::Shell(e) => e, ProviderCallError::Domain(_) => WireError::InvalidKnobValue.into() }
    }
}
#[derive(PartialEq)]
pub(crate) struct ProviderFingerprint {
    pub entry: ProviderEntry, pub(crate) digest: String, pub(crate) posture: curator_core::Posture,
}
pub fn presence_map(plugins: &PluginsConfig) -> BTreeMap<String, bool> {
    plugins.vendor_allowed_auth_env_keys().into_iter().map(|k| (k.clone(), std::env::var_os(&k).is_some_and(|v| !v.is_empty()))).collect()
}
pub fn effective_permissions_policy(loaded: &LoadedConfig, profile: Option<&str>) -> curator_wire::EffectivePermissions {
    let raw = loaded.effective().raw();
    let mode = profile.and_then(|p| raw.pointer(&format!("/environments/permissions/{p}")).and_then(Value::as_str))
        .or_else(|| raw.pointer("/environments/permissions/*").and_then(Value::as_str)).unwrap_or("native").to_owned();
    let locked = loaded.system_locks().iter().any(|l| matches!(l.as_str(), "environments" | "environments.permissions" | "environments.permissions.*") || profile.is_some_and(|p| l == &format!("environments.permissions.{p}")));
    curator_wire::EffectivePermissions { mode, locked }
}
fn populate_compile_authority(req: &mut LaunchCompileRequest, store: &ConfigStore, loaded: &LoadedConfig, plugins: &PluginsConfig) -> Result<()> {
    req.curator_home = Some(crate::config_store::path_text(&store.paths.home_dir.join(".curator"))?.to_owned());
    req.expected_plugins_sha256 = Some(plugins.canonical_sha256()?);
    let mut pol = effective_permissions_policy(loaded, req.spec.as_ref().and_then(|s| s.environment.as_deref()).filter(|s| !s.is_empty()));
    if let Some(p) = &req.effective_permissions {
        if !matches!(p.mode.as_str(), "native" | "yolo") { return Err(CoreError::EvidenceUnavailable.into()); }
        if !pol.locked && p.mode == "native" && (p.locked || pol.mode != "native") { pol = p.clone(); }
    }
    if !matches!(pol.mode.as_str(), "native" | "yolo") { return Err(CoreError::EvidenceUnavailable.into()); }
    req.effective_permissions = Some(pol);
    if req.auth_env_present.is_none() { let p = presence_map(plugins); if !p.is_empty() { req.auth_env_present = Some(p); } }
    Ok(())
}
pub(crate) struct TempCatalogOracle<'a> {
    runner: &'a ProviderRunner, entry: ProviderEntry, root: tempfile::TempDir, plugins_sha256: String,
}
impl<'a> TempCatalogOracle<'a> {
    pub fn new(runner: &'a ProviderRunner, entry: &ProviderEntry, catalog: Option<&str>) -> Result<Self> {
        let plugins_sha256 = runner.store.load_effective()?.system_plugins_sha256()?;
        let home = runner.store.paths.home_dir.canonicalize()?;
        let roots = [".curator", ".haligward", ".archon"].map(|p| home.join(p));
        let base = [std::env::temp_dir(), "/tmp".into()].into_iter().filter_map(|p| p.canonicalize().ok())
            .find(|p| roots.iter().all(|r| !p.starts_with(r) && !r.canonicalize().is_ok_and(|r| p.starts_with(r))))
            .ok_or(CoreError::PolicyPathUntrusted)?;
        let root = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir_in(base)?;
        let dir = root.path();
        for child in [".curator", "bin", "agent-home"] { crate::fs_safe::ensure_private_dir(&dir.join(child))?; }
        if let Some(text) = catalog.filter(|s| !s.is_empty()) {
            crate::fs_safe::atomic_write_file(&dir.join(".curator/catalog.toml"), text.as_bytes(), 0o600)?;
        }
        for bin in ["codex", "claude", "kimi", "agy", "pi"] {
            fs::File::create(dir.join("bin").join(bin))?.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
        let mut entry = entry.clone();
        for key in ["HOME", "TMPDIR"] {
            entry.env.get_or_insert_default().insert(key.into(), crate::config_store::path_text(dir)?.into());
        }
        Ok(Self { runner, entry, root, plugins_sha256 })
    }
    pub fn capabilities(&self) -> Result<Value> { self.runner.runtime_capabilities_entry(&self.entry) }
    pub fn probe(&self, h: Harness, model: &str, effort: Option<&str>)
        -> std::result::Result<LaunchCompileResult, ProviderCallError> {
        let dir = crate::config_store::path_text(self.root.path())?;
        let effort = effort.filter(|e| *e != "none");
        let request = serde_json::from_value(json!({
            "env_id":h.canonical(),"home":format!("{dir}/agent-home"),"work_dir":dir,"permission_mode":"native",
            "tool_release":"1.5.16","env":[format!("HOME={dir}"),format!("PATH={dir}/bin")],"model":model,"effort":effort,
            "curator_home":format!("{dir}/.curator"),"expected_plugins_sha256":&self.plugins_sha256,
            "effective_permissions":{"mode":"native","locked":true}
        })).map_err(ShellError::from)?;
        let result = self.runner.runtime_launch_compile_entry(&self.entry, &request)?;
        if curator_wire::providers_wire::parse_provider_system(&result.system).ok() != Some(h) {
            return Err(ShellError::from(WireError::ProviderInvalidResponse).into());
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_store::ConfigPaths;
    use serde_json::json;

    #[test]
    fn missing_v7_posture_refuses_runtime_override_in_subprocess() -> Result<()> {
        if let Some(home) = std::env::var_os("CURATOR_TEST_PROVIDER_HOME") {
            let mut paths = ConfigPaths::new(home, None);
            paths.system_config_path = paths.home_dir.join("system.json");
            let runner = ProviderRunner::new(ConfigStore::new(paths));
            assert_eq!(
                runner
                    .resolve(ProviderRole::RuntimeProvider, None)
                    .err()
                    .map(|e| e.code()),
                Some("provider_env_override_refused")
            );
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        std::fs::create_dir(temp.path().join(".curator"))?;
        std::fs::write(
            temp.path().join(".curator/config.json"),
            br#"{"schema_version":7,"skills_root":"/tmp/skills","projects":{}}"#,
        )?;
        let mut command = Command::new(std::env::current_exe()?);
        for prefix in ["CURATOR", "HALIGWARD", "ARCHON"] {
            for suffix in ["CONFIG", "HOME", "SYSTEM_CONFIG"] {
                command.env_remove(format!("{prefix}_{suffix}"));
            }
        }
        let output = command
            .args([
                "--exact",
                "providers::tests::missing_v7_posture_refuses_runtime_override_in_subprocess",
                "--nocapture",
            ])
            .env("CURATOR_TEST_PROVIDER_HOME", temp.path())
            .env("CURATOR_RUNTIME_PROVIDER", "/example/provider")
            .output()?;
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }
    #[test]
    fn hardened_provider_config_rejects_loader_and_path_overrides() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("config.json");
        let mut paths = ConfigPaths::new(temp.path(), Some(path.clone()));
        paths.system_config_path = temp.path().join("system.json");
        let runner = ProviderRunner::new(ConfigStore::new(paths));
        for key in ["DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "PATH"] {
            for posture in ["hardened", "permissive"] {
                let raw = json!({"schema_version":12,"skills_root":"/tmp/skills","projects":{},"security_posture":posture,"providers":{"runtime_provider":{"executable":"example-provider","env":{key:"synthetic"}}}});
                std::fs::write(&path, serde_json::to_vec(&raw)?)?;
                assert_eq!(
                    runner.resolve(ProviderRole::RuntimeProvider, None).is_ok(),
                    posture == "permissive"
                );
            }
        }
        Ok(())
    }
    #[test]
    fn dispatch_boundary_and_temp_catalog_oracle_enforce_compile_authority() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cap = temp.path().join("captured.json");
        let exe = temp.path().join("mock-rt");
        let body = format!("#!/bin/sh\ncat > \"{}\"\nprintf '{{\"protocol\":\"runtime-provider/v1\",\"system\":\"codex_cli\",\"binary\":\"/bin/echo\",\"argv\":[],\"env\":[]}}\\n'\n", cap.display());
        fs::write(&exe, body)?;
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700))?;
        let curator = temp.path().join(".curator");
        fs::create_dir(&curator)?;
        let cfg = json!({"schema_version":12,"skills_root":"/tmp/skills","projects":{},"providers":{"runtime_provider":{"executable":exe}}});
        fs::write(curator.join("config.json"), json_ccj::canonical(&cfg)?)?;
        let mut paths = ConfigPaths::new(temp.path(), None);
        paths.system_config_path = temp.path().join("absent-system.json");
        let runner = ProviderRunner::new(ConfigStore::new(paths));
        let empty_sha = json_ccj::sha256_hex(b"{}");

        // 1. Direct ProviderRunner::runtime_launch_compile on unpopulated request populates authority!
        let bare: LaunchCompileRequest = serde_json::from_value(json!({}))?;
        assert_eq!(runner.runtime_launch_compile(&bare)?.binary, "/bin/echo");
        let got: Value = serde_json::from_slice(&fs::read(&cap)?)?;
        assert_eq!(got["curator_home"], json!(curator.to_str().unwrap_or("")));
        assert_eq!(got["expected_plugins_sha256"], json!(empty_sha));
        assert_eq!(got["effective_permissions"], json!({"mode": "native", "locked": false}));

        // 2. Low-level runtime_launch_compile_entry refuses missing authority without spawning provider!
        fs::remove_file(&cap)?;
        let entry: ProviderEntry = serde_json::from_value(json!({"executable": exe}))?;
        assert!(runner.runtime_launch_compile_entry(&entry, &bare).is_err());
        assert!(!cap.exists(), "unguarded entry must never spawn provider");

        // 3. Conflicting caller-prepopulated permissions (no spec.environment):
        //    (a) unlocked loaded native never loosens to caller yolo;
        //    (b) unlocked loaded native preserves stricter explicit locked native;
        //    (c) freshly loaded system-locked native unconditionally overrides caller unlocked yolo!
        let conflicting: LaunchCompileRequest = serde_json::from_value(json!({
            "effective_permissions": {"mode": "yolo", "locked": false}
        }))?;
        assert_eq!(runner.runtime_launch_compile(&conflicting)?.binary, "/bin/echo");
        assert_eq!(serde_json::from_slice::<Value>(&fs::read(&cap)?)?["effective_permissions"], json!({"mode": "native", "locked": false}));
        let stricter: LaunchCompileRequest = serde_json::from_value(json!({
            "effective_permissions": {"mode": "native", "locked": true}
        }))?;
        assert_eq!(runner.runtime_launch_compile(&stricter)?.binary, "/bin/echo");
        assert_eq!(serde_json::from_slice::<Value>(&fs::read(&cap)?)?["effective_permissions"], json!({"mode": "native", "locked": true}));
        let sys_path = temp.path().join("sys-locked.json");
        let sys_raw = json!({
            "schema_version": 12,
            "environments": {"permissions": {"starter": "native"}},
            "locked": ["environments.permissions"]
        });
        fs::write(&sys_path, json_ccj::canonical(&sys_raw)?)?;
        let mut locked_paths = ConfigPaths::new(temp.path(), None);
        locked_paths.system_config_path = sys_path.clone();
        let locked_runner = ProviderRunner::new(ConfigStore::new(locked_paths));
        crate::config_store::tests::with_test_system_policy(&sys_path, sys_raw, || -> Result<()> {
            assert_eq!(locked_runner.runtime_launch_compile(&conflicting)?.binary, "/bin/echo");
            let got_locked: Value = serde_json::from_slice(&fs::read(&cap)?)?;
            assert_eq!(got_locked["effective_permissions"], json!({"mode": "native", "locked": true}));
            Ok(())
        })?;

        // 4. TempCatalogOracle::probe populates isolated curator_home, expected_plugins_sha256, and locked native!
        let oracle = TempCatalogOracle::new(&runner, &entry, None)?;
        assert_eq!(oracle.probe(Harness::CodexCli, "gpt-6-luna", Some("high")).map_err(ShellError::from)?.binary, "/bin/echo");
        let probe_got: Value = serde_json::from_slice(&fs::read(&cap)?)?;
        assert!(probe_got["curator_home"].as_str().is_some_and(|s| s.ends_with("/.curator")));
        assert_eq!(probe_got["expected_plugins_sha256"], json!(empty_sha));
        assert_eq!(probe_got["effective_permissions"], json!({"mode": "native", "locked": true}));

        // 5. Host-only LaunchSpec ui & compaction metadata stripped at BOTH dispatch boundaries; invalid compaction fails closed before spawn.
        let with_host_meta: LaunchCompileRequest = serde_json::from_value(json!({"spec":{"version":"launch-spec/v1","seat":"lead","harness":"antigravity","backend":"native","ui":{"preset":"antigravity-dark"},"compaction":{"policy":"manual","action":"native_slash","adapter_id":"antigravity.native-slash.v1","verified_release":"1.5.21"}},"curator_home":curator.to_str().unwrap_or(""),"expected_plugins_sha256":empty_sha,"effective_permissions":{"mode":"native","locked":false}}))?;
        assert_eq!(runner.runtime_launch_compile(&with_host_meta)?.binary, "/bin/echo");
        let stripped_got: Value = serde_json::from_slice(&fs::read(&cap)?)?;
        assert!(stripped_got["spec"].get("compaction").is_none() && stripped_got["spec"].get("ui").is_none());
        fs::remove_file(&cap)?;
        assert_eq!(runner.runtime_launch_compile_entry(&entry, &with_host_meta).map_err(ShellError::from)?.binary, "/bin/echo");
        let stripped_entry: Value = serde_json::from_slice(&fs::read(&cap)?)?;
        assert!(stripped_entry["spec"].get("compaction").is_none() && stripped_entry["spec"].get("ui").is_none());
        fs::remove_file(&cap)?;
        let invalid_compaction: LaunchCompileRequest = serde_json::from_value(json!({"spec":{"version":"launch-spec/v1","seat":"lead","harness":"antigravity","backend":"tmux","compaction":{"action":"native_slash","adapter_id":"antigravity.native-slash.v1","verified_release":"1.5.21"}},"curator_home":curator.to_str().unwrap_or(""),"expected_plugins_sha256":empty_sha,"effective_permissions":{"mode":"native","locked":false}}))?;
        assert!(runner.runtime_launch_compile(&invalid_compaction).is_err() && runner.runtime_launch_compile_entry(&entry, &invalid_compaction).is_err() && !cap.exists());
        Ok(())
    }
}
