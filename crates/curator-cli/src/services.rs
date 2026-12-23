//! `SPEC-030` (`HW-SVC-004..006`) orchestration for `curator service start|stop|status`, `up`, and `down`.
use curator_core::CoreError;
use curator_shell::{
    Result, ShellError, config_store::{ConfigStore, LoadedConfig}, launch::SeatStore, providers::ProviderRunner,
    services::{LifecycleLock, SeatLiveness, authenticate_service_registry, invoke_service_cmd, probe_seat_live, validate_service_executable},
};
use curator_wire::{
    WireError, ident::{SeatName, ServiceName}, json_ccj,
    providers_wire::{
        LaunchSpec, ProviderEntry, SeatServiceBinding, ServiceEntry, decode_seat_service_bindings,
        decode_service_entry, validate_seat_services_exclusivity, validate_service_extra_args,
    },
};
use serde_json::{Value, json};
use std::{collections::{BTreeMap, BTreeSet}, os::unix::process::ExitStatusExt, thread, time::{Duration, Instant}};

#[derive(Debug, Clone)]
pub struct PlannedService {
    pub name: ServiceName, pub entry: ServiceEntry, pub args: Vec<String>,
}
pub fn sanitize_summary(b: &[u8]) -> String {
    let mut out = String::new();
    for c in String::from_utf8_lossy(b).chars() {
        if !c.is_control() { if out.len() + c.len_utf8() > 512 { break; } out.push(c); }
    }
    out.trim().to_owned()
}
pub fn non_canonical_config(store: &ConfigStore, loaded: &LoadedConfig) -> bool {
    store.paths.user_override().is_some()
        || loaded.source_path.as_ref().is_some_and(|p| p != &store.paths.home_dir.join(".curator/config.json"))
}
pub fn registered_services(l: &LoadedConfig) -> Result<BTreeMap<String, ServiceEntry>> {
    let mut out = BTreeMap::new();
    for (k, raw) in l.effective.raw().get("services").and_then(Value::as_object).into_iter().flatten() {
        ServiceName::parse(k)?; out.insert(k.clone(), decode_service_entry(raw)?);
    }
    Ok(out)
}
pub fn seat_service_bindings(l: &LoadedConfig) -> Result<BTreeMap<String, Vec<SeatServiceBinding>>> {
    let mut out = BTreeMap::new();
    for (k, raw) in l.effective.raw().get("seat_services").and_then(Value::as_object).into_iter().flatten() {
        SeatName::parse(k)?; out.insert(k.clone(), decode_seat_service_bindings(raw)?);
    }
    validate_seat_services_exclusivity(&out)?;
    Ok(out)
}
fn check_effective_argv(base: &[String], extra: &[String], forbidden: &[&[String]]) -> Result<()> {
    let eff: Vec<String> = base.iter().chain(extra.iter()).cloned().collect();
    if forbidden.contains(&eff.as_slice()) { Err(WireError::InvalidKnobValue.into()) } else { Ok(()) }
}
fn load_enabled_service(loaded: &LoadedConfig, name: &ServiceName) -> Result<ServiceEntry> {
    let reg = registered_services(loaded)?;
    let entry = reg.get(name.as_str()).cloned().ok_or_else(|| ShellError::from(CoreError::EvidenceUnavailable).with_detail(format!("service '{name}' is not registered")))?;
    if !entry.is_enabled() { return Err(ShellError::from(CoreError::ProviderDisabled).with_detail(format!("service '{name}' is disabled"))); }
    Ok(entry)
}
pub fn run_service_status(store: &ConfigStore, loaded: &LoadedConfig, name: &ServiceName, extra: &[String]) -> Result<Value> {
    authenticate_service_registry(store, loaded)?;
    let entry = load_enabled_service(loaded, name)?;
    validate_service_extra_args(extra, entry.allows_extra_args())?;
    check_effective_argv(&entry.status_args, extra, &[&entry.start_args, &entry.stop_args])?;
    validate_service_executable(&entry.executable, loaded.posture())?;
    let (st, out, err) = invoke_service_cmd(&entry.executable, &entry.status_args, extra, &store.paths.home_dir, entry.effective_status_timeout(), true)?;
    Ok(json!({"ok": true, "name": name.as_str(), "running": st.success(), "exit_code": st.code(), "signal": st.signal(), "stdout": sanitize_summary(&out), "stderr": sanitize_summary(&err)}))
}
pub fn run_service_start(store: &ConfigStore, loaded: &LoadedConfig, name: &ServiceName, extra: &[String]) -> Result<Value> {
    authenticate_service_registry(store, loaded)?;
    let _lock = LifecycleLock::acquire(&store.paths)?;
    authenticate_service_registry(store, loaded)?;
    store.verify_loaded_preimages(loaded)?;
    let entry = load_enabled_service(loaded, name)?;
    validate_service_extra_args(extra, entry.allows_extra_args())?;
    check_effective_argv(&entry.start_args, extra, &[&entry.stop_args, &entry.status_args])?;
    validate_service_executable(&entry.executable, loaded.posture())?;
    let (st, out, err) = invoke_service_cmd(&entry.executable, &entry.start_args, extra, &store.paths.home_dir, entry.effective_start_timeout(), false)?;
    if !st.success() {
        return Err(ShellError::ProviderExecFailed.with_detail(format!("service '{name}' start failed (exit {}): {}", st.code().unwrap_or(-1), sanitize_summary(&err))));
    }
    Ok(json!({"ok": true, "name": name.as_str(), "args": extra, "action": "started", "stdout": sanitize_summary(&out), "stderr": sanitize_summary(&err)}))
}
pub fn run_service_stop(store: &ConfigStore, loaded: &LoadedConfig, name: &ServiceName) -> Result<Value> {
    authenticate_service_registry(store, loaded)?;
    let _lock = LifecycleLock::acquire(&store.paths)?;
    authenticate_service_registry(store, loaded)?;
    store.verify_loaded_preimages(loaded)?;
    let entry = load_enabled_service(loaded, name)?;
    validate_service_executable(&entry.executable, loaded.posture())?;
    let (st, out, err) = invoke_service_cmd(&entry.executable, &entry.stop_args, &[], &store.paths.home_dir, entry.effective_stop_timeout(), true)?;
    if !st.success() {
        return Err(ShellError::ProviderExecFailed.with_detail(format!("service '{name}' stop failed (exit {}): {}", st.code().unwrap_or(-1), sanitize_summary(&err))));
    }
    Ok(json!({"ok": true, "name": name.as_str(), "action": "stopped", "stdout": sanitize_summary(&out), "stderr": sanitize_summary(&err)}))
}
pub fn plan_up_services(store: &ConfigStore, loaded: &LoadedConfig, specs: &[LaunchSpec]) -> Result<Vec<PlannedService>> {
    let (all, mut order, mut by_name) = (seat_service_bindings(loaded)?, Vec::new(), BTreeMap::<String, Vec<String>>::new());
    for spec in specs {
        for b in all.get(&spec.seat).into_iter().flatten() {
            let key = b.name.as_str();
            if let Some(prev) = by_name.get(key) {
                if prev != &b.args { return Err(ShellError::from(WireError::InvalidKnobValue).with_detail(format!("conflicting args for service '{key}' in up batch"))); }
            } else { order.push(b.name.clone()); by_name.insert(key.to_owned(), b.args.clone()); }
        }
    }
    if order.is_empty() { return Ok(Vec::new()); }
    if non_canonical_config(store, loaded) {
        return Err(ShellError::from(CoreError::PolicyPathUntrusted).with_detail("service-bound up requires canonical ~/.curator/config.json"));
    }
    authenticate_service_registry(store, loaded)?;
    let mut planned = Vec::with_capacity(order.len());
    for name in order {
        let entry = load_enabled_service(loaded, &name)?;
        let args = by_name.remove(name.as_str()).ok_or(CoreError::EvidenceUnavailable)?;
        validate_service_extra_args(&args, entry.allows_extra_args())?;
        check_effective_argv(&entry.start_args, &args, &[&entry.stop_args, &entry.status_args])?;
        validate_service_executable(&entry.executable, loaded.posture())?;
        planned.push(PlannedService { name, entry, args });
    }
    Ok(planned)
}
pub fn dry_run_up_rows(plan: &[PlannedService]) -> Vec<Value> {
    plan.iter().map(|p| json!({"name": p.name.as_str(), "args": p.args, "action": "would_ensure", "ok": true})).collect()
}
pub fn ensure_up_services(store: &ConfigStore, loaded: &LoadedConfig, plan: &[PlannedService], verify_boundary: &dyn Fn() -> Result<()>) -> std::result::Result<Vec<Value>, (ShellError, Vec<Value>)> {
    let mut rows = Vec::with_capacity(plan.len());
    for (idx, p) in plan.iter().enumerate() {
        let res = authenticate_service_registry(store, loaded).and_then(|()| verify_boundary())
            .and_then(|()| validate_service_executable(&p.entry.executable, loaded.posture()))
            .and_then(|()| invoke_service_cmd(&p.entry.executable, &p.entry.start_args, &p.args, &store.paths.home_dir, p.entry.effective_start_timeout(), false));
        let fail = match res {
            Ok((st, _, _)) if st.success() => { rows.push(json!({"name": p.name.as_str(), "args": p.args, "action": "ensured", "ok": true})); continue; }
            Ok((st, _, eb)) => (ShellError::ProviderExecFailed, format!("exit {}: {}", st.code().unwrap_or(-1), sanitize_summary(&eb))),
            Err(e) => { let d = sanitize_summary(e.detail().unwrap_or(e.code()).as_bytes()); (e, d) }
        };
        rows.push(json!({"name": p.name.as_str(), "args": p.args, "action": "failed", "ok": false, "code": fail.0.code(), "error": fail.1}));
        rows.extend(plan.iter().skip(idx + 1).map(|r| json!({"name": r.name.as_str(), "args": r.args, "action": "unattempted", "ok": false})));
        return Err((fail.0.with_detail(format!("service '{}' start failed", p.name)), rows));
    }
    Ok(rows)
}
fn host_unavail(stderr: &[u8]) -> bool { stderr.starts_with(b"host_unavailable:") }
/// Validates `curator-host stop` stdout JSON strictly (execution identity + non-contradictory stop fields).
fn validate_stop_reply(out: &[u8], seat: &str) -> std::result::Result<(), ()> {
    let v = json_ccj::parse(out).map_err(|_| ())?;
    if v.get("code").and_then(Value::as_str) != Some("ok") { return Err(()); }
    let st = v.get("state").and_then(Value::as_object).ok_or(())?;
    if st.get("execution").and_then(Value::as_str) != Some(seat) { return Err(()); }
    if matches!(st.get("stop_requested"), Some(Value::Bool(false))) { return Err(()); }
    if let Some(rc) = v.pointer("/runner/code") && rc.as_str() != Some("stopped") { return Err(()); }
    Ok(())
}
fn bound_down_envelope(out: &mut Value) {
    if json_ccj::canonical(out).is_ok() { return; }
    let Some(obj) = out.as_object_mut() else { return };
    let (sc, svc_c) = (obj.get("seats").and_then(Value::as_array).map_or(0, Vec::len), obj.get("services").and_then(Value::as_array).map_or(0, Vec::len));
    let sanitize_keys = |o: &mut serde_json::Map<String, Value>, keys: &[&str]| {
        for &k in keys { if let Some(s) = o.get(k).and_then(Value::as_str).map(|s| sanitize_summary(s.as_bytes())) { o.insert(k.into(), json!(s)); } }
    };
    if let Some(Value::Array(seats)) = obj.get_mut("seats") {
        for r in seats.iter_mut() { if let Some(o) = r.as_object_mut() { o.retain(|k, _| matches!(k.as_str(), "seat" | "action" | "ok" | "code" | "message")); sanitize_keys(o, &["code", "message"]); } }
    }
    if let Some(Value::Array(svcs)) = obj.get_mut("services") {
        for r in svcs.iter_mut() { if let Some(o) = r.as_object_mut() { o.retain(|k, _| matches!(k.as_str(), "name" | "action" | "ok" | "code" | "error" | "hint")); sanitize_keys(o, &["code", "error", "hint"]); } }
    }
    obj.insert("truncated".into(), json!(true));
    if json_ccj::canonical(&Value::Object(obj.clone())).is_err() {
        if let Some(Value::Array(seats)) = obj.get_mut("seats") { seats.truncate(64); }
        if let Some(Value::Array(svcs)) = obj.get_mut("services") { svcs.truncate(64); }
        obj.insert("seat_count".into(), json!(sc)); obj.insert("service_count".into(), json!(svc_c));
        if json_ccj::canonical(&Value::Object(obj.clone())).is_err() {
            obj.insert("seats".into(), json!([])); obj.insert("services".into(), json!([]));
        }
    }
}
/// Stops target seat(s) cleanly via `session_host` and reports bound host services as
/// `manual_stop_required` with explicit `curator service stop <name>` guidance (never invokes
/// `stop_args` automatically from `down`).
#[allow(clippy::too_many_arguments)]
pub fn run_down(
    store: &ConfigStore, loaded: &LoadedConfig, seat_store: &SeatStore, runner: &ProviderRunner,
    session_host: Option<&ProviderEntry>, target_specs: &[LaunchSpec], launch_hashes: &[String], dry_run: bool,
) -> Result<Value> {
    authenticate_service_registry(store, loaded)?;
    let pre_bindings = seat_service_bindings(loaded)?;
    let _lock = if dry_run { None } else { Some(LifecycleLock::acquire(&store.paths)?) };
    authenticate_service_registry(store, loaded)?;
    if !dry_run {
        store.verify_loaded_preimages(loaded)?;
        for (spec, sha) in target_specs.iter().zip(launch_hashes) {
            seat_store.verify_launch_preimage_in_active(&spec.seat, sha).map_err(|_| ShellError::from(CoreError::ConfigPreimageChanged))?;
        }
    }
    let active_home = seat_store.active_home();
    let mut seat_rows = Vec::with_capacity(target_specs.len());
    for (spec, sha) in target_specs.iter().zip(launch_hashes) {
        let seat = spec.seat.as_str();
        if dry_run {
            let (a, ok) = match probe_seat_live(active_home, seat) {
                SeatLiveness::Live => ("would_stop", true),
                SeatLiveness::Stopped => ("already_stopped", true),
                SeatLiveness::Unknown => ("would_stop_unknown", false),
            };
            seat_rows.push(json!({"seat": seat, "action": a, "ok": ok})); continue;
        }
        authenticate_service_registry(store, loaded)?;
        store.verify_loaded_preimages(loaded)?;
        seat_store.verify_launch_preimage_in_active(seat, sha).map_err(|_| ShellError::from(CoreError::ConfigPreimageChanged))?;
        let host = session_host.ok_or(CoreError::EvidenceUnavailable)?;
        let argv = vec!["stop".into(), "--home".into(), active_home.to_string_lossy().into_owned(), "--execution".into(), seat.into(), "--timeout".into(), "10s".into()];
        let (action, ok, code, msg) = match runner.invoke_entry_split(host, &argv, b"", true) {
            Ok((st, out, _)) if st.success() => match validate_stop_reply(&out, seat) {
                Ok(()) => {
                    let (dl, mut done) = (Instant::now() + Duration::from_secs(2), false);
                    while Instant::now() < dl { if probe_seat_live(active_home, seat) == SeatLiveness::Stopped { done = true; break; } thread::sleep(Duration::from_millis(50)); }
                    if done { ("stopped", true, None, None) }
                    else { ("error", false, Some("evidence_unavailable"), Some("seat did not converge to stopped state".into())) }
                }
                Err(()) => ("error", false, Some("provider_invalid_response"), Some("invalid stop response from session_host".into())),
            },
            Ok((st, _, err)) if st.code() == Some(1) && host_unavail(&err) =>
                if probe_seat_live(active_home, seat) == SeatLiveness::Stopped { ("already_stopped", true, None, None) }
                else { ("error", false, Some("evidence_unavailable"), Some("host_unavailable while seat lock or socket still active or untrusted".into())) },
            Ok((st, _, err)) => ("error", false, Some("provider_exec_failed"), Some(format!("stop failed (exit {}): {}", st.code().unwrap_or(-1), sanitize_summary(&err)))),
            Err(e) => ("error", false, Some(e.code()), Some(sanitize_summary(e.detail().unwrap_or(e.code()).as_bytes()))),
        };
        let mut row = json!({"seat": seat, "action": action, "ok": ok});
        if let Some(o) = row.as_object_mut() {
            if let Some(c) = code { o.insert("code".into(), json!(c)); }
            if let Some(m) = msg { o.insert("message".into(), json!(m)); }
        }
        seat_rows.push(row);
    }
    let (mut seen, mut service_rows) = (BTreeSet::new(), Vec::new());
    for spec in target_specs {
        for b in pre_bindings.get(&spec.seat).into_iter().flatten() {
            let svc = b.name.as_str();
            if seen.insert(svc.to_owned()) {
                service_rows.push(json!({"name": svc, "action": "manual_stop_required", "ok": true, "hint": format!("curator service stop {svc}")}));
            }
        }
    }
    let ok = seat_rows.iter().all(|r| r.get("ok") == Some(&Value::Bool(true)));
    let mut out = json!({"ok": ok, "dry_run": dry_run, "home_dir": active_home, "seats": seat_rows, "services": service_rows});
    bound_down_envelope(&mut out);
    Ok(out)
}
