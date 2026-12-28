//! Lossless configuration snapshots and transactional edits over the core policy gates.
use crate::{
    Result,
    fs_safe::{self, Observation},
};
use curator_core::{
    CoreError, Harness, KnobKind, ObservationKind, Posture, ProfileSelKind, ProviderRole,
    SystemPolicyDecision, knob, policy,
};
use curator_wire::{
    HarnessRef, PluginBindingEntry, PluginId, PluginsConfig, PresetEntry, PresetName, WireError,
    config::{MachineConfig, SystemConfig},
    ident::{AttachmentSlot, HarnessExt, ProfileId, SeatName, ServiceName, SourceId},
    json_ccj,
    knob::{KnobAddress, KnobValue, ProfileSel, parse_knob_value, render_knob_path},
    plugins::{decode_harness_plugin, decode_vendor_plugin},
    providers_wire::{
        AttachmentEntry, ProviderEntry, SeatServiceBinding, ServiceEntry,
        validate_seat_service_bindings,
    },
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, io::Read, os::unix::fs::MetadataExt, path::{Path, PathBuf}};

mod catalog;
pub use catalog::ModelEdit;
pub const SYSTEM_CONFIG_PATH: &str = "/etc/curator/config.json";
const SYSTEM_ENV: [&str; 3] = [
    "CURATOR_SYSTEM_CONFIG",
    "HALIGWARD_SYSTEM_CONFIG",
    "ARCHON_SYSTEM_CONFIG",
];

#[derive(Debug, Clone)]
pub struct ConfigPaths {
    pub home_dir: PathBuf,
    pub raw_home_dir: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
    /// Explicit embedding/test seam; never sourced from an environment variable.
    pub system_config_path: PathBuf,
}
impl ConfigPaths {
    pub fn new(home_dir: impl Into<PathBuf>, config_path: Option<PathBuf>) -> Self {
        Self {
            home_dir: home_dir.into(),
            raw_home_dir: None,
            config_path,
            system_config_path: SYSTEM_CONFIG_PATH.into(),
        }
    }
    pub fn with_raw_home(mut self, raw: PathBuf) -> Self { self.raw_home_dir = Some(raw); self }
    pub fn user_override(&self) -> Option<PathBuf> {
        if let Some(path) = &self.config_path {
            return Some(path.clone());
        }
        for key in [
            "CURATOR_CONFIG",
            "CURATOR_HOME",
            "HALIGWARD_CONFIG",
            "HALIGWARD_HOME",
            "ARCHON_CONFIG",
            "ARCHON_HOME",
        ] {
            if let Some(value) = std::env::var_os(key).filter(|v| !v.is_empty()) {
                let path = self.expand_home(PathBuf::from(value));
                return Some(if key.ends_with("_HOME") {
                    path.join("config.json")
                } else {
                    path
                });
            }
        }
        None
    }
    fn expand_home(&self, path: PathBuf) -> PathBuf {
        if let Ok(tail) = path.strip_prefix("~") {
            self.home_dir.join(tail)
        } else {
            path
        }
    }
    pub fn write_path(&self) -> PathBuf {
        self.user_override().unwrap_or_else(|| self.home_dir.join(".curator/config.json"))
    }
    pub fn read_paths(&self) -> Vec<PathBuf> {
        match self.user_override() {
            Some(p) => vec![p],
            None => [".curator", ".haligward", ".archon"].iter().map(|p| self.home_dir.join(p).join("config.json"))
                .collect(),
        }
    }
    pub(crate) fn fixed_system_paths(&self) -> Vec<PathBuf> {
        if self.system_config_path != Path::new(SYSTEM_CONFIG_PATH) {
            return vec![self.system_config_path.clone()];
        }
        [
            SYSTEM_CONFIG_PATH,
            "/etc/haligward/config.json",
            "/etc/archon/config.json",
        ].iter().map(PathBuf::from).collect()
    }
    fn env_system_override(&self) -> Option<PathBuf> {
        for key in SYSTEM_ENV {
            if let Some(value) = std::env::var_os(key).filter(|v| !v.is_empty()) {
                return Some(self.expand_home(PathBuf::from(value)));
            }
        }
        None
    }
    fn managed_parent(&self, parent: &Path) -> bool {
        [".curator", ".haligward", ".archon"].iter().any(|p| parent == self.home_dir.join(p))
    }
}
#[derive(Debug, Clone)]
pub struct ConfigStore {
    pub paths: ConfigPaths,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemSignersWaiver(bool);
impl SystemSignersWaiver {
    pub(crate) const fn inactive() -> Self { Self(false) }
    pub const fn is_active(self) -> bool { self.0 }
}
fn mint_system_signers_waiver(selected_path: &Path, decision: SystemPolicyDecision, raw: &Value, locks: &[String]) -> SystemSignersWaiver {
    let raw_locks = system_locks_from(raw);
    let has_lock = |k: &str| raw_locks.iter().any(|l| l == k) && locks.iter().any(|l| l == k);
    let valid_sources = raw.get("allowed_sources").and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty() && a.iter().all(|v| v.as_str().is_some_and(curator_wire::ident::is_valid_source_prefix)));
    SystemSignersWaiver(decision == SystemPolicyDecision::Trusted && selected_path == Path::new(SYSTEM_CONFIG_PATH)
        && raw.get("schema_version").and_then(Value::as_u64).is_some_and(|v| v >= 2)
        && raw.pointer("/environments/require_source_signers") == Some(&Value::Bool(false))
        && has_lock("environments.require_source_signers") && valid_sources && has_lock("allowed_sources"))
}
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    user_raw: Value, effective: MachineConfig, system_locks: Vec<String>,
    preimage_sha256: BTreeMap<PathBuf, Option<String>>, source_path: Option<PathBuf>,
    system_raw: Value, system_config_path: PathBuf, system_signers_waiver: SystemSignersWaiver,
    fixed_system_paths: Vec<PathBuf>, env_system_override: Option<PathBuf>,
    system_preimages: BTreeMap<PathBuf, Option<String>>, user_paths: Option<ConfigPaths>,
    #[cfg(test)] synthetic_waiver: bool,
}
impl LoadedConfig {
    pub fn user_raw(&self) -> &Value { &self.user_raw }
    pub fn effective(&self) -> &MachineConfig { &self.effective }
    pub fn system_locks(&self) -> &[String] { &self.system_locks }
    pub fn preimage_sha256(&self) -> &BTreeMap<PathBuf, Option<String>> { &self.preimage_sha256 }
    pub fn source_path(&self) -> Option<&Path> { self.source_path.as_deref() }
    pub fn system_config_path(&self) -> &Path { &self.system_config_path }
    pub const fn system_signers_waiver(&self) -> SystemSignersWaiver { self.system_signers_waiver }
    pub fn posture(&self) -> Posture { posture(self.effective.raw()) }
    pub fn system_plugins_sha256(&self) -> Result<String> { Ok(PluginsConfig::from_config_value(&self.system_raw)?.canonical_sha256()?) }
}
#[derive(Debug, Clone)]
pub struct EffectiveProfileConfig {
    config: MachineConfig, waiver: SystemSignersWaiver, user_raw: Option<Value>,
    fixed_system_paths: Vec<PathBuf>, env_override: Option<PathBuf>,
    preimages: BTreeMap<PathBuf, Option<String>>, config_paths: Option<ConfigPaths>,
    #[cfg(test)] synthetic_waiver: bool,
}
impl EffectiveProfileConfig {
    pub fn from_loaded(l: &LoadedConfig) -> Self {
        let preimages = if l.user_paths.is_some() { l.preimage_sha256.clone() } else { l.system_preimages.clone() };
        Self { config: l.effective.clone(), waiver: l.system_signers_waiver, user_raw: Some(l.user_raw.clone()),
            fixed_system_paths: l.fixed_system_paths.clone(), env_override: l.env_system_override.clone(),
            preimages, config_paths: l.user_paths.clone(), #[cfg(test)] synthetic_waiver: l.synthetic_waiver }
    }
    pub(crate) fn load_default(user: &MachineConfig) -> Result<Self> {
        let home = std::env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_default();
        let paths = ConfigPaths::new(home, None);
        let (fixed, env_ov) = (paths.fixed_system_paths(), paths.env_system_override());
        let sys = load_system_policy(user.raw(), &fixed, env_ov.clone())?;
        let config = merged_with_waiver(user.raw(), &sys.raw, &sys.locks, sys.waiver)?;
        Ok(Self { config, waiver: sys.waiver, user_raw: Some(user.raw().clone()), fixed_system_paths: fixed, env_override: env_ov, preimages: sys.preimages, config_paths: None, #[cfg(test)] synthetic_waiver: false })
    }
    pub(crate) fn unwaived(config: MachineConfig) -> Self {
        Self { config, waiver: SystemSignersWaiver::inactive(), user_raw: None, fixed_system_paths: Vec::new(), env_override: None, preimages: BTreeMap::new(), config_paths: None, #[cfg(test)] synthetic_waiver: false }
    }
    pub fn config(&self) -> &MachineConfig { &self.config }
    pub const fn waiver(&self) -> SystemSignersWaiver { self.waiver }
    pub(crate) fn verify_fresh(&self) -> Result<()> {
        #[cfg(test)] if self.synthetic_waiver { return Ok(()); }
        let Some(user_raw) = &self.user_raw else { return Ok(()); };
        for (path, expected) in &self.preimages {
            let current = match fs_safe::sha256_file_observation(path) {
                Observation::Present(d) => Some(d), Observation::Absent => None, Observation::Unavailable(_) => return Err(CoreError::ConfigPreimageChanged.into()),
            };
            if &current != expected { return Err(CoreError::ConfigPreimageChanged.into()); }
        }
        if let Some(paths) = &self.config_paths {
            let reloaded = ConfigStore::new(paths.clone()).load_effective().map_err(|_| CoreError::ConfigPreimageChanged)?;
            if reloaded.preimage_sha256 != self.preimages || reloaded.system_signers_waiver != self.waiver {
                return Err(CoreError::ConfigPreimageChanged.into());
            }
        } else {
            let reloaded = load_system_policy(user_raw, &self.fixed_system_paths, self.env_override.clone()).map_err(|_| CoreError::ConfigPreimageChanged)?;
            if reloaded.preimages != self.preimages || reloaded.waiver != self.waiver { return Err(CoreError::ConfigPreimageChanged.into()); }
        }
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq)]
pub struct EditOutcome {
    pub user_raw: Value,
    pub effective: MachineConfig,
    pub source_path: PathBuf,
}
impl Serialize for EditOutcome {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let path = self.source_path.to_str().ok_or_else(|| serde::ser::Error::custom("config_unavailable"))?;
        json!({"user_raw":redact(self.user_raw.clone()),"effective":redact(self.effective.raw().clone()),"source_path":path}).serialize(serializer)
    }
}
#[derive(Debug, Clone)]
pub enum ConfigOp {
    Model(ModelEdit),
    SetEnv(KnobAddress, KnobValue),
    UnsetEnv(KnobAddress),
    SetSourceSigners(SourceId, Value),
    UnsetSourceSigner(SourceId),
    SetCredentialStore(ProfileSel, Harness, String),
    UnsetCredentialStore(ProfileSel, Harness),
    SetRuntime {
        harness: Harness,
        enabled: Option<bool>,
        binary: Option<String>,
        credential_store: Option<String>,
        notes: Option<String>,
    },
    UnsetRuntime(Harness),
    SetPreset(PresetName, PresetEntry),
    UnsetPreset(PresetName),
    SetProvider(ProviderRole, ProviderEntry),
    UnsetProvider(ProviderRole),
    SetAttachment {
        slot: String,
        patch: Value,
        replace: bool,
    },
    UnsetAttachment(String),
    SetService { name: ServiceName, patch: Value, replace: bool },
    UnsetService(ServiceName),
    BindService { seat: SeatName, binding: SeatServiceBinding },
    UnbindService { seat: SeatName, service: Option<ServiceName> },
    SetVendorPlugin { id: PluginId, patch: Value, replace: bool },
    UnsetVendorPlugin(PluginId),
    SetHarnessPlugin { id: PluginId, patch: Value, replace: bool },
    UnsetHarnessPlugin(PluginId),
    BindPlugin { harness: HarnessRef, binding: PluginBindingEntry },
    UnbindPlugin(HarnessRef),
    SetTop(String, Value),
    UnsetTop(String),
    SetStartupVerification(u8),
    UseProfile(String),
}

impl ConfigOp {
    pub(crate) fn changes_provider(&self) -> bool {
        match self {
            Self::SetProvider(_, _) | Self::UnsetProvider(_) => true,
            Self::SetEnv(a, _) | Self::UnsetEnv(a) => matches!(a, KnobAddress::SecurityPosture | KnobAddress::Provider { .. }),
            Self::SetTop(k, _) | Self::UnsetTop(k) => matches!(k.as_str(), "providers" | "security_posture"),
            _ => false,
        }
    }
}
pub fn posture(raw: &Value) -> Posture {
    if raw.get("security_posture").and_then(Value::as_str) == Some("hardened")
        || (raw.get("security_posture").is_none()
            && raw.get("schema_version").and_then(Value::as_u64).is_some_and(|v| v >= 2)) {
        Posture::Hardened
    } else {
        Posture::Permissive
    }
}
fn schema(raw: &Value) -> Result<u16> {
    raw.get("schema_version").and_then(Value::as_u64).and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| WireError::UnsupportedSchemaVersion.into())
}
fn at<'a>(raw: &'a Value, path: &[String]) -> Option<&'a Value> {
    path.iter().try_fold(raw, |v, key| v.get(key))
}
fn put(raw: &mut Value, path: &[String], value: Option<Value>) -> Result<()> {
    let Some((key, rest)) = path.split_first() else {
        return Err(WireError::UnknownKnob.into());
    };
    let obj = raw.as_object_mut().ok_or(WireError::InvalidKnobValue)?;
    if rest.is_empty() {
        if let Some(value) = value {
            obj.insert(key.clone(), value);
        } else {
            obj.remove(key);
        }
    } else if value.is_some() {
        put(
            obj.entry(key.clone()).or_insert_with(|| json!({})),
            rest,
            value,
        )?;
    } else if let Some(child) = obj.get_mut(key) {
        put(child, rest, None)?;
    }
    Ok(())
}
fn segments(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| (*s).to_owned()).collect()
}
fn lock_path(key: &str) -> Vec<String> {
    if let Some(seat) = key.strip_prefix("seat_services.") {
        return vec!["seat_services".into(), seat.into()];
    }
    if let Some(h) = key.strip_prefix("plugins.bindings.")
        && let Ok(hr) = HarnessRef::parse(h)
    {
        return vec!["plugins".into(), "bindings".into(), hr.canonical().into()];
    }
    key.split('.').map(str::to_owned).collect()
}
fn canon_plugin_bindings(doc: &mut Value) -> Result<()> {
    let Some(b) = doc.get_mut("plugins").and_then(Value::as_object_mut)
        .and_then(|p| p.get_mut("bindings")).and_then(Value::as_object_mut) else { return Ok(()); };
    let mut out = serde_json::Map::new();
    for (k, v) in std::mem::take(b) {
        let key = HarnessRef::parse(&k)?.canonical().to_owned();
        if out.insert(key, v).is_some() { return Err(WireError::InvalidKnobValue.into()); }
    }
    *b = out;
    Ok(())
}
fn overlaps(a: &[String], b: &[String]) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
fn merge(base: &mut Value, overlay: &Value) {
    if let (Some(a), Some(b)) = (base.as_object_mut(), overlay.as_object()) {
        for (k, v) in b {
            if let Some(prev) = a.get_mut(k) {
                merge(prev, v);
            } else {
                a.insert(k.clone(), v.clone());
            }
        }
    } else {
        *base = overlay.clone();
    }
}
fn check_seat_services_exclusivity(raw: &Value) -> Result<()> {
    if let Some(map) = raw.get("seat_services").and_then(Value::as_object) {
        let mut all = std::collections::BTreeMap::new();
        for (seat, entry) in map {
            all.insert(seat.clone(), curator_wire::providers_wire::decode_seat_service_bindings(entry)?);
        }
        if let Some(svc) = curator_wire::providers_wire::find_exclusive_service_conflict(&all) {
            return Err(crate::ShellError::from(WireError::InvalidKnobValue).with_detail(format!(
                "service '{svc}' is bound to multiple seats; set stop_on_down=false on shared bindings and manage with 'curator service stop {svc}'"
            )));
        }
    }
    Ok(())
}
/// Combine validated config layers for an effective view. Does not authorize system files.
pub fn merged(user: &Value, system: &Value, locks: &[String]) -> Result<MachineConfig> {
    merged_with_waiver(user, system, locks, SystemSignersWaiver::inactive())
}
pub(crate) fn merged_with_waiver(user: &Value, system: &Value, locks: &[String], waiver: SystemSignersWaiver) -> Result<MachineConfig> {
    let present = system.get("schema_version").is_some();
    let effective_posture = policy::effective_posture(
        posture(user),
        schema(user)?,
        present,
        posture(system),
        locks.iter().any(|s| s == "security_posture"),
    );
    if !waiver.is_active() {
        let us = user.pointer("/environments/require_source_signers");
        policy::evaluate_require_signers(effective_posture, us.is_some(), us.and_then(Value::as_bool).unwrap_or(false), false)?;
        if present {
            let ss = system.pointer("/environments/require_source_signers");
            policy::evaluate_require_signers(effective_posture, ss.is_some(), ss.and_then(Value::as_bool).unwrap_or(false), false)?;
        }
    }
    let (mut sys_norm, mut user_norm) = (system.clone(), user.clone());
    canon_plugin_bindings(&mut sys_norm)?;
    canon_plugin_bindings(&mut user_norm)?;
    let mut raw = sys_norm.clone();
    if let Some(obj) = raw.as_object_mut() {
        obj.remove("locked");
    }
    merge(&mut raw, &user_norm);
    // Presets, host services, per-seat service bindings, and plugins replace whole entries atomically.
    for section in ["presets", "services", "seat_services"] {
        if let Some(entries) = user_norm.get(section).and_then(Value::as_object) {
            for (name, entry) in entries {
                put(&mut raw, &segments(&[section, name]), Some(entry.clone()))?;
            }
        }
    }
    if let Some(plugins_obj) = user_norm.get("plugins").and_then(Value::as_object) {
        for sub in ["vendors", "harnesses", "bindings"] {
            if let Some(entries) = plugins_obj.get(sub).and_then(Value::as_object) {
                for (name, entry) in entries {
                    put(&mut raw, &segments(&["plugins", sub, name]), Some(entry.clone()))?;
                }
            }
        }
    }
    for key in locks {
        let path = lock_path(key);
        put(&mut raw, &path, at(&sys_norm, &path).cloned())?;
    }
    let version = schema(user)?.max(if present { schema(system)? } else { 1 });
    put(&mut raw, &segments(&["schema_version"]), Some(json!(version)))?;
    if version >= 2 {
        let posture_str = match effective_posture {
            Posture::Hardened => "hardened",
            Posture::Permissive => "permissive",
        };
        put(&mut raw, &segments(&["security_posture"]), Some(json!(posture_str)))?;
        let explicit = raw.pointer("/environments/require_source_signers");
        let required = policy::evaluate_require_signers(
            effective_posture,
            explicit.is_some(),
            explicit.and_then(Value::as_bool).unwrap_or(false),
            waiver.is_active(),
        )?;
        put(&mut raw, &segments(&["environments", "require_source_signers"]), Some(json!(required)))?;
    }
    // Resolve old mirror disagreement without changing the lossless user document.
    for index in 0..u32::try_from(crate::homes::CATALOG.len()).unwrap_or(5) {
        let harness = curator_core::homes_txn::harness_from_index(index)?;
        let authority = segments(&["environments", "credential_store", "*", harness.canonical()]);
        let mirror = segments(&["runtimes", harness.canonical(), "credential_store"]);
        if let Some(value) = at(&raw, &authority).cloned() {
            put(&mut raw, &mirror, Some(value))?;
        } else if let Some(value) = at(&raw, &mirror).cloned() {
            put(&mut raw, &authority, Some(value))?;
        }
    }
    check_seat_services_exclusivity(&raw)?;
    PluginsConfig::from_config_value(&raw)?.validate_effective().map_err(|e| {
        crate::ShellError::from(e).with_meta(crate::ErrorMeta {
            field: Some("plugins".into()),
            hint: Some("unbind or update plugins.bindings references before removing or editing plugins".into()),
            ..Default::default()
        })
    })?;
    Ok(MachineConfig::parse(&json_ccj::canonical(&raw)?)?)
}

const MAX_SYSTEM_POLICY_BYTES: u64 = 64 * 1024 * 1024;

pub(crate) struct LoadedSystemPolicy {
    pub raw: Value,
    pub locks: Vec<String>,
    pub selected_path: PathBuf,
    pub preimages: BTreeMap<PathBuf, Option<String>>,
    pub waiver: SystemSignersWaiver,
}

fn system_locks_from(raw: &Value) -> Vec<String> {
    raw.get("locked").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_owned)
        .collect()
}

type SystemFileRead = (Option<(Value, String)>, SystemPolicyDecision);
#[cfg(not(test))]
fn test_system_override(_: &Path) -> Result<Option<SystemFileRead>> { Ok(None) }
fn read_trusted_system_file(path: &Path) -> Result<SystemFileRead> {
    #[cfg(test)]
    use tests::test_system_override;
    if let Some(sys) = test_system_override(path)? { return Ok(sys); }
    path_text(path)?;
    match crate::services::open_root_policy_file(path) {
        Ok(None) => Ok((None, policy::system_policy_gate(ObservationKind::Absent, false, false)?)),
        Err(_) => { policy::system_policy_gate(ObservationKind::Unavailable, false, false)?; Err(CoreError::PolicyPathUntrusted.into()) }
        Ok(Some(file)) => {
            let meta = file.metadata().map_err(|_| CoreError::PolicyPathUntrusted)?;
            let obs = if meta.is_file() { ObservationKind::Present } else { ObservationKind::Unavailable };
            let decision = policy::system_policy_gate(obs, meta.uid() == 0, meta.mode() & 0o022 != 0)?;
            match decision {
                SystemPolicyDecision::Trusted => {
                    let mut bytes = Vec::new();
                    file.take(MAX_SYSTEM_POLICY_BYTES + 1).read_to_end(&mut bytes).map_err(|_| CoreError::PolicyPathUntrusted)?;
                    if bytes.len() as u64 > MAX_SYSTEM_POLICY_BYTES { return Err(CoreError::PolicyPathUntrusted.into()); }
                    let raw = SystemConfig::parse(&bytes)?.raw().clone();
                    knob::validate_system_schema(schema(&raw)?)?;
                    Ok((Some((raw, json_ccj::sha256_hex(&bytes))), decision))
                }
                SystemPolicyDecision::Absent => Err(CoreError::PolicyPathUntrusted.into()),
            }
        }
    }
}

/// Shared `B10` system-policy loader: authenticates fixed paths first via `O_NOFOLLOW` FD metadata,
/// derives effective posture, then gates any `SYSTEM_ENV` override via core before opening it.
/// Per `HW-KNOB-005`, production builds never allow env vars to replace or weaken fixed system
/// policy; explicit test builds (`cfg(test)`) may exercise non-hardened override paths while
/// strictly preserving any fixed-policy locks.
pub(crate) fn load_system_policy(
    user_raw: &Value,
    fixed_paths: &[PathBuf],
    env_override: Option<PathBuf>,
) -> Result<LoadedSystemPolicy> {
    load_system_policy_with_reader(user_raw, fixed_paths, env_override, cfg!(test), read_trusted_system_file)
}

fn load_system_policy_with_reader<F>(
    user_raw: &Value,
    fixed_paths: &[PathBuf],
    env_override: Option<PathBuf>,
    allow_test_override: bool,
    mut read_policy: F,
) -> Result<LoadedSystemPolicy>
where
    F: FnMut(&Path) -> Result<(Option<(Value, String)>, SystemPolicyDecision)>, {
    let mut preimages = BTreeMap::new();
    let mut system_raw = json!({});
    let mut selected_path = fixed_paths.first().cloned().unwrap_or_else(|| PathBuf::from(SYSTEM_CONFIG_PATH));
    let mut selected_decision = SystemPolicyDecision::Absent;
    for path in fixed_paths {
        let (loaded, decision) = read_policy(path)?;
        match (decision, loaded) {
            (SystemPolicyDecision::Trusted, Some((raw, digest))) => {
                preimages.insert(path.clone(), Some(digest));
                selected_path = path.clone();
                selected_decision = decision;
                system_raw = raw;
                break;
            }
            (SystemPolicyDecision::Absent, None) => {
                preimages.insert(path.clone(), None);
            }
            _ => return Err(CoreError::PolicyPathUntrusted.into()),
        }
    }
    let mut locks = system_locks_from(&system_raw);
    let fixed_present = system_raw.get("schema_version").is_some();
    let preliminary_posture = policy::effective_posture(
        posture(user_raw),
        schema(user_raw)?,
        fixed_present,
        posture(&system_raw),
        locks.iter().any(|s| s == "security_posture"),
    );
    policy::evaluate_system_path_override(preliminary_posture, env_override.is_some())?;
    if let Some(override_path) = env_override {
        if !allow_test_override {
            return Err(CoreError::PolicyPathUntrusted.into());
        }
        let (loaded, decision) = read_policy(&override_path)?;
        match (decision, loaded) {
            (SystemPolicyDecision::Trusted, Some((raw, digest))) => {
                if fixed_present {
                    // Never allow an override to drop or weaken locks established by fixed policy.
                    let override_locks = system_locks_from(&raw);
                    for lock in override_locks {
                        if !locks.contains(&lock) {
                            locks.push(lock);
                        }
                    }
                    locks.sort();
                } else {
                    locks = system_locks_from(&raw);
                    system_raw = raw;
                    selected_path = override_path.clone();
                    selected_decision = decision;
                }
                preimages.insert(override_path, Some(digest));
            }
            _ => return Err(CoreError::PolicyPathUntrusted.into()),
        }
    }
    let waiver = mint_system_signers_waiver(&selected_path, selected_decision, &system_raw, &locks);
    Ok(LoadedSystemPolicy { raw: system_raw, locks, selected_path, preimages, waiver })
}

impl ConfigStore {
    pub fn new(paths: ConfigPaths) -> Self {
        Self { paths }
    }
    pub fn load_effective(&self) -> Result<LoadedConfig> {
        let mut preimages = BTreeMap::new();
        let mut source_path = None;
        let skills = self.paths.home_dir.join(".curator/skills");
        let mut user_raw =
            json!({"schema_version":1,"skills_root":path_text(&skills)?,"projects":{}});
        for path in self.paths.read_paths() {
            path_text(&path)?;
            match fs_safe::read_user_config_observation(&path)? {
                Observation::Present(bytes) => {
                    preimages.insert(path.clone(), Some(json_ccj::sha256_hex(&bytes)));
                    if source_path.is_none() {
                        user_raw = MachineConfig::parse(&bytes)?.raw().clone();
                        source_path = Some(path);
                    }
                }
                Observation::Absent => {
                    preimages.insert(path, None);
                }
                Observation::Unavailable(_) => return Err(CoreError::ConfigUnavailable.into()),
            }
            // Lower-priority legacy files are irrelevant once a source is selected.
            if source_path.is_some() {
                break;
            }
        }
        let (fixed_system_paths, env_system_override) = (self.paths.fixed_system_paths(), self.paths.env_system_override());
        let sys = load_system_policy(&user_raw, &fixed_system_paths, env_system_override.clone())?;
        let system_preimages = sys.preimages.clone();
        preimages.extend(sys.preimages);
        let effective = merged_with_waiver(&user_raw, &sys.raw, &sys.locks, sys.waiver)?;
        Ok(LoadedConfig {
            user_raw, effective, system_locks: sys.locks, preimage_sha256: preimages, source_path,
            system_raw: sys.raw, system_config_path: sys.selected_path, system_signers_waiver: sys.waiver,
            fixed_system_paths, env_system_override, system_preimages, user_paths: Some(self.paths.clone()),
            #[cfg(test)] synthetic_waiver: false,
        })
    }
    pub fn verify_preimages(&self, loaded: &LoadedConfig) -> Result<()> {
        for (path, expected) in &loaded.preimage_sha256 {
            let current = match fs_safe::sha256_file_observation(path) {
                Observation::Present(digest) => Some(digest),
                Observation::Absent => None,
                Observation::Unavailable(_) => return Err(CoreError::ConfigPreimageChanged.into()),
            };
            if &current != expected {
                return Err(CoreError::ConfigPreimageChanged.into());
            }
        }
        // Content alone cannot detect a chmod/chown which invalidated system trust.
        let reloaded = self.load_effective().map_err(|_| CoreError::ConfigPreimageChanged)?;
        if reloaded.preimage_sha256 != loaded.preimage_sha256 || reloaded.system_signers_waiver != loaded.system_signers_waiver {
            return Err(CoreError::ConfigPreimageChanged.into());
        }
        Ok(())
    }
    pub fn apply_edit(&self, op: ConfigOp, dry_run: bool) -> Result<EditOutcome> {
        self.apply_edits(&[(op, dry_run, true)], |out, _| Ok(out))?.pop()
            .ok_or_else(|| WireError::InvalidKnobValue.into())
    }
    fn evaluate_chain(
        loaded: &LoadedConfig,
        destination: &Path,
        edits: &[(ConfigOp, bool, bool)],
        dry_run: bool,
    ) -> Result<Vec<EditOutcome>> {
        let mut state = loaded.clone();
        let mut outcomes = Vec::new();
        for (op, _, confirm) in edits {
            // Lock precedence: check plugin system locks BEFORE confirmation (`HW-PLUG-004`).
            if let Some(path) = plugin_op_path(op)
                && state.system_locks.iter().any(|k| overlaps(&path, &lock_path(k)))
            {
                return Err(CoreError::LockedBySystem.into());
            }
            if !confirm && requires_confirmation(&state, op)? {
                return Err(crate::ShellError::ConfirmationRequired);
            }
            let user_raw = candidate(&state, op.clone(), dry_run)?;
            MachineConfig::parse(&json_ccj::canonical(&user_raw)?)?;
            let effective = merged_with_waiver(&user_raw, &state.system_raw, &state.system_locks, state.system_signers_waiver)?;
            if let Some((sec, key)) = plugin_unset_target(op)
                && at(effective.raw(), &segments(&["plugins", sec, key])).is_some()
            {
                return Err(crate::ShellError::from(CoreError::EvidenceUnavailable)
                    .with_detail(format!("system policy still supplies plugins.{sec}.{key}; remove from system config or override explicitly"))
                    .with_meta(crate::ErrorMeta {
                        field: Some(format!("plugins.{sec}.{key}")),
                        hint: Some("remove the inherited entry from /etc/curator/config.json or override it explicitly".into()),
                        ..Default::default()
                    }));
            }
            let unbind = match op {
                ConfigOp::UnbindService { seat, service } => Some((seat, service.as_ref())),
                ConfigOp::UnsetEnv(KnobAddress::SeatServices { seat }) => Some((seat, None)),
                _ => None,
            };
            if let Some((seat, svc)) = unbind {
                fn seat_names<'a>(v: &'a Value, seat: &str) -> std::collections::BTreeSet<&'a str> {
                    at(v, &segments(&["seat_services", seat])).and_then(Value::as_array)
                        .into_iter().flatten().filter_map(|b| b.get("name").and_then(Value::as_str)).collect()
                }
                let (before, after) = (seat_names(state.effective.raw(), seat.as_str()), seat_names(effective.raw(), seat.as_str()));
                let bad = svc.map_or(!after.is_empty(), |s| after.contains(s.as_str())) || after.iter().any(|n| !before.contains(n));
                if bad {
                    return Err(crate::ShellError::from(CoreError::EvidenceUnavailable)
                        .with_detail(format!("system policy still supplies seat_services binding for '{seat}'; remove from system config or override explicitly")));
                }
            }
            state.user_raw = user_raw.clone();
            state.effective = effective.clone();
            outcomes.push(EditOutcome {
                user_raw,
                effective,
                source_path: destination.to_path_buf(),
            });
        }
        Ok(outcomes)
    }
    /// Prepare the exact response before taking the lock. Repeat preparation only on drift.
    pub(crate) fn apply_edits<T>(&self, edits: &[(ConfigOp, bool, bool)],
        render: impl Fn(Vec<EditOutcome>, Option<&str>) -> Result<T>) -> Result<T> {
        let dry = edits.first().is_none_or(|(_, d, _)| *d);
        if edits.iter().any(|(_, d, _)| *d != dry) { return Err(WireError::InvalidKnobValue.into()); }
        let mut loaded = self.load_effective()?;
        let destination = loaded.source_path.clone().unwrap_or_else(|| self.paths.write_path());
        let primary = self.paths.home_dir.join(".curator/config.json");
        if self.paths.config_path.is_none() && destination != primary
            && edits.iter().any(|(op, ..)| matches!(op,
                ConfigOp::SetPreset(..) | ConfigOp::UnsetPreset(_)
                | ConfigOp::SetEnv(KnobAddress::Preset { .. }, _)
                | ConfigOp::UnsetEnv(KnobAddress::Preset { .. }))) {
            return Err(crate::ShellError::from(CoreError::EvidenceUnavailable)
                .with_detail("preset mutations require primary ~/.curator/config.json; migrate legacy config first"));
        }
        path_text(&destination)?;
        let parent = destination.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let managed = self.paths.managed_parent(parent);
        fs_safe::check_config_parent(parent, managed)?;
        let mut lock = destination.as_os_str().to_owned();
        lock.push(".lock");
        fs_safe::check_lock_path_readonly(Path::new(&lock))?;
        let prepare = |initial: &LoadedConfig| -> Result<_> {
            if initial.source_path.clone().unwrap_or_else(|| self.paths.write_path()) != destination {
                return Err(CoreError::ConfigPreimageChanged.into());
            }
            let out = Self::evaluate_chain(initial, &destination, edits, dry)?;
            let last = out.last().ok_or(WireError::InvalidKnobValue)?.clone();
            let plan = catalog::Plan::prepare(self, initial, &last, edits)?;
            let response = render(out, plan.as_ref().and_then(|p| p.new.as_deref()))?;
            if let Some(plan) = &plan {
                let final_cfg = LoadedConfig {
                    user_raw: last.user_raw.clone(), effective: last.effective.clone(),
                    source_path: Some(destination.clone()), ..initial.clone()
                };
                let check_cfg_replay = |cfg: &LoadedConfig, cat: Option<&str>| -> Result<()> {
                    let replay = Self::evaluate_chain(cfg, &destination, edits, dry)?;
                    let replay_last = replay.last().ok_or(WireError::InvalidKnobValue)?;
                    if replay_last.user_raw != last.user_raw || replay_last.effective != last.effective {
                        return Err(WireError::InvalidKnobValue.into());
                    }
                    render(replay, plan.new.as_deref())?;
                    plan.verify_replay_catalog(cat, edits)
                };
                check_cfg_replay(&final_cfg, plan.new.as_deref())?;
                if initial.user_raw != last.user_raw && plan.catalog_changed() {
                    if plan.is_catalog_first() {
                        plan.verify_replay_catalog(plan.new.as_deref(), edits)?;
                    } else {
                        check_cfg_replay(&final_cfg, plan.old_catalog())?;
                    }
                }
            }
            Ok((last, plan, response))
        };
        let mut prepared = prepare(&loaded)?;
        if dry { return Ok(prepared.2); }
        if managed { fs_safe::ensure_private_dir(parent)?; }
        fs_safe::check_config_parent(parent, false)?;
        let _lock = fs_safe::acquire_lock_file(Path::new(&lock))?;
        if self.verify_preimages(&loaded).is_err() || prepared.1.as_ref().is_some_and(|p| p.check(&loaded).is_err()) {
            loaded = self.load_effective()?;
            prepared = prepare(&loaded)?;
        }
        let (last, plan, response) = prepared;
        if let Some(plan) = plan { plan.publish(&loaded, &last)?; }
        else { self.commit_candidate_locked(&loaded, &last)?; }
        Ok(response)
    }
    fn commit_candidate_locked(&self, loaded: &LoadedConfig, outcome: &EditOutcome) -> Result<()> {
        let bytes = json_ccj::canonical(&outcome.user_raw)?;
        self.verify_preimages(loaded)?;
        if outcome.user_raw == loaded.user_raw {
            return Ok(());
        }
        fs_safe::atomic_write_file(&outcome.source_path, &bytes, 0o600)
    }
    #[cfg_attr(not(test), allow(dead_code))]
    fn commit_candidate(&self, loaded: &LoadedConfig, outcome: &EditOutcome) -> Result<()> {
        let mut lock_path = outcome.source_path.as_os_str().to_os_string();
        lock_path.push(".lock");
        let _lock = fs_safe::acquire_lock_file(Path::new(&lock_path))?;
        self.commit_candidate_locked(loaded, outcome)
    }
    pub fn show_env_configured(&self, address: Option<&KnobAddress>) -> Result<Value> {
        let mut raw = self.load_effective()?.user_raw;
        canon_plugin_bindings(&mut raw)?;
        Ok(show_env(&raw, address))
    }
    pub fn show_env_effective(&self, address: Option<&KnobAddress>) -> Result<Value> {
        let loaded = self.load_effective()?;
        Ok(show_env(loaded.effective.raw(), address))
    }
    pub fn show_source_signers(&self, source: Option<SourceId>) -> Result<Value> {
        let addr = source.map(|source| KnobAddress::SourceSignersFor { source })
            .unwrap_or(KnobAddress::SourceSignersAll);
        self.show_env_effective(Some(&addr))
    }
    pub fn show_runtimes(&self) -> Result<Value> {
        Ok(self.load_effective()?.effective.raw().get("runtimes").cloned().unwrap_or_else(|| json!({})))
    }
    pub fn show_providers(&self) -> Result<Value> {
        Ok(redact(self.load_effective()?.effective.raw().clone()).get("providers").cloned()
            .unwrap_or_else(|| json!({})))
    }
    pub fn show_presets(&self) -> Result<Value> {
        let loaded = self.load_effective()?;
        let mut out = serde_json::Map::new();
        if let Some(map) = loaded.effective.raw().get("presets").and_then(Value::as_object) {
            for (name, value) in map {
                out.insert(name.clone(), serde_json::to_value(PresetEntry::parse(value.clone())?)?);
            }
        }
        Ok(Value::Object(out))
    }
    pub fn preset_from_loaded(loaded: &LoadedConfig, name: &PresetName) -> Result<PresetEntry> {
        let entry = loaded.effective.raw().get("presets").and_then(|m| m.get(name.as_str()))
            .ok_or(CoreError::EvidenceUnavailable)?;
        Ok(PresetEntry::parse(entry.clone())?)
    }
    pub fn show_preset(&self, name: &PresetName) -> Result<Value> {
        Ok(serde_json::to_value(Self::preset_from_loaded(&self.load_effective()?, name)?)?)
    }
    pub fn show_attachments(&self) -> Result<Value> {
        Ok(self.load_effective()?.effective.raw().get("attachments").cloned().unwrap_or_else(|| json!({})))
    }
    pub fn show_services(&self) -> Result<Value> { Ok(self.load_effective()?.effective.raw().get("services").cloned().unwrap_or_else(|| json!({}))) }
    pub fn show_service(&self, name: &ServiceName) -> Result<Value> {
        let raw = self.load_effective()?.effective.raw().get("services").and_then(|m| m.get(name.as_str())).cloned().ok_or(CoreError::EvidenceUnavailable)?;
        let parsed: ServiceEntry = serde_json::from_value(raw)?;
        parsed.validate()?;
        Ok(serde_json::to_value(parsed)?)
    }
    pub fn show_seat_services(&self, seat: Option<&SeatName>) -> Result<Value> {
        let loaded = self.load_effective()?;
        let map = loaded.effective.raw().get("seat_services");
        Ok(seat.map_or_else(|| map.cloned().unwrap_or_else(|| json!({})), |s| map.and_then(|m| m.get(s.as_str())).cloned().unwrap_or_else(|| json!([]))))
    }
    pub fn show_plugins(&self) -> Result<Value> { Ok(self.load_effective()?.effective.raw().get("plugins").cloned().unwrap_or_else(|| json!({}))) }
    pub fn show_plugin_section(&self, section: &str, id: Option<&str>) -> Result<Value> {
        let loaded = self.load_effective()?;
        let sec = loaded.effective.raw().pointer(&format!("/plugins/{section}"));
        match id {
            None => Ok(sec.cloned().unwrap_or_else(|| json!({}))),
            Some(key) => sec.and_then(|m| m.get(key)).cloned().ok_or_else(|| CoreError::EvidenceUnavailable.into()),
        }
    }
    pub fn show_status(&self) -> Result<Value> {
        let loaded = self.load_effective()?;
        let destination = loaded.source_path.clone().unwrap_or_else(|| self.paths.write_path());
        let posture_str = match loaded.posture() {
            Posture::Hardened => "hardened",
            Posture::Permissive => "permissive",
        };
        Ok(
            json!({"path":path_text(&destination)?,"source_path":loaded.source_path.as_deref().map(path_text).transpose()?,"exists":loaded.source_path.is_some(),"schema_version":loaded.effective.0.schema_version(),"security_posture":posture_str,"system_config_path":path_text(&loaded.system_config_path)?,"locked_keys":loaded.system_locks}),
        )
    }
}
pub(crate) fn path_text(path: &Path) -> Result<&str> {
    path.to_str().ok_or_else(|| CoreError::ConfigUnavailable.into())
}
pub(crate) fn redact(mut value: Value) -> Value {
    if let Some(map) = value.as_object_mut() {
        map.remove("build_ssh");
        map.remove("build_https");
        if let Some(audit) = map.get_mut("audit").and_then(Value::as_object_mut) {
            audit.remove("backends");
            audit.remove("grants");
        }
        if let Some(providers) = map.get_mut("providers").and_then(Value::as_object_mut) {
            for entry in providers.values_mut() {
                if let Some(env) = entry.get_mut("env").and_then(Value::as_object_mut) {
                    for value in env.values_mut() {
                        *value = json!("<redacted>");
                    }
                }
            }
        }
    }
    value
}
pub(crate) fn source_signers_entry<'a>(raw: &'a Value, source: &str) -> Option<(&'a str, &'a Value)> {
    let map = raw.pointer("/environments/source_signers")?.as_object()?;
    map.get_key_value(source)
        .or_else(|| map.iter().find(|(k, _)| k.eq_ignore_ascii_case(source)))
        .map(|(k, v)| (k.as_str(), v))
}
fn show_env(raw: &Value, address: Option<&KnobAddress>) -> Value {
    let raw = redact(raw.clone());
    let value = match address {
        None => raw.get("environments"),
        Some(KnobAddress::SourceSignersFor { source }) => source_signers_entry(&raw, source.as_str()).map(|(_, v)| v),
        Some(a) => at(&raw, &address_path(a)),
    };
    match value {
        Some(value) => json!({"observation":"present","value":value}),
        None => json!({"observation":"absent"}),
    }
}
fn plugin_op_path(op: &ConfigOp) -> Option<Vec<String>> {
    match op {
        ConfigOp::SetVendorPlugin { id, .. } | ConfigOp::UnsetVendorPlugin(id)
        | ConfigOp::SetEnv(KnobAddress::PluginVendor { id }, _) | ConfigOp::UnsetEnv(KnobAddress::PluginVendor { id }) =>
            Some(segments(&["plugins", "vendors", id.as_str()])),
        ConfigOp::SetHarnessPlugin { id, .. } | ConfigOp::UnsetHarnessPlugin(id)
        | ConfigOp::SetEnv(KnobAddress::PluginHarness { id }, _) | ConfigOp::UnsetEnv(KnobAddress::PluginHarness { id }) =>
            Some(segments(&["plugins", "harnesses", id.as_str()])),
        ConfigOp::BindPlugin { harness, .. } | ConfigOp::UnbindPlugin(harness)
        | ConfigOp::SetEnv(KnobAddress::PluginBinding { harness }, _) | ConfigOp::UnsetEnv(KnobAddress::PluginBinding { harness }) =>
            Some(segments(&["plugins", "bindings", harness.canonical()])),
        _ => None,
    }
}
fn plugin_unset_target(op: &ConfigOp) -> Option<(&'static str, &str)> {
    match op {
        ConfigOp::UnsetVendorPlugin(id) | ConfigOp::UnsetEnv(KnobAddress::PluginVendor { id }) => Some(("vendors", id.as_str())),
        ConfigOp::UnsetHarnessPlugin(id) | ConfigOp::UnsetEnv(KnobAddress::PluginHarness { id }) => Some(("harnesses", id.as_str())),
        ConfigOp::UnbindPlugin(h) | ConfigOp::UnsetEnv(KnobAddress::PluginBinding { harness: h }) => Some(("bindings", h.canonical())),
        _ => None,
    }
}
fn plugin_entry_needs_confirm(prev: Option<&Value>, next: &Value) -> bool {
    let prev_off = prev.and_then(|v| v.get("enabled")).and_then(Value::as_bool) == Some(false);
    let next_off = next.get("enabled").and_then(Value::as_bool) == Some(false);
    let binary_changed = prev.is_some_and(|p| p.get("binary") != next.get("binary") || p.get("sha256") != next.get("sha256"));
    prev_off || next_off || binary_changed
}
fn requires_confirmation(loaded: &LoadedConfig, op: &ConfigOp) -> Result<bool> {
    let (address, value) = match op {
        ConfigOp::Model(ModelEdit { remove: true, .. })
        | ConfigOp::UnsetEnv(_)
        | ConfigOp::UnsetTop(_)
        | ConfigOp::UnsetSourceSigner(_)
        | ConfigOp::UnsetCredentialStore(_, _)
        | ConfigOp::UnsetPreset(_)
        | ConfigOp::UnsetProvider(_)
        | ConfigOp::UnsetAttachment(_)
        | ConfigOp::UnsetService(_)
        | ConfigOp::UnbindService { .. }
        | ConfigOp::UnsetVendorPlugin(_)
        | ConfigOp::UnsetHarnessPlugin(_)
        | ConfigOp::UnbindPlugin(_)
        | ConfigOp::UnsetRuntime(_) => return Ok(true),
        ConfigOp::BindPlugin { harness, .. } => {
            return Ok(at(loaded.effective.raw(), &segments(&["plugins", "bindings", harness.canonical()])).is_some());
        }
        ConfigOp::SetVendorPlugin { id, patch, replace } => {
            let addr = KnobAddress::PluginVendor { id: id.clone() };
            let merged = merge_obj_patch(&loaded.user_raw, loaded, &addr, patch.clone(), *replace)?;
            return Ok(plugin_entry_needs_confirm(at(loaded.effective.raw(), &address_path(&addr)), &merged));
        }
        ConfigOp::SetHarnessPlugin { id, patch, replace } => {
            let addr = KnobAddress::PluginHarness { id: id.clone() };
            let merged = merge_obj_patch(&loaded.user_raw, loaded, &addr, patch.clone(), *replace)?;
            return Ok(plugin_entry_needs_confirm(at(loaded.effective.raw(), &address_path(&addr)), &merged));
        }
        ConfigOp::SetEnv(a, v) => (a.clone(), knob_value(v.clone())?),
        ConfigOp::SetSourceSigners(source, v) => (
            KnobAddress::SourceSignersFor {
                source: source.clone(),
            },
            v.clone(),
        ),
        ConfigOp::SetProvider(_, entry) => return Ok(entry.enabled == Some(false)),
        ConfigOp::SetAttachment { patch, .. } => {
            return Ok(patch.get("enabled").and_then(Value::as_bool) == Some(false));
        }
        ConfigOp::SetService { name, patch, replace } => {
            let addr = KnobAddress::Service { name: name.clone() };
            let merged = merge_obj_patch(&loaded.user_raw, loaded, &addr, patch.clone(), *replace)?;
            let prev_off = at(loaded.effective.raw(), &address_path(&addr)).and_then(|v| v.get("enabled")).and_then(Value::as_bool) == Some(false);
            return Ok(prev_off || merged.get("enabled").and_then(Value::as_bool) == Some(false));
        }
        _ => return Ok(false),
    };
    Ok(match address {
        KnobAddress::SourceSignersAll => true,
        KnobAddress::SourceSignersFor { source } => {
            let new = value.as_array().ok_or(WireError::InvalidKnobValue)?;
            new.is_empty()
                || source_signers_entry(loaded.effective.raw(), source.as_str()).and_then(|(_, v)| v.as_array())
                    .is_some_and(|old| old.iter().any(|s| !new.contains(s)))
        }
        KnobAddress::Provider { .. } | KnobAddress::Attachment { .. } => {
            value.get("enabled").and_then(Value::as_bool) == Some(false)
        }
        KnobAddress::Service { .. } => {
            let prev_off = at(loaded.effective.raw(), &address_path(&address)).and_then(|v| v.get("enabled")).and_then(Value::as_bool) == Some(false);
            prev_off || value.get("enabled").and_then(Value::as_bool) == Some(false)
        }
        KnobAddress::SeatServices { .. } => {
            let new = value.as_array().ok_or(WireError::InvalidKnobValue)?;
            at(loaded.effective.raw(), &address_path(&address)).and_then(Value::as_array).is_some_and(|old| {
                old.iter().any(|o| !new.iter().any(|n| n.get("name") == o.get("name")))
            })
        }
        KnobAddress::PluginVendor { .. } | KnobAddress::PluginHarness { .. } => {
            plugin_entry_needs_confirm(at(loaded.effective.raw(), &address_path(&address)), &value)
        }
        KnobAddress::PluginBinding { .. } => {
            at(loaded.effective.raw(), &address_path(&address)).is_some()
        }
        _ => false,
    })
}

pub fn address_path(address: &KnobAddress) -> Vec<String> {
    let mut path = render_knob_path(address);
    if !matches!(
        address,
        KnobAddress::AllowedSources
            | KnobAddress::SecurityPosture
            | KnobAddress::Preset { .. }
            | KnobAddress::Provider { .. }
            | KnobAddress::Attachment { .. }
            | KnobAddress::Service { .. }
            | KnobAddress::SeatServices { .. }
            | KnobAddress::PluginVendor { .. }
            | KnobAddress::PluginHarness { .. }
            | KnobAddress::PluginBinding { .. }
            | KnobAddress::Runtime { .. }
            | KnobAddress::StartupVerification
    ) {
        path.insert(0, "environments".into());
    }
    path
}
pub fn knob_value(value: KnobValue) -> Result<Value> {
    Ok(match value {
        KnobValue::Boolean(v) => json!(v),
        KnobValue::String(v) => json!(v),
        KnobValue::Strings(v) => json!(v),
        KnobValue::Null => Value::Null,
        KnobValue::SourceSigners(v) | KnobValue::Overlays(v) | KnobValue::Runtime(v) => v,
        KnobValue::Preset(v) => serde_json::to_value(v)?,
        KnobValue::Provider(v) => serde_json::to_value(v)?,
        KnobValue::Attachment(v) => serde_json::to_value(v)?,
        KnobValue::Service(v) => serde_json::to_value(v)?,
        KnobValue::SeatServices(v) => serde_json::to_value(v)?,
        KnobValue::PluginVendor(v) => serde_json::to_value(v)?,
        KnobValue::PluginHarness(v) => serde_json::to_value(v)?,
        KnobValue::PluginBinding(v) => serde_json::to_value(v)?,
        KnobValue::StartupVerification(v) => json!({"level":v}),
    })
}
fn credential_address(profile: ProfileSel, harness: Harness) -> KnobAddress {
    match profile {
        ProfileSel::Default => KnobAddress::CredentialStoreDefault { harness },
        ProfileSel::Named(profile) => KnobAddress::CredentialStoreProfile { profile, harness },
    }
}
pub const TOP_KEYS: &[&str] = &[
    "security_posture",
    "adapter_mode",
    "default_agents",
    "preferred_locale",
    "skills_root",
    "worktree_alias_pattern",
    "allowed_sources",
    "disable_builtin_registries",
    "audit",
    "audit_registries",
    "execution",
    "script_interpreters",
    "script_diagnostics_dir",
];
fn promoted_schema(raw: &Value, kind: KnobKind, locked: bool, dry_run: bool) -> Result<u16> {
    let version = schema(raw)?;
    let validated = knob::validate_knob_edit(kind, version, locked, dry_run)?;
    let current = knob::parse_supported_config_schema(version)?;
    let promoted = knob::supported_config_schema_raw(knob::promote_schema_monotone(current, kind));
    if promoted != knob::supported_config_schema_raw(validated) {
        return Err(CoreError::UnsupportedSchemaVersion.into());
    }
    Ok(promoted)
}
fn merge_obj_patch(raw: &Value, loaded: &LoadedConfig, address: &KnobAddress, patch: Value, replace: bool) -> Result<Value> {
    if replace { return if patch.is_object() { Ok(patch) } else { Err(WireError::InvalidKnobValue.into()) }; }
    let mut base = at(raw, &address_path(address)).or_else(|| at(loaded.effective.raw(), &address_path(address))).cloned().unwrap_or_else(|| json!({}));
    for (k, v) in patch.as_object().ok_or(WireError::InvalidKnobValue)? { put(&mut base, std::slice::from_ref(k), Some(v.clone()))?; }
    Ok(base)
}
fn read_seat_services(raw: &Value, loaded: &LoadedConfig, address: &KnobAddress) -> Result<Vec<SeatServiceBinding>> {
    Ok(at(raw, &address_path(address)).or_else(|| at(loaded.effective.raw(), &address_path(address))).cloned().map(serde_json::from_value).transpose()?.unwrap_or_default())
}
fn candidate(loaded: &LoadedConfig, op: ConfigOp, dry_run: bool) -> Result<Value> {
    let mut raw = loaded.user_raw.clone();
    let runtime_store_written = match &op {
        ConfigOp::SetRuntime {
            credential_store, ..
        } => credential_store.is_some(),
        ConfigOp::SetEnv(KnobAddress::Runtime { .. }, KnobValue::Runtime(value)) => {
            value.get("credential_store").is_some()
        }
        _ => false,
    };
    let (address, mut value) = match op {
        ConfigOp::Model(edit) => edit.runtime(loaded)?,
        ConfigOp::SetEnv(a, v) => (a, Some(knob_value(v)?)),
        ConfigOp::UnsetEnv(a) => (a, None),
        ConfigOp::SetSourceSigners(source, v) => {
            (KnobAddress::SourceSignersFor { source }, Some(v))
        }
        ConfigOp::UnsetSourceSigner(source) => (KnobAddress::SourceSignersFor { source }, None),
        ConfigOp::SetCredentialStore(p, h, v) => (credential_address(p, h), Some(json!(v))),
        ConfigOp::UnsetCredentialStore(p, h) => (credential_address(p, h), None),
        ConfigOp::SetRuntime {
            harness,
            enabled,
            binary,
            credential_store,
            notes,
        } => {
            let a = KnobAddress::Runtime { harness };
            let mut entry = at(&raw, &address_path(&a)).cloned().unwrap_or_else(|| json!({}));
            for (k, v) in [
                ("enabled", enabled.map(Value::Bool)),
                ("binary", binary.map(Value::String)),
                ("credential_store", credential_store.map(Value::String)),
                ("notes", notes.map(Value::String)),
            ] {
                if let Some(v) = v {
                    put(&mut entry, &segments(&[k]), Some(v))?;
                }
            }
            (a, Some(entry))
        }
        ConfigOp::UnsetRuntime(harness) => (KnobAddress::Runtime { harness }, None),
        ConfigOp::SetPreset(name, entry) => (KnobAddress::Preset { name }, Some(serde_json::to_value(entry)?)),
        ConfigOp::UnsetPreset(name) => (KnobAddress::Preset { name }, None),
        ConfigOp::SetProvider(role, entry) => (
            KnobAddress::Provider { role },
            Some(serde_json::to_value(entry)?),
        ),
        ConfigOp::UnsetProvider(role) => (KnobAddress::Provider { role }, None),
        ConfigOp::SetAttachment { slot, patch, replace } => {
            AttachmentSlot::parse(&slot)?;
            let address = KnobAddress::Attachment { slot };
            let entry: AttachmentEntry = serde_json::from_value(merge_obj_patch(&raw, loaded, &address, patch, replace)?)?;
            entry.validate()?;
            (address, Some(serde_json::to_value(entry)?))
        }
        ConfigOp::UnsetAttachment(slot) => { AttachmentSlot::parse(&slot)?; (KnobAddress::Attachment { slot }, None) }
        ConfigOp::SetService { name, patch, replace } => {
            let address = KnobAddress::Service { name };
            let entry = curator_wire::providers_wire::decode_service_entry(&merge_obj_patch(&raw, loaded, &address, patch, replace)?)?;
            (address, Some(serde_json::to_value(entry)?))
        }
        ConfigOp::UnsetService(name) => (KnobAddress::Service { name }, None),
        ConfigOp::BindService { seat, binding } => {
            let address = KnobAddress::SeatServices { seat };
            let mut list = read_seat_services(&raw, loaded, &address)?;
            if let Some(slot) = list.iter_mut().find(|b| b.name == binding.name) { *slot = binding; } else { list.push(binding); }
            validate_seat_service_bindings(&list)?;
            (address, Some(serde_json::to_value(list)?))
        }
        ConfigOp::UnbindService { seat, service } => {
            let address = KnobAddress::SeatServices { seat };
            let next = match service {
                None => None,
                Some(svc) => {
                    let mut list = read_seat_services(&raw, loaded, &address)?;
                    list.retain(|b| b.name != svc);
                    (!list.is_empty()).then(|| serde_json::to_value(list)).transpose()?
                }
            };
            (address, next)
        }
        ConfigOp::SetVendorPlugin { id, patch, replace } => {
            let address = KnobAddress::PluginVendor { id };
            let entry = decode_vendor_plugin(&merge_obj_patch(&raw, loaded, &address, patch, replace)?)?;
            (address, Some(serde_json::to_value(entry)?))
        }
        ConfigOp::UnsetVendorPlugin(id) => (KnobAddress::PluginVendor { id }, None),
        ConfigOp::SetHarnessPlugin { id, patch, replace } => {
            let address = KnobAddress::PluginHarness { id };
            let entry = decode_harness_plugin(&merge_obj_patch(&raw, loaded, &address, patch, replace)?)?;
            (address, Some(serde_json::to_value(entry)?))
        }
        ConfigOp::UnsetHarnessPlugin(id) => (KnobAddress::PluginHarness { id }, None),
        ConfigOp::BindPlugin { harness, binding } => {
            binding.validate()?;
            (KnobAddress::PluginBinding { harness }, Some(serde_json::to_value(binding)?))
        }
        ConfigOp::UnbindPlugin(harness) => (KnobAddress::PluginBinding { harness }, None),
        ConfigOp::SetStartupVerification(level) => (
            KnobAddress::StartupVerification,
            Some(json!({"level":level})),
        ),
        ConfigOp::UseProfile(profile) => {
            ProfileId::parse(&profile)?;
            (KnobAddress::CurrentProfile, Some(json!(profile)))
        }
        ConfigOp::SetTop(key, value) => return edit_top(loaded, raw, key, Some(value), dry_run),
        ConfigOp::UnsetTop(key) => return edit_top(loaded, raw, key, None, dry_run),
    };
    if let Some(v) = &value {
        parse_knob_value(&address, v.clone())?;
        if matches!(address, KnobAddress::SeatServices { .. }) {
            for b in curator_wire::providers_wire::decode_seat_service_bindings(v)? {
                if !b.args.is_empty() {
                    let sv = at(loaded.effective.raw(), &segments(&["services", b.name.as_str()]))
                        .ok_or_else(|| crate::ShellError::from(CoreError::EvidenceUnavailable)
                            .with_detail(format!("service '{}' is not registered", b.name)))?;
                    let entry = curator_wire::providers_wire::decode_service_entry(sv)?;
                    curator_wire::providers_wire::validate_service_extra_args(&b.args, entry.allows_extra_args())?;
                }
            }
        }
    }
    let mut path = address_path(&address);
    if let KnobAddress::SourceSignersFor { source } = &address
        && let Some((existing, _)) = source_signers_entry(&raw, source.as_str())
            .or_else(|| source_signers_entry(loaded.effective.raw(), source.as_str())) {
        path = segments(&["environments", "source_signers", existing]);
    }
    let locked = loaded.system_locks.iter().any(|k| overlaps(&path, &lock_path(k)));
    if let KnobAddress::Isolation { profile, .. } = &address {
        knob::validate_isolation_profile_sel(
            if matches!(profile, ProfileSel::Default) {
                ProfileSelKind::DefaultStar
            } else {
                ProfileSelKind::Named
            },
            locked,
        )?;
    }
    let promoted = promoted_schema(&raw, address.kind(), locked, dry_run)?;
    let explicit_store = if runtime_store_written {
        value.as_ref().and_then(|v| v.get("credential_store")).cloned()
    } else {
        None
    };
    if let KnobAddress::Runtime { harness } = &address
        && explicit_store.is_none()
        && let Some(entry) = value.as_mut()
        && let Some(authority) = loaded.effective.raw().pointer(&format!(
                "/environments/credential_store/*/{}",
                harness.canonical()
            )).cloned() {
        put(entry, &segments(&["credential_store"]), Some(authority))?;
    }
    if matches!(address, KnobAddress::PluginBinding { .. }) {
        canon_plugin_bindings(&mut raw)?;
    }
    if value.is_some() && at(&raw, &path) != value.as_ref() {
        put(&mut raw, &segments(&["schema_version"]), Some(json!(promoted)))?;
    }
    put(&mut raw, &path, value.clone())?;
    if matches!(address, KnobAddress::SeatServices { .. }) {
        check_seat_services_exclusivity(&raw)?;
    }
    // The environment default is authoritative; synchronize its compatibility runtime mirror
    // on every operation that can modify either representation. Named profiles have no mirror.
    let mirror = match address {
        KnobAddress::CredentialStoreDefault { harness } => Some((
            segments(&["runtimes", harness.canonical(), "credential_store"]),
            value,
        )),
        KnobAddress::Runtime { harness } => explicit_store.map(|store| {
            (segments(&["environments", "credential_store", "*", harness.canonical()]), Some(store))
        }),
        _ => None,
    };
    if let Some((path, value)) = mirror {
        let locked = loaded.system_locks.iter().any(|k| overlaps(&path, &lock_path(k)));
        policy::evaluate_locked_override(locked, at(&loaded.system_raw, &path) == value.as_ref())?;
        put(&mut raw, &path, value)?;
    }
    Ok(raw)
}
fn edit_top(
    loaded: &LoadedConfig,
    mut raw: Value,
    key: String,
    value: Option<Value>,
    dry_run: bool,
) -> Result<Value> {
    if !TOP_KEYS.contains(&key.as_str()) {
        return Err(WireError::UnknownKnob.into());
    }
    if matches!(key.as_str(), "security_posture" | "allowed_sources") {
        let a = curator_wire::knob::parse_knob_string(&key)?;
        let op = match value {
            Some(v) => ConfigOp::SetEnv(a.clone(), parse_knob_value(&a, v)?),
            None => ConfigOp::UnsetEnv(a),
        };
        return candidate(loaded, op, dry_run);
    }
    policy::evaluate_locked_override(loaded.system_locks.contains(&key), false)?;
    // A legacy `node-v1` pin is only ever read, never newly written (`HW-PROV-012`).
    if key == "script_interpreters" && value.as_ref().is_some_and(|v| v.get("node-v1").is_some()) {
        return Err(WireError::UnknownField.into());
    }
    // These closed top-level fields are v1 carriers; validate and persist the core-approved schema.
    let promoted = promoted_schema(&raw, KnobKind::AllowedSources, false, dry_run)?;
    if value.is_some() && at(&raw, std::slice::from_ref(&key)) != value.as_ref() {
        put(&mut raw, &segments(&["schema_version"]), Some(json!(promoted)))?;
    }
    put(&mut raw, &[key], value)?;
    Ok(raw)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{cell::RefCell, fs};
    thread_local! {
        static TEST_SYS_OVERRIDE: RefCell<Option<(PathBuf, Value)>> = const { RefCell::new(None) };
    }
    pub(crate) fn test_system_override(path: &Path) -> Result<Option<SystemFileRead>> {
        TEST_SYS_OVERRIDE.with(|slot| {
            let b = slot.borrow();
            let Some((target, raw)) = b.as_ref().filter(|(p, _)| p == path) else { return Ok(None); };
            let _ = target;
            let bytes = json_ccj::canonical(raw)?;
            let parsed = SystemConfig::parse(&bytes)?.raw().clone();
            knob::validate_system_schema(schema(&parsed)?)?;
            Ok(Some((Some((parsed, json_ccj::sha256_hex(&bytes))), SystemPolicyDecision::Trusted)))
        })
    }
    pub(crate) fn with_test_system_policy<R>(path: &Path, raw: Value, f: impl FnOnce() -> R) -> R {
        struct Guard;
        impl Drop for Guard { fn drop(&mut self) { TEST_SYS_OVERRIDE.with(|s| *s.borrow_mut() = None); } }
        TEST_SYS_OVERRIDE.with(|s| *s.borrow_mut() = Some((path.to_path_buf(), raw)));
        let _g = Guard;
        f()
    }
    fn fixture(raw: Value, legacy: &str) -> Result<(tempfile::TempDir, ConfigStore)> {
        let temp = tempfile::tempdir()?;
        let parent = temp.path().join(legacy);
        fs::create_dir(&parent)?;
        fs::write(parent.join("config.json"), json_ccj::canonical(&raw)?)?;
        let mut paths = ConfigPaths::new(temp.path(), None);
        paths.system_config_path = temp.path().join("system.json");
        Ok((temp, ConfigStore::new(paths)))
    }
    fn base() -> Value {
        json!({"schema_version":7,"skills_root":"/tmp/skills","projects":{}})
    }
    #[test]
    fn missing_posture_is_hardened_and_runtime_edits_preserve_authority() -> Result<()> {
        let mut raw = base();
        put(
            &mut raw,
            &segments(&["environments", "credential_store", "*", "claude_code"]),
            Some(json!("keychain")),
        )?;
        let (_temp, store) = fixture(raw, ".archon")?;
        assert_eq!(store.load_effective()?.posture(), Posture::Hardened);
        for dry in [true, false] {
            assert!(matches!(
                store.apply_edit(
                    ConfigOp::SetEnv(KnobAddress::RequireSourceSigners, KnobValue::Boolean(false)),
                    dry
                ),
                Err(crate::ShellError::Core(CoreError::HardenedFloorViolation))
            ));
        }
        let result = store.apply_edit(
            ConfigOp::SetEnv(
                KnobAddress::Runtime {
                    harness: Harness::ClaudeCode,
                },
                KnobValue::Runtime(json!({"enabled":false})),
            ),
            false,
        )?;
        assert_eq!(
            result
                .user_raw
                .pointer("/runtimes/claude_code/credential_store"),
            Some(&json!("keychain"))
        );
        let result = store.apply_edit(ConfigOp::UnsetRuntime(Harness::ClaudeCode), false)?;
        assert_eq!(
            result
                .user_raw
                .pointer("/environments/credential_store/*/claude_code"),
            Some(&json!("keychain"))
        );
        assert!(!store.paths.home_dir.join(".curator").exists());
        assert!(
            store
                .paths
                .home_dir
                .join(".archon/config.json.lock")
                .is_file()
        );
        Ok(())
    }
    #[test]
    fn runtime_updates_preserve_system_credential_authority_without_copying_it() -> Result<()> {
        let user = base();
        let system = json!({"schema_version":7,"environments":{"credential_store":{"*":{"claude_code":"keychain"}}}});
        let loaded = LoadedConfig {
            effective: merged(&user, &system, &[])?,
            user_raw: user,
            system_raw: system,
            system_locks: vec!["environments.credential_store".into()],
            preimage_sha256: BTreeMap::new(),
            source_path: None,
            system_config_path: PathBuf::from(SYSTEM_CONFIG_PATH),
            system_signers_waiver: SystemSignersWaiver::inactive(),
            fixed_system_paths: Vec::new(),
            env_system_override: None,
            system_preimages: BTreeMap::new(),
            user_paths: None,
            synthetic_waiver: false,
        };
        for op in [
            ConfigOp::SetRuntime {
                harness: Harness::ClaudeCode,
                enabled: Some(false),
                binary: None,
                credential_store: None,
                notes: None,
            },
            ConfigOp::SetEnv(
                KnobAddress::Runtime {
                    harness: Harness::ClaudeCode,
                },
                KnobValue::Runtime(json!({"enabled":false})),
            ),
        ] {
            let raw = candidate(&loaded, op, true)?;
            assert_eq!(
                raw.pointer("/runtimes/claude_code/credential_store"),
                Some(&json!("keychain"))
            );
            assert!(raw.pointer("/environments/credential_store").is_none());
        }
        Ok(())
    }
    #[test]
    fn unset_and_noop_preserve_schema_and_explicit_parent_mode() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let (temp, mut store) = fixture(base(), ".curator")?;
        let target = temp.path().join("explicit.json");
        fs::write(&target, json_ccj::canonical(&base())?)?;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o750))?;
        store.paths.config_path = Some(target.clone());
        for op in [
            ConfigOp::UnsetProvider(ProviderRole::SeatProvider),
            ConfigOp::UnsetTop("preferred_locale".into()),
            ConfigOp::SetTop("skills_root".into(), json!("/tmp/skills")),
        ] {
            assert_eq!(
                store.apply_edit(op, false)?.user_raw.get("schema_version"),
                Some(&json!(7))
            );
        }
        assert_eq!(fs::metadata(temp.path())?.mode() & 0o777, 0o750);
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o777))?;
        for dry in [true, false] {
            assert!(
                store
                    .apply_edit(ConfigOp::UseProfile("x".into()), dry)
                    .is_err()
            );
        }
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))?;
        let managed = temp.path().join(".curator");
        store.paths.config_path = None;
        fs::set_permissions(&managed, fs::Permissions::from_mode(0o777))?;
        for dry in [true, false] {
            assert!(
                store
                    .apply_edit(ConfigOp::UseProfile("x".into()), dry)
                    .is_err()
            );
        }
        assert_eq!(fs::metadata(&managed)?.mode() & 0o777, 0o777);
        Ok(())
    }
    #[test]
    fn batch_validation_prevents_partial_publication_and_chains_previews() -> Result<()> {
        use crate::agentapi::{AgentApi, ApiOptions};
        let mut raw = base();
        put(
            &mut raw,
            &segments(&["security_posture"]),
            Some(json!("permissive")),
        )?;
        let (_temp, store) = fixture(raw, ".curator")?;
        let before = fs::read(store.paths.write_path())?;
        let api = AgentApi::new(store.clone());
        for dry_run in [true, false] {
            let options = ApiOptions {
                dry_run,
                ..ApiOptions::default()
            };
            assert!(api.mutate(r#"set_top(key="security_posture",value="hardened");set_env(knob="require_source_signers",value=false)"#, options).is_err());
            assert_eq!(fs::read(store.paths.write_path())?, before);
        }
        let value = api.mutate(
            r#"set_runtime(harness=claude,notes="first");set_runtime(harness=claude,enabled=false)"#,
            ApiOptions {
                dry_run: true,
                ..ApiOptions::default()
            },
        )?;
        assert_eq!(
            value.pointer("/1/config/runtimes/claude_code/notes"),
            Some(&json!("first"))
        );
        assert_eq!(fs::read(store.paths.write_path())?, before);
        Ok(())
    }
    #[test]
    fn every_agent_surface_redacts_provider_values_and_confirmation_covers_replacement()
    -> Result<()> {
        use crate::agentapi::{AgentApi, ApiOptions};
        let (_temp, store) = fixture(base(), ".curator")?;
        let api = AgentApi::new(store.clone());
        let output = api.mutate(r#"set_provider(role=runtime_provider,executable="example",env={API_TOKEN:"synthetic-secret-42"})"#, ApiOptions::default())?;
        assert!(!output.to_string().contains("synthetic-secret-42"));
        for query in [
            "config()",
            "providers()",
            r#"env(knob="providers.runtime_provider")"#,
            r#"env_configured(knob="providers.runtime_provider")"#,
        ] {
            let output = api.query(query, ApiOptions::default())?.to_string();
            assert!(!output.contains("synthetic-secret-42"));
            assert!(output.contains("API_TOKEN"));
            assert!(output.contains("<redacted>"));
        }
        let outcome = store.apply_edit(ConfigOp::UseProfile("x".into()), true)?;
        assert!(!serde_json::to_string(&outcome)?.contains("synthetic-secret-42"));
        for command in [
            r#"set_env(knob=source_signers,value={})"#,
            r#"set_source_signers(source="example.net/a/b",signers=[])"#,
            r#"set_provider(role=runtime_provider,executable="example",enabled=false)"#,
            r#"set_env(knob="providers.runtime_provider",value={executable:"example",enabled:false})"#,
        ] {
            assert!(matches!(
                api.mutate(command, ApiOptions::default()),
                Err(crate::ShellError::ConfirmationRequired)
            ));
        }
        let source = SourceId::parse("example.net/a/b")?;
        let signer = json!({"type":"gpg","fingerprint":"0123456789ABCDEF0123456789ABCDEF01234567"});
        let second = json!({"type":"gpg","fingerprint":"1123456789ABCDEF0123456789ABCDEF01234567"});
        store.apply_edit(
            ConfigOp::SetSourceSigners(source.clone(), json!([signer, second])),
            false,
        )?;
        assert!(requires_confirmation(
            &store.load_effective()?,
            &ConfigOp::SetSourceSigners(source, json!([signer]))
        )?);
        Ok(())
    }
    #[test]
    fn sidecar_lock_rechecks_preimage_in_subprocess() -> Result<()> {
        use std::{
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        if let Some(home) = std::env::var_os("CURATOR_TEST_LOCK_HOME") {
            let mut paths = ConfigPaths::new(home, None);
            paths.system_config_path = paths.home_dir.join("system.json");
            let store = ConfigStore::new(paths);
            let loaded = store.load_effective()?;
            let raw = candidate(&loaded, ConfigOp::UseProfile("blocked".into()), false)?;
            let outcome = EditOutcome {
                effective: merged(&raw, &loaded.system_raw, &loaded.system_locks)?,
                user_raw: raw,
                source_path: store.paths.write_path(),
            };
            fs::write(store.paths.home_dir.join("snapshot-ready"), b"ready")?;
            assert!(matches!(
                store.commit_candidate(&loaded, &outcome),
                Err(crate::ShellError::Core(CoreError::ConfigPreimageChanged))
            ));
            return Ok(());
        }
        let (temp, store) = fixture(base(), ".curator")?;
        let lock_path = store.paths.write_path().with_file_name("config.json.lock");
        let lock = fs_safe::acquire_lock_file(&lock_path)?;
        let mut command = Command::new(std::env::current_exe()?);
        for prefix in ["HALIGWARD", "ARCHON", "CURATOR"] {
            for suffix in ["CONFIG", "HOME", "SYSTEM_CONFIG"] {
                command.env_remove(format!("{prefix}_{suffix}"));
            }
        }
        let mut child = command
            .args([
                "--exact",
                "config_store::tests::sidecar_lock_rechecks_preimage_in_subprocess",
                "--nocapture",
            ])
            .env("CURATOR_TEST_LOCK_HOME", temp.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let started = Instant::now();
        while !temp.path().join("snapshot-ready").exists()
            && started.elapsed() < Duration::from_secs(15)
        {
            assert!(child.try_wait()?.is_none());
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(temp.path().join("snapshot-ready").exists());
        assert!(child.try_wait()?.is_none());
        let mut changed = base();
        put(
            &mut changed,
            &segments(&["preferred_locale"]),
            Some(json!("en")),
        )?;
        let bytes = json_ccj::canonical(&changed)?;
        fs::write(store.paths.write_path(), &bytes)?;
        drop(lock);
        let output = child.wait_with_output()?;
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(fs::read(store.paths.write_path())?, bytes);
        assert_eq!(fs::metadata(lock_path)?.mode() & 0o777, 0o600);
        Ok(())
    }
    #[test]
    fn concurrent_preimage_change_refuses_the_actual_commit_path() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut paths = ConfigPaths::new(temp.path(), None);
        paths.system_config_path = temp.path().join("system.json");
        let store = ConfigStore::new(paths);
        store.apply_edit(ConfigOp::UseProfile("before".into()), false)?;
        let loaded = store.load_effective()?;
        let raw = candidate(&loaded, ConfigOp::UseProfile("candidate".into()), false)?;
        let outcome = EditOutcome {
            effective: merged(&raw, &loaded.system_raw, &loaded.system_locks)?,
            user_raw: raw,
            source_path: store.paths.write_path(),
        };
        store.apply_edit(ConfigOp::UseProfile("concurrent".into()), false)?;
        let before = fs::read(store.paths.write_path())?;
        assert!(matches!(
            store.commit_candidate(&loaded, &outcome),
            Err(crate::ShellError::Core(CoreError::ConfigPreimageChanged))
        ));
        assert_eq!(fs::read(store.paths.write_path())?, before);
        Ok(())
    }
    #[test]
    fn system_v12_and_hardened_floor_dominate_schema_one() -> Result<()> {
        let user = json!({"schema_version":1,"skills_root":"/tmp/example","projects":{}});
        let system = json!({"schema_version":12,"security_posture":"hardened","locked":["security_posture"]});
        SystemConfig::parse(&json_ccj::canonical(&system)?)?;
        let locks = vec!["security_posture".into()];
        let effective = merged(&user, &system, &locks)?;
        assert_eq!(effective.raw().get("schema_version"), Some(&json!(12)));
        assert_eq!(
            effective.raw().get("security_posture"),
            Some(&json!("hardened"))
        );
        assert_eq!(
            effective
                .raw()
                .pointer("/environments/require_source_signers"),
            Some(&json!(true))
        );
        let loaded = LoadedConfig {
            user_raw: user.clone(),
            effective,
            system_locks: locks,
            preimage_sha256: BTreeMap::new(),
            source_path: None,
            system_raw: system.clone(),
            system_config_path: PathBuf::from(SYSTEM_CONFIG_PATH),
            system_signers_waiver: SystemSignersWaiver::inactive(),
            fixed_system_paths: Vec::new(),
            env_system_override: None,
            system_preimages: BTreeMap::new(),
            user_paths: None,
            synthetic_waiver: false,
        };
        for dry in [true, false] {
            assert!(matches!(
                candidate(
                    &loaded,
                    ConfigOp::SetTop("security_posture".into(), json!("permissive")),
                    dry
                ),
                Err(crate::ShellError::Core(CoreError::LockedBySystem))
            ));
        }
        let mut invalid = user;
        put(
            &mut invalid,
            &segments(&["environments", "require_source_signers"]),
            Some(json!(false)),
        )?;
        assert!(matches!(
            merged(&invalid, &system, &loaded.system_locks),
            Err(crate::ShellError::Core(CoreError::HardenedFloorViolation))
        ));
        Ok(())
    }
    #[test]
    fn preset_edits_obey_parent_and_entry_locks_and_confirmation() -> Result<()> {
        let (_tmp, store) = fixture(base(), ".curator")?;
        let mut loaded = store.load_effective()?;
        let name = PresetName::parse("alpha")?;
        let address = KnobAddress::Preset { name: name.clone() };
        let entry = PresetEntry::parse(json!({"seats":["seat-b"]}))?;
        let unset = ConfigOp::UnsetPreset(name.clone());
        assert!(requires_confirmation(&loaded, &unset)?);
        for lock in ["presets", "presets.alpha"] {
            loaded.system_raw = json!({"schema_version":12,"presets":{"alpha":{"seats":["seat-a"]}},"locked":[lock]});
            loaded.system_locks = system_locks_from(&loaded.system_raw);
            loaded.effective = merged(&loaded.user_raw, &loaded.system_raw, &loaded.system_locks)?;
            for op in [
                ConfigOp::SetPreset(name.clone(), entry.clone()), unset.clone(),
                ConfigOp::SetEnv(address.clone(), KnobValue::Preset(entry.clone())),
                ConfigOp::UnsetEnv(address.clone()),
            ] {
                for dry in [true, false] {
                    assert!(matches!(candidate(&loaded, op.clone(), dry),
                        Err(crate::ShellError::Core(CoreError::LockedBySystem))));
                }
            }
        }
        Ok(())
    }
    #[test]
    fn locked_parents_provider_entries_and_merged_edit_result() -> Result<()> {
        let user = json!({"schema_version":7,"skills_root":"/tmp/example","projects":{},"environments":{"overlays_allowed":false}});
        let system = json!({"schema_version":12,"environments":{"overlays_allowed":true,"isolation":{"*":{"codex_cli":"isolated"}}},"providers":{"runtime_provider":{"executable":"example-provider"}},"locked":["environments.overlays_allowed","environments.isolation","providers.runtime_provider"]});
        SystemConfig::parse(&json_ccj::canonical(&system)?)?;
        let locks = vec![
            "environments.overlays_allowed".into(),
            "environments.isolation".into(),
            "providers.runtime_provider".into(),
        ];
        let loaded = LoadedConfig {
            effective: merged(&user, &system, &locks)?,
            user_raw: user,
            system_raw: system,
            system_locks: locks,
            preimage_sha256: BTreeMap::new(),
            source_path: None,
            system_config_path: PathBuf::from(SYSTEM_CONFIG_PATH),
            system_signers_waiver: SystemSignersWaiver::inactive(),
            fixed_system_paths: Vec::new(),
            env_system_override: None,
            system_preimages: BTreeMap::new(),
            user_paths: None,
            synthetic_waiver: false,
        };
        for address in [
            KnobAddress::OverlaysAllowed,
            KnobAddress::Isolation {
                profile: ProfileSel::Default,
                harness: Harness::CodexCli,
            },
            KnobAddress::Provider {
                role: ProviderRole::RuntimeProvider,
            },
        ] {
            for dry in [true, false] {
                assert!(matches!(
                    candidate(&loaded, ConfigOp::UnsetEnv(address.clone()), dry),
                    Err(crate::ShellError::Core(CoreError::LockedBySystem))
                ));
            }
        }
        let user = candidate(&loaded, ConfigOp::UseProfile("team.prod".into()), true)?;
        let effective = merged(&user, &loaded.system_raw, &loaded.system_locks)?;
        assert_eq!(
            effective.raw().pointer("/environments/overlays_allowed"),
            Some(&json!(true))
        );
        assert_eq!(
            effective.raw().pointer("/environments/current_profile"),
            Some(&json!("team.prod"))
        );
        assert_eq!(effective.raw().get("schema_version"), Some(&json!(12)));
        Ok(())
    }
    #[test]
    fn b10_hardened_posture_refuses_system_env_override_before_opening() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let fixed_path = temp.path().join("fixed-system.json");
        let override_path = temp.path().join("override-system.json");
        let hardened_user = json!({"schema_version":7,"skills_root":"/tmp/example","projects":{},"security_posture":"hardened"});
        let permissive_user = json!({"schema_version":1,"skills_root":"/tmp/example","projects":{}});
        let trusted_override = json!({"schema_version":7,"allowed_sources":["github.com/example-org/profiles"],"locked":["allowed_sources"]});
        let trusted_fixed = json!({"schema_version":7,"security_posture":"permissive","locked":["audit"]});

        // Observable ordering proof: hardened posture refuses override BEFORE invoking reader.
        let mut override_opened = false;
        let res = load_system_policy_with_reader(
            &hardened_user,
            std::slice::from_ref(&fixed_path),
            Some(override_path.clone()),
            true,
            |path| {
                if path == override_path {
                    override_opened = true;
                    return Ok((
                        Some((trusted_override.clone(), "override-digest".into())),
                        SystemPolicyDecision::Trusted,
                    ));
                }
                Ok((None, SystemPolicyDecision::Absent))
            },
        );
        assert!(matches!(
            res,
            Err(crate::ShellError::Core(CoreError::PolicyPathUntrusted))
        ));
        assert!(
            !override_opened,
            "hardened posture must refuse system env override before opening override path"
        );

        // Positive control (test build, permissive, absent fixed): override reader IS reached.
        let mut permissive_opened = false;
        let loaded = load_system_policy_with_reader(
            &permissive_user,
            std::slice::from_ref(&fixed_path),
            Some(override_path.clone()),
            true,
            |path| {
                if path == override_path {
                    permissive_opened = true;
                    return Ok((
                        Some((trusted_override.clone(), "override-digest".into())),
                        SystemPolicyDecision::Trusted,
                    ));
                }
                Ok((None, SystemPolicyDecision::Absent))
            },
        )?;
        assert!(permissive_opened);
        assert_eq!(loaded.locks, vec!["allowed_sources".to_string()]);

        // Production build boundary (`allow_test_override = false`): permissive env override is
        // refused before opening so production can never swap or discard admin locks.
        let mut prod_opened = false;
        let prod_res = load_system_policy_with_reader(
            &permissive_user,
            std::slice::from_ref(&fixed_path),
            Some(override_path.clone()),
            false,
            |path| {
                if path == override_path {
                    prod_opened = true;
                    return Ok((
                        Some((trusted_override.clone(), "override-digest".into())),
                        SystemPolicyDecision::Trusted,
                    ));
                }
                Ok((
                    Some((trusted_fixed.clone(), "fixed-digest".into())),
                    SystemPolicyDecision::Trusted,
                ))
            },
        );
        assert!(matches!(
            prod_res,
            Err(crate::ShellError::Core(CoreError::PolicyPathUntrusted))
        ));
        assert!(!prod_opened);

        // Fixed locks are never dropped even when a test override is present under permissive.
        let preserved = load_system_policy_with_reader(
            &permissive_user,
            std::slice::from_ref(&fixed_path),
            Some(override_path.clone()),
            true,
            |path| {
                if path == override_path {
                    return Ok((
                        Some((trusted_override.clone(), "override-digest".into())),
                        SystemPolicyDecision::Trusted,
                    ));
                }
                Ok((
                    Some((trusted_fixed.clone(), "fixed-digest".into())),
                    SystemPolicyDecision::Trusted,
                ))
            },
        )?;
        assert!(preserved.locks.contains(&"audit".to_string()));
        assert!(preserved.locks.contains(&"allowed_sources".to_string()));
        // Shared merger enforces BOTH unioned locks (fixed `audit` + override `allowed_sources`)
        // on the resulting effective config for both ConfigStore and ProfileManager: neither user
        // value leaks through when locked by the unioned lock set.
        let mut user_mut = permissive_user.clone();
        user_mut["allowed_sources"] = json!(["untrusted.example/repo"]);
        user_mut["audit"] = json!({"revocations": ["source:user-supplied.example/*"]});
        let effective = merged(&user_mut, &preserved.raw, &preserved.locks)?;
        assert_eq!(effective.raw().get("allowed_sources"), None);
        assert_eq!(effective.raw().get("audit"), None);

        // Real filesystem check: absent override under permissive still fails closed.
        assert!(
            load_system_policy(&permissive_user, std::slice::from_ref(&fixed_path), None).is_ok()
        );
        assert!(matches!(
            load_system_policy(&permissive_user, std::slice::from_ref(&fixed_path), Some(override_path)),
            Err(crate::ShellError::Core(CoreError::PolicyPathUntrusted))
        ));
        Ok(())
    }
    #[test]
    fn unbind_refuses_residual_system_seat_service_binding() -> Result<()> {
        let sys = json!({
            "schema_version": 12,
            "services": {"llm": {"executable": "/usr/local/bin/svc", "start_args": ["start"], "stop_args": ["stop"], "status_args": ["status"]}},
            "seat_services": {"seat-a": [{"name": "llm", "stop_on_down": true}]}
        });
        let user = json!({
            "schema_version": 12, "skills_root": "skills", "projects": {},
            "seat_services": {"seat-a": [{"name": "llm", "stop_on_down": false}]}
        });
        let effective = merged(&user, &sys, &[])?;
        let loaded = LoadedConfig {
            user_raw: user, effective, system_locks: vec![], preimage_sha256: BTreeMap::new(),
            source_path: Some(PathBuf::from("/tmp/u.json")), system_raw: sys.clone(), system_config_path: PathBuf::from(SYSTEM_CONFIG_PATH),
            system_signers_waiver: SystemSignersWaiver::inactive(), fixed_system_paths: Vec::new(), env_system_override: None, system_preimages: BTreeMap::new(), user_paths: None, synthetic_waiver: false,
        };
        for op in [
            ConfigOp::UnbindService { seat: SeatName::parse("seat-a")?, service: Some(ServiceName::parse("llm")?) },
            ConfigOp::UnbindService { seat: SeatName::parse("seat-a")?, service: None },
            ConfigOp::UnsetEnv(KnobAddress::SeatServices { seat: SeatName::parse("seat-a")? }),
        ] {
            let err = ConfigStore::evaluate_chain(&loaded, Path::new("/tmp/u.json"), &[(op, true, true)], true)
                .expect_err("unbind must refuse when unlocked system stop_on_down:true binding would re-emerge");
            assert_eq!(err.code(), "evidence_unavailable");
        }
        // Named unbind of a different user binding (`cache`) must also refuse when it would resurrect system `llm`!
        let user_other = json!({
            "schema_version": 12, "skills_root": "skills", "projects": {},
            "seat_services": {"seat-a": [{"name": "cache", "stop_on_down": false}]}
        });
        let eff2 = merged(&user_other, &sys, &[])?;
        let loaded2 = LoadedConfig {
            user_raw: user_other, effective: eff2, system_locks: vec![], preimage_sha256: BTreeMap::new(),
            source_path: Some(PathBuf::from("/tmp/u.json")), system_raw: sys, system_config_path: PathBuf::from(SYSTEM_CONFIG_PATH),
            system_signers_waiver: SystemSignersWaiver::inactive(), fixed_system_paths: Vec::new(), env_system_override: None, system_preimages: BTreeMap::new(), user_paths: None, synthetic_waiver: false,
        };
        let err = ConfigStore::evaluate_chain(
            &loaded2, Path::new("/tmp/u.json"),
            &[(ConfigOp::UnbindService { seat: SeatName::parse("seat-a")?, service: Some(ServiceName::parse("cache")?) }, true, true)], true,
        ).expect_err("named unbind must refuse when a different system binding would resurrect");
        assert_eq!(err.code(), "evidence_unavailable");
        Ok(())
    }

    pub(crate) fn test_loaded_with_waiver(
        user_raw: Value, system_raw: Value, source_path: Option<PathBuf>, preimages: BTreeMap<PathBuf, Option<String>>,
    ) -> Result<LoadedConfig> {
        let locks = system_locks_from(&system_raw);
        let waiver = mint_system_signers_waiver(Path::new(SYSTEM_CONFIG_PATH), SystemPolicyDecision::Trusted, &system_raw, &locks);
        let effective = merged_with_waiver(&user_raw, &system_raw, &locks, waiver)?;
        Ok(LoadedConfig {
            user_raw, effective, system_locks: locks, preimage_sha256: preimages, source_path, system_raw,
            system_config_path: PathBuf::from(SYSTEM_CONFIG_PATH), system_signers_waiver: waiver,
            fixed_system_paths: Vec::new(), env_system_override: None, system_preimages: BTreeMap::new(), user_paths: None, synthetic_waiver: true,
        })
    }

    #[test]
    fn dir241_waiver_minting_1a_precedence_and_b10_controls() -> Result<()> {
        let user_hard = json!({"schema_version":12,"skills_root":"/tmp/s","projects":{},"security_posture":"hardened"});
        let valid_sys = json!({
            "schema_version": 12, "security_posture": "hardened",
            "allowed_sources": ["example.com/team", "local.invalid"],
            "environments": {"require_source_signers": false},
            "locked": ["environments.require_source_signers", "allowed_sources"]
        });
        let canonical = vec![PathBuf::from(SYSTEM_CONFIG_PATH)];
        let loaded_sys = load_system_policy_with_reader(&user_hard, &canonical, None, false, |_| {
            Ok((Some((valid_sys.clone(), "a".repeat(64))), SystemPolicyDecision::Trusted))
        })?;
        assert!(loaded_sys.waiver.is_active());
        // Overrides user require_source_signers:true on read, yields false under Hardened.
        let mut user_true = user_hard.clone();
        put(&mut user_true, &segments(&["environments", "require_source_signers"]), Some(json!(true)))?;
        let eff = merged_with_waiver(&user_true, &loaded_sys.raw, &loaded_sys.locks, loaded_sys.waiver)?;
        assert_eq!(eff.raw().get("security_posture"), Some(&json!("hardened")));
        assert_eq!(eff.raw().pointer("/environments/require_source_signers"), Some(&json!(false)));
        // Pure `merged` NEVER mints waiver authority!
        assert!(matches!(merged(&user_true, &valid_sys, &loaded_sys.locks), Err(crate::ShellError::Core(CoreError::HardenedFloorViolation))));
        // Non-canonical / legacy paths NEVER mint waiver.
        for bad_path in ["/etc/haligward/config.json", "/etc/archon/config.json", "/tmp/fake-sys.json"] {
            let s = load_system_policy_with_reader(&user_hard, &[PathBuf::from(bad_path)], None, false, |_| {
                Ok((Some((valid_sys.clone(), "b".repeat(64))), SystemPolicyDecision::Trusted))
            })?;
            assert!(!s.waiver.is_active(), "{bad_path} must never mint waiver");
            assert!(matches!(merged_with_waiver(&user_true, &s.raw, &s.locks, s.waiver), Err(crate::ShellError::Core(CoreError::HardenedFloorViolation))));
        }
        // 1A + P1-2: missing/empty/unlocked/unusable allowed_sources or unlocked require_source_signers refuse HardenedFloorViolation.
        for bad_sys in [
            json!({"schema_version":12,"allowed_sources":["example.com/team"],"environments":{"require_source_signers":false},"locked":["allowed_sources"]}),
            json!({"schema_version":12,"environments":{"require_source_signers":false},"locked":["environments.require_source_signers"]}),
            json!({"schema_version":12,"allowed_sources":[],"environments":{"require_source_signers":false},"locked":["environments.require_source_signers","allowed_sources"]}),
            json!({"schema_version":12,"allowed_sources":["example.com/team"],"environments":{"require_source_signers":false},"locked":["environments.require_source_signers"]}),
            json!({"schema_version":12,"allowed_sources":[" "],"environments":{"require_source_signers":false},"locked":["environments.require_source_signers","allowed_sources"]}),
            json!({"schema_version":12,"allowed_sources":["/"],"environments":{"require_source_signers":false},"locked":["environments.require_source_signers","allowed_sources"]}),
            json!({"schema_version":12,"allowed_sources":["GitHub.com/org"],"environments":{"require_source_signers":false},"locked":["environments.require_source_signers","allowed_sources"]}),
            json!({"schema_version":12,"allowed_sources":["https://github.com/org"],"environments":{"require_source_signers":false},"locked":["environments.require_source_signers","allowed_sources"]}),
            json!({"schema_version":12,"allowed_sources":["example.com/team"," "],"environments":{"require_source_signers":false},"locked":["environments.require_source_signers","allowed_sources"]}),
        ] {
            let s = load_system_policy_with_reader(&user_hard, &canonical, None, false, |_| {
                Ok((Some((bad_sys.clone(), "c".repeat(64))), SystemPolicyDecision::Trusted))
            })?;
            assert!(!s.waiver.is_active(), "must not mint waiver: {bad_sys}");
            assert!(matches!(merged_with_waiver(&user_true, &s.raw, &s.locks, s.waiver), Err(crate::ShellError::Core(CoreError::HardenedFloorViolation))), "{bad_sys}");
        }
        // Non-waived pre-overlay HardenedFloorViolation when root locks require_source_signers:true or security_posture:hardened.
        let mut user_false = user_hard.clone();
        put(&mut user_false, &segments(&["environments", "require_source_signers"]), Some(json!(false)))?;
        for sys_lock in [
            json!({"schema_version":12,"environments":{"require_source_signers":true},"locked":["environments.require_source_signers"]}),
            json!({"schema_version":12,"security_posture":"hardened","locked":["security_posture"]}),
        ] {
            let locks = system_locks_from(&sys_lock);
            assert!(matches!(merged(&user_false, &sys_lock, &locks), Err(crate::ShellError::Core(CoreError::HardenedFloorViolation))));
        }
        // P2-1: Configurator refusal precedence (unconfirmed -> ConfirmationRequired, SetTop env key -> UnknownKnob, locked -> LockedBySystem; unlocked edit succeeds).
        let loaded_waived = test_loaded_with_waiver(user_hard.clone(), valid_sys, Some(PathBuf::from("/tmp/u.json")), BTreeMap::new())?;
        assert!(loaded_waived.system_signers_waiver().is_active());
        for dry in [true, false] {
            assert!(matches!(ConfigStore::evaluate_chain(&loaded_waived, Path::new("/tmp/u.json"), &[(ConfigOp::UnsetEnv(KnobAddress::RequireSourceSigners), dry, false)], dry), Err(crate::ShellError::ConfirmationRequired)));
            assert!(matches!(ConfigStore::evaluate_chain(&loaded_waived, Path::new("/tmp/u.json"), &[(ConfigOp::UnsetTop("allowed_sources".into()), dry, false)], dry), Err(crate::ShellError::ConfirmationRequired)));
            assert!(matches!(ConfigStore::evaluate_chain(&loaded_waived, Path::new("/tmp/u.json"), &[(ConfigOp::SetTop("environments.require_source_signers".into(), json!(true)), dry, true)], dry), Err(crate::ShellError::Wire(WireError::UnknownKnob))));
            for op in [
                ConfigOp::SetEnv(KnobAddress::RequireSourceSigners, KnobValue::Boolean(true)),
                ConfigOp::UnsetEnv(KnobAddress::RequireSourceSigners),
                ConfigOp::SetEnv(KnobAddress::AllowedSources, KnobValue::Strings(vec!["other.invalid".into()])),
                ConfigOp::SetTop("allowed_sources".into(), json!(["other.invalid"])),
                ConfigOp::UnsetTop("allowed_sources".into()),
            ] {
                assert!(matches!(ConfigStore::evaluate_chain(&loaded_waived, Path::new("/tmp/u.json"), &[(op, dry, true)], dry), Err(crate::ShellError::Core(CoreError::LockedBySystem))));
            }
            // Unlocked edit under active waiver succeeds cleanly!
            let out = ConfigStore::evaluate_chain(&loaded_waived, Path::new("/tmp/u.json"), &[(ConfigOp::UseProfile("starter".into()), dry, true)], dry)?;
            assert_eq!(out[0].effective.raw().pointer("/environments/require_source_signers"), Some(&json!(false)));
            assert_eq!(out[0].effective.raw().pointer("/environments/current_profile"), Some(&json!("starter")));
        }
        // B10 real OS filesystem descriptor-walk controls + P2-1 canonical prefix length boundaries (MAX_CANONICAL_ID_LEN = 4096).
        let (h4094, h4095, h4096) = ("a".repeat(4094), "a".repeat(4095), "a".repeat(4096));
        let hp4096 = format!("{}/x", "a".repeat(4094));
        let hp4097 = format!("{}/x", "a".repeat(4095));
        assert!(curator_wire::ident::is_valid_source_prefix(&h4094) && curator_wire::ident::is_valid_source_prefix(&hp4096));
        assert!(!curator_wire::ident::is_valid_source_prefix(&h4095) && !curator_wire::ident::is_valid_source_prefix(&h4096) && !curator_wire::ident::is_valid_source_prefix(&hp4097));
        assert!(crate::services::open_root_policy_file(Path::new("/etc/hosts"))?.is_some(), "real root-owned /etc/hosts must pass B10 descriptor-walk");
        assert!(crate::services::open_root_policy_file(Path::new("/etc/curator-dir241-absent/config.json"))?.is_none());
        let tmp = tempfile::tempdir()?;
        let non_root = tmp.path().join("sys.json");
        fs::write(&non_root, b"{\"schema_version\":12}")?;
        assert!(matches!(read_trusted_system_file(&non_root), Err(crate::ShellError::Core(CoreError::PolicyPathUntrusted))));
        let sym = tmp.path().join("dangling.json");
        std::os::unix::fs::symlink(tmp.path().join("missing"), &sym)?;
        assert!(matches!(read_trusted_system_file(&sym), Err(crate::ShellError::Core(CoreError::PolicyPathUntrusted))));
        // P2-3: real-file SystemConfig::parse + mint_system_signers_waiver + non-synthetic EffectiveProfileConfig::verify_fresh() detecting on-disk drift!
        let real_sys_file = tmp.path().join("sys-waiver.json");
        let real_sys_bytes = json_ccj::canonical(&json!({"schema_version":12,"security_posture":"hardened","allowed_sources":["example.com/team"],"environments":{"require_source_signers":false},"locked":["environments.require_source_signers","allowed_sources"]}))?;
        fs::write(&real_sys_file, &real_sys_bytes)?;
        let parsed_sys = SystemConfig::parse(&real_sys_bytes)?.raw().clone();
        let disk_sha = json_ccj::sha256_hex(&real_sys_bytes);
        let real_loaded_sys = load_system_policy_with_reader(&user_hard, &canonical, None, false, |_| {
            Ok((Some((parsed_sys.clone(), disk_sha.clone())), SystemPolicyDecision::Trusted))
        })?;
        assert!(real_loaded_sys.waiver.is_active());
        let epc = EffectiveProfileConfig {
            config: merged_with_waiver(&user_hard, &real_loaded_sys.raw, &real_loaded_sys.locks, real_loaded_sys.waiver)?,
            waiver: real_loaded_sys.waiver, user_raw: Some(user_hard.clone()), fixed_system_paths: vec![real_sys_file.clone()],
            env_override: None, preimages: BTreeMap::from([(real_sys_file.clone(), Some(disk_sha))]), config_paths: None, synthetic_waiver: false,
        };
        fs::write(&real_sys_file, b"{}")?;
        assert!(matches!(epc.verify_fresh(), Err(crate::ShellError::Core(CoreError::ConfigPreimageChanged))));
        // Unlocked inherited system signer updated via mixed-case user mutation reuses canonical spelling.
        let k1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let sys_u = json!({"schema_version":12,"environments":{"source_signers":{"example.com/org/repo":[{"type":"ssh","key":k1}]}}});
        let loaded_u = LoadedConfig {
            user_raw: user_hard.clone(), effective: merged(&user_hard, &sys_u, &[])?, system_locks: vec![],
            preimage_sha256: BTreeMap::new(), source_path: None, system_raw: sys_u, system_config_path: PathBuf::from(SYSTEM_CONFIG_PATH),
            system_signers_waiver: SystemSignersWaiver::inactive(), fixed_system_paths: vec![], env_system_override: None,
            system_preimages: BTreeMap::new(), user_paths: None, synthetic_waiver: false,
        };
        let out_u = ConfigStore::evaluate_chain(&loaded_u, Path::new("/tmp/u.json"), &[(ConfigOp::SetSourceSigners(SourceId::parse("example.com/org/REPO")?, json!([{"type":"ssh","key":k1}])), true, true)], true)?;
        assert!(out_u[0].user_raw.pointer("/environments/source_signers/example.com~1org~1repo").is_some());
        Ok(())
    }

    #[test]
    fn plugin_locks_precedence_and_inherited_unbind() -> Result<()> {
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        let user_raw = json!({"schema_version":12,"skills_root":"/tmp/s","projects":{}});
        let sys_raw = json!({
            "schema_version": 12,
            "plugins": {
                "vendors": {"sys-vendor": {"binary": "/opt/sys/v", "sha256": sha_a}},
                "bindings": {"codex_cli": {"default_vendor": "sys-vendor"}}
            },
            "locked": ["plugins.vendors.sys-vendor"]
        });
        let locks = vec!["plugins.vendors.sys-vendor".into()];
        let loaded = LoadedConfig {
            user_raw: user_raw.clone(), effective: merged(&user_raw, &sys_raw, &locks)?,
            system_locks: locks, preimage_sha256: BTreeMap::new(), source_path: None,
            system_raw: sys_raw, system_config_path: PathBuf::from(SYSTEM_CONFIG_PATH),
            system_signers_waiver: SystemSignersWaiver::inactive(), fixed_system_paths: vec![],
            env_system_override: None, system_preimages: BTreeMap::new(), user_paths: None, synthetic_waiver: false,
        };
        // Lock precedence strictly precedes confirmation on locked system plugin (even with confirm=false!),
        // uniformly across dedicated Set/Unset AND generic UnsetEnv(PluginVendor) in live, dry-run, and batch!
        let locked_ops = [
            ConfigOp::SetVendorPlugin { id: PluginId::parse("sys-vendor")?, patch: json!({"binary": "/opt/x", "sha256": sha_b}), replace: true },
            ConfigOp::UnsetVendorPlugin(PluginId::parse("sys-vendor")?),
            ConfigOp::UnsetEnv(KnobAddress::PluginVendor { id: PluginId::parse("sys-vendor")? }),
        ];
        for op in &locked_ops {
            for dry in [false, true] {
                assert!(matches!(
                    ConfigStore::evaluate_chain(&loaded, Path::new("/tmp/u.json"), &[(op.clone(), dry, false)], dry),
                    Err(crate::ShellError::Core(CoreError::LockedBySystem))
                ));
            }
        }
        // Multi-statement batch: non-destructive edit followed by generic UnsetEnv on locked plugin fails LockedBySystem!
        assert!(matches!(
            ConfigStore::evaluate_chain(&loaded, Path::new("/tmp/u.json"), &[
                (ConfigOp::SetVendorPlugin { id: PluginId::parse("other-v")?, patch: json!({"binary": "/opt/o", "sha256": sha_b}), replace: true }, false, false),
                (ConfigOp::UnsetEnv(KnobAddress::PluginVendor { id: PluginId::parse("sys-vendor")? }), false, false),
            ], false),
            Err(crate::ShellError::Core(CoreError::LockedBySystem))
        ));
        // Unbinding an unlocked binding supplied by system config fails closed (EvidenceUnavailable + recovery hint).
        let unbind_res = ConfigStore::evaluate_chain(&loaded, Path::new("/tmp/u.json"), &[(
            ConfigOp::UnbindPlugin(HarnessRef::parse("codex_cli")?),
            false, true,
        )], false);
        assert_eq!(unbind_res.as_ref().err().map(crate::ShellError::code), Some("evidence_unavailable"));
        assert!(unbind_res.as_ref().err().and_then(crate::ShellError::meta).and_then(|m| m.hint.as_deref()).is_some());

        // P1-2: Alias-aware replacement & removal of a user binding stored under alias "codex".
        let alias_user = json!({"schema_version":12,"skills_root":"/tmp/s","projects":{},"plugins":{"bindings":{"codex":{"default_vendor":"openai"}}}});
        let alias_loaded = LoadedConfig {
            user_raw: alias_user.clone(), effective: merged(&alias_user, &json!({}), &[])?,
            system_locks: vec![], preimage_sha256: BTreeMap::new(), source_path: None,
            system_raw: json!({}), system_config_path: PathBuf::from(SYSTEM_CONFIG_PATH),
            system_signers_waiver: SystemSignersWaiver::inactive(), fixed_system_paths: vec![],
            env_system_override: None, system_preimages: BTreeMap::new(), user_paths: None, synthetic_waiver: false,
        };
        let rep = PluginBindingEntry { default_vendor: Some(curator_wire::VendorRef::parse("anthropic")?), model_vendors: BTreeMap::new() };
        for op in [
            ConfigOp::BindPlugin { harness: HarnessRef::parse("codex_cli")?, binding: rep.clone() },
            ConfigOp::SetEnv(KnobAddress::PluginBinding { harness: HarnessRef::parse("codex_cli")? }, KnobValue::PluginBinding(rep.clone())),
        ] {
            let out = ConfigStore::evaluate_chain(&alias_loaded, Path::new("/tmp/u.json"), &[(op, false, true)], false)?;
            assert!(out[0].user_raw.pointer("/plugins/bindings/codex").is_none(), "stale alias key remained");
            assert_eq!(out[0].user_raw.pointer("/plugins/bindings/codex_cli/default_vendor"), Some(&json!("anthropic")));
        }
        for op in [
            ConfigOp::UnbindPlugin(HarnessRef::parse("codex_cli")?),
            ConfigOp::UnsetEnv(KnobAddress::PluginBinding { harness: HarnessRef::parse("codex_cli")? }),
        ] {
            let out = ConfigStore::evaluate_chain(&alias_loaded, Path::new("/tmp/u.json"), &[(op, false, true)], false)?;
            assert!(out[0].user_raw.pointer("/plugins/bindings/codex").is_none());
            assert!(out[0].user_raw.pointer("/plugins/bindings/codex_cli").is_none());
            assert!(out[0].effective.raw().pointer("/plugins/bindings/codex_cli").is_none());
        }
        // P2-1: Alias-aware configured reads find user binding stored as "codex".
        let (_alias_dir, alias_store) = fixture(alias_user, ".curator")?;
        let cfg_view = alias_store.show_env_configured(Some(&KnobAddress::PluginBinding { harness: HarnessRef::parse("codex_cli")? }))?;
        assert_eq!(cfg_view["observation"], json!("present"));
        assert_eq!(cfg_view["value"]["default_vendor"], json!("openai"));
        Ok(())
    }
}
