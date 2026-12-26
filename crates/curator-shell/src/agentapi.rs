//! Shared guide/schema/query/mutation engine for both CLI frontends.
use crate::{
    Result, ShellError,
    config_store::{ConfigOp, ConfigStore, TOP_KEYS, path_text, redact},
};
use curator_core::{Harness, VerdictKind, homes_txn::harness_from_index};
use curator_wire::{
    PresetEntry, PresetName, WireError,
    agentquery::{self, OutputFormat, Query, Statement},
    ident::{AttachmentSlot, HarnessExt, SeatName, ServiceName, SourceId, provider_role},
    knob::{KnobAddress, ProfileSel, parse_knob_path, parse_knob_string, parse_knob_value},
    providers_wire::{ProviderEntry, SeatServiceBinding, validate_service_extra_tokens},
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy)]
pub struct ApiOptions {
    pub dry_run: bool,
    pub confirm: bool,
    pub format: OutputFormat,
}
impl Default for ApiOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            confirm: false,
            format: OutputFormat::Compact,
        }
    }
}
#[derive(Debug, Clone)]
pub struct AgentApi {
    pub store: ConfigStore,
}
struct OpSpec {
    name: &'static str, args: &'static [&'static str], mutation: bool, destructive: bool, catalog_mutation: bool,
}
const fn op(name: &'static str, args: &'static [&'static str], mutation: bool, destructive: bool, catalog_mutation: bool) -> OpSpec {
    OpSpec { name, args, mutation, destructive, catalog_mutation }
}
const OPS: &[OpSpec] = &[
    op("guide", &["topic"], false, false, false),
    op("schema", &[], false, false, false),
    op("status", &[], false, false, false),
    op("config", &[], false, false, false),
    op("env", &["knob", "path"], false, false, false),
    op("env_configured", &["knob", "path"], false, false, false),
    op("env_effective", &["knob", "path"], false, false, false),
    op("source_signers", &["source"], false, false, false),
    op("get_source_signers", &["source"], false, false, false),
    op("runtimes", &[], false, false, false),
    op("presets", &[], false, false, false),
    op("get_preset", &["name"], false, false, false),
    op("set_preset", &["name", "seats", "description"], true, false, false),
    op("unset_preset", &["name"], true, true, false),
    op("providers", &[], false, false, false),
    op("attachments", &[], false, false, false),
    op("services", &[], false, false, false),
    op("get_service", &["name"], false, false, false),
    op("seat_services", &["seat"], false, false, false),
    op("get_seat_services", &["seat"], false, false, false),
    op("set_service", &["name", "entry", "executable", "start_args", "stop_args", "status_args", "start_timeout_seconds", "stop_timeout_seconds", "status_timeout_seconds", "enabled", "allow_extra_args"], true, false, false),
    op("unset_service", &["name"], true, true, false),
    op("bind_service", &["seat", "service", "args", "stop_on_down"], true, false, false),
    op("unbind_service", &["seat", "service"], true, true, false),
    op("set_env", &["knob", "value", "path"], true, false, false),
    op("unset_env", &["knob", "path"], true, true, false),
    op("set_source_signers", &["source", "signers"], true, false, false),
    op("unset_source_signer", &["source"], true, true, false),
    op("set_credential_store", &["harness", "store", "profile"], true, false, false),
    op("unset_credential_store", &["harness", "profile"], true, true, false),
    op("set_runtime", &["harness", "enabled", "binary", "credential_store", "notes"], true, false, false),
    op("enable_runtime", &["harness"], true, false, false),
    op("disable_runtime", &["harness"], true, false, false),
    op("unset_runtime", &["harness"], true, true, false),
    op("set_provider", &["role", "entry", "executable", "args", "timeout_seconds", "env", "enabled"], true, false, false),
    op("unset_provider", &["role"], true, true, false),
    op("set_attachment", &["slot", "entry", "executable", "args", "allowed_env_keys", "ingress_args", "timeout_seconds", "enabled"], true, false, false),
    op("unset_attachment", &["slot"], true, true, false),
    op("set_top", &["key", "value"], true, false, false),
    op("unset_top", &["key"], true, true, false),
    op("set_startup_verification", &["level"], true, false, false),
    op("use_profile", &["profile"], true, false, false),
    op("add_runtime_model", &["harness", "id", "tiers", "efforts", "reasoning", "recommended", "context_window", "vendor", "notes"], true, false, true),
    op("remove_runtime_model", &["harness", "id", "vendor"], true, true, true),
];
pub fn is_mutation_op(name: &str) -> Result<bool> { Ok(operation(name)?.mutation) }
fn take_common_flag<'a>(flag: &str, inline: Option<&'a str>, it: &mut impl Iterator<Item = &'a str>, options: &mut ApiOptions) -> Result<bool> {
    match flag {
        "--json" if inline.is_none() => options.format = OutputFormat::Json,
        "--dry-run" if inline.is_none() => options.dry_run = true,
        "--confirm" if inline.is_none() => options.confirm = true,
        "--format" => options.format = match inline.or_else(|| it.next()).ok_or(WireError::InvalidKnobValue)? {
            "json" => OutputFormat::Json, "compact" => OutputFormat::Compact, _ => return Err(WireError::InvalidKnobValue.into()),
        },
        _ => return Ok(false),
    }
    Ok(true)
}
/// Consume values in order, including descriptions that happen to spell switches.
pub fn preset_query(action: &str, tail: &[String], options: &mut ApiOptions, seen: &mut std::collections::BTreeSet<String>) -> Result<(Query, bool)> {
    let op = match action { "list" => "presets", "get" => "get_preset", "set" => "set_preset", "unset" => "unset_preset", _ => return Err(WireError::InvalidKnobValue.into()) };
    let (mut input, mut name, mut description, mut seats) = (tail.iter().map(String::as_str), None, None, Vec::new());
    while let Some(arg) = input.next() {
        let (flag, inline) = arg.split_once('=').map_or((arg, None), |(f, v)| (f, Some(v)));
        let key = if flag == "--json" { "--format" } else { flag };
        if key.starts_with("--") && key != "--seat" && !seen.insert(key.into()) { return Err(WireError::DuplicateArgument.into()); }
        if take_common_flag(flag, inline, &mut input, options)? { continue; }
        let mut value = || inline.or_else(|| input.next()).ok_or(WireError::InvalidKnobValue);
        match flag {
            "--description" if action == "set" => description = Some(value()?.to_owned()),
            "--seats" if action == "set" => { if !seats.is_empty() { return Err(WireError::DuplicateArgument.into()); } seats.extend(value()?.split(',').map(str::to_owned)); }
            "--seat" if action == "set" => { if seen.contains("--seats") { return Err(WireError::DuplicateArgument.into()); } seats.push(value()?.to_owned()); }
            _ if arg.starts_with("--") => return Err(WireError::UnknownField.into()),
            _ if action != "list" && name.is_none() => name = Some(PresetName::parse(arg)?),
            _ => return Err(WireError::InvalidKnobValue.into()),
        }
    }
    let mut args = Vec::new();
    let mut add = |key: &str, value| args.push(agentquery::Argument { key: Some(key.into()), value });
    if action != "list" { add("name", json!(name.ok_or(WireError::InvalidKnobValue)?)); }
    if action == "set" {
        let entry = PresetEntry { seats, description };
        entry.validate()?;
        add("seats", json!(entry.seats));
        if let Some(d) = entry.description { add("description", Value::String(d)); }
    }
    Ok((Query { statements: vec![Statement { operation: op.into(), args, fields: vec![] }] }, is_mutation_op(op)?))
}
pub const SERVICE_HELP: &str = "Usage:\n  curator service <list|get NAME|set NAME --executable PATH --start-arg A --stop-arg B --status-arg C [--allow-extra-args[=true|false]] [--enabled BOOL] [--start-timeout N] [--stop-timeout N] [--status-timeout N]|unset NAME --confirm|bind SEAT SVC [--arg T...] [--no-stop-on-down|--stop-on-down BOOL]|unbind SEAT [SVC] --confirm> [--dry-run] [--json]\n  curator service <start NAME [ARGS...]|stop NAME|status NAME [ARGS...]> [--json]  (does not accept --dry-run)\nManage host-owned services and per-seat service bindings (`SPEC-030`). Exclusive stop_on_down=true services bind to at most one seat; shared services use --no-stop-on-down and explicit `curator service stop NAME`.";
pub fn is_service_help(args: &[String]) -> bool {
    let Some(("service", tail_all)) = args.split_first().map(|(h, t)| (h.as_str(), t)) else { return false; };
    let Some((first, rest)) = tail_all.split_first() else { return false; };
    if matches!(first.as_str(), "--help" | "-h" | "help") { return true; }
    let (action, tail) = if first.starts_with('-') { ("list", tail_all) } else { (first.as_str(), rest) };
    let vf: &[&str] = match action {
        "set" => &["--executable", "--start-arg", "--stop-arg", "--status-arg", "--start-timeout", "--stop-timeout", "--status-timeout", "--enabled", "--format"],
        "bind" => &["--arg", "--stop-on-down", "--format"], _ => &["--format"],
    };
    let mut it = tail.iter();
    while let Some(t) = it.next() {
        if t == "--" { return false; }
        if matches!(t.as_str(), "--help" | "-h") { return true; }
        if !t.contains('=') && vf.contains(&t.as_str()) { let _ = it.next(); }
    }
    false
}
pub fn service_query(action: &str, tail: &[String], options: &mut ApiOptions, seen: &mut std::collections::BTreeSet<String>) -> Result<(Query, bool)> {
    let op = match action {
        "list" => "services", "get" => "get_service", "set" => "set_service", "unset" => "unset_service",
        "bind" => "bind_service", "unbind" => "unbind_service", _ => return Err(WireError::InvalidKnobValue.into()),
    };
    let (mut it, mut pos, mut map, mut lists, mut extra) = (tail.iter().map(String::as_str), Vec::new(), BTreeMap::<&str, Value>::new(), BTreeMap::<&str, Vec<String>>::new(), Vec::<String>::new());
    let parse_b = |s: &str| match s { "true" => Ok(true), "false" => Ok(false), _ => Err(WireError::InvalidKnobValue) };
    let parse_i = |s: &str| s.parse::<i64>().map_err(|_| WireError::InvalidKnobValue);
    while let Some(arg) = it.next() {
        let (flag, inline) = arg.split_once('=').map_or((arg, None), |(f, v)| (f, Some(v)));
        let key = match flag { "--json" => "--format", "--no-stop-on-down" => "--stop-on-down", _ => flag };
        if key.starts_with("--") && !matches!(flag, "--start-arg" | "--stop-arg" | "--status-arg" | "--arg") && !seen.insert(key.into()) { return Err(WireError::DuplicateArgument.into()); }
        if take_common_flag(flag, inline, &mut it, options)? { continue; }
        let mut val = || inline.or_else(|| it.next()).ok_or(WireError::InvalidKnobValue);
        match flag {
            "--executable" if action == "set" => { map.insert("executable", json!(val()?)); }
            "--start-arg" if action == "set" => lists.entry("start_args").or_default().push(val()?.into()),
            "--stop-arg" if action == "set" => lists.entry("stop_args").or_default().push(val()?.into()),
            "--status-arg" if action == "set" => lists.entry("status_args").or_default().push(val()?.into()),
            "--start-timeout" if action == "set" => { map.insert("start_timeout_seconds", json!(parse_i(val()?)?)); }
            "--stop-timeout" if action == "set" => { map.insert("stop_timeout_seconds", json!(parse_i(val()?)?)); }
            "--status-timeout" if action == "set" => { map.insert("status_timeout_seconds", json!(parse_i(val()?)?)); }
            "--enabled" if action == "set" => { map.insert("enabled", json!(parse_b(val()?)?)); }
            "--allow-extra-args" if action == "set" => { map.insert("allow_extra_args", json!(inline.map_or(Ok(true), parse_b)?)); }
            "--arg" if action == "bind" => extra.push(val()?.into()),
            "--stop-on-down" if action == "bind" => { map.insert("stop_on_down", json!(parse_b(val()?)?)); }
            "--no-stop-on-down" if action == "bind" && inline.is_none() => { map.insert("stop_on_down", json!(false)); }
            _ if arg.starts_with("--") => return Err(WireError::UnknownField.into()),
            _ => pos.push(arg.to_owned()),
        }
    }
    let mut args = Vec::new();
    let mut add = |k: &str, v: Value| args.push(agentquery::Argument { key: Some(k.into()), value: v });
    match (action, pos.as_slice()) {
        ("list", []) => {}
        ("get" | "unset" | "set", [name]) => { add("name", json!(ServiceName::parse(name)?)); for (k, v) in map { add(k, v); } for (k, v) in lists { add(k, json!(v)); } }
        ("bind", [seat, svc]) => {
            add("seat", json!(SeatName::parse(seat)?)); add("service", json!(ServiceName::parse(svc)?));
            if !extra.is_empty() { add("args", json!(extra)); }
            if let Some(v) = map.remove("stop_on_down") { add("stop_on_down", v); }
        }
        ("unbind", [seat, rest @ ..]) if rest.len() <= 1 => { add("seat", json!(SeatName::parse(seat)?)); if let Some(s) = rest.first() { add("service", json!(ServiceName::parse(s)?)); } }
        _ => return Err(WireError::InvalidKnobValue.into()),
    }
    Ok((Query { statements: vec![Statement { operation: op.into(), args, fields: vec![] }] }, is_mutation_op(op)?))
}
type Arguments = BTreeMap<String, Value>;
fn operation(name: &str) -> Result<&'static OpSpec> {
    OPS.iter().find(|o| o.name == name).ok_or_else(|| WireError::UnknownKnob.into())
}
fn required<'a>(args: &'a Arguments, name: &str) -> Result<&'a Value> {
    args.get(name).ok_or_else(|| WireError::InvalidKnobValue.into())
}
fn string<'a>(args: &'a Arguments, name: &str) -> Result<&'a str> {
    required(args, name)?.as_str().ok_or_else(|| WireError::InvalidKnobValue.into())
}
fn optional_string(args: &Arguments, name: &str) -> Result<Option<String>> {
    args.get(name).map(|v| {
        v.as_str().map(str::to_owned).ok_or_else(|| WireError::InvalidKnobValue.into())
    }).transpose()
}
fn optional_bool(args: &Arguments, name: &str) -> Result<Option<bool>> {
    args.get(name).map(|v| {
        v.as_bool().ok_or_else(|| WireError::InvalidKnobValue.into())
    }).transpose()
}
fn address(args: &Arguments) -> Result<Option<KnobAddress>> {
    match (args.get("knob"), args.get("path")) {
        (Some(_), Some(_)) => Err(WireError::DuplicateArgument.into()),
        (Some(v), None) => Ok(Some(parse_knob_string(v.as_str().ok_or(WireError::InvalidKnobValue)?)?)),
        (None, Some(v)) => {
            let path: Vec<String> =
                serde_json::from_value(v.clone()).map_err(|_| WireError::InvalidKnobValue)?;
            Ok(Some(parse_knob_path(&path)?))
        }
        (None, None) => Ok(None),
    }
}
fn must_address(args: &Arguments) -> Result<KnobAddress> {
    address(args)?.ok_or_else(|| WireError::InvalidKnobValue.into())
}
fn normalize(statement: &Statement) -> Result<Arguments> {
    let op = operation(&statement.operation)?;
    let args = statement.normalize_arguments(op.args, &["enabled", "confirm", "dry_run"])?;
    if args.keys().any(|k| {
        !op.args.contains(&k.as_str())
            && !(op.mutation && ["confirm", "dry_run"].contains(&k.as_str()))
    }) {
        return Err(WireError::UnknownField.into());
    }
    Ok(args)
}
fn mutation(name: &str, args: &Arguments) -> Result<ConfigOp> {
    let harness = || -> Result<Harness> { Ok(Harness::parse(string(args, "harness")?)?) };
    let profile = || -> Result<ProfileSel> {
        Ok(ProfileSel::parse(optional_string(args, "profile")?.as_deref().unwrap_or("*"))?)
    };
    let source = || -> Result<SourceId> { Ok(SourceId::parse(string(args, "source")?)?) };
    Ok(match name {
        "set_env" => {
            let a = must_address(args)?;
            let v = parse_knob_value(&a, required(args, "value")?.clone())?;
            ConfigOp::SetEnv(a, v)
        }
        "unset_env" => ConfigOp::UnsetEnv(must_address(args)?),
        "set_source_signers" => {
            ConfigOp::SetSourceSigners(source()?, required(args, "signers")?.clone())
        }
        "unset_source_signer" => ConfigOp::UnsetSourceSigner(source()?),
        "set_credential_store" => {
            ConfigOp::SetCredentialStore(profile()?, harness()?, string(args, "store")?.into())
        }
        "unset_credential_store" => ConfigOp::UnsetCredentialStore(profile()?, harness()?),
        "set_runtime" | "enable_runtime" | "disable_runtime" => ConfigOp::SetRuntime {
            harness: harness()?,
            enabled: match name {
                "enable_runtime" => Some(true),
                "disable_runtime" => Some(false),
                _ => optional_bool(args, "enabled")?,
            },
            binary: optional_string(args, "binary")?,
            credential_store: optional_string(args, "credential_store")?,
            notes: optional_string(args, "notes")?,
        },
        "unset_runtime" => ConfigOp::UnsetRuntime(harness()?),
        "add_runtime_model" | "remove_runtime_model" => {
            if args.contains_key("reasoning") && args.contains_key("efforts") { return Err(WireError::DuplicateArgument.into()); }
            let list = |k: &str| args.get(k).cloned().map(serde_json::from_value::<Vec<String>>).transpose();
            ConfigOp::Model(crate::config_store::ModelEdit {
                harness: harness()?, id: string(args, "id")?.into(), remove: name == "remove_runtime_model",
                vendor: optional_string(args, "vendor")?, recommended: optional_string(args, "recommended")?,
                tiers: list("tiers")?, notes: optional_string(args, "notes")?,
                reasoning: list("efforts")?.or(list("reasoning")?).unwrap_or_default(),
                window: args.get("context_window").map(|v| v.as_u64().filter(|n| *n > 0).ok_or(WireError::InvalidKnobValue)).transpose()?,
            })
        }
        "set_preset" => ConfigOp::SetPreset(PresetName::parse(string(args, "name")?)?,
            PresetEntry::parse(json!({"seats":required(args, "seats")?, "description":args.get("description")}))?),
        "unset_preset" => ConfigOp::UnsetPreset(PresetName::parse(string(args, "name")?)?),
        "set_provider" => {
            let role = provider_role(string(args, "role")?)?;
            let value = if let Some(entry) = args.get("entry") {
                if args.keys().any(|k| !["role", "entry", "confirm", "dry_run"].contains(&k.as_str())) {
                    return Err(WireError::DuplicateArgument.into());
                }
                entry.clone()
            } else {
                Value::Object(
                    args.iter().filter(|(k, _)| !["role", "confirm", "dry_run"].contains(&k.as_str()))
                        .map(|(k, v)| (k.clone(), v.clone())).collect(),
                )
            };
            let entry: ProviderEntry = serde_json::from_value(value)?;
            entry.validate()?;
            ConfigOp::SetProvider(role, entry)
        }
        "unset_provider" => ConfigOp::UnsetProvider(provider_role(string(args, "role")?)?),
        "set_attachment" => {
            let slot = string(args, "slot")?;
            AttachmentSlot::parse(slot)?;
            let (patch, replace) = if let Some(entry) = args.get("entry") {
                if args.keys().any(|k| !["slot", "entry", "confirm", "dry_run"].contains(&k.as_str())) {
                    return Err(WireError::DuplicateArgument.into());
                }
                (entry.clone(), true)
            } else {
                let fields: serde_json::Map<String, Value> = args.iter()
                    .filter(|(k, _)| !["slot", "confirm", "dry_run"].contains(&k.as_str()))
                    .map(|(k, v)| (k.clone(), v.clone())).collect();
                if fields.is_empty() {
                    return Err(WireError::InvalidKnobValue.into());
                }
                (Value::Object(fields), false)
            };
            ConfigOp::SetAttachment {
                slot: slot.into(),
                patch,
                replace,
            }
        }
        "unset_attachment" => {
            let slot = string(args, "slot")?;
            AttachmentSlot::parse(slot)?;
            ConfigOp::UnsetAttachment(slot.into())
        }
        "set_service" => {
            let name = ServiceName::parse(string(args, "name")?)?;
            let (patch, replace) = if let Some(entry) = args.get("entry") {
                if args.keys().any(|k| !["name", "entry", "confirm", "dry_run"].contains(&k.as_str())) { return Err(WireError::DuplicateArgument.into()); }
                (entry.clone(), true)
            } else {
                let fields: serde_json::Map<String, Value> = args.iter().filter(|(k, _)| !["name", "confirm", "dry_run"].contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
                if fields.is_empty() { return Err(WireError::InvalidKnobValue.into()); }
                (Value::Object(fields), false)
            };
            ConfigOp::SetService { name, patch, replace }
        }
        "unset_service" => ConfigOp::UnsetService(ServiceName::parse(string(args, "name")?)?),
        "bind_service" => {
            let (seat, svc) = (SeatName::parse(string(args, "seat")?)?, ServiceName::parse(string(args, "service")?)?);
            let extra: Vec<String> = args.get("args").cloned().map(serde_json::from_value).transpose()?.unwrap_or_default();
            validate_service_extra_tokens(&extra)?;
            ConfigOp::BindService { seat, binding: SeatServiceBinding { name: svc, args: extra, stop_on_down: optional_bool(args, "stop_on_down")?.unwrap_or(true) } }
        }
        "unbind_service" => ConfigOp::UnbindService { seat: SeatName::parse(string(args, "seat")?)?, service: optional_string(args, "service")?.map(|s| ServiceName::parse(&s)).transpose()? },
        "set_top" => ConfigOp::SetTop(string(args, "key")?.into(), required(args, "value")?.clone()),
        "unset_top" => ConfigOp::UnsetTop(string(args, "key")?.into()),
        "set_startup_verification" => ConfigOp::SetStartupVerification(
            required(args, "level")?.as_u64().and_then(|n| u8::try_from(n).ok())
                .ok_or(WireError::InvalidKnobValue)?,
        ),
        "use_profile" => ConfigOp::UseProfile(string(args, "profile")?.into()),
        _ => return Err(WireError::UnknownKnob.into()),
    })
}
impl AgentApi {
    pub fn new(store: ConfigStore) -> Self {
        Self { store }
    }
    pub fn schema(&self) -> Value {
        let ops: Vec<Value> = OPS.iter().map(|op| json!({"name":op.name,"arguments":op.args,"mutation":op.mutation,"destructive":op.destructive,"catalog_mutation":op.catalog_mutation,"idempotent":true})).collect();
        json!({"schema":"curator-agentapi/v1","batch_atomic":true,"batch_behavior":"All statements validate in order against a chained candidate; catalog changes publish in verified order. Retry catalog_commit_incomplete with the same command.","operations":ops,"top_level":TOP_KEYS,"formats":["compact","json"],"knob_address_forms":["knob string","path array"],"dry_run":"Full validation; no durable writes"})
    }
    pub fn guide(&self) -> Result<Value> {
        let mut harnesses = Vec::with_capacity(crate::homes::CATALOG.len());
        for index in 0..u32::try_from(crate::homes::CATALOG.len()).unwrap_or(5) {
            harnesses.push(harness_from_index(index)?.canonical());
        }
        Ok(
            json!({"schema":"curator-configurator-guide/v1","host":{"os":std::env::consts::OS,"arch":std::env::consts::ARCH},"config":self.store.show_status()?,"vocabularies":{"harnesses":harnesses,"credential_stores":["native","file","keychain"],"postures":["permissive","hardened"],"isolation":["shared","isolated"],"schemas":[1,2,3,5,7,11,12],"startup_verification":[0,1,2,3]},"api":self.schema(),"examples":["q 'presets()'","m 'set_preset(name=\"alpha\",seats=[\"seat-a\",\"seat-b\"])' --dry-run","m 'set_env(path=[\"isolation\",\"*\",\"codex\"], value=\"isolated\")' --dry-run","q 'env_configured(knob=\"source_signers.github.com/example-org/repo\")'","m 'unset_source_signer(source=\"github.com/example-org/repo\")' --confirm"]}),
        )
    }
    pub fn query(&self, dsl: &str, options: ApiOptions) -> Result<Value> {
        self.execute(dsl, false, options)
    }
    pub fn mutate(&self, dsl: &str, options: ApiOptions) -> Result<Value> {
        self.execute(dsl, true, options)
    }
    pub fn execute(&self, dsl: &str, mutations: bool, options: ApiOptions) -> Result<Value> {
        self.execute_query(&agentquery::parse(dsl)?, mutations, options)
    }
    pub fn execute_query(&self, query: &Query, mutations: bool, options: ApiOptions) -> Result<Value> {
        Ok(self.execute_rendered(query, mutations, options)?.0)
    }
    pub fn execute_rendered(&self, query: &Query, mutations: bool, options: ApiOptions) -> Result<(Value, String)> {
        let query = agentquery::parse(&agentquery::render(query)?)?;
        let (mut edits, mut reads) = (Vec::new(), Vec::new());
        for stmt in &query.statements {
            let op = operation(&stmt.operation)?;
            if op.mutation != mutations { return Err(WireError::UnknownKnob.into()); }
            let args = normalize(stmt)?;
            if !mutations { reads.push(project(self.read(op.name, &args)?, &stmt.fields)?); continue; }
            let dry = options.dry_run || optional_bool(&args, "dry_run")?.unwrap_or(false);
            let confirm = options.confirm || optional_bool(&args, "confirm")?.unwrap_or(false);
            if op.destructive && !confirm { return Err(ShellError::ConfirmationRequired); }
            if stmt.fields.iter().any(|f| !matches!(f.as_str(), "ok" | "dry_run" | "config" | "path")
                && !(op.catalog_mutation && dry && f == "catalog_toml")) { return Err(WireError::UnknownField.into()); }
            edits.push((mutation(op.name, &args)?, dry, confirm));
        }
        let finish = |mut results: Vec<Value>| -> Result<_> {
            let value = if results.len() == 1 { results.pop().ok_or(WireError::QuerySyntax)? } else { Value::Array(results) };
            let rendered = agentquery::render_output_fields(&value, options.format, &[])?;
            Ok((value, rendered))
        };
        if !mutations { return finish(reads); }
        if edits.iter().any(|(e, ..)| matches!(e, ConfigOp::Model(_))) && edits.iter().any(|(e, ..)| e.changes_provider()) {
            return Err(WireError::InvalidKnobValue.into());
        }
        self.store.apply_edits(&edits, |outcomes, catalog| {
            let mut results = Vec::new();
            for ((stmt, (op, dry, _)), outcome) in query.statements.iter().zip(&edits).zip(outcomes) {
                let mut value = json!({"ok":true,"dry_run":dry,"config":redact(outcome.effective.raw().clone()),"path":path_text(&outcome.source_path)?});
                let fields = &stmt.fields;
                let obj = value.as_object_mut().ok_or(WireError::UnknownField)?;
                if *dry && matches!(op, ConfigOp::Model(_)) {
                    obj.insert("catalog_toml".into(), json!(catalog.unwrap_or_default()));
                }
                if !fields.is_empty() { obj.retain(|key, _| fields.contains(key)); }
                results.push(value);
            }
            finish(results)
        })
    }
    pub fn render(&self, value: &Value, format: OutputFormat) -> Result<String> {
        Ok(agentquery::render_output(value, format)?)
    }
    fn read(&self, name: &str, args: &Arguments) -> Result<Value> {
        match name {
            "guide" => {
                optional_string(args, "topic")?;
                self.guide()
            }
            "schema" => Ok(self.schema()),
            "status" => self.store.show_status(),
            "env" | "env_effective" => self.store.show_env_effective(address(args)?.as_ref()),
            "env_configured" => self.store.show_env_configured(address(args)?.as_ref()),
            "source_signers" | "get_source_signers" => {
                let source = optional_string(args, "source")?.map(|s| SourceId::parse(&s)).transpose()?;
                if name == "get_source_signers" && source.is_none() {
                    return Err(WireError::InvalidKnobValue.into());
                }
                self.store.show_source_signers(source)
            }
            "runtimes" => self.store.show_runtimes(),
            "presets" => self.store.show_presets(),
            "get_preset" => self.store.show_preset(&PresetName::parse(string(args, "name")?)?),
            "providers" => self.store.show_providers(),
            "attachments" => self.store.show_attachments(),
            "services" => self.store.show_services(),
            "get_service" => self.store.show_service(&ServiceName::parse(string(args, "name")?)?),
            "seat_services" | "get_seat_services" => self.store.show_seat_services(optional_string(args, "seat")?.map(|s| SeatName::parse(&s)).transpose()?.as_ref()),
            "config" => Ok(redact(self.store.load_effective()?.effective().raw().clone())),
            _ => Err(WireError::UnknownKnob.into()),
        }
    }
}
fn project(value: Value, fields: &[String]) -> Result<Value> {
    if fields.is_empty() {
        return Ok(value);
    }
    let object = value.as_object().ok_or(WireError::UnknownField)?;
    let mut out = serde_json::Map::new();
    for field in fields {
        out.insert(field.clone(), object.get(field).cloned().ok_or(WireError::UnknownField)?);
    }
    Ok(Value::Object(out))
}
pub fn error_value(error: &ShellError) -> Value {
    let verdict = match error.verdict_kind() {
        VerdictKind::Admit => "Admit",
        VerdictKind::Refuse => "Refuse",
        VerdictKind::Close => "Close",
    };
    let mut err = serde_json::Map::from_iter([
        ("code".into(), json!(error.code())),
        ("stable_code".into(), json!(error.stable_code())),
        ("verdict".into(), json!(verdict)),
    ]);
    if let Some(detail) = error.detail() {
        err.insert("detail".into(), json!(detail));
    }
    json!({"ok":false,"error":Value::Object(err)})
}
