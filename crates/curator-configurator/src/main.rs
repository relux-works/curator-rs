//! Thin CLI adapter: all policy, parsing and transactions live in core/wire/shell.
#![forbid(unsafe_code)]
use curator_shell::{
    ShellError,
    agentapi::{AgentApi, ApiOptions, error_value, is_mutation_op},
    config_store::{ConfigPaths, ConfigStore},
};
use curator_wire::{
    WireError,
    agentquery::{self, Argument, OutputFormat, Query, Statement},
    json_ccj,
    knob::{KnobAddress, parse_knob_path, parse_knob_string, parse_knob_value},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

#[derive(Default)]
struct Flags {
    options: ApiOptions,
    seen: std::collections::BTreeSet<String>,
}
fn invalid<T>() -> Result<T, ShellError> { Err(WireError::InvalidKnobValue.into()) }
impl Flags {
    fn take(&mut self, arg: &str, input: &mut std::slice::Iter<'_, String>) -> Result<bool, ShellError> {
        let key = match arg {
            "--format" | "--json" => "--format",
            "--dry-run" | "--confirm" => arg,
            _ => return Ok(false),
        };
        if !self.seen.insert(key.into()) { return Err(WireError::DuplicateArgument.into()); }
        match arg {
            "--dry-run" => self.options.dry_run = true,
            "--confirm" => self.options.confirm = true,
            "--json" => self.options.format = OutputFormat::Json,
            _ => self.options.format = match input.next().map(String::as_str) {
                Some("json") => OutputFormat::Json,
                Some("compact") => OutputFormat::Compact,
                _ => return invalid(),
            },
        }
        Ok(true)
    }
}
fn parse_cli() -> Result<(ConfigPaths, Flags, Vec<String>), ShellError> {
    let mut home = std::env::var_os("HOME").map(PathBuf::from);
    let (mut config, mut flags, mut args) = (None, Flags::default(), Vec::new());
    let argv = std::env::args_os().skip(1).map(|a| a.into_string().map_err(|_| WireError::ConfigUnavailable))
        .collect::<Result<Vec<_>, _>>()?;
    let mut input = argv.iter();
    while let Some(arg) = input.next() {
        if flags.take(arg, &mut input)? { continue; }
        match arg.as_str() {
            "--home" | "--config" => {
                if !flags.seen.insert(arg.clone()) { return Err(WireError::DuplicateArgument.into()); }
                let path = Some(PathBuf::from(input.next().ok_or(WireError::InvalidKnobValue)?));
                if arg == "--home" { home = path; } else { config = path; }
            }
            "--" => { args.extend(input.cloned()); break; }
            _ => {
                args.push(arg.clone());
                if !matches!(args.first().map(String::as_str), Some("q" | "m" | "guide" | "schema" | "status" | "config" | "show" | "validate")) {
                    args.extend(input.cloned());
                    break;
                }
            }
        }
    }
    let home = home.ok_or(WireError::ConfigUnavailable)?;
    let raw = if home.is_absolute() { home.clone() } else { std::env::current_dir()?.join(&home) };
    let canonical = curator_shell::fs_safe::validate_home_path(&home)?;
    canonical.to_str().ok_or(WireError::ConfigUnavailable)?;
    Ok((ConfigPaths::new(canonical, config).with_raw_home(raw), flags, args))
}
fn text_args(
    flags: &mut Flags,
    input: &[String],
    positional: &[&str],
    allowed: &[&str],
) -> Result<BTreeMap<String, String>, ShellError> {
    let mut args = BTreeMap::new();
    let mut values = input.iter();
    let mut index = 0;
    while let Some(value) = values.next() {
        if flags.take(value, &mut values)? { continue; }
        let (key, value) = if let Some(key) = value.strip_prefix("--") {
            let key = key.replace('-', "_");
            if !allowed.contains(&key.as_str()) {
                return Err(WireError::UnknownField.into());
            }
            (key, values.next().ok_or(WireError::InvalidKnobValue)?.clone())
        } else {
            let key = positional.get(index).ok_or(WireError::InvalidKnobValue)?;
            index += 1;
            ((*key).to_owned(), value.clone())
        };
        if args.insert(key.to_owned(), value).is_some() {
            return Err(WireError::DuplicateArgument.into());
        }
    }
    Ok(args)
}
fn string_knob(address: &KnobAddress) -> bool {
    matches!(
        address,
        KnobAddress::SecurityPosture
            | KnobAddress::CurrentProfile
            | KnobAddress::Permissions { .. }
            | KnobAddress::Isolation { .. }
            | KnobAddress::CredentialStoreDefault { .. }
            | KnobAddress::CredentialStoreProfile { .. }
            | KnobAddress::NativeHome { .. }
    )
}
fn statement(op: &str, values: BTreeMap<String, String>) -> Result<Query, ShellError> {
    if values.contains_key("efforts") && values.contains_key("reasoning") { return Err(WireError::DuplicateArgument.into()); }
    let mut args = BTreeMap::new();
    for (key, value) in values {
        let v = match key.as_str() {
            "path" | "signers" | "entry" | "args" | "env" | "timeout_seconds" | "enabled" | "level" => json_ccj::parse(value.as_bytes())?,
            "tiers" | "efforts" | "reasoning" => {
                let words: Vec<_> = value.split(',').collect();
                if words.iter().any(|s| s.is_empty()) { return invalid(); }
                json!(words)
            }
            "context_window" if value.bytes().all(|b| b.is_ascii_digit()) =>
                Value::from(value.parse::<u64>().ok().filter(|n| *n > 0).ok_or(WireError::InvalidKnobValue)?),
            "context_window" => return invalid(),
            _ => Value::String(value),
        };
        args.insert(key, v);
    }
    if op == "set_env" {
        let address = match (args.get("knob"), args.get("path")) {
            (Some(k), None) => parse_knob_string(k.as_str().ok_or(WireError::InvalidKnobValue)?)?,
            (None, Some(p)) => parse_knob_path(
                &serde_json::from_value::<Vec<String>>(p.clone()).map_err(|_| WireError::InvalidKnobValue)?,
            )?,
            (Some(_), Some(_)) => return Err(WireError::DuplicateArgument.into()),
            _ => return invalid(),
        };
        let value = args.get("value").and_then(Value::as_str).ok_or(WireError::InvalidKnobValue)?;
        let value = if string_knob(&address) {
            Value::String(value.into())
        } else {
            json_ccj::parse(value.as_bytes())?
        };
        parse_knob_value(&address, value.clone())?;
        args.insert("value".into(), value);
    }
    if op == "set_top" {
        let key = args.get("key").and_then(Value::as_str).ok_or(WireError::InvalidKnobValue)?;
        let value = args.get("value").and_then(Value::as_str).ok_or(WireError::InvalidKnobValue)?;
        let value = if [
            "default_agents",
            "allowed_sources",
            "disable_builtin_registries",
            "audit",
            "audit_registries",
            "execution",
            "script_interpreters",
        ].contains(&key) {
            json_ccj::parse(value.as_bytes())?
        } else {
            json!(value)
        };
        args.insert("value".into(), value);
    }
    let args = args.into_iter().map(|(key, value)| Argument { key: Some(key), value }).collect();
    Ok(Query { statements: vec![Statement { operation: op.into(), args, fields: vec![] }] })
}
fn adapt(args: &[String], flags: &mut Flags) -> Result<(Query, bool), ShellError> {
    let (cmd, mut tail) = args.split_first().ok_or(WireError::QuerySyntax)?;
    if let [dsl] = tail && matches!(cmd.as_str(), "q" | "m") {
        return Ok((agentquery::parse(dsl)?, cmd == "m"));
    }
    let action = if matches!(cmd.as_str(), "env" | "source-signers" | "runtime" | "provider" | "credential-store" | "preset" | "service") {
        if let Some((a, rest)) = tail.split_first() && (!matches!(cmd.as_str(), "preset" | "service") || !a.starts_with('-')) { tail = rest; a.as_str() }
        else { match cmd.as_str() { "env" => "show", "credential-store" => "get", _ => "list" } }
    } else { "" };
    let (op, positional, allowed) = match (cmd.as_str(), action) {
        ("preset", _) => return curator_shell::preset_query(action, tail, &mut flags.options, &mut flags.seen),
        ("service", _) => return curator_shell::service_query(action, tail, &mut flags.options, &mut flags.seen),
        ("plugin", _) => return curator_shell::plugin_query(tail, &mut flags.options, &mut flags.seen),
        ("guide" | "help" | "--help" | "-h", _) | ("runtime", "guide") => ("guide", "", "topic"),
        ("schema", _) => ("schema", "", ""),
        ("status" | "validate", _) => ("status", "", ""),
        ("show" | "config", _) => ("config", "", ""),
        ("get", _) | ("env", "show" | "get") => ("env_effective", "knob", "knob path"),
        ("set", _) => ("set_top", "key value", "key value"),
        ("unset", _) => ("unset_top", "key", "key"),
        ("env", "configured") => ("env_configured", "knob", "knob path"),
        ("env", "set") => ("set_env", "knob value", "knob path value"),
        ("env", "unset") => ("unset_env", "knob", "knob path"),
        ("source-signers", "list") => ("source_signers", "", ""),
        ("source-signers", "get") => ("get_source_signers", "source", "source"),
        ("source-signers", "set") => ("set_source_signers", "source signers", "source signers"),
        ("source-signers", "unset") => ("unset_source_signer", "source", "source"),
        ("runtime", "list") => ("runtimes", "", ""),
        ("runtime", "set") => ("set_runtime", "harness", "harness enabled binary credential_store notes"),
        ("runtime", "enable") => ("enable_runtime", "harness", "harness"),
        ("runtime", "disable") => ("disable_runtime", "harness", "harness"),
        ("runtime", "unset") => ("unset_runtime", "harness", "harness"),
        ("runtime", "add-model") => ("add_runtime_model", "harness id", "harness id tiers efforts reasoning recommended context_window vendor notes"),
        ("runtime", "remove-model") => ("remove_runtime_model", "harness id", "harness id vendor"),
        ("provider", "list") => ("providers", "", ""),
        ("provider", "set") => ("set_provider", "role executable", "role executable entry args timeout_seconds env enabled"),
        ("provider", "unset") => ("unset_provider", "role", "role"),
        ("credential-store", "get") => {
            let values = text_args(flags, tail, &["harness", "profile"], &["harness", "profile"])?;
            let harness = values.get("harness").ok_or(WireError::InvalidKnobValue)?;
            let profile = values.get("profile").map(String::as_str).unwrap_or("*");
            let path = json!(["credential_store", profile, harness]).to_string();
            return Ok((statement("env_effective", BTreeMap::from([("path".into(), path)]))?, false));
        }
        ("credential-store", "set") => ("set_credential_store", "harness store profile", "harness store profile"),
        ("credential-store", "unset") => ("unset_credential_store", "harness profile", "harness profile"),
        ("startup-verification", _) => ("set_startup_verification", "level", "level"),
        (_, "") => return Err(WireError::UnknownKnob.into()),
        _ => return invalid(),
    };
    let values = text_args(flags, tail, &positional.split_whitespace().collect::<Vec<_>>(), &allowed.split_whitespace().collect::<Vec<_>>())?;
    Ok((statement(op, values)?, is_mutation_op(op)?))
}
fn run() -> anyhow::Result<()> {
    let (paths, mut flags, args) = parse_cli()?;
    if matches!(args.as_slice(), [arg] if arg == "--version" || arg == "version") {
        writeln!(io::stdout().lock(), "curator-configurator {}", env!("CARGO_PKG_VERSION"))?;
        return Ok(());
    }
    if curator_shell::is_service_help(&args) {
        writeln!(io::stdout().lock(), "{}", curator_shell::SERVICE_HELP)?;
        return Ok(());
    }
    if curator_shell::is_plugin_help(&args) {
        writeln!(io::stdout().lock(), "{}", curator_shell::PLUGIN_HELP)?;
        return Ok(());
    }
    let api = AgentApi::new(ConfigStore::new(paths));
    let output = if args.is_empty() {
        api.render(&api.guide()?, flags.options.format)?
    } else {
        let (query, mutation) = adapt(&args, &mut flags)?;
        let (value, rendered) = api.execute_rendered(&query, mutation, flags.options)?;
        if args.first().map(String::as_str) == Some("preset")
            && matches!(flags.options.format, OutputFormat::Compact)
        {
            curator_shell::human::format_preset(&query, &value)
        } else {
            rendered
        }
    };
    writeln!(io::stdout().lock(), "{output}")?;
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if error.downcast_ref::<io::Error>().is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe) {
                return ExitCode::SUCCESS;
            }
            if let Some(error) = error.downcast_ref::<ShellError>() {
                let _ = writeln!(io::stderr().lock(), "{}", error_value(error));
            } else {
                let _ = writeln!(
                    io::stderr().lock(),
                    "{}",
                    json!({"ok":false,"error":{"code":"config_unavailable","verdict":"Close"}})
                );
            }
            ExitCode::FAILURE
        }
    }
}
