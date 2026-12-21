//! Child-process environment probes. `std::env::set_var` is `unsafe` in edition
//! 2024 and this crate forbids `unsafe`, so an environment override can only be
//! exercised by spawning a child with that environment.
use crate::{
    outcome::{Outcome, outcome},
    shell_cases::store_at,
};
use curator_core::ProviderRole;
use curator_shell::providers::ProviderRunner;
use serde_json::{Value, json};
use std::path::Path;

/// Runs one probe and returns the JSON line to print.
pub fn run(mode: &str, root: &Path) -> Result<Value, String> {
    let store = store_at(root);
    let observed: Outcome = match mode {
        "system_config" => outcome(&store.load_effective()),
        "provider_override" => {
            outcome(&ProviderRunner::new(store).resolve(ProviderRole::RuntimeProvider, None))
        }
        "session_host" => {
            outcome(&ProviderRunner::new(store).invoke_role(ProviderRole::SessionHost, &[], &[]))
        }
        other => return Err(format!("unknown probe mode {other:?}")),
    };
    Ok(json!({"verdict": observed.verdict, "code": observed.code}))
}

/// Entry point used by the binary: prints one JSON line and returns the exit code.
pub fn main(mode: &str, root: &Path) -> i32 {
    match run(mode, root) {
        Ok(line) => {
            println!("{line}");
            0
        }
        Err(why) => {
            eprintln!("{why}");
            2
        }
    }
}

/// Parses the one-line probe answer.
pub fn parse_line(text: &str) -> Result<Outcome, String> {
    let value: Value =
        serde_json::from_str(text.trim()).map_err(|e| format!("probe output: {e}"))?;
    let verdict = match value.get("verdict").and_then(Value::as_str) {
        Some("Admit") => "Admit",
        Some("Refuse") => "Refuse",
        Some("Close") => "Close",
        other => return Err(format!("probe verdict {other:?}")),
    };
    let code = value.get("code").and_then(Value::as_str).map(str::to_owned);
    Ok(Outcome { verdict, code })
}
