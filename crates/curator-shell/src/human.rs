//! Structured, terminal-safe human (non-`--json`) output renderers shared across CLIs.
#![forbid(unsafe_code)]
use curator_wire::{agentquery::{Query, Statement}, sanitize_display};
use serde_json::Value;

fn cell(s: &str) -> String { sanitize_display(s) }
fn opt_cell(value: Option<&str>) -> String {
    value.filter(|s| !s.is_empty()).map(cell).unwrap_or_else(|| "-".into())
}
fn str_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}
fn arg_value<'a>(stmt: &'a Statement, key: &str) -> Option<&'a Value> {
    stmt.args.iter().find(|a| a.key.as_deref() == Some(key)).map(|a| &a.value)
}
fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (width, item) in widths.iter_mut().zip(row) {
            *width = (*width).max(item.chars().count());
        }
    }
    let last = headers.len().saturating_sub(1);
    let mut lines = Vec::with_capacity(rows.len() + 1);
    let render_row = |cols: &[String]| -> String {
        let mut line = String::new();
        for (idx, (col, &width)) in cols.iter().zip(&widths).enumerate() {
            if idx > 0 { line.push_str("  "); }
            line.push_str(col);
            if idx < last {
                for _ in col.chars().count()..width { line.push(' '); }
            }
        }
        line
    };
    lines.push(render_row(&headers.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>()));
    for row in rows { lines.push(render_row(row)); }
    lines.join("\n")
}
pub fn format_seat_list(value: &Value) -> String {
    let mut out = Vec::new();
    if let Some(preset) = str_field(value, "preset") {
        out.push(format!("Preset: {}", cell(preset)));
    }
    let rows: Vec<Vec<String>> = value.get("seats").and_then(Value::as_array)
        .map(|items| items.iter().map(|row| vec![
            opt_cell(str_field(row, "seat")),
            opt_cell(str_field(row, "environment")),
            opt_cell(str_field(row, "harness")),
            opt_cell(str_field(row, "mode")),
            opt_cell(str_field(row, "cwd")),
        ]).collect())
        .unwrap_or_default();
    if rows.is_empty() {
        out.push("(none)".into());
    } else {
        out.push(table(&["SEAT", "ENV", "HARNESS", "MODE", "CWD"], &rows));
    }
    if let Some(missing) = value.get("missing_seats").and_then(Value::as_array) {
        let names: Vec<String> = missing.iter().filter_map(Value::as_str).map(cell).collect();
        if !names.is_empty() {
            out.push(format!("Missing seats: {}", names.join(", ")));
        }
    }
    out.join("\n")
}
pub fn format_preset(query: &Query, value: &Value) -> String {
    let Some(stmt) = query.statements.first() else { return "(none)".into(); };
    match stmt.operation.as_str() {
        "presets" => {
            let Some(map) = value.as_object() else { return "(none)".into(); };
            if map.is_empty() { return "(none)".into(); }
            let rows: Vec<Vec<String>> = map.iter().map(|(name, entry)| {
                let count = entry.get("seats").and_then(Value::as_array).map_or(0, Vec::len);
                vec![cell(name), count.to_string(), opt_cell(str_field(entry, "description"))]
            }).collect();
            table(&["PRESET", "SEATS", "DESCRIPTION"], &rows)
        }
        "get_preset" => {
            let name = opt_cell(arg_value(stmt, "name").and_then(Value::as_str));
            let seats: Vec<String> = value.get("seats").and_then(Value::as_array)
                .map(|items| items.iter().filter_map(Value::as_str).map(cell).collect())
                .unwrap_or_default();
            let mut lines = vec![format!("Preset: {name}")];
            if let Some(desc) = str_field(value, "description").filter(|s| !s.is_empty()) {
                lines.push(format!("Description: {}", cell(desc)));
            }
            lines.push(format!("Seats ({}):", seats.len()));
            for (idx, seat) in seats.iter().enumerate() {
                lines.push(format!("  {}. {seat}", idx + 1));
            }
            lines.join("\n")
        }
        "set_preset" => {
            let name = opt_cell(arg_value(stmt, "name").and_then(Value::as_str));
            let count = arg_value(stmt, "seats").and_then(Value::as_array).map_or(0, Vec::len);
            let noun = if count == 1 { "seat" } else { "seats" };
            let dry = value.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
            let path = opt_cell(str_field(value, "path"));
            let mut lines = vec![if dry {
                format!("Would set preset {name} ({count} {noun}) in {path} (dry-run)")
            } else {
                format!("Preset {name} set ({count} {noun}) in {path}")
            }];
            if let Some(desc) = arg_value(stmt, "description").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                lines.push(format!("Description: {}", cell(desc)));
            }
            lines.join("\n")
        }
        "unset_preset" => {
            let name = opt_cell(arg_value(stmt, "name").and_then(Value::as_str));
            let dry = value.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
            let path = opt_cell(str_field(value, "path"));
            if dry {
                format!("Would remove preset {name} from {path} (dry-run)")
            } else {
                format!("Preset {name} removed from {path}")
            }
        }
        _ => "(none)".into(),
    }
}
pub fn format_up(value: &Value) -> String {
    if let Some(seat) = str_field(value, "attached") {
        let code = value.get("exit_code").and_then(Value::as_u64).unwrap_or(0);
        return format!("Detached from {} (exit {code})", cell(seat));
    }
    let seats = value.get("seats").and_then(Value::as_array);
    let count = seats.map_or(0, Vec::len);
    let noun = if count == 1 { "seat" } else { "seats" };
    let dry = value.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
    let mut out = Vec::new();
    if let Some(preset) = str_field(value, "preset") {
        let suffix = if dry { ", dry-run" } else { "" };
        out.push(format!("Preset: {} ({count} {noun}{suffix})", cell(preset)));
    } else if dry {
        out.push(format!("Up ({count} {noun}, dry-run)"));
    }
    let rows: Vec<Vec<String>> = seats.map(|items| items.iter().map(|row| {
        let status_tag = str_field(row, "status");
        let action_tag = str_field(row, "action");
        let failed = row.get("ok") == Some(&Value::Bool(false))
            || status_tag == Some("error") || action_tag == Some("error");
        let status = if failed { "error" } else { "ok" }.into();
        let action = opt_cell(action_tag.or(status_tag));
        let detail = if failed {
            let code = str_field(row, "code").or_else(|| str_field(row, "error"));
            let msg = str_field(row, "message").filter(|s| !s.is_empty());
            match (code, msg) {
                (Some(c), Some(m)) if m != c => format!("{}: {}", cell(c), cell(m)),
                (Some(c), _) => cell(c),
                (None, Some(m)) => cell(m),
                (None, None) => "-".into(),
            }
        } else if row.get("quarantine_skipped").is_some() {
            "quarantine skipped".into()
        } else if let Some(pid) = row.get("pid").and_then(Value::as_u64) {
            format!("pid {pid}")
        } else {
            "-".into()
        };
        vec![opt_cell(str_field(row, "seat")), opt_cell(str_field(row, "mode")), status, action, detail]
    }).collect()).unwrap_or_default();
    if rows.is_empty() {
        if let Some(err) = str_field(value, "message").or_else(|| str_field(value, "error")) { out.push(format!("error: {}", cell(err))); }
        else { out.push("(none)".into()); }
    } else {
        out.push(table(&["SEAT", "MODE", "STATUS", "ACTION", "DETAIL"], &rows));
    }
    if let Some(svcs) = value.get("services").and_then(Value::as_array).filter(|a| !a.is_empty()) {
        let srows: Vec<Vec<String>> = svcs.iter().map(|s| {
            let ok = if s.get("ok") == Some(&Value::Bool(false)) { "error" } else { "ok" }.into();
            let detail = str_field(s, "error").or_else(|| str_field(s, "code")).or_else(|| str_field(s, "hint")).map(cell).unwrap_or_else(|| "-".into());
            vec![opt_cell(str_field(s, "name")), ok, opt_cell(str_field(s, "action")), detail]
        }).collect();
        out.push(table(&["SERVICE", "STATUS", "ACTION", "DETAIL"], &srows));
    }
    if value.get("truncated") == Some(&Value::Bool(true)) { out.push("(output compacted)".into()); }
    out.join("\n")
}
pub fn format_down(value: &Value) -> String {
    let mut clone = value.clone();
    if let Some(obj) = clone.as_object_mut() && obj.get("dry_run") == Some(&Value::Bool(true)) {
        obj.remove("dry_run");
        return format!("Down (dry-run)\n{}", format_up(&clone));
    }
    format_up(value)
}
pub fn format_profile_list(value: &Value) -> String {
    let names: Vec<String> = value.as_array()
        .map(|items| items.iter().filter_map(Value::as_str).map(cell).collect())
        .unwrap_or_default();
    if names.is_empty() { "(none)".into() } else { names.join("\n") }
}
