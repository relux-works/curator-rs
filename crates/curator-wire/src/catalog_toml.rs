//! Model-catalog/1 edits touch only owned values, leaving operator text in place.
#![forbid(unsafe_code)]
use crate::{Result, WireError::InvalidKnobValue as Invalid, toml::{Table, tables}};
pub use crate::providers_wire::{CompiledCatalog, ModelCatalogCap};
use serde_json::{Map, Value, json};
use std::{cmp::Reverse, collections::BTreeSet};
#[derive(Debug, Clone)]
pub struct OperatorModelRow {
    pub vendor: String, pub id: String, pub has_systems: bool, pub systems: Vec<String>,
    pub aliases: Vec<String>, pub has_effort_only: bool, pub context_window: Option<u64>,
    pub effort_support: Option<String>, pub effort_accepts: Vec<String>,
    table: Option<Table>, effort_table: Option<Table>,
}
pub struct OperatorModelUpsert {
    pub vendor: String, pub id: String, pub description: String, pub systems: Vec<String>,
    pub accepts: Vec<String>, pub recommended: Option<String>, pub context_window: Option<u64>,
}
fn parse_effort(fields: &Map<String, Value>) -> Result<(Option<String>, Vec<String>)> {
    let support = fields.get("support")
        .map(|v| v.as_str().filter(|s| !s.is_empty()).map(str::to_owned).ok_or(Invalid)).transpose()?;
    let accepts = match fields.get("accepts") {
        None => Vec::new(),
        Some(v) => {
            let list: Vec<String> = serde_json::from_value(v.clone()).map_err(|_| Invalid)?;
            let mut seen = BTreeSet::new();
            if list.iter().any(|s| s.is_empty() || !seen.insert(s)) { return Err(Invalid); }
            list
        }
    };
    Ok((support, accepts))
}
pub fn parse_operator_models(text: &str) -> Result<Vec<OperatorModelRow>> {
    let mut doc = tables(text)?.into_iter();
    let Some(root) = doc.next() else { return Err(Invalid); };
    if root.fields.get("schema_version") != Some(&json!(1)) || root.fields.contains_key("vendors") {
        return Err(Invalid);
    }
    let (mut rows, mut explicit_vendors, mut explicit_models) = (Vec::<OperatorModelRow>::new(), BTreeSet::new(), BTreeSet::new());
    for table in doc {
        match table.path.as_slice() {
            [v] if v == "vendors" => if !table.fields.is_empty() { return Err(Invalid); },
            [v, vendor] if v == "vendors" => {
                if table.array || vendor.is_empty() || table.fields.contains_key("models") || !table.fields.is_empty() {
                    return Err(Invalid);
                }
                explicit_vendors.insert(vendor.clone());
            }
            [v, vendor, m] if v == "vendors" && m == "models" => {
                if table.array || vendor.is_empty() || !table.fields.is_empty() { return Err(Invalid); }
                explicit_models.insert(vendor.clone());
            }
            [v, vendor, m, id] if v == "vendors" && m == "models" => {
                if table.array || vendor.is_empty() || id.is_empty() { return Err(Invalid); }
                let systems = table.string_list("systems")?;
                let has_systems = table.fields.contains_key("systems");
                if has_systems && systems.is_empty() { return Err(Invalid); }
                let context_window = table.fields.get("context_window")
                    .map(|v| v.as_u64().filter(|n| *n > 0).ok_or(Invalid)).transpose()?;
                let inline_effort = table.fields.get("effort")
                    .map(|v| parse_effort(v.as_object().ok_or(Invalid)?)).transpose()?;
                let aliases = table.string_list("aliases")?;
                if let Some(row) = rows.iter_mut().find(|r| r.vendor == *vendor && r.id == *id) {
                    if row.table.is_some() || (inline_effort.is_some() && row.effort_table.is_some()) { return Err(Invalid); }
                    row.has_systems = has_systems; row.systems = systems; row.aliases = aliases;
                    row.context_window = context_window;
                    if let Some((s, a)) = inline_effort { row.effort_support = s; row.effort_accepts = a; }
                    row.table = Some(table);
                } else {
                    let (effort_support, effort_accepts) = inline_effort.unwrap_or_default();
                    rows.push(OperatorModelRow {
                        vendor: vendor.clone(), id: id.clone(), has_systems, systems, aliases,
                        has_effort_only: false, context_window, effort_support, effort_accepts,
                        table: Some(table), effort_table: None,
                    });
                }
            }
            [v, vendor, m, id, sub] if v == "vendors" && m == "models" && sub == "effort" => {
                if table.array || vendor.is_empty() || id.is_empty() { return Err(Invalid); }
                let (effort_support, effort_accepts) = parse_effort(&table.fields)?;
                if let Some(row) = rows.iter_mut().find(|r| r.vendor == *vendor && r.id == *id) {
                    if row.effort_table.is_some() || row.table.as_ref().is_some_and(|t| t.fields.contains_key("effort")) {
                        return Err(Invalid);
                    }
                    row.effort_support = effort_support; row.effort_accepts = effort_accepts;
                    row.effort_table = Some(table);
                } else {
                    rows.push(OperatorModelRow {
                        vendor: vendor.clone(), id: id.clone(), has_systems: false, systems: Vec::new(),
                        aliases: Vec::new(), has_effort_only: true, context_window: None,
                        effort_support, effort_accepts, table: None, effort_table: Some(table),
                    });
                }
            }
            [v, _, m, _, ..] if v == "vendors" && m == "models" => return Err(Invalid),
            _ => continue,
        }
    }
    if explicit_vendors.iter().any(|v| !explicit_models.contains(v) && !rows.iter().any(|r| r.vendor == *v)) {
        return Err(Invalid);
    }
    for r in &mut rows {
        r.has_effort_only = !r.has_systems
            && (r.effort_table.is_some() || r.table.as_ref().is_some_and(|t| t.fields.contains_key("effort")));
    }
    Ok(rows)
}
pub fn upsert_operator_model(existing: Option<&str>, row: &OperatorModelUpsert) -> Result<String> {
    let mut out = existing.unwrap_or("schema_version = 1\n").to_owned();
    let old = parse_operator_models(&out)?.into_iter().find(|r| r.vendor == row.vendor && r.id == row.id);
    if row.systems.is_empty() || old.as_ref().is_some_and(|r| !r.has_systems) { return Err(Invalid); }
    let effort = match row.recommended.as_ref().or(row.accepts.first()) {
        None => r#"{ support = "none" }"#.into(),
        Some(r) if row.accepts.contains(r) => format!(r#"{{ support = "required", accepts = {}, recommended = {} }}"#, json!(row.accepts), json!(r)),
        _ => return Err(Invalid),
    };
    let mut fields = vec![("systems", json!(row.systems).to_string()), ("effort", effort)];
    if old.as_ref().is_none_or(|r| !r.table.as_ref().is_some_and(|t| t.fields.contains_key("description"))) {
        fields.insert(0, ("description", json!(row.description).to_string()));
    }
    if let Some(n) = row.context_window { fields.push(("context_window", n.to_string())); }
    if let Some(old) = old {
        let t = old.table.as_ref().ok_or(Invalid)?;
        match &old.effort_table {
            Some(et) if et.start() > t.start() => { et.edit(&mut out, None)?; t.edit(&mut out, Some(&fields))?; }
            Some(et) => { t.edit(&mut out, Some(&fields))?; et.edit(&mut out, None)?; }
            None => t.edit(&mut out, Some(&fields))?,
        }
    } else {
        if row.vendor.is_empty() || !row.vendor.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)) { return Err(Invalid); }
        if !out.ends_with('\n') { out.push('\n'); }
        out.push_str(&format!("[vendors.{}.models.{}]\n", row.vendor, json!(row.id)));
        for (k, v) in fields { out.push_str(&format!("{k} = {v}\n")); }
    }
    parse_operator_models(&out)?;
    Ok(out)
}
fn remove(text: &str, vendor: &str, id: &str, system: Option<&str>) -> Result<Option<String>> {
    let all_tables = tables(text)?;
    let all_rows = parse_operator_models(text)?;
    let mut out = text.to_owned();
    for mut r in all_rows.clone() {
        if !r.has_systems || r.vendor != vendor || r.id != id { continue; }
        if let Some(s) = system {
            if !r.systems.iter().any(|x| x == s) { continue; }
            r.systems.retain(|x| x != s);
        } else { r.systems.clear(); }
        if !r.systems.is_empty() {
            let patch = [("systems", json!(r.systems).to_string())];
            r.table.as_ref().ok_or(Invalid)?.edit(&mut out, Some(&patch))?;
        } else {
            let mut drop_tables: Vec<&Table> = r.table.iter().chain(r.effort_table.iter()).collect();
            let vendor_empty = !all_rows.iter().any(|o| o.vendor == vendor && o.id != id);
            let any_left = all_rows.iter().any(|o| !(o.vendor == vendor && o.id == id));
            for t in &all_tables {
                if !t.fields.is_empty() { continue; }
                let drop_parent = match t.path.as_slice() {
                    [v, vn] if v == "vendors" && vn == vendor => vendor_empty,
                    [v, vn, m] if v == "vendors" && vn == vendor && m == "models" => vendor_empty,
                    [v] if v == "vendors" => !any_left,
                    _ => false,
                };
                if drop_parent { drop_tables.push(t); }
            }
            drop_tables.sort_by_key(|t| Reverse(t.start()));
            for t in drop_tables { t.edit(&mut out, None)?; }
        }
    }
    let keep = out.contains('#') || out.lines().filter(|s| !s.trim().is_empty()).count() > 1;
    if keep { parse_operator_models(&out)?; }
    Ok(keep.then_some(out))
}
pub fn remove_operator_model_system(existing: &str, vendor: &str, id: &str, system: &str) -> Result<Option<String>> {
    remove(existing, vendor, id, Some(system))
}
pub fn remove_operator_model_full(existing: &str, vendor: &str, id: &str) -> Result<Option<String>> {
    remove(existing, vendor, id, None)
}
