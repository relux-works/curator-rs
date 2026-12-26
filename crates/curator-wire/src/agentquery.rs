//! Bounded CONF-006 DSL. Parsing does not execute, transact, or infer authority.
use crate::{Result, WireError, json_ccj};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_QUERY_BYTES: usize = 65_536;
pub const MAX_STATEMENTS: usize = 64;
pub const MAX_ARGUMENTS: usize = 64;
pub const MAX_VALUE_NODES: usize = 4096;
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Argument {
    pub key: Option<String>,
    pub value: Value,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Statement {
    pub operation: String,
    pub args: Vec<Argument>,
    pub fields: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Query {
    pub statements: Vec<Statement>,
}
impl Statement {
    /// Resolve positional and named forms through the same schema and detect
    /// collisions after normalization, including positional/named duplicates.
    pub fn normalize_arguments(&self, positional: &[&str], booleans: &[&str]) -> Result<BTreeMap<String, Value>> {
        let mut out = BTreeMap::new();
        let mut index = 0;
        for arg in &self.args {
            let key = if let Some(key) = &arg.key {
                key.clone()
            } else {
                let key = positional.get(index).ok_or(WireError::InvalidKnobValue)?;
                index += 1;
                (*key).to_owned()
            };
            if booleans.contains(&key.as_str()) && !arg.value.is_boolean() {
                return Err(WireError::InvalidKnobValue);
            }
            if out.insert(key, arg.value.clone()).is_some() {
                return Err(WireError::DuplicateArgument);
            }
        }
        Ok(out)
    }
}
pub fn parse(input: &str) -> Result<Query> {
    if input.len() > MAX_QUERY_BYTES {
        return Err(WireError::QueryBudgetExceeded);
    }
    let mut p = Parser { input, pos: 0, nodes: 0 };
    let mut statements = Vec::new();
    while p.take(';') {}
    while p.peek().is_some() {
        if statements.len() >= MAX_STATEMENTS {
            return Err(WireError::QueryBudgetExceeded);
        }
        let operation = p.identifier()?;
        p.require('(')?;
        let mut args = Vec::new();
        let mut names = BTreeSet::new();
        if !p.take(')') {
            loop {
                if args.len() >= MAX_ARGUMENTS {
                    return Err(WireError::QueryBudgetExceeded);
                }
                let saved = p.pos;
                let possible = p.identifier().ok();
                let key = if possible.is_some() && p.take('=') {
                    possible
                } else {
                    p.pos = saved;
                    None
                };
                if key.as_ref().is_some_and(|k| !names.insert(k.clone())) {
                    return Err(WireError::DuplicateArgument);
                }
                let value = p.value(0)?;
                if key.as_deref().is_some_and(|k| {
                    ["enabled", "dry_run", "confirm", "continue", "strict", "all", "repair", "once", "no_save"]
                        .contains(&k)
                }) && !value.is_boolean() {
                    return Err(WireError::InvalidKnobValue);
                }
                args.push(Argument { key, value });
                if p.take(')') {
                    break;
                }
                p.require(',')?;
            }
        }
        let mut fields = Vec::new();
        let mut seen = BTreeSet::new();
        if p.take('{') {
            while !p.take('}') {
                if fields.len() >= 256 {
                    return Err(WireError::QueryBudgetExceeded);
                }
                let field = p.identifier()?;
                if seen.insert(field.clone()) {
                    fields.push(field);
                }
                if p.take(',') && p.peek() == Some('}') {
                    return Err(WireError::QuerySyntax);
                }
            }
        }
        statements.push(Statement { operation, args, fields });
        if p.peek().is_none() {
            break;
        }
        p.require(';')?;
        while p.take(';') {}
    }
    if statements.is_empty() {
        return Err(WireError::QuerySyntax);
    }
    Ok(Query { statements })
}
struct Parser<'a> {
    input: &'a str,
    pos: usize,
    nodes: usize,
}
impl Parser<'_> {
    fn next(&mut self) -> Option<char> {
        let c = self.input.get(self.pos..)?.chars().next()?;
        self.pos += c.len_utf8();
        Some(c)
    }
    fn peek(&mut self) -> Option<char> {
        loop {
            let c = self.input.get(self.pos..)?.chars().next()?;
            if matches!(c, ' ' | '\r' | '\n' | '\t') {
                self.pos += 1;
            } else {
                return Some(c);
            }
        }
    }
    fn take(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.next();
            true
        } else {
            false
        }
    }
    fn require(&mut self, c: char) -> Result<()> {
        if self.take(c) { Ok(()) } else { Err(WireError::QuerySyntax) }
    }
    fn identifier(&mut self) -> Result<String> {
        let c = self.peek().ok_or(WireError::QuerySyntax)?;
        if !c.is_ascii_alphanumeric() && c != '_' {
            return Err(WireError::QuerySyntax);
        }
        let start = self.pos;
        while self.input.get(self.pos..).and_then(|s| s.chars().next())
            .is_some_and(|c| c.is_ascii_alphanumeric() || "_-./".contains(c)) {
            self.next();
        }
        Ok(self.input.get(start..self.pos).ok_or(WireError::QuerySyntax)?.into())
    }
    fn quoted(&mut self) -> Result<String> {
        self.require('"')?;
        let mut s = String::new();
        loop {
            match self.next().ok_or(WireError::QuerySyntax)? {
                '"' => return Ok(s),
                '\\' => s.push(match self.next().ok_or(WireError::QuerySyntax)? {
                    '"' => '"',
                    '\\' => '\\',
                    'n' => '\n',
                    't' => '\t',
                    _ => return Err(WireError::QuerySyntax),
                }),
                c if c.is_control() => return Err(WireError::QuerySyntax),
                c => s.push(c),
            }
        }
    }
    fn value(&mut self, depth: usize) -> Result<Value> {
        self.nodes += 1;
        if self.nodes > MAX_VALUE_NODES || depth > 32 {
            return Err(WireError::QueryBudgetExceeded);
        }
        match self.peek() {
            Some('"') => Ok(Value::String(self.quoted()?)),
            Some('[') => {
                self.next();
                let mut list = Vec::new();
                if !self.take(']') {
                    loop {
                        list.push(self.value(depth + 1)?);
                        if self.take(']') {
                            break;
                        }
                        self.require(',')?;
                    }
                }
                Ok(Value::Array(list))
            }
            Some('{') => {
                self.next();
                let mut obj = Map::new();
                if !self.take('}') {
                    loop {
                        let key = if self.peek() == Some('"') { self.quoted()? } else { self.identifier()? };
                        if !self.take(':') {
                            self.require('=')?;
                        }
                        if obj.contains_key(&key) {
                            return Err(WireError::DuplicateKey);
                        }
                        obj.insert(key, self.value(depth + 1)?);
                        if self.take('}') {
                            break;
                        }
                        self.require(',')?;
                    }
                }
                Ok(Value::Object(obj))
            }
            Some(c) if c.is_ascii_digit() || c == '-' => {
                let start = self.pos;
                self.next();
                while self.input.get(self.pos..).and_then(|s| s.chars().next()).is_some_and(|c| c.is_ascii_digit()) {
                    self.next();
                }
                json_ccj::parse(self.input.get(start..self.pos).ok_or(WireError::QuerySyntax)?.as_bytes())
            }
            _ => {
                let s = self.identifier()?;
                Ok(match s.as_str() {
                    "true" => Value::Bool(true),
                    "false" => Value::Bool(false),
                    "null" => Value::Null,
                    _ => Value::String(s),
                })
            }
        }
    }
}
pub fn render(query: &Query) -> Result<String> {
    fn value(v: &Value) -> Result<String> {
        match v {
            Value::String(s) => Ok(format!(
                "\"{}\"",
                s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n").replace('\t', "\\t")
            )),
            Value::Array(items) => Ok(format!("[{}]", items.iter().map(value).collect::<Result<Vec<_>>>()?.join(", "))),
            Value::Object(m) => Ok(format!(
                "{{{}}}",
                m.iter().map(|(k, v)| Ok(format!("{}: {}", value(&Value::String(k.clone()))?, value(v)?)))
                    .collect::<Result<Vec<_>>>()?.join(", ")
            )),
            _ => String::from_utf8(json_ccj::canonical(v)?).map_err(|_| WireError::InvalidJson),
        }
    }
    query.statements.iter().map(|s| {
            let args = s.args.iter().map(|a| {
                    Ok(format!("{}{}", a.key.as_ref().map(|k| format!("{k}=")).unwrap_or_default(), value(&a.value)?))
                }).collect::<Result<Vec<_>>>()?.join(", ");
            let fields = if s.fields.is_empty() { String::new() } else { format!(" {{ {} }}", s.fields.join(" ")) };
            Ok(format!("{}({}){}", s.operation, args, fields))
        }).collect::<Result<Vec<_>>>().map(|v| v.join("; "))
}
#[derive(Debug, Clone, Copy)]
pub enum OutputFormat {
    Compact,
    Json,
}
pub fn render_output(value: &Value, format: OutputFormat) -> Result<String> {
    render_output_fields(value, format, &[])
}
/// Projection order is also column order, exactly as CONF-006 FormatCompact.
pub fn render_output_fields(value: &Value, format: OutputFormat, fields: &[String]) -> Result<String> {
    let out = render_fields(value, format, fields)?;
    if out.len() > json_ccj::MAX_JSON_BYTES { return Err(WireError::ProviderResponseOverflow); }
    Ok(out)
}
fn render_fields(value: &Value, format: OutputFormat, fields: &[String]) -> Result<String> {
    let json = || String::from_utf8(json_ccj::canonical(value)?).map_err(|_| WireError::InvalidJson);
    if matches!(format, OutputFormat::Json) || value.get("error").is_some() {
        return json();
    }
    fn clean(s: &str) -> String {
        s.replace(|c| crate::providers_wire::hidden(c) && !matches!(c, '\n' | '\r' | '\t'), "")
    }
    fn cell(v: Option<&Value>) -> Result<String> {
        match v {
            Some(Value::String(s)) => Ok(clean(s)),
            None | Some(Value::Null) => Ok(String::new()),
            Some(v) => Ok(clean(&String::from_utf8(json_ccj::canonical(v)?).map_err(|_| WireError::InvalidJson)?)),
        }
    }
    fn keys(map: Option<&Map<String, Value>>, fields: &[String]) -> Result<Vec<String>> {
        if fields.is_empty() {
            return Ok(map.into_iter().flat_map(|m| m.keys().cloned()).collect());
        }
        if map.is_some_and(|m| fields.iter().any(|f| !m.contains_key(f))) {
            return Err(WireError::UnknownField);
        }
        Ok(fields.to_vec())
    }
    fn csv(s: &str) -> String {
        let s = clean(s);
        if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s }
    }
    if let Some(rows) = value.as_array() {
        if !rows.iter().all(Value::is_object) {
            return json();
        }
        let mut seen = BTreeSet::new();
        let union = rows.iter().filter_map(Value::as_object).flat_map(Map::keys)
            .filter(|k| seen.insert(*k)).cloned().collect::<Vec<_>>();
        if !rows.is_empty() && fields.iter().any(|k| !seen.contains(k)) { return Err(WireError::UnknownField); }
        let fields = if fields.is_empty() { union.as_slice() } else { fields };
        let mut out = format!(
            "{}\n",
            fields.iter().map(|s| csv(s)).collect::<Vec<_>>().join(",")
        );
        for row in rows {
            let cells = fields.iter().map(|k| cell(row.get(k)).map(|s| csv(&s))).collect::<Result<Vec<_>>>()?;
            out.push_str(&cells.join(","));
            out.push('\n');
            if out.len() > json_ccj::MAX_JSON_BYTES { return Err(WireError::ProviderResponseOverflow); }
        }
        return Ok(out);
    }
    if let Some(map) = value.as_object() {
        let esc = |s: String| s.replace('\n', "\\n").replace('\r', "\\r").replace('\t', "\\t");
        let mut out = String::new();
        for key in keys(Some(map), fields)? {
            out.push_str(&format!("{}:{}\n", esc(csv(&key)), esc(cell(map.get(&key))?)));
        }
        return Ok(out);
    }
    json()
}
