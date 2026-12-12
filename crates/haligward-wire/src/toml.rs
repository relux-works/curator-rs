//! Non-executing TOML statement spans shared by native settings and model catalogs.
use crate::{Result as WireResult, WireError};
use serde_json::{Value, Map};
use std::{collections::BTreeSet, ops::Range};

#[derive(Debug)]
pub struct InvalidToml;
impl From<InvalidToml> for WireError {
    fn from(_: InvalidToml) -> Self { Self::InvalidKnobValue }
}
// ---- TOML statement scanner: locates statements outside strings, comments and arrays. ----
pub enum Kind {
    Blank,
    Table(Vec<String>),
    KeyValue(Vec<String>, usize),
}
/// One statement; `[start, end)` covers its bytes through the terminating line feed.
pub struct Stmt {
    pub start: usize,
    pub end: usize,
    pub kind: Kind,
}
fn bad() -> InvalidToml {
    InvalidToml
}
pub fn ws(t: &[u8], mut i: usize, newlines: bool) -> usize {
    while t.get(i).is_some_and(|c| matches!(c, b' ' | b'\t') || newlines && matches!(c, b'\n' | b'\r')) {
        i += 1;
    }
    i
}
/// Index just past the single-line string opening at `i`, without decoding it.
fn string_end(t: &[u8], i: usize) -> Result<usize, InvalidToml> {
    let quote = *t.get(i).ok_or_else(bad)?;
    let mut j = i + 1;
    loop {
        match t.get(j).ok_or_else(bad)? {
            b'\\' if quote == b'"' => j += 2,
            b'\n' => return Err(bad()),
            c if *c == quote => return Ok(j + 1),
            _ => j += 1,
        }
    }
}
pub fn quoted(t: &[u8], i: usize) -> Result<(String, usize), InvalidToml> {
    let quote = *t.get(i).ok_or_else(bad)?;
    let j = string_end(t, i)? - 1;
    let raw = t.get(i..=j).ok_or_else(bad)?;
    let text = if quote == b'"' {
        serde_json::from_slice(raw).map_err(|_| bad())?
    } else {
        String::from_utf8(raw.get(1..raw.len() - 1).ok_or_else(bad)?.to_vec()).map_err(|_| bad())?
    };
    Ok((text, j + 1))
}
pub fn key_path(t: &[u8], mut i: usize) -> Result<(Vec<String>, usize), InvalidToml> {
    let mut parts = Vec::new();
    loop {
        i = ws(t, i, false);
        let (part, next) = match t.get(i) {
            Some(b'"' | b'\'') => quoted(t, i)?,
            _ => {
                let end = (i..).find(|j| !t.get(*j).is_some_and(|c| c.is_ascii_alphanumeric() || b"_-".contains(c))).ok_or_else(bad)?;
                let part = std::str::from_utf8(t.get(i..end).ok_or_else(bad)?).map_err(|_| bad())?;
                (part.to_owned(), end)
            }
        };
        if next == i {
            return Err(bad());
        }
        parts.push(part);
        i = ws(t, next, false);
        if t.get(i) != Some(&b'.') {
            return Ok((parts, i));
        }
        i += 1;
    }
}
pub fn skip_string(t: &[u8], i: usize) -> Result<usize, InvalidToml> {
    let q = *t.get(i).ok_or_else(bad)?;
    if t.get(i + 1) != Some(&q) || t.get(i + 2) != Some(&q) {
        return string_end(t, i);
    }
    let mut j = i + 3;
    loop {
        match t.get(j).ok_or_else(bad)? {
            b'\\' if q == b'"' => j += 2,
            c if *c == q && t.get(j + 1) == Some(&q) && t.get(j + 2) == Some(&q) => {
                j += 3;
                while t.get(j) == Some(&q) {
                    j += 1;
                }
                return Ok(j);
            }
            _ => j += 1,
        }
    }
}
/// Skips one value; returns the first index at depth zero holding a byte of `stop`.
pub fn scan(t: &[u8], mut i: usize, stop: &[u8]) -> Result<usize, InvalidToml> {
    let mut depth = 0usize;
    loop {
        let Some(&c) = t.get(i) else {
            return if depth == 0 && stop.contains(&b'\n') { Ok(i) } else { Err(bad()) };
        };
        if depth == 0 && stop.contains(&c) {
            return Ok(i);
        }
        match c {
            b'#' => i = (i..).find(|j| t.get(*j).is_none_or(|c| *c == b'\n')).ok_or_else(bad)?,
            b'"' | b'\'' => i = skip_string(t, i)?,
            b'[' | b'{' => (depth, i) = (depth + 1, i + 1),
            b']' | b'}' => (depth, i) = (depth.checked_sub(1).ok_or_else(bad)?, i + 1),
            _ => i += 1,
        }
    }
}
pub fn toml_statements(t: &[u8]) -> Result<Vec<Stmt>, InvalidToml> {
    std::str::from_utf8(t).map_err(|_| bad())?;
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        let start = i;
        i = ws(t, i, false);
        let kind = match t.get(i) {
            None | Some(b'\n' | b'\r' | b'#') => Kind::Blank,
            Some(b'[') => {
                let brackets = if t.get(i + 1) == Some(&b'[') { 2 } else { 1 };
                let (path, next) = key_path(t, i + brackets)?;
                i = next + brackets;
                if t.get(next..i).is_none_or(|close| close.iter().any(|c| *c != b']')) {
                    return Err(bad());
                }
                Kind::Table(path)
            }
            Some(_) => {
                let (path, next) = key_path(t, i)?;
                if t.get(next) != Some(&b'=') {
                    return Err(bad());
                }
                let value = ws(t, next + 1, false);
                i = scan(t, value, b"\n#")?;
                // `key =` with nothing (or only a comment) after it is not TOML.
                if t.get(value..i).is_none_or(|v| v.iter().all(|c| *c == b'\r')) {
                    return Err(bad());
                }
                Kind::KeyValue(path, value)
            }
        };
        i = ws(t, i, false);
        if t.get(i) == Some(&b'#') {
            i = scan(t, i, b"\n")?;
        }
        match t.get(i) {
            None => {}
            Some(b'\n') => i += 1,
            Some(b'\r') if t.get(i + 1) == Some(&b'\n') => i += 2,
            Some(_) => return Err(bad()),
        }
        out.push(Stmt { start, end: i, kind });
    }
    Ok(out)
}
/// The catalog subset admits scalar values, lists and inline tables. Bound recursion
/// independently of the non-recursive scanner used to locate statement boundaries.
fn value(t: &[u8], start: usize, end: usize, depth: u8) -> WireResult<Value> {
    let raw = std::str::from_utf8(t.get(start..end).ok_or_else(bad)?).map_err(|_| bad())?.trim_end();
    if depth > 16 || raw.is_empty() { return Err(bad().into()); }
    let end = start + raw.len();
    let object = raw.starts_with('{');
    if !object && !raw.starts_with('[') {
        if raw.starts_with(['"', '\'']) {
            let (s, next) = quoted(t, start)?;
            if next != end { return Err(bad().into()); }
            return Ok(Value::String(s));
        }
        let ungrouped;
        let raw = if raw.contains('_') {
            if raw.split('_').any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit())) {
                return Err(bad().into());
            }
            ungrouped = raw.replace('_', "");
            &ungrouped
        } else { raw };
        return match serde_json::from_str(raw)? {
            v @ (Value::Bool(_) | Value::Number(_)) => Ok(v),
            _ => Err(bad().into()),
        };
    }
    let close = if object { b'}' } else { b']' };
    let (mut map, mut list) = (Map::new(), Vec::new());
    let mut i = ws(t, start + 1, true);
    while i < end && t.get(i) != Some(&close) {
        if !object && t.get(i) == Some(&b'#') { i = ws(t, scan(t, i, b"\n")?, true); continue; }
        let key = if object {
            let (path, next) = key_path(t, i)?;
            if path.len() != 1 || t.get(next) != Some(&b'=') { return Err(bad().into()); }
            i = ws(t, next + 1, false);
            path.into_iter().next()
        } else { None };
        let mut next = scan(t, i, &[b',', close, b'#'])?;
        if next >= end { return Err(bad().into()); }
        let item = value(t, i, next, depth + 1)?;
        if let Some(key) = key {
            if map.insert(key, item).is_some() { return Err(bad().into()); }
        } else { list.push(item); }
        while !object && t.get(next) == Some(&b'#') { next = ws(t, scan(t, next, b"\n")?, true); }
        if t.get(next) == Some(&b',') {
            i = ws(t, next + 1, true);
            if object && t.get(i) == Some(&close) { return Err(bad().into()); }
        } else if t.get(next) == Some(&close) { i = next; } else { return Err(bad().into()); }
    }
    if i + 1 != end || t.get(i) != Some(&close) { return Err(bad().into()); }
    Ok(if object { Value::Object(map) } else { Value::Array(list) })
}
#[derive(Default, Debug, Clone)]
pub(crate) struct Table {
    pub path: Vec<String>, pub fields: Map<String, Value>, pub array: bool,
    spans: Vec<(String, Range<usize>, Range<usize>)>,
}
pub(crate) fn tables(text: &str) -> WireResult<Vec<Table>> {
    if text.len() > crate::json_ccj::MAX_JSON_BYTES { return Err(WireError::ProviderResponseOverflow); }
    let (t, mut seen, mut out) = (text.as_bytes(), BTreeSet::new(), vec![Table::default()]);
    for Stmt { start, end, kind } in toml_statements(t)? {
        match kind {
            Kind::Blank => continue,
            Kind::Table(path) => {
                let array = text.get(start..end).ok_or_else(bad)?.trim_start().starts_with("[[");
                if !array && !seen.insert(path.clone()) { return Err(bad().into()); }
                let (_, at) = key_path(t, ws(t, start, false) + if array { 2 } else { 1 })?;
                let stop = at + if array { 2 } else { 1 };
                let header = (String::new(), start..end, start..stop);
                out.push(Table { path, array, spans: vec![header], ..Table::default() });
            }
            Kind::KeyValue(path, pos) => {
                let [key] = path.as_slice() else { return Err(bad().into()); };
                let table = out.last_mut().ok_or_else(bad)?;
                let stop = scan(t, pos, b"\n#")?;
                let stop = pos + text.get(pos..stop).ok_or_else(bad)?.trim_end().len();
                if table.fields.insert(key.clone(), value(t, pos, stop, 0)?).is_some() { return Err(bad().into()); }
                table.spans.push((key.clone(), start..end, pos..stop));
            }
        }
    }
    Ok(out)
}
fn comments(raw: &str) -> WireResult<String> {
    let (t, mut i, mut out) = (raw.as_bytes(), 0, String::new());
    while let Some(c) = t.get(i) {
        match c {
            b'"' | b'\'' => i = skip_string(t, i)?,
            b'#' => {
                let end = scan(t, i, b"\n")?;
                out.push_str(raw.get(i..end).ok_or_else(bad)?);
                out.push('\n');
                i = end;
            }
            _ => i += 1,
        }
    }
    Ok(out)
}
impl Table {
    pub fn start(&self) -> usize { self.spans.first().map_or(0, |(_, line, _)| line.start) }
    pub fn string_list(&self, k: &str) -> WireResult<Vec<String>> {
        let Some(value) = self.fields.get(k) else { return Ok(Vec::new()); };
        let list: Vec<String> = serde_json::from_value(value.clone())?;
        let mut seen = BTreeSet::new();
        if list.iter().any(|s| s.is_empty() || !seen.insert(s)) { return Err(bad().into()); }
        Ok(list)
    }
    /// Work from the end so earlier byte spans stay valid. Retain even trailing comments.
    pub fn edit(&self, text: &mut String, changes: Option<&[(&str, String)]>) -> WireResult<()> {
        for (key, line, span) in self.spans.iter().rev() {
            let notes = comments(text.get(span.clone()).ok_or_else(bad)?)?;
            if let Some(changes) = changes {
                if let Some((_, v)) = changes.iter().find(|(k, _)| *k == key) {
                    text.replace_range(span.clone(), v);
                    text.insert_str(line.start, &notes);
                }
            } else {
                let suffix = text.get(span.end..line.end).ok_or_else(bad)?;
                text.replace_range(line.start..if suffix.contains('#') { span.end } else { line.end }, &notes);
            }
        }
        if let Some(changes) = changes {
            let pos = self.spans.first().ok_or_else(bad)?.1.end;
            let mut added = String::new();
            for (k, v) in changes {
                if !self.fields.contains_key(*k) { added.push_str(&format!("{k} = {v}\n")); }
            }
            if !added.is_empty() && !text.get(..pos).ok_or_else(bad)?.ends_with('\n') { added.insert(0, '\n'); }
            text.insert_str(pos, &added);
        }
        Ok(())
    }
}
