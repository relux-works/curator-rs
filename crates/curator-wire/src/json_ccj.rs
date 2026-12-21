//! CCJ-1 uses bytewise lexicographic keys (the Go contract), not RFC 8785's
//! UTF-16 ordering. Escaped controls are valid JSON; literal controls are not.
use crate::{Result, WireError};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const MAX_JSON_BYTES: usize = 1_048_576;
pub const MAX_DEPTH: usize = 64;
pub fn parse(input: &[u8]) -> Result<Value> {
    if input.len() > MAX_JSON_BYTES {
        return Err(WireError::ProviderResponseOverflow);
    }
    std::str::from_utf8(input).map_err(|_| WireError::InvalidJson)?;
    let mut parser = Parser { input, pos: 0 };
    let value = parser.value(0)?;
    parser.space();
    if parser.pos != input.len() {
        return Err(WireError::InvalidJson);
    }
    Ok(value)
}
pub fn decode<T: DeserializeOwned>(input: &[u8]) -> Result<T> {
    Ok(serde_json::from_value(parse(input)?)?)
}
pub fn validate(input: &[u8]) -> Result<()> {
    parse(input).map(|_| ())
}
pub fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let value = serde_json::to_value(value)?;
    let mut out = Vec::new();
    append(&value, &mut out, 0)?;
    Ok(out)
}
pub fn require_canonical(input: &[u8]) -> Result<Value> {
    let value = parse(input)?;
    if canonical(&value)? != input {
        return Err(WireError::InvalidJson);
    }
    Ok(value)
}
fn append(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<()> {
    if matches!(value, Value::Array(_) | Value::Object(_)) && depth >= MAX_DEPTH {
        return Err(WireError::DepthExceeded);
    }
    match value {
        Value::Number(n) => {
            let i = n.as_i64().ok_or(WireError::CcjNumberOutOfBounds)?;
            curator_core::order::check_ccj_int_bounds(i)?;
            out.extend(i.to_string().bytes());
        }
        Value::Object(map) => {
            out.push(b'{');
            let sorted: BTreeMap<_, _> = map.iter().collect();
            for (index, (key, item)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                out.extend(serde_json::to_vec(key)?);
                out.push(b':');
                append(item, out, depth + 1)?;
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                append(item, out, depth + 1)?;
            }
            out.push(b']');
        }
        _ => out.extend(serde_json::to_vec(value)?),
    }
    if out.len() > MAX_JSON_BYTES {
        return Err(WireError::ProviderResponseOverflow);
    }
    Ok(())
}
struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
}
impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }
    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\r' | b'\n' | b'\t')) {
            self.pos += 1;
        }
    }
    fn take(&mut self, b: u8) -> bool {
        self.space();
        if self.peek() == Some(b) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn require(&mut self, b: u8) -> Result<()> {
        if self.take(b) {
            Ok(())
        } else {
            Err(WireError::InvalidJson)
        }
    }
    fn string(&mut self) -> Result<String> {
        self.space();
        let start = self.pos;
        self.require(b'"')?;
        loop {
            let b = self.peek().ok_or(WireError::InvalidJson)?;
            self.pos += 1;
            match b {
                b'"' => {
                    return Ok(serde_json::from_slice(
                        self.input
                            .get(start..self.pos)
                            .ok_or(WireError::InvalidJson)?,
                    )?);
                }
                b'\\' => {
                    if self.peek().is_none() {
                        return Err(WireError::InvalidJson);
                    }
                    self.pos += 1;
                }
                0..=31 => return Err(WireError::InvalidJson),
                _ => {}
            }
        }
    }
    fn value(&mut self, depth: usize) -> Result<Value> {
        self.space();
        if matches!(self.peek(), Some(b'[' | b'{')) && depth >= MAX_DEPTH {
            return Err(WireError::DepthExceeded);
        }
        match self.peek() {
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b'{') => {
                self.pos += 1;
                let mut map = Map::new();
                if self.take(b'}') {
                    return Ok(Value::Object(map));
                }
                loop {
                    let key = self.string()?;
                    self.require(b':')?;
                    if map.contains_key(&key) {
                        return Err(WireError::DuplicateKey);
                    }
                    map.insert(key, self.value(depth + 1)?);
                    if self.take(b'}') {
                        break;
                    }
                    self.require(b',')?;
                }
                Ok(Value::Object(map))
            }
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                if self.take(b']') {
                    return Ok(Value::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    if self.take(b']') {
                        break;
                    }
                    self.require(b',')?;
                }
                Ok(Value::Array(items))
            }
            _ => {
                let start = self.pos;
                while self.peek().is_some_and(|b| {
                    !matches!(b, b' ' | b'\r' | b'\n' | b'\t' | b',' | b']' | b'}')
                }) {
                    self.pos += 1;
                }
                let raw = self
                    .input
                    .get(start..self.pos)
                    .ok_or(WireError::InvalidJson)?;
                match raw {
                    b"null" => Ok(Value::Null),
                    b"true" => Ok(Value::Bool(true)),
                    b"false" => Ok(Value::Bool(false)),
                    _ => {
                        let text = std::str::from_utf8(raw).map_err(|_| WireError::InvalidJson)?;
                        let starts_numeric = text
                            .bytes()
                            .next()
                            .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+'));
                        let looks_numeric = starts_numeric
                            && text.bytes().all(|b| {
                                b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E')
                            });
                        if !looks_numeric {
                            return Err(WireError::InvalidJson);
                        }
                        let digits = text.strip_prefix('-').unwrap_or(text);
                        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                            return Err(WireError::CcjNumberOutOfBounds);
                        }
                        let number = text
                            .parse::<i64>()
                            .map_err(|_| WireError::CcjNumberOutOfBounds)?;
                        curator_core::order::check_ccj_int_bounds(number)?;
                        if number.to_string() != text {
                            return Err(WireError::CcjNumberOutOfBounds);
                        }
                        Ok(Value::from(number))
                    }
                }
            }
        }
    }
}
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
/// Exact internal/hashing framing. The caller supplies the intended file set,
/// excluding markers if appropriate. V1 refuses NUL content before hashing.
pub fn tree_hash(files: &BTreeMap<String, Vec<u8>>, version: u8) -> Result<String> {
    let mut hash = Sha256::new();
    if !matches!(version, 1 | 2) {
        return Err(WireError::UnsupportedSchemaVersion);
    }
    for (path, bytes) in files {
        crate::ident::RepoRelPath::parse(path)?;
        if version == 1 && bytes.contains(&0) {
            return Err(WireError::InvalidKnobValue);
        }
    }
    if version == 2 {
        hash.update(b"curator-content-v2\0");
    }
    for (index, (path, bytes)) in files.iter().enumerate() {
        if version == 1 {
            if index > 0 {
                hash.update([0]);
            }
            hash.update(path.as_bytes());
            hash.update([0]);
        } else {
            hash.update(b"F");
            hash.update((path.len() as u64).to_be_bytes());
            hash.update(path.as_bytes());
            hash.update((bytes.len() as u64).to_be_bytes());
        }
        hash.update(bytes);
    }
    Ok(format!("sha256:{}", hex::encode(hash.finalize())))
}
