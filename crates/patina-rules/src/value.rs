//! Typed event values, trace events, and human-readable duration parsing.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Scalar attribute value carried by a trace event (`string | int | bool`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Value {
    Bool(bool),
    Int(i64),
    Str(String),
}

impl Value {
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Bool(_) => "bool",
            Value::Int(_) => "int",
            Value::Str(_) => "string",
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Convert a `serde_json::Value` into a scalar `Value`, rejecting arrays/objects/floats/null.
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        match v {
            serde_json::Value::Bool(b) => Some(Value::Bool(*b)),
            serde_json::Value::Number(n) => n.as_i64().map(Value::Int),
            serde_json::Value::String(s) => Some(Value::Str(s.clone())),
            _ => None,
        }
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::Str(s.to_string())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::Str(s)
    }
}

impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Value::Int(v)
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Value::Bool(v)
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Bool(b) => write!(f, "{b}"),
            Value::Int(n) => write!(f, "{n}"),
            Value::Str(s) => write!(f, "\"{s}\""),
        }
    }
}

/// One timestamped event in a deterministic simulation trace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Virtual timestamp in nanoseconds from boot start (monotonic).
    pub time_ns: u64,
    /// Optional duration in nanoseconds for interval/active events (0 for instantaneous events).
    #[serde(default)]
    pub duration_ns: u64,
    /// Dotted event kind name (e.g. `wal.write`, `wal.fsync`, `wal.commit`).
    pub kind: String,
    /// Scalar attributes attached to the event.
    #[serde(default)]
    pub attrs: BTreeMap<String, Value>,
}

impl Event {
    pub fn new(time_ns: u64, kind: impl Into<String>) -> Self {
        Self {
            time_ns,
            duration_ns: 0,
            kind: kind.into(),
            attrs: BTreeMap::new(),
        }
    }

    pub fn with_duration_ns(mut self, duration_ns: u64) -> Self {
        self.duration_ns = duration_ns;
        self
    }

    pub fn with_attr(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.attrs.insert(key.into(), value.into());
        self
    }

    /// Parse a JSON object string into scalar attributes (`bool | int | string`),
    /// returning an error on malformed JSON, non-object payloads, or unsupported value types
    /// (floats, null, arrays, nested objects).
    pub fn attrs_from_json_str(raw: &str) -> Result<BTreeMap<String, Value>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(BTreeMap::new());
        }
        let val: serde_json::Value =
            serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON attrs: {e}"))?;
        let obj = val
            .as_object()
            .ok_or_else(|| "event attrs must be a JSON object".to_string())?;
        let mut out = BTreeMap::new();
        for (k, v) in obj {
            let Some(scalar) = Value::from_json(v) else {
                return Err(format!(
                    "attribute `{k}` has unsupported JSON value `{v}` (expected bool, int, or string)"
                ));
            };
            out.insert(k.clone(), scalar);
        }
        Ok(out)
    }
}

/// Parse a duration literal like `500ns`, `10us`, `250ms`, `2s`, `1m30s`, `1h` into nanoseconds.
pub fn parse_duration_ns(input: &str) -> Result<u64, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("empty duration".into());
    }
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut total: u128 = 0;
    let mut parts = 0usize;

    while idx < bytes.len() {
        let num_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == num_start {
            return Err(format!("expected number in duration `{s}` at offset {idx}"));
        }
        let mag: u128 = s[num_start..idx]
            .parse()
            .map_err(|_| format!("duration number overflow in `{s}`"))?;

        let unit_start = idx;
        while idx < bytes.len() && !bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        let unit = &s[unit_start..idx];
        let mult: u128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            "" => {
                return Err(format!(
                    "missing unit in duration `{s}` (use ns/us/ms/s/m/h)"
                ));
            }
            other => return Err(format!("unknown duration unit `{other}` in `{s}`")),
        };
        let add = mag
            .checked_mul(mult)
            .ok_or_else(|| format!("duration overflow in `{s}`"))?;
        total = total
            .checked_add(add)
            .ok_or_else(|| format!("duration overflow in `{s}`"))?;
        parts += 1;
    }

    if parts == 0 {
        return Err(format!("empty duration `{s}`"));
    }
    u64::try_from(total).map_err(|_| format!("duration `{s}` exceeds u64::MAX ns"))
}

/// Format nanoseconds into a concise human-readable duration string.
pub fn format_duration_ns(ns: u64) -> String {
    if ns == 0 {
        return "0ns".into();
    }
    if ns.is_multiple_of(1_000_000_000) {
        format!("{}s", ns / 1_000_000_000)
    } else if ns.is_multiple_of(1_000_000) {
        format!("{}ms", ns / 1_000_000)
    } else if ns.is_multiple_of(1_000) {
        format!("{}us", ns / 1_000)
    } else {
        format!("{ns}ns")
    }
}
