//! Reading fields from JSON-like objects (sing-box JSON, SIP008, and Clash YAML converted to the
//! same value tree) while tracking which keys were used, so every other key can be reported as
//! dropped.

use std::cell::RefCell;
use std::collections::BTreeSet;

use serde_json::{Map, Value};

use crate::limits::MAX_FIELD_BYTES;
use crate::notice::{Notice, dropped};

/// An object being read. Keys looked up through it are marked as used.
pub(crate) struct Obj<'a> {
    map: &'a Map<String, Value>,
    used: RefCell<BTreeSet<&'a str>>,
    prefix: String,
}

/// A field that is present but has the wrong type or is too long.
#[derive(Debug)]
pub(crate) struct FieldError {
    pub field: String,
    pub reason: &'static str,
}

pub(crate) type FieldResult<T> = Result<Option<T>, FieldError>;

impl<'a> Obj<'a> {
    pub(crate) fn new(map: &'a Map<String, Value>, prefix: &str) -> Self {
        Obj {
            map,
            used: RefCell::new(BTreeSet::new()),
            prefix: prefix.to_owned(),
        }
    }

    fn name(&self, key: &str) -> String {
        if self.prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{}.{}", self.prefix, key)
        }
    }

    fn err(&self, key: &str, reason: &'static str) -> FieldError {
        FieldError {
            field: self.name(key),
            reason,
        }
    }

    /// Raw value, marking the key used. `null` counts as absent.
    pub(crate) fn value(&self, key: &str) -> Option<&'a Value> {
        let (k, v) = self.map.get_key_value(key)?;
        self.used.borrow_mut().insert(k.as_str());
        if v.is_null() { None } else { Some(v) }
    }

    /// First present key among `keys` (aliases).
    pub(crate) fn value_any(&self, keys: &[&str]) -> Option<(&'a Value, String)> {
        let mut found = None;
        for k in keys {
            if let Some(v) = self.value(k)
                && found.is_none()
            {
                found = Some((v, self.name(k)));
            }
        }
        found
    }

    /// Text field: strings, numbers and booleans are accepted as text.
    pub(crate) fn text(&self, keys: &[&str]) -> FieldResult<String> {
        match self.value_any(keys) {
            None => Ok(None),
            Some((v, name)) => {
                let s = scalar_text(v).ok_or_else(|| FieldError {
                    field: name.clone(),
                    reason: "要是文本",
                })?;
                if s.len() > MAX_FIELD_BYTES {
                    return Err(FieldError {
                        field: name,
                        reason: "太长了",
                    });
                }
                Ok(Some(s))
            }
        }
    }

    /// Boolean field: `true`/`false`, `1`/`0`, and those as strings.
    pub(crate) fn boolean(&self, keys: &[&str]) -> FieldResult<bool> {
        match self.value_any(keys) {
            None => Ok(None),
            Some((v, name)) => parse_bool(v).map(Some).ok_or(FieldError {
                field: name,
                reason: "要是 true 或 false",
            }),
        }
    }

    /// List of text values; a single text value is accepted as a one-item list, and a
    /// comma-separated string is split when `split_commas` is set.
    pub(crate) fn text_list(
        &self,
        keys: &[&str],
        split_commas: bool,
    ) -> Result<Vec<String>, FieldError> {
        let Some((v, name)) = self.value_any(keys) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        match v {
            Value::Array(items) => {
                if items.len() > 64 {
                    return Err(FieldError {
                        field: name,
                        reason: "里的项太多了",
                    });
                }
                for item in items {
                    let s = scalar_text(item).ok_or(FieldError {
                        field: name.clone(),
                        reason: "要是文本列表",
                    })?;
                    if s.len() > MAX_FIELD_BYTES {
                        return Err(FieldError {
                            field: name,
                            reason: "太长了",
                        });
                    }
                    out.push(s);
                }
            }
            other => {
                let s = scalar_text(other).ok_or(FieldError {
                    field: name.clone(),
                    reason: "要是文本或文本列表",
                })?;
                if s.len() > MAX_FIELD_BYTES * 4 {
                    return Err(FieldError {
                        field: name,
                        reason: "太长了",
                    });
                }
                if split_commas {
                    out.extend(
                        s.split(',')
                            .map(|p| p.trim().to_owned())
                            .filter(|p| !p.is_empty())
                            .take(64),
                    );
                } else {
                    out.push(s);
                }
            }
        }
        Ok(out)
    }

    /// List of text values that together form one long text (a PEM certificate chain, given
    /// whole or line by line): no limit per item beyond `max_bytes` for all of them together
    /// (counting one byte per item for the line break that joins them), at most `max_items`.
    /// A single text value is accepted as a one-item list.
    pub(crate) fn long_text_list(
        &self,
        keys: &[&str],
        max_items: usize,
        max_bytes: usize,
    ) -> Result<Vec<String>, FieldError> {
        let Some((v, name)) = self.value_any(keys) else {
            return Ok(Vec::new());
        };
        let too_long = |name: String| FieldError {
            field: name,
            reason: "太长了",
        };
        let mut out = Vec::new();
        let mut total = 0usize;
        let items: Vec<&Value> = match v {
            Value::Array(items) => {
                if items.len() > max_items {
                    return Err(FieldError {
                        field: name,
                        reason: "里的项太多了",
                    });
                }
                items.iter().collect()
            }
            other => vec![other],
        };
        for item in items {
            let s = scalar_text(item).ok_or(FieldError {
                field: name.clone(),
                reason: "要是文本列表",
            })?;
            total = total.saturating_add(s.len()).saturating_add(1);
            if total > max_bytes.saturating_add(1) {
                return Err(too_long(name));
            }
            out.push(s);
        }
        Ok(out)
    }

    /// Nested object.
    pub(crate) fn object(&self, key: &str) -> Result<Option<Obj<'a>>, FieldError> {
        match self.value(key) {
            None => Ok(None),
            Some(Value::Object(m)) => Ok(Some(Obj::new(m, &self.name(key)))),
            Some(_) => Err(self.err(key, "要是一个对象（{…}）")),
        }
    }

    /// Whether the key exists (marks it used).
    pub(crate) fn has(&self, key: &str) -> bool {
        self.value(key).is_some()
    }

    /// Marks keys as used without reading them (fields consumed elsewhere or deliberately ignored
    /// without a notice).
    pub(crate) fn ignore(&self, keys: &[&str]) {
        for k in keys {
            let _ = self.value(k);
        }
    }

    /// Notices for every key that was not used.
    pub(crate) fn leftovers(&self, notices: &mut Vec<Notice>) {
        let used = self.used.borrow();
        for key in self.map.keys() {
            if !used.contains(key.as_str()) {
                notices.push(dropped(&self.name(key)));
            }
        }
    }
}

/// Text form of a scalar value.
pub(crate) fn scalar_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn parse_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => match n.as_u64() {
            Some(0) => Some(false),
            Some(1) => Some(true),
            _ => None,
        },
        Value::String(s) => match s.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Some(true),
            "false" | "0" | "no" | "off" | "" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Depth of a JSON value, computed without recursion.
pub(crate) fn depth_exceeds(v: &Value, max: usize) -> bool {
    let mut stack: Vec<(&Value, usize)> = vec![(v, 1)];
    while let Some((node, depth)) = stack.pop() {
        if depth > max {
            return true;
        }
        match node {
            Value::Array(items) => stack.extend(items.iter().map(|i| (i, depth + 1))),
            Value::Object(m) => stack.extend(m.values().map(|i| (i, depth + 1))),
            _ => {}
        }
    }
    false
}
