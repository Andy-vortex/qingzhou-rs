//! Small read-only helpers over `serde_json::Value` that never panic, whatever shape they are given.

use serde_json::{Map, Value};

pub(crate) type Obj = Map<String, Value>;

/// The string under `key`, when `obj` is an object holding a string there.
pub(crate) fn str_of<'a>(obj: Option<&'a Obj>, key: &str) -> Option<&'a str> {
    obj?.get(key)?.as_str()
}

/// The integer under `key`, when it is a JSON integer that fits an `i32` (what System.Text.Json's `TryGetValue<int>` accepts).
pub(crate) fn int_of(obj: Option<&Obj>, key: &str) -> Option<i64> {
    as_int(obj?.get(key)?)
}

/// A JSON integer that fits an `i32`.
pub(crate) fn as_int(value: &Value) -> Option<i64> {
    let n = value.as_i64()?;
    (i64::from(i32::MIN)..=i64::from(i32::MAX))
        .contains(&n)
        .then_some(n)
}

/// True only when `key` holds the boolean `true`.
pub(crate) fn bool_true(obj: Option<&Obj>, key: &str) -> bool {
    matches!(obj.and_then(|o| o.get(key)), Some(Value::Bool(true)))
}

/// The strings of an array (other items skipped), or the string itself.
pub(crate) fn strings(value: Option<&Value>) -> Vec<&str> {
    match value {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        Some(Value::String(s)) => vec![s.as_str()],
        _ => Vec::new(),
    }
}

/// The integers of an array, other items as -1.
pub(crate) fn ints(items: &[Value]) -> Vec<i64> {
    items.iter().map(|v| as_int(v).unwrap_or(-1)).collect()
}

/// The object has exactly these keys, no more and no fewer.
pub(crate) fn exactly(obj: &Obj, keys: &[&str]) -> bool {
    obj.len() == keys.len() && keys.iter().all(|k| obj.contains_key(*k))
}

/// A JSON array of exactly these strings, in this order, compared byte for byte.
pub(crate) fn exact_strings<S: AsRef<str>>(value: Option<&Value>, expected: &[S]) -> bool {
    match value {
        Some(Value::Array(items)) => {
            items.len() == expected.len()
                && items
                    .iter()
                    .zip(expected)
                    .all(|(item, want)| item.as_str() == Some(want.as_ref()))
        }
        _ => false,
    }
}

/// The objects in an array, other items skipped.
pub(crate) fn objects(value: Option<&Value>) -> Vec<&Obj> {
    match value {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_object).collect(),
        _ => Vec::new(),
    }
}

/// The array's length, when it is an array.
pub(crate) fn array_len(value: Option<&Value>) -> Option<usize> {
    value?.as_array().map(Vec::len)
}

/// Every node of the tree, depth first, without recursion (so any nesting depth is safe). Stops after `limit` nodes and
/// reports whether it had to.
pub(crate) fn walk(root: &Value, limit: usize) -> (Vec<&Value>, bool) {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if out.len() >= limit {
            return (out, true);
        }
        out.push(node);
        match node {
            Value::Object(map) => stack.extend(map.values().rev()),
            Value::Array(items) => stack.extend(items.iter().rev()),
            _ => {}
        }
    }
    (out, false)
}
