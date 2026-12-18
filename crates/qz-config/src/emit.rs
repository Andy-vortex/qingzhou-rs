//! The bytes written to the core's stdin, and the guarantee that those very bytes are what was validated.

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::builder::{BuildOptions, build};
use crate::error::{EmitError, Rejected};
use crate::validator::{Expectation, validate};

/// Compact UTF-8 JSON without a byte order mark: what the core reads from stdin.
pub fn to_stdin_bytes(config: &Value) -> Vec<u8> {
    // Serializing a `Value` into memory cannot fail (its keys are strings and there is no I/O).
    serde_json::to_vec(config).unwrap_or_default()
}

/// Parses bytes the way the validator must see them: UTF-8 without a BOM, one JSON value, no duplicate key in any object
/// (sing-box and serde_json would not agree on which duplicate wins), at most 128 levels deep.
pub fn parse_strict(bytes: &[u8]) -> Result<Value, Rejected> {
    let refuse = |why: String| Rejected {
        problems: vec![why],
    };
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(refuse("配置不能以 BOM 开头".into()));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| refuse("配置必须是 UTF-8".into()))?;
    let mut de = serde_json::Deserializer::from_str(text);
    let strict = StrictValue::deserialize(&mut de)
        .map_err(|e| refuse(format!("配置不是合规的 JSON：{e}")))?;
    de.end()
        .map_err(|e| refuse(format!("配置不是合规的 JSON：{e}")))?;
    Ok(strict.0)
}

/// Validates exactly these bytes and, when they pass, returns them unchanged for the core.
pub fn validate_bytes(bytes: Vec<u8>, expect: &Expectation) -> Result<Vec<u8>, Rejected> {
    let parsed = parse_strict(&bytes)?;
    let problems = validate(&parsed, expect);
    if problems.is_empty() {
        Ok(bytes)
    } else {
        Err(Rejected { problems })
    }
}

/// Serializes a configuration and validates the serialized bytes (parsed back), so what is checked is what is written.
pub fn emit(config: &Value, expect: &Expectation) -> Result<Vec<u8>, Rejected> {
    validate_bytes(to_stdin_bytes(config), expect)
}

/// Builds, serializes and validates in one step; the expectation comes from the same options (as the app passes the
/// same lists to both). Returns the bytes for the core's stdin.
pub fn build_and_emit(options: &BuildOptions) -> Result<Vec<u8>, EmitError> {
    let config = build(options)?;
    Ok(emit(&config, &Expectation::for_options(options))?)
}

struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(StrictValue)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("not a finite number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(StrictValue(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Value, A::Error> {
        let mut map = Map::new();
        while let Some(key) = access.next_key::<String>()? {
            let StrictValue(value) = access.next_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(de::Error::custom(format!("duplicate key {key:?}")));
            }
        }
        Ok(Value::Object(map))
    }
}
