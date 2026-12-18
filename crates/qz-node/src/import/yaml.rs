//! A bounded YAML reader on top of the `saphyr-parser` event stream.
//!
//! It builds a JSON value tree with every scalar as a string (callers convert by field), never
//! expands aliases (an alias becomes `null`, so "billion laughs" documents stay small), and stops at
//! the depth and event limits. Only the first document of a stream is read.

use std::panic::{AssertUnwindSafe, catch_unwind};

use saphyr_parser::{Event, Parser};
use serde_json::{Map, Value};

use crate::limits::{MAX_DEPTH, MAX_FIELD_BYTES, MAX_YAML_EVENTS};

/// Why a YAML document could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum YamlError {
    Syntax { line: usize },
    TooDeep,
    TooLarge,
    ParserFailure,
}

impl YamlError {
    pub(crate) fn message(&self) -> String {
        match self {
            YamlError::Syntax { line } => format!("YAML 写得不对（大约在第 {line} 行）。"),
            YamlError::TooDeep => "YAML 的层次太深。".to_owned(),
            YamlError::TooLarge => "YAML 里的项太多。".to_owned(),
            YamlError::ParserFailure => "YAML 读不出来。".to_owned(),
        }
    }
}

enum Frame {
    Seq(Vec<Value>),
    Map(Map<String, Value>, Option<Option<String>>),
}

/// Longest scalar kept; longer scalars become `null` (no field we read is that long).
const MAX_SCALAR_BYTES: usize = MAX_FIELD_BYTES * 16;

/// Parses the first YAML document of `text` into a value tree.
pub(crate) fn parse(text: &str) -> Result<Value, YamlError> {
    // The parser is third-party code: a panic in it must not take the importer down.
    catch_unwind(AssertUnwindSafe(|| parse_inner(text))).unwrap_or(Err(YamlError::ParserFailure))
}

fn parse_inner(text: &str) -> Result<Value, YamlError> {
    let mut parser = Parser::new_from_str(text);
    let mut stack: Vec<Frame> = Vec::new();
    let mut events = 0usize;
    let mut root: Option<Value> = None;
    while let Some(next) = parser.next_event() {
        events += 1;
        if events > MAX_YAML_EVENTS {
            return Err(YamlError::TooLarge);
        }
        let (event, span) = next.map_err(|e| YamlError::Syntax {
            line: e.marker().line(),
        })?;
        let _ = span;
        let value = match event {
            Event::StreamStart | Event::DocumentStart(_) | Event::Nothing => continue,
            Event::DocumentEnd | Event::StreamEnd => {
                if root.is_some() || stack.is_empty() {
                    break;
                }
                continue;
            }
            Event::SequenceStart(..) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(YamlError::TooDeep);
                }
                stack.push(Frame::Seq(Vec::new()));
                continue;
            }
            Event::MappingStart(..) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(YamlError::TooDeep);
                }
                stack.push(Frame::Map(Map::new(), None));
                continue;
            }
            Event::SequenceEnd => match stack.pop() {
                Some(Frame::Seq(items)) => Value::Array(items),
                _ => return Err(YamlError::ParserFailure),
            },
            Event::MappingEnd => match stack.pop() {
                Some(Frame::Map(map, _)) => Value::Object(map),
                _ => return Err(YamlError::ParserFailure),
            },
            Event::Scalar(text, ..) => {
                if text.len() > MAX_SCALAR_BYTES {
                    Value::Null
                } else {
                    Value::String(text.into_owned())
                }
            }
            Event::Alias(_) => Value::Null,
        };
        match stack.last_mut() {
            None => {
                root = Some(value);
            }
            Some(Frame::Seq(items)) => items.push(value),
            Some(Frame::Map(map, pending)) => match pending.take() {
                None => {
                    // This value is a key. Only scalar keys are usable; others are skipped.
                    *pending = Some(match value {
                        Value::String(s) => Some(s),
                        _ => None,
                    });
                }
                Some(Some(key)) => {
                    // The first occurrence of a duplicate key wins.
                    map.entry(key).or_insert(value);
                }
                Some(None) => {}
            },
        }
    }
    root.ok_or(YamlError::Syntax { line: 1 })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn basic() {
        let v = parse("proxies:\n  - name: a\n    port: 443\n    alpn: [h2, h3]\n").unwrap();
        assert_eq!(v["proxies"][0]["name"], "a");
        assert_eq!(v["proxies"][0]["port"], "443");
        assert_eq!(v["proxies"][0]["alpn"][1], "h3");
    }

    #[test]
    fn aliases_are_not_expanded() {
        let mut doc = String::from("a: &a [x, x, x, x, x, x, x, x, x, x]\n");
        let mut prev = 'a';
        for c in 'b'..='z' {
            doc.push_str(&format!("{c}: &{c} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]\n"));
            prev = c;
        }
        let v = parse(&doc).unwrap();
        assert_eq!(v["z"][0], Value::Null);
    }

    #[test]
    fn depth_limit() {
        let deep = "[".repeat(200) + &"]".repeat(200);
        assert_eq!(parse(&deep), Err(YamlError::TooDeep));
    }

    #[test]
    fn syntax_error() {
        assert!(parse("a: [1, 2\nb: }").is_err());
    }
}
