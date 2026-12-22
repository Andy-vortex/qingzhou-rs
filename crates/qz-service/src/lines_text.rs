//! Qingzhou's own line text: lines together with their settings.
//!
//! ```json
//! {
//!   "format": "qingzhou-lines",
//!   "version": 1,
//!   "lines": [
//!     {
//!       "link": "trojan://…",
//!       "name": "家里",
//!       "verification": { "type": "follow_domain", "domain": "home.example.net", "grace_minutes": 15 },
//!       "via_relay": true,
//!       "pinned": true
//!     },
//!     { "outbound": { "type": "wireguard", … } }
//!   ]
//! }
//! ```
//!
//! Every line has exactly one of `link` (one share link, or the text of one WireGuard `.conf` or OpenVPN `.ovpn`),
//! `outbound` (one sing-box outbound or endpoint object) and `config` (a sing-box configuration
//! fragment, an object with `outbounds` and/or `endpoints` arrays, for lines made of more than one
//! outbound such as Shadowsocks over ShadowTLS); all are read by the ordinary import, and must
//! give exactly one line.
//! The optional settings are those of the line list: `name`, `verification` (exactly the
//! protocol's `LineVerifyMode`), `via_relay`, `pinned`, and `grace_minutes` as a shorthand for the
//! grace period of a `follow_domain` check. Unknown fields are ignored; a known field with a value
//! that is not acceptable makes that line fail, naming the field. Lines are imported in the order
//! given. See the qz-proto README, "轻舟线路文本".

use qz_node::{DisplayName, FailureKind, ImportEntry, ImportFailure, ImportOptions, ImportReport};
use qz_proto::{ImportedSettings, LineVerifyMode, Validate};
use serde_json::{Map, Value};

/// The format marker.
pub(crate) const FORMAT: &str = "qingzhou-lines";
/// The only version understood.
pub(crate) const VERSION: u64 = 1;
/// Most lines in one text (the preview's own limit applies as well).
const MAX_LINES: usize = qz_proto::limits::MAX_PREVIEW_ENTRIES;
/// Where a line comes from: exactly one of these.
const SOURCES: [&str; 3] = ["link", "outbound", "config"];

/// A parsed line text: the ordinary import report plus each entry's settings.
#[derive(Debug)]
pub(crate) struct Parsed {
    pub report: ImportReport,
    pub settings: Vec<Option<ImportedSettings>>,
}

fn failed(kind: FailureKind, message: impl Into<String>) -> ImportEntry {
    ImportEntry::Failed(ImportFailure {
        kind,
        message: message.into(),
        excerpt: String::new(),
    })
}

/// `None` when `text` is not a Qingzhou line text (the ordinary import then reads it).
/// `Some(Err)` when it is one this version cannot read as a whole.
pub(crate) fn parse(text: &str, options: &ImportOptions) -> Option<Result<Parsed, String>> {
    let trimmed = text.trim_start();
    if !trimmed.starts_with('{') {
        return None;
    }
    let value: Value = serde_json::from_str(trimmed).ok()?;
    let doc = value.as_object()?;
    if doc.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return None;
    }
    Some(parse_doc(doc, options))
}

fn parse_doc(doc: &Map<String, Value>, options: &ImportOptions) -> Result<Parsed, String> {
    match doc.get("version").and_then(Value::as_u64) {
        Some(VERSION) => {}
        Some(v) => return Err(crate::text::lines_text_version(v)),
        None => return Err(crate::text::LINES_TEXT_NO_VERSION.to_owned()),
    }
    let Some(lines) = doc.get("lines").and_then(Value::as_array) else {
        return Err(crate::text::LINES_TEXT_NO_LINES.to_owned());
    };
    let mut report = ImportReport {
        format: Some(qz_node::SourceFormat::ShareLink),
        ..ImportReport::default()
    };
    let mut settings = Vec::new();
    // One more than the preview shows, so the preview reports the rest as left out.
    for line in lines.iter().take(MAX_LINES + 1) {
        let (entry, s) = parse_line(line, options);
        report.entries.push(entry);
        settings.push(s);
    }
    Ok(Parsed { report, settings })
}

/// One line: its entry (a node, or why it fails) and its settings.
fn parse_line(line: &Value, options: &ImportOptions) -> (ImportEntry, Option<ImportedSettings>) {
    let field_error = |field: &str| {
        (
            failed(
                FailureKind::InvalidField,
                crate::text::lines_text_field(field),
            ),
            None,
        )
    };
    let Some(obj) = line.as_object() else {
        return (
            failed(FailureKind::Malformed, crate::text::LINES_TEXT_NOT_OBJECT),
            None,
        );
    };
    let given: Vec<&str> = SOURCES
        .iter()
        .copied()
        .filter(|key| obj.get(*key).is_some_and(|v| !v.is_null()))
        .collect();
    let source_field = match given.as_slice() {
        [one] => *one,
        [] => {
            return (
                failed(FailureKind::MissingField, crate::text::LINES_TEXT_NO_SOURCE),
                None,
            );
        }
        _ => {
            return (
                failed(
                    FailureKind::InvalidField,
                    crate::text::lines_text_several_sources(&given),
                ),
                None,
            );
        }
    };
    let source = match (source_field, obj.get(source_field)) {
        ("link", Some(Value::String(link))) => link.clone(),
        ("outbound", Some(Value::Object(outbound))) => {
            let section = match outbound.get("type").and_then(Value::as_str) {
                Some("wireguard" | "openvpn-client") => "endpoints",
                _ => "outbounds",
            };
            let mut wrapper = Map::new();
            wrapper.insert(
                section.to_owned(),
                Value::Array(vec![Value::Object(outbound.clone())]),
            );
            Value::Object(wrapper).to_string()
        }
        // A configuration fragment: its `outbounds` and `endpoints` arrays, nothing else.
        ("config", Some(Value::Object(config))) => {
            let mut fragment = Map::new();
            for section in ["outbounds", "endpoints"] {
                match config.get(section) {
                    None | Some(Value::Null) => {}
                    Some(Value::Array(items)) => {
                        fragment.insert(section.to_owned(), Value::Array(items.clone()));
                    }
                    Some(_) => return field_error(&format!("config.{section}")),
                }
            }
            if fragment.is_empty() {
                return field_error("config");
            }
            Value::Object(fragment).to_string()
        }
        (field, _) => return field_error(field),
    };

    // Settings first: a wrong value fails the line without reading its secrets any further.
    let name = match obj.get("name") {
        None | Some(Value::Null) => None,
        Some(Value::String(n)) => match DisplayName::new(n) {
            Ok(n) => Some(n),
            Err(_) => return field_error("name"),
        },
        Some(_) => return field_error("name"),
    };
    let bool_field = |key: &str| -> Result<Option<bool>, ()> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(()),
        }
    };
    let Ok(via_relay) = bool_field("via_relay") else {
        return field_error("via_relay");
    };
    let Ok(pinned) = bool_field("pinned") else {
        return field_error("pinned");
    };
    let mut verification = match obj.get("verification") {
        None | Some(Value::Null) => None,
        Some(v) => match serde_json::from_value::<LineVerifyMode>(v.clone()) {
            Ok(mode) => Some(mode),
            Err(_) => return field_error("verification"),
        },
    };
    match obj.get("grace_minutes") {
        None | Some(Value::Null) => {}
        Some(v) => {
            let Some(minutes) = v.as_u64().and_then(|m| u32::try_from(m).ok()) else {
                return field_error("grace_minutes");
            };
            match &mut verification {
                Some(LineVerifyMode::FollowDomain { grace_minutes, .. }) => {
                    *grace_minutes = Some(minutes);
                }
                _ => {
                    return (
                        failed(
                            FailureKind::InvalidField,
                            crate::text::LINES_TEXT_GRACE_ALONE,
                        ),
                        None,
                    );
                }
            }
        }
    }
    if let Some(mode) = &verification
        && let Err(e) = mode.validate()
    {
        let path = if e.path.is_empty() {
            "verification".to_owned()
        } else {
            format!("verification.{}", e.path)
        };
        return field_error(&path);
    }

    let mut parsed = qz_node::import_text(&source, options);
    let entry = match parsed.entries.len() {
        0 => failed(
            FailureKind::UnknownFormat,
            crate::text::lines_text_nothing(source_field),
        ),
        1 => parsed.entries.remove(0),
        _ => failed(
            FailureKind::InvalidField,
            crate::text::lines_text_one_only(source_field),
        ),
    };
    let entry = match (entry, name) {
        (ImportEntry::Node(mut node), Some(name)) => {
            node.draft.name = name;
            ImportEntry::Node(node)
        }
        (entry, _) => entry,
    };
    let settings = (verification.is_some() || via_relay.is_some() || pinned.is_some()).then_some(
        ImportedSettings {
            verification,
            via_relay,
            pinned,
        },
    );
    (entry, settings)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;

    fn options() -> ImportOptions {
        ImportOptions::manual()
    }

    #[test]
    fn other_texts_are_left_to_the_ordinary_import() {
        for text in [
            "trojan://fake@203.0.113.10:443#a",
            r#"{"outbounds":[]}"#,
            r#"{"format":"something-else","version":1}"#,
            "not json {",
        ] {
            assert!(parse(text, &options()).is_none(), "{text}");
        }
    }

    #[test]
    fn a_newer_version_is_refused_as_a_whole() {
        let r = parse(
            r#"{"format":"qingzhou-lines","version":2,"lines":[]}"#,
            &options(),
        );
        assert!(matches!(r, Some(Err(_))));
    }
}
