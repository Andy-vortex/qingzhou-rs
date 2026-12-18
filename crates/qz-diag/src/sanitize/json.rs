//! Structured cleaning of JSON: every string, key and number is cleaned on its own, so masking can never break the
//! document's structure, and values under secret-looking keys are hidden whole.

use serde_json::{Map, Value};

use super::rules::{is_inert_value, is_placeholder, is_secret_key, is_server_key, key_words};
use super::{Sanitizer, Scope, Tag};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyClass {
    Plain,
    /// Under a secret-looking key: every string and number below is hidden whole (booleans and null stay).
    Secret,
    /// Under a server-looking key: a string is cleaned, and if nothing in it was registered it is hidden whole.
    Server,
}

fn classify(key: &str) -> KeyClass {
    if is_secret_key(key) {
        KeyClass::Secret
    } else if is_server_key(key) {
        KeyClass::Server
    } else {
        KeyClass::Plain
    }
}

fn is_address_key(key: &str) -> bool {
    key_words(key)
        .last()
        .is_some_and(|w| matches!(w.as_str(), "address" | "addr" | "addresses"))
}

/// The text without the placeholders the sanitizer inserts.
fn strip_placeholders(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('<') {
        out.push_str(&rest[..open]);
        let after = &rest[open..];
        match after.find('>') {
            Some(close) if is_placeholder(&after[..=close]) => rest = &after[close + 1..],
            _ => {
                out.push('<');
                rest = &after[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

impl Sanitizer {
    /// Cleans a JSON value structurally:
    /// - object keys are cleaned like text (two keys that clean to the same text are kept apart with a `#2` suffix);
    /// - under a secret-looking key (`password`, `private_key`, `ssKey`, `uuid`, `token`, `secrets`, ...) every string and
    ///   number below, at any depth, becomes a placeholder;
    /// - under a server-looking key (`server`, `server_name`, `host`, `sni`, `ip`, `exitIp`, `url`, `peers`, ...) a string
    ///   is cleaned, and hidden whole when nothing registered was found in it;
    /// - every other string is cleaned like text; a number equal to a registered value becomes its placeholder.
    pub fn clean_json(&self, value: &Value) -> Value {
        self.clean_json_with(value, Scope::All)
    }

    /// [`Sanitizer::clean_json`] hiding what `scope` asks for. With [`Scope::KeepServers`] strings under server-looking
    /// keys are cleaned like any other string (their addresses stay), everything else is as with [`Scope::All`].
    pub fn clean_json_with(&self, value: &Value, scope: Scope) -> Value {
        self.json_value(value, KeyClass::Plain, scope)
    }

    /// Parses `text` as JSON and cleans it structurally (compact output); text that is not JSON is cleaned as text.
    pub fn clean_json_text(&self, text: &str) -> String {
        match serde_json::from_str::<Value>(text) {
            Ok(value) => {
                serde_json::to_string(&self.clean_json(&value)).unwrap_or_else(|_| self.clean(text))
            }
            Err(_) => self.clean(text),
        }
    }

    fn json_value(&self, value: &Value, class: KeyClass, scope: Scope) -> Value {
        match value {
            Value::Null | Value::Bool(_) => value.clone(),
            Value::Number(n) => {
                let text = n.to_string();
                if class == KeyClass::Secret {
                    Value::String(self.label_text(Tag::Secret, &text))
                } else {
                    self.registered_label(&text, scope)
                        .map_or_else(|| value.clone(), Value::String)
                }
            }
            Value::String(s) => Value::String(match class {
                KeyClass::Plain => self.clean_with(s, scope),
                _ if is_inert_value(s) => s.clone(),
                KeyClass::Secret => self.label_text(Tag::Secret, s),
                KeyClass::Server if scope == Scope::KeepServers => self.clean_with(s, scope),
                KeyClass::Server => {
                    // "<server-…>:53" and "[<server-…>]:443" stay readable; anything with words left over (an unregistered
                    // host in a URL, say) is hidden whole.
                    let cleaned = self.clean(s);
                    if cleaned == *s
                        || strip_placeholders(&cleaned)
                            .chars()
                            .any(char::is_alphabetic)
                    {
                        self.label_text(Tag::Server, s)
                    } else {
                        cleaned
                    }
                }
            }),
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|item| self.json_value(item, class, scope))
                    .collect(),
            ),
            Value::Object(map) => {
                let mut out = Map::new();
                for (key, item) in map {
                    let item_class = match class {
                        KeyClass::Secret => KeyClass::Secret,
                        // In an object under a server-looking key (a WireGuard peer, say) "address" is the server.
                        KeyClass::Server if is_address_key(key) => KeyClass::Server,
                        _ => classify(key),
                    };
                    let mut cleaned_key = self.clean_with(key, scope);
                    if out.contains_key(&cleaned_key) {
                        let base = cleaned_key.clone();
                        let mut n = 2usize;
                        while out.contains_key(&cleaned_key) {
                            cleaned_key = format!("{base}#{n}");
                            n += 1;
                        }
                    }
                    out.insert(cleaned_key, self.json_value(item, item_class, scope));
                }
                Value::Object(out)
            }
        }
    }
}
