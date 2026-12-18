//! Text cleaning shared by the model and the importers.

use crate::limits::{MAX_FIELD_BYTES, MAX_NAME_CHARS, MAX_NOTICE_FIELD_CHARS, MAX_RAW_NAME_BYTES};

/// Characters that change how surrounding text is displayed without being visible: bidirectional
/// controls (which can make "abc.exe" render as "exe.cba"), zero-width characters and the BOM.
fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Result of cleaning a display name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CleanName {
    pub value: String,
    /// Characters were removed or replaced.
    pub changed: bool,
    /// The name was cut to [`MAX_NAME_CHARS`].
    pub truncated: bool,
}

/// Cleans a display name: line breaks and tabs become spaces, other control and invisible
/// formatting characters are removed, runs of white space collapse to one space, the result is
/// trimmed and cut to [`MAX_NAME_CHARS`] characters. Returns `None` when nothing printable is left.
pub(crate) fn clean_name(raw: &str) -> Option<CleanName> {
    let mut changed = false;
    let mut truncated = false;
    let input = if raw.len() > MAX_RAW_NAME_BYTES {
        truncated = true;
        truncate_bytes(raw, MAX_RAW_NAME_BYTES)
    } else {
        raw
    };
    let mut out = String::with_capacity(input.len().min(MAX_NAME_CHARS * 4));
    let mut pending_space = false;
    let mut count = 0usize;
    for c in input.chars() {
        if c.is_whitespace() {
            if c != ' ' {
                changed = true;
            }
            if !out.is_empty() {
                if pending_space {
                    changed = true;
                }
                pending_space = true;
            } else {
                changed = true;
            }
            continue;
        }
        if c.is_control() || is_invisible_format(c) || is_private_use(c) {
            changed = true;
            continue;
        }
        if count >= MAX_NAME_CHARS {
            truncated = true;
            break;
        }
        if pending_space {
            if count + 1 >= MAX_NAME_CHARS {
                truncated = true;
                break;
            }
            out.push(' ');
            count += 1;
            pending_space = false;
        }
        out.push(c);
        count += 1;
    }
    if pending_space && !truncated {
        // Trailing white space was dropped.
        changed = true;
    }
    if out.is_empty() {
        return None;
    }
    Some(CleanName {
        value: out,
        changed,
        truncated,
    })
}

fn is_private_use(c: char) -> bool {
    matches!(c, '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..='\u{FFFFD}' | '\u{100000}'..='\u{10FFFD}')
}

/// Longest prefix of `s` that is at most `max` bytes and ends on a character boundary.
pub(crate) fn truncate_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

/// A field name taken from hostile input, made safe to echo in a notice: printable ASCII only,
/// anything else replaced by `?`, cut to [`MAX_NOTICE_FIELD_CHARS`].
pub(crate) fn safe_field_name(raw: &str) -> String {
    let mut out = String::new();
    for (i, c) in raw.chars().enumerate() {
        if i >= MAX_NOTICE_FIELD_CHARS {
            out.push('…');
            break;
        }
        if c.is_ascii_graphic() {
            out.push(c);
        } else {
            out.push('?');
        }
    }
    if out.is_empty() {
        out.push('?');
    }
    out
}

/// Checks a field that ends up in an HTTP request line or header (path, Host, service name):
/// visible ASCII only, no spaces, at most [`MAX_FIELD_BYTES`].
pub(crate) fn http_token_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_FIELD_BYTES
        && value.bytes().all(|b| b.is_ascii_graphic())
}

/// Lower-case hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(
            DIGITS.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
        ));
        out.push(char::from(
            DIGITS.get(usize::from(b & 0xf)).copied().unwrap_or(b'0'),
        ));
    }
    out
}

/// A written field name or value for a sentence: sanitised (see [`safe_field_name`]) and at
/// most 24 characters, so that the sentence fits a preview note.
pub(crate) fn short_name(raw: &str) -> String {
    let safe = safe_field_name(raw);
    if safe.chars().count() <= 24 {
        safe
    } else {
        let mut cut: String = safe.chars().take(23).collect();
        cut.push('…');
        cut
    }
}

/// Text (a domain, in any script) for a sentence: without control, invisible or bidirectional
/// characters, at most 24 characters.
pub(crate) fn short_text(raw: &str) -> String {
    let clean: Vec<char> = raw
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_format(*c))
        .collect();
    if clean.len() <= 24 {
        clean.into_iter().collect()
    } else {
        let mut cut: String = clean.into_iter().take(23).collect();
        cut.push('…');
        cut
    }
}

/// For the user, when what a line holds can no longer be read or checked (a stored value that
/// does not parse, an inconsistent record): nothing an edit can fix.
pub(crate) const STORED_UNREADABLE: &str = "这条线路保存的内容读不出来，请删掉后重新导入。";

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn name_cleaning() {
        let n = clean_name("  香港\n01\t\u{202E}gpj.exe \u{200B} ").unwrap();
        assert_eq!(n.value, "香港 01 gpj.exe");
        assert!(n.changed);
        assert!(!n.truncated);
        assert!(clean_name("\u{200B}\n\t ").is_none());
        let long = "节".repeat(200);
        let n = clean_name(&long).unwrap();
        assert_eq!(n.value.chars().count(), MAX_NAME_CHARS);
        assert!(n.truncated);
        let plain = clean_name("Tokyo 1").unwrap();
        assert!(!plain.changed);
    }

    #[test]
    fn truncation_respects_boundaries() {
        assert_eq!(truncate_bytes("ab节", 3), "ab");
        assert_eq!(truncate_bytes("ab节", 5), "ab节");
    }

    #[test]
    fn field_names_are_sanitised() {
        assert_eq!(safe_field_name("de\ntour"), "de?tour");
        assert_eq!(safe_field_name(""), "?");
        assert!(safe_field_name(&"x".repeat(500)).chars().count() <= MAX_NOTICE_FIELD_CHARS + 1);
    }
}
