//! Decoded views of a text: the bytes after undoing percent-encoding and backslash escapes, each byte remembering which
//! span of the original text produced it, so a match in the view can be masked in the original.

use std::borrow::Cow;

/// A byte view of a text. `origin[i]` is the half-open byte span of the original text that produced byte `i`;
/// `None` means the identity mapping (the raw text itself).
pub(crate) struct View<'a> {
    pub bytes: Cow<'a, [u8]>,
    origin: Option<Vec<(usize, usize)>>,
}

impl<'a> View<'a> {
    pub fn raw(text: &'a str) -> Self {
        Self {
            bytes: Cow::Borrowed(text.as_bytes()),
            origin: None,
        }
    }

    fn origin_of(&self, i: usize) -> (usize, usize) {
        match &self.origin {
            Some(origin) => origin.get(i).copied().unwrap_or((i, i + 1)),
            None => (i, i + 1),
        }
    }

    /// The original span covered by view bytes `start..end` (`end` exclusive, `start < end`).
    pub fn span(&self, start: usize, end: usize) -> (usize, usize) {
        let first = self.origin_of(start);
        let last = self.origin_of(end.saturating_sub(1).max(start));
        (first.0, last.1.max(first.1))
    }

    /// The view with one more layer of escapes undone, or `None` when nothing in it is escaped.
    pub fn decoded(&self) -> Option<View<'static>> {
        let b: &[u8] = &self.bytes;
        if !b.iter().any(|&c| c == b'%' || c == b'\\') {
            return None;
        }
        let mut out = Vec::with_capacity(b.len());
        let mut origin = Vec::with_capacity(b.len());
        let mut changed = false;
        let mut i = 0;
        while i < b.len() {
            if let Some((decoded, used)) = decode_at(b, i) {
                let span = (self.origin_of(i).0, self.origin_of(i + used - 1).1);
                for byte in decoded {
                    out.push(byte);
                    origin.push(span);
                }
                changed = true;
                i += used;
            } else {
                out.push(b[i]);
                origin.push(self.origin_of(i));
                i += 1;
            }
        }
        changed.then_some(View {
            bytes: Cow::Owned(out),
            origin: Some(origin),
        })
    }
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn hex_byte(b: &[u8], at: usize) -> Option<u8> {
    Some(hex(*b.get(at)?)? << 4 | hex(*b.get(at + 1)?)?)
}

fn hex_u16(b: &[u8], at: usize) -> Option<u16> {
    let hi = u16::from(hex_byte(b, at)?);
    let lo = u16::from(hex_byte(b, at + 2)?);
    Some(hi << 8 | lo)
}

/// One escape at `i`: the bytes it stands for and how many input bytes it used.
fn decode_at(b: &[u8], i: usize) -> Option<(Vec<u8>, usize)> {
    match b.get(i)? {
        b'%' => Some((vec![hex_byte(b, i + 1)?], 3)),
        b'\\' => match b.get(i + 1)? {
            b'u' => {
                let unit = hex_u16(b, i + 2)?;
                let (ch, used) = if (0xD800..0xDC00).contains(&unit) {
                    // A high surrogate needs its low half (U+1F600 is written as two escapes, D83D then DE00).
                    if b.get(i + 6) != Some(&b'\\') || b.get(i + 7) != Some(&b'u') {
                        return None;
                    }
                    let low = hex_u16(b, i + 8)?;
                    if !(0xDC00..0xE000).contains(&low) {
                        return None;
                    }
                    let code =
                        0x10000 + ((u32::from(unit) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
                    (char::from_u32(code)?, 12)
                } else {
                    (char::from_u32(u32::from(unit))?, 6)
                };
                let mut buf = [0u8; 4];
                Some((ch.encode_utf8(&mut buf).as_bytes().to_vec(), used))
            }
            b'x' => Some((vec![hex_byte(b, i + 2)?], 4)),
            b'"' => Some((vec![b'"'], 2)),
            b'\\' => Some((vec![b'\\'], 2)),
            b'/' => Some((vec![b'/'], 2)),
            b'\'' => Some((vec![b'\''], 2)),
            b'n' => Some((vec![b'\n'], 2)),
            b'r' => Some((vec![b'\r'], 2)),
            b't' => Some((vec![b'\t'], 2)),
            _ => None,
        },
        _ => None,
    }
}

/// Percent-decodes a string; `None` when nothing was encoded or the result is not UTF-8.
pub(crate) fn percent_decoded(text: &str) -> Option<String> {
    let b = text.as_bytes();
    if !b.contains(&b'%') {
        return None;
    }
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let mut changed = false;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(byte) = hex_byte(b, i + 1)
        {
            out.push(byte);
            i += 3;
            changed = true;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    if !changed {
        return None;
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_of(view: &View<'_>) -> String {
        String::from_utf8_lossy(&view.bytes).into_owned()
    }

    #[test]
    fn percent_json_and_backslash_escapes_decode_with_origins() {
        // a %2B b + c \" d \\ e \/ f
        let raw = "a%2Bb\\u002Bc\\\"d\\\\e\\/f";
        let view = View::raw(raw);
        let decoded = view.decoded().unwrap();
        assert_eq!(text_of(&decoded), "a+b+c\"d\\e/f");
        // The '+' from "%2B" maps back to the three bytes "%2B".
        assert_eq!(decoded.span(1, 2), (1, 4));
        // "b", the six-byte escape and "c" span the raw bytes 4..12.
        assert_eq!(decoded.span(2, 5), (4, 12));
    }

    #[test]
    fn surrogate_pairs_and_bad_escapes() {
        // A surrogate pair, a lone high surrogate, bad percent and backslash escapes.
        let view = View::raw("\\uD83D\\uDE00 \\uD83D x %zz \\q %4");
        let decoded = view.decoded().unwrap();
        assert_eq!(text_of(&decoded), "\u{1F600} \\uD83D x %zz \\q %4");
        assert!(View::raw("plain text").decoded().is_none());
        assert!(View::raw("100% sure \\ no").decoded().is_none());
    }

    #[test]
    fn double_encoding_needs_two_layers() {
        let view = View::raw("x%2540y");
        let once = view.decoded().unwrap();
        assert_eq!(text_of(&once), "x%40y");
        let twice = once.decoded().unwrap();
        assert_eq!(text_of(&twice), "x@y");
        assert_eq!(twice.span(1, 2), (1, 6));
    }

    #[test]
    fn percent_decoding_of_values() {
        assert_eq!(percent_decoded("p%40ss%2Bw").as_deref(), Some("p@ss+w"));
        assert_eq!(percent_decoded("plain"), None);
        assert_eq!(percent_decoded("%FF"), None);
    }
}
