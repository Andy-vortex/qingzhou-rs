//! Lenient base64 engines: padding optional, trailing bits tolerated (share links are produced by
//! many encoders that differ on both).

use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

const LENIENT: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_encode_padding(true)
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(true);

/// Standard alphabet, padding optional.
pub(crate) const STANDARD_LENIENT: GeneralPurpose =
    GeneralPurpose::new(&alphabet::STANDARD, LENIENT);

/// URL-safe alphabet, padding optional.
pub(crate) const URL_LENIENT: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, LENIENT);

/// Decodes base64 in either alphabet, ignoring ASCII white space. Returns `None` for anything that
/// is not base64, or when the decoded size would exceed `max_out`.
pub(crate) fn decode_any(input: &str, max_out: usize) -> Option<Vec<u8>> {
    use base64::Engine;
    // Decoded output is at most 3/4 of the input; refuse before allocating.
    if input.len() / 4 * 3 > max_out.saturating_add(3) {
        return None;
    }
    let mut compact = String::with_capacity(input.len());
    let mut url = false;
    let mut std = false;
    for c in input.chars() {
        match c {
            ' ' | '\t' | '\r' | '\n' => {}
            'A'..='Z' | 'a'..='z' | '0'..='9' | '=' => compact.push(c),
            '+' | '/' => {
                std = true;
                compact.push(c);
            }
            '-' | '_' => {
                url = true;
                compact.push(c);
            }
            _ => return None,
        }
    }
    if compact.is_empty() || (url && std) {
        return None;
    }
    // Padding may only appear at the end.
    let body = compact.trim_end_matches('=');
    if body.contains('=') || compact.len() - body.len() > 2 {
        return None;
    }
    let engine = if url { &URL_LENIENT } else { &STANDARD_LENIENT };
    let out = engine.decode(body).ok()?;
    (out.len() <= max_out).then_some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn decodes_variants() {
        assert_eq!(decode_any("aGVsbG8", 100).unwrap(), b"hello");
        assert_eq!(decode_any("aGVsbG8=", 100).unwrap(), b"hello");
        assert_eq!(decode_any("aGVs\nbG8=\n", 100).unwrap(), b"hello");
        assert_eq!(decode_any("-_-_", 100).unwrap(), vec![0xfb, 0xff, 0xbf]);
        assert!(decode_any("+/-_", 100).is_none());
        assert!(decode_any("aGVsbG8=x", 100).is_none());
        assert!(decode_any("aGVsbG8", 2).is_none());
        assert!(decode_any("", 2).is_none());
        assert!(decode_any("a b c 中", 100).is_none());
    }
}
