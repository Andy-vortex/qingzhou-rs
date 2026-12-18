//! Small helpers shared by the modules: time conversions, random identifiers, text trimming and
//! masking of the machine's real address.

use std::sync::{Mutex, MutexGuard, PoisonError};

use qz_engine::Timestamp as EngineTime;
use qz_proto::Timestamp;
use time::{OffsetDateTime, UtcOffset};

/// Locks a mutex, recovering the data when a previous holder panicked (library code never
/// panics, so a poisoned lock still holds the last consistent state).
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Engine time to protocol time, clamped into the range the protocol accepts.
pub(crate) fn to_proto_time(t: EngineTime) -> Timestamp {
    Timestamp(t.unix_millis().clamp(0, qz_proto::limits::MAX_TIMESTAMP_MS))
}

/// An `OffsetDateTime` as Unix milliseconds, clamped into the protocol range.
pub(crate) fn offset_to_proto(at: OffsetDateTime) -> Timestamp {
    let ms = at.unix_timestamp_nanos() / 1_000_000;
    let ms = i64::try_from(ms).unwrap_or(0);
    Timestamp(ms.clamp(0, qz_proto::limits::MAX_TIMESTAMP_MS))
}

/// Unix milliseconds as an `OffsetDateTime` in `offset`.
pub(crate) fn millis_to_offset(ms: i64, offset: UtcOffset) -> OffsetDateTime {
    let nanos = i128::from(ms).saturating_mul(1_000_000);
    OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
        .to_offset(offset)
}

const ID_ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const SECRET_ALPHABET: &[u8; 62] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn random_from(alphabet: &[u8], len: usize) -> Option<String> {
    let n = alphabet.len();
    // Rejection sampling keeps the draw uniform.
    let limit = 256 - (256 % n);
    let mut out = String::with_capacity(len);
    for _ in 0..16 {
        let mut buf = [0u8; 64];
        getrandom::fill(&mut buf).ok()?;
        for b in buf {
            if out.len() == len {
                return Some(out);
            }
            if usize::from(b) < limit {
                let c = alphabet.get(usize::from(b) % n)?;
                out.push(char::from(*c));
            }
        }
        if out.len() == len {
            return Some(out);
        }
    }
    None
}

/// A random identifier for previews and exports: 20 characters of `a-z0-9`.
pub(crate) fn random_id() -> Option<String> {
    random_from(ID_ALPHABET, 20)
}

/// A random controller secret: 48 characters of `A-Za-z0-9` (at least the 32 the
/// configuration requires).
pub(crate) fn random_secret() -> Option<String> {
    random_from(SECRET_ALPHABET, 48)
}

/// Cuts text to at most `max` characters, adding `…` when it was cut.
pub(crate) fn cut(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// One line: control characters (including line breaks) become spaces, then cut to `max`
/// characters. Empty input becomes `fallback`.
pub(crate) fn one_line(text: &str, max: usize, fallback: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .filter(|c| !is_bidi_control(*c))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        cut(trimmed, max)
    }
}

/// Bidirectional and invisible formatting characters the protocol refuses in text fields.
fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}'
    )
}

/// Replaces every whole-token occurrence of each address in `real_ips` with its masked form.
/// The machine's real public address never leaves the service unmasked.
pub(crate) fn mask_real_ips(text: &str, real_ips: &[String]) -> String {
    let mut out = text.to_owned();
    for ip in real_ips {
        let Some(masked) = qz_proto::mask_ip(ip) else {
            continue;
        };
        out = replace_token(&out, ip, &masked);
    }
    out
}

/// Replaces `needle` where it is not part of a longer number or word.
fn replace_token(text: &str, needle: &str, with: &str) -> String {
    if needle.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(needle) {
        let (before, after) = rest.split_at(pos);
        let tail = after.get(needle.len()..).unwrap_or_default();
        let prev = before.chars().last().or_else(|| out.chars().last());
        let next = tail.chars().next();
        let boundary = |c: Option<char>| {
            c.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == ':'))
        };
        out.push_str(before);
        if boundary(prev) && boundary(next) {
            out.push_str(with);
        } else {
            out.push_str(needle);
        }
        rest = tail;
    }
    out.push_str(rest);
    out
}

/// The Windows version, such as "Windows 10.0.26100", when it can be read.
pub(crate) fn os_version() -> Option<String> {
    qz_winsys::sysinfo::os_version()
        .ok()
        .map(|v| format!("Windows {}.{}.{}", v.major, v.minor, v.build))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn masking_only_hits_whole_addresses() {
        let ips = vec!["198.51.100.7".to_owned()];
        assert_eq!(
            mask_real_ips("出口是 198.51.100.7，不是 198.51.100.70", &ips),
            "出口是 198.51.x.x，不是 198.51.100.70"
        );
        assert_eq!(mask_real_ips("198.51.100.7", &ips), "198.51.x.x");
    }

    #[test]
    fn ids_and_secrets_have_the_promised_shape() {
        let id = random_id().unwrap();
        assert_eq!(id.len(), 20);
        assert!(qz_proto::ExportId::new(id).is_ok());
        let s = random_secret().unwrap();
        assert!(s.len() >= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric()));
    }

    #[test]
    fn one_line_cleans_and_cuts() {
        assert_eq!(one_line("a\nb\u{202E}c", 10, "x"), "a bc");
        assert_eq!(one_line("  ", 10, "x"), "x");
        assert_eq!(cut("一二三四五", 3), "一二…");
    }
}
