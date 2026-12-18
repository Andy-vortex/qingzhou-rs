//! Built-in pattern rules: things that look like secrets whether or not anyone registered them.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

use super::{LabelRef, Span, Tag};

fn compile(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

/// CSI sequences (colours), OSC sequences (titles, links), two-byte escapes and a lone ESC.
static ANSI: LazyLock<Option<Regex>> = LazyLock::new(|| {
    compile(r"\x1B(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\)?|[@-Z\\-_])?")
});

/// Share links of proxy protocols: the whole link (server, port, credentials, parameters) is sensitive.
static SHARE_LINK: LazyLock<Option<Regex>> = LazyLock::new(|| {
    compile(
        r#"(?i)\b(?:vmess|vless|ssr?|trojan|hysteria2?|hy2|tuic|wireguard|wg|anytls|juicity|naive\+https?|shadowtls|socks[45]?h?|mieru|snell|brook)://[^\s"'<>\\]+"#,
    )
});

/// `scheme://userinfo@`: the userinfo part.
static USERINFO: LazyLock<Option<Regex>> =
    LazyLock::new(|| compile(r#"(?i)\b[a-z][a-z0-9+.\-]{0,30}://([^/\s@"'<>\\?#]+)@"#));

/// `Authorization: Bearer xyz`, `Basic xyz`.
static BEARER: LazyLock<Option<Regex>> =
    LazyLock::new(|| compile(r"(?i)\b(?:bearer|basic)[ \t]+([A-Za-z0-9._~+/=\-]{8,})"));

/// `key = value`, `key: value`, `"key": "value"`, `\"key\":\"value\"`; the value is read by hand afterwards.
static KEY_VALUE: LazyLock<Option<Regex>> =
    LazyLock::new(|| compile(r#"([A-Za-z0-9_.\-]{1,64})(?:\\?["'])?[ \t]*[:=][ \t]*"#));

/// `--password value` on a command line.
static FLAG_VALUE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    compile(r#"(?:^|\s)(--?[A-Za-z][A-Za-z0-9_.\-]{0,63})[ \t]+([^\s"'\-][^\s"']*)"#)
});

/// A user profile folder: `C:\Users\name`, `C:\\Users\\name`, `C:/Users/name`, `/home/name`, `/Users/name`.
static USER_PATH: LazyLock<Option<Regex>> = LazyLock::new(|| {
    compile(
        r#"(?i)([a-z]:)?(?:\\\\|\\|/)(?:users|documents and settings|home)(?:\\\\|\\|/)([^\\/\r\n\t"'<>|:*?]+)"#,
    )
});

/// Colon-separated certificate fingerprints (16 or more bytes).
static FINGERPRINT: LazyLock<Option<Regex>> =
    LazyLock::new(|| compile(r"(?i)\b[0-9a-f]{2}(?::[0-9a-f]{2}){15,}\b"));

static MAC_COLON: LazyLock<Option<Regex>> =
    LazyLock::new(|| compile(r"(?i)[0-9a-f]{2}(?::[0-9a-f]{2}){5}"));
static MAC_DASH: LazyLock<Option<Regex>> =
    LazyLock::new(|| compile(r"(?i)[0-9a-f]{2}(?:-[0-9a-f]{2}){5}"));

/// sing-box's `gateway_mac [..]` (the C# rule).
static GATEWAY_MAC: LazyLock<Option<Regex>> =
    LazyLock::new(|| compile(r"gateway_mac \[([^\]]*)\]"));

/// Runs of base64 / base64url / hex characters, padding only at the end.
static TOKEN_RUN: LazyLock<Option<Regex>> = LazyLock::new(|| compile(r"[A-Za-z0-9+/_\-]+={0,2}"));

/// Whether every rule compiled (checked by the tests; a rule that does not compile is skipped, never a panic).
#[cfg(test)]
pub(crate) fn all_compiled() -> bool {
    [
        &ANSI,
        &SHARE_LINK,
        &USERINFO,
        &BEARER,
        &KEY_VALUE,
        &FLAG_VALUE,
        &USER_PATH,
        &FINGERPRINT,
        &MAC_COLON,
        &MAC_DASH,
        &GATEWAY_MAC,
        &TOKEN_RUN,
    ]
    .iter()
    .all(|re| re.is_some())
}

/// Removes ANSI escape sequences.
pub(crate) fn strip_ansi(text: &str) -> Cow<'_, str> {
    if !text.contains('\x1B') {
        return Cow::Borrowed(text);
    }
    match ANSI.as_ref() {
        Some(re) => re.replace_all(text, ""),
        None => Cow::Owned(text.replace('\x1B', "")),
    }
}

/// Words that make a key's value a secret (after splitting the key on separators and camelCase).
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "pass",
    "pw",
    "pwd",
    "passphrase",
    "secret",
    "secrets",
    "token",
    "tokens",
    "psk",
    "key",
    "keys",
    "uuid",
    "auth",
    "authorization",
    "credential",
    "credentials",
    "cookie",
    "cookies",
    "pbk",
    "sid",
    "pin",
    "pins",
    "sig",
    "signature",
    "user",
    "username",
    "login",
];

/// Suffixes that make a compound key (`privatekey`, `apitoken`) a secret key.
const SECRET_SUFFIXES: &[&str] = &["key", "password", "passwd", "token", "secret"];

/// Last words that make a key's string value a server address (structured JSON only).
const SERVER_WORDS: &[&str] = &[
    "server",
    "servers",
    "sni",
    "host",
    "hosts",
    "hostname",
    "ip",
    "ips",
    "endpoint",
    "endpoints",
    "peer",
    "peers",
    "url",
    "urls",
    "uri",
    "link",
    "links",
    "subscription",
    "subscriptions",
];

/// Splits `privateKey`, `private_key`, `APIToken`, `obfs-password` into lower-case words.
pub(crate) fn key_words(key: &str) -> Vec<String> {
    let mut words = Vec::new();
    for part in key.split(|c: char| !c.is_alphanumeric()) {
        let chars: Vec<char> = part.chars().collect();
        let mut current = String::new();
        for (i, &c) in chars.iter().enumerate() {
            let boundary = i > 0 && c.is_uppercase() && {
                let prev = chars[i - 1];
                prev.is_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_uppercase() && chars.get(i + 1).is_some_and(|n| n.is_lowercase()))
            };
            if boundary && !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            current.extend(c.to_lowercase());
        }
        if !current.is_empty() {
            words.push(current);
        }
    }
    words
}

/// Keys that are secret only as a whole (`short_id`, `shortId`: the REALITY short ID).
const SECRET_COMPOUNDS: &[&str] = &["shortid", "shortids"];

pub(crate) fn is_secret_key(key: &str) -> bool {
    let words = key_words(key);
    SECRET_COMPOUNDS.contains(&words.concat().as_str())
        || words.iter().any(|w| {
            SECRET_WORDS.contains(&w.as_str())
                || SECRET_SUFFIXES
                    .iter()
                    .any(|s| w.len() > s.len() && w.ends_with(s))
        })
}

/// Keys that end like a server key but are not one: sing-box's list of WireGuard endpoints and the peer's routed ranges.
const NOT_SERVER_KEYS: &[&str] = &["endpoints", "allowedips"];

pub(crate) fn is_server_key(key: &str) -> bool {
    let words = key_words(key);
    if NOT_SERVER_KEYS.contains(&words.concat().as_str()) {
        return false;
    }
    match words.last() {
        Some(last) if SERVER_WORDS.contains(&last.as_str()) => true,
        Some(last) => {
            words.iter().any(|w| w == "server")
                && matches!(last.as_str(), "name" | "address" | "addr")
        }
        None => false,
    }
}

/// Values that are not secrets even under a secret key: JSON literals, empty, and placeholders (ours and the C# ones).
pub(crate) fn is_inert_value(value: &str) -> bool {
    let v = value.trim();
    v.is_empty()
        || matches!(v, "null" | "true" | "false" | "[已隐藏]" | "[密钥已隐藏]")
        || is_placeholder(v)
}

/// `<tag-a3f9c2d1>` as produced by the sanitizer (possibly several in a row); `<tag>` and decimal suffixes are accepted
/// too.
pub(crate) fn is_placeholder(v: &str) -> bool {
    if !v.starts_with('<') || !v.ends_with('>') {
        return false;
    }
    v[1..v.len() - 1].split("><").all(|inner| {
        let (tag, n) = inner.split_once('-').unwrap_or((inner, "1"));
        !tag.is_empty()
            && tag.bytes().all(|b| b.is_ascii_lowercase())
            && !n.is_empty()
            && n.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Bytes after a key/value separator where a value would start, and where it ends.
fn value_bounds(text: &str, from: usize) -> Option<(usize, usize)> {
    // Values are looked for in a bounded window, so text full of keys without values stays linear.
    const MAX_VALUE: usize = 4096;
    let rest = text.get(from..)?;
    let mut window_len = rest.len().min(MAX_VALUE + 2);
    while !rest.is_char_boundary(window_len) {
        window_len -= 1;
    }
    let rest = &rest[..window_len];
    let bytes = rest.as_bytes();
    let (start, end) = if let Some(inner) = rest.strip_prefix("\\\"") {
        let end = inner
            .find("\\\"")
            .unwrap_or_else(|| inner.find(['\r', '\n']).unwrap_or(inner.len()));
        (2, 2 + end)
    } else if rest.starts_with('"') || rest.starts_with('\'') {
        let quote = bytes[0];
        let mut i = 1;
        let mut end = None;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if quote == b'"' => i += 2,
                b'\r' | b'\n' => break,
                c if c == quote => {
                    end = Some(i);
                    break;
                }
                _ => i += 1,
            }
        }
        (1, end.unwrap_or(i.min(bytes.len())))
    } else {
        let end = rest
            .find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        ',' | ';'
                            | '&'
                            | '}'
                            | ']'
                            | ')'
                            | '"'
                            | '\''
                            | '<'
                            | '>'
                            | '\\'
                            | '{'
                            | '['
                    )
            })
            .unwrap_or(rest.len());
        (0, end)
    };
    let (s, e) = (from + start, from + end.max(start));
    // Keep to character boundaries.
    let e = (e..=text.len())
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(text.len());
    (s < e).then_some((s, e))
}

fn push_auto(text: &str, start: usize, end: usize, tag: Tag, spans: &mut Vec<Span>) {
    if let Some(value) = text.get(start..end)
        && !is_inert_value(value)
    {
        spans.push(Span {
            start,
            end,
            label: LabelRef::Auto(tag, value.to_owned()),
        });
    }
}

fn key_value_spans(text: &str, spans: &mut Vec<Span>) {
    if let Some(re) = KEY_VALUE.as_ref() {
        // The search resumes after a hidden value: keys inside it are hidden anyway, and skipping them keeps text made
        // of nothing but keys linear.
        let mut at = 0;
        while let Some(caps) = re.captures_at(text, at) {
            let (Some(key), Some(whole)) = (caps.get(1), caps.get(0)) else {
                break;
            };
            at = whole.end();
            if !is_secret_key(key.as_str()) {
                continue;
            }
            if let Some((s, e)) = value_bounds(text, whole.end()) {
                push_auto(text, s, e, Tag::Secret, spans);
                at = at.max(e);
            }
        }
    }
    if let Some(re) = FLAG_VALUE.as_ref() {
        for caps in re.captures_iter(text) {
            let (Some(key), Some(value)) = (caps.get(1), caps.get(2)) else {
                continue;
            };
            if is_secret_key(key.as_str()) {
                push_auto(text, value.start(), value.end(), Tag::Secret, spans);
            }
        }
    }
}

fn capture_spans(
    re: &LazyLock<Option<Regex>>,
    group: usize,
    tag: Tag,
    text: &str,
    spans: &mut Vec<Span>,
) {
    if let Some(re) = re.as_ref() {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(group) {
                push_auto(text, m.start(), m.end(), tag, spans);
            }
        }
    }
}

const PROFILE_NAMES_KEPT: &[&str] = &["public", "default", "default user", "all users", "shared"];

fn user_path_spans(text: &str, spans: &mut Vec<Span>) {
    let Some(re) = USER_PATH.as_ref() else { return };
    for caps in re.captures_iter(text) {
        let (Some(whole), Some(name)) = (caps.get(0), caps.get(2)) else {
            continue;
        };
        if caps.get(1).is_none() {
            // "/home/x" inside a URL path or a longer word is not a profile folder.
            let before = text[..whole.start()].chars().next_back();
            if before.is_some_and(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_')) {
                continue;
            }
        }
        let mut end = name.end();
        let followed_by_separator = text[end..].starts_with(['\\', '/']);
        if !followed_by_separator {
            // A path at the end of a sentence: the name stops at the first space.
            if let Some(space) = text[name.start()..end].find(char::is_whitespace) {
                end = name.start() + space;
            }
        }
        let value = text[name.start()..end].trim_end_matches(['.', ',', ' ', ')', ';']);
        let end = name.start() + value.len();
        if value.is_empty() || PROFILE_NAMES_KEPT.contains(&value.to_lowercase().as_str()) {
            continue;
        }
        push_auto(text, name.start(), end, Tag::User, spans);
    }
}

fn mac_spans(re: &LazyLock<Option<Regex>>, sep: u8, text: &str, spans: &mut Vec<Span>) {
    let Some(re) = re.as_ref() else { return };
    let bytes = text.as_bytes();
    let joins = |b: u8| b.is_ascii_hexdigit() || b == sep || b == b':' || b == b'-';
    for m in re.find_iter(text) {
        let before = m.start().checked_sub(1).and_then(|i| bytes.get(i)).copied();
        let after = bytes.get(m.end()).copied();
        if before.is_some_and(joins) || after.is_some_and(joins) {
            continue;
        }
        push_auto(text, m.start(), m.end(), Tag::Mac, spans);
    }
}

fn counts(token: &str) -> (usize, usize, usize) {
    token.bytes().fold((0, 0, 0), |(d, u, l), b| {
        (
            d + usize::from(b.is_ascii_digit()),
            u + usize::from(b.is_ascii_uppercase()),
            l + usize::from(b.is_ascii_lowercase()),
        )
    })
}

fn is_uuid(token: &str) -> bool {
    let b = token.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// Whether a run of base64/hex characters looks like a key or token.
pub(crate) fn looks_like_secret(token: &str) -> bool {
    let len = token.len();
    if is_uuid(token) {
        return true;
    }
    if len >= 32 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    let body = token.trim_end_matches('=');
    let padded = body.len() < len;
    let base64 = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
    let base64url = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    if padded {
        return len >= 16
            && len.is_multiple_of(4)
            && (body.bytes().all(base64) || body.bytes().all(base64url));
    }
    if len >= 24 && !body.contains('/') && body.bytes().all(|b| base64(b) || base64url(b)) {
        let (digits, upper, lower) = counts(body);
        return digits >= 2 && upper >= 2 && lower >= 2;
    }
    false
}

fn token_spans(text: &str, spans: &mut Vec<Span>) {
    let Some(re) = TOKEN_RUN.as_ref() else { return };
    for m in re.find_iter(text) {
        let run = m.as_str();
        if run.len() < 16 {
            continue;
        }
        if looks_like_secret(run) {
            push_auto(text, m.start(), m.end(), Tag::Secret, spans);
            continue;
        }
        if !run.contains('/') {
            continue;
        }
        // A key inside a path: try every suffix after a '/' (up to MAX_SUFFIX bytes, which keeps this linear), then
        // every segment.
        const MAX_SUFFIX: usize = 256;
        let mut found = false;
        for (i, _) in run.match_indices('/') {
            let suffix = &run[i + 1..];
            if suffix.len() > MAX_SUFFIX {
                continue;
            }
            if suffix.len() >= 16 && looks_like_secret(suffix) {
                push_auto(text, m.start() + i + 1, m.end(), Tag::Secret, spans);
                found = true;
                break;
            }
        }
        if found {
            continue;
        }
        let mut offset = 0;
        for segment in run.split('/') {
            if segment.len() >= 16 && looks_like_secret(segment) {
                push_auto(
                    text,
                    m.start() + offset,
                    m.start() + offset + segment.len(),
                    Tag::Secret,
                    spans,
                );
            }
            offset += segment.len() + 1;
        }
    }
}

/// Every pattern rule's spans over `text` (which has already had its ANSI sequences removed).
pub(crate) fn pattern_spans(text: &str, spans: &mut Vec<Span>) {
    if let Some(re) = SHARE_LINK.as_ref() {
        for m in re.find_iter(text) {
            push_auto(text, m.start(), m.end(), Tag::Link, spans);
        }
    }
    capture_spans(&USERINFO, 1, Tag::Secret, text, spans);
    capture_spans(&BEARER, 1, Tag::Secret, text, spans);
    key_value_spans(text, spans);
    user_path_spans(text, spans);
    capture_spans(&GATEWAY_MAC, 1, Tag::Mac, text, spans);
    if let Some(re) = FINGERPRINT.as_ref() {
        for m in re.find_iter(text) {
            push_auto(text, m.start(), m.end(), Tag::Secret, spans);
        }
    }
    mac_spans(&MAC_COLON, b':', text, spans);
    mac_spans(&MAC_DASH, b'-', text, spans);
    token_spans(text, spans);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rule_compiles() {
        assert!(all_compiled());
    }

    #[test]
    fn key_words_split_snake_kebab_and_camel_case() {
        assert_eq!(key_words("private_key"), ["private", "key"]);
        assert_eq!(key_words("privateKey"), ["private", "key"]);
        assert_eq!(key_words("APIToken"), ["api", "token"]);
        assert_eq!(key_words("obfs-password"), ["obfs", "password"]);
        assert_eq!(key_words("exitIp2"), ["exit", "ip2"]);
    }

    #[test]
    fn secret_and_server_keys() {
        for key in [
            "password",
            "private_key",
            "privateKey",
            "ssKey",
            "sskey",
            "psk",
            "token",
            "access_token",
            "uuid",
            "pbk",
        ] {
            assert!(is_secret_key(key), "{key}");
        }
        for key in [
            "monkeys",
            "keepalive",
            "server",
            "port",
            "mtu",
            "kind",
            "authority",
            "message",
        ] {
            assert!(!is_secret_key(key), "{key}");
        }
        for key in [
            "server",
            "server_name",
            "serverName",
            "exitIp",
            "RealIp",
            "ExpectedIps",
            "url",
            "sni",
            "peers",
        ] {
            assert!(is_server_key(key), "{key}");
        }
        for key in [
            "ip_version",
            "ip_cidr",
            "server_port",
            "domain_suffix",
            "address",
            "name",
        ] {
            assert!(!is_server_key(key), "{key}");
        }
    }

    #[test]
    fn secret_looking_tokens() {
        assert!(looks_like_secret(
            "aGVsbG8gd29ybGQgdGhpcyBpcyBhIGZha2Uga2V5ISE="
        ));
        assert!(looks_like_secret("ZmFrZS1zcy0yMDIyLWtleQ=="));
        assert!(looks_like_secret("123e4567-e89b-12d3-a456-426614174000"));
        assert!(looks_like_secret("0123456789abcdef0123456789abcdef"));
        assert!(looks_like_secret("Zx81Kq0LmPw7RtYb2NcVd4Hs"));
        assert!(!looks_like_secret("outbound-connection-to"));
        assert!(!looks_like_secret("WSARecvFromException1"));
        assert!(!looks_like_secret("abcdefghijklmnopqrstuvwxyz"));
    }

    #[test]
    fn placeholders_are_recognised() {
        assert!(is_placeholder("<secret-1>"));
        assert!(is_placeholder("<server-12><secret-3>"));
        assert!(is_placeholder("<secret>"));
        assert!(!is_placeholder("<Secret-1>"));
        assert!(is_placeholder("<server-a3f9c2d1>"));
        assert!(!is_placeholder("<a-g>"));
        assert!(!is_placeholder("<server-A3F9>"));
        assert!(!is_placeholder("secret-1"));
    }
}
