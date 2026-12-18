//! A strict, allocation-bounded splitter for share-link URIs:
//! `scheme://[userinfo@]host[:port][/path][?query][#fragment]`.
//!
//! General URL libraries normalise or reject forms share links use (multi-port authorities such as
//! `host:443,5000-6000`, base64 payloads in place of an authority), so links are split here and every
//! component is validated by the caller.

use percent_encoding::percent_decode_str;

use crate::limits::MAX_QUERY_PARAMS;
use crate::text::safe_field_name;

/// Components of a share link. Text fields are raw (still percent-encoded) unless noted.
#[derive(Debug)]
pub(crate) struct Link<'a> {
    /// Lower-case scheme.
    pub scheme: String,
    /// Raw user info (before the last `@` of the authority).
    pub userinfo: Option<&'a str>,
    /// Raw host (IPv6 still bracketed).
    pub host: &'a str,
    /// Raw port text (may be a port list for Hysteria2).
    pub port: Option<&'a str>,
    /// Everything between `://` and `?`/`#` (used by base64-payload links).
    pub body: &'a str,
    /// Decoded query parameters in order; later duplicates are dropped and reported.
    pub query: Vec<(String, String)>,
    /// Keys that appeared more than once (sanitised).
    pub duplicate_keys: Vec<String>,
    /// Decoded fragment (display name), lossy UTF-8.
    pub fragment: Option<String>,
}

/// Why a link could not be split.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UriError {
    NoScheme,
    BadEncoding,
    TooManyParams,
    BadAuthority,
}

impl UriError {
    pub(crate) fn message(&self) -> &'static str {
        match self {
            UriError::NoScheme => "不是“协议://…”形式的链接。",
            UriError::BadEncoding => "链接里的百分号编码写得不对，或者不是 UTF-8。",
            UriError::TooManyParams => "链接的参数太多了。",
            UriError::BadAuthority => "链接的服务器部分写得不对。",
        }
    }
}

/// Percent-decodes to UTF-8. `+` is kept literally (share links encode spaces as `%20`, and base64
/// passwords contain `+`).
pub(crate) fn decode(raw: &str) -> Result<String, UriError> {
    percent_decode_str(raw)
        .decode_utf8()
        .map(|c| c.into_owned())
        .map_err(|_| UriError::BadEncoding)
}

pub(crate) fn split_scheme(line: &str) -> Option<(String, &str)> {
    let (scheme, rest) = line.split_once("://")?;
    if scheme.is_empty()
        || scheme.len() > 24
        || !scheme
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
    {
        return None;
    }
    Some((scheme.to_ascii_lowercase(), rest))
}

/// Splits `host:port`, `[v6]:port`, `host` or `[v6]`.
pub(crate) fn split_hostport(hostport: &str) -> Result<(&str, Option<&str>), UriError> {
    if let Some(after) = hostport.strip_prefix('[') {
        let close = after.find(']').ok_or(UriError::BadAuthority)?;
        let host_end = close + 2; // '[' + inner + ']'
        let host = hostport.get(..host_end).ok_or(UriError::BadAuthority)?;
        let tail = hostport.get(host_end..).ok_or(UriError::BadAuthority)?;
        let port = match tail.strip_prefix(':') {
            Some(p) => Some(p),
            None if tail.is_empty() => None,
            None => return Err(UriError::BadAuthority),
        };
        Ok((host, port))
    } else {
        Ok(match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        })
    }
}

pub(crate) fn parse(line: &str) -> Result<Link<'_>, UriError> {
    let (scheme, rest) = split_scheme(line).ok_or(UriError::NoScheme)?;
    let (rest, fragment) = match rest.split_once('#') {
        Some((r, f)) => (
            r,
            Some(String::from_utf8_lossy(&percent_decode_str(f).collect::<Vec<u8>>()).into_owned()),
        ),
        None => (rest, None),
    };
    let (before_query, query_text) = match rest.split_once('?') {
        Some((r, q)) => (r, Some(q)),
        None => (rest, None),
    };
    let body = before_query;
    let authority = before_query
        .split_once('/')
        .map_or(before_query, |(a, _)| a);
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let (host, port) = split_hostport(hostport)?;
    let mut query = Vec::new();
    let mut duplicate_keys = Vec::new();
    if let Some(q) = query_text {
        for (i, pair) in q.split('&').enumerate() {
            if i >= MAX_QUERY_PARAMS {
                return Err(UriError::TooManyParams);
            }
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let k = decode(k)?;
            let v = decode(v)?;
            if query
                .iter()
                .any(|(existing, _): &(String, String)| *existing == k)
            {
                duplicate_keys.push(safe_field_name(&k));
                continue;
            }
            query.push((k, v));
        }
    }
    Ok(Link {
        scheme,
        userinfo,
        host,
        port,
        body,
        query,
        duplicate_keys,
        fragment,
    })
}

impl Link<'_> {
    /// Removes and returns the first value among the given keys (aliases, case-sensitive).
    pub(crate) fn take(&mut self, keys: &[&str]) -> Option<String> {
        let mut found = None;
        for key in keys {
            if let Some(pos) = self.query.iter().position(|(k, _)| k == key) {
                let (_, v) = self.query.remove(pos);
                if found.is_none() {
                    found = Some(v);
                }
            }
        }
        found
    }

    /// Redacted summary: scheme, host and port only, plus length.
    pub(crate) fn excerpt(&self, total_len: usize) -> String {
        redacted(&self.scheme, self.host, self.port, total_len)
    }
}

/// Builds a redacted summary of a link that never contains user info, query or fragment.
pub(crate) fn redacted(scheme: &str, host: &str, port: Option<&str>, total_len: usize) -> String {
    let host_ok = crate::host::parse_host(host).is_ok();
    let host = if host_ok {
        host.to_owned()
    } else {
        "?".to_owned()
    };
    let port = port.filter(|p| {
        p.len() <= 32
            && p.bytes()
                .all(|b| b.is_ascii_digit() || b == b',' || b == b'-')
    });
    let mut out = match port {
        Some(p) => format!("{}://…@{}:{}", safe_field_name(scheme), host, p),
        None => format!("{}://…@{}", safe_field_name(scheme), host),
    };
    if total_len > 0 {
        out.push_str(&format!(" （{total_len} 字节）"));
    }
    out
}

/// Summary for a link whose payload could not be parsed at all.
pub(crate) fn opaque_excerpt(line: &str) -> String {
    match split_scheme(line) {
        Some((scheme, _)) => format!("{}://… （{} 字节）", safe_field_name(&scheme), line.len()),
        None => format!("（{} 字节）", line.len()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn splits() {
        let l = parse("vless://u@[2001:db8::1]:443?type=ws&path=%2Fa&type=x#N%20a").unwrap();
        assert_eq!(l.scheme, "vless");
        assert_eq!(l.userinfo, Some("u"));
        assert_eq!(l.host, "[2001:db8::1]");
        assert_eq!(l.port, Some("443"));
        assert_eq!(
            l.query,
            vec![("type".into(), "ws".into()), ("path".into(), "/a".into())]
        );
        assert_eq!(l.duplicate_keys, vec!["type".to_owned()]);
        assert_eq!(l.fragment.as_deref(), Some("N a"));
        let h = parse("hy2://a@example.com:443,5000-6000/?sni=x").unwrap();
        assert_eq!(h.port, Some("443,5000-6000"));
        assert!(parse("nonsense").is_err());
        assert!(parse("x://a@[::1").is_err());
        assert!(parse("x://h?a=%ff").is_err());
        let many = format!("x://h?{}", "a=1&".repeat(100));
        assert_eq!(parse(&many).unwrap_err(), UriError::TooManyParams);
    }

    #[test]
    fn excerpt_hides_secrets() {
        let l = parse("trojan://secretpw@example.com:443?sni=a#n").unwrap();
        let e = l.excerpt(40);
        assert!(!e.contains("secretpw"));
        assert!(e.contains("example.com:443"));
    }
}
