//! A deliberately small `https://` URL model: host, port, origin-form path. Anything unusual is refused rather
//! than interpreted.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use qz_proto::limits::MAX_URL_CHARS;

/// The host part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UrlHost {
    /// A DNS name, lower case, without a trailing dot.
    Name(String),
    /// An IP literal.
    Ip(IpAddr),
}

/// An `https://` URL without user information and without a fragment.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct HttpsUrl {
    pub host: UrlHost,
    pub port: u16,
    /// Path and query, starting with `/`.
    pub path: String,
}

// The path usually carries the subscription token: never print it.
impl fmt::Debug for HttpsUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpsUrl")
            .field("host", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// Why a URL was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UrlError {
    /// Another scheme (`http://` included).
    NotHttps,
    /// `user:password@` before the host.
    Credentials,
    /// Anything else malformed.
    Invalid,
}

const HTTPS: &str = "https://";

fn has_prefix_ci(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

/// Printable ASCII other than space; `#` (fragments are cut before) and `\` are excluded.
fn path_char_ok(c: char) -> bool {
    c.is_ascii_graphic() && c != '\\' && c != '#'
}

impl HttpsUrl {
    /// Parses an absolute `https://` URL. The fragment, if any, is dropped.
    pub(crate) fn parse(raw: &str) -> Result<Self, UrlError> {
        if raw.chars().count() > MAX_URL_CHARS {
            return Err(UrlError::Invalid);
        }
        let raw = raw.split('#').next().unwrap_or_default();
        if !has_prefix_ci(raw, HTTPS) {
            return Err(if scheme_of(raw).is_some() {
                UrlError::NotHttps
            } else {
                UrlError::Invalid
            });
        }
        let rest = raw.get(HTTPS.len()..).unwrap_or_default();
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at_checked(split).ok_or(UrlError::Invalid)?;
        if authority.contains('@') {
            return Err(UrlError::Credentials);
        }
        let (host, port) = parse_authority(authority)?;
        let path = normalize_path(path)?;
        Ok(HttpsUrl { host, port, path })
    }

    /// The target of a redirect's `Location` value, relative to `self`.
    pub(crate) fn join(&self, location: &str) -> Result<Self, UrlError> {
        if location.chars().count() > MAX_URL_CHARS || location.is_empty() {
            return Err(UrlError::Invalid);
        }
        if !location.chars().all(path_char_ok_or_fragment) {
            return Err(UrlError::Invalid);
        }
        if has_prefix_ci(location, HTTPS) {
            return HttpsUrl::parse(location);
        }
        if scheme_of(location).is_some() {
            return Err(UrlError::NotHttps);
        }
        if let Some(rest) = location.strip_prefix("//") {
            return HttpsUrl::parse(&format!("{HTTPS}{rest}"));
        }
        let location = location.split('#').next().unwrap_or_default();
        let path = if location.starts_with('/') {
            location.to_owned()
        } else if location.starts_with('?') {
            let base = self.path.split('?').next().unwrap_or("/");
            format!("{base}{location}")
        } else {
            let base = self.path.split('?').next().unwrap_or("/");
            let dir = base.rfind('/').and_then(|i| base.get(..=i)).unwrap_or("/");
            format!("{dir}{location}")
        };
        Ok(HttpsUrl {
            host: self.host.clone(),
            port: self.port,
            path: normalize_path(&path)?,
        })
    }

    /// The host as written in URLs and `Host` headers (IPv6 in brackets), without the port.
    pub(crate) fn host_text(&self) -> String {
        match &self.host {
            UrlHost::Name(n) => n.clone(),
            UrlHost::Ip(IpAddr::V4(v4)) => v4.to_string(),
            UrlHost::Ip(IpAddr::V6(v6)) => format!("[{v6}]"),
        }
    }

    /// The `Host` header value.
    pub(crate) fn host_header(&self) -> String {
        if self.port == 443 {
            self.host_text()
        } else {
            format!("{}:{}", self.host_text(), self.port)
        }
    }
}

fn path_char_ok_or_fragment(c: char) -> bool {
    path_char_ok(c) || c == '#'
}

/// The scheme of an absolute URL (`letter *(letter / digit / + / - / .) ":"` before any `/`, `?` or `#`).
fn scheme_of(s: &str) -> Option<&str> {
    let colon = s.find(':')?;
    let scheme = s.get(..colon)?;
    let mut chars = scheme.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic());
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    (first_ok && rest_ok).then_some(scheme)
}

fn parse_authority(authority: &str) -> Result<(UrlHost, u16), UrlError> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (inside, after) = rest.split_once(']').ok_or(UrlError::Invalid)?;
        let v6: Ipv6Addr = inside.parse().map_err(|_| UrlError::Invalid)?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or(UrlError::Invalid)?),
        };
        (UrlHost::Ip(IpAddr::V6(v6)), port)
    } else {
        let (name, port) = match authority.split_once(':') {
            Some((n, p)) => (n, Some(p)),
            None => (authority, None),
        };
        (parse_name(name)?, port)
    };
    let port = match port {
        None => 443,
        Some(p) => parse_port(p)?,
    };
    Ok((host, port))
}

fn parse_port(p: &str) -> Result<u16, UrlError> {
    if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UrlError::Invalid);
    }
    match p.parse::<u16>() {
        Ok(0) | Err(_) => Err(UrlError::Invalid),
        Ok(n) => Ok(n),
    }
}

fn parse_name(name: &str) -> Result<UrlHost, UrlError> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty()
        || name.len() > 253
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        || name
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63)
    {
        return Err(UrlError::Invalid);
    }
    if let Ok(v4) = name.parse::<Ipv4Addr>() {
        return Ok(UrlHost::Ip(IpAddr::V4(v4)));
    }
    Ok(UrlHost::Name(name.to_ascii_lowercase()))
}

fn normalize_path(path: &str) -> Result<String, UrlError> {
    if !path.chars().all(path_char_ok) {
        return Err(UrlError::Invalid);
    }
    Ok(if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<HttpsUrl, UrlError> {
        HttpsUrl::parse(s)
    }

    #[test]
    fn accepts_plain_https() {
        let u = parse("HTTPS://Sub.Example.COM/api/v1?token=abc#frag").unwrap();
        assert_eq!(u.host, UrlHost::Name("sub.example.com".into()));
        assert_eq!(u.port, 443);
        assert_eq!(u.path, "/api/v1?token=abc");
        let u = parse("https://sub.example.com:8443").unwrap();
        assert_eq!((u.port, u.path.as_str()), (8443, "/"));
        assert_eq!(u.host_header(), "sub.example.com:8443");
        let u = parse("https://192.0.2.7?x=1").unwrap();
        assert_eq!(u.host, UrlHost::Ip("192.0.2.7".parse().unwrap()));
        assert_eq!(u.path, "/?x=1");
        let u = parse("https://[2001:db8::1]:444/a").unwrap();
        assert_eq!(u.host_header(), "[2001:db8::1]:444");
    }

    #[test]
    fn refuses_other_forms() {
        assert_eq!(
            parse("http://sub.example.com/").unwrap_err(),
            UrlError::NotHttps
        );
        assert_eq!(
            parse("ftp://sub.example.com/").unwrap_err(),
            UrlError::NotHttps
        );
        assert_eq!(
            parse("https://user:pw@sub.example.com/").unwrap_err(),
            UrlError::Credentials
        );
        for bad in [
            "https://",
            "https:///x",
            "https://sub.example.com:0/",
            "https://sub.example.com:65536/",
            "https://sub.example.com:x/",
            "https://sub..example.com/",
            "https://sub.example.com/a b",
            "https://sub.example.com/a\\b",
            "https://sub.example.com/\u{e9}",
            "https://sub.exa%6dple.com/",
            "https://[::1/",
            "sub.example.com/x",
        ] {
            assert_eq!(parse(bad).unwrap_err(), UrlError::Invalid, "{bad}");
        }
        let long = format!("https://sub.example.com/{}", "a".repeat(MAX_URL_CHARS));
        assert_eq!(parse(&long).unwrap_err(), UrlError::Invalid);
    }

    #[test]
    fn joins_locations() {
        let base = parse("https://sub.example.com/a/b?t=1").unwrap();
        assert_eq!(base.join("/c").unwrap().path, "/c");
        assert_eq!(base.join("c?x").unwrap().path, "/a/c?x");
        assert_eq!(base.join("?y").unwrap().path, "/a/b?y");
        let other = base.join("//cdn.example.net/x").unwrap();
        assert_eq!(other.host, UrlHost::Name("cdn.example.net".into()));
        assert_eq!(
            base.join("https://cdn.example.net:8443/z#f").unwrap().path,
            "/z"
        );
        assert_eq!(
            base.join("http://cdn.example.net/").unwrap_err(),
            UrlError::NotHttps
        );
        assert_eq!(base.join("javascript:x").unwrap_err(), UrlError::NotHttps);
        assert_eq!(
            base.join("https://u@cdn.example.net/").unwrap_err(),
            UrlError::Credentials
        );
        assert_eq!(base.join("/a b").unwrap_err(), UrlError::Invalid);
        assert_eq!(base.join("").unwrap_err(), UrlError::Invalid);
    }

    #[test]
    fn debug_hides_the_path() {
        let u = parse("https://sub.example.com/secret-token").unwrap();
        assert!(!format!("{u:?}").contains("secret-token"));
    }
}
