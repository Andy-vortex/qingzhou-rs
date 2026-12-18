//! Server host names and IP literals.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::limits::{MAX_DOMAIN_BYTES, MAX_FIELD_BYTES, MAX_LABEL_BYTES};

/// A validated ASCII domain name: lower case, letters, digits and hyphens, labels of 1 to 63
/// bytes, at most 253 bytes, no trailing dot. Internationalised names are stored in punycode.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DomainName(String);

impl DomainName {
    /// The ASCII (punycode) form.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether any label is punycode (`xn--`), i.e. the name was or displays as non-ASCII.
    pub fn is_idn(&self) -> bool {
        self.0.split('.').any(|l| l.starts_with("xn--"))
    }

    /// The Unicode form for display. Falls back to the ASCII form when decoding fails.
    pub fn to_unicode(&self) -> String {
        let (unicode, result) = idna::domain_to_unicode(&self.0);
        if result.is_ok() {
            unicode
        } else {
            self.0.clone()
        }
    }
}

impl TryFrom<String> for DomainName {
    type Error = HostError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        match parse_host(&value)?.host {
            Host::Domain(d) if d.0 == value => Ok(d),
            _ => Err(HostError::NotCanonical),
        }
    }
}

impl From<DomainName> for String {
    fn from(value: DomainName) -> Self {
        value.0
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A server: an IP literal or a domain name (resolved later by the service layer).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Host {
    /// IPv4 or IPv6 literal.
    Ip(IpAddr),
    /// Domain name in ASCII form.
    Domain(DomainName),
}

impl Host {
    /// The text written into sing-box (`server`, `address`): the IP literal without brackets or
    /// the ASCII domain.
    pub fn to_config_string(&self) -> String {
        match self {
            Host::Ip(ip) => ip.to_string(),
            Host::Domain(d) => d.0.clone(),
        }
    }

    /// Text for `host:port` display: IPv6 in brackets.
    pub fn to_display_host(&self) -> String {
        match self {
            Host::Ip(IpAddr::V6(v6)) => format!("[{v6}]"),
            Host::Ip(ip) => ip.to_string(),
            Host::Domain(d) => d.to_unicode(),
        }
    }
}

impl TryFrom<String> for Host {
    type Error = HostError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        let parsed = parse_host(&value)?;
        if parsed.host.to_config_string() != value {
            return Err(HostError::NotCanonical);
        }
        Ok(parsed.host)
    }
}

impl From<Host> for String {
    fn from(value: Host) -> Self {
        value.to_config_string()
    }
}

/// Why a host was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostError {
    /// Empty.
    Empty,
    /// Longer than allowed (total or one label).
    TooLong,
    /// Characters that are not allowed in a host name.
    InvalidCharacter,
    /// An IPv6 zone id (`%eth0`) or percent sign.
    ZoneId,
    /// The internationalised name could not be converted to punycode.
    InvalidIdn,
    /// Looks like a shortened or numeric IP form (`127.1`, `0x7f.1`, `2130706433`), which some
    /// resolvers interpret as an address.
    NumericForm,
    /// Brackets that do not contain an IPv6 literal.
    InvalidBrackets,
    /// A stored value is not in the canonical form this crate writes.
    NotCanonical,
}

impl HostError {
    /// Explanation for the user (Simplified Chinese).
    pub fn message(self) -> &'static str {
        match self {
            HostError::Empty => "不能是空的。",
            HostError::TooLong => "域名要在 253 个字符以内，每一段不超过 63 个字符。",
            HostError::InvalidCharacter => "只能用字母、数字、连字符和点。",
            HostError::ZoneId => "不能带 IPv6 区域标识（%）。",
            HostError::InvalidIdn => "这个国际化域名换不成标准写法（punycode）。",
            HostError::NumericForm => {
                "要写成标准的 IP 地址或域名，像“127.1”“0x7f.1”这样的写法容易被当成意外的地址。"
            }
            HostError::InvalidBrackets => "方括号里要是 IPv6 地址。",
            HostError::NotCanonical => "这条线路保存的内容读不出来，请删掉后重新导入。",
        }
    }
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

/// A parsed host plus what had to be normalised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHost {
    /// The host.
    pub host: Host,
    /// The input contained non-ASCII characters and was converted to punycode.
    pub converted_from_unicode: bool,
}

/// Parses a host from untrusted text. IPv6 may be bracketed. One trailing dot is accepted and
/// removed. Non-ASCII names are converted with UTS #46 to punycode.
pub fn parse_host(raw: &str) -> Result<ParsedHost, HostError> {
    if raw.is_empty() {
        return Err(HostError::Empty);
    }
    if raw.len() > MAX_FIELD_BYTES {
        return Err(HostError::TooLong);
    }
    if raw.contains('%') {
        return Err(HostError::ZoneId);
    }
    if let Some(inner) = raw.strip_prefix('[') {
        let inner = inner.strip_suffix(']').ok_or(HostError::InvalidBrackets)?;
        return match inner.parse::<std::net::Ipv6Addr>() {
            Ok(v6) => Ok(ParsedHost {
                host: Host::Ip(IpAddr::V6(v6)),
                converted_from_unicode: false,
            }),
            Err(_) => Err(HostError::InvalidBrackets),
        };
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(ParsedHost {
            host: Host::Ip(ip),
            converted_from_unicode: false,
        });
    }
    if raw.contains(':') || raw.contains('[') || raw.contains(']') {
        return Err(HostError::InvalidCharacter);
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(HostError::InvalidCharacter);
    }
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    let converted_from_unicode = !trimmed.is_ascii();
    let ascii = if converted_from_unicode {
        idna::domain_to_ascii(trimmed).map_err(|_| HostError::InvalidIdn)?
    } else {
        trimmed.to_ascii_lowercase()
    };
    validate_ldh(&ascii)?;
    if ascii.split('.').any(|l| l.starts_with("xn--")) {
        let (_, result) = idna::domain_to_unicode(&ascii);
        if result.is_err() {
            return Err(HostError::InvalidIdn);
        }
    }
    Ok(ParsedHost {
        host: Host::Domain(DomainName(ascii)),
        converted_from_unicode,
    })
}

fn validate_ldh(ascii: &str) -> Result<(), HostError> {
    if ascii.is_empty() {
        return Err(HostError::Empty);
    }
    if ascii.len() > MAX_DOMAIN_BYTES {
        return Err(HostError::TooLong);
    }
    let mut last = "";
    for label in ascii.split('.') {
        if label.is_empty() {
            return Err(HostError::InvalidCharacter);
        }
        if label.len() > MAX_LABEL_BYTES {
            return Err(HostError::TooLong);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(HostError::InvalidCharacter);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(HostError::InvalidCharacter);
        }
        last = label;
    }
    // A numeric or hex last label is never a real TLD; resolvers that accept inet_aton forms would
    // turn such a name into an address.
    if last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x") {
        return Err(HostError::NumericForm);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn ip_literals() {
        assert_eq!(
            parse_host("192.0.2.1").unwrap().host.to_config_string(),
            "192.0.2.1"
        );
        assert_eq!(
            parse_host("[2001:db8::1]").unwrap().host.to_config_string(),
            "2001:db8::1"
        );
        assert_eq!(
            parse_host("2001:db8::1").unwrap().host.to_config_string(),
            "2001:db8::1"
        );
        assert_eq!(parse_host("[fe80::1%eth0]"), Err(HostError::ZoneId));
        assert_eq!(parse_host("[example.com]"), Err(HostError::InvalidBrackets));
    }

    #[test]
    fn numeric_forms_rejected() {
        for s in ["127.1", "2130706433", "0x7f.1", "1.2.3.0x4", "010.0.0.1"] {
            assert!(parse_host(s).is_err(), "{s}");
        }
    }

    #[test]
    fn domains() {
        let h = parse_host("Node1.Example.COM.").unwrap();
        assert_eq!(h.host.to_config_string(), "node1.example.com");
        assert!(!h.converted_from_unicode);
        let idn = parse_host("例子.example").unwrap();
        assert!(idn.converted_from_unicode);
        assert!(idn.host.to_config_string().starts_with("xn--"));
        assert!(parse_host("a..b").is_err());
        assert!(parse_host("-a.example").is_err());
        assert!(parse_host("a_b.example").is_err());
        assert!(parse_host(&format!("{}.example", "a".repeat(64))).is_err());
        let long = vec!["a".repeat(60); 5].join(".");
        assert_eq!(parse_host(&long), Err(HostError::TooLong));
        assert!(parse_host("exa mple.com").is_err());
    }

    #[test]
    fn serde_requires_canonical() {
        assert!(serde_json::from_str::<Host>("\"Example.com\"").is_err());
        assert!(serde_json::from_str::<Host>("\"example.com\"").is_ok());
        assert!(serde_json::from_str::<Host>("\"[2001:db8::1]\"").is_err());
    }
}
