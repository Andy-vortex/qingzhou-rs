//! What the engine knows about a line: an opaque id, a display name and the few properties the exit check needs.

use std::fmt;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// Opaque line identifier, chosen by the host. It is not the sing-box outbound tag: the configuration builds the tag
/// from a fixed prefix and the id, and the controller client converts tags back to ids before anything reaches the
/// engine, which only ever sees ids.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LineId(pub String);

impl LineId {
    /// Wraps an identifier.
    pub fn new(id: impl Into<String>) -> Self {
        LineId(id.into())
    }

    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for LineId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for LineId {
    fn from(value: &str) -> Self {
        LineId(value.to_owned())
    }
}

/// Default grace period of [`ExitCheck::FollowDomain`]: how long an exit may differ from the domain before it is
/// reported as a mismatch.
pub const DEFAULT_GRACE_MINUTES: u32 = 10;

fn default_grace_minutes() -> u32 {
    DEFAULT_GRACE_MINUTES
}

/// How the exit check decides whether the observed public IP is this line's exit.
///
/// Whatever the mode, every round still checks for the real IP showing up as the exit, IP-literal versus domain
/// traffic leaving through different exits, system DNS bypassing the tunnel and broken mainland split routing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ExitCheck {
    /// The first exit IP seen after connecting (with the real IP known and different) is remembered as this line's
    /// exit; a later change is reported as information, not as a fault.
    #[default]
    Learn,
    /// The exit must be one of these IPv4 addresses or IPv4 networks (`a.b.c.d` or `a.b.c.d/n`).
    FixedIp {
        /// Accepted addresses and networks.
        ips: Vec<String>,
    },
    /// The exit must equal the current IPv4 answer for this domain (for example a dynamic-DNS name).
    FollowDomain {
        /// Domain whose A records are the exit.
        domain: String,
        /// Minutes a disagreement is tolerated (the domain may lag behind an address change). At least 1 is used.
        #[serde(default = "default_grace_minutes")]
        grace_minutes: u32,
    },
}

/// A configuration mistake in an [`ExitCheck`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ExitCheckError {
    /// Fixed-IP mode without any address.
    #[error("固定 IP 至少要填写一个地址")]
    NoAddress,
    /// An entry that is neither an IPv4 address nor an IPv4 network.
    #[error("“{0}”不是 IPv4 地址或网段")]
    BadAddress(String),
    /// Follow-domain mode without a usable domain.
    #[error("跟随的域名不能为空")]
    NoDomain,
}

impl ExitCheck {
    /// Reports the first configuration mistake, if any.
    pub fn validate(&self) -> Result<(), ExitCheckError> {
        match self {
            ExitCheck::Learn => Ok(()),
            ExitCheck::FixedIp { ips } => {
                if ips.is_empty() {
                    return Err(ExitCheckError::NoAddress);
                }
                match ips.iter().find(|entry| parse_entry(entry).is_none()) {
                    Some(bad) => Err(ExitCheckError::BadAddress(bad.clone())),
                    None => Ok(()),
                }
            }
            ExitCheck::FollowDomain { domain, .. } => {
                if domain.trim().is_empty() {
                    Err(ExitCheckError::NoDomain)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// True when this is fixed-IP mode and `ip` is one of the accepted addresses or inside an accepted network.
    pub fn fixed_accepts(&self, ip: &str) -> bool {
        match self {
            ExitCheck::FixedIp { ips } => fixed_list_accepts(ips, ip),
            _ => false,
        }
    }
}

/// True when `ip` (an IPv4 address) equals an entry or lies inside an entry's network. Invalid entries never match.
pub fn fixed_list_accepts(entries: &[String], ip: &str) -> bool {
    let Some(address) = parse_ipv4(ip) else {
        return false;
    };
    entries
        .iter()
        .filter_map(|e| parse_entry(e))
        .any(|(network, prefix)| {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(address) & mask) == (u32::from(network) & mask)
        })
}

/// `a.b.c.d` (prefix 32) or `a.b.c.d/n`.
fn parse_entry(entry: &str) -> Option<(Ipv4Addr, u32)> {
    let entry = entry.trim();
    match entry.split_once('/') {
        None => parse_ipv4(entry).map(|ip| (ip, 32)),
        Some((ip, prefix)) => {
            let ip = parse_ipv4(ip)?;
            if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let prefix: u32 = prefix.parse().ok()?;
            (prefix <= 32).then_some((ip, prefix))
        }
    }
}

fn parse_ipv4(text: &str) -> Option<Ipv4Addr> {
    text.trim().parse::<Ipv4Addr>().ok()
}

/// The canonical dotted-decimal form of an IPv4 address, or `None` when `text` is not one (surrounding white space
/// is ignored; leading zeros, shortened forms and IPv6 are rejected).
pub fn normalize_ipv4(text: &str) -> Option<String> {
    parse_ipv4(text).map(|ip| ip.to_string())
}

/// One line as the exit check sees it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineInfo {
    /// Line identifier.
    pub id: LineId,
    /// Display name.
    pub name: String,
    /// The IPv4 address the connection to this line's server goes to (resolved before connecting), when known.
    #[serde(default)]
    pub server_ip: Option<String>,
    /// How the exit is checked.
    #[serde(default)]
    pub check: ExitCheck,
    /// The server is only a relay and traffic must leave somewhere else: an exit IP equal to any line's server is
    /// then reported as `EXIT_VIA_RELAY`. Off by default, because for most lines the server is the exit.
    #[serde(default)]
    pub server_is_relay: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_entries_match_addresses_and_networks() {
        let list = vec![
            "203.0.113.10".to_owned(),
            "198.51.100.0/24".to_owned(),
            " 192.0.2.1 ".to_owned(),
        ];
        assert!(fixed_list_accepts(&list, "203.0.113.10"));
        assert!(!fixed_list_accepts(&list, "203.0.113.11"));
        assert!(fixed_list_accepts(&list, "198.51.100.254"));
        assert!(!fixed_list_accepts(&list, "203.0.113.1"));
        assert!(fixed_list_accepts(&list, "192.0.2.1"));
        assert!(!fixed_list_accepts(&list, "not-an-ip"));
        assert!(fixed_list_accepts(&["0.0.0.0/0".to_owned()], "192.0.2.9"));
        assert!(!fixed_list_accepts(
            &["2001:db8::1".to_owned()],
            "192.0.2.9"
        ));
    }

    #[test]
    fn validation_names_the_bad_entry() {
        assert_eq!(
            ExitCheck::FixedIp { ips: vec![] }.validate(),
            Err(ExitCheckError::NoAddress)
        );
        assert_eq!(
            ExitCheck::FixedIp {
                ips: vec!["192.0.2.1".into(), "192.0.2.0/33".into()]
            }
            .validate(),
            Err(ExitCheckError::BadAddress("192.0.2.0/33".into()))
        );
        assert_eq!(
            ExitCheck::FixedIp {
                ips: vec!["192.0.2.0/+8".into()]
            }
            .validate(),
            Err(ExitCheckError::BadAddress("192.0.2.0/+8".into()))
        );
        assert!(
            ExitCheck::FixedIp {
                ips: vec!["192.0.2.0/24".into()]
            }
            .validate()
            .is_ok()
        );
        assert_eq!(
            ExitCheck::FollowDomain {
                domain: " ".into(),
                grace_minutes: 10
            }
            .validate(),
            Err(ExitCheckError::NoDomain)
        );
        assert!(ExitCheck::Learn.validate().is_ok());
    }

    #[test]
    fn check_modes_serialize_with_a_mode_tag() {
        let json = serde_json::to_string(&ExitCheck::FixedIp {
            ips: vec!["192.0.2.1".into()],
        })
        .unwrap_or_default();
        assert_eq!(json, r#"{"mode":"fixed_ip","ips":["192.0.2.1"]}"#);
        let back: ExitCheck =
            serde_json::from_str(r#"{"mode":"follow_domain","domain":"line.example.net"}"#)
                .unwrap_or_default();
        assert_eq!(
            back,
            ExitCheck::FollowDomain {
                domain: "line.example.net".into(),
                grace_minutes: 10
            }
        );
        let learn: ExitCheck = serde_json::from_str(r#"{"mode":"learn"}"#)
            .unwrap_or(ExitCheck::FixedIp { ips: vec![] });
        assert_eq!(learn, ExitCheck::Learn);
    }

    #[test]
    fn normalization_is_strict_dotted_decimal() {
        assert_eq!(
            normalize_ipv4(" 203.0.113.10\n").as_deref(),
            Some("203.0.113.10")
        );
        assert_eq!(normalize_ipv4("203.0.113"), None);
        assert_eq!(normalize_ipv4("2001:db8::1"), None);
        assert_eq!(normalize_ipv4("999.1.1.1"), None);
    }
}
