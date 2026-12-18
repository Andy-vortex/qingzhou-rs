//! IPv4 text forms and the policy for the addresses a line server may have.
//!
//! Nothing is routed around the tunnel: line servers are dialed by the core, whose own connections stay off the tunnel
//! through `route.auto_detect_interface`. The policy below only keeps addresses that make no sense as a server (loopback,
//! the TUN's own network, multicast, ...), the public DNS resolvers (which the node module refuses as servers too) and,
//! unless allowed, private addresses out of the lines.

use std::net::Ipv4Addr;

use crate::constants::{PUBLIC_DNS_NETWORKS, TUN_IPV4_NETWORK};

/// A dotted-quad IPv4 address in the form Windows and sing-box print it (not `1.2.3`, not `01.2.3.4`).
pub fn canonical_ipv4(text: &str) -> Option<Ipv4Addr> {
    let ip: Ipv4Addr = text.parse().ok()?;
    (ip.to_string() == text).then_some(ip)
}

/// An IPv4 network `a.b.c.d/n`, prefix 0-32, address written canonically. Host bits may be set (as sing-box accepts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Net {
    /// The address as written.
    pub addr: Ipv4Addr,
    /// The prefix length.
    pub prefix: u8,
}

impl Ipv4Net {
    /// Parses `a.b.c.d/n`.
    pub fn parse(text: &str) -> Option<Self> {
        let (addr, prefix) = text.split_once('/')?;
        let addr = canonical_ipv4(addr)?;
        if !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let parsed: u8 = prefix.parse().ok()?;
        (parsed <= 32 && parsed.to_string() == prefix).then_some(Self {
            addr,
            prefix: parsed,
        })
    }

    fn mask(self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.prefix))
        }
    }

    /// The first address of the network.
    pub fn base(self) -> u32 {
        u32::from(self.addr) & self.mask()
    }

    /// Whether `ip` is inside.
    pub fn contains(self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == self.base()
    }

    /// Whether the two networks share any address.
    pub fn overlaps(self, other: Self) -> bool {
        let shorter = if self.prefix <= other.prefix {
            self
        } else {
            other
        };
        let longer = if self.prefix <= other.prefix {
            other
        } else {
            self
        };
        shorter.contains(Ipv4Addr::from(longer.base()))
    }
}

/// Which addresses a line server may have besides public unicast ones. (The name dates from when line servers were
/// routed around the tunnel; they no longer are.)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExclusionPolicy {
    /// Allow private and shared (CGNAT) addresses as line servers, e.g. a line on the local network. Off by default.
    pub allow_private: bool,
}

impl From<&qz_node::AddressPolicy> for ExclusionPolicy {
    /// Private servers are allowed when the node module allowed them (the user saw its warning on import).
    fn from(policy: &qz_node::AddressPolicy) -> Self {
        ExclusionPolicy {
            allow_private: policy.private_servers == qz_node::PrivateServers::AllowWithWarning,
        }
    }
}

/// Why an IPv4 address may not be a line server, or `None` when it may. (The name dates from when line servers were
/// routed around the tunnel; they no longer are.)
pub fn exclusion_problem(ip: Ipv4Addr, policy: ExclusionPolicy) -> Option<&'static str> {
    let o = ip.octets();
    if ip.is_unspecified() || o[0] == 0 {
        return Some("是未指定地址");
    }
    if ip.is_loopback() {
        return Some("是回环地址");
    }
    if ip.is_link_local() {
        return Some("是链路本地地址");
    }
    if ip.is_multicast() {
        return Some("是组播地址");
    }
    if ip.is_broadcast() {
        return Some("是广播地址");
    }
    if o[0] >= 240 {
        return Some("是保留地址");
    }
    // 198.18.0.0/15 is the benchmarking block, often used for fake-IP answers.
    if o[0] == 198 && (o[1] & 0xfe) == 18 {
        return Some("是保留地址");
    }
    if Ipv4Net::parse(TUN_IPV4_NETWORK).is_some_and(|tun| tun.contains(ip)) {
        return Some("在 TUN 自己的网段里");
    }
    let shared = o[0] == 100 && (o[1] & 0xc0) == 64;
    if (ip.is_private() || shared || (o[0] == 192 && o[1] == 0 && o[2] == 0))
        && !policy.allow_private
    {
        return Some("是私网地址");
    }
    if PUBLIC_DNS_NETWORKS
        .iter()
        .filter_map(|n| Ipv4Net::parse(n))
        .any(|n| n.contains(ip))
    {
        return Some("是公共 DNS 的地址");
    }
    // The node module's own table and classification, so the two lists cannot drift apart: whatever it forbids is
    // forbidden here too (its private classes follow the policy above).
    if let qz_node::AddressClass::Forbidden(_) = qz_node::classify_ip(std::net::IpAddr::V4(ip)) {
        return Some("是线路模块禁止的地址（公共 DNS、保留或本机地址）");
    }
    None
}

/// Strict standard base64 (with padding) decoding to exactly `len` bytes.
pub(crate) fn is_base64_of_len(text: &str, len: usize) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return false;
    }
    let pad = bytes.iter().rev().take_while(|b| **b == b'=').count();
    if pad > 2 {
        return false;
    }
    let body = bytes.len() - pad;
    let valid = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
    if !bytes.iter().take(body).all(|b| valid(*b)) {
        return false;
    }
    let decoded = bytes.len() / 4 * 3 - pad;
    if decoded != len {
        return false;
    }
    // The unused low bits of the last data character must be zero (canonical form).
    let value = |b: u8| -> u8 {
        match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            _ => 63,
        }
    };
    match (pad, body.checked_sub(1).and_then(|i| bytes.get(i))) {
        (1, Some(last)) => value(*last) & 0b11 == 0,
        (2, Some(last)) => value(*last) & 0b1111 == 0,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_forms_only() {
        assert!(canonical_ipv4("203.0.113.10").is_some());
        for bad in [
            "1.2.3",
            "01.2.3.4",
            " 1.2.3.4",
            "1.2.3.4 ",
            "::1",
            "256.1.1.1",
            "",
        ] {
            assert!(canonical_ipv4(bad).is_none(), "{bad}");
        }
        assert!(Ipv4Net::parse("8.128.0.0/10").is_some());
        for bad in [
            "8.128.0.0/33",
            "8.128.0.0/",
            "8.128.0.0/010",
            "8.128.0.0",
            "8.128.0/10",
            "8.128.0.0/+1",
        ] {
            assert!(Ipv4Net::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn base64_lengths() {
        assert!(is_base64_of_len(
            "ZmFrZS1zcGtpLXNoYTI1Ni1waW4tZm9yLXRlc3RzISE=",
            32
        ));
        assert!(!is_base64_of_len("AAAA", 32));
        assert!(!is_base64_of_len("", 32));
        assert!(!is_base64_of_len("x", 32));
        assert!(!is_base64_of_len(
            "ZmFrZS1zcGtpLXNoYTI1Ni1waW4tZm9yLXRlc3RzISF=",
            32
        ));
    }
}
