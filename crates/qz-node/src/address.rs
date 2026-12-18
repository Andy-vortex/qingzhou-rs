//! Server address policy.
//!
//! Nothing is excluded from the tunnel's routes: the core reaches the line servers because its
//! outbound connections are bound to the physical network adapter, and every other program's traffic
//! to the same address still goes through the tunnel. A "server" that is not a real remote server
//! (this machine, the tunnel's own range, another proxy's fake-IP range, a public DNS resolver, a
//! multicast or reserved address) is still refused: it cannot be a line, and connecting to it from
//! outside the tunnel would at best fail and at worst reach something local. The checks here run at
//! import on IP literals, and the service layer runs [`check_ip`] again on every address a domain
//! resolves to.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::host::Host;

/// Why an address is refused outright.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForbiddenAddress {
    /// 127.0.0.0/8, ::1 or the name `localhost`.
    Loopback,
    /// 0.0.0.0, :: and 0.0.0.0/8 ("this network").
    Unspecified,
    /// 169.254.0.0/16, fe80::/10.
    LinkLocal,
    /// 224.0.0.0/4, ff00::/8.
    Multicast,
    /// 255.255.255.255.
    Broadcast,
    /// 240.0.0.0/4, 192.0.0.0/24, 100::/64 and other blocks that are not unicast destinations.
    Reserved,
    /// 198.18.0.0/15: benchmarking range, also the default fake-IP range of several proxy clients;
    /// a server here is a leftover of another client's DNS, not a real server.
    FakeIpRange,
    /// The tunnel's own addresses (172.30.0.0/30, fdfe:dcba:9876::/126).
    QingzhouTun,
    /// A well-known public DNS resolver (see [`PUBLIC_DNS`]).
    PublicDns(&'static str),
}

/// Addresses that are legitimate for self-hosted servers on a local network but reach this
/// machine's LAN instead of the internet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateAddress {
    /// 10/8, 172.16/12, 192.168/16, fec0::/10.
    Private,
    /// 100.64.0.0/10 (carrier-grade NAT, also used by mesh VPNs).
    SharedCgnat,
    /// fc00::/7.
    UniqueLocal,
    /// A single-label name or a name under `.local`, `.lan`, `.home.arpa`, `.internal`,
    /// `.intranet`, `.localdomain`: resolved on the local network.
    LocalName,
}

/// Classification of a server address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressClass {
    /// Ordinary public address or domain.
    Public,
    /// Local-network address: allowed only when the caller's policy says so.
    Private(PrivateAddress),
    /// Never allowed as a server.
    Forbidden(ForbiddenAddress),
}

/// What the caller allows for local-network servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PrivateServers {
    /// Refuse them.
    Reject,
    /// Allow them, with a warning shown to the user (someone running their own server at home).
    #[default]
    AllowWithWarning,
}

/// Policy for server addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AddressPolicy {
    /// Treatment of local-network servers.
    pub private_servers: PrivateServers,
}

/// Outcome of a policy check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressVerdict {
    /// Fine.
    Allow,
    /// Allowed, but the user should be told.
    Warn(AddressClass),
    /// Refused.
    Reject(AddressClass),
}

impl AddressVerdict {
    /// Whether the address may be used.
    pub fn is_allowed(self) -> bool {
        !matches!(self, AddressVerdict::Reject(_))
    }
}

/// One public resolver address and its operator.
#[derive(Debug, Clone, Copy)]
pub struct PublicDnsEntry {
    /// The address.
    pub ip: IpAddr,
    /// Operator, for messages.
    pub operator: &'static str,
}

const fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

#[allow(clippy::too_many_arguments)]
const fn v6(a: u16, b: u16, c: u16, d: u16, e: u16, f: u16, g: u16, h: u16) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(a, b, c, d, e, f, g, h))
}

const fn dns(ip: IpAddr, operator: &'static str) -> PublicDnsEntry {
    PublicDnsEntry { ip, operator }
}

/// Anycast addresses of widely used public DNS resolvers, refused as node servers.
///
/// Why: such an address is a resolver, not a proxy server, so a subscription that lists one
/// ("1.1.1.1") is broken or malicious. The core would connect to it outside the tunnel (its outbound
/// connections are bound to the physical adapter), next to the tunnel's own remote DNS and the exit
/// check, which use the same addresses through the tunnel; refusing it keeps the two apart. Keep the
/// list to anycast resolver addresses; add an operator here when it becomes common.
pub const PUBLIC_DNS: &[PublicDnsEntry] = &[
    // Cloudflare
    dns(v4(1, 1, 1, 1), "Cloudflare"),
    dns(v4(1, 0, 0, 1), "Cloudflare"),
    dns(v4(1, 1, 1, 2), "Cloudflare"),
    dns(v4(1, 0, 0, 2), "Cloudflare"),
    dns(v4(1, 1, 1, 3), "Cloudflare"),
    dns(v4(1, 0, 0, 3), "Cloudflare"),
    dns(v6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111), "Cloudflare"),
    dns(v6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001), "Cloudflare"),
    dns(v6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1112), "Cloudflare"),
    dns(v6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1002), "Cloudflare"),
    dns(v6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1113), "Cloudflare"),
    dns(v6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1003), "Cloudflare"),
    dns(v6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x64), "Cloudflare"),
    dns(v6(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x6400), "Cloudflare"),
    // Google
    dns(v4(8, 8, 8, 8), "Google"),
    dns(v4(8, 8, 4, 4), "Google"),
    dns(v6(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888), "Google"),
    dns(v6(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844), "Google"),
    dns(v6(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x64), "Google"),
    dns(v6(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x6464), "Google"),
    // Quad9
    dns(v4(9, 9, 9, 9), "Quad9"),
    dns(v4(149, 112, 112, 112), "Quad9"),
    dns(v4(9, 9, 9, 10), "Quad9"),
    dns(v4(149, 112, 112, 10), "Quad9"),
    dns(v4(9, 9, 9, 11), "Quad9"),
    dns(v4(149, 112, 112, 11), "Quad9"),
    dns(v6(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe), "Quad9"),
    dns(v6(0x2620, 0xfe, 0, 0, 0, 0, 0, 0x9), "Quad9"),
    dns(v6(0x2620, 0xfe, 0, 0, 0, 0, 0, 0x10), "Quad9"),
    dns(v6(0x2620, 0xfe, 0, 0, 0, 0, 0xfe, 0x10), "Quad9"),
    dns(v6(0x2620, 0xfe, 0, 0, 0, 0, 0, 0x11), "Quad9"),
    dns(v6(0x2620, 0xfe, 0, 0, 0, 0, 0xfe, 0x11), "Quad9"),
    // OpenDNS
    dns(v4(208, 67, 222, 222), "OpenDNS"),
    dns(v4(208, 67, 220, 220), "OpenDNS"),
    dns(v6(0x2620, 0x119, 0x35, 0, 0, 0, 0, 0x35), "OpenDNS"),
    dns(v6(0x2620, 0x119, 0x53, 0, 0, 0, 0, 0x53), "OpenDNS"),
    // AdGuard
    dns(v4(94, 140, 14, 14), "AdGuard"),
    dns(v4(94, 140, 15, 15), "AdGuard"),
    dns(v6(0x2a10, 0x50c0, 0, 0, 0, 0, 0xad1, 0xff), "AdGuard"),
    dns(v6(0x2a10, 0x50c0, 0, 0, 0, 0, 0xad2, 0xff), "AdGuard"),
    // AliDNS
    dns(v4(223, 5, 5, 5), "阿里 DNS"),
    dns(v4(223, 6, 6, 6), "阿里 DNS"),
    dns(v6(0x2400, 0x3200, 0, 0, 0, 0, 0, 0x1), "阿里 DNS"),
    dns(v6(0x2400, 0x3200, 0xbaba, 0, 0, 0, 0, 0x1), "阿里 DNS"),
    // DNSPod (Tencent)
    dns(v4(119, 29, 29, 29), "腾讯 DNSPod"),
    dns(v4(119, 28, 28, 28), "腾讯 DNSPod"),
    dns(v4(182, 254, 116, 116), "腾讯 DNSPod"),
    dns(v4(182, 254, 118, 118), "腾讯 DNSPod"),
    dns(v4(1, 12, 12, 12), "腾讯 DNSPod"),
    dns(v4(120, 53, 53, 53), "腾讯 DNSPod"),
    dns(v6(0x2402, 0x4e00, 0, 0, 0, 0, 0, 0), "腾讯 DNSPod"),
    // Baidu
    dns(v4(180, 76, 76, 76), "百度 DNS"),
    dns(v6(0x2400, 0xda00, 0, 0, 0, 0, 0, 0x6666), "百度 DNS"),
    // 114DNS
    dns(v4(114, 114, 114, 114), "114DNS"),
    dns(v4(114, 114, 115, 115), "114DNS"),
    // 360
    dns(v4(101, 226, 4, 6), "360 DNS"),
    dns(v4(218, 30, 118, 6), "360 DNS"),
    // CNNIC
    dns(v4(1, 2, 4, 8), "CNNIC"),
    dns(v4(210, 2, 4, 8), "CNNIC"),
];

/// Classifies an IP address. IPv4-mapped (`::ffff:a.b.c.d`), IPv4-compatible, NAT64
/// (`64:ff9b::/96`) and 6to4 (`2002::/16`) addresses are judged by the IPv4 address they embed,
/// because that is where packets to them can end up.
pub fn classify_ip(ip: IpAddr) -> AddressClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return classify_v6(v6);
            }
            if let Some(embedded) = embedded_v4(v6) {
                let inner = classify_v4(embedded);
                if inner != AddressClass::Public {
                    return inner;
                }
            }
            classify_v6(v6)
        }
    }
}

fn public_dns(ip: IpAddr) -> Option<&'static str> {
    PUBLIC_DNS.iter().find(|e| e.ip == ip).map(|e| e.operator)
}

fn classify_v4(ip: Ipv4Addr) -> AddressClass {
    use AddressClass::{Forbidden, Private, Public};
    let [a, b, c, d] = ip.octets();
    if a == 127 {
        return Forbidden(ForbiddenAddress::Loopback);
    }
    if a == 0 {
        return Forbidden(ForbiddenAddress::Unspecified);
    }
    if ip == Ipv4Addr::BROADCAST {
        return Forbidden(ForbiddenAddress::Broadcast);
    }
    if a == 169 && b == 254 {
        return Forbidden(ForbiddenAddress::LinkLocal);
    }
    if (224..=239).contains(&a) {
        return Forbidden(ForbiddenAddress::Multicast);
    }
    if a >= 240 {
        return Forbidden(ForbiddenAddress::Reserved);
    }
    if a == 192 && b == 0 && c == 0 {
        return Forbidden(ForbiddenAddress::Reserved);
    }
    if a == 198 && (b & 0xfe) == 18 {
        return Forbidden(ForbiddenAddress::FakeIpRange);
    }
    // 172.30.0.0/30
    if a == 172 && b == 30 && c == 0 && d < 4 {
        return Forbidden(ForbiddenAddress::QingzhouTun);
    }
    if let Some(op) = public_dns(IpAddr::V4(ip)) {
        return Forbidden(ForbiddenAddress::PublicDns(op));
    }
    if a == 10 || (a == 172 && (b & 0xf0) == 16) || (a == 192 && b == 168) {
        return Private(PrivateAddress::Private);
    }
    if a == 100 && (b & 0xc0) == 64 {
        return Private(PrivateAddress::SharedCgnat);
    }
    Public
}

fn classify_v6(ip: Ipv6Addr) -> AddressClass {
    use AddressClass::{Forbidden, Private, Public};
    let s = ip.segments();
    let [s0, s1, s2, s3, s4, s5, s6, s7] = s;
    if ip.is_loopback() {
        return Forbidden(ForbiddenAddress::Loopback);
    }
    if ip.is_unspecified() {
        return Forbidden(ForbiddenAddress::Unspecified);
    }
    if (s0 & 0xff00) == 0xff00 {
        return Forbidden(ForbiddenAddress::Multicast);
    }
    if (s0 & 0xffc0) == 0xfe80 {
        return Forbidden(ForbiddenAddress::LinkLocal);
    }
    // 100::/64 discard-only
    if s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0 {
        return Forbidden(ForbiddenAddress::Reserved);
    }
    // fdfe:dcba:9876::/126
    if s0 == 0xfdfe
        && s1 == 0xdcba
        && s2 == 0x9876
        && s3 == 0
        && s4 == 0
        && s5 == 0
        && s6 == 0
        && s7 < 4
    {
        return Forbidden(ForbiddenAddress::QingzhouTun);
    }
    if let Some(op) = public_dns(IpAddr::V6(ip)) {
        return Forbidden(ForbiddenAddress::PublicDns(op));
    }
    // Remaining ::/8 (IPv4-compatible and other reserved forms not caught above).
    if s0 == 0 {
        return Forbidden(ForbiddenAddress::Reserved);
    }
    if (s0 & 0xfe00) == 0xfc00 {
        return Private(PrivateAddress::UniqueLocal);
    }
    if (s0 & 0xffc0) == 0xfec0 {
        return Private(PrivateAddress::Private);
    }
    Public
}

/// The IPv4 address an IPv6 address carries in a well-known translation format.
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    let [s0, s1, s2, s3, s4, s5, s6, s7] = s;
    let tail = Ipv4Addr::new((s6 >> 8) as u8, s6 as u8, (s7 >> 8) as u8, s7 as u8);
    // ::ffff:a.b.c.d and ::a.b.c.d
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && (s5 == 0xffff || s5 == 0) {
        return Some(tail);
    }
    // 64:ff9b::/96 (NAT64 well-known prefix)
    if s0 == 0x64 && s1 == 0xff9b && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 {
        return Some(tail);
    }
    // 2002:AABB:CCDD::/48 (6to4)
    if s0 == 0x2002 {
        return Some(Ipv4Addr::new(
            (s1 >> 8) as u8,
            s1 as u8,
            (s2 >> 8) as u8,
            s2 as u8,
        ));
    }
    None
}

/// Classifies a host. Domains are judged by name only (the service layer judges the resolved
/// addresses with [`check_ip`]).
pub fn classify_host(host: &Host) -> AddressClass {
    match host {
        Host::Ip(ip) => classify_ip(*ip),
        Host::Domain(d) => {
            let name = d.as_str();
            if name == "localhost" || name.ends_with(".localhost") {
                return AddressClass::Forbidden(ForbiddenAddress::Loopback);
            }
            const LOCAL_SUFFIXES: &[&str] = &[
                ".local",
                ".lan",
                ".home.arpa",
                ".internal",
                ".intranet",
                ".localdomain",
                ".home",
                ".corp",
            ];
            if !name.contains('.') || LOCAL_SUFFIXES.iter().any(|s| name.ends_with(s)) {
                return AddressClass::Private(PrivateAddress::LocalName);
            }
            AddressClass::Public
        }
    }
}

fn verdict(class: AddressClass, policy: &AddressPolicy) -> AddressVerdict {
    match class {
        AddressClass::Public => AddressVerdict::Allow,
        AddressClass::Forbidden(_) => AddressVerdict::Reject(class),
        AddressClass::Private(_) => match policy.private_servers {
            PrivateServers::Reject => AddressVerdict::Reject(class),
            PrivateServers::AllowWithWarning => AddressVerdict::Warn(class),
        },
    }
}

/// Checks an IP address (a literal server, or an address a domain server resolved to).
pub fn check_ip(ip: IpAddr, policy: &AddressPolicy) -> AddressVerdict {
    verdict(classify_ip(ip), policy)
}

/// Checks a host as written in the node.
pub fn check_host(host: &Host, policy: &AddressPolicy) -> AddressVerdict {
    verdict(classify_host(host), policy)
}

impl AddressClass {
    /// Explanation for the user (Simplified Chinese).
    pub fn message(self) -> String {
        match self {
            AddressClass::Public => "公网地址".to_owned(),
            AddressClass::Private(p) => match p {
                PrivateAddress::Private => "服务器是局域网私有地址".to_owned(),
                PrivateAddress::SharedCgnat => {
                    "服务器是运营商共享地址（100.64.0.0/10，也常用于组网工具）".to_owned()
                }
                PrivateAddress::UniqueLocal => "服务器是 IPv6 本地地址（fc00::/7）".to_owned(),
                PrivateAddress::LocalName => "服务器是局域网名称，只能在本地网络解析".to_owned(),
            },
            AddressClass::Forbidden(f) => match f {
                ForbiddenAddress::Loopback => "服务器地址指向本机（回环地址），不能用".to_owned(),
                ForbiddenAddress::Unspecified => {
                    "服务器地址是未指定地址（0.0.0.0 或 ::），不能用".to_owned()
                }
                ForbiddenAddress::LinkLocal => "服务器地址是链路本地地址，不能用".to_owned(),
                ForbiddenAddress::Multicast => "服务器地址是组播地址，不能用".to_owned(),
                ForbiddenAddress::Broadcast => "服务器地址是广播地址，不能用".to_owned(),
                ForbiddenAddress::Reserved => "服务器地址是保留地址，不能用".to_owned(),
                ForbiddenAddress::FakeIpRange => {
                    "服务器地址在 198.18.0.0/15（其他代理软件的虚拟 IP 段），不是真实的服务器地址"
                        .to_owned()
                }
                ForbiddenAddress::QingzhouTun => {
                    "服务器地址和轻舟自己的隧道网段冲突，不能用".to_owned()
                }
                ForbiddenAddress::PublicDns(op) => {
                    format!("服务器地址是公共 DNS（{op}），不是代理服务器，不能用")
                }
            },
        }
    }
}

impl fmt::Display for AddressClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;
    use crate::host::parse_host;

    fn class(s: &str) -> AddressClass {
        classify_ip(s.parse().unwrap())
    }

    #[test]
    fn forbidden_v4() {
        for s in [
            "127.0.0.1",
            "127.255.255.254",
            "0.0.0.0",
            "0.1.2.3",
            "169.254.1.1",
            "224.0.0.1",
            "239.255.255.255",
            "255.255.255.255",
            "240.0.0.1",
            "192.0.0.8",
            "198.18.0.1",
            "198.19.255.255",
            "172.30.0.1",
            "172.30.0.3",
            "1.1.1.1",
            "8.8.8.8",
            "9.9.9.9",
            "223.5.5.5",
            "119.29.29.29",
            "114.114.114.114",
        ] {
            assert!(matches!(class(s), AddressClass::Forbidden(_)), "{s}");
        }
    }

    #[test]
    fn forbidden_v6() {
        for s in [
            "::1",
            "::",
            "fe80::1",
            "ff02::1",
            "100::1",
            "fdfe:dcba:9876::1",
            "fdfe:dcba:9876::3",
            "::ffff:127.0.0.1",
            "::ffff:1.1.1.1",
            "64:ff9b::808:808",
            "2002:7f00:1::1",
            "2606:4700:4700::1111",
            "2400:3200::1",
            "::127.0.0.1",
        ] {
            assert!(matches!(class(s), AddressClass::Forbidden(_)), "{s}");
        }
    }

    #[test]
    fn private_and_public() {
        for s in [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "fd00::1",
            "::ffff:192.168.0.1",
            "172.30.0.4",
            "fdfe:dcba:9876::4",
        ] {
            assert!(matches!(class(s), AddressClass::Private(_)), "{s}");
        }
        for s in [
            "192.0.2.1",
            "198.51.100.7",
            "203.0.113.9",
            "2001:db8::1",
            "172.32.0.1",
            "1.1.1.4",
        ] {
            assert_eq!(class(s), AddressClass::Public, "{s}");
        }
    }

    #[test]
    fn policy() {
        let strict = AddressPolicy {
            private_servers: PrivateServers::Reject,
        };
        let lax = AddressPolicy::default();
        let ip = "192.168.1.1".parse().unwrap();
        assert!(matches!(check_ip(ip, &strict), AddressVerdict::Reject(_)));
        assert!(matches!(check_ip(ip, &lax), AddressVerdict::Warn(_)));
        assert!(matches!(
            check_ip("1.1.1.1".parse().unwrap(), &lax),
            AddressVerdict::Reject(_)
        ));
    }

    #[test]
    fn host_names() {
        let lax = AddressPolicy::default();
        let h = |s: &str| parse_host(s).unwrap().host;
        assert!(matches!(
            check_host(&h("localhost"), &lax),
            AddressVerdict::Reject(_)
        ));
        assert!(matches!(
            check_host(&h("a.localhost"), &lax),
            AddressVerdict::Reject(_)
        ));
        assert!(matches!(
            check_host(&h("nas.local"), &lax),
            AddressVerdict::Warn(_)
        ));
        assert!(matches!(
            check_host(&h("router"), &lax),
            AddressVerdict::Warn(_)
        ));
        assert_eq!(
            check_host(&h("node.example.com"), &lax),
            AddressVerdict::Allow
        );
    }

    #[test]
    fn dns_table_is_consistent() {
        for e in PUBLIC_DNS {
            assert!(
                matches!(
                    classify_ip(e.ip),
                    AddressClass::Forbidden(ForbiddenAddress::PublicDns(_))
                ),
                "{}",
                e.ip
            );
        }
    }
}
