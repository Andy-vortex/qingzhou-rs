//! Read-only detection of "another VPN has taken over the default route".
//!
//! # Method
//!
//! 1. Read the IPv4 adapters (`GetAdaptersAddresses`, `AF_INET`): LUID, friendly
//!    name, description, interface type, tunnel type, operational status, IPv4
//!    interface metric and IPv4 unicast addresses.
//! 2. Read the IPv4 routing table (`GetIpForwardTable2`, `AF_INET`).
//! 3. For a fixed set of sample destinations spread over the public unicast space
//!    ([`SAMPLE_DESTINATIONS`], one per /3 block below the multicast range; they are
//!    only used as lookup keys and are never contacted), pick the route Windows would
//!    use: longest matching prefix first, then the lowest effective metric, which the
//!    documentation defines as route metric + interface metric. Routes on adapters
//!    that are not up are ignored. A sample whose best routes tie on different
//!    adapters counts for nobody.
//! 4. The adapter that wins the most samples is the *holder*. Only if it wins at least
//!    [`TAKEOVER_SAMPLES`] of them is it said to carry the default route; a VPN that
//!    sends "everything" through itself captures every sample (whether it installs
//!    `0.0.0.0/0` or split routes such as `0.0.0.0/1` + `128.0.0.0/1`), while a split
//!    tunnel that only routes some company ranges does not.
//! 5. The holder is classified (rules below). The verdict is [`Verdict::OtherVpn`] only
//!    when the holder is not Qingzhou's own adapter *and* its type is positively
//!    virtual/tunnel.
//!
//! # Classification rules (false positives are worse than misses)
//!
//! | Interface type (IANA `ifType`) | Kind | Counts as VPN |
//! |---|---|---|
//! | 53 `propVirtual` (Wintun, WireGuard, OpenVPN DCO, ...) | [`AdapterKind::VirtualTunnel`] | yes |
//! | 131 `tunnel`, except the system IPv6 transition tunnels (6to4, ISATAP, Teredo, IP-HTTPS) | [`AdapterKind::VirtualTunnel`] | yes |
//! | 131 `tunnel` of a system IPv6 transition type | [`AdapterKind::SystemTunnel`] | no |
//! | 6 Ethernet whose description starts with `TAP-` (TAP-Windows driver family) | [`AdapterKind::TapVirtual`] | yes |
//! | 6 Ethernet otherwise (physical, Hyper-V/WSL vEthernet, VMware/VirtualBox, Bluetooth PAN, docking) | [`AdapterKind::Ethernet`] | no |
//! | 71 Wi-Fi | [`AdapterKind::Wireless`] | no |
//! | 243/244 mobile broadband | [`AdapterKind::MobileBroadband`] | no |
//! | 23 PPP (dial-up, PPPoE broadband, and also the built-in Windows VPN client) | [`AdapterKind::Ppp`] | no |
//! | 24 loopback | [`AdapterKind::Loopback`] | no |
//! | anything else | [`AdapterKind::Other`] | no |
//!
//! Qingzhou's own adapter is recognised first, by friendly name (case-insensitive) or
//! by having an IPv4 address inside one of its networks ([`OwnAdapter`]).
//!
//! Known misses (by design, to avoid false alarms): VPNs that present an ordinary
//! Ethernet-type adapter without a `TAP-` description (some corporate clients), the
//! built-in Windows VPN client (PPP type, indistinguishable here from PPPoE), VPNs
//! that redirect traffic without routes (filter drivers), and IPv6-only takeovers.
//!
//! The result never contains addresses, MAC addresses or LUIDs: only the holder's
//! friendly name, description, kind, the evidence, and route figures.

use std::net::Ipv4Addr;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_NOT_FOUND};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, GetIpForwardTable2, IP_ADAPTER_ADDRESSES_LH,
    IP_ADAPTER_UNICAST_ADDRESS_LH, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

use crate::error::{Error, ErrorKind, Result};
use crate::process::eq_ignore_case;

/// Sample destinations: `16.0.0.1`, `48.0.0.1`, ..., `208.0.0.1` (the first host of
/// every other /4, i.e. one per /3 of `0.0.0.0/3` .. `192.0.0.0/3`). None lies in a
/// private, shared, loopback, link-local, documentation or multicast range. They are
/// routing-table lookup keys only; nothing is sent to them.
pub const SAMPLE_DESTINATIONS: [Ipv4Addr; 7] = {
    let mut out = [Ipv4Addr::UNSPECIFIED; 7];
    let mut k = 0;
    while k < 7 {
        out[k] = Ipv4Addr::new(16 + 32 * k as u8, 0, 0, 1);
        k += 1;
    }
    out
};

/// Samples the holder must win to be considered the default-route carrier.
pub const TAKEOVER_SAMPLES: u8 = 5;

/// Upper bounds on what is read from the system.
const MAX_ADAPTERS: usize = 1024;
const MAX_ADDRESSES_PER_ADAPTER: usize = 256;
const MAX_ROUTES: usize = 1 << 16;
/// Longest name or description kept, in UTF-16 units; longer ones are truncated.
const MAX_TEXT_UNITS: usize = 512;
const ADAPTERS_INITIAL_BYTES: u32 = 15 * 1024;
const ADAPTERS_MAX_BYTES: u32 = 16 * 1024 * 1024;
const ADAPTERS_ATTEMPTS: usize = 4;

const IF_TYPE_ETHERNET: u32 = 6;
const IF_TYPE_PPP: u32 = 23;
const IF_TYPE_LOOPBACK: u32 = 24;
const IF_TYPE_PROP_VIRTUAL: u32 = 53;
const IF_TYPE_WIFI: u32 = 71;
const IF_TYPE_TUNNEL: u32 = 131;
const IF_TYPE_WWANPP: u32 = 243;
const IF_TYPE_WWANPP2: u32 = 244;
const TUNNEL_TYPE_6TO4: i32 = 11;
const TUNNEL_TYPE_ISATAP: i32 = 13;
const TUNNEL_TYPE_TEREDO: i32 = 14;
const TUNNEL_TYPE_IPHTTPS: i32 = 15;
const OPER_STATUS_UP: i32 = 1;

/// An IPv4 network (address + prefix length).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ipv4Net {
    /// Network address (host bits are ignored when matching).
    pub addr: Ipv4Addr,
    /// Prefix length, 0..=32.
    pub prefix_len: u8,
}

impl Ipv4Net {
    /// Parses `"a.b.c.d/n"`; `None` if malformed or `n > 32`.
    pub fn parse(s: &str) -> Option<Self> {
        let (addr, len) = s.split_once('/')?;
        let prefix_len: u8 = len.parse().ok()?;
        if prefix_len > 32 {
            return None;
        }
        Some(Self {
            addr: addr.parse().ok()?,
            prefix_len,
        })
    }

    /// Whether `ip` lies in this network. A prefix length above 32 matches nothing.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        if self.prefix_len > 32 {
            return false;
        }
        let mask = if self.prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.prefix_len))
        };
        u32::from(ip) & mask == u32::from(self.addr) & mask
    }
}

/// How to recognise Qingzhou's own adapter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnAdapter {
    /// Friendly names the adapter may have (compared ignoring case).
    pub names: Vec<String>,
    /// IPv4 networks assigned to it; an adapter with an address inside any of them is
    /// considered ours.
    pub networks: Vec<Ipv4Net>,
}

/// One IPv4 adapter as read from the system (input to [`assess`]).
///
/// `ipv4_addresses` is used only to recognise the own adapter and is never part of
/// the result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterInfo {
    /// Interface LUID (key for routes).
    pub luid: u64,
    /// Friendly name ("Ethernet", "Wi-Fi", ...).
    pub friendly_name: String,
    /// Driver description.
    pub description: String,
    /// IANA interface type.
    pub if_type: u32,
    /// Tunnel type (0 when not a tunnel).
    pub tunnel_type: i32,
    /// Operational status is up.
    pub up: bool,
    /// IPv4 interface metric.
    pub ipv4_metric: u32,
    /// IPv4 unicast addresses.
    pub ipv4_addresses: Vec<Ipv4Addr>,
}

/// One IPv4 route (input to [`assess`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteInfo {
    /// LUID of the outgoing interface.
    pub luid: u64,
    /// Destination prefix.
    pub destination: Ipv4Net,
    /// Route metric offset (effective metric = this + interface metric).
    pub metric: u32,
}

/// What kind of adapter the holder is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AdapterKind {
    /// Qingzhou's own adapter.
    Own,
    /// Virtual or tunnel adapter of the kind VPN clients create.
    VirtualTunnel,
    /// TAP-Windows-family virtual Ethernet adapter.
    TapVirtual,
    /// System IPv6 transition tunnel (6to4, ISATAP, Teredo, IP-HTTPS).
    SystemTunnel,
    /// Ethernet-type adapter (physical or hypervisor/WSL/Bluetooth virtual NIC).
    Ethernet,
    /// Wi-Fi.
    Wireless,
    /// Mobile broadband.
    MobileBroadband,
    /// PPP (dial-up, PPPoE, built-in Windows VPN).
    Ppp,
    /// Loopback.
    Loopback,
    /// Another interface type (IANA `ifType`).
    Other(u32),
}

impl AdapterKind {
    /// Whether this kind counts as another VPN when it carries the default route.
    pub const fn is_vpn_like(self) -> bool {
        matches!(self, Self::VirtualTunnel | Self::TapVirtual)
    }
}

/// Why the holder was classified as it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Evidence {
    /// Friendly name matches one of [`OwnAdapter::names`].
    OwnName,
    /// Has an IPv4 address inside one of [`OwnAdapter::networks`].
    OwnNetwork,
    /// Interface type 53 (`propVirtual`).
    VirtualInterfaceType,
    /// Interface type 131 (`tunnel`) with this tunnel type.
    TunnelInterfaceType(i32),
    /// Ethernet type with a TAP-Windows-family description.
    TapDescription,
    /// The interface type is not one that VPN clients are recognised by.
    NotVirtualType(u32),
}

/// The adapter that carries most of the sample destinations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteHolder {
    /// Friendly name.
    pub friendly_name: String,
    /// Driver description.
    pub description: String,
    /// Classification.
    pub kind: AdapterKind,
    /// Evidence for the classification.
    pub evidence: Vec<Evidence>,
    /// Samples routed through this adapter.
    pub samples_won: u8,
    /// Samples considered.
    pub samples_total: u8,
    /// Prefix length of the route that won the first of its samples (0 for a plain
    /// default route, 1 for a split default, ...).
    pub route_prefix_len: u8,
    /// Effective metric (route + interface) of that route.
    pub effective_metric: u32,
}

/// Overall result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// No usable route covers the samples (offline).
    NoDefaultRoute,
    /// The default route is on an adapter that is not a VPN.
    Clear,
    /// The default route is on Qingzhou's own adapter.
    Own,
    /// The default route is on another VPN's virtual or tunnel adapter.
    OtherVpn,
    /// The samples are split between adapters; no single adapter carries the default
    /// route. Treat as "not taken over".
    Inconclusive,
}

/// Result of [`detect`] / [`assess`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assessment {
    /// The verdict.
    pub verdict: Verdict,
    /// The adapter that won most samples, if any route matched at all.
    pub holder: Option<RouteHolder>,
}

impl Assessment {
    /// True only for [`Verdict::OtherVpn`].
    pub fn other_vpn(&self) -> bool {
        self.verdict == Verdict::OtherVpn
    }
}

fn classify(adapter: &AdapterInfo, own: &OwnAdapter) -> (AdapterKind, Vec<Evidence>) {
    let mut own_evidence = Vec::new();
    if own
        .names
        .iter()
        .any(|n| eq_ignore_case(n.as_ref(), adapter.friendly_name.as_ref()))
    {
        own_evidence.push(Evidence::OwnName);
    }
    if adapter
        .ipv4_addresses
        .iter()
        .any(|ip| own.networks.iter().any(|net| net.contains(*ip)))
    {
        own_evidence.push(Evidence::OwnNetwork);
    }
    if !own_evidence.is_empty() {
        return (AdapterKind::Own, own_evidence);
    }
    match adapter.if_type {
        IF_TYPE_PROP_VIRTUAL => (
            AdapterKind::VirtualTunnel,
            vec![Evidence::VirtualInterfaceType],
        ),
        IF_TYPE_TUNNEL => match adapter.tunnel_type {
            TUNNEL_TYPE_6TO4 | TUNNEL_TYPE_ISATAP | TUNNEL_TYPE_TEREDO | TUNNEL_TYPE_IPHTTPS => (
                AdapterKind::SystemTunnel,
                vec![Evidence::NotVirtualType(IF_TYPE_TUNNEL)],
            ),
            t => (
                AdapterKind::VirtualTunnel,
                vec![Evidence::TunnelInterfaceType(t)],
            ),
        },
        IF_TYPE_ETHERNET => {
            let d = adapter.description.as_bytes();
            if d.len() >= 4 && d[..4].eq_ignore_ascii_case(b"TAP-") {
                (AdapterKind::TapVirtual, vec![Evidence::TapDescription])
            } else {
                (
                    AdapterKind::Ethernet,
                    vec![Evidence::NotVirtualType(IF_TYPE_ETHERNET)],
                )
            }
        }
        t => {
            let kind = match t {
                IF_TYPE_WIFI => AdapterKind::Wireless,
                IF_TYPE_WWANPP | IF_TYPE_WWANPP2 => AdapterKind::MobileBroadband,
                IF_TYPE_PPP => AdapterKind::Ppp,
                IF_TYPE_LOOPBACK => AdapterKind::Loopback,
                other => AdapterKind::Other(other),
            };
            (kind, vec![Evidence::NotVirtualType(t)])
        }
    }
}

/// Outcome of the route lookup for one sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Best {
    /// No usable route matches.
    NoRoute,
    /// The best routes tie on different adapters.
    Tie,
    /// (adapter index, prefix length, effective metric).
    Route(usize, u8, u32),
}

/// The route Windows would pick for `dest`.
fn best_route(adapters: &[AdapterInfo], routes: &[RouteInfo], dest: Ipv4Addr) -> Best {
    let mut best: Option<(usize, u8, u32)> = None;
    let mut tied = false;
    for route in routes {
        if route.destination.prefix_len > 32 || !route.destination.contains(dest) {
            continue;
        }
        let Some(idx) = adapters.iter().position(|a| a.luid == route.luid && a.up) else {
            continue;
        };
        let metric = route.metric.saturating_add(adapters[idx].ipv4_metric);
        let candidate = (idx, route.destination.prefix_len, metric);
        match best {
            None => {
                best = Some(candidate);
                tied = false;
            }
            Some((bi, bl, bm)) => {
                let better = candidate.1 > bl || (candidate.1 == bl && metric < bm);
                if better {
                    best = Some(candidate);
                    tied = false;
                } else if candidate.1 == bl && metric == bm && idx != bi {
                    tied = true;
                }
            }
        }
    }
    match best {
        None => Best::NoRoute,
        Some(_) if tied => Best::Tie,
        Some((i, l, m)) => Best::Route(i, l, m),
    }
}

/// Decides from an injected adapter list and route table. Pure; used by [`detect`].
pub fn assess(adapters: &[AdapterInfo], routes: &[RouteInfo], own: &OwnAdapter) -> Assessment {
    let total = SAMPLE_DESTINATIONS.len() as u8;
    let mut wins: Vec<(usize, u8, u8, u32)> = Vec::new(); // (adapter, count, first prefix, first metric)
    let mut any_route = false;
    for dest in SAMPLE_DESTINATIONS {
        match best_route(adapters, routes, dest) {
            Best::NoRoute => {}
            Best::Tie => any_route = true,
            Best::Route(idx, len, metric) => {
                any_route = true;
                match wins.iter_mut().find(|w| w.0 == idx) {
                    Some(w) => w.1 += 1,
                    None => wins.push((idx, 1, len, metric)),
                }
            }
        }
    }
    if !any_route {
        return Assessment {
            verdict: Verdict::NoDefaultRoute,
            holder: None,
        };
    }
    if wins.is_empty() {
        // Every sample tied between adapters.
        return Assessment {
            verdict: Verdict::Inconclusive,
            holder: None,
        };
    }
    // Most samples; on equal counts the first seen (deterministic).
    let mut top = wins[0];
    for w in &wins[1..] {
        if w.1 > top.1 {
            top = *w;
        }
    }
    let (idx, won, prefix_len, metric) = top;
    let adapter = &adapters[idx];
    let (kind, evidence) = classify(adapter, own);
    let verdict = if won < TAKEOVER_SAMPLES {
        Verdict::Inconclusive
    } else if kind == AdapterKind::Own {
        Verdict::Own
    } else if kind.is_vpn_like() {
        Verdict::OtherVpn
    } else {
        Verdict::Clear
    };
    Assessment {
        verdict,
        holder: Some(RouteHolder {
            friendly_name: adapter.friendly_name.clone(),
            description: adapter.description.clone(),
            kind,
            evidence,
            samples_won: won,
            samples_total: total,
            route_prefix_len: prefix_len,
            effective_metric: metric,
        }),
    }
}

/// Reads the system's adapters and IPv4 routes and assesses them. Read-only;
/// `GetAdaptersAddresses` walks all interface tables and can take tens of
/// milliseconds, so call it from a worker thread rather than a latency-sensitive one.
pub fn detect(own: &OwnAdapter) -> Result<Assessment> {
    let adapters = read_adapters()?;
    let routes = read_routes()?;
    Ok(assess(&adapters, &routes, own))
}

/// Reads a NUL-terminated UTF-16 string, at most [`MAX_TEXT_UNITS`] units.
///
/// # Safety
///
/// `p` must be NULL or point to a NUL-terminated UTF-16 string that stays valid for
/// the call.
unsafe fn read_wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: the caller guarantees a NUL-terminated string; we stop at the NUL or at
    // the cap, so every read is within the string (or within its first MAX units).
    while len < MAX_TEXT_UNITS && unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: the `len` units just read are valid and initialised.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

fn read_adapters() -> Result<Vec<AdapterInfo>> {
    const OP: &str = "GetAdaptersAddresses";
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = ADAPTERS_INITIAL_BYTES;
    for _ in 0..ADAPTERS_ATTEMPTS {
        // 8-byte aligned, zeroed buffer of at least `size` bytes.
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let mut len = size;
        // SAFETY: `buf` is a writable, 8-byte-aligned buffer of at least `len` bytes
        // (IP_ADAPTER_ADDRESSES_LH needs 8-byte alignment); `len` is a valid in/out
        // pointer; Reserved is NULL; AF_INET and the flags are documented values.
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_INET),
                flags,
                ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut len,
            )
        };
        match rc {
            0 => {
                // SAFETY: on success the buffer holds a linked list of
                // IP_ADAPTER_ADDRESSES_LH whose pointers all refer into `buf`, which
                // stays alive and unmodified while `walk_adapters` runs.
                return Ok(unsafe { walk_adapters(buf.as_ptr().cast()) });
            }
            ERROR_NO_DATA => return Ok(Vec::new()),
            ERROR_BUFFER_OVERFLOW if len > size && len <= ADAPTERS_MAX_BYTES => {
                size = len.saturating_add(4096).min(ADAPTERS_MAX_BYTES);
            }
            ERROR_BUFFER_OVERFLOW => {
                return Err(Error::with_code(ErrorKind::LimitExceeded, OP, rc));
            }
            other => return Err(Error::win32(OP, other)),
        }
    }
    Err(Error::with_code(
        ErrorKind::LimitExceeded,
        OP,
        ERROR_BUFFER_OVERFLOW,
    ))
}

/// Walks the adapter list (bounded by the caps above).
///
/// # Safety
///
/// `first` must be NULL or the head of a list produced by a successful
/// `GetAdaptersAddresses` call whose buffer outlives this call.
unsafe fn walk_adapters(first: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<AdapterInfo> {
    let mut out = Vec::new();
    let mut cur = first;
    while !cur.is_null() && out.len() < MAX_ADAPTERS {
        // SAFETY: `cur` is a node of the API's list (caller contract), properly
        // aligned within the 8-byte-aligned buffer.
        let a = unsafe { &*cur };
        let mut addrs = Vec::new();
        let mut u: *const IP_ADAPTER_UNICAST_ADDRESS_LH = a.FirstUnicastAddress;
        while !u.is_null() && addrs.len() < MAX_ADDRESSES_PER_ADAPTER {
            // SAFETY: unicast nodes belong to the same API-produced buffer.
            let node = unsafe { &*u };
            let sa = node.Address;
            // SAFETY: `lpSockaddr` is NULL or points to `iSockaddrLength` bytes inside the
            // API-produced buffer, which outlives this call.
            let ip = unsafe { sockaddr_v4(sa.lpSockaddr.cast(), sa.iSockaddrLength) };
            if let Some(ip) = ip {
                addrs.push(ip);
            }
            u = node.Next;
        }
        out.push(AdapterInfo {
            // SAFETY: NET_LUID_LH is a union of a u64 and a bitfield view of the same
            // u64; reading `Value` is always valid.
            luid: unsafe { a.Luid.Value },
            // SAFETY: the API stores NUL-terminated strings (or NULL) in the buffer.
            friendly_name: unsafe { read_wide(a.FriendlyName) },
            // SAFETY: as above.
            description: unsafe { read_wide(a.Description) },
            if_type: a.IfType,
            tunnel_type: a.TunnelType,
            up: a.OperStatus == OPER_STATUS_UP,
            ipv4_metric: a.Ipv4Metric,
            ipv4_addresses: addrs,
        });
        cur = a.Next;
    }
    out
}

/// Reads an IPv4 address from a `SOCKADDR` of `len` bytes; `None` for other families
/// or short lengths.
///
/// # Safety
///
/// `p` must be NULL or valid for reads of `len` bytes.
unsafe fn sockaddr_v4(p: *const u8, len: i32) -> Option<Ipv4Addr> {
    if p.is_null() || len < 0 || (len as usize) < size_of::<SOCKADDR_IN>() {
        return None;
    }
    // SAFETY: `p` is valid for at least size_of::<SOCKADDR_IN>() bytes (checked);
    // `read_unaligned` imposes no alignment requirement; SOCKADDR_IN is plain data.
    let sin: SOCKADDR_IN = unsafe { ptr::read_unaligned(p.cast()) };
    if sin.sin_family != AF_INET {
        return None;
    }
    // SAFETY: every view of IN_ADDR's union is plain data of the same 4 bytes.
    let raw = unsafe { sin.sin_addr.S_un.S_addr };
    // S_addr holds the address in network byte order, i.e. its in-memory bytes are
    // the octets in order.
    Some(Ipv4Addr::from(raw.to_ne_bytes()))
}

/// Owns a table returned by `GetIpForwardTable2`; frees it with `FreeMibTable`.
struct MibTable(*mut MIB_IPFORWARD_TABLE2);

impl Drop for MibTable {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a successful GetIpForwardTable2 call and is
            // freed exactly once, as its documentation requires.
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }
}

fn read_routes() -> Result<Vec<RouteInfo>> {
    const OP: &str = "GetIpForwardTable2";
    let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    // SAFETY: AF_INET is documented; `table` is a valid out-pointer.
    let rc = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
    let table = MibTable(table);
    if rc == ERROR_NOT_FOUND {
        return Ok(Vec::new());
    }
    if rc != 0 {
        return Err(Error::win32(OP, rc));
    }
    if table.0.is_null() {
        return Err(Error::new(ErrorKind::Os, OP));
    }
    // SAFETY: on success `table.0` points to a MIB_IPFORWARD_TABLE2 allocated by the
    // system and alive until `table` is dropped.
    let count = unsafe { (*table.0).NumEntries } as usize;
    if count > MAX_ROUTES {
        return Err(Error::new(ErrorKind::LimitExceeded, OP));
    }
    // SAFETY: `Table` is the first element of an array of `NumEntries` rows laid out
    // as a C array (the documented padding is the same padding `repr(C)` gives the
    // windows-sys definitions), so `first.add(i)` for i < count stays in the
    // allocation.
    let first = unsafe { ptr::addr_of!((*table.0).Table).cast::<MIB_IPFORWARD_ROW2>() };
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        // SAFETY: see above; rows are properly aligned elements of that array.
        let row = unsafe { &*first.add(i) };
        // SAFETY: `si_family` overlays the family field of both union members.
        if unsafe { row.DestinationPrefix.Prefix.si_family } != AF_INET {
            continue;
        }
        // SAFETY: the family is AF_INET, so `Ipv4` is the active member.
        let raw = unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr };
        out.push(RouteInfo {
            // SAFETY: reading the u64 view of NET_LUID_LH is always valid.
            luid: unsafe { row.InterfaceLuid.Value },
            destination: Ipv4Net {
                addr: Ipv4Addr::from(raw.to_ne_bytes()),
                prefix_len: row.DestinationPrefix.PrefixLength,
            },
            metric: row.Metric,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const WAN: u64 = 1;
    const VPN: u64 = 2;
    const OWN: u64 = 3;
    const HYPERV: u64 = 4;

    fn adapter(luid: u64, name: &str, desc: &str, if_type: u32, metric: u32) -> AdapterInfo {
        AdapterInfo {
            luid,
            friendly_name: name.into(),
            description: desc.into(),
            if_type,
            tunnel_type: 0,
            up: true,
            ipv4_metric: metric,
            ipv4_addresses: vec![Ipv4Addr::new(192, 168, 1, 20)],
        }
    }

    fn route(luid: u64, net: &str, metric: u32) -> RouteInfo {
        RouteInfo {
            luid,
            destination: Ipv4Net::parse(net).unwrap(),
            metric,
        }
    }

    fn own() -> OwnAdapter {
        OwnAdapter {
            names: vec!["Qingzhou".into()],
            networks: vec![Ipv4Net::parse("172.30.0.0/30").unwrap()],
        }
    }

    fn wan() -> AdapterInfo {
        adapter(WAN, "Ethernet", "Intel(R) Ethernet Connection", 6, 25)
    }

    #[test]
    fn samples_are_public_unicast() {
        assert_eq!(SAMPLE_DESTINATIONS[0], Ipv4Addr::new(16, 0, 0, 1));
        assert_eq!(SAMPLE_DESTINATIONS[6], Ipv4Addr::new(208, 0, 0, 1));
        for ip in SAMPLE_DESTINATIONS {
            assert!(!ip.is_private() && !ip.is_loopback() && !ip.is_link_local());
            assert!(!ip.is_multicast() && !ip.is_documentation() && !ip.is_broadcast());
            assert!(!Ipv4Net::parse("100.64.0.0/10").unwrap().contains(ip));
            assert!(!Ipv4Net::parse("198.18.0.0/15").unwrap().contains(ip));
        }
        assert!(usize::from(TAKEOVER_SAMPLES) <= SAMPLE_DESTINATIONS.len());
    }

    #[test]
    fn net_parsing_and_matching() {
        let n = Ipv4Net::parse("172.30.0.0/30").unwrap();
        assert!(n.contains(Ipv4Addr::new(172, 30, 0, 1)));
        assert!(!n.contains(Ipv4Addr::new(172, 30, 0, 4)));
        assert!(
            Ipv4Net::parse("0.0.0.0/0")
                .unwrap()
                .contains(Ipv4Addr::new(8, 8, 4, 4))
        );
        assert!(
            Ipv4Net::parse("1.2.3.4/32")
                .unwrap()
                .contains(Ipv4Addr::new(1, 2, 3, 4))
        );
        assert!(Ipv4Net::parse("1.2.3.4/33").is_none());
        assert!(Ipv4Net::parse("1.2.3/8").is_none());
        assert!(Ipv4Net::parse("1.2.3.4").is_none());
        let bad = Ipv4Net {
            addr: Ipv4Addr::UNSPECIFIED,
            prefix_len: 40,
        };
        assert!(!bad.contains(Ipv4Addr::UNSPECIFIED));
    }

    #[test]
    fn plain_home_network_is_clear() {
        let a = [wan()];
        let r = [route(WAN, "0.0.0.0/0", 0), route(WAN, "192.168.1.0/24", 0)];
        let x = assess(&a, &r, &own());
        assert_eq!(x.verdict, Verdict::Clear);
        let h = x.holder.unwrap();
        assert_eq!(h.friendly_name, "Ethernet");
        assert_eq!(h.kind, AdapterKind::Ethernet);
        assert_eq!(h.samples_won, 7);
        assert_eq!(h.route_prefix_len, 0);
        assert_eq!(h.effective_metric, 25);
    }

    #[test]
    fn offline_is_no_default_route() {
        let a = [wan()];
        let r = [route(WAN, "192.168.1.0/24", 0)];
        assert_eq!(assess(&a, &r, &own()).verdict, Verdict::NoDefaultRoute);
        assert_eq!(assess(&[], &[], &own()).verdict, Verdict::NoDefaultRoute);
    }

    #[test]
    fn wintun_vpn_with_split_default_is_other_vpn() {
        let a = [
            wan(),
            adapter(VPN, "SomeVPN", "Wintun Userspace Tunnel", 53, 5),
        ];
        let r = [
            route(WAN, "0.0.0.0/0", 0),
            route(VPN, "0.0.0.0/1", 0),
            route(VPN, "128.0.0.0/1", 0),
        ];
        let x = assess(&a, &r, &own());
        assert_eq!(x.verdict, Verdict::OtherVpn);
        assert!(x.other_vpn());
        let h = x.holder.unwrap();
        assert_eq!(h.friendly_name, "SomeVPN");
        assert_eq!(h.kind, AdapterKind::VirtualTunnel);
        assert_eq!(h.evidence, vec![Evidence::VirtualInterfaceType]);
        assert_eq!(h.route_prefix_len, 1);
    }

    #[test]
    fn vpn_default_route_with_lower_metric_is_other_vpn() {
        let a = [wan(), adapter(VPN, "wg0", "WireGuard Tunnel", 53, 5)];
        let r = [route(WAN, "0.0.0.0/0", 0), route(VPN, "0.0.0.0/0", 0)];
        assert_eq!(assess(&a, &r, &own()).verdict, Verdict::OtherVpn);
    }

    #[test]
    fn vpn_with_higher_metric_default_does_not_hold_it() {
        let a = [wan(), adapter(VPN, "wg0", "WireGuard Tunnel", 53, 500)];
        let r = [route(WAN, "0.0.0.0/0", 0), route(VPN, "0.0.0.0/0", 0)];
        let x = assess(&a, &r, &own());
        assert_eq!(x.verdict, Verdict::Clear);
        assert_eq!(x.holder.unwrap().friendly_name, "Ethernet");
    }

    #[test]
    fn route_metric_offset_counts_toward_effective_metric() {
        let a = [wan(), adapter(VPN, "wg0", "WireGuard Tunnel", 53, 5)];
        let r = [route(WAN, "0.0.0.0/0", 0), route(VPN, "0.0.0.0/0", 100)];
        assert_eq!(assess(&a, &r, &own()).verdict, Verdict::Clear);
    }

    #[test]
    fn split_tunnel_for_company_ranges_is_not_a_takeover() {
        let a = [
            wan(),
            adapter(VPN, "Corp", "Wintun Userspace Tunnel", 53, 5),
        ];
        let r = [
            route(WAN, "0.0.0.0/0", 0),
            route(VPN, "10.0.0.0/8", 0),
            route(VPN, "144.0.0.0/8", 0),
        ];
        let x = assess(&a, &r, &own());
        assert_eq!(x.verdict, Verdict::Clear);
        assert_eq!(x.holder.unwrap().samples_won, 6);
    }

    #[test]
    fn samples_split_between_adapters_are_inconclusive() {
        let a = [
            wan(),
            adapter(VPN, "Half", "Wintun Userspace Tunnel", 53, 5),
        ];
        let r = [route(WAN, "0.0.0.0/1", 0), route(VPN, "128.0.0.0/1", 0)];
        let x = assess(&a, &r, &own());
        assert_eq!(x.verdict, Verdict::Inconclusive);
        assert!(!x.other_vpn());
    }

    #[test]
    fn own_adapter_by_name_or_network_is_own() {
        let mut ours = adapter(OWN, "QINGZHOU", "sing-tun Tunnel", 53, 0);
        ours.ipv4_addresses = vec![Ipv4Addr::new(10, 9, 9, 9)];
        let r = [route(WAN, "0.0.0.0/0", 0), route(OWN, "0.0.0.0/0", 0)];
        let x = assess(&[wan(), ours.clone()], &r, &own());
        assert_eq!(x.verdict, Verdict::Own);
        assert_eq!(x.holder.unwrap().evidence, vec![Evidence::OwnName]);

        ours.friendly_name = "Renamed".into();
        ours.ipv4_addresses = vec![Ipv4Addr::new(172, 30, 0, 1)];
        let x = assess(&[wan(), ours], &r, &own());
        assert_eq!(x.verdict, Verdict::Own);
        assert_eq!(x.holder.unwrap().evidence, vec![Evidence::OwnNetwork]);
    }

    #[test]
    fn tap_adapter_is_vpn_but_other_ethernet_virtuals_are_not() {
        let r = [route(WAN, "0.0.0.0/0", 0), route(VPN, "0.0.0.0/0", 0)];
        let tap = adapter(VPN, "Ethernet 3", "TAP-Windows Adapter V9", 6, 1);
        assert_eq!(assess(&[wan(), tap], &r, &own()).verdict, Verdict::OtherVpn);
        for desc in [
            "Hyper-V Virtual Ethernet Adapter",
            "VMware Virtual Ethernet Adapter for VMnet8",
            "VirtualBox Host-Only Ethernet Adapter",
            "Bluetooth Device (Personal Area Network)",
            "Realtek USB GbE Family Controller",
            "Cisco AnyConnect Virtual Miniport Adapter for Windows x64",
        ] {
            let nic = adapter(VPN, "vEthernet", desc, 6, 1);
            let x = assess(&[wan(), nic], &r, &own());
            assert_eq!(x.verdict, Verdict::Clear, "{desc}");
            assert_eq!(x.holder.unwrap().kind, AdapterKind::Ethernet);
        }
    }

    #[test]
    fn hyperv_wsl_switch_holding_default_is_clear() {
        // Host traffic through an external virtual switch's vEthernet adapter.
        let a = [
            adapter(
                HYPERV,
                "vEthernet (External)",
                "Hyper-V Virtual Ethernet Adapter",
                6,
                15,
            ),
            adapter(
                5,
                "vEthernet (WSL)",
                "Hyper-V Virtual Ethernet Adapter #2",
                6,
                5000,
            ),
        ];
        let r = [route(HYPERV, "0.0.0.0/0", 0), route(5, "172.20.0.0/20", 0)];
        assert_eq!(assess(&a, &r, &own()).verdict, Verdict::Clear);
    }

    #[test]
    fn wifi_mobile_ppp_loopback_are_not_vpn() {
        let r = [route(VPN, "0.0.0.0/0", 0)];
        for (if_type, kind) in [
            (71, AdapterKind::Wireless),
            (243, AdapterKind::MobileBroadband),
            (244, AdapterKind::MobileBroadband),
            (23, AdapterKind::Ppp),
            (24, AdapterKind::Loopback),
            (144, AdapterKind::Other(144)),
        ] {
            let a = [adapter(VPN, "x", "y", if_type, 1)];
            let x = assess(&a, &r, &own());
            assert_eq!(x.verdict, Verdict::Clear, "{if_type}");
            assert_eq!(x.holder.unwrap().kind, kind);
        }
    }

    #[test]
    fn system_ipv6_tunnels_are_not_vpn_but_other_tunnels_are() {
        let r = [route(VPN, "0.0.0.0/0", 0)];
        for t in [11, 13, 14, 15] {
            let mut a = adapter(VPN, "Teredo", "Teredo Tunneling Pseudo-Interface", 131, 1);
            a.tunnel_type = t;
            let x = assess(&[a], &r, &own());
            assert_eq!(x.verdict, Verdict::Clear);
            assert_eq!(x.holder.unwrap().kind, AdapterKind::SystemTunnel);
        }
        let mut gre = adapter(VPN, "gre", "tunnel", 131, 1);
        gre.tunnel_type = 2;
        let x = assess(&[gre], &r, &own());
        assert_eq!(x.verdict, Verdict::OtherVpn);
        assert_eq!(
            x.holder.unwrap().evidence,
            vec![Evidence::TunnelInterfaceType(2)]
        );
    }

    #[test]
    fn down_adapters_are_ignored() {
        let mut vpn = adapter(VPN, "wg0", "WireGuard Tunnel", 53, 1);
        vpn.up = false;
        let r = [route(WAN, "0.0.0.0/0", 0), route(VPN, "0.0.0.0/0", 0)];
        assert_eq!(assess(&[wan(), vpn], &r, &own()).verdict, Verdict::Clear);
    }

    #[test]
    fn routes_on_unknown_interfaces_are_ignored() {
        let r = [route(99, "0.0.0.0/0", 0), route(WAN, "0.0.0.0/0", 50)];
        let x = assess(&[wan()], &r, &own());
        assert_eq!(x.verdict, Verdict::Clear);
    }

    #[test]
    fn exact_ties_between_adapters_count_for_nobody() {
        let a = [
            adapter(WAN, "Ethernet", "NIC", 6, 10),
            adapter(VPN, "wg0", "WireGuard Tunnel", 53, 10),
        ];
        let r = [route(WAN, "0.0.0.0/0", 0), route(VPN, "0.0.0.0/0", 0)];
        let x = assess(&a, &r, &own());
        assert_eq!(x.verdict, Verdict::Inconclusive);
        assert!(x.holder.is_none());
    }

    #[test]
    fn metric_overflow_saturates() {
        let a = [adapter(WAN, "Ethernet", "NIC", 6, u32::MAX)];
        let r = [route(WAN, "0.0.0.0/0", u32::MAX)];
        let x = assess(&a, &r, &own());
        assert_eq!(x.holder.unwrap().effective_metric, u32::MAX);
    }

    #[test]
    fn sockaddr_parsing() {
        let mut sin = SOCKADDR_IN {
            sin_family: AF_INET,
            ..Default::default()
        };
        sin.sin_addr.S_un.S_addr = u32::from_ne_bytes([172, 30, 0, 1]);
        let p = (&sin as *const SOCKADDR_IN).cast::<u8>();
        let len = size_of::<SOCKADDR_IN>() as i32;
        // SAFETY: `p` points to a live SOCKADDR_IN of `len` bytes.
        let got = unsafe { sockaddr_v4(p, len) };
        assert_eq!(got, Some(Ipv4Addr::new(172, 30, 0, 1)));
        // SAFETY: shorter lengths are rejected before reading.
        assert_eq!(unsafe { sockaddr_v4(p, 4) }, None);
        // SAFETY: as above.
        assert_eq!(unsafe { sockaddr_v4(p, -1) }, None);
        // SAFETY: NULL is rejected.
        assert_eq!(unsafe { sockaddr_v4(ptr::null(), len) }, None);
        sin.sin_family = 23;
        let p = (&sin as *const SOCKADDR_IN).cast::<u8>();
        // SAFETY: as above.
        assert_eq!(unsafe { sockaddr_v4(p, len) }, None);
    }

    #[test]
    fn wide_strings_are_capped() {
        let long: Vec<u16> = std::iter::repeat_n(u16::from(b'a'), MAX_TEXT_UNITS + 10)
            .chain([0])
            .collect();
        // SAFETY: NUL-terminated buffer alive for the call.
        assert_eq!(unsafe { read_wide(long.as_ptr()) }.len(), MAX_TEXT_UNITS);
        // SAFETY: NULL is handled.
        assert_eq!(unsafe { read_wide(ptr::null()) }, "");
    }

    /// Real system, configuration-independent: whatever adapter holds the route,
    /// declaring it as our own must turn the verdict into `Own`, never `OtherVpn`.
    #[test]
    fn real_holder_declared_own_is_never_other_vpn() {
        let adapters = read_adapters().expect("adapters");
        let routes = read_routes().expect("routes");
        assert!(adapters.len() <= MAX_ADAPTERS);
        let x = assess(&adapters, &routes, &OwnAdapter::default());
        if let Some(h) = &x.holder {
            let as_own = OwnAdapter {
                names: vec![h.friendly_name.clone()],
                networks: Vec::new(),
            };
            let y = assess(&adapters, &routes, &as_own);
            assert_ne!(y.verdict, Verdict::OtherVpn);
            assert_eq!(y.holder.unwrap().kind, AdapterKind::Own);
        }
    }
}
