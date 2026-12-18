//! Whether an address is in mainland China, only to label the activity view ("直连程序 · 海外"):
//! the ranges of the domestic-address list `geoip-cn.srs` in the rules folder plus the extra
//! mainland ranges the configuration also sends direct (`CN_EXTRA_CIDRS`). Routing itself is the
//! network core's.
//!
//! The list file is sing-box's binary rule-set format as far as address lists go: `SRS`, a
//! version byte, then a zlib stream holding a count of rules, each a plain rule (`0`) of items
//! until `0xFF`, where the only item allowed is an address-range set (`6`, version `1`, a
//! big-endian 64-bit count of `from`/`to` pairs, each address a varint length of 4 or 16 and the
//! bytes), and the rule's "invert" flag must be off. Anything else makes the file unreadable,
//! and the activity view then simply leaves the mark out, as before. This follows the earlier
//! version's own reader of the same format.
//!
//! When it is read: when the service starts, and again after the list was updated (an automatic
//! or a requested update takes effect for the activity view right away, independent of the
//! running connection, which keeps its list until the next one).

use std::io::Read;
use std::net::IpAddr;
use std::path::Path;

/// Largest decompressed list read (the real one is a few hundred KiB).
const MAX_DECOMPRESSED: u64 = 64 * 1024 * 1024;
/// Most ranges read.
const MAX_RANGES: u64 = 2_000_000;

/// Sorted, merged address ranges (IPv4 as IPv4-mapped IPv6 so both share one order).
#[derive(Debug, Clone, Default)]
pub struct MainlandIps {
    ranges: Vec<(u128, u128)>,
}

impl MainlandIps {
    /// The ranges of `srs` plus `extra` (CIDR text); `None` when the file cannot be read.
    pub fn load(srs: &Path, extra: &[&str]) -> Option<Self> {
        let bytes = std::fs::read(srs).ok()?;
        Self::from_bytes(&bytes, extra)
    }

    /// As [`MainlandIps::load`], from the file's bytes.
    pub fn from_bytes(bytes: &[u8], extra: &[&str]) -> Option<Self> {
        let mut list = read_srs(bytes)?;
        for cidr in extra {
            list.push(cidr_range(cidr)?);
        }
        list.sort_unstable();
        let mut merged: Vec<(u128, u128)> = Vec::with_capacity(list.len());
        for (from, to) in list {
            match merged.last_mut() {
                Some(last) if from <= last.1.saturating_add(1) => last.1 = last.1.max(to),
                _ => merged.push((from, to)),
            }
        }
        Some(Self { ranges: merged })
    }

    /// Whether `ip` is inside one of the ranges.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let key = key(ip);
        let i = self.ranges.partition_point(|r| r.1 < key);
        self.ranges.get(i).is_some_and(|r| r.0 <= key)
    }
}

fn key(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from_be_bytes(v4.to_ipv6_mapped().octets()),
        IpAddr::V6(v6) => u128::from_be_bytes(v6.octets()),
    }
}

fn cidr_range(cidr: &str) -> Option<(u128, u128)> {
    let (addr, len) = cidr.split_once('/')?;
    let ip: IpAddr = addr.parse().ok()?;
    let len: u32 = len.parse().ok()?;
    let host_bits = match ip {
        IpAddr::V4(_) => 32u32.checked_sub(len)?,
        IpAddr::V6(_) => 128u32.checked_sub(len)?,
    };
    let from = key(ip);
    let span = if host_bits >= 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    };
    Some((from, from.checked_add(span)?))
}

fn read_srs(bytes: &[u8]) -> Option<Vec<(u128, u128)>> {
    if bytes.get(..3)? != b"SRS" {
        return None;
    }
    let body = bytes.get(4..)?;
    let mut r = flate2::read::ZlibDecoder::new(body).take(MAX_DECOMPRESSED);
    let mut list = Vec::new();
    let rules = uvarint(&mut r)?;
    for _ in 0..rules {
        if byte(&mut r)? != 0 {
            return None; // logical rule
        }
        loop {
            let item = byte(&mut r)?;
            if item == 0xFF {
                break;
            }
            if item != 6 || byte(&mut r)? != 1 {
                return None; // not an address-range set
            }
            let mut count = [0u8; 8];
            r.read_exact(&mut count).ok()?;
            let count = u64::from_be_bytes(count);
            if count > MAX_RANGES || list.len() as u64 + count > MAX_RANGES {
                return None;
            }
            for _ in 0..count {
                let from = address(&mut r)?;
                let to = address(&mut r)?;
                if to < from {
                    return None;
                }
                list.push((from, to));
            }
        }
        if byte(&mut r)? != 0 {
            return None; // inverted rule
        }
    }
    Some(list)
}

fn byte(r: &mut impl Read) -> Option<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).ok()?;
    Some(b[0])
}

fn uvarint(r: &mut impl Read) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    while shift < 64 {
        let b = byte(r)?;
        value |= u64::from(b & 0x7F) << shift;
        if b < 0x80 {
            return Some(value);
        }
        shift += 7;
    }
    None
}

fn address(r: &mut impl Read) -> Option<u128> {
    match uvarint(r)? {
        4 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).ok()?;
            Some(key(IpAddr::from(b)))
        }
        16 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).ok()?;
            Some(key(IpAddr::from(b)))
        }
        _ => None,
    }
}

/// The list in a rules folder, with the extra mainland ranges, shared.
pub(crate) fn load_from(rules_dir: &Path) -> Option<std::sync::Arc<MainlandIps>> {
    MainlandIps::load(
        &rules_dir.join("geoip-cn.srs"),
        &qz_config::constants::CN_EXTRA_CIDRS,
    )
    .map(std::sync::Arc::new)
}

/// The activity view's question: whether `ip` is in mainland China. Without a readable list
/// every address counts as mainland, so no abroad mark is shown (the behaviour before the list).
pub(crate) fn hook(
    list: std::sync::Arc<std::sync::RwLock<Option<std::sync::Arc<MainlandIps>>>>,
) -> std::sync::Arc<dyn Fn(IpAddr) -> bool + Send + Sync> {
    std::sync::Arc::new(move |ip| {
        list.read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_none_or(|m| m.contains(ip))
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    /// A list file in the format described above.
    pub(crate) fn srs(ranges: &[(IpAddr, IpAddr)]) -> Vec<u8> {
        let mut body = vec![1u8, 0, 6, 1];
        body.extend_from_slice(&(ranges.len() as u64).to_be_bytes());
        for (from, to) in ranges {
            for ip in [from, to] {
                match ip {
                    IpAddr::V4(v4) => {
                        body.push(4);
                        body.extend_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        body.push(16);
                        body.extend_from_slice(&v6.octets());
                    }
                }
            }
        }
        body.extend_from_slice(&[0xFF, 0]);
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(&body).unwrap();
        let mut out = b"SRS\x01".to_vec();
        out.extend(z.finish().unwrap());
        out
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ranges_from_the_list_and_the_extra_networks() {
        let bytes = srs(&[
            (ip("198.51.100.0"), ip("198.51.100.255")),
            (ip("2001:db8::"), ip("2001:db8::ffff")),
        ]);
        let m = MainlandIps::from_bytes(&bytes, &["203.0.113.0/25"]).unwrap();
        assert!(m.contains(ip("198.51.100.7")));
        assert!(m.contains(ip("2001:db8::1")));
        assert!(m.contains(ip("203.0.113.127")));
        assert!(!m.contains(ip("203.0.113.128")));
        assert!(!m.contains(ip("192.0.2.1")));
        // IPv4 and its mapped IPv6 form are the same address.
        assert!(m.contains(ip("::ffff:198.51.100.9")));
    }

    /// The real bundled list (when the test environment names the rules folder) reads, and the
    /// well-known mainland public resolver is in it while an overseas one is not.
    #[test]
    fn the_bundled_list_reads() {
        let Ok(dir) = std::env::var("QZ_RULES_DIR") else {
            return;
        };
        let m = MainlandIps::load(&Path::new(&dir).join("geoip-cn.srs"), &[]).unwrap();
        assert!(m.ranges.len() > 1000, "{}", m.ranges.len());
        assert!(m.contains(ip(qz_config::constants::MAINLAND_DNS_SERVER)));
        assert!(!m.contains(ip(qz_config::constants::REMOTE_DNS_SERVER)));
    }

    #[test]
    fn anything_else_is_unreadable() {
        assert!(MainlandIps::from_bytes(b"SRS\x01\x78\x9cnot zlib", &[]).is_none());
        assert!(MainlandIps::from_bytes(b"XYZ\x01", &[]).is_none());
        // A domain rule (item 2) instead of addresses.
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(&[1, 0, 2, 0xFF, 0]).unwrap();
        let mut bytes = b"SRS\x01".to_vec();
        bytes.extend(z.finish().unwrap());
        assert!(MainlandIps::from_bytes(&bytes, &[]).is_none());
        // An inverted rule.
        let mut good = srs(&[(ip("198.51.100.0"), ip("198.51.100.1"))]);
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(&[1, 0, 0xFF, 1]).unwrap();
        good.truncate(4);
        good.extend(z.finish().unwrap());
        assert!(MainlandIps::from_bytes(&good, &[]).is_none());
    }
}
