//! Finds registered IP addresses in whatever notation they appear: IPv6 compressed or not, upper or lower case, with
//! leading zeros, IPv4-mapped (`::ffff:192.0.2.1`, `::ffff:c000:201`), with a zone or a port; IPv4 with leading zeros.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::decode::View;
use super::{Label, LabelRef, Span};

/// The canonical form used for comparison: IPv4-mapped IPv6 addresses become IPv4.
pub(crate) fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

/// Dotted-quad IPv4, each part 1–3 decimal digits (leading zeros allowed, unlike `Ipv4Addr::from_str`).
pub(crate) fn parse_v4_loose(text: &str) -> Option<Ipv4Addr> {
    let mut parts = [0u8; 4];
    let mut count = 0;
    for part in text.split('.') {
        if count == 4
            || part.is_empty()
            || part.len() > 3
            || !part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        parts[count] = part.parse::<u8>().ok()?;
        count += 1;
    }
    (count == 4).then(|| Ipv4Addr::from(parts))
}

fn parse_v6_text(text: &str) -> Option<Ipv6Addr> {
    let text = text.split('%').next().unwrap_or(text);
    text.parse::<Ipv6Addr>().ok()
}

/// An address written as a registered value: a bare address, `[v6]`, `[v6]:port`, `v4:port`, `v6%zone`.
pub(crate) fn parse_loose(value: &str) -> Option<IpAddr> {
    let v = value.trim();
    if let Ok(ip) = v.parse::<IpAddr>() {
        return Some(canonical(ip));
    }
    if let Ok(socket) = v.parse::<SocketAddr>() {
        return Some(canonical(socket.ip()));
    }
    if let Some(inner) = v.strip_prefix('[').and_then(|rest| rest.split(']').next()) {
        return parse_v6_text(inner).map(|ip| canonical(IpAddr::V6(ip)));
    }
    if v.contains(':') {
        if let Some(ip) = parse_v6_text(v) {
            return Some(canonical(IpAddr::V6(ip)));
        }
        if let Some((host, port)) = v.rsplit_once(':')
            && port.bytes().all(|b| b.is_ascii_digit())
            && !host.contains(':')
        {
            return parse_v4_loose(host).map(IpAddr::V4);
        }
        return None;
    }
    parse_v4_loose(v).map(IpAddr::V4)
}

fn is_v6_char(b: u8) -> bool {
    b.is_ascii_hexdigit() || b == b':' || b == b'.'
}

fn is_v4_char(b: u8) -> bool {
    b.is_ascii_digit() || b == b'.'
}

/// Longest runs of `pred` bytes in `bytes`.
fn runs(bytes: &[u8], pred: fn(u8) -> bool) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if pred(bytes[i]) {
            let start = i;
            while i < bytes.len() && pred(bytes[i]) {
                i += 1;
            }
            out.push((start, i));
        } else {
            i += 1;
        }
    }
    out
}

/// The longest textual IPv6 address: 45 characters (with an embedded IPv4 part).
const MAX_V6_TEXT: usize = 45;

pub(crate) fn ip_spans(ips: &HashMap<IpAddr, Label>, view: &View<'_>, spans: &mut Vec<Span>) {
    if ips.is_empty() {
        return;
    }
    let bytes: &[u8] = &view.bytes;
    let mut push = |start: usize, end: usize, label: Label| {
        let (s, e) = view.span(start, end);
        spans.push(Span {
            start: s,
            end: e,
            label: LabelRef::Fixed(label),
        });
    };

    // IPv6, including forms with an embedded IPv4 part and unbracketed "address:port".
    for (start, end) in runs(bytes, is_v6_char) {
        let colons: Vec<usize> = (start..end).filter(|&i| bytes[i] == b':').collect();
        if colons.len() < 2 {
            continue;
        }
        // Candidates start at the run's start or after a colon and end at the run's end or before a colon; only those
        // up to MAX_V6_TEXT long are parsed, which keeps this linear in the run's length.
        let starts: Vec<usize> = std::iter::once(start)
            .chain(colons.iter().map(|&c| c + 1))
            .collect();
        let mut ends: Vec<usize> = colons.clone();
        ends.push(end);
        let mut covered = start;
        for &s in &starts {
            if s < covered {
                continue;
            }
            let first = ends.partition_point(|&e| e <= s);
            let last = ends.partition_point(|&e| e <= s + MAX_V6_TEXT);
            for &e in ends[first..last].iter().rev() {
                let Some(slice) = bytes.get(s..e) else {
                    continue;
                };
                if slice.iter().filter(|&&b| b == b':').count() < 2 {
                    continue;
                }
                let Ok(text) = std::str::from_utf8(slice) else {
                    continue;
                };
                if let Ok(ip) = text.parse::<Ipv6Addr>()
                    && let Some(label) = ips.get(&canonical(IpAddr::V6(ip)))
                {
                    push(s, e, *label);
                    covered = e;
                    break;
                }
            }
        }
    }

    // IPv4: every window of four consecutive dot-separated parts of a digit run.
    for (start, end) in runs(bytes, is_v4_char) {
        let mut parts: Vec<(usize, usize)> = Vec::new();
        let mut part_start = start;
        for (i, &b) in bytes.iter().enumerate().take(end).skip(start) {
            if b == b'.' {
                parts.push((part_start, i));
                part_start = i + 1;
            }
        }
        parts.push((part_start, end));
        if parts.len() < 4 {
            continue;
        }
        for window in parts.windows(4) {
            let (s, e) = (window[0].0, window[3].1);
            let Some(Ok(text)) = bytes.get(s..e).map(std::str::from_utf8) else {
                continue;
            };
            if let Some(v4) = parse_v4_loose(text)
                && let Some(label) = ips.get(&IpAddr::V4(v4))
            {
                push(s, e, *label);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loose_parsing_of_registered_values() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(parse_loose("192.0.2.1"), Some(v4));
        assert_eq!(parse_loose(" 192.000.002.001 "), Some(v4));
        assert_eq!(parse_loose("192.0.2.1:443"), Some(v4));
        assert_eq!(parse_loose("::ffff:192.0.2.1"), Some(v4));
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(parse_loose("[2001:db8::1]:443"), Some(v6));
        assert_eq!(parse_loose("[2001:DB8:0:0:0:0:0:1]"), Some(v6));
        assert_eq!(parse_loose("2001:db8::1%eth0"), Some(v6));
        assert_eq!(parse_loose("example.com"), None);
        assert_eq!(parse_loose("1.2.3"), None);
        assert_eq!(parse_loose("256.1.1.1"), None);
        assert_eq!(parse_loose("1.2.3.4.5"), None);
    }
}
