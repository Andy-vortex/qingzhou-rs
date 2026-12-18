//! Ports of the C# `PortUsageTests` (README 5.9). Each test names the C# test it ports.

use super::*;
use crate::clock::FakeClock;
use crate::events::{EventLevel, EventLog};
use crate::sanitize::Sanitizer;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use time::macros::datetime;

/// C# Table_layouts_match_the_documented_structs
#[test]
fn table_layouts_match_the_documented_structs() {
    // (row offset, row size, local port offset, PID offset)
    assert_eq!(
        UDP4,
        TableLayout {
            row_offset: 4,
            row_size: 12,
            port_offset: 4,
            pid_offset: 8
        }
    );
    assert_eq!(
        UDP6,
        TableLayout {
            row_offset: 4,
            row_size: 28,
            port_offset: 20,
            pid_offset: 24
        }
    );
    assert_eq!(
        TCP4,
        TableLayout {
            row_offset: 4,
            row_size: 24,
            port_offset: 8,
            pid_offset: 20
        }
    );
    assert_eq!(
        TCP6,
        TableLayout {
            row_offset: 4,
            row_size: 56,
            port_offset: 20,
            pid_offset: 52
        }
    );
}

/// A table as Windows lays it out: little-endian count and PID, dwLocalPort with the port in network order in its
/// first two bytes (the rest of that DWORD and every other field filled with noise).
fn table(layout: TableLayout, claimed: u32, rows: &[(u32, u16)]) -> Vec<u8> {
    let (row_offset, row_size) = (layout.row_offset as usize, layout.row_size as usize);
    let (port_offset, pid_offset) = (layout.port_offset as usize, layout.pid_offset as usize);
    let mut bytes = vec![0u8; row_offset + rows.len() * row_size];
    bytes[..4].copy_from_slice(&claimed.to_le_bytes());
    for (i, &(pid, port)) in rows.iter().enumerate() {
        let row = row_offset + i * row_size;
        bytes[row..row + row_size].fill(0xAB);
        bytes[row + port_offset..row + port_offset + 2].copy_from_slice(&port.to_be_bytes());
        bytes[row + pid_offset..row + pid_offset + 4].copy_from_slice(&pid.to_le_bytes());
    }
    bytes
}

fn r(pid: u32, port: u16) -> PortRow {
    PortRow { pid, port }
}

/// C# Rows_are_read_with_the_port_in_host_order (the theory over all four layouts)
#[test]
fn rows_are_read_with_the_port_in_host_order() {
    for layout in [UDP4, UDP6, TCP4, TCP6] {
        // 0xC001 = 49153 (asymmetric bytes: read the wrong way round it would be 0x01C0 = 448).
        let bytes = table(
            layout,
            4,
            &[(4, 0xC001), (1234, 53), (0, 65535), (70000, 0xFF00)],
        );
        assert_eq!(
            rows(&bytes, layout),
            [r(4, 49153), r(1234, 53), r(0, 65535), r(70000, 0xFF00)]
        );
        // The low 16 bits of the little-endian DWORD, swapped: the same port.
        let at = (layout.row_offset + layout.port_offset) as usize;
        let dword = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        assert_eq!((dword as u16).swap_bytes(), 0xC001);
        // A count larger than the buffer yields only the rows that fit; a smaller count only that many rows.
        assert_eq!(
            rows(&table(layout, 99, &[(4, 50000), (5, 50001)]), layout),
            [r(4, 50000), r(5, 50001)]
        );
        assert_eq!(
            rows(&table(layout, 1, &[(4, 50000), (5, 50001)]), layout),
            [r(4, 50000)]
        );
        // A row cut short is left out; an empty table, a buffer without even the count, or nothing at all yield none.
        let cut = table(layout, 2, &[(4, 50000), (5, 50001)]);
        assert_eq!(rows(&cut[..cut.len() - 1], layout), [r(4, 50000)]);
        assert!(rows(&table(layout, 0, &[]), layout).is_empty());
        assert!(rows(&[0u8; 3], layout).is_empty());
        assert!(rows(&[], layout).is_empty());
    }
}

/// C# Bad_layouts_read_nothing
#[test]
fn bad_layouts_read_nothing() {
    let buffer = table(UDP4, 1, &[(42, 50000)]);
    let bad = |row_offset, row_size, port_offset, pid_offset| TableLayout {
        row_offset,
        row_size,
        port_offset,
        pid_offset,
    };
    assert!(rows(&buffer, bad(4, 0, 0, 0)).is_empty());
    assert!(rows(&buffer, bad(0, 12, 4, 8)).is_empty());
    assert!(rows(&buffer, bad(4, 12, 4, 10)).is_empty());
    assert!(rows(&buffer, bad(4, 12, 4, -1)).is_empty());
    assert!(rows(&buffer, bad(4, 12, 10, 8)).is_empty());
    assert!(rows(&buffer, bad(4, 12, -1, 8)).is_empty());
    assert!(rows(&buffer, bad(i32::MAX, i32::MAX, i32::MAX - 4, 0)).is_empty());
    assert!(rows(&buffer, bad(-4, 12, 4, 8)).is_empty());
    assert_eq!(rows(&buffer, UDP4), [r(42, 50000)]);
}

fn name_of(pid: u32) -> Option<String> {
    let name = match pid {
        100 | 101 => "chrome",
        200 => "sing-box",
        300 => r"C:\Users\someone\AppData\Local\game\game.exe",
        400 => "svchost",
        500 => "  ",
        600 => "Discord",
        601 => "discord",
        700 => "sharer",
        _ => return None,
    };
    Some(name.to_owned())
}

fn p(program: &str, udp: usize, tcp: usize) -> ProgramPorts {
    ProgramPorts::new(program, udp, tcp)
}

/// C# Many_sockets_on_one_port_count_once
#[test]
fn many_sockets_on_one_port_count_once() {
    // One program with 362 UDP sockets all bound to one port, outside the ephemeral range.
    let mut udp: Vec<PortRow> = std::iter::repeat_n(r(700, 3000), 362)
        .chain(std::iter::repeat_n(r(700, 50000), 40))
        .collect();
    udp.extend((0..21).map(|i| r(300, 55000 + i)));
    let s = summarize(UDP_EXHAUSTED, &udp, &[], name_of, None, &[]);
    assert_eq!(s.top[0], p("game.exe", 21, 0)); // the one really using up ports comes first
    assert_eq!(s.top[1], p("sharer", 1, 0)); // 40 sockets, one ephemeral port; port 3000 not counted
    assert_eq!((s.udp, s.udp_rows), (22, 423));
}

/// C# Ports_below_the_ephemeral_range_count_only_as_rows
#[test]
fn ports_below_the_ephemeral_range_count_only_as_rows() {
    let s = summarize(
        UDP_EXHAUSTED,
        &[r(100, 53), r(100, 49151), r(100, 49152), r(100, 65535)],
        &[r(400, 135), r(400, 445)],
        name_of,
        None,
        &[],
    );
    assert_eq!((s.udp, s.udp_rows), (2, 4));
    assert_eq!((s.tcp, s.tcp_rows), (0, 2));
    assert_eq!(s.top, [p("chrome", 2, 0)]); // svchost holds no ephemeral port: not listed
}

/// C# A_dual_stack_socket_counts_once_and_shared_ports_once_in_the_total
#[test]
fn a_dual_stack_socket_counts_once_and_shared_ports_once_in_the_total() {
    let udp = [
        r(100, 50000),
        r(101, 50000),
        r(100, 50001),
        r(600, 50000),
        r(601, 50002),
    ];
    let s = summarize(UDP_EXHAUSTED, &udp, &[], name_of, None, &[]);
    assert!(s.top.contains(&p("chrome", 2, 0))); // 100 and 101 are both chrome: 50000 once, 50001
    assert!(
        s.top
            .iter()
            .any(|x| x.program.eq_ignore_ascii_case("discord") && x.udp == 2)
    );
    assert_eq!(s.udp, 3); // 50000, 50001, 50002: not 2 + 2
    assert_eq!(s.udp_rows, 5);
}

/// C# Tcp_is_counted_the_same_way
#[test]
fn tcp_is_counted_the_same_way() {
    let tcp = [
        r(0, 50000),
        r(0, 50001),
        r(0, 50001),
        r(100, 50002),
        r(100, 50002),
        r(400, 135),
        r(200, 50003),
        r(200, 50003),
    ];
    let s = summarize(
        TCP_EXHAUSTED,
        &[r(200, 50010)],
        &tcp,
        name_of,
        Some(200),
        &[],
    );
    assert_eq!(s.top[0], p("?", 0, 2)); // TIME_WAIT rows (PID 0): two distinct ports
    assert_eq!((s.tcp, s.tcp_rows), (4, 8));
    assert_eq!(s.core, p("sing-box", 1, 1));
}

/// C# Unknown_owners_count_as_question_mark
#[test]
fn unknown_owners_count_as_question_mark() {
    let udp = [
        r(0, 50000),
        r(999, 50001),
        r(500, 50002),
        r(300, 50003),
        r(200, 50004),
        r(200, 50005),
    ];
    let s = summarize(UDP_EXHAUSTED, &udp, &[], name_of, Some(200), &[]);
    assert_eq!(s.top[0], p("?", 3, 0)); // PID 0, an unknown PID and a blank name
    assert!(s.top.contains(&p("game.exe", 1, 0))); // folder (and the user name in it) dropped
    assert_eq!(s.core, p("sing-box", 2, 0));
    assert!(
        !s.top
            .iter()
            .any(|x| x.program.contains('\\') || x.program.contains('/'))
    );
}

/// C# Top_eight_by_the_exhausted_protocol_first
#[test]
fn top_eight_by_the_exhausted_protocol_first() {
    let mut udp = Vec::new();
    let mut tcp = Vec::new();
    let names: HashMap<u32, String> = (1..=12).map(|i| (i, format!("p{i:02}"))).collect();
    for i in 1..=12u16 {
        udp.extend((0..i).map(|k| r(u32::from(i), 50000 + i * 100 + k))); // p12 holds the most UDP ports
        tcp.extend((0..13 - i).map(|k| r(u32::from(i), 50000 + i * 100 + k))); // p01 holds the most TCP ports
    }
    let lookup = |pid: u32| names.get(&pid).cloned();
    let by_udp = summarize(UDP_EXHAUSTED, &udp, &tcp, lookup, None, &[]);
    let programs = |s: &PortSnapshot| s.top.iter().map(|x| x.program.clone()).collect::<Vec<_>>();
    assert_eq!(
        programs(&by_udp),
        ["p12", "p11", "p10", "p09", "p08", "p07", "p06", "p05"]
    );
    let by_tcp = summarize(TCP_EXHAUSTED, &udp, &tcp, lookup, None, &[]);
    assert_eq!(
        programs(&by_tcp),
        ["p01", "p02", "p03", "p04", "p05", "p06", "p07", "p08"]
    );
    assert_eq!(by_udp.core, p("?", 0, 0));
    // Ties: the other protocol, then the name.
    let tie = summarize(
        UDP_EXHAUSTED,
        &[r(1, 50001), r(2, 50002), r(3, 50003)],
        &[r(2, 50004)],
        lookup,
        None,
        &[],
    );
    assert_eq!(programs(&tie), ["p02", "p01", "p03"]);
}

/// C# A_name_lookup_that_throws_counts_as_unknown (a panicking lookup in Rust)
#[test]
fn a_name_lookup_that_panics_counts_as_unknown() {
    let s = summarize(
        UDP_EXHAUSTED,
        &[r(7, 50000), r(7, 50001)],
        &[],
        |_| panic!("gone"),
        Some(7),
        &[],
    );
    assert_eq!(s.top, [p("?", 2, 0)]);
    assert_eq!(s.core, p("?", 2, 0));
}

/// C# Program_names_keep_only_the_file_name (the theory)
#[test]
fn program_names_keep_only_the_file_name() {
    for (raw, expected) in [
        (None, "?"),
        (Some(""), "?"),
        (Some("   "), "?"),
        (Some("sing-box"), "sing-box"),
        (Some(r"C:\Users\someone\bin\tool.exe"), "tool.exe"),
        (Some("/home/someone/tool"), "tool"),
        (Some(r"C:\folder\"), "?"),
        (Some("a\u{7}b"), "ab"),
    ] {
        assert_eq!(program_name(raw), expected, "{raw:?}");
    }
}

/// C# Program_names_are_capped
#[test]
fn program_names_are_capped() {
    assert_eq!(program_name(Some(&"x".repeat(300))).chars().count(), 64);
    assert_eq!(program_name(Some(&"程".repeat(300))).chars().count(), 64);
}

/// C# Event_data_has_only_counts_and_program_names
#[test]
fn event_data_has_only_counts_and_program_names() {
    let s = summarize(
        UDP_EXHAUSTED,
        &[r(100, 50123), r(200, 61234), r(300, 53)],
        &[r(400, 54321)],
        name_of,
        Some(200),
        &[],
    );
    let data = to_event_data(&s);
    let keys: Vec<&str> = data
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        ["event", "udp", "tcp", "udpRows", "tcpRows", "top", "core"]
    );
    assert!(keys.iter().all(|k| DATA_KEYS.contains(k)));
    assert_eq!(data["event"], 4266);
    let with_missing = to_event_data(&summarize(
        TCP_EXHAUSTED,
        &[],
        &[r(400, 50000)],
        name_of,
        None,
        &["udp6".to_owned()],
    ));
    let keys: Vec<&str> = with_missing
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, DATA_KEYS);

    // Through the real event log: the JSON holds nothing that looks like an address, port number or path.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("events.jsonl");
    {
        let clock = Arc::new(FakeClock::new(datetime!(2026-12-16 03:00:00 UTC)));
        let events = EventLog::new(&path, Arc::new(Sanitizer::unkeyed()), clock);
        events
            .write(EVENT_KIND, title(s.event_id), Some(data), EventLevel::Warn)
            .unwrap();
    }
    let text = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 1);
    let doc: Value = serde_json::from_str(lines[0]).unwrap();
    let json = &doc["data"];
    let keys: Vec<&str> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, DATA_KEYS[..7]);
    for entry in json["top"].as_array().unwrap() {
        let keys: Vec<&str> = entry
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, PROGRAM_KEYS);
    }
    let core_keys: Vec<&str> = json["core"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(core_keys, ["udp", "tcp"]);
    let raw = serde_json::to_string(json).unwrap();
    for port in ["50123", "61234", "54321", "53,"] {
        assert!(!raw.contains(port), "{port} in {raw}");
    }
    let suspicious = regex::Regex::new(
        r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|[0-9a-f]{1,4}::|\\\\|:\\|/home/|Users|\d{5}",
    )
    .unwrap();
    assert!(!suspicious.is_match(&raw), "{raw}");
    assert_eq!(doc["message"], "系统的 UDP 端口用完了，已记下各程序的占用");
    assert_eq!(doc["level"], "Warn");
}

#[test]
fn failure_data_has_only_the_event_and_a_type_name() {
    let data = failure_event_data(Some(UDP_EXHAUSTED), Some(r"C:\Users\someone\Error"));
    let keys: Vec<&str> = data
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, FAILURE_DATA_KEYS);
    assert_eq!(data["reason"], "Error");
    assert_eq!(failure_event_data(None, None), serde_json::json!({}));
}

/// C# Titles_are_plain
#[test]
fn titles_are_plain() {
    assert_eq!(
        title(TCP_EXHAUSTED),
        "系统的 TCP 端口用完了，已记下各程序的占用"
    );
    assert_eq!(
        title(UDP_EXHAUSTED),
        "系统的 UDP 端口用完了，已记下各程序的占用"
    );
}

/// C# Each_event_is_recorded_at_most_once_in_ten_minutes
#[test]
fn each_event_is_recorded_at_most_once_in_ten_minutes() {
    let throttle = PortEventThrottle::new();
    let t = datetime!(2026-12-16 03:00:00 UTC);
    assert!(throttle.try_enter(4266, t));
    assert!(!throttle.try_enter(4266, t + Duration::seconds(1)));
    assert!(throttle.try_enter(4231, t + Duration::seconds(2))); // another event id has its own window
    assert!(!throttle.try_enter(4266, t + Duration::minutes(9) + Duration::seconds(59)));
    assert!(throttle.try_enter(4266, t + Duration::minutes(10)));
    assert!(!throttle.try_enter(4231, t + Duration::minutes(10)));
    // A clock set back does not lock the event out.
    assert!(throttle.try_enter(4266, t - Duration::minutes(30)));
}

/// C# Throttle_lets_exactly_one_through_under_contention
#[test]
fn throttle_lets_exactly_one_through_under_contention() {
    let throttle = PortEventThrottle::new();
    let passed = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..64 {
            scope.spawn(|| {
                if throttle.try_enter(4266, OffsetDateTime::UNIX_EPOCH) {
                    passed.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(passed.load(Ordering::SeqCst), 1);
}

/// C# A_running_snapshot_does_not_use_up_the_window
#[test]
fn a_running_snapshot_does_not_use_up_the_window() {
    let gate = PortEventGate::new();
    let t = OffsetDateTime::UNIX_EPOCH;
    assert!(gate.try_begin(4266, t));
    assert!(!gate.try_begin(4231, t + Duration::seconds(1))); // still busy: skipped, and 4231 keeps its window
    gate.end();
    assert!(gate.try_begin(4231, t + Duration::seconds(2)));
    gate.end();
    assert!(!gate.try_begin(4266, t + Duration::minutes(5))); // throttled: does not leave the gate marked busy
    assert!(gate.try_begin(4266, t + Duration::minutes(10)));
    gate.end();
}

/// C# Gate_admits_one_snapshot_at_a_time_under_contention
#[test]
fn gate_admits_one_snapshot_at_a_time_under_contention() {
    let gate = PortEventGate::new();
    let admitted = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for i in 0..64u32 {
            let (gate, admitted) = (&gate, &admitted);
            scope.spawn(move || {
                let id = if i % 2 == 0 {
                    UDP_EXHAUSTED
                } else {
                    TCP_EXHAUSTED
                };
                if gate.try_begin(id, OffsetDateTime::UNIX_EPOCH) {
                    admitted.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(admitted.load(Ordering::SeqCst), 1);
}

mod properties {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]

        #[test]
        fn any_bytes_parse_without_panicking(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            for layout in [UDP4, UDP6, TCP4, TCP6] {
                let parsed = rows(&bytes, layout);
                let max = bytes.len().saturating_sub(4) / layout.row_size as usize;
                prop_assert!(parsed.len() <= max);
            }
        }

        #[test]
        fn any_layout_parses_without_panicking(
            bytes in proptest::collection::vec(any::<u8>(), 0..256),
            row_offset in any::<i32>(), row_size in any::<i32>(), port_offset in any::<i32>(), pid_offset in any::<i32>(),
        ) {
            let _ = rows(&bytes, TableLayout { row_offset, row_size, port_offset, pid_offset });
        }

        #[test]
        fn small_layouts_parse_without_panicking(
            bytes in proptest::collection::vec(any::<u8>(), 0..256),
            row_offset in -8i32..64, row_size in -8i32..64, port_offset in -8i32..64, pid_offset in -8i32..64,
        ) {
            let _ = rows(&bytes, TableLayout { row_offset, row_size, port_offset, pid_offset });
        }

        #[test]
        fn summaries_count_distinct_ephemeral_ports(
            udp in proptest::collection::vec((0u32..20, any::<u16>()), 0..200),
            tcp in proptest::collection::vec((0u32..20, any::<u16>()), 0..200),
            core in proptest::option::of(0u32..20),
        ) {
            let udp: Vec<PortRow> = udp.into_iter().map(|(pid, port)| r(pid, port)).collect();
            let tcp: Vec<PortRow> = tcp.into_iter().map(|(pid, port)| r(pid, port)).collect();
            let s = summarize(UDP_EXHAUSTED, &udp, &tcp, |pid| Some(format!("p{}", pid % 7)), core, &[]);
            let distinct = |rows: &[PortRow]| rows.iter().filter(|r| r.port >= EPHEMERAL_START).map(|r| r.port).collect::<HashSet<_>>().len();
            prop_assert_eq!(s.udp, distinct(&udp));
            prop_assert_eq!(s.tcp, distinct(&tcp));
            prop_assert!(s.top.len() <= TOP_COUNT);
            prop_assert!(s.top.iter().all(|p| p.udp <= s.udp && p.tcp <= s.tcp && p.udp + p.tcp > 0));
        }
    }
}

/// The earlier version's lesson: a snapshot that did not finish does not use up the window.
#[test]
fn a_failed_snapshot_gives_its_window_back() {
    let gate = PortEventGate::new();
    let t = OffsetDateTime::UNIX_EPOCH;
    assert!(gate.try_begin(4266, t));
    gate.end_failed(4266, t);
    assert!(gate.try_begin(4266, t + Duration::seconds(30)));
    gate.end();
    // A finished one does.
    assert!(!gate.try_begin(4266, t + Duration::minutes(5)));
    // Giving back an older window leaves a newer record alone.
    let throttle = PortEventThrottle::new();
    assert!(throttle.try_enter(4231, t));
    throttle.release(4231, t - Duration::minutes(1));
    assert!(!throttle.try_enter(4231, t + Duration::seconds(1)));
}
