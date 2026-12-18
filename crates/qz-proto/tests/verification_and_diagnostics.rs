//! Per-line exit verification settings and chunked diagnostics downloads.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use common::*;
use qz_proto::limits::*;
use qz_proto::*;

fn mode_problem(mode: LineVerifyMode) -> Option<(String, Problem)> {
    Request::SetLineVerification {
        line_id: line_id("a1b2c3"),
        mode,
        via_relay: false,
    }
    .validate()
    .err()
    .map(|e| (e.path, e.problem))
}

fn fixed(exits: &[&str]) -> LineVerifyMode {
    LineVerifyMode::Fixed {
        exits: exits.iter().map(|s| (*s).to_owned()).collect(),
    }
}

#[test]
fn verify_mode_json_shape() {
    assert_eq!(
        serde_json::to_value(LineVerifyMode::Learn).unwrap(),
        serde_json::json!({"type": "learn"})
    );
    assert_eq!(
        serde_json::to_value(fixed(&["198.51.100.7"])).unwrap(),
        serde_json::json!({"type": "fixed", "exits": ["198.51.100.7"]})
    );
    assert_eq!(
        serde_json::to_value(LineVerifyMode::FollowDomain {
            domain: "home.example.com".into(),
            grace_minutes: None,
        })
        .unwrap(),
        serde_json::json!({"type": "follow_domain", "domain": "home.example.com"})
    );
    // Absent means the default; present it round-trips.
    let with: LineVerifyMode = serde_json::from_value(
        serde_json::json!({"type": "follow_domain", "domain": "home.example.com", "grace_minutes": 30}),
    )
    .unwrap();
    assert_eq!(
        with,
        LineVerifyMode::FollowDomain {
            domain: "home.example.com".into(),
            grace_minutes: Some(30),
        }
    );
}

#[test]
fn fixed_exits_accept_addresses_and_cidr_blocks() {
    let good = [
        "198.51.100.7",
        "198.51.100.0/24",
        "0.0.0.0/0",
        "203.0.113.5/32",
        "255.255.255.255/32",
    ];
    assert_eq!(mode_problem(fixed(&good)), None);
}

#[test]
fn fixed_exits_reject_anything_else() {
    for bad in [
        "198.51.100",
        "198.51.100.256",
        "198.51.100.7/33",
        "198.51.100.7/",
        "198.51.100.7/024",
        "198.51.100.7/+8",
        "2001:db8::7",
        "2001:db8::/32",
        "::ffff:198.51.100.7",
        "fe80::1%eth0",
        "example.com",
        " 198.51.100.7",
        "198.51.100.7/24/8",
        "",
    ] {
        assert_eq!(
            mode_problem(fixed(&[bad])),
            Some(("mode.exits[0]".into(), Problem::InvalidAddress)),
            "{bad:?}"
        );
    }
    assert!(matches!(
        mode_problem(fixed(&["1".repeat(MAX_ADDRESS_CHARS + 1).as_str()])),
        Some((_, Problem::TooLong { .. }))
    ));
    assert_eq!(
        mode_problem(fixed(&[])),
        Some(("mode.exits".into(), Problem::Empty))
    );
    let many: Vec<String> = (0..=MAX_VERIFY_EXITS)
        .map(|n| format!("198.51.100.{n}"))
        .collect();
    assert!(matches!(
        mode_problem(LineVerifyMode::Fixed { exits: many }),
        Some((_, Problem::TooMany { .. }))
    ));
    assert_eq!(
        mode_problem(fixed(&["198.51.100.7", "198.51.100.7"])),
        Some(("mode.exits[1]".into(), Problem::Duplicate))
    );
}

#[test]
fn follow_domain_requires_a_domain_name() {
    let ok = |d: &str| {
        mode_problem(LineVerifyMode::FollowDomain {
            domain: d.into(),
            grace_minutes: None,
        })
        .is_none()
    };
    for good in [
        "home.example.com",
        "xn--fsq.example",
        "a-b.example.org",
        "EXAMPLE.COM",
    ] {
        assert!(ok(good), "{good}");
    }
    let label = "a".repeat(63);
    assert!(ok(&format!("{label}.example")));
    for bad in [
        "example",
        "example.com.",
        ".example.com",
        "exa mple.com",
        "-example.com",
        "example-.com",
        "198.51.100.7",
        "例子.example",
        "under_score.example",
        "home.example.com/path",
        "",
    ] {
        assert_eq!(
            mode_problem(LineVerifyMode::FollowDomain {
                domain: bad.into(),
                grace_minutes: None,
            }),
            Some(("mode.domain".into(), Problem::InvalidDomain)),
            "{bad:?}"
        );
    }
    assert!(!ok(&format!("{}.example", "a".repeat(64))));
    let long = format!("{}.example", vec!["a".repeat(60); 5].join("."));
    assert!(long.len() > MAX_DOMAIN_CHARS);
    assert!(matches!(
        mode_problem(LineVerifyMode::FollowDomain {
            domain: long,
            grace_minutes: None,
        }),
        Some((_, Problem::TooLong { .. }))
    ));
    // Grace period: 1 to 1440 minutes.
    for (minutes, ok) in [
        (1, true),
        (10, true),
        (1440, true),
        (0, false),
        (1441, false),
    ] {
        let p = mode_problem(LineVerifyMode::FollowDomain {
            domain: "home.example.com".into(),
            grace_minutes: Some(minutes),
        });
        assert_eq!(p.is_none(), ok, "{minutes}: {p:?}");
    }
}

#[test]
fn line_list_shows_verification_and_insecure_tls() {
    let list = line_list();
    list.validate().unwrap();
    let json = serde_json::to_value(&list).unwrap();
    assert_eq!(json["lines"][0]["verification"]["mode"]["type"], "learn");
    assert_eq!(
        json["lines"][0]["verification"]["remembered_exit"],
        "198.51.100.7"
    );
    assert_eq!(json["lines"][1]["insecure_tls"], true);
    assert_eq!(json["lines"][1]["verification"]["via_relay"], true);
    assert_eq!(json["lines"][0]["pinned"], true);

    // Fixed mode has nothing to remember.
    let mut list = line_list();
    list.lines[1].verification.remembered_exit = Some("198.51.100.9".into());
    let err = list.validate().unwrap_err();
    assert_eq!(err.path, "lines[1].verification.remembered_exit");
    // A remembered exit is an IPv4 address.
    let mut list = line_list();
    list.lines[0].verification.remembered_exit = Some("example".into());
    assert_eq!(
        list.validate().unwrap_err().path,
        "lines[0].verification.remembered_exit"
    );
    // Invalid settings inside the list are caught too.
    let mut list = line_list();
    list.lines[1].verification.mode = fixed(&["not-an-address"]);
    assert_eq!(
        list.validate().unwrap_err().path,
        "lines[1].verification.mode.exits[0]"
    );
}

#[test]
fn line_settings_answer_with_lines() {
    let list = Response::Lines { list: line_list() };
    assert!(list.answers(&Request::SetLinePinned {
        line_id: line_id("a1b2c3"),
        pinned: false,
    }));
    assert!(list.answers(&Request::SetLineVerification {
        line_id: line_id("a1b2c3"),
        mode: LineVerifyMode::Learn,
        via_relay: true,
    }));
    let bad_id = r#"{"kind":"request","id":2,"request":{"type":"set_line_pinned","line_id":"a b","pinned":true}}"#;
    assert!(matches!(
        ClientMessage::from_json(bad_id).unwrap_err().kind,
        InboundErrorKind::Invalid(_)
    ));
    // Exit changes in learn mode are accepted by the service on its own: there is no request
    // for it.
    let removed =
        r#"{"kind":"request","id":3,"request":{"type":"accept_line_exit","line_id":"a1b2c3"}}"#;
    let err = ClientMessage::from_json(removed).unwrap_err();
    assert_eq!(err.kind, InboundErrorKind::UnsupportedRequest);
    assert_eq!(err.request_id, Some(RequestId(3)));
}

#[test]
fn diagnostics_export_fields_are_checked() {
    diagnostics_export().validate().unwrap();
    // The diagnostics crate names packages with a Chinese prefix; that is fine.
    let mut export = diagnostics_export();
    export.file_name = "轻舟诊断-20261216-102105.zip".into();
    export.validate().unwrap();
    for bad in [
        "",
        ".hidden.zip",
        "../escape.zip",
        "a..b.zip",
        "dir/file.zip",
        "dir\\file.zip",
        "C:file.zip",
        "space name.zip",
        "name.zip.",
        "tab\tname.zip",
        "evil\u{202E}piz.exe",
    ] {
        let mut export = diagnostics_export();
        export.file_name = bad.into();
        let err = export.validate().unwrap_err();
        assert_eq!(err.path, "file_name", "{bad:?}");
    }
    let mut export = diagnostics_export();
    export.file_name = "a".repeat(MAX_EXPORT_FILE_NAME_CHARS + 1);
    assert!(matches!(
        export.validate().unwrap_err().problem,
        Problem::TooLong { .. }
    ));
    for bad in [
        "",
        "ABCDEF".repeat(11).as_str(),
        &"0".repeat(63),
        &"g".repeat(64),
    ] {
        let mut export = diagnostics_export();
        export.sha256 = bad.into();
        assert_eq!(export.validate().unwrap_err().path, "sha256", "{bad:?}");
    }
    let mut export = diagnostics_export();
    export.size_bytes = MAX_DIAGNOSTICS_BYTES + 1;
    assert_eq!(export.validate().unwrap_err().path, "size_bytes");
    // Export ids follow the identifier rules.
    assert!(ExportId::new("../x").is_err());
    assert!(ExportId::new("x".repeat(MAX_ID_CHARS + 1)).is_err());
    // There is no path field any more.
    let json = serde_json::to_value(diagnostics_export()).unwrap();
    assert!(json.get("path").is_none());
}

#[test]
fn read_chunk_request_limits() {
    let request = |offset: u64, max_len: u32| Request::ReadDiagnosticsChunk {
        export_id: export_id(),
        offset,
        max_len,
    };
    request(0, 1).validate().unwrap();
    request(
        MAX_DIAGNOSTICS_BYTES,
        u32::try_from(MAX_DIAGNOSTICS_CHUNK_BYTES).unwrap(),
    )
    .validate()
    .unwrap();
    assert_eq!(request(0, 0).validate().unwrap_err().path, "max_len");
    assert_eq!(
        request(0, u32::try_from(MAX_DIAGNOSTICS_CHUNK_BYTES).unwrap() + 1)
            .validate()
            .unwrap_err()
            .path,
        "max_len"
    );
    assert_eq!(
        request(MAX_DIAGNOSTICS_BYTES + 1, 1)
            .validate()
            .unwrap_err()
            .path,
        "offset"
    );
}

#[test]
fn chunks_roundtrip_and_reject_bad_data() {
    let bytes = b"\x00\x01binary\xff data";
    let chunk = DiagnosticsChunk::from_bytes(export_id(), 4096, bytes, false).unwrap();
    chunk.validate().unwrap();
    assert_eq!(chunk.decode_data().unwrap(), bytes);

    for bad in ["@@@@", "AAA", "AAAA AAAA", "AB==CD==", "QQ=", "QR=="] {
        let mut broken = chunk.clone();
        broken.data = bad.into();
        let err = broken.validate().unwrap_err();
        assert_eq!(
            (err.path.as_str(), err.problem),
            ("data", Problem::InvalidBase64),
            "{bad:?}"
        );
    }
    let mut empty = chunk.clone();
    empty.data = String::new();
    assert!(empty.validate().is_err());
    empty.eof = true;
    empty.validate().unwrap();

    let mut past_end = chunk.clone();
    past_end.offset = MAX_DIAGNOSTICS_BYTES;
    assert_eq!(past_end.validate().unwrap_err().path, "offset");

    let mut oversized = chunk;
    oversized.data = "A".repeat(MAX_DIAGNOSTICS_CHUNK_BASE64 + 4);
    assert!(matches!(
        oversized.validate().unwrap_err().problem,
        Problem::TooLong { .. }
    ));
}
