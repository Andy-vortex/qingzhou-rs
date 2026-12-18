//! Field-level limits and the security rules enforced by `Validate`.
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

fn problem<T: Validate>(value: &T) -> (String, Problem) {
    let err = value.validate().unwrap_err();
    (err.path, err.problem)
}

#[test]
fn samples_are_valid() {
    status_snapshot().validate().unwrap();
    restarting_snapshot().validate().unwrap();
    failed_snapshot().validate().unwrap();
    line_list().validate().unwrap();
    import_source().validate().unwrap();
    import_preview().validate().unwrap();
    import_confirmation().validate().unwrap();
    import_result().validate().unwrap();
    routing().validate().unwrap();
    routing_update().validate().unwrap();
    preferences_view().validate().unwrap();
    app_info().validate().unwrap();
    core_log_tail().validate().unwrap();
    alert().validate().unwrap();
    diagnostics_export().validate().unwrap();
}

#[test]
fn secret_text_debug_is_redacted() {
    let secret = SecretText::new("fake-password-123");
    let debug = format!("{secret:?}");
    assert!(!debug.contains("fake-password-123"));
    assert!(debug.contains("17 bytes"));
    let request = ClientMessage::Request {
        id: RequestId(1),
        request: Request::PreviewImport {
            source: import_source(),
        },
    };
    assert!(!format!("{request:?}").contains("fake-password"));
}

#[test]
fn identifiers_are_checked() {
    for bad in [
        "",
        "has space",
        "x".repeat(33).as_str(),
        "斜杠",
        "a/b",
        "a.b",
    ] {
        assert!(LineId::new(bad).is_err(), "{bad:?}");
        assert!(PreviewId::new(bad).is_err(), "{bad:?}");
    }
    for good in ["a", "A-z_09", "x".repeat(32).as_str()] {
        LineId::new(good).unwrap();
    }
    // Ids that bypass the constructor through deserialization are caught by validation.
    let payload =
        r#"{"kind":"request","id":1,"request":{"type":"select_line","line_id":"../../etc"}}"#;
    let err = ClientMessage::from_json(payload).unwrap_err();
    match err.kind {
        InboundErrorKind::Invalid(e) => {
            assert_eq!(e.path, "request.line_id");
            assert_eq!(e.problem, Problem::InvalidId);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn text_length_limits_count_characters() {
    let mut request = Request::RenameLine {
        line_id: line_id("a1b2c3"),
        name: "名".repeat(MAX_NAME_CHARS),
    };
    request.validate().unwrap();
    if let Request::RenameLine { name, .. } = &mut request {
        name.push('名');
    }
    assert_eq!(
        problem(&request),
        (
            "name".into(),
            Problem::TooLong {
                max: MAX_NAME_CHARS,
                actual: MAX_NAME_CHARS + 1
            }
        )
    );
}

#[test]
fn control_and_bidi_characters_are_rejected() {
    for bad in [
        "a\nb",
        "a\u{0}b",
        "evil\u{202E}exe.txt",
        "a\u{2066}b",
        "\u{7f}",
    ] {
        let request = Request::RenameLine {
            line_id: line_id("a1b2c3"),
            name: bad.into(),
        };
        assert!(
            matches!(problem(&request).1, Problem::ForbiddenChar(_)),
            "{bad:?}"
        );
    }
    // Multi-line fields accept line breaks and tabs but nothing else.
    let mut error = ErrorInfo::new(ErrorCode::Internal).detail("line one\r\n\tline two");
    error.validate().unwrap();
    error.detail = Some("bell\u{7}".into());
    assert_eq!(error.validate().unwrap_err().path, "detail");
}

#[test]
fn raw_core_configuration_is_rejected_in_every_text_field() {
    let config = r#"{"log":{},"inbounds":[{"type":"tun"}],"outbounds":[]}"#;
    let mut error = ErrorInfo::new(ErrorCode::ConfigRejected);
    error.detail = Some(config.into());
    assert_eq!(
        problem(&error),
        ("detail".into(), Problem::LooksLikeCoreConfig)
    );

    let mut snapshot = failed_snapshot();
    snapshot.failure_detail = Some(format!("  {config}"));
    assert_eq!(
        problem(&snapshot),
        ("failure_detail".into(), Problem::LooksLikeCoreConfig)
    );

    let mut tail = core_log_tail();
    tail.lines[1].text = r#"{"endpoints":[]}"#.into();
    assert_eq!(
        problem(&tail),
        ("lines[1].text".into(), Problem::LooksLikeCoreConfig)
    );

    let mut entry = activity_entry(1);
    entry.message = config.into();
    assert_eq!(problem(&entry).1, Problem::LooksLikeCoreConfig);

    // Mentioning the words in plain text is fine.
    let mut entry = activity_entry(1);
    entry.message = "outbounds 与 inbounds 只是普通词".into();
    entry.validate().unwrap();
}

#[test]
fn import_text_may_be_a_sing_box_document() {
    // Importing nodes from a sing-box JSON file is supported: the service reads only
    // allow-listed node fields from it. The text travels as SecretText to the service only.
    let source = ImportSource::File {
        file_name: "nodes.json".into(),
        content: SecretText::new(r#"{"outbounds":[{"type":"trojan","server":"203.0.113.5"}]}"#),
    };
    source.validate().unwrap();
}

#[test]
fn import_source_limits() {
    let big = "a".repeat(MAX_IMPORT_TEXT_BYTES);
    ImportSource::Text {
        text: SecretText::new(big.clone()),
    }
    .validate()
    .unwrap();
    let too_big = ImportSource::Text {
        text: SecretText::new(big + "a"),
    };
    let err = too_big.validate().unwrap_err();
    assert!(matches!(err.problem, Problem::ImportTooLarge { .. }));
    assert_eq!(err.to_error_info().code, ErrorCode::ImportTooLarge);

    let empty = ImportSource::Text {
        text: SecretText::new(" \n\t"),
    };
    let err = empty.validate().unwrap_err();
    assert_eq!(err.problem, Problem::EmptyImport);
    assert_eq!(err.to_error_info().code, ErrorCode::ImportEmpty);

    let nul = ImportSource::Text {
        text: SecretText::new("ss://a\u{0}b"),
    };
    assert!(matches!(problem(&nul).1, Problem::ForbiddenChar(0)));

    for bad in ["..\\secret.txt", "C:file.conf", "dir/file.conf", ""] {
        let source = ImportSource::File {
            file_name: bad.into(),
            content: SecretText::new("x"),
        };
        assert!(source.validate().is_err(), "{bad:?}");
    }
}

#[test]
fn import_preview_rules() {
    let mut preview = import_preview();
    preview.entries.swap(0, 1);
    assert_eq!(problem(&preview).0, "entries");

    let mut preview = import_preview();
    preview.group_name = Some("名字".into());
    assert_eq!(problem(&preview).0, "group_name");
    preview.source = ImportSourceKind::Subscription;
    preview.validate().unwrap();

    let mut preview = import_preview();
    preview.entries[0].warnings = vec![
        ImportWarning {
            code: ImportWarningCode::NameCleaned,
            note: None,
        };
        MAX_IMPORT_WARNINGS + 1
    ];
    assert!(matches!(problem(&preview).1, Problem::TooMany { .. }));

    let mut preview = import_preview();
    preview.entries[1].index = u32::try_from(MAX_PREVIEW_ENTRIES).unwrap();
    assert_eq!(problem(&preview).1, Problem::OutOfRange);
}

#[test]
fn import_confirmation_rules() {
    let mut confirm = import_confirmation();
    confirm.allow_insecure = vec![1];
    assert_eq!(problem(&confirm).0, "allow_insecure[0]");

    let mut confirm = import_confirmation();
    confirm.accept = vec![0, 0];
    assert_eq!(problem(&confirm), ("accept[1]".into(), Problem::Duplicate));

    let mut confirm = import_confirmation();
    confirm.accept = vec![u32::try_from(MAX_PREVIEW_ENTRIES).unwrap()];
    confirm.allow_insecure = vec![];
    assert_eq!(problem(&confirm), ("accept[0]".into(), Problem::OutOfRange));

    let mut result = import_result();
    result.added = vec![line_id("a1b2c3")];
    assert_eq!(problem(&result).1, Problem::Duplicate);
}

#[test]
fn list_limits() {
    let mut list = line_list();
    let template = list.lines[0].clone();
    list.lines = (0..=MAX_LINES)
        .map(|n| {
            let mut line = template.clone();
            line.id = line_id(&format!("l{n}"));
            line
        })
        .collect();
    list.selected = None;
    assert_eq!(
        problem(&list),
        (
            "lines".into(),
            Problem::TooMany {
                max: MAX_LINES,
                actual: MAX_LINES + 1
            }
        )
    );

    let request = Request::DeleteLines { line_ids: vec![] };
    assert_eq!(problem(&request).1, Problem::Empty);
    let request = Request::ReorderLines {
        line_ids: vec![line_id("a"), line_id("b"), line_id("a")],
    };
    assert_eq!(
        problem(&request),
        ("line_ids[2]".into(), Problem::Duplicate)
    );

    for (limit, ok) in [(0, false), (1, true), (200, true), (201, false)] {
        let request = Request::ListActivity {
            before: None,
            limit,
            kinds: vec![],
        };
        assert_eq!(request.validate().is_ok(), ok, "{limit}");
    }
    let request = Request::ListActivity {
        before: None,
        limit: 10,
        kinds: vec![ActivityKind::Alert, ActivityKind::Alert],
    };
    assert_eq!(problem(&request), ("kinds[1]".into(), Problem::Duplicate));
    for (max_lines, ok) in [(0, false), (500, true), (501, false)] {
        let request = Request::TailCoreLog {
            after: None,
            max_lines,
        };
        assert_eq!(request.validate().is_ok(), ok, "{max_lines}");
    }

    let mut tail = core_log_tail();
    tail.lines = (0..=MAX_CORE_LOG_LINES as u64)
        .map(|n| CoreLogLine {
            seq: n,
            ..tail.lines[1].clone()
        })
        .collect();
    assert!(matches!(problem(&tail).1, Problem::TooMany { .. }));

    let mut snapshot = status_snapshot();
    snapshot.notices = (0..=MAX_NOTICES as u64)
        .map(|id| SystemNotice {
            id,
            ..snapshot.notices[0].clone()
        })
        .collect();
    assert!(matches!(problem(&snapshot).1, Problem::TooMany { .. }));
}

#[test]
fn cross_references_are_checked() {
    let mut list = line_list();
    list.selected = Some(line_id("missing"));
    assert_eq!(
        problem(&list),
        ("selected".into(), Problem::DanglingReference)
    );

    let mut list = line_list();
    list.subscriptions.clear();
    assert_eq!(
        problem(&list),
        (
            "lines[1].source.subscription_id".into(),
            Problem::DanglingReference
        )
    );

    let mut list = line_list();
    list.lines[1].id = line_id("a1b2c3");
    assert_eq!(problem(&list), ("lines[1]".into(), Problem::Duplicate));

    let mut list = line_list();
    list.lines[0].usable = false;
    assert_eq!(problem(&list).0, "lines[0].unusable_reason");

    let mut list = line_list();
    list.lines[1].transport = Some("Reality ".into());
    assert_eq!(problem(&list).0, "lines[1].transport");
}

#[test]
fn ordering_invariants() {
    let page = ActivityPage {
        entries: vec![activity_entry(1), activity_entry(2)],
        next_before: None,
    };
    assert!(matches!(problem(&page).1, Problem::Invalid(_)));
    let page = ActivityPage {
        entries: vec![activity_entry(5)],
        next_before: Some(6),
    };
    assert_eq!(problem(&page).1, Problem::OutOfRange);

    let mut tail = core_log_tail();
    tail.lines.reverse();
    assert!(matches!(problem(&tail).1, Problem::Invalid(_)));
    let mut lines = core_log_lines();
    lines.reverse();
    let event = Event::CoreLog { lines };
    assert_eq!(problem(&event).0, "lines");
}

#[test]
fn core_log_route_and_line_go_together() {
    let mut tail = core_log_tail();
    if let Some(connection) = &mut tail.lines[0].connection {
        connection.line_id = None;
    }
    assert_eq!(problem(&tail).0, "lines[0].connection.line_id");
    let mut tail = core_log_tail();
    if let Some(connection) = &mut tail.lines[1].connection {
        connection.line_id = Some(line_id("a1b2c3"));
    }
    assert_eq!(problem(&tail).0, "lines[1].connection.line_id");
}

#[test]
fn snapshot_invariants() {
    let mut s = status_snapshot();
    s.failure = Some(FailureReason::CoreFailed);
    assert_eq!(problem(&s).0, "failure");

    let mut s = failed_snapshot();
    s.failure = None;
    assert_eq!(problem(&s).0, "failure");

    let mut s = failed_snapshot();
    s.line_retry = Some(LineRetry {
        attempt: 1,
        next_at: T0,
    });
    assert_eq!(problem(&s).0, "line_retry");

    let mut s = status_snapshot();
    s.notices.push(s.notices[0].clone());
    assert_eq!(problem(&s), ("notices[1]".into(), Problem::Duplicate));

    // While connected, a line retry is allowed (the line is not answering, traffic continues).
    let mut s = status_snapshot();
    s.line_retry = Some(LineRetry {
        attempt: 2,
        next_at: later(120_000),
    });
    s.validate().unwrap();
    let mut s = restarting_snapshot();
    s.line_retry = Some(LineRetry {
        attempt: 1,
        next_at: T0,
    });
    assert_eq!(problem(&s).0, "line_retry");
}

#[test]
fn restart_information_follows_the_stage() {
    // Restarting: the next restart time may be known (countdown) or absent (happening now).
    let mut s = restarting_snapshot();
    s.validate().unwrap();
    if let Some(r) = &mut s.restart {
        r.reconnect_at = None;
    }
    s.validate().unwrap();

    // Restarts used up: failed with restart_failed keeps the attempt count and the last exit
    // time, but there is no next restart to report.
    let exhausted = |reconnect_at| {
        let mut s = failed_snapshot();
        s.failure = Some(FailureReason::RestartFailed);
        s.restart = Some(RestartInfo {
            core_stopped_at: later(100_000),
            reconnect_at,
            attempt: 3,
        });
        s
    };
    exhausted(None).validate().unwrap();
    assert_eq!(
        problem(&exhausted(Some(later(110_000)))).0,
        "restart.reconnect_at"
    );
    // Failed for another reason, or not failed at all: no restart information.
    let mut s = exhausted(None);
    s.failure = Some(FailureReason::ConfigRejected);
    assert_eq!(problem(&s).0, "restart");
    let mut s = status_snapshot();
    s.restart = restarting_snapshot().restart;
    assert_eq!(problem(&s).0, "restart");
    // A failed restart without restart information is also fine (the exit time may be unknown).
    let mut s = failed_snapshot();
    s.failure = Some(FailureReason::RestartFailed);
    s.validate().unwrap();
}

#[test]
fn verification_invariants() {
    let mut v = verification();
    v.overall = Verdict::Ok;
    assert_eq!(problem(&v).0, "overall");

    let mut v = verification();
    v.findings.push(v.findings[0]);
    assert_eq!(problem(&v), ("findings[2]".into(), Problem::Duplicate));

    let mut v = verification();
    v.real_ip_masked = Some("203.0.113.5".into());
    assert_eq!(problem(&v).0, "real_ip_masked");

    let mut v = verification();
    v.exit_ip = Some("not an address".into());
    assert_eq!(problem(&v), ("exit_ip".into(), Problem::InvalidAddress));

    // A leaked exit is the real address: it must be masked.
    let mut v = restarting_snapshot().verification.unwrap();
    v.validate().unwrap();
    v.exit_ip = Some("203.0.113.5".into());
    assert_eq!(problem(&v).0, "exit_ip");
}

#[test]
fn ip_masking() {
    assert_eq!(mask_ip("198.51.100.7").as_deref(), Some("198.51.x.x"));
    assert_eq!(mask_ip("2001:db8::7").as_deref(), Some("2001:db8:x::"));
    assert_eq!(mask_ip("::1").as_deref(), Some("0:0:x::"));
    assert_eq!(mask_ip("example.com"), None);
    for ip in ["198.51.100.7", "2001:db8::7", "203.0.113.255"] {
        assert!(is_masked_ip(&mask_ip(ip).unwrap()), "{ip}");
        assert!(!is_masked_ip(ip), "{ip}");
    }
    for bad in [
        "198.x.x",
        "198.051.x.x",
        "256.1.x.x",
        "2001:0db8:x::",
        "a:b:c:x::",
        ".x.x",
        "",
    ] {
        assert!(!is_masked_ip(bad), "{bad}");
    }
}

#[test]
fn codes_and_timestamps() {
    let mut warning = alert();
    warning.code = "exit_leak".into();
    assert_eq!(problem(&warning), ("code".into(), Problem::InvalidCode));
    let mut warning = alert();
    warning.at = Timestamp(-1);
    assert_eq!(problem(&warning), ("at".into(), Problem::OutOfRange));
    let mut warning = alert();
    warning.at = Timestamp(MAX_TIMESTAMP_MS + 1);
    assert_eq!(problem(&warning).1, Problem::OutOfRange);
}

#[test]
fn routing_rules() {
    let mut r = routing();
    r.direct_programs = vec!["Example.EXE".into(), "example.exe".into()];
    assert_eq!(
        problem(&r),
        ("direct_programs[1]".into(), Problem::Duplicate)
    );
    for bad in [
        "C:\\Tools\\example.exe",
        "../example.exe",
        "a|b.exe",
        " example.exe",
        "",
    ] {
        let mut r = routing_update();
        r.direct_programs = vec![bad.into()];
        assert!(r.validate().is_err(), "{bad:?}");
    }
    let mut r = routing_update();
    r.direct_programs.push("EXAMPLE.exe".into());
    assert_eq!(problem(&r).0, "program_lines[0]");

    let mut r = routing();
    r.direct_programs = (0..=MAX_PROGRAMS).map(|n| format!("p{n}.exe")).collect();
    assert!(matches!(problem(&r).1, Problem::TooMany { .. }));

    let running = RunningPrograms {
        programs: vec!["a.exe".into(), "A.EXE".into()],
        truncated: false,
    };
    assert_eq!(
        problem(&running),
        ("programs[1]".into(), Problem::Duplicate)
    );
    let running = RunningPrograms {
        programs: (0..=MAX_RUNNING_PROGRAMS)
            .map(|n| format!("p{n}.exe"))
            .collect(),
        truncated: true,
    };
    assert!(matches!(problem(&running).1, Problem::TooMany { .. }));
}

#[test]
fn preferences_patch() {
    assert_eq!(problem(&PreferencesPatch::default()).1, Problem::Empty);
    let only_revision = PreferencesPatch {
        base_revision: Some(1),
        ..PreferencesPatch::default()
    };
    assert!(only_revision.is_empty());

    let patch = PreferencesPatch {
        switch_mode: Some(SwitchMode::Restart),
        theme: Some(Theme::Dark),
        hide_after_connect: Some(true),
        ..PreferencesPatch::default()
    };
    patch.validate().unwrap();
    let next = patch.apply(&preferences());
    assert_eq!(next.switch_mode, SwitchMode::Restart);
    assert_eq!(next.theme, Theme::Dark);
    assert!(next.hide_after_connect);

    let troubleshoot = PreferencesPatch {
        troubleshoot: Some(true),
        ..PreferencesPatch::default()
    };
    troubleshoot.validate().unwrap();
    assert_eq!(troubleshoot.apply(&preferences()), preferences());
}

#[test]
fn encoding_validates_first() {
    let message = ClientMessage::Request {
        id: RequestId(1),
        request: Request::DeleteLines { line_ids: vec![] },
    };
    assert!(matches!(
        message.to_frame().unwrap_err(),
        EncodeError::Invalid(_)
    ));
    let mut snapshot = status_snapshot();
    snapshot.selected_line = Some(LineId::new("ok").unwrap());
    snapshot.verification = Some(Verification {
        overall: Verdict::Info,
        ..verification()
    });
    let message = ServerMessage::Event {
        event: Event::Status {
            snapshot: Box::new(snapshot),
        },
    };
    match message.to_frame().unwrap_err() {
        EncodeError::Invalid(e) => assert_eq!(e.path, "event.snapshot.verification.overall"),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn the_other_cores_process_is_checked() {
    let mut s = status_snapshot();
    s.foreign_core = true;
    s.foreign_core_process = Some(ForeignCoreProcess {
        pid: 4321,
        path: Some(r"D:\tools\sing-box.exe".into()),
    });
    s.validate().unwrap();
    let json = serde_json::to_value(&s).unwrap();
    assert_eq!(json["foreign_core_process"]["pid"], 4321);
    let back: StatusSnapshot = serde_json::from_value(json).unwrap();
    assert_eq!(back, s);
    // Without the flag, with pid 0, with an over-long or multi-line path: refused.
    let mut t = s.clone();
    t.foreign_core = false;
    assert_eq!(problem(&t).0, "foreign_core_process");
    let mut t = s.clone();
    t.foreign_core_process.as_mut().unwrap().pid = 0;
    assert_eq!(problem(&t).0, "foreign_core_process.pid");
    let mut t = s.clone();
    t.foreign_core_process.as_mut().unwrap().path = Some("x".repeat(MAX_PROCESS_PATH_CHARS + 1));
    assert_eq!(problem(&t).0, "foreign_core_process.path");
    t.foreign_core_process.as_mut().unwrap().path = Some("a\nb".into());
    assert_eq!(problem(&t).0, "foreign_core_process.path");
    // The path may be unknown.
    t.foreign_core_process.as_mut().unwrap().path = None;
    t.validate().unwrap();
}

#[test]
fn program_groups_are_checked() {
    let group = RoutingSuggestion {
        kind: SuggestionKind::Awesun,
        programs: vec!["AweSun.exe".into()],
    };
    let ok = Response::RoutingSuggestions {
        suggestions: vec![],
        groups: vec![group.clone()],
    };
    ok.validate().unwrap();
    let twice = Response::RoutingSuggestions {
        suggestions: vec![],
        groups: vec![group.clone(), group],
    };
    assert!(
        problem(&twice).0.starts_with("groups"),
        "{:?}",
        problem(&twice)
    );
}

#[test]
fn self_test_items_carry_names_and_config_items_may_repeat() {
    let names: std::collections::BTreeSet<&str> =
        SelfTestCheck::ALL.iter().map(|c| c.name()).collect();
    assert_eq!(names.len(), SelfTestCheck::ALL.len());
    assert!(names.iter().all(|n| !n.is_empty()));
    let item = |check: SelfTestCheck| SelfTestItem {
        check,
        name: check.name().into(),
        outcome: SelfTestOutcome::Passed,
        summary: "线路“A”（无缝切换）的配置通过了网络核心的检查。".into(),
        details: vec![],
    };
    let mut report = SelfTestReport {
        started_at: later(0),
        finished_at: later(10),
        items: vec![item(SelfTestCheck::Config), item(SelfTestCheck::Config)],
        passed: true,
        os_version: Some("Windows 10.0.26100".into()),
        run_as: Some(SelfTestRunAs::Administrator),
    };
    report.validate().unwrap();
    report.items.push(item(SelfTestCheck::DataDir));
    report.items.push(item(SelfTestCheck::DataDir));
    assert!(problem(&report).0.starts_with("items"));
    // An older service's report: no names, no system version, no runner.
    let old = r#"{"started_at":1,"finished_at":2,"passed":true,
        "items":[{"check":"config","outcome":"skipped","summary":"跳过。","details":[]}]}"#;
    let parsed: SelfTestReport = serde_json::from_str(old).unwrap();
    assert_eq!(parsed.items[0].name, "");
    assert!(parsed.os_version.is_none() && parsed.run_as.is_none());
    parsed.validate().unwrap();
}
