//! The largest valid message of every kind still fits into one frame.
//!
//! Every list is filled to its limit and every text field to its limit with four-byte
//! characters (the worst case for UTF-8 size; JSON escaping of the characters validation
//! allows never takes more than two bytes per character).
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

/// `n` four-byte characters (U+1D538, mathematical double-struck A).
fn big(n: usize) -> String {
    "\u{1D538}".repeat(n)
}

fn id(prefix: &str, n: usize) -> String {
    let head = format!("{prefix}{n}");
    format!("{head}{}", "x".repeat(MAX_ID_CHARS - head.len()))
}

fn lid(n: usize) -> LineId {
    LineId::new(id("l", n)).unwrap()
}

/// The longest IPv4 text form, made unique by `n`.
fn long_ip(n: usize) -> String {
    format!("255.255.{}.{}/32", 100 + n / 100, 100 + n % 100)
}

fn fits_server(message: &ServerMessage) -> usize {
    message.validate().unwrap();
    let bytes = message.to_frame().unwrap();
    assert!(bytes.len() <= HEADER_LEN + MAX_FRAME_LEN);
    bytes.len()
}

fn big_line_list() -> LineList {
    let subscriptions: Vec<SubscriptionSummary> = (0..MAX_SUBSCRIPTIONS)
        .map(|n| SubscriptionSummary {
            id: SubscriptionId::new(id("s", n)).unwrap(),
            name: big(MAX_NAME_CHARS),
            host: big(MAX_SHORT_CHARS),
            line_count: u32::try_from(MAX_LINES).unwrap(),
            updated_at: Some(Timestamp(MAX_TIMESTAMP_MS)),
            updating: true,
            last_error: Some(SubscriptionError {
                code: SubscriptionErrorCode::Unrecognized,
                at: Timestamp(MAX_TIMESTAMP_MS),
                detail: Some(big(MAX_TEXT_CHARS)),
            }),
        })
        .collect();
    let lines: Vec<LineSummary> = (0..MAX_LINES)
        .map(|n| LineSummary {
            id: lid(n),
            name: big(MAX_NAME_CHARS),
            kind: LineKind::Hysteria2,
            transport: Some("x".repeat(MAX_LABEL_CHARS)),
            server: big(MAX_SHORT_CHARS),
            source: LineSource::Subscription {
                subscription_id: subscriptions[n % MAX_SUBSCRIPTIONS].id.clone(),
            },
            pinned: true,
            usable: false,
            unusable_reason: Some(UnusableReason::InvalidParameters),
            has_secret: true,
            insecure_tls: true,
            verification: LineVerification {
                // Sixteen longest-form entries outweigh a maximal domain or remembered exit.
                mode: LineVerifyMode::Fixed {
                    exits: (0..MAX_VERIFY_EXITS).map(long_ip).collect(),
                },
                via_relay: true,
                remembered_exit: None,
                remembered_at: Some(Timestamp(MAX_TIMESTAMP_MS)),
            },
            last_check: Some(LineCheck {
                at: Timestamp(MAX_TIMESTAMP_MS),
                verdict: Verdict::Danger,
                worst: Some(FindingCode::DomainExitMismatch),
                exit_ip: Some("255.255.255.255".into()),
            }),
        })
        .collect();
    LineList {
        revision: u64::MAX,
        selected: Some(lines[0].id.clone()),
        lines,
        subscriptions,
    }
}

#[test]
fn largest_line_list_fits() {
    let len = fits_server(&ServerMessage::Event {
        event: Event::LinesChanged {
            list: big_line_list(),
        },
    });
    assert!(len < 3 * 1024 * 1024, "{len}");
}

#[test]
fn largest_import_preview_fits() {
    let entries: Vec<PreviewEntry> = (0..MAX_PREVIEW_ENTRIES)
        .map(|n| PreviewEntry {
            index: u32::try_from(n).unwrap(),
            name: Some(big(MAX_NAME_CHARS)),
            kind: Some(LineKind::Shadowtls),
            detected: Some(big(MAX_NOTE_CHARS)),
            server: Some(big(MAX_SHORT_CHARS)),
            insecure_tls: true,
            duplicate_of: Some(lid(n % MAX_LINES)),
            warnings: (0..MAX_IMPORT_WARNINGS)
                .map(|_| ImportWarning {
                    code: ImportWarningCode::DroppedRoutingField,
                    note: Some(big(MAX_NOTE_CHARS)),
                })
                .collect(),
            rejection: Some(ImportRejection {
                reason: RejectReason::UnsupportedFeature,
                message: big(MAX_SHORT_CHARS),
            }),
            settings: Some(ImportedSettings {
                verification: Some(LineVerifyMode::Fixed {
                    exits: (0..MAX_VERIFY_EXITS)
                        .map(|i| format!("198.51.100.{i}"))
                        .collect(),
                }),
                via_relay: Some(true),
                pinned: Some(true),
            }),
        })
        .collect();
    let preview = ImportPreview {
        preview_id: PreviewId::new(id("p", 0)).unwrap(),
        expires_at: Timestamp(MAX_TIMESTAMP_MS),
        source: ImportSourceKind::Subscription,
        format: Some(ImportFormat::ClashYaml),
        base64_wrapped: true,
        group_name: Some(big(MAX_NAME_CHARS)),
        entries,
        truncated: true,
    };
    let len = fits_server(&ServerMessage::Response {
        id: RequestId(u32::MAX),
        response: Response::ImportPreview { preview },
    });
    assert!(len < 7 * 1024 * 1024 / 2, "{len}");
}

#[test]
fn largest_import_result_and_confirmation_fit() {
    let result = ImportResult {
        added: (0..MAX_LINES / 2).map(lid).collect(),
        updated: (MAX_LINES / 2..MAX_LINES).map(lid).collect(),
        unchanged: u32::MAX,
        failed: (0..MAX_PREVIEW_ENTRIES)
            .map(|n| ImportFailure {
                index: u32::try_from(n).unwrap(),
                name: Some(big(MAX_NAME_CHARS)),
                rejection: ImportRejection {
                    reason: RejectReason::InsecureNotAllowed,
                    message: big(MAX_SHORT_CHARS),
                },
            })
            .collect(),
        subscription_id: Some(SubscriptionId::new(id("s", 0)).unwrap()),
    };
    fits_server(&ServerMessage::Response {
        id: RequestId(1),
        response: Response::ImportResult { result },
    });
    let all: Vec<u32> = (0..u32::try_from(MAX_PREVIEW_ENTRIES).unwrap()).collect();
    let message = ClientMessage::Request {
        id: RequestId(1),
        request: Request::ConfirmImport(ImportConfirmation {
            preview_id: PreviewId::new(id("p", 0)).unwrap(),
            accept: all.clone(),
            allow_insecure: all,
            group_name: Some(big(MAX_NAME_CHARS)),
        }),
    };
    assert!(message.to_frame().unwrap().len() < 64 * 1024);
}

#[test]
fn largest_status_snapshot_fits() {
    let mut snapshot = restarting_snapshot();
    snapshot.selected_line = Some(lid(0));
    snapshot.active_line = Some(lid(1));
    snapshot.previous_line = Some(lid(2));
    snapshot.failure_detail = None;
    snapshot.verification = Some(Verification {
        line_id: lid(1),
        checked_at: Timestamp(MAX_TIMESTAMP_MS),
        overall: Verdict::Danger,
        exit_ip: Some("255.255.x.x".into()),
        domain_exit_ip: Some("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".into()),
        real_ip_masked: Some("ffff:ffff:x::".into()),
        expected_ips: (0..MAX_VERIFY_EXITS).map(long_ip).collect(),
        dns_through_tunnel: Some(false),
        china_reachable: false,
        findings: vec![
            Finding {
                code: FindingCode::ExitLeak,
                verdict: Verdict::Danger,
            },
            Finding {
                code: FindingCode::DnsBypass,
                verdict: Verdict::Warning,
            },
        ],
    });
    snapshot.notices = (0..MAX_NOTICES as u64)
        .map(|id| SystemNotice {
            id,
            at: Timestamp(MAX_TIMESTAMP_MS),
            notice: SystemNoticeKind::PortsExhausted {
                protocol: PortProtocol::Tcp,
                top_program: Some(big(MAX_PROGRAM_CHARS)),
            },
        })
        .collect();
    let len = fits_server(&ServerMessage::Event {
        event: Event::Status {
            snapshot: Box::new(snapshot),
        },
    });
    assert!(len < 16 * 1024, "{len}");

    let mut failed = failed_snapshot();
    failed.failure_detail = Some(big(MAX_TEXT_CHARS));
    fits_server(&ServerMessage::Response {
        id: RequestId(1),
        response: Response::Status {
            snapshot: Box::new(failed),
        },
    });
}

fn big_log_lines() -> Vec<CoreLogLine> {
    (0..MAX_CORE_LOG_LINES)
        .map(|n| CoreLogLine {
            seq: n as u64,
            at: Some(Timestamp(MAX_TIMESTAMP_MS)),
            level: LogLevel::Fatal,
            text: big(MAX_LOG_LINE_CHARS),
            connection: Some(ConnectionInfo {
                route: RouteKind::Line,
                line_id: Some(lid(n % MAX_LINES)),
                target: big(MAX_SHORT_CHARS),
                reason: Some(big(MAX_SHORT_CHARS)),
                error: Some(big(MAX_TEXT_CHARS)),
            }),
        })
        .collect()
}

#[test]
fn largest_core_log_and_activity_fit() {
    fits_server(&ServerMessage::Response {
        id: RequestId(1),
        response: Response::CoreLog {
            tail: CoreLogTail {
                lines: big_log_lines(),
                skipped: true,
            },
        },
    });
    fits_server(&ServerMessage::Event {
        event: Event::CoreLog {
            lines: big_log_lines(),
        },
    });

    let page = ActivityPage {
        entries: (0..MAX_ACTIVITY_PAGE)
            .map(|n| ActivityEntry {
                seq: (MAX_ACTIVITY_PAGE - n) as u64,
                at: Timestamp(MAX_TIMESTAMP_MS),
                kind: ActivityKind::DiagnosticsExported,
                level: Level::Danger,
                message: big(MAX_TEXT_CHARS),
            })
            .collect(),
        next_before: Some(1),
    };
    fits_server(&ServerMessage::Response {
        id: RequestId(1),
        response: Response::Activity { page },
    });
}

#[test]
fn largest_routing_and_running_programs_fit() {
    let routing = Routing {
        revision: u64::MAX,
        direct_programs: (0..MAX_PROGRAMS)
            .map(|n| format!("d{n:03}{}", big(MAX_PROGRAM_CHARS - 4)))
            .collect(),
        program_lines: (0..MAX_PROGRAMS)
            .map(|n| ProgramLine {
                program: format!("p{n:03}{}", big(MAX_PROGRAM_CHARS - 4)),
                line_id: lid(n),
            })
            .collect(),
        unchecked_programs: (0..MAX_PROGRAMS * 2)
            .map(|n| format!("u{n:03}{}", big(MAX_PROGRAM_CHARS - 4)))
            .collect(),
        program_line_states: (0..MAX_PROGRAMS)
            .map(|n| ProgramLineState {
                program: format!("p{n:03}{}", big(MAX_PROGRAM_CHARS - 4)),
                status: ProgramLineStatus::Unavailable,
                reason: Some(big(MAX_TEXT_CHARS)),
            })
            .collect(),
    };
    fits_server(&ServerMessage::Event {
        event: Event::RoutingChanged { routing },
    });
    let programs = RunningPrograms {
        programs: (0..MAX_RUNNING_PROGRAMS)
            .map(|n| format!("r{n:03}{}", big(MAX_PROGRAM_CHARS - 4)))
            .collect(),
        truncated: true,
    };
    fits_server(&ServerMessage::Response {
        id: RequestId(1),
        response: Response::RunningPrograms { programs },
    });
}

#[test]
fn largest_error_and_alert_fit() {
    fits_server(&ServerMessage::Failure {
        id: Some(RequestId(1)),
        error: ErrorInfo {
            code: ErrorCode::Internal,
            message: big(MAX_TEXT_CHARS),
            detail: Some(big(MAX_DETAIL_CHARS)),
        },
    });
    fits_server(&ServerMessage::Event {
        event: Event::Alert {
            alert: Alert {
                code: "A".repeat(MAX_CODE_CHARS),
                level: Level::Danger,
                title: big(MAX_SHORT_CHARS),
                message: big(MAX_TEXT_CHARS),
                at: Timestamp(MAX_TIMESTAMP_MS),
                offer_switch: Some(SwitchOffer {
                    line_id: lid(0),
                    short_name: big(MAX_NAME_CHARS),
                }),
                line_id: Some(lid(1)),
            },
        },
    });
}

#[test]
fn largest_diagnostics_chunk_fits() {
    // 1 MiB of raw bytes → 4 * ceil(1 048 576 / 3) = 1 398 104 base64 characters.
    assert_eq!(MAX_DIAGNOSTICS_CHUNK_BASE64, 1_398_104);
    let bytes: Vec<u8> = (0..MAX_DIAGNOSTICS_CHUNK_BYTES)
        .map(|n| u8::try_from(n % 256).unwrap())
        .collect();
    let chunk = DiagnosticsChunk::from_bytes(
        ExportId::new("x".repeat(MAX_ID_CHARS)).unwrap(),
        MAX_DIAGNOSTICS_BYTES - MAX_DIAGNOSTICS_CHUNK_BYTES as u64,
        &bytes,
        true,
    )
    .unwrap();
    assert_eq!(chunk.data.len(), MAX_DIAGNOSTICS_CHUNK_BASE64);
    let message = ServerMessage::Response {
        id: RequestId(u32::MAX),
        response: Response::DiagnosticsChunk { chunk },
    };
    let len = fits_server(&message);
    assert!(len < MAX_DIAGNOSTICS_CHUNK_BASE64 + 200, "{len}");
    assert!(len < MAX_FRAME_LEN / 2, "{len}");
    // And the bytes come back unchanged.
    let payload = String::from_utf8(message.to_frame().unwrap()[HEADER_LEN..].to_vec()).unwrap();
    match ServerMessage::from_json(&payload).unwrap() {
        ServerMessage::Response {
            response: Response::DiagnosticsChunk { chunk },
            ..
        } => assert_eq!(chunk.decode_data().unwrap(), bytes),
        other => panic!("unexpected {other:?}"),
    }
    // One byte more is refused.
    let too_big = vec![0u8; MAX_DIAGNOSTICS_CHUNK_BYTES + 1];
    assert!(DiagnosticsChunk::from_bytes(export_id(), 0, &too_big, true).is_err());
}

#[test]
fn largest_import_source_fits_even_with_worst_case_escaping() {
    // Quotes, backslashes and line breaks each take two bytes in JSON.
    let text: String = ['"', '\\', '\n']
        .iter()
        .cycle()
        .take(MAX_IMPORT_TEXT_BYTES)
        .collect();
    let message = ClientMessage::Request {
        id: RequestId(u32::MAX),
        request: Request::PreviewImport {
            source: ImportSource::File {
                file_name: big(MAX_FILE_NAME_CHARS),
                content: SecretText::new(text),
            },
        },
    };
    let bytes = message.to_frame().unwrap();
    assert!(bytes.len() <= HEADER_LEN + MAX_FRAME_LEN);
    assert!(bytes.len() > 2 * MAX_IMPORT_TEXT_BYTES);
    // And it decodes back.
    let mut buffer = FrameBuffer::new();
    buffer.push(&bytes).unwrap();
    let payload = buffer.next_payload().unwrap().unwrap();
    assert_eq!(ClientMessage::from_json(&payload).unwrap(), message);
}
