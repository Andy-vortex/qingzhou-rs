//! Forward compatibility and versioning: unknown fields are ignored, unknown request types
//! are refused with their id, unknown events are reported so the interface can skip them,
//! and incompatible protocol versions are refused at the handshake.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use common::*;
use qz_proto::*;

#[test]
fn unknown_fields_are_ignored_everywhere() {
    let payload = r#"{
        "kind": "request", "id": 5, "future_envelope_field": [1, 2],
        "request": { "type": "select_line", "line_id": "a1b2c3", "future_param": true }
    }"#;
    assert_eq!(
        ClientMessage::from_json(payload).unwrap(),
        ClientMessage::Request {
            id: RequestId(5),
            request: Request::SelectLine {
                line_id: line_id("a1b2c3")
            }
        }
    );

    let mut value = serde_json::to_value(ServerMessage::Event {
        event: Event::Status {
            snapshot: Box::new(status_snapshot()),
        },
    })
    .unwrap();
    value["event"]["snapshot"]["future_field"] = serde_json::json!({"nested": 1});
    value["event"]["snapshot"]["verification"]["future_field"] = serde_json::json!("x");
    let parsed = ServerMessage::from_json(&value.to_string()).unwrap();
    assert_eq!(
        parsed,
        ServerMessage::Event {
            event: Event::Status {
                snapshot: Box::new(status_snapshot())
            }
        }
    );
}

#[test]
fn unknown_fields_never_smuggle_a_configuration_through() {
    // A hostile interface adds a configuration next to a valid request. The field is dropped
    // while parsing, so it can never reach the service logic.
    let payload = r#"{"kind":"request","id":1,"request":{"type":"connect",
        "config":{"inbounds":[{"type":"tun"}],"outbounds":[{"type":"direct"}]}}}"#;
    let message = ClientMessage::from_json(payload).unwrap();
    assert_eq!(
        message,
        ClientMessage::Request {
            id: RequestId(1),
            request: Request::Connect
        }
    );
    assert!(
        !serde_json::to_string(&message)
            .unwrap()
            .contains("inbounds")
    );
}

#[test]
fn unknown_request_type_is_refused_with_its_id() {
    let payload = r#"{"kind":"request","id":42,"request":{"type":"teleport","where":"moon"}}"#;
    let err = ClientMessage::from_json(payload).unwrap_err();
    assert_eq!(err.request_id, Some(RequestId(42)));
    assert_eq!(err.kind, InboundErrorKind::UnsupportedRequest);
    match err.to_failure() {
        ServerMessage::Failure { id, error } => {
            assert_eq!(id, Some(RequestId(42)));
            assert_eq!(error.code, ErrorCode::UnsupportedRequest);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn malformed_known_request_keeps_its_id() {
    let payload = r#"{"kind":"request","id":7,"request":{"type":"select_line"}}"#;
    let err = ClientMessage::from_json(payload).unwrap_err();
    assert_eq!(err.request_id, Some(RequestId(7)));
    assert!(matches!(err.kind, InboundErrorKind::Schema { .. }));
    assert_eq!(err.to_error_info().code, ErrorCode::BadMessage);
}

#[test]
fn invalid_request_keeps_its_id_and_maps_to_invalid_argument() {
    let payload = r#"{"kind":"request","id":8,"request":{"type":"rename_line","line_id":"a1b2c3","name":"   "}}"#;
    let err = ClientMessage::from_json(payload).unwrap_err();
    assert_eq!(err.request_id, Some(RequestId(8)));
    assert!(matches!(err.kind, InboundErrorKind::Invalid(_)));
    assert_eq!(err.to_error_info().code, ErrorCode::InvalidArgument);
}

#[test]
fn unknown_message_kind_is_reported() {
    let err = ClientMessage::from_json(r#"{"kind":"subscribe","id":1}"#).unwrap_err();
    assert_eq!(err.kind, InboundErrorKind::UnsupportedKind);
    assert_eq!(err.request_id, None);
    let err = ServerMessage::from_json(r#"{"kind":"broadcast"}"#).unwrap_err();
    assert_eq!(err.kind, InboundErrorKind::UnsupportedKind);
}

#[test]
fn unknown_event_type_can_be_skipped() {
    let payload = r#"{"kind":"event","event":{"type":"weather","sunny":true}}"#;
    let err = ServerMessage::from_json(payload).unwrap_err();
    assert_eq!(err.kind, InboundErrorKind::UnsupportedEvent);
    // A known event with a broken body is a real error, not something to skip.
    let payload = r#"{"kind":"event","event":{"type":"alert"}}"#;
    let err = ServerMessage::from_json(payload).unwrap_err();
    assert!(matches!(err.kind, InboundErrorKind::Schema { .. }));
}

#[test]
fn response_ids_are_recovered_on_the_client_side() {
    let payload = r#"{"kind":"response","id":12,"response":{"type":"status"}}"#;
    let err = ServerMessage::from_json(payload).unwrap_err();
    assert_eq!(err.request_id, Some(RequestId(12)));
}

#[test]
fn same_major_negotiates_lower_minor() {
    let ours = PROTOCOL_VERSION;
    let newer = ProtocolVersion {
        major: ours.major,
        minor: ours.minor + 3,
    };
    assert_eq!(ours.negotiate(newer).unwrap(), ours);
    assert_eq!(newer.negotiate(ours).unwrap(), ours);
}

#[test]
fn hello_from_newer_minor_is_welcomed_at_our_minor() {
    let welcome = accept_hello(
        &Hello {
            protocol: ProtocolVersion {
                major: PROTOCOL_VERSION.major,
                minor: PROTOCOL_VERSION.minor + 1,
            },
            client_version: "0.2.0".into(),
        },
        &service_info(),
    )
    .unwrap();
    assert_eq!(welcome.protocol, PROTOCOL_VERSION);
    assert_eq!(welcome.service_version, "0.1.0");
    assert_eq!(welcome.sing_box_version.as_deref(), Some("1.14.2"));
    assert_eq!(welcome.max_frame_len as usize, MAX_FRAME_LEN);
    assert_eq!(check_welcome(&welcome).unwrap(), PROTOCOL_VERSION);
}

#[test]
fn different_major_is_rejected() {
    for major in [0, PROTOCOL_VERSION.major + 1] {
        let hello = Hello {
            protocol: ProtocolVersion { major, minor: 0 },
            client_version: "9.9.9".into(),
        };
        let rejected = accept_hello(&hello, &service_info()).unwrap_err();
        assert_eq!(rejected.service_protocol, PROTOCOL_VERSION);
        let expected = if major == 0 {
            ErrorCode::InvalidArgument
        } else {
            ErrorCode::VersionMismatch
        };
        assert_eq!(rejected.error.code, expected);
        rejected.validate().unwrap();
    }
    let mismatch = PROTOCOL_VERSION
        .negotiate(ProtocolVersion {
            major: PROTOCOL_VERSION.major + 1,
            minor: 0,
        })
        .unwrap_err();
    assert_eq!(mismatch.local, PROTOCOL_VERSION);
}

#[test]
fn client_refuses_a_welcome_it_cannot_speak() {
    let mut welcome = accept_hello(&hello(), &service_info()).unwrap();
    welcome.protocol.major += 1;
    assert!(check_welcome(&welcome).is_err());
    // The service must never answer with a higher minor than the interface offered.
    let mut welcome = accept_hello(&hello(), &service_info()).unwrap();
    welcome.protocol.minor += 1;
    assert!(check_welcome(&welcome).is_err());
}

#[test]
fn malformed_hello_is_rejected() {
    let hello = Hello {
        protocol: PROTOCOL_VERSION,
        client_version: "x".repeat(65),
    };
    let rejected = accept_hello(&hello, &service_info()).unwrap_err();
    assert_eq!(rejected.error.code, ErrorCode::InvalidArgument);
}

#[test]
fn fields_added_in_1_0_may_be_absent() {
    // A status without the other core's process, and suggestions without groups.
    let mut status = serde_json::to_value(status_snapshot()).unwrap();
    assert!(status.get("foreign_core_process").is_none());
    status
        .as_object_mut()
        .unwrap()
        .remove("foreign_core_process");
    let back: StatusSnapshot = serde_json::from_value(status).unwrap();
    assert_eq!(back, status_snapshot());
    let response: Response =
        serde_json::from_str(r#"{"type":"routing_suggestions","suggestions":[]}"#).unwrap();
    assert_eq!(
        response,
        Response::RoutingSuggestions {
            suggestions: vec![],
            groups: vec![]
        }
    );
}

#[test]
fn the_interface_log_on_a_diagnostics_export_is_optional_both_ways() {
    // Older interface: no field. Accepted, as no log.
    let old = r#"{"kind":"request","id":9,"request":{"type":"export_diagnostics"}}"#;
    let parsed = ClientMessage::from_json(old).unwrap();
    assert_eq!(
        parsed,
        ClientMessage::Request {
            id: RequestId(9),
            request: Request::ExportDiagnostics { ui_log: None },
        }
    );
    // Newer interface without a log: exactly the old bytes, so an older service accepts it.
    let again = serde_json::to_string(&parsed).unwrap();
    assert_eq!(again, old);
    // With a log: carried as written; even a long one is valid (the service keeps its end).
    let long = "界面日志\n".repeat(100_000);
    let with = ClientMessage::Request {
        id: RequestId(10),
        request: Request::ExportDiagnostics {
            ui_log: Some(long.clone()),
        },
    };
    with.validate().unwrap();
    let json = serde_json::to_string(&with).unwrap();
    assert!(json.contains(r#""ui_log":"界面日志\n"#));
    assert_eq!(ClientMessage::from_json(&json).unwrap(), with);
}

#[test]
fn a_newer_services_self_test_is_read_without_losing_anything() {
    let report = r#"{"started_at":1,"finished_at":2,"passed":false,"run_as":"scheduled_task",
        "items":[
          {"check":"quantum_link","name":"量子链路","outcome":"failed","summary":"未来的检查没有通过。","details":["细节"]},
          {"check":"another_future_check","name":"另一项","outcome":"passed","summary":"通过。","details":[]},
          {"check":"config","name":"配置检查","outcome":"passed","summary":"通过。","details":[]}
        ]}"#;
    let parsed: SelfTestReport = serde_json::from_str(report).unwrap();
    assert_eq!(parsed.items[0].check, SelfTestCheck::Other);
    assert_eq!(parsed.items[0].name, "量子链路");
    assert_eq!(parsed.items[0].summary, "未来的检查没有通过。");
    assert_eq!(parsed.items[0].details, ["细节"]);
    assert_eq!(parsed.items[1].check, SelfTestCheck::Other);
    assert_eq!(parsed.run_as, None);
    parsed.validate().unwrap();
    // The fallback is never sent.
    assert!(serde_json::to_string(&SelfTestCheck::Other).is_err());
    assert!(!SelfTestCheck::ALL.contains(&SelfTestCheck::Other));
}
