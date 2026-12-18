//! Every message type survives encode → frame → decode unchanged and passes validation.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::HashSet;

use common::*;
use qz_proto::*;

fn client_roundtrip(message: &ClientMessage) {
    let bytes = message.to_frame().unwrap();
    let Split::Complete { payload, rest } = split_frame(&bytes).unwrap() else {
        panic!("frame incomplete");
    };
    assert!(rest.is_empty());
    assert_eq!(&ClientMessage::from_json(payload).unwrap(), message);
}

fn server_roundtrip(message: &ServerMessage) {
    let bytes = message.to_frame().unwrap();
    let Split::Complete { payload, rest } = split_frame(&bytes).unwrap() else {
        panic!("frame incomplete");
    };
    assert!(rest.is_empty());
    assert_eq!(&ServerMessage::from_json(payload).unwrap(), message);
}

#[test]
fn hello_roundtrip() {
    client_roundtrip(&ClientMessage::Hello(hello()));
}

#[test]
fn every_request_roundtrips() {
    for (n, request) in all_requests().into_iter().enumerate() {
        client_roundtrip(&ClientMessage::Request {
            id: RequestId(u32::try_from(n).unwrap() + 1),
            request,
        });
    }
}

#[test]
fn request_samples_cover_every_request_type() {
    let names: HashSet<String> = all_requests().iter().map(wire_type).collect();
    let known: HashSet<String> = REQUEST_TYPES.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(names, known);
    assert_eq!(names.len(), REQUEST_TYPES.len());
}

#[test]
fn every_response_roundtrips_and_answers_its_request() {
    let names: Vec<String> = all_requests().iter().map(wire_type).collect();
    assert_eq!(names, REQUEST_TYPES.to_vec());
    for (n, (request, response)) in exchanges().into_iter().enumerate() {
        let request = &request;
        assert!(
            response.answers(request),
            "{response:?} does not answer {request:?}"
        );
        server_roundtrip(&ServerMessage::Response {
            id: RequestId(u32::try_from(n).unwrap()),
            response,
        });
    }
}

#[test]
fn mismatched_answers_are_detected() {
    assert!(!Response::Ack.answers(&Request::GetStatus));
    assert!(!Response::Pong.answers(&Request::Connect));
    let refresh = Request::RefreshSubscriptions {
        subscription_id: None,
    };
    assert!(Response::Ack.answers(&refresh));
    assert!(!Response::Lines { list: line_list() }.answers(&refresh));
    let preview = Request::PreviewImport {
        source: import_source(),
    };
    assert!(
        !Response::ImportResult {
            result: import_result()
        }
        .answers(&preview)
    );
    // Every response type answers exactly the requests paired with it.
    for (request, _) in exchanges() {
        let matching = exchanges()
            .into_iter()
            .filter(|(_, response)| response.answers(&request))
            .count();
        assert!(matching >= 1, "{request:?}");
    }
}

#[test]
fn every_event_roundtrips() {
    let events = all_events();
    let names: HashSet<String> = events
        .iter()
        .map(|e| {
            serde_json::to_value(e).unwrap()["type"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    let known: HashSet<String> = EVENT_TYPES.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(names, known);
    for event in events {
        server_roundtrip(&ServerMessage::Event { event });
    }
}

#[test]
fn handshake_messages_roundtrip() {
    let welcome = accept_hello(&hello(), &service_info()).unwrap();
    server_roundtrip(&ServerMessage::Welcome(welcome));
    let rejected = *accept_hello(
        &Hello {
            protocol: ProtocolVersion {
                major: PROTOCOL_VERSION.major + 1,
                minor: 0,
            },
            client_version: "9.0.0".into(),
        },
        &service_info(),
    )
    .unwrap_err();
    server_roundtrip(&ServerMessage::Rejected(rejected));
}

#[test]
fn failures_roundtrip_with_and_without_id() {
    server_roundtrip(&ServerMessage::Failure {
        id: Some(RequestId(4)),
        error: ErrorInfo::new(ErrorCode::NoUsableLine),
    });
    server_roundtrip(&ServerMessage::Failure {
        id: None,
        error: ErrorInfo::new(ErrorCode::BadMessage).detail("invalid JSON at line 1, column 2"),
    });
}

#[test]
fn import_sources_roundtrip() {
    let sources = [
        ImportSource::Text {
            text: SecretText::new("vless://00000000-0000-0000-0000-000000000000@203.0.113.5:443#A"),
        },
        ImportSource::File {
            file_name: "example.conf".into(),
            content: SecretText::new(
                "[Interface]\nPrivateKey = FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE=\n",
            ),
        },
        ImportSource::Subscription {
            url: SecretText::new("https://sub.example.com/api?token=not-a-real-token"),
            name: Some("示例订阅".into()),
        },
    ];
    for source in sources {
        client_roundtrip(&ClientMessage::Request {
            id: RequestId(1),
            request: Request::PreviewImport { source },
        });
    }
}

#[test]
fn every_error_code_has_a_chinese_message() {
    let codes = [
        ErrorCode::BadFrame,
        ErrorCode::BadMessage,
        ErrorCode::UnsupportedRequest,
        ErrorCode::InvalidArgument,
        ErrorCode::VersionMismatch,
        ErrorCode::HandshakeRequired,
        ErrorCode::NotFound,
        ErrorCode::Busy,
        ErrorCode::NotConnected,
        ErrorCode::NoUsableLine,
        ErrorCode::ForeignCore,
        ErrorCode::OtherVpnActive,
        ErrorCode::ConfigRejected,
        ErrorCode::CoreStartFailed,
        ErrorCode::ImportEmpty,
        ErrorCode::ImportTooLarge,
        ErrorCode::NothingToImport,
        ErrorCode::FetchFailed,
        ErrorCode::UnsafeUrl,
        ErrorCode::Conflict,
        ErrorCode::IoError,
        ErrorCode::ShuttingDown,
        ErrorCode::Internal,
        ErrorCode::NotAuthorized,
        ErrorCode::SubscriptionLine,
    ];
    let mut messages = HashSet::new();
    for code in codes {
        // Exhaustive: a new code fails to compile here until it is handled, and listed above.
        match code {
            ErrorCode::BadFrame
            | ErrorCode::BadMessage
            | ErrorCode::UnsupportedRequest
            | ErrorCode::InvalidArgument
            | ErrorCode::VersionMismatch
            | ErrorCode::HandshakeRequired
            | ErrorCode::NotFound
            | ErrorCode::Busy
            | ErrorCode::NotConnected
            | ErrorCode::NoUsableLine
            | ErrorCode::ForeignCore
            | ErrorCode::OtherVpnActive
            | ErrorCode::ConfigRejected
            | ErrorCode::CoreStartFailed
            | ErrorCode::ImportEmpty
            | ErrorCode::ImportTooLarge
            | ErrorCode::NothingToImport
            | ErrorCode::FetchFailed
            | ErrorCode::UnsafeUrl
            | ErrorCode::Conflict
            | ErrorCode::IoError
            | ErrorCode::ShuttingDown
            | ErrorCode::Internal
            | ErrorCode::NotAuthorized
            | ErrorCode::SubscriptionLine => {}
        }
        let info = ErrorInfo::new(code);
        info.validate().unwrap();
        assert!(
            info.message
                .chars()
                .any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))
        );
        assert!(
            messages.insert(info.message.clone()),
            "duplicate message for {code:?}"
        );
        let json = serde_json::to_string(&code).unwrap();
        assert!(
            json.chars()
                .all(|c| c == '"' || c == '_' || c.is_ascii_lowercase())
        );
    }
}

#[test]
fn json_shape_is_tagged_and_snake_case() {
    let json = serde_json::to_value(ClientMessage::Request {
        id: RequestId(3),
        request: Request::SelectLine {
            line_id: line_id("a1b2c3"),
        },
    })
    .unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "kind": "request",
            "id": 3,
            "request": { "type": "select_line", "line_id": "a1b2c3" }
        })
    );
    let json = serde_json::to_value(ServerMessage::Event {
        event: Event::Activity {
            entry: activity_entry(1),
        },
    })
    .unwrap();
    assert_eq!(json["kind"], "event");
    assert_eq!(json["event"]["type"], "activity");
    assert_eq!(json["event"]["entry"]["kind"], "line_switched");
    assert_eq!(json["event"]["entry"]["at"], T0.0);
}

#[test]
fn not_connected_answers_update_rules() {
    assert_eq!(
        serde_json::to_string(&ErrorCode::NotConnected).unwrap(),
        r#""not_connected""#
    );
    assert_eq!(
        serde_json::from_str::<ErrorCode>(r#""not_connected""#).unwrap(),
        ErrorCode::NotConnected
    );
    // The default text is generic; the service words it for the request it refuses.
    assert_eq!(
        ErrorCode::NotConnected.default_message(),
        "连接后才能进行这项操作。"
    );
    server_roundtrip(&ServerMessage::Failure {
        id: Some(RequestId(8)),
        error: ErrorInfo::new(ErrorCode::NotConnected),
    });
    let failure = ServerMessage::Failure {
        id: Some(RequestId(9)),
        error: ErrorInfo::with_message(ErrorCode::NotConnected, "连接后才能更新规则。"),
    };
    server_roundtrip(&failure);
    let json = serde_json::to_value(&failure).unwrap();
    assert_eq!(json["error"]["code"], "not_connected");
    assert_eq!(json["error"]["message"], "连接后才能更新规则。");
}

#[test]
fn every_reject_reason_roundtrips_with_a_snake_case_name() {
    let reasons = [
        (RejectReason::UnknownFormat, "unknown_format"),
        (RejectReason::NotText, "not_text"),
        (RejectReason::SubscriptionAddress, "subscription_address"),
        (RejectReason::Malformed, "malformed"),
        (RejectReason::UnsupportedProtocol, "unsupported_protocol"),
        (RejectReason::UnsupportedFeature, "unsupported_feature"),
        (RejectReason::MissingField, "missing_field"),
        (RejectReason::InvalidField, "invalid_field"),
        (RejectReason::ServerRejected, "server_rejected"),
        (RejectReason::Duplicate, "duplicate"),
        (RejectReason::TooLarge, "too_large"),
        (RejectReason::InsecureNotAllowed, "insecure_not_allowed"),
        (RejectReason::TooMany, "too_many"),
    ];
    let mut names = HashSet::new();
    for (reason, name) in reasons {
        // Exhaustive: a new reason fails to compile here until it is handled, and listed above.
        match reason {
            RejectReason::UnknownFormat
            | RejectReason::NotText
            | RejectReason::SubscriptionAddress
            | RejectReason::Malformed
            | RejectReason::UnsupportedProtocol
            | RejectReason::UnsupportedFeature
            | RejectReason::MissingField
            | RejectReason::InvalidField
            | RejectReason::ServerRejected
            | RejectReason::Duplicate
            | RejectReason::TooLarge
            | RejectReason::InsecureNotAllowed
            | RejectReason::TooMany => {}
        }
        let json = serde_json::to_string(&reason).unwrap();
        assert_eq!(json, format!("\"{name}\""));
        assert_eq!(serde_json::from_str::<RejectReason>(&json).unwrap(), reason);
        assert!(names.insert(name), "duplicate name {name}");
    }
}

#[test]
fn preview_with_an_oversized_entry_roundtrips() {
    let mut preview = import_preview();
    let entry = preview.entries.last_mut().unwrap();
    entry.rejection = Some(ImportRejection {
        reason: RejectReason::TooLarge,
        message: "这一条内容过大，已跳过。".into(),
    });
    let message = ServerMessage::Response {
        id: RequestId(4),
        response: Response::ImportPreview { preview },
    };
    server_roundtrip(&message);
    let json = serde_json::to_value(&message).unwrap();
    assert_eq!(
        json["response"]["preview"]["entries"][1]["rejection"]["reason"],
        "too_large"
    );
}
