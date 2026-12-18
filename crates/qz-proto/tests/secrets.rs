//! Subscription URLs (https only, no user information) and the secret wrapper.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use qz_proto::limits::MAX_URL_CHARS;
use qz_proto::*;

fn url_problem(url: &str) -> Option<Problem> {
    ImportSource::Subscription {
        url: SecretText::new(url),
        name: None,
    }
    .validate()
    .err()
    .map(|e| {
        assert_eq!(e.path, "url");
        assert!(!e.to_string().contains("fake-token"), "{e}");
        e.problem
    })
}

#[test]
fn https_urls_are_accepted() {
    for good in [
        "https://sub.example.com/x?token=fake-token",
        "HTTPS://sub.example.com/api/v1/client/subscribe?token=fake-token",
        "https://sub.example.com:8443/fake-token",
        "https://[2001:db8::1]:8443/sub",
        "https://203.0.113.5/sub#name",
        "https://sub.example.com",
    ] {
        assert_eq!(url_problem(good), None, "{good}");
    }
}

#[test]
fn http_is_refused_as_insecure() {
    for bad in [
        "http://sub.example.com/x?token=fake-token",
        "HTTP://sub.example.com/",
        "Http://sub.example.com/",
    ] {
        assert_eq!(url_problem(bad), Some(Problem::InsecureUrl), "{bad}");
    }
}

#[test]
fn user_information_is_refused() {
    for bad in [
        "https://user:fake-token@sub.example.com/sub",
        "https://fake-token@sub.example.com/",
        "https://@sub.example.com/",
        "https://sub.example.com@203.0.113.5/",
    ] {
        assert_eq!(url_problem(bad), Some(Problem::UrlCredentials), "{bad}");
    }
    // An @ in the path or the query is not user information.
    assert_eq!(url_problem("https://sub.example.com/a@b?c=d@e"), None);
}

#[test]
fn other_schemes_and_malformed_urls_are_refused() {
    for bad in [
        "ftp://sub.example.com/sub",
        "file:///C:/secret",
        "javascript:alert(1)",
        "data:text/plain,ss://x",
        "ws://sub.example.com/",
        "sub.example.com/sub",
        "//sub.example.com/sub",
        "https://",
        "https:///path",
        "https:/sub.example.com",
        "https://sub.example.com/a b",
        " https://sub.example.com/",
        "https://sub.example.com\\@203.0.113.5/",
        "https://sub.exa%6dple.com/",
        "https://sub.example.com\u{3000}/",
        "",
    ] {
        assert_eq!(url_problem(bad), Some(Problem::UnsupportedUrl), "{bad:?}");
    }
}

#[test]
fn control_characters_and_length_are_refused() {
    for bad in [
        "https://sub.example.com/\nx",
        "https://sub.example.com/\u{0}",
        "https://sub.example.com/\u{7f}",
        "https://sub.example.com/\u{202e}",
        "https://sub.example.com/\t",
    ] {
        assert!(
            matches!(url_problem(bad), Some(Problem::ForbiddenChar(_))),
            "{bad:?}"
        );
    }
    let longest = format!("https://sub.example.com/{}", "a".repeat(MAX_URL_CHARS - 24));
    assert_eq!(longest.chars().count(), MAX_URL_CHARS);
    assert_eq!(url_problem(&longest), None);
    assert!(matches!(
        url_problem(&format!("{longest}a")),
        Some(Problem::TooLong { .. })
    ));
}

#[test]
fn unsafe_urls_map_to_a_clear_error_for_the_user() {
    let payload = r#"{"kind":"request","id":3,"request":{"type":"preview_import",
        "source":{"type":"subscription","url":"http://sub.example.com/?token=fake-token","name":null}}}"#;
    let err = ClientMessage::from_json(payload).unwrap_err();
    assert_eq!(err.request_id, Some(RequestId(3)));
    let info = err.to_error_info();
    assert_eq!(info.code, ErrorCode::UnsafeUrl);
    assert!(info.message.contains("https://"), "{}", info.message);
    assert!(info.message.contains("明文"), "{}", info.message);
    assert!(!format!("{info:?}").contains("fake-token"));
    info.validate().unwrap();

    let creds = ImportSource::Subscription {
        url: SecretText::new("https://user:fake-token@sub.example.com/"),
        name: None,
    }
    .validate()
    .unwrap_err()
    .to_error_info();
    assert_eq!(creds.code, ErrorCode::UnsafeUrl);
    assert!(creds.message.contains("用户名"), "{}", creds.message);

    let other = ImportSource::Subscription {
        url: SecretText::new("ftp://sub.example.com/"),
        name: None,
    }
    .validate()
    .unwrap_err()
    .to_error_info();
    assert_eq!(other.code, ErrorCode::InvalidArgument);
    assert!(other.message.contains("https://"));
}

#[test]
fn secret_text_wrapping_and_unwrapping() {
    let secret = SecretText::new("fake-password-123");
    let copy = secret.clone();
    assert_eq!(copy, secret);
    drop(secret);
    // The clone owns its own allocation and is unaffected by wiping the original.
    assert_eq!(copy.expose(), "fake-password-123");
    let exposed: Zeroizing<String> = copy.into_exposed();
    assert_eq!(exposed.as_str(), "fake-password-123");
}

#[test]
fn frames_and_payloads_are_handed_out_wrapped() {
    let message = ClientMessage::Request {
        id: RequestId(1),
        request: Request::PreviewImport {
            source: common::import_source(),
        },
    };
    let frame: Zeroizing<Vec<u8>> = message.to_frame().unwrap();
    let mut buffer = FrameBuffer::new();
    buffer.push(&frame).unwrap();
    let payload: Zeroizing<String> = buffer.next_payload().unwrap().unwrap();
    assert_eq!(ClientMessage::from_json(&payload).unwrap(), message);
}
