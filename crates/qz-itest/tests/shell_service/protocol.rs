//! Frames over the length limit and message types one side does not know, in both directions.
//!
//! The protocol's rules: an oversized frame is fatal (the stream can no longer be trusted, the
//! connection is closed); an unknown event type is skipped by the interface; an unknown
//! request type is answered `unsupported_request` with the request's id; an unknown message
//! kind is answered `bad_message`. Neither side crashes and other connections carry on.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use qingzhou_app_lib::link::LinkState;
use qingzhou_app_lib::service::{RequestError, ShellErrorCode};
use qz_proto::{
    ClientMessage, ErrorCode, Hello, ImportSource, MAX_FRAME_LEN, PROTOCOL_VERSION, Request,
    Response, SecretText, ServerMessage,
};
use qz_winsvc::pipe::{ConnectionLimits, LengthPrefixed, PipeClientConfig, ServerPolicy, connect};

use crate::common::Harness;
use crate::relay::{RELAY_FRAME_LEN, Relay};
use crate::support::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_shell_refuses_to_send_a_request_over_the_limits() {
    let h = Harness::start().await;
    let shell = Shell::ready(shell_config(&h.pipe)).await;
    // An import text over its limit (and, escaped, well over a frame) is refused before
    // anything is sent.
    let huge = "a".repeat(MAX_FRAME_LEN + 1);
    assert_eq!(
        shell
            .request(Request::PreviewImport {
                source: ImportSource::Text {
                    text: SecretText::new(huge),
                },
            })
            .await,
        Err(RequestError::shell(ShellErrorCode::InvalidRequest))
    );
    assert_eq!(h.svc.as_ref().unwrap().preview_count(), 0);
    assert_eq!(shell.ok(Request::Ping).await, Response::Pong);
    assert_eq!(shell.rec.states(), vec![LinkState::Ready]);
    drop(shell);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_oversized_frame_to_the_service_closes_only_that_connection() {
    let h = Harness::start().await;
    let shell = Shell::ready(shell_config(&h.pipe)).await;

    // A peer that ignores the limit: its own transport allows larger frames.
    let mut rogue = connect(
        &PipeClientConfig {
            name: h.pipe.clone(),
            policy: ServerPolicy::owned_by(me()),
            connect_timeout: Duration::from_secs(5),
            limits: ConnectionLimits {
                max_frame_len: RELAY_FRAME_LEN,
                idle_timeout: Some(PATIENCE),
                io_timeout: Duration::from_secs(5),
            },
        },
        Arc::new(LengthPrefixed),
    )
    .await
    .unwrap();
    let hello = ClientMessage::Hello(Hello {
        protocol: PROTOCOL_VERSION,
        client_version: "0.0.0-itest".to_owned(),
    })
    .to_frame()
    .unwrap();
    rogue.send(&hello[4..]).await.unwrap();
    let welcome = rogue.recv().await.unwrap().unwrap();
    assert!(matches!(
        ServerMessage::from_json(std::str::from_utf8(&welcome).unwrap()),
        Ok(ServerMessage::Welcome(_))
    ));
    assert!(wait_until(PATIENCE, || h.svc.as_ref().unwrap().client_count() == 2).await);

    // The write itself may fail once the service hangs up mid-frame.
    let _ = rogue.send(&vec![b' '; MAX_FRAME_LEN + 1]).await;
    // Whatever arrives before the pipe closes is either an event pushed earlier or the
    // `bad_frame` failure; then the connection ends.
    let mut failures = Vec::new();
    loop {
        match tokio::time::timeout(PATIENCE, rogue.recv()).await {
            Ok(Ok(Some(frame))) => {
                match ServerMessage::from_json(std::str::from_utf8(&frame).unwrap()).unwrap() {
                    ServerMessage::Failure { id, error } => failures.push((id, error.code)),
                    ServerMessage::Event { .. } => {}
                    other => panic!("unexpected {other:?}"),
                }
            }
            Ok(Ok(None) | Err(_)) => break,
            Err(_) => panic!("the service kept the connection open"),
        }
    }
    assert!(
        failures.iter().all(|f| *f == (None, ErrorCode::BadFrame)),
        "{failures:?}"
    );
    assert!(wait_until(PATIENCE, || h.svc.as_ref().unwrap().client_count() == 1).await);

    // The interface's connection was not affected.
    assert_eq!(shell.ok(Request::Ping).await, Response::Pong);
    assert_eq!(shell.rec.states(), vec![LinkState::Ready]);
    drop(shell);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_oversized_frame_to_the_shell_drops_the_link_and_it_reconnects() {
    let h = Harness::start().await;
    let relay = Relay::start(&h.pipe);
    let shell = Shell::ready(shell_config(&relay.name)).await;
    let other = Shell::ready(shell_config(&h.pipe)).await;

    assert_eq!(relay.inject(vec![b' '; MAX_FRAME_LEN + 1]), 1);
    shell.wait_synced(2).await;
    shell.wait_state(LinkState::Ready).await;
    assert_eq!(
        shell.rec.states(),
        vec![LinkState::Ready, LinkState::Connecting, LinkState::Ready]
    );
    assert_eq!(relay.hellos(), 2);
    assert_eq!(shell.ok(Request::Ping).await, Response::Pong);
    // An interface connected directly saw nothing of it.
    assert_eq!(other.rec.states(), vec![LinkState::Ready]);
    assert_eq!(other.ok(Request::Ping).await, Response::Pong);
    drop(shell);
    drop(other);
    drop(relay);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_or_malformed_events_are_skipped_by_the_shell() {
    let h = Harness::start().await;
    let relay = Relay::start(&h.pipe);
    let shell = Shell::ready(shell_config(&relay.name)).await;
    assert!(wait_until(PATIENCE, || shell.rec.last_status().is_some()).await);
    let before = shell.rec.event_count();

    // An event type from a newer service, then a known type with a broken body, then a frame
    // that is not even JSON.
    for payload in [
        br#"{"kind":"event","event":{"type":"weather_report","sky":"clear"}}"#.to_vec(),
        br#"{"kind":"event","event":{"type":"status","snapshot":5}}"#.to_vec(),
        b"{not json".to_vec(),
        br#"{"kind":"broadcast","text":"x"}"#.to_vec(),
    ] {
        assert_eq!(relay.inject(payload), 1);
    }
    // A real event afterwards still arrives, and requests still work on the same link.
    shell.import_and_select(&trojan_link()).await;
    assert!(wait_until(PATIENCE, || !shell.rec.line_lists().is_empty()).await);
    assert_eq!(shell.ok(Request::Ping).await, Response::Pong);
    // The import made this account the manager; the changed access was published once more.
    shell.rec.assert_ready_then_managed();
    assert_eq!(relay.hellos(), 1);
    assert_eq!(shell.rec.synced_count(), 1);
    // The real events after the injected frames were handed on.
    assert!(shell.rec.event_count() > before);
    drop(shell);
    drop(relay);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_requests_and_message_kinds_are_answered_by_the_service() {
    let h = Harness::start().await;
    let shell = Shell::ready(shell_config(&h.pipe)).await;
    let mut c = h.client().await;

    // A request type from a newer interface: refused with its id.
    c.send_raw(br#"{"kind":"request","id":41,"request":{"type":"teleport","to":"moon"}}"#)
        .await;
    let (id, error) = c.next_failure().await;
    assert_eq!(id, Some(qz_proto::RequestId(41)));
    assert_eq!(error.code, ErrorCode::UnsupportedRequest);
    // A message kind the service does not know (an interface must never send events).
    c.send_raw(br#"{"kind":"event","event":{"type":"status"}}"#)
        .await;
    let (id, error) = c.next_failure().await;
    assert_eq!(id, None);
    assert_eq!(error.code, ErrorCode::BadMessage);
    // Not JSON at all.
    c.send_raw(b"\xff\xfe").await;
    let (id, error) = c.next_failure().await;
    assert_eq!(id, None);
    assert_eq!(error.code, ErrorCode::BadFrame);
    // The connection carries on, and so does every other.
    assert!(matches!(c.ok(Request::Ping).await, Response::Pong));
    assert_eq!(shell.ok(Request::Ping).await, Response::Pong);
    assert_eq!(h.svc.as_ref().unwrap().client_count(), 2);
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 0);
    drop(c);
    drop(shell);
    h.stop().await;
}
