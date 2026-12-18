//! Handshake, version negotiation, the status snapshot, the line list after an import, and
//! requests that need a connection.

use std::collections::BTreeSet;

use qingzhou_app_lib::link::{AttemptFailure, LinkState};
use qingzhou_app_lib::service::session::open;
use qingzhou_app_lib::service::{RequestError, ShellErrorCode};
use qz_proto::{ErrorCode, LineKind, Request, Response, Stage};

use crate::common::Harness;
use crate::relay::Relay;
use crate::support::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handshake_succeeds_and_reports_the_service_version() {
    let h = Harness::start().await;
    let (session, _events) = open(&shell_config(&h.pipe)).await.unwrap();
    assert_eq!(session.service_version(), qz_service::VERSION);
    assert_eq!(
        session.request(Request::Ping, PATIENCE).await,
        Ok(Response::Pong)
    );
    match session.request(Request::GetAppInfo, PATIENCE).await {
        Ok(Response::AppInfo { info }) => {
            assert_eq!(info.service_version, qz_service::VERSION);
            assert_eq!(info.sing_box_version.as_deref(), Some("1.14.2"));
        }
        other => panic!("{other:?}"),
    }

    // The supervisor reports the same version in its link view.
    let shell = Shell::ready(shell_config(&h.pipe)).await;
    let view = shell.link.view();
    assert_eq!(view.state, LinkState::Ready);
    assert_eq!(view.service_version.as_deref(), Some(qz_service::VERSION));
    assert_eq!(shell.rec.states(), vec![LinkState::Ready]);
    drop(shell);
    drop(session);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_protocol_version_is_reported_as_incompatible() {
    let h = Harness::start().await;
    let relay = Relay::start(&h.pipe);

    // The service welcomes the interface with a major version the interface does not speak.
    relay
        .ctl
        .future_welcome
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        open(&shell_config(&relay.name)).await.err(),
        Some(AttemptFailure::Incompatible {
            service_version: Some(qz_service::VERSION.to_owned())
        })
    );
    // The supervisor shows "incompatible" with the service's version and refuses requests
    // with the matching shell code instead of "unavailable".
    let shell = Shell::start(shell_config(&relay.name));
    shell.wait_state(LinkState::Incompatible).await;
    assert_eq!(
        shell.link.view().service_version.as_deref(),
        Some(qz_service::VERSION)
    );
    assert_eq!(
        shell.request(Request::GetStatus).await,
        Err(RequestError::shell(ShellErrorCode::IncompatibleService))
    );
    assert_eq!(shell.rec.synced_count(), 0);
    drop(shell);

    // The other direction: the real service refuses a hello from a newer interface with
    // `rejected`, which the interface reports the same way.
    relay
        .ctl
        .future_welcome
        .store(false, std::sync::atomic::Ordering::SeqCst);
    relay
        .ctl
        .future_hello
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        open(&shell_config(&relay.name)).await.err(),
        Some(AttemptFailure::Incompatible {
            service_version: Some(qz_service::VERSION.to_owned())
        })
    );
    // The service kept no client from either attempt.
    assert!(wait_until(PATIENCE, || h.svc.as_ref().unwrap().client_count() == 0).await);
    drop(relay);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn minor_versions_are_negotiated_down_and_overreach_is_refused() {
    use std::sync::atomic::Ordering;
    let h = Harness::start().await;
    let relay = Relay::start(&h.pipe);

    // A newer interface (same major, higher minor): the real service negotiates down to its
    // own minor and the interface accepts that.
    relay.ctl.newer_minor_hello.store(true, Ordering::SeqCst);
    let shell = Shell::ready(shell_config(&relay.name)).await;
    assert_eq!(shell.link.view().state, LinkState::Ready);
    assert_eq!(shell.ok(Request::Ping).await, Response::Pong);
    drop(shell);

    // A welcome naming a minor version above the one offered breaks the handshake rules: the
    // interface refuses it as incompatible.
    relay.ctl.newer_minor_hello.store(false, Ordering::SeqCst);
    relay.ctl.newer_minor_welcome.store(true, Ordering::SeqCst);
    assert_eq!(
        open(&shell_config(&relay.name)).await.err(),
        Some(AttemptFailure::Incompatible {
            service_version: Some(qz_service::VERSION.to_owned())
        })
    );
    drop(relay);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_snapshot_and_imported_lines_agree() {
    let h = Harness::start().await;
    let shell = Shell::ready(shell_config(&h.pipe)).await;
    let first = shell.rec.synced()[0].clone();
    assert_eq!(first.status.stage, Stage::Idle);
    assert!(first.status.selected_line.is_none());
    assert!(first.lines.lines.is_empty());
    assert_eq!(shell.status().await.stage, Stage::Idle);

    let text = format!(
        "{}\n{}\n{}",
        trojan_link(),
        shadowsocks_link(),
        vless_link()
    );
    let result = shell.import(&text).await;
    assert_eq!(result.added.len(), 3, "{result:?}");
    assert!(result.failed.is_empty());

    let list = shell.lines().await;
    let kinds: BTreeSet<String> = list.lines.iter().map(|l| format!("{:?}", l.kind)).collect();
    let expected: BTreeSet<String> = [LineKind::Trojan, LineKind::Shadowsocks, LineKind::Vless]
        .iter()
        .map(|k| format!("{k:?}"))
        .collect();
    assert_eq!(kinds, expected);
    let ids: BTreeSet<_> = list.lines.iter().map(|l| l.id.clone()).collect();
    assert_eq!(ids, result.added.iter().cloned().collect());
    assert!(list.lines.iter().all(|l| l.usable && l.has_secret));
    // No secret travelled back to the interface.
    let shown = format!("{list:?}");
    assert!(!shown.contains(crate::common::PASSWORD_ONE));
    assert!(!shown.contains("fake-password-ss"));

    // The pushed line list is the same as the answer.
    assert!(
        wait_until(PATIENCE, || shell
            .rec
            .line_lists()
            .last()
            .is_some_and(|l| l.revision == list.revision))
        .await
    );
    assert_eq!(shell.rec.line_lists().last(), Some(&list));

    // Selecting a line shows up in the snapshot, the pushed status and the list.
    let chosen = result.added[1].clone();
    shell
        .ok(Request::SelectLine {
            line_id: chosen.clone(),
        })
        .await;
    let status = shell.status().await;
    assert_eq!(status.selected_line.as_ref(), Some(&chosen));
    assert_eq!(status.stage, Stage::Idle);
    shell
        .wait_status_event("selection pushed", |s| {
            s.selected_line.as_ref() == Some(&chosen)
        })
        .await;
    let list = shell.lines().await;
    assert_eq!(list.selected.as_ref(), Some(&chosen));

    // A fresh sync (as after a reconnect or a manual retry) reads the same state.
    shell.link.retry_now();
    shell.wait_synced(2).await;
    let synced = shell.rec.synced().pop().unwrap();
    assert_eq!(synced.lines, list);
    assert_eq!(synced.status.selected_line.as_ref(), Some(&chosen));
    assert_eq!(synced.status.stage, Stage::Idle);
    drop(shell);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operations_that_need_a_connection_are_refused_while_idle() {
    let h = Harness::start().await;
    let shell = Shell::ready(shell_config(&h.pipe)).await;
    shell.import_and_select(&trojan_link()).await;

    let error = shell.refused(Request::UpdateRules).await;
    assert_eq!(error.code, ErrorCode::NotConnected);
    assert_eq!(error.message, "连接后才能更新国内网站名单。");
    // The refusal changed nothing.
    let status = shell.status().await;
    assert_eq!(status.stage, Stage::Idle);
    assert_eq!(h.world.starts.load(std::sync::atomic::Ordering::SeqCst), 0);
    // The link is still usable.
    assert_eq!(shell.ok(Request::Ping).await, Response::Pong);
    drop(shell);
    h.stop().await;
}
