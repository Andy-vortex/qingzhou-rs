//! What the interface of a second Windows account sees while another account manages Qingzhou:
//! the connection stage only, and a clear refusal for everything else.

use qingzhou_app_lib::link::LinkState;
use qingzhou_app_lib::service::RequestError;
use qingzhou_app_lib::service::quit::quit_notifies_service;
use qingzhou_app_lib::service::session::open;
use qz_proto::{AccessLevel, ErrorCode, Health, Request, Response, Stage};

use crate::common::{Harness, OTHER_ACCOUNT};
use crate::support::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_interface_sees_the_stage_and_a_clear_refusal() {
    let h = Harness::start().await;
    // This account manages Qingzhou and is connected.
    let mut manager = h.client().await;
    let r = manager.import_text(&trojan_link()).await;
    manager
        .ok(Request::SelectLine {
            line_id: r.added[0].clone(),
        })
        .await;
    manager.ok(Request::Connect).await;
    manager
        .wait_status("connected", |s| s.stage == Stage::Connected)
        .await;

    // The interface's own session, opened by another account.
    h.world
        .identities
        .lock()
        .unwrap()
        .push_back((OTHER_ACCOUNT.to_owned(), false));
    let (session, _events) = open(&shell_config(&h.pipe)).await.unwrap();

    let Ok(Response::Status { snapshot }) = session.request(Request::GetStatus, PATIENCE).await
    else {
        panic!("no status")
    };
    assert_eq!(snapshot.stage, Stage::Connected);
    assert_eq!(snapshot.health, Health::Gray);
    assert!(snapshot.selected_line.is_none() && snapshot.active_line.is_none());
    assert!(snapshot.verification.is_none() && snapshot.notices.is_empty());

    let Ok(Response::Access { access }) = session.request(Request::GetAccess, PATIENCE).await
    else {
        panic!("no access")
    };
    assert_eq!(access.level, AccessLevel::Guest);
    assert!(access.managed && !access.shared_control);

    for request in [
        Request::ListLines,
        Request::Disconnect,
        Request::GetPreferences,
    ] {
        match session.request(request.clone(), PATIENCE).await {
            Err(RequestError::Service { error }) => {
                assert_eq!(error.code, ErrorCode::NotAuthorized, "{request:?}");
                assert_eq!(error.message, "这台电脑上的轻舟由另一个 Windows 账户管理。");
            }
            other => panic!("{request:?}: {other:?}"),
        }
    }
    // The guest's disconnect did nothing.
    assert_eq!(manager.status().await.stage, Stage::Connected);
    drop(session);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_shell_syncs_the_status_only_and_quits_without_disconnecting() {
    let h = Harness::start().await;
    // This account manages Qingzhou and is connected.
    let mut manager = h.client().await;
    let r = manager.import_text(&trojan_link()).await;
    manager
        .ok(Request::SelectLine {
            line_id: r.added[0].clone(),
        })
        .await;
    manager.ok(Request::Connect).await;
    manager
        .wait_status("connected", |s| s.stage == Stage::Connected)
        .await;

    // The interface of another account: the real supervisor, as the shell runs it.
    h.world
        .identities
        .lock()
        .unwrap()
        .push_back((OTHER_ACCOUNT.to_owned(), false));
    let shell = Shell::start(shell_config(&h.pipe));
    assert!(
        wait_until(PATIENCE, || !shell.rec.guest_synced().is_empty()).await,
        "no guest sync; link states {:?}",
        shell.rec.states()
    );

    // The link is usable and says "guest" together with "ready".
    let view = shell.link.view();
    assert_eq!(view.state, LinkState::Ready);
    assert!(view.is_guest());
    assert_eq!(view.access.map(|a| a.level), Some(AccessLevel::Guest));
    assert!(
        shell.rec.seen.lock().unwrap().iter().all(
            |s| !matches!(s, Seen::Link(v) if v.state == LinkState::Ready && v.access.is_none())
        )
    );
    assert_eq!(shell.ok(Request::Ping).await, Response::Pong);

    // Only the status was synced: no full sync (lines, preferences) was attempted.
    assert_eq!(shell.rec.synced_count(), 0);
    assert_eq!(shell.rec.guest_synced()[0].stage, Stage::Connected);

    // Quitting as a guest sends nothing: the manager stays connected.
    assert!(!quit_notifies_service(&view));
    drop(shell);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(manager.status().await.stage, Stage::Connected);
    h.stop().await;
}
