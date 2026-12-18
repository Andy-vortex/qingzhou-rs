//! Connecting and disconnecting as the interface sees it: the stages in order, every reason a
//! connection can fail, and quitting.

use std::sync::atomic::Ordering;

use qingzhou_app_lib::service::quit::{QUIT_TIMEOUT, QuitOutcome, prepare_quit};
use qz_proto::{ErrorCode, Event, FailureReason, Level, Request, Response, Stage, Verdict};

use crate::common::{Harness, World, unsafe_install};
use crate::support::*;

fn checked(s: &qz_proto::StatusSnapshot) -> bool {
    s.stage == Stage::Connected
        && s.verification
            .as_ref()
            .is_some_and(|v| v.overall <= Verdict::Info)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connecting_reports_each_stage_in_order_then_disconnects() {
    let h = Harness::start().await;
    let shell = Shell::ready(shell_config(&h.pipe)).await;
    let line = shell.import_and_select(&trojan_link()).await;
    shell
        .wait_status_event("selection pushed", |s| s.selected_line.is_some())
        .await;
    shell.rec.clear();

    assert_eq!(shell.ok(Request::Connect).await, Response::Ack);
    let connected = shell
        .wait_status_event("connected and checked", checked)
        .await;
    assert_eq!(connected.active_line.as_ref(), Some(&line));
    assert!(connected.connected_since.is_some());
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 1);
    assert_eq!(shell.rec.stages(), vec![Stage::Starting, Stage::Connected]);
    // The pushed state and the snapshot agree.
    let status = shell.status().await;
    assert_eq!(status.stage, Stage::Connected);
    assert_eq!(status.active_line.as_ref(), Some(&line));
    // Snapshots arrive in the order they were taken.
    let times: Vec<i64> = shell
        .rec
        .statuses()
        .iter()
        .map(|s| s.updated_at.0)
        .collect();
    assert!(times.windows(2).all(|w| w[0] <= w[1]), "{times:?}");

    shell.rec.clear();
    assert_eq!(shell.ok(Request::Disconnect).await, Response::Ack);
    shell
        .wait_status_event("idle again", |s| s.stage == Stage::Idle)
        .await;
    assert_eq!(shell.rec.stages(), vec![Stage::Stopping, Stage::Idle]);
    let status = shell.status().await;
    assert_eq!(status.stage, Stage::Idle);
    assert!(status.active_line.is_none());
    assert!(
        h.world
            .current_core()
            .is_some_and(|core| core.exit.borrow().is_some())
    );
    drop(shell);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connecting_without_a_line_fails_with_no_line() {
    let h = Harness::start().await;
    let shell = Shell::ready(shell_config(&h.pipe)).await;
    shell.rec.clear();
    // The attempt is accepted and fails in the session, as the protocol describes for
    // `connect` ("ack once the attempt has started").
    assert_eq!(shell.ok(Request::Connect).await, Response::Ack);
    let failed = shell
        .wait_status_event("failed", |s| s.stage == Stage::Failed)
        .await;
    assert_eq!(failed.failure, Some(FailureReason::NoLine));
    assert!(failed.failure_detail.is_some());
    assert_eq!(shell.status().await.failure, Some(FailureReason::NoLine));
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 0);
    drop(shell);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_core_or_vpn_refuses_the_connection() {
    let h = Harness::start().await;
    let shell = Shell::ready(shell_config(&h.pipe)).await;
    shell.import_and_select(&trojan_link()).await;

    h.world.foreign.store(true, Ordering::SeqCst);
    let error = shell.refused(Request::Connect).await;
    assert_eq!(error.code, ErrorCode::ForeignCore);
    let pushed = shell
        .wait_status_event("foreign core", |s| {
            s.failure == Some(FailureReason::ForeignCore)
        })
        .await;
    assert_eq!(pushed.stage, Stage::Failed);
    shell
        .wait_status_event("foreign flag", |s| s.foreign_core)
        .await;

    h.world.foreign.store(false, Ordering::SeqCst);
    *h.world.vpn.lock().unwrap() = Some("Example VPN Adapter".to_owned());
    let error = shell.refused(Request::Connect).await;
    assert_eq!(error.code, ErrorCode::OtherVpnActive);
    let pushed = shell
        .wait_status_event("other vpn", |s| s.failure == Some(FailureReason::OtherVpn))
        .await;
    assert!(
        pushed
            .failure_detail
            .as_deref()
            .is_some_and(|d| d.contains("Example VPN Adapter")),
        "{pushed:?}"
    );
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 0);

    // Once the obstacle is gone the same interface connects.
    *h.world.vpn.lock().unwrap() = None;
    assert_eq!(shell.ok(Request::Connect).await, Response::Ack);
    shell
        .wait_status_event("connected", |s| s.stage == Stage::Connected)
        .await;
    drop(shell);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rejected_configuration_and_a_failed_core_start_reach_the_shell() {
    let h = Harness::start().await;
    let shell = Shell::ready(shell_config(&h.pipe)).await;
    shell.import_and_select(&trojan_link()).await;

    h.world.check_fails.store(true, Ordering::SeqCst);
    assert_eq!(shell.ok(Request::Connect).await, Response::Ack);
    let failed = shell
        .wait_status_event("config rejected", |s| {
            s.failure == Some(FailureReason::ConfigRejected)
        })
        .await;
    assert_eq!(failed.stage, Stage::Failed);
    assert!(failed.failure_detail.is_some());
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 0);

    h.world.check_fails.store(false, Ordering::SeqCst);
    h.world.start_fails.store(true, Ordering::SeqCst);
    shell.rec.clear();
    assert_eq!(shell.ok(Request::Connect).await, Response::Ack);
    let failed = shell
        .wait_status_event("core failed", |s| {
            s.stage == Stage::Failed && s.failure == Some(FailureReason::CoreFailed)
        })
        .await;
    assert!(failed.restart.is_none());
    assert_eq!(shell.rec.stages().first(), Some(&Stage::Starting));
    assert_eq!(shell.rec.stages().last(), Some(&Stage::Failed));
    assert_eq!(
        shell.status().await.failure,
        Some(FailureReason::CoreFailed)
    );
    drop(shell);
    h.stop().await;
}

fn install_alert(e: &Event) -> bool {
    matches!(e, Event::Alert { alert }
        if alert.code == "INSTALL_DIR_UNSAFE" && alert.level == Level::Danger)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsafe_installation_is_reported_and_its_alert_goes_to_the_first_shell() {
    let world = World::new();
    *world.install.lock().unwrap() = Some(unsafe_install());
    let h = Harness::start_in(world, |_| {}).await;

    // The first interface that connects gets the alert that was raised at start-up.
    let first = Shell::ready(shell_config(&h.pipe)).await;
    assert!(
        wait_until(PATIENCE, || first.rec.events().iter().any(install_alert)).await,
        "the first interface got no installation alert"
    );
    // It is handed over once: an interface connecting afterwards does not get it again.
    let second = Shell::ready(shell_config(&h.pipe)).await;
    assert!(
        wait_until(PATIENCE, || second.rec.last_status().is_some()).await,
        "the second interface got no initial status"
    );
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!second.rec.events().iter().any(install_alert));
    assert_eq!(first.rec.synced()[0].status.stage, Stage::Idle);

    first.import_and_select(&trojan_link()).await;
    let error = first.refused(Request::Connect).await;
    assert_eq!(error.code, ErrorCode::CoreStartFailed);
    assert!(error.message.contains("安装位置不安全"), "{error:?}");
    let failed = first
        .wait_status_event("failed", |s| s.stage == Stage::Failed)
        .await;
    assert_eq!(failed.failure, Some(FailureReason::CoreFailed));
    assert!(
        failed
            .failure_detail
            .as_deref()
            .is_some_and(|d| d.contains("安装位置不安全")),
        "{failed:?}"
    );
    // The refused attempt raises the alert again, for every interface that is connected.
    assert!(wait_until(PATIENCE, || second.rec.events().iter().any(install_alert)).await);
    assert!(wait_until(PATIENCE, || first.rec.alerts("INSTALL_DIR_UNSAFE") >= 2).await);
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 0);
    assert_eq!(h.world.check_calls.load(Ordering::SeqCst), 0);
    drop(first);
    drop(second);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prepare_quit_disconnects_before_it_is_acknowledged() {
    let h = Harness::start().await;
    let shell = Shell::ready(shell_config(&h.pipe)).await;
    shell.import_and_select(&trojan_link()).await;
    shell.ok(Request::Connect).await;
    shell.wait_status_event("connected", checked).await;
    assert!(h.data().join("connected.flag").exists());
    shell.rec.clear();

    assert_eq!(
        prepare_quit(&shell.link, QUIT_TIMEOUT).await,
        QuitOutcome::Acknowledged
    );
    // By the time of the answer the core has stopped and the service is idle.
    assert!(
        h.world
            .current_core()
            .is_some_and(|core| core.exit.borrow().is_some())
    );
    assert!(!h.data().join("connected.flag").exists());
    assert_eq!(shell.status().await.stage, Stage::Idle);
    shell
        .wait_status_event("idle", |s| s.stage == Stage::Idle)
        .await;
    assert_eq!(shell.rec.stages(), vec![Stage::Stopping, Stage::Idle]);

    // The shell then closes its link; the service stays up, idle, for the next interface.
    shell.link.stop();
    assert!(wait_until(PATIENCE, || h.svc.as_ref().unwrap().client_count() == 0).await);
    let next = Shell::ready(shell_config(&h.pipe)).await;
    assert_eq!(next.rec.synced()[0].status.stage, Stage::Idle);
    drop(shell);
    drop(next);
    h.stop().await;
}
