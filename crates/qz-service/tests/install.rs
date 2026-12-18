//! The installation directory check: with an unsafe installation nothing from it ever runs,
//! connecting fails with `core_failed`, the interface still connects and is told why.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::atomic::Ordering;

use common::*;
use qz_proto::{ActivityKind, ErrorCode, Event, FailureReason, Level, Request, Stage};
use qz_service::deps::InstallVerdict;

fn install_alert(e: &Event) -> bool {
    matches!(e, Event::Alert { alert }
        if alert.code == "INSTALL_DIR_UNSAFE" && alert.level == Level::Danger)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsafe_installation_never_starts_the_core() {
    let world = World::new();
    *world.install.lock().unwrap() = Some(unsafe_install());
    let h = Harness::start_in(world, |_| {}).await;
    // The interface connects, reads the status and gets the alert.
    let mut c = h.client().await;
    c.wait_event("install alert", install_alert).await;
    assert_eq!(c.status().await.stage, Stage::Idle);
    wait_activity_text(
        &mut c,
        ActivityKind::AppStarted,
        r"install\core\sing-box.exe",
    )
    .await;
    // Not even `sing-box version` ran.
    assert_eq!(h.world.versions.load(Ordering::SeqCst), 0);

    let r = c.import_text(&link_one()).await;
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    let e = c.request(Request::Connect).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::CoreStartFailed);
    assert!(e.message.contains("安装位置不安全"));
    let s = c.wait_status("failed", |s| s.stage == Stage::Failed).await;
    assert_eq!(s.failure, Some(FailureReason::CoreFailed));
    let detail = s.failure_detail.unwrap();
    assert!(
        detail.contains("安装位置不安全") && detail.contains("默认目录"),
        "{detail}"
    );

    let e = c.request(Request::ReconnectNow).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::CoreStartFailed);
    c.wait_status("failed", |s| s.stage == Stage::Failed).await;
    // Nothing from the installation ran: no check, no start.
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 0);
    assert_eq!(h.world.check_calls.load(Ordering::SeqCst), 0);
    assert!(!h.data().join("connected.flag").exists());
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_check_runs_again_before_every_start() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let r = c.import_text(&link_one()).await;
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    // Safe at start-up, unsafe by the time of connecting.
    *h.world.install.lock().unwrap() = Some(unsafe_install());
    let e = c.request(Request::Connect).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::CoreStartFailed);
    c.wait_event("install alert", install_alert).await;
    let s = c.wait_status("failed", |s| s.stage == Stage::Failed).await;
    assert_eq!(s.failure, Some(FailureReason::CoreFailed));
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 0);

    // Once safe again, everything works as before.
    *h.world.install.lock().unwrap() = None;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 1);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_recovery_is_blocked_by_an_unsafe_installation() {
    let mut h = Harness::start().await;
    let mut c = h.client().await;
    c.connect_two().await;
    drop(c);
    *h.world.install.lock().unwrap() = Some(unsafe_install());
    let starts = h.world.starts.load(Ordering::SeqCst);
    h.crash_and_restart().await;
    let mut c = h.client().await;
    c.wait_event("install alert", install_alert).await;
    let s = c.wait_status("failed", |s| s.stage == Stage::Failed).await;
    assert_eq!(s.failure, Some(FailureReason::CoreFailed));
    assert_eq!(h.world.starts.load(Ordering::SeqCst), starts);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn console_mode_records_that_the_check_was_skipped() {
    let world = World::new();
    *world.install.lock().unwrap() = Some(InstallVerdict::Skipped(
        "未核对安装目录（控制台方式）".to_owned(),
    ));
    let h = Harness::start_in(world, |_| {}).await;
    let mut c = h.client().await;
    wait_activity_text(&mut c, ActivityKind::AppStarted, "未核对安装目录").await;
    c.connect_two().await;
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_alert_is_handed_over_only_with_a_first_request() {
    let world = World::new();
    *world.install.lock().unwrap() = Some(unsafe_install());
    let h = Harness::start_in(world, |_| {}).await;
    // Shown, but this interface leaves without a request: the alert stays.
    let mut first = h.client().await;
    first.wait_event("install alert", install_alert).await;
    drop(first);
    let mut second = h.client().await;
    second
        .wait_event("install alert again", install_alert)
        .await;
    assert!(matches!(
        second.ok(Request::Ping).await,
        qz_proto::Response::Pong
    ));
    // Handed over now: the next interface does not get it.
    let mut third = h.client().await;
    assert!(matches!(
        third.ok(Request::Ping).await,
        qz_proto::Response::Pong
    ));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(matches!(
        third.ok(Request::Ping).await,
        qz_proto::Response::Pong
    ));
    assert!(!third.events.iter().any(install_alert));
    h.stop().await;
}
