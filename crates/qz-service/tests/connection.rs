//! Connection life cycle through the pipe: handshake, connect, check, alerts, failures, restarts,
//! switching, line retry, disconnecting and quitting.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::*;
use qz_proto::{
    ActivityKind, ClientMessage, ErrorCode, Event, FailureReason, FindingCode, Health, Level,
    Request, RequestId, Response, ServerMessage, Stage, SwitchMode,
};

async fn activity(c: &mut Client, kind: ActivityKind) -> usize {
    match c
        .ok(Request::ListActivity {
            before: None,
            limit: 200,
            kinds: vec![kind],
        })
        .await
    {
        Response::Activity { page } => page.entries.len(),
        other => panic!("{other:?}"),
    }
}

async fn wait_activity(c: &mut Client, kind: ActivityKind) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    while activity(c, kind).await == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "no {kind:?} activity"
        );
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handshake_and_version_mismatch() {
    let h = Harness::start().await;
    // A newer major version is refused.
    let mut c = h.raw_client().await;
    match c.hello(qz_proto::PROTOCOL_VERSION.major + 1).await {
        ServerMessage::Rejected(r) => assert_eq!(r.error.code, ErrorCode::VersionMismatch),
        other => panic!("{other:?}"),
    }
    // A request before the hello is refused.
    let mut c = h.raw_client().await;
    c.send(&ClientMessage::Request {
        id: RequestId(5),
        request: Request::Ping,
    })
    .await;
    match c.recv().await.unwrap() {
        ServerMessage::Failure { id, error } => {
            assert_eq!(id, Some(RequestId(5)));
            assert_eq!(error.code, ErrorCode::HandshakeRequired);
        }
        other => panic!("{other:?}"),
    }
    // The matching version is welcomed and reports the core version.
    let mut c = h.raw_client().await;
    match c.hello(qz_proto::PROTOCOL_VERSION.major).await {
        ServerMessage::Welcome(w) => {
            assert_eq!(w.sing_box_version.as_deref(), Some("1.14.2"));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(c.ok(Request::Ping).await, Response::Pong));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connects_and_the_exit_check_passes() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let (a, _) = c.connect_two().await;
    let s = c.status().await;
    assert_eq!(s.health, Health::Green);
    assert_eq!(s.active_line.as_ref(), Some(&a));
    assert_eq!(s.loaded_switch_mode, Some(SwitchMode::Seamless));
    let v = s.verification.unwrap();
    assert!(
        v.has(FindingCode::ExitLearned) || v.has(FindingCode::ExitOk),
        "{v:?}"
    );
    assert_eq!(v.exit_ip.as_deref(), Some(EXIT_IP));
    assert_eq!(v.real_ip_masked.as_deref(), Some("198.51.x.x"));
    wait_activity(&mut c, ActivityKind::Connected).await;
    wait_activity(&mut c, ActivityKind::CheckPassed).await;
    // The controller secret was random and long enough.
    let secrets = h.world.controller_secrets.lock().unwrap().clone();
    assert!(!secrets.is_empty() && secrets.iter().all(|s| s.len() >= 32));
    // Losing the interface does not touch the connection.
    drop(c);
    let mut c = h.client().await;
    assert_eq!(c.status().await.stage, Stage::Connected);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leaked_real_address_raises_a_danger_alert() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let r = c
        .import_text(&format!("{}\n{}", link_one(), link_two()))
        .await;
    *h.world.exit_ip.lock().unwrap() = REAL_IP.to_owned();
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    let s = c
        .wait_status("leak found", |s| {
            s.verification
                .as_ref()
                .is_some_and(|v| v.has(FindingCode::ExitLeak))
        })
        .await;
    assert_eq!(s.health, Health::Red);
    assert_eq!(
        s.verification.unwrap().exit_ip.as_deref(),
        Some("198.51.x.x")
    );
    let alert = c
        .wait_event(
            "danger alert",
            |e| matches!(e, Event::Alert { alert } if alert.code == "EXIT_LEAK"),
        )
        .await;
    let Event::Alert { alert } = alert else {
        unreachable!()
    };
    assert_eq!(alert.level, Level::Danger);
    assert!(alert.offer_switch.is_some());
    // The alert names the line it is about (the one in use; the switch offers another).
    assert_eq!(alert.line_id.as_ref(), Some(&r.added[0]));
    assert_ne!(
        alert.offer_switch.as_ref().map(|o| &o.line_id),
        Some(&r.added[0])
    );
    wait_activity(&mut c, ActivityKind::CheckFailed).await;
    // The real address never travels in full.
    assert!(c.seen.iter().all(|p| !p.contains(REAL_IP)));
    let page = c
        .ok(Request::ListActivity {
            before: None,
            limit: 200,
            kinds: vec![],
        })
        .await;
    assert!(!format!("{page:?}").contains(REAL_IP));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rejected_configuration_and_a_failed_start_are_reported() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let r = c.import_text(&link_one()).await;
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    h.world.check_fails.store(true, Ordering::SeqCst);
    c.ok(Request::Connect).await;
    let s = c
        .wait_status("config rejected", |s| s.stage == Stage::Failed)
        .await;
    assert_eq!(s.failure, Some(FailureReason::ConfigRejected));
    assert!(s.failure_detail.is_some());
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 0);

    h.world.check_fails.store(false, Ordering::SeqCst);
    h.world.start_fails.store(true, Ordering::SeqCst);
    c.ok(Request::Connect).await;
    let s = c
        .wait_status("core failed", |s| {
            s.stage == Stage::Failed && s.failure == Some(FailureReason::CoreFailed)
        })
        .await;
    assert!(s.restart.is_none());
    wait_activity(&mut c, ActivityKind::ConnectFailed).await;
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crashed_core_is_restarted_until_the_budget_is_used_up() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    c.connect_two().await;
    h.world.crash();
    wait_activity(&mut c, ActivityKind::CoreStopped).await;
    wait_activity(&mut c, ActivityKind::Reconnected).await;
    c.wait_status("connected again", |s| s.stage == Stage::Connected)
        .await;
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 2);

    // From now on every start dies at once: the remaining restart is used up.
    h.world.exit_on_start.store(true, Ordering::SeqCst);
    h.world.crash();
    let s = c
        .wait_status("restarts exhausted", |s| {
            s.failure == Some(FailureReason::RestartFailed)
        })
        .await;
    assert_eq!(s.stage, Stage::Failed);
    let restart = s.restart.expect("restart info");
    assert!(restart.reconnect_at.is_none());
    assert!(restart.attempt >= 2);
    c.wait_event(
        "restart alert",
        |e| matches!(e, Event::Alert { alert } if alert.code == "CORE_RESTART_EXHAUSTED"),
    )
    .await;
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switching_seamlessly_and_by_restart() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let (a, b) = c.connect_two().await;
    h.world
        .open_connections
        .lock()
        .unwrap()
        .push(qz_engine::session::CoreConnection {
            id: "6f1c2a4e-1b7d-4c55-9a3e-2b8f0d7c9e11".to_owned(),
            chains: vec![a.as_str().to_owned()],
        });
    // Seamless: the selector is moved, old connections are closed, no restart.
    c.ok(Request::SelectLine { line_id: b.clone() }).await;
    let s = c
        .wait_status("on b", |s| {
            s.stage == Stage::Connected && s.active_line.as_ref() == Some(&b)
        })
        .await;
    assert_eq!(s.last_switch_closed, Some(1));
    assert_eq!(
        h.world.selected.lock().unwrap().as_deref(),
        Some(b.as_str())
    );
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 1);
    wait_activity(&mut c, ActivityKind::LineSwitched).await;

    // Restart mode: takes effect at the next connection, then switching restarts the core.
    c.ok(Request::SetPreferences(qz_proto::PreferencesPatch {
        switch_mode: Some(SwitchMode::Restart),
        ..Default::default()
    }))
    .await;
    c.ok(Request::ReconnectNow).await;
    c.wait_status("reloaded in restart mode", |s| {
        s.stage == Stage::Connected && s.loaded_switch_mode == Some(SwitchMode::Restart)
    })
    .await;
    let starts = h.world.starts.load(Ordering::SeqCst);
    c.ok(Request::SelectLine { line_id: a.clone() }).await;
    c.wait_status("on a", |s| {
        s.stage == Stage::Connected && s.active_line.as_ref() == Some(&a)
    })
    .await;
    assert!(h.world.starts.load(Ordering::SeqCst) > starts);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unanswering_line_is_retried_without_dropping_the_connection() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    c.connect_two().await;
    h.world.probe_fails.store(true, Ordering::SeqCst);
    c.ok(Request::VerifyNow).await;
    let s = c
        .wait_status("line retry", |s| s.line_retry.is_some())
        .await;
    assert_eq!(s.stage, Stage::Connected);
    let s = c
        .wait_status("unreachable", |s| {
            s.verification
                .as_ref()
                .is_some_and(|v| v.has(FindingCode::ExitUnreachable))
        })
        .await;
    assert_eq!(s.stage, Stage::Connected);
    assert_eq!(s.health, Health::Red);
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 1);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disconnect_and_prepare_quit_answer_after_the_core_stopped() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    c.connect_two().await;
    assert!(h.data().join("connected.flag").exists());
    c.ok(Request::Disconnect).await;
    assert_eq!(c.status().await.stage, Stage::Idle);
    assert!(!h.data().join("connected.flag").exists());
    wait_activity(&mut c, ActivityKind::Disconnected).await;

    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    c.ok(Request::PrepareQuit).await;
    let s = c.status().await;
    assert_eq!(s.stage, Stage::Idle);
    assert!(
        h.world
            .current_core()
            .is_some_and(|core| core.exit.borrow().is_some())
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_core_or_vpn_refuses_the_connection() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let r = c.import_text(&link_one()).await;
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    h.world.foreign.store(true, Ordering::SeqCst);
    let e = c.request(Request::Connect).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::ForeignCore);
    let s = c.status().await;
    assert_eq!(s.failure, Some(FailureReason::ForeignCore));
    c.wait_status("foreign flag", |s| s.foreign_core).await;
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 0);

    h.world.foreign.store(false, Ordering::SeqCst);
    *h.world.vpn.lock().unwrap() = Some("Example VPN Adapter".to_owned());
    let e = c.request(Request::Connect).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::OtherVpnActive);
    let s = c.status().await;
    assert_eq!(s.failure, Some(FailureReason::OtherVpn));
    assert!(s.failure_detail.unwrap().contains("Example VPN Adapter"));

    *h.world.vpn.lock().unwrap() = None;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_line_in_use_cannot_be_deleted() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let (a, b) = c.connect_two().await;
    let e = c
        .request(Request::DeleteLines {
            line_ids: vec![a.clone()],
        })
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Busy);
    // Another line can go while connected.
    c.ok(Request::DeleteLines {
        line_ids: vec![b.clone()],
    })
    .await;
    // Once disconnected, the chosen line can be deleted and the choice is cleared.
    c.ok(Request::Disconnect).await;
    c.ok(Request::DeleteLines {
        line_ids: vec![a.clone()],
    })
    .await;
    let s = c.status().await;
    assert!(s.selected_line.is_none());
    assert!(c.lines().await.lines.is_empty());
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_interrupted_by_a_crash_is_restored_with_an_alert() {
    let mut h = Harness::start().await;
    let mut c = h.client().await;
    c.connect_two().await;
    drop(c);
    // Simulated crash: the service goes away without its orderly stop.
    let svc = h.svc.take().unwrap();
    drop(svc);
    h.world.kill_all_cores();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(h.data().join("running.marker").exists());
    assert!(h.data().join("connected.flag").exists());

    let pipe = format!("{}-again", h.pipe);
    let mut cfg = config(&h.dir, &pipe, &h.me);
    cfg.data_dir = h.data();
    let svc = qz_service::start(cfg, deps(&h.world)).await.unwrap();
    h.svc = Some(svc);
    h.pipe = pipe;
    let mut c = h.client().await;
    c.wait_event(
        "restart alert",
        |e| matches!(e, Event::Alert { alert } if alert.code == "SERVICE_RESTARTED"),
    )
    .await;
    c.wait_status("connected again", |s| s.stage == Stage::Connected)
        .await;
    h.stop().await;
}

/// Danger alerts with `code` this client has received so far (taking them out of `events`).
async fn danger_alerts(c: &mut Client, code: &str) -> Vec<qz_proto::Alert> {
    // Let whatever was sent arrive: a request answered after it.
    c.ok(Request::Ping).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    c.ok(Request::Ping).await;
    let mut found = Vec::new();
    c.events.retain(|e| match e {
        Event::Alert { alert } if alert.code == code => {
            found.push(alert.clone());
            false
        }
        _ => true,
    });
    found
}

/// The raw text of every alert event this client received.
fn alert_payloads(c: &Client) -> Vec<String> {
    c.seen
        .iter()
        .filter(|p| p.contains("\"type\":\"alert\""))
        .cloned()
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_danger_alert_that_still_holds_is_sent_once_to_an_interface_that_connects() {
    // With the real cooldown the repeated checks of the finding send no further alerts; what a
    // new interface gets is the re-sent one alone.
    let h =
        Harness::start_with(|cfg| cfg.session.alert_cooldown = std::time::Duration::from_secs(300))
            .await;
    let mut c = h.client().await;
    let r = c.import_text(&link_one()).await;
    *h.world.exit_ip.lock().unwrap() = REAL_IP.to_owned();
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_event(
        "danger alert",
        |e| matches!(e, Event::Alert { alert } if alert.code == "EXIT_LEAK"),
    )
    .await;
    let original = alert_payloads(&c)
        .iter()
        .rev()
        .find_map(|p| match ServerMessage::from_json(p) {
            Ok(ServerMessage::Event {
                event: Event::Alert { alert },
            }) if alert.code == "EXIT_LEAK" => Some(alert),
            _ => None,
        })
        .unwrap();
    let original_payload = alert_payloads(&c)
        .into_iter()
        .rfind(|p| p.contains("EXIT_LEAK"))
        .unwrap();

    // An interface that connects now gets it right after its first status, once, as it was.
    for _ in 0..2 {
        let mut d = h.client().await;
        assert!(d.events.iter().all(|e| !matches!(e, Event::Alert { .. })));
        d.status().await;
        let got = danger_alerts(&mut d, "EXIT_LEAK").await;
        assert_eq!(got, vec![original.clone()]);
        assert_eq!(alert_payloads(&d), vec![original_payload.clone()]);
        // Reading the status again sends nothing more.
        d.status().await;
        d.status().await;
        assert!(danger_alerts(&mut d, "EXIT_LEAK").await.is_empty());
    }
    // Nobody else was sent it again, and guests never get it.
    assert!(danger_alerts(&mut c, "EXIT_LEAK").await.is_empty());
    let mut g = h.client_as(OTHER_ACCOUNT, false).await;
    g.status().await;
    assert!(danger_alerts(&mut g, "EXIT_LEAK").await.is_empty());
    assert!(alert_payloads(&g).is_empty());

    // Once the check is fine again, a new interface gets nothing.
    *h.world.exit_ip.lock().unwrap() = EXIT_IP.to_owned();
    c.ok(Request::VerifyNow).await;
    c.wait_event(
        "all clear",
        |e| matches!(e, Event::Alert { alert } if alert.code == "RECOVERED"),
    )
    .await;
    let mut e = h.client().await;
    e.status().await;
    assert!(danger_alerts(&mut e, "EXIT_LEAK").await.is_empty());
    assert!(alert_payloads(&e).is_empty());
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_danger_alert_ends_with_the_connection() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let r = c.import_text(&link_one()).await;
    *h.world.exit_ip.lock().unwrap() = REAL_IP.to_owned();
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_event(
        "danger alert",
        |e| matches!(e, Event::Alert { alert } if alert.code == "EXIT_LEAK"),
    )
    .await;
    c.ok(Request::Disconnect).await;
    c.wait_status("idle", |s| s.stage == Stage::Idle).await;
    let mut d = h.client().await;
    d.status().await;
    assert!(alert_payloads(&d).is_empty());
    // Connected again: until a check finds it again, the earlier finding is not sent.
    *h.world.exit_ip.lock().unwrap() = EXIT_IP.to_owned();
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let mut e = h.client().await;
    e.status().await;
    assert!(danger_alerts(&mut e, "EXIT_LEAK").await.is_empty());
    h.stop().await;
}

/// Two lines, connected to the first with a leaked real address; returns them and the danger
/// alert the interface got.
async fn leaking_on_the_first(
    h: &Harness,
    c: &mut Client,
    restart_mode: bool,
) -> (qz_proto::LineId, qz_proto::LineId, qz_proto::Alert) {
    if restart_mode {
        c.ok(Request::SetPreferences(qz_proto::PreferencesPatch {
            switch_mode: Some(SwitchMode::Restart),
            ..Default::default()
        }))
        .await;
    }
    let r = c
        .import_text(&format!("{}\n{}", link_one(), link_two()))
        .await;
    *h.world.exit_ip.lock().unwrap() = REAL_IP.to_owned();
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    let Event::Alert { alert } = c
        .wait_event(
            "danger alert",
            |e| matches!(e, Event::Alert { alert } if alert.code == "EXIT_LEAK"),
        )
        .await
    else {
        unreachable!()
    };
    (r.added[0].clone(), r.added[1].clone(), alert)
}

/// The alerts a newly connected interface gets around its first status.
async fn alerts_after_sync(h: &Harness) -> Vec<qz_proto::Alert> {
    let mut d = h.client().await;
    d.status().await;
    let mut got = danger_alerts(&mut d, "EXIT_LEAK").await;
    got.extend(danger_alerts(&mut d, "CORE_EXITED").await);
    got
}

fn real_cooldown(cfg: &mut qz_service::ServiceConfig) {
    cfg.session.alert_cooldown = std::time::Duration::from_secs(300);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connecting_again_while_connected_keeps_the_danger_alert() {
    let h = Harness::start_with(real_cooldown).await;
    let mut c = h.client().await;
    let (_, _, original) = leaking_on_the_first(&h, &mut c, false).await;
    // Already connected: this changes nothing, and the danger still holds.
    c.ok(Request::Connect).await;
    assert_eq!(alerts_after_sync(&h).await, vec![original]);
    h.stop().await;
}

async fn switching_away_ends_the_danger_alert(restart_mode: bool) {
    let h = Harness::start_with(real_cooldown).await;
    let mut c = h.client().await;
    let (_, b, _) = leaking_on_the_first(&h, &mut c, restart_mode).await;
    // The new line's check is held up: until it is done, nothing is known about the new line.
    *h.world.probe_delay.lock().unwrap() = Some(std::time::Duration::from_millis(1500));
    c.ok(Request::SelectLine { line_id: b.clone() }).await;
    c.wait_status("on the new line", |s| {
        s.stage == Stage::Connected && s.active_line.as_ref() == Some(&b)
    })
    .await;
    assert!(alerts_after_sync(&h).await.is_empty());
    // The new line checks out.
    *h.world.exit_ip.lock().unwrap() = EXIT_IP.to_owned();
    *h.world.probe_delay.lock().unwrap() = None;
    c.wait_status("new line checked", |s| {
        s.active_line.as_ref() == Some(&b)
            && s.verification
                .as_ref()
                .is_some_and(|v| v.overall <= qz_proto::Verdict::Info)
    })
    .await;
    assert!(alerts_after_sync(&h).await.is_empty());
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switching_seamlessly_away_from_a_danger_ends_its_alert() {
    switching_away_ends_the_danger_alert(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switching_by_restart_away_from_a_danger_ends_its_alert() {
    switching_away_ends_the_danger_alert(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnecting_ends_the_danger_alert_unless_the_check_finds_it_again() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let (a, _, _) = leaking_on_the_first(&h, &mut c, false).await;
    // Reconnecting, the check held up: the earlier finding is not the current one.
    *h.world.probe_delay.lock().unwrap() = Some(std::time::Duration::from_millis(1500));
    let before = std::time::SystemTime::now();
    c.ok(Request::ReconnectNow).await;
    c.wait_status("reconnected", |s| {
        s.stage == Stage::Connected && s.verification.is_none()
    })
    .await;
    assert!(alerts_after_sync(&h).await.is_empty());
    // Still leaking after reconnecting: what is sent is the alert of the new finding.
    *h.world.probe_delay.lock().unwrap() = None;
    c.wait_status("leak found again", |s| {
        s.verification
            .as_ref()
            .is_some_and(|v| v.has(FindingCode::ExitLeak))
    })
    .await;
    let mut d = h.client().await;
    d.status().await;
    let first = loop {
        match d.recv().await.expect("an alert") {
            ServerMessage::Event {
                event: Event::Alert { alert },
            } => break alert,
            _ => continue,
        }
    };
    assert_eq!(first.code, "EXIT_LEAK");
    assert_eq!(first.line_id.as_ref(), Some(&a));
    let at = std::time::UNIX_EPOCH
        + std::time::Duration::from_millis(u64::try_from(first.at.0).unwrap());
    assert!(at >= before, "an alert from before reconnecting was sent");

    // Fine after reconnecting: nothing is sent.
    *h.world.exit_ip.lock().unwrap() = EXIT_IP.to_owned();
    c.ok(Request::ReconnectNow).await;
    c.wait_status("checked fine", |s| {
        s.stage == Stage::Connected
            && s.verification
                .as_ref()
                .is_some_and(|v| v.overall <= qz_proto::Verdict::Info)
    })
    .await;
    assert!(alerts_after_sync(&h).await.is_empty());
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interface_that_got_the_alert_live_is_not_sent_it_again() {
    let h = Harness::start_with(real_cooldown).await;
    let mut c = h.client().await;
    // Connected, but has not read the status yet when the alert goes out.
    let mut d = h.client().await;
    leaking_on_the_first(&h, &mut c, false).await;
    d.status().await;
    let got = danger_alerts(&mut d, "EXIT_LEAK").await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(alert_payloads(&d).len(), 1);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_automatic_reconnect_looks_the_server_name_up_again() {
    // The test restart delays are short; give the lookup room to answer before the restart.
    let h = Harness::start_with(|cfg| {
        cfg.session.restart_delays = vec![
            std::time::Duration::from_millis(600),
            std::time::Duration::from_millis(600),
        ];
    })
    .await;
    let mut c = h.client().await;
    h.world.resolved.lock().unwrap().insert(
        "moving.example.net".to_owned(),
        "203.0.113.61".parse().unwrap(),
    );
    let r = c
        .import_text(&format!(
            "trojan://{PASSWORD_ONE}@moving.example.net:443?sni=moving.example.net#Moving"
        ))
        .await;
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let config = |h: &Harness| {
        String::from_utf8(
            h.world
                .started_configs
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .clone(),
        )
        .unwrap()
    };
    assert!(config(&h).contains("203.0.113.61"));
    // The server moved; the core ends unexpectedly; the reconnect uses the new address.
    h.world.resolved.lock().unwrap().insert(
        "moving.example.net".to_owned(),
        "203.0.113.62".parse().unwrap(),
    );
    let batches = h.world.batches.load(Ordering::SeqCst);
    h.world.crash();
    wait_activity(&mut c, ActivityKind::Reconnected).await;
    c.wait_status("connected again", |s| s.stage == Stage::Connected)
        .await;
    assert!(h.world.batches.load(Ordering::SeqCst) > batches);
    assert!(config(&h).contains("203.0.113.62"), "{}", config(&h));
    // The name stops resolving: the next reconnect still happens, with the last address.
    h.world.resolved.lock().unwrap().clear();
    h.world.crash();
    wait_activity(&mut c, ActivityKind::CoreStopped).await;
    c.wait_status("connected once more", |s| s.stage == Stage::Connected)
        .await;
    assert!(config(&h).contains("203.0.113.62"), "{}", config(&h));
    h.stop().await;
}

/// A hanging event log service never holds up the session: on a runtime with a single worker
/// thread, the service still answers while subscribing and reading the port tables hang.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn port_records_never_hold_up_the_session() {
    let world = World::new();
    *world.ports_delay.lock().unwrap() = Some(Duration::from_secs(3));
    let h = Harness::start_in(world, |_| {}).await;
    let mut c = h.client().await;
    let quick = |started: std::time::Instant| {
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "{:?}",
            started.elapsed()
        );
    };
    let started = std::time::Instant::now();
    c.ok(Request::Ping).await;
    c.status().await;
    quick(started);
    // Wait for the subscription, then raise an exhaustion while the read hangs.
    let tx = loop {
        if let Some(tx) = h.world.ports_tx.lock().unwrap().clone() {
            break tx;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    tx.send(qz_proto::PortProtocol::Udp).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = std::time::Instant::now();
    c.status().await;
    quick(started);
    // More events while one read runs: not queued behind it as further reads.
    tx.send(qz_proto::PortProtocol::Udp).unwrap();
    tx.send(qz_proto::PortProtocol::Tcp).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        h.world.port_reads.load(Ordering::SeqCst),
        1,
        "one read at a time"
    );
    c.wait_status("the notice", |s| !s.notices.is_empty()).await;
    // Afterwards the UDP event is within its window; the TCP one has its own.
    tokio::time::sleep(Duration::from_millis(3500)).await;
    assert_eq!(h.world.port_reads.load(Ordering::SeqCst), 2);
    h.stop().await;
}

/// The earlier version's lesson: a port snapshot that failed does not use up the ten minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_port_snapshot_does_not_use_up_the_window() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let tx = loop {
        if let Some(tx) = h.world.ports_tx.lock().unwrap().clone() {
            break tx;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    h.world.ports_fail.store(true, Ordering::SeqCst);
    tx.send(qz_proto::PortProtocol::Udp).unwrap();
    c.wait_status("first notice", |s| !s.notices.is_empty())
        .await;
    while h.world.port_reads.load(Ordering::SeqCst) < 1 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    h.world.ports_fail.store(false, Ordering::SeqCst);
    tx.send(qz_proto::PortProtocol::Udp).unwrap();
    let s = c
        .wait_status("named program", |s| {
            s.notices.iter().any(|n| {
                matches!(&n.notice, qz_proto::SystemNoticeKind::PortsExhausted { top_program: Some(p), .. } if p == "example.exe")
            })
        })
        .await;
    assert!(!s.notices.is_empty());
    assert_eq!(h.world.port_reads.load(Ordering::SeqCst), 2);
    // A finished one does use it up.
    tx.send(qz_proto::PortProtocol::Udp).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(h.world.port_reads.load(Ordering::SeqCst), 2);
    h.stop().await;
}

/// Choosing another line while an automatic reconnect waits connects it right away, as the
/// earlier version did; another core found at that moment leaves the wait as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn choosing_a_line_during_the_reconnect_wait_connects_it_at_once() {
    let h = Harness::start_with(|cfg| {
        cfg.session.restart_delays = vec![Duration::from_secs(30), Duration::from_secs(30)];
    })
    .await;
    let mut c = h.client().await;
    let (_, b) = c.connect_two().await;
    h.world.crash();
    c.wait_status("waiting to reconnect", |s| s.stage == Stage::Restarting)
        .await;
    // Another core turns up: refused, the wait goes on.
    h.world.foreign.store(true, Ordering::SeqCst);
    let e = c
        .request(Request::SelectLine { line_id: b.clone() })
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::ForeignCore);
    assert_eq!(c.status().await.stage, Stage::Restarting);
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 1);
    // Gone: the switch connects the new line now, not after 30 seconds.
    h.world.foreign.store(false, Ordering::SeqCst);
    let started = std::time::Instant::now();
    c.ok(Request::SelectLine { line_id: b.clone() }).await;
    let s = c
        .wait_status("connected with the new line", |s| {
            s.stage == Stage::Connected && s.active_line.as_ref() == Some(&b)
        })
        .await;
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(s.selected_line.as_ref(), Some(&b));
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 2);
    h.stop().await;
}
