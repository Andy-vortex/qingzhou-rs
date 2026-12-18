//! Connection policies: checks before "reconnect now", network changes, bounded recovery after
//! unexpected exits, which lines a configuration loads, programs cut off when their line is not
//! available, routing pre-checks, subscription schedules, server resolution limits, and the
//! line requests not covered elsewhere.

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
    ActivityKind, ErrorCode, Event, LineVerifyMode, ProgramLine, Request, Response, RoutingUpdate,
    Stage,
};

fn links(range: std::ops::RangeInclusive<u32>) -> String {
    range
        .map(|i| {
            format!(
                "trojan://fake-password-{i:03}-abcdef@203.0.113.{i}:443?sni=line-{i}.example.com#Line{i:03}"
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Sends the update without the client-side validation, as a misbehaving interface could.
async fn set_routing(c: &mut Client, update: RoutingUpdate) -> qz_proto::ErrorInfo {
    let message = qz_proto::ClientMessage::Request {
        id: qz_proto::RequestId(9_000),
        request: Request::SetRouting(update),
    };
    c.send_raw(&serde_json::to_vec(&message).unwrap()).await;
    let (id, error) = c.next_failure().await;
    assert_eq!(id, Some(qz_proto::RequestId(9_000)));
    error
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_now_while_idle_is_a_checked_connection() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let r = c.import_text(&link_one()).await;
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    h.world.foreign.store(true, Ordering::SeqCst);
    let e = c.request(Request::ReconnectNow).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::ForeignCore);
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 0);
    *h.world.vpn.lock().unwrap() = Some("Example VPN Adapter".to_owned());
    h.world.foreign.store(false, Ordering::SeqCst);
    let e = c.request(Request::ReconnectNow).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::OtherVpnActive);
    *h.world.vpn.lock().unwrap() = None;
    c.ok(Request::ReconnectNow).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    // Recorded as wanted, like a connect.
    assert!(h.data().join("connected.flag").exists());
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_network_change_triggers_a_new_check() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    c.connect_two().await;
    let tx = h.world.network_tx.lock().unwrap().clone().unwrap();
    tx.send(()).unwrap();
    wait_activity_text(&mut c, ActivityKind::NetworkChanged, "").await;
    c.wait_status("checked again", |s| {
        s.stage == Stage::Connected && s.verification.is_some()
    })
    .await;
    // The DNS cache flush the session asks for runs off the session; its failure is only noted.
    assert!(h.world.flushes.load(Ordering::SeqCst) >= 1);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_restore_after_the_machine_restarted() {
    let mut h = Harness::start().await;
    let mut c = h.client().await;
    c.connect_two().await;
    drop(c);
    h.world.boot_ms.fetch_add(3_600_000, Ordering::SeqCst);
    h.crash_and_restart().await;
    let mut c = h.client().await;
    wait_activity_text(&mut c, ActivityKind::AppStarted, "电脑重启过").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(c.status().await.stage, Stage::Idle);
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 1);
    assert!(!h.data().join("connected.flag").exists());

    // An unknown boot time counts as a restart too.
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    drop(c);
    h.world.boot_ms.store(0, Ordering::SeqCst);
    h.crash_and_restart().await;
    let mut c = h.client().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(c.status().await.stage, Stage::Idle);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_unexpected_exits_stop_the_restores_and_warn_once() {
    let mut h = Harness::start().await;
    let mut c = h.client().await;
    c.connect_two().await;
    drop(c);
    h.crash_and_restart().await;
    let mut c = h.client().await;
    c.wait_event(
        "restore alert",
        |e| matches!(e, Event::Alert { alert } if alert.code == "SERVICE_RESTARTED"),
    )
    .await;
    c.wait_status("restored", |s| s.stage == Stage::Connected)
        .await;
    let starts = h.world.starts.load(Ordering::SeqCst);
    drop(c);

    // Exits again within the window: not restored, a lasting warning instead.
    h.crash_and_restart().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut first = h.client().await;
    first
        .wait_event("loop alert", |e| {
            matches!(e, Event::Alert { alert }
                if alert.code == "SERVICE_RESTART_LOOP" && alert.level == qz_proto::Level::Danger)
        })
        .await;
    assert_eq!(first.status().await.stage, Stage::Idle);
    assert_eq!(h.world.starts.load(Ordering::SeqCst), starts);
    assert!(!h.data().join("connected.flag").exists());
    // Handed to the first interface only.
    let mut second = h.client().await;
    assert!(matches!(second.ok(Request::Ping).await, Response::Pong));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(matches!(second.ok(Request::Ping).await, Response::Pong));
    assert!(
        !second
            .events
            .iter()
            .any(|e| matches!(e, Event::Alert { .. }))
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinned_line_beyond_the_limit_is_loaded() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let r = c.import_text(&links(1..=70)).await;
    assert_eq!(r.added.len(), 70);
    let pinned = r.added[67].clone();
    c.ok(Request::SetRouting(RoutingUpdate {
        base_revision: None,
        direct_programs: vec![],
        program_lines: vec![ProgramLine {
            program: "example.exe".to_owned(),
            line_id: pinned.clone(),
        }],
    }))
    .await;
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let config = h.world.configs.lock().unwrap().last().cloned().unwrap();
    let tags = line_tags(&config);
    assert_eq!(tags.len(), 64);
    assert!(tags.contains(&qz_config::line_tag(pinned.as_str()).unwrap()));
    assert!(tags.contains(&qz_config::line_tag(r.added[0].as_str()).unwrap()));
    // Line 70 (list order, after the limit) is not loaded.
    assert!(!tags.contains(&qz_config::line_tag(r.added[69].as_str()).unwrap()));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn programs_lose_the_network_when_their_line_is_not_available() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    // 66 lines pinned to programs, plus one with a name that does not resolve.
    let r = c.import_text(&links(1..=67)).await;
    let unresolvable =
        format!("trojan://{PASSWORD_TWO}@nowhere.example.net:443?sni=nowhere.example.net#Nowhere");
    let u = c.import_text(&unresolvable).await;
    let mut program_lines: Vec<ProgramLine> = (1..=66)
        .map(|i| ProgramLine {
            program: format!("app{i:02}.exe"),
            line_id: r.added[i].clone(),
        })
        .collect();
    program_lines.push(ProgramLine {
        program: "lonely.exe".to_owned(),
        line_id: u.added[0].clone(),
    });
    c.ok(Request::SetRouting(RoutingUpdate {
        base_revision: None,
        direct_programs: vec![],
        program_lines,
    }))
    .await;
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    // Unresolved line: its program is cut off.
    wait_activity_text(&mut c, ActivityKind::SettingsChanged, "lonely.exe").await;
    // Over the limit (selected + 63 pinned fit): the last pinned programs are cut off.
    wait_activity_text(&mut c, ActivityKind::SettingsChanged, "app66.exe").await;
    let messages = activity_messages(&mut c, ActivityKind::SettingsChanged).await;
    assert!(!messages.iter().any(|m| m.contains("app01.exe")));
    let config = h.world.configs.lock().unwrap().last().cloned().unwrap();
    let text = String::from_utf8(config).unwrap();
    assert!(text.contains("lonely.exe") && text.contains("app66.exe"));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routing_is_checked_before_it_is_saved() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let r = c.import_text(&link_one()).await;
    let Response::Routing { routing: before } = c.ok(Request::GetRouting).await else {
        panic!()
    };
    let too_many: Vec<String> = (0..257).map(|i| format!("p{i}.exe")).collect();
    let cases = vec![
        RoutingUpdate {
            base_revision: None,
            direct_programs: too_many,
            program_lines: vec![],
        },
        RoutingUpdate {
            base_revision: None,
            direct_programs: vec![qz_config::constants::UI_PROGRAM.to_owned()],
            program_lines: vec![],
        },
        RoutingUpdate {
            base_revision: None,
            direct_programs: vec![qz_config::constants::CORE_PROGRAM.to_owned()],
            program_lines: vec![],
        },
        RoutingUpdate {
            base_revision: None,
            direct_programs: vec!["same.exe".to_owned()],
            program_lines: vec![ProgramLine {
                program: "SAME.exe".to_owned(),
                line_id: r.added[0].clone(),
            }],
        },
    ];
    for update in cases {
        let e = set_routing(&mut c, update).await;
        assert_eq!(e.code, ErrorCode::InvalidArgument);
        assert!(!e.message.is_empty());
    }
    let Response::Routing { routing: after } = c.ok(Request::GetRouting).await else {
        panic!()
    };
    assert_eq!(before, after);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscriptions_update_automatically_only_while_connected() {
    let h = Harness::start_with(|cfg| {
        cfg.subscription_check = Duration::from_millis(100);
        cfg.subscription_interval = Duration::from_millis(300);
    })
    .await;
    let mut c = h.client().await;
    *h.world.subscription.lock().unwrap() =
        Some(Ok(format!("{}\n{}", link_one(), link_two()).into_bytes()));
    let p = match c
        .ok(Request::PreviewImport {
            source: qz_proto::ImportSource::Subscription {
                url: qz_proto::SecretText::new(sub_url()),
                name: None,
            },
        })
        .await
    {
        Response::ImportPreview { preview } => preview,
        other => panic!("{other:?}"),
    };
    let result = match c
        .ok(Request::ConfirmImport(qz_proto::ImportConfirmation {
            preview_id: p.preview_id,
            accept: vec![0, 1],
            allow_insecure: vec![],
            group_name: None,
        }))
        .await
    {
        Response::ImportResult { result } => result,
        other => panic!("{other:?}"),
    };
    assert_eq!(h.world.fetches.load(Ordering::SeqCst), 1);
    // Due, but not connected: nothing happens.
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(h.world.fetches.load(Ordering::SeqCst), 1);
    c.ok(Request::SelectLine {
        line_id: result.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while h.world.fetches.load(Ordering::SeqCst) < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "no automatic update"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // A manual refresh is not bound by the connection.
    c.ok(Request::Disconnect).await;
    let n = h.world.fetches.load(Ordering::SeqCst);
    c.ok(Request::RefreshSubscriptions {
        subscription_id: None,
    })
    .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while h.world.fetches.load(Ordering::SeqCst) <= n {
        assert!(
            tokio::time::Instant::now() < deadline,
            "manual refresh missing"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_name_resolution_does_not_hold_up_connecting() {
    let h = Harness::start_with(|cfg| cfg.resolve_timeout = Duration::from_millis(300)).await;
    let mut c = h.client().await;
    let slow = format!("trojan://{PASSWORD_TWO}@slow.example.net:443?sni=slow.example.net#Slow");
    h.world
        .slow_hosts
        .lock()
        .unwrap()
        .insert("slow.example.net".to_owned(), Duration::from_secs(30));
    h.world.resolved.lock().unwrap().insert(
        "slow.example.net".to_owned(),
        "203.0.113.99".parse().unwrap(),
    );
    let a = c.import_text(&link_one()).await;
    let s = c.import_text(&slow).await;
    c.ok(Request::SelectLine {
        line_id: a.added[0].clone(),
    })
    .await;
    let started = tokio::time::Instant::now();
    c.ok(Request::Connect).await;
    assert!(started.elapsed() < Duration::from_secs(5));
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let config = h.world.configs.lock().unwrap().last().cloned().unwrap();
    let tags = line_tags(&config);
    assert!(!tags.contains(&qz_config::line_tag(s.added[0].as_str()).unwrap()));
    wait_activity_text(&mut c, ActivityKind::LinesChanged, "没能及时解析").await;

    // The selected line itself not resolving fails the attempt.
    c.ok(Request::Disconnect).await;
    c.ok(Request::SelectLine {
        line_id: s.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    let st = c.wait_status("failed", |s| s.stage == Stage::Failed).await;
    assert_eq!(st.failure, Some(qz_proto::FailureReason::ConfigRejected));
    let detail = st.failure_detail.unwrap_or_default();
    assert!(detail.contains("没来得及解析"), "{detail}");
    assert!(!detail.contains("解析不了"), "{detail}");

    // A name that really does not resolve says so.
    c.ok(Request::Disconnect).await;
    let gone = format!("trojan://{PASSWORD_ONE}@gone.example.net:443?sni=gone.example.net#Gone");
    let g = c.import_text(&gone).await;
    c.ok(Request::SelectLine {
        line_id: g.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    let st = c
        .wait_status("failed again", |s| {
            s.stage == Stage::Failed
                && s.failure_detail
                    .as_deref()
                    .is_some_and(|d| d.contains("Gone"))
        })
        .await;
    let detail = st.failure_detail.unwrap_or_default();
    assert!(detail.contains("解析不了"), "{detail}");
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reorder_pin_verification_and_clearing_the_core_log() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let r = c.import_text(&links(1..=3)).await;
    let (a, b, d) = (r.added[0].clone(), r.added[1].clone(), r.added[2].clone());

    // Reorder: listed first, the rest keep their order after them.
    let Response::Lines { list } = c
        .ok(Request::ReorderLines {
            line_ids: vec![d.clone()],
        })
        .await
    else {
        panic!()
    };
    let order: Vec<_> = list.lines.iter().map(|l| l.id.clone()).collect();
    assert_eq!(order, vec![d.clone(), a.clone(), b.clone()]);

    // Star.
    let Response::Lines { list } = c
        .ok(Request::SetLinePinned {
            line_id: b.clone(),
            pinned: true,
        })
        .await
    else {
        panic!()
    };
    assert!(list.lines.iter().find(|l| l.id == b).unwrap().pinned);

    // Check setting: learn, connect, then fixed; the remembered exit is forgotten.
    c.ok(Request::SelectLine { line_id: a.clone() }).await;
    c.ok(Request::Connect).await;
    c.wait_status("checked", |s| {
        s.verification
            .as_ref()
            .is_some_and(|v| v.overall <= qz_proto::Verdict::Info)
    })
    .await;
    let list = c.lines().await;
    let line = list.lines.iter().find(|l| l.id == a).unwrap();
    assert_eq!(line.verification.remembered_exit.as_deref(), Some(EXIT_IP));
    let Response::Lines { list } = c
        .ok(Request::SetLineVerification {
            line_id: a.clone(),
            mode: LineVerifyMode::Fixed {
                exits: vec!["203.0.113.0/24".to_owned()],
            },
            via_relay: true,
        })
        .await
    else {
        panic!()
    };
    let line = list.lines.iter().find(|l| l.id == a).unwrap();
    assert!(line.verification.via_relay);
    assert!(line.verification.remembered_exit.is_none());
    assert!(matches!(
        line.verification.mode,
        LineVerifyMode::Fixed { .. }
    ));
    // The line in use is checked again with the new setting.
    c.wait_status("checked with fixed exits", |s| {
        s.verification
            .as_ref()
            .is_some_and(|v| v.has(qz_proto::FindingCode::ExitOk))
    })
    .await;

    // Clearing the core log empties the interface copy only.
    let core = h.world.current_core().unwrap();
    core.logs
        .send("+0000 2026-01-01 00:00:02 WARN something".to_owned())
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let Response::CoreLog { tail } = c
            .ok(Request::TailCoreLog {
                after: None,
                max_lines: 500,
            })
            .await
        else {
            panic!()
        };
        if tail.lines.iter().any(|l| l.text.contains("something")) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    c.ok(Request::ClearCoreLog).await;
    let Response::CoreLog { tail } = c
        .ok(Request::TailCoreLog {
            after: None,
            max_lines: 500,
        })
        .await
    else {
        panic!()
    };
    assert!(tail.lines.is_empty());
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_resolved_address_stands_in_when_resolving_fails() {
    let mut h = Harness::start().await;
    let host = "fallback.example.net";
    h.world
        .resolved
        .lock()
        .unwrap()
        .insert(host.to_owned(), "203.0.113.77".parse().unwrap());
    let mut c = h.client().await;
    let r = c
        .import_text(&format!(
            "trojan://{PASSWORD_ONE}@{host}:443?sni={host}#Fallback"
        ))
        .await;
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    drop(c);

    // After a restart the name no longer resolves: the address on disk is used.
    h.restart().await;
    h.world.resolved.lock().unwrap().clear();
    let mut c = h.client().await;
    c.ok(Request::Connect).await;
    c.wait_status("connected again", |s| s.stage == Stage::Connected)
        .await;
    let config = h.world.configs.lock().unwrap().last().cloned().unwrap();
    assert!(String::from_utf8(config).unwrap().contains("203.0.113.77"));
    wait_activity_text(&mut c, ActivityKind::LinesChanged, "用了上次解析到的地址").await;

    // Deleting the line removes its record.
    c.ok(Request::Disconnect).await;
    c.ok(Request::DeleteLines {
        line_ids: vec![r.added[0].clone()],
    })
    .await;
    let text = std::fs::read_to_string(h.data().join("state").join("servers.json")).unwrap();
    assert!(!text.contains(host));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_address_record_is_ignored() {
    let mut h = Harness::start().await;
    let host = "damaged.example.net";
    h.world
        .resolved
        .lock()
        .unwrap()
        .insert(host.to_owned(), "203.0.113.78".parse().unwrap());
    let mut c = h.client().await;
    let r = c
        .import_text(&format!(
            "trojan://{PASSWORD_ONE}@{host}:443?sni={host}#Damaged"
        ))
        .await;
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    drop(c);
    h.restart_with_damaged_servers().await;
    h.world.resolved.lock().unwrap().clear();
    let mut c = h.client().await;
    // No usable record and no answer: the attempt fails, the service carries on.
    c.ok(Request::Connect).await;
    let s = c.wait_status("failed", |s| s.stage == Stage::Failed).await;
    assert_eq!(s.failure, Some(qz_proto::FailureReason::ConfigRejected));
    assert!(matches!(c.ok(Request::Ping).await, Response::Pong));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_updates_wait_for_a_confirmed_exit() {
    let h = Harness::start_with(|cfg| {
        cfg.subscription_check = Duration::from_millis(100);
        cfg.subscription_interval = Duration::from_millis(300);
    })
    .await;
    let mut c = h.client().await;
    *h.world.subscription.lock().unwrap() = Some(Ok(link_one().into_bytes()));
    let p = match c
        .ok(Request::PreviewImport {
            source: qz_proto::ImportSource::Subscription {
                url: qz_proto::SecretText::new(sub_url()),
                name: None,
            },
        })
        .await
    {
        Response::ImportPreview { preview } => preview,
        other => panic!("{other:?}"),
    };
    let r = match c
        .ok(Request::ConfirmImport(qz_proto::ImportConfirmation {
            preview_id: p.preview_id,
            accept: vec![0],
            allow_insecure: vec![],
            group_name: None,
        }))
        .await
    {
        Response::ImportResult { result } => result,
        other => panic!("{other:?}"),
    };
    // Connected, but the exit is not confirmed (the probe fails).
    h.world.probe_fails.store(true, Ordering::SeqCst);
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("checked, not confirmed", |s| {
        s.stage == Stage::Connected
            && s.verification
                .as_ref()
                .is_some_and(|v| v.has(qz_proto::FindingCode::ExitProbeFailed))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(h.world.fetches.load(Ordering::SeqCst), 1);
    // Nor does a rule update go out on request.
    let e = c.request(Request::UpdateRules).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::NotConnected);
    assert!(e.message.contains("出口 IP 核对通过后"));

    // Once the exit is confirmed, the due update runs.
    h.world.probe_fails.store(false, Ordering::SeqCst);
    c.ok(Request::VerifyNow).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while h.world.fetches.load(Ordering::SeqCst) < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "no automatic update"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    h.stop().await;
}

fn domain_links(range: std::ops::RangeInclusive<u32>) -> String {
    range
        .map(|i| {
            format!(
                "trojan://fake-password-{i:03}-abcdef@d{i}.example.net:443?sni=d{i}.example.net#Domain{i:03}"
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn serve_domains(h: &Harness, range: std::ops::RangeInclusive<u32>, delay: Duration) {
    for i in range {
        let host = format!("d{i}.example.net");
        h.world
            .resolved
            .lock()
            .unwrap()
            .insert(host.clone(), format!("203.0.113.{i}").parse().unwrap());
        h.world.slow_hosts.lock().unwrap().insert(host, delay);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn more_server_names_than_lookup_slots_all_resolve() {
    let h = Harness::start().await;
    h.world.resolver_slots.store(4, Ordering::SeqCst);
    serve_domains(&h, 1..=12, Duration::from_millis(40));
    let mut c = h.client().await;
    let r = c.import_text(&domain_links(1..=12)).await;
    assert_eq!(r.added.len(), 12);
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let config = h.world.configs.lock().unwrap().last().cloned().unwrap();
    let tags = line_tags(&config);
    for id in &r.added {
        assert!(tags.contains(&qz_config::line_tag(id.as_str()).unwrap()));
    }
    let text = String::from_utf8(config).unwrap();
    for i in 1..=12 {
        assert!(text.contains(&format!("\"203.0.113.{i}\"")), "{i}");
    }
    // One batch, never more lookups at once than there are slots.
    assert!(h.world.lookups_peak.load(Ordering::SeqCst) <= 4);
    assert!(h.world.batches.load(Ordering::SeqCst) >= 1);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_not_answered_before_the_deadline_use_their_last_address() {
    let h = Harness::start_with(|cfg| cfg.resolve_timeout = Duration::from_millis(400)).await;
    serve_domains(&h, 1..=3, Duration::ZERO);
    let mut c = h.client().await;
    let r = c.import_text(&domain_links(1..=3)).await;
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    c.ok(Request::Disconnect).await;

    // One slot, and each lookup takes longer than half the deadline: the first name is
    // answered, the second is still running at the deadline, the third never gets a slot.
    h.world.resolver_slots.store(1, Ordering::SeqCst);
    serve_domains(&h, 1..=3, Duration::from_millis(250));
    h.world.resolved.lock().unwrap().insert(
        "d1.example.net".to_owned(),
        "203.0.113.101".parse().unwrap(),
    );
    c.ok(Request::Connect).await;
    c.wait_status("connected again", |s| s.stage == Stage::Connected)
        .await;
    let config = h.world.configs.lock().unwrap().last().cloned().unwrap();
    let tags = line_tags(&config);
    for id in &r.added {
        assert!(tags.contains(&qz_config::line_tag(id.as_str()).unwrap()));
    }
    let text = String::from_utf8(config).unwrap();
    assert!(text.contains("\"203.0.113.101\""));
    assert!(text.contains("\"203.0.113.2\""));
    assert!(text.contains("\"203.0.113.3\""));
    wait_activity_text(&mut c, ActivityKind::LinesChanged, "用了上次解析到的地址").await;
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_system_checks_do_not_hold_up_connecting() {
    let h = Harness::start_with(|cfg| cfg.system_check_timeout = Duration::from_millis(300)).await;
    let mut c = h.client().await;
    let r = c.import_text(&link_one()).await;
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    // Both checks hang far longer than their limit; one of them would even report a problem.
    *h.world.foreign_delay.lock().unwrap() = Some(Duration::from_millis(1500));
    *h.world.vpn_delay.lock().unwrap() = Some(Duration::from_millis(1500));
    *h.world.vpn.lock().unwrap() = Some("Other VPN".to_owned());
    let started = tokio::time::Instant::now();
    c.ok(Request::Connect).await;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "connect waited {:?}",
        started.elapsed()
    );
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    // For developers: both "cannot tell" outcomes are in the event log.
    let log = std::fs::read_dir(h.data().join("logs"))
        .unwrap()
        .flatten()
        .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
        .collect::<String>();
    assert!(log.contains("无法判断是否另有网络核心在运行"), "{log}");
    assert!(log.contains("无法判断是否有其他 VPN 在运行"), "{log}");
    assert!(log.contains("timed out"));
    *h.world.foreign_delay.lock().unwrap() = None;
    *h.world.vpn_delay.lock().unwrap() = None;
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switching_to_a_line_whose_server_moved_rebuilds_the_configuration() {
    let h = Harness::start().await;
    let host_a = "moving-a.example.net";
    let host_b = "moving-b.example.net";
    h.world
        .resolved
        .lock()
        .unwrap()
        .insert(host_a.to_owned(), "203.0.113.71".parse().unwrap());
    h.world
        .resolved
        .lock()
        .unwrap()
        .insert(host_b.to_owned(), "203.0.113.72".parse().unwrap());
    let mut c = h.client().await;
    let r = c
        .import_text(&format!(
            "trojan://{PASSWORD_ONE}@{host_a}:443?sni={host_a}#MovingA\ntrojan://{PASSWORD_TWO}@{host_b}:443?sni={host_b}#MovingB"
        ))
        .await;
    let (a, b) = (r.added[0].clone(), r.added[1].clone());
    c.ok(Request::SelectLine { line_id: a.clone() }).await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 1);

    // An unchanged address: still a seamless switch.
    c.ok(Request::SelectLine { line_id: b.clone() }).await;
    c.wait_status("on b", |s| {
        s.stage == Stage::Connected && s.active_line.as_ref() == Some(&b)
    })
    .await;
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 1, "a hot switch");

    // `a`'s name now resolves elsewhere (as the switch's own lookup of the target finds).
    h.world
        .resolved
        .lock()
        .unwrap()
        .insert(host_a.to_owned(), "203.0.113.99".parse().unwrap());
    c.ok(Request::SelectLine { line_id: a.clone() }).await;
    c.wait_status("on a", |s| {
        s.stage == Stage::Connected && s.active_line.as_ref() == Some(&a)
    })
    .await;
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 2, "rebuilt, not hot");
    let config =
        String::from_utf8(h.world.configs.lock().unwrap().last().cloned().unwrap()).unwrap();
    assert!(
        config.contains("\"203.0.113.99\""),
        "the new address is used"
    );
    assert!(!config.contains("\"203.0.113.71\""));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dns_flush_that_fails_or_hangs_is_recorded_and_the_connection_stays() {
    let world = World::new();
    *world.flush_delay.lock().unwrap() = Some(std::time::Duration::from_millis(800));
    let h = Harness::start_in(world, |cfg| {
        cfg.flush_dns_timeout = std::time::Duration::from_millis(300);
    })
    .await;
    let mut c = h.client().await;
    c.connect_two().await;
    let log = h.data().join("logs").join("events.jsonl");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let entries = loop {
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        let hits: Vec<String> = text
            .lines()
            .filter(|l| l.contains("刷新系统 DNS 缓存失败，不影响连接"))
            .map(str::to_owned)
            .collect();
        if !hits.is_empty() || std::time::Instant::now() > deadline {
            break hits;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    assert!(
        entries.iter().any(|l| l.contains("timed out")),
        "{entries:?}"
    );
    // Afterwards the flush answers, with an error: recorded too.
    *h.world.flush_delay.lock().unwrap() = None;
    c.ok(Request::ReconnectNow).await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        if text.lines().any(|l| l.contains("刷新失败")) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{text}");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(c.status().await.stage, Stage::Connected);
    h.stop().await;
}

/// When Windows shuts down, the whole stop stays below the pre-shutdown time the installation
/// sets, even with a core that does not stop gracefully.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stopping_for_a_system_shutdown_has_a_hard_limit() {
    let limit = qz_service::PRESHUTDOWN_STOP_LIMIT;
    let granted = qz_winsvc::host::PRESHUTDOWN_TIMEOUT;
    // The application's stop, then the runtime's wait before "stopped" is reported, with a
    // second to spare.
    let runtime = qz_winsvc::host::RUNTIME_SHUTDOWN_WAIT;
    assert!(limit + runtime + std::time::Duration::from_secs(1) <= granted);
    // The ordinary stop: the production graceful wait plus the reserve and the rest.
    let production =
        qz_service::ServiceConfig::production(std::path::PathBuf::new(), std::path::PathBuf::new());
    assert_eq!(
        qz_service::STOP_LIMIT,
        production.stop_wait + std::time::Duration::from_secs(5)
    );
    // The setup script writes the same pre-shutdown time.
    let script = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/installer/qz-setup.ps1"),
    )
    .unwrap();
    assert!(script.contains(&format!("$PreshutdownTimeoutMs = {}", granted.as_millis())));

    let world = World::new();
    world.stop_hangs.store(true, Ordering::SeqCst);
    let h = Harness::start_in(world, |cfg| {
        cfg.stop_wait = std::time::Duration::from_secs(30);
    })
    .await;
    let mut c = h.client().await;
    c.connect_two().await;
    let core = h.world.clone();
    let started = std::time::Instant::now();
    h.stop_within(std::time::Duration::from_secs(5)).await;
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_secs(6), "{took:?}");
    // The core was ended rather than waited for.
    assert!(took >= std::time::Duration::from_secs(1));
    drop(core);
}
