//! Keeping the link alive: the heartbeat, a service that restarts, and several interfaces at
//! once.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use qingzhou_app_lib::link::LinkState;
use qingzhou_app_lib::service::quit::{QUIT_TIMEOUT, QuitOutcome, prepare_quit};
use qingzhou_app_lib::service::{STOP_WAIT_LIMIT, request_timeout};
use qz_proto::{Event, Request, Response, Stage};

use crate::common::Harness;
use crate::relay::Relay;
use crate::support::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_link_is_pinged_and_the_service_answers() {
    let h = Harness::start().await;
    let relay = Relay::start(&h.pipe);
    let shell = Shell::ready(quick_heartbeat(&relay.name)).await;
    let (pings, pongs) = (&relay.ctl.pings, &relay.ctl.pongs);
    assert!(
        wait_until(PATIENCE, || pongs.load(Ordering::SeqCst) >= 3).await,
        "pings {}, pongs {}",
        pings.load(Ordering::SeqCst),
        pongs.load(Ordering::SeqCst)
    );
    assert!(pings.load(Ordering::SeqCst) >= pongs.load(Ordering::SeqCst));
    // Answered pings keep the link: no reconnect, no state change.
    assert_eq!(relay.hellos(), 1);
    assert_eq!(shell.rec.states(), vec![LinkState::Ready]);
    assert_eq!(shell.rec.synced_count(), 1);
    drop(shell);
    drop(relay);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_link_is_no_longer_ready_and_quitting_sends_nothing() {
    let h = Harness::start().await;
    let shell = Shell::ready(shell_config(&h.pipe)).await;
    assert!(wait_until(PATIENCE, || h.svc.as_ref().unwrap().client_count() == 1).await);
    assert_eq!(shell.link.view().state, LinkState::Ready);

    shell.link.stop();
    assert!(
        wait_until(PATIENCE, || h.svc.as_ref().unwrap().client_count() == 0).await,
        "the service still counts the stopped interface"
    );
    let view = shell.link.view();
    assert_ne!(view.state, LinkState::Ready);
    assert_eq!(view.service_version, None);
    assert_eq!(
        prepare_quit(&shell.link, QUIT_TIMEOUT).await,
        QuitOutcome::NotConnected
    );
    // The sink was told as well, and the link stays down.
    assert!(wait_until(PATIENCE, || shell.rec.last_state() == Some(view.state)).await);
    assert_eq!(h.svc.as_ref().unwrap().client_count(), 0);
    drop(shell);
    h.stop().await;
}

#[test]
fn the_shell_waits_longer_than_the_service_waits_for_a_stop() {
    let service = qz_service::ServiceConfig::production(PathBuf::new(), PathBuf::new()).stop_wait;
    for request in [Request::Disconnect, Request::PrepareQuit] {
        assert!(
            request_timeout(&request) > service,
            "{request:?}: shell {:?}, service {service:?}",
            request_timeout(&request)
        );
    }
    assert!(QUIT_TIMEOUT > service);
    assert_eq!(QUIT_TIMEOUT, STOP_WAIT_LIMIT);
}

#[test]
fn the_shells_copy_of_the_service_limits_matches_the_service() {
    use qingzhou_app_lib::service::service_limits;
    let config = qz_service::ServiceConfig::production(PathBuf::new(), PathBuf::new());
    assert_eq!(service_limits::STOP_WAIT, config.stop_wait);
    assert_eq!(service_limits::RESOLVE, config.resolve_timeout);
    assert_eq!(service_limits::SYSTEM_CHECK, config.system_check_timeout);
    // One connection attempt: the two system checks and the lookups. Attempts take turns, so
    // the shell waits for two of them.
    let attempt = config.system_check_timeout * 2 + config.resolve_timeout;
    assert!(request_timeout(&Request::Connect) > attempt * 2);
    // The self-test's total limit is private to the service; it is read from its source.
    let total = self_test_total_limit();
    assert_eq!(service_limits::SELF_TEST_TOTAL, total);
    assert!(request_timeout(&Request::RunSelfTest) > total);
}

/// `TOTAL_LIMIT` in the service's `self_test.rs` (`Duration::from_secs(N)`).
fn self_test_total_limit() -> std::time::Duration {
    const SOURCE: &str = include_str!("../../../qz-service/src/self_test.rs");
    let marker = "const TOTAL_LIMIT: Duration = Duration::from_secs(";
    let Some((_, rest)) = SOURCE.split_once(marker) else {
        panic!("TOTAL_LIMIT not found in qz-service/src/self_test.rs");
    };
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    match digits.parse() {
        Ok(secs) => std::time::Duration::from_secs(secs),
        Err(e) => panic!("TOTAL_LIMIT is not whole seconds: {e}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_service_is_detected_by_the_heartbeat() {
    let h = Harness::start().await;
    let relay = Relay::start(&h.pipe);
    let shell = Shell::ready(quick_heartbeat(&relay.name)).await;
    assert!(wait_until(PATIENCE, || relay.ctl.pongs.load(Ordering::SeqCst) >= 1).await);

    // From now on nothing the service sends reaches the interface.
    relay.ctl.mute_service.store(true, Ordering::SeqCst);
    let pings = relay.ctl.pings.load(Ordering::SeqCst);
    let lost = Instant::now();
    assert!(
        wait_until(PATIENCE, || shell.rec.states().len() >= 2).await,
        "the link was never declared lost; states {:?}",
        shell.rec.states()
    );
    assert_eq!(shell.rec.states()[1], LinkState::Connecting);
    // Detected within interval + timeout (plus scheduling slack), after an unanswered ping.
    assert!(
        lost.elapsed() < Duration::from_secs(5),
        "{:?}",
        lost.elapsed()
    );
    assert!(relay.ctl.pings.load(Ordering::SeqCst) > pings);
    // A request made while the link is down is refused at once by the shell.
    assert!(matches!(
        shell.request(Request::Ping).await,
        Err(qingzhou_app_lib::service::RequestError::Shell { .. })
    ));

    // The service speaks again: the supervisor reconnects and reads the state afresh.
    relay.ctl.mute_service.store(false, Ordering::SeqCst);
    shell.wait_state(LinkState::Ready).await;
    shell.wait_synced(2).await;
    assert!(relay.hellos() >= 2);
    assert_eq!(shell.ok(Request::Ping).await, Response::Pong);
    drop(shell);
    drop(relay);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_supervisor_reconnects_after_the_service_restarts() {
    let mut h = Harness::start().await;
    let shell = Shell::ready(shell_config(&h.pipe)).await;
    let line = shell.import_and_select(&trojan_link()).await;
    shell.ok(Request::Connect).await;
    shell
        .wait_status_event("connected", |s| s.stage == Stage::Connected)
        .await;
    let lines_before = shell.lines().await;

    // An orderly restart on the same pipe name and data directory.
    restart_on_same_pipe(&mut h).await;
    shell.wait_synced(2).await;
    shell.wait_state(LinkState::Ready).await;
    let states = shell.rec.states();
    assert_eq!(states.first(), Some(&LinkState::Ready));
    assert!(states.contains(&LinkState::Connecting), "{states:?}");
    assert_eq!(states.last(), Some(&LinkState::Ready));
    assert_eq!(
        shell.link.view().service_version.as_deref(),
        Some(qz_service::VERSION)
    );

    // The state read after the reconnect is the new instance's: lines and choice kept, and
    // an orderly stop is not a crash, so the connection is not restored.
    let synced = shell.rec.synced().pop().unwrap();
    assert_eq!(synced.status.stage, Stage::Idle);
    assert_eq!(synced.status.selected_line.as_ref(), Some(&line));
    assert_eq!(
        synced.lines.lines.iter().map(|l| &l.id).collect::<Vec<_>>(),
        lines_before.lines.iter().map(|l| &l.id).collect::<Vec<_>>()
    );
    assert_eq!(shell.status().await.stage, Stage::Idle);
    // And the link works as before.
    shell.ok(Request::Connect).await;
    shell
        .wait_status_event("connected again", |s| {
            s.stage == Stage::Connected && s.updated_at.0 >= synced.status.updated_at.0
        })
        .await;
    drop(shell);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_service_crash_the_connection_is_restored_and_the_shell_is_told() {
    let mut h = Harness::start().await;
    let shell = Shell::ready(shell_config(&h.pipe)).await;
    shell.import_and_select(&trojan_link()).await;
    shell.ok(Request::Connect).await;
    shell
        .wait_status_event("connected", |s| s.stage == Stage::Connected)
        .await;
    shell.rec.clear();

    // The service goes away without its orderly stop (its core dies with it) and comes back
    // on the same pipe name.
    drop(h.svc.take());
    h.world.kill_all_cores();
    let starts = h.world.starts.load(Ordering::SeqCst);
    let mut cfg = crate::common::config(&h.dir, &h.pipe, &h.me);
    cfg.data_dir = h.data();
    let deadline = Instant::now() + PATIENCE;
    let svc = loop {
        match qz_service::start(cfg.clone(), crate::common::deps(&h.world)).await {
            Ok(svc) => break svc,
            Err(e) => {
                assert!(Instant::now() < deadline, "no restart: {e:?}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    };
    h.svc = Some(svc);

    shell.wait_synced(1).await;
    assert!(
        wait_until(PATIENCE, || shell.rec.alerts("SERVICE_RESTARTED") == 1).await,
        "the restored connection was not announced"
    );
    shell
        .wait_status_event("connected again", |s| s.stage == Stage::Connected)
        .await;
    assert!(h.world.starts.load(Ordering::SeqCst) > starts);
    drop(shell);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn events_reach_every_connected_shell() {
    let h = Harness::start().await;
    let a = Shell::ready(shell_config(&h.pipe)).await;
    let b = Shell::ready(shell_config(&h.pipe)).await;
    assert!(wait_until(PATIENCE, || h.svc.as_ref().unwrap().client_count() == 2).await);

    // One interface acts; both see the results.
    let line = a.import_and_select(&trojan_link()).await;
    a.ok(Request::Connect).await;
    for shell in [&a, &b] {
        shell
            .wait_status_event("connected", |s| {
                s.stage == Stage::Connected && s.active_line.as_ref() == Some(&line)
            })
            .await;
    }
    let renamed = "改过的名字";
    b.ok(Request::RenameLine {
        line_id: line.clone(),
        name: renamed.to_owned(),
    })
    .await;
    let list = a.lines().await;
    for shell in [&a, &b] {
        assert!(
            wait_until(PATIENCE, || shell
                .rec
                .line_lists()
                .last()
                .is_some_and(|l| l.revision == list.revision))
            .await
        );
        assert_eq!(shell.rec.line_lists().last(), Some(&list));
        assert_eq!(
            shell.rec.line_lists().last().unwrap().lines[0].name,
            renamed
        );
    }
    // Both received the same status sequence from the moment both were connected.
    let stages = |s: &Shell| -> Vec<Stage> {
        s.rec
            .stages()
            .into_iter()
            .skip_while(|st| *st != Stage::Starting)
            .collect()
    };
    assert_eq!(stages(&a), stages(&b));
    assert_eq!(stages(&a), vec![Stage::Starting, Stage::Connected]);
    // Activity entries go to both as well.
    let activity = |s: &Shell| {
        s.rec
            .events()
            .iter()
            .filter(|e| matches!(e, Event::Activity { .. }))
            .count()
    };
    assert!(
        wait_until(PATIENCE, || activity(&a) > 0
            && activity(&a) == activity(&b))
        .await
    );
    drop(a);
    drop(b);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_shell_that_stops_reading_does_not_hold_up_the_other() {
    let h = Harness::start_with(|cfg| {
        cfg.clients.queue = 8;
        cfg.clients.io_timeout = Duration::from_secs(1);
    })
    .await;
    let active = Shell::ready(shell_config(&h.pipe)).await;
    let stalled_rec = Arc::new(Recorder::default());
    let stalled = Shell::start_with(shell_config(&h.pipe), stalled_rec.clone());
    stalled.wait_synced(1).await;
    assert!(wait_until(PATIENCE, || h.svc.as_ref().unwrap().client_count() == 2).await);
    let line = active.import_and_select(&trojan_link()).await;
    assert!(
        wait_until(PATIENCE, || stalled_rec
            .line_lists()
            .last()
            .is_some_and(|l| l.selected.as_ref() == Some(&line)))
        .await
    );

    // The second interface stops taking events (its sink blocks); its link fills up behind it.
    stalled_rec.stall.store(true, Ordering::SeqCst);
    let lists_before = active.rec.line_lists().len();
    let started = Instant::now();
    let mut slowest = Duration::ZERO;
    let mut i = 0u32;
    while h.svc.as_ref().unwrap().client_count() > 1 {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the stalled interface was never dropped"
        );
        i += 1;
        let t = Instant::now();
        active
            .ok(Request::RenameLine {
                line_id: line.clone(),
                name: format!("{}{i}", "名字很长的测试线路".repeat(5)),
            })
            .await;
        slowest = slowest.max(t.elapsed());
    }
    // The reading interface was answered promptly throughout and missed no update.
    assert!(
        slowest < Duration::from_secs(2),
        "slowest answer {slowest:?}"
    );
    let last = active.lines().await;
    assert!(
        wait_until(PATIENCE, || active
            .rec
            .line_lists()
            .last()
            .is_some_and(|l| l.revision == last.revision))
        .await
    );
    let revisions: Vec<u64> = active.rec.line_lists().iter().map(|l| l.revision).collect();
    assert!(
        revisions.windows(2).all(|w| w[1] > w[0]),
        "out of order: {revisions:?}"
    );
    assert!(
        revisions.len() - lists_before >= i as usize,
        "{} renames, {} line lists",
        i,
        revisions.len() - lists_before
    );
    assert_eq!(active.ok(Request::Ping).await, Response::Pong);
    // The import made this account the manager; the changed access was published once more.
    active.rec.assert_ready_then_managed();

    // Once the stalled interface reads again it notices it was dropped, reconnects and
    // catches up with a fresh sync.
    stalled_rec.stall.store(false, Ordering::SeqCst);
    stalled.wait_synced(2).await;
    stalled.wait_state(LinkState::Ready).await;
    assert!(stalled_rec.states().contains(&LinkState::Connecting));
    assert_eq!(
        stalled_rec.synced().pop().unwrap().lines.revision,
        last.revision
    );
    drop(active);
    drop(stalled);
    h.stop().await;
}
