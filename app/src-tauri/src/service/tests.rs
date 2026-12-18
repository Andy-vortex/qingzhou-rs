//! Link tests against an in-process fake service on a randomly named pipe.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use qz_proto::{
    AccessLevel, ErrorCode, Event, Health, Level, LineId, Request, Response, Stage, StatusSnapshot,
};

use super::quit::{QuitOutcome, prepare_quit};
use super::session::{LinkConfig, open};
use super::supervisor::{Link, LinkSink, Synced, run};
use super::{RequestError, ShellErrorCode};
use crate::link::{AttemptFailure, Backoff, LinkState, LinkView};
use crate::test_support::{
    FAKE_SERVICE_VERSION, FakeService, Handshake, Script, alert, client_config, status_event,
    unique_pipe_name, wait_until,
};

const SHORT: Duration = Duration::from_millis(300);
const PATIENCE: Duration = Duration::from_secs(10);

#[tokio::test(flavor = "multi_thread")]
async fn handshake_succeeds_and_requests_round_trip() {
    let fake = FakeService::start(Script::default()).await;
    let (session, _events) = open(&client_config(&fake.name)).await.unwrap();
    assert_eq!(session.service_version(), FAKE_SERVICE_VERSION);
    assert_eq!(
        session.request(Request::Ping, SHORT * 10).await,
        Ok(Response::Pong)
    );
    assert_eq!(fake.hellos(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn incompatible_versions_are_reported_with_the_service_version() {
    for handshake in [Handshake::WrongMajor, Handshake::Reject] {
        let fake = FakeService::start(Script {
            handshake,
            ..Script::default()
        })
        .await;
        let failure = open(&client_config(&fake.name)).await.err();
        assert_eq!(
            failure,
            Some(AttemptFailure::Incompatible {
                service_version: Some(FAKE_SERVICE_VERSION.to_owned())
            }),
            "{handshake:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_pipe_is_unavailable() {
    let failure = open(&client_config(&unique_pipe_name())).await.err();
    assert_eq!(failure, Some(AttemptFailure::Unavailable));
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_time_out() {
    let fake = FakeService::start(Script::default()).await;
    let (session, _events) = open(&client_config(&fake.name)).await.unwrap();
    let started = Instant::now();
    let result = session.request(Request::Connect, SHORT).await;
    assert_eq!(result, Err(RequestError::shell(ShellErrorCode::Timeout)));
    assert!(started.elapsed() < SHORT * 5);
    // The link is still usable afterwards.
    assert_eq!(
        session.request(Request::Ping, PATIENCE).await,
        Ok(Response::Pong)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn service_failures_pass_through_unchanged() {
    let fake = FakeService::start(Script::default()).await;
    let (session, _events) = open(&client_config(&fake.name)).await.unwrap();
    let result = session
        .request(
            Request::SelectLine {
                line_id: LineId::new("a").unwrap(),
            },
            PATIENCE,
        )
        .await;
    match result {
        Err(RequestError::Service { error }) => {
            assert_eq!(error.code, ErrorCode::Busy);
            assert_eq!(error.message, "服务给的原文");
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_requests_are_not_sent() {
    let fake = FakeService::start(Script::default()).await;
    let (session, _events) = open(&client_config(&fake.name)).await.unwrap();
    let too_long = Request::RenameLine {
        line_id: LineId::new("a").unwrap(),
        name: "名".repeat(10_000),
    };
    assert_eq!(
        session.request(too_long, PATIENCE).await,
        Err(RequestError::shell(ShellErrorCode::InvalidRequest))
    );
    assert_eq!(
        session.request(Request::Ping, PATIENCE).await,
        Ok(Response::Pong)
    );
    assert_eq!(fake.requests(), vec!["ping".to_owned()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_requests_end_as_unavailable_when_the_link_drops() {
    let fake = FakeService::start(Script::default()).await;
    let (session, _events) = open(&client_config(&fake.name)).await.unwrap();
    let session = Arc::new(session);
    let waiting = {
        let session = session.clone();
        tokio::spawn(async move { session.request(Request::Connect, PATIENCE).await })
    };
    assert!(wait_until(PATIENCE, || fake.requests().contains(&"connect".to_owned())).await);
    let started = Instant::now();
    fake.drop_clients();
    let result = waiting.await.unwrap();
    assert_eq!(
        result,
        Err(RequestError::shell(ShellErrorCode::ServiceUnavailable))
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(wait_until(PATIENCE, || !session.is_open()).await);
    assert_eq!(
        session.request(Request::Ping, PATIENCE).await,
        Err(RequestError::shell(ShellErrorCode::ServiceUnavailable))
    );
}

#[derive(Default)]
struct Recorder {
    links: Mutex<Vec<LinkView>>,
    synced: Mutex<Vec<Synced>>,
    events: Mutex<Vec<Event>>,
    guest_synced: Mutex<Vec<StatusSnapshot>>,
    /// What reached the sink, in order: "synced", or the event's alert code.
    order: Mutex<Vec<String>>,
}

impl LinkSink for Recorder {
    fn link_changed(&self, view: LinkView) {
        self.links.lock().unwrap().push(view);
    }
    fn synced(&self, synced: Synced) {
        self.order.lock().unwrap().push("synced".to_owned());
        self.synced.lock().unwrap().push(synced);
    }
    fn guest_synced(&self, status: StatusSnapshot) {
        self.guest_synced.lock().unwrap().push(status);
    }
    fn event(&self, event: Event) {
        if let Event::Alert { alert } = &event {
            self.order.lock().unwrap().push(alert.code.clone());
        }
        self.events.lock().unwrap().push(event);
    }
}

impl Recorder {
    fn states(&self) -> Vec<LinkState> {
        self.links.lock().unwrap().iter().map(|v| v.state).collect()
    }
    fn last_state(&self) -> Option<LinkState> {
        self.states().last().copied()
    }
    fn synced_count(&self) -> usize {
        self.synced.lock().unwrap().len()
    }
}

fn fast_backoff() -> Backoff {
    Backoff {
        initial: Duration::from_millis(50),
        max: Duration::from_millis(200),
        jitter_percent: 0,
    }
}

fn start_supervisor(name: &str) -> (Arc<Link>, Arc<Recorder>) {
    start_supervisor_with(client_config(name))
}

fn start_supervisor_with(config: LinkConfig) -> (Arc<Link>, Arc<Recorder>) {
    let link = Link::new();
    let recorder = Arc::new(Recorder::default());
    tokio::spawn(run(link.clone(), config, recorder.clone(), fast_backoff()));
    (link, recorder)
}

fn quick_heartbeat(name: &str) -> LinkConfig {
    LinkConfig {
        heartbeat_interval: Duration::from_millis(200),
        heartbeat_timeout: Duration::from_millis(300),
        sync_timeout: Duration::from_millis(300),
        ..client_config(name)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pings_continue_while_the_service_only_sends_events() {
    // The service drops clients it hears nothing from, even while it is sending events.
    let fake = FakeService::start(Script::default()).await;
    let (link, recorder) = start_supervisor_with(quick_heartbeat(&fake.name));
    assert!(wait_until(PATIENCE, || recorder.synced_count() == 1).await);
    let pings = || fake.requests().iter().filter(|r| *r == "ping").count();
    let before = pings();
    // Events every 50 ms, far more often than the 200 ms heartbeat interval.
    for _ in 0..30 {
        fake.push(status_event(Stage::Idle, Health::Gray)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        pings() >= before + 3,
        "only {} pings while receiving",
        pings() - before
    );
    assert_eq!(fake.hellos(), 1);
    link.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_link_is_kept_alive_with_pings() {
    let fake = FakeService::start(Script::default()).await;
    let (link, recorder) = start_supervisor_with(quick_heartbeat(&fake.name));
    assert!(wait_until(PATIENCE, || recorder.synced_count() == 1).await);
    let pings = || fake.requests().iter().filter(|r| *r == "ping").count();
    assert!(wait_until(PATIENCE, || pings() >= 2).await);
    assert_eq!(link.view().state, LinkState::Ready);
    assert_eq!(
        fake.hellos(),
        1,
        "an answered ping must not cause a reconnect"
    );
    link.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn hung_service_is_detected_by_the_heartbeat_and_reconnected() {
    let fake = FakeService::start(Script {
        mute: true,
        ..Script::default()
    })
    .await;
    let (link, recorder) = start_supervisor_with(quick_heartbeat(&fake.name));
    assert!(wait_until(PATIENCE, || recorder.last_state() == Some(LinkState::Ready)).await);

    // A request from the frontend is waiting when the link is declared dead.
    let waiting = {
        let link = link.clone();
        tokio::spawn(async move {
            link.request(Request::Connect, Duration::from_secs(60))
                .await
        })
    };
    let started = Instant::now();
    assert!(
        wait_until(PATIENCE, || fake.hellos() >= 2).await,
        "no reconnect"
    );
    assert!(fake.requests().contains(&"ping".to_owned()));
    assert_eq!(
        waiting.await.unwrap(),
        Err(RequestError::shell(ShellErrorCode::ServiceUnavailable))
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(recorder.states().contains(&LinkState::Connecting));
    link.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_syncs_forwards_events_and_reconnects() {
    let fake = FakeService::start(Script::default()).await;
    let (link, recorder) = start_supervisor(&fake.name);

    assert!(wait_until(PATIENCE, || recorder.synced_count() == 1).await);
    assert_eq!(link.view().state, LinkState::Ready);
    assert_eq!(
        link.view().service_version.as_deref(),
        Some(FAKE_SERVICE_VERSION)
    );
    let first = recorder.synced.lock().unwrap()[0].clone();
    assert_eq!(first.status.stage, Stage::Idle);
    assert_eq!(first.lines.lines.len(), 1);

    // Events arrive unchanged and in order.
    let pushed = vec![
        status_event(Stage::Starting, Health::Gray),
        Event::Alert {
            alert: alert(Level::Danger),
        },
    ];
    for event in &pushed {
        fake.push(event.clone()).await;
    }
    assert!(wait_until(PATIENCE, || recorder.events.lock().unwrap().len() == 2).await);
    assert_eq!(*recorder.events.lock().unwrap(), pushed);

    // The service hangs up: back to connecting, then ready again with a fresh sync.
    fake.drop_clients();
    assert!(wait_until(PATIENCE, || recorder.synced_count() == 2).await);
    assert_eq!(link.view().state, LinkState::Ready);
    // The initial "connecting" is the link's starting value, so it is not announced again.
    let states = recorder.states();
    assert_eq!(
        states,
        vec![LinkState::Ready, LinkState::Connecting, LinkState::Ready]
    );
    assert_eq!(fake.hellos(), 2);
    link.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_reports_unavailable_then_connects_when_the_service_appears() {
    let name = unique_pipe_name();
    let (link, recorder) = start_supervisor(&name);
    assert!(
        wait_until(PATIENCE, || recorder.last_state()
            == Some(LinkState::Unavailable))
        .await
    );
    assert_eq!(
        link.request(Request::Ping, SHORT).await,
        Err(RequestError::shell(ShellErrorCode::ServiceUnavailable))
    );
    let _fake = FakeService::start_on(name, Script::default()).await;
    link.retry_now();
    assert!(wait_until(PATIENCE, || recorder.last_state() == Some(LinkState::Ready)).await);
    assert_eq!(
        link.request(Request::Ping, PATIENCE).await,
        Ok(Response::Pong)
    );
    link.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_reports_incompatible_service() {
    let fake = FakeService::start(Script {
        handshake: Handshake::WrongMajor,
        ..Script::default()
    })
    .await;
    let (link, recorder) = start_supervisor(&fake.name);
    assert!(
        wait_until(PATIENCE, || recorder.last_state()
            == Some(LinkState::Incompatible))
        .await
    );
    assert_eq!(
        link.view().service_version.as_deref(),
        Some(FAKE_SERVICE_VERSION)
    );
    assert_eq!(
        link.request(Request::Ping, SHORT).await,
        Err(RequestError::shell(ShellErrorCode::IncompatibleService))
    );
    link.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn quit_waits_for_the_acknowledgement_and_sends_nothing_else() {
    let fake = FakeService::start(Script {
        quit_delay: Some(Duration::from_millis(400)),
        ..Script::default()
    })
    .await;
    let (link, recorder) = start_supervisor(&fake.name);
    assert!(wait_until(PATIENCE, || recorder.synced_count() == 1).await);
    let started = Instant::now();
    assert_eq!(
        prepare_quit(&link, PATIENCE).await,
        QuitOutcome::Acknowledged
    );
    assert!(started.elapsed() >= Duration::from_millis(400));
    assert_eq!(
        fake.requests(),
        vec![
            "get_access",
            "get_status",
            "list_lines",
            "get_preferences",
            "prepare_quit"
        ]
    );
    link.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn quit_gives_up_after_its_time_limit() {
    let fake = FakeService::start(Script {
        quit_delay: None,
        ..Script::default()
    })
    .await;
    let (link, recorder) = start_supervisor(&fake.name);
    assert!(wait_until(PATIENCE, || recorder.synced_count() == 1).await);
    let started = Instant::now();
    assert_eq!(prepare_quit(&link, SHORT).await, QuitOutcome::TimedOut);
    assert!(started.elapsed() < SHORT * 5);
    link.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_to_tray_sends_nothing_to_the_service() {
    use super::quit::{CloseAction, close_action};
    let fake = FakeService::start(Script {
        close_to_tray: true,
        ..Script::default()
    })
    .await;
    let (link, recorder) = start_supervisor(&fake.name);
    assert!(wait_until(PATIENCE, || recorder.synced_count() == 1).await);
    let prefs = recorder.synced.lock().unwrap()[0]
        .preferences
        .preferences
        .clone();
    assert_eq!(close_action(Some(&prefs)), CloseAction::HideToTray);
    tokio::time::sleep(SHORT).await;
    assert!(!fake.requests().contains(&"prepare_quit".to_owned()));

    let quitting = FakeService::start(Script {
        close_to_tray: false,
        ..Script::default()
    })
    .await;
    let (link2, recorder2) = start_supervisor(&quitting.name);
    assert!(wait_until(PATIENCE, || recorder2.synced_count() == 1).await);
    let prefs = recorder2.synced.lock().unwrap()[0]
        .preferences
        .preferences
        .clone();
    assert_eq!(close_action(Some(&prefs)), CloseAction::Quit);
    link.stop();
    link2.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn stopping_closes_the_link() {
    let fake = FakeService::start(Script::default()).await;
    let (link, recorder) = start_supervisor(&fake.name);
    assert!(wait_until(PATIENCE, || recorder.synced_count() == 1).await);
    assert_eq!(link.view().state, LinkState::Ready);
    link.stop();
    // Right away, not only once the supervisor task notices.
    assert_eq!(
        link.view(),
        LinkView {
            state: LinkState::Unavailable,
            service_version: None,
            access: None
        }
    );
    assert_eq!(
        link.request(Request::Ping, SHORT).await,
        Err(RequestError::shell(ShellErrorCode::ServiceUnavailable))
    );
    assert_eq!(prepare_quit(&link, SHORT).await, QuitOutcome::NotConnected);
    // The supervisor ends and tells the sink; nothing revives the link afterwards.
    assert!(
        wait_until(PATIENCE, || recorder.last_state()
            == Some(LinkState::Unavailable))
        .await
    );
    link.retry_now();
    tokio::time::sleep(SHORT).await;
    assert_eq!(link.view().state, LinkState::Unavailable);
    assert_eq!(fake.hellos(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_guest_syncs_the_status_only_and_follows_access_changes() {
    let fake = FakeService::start(Script {
        access: AccessLevel::Guest,
        ..Script::default()
    })
    .await;
    let (link, recorder) = start_supervisor(&fake.name);
    assert!(
        wait_until(PATIENCE, || recorder.guest_synced.lock().unwrap().len()
            == 1)
        .await
    );
    let view = link.view();
    assert_eq!(view.state, LinkState::Ready);
    assert!(view.is_guest());
    // Ready is announced together with the access level.
    assert!(
        recorder
            .links
            .lock()
            .unwrap()
            .iter()
            .all(|v| v.state != LinkState::Ready || v.access.is_some())
    );
    // Nothing a guest may not read was asked for.
    assert_eq!(fake.requests(), vec!["get_access", "get_status"]);
    assert_eq!(recorder.synced_count(), 0);

    // The manager shares control: the service says so, the shell syncs everything.
    fake.set_access(AccessLevel::Full).await;
    assert!(wait_until(PATIENCE, || recorder.synced_count() == 1).await);
    assert!(!link.view().is_guest());
    assert_eq!(link.view().access.map(|a| a.level), Some(AccessLevel::Full));
    // No polling: the access was not asked for again.
    assert_eq!(
        fake.requests()
            .iter()
            .filter(|r| *r == "get_access")
            .count(),
        1
    );

    // And back to guest: the link says so at once, the status is read again.
    fake.set_access(AccessLevel::Guest).await;
    assert!(wait_until(PATIENCE, || link.view().is_guest()).await);
    assert!(
        wait_until(PATIENCE, || recorder.guest_synced.lock().unwrap().len()
            == 2)
        .await
    );
    link.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_guest_quitting_sends_nothing() {
    let fake = FakeService::start(Script {
        access: AccessLevel::Guest,
        ..Script::default()
    })
    .await;
    let (link, recorder) = start_supervisor(&fake.name);
    assert!(
        wait_until(PATIENCE, || recorder.guest_synced.lock().unwrap().len()
            == 1)
        .await
    );
    // The shell's quit path asks this before it would send prepare_quit.
    assert!(!super::quit::quit_notifies_service(&link.view()));
    assert!(!fake.requests().contains(&"prepare_quit".to_owned()));
    link.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unchanged_access_is_not_published_again_but_any_change_is() {
    let fake = FakeService::start(Script::default()).await;
    let (link, recorder) = start_supervisor(&fake.name);
    assert!(wait_until(PATIENCE, || recorder.synced_count() == 1).await);
    let published = || recorder.links.lock().unwrap().len();
    let before = published();
    let same = link.view().access.unwrap_or_else(|| unreachable!());
    // The same access again: nothing new to tell, no new sync.
    fake.push(Event::AccessChanged { access: same }).await;
    fake.push(status_event(Stage::Idle, Health::Gray)).await;
    assert!(wait_until(PATIENCE, || recorder.events.lock().unwrap().len() >= 2).await);
    assert_eq!(published(), before);
    assert_eq!(recorder.synced_count(), 1);
    // Only the shared-control switch changed: published again (the frontend reads access from
    // the link), but the level is the same, so no new sync.
    let shared = qz_proto::AccessInfo {
        shared_control: !same.shared_control,
        ..same
    };
    fake.push(Event::AccessChanged { access: shared }).await;
    assert!(wait_until(PATIENCE, || published() == before + 1).await);
    assert_eq!(link.view().access, Some(shared));
    assert_eq!(recorder.synced_count(), 1);
    link.stop();
}

/// A danger alert as the service first sent it (code, time, offered line and line kept).
fn danger_in_effect() -> qz_proto::Alert {
    let mut a = alert(Level::Danger);
    a.code = "EXIT_LEAK".to_owned();
    a.title = "服务给的危险标题".to_owned();
    a.line_id = LineId::new("a").ok();
    a
}

/// The sink got the first sync, then the replayed alert; the toast that path leads to (the
/// same steps as `TauriSink::synced` and `TauriSink::event`) is the service's danger alert.
async fn assert_danger_replayed(recorder: &Recorder, expected: &qz_proto::Alert) {
    assert!(wait_until(PATIENCE, || recorder.order.lock().unwrap().len() >= 2).await);
    assert_eq!(
        *recorder.order.lock().unwrap(),
        vec!["synced".to_owned(), expected.code.clone()]
    );
    let synced_health = recorder.synced.lock().unwrap()[0].status.health;
    assert_eq!(synced_health, Health::Red);
    let alerts: Vec<qz_proto::Alert> = recorder
        .events
        .lock()
        .unwrap()
        .iter()
        .filter_map(|e| match e {
            Event::Alert { alert } => Some(alert.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(alerts, vec![expected.clone()]);
    let shown = crate::toast::shown_after(&[synced_health], &alerts);
    let Some(shown) = shown else {
        panic!("no toast after the replayed alert");
    };
    assert_eq!(shown.level, Level::Danger);
    assert_eq!(shown.title, expected.title);
    assert_eq!(shown.message, expected.message);
    assert_eq!(shown.at, Some(expected.at));
    assert_eq!(shown.auto_hide_ms, None);
}

/// Started again after a crash (`--hidden`): a new process, a new link. The alert the service
/// sends right after answering the first `get_status` is not lost while the sync is still
/// running, and it raises the danger toast with the service's own words.
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_restarted_after_a_crash_shows_the_danger_the_service_sends_again() {
    let danger = danger_in_effect();
    let fake = FakeService::start(Script {
        danger: Some(danger.clone()),
        ..Script::default()
    })
    .await;
    let (link, recorder) = start_supervisor(&fake.name);
    assert_danger_replayed(&recorder, &danger).await;
    // Once per connection: nothing more arrives on this link.
    tokio::time::sleep(SHORT).await;
    assert_eq!(recorder.order.lock().unwrap().len(), 2);
    link.stop();
}

/// Opened again by hand after quitting: the earlier shell's link is gone; the new one gets the
/// danger alert again, and so does a link that reconnects (each connection once).
#[tokio::test(flavor = "multi_thread")]
async fn a_shell_opened_again_shows_the_danger_the_service_sends_again() {
    let danger = danger_in_effect();
    let fake = FakeService::start(Script {
        danger: Some(danger.clone()),
        ..Script::default()
    })
    .await;
    let (first, first_recorder) = start_supervisor(&fake.name);
    assert_danger_replayed(&first_recorder, &danger).await;
    first.stop();
    assert!(wait_until(PATIENCE, || first.view().state == LinkState::Unavailable).await);

    let (again, recorder) = start_supervisor(&fake.name);
    assert_danger_replayed(&recorder, &danger).await;
    again.stop();
}

const PASSPHRASE: &str = "correct-horse-battery-staple-口令";
const BACKUP_TEXT: &str =
    "{\"format\":\"qingzhou-backup\",\"secret\":\"line-password-of-the-backup\"}";

fn backup_requests() -> Vec<Request> {
    vec![
        Request::ExportBackup {
            passphrase: Some(qz_proto::SecretText::new(PASSPHRASE)),
            ui: None,
        },
        Request::PreviewRestore {
            text: qz_proto::SecretText::new(BACKUP_TEXT),
            passphrase: Some(qz_proto::SecretText::new(PASSPHRASE)),
        },
    ]
}

fn assert_no_secret(what: &str, error: &RequestError) {
    for shown in [
        serde_json::to_string(error).unwrap_or_default(),
        format!("{error:?}"),
    ] {
        assert!(!shown.contains(PASSPHRASE), "{what}: {shown}");
        assert!(!shown.contains("line-password"), "{what}: {shown}");
    }
}

/// A passphrase or a backup's whole text goes to the service and nowhere else: when the
/// request is refused, times out, or the link is gone, the error the frontend gets (and its
/// debug form, which is what the shell logs) carries neither.
#[tokio::test(flavor = "multi_thread")]
async fn backup_secrets_never_reach_an_error() {
    // Refused by the service (the fake answers these with `busy`).
    let fake = FakeService::start(Script::default()).await;
    let (session, _events) = open(&client_config(&fake.name)).await.unwrap();
    for request in backup_requests() {
        let error = session.request(request, PATIENCE).await.unwrap_err();
        assert!(matches!(error, RequestError::Service { .. }));
        assert_no_secret("refused", &error);
    }
    // No answer in time.
    let mute = FakeService::start(Script {
        mute: true,
        ..Script::default()
    })
    .await;
    let (session, _events) = open(&client_config(&mute.name)).await.unwrap();
    for request in backup_requests() {
        let error = session.request(request, SHORT).await.unwrap_err();
        assert_eq!(error, RequestError::shell(ShellErrorCode::Timeout));
        assert_no_secret("timeout", &error);
    }
    // The link is gone.
    let link = Link::new();
    for request in backup_requests() {
        let error = link.request(request, SHORT).await.unwrap_err();
        assert_eq!(
            error,
            RequestError::shell(ShellErrorCode::ServiceUnavailable)
        );
        assert_no_secret("unavailable", &error);
    }
    // Refused before sending (over the protocol's limits): the error and the text the session
    // logs for it name the problem, not the content.
    let too_long = format!(
        "{}{BACKUP_TEXT}",
        "x".repeat(qz_proto::limits::MAX_IMPORT_TEXT_BYTES)
    );
    let oversized = qz_proto::ClientMessage::Request {
        id: qz_proto::RequestId(1),
        request: Request::PreviewRestore {
            text: qz_proto::SecretText::new(too_long.clone()),
            passphrase: Some(qz_proto::SecretText::new(PASSPHRASE)),
        },
    };
    let logged = match oversized.to_frame() {
        Ok(_) => panic!("an oversized backup was accepted"),
        Err(e) => e.to_string(),
    };
    assert!(
        !logged.contains(PASSPHRASE) && !logged.contains("line-password"),
        "{logged}"
    );
    let request = Request::PreviewRestore {
        text: qz_proto::SecretText::new(too_long),
        passphrase: Some(qz_proto::SecretText::new(PASSPHRASE)),
    };
    let error = session.request(request, SHORT).await.unwrap_err();
    assert_eq!(error, RequestError::shell(ShellErrorCode::InvalidRequest));
    assert_no_secret("too large", &error);
}
