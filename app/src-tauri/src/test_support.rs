//! Test fixtures and an in-process fake service on a pipe with a random name.
//!
//! The fake pipe is owned by the test user (the real service's pipe is owned by SYSTEM or
//! Administrators); the client under test is configured to trust exactly that owner, so the
//! identity check stays active. The real service pipe name is never used.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qz_proto::{
    AccessInfo, AccessLevel, Alert, ClientMessage, ErrorCode, ErrorInfo, Event, Health, Level,
    LineId, LineKind, LineList, LineSource, LineSummary, LineVerification, LineVerifyMode,
    PROTOCOL_VERSION, Preferences, PreferencesView, ProtocolVersion, Rejected, Request, Response,
    ServerMessage, ServiceInfo, Stage, StatusSnapshot, SwitchMode, Theme, Timestamp,
    UnusableReason, Welcome, accept_hello,
};
use qz_winsvc::pipe::security::CLIENT_ACCESS_MASK;
use qz_winsvc::pipe::{
    ConnectionLimits, LengthPrefixed, PipeSecurity, PipeServer, PipeServerConfig, ServerConnection,
    ServerPolicy,
};
use qz_winsvc::{Sid, current_user_sid};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::service::session::LinkConfig;

pub const FAKE_SERVICE_VERSION: &str = "0.0.0-test";

pub fn now() -> Timestamp {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    Timestamp(ms)
}

pub fn snapshot(stage: Stage, health: Health, selected: Option<&str>) -> StatusSnapshot {
    let selected = selected.map(|s| LineId::new(s).unwrap());
    StatusSnapshot {
        stage,
        health,
        active_line: if stage == Stage::Connected {
            selected.clone()
        } else {
            None
        },
        selected_line: selected,
        previous_line: None,
        connected_since: None,
        checking: false,
        switch_mode: SwitchMode::Seamless,
        loaded_switch_mode: None,
        switching_seamless: false,
        last_switch_closed: None,
        verification: None,
        restart: None,
        line_retry: None,
        failure: if stage == Stage::Failed {
            Some(qz_proto::FailureReason::CoreFailed)
        } else {
            None
        },
        failure_detail: None,
        foreign_core: false,
        foreign_core_process: None,
        direct_program_count: 0,
        notices: Vec::new(),
        updated_at: now(),
    }
}

pub fn line(id: &str, name: &str, usable: bool) -> LineSummary {
    LineSummary {
        id: LineId::new(id).unwrap(),
        name: name.to_owned(),
        kind: LineKind::Vless,
        transport: None,
        server: "server.example:443".to_owned(),
        source: LineSource::Manual,
        pinned: false,
        usable,
        unusable_reason: if usable {
            None
        } else {
            Some(UnusableReason::MissingSecret)
        },
        has_secret: usable,
        insecure_tls: false,
        verification: LineVerification {
            mode: LineVerifyMode::Learn,
            via_relay: false,
            remembered_exit: None,
            remembered_at: None,
        },
        last_check: None,
    }
}

pub fn line_list(lines: Vec<LineSummary>, selected: Option<&str>) -> LineList {
    LineList {
        revision: 1,
        selected: selected.map(|s| LineId::new(s).unwrap()),
        lines,
        subscriptions: Vec::new(),
    }
}

pub fn preferences(close_to_tray: bool) -> PreferencesView {
    PreferencesView {
        revision: 1,
        preferences: Preferences {
            theme: Theme::System,
            close_to_tray,
            launch_at_login: false,
            connect_on_launch: false,
            switch_mode: SwitchMode::Seamless,
            hide_after_connect: false,
        },
        troubleshoot_until: None,
    }
}

pub fn alert(level: Level) -> Alert {
    Alert {
        code: "RECOVERED".to_owned(),
        level,
        title: "测试提醒".to_owned(),
        message: "服务写好的原文。".to_owned(),
        at: now(),
        offer_switch: None,
        line_id: None,
    }
}

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A pipe name no other test (and never the real service) uses.
pub fn unique_pipe_name() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!(
        r"\\.\pipe\qz-shell-test-{}-{}-{}",
        std::process::id(),
        nanos,
        COUNTER.fetch_add(1, Ordering::SeqCst)
    )
}

/// Client configuration that trusts only pipes owned by the test user.
pub fn client_config(pipe_name: &str) -> LinkConfig {
    LinkConfig {
        pipe_name: pipe_name.to_owned(),
        policy: ServerPolicy::owned_by(current_user_sid().unwrap()),
        connect_timeout: Duration::from_secs(2),
        handshake_timeout: Duration::from_secs(5),
        io_timeout: Duration::from_secs(10),
        client_version: "0.0.0-shell-test".to_owned(),
        // Far beyond any test that is not about the heartbeat.
        heartbeat_interval: Duration::from_secs(600),
        heartbeat_timeout: Duration::from_secs(5),
        sync_timeout: Duration::from_secs(5),
    }
}

/// How the fake answers the hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handshake {
    Accept,
    /// Answers with a welcome for another major version.
    WrongMajor,
    /// Answers with a rejection (version mismatch) and hangs up.
    Reject,
}

#[derive(Debug, Clone)]
pub struct Script {
    pub handshake: Handshake,
    /// `prepare_quit` is answered after this delay; `None` never answers it.
    pub quit_delay: Option<Duration>,
    pub close_to_tray: bool,
    /// After the handshake and `get_access`, read requests but never answer (a hung service).
    pub mute: bool,
    /// The access level `get_access` reports; a guest is refused everything but the
    /// handshake, `ping`, `get_status` and `get_access`.
    pub access: AccessLevel,
    /// A danger in effect: `get_status` reports it, and, as the service does, a connection
    /// with full access gets this alert once, right after the answer to its first
    /// `get_status`.
    pub danger: Option<Alert>,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            handshake: Handshake::Accept,
            quit_delay: Some(Duration::from_millis(50)),
            close_to_tray: true,
            mute: false,
            access: AccessLevel::Full,
            danger: None,
        }
    }
}

#[derive(Default)]
struct Control {
    /// Request types received, in order.
    requests: Mutex<Vec<String>>,
    /// Event senders of the connected clients.
    clients: Mutex<Vec<mpsc::Sender<Event>>>,
    /// Cancelling it drops every connected client.
    generation: Mutex<CancellationToken>,
    hellos: AtomicU32,
    /// Overrides the script's access level once set (`set_access`).
    access: Mutex<Option<AccessLevel>>,
}

/// A fake service serving one pipe until dropped.
pub struct FakeService {
    pub name: String,
    control: Arc<Control>,
    shutdown: CancellationToken,
}

impl FakeService {
    pub async fn start(script: Script) -> Self {
        Self::start_on(unique_pipe_name(), script).await
    }

    pub async fn start_on(name: String, script: Script) -> Self {
        let me = current_user_sid().unwrap();
        let config = PipeServerConfig {
            name: name.clone(),
            security: PipeSecurity::Sddl(test_sddl(&me)),
            max_connections: 4,
            limits: ConnectionLimits {
                max_frame_len: qz_proto::MAX_FRAME_LEN,
                idle_timeout: Some(Duration::from_secs(120)),
                io_timeout: Duration::from_secs(30),
            },
            handshake_timeout: Duration::from_secs(30),
            shutdown_grace: Duration::from_millis(200),
        };
        let server = PipeServer::bind(config, Arc::new(LengthPrefixed)).unwrap();
        let control = Arc::new(Control::default());
        let shutdown = CancellationToken::new();
        let handler_control = control.clone();
        let handler = move |conn: ServerConnection| {
            serve_client(conn, script.clone(), handler_control.clone())
        };
        tokio::spawn(server.serve(handler, shutdown.clone()));
        Self {
            name,
            control,
            shutdown,
        }
    }

    /// Request types received so far.
    pub fn requests(&self) -> Vec<String> {
        self.control.requests.lock().unwrap().clone()
    }

    /// Changes the access level and tells every connected client, as the service does.
    pub async fn set_access(&self, level: AccessLevel) {
        *self.control.access.lock().unwrap() = Some(level);
        self.push(Event::AccessChanged {
            access: AccessInfo {
                level,
                managed: true,
                shared_control: false,
            },
        })
        .await;
    }

    pub fn hellos(&self) -> u32 {
        self.control.hellos.load(Ordering::SeqCst)
    }

    /// Pushes an event to every connected client.
    pub async fn push(&self, event: Event) {
        let clients = self.control.clients.lock().unwrap().clone();
        for client in clients {
            let _ = client.send(event.clone()).await;
        }
    }

    /// Hangs up on every connected client (the pipe stays available for reconnecting).
    pub fn drop_clients(&self) {
        let mut generation = self.control.generation.lock().unwrap();
        generation.cancel();
        *generation = CancellationToken::new();
        self.control.clients.lock().unwrap().clear();
    }
}

impl Drop for FakeService {
    fn drop(&mut self) {
        self.drop_clients();
        self.shutdown.cancel();
    }
}

/// Production DACL plus full control for the test user, owner = test user.
fn test_sddl(me: &Sid) -> String {
    format!(
        "O:{me}D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{me})(A;;0x{CLIENT_ACCESS_MASK:x};;;IU)S:(ML;;NW;;;ME)"
    )
}

async fn send(conn: &mut ServerConnection, message: &ServerMessage) -> bool {
    let frame = message.to_frame().unwrap();
    // The send future borrows `frame`; bind its result so it ends before `frame` is wiped,
    // in every edition.
    let sent = conn.send(&frame[qz_proto::limits::HEADER_LEN..]).await;
    sent.is_ok()
}

async fn serve_client(mut conn: ServerConnection, script: Script, control: Arc<Control>) {
    let Ok(Some(first)) = conn.recv().await else {
        return;
    };
    let Ok(ClientMessage::Hello(hello)) =
        ClientMessage::from_json(std::str::from_utf8(&first).unwrap())
    else {
        return;
    };
    control.hellos.fetch_add(1, Ordering::SeqCst);
    let info = ServiceInfo {
        service_version: FAKE_SERVICE_VERSION.to_owned(),
        sing_box_version: None,
    };
    match script.handshake {
        Handshake::Accept => {
            let welcome = accept_hello(&hello, &info).unwrap();
            if !send(&mut conn, &ServerMessage::Welcome(welcome)).await {
                return;
            }
        }
        Handshake::WrongMajor => {
            let welcome = Welcome {
                protocol: ProtocolVersion {
                    major: PROTOCOL_VERSION.major + 1,
                    minor: 0,
                },
                service_version: FAKE_SERVICE_VERSION.to_owned(),
                sing_box_version: None,
                max_frame_len: 1024 * 1024,
            };
            let _ = send(&mut conn, &ServerMessage::Welcome(welcome)).await;
            // Keep the pipe open; the client must hang up by itself.
            tokio::time::sleep(Duration::from_secs(5)).await;
            return;
        }
        Handshake::Reject => {
            let rejected = Rejected {
                error: ErrorInfo::new(ErrorCode::VersionMismatch),
                service_protocol: PROTOCOL_VERSION,
                service_version: FAKE_SERVICE_VERSION.to_owned(),
            };
            let _ = send(&mut conn, &ServerMessage::Rejected(rejected)).await;
            return;
        }
    }

    let (event_tx, mut event_rx) = mpsc::channel(64);
    control.clients.lock().unwrap().push(event_tx);
    let hang_up = control.generation.lock().unwrap().clone();
    let mut danger_replayed = false;
    loop {
        tokio::select! {
            _ = hang_up.cancelled() => return,
            event = event_rx.recv() => {
                let Some(event) = event else { return };
                if !send(&mut conn, &ServerMessage::Event { event }).await {
                    return;
                }
            }
            frame = conn.recv() => {
                let Ok(Some(frame)) = frame else { return };
                let Ok(ClientMessage::Request { id, request }) =
                    ClientMessage::from_json(std::str::from_utf8(&frame).unwrap())
                else {
                    continue;
                };
                let name = serde_json::to_value(&request).unwrap()["type"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                control.requests.lock().unwrap().push(name.clone());
                // A hung service: it still tells its access (so the link becomes ready), then
                // never answers again.
                if script.mute && name != "get_access" {
                    continue;
                }
                let level = control.access.lock().unwrap().unwrap_or(script.access);
                let guest = level == AccessLevel::Guest;
                let reply = match request {
                    Request::Ping => Some(Ok(Response::Pong)),
                    Request::GetAccess => Some(Ok(Response::Access {
                        access: AccessInfo {
                            level,
                            managed: true,
                            shared_control: false,
                        },
                    })),
                    Request::GetStatus if guest => Some(Ok(Response::Status {
                        snapshot: Box::new(snapshot(Stage::Connected, Health::Gray, None)),
                    })),
                    _ if guest => Some(Err(ErrorInfo::new(ErrorCode::NotAuthorized))),
                    Request::GetStatus if script.danger.is_some() => Some(Ok(Response::Status {
                        snapshot: Box::new(snapshot(Stage::Connected, Health::Red, Some("a"))),
                    })),
                    Request::GetStatus => Some(Ok(Response::Status {
                        snapshot: Box::new(snapshot(Stage::Idle, Health::Gray, Some("a"))),
                    })),
                    Request::ListLines => Some(Ok(Response::Lines {
                        list: line_list(vec![line("a", "示例线路", true)], Some("a")),
                    })),
                    Request::GetPreferences => Some(Ok(Response::Preferences {
                        preferences: preferences(script.close_to_tray),
                    })),
                    Request::PrepareQuit => match script.quit_delay {
                        Some(delay) => {
                            tokio::time::sleep(delay).await;
                            Some(Ok(Response::Ack))
                        }
                        None => None,
                    },
                    // Never answered: lets tests run into the request timeout.
                    Request::Connect => None,
                    Request::Disconnect => Some(Ok(Response::Ack)),
                    _ => Some(Err(ErrorInfo::with_message(ErrorCode::Busy, "服务给的原文"))),
                };
                let replay = (name == "get_status" && !guest && !danger_replayed)
                    .then(|| script.danger.clone())
                    .flatten();
                let message = match reply {
                    Some(Ok(response)) => ServerMessage::Response { id, response },
                    Some(Err(error)) => ServerMessage::Failure { id: Some(id), error },
                    None => continue,
                };
                if !send(&mut conn, &message).await {
                    return;
                }
                if let Some(alert) = replay {
                    danger_replayed = true;
                    let event = Event::Alert { alert };
                    if !send(&mut conn, &ServerMessage::Event { event }).await {
                        return;
                    }
                }
            }
        }
    }
}

/// Polls `check` until it holds or `limit` passes.
pub async fn wait_until(limit: Duration, mut check: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < deadline {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    check()
}

pub fn status_event(stage: Stage, health: Health) -> Event {
    Event::Status {
        snapshot: Box::new(snapshot(stage, health, Some("a"))),
    }
}
