//! Shared samples and fakes for the integration tests. Addresses are documentation ranges only.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use qz_engine::line::{ExitCheck, LineId, LineInfo};
use qz_engine::session::{
    Alert, BuiltConfig, Command, Completion, ConfigBuilder, ConfigText, ControllerReply,
    ControllerRequest, CoreConnection, CoreProcess, DefaultExplainer, EventLevel, EventSink,
    LineCatalog, Notice, ReadyOutcome, Session, SessionDeps, SessionOptions, SwitchMode, Ticket,
    VerifyOutcome,
};
use qz_engine::time::{ManualClock, Timestamp};
use qz_engine::verify::{Finding, Verdict, VerificationResult};

pub const FIXED_IP: &str = "203.0.113.10";
pub const RELAY_IP: &str = "198.51.100.20";
pub const DOMAIN_IP: &str = "192.0.2.77";
pub const REAL_IP: &str = "198.51.100.100";
pub const FOLLOWED_DOMAIN: &str = "line.example.net";

/// 2026-10-06T12:00:00Z
pub const T0: Timestamp = Timestamp(1_791_288_000_000);

pub fn a() -> LineId {
    LineId::new("line-a")
}

pub fn b() -> LineId {
    LineId::new("line-b")
}

/// A fixed-IP line whose server is its exit.
pub fn fixed_line() -> LineInfo {
    LineInfo {
        id: a(),
        name: "Line A".into(),
        server_ip: Some(FIXED_IP.into()),
        check: ExitCheck::FixedIp {
            ips: vec![FIXED_IP.into()],
        },
        server_is_relay: false,
    }
}

/// A follow-domain line reached through a relay.
pub fn domain_line() -> LineInfo {
    LineInfo {
        id: b(),
        name: "线路 B".into(),
        server_ip: Some(RELAY_IP.into()),
        check: ExitCheck::FollowDomain {
            domain: FOLLOWED_DOMAIN.into(),
            grace_minutes: 10,
        },
        server_is_relay: true,
    }
}

pub fn ok_result(line: &LineId, at: Timestamp) -> VerificationResult {
    VerificationResult {
        line_id: line.clone(),
        at,
        exit_ip: Some(if *line == a() {
            FIXED_IP.into()
        } else {
            DOMAIN_IP.into()
        }),
        domain_exit_ip: None,
        real_ip: Some(REAL_IP.into()),
        expected_ips: vec![],
        dns_through_tunnel: Some(true),
        dns_attempts: vec![],
        china_reachable: true,
        findings: vec![Finding::new("EXIT_OK", Verdict::Ok, "出口已核对")],
    }
}

pub fn result_with(
    line: &LineId,
    code: &str,
    verdict: Verdict,
    at: Timestamp,
) -> VerificationResult {
    let mut r = VerificationResult::with_findings(
        line.clone(),
        at,
        vec![Finding::new(code, verdict, code)],
    );
    r.china_reachable = true;
    r
}

// ------------------------------------------------------------------ session fakes

#[derive(Debug, Default)]
pub struct CoreState {
    pub alive: bool,
    pub ready: bool,
    pub starts: u32,
    pub stops: u32,
    pub checks: u32,
    pub exit: Option<i32>,
    pub check_error: Option<String>,
    pub hold_checks: bool,
    pub not_ready_on_start: bool,
    pub die_on_start_with: Option<i32>,
    pub start_error: Option<String>,
    pub tail: String,
    pub stop_forced: bool,
    pub stop_error: Option<String>,
    /// Stopping fails and leaves the core running.
    pub stop_keeps_alive: bool,
}

struct FakeCore(Arc<Mutex<CoreState>>);

impl CoreProcess for FakeCore {
    fn is_running(&self) -> bool {
        self.0.lock().unwrap().alive
    }
    fn exit_code(&self) -> Option<i32> {
        let s = self.0.lock().unwrap();
        if s.alive { None } else { s.exit }
    }
    fn start(&mut self, _config: &ConfigText) -> Result<(), String> {
        let mut s = self.0.lock().unwrap();
        assert!(!s.alive, "already running");
        if let Some(e) = s.start_error.clone() {
            return Err(e);
        }
        s.starts += 1;
        if let Some(code) = s.die_on_start_with {
            s.alive = false;
            s.exit = Some(code);
            return Ok(());
        }
        s.alive = true;
        s.ready = !s.not_ready_on_start;
        s.exit = None;
        Ok(())
    }
    fn recent_output(&self) -> String {
        self.0.lock().unwrap().tail.clone()
    }
}

struct FakeBuilder {
    builds: Arc<Mutex<Vec<(LineId, SwitchMode)>>>,
    error: Arc<Mutex<Option<String>>>,
    usable: Arc<Mutex<Vec<LineId>>>,
    load_limit: Arc<Mutex<Option<usize>>>,
    loaded_sets: Arc<Mutex<Vec<Vec<LineId>>>>,
}

impl ConfigBuilder for FakeBuilder {
    fn build(&mut self, line: &LineId, mode: SwitchMode) -> Result<BuiltConfig, String> {
        if let Some(e) = self.error.lock().unwrap().clone() {
            return Err(e);
        }
        self.builds.lock().unwrap().push((line.clone(), mode));
        // Like the real builder: the chosen line first, then the other usable lines up to the limit.
        let loaded = match mode {
            SwitchMode::Single => vec![line.clone()],
            SwitchMode::Hot => {
                let limit = self.load_limit.lock().unwrap().unwrap_or(usize::MAX);
                std::iter::once(line.clone())
                    .chain(
                        self.usable
                            .lock()
                            .unwrap()
                            .iter()
                            .filter(|l| *l != line)
                            .cloned(),
                    )
                    .take(limit)
                    .collect()
            }
        };
        self.loaded_sets.lock().unwrap().push(loaded.clone());
        Ok(BuiltConfig {
            text: ConfigText("{}".into()),
            loaded,
        })
    }
}

struct FakeLines {
    usable: Arc<Mutex<Vec<LineId>>>,
    names: Arc<Mutex<Vec<(LineId, String)>>>,
}

impl LineCatalog for FakeLines {
    fn usable_lines(&self) -> Vec<LineId> {
        self.usable.lock().unwrap().clone()
    }
    fn line_name(&self, line: &LineId) -> Option<String> {
        self.names
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == line)
            .map(|(_, n)| n.clone())
    }
}

#[derive(Clone, Debug)]
pub struct EventRecord {
    pub kind: String,
    pub message: String,
    pub data: Option<serde_json::Value>,
    pub level: EventLevel,
}

struct RecordingEvents(Arc<Mutex<Vec<EventRecord>>>);

impl EventSink for RecordingEvents {
    fn write(&self, kind: &str, message: &str, data: Option<serde_json::Value>, level: EventLevel) {
        self.0.lock().unwrap().push(EventRecord {
            kind: kind.into(),
            message: message.into(),
            data,
            level,
        });
    }
}

#[derive(Debug, Default)]
pub struct ControllerState {
    pub now: Option<String>,
    pub live: Vec<CoreConnection>,
    pub closed: Vec<String>,
    pub selections: Vec<String>,
    pub select_error: Option<String>,
    pub hold: bool,
    pub requests: u32,
    pub stuck_on: Option<String>,
}

pub fn conn(id: &str, chains: &[&str]) -> CoreConnection {
    CoreConnection {
        id: id.into(),
        chains: chains.iter().map(|c| (*c).to_owned()).collect(),
    }
}

/// Builds a verification result for a line at a time.
pub type ResultFn = Box<dyn Fn(&LineId, Timestamp) -> VerificationResult>;

/// What the next verification command does.
pub enum Scripted {
    Result(ResultFn),
    Hold,
    Fail(String),
}

#[derive(Debug)]
enum Pending {
    Check,
    Ready,
    Verify(LineId, Timestamp),
    Controller(ControllerRequest),
}

pub struct Harness {
    pub session: Session,
    pub core: Arc<Mutex<CoreState>>,
    pub controller: ControllerState,
    pub verify_script: VecDeque<Scripted>,
    pub verify_calls: Vec<LineId>,
    pub clock: ManualClock,
    pub alerts: Vec<Alert>,
    pub desired_changes: Vec<LineId>,
    /// Every `DesiredLineChanged` notice, including the ones that clear the choice.
    pub desired_notices: Vec<Option<LineId>>,
    pub builds: Arc<Mutex<Vec<(LineId, SwitchMode)>>>,
    pub build_error: Arc<Mutex<Option<String>>>,
    /// At most this many lines are loaded into a hot configuration (none: all usable lines).
    pub load_limit: Arc<Mutex<Option<usize>>>,
    /// The loaded set reported by every successful build.
    pub loaded_sets: Arc<Mutex<Vec<Vec<LineId>>>>,
    pub usable: Arc<Mutex<Vec<LineId>>>,
    pub names: Arc<Mutex<Vec<(LineId, String)>>>,
    pub events: Arc<Mutex<Vec<EventRecord>>>,
    pub flushes: u32,
    pub cancelled: Vec<Ticket>,
    pub disposed: bool,
    pub issued: Vec<Command>,
    pub default_verify: Option<ResultFn>,
    pending: Vec<(Ticket, Pending)>,
}

pub fn test_options() -> SessionOptions {
    SessionOptions::default()
}

impl Harness {
    pub fn new(desired: Option<LineId>) -> Self {
        Self::with_options(desired, test_options())
    }

    pub fn with_options(desired: Option<LineId>, options: SessionOptions) -> Self {
        let core = Arc::new(Mutex::new(CoreState::default()));
        let builds = Arc::new(Mutex::new(Vec::new()));
        let build_error = Arc::new(Mutex::new(None));
        let usable = Arc::new(Mutex::new(vec![a(), b()]));
        let names = Arc::new(Mutex::new(vec![
            (a(), "Line A".to_owned()),
            (b(), "线路 B".to_owned()),
        ]));
        let events = Arc::new(Mutex::new(Vec::new()));
        let load_limit = Arc::new(Mutex::new(None));
        let loaded_sets = Arc::new(Mutex::new(Vec::new()));
        let clock = ManualClock::new(T0);
        let deps = SessionDeps {
            core: Box::new(FakeCore(core.clone())),
            config: Box::new(FakeBuilder {
                builds: builds.clone(),
                error: build_error.clone(),
                usable: usable.clone(),
                load_limit: load_limit.clone(),
                loaded_sets: loaded_sets.clone(),
            }),
            lines: Box::new(FakeLines {
                usable: usable.clone(),
                names: names.clone(),
            }),
            events: Box::new(RecordingEvents(events.clone())),
            clock: Arc::new(clock.clone()),
            explainer: Box::new(DefaultExplainer),
        };
        Harness {
            session: Session::new(deps, options, desired),
            core,
            controller: ControllerState::default(),
            verify_script: VecDeque::new(),
            verify_calls: Vec::new(),
            clock,
            alerts: Vec::new(),
            desired_changes: Vec::new(),
            desired_notices: Vec::new(),
            builds,
            build_error,
            load_limit,
            loaded_sets,
            usable,
            names,
            events,
            flushes: 0,
            cancelled: Vec::new(),
            disposed: false,
            issued: Vec::new(),
            default_verify: None,
            pending: Vec::new(),
        }
    }

    pub fn now(&self) -> Timestamp {
        use qz_engine::time::Clock;
        self.clock.now()
    }

    pub fn core(&self) -> std::sync::MutexGuard<'_, CoreState> {
        self.core.lock().unwrap()
    }

    pub fn set_usable(&self, lines: &[LineId]) {
        *self.usable.lock().unwrap() = lines.to_vec();
    }

    pub fn add_line(&self, id: &LineId, name: &str) {
        self.names
            .lock()
            .unwrap()
            .push((id.clone(), name.to_owned()));
    }

    pub fn builds(&self) -> Vec<(LineId, SwitchMode)> {
        self.builds.lock().unwrap().clone()
    }

    pub fn events(&self) -> Vec<EventRecord> {
        self.events.lock().unwrap().clone()
    }

    pub fn events_of(&self, kind: &str) -> Vec<EventRecord> {
        self.events()
            .into_iter()
            .filter(|e| e.kind == kind)
            .collect()
    }

    pub fn crash(&self, code: i32) {
        let mut c = self.core();
        c.alive = false;
        c.exit = Some(code);
    }

    pub fn push_verify(&mut self, f: impl Fn(&LineId, Timestamp) -> VerificationResult + 'static) {
        self.verify_script.push_back(Scripted::Result(Box::new(f)));
    }

    // ------------------------------------------------------------------ driving

    pub fn start(&mut self) {
        self.session.start();
        self.settle();
    }

    pub fn stop(&mut self) {
        self.session.stop();
        self.settle();
    }

    pub fn switch(&mut self, line: &LineId) {
        self.session.switch_to(line);
        self.settle();
    }

    pub fn tick(&mut self) {
        self.session.tick();
        self.settle();
    }

    pub fn advance(&mut self, by: Duration) {
        self.clock.advance(by);
    }

    /// Performs every issued command with the fakes until the session is quiet (held commands stay pending).
    pub fn settle(&mut self) {
        for _ in 0..10_000 {
            for notice in self.session.take_notices() {
                match notice {
                    Notice::Alert(a) => self.alerts.push(a),
                    Notice::DesiredLineChanged(l) => {
                        if let Some(line) = &l {
                            self.desired_changes.push(line.clone());
                        }
                        self.desired_notices.push(l);
                    }
                }
            }
            let commands = self.session.take_commands();
            if commands.is_empty() {
                return;
            }
            for command in commands {
                self.issued.push(command.clone());
                self.execute(command);
            }
        }
        panic!("session never settled");
    }

    fn execute(&mut self, command: Command) {
        match command {
            Command::CheckConfig { ticket, .. } => {
                let (hold, error) = {
                    let mut c = self.core();
                    c.checks += 1;
                    (c.hold_checks, c.check_error.clone())
                };
                if hold {
                    self.pending.push((ticket, Pending::Check));
                } else {
                    self.session
                        .complete(ticket, Completion::ConfigChecked(error.map_or(Ok(()), Err)));
                }
            }
            Command::WaitReady { ticket } => {
                let (alive, ready, exit) = {
                    let c = self.core();
                    (c.alive, c.ready, c.exit)
                };
                if !alive {
                    self.session.complete(
                        ticket,
                        Completion::CoreReady(ReadyOutcome::Exited { code: exit }),
                    );
                } else if ready {
                    self.session
                        .complete(ticket, Completion::CoreReady(ReadyOutcome::Ready));
                } else {
                    self.pending.push((ticket, Pending::Ready));
                }
            }
            Command::StopCore { ticket } => {
                let outcome = {
                    let mut c = self.core();
                    if c.alive {
                        c.stops += 1;
                    }
                    if !c.stop_keeps_alive {
                        c.alive = false;
                        c.exit = Some(0);
                    }
                    match c.stop_error.clone() {
                        Some(e) => Err(e),
                        None => Ok(!c.stop_forced),
                    }
                };
                self.session
                    .complete(ticket, Completion::CoreStopped(outcome));
            }
            Command::Controller { ticket, request } => {
                self.controller.requests += 1;
                if self.controller.hold {
                    self.pending.push((ticket, Pending::Controller(request)));
                } else {
                    let reply = self.controller_reply(request);
                    self.session.complete(ticket, Completion::Controller(reply));
                }
            }
            Command::Verify { ticket, line } => {
                self.verify_calls.push(line.clone());
                let now = self.now();
                match self.verify_script.pop_front() {
                    None => {
                        let r = match &self.default_verify {
                            Some(f) => f(&line, now),
                            None => ok_result(&line, now),
                        };
                        self.session.complete(
                            ticket,
                            Completion::Verified(VerifyOutcome::Done(Box::new(r))),
                        );
                    }
                    Some(Scripted::Result(f)) => {
                        let r = f(&line, now);
                        self.session.complete(
                            ticket,
                            Completion::Verified(VerifyOutcome::Done(Box::new(r))),
                        );
                    }
                    Some(Scripted::Hold) => self
                        .pending
                        .push((ticket, Pending::Verify(line.clone(), now))),
                    Some(Scripted::Fail(reason)) => {
                        self.session
                            .complete(ticket, Completion::Verified(VerifyOutcome::Failed(reason)));
                    }
                }
            }
            Command::Cancel { ticket } => {
                self.cancelled.push(ticket);
                self.pending.retain(|(t, _)| *t != ticket);
            }
            Command::FlushDns => self.flushes += 1,
            Command::DisposeCore => {
                self.disposed = true;
                self.core().alive = false;
            }
        }
    }

    fn controller_reply(&mut self, request: ControllerRequest) -> Result<ControllerReply, String> {
        let c = &mut self.controller;
        match request {
            ControllerRequest::Select { line } => {
                if let Some(e) = c.select_error.clone() {
                    return Err(e);
                }
                c.selections.push(line.as_str().to_owned());
                c.now = Some(line.as_str().to_owned());
                Ok(ControllerReply::Done)
            }
            ControllerRequest::ReadSelected => Ok(ControllerReply::Selected(
                c.stuck_on.clone().or_else(|| c.now.clone()),
            )),
            ControllerRequest::ListConnections => Ok(ControllerReply::Connections(c.live.clone())),
            ControllerRequest::Close { id } => {
                c.closed.push(id.clone());
                c.live.retain(|x| x.id != id);
                Ok(ControllerReply::Closed(true))
            }
        }
    }

    pub fn has_pending_check(&self) -> bool {
        self.pending
            .iter()
            .any(|(_, p)| matches!(p, Pending::Check))
    }

    pub fn has_pending_verify(&self) -> bool {
        self.pending
            .iter()
            .any(|(_, p)| matches!(p, Pending::Verify(..)))
    }

    pub fn has_pending_controller(&self) -> bool {
        self.pending
            .iter()
            .any(|(_, p)| matches!(p, Pending::Controller(_)))
    }

    /// Completes the held configuration check (successfully unless the core has a check error).
    pub fn release_check(&mut self) {
        if let Some(pos) = self
            .pending
            .iter()
            .position(|(_, p)| matches!(p, Pending::Check))
        {
            let (ticket, _) = self.pending.remove(pos);
            let error = self.core().check_error.clone();
            self.session
                .complete(ticket, Completion::ConfigChecked(error.map_or(Ok(()), Err)));
        }
        self.settle();
    }

    /// Makes the core ready and completes the held readiness wait.
    pub fn make_ready(&mut self) {
        self.core().ready = true;
        if let Some(pos) = self
            .pending
            .iter()
            .position(|(_, p)| matches!(p, Pending::Ready))
        {
            let (ticket, _) = self.pending.remove(pos);
            self.session
                .complete(ticket, Completion::CoreReady(ReadyOutcome::Ready));
        }
        self.settle();
    }

    /// Completes the held verification with `result`. Returns its ticket.
    pub fn release_verify(&mut self, result: VerificationResult) -> Option<Ticket> {
        let pos = self
            .pending
            .iter()
            .position(|(_, p)| matches!(p, Pending::Verify(..)));
        let ticket = pos.map(|p| self.pending.remove(p).0);
        if let Some(t) = ticket {
            self.session.complete(
                t,
                Completion::Verified(VerifyOutcome::Done(Box::new(result))),
            );
        }
        self.settle();
        ticket
    }

    /// Completes every held controller request as the fake controller would.
    pub fn release_controller(&mut self) {
        self.controller.hold = false;
        let held: Vec<(Ticket, Pending)> = std::mem::take(&mut self.pending);
        for (ticket, p) in held {
            match p {
                Pending::Controller(request) => {
                    let reply = self.controller_reply(request);
                    self.session.complete(ticket, Completion::Controller(reply));
                }
                other => self.pending.push((ticket, other)),
            }
        }
        self.settle();
    }

    /// The ticket of every verification command issued so far.
    pub fn verify_tickets(&self) -> Vec<Ticket> {
        self.issued
            .iter()
            .filter_map(|c| match c {
                Command::Verify { ticket, .. } => Some(*ticket),
                _ => None,
            })
            .collect()
    }
}

impl Harness {
    /// Completes the held verification with a result built from the line and the time of the call.
    pub fn release_verify_with(&mut self, f: impl Fn(&LineId, Timestamp) -> VerificationResult) {
        if let Some(pos) = self
            .pending
            .iter()
            .position(|(_, p)| matches!(p, Pending::Verify(..)))
        {
            let (ticket, pending) = self.pending.remove(pos);
            if let Pending::Verify(line, at) = pending {
                let result = f(&line, at);
                self.session.complete(
                    ticket,
                    Completion::Verified(VerifyOutcome::Done(Box::new(result))),
                );
            }
        }
        self.settle();
    }
}
