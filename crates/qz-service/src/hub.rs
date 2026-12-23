//! The service's shared state and the session host.
//!
//! The engine's [`Session`] lives behind a plain mutex that is never held across an `.await`.
//! Every interaction goes through [`Hub::with_session`], which, after the call, takes the
//! commands and notices the session produced, starts each command as a task, handles each notice
//! and publishes the status if it changed. Command tasks report back through the same path with
//! [`Session::complete`].

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use qz_diag::{CoreLog, EventLevel, EventLog, Sanitizer, SensitiveKind};
use qz_engine::session::{
    Command, Completion, Notice, ReadyOutcome, Session, SessionDeps, Stage, Ticket, VerifyOutcome,
};
use qz_engine::verify::{ExitVerifier, LineMemoryStore, ProbeTransport, ResolveResult};
use qz_engine::{ExitCheck, LineInfo};
use qz_node::NodeId;
use qz_proto::{Alert, Event, LineCheck, LineList, StatusSnapshot, SwitchOffer, SystemNotice};
use qz_store::{LineStatus, Store};
use time::UtcOffset;
use tokio::runtime::Handle;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::activity::{ActivityLog, EngineEvents};
use crate::broadcast::Broadcaster;
use crate::config::ServiceConfig;
use crate::convert;
use crate::core::{
    Builder, Catalog, CoreHandle, CoreShared, EndpointSlot, Resolved, ready_lines, server_ip,
};
use crate::corelines::CoreLines;
use crate::deps::Deps;
use crate::diagnostics::Exports;
use crate::imports::Previews;
use crate::util::{lock, mask_real_ips, one_line, to_proto_time};

/// A probe transport shared behind a trait object, usable where a concrete type is required.
struct DynTransport(Arc<dyn ProbeTransport>);

#[async_trait::async_trait]
impl ProbeTransport for DynTransport {
    async fn get(
        &self,
        url: &str,
        accept: Option<&str>,
    ) -> Result<String, qz_engine::verify::ProbeError> {
        self.0.get(url, accept).await
    }

    async fn resolve(&self, host: &str) -> ResolveResult {
        self.0.resolve(host).await
    }
}

/// Shared state of a running service.
pub(crate) struct Hub {
    pub cfg: ServiceConfig,
    pub deps: Deps,
    pub store: Arc<Store>,
    pub sanitizer: Arc<Sanitizer>,
    pub events: Arc<EventLog>,
    pub corelog: Arc<CoreLog>,
    pub activity: Arc<ActivityLog>,
    pub core_lines: Arc<CoreLines>,
    pub clients: Arc<Broadcaster>,
    pub core: Arc<CoreShared>,
    pub resolved: Resolved,
    pub unresolved: crate::core::UnresolvedMap,
    pub endpoint: EndpointSlot,
    pub session: Mutex<Session>,
    pub tasks: Mutex<HashMap<u64, CancellationToken>>,
    pub last_status: Mutex<Option<StatusSnapshot>>,
    pub real_ips: Arc<Mutex<Vec<String>>>,
    pub line_checks: Mutex<HashMap<String, LineCheck>>,
    pub notices: Mutex<Vec<(i64, SystemNotice)>>,
    pub notice_seq: AtomicU64,
    pub foreign: AtomicBool,
    /// The other core's process, when [`Hub::foreign`] is set and it was found.
    pub foreign_process: Mutex<Option<qz_proto::ForeignCoreProcess>>,
    pub refusal_detail: Mutex<Option<String>>,
    pub updating: Mutex<HashSet<String>>,
    pub sub_intervals: Mutex<HashMap<String, u32>>,
    pub lines_rev: AtomicU64,
    pub previews: Mutex<Previews>,
    pub exports: Mutex<Exports>,
    pub sing_box_version: Option<String>,
    pub kick: Arc<Notify>,
    pub rt: Handle,
    pub shutdown: CancellationToken,
    pub offset: UtcOffset,
    pub connect_gate: tokio::sync::Mutex<()>,
    pub rules: crate::rules::RulesState,
    /// The domestic-address list for the activity view (see `mainland`); `None` when unreadable.
    pub mainland: Arc<std::sync::RwLock<Option<Arc<crate::mainland::MainlandIps>>>>,
    pub install: Arc<crate::install::InstallGuard>,
    pub sticky_alert: Mutex<Option<(i64, Alert)>>,
    /// The last danger alert from the connection, as it was sent (see [`Hub::resend_danger`]).
    /// Held while that alert is broadcast, so a re-send never overtakes or repeats it.
    pub danger_alert: Mutex<Option<Alert>>,
    pub export_gate: tokio::sync::Mutex<()>,
    pub access: Arc<crate::auth::Access>,
    pub program_checks: crate::program_checks::ProgramChecks,
    /// Parameters of the lines in the running configuration, when it was built.
    pub loaded_digests: crate::core::LoadedDigests,
    /// Process id of the self-test's trial core while it runs (0: none), so it is not taken for
    /// another sing-box.
    pub trial_pid: std::sync::atomic::AtomicU32,
    /// The self-test's trial run is in progress (connections the user asks for are refused).
    pub trial_running: std::sync::atomic::AtomicBool,
    /// Woken when the trial run starts, for connections the user asked for that wait meanwhile.
    pub trial_started: Notify,
    /// A restore is being written (connections the user asks for are refused meanwhile).
    pub restore_running: std::sync::atomic::AtomicBool,
    /// Server names are being looked up again for the automatic reconnect under way.
    pub restart_resolved: std::sync::atomic::AtomicBool,
    /// The prepared backup file and the restore waiting for confirmation (see `backup.rs`).
    pub backups: Mutex<crate::backup::Held>,
    /// One self-test at a time.
    pub self_test_gate: tokio::sync::Mutex<()>,
    /// The last self-test, for diagnostics packages.
    pub last_self_test: Mutex<Option<qz_proto::SelfTestReport>>,
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub").finish_non_exhaustive()
    }
}

/// Builds a session with the given deps parts.
#[allow(clippy::too_many_arguments)] // every part is a distinct shared handle
pub(crate) fn new_session(
    cfg: &ServiceConfig,
    deps: &Deps,
    store: &Arc<Store>,
    events: &Arc<EventLog>,
    core: &Arc<CoreShared>,
    resolved: &Resolved,
    unresolved: &crate::core::UnresolvedMap,
    endpoint: &EndpointSlot,
    sanitizer: &Arc<Sanitizer>,
    desired: Option<qz_engine::LineId>,
    notes: tokio::sync::mpsc::UnboundedSender<crate::core::ProgramNote>,
    loaded: &crate::core::LoadedDigests,
) -> Session {
    let session_deps = SessionDeps {
        core: Box::new(CoreHandle(core.clone())),
        config: Box::new(Builder {
            store: store.clone(),
            resolved: resolved.clone(),
            unresolved: unresolved.clone(),
            rules_dir: cfg.rules_dir().to_string_lossy().into_owned(),
            endpoint: endpoint.clone(),
            sanitizer: sanitizer.clone(),
            events: Some(events.clone()),
            programs: Some(crate::core::ProgramChecker {
                names: deps.names.clone(),
                notes,
            }),
            loaded: Some(loaded.clone()),
        }),
        lines: Box::new(Catalog(store.clone())),
        events: Box::new(EngineEvents(events.clone())),
        clock: deps.clock.clone(),
        explainer: Box::new(crate::install::Explainer),
    };
    let mut session = Session::new(session_deps, cfg.session.clone(), desired);
    session.set_mode(convert::engine_mode(
        store.preferences().preferences.switch_mode,
    ));
    session
}

impl Hub {
    /// Now, in protocol time.
    pub fn now(&self) -> qz_proto::Timestamp {
        to_proto_time(self.deps.clock.now())
    }

    /// Now, in Unix milliseconds.
    pub fn now_ms(&self) -> i64 {
        self.deps.clock.now().unix_millis()
    }

    /// Now, as the event log's time type.
    pub fn now_offset(&self) -> time::OffsetDateTime {
        crate::util::millis_to_offset(self.now_ms(), self.offset)
    }

    /// Writes one event (sanitized by the event log).
    pub fn event(&self, kind: &str, message: &str, level: EventLevel) {
        let _ = self.events.write(kind, message, None, level);
    }

    /// An event with technical data for developers (kept in the event log, not shown).
    pub fn write_event(
        &self,
        kind: &str,
        message: &str,
        data: Option<serde_json::Value>,
        level: EventLevel,
    ) {
        let _ = self.events.write(kind, message, data, level);
    }

    /// The machine's real addresses seen so far (to mask them).
    pub fn real_ips(&self) -> Vec<String> {
        lock(&self.real_ips).clone()
    }

    fn note_real_ip(&self, ip: &str) {
        let mut g = lock(&self.real_ips);
        if !g.iter().any(|x| x == ip) {
            g.push(ip.to_owned());
            let entries: Vec<(SensitiveKind, String)> = g
                .iter()
                .map(|ip| (SensitiveKind::Server, ip.clone()))
                .collect();
            drop(g);
            self.sanitizer.set_group("real-ip", entries);
        }
    }

    // ------------------------------------------------------------------ session

    /// Runs `f` on the session, then carries out what it asked for.
    pub fn with_session<R>(self: &Arc<Self>, f: impl FnOnce(&mut Session) -> R) -> R {
        let (result, commands, notices) = {
            let mut s = lock(&self.session);
            let r = f(&mut s);
            (r, s.take_commands(), s.take_notices())
        };
        for command in commands {
            self.execute(command);
        }
        for notice in notices {
            self.handle_notice(notice);
        }
        self.publish_status();
        result
    }

    /// The session's stage, without side effects.
    pub fn stage(&self) -> Stage {
        lock(&self.session).stage()
    }

    /// Connected, and the latest check confirmed the exit. Requests the service makes on its own
    /// (rule-set and subscription updates) wait for this: with an unconfirmed exit they could
    /// leave through the wrong place.
    pub fn exit_confirmed(&self) -> bool {
        let s = lock(&self.session);
        s.stage() == Stage::Running
            && s.last_verification()
                .is_some_and(qz_engine::verify::VerificationResult::exit_confirmed)
    }

    /// The line the core carries traffic through, and the chosen one.
    pub fn lines_in_use(&self) -> (Option<String>, Option<String>, Stage) {
        let s = lock(&self.session);
        (
            s.active_line().map(|l| l.as_str().to_owned()),
            s.desired_line().map(|l| l.as_str().to_owned()),
            s.stage(),
        )
    }

    /// Waits until the session is idle or failed with no core running.
    pub async fn wait_stopped(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            {
                let s = lock(&self.session);
                if matches!(s.stage(), Stage::Idle | Stage::Failed) && !s.busy() && !s.is_running()
                {
                    return true;
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn spawn_command<F>(self: &Arc<Self>, ticket: Ticket, work: F)
    where
        F: std::future::Future<Output = Completion> + Send + 'static,
    {
        let token = CancellationToken::new();
        lock(&self.tasks).insert(ticket.0, token.clone());
        let hub = self.clone();
        self.rt.spawn(async move {
            tokio::select! {
                () = token.cancelled() => {}
                completion = work => {
                    lock(&hub.tasks).remove(&ticket.0);
                    hub.with_session(|s| s.complete(ticket, completion));
                }
            }
        });
    }

    fn execute(self: &Arc<Self>, command: Command) {
        match command {
            Command::CheckConfig { ticket, config } => {
                // An unsafe installation runs nothing, not even the check: the start right
                // after it is refused and reports why.
                if !self.install.verify_quiet() {
                    self.spawn_command(ticket, async { Completion::ConfigChecked(Ok(())) });
                    return;
                }
                let runner = self.deps.runner.clone();
                let bytes = zeroize::Zeroizing::new(config.0.into_bytes());
                self.spawn_command(ticket, async move {
                    let result = match runner.check(bytes).await {
                        Ok(out) if out.exit_code == 0 => Ok(()),
                        Ok(out) => Err(if out.output.is_empty() {
                            format!("配置检查未通过（退出码 {}）", out.exit_code)
                        } else {
                            out.output.join("\n")
                        }),
                        Err(e) => Err(e),
                    };
                    Completion::ConfigChecked(result)
                });
            }
            Command::WaitReady { ticket } => {
                let hub = self.clone();
                self.spawn_command(ticket, async move { hub.wait_ready().await });
            }
            Command::StopCore { ticket } => {
                let core = self.core.clone();
                self.spawn_command(
                    ticket,
                    async move { Completion::CoreStopped(core.stop().await) },
                );
            }
            Command::Controller { ticket, request } => {
                let hub = self.clone();
                self.spawn_command(ticket, async move {
                    let reply = match hub.controller() {
                        Ok(c) => c.perform(&request).await,
                        Err(e) => Err(e),
                    };
                    Completion::Controller(reply)
                });
            }
            Command::Verify { ticket, line } => {
                let hub = self.clone();
                let token = CancellationToken::new();
                let child = token.clone();
                self.spawn_command(ticket, async move {
                    let _guard = token.drop_guard();
                    Completion::Verified(hub.verify(line, &child).await)
                });
            }
            Command::Cancel { ticket } => {
                if let Some(token) = lock(&self.tasks).remove(&ticket.0) {
                    token.cancel();
                }
            }
            Command::FlushDns => {
                // Blocking system call: never on the session path. Asked for after connecting, after
                // a seamless switch and after the exit was put right; a failure or a call that does
                // not return in time is recorded (Info, "state"), the connection is not affected.
                let hub = self.clone();
                self.rt.spawn(async move {
                    let system = hub.deps.system.clone();
                    let limit = hub.cfg.flush_dns_timeout;
                    let result = tokio::time::timeout(
                        limit,
                        tokio::task::spawn_blocking(move || system.flush_dns()),
                    )
                    .await;
                    let error = match result {
                        Ok(Ok(Ok(()))) => return,
                        Ok(Ok(Err(e))) => e,
                        Ok(Err(_)) => "the call ended abnormally".to_owned(),
                        Err(_) => "timed out".to_owned(),
                    };
                    hub.write_event(
                        "state",
                        crate::text::FLUSH_DNS_FAILED,
                        Some(serde_json::json!({
                            "error": hub.sanitizer.clean(&error),
                            "limit_ms": u64::try_from(limit.as_millis()).unwrap_or(u64::MAX),
                        })),
                        EventLevel::Info,
                    );
                });
            }
            Command::DisposeCore => self.core.kill_now(),
        }
    }

    /// A controller client for the endpoint of the running core.
    pub fn controller(&self) -> Result<Arc<dyn crate::deps::Controller>, String> {
        let endpoint = lock(&self.endpoint).clone();
        let Some(endpoint) = endpoint else {
            return Err("连接还没有准备好".to_owned());
        };
        self.deps.controller.client(endpoint.port, &endpoint.secret)
    }

    async fn wait_ready(self: &Arc<Self>) -> Completion {
        let core = match self.core.wait_started().await {
            Ok(core) => core,
            Err(code) => return Completion::CoreReady(ReadyOutcome::Exited { code }),
        };
        if core
            .wait_ready(self.cfg.session.ready_timeout)
            .await
            .is_err()
        {
            // Either it exited first, or the time ran out (the session enforces that limit
            // itself, so then there is nothing to report).
            return match tokio::time::timeout(Duration::from_millis(500), core.wait_exit()).await {
                Ok(exit) => Completion::CoreReady(ReadyOutcome::Exited { code: exit.code }),
                Err(_) => std::future::pending().await,
            };
        }
        loop {
            if let Ok(controller) = self.controller()
                && controller.ping().await.is_ok()
            {
                return Completion::CoreReady(ReadyOutcome::Ready);
            }
            if let crate::core::Phase::Exited { code } = self.core.phase() {
                return Completion::CoreReady(ReadyOutcome::Exited { code });
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Every line as the exit check sees it.
    pub fn line_infos(&self) -> Vec<LineInfo> {
        let resolved = lock(&self.resolved).clone();
        self.store
            .lines()
            .into_iter()
            .map(|v| LineInfo {
                id: qz_engine::LineId::new(v.id.as_str()),
                name: v.name().to_owned(),
                server_ip: server_ip(&v.profile.spec.server().host, &resolved)
                    .map(|ip| ip.to_string()),
                check: v.exit_check.to_engine(),
                server_is_relay: v.exit_check.via_relay,
            })
            .collect()
    }

    async fn verify(
        self: &Arc<Self>,
        line: qz_engine::LineId,
        cancel: &CancellationToken,
    ) -> VerifyOutcome {
        let all = self.line_infos();
        let Some(info) = all.iter().find(|i| i.id == line).cloned() else {
            return VerifyOutcome::Failed("找不到这条线路".to_owned());
        };
        let transport = match self.deps.probes.transport() {
            Ok(t) => t,
            Err(e) => return VerifyOutcome::Failed(e),
        };
        let verifier = ExitVerifier::new(DynTransport(transport), self.deps.clock.clone())
            .with_endpoints(self.deps.probes.endpoints());
        // An OpenVPN line refuses connections until its tunnel is up, which takes a few seconds
        // after the core started: an answerless round is repeated for a while.
        let patience = NodeId::parse(line.as_str())
            .ok()
            .and_then(|id| self.store.line(&id))
            .filter(|v| v.profile.spec.protocol() == qz_node::Protocol::OpenVpn)
            .map(|_| self.cfg.openvpn_patience);
        let started = tokio::time::Instant::now();
        let (result, memory) = loop {
            let mut memory = self.store.load(&line);
            let result = match verifier.verify(&info, &all, &mut memory, cancel).await {
                Ok(r) => r,
                Err(_) => return VerifyOutcome::Cancelled,
            };
            let wait = result.exit_ip.is_none() && patience.is_some_and(|p| started.elapsed() < p);
            if !wait {
                break (result, memory);
            }
            tokio::select! {
                () = cancel.cancelled() => return VerifyOutcome::Cancelled,
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        };
        self.store.save(&line, &memory);
        if let Some(e) = self.store.take_memory_error() {
            self.event(
                "state",
                &format!("保存出口 IP 核对记录失败：{e}"),
                EventLevel::Warn,
            );
        }
        if let Some(real) = &result.real_ip {
            self.note_real_ip(real);
        }
        if let Some(check) = convert::line_check(&result) {
            lock(&self.line_checks).insert(line.as_str().to_owned(), check);
            self.lines_changed();
        }
        if matches!(info.check, ExitCheck::Learn) {
            // The remembered exit appears in the line list.
            self.lines_changed();
        }
        VerifyOutcome::Done(Box::new(result))
    }

    // ------------------------------------------------------------------ notices

    fn handle_notice(self: &Arc<Self>, notice: Notice) {
        match notice {
            Notice::DesiredLineChanged(line) => {
                match line {
                    Some(line) => {
                        if let Ok(id) = NodeId::parse(line.as_str()) {
                            let _ = self.store.select_line(Some(&id));
                        }
                    }
                    None => {
                        let _ = self.store.select_line(None);
                    }
                }
                self.lines_changed();
            }
            Notice::Alert(alert) => {
                let real = self.real_ips();
                let offer = if alert.level >= qz_engine::verify::Verdict::Warning {
                    self.switch_offer()
                } else {
                    None
                };
                let alert = Alert {
                    code: one_line(&alert.code, qz_proto::limits::MAX_CODE_CHARS, "ALERT"),
                    level: convert::level(alert.level),
                    title: one_line(
                        &mask_real_ips(
                            &self
                                .sanitizer
                                .clean_with(&alert.title, qz_diag::Scope::KeepServers),
                            &real,
                        ),
                        qz_proto::limits::MAX_SHORT_CHARS,
                        "提醒",
                    ),
                    message: one_line(
                        &mask_real_ips(
                            &self
                                .sanitizer
                                .clean_with(&alert.message, qz_diag::Scope::KeepServers),
                            &real,
                        ),
                        qz_proto::limits::MAX_TEXT_CHARS,
                        "提醒",
                    ),
                    at: to_proto_time(alert.at),
                    offer_switch: offer,
                    line_id: self.current_line(),
                };
                // Kept and broadcast under one lock (see `resend_danger`).
                let mut kept = lock(&self.danger_alert);
                match alert.level {
                    qz_proto::Level::Danger => *kept = Some(alert.clone()),
                    qz_proto::Level::Ok => *kept = None,
                    _ => {}
                }
                self.clients.event(Event::Alert { alert });
            }
        }
    }

    /// A line the user could switch to right away: starred lines first, then in list order.
    fn switch_offer(&self) -> Option<SwitchOffer> {
        let active = lock(&self.session)
            .active_line()
            .map(|l| l.as_str().to_owned());
        let mut ready = ready_lines(&self.store);
        ready.retain(|v| Some(v.id.as_str().to_owned()) != active);
        ready.sort_by_key(|v| !v.pinned);
        let pick = ready.first()?;
        Some(SwitchOffer {
            line_id: qz_proto::LineId::new(pick.id.as_str()).ok()?,
            short_name: one_line(pick.name(), qz_proto::limits::MAX_NAME_CHARS, "线路"),
        })
    }

    // ------------------------------------------------------------------ status

    fn status_extra(&self) -> convert::StatusExtra {
        let now = self.now_ms();
        let ttl = i64::try_from(self.cfg.port_notice_ttl.as_millis()).unwrap_or(i64::MAX);
        let notices = {
            let mut g = lock(&self.notices);
            g.retain(|(at, _)| now.saturating_sub(*at) < ttl);
            g.iter().map(|(_, n)| n.clone()).collect()
        };
        convert::StatusExtra {
            foreign_core: self.foreign.load(Ordering::SeqCst),
            foreign_core_process: lock(&self.foreign_process).clone(),
            direct_program_count: u32::try_from(self.store.routing().routing.direct_programs.len())
                .unwrap_or(u32::MAX),
            notices,
            real_ips: self.real_ips(),
        }
    }

    /// The current status snapshot.
    pub fn status(&self) -> StatusSnapshot {
        let snap = lock(&self.session).snapshot();
        let extra = self.status_extra();
        let mut status = convert::status(&snap, &extra, self.now());
        if status.failure == Some(qz_proto::FailureReason::OtherVpn)
            && let Some(detail) = lock(&self.refusal_detail).clone()
        {
            let text = self.sanitizer.clean(&detail);
            status.failure_detail = Some(one_line(&text, qz_proto::limits::MAX_TEXT_CHARS, "-"));
        }
        status
    }

    /// Publishes the status when anything but the time changed.
    pub fn publish_status(&self) {
        let status = self.status();
        let changed = {
            let mut last = lock(&self.last_status);
            let same = last.as_ref().is_some_and(|l| {
                let mut a = l.clone();
                a.updated_at = status.updated_at;
                a == status
            });
            if !same {
                *last = Some(status.clone());
            }
            !same
        };
        if changed {
            self.clients.event(Event::Status {
                snapshot: Box::new(status),
            });
        }
    }

    /// Adds a system notice (port exhaustion) and publishes the status.
    pub fn add_notice(&self, notice: qz_proto::SystemNoticeKind) {
        let id = self.notice_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let now = self.now_ms();
        {
            let mut g = lock(&self.notices);
            g.push((
                now,
                SystemNotice {
                    id,
                    at: self.now(),
                    notice,
                },
            ));
            let excess = g.len().saturating_sub(qz_proto::limits::MAX_NOTICES);
            g.drain(..excess);
        }
        self.publish_status();
    }

    // ------------------------------------------------------------------ lines

    /// The line list.
    pub fn line_list(&self) -> LineList {
        let checks = lock(&self.line_checks).clone();
        let updating = lock(&self.updating).clone();
        let lines: Vec<_> = self
            .store
            .lines()
            .iter()
            .filter_map(|v| {
                let memory = self.store.line_memory(&v.id);
                convert::line_summary(v, &memory, checks.get(v.id.as_str()).cloned())
            })
            .collect();
        let subscriptions = self
            .store
            .subscriptions()
            .iter()
            .filter_map(|s| convert::subscription_summary(s, updating.contains(s.id.as_str())))
            .collect();
        let selected = self
            .store
            .selected_line()
            .and_then(|id| qz_proto::LineId::new(id.as_str()).ok())
            .filter(|id| lines.iter().any(|l: &qz_proto::LineSummary| &l.id == id));
        LineList {
            revision: self.lines_rev.load(Ordering::SeqCst),
            selected,
            lines,
            subscriptions,
        }
    }

    /// Bumps the list revision, refreshes what the sanitizer hides and pushes the new list.
    pub fn lines_changed(&self) {
        self.lines_rev.fetch_add(1, Ordering::SeqCst);
        let resolved = lock(&self.resolved).clone();
        crate::core::register_line_secrets(&self.store, &self.sanitizer, &resolved);
        let list = self.line_list();
        self.clients.event(Event::LinesChanged { list });
        self.publish_status();
    }

    /// Whether a stored line is usable.
    pub fn line_ready(&self, id: &NodeId) -> Option<bool> {
        self.store.line(id).map(|v| v.status == LineStatus::Ready)
    }
}

impl Hub {
    /// Keeps a danger alert about the unsafe installation for the next interface that connects
    /// and shows it to those connected now.
    pub(crate) fn raise_install_alert(&self) {
        let alert = Alert {
            code: crate::install::ALERT_CODE.to_owned(),
            level: qz_proto::Level::Danger,
            title: crate::install::UNSAFE_TITLE.to_owned(),
            message: crate::install::UNSAFE.to_owned(),
            at: self.now(),
            offer_switch: None,
            line_id: None,
        };
        *lock(&self.sticky_alert) = Some((self.now_ms(), alert.clone()));
        self.clients.event(Event::Alert { alert });
    }
}

impl Hub {
    /// Access changed (a manager was established or taken over, or shared control was
    /// switched): connections whose access changed are told, and every client gets the status
    /// again, filtered for its access.
    pub(crate) fn access_changed(&self) {
        self.clients.access_changed();
        *lock(&self.last_status) = None;
        self.publish_status();
    }
}

impl Hub {
    /// The line the connection is about: the one in use, else the chosen one.
    pub(crate) fn current_line(&self) -> Option<qz_proto::LineId> {
        let active = lock(&self.session)
            .active_line()
            .map(|l| l.as_str().to_owned())
            .or_else(|| self.store.selected_line().map(|id| id.as_str().to_owned()))?;
        qz_proto::LineId::new(&active).ok()
    }

    /// Shows an alert to every interface that may see it.
    pub(crate) fn alert(
        &self,
        code: &str,
        level: qz_proto::Level,
        title: &str,
        message: &str,
        line_id: Option<qz_proto::LineId>,
    ) {
        let alert = Alert {
            code: code.to_owned(),
            level,
            title: one_line(title, qz_proto::limits::MAX_SHORT_CHARS, "提醒"),
            message: one_line(message, qz_proto::limits::MAX_TEXT_CHARS, "提醒"),
            at: self.now(),
            offer_switch: None,
            line_id,
        };
        self.clients.event(Event::Alert { alert });
    }
}

impl Hub {
    /// Sends the kept danger alert to one connection that has just synced, once, and only if
    /// the engine still shows the danger it describes (see [`Hub::danger_holds`]); a kept
    /// alert that no longer holds is dropped. Nothing is sent when this connection already got
    /// that alert, by broadcast or by an earlier re-send.
    pub(crate) fn resend_danger(&self, slot: &crate::broadcast::ClientSlot) {
        let mut kept = lock(&self.danger_alert);
        let Some(alert) = kept.clone() else {
            return;
        };
        if !self.danger_holds(&alert) {
            *kept = None;
            return;
        }
        let mut got = lock(&slot.danger_seen);
        if got.as_ref() == Some(&alert) {
            return;
        }
        if let Some(p) = crate::broadcast::encode(&qz_proto::ServerMessage::Event {
            event: Event::Alert {
                alert: alert.clone(),
            },
        }) {
            slot.push(p);
            *got = Some(alert);
        }
    }

    /// Whether the engine's current state is still the danger `alert` was raised for, on the
    /// same line: for a check finding, the latest check of the running connection (cleared by
    /// the engine on every start, switch, reconnect, network change and stop) has that code as
    /// its worst finding, at danger level, for that line; for an unexpected core exit, the
    /// restart is pending; for a failed restart, the connection is still given up.
    fn danger_holds(&self, alert: &Alert) -> bool {
        let selected = self.store.selected_line();
        let s = lock(&self.session);
        let same_line = |line: Option<&str>| alert.line_id.as_ref().map(|l| l.as_str()) == line;
        match alert.code.as_str() {
            "CORE_RESTART_EXHAUSTED" => {
                s.stage() == Stage::Failed
                    && s.failure() == Some(qz_engine::session::FailureReason::RestartFailed)
                    && same_line(
                        s.active_line()
                            .map(|l| l.as_str())
                            .or(selected.as_ref().map(|id| id.as_str())),
                    )
            }
            "CORE_EXITED" => {
                s.stage() == Stage::Restarting && same_line(s.active_line().map(|l| l.as_str()))
            }
            code => {
                s.stage() == Stage::Running
                    && s.last_verification().is_some_and(|v| {
                        same_line(Some(v.line_id.as_str()))
                            && v.worst().is_some_and(|f| {
                                f.code == code && f.verdict == qz_engine::verify::Verdict::Danger
                            })
                    })
            }
        }
    }
}

impl Hub {
    /// Reads the domestic-address list again (after it was updated).
    pub(crate) fn reload_mainland(&self) {
        let list = crate::mainland::load_from(&self.cfg.rules_dir());
        *self
            .mainland
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = list;
    }
}
