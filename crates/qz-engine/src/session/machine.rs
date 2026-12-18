//! [`Session`]: the state machine itself.

use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    Alert, Command, Completion, ConfigText, ControllerReply, ControllerRequest, EventLevel,
    FailureReason, Health, LineRetry, Notice, ReadyOutcome, SessionDeps, SessionOptions, Stage,
    StartRefusal, SwitchMode, Ticket, VerifyOutcome, connections_to_close,
};
use crate::line::LineId;
use crate::text;
use crate::time::{Timestamp, millis};
use crate::verify::{Finding, Verdict, VerificationResult, codes};

/// Cancellation scope of the current connection (the start that created it and everything running on it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lifetime {
    /// Never connected.
    None,
    /// Connected or connecting.
    Active,
    /// Cancelled by stop, reconnect or shutdown.
    Cancelled,
}

#[derive(Debug)]
struct Probe {
    ticket: Ticket,
    version: u64,
    line: LineId,
    deadline: Timestamp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpKind {
    Start { restart: bool },
    Stop,
    Switch,
    Reconnect,
    Reselect,
}

#[derive(Debug)]
struct Op {
    ticket: Ticket,
    phase: Phase,
}

#[derive(Debug)]
enum Phase {
    /// Start: waiting for the configuration check.
    Checking {
        line: LineId,
        mode: SwitchMode,
        config: ConfigText,
        loaded: Vec<LineId>,
        deadline: Timestamp,
        restart: bool,
        version: u64,
    },
    /// Start: core launched, waiting until it is ready.
    WaitingReady {
        line: LineId,
        mode: SwitchMode,
        deadline: Timestamp,
        restart: bool,
        version: u64,
    },
    /// Start failed: stopping the core before reporting.
    StoppingAfterFailure {
        line: LineId,
        restart: bool,
        version: u64,
        reason: FailureReason,
        failure: String,
    },
    /// Stop: stopping the core.
    Stopping,
    /// Switch: hot reselect in progress.
    SwitchReselect {
        from: LineId,
        version: u64,
        run: ReselectRun,
    },
    /// Switch: stopping the core before starting it again on the new line.
    SwitchRestarting,
    /// Reconnect: stopping the core before starting it again.
    ReconnectStopping,
    /// Self-heal: reselecting the active line.
    HealReselect { run: ReselectRun },
}

impl Phase {
    /// Phases that end at once when the connection's lifetime is cancelled.
    fn cancellable(&self) -> bool {
        matches!(
            self,
            Phase::Checking { .. }
                | Phase::WaitingReady { .. }
                | Phase::SwitchReselect { .. }
                | Phase::HealReselect { .. }
        )
    }
}

#[derive(Debug)]
struct ReselectRun {
    target: LineId,
    deadline: Timestamp,
    step: ReselectStep,
    closed: u32,
}

#[derive(Debug)]
enum ReselectStep {
    Select,
    ReadBack,
    List,
    Close(VecDeque<String>),
}

#[derive(Debug)]
enum ReselectEnd {
    Done(u32),
    Failed(String),
    TimedOut,
}

/// Everything about the session a client may want to show, in serializable form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSnapshot {
    /// Stage.
    pub stage: Stage,
    /// Health.
    pub health: Health,
    /// Current status sentence.
    pub message: String,
    /// Chosen line.
    pub desired_line: Option<LineId>,
    /// Line the running core uses.
    pub active_line: Option<LineId>,
    /// Line being left during a switch.
    pub previous_line: Option<LineId>,
    /// Old connections closed by the last hot switch.
    pub last_switch_closed: Option<u32>,
    /// Last verification result.
    pub verification: Option<VerificationResult>,
    /// When the core was started.
    pub started: Option<Timestamp>,
    /// A verification is running.
    pub checking: bool,
    /// When the next automatic restart is due.
    pub restart_at: Option<Timestamp>,
    /// When the core last exited unexpectedly.
    pub last_core_exit_at: Option<Timestamp>,
    /// Unexpected exits within the restart window.
    pub restart_attempt: u32,
    /// Preferred switch mode.
    pub mode: SwitchMode,
    /// How the running core was built (None when no core runs).
    pub loaded_mode: Option<SwitchMode>,
    /// The current switch keeps traffic inside the tunnel.
    pub switching_hot: bool,
    /// A lifecycle operation is running or queued.
    pub busy: bool,
    /// Why the session failed (only in the Failed stage).
    pub failure: Option<FailureReason>,
    /// The exit probe keeps failing and is retried (only in the Running stage).
    pub line_retry: Option<LineRetry>,
}

/// The connection session. See the module documentation for how the host drives it.
pub struct Session {
    deps: SessionDeps,
    opts: SessionOptions,
    stage: Stage,
    message: String,
    desired: Option<LineId>,
    active: Option<LineId>,
    last_verification: Option<VerificationResult>,
    started: Option<Timestamp>,
    /// `None` while a verification is in progress (the round decides the next time when it ends).
    next_check: Option<Timestamp>,
    mode: SwitchMode,
    restarts: Vec<Timestamp>,
    restart_at: Option<Timestamp>,
    last_core_exit_at: Option<Timestamp>,
    previous_line: Option<LineId>,
    last_switch_closed: Option<u32>,
    loaded_mode: SwitchMode,
    loaded_lines: Vec<LineId>,
    switching_hot: bool,
    controller: bool,
    generation: u64,
    verify_failures: usize,
    user_stopped: bool,
    self_heal_tried: bool,
    disposed: bool,
    danger_shown: bool,
    probe_failing_since: Option<Timestamp>,
    failure: Option<FailureReason>,
    probe_failures: u32,
    line_retry: Option<LineRetry>,
    last_logged_signature: String,
    last_alert: HashMap<String, Timestamp>,
    lifetime: Lifetime,
    probe: Option<Probe>,
    op: Option<Op>,
    queue: VecDeque<OpKind>,
    next_ticket: u64,
    commands: Vec<Command>,
    notices: Vec<Notice>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("stage", &self.stage)
            .field("message", &self.message)
            .field("desired", &self.desired)
            .field("active", &self.active)
            .field("generation", &self.generation)
            .field("op", &self.op)
            .field("queue", &self.queue)
            .field("probe", &self.probe)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// A new idle session that will connect to `desired` when started.
    pub fn new(deps: SessionDeps, options: SessionOptions, desired: Option<LineId>) -> Self {
        Session {
            deps,
            opts: options,
            stage: Stage::Idle,
            message: text::IDLE_HINT.to_owned(),
            desired,
            active: None,
            last_verification: None,
            started: None,
            next_check: Some(Timestamp::MIN),
            mode: SwitchMode::Hot,
            restarts: Vec::new(),
            restart_at: None,
            last_core_exit_at: None,
            previous_line: None,
            last_switch_closed: None,
            loaded_mode: SwitchMode::Hot,
            loaded_lines: Vec::new(),
            switching_hot: false,
            controller: false,
            generation: 0,
            verify_failures: 0,
            user_stopped: true,
            self_heal_tried: false,
            disposed: false,
            danger_shown: false,
            probe_failing_since: None,
            failure: None,
            probe_failures: 0,
            line_retry: None,
            last_logged_signature: String::new(),
            last_alert: HashMap::new(),
            lifetime: Lifetime::None,
            probe: None,
            op: None,
            queue: VecDeque::new(),
            next_ticket: 0,
            commands: Vec::new(),
            notices: Vec::new(),
        }
    }

    // ------------------------------------------------------------------ queries

    /// Current stage.
    pub fn stage(&self) -> Stage {
        self.stage
    }

    /// Current status sentence.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The line the user chose.
    pub fn desired_line(&self) -> Option<&LineId> {
        self.desired.as_ref()
    }

    /// The line the running core uses.
    pub fn active_line(&self) -> Option<&LineId> {
        self.active.as_ref()
    }

    /// The last applied verification result (cleared whenever the state moves on).
    pub fn last_verification(&self) -> Option<&VerificationResult> {
        self.last_verification.as_ref()
    }

    /// When the core was last started.
    pub fn started(&self) -> Option<Timestamp> {
        self.started
    }

    /// When the next periodic verification is due (`None` while one is in progress).
    pub fn next_check(&self) -> Option<Timestamp> {
        self.next_check
    }

    /// Preferred switch mode (applies from the next start).
    pub fn mode(&self) -> SwitchMode {
        self.mode
    }

    /// Changes the preferred switch mode (applies from the next start, including automatic restarts).
    pub fn set_mode(&mut self, mode: SwitchMode) {
        self.mode = mode;
    }

    /// A verification is in flight.
    pub fn checking(&self) -> bool {
        self.probe.is_some()
    }

    /// When the next automatic restart is due (Restarting stage).
    pub fn restart_at(&self) -> Option<Timestamp> {
        self.restart_at
    }

    /// Unexpected exits within the restart window.
    pub fn restart_attempt(&self) -> u32 {
        u32::try_from(self.restarts.len()).unwrap_or(u32::MAX)
    }

    /// When the core last exited unexpectedly.
    pub fn last_core_exit_at(&self) -> Option<Timestamp> {
        self.last_core_exit_at
    }

    /// The line being left during a switch.
    pub fn previous_line(&self) -> Option<&LineId> {
        self.previous_line.as_ref()
    }

    /// Old connections closed by the last hot switch.
    pub fn last_switch_closed(&self) -> Option<u32> {
        self.last_switch_closed
    }

    /// How the running core was built (`None` when no core runs). Differs from [`Self::mode`] until reconnect.
    pub fn loaded_mode(&self) -> Option<SwitchMode> {
        self.deps.core.is_running().then_some(self.loaded_mode)
    }

    /// Why the session failed (`Some` only in the Failed stage).
    pub fn failure(&self) -> Option<FailureReason> {
        if self.stage == Stage::Failed {
            self.failure
        } else {
            None
        }
    }

    /// While connected and the exit probe keeps failing: how many rounds failed in a row and when the next is due.
    /// The connection stays up meanwhile; after `unreachable_after` the round adds `EXIT_UNREACHABLE`.
    pub fn line_retry(&self) -> Option<LineRetry> {
        if self.stage == Stage::Running && self.last_verification.is_some() {
            self.line_retry
        } else {
            None
        }
    }

    /// The current switch keeps traffic inside the tunnel (false: restart switch, a real-IP window).
    pub fn switching_hot(&self) -> bool {
        self.switching_hot
    }

    /// A lifecycle operation is running or queued.
    pub fn busy(&self) -> bool {
        self.op.is_some() || !self.queue.is_empty()
    }

    /// The core process is alive.
    pub fn is_running(&self) -> bool {
        self.deps.core.is_running()
    }

    /// Traffic-light health.
    pub fn health(&self) -> Health {
        match self.stage {
            Stage::Idle => Health::Gray,
            Stage::Starting | Stage::Switching | Stage::Stopping => Health::Yellow,
            Stage::Restarting | Stage::Failed => Health::Red,
            Stage::Running => match self
                .last_verification
                .as_ref()
                .map(VerificationResult::overall)
            {
                None => Health::Yellow,
                Some(Verdict::Ok | Verdict::Info) => Health::Green,
                Some(Verdict::Warning) => Health::Yellow,
                Some(Verdict::Danger) => Health::Red,
            },
        }
    }

    /// The earliest instant at which [`Self::tick`] has something to do (an operation time limit, a due restart or
    /// a due verification). The host may tick more often.
    pub fn next_wakeup(&self) -> Option<Timestamp> {
        let op_deadline = self.op.as_ref().and_then(|op| match &op.phase {
            Phase::Checking { deadline, .. } | Phase::WaitingReady { deadline, .. } => {
                Some(*deadline)
            }
            Phase::SwitchReselect { run, .. } | Phase::HealReselect { run } => Some(run.deadline),
            _ => None,
        });
        let restart = (self.stage == Stage::Restarting)
            .then_some(self.restart_at)
            .flatten();
        let check = (self.stage == Stage::Running && self.probe.is_none())
            .then_some(self.next_check)
            .flatten();
        let probe = self.probe.as_ref().map(|p| p.deadline);
        [op_deadline, restart, check, probe]
            .into_iter()
            .flatten()
            .min()
    }

    /// Everything a client may show.
    pub fn snapshot(&self) -> SessionSnapshot {
        SessionSnapshot {
            stage: self.stage,
            health: self.health(),
            message: self.message.clone(),
            desired_line: self.desired.clone(),
            active_line: self.active.clone(),
            previous_line: self.previous_line.clone(),
            last_switch_closed: self.last_switch_closed,
            verification: self.last_verification.clone(),
            started: self.started,
            checking: self.checking(),
            restart_at: self.restart_at,
            last_core_exit_at: self.last_core_exit_at,
            restart_attempt: self.restart_attempt(),
            mode: self.mode,
            loaded_mode: self.loaded_mode(),
            switching_hot: self.switching_hot,
            busy: self.busy(),
            failure: self.failure(),
            line_retry: self.line_retry(),
        }
    }

    /// Commands issued since the last call, in order.
    pub fn take_commands(&mut self) -> Vec<Command> {
        std::mem::take(&mut self.commands)
    }

    /// Notices raised since the last call, in order.
    pub fn take_notices(&mut self) -> Vec<Notice> {
        std::mem::take(&mut self.notices)
    }

    /// The status sentence for a verification result.
    pub fn headline(&self, r: &VerificationResult) -> String {
        if let Some(worst) = r.worst() {
            return worst.message.clone();
        }
        if let Some(f) = r.find(&[codes::COLOCATED]) {
            return f.message.clone();
        }
        if let Some(f) = r.find(&[codes::EXIT_IP_CHANGED]) {
            return f.message.clone();
        }
        text::verified_headline(
            &self.name(&r.line_id),
            r.exit_ip.as_deref().unwrap_or_default(),
            r.china_reachable,
        )
    }

    // ------------------------------------------------------------------ user operations

    /// Connect to the chosen line.
    pub fn start(&mut self) {
        if self.disposed || matches!(self.stage, Stage::Starting | Stage::Stopping) {
            return;
        }
        self.user_stopped = false;
        self.restarts.clear();
        self.restart_at = None;
        self.run_op(OpKind::Start { restart: false });
        self.pump();
    }

    /// The host found, before connecting, a reason not to connect (another proxy core or VPN holds the network):
    /// instead of calling [`Self::start`], it reports it here and the session enters the Failed stage with the
    /// matching reason. Ignored unless the session is idle or failed with no core running and nothing queued.
    pub fn refuse_start(&mut self, refusal: StartRefusal) {
        if self.disposed
            || !matches!(self.stage, Stage::Idle | Stage::Failed)
            || self.busy()
            || self.deps.core.is_running()
        {
            return;
        }
        let (reason, message) = match refusal {
            StartRefusal::ForeignCore => (FailureReason::ForeignCore, text::FOREIGN_CORE),
            StartRefusal::OtherVpn => (FailureReason::OtherVpn, text::OTHER_VPN),
        };
        self.fail(reason, message.to_owned());
    }

    /// Disconnect. Cancels whatever start or switch is in progress.
    pub fn stop(&mut self) {
        if self.disposed {
            return;
        }
        self.user_stopped = true;
        self.restart_at = None;
        self.generation += 1;
        self.cancel_lifetime();
        self.cancel_probe();
        self.last_verification = None;
        if self.stage != Stage::Idle || self.deps.core.is_running() {
            self.transition(Stage::Stopping, text::STOPPING.to_owned());
        }
        self.run_op(OpKind::Stop);
        self.pump();
    }

    /// Choose a line; switches at once when connected. Unknown ids are ignored; an incomplete line raises
    /// `EXIT_NOT_CONFIGURED` and is not chosen.
    pub fn switch_to(&mut self, line: &LineId) {
        if self.disposed {
            return;
        }
        let Some(name) = self.deps.lines.line_name(line) else {
            return;
        };
        if !self.deps.lines.usable_lines().contains(line) {
            self.raise(
                "EXIT_NOT_CONFIGURED",
                Verdict::Warning,
                text::ALERT_NOT_CONFIGURED_TITLE,
                text::alert_not_configured(&name),
                true,
            );
            return;
        }
        if self.desired.as_ref() != Some(line) {
            self.desired = Some(line.clone());
            self.notices
                .push(Notice::DesiredLineChanged(Some(line.clone())));
            self.event(
                "desired-exit",
                &text::line_chosen_event(&name),
                None,
                EventLevel::Info,
            );
        }
        if !self.deps.core.is_running()
            && !matches!(self.stage, Stage::Starting | Stage::Restarting)
        {
            return;
        }
        self.run_op(OpKind::Switch);
        self.pump();
    }

    /// Tells the session that `line` in the running configuration no longer matches the host's current
    /// parameters (the host changed them after the configuration was built). A later switch to it then
    /// rebuilds the configuration, exactly as for a line that was never loaded, instead of selecting the
    /// stale copy through the controller. The line in use is not affected (it changes at the next start).
    pub fn forget_loaded(&mut self, line: &LineId) {
        self.loaded_lines.retain(|l| l != line);
    }

    /// Forgets the chosen line, for instance after the host deleted it. Applies only while nothing is connected:
    /// the stage is Idle or Failed, the core does not run and no operation is running or queued. Otherwise nothing
    /// changes and `false` is returned.
    ///
    /// When a line was chosen, [`Notice::DesiredLineChanged`] with `None` asks the host to persist that no line is
    /// chosen. Afterwards [`Self::start`] behaves as for a session created without a line: it fails with
    /// [`FailureReason::NoLine`]. The stage and message are left as they are.
    pub fn clear_selection(&mut self) -> bool {
        if self.disposed
            || !matches!(self.stage, Stage::Idle | Stage::Failed)
            || self.busy()
            || self.deps.core.is_running()
        {
            return false;
        }
        if self.desired.take().is_some() {
            self.notices.push(Notice::DesiredLineChanged(None));
            self.event(
                "desired-exit",
                text::SELECTION_CLEARED_EVENT,
                None,
                EventLevel::Info,
            );
        }
        true
    }

    /// "立即重连": skips the remaining restart wait, starts again after a failed recovery, or rebuilds a running
    /// core whose exit is in danger.
    ///
    /// In the Idle or Failed stage (with no core running) this is [`Self::start`] and connects without any further
    /// check, so the host must first run the same pre-connect checks it runs before `start` (another sing-box
    /// holds the network, another VPN controls it) and, when one finds a reason not to connect, call
    /// [`Self::refuse_start`] instead of this.
    pub fn restart_now(&mut self) {
        if self.disposed {
            return;
        }
        if self.stage == Stage::Restarting {
            self.restart_at = Some(self.now());
            self.tick();
        } else if matches!(self.stage, Stage::Failed | Stage::Idle) && !self.deps.core.is_running()
        {
            self.start();
        } else if self.stage == Stage::Running && self.deps.core.is_running() {
            self.run_op(OpKind::Reconnect);
            self.pump();
        }
    }

    /// Re-runs the verification now (when connected and none is in flight).
    pub fn verify_now(&mut self) {
        if self.stage == Stage::Running && self.deps.core.is_running() && self.probe.is_none() {
            self.start_verify();
        }
        self.pump();
    }

    /// The network changed: discard the running verification and verify again after the debounce.
    pub fn network_changed(&mut self) {
        if self.stage != Stage::Running {
            return;
        }
        // One network change raises several address notifications: only the first of a burst (the one that still
        // finds a result) is written, so the event log shows when a recheck was caused by the network.
        if self.last_verification.is_some() {
            self.event(
                "network",
                text::NETWORK_CHANGED_EVENT,
                None,
                EventLevel::Info,
            );
        }
        self.generation += 1;
        self.cancel_probe();
        self.last_verification = None;
        self.next_check = Some(self.now().plus(self.opts.network_debounce));
        self.transition(Stage::Running, text::NETWORK_CHANGED.to_owned());
    }

    /// The computer resumed from sleep: handled like a network change.
    pub fn resumed(&mut self) {
        self.network_changed();
    }

    /// Periodic housekeeping: operation time limits, crash detection, scheduled restarts and verification.
    pub fn tick(&mut self) {
        if self.disposed {
            return;
        }
        let now = self.now();
        self.check_op_limits(now);
        if self.probe.as_ref().is_some_and(|p| now >= p.deadline)
            && let Some(probe) = self.probe.take()
        {
            self.commands.push(Command::Cancel {
                ticket: probe.ticket,
            });
            self.verify_finished(
                probe,
                VerifyOutcome::Failed(text::VERIFY_TIMEOUT.to_owned()),
            );
        }
        if self.stage == Stage::Running && !self.busy() && !self.deps.core.is_running() {
            self.handle_unexpected_exit();
        }
        if self.stage == Stage::Restarting
            && self.restart_at.is_some_and(|due| now >= due)
            && !self.user_stopped
            && !self.busy()
        {
            self.restart_at = None;
            self.run_op(OpKind::Start { restart: true });
            self.pump();
        }
        if self.stage == Stage::Running
            && self.deps.core.is_running()
            && !self.busy()
            && self.probe.is_none()
            && self.next_check.is_some_and(|due| now >= due)
        {
            self.start_verify();
        }
        self.pump();
    }

    /// Reports the outcome of a command. Unknown or stale tickets are ignored.
    pub fn complete(&mut self, ticket: Ticket, completion: Completion) {
        if self.op.as_ref().is_some_and(|op| op.ticket == ticket) {
            if let Some(op) = self.op.take() {
                self.continue_op(op, completion);
            }
        } else if self.probe.as_ref().is_some_and(|p| p.ticket == ticket)
            && let Completion::Verified(outcome) = completion
            && let Some(probe) = self.probe.take()
        {
            self.verify_finished(probe, outcome);
        }
        self.pump();
    }

    /// Shuts the session down for good: cancels everything and asks the host to terminate the core.
    pub fn shutdown(&mut self) {
        if self.disposed {
            return;
        }
        self.disposed = true;
        self.user_stopped = true;
        self.generation += 1;
        self.cancel_lifetime();
        self.cancel_probe();
        self.queue.clear();
        self.commands.push(Command::DisposeCore);
    }

    // ------------------------------------------------------------------ operation queue

    fn run_op(&mut self, kind: OpKind) {
        self.queue.push_back(kind);
    }

    /// Starts queued operations while none is running. An operation that finishes without waiting lets the next
    /// one start in the same call.
    fn pump(&mut self) {
        while self.op.is_none() {
            let Some(kind) = self.queue.pop_front() else {
                break;
            };
            match kind {
                OpKind::Start { restart } => self.do_start(restart),
                OpKind::Stop => self.do_stop(),
                OpKind::Switch => self.switch_step(),
                OpKind::Reconnect => self.do_reconnect(),
                OpKind::Reselect => self.do_reselect(),
            }
        }
    }

    fn ticket(&mut self) -> Ticket {
        self.next_ticket += 1;
        Ticket(self.next_ticket)
    }

    /// Issues a command and makes the current operation wait for it in `phase`.
    fn wait_for(&mut self, phase: Phase, command: impl FnOnce(Ticket) -> Command) {
        let ticket = self.ticket();
        self.commands.push(command(ticket));
        self.op = Some(Op { ticket, phase });
    }

    /// Cancels the connection's lifetime: a running operation waiting on something cancellable ends at once.
    fn cancel_lifetime(&mut self) {
        if self.lifetime == Lifetime::Active {
            self.lifetime = Lifetime::Cancelled;
        }
        if self.op.as_ref().is_some_and(|op| op.phase.cancellable())
            && let Some(op) = self.op.take()
        {
            self.commands.push(Command::Cancel { ticket: op.ticket });
        }
    }

    fn continue_op(&mut self, op: Op, completion: Completion) {
        match (op.phase, completion) {
            (
                Phase::Checking {
                    line,
                    mode,
                    config,
                    loaded,
                    restart,
                    version,
                    ..
                },
                Completion::ConfigChecked(result),
            ) => match result {
                Err(message) => self.start_failed(
                    line,
                    restart,
                    version,
                    FailureReason::ConfigRejected,
                    message,
                ),
                Ok(()) => self.launch(line, mode, &config, loaded, restart, version),
            },
            (
                Phase::WaitingReady {
                    line,
                    mode,
                    restart,
                    version,
                    ..
                },
                Completion::CoreReady(outcome),
            ) => match outcome {
                ReadyOutcome::Ready => self.ready(line, mode, restart, version),
                ReadyOutcome::Exited { code } => {
                    let code = code.or_else(|| self.deps.core.exit_code());
                    let failure = self.explain_exit(text::CORE_EXITED_ON_START, code);
                    self.start_failed(line, restart, version, FailureReason::CoreFailed, failure);
                }
            },
            (
                Phase::StoppingAfterFailure {
                    line,
                    restart,
                    version,
                    reason,
                    failure,
                },
                Completion::CoreStopped(_),
            ) => {
                self.report_start_failure(line, restart, version, reason, failure);
            }
            (Phase::Stopping, Completion::CoreStopped(result)) => self.finish_stop(result),
            (Phase::SwitchReselect { from, version, run }, Completion::Controller(reply)) => {
                match self.reselect_advance(run, reply) {
                    Ok((run, request)) => self
                        .wait_for(Phase::SwitchReselect { from, version, run }, |ticket| {
                            Command::Controller { ticket, request }
                        }),
                    Err((target, end)) => self.switch_reselected(from, target, version, end),
                }
            }
            (
                Phase::SwitchRestarting | Phase::ReconnectStopping,
                Completion::CoreStopped(result),
            ) => self.restart_after_stop(result),
            (Phase::HealReselect { run }, Completion::Controller(reply)) => {
                match self.reselect_advance(run, reply) {
                    Ok((run, request)) => self.wait_for(Phase::HealReselect { run }, |ticket| {
                        Command::Controller { ticket, request }
                    }),
                    Err((target, end)) => self.healed(target, end),
                }
            }
            // A completion of the wrong kind for this ticket: the host broke the protocol. Keep waiting.
            (phase, _) => {
                self.op = Some(Op {
                    ticket: op.ticket,
                    phase,
                })
            }
        }
    }

    /// Enforces the time limits of the running operation.
    fn check_op_limits(&mut self, now: Timestamp) {
        let expired = match self.op.as_ref().map(|op| &op.phase) {
            Some(Phase::Checking { deadline, .. }) => now >= *deadline,
            Some(Phase::WaitingReady { deadline, .. }) => {
                !self.deps.core.is_running() || now >= *deadline
            }
            Some(Phase::SwitchReselect { run, .. } | Phase::HealReselect { run }) => {
                now >= run.deadline
            }
            _ => false,
        };
        if !expired {
            return;
        }
        let Some(op) = self.op.take() else {
            return;
        };
        self.commands.push(Command::Cancel { ticket: op.ticket });
        match op.phase {
            Phase::Checking {
                line,
                restart,
                version,
                ..
            } => {
                self.start_failed(
                    line,
                    restart,
                    version,
                    FailureReason::CoreFailed,
                    text::CHECK_TIMEOUT.to_owned(),
                );
            }
            Phase::WaitingReady {
                line,
                restart,
                version,
                ..
            } => {
                let failure = if self.deps.core.is_running() {
                    text::READY_TIMEOUT.to_owned()
                } else {
                    let code = self.deps.core.exit_code();
                    self.explain_exit(text::CORE_EXITED_ON_START, code)
                };
                self.start_failed(line, restart, version, FailureReason::CoreFailed, failure);
            }
            Phase::SwitchReselect { from, version, run } => {
                self.switch_reselected(from, run.target, version, ReselectEnd::TimedOut)
            }
            Phase::HealReselect { run } => self.healed(run.target, ReselectEnd::TimedOut),
            phase => {
                self.op = Some(Op {
                    ticket: op.ticket,
                    phase,
                })
            }
        }
    }

    // ------------------------------------------------------------------ start

    fn do_start(&mut self, restart: bool) {
        if self.disposed || self.user_stopped || self.deps.core.is_running() {
            return;
        }
        let Some(line) = self.desired.clone() else {
            self.fail(FailureReason::NoLine, text::NO_LINE_CHOSEN.to_owned());
            return;
        };
        let usable = self.deps.lines.usable_lines();
        if !usable.contains(&line) {
            let name = self.name(&line);
            self.fail(FailureReason::NoLine, text::line_incomplete(&name));
            return;
        }
        self.lifetime = Lifetime::Active;
        self.generation += 1;
        let version = self.generation;
        self.cancel_probe();
        self.last_verification = None;
        self.last_switch_closed = None;
        self.switching_hot = false;
        self.probe_failing_since = None;
        self.probe_failures = 0;
        self.verify_failures = 0;
        self.self_heal_tried = false;
        let name = self.name(&line);
        if restart {
            self.transition(Stage::Restarting, text::auto_reconnecting(&name));
        } else {
            self.transition(Stage::Starting, text::connecting(&name));
        }

        let mode = if usable.len() > 1 {
            self.mode
        } else {
            SwitchMode::Single
        };
        match self.deps.config.build(&line, mode) {
            Err(message) => self.start_failed(
                line,
                restart,
                version,
                FailureReason::ConfigRejected,
                message,
            ),
            Ok(built) => {
                let deadline = self.now().plus(self.opts.check_timeout);
                let sent = built.text.clone();
                self.wait_for(
                    Phase::Checking {
                        line,
                        mode,
                        config: built.text,
                        loaded: built.loaded,
                        deadline,
                        restart,
                        version,
                    },
                    |ticket| Command::CheckConfig {
                        ticket,
                        config: sent,
                    },
                );
            }
        }
    }

    /// The configuration passed the check: launch the core and wait until it is ready.
    fn launch(
        &mut self,
        line: LineId,
        mode: SwitchMode,
        config: &ConfigText,
        loaded: Vec<LineId>,
        restart: bool,
        version: u64,
    ) {
        if let Err(message) = self.deps.core.start(config) {
            self.start_failed(line, restart, version, FailureReason::CoreFailed, message);
            return;
        }
        self.started = Some(self.now());
        self.controller = true;
        self.loaded_mode = mode;
        self.loaded_lines = loaded;
        if !self.deps.core.is_running() {
            let code = self.deps.core.exit_code();
            let failure = self.explain_exit(text::CORE_EXITED_ON_START, code);
            self.start_failed(line, restart, version, FailureReason::CoreFailed, failure);
            return;
        }
        let deadline = self.now().plus(self.opts.ready_timeout);
        self.wait_for(
            Phase::WaitingReady {
                line,
                mode,
                deadline,
                restart,
                version,
            },
            |ticket| Command::WaitReady { ticket },
        );
    }

    /// The core is ready. The `core-started` event carries `{"restart": true}` when this was an automatic restart.
    fn ready(&mut self, line: LineId, mode: SwitchMode, restart: bool, version: u64) {
        self.active = Some(line.clone());
        self.commands.push(Command::FlushDns);
        if version != self.generation {
            return;
        }
        let name = self.name(&line);
        self.event(
            "core-started",
            &text::core_started_event(&name, mode == SwitchMode::Hot),
            Some(json!({ "restart": restart })),
            EventLevel::Info,
        );
        self.transition(Stage::Running, text::CONNECTED_VERIFYING.to_owned());
        self.start_verify();
        if self.desired != self.active && self.active.is_some() && !self.user_stopped {
            self.run_op(OpKind::Switch);
        }
    }

    /// Something went wrong during start: stop the core, then report.
    fn start_failed(
        &mut self,
        line: LineId,
        restart: bool,
        version: u64,
        reason: FailureReason,
        failure: String,
    ) {
        self.wait_for(
            Phase::StoppingAfterFailure {
                line,
                restart,
                version,
                reason,
                failure,
            },
            |ticket| Command::StopCore { ticket },
        );
    }

    fn report_start_failure(
        &mut self,
        line: LineId,
        restart: bool,
        version: u64,
        reason: FailureReason,
        failure: String,
    ) {
        self.active = None;
        if version != self.generation {
            return;
        }
        let explained = self.deps.explainer.explain(&failure);
        let tail = self.deps.core.recent_output();
        self.event(
            "start-failed",
            &text::start_failed_event(&explained),
            Some(json!({ "exit": line.as_str(), "detail": failure, "tail": tail })),
            EventLevel::Danger,
        );
        if restart && self.schedule_restart(&text::restart_failed(&explained)) {
            return;
        }
        // An automatic restart that cannot be rescheduled ends the recovery, whatever stopped this attempt.
        let reason = if restart {
            FailureReason::RestartFailed
        } else {
            reason
        };
        self.fail(reason, explained);
        if restart {
            self.raise(
                "CORE_RESTART_EXHAUSTED",
                Verdict::Danger,
                text::ALERT_RESTART_FAILED_TITLE,
                text::ALERT_RESTART_FAILED.to_owned(),
                true,
            );
        }
    }

    fn explain_exit(&self, what: &str, exit_code: Option<i32>) -> String {
        let tail = self.deps.core.recent_output();
        let cause = (!tail.trim().is_empty()).then(|| self.deps.explainer.explain(&tail));
        text::core_exit_explained(what, exit_code, cause.as_deref())
    }

    // ------------------------------------------------------------------ stop

    fn do_stop(&mut self) {
        if self.disposed {
            return;
        }
        self.cancel_probe();
        if self.deps.core.is_running() {
            self.wait_for(Phase::Stopping, |ticket| Command::StopCore { ticket });
        } else {
            self.finish_stop(Ok(true));
        }
    }

    fn finish_stop(&mut self, result: Result<bool, String>) {
        self.controller = false;
        self.active = None;
        if !self.user_stopped {
            return;
        }
        match result {
            Ok(graceful) => {
                let event = if graceful {
                    text::STOPPED_EVENT
                } else {
                    text::STOPPED_FORCED_EVENT
                };
                self.event("stopped", event, None, EventLevel::Info);
                let message = if graceful {
                    text::STOPPED
                } else {
                    text::STOPPED_FORCED
                };
                self.transition(Stage::Idle, message.to_owned());
            }
            Err(error) => {
                self.event("stopped", &error, None, EventLevel::Info);
                let explained = self.deps.explainer.explain(&error);
                self.fail(FailureReason::StopFailed, explained);
            }
        }
    }

    // ------------------------------------------------------------------ switch

    /// One pass of the switch loop: runs while the chosen line differs from the active one.
    fn switch_step(&mut self) {
        let (Some(from), Some(target)) = (self.active.clone(), self.desired.clone()) else {
            return;
        };
        if self.disposed
            || self.user_stopped
            || !self.deps.core.is_running()
            || from == target
            || self.lifetime == Lifetime::None
        {
            return;
        }
        self.previous_line = Some(from.clone());
        self.last_switch_closed = None;
        self.generation += 1;
        let version = self.generation;
        self.cancel_probe();
        self.last_verification = None;
        let name = self.name(&target);
        self.transition(Stage::Switching, text::switching(&name));

        // A hot switch goes through the controller, which only knows the lines loaded in the running configuration:
        // any other target (the builder may load fewer lines than are usable) is reached by restarting the core.
        let loaded = self.loaded_lines.contains(&target);
        let hot = self.loaded_mode == SwitchMode::Hot && loaded && self.controller;
        if self.loaded_mode == SwitchMode::Hot && self.controller && !loaded {
            self.event(
                "switch-not-loaded",
                text::SWITCH_NOT_LOADED_EVENT,
                Some(json!({ "to": target.as_str() })),
                EventLevel::Info,
            );
        }
        self.switching_hot = hot;
        let message = if hot {
            text::switching_hot(&name)
        } else {
            text::switching_restart(&name)
        };
        self.transition(Stage::Switching, message);
        if !hot {
            self.switch_by_restart(from, target);
            return;
        }
        // With the lifetime already cancelled there is nothing to do: the switch ends like a cancelled one.
        if let Some((run, request)) = self.reselect_begin(target) {
            self.wait_for(Phase::SwitchReselect { from, version, run }, |ticket| {
                Command::Controller { ticket, request }
            });
        }
    }

    fn switch_by_restart(&mut self, from: LineId, target: LineId) {
        let (from_name, to_name) = (self.name(&from), self.name(&target));
        self.event(
            "switch",
            &text::switched_restart_event(&from_name, &to_name),
            Some(json!({ "from": from.as_str(), "to": target.as_str(), "mode": "restart" })),
            EventLevel::Info,
        );
        self.transition(Stage::Switching, text::switching_restart(&to_name));
        self.wait_for(Phase::SwitchRestarting, |ticket| Command::StopCore {
            ticket,
        });
    }

    fn switch_reselected(&mut self, from: LineId, target: LineId, version: u64, end: ReselectEnd) {
        let closed = match end {
            ReselectEnd::Done(closed) => closed,
            ReselectEnd::Failed(reason) => {
                self.event(
                    "switch-fallback",
                    &text::switch_fallback_event(&reason),
                    None,
                    EventLevel::Warn,
                );
                self.switching_hot = false;
                self.switch_by_restart(from, target);
                return;
            }
            ReselectEnd::TimedOut => {
                self.event(
                    "switch-fallback",
                    &text::switch_fallback_event(text::SWITCH_TIMEOUT),
                    None,
                    EventLevel::Warn,
                );
                self.switching_hot = false;
                self.switch_by_restart(from, target);
                return;
            }
        };
        self.last_switch_closed = Some(closed);
        self.active = Some(target.clone());
        self.commands.push(Command::FlushDns);
        let (from_name, to_name) = (self.name(&from), self.name(&target));
        self.event(
            "switch",
            &text::switched_hot_event(&from_name, &to_name, closed),
            Some(json!({ "from": from.as_str(), "to": target.as_str(), "closed": closed, "mode": "hot" })),
            EventLevel::Info,
        );
        if version != self.generation {
            return;
        }
        self.self_heal_tried = false;
        self.verify_failures = 0;
        self.probe_failing_since = None;
        self.probe_failures = 0;
        self.previous_line = None;
        self.transition(Stage::Running, text::switched(&to_name, closed));
        self.start_verify();
        self.switch_step();
    }

    // ------------------------------------------------------------------ reconnect and self-heal

    fn do_reconnect(&mut self) {
        if self.disposed || self.user_stopped || !self.deps.core.is_running() {
            return;
        }
        self.generation += 1;
        self.cancel_lifetime();
        self.cancel_probe();
        self.last_verification = None;
        let name = self
            .desired
            .as_ref()
            .map(|l| self.name(l))
            .unwrap_or_default();
        self.transition(Stage::Starting, text::reconnecting(&name));
        self.event("reconnect", text::RECONNECT_EVENT, None, EventLevel::Info);
        self.wait_for(Phase::ReconnectStopping, |ticket| Command::StopCore {
            ticket,
        });
    }

    /// The core was stopped to switch line by restart or to reconnect: start it again on the chosen line. A core
    /// that is still running could not be stopped; starting is impossible then, so the session fails visibly (with
    /// the core still up) instead of staying in Switching or Starting with nothing in progress. [`Self::stop`]
    /// remains available to stop it.
    fn restart_after_stop(&mut self, result: Result<bool, String>) {
        self.active = None;
        if !self.deps.core.is_running() {
            self.do_start(false);
            return;
        }
        let detail = result.err().unwrap_or_default();
        self.event(
            "stop-failed",
            text::RESTART_STOP_FAILED,
            Some(json!({ "detail": detail })),
            EventLevel::Danger,
        );
        self.fail(
            FailureReason::StopFailed,
            text::RESTART_STOP_FAILED.to_owned(),
        );
    }

    fn do_reselect(&mut self) {
        let Some(line) = self.active.clone() else {
            return;
        };
        if self.lifetime == Lifetime::None || !self.deps.core.is_running() || !self.controller {
            return;
        }
        if let Some((run, request)) = self.reselect_begin(line) {
            self.wait_for(Phase::HealReselect { run }, |ticket| Command::Controller {
                ticket,
                request,
            });
        }
    }

    fn healed(&mut self, line: LineId, end: ReselectEnd) {
        match end {
            ReselectEnd::Done(closed) => {
                self.commands.push(Command::FlushDns);
                let name = self.name(&line);
                self.event(
                    "self-heal",
                    &text::self_heal_event(&name, closed),
                    None,
                    EventLevel::Warn,
                );
                self.generation += 1;
                self.start_verify();
            }
            ReselectEnd::Failed(reason) => {
                self.event(
                    "self-heal-failed",
                    &text::self_heal_failed_event(&reason),
                    None,
                    EventLevel::Warn,
                );
            }
            // A self-heal that runs out of time ends silently.
            ReselectEnd::TimedOut => {}
        }
    }

    /// First step of a reselect, or `None` when the lifetime is already cancelled.
    fn reselect_begin(&mut self, target: LineId) -> Option<(ReselectRun, ControllerRequest)> {
        if self.lifetime == Lifetime::Cancelled {
            return None;
        }
        let deadline = self.now().plus(self.opts.switch_timeout);
        let request = ControllerRequest::Select {
            line: target.clone(),
        };
        Some((
            ReselectRun {
                target,
                deadline,
                step: ReselectStep::Select,
                closed: 0,
            },
            request,
        ))
    }

    /// Next step of a reselect: select, read back, list connections, close every overseas connection still bound to
    /// another line.
    fn reselect_advance(
        &mut self,
        mut run: ReselectRun,
        reply: Result<ControllerReply, String>,
    ) -> Result<(ReselectRun, ControllerRequest), (LineId, ReselectEnd)> {
        let reply = match reply {
            Ok(reply) => reply,
            Err(reason) => return Err((run.target, ReselectEnd::Failed(reason))),
        };
        let step = std::mem::replace(&mut run.step, ReselectStep::Select);
        match (step, reply) {
            (ReselectStep::Select, ControllerReply::Done) => {
                run.step = ReselectStep::ReadBack;
                Ok((run, ControllerRequest::ReadSelected))
            }
            (ReselectStep::ReadBack, ControllerReply::Selected(member)) => {
                if member.as_deref() == Some(run.target.as_str()) {
                    run.step = ReselectStep::List;
                    Ok((run, ControllerRequest::ListConnections))
                } else {
                    let reason = text::selector_still_on(member.as_deref().unwrap_or_default());
                    Err((run.target, ReselectEnd::Failed(reason)))
                }
            }
            (ReselectStep::List, ControllerReply::Connections(list)) => {
                let ids: VecDeque<String> = connections_to_close(&list, &run.target).into();
                self.reselect_close_next(run, ids)
            }
            (ReselectStep::Close(ids), ControllerReply::Closed(closed)) => {
                if closed {
                    run.closed += 1;
                }
                self.reselect_close_next(run, ids)
            }
            _ => Err((
                run.target,
                ReselectEnd::Failed(text::CONTROLLER_UNEXPECTED.to_owned()),
            )),
        }
    }

    fn reselect_close_next(
        &mut self,
        mut run: ReselectRun,
        mut ids: VecDeque<String>,
    ) -> Result<(ReselectRun, ControllerRequest), (LineId, ReselectEnd)> {
        match ids.pop_front() {
            None => Err((run.target, ReselectEnd::Done(run.closed))),
            Some(id) => {
                run.step = ReselectStep::Close(ids);
                Ok((run, ControllerRequest::Close { id }))
            }
        }
    }

    // ------------------------------------------------------------------ crash handling

    fn handle_unexpected_exit(&mut self) {
        let code = self.deps.core.exit_code();
        self.last_core_exit_at = Some(self.now());
        self.generation += 1;
        self.cancel_probe();
        self.last_verification = None;
        self.active = None;
        let message = format!(
            "{}{}",
            self.explain_exit(text::CORE_EXITED, code),
            text::REAL_IP_SUFFIX
        );
        let tail = self.deps.core.recent_output();
        self.event(
            "core-exit",
            &message,
            Some(json!({ "exitCode": code, "tail": tail })),
            EventLevel::Danger,
        );
        if !self.schedule_restart(text::CORE_EXITED_UNEXPECTEDLY) {
            self.fail(
                FailureReason::RestartFailed,
                text::RESTARTS_EXHAUSTED.to_owned(),
            );
            self.raise(
                "CORE_RESTART_EXHAUSTED",
                Verdict::Danger,
                text::ALERT_CRASHES_TITLE,
                text::ALERT_CRASHES.to_owned(),
                true,
            );
        }
    }

    fn schedule_restart(&mut self, reason: &str) -> bool {
        if self.user_stopped {
            return false;
        }
        let now = self.now();
        let window = millis(self.opts.restart_window);
        self.restarts.retain(|t| now.millis_since(*t) <= window);
        let Some(delay) = self.opts.restart_delays.get(self.restarts.len()).copied() else {
            return false;
        };
        self.restarts.push(now);
        self.restart_at = Some(now.plus(delay));
        let name = self
            .desired
            .as_ref()
            .map(|l| self.name(l))
            .unwrap_or_default();
        let seconds = (delay.as_millis() + 500) / 1000;
        let seconds = u64::try_from(seconds).unwrap_or(u64::MAX);
        self.transition(
            Stage::Restarting,
            text::restart_scheduled(reason, seconds, &name),
        );
        self.raise(
            "CORE_EXITED",
            Verdict::Danger,
            text::ALERT_CORE_EXITED_TITLE,
            text::alert_core_exited(&name),
            true,
        );
        true
    }

    // ------------------------------------------------------------------ verification

    fn start_verify(&mut self) {
        if self.lifetime == Lifetime::None {
            return;
        }
        let Some(line) = self.active.clone() else {
            return;
        };
        // A round still in flight is superseded; its result would describe an older state.
        if let Some(old) = self.probe.take() {
            self.commands.push(Command::Cancel { ticket: old.ticket });
        }
        let version = self.generation;
        self.next_check = None;
        if self.lifetime == Lifetime::Cancelled {
            self.reschedule_after_discard(version);
            return;
        }
        let ticket = self.ticket();
        self.commands.push(Command::Verify {
            ticket,
            line: line.clone(),
        });
        let deadline = self.now().plus(self.opts.verify_timeout);
        self.probe = Some(Probe {
            ticket,
            version,
            line,
            deadline,
        });
    }

    /// Abandons the round in flight (its result can no longer be applied).
    fn cancel_probe(&mut self) {
        if let Some(probe) = self.probe.take() {
            self.commands.push(Command::Cancel {
                ticket: probe.ticket,
            });
            self.reschedule_after_discard(probe.version);
        }
    }

    fn reschedule_after_discard(&mut self, version: u64) {
        if self.next_check.is_none() {
            let now = self.now();
            self.next_check = Some(if version == self.generation {
                now.plus(self.opts.verify_retry.first().copied().unwrap_or_default())
            } else {
                now
            });
        }
    }

    fn verify_finished(&mut self, probe: Probe, outcome: VerifyOutcome) {
        let result = match outcome {
            VerifyOutcome::Cancelled => {
                self.reschedule_after_discard(probe.version);
                return;
            }
            VerifyOutcome::Failed(reason) => VerificationResult::with_findings(
                probe.line.clone(),
                self.now(),
                vec![Finding::new(
                    codes::EXIT_PROBE_FAILED,
                    Verdict::Warning,
                    text::exit_probe_failed(&reason),
                )],
            ),
            VerifyOutcome::Done(result) => *result,
        };
        if probe.version != self.generation
            || !self.deps.core.is_running()
            || self.active.as_ref() != Some(&probe.line)
            || self.stage != Stage::Running
        {
            self.reschedule_after_discard(probe.version);
            return;
        }
        self.apply(result);
    }

    fn apply(&mut self, mut result: VerificationResult) {
        let now = self.now();
        if result.has(codes::EXIT_PROBE_FAILED) {
            let since = *self.probe_failing_since.get_or_insert(now);
            if now.at_least(since, self.opts.unreachable_after) {
                let minutes = self.opts.unreachable_after.as_secs() / 60;
                let name = self.name(&result.line_id);
                result.findings.push(Finding::new(
                    codes::EXIT_UNREACHABLE,
                    Verdict::Danger,
                    text::exit_unreachable(&name, minutes),
                ));
            }
        } else {
            self.probe_failing_since = None;
            self.probe_failures = 0;
        }

        let overall = result.overall();
        if overall <= Verdict::Info {
            self.verify_failures = 0;
            self.next_check = Some(now.plus(self.opts.verify_interval));
        } else {
            let retry = &self.opts.verify_retry;
            let index = self.verify_failures.min(retry.len().saturating_sub(1));
            self.next_check = Some(now.plus(retry.get(index).copied().unwrap_or_default()));
            self.verify_failures += 1;
        }
        let probe_failed = result.has(codes::EXIT_PROBE_FAILED);
        if probe_failed {
            self.probe_failures = self.probe_failures.saturating_add(1);
        }
        self.line_retry = match self.next_check {
            Some(next_at) if probe_failed => Some(LineRetry {
                attempt: self.probe_failures,
                next_at,
            }),
            _ => None,
        };

        let headline = self.headline(&result);
        let codes_list: Vec<&str> = result.findings.iter().map(|f| f.code.as_str()).collect();
        let signature = format!(
            "{}|{}|{}",
            codes_list.join(","),
            result.exit_ip.as_deref().unwrap_or_default(),
            result.real_ip.as_deref().unwrap_or_default()
        );
        if signature != self.last_logged_signature {
            self.last_logged_signature = signature;
            let message = if overall <= Verdict::Info {
                text::verified_event(
                    result.exit_ip.as_deref().unwrap_or_default(),
                    &self.name(&result.line_id),
                )
            } else {
                headline.clone()
            };
            let dns: Vec<serde_json::Value> = result
                .dns_attempts
                .iter()
                .map(|a| json!({ "outcome": a.outcome, "error": a.error, "ms": a.elapsed_ms, "probe": a.probe_answered }))
                .collect();
            let data = json!({
                "exit": result.line_id.as_str(),
                "exitIp": result.exit_ip,
                "domainExitIp": result.domain_exit_ip,
                "realIp": result.real_ip.as_deref().map(text::mask_ip),
                "expected": result.expected_ips,
                "findings": codes_list,
                "dns": dns,
            });
            let level = match overall {
                Verdict::Danger => EventLevel::Danger,
                Verdict::Warning => EventLevel::Warn,
                _ => EventLevel::Ok,
            };
            self.event("verify", &message, Some(data), level);
        }

        if self.loaded_mode == SwitchMode::Hot
            && !self.self_heal_tried
            && (result.has(codes::EXIT_MISMATCH) || result.has(codes::DOMAIN_EXIT_MISMATCH))
        {
            self.self_heal_tried = true;
            self.run_op(OpKind::Reselect);
        }
        if overall == Verdict::Danger {
            if let Some(worst) = result.worst() {
                let (code, message) = (worst.code.clone(), worst.message.clone());
                self.raise(
                    &code,
                    Verdict::Danger,
                    text::alert_title(&code),
                    message,
                    false,
                );
                self.danger_shown = true;
            }
        } else if self.danger_shown && overall <= Verdict::Info {
            self.danger_shown = false;
            self.raise(
                "RECOVERED",
                Verdict::Ok,
                text::ALERT_RECOVERED_TITLE,
                headline.clone(),
                true,
            );
        }
        if let Some(changed) = result.find(&[codes::EXIT_IP_CHANGED]) {
            let message = changed.message.clone();
            self.raise(
                codes::EXIT_IP_CHANGED,
                Verdict::Info,
                text::ALERT_IP_CHANGED_TITLE,
                message,
                false,
            );
        }
        self.last_verification = Some(result);
        self.transition(Stage::Running, headline);
    }

    // ------------------------------------------------------------------ notifications

    /// Enters the Failed stage with a reason category; `message` is the detail.
    fn fail(&mut self, reason: FailureReason, message: String) {
        self.failure = Some(reason);
        self.transition(Stage::Failed, message);
    }

    fn transition(&mut self, stage: Stage, message: String) {
        let changed = stage != self.stage;
        self.stage = stage;
        if stage != Stage::Failed {
            self.failure = None;
        }
        if changed && stage != Stage::Running {
            self.event(
                "state",
                &text::state_event(stage.name(), &message),
                None,
                EventLevel::Info,
            );
        }
        self.message = message;
    }

    fn raise(&mut self, code: &str, level: Verdict, title: &str, message: String, force: bool) {
        let now = self.now();
        if !force
            && self
                .last_alert
                .get(code)
                .is_some_and(|last| !now.at_least(*last, self.opts.alert_cooldown))
        {
            return;
        }
        self.last_alert.insert(code.to_owned(), now);
        let event_level = match level {
            Verdict::Danger => EventLevel::Danger,
            Verdict::Warning => EventLevel::Warn,
            Verdict::Ok => EventLevel::Ok,
            Verdict::Info => EventLevel::Info,
        };
        self.event(
            "alert",
            &text::alert_event(title, &message),
            Some(json!({ "code": code })),
            event_level,
        );
        self.notices.push(Notice::Alert(Alert {
            code: code.to_owned(),
            level,
            title: title.to_owned(),
            message,
            at: now,
        }));
    }

    fn event(&self, kind: &str, message: &str, data: Option<serde_json::Value>, level: EventLevel) {
        self.deps.events.write(kind, message, data, level);
    }

    fn now(&self) -> Timestamp {
        self.deps.clock.now()
    }

    fn name(&self, line: &LineId) -> String {
        self.deps
            .lines
            .line_name(line)
            .unwrap_or_else(|| line.as_str().to_owned())
    }
}
