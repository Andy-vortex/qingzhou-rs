//! The connection life cycle as an explicit, I/O-free state machine.
//!
//! [`Session`] never blocks, sleeps or spawns. The host service:
//!
//! 1. calls the user operations ([`Session::start`], [`Session::stop`], [`Session::switch_to`], ...), the system
//!    signals ([`Session::network_changed`], [`Session::resumed`]) and [`Session::tick`] (every second or two, or at
//!    [`Session::next_wakeup`]);
//! 2. drains [`Session::take_commands`] and performs each [`Command`], reporting the outcome with
//!    [`Session::complete`] and the command's [`Ticket`] (completions with an unknown or stale ticket are ignored);
//! 3. drains [`Session::take_notices`] (alerts to show, the chosen line to persist) and re-renders the view.
//!
//! Lifecycle operations (start, stop, switch, reconnect, self-heal) run one at a time in request order. A
//! verification runs alongside them and its result is discarded whenever the state has moved on since it began.
//! Every time limit is enforced by comparing the injected clock on `tick`.

mod machine;

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::line::LineId;
use crate::verify::{Verdict, VerificationResult};

pub use machine::{Session, SessionSnapshot};

/// How lines are loaded into the core.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SwitchMode {
    /// Every usable line is loaded behind the selector; switching never leaves the tunnel.
    #[default]
    Hot,
    /// Only the chosen line is loaded; switching restarts the core.
    Single,
}

/// Life-cycle stage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Stage {
    /// Not connected.
    #[default]
    Idle,
    /// Checking the configuration, starting the core or waiting for it.
    Starting,
    /// Connected.
    Running,
    /// Moving to another line.
    Switching,
    /// The core exited; an automatic restart is due or in progress.
    Restarting,
    /// Disconnecting.
    Stopping,
    /// The last start or stop did not complete.
    Failed,
}

impl Stage {
    /// The variant name (used in event messages).
    pub fn name(self) -> &'static str {
        match self {
            Stage::Idle => "Idle",
            Stage::Starting => "Starting",
            Stage::Running => "Running",
            Stage::Switching => "Switching",
            Stage::Restarting => "Restarting",
            Stage::Stopping => "Stopping",
            Stage::Failed => "Failed",
        }
    }
}

/// Why the session is in the Failed stage. The session message carries the detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FailureReason {
    /// No line is chosen, or the chosen one is not complete.
    NoLine,
    /// Another sing-box process holds the network (judged by the host, see [`Session::refuse_start`]).
    ForeignCore,
    /// Another VPN client controls the network (judged by the host, see [`Session::refuse_start`]).
    OtherVpn,
    /// The configuration could not be built or did not pass the core's check; nothing was started.
    ConfigRejected,
    /// The core did not start: launch error, exit before ready, ready or check time limit.
    CoreFailed,
    /// Automatic restarts after core exits failed or ran out; traffic uses the real address.
    RestartFailed,
    /// Disconnecting did not complete cleanly.
    StopFailed,
}

/// A reason, found by the host before connecting, why connecting must not be attempted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StartRefusal {
    /// Another sing-box process holds the network.
    ForeignCore,
    /// Another VPN client controls the network.
    OtherVpn,
}

/// The exit probe keeps failing while connected and is being retried with back-off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LineRetry {
    /// Consecutive rounds in which the exit probe failed, from 1.
    pub attempt: u32,
    /// When the next round is due.
    pub next_at: crate::time::Timestamp,
}

/// Traffic-light health of the connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Health {
    /// Not connected.
    #[default]
    Gray,
    /// Verified.
    Green,
    /// Working, or connected with warnings.
    Yellow,
    /// Real IP exposed or a dangerous finding.
    Red,
}

/// A notification for the user (toast) or the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    /// Finding or session code.
    pub code: String,
    /// Severity.
    pub level: Verdict,
    /// Short title.
    pub title: String,
    /// Sentence.
    pub message: String,
    /// When it was raised.
    pub at: crate::time::Timestamp,
}

/// Session time parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionOptions {
    /// Limit for the core to become ready after starting.
    pub ready_timeout: Duration,
    /// Limit for the configuration check.
    pub check_timeout: Duration,
    /// Interval between verifications after a pass (Ok or Info).
    pub verify_interval: Duration,
    /// Successive waits after a round with warnings or dangers (the last repeats).
    pub verify_retry: Vec<Duration>,
    /// Wait after a network change before verifying again.
    pub network_debounce: Duration,
    /// Successive waits before automatic restarts; their count is the restart budget.
    pub restart_delays: Vec<Duration>,
    /// Sliding window over which the restart budget is counted.
    pub restart_window: Duration,
    /// How long the exit probe may keep failing before `EXIT_UNREACHABLE`.
    pub unreachable_after: Duration,
    /// The same alert code is not raised again within this time (unless forced).
    pub alert_cooldown: Duration,
    /// Limit for the whole hot reselect (select, read back, close old connections).
    pub switch_timeout: Duration,
    /// Safety limit for one verification round; a round still running after it counts as a failed probe. A real
    /// round ends well within it, since each probe request has its own short limit.
    pub verify_timeout: Duration,
}

impl Default for SessionOptions {
    fn default() -> Self {
        SessionOptions {
            ready_timeout: Duration::from_secs(10),
            check_timeout: Duration::from_secs(15),
            verify_interval: Duration::from_secs(120),
            verify_retry: vec![
                Duration::from_secs(5),
                Duration::from_secs(15),
                Duration::from_secs(30),
                Duration::from_secs(60),
            ],
            network_debounce: Duration::from_secs(3),
            restart_delays: vec![
                Duration::from_secs(2),
                Duration::from_secs(10),
                Duration::from_secs(30),
            ],
            restart_window: Duration::from_secs(600),
            unreachable_after: Duration::from_secs(180),
            alert_cooldown: Duration::from_secs(300),
            switch_timeout: Duration::from_secs(3),
            verify_timeout: Duration::from_secs(60),
        }
    }
}

/// Generated sing-box configuration text. It contains secrets, so its `Debug` output is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigText(pub String);

impl fmt::Debug for ConfigText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ConfigText({} bytes)", self.0.len())
    }
}

/// A built configuration and the lines it loads.
///
/// Both fields are required: the session relies on `loaded` to decide whether a switch can stay inside the
/// tunnel (hot) or must restart the core, so a builder that loads only some of the usable lines must say which.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltConfig {
    /// The configuration text.
    pub text: ConfigText,
    /// Every line loaded behind the selector of this configuration, the chosen one included. With
    /// [`SwitchMode::Single`] this is just the chosen line.
    pub loaded: Vec<LineId>,
}

/// Identifies one issued command; its completion must carry the same ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ticket(pub u64);

/// A request to the core's controller (the loopback Clash API).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControllerRequest {
    /// Make `line` the selector's member (the controller client turns the id into its outbound tag). Reply:
    /// [`ControllerReply::Done`]. Only lines in [`BuiltConfig::loaded`] of the running configuration are selected.
    Select {
        /// Line to select.
        line: LineId,
    },
    /// Read back the selector's member, as a line id when it is a line. Reply: [`ControllerReply::Selected`].
    ReadSelected,
    /// List open connections. Reply: [`ControllerReply::Connections`].
    ListConnections,
    /// Close one connection. Reply: [`ControllerReply::Closed`].
    Close {
        /// Connection id.
        id: String,
    },
}

/// One open connection as the controller reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreConnection {
    /// Connection id.
    pub id: String,
    /// Outbound chain. Outbounds that are lines appear as their line id (converted from the tag by the controller
    /// client); other outbounds, such as `direct`, appear as their tag.
    pub chains: Vec<String>,
}

impl CoreConnection {
    /// The connection goes direct.
    pub fn is_direct(&self) -> bool {
        self.chains.iter().any(|c| c == "direct")
    }

    /// The connection goes through this line (by id) or this non-line outbound (by tag).
    pub fn uses(&self, line_or_tag: &str) -> bool {
        self.chains.iter().any(|c| c == line_or_tag)
    }
}

/// A controller reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControllerReply {
    /// The request was carried out.
    Done,
    /// The selector's current member, as a line id when it is a line.
    Selected(Option<String>),
    /// Open connections.
    Connections(Vec<CoreConnection>),
    /// Whether the request to close the connection was accepted. `true` does not guarantee that the connection
    /// has already gone away completely.
    Closed(bool),
}

/// Work the host must do for the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Validate the configuration with the core (`sing-box check`). Complete with [`Completion::ConfigChecked`].
    /// The session enforces the time limit.
    CheckConfig {
        /// Ticket.
        ticket: Ticket,
        /// Configuration.
        config: ConfigText,
    },
    /// Report when the started core is ready (it printed that it started and its controller answers), or that it
    /// exited first. Complete with [`Completion::CoreReady`]. The session enforces the time limit.
    WaitReady {
        /// Ticket.
        ticket: Ticket,
    },
    /// Stop the core (gracefully, then forcibly). Complete with [`Completion::CoreStopped`]; never cancelled.
    StopCore {
        /// Ticket.
        ticket: Ticket,
    },
    /// Send a request to the core's controller. Complete with [`Completion::Controller`].
    Controller {
        /// Ticket.
        ticket: Ticket,
        /// Request.
        request: ControllerRequest,
    },
    /// Run one verification round for `line` (with a fresh probe transport). Complete with
    /// [`Completion::Verified`].
    Verify {
        /// Ticket.
        ticket: Ticket,
        /// Line to verify.
        line: LineId,
    },
    /// The command with this ticket is no longer wanted: abort it if possible. Its completion will be ignored.
    Cancel {
        /// Ticket of the abandoned command.
        ticket: Ticket,
    },
    /// Flush the system DNS cache (fire and forget).
    FlushDns,
    /// The session is shutting down: terminate the core (fire and forget).
    DisposeCore,
}

/// How waiting for the core ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadyOutcome {
    /// The core is ready.
    Ready,
    /// The core exited before becoming ready.
    Exited {
        /// Exit code when known.
        code: Option<i32>,
    },
}

/// The outcome of a verification command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// The round finished.
    Done(Box<VerificationResult>),
    /// The round failed unexpectedly; the reason becomes an `EXIT_PROBE_FAILED` finding.
    Failed(String),
    /// The round was cancelled.
    Cancelled,
}

/// The outcome of a command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Completion {
    /// Outcome of [`Command::CheckConfig`]: `Err` carries the core's message.
    ConfigChecked(Result<(), String>),
    /// Outcome of [`Command::WaitReady`].
    CoreReady(ReadyOutcome),
    /// Outcome of [`Command::StopCore`]: `Ok(true)` when the core exited gracefully, `Ok(false)` when it was killed.
    CoreStopped(Result<bool, String>),
    /// Outcome of [`Command::Controller`].
    Controller(Result<ControllerReply, String>),
    /// Outcome of [`Command::Verify`].
    Verified(VerifyOutcome),
}

/// Something the host should act on besides commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// Show an alert.
    Alert(Alert),
    /// The chosen line changed: persist it. `None` means no line is chosen any more (see
    /// [`Session::clear_selection`]).
    DesiredLineChanged(Option<LineId>),
}

/// Severity of an event record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventLevel {
    /// Information.
    #[default]
    Info,
    /// Success.
    Ok,
    /// Warning.
    Warn,
    /// Danger.
    Danger,
}

/// The core process, as far as the session needs to see it synchronously.
pub trait CoreProcess: Send {
    /// The core process is alive.
    fn is_running(&self) -> bool;
    /// Exit code of the last run when it has exited.
    fn exit_code(&self) -> Option<i32>;
    /// Launch the core with this configuration (already checked). Must not block for long.
    fn start(&mut self, config: &ConfigText) -> Result<(), String>;
    /// Recent core output, cleaned of secrets, used to explain failures.
    fn recent_output(&self) -> String;
}

/// Builds the configuration for a line and a switch mode (also prepares the controller endpoint it uses).
pub trait ConfigBuilder: Send {
    /// The configuration with the lines it loads, or a reason why it cannot be built. A switch to a line
    /// missing from [`BuiltConfig::loaded`] restarts the core instead of going through the controller.
    fn build(&mut self, line: &LineId, mode: SwitchMode) -> Result<BuiltConfig, String>;
}

/// The user's lines.
pub trait LineCatalog: Send {
    /// Lines that currently have complete parameters and secrets, in display order.
    fn usable_lines(&self) -> Vec<LineId>;
    /// Display name of a known line; `None` for an unknown id.
    fn line_name(&self, line: &LineId) -> Option<String>;
}

/// The event log (`events.jsonl` in the desktop client). Implementations clean messages of secrets.
pub trait EventSink: Send {
    /// Writes one event.
    fn write(&self, kind: &str, message: &str, data: Option<serde_json::Value>, level: EventLevel);
}

/// Turns raw failure text into a short explanation for the user.
pub trait FailureExplainer: Send {
    /// Short explanation.
    fn explain(&self, raw: &str) -> String;
}

/// [`crate::text::explain_failure`].
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultExplainer;

impl FailureExplainer for DefaultExplainer {
    fn explain(&self, raw: &str) -> String {
        crate::text::explain_failure(raw)
    }
}

/// An event sink that drops everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoEvents;

impl EventSink for NoEvents {
    fn write(&self, _: &str, _: &str, _: Option<serde_json::Value>, _: EventLevel) {}
}

/// Everything the session is given.
pub struct SessionDeps {
    /// Core process.
    pub core: Box<dyn CoreProcess>,
    /// Configuration builder.
    pub config: Box<dyn ConfigBuilder>,
    /// Lines.
    pub lines: Box<dyn LineCatalog>,
    /// Event log.
    pub events: Box<dyn EventSink>,
    /// Clock.
    pub clock: std::sync::Arc<dyn crate::time::Clock>,
    /// Failure explanations.
    pub explainer: Box<dyn FailureExplainer>,
}

impl fmt::Debug for SessionDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionDeps").finish_non_exhaustive()
    }
}

/// The connections a hot switch to `target` closes: everything not direct and not already through `target`.
pub fn connections_to_close(connections: &[CoreConnection], target: &LineId) -> Vec<String> {
    connections
        .iter()
        .filter(|c| !c.is_direct() && !c.uses(target.as_str()))
        .map(|c| c.id.clone())
        .collect()
}
