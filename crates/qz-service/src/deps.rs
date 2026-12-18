//! Everything the service needs from the outside world, behind traits so that tests can replace
//! each part. The production implementations live in [`crate::prod`]; they are thin adapters over
//! qz-winsvc (process supervision), qz-net (probes, downloads, the core's controller, server
//! resolution) and qz-winsys (process list, port tables, the system log).

use std::fmt;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use qz_engine::session::{ControllerReply, ControllerRequest};
use qz_engine::verify::{ProbeEndpoints, ProbeTransport};
use qz_proto::PortProtocol;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

/// Result of a one-shot core run (`sing-box check`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckOutput {
    /// Exit code; 0 means the configuration was accepted.
    pub exit_code: u32,
    /// Output lines (standard error first, then standard output), as printed.
    pub output: Vec<String>,
}

/// How a core process ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoreExitInfo {
    /// Exit code, when known.
    pub code: Option<i32>,
}

/// Starts and checks the network core. Production: qz-winsvc's `CoreSupervisor` with the
/// installed sing-box, verified by SHA-256 on every start.
#[async_trait]
pub trait CoreRunner: Send + Sync {
    /// `sing-box version`: the version text (for example `1.14.2`).
    async fn version(&self) -> Result<String, String>;
    /// `sing-box check` with the configuration on standard input.
    async fn check(&self, config: Zeroizing<Vec<u8>>) -> Result<CheckOutput, String>;
    /// Starts the core with the configuration on standard input.
    async fn start(&self, config: Zeroizing<Vec<u8>>) -> Result<Box<dyn RunningCore>, String>;
    /// Whether the core file still has the content pinned when the service started (read only).
    fn integrity(&self) -> Result<(), String>;

    /// Whether the file is checked against the value recorded when the program was built (rather
    /// than against the file found when the service started).
    fn pinned_to_release(&self) -> bool {
        false
    }

    /// Whether a start is refused when the file does not have the expected content: asks for
    /// `version` while expecting a deliberately wrong value. `Ok(())` when refused before any
    /// process was created; `Err` with what happened otherwise. Never runs anything when it works.
    async fn refuses_unexpected_file(&self) -> Result<(), String> {
        Err("not supported".to_owned())
    }
}

/// A started core process.
#[async_trait]
pub trait RunningCore: Send + Sync {
    /// Process id (excluded from the foreign-core check).
    fn pid(&self) -> u32;
    /// The output lines, once.
    fn take_logs(&mut self) -> Option<mpsc::Receiver<String>>;
    /// Waits until the core says it started. `Err` when it exited first or the time ran out.
    async fn wait_ready(&self, timeout: Duration) -> Result<(), String>;
    /// Waits for the process to exit. Cancel-safe.
    async fn wait_exit(&self) -> CoreExitInfo;
    /// Stops the core, gracefully first. `Ok(true)` when it exited by itself after the request.
    async fn stop(&self) -> Result<bool, String>;
    /// Terminates the core at once.
    fn kill_now(&self);
}

/// The core's loopback controller (Clash API). Production: qz-net's `ControllerClient`.
#[async_trait]
pub trait Controller: Send + Sync {
    /// Carries out a session controller request. Line ids in, line ids out.
    async fn perform(&self, request: &ControllerRequest) -> Result<ControllerReply, String>;
    /// Whether the controller answers at all (used to decide that the core is ready).
    async fn ping(&self) -> Result<(), String>;
}

/// Makes controller clients for the endpoint of the running core.
pub trait ControllerFactory: Send + Sync {
    /// A client for `127.0.0.1:port` with this secret.
    fn client(&self, port: u16, secret: &str) -> Result<Arc<dyn Controller>, String>;
}

/// Hands out a fresh probe transport for every verification round.
pub trait ProbeFactory: Send + Sync {
    /// A transport for one round.
    fn transport(&self) -> Result<Arc<dyn ProbeTransport>, String>;
    /// Where the probes go.
    fn endpoints(&self) -> ProbeEndpoints {
        ProbeEndpoints::default()
    }
}

/// Why a subscription download failed, already classified for the protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchFailure {
    /// Protocol category.
    pub code: qz_store::SubscriptionErrorCode,
    /// Short explanation without the URL.
    pub detail: String,
}

/// A downloaded subscription body.
pub struct Downloaded {
    /// The raw body.
    pub body: Zeroizing<Vec<u8>>,
    /// The update interval the subscription asks for, in hours.
    pub update_interval_hours: Option<u32>,
}

impl fmt::Debug for Downloaded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Downloaded")
            .field("bytes", &self.body.len())
            .field("update_interval_hours", &self.update_interval_hours)
            .finish()
    }
}

/// Downloads subscriptions. Production: qz-net's `SubscriptionFetcher`.
#[async_trait]
pub trait SubscriptionSource: Send + Sync {
    /// Downloads `url`.
    async fn fetch(&self, url: &str) -> Result<Downloaded, FetchFailure>;
}

/// What became of one server name in a batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// The acceptable IPv4 addresses, in resolver order (never empty).
    Resolved(Vec<Ipv4Addr>),
    /// The name cannot be resolved (or resolves only to addresses that may not be used); the
    /// text says why.
    Failed(String),
    /// Time ran out before the name was asked or answered: nothing is known about the name.
    OutOfTime,
}

/// Resolves line server names before the core starts (the core reaches the servers by these
/// addresses). Production: qz-net's `ServerResolver::resolve_ipv4_batch`, which queues the
/// names for its limited lookup slots.
#[async_trait]
pub trait ServerLookup: Send + Sync {
    /// Resolves every name within `within` overall; one entry per name given.
    async fn resolve_batch(&self, hosts: Vec<String>, within: Duration) -> Vec<(String, Lookup)>;
}

/// Finds another sing-box process. Production: qz-winsys's process list.
pub trait ForeignCoreDetector: Send + Sync {
    /// Whether a sing-box process other than `own_pid` runs.
    fn foreign_core_running(&self, own_pid: Option<u32>) -> bool;

    /// Which one, when one runs: its process id and program path (when readable). Asked only
    /// after [`ForeignCoreDetector::foreign_core_running`] found one; `None` when it cannot tell.
    fn foreign_core_process(&self, _own_pid: Option<u32>) -> Option<(u32, Option<String>)> {
        None
    }
}

/// What the check for another VPN found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VpnCheck {
    /// Nothing that blocks connecting (no other VPN, no default route, inconclusive).
    Clear,
    /// Another VPN holds the default route.
    OtherVpn {
        /// Friendly name of the adapter holding it.
        adapter: String,
    },
    /// The check itself failed; connecting is not blocked.
    Error(String),
}

/// Finds another VPN that controls the network. Only asked before connecting, while the
/// service's own core does not run. Production: `qz_winsys::vpn::detect`.
pub trait OtherVpnDetector: Send + Sync {
    /// Checks the routes now.
    fn check(&self) -> VpnCheck;
}

/// Never reports another VPN (tests, or platforms without a detection).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoOtherVpn;

impl OtherVpnDetector for NoOtherVpn {
    fn check(&self) -> VpnCheck {
        VpnCheck::Clear
    }
}

/// One downloaded rule set.
pub struct RuleDownload {
    /// Rule-set tag (`geoip-cn`, `geosite-cn`); the file is `<tag>.srs`.
    pub tag: String,
    /// The file content, already checked for shape by the downloader.
    pub bytes: Vec<u8>,
}

impl fmt::Debug for RuleDownload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleDownload")
            .field("tag", &self.tag)
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

/// Downloads the rule sets. Production: qz-net's `RuleSetFetcher`. Each file succeeds or fails
/// on its own; writing, checking and replacing them is the service's job ([`crate::rules`]).
#[async_trait]
pub trait RuleSource: Send + Sync {
    /// Downloads every rule set. Errors carry only file and host names.
    async fn fetch_all(&self) -> Vec<Result<RuleDownload, String>>;
}

/// Whether a program name is running now, and where.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameState {
    /// No process with this name runs.
    NotRunning,
    /// It runs; where its instances are (the one needing most protection).
    Running(ProgramPlace),
}

/// Program names checked against this machine, names only, never paths. Production:
/// qz-winsys's `program_names`. Every call only reads.
pub trait ProgramNames: Send + Sync {
    /// The AweSun file names that belong on the direct list, when AweSun is installed.
    fn awesun(&self) -> Result<Option<Vec<String>>, String>;
    /// For listed names whose running processes report another spelling: (name, spelling).
    fn correct_case(&self, names: &[String]) -> Result<Vec<(String, String)>, String>;
    /// For each name, in order: whether and where it runs.
    fn locations(&self, names: &[String]) -> Result<Vec<(String, NameState)>, String>;
}

/// Where a running program's executable is (no paths are ever reported).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgramPlace {
    /// Inside the Windows directory tree.
    Windows,
    /// On a network location.
    Network,
    /// On a local disk outside the Windows directory.
    Local,
    /// Could not be determined.
    Unknown,
}

/// Lists running programs for the "add program" menu. Production: qz-winsys's
/// `programs::running_programs`.
pub trait ProcessLister: Send + Sync {
    /// Executable file names of running programs with where each one is.
    fn running_programs(&self) -> Result<Vec<(String, ProgramPlace)>, String>;
}

/// Who held the most ephemeral ports when they ran out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortReport {
    /// The program holding the most ports of the exhausted protocol, file name only.
    pub top_program: Option<String>,
    /// Data for the event record (counts and program names only).
    pub event_data: serde_json::Value,
}

/// Something that keeps a subscription alive while held.
pub trait Held: Send {}

impl<T: Send> Held for T {}

/// Sends one connection through the loopback proxy of a trial core (self-test only). Production:
/// a listener on 127.0.0.1 and an HTTP `CONNECT` to it through the core's loopback inbound; nothing
/// leaves the computer.
#[async_trait]
pub trait TrialTraffic: Send + Sync {
    /// Opens the connection and keeps it open while the returned guard lives.
    async fn connect_through(&self, proxy_port: u16) -> Result<Box<dyn Held>, String>;
}

/// Watches the system for ephemeral-port exhaustion. Production: qz-winsys's event-log
/// subscription and port tables, summarized by qz-diag.
pub trait PortMonitor: Send + Sync {
    /// Starts delivering exhaustion notices to `tx`; the subscription lasts while the returned
    /// value is held.
    fn subscribe(&self, tx: mpsc::UnboundedSender<PortProtocol>) -> Result<Box<dyn Held>, String>;
    /// Who holds the ports now.
    fn report(&self, protocol: PortProtocol, core_pid: Option<u32>) -> Result<PortReport, String>;
}

/// Fire-and-forget system actions the session asks for.
pub trait SystemActions: Send + Sync {
    /// Flushes the system DNS cache. Blocking; the service calls it off the session.
    fn flush_dns(&self) -> Result<(), String>;
    /// When the system last booted (Unix milliseconds), if known.
    fn boot_time_ms(&self) -> Option<i64>;
}

/// Outcome of checking the installation directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallVerdict {
    /// Only trusted accounts can change the installed files.
    Passed,
    /// Not checked (console mode during development); the text says why.
    Skipped(String),
    /// Problems found: (path, reason) for each.
    Rejected(Vec<(String, String)>),
}

/// Checks that the installation directory, the service program, the core and the bundled rule
/// sets can only be changed by trusted accounts. Production: qz-winsvc's `verify_install_dir`.
pub trait InstallCheck: Send + Sync {
    /// Checks now (read only).
    fn verify(&self) -> InstallVerdict;
}

/// Network change notifications. Production: qz-winsys's debounced `NetworkWatcher`.
pub trait NetworkEvents: Send + Sync {
    /// Starts sending one `()` per debounced burst of changes to `tx`; notifications last while
    /// the returned value is held.
    fn watch(&self, tx: mpsc::UnboundedSender<()>) -> Result<Box<dyn Held>, String>;
}

/// Every replaceable part, bundled.
#[derive(Clone)]
pub struct Deps {
    /// Wall clock (engine time).
    pub clock: Arc<dyn qz_engine::Clock>,
    /// Core process supervision.
    pub runner: Arc<dyn CoreRunner>,
    /// Controller clients.
    pub controller: Arc<dyn ControllerFactory>,
    /// Exit probes.
    pub probes: Arc<dyn ProbeFactory>,
    /// Subscription downloads.
    pub subscriptions: Arc<dyn SubscriptionSource>,
    /// Server name resolution.
    pub resolver: Arc<dyn ServerLookup>,
    /// Foreign sing-box detection.
    pub foreign: Arc<dyn ForeignCoreDetector>,
    /// Other VPN detection.
    pub other_vpn: Arc<dyn OtherVpnDetector>,
    /// Rule-set downloads.
    pub rules: Arc<dyn RuleSource>,
    /// Running programs.
    pub programs: Arc<dyn ProcessLister>,
    /// Port exhaustion.
    pub ports: Arc<dyn PortMonitor>,
    /// System actions.
    pub system: Arc<dyn SystemActions>,
    /// Network change notifications.
    pub network: Arc<dyn NetworkEvents>,
    /// Installation directory check.
    pub install: Arc<dyn InstallCheck>,
    /// Program names checked against this machine.
    pub names: Arc<dyn ProgramNames>,
    /// Loopback traffic for the self-test's trial run.
    pub trial: Arc<dyn TrialTraffic>,
}

impl fmt::Debug for Deps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Deps").finish_non_exhaustive()
    }
}
