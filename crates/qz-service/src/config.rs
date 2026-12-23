//! Settings of one service instance. Production uses [`ServiceConfig::production`]; tests shorten
//! the times and use their own pipe name and data directory.

use std::path::PathBuf;
use std::time::Duration;

use qz_engine::session::SessionOptions;
use qz_winsvc::pipe::{ClientIdentity, PipeSecurity};

/// Limits that protect the service from a misbehaving interface.
#[derive(Debug, Clone)]
pub struct ClientLimits {
    /// Connected interfaces at once, all accounts together. 16: qz-winsvc's recommendation
    /// (`PipeServerHardening::RECOMMENDED_MAX_CONNECTIONS`), room for four accounts at their
    /// full share.
    pub max_connections: usize,
    /// Connections per Windows account. 4: the main window and the reminder window, each
    /// briefly doubled while reconnecting; one account can never take every slot.
    pub max_connections_per_account: usize,
    /// An established connection on which no complete message arrived for this long is closed.
    /// 90 s: three missed heartbeats of the interface, which pings every 30 s while idle.
    pub session_idle_timeout: Option<Duration>,
    /// Requests being worked on at once per connection; more are answered `busy`.
    pub max_in_flight: usize,
    /// Requests per second allowed on average per connection.
    pub requests_per_second: u32,
    /// Short bursts above the average.
    pub request_burst: u32,
    /// Messages waiting to be written to one connection; when full the connection is closed.
    pub queue: usize,
    /// Time a new client has to send its hello.
    pub handshake_timeout: Duration,
    /// Time allowed for writing one message or reading the rest of one.
    pub io_timeout: Duration,
}

impl Default for ClientLimits {
    fn default() -> Self {
        Self {
            max_connections: 16,
            max_connections_per_account: 4,
            session_idle_timeout: Some(Duration::from_secs(90)),
            max_in_flight: 16,
            requests_per_second: 20,
            request_burst: 60,
            queue: 512,
            handshake_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(10),
        }
    }
}

/// Everything configurable about one instance.
#[derive(Debug, Clone)]
pub struct ServiceConfig {
    /// Control pipe name (`\\.\pipe\…`).
    pub pipe_name: String,
    /// Pipe security descriptor.
    pub pipe_security: PipeSecurity,
    /// Data directory, already created and secured by the caller.
    pub data_dir: PathBuf,
    /// Rule-set files that came with the installation (read only).
    pub bundled_rules_dir: PathBuf,
    /// How often automatic rule-set updates are considered.
    pub rules_check: Duration,
    /// Automatic update when the last success is older than this (and connected).
    pub rules_max_age: Duration,
    /// Wait after a failed automatic update.
    pub rules_retry: Duration,
    /// Version of this program (reported in the handshake and used as product identifier).
    pub service_version: String,
    /// Session timing.
    pub session: SessionOptions,
    /// Housekeeping tick of the session.
    pub tick: Duration,
    /// Interface limits.
    pub clients: ClientLimits,
    /// How long an import preview is kept.
    pub preview_ttl: Duration,
    /// How long a diagnostics package is kept.
    pub export_ttl: Duration,
    /// Default subscription update interval when the subscription names none.
    pub subscription_interval: Duration,
    /// How often subscriptions are looked at for being due.
    pub subscription_check: Duration,
    /// How long troubleshooting mode lasts once turned on: 30 minutes, as in the earlier version;
    /// the end time is shown with the preferences (`troubleshoot_until`).
    pub troubleshoot_duration: Duration,
    /// How often another sing-box is looked for.
    pub foreign_check: Duration,
    /// How long `disconnect` and `prepare_quit` wait for the core to stop before answering
    /// `busy`. Stopping takes about 11 s at worst (8 s graceful, 3 s after terminating), about
    /// 21 s when the stop arrives during a start (up to 10 s for the start to finish first). The
    /// interface's own wait for these answers must be longer than this value.
    pub stop_wait: Duration,
    /// How long a port-exhaustion notice stays in the status.
    pub port_notice_ttl: Duration,
    /// Time limit for resolving all server names before connecting.
    pub resolve_timeout: Duration,
    /// How long an exit check through an OpenVPN line keeps trying while nothing answers: its
    /// tunnel comes up a few seconds after the core started. Well below the session's own limit
    /// for one check (60 seconds).
    pub openvpn_patience: Duration,
    /// Time limit for each system check before connecting (another sing-box, another VPN):
    /// 4 seconds. A check that takes longer counts as "cannot tell" and does not hold up the
    /// connection.
    pub system_check_timeout: Duration,
    /// Longest wait for the system DNS cache flush before it is recorded as not done.
    pub flush_dns_timeout: Duration,
    /// Tolerance when comparing boot times (the boot time is derived from the wall clock).
    pub boot_tolerance: Duration,
    /// A second unexpected exit within this time after a restore is not restored again.
    pub restore_window: Duration,
    /// How long a prepared backup file is kept in memory for the interface to read (it holds
    /// every secret, so it is never written to disk and is dropped once read in full).
    pub backup_ttl: Duration,
    /// Makes a step of a restore fail, for tests of a restore that stops halfway; production
    /// leaves it `None`.
    pub restore_fault: Option<RestoreFault>,
    /// Replaces the identity of each new connection. Only for tests that need several Windows
    /// accounts; production leaves it `None` and uses what the pipe reports.
    pub identity: Option<IdentityHook>,
}

/// See [`ServiceConfig::restore_fault`]: called with the name of each restore step before it is
/// written; `true` makes that step fail.
#[derive(Clone)]
pub struct RestoreFault(pub std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync>);

impl std::fmt::Debug for RestoreFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RestoreFault")
    }
}

/// See [`ServiceConfig::identity`].
#[derive(Clone)]
pub struct IdentityHook(
    /// Maps the identity the pipe reported to the one used for access decisions.
    pub std::sync::Arc<dyn Fn(ClientIdentity) -> ClientIdentity + Send + Sync>,
);

impl std::fmt::Debug for IdentityHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdentityHook")
    }
}

impl ServiceConfig {
    /// The rule-set directory the core configuration refers to (inside the data directory).
    pub fn rules_dir(&self) -> PathBuf {
        self.data_dir.join(crate::rules::RULES_DIR)
    }

    /// The production settings for a data directory and an install directory.
    pub fn production(data_dir: PathBuf, bundled_rules_dir: PathBuf) -> Self {
        Self {
            pipe_name: qz_winsvc::host::DEFAULT_PIPE_NAME.to_owned(),
            pipe_security: PipeSecurity::Service,
            data_dir,
            bundled_rules_dir,
            rules_check: Duration::from_secs(600),
            rules_max_age: Duration::from_secs(24 * 3600),
            rules_retry: Duration::from_secs(6 * 3600),
            service_version: crate::VERSION.to_owned(),
            session: SessionOptions::default(),
            tick: Duration::from_millis(250),
            clients: ClientLimits::default(),
            preview_ttl: Duration::from_secs(15 * 60),
            export_ttl: Duration::from_secs(30 * 60),
            subscription_interval: Duration::from_secs(12 * 3600),
            subscription_check: Duration::from_secs(60),
            troubleshoot_duration: Duration::from_secs(30 * 60),
            foreign_check: Duration::from_secs(15),
            stop_wait: Duration::from_secs(30),
            port_notice_ttl: Duration::from_secs(30 * 60),
            resolve_timeout: Duration::from_secs(8),
            openvpn_patience: Duration::from_secs(15),
            system_check_timeout: Duration::from_secs(4),
            flush_dns_timeout: Duration::from_secs(8),
            boot_tolerance: Duration::from_secs(60),
            restore_window: Duration::from_secs(600),
            identity: None,
            backup_ttl: Duration::from_secs(5 * 60),
            restore_fault: None,
        }
    }
}
