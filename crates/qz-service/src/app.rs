//! Assembling and running one service instance.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use qz_diag::{
    CoreLog, CoreLogHooks, CoreLogOptions, EventLevel, EventLog, Sanitizer, SensitiveKind,
};
use qz_proto::{Event, PortProtocol, SystemNoticeKind};
use qz_store::{Store, StoreOptions};
use qz_winsvc::pipe::{
    ConnectionLimits, LengthPrefixed, PipeServer, PipeServerConfig, PipeServerHardening,
};
use time::{OffsetDateTime, UtcOffset};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::activity::{ActivityLog, kinds};
use crate::broadcast::Broadcaster;
use crate::config::ServiceConfig;
use crate::core::CoreShared;
use crate::corelines::CoreLines;
use crate::deps::Deps;
use crate::diagnostics::{Exports, purge_dir};
use crate::hub::{Hub, new_session};
use crate::imports::Previews;
use crate::util::{lock, millis_to_offset, to_proto_time};

/// Present while the user wants to be connected (see the crate documentation).
pub(crate) const CONNECTED_FLAG: &str = "connected.flag";
/// Present while the service runs; found at start after an unclean exit.
pub(crate) const RUNNING_MARKER: &str = "running.marker";
/// Time of the last automatic restore of a connection.
pub(crate) const RESTORE_STAMP: &str = "restore.last";
/// Where diagnostics packages are prepared.
pub(crate) const EXPORT_DIR: &str = "exports";
/// Where the store keeps its files.
pub(crate) const STATE_DIR: &str = "state";
/// Where the event log and the core log are written.
pub(crate) const LOG_DIR: &str = "logs";
/// What [`RunningService::stop_within`] keeps back from the core's graceful stop for the rest.
pub const STOP_RESERVE: Duration = Duration::from_secs(3);
/// The whole stop when Windows shuts down: below the 15 seconds the installation sets as the
/// service's pre-shutdown time (qz-winsvc `install_plan`, the setup script's
/// `PreshutdownTimeout`), with room for the process to exit.
pub const PRESHUTDOWN_STOP_LIMIT: Duration = Duration::from_secs(12);
/// The whole stop otherwise (the service stopped, not Windows shutting down): the graceful wait
/// of the production settings (`stop_wait`, 30 s) and the reserve.
pub const STOP_LIMIT: Duration = Duration::from_secs(35);

/// qz-diag's clock on top of the engine clock.
pub(crate) struct DiagClock {
    pub clock: Arc<dyn qz_engine::Clock>,
    pub offset: UtcOffset,
}

impl std::fmt::Debug for DiagClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DiagClock")
    }
}

impl qz_diag::Clock for DiagClock {
    fn now(&self) -> OffsetDateTime {
        millis_to_offset(self.clock.now().unix_millis(), self.offset)
    }
}

/// Why the service could not start. The text contains no secret; `reason` is what the service
/// reports to the service control manager (see [`qz_proto::ServiceStartFailure`]).
#[derive(Debug)]
pub struct StartError(pub String, pub qz_proto::ServiceStartFailure);

impl StartError {
    /// A failure of the kind `reason`.
    pub fn new(reason: qz_proto::ServiceStartFailure, message: impl Into<String>) -> Self {
        Self(message.into(), reason)
    }
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StartError {}

fn startup<E: std::fmt::Display>(
    reason: qz_proto::ServiceStartFailure,
    what: &str,
) -> impl Fn(E) -> StartError + '_ {
    move |e| StartError(format!("{what}：{e}"), reason)
}

/// A running service.
pub struct RunningService {
    hub: Arc<Hub>,
    tasks: JoinSet<()>,
    stop: CancellationToken,
}

impl std::fmt::Debug for RunningService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunningService").finish_non_exhaustive()
    }
}

fn version_text(raw: &str) -> Option<String> {
    let line = raw.lines().find(|l| !l.trim().is_empty())?.trim();
    let v = line
        .strip_prefix("sing-box version ")
        .unwrap_or(line)
        .trim();
    let v: String = v
        .chars()
        .take(qz_proto::limits::MAX_VERSION_CHARS)
        .collect();
    (!v.is_empty() && !v.chars().any(char::is_control)).then_some(v)
}

/// Starts a service instance. Must be called inside a Tokio runtime.
pub async fn start(config: ServiceConfig, deps: Deps) -> Result<RunningService, StartError> {
    use qz_proto::ServiceStartFailure::{DataDirUnusable, DataUnreadable};
    let data = config.data_dir.clone();
    for dir in [STATE_DIR, LOG_DIR, EXPORT_DIR] {
        std::fs::create_dir_all(data.join(dir))
            .map_err(startup(DataDirUnusable, "无法准备数据目录"))?;
    }
    let restored_rules = crate::rules::prepare(&config.rules_dir(), &config.bundled_rules_dir);
    let mainland = Arc::new(std::sync::RwLock::new(crate::mainland::load_from(
        &config.rules_dir(),
    )));
    let unclean = data.join(RUNNING_MARKER).exists();
    let previous_boot = std::fs::read_to_string(data.join(RUNNING_MARKER))
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("boot="))
                .and_then(|v| v.trim().parse::<i64>().ok())
        });
    let boot_now = deps.system.boot_time_ms();
    std::fs::write(
        data.join(RUNNING_MARKER),
        format!("boot={}\n", boot_now.unwrap_or(0)),
    )
    .map_err(startup(DataDirUnusable, "无法写入数据目录"))?;
    if unclean {
        purge_dir(&data.join(EXPORT_DIR));
    }
    let _ = std::fs::remove_dir_all(data.join("rules-staging"));

    let (store, store_notices) = Store::open(
        &data.join(STATE_DIR),
        StoreOptions {
            clock: deps.clock.clone(),
            ..StoreOptions::default()
        },
    )
    .map_err(startup(DataUnreadable, "无法打开线路库"))?;
    let store = Arc::new(store);
    let key = store
        .label_key()
        .map_err(startup(DataUnreadable, "无法读取诊断脱敏密钥"))?;
    let sanitizer = Arc::new(Sanitizer::new(*key.expose()));
    drop(key);
    sanitizer.set_group(
        "os-user",
        qz_diag::sanitize::os_user_names()
            .into_iter()
            .map(|n| (SensitiveKind::User, n)),
    );
    let offset = UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC);
    let diag_clock: Arc<dyn qz_diag::Clock> = Arc::new(DiagClock {
        clock: deps.clock.clone(),
        offset,
    });
    let events = Arc::new(EventLog::new(
        data.join(LOG_DIR).join("events.jsonl"),
        sanitizer.clone(),
        diag_clock.clone(),
    ));
    let access = Arc::new(crate::auth::Access::load(&data));
    let clients = Arc::new(Broadcaster::new(access.clone()));
    let real_ips: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let activity = Arc::new(ActivityLog::new(real_ips.clone(), clients.clone()));
    {
        let activity = activity.clone();
        events.subscribe(move |entry| activity.record(entry));
    }
    let core_lines = Arc::new(
        CoreLines::new(sanitizer.clone(), real_ips.clone()).with_routes(
            crate::corelines::RouteHooks {
                direct_programs: {
                    let s = Arc::downgrade(&store);
                    Arc::new(move || {
                        s.upgrade()
                            .map(|s| s.routing().routing.direct_programs)
                            .unwrap_or_default()
                    })
                },
                is_mainland: crate::mainland::hook(mainland.clone()),
            },
        ),
    );
    let hooks = {
        // Weak: the core log outlives nothing it does not own (its worker thread holds the hooks).
        let s1 = Arc::downgrade(&store);
        let s2 = Arc::downgrade(&store);
        let s3 = Arc::downgrade(&store);
        let clock = deps.clock.clone();
        CoreLogHooks {
            exit_name: Arc::new(move |tag: &str| {
                qz_config::line_id_of_tag(tag)
                    .and_then(|id| qz_node::NodeId::parse(id).ok())
                    .and_then(|id| s1.upgrade()?.line(&id))
                    .map_or_else(|| tag.to_owned(), |v| v.name().to_owned())
            }),
            diagnostic_mode: Arc::new(move || {
                let now = clock.now().unix_millis();
                s2.upgrade().is_some_and(|s| {
                    s.preferences()
                        .troubleshoot_until
                        .is_some_and(|t| t.unix_millis() > now)
                })
            }),
            direct_programs: Arc::new(move || {
                s3.upgrade()
                    .map(|s| s.routing().routing.direct_programs)
                    .unwrap_or_default()
            }),
            is_mainland: Some(crate::mainland::hook(mainland.clone())),
            display_changed: None,
        }
    };
    let corelog = Arc::new(
        CoreLog::start(
            data.join(LOG_DIR).join("core.log"),
            sanitizer.clone(),
            diag_clock.clone(),
            hooks,
            CoreLogOptions::default(),
        )
        .map_err(startup(DataDirUnusable, "无法打开核心日志"))?,
    );

    // The installation is checked before anything from it runs, `sing-box version` included.
    let install = Arc::new(crate::install::InstallGuard::new(
        deps.install.clone(),
        events.clone(),
    ));
    let install_ok = install.startup();
    let sing_box_version = if install_ok {
        match tokio::time::timeout(Duration::from_secs(20), deps.runner.version()).await {
            Ok(Ok(v)) => version_text(&v),
            _ => None,
        }
    } else {
        None
    };

    let kick = Arc::new(Notify::new());
    let rt = tokio::runtime::Handle::current();
    let sink: Arc<dyn Fn(&str) + Send + Sync> = {
        let core_lines = core_lines.clone();
        let corelog = corelog.clone();
        let clock = deps.clock.clone();
        let events = events.clone();
        let store = Arc::downgrade(&store);
        Arc::new(move |raw: &str| {
            if let Some((tag, login_refused)) = crate::corelines::openvpn_ended(raw)
                && let Some(view) = qz_config::line_id_of_tag(tag)
                    .and_then(|id| qz_node::NodeId::parse(id).ok())
                    .and_then(|id| store.upgrade()?.line(&id))
            {
                let _ = events.write(
                    crate::activity::kinds::OPENVPN,
                    &crate::text::openvpn_ended(view.name(), login_refused),
                    None,
                    EventLevel::Warn,
                );
            }
            let ms = clock.now().unix_millis();
            core_lines.add(
                raw,
                to_proto_time(clock.now()),
                millis_to_offset(ms, offset),
            );
            corelog.add(raw);
        })
    };
    let core = CoreShared::new(
        deps.runner.clone(),
        sink,
        kick.clone(),
        rt.clone(),
        sanitizer.clone(),
        install.clone(),
        {
            let store = Arc::downgrade(&store);
            Arc::new(move || {
                store
                    .upgrade()
                    .map(|s| s.routing().routing.direct_programs)
                    .unwrap_or_default()
            })
        },
    );
    let resolved = Arc::new(Mutex::new(HashMap::new()));
    let unresolved: crate::core::UnresolvedMap = Arc::new(Mutex::new(HashMap::new()));
    let endpoint = Arc::new(Mutex::new(None));
    let desired = store
        .selected_line()
        .map(|id| qz_engine::LineId::new(id.as_str()));
    let (notes_tx, notes_rx) = tokio::sync::mpsc::unbounded_channel();
    let loaded_digests: crate::core::LoadedDigests = Arc::new(Mutex::new(HashMap::new()));
    let session = new_session(
        &config,
        &deps,
        &store,
        &events,
        &core,
        &resolved,
        &unresolved,
        &endpoint,
        &sanitizer,
        desired,
        notes_tx,
        &loaded_digests,
    );
    let rules = crate::rules::RulesState::new(&config.rules_dir());
    let start_rev = store.revision();
    let hub = Arc::new(Hub {
        cfg: config.clone(),
        deps: deps.clone(),
        store: store.clone(),
        sanitizer: sanitizer.clone(),
        events: events.clone(),
        corelog: corelog.clone(),
        activity,
        core_lines: core_lines.clone(),
        clients: clients.clone(),
        core,
        resolved,
        unresolved,
        endpoint,
        session: Mutex::new(session),
        tasks: Mutex::new(HashMap::new()),
        last_status: Mutex::new(None),
        real_ips,
        line_checks: Mutex::new(HashMap::new()),
        notices: Mutex::new(Vec::new()),
        notice_seq: AtomicU64::new(0),
        foreign: AtomicBool::new(false),
        foreign_process: Mutex::new(None),
        mainland,
        refusal_detail: Mutex::new(None),
        updating: Mutex::new(HashSet::new()),
        sub_intervals: Mutex::new(HashMap::new()),
        lines_rev: AtomicU64::new(start_rev),
        previews: Mutex::new(Previews::default()),
        exports: Mutex::new(Exports::default()),
        sing_box_version,
        kick: kick.clone(),
        rt,
        shutdown: CancellationToken::new(),
        offset,
        connect_gate: tokio::sync::Mutex::new(()),
        rules,
        sticky_alert: Mutex::new(None),
        danger_alert: Mutex::new(None),
        install,
        export_gate: tokio::sync::Mutex::new(()),
        program_checks: crate::program_checks::ProgramChecks::load(&data),
        loaded_digests,
        trial_pid: std::sync::atomic::AtomicU32::new(0),
        trial_running: std::sync::atomic::AtomicBool::new(false),
        trial_started: tokio::sync::Notify::new(),
        restore_running: std::sync::atomic::AtomicBool::new(false),
        restart_resolved: std::sync::atomic::AtomicBool::new(false),
        backups: Mutex::new(crate::backup::Held::default()),
        self_test_gate: tokio::sync::Mutex::new(()),
        last_self_test: Mutex::new(None),
        access,
    });
    if hub.install.rejected() {
        hub.raise_install_alert();
    }

    // Startup records.
    hub.event(
        kinds::APP_START,
        crate::text::SERVICE_STARTED,
        EventLevel::Info,
    );
    if unclean {
        hub.event(kinds::RECOVERY, crate::text::UNCLEAN_EXIT, EventLevel::Warn);
    }
    for notice in store_notices.iter().chain(store.take_notices().iter()) {
        hub.event(kinds::RECOVERY, &notice.message, EventLevel::Warn);
    }
    if !restored_rules.is_empty() {
        hub.event(
            kinds::RULES,
            &format!(
                "已使用安装包自带的国内网站名单：{}",
                restored_rules.join("、")
            ),
            EventLevel::Info,
        );
    }
    {
        let resolved = lock(&hub.resolved).clone();
        crate::core::register_line_secrets(&store, &sanitizer, &resolved);
        for sub in store.subscriptions() {
            if let Ok(url) = store.subscription_url(&sub.id) {
                sanitizer.set_group(
                    &format!("sub-{}", sub.id.as_str()),
                    [
                        (SensitiveKind::Url, url.expose().to_owned()),
                        (SensitiveKind::Url, url.host()),
                    ],
                );
            }
        }
    }

    // The pipe.
    let pipe_config = PipeServerConfig {
        name: config.pipe_name.clone(),
        security: config.pipe_security.clone(),
        max_connections: config.clients.max_connections,
        limits: ConnectionLimits {
            max_frame_len: qz_proto::MAX_FRAME_LEN,
            idle_timeout: None,
            io_timeout: config.clients.io_timeout,
        },
        handshake_timeout: config.clients.handshake_timeout,
        shutdown_grace: Duration::from_secs(2),
    };
    // Handshake frame limit and whole-frame deadline: qz-winsvc's defaults. Connection limits
    // and the idle timeout: see `ClientLimits`.
    let hardening = PipeServerHardening {
        max_connections_per_account: config.clients.max_connections_per_account,
        session_idle_timeout: config.clients.session_idle_timeout,
        ..PipeServerHardening::defaults_for(&pipe_config)
    };
    let server = PipeServer::bind_with(pipe_config, Arc::new(LengthPrefixed), hardening).map_err(
        startup(qz_proto::ServiceStartFailure::Other, "无法创建控制管道"),
    )?;

    let stop = hub.shutdown.clone();
    let mut tasks = JoinSet::new();
    {
        let hub = hub.clone();
        let stop = stop.clone();
        tasks.spawn(async move {
            let handler_hub = hub.clone();
            let _ = server
                .serve(
                    move |conn| crate::transport::serve(handler_hub.clone(), conn),
                    stop,
                )
                .await;
        });
    }
    spawn_loops(&hub, &mut tasks);
    crate::program_checks::spawn_note_loop(&hub, notes_rx, &mut tasks);

    // A connection that was up when the previous run ended unexpectedly is restored, unless
    // the machine restarted meanwhile or the service keeps exiting.
    let restore = if unclean && data.join(CONNECTED_FLAG).exists() {
        let last = std::fs::read_to_string(data.join(RESTORE_STAMP))
            .ok()
            .and_then(|t| t.trim().parse::<i64>().ok());
        restore_decision(&config, previous_boot, boot_now, last, hub.now_ms())
    } else {
        Restore::No
    };
    if restore == Restore::Rebooted {
        hub.event(
            kinds::RECOVERY,
            crate::text::REBOOTED_NOT_RESTORED,
            EventLevel::Info,
        );
        hub.set_connection_wanted(false);
    } else if restore == Restore::Loop {
        hub.event(
            kinds::RECOVERY,
            crate::text::RESTART_LOOP,
            EventLevel::Danger,
        );
        hub.set_connection_wanted(false);
        *lock(&hub.sticky_alert) = Some((
            hub.now_ms(),
            qz_proto::Alert {
                code: "SERVICE_RESTART_LOOP".to_owned(),
                level: qz_proto::Level::Danger,
                title: crate::text::RESTART_LOOP_TITLE.to_owned(),
                message: crate::text::RESTART_LOOP.to_owned(),
                at: hub.now(),
                offer_switch: None,
                line_id: None,
            },
        ));
    } else if restore == Restore::Yes {
        let _ = std::fs::write(data.join(RESTORE_STAMP), hub.now_ms().to_string());
        hub.event(kinds::RECOVERY, crate::text::RESTORING, EventLevel::Warn);
        // No interface is connected yet: the alert is kept for those that connect soon.
        *lock(&hub.sticky_alert) = Some((
            hub.now_ms(),
            qz_proto::Alert {
                code: "SERVICE_RESTARTED".to_owned(),
                level: qz_proto::Level::Warn,
                title: crate::text::RESTORING_TITLE.to_owned(),
                message: crate::text::RESTORING_MESSAGE.to_owned(),
                at: hub.now(),
                offer_switch: None,
                line_id: None,
            },
        ));
        let hub2 = hub.clone();
        tasks.spawn(async move {
            let _ = hub2.connect().await;
        });
    } else {
        hub.set_connection_wanted(false);
    }
    hub.tell_interrupted_restore();
    hub.publish_status();
    Ok(RunningService { hub, tasks, stop })
}

/// What to do about a connection that was up when the previous run ended unexpectedly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Restore {
    /// Nothing to restore.
    No,
    /// The machine restarted (or its boot time is unknown): leave it to the interface.
    Rebooted,
    /// Restored once already within the window and exited again: stop trying.
    Loop,
    /// Restore.
    Yes,
}

pub(crate) fn restore_decision(
    config: &ServiceConfig,
    previous_boot: Option<i64>,
    boot_now: Option<i64>,
    last_restore: Option<i64>,
    now: i64,
) -> Restore {
    let tolerance = i64::try_from(config.boot_tolerance.as_millis()).unwrap_or(i64::MAX);
    let same_boot = match (previous_boot, boot_now) {
        (Some(a), Some(b)) if a > 0 && b > 0 => a.abs_diff(b) <= tolerance.unsigned_abs(),
        _ => false,
    };
    if !same_boot {
        return Restore::Rebooted;
    }
    let window = i64::try_from(config.restore_window.as_millis()).unwrap_or(i64::MAX);
    if last_restore.is_some_and(|t| now.saturating_sub(t) < window) {
        return Restore::Loop;
    }
    Restore::Yes
}

fn spawn_loops(hub: &Arc<Hub>, tasks: &mut JoinSet<()>) {
    let stop = hub.shutdown.clone();

    // Session tick.
    {
        let hub = hub.clone();
        let stop = stop.clone();
        tasks.spawn(async move {
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    () = hub.kick.notified() => {}
                    () = tokio::time::sleep(hub.cfg.tick) => {}
                }
                hub.with_session(|s| s.tick());
                hub.resolve_for_restart();
            }
        });
    }

    // Core log batches.
    {
        let hub = hub.clone();
        let stop = stop.clone();
        tasks.spawn(async move {
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    () = tokio::time::sleep(Duration::from_millis(200)) => {}
                }
                for lines in hub.core_lines.take_batches() {
                    hub.clients.event(Event::CoreLog { lines });
                }
            }
        });
    }

    // Housekeeping: previews, exports, foreign cores.
    {
        let hub = hub.clone();
        let stop = stop.clone();
        tasks.spawn(async move {
            let mut last_foreign = tokio::time::Instant::now()
                .checked_sub(hub.cfg.foreign_check)
                .unwrap_or_else(tokio::time::Instant::now);
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    () = tokio::time::sleep(Duration::from_millis(500)) => {}
                }
                let now = hub.now_ms();
                lock(&hub.previews).sweep(now);
                lock(&hub.exports).sweep(now);
                if last_foreign.elapsed() >= hub.cfg.foreign_check {
                    last_foreign = tokio::time::Instant::now();
                    let trial = hub.trial_pid.load(Ordering::SeqCst);
                    let own = hub.core.pid().or((trial != 0).then_some(trial));
                    // Time-limited; when it cannot tell, the last answer stands.
                    if let Some(found) = hub.foreign_core_running(own).await
                        && hub.foreign.swap(found, Ordering::SeqCst) != found
                    {
                        hub.publish_status();
                    }
                }
                // Expired notices drop out of the status.
                hub.publish_status();
            }
        });
    }

    // Subscriptions and rule sets.
    {
        let hub = hub.clone();
        let stop = stop.clone();
        tasks.spawn(async move {
            // Not right at start: first wait one period.
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    () = tokio::time::sleep(hub.cfg.subscription_check) => {}
                }
                hub.refresh_due();
            }
        });
    }
    {
        let hub = hub.clone();
        let stop = stop.clone();
        tasks.spawn(async move {
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    () = tokio::time::sleep(hub.cfg.rules_check) => {}
                }
                hub.rules_due();
            }
        });
    }

    // Network changes: the exit is checked again after the session's debounce.
    {
        let hub = hub.clone();
        let stop = stop.clone();
        tasks.spawn(async move {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let guard = match hub.deps.network.watch(tx) {
                Ok(g) => Some(g),
                Err(_) => {
                    hub.event(
                        "state",
                        "没能订阅网络变化通知，网络切换后将按时复查出口 IP",
                        EventLevel::Info,
                    );
                    None
                }
            };
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    change = rx.recv() => match change {
                        Some(()) => hub.with_session(|s| s.network_changed()),
                        None => break,
                    },
                }
            }
            drop(guard);
        });
    }

    // Port exhaustion. Subscribing, reading the port tables and ending the subscription are
    // blocking system calls (the event log service may hang): all of them run on the blocking
    // pool, never on the runtime's two worker threads that carry the session, one at a time.
    {
        let hub = hub.clone();
        tasks.spawn(async move {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let ports = hub.deps.ports.clone();
            let subscribed = tokio::select! {
                () = stop.cancelled() => return,
                r = tokio::task::spawn_blocking(move || ports.subscribe(tx)) => r,
            };
            let guard = match subscribed {
                Ok(Ok(g)) => Some(g),
                _ => {
                    hub.event(
                        kinds::PORTS,
                        qz_diag::ports::SUBSCRIBE_FAILED_TITLE,
                        EventLevel::Info,
                    );
                    None
                }
            };
            let gate = qz_diag::PortEventGate::new();
            // A failed snapshot gives its window back; its Info entry is written once per window.
            let failures = qz_diag::ports::PortEventThrottle::new();
            loop {
                let protocol = tokio::select! {
                    () = stop.cancelled() => break,
                    p = rx.recv() => match p { Some(p) => p, None => break },
                };
                let event_id = match protocol {
                    PortProtocol::Udp => qz_diag::ports::UDP_EXHAUSTED,
                    PortProtocol::Tcp => qz_diag::ports::TCP_EXHAUSTED,
                };
                let at = hub.now_offset();
                if !gate.try_begin(event_id, at) {
                    continue;
                }
                let ports = hub.deps.ports.clone();
                let core = hub.core.pid();
                let read = tokio::select! {
                    () = stop.cancelled() => break,
                    r = tokio::task::spawn_blocking(move || ports.report(protocol, core)) => r,
                };
                match read {
                    Ok(Ok(report)) => {
                        gate.end();
                        let _ = hub.events.write(
                            kinds::PORTS,
                            qz_diag::ports::title(event_id),
                            Some(report.event_data),
                            EventLevel::Warn,
                        );
                        hub.add_notice(SystemNoticeKind::PortsExhausted {
                            protocol,
                            top_program: report.top_program,
                        });
                    }
                    _ => {
                        gate.end_failed(event_id, at);
                        if failures.try_enter(event_id, at) {
                            hub.event(kinds::PORTS, qz_diag::ports::FAILED_TITLE, EventLevel::Warn);
                            hub.add_notice(SystemNoticeKind::PortsExhausted {
                                protocol,
                                top_program: None,
                            });
                        }
                    }
                }
            }
            // Ending the subscription waits for the event log service too.
            if let Some(guard) = guard {
                drop(tokio::task::spawn_blocking(move || drop(guard)));
            }
        });
    }
}

impl RunningService {
    /// The computer resumed from sleep: the exit is checked again.
    pub fn resumed(&self) {
        self.hub.with_session(|s| s.resumed());
    }

    /// Number of connected, handshaken interfaces.
    pub fn client_count(&self) -> usize {
        self.hub.clients.count()
    }

    /// Number of import previews held (for tests of the limits).
    pub fn preview_count(&self) -> usize {
        lock(&self.hub.previews).len()
    }

    /// The sanitizer the service cleans its logs with.
    pub fn sanitizer(&self) -> Arc<Sanitizer> {
        self.hub.sanitizer.clone()
    }

    /// The data directory.
    pub fn data_dir(&self) -> &Path {
        &self.hub.cfg.data_dir
    }

    /// Stops the service in order: disconnects (the core is stopped gracefully), closes the pipe,
    /// flushes the logs and removes the run marker. A connection the user had will not be
    /// restored at the next start: an orderly stop is not a crash.
    pub async fn stop(self) {
        let limit = self.hub.cfg.stop_wait + Duration::from_secs(5);
        self.stop_within(limit).await;
    }

    /// [`RunningService::stop`] within `limit` in all, for the system shutting down (the
    /// pre-shutdown time Windows grants is [`PRESHUTDOWN_STOP_LIMIT`]'s reason): the core gets
    /// what is left after a reserve of [`STOP_RESERVE`] to stop gracefully and is then ended at
    /// once; the background tasks get at most a second after that, the logs what remains.
    pub async fn stop_within(mut self, limit: Duration) {
        let deadline = tokio::time::Instant::now() + limit;
        let left = || deadline.saturating_duration_since(tokio::time::Instant::now());
        self.hub.set_connection_wanted(false);
        self.hub.with_session(|s| s.stop());
        let graceful = self
            .hub
            .cfg
            .stop_wait
            .min(limit.saturating_sub(STOP_RESERVE));
        let _ = self.hub.wait_stopped(graceful).await;
        // Ended at once if it did not stop in time.
        self.hub.core.kill_now();
        self.hub.with_session(|s| s.shutdown());
        self.stop.cancel();
        let joining = async { while self.tasks.join_next().await.is_some() {} };
        if tokio::time::timeout(left().min(Duration::from_secs(1)), joining)
            .await
            .is_err()
        {
            self.tasks.abort_all();
        }
        for token in lock(&self.hub.tasks).drain().map(|(_, t)| t) {
            token.cancel();
        }
        self.hub.core.kill_now();
        let corelog = self.hub.corelog.clone();
        let flush = left().min(Duration::from_secs(2));
        let _ = tokio::time::timeout(
            flush + Duration::from_millis(200),
            tokio::task::spawn_blocking(move || corelog.shutdown(flush)),
        )
        .await;
        self.hub.events.close();
        lock(&self.hub.exports).clear();
        lock(&self.hub.backups).clear();
        let _ = std::fs::remove_file(self.hub.cfg.data_dir.join(RUNNING_MARKER));
    }

    /// Runs until `shutdown` is cancelled, then stops in order.
    pub async fn run_until(self, shutdown: CancellationToken) {
        shutdown.cancelled().await;
        self.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ServiceConfig {
        ServiceConfig::production(
            std::path::PathBuf::from("data"),
            std::path::PathBuf::from("rules"),
        )
    }

    #[test]
    fn restore_needs_the_same_boot_and_no_recent_restore() {
        let c = cfg();
        let boot = 1_700_000_000_000;
        let now = 1_700_000_900_000;
        assert_eq!(
            restore_decision(&c, Some(boot), Some(boot + 30_000), None, now),
            Restore::Yes
        );
        assert_eq!(
            restore_decision(&c, Some(boot), Some(boot + 3_600_000), None, now),
            Restore::Rebooted
        );
        assert_eq!(
            restore_decision(&c, Some(boot), None, None, now),
            Restore::Rebooted
        );
        assert_eq!(
            restore_decision(&c, None, Some(boot), None, now),
            Restore::Rebooted
        );
        assert_eq!(
            restore_decision(&c, Some(boot), Some(boot), Some(now - 60_000), now),
            Restore::Loop
        );
        assert_eq!(
            restore_decision(&c, Some(boot), Some(boot), Some(now - 700_000), now),
            Restore::Yes
        );
    }
}
