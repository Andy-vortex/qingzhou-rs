//! The Qingzhou background service: the layer that connects the protocol (qz-proto), the session
//! engine (qz-engine), configuration (qz-config), lines (qz-node), storage (qz-store), network
//! access (qz-net), diagnostics (qz-diag) and Windows hosting (qz-winsvc, qz-winsys).
//!
//! The library holds all the logic; the executable (`QingzhouService.exe`) only reads its
//! arguments and hands over to [`run_from_args`].
//!
//! # Shape
//!
//! * [`start`] assembles an instance from a [`ServiceConfig`] and replaceable [`deps::Deps`]:
//!   data directory, store, sanitizer (keyed with the store's label key), event log, core log,
//!   the engine's session, and the control pipe.
//! * The session is driven by commands ([`qz_engine::session::Command`]) that become tasks: the
//!   configuration check and the core start go through [`deps::CoreRunner`] (production:
//!   qz-winsvc's supervisor with the installed sing-box), controller requests through
//!   [`deps::Controller`] (qz-net), verification rounds through qz-engine's verifier with a fresh
//!   [`deps::ProbeFactory`] transport (qz-net). Every outside part is a trait so tests can replace it.
//! * Line servers are resolved before the core starts and written into the configuration by
//!   address, so every address is checked (qz-config refuses local, reserved and public DNS
//!   addresses) and the core needs no DNS lookup to reach its own servers. Nothing is excluded
//!   from the tunnel's routes: the core reaches the servers because its outbound connections are
//!   bound to the physical adapter; the controller secret is random for every start (48 characters) and the
//!   port a free loopback port, both only in memory and in the configuration given to the core on
//!   standard input.
//!
//! # Line ids
//!
//! Line ids are always the store's (12 random characters from `a-z0-9`). The service never
//! accepts an id chosen from outside for a new line: imports get their ids from the store, and
//! every request that names a line must name one the store has. Two reasons beyond tidiness: the
//! engine treats the literal `direct` as the direct outbound (a line named so would be confused
//! with it), and the network crate maps outbound tags back to line ids by stripping a fixed prefix
//! (`exit-`), so ids must be exactly what that mapping can reproduce.
//!
//! # Authorization
//!
//! The pipe's access control admits SYSTEM, elevated administrators and every interactive user
//! of the machine (at most 16 connections, 4 per account; an established connection idle for
//! 90 seconds is closed, the interface pings every 30). What a client may do is decided per
//! account in `auth.rs` only, from the user SID and elevation the pipe reports:
//!
//! * The first account that changes anything becomes the **manager** (kept in `access.json` in
//!   the data directory). The manager, elevated administrators and SYSTEM have full access.
//! * Every other account is a **guest**: handshake, `ping`, `get_access` and `get_status`, whose
//!   snapshot then carries only the stage (and the failure reason). Everything else is refused
//!   with `not_authorized` ("这台电脑上的轻舟由另一个 Windows 账户管理。"). Guests receive no
//!   events other than such reduced status snapshots: no lines, activity, core log, alerts,
//!   routing or settings, and no kept alert; they cannot export diagnostics.
//! * "允许这台电脑上的其他账户控制轻舟" (`set_shared_control`, off by default, changeable with full
//!   access only) gives every account full access. Changes apply at once, also to open connections.
//! * Recovery: an interface run as administrator always has full access. If `access.json` is
//!   damaged, only elevated administrators (and SYSTEM) have full access until one of them changes
//!   something, which records that administrator as the new manager.
//!
//! # Connection survives the interface
//!
//! Only `prepare_quit` (and `disconnect`) end the connection on the interface's behalf. An
//! interface that crashes, is killed or closes its window changes nothing.
//!
//! # Restarts and recovery
//!
//! * `connect_on_launch` is applied by the interface when it starts; the service never connects
//!   on its own when it starts normally.
//! * While the user wants to be connected (after `connect` or a "reconnect now" from idle, until
//!   `disconnect`, `prepare_quit` or an orderly service stop), the file `connected.flag` exists
//!   in the data directory. `running.marker` exists while the service runs and records the
//!   system's boot time.
//! * When the service starts and finds the marker (the previous run ended without an orderly
//!   stop: crash, killed) **and** the flag, it restores the connection with the chosen line, so
//!   the user, who believed to be protected, is not left silently unconnected. It records this in
//!   the activity and keeps an alert (at most 24 hours) that every interface connecting meanwhile
//!   is shown; it counts as handed over, and is dropped, once one of them sends a valid request,
//!   so an interface that goes away right after the handshake does not take it along.
//!   If reconnecting fails, the status shows the failure as for any attempt.
//! * It does not restore when the machine restarted in between (the boot time in the marker
//!   differs from the current one by more than a minute, or either is unknown): the flag is
//!   cleared, an activity entry says so, and the interface's `connect_on_launch` decides.
//! * It does not restore again when it already restored within the last ten minutes
//!   (`restore.last`) and exited unexpectedly once more: the flag is cleared and a danger alert
//!   kept for the first interface says the service keeps exiting, the connection was not
//!   restored, and asks to connect by hand or export a diagnostics package.
//! * An orderly stop (service stop, system shutdown) disconnects in order and clears the flag.
//! * After an unclean exit the service also removes leftover diagnostics packages and staging
//!   files and records the store's recovery notices. The core cannot outlive the service: it runs
//!   in a kill-on-close job object (qz-winsvc).
//! * "Reconnect now" while idle or failed is a connection attempt like `connect`: the same checks
//!   for another sing-box and another VPN, the same record of the user's wish.
//!
//! # Installation directory
//!
//! The service runs as SYSTEM, so a directory ordinary users could change would hand them those
//! rights. qz-winsvc's `verify_install_dir` checks the installation directory, its ancestors and
//! the files the service relies on (the service program, `core\sing-box.exe` and the two bundled
//! rule sets in `rules\`). The check runs when the service starts and again right before every
//! core start; it only reads.
//!
//! When it fails, the service keeps running and accepts interfaces (so they can show why), but
//! nothing from the installation is run: not the core, not `sing-box check`, not `sing-box
//! version`. Connecting, "reconnect now" and the restore after a crash all end in stage `failed`
//! with `core_failed` and the detail "安装位置不安全，后台服务不会启动网络核心。请卸载轻舟，
//! 再安装到默认目录。"; a danger alert (`INSTALL_DIR_UNSAFE`) is kept for the next interface,
//! and every finding (path and reason, through the sanitizer) is recorded in the activity. A
//! connection cannot be up while the check fails, since it is checked before every start.
//!
//! In console mode (`--console`, development only) the check is skipped and the activity says
//! "未核对安装目录（控制台方式）". As a service it always runs; there is no setting or environment
//! variable to turn it off.
//!
//! # Lines in a configuration
//!
//! The configuration takes at most 64 lines (qz-config's limit), in this order: the chosen line,
//! the lines programs are pinned to, then the others in list order. A program whose line is not
//! in the configuration (gone, unusable, its server name unresolved, or over the limit) is cut
//! off rather than sent through the chosen line, and an activity entry names the program and the
//! line. Server names are resolved before connecting, before a reconnect the user asks for, before
//! switching lines while connected, after a subscription refresh, and again when the core ended
//! unexpectedly and an automatic reconnect is due (in the background: the reconnect does not wait,
//! and uses the new addresses if they arrived in time); each time in one batch within 8 seconds
//! through qz-net's `resolve_ipv4_batch` (which queues
//! the names for its own lookup slots, keeping some free for verification). Every successful
//! resolution is kept on disk (qz-store's `servers.json`, removed with the last line using the
//! name). A name that did not resolve, whether it really failed or only ran out of time (no slot,
//! or no answer, before the deadline), falls back to the address it last resolved to (in memory,
//! else on disk), with an activity entry. If that address no longer works, the line fails like
//! any unreachable server; nothing loops. Lines with no address at all are left out of this
//! connection (with an activity entry), and when the chosen line is among them the attempt
//! fails; the failure text says whether the name cannot be resolved or was only not answered in
//! time this once.
//!
//! Connecting with no line chosen is answered `ack`, and the status turns to `failed` with
//! `no_line` (the engine decides this). The protocol's error code `no_usable_line` is therefore
//! never sent; it stays unused rather than duplicate what the status already says.
//!
//! # Routing changes
//!
//! As the protocol says, routing changes apply at the next connection, automatic reconnects
//! included; a running connection keeps the configuration it was started with. A new routing is
//! checked with qz-config's own rules before it is saved.
//!
//! # Subscriptions
//!
//! Automatic updates run only while connected with the exit confirmed by the latest check (the
//! service does not send requests of its own while the exit may be wrong), never right at start, at the interval the
//! subscription asks for (limited to 1 hour to 7 days) or every 12 hours. Manual updates run any
//! time. Known limit: the interval a subscription asks for is kept in memory only; after the
//! service restarts it is the default again until the next download.
//!
//! # Diagnostics packages
//!
//! One package is prepared at a time, service-wide: a second request meanwhile is answered
//! `busy`. qz-diag writes it under a temporary name with a random part and gives it its final
//! name without replacing an existing file. At most four are kept; each expires after 30
//! minutes.
//!
//! # Deleting lines in use
//!
//! The line carrying traffic, and the chosen line while not idle, cannot be deleted (directly or
//! with its subscription): the request fails with `busy` and a message asking to disconnect or
//! switch first. Other lines can be deleted while connected; the running configuration keeps them
//! until the next connection. Deleting the chosen line while idle clears the choice.
//!
//! # Known limits
//!
//! * The control pipe's receive buffer belongs to qz-winsvc and is not wiped; payloads are copied
//!   into zeroizing buffers right after they are read.
//! * The configuration text handed to the engine (`ConfigText`) is a plain string and is not
//!   wiped; the bytes written to the core's standard input are.
//! * Flushing the DNS cache runs off the session; a failure is recorded and changes nothing else.
//!
//! # Build requirement
//!
//! The service must be built with `panic = "unwind"` (the default): crates it relies on contain
//! panics with `catch_unwind`. Building it, or `QingzhouService.exe`, with `panic = "abort"`
//! fails at compile time.

#![cfg(windows)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

// Several crates this service builds on catch panics (`catch_unwind`) to keep a failing callback
// from taking the service down; with `panic = "abort"` that protection would silently vanish.
// The executable depends on this library, so it cannot be built that way either.
#[cfg(panic = "abort")]
compile_error!(
    "qz-service must be built with panic = \"unwind\": its dependencies rely on catch_unwind to contain panics; remove panic = \"abort\" from the profile."
);

mod activity;
mod app;
mod auth;
mod backup;
mod broadcast;
mod config;
pub mod console;
mod convert;
mod core;
mod corelines;
pub mod deps;
mod diagnostics;
mod hub;
mod imports;
mod install;
mod line_params;
mod lines_text;
pub mod mainland;
pub mod prod;
mod program_checks;
mod requests;
pub mod rules;
mod self_test;
pub mod service_log;
mod subscriptions;
mod text;
mod transport;
mod util;

pub use app::{
    PRESHUTDOWN_STOP_LIMIT, RunningService, STOP_LIMIT, STOP_RESERVE, StartError, start,
};
pub use config::{ClientLimits, IdentityHook, RestoreFault, ServiceConfig};

/// Version of this program.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The executable's file name, which the configuration names as never direct.
pub const EXECUTABLE: &str = qz_config::constants::SERVICE_PROGRAM;

/// The product identifier sent by probes and downloads: `Qingzhou/<version>`.
pub fn product_id() -> String {
    format!("Qingzhou/{VERSION}")
}

/// Entry point of the executable: runs as a Windows service, or in the foreground with
/// `--console`. Returns the process exit code.
pub fn run_from_args<I, S>(args: I) -> i32
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    use qz_winsvc::host::{self, HostEvent, PowerEventKind, RunMode};
    let args: Vec<std::ffi::OsString> = args.into_iter().map(|a| a.as_ref().to_owned()).collect();
    match console::parse_args(args.clone()) {
        console::ConsoleCommand::Service => {}
        console::ConsoleCommand::Usage(text) => {
            println!("{text}");
            return console::EXIT_USAGE;
        }
        console::ConsoleCommand::SelfTest { out } => return run_console_self_test(out),
    }
    let mode = RunMode::from_args(args);
    let console = mode == RunMode::Console;
    let result = host::run(
        host::DEFAULT_SERVICE_NAME,
        mode,
        move |mut ctx| async move {
            let service = match launch(console).await {
                Ok(service) => service,
                Err(e) => {
                    // Recorded where it can be: the service's log (when its folder exists),
                    // the Application event log, and the exit code the service control manager
                    // keeps for the interface.
                    tracing::error!(reason = ?e.1, "{}", e.0);
                    if !console {
                        let _ = qz_winsvc::applog::report_error(
                            qz_winsvc::applog::START_FAILED_EVENT,
                            &format!("轻舟后台服务没能启动：{}", e.0),
                        );
                    }
                    return Err(Box::new(qz_winsvc::host::ExitWith {
                        code: e.1.code(),
                        message: e.0,
                    }) as qz_winsvc::host::AppError);
                }
            };
            let mut system_going_down = false;
            loop {
                tokio::select! {
                    () = ctx.shutdown.cancelled() => break,
                    event = ctx.events.recv() => match event {
                        Some(HostEvent::Power(PowerEventKind::Resume)) => service.resumed(),
                        Some(e) if e.is_terminal() => {
                            system_going_down =
                                matches!(e, HostEvent::PreShutdown | HostEvent::Shutdown);
                            break;
                        }
                        Some(_) => {}
                        None => break,
                    },
                }
            }
            // Windows shutting down grants only the pre-shutdown time: a hard limit below it.
            let limit = if system_going_down {
                PRESHUTDOWN_STOP_LIMIT
            } else {
                STOP_LIMIT
            };
            ctx.status.stopping(limit);
            service.stop_within(limit).await;
            Ok(())
        },
    );
    match result {
        Ok(()) => 0,
        Err(qz_winsvc::host::HostError::App(e)) => {
            i32::try_from(qz_winsvc::host::exit_code_of(&Err(e))).unwrap_or(1)
        }
        Err(_) => 1,
    }
}

/// Prepares and starts the service: install folder, data folder, its own log, the network core
/// file, then the service itself. A failure names its kind ([`qz_proto::ServiceStartFailure`]).
async fn launch(console: bool) -> Result<RunningService, StartError> {
    use qz_proto::ServiceStartFailure as Why;
    let exe = std::env::current_exe().map_err(|e| StartError::new(Why::Other, e.to_string()))?;
    let install = exe
        .parent()
        .ok_or_else(|| StartError::new(Why::Other, "找不到程序所在的目录"))?;
    let layout = prod::InstallLayout::new(install);
    let data_unusable = |e: &dyn std::fmt::Display| {
        StartError::new(Why::DataDirUnusable, format!("数据目录不可用：{e}"))
    };
    let data = qz_winsvc::datadir::service_data_dir().map_err(|e| data_unusable(&e))?;
    let owners = qz_winsvc::datadir::default_trusted_owners().map_err(|e| data_unusable(&e))?;
    qz_winsvc::datadir::ensure_secure_dir(&data, qz_winsvc::datadir::SERVICE_DIR_SDDL, &owners)
        .map_err(|e| data_unusable(&e))?;
    let log_dir = data.join(app::LOG_DIR);
    let log = std::fs::create_dir_all(&log_dir).ok().map(|()| {
        let log = service_log::ServiceLog::new(&log_dir);
        log.install();
        log
    });
    let deps = prod::production_deps(&layout, console)?;
    let config = ServiceConfig::production(data, layout.rules_dir.clone());
    let service = start(config, deps).await?;
    if let Some(log) = log {
        log.use_sanitizer(service.sanitizer());
    }
    Ok(service)
}

/// `self-test`: the console self-test (see [`console`]). Never starts the core's run path.
fn run_console_self_test(out: Option<std::path::PathBuf>) -> i32 {
    let env = std::env::current_exe()
        .map_err(|e| e.to_string())
        .and_then(|exe| {
            exe.parent()
                .map(std::path::Path::to_path_buf)
                .ok_or_else(|| "找不到程序所在的目录".to_owned())
        })
        .and_then(|dir| console::ConsoleEnv::production(&dir));
    let env = match env {
        Ok(env) => env,
        Err(e) => {
            println!("{e}");
            return console::EXIT_FAILED;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            println!("{e}");
            return console::EXIT_FAILED;
        }
    };
    let out = out.unwrap_or_else(console::default_report_path);
    let code = runtime.block_on(console::run(&env, &out));
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    code
}
