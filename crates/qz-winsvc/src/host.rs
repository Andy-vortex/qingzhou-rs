//! Running the service: as a real Windows service or as a foreground console program (for
//! development), behind one entry point, with control codes turned into an event stream.
//!
//! Also builds — but never executes on its own — the parameters for installing and removing the
//! service.

use std::ffi::{OsStr, OsString};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use windows_service::service::{
    PowerEventParam, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl,
    ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceSidType, ServiceStartType, ServiceState,
    ServiceStatus, ServiceType, SessionChangeReason,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

/// Default service name.
pub const DEFAULT_SERVICE_NAME: &str = "QingzhouSvc";
/// Default control pipe name.
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\Qingzhou.Svc.Control.v1";
/// Command-line switch selecting console (foreground) mode.
pub const CONSOLE_SWITCH: &str = "--console";

/// Longest wait hint / delay we report to the service control manager.
const MAX_SCM_DURATION: Duration = Duration::from_secs(600);
/// Capacity of the host event channel.
const EVENT_CAPACITY: usize = 64;

/// How the process runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunMode {
    /// Started by the service control manager.
    Service,
    /// Started from a terminal; Ctrl+C / closing the window stops it.
    Console,
}

impl RunMode {
    /// `Console` when the arguments contain [`CONSOLE_SWITCH`], otherwise `Service`.
    pub fn from_args<I, S>(args: I) -> RunMode
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        if args
            .into_iter()
            .any(|a| a.as_ref() == OsStr::new(CONSOLE_SWITCH))
        {
            RunMode::Console
        } else {
            RunMode::Service
        }
    }
}

/// Why a session changed (subset of WTS notifications).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionChangeKind {
    /// A user logged on.
    Logon,
    /// A user logged off.
    Logoff,
    /// The session was locked.
    Lock,
    /// The session was unlocked.
    Unlock,
    /// Console or remote connect.
    Connect,
    /// Console or remote disconnect.
    Disconnect,
    /// Any other session notification.
    Other,
}

/// Power events the service cares about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerEventKind {
    /// The machine is about to suspend.
    Suspend,
    /// The machine resumed (automatic or user-triggered).
    Resume,
    /// AC/battery or other power status change.
    StatusChange,
    /// Anything else.
    Other,
}

/// Events delivered to the application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostEvent {
    /// Stop requested (service stop, Ctrl+C in console mode).
    Stop,
    /// System shutdown (console close / shutdown in console mode).
    Shutdown,
    /// System pre-shutdown: there is a little more time than for `Shutdown`.
    PreShutdown,
    /// A logon session changed.
    SessionChange {
        /// What happened.
        kind: SessionChangeKind,
        /// The affected session.
        session_id: u32,
    },
    /// A power event.
    Power(PowerEventKind),
}

impl HostEvent {
    /// Events after which the application must wind down.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            HostEvent::Stop | HostEvent::Shutdown | HostEvent::PreShutdown
        )
    }
}

/// Maps a service control to an event and the answer for the control manager. Pure.
pub(crate) fn translate(
    control: &ServiceControl,
) -> (Option<HostEvent>, ServiceControlHandlerResult) {
    use ServiceControlHandlerResult::{NoError, NotImplemented};
    match control {
        ServiceControl::Stop => (Some(HostEvent::Stop), NoError),
        ServiceControl::Shutdown => (Some(HostEvent::Shutdown), NoError),
        ServiceControl::Preshutdown => (Some(HostEvent::PreShutdown), NoError),
        ServiceControl::Interrogate => (None, NoError),
        ServiceControl::SessionChange(param) => {
            let kind = match param.reason {
                SessionChangeReason::SessionLogon => SessionChangeKind::Logon,
                SessionChangeReason::SessionLogoff => SessionChangeKind::Logoff,
                SessionChangeReason::SessionLock => SessionChangeKind::Lock,
                SessionChangeReason::SessionUnlock => SessionChangeKind::Unlock,
                SessionChangeReason::ConsoleConnect | SessionChangeReason::RemoteConnect => {
                    SessionChangeKind::Connect
                }
                SessionChangeReason::ConsoleDisconnect | SessionChangeReason::RemoteDisconnect => {
                    SessionChangeKind::Disconnect
                }
                _ => SessionChangeKind::Other,
            };
            (
                Some(HostEvent::SessionChange {
                    kind,
                    session_id: param.notification.session_id,
                }),
                NoError,
            )
        }
        ServiceControl::PowerEvent(param) => {
            let kind = match param {
                PowerEventParam::Suspend => PowerEventKind::Suspend,
                PowerEventParam::ResumeAutomatic
                | PowerEventParam::ResumeSuspend
                | PowerEventParam::ResumeCritical => PowerEventKind::Resume,
                PowerEventParam::PowerStatusChange => PowerEventKind::StatusChange,
                _ => PowerEventKind::Other,
            };
            // NoError also grants a (legacy) QuerySuspend.
            (Some(HostEvent::Power(kind)), NoError)
        }
        _ => (None, NotImplemented),
    }
}

/// Controls the service accepts.
pub(crate) fn accepted_controls() -> ServiceControlAccept {
    ServiceControlAccept::STOP
        | ServiceControlAccept::PRESHUTDOWN
        | ServiceControlAccept::SESSION_CHANGE
        | ServiceControlAccept::POWER_EVENT
}

fn clamp(d: Duration) -> Duration {
    d.min(MAX_SCM_DURATION)
}

/// Builds a status report. Pure; the durations are clamped so the conversion inside
/// `windows-service` can never overflow.
pub(crate) fn status(
    state: ServiceState,
    checkpoint: u32,
    wait_hint: Duration,
    exit: ServiceExitCode,
) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: match state {
            ServiceState::Running => accepted_controls(),
            _ => ServiceControlAccept::empty(),
        },
        exit_code: exit,
        checkpoint,
        wait_hint: clamp(wait_hint),
        process_id: None,
    }
}

/// Lets the application report progress while stopping.
#[derive(Debug)]
pub struct StatusReporter {
    handle: Option<ServiceStatusHandle>,
    checkpoint: AtomicU32,
}

impl StatusReporter {
    fn console() -> Self {
        Self {
            handle: None,
            checkpoint: AtomicU32::new(0),
        }
    }

    fn set(&self, state: ServiceState, wait_hint: Duration, exit: ServiceExitCode) {
        if let Some(handle) = &self.handle {
            let checkpoint = match state {
                ServiceState::StartPending | ServiceState::StopPending => self
                    .checkpoint
                    .fetch_add(1, Ordering::SeqCst)
                    .saturating_add(1),
                _ => 0,
            };
            if let Err(e) = handle.set_service_status(status(state, checkpoint, wait_hint, exit)) {
                tracing::warn!(error = %e, "SetServiceStatus failed");
            }
        }
    }

    /// Reports "stop pending" with a new checkpoint; call repeatedly during a long stop.
    pub fn stopping(&self, wait_hint: Duration) {
        self.set(
            ServiceState::StopPending,
            wait_hint,
            ServiceExitCode::NO_ERROR,
        );
    }
}

/// What the application gets.
#[derive(Debug)]
pub struct HostContext {
    /// How the process runs.
    pub mode: RunMode,
    /// Control events.
    pub events: mpsc::Receiver<HostEvent>,
    /// Cancelled on Stop / Shutdown / PreShutdown (even if the event channel is full).
    pub shutdown: CancellationToken,
    /// Progress reporting during stop.
    pub status: std::sync::Arc<StatusReporter>,
}

/// Application error type.
pub type AppError = Box<dyn std::error::Error + Send + Sync>;

/// An application error that names the service-specific exit code the service reports when it
/// stops (with `ERROR_SERVICE_SPECIFIC_ERROR` as the Win32 exit code). Any other error reports 1.
#[derive(Debug)]
pub struct ExitWith {
    /// The service-specific exit code (not 0).
    pub code: u32,
    /// What went wrong.
    pub message: String,
}

impl std::fmt::Display for ExitWith {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ExitWith {}

/// The service-specific exit code for an application result: 0 for success, the code an
/// [`ExitWith`] names, else 1.
pub fn exit_code_of(result: &Result<(), AppError>) -> u32 {
    match result {
        Ok(()) => 0,
        Err(e) => e.downcast_ref::<ExitWith>().map_or(1, |x| x.code.max(1)),
    }
}
/// The application's main future.
pub type AppFuture = Pin<Box<dyn Future<Output = Result<(), AppError>> + Send>>;
type AppMain = Box<dyn FnOnce(HostContext) -> AppFuture + Send>;

/// Host errors.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    /// The host was already started in this process.
    #[error("服务宿主已经在运行")]
    AlreadyStarted,
    /// Talking to the service control manager failed.
    #[error("服务控制管理器出错：{0}")]
    Service(#[from] windows_service::Error),
    /// Building the runtime or similar failed.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// The application returned an error.
    #[error("服务运行出错：{0}")]
    App(AppError),
    /// Invalid install parameters.
    #[error("安装参数无效：{0}")]
    InvalidInstall(String),
}

struct Pending {
    name: OsString,
    stop_wait_hint: Duration,
    app: AppMain,
}

static PENDING: Mutex<Option<Pending>> = Mutex::new(None);
static SERVICE_RESULT: Mutex<Option<Result<(), String>>> = Mutex::new(None);

windows_service::define_windows_service!(ffi_service_main, service_main);

/// Runs `app` as a Windows service (`RunMode::Service`, blocks until the service stops) or in
/// the foreground (`RunMode::Console`). Call once from `main`. First restricts the DLL search
/// order (see [`restrict_dll_search`]); fails if that is impossible.
pub fn run<F, Fut>(service_name: &str, mode: RunMode, app: F) -> Result<(), HostError>
where
    F: FnOnce(HostContext) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), AppError>> + Send + 'static,
{
    restrict_dll_search()?;
    let app: AppMain = Box::new(move |ctx| Box::pin(app(ctx)));
    match mode {
        RunMode::Console => run_console(app),
        RunMode::Service => {
            {
                let mut pending = PENDING.lock().unwrap_or_else(|p| p.into_inner());
                if pending.is_some() {
                    return Err(HostError::AlreadyStarted);
                }
                *pending = Some(Pending {
                    name: OsString::from(service_name),
                    // Only what is left after the application returned (it reports its own hint
                    // while it stops): the runtime's wait and a margin.
                    stop_wait_hint: RUNTIME_SHUTDOWN_WAIT + Duration::from_secs(1),
                    app,
                });
            }
            windows_service::service_dispatcher::start(service_name, ffi_service_main)?;
            let result = SERVICE_RESULT
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take();
            match result {
                Some(Err(msg)) => Err(HostError::App(msg.into())),
                _ => Ok(()),
            }
        }
    }
}

/// Limits the process's default DLL search to System32 (`SetDefaultDllDirectories` with
/// `LOAD_LIBRARY_SEARCH_SYSTEM32`): from then on, every `LoadLibrary` without explicit search
/// flags — in this process's own code or in any library it uses — ignores the program's
/// directory, the current directory and `PATH`. [`run`] calls it first, before any runtime or
/// thread is created. Statically imported DLLs are resolved by the loader before `main` and are
/// not affected; see the service crate's build script for those (`/DEPENDENTLOADFLAG`).
/// Process-wide and irreversible; safe to call more than once.
pub fn restrict_dll_search() -> Result<(), HostError> {
    use windows_sys::Win32::System::LibraryLoader::{
        LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
    };
    // SAFETY: plain call with a documented flag; it only changes this process's search order.
    crate::win::check_bool(unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) })?;
    Ok(())
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("qz-svc")
        .build()
}

/// Runs the application on its own task so that a panic inside it becomes an error result
/// (and an orderly "stopped" report) instead of unwinding through the service dispatcher.
async fn run_app(app: AppMain, ctx: HostContext) -> Result<(), AppError> {
    match tokio::spawn(app(ctx)).await {
        Ok(result) => result,
        Err(join) => Err(format!("服务主任务异常结束：{join}").into()),
    }
}

fn run_console(app: AppMain) -> Result<(), HostError> {
    let rt = runtime()?;
    let (tx, rx) = mpsc::channel(EVENT_CAPACITY);
    let shutdown = CancellationToken::new();
    let ctx = HostContext {
        mode: RunMode::Console,
        events: rx,
        shutdown: shutdown.clone(),
        status: std::sync::Arc::new(StatusReporter::console()),
    };
    let result = rt.block_on(async move {
        let watcher = {
            let tx = tx.clone();
            let shutdown = shutdown.clone();
            tokio::spawn(async move {
                let ctrl_c = tokio::signal::windows::ctrl_c();
                let ctrl_close = tokio::signal::windows::ctrl_close();
                let (Ok(mut ctrl_c), Ok(mut ctrl_close)) = (ctrl_c, ctrl_close) else {
                    tracing::warn!("cannot install console control handlers");
                    return;
                };
                let event = tokio::select! {
                    _ = ctrl_c.recv() => HostEvent::Stop,
                    _ = ctrl_close.recv() => HostEvent::Shutdown,
                };
                shutdown.cancel();
                let _ = tx.try_send(event);
            })
        };
        let result = run_app(app, ctx).await;
        watcher.abort();
        result
    });
    rt.shutdown_timeout(Duration::from_secs(5));
    result.map_err(HostError::App)
}

fn service_main(_arguments: Vec<OsString>) {
    let pending = PENDING.lock().unwrap_or_else(|p| p.into_inner()).take();
    let Some(pending) = pending else {
        return;
    };
    let outcome = run_service(pending);
    *SERVICE_RESULT.lock().unwrap_or_else(|p| p.into_inner()) = Some(outcome);
}

fn run_service(pending: Pending) -> Result<(), String> {
    let (tx, rx) = mpsc::channel(EVENT_CAPACITY);
    let shutdown = CancellationToken::new();
    let handler_shutdown = shutdown.clone();
    let handler = move |control: ServiceControl| -> ServiceControlHandlerResult {
        let (event, answer) = translate(&control);
        if let Some(event) = event {
            if event.is_terminal() {
                handler_shutdown.cancel();
            }
            if tx.try_send(event).is_err() {
                tracing::warn!(?event, "host event channel full; event dropped");
            }
        }
        answer
    };
    let handle =
        service_control_handler::register(&pending.name, handler).map_err(|e| e.to_string())?;
    let reporter = std::sync::Arc::new(StatusReporter {
        handle: Some(handle),
        checkpoint: AtomicU32::new(0),
    });
    reporter.set(
        ServiceState::StartPending,
        Duration::from_secs(10),
        ServiceExitCode::NO_ERROR,
    );

    let rt = match runtime() {
        Ok(rt) => rt,
        Err(e) => {
            reporter.set(
                ServiceState::Stopped,
                Duration::ZERO,
                ServiceExitCode::ServiceSpecific(1),
            );
            return Err(e.to_string());
        }
    };
    reporter.set(
        ServiceState::Running,
        Duration::ZERO,
        ServiceExitCode::NO_ERROR,
    );
    let ctx = HostContext {
        mode: RunMode::Service,
        events: rx,
        shutdown,
        status: reporter.clone(),
    };
    let result = rt.block_on(run_app(pending.app, ctx));
    reporter.stopping(pending.stop_wait_hint);
    rt.shutdown_timeout(RUNTIME_SHUTDOWN_WAIT);
    let exit = match exit_code_of(&result) {
        0 => ServiceExitCode::NO_ERROR,
        code => ServiceExitCode::ServiceSpecific(code),
    };
    reporter.set(ServiceState::Stopped, Duration::ZERO, exit);
    result.map_err(|e| e.to_string())
}

/// Parameters for installing the service.
#[derive(Clone, Debug)]
pub struct InstallSpec {
    /// Service name.
    pub name: String,
    /// Display name (user facing).
    pub display_name: String,
    /// Description (user facing).
    pub description: String,
    /// Absolute path of the service executable (should live in an administrator-only directory).
    pub executable: PathBuf,
    /// Extra arguments passed to the executable when the SCM starts it.
    pub arguments: Vec<OsString>,
}

impl InstallSpec {
    /// Defaults for the given executable.
    pub fn new(executable: PathBuf) -> Self {
        Self {
            name: DEFAULT_SERVICE_NAME.into(),
            display_name: "轻舟后台服务".into(),
            description: "轻舟的后台服务：生成并校验网络配置、管理网络核心。".into(),
            executable,
            arguments: Vec::new(),
        }
    }
}

/// How long the service waits, once its application returned, for the runtime's remaining work (a
/// blocking system call that hangs, say) before it reports "stopped" anyway. Part of the shutdown budget:
/// the application's own stop on shutdown plus this stays below [`PRESHUTDOWN_TIMEOUT`].
pub const RUNTIME_SHUTDOWN_WAIT: Duration = Duration::from_secs(2);

/// The pre-shutdown time the installation gives the service (the setup script writes the same value as
/// `PreshutdownTimeout`); the service's own stop on shutdown stays below it.
pub const PRESHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);

/// Everything `install` will apply, computed without touching the system.
#[derive(Clone, Debug)]
pub struct InstallPlan {
    /// Base service record (LocalSystem, own process, automatic start).
    pub info: ServiceInfo,
    /// Description.
    pub description: OsString,
    /// Start a little after boot instead of during it.
    pub delayed_auto_start: bool,
    /// Restart policy.
    pub failure_actions: ServiceFailureActions,
    /// Apply the restart policy also when the service stops with an error exit code.
    pub failure_actions_on_non_crash_failures: bool,
    /// Service SID type.
    pub sid_type: ServiceSidType,
    /// How long the SCM waits for pre-shutdown handling.
    pub preshutdown_timeout: Duration,
}

/// Computes the install plan. Pure (no system calls).
///
/// * account: LocalSystem (`account_name: None`) — creating TUN adapters and routes needs it;
/// * start: automatic, not delayed — the unelevated UI cannot start the service itself, and a
///   delayed start would leave users without it for about two minutes after logon;
/// * recovery: restart after 5 s, 10 s, then 30 s; failure count resets after one day; also on
///   non-crash failures (error exit code);
/// * SID type: unrestricted — the service gets its own `NT SERVICE\<name>` SID usable in ACLs.
///   "Restricted" would make the token write-restricted, which breaks network configuration
///   done by the core, so it is not used.
pub fn install_plan(spec: &InstallSpec) -> Result<InstallPlan, HostError> {
    validate_executable(&spec.executable)?;
    if spec.name.is_empty() || spec.name.len() > 256 || spec.name.contains(['/', '\\']) {
        return Err(HostError::InvalidInstall("服务名无效".into()));
    }
    let restart = |secs| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: clamp(Duration::from_secs(secs)),
    };
    Ok(InstallPlan {
        info: ServiceInfo {
            name: OsString::from(&spec.name),
            display_name: OsString::from(&spec.display_name),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: spec.executable.clone(),
            launch_arguments: spec.arguments.clone(),
            dependencies: Vec::new(),
            account_name: None,
            account_password: None,
        },
        description: OsString::from(&spec.description),
        delayed_auto_start: false,
        failure_actions: ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart(5), restart(10), restart(30)]),
        },
        failure_actions_on_non_crash_failures: true,
        sid_type: ServiceSidType::Unrestricted,
        preshutdown_timeout: PRESHUTDOWN_TIMEOUT,
    })
}

fn validate_executable(path: &Path) -> Result<(), HostError> {
    let text = path.as_os_str().to_string_lossy();
    if !path.is_absolute() {
        return Err(HostError::InvalidInstall("程序路径必须是绝对路径".into()));
    }
    if text.starts_with(r"\\") {
        return Err(HostError::InvalidInstall("程序不能放在网络路径上".into()));
    }
    if text.contains('"') {
        return Err(HostError::InvalidInstall("程序路径不能包含引号".into()));
    }
    Ok(())
}

/// Applies an install plan. **Changes the system** (requires administrator rights); never
/// called by this crate's tests.
pub fn install(plan: &InstallPlan) -> Result<(), HostError> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let service = manager.create_service(
        &plan.info,
        ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS,
    )?;
    service.set_description(&plan.description)?;
    service.set_delayed_auto_start(plan.delayed_auto_start)?;
    service.update_failure_actions(plan.failure_actions.clone())?;
    service
        .set_failure_actions_on_non_crash_failures(plan.failure_actions_on_non_crash_failures)?;
    service.set_config_service_sid_info(plan.sid_type)?;
    service.set_preshutdown_timeout(plan.preshutdown_timeout)?;
    Ok(())
}

/// Marks the service for deletion. **Changes the system**; the caller must stop it first.
/// Never called by this crate's tests.
pub fn uninstall(name: &str) -> Result<(), HostError> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(name, ServiceAccess::DELETE)?;
    service.delete()?;
    Ok(())
}

/// PID of the running service (read-only query), for [`crate::pipe::ServerPolicy`]'s
/// `expected_process_id`. `None` when the service is installed but not running.
pub fn service_process_id(name: &str) -> Result<Option<u32>, HostError> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = manager.open_service(name, ServiceAccess::QUERY_STATUS)?;
    Ok(service.query_status()?.process_id)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use windows_service::service::{SessionChangeParam, SessionNotification};

    #[test]
    fn exit_codes_follow_the_applications_reason() {
        assert_eq!(exit_code_of(&Ok(())), 0);
        let plain: AppError = "失败".into();
        assert_eq!(exit_code_of(&Err(plain)), 1);
        let named: AppError = Box::new(ExitWith {
            code: 102,
            message: "核心文件不对".into(),
        });
        assert_eq!(exit_code_of(&Err(named)), 102);
        let zero: AppError = Box::new(ExitWith {
            code: 0,
            message: "x".into(),
        });
        assert_eq!(exit_code_of(&Err(zero)), 1);
    }

    #[test]
    fn console_mode_runs_app_and_contains_panics() {
        assert!(
            run("unused", RunMode::Console, |ctx| async move {
                assert_eq!(ctx.mode, RunMode::Console);
                assert!(!ctx.shutdown.is_cancelled());
                ctx.status.stopping(Duration::from_secs(1)); // no-op outside the SCM
                Ok(())
            })
            .is_ok()
        );
        assert!(matches!(
            run("unused", RunMode::Console, |_| async { Err("boom".into()) }),
            Err(HostError::App(_))
        ));
        assert!(matches!(
            run("unused", RunMode::Console, |_| async { panic!("app bug") }),
            Err(HostError::App(_))
        ));
    }

    #[test]
    fn dll_search_restriction_is_idempotent() {
        restrict_dll_search().unwrap();
        restrict_dll_search().unwrap();
    }

    #[test]
    fn mode_from_args() {
        assert_eq!(RunMode::from_args(["svc.exe"]), RunMode::Service);
        assert_eq!(
            RunMode::from_args(["svc.exe", "--console"]),
            RunMode::Console
        );
    }

    #[test]
    fn control_translation() {
        use ServiceControlHandlerResult as R;
        let cases: Vec<(ServiceControl, Option<HostEvent>, R)> = vec![
            (ServiceControl::Stop, Some(HostEvent::Stop), R::NoError),
            (
                ServiceControl::Shutdown,
                Some(HostEvent::Shutdown),
                R::NoError,
            ),
            (
                ServiceControl::Preshutdown,
                Some(HostEvent::PreShutdown),
                R::NoError,
            ),
            (ServiceControl::Interrogate, None, R::NoError),
            (ServiceControl::Pause, None, R::NotImplemented),
            (
                ServiceControl::PowerEvent(PowerEventParam::Suspend),
                Some(HostEvent::Power(PowerEventKind::Suspend)),
                R::NoError,
            ),
            (
                ServiceControl::PowerEvent(PowerEventParam::ResumeAutomatic),
                Some(HostEvent::Power(PowerEventKind::Resume)),
                R::NoError,
            ),
            (
                ServiceControl::SessionChange(SessionChangeParam {
                    reason: SessionChangeReason::SessionLogon,
                    notification: SessionNotification {
                        size: 8,
                        session_id: 3,
                    },
                }),
                Some(HostEvent::SessionChange {
                    kind: SessionChangeKind::Logon,
                    session_id: 3,
                }),
                R::NoError,
            ),
        ];
        for (control, event, answer) in cases {
            let (e, a) = translate(&control);
            assert_eq!(e, event, "{control:?}");
            assert_eq!(a.to_raw(), answer.to_raw(), "{control:?}");
        }
        assert!(HostEvent::PreShutdown.is_terminal());
        assert!(!HostEvent::Power(PowerEventKind::Resume).is_terminal());
    }

    #[test]
    fn status_reports_controls_only_when_running_and_clamps_hint() {
        let running = status(
            ServiceState::Running,
            0,
            Duration::ZERO,
            ServiceExitCode::NO_ERROR,
        );
        assert_eq!(running.controls_accepted, accepted_controls());
        assert!(
            running
                .controls_accepted
                .contains(ServiceControlAccept::PRESHUTDOWN)
        );
        assert!(
            running
                .controls_accepted
                .contains(ServiceControlAccept::SESSION_CHANGE)
        );
        assert!(
            running
                .controls_accepted
                .contains(ServiceControlAccept::POWER_EVENT)
        );
        let stopping = status(
            ServiceState::StopPending,
            3,
            Duration::from_secs(u64::MAX / 4),
            ServiceExitCode::NO_ERROR,
        );
        assert!(stopping.controls_accepted.is_empty());
        assert_eq!(stopping.wait_hint, MAX_SCM_DURATION);
    }

    #[test]
    fn install_plan_is_built_without_touching_the_system() {
        let spec = InstallSpec::new(PathBuf::from(r"C:\Program Files\Qingzhou\qz-service.exe"));
        let plan = install_plan(&spec).unwrap();
        assert_eq!(plan.info.name, OsString::from(DEFAULT_SERVICE_NAME));
        assert_eq!(plan.info.start_type, ServiceStartType::AutoStart);
        assert!(plan.info.account_name.is_none(), "LocalSystem");
        assert!(
            !plan.delayed_auto_start,
            "starts with the system, not delayed"
        );
        assert_eq!(plan.sid_type, ServiceSidType::Unrestricted);
        let actions = plan.failure_actions.actions.as_ref().unwrap();
        assert_eq!(actions.len(), 3);
        assert!(
            actions
                .iter()
                .all(|a| a.action_type == ServiceActionType::Restart)
        );
        assert!(plan.failure_actions_on_non_crash_failures);

        for bad in [
            r"relative\svc.exe",
            r"\\server\share\svc.exe",
            "C:\\a\"b\\svc.exe",
        ] {
            assert!(
                install_plan(&InstallSpec::new(PathBuf::from(bad))).is_err(),
                "{bad}"
            );
        }
    }
}
