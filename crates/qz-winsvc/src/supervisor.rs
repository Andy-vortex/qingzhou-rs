//! Supervision of one core (sing-box) process.
//!
//! [`CoreSupervisor::start`] verifies the executable's SHA-256 while holding it locked against
//! writers, creates the process suspended inside a kill-on-close job object with exactly its three
//! stdio pipe ends inherited, checks that the created process maps the verified file, resumes it,
//! writes the configuration to its stdin, closes stdin and wipes the configuration bytes.
//! [`CoreProcess`] then exposes readiness, a bounded log stream, exit classification and a
//! bounded graceful stop.
//!
//! Nothing in here kills processes by name; foreign cores are only *reported* (see
//! [`crate::foreign`]).

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::os::windows::io::OwnedHandle;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::integrity::{IntegrityError, Sha256Digest, VerifiedImage};
use crate::logs::{self, LogEvent, LogStream, Shared, Tail};
use crate::process::{self, ConsoleMode, Job, SpawnError};

/// Exit code used when the supervisor has to terminate the core forcibly.
pub const FORCED_EXIT_CODE: u32 = 0xC0DE_0001;

/// What to run.
#[derive(Clone, Debug)]
pub struct CoreCommand {
    /// Absolute path of the core executable.
    pub program: PathBuf,
    /// Expected SHA-256 of the executable.
    pub expected_sha256: Sha256Digest,
    /// Working directory of the core.
    pub working_dir: PathBuf,
    /// Arguments after the program name, e.g. `["run", "-c", "stdin"]`.
    pub args: Vec<OsString>,
}

/// Tunables of one supervised run.
#[derive(Clone, Debug)]
pub struct SupervisorOptions {
    /// Capacity of the log channel (lines). Excess lines are dropped and counted.
    pub log_capacity: usize,
    /// Maximum bytes kept of one output line.
    pub max_line_len: usize,
    /// Lines kept for start-failure diagnostics.
    pub tail_lines: usize,
    /// Substring that marks the core as ready (e.g. `sing-box started`); `None` = no readiness.
    pub ready_marker: Option<String>,
    /// An exit that was not requested and happens within this window after start (or before the
    /// ready marker was seen) is classified as a start failure.
    pub early_exit_window: Duration,
    /// Upper bound for writing the configuration to stdin.
    pub stdin_timeout: Duration,
    /// How long to wait for the output readers to drain after exit. The wait is bounded so that
    /// [`CoreProcess::wait`] and [`CoreProcess::stop`] always return; if it runs out (for example
    /// on a heavily loaded machine, or because a descendant still holds the pipe), the
    /// [`CoreExit`] is built anyway and its `tail` and `dropped_lines` may be incomplete. The
    /// readers keep draining in the background and lines that arrive later still reach the log
    /// stream.
    pub drain_timeout: Duration,
}

impl Default for SupervisorOptions {
    fn default() -> Self {
        Self {
            log_capacity: 1024,
            max_line_len: 8 * 1024,
            tail_lines: 40,
            ready_marker: None,
            early_exit_window: Duration::from_secs(3),
            stdin_timeout: Duration::from_secs(10),
            drain_timeout: Duration::from_secs(1),
        }
    }
}

/// Bounds of [`CoreProcess::stop`].
#[derive(Clone, Copy, Debug)]
pub struct StopOptions {
    /// Wait this long after Ctrl+Break before terminating.
    pub graceful_timeout: Duration,
    /// Wait this long after termination before giving up.
    pub kill_timeout: Duration,
}

impl Default for StopOptions {
    fn default() -> Self {
        Self {
            graceful_timeout: Duration::from_secs(8),
            kill_timeout: Duration::from_secs(3),
        }
    }
}

/// How the core ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitKind {
    /// We asked it to stop. `graceful` is false when it had to be terminated.
    Requested {
        /// It exited on its own after Ctrl+Break.
        graceful: bool,
    },
    /// It exited by itself after a successful start.
    Exited,
    /// It exited by itself right after start (or before becoming ready): a start failure.
    StartFailed,
}

/// Final state of a core process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreExit {
    /// Classification.
    pub kind: ExitKind,
    /// Process exit code.
    pub code: u32,
    /// Time between start and exit.
    pub runtime: Duration,
    /// Last lines of output (always filled; most useful for [`ExitKind::StartFailed`]).
    /// May miss the very last lines if the output did not finish draining within
    /// [`SupervisorOptions::drain_timeout`].
    pub tail: Vec<String>,
    /// Output lines dropped because the log consumer did not keep up, counted up to the moment
    /// this value was built (same caveat as `tail`).
    pub dropped_lines: u64,
}

/// Supervisor errors.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// Invalid command (relative path, NUL in arguments…).
    #[error("网络核心启动参数无效：{0}")]
    InvalidCommand(String),
    /// Executable verification failed.
    #[error(transparent)]
    Integrity(#[from] IntegrityError),
    /// Creating the process or its plumbing failed.
    #[error("无法启动连接：{0}")]
    Spawn(io::Error),
    /// The configuration could not be delivered on stdin.
    #[error("无法把配置交给网络核心：{0}")]
    Stdin(io::Error),
    /// Writing the configuration did not finish in time.
    #[error("向网络核心写入配置超时")]
    StdinTimeout,
    /// The operation was cancelled by the caller.
    #[error("操作已取消")]
    Cancelled,
    /// The core exited (e.g. while waiting for readiness).
    #[error("连接已中断（退出码 {}）", .0.code)]
    Exited(CoreExit),
    /// The ready marker did not appear in time.
    #[error("连接没有在规定时间内建立")]
    ReadyTimeout,
    /// [`CoreSupervisor::run_to_completion`] did not finish within its overall time limit
    /// (whichever phase it was in: verification, start, or the run itself). The process has been
    /// terminated.
    #[error("网络核心在规定时间内没有运行完毕")]
    Timeout,
    /// The core did not exit even after termination.
    #[error("网络核心在终止后仍未退出")]
    StopTimeout,
    /// Internal plumbing failed (thread creation, runtime).
    #[error("内部错误：{0}")]
    Internal(String),
}

/// Starts core processes.
#[derive(Clone, Debug, Default)]
pub struct CoreSupervisor {
    options: SupervisorOptions,
}

/// Raw exit observation from the waiter thread.
#[derive(Clone, Copy, Debug)]
struct RawExit {
    code: u32,
    at: Instant,
}

impl CoreSupervisor {
    /// A supervisor with the given options.
    pub fn new(options: SupervisorOptions) -> Self {
        Self { options }
    }

    /// The options in use.
    pub fn options(&self) -> &SupervisorOptions {
        &self.options
    }

    /// Verifies and starts the core, writes `config` to its stdin and closes it. `config` is
    /// wiped as soon as it has been written (or the attempt failed).
    ///
    /// Cancellation (via `cancel` or by dropping the future) never leaves a process behind: the
    /// job object is closed, which kills the child.
    pub async fn start(
        &self,
        command: &CoreCommand,
        config: Zeroizing<Vec<u8>>,
        cancel: &CancellationToken,
    ) -> Result<CoreProcess, CoreError> {
        validate(command)?;
        if cancel.is_cancelled() {
            return Err(CoreError::Cancelled);
        }
        let options = self.options.clone();
        let cmd = command.clone();
        let spawn_task = tokio::task::spawn_blocking(move || -> Result<_, CoreError> {
            let job = Job::new_kill_on_close().map_err(CoreError::Spawn)?;
            let image = VerifiedImage::open(&cmd.program, &cmd.expected_sha256)?;
            let spawned =
                process::spawn(&image, &cmd.args, &cmd.working_dir, &job).map_err(|e| match e {
                    SpawnError::Integrity(i) => CoreError::Integrity(i),
                    SpawnError::Io(io) => CoreError::Spawn(io),
                })?;
            // The image handle is released only now, after the child maps the verified file.
            drop(image);
            Ok((job, spawned))
        });
        let (job, spawned) = tokio::select! {
            r = spawn_task => r.map_err(|e| CoreError::Internal(e.to_string()))??,
            _ = cancel.cancelled() => return Err(CoreError::Cancelled),
        };
        let process::Spawned {
            process,
            pid,
            stdin,
            stdout,
            stderr,
            console,
        } = spawned;
        let core = CoreProcess::launch(job, process, pid, console, stdout, stderr, &options)?;

        // Write the configuration on a dedicated blocking thread: a synchronous WriteFile does
        // not copy the secret into intermediate buffers, and if the child never reads, the write
        // is ended by terminating the job (which breaks the pipe).
        let (done_tx, done_rx) = oneshot::channel();
        std::thread::Builder::new()
            .name("qz-core-stdin".into())
            .spawn(move || {
                let result = write_config(stdin, config);
                let _ = done_tx.send(result);
            })
            .map_err(|e| CoreError::Internal(e.to_string()))?;

        let outcome = tokio::select! {
            r = done_rx => match r {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(CoreError::Stdin(e)),
                Err(_) => Err(CoreError::Internal("stdin writer vanished".into())),
            },
            _ = tokio::time::sleep(options.stdin_timeout) => Err(CoreError::StdinTimeout),
            _ = cancel.cancelled() => Err(CoreError::Cancelled),
        };
        match outcome {
            Ok(()) => Ok(core),
            Err(err) => {
                // If the core already died, report that (with its output) instead of the pipe error.
                let err = match err {
                    CoreError::Stdin(_) => {
                        match tokio::time::timeout(Duration::from_millis(500), core.wait()).await {
                            Ok(exit) => CoreError::Exited(exit),
                            Err(_) => err,
                        }
                    }
                    other => other,
                };
                core.kill_now();
                Err(err)
            }
        }
    }

    /// Runs the core to completion (for `version` and `check -c stdin`), returning its exit code
    /// and output. Output is bounded by the supervisor's log limits.
    pub async fn run_to_completion(
        &self,
        command: &CoreCommand,
        stdin: Zeroizing<Vec<u8>>,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<RunOutput, CoreError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut core = tokio::time::timeout_at(deadline, self.start(command, stdin, cancel))
            .await
            .map_err(|_| CoreError::Timeout)??;
        let mut logs = core.take_logs();
        let mut output = RunOutput::default();
        let collect = async {
            if let Some(rx) = logs.as_mut() {
                while let Some(event) = rx.recv().await {
                    output.push(event, self.options.log_capacity);
                }
            }
            core.wait().await
        };
        let exit = tokio::select! {
            exit = collect => exit,
            _ = tokio::time::sleep_until(deadline) => {
                core.kill_now();
                return Err(CoreError::Timeout);
            }
            _ = cancel.cancelled() => {
                core.kill_now();
                return Err(CoreError::Cancelled);
            }
        };
        output.exit_code = exit.code;
        Ok(output)
    }
}

/// Output of [`CoreSupervisor::run_to_completion`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunOutput {
    /// Exit code.
    pub exit_code: u32,
    /// Standard output lines.
    pub stdout: Vec<String>,
    /// Standard error lines.
    pub stderr: Vec<String>,
    /// Some output was dropped or cut.
    pub truncated: bool,
}

impl RunOutput {
    fn push(&mut self, event: LogEvent, max_lines: usize) {
        match event {
            LogEvent::Dropped { .. } => self.truncated = true,
            LogEvent::Line(line) => {
                self.truncated |= line.truncated;
                let target = match line.stream {
                    LogStream::Stdout => &mut self.stdout,
                    LogStream::Stderr => &mut self.stderr,
                };
                if target.len() < max_lines {
                    target.push(line.text);
                } else {
                    self.truncated = true;
                }
            }
        }
    }
}

fn validate(command: &CoreCommand) -> Result<(), CoreError> {
    if !command.program.is_absolute() {
        return Err(CoreError::InvalidCommand("程序路径必须是绝对路径".into()));
    }
    if !command.working_dir.is_absolute() {
        return Err(CoreError::InvalidCommand("工作目录必须是绝对路径".into()));
    }
    process::command_line(&command.program, &command.args)
        .map(|_| ())
        .map_err(|e| CoreError::InvalidCommand(e.to_string()))
}

fn write_config(mut stdin: File, config: Zeroizing<Vec<u8>>) -> io::Result<()> {
    let result = stdin.write_all(&config).and_then(|_| stdin.flush());
    drop(stdin); // close: the core reads stdin to EOF
    drop(config); // zeroized here
    result
}

/// A running (or exited) core process.
///
/// Dropping it kills the core (the job object is closed and also terminated explicitly).
pub struct CoreProcess {
    pid: u32,
    console: ConsoleMode,
    job: Arc<Job>,
    started_at: Instant,
    exit_rx: watch::Receiver<Option<RawExit>>,
    ready_rx: watch::Receiver<bool>,
    readers_done: watch::Receiver<u8>,
    logs: Option<mpsc::Receiver<LogEvent>>,
    tail: Arc<Mutex<Tail>>,
    dropped_total: Arc<AtomicU64>,
    stop_requested: AtomicBool,
    forced: AtomicBool,
    has_ready_marker: bool,
    early_exit_window: Duration,
    drain_timeout: Duration,
}

impl std::fmt::Debug for CoreProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreProcess")
            .field("pid", &self.pid)
            .field("console", &self.console)
            .finish_non_exhaustive()
    }
}

impl CoreProcess {
    fn launch(
        job: Job,
        process: OwnedHandle,
        pid: u32,
        console: ConsoleMode,
        stdout: File,
        stderr: File,
        options: &SupervisorOptions,
    ) -> Result<CoreProcess, CoreError> {
        let job = Arc::new(job);
        let started_at = Instant::now();
        let (log_tx, log_rx) = mpsc::channel(options.log_capacity.max(1));
        let (ready_tx, ready_rx) = watch::channel(false);
        let (exit_tx, exit_rx) = watch::channel(None);
        let (done_tx, done_rx) = watch::channel(0u8);
        let tail = Arc::new(Mutex::new(Tail::new(options.tail_lines)));
        let dropped_total = Arc::new(AtomicU64::new(0));
        let shared = Arc::new(Shared {
            tx: log_tx,
            tail: tail.clone(),
            ready_marker: options.ready_marker.clone(),
            ready: ready_tx,
            dropped: Mutex::new(0),
            dropped_total: dropped_total.clone(),
            max_line_len: options.max_line_len.max(1),
        });
        let done_tx = Arc::new(done_tx);

        let kill_on_error = |job: &Job, e: io::Error| {
            let _ = job.terminate(FORCED_EXIT_CODE);
            CoreError::Internal(e.to_string())
        };

        for (file, stream, name) in [
            (stdout, LogStream::Stdout, "qz-core-stdout"),
            (stderr, LogStream::Stderr, "qz-core-stderr"),
        ] {
            let shared = shared.clone();
            let done = done_tx.clone();
            std::thread::Builder::new()
                .name(name.into())
                .spawn(move || {
                    logs::pump(file, stream, &shared);
                    done.send_modify(|n| *n += 1);
                })
                .map_err(|e| kill_on_error(&job, e))?;
        }

        std::thread::Builder::new()
            .name("qz-core-wait".into())
            .spawn(move || {
                let code = process::wait_exit(&process).unwrap_or(FORCED_EXIT_CODE);
                exit_tx.send_replace(Some(RawExit {
                    code,
                    at: Instant::now(),
                }));
            })
            .map_err(|e| kill_on_error(&job, e))?;

        Ok(CoreProcess {
            pid,
            console,
            job,
            started_at,
            exit_rx,
            ready_rx,
            readers_done: done_rx,
            logs: Some(log_rx),
            tail,
            dropped_total,
            stop_requested: AtomicBool::new(false),
            forced: AtomicBool::new(false),
            has_ready_marker: options.ready_marker.is_some(),
            early_exit_window: options.early_exit_window,
            drain_timeout: options.drain_timeout,
        })
    }

    /// Process ID of the core.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// How the core is attached to consoles (decides the graceful-stop path).
    pub fn console_mode(&self) -> ConsoleMode {
        self.console
    }

    /// Takes the log stream (once).
    pub fn take_logs(&mut self) -> Option<mpsc::Receiver<LogEvent>> {
        self.logs.take()
    }

    /// The ready marker has been seen.
    pub fn is_ready(&self) -> bool {
        *self.ready_rx.borrow()
    }

    /// The core has exited.
    pub fn has_exited(&self) -> bool {
        self.exit_rx.borrow().is_some()
    }

    /// Waits until the ready marker appears. Fails if the core exits first or `timeout` passes.
    pub async fn wait_ready(&self, timeout: Duration) -> Result<(), CoreError> {
        let mut ready = self.ready_rx.clone();
        let mut exit = self.exit_rx.clone();
        let wait = async {
            // The ready sender goes away when both output readers reach EOF; after that only the
            // exit can still change anything.
            let mut ready_open = true;
            loop {
                if *ready.borrow_and_update() {
                    return Ok(());
                }
                if exit.borrow_and_update().is_some() {
                    return Err(CoreError::Exited(self.wait().await));
                }
                tokio::select! {
                    r = ready.changed(), if ready_open => {
                        if r.is_err() {
                            ready_open = false;
                        }
                    }
                    r = exit.changed() => {
                        if r.is_err() && exit.borrow().is_none() {
                            return Err(CoreError::Internal("exit watcher vanished".into()));
                        }
                    }
                }
            }
        };
        tokio::time::timeout(timeout, wait)
            .await
            .unwrap_or(Err(CoreError::ReadyTimeout))
    }

    /// Waits for the core to exit and classifies the exit, then waits at most
    /// [`SupervisorOptions::drain_timeout`] for the remaining output (see there). Cancel-safe.
    pub async fn wait(&self) -> CoreExit {
        let mut exit = self.exit_rx.clone();
        let raw = loop {
            if let Some(raw) = *exit.borrow_and_update() {
                break raw;
            }
            if exit.changed().await.is_err() {
                // The waiter thread is gone without reporting; treat as forced exit now.
                break RawExit {
                    code: FORCED_EXIT_CODE,
                    at: Instant::now(),
                };
            }
        };
        // Let the readers deliver the last lines, bounded.
        let mut done = self.readers_done.clone();
        let _ = tokio::time::timeout(self.drain_timeout, done.wait_for(|n| *n >= 2)).await;
        self.classify(raw)
    }

    /// The exit, if the core has exited (without waiting for output to drain).
    pub fn try_exit(&self) -> Option<CoreExit> {
        let raw = (*self.exit_rx.borrow())?;
        Some(self.classify(raw))
    }

    fn classify(&self, raw: RawExit) -> CoreExit {
        let runtime = raw.at.saturating_duration_since(self.started_at);
        let kind = if self.stop_requested.load(Ordering::SeqCst) {
            ExitKind::Requested {
                graceful: !self.forced.load(Ordering::SeqCst),
            }
        } else if runtime < self.early_exit_window || (self.has_ready_marker && !self.is_ready()) {
            ExitKind::StartFailed
        } else {
            ExitKind::Exited
        };
        let tail = self.tail.lock().map(|t| t.snapshot()).unwrap_or_default();
        CoreExit {
            kind,
            code: raw.code,
            runtime,
            tail,
            dropped_lines: self.dropped_total.load(Ordering::Relaxed),
        }
    }

    /// Stops the core: Ctrl+Break, wait up to `graceful_timeout`, then terminate the job and wait
    /// up to `kill_timeout`. Total time is bounded by the sum of both (plus the output drain).
    pub async fn stop(&self, options: StopOptions) -> Result<CoreExit, CoreError> {
        self.stop_requested.store(true, Ordering::SeqCst);
        if self.has_exited() {
            return Ok(self.wait().await);
        }
        let signalled = process::send_ctrl_break(self.pid, self.console).is_ok();
        if signalled
            && let Ok(exit) = tokio::time::timeout(options.graceful_timeout, self.wait()).await
        {
            return Ok(exit);
        }
        self.forced.store(true, Ordering::SeqCst);
        let _ = self.job.terminate(FORCED_EXIT_CODE);
        tokio::time::timeout(options.kill_timeout, self.wait())
            .await
            .map_err(|_| CoreError::StopTimeout)
    }

    /// Terminates the core immediately (no graceful attempt). Idempotent.
    pub fn kill_now(&self) {
        if !self.has_exited() {
            self.stop_requested.store(true, Ordering::SeqCst);
            self.forced.store(true, Ordering::SeqCst);
            let _ = self.job.terminate(FORCED_EXIT_CODE);
        }
    }
}

impl Drop for CoreProcess {
    fn drop(&mut self) {
        // Closing the job would kill it anyway (KILL_ON_JOB_CLOSE); terminating explicitly
        // also covers the case where some other handle to the job still exists.
        self.kill_now();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn relative_paths_are_rejected() {
        let cmd = CoreCommand {
            program: PathBuf::from("core.exe"),
            expected_sha256: Sha256Digest([0; 32]),
            working_dir: std::env::temp_dir(),
            args: vec![],
        };
        assert!(matches!(validate(&cmd), Err(CoreError::InvalidCommand(_))));
        let cmd = CoreCommand {
            program: std::env::temp_dir().join("core.exe"),
            working_dir: PathBuf::from("rel"),
            ..cmd
        };
        assert!(matches!(validate(&cmd), Err(CoreError::InvalidCommand(_))));
    }

    #[test]
    fn run_output_is_bounded() {
        let mut out = RunOutput::default();
        for i in 0..5 {
            out.push(
                LogEvent::Line(logs::LogLine {
                    stream: LogStream::Stdout,
                    text: i.to_string(),
                    truncated: false,
                }),
                3,
            );
        }
        assert_eq!(out.stdout.len(), 3);
        assert!(out.truncated);
    }
}
