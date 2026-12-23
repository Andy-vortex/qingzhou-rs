//! Receives sing-box console lines. The producer side only enqueues, so a slow disk can never back-pressure the core's
//! output pipe. Lines are sanitized, cut to a maximum length, parsed into activity rows for the UI, kept as a short raw
//! tail (used to explain a failure), and, unless diagnostic mode is on, only warnings, errors and lifecycle lines reach
//! the disk, so the file is not a browsing history.
//!
//! The file gets each line sanitized with [`Scope::All`]; the UI's copy ([`CoreLog::tail`], [`CoreLog::display`]) with
//! [`Scope::KeepServers`]: server addresses and IPs stay readable there, secrets, subscription URLs and user names do
//! not. Anything that leaves the machine (the diagnostic bundle) is cleaned with `Scope::All` again.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::clock::Clock;
use crate::logline::{self, ActivityContext, ActivityEntry, CoreLevel};
use crate::rotating::RotatingFile;
use crate::sanitize::{Sanitizer, Scope};

/// Default size cap of `core.log` (the C# value).
pub const CORE_LOG_LIMIT: u64 = 2 * 1024 * 1024;

/// Sizes of a [`CoreLog`]; the defaults are the C# values.
#[derive(Debug, Clone, Copy)]
pub struct CoreLogOptions {
    pub limit: u64,
    /// Rotated predecessors kept (`core.log.1`, ...).
    pub keep: u32,
    /// Lines waiting to be processed; more are dropped and counted, never blocking the producer.
    pub queue_capacity: usize,
    /// Raw (sanitized) lines kept for explaining a failure.
    pub tail_lines: usize,
    /// Activity rows kept for the UI.
    pub display_entries: usize,
    /// Longer lines are cut to this many characters (after sanitizing).
    pub max_line_chars: usize,
    /// Connections whose `found process path` is remembered.
    pub remembered_connections: usize,
}

impl Default for CoreLogOptions {
    fn default() -> Self {
        Self {
            limit: CORE_LOG_LIMIT,
            keep: 1,
            queue_capacity: 5000,
            tail_lines: 40,
            display_entries: 120,
            max_line_chars: 4096,
            remembered_connections: 1024,
        }
    }
}

type Shared<F> = Arc<F>;

/// What the core log asks of the rest of the program. Every callback runs on the core log's own thread.
#[derive(Clone)]
pub struct CoreLogHooks {
    /// The display name of an outbound tag (the user's name for the line).
    pub exit_name: Shared<dyn Fn(&str) -> String + Send + Sync>,
    /// While true, every line is written to disk.
    pub diagnostic_mode: Shared<dyn Fn() -> bool + Send + Sync>,
    /// The direct-program list (file names), to label their connections and keep their paths whole in the tail.
    pub direct_programs: Shared<dyn Fn() -> Vec<String> + Send + Sync>,
    /// Whether an IP is in mainland China; `None` when the rules could not be read.
    pub is_mainland: Option<Shared<dyn Fn(IpAddr) -> bool + Send + Sync>>,
    /// Called after new activity rows were added (and after [`CoreLog::clear_display`]).
    pub display_changed: Option<Shared<dyn Fn() + Send + Sync>>,
}

impl Default for CoreLogHooks {
    fn default() -> Self {
        Self {
            exit_name: Arc::new(str::to_owned),
            diagnostic_mode: Arc::new(|| false),
            direct_programs: Arc::new(Vec::new),
            is_mainland: None,
            display_changed: None,
        }
    }
}

#[derive(Default)]
struct View {
    display: VecDeque<ActivityEntry>,
    tail: VecDeque<String>,
}

struct State {
    view: Mutex<View>,
    dropped: AtomicU64,
    enqueued: AtomicU64,
    progress: Mutex<Progress>,
    progressed: Condvar,
    failed_writes: AtomicU64,
}

#[derive(Default)]
struct Progress {
    processed: u64,
    finished: bool,
}

impl State {
    fn view(&self) -> MutexGuard<'_, View> {
        self.view.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn progress(&self) -> MutexGuard<'_, Progress> {
        self.progress.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The processing half: everything that happens to a line, on whatever thread calls it.
struct Processor {
    file: RotatingFile,
    sanitizer: Arc<Sanitizer>,
    clock: Arc<dyn Clock>,
    hooks: CoreLogHooks,
    options: CoreLogOptions,
    processes: HashMap<String, String>,
    process_order: VecDeque<String>,
    state: Arc<State>,
}

/// Raw lines longer than `max_chars` times this are cut before sanitizing, so one enormous line cannot stall the log.
pub const PRE_CUT_FACTOR: usize = 16;

/// Cleans one raw console line: sanitized, line breaks inside it turned into spaces, cut to `max_chars` characters.
///
/// Sanitizing comes before the final cut, so a secret is never cut in half and left partly visible. An enormous raw
/// line is first cut to `max_chars * PRE_CUT_FACTOR` characters; its last whitespace-separated word is then dropped
/// after sanitizing (it may be the first half of a secret that the cut made unrecognisable) and `…` marks the cut.
pub fn normalize_line(raw: &str, sanitizer: &Sanitizer, max_chars: usize) -> String {
    normalize_line_with(raw, sanitizer, max_chars, Scope::All)
}

/// [`normalize_line`] hiding what `scope` asks for.
pub fn normalize_line_with(
    raw: &str,
    sanitizer: &Sanitizer,
    max_chars: usize,
    scope: Scope,
) -> String {
    let raw = raw.trim_end_matches(['\r', '\n']);
    let pre_limit = max_chars.saturating_mul(PRE_CUT_FACTOR).max(1024);
    let cleaned = match raw.char_indices().nth(pre_limit) {
        Some((i, _)) => {
            let mut cleaned = sanitizer.clean_with(&raw[..i], scope);
            let keep = cleaned.rfind(char::is_whitespace).unwrap_or(0);
            cleaned.truncate(keep);
            cleaned.push('…');
            cleaned
        }
        None => sanitizer.clean_with(raw, scope),
    };
    let single: String = cleaned
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    match single.char_indices().nth(max_chars) {
        Some((i, _)) => single[..i].to_owned(),
        None => single,
    }
}

/// Lines written to disk outside diagnostic mode: warnings, errors, unrecognised lines and two lifecycle lines.
pub fn should_persist(line: &str, diagnostic_mode: bool) -> bool {
    if diagnostic_mode {
        return true;
    }
    if matches!(
        logline::level(line),
        CoreLevel::Warn
            | CoreLevel::Error
            | CoreLevel::Fatal
            | CoreLevel::Panic
            | CoreLevel::Unknown
    ) {
        return true;
    }
    line.contains("sing-box started") || line.contains("updated default interface")
}

impl Processor {
    /// Processes one line; returns whether an activity row was added and whether anything was written.
    ///
    /// The line is sanitized twice: with [`Scope::All`] for the file, with [`Scope::KeepServers`] for the UI's copy
    /// (the tail and the activity rows), which keeps server addresses and IPs and hides everything else.
    fn process(&mut self, raw: &str) -> (bool, bool) {
        let max = self.options.max_line_chars;
        let disk_line = normalize_line_with(raw, &self.sanitizer, max, Scope::All);
        let line = normalize_line_with(raw, &self.sanitizer, max, Scope::KeepServers);
        let programs = (self.hooks.direct_programs)();
        let listed = |path: &str| {
            programs
                .iter()
                .any(|p| p == logline::program_file_name(path))
        };
        let id = logline::connection_id(&line).map(str::to_owned);
        if let (Some(id), Some(path)) = (&id, logline::process_path(&line)) {
            self.remember(id.clone(), path.to_owned());
        }
        let via_program = id
            .as_ref()
            .and_then(|id| self.processes.get(id))
            .is_some_and(|p| listed(p));
        let mainland = self.hooks.is_mainland.clone();
        let mainland_fn = mainland
            .as_ref()
            .map(|f| f.as_ref() as &dyn Fn(IpAddr) -> bool);
        let exit_name = Arc::clone(&self.hooks.exit_name);
        let ctx = ActivityContext {
            exit_name: exit_name.as_ref(),
            via_direct_program: via_program,
            is_mainland: mainland_fn,
            now: self.clock.now(),
        };
        let summary = logline::activity(&line, &ctx);
        let changed = summary.is_some();
        {
            let mut view = self.state.view();
            view.tail
                .push_back(logline::trim_process_path(&line, listed));
            while view.tail.len() > self.options.tail_lines {
                view.tail.pop_front();
            }
            if let Some(entry) = summary {
                view.display.push_back(entry);
                while view.display.len() > self.options.display_entries {
                    view.display.pop_front();
                }
            }
        }
        let mut wrote = false;
        if should_persist(&disk_line, (self.hooks.diagnostic_mode)()) {
            if self.file.write_line(&disk_line).is_err() {
                self.state.failed_writes.fetch_add(1, Ordering::Relaxed);
            }
            wrote = true;
        }
        (changed, wrote)
    }

    fn remember(&mut self, id: String, path: String) {
        if !self.processes.contains_key(&id) {
            self.process_order.push_back(id.clone());
        }
        self.processes.insert(id, path);
        while self.process_order.len() > self.options.remembered_connections {
            if let Some(old) = self.process_order.pop_front() {
                self.processes.remove(&old);
            }
        }
    }

    fn run(mut self, queue: Receiver<String>) {
        while let Ok(first) = queue.recv() {
            let mut batch = vec![first];
            while let Ok(more) = queue.try_recv() {
                batch.push(more);
            }
            let mut changed = false;
            let mut wrote = false;
            for raw in &batch {
                let (c, w) = self.process(raw);
                changed |= c;
                wrote |= w;
            }
            if wrote && self.file.flush().is_err() {
                self.state.failed_writes.fetch_add(1, Ordering::Relaxed);
            }
            {
                let mut progress = self.state.progress();
                progress.processed += batch.len() as u64;
            }
            self.state.progressed.notify_all();
            if changed && let Some(hook) = &self.hooks.display_changed {
                let hook = Arc::clone(hook);
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hook()));
            }
        }
        self.file.close();
        self.state.progress().finished = true;
        self.state.progressed.notify_all();
    }
}

/// The core log: a bounded queue in front of a processing thread. Thread-safe.
pub struct CoreLog {
    sender: Mutex<Option<SyncSender<String>>>,
    state: Arc<State>,
    worker: Mutex<Option<JoinHandle<()>>>,
    hooks: CoreLogHooks,
    path: PathBuf,
    rotated: Vec<PathBuf>,
}

impl std::fmt::Debug for CoreLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreLog")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl CoreLog {
    /// Starts the processing thread. Fails only if the thread cannot be created.
    pub fn start(
        path: impl Into<PathBuf>,
        sanitizer: Arc<Sanitizer>,
        clock: Arc<dyn Clock>,
        hooks: CoreLogHooks,
        options: CoreLogOptions,
    ) -> io::Result<CoreLog> {
        let path = path.into();
        let file =
            RotatingFile::with_options(&path, options.limit, options.keep, Arc::clone(&clock));
        let rotated = file.rotated_paths();
        let state = Arc::new(State {
            view: Mutex::new(View::default()),
            dropped: AtomicU64::new(0),
            enqueued: AtomicU64::new(0),
            progress: Mutex::new(Progress::default()),
            progressed: Condvar::new(),
            failed_writes: AtomicU64::new(0),
        });
        let (sender, receiver) = mpsc::sync_channel(options.queue_capacity.max(1));
        let processor = Processor {
            file,
            sanitizer,
            clock,
            hooks: hooks.clone(),
            options,
            processes: HashMap::new(),
            process_order: VecDeque::new(),
            state: Arc::clone(&state),
        };
        let worker = std::thread::Builder::new()
            .name("qz-core-log".into())
            .spawn(move || processor.run(receiver))?;
        Ok(CoreLog {
            sender: Mutex::new(Some(sender)),
            state,
            worker: Mutex::new(Some(worker)),
            hooks,
            path,
            rotated,
        })
    }

    /// Queues a line. Never blocks: when the queue is full (or the log is shut down) the line is dropped and counted.
    pub fn add(&self, line: &str) {
        let sender = self
            .sender
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let sent = match sender {
            Some(tx) => match tx.try_send(line.to_owned()) {
                Ok(()) => true,
                Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
            },
            None => false,
        };
        if sent {
            self.state.enqueued.fetch_add(1, Ordering::Relaxed);
        } else {
            self.state.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Recent activity rows for the UI, oldest first (sanitized with [`Scope::KeepServers`]).
    pub fn display(&self) -> Vec<ActivityEntry> {
        self.state.view().display.iter().cloned().collect()
    }

    pub fn clear_display(&self) {
        self.state.view().display.clear();
        if let Some(hook) = &self.hooks.display_changed {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hook()));
        }
    }

    /// The last lines, sanitized with [`Scope::KeepServers`] and with program paths cut to file names, used to explain a
    /// failure. Clean them with [`Scope::All`] before they leave the machine (the diagnostic bundle does).
    pub fn tail(&self) -> Vec<String> {
        self.state.view().tail.iter().cloned().collect()
    }

    pub fn clear_tail(&self) {
        self.state.view().tail.clear();
    }

    /// Lines dropped because the queue was full.
    pub fn dropped(&self) -> u64 {
        self.state.dropped.load(Ordering::Relaxed)
    }

    /// Lines (or flushes) the file refused.
    pub fn failed_writes(&self) -> u64 {
        self.state.failed_writes.load(Ordering::Relaxed)
    }

    /// The live file and its rotated predecessors, newest first (for the diagnostic bundle).
    pub fn file_paths(&self) -> Vec<PathBuf> {
        std::iter::once(self.path.clone())
            .chain(self.rotated.iter().cloned())
            .collect()
    }

    /// Waits until every line queued before this call has been processed, or until `timeout`. Returns whether it got there.
    pub fn drain(&self, timeout: Duration) -> bool {
        let target = self.state.enqueued.load(Ordering::Relaxed);
        let deadline = deadline_after(timeout);
        let mut progress = self.state.progress();
        while progress.processed < target && !progress.finished {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            progress = match self.state.progressed.wait_timeout(progress, deadline - now) {
                Ok((guard, _)) => guard,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
        progress.processed >= target
    }

    /// Stops accepting lines, lets the thread finish what is queued (up to `timeout`) and closes the file.
    /// Returns whether the thread finished in time; if not, it is left to finish on its own.
    pub fn shutdown(&self, timeout: Duration) -> bool {
        self.sender.lock().unwrap_or_else(|e| e.into_inner()).take();
        let deadline = deadline_after(timeout);
        let mut progress = self.state.progress();
        while !progress.finished {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            progress = match self.state.progressed.wait_timeout(progress, deadline - now) {
                Ok((guard, _)) => guard,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
        drop(progress);
        if let Some(worker) = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = worker.join();
        }
        true
    }
}

/// `now + timeout`, saturating instead of overflowing for huge timeouts.
fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout)
        .or_else(|| now.checked_add(Duration::from_secs(365 * 86_400)))
        .unwrap_or(now)
}

impl Drop for CoreLog {
    fn drop(&mut self) {
        self.shutdown(Duration::from_secs(3));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FakeClock;
    use std::fs;
    use time::macros::datetime;

    fn clock() -> Arc<dyn Clock> {
        Arc::new(FakeClock::new(datetime!(2026-10-06 00:40:15 +08:00)))
    }

    fn name_hooks() -> CoreLogHooks {
        CoreLogHooks {
            exit_name: Arc::new(|tag: &str| {
                if tag == "line-a" {
                    "线路 A".to_owned()
                } else {
                    tag.to_owned()
                }
            }),
            ..CoreLogHooks::default()
        }
    }

    /// C# DiagnosticsTests.Core_log_persists_only_warnings_unless_diagnostic
    #[test]
    fn persists_only_warnings_unless_diagnostic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("core.log");
        let diagnostic = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&diagnostic);
        let hooks = CoreLogHooks {
            diagnostic_mode: Arc::new(move || flag.load(Ordering::SeqCst)),
            ..name_hooks()
        };
        {
            let log = CoreLog::start(
                &path,
                Arc::new(Sanitizer::unkeyed()),
                clock(),
                hooks,
                CoreLogOptions::default(),
            )
            .unwrap();
            log.add("+0800 2026-10-06 00:40:15 INFO [1 0ms] dns: exchanged A secret-site.example. 60 IN A 192.0.2.4");
            log.add("+0800 2026-10-06 00:40:15 WARN [1 0ms] something odd");
            log.add("+0800 2026-10-06 00:40:15 INFO sing-box started (0.25s)");
            assert!(log.drain(Duration::from_secs(2)));
            diagnostic.store(true, Ordering::SeqCst);
            log.add("+0800 2026-10-06 00:40:16 INFO [2 0ms] dns: exchanged A visible-now.example. 60 IN A 192.0.2.4");
            assert!(log.drain(Duration::from_secs(2)));
            assert_eq!(log.display().len(), 2);
        }
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("secret-site"));
        assert!(text.contains("something odd"));
        assert!(text.contains("sing-box started"));
        assert!(text.contains("visible-now"));
    }

    /// C# DiagnosticsTests.Core_log_caps_display_and_never_blocks
    #[test]
    fn caps_display_and_never_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let options = CoreLogOptions {
            limit: 8192,
            ..CoreLogOptions::default()
        };
        let log = CoreLog::start(
            dir.path().join("core.log"),
            Arc::new(Sanitizer::unkeyed()),
            clock(),
            name_hooks(),
            options,
        )
        .unwrap();
        let started = Instant::now();
        for i in 0..20_000 {
            log.add(&format!("+0800 2026-10-06 00:40:15 INFO [1 0ms] outbound/direct[direct]: outbound connection to {i}.example:443"));
        }
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(log.drain(Duration::from_secs(30)));
        assert!(log.display().len() <= 120);
        assert_eq!(
            log.dropped() + log.state.enqueued.load(Ordering::Relaxed),
            20_000
        );
    }

    /// C# DiagnosticsTests.Core_log_labels_direct_programs_and_keeps_full_paths_out_of_the_tail (addresses replaced with
    /// documentation ones, the program and the user with fake names).
    #[test]
    fn labels_direct_programs_and_keeps_full_paths_out_of_the_tail() {
        let dir = tempfile::tempdir().unwrap();
        let mainland: IpAddr = "198.51.100.28".parse().unwrap();
        let hooks = CoreLogHooks {
            direct_programs: Arc::new(|| vec!["RemoteTool.exe".to_owned()]),
            is_mainland: Some(Arc::new(move |ip| ip == mainland)),
            ..name_hooks()
        };
        let log = CoreLog::start(
            dir.path().join("core.log"),
            Arc::new(Sanitizer::unkeyed()),
            clock(),
            hooks,
            CoreLogOptions::default(),
        )
        .unwrap();
        for line in [
            r"+0800 2026-10-19 10:00:01 INFO [11 0ms] router: found process path: E:\RemoteTool\RemoteTool.exe",
            "+0800 2026-10-19 10:00:01 INFO [11 0ms] outbound/direct[direct]: outbound connection to 198.51.100.28:443",
            r"+0800 2026-10-19 10:00:02 INFO [12 0ms] router: found process path: E:\RemoteTool\RemoteTool.exe",
            "+0800 2026-10-19 10:00:02 INFO [12 0ms] outbound/direct[direct]: outbound connection to 203.0.113.78:443",
            r"+0800 2026-10-19 10:00:03 INFO [13 0ms] router: found process path: C:\Users\Someone\AppData\Local\Browser\browser.exe",
            "+0800 2026-10-19 10:00:03 INFO [13 0ms] outbound/direct[direct]: outbound connection to 198.51.100.21:443",
            r"+0800 2026-10-19 10:00:04 INFO [14 0ms] router: found process path: E:\RemoteTool\agent\RemoteTool.exe",
            "+0800 2026-10-19 10:00:04 INFO [14 0ms] outbound/direct[direct]: outbound connection to 192.168.1.1:80",
        ] {
            log.add(line);
        }
        assert!(log.drain(Duration::from_secs(2)));
        let reasons: Vec<String> = log.display().into_iter().map(|e| e.reason).collect();
        assert_eq!(
            reasons,
            ["直连程序", "直连程序 · 海外", "国内 IP", "直连程序"]
        );
        let tail = log.tail().join("\n");
        assert!(tail.contains(r"found process path: E:\RemoteTool\RemoteTool.exe"));
        assert!(tail.contains("found process path: browser.exe"));
        assert!(!tail.contains("Someone"));
    }

    #[test]
    fn lines_are_sanitized_stripped_and_capped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("core.log");
        let sanitizer = Arc::new(Sanitizer::unkeyed());
        sanitizer.register(crate::sanitize::SensitiveKind::Server, "vpn.example.net");
        let options = CoreLogOptions {
            max_line_chars: 64,
            tail_lines: 2,
            ..CoreLogOptions::default()
        };
        let changed = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&changed);
        let hooks = CoreLogHooks {
            display_changed: Some(Arc::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            })),
            ..name_hooks()
        };
        let log = CoreLog::start(&path, sanitizer, clock(), hooks, options).unwrap();
        log.add("\u{1b}[31m+0800 2026-10-06 00:40:15 ERROR [1 0ms] dial vpn.example.net: refused\u{1b}[0m\r\n");
        log.add(&format!(
            "+0800 2026-10-06 00:40:15 WARN {}",
            "é".repeat(200)
        ));
        log.add("+0800 2026-10-06 00:40:15 WARN embedded\nbreak");
        assert!(log.drain(Duration::from_secs(2)));
        let tail = log.tail();
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].chars().count(), 64);
        assert_eq!(tail[1], "+0800 2026-10-06 00:40:15 WARN embedded break");
        // The writer calls the hook just after it reports the lines as written.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while changed.load(Ordering::SeqCst) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the hook was not called"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        log.clear_tail();
        assert!(log.tail().is_empty());
        log.clear_display();
        assert!(log.display().is_empty());
        assert!(log.shutdown(Duration::from_secs(2)));
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains("vpn.example.net"));
        let vpn = Sanitizer::unkeyed().label_text(crate::sanitize::Tag::Server, "vpn.example.net");
        assert!(text.contains(&vpn), "{text}");
        assert_eq!(text.lines().count(), 3, "{text}");
        // After shutdown lines are dropped, not queued.
        log.add("late");
        assert_eq!(log.dropped(), 1);
        assert_eq!(
            log.file_paths(),
            [path.clone(), dir.path().join("core.log.1")]
        );
    }

    /// The file gets everything hidden; the UI's tail and activity rows keep the server and the IP, nothing else.
    #[test]
    fn the_file_hides_servers_while_the_ui_copy_keeps_them() {
        use crate::sanitize::SensitiveKind;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("core.log");
        let sanitizer = Arc::new(Sanitizer::unkeyed());
        sanitizer.set_group(
            "line-a",
            [
                (SensitiveKind::Server, "vpn.example.net"),
                (SensitiveKind::Server, "203.0.113.50"),
                (SensitiveKind::Secret, "fake-line-password-0123"),
                (SensitiveKind::User, "someone"),
            ],
        );
        let log = CoreLog::start(
            &path,
            sanitizer,
            clock(),
            name_hooks(),
            CoreLogOptions::default(),
        )
        .unwrap();
        log.add("+0800 2026-10-06 00:40:15 ERROR [1 0ms] connection: open connection to 203.0.113.50:443 using outbound/vless[line-a]: dial vpn.example.net: auth fake-line-password-0123 rejected for someone");
        assert!(log.shutdown(Duration::from_secs(2)));

        let file = fs::read_to_string(&path).unwrap();
        for hidden in [
            "203.0.113.50",
            "vpn.example.net",
            "fake-line-password-0123",
            "someone",
        ] {
            assert!(!file.contains(hidden), "{hidden} in the file: {file}");
        }
        let tail = log.tail().join("\n");
        assert!(
            tail.contains("203.0.113.50") && tail.contains("vpn.example.net"),
            "{tail}"
        );
        let rows = log.display();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].target, "线路 A 203.0.113.50:443");
        let shown = format!("{tail}\n{}", rows[0]);
        for hidden in ["fake-line-password-0123", "someone"] {
            assert!(!shown.contains(hidden), "{hidden} shown to the UI: {shown}");
        }
    }

    #[test]
    fn a_secret_cut_by_the_pre_cut_is_not_shown() {
        let s = Sanitizer::unkeyed();
        // Lower-case words: no pattern rule would catch a piece of it, only the registered value does.
        let secret: String = "plain-words-".repeat(34);
        s.register(crate::sanitize::SensitiveKind::Secret, secret.clone());
        let p = s.label_text(crate::sanitize::Tag::Secret, &secret);
        // Each 409-character copy shrinks to an 18-character placeholder: the pre-cut at 1024 characters leaves two
        // copies and a 206-character piece, which would land inside the first 64 characters if it were kept.
        let raw = format!("{secret} ").repeat(10);
        let line = normalize_line(&raw, &s, 64);
        assert!(!line.contains("plain-wor"), "{line}");
        assert_eq!(line, format!("{p} {p}…"));
        assert!(line.chars().count() <= 64);
        // Short lines are only sanitized.
        assert_eq!(
            normalize_line(&format!("pw {secret}\r\n"), &s, 64),
            format!("pw {p}")
        );
    }

    #[test]
    fn persistence_rules() {
        assert!(should_persist("+0800 2026-10-06 00:40:15 ERROR x", false));
        assert!(should_persist("+0800 2026-10-06 00:40:15 FATAL x", false));
        assert!(should_persist("+0800 2026-10-06 00:40:15 PANIC x", false));
        assert!(should_persist("garbage without a level", false));
        assert!(should_persist(
            "+0800 2026-10-06 00:40:15 INFO updated default interface Ethernet",
            false
        ));
        assert!(!should_persist(
            "+0800 2026-10-06 00:40:15 INFO [1 0ms] dns: exchanged",
            false
        ));
        assert!(!should_persist("+0800 2026-10-06 00:40:15 DEBUG x", false));
        assert!(should_persist("+0800 2026-10-06 00:40:15 DEBUG x", true));
    }

    #[test]
    fn remembered_connections_are_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let options = CoreLogOptions {
            remembered_connections: 2,
            ..CoreLogOptions::default()
        };
        let hooks = CoreLogHooks {
            direct_programs: Arc::new(|| vec!["tool.exe".to_owned()]),
            ..name_hooks()
        };
        let log = CoreLog::start(
            dir.path().join("core.log"),
            Arc::new(Sanitizer::unkeyed()),
            clock(),
            hooks,
            options,
        )
        .unwrap();
        log.add(r"INFO [1 0ms] router: found process path: D:\x\tool.exe");
        log.add(r"INFO [2 0ms] router: found process path: D:\x\other.exe");
        log.add(r"INFO [3 0ms] router: found process path: D:\x\other.exe");
        log.add("INFO [1 0ms] outbound/direct[direct]: outbound connection to 203.0.113.1:443");
        assert!(log.drain(Duration::from_secs(2)));
        assert!(
            log.drain(Duration::MAX),
            "a huge timeout saturates instead of overflowing"
        );
        // Connection 1 was forgotten, so it is no longer labelled as the direct program.
        assert_eq!(log.display()[0].reason, "国内 IP");
    }
}
