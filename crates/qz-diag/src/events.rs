//! Qingzhou's own history (state changes, switches, verifications, core exits, alerts) as JSON Lines, kept apart from the
//! core log so it survives busy traffic periods.
//!
//! File format, shared with the C# `EventLog` (`events.jsonl`): one JSON object per line, keys in this order (the C#
//! version ended lines with `"\r\n"`, this one with `"\n"`; the reader accepts both):
//!
//! ```text
//! {"at":"2026-10-06T00:40:15.1234567+08:00","kind":"app-start","level":"Info","message":"...","data":null}
//! ```
//!
//! `at` is .NET's round-trip format `"o"` in the local offset, `level` one of `Info`, `Ok`, `Warn`, `Danger`, `data` an
//! object or `null`. The C# writer escaped every non-ASCII character (as a backslash-u escape of its UTF-16 unit) and `+ < > & '`; this writer keeps UTF-8
//! as is. Both forms are the same JSON, and [`EventEntry::parse_line`] reads either.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::OffsetDateTime;

use crate::clock::{Clock, format_round_trip, parse_round_trip};
use crate::rotating::RotatingFile;
use crate::sanitize::{Sanitizer, Scope};

/// Default size cap of `events.jsonl` (the C# value).
pub const EVENT_LOG_LIMIT: u64 = 1024 * 1024;
/// Default number of entries kept in memory for the UI (the C# value).
pub const RECENT_EVENTS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum EventLevel {
    #[default]
    Info,
    Ok,
    Warn,
    Danger,
}

impl EventLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            EventLevel::Info => "Info",
            EventLevel::Ok => "Ok",
            EventLevel::Warn => "Warn",
            EventLevel::Danger => "Danger",
        }
    }

    /// The level named in a file; unknown names read as `Info`.
    pub fn parse(name: &str) -> Self {
        match name {
            "Ok" => EventLevel::Ok,
            "Warn" => EventLevel::Warn,
            "Danger" => EventLevel::Danger,
            _ => EventLevel::Info,
        }
    }
}

/// One event. Entries that come out of [`EventLog`] are sanitized with [`Scope::KeepServers`] (the file holds the fully sanitized form).
#[derive(Debug, Clone, PartialEq)]
pub struct EventEntry {
    pub at: OffsetDateTime,
    pub kind: String,
    pub level: EventLevel,
    pub message: String,
    pub data: Option<Value>,
}

impl EventEntry {
    /// The line written to `events.jsonl` (without the terminator).
    pub fn to_json_line(&self) -> String {
        let mut map = Map::new();
        map.insert("at".into(), Value::String(format_round_trip(self.at)));
        map.insert("kind".into(), Value::String(self.kind.clone()));
        map.insert("level".into(), Value::String(self.level.as_str().into()));
        map.insert("message".into(), Value::String(self.message.clone()));
        map.insert("data".into(), self.data.clone().unwrap_or(Value::Null));
        serde_json::to_string(&Value::Object(map)).unwrap_or_default()
    }

    /// Reads one line written by this crate or by the C# version; `None` for anything else.
    pub fn parse_line(line: &str) -> Option<EventEntry> {
        let value: Value = serde_json::from_str(line.trim()).ok()?;
        let object = value.as_object()?;
        let at = parse_round_trip(object.get("at")?.as_str()?)?;
        let kind = object.get("kind")?.as_str()?.to_owned();
        let level = EventLevel::parse(
            object
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or("Info"),
        );
        let message = object
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let data = match object.get("data") {
            None | Some(Value::Null) => None,
            Some(other) => Some(other.clone()),
        };
        Some(EventEntry {
            at,
            kind,
            level,
            message,
            data,
        })
    }
}

/// Reads an events file; lines that cannot be parsed (a torn last line, foreign text) are skipped.
pub fn read_events_file(path: &Path) -> io::Result<Vec<EventEntry>> {
    let reader = BufReader::new(File::open(path)?);
    let mut entries = Vec::new();
    for line in reader.split(b'\n') {
        let line = line?;
        if let Some(entry) = EventEntry::parse_line(&String::from_utf8_lossy(&line)) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

/// Identifies a subscription made with [`EventLog::subscribe`] or [`EventLog::subscribe_channel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubscriptionId(u64);

type Callback = Arc<dyn Fn(&EventEntry) + Send + Sync>;

enum Subscriber {
    Callback(Callback),
    Channel(SyncSender<EventEntry>),
}

struct Inner {
    file: RotatingFile,
    recent: VecDeque<EventEntry>,
}

/// Sizes of an [`EventLog`].
#[derive(Debug, Clone, Copy)]
pub struct EventLogOptions {
    pub limit: u64,
    /// Rotated predecessors kept (`events.jsonl.1`, ...).
    pub keep: u32,
    pub recent: usize,
}

impl Default for EventLogOptions {
    fn default() -> Self {
        Self {
            limit: EVENT_LOG_LIMIT,
            keep: 1,
            recent: RECENT_EVENTS,
        }
    }
}

/// The event log: thread-safe, every entry sanitized before it is stored, written or handed to subscribers.
pub struct EventLog {
    inner: Mutex<Inner>,
    recent_cap: usize,
    clock: Arc<dyn Clock>,
    sanitizer: Arc<Sanitizer>,
    subscribers: Mutex<Vec<(SubscriptionId, Subscriber)>>,
    next_id: AtomicU64,
    failed_writes: AtomicU64,
    dropped_notifications: AtomicU64,
}

impl std::fmt::Debug for EventLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventLog")
            .field("path", &self.path())
            .finish_non_exhaustive()
    }
}

impl EventLog {
    pub fn new(path: impl Into<PathBuf>, sanitizer: Arc<Sanitizer>, clock: Arc<dyn Clock>) -> Self {
        Self::with_options(path, sanitizer, clock, EventLogOptions::default())
    }

    pub fn with_options(
        path: impl Into<PathBuf>,
        sanitizer: Arc<Sanitizer>,
        clock: Arc<dyn Clock>,
        options: EventLogOptions,
    ) -> Self {
        Self {
            inner: Mutex::new(Inner {
                file: RotatingFile::with_options(
                    path,
                    options.limit,
                    options.keep,
                    Arc::clone(&clock),
                ),
                recent: VecDeque::new(),
            }),
            recent_cap: options.recent.max(1),
            clock,
            sanitizer,
            subscribers: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(1),
            failed_writes: AtomicU64::new(0),
            dropped_notifications: AtomicU64::new(0),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn subscribers(&self) -> MutexGuard<'_, Vec<(SubscriptionId, Subscriber)>> {
        self.subscribers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records an event, sanitized twice: the line written to the file with [`Scope::All`] (no server address or IP
    /// either), the copy kept for [`EventLog::recent`] and handed to subscribers with [`Scope::KeepServers`] (the local
    /// UI shows the exit IP; secrets, subscription URLs and user names stay hidden). The in-memory copy and the
    /// notification happen even when writing the file fails; the write error is returned (and counted in
    /// [`EventLog::failed_writes`]) so callers may ignore it.
    pub fn write(
        &self,
        kind: &str,
        message: &str,
        data: Option<Value>,
        level: EventLevel,
    ) -> io::Result<()> {
        let at = self.clock.now();
        let sanitize = |scope: Scope| EventEntry {
            at,
            kind: self.sanitizer.clean_with(kind, scope),
            level,
            message: self.sanitizer.clean_with(message, scope),
            data: data
                .as_ref()
                .map(|d| self.sanitizer.clean_json_with(d, scope)),
        };
        let line = sanitize(Scope::All).to_json_line();
        let entry = sanitize(Scope::KeepServers);
        let result = {
            let mut inner = self.lock();
            let mut result = inner.file.write_line(&line);
            if result.is_ok() {
                result = inner.file.flush();
            }
            inner.recent.push_back(entry.clone());
            while inner.recent.len() > self.recent_cap {
                inner.recent.pop_front();
            }
            result
        };
        if result.is_err() {
            self.failed_writes.fetch_add(1, Ordering::Relaxed);
        }
        self.notify(&entry);
        result
    }

    fn notify(&self, entry: &EventEntry) {
        let targets: Vec<(
            SubscriptionId,
            Option<Callback>,
            Option<SyncSender<EventEntry>>,
        )> = self
            .subscribers()
            .iter()
            .map(|(id, s)| match s {
                Subscriber::Callback(f) => (*id, Some(Arc::clone(f)), None),
                Subscriber::Channel(tx) => (*id, None, Some(tx.clone())),
            })
            .collect();
        let mut gone = Vec::new();
        for (id, callback, sender) in targets {
            if let Some(f) = callback {
                // A failing subscriber must not take the log down with it.
                let _ = catch_unwind(AssertUnwindSafe(|| f(entry)));
            }
            if let Some(tx) = sender {
                match tx.try_send(entry.clone()) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        self.dropped_notifications.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(TrySendError::Disconnected(_)) => gone.push(id),
                }
            }
        }
        if !gone.is_empty() {
            self.subscribers().retain(|(id, _)| !gone.contains(id));
        }
    }

    /// Calls `callback` for every new entry, on the writing thread, after the entry was stored.
    pub fn subscribe(
        &self,
        callback: impl Fn(&EventEntry) + Send + Sync + 'static,
    ) -> SubscriptionId {
        let id = SubscriptionId(self.next_id.fetch_add(1, Ordering::Relaxed));
        self.subscribers()
            .push((id, Subscriber::Callback(Arc::new(callback))));
        id
    }

    /// New entries through a bounded channel; when it is full, entries are dropped for this subscriber (counted in
    /// [`EventLog::dropped_notifications`]) rather than blocking the writer. Dropping the receiver unsubscribes.
    pub fn subscribe_channel(&self, capacity: usize) -> (SubscriptionId, Receiver<EventEntry>) {
        let (tx, rx) = mpsc::sync_channel(capacity.max(1));
        let id = SubscriptionId(self.next_id.fetch_add(1, Ordering::Relaxed));
        self.subscribers().push((id, Subscriber::Channel(tx)));
        (id, rx)
    }

    pub fn unsubscribe(&self, id: SubscriptionId) {
        self.subscribers().retain(|(sid, _)| *sid != id);
    }

    /// The most recent entries, oldest first.
    pub fn recent(&self) -> Vec<EventEntry> {
        self.lock().recent.iter().cloned().collect()
    }

    pub fn path(&self) -> PathBuf {
        self.lock().file.path().to_path_buf()
    }

    /// The live file and its rotated predecessors, newest first (for the diagnostic bundle).
    pub fn file_paths(&self) -> Vec<PathBuf> {
        let inner = self.lock();
        std::iter::once(inner.file.path().to_path_buf())
            .chain(inner.file.rotated_paths())
            .collect()
    }

    pub fn failed_writes(&self) -> u64 {
        self.failed_writes.load(Ordering::Relaxed)
    }

    pub fn dropped_notifications(&self) -> u64 {
        self.dropped_notifications.load(Ordering::Relaxed)
    }

    /// Closes the file handle (the next write reopens it).
    pub fn close(&self) {
        self.lock().file.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FakeClock;
    use crate::sanitize::SensitiveKind;
    use serde_json::json;
    use std::fs;
    use time::macros::datetime;

    const FAKE_PASSWORD: &str = "fake-home-password-0123456789abcdef";

    fn clock() -> Arc<FakeClock> {
        Arc::new(FakeClock::new(
            datetime!(2026-10-06 00:40:15.123_456_7 +08:00),
        ))
    }

    /// C# DiagnosticsTests.Event_log_is_sanitized_jsonl
    #[test]
    fn event_log_is_sanitized_jsonl() {
        let dir = tempfile::tempdir().unwrap();
        let sanitizer = Arc::new(Sanitizer::unkeyed());
        sanitizer.register(SensitiveKind::Secret, FAKE_PASSWORD);
        let path = dir.path().join("events.jsonl");
        {
            let events = EventLog::new(&path, Arc::clone(&sanitizer), clock());
            events
                .write(
                    "test",
                    &format!("password leaked? {FAKE_PASSWORD}"),
                    Some(json!({ "k": FAKE_PASSWORD })),
                    EventLevel::Info,
                )
                .unwrap();
            assert!(
                !format!("{:?}", events.recent()).contains(FAKE_PASSWORD),
                "memory copy is sanitized too"
            );
        }
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains(FAKE_PASSWORD));
        assert_eq!(text.split('\n').filter(|l| !l.trim().is_empty()).count(), 1);
    }

    #[test]
    fn lines_have_the_csharp_keys_order_and_time_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let events = EventLog::new(&path, Arc::new(Sanitizer::unkeyed()), clock());
        events
            .write("app-start", "轻舟 2.0.4 启动", None, EventLevel::Info)
            .unwrap();
        events
            .write(
                "ports",
                "x",
                Some(json!({ "event": 4266, "udp": 3 })),
                EventLevel::Warn,
            )
            .unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.split('\n').filter(|l| !l.is_empty()).collect();
        assert_eq!(
            lines[0],
            r#"{"at":"2026-10-06T00:40:15.1234567+08:00","kind":"app-start","level":"Info","message":"轻舟 2.0.4 启动","data":null}"#
        );
        assert_eq!(
            lines[1],
            r#"{"at":"2026-10-06T00:40:15.1234567+08:00","kind":"ports","level":"Warn","message":"x","data":{"event":4266,"udp":3}}"#
        );
        assert!(text.ends_with('\n') && !text.contains('\r'));
    }

    /// Lines as the C# writer produced them (System.Text.Json default encoder: non-ASCII and `+` escaped).
    #[test]
    fn reads_lines_written_by_the_csharp_version() {
        // System.Text.Json's default encoder: every non-ASCII UTF-16 unit and '+' as a backslash-u escape.
        fn csharp_escape(text: &str) -> String {
            let mut out = String::new();
            for unit in text.encode_utf16() {
                if unit > 0x7E || unit == u16::from(b'+') {
                    out.push('\\');
                    out.push_str(&format!("u{unit:04X}"));
                } else {
                    out.push(char::from(u8::try_from(unit).unwrap()));
                }
            }
            out
        }
        let old = [
            csharp_escape(r#"{"at":"2026-10-06T00:40:15.1234567+08:00","kind":"app-start","level":"Info","message":"轻舟 2.0.4 启动","data":null}"#),
            csharp_escape(r#"{"at":"2026-12-16T03:00:00.0000000+00:00","kind":"ports","level":"Warn","message":"系统","data":{"event":4266,"top":[{"program":"a+b","udp":2,"tcp":0}],"core":{"udp":0,"tcp":0}}}"#),
            csharp_escape(r#"{"at":"2026-12-16T03:00:01.0000000+00:00","kind":"x","level":"Danger","message":"m","data":{"k":"[已隐藏]"}}"#),
            r#"{"at":"2026-12-16T03:00"#.to_owned(),
        ]
        .join("\r\n");
        assert!(
            old.is_ascii() && old.contains("u8F7B") && old.contains("2.0.4"),
            "{old}"
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        fs::write(&path, old).unwrap();
        let entries = read_events_file(&path).unwrap();
        assert_eq!(entries.len(), 3, "the torn last line is skipped");
        assert_eq!(entries[0].message, "轻舟 2.0.4 启动");
        assert_eq!(
            entries[0].at,
            datetime!(2026-10-06 00:40:15.123_456_7 +08:00)
        );
        assert_eq!(entries[0].data, None);
        assert_eq!(entries[1].level, EventLevel::Warn);
        assert_eq!(
            entries[1].data.as_ref().unwrap()["top"][0]["program"],
            "a+b"
        );
        assert_eq!(entries[2].level, EventLevel::Danger);
        assert_eq!(entries[2].data.as_ref().unwrap()["k"], "[已隐藏]");

        // And the new writer appends to the same file; everything still reads back.
        let events = EventLog::new(&path, Arc::new(Sanitizer::unkeyed()), clock());
        events
            .write("app-start", "轻舟 3.0.0 启动", None, EventLevel::Ok)
            .unwrap();
        let entries = read_events_file(&path).unwrap();
        assert_eq!(
            entries.len(),
            4,
            "the torn line was closed and is still skipped"
        );
        assert_eq!(entries[3].level, EventLevel::Ok);
        // Every line we write parses back to the same entry.
        let recent = events.recent();
        assert_eq!(
            EventEntry::parse_line(&recent[0].to_json_line()).as_ref(),
            Some(&recent[0])
        );
    }

    #[test]
    fn keeps_only_the_most_recent_entries() {
        let dir = tempfile::tempdir().unwrap();
        let options = EventLogOptions {
            recent: 5,
            ..EventLogOptions::default()
        };
        let events = EventLog::with_options(
            dir.path().join("e.jsonl"),
            Arc::new(Sanitizer::unkeyed()),
            clock(),
            options,
        );
        for i in 0..12 {
            events
                .write("k", &format!("m{i}"), None, EventLevel::Info)
                .unwrap();
        }
        let recent = events.recent();
        assert_eq!(recent.len(), 5);
        assert_eq!(recent[0].message, "m7");
        assert_eq!(recent[4].message, "m11");
    }

    #[test]
    fn subscribers_get_sanitized_entries_and_a_failing_one_does_no_harm() {
        let dir = tempfile::tempdir().unwrap();
        let sanitizer = Arc::new(Sanitizer::unkeyed());
        sanitizer.register(SensitiveKind::Secret, FAKE_PASSWORD);
        let events = EventLog::new(dir.path().join("e.jsonl"), sanitizer, clock());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let id = events.subscribe(move |e| sink.lock().unwrap().push(e.message.clone()));
        events.subscribe(|_| panic!("subscriber bug"));
        let (_, rx) = events.subscribe_channel(1);
        events
            .write("k", &format!("pw {FAKE_PASSWORD}"), None, EventLevel::Info)
            .unwrap();
        events.write("k", "second", None, EventLevel::Info).unwrap();
        let first = seen.lock().unwrap()[0].clone();
        assert!(
            first.starts_with("pw <secret-") && !first.contains(FAKE_PASSWORD),
            "{first}"
        );
        assert_eq!(seen.lock().unwrap()[1], "second");
        assert_eq!(rx.try_recv().unwrap().message, first);
        assert!(
            rx.try_recv().is_err(),
            "capacity 1: the second was dropped, not blocked on"
        );
        assert_eq!(events.dropped_notifications(), 1);
        events.unsubscribe(id);
        drop(rx);
        events.write("k", "third", None, EventLevel::Info).unwrap();
        assert_eq!(seen.lock().unwrap().len(), 2);
        assert_eq!(events.recent().len(), 3);
    }

    /// The file gets everything hidden; the local UI (recent() and subscribers) sees addresses but no secret.
    #[test]
    fn the_file_hides_ips_while_the_ui_copy_keeps_them() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let sanitizer = Arc::new(Sanitizer::unkeyed());
        sanitizer.set_group(
            "line-a",
            [
                (SensitiveKind::Server, "vpn.example.net"),
                (SensitiveKind::Server, "203.0.113.50"),
                (SensitiveKind::Secret, FAKE_PASSWORD),
                (
                    SensitiveKind::Url,
                    "https://sub.example.org/s?token=Zx81Kq0LmPw7",
                ),
            ],
        );
        let events = EventLog::new(&path, sanitizer, clock());
        let (_, rx) = events.subscribe_channel(4);
        let message = format!(
            "出口已核对：203.0.113.50（vpn.example.net），密码 {FAKE_PASSWORD}，订阅 sub.example.org"
        );
        let data = json!({ "exitIp": "203.0.113.50", "server": "vpn.example.net", "password": FAKE_PASSWORD });
        events
            .write("verify", &message, Some(data), EventLevel::Ok)
            .unwrap();

        let text = fs::read_to_string(&path).unwrap();
        for hidden in [
            "203.0.113.50",
            "vpn.example.net",
            FAKE_PASSWORD,
            "sub.example.org",
        ] {
            assert!(!text.contains(hidden), "{hidden} in the file: {text}");
        }
        let ui = rx.try_recv().unwrap();
        assert_eq!(events.recent()[0], ui);
        assert!(
            ui.message.contains("203.0.113.50") && ui.message.contains("vpn.example.net"),
            "{}",
            ui.message
        );
        let data = ui.data.unwrap();
        assert_eq!(data["exitIp"], "203.0.113.50");
        assert_eq!(data["server"], "vpn.example.net");
        let shown = format!("{} {data}", ui.message);
        for hidden in [FAKE_PASSWORD, "sub.example.org"] {
            assert!(!shown.contains(hidden), "{hidden} shown to the UI: {shown}");
        }
    }

    #[test]
    fn a_failed_write_still_reaches_memory_and_subscribers() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"").unwrap();
        let events = EventLog::new(
            blocker.join("events.jsonl"),
            Arc::new(Sanitizer::unkeyed()),
            clock(),
        );
        let (_, rx) = events.subscribe_channel(4);
        assert!(events.write("k", "m", None, EventLevel::Info).is_err());
        assert_eq!(events.failed_writes(), 1);
        assert_eq!(events.recent().len(), 1);
        assert_eq!(rx.try_recv().unwrap().message, "m");
    }

    #[test]
    fn concurrent_writers_produce_whole_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("e.jsonl");
        let events = Arc::new(EventLog::new(
            &path,
            Arc::new(Sanitizer::unkeyed()),
            clock(),
        ));
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let events = Arc::clone(&events);
                std::thread::spawn(move || {
                    for i in 0..50 {
                        let _ = events.write(
                            "k",
                            &format!("t{t} i{i}"),
                            Some(json!({ "t": t, "i": i })),
                            EventLevel::Info,
                        );
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let entries = read_events_file(&path).unwrap();
        assert_eq!(entries.len(), 400);
        assert_eq!(events.file_paths()[0], path);
    }
}
