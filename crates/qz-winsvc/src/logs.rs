//! Turning the core's stdout/stderr into a bounded stream of log lines.
//!
//! Memory is bounded at every stage:
//!
//! * a line longer than `max_line_len` bytes is cut there and flagged `truncated`; the rest of
//!   that line is discarded up to the next newline;
//! * lines go through a bounded channel; when the consumer is slower than the core, new lines are
//!   **dropped and counted** instead of blocking (blocking would fill the pipe and stall the core's
//!   logging, and with it its network work). A [`LogEvent::Dropped`] with the count is delivered
//!   as soon as there is room again;
//! * a ring buffer keeps the last `tail_lines` lines for start-failure diagnostics.
//!
//! The pipe is always drained until EOF, even when nobody listens any more.

use std::collections::VecDeque;
use std::fs::File;
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{mpsc, watch};

/// Which output stream a line came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogStream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// One line of core output (without the line terminator).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLine {
    /// Source stream.
    pub stream: LogStream,
    /// The text, decoded as UTF-8 with invalid sequences replaced.
    pub text: String,
    /// The line was longer than the limit and has been cut.
    pub truncated: bool,
}

/// An item of the log stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogEvent {
    /// A line of output.
    Line(LogLine),
    /// This many lines were dropped because the consumer did not keep up.
    Dropped {
        /// Number of dropped lines.
        count: u64,
    },
}

/// Splits a byte stream into lines with a hard per-line limit.
#[derive(Debug)]
pub(crate) struct LineSplitter {
    max: usize,
    current: Vec<u8>,
    truncated: bool,
}

impl LineSplitter {
    pub(crate) fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            current: Vec::new(),
            truncated: false,
        }
    }

    /// Feeds bytes; calls `emit(bytes, truncated)` for every completed line.
    pub(crate) fn push(&mut self, mut data: &[u8], emit: &mut impl FnMut(&[u8], bool)) {
        while !data.is_empty() {
            match data.iter().position(|&b| b == b'\n') {
                Some(pos) => {
                    let (head, rest) = data.split_at(pos);
                    self.append(head);
                    self.finish_line(emit);
                    data = rest.get(1..).unwrap_or_default();
                }
                None => {
                    self.append(data);
                    data = &[];
                }
            }
        }
    }

    /// Emits a trailing line without terminator, if any.
    pub(crate) fn finish(&mut self, emit: &mut impl FnMut(&[u8], bool)) {
        if !self.current.is_empty() || self.truncated {
            self.finish_line(emit);
        }
    }

    fn append(&mut self, bytes: &[u8]) {
        let room = self.max.saturating_sub(self.current.len());
        if bytes.len() > room {
            self.truncated = true;
        }
        let take = bytes.len().min(room);
        self.current
            .extend_from_slice(bytes.get(..take).unwrap_or_default());
    }

    fn finish_line(&mut self, emit: &mut impl FnMut(&[u8], bool)) {
        let mut line: &[u8] = &self.current;
        if let Some(stripped) = line.strip_suffix(b"\r") {
            line = stripped;
        }
        emit(line, self.truncated);
        self.current.clear();
        self.truncated = false;
    }
}

/// The last lines of output, for diagnostics.
#[derive(Debug)]
pub(crate) struct Tail {
    cap: usize,
    lines: VecDeque<String>,
}

impl Tail {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            cap,
            lines: VecDeque::with_capacity(cap.min(256)),
        }
    }

    fn push(&mut self, line: &str) {
        if self.cap == 0 {
            return;
        }
        if self.lines.len() == self.cap {
            self.lines.pop_front();
        }
        self.lines.push_back(line.to_owned());
    }

    pub(crate) fn snapshot(&self) -> Vec<String> {
        self.lines.iter().cloned().collect()
    }
}

/// State shared by the two reader threads of one core.
pub(crate) struct Shared {
    pub(crate) tx: mpsc::Sender<LogEvent>,
    pub(crate) tail: Arc<Mutex<Tail>>,
    pub(crate) ready_marker: Option<String>,
    pub(crate) ready: watch::Sender<bool>,
    /// Dropped lines not yet reported through the channel.
    pub(crate) dropped: Mutex<u64>,
    /// All dropped lines since start.
    pub(crate) dropped_total: Arc<AtomicU64>,
    pub(crate) max_line_len: usize,
}

impl Shared {
    /// Best-effort report of still-pending drops (never blocks).
    fn flush_dropped(&self) {
        let mut dropped = self.dropped.lock().unwrap_or_else(|p| p.into_inner());
        if *dropped > 0
            && self
                .tx
                .try_send(LogEvent::Dropped { count: *dropped })
                .is_ok()
        {
            *dropped = 0;
        }
    }

    fn deliver(&self, stream: LogStream, bytes: &[u8], truncated: bool) {
        let text = String::from_utf8_lossy(bytes).into_owned();
        if let Ok(mut tail) = self.tail.lock() {
            tail.push(&text);
        }
        if let Some(marker) = &self.ready_marker
            && text.contains(marker.as_str())
        {
            self.ready.send_replace(true);
        }
        let mut dropped = self.dropped.lock().unwrap_or_else(|p| p.into_inner());
        if *dropped > 0 {
            match self.tx.try_send(LogEvent::Dropped { count: *dropped }) {
                Ok(()) => *dropped = 0,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    *dropped += 1;
                    self.dropped_total.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return,
            }
        }
        let line = LogEvent::Line(LogLine {
            stream,
            text,
            truncated,
        });
        if let Err(mpsc::error::TrySendError::Full(_)) = self.tx.try_send(line) {
            *dropped += 1;
            self.dropped_total.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Reads `file` until EOF or error, delivering lines. Runs on a dedicated thread.
pub(crate) fn pump(mut file: File, stream: LogStream, shared: &Shared) {
    let mut splitter = LineSplitter::new(shared.max_line_len);
    let mut buf = vec![0u8; 16 * 1024];
    let mut emit = |line: &[u8], truncated: bool| shared.deliver(stream, line, truncated);
    loop {
        match file.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => splitter.push(buf.get(..n).unwrap_or_default(), &mut emit),
        }
    }
    splitter.finish(&mut emit);
    shared.flush_dropped();
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn split(max: usize, chunks: &[&[u8]]) -> Vec<(String, bool)> {
        let mut s = LineSplitter::new(max);
        let mut out = Vec::new();
        let mut emit = |l: &[u8], t: bool| out.push((String::from_utf8_lossy(l).into_owned(), t));
        for c in chunks {
            s.push(c, &mut emit);
        }
        s.finish(&mut emit);
        out
    }

    #[test]
    fn splits_lines_across_chunks_and_strips_cr() {
        let got = split(100, &[b"ab", b"c\r\nde", b"f\n\n", b"tail"]);
        assert_eq!(
            got,
            vec![
                ("abc".into(), false),
                ("def".into(), false),
                ("".into(), false),
                ("tail".into(), false)
            ]
        );
    }

    #[test]
    fn long_lines_are_cut_and_flagged() {
        let long = vec![b'x'; 50];
        let got = split(10, &[&long, b"\nok\n", &long]);
        assert_eq!(got.len(), 3);
        assert_eq!(got[0], ("x".repeat(10), true));
        assert_eq!(got[1], ("ok".into(), false));
        assert_eq!(got[2], ("x".repeat(10), true));
    }

    #[test]
    fn tail_keeps_only_last_lines() {
        let mut t = Tail::new(2);
        t.push("a");
        t.push("b");
        t.push("c");
        assert_eq!(t.snapshot(), vec!["b".to_owned(), "c".to_owned()]);
    }

    #[test]
    fn slow_consumer_gets_drop_count_not_unbounded_memory() {
        let (tx, mut rx) = mpsc::channel(2);
        let (ready, ready_rx) = watch::channel(false);
        let shared = Shared {
            tx,
            tail: Arc::new(Mutex::new(Tail::new(3))),
            ready_marker: Some("started".into()),
            ready,
            dropped: Mutex::new(0),
            dropped_total: Arc::new(AtomicU64::new(0)),
            max_line_len: 64,
        };
        for i in 0..10 {
            shared.deliver(LogStream::Stdout, format!("line {i}").as_bytes(), false);
        }
        // Channel holds two lines; eight were dropped.
        assert!(matches!(rx.try_recv().unwrap(), LogEvent::Line(l) if l.text == "line 0"));
        assert!(matches!(rx.try_recv().unwrap(), LogEvent::Line(l) if l.text == "line 1"));
        assert!(rx.try_recv().is_err());
        shared.deliver(LogStream::Stderr, b"core started", false);
        assert_eq!(rx.try_recv().unwrap(), LogEvent::Dropped { count: 8 });
        assert!(
            matches!(rx.try_recv().unwrap(), LogEvent::Line(l) if l.stream == LogStream::Stderr)
        );
        assert!(*ready_rx.borrow());
        assert_eq!(shared.dropped_total.load(Ordering::Relaxed), 8);
        assert_eq!(
            shared.tail.lock().unwrap().snapshot(),
            vec!["line 8", "line 9", "core started"]
        );
    }
}
