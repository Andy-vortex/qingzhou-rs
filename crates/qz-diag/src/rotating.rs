//! Append-only text file with a size cap and a fixed number of rotated predecessors.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use time::{Duration, OffsetDateTime};

use crate::clock::{Clock, SystemClock};

/// How long a failed rotation waits before it is tried again (the file keeps growing meanwhile, as in the C# version).
pub const ROTATION_RETRY: Duration = Duration::seconds(30);

/// Line terminator written after every line (the C# version wrote `"\r\n"`; readers accept both).
pub const LINE_END: &str = "\n";

/// Append-only text file with a size cap and `keep` rotated predecessors (`path.1` is the newest, `path.<keep>` the oldest).
///
/// Behaviour shared with the C# `RotatingFile`:
/// - the file is kept open in append mode and its size is tracked in memory;
/// - before a line would take the file past `limit`, the file is rotated; a failed rotation is retried after
///   [`ROTATION_RETRY`] instead of silencing the log, and writing goes on into the current file meanwhile;
/// - a failed write closes the handle; the next write reopens the file.
///
/// Crash consistency, stricter than the C# version: there is no user-space buffer. Every line, terminator included, is
/// handed to the operating system with a single `write_all`, so a process crash loses no line that `write_line` returned
/// `Ok` for. When the file is reopened and its last byte is not a line feed (a line torn by a power loss), a line break is
/// written first so the torn line cannot swallow the next one. [`RotatingFile::sync`] forces the data to disk.
///
/// A single line longer than `limit` is still written whole, so such a file can exceed `limit` by that one line.
/// Not thread-safe by itself (`&mut self`); owners serialize access.
#[derive(Debug)]
pub struct RotatingFile {
    path: PathBuf,
    limit: u64,
    keep: u32,
    file: Option<File>,
    size: u64,
    retry_rotation_at: Option<OffsetDateTime>,
    clock: Arc<dyn Clock>,
}

impl RotatingFile {
    /// One rotated predecessor (`path.1`), the system clock: the C# defaults.
    pub fn new(path: impl Into<PathBuf>, limit: u64) -> Self {
        Self::with_options(path, limit, 1, Arc::new(SystemClock))
    }

    /// `keep` is the number of rotated predecessors; 0 means the file is simply started afresh when full.
    pub fn with_options(
        path: impl Into<PathBuf>,
        limit: u64,
        keep: u32,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            path: path.into(),
            limit,
            keep,
            file: None,
            size: 0,
            retry_rotation_at: None,
            clock,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// The paths of the rotated predecessors, newest first (`path.1`, `path.2`, ...), whether or not they exist.
    pub fn rotated_paths(&self) -> Vec<PathBuf> {
        (1..=self.keep).map(|i| numbered(&self.path, i)).collect()
    }

    /// Appends `line` and the line terminator. Never panics; on failure the handle is closed and the error returned,
    /// and the next call tries again.
    pub fn write_line(&mut self, line: &str) -> io::Result<()> {
        let mut bytes = Vec::with_capacity(line.len() + LINE_END.len());
        bytes.extend_from_slice(line.as_bytes());
        bytes.extend_from_slice(LINE_END.as_bytes());
        let result = self.write_bytes(&bytes);
        if result.is_err() {
            self.close();
        }
        result
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.open()?;
        let len = bytes.len() as u64;
        let due = self
            .retry_rotation_at
            .is_none_or(|at| self.clock.now() >= at);
        if self.size > 0 && self.size.saturating_add(len) > self.limit && due {
            self.rotate()?;
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("log file is not open"))?;
        file.write_all(bytes)?;
        self.size = self.size.saturating_add(len);
        Ok(())
    }

    /// Hands anything buffered to the operating system. Lines are never buffered here, so this only reports a closed
    /// or failed handle; kept for parity with the C# API.
    pub fn flush(&mut self) -> io::Result<()> {
        let result = match self.file.as_mut() {
            Some(file) => file.flush(),
            None => Ok(()),
        };
        if result.is_err() {
            self.close();
        }
        result
    }

    /// Forces the written data to the storage device (`fsync`/`FlushFileBuffers`).
    pub fn sync(&mut self) -> io::Result<()> {
        let result = match self.file.as_mut() {
            Some(file) => file.sync_data(),
            None => Ok(()),
        };
        if result.is_err() {
            self.close();
        }
        result
    }

    /// Closes the handle; the next write reopens the file.
    pub fn close(&mut self) {
        self.file = None;
    }

    fn open(&mut self) -> io::Result<()> {
        if self.file.is_some() {
            return Ok(());
        }
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(&self.path)?;
        let mut size = file.metadata()?.len();
        if size > 0 {
            // Repair a torn last line so the next line starts on its own.
            file.seek(SeekFrom::End(-1))?;
            let mut last = [0u8; 1];
            file.read_exact(&mut last)?;
            if last[0] != b'\n' {
                file.write_all(LINE_END.as_bytes())?;
                size = size.saturating_add(LINE_END.len() as u64);
            }
        }
        self.size = size;
        self.file = Some(file);
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.close();
        match self.shift() {
            Ok(()) => self.retry_rotation_at = None,
            Err(_) => {
                self.retry_rotation_at = Some(self.clock.now().saturating_add(ROTATION_RETRY))
            }
        }
        self.open()
    }

    /// path.(keep-1) → path.keep, ..., path → path.1 (or, with keep = 0, removes path).
    fn shift(&self) -> io::Result<()> {
        if self.keep == 0 {
            return remove_if_exists(&self.path);
        }
        remove_if_exists(&numbered(&self.path, self.keep))?;
        for i in (1..self.keep).rev() {
            let from = numbered(&self.path, i);
            if from.exists() {
                fs::rename(&from, numbered(&self.path, i + 1))?;
            }
        }
        fs::rename(&self.path, numbered(&self.path, 1))
    }
}

fn numbered(path: &Path, n: u32) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{n}"));
    PathBuf::from(name)
}

fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            clear_read_only(path);
            fs::remove_file(path)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// The C# version cleared the attributes (read-only) of the old predecessor before deleting it. Windows only: there the
/// read-only flag is a file attribute and clearing it grants nobody anything.
#[cfg(windows)]
#[allow(
    clippy::permissions_set_readonly_false,
    reason = "Windows read-only attribute, not Unix mode bits"
)]
fn clear_read_only(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut permissions = meta.permissions();
        if permissions.readonly() {
            permissions.set_readonly(false);
            let _ = fs::set_permissions(path, permissions);
        }
    }
}

#[cfg(not(windows))]
fn clear_read_only(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FakeClock;
    use time::macros::datetime;

    fn len(path: &Path) -> u64 {
        fs::metadata(path).map(|m| m.len()).unwrap_or(0)
    }

    /// C# DiagnosticsTests.Rotating_file_bounds_both_files
    #[test]
    fn rotating_file_bounds_both_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.log");
        {
            let mut file = RotatingFile::new(&path, 4096);
            for i in 0..500 {
                file.write_line(&format!("{}{}", "a".repeat(100), i))
                    .unwrap();
            }
        }
        assert!(len(&path) <= 4096);
        let previous = numbered(&path, 1);
        assert!(previous.exists());
        assert!(len(&previous) <= 4096);
    }

    #[test]
    fn keeps_the_requested_number_of_predecessors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("y.log");
        let clock = Arc::new(FakeClock::new(datetime!(2026-12-16 03:00:00 UTC)));
        let mut file = RotatingFile::with_options(&path, 256, 3, clock);
        for i in 0..200 {
            file.write_line(&format!("line {i:04} {}", "b".repeat(40)))
                .unwrap();
        }
        let rotated = file.rotated_paths();
        assert_eq!(rotated.len(), 3);
        for p in rotated.iter().chain(std::iter::once(&path)) {
            assert!(p.exists(), "{}", p.display());
            assert!(len(p) <= 256);
        }
        assert!(!numbered(&path, 4).exists());
        // Newest first: the last line is in the live file, older lines in .1, .2, .3 in that order.
        let live = fs::read_to_string(&path).unwrap();
        assert!(live.contains("line 0199"));
        let first_of = |p: &Path| {
            fs::read_to_string(p)
                .unwrap()
                .lines()
                .next()
                .unwrap_or("")
                .to_owned()
        };
        assert!(first_of(&rotated[0]) > first_of(&rotated[1]));
        assert!(first_of(&rotated[1]) > first_of(&rotated[2]));
    }

    #[test]
    fn keep_zero_starts_afresh() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("z.log");
        let mut file = RotatingFile::with_options(&path, 64, 0, Arc::new(SystemClock));
        for i in 0..20 {
            file.write_line(&format!("entry {i}")).unwrap();
        }
        assert!(len(&path) <= 64);
        assert!(!numbered(&path, 1).exists());
        assert!(fs::read_to_string(&path).unwrap().contains("entry 19"));
    }

    #[test]
    fn lines_use_lf_and_survive_without_flush() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lf.log");
        let mut file = RotatingFile::new(&path, 1024);
        file.write_line("one").unwrap();
        file.write_line("two").unwrap();
        // No flush and the handle is still open: the bytes are already with the operating system.
        assert_eq!(fs::read(&path).unwrap(), b"one\ntwo\n");
        file.flush().unwrap();
        file.sync().unwrap();
    }

    #[test]
    fn a_torn_last_line_is_closed_before_appending() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("torn.log");
        fs::write(&path, b"complete\r\ntorn-half").unwrap();
        let mut file = RotatingFile::new(&path, 1024);
        file.write_line("next").unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "complete\r\ntorn-half\nnext\n"
        );
    }

    #[test]
    fn existing_size_counts_towards_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.log");
        fs::write(&path, "x".repeat(90) + "\r\n").unwrap();
        let mut file = RotatingFile::new(&path, 100);
        file.write_line("0123456789").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "0123456789\n");
        assert_eq!(len(&numbered(&path, 1)), 92);
    }

    #[test]
    fn a_failed_write_returns_an_error_and_recovers() {
        let dir = tempfile::tempdir().unwrap();
        // The parent "directory" is a file: creating the log fails.
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"").unwrap();
        let mut file = RotatingFile::new(blocker.join("x.log"), 1024);
        assert!(file.write_line("lost").is_err());
        assert!(file.flush().is_ok());
        fs::remove_file(&blocker).unwrap();
        file.write_line("kept").unwrap();
        assert_eq!(fs::read_to_string(blocker.join("x.log")).unwrap(), "kept\n");
    }

    #[test]
    fn a_failed_rotation_is_retried_later() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("r.log");
        let clock = Arc::new(FakeClock::new(datetime!(2026-12-16 03:00:00 UTC)));
        // A directory where the predecessor should go makes the rotation fail.
        let previous = numbered(&path, 1);
        fs::create_dir(&previous).unwrap();
        let mut file = RotatingFile::with_options(&path, 32, 1, clock.clone());
        for _ in 0..4 {
            file.write_line("0123456789").unwrap();
        }
        // Rotation failed: writing went on into the live file.
        assert_eq!(len(&path), 44);
        fs::remove_dir(&previous).unwrap();
        file.write_line("0123456789").unwrap();
        assert_eq!(len(&path), 55, "no retry before the back-off ends");
        clock.advance(ROTATION_RETRY);
        file.write_line("0123456789").unwrap();
        assert_eq!(len(&path), 11);
        assert_eq!(len(&previous), 55);
    }
}
