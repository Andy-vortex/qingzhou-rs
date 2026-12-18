//! The service's own log: what the service and the crates it uses report through `tracing`
//! (warnings and errors), written to `logs/service.log` in the data directory with the same
//! rotation as the other logs and every line cleaned like them. It goes into the diagnostics
//! package with the other log files.
//!
//! Lines are cleaned by the service's sanitizer once the service has started
//! ([`ServiceLog::use_sanitizer`]); before that, by a sanitizer with a key of its own (placeholders
//! then differ from the other logs', nothing is left uncleaned).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use qz_diag::{RotatingFile, Sanitizer};

/// The file name in the data directory's log folder.
pub const FILE_NAME: &str = "service.log";
/// Size at which the file rotates (one predecessor is kept).
const LIMIT: u64 = 1024 * 1024;

/// The log file and the sanitizer that cleans its lines.
#[derive(Clone)]
pub struct ServiceLog {
    inner: Arc<Inner>,
}

struct Inner {
    file: Mutex<RotatingFile>,
    sanitizer: Mutex<Arc<Sanitizer>>,
}

impl std::fmt::Debug for ServiceLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServiceLog")
    }
}

impl ServiceLog {
    /// A log in `log_dir`.
    pub fn new(log_dir: &Path) -> Self {
        let mut key = [0u8; qz_diag::sanitize::LABEL_KEY_BYTES];
        let _ = getrandom::fill(&mut key);
        Self {
            inner: Arc::new(Inner {
                file: Mutex::new(RotatingFile::new(log_dir.join(FILE_NAME), LIMIT)),
                sanitizer: Mutex::new(Arc::new(Sanitizer::new(key))),
            }),
        }
    }

    /// Cleans the following lines with `sanitizer` (the service's, once it started).
    pub fn use_sanitizer(&self, sanitizer: Arc<Sanitizer>) {
        *crate::util::lock(&self.inner.sanitizer) = sanitizer;
    }

    /// Writes one entry: each line cleaned, control characters other than tabs dropped.
    pub fn write(&self, text: &str) {
        let sanitizer = crate::util::lock(&self.inner.sanitizer).clone();
        let mut file = crate::util::lock(&self.inner.file);
        for line in text.lines() {
            let plain: String = line
                .chars()
                .filter(|c| *c == '\t' || !c.is_control())
                .collect();
            if plain.trim().is_empty() {
                continue;
            }
            let _ = file.write_line(&sanitizer.clean(&plain));
        }
        let _ = file.flush();
    }

    /// The file and its rotated predecessor (for the diagnostics package).
    pub fn file_paths(&self) -> Vec<PathBuf> {
        let file = crate::util::lock(&self.inner.file);
        std::iter::once(file.path().to_path_buf())
            .chain(file.rotated_paths())
            .collect()
    }

    /// Installs this log as the process's `tracing` output (warnings and errors). Only the first
    /// call in a process takes effect.
    pub fn install(&self) {
        let writer = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(move || EntryWriter {
                log: writer.clone(),
                buf: Vec::new(),
            })
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
    }
}

/// Collects one formatted entry and writes it, cleaned, when dropped.
struct EntryWriter {
    log: ServiceLog,
    buf: Vec<u8>,
}

impl Write for EntryWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        // An entry is small; a runaway one is cut.
        let room = (64 * 1024usize).saturating_sub(self.buf.len());
        self.buf
            .extend_from_slice(data.get(..data.len().min(room)).unwrap_or_default());
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for EntryWriter {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            self.log.write(&String::from_utf8_lossy(&self.buf));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_cleaned_and_rotated_files_listed() {
        let dir = std::env::temp_dir().join(format!("qz-service-it-log-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = ServiceLog::new(&dir);
        let mut key = [7u8; qz_diag::sanitize::LABEL_KEY_BYTES];
        key[0] = 1;
        let sanitizer = Arc::new(Sanitizer::new(key));
        log.use_sanitizer(sanitizer);
        log.write("WARN 连接 203.0.113.80 失败 password=fake-pass-77\u{1b}[0m\n\n第二行");
        let text = std::fs::read_to_string(dir.join(FILE_NAME)).unwrap();
        assert!(!text.contains("fake-pass-77"), "{text}");
        assert!(!text.contains('\u{1b}'));
        assert_eq!(text.lines().count(), 2, "{text}");
        assert_eq!(log.file_paths()[0], dir.join(FILE_NAME));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
