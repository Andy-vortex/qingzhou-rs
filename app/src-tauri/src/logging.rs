//! The shell's own log file, so a failed start can point the user somewhere and the
//! diagnostics have something to read. Kept small: one file of at most [`MAX_BYTES`], the
//! previous one kept as `shell.log.1`.
//!
//! Nothing secret is logged: requests and responses are never written, only what the shell
//! itself decides and why.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Must match `identifier` in `tauri.conf.json` (checked by a test): the shell's data lives
/// under this name in the user's local application data folder.
pub const APP_IDENTIFIER: &str = "app.qingzhou.desktop";
const FILE_NAME: &str = "shell.log";
/// Size at which the log starts over (the previous file is kept once).
pub const MAX_BYTES: u64 = 1024 * 1024;

struct FileLogger {
    path: PathBuf,
    file: Mutex<Option<File>>,
}

impl FileLogger {
    fn open(path: &Path) -> Option<File> {
        OpenOptions::new().create(true).append(true).open(path).ok()
    }

    fn rotate_if_full(&self, file: &mut Option<File>) {
        let full = file
            .as_ref()
            .and_then(|f| f.metadata().ok())
            .is_some_and(|m| m.len() >= MAX_BYTES);
        if full {
            *file = None;
            let _ = fs::rename(&self.path, self.path.with_extension("log.1"));
            *file = Self::open(&self.path);
        }
    }
}

impl log::Log for FileLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Info
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let line = format!(
            "{ms} {:<5} {}: {}\n",
            record.level(),
            record.target(),
            record.args()
        );
        let mut file = self
            .file
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.rotate_if_full(&mut file);
        if let Some(f) = file.as_mut() {
            let _ = f.write_all(line.as_bytes());
        }
    }

    fn flush(&self) {
        let mut file = self
            .file
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(f) = file.as_mut() {
            let _ = f.flush();
        }
    }
}

/// Where the log goes: `<local app data>\app.qingzhou.desktop\logs\shell.log`.
pub fn log_path() -> Option<PathBuf> {
    Some(
        crate::sys::local_app_data()?
            .join(APP_IDENTIFIER)
            .join("logs")
            .join(FILE_NAME),
    )
}

/// Installs the file logger. Returns the log file's path, or `None` when no log can be kept
/// (the shell then runs without one).
pub fn init() -> Option<PathBuf> {
    let path = log_path()?;
    fs::create_dir_all(path.parent()?).ok()?;
    let file = FileLogger::open(&path)?;
    let logger = FileLogger {
        path: path.clone(),
        file: Mutex::new(Some(file)),
    };
    log::set_boxed_logger(Box::new(logger)).ok()?;
    log::set_max_level(log::LevelFilter::Info);
    Some(path)
}

/// Most characters of a crash message kept in the log.
const PANIC_MESSAGE_MAX_CHARS: usize = 300;

/// The log line for a crash: where it happened and what the message said, with the account's
/// name and its profile folder replaced (`scrub`), cut to [`PANIC_MESSAGE_MAX_CHARS`].
pub fn panic_line(location: Option<(&str, u32)>, message: &str, scrub: &[String]) -> String {
    let mut text: String = message.chars().take(PANIC_MESSAGE_MAX_CHARS).collect();
    // Longest first, so a profile path is replaced before the user name inside it.
    let mut terms: Vec<&String> = scrub.iter().filter(|s| s.chars().count() >= 2).collect();
    terms.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for term in terms {
        text = replace_ignore_case(&text, term, "<user>");
    }
    let place = location.map_or_else(|| "unknown place".to_owned(), |(f, l)| format!("{f}:{l}"));
    format!(
        "the interface crashed at {place}: {}",
        text.replace(['\r', '\n'], " ")
    )
}

fn replace_ignore_case(text: &str, term: &str, with: &str) -> String {
    let lower_text = text.to_lowercase();
    let lower_term = term.to_lowercase();
    // Lower-casing can change lengths outside ASCII; then only exact matches are replaced.
    if lower_text.len() != text.len() || lower_term.len() != term.len() {
        return text.replace(term, with);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = 0;
    while let Some(found) = lower_text.get(rest..).and_then(|t| t.find(&lower_term)) {
        let start = rest + found;
        out.push_str(text.get(rest..start).unwrap_or_default());
        out.push_str(with);
        rest = start + term.len();
    }
    out.push_str(text.get(rest..).unwrap_or_default());
    out
}

/// What identifies the account in a message: its name and its profile folder.
fn account_terms() -> Vec<String> {
    ["USERNAME", "USERPROFILE"]
        .iter()
        .filter_map(|name| std::env::var(name).ok())
        .filter(|value| !value.is_empty())
        .collect()
}

/// Writes a crash of the interface into `shell.log` (location and message, the account's name
/// and folder removed), then lets the default handling go on: the process ends as before and
/// Windows restarts it (see `sys::register_restart_after_crash`).
pub fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let message = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_default();
        let location = info.location().map(|l| (l.file(), l.line()));
        log::error!("{}", panic_line(location, &message, &account_terms()));
        log::logger().flush();
        previous(info);
    }));
}

/// The last `max_bytes` (at most) of the log, for a diagnostics package: whole lines only,
/// starting after the first line break inside the cut, on a UTF-8 character boundary. When the
/// current file is shorter, the end of the previous one (`shell.log.1`) comes first. `None`
/// when nothing can be read.
pub fn tail(path: &Path, max_bytes: usize) -> Option<String> {
    let current = read_tail(path, max_bytes);
    let have = current.as_ref().map_or(0, Vec::len);
    let earlier = if have < max_bytes {
        read_tail(&path.with_extension("log.1"), max_bytes - have)
    } else {
        None
    };
    if current.is_none() && earlier.is_none() {
        return None;
    }
    let mut bytes = earlier.map(|e| whole_lines(&e)).unwrap_or_default();
    if let Some(c) = current {
        let complete = if have >= max_bytes {
            whole_lines(&c)
        } else {
            c
        };
        bytes.extend_from_slice(&complete);
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    // Replacement characters for damaged bytes may lengthen it: keep the newest part.
    if text.len() <= max_bytes {
        return Some(text);
    }
    let mut start = text.len() - max_bytes;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text.get(start..).map(str::to_owned)
}

/// Reads at most the last `max` bytes of a file.
fn read_tail(path: &Path, max: usize) -> Option<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let take = len.min(max as u64);
    file.seek(SeekFrom::Start(len - take)).ok()?;
    let mut bytes = Vec::with_capacity(usize::try_from(take).ok()?);
    file.take(take).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

/// Drops a partial first line (everything up to and including the first `\n`), which also
/// drops a character cut in half at the start.
fn whole_lines(bytes: &[u8]) -> Vec<u8> {
    match bytes.iter().position(|&b| b == b'\n') {
        Some(end) => bytes.get(end + 1..).unwrap_or_default().to_vec(),
        None => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_matches_the_tauri_configuration() {
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap_or_default();
        assert_eq!(conf["identifier"], APP_IDENTIFIER);
    }

    #[test]
    fn the_log_rotates_when_full() {
        let dir = std::env::temp_dir().join(format!(
            "qz-shell-log-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        assert!(fs::create_dir_all(&dir).is_ok());
        let path = dir.join(FILE_NAME);
        let logger = FileLogger {
            path: path.clone(),
            file: Mutex::new(FileLogger::open(&path)),
        };
        let big = "x".repeat(4096);
        for _ in 0..(MAX_BYTES / 4096 + 2) {
            log::Log::log(
                &logger,
                &log::Record::builder()
                    .level(log::Level::Info)
                    .args(format_args!("{big}"))
                    .build(),
            );
        }
        log::Log::flush(&logger);
        let current = fs::metadata(&path).map(|m| m.len()).unwrap_or(u64::MAX);
        let previous = fs::metadata(path.with_extension("log.1")).map(|m| m.len());
        assert!(current < MAX_BYTES, "{current}");
        assert!(previous.is_ok_and(|len| len >= MAX_BYTES));
        // Debug lines are not written.
        assert!(!log::Log::enabled(
            &logger,
            &log::Metadata::builder().level(log::Level::Debug).build()
        ));
        drop(logger);
        let _ = fs::remove_dir_all(&dir);
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "qz-shell-log-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        assert!(fs::create_dir_all(&dir).is_ok());
        dir
    }

    #[test]
    fn a_crash_line_names_the_place_without_the_account() {
        let scrub = vec![
            "Alice".to_owned(),
            r"C:\Users\Alice".to_owned(),
            "x".to_owned(),
        ];
        let line = panic_line(
            Some(("src\\tray.rs", 42)),
            "cannot open C:\\Users\\ALICE\\AppData\\file\nfor alice",
            &scrub,
        );
        assert_eq!(
            line,
            "the interface crashed at src\\tray.rs:42: cannot open <user>\\AppData\\file for <user>"
        );
        // Long messages are cut; a missing place is said so.
        let long = panic_line(None, &"长".repeat(1000), &[]);
        assert!(long.starts_with("the interface crashed at unknown place: "));
        assert_eq!(
            long.chars().filter(|c| *c == '长').count(),
            PANIC_MESSAGE_MAX_CHARS
        );
    }

    #[test]
    fn the_tail_keeps_whole_lines_within_the_limit() {
        let dir = temp_dir("tail");
        let path = dir.join(FILE_NAME);
        assert_eq!(tail(&path, 100), None);
        let lines: String = (0..50).map(|i| format!("第 {i} 行 line\n")).collect();
        assert!(fs::write(&path, lines.as_bytes()).is_ok());
        // Small enough: everything.
        assert_eq!(tail(&path, 10_000).as_deref(), Some(lines.as_str()));
        // Cut: within the limit, starting at a line, ending with the last line.
        let cut = tail(&path, 100).unwrap_or_default();
        assert!(cut.len() <= 100, "{}", cut.len());
        assert!(cut.starts_with('第'), "{cut:?}");
        assert!(cut.ends_with("第 49 行 line\n"));
        assert!(!cut.contains('\u{FFFD}'));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_short_log_is_preceded_by_the_end_of_the_previous_one() {
        let dir = temp_dir("rotated");
        let path = dir.join(FILE_NAME);
        assert!(fs::write(path.with_extension("log.1"), "旧一\n旧二\n旧三\n").is_ok());
        assert!(fs::write(&path, "新一\n").is_ok());
        let both = tail(&path, 1000).unwrap_or_default();
        assert!(both.ends_with("旧三\n新一\n"), "{both:?}");
        // Only the previous file: still read.
        assert!(fs::remove_file(&path).is_ok());
        assert!(tail(&path, 1000).is_some_and(|t| t.ends_with("旧三\n")));
        let _ = fs::remove_dir_all(&dir);
    }
}
