//! The diagnostic bundle: a zip with everything needed to analyse a problem, every byte of it sanitized.
//!
//! Entries (the same list as the C# `AppHost.ExportDiagnostics`):
//!
//! | entry | content |
//! |---|---|
//! | `status.json` | `app`, `core`, `os` versions, the caller's status fields, `lines` (line summaries without secrets) and `preferences` |
//! | `core-tail.log` | the core log's last lines ([`crate::CoreLog::tail`]) |
//! | `activity.log` | the activity rows ([`crate::CoreLog::display`]) |
//! | `self-test.json` | the last self-test the caller ran, cleaned like the other JSON entries; absent when none ran |
//! | `logs/<file>` | each log file the caller lists, normally `events.jsonl`, `events.jsonl.1`, `core.log`, `core.log.1`; missing ones are skipped |
//! | `config-sanitized.json` or `config-error.txt` | the configuration the caller built with placeholder secrets, or why it could not be built; absent when the caller passes none |
//! | `ui-log.txt` | the end of the interface's own log, when the interface sent it (control characters dropped, each line cleaned) |
//!
//! Differences from the C# bundle: the line summaries and the preferences are part of `status.json`; every JSON entry is
//! cleaned structurally ([`Sanitizer::clean_json`]), so server addresses, exit IPs and values under secret-looking keys
//! are replaced by placeholders; `events.jsonl` lines are cleaned as JSON, other log lines as text.

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{Map, Value};
use time::OffsetDateTime;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipWriter};

use crate::clock::{Clock, format_file_stamp};
use crate::sanitize::Sanitizer;

pub const ENTRY_STATUS: &str = "status.json";
pub const ENTRY_CORE_TAIL: &str = "core-tail.log";
pub const ENTRY_ACTIVITY: &str = "activity.log";
pub const ENTRY_SELF_TEST: &str = "self-test.json";
pub const ENTRY_LOGS_DIR: &str = "logs/";
pub const ENTRY_CONFIG: &str = "config-sanitized.json";
pub const ENTRY_CONFIG_ERROR: &str = "config-error.txt";
pub const ENTRY_UI_LOG: &str = "ui-log.txt";
/// Bundle file names are `轻舟诊断-yyyyMMdd-HHmmss.zip` (the C# name).
pub const BUNDLE_FILE_PREFIX: &str = "轻舟诊断-";
/// Kind of the event recorded after an export (the C# value).
pub const DIAGNOSTICS_EVENT_KIND: &str = "diagnostics";
/// At most this much of each log file goes into the bundle (its end, where the recent lines are).
pub const MAX_LOG_BYTES: u64 = 8 * 1024 * 1024;

/// The message of the event recorded after an export (the C# text).
pub fn exported_event_message(file_name: &str) -> String {
    format!("已导出诊断包：{file_name}")
}

/// `轻舟诊断-yyyyMMdd-HHmmss.zip` for the given local time. Contains nothing from the user's lines.
pub fn bundle_file_name(at: OffsetDateTime) -> String {
    format!("{BUNDLE_FILE_PREFIX}{}.zip", format_file_stamp(at))
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct VersionInfo {
    pub app: String,
    pub core: String,
    pub os: String,
}

/// What the bundle says about one line. There is no field for a password, key or UUID: summaries cannot carry them.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LineSummary {
    pub id: String,
    pub name: String,
    /// Protocol or line type (`wireguard`, `hysteria2`, `vless`, ...).
    pub protocol: String,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub server_name: Option<String>,
    /// Whether a certificate or public key is pinned.
    pub pinned: bool,
    /// Whether every credential the line needs is present.
    pub secret_set: bool,
}

#[derive(Debug, Clone)]
pub enum ConfigSnapshot {
    /// A configuration built with placeholder secrets.
    Built(Value),
    /// Why the configuration could not be built.
    Error(String),
}

/// Everything the bundle is made of. Nothing in here needs to be sanitized by the caller; all of it is cleaned again.
#[derive(Debug, Clone, Default)]
pub struct BundleInput {
    pub version: VersionInfo,
    /// Session state and counters; an object's fields are merged into `status.json`, anything else goes under `status`.
    pub status: Value,
    pub lines: Vec<LineSummary>,
    pub preferences: Value,
    pub core_tail: Vec<String>,
    pub activity: Vec<String>,
    pub log_files: Vec<PathBuf>,
    pub config: Option<ConfigSnapshot>,
    /// The last self-test, as JSON (cleaned like `status.json`).
    pub self_test: Option<Value>,
    /// The end of the interface's own log, as the interface sent it: untrusted text, never parsed. Control
    /// characters other than tabs and line ends are dropped and every line is cleaned like a log line.
    pub ui_log: Option<String>,
}

#[derive(Debug)]
pub enum BundleError {
    Io(io::Error),
    Zip(zip::result::ZipError),
    Json(serde_json::Error),
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BundleError::Io(e) => write!(f, "诊断包写入失败：{e}"),
            BundleError::Zip(e) => write!(f, "诊断包写入失败：{e}"),
            BundleError::Json(e) => write!(f, "诊断包内容生成失败：{e}"),
        }
    }
}

impl std::error::Error for BundleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            BundleError::Io(e) => Some(e),
            BundleError::Zip(e) => Some(e),
            BundleError::Json(e) => Some(e),
        }
    }
}

impl From<io::Error> for BundleError {
    fn from(e: io::Error) -> Self {
        BundleError::Io(e)
    }
}

impl From<zip::result::ZipError> for BundleError {
    fn from(e: zip::result::ZipError) -> Self {
        BundleError::Zip(e)
    }
}

impl From<serde_json::Error> for BundleError {
    fn from(e: serde_json::Error) -> Self {
        BundleError::Json(e)
    }
}

/// A zip entry name made only of `A-Z a-z 0-9 . _ -`, at most 100 characters, never `.`/`..`-led.
pub fn safe_entry_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(100)
        .collect();
    while out.starts_with('.') {
        out.remove(0);
    }
    if out.is_empty() {
        "log".to_owned()
    } else {
        out
    }
}

fn status_json(input: &BundleInput, sanitizer: &Sanitizer) -> Result<String, BundleError> {
    const RESERVED: [&str; 5] = ["app", "core", "os", "lines", "preferences"];
    let mut map = Map::new();
    map.insert("app".into(), Value::String(input.version.app.clone()));
    map.insert("core".into(), Value::String(input.version.core.clone()));
    map.insert("os".into(), Value::String(input.version.os.clone()));
    match &input.status {
        Value::Object(fields) => {
            for (k, v) in fields {
                if !RESERVED.contains(&k.as_str()) {
                    map.insert(k.clone(), v.clone());
                }
            }
        }
        Value::Null => {}
        other => {
            map.insert("status".into(), other.clone());
        }
    }
    map.insert("lines".into(), serde_json::to_value(&input.lines)?);
    map.insert("preferences".into(), input.preferences.clone());
    Ok(serde_json::to_string_pretty(
        &sanitizer.clean_json(&Value::Object(map)),
    )?)
}

/// Reads the last `MAX_LOG_BYTES` of a file (starting at a line boundary when cut), `None` if it does not exist.
/// The interface's log as it goes into the bundle: line ends unified, control characters (other than tabs) and
/// bidirectional formatting characters dropped, each line cleaned.
fn ui_log_text(text: &str, sanitizer: &Sanitizer) -> String {
    text.split('\n')
        .map(|line| {
            let plain: String = line
                .chars()
                .filter(|c| {
                    (*c == '\t' || !c.is_control())
                        && !matches!(c, '\u{200e}' | '\u{200f}' | '\u{061c}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
                })
                .collect();
            sanitizer.clean(&plain)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn read_log(path: &Path) -> io::Result<Option<String>> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let len = file.metadata()?.len();
    let cut = len > MAX_LOG_BYTES;
    if cut {
        file.seek(SeekFrom::Start(len - MAX_LOG_BYTES))?;
    }
    let mut bytes = Vec::new();
    file.take(MAX_LOG_BYTES).read_to_end(&mut bytes)?;
    if cut {
        let start = bytes
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |i| i + 1);
        bytes.drain(..start);
    }
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

fn clean_log(text: &str, as_json: bool, sanitizer: &Sanitizer) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        out.push_str(&if as_json {
            sanitizer.clean_json_text(line)
        } else {
            sanitizer.clean(line)
        });
        out.push('\n');
    }
    out
}

fn zip_time(at: OffsetDateTime) -> DateTime {
    let year = u16::try_from(at.year()).unwrap_or(1980);
    DateTime::from_date_and_time(
        year,
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
    )
    .unwrap_or_default()
}

/// Writes the bundle into `writer` and returns it. Every entry is sanitized.
pub fn write_bundle<W: Write + Seek>(
    writer: W,
    input: &BundleInput,
    sanitizer: &Sanitizer,
    clock: &dyn Clock,
) -> Result<W, BundleError> {
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(zip_time(clock.now()));
    let mut zip = ZipWriter::new(writer);
    let add = |zip: &mut ZipWriter<W>, name: &str, text: &str| -> Result<(), BundleError> {
        zip.start_file(name, options)?;
        zip.write_all(text.as_bytes())?;
        Ok(())
    };

    add(&mut zip, ENTRY_STATUS, &status_json(input, sanitizer)?)?;
    let tail: Vec<String> = input.core_tail.iter().map(|l| sanitizer.clean(l)).collect();
    add(&mut zip, ENTRY_CORE_TAIL, &tail.join("\n"))?;
    let activity: Vec<String> = input.activity.iter().map(|l| sanitizer.clean(l)).collect();
    add(&mut zip, ENTRY_ACTIVITY, &activity.join("\n"))?;
    if let Some(report) = &input.self_test {
        add(
            &mut zip,
            ENTRY_SELF_TEST,
            &serde_json::to_string_pretty(&sanitizer.clean_json(report))?,
        )?;
    }

    let mut used = HashSet::new();
    for path in &input.log_files {
        let Some(text) = read_log(path)? else {
            continue;
        };
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let base = safe_entry_name(&file_name);
        let mut entry = base.clone();
        let mut n = 2;
        while !used.insert(entry.clone()) {
            entry = format!("{base}-{n}");
            n += 1;
        }
        let as_json = file_name.contains(".jsonl");
        add(
            &mut zip,
            &format!("{ENTRY_LOGS_DIR}{entry}"),
            &clean_log(&text, as_json, sanitizer),
        )?;
    }

    match &input.config {
        Some(ConfigSnapshot::Built(config)) => {
            add(
                &mut zip,
                ENTRY_CONFIG,
                &serde_json::to_string_pretty(&sanitizer.clean_json(config))?,
            )?;
        }
        Some(ConfigSnapshot::Error(message)) => {
            add(&mut zip, ENTRY_CONFIG_ERROR, &sanitizer.clean(message))?
        }
        None => {}
    }
    if let Some(ui) = &input.ui_log {
        add(&mut zip, ENTRY_UI_LOG, &ui_log_text(ui, sanitizer))?;
    }
    Ok(zip.finish()?)
}

/// A name part no other export (in this or another process) will pick at the same moment: the
/// standard library's per-instance random hash keys, mixed with the process id, a counter and
/// the time.
fn random_token() -> String {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    format!("{:016x}", h.finish())
}

/// Writes the bundle into `dir` (created if missing) as `轻舟诊断-yyyyMMdd-HHmmss.zip`, or `...-2.zip` and so on if that
/// name is taken, and returns its path. The file appears only when complete: it is written under a temporary name with a
/// random part, then given its final name with a hard link that fails instead of replacing an existing file, so exports
/// running at the same time never overwrite each other.
pub fn export_bundle(
    dir: &Path,
    input: &BundleInput,
    sanitizer: &Sanitizer,
    clock: &dyn Clock,
) -> Result<PathBuf, BundleError> {
    fs::create_dir_all(dir)?;
    let name = bundle_file_name(clock.now());
    let stem = name.trim_end_matches(".zip").to_owned();
    let temp = dir.join(format!(".{stem}.{}.partial", random_token()));
    let result = (|| -> Result<PathBuf, BundleError> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        let file = write_bundle(file, input, sanitizer, clock)?;
        file.sync_all()?;
        drop(file);
        for n in 1..=1000 {
            let target = if n == 1 {
                dir.join(&name)
            } else {
                dir.join(format!("{stem}-{n}.zip"))
            };
            match fs::hard_link(&temp, &target) {
                Ok(()) => {
                    let _ = fs::remove_file(&temp);
                    return Ok(target);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists || target.exists() => {
                    let _ = e;
                    continue;
                }
                // No hard links on this file system: a plain rename (the name was free a
                // moment ago).
                Err(_) => {
                    fs::rename(&temp, &target)?;
                    return Ok(target);
                }
            }
        }
        Err(BundleError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "too many bundles with this name",
        )))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FakeClock;
    use crate::sanitize::{SensitiveKind, Tag};
    use serde_json::json;
    use std::io::Cursor;
    use time::macros::datetime;

    const FAKE_PASSWORD: &str = "fake-home-password-0123456789abcdef";
    const FAKE_WG_KEY: &str = "aGVsbG8gd29ybGQgdGhpcyBpcyBhIGZha2Uga2V5ISE=";
    const FAKE_UUID: &str = "123e4567-e89b-12d3-a456-426614174000";

    fn clock() -> FakeClock {
        FakeClock::new(datetime!(2026-12-16 15:04:05 +08:00))
    }

    fn sanitizer() -> Sanitizer {
        let s = Sanitizer::unkeyed();
        s.set_group(
            "line-a",
            [
                (SensitiveKind::Server, "vpn.example.net"),
                (SensitiveKind::Server, "198.51.100.7"),
                (SensitiveKind::Secret, FAKE_PASSWORD),
                (SensitiveKind::Secret, FAKE_UUID),
            ],
        );
        s
    }

    fn entries(bytes: Vec<u8>) -> Vec<(String, String)> {
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
        (0..archive.len())
            .map(|i| {
                let mut file = archive.by_index(i).unwrap();
                let mut text = String::new();
                file.read_to_string(&mut text).unwrap();
                (file.name().unwrap().into_owned(), text)
            })
            .collect()
    }

    fn input(dir: &Path) -> BundleInput {
        let events = dir.join("events.jsonl");
        fs::write(
            &events,
            format!(
                "{}\r\n{}\r\n",
                json!({"at":"2026-12-16T15:00:00.0000000+08:00","kind":"settings","level":"Info","message":format!("saved line vpn.example.net {FAKE_PASSWORD}"),"data":{"server":"198.51.100.7","password":FAKE_PASSWORD}}),
                // As the C# encoder wrote it: '+' (also in the secret) escaped as a backslash-u sequence.
                "{\"at\":\"2026-12-16T15:00:01.0000000\\u002B08:00\",\"kind\":\"x\",\"level\":\"Warn\",\"message\":\"m\",\"data\":{\"k\":\"fake\\u002Dhome\\u002Dpassword\\u002D0123456789abcdef\"}}"
            ),
        )
        .unwrap();
        fs::write(
            dir.join("core.log"),
            format!(
                "+0800 2026-12-16 15:00:00 ERROR [1 0ms] dial 198.51.100.7:443 uuid={FAKE_UUID}\r\n"
            ),
        )
        .unwrap();
        BundleInput {
            version: VersionInfo {
                app: "3.0.0".into(),
                core: "1.14.2".into(),
                os: "Windows 11".into(),
            },
            status: json!({ "stage": "Connected", "exitIp": "203.0.113.50", "droppedCoreLines": 0, "app": "spoofed" }),
            lines: vec![LineSummary {
                id: "line-a".into(),
                name: "线路 A <测试>".into(),
                protocol: "vless".into(),
                server: Some("vpn.example.net".into()),
                port: Some(443),
                server_name: Some("cdn.example.org".into()),
                pinned: true,
                secret_set: true,
            }],
            preferences: json!({ "hotSwitch": true, "directPrograms": ["tool.exe"], "subscriptionUrl": "https://sub.example.org/s?token=abcdef123456", "password": FAKE_PASSWORD }),
            core_tail: vec![format!(
                "+0800 ERROR [1 0ms] to vpn.example.net with key {FAKE_WG_KEY}"
            )],
            activity: vec!["15:00:00   线路 A   198.51.100.7:443   默认线路".into()],
            log_files: vec![
                events,
                dir.join("events.jsonl.1"),
                dir.join("core.log"),
                dir.join("core.log.1"),
            ],
            config: Some(ConfigSnapshot::Built(json!({
                "outbounds": [{ "type": "vless", "server": "198.51.100.7", "server_port": 443, "uuid": FAKE_UUID,
                                "tls": { "server_name": "vpn.example.net", "reality": { "public_key": FAKE_WG_KEY, "short_id": "0123abcd" } } }],
                "experimental": { "clash_api": { "secret": "controller-secret-0123456789abcdef" } }
            }))),
            self_test: Some(json!({
                "passed": false,
                "items": [{ "check": "config", "outcome": "failed",
                            "summary": "core refused the line on vpn.example.net",
                            "details": [format!("server 198.51.100.7 password {FAKE_PASSWORD}")] }]
            })),
            ui_log: Some(format!(
                "12:00:01 界面 连接 vpn.example.net\r\n12:00:02 \u{1b}[31mpassword={FAKE_PASSWORD}\u{202e}\u{7}\n"
            )),
        }
    }

    #[test]
    fn bundle_has_the_csharp_entries_and_no_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let s = sanitizer();
        let bytes = write_bundle(Cursor::new(Vec::new()), &input(dir.path()), &s, &clock())
            .unwrap()
            .into_inner();
        let entries = entries(bytes);
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "status.json",
                "core-tail.log",
                "activity.log",
                "self-test.json",
                "logs/events.jsonl",
                "logs/core.log",
                "config-sanitized.json",
                "ui-log.txt"
            ]
        );
        for (name, text) in &entries {
            for secret in [
                FAKE_PASSWORD,
                FAKE_WG_KEY,
                FAKE_UUID,
                "vpn.example.net",
                "198.51.100.7",
                "203.0.113.50",
                "cdn.example.org",
                "sub.example.org",
                "abcdef123456",
                "controller-secret",
                "0123abcd",
            ] {
                assert!(!text.contains(secret), "{secret} in {name}: {text}");
            }
            if name.ends_with(".json") {
                serde_json::from_str::<Value>(text).unwrap_or_else(|e| panic!("{name}: {e}"));
            }
            if name.ends_with(".jsonl") {
                for line in text.lines() {
                    serde_json::from_str::<Value>(line)
                        .unwrap_or_else(|e| panic!("{name}: {e}: {line}"));
                }
            }
        }
        let status: Value = serde_json::from_str(&entries[0].1).unwrap();
        assert_eq!(
            status["app"], "3.0.0",
            "the caller's status cannot override the version"
        );
        assert_eq!(status["stage"], "Connected");
        let vpn = s.label_text(Tag::Server, "vpn.example.net");
        let ip = s.label_text(Tag::Server, "198.51.100.7");
        assert_eq!(status["lines"][0]["server"], vpn.as_str());
        assert_eq!(status["lines"][0]["port"], 443);
        assert_eq!(status["lines"][0]["secretSet"], true);
        assert_eq!(status["lines"][0]["name"], "线路 A <测试>");
        assert_eq!(status["preferences"]["directPrograms"][0], "tool.exe");
        // The same server has the same placeholder in every entry.
        assert!(entries[1].1.contains(&vpn));
        assert!(entries[2].1.contains(&ip));
        // The self-test is cleaned like the other entries.
        assert!(entries[3].1.contains(&vpn) && entries[3].1.contains(&ip));
        assert!(entries[4].1.contains(&ip) && entries[5].1.contains(&ip));
        let config: Value = serde_json::from_str(&entries[6].1).unwrap();
        assert_eq!(config["outbounds"][0]["server"], ip.as_str());
        // Log files are rewritten with LF line ends.
        assert!(!entries[4].1.contains('\r') && !entries[5].1.contains('\r'));
        // The interface log: untrusted text, cleaned line by line, no control characters.
        let ui = &entries[7].1;
        assert!(ui.contains(&vpn), "{ui}");
        assert!(ui.contains("12:00:01 界面 连接"));
        assert!(
            !ui.chars().any(|c| c != '\n' && c != '\t' && c.is_control()),
            "{ui:?}"
        );
        assert!(!ui.contains('\u{202e}'));
        assert_eq!(config["outbounds"][0]["server_port"], 443);
    }

    #[test]
    fn config_errors_and_missing_logs() {
        let s = sanitizer();
        let input = BundleInput {
            config: Some(ConfigSnapshot::Error(format!(
                "line vpn.example.net has no password ({FAKE_PASSWORD})"
            ))),
            log_files: vec![PathBuf::from("definitely-missing.log")],
            ..BundleInput::default()
        };
        let bytes = write_bundle(Cursor::new(Vec::new()), &input, &s, &clock())
            .unwrap()
            .into_inner();
        let entries = entries(bytes);
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "status.json",
                "core-tail.log",
                "activity.log",
                "config-error.txt"
            ]
        );
        assert_eq!(
            entries[3].1,
            format!(
                "line {} has no password ({})",
                s.label_text(Tag::Server, "vpn.example.net"),
                s.label_text(Tag::Secret, FAKE_PASSWORD)
            )
        );
    }

    #[test]
    fn export_writes_a_new_file_each_time_with_a_safe_name() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("nested").join("exports");
        let s = sanitizer();
        let c = clock();
        let first = export_bundle(&out, &input(dir.path()), &s, &c).unwrap();
        let second = export_bundle(&out, &input(dir.path()), &s, &c).unwrap();
        assert_eq!(
            first.file_name().unwrap().to_str().unwrap(),
            "轻舟诊断-20261216-150405.zip"
        );
        assert_eq!(
            second.file_name().unwrap().to_str().unwrap(),
            "轻舟诊断-20261216-150405-2.zip"
        );
        let listing: Vec<String> = fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(listing.len(), 2, "no temporary file left: {listing:?}");
        assert_eq!(exported_event_message("x.zip"), "已导出诊断包：x.zip");
        assert!(zip::ZipArchive::new(File::open(&first).unwrap()).is_ok());
    }

    #[test]
    fn exports_at_the_same_time_do_not_overwrite_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("exports");
        let input = input(dir.path());
        let s = sanitizer();
        let c = clock();
        let paths: Vec<PathBuf> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| export_bundle(&out, &input, &s, &c).unwrap()))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let mut names: Vec<String> = paths
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 4, "{names:?}");
        for p in &paths {
            assert!(zip::ZipArchive::new(File::open(p).unwrap()).is_ok());
        }
        let left = fs::read_dir(&out).unwrap().count();
        assert_eq!(left, 4, "no temporary file left");
        // The temporary names carry a random part.
        assert_ne!(random_token(), random_token());
    }

    #[test]
    fn export_failure_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"").unwrap();
        let result = export_bundle(
            &blocker.join("out"),
            &BundleInput::default(),
            &sanitizer(),
            &clock(),
        );
        assert!(matches!(result, Err(BundleError::Io(_))));
        assert!(
            result
                .err()
                .is_some_and(|e| e.to_string().starts_with("诊断包写入失败"))
        );
    }

    #[test]
    fn entry_names_are_safe() {
        assert_eq!(safe_entry_name("events.jsonl"), "events.jsonl");
        assert_eq!(
            safe_entry_name("../../evil name\\x.log"),
            "_.._evil_name_x.log"
        );
        assert_eq!(safe_entry_name("线路/A"), "___A");
        assert_eq!(safe_entry_name("..."), "log");
        assert_eq!(safe_entry_name(&"a".repeat(300)).len(), 100);
    }

    #[test]
    fn long_logs_keep_their_end() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.log");
        let mut text = String::new();
        let line = format!("{}\r\n", "z".repeat(1023));
        while (text.len() as u64) <= MAX_LOG_BYTES + 4096 {
            text.push_str(&line);
        }
        text.push_str("the last line\r\n");
        fs::write(&path, &text).unwrap();
        let read = read_log(&path).unwrap().unwrap();
        assert!(read.len() as u64 <= MAX_LOG_BYTES);
        assert!(read.starts_with('z'));
        assert!(read.ends_with("the last line\r\n"));
    }
}
