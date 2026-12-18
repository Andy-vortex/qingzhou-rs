//! Activity records, core log lines, alerts and diagnostics exports.
//!
//! Unlike the status snapshot, these carry sentences written by the service: activity entries
//! and alerts are shown as they are (activity page, alert toast, tray notification).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::ids::{ExportId, LineId, Timestamp};
use crate::limits::{
    MAX_ACTIVITY_KINDS, MAX_ACTIVITY_PAGE, MAX_CORE_LOG_LINES, MAX_DIAGNOSTICS_BYTES,
    MAX_DIAGNOSTICS_CHUNK_BASE64, MAX_DIAGNOSTICS_CHUNK_BYTES, MAX_EXPORT_FILE_NAME_CHARS,
    MAX_LOG_LINE_CHARS, MAX_SHORT_CHARS, MAX_TEXT_CHARS,
};
use crate::status::SwitchOffer;
use crate::validate::{
    Problem, TextRule, Validate, ValidationError, check_chars, code, list, nested, opt_nested,
    opt_text, range, text, unique,
};

/// Severity of an activity entry or alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Neutral information.
    Info,
    /// Something went well (check passed, recovered).
    Ok,
    /// Needs attention.
    Warn,
    /// Traffic may be leaking or the connection is broken.
    Danger,
}

/// What an activity entry records; used for filtering and icons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    /// The service started.
    AppStarted,
    /// A connection was established.
    Connected,
    /// A connection attempt failed.
    ConnectFailed,
    /// Disconnected.
    Disconnected,
    /// The selected line changed while not connected.
    LineSelected,
    /// Switched to another line while connected.
    LineSwitched,
    /// A seamless switch fell back to a restart.
    SwitchFallback,
    /// The network changed (adapter, address, resume from sleep).
    NetworkChanged,
    /// An exit check passed.
    CheckPassed,
    /// An exit check found something worth attention.
    CheckWarning,
    /// An exit check found a danger.
    CheckFailed,
    /// A problem was repaired automatically.
    SelfHealed,
    /// An automatic repair failed.
    SelfHealFailed,
    /// The network core exited unexpectedly.
    CoreStopped,
    /// The network core was restarted after exiting.
    Reconnected,
    /// An alert was raised.
    Alert,
    /// Lines were imported.
    LinesImported,
    /// Lines were renamed, deleted, reordered or their check settings changed.
    LinesChanged,
    /// A subscription was updated (or the update failed).
    SubscriptionUpdated,
    /// Preferences or routing changed.
    SettingsChanged,
    /// The rule sets were updated (or the update failed).
    RulesUpdated,
    /// Windows ran out of ephemeral ports.
    PortsExhausted,
    /// A diagnostics package was prepared.
    DiagnosticsExported,
    /// A backup file was prepared.
    BackupExported,
    /// A backup was restored.
    BackupRestored,
    /// A restore was cut short (the service ended while writing it); told at the next start.
    RestoreInterrupted,
}

/// One entry of the activity record. The message is written and sanitized by the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ActivityEntry {
    /// Sequence number, increasing with every entry; used for paging.
    pub seq: u64,
    /// When it happened.
    pub at: Timestamp,
    /// What it records.
    pub kind: ActivityKind,
    /// Severity.
    pub level: Level,
    /// Description for the user.
    pub message: String,
}

impl Validate for ActivityEntry {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("at", &self.at)?;
        text("message", &self.message, TextRule::required(MAX_TEXT_CHARS))
    }
}

/// One page of the activity record, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ActivityPage {
    /// Entries, newest first.
    pub entries: Vec<ActivityEntry>,
    /// Pass as `before` to get the next (older) page; absent on the last page.
    pub next_before: Option<u64>,
}

impl Validate for ActivityPage {
    fn validate(&self) -> Result<(), ValidationError> {
        list("entries", &self.entries, MAX_ACTIVITY_PAGE)?;
        let ordered = self.entries.windows(2).all(|pair| match pair {
            [newer, older] => newer.seq > older.seq,
            _ => true,
        });
        if !ordered {
            return Err(
                ValidationError::new(Problem::Invalid("entries must be newest first"))
                    .at("entries"),
            );
        }
        if let (Some(next), Some(oldest)) = (self.next_before, self.entries.last())
            && next > oldest.seq
        {
            return Err(ValidationError::new(Problem::OutOfRange).at("next_before"));
        }
        Ok(())
    }
}

/// Checks an activity kind filter: at most [`MAX_ACTIVITY_KINDS`] kinds, no duplicates.
pub(crate) fn kind_filter(field: &str, kinds: &[ActivityKind]) -> Result<(), ValidationError> {
    if kinds.len() > MAX_ACTIVITY_KINDS {
        return Err(ValidationError::new(Problem::TooMany {
            max: MAX_ACTIVITY_KINDS,
            actual: kinds.len(),
        })
        .at(field));
    }
    unique(field, kinds.iter())
}

/// Level of a core log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    /// Trace.
    Trace,
    /// Debug.
    Debug,
    /// Info.
    Info,
    /// Warning.
    Warn,
    /// Error.
    Error,
    /// Fatal or panic.
    Fatal,
}

/// How a connection seen in the core log was routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RouteKind {
    /// Through a line.
    Line,
    /// Direct (real address).
    Direct,
    /// The connection failed.
    Error,
    /// Traffic of the system or of Qingzhou itself.
    System,
}

/// A connection parsed from a core log line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ConnectionInfo {
    /// How it was routed.
    pub route: RouteKind,
    /// The line used, for [`RouteKind::Line`].
    pub line_id: Option<LineId>,
    /// Destination as displayed (domain or address, with port).
    pub target: String,
    /// Why it was routed this way, written by the service (for example "国内网站").
    pub reason: Option<String>,
    /// Short error text, for [`RouteKind::Error`].
    pub error: Option<String>,
}

impl Validate for ConnectionInfo {
    fn validate(&self) -> Result<(), ValidationError> {
        opt_nested("line_id", self.line_id.as_ref())?;
        if self.line_id.is_some() != (self.route == RouteKind::Line) {
            return Err(ValidationError::new(Problem::Invalid(
                "a line id goes with the line route, and only there",
            ))
            .at("line_id"));
        }
        text("target", &self.target, TextRule::required(MAX_SHORT_CHARS))?;
        opt_text(
            "reason",
            self.reason.as_ref(),
            TextRule::required(MAX_SHORT_CHARS),
        )?;
        opt_text(
            "error",
            self.error.as_ref(),
            TextRule::required(MAX_TEXT_CHARS),
        )
    }
}

/// One line of the core log, sanitized by the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct CoreLogLine {
    /// Sequence number, increasing; pass the last one as `after` to poll for new lines.
    pub seq: u64,
    /// When the line was written, if known.
    pub at: Option<Timestamp>,
    /// Level.
    pub level: LogLevel,
    /// Sanitized text.
    pub text: String,
    /// The connection this line describes, if it describes one.
    pub connection: Option<ConnectionInfo>,
}

impl Validate for CoreLogLine {
    fn validate(&self) -> Result<(), ValidationError> {
        opt_nested("at", self.at.as_ref())?;
        text("text", &self.text, TextRule::line(MAX_LOG_LINE_CHARS))?;
        opt_nested("connection", self.connection.as_ref())
    }
}

/// Checks that core log lines are oldest first.
pub(crate) fn core_log_lines(field: &str, lines: &[CoreLogLine]) -> Result<(), ValidationError> {
    list(field, lines, MAX_CORE_LOG_LINES)?;
    let ordered = lines.windows(2).all(|pair| match pair {
        [older, newer] => older.seq < newer.seq,
        _ => true,
    });
    if ordered {
        Ok(())
    } else {
        Err(ValidationError::new(Problem::Invalid("lines must be oldest first")).at(field))
    }
}

/// The newest core log lines, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct CoreLogTail {
    /// Lines, oldest first.
    pub lines: Vec<CoreLogLine>,
    /// Lines between `after` and the first returned line were dropped because there were more
    /// than requested.
    pub skipped: bool,
}

impl Validate for CoreLogTail {
    fn validate(&self) -> Result<(), ValidationError> {
        core_log_lines("lines", &self.lines)
    }
}

/// A diagnostics package prepared by the service, ready to be downloaded in chunks.
///
/// The service keeps the package in its own storage and never writes it to a location chosen
/// or influenced by the interface. The interface reads it with `read_diagnostics_chunk`,
/// checks the SHA-256 and saves it, with the user's own permissions, where the user chooses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct DiagnosticsExport {
    /// Handle for reading the package.
    pub export_id: ExportId,
    /// Suggested file name, generated by the service: at most 128 characters, no directories,
    /// no whitespace, no characters Windows forbids in file names, no leading or trailing dot
    /// and no `..`.
    pub file_name: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// SHA-256 of the whole package, 64 lowercase hexadecimal digits.
    pub sha256: String,
}

fn safe_file_name(field: &str, value: &str) -> Result<(), ValidationError> {
    text(field, value, TextRule::required(MAX_EXPORT_FILE_NAME_CHARS))?;
    check_chars(value, false).map_err(|e| e.at(field))?;
    let chars_ok = !value.chars().any(|c| {
        matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || c.is_whitespace()
    });
    let edges_ok = !value.starts_with('.') && !value.ends_with('.') && !value.contains("..");
    if chars_ok && edges_ok {
        Ok(())
    } else {
        Err(ValidationError::new(Problem::Invalid("not a safe file name")).at(field))
    }
}

impl Validate for DiagnosticsExport {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("export_id", &self.export_id)?;
        safe_file_name("file_name", &self.file_name)?;
        range("size_bytes", self.size_bytes, 0, MAX_DIAGNOSTICS_BYTES)?;
        let hex_ok = self.sha256.len() == 64
            && self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if hex_ok {
            Ok(())
        } else {
            Err(
                ValidationError::new(Problem::Invalid("expected 64 lowercase hex digits"))
                    .at("sha256"),
            )
        }
    }
}

/// Part of a diagnostics package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct DiagnosticsChunk {
    /// The package.
    pub export_id: ExportId,
    /// Byte offset of `data` in the package.
    pub offset: u64,
    /// The bytes, standard base64 with padding; at most
    /// [`MAX_DIAGNOSTICS_CHUNK_BYTES`] bytes once decoded.
    pub data: String,
    /// This chunk ends the package.
    pub eof: bool,
}

impl DiagnosticsChunk {
    /// Builds a chunk from raw bytes.
    ///
    /// # Errors
    /// Returns [`Problem::TooLong`] when `bytes` is longer than [`MAX_DIAGNOSTICS_CHUNK_BYTES`].
    pub fn from_bytes(
        export_id: ExportId,
        offset: u64,
        bytes: &[u8],
        eof: bool,
    ) -> Result<Self, ValidationError> {
        if bytes.len() > MAX_DIAGNOSTICS_CHUNK_BYTES {
            return Err(ValidationError::new(Problem::TooLong {
                max: MAX_DIAGNOSTICS_CHUNK_BYTES,
                actual: bytes.len(),
            })
            .at("data"));
        }
        Ok(Self {
            export_id,
            offset,
            data: STANDARD.encode(bytes),
            eof,
        })
    }

    /// Decodes the bytes.
    ///
    /// # Errors
    /// Returns [`Problem::InvalidBase64`] or [`Problem::TooLong`] when `data` is not a valid
    /// chunk.
    pub fn decode_data(&self) -> Result<Vec<u8>, ValidationError> {
        if self.data.len() > MAX_DIAGNOSTICS_CHUNK_BASE64 {
            return Err(ValidationError::new(Problem::TooLong {
                max: MAX_DIAGNOSTICS_CHUNK_BASE64,
                actual: self.data.len(),
            })
            .at("data"));
        }
        STANDARD
            .decode(self.data.as_bytes())
            .map_err(|_| ValidationError::new(Problem::InvalidBase64).at("data"))
    }
}

impl Validate for DiagnosticsChunk {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("export_id", &self.export_id)?;
        let len = self.decode_data()?.len() as u64;
        if self.offset.saturating_add(len) > MAX_DIAGNOSTICS_BYTES {
            return Err(ValidationError::new(Problem::OutOfRange).at("offset"));
        }
        if len == 0 && !self.eof {
            return Err(ValidationError::new(Problem::Invalid(
                "an empty chunk must end the package",
            ))
            .at("data"));
        }
        Ok(())
    }
}

/// Something the user should notice now, beyond the status view (a toast or a banner).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Alert {
    /// Stable code, such as `EXIT_LEAK` or `RECOVERED`.
    pub code: String,
    /// Severity; [`Level::Danger`] alerts stay until the danger is over.
    pub level: Level,
    /// Title.
    pub title: String,
    /// Message.
    pub message: String,
    /// When it was raised.
    pub at: Timestamp,
    /// Another line the user can switch to right away, if one is usable.
    pub offer_switch: Option<SwitchOffer>,
    /// The line the alert is about, when it is about one (for example the line that is not
    /// set up yet, or the line a switch is offered away from).
    #[serde(default)]
    pub line_id: Option<LineId>,
}

impl Validate for Alert {
    fn validate(&self) -> Result<(), ValidationError> {
        code("code", &self.code)?;
        text("title", &self.title, TextRule::required(MAX_SHORT_CHARS))?;
        text("message", &self.message, TextRule::required(MAX_TEXT_CHARS))?;
        nested("at", &self.at)?;
        opt_nested("offer_switch", self.offer_switch.as_ref())?;
        opt_nested("line_id", self.line_id.as_ref())
    }
}
