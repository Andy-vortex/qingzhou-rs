//! Backup and restore: lines with their secrets, subscriptions, routing, settings and the
//! interface's own preferences in one file the user keeps, optionally protected by a passphrase.
//! See the crate README, "备份与恢复".

use serde::{Deserialize, Serialize};

use crate::activity::DiagnosticsExport;
use crate::ids::{PreviewId, SecretText, Timestamp};
use crate::limits::{
    MAX_BACKUP_NOTES, MAX_BACKUP_PASSPHRASE_BYTES, MAX_BACKUP_UI_BYTES, MAX_BACKUP_UI_DEPTH,
    MAX_IMPORT_TEXT_BYTES, MAX_LINES, MAX_PROGRAMS, MAX_SHORT_CHARS, MAX_SUBSCRIPTIONS,
    MAX_TEXT_CHARS, MAX_VERSION_CHARS,
};
use crate::validate::{
    Problem, TextRule, Validate, ValidationError, list, nested, opt_text, range, text, unique,
};

/// The file name extension of a backup.
pub const BACKUP_FILE_EXTENSION: &str = ".qzbackup";

/// Checks an optional passphrase: absent or empty means "no encryption"; otherwise at most
/// [`MAX_BACKUP_PASSPHRASE_BYTES`] UTF-8 bytes, used as they are (no normalisation).
pub(crate) fn check_passphrase(
    field: &str,
    value: Option<&SecretText>,
) -> Result<(), ValidationError> {
    match value {
        Some(p) if p.len() > MAX_BACKUP_PASSPHRASE_BYTES => {
            Err(ValidationError::new(Problem::TooLong {
                max: MAX_BACKUP_PASSPHRASE_BYTES,
                actual: p.len(),
            })
            .at(field))
        }
        _ => Ok(()),
    }
}

/// Nesting depth of a JSON value (a scalar is 0, `{}` is 1).
fn depth(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        serde_json::Value::Object(map) => 1 + map.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// Checks the interface's own part: compact or not, the text of one JSON object, at most
/// [`MAX_BACKUP_UI_BYTES`] bytes and [`MAX_BACKUP_UI_DEPTH`] levels deep.
pub(crate) fn check_ui(field: &str, value: Option<&String>) -> Result<(), ValidationError> {
    let Some(ui) = value else {
        return Ok(());
    };
    if ui.len() > MAX_BACKUP_UI_BYTES {
        return Err(ValidationError::new(Problem::TooLong {
            max: MAX_BACKUP_UI_BYTES,
            actual: ui.len(),
        })
        .at(field));
    }
    let parsed: Result<serde_json::Value, _> = serde_json::from_str(ui);
    match parsed {
        Ok(v @ serde_json::Value::Object(_)) if depth(&v) <= MAX_BACKUP_UI_DEPTH => Ok(()),
        _ => Err(
            ValidationError::new(Problem::Invalid("not a JSON object of at most 16 levels"))
                .at(field),
        ),
    }
}

/// What a note in a backup summary is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum BackupItemKind {
    /// A line.
    Line,
    /// A subscription.
    Subscription,
    /// A program in the routing (direct, or pinned to a line).
    Program,
    /// The chosen line.
    Selection,
    /// The routing as a whole.
    Routing,
    /// The service settings as a whole.
    Settings,
}

/// Why an item was left out of a backup or a restore, or is noted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum BackupNoteReason {
    /// The line has lost its secrets (they cannot be read on this computer).
    MissingSecrets,
    /// The line's parameters cannot be written in a form the import reads back, or the
    /// backup's entry cannot be read.
    Unreadable,
    /// Written, but reading it back gives a line that differs in some detail.
    Inexact,
    /// The subscription has no address: it is left out, its lines are kept as added by hand.
    NoSubscriptionUrl,
    /// It refers to a line that was left out.
    LineLeftOut,
    /// Restoring it would exceed the number of lines the service keeps.
    TooManyLines,
    /// Restoring it would exceed the number of subscriptions the service keeps.
    TooManySubscriptions,
    /// The program was refused by the service's routing checks.
    ProgramRefused,
    /// Saving it failed.
    SaveFailed,
    /// The line belongs to a subscription that already exists here; that subscription's lines come
    /// from its own updates.
    SubscriptionManaged,
    /// An earlier step of the restore failed, so this was not written.
    NotReached,
    /// Restored, but a value was replaced or a field dropped on the way (for example an unknown
    /// uTLS fingerprint name, replaced by `chrome`).
    ValueReplaced,
}

/// One item left out of a backup or a restore, or noted about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct BackupNote {
    /// What it is about.
    pub item: BackupItemKind,
    /// Its display name (a line or subscription name, a program name); empty for the
    /// selection.
    pub name: String,
    /// Why.
    pub reason: BackupNoteReason,
    /// The same in a plain sentence, written by the service.
    pub message: String,
}

impl Validate for BackupNote {
    fn validate(&self) -> Result<(), ValidationError> {
        text("name", &self.name, TextRule::line(MAX_SHORT_CHARS))?;
        text("message", &self.message, TextRule::required(MAX_TEXT_CHARS))
    }
}

fn count(field: &str, value: u32, max: usize) -> Result<(), ValidationError> {
    range(field, value, 0, u32::try_from(max).unwrap_or(u32::MAX))
}

/// What an exported backup holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct BackupSummary {
    /// Lines in the backup.
    pub lines: u32,
    /// Subscriptions in the backup.
    pub subscriptions: u32,
    /// Direct programs.
    pub direct_programs: u32,
    /// Programs pinned to a line.
    pub program_lines: u32,
    /// Items left out, and lines that read back with a difference.
    pub notes: Vec<BackupNote>,
}

impl Validate for BackupSummary {
    fn validate(&self) -> Result<(), ValidationError> {
        count("lines", self.lines, MAX_LINES)?;
        count("subscriptions", self.subscriptions, MAX_SUBSCRIPTIONS)?;
        count("direct_programs", self.direct_programs, MAX_PROGRAMS)?;
        count("program_lines", self.program_lines, MAX_PROGRAMS)?;
        list("notes", &self.notes, MAX_BACKUP_NOTES)
    }
}

/// A prepared backup file, read like a diagnostics package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct BackupExport {
    /// The file: read it with `read_diagnostics_chunk` using `file.export_id`. The name ends in
    /// [`BACKUP_FILE_EXTENSION`]; the size is at most [`MAX_IMPORT_TEXT_BYTES`], so that the
    /// file can be handed back whole to `preview_restore`.
    pub file: DiagnosticsExport,
    /// The file is protected by a passphrase.
    pub encrypted: bool,
    /// What it holds.
    pub summary: BackupSummary,
}

impl Validate for BackupExport {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("file", &self.file)?;
        if !self.file.file_name.ends_with(BACKUP_FILE_EXTENSION) {
            return Err(
                ValidationError::new(Problem::Invalid("not a backup file name"))
                    .at("file.file_name"),
            );
        }
        range(
            "file.size_bytes",
            self.file.size_bytes,
            0,
            MAX_IMPORT_TEXT_BYTES as u64,
        )?;
        nested("summary", &self.summary)
    }
}

/// A service setting a backup carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum BackupSetting {
    /// Theme.
    Theme,
    /// Close to the tray.
    CloseToTray,
    /// Start with Windows.
    LaunchAtLogin,
    /// Connect when Qingzhou starts.
    ConnectOnLaunch,
    /// How lines are switched.
    SwitchMode,
    /// Hide the window once connected.
    HideAfterConnect,
}

/// What restoring a backup would change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct RestoreSummary {
    /// Lines that would be added.
    pub new_lines: u32,
    /// Existing lines that would be updated (the same line in the backup: its parameters,
    /// secrets and settings are taken from the backup, its id and routing references stay).
    pub updated_lines: u32,
    /// Subscriptions that would be added.
    pub new_subscriptions: u32,
    /// Subscriptions of the backup that already exist here (same address): not added again,
    /// their names are left as they are.
    pub updated_subscriptions: u32,
    /// Direct programs after restoring; absent when the backup has no routing part (the
    /// routing is then left as it is).
    pub direct_programs: Option<u32>,
    /// Programs pinned to a line after restoring; absent as above.
    pub program_lines: Option<u32>,
    /// Entries of the current routing (direct programs and pinned programs together) that the
    /// backup's routing would replace and that are not in it.
    pub routing_removed: u32,
    /// Settings the backup sets.
    pub settings: Vec<BackupSetting>,
    /// The backup chooses a line (or chooses none) and that differs from now.
    pub changes_selection: bool,
    /// The backup carries the interface's own part.
    pub has_ui: bool,
    /// Items that would not be restored.
    pub skipped: Vec<BackupNote>,
    /// Lines that would be restored, but not exactly as the file says: one note per sentence
    /// (`item` line, `name` the line, `reason` value_replaced). Empty for a backup this program
    /// wrote.
    #[serde(default)]
    pub notices: Vec<BackupNote>,
}

impl Validate for RestoreSummary {
    fn validate(&self) -> Result<(), ValidationError> {
        count("new_lines", self.new_lines, MAX_LINES)?;
        count("updated_lines", self.updated_lines, MAX_LINES)?;
        count(
            "new_subscriptions",
            self.new_subscriptions,
            MAX_SUBSCRIPTIONS,
        )?;
        count(
            "updated_subscriptions",
            self.updated_subscriptions,
            MAX_SUBSCRIPTIONS,
        )?;
        if let Some(n) = self.direct_programs {
            count("direct_programs", n, MAX_PROGRAMS)?;
        }
        if let Some(n) = self.program_lines {
            count("program_lines", n, MAX_PROGRAMS)?;
        }
        count("routing_removed", self.routing_removed, 2 * MAX_PROGRAMS)?;
        unique("settings", self.settings.iter())?;
        list("skipped", &self.skipped, MAX_BACKUP_NOTES)?;
        list("notices", &self.notices, MAX_BACKUP_NOTES)
    }
}

/// The answer to `preview_restore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RestorePreview {
    /// The file is protected by a passphrase and none was given: ask for it and preview again.
    NeedsPassphrase {
        /// When the backup was made.
        created_at: Timestamp,
        /// The version of Qingzhou (or of the migration tool) that wrote it, if recorded.
        app_version: Option<String>,
    },
    /// Read and checked; confirm with `confirm_restore`.
    Ready {
        /// Handle for `confirm_restore`.
        restore_id: PreviewId,
        /// When the preview is dropped by the service.
        expires_at: Timestamp,
        /// The file was protected by a passphrase.
        encrypted: bool,
        /// When the backup was made.
        created_at: Timestamp,
        /// The version that wrote it, if recorded.
        app_version: Option<String>,
        /// What restoring would change.
        summary: RestoreSummary,
    },
}

fn version(field: &str, value: Option<&String>) -> Result<(), ValidationError> {
    opt_text(field, value, TextRule::required(MAX_VERSION_CHARS))
}

impl Validate for RestorePreview {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::NeedsPassphrase {
                created_at,
                app_version,
            } => {
                nested("created_at", created_at)?;
                version("app_version", app_version.as_ref())
            }
            Self::Ready {
                restore_id,
                expires_at,
                created_at,
                app_version,
                summary,
                ..
            } => {
                nested("restore_id", restore_id)?;
                nested("expires_at", expires_at)?;
                nested("created_at", created_at)?;
                version("app_version", app_version.as_ref())?;
                nested("summary", summary)
            }
        }
    }
}

/// The outcome of `confirm_restore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct RestoreResult {
    /// Lines added.
    pub added_lines: u32,
    /// Existing lines updated.
    pub updated_lines: u32,
    /// Subscriptions added.
    pub added_subscriptions: u32,
    /// Subscriptions of the backup that already existed (not added again).
    pub updated_subscriptions: u32,
    /// The routing was replaced by the backup's.
    pub routing_replaced: bool,
    /// Settings set from the backup.
    pub settings_applied: Vec<BackupSetting>,
    /// The chosen line changed.
    pub selection_changed: bool,
    /// Items that were not restored, and why.
    pub failed: Vec<BackupNote>,
    /// The interface's own part from the backup, as it was handed to `export_backup`: the
    /// text of one JSON object. Absent when the backup has none.
    pub ui: Option<String>,
}

impl Validate for RestoreResult {
    fn validate(&self) -> Result<(), ValidationError> {
        count("added_lines", self.added_lines, MAX_LINES)?;
        count("updated_lines", self.updated_lines, MAX_LINES)?;
        count(
            "added_subscriptions",
            self.added_subscriptions,
            MAX_SUBSCRIPTIONS,
        )?;
        count(
            "updated_subscriptions",
            self.updated_subscriptions,
            MAX_SUBSCRIPTIONS,
        )?;
        unique("settings_applied", self.settings_applied.iter())?;
        list("failed", &self.failed, MAX_BACKUP_NOTES)?;
        check_ui("ui", self.ui.as_ref())
    }
}

/// Checks a backup file handed over for restoring: like import text (at most
/// [`MAX_IMPORT_TEXT_BYTES`], not only whitespace, no forbidden control characters), with
/// wording of its own.
pub(crate) fn check_backup_text(field: &str, value: &SecretText) -> Result<(), ValidationError> {
    if value.len() > MAX_IMPORT_TEXT_BYTES {
        return Err(ValidationError::new(Problem::BackupTooLarge {
            max: MAX_IMPORT_TEXT_BYTES,
            actual: value.len(),
        })
        .at(field));
    }
    if value.expose().trim().is_empty() {
        return Err(ValidationError::new(Problem::EmptyBackup).at(field));
    }
    crate::validate::check_chars(value.expose(), true).map_err(|e| e.at(field))
}
