//! Top-level messages: requests, responses and events.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::access::AccessInfo;
use crate::activity::{
    ActivityEntry, ActivityKind, ActivityPage, Alert, CoreLogLine, CoreLogTail, DiagnosticsChunk,
    DiagnosticsExport, core_log_lines, kind_filter,
};
use crate::backup::{BackupExport, RestorePreview, RestoreResult};
use crate::error::{ErrorCode, ErrorInfo};
use crate::frame::{self, FrameError};
use crate::handshake::{Hello, Rejected, Welcome};
use crate::ids::{ExportId, LineId, PreviewId, RequestId, SecretText, SubscriptionId};
use crate::import::{ImportConfirmation, ImportPreview, ImportResult, ImportSource};
use crate::limits::{
    MAX_ACTIVITY_PAGE, MAX_CORE_LOG_LINES, MAX_DIAGNOSTICS_BYTES, MAX_DIAGNOSTICS_CHUNK_BYTES,
    MAX_LINES,
};
use crate::lines::{LINE_NAME, LineList, LineVerifyMode};
use crate::params::{LineFingerprints, LineParams, LineParamsUpdate};
use crate::prefs::{AppInfo, PreferencesPatch, PreferencesView};
use crate::routing::{Routing, RoutingSuggestion, RoutingUpdate, RunningPrograms};
use crate::selftest::SelfTestReport;
use crate::status::StatusSnapshot;
use crate::validate::{
    Problem, Validate, ValidationError, nested, opt_nested, range, text, unique,
};

/// An operation requested by the interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Liveness check. Answer: [`Response::Pong`].
    Ping,
    /// Read the status snapshot. Answer: [`Response::Status`].
    GetStatus,
    /// Read versions and rule-set state. Answer: [`Response::AppInfo`].
    GetAppInfo,
    /// Connect with the selected line. Answer: [`Response::Ack`] once the attempt has started;
    /// progress arrives as status events.
    Connect,
    /// Disconnect, or cancel a connection attempt. Answer: [`Response::Ack`] once disconnected.
    Disconnect,
    /// Restart the network core right away instead of waiting for the automatic restart.
    /// Answer: [`Response::Ack`].
    ReconnectNow,
    /// Select the line for the next connection, or switch to it while connected.
    /// Answer: [`Response::Ack`].
    SelectLine {
        /// The line.
        line_id: LineId,
    },
    /// Check the exit now. Answer: [`Response::Ack`]; the result arrives as a status event.
    VerifyNow,
    /// Read the line list. Answer: [`Response::Lines`].
    ListLines,
    /// Rename a line. Answer: [`Response::Lines`].
    RenameLine {
        /// The line.
        line_id: LineId,
        /// New display name.
        name: String,
    },
    /// Delete lines. Answer: [`Response::Lines`].
    DeleteLines {
        /// The lines.
        line_ids: Vec<LineId>,
    },
    /// Put lines in a new order. Lines not listed keep their relative order after the listed
    /// ones. Answer: [`Response::Lines`].
    ReorderLines {
        /// Line ids in the new order.
        line_ids: Vec<LineId>,
    },
    /// Star or unstar a line. Answer: [`Response::Lines`].
    SetLinePinned {
        /// The line.
        line_id: LineId,
        /// Starred.
        pinned: bool,
    },
    /// Set how the exit of a line is checked. Answer: [`Response::Lines`].
    SetLineVerification {
        /// The line.
        line_id: LineId,
        /// How the exit is checked.
        mode: LineVerifyMode,
        /// The line's server is only a relay; see [`crate::LineVerification::via_relay`].
        via_relay: bool,
    },
    /// Update one subscription now, or all of them. Answer: [`Response::Ack`] once started;
    /// progress and results arrive as line-list events (`updating`, `last_error`).
    RefreshSubscriptions {
        /// The subscription, or all of them when absent.
        subscription_id: Option<SubscriptionId>,
    },
    /// Remove a subscription together with its lines. Answer: [`Response::Lines`].
    RemoveSubscription {
        /// The subscription.
        subscription_id: SubscriptionId,
    },
    /// Parse an import source and hold the result for confirmation (see [`crate::import`]).
    /// Answer: [`Response::ImportPreview`].
    PreviewImport {
        /// What to import.
        source: ImportSource,
    },
    /// Save the accepted entries of a preview. Answer: [`Response::ImportResult`].
    ConfirmImport(ImportConfirmation),
    /// Read the routing rules. Answer: [`Response::Routing`].
    GetRouting,
    /// Replace the routing rules. Answer: [`Response::Routing`].
    SetRouting(RoutingUpdate),
    /// List programs running now, for adding one to the routing rules.
    /// Answer: [`Response::RunningPrograms`].
    ListRunningPrograms,
    /// Read the preferences. Answer: [`Response::Preferences`].
    GetPreferences,
    /// Change preferences. Answer: [`Response::Preferences`].
    SetPreferences(PreferencesPatch),
    /// Read a page of the activity record. Answer: [`Response::Activity`].
    ListActivity {
        /// Only entries with a sequence number lower than this; the newest when absent.
        before: Option<u64>,
        /// Largest number of entries, 1 to 200.
        limit: u32,
        /// Only entries of these kinds; all kinds when empty.
        kinds: Vec<ActivityKind>,
    },
    /// Read the newest core log lines. Answer: [`Response::CoreLog`].
    TailCoreLog {
        /// Only lines with a sequence number higher than this.
        after: Option<u64>,
        /// Largest number of lines, 1 to 500.
        max_lines: u32,
    },
    /// Clear the core log lines kept for display (the log files are not touched).
    /// Answer: [`Response::Ack`].
    ClearCoreLog,
    /// Prepare a diagnostics package. Answer: [`Response::DiagnosticsExported`] with its id,
    /// file name, size and SHA-256.
    ///
    /// The service never writes the package to a path chosen or influenced by the caller. The
    /// interface downloads it with [`Request::ReadDiagnosticsChunk`] and saves it, with the
    /// user's own permissions, wherever the user chooses. Prepared packages expire after a
    /// while chosen by the service; reading an expired one fails with `not_found`.
    ///
    /// `ui_log` (added in 1.0; absent from older interfaces, and left out of the message when
    /// `None`, so the message is then byte for byte the earlier one): the end of the
    /// interface's own log. The service treats it as untrusted text: it keeps at most the last
    /// [`crate::limits::MAX_UI_LOG_BYTES`] bytes (a longer text is cut, never refused), drops
    /// control characters, cleans it line by line like its own logs, and puts it into the
    /// package as `ui-log.txt`. It is never parsed.
    ExportDiagnostics {
        /// The interface's log, newest last.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(test, ts(optional))]
        ui_log: Option<String>,
    },
    /// Read part of a prepared diagnostics package. Answer: [`Response::DiagnosticsChunk`].
    ReadDiagnosticsChunk {
        /// The package, from [`Response::DiagnosticsExported`].
        export_id: ExportId,
        /// Byte offset to read from.
        offset: u64,
        /// Largest number of bytes to return, 1 to [`MAX_DIAGNOSTICS_CHUNK_BYTES`].
        max_len: u32,
    },
    /// Update the rule sets now. Answer: [`Response::Ack`]; the outcome is recorded in the
    /// activity record and reflected in [`AppInfo::rules_updated_at`].
    UpdateRules,
    /// The user explicitly chose to quit Qingzhou (including closing the window while "close to
    /// tray" is off): disconnect. Answer: [`Response::Ack`] once the network is back to normal.
    ///
    /// Only this request ends the connection on the interface's behalf. If the interface
    /// process crashes, is killed, or only closes its window, the connection stays up: the
    /// service keeps it running and the next interface that connects sees the current state.
    PrepareQuit,
    /// Read this interface's access level and the shared-control setting.
    /// Answer: [`Response::Access`]. Allowed to every interface, guests included.
    GetAccess,
    /// Allow (or stop allowing) every Windows account of this computer to control Qingzhou.
    /// Only interfaces with full access may change it; it applies at once, also to interfaces
    /// already connected. Answer: [`Response::Access`].
    SetSharedControl {
        /// The new setting.
        allowed: bool,
    },
    /// Make the asking account the manager of Qingzhou on this computer (for example after the
    /// old manager account was removed). Only an elevated administrator may ask; the
    /// shared-control setting stays as it is. Answer: [`Response::Access`].
    TakeOverManagement,
    /// Programs the service suggests adding to the direct list (for now: AweSun, when it is
    /// installed and not yet listed). Answer: [`Response::RoutingSuggestions`].
    GetRoutingSuggestions,
    /// Fingerprints of a line's secrets (and the WireGuard public key). Answer:
    /// [`Response::LineFingerprints`].
    GetLineFingerprints {
        /// The line.
        line_id: LineId,
    },
    /// Run the read-only self-test. One at a time; it does not change the connection. Answer:
    /// [`Response::SelfTest`].
    RunSelfTest,
    /// The editable parameters of a line. Answer: [`Response::LineParams`].
    GetLineParams {
        /// The line.
        line_id: LineId,
    },
    /// Change parameters of a line, checked as an import would be. Answer:
    /// [`Response::LineParams`] with the new values.
    SetLineParams(LineParamsUpdate),
    /// Prepare a backup of the lines (with their secrets), subscriptions, routing, chosen line,
    /// settings and the interface's own part. Answer: [`Response::BackupExported`]; the file is
    /// read like a diagnostics package, with [`Request::ReadDiagnosticsChunk`]. Full access only.
    ExportBackup {
        /// Protects the file. Absent or empty: the file is not encrypted.
        passphrase: Option<SecretText>,
        /// The interface's own part, put into the backup as it is: the text of one JSON object.
        ui: Option<String>,
    },
    /// Read a backup file and say what restoring it would change; nothing is changed yet.
    /// Answer: [`Response::RestorePreview`]. Full access only, and only while not connected.
    PreviewRestore {
        /// The whole file.
        text: SecretText,
        /// The passphrase, for an encrypted file.
        passphrase: Option<SecretText>,
    },
    /// Restore the backup of a preview. Answer: [`Response::RestoreResult`]. Full access only,
    /// and only while not connected.
    ConfirmRestore {
        /// From [`RestorePreview::Ready`].
        restore_id: PreviewId,
    },
}

/// Wire names of every request type, used to tell an unknown request type from a malformed
/// request.
pub const REQUEST_TYPES: [&str; 41] = [
    "ping",
    "get_status",
    "get_app_info",
    "connect",
    "disconnect",
    "reconnect_now",
    "select_line",
    "verify_now",
    "list_lines",
    "rename_line",
    "delete_lines",
    "reorder_lines",
    "set_line_pinned",
    "set_line_verification",
    "refresh_subscriptions",
    "remove_subscription",
    "preview_import",
    "confirm_import",
    "get_routing",
    "set_routing",
    "list_running_programs",
    "get_preferences",
    "set_preferences",
    "list_activity",
    "tail_core_log",
    "clear_core_log",
    "export_diagnostics",
    "read_diagnostics_chunk",
    "update_rules",
    "prepare_quit",
    "get_access",
    "set_shared_control",
    "take_over_management",
    "get_routing_suggestions",
    "get_line_fingerprints",
    "run_self_test",
    "get_line_params",
    "set_line_params",
    "export_backup",
    "preview_restore",
    "confirm_restore",
];

fn line_ids(field: &str, ids: &[LineId]) -> Result<(), ValidationError> {
    if ids.is_empty() {
        return Err(ValidationError::new(Problem::Empty).at(field));
    }
    crate::validate::list(field, ids, MAX_LINES)?;
    unique(field, ids.iter())
}

impl Validate for Request {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Ping
            | Self::GetStatus
            | Self::GetAppInfo
            | Self::Connect
            | Self::Disconnect
            | Self::ReconnectNow
            | Self::VerifyNow
            | Self::ListLines
            | Self::GetRouting
            | Self::ListRunningPrograms
            | Self::GetPreferences
            | Self::ClearCoreLog
            | Self::ExportDiagnostics { .. }
            | Self::UpdateRules
            | Self::PrepareQuit
            | Self::GetAccess
            | Self::SetSharedControl { .. }
            | Self::TakeOverManagement
            | Self::GetRoutingSuggestions
            | Self::RunSelfTest => Ok(()),
            Self::GetLineFingerprints { line_id } | Self::GetLineParams { line_id } => {
                nested("line_id", line_id)
            }
            Self::SetLineParams(update) => update.validate(),
            Self::ExportBackup { passphrase, ui } => {
                crate::backup::check_passphrase("passphrase", passphrase.as_ref())?;
                crate::backup::check_ui("ui", ui.as_ref())
            }
            Self::PreviewRestore { text, passphrase } => {
                crate::backup::check_backup_text("text", text)?;
                crate::backup::check_passphrase("passphrase", passphrase.as_ref())
            }
            Self::ConfirmRestore { restore_id } => nested("restore_id", restore_id),
            Self::SelectLine { line_id } | Self::SetLinePinned { line_id, .. } => {
                nested("line_id", line_id)
            }
            Self::RenameLine { line_id, name } => {
                nested("line_id", line_id)?;
                text("name", name, LINE_NAME)
            }
            Self::DeleteLines { line_ids: ids } | Self::ReorderLines { line_ids: ids } => {
                line_ids("line_ids", ids)
            }
            Self::SetLineVerification { line_id, mode, .. } => {
                nested("line_id", line_id)?;
                nested("mode", mode)
            }
            Self::RefreshSubscriptions { subscription_id } => {
                opt_nested("subscription_id", subscription_id.as_ref())
            }
            Self::RemoveSubscription { subscription_id } => {
                nested("subscription_id", subscription_id)
            }
            Self::PreviewImport { source } => nested("source", source),
            Self::ConfirmImport(confirmation) => confirmation.validate(),
            Self::SetRouting(update) => update.validate(),
            Self::SetPreferences(patch) => patch.validate(),
            Self::ListActivity { limit, kinds, .. } => {
                range("limit", *limit, 1, MAX_ACTIVITY_PAGE as u32)?;
                kind_filter("kinds", kinds)
            }
            Self::TailCoreLog { max_lines, .. } => {
                range("max_lines", *max_lines, 1, MAX_CORE_LOG_LINES as u32)
            }
            Self::ReadDiagnosticsChunk {
                export_id,
                offset,
                max_len,
            } => {
                nested("export_id", export_id)?;
                range("offset", *offset, 0, MAX_DIAGNOSTICS_BYTES)?;
                range("max_len", *max_len, 1, MAX_DIAGNOSTICS_CHUNK_BYTES as u32)
            }
        }
    }
}

/// The answer to a [`Request`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    /// Answer to [`Request::Ping`].
    Pong,
    /// The operation was accepted or finished; there is nothing else to return.
    Ack,
    /// The status snapshot.
    Status {
        /// The snapshot.
        snapshot: Box<StatusSnapshot>,
    },
    /// Versions and rule-set state.
    AppInfo {
        /// The information.
        info: AppInfo,
    },
    /// The line list.
    Lines {
        /// The list.
        list: LineList,
    },
    /// An import preview.
    ImportPreview {
        /// The preview.
        preview: ImportPreview,
    },
    /// The result of confirming an import.
    ImportResult {
        /// The result.
        result: ImportResult,
    },
    /// The routing rules.
    Routing {
        /// The rules.
        routing: Routing,
    },
    /// Programs running now.
    RunningPrograms {
        /// The programs.
        programs: RunningPrograms,
    },
    /// The preferences.
    Preferences {
        /// The preferences.
        preferences: PreferencesView,
    },
    /// A page of the activity record.
    Activity {
        /// The page.
        page: ActivityPage,
    },
    /// Core log lines.
    CoreLog {
        /// The lines.
        tail: CoreLogTail,
    },
    /// A diagnostics package was prepared.
    DiagnosticsExported {
        /// How to download it.
        export: DiagnosticsExport,
    },
    /// Part of a diagnostics package.
    DiagnosticsChunk {
        /// The bytes.
        chunk: DiagnosticsChunk,
    },
    /// This interface's access.
    Access {
        /// The access.
        access: AccessInfo,
    },
    /// Suggested additions to the direct list (possibly none).
    RoutingSuggestions {
        /// The suggestions.
        suggestions: Vec<RoutingSuggestion>,
        /// Known program groups the interface can offer under "添加程序" whether or not they
        /// were detected (added in 1.0; empty from older services): each with all its file
        /// names, listed ones included. The interface adds, after the user agrees, the names
        /// not yet in either list (compared ignoring case) with `set_routing`.
        #[serde(default)]
        groups: Vec<RoutingSuggestion>,
    },
    /// Fingerprints of a line's secrets.
    LineFingerprints {
        /// The fingerprints.
        fingerprints: LineFingerprints,
    },
    /// The self-test result.
    SelfTest {
        /// The report.
        report: SelfTestReport,
    },
    /// The editable parameters of a line.
    LineParams {
        /// The parameters.
        params: LineParams,
    },
    /// A prepared backup file.
    BackupExported {
        /// The file and what it holds.
        backup: BackupExport,
    },
    /// What restoring a backup would change, or that its passphrase is needed.
    RestorePreview {
        /// The preview.
        preview: RestorePreview,
    },
    /// What restoring changed.
    RestoreResult {
        /// The outcome.
        result: RestoreResult,
    },
}

impl Response {
    /// Whether this is a valid answer type for `request`.
    #[must_use]
    pub fn answers(&self, request: &Request) -> bool {
        match request {
            Request::Ping => matches!(self, Self::Pong),
            Request::GetStatus => matches!(self, Self::Status { .. }),
            Request::GetAppInfo => matches!(self, Self::AppInfo { .. }),
            Request::Connect
            | Request::Disconnect
            | Request::ReconnectNow
            | Request::SelectLine { .. }
            | Request::VerifyNow
            | Request::RefreshSubscriptions { .. }
            | Request::ClearCoreLog
            | Request::UpdateRules
            | Request::PrepareQuit => matches!(self, Self::Ack),
            Request::ListLines
            | Request::RenameLine { .. }
            | Request::DeleteLines { .. }
            | Request::ReorderLines { .. }
            | Request::SetLinePinned { .. }
            | Request::SetLineVerification { .. }
            | Request::RemoveSubscription { .. } => matches!(self, Self::Lines { .. }),
            Request::PreviewImport { .. } => matches!(self, Self::ImportPreview { .. }),
            Request::ConfirmImport(_) => matches!(self, Self::ImportResult { .. }),
            Request::GetRouting | Request::SetRouting(_) => matches!(self, Self::Routing { .. }),
            Request::ListRunningPrograms => matches!(self, Self::RunningPrograms { .. }),
            Request::GetPreferences | Request::SetPreferences(_) => {
                matches!(self, Self::Preferences { .. })
            }
            Request::ListActivity { .. } => matches!(self, Self::Activity { .. }),
            Request::TailCoreLog { .. } => matches!(self, Self::CoreLog { .. }),
            Request::ExportDiagnostics { .. } => matches!(self, Self::DiagnosticsExported { .. }),
            Request::ReadDiagnosticsChunk { .. } => {
                matches!(self, Self::DiagnosticsChunk { .. })
            }
            Request::GetAccess | Request::SetSharedControl { .. } | Request::TakeOverManagement => {
                matches!(self, Self::Access { .. })
            }
            Request::GetRoutingSuggestions => matches!(self, Self::RoutingSuggestions { .. }),
            Request::GetLineFingerprints { .. } => matches!(self, Self::LineFingerprints { .. }),
            Request::RunSelfTest => matches!(self, Self::SelfTest { .. }),
            Request::GetLineParams { .. } | Request::SetLineParams(_) => {
                matches!(self, Self::LineParams { .. })
            }
            Request::ExportBackup { .. } => matches!(self, Self::BackupExported { .. }),
            Request::PreviewRestore { .. } => matches!(self, Self::RestorePreview { .. }),
            Request::ConfirmRestore { .. } => matches!(self, Self::RestoreResult { .. }),
        }
    }
}

impl Validate for Response {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Pong | Self::Ack => Ok(()),
            Self::Status { snapshot } => nested("snapshot", snapshot),
            Self::AppInfo { info } => nested("info", info),
            Self::Lines { list } => nested("list", list),
            Self::ImportPreview { preview } => nested("preview", preview),
            Self::ImportResult { result } => nested("result", result),
            Self::Routing { routing } => nested("routing", routing),
            Self::RunningPrograms { programs } => nested("programs", programs),
            Self::Preferences { preferences } => nested("preferences", preferences),
            Self::Activity { page } => nested("page", page),
            Self::CoreLog { tail } => nested("tail", tail),
            Self::DiagnosticsExported { export } => nested("export", export),
            Self::DiagnosticsChunk { chunk } => nested("chunk", chunk),
            Self::Access { access } => nested("access", access),
            Self::RoutingSuggestions {
                suggestions,
                groups,
            } => {
                crate::validate::list("suggestions", suggestions, 8)?;
                crate::validate::list("groups", groups, 8)?;
                crate::validate::unique("groups", groups.iter().map(|g| g.kind))
            }
            Self::LineFingerprints { fingerprints } => nested("fingerprints", fingerprints),
            Self::SelfTest { report } => nested("report", report),
            Self::LineParams { params } => nested("params", params),
            Self::BackupExported { backup } => nested("backup", backup),
            Self::RestorePreview { preview } => nested("preview", preview),
            Self::RestoreResult { result } => nested("result", result),
        }
    }
}

/// Something the service pushes without being asked. Sent to every connected interface after
/// the handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// The status changed. Sent on every change; durations and countdowns are computed by the
    /// interface from the timestamps, so nothing is sent just because time passed.
    Status {
        /// The complete new snapshot.
        snapshot: Box<StatusSnapshot>,
    },
    /// A new activity entry was recorded.
    Activity {
        /// The entry.
        entry: ActivityEntry,
    },
    /// New core log lines, oldest first.
    CoreLog {
        /// The lines.
        lines: Vec<CoreLogLine>,
    },
    /// The line list changed (including subscription update progress).
    LinesChanged {
        /// The complete new list.
        list: LineList,
    },
    /// The routing rules changed.
    RoutingChanged {
        /// The complete new rules.
        routing: Routing,
    },
    /// The preferences changed.
    PreferencesChanged {
        /// The complete new preferences.
        preferences: PreferencesView,
    },
    /// Something needs the user's attention now (alert toast, tray notification). Title and
    /// message are written by the service.
    Alert {
        /// The alert.
        alert: Alert,
    },
    /// This interface's access changed (a manager was established or taken over, or shared
    /// control was switched). Sent only to the connections whose access really changed, guests
    /// included; ask `get_access` once after the handshake and follow this event afterwards.
    AccessChanged {
        /// The new access of this connection.
        access: AccessInfo,
    },
}

/// Wire names of every event type.
pub const EVENT_TYPES: [&str; 8] = [
    "status",
    "activity",
    "core_log",
    "lines_changed",
    "routing_changed",
    "preferences_changed",
    "alert",
    "access_changed",
];

impl Validate for Event {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Status { snapshot } => nested("snapshot", snapshot),
            Self::Activity { entry } => nested("entry", entry),
            Self::CoreLog { lines } => core_log_lines("lines", lines),
            Self::LinesChanged { list } => nested("list", list),
            Self::RoutingChanged { routing } => nested("routing", routing),
            Self::PreferencesChanged { preferences } => nested("preferences", preferences),
            Self::Alert { alert } => nested("alert", alert),
            Self::AccessChanged { access } => nested("access", access),
        }
    }
}

/// A message from the interface to the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClientMessage {
    /// Opens the session; must be the first frame.
    Hello(Hello),
    /// A request. Several may be in flight at once; answers can arrive in any order.
    Request {
        /// Correlation id, echoed in the answer.
        id: RequestId,
        /// The request.
        request: Request,
    },
}

impl Validate for ClientMessage {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Hello(hello) => nested("hello", hello),
            Self::Request { request, .. } => nested("request", request),
        }
    }
}

/// A message from the service to the interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServerMessage {
    /// The handshake succeeded.
    Welcome(Welcome),
    /// The handshake failed; the service closes the pipe.
    Rejected(Rejected),
    /// A successful answer.
    Response {
        /// Id of the request.
        id: RequestId,
        /// The answer.
        response: Response,
    },
    /// A failed request, or a frame that could not be understood.
    Failure {
        /// Id of the request; absent when the frame was too damaged to recover it.
        id: Option<RequestId>,
        /// What went wrong.
        error: ErrorInfo,
    },
    /// A pushed event.
    Event {
        /// The event.
        event: Event,
    },
}

impl Validate for ServerMessage {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Welcome(welcome) => nested("welcome", welcome),
            Self::Rejected(rejected) => nested("rejected", rejected),
            Self::Response { response, .. } => nested("response", response),
            Self::Failure { error, .. } => nested("error", error),
            Self::Event { event } => nested("event", event),
        }
    }
}

/// Why an incoming payload could not be accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InboundErrorKind {
    /// Not valid JSON.
    #[error("invalid JSON at line {line}, column {column}")]
    Syntax {
        /// Line of the error.
        line: usize,
        /// Column of the error.
        column: usize,
    },
    /// Valid JSON, but not a well-formed message.
    #[error("malformed message at line {line}, column {column}")]
    Schema {
        /// Line of the error.
        line: usize,
        /// Column of the error.
        column: usize,
    },
    /// A request type this side does not know (sent by a newer interface).
    #[error("unsupported request type")]
    UnsupportedRequest,
    /// A message kind this side does not know.
    #[error("unsupported message kind")]
    UnsupportedKind,
    /// An event type this side does not know (sent by a newer service). The interface should
    /// skip it.
    #[error("unsupported event type")]
    UnsupportedEvent,
    /// Well-formed, but a field broke a protocol limit.
    #[error("invalid message: {0}")]
    Invalid(ValidationError),
}

/// An incoming payload could not be accepted.
///
/// Carries the request id when it could be recovered, so the service can answer with a
/// [`ServerMessage::Failure`] tied to the request. Never contains message content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind}")]
pub struct InboundError {
    /// Id of the request, when the payload was a request and the id could be read.
    pub request_id: Option<RequestId>,
    /// What went wrong.
    pub kind: InboundErrorKind,
}

impl InboundError {
    /// The error to send back to the peer.
    #[must_use]
    pub fn to_error_info(&self) -> ErrorInfo {
        if let InboundErrorKind::Invalid(e) = &self.kind {
            return e.to_error_info();
        }
        let code = match &self.kind {
            InboundErrorKind::Syntax { .. }
            | InboundErrorKind::Schema { .. }
            | InboundErrorKind::UnsupportedKind => ErrorCode::BadMessage,
            InboundErrorKind::UnsupportedRequest | InboundErrorKind::UnsupportedEvent => {
                ErrorCode::UnsupportedRequest
            }
            InboundErrorKind::Invalid(_) => ErrorCode::InvalidArgument,
        };
        ErrorInfo::new(code).detail(self.kind.to_string())
    }

    /// The failure message to send back to the peer.
    #[must_use]
    pub fn to_failure(&self) -> ServerMessage {
        ServerMessage::Failure {
            id: self.request_id,
            error: self.to_error_info(),
        }
    }
}

/// Just enough of a message to classify a decoding failure. Unknown fields are ignored and
/// mismatched types become `None`, so probing never fails on a JSON object.
#[derive(Deserialize)]
struct Probe {
    #[serde(default, deserialize_with = "lenient")]
    kind: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    id: Option<RequestId>,
    #[serde(default, deserialize_with = "lenient")]
    request: Option<TypeProbe>,
    #[serde(default, deserialize_with = "lenient")]
    event: Option<TypeProbe>,
}

#[derive(Deserialize)]
struct TypeProbe {
    #[serde(default, deserialize_with = "lenient")]
    r#type: Option<String>,
}

/// Deserializes a value, turning a type mismatch into `None` instead of an error.
pub(crate) fn lenient<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(serde_json::from_value(value).ok())
}

fn classify(error: &serde_json::Error) -> InboundErrorKind {
    match error.classify() {
        serde_json::error::Category::Data => InboundErrorKind::Schema {
            line: error.line(),
            column: error.column(),
        },
        _ => InboundErrorKind::Syntax {
            line: error.line(),
            column: error.column(),
        },
    }
}

fn known(list: &[&str], name: Option<&str>) -> bool {
    name.is_some_and(|n| list.contains(&n))
}

impl ClientMessage {
    /// Parses and validates a frame payload from the interface.
    ///
    /// Unknown fields are ignored; an unknown request type is reported as
    /// [`InboundErrorKind::UnsupportedRequest`] with the request id, so the service can answer
    /// it.
    ///
    /// # Errors
    /// Returns an [`InboundError`] describing why the payload was refused.
    pub fn from_json(payload: &str) -> Result<Self, InboundError> {
        match serde_json::from_str::<Self>(payload) {
            Ok(message) => {
                let request_id = match &message {
                    Self::Request { id, .. } => Some(*id),
                    Self::Hello(_) => None,
                };
                message.validate().map_err(|e| InboundError {
                    request_id,
                    kind: InboundErrorKind::Invalid(e),
                })?;
                Ok(message)
            }
            Err(error) => {
                let kind = classify(&error);
                let Ok(probe) = serde_json::from_str::<Probe>(payload) else {
                    return Err(InboundError {
                        request_id: None,
                        kind,
                    });
                };
                let request_id = if probe.kind.as_deref() == Some("request") {
                    probe.id
                } else {
                    None
                };
                let kind = match probe.kind.as_deref() {
                    Some("request") => {
                        let name = probe.request.and_then(|r| r.r#type);
                        if name.is_some() && !known(&REQUEST_TYPES, name.as_deref()) {
                            InboundErrorKind::UnsupportedRequest
                        } else {
                            kind
                        }
                    }
                    Some("hello") => kind,
                    Some(_) => InboundErrorKind::UnsupportedKind,
                    None => kind,
                };
                Err(InboundError { request_id, kind })
            }
        }
    }

    /// Validates and encodes the message as one frame.
    ///
    /// # Errors
    /// Returns [`EncodeError::Invalid`] when the message breaks a limit, or
    /// [`EncodeError::Frame`] when it does not fit into a frame.
    pub fn to_frame(&self) -> Result<Zeroizing<Vec<u8>>, EncodeError> {
        self.validate().map_err(EncodeError::Invalid)?;
        frame::encode(self).map_err(EncodeError::Frame)
    }
}

impl ServerMessage {
    /// Parses and validates a frame payload from the service.
    ///
    /// Unknown fields are ignored; an unknown event type is reported as
    /// [`InboundErrorKind::UnsupportedEvent`], which the interface should skip.
    ///
    /// # Errors
    /// Returns an [`InboundError`] describing why the payload was refused.
    pub fn from_json(payload: &str) -> Result<Self, InboundError> {
        match serde_json::from_str::<Self>(payload) {
            Ok(message) => {
                let request_id = match &message {
                    Self::Response { id, .. } => Some(*id),
                    Self::Failure { id, .. } => *id,
                    _ => None,
                };
                message.validate().map_err(|e| InboundError {
                    request_id,
                    kind: InboundErrorKind::Invalid(e),
                })?;
                Ok(message)
            }
            Err(error) => {
                let kind = classify(&error);
                let Ok(probe) = serde_json::from_str::<Probe>(payload) else {
                    return Err(InboundError {
                        request_id: None,
                        kind,
                    });
                };
                let kind = match probe.kind.as_deref() {
                    Some("event") => {
                        let name = probe.event.and_then(|e| e.r#type);
                        if name.is_some() && !known(&EVENT_TYPES, name.as_deref()) {
                            InboundErrorKind::UnsupportedEvent
                        } else {
                            kind
                        }
                    }
                    Some("welcome" | "rejected" | "response" | "failure") | None => kind,
                    Some(_) => InboundErrorKind::UnsupportedKind,
                };
                let request_id = match probe.kind.as_deref() {
                    Some("response" | "failure") => probe.id,
                    _ => None,
                };
                Err(InboundError { request_id, kind })
            }
        }
    }

    /// Validates and encodes the message as one frame.
    ///
    /// # Errors
    /// Returns [`EncodeError::Invalid`] when the message breaks a limit, or
    /// [`EncodeError::Frame`] when it does not fit into a frame.
    pub fn to_frame(&self) -> Result<Zeroizing<Vec<u8>>, EncodeError> {
        self.validate().map_err(EncodeError::Invalid)?;
        frame::encode(self).map_err(EncodeError::Frame)
    }
}

/// A message could not be encoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EncodeError {
    /// The message breaks a protocol limit.
    #[error("invalid message: {0}")]
    Invalid(ValidationError),
    /// The message does not fit into a frame.
    #[error(transparent)]
    Frame(FrameError),
}
