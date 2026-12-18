//! The shell's side of the control pipe: connecting, the handshake, request/response
//! correlation, event forwarding, reconnecting and the quit request.
//!
//! The shell is a thin forwarder. It never interprets a request or rewrites the service's
//! words; it only adds what the frontend cannot do itself: framing, request ids, the
//! handshake, timeouts and the link state.

use std::time::Duration;

use qz_proto::{ErrorInfo, Request};
use serde::Serialize;

pub mod quit;
pub mod session;
pub mod supervisor;
#[cfg(test)]
mod tests;

/// Name of the service's control pipe.
pub const SERVICE_PIPE_NAME: &str = r"\\.\pipe\Qingzhou.Svc.Control.v1";

/// Failure codes the shell itself produces (`{ "source": "shell", "code": … }`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellErrorCode {
    /// No link to the service, or it dropped before the answer arrived.
    ServiceUnavailable,
    /// The service speaks an incompatible protocol, or answered with the wrong type.
    IncompatibleService,
    /// No answer within the request's time limit.
    Timeout,
    /// The request is not a valid protocol request (shape or limits).
    InvalidRequest,
    /// What the shell was asked to read is not there (`qz_user_guide`).
    NotFound,
    /// A file the user chose could not be read (`qz_pick_backup`).
    Unreadable,
    /// A file the user chose is larger than allowed (`qz_pick_backup`).
    TooLarge,
    /// A file the user chose is not UTF-8 text (`qz_pick_backup`).
    NotText,
    /// What the service handed over did not arrive whole or did not match its checksum
    /// (`qz_save_backup`).
    TransferFailed,
    /// The file could not be written to the Downloads folder (`qz_save_backup`).
    SaveFailed,
}

/// How a request failed; serialized as the rejection value of `qz_request` and of the shell's
/// own commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum RequestError {
    /// The service answered with a protocol failure; passed on unchanged.
    Service { error: ErrorInfo },
    /// The shell could not get an answer, or failed at its own part.
    Shell {
        code: ShellErrorCode,
        /// A sentence for the user, where the shell has one (file commands); absent otherwise.
        #[serde(skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
}

impl RequestError {
    pub const fn shell(code: ShellErrorCode) -> Self {
        Self::Shell {
            code,
            message: None,
        }
    }

    pub fn shell_with(code: ShellErrorCode, message: &str) -> Self {
        Self::Shell {
            code,
            message: Some(message.to_owned()),
        }
    }
}

/// The service's own time limits the shell's waits are derived from. The service does not
/// export all of them (some are private constants), so they are restated here; qz-itest compares
/// the ones it can read (`stop_wait`, `resolve_timeout`) with the service's production settings.
/// When the service changes one of these, change it here and the waits below follow.
pub mod service_limits {
    use std::time::Duration;

    /// `ServiceConfig::stop_wait`: `disconnect` and `prepare_quit` wait this long for the core
    /// to stop, then answer `busy`.
    pub const STOP_WAIT: Duration = Duration::from_secs(30);
    /// `ServiceConfig::resolve_timeout`: resolving the servers' names, all of them together.
    pub const RESOLVE: Duration = Duration::from_secs(8);
    /// `ServiceConfig::system_check_timeout`: each of the two checks before connecting (another
    /// sing-box running, another VPN active).
    pub const SYSTEM_CHECK: Duration = Duration::from_secs(4);
    /// One run of the core to check a configuration (`ProdRunner::check`).
    pub const CORE_CHECK: Duration = Duration::from_secs(30);
    /// The whole self-test (`self_test::TOTAL_LIMIT`; each step has 30 s of its own, and the
    /// trial run of the core with its connectivity probes is part of it).
    pub const SELF_TEST_TOTAL: Duration = Duration::from_secs(240);
    /// Downloading a subscription, every redirect and the body included.
    pub const SUBSCRIPTION_DOWNLOAD: Duration = Duration::from_secs(30);
    /// Downloading one rule set.
    pub const RULE_SET_DOWNLOAD: Duration = Duration::from_secs(60);
    /// Rule sets per update; each is downloaded and checked by the core, one after the other.
    pub const RULE_SETS: u32 = 2;
    /// One round of system checks on program names (routing changes, routing suggestions).
    pub const PROGRAM_CHECK: Duration = Duration::from_secs(5);
    /// Backups (qz-proto README, "耗时与界面等待"): the service's own estimates of the longest
    /// `export_backup` (store, 500 lines, PBKDF2), `preview_restore` (1.5 MiB, PBKDF2, 500
    /// lines, comparison) and `confirm_restore` (batched store writes, program checks). Estimates
    /// until the service is measured.
    pub const BACKUP_EXPORT: Duration = Duration::from_secs(5);
    pub const BACKUP_PREVIEW: Duration = Duration::from_secs(6);
    pub const BACKUP_RESTORE: Duration = Duration::from_secs(15);
}

/// How long the shell waits for `disconnect` and `prepare_quit` to be answered.
///
/// The service answers them once the core has stopped, waiting at most its own `stop_wait`
/// ([`service_limits::STOP_WAIT`]) before answering `busy`. The worst case observed is about
/// 21 s (a disconnect during start-up waits for the start to finish, about 10 s, then for the
/// stop, about 11 s). This limit must stay **above** the service's `stop_wait`, so the shell
/// always receives the service's own answer (success or `busy`) instead of timing out first:
/// 30 s plus 5 s of margin for the pipe and scheduling.
pub const STOP_WAIT_LIMIT: Duration = Duration::from_secs(35);

/// How long a request may take on the service's side, by what the service does for it. Every
/// request has a class; [`wait_class`] matches all of them without a fallback, so a new request
/// does not compile until it is placed here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitClass {
    /// Answered from memory or the store, or after at most one round of program checks.
    Quick,
    /// Waits for the core to stop.
    Stop,
    /// Checks for another sing-box and another VPN, then resolves the servers' names.
    Resolve,
    /// Resolves one server name and has the core check a configuration.
    LineParams,
    /// Runs the self-test.
    SelfTest,
    /// May download a subscription.
    Import,
    /// Builds and hashes a diagnostics archive (no time limit on the service's side).
    Diagnostics,
    /// Reads part of a prepared archive (no time limit on the service's side).
    DiagnosticsChunk,
    /// Downloads and checks the rule sets.
    Rules,
    /// Writes a backup file (possibly encrypted).
    BackupExport,
    /// Reads a backup file and compares it with the lines there are.
    BackupPreview,
    /// Restores a backup into the store.
    BackupRestore,
}

impl WaitClass {
    /// The shell's wait for this class. Each must stay **above** [`Self::service_worst`], so the
    /// shell receives the service's own answer instead of reporting a timeout first.
    pub const fn limit(self) -> Duration {
        match self {
            // The longest wait among these is one round of program checks (5 s).
            Self::Quick => Duration::from_secs(15),
            Self::Stop => STOP_WAIT_LIMIT,
            // One attempt: 4 s + 4 s for the two system checks, 8 s for the names: 16 s. The
            // service runs one attempt at a time, so one queued behind another (or behind
            // "reconnect now") may take twice that: 32 s, plus margin.
            Self::Resolve => Duration::from_secs(40),
            // 8 s for the name plus 30 s for the core's check, plus margin.
            Self::LineParams => Duration::from_secs(50),
            // The service's total of 240 s plus margin; must stay above that total.
            Self::SelfTest => Duration::from_secs(250),
            // A 30 s download plus parsing.
            Self::Import => Duration::from_secs(60),
            Self::Diagnostics => Duration::from_secs(60),
            Self::DiagnosticsChunk => Duration::from_secs(30),
            // Two rule sets, each a 60 s download and a 30 s check: 180 s, plus margin. While an
            // update is already running the service answers `busy` at once instead of queueing.
            Self::Rules => Duration::from_secs(190),
            // The interface waits the protocol suggests (qz-proto README, "耗时与界面等待"):
            // several times the service's estimate, which has not been measured yet.
            Self::BackupExport | Self::BackupPreview => Duration::from_secs(30),
            Self::BackupRestore => Duration::from_secs(60),
        }
    }

    /// The longest the service may take for this class, from its own limits; `None` where the
    /// service sets no limit.
    pub fn service_worst(self) -> Option<Duration> {
        use service_limits as s;
        let rules_run = (s::RULE_SET_DOWNLOAD + s::CORE_CHECK) * s::RULE_SETS;
        match self {
            Self::Quick => Some(s::PROGRAM_CHECK),
            Self::Stop => Some(s::STOP_WAIT),
            Self::Resolve => Some((s::SYSTEM_CHECK * 2 + s::RESOLVE) * 2),
            Self::LineParams => Some(s::RESOLVE + s::CORE_CHECK),
            Self::SelfTest => Some(s::SELF_TEST_TOTAL),
            Self::Import => Some(s::SUBSCRIPTION_DOWNLOAD),
            Self::Rules => Some(rules_run),
            Self::BackupExport => Some(s::BACKUP_EXPORT),
            Self::BackupPreview => Some(s::BACKUP_PREVIEW),
            Self::BackupRestore => Some(s::BACKUP_RESTORE),
            Self::Diagnostics | Self::DiagnosticsChunk => None,
        }
    }
}

/// The class of a request. No fallback arm: a new request kind must be placed explicitly.
pub const fn wait_class(request: &Request) -> WaitClass {
    use WaitClass as W;
    match request {
        Request::PrepareQuit | Request::Disconnect => W::Stop,
        // Idle or failed, "reconnect now" is a connection attempt; otherwise it resolves too.
        Request::Connect | Request::ReconnectNow | Request::SelectLine { .. } => W::Resolve,
        Request::SetLineParams(_) => W::LineParams,
        Request::RunSelfTest => W::SelfTest,
        Request::PreviewImport { .. } => W::Import,
        Request::ExportDiagnostics { .. } => W::Diagnostics,
        Request::ReadDiagnosticsChunk { .. } => W::DiagnosticsChunk,
        Request::UpdateRules => W::Rules,
        Request::ExportBackup { .. } => W::BackupExport,
        Request::PreviewRestore { .. } => W::BackupPreview,
        Request::ConfirmRestore { .. } => W::BackupRestore,
        // Program checks, at most 5 s.
        Request::SetRouting(_) | Request::GetRoutingSuggestions => W::Quick,
        // Answered at once; the work goes on and reports through events.
        Request::VerifyNow | Request::RefreshSubscriptions { .. } => W::Quick,
        // Memory or the store only.
        Request::Ping
        | Request::GetStatus
        | Request::GetAppInfo
        | Request::ListLines
        | Request::RenameLine { .. }
        | Request::DeleteLines { .. }
        | Request::ReorderLines { .. }
        | Request::SetLinePinned { .. }
        | Request::SetLineVerification { .. }
        | Request::RemoveSubscription { .. }
        | Request::ConfirmImport(_)
        | Request::GetRouting
        | Request::ListRunningPrograms
        | Request::GetPreferences
        | Request::SetPreferences(_)
        | Request::ListActivity { .. }
        | Request::TailCoreLog { .. }
        | Request::ClearCoreLog
        | Request::GetAccess
        | Request::SetSharedControl { .. }
        | Request::TakeOverManagement
        | Request::GetLineFingerprints { .. }
        | Request::GetLineParams { .. } => W::Quick,
    }
}

/// Time limit for one request (see [`WaitClass::limit`]).
pub const fn request_timeout(request: &Request) -> Duration {
    wait_class(request).limit()
}

#[cfg(test)]
mod shape_tests {
    use super::*;
    use qz_proto::ErrorCode;

    #[test]
    fn errors_serialize_to_the_agreed_shapes() {
        let shell = RequestError::shell(ShellErrorCode::ServiceUnavailable);
        assert_eq!(
            serde_json::to_value(&shell).ok(),
            Some(serde_json::json!({"source": "shell", "code": "service_unavailable"}))
        );
        let info = ErrorInfo::with_message(ErrorCode::Busy, "正在处理");
        let service = RequestError::Service {
            error: info.clone(),
        };
        let value = serde_json::to_value(&service).ok();
        assert_eq!(
            value,
            Some(serde_json::json!({
                "source": "service",
                "error": serde_json::to_value(&info).ok()
            }))
        );
        for (code, text) in [
            (ShellErrorCode::IncompatibleService, "incompatible_service"),
            (ShellErrorCode::Timeout, "timeout"),
            (ShellErrorCode::InvalidRequest, "invalid_request"),
            (ShellErrorCode::NotFound, "not_found"),
            (ShellErrorCode::Unreadable, "unreadable"),
            (ShellErrorCode::TooLarge, "too_large"),
            (ShellErrorCode::NotText, "not_text"),
            (ShellErrorCode::TransferFailed, "transfer_failed"),
            (ShellErrorCode::SaveFailed, "save_failed"),
        ] {
            assert_eq!(
                serde_json::to_value(code).ok(),
                Some(serde_json::json!(text))
            );
        }
    }

    const ALL_CLASSES: [WaitClass; 12] = [
        WaitClass::Quick,
        WaitClass::Stop,
        WaitClass::Resolve,
        WaitClass::LineParams,
        WaitClass::SelfTest,
        WaitClass::Import,
        WaitClass::Diagnostics,
        WaitClass::DiagnosticsChunk,
        WaitClass::Rules,
        WaitClass::BackupExport,
        WaitClass::BackupPreview,
        WaitClass::BackupRestore,
    ];

    #[test]
    fn every_wait_outlasts_the_services_own_limit() {
        for class in ALL_CLASSES {
            if let Some(worst) = class.service_worst() {
                // At least 5 s of margin for the pipe and scheduling.
                assert!(
                    class.limit() >= worst + Duration::from_secs(5),
                    "{class:?}: shell {:?}, service {worst:?}",
                    class.limit()
                );
            }
        }
        assert!(WaitClass::Quick.limit() < WaitClass::Resolve.limit());
    }

    #[test]
    fn slow_requests_get_their_own_limits() {
        let id = || qz_proto::LineId::new("a").unwrap_or_else(|_| unreachable!());
        let cases = [
            (Request::Ping, 15),
            (Request::GetStatus, 15),
            (Request::TakeOverManagement, 15),
            (Request::GetLineParams { line_id: id() }, 15),
            (Request::GetLineFingerprints { line_id: id() }, 15),
            (Request::GetRoutingSuggestions, 15),
            (
                Request::RefreshSubscriptions {
                    subscription_id: None,
                },
                15,
            ),
            (Request::Disconnect, 35),
            (Request::PrepareQuit, 35),
            (Request::Connect, 40),
            (Request::ReconnectNow, 40),
            (Request::SelectLine { line_id: id() }, 40),
            (
                Request::SetLineParams(qz_proto::LineParamsUpdate {
                    line_id: id(),
                    params: Vec::new(),
                    secrets: Vec::new(),
                }),
                50,
            ),
            (Request::RunSelfTest, 250),
            (Request::ExportDiagnostics { ui_log: None }, 60),
            (Request::UpdateRules, 190),
            (
                Request::ExportBackup {
                    passphrase: None,
                    ui: None,
                },
                30,
            ),
            (
                Request::PreviewRestore {
                    text: qz_proto::SecretText::new("x"),
                    passphrase: None,
                },
                30,
            ),
            (
                Request::ConfirmRestore {
                    restore_id: qz_proto::PreviewId::new("r".to_owned())
                        .unwrap_or_else(|_| unreachable!()),
                },
                60,
            ),
        ];
        for (request, secs) in cases {
            assert_eq!(
                request_timeout(&request),
                Duration::from_secs(secs),
                "{request:?}"
            );
        }
        assert!(request_timeout(&Request::RunSelfTest) > service_limits::SELF_TEST_TOTAL);
        assert!(
            request_timeout(&Request::Connect)
                > (service_limits::SYSTEM_CHECK * 2 + service_limits::RESOLVE) * 2,
            "a connection attempt may wait for another one's lookups"
        );
    }
}
