//! Wire protocol between the Qingzhou interface and the Qingzhou background service.
//!
//! The interface (unprivileged) and the service (elevated) talk over a local named pipe. This
//! crate defines what travels over it and nothing else: no I/O, no pipe handling.
//!
//! * **Frames** ([`frame`]): a little-endian `u32` length, then that many bytes of UTF-8 JSON,
//!   at most [`MAX_FRAME_LEN`] bytes.
//! * **Handshake** ([`handshake`]): the interface sends [`Hello`]; the service answers
//!   [`Welcome`] (with its own version and the sing-box version) or [`Rejected`].
//! * **Requests** ([`Request`]): sent in [`ClientMessage::Request`] with a [`RequestId`]; any
//!   number may be in flight. Each gets exactly one [`ServerMessage::Response`] or
//!   [`ServerMessage::Failure`] with the same id.
//! * **Events** ([`Event`]): pushed by the service in [`ServerMessage::Event`].
//! * **Errors** ([`ErrorInfo`]): a stable [`ErrorCode`], a message for the user in Simplified
//!   Chinese and optional technical detail.
//!
//! # Security rules carried by the types
//!
//! * The status snapshot carries facts and codes; the interface writes the words. Activity
//!   entries and alerts carry sentences written by the service.
//! * No message carries a sing-box configuration. There is no free-form JSON field anywhere,
//!   and every text field is rejected by [`Validate`] if it looks like a configuration document.
//! * Credentials travel in one direction only: from the interface to the service, inside
//!   [`ImportSource`] as [`SecretText`], in the `preview_import` request. No server message contains a `SecretText`; lines are
//!   reported with a `has_secret` flag. A test walks the type graph to enforce this.
//!   `SecretText`, encoded frames and buffered payloads are wiped from memory when dropped
//!   (see [`SecretText`] for what cannot be wiped).
//! * Subscription URLs must be `https://` without user information.
//! * The service never writes files to a location the interface chooses: diagnostics packages
//!   are downloaded in chunks ([`Request::ReadDiagnosticsChunk`]).
//! * Every string has a length limit and every list a size limit ([`limits`]); both peers call
//!   [`Validate::validate`] on every decoded message (`from_json` does it for them).
//!
//! # JSON shape
//!
//! Enums with data are internally tagged: messages by `"kind"`, requests, responses, events and
//! nested variants by `"type"`, all in `snake_case`. Plain enums are `snake_case` strings.
//! TypeScript definitions are generated into `bindings/` (see the crate README).
//!
//! # Example
//!
//! ```
//! use qz_proto::{ClientMessage, FrameBuffer, Request, RequestId};
//!
//! let frame = ClientMessage::Request { id: RequestId(7), request: Request::GetStatus }
//!     .to_frame()
//!     .unwrap();
//!
//! let mut buffer = FrameBuffer::new();
//! buffer.push(&frame).unwrap();
//! let payload = buffer.next_payload().unwrap().unwrap();
//! let message = ClientMessage::from_json(&payload).unwrap();
//! assert!(matches!(message, ClientMessage::Request { id: RequestId(7), .. }));
//! ```

pub mod access;
pub mod activity;
pub mod backup;
pub mod error;
pub mod frame;
pub mod handshake;
pub mod ids;
pub mod import;
pub mod limits;
pub mod lines;
pub mod message;
pub mod params;
pub mod prefs;
pub mod routing;
pub mod selftest;
pub mod service_exit;
pub mod status;
pub mod validate;

#[cfg(test)]
mod ts_export;

pub use access::{AccessInfo, AccessLevel};
pub use activity::{
    ActivityEntry, ActivityKind, ActivityPage, Alert, ConnectionInfo, CoreLogLine, CoreLogTail,
    DiagnosticsChunk, DiagnosticsExport, Level, LogLevel, RouteKind,
};
pub use backup::{
    BACKUP_FILE_EXTENSION, BackupExport, BackupItemKind, BackupNote, BackupNoteReason,
    BackupSetting, BackupSummary, RestorePreview, RestoreResult, RestoreSummary,
};
pub use error::{ErrorCode, ErrorInfo};
pub use frame::{
    Decoded, FrameBuffer, FrameError, Split, decode, encode, encode_payload, split_frame,
};
pub use handshake::{
    Hello, PROTOCOL_VERSION, ProtocolVersion, Rejected, ServiceInfo, VersionMismatch, Welcome,
    accept_hello, check_welcome,
};
pub use ids::{ExportId, LineId, PreviewId, RequestId, SecretText, SubscriptionId, Timestamp};
pub use import::{
    ImportConfirmation, ImportFailure, ImportFormat, ImportPreview, ImportRejection, ImportResult,
    ImportSource, ImportSourceKind, ImportWarning, ImportWarningCode, ImportedSettings,
    PreviewEntry, RejectReason,
};
pub use limits::MAX_FRAME_LEN;
pub use lines::{
    DEFAULT_GRACE_MINUTES, LineCheck, LineKind, LineList, LineSource, LineSummary,
    LineVerification, LineVerifyMode, MAX_GRACE_MINUTES, SubscriptionError, SubscriptionErrorCode,
    SubscriptionSummary, UnusableReason,
};
pub use message::{
    ClientMessage, EVENT_TYPES, EncodeError, Event, InboundError, InboundErrorKind, REQUEST_TYPES,
    Request, Response, ServerMessage,
};
pub use params::{
    LineFingerprints, LineParam, LineParamKey, LineParams, LineParamsUpdate, SecretFingerprint,
    SecretReplacement, SecretSlotName, SecretSlotState,
};
pub use prefs::{AppInfo, Preferences, PreferencesPatch, PreferencesView, Theme};
pub use routing::{
    ProgramLine, ProgramLineState, ProgramLineStatus, Routing, RoutingSuggestion, RoutingUpdate,
    RunningPrograms, SuggestionKind,
};
pub use selftest::{SelfTestCheck, SelfTestItem, SelfTestOutcome, SelfTestReport, SelfTestRunAs};
pub use service_exit::{SERVICE_SPECIFIC_ERROR, ServiceStartFailure};
pub use status::{
    FailureReason, Finding, FindingCode, ForeignCoreProcess, Health, LineRetry, PortProtocol,
    RestartInfo, Stage, StatusSnapshot, SwitchMode, SwitchOffer, SystemNotice, SystemNoticeKind,
    Verdict, Verification, is_masked_ip, mask_ip,
};
pub use validate::{Problem, Validate, ValidationError};
/// Wrapper that wipes its content when dropped; frames and payloads are handed out in it.
pub use zeroize::Zeroizing;
