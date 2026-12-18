//! The contract between the shell and its webviews, checked by machine on both sides.
//!
//! This test serializes representative samples of every command's arguments, results and
//! rejections and of every event payload into `fixtures/shell-contract/` at the repository
//! root, and fails when the files differ from what the shell produces now. The frontend's
//! tests read the same files and run them through the parsers and guards it really uses, so a
//! change on one side that the other side does not follow turns a test red.
//!
//! Regenerate the files after an intended change with `QZ_UPDATE_SHELL_CONTRACT=1 cargo test
//! -p qingzhou-app contract`, then make the frontend follow.
//!
//! Besides the samples, this module checks that the command list agrees everywhere it is
//! written down (`generate_handler!`, `build.rs`, the capability files), that every event the
//! shell emits is one of the constants in `events`, and that the capabilities and security
//! configuration grant nothing beyond what the frontend needs.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use qz_proto::{AccessInfo, AccessLevel, ErrorCode, ErrorInfo, Event, Level, Response, Timestamp};
use serde::Deserialize;
use serde_json::{Value, json};

use super::parse_request;
use crate::backup_files::{PickedBackup, SavedBackup};
use crate::downloads::DownloadOutcome;
use crate::events::{
    self, MAIN_WINDOW, NavigatePayload, Page, ShellInfo, TOAST_WINDOW, WindowPayload,
};
use crate::link::{LinkState, LinkView};
use crate::pick_program::{PickedProgram, ProgramPlace};
use crate::service::{RequestError, ShellErrorCode};
use crate::service_probe::{RunState, ServiceProbe, StartType};
use crate::toast::{ToastButton, ToastView};
use crate::user_guide::UserGuide;

/// Set to `1` to rewrite the fixture files instead of comparing them.
const UPDATE_ENV: &str = "QZ_UPDATE_SHELL_CONTRACT";
const FORMAT: &str = "qingzhou-shell-contract/1";

const BRIDGE_SOURCE: &str = include_str!("../bridge.rs");
const BUILD_SCRIPT: &str = include_str!("../../build.rs");
const MAIN_CAPABILITY: &str = include_str!("../../capabilities/main-window.json");
const TOAST_CAPABILITY: &str = include_str!("../../capabilities/toast-window.json");
const TAURI_CONF: &str = include_str!("../../tauri.conf.json");

/* ---------------- Exhaustive variant lists ----------------
 *
 * Each list is followed by a `match` without a wildcard, so adding a variant to one of these
 * types fails to compile here until the samples cover it.
 */

fn link_states() -> Vec<LinkState> {
    let all = vec![
        LinkState::Connecting,
        LinkState::Ready,
        LinkState::Unavailable,
        LinkState::Incompatible,
    ];
    for state in &all {
        match state {
            LinkState::Connecting
            | LinkState::Ready
            | LinkState::Unavailable
            | LinkState::Incompatible => {}
        }
    }
    all
}

fn shell_error_codes() -> Vec<ShellErrorCode> {
    let all = vec![
        ShellErrorCode::ServiceUnavailable,
        ShellErrorCode::IncompatibleService,
        ShellErrorCode::Timeout,
        ShellErrorCode::InvalidRequest,
        ShellErrorCode::NotFound,
        ShellErrorCode::Unreadable,
        ShellErrorCode::TooLarge,
        ShellErrorCode::NotText,
        ShellErrorCode::TransferFailed,
        ShellErrorCode::SaveFailed,
    ];
    for code in &all {
        match code {
            ShellErrorCode::ServiceUnavailable
            | ShellErrorCode::IncompatibleService
            | ShellErrorCode::Timeout
            | ShellErrorCode::InvalidRequest
            | ShellErrorCode::NotFound
            | ShellErrorCode::Unreadable
            | ShellErrorCode::TooLarge
            | ShellErrorCode::NotText
            | ShellErrorCode::TransferFailed
            | ShellErrorCode::SaveFailed => {}
        }
    }
    all
}

fn levels() -> Vec<Level> {
    let all = vec![Level::Info, Level::Ok, Level::Warn, Level::Danger];
    for level in &all {
        match level {
            Level::Info | Level::Ok | Level::Warn | Level::Danger => {}
        }
    }
    all
}

fn program_places() -> Vec<ProgramPlace> {
    let all = vec![
        ProgramPlace::Local,
        ProgramPlace::Windows,
        ProgramPlace::Network,
    ];
    for place in &all {
        match place {
            ProgramPlace::Local | ProgramPlace::Windows | ProgramPlace::Network => {}
        }
    }
    all
}

fn run_states() -> Vec<RunState> {
    let all = vec![
        RunState::Running,
        RunState::Stopped,
        RunState::StartPending,
        RunState::StopPending,
        RunState::Paused,
        RunState::Unknown,
    ];
    for state in &all {
        match state {
            RunState::Running
            | RunState::Stopped
            | RunState::StartPending
            | RunState::StopPending
            | RunState::Paused
            | RunState::Unknown => {}
        }
    }
    all
}

fn start_types() -> Vec<StartType> {
    let all = vec![
        StartType::Auto,
        StartType::Manual,
        StartType::Disabled,
        StartType::Unknown,
    ];
    for start_type in &all {
        match start_type {
            StartType::Auto | StartType::Manual | StartType::Disabled | StartType::Unknown => {}
        }
    }
    all
}

fn pages() -> Vec<Page> {
    let all = vec![Page::Home, Page::Lines];
    for page in &all {
        match page {
            Page::Home | Page::Lines => {}
        }
    }
    all
}

/// `ToastButton` only deserializes; this is its wire name.
fn button_name(button: ToastButton) -> &'static str {
    match button {
        ToastButton::Primary => "primary",
        ToastButton::Secondary => "secondary",
        ToastButton::Dismiss => "dismiss",
        ToastButton::More => "more",
    }
}

fn toast_buttons() -> Vec<ToastButton> {
    vec![
        ToastButton::Primary,
        ToastButton::Secondary,
        ToastButton::Dismiss,
        ToastButton::More,
    ]
}

/* ---------------- Samples ---------------- */

fn to_value<T: serde::Serialize>(value: &T) -> Value {
    match serde_json::to_value(value) {
        Ok(v) => v,
        Err(e) => panic!("sample does not serialize: {e}"),
    }
}

fn access_samples() -> Vec<AccessInfo> {
    let mut out = Vec::new();
    for level in [AccessLevel::Full, AccessLevel::Guest] {
        match level {
            AccessLevel::Full | AccessLevel::Guest => {}
        }
        for (managed, shared_control) in [(false, false), (true, false), (true, true)] {
            out.push(AccessInfo {
                level,
                managed,
                shared_control,
            });
        }
    }
    out
}

fn link_samples() -> Vec<Value> {
    let mut out = Vec::new();
    for state in link_states() {
        match state {
            // Ready always carries the access level (every combination is shown), with and
            // without the service version.
            LinkState::Ready => {
                for access in access_samples() {
                    out.push(to_value(&LinkView {
                        state,
                        service_version: Some("1.2.3".to_owned()),
                        access: Some(access),
                    }));
                }
                out.push(to_value(&LinkView {
                    state,
                    service_version: None,
                    access: access_samples().first().copied(),
                }));
            }
            LinkState::Incompatible => {
                for version in [Some("1.2.3"), None] {
                    out.push(to_value(&LinkView {
                        state,
                        service_version: version.map(str::to_owned),
                        access: None,
                    }));
                }
            }
            LinkState::Connecting | LinkState::Unavailable => out.push(to_value(&LinkView {
                state,
                service_version: None,
                access: None,
            })),
        }
    }
    out
}

fn request_error_samples() -> Vec<Value> {
    let mut out = vec![
        to_value(&RequestError::Service {
            error: ErrorInfo {
                code: ErrorCode::Conflict,
                message: "服务写好的原文。".to_owned(),
                detail: None,
            },
        }),
        to_value(&RequestError::Service {
            error: ErrorInfo {
                code: ErrorCode::NotConnected,
                message: "服务写好的原文。".to_owned(),
                detail: Some("technical detail".to_owned()),
            },
        }),
    ];
    out.extend(
        shell_error_codes()
            .into_iter()
            .filter(|code| forwarding_code(*code))
            .map(|code| to_value(&RequestError::shell(code))),
    );
    out
}

/// The shell's own codes `qz_request` can reject with; the others belong to the file commands.
fn forwarding_code(code: ShellErrorCode) -> bool {
    match code {
        ShellErrorCode::ServiceUnavailable
        | ShellErrorCode::IncompatibleService
        | ShellErrorCode::Timeout
        | ShellErrorCode::InvalidRequest => true,
        ShellErrorCode::NotFound
        | ShellErrorCode::Unreadable
        | ShellErrorCode::TooLarge
        | ShellErrorCode::NotText
        | ShellErrorCode::TransferFailed
        | ShellErrorCode::SaveFailed => false,
    }
}

fn toast_samples() -> Vec<Value> {
    levels()
        .into_iter()
        .enumerate()
        .map(|(index, level)| {
            // The buttons each level really gets (see `toast::alert_toast`); `at` alternates
            // between its two forms across the samples.
            let (primary, secondary, auto_hide_ms) = match level {
                Level::Danger => (Some("立即重连"), Some("切换到“备用”"), None),
                Level::Warn => (Some("打开轻舟"), None, Some(8_000)),
                Level::Info | Level::Ok => (None, None, Some(5_000)),
            };
            to_value(&ToastView {
                id: index as u64 + 1,
                level,
                title: "测试提醒".to_owned(),
                message: "服务写好的原文。".to_owned(),
                at: (index % 2 == 0).then_some(Timestamp(1_797_400_000_000)),
                primary: primary.map(str::to_owned),
                secondary: secondary.map(str::to_owned),
                auto_hide_ms,
                pending: 0,
            })
        })
        .chain([
            // A danger alert without a switch offer.
            to_value(&ToastView {
                id: 9,
                level: Level::Danger,
                title: "测试提醒".to_owned(),
                message: "服务写好的原文。".to_owned(),
                at: Some(Timestamp(1_797_400_000_000)),
                primary: Some("立即重连".to_owned()),
                secondary: Some("打开轻舟".to_owned()),
                auto_hide_ms: None,
                pending: 0,
            }),
            // A danger toast with two lighter toasts waiting behind it ("另有 2 条提醒 · 查看").
            to_value(&ToastView {
                id: 10,
                level: Level::Danger,
                title: "测试提醒".to_owned(),
                message: "服务写好的原文。".to_owned(),
                at: Some(Timestamp(1_797_400_000_000)),
                primary: Some("立即重连".to_owned()),
                secondary: Some("打开轻舟".to_owned()),
                auto_hide_ms: None,
                pending: 2,
            }),
        ])
        .collect()
}

fn download_samples() -> Vec<Value> {
    vec![
        to_value(&DownloadOutcome {
            file_name: "qingzhou-diagnostics-20261216.zip".to_owned(),
            ok: true,
        }),
        to_value(&DownloadOutcome {
            file_name: "qingzhou-diagnostics-20261216-2.zip".to_owned(),
            ok: false,
        }),
        // A refused download whose suggested name could not be read.
        to_value(&DownloadOutcome {
            file_name: String::new(),
            ok: false,
        }),
    ]
}

struct CommandSpec {
    name: &'static str,
    windows: &'static [&'static str],
    /// Argument objects as `invoke(name, args)` sends them; empty when the command takes none.
    args: Vec<Value>,
    /// Arguments the shell must refuse even though they are well-formed JSON.
    refused_args: Vec<Value>,
    returns: Vec<Value>,
    rejects: Vec<Value>,
}

struct EventSpec {
    name: &'static str,
    window: &'static str,
    payloads: Vec<Value>,
}

fn commands() -> Vec<CommandSpec> {
    vec![
        CommandSpec {
            name: "qz_request",
            windows: &[MAIN_WINDOW],
            args: vec![
                json!({"request": {"type": "ping"}}),
                json!({"request": {"type": "select_line", "line_id": "line-1"}}),
            ],
            // Only the shell asks the service to prepare for quitting.
            refused_args: vec![json!({"request": {"type": "prepare_quit"}})],
            returns: vec![to_value(&Response::Pong), to_value(&Response::Ack)],
            rejects: request_error_samples(),
        },
        CommandSpec {
            name: "qz_link",
            windows: &[MAIN_WINDOW],
            args: Vec::new(),
            refused_args: Vec::new(),
            returns: link_samples(),
            rejects: Vec::new(),
        },
        CommandSpec {
            name: "qz_retry_link",
            windows: &[MAIN_WINDOW],
            args: Vec::new(),
            refused_args: Vec::new(),
            returns: vec![to_value(&())],
            rejects: Vec::new(),
        },
        CommandSpec {
            name: "qz_shell_info",
            windows: &[MAIN_WINDOW],
            args: Vec::new(),
            refused_args: Vec::new(),
            returns: [
                (true, false, false, true),
                (false, false, false, true),
                (false, true, false, true),
                // Elevated with another administrator's name and password.
                (false, true, true, true),
                // Started hidden in the tray (at sign-in).
                (false, false, false, false),
            ]
            .into_iter()
            .map(
                |(legacy_running, elevated, other_account, window_visible)| {
                    to_value(&ShellInfo {
                        shell_version: "1.2.3".to_owned(),
                        legacy_running,
                        elevated,
                        other_account,
                        window_visible,
                    })
                },
            )
            .collect(),
            rejects: Vec::new(),
        },
        CommandSpec {
            name: "qz_reveal_download",
            windows: &[MAIN_WINDOW],
            // The file name qz:download reported for a saved file.
            args: vec![json!({"file_name": "qingzhou-diagnostics-20261216.zip"})],
            refused_args: Vec::new(),
            returns: vec![to_value(&())],
            // A name the shell did not save in this session, or a file that is gone.
            rejects: vec![to_value(&RequestError::shell(
                ShellErrorCode::InvalidRequest,
            ))],
        },
        CommandSpec {
            name: "qz_pick_program",
            windows: &[MAIN_WINDOW],
            args: Vec::new(),
            refused_args: Vec::new(),
            returns: std::iter::once(to_value(&None::<PickedProgram>))
                .chain(
                    program_places()
                        .into_iter()
                        .zip(["MyTool.exe", "notepad.exe", "Tool.EXE"])
                        .map(|(place, name)| {
                            to_value(&Some(PickedProgram {
                                name: name.to_owned(),
                                place,
                            }))
                        }),
                )
                .collect(),
            // A guest, a failed dialog, or a choice that is not an .exe file.
            rejects: vec![to_value(&RequestError::shell(
                ShellErrorCode::InvalidRequest,
            ))],
        },
        CommandSpec {
            name: "qz_service_probe",
            windows: &[MAIN_WINDOW],
            args: Vec::new(),
            refused_args: Vec::new(),
            returns: std::iter::once(to_value(&ServiceProbe::NOT_INSTALLED))
                .chain(
                    run_states()
                        .into_iter()
                        .zip(start_types().into_iter().cycle())
                        .enumerate()
                        .map(|(i, (state, start_type))| {
                            to_value(&ServiceProbe {
                                installed: true,
                                state,
                                start_type,
                                pipe: i % 2 == 0,
                                start_failure: None,
                            })
                        }),
                )
                // A stopped service that said why it could not start: every reason.
                .chain(
                    qz_proto::ServiceStartFailure::ALL
                        .into_iter()
                        .map(|reason| {
                            to_value(&ServiceProbe {
                                installed: true,
                                state: RunState::Stopped,
                                start_type: StartType::Auto,
                                pipe: false,
                                start_failure: Some(reason),
                            })
                        }),
                )
                .collect(),
            rejects: Vec::new(),
        },
        CommandSpec {
            name: "qz_user_guide",
            windows: &[MAIN_WINDOW],
            args: Vec::new(),
            refused_args: Vec::new(),
            returns: vec![to_value(&UserGuide {
                text: "轻舟使用说明\n\n一、连接网络\n".to_owned(),
            })],
            // Missing, larger than 1 MiB, or not UTF-8 text.
            rejects: vec![to_value(&RequestError::shell(ShellErrorCode::NotFound))],
        },
        CommandSpec {
            name: "qz_save_backup",
            windows: &[MAIN_WINDOW],
            // `file` as `export_backup` answered it (`backup.file`).
            args: vec![json!({"file": backup_export_sample()})],
            // Not a backup name, or larger than a backup can be.
            refused_args: vec![
                json!({"file": {
                    "export_id": "backup-1",
                    "file_name": "qingzhou-diagnostics-20261216.zip",
                    "size_bytes": 21408,
                    "sha256": "0".repeat(64)
                }}),
                json!({"file": {
                    "export_id": "backup-1",
                    "file_name": "轻舟备份-20261216-102105.qzbackup",
                    "size_bytes": qz_proto::limits::MAX_IMPORT_TEXT_BYTES + 1,
                    "sha256": "0".repeat(64)
                }}),
            ],
            returns: vec![to_value(&SavedBackup {
                file_name: "轻舟备份-20261216-102105-2.qzbackup".to_owned(),
            })],
            rejects: vec![
                to_value(&RequestError::shell(ShellErrorCode::InvalidRequest)),
                to_value(&RequestError::shell(ShellErrorCode::ServiceUnavailable)),
                to_value(&RequestError::shell(ShellErrorCode::Timeout)),
                to_value(&RequestError::Service {
                    error: ErrorInfo {
                        code: ErrorCode::NotFound,
                        message: "服务写好的原文。".to_owned(),
                        detail: None,
                    },
                }),
                to_value(&RequestError::shell_with(
                    ShellErrorCode::TransferFailed,
                    crate::text::BACKUP_TRANSFER_FAILED,
                )),
                to_value(&RequestError::shell_with(
                    ShellErrorCode::SaveFailed,
                    crate::text::BACKUP_SAVE_FAILED,
                )),
            ],
        },
        CommandSpec {
            name: "qz_pick_backup",
            windows: &[MAIN_WINDOW],
            args: Vec::new(),
            refused_args: Vec::new(),
            returns: vec![
                to_value(&None::<PickedBackup>),
                to_value(&Some(PickedBackup {
                    name: "轻舟备份-20261216-102105.qzbackup".to_owned(),
                    text: zeroize::Zeroizing::new(
                        "{\"format\":\"qingzhou-backup\",\"version\":1}\n".to_owned(),
                    ),
                })),
            ],
            rejects: vec![
                to_value(&RequestError::shell_with(
                    ShellErrorCode::Unreadable,
                    crate::text::BACKUP_UNREADABLE,
                )),
                to_value(&RequestError::shell_with(
                    ShellErrorCode::TooLarge,
                    crate::text::BACKUP_TOO_LARGE,
                )),
                to_value(&RequestError::shell_with(
                    ShellErrorCode::NotText,
                    crate::text::BACKUP_NOT_TEXT,
                )),
                to_value(&RequestError::shell(ShellErrorCode::InvalidRequest)),
            ],
        },
        CommandSpec {
            name: "qz_get_autostart",
            windows: &[MAIN_WINDOW],
            args: Vec::new(),
            refused_args: Vec::new(),
            returns: vec![to_value(&true), to_value(&false)],
            rejects: Vec::new(),
        },
        CommandSpec {
            name: "qz_set_autostart",
            windows: &[MAIN_WINDOW],
            args: vec![json!({"enabled": true}), json!({"enabled": false})],
            refused_args: Vec::new(),
            // The state read back afterwards.
            returns: vec![to_value(&true), to_value(&false)],
            rejects: vec![
                to_value(&RequestError::shell_with(
                    ShellErrorCode::SaveFailed,
                    crate::text::AUTOSTART_FAILED,
                )),
                // Running as another administrator account.
                to_value(&RequestError::shell_with(
                    ShellErrorCode::InvalidRequest,
                    crate::text::AUTOSTART_OTHER_ACCOUNT,
                )),
            ],
        },
        CommandSpec {
            name: "toast_current",
            windows: &[TOAST_WINDOW],
            args: Vec::new(),
            refused_args: Vec::new(),
            returns: {
                let mut samples = toast_samples();
                samples.push(to_value(&None::<ToastView>));
                samples
            },
            rejects: Vec::new(),
        },
        CommandSpec {
            name: "toast_action",
            windows: &[TOAST_WINDOW],
            args: toast_buttons()
                .into_iter()
                .map(|button| json!({"id": 7, "button": button_name(button)}))
                .collect(),
            refused_args: vec![json!({"id": 7, "button": "explode"})],
            returns: vec![to_value(&())],
            rejects: vec![to_value(&RequestError::shell(
                ShellErrorCode::InvalidRequest,
            ))],
        },
    ]
}

fn events_list() -> Vec<EventSpec> {
    vec![
        EventSpec {
            name: events::EVENT,
            window: MAIN_WINDOW,
            // Protocol events pass unchanged; their own shapes are covered by the protocol
            // bindings. One sample shows they arrive as the bare tagged object.
            payloads: vec![to_value(&Event::CoreLog { lines: Vec::new() })],
        },
        EventSpec {
            name: events::LINK,
            window: MAIN_WINDOW,
            payloads: link_samples(),
        },
        EventSpec {
            name: events::NAVIGATE,
            window: MAIN_WINDOW,
            payloads: pages()
                .into_iter()
                .map(|page| to_value(&NavigatePayload::page(page)))
                .chain([to_value(&NavigatePayload {
                    page: Page::Lines,
                    line_id: qz_proto::LineId::new("line-1").ok(),
                })])
                .collect(),
        },
        EventSpec {
            name: events::TOAST,
            window: TOAST_WINDOW,
            payloads: toast_samples(),
        },
        EventSpec {
            name: events::DOWNLOAD,
            window: MAIN_WINDOW,
            payloads: download_samples(),
        },
        EventSpec {
            name: events::WINDOW,
            window: MAIN_WINDOW,
            payloads: [false, true]
                .into_iter()
                .map(|visible| to_value(&WindowPayload { visible }))
                .collect(),
        },
    ]
}

/* ---------------- Files ---------------- */

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("shell-contract")
}

fn event_file_name(name: &str) -> String {
    format!("{}.json", name.replace(':', "-"))
}

/// The value with every object's keys in sorted order, rebuilt from scratch. `serde_json` keeps
/// keys sorted by default but in insertion order when another crate in the build enables its
/// `preserve_order` feature (features are unified across a workspace build); inserting sorted
/// keys gives the same order either way.
fn canonical(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for key in keys {
                if let Some(v) = map.get(key) {
                    out.insert(key.clone(), canonical(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical).collect()),
        other => other.clone(),
    }
}

/// The canonical text of a fixture: sorted keys, two-space indentation, final newline.
fn render(value: &Value) -> String {
    match serde_json::to_string_pretty(&canonical(value)) {
        Ok(text) => format!("{text}\n"),
        Err(e) => panic!("fixture does not render: {e}"),
    }
}

/// Every fixture file as `(path relative to the fixture folder, content)`.
fn expected_files() -> Vec<(String, String)> {
    let commands = commands();
    let events = events_list();
    let index = json!({
        "format": FORMAT,
        "notes": [
            "Generated by the shell's tests (app/src-tauri/src/bridge/contract.rs); do not edit by hand.",
            "Regenerate with QZ_UPDATE_SHELL_CONTRACT=1 cargo test -p qingzhou-app contract.",
            "commands/<name>.json: args (objects as invoke sends them; empty when the command takes none), refused_args (well-formed but refused by the shell), returns (resolved values), rejects (rejection values).",
            "events/<name with ':' as '-'>.json: payloads emitted to the named window.",
            "windows: the only window labels whose capability grants the command or that receive the event."
        ],
        "commands": commands
            .iter()
            .map(|c| json!({"name": c.name, "windows": c.windows}))
            .collect::<Vec<_>>(),
        "events": events
            .iter()
            .map(|e| json!({"name": e.name, "file": event_file_name(e.name), "window": e.window}))
            .collect::<Vec<_>>(),
    });
    let mut files = vec![("index.json".to_owned(), render(&index))];
    for c in &commands {
        files.push((
            format!("commands/{}.json", c.name),
            render(&json!({
                "name": c.name,
                "windows": c.windows,
                "args": c.args,
                "refused_args": c.refused_args,
                "returns": c.returns,
                "rejects": c.rejects,
            })),
        ));
    }
    for e in &events {
        files.push((
            format!("events/{}", event_file_name(e.name)),
            render(&json!({
                "name": e.name,
                "window": e.window,
                "payloads": e.payloads,
            })),
        ));
    }
    files
}

fn json_files_in(dir: &Path) -> BTreeSet<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return BTreeSet::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str().map(str::to_owned))
        .filter(|name| name.ends_with(".json"))
        .collect()
}

#[test]
fn canonical_text_does_not_depend_on_insertion_order() {
    let mut a = serde_json::Map::new();
    a.insert("zeta".into(), json!(1));
    a.insert("alpha".into(), json!({"y": 2, "b": [ {"k": 1, "c": 2} ]}));
    let mut b = serde_json::Map::new();
    b.insert("alpha".into(), json!({"b": [ {"c": 2, "k": 1} ], "y": 2}));
    b.insert("zeta".into(), json!(1));
    let (a, b) = (render(&Value::Object(a)), render(&Value::Object(b)));
    assert_eq!(a, b);
    assert!(a.find("\"alpha\"") < a.find("\"zeta\""), "{a}");
    assert!(a.find("\"c\"") < a.find("\"k\""), "{a}");
}

#[test]
fn fixtures_match_the_shell() {
    let dir = fixture_dir();
    let update = std::env::var(UPDATE_ENV).is_ok_and(|v| v == "1");
    let files = expected_files();
    let expected: BTreeSet<String> = files.iter().map(|(path, _)| path.clone()).collect();

    for (relative, content) in &files {
        let path = dir.join(relative);
        if update {
            if let Some(parent) = path.parent()
                && let Err(e) = std::fs::create_dir_all(parent)
            {
                panic!("cannot create {}: {e}", parent.display());
            }
            if let Err(e) = std::fs::write(&path, content) {
                panic!("cannot write {relative}: {e}");
            }
            continue;
        }
        let actual = match std::fs::read_to_string(&path) {
            Ok(text) => text.replace("\r\n", "\n"),
            Err(e) => panic!("{relative} is missing ({e}); run with {UPDATE_ENV}=1"),
        };
        // First the meaning (independent of key order), then the exact canonical text.
        let parsed: Value = match serde_json::from_str(&actual) {
            Ok(v) => v,
            Err(e) => panic!("{relative} is not JSON: {e}"),
        };
        let wanted: Value = match serde_json::from_str(content) {
            Ok(v) => v,
            Err(e) => panic!("{relative}: generated text is not JSON: {e}"),
        };
        assert_eq!(
            parsed, wanted,
            "{relative} no longer matches the shell; if the change is intended, run with \
             {UPDATE_ENV}=1 and update the frontend"
        );
        assert_eq!(
            &actual, content,
            "{relative} has the right content but is not in canonical form (sorted keys, \
             two-space indentation); run with {UPDATE_ENV}=1"
        );
    }

    // No stale files: a file the shell no longer produces would keep the frontend testing a
    // command or event that is gone.
    for sub in ["commands", "events"] {
        for name in json_files_in(&dir.join(sub)) {
            let relative = format!("{sub}/{name}");
            if expected.contains(&relative) {
                continue;
            }
            if update {
                if let Err(e) = std::fs::remove_file(dir.join(&relative)) {
                    panic!("cannot remove stale {relative}: {e}");
                }
            } else {
                panic!("stale fixture {relative}; run with {UPDATE_ENV}=1");
            }
        }
    }
}

/* ---------------- The samples are what the shell accepts ---------------- */

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct QzRequestArgs {
    request: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevealArgs {
    #[allow(dead_code)]
    file_name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetAutostartArgs {
    #[allow(dead_code)]
    enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveBackupArgs {
    file: qz_proto::DiagnosticsExport,
}

/// `backup.file` of an `export_backup` answer.
fn backup_export_sample() -> Value {
    json!({
        "export_id": "backup-1",
        "file_name": "轻舟备份-20261216-102105.qzbackup",
        "size_bytes": 21408,
        "sha256": "ab".repeat(32)
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToastActionArgs {
    #[allow(dead_code)]
    id: u64,
    button: ToastButton,
}

#[test]
fn argument_samples_are_accepted_and_refusals_refused() {
    let invalid = Err(RequestError::shell(ShellErrorCode::InvalidRequest));
    for c in commands() {
        match c.name {
            "qz_request" => {
                for args in &c.args {
                    let parsed: QzRequestArgs = match serde_json::from_value(args.clone()) {
                        Ok(a) => a,
                        Err(e) => panic!("{args}: {e}"),
                    };
                    assert!(parse_request(parsed.request).is_ok(), "{args}");
                }
                for args in &c.refused_args {
                    let parsed: QzRequestArgs = match serde_json::from_value(args.clone()) {
                        Ok(a) => a,
                        Err(e) => panic!("{args}: {e}"),
                    };
                    assert_eq!(parse_request(parsed.request), invalid, "{args}");
                }
            }
            "qz_set_autostart" => {
                for args in &c.args {
                    assert!(
                        serde_json::from_value::<SetAutostartArgs>(args.clone()).is_ok(),
                        "{args}"
                    );
                }
                assert!(c.refused_args.is_empty());
            }
            "qz_save_backup" => {
                let file =
                    |args: &Value| match serde_json::from_value::<SaveBackupArgs>(args.clone()) {
                        Ok(a) => a.file,
                        Err(e) => panic!("{args}: {e}"),
                    };
                for args in &c.args {
                    assert!(crate::backup_files::is_saveable(&file(args)), "{args}");
                }
                for args in &c.refused_args {
                    assert!(!crate::backup_files::is_saveable(&file(args)), "{args}");
                }
            }
            "qz_reveal_download" => {
                for args in &c.args {
                    assert!(
                        serde_json::from_value::<RevealArgs>(args.clone()).is_ok(),
                        "{args}"
                    );
                }
                assert!(c.refused_args.is_empty());
            }
            "toast_action" => {
                let buttons: Vec<&str> = c
                    .args
                    .iter()
                    .map(
                        |args| match serde_json::from_value::<ToastActionArgs>(args.clone()) {
                            Ok(a) => button_name(a.button),
                            Err(e) => panic!("{args}: {e}"),
                        },
                    )
                    .collect();
                assert_eq!(
                    buttons,
                    toast_buttons()
                        .into_iter()
                        .map(button_name)
                        .collect::<Vec<_>>()
                );
                for args in &c.refused_args {
                    assert!(
                        serde_json::from_value::<ToastActionArgs>(args.clone()).is_err(),
                        "{args}"
                    );
                }
            }
            _ => {
                assert!(c.args.is_empty(), "{} takes no arguments", c.name);
                assert!(c.refused_args.is_empty(), "{}", c.name);
            }
        }
    }
}

/* ---------------- One command list everywhere ---------------- */

fn handler_commands() -> Vec<String> {
    let Some(start) = BRIDGE_SOURCE.find("generate_handler![") else {
        panic!("generate_handler! not found in bridge.rs");
    };
    let rest = BRIDGE_SOURCE
        .get(start + "generate_handler![".len()..)
        .unwrap_or_default();
    let Some(end) = rest.find(']') else {
        panic!("unterminated generate_handler!");
    };
    rest.get(..end)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn build_script_commands() -> Vec<String> {
    let Some(start) = BUILD_SCRIPT.find("const COMMANDS") else {
        panic!("COMMANDS not found in build.rs");
    };
    let rest = BUILD_SCRIPT.get(start..).unwrap_or_default();
    let Some(end) = rest.find("];") else {
        panic!("unterminated COMMANDS");
    };
    let body = rest.get(..end).unwrap_or_default();
    let body = body.get(body.find("&[").unwrap_or(0)..).unwrap_or_default();
    body.split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

fn capability(text: &str) -> Value {
    match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => panic!("capability does not parse: {e}"),
    }
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Commands of this app a capability grants (`allow-qz-link` → `qz_link`).
fn granted_commands(capability: &Value) -> BTreeSet<String> {
    strings(&capability["permissions"])
        .into_iter()
        .filter_map(|p| p.strip_prefix("allow-").map(|c| c.replace('-', "_")))
        .collect()
}

#[test]
fn command_list_agrees_everywhere() {
    let specs: Vec<String> = commands().iter().map(|c| c.name.to_owned()).collect();
    assert_eq!(handler_commands(), specs, "generate_handler! in bridge.rs");
    assert_eq!(build_script_commands(), specs, "COMMANDS in build.rs");

    for (text, label) in [
        (MAIN_CAPABILITY, MAIN_WINDOW),
        (TOAST_CAPABILITY, TOAST_WINDOW),
    ] {
        let cap = capability(text);
        assert_eq!(strings(&cap["windows"]), vec![label.to_owned()]);
        let expected: BTreeSet<String> = commands()
            .iter()
            .filter(|c| c.windows.contains(&label))
            .map(|c| c.name.to_owned())
            .collect();
        assert_eq!(
            granted_commands(&cap),
            expected,
            "commands granted to {label}"
        );
    }
}

/// Every event name the shell can emit is one of the constants in `events` and listed in the
/// contract: no string literal `"qz:…"` anywhere else in the shell's sources.
#[test]
fn events_are_the_listed_constants() {
    let listed: BTreeSet<&str> = events_list().iter().map(|e| e.name).collect();
    assert_eq!(
        listed,
        BTreeSet::from([
            events::EVENT,
            events::LINK,
            events::NAVIGATE,
            events::TOAST,
            events::DOWNLOAD,
            events::WINDOW
        ])
    );
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            panic!("cannot list {}", dir.display());
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let relative = path.strip_prefix(&src).unwrap_or(&path).to_path_buf();
            if relative == Path::new("events.rs") || relative == Path::new("bridge/contract.rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            assert!(
                !text.contains("\"qz:"),
                "{} names an event with a literal; use the constants in events.rs",
                relative.display()
            );
        }
    }
}

/* ---------------- Least privilege ---------------- */

#[test]
fn capabilities_grant_only_what_the_frontend_uses() {
    let main: BTreeSet<String> = strings(&capability(MAIN_CAPABILITY)["permissions"])
        .into_iter()
        .collect();
    let toast: BTreeSet<String> = strings(&capability(TOAST_CAPABILITY)["permissions"])
        .into_iter()
        .collect();
    let set = |items: &[&str]| {
        items
            .iter()
            .map(|s| (*s).to_owned())
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(
        main,
        set(&[
            // `listen` / `unlisten` of the shell's events.
            "core:event:allow-listen",
            "core:event:allow-unlisten",
            // The custom title bar: `data-tauri-drag-region` (drag, double-click) and the
            // caption buttons.
            "core:window:allow-start-dragging",
            "core:window:allow-internal-toggle-maximize",
            "core:window:allow-minimize",
            "core:window:allow-toggle-maximize",
            "core:window:allow-is-maximized",
            "core:window:allow-close",
            "allow-qz-request",
            "allow-qz-link",
            "allow-qz-retry-link",
            // The open-file dialog for a program (file name and place only) and the read-only
            // service query.
            "allow-qz-pick-program",
            "allow-qz-service-probe",
            // The installed user guide, read by the shell from its own directory.
            "allow-qz-user-guide",
            // Backups: saved to Downloads by the shell itself; read from a file the user picks.
            "allow-qz-save-backup",
            "allow-qz-pick-backup",
            // Start at sign-in: the current account's own entry only.
            "allow-qz-get-autostart",
            "allow-qz-set-autostart",
            "allow-qz-shell-info",
            // "Show in folder" for a file the shell itself saved.
            "allow-qz-reveal-download",
        ])
    );
    assert_eq!(
        toast,
        set(&[
            "core:event:allow-listen",
            "core:event:allow-unlisten",
            "allow-toast-current",
            "allow-toast-action",
        ])
    );
    for text in [MAIN_CAPABILITY, TOAST_CAPABILITY] {
        let cap = capability(text);
        assert_eq!(cap["local"], true);
        assert!(cap.get("remote").is_none(), "no remote origin may call");
    }
}

#[test]
fn security_configuration_stays_strict() {
    let conf: Value = match serde_json::from_str(TAURI_CONF) {
        Ok(v) => v,
        Err(e) => panic!("tauri.conf.json does not parse: {e}"),
    };
    let app = &conf["app"];
    let security = &app["security"];
    assert_eq!(app["withGlobalTauri"], false);
    assert_eq!(
        strings(&security["capabilities"]),
        vec!["main-window".to_owned(), "toast-window".to_owned()]
    );
    assert_eq!(security["freezePrototype"], true);
    assert_eq!(security["assetProtocol"]["enable"], false);
    assert!(
        security
            .get("dangerousDisableAssetCspModification")
            .is_none()
    );
    assert!(
        conf.get("plugins")
            .is_none_or(|p| p.as_object().is_some_and(|o| o.is_empty()))
    );
    let csp = &security["csp"];
    for (directive, value) in [
        ("default-src", "'self'"),
        ("script-src", "'self'"),
        ("connect-src", "ipc: http://ipc.localhost"),
        ("object-src", "'none'"),
        ("frame-src", "'none'"),
        ("worker-src", "'none'"),
        ("base-uri", "'none'"),
        ("form-action", "'none'"),
        ("frame-ancestors", "'none'"),
    ] {
        assert_eq!(csp[directive], value, "csp {directive}");
    }
    for window in app["windows"].as_array().into_iter().flatten() {
        // Windows are created by the shell, which attaches the navigation and download guards.
        assert_eq!(window["create"], false, "{window}");
        assert!(window.get("url").is_none(), "{window}");
    }
}
