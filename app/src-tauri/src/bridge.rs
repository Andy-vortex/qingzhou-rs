//! Tauri commands. The shell forwards protocol requests and does not interpret them.
//!
//! Every command listed in `generate_handler!` below must also be listed in `build.rs` and
//! granted in a capability file, or the frontend cannot call it. The `contract` tests check
//! that these lists agree and keep `fixtures/shell-contract/` in step with the payload shapes.

use qz_proto::{Request, Response, Validate};
use tauri::{AppHandle, State};

use crate::backup_files::{self, PickedBackup, SavedBackup};
use crate::events::ShellInfo;
use crate::link::LinkView;
use crate::pick_program::{self, PickedProgram};
use crate::service::{RequestError, ShellErrorCode, request_timeout};
use crate::service_probe::{self, ServiceProbe};
use crate::shell::Shell;
use crate::toast::{self, ToastButton, ToastView};
use crate::user_guide::{self, UserGuide};
use qz_proto::DiagnosticsExport;

pub fn handler() -> impl Fn(tauri::ipc::Invoke) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
        qz_request,
        qz_link,
        qz_retry_link,
        qz_shell_info,
        qz_reveal_download,
        qz_pick_program,
        qz_service_probe,
        qz_user_guide,
        qz_save_backup,
        qz_pick_backup,
        qz_get_autostart,
        qz_set_autostart,
        toast_current,
        toast_action,
    ]
}

/// Longest file name `qz_reveal_download` looks at.
const REVEAL_NAME_MAX_CHARS: usize = 255;

/// "打开所在文件夹" after a saved diagnostics package: opens File Explorer with the file
/// selected. Only a file this shell saved in this session, named by the file name `qz:download`
/// reported; the frontend cannot name any other path. Rejected (`invalid_request`) otherwise.
#[tauri::command(rename_all = "snake_case")]
async fn qz_reveal_download(app: AppHandle, file_name: String) -> Result<(), RequestError> {
    let invalid = RequestError::shell(ShellErrorCode::InvalidRequest);
    if file_name.chars().count() > REVEAL_NAME_MAX_CHARS {
        return Err(invalid);
    }
    if crate::downloads::show_saved_in_folder(&app, &file_name) {
        Ok(())
    } else {
        Err(invalid)
    }
}

/// "添加程序" for the routing lists: the system's open-file dialog for `.exe` files, owned by
/// the main window. `null` when the user cancelled, else the file name (as spelled on disk) and
/// where the file lives; never the full path. Refused (`invalid_request`) for a guest, when the
/// dialog fails, or when the choice is not an `.exe` file.
#[tauri::command(rename_all = "snake_case")]
async fn qz_pick_program(
    app: AppHandle,
    shell: State<'_, Shell>,
) -> Result<Option<PickedProgram>, RequestError> {
    let invalid = RequestError::shell(ShellErrorCode::InvalidRequest);
    if shell.link.view().is_guest() {
        return Err(invalid);
    }
    let owner = main_window_handle(&app);
    // The dialog blocks its thread until the user answers: a thread of its own.
    let (answer, answered) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("pick-program".to_owned())
        .spawn(move || {
            let _ = answer.send(pick_program::pick(owner));
        })
        .map_err(|_| invalid.clone())?;
    match answered.await {
        Ok(Ok(choice)) => Ok(choice),
        _ => Err(invalid),
    }
}

/// The main window's handle as an integer (0 when there is none), to own the dialog.
fn main_window_handle(app: &AppHandle) -> isize {
    #[cfg(windows)]
    {
        use tauri::Manager;
        app.get_webview_window(crate::events::MAIN_WINDOW)
            .and_then(|w| w.hwnd().ok())
            .map_or(0, |h| h.0 as isize)
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        0
    }
}

/// Why the service cannot be reached: whether it is installed, its state and start type, and
/// whether its control pipe exists. Read-only (query rights only; nothing is started, stopped
/// or changed), so also for guests.
#[tauri::command(rename_all = "snake_case")]
async fn qz_service_probe() -> ServiceProbe {
    tauri::async_runtime::spawn_blocking(service_probe::probe)
        .await
        .unwrap_or(ServiceProbe::NOT_INSTALLED)
}

/// The user guide installed next to the shell (`使用说明.txt`), for reading in the window. The
/// path is the shell's own; the page names none. `not_found` when the file is missing (as
/// while developing), larger than 1 MiB or not UTF-8 text. Also for guests.
#[tauri::command(rename_all = "snake_case")]
async fn qz_user_guide() -> Result<UserGuide, RequestError> {
    tauri::async_runtime::spawn_blocking(user_guide::read_installed)
        .await
        .ok()
        .flatten()
        .ok_or(RequestError::shell(ShellErrorCode::NotFound))
}

/// Saves an exported backup (`file` from `export_backup`'s answer) to the Downloads folder:
/// the shell reads it from the service with `read_diagnostics_chunk`, checks size and SHA-256,
/// and writes it under the service's file name (`-2`, `-3`, … when taken; never over an
/// existing file). Returns the name it was saved under; `qz_reveal_download` shows it.
/// Rejected: `invalid_request` for a guest or a file that is not a backup; the link's own
/// failures (`service_unavailable`, `timeout`, the service's errors); `transfer_failed` when
/// the file did not arrive whole; `save_failed` when it could not be written. The content never
/// reaches the log or an error.
#[tauri::command(rename_all = "snake_case")]
async fn qz_save_backup(
    app: AppHandle,
    shell: State<'_, Shell>,
    file: DiagnosticsExport,
) -> Result<SavedBackup, RequestError> {
    if shell.link.view().is_guest() || !backup_files::is_saveable(&file) {
        return Err(RequestError::shell(ShellErrorCode::InvalidRequest));
    }
    let link = shell.link.clone();
    let bytes = backup_files::fetch(&file, |request| {
        let link = link.clone();
        async move {
            let limit = request_timeout(&request);
            link.request(request, limit).await
        }
    })
    .await?;
    let save_failed =
        || RequestError::shell_with(ShellErrorCode::SaveFailed, crate::text::BACKUP_SAVE_FAILED);
    let folder = crate::downloads::downloads_folder().ok_or_else(save_failed)?;
    let name = file.file_name.clone();
    let written = tauri::async_runtime::spawn_blocking(move || {
        backup_files::write_new(&folder, &name, &bytes)
    })
    .await;
    let path = match written {
        Ok(Ok(path)) => path,
        _ => return Err(save_failed()),
    };
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .ok_or_else(save_failed)?;
    crate::downloads::remember_saved(&app, file_name.clone(), path);
    Ok(SavedBackup { file_name })
}

/// "选择备份文件": the system's open-file dialog (轻舟备份 *.qzbackup;*.json, or all files),
/// owned by the main window. `null` when cancelled, else `{ name, text }`: the file name (no
/// folder) and its UTF-8 text without BOM, at most the protocol's 1.5 MiB. Rejected with a
/// sentence in `message`: `unreadable`, `too_large`, `not_text`; `invalid_request` for a
/// guest or when the dialog fails. The text never reaches the log.
#[tauri::command(rename_all = "snake_case")]
async fn qz_pick_backup(
    app: AppHandle,
    shell: State<'_, Shell>,
) -> Result<Option<PickedBackup>, RequestError> {
    let invalid = RequestError::shell(ShellErrorCode::InvalidRequest);
    if shell.link.view().is_guest() {
        return Err(invalid);
    }
    let owner = main_window_handle(&app);
    let (answer, answered) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("pick-backup".to_owned())
        .spawn(move || {
            let _ = answer.send(backup_files::pick(owner));
        })
        .map_err(|_| invalid.clone())?;
    answered.await.unwrap_or(Err(invalid))
}

/// "开机时启动轻舟" for the current Windows account: whether its own start-up entry exists
/// and starts this program. Not the service's `launch_at_login` (that one is the same for every
/// account). Also for guests.
#[tauri::command(rename_all = "snake_case")]
async fn qz_get_autostart(shell: State<'_, Shell>) -> Result<bool, RequestError> {
    Ok(shell.autostart.enabled())
}

/// Turns start at sign-in on or off for the current Windows account only; returns the state
/// read back afterwards. Rejected with `save_failed` and a sentence when the entry could not be
/// changed. Also for guests.
#[tauri::command(rename_all = "snake_case")]
async fn qz_set_autostart(shell: State<'_, Shell>, enabled: bool) -> Result<bool, RequestError> {
    // Running as another administrator: its start-up entry, not the signed-in user's.
    if crate::sys::runs_as_other_account() {
        return Err(RequestError::shell_with(
            ShellErrorCode::InvalidRequest,
            crate::text::AUTOSTART_OTHER_ACCOUNT,
        ));
    }
    shell.autostart.set(enabled).map_err(|_| {
        RequestError::shell_with(ShellErrorCode::SaveFailed, crate::text::AUTOSTART_FAILED)
    })
}

/// A diagnostics package carries the end of the interface's own log (`shell.log`, at most the
/// protocol's `MAX_UI_LOG_BYTES`, whole lines). The shell reads it itself; whatever the page put
/// there is replaced. When the log cannot be read the field stays empty and the export goes on.
fn with_ui_log(request: Request) -> Request {
    match request {
        Request::ExportDiagnostics { .. } => Request::ExportDiagnostics {
            ui_log: crate::logging::log_path().and_then(|path| {
                crate::logging::tail(&path, qz_proto::limits::MAX_UI_LOG_BYTES)
                    .filter(|log| !log.is_empty())
            }),
        },
        other => other,
    }
}

/// Parses and checks a request from the frontend without trusting it.
///
/// `prepare_quit` is refused: it disconnects, and only the shell decides that the user is
/// quitting (tray "退出", or closing the window with "close to tray" off).
fn parse_request(request: serde_json::Value) -> Result<Request, RequestError> {
    let invalid = || RequestError::shell(ShellErrorCode::InvalidRequest);
    let request: Request = serde_json::from_value(request).map_err(|_| invalid())?;
    if request == Request::PrepareQuit {
        return Err(invalid());
    }
    request.validate().map_err(|_| invalid())?;
    Ok(request)
}

/// Sends one protocol request to the service and returns its response.
///
/// Known limitation: a `preview_import` request carries the pasted text, file content or
/// subscription address. It reaches the shell as a JSON value, and that intermediate copy is
/// not wiped from memory when freed; only the protocol's own `SecretText` and encoded frames
/// are. The webview holds a copy of the same text anyway.
#[tauri::command(rename_all = "snake_case")]
async fn qz_request(
    shell: State<'_, Shell>,
    request: serde_json::Value,
) -> Result<Response, RequestError> {
    let request = with_ui_log(parse_request(request)?);
    let limit = request_timeout(&request);
    shell.link.request(request, limit).await
}

/// Current state of the link to the service.
#[tauri::command(rename_all = "snake_case")]
fn qz_link(shell: State<'_, Shell>) -> LinkView {
    shell.link.view()
}

/// Try reaching the service right away.
#[tauri::command(rename_all = "snake_case")]
fn qz_retry_link(shell: State<'_, Shell>) {
    shell.link.retry_now();
}

/// The shell's own facts: its version, and whether another `Qingzhou.exe` (the previous
/// version) is running (see [`ShellInfo::legacy_running`]). Async so the process listing does
/// not run on the main thread.
#[tauri::command(rename_all = "snake_case")]
async fn qz_shell_info(app: AppHandle) -> ShellInfo {
    ShellInfo {
        shell_version: app.package_info().version.to_string(),
        legacy_running: crate::legacy::legacy_running(),
        elevated: crate::sys::process_elevated(),
        other_account: crate::sys::runs_as_other_account(),
        window_visible: crate::main_window::is_shown(&app),
    }
}

/// Toast window: content of the toast currently shown, if any.
#[tauri::command(rename_all = "snake_case")]
fn toast_current(app: AppHandle) -> Option<ToastView> {
    toast::current(&app)
}

/// Toast window: a button was pressed on toast `id`. Rejected when that toast is no longer
/// shown or does not offer the button.
#[tauri::command(rename_all = "snake_case")]
fn toast_action(app: AppHandle, id: u64, button: ToastButton) -> Result<(), RequestError> {
    if toast::act(&app, id, button) {
        Ok(())
    } else {
        Err(RequestError::shell(ShellErrorCode::InvalidRequest))
    }
}

#[cfg(test)]
mod contract;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn requests_are_parsed_and_validated() {
        assert_eq!(parse_request(json!({"type": "ping"})), Ok(Request::Ping));
        let invalid = Err(RequestError::shell(ShellErrorCode::InvalidRequest));
        // Only the shell itself may ask the service to disconnect for quitting.
        assert_eq!(parse_request(json!({"type": "prepare_quit"})), invalid);
        assert_eq!(parse_request(json!({"type": "no_such_request"})), invalid);
        assert_eq!(parse_request(json!("ping")), invalid);
        // A diagnostics export carries the shell's own log, never text from the page.
        let export = with_ui_log(Request::ExportDiagnostics {
            ui_log: Some("from the page".to_owned()),
        });
        assert!(matches!(
            &export,
            Request::ExportDiagnostics { ui_log } if ui_log.as_deref() != Some("from the page")
                && ui_log.as_ref().is_none_or(|log| log.len() <= qz_proto::limits::MAX_UI_LOG_BYTES)
        ));
        assert_eq!(with_ui_log(Request::Ping), Request::Ping);
        // A backup request the protocol refuses is refused without echoing its content.
        let refused = parse_request(json!({
            "type": "preview_restore",
            "text": "secret-backup\u{1}",
            "passphrase": "secret-passphrase"
        }));
        assert_eq!(refused, invalid);
        assert!(!format!("{refused:?}").contains("secret"));
        assert!(
            parse_request(json!({"type": "export_backup", "passphrase": "p", "ui": null})).is_ok()
        );
        assert_eq!(
            parse_request(json!({"type": "select_line", "line_id": "../x"})),
            invalid
        );
        assert_eq!(
            parse_request(
                json!({"type": "rename_line", "line_id": "a", "name": "名".repeat(10_000)})
            ),
            invalid
        );
        assert_eq!(
            parse_request(
                json!({"type": "list_activity", "before": null, "limit": 0, "kinds": []})
            ),
            invalid
        );
    }
}
