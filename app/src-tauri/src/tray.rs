//! Tray icon and its native menu, rendered from [`crate::tray_model`]. Menu actions send the
//! matching protocol requests.
//!
//! Explorer restarts: the tray-icon crate (0.27.0, the version tauri 2.13 uses here) puts the
//! icon back itself. In its `src/platform_impl/windows/mod.rs`, `TrayIcon::new` registers the
//! "TaskbarCreated" message (`S_U_TASKBAR_RESTART`, from `RegisterWindowMessageA`) and lets it
//! through UIPI with `ChangeWindowMessageFilterEx`; the window procedure `tray_proc` answers
//! that message with `remove_tray_icon` and `register_tray_icon`, using the icon and tooltip it
//! keeps from the last `set_icon` and `set_tooltip` (so the ones set here). The menu stays
//! attached to the same hidden window.
//!
//! Deliberate differences from the previous version:
//! - The menu uses the system's native style; it is not owner-drawn.
//! - A left click on the icon toggles the main window (show or hide), not only shows it.
//! - Warning-level alerts appear in the toast window instead of bringing the main window to the
//!   front (only an unconfigured line does that, see `toast::on_alert`).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qz_proto::{Request, Timestamp};
use tauri::image::Image;
use tauri::menu::{CheckMenuItem, IsMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, UserAttentionType, Wry};

use crate::events::{self, MAIN_WINDOW, NavigatePayload, Page};
use crate::icons::{tray_icon_px, tray_icon_rgba};
use crate::service::{RequestError, ShellErrorCode, request_timeout};
use crate::shell::{Shell, TrayShown, emit_main, lock, request_quit};
use crate::tray_model::{
    self, Blink, Clock, DangerWatch, MenuModel, ToggleAction, TrayVisual, ids,
};
use crate::{main_window, sys, text, toast};

/// Our tray icon's id (distinct from anything the previous client registered).
pub const TRAY_ID: &str = "qingzhou-shell-tray";

/// Pace of the danger blink (as the previous version).
const BLINK_STEP: Duration = Duration::from_millis(600);
/// How often the taskbar theme is looked at (a cheap registry read).
const THEME_POLL: Duration = Duration::from_secs(5);
/// How often the connection time in the menu's second row moves on (as the previous version).
const SUBLINE_TICK: Duration = Duration::from_secs(1);

/// Danger blinking state and the menu's live row, kept in the shell.
#[derive(Default)]
pub struct TrayAlarm {
    watch: DangerWatch,
    blink: Blink,
    /// The native item of the menu's second row, while the menu has one.
    subline: Option<MenuItem<Wry>>,
    /// The one-second timer for that row runs.
    ticking: bool,
}

fn now() -> Timestamp {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    Timestamp(ms)
}

/// The icon size for the current scaling of the primary monitor (where the taskbar's
/// notification area lives by default).
fn icon_px(app: &AppHandle) -> u32 {
    let scale = app
        .primary_monitor()
        .ok()
        .flatten()
        .map(|m| m.scale_factor())
        .unwrap_or(1.0);
    tray_icon_px(scale)
}

fn current(app: &AppHandle, shell: &Shell) -> TrayShown {
    let cache = shell.cache();
    let link = shell.link.view();
    let status = cache.status.as_ref();
    let lines = cache.lines.as_ref();
    let clock = Clock {
        now: now(),
        utc_offset_minutes: sys::utc_offset_minutes(),
    };
    TrayShown {
        visual: tray_model::visual(&link, status),
        light_taskbar: sys::light_taskbar(),
        icon_px: icon_px(app),
        tooltip: tray_model::tooltip(&link, status, lines),
        menu: tray_model::menu(&link, status, lines, &clock),
        danger: tray_model::is_danger(&link, status),
    }
}

fn icon(visual: TrayVisual, light_taskbar: bool, px: u32) -> Image<'static> {
    Image::new_owned(tray_icon_rgba(visual, light_taskbar, px), px, px)
}

pub fn create(app: &AppHandle) -> tauri::Result<()> {
    let shell = app.state::<Shell>();
    let shown = current(app, &shell);
    let (menu, subline) = build_menu(app, &shown.menu)?;
    lock(&shell.tray_alarm).subline = subline;
    TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon(shown.visual, shown.light_taskbar, shown.icon_px))
        .tooltip(&shown.tooltip)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| on_menu(app, event.id().as_ref()))
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                main_window::toggle(tray.app_handle());
            }
        })
        .build(app)?;
    lock(&shell.tray_alarm).watch.observe(shown.danger);
    let ticks = shown.menu.ticks();
    *lock(&shell.tray_shown) = Some(shown);
    watch_taskbar_theme(app);
    if ticks {
        start_ticking(app);
    }
    Ok(())
}

/// Follows the taskbar's light/dark setting and the display scaling (a changed scale factor
/// also refreshes at once through the main window's scale-change event).
fn watch_taskbar_theme(app: &AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(THEME_POLL).await;
            let shell = app.state::<Shell>();
            if shell.is_quitting() {
                break;
            }
            let shown = lock(&shell.tray_shown)
                .as_ref()
                .map(|s| (s.light_taskbar, s.icon_px));
            if shown != Some((sys::light_taskbar(), icon_px(&app))) {
                refresh(&app);
            }
        }
    });
}

/// Brings the tray in line with the cached state, touching only what changed.
pub fn refresh(app: &AppHandle) {
    let shell = app.state::<Shell>();
    if shell.is_quitting() {
        return;
    }
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let next = current(app, &shell);
    let (entered_danger, blinking) = {
        let mut alarm = lock(&shell.tray_alarm);
        let entered = alarm.watch.observe(next.danger);
        if entered {
            alarm.blink.start();
        }
        (entered, alarm.blink.is_running())
    };
    let mut shown = lock(&shell.tray_shown);
    let previous = shown.as_ref();
    let icon_changed = previous.map(|p| (p.visual, p.light_taskbar, p.icon_px))
        != Some((next.visual, next.light_taskbar, next.icon_px));
    // While blinking, the blink task owns the icon.
    if icon_changed
        && !blinking
        && let Err(error) = tray.set_icon(Some(icon(next.visual, next.light_taskbar, next.icon_px)))
    {
        log::warn!("tray icon update failed: {error}");
    }
    if previous.map(|p| &p.tooltip) != Some(&next.tooltip) {
        let _ = tray.set_tooltip(Some(&next.tooltip));
    }
    match previous.map(|p| &p.menu) {
        Some(menu) if *menu == next.menu => {}
        // Only the connection time moved on: the row's text, not a new menu.
        Some(menu) if menu.same_but_subline_text(&next.menu) => {
            set_subline_text(&shell, next.menu.subline.as_deref());
        }
        _ => match build_menu(app, &next.menu) {
            Ok((menu, subline)) => {
                if let Err(error) = tray.set_menu(Some(menu)) {
                    log::warn!("tray menu update failed: {error}");
                }
                lock(&shell.tray_alarm).subline = subline;
            }
            Err(error) => log::warn!("tray menu build failed: {error}"),
        },
    }
    let ticks = next.menu.ticks();
    *shown = Some(next);
    drop(shown);
    if ticks {
        start_ticking(app);
    }
    if entered_danger {
        start_blinking(app);
        ask_for_attention(app);
    }
}

fn set_subline_text(shell: &Shell, text: Option<&str>) {
    let item = lock(&shell.tray_alarm).subline.clone();
    if let (Some(item), Some(text)) = (item, text)
        && let Err(error) = item.set_text(text)
    {
        log::debug!("tray subline update failed: {error}");
    }
}

/// Moves the connection time in the menu's second row on every second while the menu shows
/// that row; the timer ends when the row goes (disconnected, guest, link down). Only that row's
/// text changes; any other change goes through [`refresh`].
fn start_ticking(app: &AppHandle) {
    {
        let shell = app.state::<Shell>();
        let mut alarm = lock(&shell.tray_alarm);
        if alarm.ticking {
            return;
        }
        alarm.ticking = true;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(SUBLINE_TICK).await;
            let shell = app.state::<Shell>();
            if shell.is_quitting() {
                break;
            }
            let cache = shell.cache();
            let clock = Clock {
                now: now(),
                utc_offset_minutes: sys::utc_offset_minutes(),
            };
            let next = tray_model::menu(
                &shell.link.view(),
                cache.status.as_ref(),
                cache.lines.as_ref(),
                &clock,
            );
            if !next.ticks() {
                break;
            }
            let mut shown = lock(&shell.tray_shown);
            let Some(current) = shown.as_mut() else {
                break;
            };
            if current.menu.same_but_subline_text(&next) {
                if current.menu.subline != next.subline {
                    set_subline_text(&shell, next.subline.as_deref());
                    current.menu.subline = next.subline;
                }
            } else {
                // Something else changed too: the full refresh handles it.
                drop(shown);
                refresh(&app);
            }
        }
        lock(&app.state::<Shell>().tray_alarm).ticking = false;
    });
}

/// Runs the blink sequence; afterwards the icon shows the current state again.
fn start_blinking(app: &AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(BLINK_STEP).await;
            let shell = app.state::<Shell>();
            if shell.is_quitting() {
                return;
            }
            let Some(tray) = app.tray_by_id(TRAY_ID) else {
                return;
            };
            let (danger, light, px, visual) = match lock(&shell.tray_shown).as_ref() {
                Some(s) => (s.danger, s.light_taskbar, s.icon_px, s.visual),
                None => (false, false, tray_icon_px(1.0), TrayVisual::Disconnected),
            };
            let step = lock(&shell.tray_alarm).blink.tick(danger);
            match step {
                Some(blink_visual) => {
                    let _ = tray.set_icon(Some(icon(blink_visual, light, px)));
                }
                None => {
                    let _ = tray.set_icon(Some(icon(visual, light, px)));
                    return;
                }
            }
        }
    });
}

/// Flashes the taskbar button when the main window is open (the previous version did the
/// same); a hidden window has no taskbar button to flash.
fn ask_for_attention(app: &AppHandle) {
    let Some(window) = app.get_webview_window(MAIN_WINDOW) else {
        return;
    };
    if window.is_visible().unwrap_or(false)
        && let Err(error) = window.request_user_attention(Some(UserAttentionType::Critical))
    {
        log::debug!("request_user_attention failed: {error}");
    }
}

/// Forces the menu to be rebuilt on the next refresh (check marks toggle natively on click).
fn invalidate_menu(app: &AppHandle) {
    let shell = app.state::<Shell>();
    let mut shown = lock(&shell.tray_shown);
    if let Some(shown) = shown.as_mut() {
        shown.menu.lines.clear();
        shown.menu.header.clear();
    }
}

/// The native menu, and its second-row item when it has one (its text is updated in place).
fn build_menu(
    app: &AppHandle,
    model: &MenuModel,
) -> tauri::Result<(Menu<Wry>, Option<MenuItem<Wry>>)> {
    let header = MenuItem::with_id(app, ids::HEADER, &model.header, false, None::<&str>)?;
    if model.guest {
        // Another account manages Qingzhou: nothing here may change the connection.
        let open = MenuItem::with_id(app, ids::OPEN, text::MENU_OPEN, true, None::<&str>)?;
        let quit = MenuItem::with_id(app, ids::QUIT, text::MENU_QUIT, true, None::<&str>)?;
        let separator = PredefinedMenuItem::separator(app)?;
        let menu = Menu::with_items(app, &[&header, &separator, &open, &quit])?;
        return Ok((menu, None));
    }
    let subline = model
        .subline
        .as_deref()
        .map(|text| MenuItem::with_id(app, ids::SUBLINE, text, false, None::<&str>))
        .transpose()?;
    let (toggle_id, toggle_label) = match model.toggle {
        ToggleAction::Connect => (ids::CONNECT, text::MENU_CONNECT),
        // Cancelling an attempt is a "disconnect" request in the protocol.
        ToggleAction::Cancel => (ids::DISCONNECT, text::MENU_CANCEL),
        ToggleAction::Disconnect => (ids::DISCONNECT, text::MENU_DISCONNECT),
        ToggleAction::Stopping => (ids::DISCONNECT, text::MENU_STOPPING),
    };
    let toggle = MenuItem::with_id(
        app,
        toggle_id,
        toggle_label,
        model.toggle_enabled,
        None::<&str>,
    )?;
    let verify = MenuItem::with_id(
        app,
        ids::VERIFY,
        text::MENU_VERIFY,
        model.verify_enabled,
        None::<&str>,
    )?;

    let line_items: Vec<CheckMenuItem<Wry>> = model
        .lines
        .iter()
        .map(|entry| {
            CheckMenuItem::with_id(
                app,
                entry.menu_id.as_str(),
                &entry.label,
                entry.enabled,
                entry.checked,
                None::<&str>,
            )
        })
        .collect::<tauri::Result<_>>()?;
    let empty = MenuItem::with_id(
        app,
        ids::LINES_EMPTY,
        text::MENU_LINES_EMPTY,
        false,
        None::<&str>,
    )?;
    let manage = MenuItem::with_id(
        app,
        ids::MANAGE_LINES,
        text::MENU_MANAGE_LINES,
        true,
        None::<&str>,
    )?;
    let lines_separator = PredefinedMenuItem::separator(app)?;
    let mut line_refs: Vec<&dyn IsMenuItem<Wry>> = line_items
        .iter()
        .map(|i| i as &dyn IsMenuItem<Wry>)
        .collect();
    if line_refs.is_empty() {
        line_refs.push(&empty);
    }
    line_refs.push(&lines_separator);
    line_refs.push(&manage);
    let lines = Submenu::with_id_and_items(app, ids::LINES, text::MENU_LINES, true, &line_refs)?;

    let open = MenuItem::with_id(app, ids::OPEN, text::MENU_OPEN, true, None::<&str>)?;
    let quit = MenuItem::with_id(app, ids::QUIT, text::MENU_QUIT, true, None::<&str>)?;
    let separator_a = PredefinedMenuItem::separator(app)?;
    let separator_b = PredefinedMenuItem::separator(app)?;
    let separator_c = PredefinedMenuItem::separator(app)?;
    let mut items: Vec<&dyn IsMenuItem<Wry>> = vec![&header];
    if let Some(subline) = &subline {
        items.push(subline);
    }
    items.extend([
        &separator_a as &dyn IsMenuItem<Wry>,
        &lines,
        &separator_b,
        &toggle,
        &verify,
        &separator_c,
        &open,
        &quit,
    ]);
    let menu = Menu::with_items(app, &items)?;
    Ok((menu, subline))
}

fn on_menu(app: &AppHandle, id: &str) {
    match id {
        ids::OPEN => main_window::show(app),
        ids::QUIT => request_quit(app),
        ids::MANAGE_LINES => {
            main_window::show(app);
            emit_main(app, events::NAVIGATE, NavigatePayload::page(Page::Lines));
        }
        ids::CONNECT => send_from_shell(app, Request::Connect),
        ids::DISCONNECT => send_from_shell(app, Request::Disconnect),
        ids::VERIFY => send_from_shell(app, Request::VerifyNow),
        other => {
            if let Some(line_id) = tray_model::line_id_from_menu_id(other) {
                invalidate_menu(app);
                send_from_shell(app, Request::SelectLine { line_id });
            }
        }
    }
}

/// Text for a failed shell-initiated request: the service's own message, or a shell text.
fn failure_text(error: &RequestError) -> String {
    match error {
        RequestError::Service { error } => error.message.clone(),
        RequestError::Shell {
            message: Some(message),
            ..
        } => message.clone(),
        RequestError::Shell {
            code,
            message: None,
        } => match code {
            ShellErrorCode::ServiceUnavailable => text::ERR_SERVICE_UNAVAILABLE,
            ShellErrorCode::IncompatibleService => text::ERR_INCOMPATIBLE,
            ShellErrorCode::Timeout => text::ERR_TIMEOUT,
            // The tray reads and writes no files; listed for completeness.
            ShellErrorCode::InvalidRequest
            | ShellErrorCode::NotFound
            | ShellErrorCode::Unreadable
            | ShellErrorCode::TooLarge
            | ShellErrorCode::NotText
            | ShellErrorCode::TransferFailed
            | ShellErrorCode::SaveFailed => text::ERR_INVALID,
        }
        .to_owned(),
    }
}

/// Sends a request on behalf of the tray or a toast; failures are shown in a toast. The
/// resulting state arrives as events.
pub fn send_from_shell(app: &AppHandle, request: Request) {
    let app = app.clone();
    let link = app.state::<Shell>().link.clone();
    tauri::async_runtime::spawn(async move {
        let limit = request_timeout(&request);
        if let Err(error) = link.request(request, limit).await {
            toast::notice(&app, &failure_text(&error));
        }
        refresh(&app);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use qz_proto::{ErrorCode, ErrorInfo};

    #[test]
    fn service_text_is_shown_unchanged() {
        let error = RequestError::Service {
            error: ErrorInfo::with_message(ErrorCode::NoUsableLine, "服务原文"),
        };
        assert_eq!(failure_text(&error), "服务原文");
        assert_eq!(
            failure_text(&RequestError::shell(ShellErrorCode::Timeout)),
            text::ERR_TIMEOUT
        );
    }
}
