//! Main window: creation with navigation guards, show/hide/toggle, close-to-tray, and
//! remembering its geometry across runs.

use std::fs;
use std::path::PathBuf;

use tauri::webview::NewWindowResponse;
use tauri::{
    AppHandle, LogicalSize, Manager, Monitor, PhysicalPosition, WebviewWindow,
    WebviewWindowBuilder, Window, WindowEvent,
};

use crate::events::{self, MAIN_WINDOW, WindowPayload};
use crate::service::quit::{CloseAction, close_action};
use crate::shell::{Shell, emit_main, lock, request_quit};
use crate::window_geometry::{self, Limits, Placement, Rect, SavedWindow, Screen};
use crate::{nav_guard, toast};

const STATE_FILE: &str = "window-state.json";
/// Files larger than this are not even parsed.
const STATE_FILE_MAX_BYTES: u64 = 4096;

/// Size and position of the window while it is in its normal (not minimized/maximized) state.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct GeometryTracker {
    normal: Option<SavedWindow>,
    maximized: bool,
}

/// Creates the main window from its `tauri.conf.json` entry (which has `create: false`) so
/// the navigation guard can be attached. The window starts hidden.
pub fn create(app: &AppHandle) -> tauri::Result<WebviewWindow> {
    let config = app
        .config()
        .app
        .windows
        .iter()
        .find(|w| w.label == MAIN_WINDOW)
        .cloned()
        .ok_or_else(|| tauri::Error::WindowNotFound)?;
    let window = WebviewWindowBuilder::from_config(app, &config)?
        .visible(false)
        .on_navigation(nav_guard::allow_navigation)
        .on_new_window(|_, _| NewWindowResponse::Deny)
        // The single exception to "no downloads": see `downloads`.
        .on_download(crate::downloads::on_download)
        .build()?;
    restore(app, &window, &config_limits(&config));
    Ok(window)
}

fn config_limits(config: &tauri::utils::config::WindowConfig) -> Limits {
    Limits {
        default_width: config.width,
        default_height: config.height,
        min_width: config.min_width.unwrap_or(config.width),
        min_height: config.min_height.unwrap_or(config.height),
    }
}

fn state_path(app: &AppHandle) -> Option<PathBuf> {
    match app.path().app_config_dir() {
        Ok(dir) => Some(dir.join(STATE_FILE)),
        Err(error) => {
            log::warn!("no config directory: {error}");
            None
        }
    }
}

fn load_saved(app: &AppHandle) -> Option<SavedWindow> {
    let path = state_path(app)?;
    let meta = fs::metadata(&path).ok()?;
    if meta.len() > STATE_FILE_MAX_BYTES {
        return None;
    }
    let bytes = fs::read(&path).ok()?;
    serde_json::from_slice::<SavedWindow>(&bytes)
        .ok()
        .filter(window_geometry::is_plausible)
}

fn screens(window: &WebviewWindow) -> (Vec<Screen>, Option<usize>) {
    let monitors = window.available_monitors().unwrap_or_default();
    let primary = window.primary_monitor().ok().flatten();
    let index = primary.as_ref().and_then(|p| {
        monitors
            .iter()
            .position(|m| m.position() == p.position() && m.size() == p.size())
    });
    (monitors.iter().map(to_screen).collect(), index)
}

fn to_screen(monitor: &Monitor) -> Screen {
    let area = monitor.work_area();
    Screen {
        work_area: Rect {
            x: area.position.x,
            y: area.position.y,
            width: area.size.width,
            height: area.size.height,
        },
        scale: monitor.scale_factor(),
    }
}

fn apply(window: &WebviewWindow, placement: &Placement) {
    if let Err(error) = window.set_size(LogicalSize::new(placement.width, placement.height)) {
        log::warn!("set_size failed: {error}");
    }
    if let Some((x, y)) = placement.position
        && let Err(error) = window.set_position(PhysicalPosition::new(x, y))
    {
        log::warn!("set_position failed: {error}");
    }
}

fn restore(app: &AppHandle, window: &WebviewWindow, limits: &Limits) {
    let saved = load_saved(app);
    let (screens, primary) = screens(window);
    let placement = window_geometry::plan(saved.as_ref(), &screens, primary, limits);
    apply(window, &placement);
    if placement.maximized {
        let _ = window.maximize();
    }
    let shell = app.state::<Shell>();
    let mut tracker = lock(&shell.geometry);
    tracker.maximized = placement.maximized;
    tracker.normal = placement.position.map(|(x, y)| SavedWindow {
        version: window_geometry::FORMAT_VERSION,
        x,
        y,
        width: placement.width,
        height: placement.height,
        maximized: false,
    });
}

/// Writes the remembered geometry. Synchronous on purpose: it also runs during shutdown.
pub fn save(app: &AppHandle) {
    let shell = app.state::<Shell>();
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        track(&shell, &window);
    }
    let tracker = *lock(&shell.geometry);
    let Some(mut saved) = tracker.normal else {
        return;
    };
    saved.maximized = tracker.maximized;
    let Some(path) = state_path(app) else {
        return;
    };
    let result = (|| -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let bytes = serde_json::to_vec_pretty(&saved).map_err(std::io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, &path)
    })();
    if let Err(error) = result {
        log::warn!("could not save window state: {error}");
    }
}

/// Records the current normal-state geometry, ignoring minimized/maximized/hidden states.
fn track(shell: &Shell, window: &WebviewWindow) {
    let visible = window.is_visible().unwrap_or(false);
    let minimized = window.is_minimized().unwrap_or(true);
    if !visible || minimized {
        return;
    }
    let maximized = window.is_maximized().unwrap_or(false);
    let mut tracker = lock(&shell.geometry);
    tracker.maximized = maximized;
    if maximized {
        return;
    }
    let (Ok(position), Ok(size), Ok(scale)) = (
        window.outer_position(),
        window.inner_size(),
        window.scale_factor(),
    ) else {
        return;
    };
    let logical = size.to_logical::<f64>(scale);
    tracker.normal = Some(SavedWindow {
        version: window_geometry::FORMAT_VERSION,
        x: position.x,
        y: position.y,
        width: logical.width.round(),
        height: logical.height.round(),
        maximized: false,
    });
}

/// Shows, restores and focuses the main window, pulling it back on screen if a monitor
/// change left it unreachable. Every way of opening the window goes through here: the tray's
/// "打开主窗口" and left click, the toast buttons that open Qingzhou, a second launch (also
/// after a start at sign-in, which itself stays hidden) and the start without `--hidden`.
///
/// Windows only lets the foreground process hand the foreground on. A second launch gives it to
/// this process first (the single-instance plugin calls `AllowSetForegroundWindow` with this
/// process's id before it forwards its arguments). Where that is not enough (a tray click after
/// the user switched elsewhere, the toast), [`raise`] adds the previous version's fallback.
pub fn show(app: &AppHandle) {
    let Some(window) = app.get_webview_window(MAIN_WINDOW) else {
        return;
    };
    if !window.is_maximized().unwrap_or(false) {
        ensure_reachable(&window);
    }
    raise(&window);
    // Always sent, also when the window was already shown: a lost or late "hidden" must never
    // leave the frontend's clock stopped while the window is on screen.
    emit_main(app, events::WINDOW, WindowPayload { visible: true });
}

/// The steps of bringing a window to the front, so their order can be tested.
pub trait Raise {
    fn is_minimized(&self) -> bool;
    fn unminimize(&self);
    fn show(&self);
    fn set_topmost(&self, on: bool);
    fn focus(&self);
}

impl Raise for WebviewWindow {
    fn is_minimized(&self) -> bool {
        WebviewWindow::is_minimized(self).unwrap_or(false)
    }
    fn unminimize(&self) {
        let _ = WebviewWindow::unminimize(self);
    }
    fn show(&self) {
        if let Err(error) = WebviewWindow::show(self) {
            log::warn!("show failed: {error}");
        }
    }
    fn set_topmost(&self, on: bool) {
        let _ = self.set_always_on_top(on);
    }
    fn focus(&self) {
        // tao: SetForegroundWindow, and when Windows refuses, its Alt-key workaround.
        let _ = self.set_focus();
    }
}

/// Restores a minimised window, shows it, puts it above every other window for a moment
/// (topmost on, at once off again: it stays in front even when Windows refuses the focus, as
/// the previous version did), then asks for the focus.
pub fn raise(window: &impl Raise) {
    if window.is_minimized() {
        window.unminimize();
    }
    window.show();
    window.set_topmost(true);
    window.set_topmost(false);
    window.focus();
}

fn ensure_reachable(window: &WebviewWindow) {
    let (screens, primary) = screens(window);
    let (Ok(position), Ok(size), Ok(scale)) = (
        window.outer_position(),
        window.inner_size(),
        window.scale_factor(),
    ) else {
        return;
    };
    let logical = size.to_logical::<f64>(scale);
    if screens.is_empty()
        || window_geometry::is_reachable(position.x, position.y, logical.width, &screens)
    {
        return;
    }
    let current = SavedWindow {
        version: window_geometry::FORMAT_VERSION,
        // A position no monitor covers, so `plan` re-centres on the primary monitor.
        x: i32::MIN / 2,
        y: i32::MIN / 2,
        width: logical.width,
        height: logical.height,
        maximized: false,
    };
    let limits = Limits {
        default_width: logical.width,
        default_height: logical.height,
        min_width: 1.0,
        min_height: 1.0,
    };
    let placement = window_geometry::plan(Some(&current), &screens, primary, &limits);
    log::info!("main window was off screen; moved back");
    apply(window, &placement);
}

/// Hides the main window to the tray (remembering its geometry first).
pub fn hide(app: &AppHandle) {
    save(app);
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        let _ = window.hide();
        emit_main(app, events::WINDOW, WindowPayload { visible: false });
    }
}

/// The main window is shown, as `qz_shell_info` reports it. True when that cannot be read, so
/// the frontend never stops its clock on a guess.
pub fn is_shown(app: &AppHandle) -> bool {
    app.get_webview_window(MAIN_WINDOW)
        .is_none_or(|window| window.is_visible().unwrap_or(true))
}

/// Tray left-click: hide when shown, otherwise show.
pub fn toggle(app: &AppHandle) {
    let Some(window) = app.get_webview_window(MAIN_WINDOW) else {
        return;
    };
    let shown = window.is_visible().unwrap_or(false) && !window.is_minimized().unwrap_or(false);
    if shown {
        hide(app);
    } else {
        show(app);
    }
}

/// Global window event hook (registered on the builder).
pub fn on_window_event(window: &Window, event: &WindowEvent) {
    if window.label() != MAIN_WINDOW {
        return;
    }
    let app = window.app_handle();
    match event {
        WindowEvent::CloseRequested { api, .. } => {
            let shell = app.state::<Shell>();
            if shell.is_quitting() {
                return;
            }
            api.prevent_close();
            match close_action(shell.preferences().as_ref()) {
                CloseAction::HideToTray => {
                    hide(app);
                    if shell.claim_tray_hint() {
                        toast::tray_hint(app);
                    }
                }
                // An explicit quit: the service is told to disconnect first.
                CloseAction::Quit => request_quit(app),
            }
        }
        WindowEvent::Moved(_) | WindowEvent::Resized(_) => {
            if let Some(webview_window) = app.get_webview_window(MAIN_WINDOW) {
                track(&app.state::<Shell>(), &webview_window);
            }
        }
        // The display scaling changed: the tray icon is redrawn at the new size.
        WindowEvent::ScaleFactorChanged { .. } => crate::tray::refresh(app),
        _ => {}
    }
}

#[cfg(test)]
mod raise_tests {
    use super::{Raise, raise};
    use std::cell::RefCell;

    struct Recorded {
        minimized: bool,
        steps: RefCell<Vec<&'static str>>,
    }

    impl Raise for Recorded {
        fn is_minimized(&self) -> bool {
            self.minimized
        }
        fn unminimize(&self) {
            self.steps.borrow_mut().push("unminimize");
        }
        fn show(&self) {
            self.steps.borrow_mut().push("show");
        }
        fn set_topmost(&self, on: bool) {
            self.steps
                .borrow_mut()
                .push(if on { "topmost on" } else { "topmost off" });
        }
        fn focus(&self) {
            self.steps.borrow_mut().push("focus");
        }
    }

    #[test]
    fn restore_show_topmost_for_a_moment_then_focus() {
        let minimized = Recorded {
            minimized: true,
            steps: RefCell::new(Vec::new()),
        };
        raise(&minimized);
        assert_eq!(
            *minimized.steps.borrow(),
            ["unminimize", "show", "topmost on", "topmost off", "focus"]
        );
        let hidden = Recorded {
            minimized: false,
            steps: RefCell::new(Vec::new()),
        };
        raise(&hidden);
        assert_eq!(
            *hidden.steps.borrow(),
            ["show", "topmost on", "topmost off", "focus"]
        );
    }
}
