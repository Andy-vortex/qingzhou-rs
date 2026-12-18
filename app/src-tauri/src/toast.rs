//! Desktop alerts in a small always-on-top window of our own (label `toast`).
//!
//! Every protocol `alert` event is shown, with the service's own title and message; there is
//! no switch to turn alerts off. The window never takes focus and stays out of the taskbar and
//! Alt+Tab (see `platform`). It loads the frontend at [`TOAST_PAGE`]; the frontend picks the
//! toast view from the address. Content is pulled with `toast_current` and pushed with
//! `qz:toast`; button presses come back through `toast_action`, which only accepts the id of
//! the toast currently shown and only the buttons it offers.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use qz_proto::{Alert, Health, Level, LineId, Request, StatusSnapshot, Timestamp};
use serde::{Deserialize, Serialize};
use tauri::webview::NewWindowResponse;
use tauri::{
    AppHandle, Emitter, EventTarget, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder,
};

use crate::window_geometry::Rect;

use crate::events::{self, NavigatePayload, Page, TOAST_WINDOW};
use crate::shell::{Shell, emit_main, lock};
use crate::{main_window, nav_guard, platform, text, tray};

/// Page of the frontend bundle the toast window loads (the main window loads `index.html`).
pub const TOAST_PAGE: &str = "index.html?view=toast";

// Toast window size, logical pixels, agreed with the frontend. The window is transparent: the
// frontend draws the card and keeps a 16-pixel margin on every side for its shadow, which
// fills the rest of the window. Adjust together with the frontend's design variables.

/// Window width: the 360-pixel card plus 16 on each side.
pub const TOAST_WIDTH: f64 = 392.0;
/// Window height for a toast without buttons.
pub const TOAST_HEIGHT_PLAIN: f64 = 136.0;
/// Window height for a toast with a primary or a secondary button (or both).
pub const TOAST_HEIGHT_WITH_BUTTONS: f64 = 180.0;
/// Added to either height when the toast shows its time line (`at` is set).
pub const TOAST_TIME_ROW: f64 = 24.0;
/// Added when other toasts wait behind this one: the "另有 N 条提醒 · 查看" row.
pub const TOAST_PENDING_ROW: f64 = 28.0;
/// Distance between the window and the work-area corner. Zero: the transparent 16-pixel margin
/// inside the window already keeps the card off the screen edge.
pub const TOAST_EDGE_GAP: f64 = 0.0;

const INFO_HIDE: Duration = Duration::from_secs(5);
const WARNING_HIDE: Duration = Duration::from_secs(8);
const TRAY_HINT_HIDE: Duration = Duration::from_secs(4);

/// Lighter toasts that arrived while a danger toast was shown, waiting for their turn.
pub const QUEUE_MAX: usize = 8;
/// A waiting toast older than this is dropped instead of shown (it is in the main window's
/// notices and activity record anyway).
pub const QUEUE_TTL: Duration = Duration::from_secs(10 * 60);

/// Toast content handed to the toast window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToastView {
    pub id: u64,
    pub level: Level,
    pub title: String,
    pub message: String,
    /// When the underlying event happened.
    pub at: Option<Timestamp>,
    pub primary: Option<String>,
    pub secondary: Option<String>,
    /// Auto-hide delay; `None` means it stays until acted on.
    pub auto_hide_ms: Option<u64>,
    /// Further toasts waiting behind this one ("另有 N 条提醒"); 0 when none. The toast window
    /// shows a row with a "查看" button (`more`) when it is not 0.
    pub pending: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToastButton {
    Primary,
    Secondary,
    Dismiss,
    /// "另有 N 条提醒 · 查看": opens the main window; the waiting toasts are dropped (the main
    /// window shows them all) and the shown toast stays.
    More,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Action {
    /// Show the main window on this page (and line).
    OpenMain(NavigatePayload),
    /// Ask the service to restart the core now.
    ReconnectNow,
    SwitchLine(LineId),
    Dismiss,
    /// Open the main window and keep the shown toast (the waiting ones were dropped).
    ShowAll,
}

/// Alert code the service uses when the chosen line is missing its settings; the user fixes it
/// on the lines page.
pub const ALERT_NOT_CONFIGURED: &str = "EXIT_NOT_CONFIGURED";

/// The page an alert's "打开轻舟" leads to.
pub fn page_for_alert(code: &str) -> Page {
    if code == ALERT_NOT_CONFIGURED {
        Page::Lines
    } else {
        Page::Home
    }
}

/// Alert code the service uses when a danger is over (level `ok`, hides by itself).
pub const ALERT_RECOVERED: &str = "RECOVERED";

/// Whether a new toast of `incoming` level may take the toast window at once while a toast of
/// `current` level is shown. A danger toast is only replaced by a newer danger toast, or by the
/// recovery notice that ends it (`recovery`; as the previous version did, the danger toast goes
/// and the recovery notice shows for 5 seconds). Anything else lighter waits in line (see
/// [`ToastState::offer`]); nothing is dropped unseen.
pub fn admits(current: Option<Level>, incoming: Level, recovery: bool) -> bool {
    current != Some(Level::Danger) || incoming == Level::Danger || recovery
}

#[derive(Debug, Clone)]
struct Current {
    view: ToastView,
    primary: Action,
    secondary: Action,
}

#[derive(Debug, Clone)]
struct Waiting {
    view: ToastView,
    primary: Action,
    secondary: Action,
    since: Instant,
}

/// What became of an offered toast.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Offered {
    /// Shown now.
    Shown(ToastView),
    /// Waits behind the danger toast; this is the danger toast with its count updated.
    Waiting(ToastView),
}

/// The toast window's content: one toast shown, lighter ones waiting while danger is shown.
///
/// One window, one toast at a time (the window, its size and its commands are built for one).
/// A lighter toast that arrives while a danger toast is shown waits in line instead of being
/// dropped; the danger toast says how many wait and offers to open the main window. When the
/// shown toast goes (hides by itself, is closed or acted on, or the danger is over), the next
/// one still worth showing (younger than [`QUEUE_TTL`]) comes up, oldest first, each with its own
/// time to hide.
#[derive(Debug, Default)]
pub struct ToastState {
    next_id: u64,
    current: Option<Current>,
    queue: VecDeque<Waiting>,
}

impl ToastState {
    fn pending(&self) -> u32 {
        u32::try_from(self.queue.len()).unwrap_or(u32::MAX)
    }

    fn install(&mut self, mut view: ToastView, primary: Action, secondary: Action) -> ToastView {
        self.next_id += 1;
        view.id = self.next_id;
        view.pending = self.pending();
        self.current = Some(Current {
            view: view.clone(),
            primary,
            secondary,
        });
        view
    }

    /// Resolves a button press. Stale ids and buttons that are not offered are rejected.
    fn take_action(&mut self, id: u64, button: ToastButton) -> Option<Action> {
        let current = self.current.as_mut().filter(|c| c.view.id == id)?;
        let action = match button {
            ToastButton::Primary if current.view.primary.is_some() => current.primary.clone(),
            ToastButton::Secondary if current.view.secondary.is_some() => current.secondary.clone(),
            ToastButton::Dismiss => Action::Dismiss,
            ToastButton::More if current.view.pending > 0 => {
                current.view.pending = 0;
                self.queue.clear();
                return Some(Action::ShowAll);
            }
            _ => return None,
        };
        self.current = None;
        Some(action)
    }

    fn current_level(&self) -> Option<Level> {
        self.current.as_ref().map(|c| c.view.level)
    }

    /// Shows a toast at once if [`admits`] lets it in, else puts it in line behind the danger
    /// toast (at most [`QUEUE_MAX`]; the oldest goes first when full).
    fn offer(
        &mut self,
        view: ToastView,
        primary: Action,
        secondary: Action,
        recovery: bool,
        now: Instant,
    ) -> Offered {
        if admits(self.current_level(), view.level, recovery) {
            return Offered::Shown(self.install(view, primary, secondary));
        }
        if self.queue.len() >= QUEUE_MAX {
            self.queue.pop_front();
        }
        self.queue.push_back(Waiting {
            view,
            primary,
            secondary,
            since: now,
        });
        let pending = self.pending();
        match self.current.as_mut() {
            Some(current) => {
                current.view.pending = pending;
                Offered::Waiting(current.view.clone())
            }
            // Not reachable (only a shown danger toast makes others wait); show it then.
            None => self
                .next(now)
                .map_or_else(|| Offered::Waiting(empty_view()), Offered::Shown),
        }
    }

    /// When nothing is shown: the next waiting toast still worth showing, now shown.
    fn next(&mut self, now: Instant) -> Option<ToastView> {
        if self.current.is_some() {
            return None;
        }
        while let Some(waiting) = self.queue.pop_front() {
            if now.saturating_duration_since(waiting.since) < QUEUE_TTL {
                return Some(self.install(waiting.view, waiting.primary, waiting.secondary));
            }
        }
        None
    }

    /// A status arrived: a danger toast goes once the danger is over. Any other toast (the
    /// recovery notice included) stays until it hides by itself. True when one was removed.
    fn status_changed(&mut self, health: Health) -> bool {
        let dismiss = self.current_level() == Some(Level::Danger) && health != Health::Red;
        if dismiss {
            self.current = None;
        }
        dismiss
    }

    /// The auto-hide delay of toast `id` ran out; true when it was still the current one.
    fn expire(&mut self, id: u64) -> bool {
        let same = self.current.as_ref().is_some_and(|c| c.view.id == id);
        if same {
            self.current = None;
        }
        same
    }

    /// Everything goes (a guest): nothing shown, nothing waiting.
    fn clear(&mut self) -> bool {
        self.queue.clear();
        self.current.take().is_some()
    }
}

fn empty_view() -> ToastView {
    ToastView {
        id: 0,
        level: Level::Info,
        title: String::new(),
        message: String::new(),
        at: None,
        primary: None,
        secondary: None,
        auto_hide_ms: None,
        pending: 0,
    }
}
/// Builds the toast for a protocol alert. Pure, for testing.
///
/// - Danger (stays until acted on): primary "立即重连"; secondary "切换到“<line>”" when the
///   service offers a line, otherwise "打开轻舟".
/// - Warning: primary "打开轻舟", secondary "切换到“<line>”" when offered.
/// - Information and recovery: no buttons, hide by themselves.
fn alert_toast(alert: &Alert) -> (ToastView, Action, Action, Option<Duration>) {
    let page = page_for_alert(&alert.code);
    // On the lines page, the line the alert is about is made prominent.
    let target = NavigatePayload {
        page,
        line_id: alert.line_id.clone().filter(|_| page == Page::Lines),
    };
    let auto_hide = match alert.level {
        Level::Danger => None,
        Level::Warn => Some(WARNING_HIDE),
        Level::Info | Level::Ok => Some(INFO_HIDE),
    };
    let offer = alert.offer_switch.as_ref().map(|offer| {
        (
            format!("{}“{}”", text::TOAST_SWITCH_TO, offer.short_name),
            Action::SwitchLine(offer.line_id.clone()),
        )
    });
    let (primary, secondary) = match alert.level {
        Level::Danger => (
            Some((text::TOAST_RECONNECT_NOW.to_owned(), Action::ReconnectNow)),
            Some(offer.unwrap_or_else(|| {
                (
                    text::TOAST_OPEN.to_owned(),
                    Action::OpenMain(target.clone()),
                )
            })),
        ),
        Level::Warn => (
            Some((text::TOAST_OPEN.to_owned(), Action::OpenMain(target))),
            offer,
        ),
        Level::Info | Level::Ok => (None, None),
    };
    let (primary_label, primary_action) = split(primary);
    let (secondary_label, secondary_action) = split(secondary);
    let view = ToastView {
        id: 0,
        level: alert.level,
        title: alert.title.clone(),
        message: alert.message.clone(),
        at: Some(alert.at),
        primary: primary_label,
        secondary: secondary_label,
        auto_hide_ms: auto_hide.map(duration_ms),
        pending: 0,
    };
    (view, primary_action, secondary_action, auto_hide)
}

fn split(button: Option<(String, Action)>) -> (Option<String>, Action) {
    match button {
        Some((label, action)) => (Some(label), action),
        None => (None, Action::Dismiss),
    }
}

/// Shows an alert pushed by the service, unless a danger toast must stay in front (see
/// [`admits`]). An unconfigured line also brings the main window to the lines page, as the
/// previous version did.
pub fn on_alert(app: &AppHandle, alert: &Alert) {
    if alert.code == ALERT_NOT_CONFIGURED {
        main_window::show(app);
        emit_main(
            app,
            events::NAVIGATE,
            NavigatePayload {
                page: Page::Lines,
                line_id: alert.line_id.clone(),
            },
        );
    }
    let (view, primary, secondary, _) = alert_toast(alert);
    let recovery = alert.code == ALERT_RECOVERED;
    present(app, view, primary, secondary, recovery);
}

/// What the toast window shows after the shell's sink got `statuses` (the first sync's status,
/// then status events) and `alerts`, in that order, through the same steps as
/// [`on_status`] and [`on_alert`] minus the window. For tests of the whole path from the pipe.
#[cfg(test)]
pub(crate) fn shown_after(statuses: &[Health], alerts: &[Alert]) -> Option<ToastView> {
    let mut state = ToastState::default();
    let now = Instant::now();
    for health in statuses {
        state.status_changed(*health);
    }
    for alert in alerts {
        let (view, primary, secondary, _) = alert_toast(alert);
        state.offer(view, primary, secondary, alert.code == ALERT_RECOVERED, now);
    }
    state.current.map(|c| c.view)
}

/// First time the window is closed to the tray.
pub fn tray_hint(app: &AppHandle) {
    let view = ToastView {
        id: 0,
        level: Level::Info,
        title: text::TOAST_TRAY_TITLE.to_owned(),
        message: text::TOAST_TRAY_MESSAGE.to_owned(),
        at: None,
        primary: None,
        secondary: None,
        auto_hide_ms: Some(duration_ms(TRAY_HINT_HIDE)),
        pending: 0,
    };
    present(app, view, Action::Dismiss, Action::Dismiss, false);
}

/// A tray action failed; `message` is the service's own text or a shell text.
pub fn notice(app: &AppHandle, message: &str) {
    let view = ToastView {
        id: 0,
        level: Level::Warn,
        title: text::APP_NAME.to_owned(),
        message: message.to_owned(),
        at: None,
        primary: Some(text::TOAST_OPEN.to_owned()),
        secondary: None,
        auto_hide_ms: Some(duration_ms(WARNING_HIDE)),
        pending: 0,
    };
    present(
        app,
        view,
        Action::OpenMain(NavigatePayload::page(Page::Home)),
        Action::Dismiss,
        false,
    );
}

/// A danger toast is only meaningful while the danger lasts.
pub fn on_status(app: &AppHandle, status: &StatusSnapshot) {
    let shell = app.state::<Shell>();
    let dismiss = lock(&shell.toast).status_changed(status.health);
    if dismiss {
        advance(app);
    }
}

pub fn current(app: &AppHandle) -> Option<ToastView> {
    let shell = app.state::<Shell>();
    let toast = lock(&shell.toast);
    toast.current.as_ref().map(|c| c.view.clone())
}

/// Returns false when `id` is not the current toast or the button is not offered.
pub fn act(app: &AppHandle, id: u64, button: ToastButton) -> bool {
    let action = {
        let shell = app.state::<Shell>();
        let mut toast = lock(&shell.toast);
        toast.take_action(id, button)
    };
    let Some(action) = action else {
        return false;
    };
    if action == Action::ShowAll {
        // The shown toast stays, without its "另有 N 条" row.
        let shown = current(app);
        if let Some(view) = shown {
            show_view(app, &view);
        }
    } else {
        advance(app);
    }
    match action {
        Action::Dismiss => {}
        Action::ShowAll => {
            main_window::show(app);
            emit_main(app, events::NAVIGATE, NavigatePayload::page(Page::Home));
        }
        Action::OpenMain(target) => {
            main_window::show(app);
            emit_main(app, events::NAVIGATE, target);
        }
        Action::ReconnectNow => tray::send_from_shell(app, Request::ReconnectNow),
        Action::SwitchLine(line_id) => {
            tray::send_from_shell(app, Request::SelectLine { line_id });
        }
    }
    true
}

/// The access became guest: whatever toast was shown goes away.
pub fn hide_for_guest(app: &AppHandle) {
    let shell = app.state::<Shell>();
    let had = lock(&shell.toast).clear();
    if had {
        hide_window(app);
    }
}

/// Destroys the toast window (exit sequence).
pub fn close(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(TOAST_WINDOW) {
        let _ = window.destroy();
    }
}

fn present(app: &AppHandle, view: ToastView, primary: Action, secondary: Action, recovery: bool) {
    let shell = app.state::<Shell>();
    // A guest gets no toasts (the service sends guests no alerts either).
    if shell.is_quitting() || shell.link.view().is_guest() {
        return;
    }
    let offered = lock(&shell.toast).offer(view, primary, secondary, recovery, Instant::now());
    match offered {
        Offered::Shown(view) => show_view(app, &view),
        Offered::Waiting(danger) => {
            log::info!("a danger alert is shown; a lighter toast waits for its turn");
            show_view(app, &danger);
        }
    }
}

/// The shown toast went: the next waiting one comes up, or the window hides.
fn advance(app: &AppHandle) {
    let shell = app.state::<Shell>();
    let next = lock(&shell.toast).next(Instant::now());
    match next {
        Some(view) if !shell.is_quitting() => show_view(app, &view),
        _ => hide_window(app),
    }
}

/// Puts `view` in the window: sized and placed for it, then shown without taking focus, and
/// hidden again after its own delay (unless something else is shown by then).
fn show_view(app: &AppHandle, view: &ToastView) {
    let window = match window(app) {
        Ok(window) => window,
        Err(error) => {
            log::warn!("toast window unavailable: {error}");
            return;
        }
    };
    // Size and place first (hidden if it was showing another toast), then show: the window is
    // never seen with the previous toast's size.
    match placement_for(&window, view) {
        Some(place) => {
            if platform::is_visible(&window) {
                platform::hide(&window);
            }
            platform::place_passive(&window, place);
        }
        None => log::warn!("toast: no monitor to place it on"),
    }
    if let Err(error) = app.emit_to(
        EventTarget::webview_window(TOAST_WINDOW),
        events::TOAST,
        view.clone(),
    ) {
        log::warn!("emit toast failed: {error}");
    }
    platform::show_passive(&window);
    if let Some(delay) = view.auto_hide_ms.map(Duration::from_millis) {
        let app = app.clone();
        let id = view.id;
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(delay).await;
            let shell = app.state::<Shell>();
            let still_current = lock(&shell.toast).expire(id);
            if still_current {
                advance(&app);
            }
        });
    }
}

fn hide_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(TOAST_WINDOW) {
        platform::hide(&window);
    }
}

fn window(app: &AppHandle) -> tauri::Result<WebviewWindow> {
    if let Some(window) = app.get_webview_window(TOAST_WINDOW) {
        return Ok(window);
    }
    let window = WebviewWindowBuilder::new(app, TOAST_WINDOW, WebviewUrl::App(TOAST_PAGE.into()))
        .title(text::APP_NAME)
        .inner_size(TOAST_WIDTH, TOAST_HEIGHT_PLAIN)
        .resizable(false)
        .maximizable(false)
        .minimizable(false)
        .decorations(false)
        // Transparent window and page background (tao: blur-behind with an empty region;
        // wry: WebView2 default background with alpha 0), no system shadow or border: the
        // frontend draws the card, its rounded corners and its shadow.
        .transparent(true)
        .shadow(false)
        .always_on_top(true)
        .skip_taskbar(true)
        .focused(false)
        .focusable(false)
        .visible(false)
        .drag_and_drop(false)
        .on_navigation(nav_guard::allow_navigation)
        .on_new_window(|_, _| NewWindowResponse::Deny)
        .on_download(|_, _| false)
        .build()?;
    platform::make_passive(&window);
    crate::shell::apply_theme_to(app, &window);
    Ok(window)
}

/// Logical window size for a toast.
pub fn toast_size(view: &ToastView) -> (f64, f64) {
    let buttons = view.primary.is_some() || view.secondary.is_some();
    let base = if buttons {
        TOAST_HEIGHT_WITH_BUTTONS
    } else {
        TOAST_HEIGHT_PLAIN
    };
    let time = if view.at.is_some() {
        TOAST_TIME_ROW
    } else {
        0.0
    };
    let pending = if view.pending > 0 {
        TOAST_PENDING_ROW
    } else {
        0.0
    };
    (TOAST_WIDTH, base + time + pending)
}

/// Window rectangle in physical pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placement {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

/// Bottom-right corner of `work_area` (the monitor minus the taskbar, wherever it sits), for a
/// window of `logical` size at `scale`. Kept inside the work area when it is smaller than the
/// window.
pub fn toast_placement(work_area: Rect, scale: f64, logical: (f64, f64)) -> Placement {
    let scale = if scale.is_finite() && (0.5..=8.0).contains(&scale) {
        scale
    } else {
        1.0
    };
    let to_px = |v: f64| (v * scale).round().clamp(0.0, f64::from(i32::MAX)) as i32;
    let width = to_px(logical.0);
    let height = to_px(logical.1);
    let gap = to_px(TOAST_EDGE_GAP);
    let left = i64::from(work_area.x);
    let top = i64::from(work_area.y);
    let right = left + i64::from(work_area.width);
    let bottom = top + i64::from(work_area.height);
    let x = (right - i64::from(width) - i64::from(gap)).max(left);
    let y = (bottom - i64::from(height) - i64::from(gap)).max(top);
    let clamp = |v: i64| v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
    Placement {
        x: clamp(x),
        y: clamp(y),
        width,
        height,
    }
}

/// Where the toast for `view` goes on the primary monitor, now.
fn placement_for(window: &WebviewWindow, view: &ToastView) -> Option<Placement> {
    let monitor = window.primary_monitor().ok().flatten()?;
    let area = monitor.work_area();
    let work_area = Rect {
        x: area.position.x,
        y: area.position.y,
        width: area.size.width,
        height: area.size.height,
    };
    Some(toast_placement(
        work_area,
        monitor.scale_factor(),
        toast_size(view),
    ))
}

fn duration_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::alert;
    use qz_proto::SwitchOffer;

    fn with_offer(mut a: Alert) -> (Alert, Option<LineId>) {
        let line_id = LineId::new("b").ok();
        a.offer_switch = line_id.clone().map(|line_id| SwitchOffer {
            line_id,
            short_name: "备用".into(),
        });
        (a, line_id)
    }

    #[test]
    fn danger_offers_reconnect_and_opening_and_stays() {
        let (view, primary, secondary, auto_hide) = alert_toast(&alert(Level::Danger));
        assert_eq!(auto_hide, None);
        assert_eq!(view.title, "测试提醒");
        assert_eq!(view.message, "服务写好的原文。");
        assert_eq!(view.primary.as_deref(), Some(text::TOAST_RECONNECT_NOW));
        assert_eq!(primary, Action::ReconnectNow);
        assert_eq!(view.secondary.as_deref(), Some(text::TOAST_OPEN));
        assert_eq!(
            secondary,
            Action::OpenMain(NavigatePayload::page(Page::Home))
        );
    }

    #[test]
    fn danger_with_a_switch_offer() {
        let (a, line_id) = with_offer(alert(Level::Danger));
        let (view, primary, secondary, _) = alert_toast(&a);
        assert_eq!(primary, Action::ReconnectNow);
        assert_eq!(view.secondary.as_deref(), Some("切换到“备用”"));
        assert_eq!(Some(secondary), line_id.map(Action::SwitchLine));
    }

    #[test]
    fn warnings_keep_opening_and_lighter_levels_hide_by_themselves() {
        let (view, primary, secondary, auto_hide) = alert_toast(&alert(Level::Warn));
        assert_eq!(auto_hide, Some(WARNING_HIDE));
        assert_eq!(view.primary.as_deref(), Some(text::TOAST_OPEN));
        assert_eq!(primary, Action::OpenMain(NavigatePayload::page(Page::Home)));
        assert_eq!((view.secondary, secondary), (None, Action::Dismiss));
        let (a, line_id) = with_offer(alert(Level::Warn));
        let (view, _, secondary, _) = alert_toast(&a);
        assert_eq!(view.secondary.as_deref(), Some("切换到“备用”"));
        assert_eq!(Some(secondary), line_id.map(Action::SwitchLine));
        assert_eq!(alert_toast(&alert(Level::Ok)).3, Some(INFO_HIDE));
        assert_eq!(alert_toast(&alert(Level::Info)).0.primary, None);
        assert_eq!(alert_toast(&alert(Level::Info)).0.secondary, None);
    }

    #[test]
    fn an_unconfigured_line_leads_to_the_lines_page() {
        let mut a = alert(Level::Warn);
        a.code = ALERT_NOT_CONFIGURED.to_owned();
        assert_eq!(
            alert_toast(&a).1,
            Action::OpenMain(NavigatePayload::page(Page::Lines))
        );
        // The line the alert is about goes along to the lines page, and only there.
        a.line_id = LineId::new("b").ok();
        assert_eq!(
            alert_toast(&a).1,
            Action::OpenMain(NavigatePayload {
                page: Page::Lines,
                line_id: LineId::new("b").ok()
            })
        );
        let mut other = alert(Level::Warn);
        other.line_id = LineId::new("b").ok();
        assert_eq!(
            alert_toast(&other).1,
            Action::OpenMain(NavigatePayload::page(Page::Home))
        );
        assert_eq!(page_for_alert("EXIT_LEAK"), Page::Home);
    }

    #[test]
    fn a_danger_toast_is_only_replaced_by_danger() {
        for incoming in [Level::Info, Level::Ok, Level::Warn] {
            assert!(
                !admits(Some(Level::Danger), incoming, false),
                "{incoming:?}"
            );
            assert!(admits(Some(Level::Warn), incoming, false));
            assert!(admits(None, incoming, false));
        }
        assert!(admits(Some(Level::Danger), Level::Danger, false));
        assert!(admits(Some(Level::Info), Level::Danger, false));
        // The recovery notice ends the danger toast.
        assert!(admits(Some(Level::Danger), Level::Ok, true));
    }

    fn shown(offered: Offered) -> ToastView {
        match offered {
            Offered::Shown(view) => view,
            Offered::Waiting(view) => panic!("waits instead of showing: {view:?}"),
        }
    }

    fn waiting(offered: Offered) -> ToastView {
        match offered {
            Offered::Waiting(view) => view,
            Offered::Shown(view) => panic!("shown instead of waiting: {view:?}"),
        }
    }

    fn titled(level: Level, title: &str) -> Alert {
        let mut a = alert(level);
        a.code = "EXIT_PROBE_FAILED".to_owned();
        a.title = title.to_owned();
        a
    }

    fn offer(state: &mut ToastState, a: &Alert, now: Instant) -> Offered {
        let (view, p, s, _) = alert_toast(a);
        state.offer(view, p, s, a.code == ALERT_RECOVERED, now)
    }

    #[test]
    fn the_recovery_notice_replaces_the_danger_toast_and_survives_the_status() {
        let now = Instant::now();
        let mut state = ToastState::default();
        shown(offer(&mut state, &alert(Level::Danger), now));
        // The service sends the recovery alert first, then the status.
        let mut recovered = alert(Level::Ok);
        recovered.code = ALERT_RECOVERED.to_owned();
        assert_eq!(alert_toast(&recovered).3, Some(Duration::from_secs(5)));
        let notice = shown(offer(&mut state, &recovered, now));
        assert_eq!(notice.level, Level::Ok);
        assert_eq!(notice.auto_hide_ms, Some(5_000));
        // The status that follows is no longer red: the recovery notice stays.
        assert!(!state.status_changed(Health::Green));
        assert_eq!(state.current.as_ref().map(|c| c.view.id), Some(notice.id));
        // Five seconds later it hides by itself.
        assert!(state.expire(notice.id));
        assert!(state.current.is_none());
        // A danger toast does go once the status is no longer red.
        shown(offer(&mut state, &alert(Level::Danger), now));
        assert!(!state.status_changed(Health::Red));
        assert!(state.status_changed(Health::Yellow));
    }

    #[test]
    fn one_warning_during_danger_waits_and_comes_up_when_the_danger_is_over() {
        let now = Instant::now();
        let mut state = ToastState::default();
        shown(offer(&mut state, &titled(Level::Danger, "危险"), now));
        // The danger toast stays in front and says one more waits.
        let danger = waiting(offer(&mut state, &titled(Level::Warn, "留意一"), now));
        assert_eq!(danger.title, "危险");
        assert_eq!(danger.pending, 1);
        assert_eq!(
            state.next(now),
            None,
            "nothing comes up while danger is shown"
        );
        // The danger is over: the warning comes up with its own time to hide.
        assert!(state.status_changed(Health::Green));
        let Some(warn) = state.next(now + Duration::from_secs(60)) else {
            panic!("the waiting warning did not come up");
        };
        assert_eq!(warn.title, "留意一");
        assert_eq!(warn.auto_hide_ms, Some(8_000));
        assert_eq!(warn.pending, 0);
    }

    #[test]
    fn two_warnings_during_danger_come_up_in_order_after_it_is_closed() {
        let now = Instant::now();
        let mut state = ToastState::default();
        let danger = shown(offer(&mut state, &titled(Level::Danger, "危险"), now));
        waiting(offer(&mut state, &titled(Level::Warn, "留意一"), now));
        let counted = waiting(offer(&mut state, &titled(Level::Info, "提示二"), now));
        assert_eq!(counted.pending, 2);
        // The user closes the danger toast: the first comes up, saying one more waits.
        assert_eq!(
            state.take_action(danger.id, ToastButton::Dismiss),
            Some(Action::Dismiss)
        );
        let first = state.next(now);
        assert_eq!(
            first.as_ref().map(|v| (v.title.as_str(), v.pending)),
            Some(("留意一", 1))
        );
        // While a lighter toast is shown, nothing waits: a new one would replace it.
        assert_eq!(state.next(now), None);
        // It hides by itself; then the second.
        assert!(state.expire(first.map(|v| v.id).unwrap_or_default()));
        let second = state.next(now);
        assert_eq!(
            second.map(|v| (v.title, v.pending)),
            Some(("提示二".to_owned(), 0))
        );
        assert!(state.queue.is_empty());
    }

    #[test]
    fn a_danger_that_stays_does_not_keep_the_others_waiting_forever() {
        let now = Instant::now();
        let mut state = ToastState::default();
        let danger = shown(offer(&mut state, &titled(Level::Danger, "危险"), now));
        waiting(offer(&mut state, &titled(Level::Warn, "留意一"), now));
        waiting(offer(&mut state, &titled(Level::Warn, "留意二"), now));
        // "查看": the main window opens (it lists every alert), the waiting ones are done, the
        // danger toast stays without the row.
        assert_eq!(
            state.take_action(danger.id, ToastButton::More),
            Some(Action::ShowAll)
        );
        assert_eq!(state.current.as_ref().map(|c| c.view.pending), Some(0));
        assert_eq!(state.current.as_ref().map(|c| c.view.id), Some(danger.id));
        assert!(state.queue.is_empty());
        // Without waiting toasts there is nothing to look at.
        assert_eq!(state.take_action(danger.id, ToastButton::More), None);
        // A newer danger toast replaces the old one and keeps the count.
        waiting(offer(&mut state, &titled(Level::Warn, "留意三"), now));
        let newer = shown(offer(&mut state, &titled(Level::Danger, "新的危险"), now));
        assert_eq!(newer.pending, 1);
    }

    #[test]
    fn waiting_toasts_that_are_too_old_or_too_many_are_not_shown_late() {
        let now = Instant::now();
        let mut state = ToastState::default();
        shown(offer(&mut state, &titled(Level::Danger, "危险"), now));
        waiting(offer(&mut state, &titled(Level::Warn, "旧的"), now));
        let later = now + QUEUE_TTL;
        waiting(offer(&mut state, &titled(Level::Warn, "新的"), later));
        assert!(state.status_changed(Health::Green));
        // The old one is past its time: skipped, not shown late.
        assert_eq!(state.next(later).map(|v| v.title), Some("新的".to_owned()));
        // At most QUEUE_MAX wait; the oldest goes first.
        let mut full = ToastState::default();
        shown(offer(&mut full, &titled(Level::Danger, "危险"), now));
        for i in 0..QUEUE_MAX + 2 {
            waiting(offer(
                &mut full,
                &titled(Level::Warn, &format!("留意{i}")),
                now,
            ));
        }
        assert_eq!(full.queue.len(), QUEUE_MAX);
        assert_eq!(
            full.queue.front().map(|w| w.view.title.as_str()),
            Some("留意2")
        );
        assert!(full.clear());
        assert!(full.queue.is_empty());
    }
    #[test]
    fn only_the_current_toast_and_offered_buttons_act() {
        let (view, primary, secondary, _) = alert_toast(&alert(Level::Danger));
        let mut state = ToastState::default();
        let first = state.install(view.clone(), primary.clone(), secondary.clone());
        let second = state.install(view, primary, secondary);
        assert!(second.id > first.id);
        assert_eq!(state.take_action(first.id, ToastButton::Primary), None);
        // Buttons that are not offered do nothing.
        let (info, p, s, _) = alert_toast(&alert(Level::Info));
        let mut quiet = ToastState::default();
        let shown = quiet.install(info, p, s);
        assert_eq!(quiet.take_action(shown.id, ToastButton::Primary), None);
        assert_eq!(quiet.take_action(shown.id, ToastButton::Secondary), None);
        assert_eq!(
            state.take_action(second.id, ToastButton::Primary),
            Some(Action::ReconnectNow)
        );
        assert_eq!(state.take_action(second.id, ToastButton::Dismiss), None);
    }

    #[test]
    fn toast_page_carries_the_view_parameter_and_stays_on_the_app_origin() {
        // Tauri joins an app path onto the app origin the same way.
        let url =
            tauri::Url::parse("http://tauri.localhost/").and_then(|base| base.join(TOAST_PAGE));
        let url = url.ok();
        assert_eq!(url.as_ref().map(|u| u.path()), Some("/index.html"));
        assert_eq!(url.as_ref().and_then(|u| u.query()), Some("view=toast"));
        assert!(url.is_some_and(|u| crate::nav_guard::is_app_url(&u, false)));
    }

    fn plain_view() -> ToastView {
        let (mut view, ..) = alert_toast(&alert(Level::Info));
        view.at = None;
        view.primary = None;
        view.secondary = None;
        view
    }

    #[test]
    fn size_follows_buttons_and_time_line() {
        let mut view = plain_view();
        assert_eq!(toast_size(&view), (392.0, 136.0));
        view.at = Some(Timestamp(1));
        assert_eq!(toast_size(&view), (392.0, 160.0));
        view.primary = Some("打开".into());
        assert_eq!(toast_size(&view), (392.0, 204.0));
        view.at = None;
        assert_eq!(toast_size(&view), (392.0, 180.0));
        view.primary = None;
        view.secondary = Some("切换".into());
        assert_eq!(toast_size(&view), (392.0, 180.0));
        // A real danger alert: button and time.
        let (mut danger, ..) = alert_toast(&alert(Level::Danger));
        assert_eq!(toast_size(&danger), (392.0, 204.0));
        // With toasts waiting behind it: the "另有 N 条提醒" row.
        danger.pending = 2;
        assert_eq!(toast_size(&danger), (392.0, 232.0));
    }

    fn area(x: i32, y: i32, width: u32, height: u32) -> Rect {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    #[test]
    fn placed_in_the_bottom_right_corner_of_the_work_area() {
        // 1920x1080 with a 40-pixel taskbar at the bottom.
        let p = toast_placement(area(0, 0, 1920, 1040), 1.0, (392.0, 180.0));
        assert_eq!(
            p,
            Placement {
                x: 1920 - 392,
                y: 1040 - 180,
                width: 392,
                height: 180
            }
        );
    }

    #[test]
    fn scaling_is_applied_to_size_and_position() {
        // 150 %: 588 x 270 physical.
        let p = toast_placement(area(0, 0, 2560, 1380), 1.5, (392.0, 180.0));
        assert_eq!((p.width, p.height), (588, 270));
        assert_eq!((p.x, p.y), (2560 - 588, 1380 - 270));
        // Fractional sizes round to whole pixels.
        let p = toast_placement(area(0, 0, 1920, 1040), 1.25, (392.0, 136.0));
        assert_eq!((p.width, p.height), (490, 170));
        // Nonsense scale factors fall back to 1.
        let p = toast_placement(area(0, 0, 1920, 1040), f64::NAN, (392.0, 136.0));
        assert_eq!((p.width, p.height), (392, 136));
    }

    #[test]
    fn taskbar_on_other_edges_and_other_monitors() {
        // Taskbar at the top: the work area starts lower; the corner is still the bottom right.
        let p = toast_placement(area(0, 48, 1920, 1032), 1.0, (392.0, 136.0));
        assert_eq!((p.x, p.y), (1528, 48 + 1032 - 136));
        // Taskbar on the left.
        let p = toast_placement(area(60, 0, 1860, 1080), 1.0, (392.0, 136.0));
        assert_eq!((p.x, p.y), (1920 - 392, 1080 - 136));
        // Primary monitor to the right of a monitor with negative coordinates.
        let p = toast_placement(area(-1280, -200, 1280, 984), 1.0, (392.0, 136.0));
        assert_eq!((p.x, p.y), (-392, -200 + 984 - 136));
    }

    #[test]
    fn stays_inside_a_work_area_smaller_than_the_window() {
        let p = toast_placement(area(10, 20, 300, 100), 1.0, (392.0, 180.0));
        assert_eq!((p.x, p.y), (10, 20));
    }

    #[test]
    fn toast_view_shape() {
        let (view, ..) = alert_toast(&alert(Level::Danger));
        let value = serde_json::to_value(&view).unwrap_or_default();
        assert_eq!(value["level"], "danger");
        assert!(value["at"].is_number());
        assert!(serde_json::from_str::<ToastButton>("\"explode\"").is_err());
    }
}
