//! Shared shell state (managed by Tauri) and the bridge from the link supervisor to the
//! frontend, tray, toast and window behaviour.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use qz_proto::{Event, LineList, Preferences, Request, StatusSnapshot, Theme};
use serde::Serialize;
use tauri::{AppHandle, Emitter, EventTarget, Manager, WebviewWindow};

use crate::auto_hide::AutoHide;
use crate::autostart::AutostartApplier;
use crate::events::{self, MAIN_WINDOW, TOAST_WINDOW};
use crate::launch_connect::LaunchConnect;
use crate::link::{LinkState, LinkView};
use crate::main_window::GeometryTracker;
use crate::service::quit::{QUIT_TIMEOUT, prepare_quit, quit_notifies_service};
use crate::service::supervisor::{Link, LinkSink, Synced};
use crate::toast::ToastState;
use crate::tray::TrayAlarm;
use crate::tray_model::{MenuModel, TrayVisual};
use crate::{main_window, toast, tray};

/// Locks a mutex, recovering the data if a previous holder panicked.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// What the shell last learned from the service, for the tray and its own behaviour.
#[derive(Debug, Clone, Default)]
pub struct Cache {
    pub status: Option<StatusSnapshot>,
    pub lines: Option<LineList>,
    /// Kept after the link drops, so closing the window still follows the user's choice.
    pub preferences: Option<Preferences>,
}

/// What the tray currently shows, to skip redundant native updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayShown {
    pub visual: TrayVisual,
    /// Taskbar theme the icon was drawn for.
    pub light_taskbar: bool,
    /// Pixel size the icon was drawn at (follows the display scaling).
    pub icon_px: u32,
    pub tooltip: String,
    pub menu: MenuModel,
    /// The service reports danger.
    pub danger: bool,
}

pub struct Shell {
    pub link: Arc<Link>,
    pub autostart: AutostartApplier,
    pub geometry: Mutex<GeometryTracker>,
    pub toast: Mutex<ToastState>,
    pub tray_shown: Mutex<Option<TrayShown>>,
    pub tray_alarm: Mutex<TrayAlarm>,
    launch_connect: LaunchConnect,
    auto_hide: Mutex<AutoHide>,
    cache: Mutex<Cache>,
    quitting: AtomicBool,
    cleaned_up: AtomicBool,
    tray_hint_shown: AtomicBool,
}

impl Shell {
    pub fn new(link: Arc<Link>, autostart: AutostartApplier) -> Self {
        Self {
            link,
            autostart,
            geometry: Mutex::new(GeometryTracker::default()),
            toast: Mutex::new(ToastState::default()),
            tray_shown: Mutex::new(None),
            tray_alarm: Mutex::new(TrayAlarm::default()),
            launch_connect: LaunchConnect::default(),
            auto_hide: Mutex::new(AutoHide::default()),
            cache: Mutex::new(Cache::default()),
            quitting: AtomicBool::new(false),
            cleaned_up: AtomicBool::new(false),
            tray_hint_shown: AtomicBool::new(false),
        }
    }

    pub fn cache(&self) -> Cache {
        lock(&self.cache).clone()
    }

    pub fn preferences(&self) -> Option<Preferences> {
        lock(&self.cache).preferences.clone()
    }

    pub fn is_quitting(&self) -> bool {
        self.quitting.load(Ordering::SeqCst)
    }

    /// Marks the shell as quitting; true only for the first caller.
    pub fn begin_quit(&self) -> bool {
        !self.quitting.swap(true, Ordering::SeqCst)
    }

    /// True exactly once; guards the exit sequence against running twice.
    pub fn claim_cleanup(&self) -> bool {
        !self.cleaned_up.swap(true, Ordering::SeqCst)
    }

    /// True the first time the window is hidden to the tray in this session.
    pub fn claim_tray_hint(&self) -> bool {
        !self.tray_hint_shown.swap(true, Ordering::SeqCst)
    }
}

/// Emits to the main window only.
pub fn emit_main<S: Serialize + Clone>(app: &AppHandle, event: &str, payload: S) {
    if let Err(error) = app.emit_to(EventTarget::webview_window(MAIN_WINDOW), event, payload) {
        log::warn!("emit {event} failed: {error}");
    }
}

fn tauri_theme(theme: Theme) -> Option<tauri::Theme> {
    match theme {
        Theme::System => None,
        Theme::Light => Some(tauri::Theme::Light),
        Theme::Dark => Some(tauri::Theme::Dark),
    }
}

/// Applies the stored theme preference to one window (system default until known).
pub fn apply_theme_to(app: &AppHandle, window: &WebviewWindow) {
    let theme = app
        .state::<Shell>()
        .preferences()
        .and_then(|p| tauri_theme(p.theme));
    if let Err(error) = window.set_theme(theme) {
        log::debug!("set_theme failed: {error}");
    }
}

/// Carries out the preferences the shell is responsible for.
fn apply_preferences(app: &AppHandle) {
    for label in [MAIN_WINDOW, TOAST_WINDOW] {
        // `let … else` ends the lookup's temporaries with this statement in every edition.
        let Some(window) = app.get_webview_window(label) else {
            continue;
        };
        apply_theme_to(app, &window);
    }
    // `launch_at_login` is not followed: start at sign-in is each account's own entry (see
    // `autostart`), read and set with `qz_get_autostart` / `qz_set_autostart`.
}

/// The user chose to quit (tray "退出", or closing the window with "close to tray" off):
/// tell the service, wait for its answer (bounded), then exit.
pub fn request_quit(app: &AppHandle) {
    let shell = app.state::<Shell>();
    if !shell.begin_quit() {
        return;
    }
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        main_window::save(app);
        let _ = window.hide();
    }
    toast::close(app);
    // A guest may not disconnect (the service would refuse) and must not end another account's
    // connection anyway: it just exits.
    if !quit_notifies_service(&shell.link.view()) {
        log::info!("quit as a guest: nothing is sent to the service");
        app.exit(0);
        return;
    }
    let link = shell.link.clone();
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let outcome = prepare_quit(&link, QUIT_TIMEOUT).await;
        log::info!("quit: {outcome:?}");
        app.exit(0);
    });
}

/// Closes this interface without telling the service: the connection stays as it is. Used when
/// an elevated launch of the interface takes over from this one (see `handover`).
pub fn close_interface_only(app: &AppHandle) {
    let shell = app.state::<Shell>();
    if !shell.begin_quit() {
        return;
    }
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        main_window::save(app);
        let _ = window.hide();
    }
    toast::close(app);
    log::info!("closing: an elevated interface takes over; the connection stays");
    app.exit(0);
}

/// Connects the supervisor to the frontend, tray, toast and preferences.
pub struct TauriSink {
    pub app: AppHandle,
}

impl LinkSink for TauriSink {
    fn link_changed(&self, view: LinkView) {
        let shell = self.app.state::<Shell>();
        if view.state != LinkState::Ready {
            let mut cache = lock(&shell.cache);
            cache.status = None;
            cache.lines = None;
        }
        if view.is_guest() {
            // A guest reads none of these; nothing of an earlier full session may linger.
            let mut cache = lock(&shell.cache);
            cache.lines = None;
            cache.preferences = None;
            drop(cache);
            toast::hide_for_guest(&self.app);
        }
        emit_main(&self.app, events::LINK, view);
        tray::refresh(&self.app);
    }

    fn guest_synced(&self, status: StatusSnapshot) {
        let shell = self.app.state::<Shell>();
        // Connecting on launch is the managing account's preference, not this one's.
        shell.launch_connect.skip();
        {
            let mut cache = lock(&shell.cache);
            cache.status = Some(status);
            cache.lines = None;
            cache.preferences = None;
        }
        tray::refresh(&self.app);
    }

    fn synced(&self, synced: Synced) {
        let shell = self.app.state::<Shell>();
        let connect = shell.launch_connect.should_connect(&synced);
        // A danger that began before this shell connected (after a crash and restart, or when
        // opened again): the service sends its danger alert once more right after answering
        // the first get_status. That frame waits in the link's event queue until this sync is
        // done and then takes the usual way (`event` → `toast::on_alert`).
        toast::on_status(&self.app, &synced.status);
        {
            let mut cache = lock(&shell.cache);
            cache.status = Some(synced.status);
            cache.lines = Some(synced.lines);
            cache.preferences = Some(synced.preferences.preferences.clone());
        }
        apply_preferences(&self.app);
        tray::refresh(&self.app);
        if connect {
            log::info!("connecting on launch as the preferences ask");
            tray::send_from_shell(&self.app, Request::Connect);
        }
    }

    fn event(&self, event: Event) {
        emit_main(&self.app, events::EVENT, &event);
        let shell = self.app.state::<Shell>();
        match event {
            Event::Status { snapshot } => {
                toast::on_status(&self.app, &snapshot);
                let enabled = shell.preferences().is_some_and(|p| p.hide_after_connect);
                let previous = {
                    let mut cache = lock(&shell.cache);
                    let previous = cache.status.as_ref().map(|s| s.stage);
                    cache.status = Some((*snapshot).clone());
                    previous
                };
                tray::refresh(&self.app);
                // After a fresh connection, once its first exit check has passed.
                let hide = lock(&shell.auto_hide).observe(previous, &snapshot, enabled);
                if hide {
                    main_window::hide(&self.app);
                    if shell.claim_tray_hint() {
                        toast::tray_hint(&self.app);
                    }
                }
            }
            Event::LinesChanged { list } => {
                lock(&shell.cache).lines = Some(list);
                tray::refresh(&self.app);
            }
            Event::PreferencesChanged { preferences } => {
                lock(&shell.cache).preferences = Some(preferences.preferences.clone());
                apply_preferences(&self.app);
            }
            Event::Alert { alert } => toast::on_alert(&self.app, &alert),
            // The supervisor applies the new access and announces it with the link.
            Event::AccessChanged { .. } => {}
            Event::Activity { .. } | Event::CoreLog { .. } | Event::RoutingChanged { .. } => {}
        }
    }
}
