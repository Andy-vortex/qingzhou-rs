//! Opening Qingzhou "as administrator" while it already runs unelevated.
//!
//! The service lets an interface take over the management of Qingzhou only when the interface
//! process itself runs elevated: the service reads the elevation of the client's token on the
//! pipe (qz-service `auth.rs`, `Caller::elevated`, from the pipe client's token), and
//! `take_over_management` is refused for anything else. Opening the interface as administrator
//! is therefore the only way to take over.
//!
//! The single-instance plugin (tauri-plugin-single-instance 2.5.5, `platform_impl/windows.rs`,
//! `init`) names its mutex and its message window after the app identifier, in the session's own
//! namespace, whatever the elevation. An elevated launch while an unelevated interface runs in
//! the same session would find that mutex, forward its arguments to the unelevated interface
//! (which only shows its window) and exit: the user would never get an elevated interface.
//!
//! So before the plugin starts, a launch looks for the plugin's message window and decides with
//! [`plan`]:
//! - an elevated launch, the window belonging to an unelevated process: it sends that process
//!   [`cli::FLAG_HAND_OVER`] in the plugin's own message format; the unelevated interface closes
//!   (only the interface: no request goes to the service, the connection stays) and this launch
//!   waits for it to end, at most [`WAIT_MS`], then starts as the only instance;
//! - an ordinary launch, the window belonging to an elevated process (or to one whose elevation
//!   cannot be read, which for an ordinary process means a higher one): Windows would not let the
//!   plugin's message through to the elevated interface, so nothing would happen. Instead a
//!   message box says where to find it, and this launch ends; a start at sign-in (`--hidden`)
//!   ends without the box;
//! - anything else: the plugin handles it as usual.
//!
//! The window is recognised by its class and title only, so another program could make one. The
//! worst it gets: an elevated launch sends it the flag (and a placeholder program name, nothing
//! else), waits [`WAIT_MS`] in vain and then starts normally; an ordinary launch only refuses to
//! start when the look-alike belongs to an elevated program.

use crate::cli;

/// How long an elevated launch waits for the unelevated interface to close.
pub const WAIT_MS: u32 = 15_000;

/// Placeholder for the forwarded program name: the receiver skips it, and nothing about this
/// process (its folder, its working directory) needs to go along.
const PROGRAM_PLACEHOLDER: &str = "Qingzhou.exe";

/// The plugin's message-window class and title for `identifier` (`{id}-sic`, `{id}-siw`; the
/// `semver` feature, which would add a version, is not enabled).
pub fn plugin_window_names(identifier: &str) -> (String, String) {
    (format!("{identifier}-sic"), format!("{identifier}-siw"))
}

/// The forwarded data in the plugin's NUL-separated format: an empty working directory, then
/// the arguments, a placeholder program name first.
pub fn forwarded_data() -> String {
    format!("\0{PROGRAM_PLACEHOLDER}\0{}", cli::FLAG_HAND_OVER)
}

/// What a launch does about an instance already running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    /// No other instance, or one of the same kind: start; the plugin forwards as usual.
    Start,
    /// This launch is elevated, the other is not: ask it to close, wait, then start.
    TakeOver,
    /// This launch is ordinary, the other is elevated: say so (unless started hidden) and end.
    ElevatedAlreadyOpen,
}

/// Decides from this process's elevation and the other instance's (`None`: no other instance;
/// `Some(None)`: its elevation could not be read).
///
/// Unreadable: for an elevated launch the other counts as unelevated (an elevated process can
/// read any process of the session's account, so asking costs nothing); for an ordinary launch
/// it counts as elevated (an ordinary process cannot read an elevated one's token).
pub fn plan(self_elevated: bool, other: Option<Option<bool>>) -> Plan {
    match (self_elevated, other) {
        (_, None) => Plan::Start,
        (true, Some(Some(true))) | (false, Some(Some(false))) => Plan::Start,
        (true, Some(Some(false) | None)) => Plan::TakeOver,
        (false, Some(Some(true) | None)) => Plan::ElevatedAlreadyOpen,
    }
}

/// After asking the unelevated interface to make room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandOver {
    /// It is gone: start as the only instance.
    Start,
    /// It is still there: starting would only be forwarded to it by the plugin (the user would
    /// see the old, unelevated window). Say so and end.
    GiveUp,
}

pub fn after_hand_over(closed: bool) -> HandOver {
    if closed {
        HandOver::Start
    } else {
        HandOver::GiveUp
    }
}

/// The single-instance plugin version whose source this module was checked against (window
/// names, message marker, NUL-separated format). `Cargo.toml` pins it exactly; a test compares
/// it with `Cargo.lock`.
#[cfg(test)]
const PLUGIN_VERSION: &str = "2.5.5";

/// Runs before the single-instance plugin. Returns when this launch may go on; ends the process
/// when an elevated interface already runs and this launch is ordinary.
#[cfg(windows)]
pub fn check_running_instance(hidden: bool) {
    let (class, title) = plugin_window_names(crate::logging::APP_IDENTIFIER);
    let Some((hwnd, pid)) = win::find(&class, &title) else {
        return;
    };
    match plan(crate::sys::process_elevated(), Some(win::elevated(pid))) {
        Plan::Start => {}
        Plan::TakeOver => {
            log::info!("an unelevated interface runs; asking it to make room");
            let forwarded = win::forward(hwnd, &forwarded_data());
            let closed = forwarded && win::wait_exit(pid, WAIT_MS);
            match after_hand_over(closed) {
                HandOver::Start => log::info!("the unelevated interface closed"),
                HandOver::GiveUp => {
                    // Starting now would only be forwarded to the old interface by the plugin.
                    log::warn!("the unelevated interface did not close in time; not starting");
                    if !hidden {
                        crate::sys::info_box(crate::text::APP_NAME, crate::text::HAND_OVER_FAILED);
                    }
                    log::logger().flush();
                    std::process::exit(0);
                }
            }
        }
        Plan::ElevatedAlreadyOpen => {
            log::info!("Qingzhou already runs as administrator in this session; not starting");
            if !hidden {
                crate::sys::info_box(crate::text::APP_NAME, crate::text::ELEVATED_ALREADY_OPEN);
            }
            log::logger().flush();
            std::process::exit(0);
        }
    }
}

#[cfg(not(windows))]
pub fn check_running_instance(_hidden: bool) {}
#[cfg(windows)]
mod win {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HWND, WAIT_OBJECT_0};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::DataExchange::COPYDATASTRUCT;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        WaitForSingleObject,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, GetWindowThreadProcessId, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_COPYDATA,
    };

    /// The plugin's marker for NUL-separated data (`WMCOPYDATA_SINGLE_INSTANCE_DATA_NUL`).
    const PLUGIN_DATA_NUL: usize = 1543;
    const SEND_TIMEOUT_MS: u32 = 10_000;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// The plugin's message window and its process id.
    pub fn find(class: &str, title: &str) -> Option<(HWND, u32)> {
        let class = wide(class);
        let title = wide(title);
        // SAFETY: both strings are NUL-terminated and outlive the call.
        let hwnd = unsafe { FindWindowW(class.as_ptr(), title.as_ptr()) };
        if hwnd.is_null() {
            return None;
        }
        let mut pid = 0u32;
        // SAFETY: `hwnd` came from FindWindowW; `pid` is a valid out pointer.
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        (pid != 0 && pid != std::process::id()).then_some((hwnd, pid))
    }

    /// Whether process `pid` runs elevated; `None` when that cannot be read.
    pub fn elevated(pid: u32) -> Option<bool> {
        // SAFETY: plain call with the lowest query right; the handle is closed below.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return None;
        }
        let result = token_elevated(process);
        // SAFETY: `process` was opened above and is closed exactly once.
        unsafe { CloseHandle(process) };
        result
    }

    fn token_elevated(process: HANDLE) -> Option<bool> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `process` is open with PROCESS_QUERY_LIMITED_INFORMATION, which suffices for
        // TOKEN_QUERY; `token` is a valid out pointer, closed below on success.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return None;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned = 0u32;
        // SAFETY: `token` has TOKEN_QUERY; `elevation` is writable for the size passed.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            )
        } != 0;
        // SAFETY: `token` was opened above and is closed exactly once.
        unsafe { CloseHandle(token) };
        ok.then_some(elevation.TokenIsElevated != 0)
    }

    /// Sends `data` the way the plugin forwards a second launch.
    pub fn forward(hwnd: HWND, data: &str) -> bool {
        let bytes = data.as_bytes();
        let Ok(len) = u32::try_from(bytes.len()) else {
            return false;
        };
        let cds = COPYDATASTRUCT {
            dwData: PLUGIN_DATA_NUL,
            cbData: len,
            lpData: bytes.as_ptr() as *mut _,
        };
        // SAFETY: `cds` and the bytes it points to live until the call returns; WM_COPYDATA
        // copies them into the receiving process. A higher-integrity sender may send to a
        // lower-integrity window.
        let sent = unsafe {
            SendMessageTimeoutW(
                hwnd,
                WM_COPYDATA,
                0,
                &cds as *const COPYDATASTRUCT as isize,
                SMTO_ABORTIFHUNG,
                SEND_TIMEOUT_MS,
                std::ptr::null_mut(),
            )
        };
        sent != 0
    }

    /// Waits up to `ms` for process `pid` to end.
    pub fn wait_exit(pid: u32, ms: u32) -> bool {
        // SAFETY: plain call; SYNCHRONIZE only, to wait on the process; closed below.
        let process = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if process.is_null() {
            // Already gone.
            return true;
        }
        // SAFETY: `process` is a valid handle with SYNCHRONIZE.
        let waited = unsafe { WaitForSingleObject(process, ms) };
        // SAFETY: `process` was opened above and is closed exactly once.
        unsafe { CloseHandle(process) };
        waited == WAIT_OBJECT_0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_kind_of_launch_meets_each_kind_of_instance() {
        // Nothing runs: start.
        assert_eq!(plan(false, None), Plan::Start);
        assert_eq!(plan(true, None), Plan::Start);
        // Same kind: start; the plugin forwards to it.
        assert_eq!(plan(false, Some(Some(false))), Plan::Start);
        assert_eq!(plan(true, Some(Some(true))), Plan::Start);
        // Elevated launch, ordinary instance (or unreadable): take over.
        assert_eq!(plan(true, Some(Some(false))), Plan::TakeOver);
        assert_eq!(plan(true, Some(None)), Plan::TakeOver);
        // Ordinary launch, elevated instance (or unreadable, which means higher): say so, end.
        assert_eq!(plan(false, Some(Some(true))), Plan::ElevatedAlreadyOpen);
        assert_eq!(plan(false, Some(None)), Plan::ElevatedAlreadyOpen);
    }

    #[test]
    fn an_interface_that_does_not_make_room_stops_this_launch() {
        assert_eq!(after_hand_over(true), HandOver::Start);
        assert_eq!(after_hand_over(false), HandOver::GiveUp);
    }

    /// This module relies on the plugin's internals; a different version must be checked
    /// against its source again before it is used.
    #[test]
    fn the_plugin_is_the_version_this_module_was_checked_against() {
        const LOCK: &str = include_str!("../../../Cargo.lock");
        let locked = LOCK
            .split("[[package]]")
            .find(|p| p.contains("name = \"tauri-plugin-single-instance\""))
            .and_then(|p| p.lines().find_map(|l| l.strip_prefix("version = ")))
            .map(|v| v.trim_matches('"').to_owned());
        assert_eq!(
            locked.as_deref(),
            Some(PLUGIN_VERSION),
            "tauri-plugin-single-instance changed: after upgrading, check its source again for \
             the window names and the message format before changing PLUGIN_VERSION"
        );
        const MANIFEST: &str = include_str!("../Cargo.toml");
        assert!(
            MANIFEST.contains(&format!(
                "tauri-plugin-single-instance = \"={PLUGIN_VERSION}\""
            )),
            "Cargo.toml must pin tauri-plugin-single-instance exactly"
        );
    }

    #[test]
    fn the_message_looks_like_the_plugins_own_and_carries_nothing_else() {
        assert_eq!(
            plugin_window_names("app.qingzhou.desktop"),
            (
                "app.qingzhou.desktop-sic".to_owned(),
                "app.qingzhou.desktop-siw".to_owned()
            )
        );
        let data = forwarded_data();
        // The plugin splits on NUL: the directory (empty), then the arguments.
        let mut parts = data.split('\0');
        assert_eq!(parts.next(), Some(""));
        let argv: Vec<String> = parts.map(str::to_owned).collect();
        assert_eq!(argv, [PROGRAM_PLACEHOLDER, cli::FLAG_HAND_OVER]);
        assert_eq!(cli::second_launch(&argv), cli::SecondLaunch::HandOver);
    }
}
