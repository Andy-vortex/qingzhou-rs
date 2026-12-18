//! Events the shell emits to the frontend, and the shell's own small payload types.

use qz_proto::LineId;
use serde::Serialize;

/// A protocol `Event`, forwarded unchanged to the main window.
pub const EVENT: &str = "qz:event";
/// `LinkView`: the link to the service changed state.
pub const LINK: &str = "qz:link";
/// `NavigatePayload`: the shell asks the main window to open a page.
pub const NAVIGATE: &str = "qz:navigate";
/// `ToastView`: sent to the toast window when its content changes.
pub const TOAST: &str = "qz:toast";
/// `DownloadOutcome`: a diagnostics package download ended (saved or refused).
pub const DOWNLOAD: &str = "qz:download";
/// `WindowPayload`: the shell hid the main window to the tray or showed it again. The frontend
/// pauses its once-a-second display clock while the window is hidden.
pub const WINDOW: &str = "qz:window";

/// Window labels. Capabilities are bound to these labels.
pub const MAIN_WINDOW: &str = "main";
pub const TOAST_WINDOW: &str = "toast";

/// Pages of the main window the shell can ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Page {
    Home,
    Lines,
}

/// Payload of `qz:navigate`: `{ "page": …, "line_id": string | null }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NavigatePayload {
    pub page: Page,
    /// The line the page should make prominent (from the alert's `line_id`), if any.
    pub line_id: Option<LineId>,
}

impl NavigatePayload {
    pub fn page(page: Page) -> Self {
        Self {
            page,
            line_id: None,
        }
    }
}

/// Payload of `qz:window`: `{ "visible": bool }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct WindowPayload {
    /// The main window is shown (true) or hidden to the tray (false).
    pub visible: bool,
}

/// Payload of `qz_shell_info`: `{ "shell_version": string, "legacy_running": bool, "elevated": bool,
/// "other_account": bool, "window_visible": bool }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShellInfo {
    /// Version of this interface program.
    pub shell_version: String,
    /// Another `Qingzhou.exe` (from a different location, typically the previous portable
    /// version) is running on this machine. Checked afresh on every call; a process whose path
    /// cannot be read counts. `false` also when the check itself failed (logged). The two
    /// versions must not manage the network at the same time; the frontend asks the user to
    /// quit the old one.
    pub legacy_running: bool,
    /// This shell runs elevated (as administrator). Only an elevated interface may send
    /// `take_over_management`; otherwise the guest page explains how to run Qingzhou as
    /// administrator. The shell never elevates or restarts itself.
    pub elevated: bool,
    /// This shell runs as another account than the one signed in (the elevation prompt was
    /// answered with another administrator's name and password). Start at sign-in, the window
    /// position and the log then belong to that account: the frontend greys out the start-at-sign-in
    /// switch and says why, and `qz_set_autostart` refuses.
    pub other_account: bool,
    /// The main window is shown. False while it is hidden to the tray (for example after a start
    /// at sign-in); true when that cannot be read. With `qz:window` this lets the frontend know
    /// whether it starts hidden.
    pub window_visible: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_shapes() {
        assert_eq!(
            serde_json::to_value(NavigatePayload::page(Page::Lines)).ok(),
            Some(serde_json::json!({"page": "lines", "line_id": null}))
        );
        assert_eq!(
            serde_json::to_value(NavigatePayload {
                page: Page::Lines,
                line_id: LineId::new("line-1").ok()
            })
            .ok(),
            Some(serde_json::json!({"page": "lines", "line_id": "line-1"}))
        );
        assert_eq!(
            serde_json::to_value(ShellInfo {
                shell_version: "1.0.0".into(),
                legacy_running: true,
                elevated: false,
                other_account: false,
                window_visible: false,
            })
            .ok(),
            Some(serde_json::json!({
                "shell_version": "1.0.0",
                "legacy_running": true,
                "elevated": false,
                "other_account": false,
                "window_visible": false
            }))
        );
        assert_eq!(
            serde_json::to_value(WindowPayload { visible: true }).ok(),
            Some(serde_json::json!({"visible": true}))
        );
    }
}
