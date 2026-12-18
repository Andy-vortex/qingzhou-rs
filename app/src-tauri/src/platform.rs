//! Window details Tauri does not expose: the toast window must never take focus and must not
//! appear in the taskbar or in Alt+Tab.

use tauri::WebviewWindow;

use crate::toast::Placement;

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GWL_EXSTYLE, GetWindowLongPtrW, HWND_TOPMOST, IsWindowVisible, SW_HIDE, SW_SHOWNOACTIVATE,
        SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SetWindowLongPtrW,
        SetWindowPos, ShowWindow, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
    };

    use tauri::WebviewWindow;

    use crate::toast::Placement;

    fn hwnd(window: &WebviewWindow) -> Option<HWND> {
        window.hwnd().ok().map(|h| h.0 as HWND)
    }

    /// Adds `WS_EX_TOOLWINDOW` (no taskbar button, not in Alt+Tab) and `WS_EX_NOACTIVATE`
    /// (clicking does not activate).
    pub fn make_passive(window: &WebviewWindow) {
        let Some(hwnd) = hwnd(window) else { return };
        // SAFETY: `hwnd` is a live top-level window owned by this process; reading and writing
        // its extended style has no memory-safety preconditions beyond a valid handle.
        unsafe {
            let style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            let wanted = style | (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE) as isize;
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, wanted);
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }
    }

    /// Shows the window on top without activating it.
    pub fn show_passive(window: &WebviewWindow) {
        let Some(hwnd) = hwnd(window) else { return };
        // SAFETY: valid window handle owned by this process; both calls only change its
        // visibility and z-order.
        unsafe {
            ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
    }

    pub fn hide(window: &WebviewWindow) {
        let Some(hwnd) = hwnd(window) else { return };
        // SAFETY: valid window handle owned by this process.
        unsafe {
            ShowWindow(hwnd, SW_HIDE);
        }
    }

    pub fn is_visible(window: &WebviewWindow) -> bool {
        let Some(hwnd) = hwnd(window) else {
            return false;
        };
        // SAFETY: valid window handle owned by this process; read-only query.
        unsafe { IsWindowVisible(hwnd) != 0 }
    }

    /// Moves and resizes in one step (physical pixels), without activating or reordering.
    pub fn place_passive(window: &WebviewWindow, place: Placement) {
        let Some(hwnd) = hwnd(window) else { return };
        // SAFETY: valid window handle owned by this process; only its position and size change.
        unsafe {
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                place.x,
                place.y,
                place.width,
                place.height,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }
}

pub fn is_visible(window: &WebviewWindow) -> bool {
    #[cfg(windows)]
    return imp::is_visible(window);
    #[cfg(not(windows))]
    window.is_visible().unwrap_or(false)
}

/// Sets the toast's position and size together. The window is undecorated and shadowless, so
/// its outer and inner sizes are the same.
pub fn place_passive(window: &WebviewWindow, place: Placement) {
    #[cfg(windows)]
    imp::place_passive(window, place);
    #[cfg(not(windows))]
    {
        let _ = window.set_position(tauri::PhysicalPosition::new(place.x, place.y));
        let _ = window.set_size(tauri::PhysicalSize::new(
            place.width.max(0) as u32,
            place.height.max(0) as u32,
        ));
    }
}

/// See the module docs. The toast is shown and hidden only through these functions, never
/// through Tauri's `show`/`hide` (which would activate it and reset the extended style).
pub fn make_passive(window: &WebviewWindow) {
    #[cfg(windows)]
    imp::make_passive(window);
    #[cfg(not(windows))]
    let _ = window;
}

pub fn show_passive(window: &WebviewWindow) {
    #[cfg(windows)]
    imp::show_passive(window);
    #[cfg(not(windows))]
    let _ = window.show();
}

pub fn hide(window: &WebviewWindow) {
    #[cfg(windows)]
    imp::hide(window);
    #[cfg(not(windows))]
    let _ = window.hide();
}
