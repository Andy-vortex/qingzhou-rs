//! Suspend/resume notifications. After the machine wakes up the shell re-checks its link to
//! the service (the pipe may have been torn down) and re-reads the service state.
//!
//! Shutdown and sign-out need no hook here: the event loop turns `WM_ENDSESSION` into
//! `RunEvent::Exit`, which runs the normal exit sequence.

use tauri::AppHandle;

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicIsize, Ordering};

    use tauri::{AppHandle, Manager};
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::System::Power::{
        DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, PowerRegisterSuspendResumeNotification,
        PowerUnregisterSuspendResumeNotification,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND,
    };

    use crate::shell::Shell;

    static APP: OnceLock<AppHandle> = OnceLock::new();
    static REGISTRATION: AtomicIsize = AtomicIsize::new(0);

    /// Runs on a system thread. Only forwards to thread-safe shell methods.
    unsafe extern "system" fn on_power(
        _context: *const c_void,
        kind: u32,
        _setting: *const c_void,
    ) -> u32 {
        if (kind == PBT_APMRESUMEAUTOMATIC || kind == PBT_APMRESUMESUSPEND)
            && let Some(app) = APP.get()
            && let Some(shell) = app.try_state::<Shell>()
        {
            log::info!("system resumed; re-checking the service link");
            shell.link.retry_now();
        }
        ERROR_SUCCESS
    }

    pub fn register(app: &AppHandle) {
        if APP.set(app.clone()).is_err() || REGISTRATION.load(Ordering::SeqCst) != 0 {
            return;
        }
        // The parameters must outlive the registration; it lasts for the process lifetime,
        // so a single leaked allocation is the simplest correct owner.
        let params: &'static mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS =
            Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
                Callback: Some(on_power),
                Context: std::ptr::null_mut(),
            }));
        let mut handle: *mut c_void = std::ptr::null_mut();
        // SAFETY: `params` points to a valid, 'static DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS whose
        // callback has the documented signature; `handle` is a valid out pointer.
        let status = unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                params as *mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS as HANDLE,
                &mut handle,
            )
        };
        if status == ERROR_SUCCESS {
            REGISTRATION.store(handle as isize, Ordering::SeqCst);
        } else {
            log::warn!("suspend/resume notification unavailable (error {status})");
        }
    }

    pub fn unregister() {
        let handle = REGISTRATION.swap(0, Ordering::SeqCst);
        if handle != 0 {
            // SAFETY: `handle` was returned by PowerRegisterSuspendResumeNotification and is
            // unregistered at most once thanks to the swap above.
            unsafe {
                PowerUnregisterSuspendResumeNotification(handle);
            }
        }
    }
}

#[cfg(windows)]
pub fn register(app: &AppHandle) {
    imp::register(app);
}

#[cfg(windows)]
pub fn unregister() {
    imp::unregister();
}

#[cfg(not(windows))]
pub fn register(_app: &AppHandle) {}

#[cfg(not(windows))]
pub fn unregister() {}
