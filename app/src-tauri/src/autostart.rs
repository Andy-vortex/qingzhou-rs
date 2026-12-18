//! "开机时启动轻舟" for the current Windows account only (no elevation, nothing machine-wide).
//!
//! The account's own start-up entry is the setting: the switch shows whether that entry exists
//! and starts this program, and turning it on or off writes only that entry. The service's
//! `launch_at_login` preference (one value for the whole computer) is no longer followed: it made
//! one account's choice start Qingzhou for every account that opened the interface afterwards.
//! A guest account sets its own entry too. Behind the [`Autostart`] trait so tests use a fake
//! and never touch the system.

use std::sync::Mutex;

/// The current account's start-up entry.
pub trait Autostart: Send + Sync + 'static {
    /// Whether the entry exists and starts this program.
    fn enabled(&self) -> Result<bool, AutostartError>;
    fn apply(&self, enabled: bool) -> Result<(), AutostartError>;
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AutostartError {
    #[error("the program path is not available")]
    NoProgramPath,
    #[error("the per-user startup entry could not be changed (error {0})")]
    System(u32),
}

/// The switch: reads and writes the account's entry, one change at a time.
pub struct AutostartApplier {
    backend: Box<dyn Autostart>,
    changing: Mutex<()>,
}

impl AutostartApplier {
    pub fn new(backend: Box<dyn Autostart>) -> Self {
        Self {
            backend,
            changing: Mutex::new(()),
        }
    }

    /// Whether this account starts Qingzhou at sign-in (an unreadable entry counts as off).
    pub fn enabled(&self) -> bool {
        self.backend.enabled().unwrap_or_else(|error| {
            log::warn!("start at sign-in not readable: {error}");
            false
        })
    }

    /// Turns it on or off for this account; returns the state afterwards, read back.
    pub fn set(&self, wanted: bool) -> Result<bool, AutostartError> {
        let _one_at_a_time = self
            .changing
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.backend.apply(wanted).inspect_err(|error| {
            log::warn!("start at sign-in not changed: {error}");
        })?;
        self.backend.enabled()
    }
}
/// The real implementation: a value under the current user's `Run` key that starts the shell
/// with `--hidden`.
#[cfg(windows)]
pub mod user_run {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW,
    };

    use super::{Autostart, AutostartError};

    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    /// Distinct from anything the previous client used.
    const VALUE_NAME: &str = "Qingzhou Shell";
    const READ_CAPACITY: usize = 2048;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Per-user `Run` entry.
    #[derive(Debug, Default)]
    pub struct UserRunEntry;

    impl UserRunEntry {
        fn command() -> Result<String, AutostartError> {
            let exe = std::env::current_exe().map_err(|_| AutostartError::NoProgramPath)?;
            Ok(format!("\"{}\" {}", exe.display(), crate::cli::FLAG_HIDDEN))
        }

        fn read() -> Option<String> {
            let key = wide(RUN_KEY);
            let name = wide(VALUE_NAME);
            let mut buffer = vec![0u16; READ_CAPACITY];
            let mut bytes = u32::try_from(buffer.len() * 2).unwrap_or(u32::MAX);
            // SAFETY: key and name are NUL-terminated; buffer is writable for `bytes` bytes and
            // RRF_RT_REG_SZ guarantees a NUL-terminated string on success.
            let status = unsafe {
                RegGetValueW(
                    HKEY_CURRENT_USER,
                    key.as_ptr(),
                    name.as_ptr(),
                    RRF_RT_REG_SZ,
                    std::ptr::null_mut(),
                    buffer.as_mut_ptr().cast(),
                    &mut bytes,
                )
            };
            if status != ERROR_SUCCESS {
                return None;
            }
            let units = (bytes as usize / 2).min(buffer.len());
            let text = buffer.get(..units).unwrap_or_default();
            let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
            Some(String::from_utf16_lossy(
                text.get(..end).unwrap_or_default(),
            ))
        }
    }

    impl Autostart for UserRunEntry {
        fn enabled(&self) -> Result<bool, AutostartError> {
            let command = Self::command()?;
            Ok(Self::read().is_some_and(|value| value.eq_ignore_ascii_case(&command)))
        }

        fn apply(&self, enabled: bool) -> Result<(), AutostartError> {
            let key = wide(RUN_KEY);
            let name = wide(VALUE_NAME);
            if enabled {
                let command = Self::command()?;
                if Self::read().as_deref() == Some(command.as_str()) {
                    return Ok(());
                }
                let data = wide(&command);
                let size = u32::try_from(data.len() * 2).map_err(|_| AutostartError::System(0))?;
                // SAFETY: key, name and data are NUL-terminated UTF-16 buffers that outlive the
                // call; `size` is the byte length of `data` including the terminator.
                let status = unsafe {
                    RegSetKeyValueW(
                        HKEY_CURRENT_USER,
                        key.as_ptr(),
                        name.as_ptr(),
                        REG_SZ,
                        data.as_ptr().cast(),
                        size,
                    )
                };
                if status == ERROR_SUCCESS {
                    Ok(())
                } else {
                    Err(AutostartError::System(status))
                }
            } else {
                // SAFETY: key and name are NUL-terminated UTF-16 buffers that outlive the call.
                let status =
                    unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr()) };
                if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
                    Ok(())
                } else {
                    Err(AutostartError::System(status))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Default, Clone)]
    struct Fake {
        entry: Arc<Mutex<bool>>,
        fail: bool,
    }

    impl Autostart for Fake {
        fn enabled(&self) -> Result<bool, AutostartError> {
            Ok(self.entry.lock().map(|e| *e).unwrap_or(false))
        }
        fn apply(&self, enabled: bool) -> Result<(), AutostartError> {
            if self.fail {
                return Err(AutostartError::System(5));
            }
            if let Ok(mut entry) = self.entry.lock() {
                *entry = enabled;
            }
            Ok(())
        }
    }

    #[test]
    fn the_switch_is_the_accounts_own_entry() {
        let fake = Fake::default();
        let switch = AutostartApplier::new(Box::new(fake.clone()));
        assert!(!switch.enabled());
        assert_eq!(switch.set(true), Ok(true));
        assert!(switch.enabled());
        // Another account's choice is another entry: this one only changes when set here.
        *fake.entry.lock().unwrap_or_else(|p| p.into_inner()) = false;
        assert!(!switch.enabled());
        assert_eq!(switch.set(false), Ok(false));
    }

    #[test]
    fn a_failed_change_is_reported() {
        let fake = Fake {
            fail: true,
            ..Fake::default()
        };
        let switch = AutostartApplier::new(Box::new(fake));
        assert_eq!(switch.set(true), Err(AutostartError::System(5)));
        assert!(!switch.enabled());
    }
}
