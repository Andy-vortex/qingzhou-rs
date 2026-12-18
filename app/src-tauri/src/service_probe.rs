//! `qz_service_probe`: why the background service cannot be reached, without the service (the
//! previous version had a self-check of its own for this). Read-only: the service manager and
//! the service are opened with query rights only, and nothing is started, stopped or changed.

use qz_proto::{SERVICE_SPECIFIC_ERROR, ServiceStartFailure};
use serde::Serialize;

/// Payload of `qz_service_probe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ServiceProbe {
    /// The service is registered with Windows.
    pub installed: bool,
    pub state: RunState,
    pub start_type: StartType,
    /// The service's control pipe exists now.
    pub pipe: bool,
    /// Why the service stopped when it could not start: present only while it is stopped and it
    /// reported a reason (Win32 exit code `SERVICE_SPECIFIC_ERROR`, the reason in the service's
    /// own exit code; a code this version does not know counts as `other`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_failure: Option<ServiceStartFailure>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Running,
    Stopped,
    StartPending,
    StopPending,
    Paused,
    /// Not installed, not readable, or between pausing and continuing.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StartType {
    /// Starts with Windows (delayed or not).
    Auto,
    Manual,
    Disabled,
    /// Not installed, not readable, or a driver's start type.
    Unknown,
}

impl ServiceProbe {
    /// Nothing known: not installed.
    pub const NOT_INSTALLED: Self = Self {
        installed: false,
        state: RunState::Unknown,
        start_type: StartType::Unknown,
        pipe: false,
        start_failure: None,
    };
}

/// The reason a stopped service gave (see [`ServiceProbe::start_failure`]).
pub fn start_failure(
    state: RunState,
    win32_exit: u32,
    specific_exit: u32,
) -> Option<ServiceStartFailure> {
    (state == RunState::Stopped && win32_exit == SERVICE_SPECIFIC_ERROR).then(|| {
        ServiceStartFailure::from_code(specific_exit).unwrap_or(ServiceStartFailure::Other)
    })
}

/// `SERVICE_STATUS::dwCurrentState`.
pub fn run_state(code: u32) -> RunState {
    match code {
        1 => RunState::Stopped,
        2 => RunState::StartPending,
        3 => RunState::StopPending,
        4 => RunState::Running,
        7 => RunState::Paused,
        // 5 continue pending, 6 pause pending, anything else.
        _ => RunState::Unknown,
    }
}

/// `QUERY_SERVICE_CONFIGW::dwStartType`.
pub fn start_type(code: u32) -> StartType {
    match code {
        2 => StartType::Auto,
        3 => StartType::Manual,
        4 => StartType::Disabled,
        // 0 boot, 1 system (drivers only), anything else.
        _ => StartType::Unknown,
    }
}

/// Asks Windows now.
#[cfg(windows)]
pub fn probe() -> ServiceProbe {
    let mut probe = query::service(qz_winsvc::host::DEFAULT_SERVICE_NAME);
    probe.pipe = query::pipe_exists(crate::service::SERVICE_PIPE_NAME);
    probe
}

#[cfg(not(windows))]
pub fn probe() -> ServiceProbe {
    ServiceProbe::NOT_INSTALLED
}

#[cfg(windows)]
mod query {
    use windows_sys::Win32::Foundation::{
        ERROR_SEM_TIMEOUT, ERROR_SERVICE_DOES_NOT_EXIST, GetLastError,
    };
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
        QueryServiceConfigW, QueryServiceStatus, SC_HANDLE, SC_MANAGER_CONNECT,
        SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_STATUS,
    };

    use super::{RunState, ServiceProbe, StartType, run_state, start_failure, start_type};

    /// Largest service configuration read (the structure and its strings).
    const MAX_CONFIG_BYTES: u32 = 64 * 1024;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// A service-manager handle, closed on drop.
    struct Handle(SC_HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle was returned by OpenSCManagerW or OpenServiceW, is not null and
            // is closed exactly once.
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    pub fn service(name: &str) -> ServiceProbe {
        // SAFETY: null machine and database names mean the local active database; connect
        // right only.
        let manager =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if manager.is_null() {
            return ServiceProbe::NOT_INSTALLED;
        }
        let manager = Handle(manager);
        let name = wide(name);
        // SAFETY: `manager` is open; `name` is NUL-terminated; query rights only.
        let service = unsafe {
            OpenServiceW(
                manager.0,
                name.as_ptr(),
                SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
            )
        };
        if service.is_null() {
            // SAFETY: plain call, right after the failing one.
            let error = unsafe { GetLastError() };
            return ServiceProbe {
                // Registered but not readable by this account still counts as installed.
                installed: error != ERROR_SERVICE_DOES_NOT_EXIST,
                ..ServiceProbe::NOT_INSTALLED
            };
        }
        let service = Handle(service);
        let (state, start_failure) = match status(&service) {
            Some((state, win32, specific)) => (state, start_failure(state, win32, specific)),
            None => (RunState::Unknown, None),
        };
        ServiceProbe {
            installed: true,
            state,
            start_type: config(&service).unwrap_or(StartType::Unknown),
            pipe: false,
            start_failure,
        }
    }

    /// The state and the two exit codes (Win32, service-specific).
    fn status(service: &Handle) -> Option<(RunState, u32, u32)> {
        // SAFETY: SERVICE_STATUS is a plain C structure; all-zero is a valid value.
        let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        // SAFETY: `service` is open with SERVICE_QUERY_STATUS; `status` is writable.
        let ok = unsafe { QueryServiceStatus(service.0, &mut status) } != 0;
        ok.then(|| {
            (
                run_state(status.dwCurrentState),
                status.dwWin32ExitCode,
                status.dwServiceSpecificExitCode,
            )
        })
    }

    fn config(service: &Handle) -> Option<StartType> {
        let mut needed = 0u32;
        // SAFETY: asking for the size only: null buffer of length zero.
        unsafe { QueryServiceConfigW(service.0, std::ptr::null_mut(), 0, &mut needed) };
        if needed == 0 || needed > MAX_CONFIG_BYTES {
            return None;
        }
        // u64 elements keep the buffer aligned for the structure.
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        let size = u32::try_from(buffer.len() * 8).ok()?;
        let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        // SAFETY: `buffer` is writable, aligned for QUERY_SERVICE_CONFIGW and `size` bytes long.
        let ok = unsafe { QueryServiceConfigW(service.0, config, size, &mut needed) } != 0;
        if !ok {
            return None;
        }
        // SAFETY: the call succeeded, so the buffer starts with an initialised structure.
        let code = unsafe { (*config).dwStartType };
        Some(start_type(code))
    }

    /// Whether the pipe exists. `WaitNamedPipeW` does not connect: it answers at once when an
    /// instance is free, times out after a millisecond when all are busy (the pipe exists all
    /// the same), and fails with "file not found" when there is no such pipe.
    pub fn pipe_exists(name: &str) -> bool {
        let name = wide(name);
        // SAFETY: `name` is NUL-terminated and outlives the call.
        if unsafe { WaitNamedPipeW(name.as_ptr(), 1) } != 0 {
            return true;
        }
        // SAFETY: plain call, right after the failing one.
        unsafe { GetLastError() == ERROR_SEM_TIMEOUT }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_map_to_the_agreed_names() {
        assert_eq!(run_state(1), RunState::Stopped);
        assert_eq!(run_state(2), RunState::StartPending);
        assert_eq!(run_state(3), RunState::StopPending);
        assert_eq!(run_state(4), RunState::Running);
        assert_eq!(run_state(7), RunState::Paused);
        for other in [0, 5, 6, 8, u32::MAX] {
            assert_eq!(run_state(other), RunState::Unknown);
        }
        assert_eq!(start_type(2), StartType::Auto);
        assert_eq!(start_type(3), StartType::Manual);
        assert_eq!(start_type(4), StartType::Disabled);
        for other in [0, 1, 5, u32::MAX] {
            assert_eq!(start_type(other), StartType::Unknown);
        }
        assert_eq!(
            serde_json::to_value(ServiceProbe {
                installed: true,
                state: RunState::StartPending,
                start_type: StartType::Manual,
                pipe: false,
                start_failure: None,
            })
            .ok(),
            Some(serde_json::json!({
                "installed": true,
                "state": "start_pending",
                "start_type": "manual",
                "pipe": false
            }))
        );
    }

    #[test]
    fn a_stopped_service_says_why_it_could_not_start() {
        assert_eq!(
            start_failure(RunState::Stopped, SERVICE_SPECIFIC_ERROR, 103),
            Some(ServiceStartFailure::InstallDirUnsafe)
        );
        // A code this version does not know: other.
        assert_eq!(
            start_failure(RunState::Stopped, SERVICE_SPECIFIC_ERROR, 150),
            Some(ServiceStartFailure::Other)
        );
        // Any other Win32 exit code, or a service that is not stopped: no reason.
        assert_eq!(start_failure(RunState::Stopped, 0, 103), None);
        assert_eq!(start_failure(RunState::Stopped, 1067, 103), None);
        assert_eq!(
            start_failure(RunState::Running, SERVICE_SPECIFIC_ERROR, 103),
            None
        );
        let value = serde_json::to_value(ServiceProbe {
            installed: true,
            state: RunState::Stopped,
            start_type: StartType::Auto,
            pipe: false,
            start_failure: Some(ServiceStartFailure::CoreMissing),
        })
        .unwrap_or_default();
        assert_eq!(value["start_failure"], "core_missing");
        // Absent, not null, when there is no reason.
        let none = serde_json::to_value(ServiceProbe::NOT_INSTALLED).unwrap_or_default();
        assert!(none.get("start_failure").is_none());
    }

    /// Asks this machine. Whether the service is installed here is not assumed: only the shape
    /// of the answer is checked.
    #[test]
    fn a_real_query_answers_with_a_well_formed_probe() {
        let probe = probe();
        if !probe.installed {
            assert_eq!(probe.state, RunState::Unknown);
            assert_eq!(probe.start_type, StartType::Unknown);
        }
        let value = serde_json::to_value(probe).unwrap_or_default();
        let keys: Vec<&str> = value
            .as_object()
            .map(|o| o.keys().map(String::as_str).collect())
            .unwrap_or_default();
        assert!(keys.len() == 4 || (keys.len() == 5 && keys.contains(&"start_failure")));
        for key in ["installed", "state", "start_type", "pipe"] {
            assert!(keys.contains(&key), "{key}");
        }
    }
}
