//! Detects another `Qingzhou.exe` (typically the previous, portable version) running on this
//! machine. Both versions must not manage the network at the same time; the service refuses to
//! connect while another sing-box runs, but an idle old interface would go unnoticed.
//!
//! Only this sign-in session counts. The process list covers every session, and another
//! account's interface cannot be read by this one (its path is unreadable), which made it look
//! like the old version. A process in another session is left out (an old version running there
//! is caught by the service, which refuses to connect while another sing-box runs); so is one
//! whose session cannot be told.
//!
//! Read-only: processes are listed, their session looked up by process id, and, at most, opened
//! with "query limited information" to read their image path. Nothing is ever terminated,
//! suspended or otherwise touched.

use std::path::{Path, PathBuf};

/// Executable name shared by the old and the new interface.
pub const EXE_NAME: &str = "Qingzhou.exe";

/// One running process, as far as the check needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    /// File name of the executable, as reported by the process list.
    pub name: String,
    /// Full image path; `None` when it could not be read (for example an elevated process).
    pub path: Option<PathBuf>,
    /// Sign-in session; `None` when it could not be told.
    pub session: Option<u32>,
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}

/// True when some process other than this one, in this sign-in session (`own_session`), is a
/// `Qingzhou.exe` from a different location. A process whose path cannot be read counts as
/// different: it cannot be shown to be us.
pub fn other_instance_running(
    own_pid: u32,
    own_session: u32,
    own_path: &Path,
    processes: &[ProcessEntry],
) -> bool {
    processes.iter().any(|p| {
        p.pid != own_pid
            && p.session == Some(own_session)
            && p.name.eq_ignore_ascii_case(EXE_NAME)
            && p.path
                .as_deref()
                .is_none_or(|path| !same_path(path, own_path))
    })
}

/// Lists running processes and applies [`other_instance_running`]. Returns `false` and logs
/// when the list cannot be read.
pub fn legacy_running() -> bool {
    let own_path = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => {
            log::warn!("legacy check: own path unavailable: {error}");
            return false;
        }
    };
    let Some(own_session) = session_of(std::process::id()) else {
        log::warn!("legacy check: own session unknown");
        return false;
    };
    match list_processes() {
        Ok(processes) => {
            other_instance_running(std::process::id(), own_session, &own_path, &processes)
        }
        Err(error) => {
            log::warn!("legacy check: process list unavailable: {error}");
            false
        }
    }
}

#[cfg(windows)]
fn list_processes() -> std::io::Result<Vec<ProcessEntry>> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    // SAFETY: plain call; the returned handle is checked and closed below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    let mut entries = Vec::new();
    // SAFETY: PROCESSENTRY32W is plain data; all-zero is a valid initial value.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()).unwrap_or(0);
    // SAFETY: `snapshot` is a valid process snapshot; `entry` is writable and its size is set.
    let mut more = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while more {
        let len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(entry.szExeFile.get(..len).unwrap_or_default());
        // Only candidates are looked at further; every other process is left alone entirely.
        let candidate = name.eq_ignore_ascii_case(EXE_NAME);
        let session = if candidate {
            session_of(entry.th32ProcessID)
        } else {
            None
        };
        // Only candidates in some session are opened (and only to read the path).
        let path = if candidate && session.is_some() {
            image_path(entry.th32ProcessID)
        } else {
            None
        };
        entries.push(ProcessEntry {
            pid: entry.th32ProcessID,
            name,
            path,
            session,
        });
        // SAFETY: as for Process32FirstW.
        more = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    // SAFETY: `snapshot` is a handle we own and close exactly once.
    unsafe { CloseHandle(snapshot) };
    Ok(entries)
}

/// The sign-in session of `pid`, looked up by process id (no handle is opened here).
#[cfg(windows)]
fn session_of(pid: u32) -> Option<u32> {
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    let mut session = 0u32;
    // SAFETY: plain call; `session` is a valid out pointer.
    let ok = unsafe { ProcessIdToSessionId(pid, &mut session) } != 0;
    ok.then_some(session)
}

#[cfg(not(windows))]
fn session_of(_pid: u32) -> Option<u32> {
    Some(0)
}

/// Full image path of `pid`, opened with "query limited information" only.
#[cfg(windows)]
fn image_path(pid: u32) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    // SAFETY: plain call with the lowest access right that allows reading the image name; the
    // handle is checked and closed below.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return None;
    }
    let mut buffer = vec![0u16; 32_768];
    let mut len = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
    // SAFETY: `process` is valid; `buffer` is writable for `len` UTF-16 units.
    let ok = unsafe {
        QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buffer.as_mut_ptr(), &mut len)
    } != 0;
    // SAFETY: `process` is a handle we own and close exactly once.
    unsafe { CloseHandle(process) };
    if !ok {
        return None;
    }
    let units = buffer.get(..len as usize)?;
    Some(PathBuf::from(std::ffi::OsString::from_wide(units)))
}

#[cfg(not(windows))]
fn list_processes() -> std::io::Result<Vec<ProcessEntry>> {
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN_PID: u32 = 100;
    const OWN_SESSION: u32 = 2;

    fn own_path() -> PathBuf {
        PathBuf::from(r"C:\Program Files\Qingzhou\Qingzhou.exe")
    }

    fn entry(pid: u32, name: &str, path: Option<&str>) -> ProcessEntry {
        ProcessEntry {
            pid,
            name: name.to_owned(),
            path: path.map(PathBuf::from),
            session: Some(OWN_SESSION),
        }
    }

    fn check(processes: &[ProcessEntry]) -> bool {
        other_instance_running(OWN_PID, OWN_SESSION, &own_path(), processes)
    }

    #[test]
    fn other_sessions_do_not_count() {
        // Another account's interface: unreadable path, other session.
        let other_account = ProcessEntry {
            session: Some(OWN_SESSION + 1),
            ..entry(7, EXE_NAME, None)
        };
        assert!(!check(std::slice::from_ref(&other_account)));
        // An old version in another session is not this check's business either.
        let old_elsewhere = ProcessEntry {
            session: Some(0),
            ..entry(8, EXE_NAME, Some(r"D:\portable\Qingzhou.exe"))
        };
        assert!(!check(&[old_elsewhere]));
        // A session that cannot be told does not count.
        let unknown = ProcessEntry {
            session: None,
            ..entry(9, EXE_NAME, None)
        };
        assert!(!check(&[unknown]));
        // The same old version in this session does.
        assert!(check(&[
            other_account,
            entry(10, EXE_NAME, Some(r"D:\portable\Qingzhou.exe"))
        ]));
    }

    #[test]
    fn itself_does_not_count() {
        assert!(!check(&[entry(
            OWN_PID,
            EXE_NAME,
            Some(r"D:\elsewhere\Qingzhou.exe")
        )]));
        assert!(!check(&[entry(OWN_PID, EXE_NAME, None)]));
    }

    #[test]
    fn same_path_in_other_case_does_not_count() {
        assert!(!check(&[entry(
            7,
            "QINGZHOU.EXE",
            Some(r"c:\program files\qingzhou\qingzhou.exe")
        )]));
    }

    #[test]
    fn another_location_counts() {
        assert!(check(&[entry(
            7,
            EXE_NAME,
            Some(r"D:\portable\Qingzhou.exe")
        )]));
        assert!(check(&[entry(
            7,
            "qingzhou.exe",
            Some(r"D:\portable\Qingzhou.exe")
        )]));
    }

    #[test]
    fn unreadable_path_counts() {
        assert!(check(&[entry(7, EXE_NAME, None)]));
    }

    #[test]
    fn other_names_do_not_count() {
        assert!(!check(&[
            entry(7, "QingzhouService.exe", None),
            entry(8, "sing-box.exe", None),
            entry(9, "Qingzhou.exe.bak", None),
            entry(10, "Qingzhou", None),
        ]));
        assert!(!check(&[]));
    }

    #[cfg(windows)]
    #[test]
    fn the_process_list_can_be_read() {
        // Read-only: lists processes and opens only `Qingzhou.exe` candidates with limited
        // query rights; the test binary itself is never named Qingzhou.exe.
        let listed = list_processes();
        assert!(listed.is_ok_and(|l| l.iter().any(|p| p.pid == std::process::id())));
        assert!(session_of(std::process::id()).is_some());
    }
}
