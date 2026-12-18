//! Read-only process queries.
//!
//! * [`snapshot`]: one `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` call captures the
//!   whole process list; `Process32FirstW`/`Process32NextW` then walk that frozen copy.
//!   Each entry's `szExeFile` is the executable's file name without a path, which is
//!   exactly what port diagnostics need, and it is available for every process the
//!   caller can see without opening any of them. (`EnumProcesses` would need an
//!   `OpenProcess` per PID to get names, which fails for protected processes;
//!   `NtQuerySystemInformation` is a native API this crate does not use.)
//! * [`image_path`]: `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` +
//!   `QueryFullProcessImageNameW`, the documented way to get a full Win32 path.
//! * [`find_processes`]: snapshot + name/path match, for detecting other running
//!   instances of a program. Nothing here terminates or modifies any process.
//!
//! Process ids can be reused as soon as a process exits; every result describes the
//! moment it was taken.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, HandleOrInvalid, HandleOrNull, OwnedHandle};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, GetLastError};
use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};

use crate::error::{ERROR_INSUFFICIENT_BUFFER, Error, ErrorKind, Result};
use crate::util::until_nul;

/// Upper bound on entries read from one snapshot, as a guard against a misbehaving
/// enumeration. Far above any real process count.
const MAX_ENTRIES: usize = 1 << 20;

/// Longest path `QueryFullProcessImageNameW` is asked for (the Win32 extended-path
/// limit, in UTF-16 units including the NUL).
const MAX_IMAGE_PATH: usize = 32_768;

/// One process from a snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessEntry {
    /// Process id.
    pub pid: u32,
    /// Id of the process that created it (may since have exited or been reused).
    pub parent_pid: u32,
    /// Executable file name without a path, as stored in the snapshot.
    pub exe_name: OsString,
}

/// Takes a snapshot of all processes.
///
/// One system call captures the list; the walk does not open any process.
pub fn snapshot() -> Result<Vec<ProcessEntry>> {
    // SAFETY: documented flags; the PID argument is ignored for TH32CS_SNAPPROCESS.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    // SAFETY: CreateToolhelp32Snapshot returns either an owned handle or
    // INVALID_HANDLE_VALUE, which is exactly HandleOrInvalid's contract. The handle is
    // closed with CloseHandle by OwnedHandle, as the API documentation requires.
    let snap = OwnedHandle::try_from(unsafe { HandleOrInvalid::from_raw_handle(raw) }).map_err(
        // SAFETY: no preconditions; called right after the failing API.
        |_| Error::win32("CreateToolhelp32Snapshot", unsafe { GetLastError() }),
    )?;
    let h = snap.as_raw_handle();

    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..zeroed_entry()
    };
    let mut out = Vec::new();
    // SAFETY: `h` is a live process snapshot; `entry` is a writable PROCESSENTRY32W with
    // `dwSize` set as the documentation requires.
    let mut ok = unsafe { Process32FirstW(h, &mut entry) };
    while ok != 0 {
        out.push(ProcessEntry {
            pid: entry.th32ProcessID,
            parent_pid: entry.th32ParentProcessID,
            exe_name: OsString::from_wide(until_nul(&entry.szExeFile)),
        });
        if out.len() >= MAX_ENTRIES {
            return Err(Error::new(ErrorKind::LimitExceeded, "Process32NextW"));
        }
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        // SAFETY: as above.
        ok = unsafe { Process32NextW(h, &mut entry) };
    }
    // SAFETY: no preconditions; called right after the last enumeration call.
    let code = unsafe { GetLastError() };
    if code != ERROR_NO_MORE_FILES {
        return Err(Error::win32("Process32NextW", code));
    }
    Ok(out)
}

fn zeroed_entry() -> PROCESSENTRY32W {
    PROCESSENTRY32W {
        dwSize: 0,
        cntUsage: 0,
        th32ProcessID: 0,
        th32DefaultHeapID: 0,
        th32ModuleID: 0,
        cntThreads: 0,
        th32ParentProcessID: 0,
        pcPriClassBase: 0,
        dwFlags: 0,
        szExeFile: [0; 260],
    }
}

/// PID → executable file name for every process in one snapshot.
pub fn names_by_pid() -> Result<HashMap<u32, OsString>> {
    Ok(snapshot()?
        .into_iter()
        .map(|e| (e.pid, e.exe_name))
        .collect())
}

/// Full Win32 path of a process's executable.
///
/// Errors: [`ErrorKind::AccessDenied`] for protected processes or insufficient rights,
/// [`ErrorKind::InvalidInput`] for PIDs that do not exist (or 0 / the System process).
pub fn image_path(pid: u32) -> Result<PathBuf> {
    let process = open_for_query(pid)?;
    let name = query_image_name(&process, PROCESS_NAME_WIN32)?;
    Ok(PathBuf::from(OsString::from_wide(&name)))
}

/// When a process started, as a `FILETIME` value (100-nanosecond intervals since 1601-01-01 UTC). With a
/// process id it tells a process apart from a later one that reused the id. Read-only.
///
/// Errors as for [`image_path`] (`AccessDenied` for processes of other accounts that cannot be opened).
pub fn start_time(pid: u32) -> Result<u64> {
    let process = open_for_query(pid)?;
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: `process` has PROCESS_QUERY_LIMITED_INFORMATION, which GetProcessTimes accepts; the four pointers
    // are valid, writable FILETIME values.
    let ok = unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        // SAFETY: no preconditions; called right after the failing API.
        return Err(Error::win32("GetProcessTimes", unsafe { GetLastError() }));
    }
    Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

/// Opens `pid` with `PROCESS_QUERY_LIMITED_INFORMATION` only.
pub(crate) fn open_for_query(pid: u32) -> Result<OwnedHandle> {
    // SAFETY: documented access right; no handle inheritance. Returns NULL on failure,
    // which is HandleOrNull's contract; the handle is closed by OwnedHandle.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    // SAFETY: see above.
    OwnedHandle::try_from(unsafe { HandleOrNull::from_raw_handle(raw) })
        // SAFETY: no preconditions; called right after the failing API.
        .map_err(|_| Error::win32("OpenProcess", unsafe { GetLastError() }))
}

/// The image name of an opened process in the given format (`PROCESS_NAME_WIN32` or
/// `PROCESS_NAME_NATIVE`), as UTF-16 without a terminating NUL.
pub(crate) fn query_image_name(process: &OwnedHandle, format: u32) -> Result<Vec<u16>> {
    let mut capacity = 260usize;
    loop {
        let mut buf = vec![0u16; capacity];
        let mut len = capacity as u32;
        // SAFETY: `process` has PROCESS_QUERY_LIMITED_INFORMATION; `format` is one of the
        // two documented values; `buf` is writable for `len` UTF-16 units; `len` is a
        // valid in/out pointer (in: buffer size in characters; out: characters written,
        // excluding the NUL).
        let ok = unsafe {
            QueryFullProcessImageNameW(process.as_raw_handle(), format, buf.as_mut_ptr(), &mut len)
        };
        if ok != 0 {
            let n = (len as usize).min(buf.len());
            buf.truncate(n);
            return Ok(buf);
        }
        // SAFETY: no preconditions; called right after the failing API.
        let code = unsafe { GetLastError() };
        if code == ERROR_INSUFFICIENT_BUFFER && capacity < MAX_IMAGE_PATH {
            capacity = (capacity * 4).min(MAX_IMAGE_PATH);
            continue;
        }
        return Err(Error::win32("QueryFullProcessImageNameW", code));
    }
}

/// Compares two strings the way the file system compares names: ordinal, ignoring case
/// with the operating system's uppercase table (`CompareStringOrdinal`).
pub fn eq_ignore_case(a: &OsStr, b: &OsStr) -> bool {
    let a: Vec<u16> = a.encode_wide().collect();
    let b: Vec<u16> = b.encode_wide().collect();
    eq_ignore_case_wide(&a, &b)
}

/// [`eq_ignore_case`] on UTF-16 slices.
pub(crate) fn eq_ignore_case_wide(a: &[u16], b: &[u16]) -> bool {
    if a.is_empty() || b.is_empty() {
        return a.is_empty() && b.is_empty();
    }
    let (Ok(la), Ok(lb)) = (i32::try_from(a.len()), i32::try_from(b.len())) else {
        return false;
    };
    // SAFETY: both pointers refer to live buffers of exactly `la` / `lb` UTF-16 units;
    // explicit lengths are passed, so no NUL terminator is needed. TRUE (1) is the only
    // accepted value for bIgnoreCase.
    let r = unsafe { CompareStringOrdinal(a.as_ptr(), la, b.as_ptr(), lb, 1) };
    r == CSTR_EQUAL
}

/// What [`find_processes`] matches on.
#[derive(Clone, Copy, Debug)]
pub enum ImageQuery<'a> {
    /// Executable file name only, e.g. `"sing-box.exe"`.
    FileName(&'a OsStr),
    /// Full Win32 path of the executable. Compared ignoring case, without any other
    /// normalisation, against what `QueryFullProcessImageNameW` reports; pass a
    /// canonical drive-letter path (no `\\?\` prefix, no short 8.3 names).
    FullPath(&'a Path),
}

/// A process found by [`find_processes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessMatch {
    /// Process id.
    pub pid: u32,
    /// Full image path, or `None` when it could not be read (for example, access denied).
    pub path: Option<PathBuf>,
}

/// Finds running processes by executable name or full path. Read-only.
///
/// `exclude_pid` (typically the caller's own child) is skipped. For
/// [`ImageQuery::FullPath`], processes with the same file name whose path cannot be
/// read are reported with `path: None` so the caller can decide; processes whose
/// readable path differs are not reported.
pub fn find_processes(
    query: ImageQuery<'_>,
    exclude_pid: Option<u32>,
) -> Result<Vec<ProcessMatch>> {
    let wanted_name: &OsStr = match query {
        ImageQuery::FileName(n) => n,
        ImageQuery::FullPath(p) => match p.file_name() {
            Some(n) => n,
            None => return Err(Error::new(ErrorKind::InvalidInput, "find processes")),
        },
    };
    let mut out = Vec::new();
    for entry in snapshot()? {
        if Some(entry.pid) == exclude_pid || entry.pid == 0 {
            continue;
        }
        if !eq_ignore_case(&entry.exe_name, wanted_name) {
            continue;
        }
        let path = image_path(entry.pid).ok();
        match (query, &path) {
            (ImageQuery::FullPath(want), Some(got))
                if !eq_ignore_case(got.as_os_str(), want.as_os_str()) => {}
            _ => out.push(ProcessMatch {
                pid: entry.pid,
                path,
            }),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_start_time_is_readable_and_stable() {
        let me = std::process::id();
        let a = start_time(me).unwrap();
        assert!(a > 0);
        assert_eq!(start_time(me).unwrap(), a);
    }

    #[test]
    fn entry_layout_matches_documentation() {
        // dwSize..dwFlags (9 fields, one pointer-sized) + WCHAR[260].
        #[cfg(target_pointer_width = "64")]
        assert_eq!(size_of::<PROCESSENTRY32W>(), 568);
        #[cfg(target_pointer_width = "32")]
        assert_eq!(size_of::<PROCESSENTRY32W>(), 556);
        assert_eq!(zeroed_entry().szExeFile.len(), 260);
    }

    #[test]
    fn ignore_case_comparison() {
        assert!(eq_ignore_case(
            OsStr::new("Sing-Box.EXE"),
            OsStr::new("sing-box.exe")
        ));
        assert!(!eq_ignore_case(
            OsStr::new("sing-box.exe"),
            OsStr::new("sing-box.ex")
        ));
        assert!(eq_ignore_case(OsStr::new(""), OsStr::new("")));
        assert!(!eq_ignore_case(OsStr::new(""), OsStr::new("a")));
        // Non-ASCII letters use the OS uppercase table.
        assert!(eq_ignore_case(OsStr::new("ÄBC.exe"), OsStr::new("äbc.EXE")));
    }

    #[test]
    fn full_path_query_needs_a_file_name() {
        let e = find_processes(ImageQuery::FullPath(Path::new("")), None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput);
    }
}
