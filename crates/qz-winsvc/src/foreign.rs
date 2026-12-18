//! Read-only detection of other core processes already running on the machine.
//!
//! This only *reports* processes; it never terminates anything. Deciding what to do (ask the
//! user to close them, refuse to start) is the caller's job.

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

use crate::integrity::process_image_path;
use crate::win::{owned_handle, raw};

/// A process found by [`find_processes_by_image_name`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignProcess {
    /// Process ID.
    pub pid: u32,
    /// Parent process ID at creation time (the parent may have exited and its ID been reused).
    pub parent_pid: u32,
    /// Executable file name as reported by the snapshot.
    pub image_name: String,
    /// Full path, when the process could be opened for query (may fail for protected or
    /// other users' processes when not elevated).
    pub path: Option<PathBuf>,
}

/// Lists running processes whose executable name equals `image_name` (case-insensitive, e.g.
/// `"sing-box.exe"`), excluding the PIDs in `exclude` (our own cores).
pub fn find_processes_by_image_name(
    image_name: &str,
    exclude: &[u32],
) -> io::Result<Vec<ForeignProcess>> {
    // SAFETY: plain snapshot of the process list; the returned handle is owned below.
    let snapshot = unsafe { owned_handle(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)) }?;
    // SAFETY: an all-zero PROCESSENTRY32W is valid; dwSize is set as required.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let wanted = image_name.to_lowercase();
    let mut found = Vec::new();
    // SAFETY: snapshot is valid; entry is a writable PROCESSENTRY32W with dwSize set.
    let mut ok = unsafe { Process32FirstW(raw(&snapshot), &mut entry) };
    while ok != 0 {
        let len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = OsString::from_wide(entry.szExeFile.get(..len).unwrap_or_default())
            .to_string_lossy()
            .into_owned();
        let pid = entry.th32ProcessID;
        if name.to_lowercase() == wanted && !exclude.contains(&pid) {
            found.push(ForeignProcess {
                pid,
                parent_pid: entry.th32ParentProcessID,
                image_name: name,
                path: query_path(pid),
            });
        }
        // SAFETY: as for Process32FirstW.
        ok = unsafe { Process32NextW(raw(&snapshot), &mut entry) };
    }
    Ok(found)
}

fn query_path(pid: u32) -> Option<PathBuf> {
    // SAFETY: query-only access; the handle is owned and closed on drop.
    let handle =
        unsafe { owned_handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)) }.ok()?;
    process_image_path(raw(&handle)).ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn finds_the_current_process_and_honours_exclusions() {
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_string_lossy().into_owned();
        let me = std::process::id();
        let all = find_processes_by_image_name(&name.to_uppercase(), &[]).unwrap();
        let mine = all.iter().find(|p| p.pid == me).expect("self listed");
        assert_eq!(
            mine.path
                .as_deref()
                .map(|p| p.to_string_lossy().to_lowercase()),
            Some(exe.to_string_lossy().to_lowercase())
        );
        let without = find_processes_by_image_name(&name, &[me]).unwrap();
        assert!(without.iter().all(|p| p.pid != me));
    }
}
