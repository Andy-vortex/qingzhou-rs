//! Running programs by name, each with the class of location its executable is in.
//!
//! This feeds the "add a direct program" picker: the user chooses a program by name,
//! and the background service must not offer (or accept) programs that live in the
//! Windows directory tree or on a network location. System host processes such as
//! `svchost.exe` carry arbitrary background work, so sending one directly would send
//! all of that work around the tunnel; a program on a network share is not under the
//! local machine's control.
//!
//! [`running_programs`] returns only names and [`ImageLocation`] classes, never paths:
//! image paths contain user names and other private details, and the result is meant
//! to be shown in the UI.
//!
//! # How a location is determined
//!
//! For each process in one [`snapshot`], the process is
//! opened with `PROCESS_QUERY_LIMITED_INFORMATION` only (no memory is read and no
//! thread is opened) and `QueryFullProcessImageNameW` is asked for both the Win32 path
//! and the native (NT device) path. Then, in this order:
//!
//! 1. **Network** if the native path is on a network redirector (`\Device\Mup\`,
//!    `\Device\LanmanRedirector\`, `\Device\WebDavRedirector\`, `\Device\RdpDr\`), or
//!    the Win32 path is a UNC path (`\\server\share\...`, `\\?\UNC\...`), or, only
//!    when the native path could not be read, its drive letter is a network drive
//!    (`GetDriveTypeW` returns `DRIVE_REMOTE`). The native path is what makes mapped
//!    network drives reliable: drive mappings belong to a logon session, so a service
//!    running as LocalSystem does not see a user's `Z:` mapping, but the native path
//!    still names the redirector.
//! 2. **Windows directory** if the Win32 path lies in the Windows directory tree. The
//!    Windows directory comes from `GetSystemWindowsDirectoryW` (not from environment
//!    variables, which a process can change), so it is found on any drive and under
//!    any name. The whole tree counts: `System32`, `SysWOW64`, `SystemApps`,
//!    `WinSxS`, `explorer.exe` in the root, and so on. The process with id 0 (idle)
//!    and id 4 (`System`, the kernel) are classified here without being opened.
//! 3. **Other local** for any other absolute drive-letter path.
//! 4. **Unknown** when no usable path could be read: access denied (common for other
//!    users' and protected processes when the caller is not LocalSystem), the process
//!    exited in the meantime, or the reported path is not a drive-letter or UNC path
//!    (for example the pseudo-processes `Registry` and `Memory Compression`).
//!
//! Path comparison is lexical and done component by component, so it does not depend
//! on how the path is spelled:
//! * drive letters and names are compared ignoring case (ordinal, with the system's
//!   uppercase table);
//! * the `\\?\`, `\\.\` and `\??\` prefixes are removed; `\\?\GLOBALROOT\Device\...`
//!   is treated as a native path;
//! * `/` counts as a separator; repeated and trailing separators are ignored; `.` is
//!   dropped and `..` removes the previous component, as Win32 path normalisation
//!   does; trailing dots and spaces are removed from each component, as Win32 does
//!   (`C:\Windows.\x.exe` opens `C:\Windows\x.exe`);
//! * a path that merely starts with the Windows directory's name is not inside it
//!   (`C:\WindowsApps`, `C:\Windows.old`);
//! * 8.3 short names: the Windows directory is compared in both its long and its
//!   short form (`GetShortPathNameW`), and an image path containing `~` is first
//!   expanded with `GetLongPathNameW` (best effort; the unexpanded path is used if
//!   that fails).
//!
//! # Merging instances
//!
//! Instances are grouped by executable file name, ignoring case. A group's
//! [`location`](RunningProgram::location) is the class that needs the most protection
//! among its instances, in this order: [`WindowsDirectory`](ImageLocation::WindowsDirectory),
//! [`Network`](ImageLocation::Network), [`Unknown`](ImageLocation::Unknown),
//! [`OtherLocal`](ImageLocation::OtherLocal). So a name is [`OtherLocal`](ImageLocation::OtherLocal)
//! only if every running instance with that name was positively found on a local
//! disk outside the Windows directory. Callers should offer only those names.
//!
//! Process names and locations describe the moment of the call; process ids can be
//! reused as soon as a process exits.

use std::cmp::Ordering;
use std::ffi::OsString;
use std::os::windows::ffi::OsStrExt;

use windows_sys::Win32::Globalization::{
    CSTR_EQUAL, CSTR_GREATER_THAN, CSTR_LESS_THAN, CompareStringOrdinal,
};
use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLongPathNameW, GetShortPathNameW};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{PROCESS_NAME_NATIVE, PROCESS_NAME_WIN32};

use windows_sys::Win32::Foundation::GetLastError;

use crate::error::{Error, ErrorKind, Result};
use crate::process::{eq_ignore_case_wide, open_for_query, query_image_name, snapshot};

/// `DRIVE_REMOTE` from winbase.h (`GetDriveTypeW` result for a network drive).
const DRIVE_REMOTE: u32 = 4;

/// Longest path accepted from the path-name APIs, in UTF-16 units including the NUL.
const MAX_PATH_UNITS: usize = 32_768;

/// Where a program's executable is, as far as direct-routing decisions care.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ImageLocation {
    /// Inside the Windows directory tree (`System32`, `SysWOW64`, `SystemApps`,
    /// `WinSxS`, ...), or the kernel itself. Must not be offered as a direct program.
    WindowsDirectory,
    /// On a network location: a UNC path, a mapped network drive or another network
    /// redirector. Must not be offered as a direct program.
    Network,
    /// On a local disk outside the Windows directory.
    OtherLocal,
    /// The executable's location could not be determined (access denied, the process
    /// exited, or the system reported no usable path).
    Unknown,
}

impl ImageLocation {
    /// How much protection this class needs; higher wins when instances are merged.
    pub(crate) const fn protection_rank(self) -> u8 {
        match self {
            Self::WindowsDirectory => 3,
            Self::Network => 2,
            Self::Unknown => 1,
            Self::OtherLocal => 0,
        }
    }

    /// A short, stable, lowercase name for logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WindowsDirectory => "windows directory",
            Self::Network => "network",
            Self::OtherLocal => "other local",
            Self::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for ImageLocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One running program: all running instances that share an executable file name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunningProgram {
    /// Executable file name without a path (spelled as the first instance found).
    pub exe_name: OsString,
    /// The class needing the most protection among the instances; see the module
    /// documentation for the order.
    pub location: ImageLocation,
    /// Number of running instances with this name (at least 1).
    pub instances: usize,
}

/// Lists running programs by executable name, each with the class of location its
/// executable is in. Sorted by name, ignoring case. Contains no paths.
///
/// Read-only: each process is opened with `PROCESS_QUERY_LIMITED_INFORMATION` only and
/// closed again; no process memory is read and no thread is opened. Processes that
/// cannot be opened are still listed, with [`ImageLocation::Unknown`] (unless another
/// instance with the same name needs more protection).
///
/// # Errors
///
/// Fails only if the process snapshot cannot be taken or the Windows directory cannot
/// be read (without it nothing could be classified safely).
pub fn running_programs() -> Result<Vec<RunningProgram>> {
    let mut programs: Vec<RunningProgram> = Vec::new();
    for instance in running_instances()? {
        add_instance(&mut programs, instance.exe_name, instance.location);
    }
    sort_programs(&mut programs);
    Ok(programs)
}

/// One running process with its image path, for use inside this crate only (paths are
/// never part of a public result of this module).
pub(crate) struct ProcessInstance {
    /// Executable file name from the snapshot.
    pub(crate) exe_name: OsString,
    /// The Win32 image path exactly as `QueryFullProcessImageNameW` reported it (no 8.3
    /// expansion), or `None` when it could not be read.
    pub(crate) win32_path: Option<Vec<u16>>,
    /// Location class, as described in the module documentation.
    pub(crate) location: ImageLocation,
}

/// Every process in one snapshot, classified as [`running_programs`] does but not
/// merged by name. Same rights and failure modes as [`running_programs`].
pub(crate) fn running_instances() -> Result<Vec<ProcessInstance>> {
    let windows_dirs = windows_directories()?;
    let mut remote_drives: [Option<bool>; 26] = [None; 26];
    let mut instances = Vec::new();
    for entry in snapshot()? {
        let (location, win32_path) = if entry.pid == 0 || entry.pid == 4 {
            (ImageLocation::WindowsDirectory, None)
        } else {
            locate_process(entry.pid, &windows_dirs, &mut remote_drives)
        };
        instances.push(ProcessInstance {
            exe_name: entry.exe_name,
            win32_path,
            location,
        });
    }
    Ok(instances)
}

/// The Windows directory in its long form and, if different, its 8.3 short form.
fn windows_directories() -> Result<Vec<Vec<u16>>> {
    let long = path_api("GetSystemWindowsDirectoryW", |buf, cap| {
        // SAFETY: `buf` is writable for `cap` UTF-16 units, as the call is told.
        unsafe { GetSystemWindowsDirectoryW(buf, cap) }
    })?;
    let mut dirs = vec![long.clone()];
    let mut source = long;
    source.push(0);
    let short = path_api("GetShortPathNameW", |buf, cap| {
        // SAFETY: `source` is a NUL-terminated UTF-16 path that outlives the call;
        // `buf` is writable for `cap` UTF-16 units. Only file-system metadata is read.
        unsafe { GetShortPathNameW(source.as_ptr(), buf, cap) }
    });
    if let Ok(short) = short
        && !dirs.iter().any(|d| eq_ignore_case_wide(d, &short))
    {
        dirs.push(short);
    }
    Ok(dirs)
}

/// Calls one of the `(buffer, capacity) -> length` path APIs, growing the buffer as
/// asked. They return the length without the NUL on success, the required size
/// including the NUL if the buffer is too small, and 0 on failure.
fn path_api<F>(op: &'static str, mut call: F) -> Result<Vec<u16>>
where
    F: FnMut(*mut u16, u32) -> u32,
{
    let mut capacity = 260usize;
    loop {
        let mut buf = vec![0u16; capacity];
        let n = call(buf.as_mut_ptr(), capacity as u32) as usize;
        if n == 0 {
            // SAFETY: GetLastError has no preconditions; called right after the failing API.
            let code = unsafe { GetLastError() };
            return Err(Error::win32(op, code));
        }
        if n < capacity {
            buf.truncate(n);
            return Ok(buf);
        }
        if n > MAX_PATH_UNITS || capacity >= MAX_PATH_UNITS {
            return Err(Error::new(ErrorKind::LimitExceeded, op));
        }
        capacity = n.min(MAX_PATH_UNITS);
    }
}

/// Classifies one process; any failure to read its paths yields `Unknown`. Also returns
/// the Win32 image path as reported (before any 8.3 expansion), when it was readable.
fn locate_process(
    pid: u32,
    windows_dirs: &[Vec<u16>],
    remote_drives: &mut [Option<bool>; 26],
) -> (ImageLocation, Option<Vec<u16>>) {
    let Ok(process) = open_for_query(pid) else {
        return (ImageLocation::Unknown, None);
    };
    let native = query_image_name(&process, PROCESS_NAME_NATIVE).ok();
    let reported = query_image_name(&process, PROCESS_NAME_WIN32).ok();
    drop(process);
    let mut win32 = reported.clone();

    let native_is_network = native.as_deref().is_some_and(is_network_device_path);
    if !native_is_network
        && let Some(path) = &win32
        && path.contains(&u16::from(b'~'))
        && matches!(parse_win32(path), ParsedPath::Drive { .. })
        && let Some(long) = long_path(path)
    {
        win32 = Some(long);
    }
    let location = classify(
        win32.as_deref(),
        native.as_deref(),
        windows_dirs,
        |letter| is_remote_drive(letter, remote_drives),
    );
    (location, reported)
}

/// Best-effort expansion of 8.3 components.
fn long_path(path: &[u16]) -> Option<Vec<u16>> {
    let mut source = path.to_vec();
    source.push(0);
    path_api("GetLongPathNameW", |buf, cap| {
        // SAFETY: `source` is a NUL-terminated UTF-16 path that outlives the call; `buf`
        // is writable for `cap` UTF-16 units. Only file-system metadata is read.
        unsafe { GetLongPathNameW(source.as_ptr(), buf, cap) }
    })
    .ok()
}

/// Whether drive `letter` (ASCII uppercase) is a network drive, memoized per call.
fn is_remote_drive(letter: u16, cache: &mut [Option<bool>; 26]) -> bool {
    let Some(slot) = letter
        .checked_sub(u16::from(b'A'))
        .and_then(|i| cache.get_mut(usize::from(i)))
    else {
        return false;
    };
    *slot.get_or_insert_with(|| {
        let root = [letter, u16::from(b':'), u16::from(b'\\'), 0];
        // SAFETY: `root` is a NUL-terminated UTF-16 root path ("X:\") that outlives the
        // call. GetDriveTypeW only queries the drive type.
        unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_REMOTE }
    })
}

/// Adds one instance to the grouped list (pure).
fn add_instance(programs: &mut Vec<RunningProgram>, exe_name: OsString, location: ImageLocation) {
    let key: Vec<u16> = exe_name.encode_wide().collect();
    let existing = programs.iter_mut().find(|p| {
        let name: Vec<u16> = p.exe_name.encode_wide().collect();
        eq_ignore_case_wide(&name, &key)
    });
    match existing {
        Some(p) => {
            p.instances += 1;
            if location.protection_rank() > p.location.protection_rank() {
                p.location = location;
            }
        }
        None => programs.push(RunningProgram {
            exe_name,
            location,
            instances: 1,
        }),
    }
}

/// Sorts by name, ignoring case; ties keep their order.
fn sort_programs(programs: &mut [RunningProgram]) {
    programs.sort_by(|a, b| {
        let a: Vec<u16> = a.exe_name.encode_wide().collect();
        let b: Vec<u16> = b.exe_name.encode_wide().collect();
        cmp_ignore_case_wide(&a, &b)
    });
}

/// Ordinal comparison ignoring case (`CompareStringOrdinal`).
fn cmp_ignore_case_wide(a: &[u16], b: &[u16]) -> Ordering {
    let (Ok(la), Ok(lb)) = (i32::try_from(a.len()), i32::try_from(b.len())) else {
        return a.len().cmp(&b.len());
    };
    if la == 0 || lb == 0 {
        return la.cmp(&lb);
    }
    // SAFETY: both pointers refer to live buffers of exactly `la` / `lb` UTF-16 units;
    // explicit lengths are passed, so no NUL terminator is needed. TRUE (1) is the only
    // accepted value for bIgnoreCase.
    let r = unsafe { CompareStringOrdinal(a.as_ptr(), la, b.as_ptr(), lb, 1) };
    match r {
        CSTR_LESS_THAN => Ordering::Less,
        CSTR_GREATER_THAN => Ordering::Greater,
        CSTR_EQUAL => Ordering::Equal,
        // Invalid arguments; not reachable with the checks above.
        _ => a.cmp(b),
    }
}

// ---------------------------------------------------------------------------------
// Pure classification (no system calls other than case-insensitive comparison).
// ---------------------------------------------------------------------------------

const BACKSLASH: u16 = b'\\' as u16;
const SLASH: u16 = b'/' as u16;
const COLON: u16 = b':' as u16;
const DOT: u16 = b'.' as u16;
const SPACE: u16 = b' ' as u16;

/// Native path prefixes of network redirectors.
const NETWORK_DEVICE_PREFIXES: [&str; 4] = [
    r"\Device\Mup\",
    r"\Device\LanmanRedirector\",
    r"\Device\WebDavRedirector\",
    r"\Device\RdpDr\",
];

/// A Win32 path after lexical normalisation.
#[derive(Debug, PartialEq, Eq)]
enum ParsedPath {
    /// `X:\...`: uppercase ASCII drive letter and normalised components.
    Drive {
        letter: u16,
        components: Vec<Vec<u16>>,
    },
    /// A UNC path.
    Unc,
    /// An NT device path (`\Device\...`), as given.
    Device(Vec<u16>),
    /// Relative, drive-relative, empty, or some other device namespace.
    Other,
}

/// Classifies an image from its Win32 and native paths (either may be missing).
///
/// `windows_dirs` are spellings of the Windows directory (long and short form);
/// `is_remote_drive` is asked about a drive letter (ASCII uppercase) only when the
/// native path is missing.
fn classify<F>(
    win32: Option<&[u16]>,
    native: Option<&[u16]>,
    windows_dirs: &[Vec<u16>],
    mut is_remote_drive: F,
) -> ImageLocation
where
    F: FnMut(u16) -> bool,
{
    if native.is_some_and(is_network_device_path) {
        return ImageLocation::Network;
    }
    let Some(win32) = win32 else {
        return ImageLocation::Unknown;
    };
    match parse_win32(win32) {
        ParsedPath::Unc => ImageLocation::Network,
        ParsedPath::Device(d) if is_network_device_path(&d) => ImageLocation::Network,
        ParsedPath::Device(_) | ParsedPath::Other => ImageLocation::Unknown,
        ParsedPath::Drive { letter, components } => {
            if native.is_none() && is_remote_drive(letter) {
                return ImageLocation::Network;
            }
            let in_windows = windows_dirs.iter().any(|dir| match parse_win32(dir) {
                ParsedPath::Drive {
                    letter: dir_letter,
                    components: dir_components,
                } => {
                    dir_letter == letter
                        && dir_components.len() <= components.len()
                        && dir_components
                            .iter()
                            .zip(&components)
                            .all(|(d, c)| eq_ignore_case_wide(d, c))
                }
                _ => false,
            });
            if in_windows {
                ImageLocation::WindowsDirectory
            } else {
                ImageLocation::OtherLocal
            }
        }
    }
}

/// Whether `path` starts with `prefix`, ASCII case-insensitively.
fn starts_with_ascii_ci(path: &[u16], prefix: &str) -> bool {
    path.len() >= prefix.len()
        && path
            .iter()
            .zip(prefix.bytes())
            .all(|(&c, p)| fold_ascii(c) == fold_ascii(u16::from(p)))
}

/// ASCII uppercase; other units unchanged. `/` is folded to `\`.
fn fold_ascii(c: u16) -> u16 {
    match c {
        0x61..=0x7A => c - 0x20,
        SLASH => BACKSLASH,
        _ => c,
    }
}

fn is_network_device_path(path: &[u16]) -> bool {
    NETWORK_DEVICE_PREFIXES
        .iter()
        .any(|p| starts_with_ascii_ci(path, p))
}

fn parse_win32(path: &[u16]) -> ParsedPath {
    let path: Vec<u16> = path
        .iter()
        .map(|&c| if c == SLASH { BACKSLASH } else { c })
        .collect();
    let mut rest: &[u16] = &path;

    for unc in [r"\\?\UNC\", r"\??\UNC\", r"\\.\UNC\"] {
        if starts_with_ascii_ci(rest, unc) {
            return ParsedPath::Unc;
        }
    }
    if starts_with_ascii_ci(rest, r"\\?\GLOBALROOT\") {
        // Keep the leading backslash of the device path.
        return ParsedPath::Device(rest.get(r"\\?\GLOBALROOT".len()..).unwrap_or(&[]).to_vec());
    }
    let mut had_prefix = false;
    for prefix in [r"\\?\", r"\\.\", r"\??\"] {
        if starts_with_ascii_ci(rest, prefix) {
            rest = rest.get(prefix.len()..).unwrap_or(&[]);
            had_prefix = true;
            break;
        }
    }
    if !had_prefix {
        if starts_with_ascii_ci(rest, r"\\") {
            return ParsedPath::Unc;
        }
        if starts_with_ascii_ci(rest, r"\Device\") {
            return ParsedPath::Device(rest.to_vec());
        }
    }
    match rest {
        [letter, COLON, BACKSLASH, tail @ ..] if is_ascii_letter(*letter) => ParsedPath::Drive {
            letter: fold_ascii(*letter),
            components: normalise_components(tail),
        },
        // `X:` alone after a prefix names the volume root.
        [letter, COLON] if had_prefix && is_ascii_letter(*letter) => ParsedPath::Drive {
            letter: fold_ascii(*letter),
            components: Vec::new(),
        },
        _ => ParsedPath::Other,
    }
}

fn is_ascii_letter(c: u16) -> bool {
    matches!(c, 0x41..=0x5A | 0x61..=0x7A)
}

/// Splits on `\`, drops empty and `.` components, applies `..`, and removes trailing
/// dots and spaces from each component (Win32 normalisation).
fn normalise_components(tail: &[u16]) -> Vec<Vec<u16>> {
    let mut out: Vec<Vec<u16>> = Vec::new();
    for raw in tail.split(|&c| c == BACKSLASH) {
        if raw == [DOT, DOT] {
            out.pop();
            continue;
        }
        let end = raw
            .iter()
            .rposition(|&c| c != DOT && c != SPACE)
            .map_or(0, |i| i + 1);
        let component = raw.get(..end).unwrap_or(&[]);
        if component.is_empty() {
            continue;
        }
        out.push(component.to_vec());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ImageLocation::{Network, OtherLocal, Unknown, WindowsDirectory};

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn dirs(list: &[&str]) -> Vec<Vec<u16>> {
        list.iter().map(|d| w(d)).collect()
    }

    /// Classifies a Win32 path with a local native path (no drive-type lookup).
    fn local(path: &str, windows: &[&str]) -> ImageLocation {
        let native = w(r"\Device\HarddiskVolume3\x");
        classify(Some(&w(path)), Some(&native), &dirs(windows), |_| {
            panic!("drive type must not be asked when the native path is known")
        })
    }

    #[test]
    fn windows_tree_on_c() {
        let win = [r"C:\Windows"];
        let table: &[(&str, ImageLocation)] = &[
            (r"C:\Windows\System32\svchost.exe", WindowsDirectory),
            (r"c:\windows\system32\svchost.exe", WindowsDirectory),
            (r"C:\WINDOWS\SysWOW64\cmd.exe", WindowsDirectory),
            (
                r"C:\Windows\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy\SearchApp.exe",
                WindowsDirectory,
            ),
            (r"C:\Windows\WinSxS\amd64_x\TiWorker.exe", WindowsDirectory),
            (r"C:\Windows\explorer.exe", WindowsDirectory),
            (r"C:\Windows", WindowsDirectory),
            (r"C:\Windows\", WindowsDirectory),
            (r"C:\Windows\\System32\\\x.exe", WindowsDirectory),
            (r"C:/Windows/System32/x.exe", WindowsDirectory),
            (r"\\?\C:\Windows\System32\x.exe", WindowsDirectory),
            (r"\\?\c:\windows\x.exe", WindowsDirectory),
            (r"\\.\C:\Windows\x.exe", WindowsDirectory),
            (r"\??\C:\Windows\x.exe", WindowsDirectory),
            (r"C:\Windows.\System32\x.exe", WindowsDirectory),
            (r"C:\Windows \System32\x.exe", WindowsDirectory),
            (r"C:\.\Windows\.\x.exe", WindowsDirectory),
            (r"C:\Program Files\..\Windows\x.exe", WindowsDirectory),
            (r"C:\..\Windows\x.exe", WindowsDirectory),
            // Starts with the directory's name but is not inside it.
            (r"C:\WindowsApps\x.exe", OtherLocal),
            (r"C:\Windows.old\Windows\System32\x.exe", OtherLocal),
            (r"C:\Windows2\x.exe", OtherLocal),
            (r"C:\Windows_\x.exe", OtherLocal),
            (r"C:\Program Files\WindowsApps\x\x.exe", OtherLocal),
            (r"C:\Users\u\AppData\Local\Windows\x.exe", OtherLocal),
            (r"C:\Windows\..\Tools\x.exe", OtherLocal),
            (r"C:\x.exe", OtherLocal),
            (r"D:\Windows\System32\x.exe", OtherLocal),
            (r"\\?\D:\Windows\x.exe", OtherLocal),
        ];
        for (path, want) in table {
            assert_eq!(local(path, &win), *want, "{path}");
        }
    }

    #[test]
    fn windows_directory_on_another_drive_and_name() {
        let win = [r"D:\WinNT\"];
        let table: &[(&str, ImageLocation)] = &[
            (r"D:\WinNT\System32\x.exe", WindowsDirectory),
            (r"d:\winnt\x.exe", WindowsDirectory),
            (r"C:\Windows\System32\x.exe", OtherLocal),
            (r"D:\WinNT2\x.exe", OtherLocal),
            (r"D:\x.exe", OtherLocal),
        ];
        for (path, want) in table {
            assert_eq!(local(path, &win), *want, "{path}");
        }
    }

    #[test]
    fn short_names_match_either_spelling() {
        let win = [r"C:\Windows Folder", r"C:\WINDOW~1"];
        let table: &[(&str, ImageLocation)] = &[
            (r"C:\WINDOW~1\System32\x.exe", WindowsDirectory),
            (r"C:\window~1\x.exe", WindowsDirectory),
            (r"C:\Windows Folder\x.exe", WindowsDirectory),
            (r"C:\WINDOW~2\x.exe", OtherLocal),
            (r"C:\Windows\x.exe", OtherLocal),
        ];
        for (path, want) in table {
            assert_eq!(local(path, &win), *want, "{path}");
        }
    }

    #[test]
    fn network_locations() {
        let win = dirs(&[r"C:\Windows"]);
        let local_native = w(r"\Device\HarddiskVolume3\x");
        let table: &[(&str, ImageLocation)] = &[
            (r"\\server\share\x.exe", Network),
            (r"\\server\share\Windows\System32\x.exe", Network),
            (r"//server/share/x.exe", Network),
            (r"\\?\UNC\server\share\x.exe", Network),
            (r"\\?\unc\server\share\x.exe", Network),
            (r"\??\UNC\server\share\x.exe", Network),
            (r"\\?\GLOBALROOT\Device\Mup\server\share\x.exe", Network),
            (r"\Device\LanmanRedirector\server\share\x.exe", Network),
        ];
        for (path, want) in table {
            let got = classify(Some(&w(path)), Some(&local_native), &win, |_| false);
            assert_eq!(got, *want, "{path}");
        }

        // A mapped drive seen through its native path, even if the drive letter is not
        // visible to the caller.
        let natives = [
            r"\Device\Mup\server\share\x.exe",
            r"\device\mup\;Z:000000000001a2b3\server\share\x.exe",
            r"\Device\LanmanRedirector\;Z:0\server\share\x.exe",
            r"\Device\WebDavRedirector\host\DavWWWRoot\x.exe",
            r"\Device\RdpDr\;:1\tsclient\C\x.exe",
        ];
        for native in natives {
            let got = classify(Some(&w(r"Z:\tools\x.exe")), Some(&w(native)), &win, |_| {
                false
            });
            assert_eq!(got, Network, "{native}");
            assert_eq!(classify(None, Some(&w(native)), &win, |_| false), Network);
        }

        // Without a native path, the drive type decides.
        let remote_z = |l: u16| l == u16::from(b'Z');
        assert_eq!(
            classify(Some(&w(r"Z:\tools\x.exe")), None, &win, remote_z),
            Network
        );
        assert_eq!(
            classify(Some(&w(r"z:\tools\x.exe")), None, &win, remote_z),
            Network
        );
        assert_eq!(
            classify(Some(&w(r"D:\tools\x.exe")), None, &win, remote_z),
            OtherLocal
        );
        assert_eq!(
            classify(Some(&w(r"C:\Windows\x.exe")), None, &win, remote_z),
            WindowsDirectory
        );
    }

    #[test]
    fn unusable_paths_are_unknown() {
        let win = dirs(&[r"C:\Windows"]);
        let table: &[&str] = &[
            "",
            "x.exe",
            r"Windows\System32\x.exe",
            r"C:x.exe",
            r"C:",
            "Registry",
            "MemCompression",
            r"\\.\PhysicalDrive0",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\x.exe",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\x.exe",
            r"\Device\HarddiskVolume1\x.exe",
            r"1:\x.exe",
        ];
        for path in table {
            let got = classify(Some(&w(path)), None, &win, |_| false);
            assert_eq!(got, Unknown, "{path:?}");
        }
        assert_eq!(classify(None, None, &win, |_| false), Unknown);
        assert_eq!(
            classify(
                None,
                Some(&w(r"\Device\HarddiskVolume3\x.exe")),
                &win,
                |_| { false }
            ),
            Unknown
        );
    }

    #[test]
    fn component_normalisation() {
        assert_eq!(
            normalise_components(&w(r"a\\b.\ c \..\.\d ..")),
            vec![w("a"), w("b"), w("d")]
        );
        assert_eq!(normalise_components(&w(r"..\..\x")), vec![w("x")]);
        assert_eq!(normalise_components(&w(r"...\x")), vec![w("x")]);
        assert_eq!(normalise_components(&w("")), Vec::<Vec<u16>>::new());
    }

    #[test]
    fn merge_prefers_the_most_protected_class() {
        let table: &[(&[ImageLocation], ImageLocation)] = &[
            (&[OtherLocal], OtherLocal),
            (&[OtherLocal, OtherLocal], OtherLocal),
            (&[OtherLocal, Unknown], Unknown),
            (&[Unknown, OtherLocal], Unknown),
            (&[OtherLocal, Network, Unknown], Network),
            (&[Network, WindowsDirectory], WindowsDirectory),
            (&[WindowsDirectory, OtherLocal, Network], WindowsDirectory),
        ];
        for (instances, want) in table {
            let mut programs = Vec::new();
            for (i, loc) in instances.iter().enumerate() {
                // Alternate the spelling: names are grouped ignoring case.
                let name = if i % 2 == 0 { "App.exe" } else { "app.EXE" };
                add_instance(&mut programs, OsString::from(name), *loc);
            }
            assert_eq!(programs.len(), 1, "{instances:?}");
            assert_eq!(programs[0].location, *want, "{instances:?}");
            assert_eq!(programs[0].instances, instances.len());
            assert_eq!(programs[0].exe_name, OsString::from("App.exe"));
        }
    }

    #[test]
    fn sorted_ignoring_case() {
        let mut programs = Vec::new();
        for name in ["b.exe", "A.exe", "c.exe", "a2.exe"] {
            add_instance(&mut programs, OsString::from(name), OtherLocal);
        }
        sort_programs(&mut programs);
        let names: Vec<_> = programs.iter().map(|p| p.exe_name.clone()).collect();
        assert_eq!(names, ["A.exe", "a2.exe", "b.exe", "c.exe"]);
    }

    #[test]
    fn location_names() {
        assert_eq!(WindowsDirectory.to_string(), "windows directory");
        assert_eq!(Network.as_str(), "network");
        assert_eq!(OtherLocal.as_str(), "other local");
        assert_eq!(Unknown.as_str(), "unknown");
    }
}
