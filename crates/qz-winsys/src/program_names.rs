//! Program names on the direct-program list, checked against this machine.
//!
//! The network core matches the direct-program list against the file name Windows
//! reports for each running process, byte for byte, so both the names themselves and
//! their exact spelling matter. This module offers three read-only helpers:
//!
//! * [`detect_awesun`]: whether the AweSun remote-control client is installed, and
//!   which of its file names belong on the list.
//! * [`correct_case`]: for names on the list, the spelling the running processes
//!   actually report, where it differs only in case.
//! * [`program_locations`]: for names typed by hand, the [`ImageLocation`] class of
//!   their running instances, or that none is running, so a caller can refuse programs
//!   in the Windows directory or on a network location.
//!
//! Results contain file names only, never paths: image and install paths contain user
//! names and other private details, and results are meant to be shown and logged.
//!
//! All system access goes through the [`SystemView`] trait. [`detect_awesun`],
//! [`correct_case`] and [`program_locations`] use this crate's own implementation of
//! it, which reads the real system and is not exported: it sees full image paths, and
//! paths never leave this crate. The `*_with` variants take any implementation, so
//! callers can test their own logic against a fake. Every real access is a read:
//! processes are opened with
//! `PROCESS_QUERY_LIMITED_INFORMATION` only, registry keys with `KEY_QUERY_VALUE` and
//! `KEY_ENUMERATE_SUB_KEYS` only, and files are looked up by name
//! (`FindFirstFileExW`), never opened.
//!
//! # AweSun detection
//!
//! AweSun's own protocol runs on its own ports and cannot be recognised by domain or
//! address, so the client is routed by program name. Its install directory holds four
//! binaries that must reach the vendor directly ([`AWESUN_BINARIES`]; they share the
//! two file names in [`AWESUN_PROGRAMS`]) and three other components that reach
//! arbitrary hosts and must keep using the tunnel (`awesun-mcp-server.exe`, `ssh.exe`
//! and `itmprc\rdp.exe`). Only names from [`AWESUN_PROGRAMS`] are ever suggested.
//!
//! Candidate install directories are tried in this order; the first one that really
//! is an install wins:
//!
//! 1. **Running processes** named `AweSun.exe` or `awesun_guard.exe` (ignoring case)
//!    whose image is on a local disk outside the Windows directory
//!    ([`ImageLocation::OtherLocal`]). The directory is the image path with one of the
//!    relative paths of [`AWESUN_BINARIES`] removed (compared ignoring case, longest
//!    first), followed by the image's own folder, for an install that is itself
//!    called `agent` or `flutter`. This finds installs in any folder.
//! 2. **Uninstall entries** under `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
//!    in `HKEY_LOCAL_MACHINE` (64-bit and 32-bit views), `HKEY_CURRENT_USER` and every
//!    loaded user hive in `HKEY_USERS`. An entry belongs to AweSun when its key name or
//!    `DisplayName` contains `AweSun` (ignoring ASCII case) or its `DisplayName`
//!    contains the product's Chinese name. Candidates are its `InstallLocation` and
//!    the directory derived from the program path in its `DisplayIcon` as in step 1
//!    (or that program's folder when the path is not one of the binaries).
//! 3. **`Oray\AweSun` under each Program Files folder** (`ProgramFilesDir` and
//!    `ProgramFilesDir (x86)` in the 64-bit registry view; the `ProgramW6432`,
//!    `ProgramFiles` and `ProgramFiles(x86)` environment variables if those cannot
//!    be read).
//!
//! A candidate must be an absolute drive-letter path (no UNC or device paths) and
//! must contain `AweSun.exe` plus at least one more of the four binaries, so neither a
//! stray copy nor the `agent` or `flutter` folders (each of which holds an
//! `AweSun.exe` of its own) pass.
//!
//! The suggested names are, for each of the four binaries, its file name as a running
//! process reports it when that binary is running from this install, else as stored on
//! disk; exact duplicates are removed. A name none of whose binaries is running or on
//! disk is added as written in [`AWESUN_PROGRAMS`], so a component installed later is
//! covered too. Since the match is case-sensitive, one name may appear in more than one
//! spelling.
//!
//! # Case correction
//!
//! A process's reported name keeps the case it was started with, which need not be the
//! case on disk or the case a user typed. [`correct_case`] compares every given name
//! with the names of all running processes, ignoring case the way the file system does
//! (`CompareStringOrdinal`), and returns a correction only when exactly one other
//! spelling is running and that spelling is not already on the given list. Names that
//! are running in several spellings, or not at all, are left alone.
//!
//! The spelling of a process is the file name of its Win32 image path as
//! `QueryFullProcessImageNameW` reports it (what the network core sees), or the
//! snapshot's executable name when the path cannot be read.
//!
//! Everything describes the moment of the call.

use std::cmp::Reverse;
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW,
    WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_ENUMERATE_SUB_KEYS,
    KEY_QUERY_VALUE, KEY_WOW64_32KEY, KEY_WOW64_64KEY, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW,
    RegGetValueW, RegOpenKeyExW,
};

use crate::error::Result;
use crate::process::eq_ignore_case_wide;
use crate::programs::{ImageLocation, running_instances};
use crate::util::until_nul;

/// AweSun binaries that must reach the vendor directly, relative to the install
/// directory. The first one must exist for a directory to count as an install.
pub const AWESUN_BINARIES: [&str; 4] = [
    "AweSun.exe",
    r"agent\AweSun.exe",
    r"flutter\AweSun.exe",
    r"awesun_guard\64\awesun_guard.exe",
];

/// The file names of [`AWESUN_BINARIES`]: the only names [`detect_awesun`] suggests
/// (each possibly in another spelling).
pub const AWESUN_PROGRAMS: [&str; 2] = ["AweSun.exe", "awesun_guard.exe"];

/// Folder of a standard AweSun install, relative to a Program Files folder.
const AWESUN_STANDARD_DIR: &str = r"Oray\AweSun";

/// Uninstall entries, relative to a hive root.
const UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

/// Where the Program Files folders are recorded (64-bit view).
const CURRENT_VERSION_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion";

/// The product's Chinese name, as it appears in its uninstall entry's `DisplayName`.
const AWESUN_DISPLAY_NAME_ZH: &str = "\u{5411}\u{65e5}\u{8475}";

/// Upper bound on subkeys read from one registry key.
const MAX_SUBKEYS: u32 = 16_384;

/// Upper bound on uninstall entries read in total.
const MAX_UNINSTALL_ENTRIES: usize = 65_536;

/// Longest registry string accepted, in bytes.
const MAX_VALUE_BYTES: u32 = 64 * 1024;

/// Longest registry key name plus its NUL, in UTF-16 units.
const KEY_NAME_UNITS: usize = 256;

const BACKSLASH: u16 = b'\\' as u16;
const SLASH: u16 = b'/' as u16;
const COLON: u16 = b':' as u16;
const QUOTE: u16 = b'"' as u16;
const COMMA: u16 = b',' as u16;
const DOT: u16 = b'.' as u16;
const SPACE: u16 = b' ' as u16;

// ---------------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------------

/// One running process, as a [`SystemView`] reports it. Input only: no result of this
/// module contains [`path`](Self::path).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessImage {
    /// Executable file name from the process snapshot.
    pub exe_name: OsString,
    /// Win32 image path exactly as the system reports it, or `None` when it could not
    /// be read.
    pub path: Option<PathBuf>,
    /// Location class of the image, as [`running_programs`](crate::programs::running_programs)
    /// determines it.
    pub location: ImageLocation,
}

/// One entry under an `Uninstall` registry key, as a [`SystemView`] reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UninstallEntry {
    /// The entry's key name (a product name or a GUID).
    pub key_name: OsString,
    /// The `DisplayName` value, if present.
    pub display_name: Option<OsString>,
    /// The `InstallLocation` value, if present.
    pub install_location: Option<OsString>,
    /// The `DisplayIcon` value (a program path, possibly quoted and followed by an
    /// icon index), if present.
    pub display_icon: Option<OsString>,
}

/// The system access this module needs. The functions without `_with` use the crate's
/// own implementation over the real system, which is not exported; callers implement
/// this trait only to supply fakes to the `*_with` functions.
///
/// Implementations must only read.
pub trait SystemView {
    /// Every running process.
    ///
    /// # Errors
    ///
    /// When the process list cannot be read at all.
    fn running_processes(&self) -> Result<Vec<ProcessImage>>;

    /// Every uninstall entry that could be read, from all hives and views searched (see
    /// the module documentation). Unreadable keys are skipped.
    fn uninstall_entries(&self) -> Vec<UninstallEntry>;

    /// The Program Files folders (64-bit and 32-bit), as absolute paths.
    fn program_files_dirs(&self) -> Vec<PathBuf>;

    /// The file name of the regular file at `path`, spelled as stored on disk, or
    /// `None` when there is no such file (or it is a directory, or cannot be looked up).
    /// The directories in `path` may be spelled in any case.
    fn file_name_on_disk(&self, path: &Path) -> Option<OsString>;
}

/// The real system. See the module documentation for what each call reads. Crate-only:
/// [`SystemView::running_processes`] hands out full image paths.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LiveSystem;

/// Where an AweSun install was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DetectionSource {
    /// From the image path of a running AweSun process.
    RunningProcess,
    /// From an uninstall entry in the registry.
    UninstallEntry,
    /// The standard folder under Program Files.
    ProgramFiles,
}

impl DetectionSource {
    /// A short, stable, lowercase name for logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RunningProcess => "running process",
            Self::UninstallEntry => "uninstall entry",
            Self::ProgramFiles => "program files",
        }
    }
}

impl std::fmt::Display for DetectionSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A detected AweSun install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AweSunInstall {
    /// File names to put on the direct-program list, in the spelling described in the
    /// module documentation. Never empty; every entry equals one of
    /// [`AWESUN_PROGRAMS`] ignoring ASCII case. No paths.
    pub programs: Vec<String>,
    /// Where the install was found.
    pub source: DetectionSource,
}

/// A name whose running processes report a different spelling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseCorrection {
    /// The name as given.
    pub name: String,
    /// The one spelling running processes report for it.
    pub running_as: String,
}

/// Whether a program is running, and where.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RunningState {
    /// At least one process with this name is running.
    Running {
        /// The class needing the most protection among the running instances, merged
        /// as [`running_programs`](crate::programs::running_programs) does: a name is
        /// [`ImageLocation::OtherLocal`] only if every instance was positively found on
        /// a local disk outside the Windows directory.
        location: ImageLocation,
        /// Number of running instances (at least 1).
        instances: usize,
    },
    /// No process with this name is running.
    NotRunning,
}

/// The running state of one program name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramLocation {
    /// The name as given.
    pub name: String,
    /// Whether and where it is running.
    pub state: RunningState,
}

// ---------------------------------------------------------------------------------
// Public functions
// ---------------------------------------------------------------------------------

/// Detects an AweSun install on this machine; `None` when there is none. See the
/// module documentation for the method. Read-only.
///
/// # Errors
///
/// When the process list cannot be read. Registry and file lookups that fail only
/// skip the candidate concerned.
pub fn detect_awesun() -> Result<Option<AweSunInstall>> {
    detect_awesun_with(&LiveSystem)
}

/// [`detect_awesun`] against any [`SystemView`].
///
/// # Errors
///
/// When [`SystemView::running_processes`] fails.
pub fn detect_awesun_with<S: SystemView + ?Sized>(system: &S) -> Result<Option<AweSunInstall>> {
    let processes = system.running_processes()?;
    // Image paths of running AweSun binaries: their spelling is what the core sees.
    let awesun_images: Vec<(Vec<u16>, ImageLocation)> = processes
        .iter()
        .filter(|p| is_awesun_program(&running_name(p)))
        .filter_map(|p| p.path.as_deref().map(|path| (wide_path(path), p.location)))
        .collect();
    let running_images: Vec<Vec<u16>> = awesun_images.iter().map(|(p, _)| p.clone()).collect();

    let from_processes = awesun_images
        .iter()
        .filter(|(_, location)| *location == ImageLocation::OtherLocal)
        .flat_map(|(path, _)| directory_candidates(path));
    for candidate in from_processes {
        if let Some(programs) = install_programs(system, &candidate, &running_images) {
            return Ok(Some(AweSunInstall {
                programs,
                source: DetectionSource::RunningProcess,
            }));
        }
    }

    for candidate in uninstall_candidates(&system.uninstall_entries()) {
        if let Some(programs) = install_programs(system, &candidate, &running_images) {
            return Ok(Some(AweSunInstall {
                programs,
                source: DetectionSource::UninstallEntry,
            }));
        }
    }

    for root in system.program_files_dirs() {
        let Some(mut candidate) = normalize_dir(&wide_path(&root)) else {
            continue;
        };
        candidate.push(BACKSLASH);
        candidate.extend(AWESUN_STANDARD_DIR.encode_utf16());
        if let Some(programs) = install_programs(system, &candidate, &running_images) {
            return Ok(Some(AweSunInstall {
                programs,
                source: DetectionSource::ProgramFiles,
            }));
        }
    }
    Ok(None)
}

/// For each given name that running processes report in exactly one other spelling,
/// that spelling. Names already spelled as running, running in several spellings, not
/// running, or whose running spelling is itself on the list are not returned. Each
/// name appears at most once, in the order given. Not limited to any program. Read-only.
///
/// # Errors
///
/// When the process list cannot be read.
pub fn correct_case<S: AsRef<str>>(names: &[S]) -> Result<Vec<CaseCorrection>> {
    correct_case_with(&LiveSystem, names)
}

/// [`correct_case`] against any [`SystemView`].
///
/// # Errors
///
/// When [`SystemView::running_processes`] fails.
pub fn correct_case_with<V, S>(system: &V, names: &[S]) -> Result<Vec<CaseCorrection>>
where
    V: SystemView + ?Sized,
    S: AsRef<str>,
{
    let processes = system.running_processes()?;
    Ok(case_corrections(names, &processes))
}

/// For each given name, in the order given, whether a process with that name (ignoring
/// case) is running and the location class of its instances. Read-only.
///
/// # Errors
///
/// When the process list cannot be read.
pub fn program_locations<S: AsRef<str>>(names: &[S]) -> Result<Vec<ProgramLocation>> {
    program_locations_with(&LiveSystem, names)
}

/// [`program_locations`] against any [`SystemView`].
///
/// # Errors
///
/// When [`SystemView::running_processes`] fails.
pub fn program_locations_with<V, S>(system: &V, names: &[S]) -> Result<Vec<ProgramLocation>>
where
    V: SystemView + ?Sized,
    S: AsRef<str>,
{
    let processes = system.running_processes()?;
    Ok(locations(names, &processes))
}

// ---------------------------------------------------------------------------------
// Pure logic
// ---------------------------------------------------------------------------------

/// The spelling the network core sees for a process: the file name of its reported
/// image path, else the snapshot name.
fn running_name(process: &ProcessImage) -> OsString {
    process
        .path
        .as_deref()
        .and_then(Path::file_name)
        .map_or_else(|| process.exe_name.clone(), OsStr::to_owned)
}

fn wide_os(s: &OsStr) -> Vec<u16> {
    s.encode_wide().collect()
}

fn wide_path(path: &Path) -> Vec<u16> {
    wide_os(path.as_os_str())
}

fn path_from_wide(wide: &[u16]) -> PathBuf {
    PathBuf::from(OsString::from_wide(wide))
}

fn is_awesun_program(name: &OsStr) -> bool {
    let name = wide_os(name);
    AWESUN_PROGRAMS
        .iter()
        .any(|p| eq_ignore_case_wide(&name, &p.encode_utf16().collect::<Vec<_>>()))
}

/// The part after the last `\` (the whole input if there is none).
fn file_name_part(path: &[u16]) -> &[u16] {
    path.iter()
        .rposition(|&c| c == BACKSLASH)
        .and_then(|i| path.get(i + 1..))
        .unwrap_or(path)
}

/// Possible install directories for the image path of an AweSun binary, most likely
/// first: the path without one of the relative paths of [`AWESUN_BINARIES`] (longest
/// first, ignoring case), then the image's own folder. Empty for other programs. Not
/// normalised; the caller checks each candidate.
fn directory_candidates(image: &[u16]) -> Vec<Vec<u16>> {
    let image: Vec<u16> = image
        .iter()
        .map(|&c| if c == SLASH { BACKSLASH } else { c })
        .collect();
    let mut binaries = AWESUN_BINARIES;
    binaries.sort_by_key(|b| Reverse(b.len()));
    let mut out: Vec<Vec<u16>> = Vec::new();
    for binary in binaries {
        let suffix: Vec<u16> = std::iter::once(BACKSLASH)
            .chain(binary.encode_utf16())
            .collect();
        let Some(cut) = image.len().checked_sub(suffix.len()) else {
            continue;
        };
        if cut == 0 {
            continue;
        }
        if let (Some(head), Some(tail)) = (image.get(..cut), image.get(cut..))
            && eq_ignore_case_wide(tail, &suffix)
            && !out.iter().any(|c| c == head)
        {
            out.push(head.to_vec());
        }
    }
    if !out.is_empty()
        && let Some(slash) = image.iter().rposition(|&c| c == BACKSLASH)
        && slash > 0
        && let Some(parent) = image.get(..slash)
        && !out.iter().any(|c| c == parent)
    {
        out.push(parent.to_vec());
    }
    out
}

/// The program path inside a `DisplayIcon` value: `"X:\A\b.exe",0` and `X:\A\b.exe,0`
/// both give `X:\A\b.exe`.
fn icon_image_path(icon: &[u16]) -> Option<Vec<u16>> {
    let text = trim_spaces(icon);
    if let Some(rest) = text.strip_prefix(&[QUOTE]) {
        let end = rest.iter().position(|&c| c == QUOTE)?;
        let inner = rest.get(..end)?;
        return (!inner.is_empty()).then(|| inner.to_vec());
    }
    let mut text = text;
    if let Some(comma) = text.iter().rposition(|&c| c == COMMA)
        && comma > 0
        && is_icon_index(trim_spaces(text.get(comma + 1..).unwrap_or(&[])))
    {
        text = trim_spaces(text.get(..comma).unwrap_or(&[]));
    }
    (!text.is_empty()).then(|| text.to_vec())
}

/// An optionally negative decimal integer.
fn is_icon_index(text: &[u16]) -> bool {
    let digits = text.strip_prefix(&[u16::from(b'-')]).unwrap_or(text);
    !digits.is_empty() && digits.iter().all(|&c| (0x30..=0x39).contains(&c))
}

fn is_space(c: u16) -> bool {
    matches!(c, 0x09..=0x0D | 0x20)
}

fn trim_spaces(text: &[u16]) -> &[u16] {
    let start = text
        .iter()
        .position(|&c| !is_space(c))
        .unwrap_or(text.len());
    let end = text
        .iter()
        .rposition(|&c| !is_space(c))
        .map_or(start, |i| i + 1);
    text.get(start..end).unwrap_or(&[])
}

/// Whether `hay` contains `needle`, ASCII case-insensitively.
fn contains_ascii_ci(hay: &[u16], needle: &str) -> bool {
    let needle: Vec<u16> = needle.encode_utf16().collect();
    let fold = |c: u16| {
        if (0x61..=0x7A).contains(&c) {
            c - 0x20
        } else {
            c
        }
    };
    !needle.is_empty()
        && hay
            .windows(needle.len())
            .any(|w| w.iter().zip(&needle).all(|(&a, &b)| fold(a) == fold(b)))
}

fn contains_exact(hay: &[u16], needle: &str) -> bool {
    let needle: Vec<u16> = needle.encode_utf16().collect();
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle.as_slice())
}

fn is_awesun_entry(entry: &UninstallEntry) -> bool {
    let display = entry
        .display_name
        .as_deref()
        .map(wide_os)
        .unwrap_or_default();
    contains_ascii_ci(&wide_os(&entry.key_name), "AweSun")
        || contains_ascii_ci(&display, "AweSun")
        || contains_exact(&display, AWESUN_DISPLAY_NAME_ZH)
}

/// Candidate directories from the uninstall entries that belong to AweSun, in entry
/// order. Not normalised.
fn uninstall_candidates(entries: &[UninstallEntry]) -> Vec<Vec<u16>> {
    let mut out = Vec::new();
    for entry in entries.iter().filter(|e| is_awesun_entry(e)) {
        if let Some(location) = &entry.install_location {
            out.push(wide_os(location));
        }
        if let Some(icon) = entry.display_icon.as_deref()
            && let Some(image) = icon_image_path(&wide_os(icon))
        {
            let candidates = directory_candidates(&image);
            if candidates.is_empty() {
                let image: Vec<u16> = image
                    .iter()
                    .map(|&c| if c == SLASH { BACKSLASH } else { c })
                    .collect();
                if let Some(slash) = image.iter().rposition(|&c| c == BACKSLASH)
                    && let Some(parent) = image.get(..slash)
                {
                    out.push(parent.to_vec());
                }
            } else {
                out.extend(candidates);
            }
        }
    }
    out
}

/// The longest path Windows handles, in UTF-16 units.
const MAX_PATH_UNITS: usize = 32_767;

/// A plain absolute directory path such as `X:\Apps\AweSun`, tidied: surrounding
/// spaces and quotes removed, `/` turned into `\`, a `\\?\` prefix before a drive
/// letter removed, repeated and trailing separators dropped, and the drive letter in
/// upper case. `None` for anything else: relative, drive-relative, UNC and device
/// paths, a bare drive, `.` or `..` components, names ending in a dot or space, and
/// characters Windows forbids in names (which include the wildcards).
/// Longer than [`MAX_PATH_UNITS`] counts as not local either: there is no 260-character line
/// (with long paths enabled, program paths may be longer), only Windows' own hard limit.
fn normalize_dir(raw: &[u16]) -> Option<Vec<u16>> {
    if raw.len() > MAX_PATH_UNITS {
        return None;
    }
    let mut text = raw;
    loop {
        let before = text.len();
        text = trim_spaces(text);
        if text.len() >= 2 && text.first() == Some(&QUOTE) && text.last() == Some(&QUOTE) {
            text = text.get(1..text.len() - 1)?;
        }
        if text.len() == before {
            break;
        }
    }
    let text: Vec<u16> = text
        .iter()
        .map(|&c| if c == SLASH { BACKSLASH } else { c })
        .collect();
    let mut rest: &[u16] = &text;
    let long_prefix: Vec<u16> = r"\\?\".encode_utf16().collect();
    if let Some(after) = rest.strip_prefix(long_prefix.as_slice()) {
        rest = after;
    }
    let [letter, COLON, BACKSLASH, tail @ ..] = rest else {
        return None;
    };
    let letter = match *letter {
        c @ 0x41..=0x5A => c,
        c @ 0x61..=0x7A => c - 0x20,
        _ => return None,
    };
    let mut out = vec![letter, COLON];
    let mut components = 0usize;
    for component in tail.split(|&c| c == BACKSLASH) {
        if component.is_empty() {
            continue;
        }
        let bad_char = component
            .iter()
            .any(|&c| c < 0x20 || matches!(c, 0x22 | 0x2A | 0x3A | 0x3C | 0x3E | 0x3F | 0x7C));
        let bad_end = matches!(component.last(), Some(&DOT | &SPACE));
        if bad_char || bad_end {
            return None;
        }
        out.push(BACKSLASH);
        out.extend_from_slice(component);
        components += 1;
    }
    (components > 0).then_some(out)
}

/// The names to suggest if `candidate` is an AweSun install, else `None`. See the
/// module documentation for the test and the spelling.
fn install_programs<S: SystemView + ?Sized>(
    system: &S,
    candidate: &[u16],
    running_images: &[Vec<u16>],
) -> Option<Vec<String>> {
    let dir = normalize_dir(candidate)?;
    let full_path = |relative: &str| -> Vec<u16> {
        let mut path = dir.clone();
        path.push(BACKSLASH);
        path.extend(relative.encode_utf16());
        path
    };
    let binaries: Vec<(Vec<u16>, Option<OsString>)> = AWESUN_BINARIES
        .iter()
        .map(|relative| {
            let path = full_path(relative);
            let on_disk = system.file_name_on_disk(&path_from_wide(&path));
            (path, on_disk)
        })
        .collect();
    let main_exists = binaries
        .first()
        .is_some_and(|(_, on_disk)| on_disk.is_some());
    let existing = binaries
        .iter()
        .filter(|(_, on_disk)| on_disk.is_some())
        .count();
    if !main_exists || existing < 2 {
        return None;
    }
    let mut programs: Vec<String> = Vec::new();
    let mut unseen: Vec<&str> = Vec::new();
    for (relative, (path, on_disk)) in AWESUN_BINARIES.iter().zip(binaries) {
        let written = relative.rsplit('\\').next().unwrap_or(relative);
        let running = running_images
            .iter()
            .find(|image| eq_ignore_case_wide(image, &path))
            .map(|image| OsString::from_wide(file_name_part(image)));
        let spelled = [running, on_disk]
            .into_iter()
            .flatten()
            .filter_map(|name| name.into_string().ok())
            .find(|name| name.eq_ignore_ascii_case(written));
        match spelled {
            Some(name) if !programs.contains(&name) => programs.push(name),
            Some(_) => {}
            None => unseen.push(written),
        }
    }
    // A binary that is neither running nor on disk adds its name as written, unless the
    // name is already there in some spelling.
    for written in unseen {
        if !programs.iter().any(|p| p.eq_ignore_ascii_case(written)) {
            programs.push(written.to_owned());
        }
    }
    Some(programs)
}

fn case_corrections<S: AsRef<str>>(names: &[S], processes: &[ProcessImage]) -> Vec<CaseCorrection> {
    let spellings: Vec<(OsString, Vec<u16>)> = processes
        .iter()
        .map(|p| {
            let name = running_name(p);
            let wide = wide_os(&name);
            (name, wide)
        })
        .collect();
    let mut out: Vec<CaseCorrection> = Vec::new();
    for name in names.iter().map(AsRef::as_ref) {
        if name.is_empty() || out.iter().any(|c| c.name == name) {
            continue;
        }
        let wanted: Vec<u16> = name.encode_utf16().collect();
        let mut found: Vec<&OsString> = Vec::new();
        for (spelling, wide) in &spellings {
            if eq_ignore_case_wide(wide, &wanted) && !found.contains(&spelling) {
                found.push(spelling);
            }
        }
        // A name that is not valid Unicode cannot be written on the list; it still
        // counts as a spelling, so it makes the match ambiguous.
        let [only] = found.as_slice() else {
            continue;
        };
        let Some(only) = only.to_str() else {
            continue;
        };
        if only == name || names.iter().any(|n| n.as_ref() == only) {
            continue;
        }
        out.push(CaseCorrection {
            name: name.to_owned(),
            running_as: only.to_owned(),
        });
    }
    out
}

fn locations<S: AsRef<str>>(names: &[S], processes: &[ProcessImage]) -> Vec<ProgramLocation> {
    let running: Vec<(Vec<u16>, ImageLocation)> = processes
        .iter()
        .map(|p| (wide_os(&running_name(p)), p.location))
        .collect();
    names
        .iter()
        .map(AsRef::as_ref)
        .map(|name| {
            let wanted: Vec<u16> = name.encode_utf16().collect();
            let mut state = RunningState::NotRunning;
            if !wanted.is_empty() {
                for (_, location) in running
                    .iter()
                    .filter(|(n, _)| eq_ignore_case_wide(n, &wanted))
                {
                    state = match state {
                        RunningState::Running {
                            location: merged,
                            instances,
                        } => RunningState::Running {
                            location: if location.protection_rank() > merged.protection_rank() {
                                *location
                            } else {
                                merged
                            },
                            instances: instances + 1,
                        },
                        RunningState::NotRunning => RunningState::Running {
                            location: *location,
                            instances: 1,
                        },
                    };
                }
            }
            ProgramLocation {
                name: name.to_owned(),
                state,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------------
// The real system
// ---------------------------------------------------------------------------------

impl SystemView for LiveSystem {
    fn running_processes(&self) -> Result<Vec<ProcessImage>> {
        Ok(running_instances()?
            .into_iter()
            .map(|instance| ProcessImage {
                exe_name: instance.exe_name,
                path: instance.win32_path.as_deref().map(path_from_wide),
                location: instance.location,
            })
            .collect())
    }

    fn uninstall_entries(&self) -> Vec<UninstallEntry> {
        read_uninstall_entries()
    }

    fn program_files_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        if let Some(key) = RegKey::open(
            HKEY_LOCAL_MACHINE,
            &nul_terminated(CURRENT_VERSION_KEY.encode_utf16()),
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
        ) {
            for value in ["ProgramFilesDir", "ProgramFilesDir (x86)"] {
                if let Some(dir) = key.string_value(value) {
                    dirs.push(PathBuf::from(dir));
                }
            }
        }
        if dirs.is_empty() {
            for variable in ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"] {
                if let Some(dir) = std::env::var_os(variable) {
                    dirs.push(PathBuf::from(dir));
                }
            }
        }
        dirs
    }

    fn file_name_on_disk(&self, path: &Path) -> Option<OsString> {
        find_file_name(path)
    }
}

fn nul_terminated(units: impl Iterator<Item = u16>) -> Vec<u16> {
    units.chain(std::iter::once(0)).collect()
}

/// The on-disk name of the regular file at `path`, via `FindFirstFileExW` (a directory
/// lookup; the file is not opened).
fn find_file_name(path: &Path) -> Option<OsString> {
    let units = wide_path(path);
    // NUL would cut the path short; `*` `?` `<` `>` `"` are wildcards to this API.
    if units.is_empty()
        || units
            .iter()
            .any(|&c| matches!(c, 0 | 0x22 | 0x2A | 0x3C | 0x3E | 0x3F))
    {
        return None;
    }
    let units = nul_terminated(units.into_iter());
    // SAFETY: WIN32_FIND_DATAW is plain data; all-zero is a valid value.
    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    // SAFETY: `units` is a NUL-terminated UTF-16 path without wildcards that outlives
    // the call; FindExInfoBasic with FindExSearchNameMatch writes one WIN32_FIND_DATAW
    // into `data`, which is writable and correctly sized; the search filter must be
    // NULL for this search operation; no additional flags. Only directory metadata is
    // read.
    let handle = unsafe {
        FindFirstFileExW(
            units.as_ptr(),
            FindExInfoBasic,
            (&mut data as *mut WIN32_FIND_DATAW).cast(),
            FindExSearchNameMatch,
            std::ptr::null(),
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return None;
    }
    // SAFETY: `handle` is a live search handle returned by FindFirstFileExW above and is
    // closed exactly once, here.
    unsafe { FindClose(handle) };
    if data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return None;
    }
    let name = OsString::from_wide(until_nul(&data.cFileName));
    (!name.is_empty()).then_some(name)
}

/// An open registry key, closed on drop.
struct RegKey(HKEY);

impl RegKey {
    /// Opens `path` (NUL-terminated UTF-16; empty for `parent` itself) under `parent`
    /// with `access`, which must only contain read rights and view flags.
    fn open(parent: HKEY, path: &[u16], access: u32) -> Option<Self> {
        if path.last() != Some(&0) {
            return None;
        }
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: `parent` is a predefined root or a key owned by a live RegKey; `path`
        // is NUL-terminated and outlives the call; options must be 0; `key` is a
        // writable HKEY that receives a handle on success.
        let rc = unsafe { RegOpenKeyExW(parent, path.as_ptr(), 0, access, &mut key) };
        (rc == ERROR_SUCCESS && !key.is_null()).then_some(Self(key))
    }

    /// The names of the subkeys (UTF-16, without NUL), skipping any that cannot be read.
    fn subkey_names(&self) -> Vec<Vec<u16>> {
        let mut names = Vec::new();
        for index in 0..MAX_SUBKEYS {
            let mut buf = [0u16; KEY_NAME_UNITS];
            let mut len = KEY_NAME_UNITS as u32;
            // SAFETY: `self.0` is an open key; `buf` is writable for `len` UTF-16 units
            // and `len` is a valid in/out pointer; the reserved pointer, the class
            // buffer, its length and the last-write time are optional and NULL.
            let rc = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    buf.as_mut_ptr(),
                    &mut len,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            match rc {
                ERROR_SUCCESS => {
                    let n = (len as usize).min(KEY_NAME_UNITS);
                    names.push(buf.get(..n).unwrap_or(&[]).to_vec());
                }
                // A name longer than a key name can be; skip it.
                ERROR_MORE_DATA => continue,
                // ERROR_NO_MORE_ITEMS at the end, or the key became unreadable.
                _ => break,
            }
        }
        names
    }

    /// A string value (`REG_SZ`, or `REG_EXPAND_SZ` with its environment variables
    /// expanded), or `None` if it is missing, of another type, or too long.
    fn string_value(&self, name: &str) -> Option<OsString> {
        let name = nul_terminated(name.encode_utf16());
        let mut size: u32 = 0;
        // SAFETY: `self.0` is an open key; the subkey is NULL (this key); `name` is
        // NUL-terminated and outlives the call; with a NULL data pointer the call only
        // stores the required size in `size`. The type out-pointer is optional (NULL).
        let rc = unsafe {
            RegGetValueW(
                self.0,
                std::ptr::null(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if rc != ERROR_SUCCESS {
            return None;
        }
        // The value may change between calls; retry a few times with the new size.
        for _ in 0..3 {
            if size == 0 || size > MAX_VALUE_BYTES {
                return None;
            }
            let mut buf = vec![0u16; (size as usize).div_ceil(2)];
            let mut len = (buf.len() * 2) as u32;
            // SAFETY: as above, with `buf` writable for `len` bytes.
            let rc = unsafe {
                RegGetValueW(
                    self.0,
                    std::ptr::null(),
                    name.as_ptr(),
                    RRF_RT_REG_SZ,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut len,
                )
            };
            if rc == ERROR_SUCCESS {
                buf.truncate((len as usize / 2).min(buf.len()));
                return Some(OsString::from_wide(until_nul(&buf)));
            }
            if rc != ERROR_MORE_DATA {
                return None;
            }
            size = len;
        }
        None
    }
}

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: `self.0` was opened by RegOpenKeyExW and is closed exactly once, here.
        unsafe { RegCloseKey(self.0) };
    }
}

/// Uninstall entries from every hive and view listed in the module documentation.
fn read_uninstall_entries() -> Vec<UninstallEntry> {
    let uninstall: Vec<u16> = UNINSTALL_KEY.encode_utf16().collect();
    let mut roots: Vec<(HKEY, Vec<u16>, u32)> = vec![
        (
            HKEY_LOCAL_MACHINE,
            nul_terminated(uninstall.iter().copied()),
            KEY_WOW64_64KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            nul_terminated(uninstall.iter().copied()),
            KEY_WOW64_32KEY,
        ),
        (
            HKEY_CURRENT_USER,
            nul_terminated(uninstall.iter().copied()),
            0,
        ),
    ];
    if let Some(users) = RegKey::open(HKEY_USERS, &[0], KEY_ENUMERATE_SUB_KEYS) {
        let classes: Vec<u16> = "_Classes".encode_utf16().collect();
        for user in users.subkey_names() {
            if user.ends_with(&classes) {
                continue;
            }
            let path = user
                .iter()
                .copied()
                .chain(std::iter::once(BACKSLASH))
                .chain(uninstall.iter().copied());
            roots.push((HKEY_USERS, nul_terminated(path), 0));
        }
    }
    let mut entries = Vec::new();
    for (root, path, view) in roots {
        let Some(key) = RegKey::open(root, &path, KEY_ENUMERATE_SUB_KEYS | view) else {
            continue;
        };
        for name in key.subkey_names() {
            if entries.len() >= MAX_UNINSTALL_ENTRIES {
                return entries;
            }
            let Some(entry) = RegKey::open(
                key.0,
                &nul_terminated(name.iter().copied()),
                KEY_QUERY_VALUE | view,
            ) else {
                continue;
            };
            entries.push(UninstallEntry {
                key_name: OsString::from_wide(&name),
                display_name: entry.string_value("DisplayName"),
                install_location: entry.string_value("InstallLocation"),
                display_icon: entry.string_value("DisplayIcon"),
            });
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{Error, ErrorKind};
    use ImageLocation::{Network, OtherLocal, Unknown, WindowsDirectory};

    /// The configuration crate's list of AweSun components that must never go direct
    /// (`AWESUN_NEVER_DIRECT`), kept here so that detection is checked against it.
    const NEVER_DIRECT_PARTS: [&str; 3] = ["awesun-mcp-server.exe", "ssh.exe", "rdp.exe"];

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn s(units: &[u16]) -> String {
        String::from_utf16(units).unwrap()
    }

    fn process(path: &str, location: ImageLocation) -> ProcessImage {
        ProcessImage {
            exe_name: OsString::from(path.rsplit('\\').next().unwrap()),
            path: Some(PathBuf::from(path)),
            location,
        }
    }

    fn unreadable(name: &str, location: ImageLocation) -> ProcessImage {
        ProcessImage {
            exe_name: OsString::from(name),
            path: None,
            location,
        }
    }

    #[derive(Default)]
    struct Fake {
        processes: Vec<ProcessImage>,
        entries: Vec<UninstallEntry>,
        roots: Vec<PathBuf>,
        /// Existing files, with their names spelled as on disk.
        files: Vec<String>,
        fail: bool,
    }

    impl Fake {
        fn with_files(dir: &str, relative: &[&str]) -> Self {
            let mut fake = Self::default();
            fake.add_files(dir, relative);
            fake
        }

        fn add_files(&mut self, dir: &str, relative: &[&str]) {
            self.files
                .extend(relative.iter().map(|r| format!(r"{dir}\{r}")));
        }
    }

    impl SystemView for Fake {
        fn running_processes(&self) -> Result<Vec<ProcessImage>> {
            if self.fail {
                return Err(Error::new(ErrorKind::AccessDenied, "fake process list"));
            }
            Ok(self.processes.clone())
        }

        fn uninstall_entries(&self) -> Vec<UninstallEntry> {
            self.entries.clone()
        }

        fn program_files_dirs(&self) -> Vec<PathBuf> {
            self.roots.clone()
        }

        fn file_name_on_disk(&self, path: &Path) -> Option<OsString> {
            let wanted = wide_path(path);
            self.files
                .iter()
                .find(|f| eq_ignore_case_wide(&w(f), &wanted))
                .map(|f| OsString::from(f.rsplit('\\').next().unwrap()))
        }
    }

    const FULL: [&str; 7] = [
        "AweSun.exe",
        r"agent\AweSun.exe",
        r"flutter\AweSun.exe",
        r"awesun_guard\64\awesun_guard.exe",
        "awesun-mcp-server.exe",
        "ssh.exe",
        r"itmprc\rdp.exe",
    ];

    fn detect(fake: &Fake) -> Option<AweSunInstall> {
        let found = detect_awesun_with(fake).unwrap();
        if let Some(found) = &found {
            check_suggestions(&found.programs);
        }
        found
    }

    /// Every suggestion is a plain AweSun program name and never an excluded part.
    fn check_suggestions(programs: &[String]) {
        assert!(!programs.is_empty());
        for name in programs {
            assert!(
                AWESUN_PROGRAMS.iter().any(|p| p.eq_ignore_ascii_case(name)),
                "{name}"
            );
            assert!(
                !NEVER_DIRECT_PARTS
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(name)),
                "{name}"
            );
            assert!(!name.contains(['\\', '/', ':']), "{name}");
        }
        for (i, a) in programs.iter().enumerate() {
            assert!(programs.iter().skip(i + 1).all(|b| b != a), "{programs:?}");
        }
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn constants_agree_with_each_other_and_the_exclusions() {
        for binary in AWESUN_BINARIES {
            let name = binary.rsplit('\\').next().unwrap();
            assert!(AWESUN_PROGRAMS.contains(&name), "{binary}");
        }
        for program in AWESUN_PROGRAMS {
            assert!(
                AWESUN_BINARIES.iter().any(|b| b.ends_with(program)),
                "{program}"
            );
            assert!(
                !NEVER_DIRECT_PARTS
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(program))
            );
        }
        assert_eq!(AWESUN_BINARIES[0], "AweSun.exe");
    }

    #[test]
    fn standard_install_under_program_files() {
        let mut fake = Fake::with_files(r"X:\Program Files\Oray\AweSun", &FULL);
        fake.roots = vec![
            PathBuf::from(r"X:\Program Files (x86)"),
            PathBuf::from(r"X:\Program Files"),
        ];
        let found = detect(&fake).unwrap();
        assert_eq!(found.source, DetectionSource::ProgramFiles);
        assert_eq!(found.programs, names(&["AweSun.exe", "awesun_guard.exe"]));
        // Trailing separators and lower-case drive letters in the roots do not matter.
        fake.roots = vec![PathBuf::from(r"x:\program files\")];
        assert_eq!(detect(&fake).unwrap().source, DetectionSource::ProgramFiles);
    }

    #[test]
    fn nothing_installed() {
        assert_eq!(detect(&Fake::default()), None);
        let fake = Fake {
            roots: vec![PathBuf::from(r"X:\Program Files")],
            processes: vec![process(r"X:\Tools\other.exe", OtherLocal)],
            ..Fake::default()
        };
        assert_eq!(detect(&fake), None);
    }

    #[test]
    fn a_stray_copy_or_a_subfolder_is_not_an_install() {
        let roots = vec![PathBuf::from(r"X:\PF")];
        // AweSun.exe alone.
        let mut fake = Fake::with_files(r"X:\PF\Oray\AweSun", &["AweSun.exe", "ssh.exe"]);
        fake.roots = roots.clone();
        assert_eq!(detect(&fake), None);
        // Other binaries but no AweSun.exe at the top.
        let mut fake = Fake::with_files(
            r"X:\PF\Oray\AweSun",
            &[
                r"agent\AweSun.exe",
                r"flutter\AweSun.exe",
                r"awesun_guard\64\awesun_guard.exe",
            ],
        );
        fake.roots = roots.clone();
        assert_eq!(detect(&fake), None);
        // A running agent whose folder holds only its own AweSun.exe.
        let mut fake = Fake::with_files(r"X:\Copy\agent", &["AweSun.exe"]);
        fake.processes = vec![process(r"X:\Copy\agent\AweSun.exe", OtherLocal)];
        assert_eq!(detect(&fake), None);
        // Two binaries, the top one included: an install.
        let mut fake =
            Fake::with_files(r"X:\PF\Oray\AweSun", &["AweSun.exe", r"flutter\AweSun.exe"]);
        fake.roots = roots;
        assert!(detect(&fake).is_some());
    }

    #[test]
    fn install_in_any_folder_found_from_a_running_process() {
        for running in [
            r"X:\Remote Tools\AS\AweSun.exe",
            r"X:\Remote Tools\AS\agent\AweSun.exe",
            r"X:\Remote Tools\AS\flutter\AweSun.exe",
            r"X:\Remote Tools\AS\awesun_guard\64\awesun_guard.exe",
            r"x:\remote tools\as\AGENT\awesun.exe",
        ] {
            let mut fake = Fake::with_files(r"X:\Remote Tools\AS", &FULL);
            fake.processes = vec![
                process(r"X:\Tools\other.exe", OtherLocal),
                process(running, OtherLocal),
            ];
            let found = detect(&fake).unwrap_or_else(|| panic!("{running}"));
            assert_eq!(found.source, DetectionSource::RunningProcess, "{running}");
        }
    }

    #[test]
    fn install_folder_itself_called_agent() {
        let mut fake = Fake::with_files(r"X:\agent", &["AweSun.exe", r"flutter\AweSun.exe"]);
        fake.processes = vec![process(r"X:\agent\AweSun.exe", OtherLocal)];
        let found = detect(&fake).unwrap();
        assert_eq!(found.source, DetectionSource::RunningProcess);
        assert_eq!(found.programs, names(&["AweSun.exe", "awesun_guard.exe"]));
    }

    #[test]
    fn running_images_elsewhere_are_not_candidates() {
        for location in [Network, WindowsDirectory, Unknown] {
            let mut fake = Fake::with_files(r"X:\AS", &FULL);
            fake.processes = vec![process(r"X:\AS\AweSun.exe", location)];
            assert_eq!(detect(&fake), None, "{location}");
        }
        let mut fake = Fake::with_files(r"X:\AS", &FULL);
        fake.processes = vec![unreadable("AweSun.exe", OtherLocal)];
        assert_eq!(detect(&fake), None);
        // A UNC image path is never a candidate, whatever its class says.
        let mut fake = Fake::with_files(r"\\server\share\AS", &FULL);
        fake.processes = vec![process(r"\\server\share\AS\AweSun.exe", OtherLocal)];
        assert_eq!(detect(&fake), None);
    }

    #[test]
    fn running_spelling_wins_then_disk_then_written() {
        let mut fake = Fake::with_files(r"X:\AS", &["AweSun.exe", r"agent\awesun.exe"]);
        fake.processes = vec![
            process(r"X:\AS\AWESUN.EXE", OtherLocal),
            // The same name running from another folder does not decide the spelling.
            process(r"X:\Other\aweSUN.exe", OtherLocal),
        ];
        let found = detect(&fake).unwrap();
        // Top binary as running, agent as on disk, flutter (missing) adds nothing as its
        // name is already there, guard (missing) as written.
        assert_eq!(
            found.programs,
            names(&["AWESUN.EXE", "awesun.exe", "awesun_guard.exe"])
        );

        // Not running: the disk's spelling.
        let mut fake = Fake::with_files(
            r"X:\AS",
            &["awesun.exe", r"awesun_guard\64\AweSun_Guard.exe"],
        );
        fake.roots = Vec::new();
        fake.entries = vec![UninstallEntry {
            key_name: "AweSun".into(),
            install_location: Some(r"X:\AS".into()),
            ..UninstallEntry::default()
        }];
        let found = detect(&fake).unwrap();
        assert_eq!(found.source, DetectionSource::UninstallEntry);
        assert_eq!(found.programs, names(&["awesun.exe", "AweSun_Guard.exe"]));

        // A running guard reported in another case.
        let mut fake = Fake::with_files(r"X:\AS", &FULL);
        fake.processes = vec![process(
            r"X:\AS\awesun_guard\64\AWESUN_GUARD.EXE",
            OtherLocal,
        )];
        let found = detect(&fake).unwrap();
        assert_eq!(found.programs, names(&["AweSun.exe", "AWESUN_GUARD.EXE"]));
    }

    #[test]
    fn excluded_parts_are_never_suggested() {
        let mut fake = Fake::with_files(r"X:\AS", &FULL);
        fake.processes = vec![
            process(r"X:\AS\ssh.exe", OtherLocal),
            process(r"X:\AS\itmprc\rdp.exe", OtherLocal),
            process(r"X:\AS\awesun-mcp-server.exe", OtherLocal),
            process(r"X:\AS\AweSun.exe", OtherLocal),
        ];
        let found = detect(&fake).unwrap();
        assert_eq!(found.programs, names(&["AweSun.exe", "awesun_guard.exe"]));
        // Running only the excluded parts finds nothing by itself.
        fake.processes.pop();
        assert_eq!(detect(&fake), None);
    }

    #[test]
    fn uninstall_entries_are_matched_by_name() {
        let entry = |key: &str, display: Option<&str>, location: &str| UninstallEntry {
            key_name: key.into(),
            display_name: display.map(OsString::from),
            install_location: Some(location.into()),
            display_icon: None,
        };
        let matching = [
            entry("AweSun", None, r"X:\AS"),
            entry("awesun_x64", Some("Other"), r"X:\AS"),
            entry(
                "{00000000-0000-0000-0000-000000000000}",
                Some("AWESUN 15"),
                r"X:\AS",
            ),
            entry(
                "{00000000-0000-0000-0000-000000000001}",
                Some("\u{5411}\u{65e5}\u{8475}\u{8fdc}\u{7a0b}\u{63a7}\u{5236}"),
                r"X:\AS",
            ),
        ];
        for e in matching {
            let mut fake = Fake::with_files(r"X:\AS", &FULL);
            fake.entries = vec![entry("Unrelated", Some("Other"), r"X:\Nope"), e.clone()];
            let found = detect(&fake).unwrap_or_else(|| panic!("{e:?}"));
            assert_eq!(found.source, DetectionSource::UninstallEntry);
        }
        // Entries of other products are not looked at, even if the folder is an install.
        let mut fake = Fake::with_files(r"X:\AS", &FULL);
        fake.entries = vec![entry("Remote Helper", Some("Remote Helper"), r"X:\AS")];
        assert_eq!(detect(&fake), None);
    }

    #[test]
    fn uninstall_location_and_icon_forms() {
        let locations = [
            r#""X:\AS\""#,
            r"  X:\AS\\ ",
            "X:/AS/",
            r"x:\AS",
            r"\\?\X:\AS",
        ];
        for location in locations {
            let mut fake = Fake::with_files(r"X:\AS", &FULL);
            fake.entries = vec![UninstallEntry {
                key_name: "AweSun".into(),
                install_location: Some(location.into()),
                ..UninstallEntry::default()
            }];
            assert!(detect(&fake).is_some(), "{location}");
        }
        let icons = [
            r#""X:\AS\AweSun.exe",0"#,
            r"X:\AS\AweSun.exe,0",
            r"X:\AS\AweSun.exe, -101",
            r"X:\AS\AweSun.exe",
            r"X:\AS\agent\AweSun.exe,0",
            r#""X:\AS\awesun_guard\64\awesun_guard.exe""#,
            // A program that is not one of the binaries: its folder.
            r"X:\AS\uninst.exe,0",
        ];
        for icon in icons {
            let mut fake = Fake::with_files(r"X:\AS", &FULL);
            fake.entries = vec![UninstallEntry {
                key_name: "AweSun".into(),
                install_location: Some(String::new().into()),
                display_icon: Some(icon.into()),
                ..UninstallEntry::default()
            }];
            assert!(detect(&fake).is_some(), "{icon}");
        }
        for bad in [r"\\server\share\AS", r"AS", r"X:AS", r"X:\", r"X:\AS\..\AS"] {
            let mut fake = Fake::with_files(r"X:\AS", &FULL);
            fake.add_files(r"\\server\share\AS", &FULL);
            fake.entries = vec![UninstallEntry {
                key_name: "AweSun".into(),
                install_location: Some(bad.into()),
                ..UninstallEntry::default()
            }];
            assert_eq!(detect(&fake), None, "{bad}");
        }
    }

    #[test]
    fn sources_are_tried_in_order() {
        let mut fake = Fake::with_files(r"X:\Run", &FULL);
        fake.add_files(r"X:\Reg", &FULL);
        fake.add_files(r"X:\PF\Oray\AweSun", &FULL);
        fake.processes = vec![process(r"X:\Run\AweSun.exe", OtherLocal)];
        fake.entries = vec![UninstallEntry {
            key_name: "AweSun".into(),
            install_location: Some(r"X:\Reg".into()),
            ..UninstallEntry::default()
        }];
        fake.roots = vec![PathBuf::from(r"X:\PF")];
        assert_eq!(
            detect(&fake).unwrap().source,
            DetectionSource::RunningProcess
        );
        fake.processes.clear();
        assert_eq!(
            detect(&fake).unwrap().source,
            DetectionSource::UninstallEntry
        );
        fake.entries.clear();
        assert_eq!(detect(&fake).unwrap().source, DetectionSource::ProgramFiles);
        // A running AweSun whose folder is not an install falls through to the others.
        fake.processes = vec![process(r"X:\Elsewhere\AweSun.exe", OtherLocal)];
        assert_eq!(detect(&fake).unwrap().source, DetectionSource::ProgramFiles);
    }

    #[test]
    fn process_list_failure_is_reported() {
        let mut fake = Fake::with_files(r"X:\PF\Oray\AweSun", &FULL);
        fake.roots = vec![PathBuf::from(r"X:\PF")];
        fake.fail = true;
        let e = detect_awesun_with(&fake).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AccessDenied);
        assert_eq!(
            correct_case_with(&fake, &["a.exe"]).unwrap_err().kind(),
            ErrorKind::AccessDenied
        );
        assert_eq!(
            program_locations_with(&fake, &["a.exe"])
                .unwrap_err()
                .kind(),
            ErrorKind::AccessDenied
        );
    }

    #[test]
    fn directory_candidates_table() {
        let table: &[(&str, &[&str])] = &[
            (r"X:\AS\AweSun.exe", &[r"X:\AS"]),
            (r"X:\AS\agent\AweSun.exe", &[r"X:\AS", r"X:\AS\agent"]),
            (r"X:\AS\FLUTTER\awesun.EXE", &[r"X:\AS", r"X:\AS\FLUTTER"]),
            (
                r"X:\AS\awesun_guard\64\awesun_guard.exe",
                &[r"X:\AS", r"X:\AS\awesun_guard\64"],
            ),
            (r"X:/AS/agent/AweSun.exe", &[r"X:\AS", r"X:\AS\agent"]),
            // An install called agent: the drive alone first (rejected later), then
            // the folder.
            (r"X:\agent\AweSun.exe", &[r"X:", r"X:\agent"]),
            (r"X:\AS\other.exe", &[]),
            (r"X:\AS\xAweSun.exe", &[]),
            ("AweSun.exe", &[]),
            (r"\AweSun.exe", &[]),
            ("", &[]),
        ];
        for (image, want) in table {
            let got: Vec<String> = directory_candidates(&w(image))
                .iter()
                .map(|c| s(c))
                .collect();
            assert_eq!(got, *want, "{image}");
        }
    }

    #[test]
    fn icon_paths() {
        let table: &[(&str, Option<&str>)] = &[
            (r#""X:\A b\x.exe",0"#, Some(r"X:\A b\x.exe")),
            (r#"  "X:\A\x.exe"  "#, Some(r"X:\A\x.exe")),
            (r"X:\A\x.exe,0", Some(r"X:\A\x.exe")),
            (r"X:\A\x.exe , -3 ", Some(r"X:\A\x.exe")),
            (r"X:\A,b\x.exe", Some(r"X:\A,b\x.exe")),
            (r"X:\A\x.exe,", Some(r"X:\A\x.exe,")),
            (r"X:\A\x.exe,1a", Some(r"X:\A\x.exe,1a")),
            (r#""X:\A\x.exe"#, None),
            (r#""""#, None),
            ("", None),
            ("   ", None),
            (",0", Some(",0")),
        ];
        for (icon, want) in table {
            let got = icon_image_path(&w(icon)).map(|p| s(&p));
            assert_eq!(got.as_deref(), *want, "{icon}");
        }
    }

    #[test]
    fn directory_normalisation() {
        let table: &[(&str, Option<&str>)] = &[
            (r"X:\AS", Some(r"X:\AS")),
            (r"x:\AS\", Some(r"X:\AS")),
            (r"X:\\AS\\\sub\", Some(r"X:\AS\sub")),
            ("X:/AS/sub", Some(r"X:\AS\sub")),
            (r#" "X:\Program Files\AS" "#, Some(r"X:\Program Files\AS")),
            (r#"" "X:\AS" ""#, Some(r"X:\AS")),
            (r#"" X:\AS"#, None),
            (r"\\?\X:\AS", Some(r"X:\AS")),
            (r"X:\", None),
            ("X:", None),
            (r"X:AS", None),
            (r"AS\sub", None),
            (r"\AS", None),
            (r"\\server\share\AS", None),
            (r"\\?\UNC\server\share\AS", None),
            (r"\\.\X:\AS", None),
            (r"\Device\HarddiskVolume1\AS", None),
            (r"1:\AS", None),
            (r"X:\AS\..\Other", None),
            (r"X:\AS\.\sub", None),
            (r"X:\AS.", None),
            (r"X:\AS \sub", None),
            (r"X:\A*", None),
            (r"X:\A?", None),
            (r"X:\A<B", None),
            (r"X:\A>B", None),
            (r"X:\A|B", None),
            (r"X:\A:B", None),
            ("X:\\A\u{1}B", None),
            ("", None),
        ];
        for (raw, want) in table {
            let got = normalize_dir(&w(raw)).map(|p| s(&p));
            assert_eq!(got.as_deref(), *want, "{raw:?}");
        }
    }

    #[test]
    fn case_correction_table() {
        let procs = vec![
            process(r"X:\A\AweSun.exe", OtherLocal),
            process(r"X:\B\AweSun.exe", OtherLocal),
            process(r"X:\A\Tool.exe", OtherLocal),
            process(r"X:\B\TOOL.exe", OtherLocal),
            process(r"X:\A\Same.exe", OtherLocal),
            unreadable("Hidden.EXE", Unknown),
            unreadable("System", WindowsDirectory),
            process(r"X:\A\ÄBC.exe", OtherLocal),
        ];
        let given = [
            "awesun.exe",  // one spelling running: corrected
            "tool.exe",    // two spellings running: left alone
            "Same.exe",    // already right
            "hidden.exe",  // path unreadable: the snapshot name decides
            "missing.exe", // not running
            "äbc.EXE",     // non-ASCII letters, compared with the system's table
            "",            // empty
            "awesun.exe",  // duplicate: reported once
        ];
        let got = case_corrections(&given, &procs);
        let want = vec![
            CaseCorrection {
                name: "awesun.exe".into(),
                running_as: "AweSun.exe".into(),
            },
            CaseCorrection {
                name: "hidden.exe".into(),
                running_as: "Hidden.EXE".into(),
            },
            CaseCorrection {
                name: "äbc.EXE".into(),
                running_as: "ÄBC.exe".into(),
            },
        ];
        assert_eq!(got, want);
        assert!(case_corrections(&[] as &[&str], &procs).is_empty());
        assert!(case_corrections(&given, &[]).is_empty());
    }

    #[test]
    fn case_correction_prefers_the_reported_path() {
        // The snapshot name and the image path disagree: the path is what the core sees.
        let procs = vec![ProcessImage {
            exe_name: "awesun.exe".into(),
            path: Some(PathBuf::from(r"X:\A\AWESUN.exe")),
            location: OtherLocal,
        }];
        let got = case_corrections(&["awesun.exe"], &procs);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].running_as, "AWESUN.exe");
    }

    #[test]
    fn case_correction_keeps_both_when_both_are_listed() {
        let procs = vec![process(r"X:\A\AweSun.exe", OtherLocal)];
        // The running spelling is already on the list; the other entry may be meant for
        // an instance started differently, so it is not rewritten into a duplicate.
        assert!(case_corrections(&["awesun.exe", "AweSun.exe"], &procs).is_empty());
        let owned: Vec<String> = vec!["AWESUN.EXE".into()];
        assert_eq!(
            case_corrections(&owned, &procs),
            vec![CaseCorrection {
                name: "AWESUN.EXE".into(),
                running_as: "AweSun.exe".into()
            }]
        );
    }

    #[test]
    fn locations_merge_and_keep_order() {
        let procs = vec![
            process(r"X:\A\app.exe", OtherLocal),
            process(r"X:\B\APP.exe", OtherLocal),
            process(r"X:\Windows\System32\svchost.exe", WindowsDirectory),
            process(r"\\server\share\remote.exe", Network),
            process(r"X:\A\mixed.exe", OtherLocal),
            unreadable("mixed.exe", Unknown),
            process(r"X:\A\worst.exe", OtherLocal),
            process(r"\\server\share\worst.exe", Network),
            process(r"X:\Windows\worst.exe", WindowsDirectory),
            unreadable("guarded.exe", Unknown),
        ];
        let given = [
            "missing.exe",
            "App.EXE",
            "svchost.exe",
            "remote.exe",
            "mixed.exe",
            "worst.exe",
            "guarded.exe",
            "",
            r"X:\A\app.exe",
        ];
        let got = locations(&given, &procs);
        let running = |location, instances| RunningState::Running {
            location,
            instances,
        };
        let want = [
            RunningState::NotRunning,
            running(OtherLocal, 2),
            running(WindowsDirectory, 1),
            running(Network, 1),
            running(Unknown, 2),
            running(WindowsDirectory, 3),
            running(Unknown, 1),
            RunningState::NotRunning,
            RunningState::NotRunning,
        ];
        assert_eq!(got.len(), given.len());
        for ((g, name), state) in got.iter().zip(given).zip(want) {
            assert_eq!(g.name, name);
            assert_eq!(g.state, state, "{name}");
        }
    }

    #[test]
    fn source_names() {
        assert_eq!(
            DetectionSource::RunningProcess.to_string(),
            "running process"
        );
        assert_eq!(DetectionSource::UninstallEntry.as_str(), "uninstall entry");
        assert_eq!(DetectionSource::ProgramFiles.as_str(), "program files");
    }

    // Read-only checks of the live helpers.

    #[test]
    fn live_file_lookup_reports_the_disk_spelling() {
        let exe = std::env::current_exe().unwrap();
        let dir = exe.parent().unwrap();
        let real = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .find(|n| crate::process::eq_ignore_case(n, exe.file_name().unwrap()))
            .unwrap();
        let shouted = dir.join(real.to_string_lossy().to_uppercase());
        assert_eq!(LiveSystem.file_name_on_disk(&shouted), Some(real.clone()));
        assert_eq!(LiveSystem.file_name_on_disk(&exe), Some(real));
        // A directory, a missing file and wildcards give nothing.
        assert_eq!(LiveSystem.file_name_on_disk(dir), None);
        assert_eq!(
            LiveSystem.file_name_on_disk(&dir.join("no-such-file.exe")),
            None
        );
        assert_eq!(LiveSystem.file_name_on_disk(&dir.join("*")), None);
        assert_eq!(LiveSystem.file_name_on_disk(Path::new("")), None);
    }

    #[test]
    fn live_registry_reads() {
        let dirs = LiveSystem.program_files_dirs();
        assert!(!dirs.is_empty());
        for dir in &dirs {
            assert!(normalize_dir(&wide_path(dir)).is_some());
        }
        // REG_EXPAND_SZ values come back expanded.
        let key = RegKey::open(
            HKEY_LOCAL_MACHINE,
            &nul_terminated(CURRENT_VERSION_KEY.encode_utf16()),
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
        )
        .unwrap();
        if let Some(value) = key.string_value("ProgramFilesPath") {
            assert!(!value.to_string_lossy().contains('%'));
        }
        assert_eq!(key.string_value("no such value"), None);
        // Enumeration works and stays read-only.
        let entries = LiveSystem.uninstall_entries();
        assert!(entries.iter().all(|e| !e.key_name.is_empty()));
    }
}

#[cfg(test)]
mod fixture_tests;
