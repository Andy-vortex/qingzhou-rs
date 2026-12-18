//! `qz_pick_program`: the system's open-file dialog for choosing a program to add to the
//! routing lists (the previous version had the same). Only the file name and where the file
//! lives leave the shell, never the full path.

use serde::Serialize;

/// Where a chosen program lives, as the service tells such places apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramPlace {
    /// A local disk, outside the Windows directory.
    Local,
    /// Inside the Windows directory.
    Windows,
    /// A network path, or a drive letter mapped to a network share.
    Network,
}

/// Payload of `qz_pick_program`: `{ "name": string, "place": "local" | "windows" | "network" }`,
/// or `null` when the user cancelled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PickedProgram {
    /// File name with its extension, as spelled on disk.
    pub name: String,
    pub place: ProgramPlace,
}

/// The last component of a path (after `\` or `/`); `None` when there is none.
pub fn file_name(path: &str) -> Option<&str> {
    path.rsplit(['\\', '/']).next().filter(|n| !n.is_empty())
}

/// `path` without a `\\?\` prefix; `\\?\UNC\server\share` becomes `\\server\share`.
fn plain(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        path.to_owned()
    }
}

/// Where `path` lives. `windows_dir` is the Windows directory (`C:\Windows`); `remote_drive`
/// says whether a drive letter is mapped to a network share.
pub fn classify(
    path: &str,
    windows_dir: Option<&str>,
    remote_drive: impl Fn(char) -> bool,
) -> ProgramPlace {
    let path = plain(path).replace('/', "\\");
    if path.starts_with(r"\\") {
        return ProgramPlace::Network;
    }
    let mut chars = path.chars();
    if let (Some(letter), Some(':')) = (chars.next(), chars.next())
        && letter.is_ascii_alphabetic()
        && remote_drive(letter.to_ascii_uppercase())
    {
        return ProgramPlace::Network;
    }
    let inside_windows = windows_dir
        .map(|dir| plain(dir).replace('/', "\\"))
        .map(|dir| dir.trim_end_matches('\\').to_lowercase())
        .filter(|dir| !dir.is_empty())
        .is_some_and(|dir| {
            let lower = path.to_lowercase();
            lower
                .strip_prefix(&dir)
                .is_some_and(|rest| rest.starts_with('\\'))
        });
    if inside_windows {
        ProgramPlace::Windows
    } else {
        ProgramPlace::Local
    }
}

/// What the dialog's answer becomes: `None` for anything that is not an `.exe` file name.
pub fn picked(path: &str, place: ProgramPlace) -> Option<PickedProgram> {
    let name = file_name(path)?;
    let is_exe = name
        .rsplit_once('.')
        .is_some_and(|(stem, ext)| !stem.is_empty() && ext.eq_ignore_ascii_case("exe"));
    is_exe.then(|| PickedProgram {
        name: name.to_owned(),
        place,
    })
}

/// Shows the dialog (owned by `owner`, a window handle, or none) and waits for the user.
/// `Ok(None)` when cancelled; `Err(())` when the dialog failed or the choice is not a program.
#[cfg(windows)]
pub fn pick(owner: isize) -> Result<Option<PickedProgram>, ()> {
    use crate::text;
    let filters = [(text::PICK_PROGRAM_FILTER, "*.exe")];
    let Some(path) = dialog::open_file(owner, text::PICK_PROGRAM_TITLE, &filters, Some("exe"))?
    else {
        return Ok(None);
    };
    let place = classify(
        &path,
        dialog::windows_dir().as_deref(),
        dialog::is_remote_drive,
    );
    picked(&path, place).map(Some).ok_or(())
}

#[cfg(not(windows))]
pub fn pick(_owner: isize) -> Result<Option<PickedProgram>, ()> {
    Err(())
}

#[cfg(windows)]
pub(crate) mod dialog {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    use windows_sys::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    use windows_sys::Win32::UI::Controls::Dialogs::{
        CommDlgExtendedError, GetOpenFileNameW, OFN_DONTADDTORECENT, OFN_EXPLORER,
        OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };

    /// Longest path the dialog may return, in UTF-16 units (the extended-length limit).
    const MAX_PATH_UNITS: usize = 32_768;
    /// `GetDriveTypeW`: a remote (network) drive.
    const DRIVE_REMOTE: u32 = 4;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// The system's open-file dialog: ilters are (description, patterns) pairs such as
    /// ("程序 (*.exe)", "*.exe"); default_extension is added to a typed name without one.
    /// `Ok(None)` when the user cancelled. Runs on the calling thread, which it blocks.
    pub fn open_file(
        owner: isize,
        title: &str,
        filters: &[(&str, &str)],
        default_extension: Option<&str>,
    ) -> Result<Option<String>, ()> {
        // SAFETY: plain call; balanced by `CoUninitialize` below when it succeeded (S_OK or
        // S_FALSE). The dialog wants a single-threaded apartment on its thread.
        let com = unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) };
        let result = show(owner, title, filters, default_extension);
        if com >= 0 {
            // SAFETY: matches the successful `CoInitializeEx` on this thread.
            unsafe { CoUninitialize() };
        }
        result
    }

    fn show(
        owner: isize,
        title: &str,
        filters: &[(&str, &str)],
        default_extension: Option<&str>,
    ) -> Result<Option<String>, ()> {
        let mut buffer = vec![0u16; MAX_PATH_UNITS];
        // "description\0patterns\0" for each pair, ended by an empty pair.
        let mut filter: Vec<u16> = Vec::new();
        for (description, patterns) in filters {
            filter.extend(description.encode_utf16());
            filter.push(0);
            filter.extend(patterns.encode_utf16());
            filter.push(0);
        }
        filter.extend([0, 0]);
        let title = wide(title);
        let extension = default_extension.map(wide);
        // SAFETY: OPENFILENAMEW is a plain C structure; all-zero is its documented empty state.
        let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = owner as HWND;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.nFilterIndex = 1;
        ofn.lpstrFile = buffer.as_mut_ptr();
        ofn.nMaxFile = MAX_PATH_UNITS as u32;
        ofn.lpstrTitle = title.as_ptr();
        ofn.lpstrDefExt = extension.as_ref().map_or(std::ptr::null(), |e| e.as_ptr());
        ofn.Flags = OFN_EXPLORER
            | OFN_FILEMUSTEXIST
            | OFN_PATHMUSTEXIST
            | OFN_HIDEREADONLY
            | OFN_NOCHANGEDIR
            | OFN_DONTADDTORECENT;
        // SAFETY: every pointer in `ofn` points into buffers that live until the call returns;
        // `nMaxFile` is the length of `buffer`; `owner` is a window handle or null.
        let chosen = unsafe { GetOpenFileNameW(&mut ofn) } != 0;
        if !chosen {
            // SAFETY: plain call; zero means the user cancelled.
            let error = unsafe { CommDlgExtendedError() };
            return if error == 0 {
                Ok(None)
            } else {
                log::warn!("open-file dialog failed: {error:#x}");
                Err(())
            };
        }
        let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        let path = String::from_utf16(buffer.get(..end).unwrap_or_default()).map_err(|_| ())?;
        Ok(Some(path))
    }

    /// The Windows directory (for all users, also on terminal servers).
    pub fn windows_dir() -> Option<String> {
        let mut buffer = vec![0u16; 1024];
        // SAFETY: the buffer is writable for the length passed.
        let n = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
        let n = usize::try_from(n)
            .ok()
            .filter(|&n| n > 0 && n < buffer.len())?;
        String::from_utf16(buffer.get(..n)?).ok()
    }

    pub fn is_remote_drive(letter: char) -> bool {
        let root = wide(&format!("{letter}:\\"));
        // SAFETY: `root` is a NUL-terminated UTF-16 string that outlives the call.
        unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_REMOTE }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none(_: char) -> bool {
        false
    }

    #[test]
    fn places() {
        let windows = Some(r"C:\Windows");
        assert_eq!(
            classify(r"C:\Program Files\App\App.exe", windows, none),
            ProgramPlace::Local
        );
        assert_eq!(
            classify(r"C:\WINDOWS\System32\notepad.exe", windows, none),
            ProgramPlace::Windows
        );
        assert_eq!(
            classify(r"c:/windows/explorer.exe", windows, none),
            ProgramPlace::Windows
        );
        // Only the directory itself, not a sibling that starts the same way.
        assert_eq!(
            classify(r"C:\WindowsApps\x.exe", windows, none),
            ProgramPlace::Local
        );
        assert_eq!(
            classify(r"C:\Windows\x.exe", Some(r"C:\Windows\"), none),
            ProgramPlace::Windows
        );
        assert_eq!(
            classify(r"\\server\share\tool.exe", windows, none),
            ProgramPlace::Network
        );
        assert_eq!(
            classify(r"\\?\UNC\server\share\tool.exe", windows, none),
            ProgramPlace::Network
        );
        assert_eq!(
            classify(r"\\?\C:\Windows\x.exe", windows, none),
            ProgramPlace::Windows
        );
        // A mapped network drive.
        assert_eq!(
            classify(r"z:\tools\tool.exe", windows, |d| d == 'Z'),
            ProgramPlace::Network
        );
        assert_eq!(
            classify(r"D:\tools\tool.exe", None, |d| d == 'Z'),
            ProgramPlace::Local
        );
    }

    #[test]
    fn only_the_file_name_of_a_program_is_returned() {
        assert_eq!(
            picked(r"C:\Tools\MyTool.EXE", ProgramPlace::Local),
            Some(PickedProgram {
                name: "MyTool.EXE".to_owned(),
                place: ProgramPlace::Local
            })
        );
        assert_eq!(picked(r"C:\Tools\readme.txt", ProgramPlace::Local), None);
        assert_eq!(picked(r"C:\Tools\.exe", ProgramPlace::Local), None);
        assert_eq!(picked(r"C:\Tools\", ProgramPlace::Local), None);
        assert_eq!(file_name("a/b/c.exe"), Some("c.exe"));
        let value = serde_json::to_value(picked(r"\\s\x\a.exe", ProgramPlace::Network)).ok();
        assert_eq!(
            value,
            Some(serde_json::json!({"name": "a.exe", "place": "network"}))
        );
    }
}
