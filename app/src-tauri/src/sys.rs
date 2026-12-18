//! Small read-only system queries and two user-facing system calls (a message box and "show in
//! folder"). Every function degrades to a harmless default when the call fails.

use std::path::Path;

/// Whether the taskbar uses the light theme (`SystemUsesLightTheme` in the user's
/// personalization settings, as the previous version read it). Dark when unknown.
#[cfg(windows)]
pub fn light_taskbar() -> bool {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};

    let key = wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let name = wide("SystemUsesLightTheme");
    let mut value: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: key and name are NUL-terminated; `value` is a writable DWORD of `size` bytes and
    // RRF_RT_REG_DWORD guarantees a DWORD on success. Read-only query.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut value as *mut u32).cast(),
            &mut size,
        )
    };
    status == ERROR_SUCCESS && value != 0
}

#[cfg(not(windows))]
pub fn light_taskbar() -> bool {
    false
}

/// Local time minus UTC right now, in minutes (daylight saving included). Zero when unknown.
#[cfg(windows)]
pub fn utc_offset_minutes() -> i32 {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
    use windows_sys::Win32::System::Time::{
        FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTime,
    };

    fn ticks(f: &FILETIME) -> i64 {
        (i64::from(f.dwHighDateTime) << 32) | i64::from(f.dwLowDateTime)
    }

    let mut utc_file = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    // SAFETY: plain out parameters on the stack; each call is checked before its result is used.
    unsafe {
        GetSystemTimeAsFileTime(&mut utc_file);
        let mut utc: SYSTEMTIME = std::mem::zeroed();
        let mut local: SYSTEMTIME = std::mem::zeroed();
        let mut local_file = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        if FileTimeToSystemTime(&utc_file, &mut utc) == 0
            || SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) == 0
            || SystemTimeToFileTime(&local, &mut local_file) == 0
        {
            return 0;
        }
        // FILETIME counts 100-ns units; round to whole minutes.
        let minutes = (ticks(&local_file) - ticks(&utc_file)) as f64 / 600_000_000.0;
        minutes.round() as i32
    }
}

#[cfg(not(windows))]
pub fn utc_offset_minutes() -> i32 {
    0
}

/// A blocking error message box with no owner window (used when the shell cannot start).
#[cfg(windows)]
pub fn error_box(title: &str, text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
    let title = wide(title);
    let text = wide(text);
    // SAFETY: both strings are NUL-terminated and outlive the call; no owner window.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(not(windows))]
pub fn error_box(title: &str, text: &str) {
    eprintln!("{title}: {text}");
}

/// A system message box with an information icon (no owner window); waits for OK.
#[cfg(windows)]
pub fn info_box(title: &str, text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK, MessageBoxW};
    let title = wide(title);
    let text = wide(text);
    // SAFETY: both strings are NUL-terminated and outlive the call; no owner window.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

#[cfg(not(windows))]
pub fn info_box(title: &str, text: &str) {
    eprintln!("{title}: {text}");
}

/// Opens the folder of `path` in File Explorer with the file selected. Runs the shell call on
/// its own thread (it needs a single-threaded COM apartment). Returns whether it succeeded.
#[cfg(windows)]
pub fn show_in_folder(path: &Path) -> bool {
    let path = wide(&path.to_string_lossy());
    let worker = std::thread::spawn(move || {
        use windows_sys::Win32::System::Com::{
            COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize,
        };
        use windows_sys::Win32::UI::Shell::{
            ILCreateFromPathW, ILFree, SHOpenFolderAndSelectItems,
        };
        // SAFETY: COM is initialised and uninitialised on this thread only; `path` is
        // NUL-terminated; the item list is freed exactly once after use.
        unsafe {
            let init = CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32);
            let item = ILCreateFromPathW(path.as_ptr());
            let ok = if item.is_null() {
                false
            } else {
                let result = SHOpenFolderAndSelectItems(item, 0, std::ptr::null(), 0);
                ILFree(item);
                result >= 0
            };
            if init >= 0 {
                CoUninitialize();
            }
            ok
        }
    });
    worker.join().unwrap_or(false)
}

#[cfg(not(windows))]
pub fn show_in_folder(_path: &Path) -> bool {
    false
}

/// Whether this process runs elevated (as administrator). Read-only token query; false when
/// it cannot be determined. The shell never elevates itself; this only tells the frontend
/// whether "take over management" can be offered.
#[cfg(windows)]
pub fn process_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the current-process pseudo handle needs no closing; TOKEN_QUERY is the read-only
    // right; `token` is a valid out pointer and is closed below when the call succeeded.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned = 0u32;
    // SAFETY: `token` is a valid token handle with TOKEN_QUERY; `elevation` is a writable
    // TOKEN_ELEVATION of the size passed.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    } != 0;
    // SAFETY: `token` was opened above and is closed exactly once.
    unsafe { CloseHandle(token) };
    ok && elevation.TokenIsElevated != 0
}

#[cfg(not(windows))]
pub fn process_elevated() -> bool {
    false
}

/// From the two account identifiers (SIDs): `true` only when both were read and differ. When
/// either is missing the process counts as running as the signed-in account (nothing is greyed
/// out); the caller logs it.
pub fn differs(
    process: Option<&[u8]>,
    session: Option<&[u8]>,
    equal: impl Fn(&[u8], &[u8]) -> bool,
) -> bool {
    match (process, session) {
        (Some(p), Some(s)) => !equal(p, s),
        _ => false,
    }
}

/// True when this process runs as an account other than the one signed in to its session: an
/// ordinary user approved the elevation prompt with another administrator's name and password.
/// Compared by account identifier (SID), not by name: the process's from its token; the
/// session's by turning the session's "domain\name" (Remote Desktop Services session
/// information, which any process may read for its own session) into a SID with
/// `LookupAccountNameW`; the two compared with `EqualSid`. Names come in different forms
/// (Microsoft accounts, short and full domain names); identifiers do not. `false` when either
/// cannot be read (logged).
#[cfg(windows)]
pub fn runs_as_other_account() -> bool {
    let process = process_sid();
    let session = session_name().and_then(|name| sid_of(&name));
    if process.is_none() || session.is_none() {
        log::warn!("the process's or the session's account could not be read");
    }
    differs(process.as_deref(), session.as_deref(), sids_equal)
}

#[cfg(not(windows))]
pub fn runs_as_other_account() -> bool {
    false
}

/// `EqualSid` on two SIDs held as bytes; unequal when either is not a valid SID.
#[cfg(windows)]
fn sids_equal(a: &[u8], b: &[u8]) -> bool {
    use windows_sys::Win32::Security::{EqualSid, IsValidSid};
    // EqualSid reads through mutable pointers by signature only; private copies keep the
    // inputs untouched.
    let mut a = a.to_vec();
    let mut b = b.to_vec();
    // SAFETY: both buffers hold whole SIDs copied out of Windows calls (checked with IsValidSid
    // first) and outlive the calls.
    unsafe {
        IsValidSid(a.as_mut_ptr().cast()) != 0
            && IsValidSid(b.as_mut_ptr().cast()) != 0
            && EqualSid(a.as_mut_ptr().cast(), b.as_mut_ptr().cast()) != 0
    }
}

#[cfg(not(windows))]
fn sids_equal(a: &[u8], b: &[u8]) -> bool {
    a == b
}

/// This process's account identifier (the user in its token), as bytes.
#[cfg(windows)]
fn process_sid() -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetLengthSid, GetTokenInformation, IsValidSid, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the current-process pseudo handle needs no closing; TOKEN_QUERY only; `token` is
    // closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    // TOKEN_USER plus the SID it points to; u64 elements keep it aligned.
    let mut buffer = vec![0u64; 64];
    let size = u32::try_from(buffer.len() * 8).unwrap_or(0);
    let mut returned = 0u32;
    // SAFETY: `token` has TOKEN_QUERY; `buffer` is writable, aligned and `size` bytes long.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &mut returned,
        )
    } != 0;
    // SAFETY: `token` was opened above and is closed exactly once.
    unsafe { CloseHandle(token) };
    if !ok {
        return None;
    }
    // SAFETY: the call succeeded, so the buffer starts with a TOKEN_USER whose SID points into
    // the same buffer, which outlives the copy below; its length comes from GetLengthSid after
    // IsValidSid.
    unsafe {
        let sid = (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        if IsValidSid(sid) == 0 {
            return None;
        }
        let len = GetLengthSid(sid) as usize;
        Some(std::slice::from_raw_parts(sid.cast::<u8>(), len).to_vec())
    }
}

/// The account identifier of an account name (`domain\name`), as bytes.
#[cfg(windows)]
fn sid_of(account: &str) -> Option<Vec<u8>> {
    use windows_sys::Win32::Security::{LookupAccountNameW, SID_NAME_USE};
    let name: Vec<u16> = account.encode_utf16().chain(Some(0)).collect();
    let mut sid = vec![0u8; 256];
    let mut sid_len = 256u32;
    let mut domain = vec![0u16; 256];
    let mut domain_len = 256u32;
    let mut kind: SID_NAME_USE = 0;
    // SAFETY: `name` is NUL-terminated; `sid` and `domain` are writable for the lengths passed.
    let found = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    } != 0;
    if !found {
        return None;
    }
    sid.truncate(sid_len as usize);
    Some(sid)
}

/// `domain\name` of the account signed in to this process's session (just `name` when the
/// session reports no domain).
#[cfg(windows)]
fn session_name() -> Option<String> {
    use windows_sys::Win32::System::RemoteDesktop::{
        ProcessIdToSessionId, WTS_CURRENT_SERVER_HANDLE, WTSDomainName, WTSFreeMemory,
        WTSQuerySessionInformationW, WTSUserName,
    };
    let mut session = 0u32;
    // SAFETY: plain call; `session` is a valid out pointer.
    if unsafe { ProcessIdToSessionId(std::process::id(), &mut session) } == 0 {
        return None;
    }
    let query = |class| -> Option<String> {
        let mut text: windows_sys::core::PWSTR = std::ptr::null_mut();
        let mut bytes = 0u32;
        // SAFETY: valid out pointers; the buffer returned is freed with WTSFreeMemory below.
        let ok = unsafe {
            WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                session,
                class,
                &mut text,
                &mut bytes,
            )
        } != 0;
        if !ok || text.is_null() {
            return None;
        }
        let units = (bytes as usize / 2).saturating_sub(1);
        // SAFETY: on success `text` holds `bytes` bytes of NUL-terminated UTF-16.
        let value = unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(text, units)) };
        // SAFETY: `text` came from WTSQuerySessionInformationW and is freed exactly once.
        unsafe { WTSFreeMemory(text.cast()) };
        Some(value.trim_end_matches('\0').to_owned())
    };
    let name = query(WTSUserName).filter(|n| !n.is_empty())?;
    Some(match query(WTSDomainName).filter(|d| !d.is_empty()) {
        Some(domain) => format!("{domain}\\{name}"),
        None => name,
    })
}
/// What the shell registers with Windows Error Reporting to be started again after it crashed
/// or hung: the command-line arguments (the executable is implied) and the
/// `RegisterApplicationRestart` flags. Restarting after an update or a reboot is left out: the
/// sign-in start entry covers reboots, and an installer starts the new version itself.
pub fn restart_registration() -> (&'static str, u32) {
    // RESTART_NO_PATCH | RESTART_NO_REBOOT.
    (crate::cli::FLAG_HIDDEN, 4 | 8)
}

/// Registers the restart described by [`restart_registration`]. Registration only: nothing else
/// changes. Windows restarts only processes that ran for at least 60 seconds.
#[cfg(windows)]
pub fn register_restart_after_crash() {
    use windows_sys::Win32::System::Recovery::RegisterApplicationRestart;
    let (arguments, flags) = restart_registration();
    let wide: Vec<u16> = arguments.encode_utf16().chain(Some(0)).collect();
    // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call; Windows copies
    // it.
    let result = unsafe { RegisterApplicationRestart(wide.as_ptr(), flags) };
    if result != 0 {
        log::warn!("RegisterApplicationRestart failed: {result:#x}");
    }
}

#[cfg(not(windows))]
pub fn register_restart_after_crash() {}

/// The current user's local application data folder (Known Folders API).
#[cfg(windows)]
pub fn local_app_data() -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_LocalAppData, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
    };

    let mut raw: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: valid folder id; null token = current user; `raw` is a valid out pointer and is
    // freed with CoTaskMemFree below whatever the result.
    let status = unsafe {
        SHGetKnownFolderPath(
            &FOLDERID_LocalAppData,
            KF_FLAG_DEFAULT as u32,
            std::ptr::null_mut(),
            &mut raw,
        )
    };
    let path = if status >= 0 && !raw.is_null() {
        // SAFETY: on success `raw` is a NUL-terminated UTF-16 string we own until freed.
        let units = unsafe {
            let mut len = 0usize;
            while *raw.add(len) != 0 {
                len += 1;
            }
            std::slice::from_raw_parts(raw, len)
        };
        Some(std::path::PathBuf::from(std::ffi::OsString::from_wide(
            units,
        )))
    } else {
        None
    };
    // SAFETY: `raw` came from SHGetKnownFolderPath (or is null, which CoTaskMemFree accepts).
    unsafe { CoTaskMemFree(raw as *const _) };
    path.filter(|p| p.is_absolute())
}

#[cfg(not(windows))]
pub fn local_app_data() -> Option<std::path::PathBuf> {
    None
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn queries_answer_without_failing() {
        // Read-only; the values depend on the machine.
        let _ = super::light_taskbar();
        // The tests run as the signed-in account of their session: the same account, read and
        // compared by identifier.
        let process = super::process_sid();
        let session = super::session_name().and_then(|name| super::sid_of(&name));
        assert!(process.is_some(), "own account identifier");
        assert!(session.is_some(), "session account identifier");
        assert!(super::sids_equal(
            process.as_deref().unwrap_or_default(),
            session.as_deref().unwrap_or_default()
        ));
        assert!(!super::runs_as_other_account());
        assert!(!super::sids_equal(&[1, 2, 3], &[1, 2, 3]), "not SIDs");
        // Unreadable on either side: counts as the same account.
        let same = |a: &[u8], b: &[u8]| a == b;
        assert!(!super::differs(None, Some(&[1]), same));
        assert!(!super::differs(Some(&[1]), None, same));
        assert!(!super::differs(None, None, same));
        assert!(!super::differs(Some(&[1, 2]), Some(&[1, 2]), same));
        assert!(super::differs(Some(&[1, 2]), Some(&[1, 3]), same));
        // Restarted hidden, only after a crash or a hang.
        assert_eq!(super::restart_registration(), ("--hidden", 4 | 8));
        // Answers either way without failing (the test may or may not run elevated).
        let _ = super::process_elevated();
        let offset = super::utc_offset_minutes();
        assert!((-14 * 60..=14 * 60).contains(&offset), "{offset}");
    }
}
