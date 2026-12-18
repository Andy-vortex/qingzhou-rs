//! Small, safe building blocks over raw Win32 calls.
//!
//! Every `unsafe` block of the crate that is not tied to one specific feature lives here, so the
//! feature modules can stay mostly safe. Handles are always wrapped in [`OwnedHandle`] (closed on
//! drop) and memory returned by `Local*` allocators in [`LocalBox`] (freed on drop), so no error
//! path can leak them.

use std::ffi::{OsStr, OsString, c_void};
use std::fmt;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo,
    SDDL_REVISION_1, SE_OBJECT_TYPE,
};
use windows_sys::Win32::Security::{
    ACL, CopySid, CreateWellKnownSid, DACL_SECURITY_INFORMATION, GetLengthSid,
    GetSecurityDescriptorDacl, GetTokenInformation, IsValidSid, OBJECT_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SECURITY_MAX_SID_SIZE, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
    WELL_KNOWN_SID_TYPE, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Converts an OS string to a NUL-terminated UTF-16 buffer, refusing interior NULs (which would
/// silently truncate the string on the Windows side).
pub(crate) fn to_wide(s: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = s.encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "string contains an interior NUL character",
        ));
    }
    wide.push(0);
    Ok(wide)
}

/// Turns a Win32 `BOOL` result into an `io::Result`, capturing `GetLastError` on failure.
pub(crate) fn check_bool(result: windows_sys::core::BOOL) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Turns a `WIN32_ERROR` return value (0 = success) into an `io::Result`.
pub(crate) fn check_win32(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

/// Takes ownership of a handle returned by a Win32 call, treating both NULL and
/// `INVALID_HANDLE_VALUE` as failure (different APIs use different sentinels).
///
/// # Safety
///
/// `handle` must either be a failure sentinel or a valid handle that nobody else owns.
pub(crate) unsafe fn owned_handle(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the caller guarantees `handle` is valid and unowned; it is neither sentinel.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) })
}

/// Raw `HANDLE` of an owned handle, for passing to Win32 calls.
pub(crate) fn raw(handle: &impl AsRawHandle) -> HANDLE {
    handle.as_raw_handle() as HANDLE
}

/// Memory allocated by the system with `LocalAlloc` on our behalf; freed with `LocalFree`.
pub(crate) struct LocalBox(*mut c_void);

impl LocalBox {
    /// # Safety
    ///
    /// `ptr` must be NULL or a pointer returned by a function documented to allocate it with
    /// `LocalAlloc`, not owned by anything else.
    pub(crate) unsafe fn from_raw(ptr: *mut c_void) -> Self {
        Self(ptr)
    }

    pub(crate) fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for LocalBox {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: by construction the pointer came from LocalAlloc and is freed exactly once.
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

/// Reads a NUL-terminated UTF-16 string.
///
/// # Safety
///
/// `p` must point to a valid NUL-terminated UTF-16 string.
unsafe fn wide_ptr_to_os_string(p: *const u16) -> OsString {
    let mut len = 0usize;
    // SAFETY: the caller guarantees NUL termination, so every read up to and including the NUL
    // stays inside the allocation.
    unsafe {
        while *p.add(len) != 0 {
            len += 1;
        }
        OsString::from_wide(std::slice::from_raw_parts(p, len))
    }
}

/// A security identifier, stored as an owned copy of its binary form.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Sid(Vec<u8>);

impl Sid {
    /// Copies a SID from a pointer that is valid for the duration of the call.
    ///
    /// # Safety
    ///
    /// `psid` must be NULL or point to memory that holds a SID (validated with `IsValidSid`).
    pub(crate) unsafe fn copy_from(psid: PSID) -> io::Result<Sid> {
        if psid.is_null() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "missing SID"));
        }
        // SAFETY: psid is non-null and points to SID memory per the caller contract.
        if unsafe { IsValidSid(psid) } == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SID"));
        }
        // SAFETY: the SID was validated just above.
        let len = unsafe { GetLengthSid(psid) };
        let mut buf = vec![0u8; len as usize];
        // SAFETY: buf has exactly `len` writable bytes; the source is a valid SID of that length.
        check_bool(unsafe { CopySid(len, buf.as_mut_ptr().cast(), psid) })?;
        Ok(Sid(buf))
    }

    fn well_known(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Sid> {
        let mut buf = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = SECURITY_MAX_SID_SIZE;
        // SAFETY: buf has `size` writable bytes; no domain SID is needed for these well-known
        // SIDs, so NULL is allowed.
        check_bool(unsafe {
            CreateWellKnownSid(kind, ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size)
        })?;
        buf.truncate(size as usize);
        Ok(Sid(buf))
    }

    /// `NT AUTHORITY\SYSTEM` (S-1-5-18).
    pub fn local_system() -> io::Result<Sid> {
        Self::well_known(WinLocalSystemSid)
    }

    /// `BUILTIN\Administrators` (S-1-5-32-544).
    pub fn administrators() -> io::Result<Sid> {
        Self::well_known(WinBuiltinAdministratorsSid)
    }

    /// Parses the textual form, e.g. `S-1-5-18`.
    pub fn parse(text: &str) -> io::Result<Sid> {
        let wide = to_wide(OsStr::new(text))?;
        let mut psid: PSID = ptr::null_mut();
        // SAFETY: wide is NUL-terminated; on success psid receives a LocalAlloc'd SID.
        check_bool(unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut psid) })?;
        // SAFETY: documented to be freed with LocalFree.
        let guard = unsafe { LocalBox::from_raw(psid) };
        // SAFETY: the system just produced a valid SID at this address.
        unsafe { Sid::copy_from(guard.as_ptr()) }
    }

    /// Pointer for Win32 calls that take a `PSID` (they never write through it).
    pub(crate) fn as_psid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }

    /// The textual form, e.g. `S-1-5-21-…-1001`.
    pub fn to_sddl(&self) -> String {
        let mut out: *mut u16 = ptr::null_mut();
        // SAFETY: self holds a valid SID; on success out receives a LocalAlloc'd string.
        if unsafe { ConvertSidToStringSidW(self.as_psid(), &mut out) } == 0 {
            return String::from("S-?");
        }
        // SAFETY: documented to be freed with LocalFree.
        let guard = unsafe { LocalBox::from_raw(out.cast()) };
        // SAFETY: the system returned a NUL-terminated string.
        unsafe { wide_ptr_to_os_string(guard.as_ptr().cast()) }
            .to_string_lossy()
            .into_owned()
    }
}

impl fmt::Debug for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sid({})", self.to_sddl())
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_sddl())
    }
}

/// A self-relative security descriptor built from SDDL; freed on drop.
pub(crate) struct SecurityDescriptor {
    mem: LocalBox,
}

// SAFETY: the descriptor is immutable after construction and only read by the system.
unsafe impl Send for SecurityDescriptor {}
// SAFETY: see above; concurrent reads of immutable memory are fine.
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let wide = to_wide(OsStr::new(sddl))?;
        let mut psd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: wide is NUL-terminated; psd receives a LocalAlloc'd descriptor on success.
        check_bool(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut psd,
                ptr::null_mut(),
            )
        })?;
        // SAFETY: documented to be freed with LocalFree.
        let mem = unsafe { LocalBox::from_raw(psd) };
        Ok(Self { mem })
    }

    pub(crate) fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.mem.as_ptr()
    }

    /// `SECURITY_ATTRIBUTES` pointing at this descriptor, never inheritable. The returned value
    /// borrows `self`; keep `self` alive while the system uses it.
    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.as_ptr(),
            bInheritHandle: 0,
        }
    }

    /// The DACL of this descriptor (NULL if absent). Valid while `self` lives.
    pub(crate) fn dacl(&self) -> io::Result<*mut ACL> {
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: the descriptor is valid; the out pointers are valid locals.
        check_bool(unsafe {
            GetSecurityDescriptorDacl(self.as_ptr(), &mut present, &mut dacl, &mut defaulted)
        })?;
        if present == 0 || dacl.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "security descriptor has no DACL",
            ));
        }
        Ok(dacl)
    }

    /// Renders the descriptor back to SDDL (owner, group, DACL and label).
    #[cfg(test)]
    pub(crate) fn to_sddl(&self, info: OBJECT_SECURITY_INFORMATION) -> io::Result<String> {
        sd_to_sddl(self.as_ptr(), info)
    }
}

/// Renders any security descriptor to SDDL.
pub(crate) fn sd_to_sddl(
    psd: PSECURITY_DESCRIPTOR,
    info: OBJECT_SECURITY_INFORMATION,
) -> io::Result<String> {
    let mut out: *mut u16 = ptr::null_mut();
    // SAFETY: psd is a valid descriptor supplied by the caller; out receives a LocalAlloc'd
    // NUL-terminated string.
    check_bool(unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            psd,
            SDDL_REVISION_1,
            info,
            &mut out,
            ptr::null_mut(),
        )
    })?;
    // SAFETY: documented to be freed with LocalFree.
    let guard = unsafe { LocalBox::from_raw(out.cast()) };
    // SAFETY: NUL-terminated string from the system.
    Ok(unsafe { wide_ptr_to_os_string(guard.as_ptr().cast()) }
        .to_string_lossy()
        .into_owned())
}

/// One access control entry, decoded.
#[derive(Clone, Debug)]
pub(crate) struct AceEntry {
    /// `ACE_HEADER.AceType` (0 = allow, 1 = deny, 9 = callback allow, …).
    pub(crate) ace_type: u8,
    /// `ACE_HEADER.AceFlags` (inheritance flags).
    pub(crate) flags: u8,
    /// Access mask (at the same offset in every ACE type).
    pub(crate) mask: u32,
    /// Trustee, for the ACE types whose SID directly follows the mask (0, 1, 9, 10).
    pub(crate) sid: Option<Sid>,
}

/// Owner and decoded DACL of an object. `dacl == None` means a NULL DACL (everyone has full
/// access).
pub(crate) struct ObjectDacl {
    pub(crate) owner: Sid,
    pub(crate) dacl: Option<Vec<AceEntry>>,
}

/// Reads owner and DACL entries through a handle opened with `READ_CONTROL`. Read-only.
pub(crate) fn object_dacl(handle: HANDLE, object_type: SE_OBJECT_TYPE) -> io::Result<ObjectDacl> {
    use windows_sys::Win32::Security::GetAce;
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut psd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: handle is valid with READ_CONTROL; out pointers are valid locals; psd receives a
    // LocalAlloc'd descriptor that owns the memory `owner` and `dacl` point into.
    check_win32(unsafe {
        GetSecurityInfo(
            handle,
            object_type,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut psd,
        )
    })?;
    // SAFETY: documented to be freed with LocalFree; keeps `owner` and `dacl` alive below.
    let _guard = unsafe { LocalBox::from_raw(psd) };
    // SAFETY: `owner` points into the descriptor held alive by `_guard`.
    let owner = unsafe { Sid::copy_from(owner) }?;
    if dacl.is_null() {
        return Ok(ObjectDacl { owner, dacl: None });
    }
    // SAFETY: dacl points to a valid ACL inside the descriptor.
    let count = unsafe { (*dacl).AceCount };
    let mut entries = Vec::with_capacity(usize::from(count));
    for index in 0..u32::from(count) {
        let mut ace: *mut std::ffi::c_void = ptr::null_mut();
        // SAFETY: index < AceCount; ace receives a pointer into the ACL.
        check_bool(unsafe { GetAce(dacl, index, &mut ace) })?;
        let base = ace.cast::<u8>().cast_const();
        // SAFETY: every ACE starts with a 4-byte header followed by a 4-byte access mask;
        // the system validated the ACL when the descriptor was built. Unaligned reads are used
        // because ACEs are only guaranteed 4-byte alignment.
        let (ace_type, flags, size, mask) = unsafe {
            (
                *base,
                *base.add(1),
                ptr::read_unaligned(base.add(2).cast::<u16>()),
                ptr::read_unaligned(base.add(4).cast::<u32>()),
            )
        };
        // Types whose SID immediately follows the mask: allowed (0), denied (1),
        // callback allowed (9), callback denied (10).
        let sid = if matches!(ace_type, 0 | 1 | 9 | 10) && size >= 16 {
            // SAFETY: for these types the SID starts at offset 8 inside the ACE (size checked);
            // copy_from validates it with IsValidSid.
            Some(unsafe { Sid::copy_from(base.add(8).cast_mut().cast()) }?)
        } else {
            None
        };
        entries.push(AceEntry {
            ace_type,
            flags,
            mask,
            sid,
        });
    }
    Ok(ObjectDacl {
        owner,
        dacl: Some(entries),
    })
}

/// Owner SID and the SDDL of owner + DACL of a kernel or file object, read through a handle.
pub(crate) struct ObjectSecurity {
    pub(crate) owner: Sid,
    pub(crate) sddl: String,
}

pub(crate) fn object_security(
    handle: HANDLE,
    object_type: SE_OBJECT_TYPE,
) -> io::Result<ObjectSecurity> {
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut psd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    // SAFETY: handle is a valid open handle with READ_CONTROL; the out pointers are valid locals;
    // psd receives a LocalAlloc'd descriptor that owns the memory `owner`/`dacl` point into.
    check_win32(unsafe {
        GetSecurityInfo(
            handle,
            object_type,
            info,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut psd,
        )
    })?;
    // SAFETY: documented to be freed with LocalFree.
    let guard = unsafe { LocalBox::from_raw(psd) };
    // SAFETY: `owner` points into the descriptor held alive by `guard`.
    let owner = unsafe { Sid::copy_from(owner) }?;
    let sddl = sd_to_sddl(guard.as_ptr(), info)?;
    Ok(ObjectSecurity { owner, sddl })
}

/// Reads a variable-length token information class into a buffer aligned for any of the
/// fixed-layout token structures.
fn token_information(token: HANDLE, class: i32) -> io::Result<Vec<u64>> {
    let mut needed = 0u32;
    // SAFETY: a size query with a NULL buffer is the documented way to learn the size.
    let ok = unsafe { GetTokenInformation(token, class, ptr::null_mut(), 0, &mut needed) };
    if ok == 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(err);
        }
    }
    let words = (needed as usize).div_ceil(8).max(1);
    let mut buf = vec![0u64; words];
    let len = u32::try_from(words * 8).map_err(|_| io::Error::other("token info too large"))?;
    // SAFETY: buf has `len` writable bytes and 8-byte alignment.
    check_bool(unsafe {
        GetTokenInformation(token, class, buf.as_mut_ptr().cast(), len, &mut needed)
    })?;
    Ok(buf)
}

/// The user SID of a token opened with `TOKEN_QUERY`.
pub(crate) fn token_user(token: HANDLE) -> io::Result<Sid> {
    let buf = token_information(token, TokenUser)?;
    if buf.len() * 8 < std::mem::size_of::<TOKEN_USER>() {
        return Err(io::Error::other("short TOKEN_USER"));
    }
    // SAFETY: the buffer is 8-aligned, large enough and was filled with a TOKEN_USER whose SID
    // pointer points inside the same buffer, which is alive for this call.
    unsafe {
        let user = &*(buf.as_ptr().cast::<TOKEN_USER>());
        Sid::copy_from(user.User.Sid)
    }
}

/// Whether a token opened with `TOKEN_QUERY` is elevated.
pub(crate) fn token_elevated(token: HANDLE) -> io::Result<bool> {
    // Fixed-size class: the buffer length must be exactly the structure size.
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut returned = 0u32;
    // SAFETY: elevation is a writable TOKEN_ELEVATION of the size passed.
    check_bool(unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    })?;
    Ok(elevation.TokenIsElevated != 0)
}

/// The user SID of the current process.
pub fn current_user_sid() -> io::Result<Sid> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo handle; token receives a new handle we own.
    check_bool(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    // SAFETY: the call succeeded, so token is a valid handle that we now own.
    let token = unsafe { owned_handle(token) }?;
    token_user(raw(&token))
}
