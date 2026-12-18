//! The service's data directory: `%ProgramData%\QingzhouSvc`, readable and writable only by
//! SYSTEM and administrators.
//!
//! # ACL
//!
//! [`SERVICE_DIR_SDDL`] is `O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`:
//!
//! | Part | Meaning |
//! |---|---|
//! | `O:BA` | Owner: Administrators. |
//! | `D:P` | Protected DACL: nothing inherited from `ProgramData` (whose ACL lets *Users* create folders and read). |
//! | `AI` | Auto-inherit flag, so children get the ACEs below in the normal way. |
//! | `(A;OICI;FA;;;SY)` | SYSTEM: full control, inherited by files and subfolders. |
//! | `(A;OICI;FA;;;BA)` | Administrators: full control, inherited. |
//!
//! Ordinary users get no access at all, so key files written below cannot be read by them.
//!
//! # Pre-created directories
//!
//! `ProgramData` lets any user create a subfolder, so an attacker could create
//! `QingzhouSvc` first (owning it, or making it a junction to somewhere else). Therefore:
//!
//! * a new directory is created with the ACL atomically (`CreateDirectoryW` with security
//!   attributes);
//! * an existing one is opened **without following reparse points**, refused if it is a reparse
//!   point or not a directory, refused if its owner is not trusted (SYSTEM / Administrators by
//!   default), and only then gets the protected DACL re-applied through the same handle.
//!
//! Files that already existed inside keep their own ACL; the service should not trust content
//! it did not write.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS;
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FileAttributeTagInfo, GetFileInformationByHandleEx, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};

use crate::win::{
    SecurityDescriptor, Sid, check_bool, check_win32, object_security, owned_handle, raw, to_wide,
};

/// Folder name under `ProgramData`.
pub const DATA_DIR_NAME: &str = "QingzhouSvc";

/// ACL of the service data directory (see module docs).
pub const SERVICE_DIR_SDDL: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Errors of directory preparation.
#[derive(Debug, thiserror::Error)]
pub enum DataDirError {
    /// The path exists but is a junction / symbolic link.
    #[error("数据目录是一个链接，已拒绝使用：{0}")]
    ReparsePoint(PathBuf),
    /// The path exists but is not a directory.
    #[error("数据目录位置被文件占用：{0}")]
    NotADirectory(PathBuf),
    /// The directory exists but is owned by an untrusted account.
    #[error("数据目录的所有者 {owner} 不可信，已拒绝使用：{path}")]
    UntrustedOwner {
        /// The directory.
        path: PathBuf,
        /// Its owner.
        owner: String,
    },
    /// Other errors.
    #[error("准备数据目录失败：{0}")]
    Io(#[from] io::Error),
}

/// What [`ensure_secure_dir`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirOutcome {
    /// Created with the ACL.
    Created,
    /// Existed with a trusted owner; the ACL was re-applied.
    Secured,
}

/// `%ProgramData%` as reported by the known-folder API.
pub fn program_data_dir() -> io::Result<PathBuf> {
    let mut out: *mut u16 = ptr::null_mut();
    // SAFETY: valid GUID pointer, default flags, no token; out receives a CoTaskMemAlloc'd
    // string that we free below on every path.
    let hr = unsafe {
        SHGetKnownFolderPath(
            &FOLDERID_ProgramData,
            KF_FLAG_DEFAULT as u32,
            ptr::null_mut(),
            &mut out,
        )
    };
    let result = if hr < 0 || out.is_null() {
        Err(io::Error::from_raw_os_error(hr))
    } else {
        let mut len = 0usize;
        // SAFETY: the API returns a NUL-terminated string.
        unsafe {
            while *out.add(len) != 0 {
                len += 1;
            }
        }
        // SAFETY: `len` units were just verified to be readable.
        let slice = unsafe { std::slice::from_raw_parts(out, len) };
        Ok(PathBuf::from(std::ffi::OsString::from_wide(slice)))
    };
    // SAFETY: freeing the buffer allocated by SHGetKnownFolderPath (NULL is allowed).
    unsafe { CoTaskMemFree(out.cast()) };
    result
}

/// `%ProgramData%\QingzhouSvc`.
pub fn service_data_dir() -> io::Result<PathBuf> {
    Ok(program_data_dir()?.join(DATA_DIR_NAME))
}

/// Default trusted owners of an existing data directory: SYSTEM and Administrators.
pub fn default_trusted_owners() -> io::Result<Vec<Sid>> {
    Ok(vec![Sid::local_system()?, Sid::administrators()?])
}

/// Creates `path` with the ACL from `sddl`, or secures an existing directory (see module docs).
/// The parent must exist.
pub fn ensure_secure_dir(
    path: &Path,
    sddl: &str,
    trusted_owners: &[Sid],
) -> Result<DirOutcome, DataDirError> {
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let wide = to_wide(path.as_os_str())?;
    let attributes = sd.attributes();
    // SAFETY: wide is NUL-terminated; attributes points at `sd`, alive for the call.
    if unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } != 0 {
        return Ok(DirOutcome::Created);
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
        return Err(err.into());
    }
    secure_existing(path, &wide, &sd, trusted_owners)
}

fn secure_existing(
    path: &Path,
    wide: &[u16],
    sd: &SecurityDescriptor,
    trusted_owners: &[Sid],
) -> Result<DirOutcome, DataDirError> {
    // SAFETY: wide is NUL-terminated; the reparse point itself is opened, never its target.
    let handle = unsafe {
        owned_handle(CreateFileW(
            wide.as_ptr(),
            READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        ))
    }?;
    let mut tag = FILE_ATTRIBUTE_TAG_INFO {
        FileAttributes: 0,
        ReparseTag: 0,
    };
    // SAFETY: handle is open; tag is a writable struct of the given size.
    check_bool(unsafe {
        GetFileInformationByHandleEx(
            raw(&handle),
            FileAttributeTagInfo,
            (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    })?;
    if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(DataDirError::ReparsePoint(path.to_path_buf()));
    }
    if tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(DataDirError::NotADirectory(path.to_path_buf()));
    }
    let security = object_security(raw(&handle), SE_FILE_OBJECT)?;
    if !trusted_owners.contains(&security.owner) {
        return Err(DataDirError::UntrustedOwner {
            path: path.to_path_buf(),
            owner: security.owner.to_sddl(),
        });
    }
    let dacl = sd.dacl()?;
    // SAFETY: handle has WRITE_DAC; dacl points into `sd`, alive for the call; owner, group and
    // SACL are not changed (NULL).
    check_win32(unsafe {
        SetSecurityInfo(
            raw(&handle),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    })?;
    Ok(DirOutcome::Secured)
}

/// SDDL owner + DACL of a directory (for diagnostics and tests). Does not follow reparse points.
pub fn describe_dir_acl(path: &Path) -> io::Result<String> {
    let wide = to_wide(OsStr::new(path.as_os_str()))?;
    // SAFETY: as in `secure_existing`, read-only access.
    let handle = unsafe {
        owned_handle(CreateFileW(
            wide.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        ))
    }?;
    Ok(object_security(raw(&handle), SE_FILE_OBJECT)?.sddl)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::win::current_user_sid;
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;

    use crate::testutil::ScratchDir;

    /// Unique per call; removed when the test passes, kept (path printed) when it fails.
    fn scratch(name: &str) -> ScratchDir {
        ScratchDir::new("dd", name)
    }

    /// The production SDDL with the owner replaced by the test user and the user granted full
    /// control, so the test can create and later remove the directory without elevation.
    fn test_sddl(user: &Sid) -> String {
        format!("O:{user}D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})")
    }

    #[test]
    fn production_sddl_grants_only_system_and_admins() {
        let sd = SecurityDescriptor::from_sddl(SERVICE_DIR_SDDL).unwrap();
        let back = sd
            .to_sddl(OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)
            .unwrap();
        assert_eq!(back, "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        assert!(!back.contains(";BU)") && !back.contains(";WD)") && !back.contains(";AU)"));
    }

    #[test]
    fn program_data_is_resolved() {
        let p = program_data_dir().unwrap();
        assert!(p.is_absolute());
        assert!(service_data_dir().unwrap().ends_with(DATA_DIR_NAME));
    }

    #[test]
    fn creates_with_protected_acl_then_resecures() {
        let user = current_user_sid().unwrap();
        let scratch_dir = scratch("create");
        let base = scratch_dir.path();
        let dir = base.join("data");
        let sddl = test_sddl(&user);
        assert_eq!(
            ensure_secure_dir(&dir, &sddl, std::slice::from_ref(&user)).unwrap(),
            DirOutcome::Created
        );
        let acl = describe_dir_acl(&dir).unwrap();
        // Protected: nothing inherited from the parent (the AI flag is not kept by
        // CreateDirectoryW, which does not matter for access).
        assert!(acl.contains("D:P"), "{acl}");
        assert!(acl.contains("(A;OICI;FA;;;SY)"), "{acl}");
        assert!(acl.contains("(A;OICI;FA;;;BA)"), "{acl}");
        assert!(!acl.contains(";BU)"), "users must not appear: {acl}");
        assert_eq!(
            ensure_secure_dir(&dir, &sddl, std::slice::from_ref(&user)).unwrap(),
            DirOutcome::Secured
        );
        let acl = describe_dir_acl(&dir).unwrap();
        assert!(acl.contains("D:P"), "{acl}");
        assert!(!acl.contains(";BU)"), "{acl}");
    }

    #[test]
    fn existing_dir_with_untrusted_owner_is_refused() {
        let user = current_user_sid().unwrap();
        let scratch_dir = scratch("untrusted");
        let base = scratch_dir.path();
        let dir = base.join("pre-created");
        std::fs::create_dir(&dir).unwrap(); // owned by the current (untrusted here) user
        let only_system = vec![Sid::local_system().unwrap()];
        match ensure_secure_dir(&dir, &test_sddl(&user), &only_system) {
            Err(DataDirError::UntrustedOwner { .. }) => {}
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn junction_is_refused() {
        let user = current_user_sid().unwrap();
        let scratch_dir = scratch("junction");
        let base = scratch_dir.path();
        let target = base.join("target");
        let link = base.join("link");
        std::fs::create_dir(&target).unwrap();
        // `mklink /J` needs no privilege. The child is waited for, so nothing is left running.
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        match ensure_secure_dir(&link, &test_sddl(&user), std::slice::from_ref(&user)) {
            Err(DataDirError::ReparsePoint(_)) => {}
            other => panic!("unexpected {other:?}"),
        }
        std::fs::remove_dir(&link).unwrap();
    }

    #[test]
    fn file_in_place_of_dir_is_refused() {
        let user = current_user_sid().unwrap();
        let scratch_dir = scratch("file");
        let base = scratch_dir.path();
        let path = base.join("data");
        std::fs::write(&path, b"x").unwrap();
        match ensure_secure_dir(&path, &test_sddl(&user), std::slice::from_ref(&user)) {
            Err(DataDirError::NotADirectory(_)) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}
