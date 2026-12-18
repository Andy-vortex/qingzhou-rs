//! DPAPI (`CryptProtectData` / `CryptUnprotectData`) wrappers.
//!
//! * Plaintext returned by [`unprotect`] lives in a [`SecretBytes`], which zeroes its
//!   buffer on drop and does not print its contents through `Debug`; it implements
//!   neither `Display` nor `Clone`.
//! * The system-allocated output buffer of `CryptUnprotectData` is zeroed before it is
//!   returned to the system with `LocalFree`, as the API documentation recommends.
//! * Every call passes `CRYPTPROTECT_UI_FORBIDDEN`: the service has no desktop.
//!
//! Scope:
//!
//! * [`Scope::CurrentUser`] binds the data to the calling account's credentials. For a
//!   service running as LocalSystem that is the SYSTEM account of this machine.
//! * [`Scope::LocalMachine`] lets any account on this machine decrypt the data
//!   (`CRYPTPROTECT_LOCAL_MACHINE`). Protection then rests on file ACLs.
//!
//! Neither scope survives moving the ciphertext to another machine (roaming profiles
//! aside); decrypting there fails with [`ErrorKind::KeyUnavailable`] or
//! [`ErrorKind::Corrupt`], see [`unprotect`].

use std::fmt;
use std::ptr;

use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    CryptUnprotectData,
};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, ErrorKind, Result};

/// Which keys DPAPI binds the data to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Only the account that protected the data (on this machine) can decrypt it.
    CurrentUser,
    /// Any account on this machine can decrypt it.
    LocalMachine,
}

impl Scope {
    const fn flags(self) -> u32 {
        match self {
            Self::CurrentUser => CRYPTPROTECT_UI_FORBIDDEN,
            Self::LocalMachine => CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE,
        }
    }
}

/// Owned secret bytes that are zeroed when dropped.
///
/// `Debug` prints only `SecretBytes(..)`; there is no `Display` and no `Clone`, so the
/// plaintext cannot leak through formatting or silent copies. Use [`expose`] for the
/// one place that needs the bytes.
///
/// [`expose`]: SecretBytes::expose
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Takes ownership of `bytes`; they are zeroed when the value is dropped.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Copies `bytes` into a new secret buffer. The caller remains responsible for its
    /// own copy.
    pub fn copy_from(bytes: &[u8]) -> Self {
        Self::new(bytes.to_vec())
    }

    /// Borrows the plaintext.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Number of bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(..)")
    }
}

/// Owns a buffer that DPAPI allocated with `LocalAlloc`; zeroes it, then `LocalFree`s it.
struct LocalBlob {
    ptr: *mut u8,
    len: usize,
}

impl LocalBlob {
    /// Takes ownership of a DPAPI output blob.
    ///
    /// # Safety
    ///
    /// `blob` must be the `pDataOut` of a successful `CryptProtectData` or
    /// `CryptUnprotectData` call: `pbData` is a `LocalAlloc` buffer of `cbData` bytes
    /// that nothing else frees.
    unsafe fn from_dpapi(blob: CRYPT_INTEGER_BLOB) -> Self {
        Self {
            ptr: blob.pbData,
            len: blob.cbData as usize,
        }
    }

    fn as_slice(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            return &[];
        }
        // SAFETY: `ptr` came from a successful CryptProtectData/CryptUnprotectData call,
        // which documents `pbData` as a buffer of `cbData` bytes owned by the caller
        // until LocalFree. The buffer is not aliased mutably while `self` is borrowed.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for LocalBlob {
    fn drop(&mut self) {
        if self.ptr.is_null() {
            return;
        }
        if self.len != 0 {
            // SAFETY: as in `as_slice`; we have `&mut self`, so no other borrow exists.
            // `zeroize` uses volatile writes, so the wipe is not optimised away.
            unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }.zeroize();
        }
        // SAFETY: the pointer was allocated by DPAPI with LocalAlloc and must be freed
        // with LocalFree exactly once (CryptProtectData / CryptUnprotectData docs,
        // "pDataOut"). It is nulled below so a second drop is impossible anyway.
        unsafe { LocalFree(self.ptr.cast()) };
        self.ptr = ptr::null_mut();
    }
}

fn blob_in(data: &[u8], op: &'static str) -> Result<CRYPT_INTEGER_BLOB> {
    let len = u32::try_from(data.len()).map_err(|_| Error::new(ErrorKind::InvalidInput, op))?;
    Ok(CRYPT_INTEGER_BLOB {
        cbData: len,
        // DPAPI declares the input as non-const but only reads it ("[in] pDataIn").
        pbData: data.as_ptr().cast_mut(),
    })
}

/// Encrypts `plain` with DPAPI and returns the opaque ciphertext blob.
///
/// `entropy`, if given, must be supplied again to [`unprotect`]. Blocking: DPAPI may
/// contact the local security authority; it does not wait on the network for local
/// accounts.
pub fn protect(plain: &[u8], scope: Scope, entropy: Option<&[u8]>) -> Result<Vec<u8>> {
    const OP: &str = "CryptProtectData";
    let data_in = blob_in(plain, OP)?;
    let entropy_blob = entropy.map(|e| blob_in(e, OP)).transpose()?;
    let entropy_ptr = entropy_blob
        .as_ref()
        .map_or(ptr::null(), |b| b as *const CRYPT_INTEGER_BLOB);
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    // SAFETY: `data_in` and `entropy_blob` point into slices that outlive the call and
    // carry their exact lengths; description, reserved and prompt are documented as
    // optional/NULL; `out` is a valid, writable DATA_BLOB. On success the function
    // stores a LocalAlloc'd buffer in `out`, which `LocalBlob` takes over below.
    let ok = unsafe {
        CryptProtectData(
            &data_in,
            ptr::null(),
            entropy_ptr,
            ptr::null(),
            ptr::null(),
            scope.flags(),
            &mut out,
        )
    };
    if ok == 0 {
        // SAFETY: GetLastError has no preconditions; called right after the failing API.
        let code = unsafe { GetLastError() };
        return Err(Error::win32(OP, code));
    }
    // SAFETY: the call succeeded, so `out` is its DPAPI-allocated output blob, owned
    // from here on by `LocalBlob` alone.
    let blob = unsafe { LocalBlob::from_dpapi(out) };
    Ok(blob.as_slice().to_vec())
}

/// Decrypts a DPAPI blob produced by [`protect`] (with the same `entropy`).
///
/// Error kinds:
/// * [`ErrorKind::KeyUnavailable`]: `NTE_BAD_KEY_STATE`, typically a blob from another
///   machine or account, or an account whose profile/master key is not available.
/// * [`ErrorKind::Corrupt`]: `ERROR_INVALID_DATA` / `NTE_BAD_DATA`. The documentation
///   says tampering, a wrong entropy and some foreign-key cases all surface this way and
///   that the exact code is not reliable; callers that need to tell damage from a
///   missing key must check integrity themselves (the `sealed` module does).
///   On Windows 11 a wrong entropy and a flipped ciphertext byte were both observed to
///   return `ERROR_INVALID_DATA`.
/// * [`ErrorKind::InvalidInput`]: `ERROR_INVALID_PARAMETER`, observed for input that is
///   not a DPAPI blob at all.
/// * other codes map through [`crate::classify_win32`].
///
/// The documentation also warns that a damaged blob can, in rare cases, decrypt
/// "successfully" to wrong bytes; again, the `sealed` module guards against that.
pub fn unprotect(blob: &[u8], entropy: Option<&[u8]>) -> Result<SecretBytes> {
    const OP: &str = "CryptUnprotectData";
    let data_in = blob_in(blob, OP)?;
    let entropy_blob = entropy.map(|e| blob_in(e, OP)).transpose()?;
    let entropy_ptr = entropy_blob
        .as_ref()
        .map_or(ptr::null(), |b| b as *const CRYPT_INTEGER_BLOB);
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    // SAFETY: as in `protect`. `ppszDataDescr` is NULL, so no description string is
    // allocated (otherwise it would need LocalFree). The output buffer is taken over by
    // `LocalBlob`, which zeroes and frees it.
    let ok = unsafe {
        CryptUnprotectData(
            &data_in,
            ptr::null_mut(),
            entropy_ptr,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        // SAFETY: GetLastError has no preconditions; called right after the failing API.
        let code = unsafe { GetLastError() };
        return Err(Error::win32(OP, code));
    }
    // SAFETY: the call succeeded, so `out` is its DPAPI-allocated output blob, owned
    // from here on by `LocalBlob` alone.
    let blob = unsafe { LocalBlob::from_dpapi(out) };
    // Copy into a zeroizing buffer, then `blob` wipes and frees the system copy.
    let secret = SecretBytes::copy_from(blob.as_slice());
    drop(blob);
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_is_redacted() {
        let s = SecretBytes::copy_from(b"hunter2-very-secret");
        let shown = format!("{s:?}");
        assert_eq!(shown, "SecretBytes(..)");
        assert!(!shown.contains("hunter2"));
        assert_eq!(s.len(), 19);
        assert!(!s.is_empty());
    }

    #[test]
    fn scope_flags() {
        assert_eq!(Scope::CurrentUser.flags(), 1);
        assert_eq!(Scope::LocalMachine.flags(), 1 | 4);
    }
}
