//! Error type shared by every wrapper in this crate.
//!
//! Errors carry a coarse [`ErrorKind`] that callers can branch on, the name of the
//! operation that failed and, when the system reported one, the raw Win32 error or
//! `HRESULT` value. They never carry paths, file contents or secret material, so they
//! are safe to log as-is.

use std::fmt;

/// What went wrong, coarse enough to branch on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The file, channel or object does not exist.
    NotFound,
    /// The caller lacks the rights for this operation.
    AccessDenied,
    /// An argument was rejected before or by the system call (too large, empty, ...).
    InvalidInput,
    /// Stored data is damaged: bad header, checksum mismatch, truncated file, or a
    /// decrypted payload that fails its own integrity check.
    Corrupt,
    /// The ciphertext is intact but cannot be decrypted here: it was protected on
    /// another machine or for another account, the account's profile is not loaded,
    /// or the optional entropy differs.
    KeyUnavailable,
    /// The operation did not finish within the caller's time budget. The underlying
    /// call may still be running on a helper thread; see the function's documentation.
    TimedOut,
    /// A size or retry limit of this crate was reached (for example a table that kept
    /// growing between calls, or a file larger than the accepted maximum).
    LimitExceeded,
    /// The system does not support this operation.
    Unsupported,
    /// A file-system operation failed for another reason.
    Io,
    /// Any other failure reported by the system.
    Os,
}

impl ErrorKind {
    /// A short, stable, lowercase name for logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not found",
            Self::AccessDenied => "access denied",
            Self::InvalidInput => "invalid input",
            Self::Corrupt => "corrupt data",
            Self::KeyUnavailable => "key unavailable",
            Self::TimedOut => "timed out",
            Self::LimitExceeded => "limit exceeded",
            Self::Unsupported => "unsupported",
            Self::Io => "i/o error",
            Self::Os => "system error",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An error from one of this crate's wrappers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    op: &'static str,
    code: Option<u32>,
}

impl Error {
    /// Builds an error without a system code.
    pub(crate) const fn new(kind: ErrorKind, op: &'static str) -> Self {
        Self {
            kind,
            op,
            code: None,
        }
    }

    /// Builds an error from a Win32 error code (or an `HRESULT` reinterpreted as `u32`),
    /// classifying it with [`classify_win32`].
    pub(crate) const fn win32(op: &'static str, code: u32) -> Self {
        Self {
            kind: classify_win32(code),
            op,
            code: Some(code),
        }
    }

    /// Builds an error with an explicit kind and the raw code kept for diagnostics.
    pub(crate) const fn with_code(kind: ErrorKind, op: &'static str, code: u32) -> Self {
        Self {
            kind,
            op,
            code: Some(code),
        }
    }

    /// Builds an error from a `std::io::Error`, keeping only its kind and OS code.
    pub(crate) fn io(op: &'static str, err: &std::io::Error) -> Self {
        let code = err.raw_os_error().map(|c| c as u32);
        let kind = match code {
            Some(c) => match classify_win32(c) {
                ErrorKind::Os => ErrorKind::Io,
                k => k,
            },
            None => match err.kind() {
                std::io::ErrorKind::NotFound => ErrorKind::NotFound,
                std::io::ErrorKind::PermissionDenied => ErrorKind::AccessDenied,
                std::io::ErrorKind::InvalidInput => ErrorKind::InvalidInput,
                std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof => {
                    ErrorKind::Corrupt
                }
                _ => ErrorKind::Io,
            },
        };
        Self { kind, op, code }
    }

    /// The error's category.
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The name of the operation that failed (an API or step name, never a path).
    pub const fn operation(&self) -> &'static str {
        self.op
    }

    /// The raw Win32 error code or `HRESULT` (as `u32`), when the system reported one.
    pub const fn code(&self) -> Option<u32> {
        self.code
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.code {
            Some(code) => write!(f, "{} failed: {} (code 0x{code:08X})", self.op, self.kind),
            None => write!(f, "{} failed: {}", self.op, self.kind),
        }
    }
}

impl std::error::Error for Error {}

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;

// Win32 error codes and HRESULTs used for classification. Values from winerror.h
// (System Error Codes, learn.microsoft.com); kept local so this table is checkable on
// every platform and in unit tests.
pub(crate) const ERROR_FILE_NOT_FOUND: u32 = 2;
pub(crate) const ERROR_PATH_NOT_FOUND: u32 = 3;
pub(crate) const ERROR_ACCESS_DENIED: u32 = 5;
pub(crate) const ERROR_INVALID_HANDLE: u32 = 6;
pub(crate) const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
pub(crate) const ERROR_INVALID_DATA: u32 = 13;
pub(crate) const ERROR_OUTOFMEMORY: u32 = 14;
pub(crate) const ERROR_NOT_SUPPORTED: u32 = 50;
pub(crate) const ERROR_INVALID_PARAMETER: u32 = 87;
pub(crate) const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
pub(crate) const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
pub(crate) const ERROR_PRIVILEGE_NOT_HELD: u32 = 1314;
pub(crate) const ERROR_TIMEOUT: u32 = 1460;
pub(crate) const ERROR_EVT_CHANNEL_NOT_FOUND: u32 = 15007;
pub(crate) const ERROR_EVT_PUBLISHER_NOT_FOUND: u32 = 15002;
pub(crate) const NTE_BAD_DATA: u32 = 0x8009_0005;
pub(crate) const NTE_BAD_KEY_STATE: u32 = 0x8009_000B;
pub(crate) const E_ACCESSDENIED: u32 = 0x8007_0005;

/// Maps a Win32 error code (or an `HRESULT` as `u32`) to an [`ErrorKind`].
///
/// DPAPI-specific meanings (`NTE_BAD_KEY_STATE`, `ERROR_INVALID_DATA` on decrypt) are
/// refined by the `dpapi` module, which knows the context.
pub const fn classify_win32(code: u32) -> ErrorKind {
    match code {
        ERROR_FILE_NOT_FOUND
        | ERROR_PATH_NOT_FOUND
        | ERROR_EVT_CHANNEL_NOT_FOUND
        | ERROR_EVT_PUBLISHER_NOT_FOUND => ErrorKind::NotFound,
        ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD | E_ACCESSDENIED => ErrorKind::AccessDenied,
        ERROR_INVALID_PARAMETER | ERROR_INVALID_HANDLE => ErrorKind::InvalidInput,
        ERROR_INVALID_DATA | NTE_BAD_DATA => ErrorKind::Corrupt,
        NTE_BAD_KEY_STATE => ErrorKind::KeyUnavailable,
        ERROR_NOT_SUPPORTED | ERROR_CALL_NOT_IMPLEMENTED => ErrorKind::Unsupported,
        ERROR_TIMEOUT => ErrorKind::TimedOut,
        ERROR_NOT_ENOUGH_MEMORY | ERROR_OUTOFMEMORY | ERROR_INSUFFICIENT_BUFFER => {
            ErrorKind::LimitExceeded
        }
        _ => ErrorKind::Os,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_codes() {
        assert_eq!(classify_win32(2), ErrorKind::NotFound);
        assert_eq!(classify_win32(3), ErrorKind::NotFound);
        assert_eq!(classify_win32(5), ErrorKind::AccessDenied);
        assert_eq!(classify_win32(0x8007_0005), ErrorKind::AccessDenied);
        assert_eq!(classify_win32(87), ErrorKind::InvalidInput);
        assert_eq!(classify_win32(13), ErrorKind::Corrupt);
        assert_eq!(classify_win32(0x8009_0005), ErrorKind::Corrupt);
        assert_eq!(classify_win32(0x8009_000B), ErrorKind::KeyUnavailable);
        assert_eq!(classify_win32(50), ErrorKind::Unsupported);
        assert_eq!(classify_win32(1460), ErrorKind::TimedOut);
        assert_eq!(classify_win32(15007), ErrorKind::NotFound);
        assert_eq!(classify_win32(122), ErrorKind::LimitExceeded);
        assert_eq!(classify_win32(0xDEAD), ErrorKind::Os);
    }

    #[test]
    fn display_has_operation_kind_and_code_only() {
        let e = Error::win32("CryptUnprotectData", 0x8009_000B);
        assert_eq!(e.kind(), ErrorKind::KeyUnavailable);
        assert_eq!(e.operation(), "CryptUnprotectData");
        assert_eq!(e.code(), Some(0x8009_000B));
        assert_eq!(
            e.to_string(),
            "CryptUnprotectData failed: key unavailable (code 0x8009000B)"
        );
        let e = Error::new(ErrorKind::Corrupt, "read sealed file");
        assert_eq!(e.to_string(), "read sealed file failed: corrupt data");
    }

    #[test]
    fn io_errors_keep_kind_and_code() {
        let e = Error::io("open", &std::io::Error::from_raw_os_error(2));
        assert_eq!(e.kind(), ErrorKind::NotFound);
        assert_eq!(e.code(), Some(2));
        let e = Error::io("open", &std::io::Error::from_raw_os_error(32));
        assert_eq!(e.kind(), ErrorKind::Io);
        let e = Error::io(
            "read",
            &std::io::Error::from(std::io::ErrorKind::UnexpectedEof),
        );
        assert_eq!(e.kind(), ErrorKind::Corrupt);
        assert_eq!(e.code(), None);
    }
}
