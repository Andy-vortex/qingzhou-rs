//! Flushing the system DNS resolver cache.
//!
//! The background service calls [`flush_resolver_cache`] after the tunnel comes up and
//! after it switched lines (or repaired one) while up, so that answers resolved over the
//! previous path do not linger in the DNS Client (`Dnscache`) service's cache. It does not
//! flush when the tunnel goes down (the earlier version did not either): answers cached
//! through the tunnel then age out on their own.
//!
//! * Mechanism: `DnsFlushResolverCache`, exported by `dnsapi.dll`. It asks the DNS
//!   Client service to drop every cached entry; it is what `ipconfig /flushdns` uses.
//!   The only documented alternatives are heavier and end up in the same place:
//!   `Clear-DnsClientCache` goes through CIM/WMI (this crate does not pull in COM), and
//!   running `ipconfig.exe` would mean creating a process and parsing localized
//!   console output, which this crate does not do.
//! * The export is not in the Windows SDK documentation and `windows-sys` does not
//!   declare it, so its signature is declared here: no arguments, returns a `BOOL`,
//!   `stdcall` (`"system"`) like every other `dnsapi.dll` export. That shape is the one
//!   used by tools that have called it for many Windows releases; it is not an
//!   official contract.
//! * Because the export is undocumented, it is looked up at run time
//!   (`LoadLibraryExW` restricted to the System32 directory, then `GetProcAddress`)
//!   instead of being linked at load time. If a future Windows removes it, the call
//!   fails with [`ErrorKind::Unsupported`] instead of the whole executable failing to
//!   start. Restricting the search to System32 keeps a planted `dnsapi.dll` next to
//!   the executable or in the current directory from being loaded.
//! * Errors: the function reports failure as `FALSE`; whether it always sets the
//!   thread's last-error value is not documented. The last-error value is cleared
//!   before the call, and a failure with no code is reported as [`ErrorKind::Os`]
//!   without a code instead of picking up a stale value. When the DNS Client service
//!   is stopped or disabled the request cannot be delivered and the call returns
//!   `FALSE` (typically with an RPC code such as `RPC_S_SERVER_UNAVAILABLE`); this is
//!   returned as an error, never a panic.
//! * Rights: not documented. `ipconfig /flushdns` is routinely run from non-elevated
//!   prompts, which suggests standard users are allowed to flush, but this has not
//!   been verified here. The intended caller runs as LocalSystem, which is not
//!   affected either way.
//! * Side effects: none persistent. Only cached answers are dropped; no setting,
//!   adapter or registry value is changed. The next lookups go to the configured
//!   servers again.
//! * Blocking: the call is a synchronous request to the DNS Client service and
//!   normally returns within milliseconds. If that service is hung it can block;
//!   [`flush_resolver_cache_with_timeout`] bounds the wait.

use std::time::Duration;

use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, HMODULE, SetLastError};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::core::BOOL;

use crate::error::{Error, ErrorKind, Result};
use crate::util::{run_with_timeout, wide};

/// Operation name used in errors from the flush call itself.
const OP_FLUSH: &str = "DnsFlushResolverCache";
/// Operation name used when the export cannot be found.
const OP_LOOKUP: &str = "GetProcAddress(DnsFlushResolverCache)";
/// Operation name used when `dnsapi.dll` cannot be loaded.
const OP_LOAD: &str = "LoadLibraryExW(dnsapi.dll)";

/// `ERROR_PROC_NOT_FOUND` from winerror.h.
const ERROR_PROC_NOT_FOUND: u32 = 127;

/// `BOOL WINAPI DnsFlushResolverCache(void)`; see the module documentation for where
/// this signature comes from.
type FlushFn = unsafe extern "system" fn() -> BOOL;

/// Drops every entry from the system DNS resolver cache.
///
/// Blocks until the DNS Client service has answered (normally milliseconds); see
/// [`flush_resolver_cache_with_timeout`] for a bounded wait.
///
/// # Errors
///
/// * [`ErrorKind::Unsupported`] if `dnsapi.dll` has no `DnsFlushResolverCache` export.
/// * The classified Win32 error if `dnsapi.dll` cannot be loaded.
/// * The classified Win32 error, or [`ErrorKind::Os`] without a code, if the service
///   rejects the request or cannot be reached (for example because the DNS Client
///   service is stopped or disabled).
pub fn flush_resolver_cache() -> Result<()> {
    let module = Dnsapi::load()?;
    let flush = module.flush_fn()?;
    // SAFETY: SetLastError has no preconditions; clearing the thread's last-error value
    // lets a failure without a code be told apart from a stale one.
    unsafe { SetLastError(0) };
    // SAFETY: `flush` was obtained from `module`, which stays loaded until the end of
    // this function. The export takes no arguments and only performs a request to the
    // DNS Client service; its signature is described in the module documentation.
    let ok = unsafe { flush() };
    // SAFETY: GetLastError has no preconditions; called right after the API above.
    let last_error = unsafe { GetLastError() };
    flush_outcome(ok, last_error)
}

/// Like [`flush_resolver_cache`], but gives up waiting after `timeout`.
///
/// On timeout the request keeps running on a helper thread and its result is
/// discarded; the cache may still be flushed afterwards.
///
/// # Errors
///
/// As [`flush_resolver_cache`], plus [`ErrorKind::TimedOut`].
pub fn flush_resolver_cache_with_timeout(timeout: Duration) -> Result<()> {
    run_with_timeout("qz-dns-flush", timeout, OP_FLUSH, flush_resolver_cache)?
}

/// Maps the export's return value and the thread's last-error value to a result.
fn flush_outcome(ok: BOOL, last_error: u32) -> Result<()> {
    if ok != 0 {
        Ok(())
    } else if last_error == 0 {
        Err(Error::new(ErrorKind::Os, OP_FLUSH))
    } else {
        Err(Error::win32(OP_FLUSH, last_error))
    }
}

/// The error for a failed `GetProcAddress`: the export is missing on this system.
fn lookup_error(last_error: u32) -> Error {
    let code = if last_error == 0 {
        ERROR_PROC_NOT_FOUND
    } else {
        last_error
    };
    Error::with_code(ErrorKind::Unsupported, OP_LOOKUP, code)
}

/// `dnsapi.dll` loaded from System32, released on drop.
struct Dnsapi(HMODULE);

impl Dnsapi {
    fn load() -> Result<Self> {
        let name = wide("dnsapi.dll");
        // SAFETY: `name` is NUL-terminated UTF-16 that outlives the call; the file
        // handle argument is reserved and must be NULL; LOAD_LIBRARY_SEARCH_SYSTEM32
        // limits the search to the System32 directory.
        let module = unsafe {
            LoadLibraryExW(
                name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            // SAFETY: GetLastError has no preconditions; called right after the failing API.
            return Err(Error::win32(OP_LOAD, unsafe { GetLastError() }));
        }
        Ok(Self(module))
    }

    /// The `DnsFlushResolverCache` export. The pointer is valid while `self` lives.
    fn flush_fn(&self) -> Result<FlushFn> {
        // SAFETY: `self.0` is a module handle owned by `self`; the name is a
        // NUL-terminated ASCII string literal.
        let proc = unsafe { GetProcAddress(self.0, c"DnsFlushResolverCache".as_ptr().cast()) };
        match proc {
            // SAFETY: both types are non-null `extern "system"` function pointers of the
            // same size; the target's real signature is `BOOL (void)` as documented at
            // the top of this module, so calling through `FlushFn` is sound.
            Some(f) => Ok(unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, FlushFn>(f)
            }),
            // SAFETY: GetLastError has no preconditions; called right after the failing API.
            None => Err(lookup_error(unsafe { GetLastError() })),
        }
    }
}

impl Drop for Dnsapi {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by LoadLibraryExW and is released exactly once,
        // here; no function pointer obtained from it outlives `self` (see `flush_fn`).
        unsafe { FreeLibrary(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_ignores_last_error() {
        assert_eq!(flush_outcome(1, 0), Ok(()));
        assert_eq!(flush_outcome(1, 1722), Ok(()));
    }

    #[test]
    fn failure_without_code_is_os_error_without_code() {
        let e = flush_outcome(0, 0).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Os);
        assert_eq!(e.operation(), "DnsFlushResolverCache");
        assert_eq!(e.code(), None);
        assert_eq!(e.to_string(), "DnsFlushResolverCache failed: system error");
    }

    #[test]
    fn failure_with_code_is_classified() {
        // DNS Client service unreachable (RPC_S_SERVER_UNAVAILABLE).
        let e = flush_outcome(0, 1722).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Os);
        assert_eq!(e.code(), Some(1722));
        // Service not running (ERROR_SERVICE_NOT_ACTIVE).
        let e = flush_outcome(0, 1062).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Os);
        assert_eq!(e.code(), Some(1062));
        let e = flush_outcome(0, 5).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AccessDenied);
        assert_eq!(e.code(), Some(5));
    }

    #[test]
    fn any_nonzero_bool_is_success() {
        assert_eq!(flush_outcome(-1, 0), Ok(()));
        assert_eq!(flush_outcome(2, 0), Ok(()));
    }

    #[test]
    fn missing_export_is_unsupported() {
        let e = lookup_error(127);
        assert_eq!(e.kind(), ErrorKind::Unsupported);
        assert_eq!(e.code(), Some(127));
        assert_eq!(e.operation(), "GetProcAddress(DnsFlushResolverCache)");
        let e = lookup_error(0);
        assert_eq!(e.kind(), ErrorKind::Unsupported);
        assert_eq!(e.code(), Some(127));
    }

    #[test]
    fn dnsapi_loads_and_exports_flush() {
        // Only loads the DLL and looks up the export; nothing is called.
        let module = Dnsapi::load().unwrap();
        assert!(module.flush_fn().is_ok());
    }

    // WARNING: this test really flushes this machine's DNS resolver cache.
    #[test]
    #[ignore = "flushes the local DNS resolver cache"]
    fn flushes_the_real_cache() {
        flush_resolver_cache().unwrap();
        flush_resolver_cache_with_timeout(Duration::from_secs(10)).unwrap();
    }
}
