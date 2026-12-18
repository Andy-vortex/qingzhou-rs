//! System version, uptime and the dynamic port range.
//!
//! * Version: `RtlGetVersion` (documented in the WDK, exported by ntdll for user mode).
//!   Unlike `GetVersionExW` it is not subject to manifest-based version lies, so the
//!   result does not depend on how the final executable is manifested. The update
//!   build revision (the fourth number) is not part of that structure; it is read,
//!   best effort and read-only, from the `UBR` value under
//!   `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`.
//! * Uptime: `GetTickCount64` (milliseconds since the system started; this count keeps
//!   running across sleep and hibernation, so the derived boot time is the actual last
//!   boot, not the last resume).
//! * Dynamic port range: Win32 has no function that reads the dynamic (ephemeral)
//!   port range, which is configured separately per IP version and per transport. The
//!   documented way to view it is the `netsh int ipv4|ipv6 show dynamicport tcp|udp`
//!   command (KB 929851); PowerShell's `Get-NetTCPSetting` reads it through CIM/WMI.
//!   This crate neither runs external commands nor pulls in COM/WMI, and it does not
//!   read undocumented registry values, so [`dynamic_port_range`] reports
//!   [`DynamicPortRange::Unknown`]; callers fall back to [`DEFAULT_DYNAMIC_PORTS`] and
//!   label results as approximate.

use std::time::{Duration, SystemTime};

use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::System::SystemInformation::{GetTickCount64, OSVERSIONINFOW};

use crate::error::{Error, Result};
use crate::util::wide;

/// Operating system version numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OsVersion {
    /// Major version (10 for Windows 10 and 11).
    pub major: u32,
    /// Minor version.
    pub minor: u32,
    /// Build number (22000 and above is Windows 11).
    pub build: u32,
    /// Update build revision, if it could be read.
    pub revision: Option<u32>,
}

impl std::fmt::Display for OsVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.build)?;
        if let Some(r) = self.revision {
            write!(f, ".{r}")?;
        }
        Ok(())
    }
}

/// Reads the running OS version. Non-blocking.
pub fn os_version() -> Result<OsVersion> {
    // SAFETY: OSVERSIONINFOW is plain data; all-zero is a valid value.
    let mut info: OSVERSIONINFOW = unsafe { std::mem::zeroed() };
    info.dwOSVersionInfoSize = std::mem::size_of::<OSVERSIONINFOW>() as u32;
    // SAFETY: `info` is a writable OSVERSIONINFOW whose size field is set, as the
    // documentation requires for selecting the structure version.
    let status = unsafe { RtlGetVersion(&mut info) };
    if status != 0 {
        return Err(Error::win32("RtlGetVersion", status as u32));
    }
    Ok(OsVersion {
        major: info.dwMajorVersion,
        minor: info.dwMinorVersion,
        build: info.dwBuildNumber,
        revision: update_build_revision(),
    })
}

fn update_build_revision() -> Option<u32> {
    let subkey = wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
    let value = wide("UBR");
    let mut data: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: NUL-terminated key and value names; RRF_RT_REG_DWORD restricts the result
    // to a 4-byte DWORD, and `data`/`size` describe a 4-byte writable buffer. The type
    // out-pointer is optional (NULL). RegGetValueW opens and closes the key itself and
    // only reads.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast(),
            &mut size,
        )
    };
    (rc == 0 && size == 4).then_some(data)
}

/// Time since the system started (including time spent asleep).
pub fn uptime() -> Duration {
    // SAFETY: no arguments, no preconditions.
    Duration::from_millis(unsafe { GetTickCount64() })
}

/// Approximate wall-clock time of the last boot (now minus [`uptime`]); `None` if the
/// clock is set before that.
///
/// Accurate to the system timer resolution (10–16 ms) plus any wall-clock adjustment
/// since boot.
pub fn boot_time() -> Option<SystemTime> {
    SystemTime::now().checked_sub(uptime())
}

/// The documented default dynamic port range on current Windows versions: 49152 with
/// 16384 ports (49152–65535), for both TCP and UDP.
pub const DEFAULT_DYNAMIC_PORTS: PortRange = PortRange {
    start: 49152,
    count: 16384,
};

/// A contiguous port range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PortRange {
    /// First port.
    pub start: u16,
    /// Number of ports.
    pub count: u16,
}

impl PortRange {
    /// Whether `port` falls in the range.
    pub const fn contains(&self, port: u16) -> bool {
        let p = port as u32;
        let s = self.start as u32;
        p >= s && p < s + self.count as u32
    }
}

/// Transport for [`dynamic_port_range`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// Result of [`dynamic_port_range`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DynamicPortRange {
    /// The configured range.
    Known(PortRange),
    /// Not readable through a public Win32 API; see the module documentation.
    Unknown,
}

/// The configured dynamic port range for `protocol`. Currently always
/// [`DynamicPortRange::Unknown`]; see the module documentation for why.
pub fn dynamic_port_range(protocol: Protocol) -> DynamicPortRange {
    let _ = protocol;
    DynamicPortRange::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_range_bounds() {
        let r = DEFAULT_DYNAMIC_PORTS;
        assert!(!r.contains(49151));
        assert!(r.contains(49152));
        assert!(r.contains(65535));
        let small = PortRange {
            start: 1000,
            count: 10,
        };
        assert!(small.contains(1009));
        assert!(!small.contains(1010));
        let empty = PortRange { start: 5, count: 0 };
        assert!(!empty.contains(5));
    }

    #[test]
    fn version_display() {
        let v = OsVersion {
            major: 10,
            minor: 0,
            build: 19045,
            revision: Some(1),
        };
        assert_eq!(v.to_string(), "10.0.19045.1");
        let v = OsVersion {
            revision: None,
            ..v
        };
        assert_eq!(v.to_string(), "10.0.19045");
    }

    #[test]
    fn port_range_is_unknown() {
        assert_eq!(dynamic_port_range(Protocol::Tcp), DynamicPortRange::Unknown);
        assert_eq!(dynamic_port_range(Protocol::Udp), DynamicPortRange::Unknown);
    }
}
