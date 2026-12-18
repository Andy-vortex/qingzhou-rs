//! Why the background service stopped while starting, as Windows reports it.
//!
//! When the service cannot start, it reports the Win32 exit code [`SERVICE_SPECIFIC_ERROR`] to
//! the service control manager, with the reason's [`ServiceStartFailure::code`] as the
//! service-specific exit code. Any account can read both (`QueryServiceStatus`, no elevation),
//! so the interface can say what went wrong even while the service is stopped. The reason is a
//! fact; the interface words it.

use serde::{Deserialize, Serialize};

/// The Win32 exit code that says "see the service-specific exit code"
/// (`ERROR_SERVICE_SPECIFIC_ERROR`).
pub const SERVICE_SPECIFIC_ERROR: u32 = 1066;

/// Why the service could not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ServiceStartFailure {
    /// The network core's program file is missing or cannot be read. Code 101.
    CoreMissing,
    /// The network core's program file is not the one this version ships with. Code 102.
    CoreMismatch,
    /// The installation folder can be changed by ordinary accounts. Code 103. Not produced by this
    /// version, reserved: with an unsafe installation folder the service starts, raises an alert and
    /// refuses to connect, so the interface can say why.
    InstallDirUnsafe,
    /// The data folder cannot be created, or its permissions cannot be restricted. Code 104.
    DataDirUnusable,
    /// The saved data cannot be read. Code 105.
    DataUnreadable,
    /// Anything else. Code 199.
    Other,
}

impl ServiceStartFailure {
    /// Every reason, in code order.
    pub const ALL: [ServiceStartFailure; 6] = [
        Self::CoreMissing,
        Self::CoreMismatch,
        Self::InstallDirUnsafe,
        Self::DataDirUnusable,
        Self::DataUnreadable,
        Self::Other,
    ];

    /// The service-specific exit code.
    pub const fn code(self) -> u32 {
        match self {
            Self::CoreMissing => 101,
            Self::CoreMismatch => 102,
            Self::InstallDirUnsafe => 103,
            Self::DataDirUnusable => 104,
            Self::DataUnreadable => 105,
            Self::Other => 199,
        }
    }

    /// The reason for a service-specific exit code; `None` for a code this version does not
    /// know (a newer service may add reasons).
    pub const fn from_code(code: u32) -> Option<Self> {
        Some(match code {
            101 => Self::CoreMissing,
            102 => Self::CoreMismatch,
            103 => Self::InstallDirUnsafe,
            104 => Self::DataDirUnusable,
            105 => Self::DataUnreadable,
            199 => Self::Other,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_go_both_ways_and_are_distinct() {
        for r in ServiceStartFailure::ALL {
            assert_eq!(ServiceStartFailure::from_code(r.code()), Some(r));
            assert!(r.code() > 1, "1 is the generic failure");
        }
        let mut codes: Vec<u32> = ServiceStartFailure::ALL.iter().map(|r| r.code()).collect();
        codes.dedup();
        assert_eq!(codes.len(), 6);
        assert_eq!(ServiceStartFailure::from_code(0), None);
        assert_eq!(ServiceStartFailure::from_code(1), None);
        assert_eq!(
            serde_json::to_string(&ServiceStartFailure::InstallDirUnsafe).unwrap(),
            r#""install_dir_unsafe""#
        );
    }
}
