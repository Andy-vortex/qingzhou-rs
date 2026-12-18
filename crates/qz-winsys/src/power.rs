//! Read-only power status (`GetSystemPowerStatus`).
//!
//! Suspend/resume and session notifications reach a service through its control
//! handler (`SERVICE_CONTROL_POWEREVENT`, `SERVICE_CONTROL_SESSIONCHANGE`), which is
//! handled by the service crate, not here. This module only answers "is the machine on
//! battery / in battery saver right now", which a service can poll cheaply.
//!
//! Whether the platform uses Modern Standby (connected standby) is not exposed: the
//! service already receives the same resume notifications in both models, and the
//! capability query (`GetPwrCapabilities`, `AoAc`) would add a dependency on
//! `powrprof.dll` without changing any decision the service makes today.

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};

use crate::error::{Error, Result};

/// AC power state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AcLine {
    /// Running on battery.
    Offline,
    /// Connected to AC power.
    Online,
    /// The system does not know.
    Unknown,
}

/// Battery presence and charge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Battery {
    /// The system reports no battery.
    Absent,
    /// A battery is present.
    Present {
        /// Remaining charge in percent, if known.
        percent: Option<u8>,
        /// Whether it is charging.
        charging: bool,
    },
    /// The battery state could not be read.
    Unknown,
}

/// A decoded `SYSTEM_POWER_STATUS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PowerStatus {
    /// AC line status.
    pub ac_line: AcLine,
    /// Battery status.
    pub battery: Battery,
    /// Battery saver is on (Windows 10 and later; always false before).
    pub battery_saver: bool,
}

impl PowerStatus {
    /// Decodes the raw byte fields of `SYSTEM_POWER_STATUS`.
    pub const fn from_raw(ac_line: u8, battery_flag: u8, percent: u8, system_status: u8) -> Self {
        let ac_line = match ac_line {
            0 => AcLine::Offline,
            1 => AcLine::Online,
            _ => AcLine::Unknown,
        };
        let battery = match battery_flag {
            255 => Battery::Unknown,
            f if f & 128 != 0 => Battery::Absent,
            f => Battery::Present {
                percent: if percent <= 100 { Some(percent) } else { None },
                charging: f & 8 != 0,
            },
        };
        Self {
            ac_line,
            battery,
            battery_saver: system_status == 1,
        }
    }

    /// True only when the system positively reports running on battery.
    pub const fn on_battery(&self) -> bool {
        matches!(self.ac_line, AcLine::Offline)
    }
}

/// Reads the current power status. Non-blocking.
pub fn power_status() -> Result<PowerStatus> {
    let mut raw = SYSTEM_POWER_STATUS {
        ACLineStatus: 0,
        BatteryFlag: 0,
        BatteryLifePercent: 0,
        SystemStatusFlag: 0,
        BatteryLifeTime: 0,
        BatteryFullLifeTime: 0,
    };
    // SAFETY: `raw` is a valid, writable SYSTEM_POWER_STATUS.
    if unsafe { GetSystemPowerStatus(&mut raw) } == 0 {
        // SAFETY: no preconditions; called right after the failing API.
        return Err(Error::win32("GetSystemPowerStatus", unsafe {
            GetLastError()
        }));
    }
    Ok(PowerStatus::from_raw(
        raw.ACLineStatus,
        raw.BatteryFlag,
        raw.BatteryLifePercent,
        raw.SystemStatusFlag,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_documented_values() {
        let desktop = PowerStatus::from_raw(1, 128, 255, 0);
        assert_eq!(desktop.ac_line, AcLine::Online);
        assert_eq!(desktop.battery, Battery::Absent);
        assert!(!desktop.on_battery());

        let laptop = PowerStatus::from_raw(0, 2, 30, 1);
        assert!(laptop.on_battery());
        assert_eq!(
            laptop.battery,
            Battery::Present {
                percent: Some(30),
                charging: false
            }
        );
        assert!(laptop.battery_saver);

        let charging = PowerStatus::from_raw(1, 8 | 1, 80, 0);
        assert_eq!(
            charging.battery,
            Battery::Present {
                percent: Some(80),
                charging: true
            }
        );

        let mid = PowerStatus::from_raw(1, 0, 50, 0);
        assert!(matches!(
            mid.battery,
            Battery::Present {
                charging: false,
                ..
            }
        ));

        let unknown = PowerStatus::from_raw(255, 255, 255, 0);
        assert_eq!(unknown.ac_line, AcLine::Unknown);
        assert_eq!(unknown.battery, Battery::Unknown);
        assert!(!unknown.on_battery());

        let odd_percent = PowerStatus::from_raw(0, 1, 255, 0);
        assert_eq!(
            odd_percent.battery,
            Battery::Present {
                percent: None,
                charging: false
            }
        );
    }
}
