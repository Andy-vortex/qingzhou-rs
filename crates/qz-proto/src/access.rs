//! Which interfaces may control the service.
//!
//! The pipe admits every interactive account of the computer. The service gives *full* access
//! to the account that manages Qingzhou on this computer (the first one that changed anything),
//! to elevated administrators and to SYSTEM, and, when the manager allows it
//! ([`AccessInfo::shared_control`]), to every account. Any other account is a *guest*: it can
//! complete the handshake, ask [`crate::Request::Ping`], [`crate::Request::GetStatus`] (which
//! then carries the connection stage only, see [`AccessLevel::Guest`]) and
//! [`crate::Request::GetAccess`]; every other request fails with
//! [`crate::ErrorCode::NotAuthorized`]. Guests receive no events except status snapshots
//! reduced the same way.

use serde::{Deserialize, Serialize};

use crate::validate::{Validate, ValidationError};

/// What an interface may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AccessLevel {
    /// Everything the protocol offers.
    Full,
    /// Read the connection stage only. Status snapshots carry the stage (and, in stage
    /// `failed`, the failure reason) with every other field empty or at its default: no lines,
    /// no check results, no times beyond `updated_at`. The interface should show a read-only
    /// page explaining that another Windows account manages Qingzhou on this computer.
    Guest,
}

/// The access of the asking interface, and the setting that decides it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct AccessInfo {
    /// This interface's access.
    pub level: AccessLevel,
    /// An account manages Qingzhou on this computer (false until the first change).
    pub managed: bool,
    /// The manager allows every account of this computer to control Qingzhou (off by default;
    /// only interfaces with full access may change it).
    pub shared_control: bool,
}

impl Validate for AccessInfo {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}
