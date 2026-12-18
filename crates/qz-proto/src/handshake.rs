//! Protocol versions and the opening handshake.
//!
//! The interface connects and sends [`Hello`] as its first frame. The service answers with
//! [`Welcome`] (and from then on pushes events and answers requests) or with [`Rejected`],
//! after which it closes the pipe. Anything other than `Hello` before the handshake is answered
//! with a `handshake_required` failure and the pipe is closed.
//!
//! Versioning: peers must share the same `major`. Within one major version only additive
//! changes are allowed, each bumping `minor`: new request types, new event types, new fields
//! that are optional on the reading side (`#[serde(default)]`). Readers ignore unknown fields.
//! A request type the service does not know is answered with `unsupported_request`; an event
//! type the interface does not know is skipped. Renaming or removing anything, or adding a
//! value to an enum, needs a new major version.
//!
//! These rules apply from the first published release on. Until then the interface and the
//! service always ship from the same build, so every change before that release belongs to 1.0
//! and does not bump the version.

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, ErrorInfo};
use crate::limits::{MAX_FRAME_LEN, MAX_VERSION_CHARS};
use crate::validate::{Problem, TextRule, Validate, ValidationError, nested, opt_text, text};

/// A protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ProtocolVersion {
    /// Incompatible changes.
    pub major: u16,
    /// Additive changes.
    pub minor: u16,
}

/// The protocol version implemented by this crate.
pub const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion { major: 1, minor: 0 };

/// The peers' versions cannot work together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("protocol {local:?} is incompatible with peer protocol {remote:?}")]
pub struct VersionMismatch {
    /// This side's version.
    pub local: ProtocolVersion,
    /// The peer's version.
    pub remote: ProtocolVersion,
}

impl ProtocolVersion {
    /// The version both sides will speak: same major, lower minor.
    ///
    /// # Errors
    /// Returns [`VersionMismatch`] when the major versions differ.
    pub fn negotiate(self, remote: ProtocolVersion) -> Result<ProtocolVersion, VersionMismatch> {
        if self.major == remote.major {
            Ok(ProtocolVersion {
                major: self.major,
                minor: self.minor.min(remote.minor),
            })
        } else {
            Err(VersionMismatch {
                local: self,
                remote,
            })
        }
    }
}

impl Validate for ProtocolVersion {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.major == 0 {
            Err(ValidationError::new(Problem::OutOfRange).at("major"))
        } else {
            Ok(())
        }
    }
}

/// First frame sent by the interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Hello {
    /// Protocol version the interface implements.
    pub protocol: ProtocolVersion,
    /// Version of the interface program, for diagnostics.
    pub client_version: String,
}

impl Validate for Hello {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("protocol", &self.protocol)?;
        text(
            "client_version",
            &self.client_version,
            TextRule::required(MAX_VERSION_CHARS),
        )
    }
}

/// The service accepted the handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Welcome {
    /// The negotiated protocol version, which both sides speak from now on.
    pub protocol: ProtocolVersion,
    /// Version of the service program.
    pub service_version: String,
    /// Version of the bundled sing-box, absent when it could not be determined.
    pub sing_box_version: Option<String>,
    /// Largest frame payload the service accepts, in bytes.
    pub max_frame_len: u32,
}

impl Validate for Welcome {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("protocol", &self.protocol)?;
        text(
            "service_version",
            &self.service_version,
            TextRule::required(MAX_VERSION_CHARS),
        )?;
        opt_text(
            "sing_box_version",
            self.sing_box_version.as_ref(),
            TextRule::required(MAX_VERSION_CHARS),
        )?;
        crate::validate::range("max_frame_len", self.max_frame_len, 1024, u32::MAX)
    }
}

/// The service refused the handshake; it closes the pipe after sending this.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Rejected {
    /// Why.
    pub error: ErrorInfo,
    /// Protocol version the service implements.
    pub service_protocol: ProtocolVersion,
    /// Version of the service program.
    pub service_version: String,
}

impl Validate for Rejected {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("error", &self.error)?;
        nested("service_protocol", &self.service_protocol)?;
        text(
            "service_version",
            &self.service_version,
            TextRule::required(MAX_VERSION_CHARS),
        )
    }
}

/// What the service knows about itself, for building a [`Welcome`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInfo {
    /// Version of the service program.
    pub service_version: String,
    /// Version of the bundled sing-box, if known.
    pub sing_box_version: Option<String>,
}

/// Service side: answers a [`Hello`].
///
/// # Errors
/// Returns a [`Rejected`] with `version_mismatch` when the major versions differ, or with
/// `invalid_argument` when the hello is malformed.
pub fn accept_hello(hello: &Hello, service: &ServiceInfo) -> Result<Welcome, Box<Rejected>> {
    let reject = |error: ErrorInfo| {
        Box::new(Rejected {
            error,
            service_protocol: PROTOCOL_VERSION,
            service_version: service.service_version.clone(),
        })
    };
    if let Err(e) = hello.validate() {
        return Err(reject(
            ErrorInfo::new(ErrorCode::InvalidArgument).detail(e.to_string()),
        ));
    }
    match PROTOCOL_VERSION.negotiate(hello.protocol) {
        Ok(protocol) => Ok(Welcome {
            protocol,
            service_version: service.service_version.clone(),
            sing_box_version: service.sing_box_version.clone(),
            max_frame_len: u32::try_from(MAX_FRAME_LEN).unwrap_or(u32::MAX),
        }),
        Err(mismatch) => Err(reject(ErrorInfo::new(ErrorCode::VersionMismatch).detail(
            format!(
                "service protocol {}.{}, interface protocol {}.{}",
                mismatch.local.major,
                mismatch.local.minor,
                mismatch.remote.major,
                mismatch.remote.minor
            ),
        ))),
    }
}

/// Interface side: checks a [`Welcome`] and returns the protocol version to speak.
///
/// # Errors
/// Returns [`VersionMismatch`] when the service answered with an incompatible major version, or
/// with a minor version higher than the interface offered (the service must never do that).
pub fn check_welcome(welcome: &Welcome) -> Result<ProtocolVersion, VersionMismatch> {
    let agreed = PROTOCOL_VERSION.negotiate(welcome.protocol)?;
    if agreed == welcome.protocol {
        Ok(agreed)
    } else {
        Err(VersionMismatch {
            local: PROTOCOL_VERSION,
            remote: welcome.protocol,
        })
    }
}
