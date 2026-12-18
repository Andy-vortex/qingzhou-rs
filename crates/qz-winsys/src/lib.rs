//! Thin, safe wrappers over the Windows system interfaces used by the Qingzhou
//! background service.
//!
//! | Module | What it wraps |
//! |---|---|
//! | [`dpapi`] | `CryptProtectData` / `CryptUnprotectData`, zeroizing plaintext buffers |
//! | [`sealed`] | DPAPI-sealed secret files with integrity framing and atomic replace |
//! | [`ports`] | raw `GetExtendedUdpTable` / `GetExtendedTcpTable` reads |
//! | [`eventlog`] | push subscription to Tcpip events 4266 / 4231 in the System log |
//! | [`process`] | process snapshot, image paths, read-only detection of other instances |
//! | [`programs`] | running programs by name with a location class (Windows, network, local) |
//! | [`program_names`] | AweSun install detection, case correction and location lookup for program names |
//! | [`netchange`] | debounced IP interface / address change notifications |
//! | [`power`] | AC / battery / battery-saver status |
//! | [`sysinfo`] | OS version, uptime, dynamic port range |
//! | [`vpn`] | read-only check whether another VPN holds the default route |
//! | [`dns`] | flush of the system DNS resolver cache (`DnsFlushResolverCache`) |
//!
//! Conventions:
//! * `unsafe` appears only at API boundaries, each block with a `SAFETY` comment.
//! * Handles and system-allocated memory are owned by RAII types.
//! * Failures are returned as [`Error`] with an [`ErrorKind`]; nothing panics on a
//!   system error. Errors never contain paths or secret material.
//! * Calls that can block on another service (`eventlog` subscribe/unsubscribe, the
//!   `dns` cache flush) say so and offer a timeout variant; everything else returns
//!   promptly.
//!
//! Process creation, named pipes and service control live in a different crate.

#![cfg(windows)]

mod error;
mod registry;
mod util;

pub mod dns;
pub mod dpapi;
pub mod eventlog;
pub mod netchange;
pub mod ports;
pub mod power;
pub mod process;
pub mod program_names;
pub mod programs;
pub mod sealed;
pub mod sysinfo;
pub mod vpn;

pub use error::{Error, ErrorKind, Result, classify_win32};
