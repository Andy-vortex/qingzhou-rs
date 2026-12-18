//! Building blocks of the Qingzhou background service on Windows.
//!
//! * [`supervisor`] — starts the core (sing-box) after verifying its SHA-256 with the file
//!   locked, inside a kill-on-close job object, with exactly its stdio handles inherited; feeds
//!   the configuration on stdin and wipes it; collects bounded logs; classifies exits; stops it
//!   gracefully with a bounded timeout.
//! * [`foreign`] — read-only detection of other core processes.
//! * [`pipe`] — local named-pipe transport with a strict ACL, server-identity checks on the
//!   client and client identification on the server.
//! * [`host`] — run as a Windows service or as a console program behind one entry point; build
//!   install parameters.
//! * [`datadir`] — the service's data directory under `ProgramData` with an admin-only ACL.
//! * [`installdir`] — read-only check, at service start, that the installation directory and
//!   the files the service loads can only be modified by trusted accounts.
//!
//! The crate is a library: it never installs, starts or stops services by itself, and it never
//! terminates processes it did not start.
//!
//! `unsafe` code is confined to Windows API calls; every block carries a `SAFETY` comment and
//! every handle is owned by an RAII type.

#![cfg(windows)]

pub mod applog;
pub mod datadir;
pub mod foreign;
pub mod host;
pub mod installdir;
pub mod integrity;
pub mod logs;
pub mod pipe;
mod process;
pub mod supervisor;
#[cfg(test)]
mod testutil;
mod win;

pub use integrity::{IntegrityError, Sha256Digest, VerifiedImage, sha256_file};
pub use logs::{LogEvent, LogLine, LogStream};
pub use process::{ConsoleMode, process_has_console};
pub use supervisor::{
    CoreCommand, CoreError, CoreExit, CoreProcess, CoreSupervisor, ExitKind, RunOutput,
    StopOptions, SupervisorOptions,
};
pub use win::{Sid, current_user_sid};
