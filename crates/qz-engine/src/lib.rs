//! Product logic of Qingzhou that never touches the system:
//!
//! - [`verify`]: the end-to-end exit check run after connecting and periodically afterwards
//!   (system DNS goes through the tunnel, IP-literal and domain traffic leave through the same exit, that exit is the
//!   one the line expects, mainland traffic really goes direct, the real IP never shows up as the exit).
//! - [`session`]: the connection life cycle as an explicit state machine (start, stop, switch, verification,
//!   automatic restart, alerts). It never spawns threads, sleeps or performs I/O: it emits [`session::Command`]s and
//!   is fed their completions, the clock and periodic ticks by the host service.
//! - [`present`]: a pure function from session state to everything the window and tray display.
//!
//! Everything the host must provide is a trait: [`time::Clock`], [`verify::ProbeTransport`],
//! [`verify::LineMemoryStore`], [`session::CoreProcess`], [`session::ConfigBuilder`], [`session::LineCatalog`],
//! [`session::EventSink`] and [`session::FailureExplainer`].
//!
//! All user-facing Chinese text lives in [`text`].

pub mod line;
pub mod present;
pub mod session;
pub mod text;
pub mod time;
pub mod verify;

pub use line::{ExitCheck, LineId, LineInfo};
pub use time::{Clock, ManualClock, SystemClock, Timestamp};
