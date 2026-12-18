//! Diagnostics for Qingzhou: the event log, rotating log files, the sanitizer, the sing-box console log buffer, the
//! diagnostic bundle and the port-exhaustion evidence.
//!
//! Everything here is plain logic and file I/O; nothing calls an operating-system API directly. Time always comes from
//! an injected [`Clock`]. Library code never unwraps, expects or panics; panics raised by callbacks the caller supplies
//! (subscribers, name lookups, start/stop functions) are caught where they could otherwise take a component down.
//!
//! | module | ported from (C#) |
//! |---|---|
//! | [`events`] | `Diagnostics/EventLog.cs` |
//! | [`rotating`] | `Diagnostics/RotatingFile.cs` |
//! | [`sanitize`] | `Diagnostics/Sanitizer.cs` (generalised, see the module docs) |
//! | [`logline`] | `Diagnostics/LogLine.cs`, `Diagnostics/Friendly.cs` |
//! | [`corelog`] | `Diagnostics/CoreLog.cs` |
//! | [`bundle`] | `AppHost.ExportDiagnostics` |
//! | [`ports`] | `Diagnostics/PortUsage.cs` (`IpTables`, `PortUsage`, `PortEventThrottle`, `PortEventGate`) |
//! | [`keeper`] | `Diagnostics/PortUsage.cs` (`SubscriptionKeeper`) |

pub mod bundle;
pub mod clock;
pub mod corelog;
pub mod events;
pub mod keeper;
pub mod logline;
pub mod ports;
pub mod rotating;
pub mod sanitize;

pub use bundle::{
    BundleError, BundleInput, ConfigSnapshot, LineSummary, VersionInfo, export_bundle, write_bundle,
};
pub use clock::{Clock, FakeClock, SystemClock};
pub use corelog::{CoreLog, CoreLogHooks, CoreLogOptions};
pub use events::{EventEntry, EventLevel, EventLog, EventLogOptions, SubscriptionId};
pub use keeper::SubscriptionKeeper;
pub use logline::{ActivityEntry, ActivityKind, CoreLevel};
pub use ports::{
    PortEventGate, PortEventThrottle, PortRow, PortSnapshot, ProgramPorts, TableLayout,
};
pub use rotating::RotatingFile;
pub use sanitize::{Sanitizer, Scope, SensitiveKind};
