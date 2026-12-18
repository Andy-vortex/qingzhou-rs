//! Who may do what: the only place access decisions are made.
//!
//! The pipe admits SYSTEM, elevated administrators and every interactive account of the computer
//! (qz-winsvc). The service then decides per account:
//!
//! * **Manager.** The first account whose request to set Qingzhou up succeeds becomes the
//!   manager: confirming an import, connecting, choosing a line, changing a line (name, deletion,
//!   order, pin, verification, parameters), refreshing or removing a subscription, changing the
//!   routing, the settings or shared control ([`establishes_manager`]). Merely opening and
//!   closing an interface (status, disconnect, quit) and checks or housekeeping never do, and a
//!   request that fails never does. Its SID is kept in the data directory (`access.json`).
//! * **Full access:** the manager; elevated administrators; SYSTEM; and every account while the
//!   manager allows it ("允许这台电脑上的其他账户控制轻舟", off by default, changed with
//!   `set_shared_control` by an account with full access). Before there is a manager every
//!   account has full access (one of them is about to become the manager).
//! * **Guests:** every other account. A guest may complete the handshake and ask `ping`,
//!   `get_status` (reduced to the connection stage) and `get_access`; everything else is refused
//!   with `not_authorized` (application details, diagnostics, chunks of a diagnostics package
//!   even with a guessed id, ...). Guests receive no events except reduced status snapshots and
//!   their own `access_changed`, and never the kept alert ([`visible_event`] is the single
//!   filter every pushed event goes through).
//!
//! Decisions are made per request and per pushed event from the current state, so changing
//! the setting (or a manager being established or replaced) applies at once to connections
//! already open. Each connection whose access really changed receives `access_changed` with
//! its new access, and every connection gets the status again (it differs by access).
//!
//! **Taking over.** `take_over_management`, allowed only from an elevated administrator's
//! interface (not SYSTEM), records the asking account as the manager; shared control stays as
//! it was. From then on that account is the manager without elevation too. This is the way to
//! hand Qingzhou to another account, for example after the manager account was removed: run the
//! interface once as administrator and take over.
//!
//! **A damaged or unreadable `access.json`** is treated more strictly than a missing one: only
//! elevated administrators and SYSTEM have full access until an elevated administrator's
//! set-up request succeeds (or it takes over), which makes that administrator the manager again
//! (and the setting starts off). Treating it as "no manager yet" would let whoever acts first
//! after the damage take over; the data directory is writable by administrators only, so this
//! mainly guards against a corrupted file, not an attacker.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use qz_proto::{
    AccessInfo, AccessLevel, ErrorCode, ErrorInfo, Event, Request, StatusSnapshot, SwitchMode,
};
use serde::{Deserialize, Serialize};

use crate::util::lock;

/// SID of the LocalSystem account.
pub(crate) const SYSTEM_SID: &str = "S-1-5-18";
/// File in the data directory.
pub(crate) const ACCESS_FILE: &str = "access.json";
const FORMAT: u32 = 1;

/// The account behind a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Caller {
    /// User SID, as text.
    pub sid: String,
    /// The connection's token is elevated.
    pub elevated: bool,
}

impl Caller {
    fn privileged(&self) -> bool {
        self.elevated || self.sid == SYSTEM_SID
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Manager {
    /// No account manages Qingzhou yet.
    Unset,
    /// This SID does.
    Set(String),
    /// The record could not be read: only privileged accounts until one of them acts.
    Unknown,
}

#[derive(Serialize, Deserialize)]
struct AccessFile {
    format: u32,
    #[serde(default)]
    manager: Option<String>,
    #[serde(default)]
    shared_control: bool,
}

fn sid_ok(sid: &str) -> bool {
    sid.len() <= 184
        && sid.starts_with("S-1-")
        && sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
}

#[derive(Debug)]
struct State {
    manager: Manager,
    shared: bool,
}

/// The access state of the service.
#[derive(Debug)]
pub(crate) struct Access {
    path: PathBuf,
    state: Mutex<State>,
}

impl Access {
    /// Loads `access.json` from `dir`: missing means no manager yet; damaged means only
    /// privileged accounts (see the module documentation).
    pub fn load(dir: &Path) -> Self {
        let path = dir.join(ACCESS_FILE);
        let unknown = State {
            manager: Manager::Unknown,
            shared: false,
        };
        let state = match std::fs::read(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State {
                manager: Manager::Unset,
                shared: false,
            },
            Err(_) => unknown,
            Ok(bytes) => match serde_json::from_slice::<AccessFile>(&bytes) {
                Ok(f) if f.format == FORMAT => match f.manager {
                    None => State {
                        manager: Manager::Unset,
                        shared: f.shared_control,
                    },
                    Some(sid) if sid_ok(&sid) => State {
                        manager: Manager::Set(sid),
                        shared: f.shared_control,
                    },
                    Some(_) => unknown,
                },
                _ => unknown,
            },
        };
        Self {
            path,
            state: Mutex::new(state),
        }
    }

    fn save(&self, state: &State) -> Result<(), ErrorInfo> {
        let file = AccessFile {
            format: FORMAT,
            manager: match &state.manager {
                Manager::Set(s) => Some(s.clone()),
                _ => None,
            },
            shared_control: state.shared,
        };
        let bytes = serde_json::to_vec(&file).map_err(|_| ErrorInfo::new(ErrorCode::Internal))?;
        let tmp = self.path.with_extension("json.tmp");
        let written = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, &self.path)
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err(ErrorInfo::new(ErrorCode::IoError));
        }
        Ok(())
    }

    /// The access of `caller` now.
    pub fn level(&self, caller: &Caller) -> AccessLevel {
        level_of(&lock(&self.state), caller)
    }

    /// Whether a manager is recorded, and whether shared control is on.
    pub fn summary(&self) -> (bool, bool) {
        let s = lock(&self.state);
        (matches!(s.manager, Manager::Set(_)), s.shared)
    }

    /// What `get_access` answers.
    pub fn info(&self, caller: &Caller) -> AccessInfo {
        let s = lock(&self.state);
        AccessInfo {
            level: level_of(&s, caller),
            managed: matches!(s.manager, Manager::Set(_)),
            shared_control: s.shared,
        }
    }

    /// Decides whether `caller` may make `request`. Changes nothing: a manager is recorded
    /// only once a request has succeeded ([`Access::succeeded`]).
    pub fn authorize(&self, caller: &Caller, request: &Request) -> Result<(), ErrorInfo> {
        let s = lock(&self.state);
        if matches!(request, Request::TakeOverManagement) {
            return if caller.elevated && caller.sid != SYSTEM_SID {
                Ok(())
            } else {
                Err(ErrorInfo::with_message(
                    ErrorCode::NotAuthorized,
                    crate::text::TAKE_OVER_NEEDS_ADMIN,
                ))
            };
        }
        match level_of(&s, caller) {
            AccessLevel::Full => Ok(()),
            AccessLevel::Guest if guest_may(request) => Ok(()),
            AccessLevel::Guest => Err(ErrorInfo::new(ErrorCode::NotAuthorized)),
        }
    }

    /// Called after `request` from `caller` succeeded. While no manager is recorded, a request
    /// that sets Qingzhou up ([`establishes_manager`]) makes its account the manager (SYSTEM
    /// never becomes one); [`Request::TakeOverManagement`] always does. Returns whether the
    /// access state changed.
    pub fn succeeded(&self, caller: &Caller, claim: Claim) -> Result<bool, ErrorInfo> {
        let mut s = lock(&self.state);
        if caller.sid == SYSTEM_SID || level_of(&s, caller) != AccessLevel::Full {
            return Ok(false);
        }
        let unclaimed = matches!(s.manager, Manager::Unset | Manager::Unknown);
        let claims = match claim {
            Claim::None => false,
            Claim::IfUnclaimed => unclaimed,
            Claim::TakeOver => true,
        };
        if !claims {
            return Ok(false);
        }
        if s.manager == Manager::Set(caller.sid.clone()) {
            return Ok(false);
        }
        let next = State {
            manager: Manager::Set(caller.sid.clone()),
            shared: s.shared,
        };
        self.save(&next)?;
        *s = next;
        Ok(true)
    }

    /// Changes the shared-control setting (the caller was authorized already).
    pub fn set_shared(&self, allowed: bool) -> Result<(), ErrorInfo> {
        let mut s = lock(&self.state);
        let next = State {
            manager: s.manager.clone(),
            shared: allowed,
        };
        self.save(&next)?;
        *s = next;
        Ok(())
    }
}

fn level_of(s: &State, caller: &Caller) -> AccessLevel {
    if caller.privileged() {
        return AccessLevel::Full;
    }
    match &s.manager {
        Manager::Unset => AccessLevel::Full,
        Manager::Set(sid) if *sid == caller.sid || s.shared => AccessLevel::Full,
        Manager::Set(_) | Manager::Unknown => AccessLevel::Guest,
    }
}

/// The requests a guest may make.
pub(crate) fn guest_may(request: &Request) -> bool {
    matches!(
        request,
        Request::Ping | Request::GetStatus | Request::GetAccess
    )
}

/// What a successful request does to the manager record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Claim {
    /// Nothing.
    None,
    /// Makes the caller the manager when there is none.
    IfUnclaimed,
    /// Makes the caller the manager ([`Request::TakeOverManagement`]).
    TakeOver,
}

/// The [`Claim`] of a request.
pub(crate) fn claim_of(request: &Request) -> Claim {
    if matches!(request, Request::TakeOverManagement) {
        Claim::TakeOver
    } else if establishes_manager(request) {
        Claim::IfUnclaimed
    } else {
        Claim::None
    }
}

/// Whether a successful request establishes a manager when there is none: only requests that
/// set Qingzhou up (lines, routing, settings, connecting). Opening and closing an interface
/// (status, disconnect, quit), checks and housekeeping (verify, reconnect, core log, rule
/// updates, import previews) do not. Exhaustive on purpose: a new request type must be
/// classified here.
pub(crate) fn establishes_manager(request: &Request) -> bool {
    match request {
        Request::ConfirmImport(_)
        | Request::Connect
        | Request::SelectLine { .. }
        | Request::RenameLine { .. }
        | Request::DeleteLines { .. }
        | Request::ReorderLines { .. }
        | Request::SetLinePinned { .. }
        | Request::SetLineVerification { .. }
        | Request::SetLineParams(_)
        | Request::RefreshSubscriptions { .. }
        | Request::RemoveSubscription { .. }
        | Request::SetRouting(_)
        | Request::SetPreferences(_)
        | Request::SetSharedControl { .. }
        | Request::ConfirmRestore { .. }
        | Request::TakeOverManagement => true,
        Request::Ping
        | Request::GetStatus
        | Request::GetAppInfo
        | Request::ListLines
        | Request::GetRouting
        | Request::ListRunningPrograms
        | Request::GetPreferences
        | Request::ListActivity { .. }
        | Request::TailCoreLog { .. }
        | Request::ExportDiagnostics { .. }
        | Request::ReadDiagnosticsChunk { .. }
        | Request::GetAccess
        | Request::Disconnect
        | Request::ReconnectNow
        | Request::VerifyNow
        | Request::PreviewImport { .. }
        | Request::ClearCoreLog
        | Request::UpdateRules
        | Request::PrepareQuit
        | Request::GetRoutingSuggestions
        | Request::GetLineFingerprints { .. }
        | Request::RunSelfTest
        | Request::ExportBackup { .. }
        | Request::PreviewRestore { .. }
        | Request::GetLineParams { .. } => false,
    }
}

/// The status a guest sees: the stage (and in stage `failed` the reason), nothing else.
pub(crate) fn guest_status(full: &StatusSnapshot) -> StatusSnapshot {
    StatusSnapshot {
        stage: full.stage,
        health: qz_proto::Health::Gray,
        selected_line: None,
        active_line: None,
        previous_line: None,
        connected_since: None,
        checking: false,
        switch_mode: SwitchMode::Seamless,
        loaded_switch_mode: None,
        switching_seamless: false,
        last_switch_closed: None,
        verification: None,
        restart: None,
        line_retry: None,
        failure: full.failure,
        failure_detail: None,
        foreign_core: false,
        foreign_core_process: None,
        direct_program_count: 0,
        notices: Vec::new(),
        updated_at: full.updated_at,
    }
}

/// What of an event a client with `level` receives: everything with full access; a guest only
/// reduced status snapshots. Every pushed event goes through here.
pub(crate) fn visible_event(level: AccessLevel, event: &Event) -> Option<Event> {
    match level {
        AccessLevel::Full => Some(event.clone()),
        AccessLevel::Guest => match event {
            Event::Status { snapshot } => Some(Event::Status {
                snapshot: Box::new(guest_status(snapshot)),
            }),
            // Built for each connection from its own access (see `Broadcaster::access_changed`).
            Event::AccessChanged { .. } => Some(event.clone()),
            Event::Activity { .. }
            | Event::CoreLog { .. }
            | Event::LinesChanged { .. }
            | Event::RoutingChanged { .. }
            | Event::PreferencesChanged { .. }
            | Event::Alert { .. } => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(sid: &str, elevated: bool) -> Caller {
        Caller {
            sid: sid.to_owned(),
            elevated,
        }
    }

    fn dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "qz-service-unit-auth-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    const A: &str = "S-1-5-21-1000-1000-1000-1001";
    const B: &str = "S-1-5-21-1000-1000-1000-1002";

    #[test]
    fn the_first_set_up_change_establishes_the_manager_and_survives_a_restart() {
        let d = dir();
        let access = Access::load(&d);
        assert_eq!(access.level(&caller(B, false)), AccessLevel::Full);
        // Reading, disconnecting and quitting do not claim.
        for r in [
            Request::ListLines,
            Request::Disconnect,
            Request::PrepareQuit,
        ] {
            access.authorize(&caller(B, false), &r).unwrap();
            assert!(!access.succeeded(&caller(B, false), claim_of(&r)).unwrap());
        }
        assert!(!access.info(&caller(B, false)).managed);
        // Authorizing alone claims nothing; success does.
        access
            .authorize(&caller(A, false), &Request::Connect)
            .unwrap();
        assert!(!access.info(&caller(A, false)).managed);
        assert!(
            access
                .succeeded(&caller(A, false), Claim::IfUnclaimed)
                .unwrap()
        );
        assert_eq!(access.level(&caller(B, false)), AccessLevel::Guest);
        drop(access);
        let access = Access::load(&d);
        assert!(access.info(&caller(A, false)).managed);
        assert_eq!(access.level(&caller(A, false)), AccessLevel::Full);
        assert_eq!(access.level(&caller(B, false)), AccessLevel::Guest);
        assert_eq!(access.level(&caller(B, true)), AccessLevel::Full);
        assert_eq!(access.level(&caller(SYSTEM_SID, false)), AccessLevel::Full);
        access.set_shared(true).unwrap();
        assert_eq!(access.level(&caller(B, false)), AccessLevel::Full);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_an_elevated_administrator_takes_over() {
        let d = dir();
        let access = Access::load(&d);
        assert!(
            access
                .succeeded(&caller(A, false), Claim::IfUnclaimed)
                .unwrap()
        );
        access.set_shared(true).unwrap();
        for c in [
            caller(A, false),
            caller(B, false),
            caller(SYSTEM_SID, false),
        ] {
            assert!(access.authorize(&c, &Request::TakeOverManagement).is_err());
        }
        access
            .authorize(&caller(B, true), &Request::TakeOverManagement)
            .unwrap();
        assert!(access.succeeded(&caller(B, true), Claim::TakeOver).unwrap());
        // The setting stays; B is now the manager without elevation.
        assert!(access.info(&caller(B, false)).shared_control);
        access.set_shared(false).unwrap();
        assert_eq!(access.level(&caller(B, false)), AccessLevel::Full);
        assert_eq!(access.level(&caller(A, false)), AccessLevel::Guest);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_damaged_record_trusts_only_administrators_until_one_acts() {
        let d = dir();
        std::fs::write(d.join(ACCESS_FILE), b"{ damaged").unwrap();
        let access = Access::load(&d);
        assert_eq!(access.level(&caller(A, false)), AccessLevel::Guest);
        assert!(
            access
                .authorize(&caller(A, false), &Request::Connect)
                .is_err()
        );
        assert!(
            !access
                .succeeded(&caller(A, false), Claim::IfUnclaimed)
                .unwrap()
        );
        assert!(
            access
                .succeeded(&caller(B, true), Claim::IfUnclaimed)
                .unwrap()
        );
        assert_eq!(access.level(&caller(B, false)), AccessLevel::Full);
        assert_eq!(access.level(&caller(A, false)), AccessLevel::Guest);
        let _ = std::fs::remove_dir_all(&d);
    }
}
