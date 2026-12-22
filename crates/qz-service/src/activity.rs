//! The activity record: entries of qz-diag's event log, numbered and kept for paging.
//!
//! The event log writes every entry twice: fully sanitized to `events.jsonl`, and with server
//! addresses kept for the local interface. The second copy arrives here through a subscription,
//! gets a sequence number, has the machine's real address masked and is pushed to the clients.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use qz_diag::{EventEntry, EventLevel};
use qz_proto::limits::MAX_TEXT_CHARS;
use qz_proto::{ActivityEntry, ActivityKind, ActivityPage, Event, Level};

use crate::broadcast::Broadcaster;
use crate::util::{lock, mask_real_ips, offset_to_proto, one_line};

/// Event kinds the service writes itself (the engine's are listed in `engine-mapping.md`).
pub(crate) mod kinds {
    /// The service started.
    pub const APP_START: &str = "app-start";
    /// Recovery after an unclean exit.
    pub const RECOVERY: &str = "recovery";
    /// Lines imported.
    pub const LINES_IMPORTED: &str = "lines-imported";
    /// Lines renamed, deleted, reordered, check settings changed.
    pub const LINES_CHANGED: &str = "lines-changed";
    /// A subscription updated or failed.
    pub const SUBSCRIPTION: &str = "subscription";
    /// Preferences or routing changed.
    pub const SETTINGS: &str = "settings";
    /// Rule sets updated or failed.
    pub const RULES: &str = "rules";
    /// An OpenVPN line ended for good while connected.
    pub const OPENVPN: &str = "openvpn";
    /// Port exhaustion (qz-diag's kind).
    pub const PORTS: &str = qz_diag::ports::EVENT_KIND;
    /// A diagnostics package was exported (qz-diag's kind).
    pub const DIAGNOSTICS: &str = qz_diag::bundle::DIAGNOSTICS_EVENT_KIND;
    /// A backup was exported.
    pub const BACKUP_EXPORTED: &str = "backup-exported";
    /// A backup was restored.
    pub const BACKUP_RESTORED: &str = "backup-restored";
    /// A restore was cut short (told at the next start).
    pub const RESTORE_INTERRUPTED: &str = "restore-interrupted";
    /// The restore progress marker could not be written (event log only).
    pub const RESTORE_MARKER: &str = "restore-marker";
}

/// How many entries are kept for paging.
pub(crate) const KEPT: usize = 1000;

fn level(l: EventLevel) -> Level {
    match l {
        EventLevel::Info => Level::Info,
        EventLevel::Ok => Level::Ok,
        EventLevel::Warn => Level::Warn,
        EventLevel::Danger => Level::Danger,
    }
}

/// The protocol kind of an event-log entry, or `None` when it does not belong on the activity page.
pub(crate) fn kind_of(entry: &EventEntry) -> Option<ActivityKind> {
    Some(match entry.kind.as_str() {
        "desired-exit" => ActivityKind::LineSelected,
        "network" => ActivityKind::NetworkChanged,
        "core-started" => {
            let restart = entry
                .data
                .as_ref()
                .and_then(|d| d.get("restart"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if restart {
                ActivityKind::Reconnected
            } else {
                ActivityKind::Connected
            }
        }
        "start-failed" => ActivityKind::ConnectFailed,
        "switch" => ActivityKind::LineSwitched,
        "switch-fallback" => ActivityKind::SwitchFallback,
        "self-heal" => ActivityKind::SelfHealed,
        "self-heal-failed" => ActivityKind::SelfHealFailed,
        "core-exit" => ActivityKind::CoreStopped,
        "reconnect" => ActivityKind::Reconnected,
        "stopped" => ActivityKind::Disconnected,
        "verify" => match entry.level {
            EventLevel::Danger => ActivityKind::CheckFailed,
            EventLevel::Warn => ActivityKind::CheckWarning,
            EventLevel::Info | EventLevel::Ok => ActivityKind::CheckPassed,
        },
        "alert" => ActivityKind::Alert,
        kinds::APP_START | kinds::RECOVERY => ActivityKind::AppStarted,
        kinds::LINES_IMPORTED => ActivityKind::LinesImported,
        crate::install::EVENT_KIND => ActivityKind::AppStarted,
        kinds::LINES_CHANGED => ActivityKind::LinesChanged,
        kinds::SUBSCRIPTION => ActivityKind::SubscriptionUpdated,
        kinds::SETTINGS => ActivityKind::SettingsChanged,
        kinds::RULES => ActivityKind::RulesUpdated,
        kinds::OPENVPN => ActivityKind::CheckFailed,
        kinds::PORTS => ActivityKind::PortsExhausted,
        kinds::DIAGNOSTICS => ActivityKind::DiagnosticsExported,
        kinds::BACKUP_EXPORTED => ActivityKind::BackupExported,
        kinds::BACKUP_RESTORED => ActivityKind::BackupRestored,
        kinds::RESTORE_INTERRUPTED => ActivityKind::RestoreInterrupted,
        _ => return None,
    })
}

/// Numbered activity entries, newest last.
#[derive(Debug)]
pub(crate) struct ActivityLog {
    entries: Mutex<(u64, VecDeque<ActivityEntry>)>,
    real_ips: Arc<Mutex<Vec<String>>>,
    clients: Arc<Broadcaster>,
}

impl ActivityLog {
    pub fn new(real_ips: Arc<Mutex<Vec<String>>>, clients: Arc<Broadcaster>) -> Self {
        Self {
            entries: Mutex::new((0, VecDeque::new())),
            real_ips,
            clients,
        }
    }

    /// Takes one event-log entry (the interface copy).
    pub fn record(&self, entry: &EventEntry) {
        let Some(kind) = kind_of(entry) else {
            return;
        };
        let real = lock(&self.real_ips).clone();
        let message = one_line(
            &mask_real_ips(&entry.message, &real),
            MAX_TEXT_CHARS,
            "（无说明）",
        );
        let item = {
            let mut g = lock(&self.entries);
            g.0 += 1;
            let item = ActivityEntry {
                seq: g.0,
                at: offset_to_proto(entry.at),
                kind,
                level: level(entry.level),
                message,
            };
            g.1.push_back(item.clone());
            while g.1.len() > KEPT {
                g.1.pop_front();
            }
            item
        };
        self.clients.event(Event::Activity { entry: item });
    }

    /// A page, newest first.
    pub fn page(&self, before: Option<u64>, limit: u32, kinds: &[ActivityKind]) -> ActivityPage {
        let g = lock(&self.entries);
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut matching =
            g.1.iter()
                .rev()
                .filter(|e| before.is_none_or(|b| e.seq < b))
                .filter(|e| kinds.is_empty() || kinds.contains(&e.kind));
        let entries: Vec<ActivityEntry> = matching.by_ref().take(limit).cloned().collect();
        let more = matching.next().is_some();
        let next_before = if more {
            entries.last().map(|e| e.seq)
        } else {
            None
        };
        ActivityPage {
            entries,
            next_before,
        }
    }
}

/// The engine's event sink: qz-diag's event log.
pub(crate) struct EngineEvents(pub Arc<qz_diag::EventLog>);

impl std::fmt::Debug for EngineEvents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EngineEvents")
    }
}

impl qz_engine::session::EventSink for EngineEvents {
    fn write(
        &self,
        kind: &str,
        message: &str,
        data: Option<serde_json::Value>,
        level: qz_engine::session::EventLevel,
    ) {
        let level = match level {
            qz_engine::session::EventLevel::Info => EventLevel::Info,
            qz_engine::session::EventLevel::Ok => EventLevel::Ok,
            qz_engine::session::EventLevel::Warn => EventLevel::Warn,
            qz_engine::session::EventLevel::Danger => EventLevel::Danger,
        };
        let _ = self.0.write(kind, message, data, level);
    }
}
