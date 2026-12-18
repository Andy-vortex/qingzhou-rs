//! Program names on the routing lists, checked against this machine.
//!
//! * **Suggestions** (`get_routing_suggestions`): when AweSun is installed and its program names
//!   are not on the direct list yet, the service suggests adding them. It never adds them itself;
//!   the interface does with `set_routing` once the user agrees.
//! * **Spelling** (before every core start, in the configuration builder): the core matches
//!   program names with case, so every listed name that runs under another spelling is changed to
//!   that spelling, stored, announced (`routing_changed`) and recorded in the activity log.
//! * **Location**: a name added by hand that is running from the Windows directory or a network
//!   location is refused; one that is not running (or whose location is unknown) is accepted and
//!   marked "location not checked" until it is seen running from a local disk. Before every core
//!   start all names are checked again, and a name running from the Windows directory or a
//!   network location is left out of that configuration, with an alert.
//!
//! The marks are kept in `program-checks.json` in the data directory.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use qz_diag::EventLevel;
use qz_proto::{
    ErrorCode, ErrorInfo, Event, Level, Response, Routing, RoutingSuggestion, SuggestionKind,
};
use serde::{Deserialize, Serialize};

use crate::activity::kinds;
use crate::core::ProgramNote;
use crate::deps::{NameState, ProgramPlace};
use crate::hub::Hub;
use crate::text;
use crate::util::lock;

/// File in the data directory.
pub(crate) const FILE: &str = "program-checks.json";
/// Upper bound for one round of system checks.
const CHECK_LIMIT: Duration = Duration::from_secs(5);

#[derive(Serialize, Deserialize, Default)]
struct ChecksFile {
    #[serde(default)]
    unchecked: Vec<String>,
}

/// The "location not checked" marks and what the last start left out.
#[derive(Debug)]
pub(crate) struct ProgramChecks {
    path: PathBuf,
    unchecked: Mutex<Vec<String>>,
    last_skipped: Mutex<Vec<(String, ProgramPlace)>>,
    /// Programs cut off at the last build of this connection (`None`: none built yet).
    last_blocked: Mutex<Option<Vec<crate::core::BlockedProgram>>>,
}

impl ProgramChecks {
    pub fn load(dir: &Path) -> Self {
        let path = dir.join(FILE);
        let unchecked = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<ChecksFile>(&b).ok())
            .map(|f| f.unchecked)
            .unwrap_or_default();
        Self {
            path,
            unchecked: Mutex::new(unchecked),
            last_skipped: Mutex::new(Vec::new()),
            last_blocked: Mutex::new(None),
        }
    }

    fn save(&self, list: &[String]) {
        let file = ChecksFile {
            unchecked: list.to_vec(),
        };
        if let Ok(bytes) = serde_json::to_vec(&file) {
            let tmp = self.path.with_extension("json.tmp");
            if std::fs::write(&tmp, bytes).is_ok() && std::fs::rename(&tmp, &self.path).is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }

    /// Replaces the marks; returns whether they changed.
    fn set(&self, mut list: Vec<String>) -> bool {
        list.sort_by_key(|n| n.to_lowercase());
        list.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        let mut current = lock(&self.unchecked);
        if *current == list {
            return false;
        }
        self.save(&list);
        *current = list;
        true
    }

    fn get(&self) -> Vec<String> {
        lock(&self.unchecked).clone()
    }
}

fn place_text(place: ProgramPlace) -> &'static str {
    match place {
        ProgramPlace::Windows => text::PLACE_WINDOWS,
        ProgramPlace::Network => text::PLACE_NETWORK,
        ProgramPlace::Local | ProgramPlace::Unknown => text::PLACE_UNKNOWN,
    }
}

/// Runs a blocking system check off the async threads, within [`CHECK_LIMIT`].
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::time::timeout(CHECK_LIMIT, tokio::task::spawn_blocking(f))
        .await
        .ok()?
        .ok()
}

impl Hub {
    /// The routing as the protocol shows it, with the names whose location is not checked.
    pub(crate) fn routing_view(&self) -> Routing {
        let r = self.store.routing();
        let program_line_states = r
            .routing
            .program_lines
            .iter()
            .map(|p| {
                let problem =
                    crate::core::program_line_problem(&self.store, &self.unresolved, &p.line_id);
                qz_proto::ProgramLineState {
                    program: p.program.clone(),
                    status: problem
                        .as_ref()
                        .map_or(qz_proto::ProgramLineStatus::Usable, |(s, _)| *s),
                    reason: problem.map(|(_, why)| why),
                }
            })
            .collect();
        let listed: Vec<String> = r
            .routing
            .direct_programs
            .iter()
            .cloned()
            .chain(r.routing.program_lines.iter().map(|p| p.program.clone()))
            .collect();
        let unchecked = self
            .program_checks
            .get()
            .into_iter()
            .filter_map(|u| listed.iter().find(|n| n.eq_ignore_ascii_case(&u)).cloned())
            .collect();
        Routing {
            revision: r.revision,
            direct_programs: r.routing.direct_programs,
            program_lines: r
                .routing
                .program_lines
                .into_iter()
                .filter_map(|p| {
                    Some(qz_proto::ProgramLine {
                        program: p.program,
                        line_id: qz_proto::LineId::new(p.line_id.as_str()).ok()?,
                    })
                })
                .collect(),
            unchecked_programs: unchecked,
            program_line_states,
        }
    }

    pub(crate) fn announce_routing(&self) {
        self.clients.event(Event::RoutingChanged {
            routing: self.routing_view(),
        });
    }

    /// `get_routing_suggestions`.
    pub(crate) async fn routing_suggestions(&self) -> Result<Response, ErrorInfo> {
        let names = self.deps.names.clone();
        let found = blocking(move || names.awesun()).await;
        let Some(Ok(Some(programs))) = found else {
            return Ok(Response::RoutingSuggestions {
                suggestions: Vec::new(),
                groups: program_groups(),
            });
        };
        let routing = self.store.routing().routing;
        let listed: Vec<&String> = routing
            .direct_programs
            .iter()
            .chain(routing.program_lines.iter().map(|p| &p.program))
            .collect();
        let mut missing: Vec<String> = Vec::new();
        for name in programs {
            // A name already listed in another spelling is corrected before the next start; one
            // listed twice in two spellings cannot be added (the lists ignore case).
            let listed_already = listed.iter().any(|l| l.eq_ignore_ascii_case(&name));
            let duplicate = missing.iter().any(|m| m.eq_ignore_ascii_case(&name));
            if !listed_already && !duplicate && qz_config::is_program(&name) {
                missing.push(name);
            }
        }
        let suggestions = if missing.is_empty() {
            Vec::new()
        } else {
            vec![RoutingSuggestion {
                kind: SuggestionKind::Awesun,
                programs: missing,
            }]
        };
        Ok(Response::RoutingSuggestions {
            suggestions,
            groups: program_groups(),
        })
    }

    /// Checks the names an update adds: refuses names running from the Windows directory or a
    /// network location; returns the marks to keep afterwards.
    pub(crate) async fn check_added_programs(
        &self,
        before: &[String],
        after: &[String],
    ) -> Result<Vec<String>, ErrorInfo> {
        let added: Vec<String> = after
            .iter()
            .filter(|n| !before.iter().any(|b| b.eq_ignore_ascii_case(n)))
            .cloned()
            .collect();
        let mut unchecked: Vec<String> = self
            .program_checks
            .get()
            .into_iter()
            .filter(|u| after.iter().any(|n| n.eq_ignore_ascii_case(u)))
            .collect();
        if added.is_empty() {
            return Ok(unchecked);
        }
        let names = self.deps.names.clone();
        let query = added.clone();
        let found = blocking(move || names.locations(&query)).await;
        let found = match found {
            Some(Ok(list)) => list,
            // The check itself failed: nothing is known about the new names.
            _ => added
                .iter()
                .map(|n| (n.clone(), NameState::Running(ProgramPlace::Unknown)))
                .collect(),
        };
        for (name, state) in found {
            match state {
                NameState::Running(place @ (ProgramPlace::Windows | ProgramPlace::Network)) => {
                    return Err(ErrorInfo::with_message(
                        ErrorCode::InvalidArgument,
                        text::program_refused(&name, place_text(place)),
                    ));
                }
                NameState::Running(ProgramPlace::Local) => {}
                NameState::NotRunning | NameState::Running(ProgramPlace::Unknown) => {
                    unchecked.push(name);
                }
            }
        }
        Ok(unchecked)
    }

    pub(crate) fn set_unchecked_programs(&self, list: Vec<String>) -> bool {
        self.program_checks.set(list)
    }

    /// Reports what the program check before a start found.
    pub(crate) fn program_note(&self, note: ProgramNote) {
        if let Some(blocked) = note.blocked {
            self.blocked_note(blocked);
            return;
        }
        let mut routing_changed = false;
        for (old, new) in &note.corrected {
            self.event(
                kinds::SETTINGS,
                &text::program_case_corrected(old, new),
                EventLevel::Info,
            );
            routing_changed = true;
        }
        let current = self.program_checks.get();
        let mut keep: Vec<String> = current
            .iter()
            .filter(|u| {
                !note.verified.iter().any(|v| v.eq_ignore_ascii_case(u))
                    && !note.skipped.iter().any(|(s, _)| s.eq_ignore_ascii_case(u))
            })
            .cloned()
            .collect();
        // A corrected name keeps its mark under the new spelling.
        for (old, new) in &note.corrected {
            for k in &mut keep {
                if k == old {
                    k.clone_from(new);
                }
            }
        }
        if self.program_checks.set(keep) {
            routing_changed = true;
        }
        if routing_changed {
            self.announce_routing();
            self.publish_status();
        }
        let mut last = lock(&self.program_checks.last_skipped);
        if note.skipped != *last {
            if !note.skipped.is_empty() {
                let list: Vec<String> = note
                    .skipped
                    .iter()
                    .map(|(n, p)| text::program_skipped_item(n, place_text(*p)))
                    .collect();
                let message = text::programs_skipped(&list.join("；"));
                self.event(kinds::SETTINGS, &message, EventLevel::Warn);
                self.alert(
                    "PROGRAM_SKIPPED",
                    Level::Warn,
                    text::PROGRAMS_SKIPPED_TITLE,
                    &message,
                    None,
                );
            }
            last.clone_from(&note.skipped);
        }
    }
}

/// Starts the loop that reports program checks.
pub(crate) fn spawn_note_loop(
    hub: &Arc<Hub>,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<ProgramNote>,
    tasks: &mut tokio::task::JoinSet<()>,
) {
    let hub = hub.clone();
    let stop = hub.shutdown.clone();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                note = rx.recv() => match note {
                    Some(note) => hub.program_note(note),
                    None => break,
                },
            }
        }
    });
}

impl Hub {
    /// A new connection starts: programs cut off before are alerted again if still cut off.
    pub(crate) fn connection_starts(&self) {
        *lock(&self.program_checks.last_blocked) = None;
    }

    /// One alert for the programs a configuration cut off, unless this connection was already
    /// told about the same ones.
    fn blocked_note(&self, blocked: Vec<crate::core::BlockedProgram>) {
        let mut last = lock(&self.program_checks.last_blocked);
        if last.as_ref() == Some(&blocked) {
            return;
        }
        *last = Some(blocked.clone());
        drop(last);
        if blocked.is_empty() {
            return;
        }
        let items: Vec<(String, String, String)> = blocked
            .iter()
            .map(|b| (b.program.clone(), b.line_name.clone(), b.reason.clone()))
            .collect();
        let line_id = match blocked.as_slice() {
            [first, rest @ ..] if rest.iter().all(|b| b.line_id == first.line_id) => {
                qz_proto::LineId::new(&first.line_id).ok()
            }
            _ => None,
        };
        self.alert(
            "PROGRAM_BLOCKED",
            Level::Warn,
            text::PROGRAMS_BLOCKED_TITLE,
            &text::programs_blocked(&items),
            line_id,
        );
        // The routing page shows the states too.
        self.announce_routing();
    }
}

/// The program groups the interface can offer whether or not they were detected: AweSun, with
/// the file names of all its binaries that must reach the vendor directly (the same names the
/// earlier version added with "添加向日葵").
fn program_groups() -> Vec<RoutingSuggestion> {
    vec![RoutingSuggestion {
        kind: SuggestionKind::Awesun,
        programs: qz_winsys::program_names::AWESUN_PROGRAMS
            .iter()
            .map(|p| (*p).to_owned())
            .collect(),
    }]
}
