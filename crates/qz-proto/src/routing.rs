//! Per-program routing: programs that always go direct, programs pinned to a line, and the list
//! of running programs offered when adding one.
//!
//! Programs are identified by their executable file name only (`example.exe`), compared without
//! regard to case, as Windows does. Routing is read and replaced as a whole.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::ids::LineId;
use crate::limits::{MAX_PROGRAM_CHARS, MAX_PROGRAMS, MAX_RUNNING_PROGRAMS};
use crate::validate::{Problem, TextRule, Validate, ValidationError, nested, text};

/// A program that always uses one particular line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ProgramLine {
    /// Program file name, such as `example.exe`.
    pub program: String,
    /// The line it uses. When that line is unavailable the program gets no connection; it is
    /// never moved to another line.
    pub line_id: LineId,
}

impl Validate for ProgramLine {
    fn validate(&self) -> Result<(), ValidationError> {
        program("program", &self.program)?;
        nested("line_id", &self.line_id)
    }
}

/// Characters Windows does not allow in file names, plus path separators.
const FORBIDDEN_IN_PROGRAM: [char; 9] = ['\\', '/', ':', '*', '?', '"', '<', '>', '|'];

/// Checks a program file name: one to 128 characters, no directories, no characters Windows
/// forbids in file names, no control or bidirectional characters.
fn program(field: &str, value: &str) -> Result<(), ValidationError> {
    text(field, value, TextRule::required(MAX_PROGRAM_CHARS))?;
    if value.contains(FORBIDDEN_IN_PROGRAM) || value.trim() != value {
        return Err(
            ValidationError::new(Problem::Invalid("must be a bare program file name")).at(field),
        );
    }
    Ok(())
}

fn program_list(field: &str, programs: &[String], max: usize) -> Result<(), ValidationError> {
    if programs.len() > max {
        return Err(ValidationError::new(Problem::TooMany {
            max,
            actual: programs.len(),
        })
        .at(field));
    }
    let mut seen = HashSet::new();
    for (index, name) in programs.iter().enumerate() {
        program("", name).map_err(|e| ValidationError::new(e.problem).at_index(index).at(field))?;
        if !seen.insert(name.to_lowercase()) {
            return Err(ValidationError::new(Problem::Duplicate)
                .at_index(index)
                .at(field));
        }
    }
    Ok(())
}

fn program_line_list(field: &str, entries: &[ProgramLine]) -> Result<(), ValidationError> {
    if entries.len() > MAX_PROGRAMS {
        return Err(ValidationError::new(Problem::TooMany {
            max: MAX_PROGRAMS,
            actual: entries.len(),
        })
        .at(field));
    }
    let mut seen = HashSet::new();
    for (index, entry) in entries.iter().enumerate() {
        entry.validate().map_err(|e| e.at_index(index).at(field))?;
        if !seen.insert(entry.program.to_lowercase()) {
            return Err(ValidationError::new(Problem::Duplicate)
                .at_index(index)
                .at(field));
        }
    }
    Ok(())
}

/// A program may be either direct or pinned to a line, not both.
fn no_overlap(direct: &[String], pinned: &[ProgramLine]) -> Result<(), ValidationError> {
    let direct: HashSet<String> = direct.iter().map(|p| p.to_lowercase()).collect();
    for (index, entry) in pinned.iter().enumerate() {
        if direct.contains(&entry.program.to_lowercase()) {
            return Err(ValidationError::new(Problem::Invalid(
                "a program cannot be both direct and pinned to a line",
            ))
            .at_index(index)
            .at("program_lines"));
        }
    }
    Ok(())
}

/// The routing rules as stored by the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Routing {
    /// Increases with every change. Pass it back as `base_revision` to detect concurrent edits.
    pub revision: u64,
    /// Programs whose traffic always goes direct, with the real address.
    pub direct_programs: Vec<String>,
    /// Programs whose traffic always uses one particular line.
    pub program_lines: Vec<ProgramLine>,
    /// Names on either list whose location could not be checked when they were added (not
    /// running then, or its location unknown). The interface marks them ("位置未核对"); the
    /// service checks every name again before each connection.
    #[serde(default)]
    pub unchecked_programs: Vec<String>,
    /// The state of each entry of `program_lines`, in the same order (filled by the service; empty
    /// from older services). The routing page marks the entries whose line cannot be used now.
    #[serde(default)]
    pub program_line_states: Vec<ProgramLineState>,
}

/// Whether a program's line can be used now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ProgramLineStatus {
    /// The line can be used.
    Usable,
    /// The line no longer exists.
    Deleted,
    /// The line exists but cannot be used now; `reason` says why. While connected the program
    /// gets no connection (it is never moved to another line).
    Unavailable,
}

/// The state of one `program_lines` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ProgramLineState {
    /// The program (as in `program_lines`).
    pub program: String,
    /// The state.
    pub status: ProgramLineStatus,
    /// For `unavailable` (and `deleted`): one sentence for the user.
    pub reason: Option<String>,
}

impl Validate for ProgramLineState {
    fn validate(&self) -> Result<(), ValidationError> {
        program("program", &self.program)?;
        crate::validate::opt_text(
            "reason",
            self.reason.as_ref(),
            TextRule::line(crate::limits::MAX_TEXT_CHARS),
        )
    }
}

impl Validate for Routing {
    fn validate(&self) -> Result<(), ValidationError> {
        program_list("direct_programs", &self.direct_programs, MAX_PROGRAMS)?;
        program_line_list("program_lines", &self.program_lines)?;
        program_list(
            "unchecked_programs",
            &self.unchecked_programs,
            MAX_PROGRAMS * 2,
        )?;
        crate::validate::list(
            "program_line_states",
            &self.program_line_states,
            MAX_PROGRAMS,
        )?;
        no_overlap(&self.direct_programs, &self.program_lines)
    }
}

/// New routing rules, replacing the stored ones as a whole. Changes apply at the next
/// connection (including automatic reconnects).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct RoutingUpdate {
    /// When present, the change is refused with `conflict` unless the stored revision equals it.
    pub base_revision: Option<u64>,
    /// See [`Routing::direct_programs`].
    pub direct_programs: Vec<String>,
    /// See [`Routing::program_lines`]. Every line must exist (checked by the service).
    pub program_lines: Vec<ProgramLine>,
}

impl Validate for RoutingUpdate {
    fn validate(&self) -> Result<(), ValidationError> {
        program_list("direct_programs", &self.direct_programs, MAX_PROGRAMS)?;
        program_line_list("program_lines", &self.program_lines)?;
        no_overlap(&self.direct_programs, &self.program_lines)
    }
}

/// Programs running now, for the "add program" menu: executable file names only, without
/// duplicates (ignoring case), sorted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct RunningPrograms {
    /// File names such as `example.exe`.
    pub programs: Vec<String>,
    /// More programs were running than [`MAX_RUNNING_PROGRAMS`]; the rest were left out.
    pub truncated: bool,
}

impl Validate for RunningPrograms {
    fn validate(&self) -> Result<(), ValidationError> {
        program_list("programs", &self.programs, MAX_RUNNING_PROGRAMS)
    }
}

/// What a routing suggestion is about; the interface words it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SuggestionKind {
    /// The AweSun remote-control client is installed; its programs should go direct (its own
    /// protocol cannot be recognised by address). The interface shows "检测到向日葵".
    Awesun,
}

/// Programs the service suggests adding to the direct list. Never applied by the service:
/// the interface adds them with `set_routing` once the user agrees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct RoutingSuggestion {
    /// What it is about.
    pub kind: SuggestionKind,
    /// Program file names to add, spelled exactly as given (the core matches names with case).
    pub programs: Vec<String>,
}

impl Validate for RoutingSuggestion {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.programs.is_empty() {
            return Err(ValidationError::new(Problem::Empty).at("programs"));
        }
        program_list("programs", &self.programs, 8)
    }
}
