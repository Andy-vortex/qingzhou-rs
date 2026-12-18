//! Conversions between the store's types (`qz-store`) and a backup's content. Pure functions:
//! the caller reads the store, calls these, and writes the store.
//!
//! Exporting: collect a [`StoreSnapshot`] (`Store::lines`, `Store::node` for each line,
//! `Store::subscriptions` with `Store::subscription_url`, `Store::selected_line`,
//! `Store::routing`, `Store::preferences`) and call [`content_from_store`].
//!
//! Restoring: [`restore_plan`] checks the content and merges it into a snapshot of the current
//! store; [`preview`] describes the result for the confirmation; the README lists the store
//! calls that apply it.

use std::collections::{BTreeMap, VecDeque};

use qz_node::{Node, NodeId, Origin};
use qz_proto::LineVerifyMode;
use qz_store::{
    DEFAULT_GRACE_MINUTES, ExitCheckMode, ExitCheckSetting, LineView, NewLine, Preferences,
    ProgramLine, Routing, SubscriptionUrl, SubscriptionView,
};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::content::{
    BackupContent, BackupLine, BackupRouting, BackupSettings, BackupSubscription, LineOrigin,
    LineSourceInfo, ProgramLineRef, SwitchMode, Theme,
};
use crate::envelope::BackupFile;
use crate::error::FieldError;
use crate::limits::{MAX_LINES, MAX_SUBSCRIPTIONS};
use crate::line::{body_from_node, draft_from_line};
use crate::validate::validate_content;

// ---------------------------------------------------------------------------------------------
// Single values
// ---------------------------------------------------------------------------------------------

/// A store exit check as the protocol's mode plus `via_relay`.
pub fn verification_from_store(setting: &ExitCheckSetting) -> (LineVerifyMode, bool) {
    let mode = match &setting.mode {
        ExitCheckMode::Learn => LineVerifyMode::Learn,
        ExitCheckMode::Fixed { exits } => LineVerifyMode::Fixed {
            exits: exits.clone(),
        },
        ExitCheckMode::FollowDomain {
            domain,
            grace_minutes,
        } => LineVerifyMode::FollowDomain {
            domain: domain.clone(),
            grace_minutes: Some(*grace_minutes),
        },
    };
    (mode, setting.via_relay)
}

/// A backup line's `verification` and `via_relay` as a store exit check (absent: `learn`, not a
/// relay; an absent grace period is [`DEFAULT_GRACE_MINUTES`]).
pub fn exit_check_from_backup(
    verification: Option<&LineVerifyMode>,
    via_relay: Option<bool>,
) -> ExitCheckSetting {
    let mode = match verification {
        None | Some(LineVerifyMode::Learn) => ExitCheckMode::Learn,
        Some(LineVerifyMode::Fixed { exits }) => ExitCheckMode::Fixed {
            exits: exits.clone(),
        },
        Some(LineVerifyMode::FollowDomain {
            domain,
            grace_minutes,
        }) => ExitCheckMode::FollowDomain {
            domain: domain.to_ascii_lowercase(),
            grace_minutes: grace_minutes.unwrap_or(DEFAULT_GRACE_MINUTES),
        },
    };
    ExitCheckSetting {
        mode,
        via_relay: via_relay.unwrap_or(false),
    }
}

/// One stored line (its view and the node with its secrets, `Store::node`) as a backup line.
/// `subscription` is the index of its subscription in the backup's `subscriptions`; `None`
/// writes it as a line of its own (origin manual or file).
pub fn line_from_store(view: &LineView, node: &Node, subscription: Option<usize>) -> BackupLine {
    let (verification, via_relay) = verification_from_store(&view.exit_check);
    let origin = match (&node.source.origin, subscription) {
        (_, Some(_)) => None,
        (Origin::File, None) => Some(LineOrigin::File),
        (Origin::Manual | Origin::Subscription { .. }, None) => Some(LineOrigin::Manual),
    };
    BackupLine {
        body: body_from_node(node),
        name: Some(node.name.as_str().to_owned()),
        verification: Some(verification),
        via_relay: Some(via_relay),
        pinned: Some(view.pinned),
        subscription,
        source: LineSourceInfo {
            origin,
            format: Some(node.source.format),
            base64_wrapped: Some(node.source.base64_wrapped),
        },
        name_edited: Some(view.name_edited),
        insecure_confirmed: Some(view.insecure_confirmed),
    }
}

/// One stored subscription with its URL.
pub fn subscription_from_store(
    view: &SubscriptionView,
    url: &SubscriptionUrl,
) -> BackupSubscription {
    BackupSubscription {
        name: view.name.clone(),
        url: Zeroizing::new(url.expose().to_owned()),
    }
}

/// The store's preferences, every field written.
pub fn settings_from_store(p: &Preferences) -> BackupSettings {
    BackupSettings {
        theme: Some(match p.theme {
            qz_store::Theme::System => Theme::System,
            qz_store::Theme::Light => Theme::Light,
            qz_store::Theme::Dark => Theme::Dark,
        }),
        close_to_tray: Some(p.close_to_tray),
        launch_at_login: Some(p.launch_at_login),
        connect_on_launch: Some(p.connect_on_launch),
        switch_mode: Some(match p.switch_mode {
            qz_store::SwitchMode::Hot => SwitchMode::Hot,
            qz_store::SwitchMode::Restart => SwitchMode::Restart,
        }),
        hide_after_connect: Some(p.hide_after_connect),
    }
}

/// `current` with the settings the backup holds put in (absent ones stay).
pub fn apply_settings(settings: &BackupSettings, current: &Preferences) -> Preferences {
    let mut p = current.clone();
    if let Some(t) = settings.theme {
        p.theme = match t {
            Theme::System => qz_store::Theme::System,
            Theme::Light => qz_store::Theme::Light,
            Theme::Dark => qz_store::Theme::Dark,
        };
    }
    if let Some(v) = settings.close_to_tray {
        p.close_to_tray = v;
    }
    if let Some(v) = settings.launch_at_login {
        p.launch_at_login = v;
    }
    if let Some(v) = settings.connect_on_launch {
        p.connect_on_launch = v;
    }
    if let Some(m) = settings.switch_mode {
        p.switch_mode = match m {
            SwitchMode::Hot => qz_store::SwitchMode::Hot,
            SwitchMode::Restart => qz_store::SwitchMode::Restart,
        };
    }
    if let Some(v) = settings.hide_after_connect {
        p.hide_after_connect = v;
    }
    p
}

/// The backup's routing with line indices replaced by the ids the restored lines have
/// (`line_ids[i]` is the id of `lines[i]`, `None` for a line that was skipped). Entries whose
/// line has no id are left out; [`restore_plan`] lists them in advance
/// ([`RestorePlan::skipped`]).
pub fn routing_to_store(routing: &BackupRouting, line_ids: &[Option<NodeId>]) -> Routing {
    Routing {
        direct_programs: routing.direct_programs.clone(),
        program_lines: routing
            .program_lines
            .iter()
            .filter_map(|p| {
                line_ids
                    .get(p.line)
                    .cloned()
                    .flatten()
                    .map(|line_id| ProgramLine {
                        program: p.program.clone(),
                        line_id,
                    })
            })
            .collect(),
    }
}

// ---------------------------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------------------------

/// One stored line: its view and, when its secrets are present, the complete node
/// (`Store::node`).
#[derive(Clone, Debug)]
pub struct StoreLine {
    /// `Store::lines` entry.
    pub view: LineView,
    /// `Store::node`; `None` when it failed (secrets missing or invalid).
    pub node: Option<Node>,
}

/// One stored subscription and its URL (`Store::subscription_url`, `None` when missing).
#[derive(Clone, Debug)]
pub struct StoreSubscription {
    /// `Store::subscriptions` entry.
    pub view: SubscriptionView,
    /// The URL.
    pub url: Option<SubscriptionUrl>,
}

/// What [`content_from_store`] reads.
#[derive(Clone, Debug)]
pub struct StoreSnapshot {
    /// Lines in display order.
    pub lines: Vec<StoreLine>,
    /// Subscriptions in order.
    pub subscriptions: Vec<StoreSubscription>,
    /// `Store::selected_line`.
    pub selected: Option<NodeId>,
    /// `Store::routing().routing`.
    pub routing: Routing,
    /// `Store::preferences().preferences`.
    pub preferences: Preferences,
}

/// What could not go into the backup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportReport {
    /// Names of lines left out because their secrets are missing or invalid.
    pub skipped_lines: Vec<String>,
    /// Names of lines left out because their parameters cannot be written in a form the import
    /// reads back (only lines with unusual parameters, such as a single text field longer than
    /// the import accepts).
    pub unrestorable_lines: Vec<String>,
    /// Names of lines that are in the backup but would come back slightly different (the
    /// differences are listed in the README).
    pub inexact_lines: Vec<String>,
    /// Names of subscriptions left out because their URL is missing; their lines are kept as
    /// lines of their own.
    pub subscriptions_without_url: Vec<String>,
    /// Programs whose line was left out; their assignment is left out too.
    pub dropped_programs: Vec<String>,
    /// The selected line was left out; the backup then says nothing about the selection.
    pub selection_dropped: bool,
}

/// The whole store as backup content (every part present; `ui` is the interface's part or
/// `None`). Lines whose secrets are missing, or that could not be read back, are left out and
/// reported, together with what pointed at them.
pub fn content_from_store(
    snapshot: &StoreSnapshot,
    ui: Option<Map<String, Value>>,
) -> (BackupContent, ExportReport) {
    let mut report = ExportReport::default();
    let mut subscriptions = Vec::new();
    let mut sub_index = Vec::new();
    for s in &snapshot.subscriptions {
        match &s.url {
            Some(url) => {
                sub_index.push((s.view.id.clone(), subscriptions.len()));
                subscriptions.push(subscription_from_store(&s.view, url));
            }
            None => report.subscriptions_without_url.push(s.view.name.clone()),
        }
    }
    let mut lines = Vec::new();
    let mut ids: Vec<NodeId> = Vec::new();
    for l in &snapshot.lines {
        let Some(node) = &l.node else {
            report.skipped_lines.push(l.view.name().to_owned());
            continue;
        };
        let subscription = l.view.subscription().and_then(|id| {
            sub_index
                .iter()
                .find(|(sid, _)| sid == id)
                .map(|(_, index)| *index)
        });
        let line = line_from_store(&l.view, node, subscription);
        // Every line is read back now, so a backup never holds a line that cannot be restored.
        match draft_from_line(&line, lines.len()) {
            Err(_) => {
                report.unrestorable_lines.push(l.view.name().to_owned());
                continue;
            }
            Ok(draft) => {
                if draft.spec != node.spec || draft.name != node.name {
                    report.inexact_lines.push(l.view.name().to_owned());
                }
            }
        }
        lines.push(line);
        ids.push(l.view.id.clone());
    }
    let index_of = |id: &NodeId| ids.iter().position(|x| x == id);
    let selected = match &snapshot.selected {
        None => Some(None),
        Some(id) => match index_of(id) {
            Some(i) => Some(Some(i)),
            None => {
                report.selection_dropped = true;
                None
            }
        },
    };
    let mut program_lines = Vec::new();
    for p in &snapshot.routing.program_lines {
        match index_of(&p.line_id) {
            Some(line) => program_lines.push(ProgramLineRef {
                program: p.program.clone(),
                line,
            }),
            None => report.dropped_programs.push(p.program.clone()),
        }
    }
    let content = BackupContent {
        lines: Some(lines),
        subscriptions: Some(subscriptions),
        selected,
        routing: Some(BackupRouting {
            direct_programs: snapshot.routing.direct_programs.clone(),
            program_lines,
        }),
        settings: Some(settings_from_store(&snapshot.preferences)),
        ui,
    };
    (content, report)
}

// ---------------------------------------------------------------------------------------------
// Restore
// ---------------------------------------------------------------------------------------------

/// What restoring does with one line of the backup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LineAction {
    /// A new line: `Store::add_lines`, or, for a subscription that is new as well,
    /// `Store::replace_subscription_lines`.
    Add,
    /// The same line as this existing one (same duplicate key, in the same place: a line added
    /// by hand, or the same subscription): `Store::replace_line`, which keeps its id, its
    /// position and the programs pinned to it.
    Update(NodeId),
    /// Left out; the sentence says why.
    Skip(String),
}

/// One line of the backup and what restoring does with it.
#[derive(Clone, Debug)]
pub struct RestoreLine {
    /// The line for the store.
    pub new_line: NewLine,
    /// Index into [`RestorePlan::subscriptions`].
    pub subscription: Option<usize>,
    /// Add, update or skip.
    pub action: LineAction,
    /// `Store::set_pinned` when present.
    pub pinned: Option<bool>,
    /// `Store::rename_line` with this name when present (the backup says the user renamed the
    /// line, so refreshes keep the name).
    pub rename: Option<String>,
    /// `Store::set_exit_check` when present: the backup's mode and `via_relay`, with what the
    /// backup does not say taken from the existing line (or the defaults for a new one).
    pub exit_check: Option<ExitCheckSetting>,
    /// What reading the line changed from what the file says, as sentences for the user (see
    /// [`crate::draft_and_notices_from_line`]); empty for a line read exactly.
    pub notices: Vec<String>,
}

/// What restoring does with one subscription of the backup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubscriptionAction {
    /// `Store::add_subscription`.
    Add,
    /// A subscription with the same URL already exists; it is not added again.
    Existing(qz_node::SubscriptionId),
}

/// One subscription of the backup.
#[derive(Clone, Debug)]
pub struct RestoreSubscription {
    /// Name.
    pub name: String,
    /// URL.
    pub url: SubscriptionUrl,
    /// Add it, or use the existing one.
    pub action: SubscriptionAction,
}

/// What happens to the selected line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectionChange {
    /// Left as it is.
    Unchanged,
    /// The backup's line with this index becomes the selected one.
    Select(usize),
    /// Nothing is selected afterwards.
    Clear,
}

/// Something of the backup that is not restored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    /// What, for the user (`第 3 条线路“家里”`).
    pub item: String,
    /// Why, one sentence.
    pub reason: String,
}

/// Existing routing entries that replacing the routing removes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutingLoss {
    /// Direct programs that are not in the backup.
    pub direct_programs: Vec<String>,
    /// Programs pinned to a line whose assignment the backup does not hold (in particular every
    /// assignment to a line the backup does not have).
    pub program_lines: Vec<String>,
}

/// A checked backup merged into the existing data, as store values. Parts the backup does not
/// hold are `None` and stay as they are.
#[derive(Clone, Debug)]
pub struct RestorePlan {
    /// The backup's lines in order; `lines[i]` is the backup's line `i`.
    pub lines: Option<Vec<RestoreLine>>,
    /// The backup's subscriptions in order.
    pub subscriptions: Option<Vec<RestoreSubscription>>,
    /// The selection.
    pub selection: SelectionChange,
    /// Routing, replacing the existing one as a whole; turn it into store values with
    /// [`routing_to_store`] once every line has its id.
    pub routing: Option<BackupRouting>,
    /// What replacing the routing removes (empty without `routing`).
    pub routing_loss: RoutingLoss,
    /// Preferences; put them in with [`apply_settings`].
    pub settings: Option<BackupSettings>,
    /// The interface's part, for the interface.
    pub ui: Option<Map<String, Value>>,
    /// Everything left out, with the reason: skipped lines, program assignments and a
    /// selection that point at them.
    pub skipped: Vec<Skipped>,
}

impl RestorePlan {
    /// The display order after restoring: the existing lines where they are, then the added
    /// lines in backup order. `existing` is the store's order before restoring, `line_ids[i]` the
    /// id of the backup's line `i` (`None` when skipped). Pass it to `Store::reorder_lines`.
    pub fn final_order(&self, existing: &[NodeId], line_ids: &[Option<NodeId>]) -> Vec<NodeId> {
        let mut order = existing.to_vec();
        if let Some(lines) = &self.lines {
            for (line, id) in lines.iter().zip(line_ids) {
                if let (LineAction::Add, Some(id)) = (&line.action, id)
                    && !order.contains(id)
                {
                    order.push(id.clone());
                }
            }
        }
        order
    }
}

fn line_label(index: usize, name: &str) -> String {
    format!("第 {} 条线路“{name}”", index + 1)
}

/// Lines that can be matched, per duplicate key, in display order.
type Pool = BTreeMap<qz_node::DedupKey, VecDeque<NodeId>>;

/// Checks the content ([`validate_content`]) and merges it into `current` (the store as it is
/// now):
///
/// * lines: a line with the same duplicate key as an existing line added by hand (or, for a
///   subscription line, a line of the same existing subscription) updates that line, first come
///   first served; other lines are added; existing lines the backup does not have stay. Lines of
///   a subscription that already exists and has no such line are skipped: that subscription's
///   lines come from its next refresh;
/// * subscriptions: one with the same URL as an existing subscription is not added again;
/// * routing: replaced as a whole when the backup has it;
/// * settings: the ones the backup holds are put in;
/// * the selection: changed when the backup says so.
///
/// Fails when the result would break a store limit (lines, subscriptions).
pub fn restore_plan(
    content: &BackupContent,
    current: &StoreSnapshot,
) -> Result<RestorePlan, FieldError> {
    validate_content(content)?;
    let mut skipped = Vec::new();

    let subscriptions = match &content.subscriptions {
        None => None,
        Some(subs) => {
            let mut out = Vec::with_capacity(subs.len());
            for (i, s) in subs.iter().enumerate() {
                let url = SubscriptionUrl::new(s.url.to_string()).map_err(|_| {
                    FieldError::new(
                        format!("subscriptions[{i}].url"),
                        format!("第 {} 个订阅的地址不对。", i + 1),
                    )
                })?;
                let existing = current
                    .subscriptions
                    .iter()
                    .find(|c| c.url.as_ref().is_some_and(|u| u.expose() == url.expose()));
                let action = match existing {
                    Some(c) => SubscriptionAction::Existing(c.view.id.clone()),
                    None => SubscriptionAction::Add,
                };
                out.push(RestoreSubscription {
                    name: s.name.clone(),
                    url,
                    action,
                });
            }
            let added = out
                .iter()
                .filter(|s| s.action == SubscriptionAction::Add)
                .count();
            if current.subscriptions.len() + added > MAX_SUBSCRIPTIONS {
                return Err(FieldError::new(
                    "subscriptions",
                    format!("恢复后订阅会超过 {MAX_SUBSCRIPTIONS} 个的上限，请先删掉一些订阅。"),
                ));
            }
            Some(out)
        }
    };

    let lines = match &content.lines {
        None => None,
        Some(lines) => {
            let mut manual: Pool = BTreeMap::new();
            let mut by_sub: BTreeMap<qz_node::SubscriptionId, Pool> = BTreeMap::new();
            for l in &current.lines {
                if !qz_store::line_id_usable(l.view.id.as_str()) {
                    continue;
                }
                let pool = match l.view.subscription() {
                    None => &mut manual,
                    Some(sub) => by_sub.entry(sub.clone()).or_default(),
                };
                pool.entry(l.view.profile.spec.dedup_key())
                    .or_default()
                    .push_back(l.view.id.clone());
            }
            let mut out = Vec::with_capacity(lines.len());
            for (i, line) in lines.iter().enumerate() {
                let (draft, notices) = crate::line::draft_and_notices_from_line(line, i)?;
                let key = draft.spec.dedup_key();
                let sub_action = line.subscription.and_then(|s| {
                    subscriptions
                        .as_ref()
                        .and_then(|subs| subs.get(s))
                        .map(|s| s.action.clone())
                });
                let action = match sub_action {
                    None => match manual.get_mut(&key).and_then(VecDeque::pop_front) {
                        Some(id) => LineAction::Update(id),
                        None => LineAction::Add,
                    },
                    Some(SubscriptionAction::Add) => LineAction::Add,
                    Some(SubscriptionAction::Existing(sub)) => {
                        match by_sub
                            .get_mut(&sub)
                            .and_then(|p| p.get_mut(&key))
                            .and_then(VecDeque::pop_front)
                        {
                            Some(id) => LineAction::Update(id),
                            None => LineAction::Skip(
                                "它属于一个已经在线路库里的订阅，这个订阅的线路以订阅更新为准。"
                                    .to_owned(),
                            ),
                        }
                    }
                };
                let existing_check = match &action {
                    LineAction::Update(id) => current
                        .lines
                        .iter()
                        .find(|l| &l.view.id == id)
                        .map(|l| &l.view.exit_check),
                    _ => None,
                };
                let exit_check = merged_exit_check(line, existing_check);
                if let LineAction::Skip(reason) = &action {
                    skipped.push(Skipped {
                        item: line_label(i, draft.name.as_str()),
                        reason: reason.clone(),
                    });
                }
                out.push(RestoreLine {
                    rename: (line.name_edited == Some(true))
                        .then(|| draft.name.as_str().to_owned()),
                    new_line: NewLine {
                        draft,
                        insecure_confirmed: line.insecure_confirmed == Some(true),
                    },
                    subscription: line.subscription,
                    action,
                    pinned: line.pinned,
                    exit_check,
                    notices,
                });
            }
            let added = out.iter().filter(|l| l.action == LineAction::Add).count();
            if current.lines.len() + added > MAX_LINES {
                return Err(FieldError::new(
                    "lines",
                    format!(
                        "恢复后线路会超过 {MAX_LINES} 条的上限（现有 {} 条，要新增 {added} 条），请先删掉一些线路。",
                        current.lines.len()
                    ),
                ));
            }
            Some(out)
        }
    };

    let line_skipped = |i: usize| {
        lines
            .as_ref()
            .and_then(|l| l.get(i))
            .is_none_or(|l| matches!(l.action, LineAction::Skip(_)))
    };
    let line_name = |i: usize| {
        lines
            .as_ref()
            .and_then(|l| l.get(i))
            .map(|l| l.new_line.draft.name.as_str().to_owned())
            .unwrap_or_default()
    };

    let selection = match content.selected {
        None => SelectionChange::Unchanged,
        Some(None) => SelectionChange::Clear,
        Some(Some(i)) if line_skipped(i) => {
            skipped.push(Skipped {
                item: "当前所选线路".to_owned(),
                reason: format!(
                    "{}没有恢复，所选线路保持不变。",
                    line_label(i, &line_name(i))
                ),
            });
            SelectionChange::Unchanged
        }
        Some(Some(i)) => SelectionChange::Select(i),
    };

    let mut routing_loss = RoutingLoss::default();
    if let Some(routing) = &content.routing {
        for p in &routing.program_lines {
            if line_skipped(p.line) {
                skipped.push(Skipped {
                    item: format!("指定线路的程序“{}”", p.program),
                    reason: format!(
                        "它所指的{}没有恢复。",
                        line_label(p.line, &line_name(p.line))
                    ),
                });
            }
        }
        let direct: Vec<String> = routing
            .direct_programs
            .iter()
            .map(|p| p.to_lowercase())
            .collect();
        routing_loss.direct_programs = current
            .routing
            .direct_programs
            .iter()
            .filter(|p| !direct.contains(&p.to_lowercase()))
            .cloned()
            .collect();
        routing_loss.program_lines = current
            .routing
            .program_lines
            .iter()
            .filter(|existing| {
                !routing.program_lines.iter().any(|p| {
                    p.program.to_lowercase() == existing.program.to_lowercase()
                        && lines.as_ref().and_then(|l| l.get(p.line)).is_some_and(|l| {
                            l.action == LineAction::Update(existing.line_id.clone())
                        })
                })
            })
            .map(|p| p.program.clone())
            .collect();
    }

    Ok(RestorePlan {
        lines,
        subscriptions,
        selection,
        routing: content.routing.clone(),
        routing_loss,
        settings: content.settings,
        ui: content.ui.clone(),
        skipped,
    })
}

/// The exit check to set: `None` when the backup says nothing about it, else the backup's mode
/// and `via_relay` with what it leaves out taken from `existing` (or the defaults).
fn merged_exit_check(
    line: &BackupLine,
    existing: Option<&ExitCheckSetting>,
) -> Option<ExitCheckSetting> {
    if line.verification.is_none() && line.via_relay.is_none() {
        return None;
    }
    let base = existing.cloned().unwrap_or_default();
    let from_backup = exit_check_from_backup(line.verification.as_ref(), line.via_relay);
    Some(ExitCheckSetting {
        mode: if line.verification.is_some() {
            from_backup.mode
        } else {
            base.mode
        },
        via_relay: line.via_relay.unwrap_or(base.via_relay),
    })
}

// ---------------------------------------------------------------------------------------------
// Preview
// ---------------------------------------------------------------------------------------------

/// What happens to the selection, for the preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectionPreview {
    /// Not changed.
    Unchanged,
    /// The line with this name becomes the selected one.
    Select(String),
    /// Nothing is selected afterwards.
    Clear,
}

/// The confirmation shown before restoring: what restoring this backup into the current data
/// changes. Counts for parts the backup does not hold are `None`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestorePreview {
    /// The file was encrypted.
    pub encrypted: bool,
    /// When the backup was made, Unix milliseconds.
    pub created_at_ms: i64,
    /// The version of Qingzhou that made it.
    pub app_version: Option<String>,
    /// Lines that are added.
    pub lines_added: Option<usize>,
    /// Existing lines that are updated.
    pub lines_updated: Option<usize>,
    /// Subscriptions that are added.
    pub subscriptions_added: Option<usize>,
    /// Subscriptions of the backup that already exist (not added again).
    pub subscriptions_existing: Option<usize>,
    /// Direct programs after restoring.
    pub direct_programs: Option<usize>,
    /// Programs pinned to a line after restoring.
    pub program_lines: Option<usize>,
    /// Existing program assignments that disappear.
    pub program_lines_removed: Option<usize>,
    /// Existing direct programs that disappear.
    pub direct_programs_removed: Option<usize>,
    /// The settings the backup holds, by their names on the settings page.
    pub settings: Vec<&'static str>,
    /// The selection.
    pub selection: SelectionPreview,
    /// The interface's own part is included.
    pub ui: bool,
    /// What is left out, and why.
    pub skipped: Vec<Skipped>,
}

/// The preview of restoring `plan` (made by [`restore_plan`] from `file`'s content).
pub fn preview(file: &BackupFile, plan: &RestorePlan) -> RestorePreview {
    let count = |action: fn(&LineAction) -> bool| {
        plan.lines
            .as_ref()
            .map(|l| l.iter().filter(|x| action(&x.action)).count())
    };
    let subs = plan.subscriptions.as_ref();
    let routed = plan.routing.is_some();
    RestorePreview {
        encrypted: file.is_encrypted(),
        created_at_ms: file.created_at_ms(),
        app_version: file.app_version().map(str::to_owned),
        lines_added: count(|a| *a == LineAction::Add),
        lines_updated: count(|a| matches!(a, LineAction::Update(_))),
        subscriptions_added: subs.map(|s| {
            s.iter()
                .filter(|x| x.action == SubscriptionAction::Add)
                .count()
        }),
        subscriptions_existing: subs.map(|s| {
            s.iter()
                .filter(|x| x.action != SubscriptionAction::Add)
                .count()
        }),
        direct_programs: plan.routing.as_ref().map(|r| r.direct_programs.len()),
        program_lines: plan.routing.as_ref().map(|r| {
            r.program_lines
                .iter()
                .filter(|p| {
                    plan.lines
                        .as_ref()
                        .and_then(|l| l.get(p.line))
                        .is_some_and(|l| !matches!(l.action, LineAction::Skip(_)))
                })
                .count()
        }),
        program_lines_removed: routed.then_some(plan.routing_loss.program_lines.len()),
        direct_programs_removed: routed.then_some(plan.routing_loss.direct_programs.len()),
        settings: plan.settings.map(|s| s.labels()).unwrap_or_default(),
        selection: match &plan.selection {
            SelectionChange::Unchanged => SelectionPreview::Unchanged,
            SelectionChange::Clear => SelectionPreview::Clear,
            SelectionChange::Select(i) => SelectionPreview::Select(
                plan.lines
                    .as_ref()
                    .and_then(|l| l.get(*i))
                    .map(|l| l.new_line.draft.name.as_str().to_owned())
                    .unwrap_or_default(),
            ),
        },
        ui: plan.ui.is_some(),
        skipped: plan.skipped.clone(),
    }
}

impl RestorePreview {
    /// The preview as short sentences in plain Chinese, for the confirmation.
    pub fn describe(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let (Some(added), Some(updated)) = (self.lines_added, self.lines_updated) {
            out.push(format!(
                "线路：新增 {added} 条，更新 {updated} 条已有的线路；线路库里其余线路不动。"
            ));
        }
        if let (Some(added), Some(existing)) =
            (self.subscriptions_added, self.subscriptions_existing)
        {
            let mut text = format!("订阅：新增 {added} 个");
            if existing > 0 {
                text.push_str(&format!("，另有 {existing} 个已经在线路库里，不重复添加"));
            }
            text.push('。');
            out.push(text);
        }
        if let (Some(d), Some(p)) = (self.direct_programs, self.program_lines) {
            out.push(format!(
                "分流设置换成备份里的：{d} 个直连程序，{p} 个指定线路的程序。"
            ));
            let removed_p = self.program_lines_removed.unwrap_or(0);
            let removed_d = self.direct_programs_removed.unwrap_or(0);
            if removed_p > 0 || removed_d > 0 {
                out.push(format!(
                    "现有分流里会消失 {removed_p} 个指定线路的程序、{removed_d} 个直连程序。"
                ));
            }
        }
        if !self.settings.is_empty() {
            out.push(format!("设置：{}。", self.settings.join("、")));
        }
        match &self.selection {
            SelectionPreview::Unchanged => {}
            SelectionPreview::Select(name) => out.push(format!("所选线路改为“{name}”。")),
            SelectionPreview::Clear => out.push("改为不选任何线路。".to_owned()),
        }
        if self.ui {
            out.push("界面的偏好。".to_owned());
        }
        if !self.skipped.is_empty() {
            out.push(format!("跳过 {} 项：", self.skipped.len()));
            for s in &self.skipped {
                out.push(format!("{}：{}", s.item, s.reason));
            }
        }
        out
    }
}
