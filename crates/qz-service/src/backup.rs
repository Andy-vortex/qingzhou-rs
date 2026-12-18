//! Backup and restore (qz-proto README, "备份与恢复"; the file format and the merge rules are
//! qz-backup's).
//!
//! A backup holds every secret, so it only ever lives in memory: the prepared file until the
//! interface has read it in full or it expires, the decrypted content of a restore until it is
//! confirmed, replaced or expires. One of each at a time; whatever is dropped is wiped (the
//! file's bytes are a zeroizing buffer, the content's secrets are in qz-node's zeroizing types).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use qz_backup::store::{
    LineAction, RestorePlan, SelectionChange, StoreLine, StoreSnapshot, StoreSubscription,
    SubscriptionAction,
};
use qz_backup::{BackupContent, BackupError, BackupFile, FieldError, WriteOptions};
use qz_diag::EventLevel;
use qz_engine::session::Stage;
use qz_node::NodeId;
use qz_proto::limits::{MAX_SHORT_CHARS, MAX_TEXT_CHARS};
use qz_proto::{
    BackupExport, BackupItemKind, BackupNote, BackupNoteReason, BackupSetting, BackupSummary,
    DiagnosticsChunk, DiagnosticsExport, ErrorCode, ErrorInfo, ExportId, LineId, PreviewId,
    ProgramLine, Response, RestorePreview, RestoreResult, RestoreSummary, RoutingUpdate,
    SecretText, Timestamp,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::activity::kinds;
use crate::hub::Hub;
use crate::requests::{err, err_msg};
use crate::text;
use crate::util::{lock, one_line, random_id};

type Answer = Result<Response, ErrorInfo>;

/// A prepared backup file.
struct PreparedFile {
    id: String,
    /// The account that exported it: the only one that may read it.
    owner: String,
    bytes: Zeroizing<Vec<u8>>,
    expires_at: i64,
}

/// A restore waiting for confirmation: the checked content and what the user was shown.
struct PendingRestore {
    id: String,
    /// The account that previewed it: the only one that may confirm it.
    owner: String,
    expires_at: i64,
    content: BackupContent,
    summary: RestoreSummary,
}

/// What the service holds for backups (see the module documentation).
#[derive(Default)]
pub(crate) struct Held {
    file: Option<PreparedFile>,
    restore: Option<PendingRestore>,
}

impl Held {
    fn sweep(&mut self, now: i64) {
        if self.file.as_ref().is_some_and(|f| f.expires_at <= now) {
            self.file = None;
        }
        if self.restore.as_ref().is_some_and(|r| r.expires_at <= now) {
            self.restore = None;
        }
    }

    /// Drops everything (shutdown).
    pub(crate) fn clear(&mut self) {
        self.file = None;
        self.restore = None;
    }

    /// Drops what any account but `owner` made (an account became the manager where there was
    /// none: what it made itself stays).
    pub(crate) fn keep_only(&mut self, owner: &str) {
        if self.file.as_ref().is_some_and(|f| f.owner != owner) {
            self.file = None;
        }
        if self.restore.as_ref().is_some_and(|r| r.owner != owner) {
            self.restore = None;
        }
    }
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Held")
            .field("file", &self.file.is_some())
            .field("restore", &self.restore.is_some())
            .finish()
    }
}

/// The store as qz-backup reads it.
pub(crate) fn snapshot(store: &qz_store::Store) -> StoreSnapshot {
    StoreSnapshot {
        lines: store
            .lines()
            .into_iter()
            .map(|view| {
                let node = store.node(&view.id).ok();
                StoreLine { view, node }
            })
            .collect(),
        subscriptions: store
            .subscriptions()
            .into_iter()
            .map(|view| {
                let url = store.subscription_url(&view.id).ok();
                StoreSubscription { view, url }
            })
            .collect(),
        selected: store.selected_line(),
        routing: store.routing().routing,
        preferences: store.preferences().preferences,
    }
}

/// The error for a backup that cannot be read: qz-backup's sentence, the field's path (never a
/// value) as detail.
fn backup_error(e: &BackupError) -> ErrorInfo {
    let code = match e {
        BackupError::TooLarge { .. } => ErrorCode::ImportTooLarge,
        BackupError::Random | BackupError::Crypto => ErrorCode::Internal,
        _ => ErrorCode::InvalidArgument,
    };
    let info = err_msg(
        code,
        &one_line(&e.message(), MAX_TEXT_CHARS, "备份文件读不了。"),
    );
    match e.field() {
        Some(f) => info.detail(one_line(&f.path, 256, "-")),
        None => info,
    }
}

fn field_error(e: &FieldError) -> ErrorInfo {
    err_msg(
        ErrorCode::InvalidArgument,
        &one_line(&e.message, MAX_TEXT_CHARS, "备份文件里有内容不合规则。"),
    )
    .detail(one_line(&e.path, 256, "-"))
}

fn note(item: BackupItemKind, name: &str, reason: BackupNoteReason, message: &str) -> BackupNote {
    BackupNote {
        item,
        name: one_line(name, MAX_SHORT_CHARS, ""),
        reason,
        message: one_line(message, MAX_TEXT_CHARS, "-"),
    }
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// `轻舟备份-年月日-时分秒.qzbackup`, local time.
fn file_name(now_ms: i64, offset: time::UtcOffset) -> String {
    let at = time::OffsetDateTime::from_unix_timestamp(now_ms.div_euclid(1000))
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .to_offset(offset);
    format!(
        "轻舟备份-{:04}{:02}{:02}-{:02}{:02}{:02}{}",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
        qz_proto::BACKUP_FILE_EXTENSION
    )
}

/// The passphrase to use: `None` when absent or empty.
fn passphrase_of(p: Option<SecretText>) -> Option<Zeroizing<String>> {
    p.map(SecretText::into_exposed).filter(|p| !p.is_empty())
}

/// What the export left out, as notes.
fn export_notes(report: &qz_backup::store::ExportReport) -> Vec<BackupNote> {
    let mut notes = Vec::new();
    for name in &report.skipped_lines {
        notes.push(note(
            BackupItemKind::Line,
            name,
            BackupNoteReason::MissingSecrets,
            text::BACKUP_NOTE_MISSING_SECRETS,
        ));
    }
    for name in &report.unrestorable_lines {
        notes.push(note(
            BackupItemKind::Line,
            name,
            BackupNoteReason::Unreadable,
            text::BACKUP_NOTE_UNREADABLE,
        ));
    }
    for name in &report.inexact_lines {
        notes.push(note(
            BackupItemKind::Line,
            name,
            BackupNoteReason::Inexact,
            text::BACKUP_NOTE_INEXACT,
        ));
    }
    for name in &report.subscriptions_without_url {
        notes.push(note(
            BackupItemKind::Subscription,
            name,
            BackupNoteReason::NoSubscriptionUrl,
            text::BACKUP_NOTE_NO_URL,
        ));
    }
    for name in &report.dropped_programs {
        notes.push(note(
            BackupItemKind::Program,
            name,
            BackupNoteReason::LineLeftOut,
            text::BACKUP_NOTE_PROGRAM_LEFT_OUT,
        ));
    }
    if report.selection_dropped {
        notes.push(note(
            BackupItemKind::Selection,
            "",
            BackupNoteReason::LineLeftOut,
            text::BACKUP_NOTE_SELECTION_LEFT_OUT,
        ));
    }
    notes
}

fn settings_of(s: Option<&qz_backup::BackupSettings>) -> Vec<BackupSetting> {
    let Some(s) = s else {
        return Vec::new();
    };
    [
        (s.theme.is_some(), BackupSetting::Theme),
        (s.close_to_tray.is_some(), BackupSetting::CloseToTray),
        (s.launch_at_login.is_some(), BackupSetting::LaunchAtLogin),
        (
            s.connect_on_launch.is_some(),
            BackupSetting::ConnectOnLaunch,
        ),
        (s.switch_mode.is_some(), BackupSetting::SwitchMode),
        (
            s.hide_after_connect.is_some(),
            BackupSetting::HideAfterConnect,
        ),
    ]
    .into_iter()
    .filter_map(|(held, setting)| held.then_some(setting))
    .collect()
}

/// What restoring `plan` into `current` changes, as shown to the user.
fn summary_of(
    content: &BackupContent,
    plan: &RestorePlan,
    current: &StoreSnapshot,
) -> RestoreSummary {
    let lines = plan.lines.as_deref().unwrap_or_default();
    let line_skipped = |i: usize| {
        lines
            .get(i)
            .is_none_or(|l| matches!(l.action, LineAction::Skip(_)))
    };
    let mut skipped = Vec::new();
    for l in lines {
        if let LineAction::Skip(reason) = &l.action {
            skipped.push(note(
                BackupItemKind::Line,
                l.new_line.draft.name.as_str(),
                BackupNoteReason::SubscriptionManaged,
                reason,
            ));
        }
    }
    let message_for = |item: &str| {
        plan.skipped
            .iter()
            .find(|s| s.item == item)
            .map(|s| s.reason.clone())
            .unwrap_or_default()
    };
    if let Some(Some(i)) = content.selected
        && line_skipped(i)
    {
        skipped.push(note(
            BackupItemKind::Selection,
            "",
            BackupNoteReason::LineLeftOut,
            &message_for("当前所选线路"),
        ));
    }
    if let Some(routing) = &content.routing {
        for p in &routing.program_lines {
            if line_skipped(p.line) {
                skipped.push(note(
                    BackupItemKind::Program,
                    &p.program,
                    BackupNoteReason::LineLeftOut,
                    &message_for(&format!("指定线路的程序“{}”", p.program)),
                ));
            }
        }
    }
    let notices = line_notices(lines);
    let subs = plan.subscriptions.as_deref().unwrap_or_default();
    let changes_selection = match &plan.selection {
        SelectionChange::Unchanged => false,
        SelectionChange::Clear => current.selected.is_some(),
        SelectionChange::Select(i) => match lines.get(*i).map(|l| &l.action) {
            Some(LineAction::Update(id)) => current.selected.as_ref() != Some(id),
            _ => true,
        },
    };
    let routing = plan.routing.as_ref();
    RestoreSummary {
        new_lines: count(lines.iter().filter(|l| l.action == LineAction::Add).count()),
        updated_lines: count(
            lines
                .iter()
                .filter(|l| matches!(l.action, LineAction::Update(_)))
                .count(),
        ),
        new_subscriptions: count(
            subs.iter()
                .filter(|s| s.action == SubscriptionAction::Add)
                .count(),
        ),
        updated_subscriptions: count(
            subs.iter()
                .filter(|s| s.action != SubscriptionAction::Add)
                .count(),
        ),
        direct_programs: routing.map(|r| count(r.direct_programs.len())),
        program_lines: routing.map(|r| {
            count(
                r.program_lines
                    .iter()
                    .filter(|p| !line_skipped(p.line))
                    .count(),
            )
        }),
        routing_removed: count(
            plan.routing_loss.direct_programs.len() + plan.routing_loss.program_lines.len(),
        ),
        settings: settings_of(plan.settings.as_ref()),
        changes_selection,
        has_ui: plan.ui.is_some(),
        skipped,
        notices,
    }
}

/// One step of writing a restore.
struct Steps<'a> {
    hub: &'a Hub,
    failed: Vec<BackupNote>,
    stopped: bool,
}

impl Steps<'_> {
    /// Runs `write` unless an earlier step failed; a failure is noted (`item`, `name`) and stops
    /// the following steps.
    fn run<T>(
        &mut self,
        step: &str,
        item: BackupItemKind,
        name: &str,
        write: impl FnOnce() -> Result<T, String>,
    ) -> Option<T> {
        if self.stopped {
            self.failed.push(note(
                item,
                name,
                BackupNoteReason::NotReached,
                text::RESTORE_NOT_REACHED,
            ));
            return None;
        }
        let injected = self
            .hub
            .cfg
            .restore_fault
            .as_ref()
            .is_some_and(|f| (f.0)(step));
        let outcome = if injected {
            Err(text::RESTORE_SAVE_FAILED.to_owned())
        } else {
            write()
        };
        match outcome {
            Ok(v) => Some(v),
            Err(e) => {
                self.stopped = true;
                self.failed.push(note(
                    item,
                    name,
                    BackupNoteReason::SaveFailed,
                    &text::restore_step_failed(&e),
                ));
                None
            }
        }
    }
}

fn store_text(e: &qz_store::StoreError) -> String {
    one_line(&e.to_string(), 160, "保存时出错")
}

impl Hub {
    // ------------------------------------------------------------------ export

    pub(crate) async fn export_backup(
        self: &Arc<Self>,
        caller: &crate::auth::Caller,
        passphrase: Option<SecretText>,
        ui: Option<String>,
    ) -> Answer {
        let Ok(_exporting) = self.export_gate.try_lock() else {
            return Err(err_msg(ErrorCode::Busy, text::EXPORT_BUSY));
        };
        let ui = match ui {
            None => None,
            Some(text) => match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(serde_json::Value::Object(map)) => Some(map),
                _ => return Err(err(ErrorCode::InvalidArgument)),
            },
        };
        let passphrase = passphrase_of(passphrase);
        let encrypted = passphrase.is_some();
        let now = self.now_ms();
        let version = self.cfg.service_version.clone();
        let hub = self.clone();
        let made = tokio::task::spawn_blocking(move || {
            let (content, report) = qz_backup::store::content_from_store(&snapshot(&hub.store), ui);
            let options = WriteOptions {
                created_at_ms: now,
                app_version: Some(version.as_str()),
                passphrase: passphrase.as_ref().map(|p| p.as_str()),
            };
            qz_backup::write_backup(&content, &options).map(|text| (text, content, report))
        })
        .await
        .map_err(|_| err(ErrorCode::Internal))?;
        let (mut text, content, report) = made.map_err(|e| backup_error(&e))?;
        let bytes = Zeroizing::new(std::mem::take(&mut *text).into_bytes());
        let sha256: String = Sha256::digest(bytes.as_slice())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let size = bytes.len() as u64;
        let id = random_id().ok_or_else(|| err(ErrorCode::Internal))?;
        let ttl = i64::try_from(self.cfg.backup_ttl.as_millis()).unwrap_or(i64::MAX);
        let lines = content.lines.as_ref().map_or(0, Vec::len);
        let summary = BackupSummary {
            lines: count(lines),
            subscriptions: count(content.subscriptions.as_ref().map_or(0, Vec::len)),
            direct_programs: count(
                content
                    .routing
                    .as_ref()
                    .map_or(0, |r| r.direct_programs.len()),
            ),
            program_lines: count(
                content
                    .routing
                    .as_ref()
                    .map_or(0, |r| r.program_lines.len()),
            ),
            notes: export_notes(&report),
        };
        drop(content);
        {
            let mut held = lock(&self.backups);
            held.sweep(now);
            held.file = Some(PreparedFile {
                id: id.clone(),
                owner: caller.sid.clone(),
                bytes,
                expires_at: now.saturating_add(ttl),
            });
        }
        self.event(
            kinds::BACKUP_EXPORTED,
            &text::backup_exported(lines, encrypted),
            EventLevel::Info,
        );
        Ok(Response::BackupExported {
            backup: BackupExport {
                file: DiagnosticsExport {
                    export_id: ExportId::new(id).map_err(|_| err(ErrorCode::Internal))?,
                    file_name: file_name(now, self.offset),
                    size_bytes: size,
                    sha256,
                },
                encrypted,
                summary,
            },
        })
    }

    /// A chunk of the prepared backup file, when `id` names it; the file is dropped once its
    /// last byte has been read.
    pub(crate) fn read_backup_chunk(
        &self,
        caller: &crate::auth::Caller,
        id: &ExportId,
        offset: u64,
        max_len: u32,
    ) -> Option<Answer> {
        let mut held = lock(&self.backups);
        held.sweep(self.now_ms());
        let file = held.file.as_ref().filter(|f| f.id == id.as_str())?;
        if file.owner != caller.sid {
            return Some(Err(err(ErrorCode::NotFound)));
        }
        let size = file.bytes.len();
        let Ok(start) = usize::try_from(offset) else {
            return Some(Err(err(ErrorCode::InvalidArgument)));
        };
        if start > size {
            return Some(Err(err(ErrorCode::InvalidArgument)));
        }
        let end = start
            .saturating_add(usize::try_from(max_len).unwrap_or(usize::MAX))
            .min(size);
        let bytes = file.bytes.get(start..end).unwrap_or_default();
        let eof = end >= size;
        let chunk = DiagnosticsChunk::from_bytes(id.clone(), offset, bytes, eof);
        if eof {
            held.file = None;
        }
        Some(
            chunk
                .map(|chunk| Response::DiagnosticsChunk { chunk })
                .map_err(|_| err(ErrorCode::Internal)),
        )
    }

    // ------------------------------------------------------------------ restore

    fn refuse_restore_while_connected(&self) -> Result<(), ErrorInfo> {
        if matches!(self.stage(), Stage::Idle | Stage::Failed) {
            Ok(())
        } else {
            Err(err_msg(ErrorCode::Busy, text::RESTORE_WHILE_CONNECTED))
        }
    }

    pub(crate) async fn preview_restore(
        self: &Arc<Self>,
        caller: &crate::auth::Caller,
        file_text: SecretText,
        passphrase: Option<SecretText>,
    ) -> Answer {
        self.refuse_restore_while_connected()?;
        let passphrase = passphrase_of(passphrase);
        let hub = self.clone();
        let read = tokio::task::spawn_blocking(move || -> Result<_, ErrorInfo> {
            let file: BackupFile =
                qz_backup::read_backup(file_text.expose()).map_err(|e| backup_error(&e))?;
            drop(file_text);
            if file.is_encrypted() && passphrase.is_none() {
                return Ok((file, None));
            }
            let content = file
                .open(passphrase.as_ref().map(|p| p.as_str()))
                .map_err(|e| backup_error(&e))?;
            let current = snapshot(&hub.store);
            let plan =
                qz_backup::store::restore_plan(&content, &current).map_err(|e| field_error(&e))?;
            let summary = summary_of(&content, &plan, &current);
            Ok((file, Some((content, summary))))
        })
        .await
        .map_err(|_| err(ErrorCode::Internal))??;
        let (file, opened) = read;
        let created_at = Timestamp(file.created_at_ms());
        let app_version = file
            .app_version()
            .map(|v| one_line(v, qz_proto::limits::MAX_VERSION_CHARS, "-"));
        let Some((content, summary)) = opened else {
            return Ok(Response::RestorePreview {
                preview: RestorePreview::NeedsPassphrase {
                    created_at,
                    app_version,
                },
            });
        };
        let id = random_id().ok_or_else(|| err(ErrorCode::Internal))?;
        let now = self.now_ms();
        let ttl = i64::try_from(self.cfg.preview_ttl.as_millis()).unwrap_or(i64::MAX);
        let expires_at = now.saturating_add(ttl);
        {
            let mut held = lock(&self.backups);
            held.sweep(now);
            // One restore waits at a time: a new preview replaces the previous one.
            held.restore = Some(PendingRestore {
                id: id.clone(),
                owner: caller.sid.clone(),
                expires_at,
                content,
                summary: summary.clone(),
            });
        }
        Ok(Response::RestorePreview {
            preview: RestorePreview::Ready {
                restore_id: PreviewId::new(id).map_err(|_| err(ErrorCode::Internal))?,
                expires_at: Timestamp(expires_at.clamp(0, qz_proto::limits::MAX_TIMESTAMP_MS)),
                encrypted: file.is_encrypted(),
                created_at,
                app_version,
                summary,
            },
        })
    }

    pub(crate) async fn confirm_restore(
        self: &Arc<Self>,
        caller: &crate::auth::Caller,
        restore_id: &PreviewId,
    ) -> Answer {
        self.refuse_restore_while_connected()?;
        let pending = {
            let mut held = lock(&self.backups);
            held.sweep(self.now_ms());
            match held.restore.take() {
                Some(p) if p.id == restore_id.as_str() && p.owner == caller.sid => p,
                other => {
                    held.restore = other;
                    return Err(err(ErrorCode::NotFound));
                }
            }
        };
        // With the connection lock: no connection starts while the restore is written, and the
        // ones the user asks for meanwhile are answered `busy` at once.
        let _gate = self.connect_gate.lock().await;
        self.refuse_restore_while_connected()?;
        let _running = RestoreFlag::set(self);
        let hub = self.clone();
        let planned = tokio::task::spawn_blocking(move || {
            let current = snapshot(&hub.store);
            let plan = qz_backup::store::restore_plan(&pending.content, &current);
            (pending, current, plan)
        })
        .await
        .map_err(|_| err(ErrorCode::Internal))?;
        let (pending, current, plan) = planned;
        let plan = plan.map_err(|_| err_msg(ErrorCode::Conflict, text::RESTORE_CHANGED))?;
        if summary_of(&pending.content, &plan, &current) != pending.summary {
            return Err(err_msg(ErrorCode::Conflict, text::RESTORE_CHANGED));
        }
        drop(pending);
        let result = self.write_restore(&plan, &current).await;
        Ok(Response::RestoreResult { result })
    }

    /// Writes a restore in qz-backup's order, stopping at the first step that fails.
    async fn write_restore(
        self: &Arc<Self>,
        plan: &RestorePlan,
        current: &StoreSnapshot,
    ) -> RestoreResult {
        let store = &self.store;
        let lines = plan.lines.clone().unwrap_or_default();
        let subs = plan.subscriptions.clone().unwrap_or_default();
        let mut steps = Steps {
            hub: self,
            failed: Vec::new(),
            stopped: false,
        };
        let existing: Vec<NodeId> = current.lines.iter().map(|l| l.view.id.clone()).collect();
        let mut ids: Vec<Option<NodeId>> = vec![None; lines.len()];
        let mut added_lines = 0usize;
        let mut updated_lines = 0usize;
        let mut added_subscriptions = 0usize;
        let mut lines_touched = false;
        let mut progress = Progress::planned(self.now_ms(), plan);
        self.write_marker(&progress);

        // 1. Subscriptions.
        let mut sub_ids: Vec<Option<qz_node::SubscriptionId>> = Vec::with_capacity(subs.len());
        for s in &subs {
            let id = match &s.action {
                SubscriptionAction::Existing(id) => Some(id.clone()),
                SubscriptionAction::Add => {
                    let id = steps.run(
                        "subscriptions",
                        BackupItemKind::Subscription,
                        &s.name,
                        || {
                            store
                                .add_subscription(&s.name, s.url.clone())
                                .map_err(|e| store_text(&e))
                        },
                    );
                    if id.is_some() {
                        added_subscriptions += 1;
                        lines_touched = true;
                    }
                    id
                }
            };
            sub_ids.push(id);
        }
        if progress.has("subscriptions") && !steps.stopped {
            progress.done("subscriptions");
            self.write_marker(&progress);
        }
        // 2. Lines that update existing ones.
        let mut updated: Vec<NodeId> = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if let LineAction::Update(id) = &line.action {
                let name = line.new_line.draft.name.as_str().to_owned();
                if steps
                    .run("update_lines", BackupItemKind::Line, &name, || {
                        store
                            .replace_line(id, line.new_line.clone())
                            .map_err(|e| store_text(&e))
                    })
                    .is_some()
                {
                    if let Some(slot) = ids.get_mut(i) {
                        *slot = Some(id.clone());
                    }
                    updated.push(id.clone());
                    updated_lines += 1;
                    lines_touched = true;
                }
            }
        }
        // 3. New lines: those added by hand in one go, each new subscription's in one go.
        let added_for = |sub: Option<usize>| -> Vec<usize> {
            (0..lines.len())
                .filter(|i| {
                    lines
                        .get(*i)
                        .is_some_and(|l| l.action == LineAction::Add && l.subscription == sub)
                })
                .collect()
        };
        let manual = added_for(None);
        if !manual.is_empty() {
            let batch: Vec<_> = manual
                .iter()
                .filter_map(|i| lines.get(*i).map(|l| l.new_line.clone()))
                .collect();
            let first = manual
                .first()
                .and_then(|i| lines.get(*i))
                .map(|l| l.new_line.draft.name.as_str().to_owned())
                .unwrap_or_default();
            if let Some(new_ids) = steps.run("add_lines", BackupItemKind::Line, &first, || {
                store.add_lines(batch).map_err(|e| store_text(&e))
            }) {
                for (i, id) in manual.iter().zip(new_ids) {
                    if let Some(slot) = ids.get_mut(*i) {
                        *slot = Some(id);
                    }
                    added_lines += 1;
                }
                lines_touched = true;
            } else {
                for i in manual.iter().skip(1) {
                    if let Some(l) = lines.get(*i) {
                        steps.failed.push(note(
                            BackupItemKind::Line,
                            l.new_line.draft.name.as_str(),
                            BackupNoteReason::NotReached,
                            text::RESTORE_NOT_REACHED,
                        ));
                    }
                }
            }
        }
        for (s, sub_id) in sub_ids.iter().enumerate() {
            if subs
                .get(s)
                .is_none_or(|x| x.action != SubscriptionAction::Add)
            {
                continue;
            }
            let members = added_for(Some(s));
            if members.is_empty() {
                continue;
            }
            let name = subs.get(s).map(|x| x.name.clone()).unwrap_or_default();
            let batch: Vec<_> = members
                .iter()
                .filter_map(|i| lines.get(*i).map(|l| l.new_line.clone()))
                .collect();
            let outcome = match sub_id {
                Some(sub_id) => steps.run(
                    "subscription_lines",
                    BackupItemKind::Subscription,
                    &name,
                    || {
                        store
                            .replace_subscription_lines(sub_id, batch)
                            .map_err(|e| store_text(&e))
                    },
                ),
                None => {
                    steps.failed.push(note(
                        BackupItemKind::Subscription,
                        &name,
                        BackupNoteReason::NotReached,
                        text::RESTORE_NOT_REACHED,
                    ));
                    None
                }
            };
            if let Some(outcome) = outcome {
                for (i, id) in members.iter().zip(outcome.added) {
                    if let Some(slot) = ids.get_mut(*i) {
                        *slot = Some(id);
                    }
                    added_lines += 1;
                }
                lines_touched = true;
            }
        }
        // 4. Order: the existing lines where they were, the new ones after them.
        if lines_touched {
            // Every line exactly once: qz-backup's order for those it knows, then any other line
            // (none normally; a line added meanwhile by another interface stays in).
            let present: Vec<NodeId> = store.lines().into_iter().map(|l| l.id).collect();
            let mut order: Vec<NodeId> = plan
                .final_order(&existing, &ids)
                .into_iter()
                .filter(|id| present.contains(id))
                .collect();
            for id in &present {
                if !order.contains(id) {
                    order.push(id.clone());
                }
            }
            steps.run("order", BackupItemKind::Line, "", || {
                store.reorder_lines(&order).map_err(|e| store_text(&e))
            });
        }
        // 5. Each line's settings, in one commit.
        let settings: Vec<(NodeId, qz_store::LineSettings)> = lines
            .iter()
            .zip(&ids)
            .filter_map(|(line, id)| {
                let id = id.clone()?;
                if line.pinned.is_none() && line.rename.is_none() && line.exit_check.is_none() {
                    return None;
                }
                Some((
                    id,
                    qz_store::LineSettings {
                        pinned: line.pinned,
                        name: line.rename.clone(),
                        exit_check: line.exit_check.clone(),
                    },
                ))
            })
            .collect();
        if !settings.is_empty() {
            let first = settings
                .first()
                .and_then(|(id, _)| store.line(id))
                .map(|v| v.name().to_owned())
                .unwrap_or_default();
            if steps
                .run("line_settings", BackupItemKind::Line, &first, || {
                    store
                        .set_line_settings(&settings)
                        .map_err(|e| store_text(&e))
                })
                .is_some()
            {
                let mut checks = lock(&self.line_checks);
                for (id, _) in &settings {
                    checks.remove(id.as_str());
                }
                lines_touched = true;
            }
        }
        if progress.has("lines") && !steps.stopped {
            progress.done("lines");
            self.write_marker(&progress);
        }
        // 6. The selection.
        let mut selection_changed = false;
        let target = match &plan.selection {
            SelectionChange::Unchanged => None,
            SelectionChange::Clear => Some(None),
            SelectionChange::Select(i) => Some(ids.get(*i).cloned().flatten()),
        };
        if let Some(target) = target {
            let before = store.selected_line();
            if steps
                .run("selection", BackupItemKind::Selection, "", || {
                    store
                        .select_line(target.as_ref())
                        .map_err(|e| store_text(&e))
                })
                .is_some()
            {
                selection_changed = store.selected_line() != before;
                lines_touched |= selection_changed;
            }
        }
        if lines_touched {
            for id in &updated {
                self.forget_if_changed(id);
            }
            self.lines_changed();
        }
        if progress.has("selection") && !steps.stopped {
            progress.done("selection");
            self.write_marker(&progress);
        }
        // 7. Routing, through the service's own checks.
        let mut routing_replaced = false;
        if let Some(routing) = &plan.routing {
            let stored = qz_backup::store::routing_to_store(routing, &ids);
            let update = RoutingUpdate {
                base_revision: None,
                direct_programs: stored.direct_programs,
                program_lines: stored
                    .program_lines
                    .into_iter()
                    .filter_map(|p| {
                        Some(ProgramLine {
                            program: p.program,
                            line_id: LineId::new(p.line_id.as_str()).ok()?,
                        })
                    })
                    .collect(),
            };
            if steps.stopped {
                steps.failed.push(note(
                    BackupItemKind::Routing,
                    "",
                    BackupNoteReason::NotReached,
                    text::RESTORE_NOT_REACHED,
                ));
            } else if self
                .cfg
                .restore_fault
                .as_ref()
                .is_some_and(|f| (f.0)("routing"))
            {
                steps.stopped = true;
                steps.failed.push(note(
                    BackupItemKind::Routing,
                    "",
                    BackupNoteReason::SaveFailed,
                    &text::restore_step_failed(text::RESTORE_SAVE_FAILED),
                ));
            } else {
                match self.write_routing(update, false).await {
                    Ok(_) => routing_replaced = true,
                    Err(e) => {
                        steps.stopped = true;
                        steps.failed.push(note(
                            BackupItemKind::Routing,
                            "",
                            BackupNoteReason::ProgramRefused,
                            &e.message,
                        ));
                    }
                }
            }
        }
        if progress.has("routing") && !steps.stopped {
            progress.done("routing");
            self.write_marker(&progress);
        }
        // 8. Settings.
        let mut settings_applied = Vec::new();
        if let Some(settings) = &plan.settings {
            let before = store.preferences().preferences;
            let next = qz_backup::store::apply_settings(settings, &before);
            let done = steps.run("settings", BackupItemKind::Settings, "", || {
                store
                    .set_preferences(None, next.clone())
                    .map_err(|e| store_text(&e))
            });
            if done.is_some() {
                settings_applied = settings_of(Some(settings));
                if next.switch_mode != before.switch_mode {
                    let mode = crate::convert::engine_mode(next.switch_mode);
                    self.with_session(|s| s.set_mode(mode));
                }
                if next != before {
                    self.clients.event(qz_proto::Event::PreferencesChanged {
                        preferences: self.preferences_view(),
                    });
                    self.publish_status();
                }
            }
        }
        // Finished, all of it or what was reported: nothing to tell after a restart.
        self.remove_marker();
        let failed = steps.failed;
        self.event(
            kinds::BACKUP_RESTORED,
            &text::backup_restored(
                added_lines,
                updated_lines,
                added_subscriptions,
                routing_replaced,
                settings_applied.len(),
                failed.len(),
            ),
            if failed.is_empty() {
                EventLevel::Info
            } else {
                EventLevel::Warn
            },
        );
        RestoreResult {
            added_lines: count(added_lines),
            updated_lines: count(updated_lines),
            added_subscriptions: count(added_subscriptions),
            updated_subscriptions: count(
                subs.iter()
                    .filter(|s| s.action != SubscriptionAction::Add)
                    .count(),
            ),
            routing_replaced,
            settings_applied,
            selection_changed,
            failed,
            ui: plan
                .ui
                .clone()
                .map(|m| serde_json::Value::Object(m).to_string()),
        }
    }
}

/// Sets [`Hub::restore_running`] while it lives, and wakes connections the user asked for that
/// wait for the connection lock (they are answered `busy`).
struct RestoreFlag<'a>(&'a Hub);

impl<'a> RestoreFlag<'a> {
    fn set(hub: &'a Hub) -> Self {
        hub.restore_running.store(true, Ordering::SeqCst);
        hub.trial_started.notify_waiters();
        RestoreFlag(hub)
    }
}

impl Drop for RestoreFlag<'_> {
    fn drop(&mut self) {
        self.0.restore_running.store(false, Ordering::SeqCst);
    }
}

/// Notes for the lines that are restored but not exactly as the file says, one per sentence;
/// past the limit, the last note says how many more lines have such sentences.
fn line_notices(lines: &[qz_backup::store::RestoreLine]) -> Vec<BackupNote> {
    let max = qz_proto::limits::MAX_BACKUP_NOTES;
    let mut notes = Vec::new();
    let mut lines_left_out = 0usize;
    for l in lines {
        if matches!(l.action, LineAction::Skip(_)) || l.notices.is_empty() {
            continue;
        }
        if notes.len() + l.notices.len() > max - 1 {
            lines_left_out += 1;
            continue;
        }
        for sentence in &l.notices {
            notes.push(note(
                BackupItemKind::Line,
                l.new_line.draft.name.as_str(),
                BackupNoteReason::ValueReplaced,
                sentence,
            ));
        }
    }
    if lines_left_out > 0 {
        notes.push(note(
            BackupItemKind::Line,
            "",
            BackupNoteReason::ValueReplaced,
            &text::restore_more_notices(lines_left_out),
        ));
    }
    notes
}

// ---------------------------------------------------------------------------------------------
// The restore progress marker
// ---------------------------------------------------------------------------------------------

/// File in the data directory while a restore is written (see [`Progress`]).
pub(crate) const MARKER_FILE: &str = "restore-progress.json";
const MARKER_FORMAT: &str = "qingzhou-restore-progress";

/// What a restore plans and has written so far, kept in [`MARKER_FILE`] while it runs, so that
/// a restore cut short (the process ended) is told at the next start. Only numbers and step
/// names: no line names, parameters, addresses, secrets, passphrases or subscription addresses.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Progress {
    format: String,
    version: u32,
    /// When the restore started, Unix milliseconds.
    started_at: i64,
    /// The steps planned, in order: `subscriptions`, `lines`, `selection`, `routing`,
    /// `settings` (only those the restore has).
    steps: Vec<String>,
    /// The steps written so far.
    done: Vec<String>,
    /// Lines planned to be added and updated, subscriptions planned to be added.
    new_lines: u32,
    updated_lines: u32,
    new_subscriptions: u32,
}

impl Progress {
    fn planned(now_ms: i64, plan: &RestorePlan) -> Self {
        let lines = plan.lines.as_deref().unwrap_or_default();
        let new_lines = lines.iter().filter(|l| l.action == LineAction::Add).count();
        let updated = lines
            .iter()
            .filter(|l| matches!(l.action, LineAction::Update(_)))
            .count();
        let new_subs = plan
            .subscriptions
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|s| s.action == SubscriptionAction::Add)
            .count();
        let mut steps = Vec::new();
        if new_subs > 0 {
            steps.push("subscriptions".to_owned());
        }
        if new_lines + updated > 0 {
            steps.push("lines".to_owned());
        }
        if plan.selection != SelectionChange::Unchanged {
            steps.push("selection".to_owned());
        }
        if plan.routing.is_some() {
            steps.push("routing".to_owned());
        }
        if plan.settings.is_some() {
            steps.push("settings".to_owned());
        }
        Progress {
            format: MARKER_FORMAT.to_owned(),
            version: 1,
            started_at: now_ms,
            steps,
            done: Vec::new(),
            new_lines: count(new_lines),
            updated_lines: count(updated),
            new_subscriptions: count(new_subs),
        }
    }

    fn has(&self, step: &str) -> bool {
        self.steps.iter().any(|s| s == step)
    }

    fn done(&mut self, step: &str) {
        if !self.done.iter().any(|s| s == step) {
            self.done.push(step.to_owned());
        }
    }

    /// The user's words for a step, with its count where there is one.
    fn part(&self, step: &str) -> Option<String> {
        Some(match step {
            "subscriptions" => text::restore_part_subscriptions(self.new_subscriptions),
            "lines" => text::restore_part_lines(self.new_lines.saturating_add(self.updated_lines)),
            "selection" => text::RESTORE_PART_SELECTION.to_owned(),
            "routing" => text::RESTORE_PART_ROUTING.to_owned(),
            "settings" => text::RESTORE_PART_SETTINGS.to_owned(),
            _ => return None,
        })
    }

    /// The sentence for the user after a restart.
    fn message(&self) -> String {
        let done: Vec<String> = self.done.iter().filter_map(|s| self.part(s)).collect();
        let missing: Vec<String> = self
            .steps
            .iter()
            .filter(|s| !self.done.contains(s))
            .filter_map(|s| self.part(s))
            .collect();
        text::restore_interrupted(&done, &missing)
    }
}

impl Hub {
    fn marker_path(&self) -> std::path::PathBuf {
        self.cfg.data_dir.join(MARKER_FILE)
    }

    /// Writes the marker (a whole new file, then renamed over the old one). A marker that
    /// cannot be written does not stop the restore: it is noted in the event log only.
    fn write_marker(&self, progress: &Progress) {
        let path = self.marker_path();
        let tmp = path.with_extension("json.tmp");
        let written = serde_json::to_vec(progress)
            .map_err(std::io::Error::other)
            .and_then(|bytes| std::fs::write(&tmp, bytes))
            .and_then(|()| std::fs::rename(&tmp, &path));
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            let _ = self.events.write(
                kinds::RESTORE_MARKER,
                &text::restore_marker_failed(&one_line(&e.to_string(), 160, "-")),
                None,
                EventLevel::Warn,
            );
        }
    }

    fn remove_marker(&self) {
        let _ = std::fs::remove_file(self.marker_path());
    }

    /// At start: a marker left by a restore that was cut short is told (activity, and the kept
    /// alert for the first interface with full access) and removed.
    pub(crate) fn tell_interrupted_restore(&self) {
        let path = self.marker_path();
        let Ok(bytes) = std::fs::read(&path) else {
            return;
        };
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("json.tmp"));
        let message = match serde_json::from_slice::<Progress>(&bytes) {
            Ok(p) if p.format == MARKER_FORMAT => p.message(),
            _ => text::restore_interrupted(&[], &[]),
        };
        self.event(kinds::RESTORE_INTERRUPTED, &message, EventLevel::Warn);
        let mut kept = lock(&self.sticky_alert);
        // One kept alert at a time; an earlier one (a restart loop, say) stays first. The
        // activity entry is there either way.
        if kept.is_none() {
            *kept = Some((
                self.now_ms(),
                qz_proto::Alert {
                    code: "RESTORE_INTERRUPTED".to_owned(),
                    level: qz_proto::Level::Warn,
                    title: text::RESTORE_INTERRUPTED_TITLE.to_owned(),
                    message: one_line(&message, MAX_TEXT_CHARS, "-"),
                    at: self.now(),
                    offer_switch: None,
                    line_id: None,
                },
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn notices_past_the_limit_end_in_one_sentence() {
        let draft = qz_node::import_text(
            "trojan://fake-password-0123456789@203.0.113.40:443?sni=a.example.com#t",
            &qz_node::ImportOptions::manual(),
        )
        .into_nodes()
        .pop()
        .unwrap()
        .draft;
        let line = qz_backup::store::RestoreLine {
            new_line: qz_store::NewLine {
                draft,
                insecure_confirmed: false,
            },
            subscription: None,
            action: LineAction::Add,
            pinned: None,
            rename: None,
            exit_check: None,
            notices: vec!["一".to_owned(), "二".to_owned(), "三".to_owned()],
        };
        let lines = vec![line; 500];
        let notes = line_notices(&lines);
        let max = qz_proto::limits::MAX_BACKUP_NOTES;
        let shown_lines = (max - 1) / 3;
        assert_eq!(notes.len(), shown_lines * 3 + 1);
        assert!(notes.len() <= max);
        assert_eq!(
            notes.last().unwrap().message,
            format!("还有 {} 条线路有类似情况。", 500 - shown_lines)
        );
        // Under the limit: one note per sentence, nothing more.
        assert_eq!(line_notices(&lines[..2]).len(), 6);
    }
}
