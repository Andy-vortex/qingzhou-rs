//! The 30 requests of the protocol. Every request body has already passed `qz-proto`'s
//! validation when it gets here; this module adds the business rules.

use std::collections::BTreeSet;
use std::sync::Arc;

use qz_diag::EventLevel;
use qz_engine::session::{Stage, StartRefusal};
use qz_node::{ImportOptions, InsecurePolicy, NodeId, Origin, SubscriptionId};
use qz_proto::limits::{MAX_DIAGNOSTICS_BYTES, MAX_NAME_CHARS, MAX_RUNNING_PROGRAMS};
use qz_proto::{
    AppInfo, DiagnosticsChunk, DiagnosticsExport, ErrorCode, ErrorInfo, ExportId,
    ImportConfirmation, ImportFailure, ImportPreview, ImportRejection, ImportResult, ImportSource,
    ImportSourceKind, LineId, PreferencesPatch, PreferencesView, PreviewId, RejectReason, Request,
    Response, RoutingUpdate, RunningPrograms,
};
use qz_store::{NewLine, StoreError, SubscriptionUrl};

use crate::activity::kinds;
use crate::auth::Caller;
use crate::deps::VpnCheck;
use crate::diagnostics::{Export, hash_file, read_chunk};
use crate::hub::Hub;
use crate::imports::{self, Preview};
use crate::text;
use crate::util::{lock, one_line, random_id};
use qz_proto::AccessLevel;

type Answer = Result<Response, ErrorInfo>;

/// A store error as a protocol error.
pub(crate) fn store_error(e: &StoreError) -> ErrorInfo {
    let code = match e {
        StoreError::LineNotFound | StoreError::SubscriptionNotFound => ErrorCode::NotFound,
        StoreError::Conflict => ErrorCode::Conflict,
        StoreError::Invalid(_) | StoreError::LimitExceeded(_) | StoreError::Unusable(_) => {
            ErrorCode::InvalidArgument
        }
        StoreError::SecretMissing => ErrorCode::InvalidArgument,
        StoreError::Io { .. } | StoreError::Unavailable(_) | StoreError::NewerFormat(_) => {
            ErrorCode::IoError
        }
        _ => ErrorCode::Internal,
    };
    match e {
        // What a line holds cannot be used: one plain sentence, the reason as detail (it
        // never holds secret values).
        StoreError::Unusable(_) => ErrorInfo::with_message(code, text::STORED_UNREADABLE).detail(
            one_line(&e.to_string(), qz_proto::limits::MAX_DETAIL_CHARS, "-"),
        ),
        StoreError::SecretMissing => ErrorInfo::with_message(code, text::SECRETS_UNREADABLE),
        _ => {
            let mut message = one_line(
                &e.to_string(),
                qz_proto::limits::MAX_TEXT_CHARS - 1,
                code.default_message(),
            );
            if !message.ends_with(['。', '？', '！']) {
                message.push('。');
            }
            ErrorInfo::with_message(code, message)
        }
    }
}

pub(crate) fn err(code: ErrorCode) -> ErrorInfo {
    ErrorInfo::new(code)
}

pub(crate) fn err_msg(code: ErrorCode, message: &str) -> ErrorInfo {
    ErrorInfo::with_message(code, message)
}

pub(crate) fn node_id(id: &LineId) -> Result<NodeId, ErrorInfo> {
    NodeId::parse(id.as_str()).map_err(|_| err(ErrorCode::NotFound))
}

fn sub_id(id: &qz_proto::SubscriptionId) -> Result<SubscriptionId, ErrorInfo> {
    SubscriptionId::parse(id.as_str()).map_err(|_| err(ErrorCode::NotFound))
}

impl Hub {
    /// The preferences as the protocol shows them.
    pub(crate) fn preferences_view(&self) -> PreferencesView {
        let p = self.store.preferences();
        let now = self.now_ms();
        PreferencesView {
            revision: p.revision,
            preferences: crate::convert::preferences(&p.preferences),
            troubleshoot_until: p
                .troubleshoot_until
                .filter(|t| t.unix_millis() > now)
                .map(crate::util::to_proto_time),
        }
    }

    /// Carries out one request.
    /// Carries out one request for `caller`, who was authorized for it already
    /// ([`crate::auth::Access::authorize`]).
    pub(crate) async fn handle(self: &Arc<Self>, request: Request, caller: &Caller) -> Answer {
        match request {
            Request::Ping => Ok(Response::Pong),
            Request::GetStatus => {
                let status = self.status();
                let status = match self.access.level(caller) {
                    AccessLevel::Full => status,
                    AccessLevel::Guest => crate::auth::guest_status(&status),
                };
                Ok(Response::Status {
                    snapshot: Box::new(status),
                })
            }
            Request::GetAccess => Ok(Response::Access {
                access: self.access.info(caller),
            }),
            Request::TakeOverManagement => {
                if self
                    .access
                    .succeeded(caller, crate::auth::Claim::TakeOver)?
                {
                    self.event(kinds::SETTINGS, text::MANAGER_TAKEN_OVER, EventLevel::Info);
                    lock(&self.backups).clear();
                    self.access_changed();
                }
                Ok(Response::Access {
                    access: self.access.info(caller),
                })
            }
            Request::GetRoutingSuggestions => self.routing_suggestions().await,
            Request::GetLineFingerprints { line_id } => self.line_fingerprints(&line_id),
            Request::RunSelfTest => self.run_self_test().await,
            Request::GetLineParams { line_id } => self.line_params(&line_id),
            Request::SetLineParams(update) => self.set_line_params(update).await,
            Request::ExportBackup { passphrase, ui } => {
                self.export_backup(caller, passphrase, ui).await
            }
            Request::PreviewRestore { text, passphrase } => {
                self.preview_restore(caller, text, passphrase).await
            }
            Request::ConfirmRestore { restore_id } => {
                self.confirm_restore(caller, &restore_id).await
            }
            Request::SetSharedControl { allowed } => {
                self.access.set_shared(allowed)?;
                // Recorded now, so the answer already shows the manager.
                let _ = self
                    .access
                    .succeeded(caller, crate::auth::Claim::IfUnclaimed);
                self.event(
                    kinds::SETTINGS,
                    if allowed {
                        text::SHARED_CONTROL_ON
                    } else {
                        text::SHARED_CONTROL_OFF
                    },
                    EventLevel::Info,
                );
                lock(&self.backups).clear();
                self.access_changed();
                Ok(Response::Access {
                    access: self.access.info(caller),
                })
            }
            Request::GetAppInfo => Ok(Response::AppInfo {
                info: AppInfo {
                    service_version: self.cfg.service_version.clone(),
                    sing_box_version: self.sing_box_version.clone(),
                    rules_updated_at: self.rules_updated_at(),
                },
            }),
            Request::Connect => self.connect_by_user().await,
            Request::Disconnect => {
                self.set_connection_wanted(false);
                self.with_session(|s| s.stop());
                if self.wait_stopped(self.cfg.stop_wait).await {
                    Ok(Response::Ack)
                } else {
                    Err(err_msg(ErrorCode::Busy, text::STOP_TIMEOUT))
                }
            }
            Request::ReconnectNow => {
                self.refuse_during_trial()?;
                // Idle or failed, "reconnect now" is a connection attempt like any other: the
                // same checks, the same record that the user wants to be connected.
                if matches!(self.stage(), Stage::Idle | Stage::Failed) {
                    return self.connect_by_user().await;
                }
                self.prepare_servers(None).await;
                self.with_session(|s| s.restart_now());
                Ok(Response::Ack)
            }
            Request::SelectLine { line_id } => {
                self.refuse_during_trial()?;
                self.select_line(&line_id).await
            }
            Request::VerifyNow => {
                self.with_session(|s| s.verify_now());
                Ok(Response::Ack)
            }
            Request::ListLines => Ok(self.lines_answer()),
            Request::RenameLine { line_id, name } => {
                let id = node_id(&line_id)?;
                self.store
                    .rename_line(&id, &name)
                    .map_err(|e| store_error(&e))?;
                self.event(
                    kinds::LINES_CHANGED,
                    &text::line_renamed(&name),
                    EventLevel::Info,
                );
                self.lines_changed();
                Ok(self.lines_answer())
            }
            Request::DeleteLines { line_ids } => self.delete_lines(&line_ids),
            Request::ReorderLines { line_ids } => self.reorder(&line_ids),
            Request::SetLinePinned { line_id, pinned } => {
                let id = node_id(&line_id)?;
                self.store
                    .set_pinned(&id, pinned)
                    .map_err(|e| store_error(&e))?;
                self.lines_changed();
                Ok(self.lines_answer())
            }
            Request::SetLineVerification {
                line_id,
                mode,
                via_relay,
            } => {
                let id = node_id(&line_id)?;
                let setting = crate::convert::exit_check(&mode, via_relay);
                let before = self.store.line(&id).map(|v| v.exit_check);
                self.store
                    .set_exit_check(&id, &setting)
                    .map_err(|e| store_error(&e))?;
                let after = self.store.line(&id).map(|v| v.exit_check);
                if before != after {
                    lock(&self.line_checks).remove(id.as_str());
                    if let Some(v) = self.store.line(&id) {
                        self.event(
                            kinds::LINES_CHANGED,
                            &text::verification_changed(v.name()),
                            EventLevel::Info,
                        );
                    }
                    let (active, _, _) = self.lines_in_use();
                    if active.as_deref() == Some(id.as_str()) {
                        self.with_session(|s| s.verify_now());
                    }
                }
                self.lines_changed();
                Ok(self.lines_answer())
            }
            Request::RefreshSubscriptions { subscription_id } => {
                let ids: Vec<SubscriptionId> = match subscription_id {
                    Some(id) => {
                        let id = sub_id(&id)?;
                        if !self.store.subscriptions().iter().any(|s| s.id == id) {
                            return Err(err(ErrorCode::NotFound));
                        }
                        vec![id]
                    }
                    None => self
                        .store
                        .subscriptions()
                        .into_iter()
                        .map(|s| s.id)
                        .collect(),
                };
                for id in ids {
                    self.spawn_refresh(id);
                }
                Ok(Response::Ack)
            }
            Request::RemoveSubscription { subscription_id } => {
                let id = sub_id(&subscription_id)?;
                self.remove_subscription(&id)
            }
            Request::PreviewImport { source } => self.preview(source).await,
            Request::ConfirmImport(c) => self.confirm(c),
            Request::GetRouting => Ok(Response::Routing {
                routing: self.routing_view(),
            }),
            Request::SetRouting(update) => self.set_routing(update).await,
            Request::ListRunningPrograms => self.running_programs(),
            Request::GetPreferences => Ok(Response::Preferences {
                preferences: self.preferences_view(),
            }),
            Request::SetPreferences(patch) => self.set_preferences(&patch),
            Request::ListActivity {
                before,
                limit,
                kinds,
            } => Ok(Response::Activity {
                page: self.activity.page(before, limit, &kinds),
            }),
            Request::TailCoreLog { after, max_lines } => Ok(Response::CoreLog {
                tail: self.core_lines.tail(after, max_lines),
            }),
            Request::ClearCoreLog => {
                self.core_lines.clear();
                self.corelog.clear_display();
                Ok(Response::Ack)
            }
            Request::ExportDiagnostics { ui_log } => self.export_diagnostics(ui_log).await,
            Request::ReadDiagnosticsChunk {
                export_id,
                offset,
                max_len,
            } => self.read_diagnostics(caller, &export_id, offset, max_len),
            Request::UpdateRules => self.update_rules().await.map(|()| Response::Ack),
            Request::PrepareQuit => {
                // Whatever a backup left in memory goes with the interface.
                lock(&self.backups).clear();
                self.set_connection_wanted(false);
                self.with_session(|s| s.stop());
                if self.wait_stopped(self.cfg.stop_wait).await {
                    Ok(Response::Ack)
                } else {
                    Err(err_msg(ErrorCode::Busy, text::STOP_TIMEOUT))
                }
            }
        }
    }

    fn lines_answer(&self) -> Response {
        Response::Lines {
            list: self.line_list(),
        }
    }

    // ------------------------------------------------------------------ connecting

    /// Remembers whether the user wants to be connected, so that a service restarted after a
    /// crash can restore the connection (see the crate documentation).
    pub(crate) fn set_connection_wanted(&self, wanted: bool) {
        let path = self.cfg.data_dir.join(crate::app::CONNECTED_FLAG);
        if wanted {
            let _ = std::fs::write(&path, b"1");
        } else {
            let _ = std::fs::remove_file(&path);
        }
    }

    /// Resolves line servers before the core starts (the configuration names them by checked
    /// address; see the crate documentation, "Lines in a configuration").
    pub(crate) async fn prepare_servers(&self, only: Option<&[NodeId]>) {
        let report = crate::core::resolve_servers(
            &self.store,
            &self.deps.resolver,
            &self.resolved,
            &self.unresolved,
            only,
            self.cfg.resolve_timeout,
        )
        .await;
        if !report.fallback.is_empty() {
            self.event(
                kinds::LINES_CHANGED,
                &text::resolve_fell_back(report.fallback.len()),
                EventLevel::Warn,
            );
        }
        if !report.timed_out.is_empty() {
            self.event(
                kinds::LINES_CHANGED,
                &text::resolve_timed_out(report.timed_out.len()),
                EventLevel::Warn,
            );
        }
        for (name, why) in report.failed {
            self.event(
                "state",
                &format!("{}（{name}）：{why}", text::RESOLVE_FAILED),
                EventLevel::Warn,
            );
        }
        let resolved = lock(&self.resolved).clone();
        crate::core::register_line_secrets(&self.store, &self.sanitizer, &resolved);
    }

    /// Checks for another sing-box and another VPN (in that order); `Some` when connecting must
    /// be refused. Only meaningful while the own core does not run.
    async fn start_refusal(&self) -> Option<(StartRefusal, Option<String>)> {
        if self.core.pid().is_some() {
            return None;
        }
        let foreign = self.foreign_core_running(None).await;
        if foreign.is_none() {
            // Cannot tell: connecting is not refused.
            self.check_timed_out(text::FOREIGN_UNKNOWN);
        }
        if foreign == Some(true) {
            self.foreign
                .store(true, std::sync::atomic::Ordering::SeqCst);
            return Some((StartRefusal::ForeignCore, None));
        }
        match self.other_vpn().await {
            Some(VpnCheck::OtherVpn { adapter }) => Some((StartRefusal::OtherVpn, Some(adapter))),
            Some(VpnCheck::Clear) => None,
            Some(VpnCheck::Error(e)) => {
                self.write_event(
                    "state",
                    text::VPN_UNKNOWN,
                    Some(serde_json::json!({ "error": e })),
                    EventLevel::Info,
                );
                None
            }
            None => {
                self.check_timed_out(text::VPN_UNKNOWN);
                None
            }
        }
    }

    /// Starts connecting (also used to restore a connection after an unexpected restart).
    pub(crate) async fn connect(self: &Arc<Self>) -> Answer {
        let gate = self.connect_gate.lock().await;
        self.connect_locked(gate).await
    }

    /// A connection the user asks for: like [`Hub::connect`], but answered `busy` at once when
    /// the self-test's trial run holds, or takes, the core while this one waits.
    async fn connect_by_user(self: &Arc<Self>) -> Answer {
        let trial = self.trial_started.notified();
        tokio::pin!(trial);
        trial.as_mut().enable();
        self.refuse_during_trial()?;
        let gate = tokio::select! {
            gate = self.connect_gate.lock() => gate,
            () = trial => {
                return Err(self
                    .refuse_during_trial()
                    .err()
                    .unwrap_or_else(|| err_msg(ErrorCode::Busy, text::TRIAL_BUSY)));
            }
        };
        self.connect_locked(gate).await
    }

    async fn connect_locked(self: &Arc<Self>, _gate: tokio::sync::MutexGuard<'_, ()>) -> Answer {
        self.connection_starts();
        let stage = self.stage();
        if matches!(stage, Stage::Idle | Stage::Failed)
            && let Some((refusal, detail)) = self.start_refusal().await
        {
            *lock(&self.refusal_detail) =
                detail.map(|a| format!("{}（{a}）", qz_engine::text::OTHER_VPN));
            self.with_session(|s| s.refuse_start(refusal));
            return Err(match refusal {
                StartRefusal::ForeignCore => err(ErrorCode::ForeignCore),
                StartRefusal::OtherVpn => err(ErrorCode::OtherVpnActive),
            });
        }
        *lock(&self.refusal_detail) = None;
        self.prepare_servers(None).await;
        if !self.install.verify_quiet() {
            // The session still runs the attempt: it refuses the core start and ends in
            // `failed` with `core_failed` and the reason, without running anything.
            self.raise_install_alert();
            self.with_session(|s| s.start());
            return Err(err_msg(ErrorCode::CoreStartFailed, crate::install::UNSAFE));
        }
        self.set_connection_wanted(true);
        self.with_session(|s| s.start());
        Ok(Response::Ack)
    }

    async fn select_line(self: &Arc<Self>, line: &LineId) -> Answer {
        let id = node_id(line)?;
        match self.line_ready(&id) {
            None => return Err(err(ErrorCode::NotFound)),
            Some(false) => {
                let why = self
                    .store
                    .line(&id)
                    .map_or(text::LINE_UNUSABLE, |v| text::line_unusable(&v.status));
                return Err(err_msg(ErrorCode::InvalidArgument, why));
            }
            Some(true) => {}
        }
        let stage = self.stage();
        if !matches!(stage, Stage::Idle | Stage::Failed) {
            self.prepare_servers(Some(std::slice::from_ref(&id))).await;
        }
        self.forget_if_changed(&id);
        self.with_session(|s| s.switch_to(&qz_engine::LineId::new(id.as_str())));
        // The session persists its choice through a notice; when it was already chosen
        // nothing changes, so make sure the store agrees either way.
        if self.store.selected_line().as_ref() != Some(&id) {
            self.store
                .select_line(Some(&id))
                .map_err(|e| store_error(&e))?;
            self.lines_changed();
        }
        // During the wait before an automatic reconnect, the chosen line is connected right away
        // (as the earlier version did), after the same checks as a connection: another core or
        // another VPN leaves the wait as it is. A failed recovery is not restarted by a switch.
        if stage == Stage::Restarting {
            if let Some((refusal, _)) = self.start_refusal().await {
                return Err(match refusal {
                    StartRefusal::ForeignCore => err(ErrorCode::ForeignCore),
                    StartRefusal::OtherVpn => err(ErrorCode::OtherVpnActive),
                });
            }
            if !self.install.verify_quiet() {
                self.raise_install_alert();
                return Err(err_msg(ErrorCode::CoreStartFailed, crate::install::UNSAFE));
            }
            self.with_session(|s| s.restart_now());
        }
        Ok(Response::Ack)
    }

    // ------------------------------------------------------------------ lines

    /// Refuses to remove lines the connection depends on: the active line, or the chosen one
    /// while not idle. Other lines may go while connected; a running configuration keeps them
    /// until the next connection.
    fn check_removable(&self, ids: &[NodeId], message: &str) -> Result<(), ErrorInfo> {
        let (active, desired, stage) = self.lines_in_use();
        let idle = matches!(stage, Stage::Idle | Stage::Failed);
        let hit = ids.iter().any(|id| {
            active.as_deref() == Some(id.as_str())
                || (!idle && desired.as_deref() == Some(id.as_str()))
        });
        if hit {
            Err(err_msg(ErrorCode::Busy, message))
        } else {
            Ok(())
        }
    }

    fn after_removal(self: &Arc<Self>, removal: &qz_store::Removal) {
        for id in &removal.removed_lines {
            lock(&self.line_checks).remove(id.as_str());
            self.sanitizer
                .remove_group(&format!("line-{}", id.as_str()));
        }
        let (_, desired, _) = self.lines_in_use();
        if desired.is_some_and(|d| removal.removed_lines.iter().any(|r| r.as_str() == d)) {
            self.with_session(|s| s.clear_selection());
        }
        self.lines_changed();
    }

    fn delete_lines(self: &Arc<Self>, ids: &[LineId]) -> Answer {
        let ids: Vec<NodeId> = ids.iter().map(node_id).collect::<Result<_, _>>()?;
        self.check_removable(&ids, text::LINE_IN_USE)?;
        let removal = self.store.remove_lines(&ids).map_err(|e| store_error(&e))?;
        self.event(
            kinds::LINES_CHANGED,
            &text::lines_deleted(removal.removed_lines.len()),
            EventLevel::Info,
        );
        self.after_removal(&removal);
        Ok(self.lines_answer())
    }

    fn reorder(self: &Arc<Self>, ids: &[LineId]) -> Answer {
        let listed: Vec<NodeId> = ids.iter().map(node_id).collect::<Result<_, _>>()?;
        let current: Vec<NodeId> = self.store.lines().into_iter().map(|v| v.id).collect();
        if listed.iter().any(|id| !current.contains(id)) {
            return Err(err(ErrorCode::NotFound));
        }
        let mut order = listed.clone();
        order.extend(current.into_iter().filter(|id| !listed.contains(id)));
        self.store
            .reorder_lines(&order)
            .map_err(|e| store_error(&e))?;
        self.event(
            kinds::LINES_CHANGED,
            text::LINES_REORDERED,
            EventLevel::Info,
        );
        self.lines_changed();
        Ok(self.lines_answer())
    }

    fn remove_subscription(self: &Arc<Self>, id: &SubscriptionId) -> Answer {
        let Some(sub) = self.store.subscriptions().into_iter().find(|s| &s.id == id) else {
            return Err(err(ErrorCode::NotFound));
        };
        let members: Vec<NodeId> = self
            .store
            .lines()
            .into_iter()
            .filter(|v| v.subscription() == Some(id))
            .map(|v| v.id)
            .collect();
        self.check_removable(&members, text::SUBSCRIPTION_IN_USE)?;
        let removal = self
            .store
            .remove_subscription(id)
            .map_err(|e| store_error(&e))?;
        self.sanitizer.remove_group(&format!("sub-{}", id.as_str()));
        self.event(
            kinds::LINES_CHANGED,
            &text::subscription_removed(&sub.name),
            EventLevel::Info,
        );
        self.after_removal(&removal);
        Ok(self.lines_answer())
    }

    // ------------------------------------------------------------------ routing, preferences

    async fn set_routing(self: &Arc<Self>, update: RoutingUpdate) -> Answer {
        self.write_routing(update, true).await
    }

    /// Checks and saves a routing as `set_routing` does (program names, locations, case
    /// correction marks), pushing `routing_changed` when it changed. `record` writes the activity
    /// entry for it (a restore writes its own).
    pub(crate) async fn write_routing(
        self: &Arc<Self>,
        update: RoutingUpdate,
        record: bool,
    ) -> Answer {
        let mut program_lines = Vec::new();
        for p in update.program_lines {
            let line_id =
                NodeId::parse(p.line_id.as_str()).map_err(|_| err(ErrorCode::InvalidArgument))?;
            if self.store.line(&line_id).is_none() {
                return Err(err_msg(ErrorCode::InvalidArgument, "指定的线路不存在。"));
            }
            program_lines.push(qz_store::ProgramLine {
                program: p.program,
                line_id,
            });
        }
        let routed: Vec<String> = program_lines.iter().map(|p| p.program.clone()).collect();
        if let Err(e) = qz_config::check_routing(&update.direct_programs, &routed) {
            return Err(err_msg(
                ErrorCode::InvalidArgument,
                &one_line(
                    &e.to_string(),
                    qz_proto::limits::MAX_TEXT_CHARS,
                    "分流设置无效",
                ),
            ));
        }
        let current = self.store.routing().routing;
        let before_names: Vec<String> = current
            .direct_programs
            .iter()
            .cloned()
            .chain(current.program_lines.iter().map(|p| p.program.clone()))
            .collect();
        let after_names: Vec<String> = update
            .direct_programs
            .iter()
            .cloned()
            .chain(routed.iter().cloned())
            .collect();
        let unchecked = self
            .check_added_programs(&before_names, &after_names)
            .await?;
        let routing = qz_store::Routing {
            direct_programs: update.direct_programs,
            program_lines,
        };
        let before = self.store.routing().revision;
        let after = self
            .store
            .set_routing(update.base_revision, routing)
            .map_err(|e| store_error(&e))?;
        let marks = self.set_unchecked_programs(unchecked);
        let view = self.routing_view();
        if after != before || marks {
            if record {
                self.event(kinds::SETTINGS, text::ROUTING_CHANGED, EventLevel::Info);
            }
            self.clients.event(qz_proto::Event::RoutingChanged {
                routing: view.clone(),
            });
            self.publish_status();
        }
        Ok(Response::Routing { routing: view })
    }

    fn set_preferences(self: &Arc<Self>, patch: &PreferencesPatch) -> Answer {
        let current = self.store.preferences();
        if patch.base_revision.is_some_and(|b| b != current.revision) {
            return Err(err(ErrorCode::Conflict));
        }
        let proto_now = crate::convert::preferences(&current.preferences);
        let next = patch.apply(&proto_now);
        let mut changed = false;
        if next != proto_now {
            let stored = crate::convert::store_preferences(&current.preferences, &next);
            self.store
                .set_preferences(patch.base_revision, stored)
                .map_err(|e| store_error(&e))?;
            changed = true;
            if next.switch_mode != proto_now.switch_mode {
                let mode =
                    crate::convert::engine_mode(self.store.preferences().preferences.switch_mode);
                self.with_session(|s| s.set_mode(mode));
            }
            self.event(kinds::SETTINGS, text::PREFERENCES_CHANGED, EventLevel::Info);
        }
        if let Some(on) = patch.troubleshoot {
            let until = on.then(|| self.deps.clock.now().plus(self.cfg.troubleshoot_duration));
            let before = self.store.preferences().revision;
            let after = self
                .store
                .set_troubleshoot_until(until)
                .map_err(|e| store_error(&e))?;
            if after != before {
                changed = true;
                self.event(
                    kinds::SETTINGS,
                    if on {
                        text::TROUBLESHOOT_ON
                    } else {
                        text::TROUBLESHOOT_OFF
                    },
                    EventLevel::Info,
                );
            }
        }
        let view = self.preferences_view();
        if changed {
            self.clients.event(qz_proto::Event::PreferencesChanged {
                preferences: view.clone(),
            });
            self.publish_status();
        }
        Ok(Response::Preferences { preferences: view })
    }

    fn running_programs(&self) -> Answer {
        // Only programs on a local disk outside the Windows directory are offered, and only names
        // the configuration accepts on a program list (qz-config's own check, which also leaves
        // out Qingzhou, sing-box and the shared system hosts). A name the user types in goes
        // through the same name check when the routing is saved, without a location check: only
        // the offered list is filtered by location.
        let mut names: Vec<String> = self
            .deps
            .programs
            .running_programs()
            .map_err(|e| err(ErrorCode::Internal).detail(one_line(&e, 256, "-")))?
            .into_iter()
            .filter(|(_, place)| *place == crate::deps::ProgramPlace::Local)
            .map(|(name, _)| name)
            .filter(|n| {
                n.chars().count() <= qz_proto::limits::MAX_PROGRAM_CHARS
                    && n.trim() == n
                    && qz_config::is_program(n)
            })
            .collect();
        names.sort_by_key(|n| n.to_lowercase());
        names.dedup_by(|a, b| a.to_lowercase() == b.to_lowercase());
        let truncated = names.len() > MAX_RUNNING_PROGRAMS;
        names.truncate(MAX_RUNNING_PROGRAMS);
        Ok(Response::RunningPrograms {
            programs: RunningPrograms {
                programs: names,
                truncated,
            },
        })
    }

    // ------------------------------------------------------------------ import

    async fn preview(self: &Arc<Self>, source: ImportSource) -> Answer {
        let kind = source.kind();
        let mut settings: Vec<Option<qz_proto::ImportedSettings>> = Vec::new();
        let mut own_format = false;
        let mut read_text =
            |text: &str, origin: Origin| -> Result<qz_node::ImportReport, ErrorInfo> {
                let options = ImportOptions {
                    origin,
                    insecure: InsecurePolicy::Allow,
                    address_policy: Default::default(),
                };
                match crate::lines_text::parse(text, &options) {
                    None => Ok(qz_node::import_text(text, &options)),
                    Some(Err(message)) => Err(err_msg(ErrorCode::InvalidArgument, &message)),
                    Some(Ok(parsed)) => {
                        own_format = true;
                        settings = parsed.settings;
                        Ok(parsed.report)
                    }
                }
            };
        let (report, url, group_name, size) = match source {
            ImportSource::Text { text } => {
                let size = text.len();
                let report = read_text(text.expose(), Origin::Manual)?;
                (report, None, None, size)
            }
            ImportSource::File { content, .. } => {
                let size = content.len();
                let report = read_text(content.expose(), Origin::File)?;
                (report, None, None, size)
            }
            ImportSource::Subscription { url, name } => {
                let url = SubscriptionUrl::new(url.expose().to_owned()).map_err(|e| {
                    err_msg(ErrorCode::UnsafeUrl, &one_line(&e.to_string(), 256, "-"))
                })?;
                let host = url.host();
                let downloaded =
                    self.deps
                        .subscriptions
                        .fetch(url.expose())
                        .await
                        .map_err(|f| {
                            err(ErrorCode::FetchFailed).detail(one_line(
                                &f.detail,
                                qz_proto::limits::MAX_DETAIL_CHARS,
                                "-",
                            ))
                        })?;
                let size = downloaded.body.len();
                let report = qz_node::import(
                    &downloaded.body,
                    &ImportOptions {
                        origin: Origin::Manual,
                        insecure: InsecurePolicy::Allow,
                        address_policy: Default::default(),
                    },
                );
                let group = name.unwrap_or(host);
                (
                    report,
                    Some(url),
                    Some(one_line(&group, MAX_NAME_CHARS, "订阅")),
                    size,
                )
            }
        };
        let format = if own_format {
            Some(qz_proto::ImportFormat::QingzhouLines)
        } else {
            report.format.map(imports::format)
        };
        let base64_wrapped = report.base64_wrapped;
        let (held, shown, truncated) = imports::entries(report, &settings, &self.store);
        let id = random_id().ok_or_else(|| err(ErrorCode::Internal))?;
        let now = self.now_ms();
        let ttl = i64::try_from(self.cfg.preview_ttl.as_millis()).unwrap_or(i64::MAX);
        let expires_at = now.saturating_add(ttl);
        let preview = ImportPreview {
            preview_id: PreviewId::new(id.clone()).map_err(|_| err(ErrorCode::Internal))?,
            expires_at: qz_proto::Timestamp(
                expires_at.clamp(0, qz_proto::limits::MAX_TIMESTAMP_MS),
            ),
            source: kind,
            format,
            base64_wrapped,
            group_name: group_name.clone(),
            entries: shown,
            truncated,
        };
        lock(&self.previews).insert(
            Preview {
                id,
                expires_at,
                kind,
                url,
                group_name,
                entries: held,
                size,
            },
            now,
        );
        Ok(Response::ImportPreview { preview })
    }

    fn confirm(self: &Arc<Self>, c: ImportConfirmation) -> Answer {
        let now = self.now_ms();
        let Some(preview) = lock(&self.previews).take(c.preview_id.as_str(), now) else {
            return Err(err(ErrorCode::NotFound));
        };
        let accept: BTreeSet<u32> = c.accept.iter().copied().collect();
        let allow: BTreeSet<u32> = c.allow_insecure.iter().copied().collect();
        let mut failed: Vec<ImportFailure> = Vec::new();
        let fail =
            |index: u32, name: Option<String>, reason: RejectReason, message: &str| ImportFailure {
                index,
                name,
                rejection: ImportRejection {
                    reason,
                    message: message.to_owned(),
                },
            };
        let mut chosen: Vec<(u32, Option<String>, NewLine, Option<NodeId>)> = Vec::new();
        for index in &accept {
            let Some(entry) = preview.entries.iter().find(|e| e.index == *index) else {
                failed.push(fail(
                    *index,
                    None,
                    RejectReason::Malformed,
                    text::ENTRY_NOT_IMPORTABLE,
                ));
                continue;
            };
            let Some(draft) = &entry.draft else {
                let rejection = entry.rejection.clone().unwrap_or(ImportRejection {
                    reason: RejectReason::Malformed,
                    message: text::ENTRY_NOT_IMPORTABLE.to_owned(),
                });
                failed.push(ImportFailure {
                    index: *index,
                    name: entry.name.clone(),
                    rejection,
                });
                continue;
            };
            if entry.insecure && !allow.contains(index) {
                failed.push(fail(
                    *index,
                    entry.name.clone(),
                    RejectReason::InsecureNotAllowed,
                    text::INSECURE_NOT_ALLOWED,
                ));
                continue;
            }
            chosen.push((
                *index,
                entry.name.clone(),
                NewLine {
                    draft: (**draft).clone(),
                    insecure_confirmed: entry.insecure,
                },
                entry.duplicate_of.clone(),
            ));
        }
        let result = match preview.kind {
            ImportSourceKind::Subscription => {
                self.confirm_subscription(&preview, c.group_name.as_deref(), chosen, failed)?
            }
            ImportSourceKind::Text | ImportSourceKind::File => {
                let settings: std::collections::HashMap<u32, qz_proto::ImportedSettings> = preview
                    .entries
                    .iter()
                    .filter_map(|e| Some((e.index, e.settings.clone()?)))
                    .collect();
                self.confirm_lines(chosen, failed, &settings)?
            }
        };
        self.event(
            kinds::LINES_IMPORTED,
            &text::lines_imported(result.added.len(), result.updated.len()),
            EventLevel::Info,
        );
        self.lines_changed();
        Ok(Response::ImportResult { result })
    }

    fn confirm_lines(
        &self,
        chosen: Vec<(u32, Option<String>, NewLine, Option<NodeId>)>,
        mut failed: Vec<ImportFailure>,
        settings: &std::collections::HashMap<u32, qz_proto::ImportedSettings>,
    ) -> Result<ImportResult, ErrorInfo> {
        // (index, line) pairs whose settings are applied once the lines are stored.
        let mut settle: Vec<(u32, NodeId)> = Vec::new();
        let mut new_indices: Vec<u32> = Vec::new();
        let mut updated = Vec::new();
        let mut unchanged = 0u32;
        let mut new_lines = Vec::new();
        let mut room = qz_store::limits::MAX_LINES.saturating_sub(self.store.lines().len());
        for (index, name, line, dup) in chosen {
            if let Some(existing) = dup.filter(|d| self.store.line(d).is_some()) {
                settle.push((index, existing.clone()));
                let same = self
                    .store
                    .node(&existing)
                    .is_ok_and(|n| imports::same_line(&n, &line.draft));
                if same {
                    unchanged += 1;
                } else {
                    self.store
                        .replace_line(&existing, line)
                        .map_err(|e| store_error(&e))?;
                    if let Ok(id) = LineId::new(existing.as_str()) {
                        updated.push(id);
                    }
                }
                continue;
            }
            if room == 0 {
                failed.push(ImportFailure {
                    index,
                    name,
                    rejection: ImportRejection {
                        reason: RejectReason::TooMany,
                        message: text::TOO_MANY_LINES.to_owned(),
                    },
                });
                continue;
            }
            room -= 1;
            new_indices.push(index);
            new_lines.push(line);
        }
        let ids = self
            .store
            .add_lines(new_lines)
            .map_err(|e| store_error(&e))?;
        settle.extend(new_indices.into_iter().zip(ids.iter().cloned()));
        for (index, id) in settle {
            if let Some(s) = settings.get(&index) {
                self.apply_import_settings(&id, s)
                    .map_err(|e| store_error(&e))?;
            }
        }
        failed.sort_by_key(|f| f.index);
        Ok(ImportResult {
            added: ids
                .iter()
                .filter_map(|id| LineId::new(id.as_str()).ok())
                .collect(),
            updated,
            unchanged,
            failed,
            subscription_id: None,
        })
    }

    fn confirm_subscription(
        &self,
        preview: &Preview,
        group_name: Option<&str>,
        chosen: Vec<(u32, Option<String>, NewLine, Option<NodeId>)>,
        mut failed: Vec<ImportFailure>,
    ) -> Result<ImportResult, ErrorInfo> {
        let Some(url) = preview.url.clone() else {
            return Err(err(ErrorCode::Internal));
        };
        let room = qz_store::limits::MAX_LINES.saturating_sub(self.store.lines().len());
        let mut lines = Vec::new();
        for (i, (index, name, line, _)) in chosen.into_iter().enumerate() {
            if i >= room {
                failed.push(ImportFailure {
                    index,
                    name,
                    rejection: ImportRejection {
                        reason: RejectReason::TooMany,
                        message: text::TOO_MANY_LINES.to_owned(),
                    },
                });
            } else {
                lines.push(line);
            }
        }
        let name = group_name
            .map(str::to_owned)
            .or_else(|| preview.group_name.clone())
            .unwrap_or_else(|| url.host());
        let host = url.host();
        let id = self
            .store
            .add_subscription(&name, url.clone())
            .map_err(|e| store_error(&e))?;
        self.sanitizer.set_group(
            &format!("sub-{}", id.as_str()),
            [
                (qz_diag::SensitiveKind::Url, url.expose().to_owned()),
                (qz_diag::SensitiveKind::Url, host),
            ],
        );
        let outcome = match self.store.replace_subscription_lines(&id, lines) {
            Ok(o) => o,
            Err(e) => {
                let _ = self.store.remove_subscription(&id);
                return Err(store_error(&e));
            }
        };
        failed.sort_by_key(|f| f.index);
        Ok(ImportResult {
            added: outcome
                .added
                .iter()
                .filter_map(|id| LineId::new(id.as_str()).ok())
                .collect(),
            updated: Vec::new(),
            unchanged: u32::try_from(outcome.unchanged.len()).unwrap_or(u32::MAX),
            failed,
            subscription_id: qz_proto::SubscriptionId::new(id.as_str()).ok(),
        })
    }

    // ------------------------------------------------------------------ diagnostics

    async fn export_diagnostics(self: &Arc<Self>, ui_log: Option<String>) -> Answer {
        // One export at a time, service-wide; a second request while one runs is answered `busy`.
        let Ok(_exporting) = self.export_gate.try_lock() else {
            return Err(err_msg(ErrorCode::Busy, text::EXPORT_BUSY));
        };
        let input = self.bundle_input(ui_log);
        let dir = self.cfg.data_dir.join(crate::app::EXPORT_DIR);
        let sanitizer = self.sanitizer.clone();
        let clock = crate::app::DiagClock {
            clock: self.deps.clock.clone(),
            offset: self.offset,
        };
        let path = tokio::task::spawn_blocking(move || {
            qz_diag::export_bundle(&dir, &input, &sanitizer, &clock)
        })
        .await
        .map_err(|_| err(ErrorCode::Internal))?
        .map_err(|e| {
            err(ErrorCode::IoError).detail(one_line(
                &e.to_string(),
                qz_proto::limits::MAX_DETAIL_CHARS,
                "-",
            ))
        })?;
        let hashed = {
            let p = path.clone();
            tokio::task::spawn_blocking(move || hash_file(&p))
                .await
                .map_err(|_| err(ErrorCode::Internal))?
        };
        let (sha256, size) = hashed.map_err(|_| err(ErrorCode::IoError))?;
        if size > MAX_DIAGNOSTICS_BYTES {
            let _ = std::fs::remove_file(&path);
            return Err(err(ErrorCode::IoError));
        }
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let id = random_id().ok_or_else(|| err(ErrorCode::Internal))?;
        let now = self.now_ms();
        let ttl = i64::try_from(self.cfg.export_ttl.as_millis()).unwrap_or(i64::MAX);
        lock(&self.exports).insert(
            Export {
                id: id.clone(),
                path,
                size,
                expires_at: now.saturating_add(ttl),
            },
            now,
        );
        let _ = self.events.write(
            kinds::DIAGNOSTICS,
            &qz_diag::bundle::exported_event_message(&file_name),
            None,
            EventLevel::Info,
        );
        Ok(Response::DiagnosticsExported {
            export: DiagnosticsExport {
                export_id: ExportId::new(id).map_err(|_| err(ErrorCode::Internal))?,
                file_name,
                size_bytes: size,
                sha256,
            },
        })
    }

    fn read_diagnostics(
        &self,
        caller: &Caller,
        id: &ExportId,
        offset: u64,
        max_len: u32,
    ) -> Answer {
        if let Some(answer) = self.read_backup_chunk(caller, id, offset, max_len) {
            return answer;
        }
        let now = self.now_ms();
        let Some(export) = lock(&self.exports).get(id.as_str(), now) else {
            return Err(err(ErrorCode::NotFound));
        };
        if offset > export.size {
            return Err(err(ErrorCode::InvalidArgument));
        }
        let max = usize::try_from(max_len).unwrap_or(usize::MAX);
        let bytes = read_chunk(&export.path, offset, max).map_err(|_| err(ErrorCode::IoError))?;
        let end = offset.saturating_add(bytes.len() as u64);
        let chunk = DiagnosticsChunk::from_bytes(id.clone(), offset, &bytes, end >= export.size)
            .map_err(|_| err(ErrorCode::Internal))?;
        Ok(Response::DiagnosticsChunk { chunk })
    }

    fn bundle_input(&self, ui_log: Option<String>) -> qz_diag::BundleInput {
        // The other core's program path names a folder on this machine: not in the package.
        let mut status = self.status();
        status.foreign_core_process = None;
        let status = serde_json::to_value(status).unwrap_or_default();
        let preferences =
            serde_json::to_value(self.preferences_view().preferences).unwrap_or_default();
        let lines = self
            .store
            .lines()
            .iter()
            .map(|v| {
                let server = v.profile.spec.server();
                qz_diag::LineSummary {
                    id: v.id.as_str().to_owned(),
                    name: v.name().to_owned(),
                    protocol: v.profile.spec.protocol().id().to_owned(),
                    server: Some(server.host.to_config_string()),
                    port: Some(server.port.get()),
                    server_name: None,
                    pinned: v.pinned,
                    secret_set: v.status != qz_store::LineStatus::MissingSecrets,
                }
            })
            .collect();
        let mut log_files = self.events.file_paths();
        log_files.extend(self.corelog.file_paths());
        // The service's own log (see `service_log`); missing files are skipped.
        let service_log = self
            .cfg
            .data_dir
            .join(crate::app::LOG_DIR)
            .join(crate::service_log::FILE_NAME);
        log_files.push(service_log.with_extension("log.1"));
        log_files.push(service_log);
        qz_diag::BundleInput {
            version: qz_diag::VersionInfo {
                app: self.cfg.service_version.clone(),
                core: self.sing_box_version.clone().unwrap_or_default(),
                os: crate::util::os_version().unwrap_or_default(),
            },
            status,
            lines,
            preferences,
            core_tail: self.corelog.tail(),
            activity: self
                .corelog
                .display()
                .iter()
                .map(|a| a.to_string())
                .collect(),
            log_files,
            config: None,
            self_test: crate::util::lock(&self.last_self_test)
                .as_ref()
                .and_then(|r| serde_json::to_value(r).ok()),
            ui_log: ui_log.map(|t| ui_log_tail(&t)),
        }
    }
}

impl Hub {
    /// Whether another sing-box runs (`own` is excluded), within the system-check limit; `None`
    /// when the check did not finish in time or failed ("cannot tell").
    /// When one runs, which process it is is kept for the status (full access only).
    pub(crate) async fn foreign_core_running(&self, own: Option<u32>) -> Option<bool> {
        let detector = self.deps.foreign.clone();
        let (running, process) = tokio::time::timeout(
            self.cfg.system_check_timeout,
            tokio::task::spawn_blocking(move || {
                let running = detector.foreign_core_running(own);
                let process = if running {
                    detector.foreign_core_process(own)
                } else {
                    None
                };
                (running, process)
            }),
        )
        .await
        .ok()?
        .ok()?;
        *lock(&self.foreign_process) = process.and_then(|(pid, path)| {
            (pid != 0).then(|| qz_proto::ForeignCoreProcess {
                pid,
                path: path.as_deref().and_then(shown_path),
            })
        });
        Some(running)
    }

    fn check_timed_out(&self, message: &str) {
        self.write_event(
            "state",
            message,
            Some(serde_json::json!({
                "error": "timed out",
                "limit_ms": u64::try_from(self.cfg.system_check_timeout.as_millis()).unwrap_or(u64::MAX),
            })),
            EventLevel::Info,
        );
    }

    /// The other-VPN check within the system-check limit; `None` when it did not finish in time.
    pub(crate) async fn other_vpn(&self) -> Option<VpnCheck> {
        let detector = self.deps.other_vpn.clone();
        tokio::time::timeout(
            self.cfg.system_check_timeout,
            tokio::task::spawn_blocking(move || detector.check()),
        )
        .await
        .ok()?
        .ok()
    }
}

impl Hub {
    /// Applies the settings an imported line carried (Qingzhou's own line text).
    fn apply_import_settings(
        &self,
        id: &NodeId,
        s: &qz_proto::ImportedSettings,
    ) -> Result<(), StoreError> {
        if s.verification.is_some() || s.via_relay.is_some() {
            let current = self
                .store
                .line(id)
                .map(|v| v.exit_check)
                .unwrap_or_default();
            let via_relay = s.via_relay.unwrap_or(current.via_relay);
            let setting = match &s.verification {
                Some(mode) => crate::convert::exit_check(mode, via_relay),
                None => qz_store::ExitCheckSetting {
                    via_relay,
                    ..current
                },
            };
            self.store.set_exit_check(id, &setting)?;
            lock(&self.line_checks).remove(id.as_str());
        }
        if let Some(pinned) = s.pinned {
            self.store.set_pinned(id, pinned)?;
        }
        Ok(())
    }
}

impl Hub {
    /// While the self-test's trial run holds the core, a connection the user asks for is
    /// answered `busy` at once instead of waiting for it. (A connection restored after a restart
    /// waits for the trial run and then goes ahead.)
    fn refuse_during_trial(&self) -> Result<(), ErrorInfo> {
        if self.trial_running.load(std::sync::atomic::Ordering::SeqCst) {
            Err(err_msg(ErrorCode::Busy, text::TRIAL_BUSY))
        } else if self
            .restore_running
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            Err(err_msg(ErrorCode::Busy, text::RESTORE_BUSY))
        } else {
            Ok(())
        }
    }
}

impl Hub {
    /// When the core ended unexpectedly and an automatic reconnect is due, the server names are
    /// looked up again (as the earlier version did for every configuration it built), once per
    /// reconnect, in the background: the reconnect does not wait for it, uses the new addresses
    /// if they arrived in time and otherwise the last known ones, within the usual time limit
    /// for a batch of lookups. A reconnect asked for by the user ("reconnect now") looks them up
    /// itself.
    pub(crate) fn resolve_for_restart(self: &Arc<Self>) {
        use std::sync::atomic::Ordering;
        if self.stage() != Stage::Restarting {
            self.restart_resolved.store(false, Ordering::SeqCst);
            return;
        }
        if self.restart_resolved.swap(true, Ordering::SeqCst) {
            return;
        }
        let hub = self.clone();
        self.rt.spawn(async move {
            hub.prepare_servers(None).await;
        });
    }
}

/// A program path as shown to the user: one line, at most
/// [`qz_proto::limits::MAX_PROCESS_PATH_CHARS`] characters; a longer one keeps its end (the
/// program's folder and file name) after a leading `…`. `None` for an empty or unprintable path.
pub(crate) fn shown_path(path: &str) -> Option<String> {
    let max = qz_proto::limits::MAX_PROCESS_PATH_CHARS;
    let clean: String = path
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200e}' | '\u{200f}' | '\u{061c}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect();
    let clean = clean.trim();
    if clean.is_empty() {
        return None;
    }
    let count = clean.chars().count();
    if count <= max {
        return Some(clean.to_owned());
    }
    let tail: String = clean.chars().skip(count - (max - 1)).collect();
    Some(format!("…{tail}"))
}

#[cfg(test)]
mod shown_path_tests {
    use super::shown_path;
    use qz_proto::limits::MAX_PROCESS_PATH_CHARS;

    #[test]
    fn long_paths_keep_their_end() {
        assert_eq!(
            shown_path(r" D:\tools\sing-box.exe ").as_deref(),
            Some(r"D:\tools\sing-box.exe")
        );
        assert_eq!(shown_path("\u{202e}\n"), None);
        let long = format!(r"D:\{}\sing-box.exe", "目录".repeat(200));
        let shown = shown_path(&long).unwrap();
        assert_eq!(shown.chars().count(), MAX_PROCESS_PATH_CHARS);
        assert!(shown.starts_with('…') && shown.ends_with(r"\sing-box.exe"));
    }
}

/// The part of the interface's log that goes into a diagnostics package: at most
/// [`qz_proto::limits::MAX_UI_LOG_BYTES`] bytes from its end, starting at a whole character.
pub(crate) fn ui_log_tail(text: &str) -> String {
    let max = qz_proto::limits::MAX_UI_LOG_BYTES;
    if text.len() <= max {
        return text.to_owned();
    }
    let mut start = text.len() - max;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text.get(start..).unwrap_or_default().to_owned()
}

#[cfg(test)]
mod ui_log_tests {
    use super::ui_log_tail;
    use qz_proto::limits::MAX_UI_LOG_BYTES;

    #[test]
    fn a_long_interface_log_keeps_its_end() {
        assert_eq!(ui_log_tail("short"), "short");
        let long = format!("{}最后一行", "界".repeat(MAX_UI_LOG_BYTES));
        let tail = ui_log_tail(&long);
        assert!(tail.len() <= MAX_UI_LOG_BYTES && tail.len() > MAX_UI_LOG_BYTES - 4);
        assert!(tail.ends_with("最后一行"));
    }
}
