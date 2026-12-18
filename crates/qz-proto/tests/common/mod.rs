//! Sample messages shared by the integration tests. Addresses are documentation ranges and
//! credentials are obviously fake.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use qz_proto::*;

pub fn line_id(s: &str) -> LineId {
    LineId::new(s).unwrap()
}

pub fn sub_id(s: &str) -> SubscriptionId {
    SubscriptionId::new(s).unwrap()
}

pub fn preview_id() -> PreviewId {
    PreviewId::new("pv-01").unwrap()
}

pub fn export_id() -> ExportId {
    ExportId::new("diag-01").unwrap()
}

pub const T0: Timestamp = Timestamp(1_790_000_000_000);

pub fn later(ms: i64) -> Timestamp {
    Timestamp(T0.0 + ms)
}

pub fn verification() -> Verification {
    Verification {
        line_id: line_id("a1b2c3"),
        checked_at: later(60_000),
        overall: Verdict::Warning,
        exit_ip: Some("198.51.100.7".into()),
        domain_exit_ip: None,
        real_ip_masked: Some("203.0.x.x".into()),
        expected_ips: vec!["198.51.100.7".into()],
        dns_through_tunnel: Some(false),
        china_reachable: true,
        findings: vec![
            Finding {
                code: FindingCode::ExitOk,
                verdict: Verdict::Ok,
            },
            Finding {
                code: FindingCode::DnsBypass,
                verdict: Verdict::Warning,
            },
        ],
    }
}

pub fn status_snapshot() -> StatusSnapshot {
    StatusSnapshot {
        stage: Stage::Connected,
        health: Health::Yellow,
        selected_line: Some(line_id("a1b2c3")),
        active_line: Some(line_id("a1b2c3")),
        previous_line: None,
        connected_since: Some(T0),
        checking: false,
        switch_mode: SwitchMode::Seamless,
        loaded_switch_mode: Some(SwitchMode::Seamless),
        switching_seamless: true,
        last_switch_closed: Some(3),
        verification: Some(verification()),
        restart: None,
        line_retry: None,
        failure: None,
        failure_detail: None,
        foreign_core: false,
        foreign_core_process: None,
        direct_program_count: 1,
        notices: vec![SystemNotice {
            id: 7,
            at: later(30_000),
            notice: SystemNoticeKind::PortsExhausted {
                protocol: PortProtocol::Udp,
                top_program: Some("example.exe".into()),
            },
        }],
        updated_at: later(90_000),
    }
}

pub fn restarting_snapshot() -> StatusSnapshot {
    let mut s = status_snapshot();
    s.stage = Stage::Restarting;
    s.health = Health::Red;
    s.restart = Some(RestartInfo {
        core_stopped_at: later(100_000),
        reconnect_at: Some(later(110_000)),
        attempt: 1,
    });
    s.verification = Some(Verification {
        overall: Verdict::Danger,
        exit_ip: Some("203.0.x.x".into()),
        findings: vec![Finding {
            code: FindingCode::ExitLeak,
            verdict: Verdict::Danger,
        }],
        ..verification()
    });
    s
}

pub fn failed_snapshot() -> StatusSnapshot {
    let mut s = status_snapshot();
    s.stage = Stage::Failed;
    s.health = Health::Gray;
    s.active_line = None;
    s.connected_since = None;
    s.loaded_switch_mode = None;
    s.verification = None;
    s.failure = Some(FailureReason::ConfigRejected);
    s.failure_detail = Some("outbound[0]: unknown field".into());
    s
}

pub fn learn() -> LineVerification {
    LineVerification {
        mode: LineVerifyMode::Learn,
        via_relay: false,
        remembered_exit: Some("198.51.100.7".into()),
        remembered_at: Some(T0),
    }
}

pub fn line_list() -> LineList {
    LineList {
        revision: 3,
        selected: Some(line_id("a1b2c3")),
        lines: vec![
            LineSummary {
                id: line_id("a1b2c3"),
                name: "示例线路".into(),
                kind: LineKind::Hysteria2,
                transport: None,
                server: "203.0.113.10:443".into(),
                source: LineSource::Manual,
                pinned: true,
                usable: true,
                unusable_reason: None,
                has_secret: true,
                insecure_tls: false,
                verification: learn(),
                last_check: Some(LineCheck {
                    at: T0,
                    verdict: Verdict::Ok,
                    worst: None,
                    exit_ip: Some("198.51.100.7".into()),
                }),
            },
            LineSummary {
                id: line_id("d4e5f6"),
                name: "备用线路".into(),
                kind: LineKind::Vless,
                transport: Some("reality".into()),
                server: "[2001:db8::10]:8443".into(),
                source: LineSource::Subscription {
                    subscription_id: sub_id("s01"),
                },
                pinned: false,
                usable: false,
                unusable_reason: Some(UnusableReason::MissingSecret),
                has_secret: false,
                insecure_tls: true,
                verification: LineVerification {
                    mode: LineVerifyMode::Fixed {
                        exits: vec!["198.51.100.0/24".into(), "203.0.113.7".into()],
                    },
                    via_relay: true,
                    remembered_exit: None,
                    remembered_at: None,
                },
                last_check: Some(LineCheck {
                    at: T0,
                    verdict: Verdict::Danger,
                    worst: Some(FindingCode::ExitViaRelay),
                    exit_ip: Some("203.0.113.10".into()),
                }),
            },
        ],
        subscriptions: vec![SubscriptionSummary {
            id: sub_id("s01"),
            name: "示例订阅".into(),
            host: "sub.example.com".into(),
            line_count: 1,
            updated_at: Some(T0),
            updating: false,
            last_error: Some(SubscriptionError {
                code: SubscriptionErrorCode::HttpStatus,
                at: later(5_000),
                detail: Some("HTTP 503".into()),
            }),
        }],
    }
}

pub fn import_source() -> ImportSource {
    ImportSource::Text {
        text: SecretText::new(
            "hysteria2://fake-password@203.0.113.10:443/?sni=example.com#Example\n",
        ),
    }
}

pub fn import_preview() -> ImportPreview {
    ImportPreview {
        preview_id: preview_id(),
        expires_at: later(600_000),
        source: ImportSourceKind::Text,
        format: Some(ImportFormat::ShareLinks),
        base64_wrapped: false,
        group_name: None,
        entries: vec![
            PreviewEntry {
                index: 0,
                name: Some("Example".into()),
                kind: Some(LineKind::Hysteria2),
                detected: None,
                server: Some("203.0.113.10:443".into()),
                insecure_tls: true,
                duplicate_of: Some(line_id("a1b2c3")),
                warnings: vec![
                    ImportWarning {
                        code: ImportWarningCode::InsecureTls,
                        note: None,
                    },
                    ImportWarning {
                        code: ImportWarningCode::DroppedField,
                        note: Some("obfs".into()),
                    },
                ],
                rejection: None,
                settings: Some(ImportedSettings {
                    verification: Some(LineVerifyMode::Fixed {
                        exits: vec!["198.51.100.7".into()],
                    }),
                    via_relay: Some(true),
                    pinned: Some(false),
                }),
            },
            PreviewEntry {
                index: 1,
                name: None,
                kind: None,
                detected: Some("ssr".into()),
                server: None,
                insecure_tls: false,
                duplicate_of: None,
                warnings: vec![],
                rejection: Some(ImportRejection {
                    reason: RejectReason::UnsupportedProtocol,
                    message: "不支持 ShadowsocksR。".into(),
                }),
                settings: None,
            },
        ],
        truncated: false,
    }
}

pub fn import_confirmation() -> ImportConfirmation {
    ImportConfirmation {
        preview_id: preview_id(),
        accept: vec![0],
        allow_insecure: vec![0],
        group_name: None,
    }
}

pub fn import_result() -> ImportResult {
    ImportResult {
        added: vec![],
        updated: vec![line_id("a1b2c3")],
        unchanged: 0,
        failed: vec![ImportFailure {
            index: 2,
            name: Some("Other".into()),
            rejection: ImportRejection {
                reason: RejectReason::InsecureNotAllowed,
                message: "这条线路不校验证书，未获确认。".into(),
            },
        }],
        subscription_id: None,
    }
}

pub fn routing() -> Routing {
    Routing {
        revision: 2,
        direct_programs: vec!["remote-desktop.exe".into()],
        program_lines: vec![ProgramLine {
            program: "example.exe".into(),
            line_id: line_id("a1b2c3"),
        }],
        unchecked_programs: vec!["remote-desktop.exe".into()],
        program_line_states: vec![ProgramLineState {
            program: "example.exe".into(),
            status: ProgramLineStatus::Unavailable,
            reason: Some("线路缺少密钥".into()),
        }],
    }
}

pub fn routing_update() -> RoutingUpdate {
    let r = routing();
    RoutingUpdate {
        base_revision: Some(r.revision),
        direct_programs: r.direct_programs,
        program_lines: r.program_lines,
    }
}

pub fn preferences() -> Preferences {
    Preferences {
        theme: Theme::System,
        close_to_tray: true,
        launch_at_login: false,
        connect_on_launch: false,
        switch_mode: SwitchMode::Seamless,
        hide_after_connect: false,
    }
}

pub fn preferences_view() -> PreferencesView {
    PreferencesView {
        revision: 5,
        preferences: preferences(),
        troubleshoot_until: Some(later(1_800_000)),
    }
}

pub fn app_info() -> AppInfo {
    AppInfo {
        service_version: "0.1.0".into(),
        sing_box_version: Some("1.14.2".into()),
        rules_updated_at: Some(T0),
    }
}

pub fn activity_entry(seq: u64) -> ActivityEntry {
    ActivityEntry {
        seq,
        at: T0,
        kind: ActivityKind::LineSwitched,
        level: Level::Info,
        message: "已切换到示例线路。".into(),
    }
}

pub fn core_log_lines() -> Vec<CoreLogLine> {
    vec![
        CoreLogLine {
            seq: 10,
            at: Some(T0),
            level: LogLevel::Info,
            text: "outbound/hysteria2[a1b2c3]: connection to example.com:443".into(),
            connection: Some(ConnectionInfo {
                route: RouteKind::Line,
                line_id: Some(line_id("a1b2c3")),
                target: "example.com:443".into(),
                reason: Some("海外网站".into()),
                error: None,
            }),
        },
        CoreLogLine {
            seq: 11,
            at: None,
            level: LogLevel::Error,
            text: "connection refused".into(),
            connection: Some(ConnectionInfo {
                route: RouteKind::Error,
                line_id: None,
                target: "203.0.113.20:443".into(),
                reason: None,
                error: Some("connection refused".into()),
            }),
        },
    ]
}

pub fn core_log_tail() -> CoreLogTail {
    CoreLogTail {
        lines: core_log_lines(),
        skipped: false,
    }
}

pub fn alert() -> Alert {
    Alert {
        code: "EXIT_LEAK".into(),
        level: Level::Danger,
        title: "海外网站正在用你的真实 IP".into(),
        message: "请暂停登录、支付等操作。".into(),
        at: T0,
        offer_switch: Some(SwitchOffer {
            line_id: line_id("d4e5f6"),
            short_name: "备用线路".into(),
        }),
        line_id: Some(line_id("a1b2c3")),
    }
}

pub fn diagnostics_export() -> DiagnosticsExport {
    DiagnosticsExport {
        export_id: export_id(),
        file_name: "qingzhou-diagnostics-20261216-102105.zip".into(),
        size_bytes: 48_213,
        sha256: "0123456789abcdef".repeat(4),
    }
}

/// One sample of every request type with the matching answer, in [`REQUEST_TYPES`] order.
pub fn exchanges() -> Vec<(Request, Response)> {
    let lines = || Response::Lines { list: line_list() };
    vec![
        (Request::Ping, Response::Pong),
        (
            Request::GetStatus,
            Response::Status {
                snapshot: Box::new(status_snapshot()),
            },
        ),
        (Request::GetAppInfo, Response::AppInfo { info: app_info() }),
        (Request::Connect, Response::Ack),
        (Request::Disconnect, Response::Ack),
        (Request::ReconnectNow, Response::Ack),
        (
            Request::SelectLine {
                line_id: line_id("a1b2c3"),
            },
            Response::Ack,
        ),
        (Request::VerifyNow, Response::Ack),
        (Request::ListLines, lines()),
        (
            Request::RenameLine {
                line_id: line_id("a1b2c3"),
                name: "新名字".into(),
            },
            lines(),
        ),
        (
            Request::DeleteLines {
                line_ids: vec![line_id("a1b2c3")],
            },
            lines(),
        ),
        (
            Request::ReorderLines {
                line_ids: vec![line_id("d4e5f6"), line_id("a1b2c3")],
            },
            lines(),
        ),
        (
            Request::SetLinePinned {
                line_id: line_id("d4e5f6"),
                pinned: true,
            },
            lines(),
        ),
        (
            Request::SetLineVerification {
                line_id: line_id("a1b2c3"),
                mode: LineVerifyMode::FollowDomain {
                    domain: "home.example.com".into(),
                    grace_minutes: Some(30),
                },
                via_relay: true,
            },
            lines(),
        ),
        (
            Request::RefreshSubscriptions {
                subscription_id: Some(sub_id("s01")),
            },
            Response::Ack,
        ),
        (
            Request::RemoveSubscription {
                subscription_id: sub_id("s01"),
            },
            lines(),
        ),
        (
            Request::PreviewImport {
                source: import_source(),
            },
            Response::ImportPreview {
                preview: import_preview(),
            },
        ),
        (
            Request::ConfirmImport(import_confirmation()),
            Response::ImportResult {
                result: import_result(),
            },
        ),
        (
            Request::GetRouting,
            Response::Routing { routing: routing() },
        ),
        (
            Request::SetRouting(routing_update()),
            Response::Routing { routing: routing() },
        ),
        (
            Request::ListRunningPrograms,
            Response::RunningPrograms {
                programs: RunningPrograms {
                    programs: vec!["browser.exe".into(), "example.exe".into()],
                    truncated: false,
                },
            },
        ),
        (
            Request::GetPreferences,
            Response::Preferences {
                preferences: preferences_view(),
            },
        ),
        (
            Request::SetPreferences(PreferencesPatch {
                base_revision: Some(5),
                theme: Some(Theme::Dark),
                troubleshoot: Some(true),
                ..PreferencesPatch::default()
            }),
            Response::Preferences {
                preferences: preferences_view(),
            },
        ),
        (
            Request::ListActivity {
                before: Some(100),
                limit: 50,
                kinds: vec![ActivityKind::CheckPassed, ActivityKind::CheckFailed],
            },
            Response::Activity {
                page: ActivityPage {
                    entries: vec![activity_entry(99), activity_entry(98)],
                    next_before: Some(98),
                },
            },
        ),
        (
            Request::TailCoreLog {
                after: Some(9),
                max_lines: 200,
            },
            Response::CoreLog {
                tail: core_log_tail(),
            },
        ),
        (Request::ClearCoreLog, Response::Ack),
        (
            Request::ExportDiagnostics { ui_log: None },
            Response::DiagnosticsExported {
                export: diagnostics_export(),
            },
        ),
        (
            Request::ReadDiagnosticsChunk {
                export_id: export_id(),
                offset: 0,
                max_len: 65_536,
            },
            Response::DiagnosticsChunk {
                chunk: DiagnosticsChunk::from_bytes(export_id(), 0, b"PK\x03\x04 fake zip", true)
                    .unwrap(),
            },
        ),
        (Request::UpdateRules, Response::Ack),
        (Request::PrepareQuit, Response::Ack),
        (
            Request::GetAccess,
            Response::Access {
                access: qz_proto::AccessInfo {
                    level: qz_proto::AccessLevel::Guest,
                    managed: true,
                    shared_control: false,
                },
            },
        ),
        (
            Request::SetSharedControl { allowed: true },
            Response::Access {
                access: qz_proto::AccessInfo {
                    level: qz_proto::AccessLevel::Full,
                    managed: true,
                    shared_control: true,
                },
            },
        ),
        (
            Request::TakeOverManagement,
            Response::Access {
                access: AccessInfo {
                    level: AccessLevel::Full,
                    managed: true,
                    shared_control: false,
                },
            },
        ),
        (
            Request::GetRoutingSuggestions,
            Response::RoutingSuggestions {
                suggestions: vec![RoutingSuggestion {
                    kind: SuggestionKind::Awesun,
                    programs: vec!["AweSun.exe".into(), "awesun_guard.exe".into()],
                }],
                groups: vec![RoutingSuggestion {
                    kind: SuggestionKind::Awesun,
                    programs: vec!["AweSun.exe".into(), "awesun_guard.exe".into()],
                }],
            },
        ),
        (
            Request::GetLineFingerprints {
                line_id: line_id("a1b2c3"),
            },
            Response::LineFingerprints {
                fingerprints: LineFingerprints {
                    line_id: line_id("a1b2c3"),
                    secrets: vec![SecretFingerprint {
                        slot: SecretSlotName::PrivateKey,
                        fingerprint: "0a1b2c3d".into(),
                    }],
                    wireguard_public_key: Some(
                        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                    ),
                },
            },
        ),
        (
            Request::RunSelfTest,
            Response::SelfTest {
                report: SelfTestReport {
                    started_at: T0,
                    finished_at: later(1_500),
                    items: vec![SelfTestItem {
                        check: SelfTestCheck::Config,
                        name: SelfTestCheck::Config.name().into(),
                        outcome: SelfTestOutcome::Skipped,
                        summary: "还没有线路，跳过配置检查".into(),
                        details: vec![],
                    }],
                    passed: true,
                    os_version: Some("Windows 10.0.26100".into()),
                    run_as: Some(SelfTestRunAs::Service),
                },
            },
        ),
        (
            Request::GetLineParams {
                line_id: line_id("a1b2c3"),
            },
            Response::LineParams {
                params: line_params(),
            },
        ),
        (
            Request::SetLineParams(LineParamsUpdate {
                line_id: line_id("a1b2c3"),
                params: vec![LineParam {
                    key: LineParamKey::Port,
                    value: "8443".into(),
                }],
                secrets: vec![SecretReplacement {
                    slot: SecretSlotName::Password,
                    value: SecretText::new("fake-password-new"),
                }],
            }),
            Response::LineParams {
                params: line_params(),
            },
        ),
        (
            Request::ExportBackup {
                passphrase: Some(SecretText::new("fake-backup-passphrase")),
                ui: Some(r#"{"closedSuggestions":["awesun.exe|awesun_guard.exe"]}"#.into()),
            },
            Response::BackupExported {
                backup: backup_export(),
            },
        ),
        (
            Request::PreviewRestore {
                text: SecretText::new(r#"{"format":"qingzhou-backup","version":1}"#),
                passphrase: None,
            },
            Response::RestorePreview {
                preview: restore_preview(),
            },
        ),
        (
            Request::ConfirmRestore {
                restore_id: preview_id(),
            },
            Response::RestoreResult {
                result: restore_result(),
            },
        ),
    ]
}

pub fn all_requests() -> Vec<Request> {
    exchanges().into_iter().map(|(r, _)| r).collect()
}

pub fn all_events() -> Vec<Event> {
    vec![
        Event::Status {
            snapshot: Box::new(restarting_snapshot()),
        },
        Event::Activity {
            entry: activity_entry(100),
        },
        Event::CoreLog {
            lines: core_log_lines(),
        },
        Event::LinesChanged { list: line_list() },
        Event::RoutingChanged { routing: routing() },
        Event::PreferencesChanged {
            preferences: preferences_view(),
        },
        Event::Alert { alert: alert() },
        Event::AccessChanged {
            access: AccessInfo {
                level: AccessLevel::Guest,
                managed: true,
                shared_control: false,
            },
        },
    ]
}

pub fn hello() -> Hello {
    Hello {
        protocol: PROTOCOL_VERSION,
        client_version: "0.1.0".into(),
    }
}

pub fn service_info() -> ServiceInfo {
    ServiceInfo {
        service_version: "0.1.0".into(),
        sing_box_version: Some("1.14.2".into()),
    }
}

/// Wire name of a request (`type` field).
pub fn wire_type(request: &Request) -> String {
    let value = serde_json::to_value(request).unwrap();
    value["type"].as_str().unwrap().to_owned()
}

pub fn line_params() -> LineParams {
    LineParams {
        line_id: line_id("a1b2c3"),
        protocol: "trojan".into(),
        editable: true,
        locked_reason: None,
        params: vec![
            LineParam {
                key: LineParamKey::Server,
                value: "203.0.113.10".into(),
            },
            LineParam {
                key: LineParamKey::Port,
                value: "443".into(),
            },
            LineParam {
                key: LineParamKey::ServerName,
                value: "example.com".into(),
            },
        ],
        secrets: vec![SecretSlotState {
            slot: SecretSlotName::Password,
            set: true,
        }],
    }
}

pub fn backup_note() -> BackupNote {
    BackupNote {
        item: BackupItemKind::Line,
        name: "东京 01".into(),
        reason: BackupNoteReason::MissingSecrets,
        message: "这条线路的密码在这台电脑上读不出来，没有放进备份。".into(),
    }
}

pub fn backup_export() -> BackupExport {
    BackupExport {
        file: DiagnosticsExport {
            export_id: export_id(),
            file_name: "轻舟备份-20261216-102105.qzbackup".into(),
            size_bytes: 21_408,
            sha256: "0123456789abcdef".repeat(4),
        },
        encrypted: true,
        summary: BackupSummary {
            lines: 12,
            subscriptions: 1,
            direct_programs: 2,
            program_lines: 1,
            notes: vec![backup_note()],
        },
    }
}

pub fn restore_summary() -> RestoreSummary {
    RestoreSummary {
        new_lines: 3,
        updated_lines: 9,
        new_subscriptions: 1,
        updated_subscriptions: 0,
        direct_programs: Some(2),
        program_lines: Some(1),
        routing_removed: 1,
        settings: vec![BackupSetting::Theme, BackupSetting::SwitchMode],
        changes_selection: true,
        has_ui: true,
        notices: vec![],
        skipped: vec![BackupNote {
            item: BackupItemKind::Program,
            name: "example-app.exe".into(),
            reason: BackupNoteReason::ProgramRefused,
            message: "“example-app.exe”不能单独设置分流，没有恢复。".into(),
        }],
    }
}

pub fn restore_preview() -> RestorePreview {
    RestorePreview::Ready {
        restore_id: preview_id(),
        expires_at: later(600_000),
        encrypted: false,
        created_at: later(-86_400_000),
        app_version: Some("0.1.0".into()),
        summary: restore_summary(),
    }
}

pub fn restore_result() -> RestoreResult {
    RestoreResult {
        added_lines: 3,
        updated_lines: 9,
        added_subscriptions: 1,
        updated_subscriptions: 0,
        routing_replaced: true,
        settings_applied: vec![BackupSetting::Theme, BackupSetting::SwitchMode],
        selection_changed: true,
        failed: vec![],
        ui: Some(r#"{"closedSuggestions":[]}"#.into()),
    }
}
