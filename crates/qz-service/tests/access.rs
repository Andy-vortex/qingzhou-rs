//! Access per Windows account: the manager, guests, shared control, elevated administrators,
//! and the per-account connection limit. A second account is simulated with the service's
//! identity hook (see `common::identity_hook`), never by changing how identities are read.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::*;
use qz_proto::{
    AccessLevel, ActivityKind, ErrorCode, Event, ExportId, Health, ImportConfirmation,
    ImportSource, LineId, LineVerifyMode, PreferencesPatch, PreviewId, REQUEST_TYPES, Request,
    Response, RoutingUpdate, SecretText, ServerMessage, Stage, SubscriptionId, Theme,
};

const GUEST_TEXT: &str = "这台电脑上的轻舟由另一个 Windows 账户管理。";

/// One request of every kind. The test below checks that the kinds cover the protocol's list,
/// so a new kind fails it until it is added here.
fn one_of_each() -> Vec<Request> {
    let line = LineId::new("a1b2c3").unwrap();
    let sub = SubscriptionId::new("s01").unwrap();
    vec![
        Request::Ping,
        Request::GetStatus,
        Request::GetAppInfo,
        Request::Connect,
        Request::Disconnect,
        Request::ReconnectNow,
        Request::SelectLine {
            line_id: line.clone(),
        },
        Request::VerifyNow,
        Request::ListLines,
        Request::RenameLine {
            line_id: line.clone(),
            name: "x".to_owned(),
        },
        Request::DeleteLines {
            line_ids: vec![line.clone()],
        },
        Request::ReorderLines {
            line_ids: vec![line.clone()],
        },
        Request::SetLinePinned {
            line_id: line.clone(),
            pinned: true,
        },
        Request::SetLineVerification {
            line_id: line.clone(),
            mode: LineVerifyMode::Learn,
            via_relay: false,
        },
        Request::RefreshSubscriptions {
            subscription_id: None,
        },
        Request::RemoveSubscription {
            subscription_id: sub,
        },
        Request::PreviewImport {
            source: ImportSource::Text {
                text: SecretText::new(link_two()),
            },
        },
        Request::ConfirmImport(ImportConfirmation {
            preview_id: PreviewId::new("pv-01").unwrap(),
            accept: vec![0],
            allow_insecure: vec![],
            group_name: None,
        }),
        Request::GetRouting,
        Request::SetRouting(RoutingUpdate {
            base_revision: None,
            direct_programs: vec!["example.exe".to_owned()],
            program_lines: vec![],
        }),
        Request::ListRunningPrograms,
        Request::GetPreferences,
        Request::SetPreferences(PreferencesPatch {
            theme: Some(Theme::Dark),
            ..PreferencesPatch::default()
        }),
        Request::ListActivity {
            before: None,
            limit: 50,
            kinds: vec![],
        },
        Request::TailCoreLog {
            after: None,
            max_lines: 50,
        },
        Request::ClearCoreLog,
        Request::ExportDiagnostics { ui_log: None },
        Request::ExportDiagnostics {
            ui_log: Some("guest log".to_owned()),
        },
        Request::ReadDiagnosticsChunk {
            export_id: ExportId::new("diag-01").unwrap(),
            offset: 0,
            max_len: 1024,
        },
        Request::UpdateRules,
        Request::PrepareQuit,
        Request::GetAccess,
        Request::SetSharedControl { allowed: true },
        Request::TakeOverManagement,
        Request::GetRoutingSuggestions,
        Request::GetLineFingerprints {
            line_id: line.clone(),
        },
        Request::RunSelfTest,
        Request::GetLineParams {
            line_id: line.clone(),
        },
        Request::SetLineParams(qz_proto::LineParamsUpdate {
            line_id: line,
            params: vec![qz_proto::LineParam {
                key: qz_proto::LineParamKey::Port,
                value: "8443".to_owned(),
            }],
            secrets: vec![],
        }),
        Request::ExportBackup {
            passphrase: None,
            ui: None,
        },
        Request::PreviewRestore {
            text: SecretText::new("{}"),
            passphrase: None,
        },
        Request::ConfirmRestore {
            restore_id: PreviewId::new("p01").unwrap(),
        },
    ]
}

fn kind(request: &Request) -> String {
    serde_json::to_value(request).unwrap()["type"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn access(c: &mut Client) -> qz_proto::AccessInfo {
    match c.ok(Request::GetAccess).await {
        Response::Access { access } => access,
        other => panic!("{other:?}"),
    }
}

/// Everything that arrives within `period`.
async fn drain(c: &mut Client, period: Duration) -> Vec<ServerMessage> {
    let mut out = Vec::new();
    let until = tokio::time::Instant::now() + period;
    while let Ok(Some(m)) = tokio::time::timeout_at(until, c.recv()).await {
        out.push(m);
    }
    out
}

fn assert_reduced(s: &qz_proto::StatusSnapshot) {
    assert_eq!(s.health, Health::Gray);
    assert!(s.selected_line.is_none() && s.active_line.is_none() && s.previous_line.is_none());
    assert!(s.verification.is_none() && s.failure_detail.is_none());
    assert!(s.notices.is_empty());
    assert_eq!(s.direct_program_count, 0);
}

/// A manager (this test's account) with a connected line, and a guest.
async fn manager_and_guest(h: &Harness) -> (Client, Client, LineId) {
    let mut m = h.client().await;
    let r = m.import_text(&link_one()).await;
    let id = r.added[0].clone();
    m.ok(Request::SelectLine {
        line_id: id.clone(),
    })
    .await;
    m.ok(Request::Connect).await;
    m.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let g = h.client_as(OTHER_ACCOUNT, false).await;
    (m, g, id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_is_refused_every_request_but_reading_the_stage() {
    let h = Harness::start().await;
    let (mut m, mut g, _) = manager_and_guest(&h).await;

    let requests = one_of_each();
    let kinds: BTreeSet<String> = requests.iter().map(kind).collect();
    let all: BTreeSet<String> = REQUEST_TYPES.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(kinds, all, "every request kind must be tried");

    for request in requests {
        let name = kind(&request);
        let answer = g.request(request).await;
        match name.as_str() {
            "ping" | "get_status" | "get_access" => {
                assert!(answer.is_ok(), "{name}: {answer:?}");
            }
            _ => {
                let e = answer.expect_err(&name);
                assert_eq!(e.code, ErrorCode::NotAuthorized, "{name}");
                if name != "take_over_management" {
                    assert_eq!(e.message, GUEST_TEXT, "{name}");
                }
            }
        }
    }
    let s = g.status().await;
    assert_eq!(s.stage, Stage::Connected);
    assert_reduced(&s);
    let a = access(&mut g).await;
    assert_eq!(a.level, AccessLevel::Guest);
    assert!(a.managed && !a.shared_control);

    // Nothing the guest asked for happened: still connected, the line list unchanged.
    assert_eq!(m.status().await.stage, Stage::Connected);
    assert_eq!(m.lines().await.lines.len(), 1);
    assert_eq!(access(&mut m).await.level, AccessLevel::Full);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_receives_only_the_reduced_status() {
    let world = World::new();
    *world.install.lock().unwrap() = Some(unsafe_install());
    let me = qz_winsvc::current_user_sid().unwrap().to_sddl();
    let h = Harness::start_in(world, |cfg| {
        // This account manages Qingzhou already.
        std::fs::write(
            cfg.data_dir.join("access.json"),
            format!(r#"{{"format":1,"manager":"{me}","shared_control":false}}"#),
        )
        .unwrap();
    })
    .await;
    // The guest connects first: the kept alert is neither shown to it nor used up.
    let mut g = h.client_as(OTHER_ACCOUNT, false).await;
    g.ok(Request::Ping).await;
    let mut m = h.client().await;
    m.wait_event("install alert", |e| matches!(e, Event::Alert { .. }))
        .await;

    // The manager works: lines, routing, settings, activity, a failed connect.
    let r = m.import_text(&link_one()).await;
    m.ok(Request::RenameLine {
        line_id: r.added[0].clone(),
        name: "Secret name".to_owned(),
    })
    .await;
    m.ok(Request::SetPreferences(PreferencesPatch {
        theme: Some(Theme::Dark),
        ..PreferencesPatch::default()
    }))
    .await;
    m.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    let _ = m.request(Request::Connect).await;
    m.wait_status("failed", |s| s.stage == Stage::Failed).await;

    let messages = drain(&mut g, Duration::from_millis(800)).await;
    let mut statuses = 0;
    for message in messages {
        match message {
            ServerMessage::Event {
                event: Event::Status { snapshot },
            } => {
                statuses += 1;
                assert_reduced(&snapshot);
            }
            other => panic!("a guest received {other:?}"),
        }
    }
    assert!(statuses >= 1);
    let seen = g.seen.join("\n");
    assert!(!seen.contains("Secret name"));
    assert!(!seen.contains("203.0.113."));
    assert!(!seen.contains("alert"));
    assert!(!seen.contains(r.added[0].as_str()));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_account_that_changes_something_becomes_the_manager() {
    let mut h = Harness::start().await;
    // Before anyone changed anything, every account has full access; reading claims nothing.
    let mut other = h.client_as(OTHER_ACCOUNT, false).await;
    other.ok(Request::ListLines).await;
    let a = access(&mut other).await;
    assert_eq!(a.level, AccessLevel::Full);
    assert!(!a.managed);
    let mut mine = h.client().await;
    assert_eq!(access(&mut mine).await.level, AccessLevel::Full);

    // The other account changes a setting and becomes the manager; this account becomes a
    // guest at once, on the connection it already has.
    other
        .ok(Request::SetPreferences(PreferencesPatch {
            theme: Some(Theme::Light),
            ..PreferencesPatch::default()
        }))
        .await;
    let a = access(&mut mine).await;
    assert_eq!(a.level, AccessLevel::Guest);
    assert!(a.managed);
    let e = mine.request(Request::ListLines).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::NotAuthorized);
    drop((other, mine));

    // It is remembered.
    h.restart().await;
    let mut mine = h.client().await;
    assert_eq!(access(&mut mine).await.level, AccessLevel::Guest);
    let mut other = h.client_as(OTHER_ACCOUNT, false).await;
    assert_eq!(access(&mut other).await.level, AccessLevel::Full);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_control_applies_at_once_to_open_connections() {
    let h = Harness::start().await;
    let (mut m, mut g, id) = manager_and_guest(&h).await;
    assert_eq!(
        g.request(Request::ListLines).await.unwrap_err().code,
        ErrorCode::NotAuthorized
    );
    // Only full access may change the setting.
    assert_eq!(
        g.request(Request::SetSharedControl { allowed: true })
            .await
            .unwrap_err()
            .code,
        ErrorCode::NotAuthorized
    );

    let Response::Access { access: a } = m.ok(Request::SetSharedControl { allowed: true }).await
    else {
        panic!()
    };
    assert!(a.shared_control);
    // The guest's open connection now has full access, and is told with a full status.
    g.wait_status("full status", |s| s.selected_line.as_ref() == Some(&id))
        .await;
    assert_eq!(access(&mut g).await.level, AccessLevel::Full);
    assert_eq!(g.lines().await.lines.len(), 1);
    wait_activity_text(&mut m, ActivityKind::SettingsChanged, "其他账户").await;

    // Turned off again: back to a guest at once.
    m.ok(Request::SetSharedControl { allowed: false }).await;
    assert_eq!(access(&mut g).await.level, AccessLevel::Guest);
    assert_eq!(
        g.request(Request::ListLines).await.unwrap_err().code,
        ErrorCode::NotAuthorized
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_elevated_administrator_always_has_full_access() {
    let h = Harness::start().await;
    let (_m, _g, _) = manager_and_guest(&h).await;
    let mut admin = h.client_as(OTHER_ACCOUNT, true).await;
    assert_eq!(access(&mut admin).await.level, AccessLevel::Full);
    assert_eq!(admin.lines().await.lines.len(), 1);
    admin.ok(Request::Disconnect).await;
    admin.ok(Request::SetSharedControl { allowed: true }).await;
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_manager_record_leaves_only_administrators_in_charge() {
    let h = Harness::start_with(|cfg| {
        std::fs::write(cfg.data_dir.join("access.json"), b"{ not json").unwrap();
    })
    .await;
    let mut mine = h.client().await;
    let a = access(&mut mine).await;
    assert_eq!(a.level, AccessLevel::Guest);
    assert!(!a.managed);
    assert_eq!(
        mine.request(Request::ListLines).await.unwrap_err().code,
        ErrorCode::NotAuthorized
    );
    // An administrator's first change records it as the manager.
    let mut admin = h.client_as(OTHER_ACCOUNT, true).await;
    admin.import_text(&link_one()).await;
    assert!(access(&mut mine).await.managed);
    assert_eq!(access(&mut mine).await.level, AccessLevel::Guest);
    // The same account without elevation is now the manager too.
    let mut plain = h.client_as(OTHER_ACCOUNT, false).await;
    assert_eq!(access(&mut plain).await.level, AccessLevel::Full);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_account_gets_at_most_four_connections() {
    let h = Harness::start_with(|cfg| {
        cfg.clients.max_connections_per_account = 4;
    })
    .await;
    let mut kept = Vec::new();
    for _ in 0..4 {
        kept.push(h.client().await);
    }
    // The fifth is closed without a welcome.
    let mut fifth = h.raw_client().await;
    let hello = qz_proto::ClientMessage::Hello(qz_proto::Hello {
        protocol: qz_proto::PROTOCOL_VERSION,
        client_version: "0.1.0-test".to_owned(),
    })
    .to_frame()
    .unwrap();
    let _ = fifth.conn.send(&hello[4..]).await;
    let answer = tokio::time::timeout(Duration::from_secs(5), fifth.conn.recv()).await;
    assert!(
        !matches!(answer, Ok(Ok(Some(_)))),
        "a fifth connection was answered"
    );
    // Closing one makes room again.
    drop(kept.pop());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let mut c = h.raw_client().await;
        let _ = c.conn.send(&hello[4..]).await;
        if let Ok(Some(ServerMessage::Welcome(_))) =
            tokio::time::timeout(Duration::from_secs(2), c.recv()).await
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    h.stop().await;
}

/// The `access_changed` events received within `period`.
async fn access_events(c: &mut Client, period: Duration) -> Vec<qz_proto::AccessInfo> {
    let mut out: Vec<qz_proto::AccessInfo> = c
        .events
        .drain(..)
        .filter_map(|e| match e {
            Event::AccessChanged { access } => Some(access),
            _ => None,
        })
        .collect();
    for m in drain(c, period).await {
        if let ServerMessage::Event {
            event: Event::AccessChanged { access },
        } = m
        {
            out.push(access);
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_successful_set_up_request_makes_the_manager() {
    let h = Harness::start().await;
    let mut other = h.client_as(OTHER_ACCOUNT, false).await;
    // Opening and closing an interface, checks and housekeeping claim nothing.
    for r in [
        Request::Disconnect,
        Request::PrepareQuit,
        Request::VerifyNow,
        Request::ClearCoreLog,
        Request::RunSelfTest,
        Request::PreviewImport {
            source: ImportSource::Text {
                text: SecretText::new(link_two()),
            },
        },
    ] {
        let _ = other.request(r).await;
    }
    assert!(!access(&mut other).await.managed);
    // A set-up request that fails claims nothing either.
    let e = other
        .request(Request::SelectLine {
            line_id: LineId::new("nosuchline").unwrap(),
        })
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
    assert!(!access(&mut other).await.managed);
    let mut mine = h.client().await;
    // This account's first successful change makes it the manager; the other connection is
    // told that it became a guest.
    mine.ok(Request::SetPreferences(PreferencesPatch {
        theme: Some(Theme::Dark),
        ..PreferencesPatch::default()
    }))
    .await;
    let told = access_events(&mut other, Duration::from_millis(500)).await;
    assert_eq!(
        told.last().map(|a| a.level),
        Some(AccessLevel::Guest),
        "{told:?}"
    );
    // This connection's level did not change (full before and after): it is told only that a
    // manager now exists.
    let mine_told = access_events(&mut mine, Duration::from_millis(300)).await;
    assert!(
        mine_told
            .iter()
            .all(|a| a.level == AccessLevel::Full && a.managed)
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_takes_over_and_keeps_it_without_elevation() {
    let mut h = Harness::start().await;
    let (mut m, _g, _) = manager_and_guest(&h).await;
    m.ok(Request::SetSharedControl { allowed: true }).await;
    // Neither the manager nor a non-elevated account may take over.
    for (sid, elevated) in [(OTHER_ACCOUNT, false)] {
        let mut c = h.client_as(sid, elevated).await;
        let e = c.request(Request::TakeOverManagement).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::NotAuthorized);
        assert!(e.message.contains("管理员"));
    }
    let e = m.request(Request::TakeOverManagement).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::NotAuthorized);
    let mut admin = h.client_as(OTHER_ACCOUNT, true).await;
    let Response::Access { access: a } = admin.ok(Request::TakeOverManagement).await else {
        panic!()
    };
    assert_eq!(a.level, AccessLevel::Full);
    assert!(
        a.managed && a.shared_control,
        "shared control stays as it was"
    );
    // The old manager is told (still full: shared control is on), and loses it once shared
    // control is off.
    admin.ok(Request::SetSharedControl { allowed: false }).await;
    let told = access_events(&mut m, Duration::from_millis(500)).await;
    assert_eq!(told.last().map(|a| a.level), Some(AccessLevel::Guest));
    drop((m, admin));
    // After a restart the new manager has full access without elevation.
    h.restart().await;
    let mut plain = h.client_as(OTHER_ACCOUNT, false).await;
    assert_eq!(access(&mut plain).await.level, AccessLevel::Full);
    let mut mine = h.client().await;
    assert_eq!(access(&mut mine).await.level, AccessLevel::Guest);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_cannot_read_a_diagnostics_package_even_with_its_id() {
    let h = Harness::start().await;
    let (mut m, mut g, _) = manager_and_guest(&h).await;
    let Response::DiagnosticsExported { export } =
        m.ok(Request::ExportDiagnostics { ui_log: None }).await
    else {
        panic!()
    };
    let e = g
        .request(Request::ReadDiagnosticsChunk {
            export_id: export.export_id.clone(),
            offset: 0,
            max_len: 1024,
        })
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::NotAuthorized);
    // Nor the application details beyond its access.
    let e = g.request(Request::GetAppInfo).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::NotAuthorized);
    // The manager still can.
    m.ok(Request::ReadDiagnosticsChunk {
        export_id: export.export_id,
        offset: 0,
        max_len: 1024,
    })
    .await;
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_full_access_learns_which_process_the_other_core_is() {
    let h = Harness::start().await;
    let (mut m, mut g, _) = manager_and_guest(&h).await;
    // Longer than a process number usually is: "4321" also turns up in the package's timestamps now and then.
    let pid = 4_294_967_292;
    let path = r"D:\Example Tools\other\sing-box.exe";
    *h.world.foreign_process.lock().unwrap() = Some((pid, Some(path.to_owned())));
    h.world.foreign.store(true, Ordering::SeqCst);
    let s = m
        .wait_status("the other core", |s| s.foreign_core_process.is_some())
        .await;
    assert!(s.foreign_core);
    let p = s.foreign_core_process.unwrap();
    assert_eq!(p.pid, pid);
    assert_eq!(p.path.as_deref(), Some(path));
    // The guest's snapshots never carry it, asked for or pushed.
    let gs = g.status().await;
    assert!(gs.foreign_core_process.is_none() && !gs.foreign_core);
    // Nor does the diagnostics package.
    let Response::DiagnosticsExported { export } =
        m.ok(Request::ExportDiagnostics { ui_log: None }).await
    else {
        panic!()
    };
    let file = std::fs::read_dir(h.data().join("exports"))
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy() == export.file_name)
        .unwrap();
    let mut zip = zip::ZipArchive::new(std::fs::File::open(file.path()).unwrap()).unwrap();
    let mut everything = String::new();
    for i in 0..zip.len() {
        let mut entry = zip.by_index(i).unwrap();
        std::io::Read::read_to_string(&mut entry, &mut everything).unwrap();
    }
    assert!(
        everything.contains("foreign_core"),
        "status.json is in the package"
    );
    assert!(!everything.contains("foreign_core_process"));
    assert!(!everything.contains("Example Tools"));
    assert!(!everything.contains(&pid.to_string()));
    // The other core ends: gone at the next check.
    h.world.foreign.store(false, Ordering::SeqCst);
    let s = m.wait_status("no other core", |s| !s.foreign_core).await;
    assert!(s.foreign_core_process.is_none());
    let seen = g.seen.join("\n");
    assert!(!seen.contains("Example Tools") && !seen.contains(&pid.to_string()));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_interface_log_goes_into_the_package_cleaned_and_cut_from_the_end() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    c.import_text(&link_one()).await;
    // Untrusted text: a server name, a password, control characters, far more than the limit.
    let filler = "填充行 0123456789\n".repeat(qz_proto::limits::MAX_UI_LOG_BYTES / 10);
    let log = format!(
        "最早的一行\n{filler}12:00:02 连接 203.0.113.10 password=fake-ui-password-9\u{1b}[31m\u{7}\n最后一行"
    );
    let Response::DiagnosticsExported { export } =
        c.ok(Request::ExportDiagnostics { ui_log: Some(log) }).await
    else {
        panic!()
    };
    let file = std::fs::read_dir(h.data().join("exports"))
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy() == export.file_name)
        .unwrap();
    let mut zip = zip::ZipArchive::new(std::fs::File::open(file.path()).unwrap()).unwrap();
    let mut ui = String::new();
    std::io::Read::read_to_string(&mut zip.by_name("ui-log.txt").unwrap(), &mut ui).unwrap();
    // (Cleaning may lengthen a line by a placeholder; what was kept is the last 256 KiB sent.)
    assert!(ui.len() < qz_proto::limits::MAX_UI_LOG_BYTES + 4096);
    assert!(ui.ends_with("最后一行"));
    assert!(!ui.contains("最早的一行"), "cut from the end");
    assert!(!ui.contains("fake-ui-password-9"));
    assert!(!ui.contains("203.0.113.10"));
    assert!(!ui.chars().any(|ch| ch != '\n' && ch.is_control()));
    // Without a log, no entry.
    let Response::DiagnosticsExported { export } =
        c.ok(Request::ExportDiagnostics { ui_log: None }).await
    else {
        panic!()
    };
    let file = std::fs::read_dir(h.data().join("exports"))
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy() == export.file_name)
        .unwrap();
    let mut zip = zip::ZipArchive::new(std::fs::File::open(file.path()).unwrap()).unwrap();
    assert!(zip.by_name("ui-log.txt").is_err());
    h.stop().await;
}
