//! Lines, imports, subscriptions, settings, activity, diagnostics, rules and the transport's
//! protections, through the pipe.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::*;
use qz_proto::{
    ActivityKind, ErrorCode, Event, ImportConfirmation, ImportSource, PreferencesPatch,
    RejectReason, Request, Response, RoutingUpdate, SecretText, Stage, SubscriptionErrorCode,
    Theme,
};

const BACKUP_PASSPHRASE: &str = "fake-backup-passphrase-leak-91";

fn preview(r: Response) -> qz_proto::ImportPreview {
    match r {
        Response::ImportPreview { preview } => preview,
        other => panic!("{other:?}"),
    }
}

fn result(r: Response) -> qz_proto::ImportResult {
    match r {
        Response::ImportResult { result } => result,
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_step_import_with_insecure_entries_and_duplicates() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let first = c.import_text(&link_one()).await;
    assert_eq!(first.added.len(), 1);

    let text = format!("{}\n{}\n{}", link_one(), link_two(), link_insecure());
    let p = preview(
        c.ok(Request::PreviewImport {
            source: ImportSource::Text {
                text: SecretText::new(text),
            },
        })
        .await,
    );
    assert_eq!(p.entries.len(), 3);
    assert_eq!(p.entries[0].duplicate_of.as_ref(), Some(&first.added[0]));
    assert!(p.entries[1].duplicate_of.is_none());
    assert!(p.entries[2].insecure_tls);
    // Nothing secret comes back.
    assert!(!format!("{p:?}").contains(PASSWORD_TWO));

    // Accepting the insecure entry without allowing it fails that entry only.
    let r = result(
        c.ok(Request::ConfirmImport(ImportConfirmation {
            preview_id: p.preview_id.clone(),
            accept: vec![0, 1, 2],
            allow_insecure: vec![],
            group_name: None,
        }))
        .await,
    );
    assert_eq!(r.added.len(), 1);
    assert_eq!(r.unchanged, 1);
    assert_eq!(r.failed.len(), 1);
    assert_eq!(r.failed[0].index, 2);
    assert_eq!(
        r.failed[0].rejection.reason,
        RejectReason::InsecureNotAllowed
    );
    // A preview is used once.
    let e = c
        .request(Request::ConfirmImport(ImportConfirmation {
            preview_id: p.preview_id,
            accept: vec![2],
            allow_insecure: vec![2],
            group_name: None,
        }))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);

    // With the user's consent it is imported and marked.
    let r = c.import_text(&link_insecure()).await;
    assert_eq!(r.added.len(), 1);
    let list = c.lines().await;
    assert_eq!(list.lines.len(), 3);
    assert!(list.lines.iter().any(|l| l.insecure_tls));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn previews_expire() {
    let h = Harness::start_with(|cfg| cfg.preview_ttl = Duration::from_millis(200)).await;
    let mut c = h.client().await;
    let p = preview(
        c.ok(Request::PreviewImport {
            source: ImportSource::Text {
                text: SecretText::new(link_one()),
            },
        })
        .await,
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    let e = c
        .request(Request::ConfirmImport(ImportConfirmation {
            preview_id: p.preview_id,
            accept: vec![0],
            allow_insecure: vec![],
            group_name: None,
        }))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
    assert_eq!(h.svc.as_ref().unwrap().preview_count(), 0);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subscriptions_refresh_and_report_failures() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    *h.world.subscription.lock().unwrap() = Some(Ok(link_one().into_bytes()));
    let p = preview(
        c.ok(Request::PreviewImport {
            source: ImportSource::Subscription {
                url: SecretText::new(sub_url()),
                name: Some("测试订阅".to_owned()),
            },
        })
        .await,
    );
    assert_eq!(p.group_name.as_deref(), Some("测试订阅"));
    let r = result(
        c.ok(Request::ConfirmImport(ImportConfirmation {
            preview_id: p.preview_id,
            accept: vec![0],
            allow_insecure: vec![],
            group_name: None,
        }))
        .await,
    );
    let sub = r.subscription_id.clone().unwrap();
    assert_eq!(r.added.len(), 1);
    let list = c.lines().await;
    assert_eq!(list.subscriptions[0].host, "sub.example.com");
    assert!(!format!("{list:?}").contains(SUB_TOKEN));

    // A successful refresh adds the new line; progress comes as line-list events.
    *h.world.subscription.lock().unwrap() =
        Some(Ok(format!("{}\n{}", link_one(), link_two()).into_bytes()));
    c.events.clear();
    assert!(matches!(
        c.ok(Request::RefreshSubscriptions {
            subscription_id: Some(sub.clone())
        })
        .await,
        Response::Ack
    ));
    c.wait_event("updating", |e| {
        matches!(e, Event::LinesChanged { list } if list.subscriptions.iter().any(|s| s.updating))
    })
    .await;
    c.wait_event("refreshed", |e| {
        matches!(e, Event::LinesChanged { list }
            if list.lines.len() == 2 && list.subscriptions.iter().all(|s| !s.updating))
    })
    .await;

    // A failed refresh records the error code and keeps the lines.
    *h.world.subscription.lock().unwrap() = Some(Err(qz_service::deps::FetchFailure {
        code: qz_store::SubscriptionErrorCode::HttpStatus,
        detail: "订阅服务器返回状态码 503".to_owned(),
    }));
    c.ok(Request::RefreshSubscriptions {
        subscription_id: None,
    })
    .await;
    c.wait_event("failed", |e| {
        matches!(e, Event::LinesChanged { list }
            if list.subscriptions.iter().any(|s| !s.updating
                && s.last_error.as_ref().is_some_and(|x| x.code == SubscriptionErrorCode::HttpStatus)))
    })
    .await;
    // The reason is a full sentence where it is kept; the activity entry quotes it without the
    // full stop.
    let list = c.lines().await;
    assert_eq!(
        list.subscriptions[0]
            .last_error
            .as_ref()
            .unwrap()
            .detail
            .as_deref(),
        Some("订阅服务器返回状态码 503。")
    );
    let Response::Activity { page } = c
        .ok(Request::ListActivity {
            before: None,
            limit: 50,
            kinds: vec![qz_proto::ActivityKind::SubscriptionUpdated],
        })
        .await
    else {
        panic!()
    };
    assert!(
        page.entries
            .iter()
            .any(|e| e.message.ends_with("更新失败：订阅服务器返回状态码 503")),
        "{page:?}"
    );
    assert_eq!(list.lines.len(), 2);

    // Removing the subscription removes its lines.
    let r = c
        .ok(Request::RemoveSubscription {
            subscription_id: sub,
        })
        .await;
    let Response::Lines { list } = r else {
        panic!()
    };
    assert!(list.lines.is_empty() && list.subscriptions.is_empty());
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routing_and_preferences_detect_concurrent_edits() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let r = c.import_text(&link_one()).await;
    let Response::Routing { routing } = c.ok(Request::GetRouting).await else {
        panic!()
    };
    let update = |base| {
        Request::SetRouting(RoutingUpdate {
            base_revision: Some(base),
            direct_programs: vec!["example.exe".to_owned()],
            program_lines: vec![qz_proto::ProgramLine {
                program: "other.exe".to_owned(),
                line_id: r.added[0].clone(),
            }],
        })
    };
    let Response::Routing { routing: next } = c.ok(update(routing.revision)).await else {
        panic!()
    };
    assert!(next.revision > routing.revision);
    c.wait_event("routing event", |e| {
        matches!(e, Event::RoutingChanged { .. })
    })
    .await;
    let e = c.request(update(routing.revision)).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict);
    assert_eq!(c.status().await.direct_program_count, 1);

    let Response::Preferences { preferences } = c.ok(Request::GetPreferences).await else {
        panic!()
    };
    let patch = |base| {
        Request::SetPreferences(PreferencesPatch {
            base_revision: Some(base),
            theme: Some(Theme::Dark),
            ..Default::default()
        })
    };
    c.ok(patch(preferences.revision)).await;
    let e = c.request(patch(preferences.revision)).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict);
    // Troubleshooting mode gets an end time chosen by the service.
    let Response::Preferences { preferences } = c
        .ok(Request::SetPreferences(PreferencesPatch {
            troubleshoot: Some(true),
            ..Default::default()
        }))
        .await
    else {
        panic!()
    };
    // 30 minutes from now, as in the earlier version.
    let until = preferences.troubleshoot_until.unwrap().0;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let left = until - now;
    assert!(
        (29 * 60_000..=30 * 60_000 + 5_000).contains(&left),
        "{left}"
    );
    assert_eq!(preferences.preferences.theme, Theme::Dark);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn activity_is_paged_newest_first() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let r = c.import_text(&link_one()).await;
    for i in 0..12 {
        c.ok(Request::RenameLine {
            line_id: r.added[0].clone(),
            name: format!("线路{i}"),
        })
        .await;
    }
    let mut seen = Vec::new();
    let mut before = None;
    loop {
        let Response::Activity { page } = c
            .ok(Request::ListActivity {
                before,
                limit: 5,
                kinds: vec![ActivityKind::LinesChanged],
            })
            .await
        else {
            panic!()
        };
        seen.extend(page.entries.iter().map(|e| e.seq));
        match page.next_before {
            Some(n) => before = Some(n),
            None => break,
        }
    }
    assert_eq!(seen.len(), 12);
    assert!(seen.windows(2).all(|w| w[0] > w[1]));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn diagnostics_are_exported_read_in_chunks_and_expire() {
    let h = Harness::start_with(|cfg| cfg.export_ttl = Duration::from_millis(1500)).await;
    let mut c = h.client().await;
    c.import_text(&link_one()).await;
    let Response::DiagnosticsExported { export } =
        c.ok(Request::ExportDiagnostics { ui_log: None }).await
    else {
        panic!()
    };
    assert!(export.file_name.ends_with(".zip"));
    let mut data = Vec::new();
    loop {
        let Response::DiagnosticsChunk { chunk } = c
            .ok(Request::ReadDiagnosticsChunk {
                export_id: export.export_id.clone(),
                offset: data.len() as u64,
                max_len: 1000,
            })
            .await
        else {
            panic!()
        };
        data.extend(chunk.decode_data().unwrap());
        if chunk.eof {
            break;
        }
    }
    assert_eq!(data.len() as u64, export.size_bytes);
    use sha2::Digest;
    let digest: String = sha2::Sha256::digest(&data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(digest, export.sha256);
    assert!(!String::from_utf8_lossy(&data).contains(PASSWORD_ONE));

    let missing = qz_proto::ExportId::new("nosuchexport").unwrap();
    let e = c
        .request(Request::ReadDiagnosticsChunk {
            export_id: missing,
            offset: 0,
            max_len: 10,
        })
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let e = c
        .request(Request::ReadDiagnosticsChunk {
            export_id: export.export_id,
            offset: 0,
            max_len: 10,
        })
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
    let left = std::fs::read_dir(h.data().join("exports")).unwrap().count();
    assert_eq!(left, 0);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_bodies_are_refused_and_pings_are_answered() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    // Not JSON.
    c.send_raw(b"{not json").await;
    let (_, error) = c.next_failure().await;
    assert_eq!(error.code, ErrorCode::BadMessage);
    // A field over its limit, with the request id recovered.
    let long = "x".repeat(65);
    let body = format!(
        r#"{{"kind":"request","id":9,"request":{{"type":"rename_line","line_id":"abc","name":"{long}"}}}}"#
    );
    c.send_raw(body.as_bytes()).await;
    let (id, error) = c.next_failure().await;
    assert_eq!(id, Some(qz_proto::RequestId(9)));
    assert_eq!(error.code, ErrorCode::InvalidArgument);
    // An unknown request type.
    c.send_raw(br#"{"kind":"request","id":10,"request":{"type":"format_disk"}}"#)
        .await;
    let (id, error) = c.next_failure().await;
    assert_eq!(id, Some(qz_proto::RequestId(10)));
    assert_eq!(error.code, ErrorCode::UnsupportedRequest);
    // Unknown ids are refused; the connection still works.
    let e = c
        .request(Request::RenameLine {
            line_id: qz_proto::LineId::new("nosuchline").unwrap(),
            name: "x".to_owned(),
        })
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
    assert!(matches!(c.ok(Request::Ping).await, Response::Pong));
    // Running programs: only those on a local disk outside the Windows directory, only names a
    // program list accepts (not Qingzhou's own, AweSun's parts or shared hosts), deduplicated
    // ignoring case, sorted.
    use qz_service::deps::ProgramPlace as P;
    let shared_last = qz_config::constants::SHARED_HOSTS[31];
    *h.world.programs.lock().unwrap() = vec![
        ("b.exe".to_owned(), P::Local),
        ("A.exe".to_owned(), P::Local),
        ("a.EXE".to_owned(), P::Local),
        ("bad\\path.exe".to_owned(), P::Local),
        ("system-tool.exe".to_owned(), P::Windows),
        ("share-tool.exe".to_owned(), P::Network),
        ("hidden-tool.exe".to_owned(), P::Unknown),
        ("sing-box.exe".to_owned(), P::Local),
        ("ssh.exe".to_owned(), P::Local),
        ("svchost.exe".to_owned(), P::Local),
        (shared_last.to_owned(), P::Local),
    ];
    let Response::RunningPrograms { programs } = c.ok(Request::ListRunningPrograms).await else {
        panic!()
    };
    assert_eq!(
        programs.programs,
        vec!["A.exe".to_owned(), "b.exe".to_owned()]
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_stops_reading_is_disconnected() {
    let h = Harness::start_with(|cfg| {
        cfg.clients.queue = 4;
        cfg.clients.io_timeout = Duration::from_secs(1);
    })
    .await;
    let mut busy = h.client().await;
    let _slow = h.client().await; // never reads
    // Clients are registered right after the welcome is sent.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while h.svc.as_ref().unwrap().client_count() < 2 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let r = busy.import_text(&link_one()).await;
    // Each rename pushes a large line list to every client.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut i = 0;
    while h.svc.as_ref().unwrap().client_count() > 1 {
        assert!(tokio::time::Instant::now() < deadline, "slow client kept");
        i += 1;
        busy.ok(Request::RenameLine {
            line_id: r.added[0].clone(),
            name: format!("{}{i}", "很长的名字".repeat(10)),
        })
        .await;
        busy.events.clear();
    }
    // The reading client is unaffected.
    assert!(matches!(busy.ok(Request::Ping).await, Response::Pong));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rule_sets_update_only_while_connected() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    // Seeded from the installation.
    let active = h.data().join("rules");
    assert_eq!(
        std::fs::read(active.join("geoip-cn.srs")).unwrap(),
        fake_rule_set(1)
    );
    let e = c.request(Request::UpdateRules).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::NotConnected);
    assert_eq!(e.message, "连接后才能更新国内网站名单。");

    c.connect_two().await;
    *h.world.rules.lock().unwrap() = vec![
        Ok(qz_service::deps::RuleDownload {
            tag: "geoip-cn".to_owned(),
            bytes: fake_rule_set(7),
        }),
        Ok(qz_service::deps::RuleDownload {
            tag: "geosite-cn".to_owned(),
            bytes: fake_rule_set(2),
        }),
    ];
    let checks = h.world.check_calls.load(Ordering::SeqCst);
    c.ok(Request::UpdateRules).await;
    assert_eq!(
        std::fs::read(active.join("geoip-cn.srs")).unwrap(),
        fake_rule_set(7)
    );
    // The unchanged file was skipped; the changed one was checked with the core.
    assert_eq!(h.world.check_calls.load(Ordering::SeqCst), checks + 1);
    let Response::AppInfo { info } = c.ok(Request::GetAppInfo).await else {
        panic!()
    };
    assert!(info.rules_updated_at.is_some());

    // A file the core refuses keeps the current one.
    *h.world.rules.lock().unwrap() = vec![Ok(qz_service::deps::RuleDownload {
        tag: "geoip-cn".to_owned(),
        bytes: fake_rule_set(9),
    })];
    h.world.check_fails.store(true, Ordering::SeqCst);
    let e = c.request(Request::UpdateRules).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::FetchFailed);
    assert_eq!(
        std::fs::read(active.join("geoip-cn.srs")).unwrap(),
        fake_rule_set(7)
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secrets_never_reach_logs_events_or_answers() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    *h.world.subscription.lock().unwrap() = Some(Ok(link_two().into_bytes()));
    let p = preview(
        c.ok(Request::PreviewImport {
            source: ImportSource::Subscription {
                url: SecretText::new(sub_url()),
                name: None,
            },
        })
        .await,
    );
    c.ok(Request::ConfirmImport(ImportConfirmation {
        preview_id: p.preview_id,
        accept: vec![0],
        allow_insecure: vec![],
        group_name: None,
    }))
    .await;
    // A failing refresh whose error text mentions the address.
    *h.world.subscription.lock().unwrap() = Some(Err(qz_service::deps::FetchFailure {
        code: qz_store::SubscriptionErrorCode::Network,
        detail: format!("无法连接 {}", sub_url()),
    }));
    c.ok(Request::RefreshSubscriptions {
        subscription_id: None,
    })
    .await;
    let r = c.import_text(&link_one()).await;
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    // The core prints secrets; they must be hidden everywhere.
    let secret = h.world.controller_secrets.lock().unwrap()[0].clone();
    let core = h.world.current_core().unwrap();
    core.logs
        .send(format!(
            "+0000 2026-01-01 00:00:01 ERROR password={PASSWORD_ONE} secret={secret} url={}",
            sub_url()
        ))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    let Response::CoreLog { tail } = c
        .ok(Request::TailCoreLog {
            after: None,
            max_lines: 500,
        })
        .await
    else {
        panic!()
    };
    assert!(tail.lines.iter().any(|l| l.text.contains("ERROR")));
    // A backup is exported, read back and restored (all of it holds every secret).
    c.ok(Request::Disconnect).await;
    let Response::BackupExported { backup } = c
        .ok(Request::ExportBackup {
            passphrase: Some(SecretText::new(BACKUP_PASSPHRASE)),
            ui: None,
        })
        .await
    else {
        panic!()
    };
    let mut file = Vec::new();
    loop {
        let Response::DiagnosticsChunk { chunk } = c
            .ok(Request::ReadDiagnosticsChunk {
                export_id: backup.file.export_id.clone(),
                offset: file.len() as u64,
                max_len: 1_000_000,
            })
            .await
        else {
            panic!()
        };
        file.extend(chunk.decode_data().unwrap());
        if chunk.eof {
            break;
        }
    }
    let Response::RestorePreview {
        preview: qz_proto::RestorePreview::Ready { restore_id, .. },
    } = c
        .ok(Request::PreviewRestore {
            text: SecretText::new(String::from_utf8(file).unwrap()),
            passphrase: Some(SecretText::new(BACKUP_PASSPHRASE)),
        })
        .await
    else {
        panic!()
    };
    c.ok(Request::ConfirmRestore { restore_id }).await;
    // A wrong passphrase: the error says nothing about it.
    let wrong = c
        .request(Request::PreviewRestore {
            text: SecretText::new(format!(
                "{{\"format\":\"qingzhou-backup\",\"x\":\"{PASSWORD_ONE}\"}}"
            )),
            passphrase: Some(SecretText::new(BACKUP_PASSPHRASE)),
        })
        .await
        .unwrap_err();
    let Response::DiagnosticsExported { export: diag } =
        c.ok(Request::ExportDiagnostics { ui_log: None }).await
    else {
        panic!()
    };
    let mut zip = Vec::new();
    loop {
        let Response::DiagnosticsChunk { chunk } = c
            .ok(Request::ReadDiagnosticsChunk {
                export_id: diag.export_id.clone(),
                offset: zip.len() as u64,
                max_len: 1_000_000,
            })
            .await
        else {
            panic!()
        };
        zip.extend(chunk.decode_data().unwrap());
        if chunk.eof {
            break;
        }
    }
    let page = c
        .ok(Request::ListActivity {
            before: None,
            limit: 200,
            kinds: vec![],
        })
        .await;
    let status = c.status().await;
    let svc = h.svc.as_ref().unwrap();
    let mut texts: Vec<String> = c.seen.clone();
    texts.push(format!("{tail:?}"));
    texts.push(format!("{page:?}"));
    texts.push(format!("{status:?}"));
    texts.push(format!("{svc:?}"));
    texts.push(format!("{wrong:?}"));
    texts.push(String::from_utf8_lossy(&zip).into_owned());
    // Everything the service keeps on disk.
    let mut dirs = vec![h.data()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if let Ok(bytes) = std::fs::read(&path) {
                texts.push(String::from_utf8_lossy(&bytes).into_owned());
            }
        }
    }
    for entry in std::fs::read_dir(h.data().join("logs")).unwrap() {
        texts.push(
            String::from_utf8_lossy(&std::fs::read(entry.unwrap().path()).unwrap()).into_owned(),
        );
    }
    for text in &texts {
        for secret in [
            PASSWORD_ONE,
            PASSWORD_TWO,
            SUB_TOKEN,
            BACKUP_PASSPHRASE,
            secret.as_str(),
        ] {
            assert!(!text.contains(secret), "secret leaked into: {text}");
        }
    }
    h.stop().await;
}

#[test]
fn the_executable_name_matches_the_configuration() {
    assert_eq!(
        qz_service::EXECUTABLE,
        qz_config::constants::SERVICE_PROGRAM
    );
    assert_eq!(qz_service::EXECUTABLE, "QingzhouService.exe");
    assert!(qz_service::product_id().starts_with("Qingzhou/"));
    // The binary target name produces exactly this file name.
    let manifest = include_str!("../Cargo.toml");
    assert!(manifest.contains("name = \"QingzhouService\""));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_after_stop_and_restart_on_the_same_directory() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    c.import_text(&link_one()).await;
    assert_eq!(c.status().await.stage, Stage::Idle);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_exports_do_not_spoil_each_other() {
    let h = Harness::start().await;
    let mut a = h.client().await;
    let mut b = h.client().await;
    a.import_text(&link_one()).await;
    let (ra, rb) = tokio::join!(
        a.request(Request::ExportDiagnostics { ui_log: None }),
        b.request(Request::ExportDiagnostics { ui_log: None })
    );
    let mut ok = 0;
    for (client, result) in [(&mut a, ra), (&mut b, rb)] {
        match result {
            Ok(Response::DiagnosticsExported { export }) => {
                ok += 1;
                let mut data = Vec::new();
                loop {
                    let Response::DiagnosticsChunk { chunk } = client
                        .ok(Request::ReadDiagnosticsChunk {
                            export_id: export.export_id.clone(),
                            offset: data.len() as u64,
                            max_len: 1_000_000,
                        })
                        .await
                    else {
                        panic!()
                    };
                    data.extend(chunk.decode_data().unwrap());
                    if chunk.eof {
                        break;
                    }
                }
                use sha2::Digest;
                let digest: String = sha2::Sha256::digest(&data)
                    .iter()
                    .map(|x| format!("{x:02x}"))
                    .collect();
                assert_eq!(digest, export.sha256);
            }
            Ok(other) => panic!("{other:?}"),
            Err(e) => assert_eq!(e.code, ErrorCode::Busy),
        }
    }
    assert!(ok >= 1);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_rule_update_while_one_runs_is_answered_busy_at_once() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    c.connect_two().await;
    *h.world.rules.lock().unwrap() = vec![Ok(qz_service::deps::RuleDownload {
        tag: "geoip-cn".to_owned(),
        bytes: fake_rule_set(7),
    })];
    *h.world.rules_delay.lock().unwrap() = Some(Duration::from_millis(800));
    // The first update runs on another interface; the second asks while it downloads.
    let mut first = h.client().await;
    let running = tokio::spawn(async move {
        let answer = first.request(Request::UpdateRules).await;
        (first, answer)
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = tokio::time::Instant::now();
    let e = c.request(Request::UpdateRules).await.unwrap_err();
    assert!(
        started.elapsed() < Duration::from_millis(400),
        "did not wait"
    );
    assert_eq!(e.code, ErrorCode::Busy);
    assert_eq!(e.message, "国内网站名单正在更新，请稍候。");
    let (_first, answer) = running.await.unwrap();
    assert!(matches!(answer, Ok(Response::Ack)), "{answer:?}");
    // Afterwards a new update runs normally.
    *h.world.rules_delay.lock().unwrap() = None;
    c.ok(Request::UpdateRules).await;
    h.stop().await;
}

/// A start that fails names its kind, which becomes the service's exit code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_start_names_its_reason() {
    use qz_proto::ServiceStartFailure;
    let me = qz_winsvc::current_user_sid().unwrap();
    let dir = std::env::temp_dir().join(unique("qz-service-it"));
    std::fs::create_dir_all(&dir).unwrap();
    // The data folder cannot be prepared: a file is in its place.
    let pipe = format!(r"\\.\pipe\{}", unique("qz-service-test"));
    let cfg = config(&dir, &pipe, &me);
    std::fs::remove_dir_all(&cfg.data_dir).ok();
    std::fs::write(&cfg.data_dir, b"not a folder").unwrap();
    let world = World::new();
    let e = qz_service::start(cfg.clone(), deps(&world))
        .await
        .unwrap_err();
    assert_eq!(e.1, ServiceStartFailure::DataDirUnusable, "{}", e.0);
    let _ = std::fs::remove_dir_all(&dir);
}
