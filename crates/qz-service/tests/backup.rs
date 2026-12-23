//! Backup and restore through the pipe: export, download, preview and confirm, between two
//! service instances; merging into existing data; every refusal; a restore that stops halfway.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::*;
use qz_proto::{
    BackupExport, BackupItemKind, BackupNoteReason, ErrorCode, ErrorInfo, ImportConfirmation,
    ImportSource, LineList, PreferencesPatch, ProgramLine, Request, Response, RestorePreview,
    RestoreResult, RestoreSummary, RoutingUpdate, SecretText, Stage, SwitchMode, Theme,
};

const PASSPHRASE: &str = "fake-backup-passphrase-42";
const UUID: &str = "11111111-2222-4333-8444-555555555555";
const REALITY_PBK: &str = "dGVzdC1vbmx5LWZha2UtcmVhbGl0eS1wdWJrZXktMDQ";
/// The RFC 7748 X25519 test vector (Alice).
const WG_PRIVATE: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";

fn fake_pem() -> String {
    let body: String = (0..1800)
        .map(|i| {
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[i * 7 % 64] as char
        })
        .collect();
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
        lines.join("\n")
    )
}

/// Lines of every kind, as one Qingzhou line text.
fn every_kind() -> String {
    let lines = serde_json::json!([
        { "link": link_one(), "pinned": true,
          "verification": { "type": "fixed", "exits": ["203.0.113.50"] }, "via_relay": true },
        { "link": link_two(), "name": "改过名的线路" },
        { "link": link_insecure() },
        { "config": { "outbounds": [
            { "type": "shadowsocks", "tag": "ss", "method": "aes-128-gcm",
              "password": "fake;ss;password-01", "detour": "stls" },
            { "type": "shadowtls", "tag": "stls", "server": "203.0.113.30", "server_port": 8443,
              "version": 3, "password": "fake;stls;password-02",
              "tls": { "enabled": true, "server_name": "www.example.com",
                       "utls": { "enabled": true, "fingerprint": "firefox" } } } ] },
          "name": "成对出站" },
        { "outbound": { "type": "trojan", "tag": "c", "server": "203.0.113.31", "server_port": 443,
            "password": "fake-password-cert-01",
            "tls": { "enabled": true, "server_name": "own-ca.example.com", "certificate": [fake_pem()] } } },
        { "link": format!("vless://{UUID}@203.0.113.32:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk={REALITY_PBK}&sid=0123abcd&type=tcp#Reality"),
          "verification": { "type": "follow_domain", "domain": "home.example.net", "grace_minutes": 25 } },
        { "link": "hysteria2://fake-password-hy2@203.0.113.33:443/?sni=hy.example.com&obfs=salamander&obfs-password=fake-obfs#HY2" },
        { "link": format!("[Interface]\nPrivateKey = {WG_PRIVATE}\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = dGVzdC1vbmx5LWZha2Utd2ctcHVibGljLWtleS0wMDI=\nEndpoint = 203.0.113.34:51820\nAllowedIPs = 0.0.0.0/0\n") }
    ]);
    serde_json::json!({ "format": "qingzhou-lines", "version": 1, "lines": lines }).to_string()
}

async fn import_all(c: &mut Client, text: &str) {
    let Response::ImportPreview { preview } = c
        .ok(Request::PreviewImport {
            source: ImportSource::Text {
                text: SecretText::new(text),
            },
        })
        .await
    else {
        panic!()
    };
    let accept: Vec<u32> = preview
        .entries
        .iter()
        .filter(|e| e.rejection.is_none())
        .map(|e| e.index)
        .collect();
    assert_eq!(accept.len(), preview.entries.len(), "{:?}", preview.entries);
    let insecure: Vec<u32> = preview
        .entries
        .iter()
        .filter(|e| e.insecure_tls)
        .map(|e| e.index)
        .collect();
    c.ok(Request::ConfirmImport(ImportConfirmation {
        preview_id: preview.preview_id,
        accept,
        allow_insecure: insecure,
        group_name: None,
    }))
    .await;
}

fn id_of(list: &LineList, name: &str) -> qz_proto::LineId {
    list.lines
        .iter()
        .find(|l| l.name == name)
        .unwrap_or_else(|| panic!("no line {name}"))
        .id
        .clone()
}

/// Instance A: lines of every kind, a subscription, routing, settings, a chosen line.
async fn fill(h: &Harness, c: &mut Client) {
    import_all(c, &every_kind()).await;
    *h.world.subscription.lock().unwrap() = Some(Ok(
        "trojan://fake-password-sub-01@203.0.113.40:443?sni=sub.example.org#订阅一\n\
         trojan://fake-password-sub-02@203.0.113.41:443?sni=sub.example.org#订阅二"
            .as_bytes()
            .to_vec(),
    ));
    let Response::ImportPreview { preview } = c
        .ok(Request::PreviewImport {
            source: ImportSource::Subscription {
                url: SecretText::new(sub_url()),
                name: Some("示例订阅".to_owned()),
            },
        })
        .await
    else {
        panic!()
    };
    c.ok(Request::ConfirmImport(ImportConfirmation {
        preview_id: preview.preview_id,
        accept: vec![0, 1],
        allow_insecure: vec![],
        group_name: None,
    }))
    .await;
    let list = c.lines().await;
    c.ok(Request::SetRouting(RoutingUpdate {
        base_revision: None,
        direct_programs: vec!["example-direct.exe".to_owned()],
        program_lines: vec![ProgramLine {
            program: "example-app.exe".to_owned(),
            line_id: id_of(&list, "LineOne"),
        }],
    }))
    .await;
    c.ok(Request::SetPreferences(PreferencesPatch {
        theme: Some(Theme::Dark),
        switch_mode: Some(SwitchMode::Restart),
        close_to_tray: Some(false),
        ..Default::default()
    }))
    .await;
    c.ok(Request::SelectLine {
        line_id: id_of(&list, "成对出站"),
    })
    .await;
}

async fn export(c: &mut Client, passphrase: Option<&str>) -> (BackupExport, String) {
    let Response::BackupExported { backup } = c
        .ok(Request::ExportBackup {
            passphrase: passphrase.map(SecretText::new),
            ui: Some(r#"{"closedSuggestions":["awesun.exe"]}"#.to_owned()),
        })
        .await
    else {
        panic!()
    };
    let mut data = Vec::new();
    loop {
        let Response::DiagnosticsChunk { chunk } = c
            .ok(Request::ReadDiagnosticsChunk {
                export_id: backup.file.export_id.clone(),
                offset: data.len() as u64,
                max_len: 64 * 1024,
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
    assert_eq!(data.len() as u64, backup.file.size_bytes);
    use sha2::Digest;
    let digest: String = sha2::Sha256::digest(&data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(digest, backup.file.sha256);
    // Read in full: gone.
    let e = c
        .request(Request::ReadDiagnosticsChunk {
            export_id: backup.file.export_id.clone(),
            offset: 0,
            max_len: 10,
        })
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::NotFound);
    (backup, String::from_utf8(data).unwrap())
}

async fn preview(
    c: &mut Client,
    text: &str,
    passphrase: Option<&str>,
) -> Result<RestorePreview, ErrorInfo> {
    c.request(Request::PreviewRestore {
        text: SecretText::new(text),
        passphrase: passphrase.map(SecretText::new),
    })
    .await
    .map(|r| match r {
        Response::RestorePreview { preview } => preview,
        other => panic!("{other:?}"),
    })
}

fn ready(p: RestorePreview) -> (qz_proto::PreviewId, RestoreSummary) {
    match p {
        RestorePreview::Ready {
            restore_id,
            summary,
            ..
        } => (restore_id, summary),
        other => panic!("{other:?}"),
    }
}

async fn confirm(c: &mut Client, id: qz_proto::PreviewId) -> Result<RestoreResult, ErrorInfo> {
    c.request(Request::ConfirmRestore { restore_id: id })
        .await
        .map(|r| match r {
            Response::RestoreResult { result } => result,
            other => panic!("{other:?}"),
        })
}

/// What two instances must agree on, without ids.
#[derive(Debug, PartialEq)]
struct Library {
    lines: Vec<String>,
    routing: Vec<String>,
    preferences: String,
    selected: Option<String>,
}

async fn library(c: &mut Client) -> Library {
    let list = c.lines().await;
    let name = |id: &qz_proto::LineId| {
        list.lines
            .iter()
            .find(|l| &l.id == id)
            .map(|l| l.name.clone())
            .unwrap()
    };
    let lines = list
        .lines
        .iter()
        .map(|l| {
            format!(
                "{} {:?} {:?} {} pinned={} usable={} secret={} insecure={} {:?} source={:?}",
                l.name,
                l.kind,
                l.transport,
                l.server,
                l.pinned,
                l.usable,
                l.has_secret,
                l.insecure_tls,
                l.verification,
                matches!(l.source, qz_proto::LineSource::Subscription { .. })
            )
        })
        .collect();
    let Response::Routing { routing } = c.ok(Request::GetRouting).await else {
        panic!()
    };
    let mut r: Vec<String> = routing
        .direct_programs
        .iter()
        .map(|p| format!("direct {p}"))
        .collect();
    r.extend(
        routing
            .program_lines
            .iter()
            .map(|p| format!("{} -> {}", p.program, name(&p.line_id))),
    );
    let Response::Preferences { preferences } = c.ok(Request::GetPreferences).await else {
        panic!()
    };
    Library {
        lines,
        routing: r,
        preferences: format!("{:?}", preferences.preferences),
        selected: list.selected.as_ref().map(name),
    }
}

/// The configuration the core got, with what differs between instances by nature replaced:
/// line ids (by their names), the controller secret and port, the data directory.
fn normalised(h: &Harness, config: &[u8], list: &LineList) -> String {
    let mut text = String::from_utf8(config.to_vec()).unwrap();
    for l in &list.lines {
        text = text.replace(l.id.as_str(), &format!("<{}>", l.name));
    }
    let data = h.data().to_string_lossy().replace('\\', "\\\\");
    text = text.replace(&data, "<data>");
    let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
    if let Some(api) = v.pointer_mut("/experimental/clash_api") {
        api["secret"] = "<secret>".into();
        api["external_controller"] = "<controller>".into();
    }
    serde_json::to_string_pretty(&v).unwrap()
}

async fn connect_and_capture(h: &Harness, c: &mut Client, line: &str) -> String {
    let list = c.lines().await;
    c.ok(Request::SelectLine {
        line_id: id_of(&list, line),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let config = h
        .world
        .started_configs
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    c.ok(Request::Disconnect).await;
    normalised(h, &config, &c.lines().await)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_restores_the_whole_library_on_another_computer() {
    let a = Harness::start().await;
    let mut ca = a.client().await;
    fill(&a, &mut ca).await;
    let from_a = library(&mut ca).await;
    let config_a = connect_and_capture(&a, &mut ca, "成对出站").await;
    let config_a_cert = connect_and_capture(&a, &mut ca, "c").await;
    // Choose the same line again (capturing changed it).
    let list = ca.lines().await;
    ca.ok(Request::SelectLine {
        line_id: id_of(&list, "成对出站"),
    })
    .await;

    for passphrase in [Some(PASSPHRASE), None] {
        let (backup, file) = export(&mut ca, passphrase).await;
        assert_eq!(backup.encrypted, passphrase.is_some());
        assert_eq!(backup.summary.lines, 10);
        assert_eq!(backup.summary.subscriptions, 1);
        assert!(backup.file.file_name.starts_with("轻舟备份-"));
        assert!(backup.file.file_name.ends_with(".qzbackup"));
        if passphrase.is_some() {
            assert!(!file.contains(PASSWORD_ONE));
        }

        let b = Harness::start().await;
        let mut cb = b.client().await;
        if passphrase.is_some() {
            match preview(&mut cb, &file, None).await.unwrap() {
                RestorePreview::NeedsPassphrase { .. } => {}
                other => panic!("{other:?}"),
            }
        }
        let (id, summary) = ready(preview(&mut cb, &file, passphrase).await.unwrap());
        assert_eq!(summary.new_lines, 10);
        assert_eq!(summary.updated_lines, 0);
        assert_eq!(summary.new_subscriptions, 1);
        assert_eq!(summary.direct_programs, Some(1));
        assert_eq!(summary.program_lines, Some(1));
        assert!(summary.changes_selection && summary.has_ui);
        assert!(summary.skipped.is_empty(), "{:?}", summary.skipped);
        assert!(summary.notices.is_empty(), "{:?}", summary.notices);
        let result = confirm(&mut cb, id).await.unwrap();
        assert!(result.failed.is_empty(), "{:?}", result.failed);
        assert_eq!(result.added_lines, 10);
        assert!(result.routing_replaced && result.selection_changed);
        assert_eq!(
            result.ui.as_deref(),
            Some(r#"{"closedSuggestions":["awesun.exe"]}"#)
        );
        assert_eq!(library(&mut cb).await, from_a);
        // Connecting there gives the core the same configuration.
        assert_eq!(connect_and_capture(&b, &mut cb, "成对出站").await, config_a);
        assert_eq!(connect_and_capture(&b, &mut cb, "c").await, config_a_cert);
        b.stop().await;
    }
    a.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_is_merged_into_existing_lines() {
    let a = Harness::start().await;
    let mut ca = a.client().await;
    fill(&a, &mut ca).await;
    let (_, file) = export(&mut ca, None).await;
    a.stop().await;

    let b = Harness::start().await;
    let mut cb = b.client().await;
    // B already has two of the lines (one with another password) and a line of its own, and
    // other routing.
    cb.import_text(&format!(
        "{}\ntrojan://fake-password-other-01@203.0.113.11:443?sni=line-two.example.com#Mine2\n\
         trojan://fake-password-own-01@203.0.113.90:443?sni=own.example.com#OwnLine",
        link_one()
    ))
    .await;
    let before = cb.lines().await;
    let one = id_of(&before, "LineOne");
    let own = id_of(&before, "OwnLine");
    cb.ok(Request::SetRouting(RoutingUpdate {
        base_revision: None,
        direct_programs: vec!["old-direct.exe".to_owned()],
        program_lines: vec![ProgramLine {
            program: "old-app.exe".to_owned(),
            line_id: own.clone(),
        }],
    }))
    .await;
    let (id, summary) = ready(preview(&mut cb, &file, None).await.unwrap());
    assert_eq!(summary.updated_lines, 2);
    assert_eq!(summary.new_lines, 8);
    assert_eq!(summary.routing_removed, 2);
    assert_eq!(summary.direct_programs, Some(1));
    let result = confirm(&mut cb, id).await.unwrap();
    assert!(result.failed.is_empty(), "{:?}", result.failed);
    assert_eq!((result.added_lines, result.updated_lines), (8, 2));
    let after = cb.lines().await;
    assert_eq!(after.lines.len(), 11);
    // The same line keeps its id and the program the backup pins to it points at it.
    assert_eq!(id_of(&after, "LineOne"), one);
    let Response::Routing { routing } = cb.ok(Request::GetRouting).await else {
        panic!()
    };
    assert_eq!(
        routing.direct_programs,
        vec!["example-direct.exe".to_owned()]
    );
    assert_eq!(routing.program_lines.len(), 1);
    assert_eq!(routing.program_lines[0].line_id, one);
    // The extra line stays; the updated line has the backup's password now.
    assert_eq!(id_of(&after, "OwnLine"), own);
    assert!(after.lines.iter().all(|l| l.usable));
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreadable_backups_and_wrong_moments_are_refused() {
    let a = Harness::start().await;
    let mut ca = a.client().await;
    ca.import_text(&format!("{}\n{}", link_one(), link_two()))
        .await;
    let (_, sealed) = export(&mut ca, Some(PASSPHRASE)).await;
    let (_, plain) = export(&mut ca, None).await;
    a.stop().await;

    let b = Harness::start_with(|cfg| cfg.preview_ttl = Duration::from_millis(1200)).await;
    let mut cb = b.client().await;
    // This account manages Qingzhou from the start (a change of access drops pending restores).
    cb.ok(Request::SetPreferences(PreferencesPatch {
        hide_after_connect: Some(false),
        ..Default::default()
    }))
    .await;
    let refused = |r: Result<RestorePreview, ErrorInfo>| r.unwrap_err();
    // Wrong passphrase.
    let e = refused(preview(&mut cb, &sealed, Some("wrong-passphrase")).await);
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    assert_eq!(e.message, "口令不对，或者备份文件已损坏。");
    // One byte of the sealed payload changed.
    let mut doc: serde_json::Value = serde_json::from_str(&sealed).unwrap();
    let payload = doc["payload"].as_str().unwrap().to_owned();
    let flipped: String = payload
        .char_indices()
        .map(|(i, ch)| {
            if i == 10 {
                if ch == 'A' { 'B' } else { 'A' }
            } else {
                ch
            }
        })
        .collect();
    doc["payload"] = flipped.into();
    let e = refused(preview(&mut cb, &doc.to_string(), Some(PASSPHRASE)).await);
    assert_eq!(e.message, "口令不对，或者备份文件已损坏。");
    // Not a backup.
    let e = refused(preview(&mut cb, &link_one(), None).await);
    assert_eq!(e.message, "这个文件不是轻舟的备份文件。");
    // Version 2.
    let mut doc: serde_json::Value = serde_json::from_str(&plain).unwrap();
    doc["version"] = 2.into();
    let e = refused(preview(&mut cb, &doc.to_string(), None).await);
    assert_eq!(
        e.message,
        "这个备份文件来自更新版本的轻舟，请先把轻舟更新到最新版本再恢复。"
    );
    // Expired preview.
    let (id, _) = ready(preview(&mut cb, &plain, None).await.unwrap());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        confirm(&mut cb, id).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    // Replaced by a newer preview.
    let (first, _) = ready(preview(&mut cb, &plain, None).await.unwrap());
    let (second, _) = ready(preview(&mut cb, &plain, None).await.unwrap());
    assert_eq!(
        confirm(&mut cb, first).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    // The store changed after the preview in a way the preview showed: nothing is written.
    cb.import_text(&link_one()).await;
    let e = confirm(&mut cb, second).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict);
    assert_eq!(
        e.message,
        "线路或设置在预览之后有变化，请重新选择备份文件再看一次。"
    );
    assert_eq!(cb.lines().await.lines.len(), 1);
    // While connected.
    let (id, _) = ready(preview(&mut cb, &plain, None).await.unwrap());
    let list = cb.lines().await;
    cb.ok(Request::SelectLine {
        line_id: list.lines[0].id.clone(),
    })
    .await;
    cb.ok(Request::Connect).await;
    cb.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    for e in [
        refused(preview(&mut cb, &plain, None).await),
        confirm(&mut cb, id).await.unwrap_err(),
    ] {
        assert_eq!(e.code, ErrorCode::Busy);
        assert_eq!(e.message, "请先断开连接，再恢复备份。");
    }
    cb.ok(Request::Disconnect).await;
    // A guest.
    let mut guest = b.client_as(OTHER_ACCOUNT, false).await;
    for request in [
        Request::ExportBackup {
            passphrase: None,
            ui: None,
        },
        Request::PreviewRestore {
            text: SecretText::new(plain.clone()),
            passphrase: None,
        },
    ] {
        assert_eq!(
            guest.request(request).await.unwrap_err().code,
            ErrorCode::NotAuthorized
        );
    }
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connecting_while_a_restore_is_written_is_answered_busy() {
    // While `hold` is set, the restore stops at its first step and says so in `writing`.
    let hold = Arc::new(AtomicBool::new(false));
    let h = hold.clone();
    let writing = Arc::new(AtomicBool::new(false));
    let w = writing.clone();
    let a = Harness::start().await;
    let mut ca = a.client().await;
    ca.import_text(&format!("{}\n{}", link_one(), link_two()))
        .await;
    let (_, file) = export(&mut ca, None).await;
    a.stop().await;

    let b = Harness::start_with(move |cfg| {
        cfg.restore_fault = Some(qz_service::RestoreFault(Arc::new(move |_step: &str| {
            // Not a plain sleep: that would also stop whatever else this worker thread has queued.
            tokio::task::block_in_place(|| {
                let deadline = Instant::now() + Duration::from_secs(20);
                while h.load(Ordering::SeqCst) && Instant::now() < deadline {
                    w.store(true, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(5));
                }
            });
            false
        })));
    })
    .await;
    let mut cb = b.client().await;
    let mut other = b.client().await;
    let (id, _) = ready(preview(&mut cb, &file, None).await.unwrap());
    hold.store(true, Ordering::SeqCst);
    let restoring = tokio::spawn(async move {
        let r = confirm(&mut cb, id).await;
        (cb, r)
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while !writing.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "the restore did not start");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let e = other.request(Request::Connect).await.unwrap_err();
    // Answered while the restore was still held, not after it.
    hold.store(false, Ordering::SeqCst);
    assert_eq!(e.code, ErrorCode::Busy);
    assert_eq!(e.message, "正在恢复备份，请稍候再连接。");
    let (_cb, r) = restoring.await.unwrap();
    assert!(r.unwrap().failed.is_empty());
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_that_fails_halfway_says_what_was_written() {
    let a = Harness::start().await;
    let mut ca = a.client().await;
    fill(&a, &mut ca).await;
    let (_, file) = export(&mut ca, None).await;
    a.stop().await;

    let b = Harness::start_with(|cfg| {
        cfg.restore_fault = Some(qz_service::RestoreFault(Arc::new(|step: &str| {
            step == "line_settings"
        })));
    })
    .await;
    let mut cb = b.client().await;
    let (id, _) = ready(preview(&mut cb, &file, None).await.unwrap());
    let result = confirm(&mut cb, id).await.unwrap();
    // The lines were written; the first line setting failed; nothing after it was written.
    assert_eq!(result.added_lines, 10);
    assert!(!result.routing_replaced && !result.selection_changed);
    assert!(result.settings_applied.is_empty());
    assert_eq!(result.failed[0].reason, BackupNoteReason::SaveFailed);
    assert!(
        result.failed[1..]
            .iter()
            .all(|n| n.reason == BackupNoteReason::NotReached)
    );
    for kind in [
        BackupItemKind::Selection,
        BackupItemKind::Routing,
        BackupItemKind::Settings,
    ] {
        assert!(result.failed.iter().any(|n| n.item == kind), "{kind:?}");
    }
    // No half-written line: every line that is there has its secrets.
    let list = cb.lines().await;
    assert_eq!(list.lines.len(), 10);
    assert!(list.lines.iter().all(|l| l.usable && l.has_secret));
    let Response::Routing { routing } = cb.ok(Request::GetRouting).await else {
        panic!()
    };
    assert!(routing.direct_programs.is_empty());
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_hundred_lines_are_exported_and_restored_in_time() {
    let a = Harness::start().await;
    let mut ca = a.client().await;
    let links: Vec<String> = (0..500)
        .map(|i| {
            format!(
                "trojan://fake-password-{i:04}@203.0.113.{}:{}?sni=n{i}.example.com#N{i}",
                i % 250 + 1,
                1000 + i
            )
        })
        .collect();
    ca.import_text(&links.join("\n")).await;
    assert_eq!(ca.lines().await.lines.len(), 500);
    let t = Instant::now();
    let (_, file) = export(&mut ca, Some(PASSPHRASE)).await;
    let export_time = t.elapsed();
    a.stop().await;

    let b = Harness::start().await;
    let mut cb = b.client().await;
    let t = Instant::now();
    let (id, summary) = ready(preview(&mut cb, &file, Some(PASSPHRASE)).await.unwrap());
    let preview_time = t.elapsed();
    assert_eq!(summary.new_lines, 500);
    let t = Instant::now();
    let result = confirm(&mut cb, id).await.unwrap();
    let confirm_time = t.elapsed();
    assert_eq!(result.added_lines, 500);
    eprintln!(
        "500 lines: export {export_time:?}, preview {preview_time:?}, confirm {confirm_time:?}, file {} bytes",
        file.len()
    );
    // Well inside the interface's waits (30 s, 30 s, 60 s).
    assert!(export_time < Duration::from_secs(30));
    assert!(preview_time < Duration::from_secs(30));
    assert!(confirm_time < Duration::from_secs(60));
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_activity_says_what_happened_and_nothing_secret() {
    let a = Harness::start().await;
    let mut ca = a.client().await;
    ca.import_text(&link_one()).await;
    let (_, file) = export(&mut ca, Some(PASSPHRASE)).await;
    let (id, _) = ready(preview(&mut ca, &file, Some(PASSPHRASE)).await.unwrap());
    confirm(&mut ca, id).await.unwrap();
    let Response::Activity { page } = ca
        .ok(Request::ListActivity {
            before: None,
            limit: 50,
            kinds: vec![
                qz_proto::ActivityKind::BackupExported,
                qz_proto::ActivityKind::BackupRestored,
            ],
        })
        .await
    else {
        panic!()
    };
    let messages: Vec<&str> = page.entries.iter().map(|e| e.message.as_str()).collect();
    assert!(
        messages.contains(&"导出了备份（1 条线路，已加密）"),
        "{messages:?}"
    );
    assert!(
        messages.contains(&"从备份恢复了：新增 0 条线路，更新 1 条，分流设置，6 项设置"),
        "{messages:?}"
    );
    a.stop().await;
}

/// A plain backup file with its content changed by `edit`.
fn edited(plain: &str, edit: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut doc: serde_json::Value = serde_json::from_str(plain).unwrap();
    edit(&mut doc["payload"]);
    doc.to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_interface_part_is_returned_only_when_the_backup_has_one_and_is_limited() {
    let a = Harness::start().await;
    let mut ca = a.client().await;
    ca.import_text(&link_one()).await;
    let (_, plain) = export(&mut ca, None).await;
    a.stop().await;

    let b = Harness::start().await;
    let mut cb = b.client().await;
    // Without an interface part: neither the preview nor the result has one.
    let without = edited(&plain, |p| {
        p.as_object_mut().unwrap().remove("ui");
    });
    let (id, summary) = ready(preview(&mut cb, &without, None).await.unwrap());
    assert!(!summary.has_ui);
    assert_eq!(confirm(&mut cb, id).await.unwrap().ui, None);
    // Too large or too deep, on the way in from a file: refused with the format's sentences.
    let big = edited(&plain, |p| {
        p["ui"] = serde_json::json!({ "big": "x".repeat(70 * 1024) });
    });
    let e = preview(&mut cb, &big, None).await.unwrap_err();
    assert_eq!(
        (e.code, e.message.as_str()),
        (ErrorCode::InvalidArgument, "界面设置太大。")
    );
    assert_eq!(e.detail.as_deref(), Some("ui"));
    let mut deep = serde_json::json!(1);
    for _ in 0..17 {
        deep = serde_json::json!({ "a": deep });
    }
    let deep = edited(&plain, |p| p["ui"] = deep);
    let e = preview(&mut cb, &deep, None).await.unwrap_err();
    assert_eq!(e.message, "界面设置的层次太深。");
    // At the limits: accepted, and handed back as it was.
    let mut ok = serde_json::json!(1);
    for _ in 0..16 {
        ok = serde_json::json!({ "a": ok });
    }
    let at_limit = edited(&plain, |p| p["ui"] = ok.clone());
    let (id, summary) = ready(preview(&mut cb, &at_limit, None).await.unwrap());
    assert!(summary.has_ui);
    let back: serde_json::Value =
        serde_json::from_str(&confirm(&mut cb, id).await.unwrap().ui.unwrap()).unwrap();
    assert_eq!(back, ok);
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_file_is_read_only_by_its_account_and_only_once() {
    let h = Harness::start().await;
    let mut m = h.client().await;
    m.import_text(&link_one()).await;
    let Response::BackupExported { backup } = m
        .ok(Request::ExportBackup {
            passphrase: None,
            ui: None,
        })
        .await
    else {
        panic!()
    };
    let read = |offset: u64| Request::ReadDiagnosticsChunk {
        export_id: backup.file.export_id.clone(),
        offset,
        max_len: 1_000_000,
    };
    // A guest with the right id: refused.
    let mut guest = h.client_as(OTHER_ACCOUNT, false).await;
    assert_eq!(
        guest.request(read(0)).await.unwrap_err().code,
        ErrorCode::NotAuthorized
    );
    // Another account with full access (shared control) is not the one that exported it.
    m.ok(Request::SetSharedControl { allowed: true }).await;
    let Response::BackupExported { backup } = m
        .ok(Request::ExportBackup {
            passphrase: None,
            ui: None,
        })
        .await
    else {
        panic!()
    };
    let read = |offset: u64| Request::ReadDiagnosticsChunk {
        export_id: backup.file.export_id.clone(),
        offset,
        max_len: 1_000_000,
    };
    let mut other = h.client_as(OTHER_ACCOUNT, false).await;
    assert_eq!(
        other.request(read(0)).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    // Its own account reads it once; afterwards it is gone.
    let Response::DiagnosticsChunk { chunk } = m.ok(read(0)).await else {
        panic!()
    };
    assert!(chunk.eof);
    assert_eq!(
        m.request(read(0)).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pending_restore_goes_with_a_change_of_access_or_quitting() {
    let a = Harness::start().await;
    let mut ca = a.client().await;
    ca.import_text(&link_one()).await;
    let (_, plain) = export(&mut ca, None).await;
    a.stop().await;

    let b = Harness::start().await;
    let mut m = b.client().await;
    m.ok(Request::SetPreferences(PreferencesPatch {
        hide_after_connect: Some(false),
        ..Default::default()
    }))
    .await;
    // Quitting drops it.
    let (id, _) = ready(preview(&mut m, &plain, None).await.unwrap());
    m.ok(Request::PrepareQuit).await;
    assert_eq!(
        confirm(&mut m, id).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    // Another account (shared control) cannot confirm this account's preview.
    m.ok(Request::SetSharedControl { allowed: true }).await;
    let (id, _) = ready(preview(&mut m, &plain, None).await.unwrap());
    let mut other = b.client_as(OTHER_ACCOUNT, false).await;
    assert_eq!(
        confirm(&mut other, id.clone()).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    // An administrator takes over management: the preview is gone, also for its own account.
    let mut admin = b.client_as(OTHER_ACCOUNT, true).await;
    admin.ok(Request::TakeOverManagement).await;
    assert_eq!(
        confirm(&mut admin, id.clone()).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    m.ok(Request::SetSharedControl { allowed: true }).await;
    assert_eq!(
        confirm(&mut m, id).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_line_restored_differently_from_the_file_is_told_in_the_preview() {
    let a = Harness::start().await;
    let mut ca = a.client().await;
    ca.import_text(&format!("{}\n{}", link_one(), link_two()))
        .await;
    let (_, plain) = export(&mut ca, None).await;
    a.stop().await;
    // An outside tool wrote a fingerprint name this program does not know.
    let file = edited(&plain, |p| {
        p["lines"][0]["outbound"]["tls"]["utls"] =
            serde_json::json!({ "enabled": true, "fingerprint": "safari16" });
    });

    let b = Harness::start().await;
    let mut cb = b.client().await;
    let (id, summary) = ready(preview(&mut cb, &file, None).await.unwrap());
    assert!(summary.skipped.is_empty());
    assert_eq!(summary.notices.len(), 1, "{:?}", summary.notices);
    let n = &summary.notices[0];
    assert_eq!(n.item, BackupItemKind::Line);
    assert_eq!(n.name, "LineOne");
    assert_eq!(n.reason, BackupNoteReason::ValueReplaced);
    assert_eq!(
        n.message,
        "这条线路写的浏览器指纹“safari16”轻舟不认识，改用了 chrome。"
    );
    assert_eq!(summary.new_lines, 2);
    let result = confirm(&mut cb, id).await.unwrap();
    assert!(result.failed.is_empty());
    // Restored, and connecting uses chrome.
    let list = cb.lines().await;
    cb.ok(Request::SelectLine {
        line_id: id_of(&list, "LineOne"),
    })
    .await;
    cb.ok(Request::Connect).await;
    cb.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let config: serde_json::Value =
        serde_json::from_slice(b.world.started_configs.lock().unwrap().last().unwrap()).unwrap();
    let utls = config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|o| o.pointer("/tls/utls/fingerprint").cloned())
        .unwrap();
    assert_eq!(utls, "chrome");
    b.stop().await;
}

async fn access_of(c: &mut Client) -> qz_proto::AccessInfo {
    match c.ok(Request::GetAccess).await {
        Response::Access { access } => access,
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restoring_is_the_first_thing_done_on_a_new_installation() {
    let a = Harness::start().await;
    let mut ca = a.client().await;
    ca.import_text(&format!("{}\n{}", link_one(), link_two()))
        .await;
    let (_, plain) = export(&mut ca, None).await;
    a.stop().await;

    let b = Harness::start().await;
    let mut cb = b.client().await;
    // Nothing set up yet: no manager, no lines.
    assert!(!access_of(&mut cb).await.managed);
    assert!(cb.lines().await.lines.is_empty());
    let (id, _) = ready(preview(&mut cb, &plain, None).await.unwrap());
    let result = confirm(&mut cb, id).await.unwrap();
    assert_eq!(result.added_lines, 2);
    let access = access_of(&mut cb).await;
    assert!(access.managed);
    assert_eq!(access.level, qz_proto::AccessLevel::Full);
    assert_eq!(cb.lines().await.lines.len(), 2);
    // Another account is a guest now.
    let mut other = b.client_as(OTHER_ACCOUNT, false).await;
    assert_eq!(
        access_of(&mut other).await.level,
        qz_proto::AccessLevel::Guest
    );
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn becoming_the_manager_keeps_ones_own_preview_but_not_anothers() {
    let a = Harness::start().await;
    let mut ca = a.client().await;
    ca.import_text(&link_one()).await;
    let (_, plain) = export(&mut ca, None).await;
    a.stop().await;

    // The same account previews, changes a setting (and so becomes the manager), confirms.
    let b = Harness::start().await;
    let mut cb = b.client().await;
    let (id, _) = ready(preview(&mut cb, &plain, None).await.unwrap());
    cb.ok(Request::SetPreferences(PreferencesPatch {
        theme: Some(Theme::Dark),
        ..Default::default()
    }))
    .await;
    assert!(access_of(&mut cb).await.managed);
    assert!(confirm(&mut cb, id).await.unwrap().failed.is_empty());
    b.stop().await;

    // Another account previews while nobody manages; this account then becomes the manager:
    // the other account's preview is gone.
    let c = Harness::start().await;
    // (An administrator, so that it keeps full access afterwards and only the drop can refuse it.)
    let mut other = c.client_as(OTHER_ACCOUNT, true).await;
    let (id, _) = ready(preview(&mut other, &plain, None).await.unwrap());
    let mut me = c.client().await;
    me.ok(Request::SetPreferences(PreferencesPatch {
        theme: Some(Theme::Dark),
        ..Default::default()
    }))
    .await;
    assert_eq!(
        confirm(&mut other, id).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    c.stop().await;
}

fn marker(h: &Harness) -> std::path::PathBuf {
    h.data().join("restore-progress.json")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_cut_short_is_told_once_at_the_next_start() {
    let a = Harness::start().await;
    let mut ca = a.client().await;
    fill(&a, &mut ca).await;
    let (_, plain) = export(&mut ca, None).await;
    a.stop().await;

    // The service "ends" right before the routing is written: the restore never finishes.
    let mut b = Harness::start_with(|cfg| {
        cfg.restore_fault = Some(qz_service::RestoreFault(Arc::new(|step: &str| {
            assert!(step != "routing", "the service ends here");
            false
        })));
    })
    .await;
    let mut cb = b.client().await;
    cb.ok(Request::SetPreferences(PreferencesPatch {
        hide_after_connect: Some(false),
        ..Default::default()
    }))
    .await;
    let (id, _) = ready(preview(&mut cb, &plain, None).await.unwrap());
    cb.send(&qz_proto::ClientMessage::Request {
        id: qz_proto::RequestId(9000),
        request: Request::ConfirmRestore { restore_id: id },
    })
    .await;
    let deadline = Instant::now() + Duration::from_secs(10);
    let content = loop {
        let text = std::fs::read_to_string(marker(&b)).unwrap_or_default();
        if text.contains("\"selection\"]")
            || text.contains("\"done\":[\"subscriptions\",\"lines\",\"selection\"]")
        {
            break text;
        }
        assert!(Instant::now() < deadline, "no marker: {text}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Only numbers and step names: no line name, address or secret.
    let value: serde_json::Value = serde_json::from_str(&content).unwrap();
    assert_eq!(
        value["steps"],
        serde_json::json!(["subscriptions", "lines", "selection", "routing", "settings"])
    );
    assert_eq!(
        value["done"],
        serde_json::json!(["subscriptions", "lines", "selection"])
    );
    for secret in [
        PASSWORD_ONE,
        PASSWORD_TWO,
        PASSWORD_THREE,
        "fake;ss;password-01",
        "fake-password-sub-01",
        SUB_TOKEN,
        "LineOne",
        "成对出站",
        "203.0.113",
        "example",
    ] {
        assert!(!content.contains(secret), "{secret} in the marker");
    }
    drop(cb);

    // The next start tells it: an activity entry and the kept alert for a full-access interface.
    b.restart_with(|_| {}).await;
    assert!(!marker(&b).exists());
    let mut guest = b.client_as(OTHER_ACCOUNT, false).await;
    guest.ok(Request::Ping).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    guest.ok(Request::Ping).await;
    assert!(
        guest
            .seen
            .iter()
            .all(|p| !p.contains("RESTORE_INTERRUPTED"))
    );
    let mut cb = b.client().await;
    let qz_proto::Event::Alert { alert } = cb
        .wait_event(
            "kept alert",
            |e| matches!(e, qz_proto::Event::Alert { alert } if alert.code == "RESTORE_INTERRUPTED"),
        )
        .await
    else {
        unreachable!()
    };
    let expected = "已经写入：订阅 1 个、线路 10 条、所选线路；没有写入：分流、设置。可以重新选择备份文件再恢复一次，已经写入的线路不会重复。";
    assert_eq!(alert.title, "上次从备份恢复被中断了");
    assert_eq!(alert.message, expected);
    assert_eq!(alert.level, qz_proto::Level::Warn);
    let Response::Activity { page } = cb
        .ok(Request::ListActivity {
            before: None,
            limit: 50,
            kinds: vec![qz_proto::ActivityKind::RestoreInterrupted],
        })
        .await
    else {
        panic!()
    };
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].message, expected);
    assert_eq!(page.entries[0].level, qz_proto::Level::Warn);
    drop(cb);
    // Seen: not again, neither for another interface nor after another start.
    let mut again = b.client().await;
    again.ok(Request::Ping).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    again.ok(Request::Ping).await;
    assert!(
        again
            .seen
            .iter()
            .all(|p| !p.contains("RESTORE_INTERRUPTED"))
    );
    b.restart_with(|_| {}).await;
    let mut later = b.client().await;
    later.ok(Request::Ping).await;
    assert!(
        later
            .seen
            .iter()
            .all(|p| !p.contains("RESTORE_INTERRUPTED"))
    );
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_marker_that_cannot_be_written_does_not_stop_the_restore() {
    let a = Harness::start().await;
    let mut ca = a.client().await;
    ca.import_text(&link_one()).await;
    let (_, plain) = export(&mut ca, None).await;
    a.stop().await;

    let mut b = Harness::start().await;
    // Something is in the way of the marker's temporary file.
    std::fs::create_dir_all(b.data().join("restore-progress.json.tmp")).unwrap();
    let mut cb = b.client().await;
    let (id, _) = ready(preview(&mut cb, &plain, None).await.unwrap());
    let result = confirm(&mut cb, id).await.unwrap();
    assert!(result.failed.is_empty());
    assert_eq!(result.added_lines, 1);
    assert!(!marker(&b).exists());
    // Noted in the event log, not on the activity page.
    let log: String = std::fs::read_dir(b.data().join("logs"))
        .unwrap()
        .map(|e| String::from_utf8_lossy(&std::fs::read(e.unwrap().path()).unwrap()).into_owned())
        .collect();
    assert!(log.contains("恢复进度标记没能写入"), "{log}");
    drop(cb);
    b.restart_with(|data| {
        let _ = std::fs::remove_dir_all(data.join("restore-progress.json.tmp"));
    })
    .await;
    let mut c = b.client().await;
    c.ok(Request::Ping).await;
    assert!(c.seen.iter().all(|p| !p.contains("RESTORE_INTERRUPTED")));
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_import_preview_and_the_restore_preview_say_the_same_about_a_line() {
    let a = Harness::start().await;
    let mut ca = a.client().await;
    ca.import_text(&link_one()).await;
    let (_, plain) = export(&mut ca, None).await;
    a.stop().await;

    let written = serde_json::json!({
        "type": "trojan", "tag": "LineOne", "server": "203.0.113.10", "server_port": 443,
        "password": PASSWORD_ONE, "made_up_field": 1,
        "tls": { "enabled": true, "server_name": "line-one.example.com", "alpn": ["h2", "bad value"],
                 "utls": { "enabled": true, "fingerprint": "safari16" } }
    });
    let b = Harness::start().await;
    let mut cb = b.client().await;
    let Response::ImportPreview { preview: imported } = cb
        .ok(Request::PreviewImport {
            source: ImportSource::Text {
                text: SecretText::new(
                    serde_json::json!({ "outbounds": [written.clone()] }).to_string(),
                ),
            },
        })
        .await
    else {
        panic!()
    };
    let mut from_import: Vec<String> = imported.entries[0]
        .warnings
        .iter()
        .filter_map(|w| w.note.clone())
        .collect();
    let file = edited(&plain, |p| p["lines"][0]["outbound"] = written.clone());
    let (_, summary) = ready(preview(&mut cb, &file, None).await.unwrap());
    let mut from_restore: Vec<String> = summary.notices.iter().map(|n| n.message.clone()).collect();
    from_import.sort();
    from_restore.sort();
    assert_eq!(from_import.len(), 3, "{from_import:?}");
    assert_eq!(from_import, from_restore);
    assert!(from_import.contains(&"轻舟用不上“made_up_field”这一项，没有带进来。".to_owned()));
    assert!(from_import.contains(&"ALPN 里有写错或多出来的，只留了能用的。".to_owned()));
    b.stop().await;
}

/// A restore keeps a password exactly as the file has it, and the next backup writes it the same;
/// a user id with quotes around it is read, one that is not a user id makes the whole file
/// refused, naming the line.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_keeps_secrets_as_written_and_refuses_a_malformed_key() {
    let a = Harness::start().await;
    let mut ca = a.client().await;
    ca.import_text(&link_one()).await;
    let (_, plain) = export(&mut ca, None).await;
    a.stop().await;

    let odd = "  \"\"fake-password-quoted-twice\"\"  ";
    let file = edited(&plain, |p| {
        p["lines"][0]["outbound"]["password"] = serde_json::json!(odd);
    });
    let b = Harness::start().await;
    let mut cb = b.client().await;
    let (id, _) = ready(preview(&mut cb, &file, None).await.unwrap());
    assert!(confirm(&mut cb, id).await.unwrap().failed.is_empty());
    for passphrase in [None, Some(PASSPHRASE)] {
        let (_, text) = export(&mut cb, passphrase).await;
        let content = qz_backup::read_backup(&text)
            .unwrap()
            .open(passphrase)
            .unwrap();
        let lines = content.lines.unwrap();
        let qz_backup::LineBody::Outbound(v) = &lines[0].body else {
            panic!()
        };
        assert_eq!(v["password"], odd, "{passphrase:?}");
    }

    let tuic = |uuid: String| {
        edited(&plain, |p| {
            p["lines"][0]["outbound"] = serde_json::json!({
                "type": "tuic", "tag": "LineOne", "server": "203.0.113.10", "server_port": 443,
                "uuid": uuid, "password": PASSWORD_ONE,
                "tls": { "enabled": true, "server_name": "line-one.example.com" }
            });
        })
    };
    // A user id with quotes around it is read in its usual spelling.
    ready(
        preview(&mut cb, &tuic(format!(" \"{UUID}\" ")), None)
            .await
            .unwrap(),
    );
    // One that is not a user id at all refuses the whole file, naming the line.
    let e = preview(&mut cb, &tuic("not-a-fake-uuid".to_owned()), None)
        .await
        .unwrap_err();
    assert_eq!(
        (e.code, e.message.as_str()),
        (
            ErrorCode::InvalidArgument,
            "第 1 条线路的参数不完整或不正确，无法恢复。"
        )
    );
    // The detail is the field's path only (qz-proto README); the import's reason stays in
    // qz-backup's own detail.
    assert_eq!(e.detail.as_deref(), Some("lines[0]"));
    b.stop().await;
}
