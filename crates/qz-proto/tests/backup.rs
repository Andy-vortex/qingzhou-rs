//! Backup and restore messages: their JSON shape and their checks.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use qz_proto::*;
use serde_json::{Value, json};

fn request_json(request: Request) -> Value {
    let message = ClientMessage::Request {
        id: RequestId(7),
        request,
    };
    let frame = message.to_frame().unwrap();
    serde_json::from_slice(&frame[4..]).unwrap()
}

fn response_json(response: Response) -> Value {
    let message = ServerMessage::Response {
        id: RequestId(7),
        response,
    };
    let frame = message.to_frame().unwrap();
    let value: Value = serde_json::from_slice(&frame[4..]).unwrap();
    assert_eq!(
        ServerMessage::from_json(std::str::from_utf8(&frame[4..]).unwrap()).unwrap(),
        message
    );
    value
}

#[test]
fn backup_requests_have_the_documented_shape() {
    let v = request_json(Request::ExportBackup {
        passphrase: None,
        ui: None,
    });
    assert_eq!(
        v["request"],
        json!({ "type": "export_backup", "passphrase": null, "ui": null })
    );
    let v = request_json(Request::PreviewRestore {
        text: SecretText::new("{}"),
        passphrase: Some(SecretText::new("fake-pass")),
    });
    assert_eq!(
        v["request"],
        json!({ "type": "preview_restore", "text": "{}", "passphrase": "fake-pass" })
    );
    let v = request_json(Request::ConfirmRestore {
        restore_id: preview_id(),
    });
    assert_eq!(v["request"]["type"], "confirm_restore");
    assert_eq!(v["request"]["restore_id"], json!(preview_id()));
    // Optional fields may be left out.
    let parsed =
        ClientMessage::from_json(r#"{"kind":"request","id":3,"request":{"type":"export_backup"}}"#)
            .unwrap();
    assert_eq!(
        parsed,
        ClientMessage::Request {
            id: RequestId(3),
            request: Request::ExportBackup {
                passphrase: None,
                ui: None
            }
        }
    );
}

#[test]
fn backup_responses_have_the_documented_shape() {
    let v = response_json(Response::BackupExported {
        backup: backup_export(),
    });
    let b = &v["response"]["backup"];
    assert_eq!(v["response"]["type"], "backup_exported");
    assert_eq!(b["file"]["file_name"], "轻舟备份-20261216-102105.qzbackup");
    assert_eq!(b["encrypted"], true);
    assert_eq!(b["summary"]["lines"], 12);
    assert_eq!(
        b["summary"]["notes"][0],
        json!({ "item": "line", "name": "东京 01", "reason": "missing_secrets",
                "message": "这条线路的密码在这台电脑上读不出来，没有放进备份。" })
    );

    let v = response_json(Response::RestorePreview {
        preview: RestorePreview::NeedsPassphrase {
            created_at: later(-1000),
            app_version: None,
        },
    });
    assert_eq!(
        v["response"]["preview"],
        json!({ "state": "needs_passphrase", "created_at": later(-1000).0, "app_version": null })
    );
    let v = response_json(Response::RestorePreview {
        preview: restore_preview(),
    });
    let p = &v["response"]["preview"];
    assert_eq!(p["state"], "ready");
    assert_eq!(p["summary"]["settings"], json!(["theme", "switch_mode"]));
    assert_eq!(p["summary"]["skipped"][0]["reason"], "program_refused");
    assert_eq!(p["summary"]["direct_programs"], 2);

    let v = response_json(Response::RestoreResult {
        result: restore_result(),
    });
    assert_eq!(v["response"]["type"], "restore_result");
    assert_eq!(v["response"]["result"]["ui"], r#"{"closedSuggestions":[]}"#);
}

fn refused(request: Request) -> ValidationError {
    request.validate().unwrap_err()
}

#[test]
fn backup_requests_are_checked() {
    // Passphrase: at most 1024 bytes; empty means "not encrypted".
    assert!(
        Request::ExportBackup {
            passphrase: Some(SecretText::new("")),
            ui: None
        }
        .validate()
        .is_ok()
    );
    assert!(
        Request::ExportBackup {
            passphrase: Some(SecretText::new("p".repeat(1024))),
            ui: None
        }
        .validate()
        .is_ok()
    );
    let e = refused(Request::ExportBackup {
        passphrase: Some(SecretText::new("p".repeat(1025))),
        ui: None,
    });
    assert_eq!(e.path, "passphrase");
    // The interface part: one JSON object, at most 64 KiB and 16 levels.
    for bad in [
        "[1,2]".to_owned(),
        "not json".to_owned(),
        format!(
            "{}{}",
            "{\"a\":".repeat(17),
            "1".to_owned() + &"}".repeat(17)
        ),
        format!("{{\"a\":\"{}\"}}", "x".repeat(64 * 1024)),
    ] {
        let e = refused(Request::ExportBackup {
            passphrase: None,
            ui: Some(bad),
        });
        assert_eq!(e.path, "ui");
    }
    let deep_ok = format!(
        "{}{}",
        "{\"a\":".repeat(16),
        "1".to_owned() + &"}".repeat(16)
    );
    assert!(
        Request::ExportBackup {
            passphrase: None,
            ui: Some(deep_ok)
        }
        .validate()
        .is_ok()
    );
    // The file: like import text.
    let e = refused(Request::PreviewRestore {
        text: SecretText::new("x".repeat(MAX_IMPORT_TEXT_BYTES_FOR_TESTS + 1)),
        passphrase: None,
    });
    assert_eq!(e.path, "text");
    let e = refused(Request::PreviewRestore {
        text: SecretText::new("   "),
        passphrase: None,
    });
    assert_eq!(e.path, "text");
}

const MAX_IMPORT_TEXT_BYTES_FOR_TESTS: usize = qz_proto::limits::MAX_IMPORT_TEXT_BYTES;

#[test]
fn backup_answers_are_checked() {
    let mut b = backup_export();
    b.file.file_name = "backup.zip".into();
    assert_eq!(
        Response::BackupExported { backup: b }
            .validate()
            .unwrap_err()
            .path,
        "backup.file.file_name"
    );
    let mut b = backup_export();
    b.file.size_bytes = 2 * 1024 * 1024;
    assert!(Response::BackupExported { backup: b }.validate().is_err());
    let mut s = restore_summary();
    s.settings.push(BackupSetting::Theme);
    assert!(
        Response::RestorePreview {
            preview: RestorePreview::Ready {
                restore_id: preview_id(),
                expires_at: later(1),
                encrypted: true,
                created_at: later(0),
                app_version: None,
                summary: s,
            }
        }
        .validate()
        .is_err()
    );
    let mut r = restore_result();
    r.ui = Some("[]".into());
    assert!(Response::RestoreResult { result: r }.validate().is_err());
}

#[test]
fn backup_file_errors_speak_of_backups() {
    let too_big = Request::PreviewRestore {
        text: SecretText::new("x".repeat(MAX_IMPORT_TEXT_BYTES_FOR_TESTS + 1)),
        passphrase: None,
    }
    .validate()
    .unwrap_err()
    .to_error_info();
    assert_eq!(too_big.code, ErrorCode::ImportTooLarge);
    assert_eq!(too_big.message, "备份文件太大，不是轻舟做的备份。");
    let empty = Request::PreviewRestore {
        text: SecretText::new(" \n"),
        passphrase: None,
    }
    .validate()
    .unwrap_err()
    .to_error_info();
    assert_eq!(empty.code, ErrorCode::InvalidArgument);
    assert_eq!(empty.message, "备份文件是空的。");
}

#[test]
fn restore_notices_are_separate_from_skipped_and_may_be_absent() {
    let mut s = restore_summary();
    s.notices = vec![BackupNote {
        item: BackupItemKind::Line,
        name: "东京 01".into(),
        reason: BackupNoteReason::ValueReplaced,
        message: "这条线路写的浏览器指纹“safari16”轻舟不认识，改用了 chrome。".into(),
    }];
    let v = serde_json::to_value(&s).unwrap();
    assert_eq!(v["notices"][0]["reason"], "value_replaced");
    assert_eq!(v["skipped"][0]["reason"], "program_refused");
    // An answer from a service without notices still reads.
    let mut old = v.clone();
    old.as_object_mut().unwrap().remove("notices");
    let back: RestoreSummary = serde_json::from_value(old).unwrap();
    assert!(back.notices.is_empty());
    // Bounded like the other lists.
    s.notices = vec![s.notices[0].clone(); qz_proto::limits::MAX_BACKUP_NOTES + 1];
    assert_eq!(s.validate().unwrap_err().path, "notices");
}
