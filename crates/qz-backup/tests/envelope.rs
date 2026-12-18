//! The outer layer: plain and encrypted round trips, wrong passphrases, changed or cut files,
//! limits, versions, the fixed encrypted sample.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{SAMPLE_CREATED_AT_MS, SAMPLE_PASSPHRASE, content, plain_text, read_data, sample};
use qz_backup::limits::{KDF_ITERATIONS, MAX_BACKUP_BYTES, MAX_KDF_ITERATIONS};
use qz_backup::{
    BackupContent, BackupError, BackupLine, LineBody, LineSourceInfo, WriteOptions, read_backup,
    write_backup,
};
use serde_json::{Value, json};

const T: i64 = 1_797_408_000_123;
const PASSPHRASE: &str = "fake-passphrase-for-tests";

fn write(content: &BackupContent, passphrase: Option<&str>) -> String {
    write_backup(
        content,
        &WriteOptions {
            created_at_ms: T,
            app_version: Some("0.1.0"),
            passphrase,
        },
    )
    .unwrap()
    .to_string()
}

fn doc(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn open_doc(doc: &Value, passphrase: Option<&str>) -> Result<BackupContent, BackupError> {
    read_backup(&doc.to_string())?.open(passphrase)
}

#[test]
fn plain_round_trip() {
    let original = sample();
    let text = write(&original, None);
    assert!(text.len() < MAX_BACKUP_BYTES);
    let file = read_backup(&text).unwrap();
    assert!(!file.is_encrypted());
    assert_eq!(file.created_at(), "2026-12-16T08:00:00.123Z");
    assert_eq!(file.created_at_ms(), T);
    assert_eq!(file.app_version(), Some("0.1.0"));
    assert_eq!(file.open(None).unwrap(), original);
    // A passphrase given for a plain file is ignored.
    assert_eq!(file.open(Some("anything")).unwrap(), original);
    let d = doc(&text);
    assert_eq!(d["format"], "qingzhou-backup");
    assert_eq!(d["version"], 1);
    assert_eq!(d["encryption"], Value::Null);
    assert!(d["payload"].is_object());
}

#[test]
fn encrypted_round_trip() {
    let original = sample();
    let text = write(&original, Some(PASSPHRASE));
    assert!(
        !text.contains("fake-password"),
        "secrets must not appear in plain text"
    );
    assert!(!text.contains("sub.example.com"));
    let file = read_backup(&text).unwrap();
    assert!(file.is_encrypted());
    let params = file.encryption().unwrap();
    assert_eq!(params.iterations, KDF_ITERATIONS);
    assert_eq!(file.open(None), Err(BackupError::PassphraseRequired));
    assert_eq!(file.open(Some(PASSPHRASE)).unwrap(), original);
    let d = doc(&text);
    assert_eq!(d["encryption"]["kdf"], "pbkdf2-hmac-sha256");
    assert_eq!(d["encryption"]["cipher"], "aes-256-gcm");
    // Two backups of the same content use different salts and nonces.
    let again = doc(&write(&original, Some(PASSPHRASE)));
    assert_ne!(again["encryption"]["salt"], d["encryption"]["salt"]);
    assert_ne!(again["encryption"]["nonce"], d["encryption"]["nonce"]);
    assert_ne!(again["payload"], d["payload"]);
}

#[test]
fn wrong_passphrase() {
    let text = write(&sample(), Some(PASSPHRASE));
    let file = read_backup(&text).unwrap();
    for wrong in [
        "fake-passphrase-for-test",
        "Fake-passphrase-for-tests",
        "x",
        "",
    ] {
        let e = file.open(Some(wrong)).unwrap_err();
        assert_eq!(e, BackupError::WrongPassphraseOrDamaged, "{wrong}");
        assert_eq!(e.message(), "口令不对，或者备份文件已损坏。");
    }
}

#[test]
fn every_changed_ciphertext_byte_is_detected() {
    let text = write(&sample(), Some(PASSPHRASE));
    let d = doc(&text);
    let sealed = STANDARD.decode(d["payload"].as_str().unwrap()).unwrap();
    // First, last (in the tag) and a few in between.
    for at in [0, 1, sealed.len() / 2, sealed.len() - 17, sealed.len() - 1] {
        let mut changed = sealed.clone();
        changed[at] ^= 0x01;
        let mut d2 = d.clone();
        d2["payload"] = Value::String(STANDARD.encode(&changed));
        assert_eq!(
            open_doc(&d2, Some(PASSPHRASE)),
            Err(BackupError::WrongPassphraseOrDamaged),
            "byte {at}"
        );
    }
}

#[test]
fn changed_outer_fields_are_detected() {
    let text = write(&sample(), Some(PASSPHRASE));
    let d = doc(&text);
    let salt = STANDARD
        .decode(d["encryption"]["salt"].as_str().unwrap())
        .unwrap();
    let nonce = STANDARD
        .decode(d["encryption"]["nonce"].as_str().unwrap())
        .unwrap();
    let flip = |mut b: Vec<u8>| {
        b[0] ^= 1;
        Value::String(STANDARD.encode(b))
    };
    // Authenticated: decryption fails.
    let authenticated: Vec<(&str, Value)> = vec![
        ("/created_at", json!("2026-12-16T08:00:00.124Z")),
        ("/app_version", json!("0.1.1")),
        ("/app_version", Value::Null),
        ("/encryption/iterations", json!(KDF_ITERATIONS + 1)),
        ("/encryption/salt", flip(salt)),
        ("/encryption/nonce", flip(nonce)),
    ];
    for (pointer, value) in authenticated {
        let mut d2 = d.clone();
        *d2.pointer_mut(pointer).unwrap() = value;
        assert_eq!(
            open_doc(&d2, Some(PASSPHRASE)),
            Err(BackupError::WrongPassphraseOrDamaged),
            "{pointer}"
        );
    }
    // Removing app_version is the same as null: still authenticated as null, so it fails too.
    let mut d2 = d.clone();
    d2.as_object_mut().unwrap().remove("app_version");
    assert_eq!(
        open_doc(&d2, Some(PASSPHRASE)),
        Err(BackupError::WrongPassphraseOrDamaged)
    );
    // Refused before decrypting.
    let mut d2 = d.clone();
    d2["version"] = json!(2);
    assert_eq!(
        open_doc(&d2, Some(PASSPHRASE)),
        Err(BackupError::UnsupportedVersion(2))
    );
    let mut d2 = d.clone();
    d2["format"] = json!("qingzhou-lines");
    assert_eq!(open_doc(&d2, Some(PASSPHRASE)), Err(BackupError::NotBackup));
    for (pointer, value, path) in [
        ("/encryption/kdf", json!("scrypt"), "encryption.kdf"),
        (
            "/encryption/cipher",
            json!("chacha20-poly1305"),
            "encryption.cipher",
        ),
        (
            "/encryption/iterations",
            json!(1000),
            "encryption.iterations",
        ),
        (
            "/encryption/iterations",
            json!(20_000_000),
            "encryption.iterations",
        ),
        (
            "/encryption/iterations",
            json!(MAX_KDF_ITERATIONS + 1),
            "encryption.iterations",
        ),
    ] {
        let mut d2 = d.clone();
        *d2.pointer_mut(pointer).unwrap() = value;
        match open_doc(&d2, Some(PASSPHRASE)) {
            Err(BackupError::UnsupportedEncryption(e)) => assert_eq!(e.path, path),
            other => panic!("{pointer}: {other:?}"),
        }
    }
    for (pointer, value, path) in [
        ("/encryption/salt", json!("c2hvcnQ="), "encryption.salt"),
        (
            "/encryption/nonce",
            json!("not base64!"),
            "encryption.nonce",
        ),
        ("/payload", json!({}), "payload"),
        ("/encryption", json!("aes"), "encryption"),
        ("/encryption", Value::Null, "payload"),
        ("/created_at", json!("yesterday"), "created_at"),
        ("/app_version", json!("0.1.0 beta"), "app_version"),
    ] {
        let mut d2 = d.clone();
        *d2.pointer_mut(pointer).unwrap() = value;
        match open_doc(&d2, Some(PASSPHRASE)) {
            Err(BackupError::Damaged(e)) => assert_eq!(e.path, path, "{pointer}"),
            other => panic!("{pointer}: {other:?}"),
        }
    }
}

#[test]
fn cut_files_are_damaged() {
    for passphrase in [None, Some(PASSPHRASE)] {
        let text = write(&sample(), passphrase);
        for cut in [text.len() / 2, text.len() - 3, 40] {
            let mut cut = cut;
            while !text.is_char_boundary(cut) {
                cut -= 1;
            }
            let short = text.get(..cut).unwrap();
            assert!(
                matches!(read_backup(short), Err(BackupError::Damaged(_))),
                "{passphrase:?} cut at {cut}"
            );
        }
    }
    // A payload that lost whole base64 groups still parses, and fails authentication.
    let d = doc(&write(&sample(), Some(PASSPHRASE)));
    let payload = d["payload"].as_str().unwrap();
    let mut d2 = d.clone();
    d2["payload"] = json!(payload.get(..payload.len() - 8).unwrap());
    assert_eq!(
        open_doc(&d2, Some(PASSPHRASE)),
        Err(BackupError::WrongPassphraseOrDamaged)
    );
    d2["payload"] = json!("AAAA");
    assert!(matches!(
        open_doc(&d2, Some(PASSPHRASE)),
        Err(BackupError::Damaged(_))
    ));
}

#[test]
fn other_files_are_not_backups() {
    for text in [
        "",
        "hello",
        "[1,2,3]",
        "{}",
        r#"{"format":"qingzhou-lines","version":1,"lines":[]}"#,
        r#"{"outbounds":[]}"#,
        "trojan://fake@203.0.113.10:443#a",
    ] {
        assert_eq!(
            read_backup(text).unwrap_err(),
            BackupError::NotBackup,
            "{text}"
        );
    }
    assert_eq!(
        BackupError::NotBackup.message(),
        "这个文件不是轻舟的备份文件。"
    );
}

#[test]
fn unknown_versions_are_refused_as_a_whole() {
    for v in [0, 2, 99] {
        let mut d = doc(&plain_text(json!({})));
        d["version"] = json!(v);
        assert_eq!(
            read_backup(&d.to_string()).unwrap_err(),
            BackupError::UnsupportedVersion(v)
        );
    }
    let mut d = doc(&plain_text(json!({})));
    d["version"] = json!("1");
    assert!(matches!(
        read_backup(&d.to_string()),
        Err(BackupError::Damaged(e)) if e.path == "version"
    ));
}

#[test]
fn size_limits() {
    let big = " ".repeat(MAX_BACKUP_BYTES + 1);
    assert_eq!(
        read_backup(&big).unwrap_err(),
        BackupError::TooLarge {
            max: MAX_BACKUP_BYTES,
            actual: MAX_BACKUP_BYTES + 1
        }
    );
    // 150 lines that each carry a large inline certificate do not fit.
    let pem_body: String = (0..200).map(|_| format!("{}\n", "A".repeat(64))).collect();
    let pem = format!("-----BEGIN CERTIFICATE-----\n{pem_body}-----END CERTIFICATE-----");
    // sing-box's line array, in groups of lines (each item at most 1 KiB).
    let pem: Vec<String> = pem
        .split('\n')
        .collect::<Vec<_>>()
        .chunks(10)
        .map(|c| c.join("\n"))
        .collect();
    let lines: Vec<BackupLine> = (0..150)
        .map(|i| BackupLine {
            body: LineBody::Outbound(json!({
                "type": "trojan", "tag": format!("t{i}"), "server": format!("203.0.113.{}", i + 1),
                "server_port": 443, "password": "fake-password-0123456789",
                "tls": { "enabled": true, "server_name": "out.example.com", "certificate": pem }
            })),
            name: None,
            verification: None,
            via_relay: None,
            pinned: None,
            subscription: None,
            source: LineSourceInfo::default(),
            name_edited: None,
            insecure_confirmed: None,
        })
        .collect();
    let content = BackupContent {
        lines: Some(lines),
        ..BackupContent::default()
    };
    if let Err(e) = qz_backup::validate_content(&content) {
        panic!("{e:?}");
    }
    let e = write_backup(
        &content,
        &WriteOptions {
            created_at_ms: T,
            app_version: None,
            passphrase: None,
        },
    )
    .unwrap_err();
    assert!(
        matches!(
            e,
            BackupError::TooLarge {
                max: MAX_BACKUP_BYTES,
                ..
            }
        ),
        "{e:?}"
    );
}

#[test]
fn parts_may_be_absent() {
    let empty = content(json!({})).unwrap();
    assert_eq!(empty, BackupContent::default());
    for passphrase in [None, Some(PASSPHRASE)] {
        let text = write(&empty, passphrase);
        assert_eq!(read_backup(&text).unwrap().open(passphrase).unwrap(), empty);
    }
    // Each part on its own.
    let full = common::sample_json();
    for key in ["subscriptions", "settings", "ui"] {
        let mut only = serde_json::Map::new();
        only.insert(key.to_owned(), full[key].clone());
        let c = content(Value::Object(only)).unwrap();
        let back = read_backup(&write(&c, Some(PASSPHRASE)))
            .unwrap()
            .open(Some(PASSPHRASE))
            .unwrap();
        assert_eq!(back, c, "{key}");
    }
    // `selected: null` says "nothing selected"; an absent `selected` says nothing.
    let c = content(json!({ "lines": [], "selected": null })).unwrap();
    assert_eq!(c.selected, Some(None));
    assert_eq!(c.lines.as_ref().map(Vec::len), Some(0));
    let c = content(json!({ "lines": [] })).unwrap();
    assert_eq!(c.selected, None);
    // Null parts count as absent.
    let c = content(json!({ "lines": null, "routing": null, "ui": null })).unwrap();
    assert_eq!(c, BackupContent::default());
}

#[test]
fn unknown_fields_are_ignored() {
    let mut payload = common::sample_json();
    payload["future_part"] = json!({ "x": 1 });
    payload["lines"][0]["future_setting"] = json!(true);
    payload["lines"][0]["source"]["future"] = json!(1);
    payload["subscriptions"][0]["interval"] = json!(3600);
    payload["routing"]["future_list"] = json!(["a.exe"]);
    payload["settings"]["future_flag"] = json!(false);
    let mut d = doc(&plain_text(payload));
    d["future_outer"] = json!("ignored");
    let c = read_backup(&d.to_string()).unwrap().open(None).unwrap();
    assert_eq!(c, sample());
}

#[test]
fn byte_order_mark_is_skipped() {
    let text = format!("\u{feff}{}", write(&sample(), None));
    assert_eq!(read_backup(&text).unwrap().open(None).unwrap(), sample());
}

#[test]
fn bad_passphrases_are_refused_when_writing() {
    for bad in [String::new(), "字".repeat(400)] {
        let e = write_backup(
            &sample(),
            &WriteOptions {
                created_at_ms: T,
                app_version: None,
                passphrase: Some(&bad),
            },
        )
        .unwrap_err();
        assert_eq!(e, BackupError::BadPassphrase);
    }
    let e = write_backup(
        &sample(),
        &WriteOptions {
            created_at_ms: -1,
            app_version: None,
            passphrase: None,
        },
    )
    .unwrap_err();
    assert!(matches!(e, BackupError::Invalid(f) if f.path == "created_at"));
    let e = write_backup(
        &sample(),
        &WriteOptions {
            created_at_ms: T,
            app_version: Some("1.0 (测试)"),
            passphrase: None,
        },
    )
    .unwrap_err();
    assert!(matches!(e, BackupError::Invalid(f) if f.path == "app_version"));
}

/// The encrypted sample was written once by `tests/node/backup.mjs`; it must stay readable.
#[test]
fn the_fixed_encrypted_sample_opens() {
    let text = read_data("sample-encrypted.json");
    let file = read_backup(&text).unwrap();
    assert!(file.is_encrypted());
    assert_eq!(file.created_at_ms(), SAMPLE_CREATED_AT_MS);
    assert_eq!(file.app_version(), Some("0.1.0"));
    assert_eq!(file.encryption().unwrap().iterations, 600_000);
    let opened = file.open(Some(SAMPLE_PASSPHRASE)).unwrap();
    assert_eq!(opened, sample());
    assert_eq!(
        file.open(Some("fake-passphrase")),
        Err(BackupError::WrongPassphraseOrDamaged)
    );
    let summary = qz_backup::ContentSummary::of(&opened);
    let lines = summary.lines.as_ref().unwrap();
    assert_eq!(lines.total, 6);
    assert_eq!(lines.from_subscriptions, 1);
    assert_eq!(lines.pinned, 1);
    assert_eq!(lines.skip_certificate_check, 1);
    assert_eq!(
        lines.by_protocol,
        vec![
            ("Trojan", 2),
            ("Shadowsocks", 1),
            ("ShadowTLS", 1),
            ("WireGuard", 1),
            ("VLESS", 1)
        ]
    );
    assert_eq!(summary.subscriptions, Some(1));
    assert_eq!(summary.selected, Some(true));
    assert_eq!(summary.direct_programs, Some(1));
    assert_eq!(summary.program_lines, Some(1));
    assert_eq!(summary.settings, Some(6));
    assert_eq!(summary.ui, Some(1));
    let sentences = summary.describe();
    assert_eq!(
        sentences,
        vec![
            "6 条线路（其中 1 条来自订阅），1 条不校验服务器证书",
            "1 个订阅",
            "当前所选的线路",
            "分流设置：1 个直连程序，1 个指定线路的程序",
            "6 项设置",
            "界面的偏好",
        ]
    );
}

#[test]
fn debug_output_hides_secrets() {
    let c = sample();
    let text = format!("{c:?}");
    assert!(!text.contains("fake-password"), "{text}");
    assert!(!text.contains("token"), "{text}");
    let file = read_backup(&write(&c, None)).unwrap();
    let text = format!("{file:?}");
    assert!(!text.contains("fake-password"), "{text}");
}
