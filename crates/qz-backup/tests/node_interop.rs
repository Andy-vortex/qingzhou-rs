//! A tool written for Node (such as the migration tool) can read and write the same files: the
//! script `tests/node/backup.mjs` uses only Node's built-in modules. Skipped, with a note in the
//! output, when `node` is not installed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{SAMPLE_PASSPHRASE, TempDir, data_path, sample, sample_json};
use qz_backup::{WriteOptions, read_backup, write_backup};
use serde_json::Value;

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("node")
        .join("backup.mjs")
}

fn node_available() -> bool {
    match Command::new("node").arg("--version").output() {
        Ok(out) if out.status.success() => true,
        _ => {
            println!("跳过：本机没有 node，未做与 Node 脚本的互通核对。");
            false
        }
    }
}

/// Runs the script; returns standard output.
fn run(mode: &str, file: &Path, passphrase: Option<&str>) -> Result<String, String> {
    let mut cmd = Command::new("node");
    cmd.arg(script()).arg(mode).arg(file);
    cmd.env_remove("QZ_BACKUP_PASSPHRASE")
        .env_remove("QZ_BACKUP_CREATED_AT")
        .env_remove("QZ_BACKUP_APP_VERSION");
    if let Some(p) = passphrase {
        cmd.env("QZ_BACKUP_PASSPHRASE", p);
    }
    let out = cmd.output().unwrap();
    if out.status.success() {
        Ok(String::from_utf8(out.stdout).unwrap())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

#[test]
fn node_writes_plain_backups_that_qingzhou_reads() {
    if !node_available() {
        return;
    }
    let text = run("plain", &data_path("sample-content.json"), None).unwrap();
    let file = read_backup(&text).unwrap();
    assert!(!file.is_encrypted());
    assert_eq!(file.open(None).unwrap(), sample());
}

#[test]
fn node_opens_the_fixed_encrypted_sample() {
    if !node_available() {
        return;
    }
    let path = data_path("sample-encrypted.json");
    let text = run("open", &path, Some(SAMPLE_PASSPHRASE)).unwrap();
    let opened: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(opened, sample_json());
    assert!(run("open", &path, Some("fake-passphrase")).is_err());
}

#[test]
fn node_and_qingzhou_open_each_others_encrypted_backups() {
    if !node_available() {
        return;
    }
    let dir = TempDir::new("qz-backup-node");
    // Qingzhou writes, Node opens.
    let content = sample();
    let text = write_backup(
        &content,
        &WriteOptions {
            created_at_ms: 1_797_408_000_000,
            app_version: Some("0.1.0"),
            passphrase: Some("另一个-fake-passphrase"),
        },
    )
    .unwrap();
    let written = dir.path().join("from-rust.json");
    std::fs::write(&written, text.as_bytes()).unwrap();
    let opened = run("open", &written, Some("另一个-fake-passphrase")).unwrap();
    let opened: Value = serde_json::from_str(&opened).unwrap();
    assert_eq!(common::content(opened).unwrap(), content);
    assert!(run("open", &written, Some("wrong")).is_err());
    // Node seals, Qingzhou opens.
    let sealed = run(
        "seal",
        &data_path("sample-content.json"),
        Some("node-fake-passphrase"),
    )
    .unwrap();
    let file = read_backup(&sealed).unwrap();
    assert!(file.is_encrypted());
    assert_eq!(file.open(Some("node-fake-passphrase")).unwrap(), content);
}
