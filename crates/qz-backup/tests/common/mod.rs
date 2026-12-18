//! Shared test helpers. Only documentation addresses, example.com names and obviously fake
//! keys appear in the test data.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use qz_backup::{BackupContent, read_backup};
use serde_json::{Value, json};

/// Passphrase of `tests/data/sample-encrypted.json`.
pub const SAMPLE_PASSPHRASE: &str = "fake-passphrase-示例口令";
/// `created_at` of the encrypted sample, in Unix milliseconds (2026-12-16T08:00:00Z).
pub const SAMPLE_CREATED_AT_MS: i64 = 1_797_408_000_000;

pub fn data_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join(name)
}

pub fn read_data(name: &str) -> String {
    std::fs::read_to_string(data_path(name)).unwrap()
}

/// The content object of `tests/data/sample-content.json`, as JSON.
pub fn sample_json() -> Value {
    serde_json::from_str(&read_data("sample-content.json")).unwrap()
}

/// An unencrypted backup text around a content object.
pub fn plain_text(payload: Value) -> String {
    json!({
        "format": "qingzhou-backup",
        "version": 1,
        "created_at": "2026-12-16T08:00:00.000Z",
        "app_version": null,
        "encryption": null,
        "payload": payload,
    })
    .to_string()
}

/// Reads a content object through the public reader (shape and rules checked).
pub fn content(payload: Value) -> Result<BackupContent, qz_backup::BackupError> {
    read_backup(&plain_text(payload))?.open(None)
}

/// The sample content.
pub fn sample() -> BackupContent {
    content(sample_json()).unwrap()
}

/// Asserts that a content object is refused with an error at `path`, and returns the error.
pub fn refused_at(payload: Value, path: &str) -> qz_backup::FieldError {
    match content(payload) {
        Err(qz_backup::BackupError::Invalid(e)) => {
            assert_eq!(e.path, path, "message: {}", e.message);
            assert!(!e.message.contains("节点"), "{}", e.message);
            assert!(e.message.ends_with('。'), "{}", e.message);
            e
        }
        other => panic!("expected a refusal at {path}, got {other:?}"),
    }
}

/// A temporary directory removed when dropped.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "{prefix}-{}-{nanos}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
