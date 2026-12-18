//! Backup files of Qingzhou: lines with their secrets, subscriptions, the selected line,
//! per-program routing, the service's preferences and an object the interface fills, in one
//! JSON file, optionally encrypted with a passphrase. The same file carries data over from the
//! previous version (its migration tool writes unencrypted backups).
//!
//! The format is described in this crate's README; everything here is a pure function: no
//! file, pipe, store or network access.
//!
//! * Writing: [`write_backup`] (content and [`WriteOptions`] in, text out).
//! * Reading: [`read_backup`] reads the outer layer ([`BackupFile::is_encrypted`],
//!   [`BackupFile::created_at_ms`], ...); [`BackupFile::open`] decrypts and checks the content;
//!   [`ContentSummary`] says what it holds. What restoring it into the current data changes
//!   (merge, preview) is in the `store` module.
//! * Checking: [`validate_content`] (also run by both of the above).
//! * Lines: [`body_from_node`] writes a node as sing-box objects the ordinary import reads back
//!   into the same node; [`draft_from_line`] reads a backup line into a node draft.
//! * The store (Windows): the `store` module converts between the store's types and the
//!   content, in both directions.
//!
//! # Secrets
//!
//! Line parameters and subscription URLs live in types that wipe them when dropped
//! ([`LineBody`], [`BackupSubscription`]); passphrase-derived keys, plaintext buffers and the
//! written text are zeroizing buffers allocated at their final size. Known limits: serde_json's
//! scratch buffer for strings with escapes is not wiped when reading, the strings the importer
//! builds while reading a line are its own, and the operating system may page memory out.

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

mod content;
mod envelope;
mod error;
pub mod limits;
mod line;
mod preview;
#[cfg(windows)]
pub mod store;
mod validate;

pub use content::{
    BackupContent, BackupLine, BackupRouting, BackupSettings, BackupSubscription, LineBody,
    LineOrigin, LineSourceInfo, ProgramLineRef, SwitchMode, Theme, wipe_json,
};
pub use envelope::{
    BackupFile, CIPHER, EncryptionParams, FORMAT, KDF, VERSION, WriteOptions, format_timestamp,
    parse_timestamp, read_backup, write_backup,
};
pub use error::{BackupError, FieldError};
pub use line::{body_from_node, draft_and_notices_from_line, draft_from_line};
pub use preview::{ContentSummary, LinesSummary};
pub use validate::validate_content;
