//! Limits of a backup file and of its parts. Counts equal the store's and the protocol's limits;
//! the tests and the constant checks below keep them equal.

/// Largest backup file, in bytes (1.5 MiB): the protocol's largest import text
/// (`qz_proto::limits::MAX_IMPORT_TEXT_BYTES`), so a backup always fits into one request through
/// the pipe. A full library of 500 ordinary lines takes a few hundred KiB, encrypted or not.
pub const MAX_BACKUP_BYTES: usize = qz_proto::limits::MAX_IMPORT_TEXT_BYTES;

/// Most lines (the store's and the protocol's limit).
pub const MAX_LINES: usize = qz_proto::limits::MAX_LINES;
/// Most subscriptions (the store's and the protocol's limit).
pub const MAX_SUBSCRIPTIONS: usize = qz_proto::limits::MAX_SUBSCRIPTIONS;
/// Most programs in each routing list (the store's and the protocol's limit).
pub const MAX_PROGRAMS: usize = qz_proto::limits::MAX_PROGRAMS;
/// Longest program file name, in characters (the store's and the protocol's limit).
pub const MAX_PROGRAM_CHARS: usize = qz_proto::limits::MAX_PROGRAM_CHARS;
/// Most addresses of a fixed exit check (the store's and the protocol's limit).
pub const MAX_VERIFY_EXITS: usize = qz_proto::limits::MAX_VERIFY_EXITS;
/// Longest subscription URL, in characters (the store's and the protocol's limit).
pub const MAX_URL_CHARS: usize = qz_proto::limits::MAX_URL_CHARS;
/// Longest name before cleaning, in bytes (the importer's limit,
/// `qz_node::limits::MAX_RAW_NAME_BYTES`); the cleaned name has at most 64 characters.
pub const MAX_RAW_NAME_BYTES: usize = qz_node::limits::MAX_RAW_NAME_BYTES;
/// Longest share link (or WireGuard configuration text) of one line, in bytes (the importer's
/// limit for one link, `qz_node::limits::MAX_LINK_BYTES`).
pub const MAX_LINK_BYTES: usize = qz_node::limits::MAX_LINK_BYTES;
/// Largest line parameters (`outbound` / `config`) of one line, written as compact JSON, in
/// bytes: room for the largest inline certificate the importer accepts
/// (`qz_node::limits::MAX_PEM_BYTES`, 16 KiB; for OpenVPN all certificates together) plus every
/// other field, OpenVPN's two key files (4 KiB each) included.
pub const MAX_LINE_PARAMS_BYTES: usize = 2 * qz_node::limits::MAX_PEM_BYTES;
/// Largest `ui` part, written as compact JSON, in bytes.
pub const MAX_UI_BYTES: usize = 64 * 1024;
/// Deepest nesting inside the `ui` part (the object itself is depth 1).
pub const MAX_UI_DEPTH: usize = 16;
/// Longest `app_version`, in characters (the protocol's version limit).
pub const MAX_APP_VERSION_CHARS: usize = qz_proto::limits::MAX_VERSION_CHARS;
/// Latest `created_at` accepted: 3000-01-01T00:00:00Z in Unix milliseconds (the protocol's limit).
pub const MAX_TIMESTAMP_MS: i64 = qz_proto::limits::MAX_TIMESTAMP_MS;

/// Longest passphrase, in UTF-8 bytes.
pub const MAX_PASSPHRASE_BYTES: usize = 1024;
/// PBKDF2-HMAC-SHA256 iterations written: OWASP's current recommendation for this function
/// (Password Storage Cheat Sheet).
pub const KDF_ITERATIONS: u32 = 600_000;
/// Fewest iterations accepted when reading. A file with fewer was not written by Qingzhou.
pub const MIN_KDF_ITERATIONS: u32 = KDF_ITERATIONS;
/// Most iterations accepted when reading: bounds the time a crafted file can cost. 2 million is
/// about 3.3 times the iterations written, a few seconds on a slow computer, well within the
/// interface's wait for a restore preview.
pub const MAX_KDF_ITERATIONS: u32 = 2_000_000;
/// Salt length, in bytes (128 bits, NIST SP 800-132).
pub const SALT_LEN: usize = 16;
/// AES-GCM nonce length, in bytes (96 bits, NIST SP 800-38D).
pub const NONCE_LEN: usize = 12;
/// AES-256 key length, in bytes.
pub const KEY_LEN: usize = 32;
/// AES-GCM tag length, in bytes (appended to the ciphertext).
pub const TAG_LEN: usize = 16;

#[cfg(windows)]
const _: () = {
    assert!(MAX_LINES == qz_store::limits::MAX_LINES);
    assert!(MAX_SUBSCRIPTIONS == qz_store::limits::MAX_SUBSCRIPTIONS);
    assert!(MAX_PROGRAMS == qz_store::limits::MAX_PROGRAMS);
    assert!(MAX_PROGRAM_CHARS == qz_store::limits::MAX_PROGRAM_CHARS);
    assert!(MAX_VERIFY_EXITS == qz_store::limits::MAX_VERIFY_EXITS);
    assert!(MAX_URL_CHARS == qz_store::limits::MAX_URL_CHARS);
    assert!(MAX_RAW_NAME_BYTES == qz_store::limits::MAX_RAW_NAME_BYTES);
    assert!(MAX_TIMESTAMP_MS == qz_store::limits::MAX_TIMESTAMP_MS);
};
