//! Size limits enforced by the frame codec and by [`Validate`](crate::Validate).
//!
//! The limits are chosen so that every message which passes validation also fits into one
//! frame of [`MAX_FRAME_LEN`] bytes. The test `tests/limits.rs` builds the largest message of
//! each kind (every list full, every string at its limit and made of four-byte characters)
//! and checks that it still encodes.
//!
//! Text limits count Unicode scalar values (`char`s), not bytes; a `char` is at most four
//! bytes in UTF-8 and JSON escaping of the characters that validation allows (`"`, `\`,
//! line feed, carriage return, tab) never takes more than two bytes, so a text field of
//! `n` characters never takes more than `4 * n` bytes plus its quotes on the wire.

/// Length of the frame header: a little-endian `u32` holding the payload length.
pub const HEADER_LEN: usize = 4;

/// Largest frame payload accepted by the codec, in bytes (4 MiB).
///
/// The largest legitimate client message is an import preview request carrying
/// [`MAX_IMPORT_TEXT_BYTES`] of pasted text or file content; JSON escaping can at most double
/// that (validation rejects control characters other than line feed, carriage return and tab,
/// which are the only ones that would expand to six bytes), so it stays below 3 MiB. The
/// largest server messages (a full line list, a full import preview) stay below 3 MiB as well.
/// Subscription downloads never travel through the pipe: the service fetches them itself.
pub const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;

/// Largest import text (pasted text or the content of an imported file), in UTF-8 bytes.
///
/// A list of 500 share links or a base64 subscription body is well under 400 KiB; a Clash
/// YAML file with a long rule section can be bigger, and the interface asks the user to
/// trim such a file or use the subscription URL instead.
pub const MAX_IMPORT_TEXT_BYTES: usize = 1536 * 1024;

/// Largest number of lines the service keeps.
pub const MAX_LINES: usize = 500;
/// Largest number of entries in one import preview (accepted and rejected together). Longer
/// sources are cut and the preview is marked as truncated.
pub const MAX_PREVIEW_ENTRIES: usize = 1000;
/// Largest number of subscriptions.
pub const MAX_SUBSCRIPTIONS: usize = 64;
/// Largest number of entries in each routing list (direct programs, programs pinned to a line).
pub const MAX_PROGRAMS: usize = 256;
/// Largest number of running programs reported at once.
pub const MAX_RUNNING_PROGRAMS: usize = 512;
/// Largest page of activity entries.
pub const MAX_ACTIVITY_PAGE: usize = 200;
/// Largest number of activity kinds in one filter.
pub const MAX_ACTIVITY_KINDS: usize = 32;
/// Largest number of core log lines returned or pushed at once.
pub const MAX_CORE_LOG_LINES: usize = 500;
/// Largest number of findings in one verification.
pub const MAX_FINDINGS: usize = 24;
/// Largest number of system notices in a status snapshot.
pub const MAX_NOTICES: usize = 8;
/// Largest number of warnings attached to one import entry.
pub const MAX_IMPORT_WARNINGS: usize = 4;

/// Identifiers (line ids, subscription ids, preview and export ids), in characters.
pub const MAX_ID_CHARS: usize = 32;
/// Display names of lines and subscriptions, in characters.
pub const MAX_NAME_CHARS: usize = 64;
/// Very short labels such as a transport name (`reality`, `ws`), in characters.
pub const MAX_LABEL_CHARS: usize = 32;
/// Notes attached to import entries, in characters.
pub const MAX_NOTE_CHARS: usize = 64;
/// Short single-line texts such as a server display text or an address, in characters.
pub const MAX_SHORT_CHARS: usize = 128;
/// Titles and user-facing messages, in characters.
pub const MAX_TEXT_CHARS: usize = 256;
/// Technical detail attached to an error, in characters.
pub const MAX_DETAIL_CHARS: usize = 1024;
/// One core log line, in characters.
pub const MAX_LOG_LINE_CHARS: usize = 512;
/// Version strings, in characters.
pub const MAX_VERSION_CHARS: usize = 64;
/// Machine-readable codes such as `EXIT_LEAK`, in characters.
pub const MAX_CODE_CHARS: usize = 48;
/// Program file names such as `example.exe`, in characters.
pub const MAX_PROGRAM_CHARS: usize = 128;
/// Subscription URLs, in characters.
pub const MAX_URL_CHARS: usize = 2048;
/// File names of imported files, in characters.
pub const MAX_FILE_NAME_CHARS: usize = 255;
/// The interface log a diagnostics export may carry, in bytes: the service keeps the last this many.
pub const MAX_UI_LOG_BYTES: usize = 256 * 1024;
/// The program path of another process shown to the user (the other core), in characters: longer paths
/// are shortened by the service, keeping the end.
pub const MAX_PROCESS_PATH_CHARS: usize = 260;

/// Largest number of expected exits (addresses or networks) for one line, and of expected
/// addresses reported by one verification.
pub const MAX_VERIFY_EXITS: usize = 16;
/// One IP address or network in text form, in characters. The longest IPv6 text form is 39
/// characters, plus `/128`.
pub const MAX_ADDRESS_CHARS: usize = 43;
/// A domain name, in characters (DNS limit).
pub const MAX_DOMAIN_CHARS: usize = 253;

/// Largest diagnostics package, in bytes (256 MiB).
pub const MAX_DIAGNOSTICS_BYTES: u64 = 256 * 1024 * 1024;
/// Largest diagnostics chunk, in raw bytes (1 MiB).
///
/// Base64 turns `n` bytes into `4 * ceil(n / 3)` characters, none of which JSON escapes:
/// 1 048 576 bytes become 1 398 104 characters. The rest of the response (envelope, id,
/// offset, `eof`) is under 200 bytes, so the frame stays below 1.4 MiB, a third of
/// [`MAX_FRAME_LEN`]. `tests/limits.rs` checks it.
pub const MAX_DIAGNOSTICS_CHUNK_BYTES: usize = 1024 * 1024;
/// Base64 length of a full diagnostics chunk.
pub const MAX_DIAGNOSTICS_CHUNK_BASE64: usize = MAX_DIAGNOSTICS_CHUNK_BYTES.div_ceil(3) * 4;
/// Diagnostics package file names, in characters.
pub const MAX_EXPORT_FILE_NAME_CHARS: usize = 128;

/// Largest timestamp accepted: 3000-01-01T00:00:00Z in Unix milliseconds.
pub const MAX_TIMESTAMP_MS: i64 = 32_503_680_000_000;

/// Longest backup passphrase, in UTF-8 bytes (used as given, without normalisation).
pub const MAX_BACKUP_PASSPHRASE_BYTES: usize = 1024;
/// Longest interface part of a backup: the text of one JSON object, in UTF-8 bytes.
pub const MAX_BACKUP_UI_BYTES: usize = 64 * 1024;
/// Deepest nesting of the interface part of a backup.
pub const MAX_BACKUP_UI_DEPTH: usize = 16;
/// Most notes (left-out or skipped items) in one backup or restore summary: every line,
/// subscription and routing entry could have one.
pub const MAX_BACKUP_NOTES: usize = MAX_LINES + MAX_SUBSCRIPTIONS + 2 * MAX_PROGRAMS + 1;
