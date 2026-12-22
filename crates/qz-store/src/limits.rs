//! Count and size limits. Counts match the protocol limits (`qz-proto/src/limits.rs`).

/// Most lines kept.
pub const MAX_LINES: usize = 500;
/// Most subscriptions kept.
pub const MAX_SUBSCRIPTIONS: usize = 64;
/// Most entries in each program list (direct programs, programs pinned to a line).
pub const MAX_PROGRAMS: usize = 256;
/// Longest program file name, in characters.
pub const MAX_PROGRAM_CHARS: usize = 128;
/// Most addresses in a fixed exit list.
pub const MAX_VERIFY_EXITS: usize = 16;
/// Longest IPv4 address or network (`255.255.255.255/32`), in characters.
pub const MAX_ADDRESS_CHARS: usize = 18;
/// Longest domain name, in characters.
pub const MAX_DOMAIN_CHARS: usize = 253;
/// Longest subscription URL, in characters.
pub const MAX_URL_CHARS: usize = 2048;
/// Longest stored subscription error message, in characters (longer ones are cut).
pub const MAX_ERROR_CHARS: usize = 256;
/// Longest name accepted before cleaning, in bytes.
pub const MAX_RAW_NAME_BYTES: usize = 4 * 1024;
/// Longest text kept in the exit-check memory (an address), in characters.
pub const MAX_MEMORY_TEXT_CHARS: usize = 64;
/// Latest timestamp accepted (3000-01-01T00:00:00Z), as in the protocol.
pub const MAX_TIMESTAMP_MS: i64 = 32_503_680_000_000;
/// Most preserved unknown preference fields.
pub const MAX_UNKNOWN_PREFERENCES: usize = 64;

/// Largest `lines.json`. 500 lines with the largest allowed inline certificates stay below it.
pub const MAX_LINES_FILE_BYTES: usize = 16 * 1024 * 1024;
/// Largest `prefs.json`.
pub const MAX_PREFS_FILE_BYTES: usize = 256 * 1024;
/// Largest `memory.json`.
pub const MAX_MEMORY_FILE_BYTES: usize = 1024 * 1024;
/// Largest plaintext of `secrets.bin`: the limit of `qz_winsys::sealed`.
pub const MAX_SECRETS_BYTES: usize = qz_winsys::sealed::MAX_PLAINTEXT_LEN;

/// Bytes the secrets of one line (passwords, keys, user ids) may take in `secrets.bin` without
/// drawing on [`MAX_EXTRA_SECRET_BYTES`], counted as JSON-escaped text. Real lines need 20 to
/// 200; a single field is at most 1024 bytes (`qz_node::limits::MAX_FIELD_BYTES`).
pub const MAX_LINE_SECRET_BYTES: usize = 2048;

/// The same for a line with key files (OpenVPN: a client private key and a control-channel key,
/// 4 KiB each at most, usually about 2 KiB together). Larger ones are refused when saving.
pub const MAX_LINE_SECRET_BYTES_WITH_KEYS: usize =
    MAX_LINE_SECRET_BYTES + 2 * qz_node::limits::MAX_OPENVPN_KEY_BYTES;

/// What all lines together may take beyond [`MAX_LINE_SECRET_BYTES`] each: about 1800 OpenVPN
/// lines with RSA-2048 keys, 200 with RSA-4096 keys.
pub const MAX_EXTRA_SECRET_BYTES: usize = 384 * 1024;

/// Longest subscription URL in `secrets.bin`: every character at most four bytes in UTF-8, and
/// a quote (the only character escaped that a URL may hold) takes two.
pub const MAX_URL_ESCAPED_BYTES: usize = 4 * MAX_URL_CHARS;

/// Most bytes `secrets.bin`'s plaintext can take, from its JSON layout
/// (`{"format":F,"lines":[L,..],"subscriptions":[U,..]}`):
///
/// * envelope: 51 bytes with a ten-digit format number;
/// * per line `{"id":"I","rev":R,"bag":{S,..}},`: 26 bytes of punctuation and names, an id of
///   at most 32, a revision of at most 20 digits, per slot (at most eight) 6 bytes of
///   punctuation plus a name of at most 18, and [`MAX_LINE_SECRET_BYTES`] of values;
/// * [`MAX_EXTRA_SECRET_BYTES`] for the key files of all lines;
/// * per subscription `{"id":"I","rev":R,"url":"V"},`: 26 + 32 + 20 bytes and
///   [`MAX_URL_ESCAPED_BYTES`].
///
/// With 500 lines and 64 subscriptions that is about 2 MiB; a test checks the formula against
/// an encoded worst case and that it stays within [`MAX_SECRETS_BYTES`].
pub const SECRETS_WORST_CASE_BYTES: usize = 51
    + MAX_LINES * (26 + 32 + 20 + 8 * (6 + 18) + MAX_LINE_SECRET_BYTES)
    + MAX_EXTRA_SECRET_BYTES
    + MAX_SUBSCRIPTIONS * (26 + 32 + 20 + MAX_URL_ESCAPED_BYTES);
// Every content the limits allow fits into one sealed file.
const _: () = assert!(SECRETS_WORST_CASE_BYTES <= MAX_SECRETS_BYTES);
/// Largest `servers.json`.
pub const MAX_SERVERS_FILE_BYTES: usize = 256 * 1024;
/// Most server names whose last address is kept.
pub const MAX_SERVER_RECORDS: usize = 512;
