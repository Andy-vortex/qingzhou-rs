//! The outer document: reading it, checking it, sealing and opening the payload.

use std::io;
use std::num::NonZeroU32;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::pbkdf2;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::content::{BackupContent, parse_content, wipe_value};
use crate::error::{BackupError, FieldError};
use crate::limits::{
    KDF_ITERATIONS, KEY_LEN, MAX_APP_VERSION_CHARS, MAX_BACKUP_BYTES, MAX_KDF_ITERATIONS,
    MAX_PASSPHRASE_BYTES, MAX_TIMESTAMP_MS, MIN_KDF_ITERATIONS, NONCE_LEN, SALT_LEN, TAG_LEN,
};
use crate::validate::validate_content;

/// `format` of every backup file.
pub const FORMAT: &str = "qingzhou-backup";
/// The only `version` this build reads and writes.
pub const VERSION: u64 = 1;
/// `encryption.kdf`.
pub const KDF: &str = "pbkdf2-hmac-sha256";
/// `encryption.cipher`.
pub const CIPHER: &str = "aes-256-gcm";

/// Counts the bytes serde_json writes, so buffers can be allocated at their final size (no
/// reallocation leaves copies of secrets behind).
#[derive(Debug, Default)]
pub(crate) struct Counter(pub usize);

impl io::Write for Counter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serializes into a buffer of exactly the right size.
fn to_json_bytes(value: &Value, pretty: bool) -> Result<Zeroizing<Vec<u8>>, BackupError> {
    let mut counter = Counter::default();
    let counted = if pretty {
        serde_json::to_writer_pretty(&mut counter, value)
    } else {
        serde_json::to_writer(&mut counter, value)
    };
    counted.map_err(|_| BackupError::Crypto)?;
    let mut out = Zeroizing::new(Vec::with_capacity(counter.0.saturating_add(TAG_LEN)));
    let written = if pretty {
        serde_json::to_writer_pretty(&mut *out, value)
    } else {
        serde_json::to_writer(&mut *out, value)
    };
    written.map_err(|_| BackupError::Crypto)?;
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------------------------

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ` (what JavaScript's `toISOString` writes), for 0 to
/// [`MAX_TIMESTAMP_MS`].
pub fn format_timestamp(ms: i64) -> Option<String> {
    if !(0..=MAX_TIMESTAMP_MS).contains(&ms) {
        return None;
    }
    let secs = ms / 1000;
    let (y, mo, d) = civil_from_days(secs / 86_400);
    let sod = secs % 86_400;
    Some(format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60,
        ms % 1000
    ))
}

/// Reads `YYYY-MM-DDTHH:MM:SSZ`, optionally with 1 to 9 fraction digits before the `Z` (UTC
/// only), into Unix milliseconds within 0 to [`MAX_TIMESTAMP_MS`].
pub fn parse_timestamp(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() < 20 || !text.is_ascii() || b.last() != Some(&b'Z') {
        return None;
    }
    let num = |from: usize, to: usize| -> Option<i64> {
        let part = text.get(from..to)?;
        if part.bytes().all(|c| c.is_ascii_digit()) {
            part.parse().ok()
        } else {
            None
        }
    };
    let sep = |i: usize, c: u8| b.get(i) == Some(&c);
    if !(sep(4, b'-') && sep(7, b'-') && sep(10, b'T') && sep(13, b':') && sep(16, b':')) {
        return None;
    }
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, s) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let millis = match b.len() {
        20 => 0,
        len if sep(19, b'.') && (22..=30).contains(&len) => {
            let frac = text.get(20..len - 1)?;
            if !frac.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            let mut digits = frac.to_owned();
            digits.truncate(3);
            while digits.len() < 3 {
                digits.push('0');
            }
            digits.parse::<i64>().ok()?
        }
        _ => return None,
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let month_days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let max_day = *month_days.get(usize::try_from(mo - 1).ok()?)?;
    if !(1..=max_day).contains(&d) || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    let ms = (days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s) * 1000 + millis;
    (0..=MAX_TIMESTAMP_MS).contains(&ms).then_some(ms)
}

/// 1 to 64 characters of `0-9 A-Z a-z . + - _` (keeps the authenticated data free of anything
/// JSON escapes).
fn app_version_ok(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= MAX_APP_VERSION_CHARS
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-' | b'_'))
}

// ---------------------------------------------------------------------------------------------
// Encryption
// ---------------------------------------------------------------------------------------------

/// The `encryption` object of an encrypted backup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptionParams {
    /// PBKDF2 iterations.
    pub iterations: u32,
    /// Salt.
    pub salt: [u8; SALT_LEN],
    /// AES-GCM nonce.
    pub nonce: [u8; NONCE_LEN],
}

/// The authenticated data: the outer fields, as the compact JSON array
/// `["qingzhou-backup",1,created_at,app_version|null,"pbkdf2-hmac-sha256",iterations,salt,"aes-256-gcm",nonce]`
/// (salt and nonce in standard base64). JavaScript's `JSON.stringify` of the same array gives
/// the same bytes: every string in it is restricted to characters JSON does not escape.
fn aad(created_at: &str, app_version: Option<&str>, p: &EncryptionParams) -> Vec<u8> {
    let array = Value::Array(vec![
        Value::String(FORMAT.to_owned()),
        Value::Number(VERSION.into()),
        Value::String(created_at.to_owned()),
        app_version.map_or(Value::Null, |v| Value::String(v.to_owned())),
        Value::String(KDF.to_owned()),
        Value::Number(p.iterations.into()),
        Value::String(STANDARD.encode(p.salt)),
        Value::String(CIPHER.to_owned()),
        Value::String(STANDARD.encode(p.nonce)),
    ]);
    array.to_string().into_bytes()
}

fn check_passphrase(passphrase: &str) -> Result<(), BackupError> {
    if passphrase.is_empty() || passphrase.len() > MAX_PASSPHRASE_BYTES {
        Err(BackupError::BadPassphrase)
    } else {
        Ok(())
    }
}

fn derive_key(passphrase: &str, p: &EncryptionParams) -> Result<LessSafeKey, BackupError> {
    let iterations = NonZeroU32::new(p.iterations).ok_or(BackupError::Crypto)?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        &p.salt,
        passphrase.as_bytes(),
        &mut *key,
    );
    let unbound = UnboundKey::new(&AES_256_GCM, &*key).map_err(|_| BackupError::Crypto)?;
    Ok(LessSafeKey::new(unbound))
}

/// Encrypts `plaintext` in place (the tag is appended).
fn seal(
    plaintext: &mut Zeroizing<Vec<u8>>,
    passphrase: &str,
    created_at: &str,
    app_version: Option<&str>,
    params: &EncryptionParams,
) -> Result<(), BackupError> {
    let key = derive_key(passphrase, params)?;
    let aad = aad(created_at, app_version, params);
    let nonce = Nonce::assume_unique_for_key(params.nonce);
    // The buffer was allocated with room for the tag, so appending it does not reallocate.
    key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut **plaintext)
        .map_err(|_| BackupError::Crypto)
}

/// The system's random bytes.
fn random<const N: usize>() -> Result<[u8; N], BackupError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| BackupError::Random)?;
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------------------------

/// What [`write_backup`] needs besides the content.
#[derive(Clone, Copy)]
pub struct WriteOptions<'a> {
    /// When the backup is made, Unix milliseconds (written as `created_at`).
    pub created_at_ms: i64,
    /// The version of Qingzhou that writes it (`app_version`): 1 to 64 characters of
    /// `0-9 A-Z a-z . + - _`.
    pub app_version: Option<&'a str>,
    /// Encrypt with this passphrase (1 to [`MAX_PASSPHRASE_BYTES`] bytes of UTF-8, used as it
    /// is, without normalisation); `None` writes the content in plain text.
    pub passphrase: Option<&'a str>,
}

impl std::fmt::Debug for WriteOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteOptions")
            .field("created_at_ms", &self.created_at_ms)
            .field("app_version", &self.app_version)
            .field("passphrase", &self.passphrase.map(|_| "<redacted>"))
            .finish()
    }
}

/// Writes a backup file. The content is checked first ([`validate_content`]); random salt and
/// nonce come from the system. The text is pretty-printed JSON (the payload too, when not
/// encrypted) and at most [`MAX_BACKUP_BYTES`].
pub fn write_backup(
    content: &BackupContent,
    options: &WriteOptions<'_>,
) -> Result<Zeroizing<String>, BackupError> {
    validate_content(content)?;
    let created_at = format_timestamp(options.created_at_ms)
        .ok_or_else(|| BackupError::Invalid(FieldError::new("created_at", "备份时间不对。")))?;
    if let Some(v) = options.app_version
        && !app_version_ok(v)
    {
        return Err(BackupError::Invalid(FieldError::new(
            "app_version",
            "轻舟版本号的写法不对。",
        )));
    }
    if let Some(p) = options.passphrase {
        check_passphrase(p)?;
    }
    let mut payload = content.to_json();
    let mut doc = Map::new();
    doc.insert("format".to_owned(), Value::String(FORMAT.to_owned()));
    doc.insert("version".to_owned(), Value::Number(VERSION.into()));
    doc.insert("created_at".to_owned(), Value::String(created_at.clone()));
    doc.insert(
        "app_version".to_owned(),
        options
            .app_version
            .map_or(Value::Null, |v| Value::String(v.to_owned())),
    );
    let result = match options.passphrase {
        None => {
            doc.insert("encryption".to_owned(), Value::Null);
            doc.insert("payload".to_owned(), std::mem::take(&mut payload));
            let mut doc = Value::Object(doc);
            let bytes = to_json_bytes(&doc, true);
            wipe_value(&mut doc);
            bytes
        }
        Some(passphrase) => {
            let mut plaintext = to_json_bytes(&payload, false)?;
            let params = EncryptionParams {
                iterations: KDF_ITERATIONS,
                salt: random()?,
                nonce: random()?,
            };
            seal(
                &mut plaintext,
                passphrase,
                &created_at,
                options.app_version,
                &params,
            )?;
            let mut enc = Map::new();
            enc.insert("kdf".to_owned(), Value::String(KDF.to_owned()));
            enc.insert(
                "iterations".to_owned(),
                Value::Number(params.iterations.into()),
            );
            enc.insert(
                "salt".to_owned(),
                Value::String(STANDARD.encode(params.salt)),
            );
            enc.insert("cipher".to_owned(), Value::String(CIPHER.to_owned()));
            enc.insert(
                "nonce".to_owned(),
                Value::String(STANDARD.encode(params.nonce)),
            );
            doc.insert("encryption".to_owned(), Value::Object(enc));
            doc.insert(
                "payload".to_owned(),
                Value::String(STANDARD.encode(&*plaintext)),
            );
            to_json_bytes(&Value::Object(doc), true)
        }
    };
    wipe_value(&mut payload);
    let mut bytes = result?;
    bytes.push(b'\n');
    if bytes.len() > MAX_BACKUP_BYTES {
        return Err(BackupError::TooLarge {
            max: MAX_BACKUP_BYTES,
            actual: bytes.len(),
        });
    }
    let text = String::from_utf8(std::mem::take(&mut *bytes)).map_err(|e| {
        let mut b = e.into_bytes();
        b.zeroize();
        BackupError::Crypto
    })?;
    Ok(Zeroizing::new(text))
}

// ---------------------------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------------------------

enum Payload {
    Plain(Value),
    Sealed(Vec<u8>),
}

impl Drop for Payload {
    fn drop(&mut self) {
        if let Payload::Plain(v) = self {
            wipe_value(v);
        }
    }
}

/// A backup file whose outer layer has been read and checked. [`BackupFile::open`] gives the
/// content.
pub struct BackupFile {
    created_at: String,
    created_at_ms: i64,
    app_version: Option<String>,
    encryption: Option<EncryptionParams>,
    payload: Payload,
}

impl std::fmt::Debug for BackupFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupFile")
            .field("created_at", &self.created_at)
            .field("app_version", &self.app_version)
            .field("encrypted", &self.encryption.is_some())
            .finish_non_exhaustive()
    }
}

fn damaged(path: &str) -> BackupError {
    BackupError::Damaged(FieldError::new(path, "备份文件已损坏，无法读取。"))
}

fn unsupported(path: &str) -> BackupError {
    BackupError::UnsupportedEncryption(FieldError::new(
        path,
        "这个备份文件用了本版轻舟不认识的加密方式，请先把轻舟更新到最新版本再恢复。",
    ))
}

fn decode_fixed<const N: usize>(value: Option<&Value>, path: &str) -> Result<[u8; N], BackupError> {
    let text = value.and_then(Value::as_str).ok_or_else(|| damaged(path))?;
    let bytes = STANDARD.decode(text).map_err(|_| damaged(path))?;
    <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| damaged(path))
}

/// Reads the outer layer of a backup file: whether it is a Qingzhou backup, its version, when it
/// was made, whether it is encrypted. The content is not touched yet (see [`BackupFile::open`]).
///
/// A UTF-8 byte-order mark at the start is skipped. Unknown fields are ignored.
pub fn read_backup(text: &str) -> Result<BackupFile, BackupError> {
    if text.len() > MAX_BACKUP_BYTES {
        return Err(BackupError::TooLarge {
            max: MAX_BACKUP_BYTES,
            actual: text.len(),
        });
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut root: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(_) => {
            // A cut or damaged backup still names its format near the start.
            return Err(
                if text.trim_start().starts_with('{') && text.contains(FORMAT) {
                    damaged("")
                } else {
                    BackupError::NotBackup
                },
            );
        }
    };
    let result = read_root(&mut root);
    wipe_value(&mut root);
    result
}

fn read_root(root: &mut Value) -> Result<BackupFile, BackupError> {
    let Value::Object(map) = root else {
        return Err(BackupError::NotBackup);
    };
    if map.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err(BackupError::NotBackup);
    }
    match map.get("version").and_then(Value::as_u64) {
        Some(VERSION) => {}
        Some(other) => return Err(BackupError::UnsupportedVersion(other)),
        None => return Err(damaged("version")),
    }
    let created_at = map
        .get("created_at")
        .and_then(Value::as_str)
        .ok_or_else(|| damaged("created_at"))?
        .to_owned();
    let created_at_ms = parse_timestamp(&created_at).ok_or_else(|| damaged("created_at"))?;
    let app_version = match map.get("app_version") {
        None | Some(Value::Null) => None,
        Some(Value::String(v)) if app_version_ok(v) => Some(v.clone()),
        Some(_) => return Err(damaged("app_version")),
    };
    let encryption = match map.get("encryption") {
        None | Some(Value::Null) => None,
        Some(Value::Object(e)) => {
            if e.get("kdf").and_then(Value::as_str) != Some(KDF) {
                return Err(unsupported("encryption.kdf"));
            }
            if e.get("cipher").and_then(Value::as_str) != Some(CIPHER) {
                return Err(unsupported("encryption.cipher"));
            }
            let iterations = e
                .get("iterations")
                .and_then(Value::as_u64)
                .and_then(|i| u32::try_from(i).ok())
                .filter(|i| (MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(i))
                .ok_or_else(|| unsupported("encryption.iterations"))?;
            Some(EncryptionParams {
                iterations,
                salt: decode_fixed(e.get("salt"), "encryption.salt")?,
                nonce: decode_fixed(e.get("nonce"), "encryption.nonce")?,
            })
        }
        Some(_) => return Err(damaged("encryption")),
    };
    let payload = match (&encryption, map.get_mut("payload")) {
        (None, Some(v @ Value::Object(_))) => Payload::Plain(v.take()),
        (Some(_), Some(Value::String(s))) => {
            let bytes = STANDARD
                .decode(s.as_bytes())
                .map_err(|_| damaged("payload"))?;
            if bytes.len() < TAG_LEN {
                return Err(damaged("payload"));
            }
            Payload::Sealed(bytes)
        }
        _ => return Err(damaged("payload")),
    };
    Ok(BackupFile {
        created_at,
        created_at_ms,
        app_version,
        encryption,
        payload,
    })
}

impl BackupFile {
    /// Whether a passphrase is needed to open it.
    pub fn is_encrypted(&self) -> bool {
        self.encryption.is_some()
    }

    /// `created_at` as written.
    pub fn created_at(&self) -> &str {
        &self.created_at
    }

    /// `created_at` in Unix milliseconds.
    pub fn created_at_ms(&self) -> i64 {
        self.created_at_ms
    }

    /// `app_version`, if written.
    pub fn app_version(&self) -> Option<&str> {
        self.app_version.as_deref()
    }

    /// The encryption parameters, `None` when not encrypted.
    pub fn encryption(&self) -> Option<&EncryptionParams> {
        self.encryption.as_ref()
    }

    /// Decrypts (when encrypted) and reads the content, then checks every rule
    /// ([`validate_content`]). A passphrase given for a file that is not encrypted is ignored.
    ///
    /// A wrong passphrase and a changed ciphertext or outer field both give
    /// [`BackupError::WrongPassphraseOrDamaged`], nothing more precise.
    pub fn open(&self, passphrase: Option<&str>) -> Result<BackupContent, BackupError> {
        let content = match (&self.payload, &self.encryption) {
            (Payload::Plain(value), _) => parse_content(value)?,
            (Payload::Sealed(sealed), Some(params)) => {
                let passphrase = passphrase.ok_or(BackupError::PassphraseRequired)?;
                if passphrase.is_empty() || passphrase.len() > MAX_PASSPHRASE_BYTES {
                    return Err(BackupError::WrongPassphraseOrDamaged);
                }
                let key = derive_key(passphrase, params)?;
                let aad = aad(&self.created_at, self.app_version.as_deref(), params);
                let mut buffer = Zeroizing::new(sealed.clone());
                let plain = key
                    .open_in_place(
                        Nonce::assume_unique_for_key(params.nonce),
                        Aad::from(aad),
                        &mut buffer,
                    )
                    .map_err(|_| BackupError::WrongPassphraseOrDamaged)?;
                let mut value: Value =
                    serde_json::from_slice(plain).map_err(|_| damaged("payload"))?;
                let parsed = parse_content(&value);
                wipe_value(&mut value);
                parsed?
            }
            (Payload::Sealed(_), None) => return Err(damaged("payload")),
        };
        validate_content(&content)?;
        Ok(content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_round_trip() {
        for (ms, text) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (1_797_408_000_123, "2026-12-16T08:00:00.123Z"),
            (1_709_251_199_000, "2024-02-29T23:59:59.000Z"),
            (MAX_TIMESTAMP_MS, "3000-01-01T00:00:00.000Z"),
        ] {
            assert_eq!(format_timestamp(ms).as_deref(), Some(text));
            assert_eq!(parse_timestamp(text), Some(ms));
        }
        assert_eq!(
            parse_timestamp("2026-12-16T08:00:00Z"),
            Some(1_797_408_000_000)
        );
        assert_eq!(
            parse_timestamp("2026-12-16T08:00:00.1234567Z"),
            Some(1_797_408_000_123)
        );
        for bad in [
            "2026-02-30T00:00:00Z",
            "2026-12-16 08:00:00Z",
            "2026-12-16T08:00:00+08:00",
            "2026-12-16T24:00:00Z",
            "2026-12-16T08:00:00.Z",
            "3000-01-01T00:00:00.001Z",
            "１９７０-01-01T00:00:00Z",
        ] {
            assert_eq!(parse_timestamp(bad), None, "{bad}");
        }
        assert_eq!(format_timestamp(-1), None);
    }
}
