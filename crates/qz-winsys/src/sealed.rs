//! DPAPI-sealed secret files.
//!
//! A sealed file holds one DPAPI blob plus enough framing to tell *damaged data* from
//! *data that is fine but cannot be decrypted here*:
//!
//! ```text
//! outer file (little-endian, never contains plaintext)
//!   0..4    magic  "QZSF"
//!   4       format version (1)
//!   5       scope  (1 = CurrentUser, 2 = LocalMachine; informational)
//!   6..8    reserved, zero
//!   8..12   blob length in bytes
//!   12..16  CRC-32 of the blob
//!   16..    DPAPI blob
//!
//! payload inside the blob (protected by DPAPI)
//!   0..4    magic  "QZSP"
//!   4       payload version (1)
//!   5..8    reserved, zero
//!   8..12   plaintext length
//!   12..n   plaintext
//!   n..n+4  CRC-32 of bytes 0..n
//! ```
//!
//! Reading classifies failures as:
//! * [`ErrorKind::Corrupt`]: bad magic/version/length, outer CRC mismatch, or a payload
//!   that decrypts but fails its own check (the DPAPI documentation warns that a
//!   damaged blob can occasionally decrypt to wrong bytes).
//! * [`ErrorKind::KeyUnavailable`]: the blob is intact (outer CRC matches) but DPAPI
//!   refuses it: another machine, another account, a profile that is not loaded, or a
//!   different entropy.
//! * [`ErrorKind::NotFound`], [`ErrorKind::AccessDenied`], [`ErrorKind::Io`]: file
//!   system errors.
//!
//! The CRCs detect accidents (truncation, bit rot, a file of the wrong kind), not
//! attacks; authenticity comes from the MAC inside the DPAPI blob.
//!
//! Writing goes to a uniquely named temporary file in the same directory, is flushed to
//! disk, and then renamed over the target, so readers see either the old or the new
//! file. Only ciphertext is ever written to disk.
//!
//! What goes inside the plaintext (for example a JSON map of named secrets) is up to
//! the caller; this module treats it as opaque bytes. Plaintext secrets files written
//! by earlier clients are not read here: importing them is a one-time migration step
//! owned by the caller.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::Zeroizing;

use crate::dpapi::{self, Scope, SecretBytes};
use crate::error::{Error, ErrorKind, Result};

/// Largest plaintext accepted by [`seal`]: 2 MiB (2 097 152 bytes). Sized for a full
/// node library (hundreds of nodes plus subscription URLs) with room to spare; the cap
/// also bounds memory use when reading an unexpected file.
pub const MAX_PLAINTEXT_LEN: usize = 2 * 1024 * 1024;

/// Budget for what DPAPI adds around its input. Measured on Windows 11 (both scopes,
/// with and without entropy, inputs from 0 bytes to just over 2 MiB): 214–230 bytes,
/// i.e. a fixed part of about 214 bytes plus AES block padding of 1–16 bytes. The
/// budget is far larger than that so that other algorithm policies or future blob
/// versions still fit.
const DPAPI_OVERHEAD_BUDGET: usize = 64 * 1024;

/// Largest sealed file accepted by [`open_file`]:
/// outer header (16) + payload header (12) + [`MAX_PLAINTEXT_LEN`] + payload CRC (4)
/// + DPAPI overhead budget (65 536) = 2 162 720 bytes.
pub const MAX_SEALED_LEN: usize =
    FILE_HEADER_LEN + PAYLOAD_HEADER_LEN + MAX_PLAINTEXT_LEN + CRC_LEN + DPAPI_OVERHEAD_BUDGET;

const FILE_MAGIC: [u8; 4] = *b"QZSF";
const FILE_VERSION: u8 = 1;
const FILE_HEADER_LEN: usize = 16;
const PAYLOAD_MAGIC: [u8; 4] = *b"QZSP";
const PAYLOAD_VERSION: u8 = 1;
const PAYLOAD_HEADER_LEN: usize = 12;
const CRC_LEN: usize = 4;

/// A decrypted sealed file.
#[derive(Debug)]
pub struct Unsealed {
    /// The scope recorded in the file header when it was written.
    pub scope: Scope,
    /// The plaintext.
    pub secret: SecretBytes,
}

const fn scope_byte(scope: Scope) -> u8 {
    match scope {
        Scope::CurrentUser => 1,
        Scope::LocalMachine => 2,
    }
}

const fn scope_from_byte(b: u8) -> Option<Scope> {
    match b {
        1 => Some(Scope::CurrentUser),
        2 => Some(Scope::LocalMachine),
        _ => None,
    }
}

/// Encrypts `plain` and returns the sealed file bytes (header + DPAPI blob).
pub fn seal(plain: &[u8], scope: Scope, entropy: Option<&[u8]>) -> Result<Vec<u8>> {
    const OP: &str = "seal secret";
    if plain.len() > MAX_PLAINTEXT_LEN {
        return Err(Error::new(ErrorKind::LimitExceeded, OP));
    }
    let payload = encode_payload(plain);
    let blob = dpapi::protect(&payload, scope, entropy)?;
    drop(payload);
    let blob_len =
        u32::try_from(blob.len()).map_err(|_| Error::new(ErrorKind::LimitExceeded, OP))?;
    if FILE_HEADER_LEN + blob.len() > MAX_SEALED_LEN {
        return Err(Error::new(ErrorKind::LimitExceeded, OP));
    }
    let mut out = Vec::with_capacity(FILE_HEADER_LEN + blob.len());
    out.extend_from_slice(&FILE_MAGIC);
    out.push(FILE_VERSION);
    out.push(scope_byte(scope));
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&blob_len.to_le_bytes());
    out.extend_from_slice(&crc32(&blob).to_le_bytes());
    out.extend_from_slice(&blob);
    Ok(out)
}

/// Decrypts sealed file bytes produced by [`seal`].
pub fn unseal(sealed: &[u8], entropy: Option<&[u8]>) -> Result<Unsealed> {
    const OP: &str = "unseal secret";
    let (scope, blob) = parse_outer(sealed).ok_or(Error::new(ErrorKind::Corrupt, OP))?;
    let payload = match dpapi::unprotect(blob, entropy) {
        Ok(p) => p,
        // The outer CRC matched, so the blob is the one that was written; DPAPI refusing
        // it means the key (machine, account, profile or entropy) is not available here.
        // (Observed: a wrong entropy and a damaged blob both give ERROR_INVALID_DATA, so
        // only the CRC can tell them apart. NotFound is folded in too, so that a missing
        // DPAPI master key is never mistaken for a missing secrets file.)
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::Corrupt
                    | ErrorKind::KeyUnavailable
                    | ErrorKind::InvalidInput
                    | ErrorKind::NotFound
            ) =>
        {
            return Err(match e.code() {
                Some(code) => Error::with_code(ErrorKind::KeyUnavailable, e.operation(), code),
                None => Error::new(ErrorKind::KeyUnavailable, e.operation()),
            });
        }
        Err(e) => return Err(e),
    };
    let secret = decode_payload(payload.expose()).ok_or(Error::new(ErrorKind::Corrupt, OP))?;
    Ok(Unsealed { scope, secret })
}

/// Seals `plain` and atomically writes it to `path` (temporary file + rename).
///
/// Blocking file I/O. The parent directory must exist. File permissions are inherited
/// from the directory; the caller is responsible for placing the file in a directory
/// with a suitable ACL.
pub fn seal_to_file(path: &Path, plain: &[u8], scope: Scope, entropy: Option<&[u8]>) -> Result<()> {
    let bytes = seal(plain, scope, entropy)?;
    write_atomic(path, &bytes)
}

/// Reads and decrypts a sealed file. Blocking file I/O.
pub fn open_file(path: &Path, entropy: Option<&[u8]>) -> Result<Unsealed> {
    let bytes = read_bounded(path, MAX_SEALED_LEN)?;
    unseal(&bytes, entropy)
}

fn parse_outer(data: &[u8]) -> Option<(Scope, &[u8])> {
    let header = data.get(..FILE_HEADER_LEN)?;
    if header[..4] != FILE_MAGIC || header[4] != FILE_VERSION || header[6..8] != [0, 0] {
        return None;
    }
    let scope = scope_from_byte(header[5])?;
    let len = u32::from_le_bytes(header[8..12].try_into().ok()?) as usize;
    let crc = u32::from_le_bytes(header[12..16].try_into().ok()?);
    let blob = &data[FILE_HEADER_LEN..];
    if blob.len() != len || len == 0 || crc32(blob) != crc {
        return None;
    }
    Some((scope, blob))
}

fn encode_payload(plain: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut p = Zeroizing::new(Vec::with_capacity(
        PAYLOAD_HEADER_LEN + plain.len() + CRC_LEN,
    ));
    p.extend_from_slice(&PAYLOAD_MAGIC);
    p.push(PAYLOAD_VERSION);
    p.extend_from_slice(&[0, 0, 0]);
    // `plain.len()` is bounded by MAX_PLAINTEXT_LEN, checked by the caller.
    p.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    p.extend_from_slice(plain);
    let crc = crc32(&p);
    p.extend_from_slice(&crc.to_le_bytes());
    p
}

fn decode_payload(p: &[u8]) -> Option<SecretBytes> {
    if p.len() < PAYLOAD_HEADER_LEN + CRC_LEN {
        return None;
    }
    if p[..4] != PAYLOAD_MAGIC || p[4] != PAYLOAD_VERSION || p[5..8] != [0, 0, 0] {
        return None;
    }
    let len = u32::from_le_bytes(p[8..12].try_into().ok()?) as usize;
    if p.len() != PAYLOAD_HEADER_LEN + len + CRC_LEN {
        return None;
    }
    let body_end = PAYLOAD_HEADER_LEN + len;
    let stored = u32::from_le_bytes(p[body_end..].try_into().ok()?);
    if crc32(&p[..body_end]) != stored {
        return None;
    }
    Some(SecretBytes::copy_from(&p[PAYLOAD_HEADER_LEN..body_end]))
}

/// Reads at most `max` bytes; a longer file is [`ErrorKind::LimitExceeded`].
///
/// The file's length is checked before anything is allocated, and the read itself is
/// capped at `max + 1` bytes in case the file grows between the two steps.
fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>> {
    const OP: &str = "read sealed file";
    let file = File::open(path).map_err(|e| Error::io(OP, &e))?;
    let len = file.metadata().map_err(|e| Error::io(OP, &e))?.len();
    if len > max as u64 {
        return Err(Error::new(ErrorKind::LimitExceeded, OP));
    }
    // `len <= max`, so this allocation is bounded.
    let mut buf = Vec::with_capacity(len as usize);
    file.take(max as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Error::io(OP, &e))?;
    if buf.len() > max {
        return Err(Error::new(ErrorKind::LimitExceeded, OP));
    }
    Ok(buf)
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

// Temporary file name for target `T`: "." + T + "." + <pid> + "-" + <counter> + ".tmp".
// `temp_file_name` builds it and `is_temp_file_name` parses it; both use these pieces.
const TEMP_PREFIX: &str = ".";
const TEMP_TARGET_SEP: &str = ".";
const TEMP_ID_SEP: char = '-';
const TEMP_SUFFIX: &str = ".tmp";

fn temp_file_name(target: &OsStr, pid: u32, counter: u64) -> OsString {
    let mut name = OsString::from(TEMP_PREFIX);
    name.push(target);
    name.push(TEMP_TARGET_SEP);
    name.push(format!("{pid}{TEMP_ID_SEP}{counter}"));
    name.push(TEMP_SUFFIX);
    name
}

/// Whether `candidate` is the name of a temporary file this module creates while
/// writing a file named `target_file_name` (both are bare file names, not paths).
///
/// A leftover temporary file means a write was interrupted before its rename; it only
/// ever holds ciphertext, and the target file is either the old or the new version.
/// Matching is exact (case-sensitive), as the names are generated by this module.
/// Temporary files of other targets are not matched.
pub fn is_temp_file_name(candidate: &OsStr, target_file_name: &OsStr) -> bool {
    if target_file_name.is_empty() {
        return false;
    }
    let candidate: Vec<u16> = candidate.encode_wide().collect();
    let mut head = OsString::from(TEMP_PREFIX);
    head.push(target_file_name);
    head.push(TEMP_TARGET_SEP);
    let head: Vec<u16> = head.encode_wide().collect();
    let tail: Vec<u16> = OsStr::new(TEMP_SUFFIX).encode_wide().collect();
    let Some(rest) = candidate.strip_prefix(head.as_slice()) else {
        return false;
    };
    let Some(id) = rest.strip_suffix(tail.as_slice()) else {
        return false;
    };
    // `id` must be "<pid>-<counter>": two non-empty runs of ASCII digits.
    let Ok(id) = String::from_utf16(id) else {
        return false;
    };
    let Some((pid, counter)) = id.split_once(TEMP_ID_SEP) else {
        return false;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    digits(pid) && digits(counter)
}

fn temp_path_for(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?;
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    Some(path.with_file_name(temp_file_name(name, std::process::id(), n)))
}

/// Writes `bytes` to a new temporary file next to `path`, flushes it, then renames it
/// over `path`. On failure the temporary file is removed and `path` is untouched.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_observed(path, bytes, |_| {})
}

/// [`write_atomic`] with a hook that sees the temporary file's path after it has been
/// written and flushed, just before the rename (used by tests).
fn write_atomic_observed(
    path: &Path,
    bytes: &[u8],
    before_rename: impl FnOnce(&Path),
) -> Result<()> {
    const OP: &str = "write sealed file";
    let tmp = temp_path_for(path).ok_or(Error::new(ErrorKind::InvalidInput, OP))?;
    let result = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        before_rename(&tmp);
        // std::fs::rename replaces an existing destination on Windows.
        fs::rename(&tmp, path)
    })();
    match result {
        Ok(()) => Ok(()),
        Err(e) => {
            // Best effort: the temporary file holds only ciphertext.
            let _ = fs::remove_file(&tmp);
            Err(Error::io(OP, &e))
        }
    }
}

/// CRC-32 (IEEE 802.3, reflected, polynomial 0xEDB88320), as used by zip and PNG.
pub(crate) fn crc32(data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
                k += 1;
            }
            table[i] = c;
            i += 1;
        }
        table
    };
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_known_vectors() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
    }

    #[test]
    fn payload_round_trip_and_rejections() {
        for plain in [&b""[..], b"x", b"some secret value"] {
            let p = encode_payload(plain);
            assert_eq!(p.len(), PAYLOAD_HEADER_LEN + plain.len() + CRC_LEN);
            let s = decode_payload(&p).expect("decodes");
            assert_eq!(s.expose(), plain);
        }
        let p = encode_payload(b"abc");
        // Every single-bit flip is caught.
        for i in 0..p.len() {
            for bit in 0..8 {
                let mut q = p.to_vec();
                q[i] ^= 1 << bit;
                assert!(decode_payload(&q).is_none(), "flip at {i}:{bit}");
            }
        }
        // Truncation and extension are caught.
        assert!(decode_payload(&p[..p.len() - 1]).is_none());
        let mut longer = p.to_vec();
        longer.push(0);
        assert!(decode_payload(&longer).is_none());
        assert!(decode_payload(&[]).is_none());
    }

    fn fake_outer(scope: u8, blob: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&FILE_MAGIC);
        out.push(FILE_VERSION);
        out.push(scope);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        out.extend_from_slice(&crc32(blob).to_le_bytes());
        out.extend_from_slice(blob);
        out
    }

    #[test]
    fn outer_parsing() {
        let good = fake_outer(2, b"blobdata");
        let (scope, blob) = parse_outer(&good).expect("parses");
        assert_eq!(scope, Scope::LocalMachine);
        assert_eq!(blob, b"blobdata");
        assert_eq!(
            parse_outer(&fake_outer(1, b"z")).map(|x| x.0),
            Some(Scope::CurrentUser)
        );
        // Unknown scope, empty blob, short header, trailing or missing bytes.
        assert!(parse_outer(&fake_outer(3, b"blob")).is_none());
        assert!(parse_outer(&fake_outer(1, b"")).is_none());
        assert!(parse_outer(&good[..10]).is_none());
        assert!(parse_outer(&good[..good.len() - 1]).is_none());
        let mut extra = good.clone();
        extra.push(0);
        assert!(parse_outer(&extra).is_none());
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x10;
            assert!(parse_outer(&bad).is_none(), "flip at {i}");
        }
    }

    #[test]
    fn unseal_rejects_garbage_as_corrupt() {
        let e = unseal(b"not a sealed file at all", None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt);
        let e = unseal(&[], None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Corrupt);
    }

    #[test]
    fn oversized_plaintext_is_rejected_before_dpapi() {
        let big = vec![0u8; MAX_PLAINTEXT_LEN + 1];
        let e = seal(&big, Scope::CurrentUser, None).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::LimitExceeded);
    }

    #[test]
    fn sealed_cap_covers_max_plaintext_with_margin() {
        let worst_measured_overhead = 230;
        let largest_file = FILE_HEADER_LEN
            + PAYLOAD_HEADER_LEN
            + MAX_PLAINTEXT_LEN
            + CRC_LEN
            + worst_measured_overhead;
        assert!(largest_file < MAX_SEALED_LEN);
        assert_eq!(MAX_PLAINTEXT_LEN, 2_097_152);
        assert_eq!(MAX_SEALED_LEN, 2_162_720);
    }

    #[test]
    fn generated_temp_names_are_recognised() {
        let target = OsStr::new("secrets.bin");
        for (pid, n) in [(0, 0), (1, 2), (u32::MAX, u64::MAX), (4321, 17)] {
            let name = temp_file_name(target, pid, n);
            assert!(is_temp_file_name(&name, target), "{name:?}");
        }
        let via_path = temp_path_for(&Path::new("d").join("secrets.bin")).unwrap();
        assert!(is_temp_file_name(via_path.file_name().unwrap(), target));
        // Non-ASCII target names round-trip too.
        let wide = OsStr::new("密钥.bin");
        assert!(is_temp_file_name(&temp_file_name(wide, 7, 8), wide));
    }

    #[test]
    fn other_names_are_not_temp_names() {
        let target = OsStr::new("secrets.bin");
        let other = OsStr::new("nodes.bin");
        for name in [
            "secrets.bin",
            ".secrets.bin",
            ".secrets.bin.tmp",
            ".secrets.bin.1-2",
            ".secrets.bin.-2.tmp",
            ".secrets.bin.1-.tmp",
            ".secrets.bin.12.tmp",
            ".secrets.bin.1-2-3.tmp",
            ".secrets.bin.a-2.tmp",
            ".secrets.bin.1-2.tmp.bak",
            "x.secrets.bin.1-2.tmp",
            ".Secrets.bin.1-2.tmp",
            ".secrets.bin.1-2.TMP",
            ".secrets.bin.1-2.tmp.3-4.tmp",
            ".secrets.binx.1-2.tmp",
            "",
        ] {
            assert!(!is_temp_file_name(OsStr::new(name), target), "{name}");
        }
        // Another target's temporary file, including one whose name extends ours.
        assert!(!is_temp_file_name(&temp_file_name(other, 1, 2), target));
        let longer = OsStr::new("secrets.bin.1-2.tmp");
        assert!(!is_temp_file_name(&temp_file_name(longer, 3, 4), target));
        assert!(!is_temp_file_name(&temp_file_name(target, 1, 2), longer));
        assert!(!is_temp_file_name(
            &temp_file_name(target, 1, 2),
            OsStr::new("")
        ));
    }

    #[test]
    fn temp_file_seen_during_write_is_recognised() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("store.bin");
        let neighbour = dir.path().join("other.bin");
        std::fs::write(&neighbour, b"x").unwrap();
        let mut seen = Vec::new();
        write_atomic_observed(&target, b"ciphertext", |tmp| {
            // What is actually in the directory at this moment, not what we predicted.
            for entry in std::fs::read_dir(tmp.parent().unwrap()).unwrap() {
                let name = entry.unwrap().file_name();
                if name != *"other.bin" {
                    seen.push(name);
                }
            }
        })
        .unwrap();
        assert_eq!(seen.len(), 1, "exactly one temporary file during the write");
        assert!(is_temp_file_name(&seen[0], OsStr::new("store.bin")));
        assert!(!is_temp_file_name(&seen[0], OsStr::new("other.bin")));
        // After the rename only the target and the neighbour remain.
        let mut after: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        after.sort();
        assert_eq!(
            after,
            vec![OsString::from("other.bin"), OsString::from("store.bin")]
        );
        assert!(!is_temp_file_name(
            OsStr::new("store.bin"),
            OsStr::new("store.bin")
        ));
    }

    #[test]
    fn temp_names_are_unique_and_adjacent() {
        let p = Path::new("dir").join("secrets.bin");
        let a = temp_path_for(&p).unwrap();
        let b = temp_path_for(&p).unwrap();
        assert_ne!(a, b);
        assert_eq!(a.parent(), p.parent());
        assert!(
            a.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".secrets.bin.")
        );
        assert!(temp_path_for(Path::new("")).is_none());
    }
}
