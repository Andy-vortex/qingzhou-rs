//! Hash verification of the core executable with the file locked against writers.
//!
//! # Time-of-check / time-of-use
//!
//! [`VerifiedImage::open`] opens the executable with share mode `FILE_SHARE_READ` only, i.e.
//! it denies every later open that asks for write or delete access, then hashes the content
//! through that same handle. The handle stays open until the process has been created **and**
//! the created process has been checked to map exactly this file (see
//! `VerifiedImage::matches_process`). While the handle is open:
//!
//! * the content cannot be rewritten (writers get a sharing violation);
//! * the file cannot be deleted or renamed away and replaced (no `FILE_SHARE_DELETE`);
//! * `CreateProcessW` can still open it, because image loading only asks for read/execute
//!   access, which our share mode allows.
//!
//! What the share mode alone does not cover is the *path* resolving to another file at
//! `CreateProcessW` time (for example a directory junction higher up being retargeted). That is
//! why the process is created suspended and, before its first instruction runs, the file it
//! actually maps is compared with the hashed file by volume serial number and 128-bit file ID
//! (`FileIdInfo`, falling back to the 64-bit index on file systems without it). A mismatch kills
//! the suspended process.
//!
//! The image-path query reports the name of the mapped file. An attacker able to make that name
//! resolve to the verified file afterwards would need write access to a directory on the path;
//! the recommended deployment keeps the core in an administrator-only directory, which removes
//! that capability entirely. The file-ID check is defence in depth for portable layouts.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_FLAG_SEQUENTIAL_SCAN, FILE_ID_INFO, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo, GetFileInformationByHandle,
    GetFileInformationByHandleEx,
};
use windows_sys::Win32::System::Threading::{PROCESS_NAME_WIN32, QueryFullProcessImageNameW};

use crate::win::check_bool;

/// Upper bound for the executable size we are willing to hash (the real core is ~40 MiB).
const MAX_IMAGE_SIZE: u64 = 512 * 1024 * 1024;

/// A SHA-256 digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256Digest(pub [u8; 32]);

impl Sha256Digest {
    /// Parses 64 hexadecimal characters (either case).
    pub fn from_hex(text: &str) -> Result<Self, IntegrityError> {
        let bytes = text.trim().as_bytes();
        if bytes.len() != 64 {
            return Err(IntegrityError::BadDigest);
        }
        let mut out = [0u8; 32];
        let (pairs, _) = bytes.as_chunks::<2>();
        for (slot, &[hi, lo]) in out.iter_mut().zip(pairs) {
            let hi = hex_value(Some(hi)).ok_or(IntegrityError::BadDigest)?;
            let lo = hex_value(Some(lo)).ok_or(IntegrityError::BadDigest)?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    /// Lower-case hexadecimal form.
    pub fn to_hex(&self) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for b in self.0 {
            s.push(char::from(DIGITS[usize::from(b >> 4)]));
            s.push(char::from(DIGITS[usize::from(b & 0xf)]));
        }
        s
    }
}

fn hex_value(c: Option<u8>) -> Option<u8> {
    match c? {
        c @ b'0'..=b'9' => Some(c - b'0'),
        c @ b'a'..=b'f' => Some(c - b'a' + 10),
        c @ b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Digest({})", self.to_hex())
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Why an executable was refused.
#[derive(Debug, thiserror::Error)]
pub enum IntegrityError {
    /// The expected digest is not 64 hex characters.
    #[error("期望的 SHA-256 格式不对")]
    BadDigest,
    /// The file does not exist.
    #[error("找不到网络核心文件")]
    NotFound,
    /// The file is open for writing elsewhere, so it cannot be locked for verification.
    #[error("网络核心文件正被其他程序写入，暂时无法校验")]
    Busy,
    /// The path is not a regular file or is implausibly large.
    #[error("网络核心路径不是普通文件或文件过大")]
    NotAFile,
    /// The content does not hash to the expected value.
    #[error("网络核心文件校验失败（{actual_prefix}…），可能被替换或损坏，已拒绝启动")]
    Mismatch {
        /// First 12 hex characters of the actual digest.
        actual_prefix: String,
    },
    /// The created process maps a different file than the one that was verified.
    #[error("启动的网络核心与校验过的文件不是同一个，已拒绝启动")]
    ImageMismatch,
    /// Any other I/O failure.
    #[error("校验网络核心文件时出错：{0}")]
    Io(#[from] io::Error),
}

/// Identity of a file on its volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    volume: u64,
    id: [u8; 16],
}

pub(crate) fn file_identity(handle: HANDLE) -> io::Result<FileIdentity> {
    let mut info = FILE_ID_INFO {
        VolumeSerialNumber: 0,
        FileId: windows_sys::Win32::Storage::FileSystem::FILE_ID_128 {
            Identifier: [0; 16],
        },
    };
    // SAFETY: handle is open; info is a writable FILE_ID_INFO of the size we pass.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&mut info as *mut FILE_ID_INFO).cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if ok != 0 {
        return Ok(FileIdentity {
            volume: info.VolumeSerialNumber,
            id: info.FileId.Identifier,
        });
    }
    // Older file systems: fall back to the 64-bit index.
    // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is a valid value for this plain C struct.
    let mut basic: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: handle is open; basic is a writable struct of the expected type.
    check_bool(unsafe { GetFileInformationByHandle(handle, &mut basic) })?;
    let mut id = [0u8; 16];
    let index = (u64::from(basic.nFileIndexHigh) << 32) | u64::from(basic.nFileIndexLow);
    id[..8].copy_from_slice(&index.to_le_bytes());
    Ok(FileIdentity {
        volume: u64::from(basic.dwVolumeSerialNumber),
        id,
    })
}

/// An executable whose content matched the expected digest, kept open so that it cannot be
/// modified, deleted or renamed until this value is dropped.
pub struct VerifiedImage {
    // Held open only for its share mode, which is the lock.
    #[cfg_attr(not(test), allow(dead_code))]
    file: File,
    path: PathBuf,
    identity: FileIdentity,
    digest: Sha256Digest,
}

impl fmt::Debug for VerifiedImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedImage")
            .field("path", &self.path)
            .field("digest", &self.digest)
            .finish()
    }
}

impl VerifiedImage {
    /// Opens `path` denying writers and deleters, hashes it through that handle and compares the
    /// result with `expected`. Blocking; call from a blocking context.
    pub fn open(path: &Path, expected: &Sha256Digest) -> Result<Self, IntegrityError> {
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
            .open(path)
            .map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => IntegrityError::NotFound,
                _ if e.raw_os_error() == Some(32) => IntegrityError::Busy, // ERROR_SHARING_VIOLATION
                _ => IntegrityError::Io(e),
            })?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() > MAX_IMAGE_SIZE {
            return Err(IntegrityError::NotAFile);
        }
        let digest = hash_reader(&file)?;
        if digest != *expected {
            let hex = digest.to_hex();
            return Err(IntegrityError::Mismatch {
                actual_prefix: hex.get(..12).unwrap_or_default().to_owned(),
            });
        }
        let identity = file_identity(file.as_raw_handle() as HANDLE)?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            identity,
            digest,
        })
    }

    /// The path that was verified.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The verified digest.
    pub fn digest(&self) -> Sha256Digest {
        self.digest
    }

    /// Checks that `process` (any handle with `PROCESS_QUERY_LIMITED_INFORMATION`) maps this very
    /// file. Used on the suspended child before it is allowed to run.
    pub(crate) fn matches_process(&self, process: HANDLE) -> Result<(), IntegrityError> {
        let image = process_image_path(process)?;
        let other = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(&image)?;
        let other_identity = file_identity(other.as_raw_handle() as HANDLE)?;
        if other_identity == self.identity {
            Ok(())
        } else {
            Err(IntegrityError::ImageMismatch)
        }
    }

    #[cfg(test)]
    pub(crate) fn handle(&self) -> HANDLE {
        self.file.as_raw_handle() as HANDLE
    }
}

/// Hashes a file from the start (blocking).
pub fn sha256_file(path: &Path) -> Result<Sha256Digest, IntegrityError> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => IntegrityError::NotFound,
            _ => IntegrityError::Io(e),
        })?;
    hash_reader(&file)
}

fn hash_reader(mut file: &File) -> Result<Sha256Digest, IntegrityError> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_IMAGE_SIZE {
            return Err(IntegrityError::NotAFile);
        }
        hasher.update(buf.get(..n).unwrap_or_default());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    Ok(Sha256Digest(out))
}

/// Full Win32 path of the image a process was created from.
pub(crate) fn process_image_path(process: HANDLE) -> io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut buf = vec![0u16; 32 * 1024];
    let mut len = buf.len() as u32;
    // SAFETY: buf has `len` writable UTF-16 units; process is a valid handle supplied by caller.
    check_bool(unsafe {
        QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
    })?;
    buf.truncate(len as usize);
    Ok(PathBuf::from(std::ffi::OsString::from_wide(&buf)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::testutil::ScratchDir;
    use std::io::Write;

    /// A file in a fresh scratch directory. Keep the returned guard alive for the whole test;
    /// it is declared before any handle to the file, so it drops (and deletes) last.
    fn temp_file(name: &str, content: &[u8]) -> (ScratchDir, PathBuf) {
        let dir = ScratchDir::new("int", name);
        let path = dir.path().join("core.bin");
        let mut f = File::create(&path).unwrap();
        f.write_all(content).unwrap();
        (dir, path)
    }

    #[test]
    fn digest_hex_round_trip() {
        let d = Sha256Digest::from_hex(
            "7BBEF1DEA9189EE12799AE834EA4B4658355DA25C47A21AD8804904C0CCD9410",
        )
        .unwrap();
        assert_eq!(
            d.to_hex(),
            "7bbef1dea9189ee12799ae834ea4b4658355da25c47a21ad8804904c0ccd9410"
        );
        assert!(Sha256Digest::from_hex("abc").is_err());
        assert!(Sha256Digest::from_hex(&"g".repeat(64)).is_err());
    }

    #[test]
    fn known_vector() {
        let (_dir, path) = temp_file("vector", b"abc");
        let d = sha256_file(&path).unwrap();
        assert_eq!(
            d.to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn mismatch_is_refused() {
        let (_dir, path) = temp_file("mismatch", b"payload");
        let wrong = Sha256Digest([0; 32]);
        match VerifiedImage::open(&path, &wrong) {
            Err(IntegrityError::Mismatch { actual_prefix }) => assert_eq!(actual_prefix.len(), 12),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn missing_file_is_not_found() {
        let path = std::env::temp_dir().join("qz-winsvc-definitely-missing.bin");
        let wrong = Sha256Digest([0; 32]);
        assert!(matches!(
            VerifiedImage::open(&path, &wrong),
            Err(IntegrityError::NotFound)
        ));
    }

    #[test]
    fn verified_file_cannot_be_written_renamed_or_deleted() {
        let (_dir, path) = temp_file("locked", b"locked content");
        let digest = sha256_file(&path).unwrap();
        let image = VerifiedImage::open(&path, &digest).unwrap();
        assert!(!image.handle().is_null());
        // Writers are refused while the verified handle is held.
        let write = OpenOptions::new().write(true).open(&path);
        assert!(write.is_err(), "open for write must fail");
        // Delete and rename are refused too.
        assert!(std::fs::remove_file(&path).is_err());
        assert!(std::fs::rename(&path, path.with_extension("moved")).is_err());
        // Readers are still allowed (CreateProcess needs this).
        let mut content = Vec::new();
        File::open(&path)
            .unwrap()
            .read_to_end(&mut content)
            .unwrap();
        assert_eq!(content, b"locked content");
        drop(image);
        // After release the file is writable again.
        OpenOptions::new().write(true).open(&path).unwrap();
    }

    #[test]
    fn process_image_identity_check() {
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        // SAFETY: pseudo handle of the current process; never closed.
        let me = unsafe { GetCurrentProcess() };
        // The running test executable is the file this process maps.
        let exe = std::env::current_exe().unwrap();
        let image = VerifiedImage::open(&exe, &sha256_file(&exe).unwrap()).unwrap();
        image.matches_process(me).unwrap();
        // A verified file that is not the one the process maps is rejected.
        let (_dir, other) = temp_file("identity", b"not the running image");
        let image = VerifiedImage::open(&other, &sha256_file(&other).unwrap()).unwrap();
        assert!(matches!(
            image.matches_process(me),
            Err(IntegrityError::ImageMismatch)
        ));
    }

    #[test]
    fn file_being_written_reports_busy() {
        let (_dir, path) = temp_file("busy", b"x");
        let digest = sha256_file(&path).unwrap();
        let _writer = OpenOptions::new()
            .write(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&path)
            .unwrap();
        assert!(matches!(
            VerifiedImage::open(&path, &digest),
            Err(IntegrityError::Busy)
        ));
    }
}
