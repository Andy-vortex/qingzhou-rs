//! File access: the instance lock, bounded reads, atomic writes, sealed files, renaming damaged
//! files aside and removing leftover temporary files.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use qz_engine::time::Timestamp;
use qz_winsys::dpapi::{Scope, SecretBytes};
use qz_winsys::sealed;

use crate::env::file_stamp;
use crate::error::{FileKind, StoreError};

/// Name of the lock file. It is held open without sharing for the store's whole lifetime.
pub const LOCK_FILE: &str = "store.lock";

const ERROR_SHARING_VIOLATION: i32 = 32;
const ERROR_LOCK_VIOLATION: i32 = 33;

/// Exclusive handle on the lock file. Dropping it releases the directory.
#[derive(Debug)]
pub(crate) struct DirLock {
    _file: File,
}

/// Opens the lock file with no sharing at all: a second opener (another service instance, or
/// a second store in this process) gets a sharing violation until this handle is closed. The
/// handle is closed by the system when the process dies, so a crash never leaves a stale lock.
pub(crate) fn lock_dir(dir: &Path) -> Result<DirLock, StoreError> {
    match OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(dir.join(LOCK_FILE))
    {
        Ok(file) => Ok(DirLock { _file: file }),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION)
            ) =>
        {
            Err(StoreError::AlreadyInUse)
        }
        Err(e) => Err(StoreError::io(None, &e)),
    }
}

/// Result of reading a plain file.
pub(crate) enum PlainRead {
    Missing,
    Bytes(Vec<u8>),
    /// Larger than the accepted maximum (treated as damage).
    TooLarge,
}

/// Result of reading a sealed file.
pub(crate) enum SealedRead {
    Missing,
    Plain(SecretBytes),
    /// Bad framing, checksum or size.
    Corrupt,
    /// Intact, but DPAPI cannot decrypt it here (other machine or account, other entropy).
    KeyUnavailable,
}

/// DPAPI entropy per sealed file, so that one sealed file cannot be swapped in for another.
pub(crate) fn entropy(kind: FileKind) -> &'static [u8] {
    match kind {
        FileKind::Secrets => b"qingzhou-store/secrets.bin/v1",
        FileKind::LabelKey => b"qingzhou-store/labelkey.bin/v1",
        FileKind::Lines | FileKind::Preferences | FileKind::Memory | FileKind::Servers => {
            b"qingzhou-store/plain"
        }
    }
}

/// Simulated crash for tests: after `remaining` more successful commits, every commit fails
/// without touching the disk, as if the process had died.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Faults {
    pub(crate) remaining: Option<usize>,
    pub(crate) crashed: bool,
    pub(crate) committed: Vec<FileKind>,
}

/// The data directory and how to write into it.
#[derive(Debug)]
pub(crate) struct Disk {
    dir: PathBuf,
    scope: Scope,
    #[cfg(test)]
    pub(crate) faults: std::sync::Mutex<Faults>,
}

impl Disk {
    pub(crate) fn new(dir: &Path, scope: Scope) -> Self {
        Disk {
            dir: dir.to_path_buf(),
            scope,
            #[cfg(test)]
            faults: std::sync::Mutex::new(Faults::default()),
        }
    }

    pub(crate) fn path(&self, kind: FileKind) -> PathBuf {
        self.dir.join(kind.file_name())
    }

    #[cfg(test)]
    fn before_commit(&self, kind: FileKind) -> Result<(), StoreError> {
        let mut f = self
            .faults
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let crash = StoreError::Io {
            file: Some(kind),
            kind: std::io::ErrorKind::Other,
            code: None,
        };
        if f.crashed {
            return Err(crash);
        }
        match f.remaining {
            Some(0) => {
                f.crashed = true;
                return Err(crash);
            }
            Some(n) => f.remaining = Some(n - 1),
            None => {}
        }
        f.committed.push(kind);
        Ok(())
    }

    #[cfg(not(test))]
    fn before_commit(&self, _kind: FileKind) -> Result<(), StoreError> {
        Ok(())
    }

    /// Reads a plain file of at most `max` bytes.
    pub(crate) fn read_plain(&self, kind: FileKind, max: usize) -> Result<PlainRead, StoreError> {
        let file = match File::open(self.path(kind)) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(PlainRead::Missing),
            Err(e) => return Err(StoreError::io(Some(kind), &e)),
        };
        let mut buf = Vec::new();
        file.take(max as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| StoreError::io(Some(kind), &e))?;
        if buf.len() > max {
            return Ok(PlainRead::TooLarge);
        }
        Ok(PlainRead::Bytes(buf))
    }

    /// Atomically replaces a plain file.
    pub(crate) fn write_plain(&self, kind: FileKind, bytes: &[u8]) -> Result<(), StoreError> {
        self.before_commit(kind)?;
        write_atomic(&self.path(kind), bytes).map_err(|e| StoreError::io(Some(kind), &e))
    }

    /// Reads and decrypts a sealed file.
    pub(crate) fn read_sealed(&self, kind: FileKind) -> Result<SealedRead, StoreError> {
        match sealed::open_file(&self.path(kind), Some(entropy(kind))) {
            Ok(u) => Ok(SealedRead::Plain(u.secret)),
            Err(e) => match e.kind() {
                qz_winsys::ErrorKind::NotFound => Ok(SealedRead::Missing),
                qz_winsys::ErrorKind::Corrupt | qz_winsys::ErrorKind::LimitExceeded => {
                    Ok(SealedRead::Corrupt)
                }
                qz_winsys::ErrorKind::KeyUnavailable => Ok(SealedRead::KeyUnavailable),
                other => Err(StoreError::Crypto {
                    file: kind,
                    kind: other,
                }),
            },
        }
    }

    /// Seals `plain` and atomically replaces the file (through `qz_winsys::sealed` only).
    pub(crate) fn write_sealed(&self, kind: FileKind, plain: &[u8]) -> Result<(), StoreError> {
        if plain.len() > sealed::MAX_PLAINTEXT_LEN {
            return Err(StoreError::limit(format!(
                "{}超过大小上限",
                kind.description()
            )));
        }
        self.before_commit(kind)?;
        sealed::seal_to_file(&self.path(kind), plain, self.scope, Some(entropy(kind))).map_err(
            |e| StoreError::Crypto {
                file: kind,
                kind: e.kind(),
            },
        )
    }

    /// Renames a file aside as `<name>.<reason>-<UTC stamp>[-n]`; never replaces an existing
    /// file. Returns the new file name (no directory).
    pub(crate) fn preserve(
        &self,
        kind: FileKind,
        reason: &str,
        at: Timestamp,
    ) -> Result<String, StoreError> {
        let base = format!("{}.{reason}-{}", kind.file_name(), file_stamp(at));
        for n in 0u32..100 {
            let name = if n == 0 {
                base.clone()
            } else {
                format!("{base}-{n}")
            };
            let target = self.dir.join(&name);
            match fs::symlink_metadata(&target) {
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(StoreError::io(Some(kind), &e)),
            }
            return fs::rename(self.path(kind), &target)
                .map(|()| name)
                .map_err(|e| StoreError::io(Some(kind), &e));
        }
        Err(StoreError::Io {
            file: Some(kind),
            kind: std::io::ErrorKind::AlreadyExists,
            code: None,
        })
    }

    /// Removes temporary files left behind by an interrupted write. Recognition is delegated to
    /// `qz_winsys::sealed::is_temp_file_name`; plain files are written under the same names
    /// (a test checks that). Best effort.
    pub(crate) fn remove_stale_temps(&self) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let ours = FileKind::ALL
                .iter()
                .any(|k| sealed::is_temp_file_name(&name, std::ffi::OsStr::new(k.file_name())));
            if ours && entry.file_type().is_ok_and(|t| t.is_file()) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Writes to a new temporary file next to `path`, flushes it to disk, then renames it over
/// `path` (`MoveFileExW` with replace). Readers see the old or the new file, never a mix.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(temp_name(name, std::process::id(), n));
    let result = (|| {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Name of the temporary file for `target`, in the form `qz_winsys::sealed` uses, so that
/// `sealed::is_temp_file_name` recognises leftovers of plain files too.
fn temp_name(target: &std::ffi::OsStr, pid: u32, n: u64) -> std::ffi::OsString {
    let mut name = std::ffi::OsString::from(".");
    name.push(target);
    name.push(format!(".{pid}-{n}.tmp"));
    name
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn plain_temp_names_are_recognised_by_sealed() {
        for kind in FileKind::ALL {
            let target = OsStr::new(kind.file_name());
            let name = temp_name(target, 4242, 7);
            assert!(sealed::is_temp_file_name(&name, target), "{kind:?}");
            assert!(!sealed::is_temp_file_name(&name, OsStr::new("other.json")));
        }
    }
}
