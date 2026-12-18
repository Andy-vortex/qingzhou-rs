//! Diagnostics packages prepared in the service's own directory, registered under a random id
//! with their size and SHA-256, readable in chunks, removed when they expire.
//!
//! Only registered packages are ever read; the interface never names a path.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Most packages kept at once (older ones are removed).
pub(crate) const MAX_EXPORTS: usize = 4;

/// One prepared package.
#[derive(Debug, Clone)]
pub(crate) struct Export {
    pub id: String,
    pub path: PathBuf,
    pub size: u64,
    pub expires_at: i64,
}

/// The registry.
#[derive(Debug, Default)]
pub(crate) struct Exports {
    items: Vec<Export>,
}

impl Exports {
    /// Registers a package; removes expired and surplus ones (files included).
    pub fn insert(&mut self, export: Export, now: i64) {
        self.sweep(now);
        self.items.push(export);
        while self.items.len() > MAX_EXPORTS {
            let old = self.items.remove(0);
            let _ = std::fs::remove_file(&old.path);
        }
    }

    /// A live package.
    pub fn get(&mut self, id: &str, now: i64) -> Option<Export> {
        self.sweep(now);
        self.items.iter().find(|e| e.id == id).cloned()
    }

    /// Removes expired packages and their files.
    pub fn sweep(&mut self, now: i64) {
        let (keep, gone): (Vec<Export>, Vec<Export>) = std::mem::take(&mut self.items)
            .into_iter()
            .partition(|e| e.expires_at > now);
        for e in gone {
            let _ = std::fs::remove_file(&e.path);
        }
        self.items = keep;
    }

    /// Removes every package (shutdown).
    pub fn clear(&mut self) {
        for e in std::mem::take(&mut self.items) {
            let _ = std::fs::remove_file(&e.path);
        }
    }
}

/// SHA-256 and size of a file, as lowercase hex.
pub(crate) fn hash_file(path: &Path) -> std::io::Result<(String, u64)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n).unwrap_or_default());
        size = size.saturating_add(n as u64);
    }
    let digest = hasher.finalize();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    Ok((hex, size))
}

/// Reads up to `max` bytes at `offset`.
pub(crate) fn read_chunk(path: &Path, offset: u64, max: usize) -> std::io::Result<Vec<u8>> {
    let mut file = std::fs::File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut out = Vec::with_capacity(max.min(1024 * 1024));
    file.take(max as u64).read_to_end(&mut out)?;
    Ok(out)
}

/// Removes everything left in the export directory by an earlier run (nothing there is
/// registered any more).
pub(crate) fn purge_dir(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            let _ = std::fs::remove_file(&path);
        }
    }
}
