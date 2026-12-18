//! Helpers shared by the unit tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// A temporary directory unique per call (`qz-winsvc-<kind>-<pid>-<name>-<seq>` under the
/// system temp directory). Removed when dropped; kept if the test is panicking, with its path
/// printed so a failure can be inspected.
pub(crate) struct ScratchDir(PathBuf);

impl ScratchDir {
    pub(crate) fn new(kind: &str, name: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "qz-winsvc-{kind}-{}-{name}-{seq}",
            std::process::id()
        ));
        // create_dir, not create_dir_all: never silently share an existing directory.
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("test failed; kept scratch directory {}", self.0.display());
        } else if let Err(e) = std::fs::remove_dir_all(&self.0) {
            eprintln!(
                "could not remove scratch directory {}: {e}",
                self.0.display()
            );
        }
    }
}
