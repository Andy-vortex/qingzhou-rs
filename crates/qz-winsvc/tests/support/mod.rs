//! Shared helpers for the integration tests.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use qz_winsvc::{CoreCommand, sha256_file};

/// Path of an example binary built by `cargo test` (`<target>/<profile>/examples/<name>.exe`).
/// The test executable lives somewhere below `<target>/<profile>` (the exact layout differs
/// between Cargo versions), so the nearest ancestor with a matching `examples` entry is used.
pub fn example(name: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let file = format!("{name}.exe");
    exe.ancestors()
        .map(|dir| dir.join("examples").join(&file))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| {
            panic!(
                "examples/{file} not found above {}; run through `cargo test`, which builds examples",
                exe.display()
            )
        })
}

/// A command running the fake core with the given arguments.
pub fn fake_core(args: &[&str]) -> CoreCommand {
    let program = example("fake_core");
    CoreCommand {
        expected_sha256: sha256_file(&program).unwrap(),
        working_dir: program.parent().unwrap().to_path_buf(),
        program,
        args: args.iter().map(OsString::from).collect(),
    }
}

/// A process handle opened by PID for observation; terminated on drop if still alive, so a test
/// failure never leaves a stray process. Only processes the test itself caused are opened.
pub struct Watched(std::os::windows::io::OwnedHandle);

impl Watched {
    pub fn open(pid: u32) -> Watched {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
        };
        // SAFETY: test helper; the handle is checked and owned.
        let h = unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        assert!(!h.is_null(), "cannot open pid {pid}");
        // SAFETY: valid handle we own.
        Watched(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(h) })
    }

    /// True if the process exits within `timeout`.
    pub fn exits_within(&self, timeout: Duration) -> bool {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        // SAFETY: valid process handle.
        unsafe {
            WaitForSingleObject(self.0.as_raw_handle(), timeout.as_millis() as u32) == WAIT_OBJECT_0
        }
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        use std::os::windows::io::AsRawHandle;
        if !self.exits_within(Duration::ZERO) {
            // SAFETY: valid handle with PROCESS_TERMINATE; this is a process the test started.
            unsafe {
                windows_sys::Win32::System::Threading::TerminateProcess(self.0.as_raw_handle(), 1);
            }
        }
    }
}

/// A scratch directory unique per call. The timestamp alone is not enough: the system clock
/// has 100 ns granularity, so two tests starting at the same moment used to get the same
/// directory (and one test's cleanup deleted the other's files). A per-process counter makes
/// every call distinct; the PID and timestamp keep separate test processes and reruns apart.
///
/// Removed when dropped; kept (and its path printed) when the test is panicking, so a failure
/// can be inspected.
pub fn scratch(name: &str) -> Scratch {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "qz-winsvc-it-{}-{}-{}-{}",
        name,
        std::process::id(),
        seq,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    // create_dir (not create_dir_all): fails loudly instead of sharing an existing directory.
    std::fs::create_dir(&dir).unwrap();
    Scratch(dir)
}

/// Guard returned by [`scratch`]; dereferences to the directory path.
pub struct Scratch(PathBuf);

impl std::ops::Deref for Scratch {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for Scratch {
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
