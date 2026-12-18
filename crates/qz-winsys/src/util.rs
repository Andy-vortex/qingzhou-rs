//! Small helpers shared by the wrappers.

use std::sync::mpsc;
use std::time::Duration;

use crate::error::{Error, ErrorKind, Result};

/// UTF-16 with a terminating NUL, for `PCWSTR` arguments.
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The part of a fixed-size UTF-16 buffer before the first NUL (the whole buffer if
/// there is none).
pub(crate) fn until_nul(buf: &[u16]) -> &[u16] {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    &buf[..end]
}

/// Runs `work` on a new named thread and waits up to `timeout` for its result.
///
/// On timeout the thread keeps running; its result is dropped when it eventually
/// finishes (so a resource it returns is released by that value's `Drop`).
pub(crate) fn run_with_timeout<T, F>(
    name: &str,
    timeout: Duration,
    op: &'static str,
    work: F,
) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            // If the caller already gave up, the value comes back inside the error and is
            // dropped here.
            let _ = tx.send(work());
        })
        .map_err(|e| Error::io(op, &e))?;
    rx.recv_timeout(timeout).map_err(|e| match e {
        mpsc::RecvTimeoutError::Timeout => Error::new(ErrorKind::TimedOut, op),
        // The worker ended without sending: it panicked.
        mpsc::RecvTimeoutError::Disconnected => Error::new(ErrorKind::Os, op),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_is_nul_terminated() {
        assert_eq!(wide("ab"), vec![97, 98, 0]);
        assert_eq!(wide(""), vec![0]);
    }

    #[test]
    fn until_nul_cuts() {
        assert_eq!(until_nul(&[1, 2, 0, 3]), &[1, 2]);
        assert_eq!(until_nul(&[1, 2]), &[1, 2]);
        assert_eq!(until_nul(&[0]), &[] as &[u16]);
    }

    #[test]
    fn run_with_timeout_returns_or_gives_up() {
        let v = run_with_timeout("t", Duration::from_secs(5), "op", || 7).unwrap();
        assert_eq!(v, 7);
        let e = run_with_timeout("t", Duration::from_millis(10), "op", || {
            std::thread::sleep(Duration::from_millis(300));
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TimedOut);
    }

    #[test]
    fn late_result_is_dropped_by_the_worker() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Debug)]
        struct Flag(Arc<AtomicBool>);
        impl Drop for Flag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let d = Arc::clone(&dropped);
        let e = run_with_timeout("t", Duration::from_millis(10), "op", move || {
            std::thread::sleep(Duration::from_millis(100));
            Flag(d)
        })
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TimedOut);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !dropped.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(dropped.load(Ordering::SeqCst));
    }
}
