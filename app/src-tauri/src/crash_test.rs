//! `--crash-test`: a real crash on purpose, for checking on a real machine that a crash is
//! written to `shell.log`, that Windows starts the interface again, and that the danger alert
//! comes back afterwards. Ending the process from Task Manager is no crash and shows none of it.
//!
//! - Only the launch that becomes the running instance acts on it: a launch forwarded to a
//!   running interface exits inside the single-instance plugin before the app is set up, and
//!   forwarded arguments ([`crate::cli::second_launch`]) and the hand-over message ignore it.
//! - It waits [`CRASH_DELAY`]: Windows restarts only a process that ran at least 60 seconds.
//! - It panics (so the crash hook writes its line to `shell.log`), then aborts: on Windows the
//!   abort is a fail-fast, which Windows Error Reporting handles as a crash and which therefore
//!   leads to the restart registered with `RegisterApplicationRestart`. A panic alone would end
//!   only this thread; the interface would go on.
//! - The restart command line never carries the flag (`sys::restart_registration` gives
//!   `--hidden` only), so the restarted interface does not crash again.

use std::time::Duration;

/// How long after the start the crash comes: past Windows's 60-second minimum for a restart.
pub const CRASH_DELAY: Duration = Duration::from_secs(70);

/// The panic message (it appears in the crash line of `shell.log`).
pub const CRASH_MESSAGE: &str = "crash test: crashing on purpose (started with --crash-test)";

/// The line written when the crash is scheduled.
pub fn announcement() -> String {
    format!(
        "crash test: the interface will crash on purpose in {} s (started with --crash-test)",
        CRASH_DELAY.as_secs()
    )
}

/// Starts the countdown on a thread of its own.
pub fn schedule() {
    log::warn!("{}", announcement());
    log::logger().flush();
    let spawned = std::thread::Builder::new()
        .name("crash-test".to_owned())
        .spawn(|| {
            std::thread::sleep(CRASH_DELAY);
            // The crash hook logs this panic; catching it keeps it from ending only this thread.
            let _ = std::panic::catch_unwind(|| std::panic::panic_any(CRASH_MESSAGE));
            std::process::abort();
        });
    if let Err(error) = spawned {
        log::warn!("crash test not started: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli;

    #[test]
    fn it_waits_long_enough_for_windows_to_restart_the_interface() {
        assert!(CRASH_DELAY > Duration::from_secs(60));
        assert_eq!(
            announcement(),
            "crash test: the interface will crash on purpose in 70 s (started with --crash-test)"
        );
    }

    #[test]
    fn the_restarted_interface_does_not_crash_again() {
        let (arguments, _) = crate::sys::restart_registration();
        assert!(!arguments.contains(cli::FLAG_CRASH_TEST), "{arguments}");
        assert!(!cli::parse(arguments.split_whitespace()).crash_test);
    }

    #[test]
    fn the_hand_over_message_does_not_carry_it() {
        let data = crate::handover::forwarded_data();
        assert!(!data.contains(cli::FLAG_CRASH_TEST));
    }

    #[test]
    fn the_crash_line_names_it() {
        let line = crate::logging::panic_line(Some(("src\\crash_test.rs", 1)), CRASH_MESSAGE, &[]);
        assert!(line.ends_with(CRASH_MESSAGE), "{line}");
    }
}
