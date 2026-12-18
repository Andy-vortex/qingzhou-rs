//! Command-line parsing for the first instance and for arguments forwarded by a second launch.
//!
//! Forwarded arguments arrive over a window message that any process on the same desktop can
//! send, so they are bounded and only recognised flags have any effect.

/// Start without showing the main window (used by sign-in autostart).
pub const FLAG_HIDDEN: &str = "--hidden";

/// Sent only by an elevated launch of this program to the unelevated instance already running in
/// the same session: close this interface (the connection stays) so the elevated one can start.
/// See `handover`.
pub const FLAG_HAND_OVER: &str = "--hand-over-to-elevated";

/// For checking on a real machine: crash on purpose some time after starting (see
/// `crash_test`). Only for the launch that becomes the running instance; ignored when forwarded.
/// Deliberately not mentioned anywhere the user looks.
pub const FLAG_CRASH_TEST: &str = "--crash-test";

/// At most this many arguments are looked at; the rest are ignored.
pub const MAX_ARGS: usize = 32;
/// Longer arguments are ignored without being inspected further.
pub const MAX_ARG_LEN: usize = 256;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchOptions {
    pub hidden: bool,
    /// [`FLAG_HAND_OVER`] (only meaningful in forwarded arguments).
    pub hand_over: bool,
    /// [`FLAG_CRASH_TEST`] (only meaningful for this process's own launch).
    pub crash_test: bool,
    /// Number of arguments that were not understood (reported in the log only).
    pub ignored: usize,
}

/// Parses arguments *excluding* the program name.
pub fn parse<I, S>(args: I) -> LaunchOptions
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut options = LaunchOptions::default();
    for (index, arg) in args.into_iter().enumerate() {
        if index >= MAX_ARGS {
            options.ignored += 1;
            continue;
        }
        let arg = arg.as_ref();
        if arg.len() > MAX_ARG_LEN {
            options.ignored += 1;
            continue;
        }
        if arg.eq_ignore_ascii_case(FLAG_HIDDEN) {
            options.hidden = true;
        } else if arg.eq_ignore_ascii_case(FLAG_HAND_OVER) {
            options.hand_over = true;
        } else if arg.eq_ignore_ascii_case(FLAG_CRASH_TEST) {
            options.crash_test = true;
        } else {
            options.ignored += 1;
        }
    }
    options
}

/// What to do when another launch forwarded its arguments to this instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondLaunch {
    /// A user started the app again: bring the window up.
    ShowWindow,
    /// An autostart entry fired while we already run: nothing to do.
    Ignore,
    /// An elevated launch asks this unelevated interface to make room for it.
    HandOver,
}

/// `argv` is the full argument vector forwarded by the second instance, program name first.
pub fn second_launch(argv: &[String]) -> SecondLaunch {
    let options = parse(argv.iter().skip(1));
    if options.hand_over {
        SecondLaunch::HandOver
    } else if options.hidden {
        SecondLaunch::Ignore
    } else {
        SecondLaunch::ShowWindow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_means_visible() {
        assert_eq!(parse(Vec::<String>::new()), LaunchOptions::default());
    }

    #[test]
    fn hidden_flag_is_recognised_case_insensitively() {
        assert!(parse(["--hidden"]).hidden);
        assert!(parse(["--HIDDEN"]).hidden);
        assert!(!parse(["-hidden"]).hidden);
        assert!(!parse(["--hidden=1"]).hidden);
    }

    #[test]
    fn unknown_arguments_are_counted_and_ignored() {
        let options = parse(["--connect", "C:\\file.txt", "--hidden"]);
        assert!(options.hidden);
        assert_eq!(options.ignored, 2);
    }

    #[test]
    fn oversized_and_excess_arguments_are_ignored() {
        let long = format!("--hidden{}", "x".repeat(MAX_ARG_LEN));
        let options = parse([long.as_str()]);
        assert!(!options.hidden);
        assert_eq!(options.ignored, 1);

        let mut many: Vec<String> = vec!["junk".into(); MAX_ARGS];
        many.push("--hidden".into());
        let options = parse(&many);
        assert!(!options.hidden, "flags beyond MAX_ARGS must not count");
        assert_eq!(options.ignored, MAX_ARGS + 1);
    }

    #[test]
    fn second_launch_skips_program_name() {
        let argv = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(second_launch(&argv(&["qz.exe"])), SecondLaunch::ShowWindow);
        assert_eq!(second_launch(&[]), SecondLaunch::ShowWindow);
        assert_eq!(
            second_launch(&argv(&["qz.exe", "--hidden"])),
            SecondLaunch::Ignore
        );
        assert_eq!(
            second_launch(&argv(&["qz.exe", "--hidden", FLAG_HAND_OVER])),
            SecondLaunch::HandOver
        );
        // A forwarded crash test does nothing: the running instance just shows its window.
        assert!(parse([FLAG_CRASH_TEST]).crash_test);
        assert!(parse(["--CRASH-TEST"]).crash_test);
        assert!(!parse(["--crash-test=1"]).crash_test);
        assert_eq!(
            second_launch(&argv(&["qz.exe", FLAG_CRASH_TEST])),
            SecondLaunch::ShowWindow
        );
        assert_eq!(
            second_launch(&argv(&["qz.exe", "--hidden", FLAG_CRASH_TEST])),
            SecondLaunch::Ignore
        );
        // The program name itself is never interpreted as a flag.
        assert_eq!(
            second_launch(&argv(&["--hidden"])),
            SecondLaunch::ShowWindow
        );
    }
}
