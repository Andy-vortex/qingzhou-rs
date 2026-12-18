//! A stand-in for the real core, used by the supervisor tests. It never touches the network.
//!
//! It reads all of stdin first (like `sing-box run -c stdin`) unless `--no-stdin` is given, then
//! executes its arguments in order:
//!
//! * `--echo-stdin`      print `stdin-len=<n>` and `stdin=<content>`
//! * `--ready`           print `fake core started`
//! * `--out <text>` / `--err <text>`  print a line to stdout / stderr
//! * `--flood <n>`       print n numbered lines to stdout as fast as possible
//! * `--long <n>`        print one line of n `x` characters
//! * `--sleep <ms>`      sleep
//! * `--exit <code>`     exit with that code now
//! * `--crash`           abort the process
//! * `--wait-signal`     wait for Ctrl+Break, print `got ctrl-break`, exit 0
//! * `--hang`            ignore Ctrl+Break and sleep forever
//! * `--write-pid <file>`  write this process's PID to the file (atomically)
//! * `--spawn-child <pidfile>`  start a hanging copy of itself that writes its PID to the file once
//!   its Ctrl+Break handler is installed, and wait for that file
//!
//! The Ctrl+Break handler is installed first thing in `main`, before any argument is processed.
//!
//! Without an explicit exit, it exits 0 after the last argument.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static BREAK: AtomicBool = AtomicBool::new(false);
static SWALLOW: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn handler(ctrl: u32) -> windows_sys::core::BOOL {
    use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT};
    if ctrl == CTRL_BREAK_EVENT || ctrl == CTRL_C_EVENT {
        BREAK.store(true, Ordering::SeqCst);
        1
    } else {
        i32::from(SWALLOW.load(Ordering::SeqCst))
    }
}

fn main() {
    // SAFETY: registering a valid handler function for the lifetime of the process.
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(handler), 1);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut stdin = Vec::new();
    if !args.iter().any(|a| a == "--no-stdin") {
        std::io::stdin().read_to_end(&mut stdin).unwrap();
    }
    let out = std::io::stdout();
    let mut out = out.lock();
    let mut i = 0;
    let next = |i: &mut usize| -> String {
        *i += 1;
        args.get(*i).cloned().unwrap_or_default()
    };
    while i < args.len() {
        match args[i].as_str() {
            "--no-stdin" => {}
            "--write-pid" => {
                // Written to a temporary name and renamed, so readers never see a partial file.
                let file = next(&mut i);
                let tmp = format!("{file}.tmp");
                std::fs::write(&tmp, std::process::id().to_string()).unwrap();
                std::fs::rename(&tmp, &file).unwrap();
            }
            "--echo-stdin" => {
                writeln!(out, "stdin-len={}", stdin.len()).unwrap();
                writeln!(out, "stdin={}", String::from_utf8_lossy(&stdin)).unwrap();
            }
            "--ready" => writeln!(out, "fake core started").unwrap(),
            "--out" => writeln!(out, "{}", next(&mut i)).unwrap(),
            "--err" => eprintln!("{}", next(&mut i)),
            "--flood" => {
                let n: u64 = next(&mut i).parse().unwrap();
                for k in 0..n {
                    if writeln!(out, "flood line {k}").is_err() {
                        break;
                    }
                }
            }
            "--long" => {
                let n: usize = next(&mut i).parse().unwrap();
                writeln!(out, "{}", "x".repeat(n)).unwrap();
            }
            "--sleep" => {
                let ms: u64 = next(&mut i).parse().unwrap();
                out.flush().unwrap();
                std::thread::sleep(Duration::from_millis(ms));
            }
            "--exit" => {
                let code: i32 = next(&mut i).parse().unwrap();
                out.flush().unwrap();
                std::process::exit(code);
            }
            "--crash" => {
                out.flush().unwrap();
                std::process::abort();
            }
            "--wait-signal" => {
                out.flush().unwrap();
                while !BREAK.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(10));
                }
                writeln!(out, "got ctrl-break").unwrap();
                out.flush().unwrap();
                std::process::exit(0);
            }
            "--hang" => {
                SWALLOW.store(true, Ordering::SeqCst);
                out.flush().unwrap();
                loop {
                    std::thread::sleep(Duration::from_secs(3600));
                }
            }
            "--spawn-child" => {
                let pidfile = next(&mut i);
                // Deliberately not waited for: the test checks that the supervisor's job object
                // kills this grandchild.
                #[allow(clippy::zombie_processes)]
                let _child = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--no-stdin", "--write-pid", &pidfile, "--hang"])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .unwrap();
                // The grandchild writes the file itself, after its Ctrl+Break handler is in
                // place; only then is it safe for the test to signal the group.
                let deadline = std::time::Instant::now() + Duration::from_secs(60);
                while !std::path::Path::new(&pidfile).exists() {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "grandchild never got ready"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            other => panic!("unknown argument {other}"),
        }
        i += 1;
    }
    out.flush().unwrap();
}
