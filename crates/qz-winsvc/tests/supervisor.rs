//! Supervisor tests against the fake core (examples/fake_core.rs). No real core is started.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::time::{Duration, Instant};

use qz_winsvc::supervisor::FORCED_EXIT_CODE;
use qz_winsvc::{
    CoreError, CoreSupervisor, ExitKind, IntegrityError, LogEvent, Sha256Digest, StopOptions,
    SupervisorOptions,
};
use support::{Watched, example, fake_core, scratch};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

fn options() -> SupervisorOptions {
    SupervisorOptions {
        ready_marker: Some("fake core started".into()),
        early_exit_window: Duration::from_millis(300),
        ..SupervisorOptions::default()
    }
}

fn config(text: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(text.as_bytes().to_vec())
}

fn quick_stop() -> StopOptions {
    StopOptions {
        graceful_timeout: Duration::from_secs(30),
        kill_timeout: Duration::from_secs(10),
    }
}

async fn collect(rx: &mut mpsc::Receiver<LogEvent>) -> Vec<LogEvent> {
    let mut out = Vec::new();
    while let Ok(Some(e)) = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
        out.push(e);
    }
    out
}

fn texts(events: &[LogEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            LogEvent::Line(l) => Some(l.text.clone()),
            LogEvent::Dropped { .. } => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn config_goes_through_stdin_and_graceful_stop_works() {
    let sup = CoreSupervisor::new(options());
    let cmd = fake_core(&["--echo-stdin", "--ready", "--wait-signal"]);
    let mut core = sup
        .start(
            &cmd,
            config(r#"{"log":{"level":"info"}}"#),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let _watch = Watched::open(core.pid());
    let mut logs = core.take_logs().unwrap();
    core.wait_ready(Duration::from_secs(60)).await.unwrap();
    assert!(core.is_ready());
    let exit = core.stop(quick_stop()).await.unwrap();
    assert_eq!(
        exit.kind,
        ExitKind::Requested { graceful: true },
        "{exit:?}"
    );
    assert_eq!(exit.code, 0);
    let lines = texts(&collect(&mut logs).await);
    assert!(lines.contains(&"stdin-len=24".to_string()), "{lines:?}");
    assert!(
        lines.contains(&r#"stdin={"log":{"level":"info"}}"#.to_string()),
        "{lines:?}"
    );
    assert!(lines.contains(&"got ctrl-break".to_string()), "{lines:?}");
    eprintln!("console mode used: {:?}", core.console_mode());
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_hash_is_refused_before_anything_runs() {
    let sup = CoreSupervisor::new(options());
    let mut cmd = fake_core(&["--ready"]);
    cmd.expected_sha256 = Sha256Digest([7; 32]);
    let err = sup
        .start(&cmd, config("{}"), &CancellationToken::new())
        .await
        .unwrap_err();
    assert!(
        matches!(err, CoreError::Integrity(IntegrityError::Mismatch { .. })),
        "{err:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn quick_exit_is_a_start_failure_with_tail() {
    let sup = CoreSupervisor::new(options());
    let cmd = fake_core(&["--err", "FATAL bad config", "--exit", "3"]);
    let exit = match sup
        .start(&cmd, config("{}"), &CancellationToken::new())
        .await
    {
        Ok(core) => core.wait().await,
        Err(CoreError::Exited(exit)) => exit,
        Err(e) => panic!("unexpected {e:?}"),
    };
    assert_eq!(exit.kind, ExitKind::StartFailed);
    assert_eq!(exit.code, 3);
    assert!(
        exit.tail.iter().any(|l| l == "FATAL bad config"),
        "{exit:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn exit_after_start_is_reported_with_code() {
    let sup = CoreSupervisor::new(options());
    let cmd = fake_core(&["--ready", "--sleep", "700", "--exit", "7"]);
    let core = sup
        .start(&cmd, config("{}"), &CancellationToken::new())
        .await
        .unwrap();
    core.wait_ready(Duration::from_secs(60)).await.unwrap();
    let exit = core.wait().await;
    assert_eq!(exit.kind, ExitKind::Exited);
    assert_eq!(exit.code, 7);
    assert!(exit.runtime >= Duration::from_millis(600));
}

#[tokio::test(flavor = "multi_thread")]
async fn exit_before_ready_marker_is_a_start_failure_even_if_late() {
    let sup = CoreSupervisor::new(options());
    let cmd = fake_core(&["--sleep", "600", "--exit", "1"]);
    let core = sup
        .start(&cmd, config("{}"), &CancellationToken::new())
        .await
        .unwrap();
    match core.wait_ready(Duration::from_secs(60)).await {
        Err(CoreError::Exited(exit)) => {
            assert_eq!(exit.kind, ExitKind::StartFailed);
            assert_eq!(exit.code, 1);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn crash_is_reported() {
    let sup = CoreSupervisor::new(options());
    let cmd = fake_core(&["--ready", "--sleep", "500", "--crash"]);
    let core = sup
        .start(&cmd, config("{}"), &CancellationToken::new())
        .await
        .unwrap();
    let exit = core.wait().await;
    assert_eq!(exit.kind, ExitKind::Exited);
    assert_ne!(exit.code, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn hung_core_is_terminated_within_bound() {
    let sup = CoreSupervisor::new(options());
    let cmd = fake_core(&["--ready", "--hang"]);
    let core = sup
        .start(&cmd, config("{}"), &CancellationToken::new())
        .await
        .unwrap();
    let watch = Watched::open(core.pid());
    core.wait_ready(Duration::from_secs(60)).await.unwrap();
    let started = Instant::now();
    let exit = core
        .stop(StopOptions {
            graceful_timeout: Duration::from_millis(500),
            kill_timeout: Duration::from_secs(5),
        })
        .await
        .unwrap();
    assert_eq!(exit.kind, ExitKind::Requested { graceful: false });
    assert_eq!(exit.code, FORCED_EXIT_CODE);
    assert!(started.elapsed() < Duration::from_secs(20));
    assert!(watch.exits_within(Duration::ZERO));
}

#[tokio::test(flavor = "multi_thread")]
async fn flood_does_not_block_core_or_grow_memory() {
    let sup = CoreSupervisor::new(SupervisorOptions {
        log_capacity: 16,
        ..options()
    });
    let cmd = fake_core(&["--flood", "50000", "--ready", "--wait-signal"]);
    let mut core = sup
        .start(&cmd, config("{}"), &CancellationToken::new())
        .await
        .unwrap();
    let _watch = Watched::open(core.pid());
    let mut logs = core.take_logs().unwrap();
    // Nobody reads the logs while the core floods; it must still get to "ready".
    core.wait_ready(Duration::from_secs(120)).await.unwrap();
    let exit = core.stop(quick_stop()).await.unwrap();
    assert_eq!(exit.kind, ExitKind::Requested { graceful: true });
    assert!(
        exit.dropped_lines > 10_000,
        "drops are counted: {}",
        exit.dropped_lines
    );
    // Nothing has been read yet, so this is everything that was buffered for the consumer.
    // (Counting what `collect` returns would not test the bound: on a loaded machine the output
    // reader may still be draining the pipe after `stop`'s bounded drain wait, and it refills
    // the channel as `collect` empties it.)
    assert!(
        logs.len() <= 16,
        "queued lines are bounded by the channel capacity: {}",
        logs.len()
    );
    let events = collect(&mut logs).await;
    // The first lines got through; everything after the channel filled up was counted.
    assert!(texts(&events).first().is_some_and(|l| l == "flood line 0"));
}

#[tokio::test(flavor = "multi_thread")]
async fn long_lines_are_truncated() {
    let sup = CoreSupervisor::new(SupervisorOptions {
        max_line_len: 1024,
        ..options()
    });
    let cmd = fake_core(&["--long", "200000", "--ready", "--exit", "0"]);
    let mut core = sup
        .start(&cmd, config("{}"), &CancellationToken::new())
        .await
        .unwrap();
    let mut logs = core.take_logs().unwrap();
    core.wait().await;
    let events = collect(&mut logs).await;
    let long = events
        .iter()
        .find_map(|e| match e {
            LogEvent::Line(l) if l.truncated => Some(l.clone()),
            _ => None,
        })
        .expect("truncated line");
    assert_eq!(long.text.len(), 1024);
    assert!(texts(&events).contains(&"fake core started".to_string()));
}

#[tokio::test(flavor = "multi_thread")]
async fn descendants_die_with_the_core() {
    let dir = scratch("child");
    let pidfile = dir.join("child.pid");
    let sup = CoreSupervisor::new(options());
    let cmd = fake_core(&[
        "--spawn-child",
        pidfile.to_str().unwrap(),
        "--ready",
        "--wait-signal",
    ]);
    let core = sup
        .start(&cmd, config("{}"), &CancellationToken::new())
        .await
        .unwrap();
    core.wait_ready(Duration::from_secs(60)).await.unwrap();
    let child_pid: u32 = std::fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let child = Watched::open(child_pid);
    let exit = core.stop(quick_stop()).await.unwrap();
    assert_eq!(exit.kind, ExitKind::Requested { graceful: true });
    // The grandchild ignored Ctrl+Break; it survives the graceful stop of its parent…
    assert!(!child.exits_within(Duration::from_millis(200)));
    // …until the supervisor releases the job.
    drop(core);
    assert!(
        child.exits_within(Duration::from_secs(30)),
        "job must kill descendants"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dropping_the_handle_kills_the_core() {
    let sup = CoreSupervisor::new(options());
    let cmd = fake_core(&["--ready", "--hang"]);
    let core = sup
        .start(&cmd, config("{}"), &CancellationToken::new())
        .await
        .unwrap();
    let watch = Watched::open(core.pid());
    drop(core);
    assert!(watch.exits_within(Duration::from_secs(30)));
}

#[tokio::test(flavor = "multi_thread")]
async fn stdin_that_is_never_read_times_out() {
    let sup = CoreSupervisor::new(SupervisorOptions {
        stdin_timeout: Duration::from_millis(400),
        ..options()
    });
    let cmd = fake_core(&["--no-stdin", "--hang"]);
    let big = Zeroizing::new(vec![b'x'; 4 * 1024 * 1024]);
    let err = sup
        .start(&cmd, big, &CancellationToken::new())
        .await
        .unwrap_err();
    // Only the error kind is asserted, not the total wall time. What the supervisor promises is
    // that the *configuration write* is bounded by `stdin_timeout`: `StdinTimeout` can only come
    // from that timer, and a write that hung would never return at all. The total time of
    // `start` also includes hashing the executable and creating the process, which under full
    // CPU load can take arbitrarily long and is deliberately not bounded by this test (the
    // session engine applies its own start-phase timeout).
    assert!(matches!(err, CoreError::StdinTimeout), "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn cancellation_is_honoured() {
    let sup = CoreSupervisor::new(options());
    let cancel = CancellationToken::new();
    cancel.cancel();
    let err = sup
        .start(&fake_core(&["--ready"]), config("{}"), &cancel)
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Cancelled));

    // Cancel while the config write is blocked.
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        trigger.cancel();
    });
    let big = Zeroizing::new(vec![b'x'; 4 * 1024 * 1024]);
    let err = sup
        .start(&fake_core(&["--no-stdin", "--hang"]), big, &cancel)
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Cancelled), "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn ready_timeout() {
    let sup = CoreSupervisor::new(options());
    let core = sup
        .start(
            &fake_core(&["--hang"]),
            config("{}"),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let err = core
        .wait_ready(Duration::from_millis(300))
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::ReadyTimeout));
    core.kill_now();
    let exit = core.wait().await;
    assert_eq!(exit.kind, ExitKind::Requested { graceful: false });
}

#[tokio::test(flavor = "multi_thread")]
async fn run_to_completion_collects_output() {
    let sup = CoreSupervisor::new(options());
    let out = sup
        .run_to_completion(
            &fake_core(&["--out", "hello", "--err", "world", "--exit", "5"]),
            config("{}"),
            Duration::from_secs(60),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out.exit_code, 5);
    assert_eq!(out.stdout, vec!["hello"]);
    assert_eq!(out.stderr, vec!["world"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn run_to_completion_times_out_on_hang() {
    let sup = CoreSupervisor::new(options());
    let started = Instant::now();
    let err = sup
        .run_to_completion(
            &fake_core(&["--hang"]),
            config("{}"),
            Duration::from_millis(500),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Timeout), "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(20));
}

#[tokio::test(flavor = "multi_thread")]
async fn other_cores_are_reported_not_killed() {
    let sup = CoreSupervisor::new(options());
    let core = sup
        .start(
            &fake_core(&["--ready", "--hang"]),
            config("{}"),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let pid = core.pid();
    let found = qz_winsvc::foreign::find_processes_by_image_name("FAKE_CORE.exe", &[]).unwrap();
    assert!(found.iter().any(|p| p.pid == pid));
    let excluded =
        qz_winsvc::foreign::find_processes_by_image_name("fake_core.exe", &[pid]).unwrap();
    assert!(excluded.iter().all(|p| p.pid != pid));
    assert!(!core.has_exited(), "detection must not touch the process");
}

/// Runs `console_free_host <mode>` detached (no console, like a service) and returns its report.
fn run_console_free_host(mode: &str) -> String {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    let dir = scratch(&format!("detached-{mode}"));
    let result = dir.join("result.txt");
    // The host's stderr (panic messages included) goes to a file for diagnosis.
    let stderr_path = dir.join("host-stderr.txt");
    let stderr_file = std::fs::File::create(&stderr_path).unwrap();
    let mut host = std::process::Command::new(example("console_free_host"))
        .arg(mode)
        .arg(example("fake_core"))
        .arg(&result)
        .creation_flags(DETACHED_PROCESS)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(stderr_file))
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(180);
    let status = loop {
        if let Some(status) = host.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() > deadline {
            // Kill by handle (this child only); its job takes the fake core with it.
            host.kill().unwrap();
            host.wait().unwrap();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    if !status.is_some_and(|s| s.success()) {
        let what = match status {
            None => "timed out after 180 s and was terminated".to_string(),
            Some(s) => format!(
                "exited with code {:#010x}",
                s.code().map(|c| c as u32).unwrap_or_default()
            ),
        };
        panic!(
            "console_free_host {mode} {what}\n--- host stderr ---\n{}\n--- partial result ---\n{}\n--- dir {} ---",
            std::fs::read_to_string(&stderr_path).unwrap_or_else(|e| format!("<unreadable: {e}>")),
            std::fs::read_to_string(&result).unwrap_or_else(|e| format!("<none: {e}>")),
            dir.display()
        );
    }
    // `dir` (the scratch guard) is dropped after this read, removing the directory.
    std::fs::read_to_string(&result).unwrap()
}

/// The service path: a host without a console stops the core via the attach-console route.
#[test]
fn graceful_stop_from_a_console_less_host() {
    let report = run_console_free_host("single");
    assert!(report.contains("has_console=false"), "{report}");
    assert!(report.contains("Own"), "{report}");
    assert!(report.contains("Requested { graceful: true }"), "{report}");
    assert!(report.contains("got ctrl-break"), "{report}");
}

/// Service path under concurrency: graceful stops (attach → signal → detach) interleaved with
/// short runs (spawns). Spawning and signalling share one lock, so every core must still be in
/// `Own` mode, every stop graceful, every run complete, and nothing left running.
#[test]
fn concurrent_stop_and_short_runs_from_a_console_less_host() {
    let report = run_console_free_host("stress");
    assert!(report.contains("has_console=false"), "{report}");
    assert!(report.contains("failures=0\n"), "{report}");
    assert!(report.contains("leftover_children=0\n"), "{report}");
}

/// Same interleaving in a host that has a console (shared-console path).
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_stop_and_short_runs_in_process() {
    let stopper = tokio::spawn(async {
        let sup = CoreSupervisor::new(options());
        let mut pids = Vec::new();
        for _ in 0..10 {
            let core = sup
                .start(
                    &fake_core(&["--ready", "--wait-signal"]),
                    config("{}"),
                    &CancellationToken::new(),
                )
                .await
                .unwrap();
            pids.push(Watched::open(core.pid()));
            core.wait_ready(Duration::from_secs(120)).await.unwrap();
            let exit = core.stop(quick_stop()).await.unwrap();
            assert_eq!(
                exit.kind,
                ExitKind::Requested { graceful: true },
                "{exit:?}"
            );
            assert_eq!(exit.code, 0);
        }
        pids
    });
    let runner = tokio::spawn(async {
        let sup = CoreSupervisor::new(options());
        for i in 0..30 {
            let text = format!("run-{i}");
            let out = sup
                .run_to_completion(
                    &fake_core(&["--out", &text, "--exit", "0"]),
                    config(""),
                    Duration::from_secs(30),
                    &CancellationToken::new(),
                )
                .await
                .unwrap();
            assert_eq!(out.exit_code, 0);
            assert_eq!(out.stdout, vec![text]);
        }
    });
    let pids = stopper.await.unwrap();
    runner.await.unwrap();
    for p in &pids {
        assert!(p.exits_within(Duration::ZERO), "stopped cores are gone");
    }
}
