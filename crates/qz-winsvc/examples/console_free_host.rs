//! Exercises the graceful-stop path a real service uses (host without a console).
//!
//! Started by the integration tests with `DETACHED_PROCESS`, so it has no console, exactly like a
//! process started by the service control manager. It supervises `fake_core`, stops it with
//! Ctrl+Break through the attach-console route and writes the outcome to a result file.
//!
//! Usage: `console_free_host <single|stress> <fake_core.exe> <result-file>`
//!
//! * `single`: start one core, wait until ready, stop it gracefully.
//! * `stress`: repeatedly start and gracefully stop cores while, concurrently, running fake
//!   cores to completion (like `version` / `check`); then verify that every stop was graceful,
//!   every core ran in `Own` console mode, every short run produced its output, the host still
//!   has no console, and no child of this host is left running.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use qz_winsvc::{
    ConsoleMode, CoreCommand, CoreError, CoreExit, CoreSupervisor, ExitKind, StopOptions,
    SupervisorOptions, process_has_console, sha256_file,
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const STOP_ROUNDS: usize = 15;
const RUN_ROUNDS: usize = 40;

fn command(core: &Path, args: &[&str]) -> CoreCommand {
    CoreCommand {
        expected_sha256: sha256_file(core).unwrap(),
        working_dir: core.parent().unwrap().to_path_buf(),
        program: core.to_path_buf(),
        args: args.iter().map(OsString::from).collect(),
    }
}

fn supervisor() -> CoreSupervisor {
    CoreSupervisor::new(SupervisorOptions {
        ready_marker: Some("fake core started".into()),
        ..SupervisorOptions::default()
    })
}

fn stop_options() -> StopOptions {
    StopOptions {
        graceful_timeout: Duration::from_secs(10),
        kill_timeout: Duration::from_secs(5),
    }
}

/// Starts one core, waits until it is ready, stops it. Returns (console mode, exit, lines).
async fn start_and_stop(core: &Path) -> Result<(ConsoleMode, CoreExit, Vec<String>), CoreError> {
    let mut proc = supervisor()
        .start(
            &command(core, &["--ready", "--wait-signal"]),
            Zeroizing::new(b"{}".to_vec()),
            &CancellationToken::new(),
        )
        .await?;
    let mut logs = proc.take_logs().unwrap();
    proc.wait_ready(Duration::from_secs(30)).await?;
    let exit = proc.stop(stop_options()).await?;
    let mut lines = Vec::new();
    while let Ok(event) = logs.try_recv() {
        lines.push(format!("{event:?}"));
    }
    Ok((proc.console_mode(), exit, lines))
}

async fn single(core: &Path) -> String {
    let result = start_and_stop(core).await;
    let lines = match &result {
        Ok((_, _, lines)) => lines.clone(),
        Err(_) => Vec::new(),
    };
    format!(
        "has_console={}\nresult={:?}\nlines={lines:?}\n",
        process_has_console(),
        result.map(|(mode, exit, _)| (mode, exit))
    )
}

async fn stress(core: PathBuf) -> String {
    let stopper = {
        let core = core.clone();
        tokio::spawn(async move {
            let mut failures = Vec::new();
            for round in 0..STOP_ROUNDS {
                match start_and_stop(&core).await {
                    Ok((ConsoleMode::Own, exit, lines))
                        if exit.kind == ExitKind::Requested { graceful: true }
                            && exit.code == 0
                            && lines.iter().any(|l| l.contains("got ctrl-break")) => {}
                    other => failures.push(format!("stop round {round}: {other:?}")),
                }
            }
            failures
        })
    };
    let runner = {
        let core = core.clone();
        tokio::spawn(async move {
            let mut failures = Vec::new();
            for round in 0..RUN_ROUNDS {
                let text = format!("run-{round}");
                let out = supervisor()
                    .run_to_completion(
                        &command(&core, &["--out", &text, "--exit", "0"]),
                        Zeroizing::new(Vec::new()),
                        Duration::from_secs(30),
                        &CancellationToken::new(),
                    )
                    .await;
                match out {
                    Ok(o) if o.exit_code == 0 && o.stdout == vec![text.clone()] => {}
                    other => failures.push(format!("run round {round}: {other:?}")),
                }
            }
            failures
        })
    };
    let mut failures = stopper.await.unwrap();
    failures.extend(runner.await.unwrap());

    // Every child of this host must be gone (all were waited for or stopped above).
    let me = std::process::id();
    let leftovers = qz_winsvc::foreign::find_processes_by_image_name("fake_core.exe", &[])
        .unwrap()
        .into_iter()
        .filter(|p| p.parent_pid == me)
        .count();
    format!(
        "has_console={}\nstop_rounds={STOP_ROUNDS}\nrun_rounds={RUN_ROUNDS}\nfailures={}\nleftover_children={leftovers}\ndetails={failures:?}\n",
        process_has_console(),
        failures.len(),
    )
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let mode = args.next().unwrap().into_string().unwrap();
    let core = PathBuf::from(args.next().unwrap());
    let result_file = PathBuf::from(args.next().unwrap());
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let report = rt.block_on(async {
        match mode.as_str() {
            "single" => single(&core).await,
            "stress" => stress(core.clone()).await,
            other => panic!("unknown mode {other}"),
        }
    });
    std::fs::write(result_file, report).unwrap();
}
