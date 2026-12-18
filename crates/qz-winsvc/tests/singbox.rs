//! Optional checks against a real core binary: only `version` and `check` are ever run (never
//! `run`). Enabled by setting `QZ_TEST_SINGBOX` to the executable's path; skipped otherwise.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use qz_winsvc::{CoreCommand, CoreSupervisor, SupervisorOptions, sha256_file};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

fn command(args: &[&str]) -> Option<CoreCommand> {
    let path = PathBuf::from(std::env::var_os("QZ_TEST_SINGBOX")?);
    // Defence against accidents: this test only ever runs these two subcommands.
    assert!(matches!(args.first(), Some(&"version") | Some(&"check")));
    Some(CoreCommand {
        expected_sha256: sha256_file(&path).unwrap(),
        working_dir: std::env::temp_dir(),
        program: path,
        args: args.iter().map(OsString::from).collect(),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn real_core_version() {
    let Some(cmd) = command(&["version"]) else {
        eprintln!("skipped: QZ_TEST_SINGBOX not set");
        return;
    };
    let out = CoreSupervisor::new(SupervisorOptions::default())
        .run_to_completion(
            &cmd,
            Zeroizing::new(Vec::new()),
            Duration::from_secs(20),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(out.exit_code, 0, "{out:?}");
    assert!(
        out.stdout.iter().any(|l| l.starts_with("sing-box version")),
        "{out:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn real_core_check_via_stdin() {
    let Some(cmd) = command(&["check", "-c", "stdin"]) else {
        eprintln!("skipped: QZ_TEST_SINGBOX not set");
        return;
    };
    let sup = CoreSupervisor::new(SupervisorOptions::default());
    let ok = sup
        .run_to_completion(
            &cmd,
            Zeroizing::new(br#"{"log":{"level":"warn"}}"#.to_vec()),
            Duration::from_secs(20),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(ok.exit_code, 0, "{ok:?}");
    let bad = sup
        .run_to_completion(
            &cmd,
            Zeroizing::new(br#"{"outbounds":[{"type":"no-such-type"}]}"#.to_vec()),
            Duration::from_secs(20),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_ne!(bad.exit_code, 0, "{bad:?}");
    assert!(!bad.stderr.is_empty() || !bad.stdout.is_empty());
}
