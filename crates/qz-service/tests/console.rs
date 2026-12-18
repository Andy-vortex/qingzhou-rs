//! The console self-test (`QingzhouService.exe self-test`), with fake parts: nothing real is
//! started or queried.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::*;
use qz_proto::{SelfTestCheck, SelfTestOutcome};
use qz_service::console::{self, ConsoleCommand, ConsoleEnv, ServiceState};

#[test]
fn the_command_line_is_read() {
    let exe = "QingzhouService.exe";
    assert_eq!(console::parse_args([exe]), ConsoleCommand::Service);
    assert_eq!(
        console::parse_args([exe, "--console"]),
        ConsoleCommand::Service
    );
    assert_eq!(
        console::parse_args([exe, "self-test"]),
        ConsoleCommand::SelfTest { out: None }
    );
    assert_eq!(
        console::parse_args([exe, "self-test", "--out", "D:\\报告.txt"]),
        ConsoleCommand::SelfTest {
            out: Some(PathBuf::from("D:\\报告.txt"))
        }
    );
    assert!(matches!(
        console::parse_args([exe, "self-test", "--out"]),
        ConsoleCommand::Usage(_)
    ));
    assert!(matches!(
        console::parse_args([exe, "self-test", "--now"]),
        ConsoleCommand::Usage(_)
    ));
}

fn env(world: &Arc<World>, dir: &std::path::Path, service: ServiceState) -> ConsoleEnv {
    let deps = deps(world);
    let rules = dir.join("rules");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(rules.join("geoip-cn.srs"), fake_rule_set(1)).unwrap();
    std::fs::write(rules.join("geosite-cn.srs"), fake_rule_set(2)).unwrap();
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    ConsoleEnv {
        runner: deps.runner,
        install: deps.install,
        foreign: deps.foreign,
        other_vpn: deps.other_vpn,
        rules_dir: rules,
        data_dir: Some(data),
        service: Arc::new(move || service.clone()),
    }
}

fn temp_dir() -> PathBuf {
    // The clock alone is not enough: tests running at the same instant got the same directory.
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "qz-service-it-console-{}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_check_passes_and_the_report_is_written() {
    let world = World::new();
    let dir = temp_dir();
    let env = env(&world, &dir, ServiceState::Running(4321));
    let items = console::run_checks(&env).await;
    let checks: Vec<SelfTestCheck> = items.iter().map(|i| i.check).collect();
    assert_eq!(
        checks,
        vec![
            SelfTestCheck::InstallDir,
            SelfTestCheck::CoreFile,
            SelfTestCheck::CoreVersion,
            SelfTestCheck::Config,
            SelfTestCheck::RuleSets,
            SelfTestCheck::DataDir,
            SelfTestCheck::ForeignCore,
            SelfTestCheck::OtherVpn,
            SelfTestCheck::Service,
        ]
    );
    assert!(
        items.iter().all(|i| i.outcome == SelfTestOutcome::Passed),
        "{items:?}"
    );
    // Only `version` and `check` were asked of the core; nothing was started.
    assert_eq!(world.starts.load(Ordering::SeqCst), 0);
    assert!(world.check_calls.load(Ordering::SeqCst) >= 2);
    let out = dir.join("报告").join("自检报告.txt");
    let code = console::run(&env, &out).await;
    assert_eq!(code, console::EXIT_PASSED);
    let bytes = std::fs::read(&out).unwrap();
    assert_eq!(&bytes[..3], &[0xEF, 0xBB, 0xBF]);
    let text = String::from_utf8(bytes[3..].to_vec()).unwrap();
    assert!(text.contains("结果：没有失败项"));
    assert!(text.contains("进程 4321"));
    let _ = std::fs::remove_dir_all(&dir);
}

fn core_file_summary(items: &[qz_proto::SelfTestItem]) -> String {
    let i = items
        .iter()
        .find(|i| i.check == SelfTestCheck::CoreFile)
        .unwrap();
    assert_eq!(i.outcome, SelfTestOutcome::Passed, "{i:?}");
    i.summary.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_core_file_pinned_to_the_release_is_said_to_match_it() {
    let world = World::new();
    world.core_released.store(true, Ordering::SeqCst);
    let dir = temp_dir();
    let env = env(&world, &dir, ServiceState::Running(4321));
    let items = console::run_checks(&env).await;
    assert_eq!(
        core_file_summary(&items),
        "网络核心文件存在，和这一版轻舟自带的一致。"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_development_build_says_there_is_nothing_to_compare_with() {
    let world = World::new();
    let dir = temp_dir();
    let env = env(&world, &dir, ServiceState::Running(4321));
    let items = console::run_checks(&env).await;
    assert_eq!(
        core_file_summary(&items),
        "网络核心文件存在；这是开发构建，没有可比对的校验值。"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failures_and_skipped_items_are_reported() {
    let world = World::new();
    world.foreign.store(true, Ordering::SeqCst);
    world.check_fails.store(true, Ordering::SeqCst);
    let dir = temp_dir();
    let mut env = env(&world, &dir, ServiceState::Stopped);
    env.data_dir = Some(dir.join("no-such-dir"));
    std::fs::remove_file(env.rules_dir.join("geosite-cn.srs")).unwrap();
    let items = console::run_checks(&env).await;
    let outcome = |c| items.iter().find(|i| i.check == c).unwrap().outcome;
    assert_eq!(outcome(SelfTestCheck::ForeignCore), SelfTestOutcome::Failed);
    assert_eq!(outcome(SelfTestCheck::Config), SelfTestOutcome::Failed);
    assert_eq!(outcome(SelfTestCheck::RuleSets), SelfTestOutcome::Failed);
    assert_eq!(outcome(SelfTestCheck::DataDir), SelfTestOutcome::Skipped);
    assert_eq!(outcome(SelfTestCheck::Service), SelfTestOutcome::Failed);
    let (text, code) = console::render_report(&items, "2026-12-17 12:00:00");
    assert_eq!(code, console::EXIT_FAILED);
    assert!(text.starts_with("轻舟自检报告（命令行） 2026-12-17 12:00:00"));
    assert!(text.contains("结果：4 项失败"));
    assert!(text.contains("失败  另有一个网络核心"));
    assert!(text.contains("跳过  还没有数据目录"));
    // An unsafe installation: the core is not asked at all.
    *world.install.lock().unwrap() = Some(unsafe_install());
    let calls = world.check_calls.load(Ordering::SeqCst);
    let versions = world.versions.load(Ordering::SeqCst);
    let items = console::run_checks(&env).await;
    assert_eq!(world.check_calls.load(Ordering::SeqCst), calls);
    assert_eq!(world.versions.load(Ordering::SeqCst), versions);
    assert!(
        items
            .iter()
            .any(|i| i.check == SelfTestCheck::InstallDir && i.outcome == SelfTestOutcome::Failed)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
