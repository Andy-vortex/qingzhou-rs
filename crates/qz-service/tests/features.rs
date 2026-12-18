//! Routing suggestions and program-name checks, line parameters and fingerprints, and the
//! self-test.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::*;
use qz_proto::{
    ActivityKind, ErrorCode, Event, ImportConfirmation, ImportSource, Level, LineParam,
    LineParamKey, LineParamsUpdate, ProgramLine, Request, Response, RoutingUpdate,
    SecretReplacement, SecretSlotName, SecretText, SelfTestCheck, SelfTestOutcome, Stage,
    SuggestionKind,
};
use qz_service::deps::ProgramPlace;

/// The RFC 7748 X25519 test vector (Alice), as WireGuard writes keys.
const RFC_PRIVATE: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
const RFC_PUBLIC: &str = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";
/// Fingerprints as the earlier version computed them (C#: SHA-256 over the UTF-8 text, first
/// four bytes as lower-case hex), worked out independently of this code.
const FP_PASSWORD_ONE: &str = "91916d5f";
const NEW_PASSWORD: &str = "fake-password-new-8901";
const FP_NEW_PASSWORD: &str = "f48cb40b";

fn wireguard_conf() -> String {
    format!(
        "[Interface]\nPrivateKey = {RFC_PRIVATE}\nAddress = 10.66.0.2/32\nMTU = 1420\n\n[Peer]\nPublicKey = dGVzdC1vbmx5LWZha2Utd2ctcHVibGljLWtleS0wMDI=\nEndpoint = 203.0.113.20:51820\nAllowedIPs = 0.0.0.0/0\n"
    )
}

async fn routing(c: &mut Client) -> qz_proto::Routing {
    match c.ok(Request::GetRouting).await {
        Response::Routing { routing } => routing,
        other => panic!("{other:?}"),
    }
}

async fn suggestions(c: &mut Client) -> Vec<qz_proto::RoutingSuggestion> {
    match c.ok(Request::GetRoutingSuggestions).await {
        Response::RoutingSuggestions { suggestions, .. } => suggestions,
        other => panic!("{other:?}"),
    }
}

async fn set_direct(c: &mut Client, direct: &[&str]) -> Result<Response, qz_proto::ErrorInfo> {
    c.request(Request::SetRouting(RoutingUpdate {
        base_revision: None,
        direct_programs: direct.iter().map(|s| (*s).to_owned()).collect(),
        program_lines: vec![],
    }))
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn awesun_is_suggested_until_it_is_listed_and_never_added_by_itself() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    assert!(suggestions(&mut c).await.is_empty());
    *h.world.awesun.lock().unwrap() = Some(vec![
        "AweSun.exe".to_owned(),
        "awesun_guard.exe".to_owned(),
        // A second spelling of the same name cannot go on the list twice.
        "awesun.exe".to_owned(),
    ]);
    let s = suggestions(&mut c).await;
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].kind, SuggestionKind::Awesun);
    assert_eq!(s[0].programs, vec!["AweSun.exe", "awesun_guard.exe"]);
    // Only suggested: the routing is unchanged.
    assert!(routing(&mut c).await.direct_programs.is_empty());
    // One of the two listed: the other is still suggested.
    *h.world.running.lock().unwrap() = vec![("AweSun.exe".to_owned(), ProgramPlace::Local)];
    set_direct(&mut c, &["AweSun.exe"]).await.unwrap();
    let s = suggestions(&mut c).await;
    assert_eq!(s[0].programs, vec!["awesun_guard.exe"]);
    set_direct(&mut c, &["AweSun.exe", "awesun_guard.exe"])
        .await
        .unwrap();
    assert!(suggestions(&mut c).await.is_empty());
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_are_spelled_as_the_running_program_before_each_start() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let r = c.import_text(&link_one()).await;
    c.ok(Request::SelectLine {
        line_id: r.added[0].clone(),
    })
    .await;
    *h.world.running.lock().unwrap() = vec![
        ("Tool.EXE".to_owned(), ProgramPlace::Local),
        ("Editor.exe".to_owned(), ProgramPlace::Local),
    ];
    c.ok(Request::SetRouting(RoutingUpdate {
        base_revision: None,
        direct_programs: vec!["tool.exe".to_owned()],
        program_lines: vec![ProgramLine {
            program: "editor.exe".to_owned(),
            line_id: r.added[0].clone(),
        }],
    }))
    .await;
    c.events.clear();
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    c.wait_event("routing corrected", |e| {
        matches!(e, Event::RoutingChanged { routing } if routing.direct_programs == ["Tool.EXE"])
    })
    .await;
    let now = routing(&mut c).await;
    assert_eq!(now.direct_programs, vec!["Tool.EXE"]);
    assert_eq!(now.program_lines[0].program, "Editor.exe");
    let config =
        String::from_utf8(h.world.configs.lock().unwrap().last().cloned().unwrap()).unwrap();
    assert!(config.contains("\"Tool.EXE\"") && config.contains("\"Editor.exe\""));
    wait_activity_text(
        &mut c,
        ActivityKind::SettingsChanged,
        "已把“tool.exe”改成“Tool.EXE”，与正在运行的程序一致",
    )
    .await;
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn program_locations_are_checked_when_added_and_before_each_start() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    *h.world.running.lock().unwrap() = vec![
        ("sysutil.exe".to_owned(), ProgramPlace::Windows),
        ("netutil.exe".to_owned(), ProgramPlace::Network),
        ("local.exe".to_owned(), ProgramPlace::Local),
    ];
    // Running from the Windows directory or a network location: refused, with the reason.
    for (name, place) in [("sysutil.exe", "Windows 目录"), ("netutil.exe", "网络位置")] {
        let e = set_direct(&mut c, &[name]).await.unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument);
        assert!(
            e.message.contains(name) && e.message.contains(place),
            "{}",
            e.message
        );
    }
    // Not running: accepted, marked as not checked; running from a local disk: checked.
    set_direct(&mut c, &["later.exe", "local.exe"])
        .await
        .unwrap();
    let r = routing(&mut c).await;
    assert_eq!(r.unchecked_programs, vec!["later.exe"]);

    // Before a start: "later.exe" now runs from a network location and is left out this time,
    // with an alert; it is still on the list.
    *h.world.running.lock().unwrap() = vec![
        ("later.exe".to_owned(), ProgramPlace::Network),
        ("local.exe".to_owned(), ProgramPlace::Local),
    ];
    let line = c.import_text(&link_one()).await;
    c.ok(Request::SelectLine {
        line_id: line.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let alert = c
        .wait_event(
            "skipped",
            |e| matches!(e, Event::Alert { alert } if alert.code == "PROGRAM_SKIPPED"),
        )
        .await;
    let Event::Alert { alert } = alert else {
        panic!()
    };
    assert_eq!(alert.level, Level::Warn);
    assert!(alert.message.contains("later.exe") && alert.message.contains("网络位置"));
    assert!(alert.line_id.is_none());
    let config =
        String::from_utf8(h.world.configs.lock().unwrap().last().cloned().unwrap()).unwrap();
    assert!(!config.contains("later.exe") && config.contains("local.exe"));
    assert!(
        routing(&mut c)
            .await
            .direct_programs
            .contains(&"later.exe".to_owned())
    );

    // Seen running from a local disk at the next start: checked from then on.
    c.ok(Request::Disconnect).await;
    *h.world.running.lock().unwrap() = vec![("later.exe".to_owned(), ProgramPlace::Local)];
    c.ok(Request::Connect).await;
    c.wait_status("connected again", |s| s.stage == Stage::Connected)
        .await;
    c.wait_event(
        "checked",
        |e| matches!(e, Event::RoutingChanged { routing } if routing.unchecked_programs.is_empty()),
    )
    .await;
    h.stop().await;
}

async fn params(c: &mut Client, line: &qz_proto::LineId) -> qz_proto::LineParams {
    match c
        .ok(Request::GetLineParams {
            line_id: line.clone(),
        })
        .await
    {
        Response::LineParams { params } => params,
        other => panic!("{other:?}"),
    }
}

async fn fingerprints(c: &mut Client, line: &qz_proto::LineId) -> qz_proto::LineFingerprints {
    match c
        .ok(Request::GetLineFingerprints {
            line_id: line.clone(),
        })
        .await
    {
        Response::LineFingerprints { fingerprints } => fingerprints,
        other => panic!("{other:?}"),
    }
}

fn value(p: &qz_proto::LineParams, key: LineParamKey) -> String {
    p.params
        .iter()
        .find(|x| x.key == key)
        .map(|x| x.value.clone())
        .unwrap_or_else(|| panic!("no {key:?}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fingerprints_match_the_earlier_version_and_wireguard_gives_its_public_key() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let trojan = c.import_text(&link_one()).await.added[0].clone();
    let f = fingerprints(&mut c, &trojan).await;
    assert_eq!(f.secrets.len(), 1);
    assert_eq!(f.secrets[0].slot, SecretSlotName::Password);
    assert_eq!(f.secrets[0].fingerprint, FP_PASSWORD_ONE);
    assert_eq!(f.wireguard_public_key, None);
    let wg = c.import_text(&wireguard_conf()).await.added[0].clone();
    let f = fingerprints(&mut c, &wg).await;
    assert_eq!(f.secrets[0].slot, SecretSlotName::PrivateKey);
    assert_eq!(f.wireguard_public_key.as_deref(), Some(RFC_PUBLIC));
    // Never in the line list, events or logs.
    let seen = c.seen.join("\n");
    assert_eq!(seen.matches(FP_PASSWORD_ONE).count(), 1);
    let logs = std::fs::read_dir(h.data().join("logs"))
        .unwrap()
        .flatten()
        .map(|e| std::fs::read_to_string(e.path()).unwrap_or_default())
        .collect::<String>();
    assert!(!logs.contains(FP_PASSWORD_ONE) && !logs.contains(RFC_PUBLIC));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn line_parameters_are_changed_with_the_import_checks() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let id = c.import_text(&link_one()).await.added[0].clone();
    let p = params(&mut c, &id).await;
    assert!(p.editable && p.locked_reason.is_none());
    assert_eq!(p.protocol, "trojan");
    assert_eq!(value(&p, LineParamKey::Server), "203.0.113.10");
    assert_eq!(value(&p, LineParamKey::Port), "443");
    assert_eq!(value(&p, LineParamKey::ServerName), "line-one.example.com");
    assert_eq!(value(&p, LineParamKey::CertCheck), "system");
    assert!(p.secrets.iter().all(|s| s.set));
    assert!(!format!("{p:?}").contains(PASSWORD_ONE));

    // A port and a new password; the core checked the result.
    let checks = h.world.check_calls.load(Ordering::SeqCst);
    let Response::LineParams { params: p } = c
        .ok(Request::SetLineParams(LineParamsUpdate {
            line_id: id.clone(),
            params: vec![LineParam {
                key: LineParamKey::Port,
                value: "8443".to_owned(),
            }],
            secrets: vec![SecretReplacement {
                slot: SecretSlotName::Password,
                value: SecretText::new(NEW_PASSWORD),
            }],
        }))
        .await
    else {
        panic!()
    };
    assert_eq!(value(&p, LineParamKey::Port), "8443");
    assert!(h.world.check_calls.load(Ordering::SeqCst) > checks);
    assert_eq!(
        fingerprints(&mut c, &id).await.secrets[0].fingerprint,
        FP_NEW_PASSWORD
    );
    let list = c.lines().await;
    assert_eq!(list.lines.len(), 1);
    assert_eq!(list.lines[0].name, "LineOne");
    wait_activity_text(
        &mut c,
        ActivityKind::LinesChanged,
        "已修改线路“LineOne”的参数",
    )
    .await;

    // Invalid values are refused and change nothing.
    for (key, bad) in [
        (LineParamKey::Port, "70000"),
        (LineParamKey::Server, "127.0.0.1"),
        (LineParamKey::CertCheck, "insecure"),
        (LineParamKey::Mtu, "1400"),
    ] {
        let e = c
            .request(Request::SetLineParams(LineParamsUpdate {
                line_id: id.clone(),
                params: vec![LineParam {
                    key,
                    value: bad.to_owned(),
                }],
                secrets: vec![],
            }))
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument, "{key:?}");
        assert_eq!(
            value(&params(&mut c, &id).await, LineParamKey::Port),
            "8443"
        );
    }
    // The core refusing it changes nothing either.
    h.world.check_fails.store(true, Ordering::SeqCst);
    let e = c
        .request(Request::SetLineParams(LineParamsUpdate {
            line_id: id.clone(),
            params: vec![LineParam {
                key: LineParamKey::Port,
                value: "9443".to_owned(),
            }],
            secrets: vec![],
        }))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    assert_eq!(e.message, "网络核心不接受改动后的线路，没有保存。");
    assert!(e.detail.is_some());
    h.world.check_fails.store(false, Ordering::SeqCst);
    assert_eq!(
        value(&params(&mut c, &id).await, LineParamKey::Port),
        "8443"
    );

    // Changed into a copy of another line: refused.
    let two = c.import_text(&link_two()).await.added[0].clone();
    let e = c
        .request(Request::SetLineParams(LineParamsUpdate {
            line_id: two,
            params: vec![
                LineParam {
                    key: LineParamKey::Server,
                    value: "203.0.113.10".to_owned(),
                },
                LineParam {
                    key: LineParamKey::Port,
                    value: "8443".to_owned(),
                },
                LineParam {
                    key: LineParamKey::ServerName,
                    value: "line-one.example.com".to_owned(),
                },
            ],
            secrets: vec![],
        }))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Conflict);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lines_from_a_subscription_cannot_be_changed() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    *h.world.subscription.lock().unwrap() = Some(Ok(link_one().into_bytes()));
    let Response::ImportPreview { preview } = c
        .ok(Request::PreviewImport {
            source: ImportSource::Subscription {
                url: SecretText::new(sub_url()),
                name: None,
            },
        })
        .await
    else {
        panic!()
    };
    let Response::ImportResult { result } = c
        .ok(Request::ConfirmImport(ImportConfirmation {
            preview_id: preview.preview_id,
            accept: vec![0],
            allow_insecure: vec![],
            group_name: None,
        }))
        .await
    else {
        panic!()
    };
    let id = result.added[0].clone();
    let p = params(&mut c, &id).await;
    assert!(!p.editable);
    assert!(p.locked_reason.unwrap().contains("订阅"));
    let e = c
        .request(Request::SetLineParams(LineParamsUpdate {
            line_id: id,
            params: vec![LineParam {
                key: LineParamKey::Port,
                value: "8443".to_owned(),
            }],
            secrets: vec![],
        }))
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::SubscriptionLine);
    h.stop().await;
}

async fn self_test(c: &mut Client) -> qz_proto::SelfTestReport {
    match c.ok(Request::RunSelfTest).await {
        Response::SelfTest { report } => report,
        other => panic!("{other:?}"),
    }
}

fn outcome(r: &qz_proto::SelfTestReport, check: SelfTestCheck) -> SelfTestOutcome {
    r.items
        .iter()
        .find(|i| i.check == check)
        .map(|i| i.outcome)
        .unwrap_or_else(|| panic!("no {check:?}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_self_test_only_reads_and_reports_every_check() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    // No line yet: the configuration check is skipped.
    let starts_before = h.world.starts.load(Ordering::SeqCst);
    let r = self_test(&mut c).await;
    assert_eq!(r.items.len(), 14);
    assert!(r.passed, "{r:?}");
    // Not connected: the trial run started the core twice with a loopback-only configuration,
    // the exit check once with one it cannot load.
    assert_eq!(
        outcome(&r, SelfTestCheck::CoreTrialRun),
        SelfTestOutcome::Passed
    );
    assert_eq!(
        outcome(&r, SelfTestCheck::CoreCrash),
        SelfTestOutcome::Passed
    );
    assert_eq!(
        outcome(&r, SelfTestCheck::CoreTamper),
        SelfTestOutcome::Passed
    );
    assert_eq!(h.world.starts.load(Ordering::SeqCst), starts_before + 3);
    assert_eq!(h.world.trial_connections.load(Ordering::SeqCst), 2);
    for config in h.world.started_configs.lock().unwrap().iter() {
        let text = String::from_utf8(config.clone()).unwrap();
        assert!(!text.contains("\"tun\""), "no virtual adapter");
        assert!(text.contains("\"listen\":\"127.0.0.1\""));
    }
    assert!(
        h.world
            .cores
            .lock()
            .unwrap()
            .iter()
            .all(|c| c.exit.borrow().is_some()),
        "stopped"
    );
    h.world.open_connections.lock().unwrap().clear();
    assert_eq!(
        outcome(&r, SelfTestCheck::Connectivity),
        SelfTestOutcome::Passed
    );
    assert_eq!(
        outcome(&r, SelfTestCheck::Programs),
        SelfTestOutcome::Passed
    );
    // The DNS cache is never flushed by the self-test.
    assert_eq!(h.world.flushes.load(Ordering::SeqCst), 0);
    assert_eq!(outcome(&r, SelfTestCheck::Config), SelfTestOutcome::Skipped);
    assert_eq!(
        outcome(&r, SelfTestCheck::CoreVersion),
        SelfTestOutcome::Passed
    );
    assert_eq!(
        outcome(&r, SelfTestCheck::RuleSets),
        SelfTestOutcome::Passed
    );
    assert_eq!(outcome(&r, SelfTestCheck::DataDir), SelfTestOutcome::Passed);

    // Connected: the test runs alongside and leaves the connection alone.
    let id = c.import_text(&link_one()).await.added[0].clone();
    c.ok(Request::SelectLine { line_id: id }).await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let starts = h.world.starts.load(Ordering::SeqCst);
    let r = self_test(&mut c).await;
    assert!(r.passed, "{r:?}");
    assert_eq!(outcome(&r, SelfTestCheck::Config), SelfTestOutcome::Passed);
    // Connected: no trial run.
    assert_eq!(
        outcome(&r, SelfTestCheck::CoreTrialRun),
        SelfTestOutcome::Skipped
    );
    assert_eq!(h.world.starts.load(Ordering::SeqCst), starts);
    assert_eq!(c.status().await.stage, Stage::Connected);

    // Problems are reported per check.
    h.world.core_tampered.store(true, Ordering::SeqCst);
    h.world.check_fails.store(true, Ordering::SeqCst);
    h.world.foreign.store(true, Ordering::SeqCst);
    let r = self_test(&mut c).await;
    assert!(!r.passed);
    assert_eq!(
        outcome(&r, SelfTestCheck::CoreFile),
        SelfTestOutcome::Failed
    );
    assert_eq!(outcome(&r, SelfTestCheck::Config), SelfTestOutcome::Failed);
    assert_eq!(
        outcome(&r, SelfTestCheck::ForeignCore),
        SelfTestOutcome::Failed
    );
    h.world.foreign.store(false, Ordering::SeqCst);
    h.world.check_fails.store(false, Ordering::SeqCst);

    // The last result goes into the diagnostics package.
    let Response::DiagnosticsExported { export } =
        c.ok(Request::ExportDiagnostics { ui_log: None }).await
    else {
        panic!()
    };
    let file = std::fs::read_dir(h.data().join("exports"))
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy() == export.file_name)
        .unwrap();
    let bytes = std::fs::read(file.path()).unwrap();
    assert!(bytes.windows(14).any(|w| w == b"self-test.json"));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_core_check_does_not_hold_up_the_rest_of_the_test() {
    // Lines whose servers do not resolve are left out of the test configuration; the test
    // still finishes and reports.
    let h = Harness::start_with(|cfg| cfg.resolve_timeout = Duration::from_millis(200)).await;
    let mut c = h.client().await;
    c.import_text(&format!(
        "trojan://{PASSWORD_ONE}@gone.example.net:443?sni=gone.example.net#Gone"
    ))
    .await;
    let r = self_test(&mut c).await;
    assert_eq!(outcome(&r, SelfTestCheck::Config), SelfTestOutcome::Failed);
    let item = r
        .items
        .iter()
        .find(|i| i.check == SelfTestCheck::Config)
        .unwrap();
    assert!(!item.details.is_empty());
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_line_in_use_takes_effect_at_the_next_connection_or_reconnect() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let id = c.import_text(&link_one()).await.added[0].clone();
    // Not connected: the plain record.
    c.ok(Request::SetLineParams(LineParamsUpdate {
        line_id: id.clone(),
        params: vec![LineParam {
            key: LineParamKey::Port,
            value: "8443".to_owned(),
        }],
        secrets: vec![],
    }))
    .await;
    let idle = activity_messages(&mut c, ActivityKind::LinesChanged).await;
    assert!(
        idle.iter().any(|m| m == "已修改线路“LineOne”的参数"),
        "{idle:?}"
    );

    // Connected: the running configuration keeps the old port, and the record says when the
    // change applies.
    c.ok(Request::SelectLine {
        line_id: id.clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let starts = h.world.starts.load(Ordering::SeqCst);
    c.ok(Request::SetLineParams(LineParamsUpdate {
        line_id: id.clone(),
        params: vec![LineParam {
            key: LineParamKey::Port,
            value: "9443".to_owned(),
        }],
        secrets: vec![],
    }))
    .await;
    wait_activity_text(
        &mut c,
        ActivityKind::LinesChanged,
        "已修改线路“LineOne”的参数，下次连接或重新连接时生效",
    )
    .await;
    assert_eq!(h.world.starts.load(Ordering::SeqCst), starts, "no reload");
    assert_eq!(c.status().await.stage, Stage::Connected);

    // An automatic reconnect after the connection broke builds a new configuration: it has
    // the new parameters (the configuration checked for the change itself does not count).
    let before_crash = h.world.configs.lock().unwrap().len();
    h.world.crash();
    c.wait_status("restarting", |s| s.stage == Stage::Restarting)
        .await;
    c.wait_status("reconnected", |s| s.stage == Stage::Connected)
        .await;
    assert!(h.world.starts.load(Ordering::SeqCst) > starts);
    let configs = h.world.configs.lock().unwrap().clone();
    assert!(
        configs.len() > before_crash,
        "the reconnect built no configuration"
    );
    let config = String::from_utf8(configs.last().cloned().unwrap()).unwrap();
    assert!(
        config.contains("9443"),
        "the reconnect used the old parameters"
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switching_to_a_changed_loaded_line_rebuilds_the_configuration() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let (a, b) = c.connect_two().await;
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 1);
    // `b` is loaded behind the selector with port 443; the user changes it to 8443.
    c.ok(Request::SetLineParams(LineParamsUpdate {
        line_id: b.clone(),
        params: vec![LineParam {
            key: LineParamKey::Port,
            value: "8443".to_owned(),
        }],
        secrets: vec![],
    }))
    .await;
    // Switching to it does not select the stale copy: the configuration is rebuilt (a restart
    // switch), and the new one has the new port.
    let before = h.world.configs.lock().unwrap().len();
    c.ok(Request::SelectLine { line_id: b.clone() }).await;
    c.wait_status("on b", |s| {
        s.stage == Stage::Connected && s.active_line.as_ref() == Some(&b)
    })
    .await;
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 2, "not a hot switch");
    assert_ne!(
        h.world.selected.lock().unwrap().as_deref(),
        Some(b.as_str()),
        "the controller did not select the stale copy"
    );
    let configs = h.world.configs.lock().unwrap().clone();
    assert!(configs.len() > before);
    let config = String::from_utf8(configs.last().cloned().unwrap()).unwrap();
    assert!(
        config.contains("8443"),
        "the rebuilt configuration has the new port"
    );
    wait_activity_text(&mut c, ActivityKind::LineSwitched, "").await;

    // A line that was not changed is still switched to seamlessly.
    c.ok(Request::SelectLine { line_id: a.clone() }).await;
    c.wait_status("on a", |s| {
        s.stage == Stage::Connected && s.active_line.as_ref() == Some(&a)
    })
    .await;
    assert_eq!(h.world.starts.load(Ordering::SeqCst), 2, "a hot switch");
    assert_eq!(
        h.world.selected.lock().unwrap().as_deref(),
        Some(a.as_str())
    );
    h.stop().await;
}

fn program_state(r: &qz_proto::Routing, program: &str) -> qz_proto::ProgramLineState {
    r.program_line_states
        .iter()
        .find(|s| s.program == program)
        .cloned()
        .unwrap_or_else(|| panic!("no state for {program}: {r:?}"))
}

async fn blocked_alert(c: &mut Client) -> qz_proto::Alert {
    match c
        .wait_event(
            "program blocked",
            |e| matches!(e, Event::Alert { alert } if alert.code == "PROGRAM_BLOCKED"),
        )
        .await
    {
        Event::Alert { alert } => alert,
        _ => unreachable!(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_program_cut_off_because_its_line_cannot_be_used_is_reported() {
    let mut h = Harness::start().await;
    let mut c = h.client().await;
    let main = c.import_text(&link_one()).await.added[0].clone();
    let pinned = c.import_text(&link_two()).await.added[0].clone();
    let nowhere = c
        .import_text(&format!(
            "trojan://{PASSWORD_THREE}@nowhere.example.net:443?sni=nowhere.example.net#Nowhere"
        ))
        .await
        .added[0]
        .clone();
    c.ok(Request::SetRouting(RoutingUpdate {
        base_revision: None,
        direct_programs: vec![],
        program_lines: vec![
            ProgramLine {
                program: "pinned.exe".to_owned(),
                line_id: pinned.clone(),
            },
            ProgramLine {
                program: "lonely.exe".to_owned(),
                line_id: nowhere.clone(),
            },
        ],
    }))
    .await;
    c.ok(Request::SelectLine {
        line_id: main.clone(),
    })
    .await;

    // A server name that does not resolve: one alert naming the program and the line.
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let alert = blocked_alert(&mut c).await;
    assert_eq!(alert.level, Level::Warn);
    assert_eq!(
        alert.message,
        "“lonely.exe”指定走的线路“Nowhere”现在用不了（服务器域名解析不了），这个程序暂时不能联网。"
    );
    assert_eq!(alert.line_id.as_ref(), Some(&nowhere));
    let r = routing(&mut c).await;
    assert_eq!(
        program_state(&r, "lonely.exe").status,
        qz_proto::ProgramLineStatus::Unavailable
    );
    assert_eq!(
        program_state(&r, "lonely.exe").reason.as_deref(),
        Some("服务器域名解析不了")
    );
    assert_eq!(
        program_state(&r, "pinned.exe").status,
        qz_proto::ProgramLineStatus::Usable
    );
    // The same content within the same connection is not alerted again (a reconnect rebuilds).
    c.events.clear();
    c.ok(Request::ReconnectNow).await;
    c.wait_status("reconnected", |s| s.stage == Stage::Connected)
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let again = drain_alerts(&mut c).await;
    assert!(
        !again.iter().any(|a| a.code == "PROGRAM_BLOCKED"),
        "{again:?}"
    );
    c.ok(Request::Disconnect).await;
    drop(c);

    // A line without its secrets (the secrets file lost): the line in use is imported again,
    // the pinned one stays without secrets. Both programs are named in one alert.
    h.restart_with(|data| {
        std::fs::remove_file(data.join("state").join("secrets.bin")).unwrap();
    })
    .await;
    let mut c = h.client().await;
    // The import gives the line its secrets back (the same line).
    let res = c.import_text(&link_one()).await;
    let main = res.added.first().or(res.updated.first()).cloned().unwrap();
    let r = routing(&mut c).await;
    assert_eq!(
        program_state(&r, "pinned.exe").reason.as_deref(),
        Some("线路缺少密钥")
    );
    c.ok(Request::SelectLine {
        line_id: main.clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected again", |s| s.stage == Stage::Connected)
        .await;
    let alert = blocked_alert(&mut c).await;
    assert!(
        alert
            .message
            .contains("“pinned.exe”（线路“LineTwo”：线路缺少密钥）"),
        "{}",
        alert.message
    );
    assert!(alert.message.contains("lonely.exe"));
    assert!(alert.line_id.is_none(), "two different lines");
    c.ok(Request::Disconnect).await;

    // A deleted line takes its program assignment with it: the program is no longer routed to
    // a line (so it is not cut off), and nothing is reported for it.
    c.ok(Request::DeleteLines {
        line_ids: vec![pinned.clone()],
    })
    .await;
    let r = routing(&mut c).await;
    assert!(r.program_lines.iter().all(|p| p.program != "pinned.exe"));
    assert!(
        r.program_line_states
            .iter()
            .all(|s| s.program != "pinned.exe")
    );
    h.stop().await;
}

/// Alerts received so far and within a short while.
async fn drain_alerts(c: &mut Client) -> Vec<qz_proto::Alert> {
    let mut out: Vec<qz_proto::Alert> = c
        .events
        .drain(..)
        .filter_map(|e| match e {
            Event::Alert { alert } => Some(alert),
            _ => None,
        })
        .collect();
    let until = tokio::time::Instant::now() + Duration::from_millis(300);
    while let Ok(Some(m)) = tokio::time::timeout_at(until, c.recv()).await {
        if let qz_proto::ServerMessage::Event {
            event: Event::Alert { alert },
        } = m
        {
            out.push(alert);
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_grace_period_of_a_followed_domain_can_be_set_per_line() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let id = c.import_text(&link_one()).await.added[0].clone();
    let set = |minutes: Option<u32>| Request::SetLineVerification {
        line_id: id.clone(),
        mode: qz_proto::LineVerifyMode::FollowDomain {
            domain: "home.example.net".to_owned(),
            grace_minutes: minutes,
        },
        via_relay: false,
    };
    let mode = |list: &qz_proto::LineList| list.lines[0].verification.mode.clone();
    // Not given: 10 minutes.
    let Response::Lines { list } = c.ok(set(None)).await else {
        panic!()
    };
    assert_eq!(
        mode(&list),
        qz_proto::LineVerifyMode::FollowDomain {
            domain: "home.example.net".to_owned(),
            grace_minutes: Some(10),
        }
    );
    let Response::Lines { list } = c.ok(set(Some(45))).await else {
        panic!()
    };
    assert_eq!(
        mode(&list),
        qz_proto::LineVerifyMode::FollowDomain {
            domain: "home.example.net".to_owned(),
            grace_minutes: Some(45),
        }
    );
    // Out of range: refused, the setting stays. (Sent without the client-side check, as a
    // misbehaving interface could.)
    for (n, bad) in [0u32, 1441].into_iter().enumerate() {
        let message = qz_proto::ClientMessage::Request {
            id: qz_proto::RequestId(9_000 + n as u32),
            request: set(Some(bad)),
        };
        c.send_raw(&serde_json::to_vec(&message).unwrap()).await;
        let (_, e) = c.next_failure().await;
        assert_eq!(e.code, ErrorCode::InvalidArgument, "{bad}");
    }
    assert_eq!(
        mode(&c.lines().await),
        qz_proto::LineVerifyMode::FollowDomain {
            domain: "home.example.net".to_owned(),
            grace_minutes: Some(45),
        }
    );
    h.stop().await;
}

fn lines_text(lines: serde_json::Value) -> String {
    serde_json::json!({ "format": "qingzhou-lines", "version": 1, "lines": lines }).to_string()
}

async fn preview_of(c: &mut Client, text: &str) -> qz_proto::ImportPreview {
    match c
        .ok(Request::PreviewImport {
            source: ImportSource::Text {
                text: SecretText::new(text),
            },
        })
        .await
    {
        Response::ImportPreview { preview } => preview,
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_line_text_carries_each_lines_settings_in_order() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let wg = format!(
        "[Interface]\nPrivateKey = {RFC_PRIVATE}\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = dGVzdC1vbmx5LWZha2Utd2ctcHVibGljLWtleS0wMDI=\nEndpoint = 203.0.113.42:51820\nAllowedIPs = 0.0.0.0/0\n"
    );
    let text = lines_text(serde_json::json!([
        {
            "link": link_two(),
            "name": "家里中转",
            "verification": { "type": "follow_domain", "domain": "home.example.net" },
            "grace_minutes": 15,
            "via_relay": true,
            "pinned": true,
            "a_field_from_a_newer_tool": 1
        },
        {
            "outbound": {
                "type": "trojan", "tag": "t", "server": "203.0.113.41", "server_port": 443,
                "password": "fake-password-out-0001",
                "tls": { "enabled": true, "server_name": "out.example.com" }
            },
            "verification": { "type": "fixed", "exits": ["198.51.100.7", "203.0.113.0/24"] }
        },
        { "link": wg }
    ]));
    let preview = preview_of(&mut c, &text).await;
    assert_eq!(preview.format, Some(qz_proto::ImportFormat::QingzhouLines));
    assert_eq!(preview.entries.len(), 3);
    assert!(
        preview.entries.iter().all(|e| e.rejection.is_none()),
        "{preview:?}"
    );
    assert_eq!(preview.entries[0].name.as_deref(), Some("家里中转"));
    let follow = qz_proto::LineVerifyMode::FollowDomain {
        domain: "home.example.net".to_owned(),
        grace_minutes: Some(15),
    };
    assert_eq!(
        preview.entries[0].settings,
        Some(qz_proto::ImportedSettings {
            verification: Some(follow.clone()),
            via_relay: Some(true),
            pinned: Some(true),
        })
    );
    assert!(preview.entries[2].settings.is_none());
    let Response::ImportResult { result } = c
        .ok(Request::ConfirmImport(ImportConfirmation {
            preview_id: preview.preview_id,
            accept: vec![0, 1, 2],
            allow_insecure: vec![],
            group_name: None,
        }))
        .await
    else {
        panic!()
    };
    assert_eq!(result.added.len(), 3);
    // Stored in the order of the text, with the settings of each line.
    let list = c.lines().await;
    let ids: Vec<_> = list.lines.iter().map(|l| l.id.clone()).collect();
    assert_eq!(ids, result.added);
    assert_eq!(list.lines[0].name, "家里中转");
    assert_eq!(list.lines[0].verification.mode, follow);
    assert!(list.lines[0].verification.via_relay);
    assert!(list.lines[0].pinned);
    assert_eq!(
        list.lines[1].verification.mode,
        qz_proto::LineVerifyMode::Fixed {
            exits: vec!["198.51.100.7".to_owned(), "203.0.113.0/24".to_owned()],
        }
    );
    assert!(!list.lines[1].verification.via_relay && !list.lines[1].pinned);
    assert_eq!(
        list.lines[2].verification.mode,
        qz_proto::LineVerifyMode::Learn
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_line_text_names_the_setting_that_is_wrong() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    // Ordinary text: no settings, as before.
    let plain = preview_of(&mut c, &link_one()).await;
    assert_eq!(plain.format, Some(qz_proto::ImportFormat::ShareLinks));
    assert!(plain.entries[0].settings.is_none());

    let text = lines_text(serde_json::json!([
        { "link": link_one(), "via_relay": "yes" },
        { "link": link_one(), "verification": { "type": "fixed", "exits": ["not-an-address"] } },
        { "link": link_one(), "verification": { "type": "follow_domain", "domain": "home.example.net" }, "grace_minutes": 0 },
        { "link": link_one(), "grace_minutes": 15 },
        { "link": link_one(), "outbound": {} },
        { "name": "no source" },
        { "link": link_one(), "pinned": 1 }
    ]));
    let preview = preview_of(&mut c, &text).await;
    let message = |i: usize| {
        preview.entries[i]
            .rejection
            .as_ref()
            .map(|r| r.message.clone())
            .unwrap_or_else(|| panic!("entry {i} was not refused"))
    };
    assert!(message(0).contains("via_relay"), "{}", message(0));
    assert!(message(1).contains("verification.exits"), "{}", message(1));
    assert!(
        message(2).contains("verification.grace_minutes"),
        "{}",
        message(2)
    );
    assert!(message(3).contains("grace_minutes"), "{}", message(3));
    assert!(message(4).contains("link") && message(4).contains("outbound"));
    assert!(message(5).contains("link"));
    assert!(message(6).contains("pinned"));
    // A version this program does not read is refused as a whole.
    let e = c
        .request(Request::PreviewImport {
            source: ImportSource::Text {
                text: SecretText::new(
                    serde_json::json!({ "format": "qingzhou-lines", "version": 2, "lines": [] })
                        .to_string(),
                ),
            },
        })
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    assert!(e.message.contains("第 2 版"));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_self_test_reports_trial_failures_probes_and_programs() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    *h.world.awesun.lock().unwrap() = Some(vec!["AweSun.exe".to_owned()]);
    h.world.probe_fails.store(true, Ordering::SeqCst);
    h.world.start_fails.store(true, Ordering::SeqCst);
    let r = self_test(&mut c).await;
    let find = |check| r.items.iter().find(|i| i.check == check).unwrap();
    assert_eq!(
        find(SelfTestCheck::CoreTrialRun).outcome,
        SelfTestOutcome::Failed
    );
    assert!(!r.passed);
    // Probes that do not get through are for information only.
    let net = find(SelfTestCheck::Connectivity);
    assert_eq!(net.outcome, SelfTestOutcome::Skipped);
    assert!(
        net.details
            .iter()
            .any(|d| d.contains("1.1.1.1") && d.contains("没有连通"))
    );
    assert!(net.details.iter().any(|d| d.contains("www.baidu.com")));
    let programs = find(SelfTestCheck::Programs);
    assert!(programs.details.iter().any(|d| d.contains("AweSun.exe")));
    assert!(programs.details.iter().any(|d| d.contains("直连程序")));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn importing_a_line_that_lost_its_secrets_gives_them_back_to_the_same_line() {
    let mut h = Harness::start().await;
    let mut c = h.client().await;
    let main = c.import_text(&link_one()).await.added[0].clone();
    let pinned = c.import_text(&link_two()).await.added[0].clone();
    c.ok(Request::SetRouting(RoutingUpdate {
        base_revision: None,
        direct_programs: vec![],
        program_lines: vec![ProgramLine {
            program: "pinned.exe".to_owned(),
            line_id: pinned.clone(),
        }],
    }))
    .await;
    c.ok(Request::SetLineVerification {
        line_id: pinned.clone(),
        mode: qz_proto::LineVerifyMode::Fixed {
            exits: vec!["198.51.100.9".to_owned()],
        },
        via_relay: true,
    })
    .await;
    drop(c);
    h.restart_with(|data| {
        std::fs::remove_file(data.join("state").join("secrets.bin")).unwrap();
    })
    .await;
    let mut c = h.client().await;
    assert!(c.lines().await.lines.iter().all(|l| !l.usable));
    // The preview marks both as updates of the existing lines.
    let preview = preview_of(&mut c, &format!("{}\n{}", link_one(), link_two())).await;
    assert_eq!(preview.entries[0].duplicate_of.as_ref(), Some(&main));
    assert_eq!(preview.entries[1].duplicate_of.as_ref(), Some(&pinned));
    let Response::ImportResult { result } = c
        .ok(Request::ConfirmImport(ImportConfirmation {
            preview_id: preview.preview_id,
            accept: vec![0, 1],
            allow_insecure: vec![],
            group_name: None,
        }))
        .await
    else {
        panic!()
    };
    assert!(result.added.is_empty());
    assert_eq!(result.updated, vec![main.clone(), pinned.clone()]);
    let list = c.lines().await;
    assert_eq!(list.lines.len(), 2, "no new lines");
    assert!(list.lines.iter().all(|l| l.usable), "secrets back");
    let p = list.lines.iter().find(|l| l.id == pinned).unwrap();
    assert!(p.verification.via_relay, "settings kept");
    // The program assignment is still there and the program is no longer cut off.
    let r = routing(&mut c).await;
    assert_eq!(r.program_lines[0].line_id, pinned);
    assert_eq!(
        program_state(&r, "pinned.exe").status,
        qz_proto::ProgramLineStatus::Usable
    );
    c.ok(Request::SelectLine { line_id: main }).await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !drain_alerts(&mut c)
            .await
            .iter()
            .any(|a| a.code == "PROGRAM_BLOCKED")
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connecting_during_the_trial_run_is_answered_busy_at_once() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let id = c.import_text(&link_one()).await.added[0].clone();
    // Each trial core takes a while to become ready.
    *h.world.ready_delay.lock().unwrap() = Some(Duration::from_millis(600));
    let mut tester = h.client().await;
    let running = tokio::spawn(async move {
        let r = self_test(&mut tester).await;
        (tester, r)
    });
    tokio::time::sleep(Duration::from_millis(250)).await;
    for request in [
        Request::Connect,
        Request::ReconnectNow,
        Request::SelectLine {
            line_id: id.clone(),
        },
    ] {
        let started = tokio::time::Instant::now();
        let e = c.request(request.clone()).await.unwrap_err();
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "{request:?} waited"
        );
        assert_eq!(e.code, ErrorCode::Busy, "{request:?}");
        assert_eq!(e.message, "正在自检，网络核心暂时被占用，请稍候再连接。");
    }
    let (_tester, r) = running.await.unwrap();
    assert_eq!(
        outcome(&r, SelfTestCheck::CoreTrialRun),
        SelfTestOutcome::Passed
    );
    // Afterwards connecting works as usual.
    *h.world.ready_delay.lock().unwrap() = None;
    c.ok(Request::SelectLine { line_id: id }).await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    h.stop().await;
}

/// A Shadowsocks outbound over ShadowTLS, as a sing-box configuration fragment.
fn shadowtls_pair(ss_tag: &str, stls_tag: &str, server: &str) -> serde_json::Value {
    serde_json::json!([
        {
            "type": "shadowsocks",
            "tag": ss_tag,
            "method": "aes-128-gcm",
            "password": "fake;ss;password-01",
            "detour": stls_tag
        },
        {
            "type": "shadowtls",
            "tag": stls_tag,
            "server": server,
            "server_port": 8443,
            "version": 3,
            "password": "fake;stls;password-02",
            "tls": {
                "enabled": true,
                "server_name": "www.example.com",
                "utls": { "enabled": true, "fingerprint": "firefox" }
            }
        }
    ])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_line_text_config_carries_a_shadowtls_pair_as_one_line() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let text = lines_text(serde_json::json!([
        {
            "config": { "outbounds": shadowtls_pair("ss-out", "stls-out", "203.0.113.60") },
            "name": "成对出站",
            "pinned": true
        }
    ]));
    let preview = preview_of(&mut c, &text).await;
    assert_eq!(preview.entries.len(), 1);
    assert!(
        preview.entries[0].rejection.is_none(),
        "{:?}",
        preview.entries[0]
    );
    let Response::ImportResult { result } = c
        .ok(Request::ConfirmImport(ImportConfirmation {
            preview_id: preview.preview_id,
            accept: vec![0],
            allow_insecure: vec![],
            group_name: None,
        }))
        .await
    else {
        panic!()
    };
    let id = result.added[0].clone();
    let list = c.lines().await;
    assert_eq!(list.lines.len(), 1);
    assert_eq!(list.lines[0].name, "成对出站");
    assert!(list.lines[0].pinned);
    assert_eq!(params(&mut c, &id).await.protocol, "shadowtls");

    // What the line runs with is what the text said.
    c.ok(Request::SelectLine { line_id: id }).await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let config: serde_json::Value =
        serde_json::from_slice(h.world.started_configs.lock().unwrap().last().unwrap()).unwrap();
    let outbounds = config["outbounds"].as_array().unwrap();
    let ss = outbounds
        .iter()
        .find(|o| o["type"] == "shadowsocks")
        .unwrap();
    let stls = outbounds
        .iter()
        .find(|o| o["type"] == "shadowtls" && o["tag"] == ss["detour"])
        .unwrap();
    assert_eq!(ss["method"], "aes-128-gcm");
    assert_eq!(ss["password"], "fake;ss;password-01");
    assert_eq!(stls["server"], "203.0.113.60");
    assert_eq!(stls["server_port"], 8443);
    assert_eq!(stls["version"], 3);
    assert_eq!(stls["password"], "fake;stls;password-02");
    assert_eq!(stls["tls"]["server_name"], "www.example.com");
    assert_eq!(stls["tls"]["utls"]["fingerprint"], "firefox");
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_line_text_config_must_hold_exactly_one_line_and_stand_alone() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let mut two = shadowtls_pair("ss-a", "stls-a", "203.0.113.61");
    let more = shadowtls_pair("ss-b", "stls-b", "203.0.113.62");
    two.as_array_mut()
        .unwrap()
        .extend(more.as_array().unwrap().iter().cloned());
    let text = lines_text(serde_json::json!([
        { "config": { "outbounds": two } },
        { "config": { "outbounds": [] } },
        { "config": { "outbounds": shadowtls_pair("ss-c", "stls-c", "203.0.113.63") }, "link": link_one() },
        { "outbound": { "type": "direct" }, "config": { "outbounds": [] } },
        { "config": "not an object" },
        { "config": { "route": {} } }
    ]));
    let preview = preview_of(&mut c, &text).await;
    let message = |i: usize| {
        preview.entries[i]
            .rejection
            .as_ref()
            .map(|r| r.message.clone())
            .unwrap_or_else(|| panic!("entry {i} was not refused"))
    };
    assert_eq!(message(0), "config 里只能有一条线路，这里读出了不止一条。");
    assert_eq!(message(1), "config 里没有可导入的线路。");
    assert_eq!(
        message(2),
        "link、outbound、config 只能写一个，这一条写了 link 和 config。"
    );
    assert_eq!(
        message(3),
        "link、outbound、config 只能写一个，这一条写了 outbound 和 config。"
    );
    assert!(message(4).contains("config"), "{}", message(4));
    assert!(message(5).contains("config"), "{}", message(5));
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_self_test_waiting_behind_a_connection_does_not_turn_others_away() {
    // Connecting holds the connection lock while the server name is looked up (slowly here).
    let h = Harness::start_with(|cfg| cfg.resolve_timeout = Duration::from_secs(8)).await;
    let slow = format!("trojan://{PASSWORD_TWO}@slow.example.net:443?sni=slow.example.net#Slow");
    h.world
        .slow_hosts
        .lock()
        .unwrap()
        .insert("slow.example.net".to_owned(), Duration::from_millis(3000));
    h.world.resolved.lock().unwrap().insert(
        "slow.example.net".to_owned(),
        "203.0.113.99".parse().unwrap(),
    );
    let mut c = h.client().await;
    let id = c.import_text(&slow).await.added[0].clone();
    c.ok(Request::SelectLine { line_id: id }).await;
    let first = tokio::spawn(async move {
        let r = c.request(Request::Connect).await;
        (c, r)
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Only that lookup is slow.
    h.world.slow_hosts.lock().unwrap().clear();
    // The self-test reaches its trial run and waits for the connection lock.
    let mut tester = h.client().await;
    let running = tokio::spawn(async move {
        let r = self_test(&mut tester).await;
        (tester, r)
    });
    tokio::time::sleep(Duration::from_millis(2000)).await;
    // What holds the core is the connection, not the self-test: no "self-test" refusal.
    let mut other = h.client().await;
    assert!(other.request(Request::Connect).await.is_ok());
    let (_c, r) = first.await.unwrap();
    assert!(r.is_ok());
    let (_tester, report) = running.await.unwrap();
    assert_eq!(
        h.world.starts.load(Ordering::SeqCst),
        1,
        "the connection started once"
    );
    assert_eq!(
        outcome(&report, SelfTestCheck::CoreTrialRun),
        SelfTestOutcome::Skipped
    );
    assert!(h.world.trial_connections.load(Ordering::SeqCst) == 0);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_fingerprint_is_told_in_the_preview() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let text = format!(
        "trojan://{PASSWORD_ONE}@203.0.113.10:443?sni=line-one.example.com&fp=safari16&alpn=h2,%01#One\n\
         trojan://{PASSWORD_TWO}@203.0.113.11:443?sni=line-two.example.com&fp=firefox#Two"
    );
    let preview = preview_of(&mut c, &text).await;
    let first = &preview.entries[0];
    assert!(first.rejection.is_none());
    assert!(
        first
            .warnings
            .iter()
            .any(|w| w.code == qz_proto::ImportWarningCode::ValueReplaced
                && w.note.as_deref()
                    == Some("这条线路写的浏览器指纹“safari16”轻舟不认识，改用了 chrome。")),
        "{:?}",
        first.warnings
    );
    assert!(
        preview.entries[1].warnings.is_empty(),
        "{:?}",
        preview.entries[1].warnings
    );
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_parameter_change_says_what_the_value_has_to_be() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let trojan = c.import_text(&link_one()).await.added[0].clone();
    let reality = c
        .import_text(
            "vless://11111111-2222-4333-8444-555555555555@203.0.113.30:443?security=reality&sni=www.example.com&fp=chrome&pbk=dGVzdC1vbmx5LWZha2UtcmVhbGl0eS1wdWJrZXktMDQ&sid=0123abcd#R",
        )
        .await
        .added[0]
        .clone();
    let wg = c.import_text(&wireguard_conf()).await.added[0].clone();
    let cases = [
        (
            &trojan,
            LineParamKey::Port,
            "70000",
            "端口要是 1 到 65535 之间的整数。",
        ),
        (
            &trojan,
            LineParamKey::Fingerprint,
            "safari16",
            "浏览器指纹“safari16”轻舟不认识，请从列表里选一个。",
        ),
        (
            &reality,
            LineParamKey::RealityShortId,
            "xyz",
            "REALITY short id 写得不对，要是最多 16 位、偶数位的十六进制数。",
        ),
        (
            &reality,
            LineParamKey::RealityPublicKey,
            "not-a-key",
            "REALITY 公钥写得不对，要是 32 字节的 base64。",
        ),
        (
            &wg,
            LineParamKey::PeerPublicKey,
            "not-a-key",
            "WireGuard 公钥写得不对，要是 32 字节的 base64。",
        ),
        (
            &wg,
            LineParamKey::Mtu,
            "9000",
            "MTU 要在 1280 到 1500 之间。",
        ),
        (
            &wg,
            LineParamKey::Keepalive,
            "9999",
            "保活间隔要是 0 到 600 之间的秒数。",
        ),
    ];
    for (line, key, value, expected) in cases {
        let e = c
            .request(Request::SetLineParams(LineParamsUpdate {
                line_id: line.clone(),
                params: vec![LineParam {
                    key,
                    value: value.to_owned(),
                }],
                secrets: vec![],
            }))
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::InvalidArgument, "{key:?}");
        assert_eq!(e.message, expected, "{key:?}");
    }
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cores_words_about_a_refused_change_keep_no_secret() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let id = c.import_text(&link_one()).await.added[0].clone();
    // A real core may quote a value it refuses; here it quotes the new password and the server.
    let new_secret = "fake-new-secret-7788";
    *h.world.check_echo.lock().unwrap() = Some(format!("value {new_secret} at 203.0.113.10"));
    h.world.check_fails.store(true, Ordering::SeqCst);
    let e = c
        .request(Request::SetLineParams(LineParamsUpdate {
            line_id: id,
            params: vec![],
            secrets: vec![SecretReplacement {
                slot: SecretSlotName::Password,
                value: SecretText::new(new_secret),
            }],
        }))
        .await
        .unwrap_err();
    assert_eq!(e.message, "网络核心不接受改动后的线路，没有保存。");
    let detail = e.detail.unwrap();
    assert!(detail.contains("FATAL"), "{detail}");
    assert!(!detail.contains(new_secret), "{detail}");
    assert!(!detail.contains(PASSWORD_ONE), "{detail}");
    assert!(!detail.contains("203.0.113.10"), "{detail}");
    h.stop().await;
}

async fn change_password(
    c: &mut Client,
    line: &qz_proto::LineId,
    value: &str,
) -> qz_proto::ErrorInfo {
    c.request(Request::SetLineParams(LineParamsUpdate {
        line_id: line.clone(),
        params: vec![],
        secrets: vec![SecretReplacement {
            slot: SecretSlotName::Password,
            value: SecretText::new(value),
        }],
    }))
    .await
    .unwrap_err()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_refused_changes_at_once_keep_their_own_secrets() {
    let h = Harness::start().await;
    let mut a = h.client().await;
    let r = a
        .import_text(&format!("{}\n{}", link_one(), link_two()))
        .await;
    let (one, two) = (r.added[0].clone(), r.added[1].clone());
    h.world.check_echo_passwords.store(true, Ordering::SeqCst);
    h.world.check_fails.store(true, Ordering::SeqCst);
    *h.world.check_delay.lock().unwrap() = Some(Duration::from_millis(400));
    let mut b = h.client().await;
    let first = tokio::spawn(async move {
        let e = change_password(&mut a, &one, "fake-new-secret-first-11").await;
        (a, e)
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let e2 = change_password(&mut b, &two, "fake-new-secret-second-22").await;
    let (_a, e1) = first.await.unwrap();
    for e in [&e1, &e2] {
        assert_eq!(e.message, "网络核心不接受改动后的线路，没有保存。");
        let detail = e.detail.clone().unwrap();
        assert!(detail.contains("refused"), "{detail}");
        for secret in ["fake-new-secret-first-11", "fake-new-secret-second-22"] {
            assert!(!detail.contains(secret), "{detail}");
        }
    }
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn very_short_new_secrets_are_never_quoted() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let id = c.import_text(&link_one()).await.added[0].clone();
    h.world.check_echo_passwords.store(true, Ordering::SeqCst);
    h.world.check_fails.store(true, Ordering::SeqCst);
    // Two characters: too short for the sanitizer; the detail is left out rather than leak it.
    let e = change_password(&mut c, &id, "zq").await;
    assert_eq!(e.message, "网络核心不接受改动后的线路，没有保存。");
    assert_eq!(e.detail, None);
    // Four characters, standing alone: hidden, the rest of the core's words stay.
    let e = change_password(&mut c, &id, "4321").await;
    let detail = e.detail.unwrap();
    assert!(!detail.contains("4321"), "{detail}");
    assert!(detail.contains("value <secret-"), "{detail}");
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_password_is_tidied_like_an_imported_one() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let id = c.import_text(&link_one()).await.added[0].clone();
    let fp = |s: &str| -> String {
        use sha2::Digest;
        sha2::Sha256::digest(s.as_bytes())
            .iter()
            .take(4)
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let set = |value: &str| {
        Request::SetLineParams(LineParamsUpdate {
            line_id: id.clone(),
            params: vec![],
            secrets: vec![SecretReplacement {
                slot: SecretSlotName::Password,
                value: SecretText::new(value),
            }],
        })
    };
    c.ok(set("  \"fake-new-pass-1\"  ")).await;
    let got = fingerprints(&mut c, &id).await;
    let password = got
        .secrets
        .iter()
        .find(|s| s.slot == SecretSlotName::Password)
        .unwrap();
    assert_eq!(password.fingerprint, fp("fake-new-pass-1"));
    // Only quotes: nothing left, refused.
    let e = c.request(set("\"\"")).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    assert_eq!(e.message, "新的密钥或密码不能为空，也不能含控制字符。");
    h.stop().await;
}

/// A domestic-address list in the rule-set format (one rule with one address-range set).
fn mainland_list(from: [u8; 4], to: [u8; 4]) -> Vec<u8> {
    use std::io::Write;
    let mut body = vec![1u8, 0, 6, 1];
    body.extend_from_slice(&1u64.to_be_bytes());
    body.push(4);
    body.extend_from_slice(&from);
    body.push(4);
    body.extend_from_slice(&to);
    body.extend_from_slice(&[0xFF, 0]);
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(&body).unwrap();
    let mut out = b"SRS\x01".to_vec();
    out.extend(z.finish().unwrap());
    out.resize(out.len().max(2048), 0);
    out
}

/// A direct program reaching an address outside the domestic-address list is marked
/// "直连程序 · 海外" in the activity view; one inside it is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_programs_reaching_abroad_are_marked() {
    let h = Harness::start_with(|cfg| {
        std::fs::write(
            cfg.bundled_rules_dir.join("geoip-cn.srs"),
            mainland_list([198, 51, 100, 0], [198, 51, 100, 255]),
        )
        .unwrap();
    })
    .await;
    let mut c = h.client().await;
    set_direct(&mut c, &["RemoteTool.exe"]).await.unwrap();
    c.connect_two().await;
    let core = h.world.cores.lock().unwrap().last().unwrap().clone();
    for line in [
        r"+0800 2026-10-19 10:00:01 INFO [11 0ms] router: found process path: D:\Tools\RemoteTool.exe",
        "+0800 2026-10-19 10:00:01 INFO [11 0ms] outbound/direct[direct]: outbound connection to 198.51.100.28:443",
        r"+0800 2026-10-19 10:00:02 INFO [12 0ms] router: found process path: D:\Tools\RemoteTool.exe",
        "+0800 2026-10-19 10:00:02 INFO [12 0ms] outbound/direct[direct]: outbound connection to 203.0.113.78:443",
    ] {
        core.logs.send(line.to_owned()).await.unwrap();
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let reasons = loop {
        let Response::CoreLog { tail } = c
            .ok(Request::TailCoreLog {
                after: None,
                max_lines: 500,
            })
            .await
        else {
            panic!()
        };
        let reasons: Vec<String> = tail
            .lines
            .iter()
            .filter_map(|l| l.connection.as_ref()?.reason.clone())
            .filter(|r| r.starts_with("直连程序"))
            .collect();
        if reasons.len() >= 2 || std::time::Instant::now() > deadline {
            break reasons;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let Response::CoreLog { tail } = c
        .ok(Request::TailCoreLog {
            after: None,
            max_lines: 500,
        })
        .await
    else {
        panic!()
    };
    assert_eq!(
        reasons,
        ["直连程序", "直连程序 · 海外"],
        "{:#?}",
        tail.lines
    );
    h.stop().await;
}

/// Every line in both modes, the file check, the exit check, names, the report's header.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_self_test_checks_every_line_in_both_modes() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let lines = c
        .import_text(&format!("{}\n{}", link_one(), link_two()))
        .await;
    let r = self_test(&mut c).await;
    assert!(r.passed, "{r:#?}");
    assert_eq!(r.run_as, Some(qz_proto::SelfTestRunAs::Service));
    assert!(
        r.os_version
            .as_deref()
            .is_some_and(|v| v.starts_with("Windows "))
    );
    for i in &r.items {
        assert_eq!(i.name, i.check.name(), "{i:?}");
    }
    let config: Vec<&str> = r
        .items
        .iter()
        .filter(|i| i.check == SelfTestCheck::Config)
        .map(|i| i.summary.as_str())
        .collect();
    assert_eq!(
        config,
        [
            "线路“LineOne”（无缝切换）的配置通过了网络核心的检查。",
            "线路“LineOne”（重启切换）的配置通过了网络核心的检查。",
            "线路“LineTwo”（无缝切换）的配置通过了网络核心的检查。",
            "线路“LineTwo”（重启切换）的配置通过了网络核心的检查。",
        ]
    );
    let summary = |check| {
        r.items
            .iter()
            .find(|i| i.check == check)
            .map(|i| i.summary.clone())
            .unwrap()
    };
    assert_eq!(
        summary(SelfTestCheck::CoreTamper),
        "网络核心文件对不上时，后台服务会拒绝启动它。"
    );
    assert_eq!(
        summary(SelfTestCheck::CoreCrash),
        "网络核心意外退出时，后台服务能及时发现（退出码 1）。"
    );
    // Order as in SelfTestCheck::ALL.
    let order: Vec<SelfTestCheck> = r.items.iter().map(|i| i.check).collect();
    let mut expected: Vec<SelfTestCheck> = SelfTestCheck::ALL
        .iter()
        .copied()
        .filter(|c| *c != SelfTestCheck::Service)
        .collect();
    let at = expected
        .iter()
        .position(|c| *c == SelfTestCheck::Config)
        .unwrap();
    for _ in 0..3 {
        expected.insert(at, SelfTestCheck::Config);
    }
    assert_eq!(order, expected);

    // Failures are told.
    h.world.tamper_ignored.store(true, Ordering::SeqCst);
    h.world.broken_keeps_running.store(true, Ordering::SeqCst);
    let r = self_test(&mut c).await;
    assert!(!r.passed);
    assert_eq!(
        outcome(&r, SelfTestCheck::CoreTamper),
        SelfTestOutcome::Failed
    );
    assert_eq!(
        outcome(&r, SelfTestCheck::CoreCrash),
        SelfTestOutcome::Failed
    );
    // The core that did not end was ended.
    assert!(
        h.world
            .cores
            .lock()
            .unwrap()
            .iter()
            .all(|c| c.exit.borrow().is_some())
    );
    h.world.tamper_ignored.store(false, Ordering::SeqCst);
    h.world.broken_keeps_running.store(false, Ordering::SeqCst);

    // Connected: neither runs, the connection stays.
    c.ok(Request::SelectLine {
        line_id: lines.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let starts = h.world.starts.load(Ordering::SeqCst);
    let r = self_test(&mut c).await;
    assert_eq!(
        outcome(&r, SelfTestCheck::CoreTamper),
        SelfTestOutcome::Skipped
    );
    assert_eq!(
        outcome(&r, SelfTestCheck::CoreCrash),
        SelfTestOutcome::Skipped
    );
    assert_eq!(h.world.starts.load(Ordering::SeqCst), starts);
    assert_eq!(c.status().await.stage, Stage::Connected);
    h.stop().await;
}
