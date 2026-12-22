//! OpenVPN lines: a login filled in after the import, one session per account, and what is said
//! when the server refuses the login.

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
use qz_node::samples::openvpn_profile;
use qz_proto::{
    ActivityKind, ErrorCode, ImportFormat, ImportPreview, ImportSource, ImportWarningCode, LineId,
    LineKind, LineParam, LineParamKey, LineParams, LineParamsUpdate, LineSummary, Request,
    Response, SecretReplacement, SecretSlotName, SecretText, Stage, UnusableReason,
};

const PASSWORD: &str = "fake-openvpn-password";

/// A profile that asks for a login without holding one, for the server `ip`.
fn profile(ip: &str) -> String {
    openvpn_profile(&[], "auth-user-pass\n").replace("vpn.example.com", ip)
}

async fn preview(c: &mut Client, text: &str) -> ImportPreview {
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

async fn line(c: &mut Client, id: &LineId) -> LineSummary {
    let list = c.lines().await;
    list.lines.into_iter().find(|l| &l.id == id).unwrap()
}

async fn set(
    c: &mut Client,
    id: &LineId,
    username: Option<&str>,
    password: Option<&str>,
) -> LineParams {
    let update = LineParamsUpdate {
        line_id: id.clone(),
        params: username
            .map(|v| LineParam {
                key: LineParamKey::Username,
                value: v.to_owned(),
            })
            .into_iter()
            .collect(),
        secrets: password
            .map(|v| SecretReplacement {
                slot: SecretSlotName::Password,
                value: SecretText::new(v),
            })
            .into_iter()
            .collect(),
    };
    match c.ok(Request::SetLineParams(update)).await {
        Response::LineParams { params } => params,
        other => panic!("{other:?}"),
    }
}

/// Imports a profile and fills in its login.
async fn ready_line(c: &mut Client, ip: &str) -> LineId {
    let id = c.import_text(&profile(ip)).await.added[0].clone();
    set(c, &id, Some("alice"), Some(PASSWORD)).await;
    id
}

fn password_set(p: &LineParams) -> bool {
    p.secrets
        .iter()
        .find(|s| s.slot == SecretSlotName::Password)
        .unwrap()
        .set
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_without_its_login_is_imported_and_completed_in_the_line_parameters() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let seen = preview(&mut c, &profile("203.0.113.60")).await;
    assert_eq!(seen.format, Some(ImportFormat::OpenvpnConf));
    let entry = &seen.entries[0];
    assert_eq!(entry.kind, Some(LineKind::Openvpn));
    assert!(
        entry
            .warnings
            .iter()
            .any(|w| w.code == ImportWarningCode::LoginMissing),
        "{entry:?}"
    );

    let id = c.import_text(&profile("203.0.113.60")).await.added[0].clone();
    let l = line(&mut c, &id).await;
    assert!(!l.usable && l.has_secret);
    assert_eq!(l.unusable_reason, Some(UnusableReason::MissingLogin));
    let e = c
        .request(Request::SelectLine {
            line_id: id.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidArgument);
    assert!(e.message.contains("账号密码"), "{e:?}");

    // One half at a time is kept; the line stays unusable until it has both.
    let calls = h.world.check_calls.load(Ordering::SeqCst);
    let p = set(&mut c, &id, Some("alice"), None).await;
    assert!(!password_set(&p));
    assert!(!line(&mut c, &id).await.usable);
    assert_eq!(h.world.check_calls.load(Ordering::SeqCst), calls);
    let p = set(&mut c, &id, None, Some(PASSWORD)).await;
    assert!(password_set(&p));
    assert!(line(&mut c, &id).await.usable);
    // The completed line went through the core's own check, and the password is never sent back.
    assert_eq!(h.world.check_calls.load(Ordering::SeqCst), calls + 1);
    assert!(c.seen.iter().all(|s| !s.contains(PASSWORD)));

    // Importing the same file again keeps the login and asks for nothing.
    let again = preview(&mut c, &profile("203.0.113.60")).await;
    assert_eq!(again.entries[0].duplicate_of, Some(id.clone()));
    assert!(
        !again.entries[0]
            .warnings
            .iter()
            .any(|w| w.code == ImportWarningCode::LoginMissing)
    );
    let r = c.import_text(&profile("203.0.113.60")).await;
    assert!(r.added.is_empty(), "{r:?}");
    assert!(line(&mut c, &id).await.usable);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_openvpn_line_in_use_is_loaded() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let plain = c.import_text(&link_one()).await.added[0].clone();
    let first = ready_line(&mut c, "203.0.113.61").await;
    let second = ready_line(&mut c, "203.0.113.62").await;
    let tag = |id: &LineId| qz_config::line_tag(id.as_str()).unwrap();
    c.ok(Request::SelectLine {
        line_id: first.clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let loaded = |h: &Harness| {
        let configs = h.world.started_configs.lock().unwrap();
        let mut tags = line_tags(configs.last().unwrap());
        tags.sort();
        tags
    };
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    assert_eq!(loaded(&h), sorted(vec![tag(&plain), tag(&first)]));

    // Another OpenVPN line is not loaded: the core restarts with it, and without the first.
    let starts = h.world.starts.load(Ordering::SeqCst);
    c.ok(Request::SelectLine {
        line_id: second.clone(),
    })
    .await;
    c.wait_status("second line", |s| {
        s.stage == Stage::Connected && s.active_line.as_ref() == Some(&second)
    })
    .await;
    assert_eq!(h.world.starts.load(Ordering::SeqCst), starts + 1);
    assert_eq!(loaded(&h), sorted(vec![tag(&plain), tag(&second)]));

    // The other line is loaded: no restart.
    c.ok(Request::SelectLine {
        line_id: plain.clone(),
    })
    .await;
    c.wait_status("plain line", |s| {
        s.stage == Stage::Connected && s.active_line.as_ref() == Some(&plain)
    })
    .await;
    assert_eq!(h.world.starts.load(Ordering::SeqCst), starts + 1);
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_exit_check_waits_for_the_tunnel_to_come_up() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let id = ready_line(&mut c, "203.0.113.63").await;
    c.ok(Request::SelectLine { line_id: id }).await;
    h.world.probe_fails.store(true, Ordering::SeqCst);
    c.ok(Request::Connect).await;
    c.wait_status("checking", |s| s.stage == Stage::Connected && s.checking)
        .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    h.world.probe_fails.store(false, Ordering::SeqCst);
    let s = c.wait_status("checked", |s| s.verification.is_some()).await;
    assert!(s.verification.unwrap().exit_ip.is_some());
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_login_is_told_in_the_activity_list() {
    let h = Harness::start().await;
    let mut c = h.client().await;
    let id = ready_line(&mut c, "203.0.113.64").await;
    let name = line(&mut c, &id).await.name;
    c.ok(Request::SelectLine {
        line_id: id.clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    let core = h.world.current_core().unwrap();
    core.logs
        .send(format!(
            "+0800 2026-12-22 17:21:33 ERROR endpoint/openvpn-client[{}]: client terminated: authentication failed: terminal (auth-retry none)",
            qz_config::line_tag(id.as_str()).unwrap()
        ))
        .await
        .unwrap();
    wait_activity_text(
        &mut c,
        ActivityKind::CheckFailed,
        &format!(
            "OpenVPN 线路“{name}”登录失败，服务器没有接受账号密码（或证书）。请核对后重新连接"
        ),
    )
    .await;
    h.stop().await;
}
