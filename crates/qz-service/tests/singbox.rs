//! Optional: the configurations the service really builds (seamless and restart mode, with a
//! direct program, a program pinned to a line and a program cut off) are given to a real
//! sing-box for `check`. Runs only when `QZ_SING_BOX` names a sing-box executable and
//! `QZ_RULES_DIR` a directory holding `geoip-cn.srs` and `geosite-cn.srs`; otherwise it is
//! skipped. Only `check` is ever run, with the configuration on standard input; the core is never
//! started and nothing touches the network.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::io::Write;
use std::process::{Command, Stdio};

use common::*;
use qz_proto::{PreferencesPatch, ProgramLine, Request, RoutingUpdate, Stage, SwitchMode};

fn check(sing_box: &str, config: &[u8]) -> (bool, String) {
    let mut child = Command::new(sing_box)
        .args(["check", "-c", "stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(config).unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_core_accepts_the_generated_configurations() {
    let (Some(sing_box), Some(rules)) = (
        std::env::var_os("QZ_SING_BOX"),
        std::env::var_os("QZ_RULES_DIR"),
    ) else {
        eprintln!("skipped: QZ_SING_BOX and QZ_RULES_DIR are not both set");
        return;
    };
    let sing_box = sing_box.to_string_lossy().into_owned();
    let rules = std::path::PathBuf::from(rules);
    let h = Harness::start_with(|cfg| {
        for name in ["geoip-cn.srs", "geosite-cn.srs"] {
            std::fs::copy(rules.join(name), cfg.bundled_rules_dir.join(name)).unwrap();
        }
        // Use the real rule sets, not the fake ones seeded by the harness.
        let _ = std::fs::remove_dir_all(cfg.rules_dir());
    })
    .await;
    let mut c = h.client().await;
    let lines = c
        .import_text(&format!("{}\n{}", link_one(), link_two()))
        .await;
    let nowhere = c
        .import_text(&format!(
            "trojan://{PASSWORD_THREE}@nowhere.example.net:443?sni=nowhere.example.net#Nowhere"
        ))
        .await;
    c.ok(Request::SetRouting(RoutingUpdate {
        base_revision: None,
        direct_programs: vec!["directapp.exe".to_owned()],
        program_lines: vec![
            ProgramLine {
                program: "pinnedapp.exe".to_owned(),
                line_id: lines.added[1].clone(),
            },
            ProgramLine {
                program: "blockedapp.exe".to_owned(),
                line_id: nowhere.added[0].clone(),
            },
        ],
    }))
    .await;
    c.ok(Request::SelectLine {
        line_id: lines.added[0].clone(),
    })
    .await;
    c.ok(Request::Connect).await;
    c.wait_status("connected", |s| s.stage == Stage::Connected)
        .await;
    c.ok(Request::SetPreferences(PreferencesPatch {
        switch_mode: Some(SwitchMode::Restart),
        ..Default::default()
    }))
    .await;
    c.ok(Request::ReconnectNow).await;
    c.wait_status("restart mode", |s| {
        s.stage == Stage::Connected && s.loaded_switch_mode == Some(SwitchMode::Restart)
    })
    .await;
    let configs = h.world.configs.lock().unwrap().clone();
    assert!(configs.len() >= 2);
    for config in configs {
        let text = String::from_utf8(config.clone()).unwrap();
        assert!(text.contains("blockedapp.exe") && text.contains("pinnedapp.exe"));
        let (ok, err) = check(&sing_box, &config);
        assert!(ok, "sing-box refused a generated configuration: {err}");
    }
    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_core_accepts_lines_with_changed_parameters() {
    use base64::Engine;
    use qz_proto::{LineParam, LineParamKey, LineParamsUpdate, Response};
    let (Some(sing_box), Some(rules)) = (
        std::env::var_os("QZ_SING_BOX"),
        std::env::var_os("QZ_RULES_DIR"),
    ) else {
        eprintln!("skipped: QZ_SING_BOX and QZ_RULES_DIR are not both set");
        return;
    };
    let sing_box = sing_box.to_string_lossy().into_owned();
    let rules = std::path::PathBuf::from(rules);
    let h = Harness::start_with(|cfg| {
        for name in ["geoip-cn.srs", "geosite-cn.srs"] {
            std::fs::copy(rules.join(name), cfg.bundled_rules_dir.join(name)).unwrap();
        }
        let _ = std::fs::remove_dir_all(cfg.rules_dir());
    })
    .await;
    let mut c = h.client().await;
    let ss_user = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode("aes-256-gcm:fake-password-ss-0001");
    let cases: Vec<(String, Vec<(LineParamKey, &str)>)> = vec![
        (link_one(), vec![(LineParamKey::Port, "8443")]),
        (
            format!("ss://{ss_user}@203.0.113.31:8388#ss"),
            vec![(LineParamKey::Method, "chacha20-ietf-poly1305")],
        ),
        (
            "vless://11111111-2222-4333-8444-555555555555@203.0.113.32:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=dGVzdC1vbmx5LWZha2UtcmVhbGl0eS1wdWJrZXktMDQ&sid=0123abcd#reality".to_owned(),
            vec![(LineParamKey::RealityShortId, "abcd")],
        ),
        (
            "hysteria2://fake-password-hy2-0001@203.0.113.33:443?sni=hy2.example.com#hy2".to_owned(),
            vec![(LineParamKey::PortHopping, "20000-30000"), (LineParamKey::HopInterval, "60")],
        ),
        (
            "[Interface]\nPrivateKey = dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = dGVzdC1vbmx5LWZha2Utd2ctcHVibGljLWtleS0wMDI=\nEndpoint = 203.0.113.34:51820\nAllowedIPs = 0.0.0.0/0\n".to_owned(),
            vec![(LineParamKey::Mtu, "1400"), (LineParamKey::Keepalive, "25")],
        ),
    ];
    for (text, changes) in cases {
        let id = c.import_text(&text).await.added[0].clone();
        let before = h.world.configs.lock().unwrap().len();
        let answer = c
            .ok(Request::SetLineParams(LineParamsUpdate {
                line_id: id,
                params: changes
                    .iter()
                    .map(|(key, value)| LineParam {
                        key: *key,
                        value: (*value).to_owned(),
                    })
                    .collect(),
                secrets: vec![],
            }))
            .await;
        assert!(matches!(answer, Response::LineParams { .. }));
        let configs = h.world.configs.lock().unwrap().clone();
        assert!(
            configs.len() > before,
            "{text}: no configuration was checked"
        );
        let config = configs.last().unwrap();
        let (ok, err) = check(&sing_box, config);
        assert!(ok, "sing-box refused the changed line ({changes:?}): {err}");
    }
    h.stop().await;
}
