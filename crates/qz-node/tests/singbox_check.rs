//! Runs the real `sing-box check` on a minimal configuration around every generated shape.
//!
//! Set `QZ_SING_BOX` to the sing-box binary (1.14.x) when building the tests; without it these
//! tests are ignored. Only `sing-box version` and `sing-box check` are run: nothing connects
//! anywhere.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::path::PathBuf;
use std::process::Command;

use common::*;
use qz_node::{GenerateOptions, NodeId, OutboundTag, generate, import_text};
use serde_json::{Value, json};

fn sing_box() -> PathBuf {
    PathBuf::from(std::env::var_os("QZ_SING_BOX").expect("QZ_SING_BOX is not set"))
}

fn check(name: &str, config: &Value) -> Result<(), String> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("singbox-check");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{name}.json"));
    std::fs::write(&path, serde_json::to_vec_pretty(config).unwrap()).unwrap();
    let out = Command::new(sing_box())
        .arg("check")
        .arg("-c")
        .arg(&path)
        .output()
        .unwrap();
    // Configurations hold fake secrets only, but leave nothing behind.
    let _ = std::fs::remove_file(&path);
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

fn sources() -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = sample_links()
        .into_iter()
        .enumerate()
        .map(|(i, l)| (format!("link{i}"), l))
        .collect();
    v.push((
        "trojan-insecure".into(),
        format!("trojan://{PASSWORD}@203.0.113.40:443?allowInsecure=1"),
    ));
    v.push((
        "vmess-h2-none".into(),
        format!("vmess://{}", b64(&format!(
            r#"{{"add":"203.0.113.41","port":443,"id":"{UUID}","scy":"none","tls":"tls","net":"h2","host":"a.example.com,b.example.com","path":"/h2"}}"#
        ))),
    ));
    v.push((
        "vless-reality-grpc".into(),
        format!("vless://{UUID}@203.0.113.42:443?security=reality&sni=www.example.com&pbk={REALITY_PBK}&type=grpc&serviceName=g"),
    ));
    v.push((
        "vmess-ws-earlydata-path".into(),
        format!(
            "vmess://{}",
            b64(&format!(
                r#"{{"add":"203.0.113.46","port":80,"id":"{UUID}","net":"ws","path":"/e?ed=1024"}}"#
            ))
        ),
    ));
    v.push((
        "hy2-pinned".into(),
        format!(
            r#"{{"outbounds":[{{"type":"hysteria2","tag":"p","server":"203.0.113.45","server_port":443,"password":"{PASSWORD}",
            "tls":{{"enabled":true,"server_name":"relay.example.com","certificate_public_key_sha256":["{PIN}"]}}}}]}}"#
        ),
    ));
    v.push((
        "hy2-hop-gecko".into(),
        r#"{"outbounds":[{"type":"hysteria2","tag":"h","server":"hop.example.com","server_ports":["20000:20010","30000:30000"],"hop_interval":"20s",
        "password":"fake-password-0123456789","obfs":{"type":"gecko","password":"fake-obfs"},"tls":{"enabled":true}}]}"#
            .into(),
    ));
    v.push((
        "tuic-quic-relay".into(),
        format!("tuic://{UUID}:{PASSWORD}@203.0.113.47:443?congestion_control=new_reno&udp_relay_mode=quic&sni=t.example.com"),
    ));
    v.push((
        "wg-psk-dualstack".into(),
        format!(
            "[Interface]\nPrivateKey = {WG_PRIVATE}\nAddress = 10.1.0.2/32, fd00:1::2/128\nMTU = 1420\n[Peer]\nPublicKey = {WG_PUBLIC}\nPresharedKey = {WG_PSK}\nEndpoint = 203.0.113.48:51820\nPersistentKeepalive = 15\n"
        ),
    ));
    v.push((
        "ss-tcp-only".into(),
        format!(
            "ss://{}@203.0.113.49:8388",
            b64url("xchacha20-ietf-poly1305:fake-password-0123456789")
        ),
    ));
    v
}

#[test]
#[cfg_attr(
    not(qz_sing_box),
    ignore = "set QZ_SING_BOX to a sing-box 1.14 binary to run"
)]
fn sing_box_version_is_1_14() {
    let out = Command::new(sing_box()).arg("version").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    println!("{}", text.lines().next().unwrap_or(""));
    assert!(text.contains("1.14."), "{text}");
}

#[test]
#[cfg_attr(
    not(qz_sing_box),
    ignore = "set QZ_SING_BOX to a sing-box 1.14 binary to run"
)]
fn every_generated_shape_passes_sing_box_check() {
    let mut failures = Vec::new();
    let mut checked = 0;
    for (name, src) in sources() {
        let r = import_text(&src, &opts_insecure());
        let imported = r
            .into_nodes()
            .pop()
            .unwrap_or_else(|| panic!("{name} did not import"));
        let node = imported.draft.into_node(NodeId::parse("n").unwrap());
        for (variant, opts) in [
            ("", GenerateOptions::default()),
            (
                "-resolved",
                GenerateOptions {
                    server_override: Some("203.0.113.99".parse().unwrap()),
                    ..Default::default()
                },
            ),
        ] {
            if variant == "-resolved" && matches!(node.spec.server().host, qz_node::Host::Ip(_)) {
                continue;
            }
            let g = generate(&node, &OutboundTag::new("node-a").unwrap(), &opts).unwrap();
            let mut outbounds = g.outbounds.clone();
            outbounds.push(json!({"type": "direct", "tag": "direct"}));
            let config = json!({
                "log": {"level": "error"},
                "endpoints": g.endpoints,
                "outbounds": outbounds,
                "route": {"final": "node-a"},
            });
            checked += 1;
            if let Err(e) = check(&format!("{name}{variant}"), &config) {
                failures.push(format!("{name}{variant}: {e}"));
            }
        }
    }
    println!(
        "sing-box check: {checked} configurations, {} failed",
        failures.len()
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
#[cfg_attr(
    not(qz_sing_box),
    ignore = "set QZ_SING_BOX to a sing-box 1.14 binary to run"
)]
fn sing_box_rejects_a_broken_config() {
    // Guards against a check runner that passes everything.
    let config = json!({"outbounds": [{"type": "trojan", "tag": "x", "server": "203.0.113.1", "server_port": 443, "unknown_field": 1}]});
    assert!(check("broken", &config).is_err());
}

#[cfg(feature = "samples")]
#[test]
#[cfg_attr(
    not(qz_sing_box),
    ignore = "set QZ_SING_BOX to a sing-box 1.14 binary to run"
)]
fn every_public_sample_passes_sing_box_check() {
    let mut failures = Vec::new();
    let all = qz_node::samples::samples();
    for s in &all {
        let mut outbounds = s.generated.outbounds.clone();
        outbounds.push(json!({"type": "direct", "tag": "direct"}));
        let config = json!({
            "log": {"level": "error"},
            "endpoints": s.generated.endpoints,
            "outbounds": outbounds,
            "route": {"final": s.tag.as_str()},
        });
        if let Err(e) = check(&format!("sample-{}", s.name), &config) {
            failures.push(format!("{}: {e}", s.name));
        }
    }
    println!(
        "sing-box check (samples): {} configurations, {} failed",
        all.len(),
        failures.len()
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
#[cfg_attr(
    not(qz_sing_box),
    ignore = "set QZ_SING_BOX to a sing-box 1.14 binary to run"
)]
fn the_fingerprint_list_is_exactly_what_sing_box_accepts() {
    let config = |fp: &str| {
        json!({
            "log": {"level": "error"},
            "outbounds": [{
                "type": "trojan", "tag": "t", "server": "203.0.113.10", "server_port": 443,
                "password": "fake-password-0123456789",
                "tls": {"enabled": true, "server_name": "a.example.com",
                        "utls": {"enabled": true, "fingerprint": fp}}
            }]
        })
    };
    for fp in qz_node::Fingerprint::ALL {
        check(&format!("fp-{}", fp.as_str()), &config(fp.as_str()))
            .unwrap_or_else(|e| panic!("{}: {e}", fp.as_str()));
    }
    // Names it refuses: other spellings, and names of other tools or versions.
    for fp in [
        "Chrome",
        "safari16",
        "firefox_psk",
        "chrome_120",
        "golang",
        "randomizednoalpn",
    ] {
        assert!(check(&format!("fp-bad-{fp}"), &config(fp)).is_err(), "{fp}");
        assert!(
            qz_node::Fingerprint::parse(fp).is_none() || fp == "Chrome",
            "{fp}"
        );
    }
    // Every generated fingerprint goes through the generator's own path as well.
    for fp in qz_node::Fingerprint::ALL {
        let link = format!(
            "trojan://{PASSWORD}@203.0.113.11:443?sni=a.example.com&fp={}#fp",
            fp.as_str()
        );
        let node = import_text(&link, &opts())
            .into_nodes()
            .pop()
            .unwrap()
            .draft
            .into_node(NodeId::parse("n").unwrap());
        let g = generate(
            &node,
            &OutboundTag::new("node-a").unwrap(),
            &GenerateOptions::default(),
        )
        .unwrap();
        assert_eq!(
            g.outbounds[0]["tls"]["utls"]["fingerprint"],
            fp.as_str(),
            "{}",
            fp.as_str()
        );
        let mut outbounds = g.outbounds.clone();
        outbounds.push(json!({"type": "direct", "tag": "direct"}));
        check(
            &format!("fp-gen-{}", fp.as_str()),
            &json!({"log": {"level": "error"}, "outbounds": outbounds, "route": {"final": "node-a"}}),
        )
        .unwrap_or_else(|e| panic!("{}: {e}", fp.as_str()));
    }
}
