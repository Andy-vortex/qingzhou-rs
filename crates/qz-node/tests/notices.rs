//! Every sentence an import tells the user: one sample input for each, its exact wording, and
//! the rules all of them follow (a full sentence ending in "。", no "uTLS",
//! "已忽略" or "已丢弃", at most the protocol's 64-character note limit).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use qz_node::{ImportEntry, ImportReport, import_text};
use serde_json::json;

/// The protocol's limit for a note (`qz_proto::limits::MAX_NOTE_CHARS`).
const MAX_NOTE_CHARS: usize = 64;

fn all_notices(r: &ImportReport) -> Vec<String> {
    let mut out: Vec<String> = r.notices.iter().map(|n| n.message.clone()).collect();
    for e in &r.entries {
        if let ImportEntry::Node(n) = e {
            out.extend(n.notices.iter().map(|x| x.message.clone()));
        }
    }
    out
}

fn sentences(text: &str) -> Vec<String> {
    all_notices(&import_text(text, &opts_insecure()))
}

fn check_rules(sentence: &str) {
    // "sing-box" may only name the file format ("sing-box 配置"); what the program that runs
    // cannot do is said of "网络核心", never with sing-box as the subject.
    let as_subject = sentence.replace("sing-box 配置", "");
    assert!(
        !as_subject.contains("sing-box"),
        "sing-box as a subject: {sentence}"
    );
    assert!(sentence.ends_with('。'), "no full stop: {sentence}");
    for banned in ["uTLS", "已忽略", "已丢弃", "条目无效"] {
        assert!(!sentence.contains(banned), "{banned}: {sentence}");
    }
    assert!(
        sentence.chars().count() <= MAX_NOTE_CHARS,
        "{} characters: {sentence}",
        sentence.chars().count()
    );
}

fn outbound(o: serde_json::Value) -> String {
    json!({ "outbounds": [o] }).to_string()
}

fn trojan_json(extra: serde_json::Value) -> serde_json::Value {
    let mut o = json!({ "type": "trojan", "tag": "t", "server": "203.0.113.70", "server_port": 443,
        "password": PASSWORD, "tls": { "enabled": true, "server_name": "a.example.com" } });
    for (k, v) in extra.as_object().unwrap() {
        o[k] = v.clone();
    }
    o
}

fn wg_conf(extra_interface: &str, extra_peer: &str) -> String {
    format!(
        "[Interface]\nPrivateKey = {WG_PRIVATE}\nAddress = 10.66.0.2/32\n{extra_interface}\n[Peer]\nPublicKey = {WG_PUBLIC}\nEndpoint = 203.0.113.71:51820\n{extra_peer}\n"
    )
}

/// (input, the sentence it must produce).
fn samples() -> Vec<(String, String)> {
    let long = "x".repeat(60);
    vec![
        (
            outbound(trojan_json(json!({ "made_up_field": 1 }))),
            "轻舟用不上“made_up_field”这一项，没有带进来。".into(),
        ),
        (
            outbound(trojan_json(json!({ format!("f{long}"): 1 }))),
            format!("轻舟用不上“f{}…”这一项，没有带进来。", "x".repeat(22)),
        ),
        (
            outbound(trojan_json(json!({ "bind_interface": "eth0" }))),
            "“bind_interface”会改变连接方式、流量去向或读取本机文件，轻舟不让导入的内容决定，没有带进来。".into(),
        ),
        (
            outbound(trojan_json(json!({ "tls": { "enabled": true, "server_name": "a.example.com",
                "alpn": ["h2", "bad value"] } }))),
            "ALPN 里有写错或多出来的，只留了能用的。".into(),
        ),
        (
            format!("vmess://{}", b64(&format!(
                r#"{{"add":"203.0.113.72","port":443,"id":"{UUID}","scy":"auto","tls":"tls","net":"h2","host":"a.example.com,bad host","path":"/h"}}"#
            ))),
            "HTTP 伪装域名里有写错或多出来的，只留了能用的。".into(),
        ),
        (
            format!("vmess://{}", b64(&format!(
                r#"{{"add":"203.0.113.73","port":443,"id":"{UUID}","scy":"auto","tls":"tls","net":"ws","host":"bad host","path":"/w"}}"#
            ))),
            "Host 请求头写得不对，没有带进来。".into(),
        ),
        (wg_conf("MTU = 9000", ""), "MTU 要在 1280 到 1500 之间，改用了 1280。".into()),
        (
            wg_conf("", "PersistentKeepalive = 9999"),
            "保活间隔要在 0 到 600 秒之间，写得不对，关掉了保活。".into(),
        ),
        (
            wg_conf("", "AllowedIPs = 10.0.0.0/8"),
            "“AllowedIPs”没有带进来：哪些流量走这条线路由轻舟的分流决定。".into(),
        ),
        (wg_conf("MTU = 1400\nMTU = 1420", ""), "“MTU”写了不止一次，只用了第一个。".into()),
        (
            format!("vless://{UUID}@203.0.113.74:443?security=reality&sni=www.example.com&pbk={REALITY_PBK}&fp=chrome&alpn=h2#r"),
            "REALITY 用不上“alpn”，没有带进来。".into(),
        ),
        (
            outbound(json!({ "type": "vless", "tag": "v", "server": "203.0.113.75", "server_port": 443, "uuid": UUID,
                "tls": { "enabled": true, "server_name": "www.example.com", "certificate_public_key_sha256": [PIN],
                    "utls": { "enabled": true, "fingerprint": "chrome" },
                    "reality": { "enabled": true, "public_key": REALITY_PBK } } })),
            "REALITY 用不上指定的证书或公钥指纹，没有带进来。".into(),
        ),
        (
            format!("vless://{UUID}@203.0.113.76:443?security=reality&sni=www.example.com&pbk={REALITY_PBK}&fp=chrome&allowInsecure=1#r"),
            "REALITY 用不上“不校验证书”，没有带进来。".into(),
        ),
        (
            format!("vless://{UUID}@203.0.113.77:443?security=reality&sni=www.example.com&pbk={REALITY_PBK}#r"),
            "REALITY 一定要有浏览器指纹，这里没有给，用了 chrome。".into(),
        ),
        (
            format!("vless://{UUID}@203.0.113.78:443?security=reality&sni=www.example.com&pbk={REALITY_PBK}&fp=chrome&spx=%2F#r"),
            "网络核心用不上 REALITY 的“spx”（spiderX），没有带进来。".into(),
        ),
        (
            format!("vless://{UUID}@203.0.113.79:443?security=tls&sni=a.example.com&type=grpc&serviceName=g&mode=multi#g"),
            "网络核心的 gRPC 只有 gun 一种模式，写的“mode”没有带进来。".into(),
        ),
        (
            format!("vless://{UUID}@203.0.113.80:443?security=tls&sni=a.example.com&type=grpc&serviceName=g&authority=x.example.com#g"),
            "gRPC 的“authority”没有带进来。".into(),
        ),
        (
            format!("vless://{UUID}@203.0.113.81:443?security=tls&sni=a.example.com&flow=xtls-rprx-vision-udp443#f"),
            "流控“xtls-rprx-vision-udp443”按“xtls-rprx-vision”处理了。".into(),
        ),
        (
            format!("trojan://{PASSWORD}@203.0.113.82:443?sni=a.example.com&sni=b.example.com#d"),
            "“sni”写了不止一次，只用了第一个。".into(),
        ),
        (
            format!("hysteria2://{PASSWORD}@203.0.113.83:443/?sni=a.example.com&fp=chrome#h"),
            "这种协议基于 QUIC，用不上浏览器指纹，没有带进来。".into(),
        ),
        (
            outbound(json!({ "type": "hysteria2", "tag": "h", "server": "203.0.113.84",
                "server_ports": ["20000:20010"], "hop_interval": "1s", "password": PASSWORD,
                "tls": { "enabled": true, "server_name": "a.example.com" } })),
            "端口跳跃间隔要在 5 到 3600 秒之间，改用了默认的 30 秒。".into(),
        ),
        (
            outbound(json!({ "type": "hysteria2", "tag": "h", "server": "203.0.113.85", "server_port": 443,
                "password": PASSWORD, "tls": { "enabled": true, "server_name": "a.example.com",
                "certificate_public_key_sha256": [PIN], "insecure": true } })),
            "已经固定了公钥指纹，“不校验证书”没有带进来。".into(),
        ),
        (
            format!("tuic://{UUID}:{PASSWORD}@203.0.113.86:443?sni=a.example.com&congestion_control=foo#t"),
            "写的拥塞控制算法轻舟不认识，改用了 cubic。".into(),
        ),
        (
            format!("tuic://{UUID}:{PASSWORD}@203.0.113.87:443?sni=a.example.com&udp_relay_mode=foo#t"),
            "写的 UDP 转发模式轻舟不认识，改用了 native。".into(),
        ),
        (
            format!("tuic://{UUID}:{PASSWORD}@203.0.113.88:443?sni=a.example.com&disable_sni=1#t"),
            "“disable_sni”没有带进来。".into(),
        ),
        (
            format!("vmess://{}", b64(&format!(
                r#"{{"add":"203.0.113.89","port":80,"id":"{UUID}","scy":"auto","net":"ws","path":"/w","sni":"a.example.com"}}"#
            ))),
            "这条线路没有开 TLS，“sni”没有带进来。".into(),
        ),
        (
            format!("trojan://{PASSWORD}@203.0.113.90:443?sni=a.example.com&allowInsecure=1#i"),
            "这条线路不校验服务器证书，按你的选择导入了。".into(),
        ),
        (
            format!("vless://{UUID}@203.0.113.91:443?security=tls&sni=a.example.com&pcs=0123abcd#p"),
            "导入的内容给的是整张证书的指纹，网络核心只能固定公钥指纹，改成了按系统证书校验。".into(),
        ),
        (
            format!("trojan://{PASSWORD}@203.0.113.92:443?sni=a.example.com&fp=safari16#f"),
            "这条线路写的浏览器指纹“safari16”轻舟不认识，改用了 chrome。".into(),
        ),
        (
            format!("trojan://{PASSWORD}@203.0.113.93:443?sni=a.example.com#{}", "长".repeat(100)),
            "名称太长，截短了。".into(),
        ),
        (
            format!("trojan://{PASSWORD}@203.0.113.94:443?sni=a.example.com#a%0Ab"),
            "名称里的换行、控制字符或看不见的字符去掉了。".into(),
        ),
        (
            format!("trojan://{PASSWORD}@203.0.113.95:443?sni=a.example.com"),
            "导入的内容没有给名称，按协议和服务器起了一个。".into(),
        ),
        (
            format!("trojan://{PASSWORD}@192.168.1.10:443?sni=a.example.com#lan"),
            "服务器是局域网私有地址，只有服务器确实在你的局域网里时才能用。".into(),
        ),
        (
            format!("trojan://{PASSWORD}@203.0.113.96:443?sni={}#idn", pct("例子.example")),
            "TLS 服务器名（SNI）含有非英文字符，按“xn--fsqu00a.example”连接，请确认不是形近字仿冒域名。".into(),
        ),
        (
            json!({ "outbounds": [trojan_json(json!({})), { "type": "direct", "tag": "direct" }],
                "route": { "final": "t" } })
            .to_string(),
            "配置里的路由、DNS、入站等设置没有带进来，分流和 DNS 由轻舟决定。".into(),
        ),
        (
            json!({ "outbounds": [trojan_json(json!({})), { "type": "direct", "tag": "direct" }] }).to_string(),
            "1 个不是线路的出站（直连、拦截、选择器、自动测速等）没有带进来。".into(),
        ),
        (
            format!(
                "proxies:\n  - {{name: c, type: trojan, server: 203.0.113.97, port: 443, password: {PASSWORD}, sni: a.example.com}}\nrules:\n  - MATCH,DIRECT\n"
            ),
            "配置里的规则、分组、DNS 等设置没有带进来，分流和 DNS 由轻舟决定。".into(),
        ),
        (
            format!(
                "proxies:\n  - {{name: c, type: trojan, server: 203.0.113.98, port: 443, password: {PASSWORD}, sni: a.example.com}}\nproxy-providers:\n  p:\n    type: http\n    url: https://p.example.com/x\n"
            ),
            "“proxy-providers”没有带进来：轻舟不会自动下载里面的远程地址，请把它们单独添加为订阅。".into(),
        ),
        (
            format!(
                "proxies:\n  - name: s\n    type: ss\n    server: 203.0.113.99\n    port: 443\n    cipher: 2022-blake3-aes-128-gcm\n    password: \"{SS_KEY_128}\"\n    udp: true\n    plugin: shadow-tls\n    plugin-opts:\n      host: www.example.com\n      password: {PASSWORD2}\n      version: 3\n"
            ),
            "这条线路（ShadowTLS）只能走 TCP，UDP 流量不会经过它。".into(),
        ),
    ]
}

#[test]
fn every_sentence_is_a_plain_full_sentence_with_its_exact_wording() {
    let mut failures = Vec::new();
    for (input, expected) in samples() {
        let got = sentences(&input);
        if !got.contains(&expected) {
            failures.push(format!("expected 「{expected}」, got {got:?}"));
        }
        for s in &got {
            check_rules(s);
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn sentences_that_only_appear_together_follow_the_rules_too() {
    // A trusted certificate together with "do not check".
    let pem = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----";
    let got = sentences(&outbound(trojan_json(json!({ "tls": { "enabled": true,
        "server_name": "a.example.com", "certificate": [pem], "insecure": true } }))));
    assert!(
        got.contains(&"已经指定了信任的证书，“不校验证书”没有带进来。".to_owned()),
        "{got:?}"
    );
    // ShadowTLS with "do not check".
    let got = sentences(&json!({ "outbounds": [
        { "type": "shadowsocks", "tag": "ss", "method": "aes-128-gcm", "password": PASSWORD, "detour": "st" },
        { "type": "shadowtls", "tag": "st", "server": "203.0.113.60", "server_port": 443, "version": 3,
          "password": PASSWORD2, "tls": { "enabled": true, "server_name": "www.example.com", "insecure": true } }
    ] }).to_string());
    assert!(
        got.contains(&"ShadowTLS 握手站点的证书一定会校验，“不校验证书”没有带进来。".to_owned()),
        "{got:?}"
    );
    // "Do not check" with a whole-certificate fingerprint.
    let got = sentences(&format!(
        "vless://{UUID}@203.0.113.61:443?security=tls&sni=a.example.com&pcs=0123abcd&allowInsecure=1#p"
    ));
    assert!(
        got.contains(&"这条线路不校验服务器证书（导入的内容给的是整张证书的指纹，网络核心只能固定公钥指纹，没法换用），按你的选择导入了。".to_owned()),
        "{got:?}"
    );
    // Too many entries in one paste.
    let many: Vec<String> = (0..501)
        .map(|i| {
            format!(
                "trojan://{PASSWORD}@203.0.113.{}:{}?sni=a.example.com#n{i}",
                i % 200 + 1,
                1000 + i
            )
        })
        .collect();
    let got = sentences(&many.join("\n"));
    assert!(
        got.contains(&"线路超过 500 条，后面的没有导入。".to_owned()),
        "{got:?}"
    );
    // A subscription address.
    let got = all_notices(&import_text("https://sub.example.com/link", &opts()));
    assert!(
        got.contains(&"这是订阅地址，要先下载订阅内容才能导入。".to_owned()),
        "{got:?}"
    );
    for s in got {
        check_rules(&s);
    }
}

#[test]
fn the_longest_field_names_still_fit() {
    // Field names are cut at 24 characters; the longest sentences around them still fit.
    let long = "y".repeat(40);
    let got = sentences(&outbound(trojan_json(
        json!({ format!("{long}_detour"): 1 }),
    )));
    for s in &got {
        check_rules(s);
    }
    let got = sentences(&format!(
        "trojan://{PASSWORD}@203.0.113.62:443?sni={}#idn",
        pct(&format!("{}.example", "例".repeat(30)))
    ));
    for s in &got {
        check_rules(s);
    }
    // A routing field nested in another object, with a long name.
    let got = sentences(&outbound(trojan_json(
        json!({ "tcp_fast_open": true, "fallback_network_type": ["cellular"] }),
    )));
    assert_eq!(got.len(), 2, "{got:?}");
    for s in &got {
        check_rules(s);
    }
}
