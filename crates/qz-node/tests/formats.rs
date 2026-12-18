#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use qz_node::{
    CertVerify, FailureKind, ImportEntry, NodeSpec, NoticeCode, Origin, Protocol, Security,
    SourceFormat, SsMethod, Transport, import, import_text,
};

#[test]
fn base64_subscription_body() {
    let body = b64(&sample_links().join("\r\n"));
    // Line-wrapped like many servers send it.
    let wrapped: String = body
        .as_bytes()
        .chunks(76)
        .map(|c| String::from_utf8_lossy(c).into_owned() + "\n")
        .collect();
    let r = import_text(&wrapped, &opts());
    assert_eq!(r.format, Some(SourceFormat::ShareLink));
    assert!(r.base64_wrapped);
    assert_eq!(
        r.nodes().count(),
        sample_links().len(),
        "{:#?}",
        r.failures().collect::<Vec<_>>()
    );
    assert!(r.nodes().all(|n| n.draft.source.base64_wrapped));
    // URL-safe alphabet without padding.
    let r = import_text(&b64url(&sample_links().join("\n")), &opts());
    assert_eq!(r.nodes().count(), sample_links().len());
}

#[test]
fn nested_base64_is_not_followed_twice() {
    let twice = b64(&b64(&sample_links()[0]));
    let r = import_text(&twice, &opts());
    assert_eq!(r.nodes().count(), 0);
    assert_eq!(
        r.failures().next().unwrap().kind,
        FailureKind::UnknownFormat
    );
}

const SINGBOX: &str = r#"{
  "log": {"level": "info"},
  "dns": {"servers": [{"type": "udp", "server": "192.0.2.53"}]},
  "route": {"final": "proxy"},
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "selector", "tag": "proxy", "outbounds": ["a"]},
    {"type": "vless", "tag": "VLESS 1", "server": "203.0.113.10", "server_port": 443,
     "uuid": "11111111-2222-4333-8444-555555555555", "flow": "xtls-rprx-vision",
     "detour": "direct", "bind_interface": "eth9", "routing_mark": 7, "domain_resolver": "x",
     "multiplex": {"enabled": true},
     "tls": {"enabled": true, "server_name": "www.example.com",
             "utls": {"enabled": true, "fingerprint": "firefox"},
             "reality": {"enabled": true, "public_key": "dGVzdC1vbmx5LWZha2UtcmVhbGl0eS1wdWJrZXktMDQ", "short_id": "ab"},
             "certificate_path": "C:/evil.pem", "ech": {"enabled": true}}},
    {"type": "trojan", "tag": "T", "server": "node.example.com", "server_port": 443, "password": "fake-password-0123456789",
     "tls": {"enabled": true, "server_name": "node.example.com", "alpn": ["h2"],
             "certificate_public_key_sha256": ["dGVzdC1vbmx5LWZha2Utc3BraS1zaGEyNTYtcGluMDU="]},
     "transport": {"type": "ws", "path": "/ws", "headers": {"Host": "cdn.example.com", "X-Evil": "1"}, "max_early_data": 2048,
                   "early_data_header_name": "Sec-WebSocket-Protocol"}},
    {"type": "hysteria2", "tag": "H", "server": "203.0.113.11", "server_ports": ["20000:30000"], "hop_interval": "15s",
     "password": "fake-password-0123456789", "up_mbps": 100, "obfs": {"type": "salamander", "password": "fake-obfs"},
     "tls": {"enabled": true, "server_name": "hy.example.com", "insecure": false}},
    {"type": "tuic", "tag": "U", "server": "203.0.113.12", "server_port": 443, "uuid": "11111111-2222-4333-8444-555555555555",
     "password": "fake-password-0123456789", "congestion_control": "bbr", "zero_rtt_handshake": true,
     "tls": {"enabled": true, "server_name": "tuic.example.com", "alpn": ["h3"]}},
    {"type": "shadowsocks", "tag": "SS-in", "method": "2022-blake3-aes-128-gcm", "password": "ZmFrZS1zczIwMjItazEyOA==",
     "network": "tcp", "detour": "ST"},
    {"type": "shadowtls", "tag": "ST", "server": "198.51.100.20", "server_port": 443, "version": 3,
     "password": "fake-shadowtls-password-0123",
     "tls": {"enabled": true, "server_name": "www.example.com", "utls": {"enabled": true, "fingerprint": "chrome"}}},
    {"type": "vmess", "tag": "VM", "server": "203.0.113.13", "server_port": 80,
     "uuid": "11111111-2222-4333-8444-555555555555", "security": "aes-128-gcm", "alter_id": 0,
     "transport": {"type": "grpc", "service_name": "svc"}},
    {"type": "socks", "tag": "S", "server": "203.0.113.14", "server_port": 1080},
    {"type": "shadowtls", "tag": "lonely", "server": "198.51.100.21", "server_port": 443, "version": 3, "password": "x",
     "tls": {"enabled": true, "server_name": "www.example.com"}}
  ],
  "endpoints": [
    {"type": "wireguard", "tag": "WG", "system": true, "name": "wg0", "mtu": 1408, "listen_port": 51820,
     "address": ["10.8.0.2/32"], "private_key": "dGVzdC1vbmx5LWZha2Utd2ctcHJpdmF0ZS1rZXktMDE=",
     "peers": [{"address": "203.0.113.15", "port": 51820, "public_key": "dGVzdC1vbmx5LWZha2Utd2ctcHVibGljLWtleS0wMDI=",
                "pre_shared_key": "dGVzdC1vbmx5LWZha2Utd2ctcHJlc2hhcmVka2V5MDM=", "allowed_ips": ["10.0.0.0/8"],
                "persistent_keepalive_interval": 30, "reserved": [0, 1, 2]}]}
  ]
}"#;

#[test]
fn singbox_json() {
    let r = import_text(SINGBOX, &opts());
    assert_eq!(r.format, Some(SourceFormat::SingBoxJson));
    let nodes: Vec<_> = r.nodes().collect();
    let protocols: Vec<_> = nodes.iter().map(|n| n.draft.spec.protocol()).collect();
    assert_eq!(
        protocols,
        vec![
            Protocol::Vless,
            Protocol::Trojan,
            Protocol::Hysteria2,
            Protocol::Tuic,
            Protocol::ShadowTls,
            Protocol::Vmess,
            Protocol::WireGuard
        ]
    );
    let failures: Vec<_> = r.failures().collect();
    assert_eq!(failures.len(), 2, "{failures:#?}");
    assert_eq!(failures[0].kind, FailureKind::UnsupportedProtocol);
    assert_eq!(failures[1].kind, FailureKind::UnsupportedFeature);
    assert!(
        r.notices
            .iter()
            .any(|n| n.code == NoticeCode::IgnoredNonProxy && n.message.contains('2'))
    );

    // Dangerous fields are dropped and named.
    let vless = nodes[0];
    for f in [
        "detour",
        "bind_interface",
        "routing_mark",
        "domain_resolver",
        "multiplex",
        "tls.certificate_path",
        "tls.ech",
    ] {
        assert!(
            vless.notices.iter().any(|n| n.code == NoticeCode::DroppedRoutingField && n.field.as_deref() == Some(f)),
            "{f}: {:#?}",
            vless.notices
        );
    }
    let NodeSpec::Vless(v) = &vless.draft.spec else {
        panic!()
    };
    assert!(
        matches!(&v.security, Security::Reality(r) if r.fingerprint == qz_node::Fingerprint::Firefox)
    );

    let NodeSpec::Trojan(t) = &nodes[1].draft.spec else {
        panic!()
    };
    assert!(matches!(&t.tls.verify, CertVerify::PinnedPublicKey(p) if p.len() == 1));
    assert!(matches!(
        &t.transport,
        Some(Transport::Ws {
            early_data: Some(_),
            ..
        })
    ));
    assert!(
        nodes[1]
            .notices
            .iter()
            .any(|n| n.field.as_deref() == Some("transport.headers.X-Evil"))
    );

    let NodeSpec::Hysteria2(h) = &nodes[2].draft.spec else {
        panic!()
    };
    let hop = h.hopping.as_ref().unwrap();
    assert_eq!(hop.interval_secs, Some(15));
    assert_eq!(h.server.port.get(), 20000);
    assert!(
        nodes[2]
            .notices
            .iter()
            .any(|n| n.field.as_deref() == Some("up_mbps"))
    );

    let NodeSpec::ShadowTls(s) = &nodes[4].draft.spec else {
        panic!()
    };
    assert_eq!(s.method, SsMethod::Blake3Aes128Gcm);
    assert_eq!(s.server.host.to_config_string(), "198.51.100.20");

    let NodeSpec::WireGuard(w) = &nodes[6].draft.spec else {
        panic!()
    };
    assert_eq!(w.keepalive_secs, 30);
    assert_eq!(w.reserved, Some([0, 1, 2]));
    assert!(w.pre_shared_key.is_some());
    let wg_fields: Vec<_> = nodes[6]
        .notices
        .iter()
        .filter_map(|n| n.field.clone())
        .collect();
    for f in ["system", "name", "listen_port", "AllowedIPs"] {
        assert!(wg_fields.iter().any(|x| x == f), "{f}: {wg_fields:?}");
    }
}

#[test]
fn singbox_insecure_and_errors() {
    let insecure = r#"{"outbounds":[{"type":"trojan","tag":"t","server":"203.0.113.1","server_port":443,"password":"p",
        "tls":{"enabled":true,"insecure":true}}]}"#;
    assert_eq!(fail(insecure).kind, FailureKind::InsecureRejected);
    let n = one_with(insecure, &opts_insecure());
    assert!(n.draft.spec.skips_certificate_check());

    let realm = r#"{"outbounds":[{"type":"hysteria2","tag":"h","server":"203.0.113.1","server_port":443,"password":"p",
        "realm":{"server_url":"https://r.example.com"},"tls":{"enabled":true}}]}"#;
    assert_eq!(fail(realm).kind, FailureKind::UnsupportedFeature);

    assert_eq!(fail("{\"outbounds\": [").kind, FailureKind::Malformed);
    assert_eq!(fail("{\"hello\": 1}").kind, FailureKind::UnknownFormat);
    let wrong_type = r#"{"outbounds":[{"type":"trojan","tag":"t","server":["x"],"server_port":443,"password":"p"}]}"#;
    assert_eq!(fail(wrong_type).kind, FailureKind::InvalidField);
    let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
    assert_eq!(fail(&deep).kind, FailureKind::Malformed);
    let two_peers = r#"{"endpoints":[{"type":"wireguard","tag":"w","address":["10.0.0.2/32"],"private_key":"dGVzdC1vbmx5LWZha2Utd2ctcHJpdmF0ZS1rZXktMDE=",
        "peers":[{"address":"203.0.113.1","port":1,"public_key":"dGVzdC1vbmx5LWZha2Utd2ctcHVibGljLWtleS0wMDI=","allowed_ips":["0.0.0.0/0"]},
                 {"address":"203.0.113.2","port":1,"public_key":"dGVzdC1vbmx5LWZha2Utd2ctcHVibGljLWtleS0wMDI=","allowed_ips":["0.0.0.0/0"]}]}]}"#;
    assert_eq!(fail(two_peers).kind, FailureKind::UnsupportedFeature);
}

#[test]
fn single_outbound_and_array_forms() {
    let single = r#"{"type":"trojan","tag":"t","server":"203.0.113.1","server_port":443,"password":"p","tls":{"enabled":true}}"#;
    assert_eq!(one(single).draft.spec.protocol(), Protocol::Trojan);
    let arr = format!("[{single}]");
    assert_eq!(one(&arr).draft.spec.protocol(), Protocol::Trojan);
}

#[test]
fn legacy_wireguard_outbound() {
    let legacy = r#"{"outbounds":[{"type":"wireguard","tag":"old","server":"203.0.113.1","server_port":51820,
        "local_address":["10.0.0.2/32"],"private_key":"dGVzdC1vbmx5LWZha2Utd2ctcHJpdmF0ZS1rZXktMDE=",
        "peer_public_key":"dGVzdC1vbmx5LWZha2Utd2ctcHVibGljLWtleS0wMDI="}]}"#;
    assert_eq!(one(legacy).draft.spec.protocol(), Protocol::WireGuard);
}

#[test]
fn sip008() {
    let doc = format!(
        r#"{{"version":1,"servers":[
        {{"id":"x","remarks":"A","server":"203.0.113.1","server_port":8388,"password":"{SS_KEY_256}","method":"2022-blake3-aes-256-gcm"}},
        {{"remarks":"B","server":"203.0.113.2","server_port":8388,"password":"p","method":"aes-128-gcm","plugin":"v2ray-plugin"}}],
        "bytes_used":1}}"#
    );
    let r = import_text(&doc, &opts());
    assert_eq!(r.format, Some(SourceFormat::Sip008Json));
    assert_eq!(r.nodes().count(), 1);
    assert_eq!(
        r.failures().next().unwrap().kind,
        FailureKind::UnsupportedFeature
    );
}

const CLASH: &str = r#"
mixed-port: 7890
dns:
  enable: true
proxy-providers:
  remote:
    url: https://sub.example.com/p
proxies:
  - name: "SS 1"
    type: ss
    server: 203.0.113.20
    port: 8388
    cipher: aes-128-gcm
    password: fake-password-0123456789
    udp: false
  - name: STLS
    type: ss
    server: 198.51.100.30
    port: 443
    cipher: 2022-blake3-aes-128-gcm
    password: "ZmFrZS1zczIwMjItazEyOA=="
    plugin: shadow-tls
    client-fingerprint: safari
    plugin-opts:
      host: www.example.com
      password: fake-shadowtls-password-0123
      version: 3
  - {name: VM, type: vmess, server: vm.example.com, port: 443, uuid: 11111111-2222-4333-8444-555555555555, alterId: 0, cipher: auto, tls: true, servername: vm.example.com, network: ws, ws-opts: {path: /v, headers: {Host: cdn.example.com}}}
  - name: VL
    type: vless
    server: 203.0.113.21
    port: 443
    uuid: 11111111-2222-4333-8444-555555555555
    network: tcp
    tls: true
    flow: xtls-rprx-vision
    servername: www.example.com
    client-fingerprint: chrome
    reality-opts:
      public-key: dGVzdC1vbmx5LWZha2UtcmVhbGl0eS1wdWJrZXktMDQ
      short-id: 0123
  - name: TJ
    type: trojan
    server: tj.example.com
    port: 443
    password: fake-password-0123456789
    sni: tj.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: g
    dialer-proxy: other
    interface-name: eth0
  - name: HY
    type: hysteria2
    server: 203.0.113.22
    port: 443
    ports: 20000-30000
    password: fake-password-0123456789
    obfs: salamander
    obfs-password: fake-obfs
    sni: hy.example.com
    up: 100
  - name: TU
    type: tuic
    server: 203.0.113.23
    port: 443
    uuid: 11111111-2222-4333-8444-555555555555
    password: fake-password-0123456789
    congestion-controller: bbr
    reduce-rtt: true
    sni: tuic.example.com
  - name: WG
    type: wireguard
    server: 203.0.113.24
    port: 51820
    ip: 10.9.0.2
    ipv6: fd00:9::2
    private-key: dGVzdC1vbmx5LWZha2Utd2ctcHJpdmF0ZS1rZXktMDE=
    public-key: dGVzdC1vbmx5LWZha2Utd2ctcHVibGljLWtleS0wMDI=
    reserved: [1, 2, 3]
    mtu: 1408
  - name: Insecure
    type: trojan
    server: 203.0.113.25
    port: 443
    password: p
    skip-cert-verify: true
  - name: R
    type: ssr
    server: 203.0.113.26
    port: 1
  - name: H1
    type: vmess
    server: 203.0.113.27
    port: 443
    uuid: 11111111-2222-4333-8444-555555555555
    network: http
proxy-groups:
  - name: g
    type: select
    proxies: [VM]
rules:
  - MATCH,g
"#;

#[test]
fn clash_yaml() {
    let r = import_text(CLASH, &opts());
    assert_eq!(r.format, Some(SourceFormat::ClashYaml));
    let protocols: Vec<_> = r.nodes().map(|n| n.draft.spec.protocol()).collect();
    assert_eq!(
        protocols,
        vec![
            Protocol::Shadowsocks,
            Protocol::ShadowTls,
            Protocol::Vmess,
            Protocol::Vless,
            Protocol::Trojan,
            Protocol::Hysteria2,
            Protocol::Tuic,
            Protocol::WireGuard
        ]
    );
    let kinds: Vec<_> = r.failures().map(|f| f.kind).collect();
    assert_eq!(
        kinds,
        vec![
            FailureKind::InsecureRejected,
            FailureKind::UnsupportedProtocol,
            FailureKind::UnsupportedFeature
        ]
    );
    assert!(
        r.notices
            .iter()
            .any(|n| n.message.contains("proxy-providers"))
    );
    let nodes: Vec<_> = r.nodes().collect();
    let NodeSpec::Shadowsocks(s) = &nodes[0].draft.spec else {
        panic!()
    };
    assert!(!s.udp);
    let NodeSpec::ShadowTls(st) = &nodes[1].draft.spec else {
        panic!()
    };
    assert_eq!(st.fingerprint, qz_node::Fingerprint::Safari);
    let NodeSpec::Vless(v) = &nodes[3].draft.spec else {
        panic!()
    };
    assert!(matches!(&v.security, Security::Reality(r) if r.short_id.as_str() == "0123"));
    let tj = nodes[4];
    assert!(
        tj.notices
            .iter()
            .any(|n| n.field.as_deref() == Some("dialer-proxy")
                && n.code == NoticeCode::DroppedRoutingField)
    );
    let NodeSpec::WireGuard(w) = &nodes[7].draft.spec else {
        panic!()
    };
    assert_eq!(w.local_address.len(), 2);
    assert_eq!(w.mtu, 1408);
}

#[test]
fn clash_errors_and_aliases() {
    assert_eq!(fail("proxies: [unclosed").kind, FailureKind::Malformed);
    assert_eq!(
        fail("proxies:\n  hello: 1\n").kind,
        FailureKind::MissingField
    );
    let alias =
        "base: &b {type: trojan, server: 203.0.113.1, port: 443, password: p}\nproxies:\n  - *b\n";
    assert_eq!(fail(alias).kind, FailureKind::Malformed);
}

const WG_CONF: &str = "# exported
[Interface]
PrivateKey = dGVzdC1vbmx5LWZha2Utd2ctcHJpdmF0ZS1rZXktMDE=
Address = 10.0.0.2/24, fd00::2/64
DNS = 192.0.2.53
PostUp = echo pwned
MTU = 1420

[Peer]
PublicKey = dGVzdC1vbmx5LWZha2Utd2ctcHVibGljLWtleS0wMDI=
PresharedKey = dGVzdC1vbmx5LWZha2Utd2ctcHJlc2hhcmVka2V5MDM=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 203.0.113.30:51820
";

#[test]
fn wireguard_conf() {
    let n = one(WG_CONF);
    assert_eq!(n.draft.source.format, SourceFormat::WireGuardConf);
    let NodeSpec::WireGuard(w) = &n.draft.spec else {
        panic!()
    };
    assert_eq!(w.mtu, 1420);
    assert_eq!(w.local_address.len(), 2);
    assert_eq!(w.keepalive_secs, 0, "no PersistentKeepalive means off");
    assert!(
        !n.notices
            .iter()
            .any(|x| x.message.contains("PersistentKeepalive")),
        "{:#?}",
        n.notices
    );
    let fields: Vec<_> = n.notices.iter().filter_map(|x| x.field.clone()).collect();
    assert!(
        fields.contains(&"DNS".to_owned()) && fields.contains(&"PostUp".to_owned()),
        "{fields:?}"
    );
    assert!(
        !n.notices
            .iter()
            .any(|x| x.field.as_deref() == Some("AllowedIPs")),
        "full tunnel is not reported"
    );

    let two_peers =
        format!("{WG_CONF}\n[Peer]\nPublicKey = {WG_PUBLIC}\nEndpoint = 203.0.113.31:1\n");
    assert_eq!(fail(&two_peers).kind, FailureKind::UnsupportedFeature);
    let no_peer = "[Interface]\nPrivateKey = dGVzdC1vbmx5LWZha2Utd2ctcHJpdmF0ZS1rZXktMDE=\nAddress = 10.0.0.2/32\n";
    assert_eq!(fail(no_peer).kind, FailureKind::MissingField);
    let garbage = "[Interface]\nthis is not ini\n";
    assert_eq!(fail(garbage).kind, FailureKind::Malformed);
    let v6_endpoint = WG_CONF.replace("203.0.113.30:51820", "[2001:db8::30]:51820");
    assert_eq!(fail(&v6_endpoint).kind, FailureKind::ServerRejected);
    let with_keepalive = WG_CONF.replace("Endpoint", "PersistentKeepalive = 25\nEndpoint");
    let NodeSpec::WireGuard(w) = &one(&with_keepalive).draft.spec else {
        panic!()
    };
    assert_eq!(w.keepalive_secs, 25);
}

#[test]
fn whole_input_failures() {
    let big = vec![b'a'; qz_node::limits::MAX_INPUT_BYTES + 1];
    let r = import(&big, &opts());
    assert_eq!(r.failures().next().unwrap().kind, FailureKind::TooLarge);
    let r = import(&[0xff, 0xfe, 0x41, 0x00], &opts());
    assert_eq!(r.failures().next().unwrap().kind, FailureKind::NotText);
    let r = import(&[0x41, 0xc3, 0x28], &opts());
    assert_eq!(r.failures().next().unwrap().kind, FailureKind::NotText);
    let r = import(b"   \n\t ", &opts());
    assert_eq!(
        r.failures().next().unwrap().kind,
        FailureKind::UnknownFormat
    );
    let r = import(b"hello world, nothing to see", &opts());
    assert_eq!(
        r.failures().next().unwrap().kind,
        FailureKind::UnknownFormat
    );
    // BOM is accepted.
    let mut with_bom = b"\xEF\xBB\xBF".to_vec();
    with_bom.extend_from_slice(sample_links()[0].as_bytes());
    assert_eq!(import(&with_bom, &opts()).nodes().count(), 1);
}

#[test]
fn origin_is_recorded() {
    let o = qz_node::ImportOptions {
        origin: Origin::Subscription {
            id: qz_node::SubscriptionId::parse("sub1").unwrap(),
        },
        ..opts()
    };
    let n = one_with(&sample_links()[0], &o);
    assert_eq!(n.draft.source.origin, o.origin);
}

#[test]
fn node_limit_truncates() {
    let lines: Vec<String> = (0..600)
        .map(|i| format!("trojan://p@203.0.113.1:{}#n", 1000 + i))
        .collect();
    let r = import_text(&lines.join("\n"), &opts());
    assert_eq!(r.nodes().count(), qz_node::limits::MAX_NODES);
    assert!(r.notices.iter().any(|n| n.code == NoticeCode::Truncated));
}

#[test]
fn entry_limit_truncates_junk() {
    let lines = "x://y\n".repeat(5000);
    let r = import_text(&lines, &opts());
    assert_eq!(r.entries.len(), qz_node::limits::MAX_ENTRIES);
    assert!(r.notices.iter().any(|n| n.code == NoticeCode::Truncated));
    assert!(
        r.entries
            .iter()
            .all(|e| matches!(e, ImportEntry::Failed(_)))
    );
}
