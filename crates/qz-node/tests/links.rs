#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use qz_node::{
    CertVerify, FailureKind, Fingerprint, Host, NodeSpec, NoticeCode, ObfsKind, Security, SsMethod,
    Transport, TuicCongestion, VlessFlow, VmessSecurity,
};

#[test]
fn every_sample_link_imports() {
    let all = sample_links().join("\n");
    let report = report(&all);
    let failures: Vec<_> = report.failures().collect();
    assert!(failures.is_empty(), "{failures:#?}");
    assert_eq!(report.nodes().count(), sample_links().len());
}

#[test]
fn shadowsocks_sip002_base64_userinfo() {
    let n = one(&sample_links()[0]);
    assert_eq!(n.draft.name.as_str(), "SS AEAD");
    let NodeSpec::Shadowsocks(s) = &n.draft.spec else {
        panic!()
    };
    assert_eq!(s.method, SsMethod::Aes256Gcm);
    assert_eq!(s.password.expose(), "fake-password-0123456789");
    assert_eq!(s.server.host.to_config_string(), "203.0.113.1");
    assert_eq!(s.server.port.get(), 8388);
    assert!(s.udp);
}

#[test]
fn shadowsocks_2022_plain_userinfo() {
    let n = one(&sample_links()[1]);
    let NodeSpec::Shadowsocks(s) = &n.draft.spec else {
        panic!()
    };
    assert_eq!(s.method, SsMethod::Blake3Aes128Gcm);
    assert_eq!(s.password.expose(), SS_KEY_128);
}

#[test]
fn shadowsocks_legacy_base64_form() {
    let link = format!(
        "ss://{}#Old",
        b64("chacha20-ietf-poly1305:pa@ss:word@203.0.113.9:8000")
    );
    let n = one(&link);
    let NodeSpec::Shadowsocks(s) = &n.draft.spec else {
        panic!()
    };
    assert_eq!(s.method, SsMethod::Chacha20IetfPoly1305);
    assert_eq!(s.password.expose(), "pa@ss:word");
    assert_eq!(s.server.port.get(), 8000);
}

#[test]
fn shadowsocks_rejections() {
    let weak = format!("ss://{}@203.0.113.1:8388", b64url("rc4-md5:x"));
    assert_eq!(fail(&weak).kind, FailureKind::UnsupportedFeature);
    let none = format!("ss://{}@203.0.113.1:8388", b64url("none:x"));
    assert_eq!(fail(&none).kind, FailureKind::UnsupportedFeature);
    let bad_key = format!(
        "ss://{}@203.0.113.1:8388",
        pct("2022-blake3-aes-256-gcm:c2hvcnQ=")
    );
    assert_eq!(fail(&bad_key).kind, FailureKind::InvalidField);
    let plugin = format!(
        "ss://{}@203.0.113.1:8388?plugin=obfs-local%3Bobfs%3Dhttp",
        b64url("aes-128-gcm:x")
    );
    assert_eq!(fail(&plugin).kind, FailureKind::UnsupportedFeature);
    let unknown = format!("ss://{}@203.0.113.1:8388", b64url("rot13-gcm:x"));
    assert_eq!(fail(&unknown).kind, FailureKind::InvalidField);
    assert_eq!(fail("ss://!!!notbase64").kind, FailureKind::Malformed);
}

#[test]
fn shadowtls_plugin() {
    let n = one(&sample_links()[2]);
    let NodeSpec::ShadowTls(s) = &n.draft.spec else {
        panic!("{:?}", n.draft.spec)
    };
    assert_eq!(s.server_name.as_str(), "www.example.com");
    assert_eq!(s.password.expose(), PASSWORD2);
    assert_eq!(s.ss_password.expose(), SS_KEY_256);
    assert_eq!(s.fingerprint, Fingerprint::Chrome);
    let v2 = sample_links()[2].replace("version%3D3", "version%3D2");
    assert_eq!(fail(&v2).kind, FailureKind::UnsupportedFeature);
}

#[test]
fn vmess_base64_json() {
    let n = one(&sample_links()[3]);
    let NodeSpec::Vmess(v) = &n.draft.spec else {
        panic!()
    };
    assert_eq!(v.security, VmessSecurity::Auto);
    let Security::Tls(t) = &v.tls else { panic!() };
    assert_eq!(
        t.server_name
            .as_ref()
            .map(Host::to_config_string)
            .as_deref(),
        Some("node.example.com")
    );
    assert_eq!(t.alpn.len(), 2);
    assert_eq!(t.fingerprint, Some(Fingerprint::Chrome));
    let Some(Transport::Ws {
        path,
        host,
        early_data,
    }) = &v.transport
    else {
        panic!()
    };
    assert_eq!(path.as_str(), "/ray");
    assert_eq!(
        host.as_ref().map(Host::to_config_string).as_deref(),
        Some("cdn.example.com")
    );
    let ed = early_data.as_ref().unwrap();
    assert_eq!(ed.max_bytes.get(), 2048);
    assert_eq!(
        ed.header_name.as_ref().unwrap().as_str(),
        "Sec-WebSocket-Protocol"
    );
}

#[test]
fn vmess_rejections() {
    let legacy = format!(
        "vmess://{}",
        b64(&format!(
            r#"{{"add":"203.0.113.1","port":443,"id":"{UUID}","aid":"64"}}"#
        ))
    );
    assert_eq!(fail(&legacy).kind, FailureKind::UnsupportedFeature);
    let plain = format!(
        "vmess://{}",
        b64(&format!(
            r#"{{"add":"203.0.113.1","port":443,"id":"{UUID}","scy":"none"}}"#
        ))
    );
    assert_eq!(fail(&plain).kind, FailureKind::InvalidField);
    let bad_id = format!(
        "vmess://{}",
        b64(r#"{"add":"203.0.113.1","port":443,"id":"not-a-uuid"}"#)
    );
    assert_eq!(fail(&bad_id).kind, FailureKind::InvalidField);
    let kcp = format!(
        "vmess://{}",
        b64(&format!(
            r#"{{"add":"203.0.113.1","port":443,"id":"{UUID}","net":"kcp"}}"#
        ))
    );
    assert_eq!(fail(&kcp).kind, FailureKind::UnsupportedFeature);
    let http_header = format!(
        "vmess://{}",
        b64(&format!(
            r#"{{"add":"203.0.113.1","port":443,"id":"{UUID}","net":"tcp","type":"http"}}"#
        ))
    );
    assert_eq!(fail(&http_header).kind, FailureKind::UnsupportedFeature);
    assert_eq!(fail("vmess://bm90IGpzb24=").kind, FailureKind::Malformed);
    let array = format!("vmess://{}", b64("[1,2,3]"));
    assert_eq!(fail(&array).kind, FailureKind::Malformed);
}

#[test]
fn vmess_unknown_json_keys_are_reported() {
    let link = format!(
        "vmess://{}",
        b64(&format!(
            r#"{{"add":"203.0.113.1","port":443,"id":"{UUID}","tls":"tls","detour":"evil","x":"1"}}"#
        ))
    );
    let n = one(&link);
    assert!(
        n.notices
            .iter()
            .any(|x| x.code == NoticeCode::DroppedRoutingField
                && x.field.as_deref() == Some("detour"))
    );
    assert!(
        n.notices
            .iter()
            .any(|x| x.code == NoticeCode::DroppedField && x.field.as_deref() == Some("x"))
    );
}

#[test]
fn vless_reality_vision() {
    let n = one(&sample_links()[4]);
    let NodeSpec::Vless(v) = &n.draft.spec else {
        panic!()
    };
    assert_eq!(v.flow, Some(VlessFlow::Vision));
    let Security::Reality(r) = &v.security else {
        panic!()
    };
    assert_eq!(r.server_name.as_str(), "www.example.com");
    assert_eq!(r.short_id.as_str(), "0123abcd");
    assert_eq!(r.public_key.to_base64(), REALITY_PBK);
    assert!(v.transport.is_none());
}

#[test]
fn vless_grpc_and_variants() {
    let n = one(&sample_links()[5]);
    let NodeSpec::Vless(v) = &n.draft.spec else {
        panic!()
    };
    assert!(
        matches!(&v.transport, Some(Transport::Grpc { service_name }) if service_name.as_str() == "grpcsvc")
    );
    // VLESS without TLS or REALITY is refused: the connection would not be encrypted.
    for plain in [
        format!("vless://{UUID}@203.0.113.1:80?type=ws&path=%2F#plain"),
        format!("vless://{UUID}@203.0.113.1:80?security=none"),
    ] {
        let f = fail(&plain);
        assert_eq!(f.kind, FailureKind::UnsupportedFeature);
        assert!(f.message.contains("不加密"), "{}", f.message);
    }
}

#[test]
fn ipv6_servers_are_refused() {
    for link in [
        format!("trojan://{PASSWORD}@[2001:db8::1]:443?sni=t.example.com"),
        format!("vless://{UUID}@[2001:db8::2]:443?security=tls&sni=v.example.com"),
        format!("hy2://{PASSWORD}@[2001:db8::3]:443/?sni=h.example.com"),
    ] {
        let f = fail(&link);
        assert_eq!(f.kind, FailureKind::ServerRejected, "{link}");
        assert!(f.message.contains("IPv6"), "{}", f.message);
    }
    // A domain server is fine, and IPv6 local WireGuard addresses are fine.
    one(&format!("trojan://{PASSWORD}@v6only.example.com:443"));
}

#[test]
fn vless_rejections() {
    let enc = format!("vless://{UUID}@203.0.113.1:443?encryption=mlkem768x25519plus&security=tls");
    assert_eq!(fail(&enc).kind, FailureKind::UnsupportedFeature);
    let vision_ws = format!(
        "vless://{UUID}@203.0.113.1:443?security=tls&flow=xtls-rprx-vision&type=ws&sni=a.example.com"
    );
    assert_eq!(fail(&vision_ws).kind, FailureKind::InvalidField);
    let vision_plain = format!("vless://{UUID}@203.0.113.1:443?flow=xtls-rprx-vision");
    assert_eq!(fail(&vision_plain).kind, FailureKind::UnsupportedFeature);
    let reality_no_key =
        format!("vless://{UUID}@203.0.113.1:443?security=reality&sni=www.example.com");
    assert_eq!(fail(&reality_no_key).kind, FailureKind::MissingField);
    let reality_ip_sni =
        format!("vless://{UUID}@203.0.113.1:443?security=reality&pbk={REALITY_PBK}");
    assert_eq!(fail(&reality_ip_sni).kind, FailureKind::MissingField);
    let bad_sid = format!(
        "vless://{UUID}@203.0.113.1:443?security=reality&sni=a.example.com&pbk={REALITY_PBK}&sid=xyz"
    );
    assert_eq!(fail(&bad_sid).kind, FailureKind::InvalidField);
    // sing-box 1.14.2 panics on a short id longer than 16 hex digits; it must never get one.
    let long_sid = format!(
        "vless://{UUID}@203.0.113.1:443?security=reality&sni=a.example.com&pbk={REALITY_PBK}&sid=0123456789abcdef01"
    );
    assert_eq!(fail(&long_sid).kind, FailureKind::InvalidField);
    let odd_sid = format!(
        "vless://{UUID}@203.0.113.1:443?security=reality&sni=a.example.com&pbk={REALITY_PBK}&sid=abc"
    );
    assert_eq!(fail(&odd_sid).kind, FailureKind::InvalidField);
    let old_flow = format!("vless://{UUID}@203.0.113.1:443?security=tls&flow=xtls-rprx-direct");
    assert_eq!(fail(&old_flow).kind, FailureKind::UnsupportedFeature);
    let xhttp = format!("vless://{UUID}@203.0.113.1:443?security=tls&type=xhttp");
    assert_eq!(fail(&xhttp).kind, FailureKind::UnsupportedFeature);
    assert_eq!(
        fail("vless://203.0.113.1:443").kind,
        FailureKind::MissingField
    );
}

#[test]
fn trojan_httpupgrade() {
    let n = one(&sample_links()[6]);
    let NodeSpec::Trojan(t) = &n.draft.spec else {
        panic!()
    };
    assert_eq!(t.password.expose(), PASSWORD);
    assert_eq!(t.tls.verify, CertVerify::System);
    assert!(
        matches!(&t.transport, Some(Transport::HttpUpgrade { path, .. }) if path.as_str() == "/up")
    );
    let none = format!("trojan://{PASSWORD}@203.0.113.1:443?security=none");
    assert_eq!(fail(&none).kind, FailureKind::UnsupportedFeature);
}

#[test]
fn insecure_is_refused_by_default_and_recorded_when_allowed() {
    let link = format!("trojan://{PASSWORD}@203.0.113.1:443?allowInsecure=1&sni=t.example.com#x");
    let f = fail(&link);
    assert_eq!(f.kind, FailureKind::InsecureRejected);
    assert!(f.message.contains("不校验"));
    let n = one_with(&link, &opts_insecure());
    assert!(n.draft.spec.skips_certificate_check());
    assert!(
        n.notices
            .iter()
            .any(|x| x.code == NoticeCode::CertificateUnchecked)
    );
    // allowInsecure=0 is not insecure.
    let ok = format!("trojan://{PASSWORD}@203.0.113.1:443?allowInsecure=0");
    assert!(!one(&ok).draft.spec.skips_certificate_check());
}

#[test]
fn hysteria2_variants() {
    let n = one(&sample_links()[7]);
    let NodeSpec::Hysteria2(h) = &n.draft.spec else {
        panic!()
    };
    assert_eq!(h.obfs.as_ref().unwrap().kind, ObfsKind::Salamander);
    assert_eq!(h.obfs.as_ref().unwrap().password.expose(), "fake-obfs-pass");
    assert!(h.hopping.is_none());
    let n = one(&sample_links()[8]);
    let NodeSpec::Hysteria2(h) = &n.draft.spec else {
        panic!()
    };
    let hop = h.hopping.as_ref().unwrap();
    assert_eq!(hop.ranges.len(), 2);
    assert_eq!(h.server.port.get(), 443);
    // Default port 443.
    let n = one(&format!(
        "hy2://{PASSWORD}@hy.example.com/?sni=hy.example.com"
    ));
    assert_eq!(n.draft.spec.server().port.get(), 443);
}

#[test]
fn hysteria2_pin_sha256_cannot_be_converted() {
    let link = format!("hysteria2://{PASSWORD}@203.0.113.5:443/?insecure=1&pinSHA256=deadbeef");
    let f = fail(&link);
    assert_eq!(f.kind, FailureKind::InsecureRejected);
    assert!(f.message.contains("整张证书"));
    let n = one(&format!(
        "hysteria2://{PASSWORD}@203.0.113.5:443/?pinSHA256=deadbeef"
    ));
    assert!(
        n.notices
            .iter()
            .any(|x| x.code == NoticeCode::PinNotConvertible)
    );
    let bad_obfs = format!("hysteria2://{PASSWORD}@203.0.113.5:443/?obfs=xor&obfs-password=a");
    assert_eq!(fail(&bad_obfs).kind, FailureKind::UnsupportedFeature);
    let no_obfs_pw = format!("hysteria2://{PASSWORD}@203.0.113.5:443/?obfs=salamander");
    assert_eq!(fail(&no_obfs_pw).kind, FailureKind::MissingField);
    let bad_ports = format!("hysteria2://{PASSWORD}@203.0.113.5:443,9-1/");
    assert_eq!(fail(&bad_ports).kind, FailureKind::InvalidField);
}

#[test]
fn tuic_v5_only() {
    let n = one(&sample_links()[9]);
    let NodeSpec::Tuic(t) = &n.draft.spec else {
        panic!()
    };
    assert_eq!(t.congestion, TuicCongestion::Bbr);
    assert_eq!(t.password.expose(), PASSWORD);
    let v4 = format!("tuic://{UUID}@203.0.113.6:443?sni=tuic.example.com");
    assert_eq!(fail(&v4).kind, FailureKind::UnsupportedFeature);
}

#[test]
fn wireguard_link() {
    let n = one(&sample_links()[10]);
    let NodeSpec::WireGuard(w) = &n.draft.spec else {
        panic!()
    };
    assert_eq!(w.local_address.len(), 2);
    assert_eq!(w.reserved, Some([1, 2, 3]));
    assert_eq!(w.private_key.expose(), WG_PRIVATE);
    assert_eq!(w.keepalive_secs, 0, "no keepalive given means off");
    assert_eq!(w.mtu, 1280);
    let no_addr = format!(
        "wireguard://{}@203.0.113.7:51820?publickey={}",
        pct(WG_PRIVATE),
        pct(WG_PUBLIC)
    );
    assert_eq!(fail(&no_addr).kind, FailureKind::MissingField);
    let bad_key = format!(
        "wireguard://abc@203.0.113.7:51820?publickey={}&address=10.0.0.2/32",
        pct(WG_PUBLIC)
    );
    assert_eq!(fail(&bad_key).kind, FailureKind::InvalidField);
    let tun_clash = format!(
        "wireguard://{}@203.0.113.7:51820?publickey={}&address=172.30.0.2/32",
        pct(WG_PRIVATE),
        pct(WG_PUBLIC)
    );
    assert_eq!(fail(&tun_clash).kind, FailureKind::InvalidField);
}

#[test]
fn anytls() {
    let n = one("anytls://fake%2Fpassword@any.example.com/?sni=real.example.com&insecure=0#Any");
    let NodeSpec::AnyTls(a) = &n.draft.spec else {
        panic!("{:?}", n.draft.spec)
    };
    // The port is optional in this link format.
    assert_eq!(a.server.port.get(), 443);
    assert_eq!(a.password.expose(), "fake/password");
    assert_eq!(
        a.tls.server_name.as_ref().map(Host::to_config_string),
        Some("real.example.com".to_owned())
    );
    assert!(n.notices.is_empty(), "{:?}", n.notices);
    // v2rayN writes the defaults out.
    let n = one("anytls://fake@203.0.113.9:8443?security=tls&type=tcp&headerType=none&fp=chrome#x");
    assert!(n.notices.is_empty(), "{:?}", n.notices);
    for (link, kind) in [
        ("anytls://203.0.113.9:443", FailureKind::MissingField),
        (
            "anytls://fake@203.0.113.9:443?type=ws",
            FailureKind::UnsupportedFeature,
        ),
        (
            "anytls://fake@203.0.113.9:443?security=reality&pbk=x",
            FailureKind::UnsupportedFeature,
        ),
        (
            "anytls://fake@203.0.113.9:443?security=none",
            FailureKind::UnsupportedFeature,
        ),
        (
            "anytls://fake@203.0.113.9:443?insecure=1",
            FailureKind::InsecureRejected,
        ),
    ] {
        assert_eq!(fail(link).kind, kind, "{link}");
    }
}

#[test]
fn unsupported_schemes_are_named() {
    for (link, word) in [
        ("ssr://abc", "ShadowsocksR"),
        ("hysteria://x@203.0.113.1:1", "Hysteria v1"),
        ("snell://x@203.0.113.1:1", "snell"),
        ("socks5://203.0.113.1:1080", "socks5"),
        ("foo://bar", "foo"),
    ] {
        let f = fail(link);
        assert_eq!(f.kind, FailureKind::UnsupportedProtocol, "{link}");
        assert!(f.message.contains(word), "{link}: {}", f.message);
    }
}

#[test]
fn server_address_policy() {
    for host in [
        "127.0.0.1",
        "1.1.1.1",
        "8.8.8.8",
        "223.5.5.5",
        "[::1]",
        "localhost",
        "0.0.0.0",
        "224.0.0.1",
        "172.30.0.1",
        "198.18.0.5",
        "[fdfe:dcba:9876::2]",
    ] {
        let f = fail(&format!("trojan://{PASSWORD}@{host}:443"));
        assert_eq!(f.kind, FailureKind::ServerRejected, "{host}");
    }
    let lan = one(&format!("trojan://{PASSWORD}@192.168.1.10:443"));
    assert!(
        lan.notices
            .iter()
            .any(|x| x.code == NoticeCode::PrivateServer)
    );
    let strict = qz_node::ImportOptions {
        address_policy: qz_node::AddressPolicy {
            private_servers: qz_node::PrivateServers::Reject,
        },
        ..opts()
    };
    assert_eq!(
        fail_with(&format!("trojan://{PASSWORD}@192.168.1.10:443"), &strict).kind,
        FailureKind::ServerRejected
    );
}

#[test]
fn bad_hosts_and_ports() {
    for link in [
        format!("trojan://{PASSWORD}@203.0.113.1:0"),
        format!("trojan://{PASSWORD}@203.0.113.1:65536"),
        format!("trojan://{PASSWORD}@203.0.113.1:-1"),
        format!("trojan://{PASSWORD}@203.0.113.1:44a"),
        format!("trojan://{PASSWORD}@127.1:443"),
        format!("trojan://{PASSWORD}@0x7f.1:443"),
        format!("trojan://{PASSWORD}@a_b.example.com:443"),
        format!("trojan://{PASSWORD}@{}.example.com:443", "a".repeat(64)),
        format!(
            "trojan://{PASSWORD}@{}:443",
            vec!["abcdefghij"; 30].join(".")
        ),
        format!("trojan://{PASSWORD}@[fe80::1%25eth0]:443"),
        format!("trojan://{PASSWORD}@exa%0Ample.com:443"),
    ] {
        let f = fail(&link);
        assert!(
            matches!(f.kind, FailureKind::InvalidField | FailureKind::Malformed),
            "{link}: {f:?}"
        );
    }
    assert_eq!(
        fail(&format!("trojan://{PASSWORD}@203.0.113.1")).kind,
        FailureKind::MissingField
    );
}

#[test]
fn idn_is_converted_and_flagged() {
    let n = one(&format!("trojan://{PASSWORD}@{}:443", pct("бanк.example")));
    let host = n.draft.spec.server().host.to_config_string();
    assert!(host.starts_with("xn--"), "{host}");
    assert!(n.notices.iter().any(|x| x.code == NoticeCode::Punycode));
    let n = one(&format!("trojan://{PASSWORD}@{host}:443"));
    assert!(n.notices.iter().any(|x| x.code == NoticeCode::Punycode));
    assert_eq!(
        fail(&format!("trojan://{PASSWORD}@xn--zz-.example:443")).kind,
        FailureKind::InvalidField
    );
}

#[test]
fn names_are_cleaned() {
    let n = one(&format!(
        "trojan://{PASSWORD}@203.0.113.1:443#a%0Ab%E2%80%AEc%00d"
    ));
    assert_eq!(n.draft.name.as_str(), "a bcd");
    assert!(n.notices.iter().any(|x| x.code == NoticeCode::NameCleaned));
    let n = one(&format!("trojan://{PASSWORD}@203.0.113.1:443"));
    assert_eq!(n.draft.name.as_str(), "Trojan 203.0.113.1:443");
    assert!(
        n.notices
            .iter()
            .any(|x| x.code == NoticeCode::NameGenerated)
    );
    let long = format!("trojan://{PASSWORD}@203.0.113.1:443#{}", "x".repeat(500));
    let n = one(&long);
    assert_eq!(n.draft.name.as_str().chars().count(), 64);
}

#[test]
fn duplicates_are_removed_with_stable_keys() {
    let a = format!("trojan://{PASSWORD}@203.0.113.1:443#A");
    let b = "trojan://other-password-x@203.0.113.1:443#B".to_owned();
    let c = format!("trojan://{PASSWORD}@203.0.113.1:444#C");
    let a_again = format!("trojan://{PASSWORD}@203.0.113.1:443#A2");
    let b_again = "trojan://other-password-x@203.0.113.1:443#B2".to_owned();
    // Same server with other credentials is another account and is kept; exact repeats are not.
    let r = report(&format!("{a}\n{b}\n{c}\n{a_again}\n{b_again}"));
    assert_eq!(r.nodes().count(), 3);
    let dups: Vec<_> = r.failures().collect();
    assert_eq!(dups.len(), 2);
    assert!(dups.iter().all(|d| d.kind == FailureKind::Duplicate));
    assert!(dups[0].message.contains("第 1 条"), "{}", dups[0].message);
    assert!(dups[1].message.contains("第 2 条"), "{}", dups[1].message);
    // The persistent key ignores credentials.
    let k1 = one(&a).dedup_key().clone();
    assert_eq!(k1, one(&b).dedup_key().clone());
    assert_ne!(k1, one(&c).dedup_key().clone());
    // The credential comparison itself.
    let sa = one(&a).draft.spec;
    assert!(sa.same_credentials(&one(&a_again).draft.spec));
    assert!(!sa.same_credentials(&one(&b).draft.spec));
    assert!(
        !sa.same_credentials(
            &one(&format!("trojan://{PASSWORD}x@203.0.113.1:443"))
                .draft
                .spec
        )
    );
    let vless = one(&sample_links()[4]).draft.spec;
    assert!(
        !sa.same_credentials(&vless),
        "different protocols never match"
    );
    let other_uuid = sample_links()[4].replace(UUID, "11111111-2222-4333-8444-555555555556");
    assert!(!vless.same_credentials(&one(&other_uuid).draft.spec));
    assert!(vless.same_credentials(&one(&sample_links()[4]).draft.spec));
    // Every protocol: a node matches itself.
    for l in sample_links() {
        let s = one(&l).draft.spec;
        assert!(s.same_credentials(&s.clone()), "{l}");
    }
}

#[test]
fn credential_variants_are_distinct_nodes() {
    let wg = |key: &str| {
        format!(
            "wireguard://{}@203.0.113.7:51820?publickey={}&address=10.7.0.2%2F32",
            pct(key),
            pct(WG_PUBLIC)
        )
    };
    let r = report(&format!(
        "{}\n{}\n{}",
        wg(WG_PRIVATE),
        wg(WG_PSK),
        wg(WG_PRIVATE)
    ));
    assert_eq!(r.nodes().count(), 2);
    assert_eq!(r.failures().count(), 1);
}

#[test]
fn dropped_query_parameters_are_reported() {
    let n = one(&format!(
        "trojan://{PASSWORD}@203.0.113.1:443?sni=a.example.com&foo=1&sni=b.example.com&ech=x"
    ));
    let fields: Vec<_> = n.notices.iter().filter_map(|x| x.field.clone()).collect();
    assert!(fields.contains(&"foo".to_owned()));
    assert!(fields.contains(&"sni".to_owned()), "duplicate reported");
    assert!(fields.contains(&"ech".to_owned()));
    let NodeSpec::Trojan(t) = &n.draft.spec else {
        panic!()
    };
    assert_eq!(
        t.tls.server_name.as_ref().unwrap().to_config_string(),
        "a.example.com"
    );
}

#[test]
fn failures_never_echo_secrets() {
    let secret = "TOPSECRET-should-never-appear";
    let links = [
        format!("trojan://{secret}@127.0.0.1:443"),
        format!("trojan://{secret}@203.0.113.1:443?allowInsecure=1"),
        format!("vless://{secret}@203.0.113.1:443"),
        format!(
            "ss://{}@203.0.113.1:1",
            b64url(&format!("rc4-md5:{secret}"))
        ),
        format!("ss://{}", b64(&format!("aes-128-gcm:{secret}@1.1.1.1:53"))),
        format!("hysteria2://{secret}@203.0.113.1:443/?obfs=bad&obfs-password={secret}"),
        format!("tuic://{secret}@203.0.113.1:443"),
        format!("wireguard://{secret}@203.0.113.1:51820?publickey={secret}&address=10.0.0.1"),
        format!(
            "vmess://{}",
            b64(&format!(
                r#"{{"add":"127.0.0.1","port":1,"id":"{secret}"}}"#
            ))
        ),
        format!("trojan://{secret}@203.0.113.1:443?sni={secret}%00"),
        format!("unknown://{secret}"),
    ];
    for l in &links {
        let r = report(l);
        let dbg = format!("{r:?}");
        assert!(!dbg.contains(secret), "{l}\n{dbg}");
        for f in r.failures() {
            assert!(
                !f.message.contains(secret) && !f.excerpt.contains(secret),
                "{l}"
            );
        }
    }
}

#[test]
fn https_line_is_a_subscription_address() {
    let r = report("https://sub.example.com/api?token=SECRETTOKEN");
    let f = r.failures().next().unwrap();
    assert_eq!(f.kind, FailureKind::SubscriptionAddress);
    assert!(!f.excerpt.contains("SECRETTOKEN"));
    assert!(
        r.notices
            .iter()
            .any(|x| x.code == NoticeCode::SubscriptionAddress)
    );
}

#[test]
fn an_unknown_fingerprint_becomes_chrome_and_says_so() {
    use qz_node::{Fingerprint, NoticeCode};
    let cases = [
        format!("trojan://{PASSWORD}@203.0.113.60:443?sni=a.example.com&fp=safari16#t"),
        format!("vless://{UUID}@203.0.113.61:443?security=tls&sni=a.example.com&fp=SuperBrowser#v"),
        format!(
            "vless://{UUID}@203.0.113.62:443?security=reality&sni=www.example.com&pbk={REALITY_PBK}&fp=chrome_999#r"
        ),
        format!(
            r#"{{"outbounds":[{{"type":"trojan","tag":"j","server":"203.0.113.63","server_port":443,"password":"{PASSWORD}",
            "tls":{{"enabled":true,"server_name":"a.example.com","utls":{{"enabled":true,"fingerprint":"firefox_120"}}}}}}]}}"#
        ),
    ];
    for text in &cases {
        let imported = one_with(text, &opts());
        let spec = format!("{:?}", imported.draft.spec);
        assert!(
            spec.contains("fingerprint: Some(Chrome)") || spec.contains("fingerprint: Chrome"),
            "{spec}"
        );
        let notes: Vec<_> = imported
            .notices
            .iter()
            .filter(|n| n.code == NoticeCode::FingerprintReplaced)
            .collect();
        assert_eq!(notes.len(), 1, "{text}: {:?}", imported.notices);
        assert!(notes[0].message.starts_with("这条线路写的浏览器指纹“"));
        assert!(notes[0].message.ends_with("”轻舟不认识，改用了 chrome。"));
        // REALITY does not add a second note about its default.
        assert!(
            !imported
                .notices
                .iter()
                .any(|n| n.message.contains("REALITY 一定要有浏览器指纹")),
            "{:?}",
            imported.notices
        );
    }
    let n = one_with(
        &format!("trojan://{PASSWORD}@203.0.113.60:443?sni=a.example.com&fp=safari16#t"),
        &opts(),
    );
    assert_eq!(
        n.notices
            .iter()
            .find(|x| x.code == NoticeCode::FingerprintReplaced)
            .unwrap()
            .message,
        "这条线路写的浏览器指纹“safari16”轻舟不认识，改用了 chrome。"
    );
    // A long made-up name is shortened in the sentence.
    let long = "x".repeat(60);
    let n = one_with(
        &format!("trojan://{PASSWORD}@203.0.113.60:443?sni=a.example.com&fp={long}#t"),
        &opts(),
    );
    let m = &n
        .notices
        .iter()
        .find(|x| x.code == NoticeCode::FingerprintReplaced)
        .unwrap()
        .message;
    assert!(m.chars().count() <= 64, "{m}");
    // No name, or an empty one: the default, without a note.
    for text in [
        format!("trojan://{PASSWORD}@203.0.113.64:443?sni=a.example.com#t"),
        format!("trojan://{PASSWORD}@203.0.113.64:443?sni=a.example.com&fp=#t"),
    ] {
        let n = one_with(&text, &opts());
        assert!(
            n.notices
                .iter()
                .all(|x| x.code != NoticeCode::FingerprintReplaced)
        );
        assert!(format!("{:?}", n.draft.spec).contains("fingerprint: None"));
    }
    // Every accepted name is kept as it is, in any case.
    for fp in Fingerprint::ALL {
        let n = one_with(
            &format!(
                "trojan://{PASSWORD}@203.0.113.65:443?sni=a.example.com&fp={}#t",
                fp.as_str().to_uppercase()
            ),
            &opts(),
        );
        assert!(
            n.notices
                .iter()
                .all(|x| x.code != NoticeCode::FingerprintReplaced)
        );
    }
}

#[test]
fn imported_secrets_are_tidied_in_one_place() {
    use qz_node::NodeSpec;
    // A link with a quoted, padded password; a sing-box outbound with one; a WireGuard key.
    let link = one(&format!(
        "trojan://{}@203.0.113.70:443?sni=a.example.com#q",
        "%20%22fake-pass%22%20"
    ));
    let NodeSpec::Trojan(t) = &link.draft.spec else {
        panic!()
    };
    assert_eq!(t.password.expose(), "fake-pass");
    let json = one(
        r#"{"outbounds":[{"type":"trojan","tag":"t","server":"203.0.113.71","server_port":443,"password":"  'fake-pass'  ","tls":{"enabled":true,"server_name":"a.example.com"}}]}"#,
    );
    let NodeSpec::Trojan(t) = &json.draft.spec else {
        panic!()
    };
    assert_eq!(t.password.expose(), "fake-pass");
}
