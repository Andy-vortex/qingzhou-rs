//! OpenVPN profiles: what is read, what is refused, and that a line survives storing, editing and
//! being written as configuration and read back.
#![cfg(feature = "samples")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{one, opts};
use qz_node::samples::{OPENVPN_CRYPT_V2_KEY, openvpn_profile};
use qz_node::{
    AddressPolicy, ControlWrapKind, EditField, FailureKind, Full, GenerateError, GenerateOptions,
    ImportedNode, KeyDirection, MergeError, Node, NodeEdits, NodeId, NodeSpec, NoticeCode,
    OpenVpnCipher, OpenVpnCompression, OpenVpnDigest, OpenVpnNameCheck, OpenVpnNetwork,
    OpenVpnSpec, OutboundTag, Protocol, Secret, SecretBag, SecretSlot, SourceFormat, edit_node,
    generate, import_text, import_text_keeping_secrets, secret_slots, validate_generated,
};
use serde_json::json;

const LOGIN: &str = "<auth-user-pass>\nfake-user\nfake pass#1\n</auth-user-pass>\n";

fn spec(n: &ImportedNode) -> &OpenVpnSpec<Full> {
    match &n.draft.spec {
        NodeSpec::OpenVpn(o) => o,
        other => panic!("{other:?}"),
    }
}

fn node(n: ImportedNode) -> Node {
    n.draft.into_node(NodeId::parse("line-1").unwrap())
}

fn codes(n: &ImportedNode) -> Vec<NoticeCode> {
    n.notices.iter().map(|n| n.code).collect()
}

/// The refusal of a profile with `tags` removed and `added` appended.
fn refused(tags: &[&str], added: &str) -> (FailureKind, String) {
    let report = import_text(&openvpn_profile(tags, added), &opts());
    assert_eq!(report.format, Some(SourceFormat::OpenVpnConf));
    let f = report.failures().next().expect("refused");
    (f.kind, f.message.clone())
}

fn json_of(n: &Node) -> serde_json::Value {
    let g = generate(
        n,
        &OutboundTag::new("a").unwrap(),
        &GenerateOptions::default(),
    )
    .unwrap();
    validate_generated(&g).unwrap();
    assert!(g.outbounds.is_empty());
    g.endpoints[0].clone()
}

#[test]
fn a_complete_profile() {
    let n = one(&openvpn_profile(&[], LOGIN));
    assert_eq!(n.draft.spec.protocol(), Protocol::OpenVpn);
    assert_eq!(n.draft.source.format, SourceFormat::OpenVpnConf);
    assert_eq!(codes(&n), [NoticeCode::NameGenerated]);
    let o = spec(&n);
    assert_eq!(o.server.host.to_config_string(), "vpn.example.com");
    assert_eq!(o.server.port.get(), 1194);
    assert_eq!(o.network, OpenVpnNetwork::Udp);
    let login = o.login.as_ref().unwrap();
    assert_eq!(login.username, "fake-user");
    assert_eq!(login.password.as_ref().unwrap().expose(), "fake pass#1");
    assert!(o.client.is_some());
    let control = o.control.as_ref().unwrap();
    assert_eq!(
        (control.kind, control.direction),
        (ControlWrapKind::TlsCrypt, None)
    );
    assert!(o.require_server_role);
    assert_eq!(o.ciphers, OpenVpnCipher::DEFAULTS);
    assert_eq!(o.fallback_cipher, Some(OpenVpnCipher::Aes256Gcm));
    assert_eq!(o.auth, OpenVpnDigest::Sha256);
    assert_eq!(o.compression, None);
    assert!(!n.draft.spec.missing_login());
    let debug = format!("{n:?}");
    assert!(!debug.contains("fake pass"));
    assert!(!debug.contains("PRIVATE KEY"));

    let j = json_of(&node(n));
    assert_eq!(j["type"], "openvpn-client");
    assert_eq!(j["route_no_pull"], true);
    assert_eq!(j["system"], false);
    assert_eq!(j["password"], "fake pass#1");
    assert_eq!(j["tls"]["remote_certificate_tls"], "server");
    assert!(
        j["tls"]["client_key"][0]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN PRIVATE KEY-----\n")
    );
}

#[test]
fn windows_line_endings_and_base64_bodies() {
    let text = openvpn_profile(&[], LOGIN).replace('\n', "\r\n");
    let n = one(&format!("\u{feff}{text}"));
    assert_eq!(spec(&n), spec(&one(&openvpn_profile(&[], LOGIN))));
}

#[test]
fn a_profile_that_asks_for_a_login_is_kept_until_it_is_filled_in() {
    for added in [
        "auth-user-pass\n",
        "auth-user-pass pass.txt\n",
        "<auth-user-pass>\n</auth-user-pass>\n",
    ] {
        let n = one(&openvpn_profile(&[], added));
        assert!(codes(&n).contains(&NoticeCode::LoginMissing), "{added}");
        assert!(n.draft.spec.missing_login());
        let n = node(n);
        assert_eq!(
            secret_slots(&n.spec),
            [
                SecretSlot::Password,
                SecretSlot::ClientKey,
                SecretSlot::ControlKey
            ]
        );
        assert_eq!(
            generate(
                &n,
                &OutboundTag::new("a").unwrap(),
                &GenerateOptions::default()
            )
            .unwrap_err(),
            GenerateError::MissingLogin
        );
        // Stored and read back as it is.
        let (profile, bag) = n.split();
        assert_eq!(profile.merge(&bag).unwrap(), n);

        // One after the other, as someone fills in a form.
        let policy = AddressPolicy::default();
        let named = edit_node(
            &n,
            NodeEdits {
                fields: vec![(EditField::Username, " alice ".to_owned())],
                secrets: Vec::new(),
            },
            &policy,
        )
        .unwrap();
        assert!(named.spec.missing_login());
        let filled = edit_node(
            &Node {
                spec: named.spec,
                ..n.clone()
            },
            NodeEdits {
                fields: Vec::new(),
                secrets: vec![(
                    SecretSlot::Password,
                    Secret::from_input("fake-pw".to_owned()).unwrap(),
                )],
            },
            &policy,
        )
        .unwrap();
        assert!(!filled.spec.missing_login());
        let j = json_of(&Node {
            spec: filled.spec,
            ..n
        });
        assert_eq!(
            (&j["username"], &j["password"]),
            (&json!("alice"), &json!("fake-pw"))
        );
    }
}

#[test]
fn edits_that_make_no_sense_are_refused() {
    let n = node(one(&openvpn_profile(&[], LOGIN)));
    let policy = AddressPolicy::default();
    let edit = |fields, secrets| edit_node(&n, NodeEdits { fields, secrets }, &policy);
    let e = edit(vec![(EditField::Username, "  ".to_owned())], Vec::new()).unwrap_err();
    assert_eq!(e.field, Some(EditField::Username));
    for slot in [SecretSlot::ClientKey, SecretSlot::ControlKey] {
        let s = Secret::from_input("x".to_owned()).unwrap();
        let e = edit(Vec::new(), vec![(slot, s)]).unwrap_err();
        assert!(e.message.contains("重新导入"), "{}", e.message);
    }
    // Another server: everything else stays.
    let moved = edit(vec![(EditField::Port, "443".to_owned())], Vec::new()).unwrap();
    assert!(moved.notices.is_empty());
    let (NodeSpec::OpenVpn(a), NodeSpec::OpenVpn(b)) = (&moved.spec, &n.spec) else {
        panic!()
    };
    let mut want = b.as_ref().clone();
    want.server.port = a.server.port;
    assert_eq!(a.as_ref(), &want);
    // No login: no user name to change.
    let cert_only = node(one(&openvpn_profile(&[], "")));
    assert!(
        edit_node(
            &cert_only,
            NodeEdits {
                fields: vec![(EditField::Username, "a".to_owned())],
                secrets: Vec::new()
            },
            &policy
        )
        .is_err()
    );
}

#[test]
fn split_and_merge_keep_every_key() {
    for text in [
        openvpn_profile(&[], LOGIN),
        openvpn_profile(
            &["tls-crypt"],
            &format!("<tls-crypt-v2>\n{OPENVPN_CRYPT_V2_KEY}</tls-crypt-v2>\n"),
        ),
        openvpn_profile(&["cert", "key", "tls-crypt"], LOGIN),
    ] {
        let n = node(one(&text));
        let (profile, bag) = n.split();
        let stored = serde_json::to_string(&profile).unwrap();
        assert!(!stored.contains("PRIVATE KEY"));
        assert!(!stored.contains("fake pass"));
        let bag = SecretBag::from_bytes(&bag.to_bytes()).unwrap();
        let profile = serde_json::from_str::<qz_node::NodeProfile>(&stored).unwrap();
        assert_eq!(profile.merge(&bag).unwrap(), n);
        if !bag.is_empty() {
            assert!(matches!(
                profile.merge(&SecretBag::new()),
                Err(MergeError::MissingSecret(_))
            ));
        }
    }
}

#[test]
fn what_is_generated_reads_back_as_the_same_line() {
    let samples = qz_node::samples::samples();
    let mut seen = 0;
    for s in samples
        .iter()
        .filter(|s| s.name.starts_with("openvpn") && !s.name.ends_with("-resolved"))
    {
        seen += 1;
        let text = json!({ "endpoints": s.generated.endpoints }).to_string();
        let back = import_text_keeping_secrets(&text, &opts());
        let back = back.nodes().next().expect("reads back");
        assert_eq!(back.draft.spec, s.node.spec, "{}", s.name);
    }
    assert_eq!(seen, 3);
}

#[test]
fn directives_map_onto_the_line() {
    let ta = openvpn_profile(&[], "");
    let key = ta
        .split_once("<tls-crypt>\n")
        .unwrap()
        .1
        .split_once("\n</tls-crypt>")
        .unwrap()
        .0;
    let text = openvpn_profile(
        &["tls-crypt"],
        &format!(
            "proto tcp\ncipher AES-256-CBC\nauth SHA-512\ncomp-lzo\nverify-x509-name \"my server\" name-prefix\nsetenv FRIENDLY_NAME \"公司 VPN\"\ntls-auth [inline] 1\n<tls-auth>\n# comment\n{key}\n</tls-auth>\n"
        ),
    );
    let n = one(&text);
    assert_eq!(n.draft.name.as_str(), "公司 VPN");
    assert!(n.notices.is_empty(), "{:?}", n.notices);
    let o = spec(&n);
    assert_eq!(o.network, OpenVpnNetwork::Tcp);
    assert_eq!(o.fallback_cipher, Some(OpenVpnCipher::Aes256Cbc));
    assert_eq!(o.ciphers.len(), 4);
    assert_eq!(o.auth, OpenVpnDigest::Sha512);
    assert_eq!(o.compression, Some(OpenVpnCompression::Lzo));
    let name = o.server_name.as_ref().unwrap();
    assert_eq!(
        (name.value.as_str(), name.check),
        ("my server", OpenVpnNameCheck::NamePrefix)
    );
    let c = o.control.as_ref().unwrap();
    assert_eq!(
        (c.kind, c.direction),
        (ControlWrapKind::TlsAuth, Some(KeyDirection::Client))
    );
}

#[test]
fn several_servers_use_the_first_usable_one() {
    let base = openvpn_profile(&[], "").replace(
        "remote vpn.example.com 1194\n",
        "remote-random\n<connection>\nremote 2001:db8::1 1194 udp6\n</connection>\n<connection>\nremote b.example.com 443\nproto tcp\n</connection>\nremote c.example.com\n",
    );
    let n = one(&base);
    let o = spec(&n);
    assert_eq!(o.server.host.to_config_string(), "b.example.com");
    assert_eq!((o.server.port.get(), o.network), (443, OpenVpnNetwork::Tcp));
    let notice = n
        .notices
        .iter()
        .find(|n| n.field.as_deref() == Some("remote"))
        .unwrap();
    assert!(notice.message.contains("3 个服务器"));
    assert!(notice.message.contains("b.example.com"));
}

#[test]
fn routes_dns_and_scripts_are_dropped_once_each() {
    let mut added = String::from("dhcp-option DNS 10.0.0.1\nup /etc/up.sh\nsome-new-option 1\n");
    for i in 0..200 {
        added.push_str(&format!("route 10.0.{i}.0 255.255.255.0\n"));
    }
    let n = one(&openvpn_profile(&[], &added));
    let dropped: Vec<_> = n
        .notices
        .iter()
        .filter_map(|n| n.field.as_deref().map(|f| (n.code, f)))
        .collect();
    assert_eq!(
        dropped,
        [
            (NoticeCode::DroppedRoutingField, "dhcp-option"),
            (NoticeCode::DroppedRoutingField, "up"),
            (NoticeCode::DroppedField, "some-new-option"),
            (NoticeCode::DroppedRoutingField, "route"),
        ]
    );
}

#[test]
fn a_missing_server_check_is_pointed_out() {
    let text = openvpn_profile(&[], "").replace("remote-cert-tls server\n", "");
    let n = one(&text);
    assert!(codes(&n).contains(&NoticeCode::ServerRoleUnchecked));
    assert_eq!(json_of(&node(n))["tls"]["remote_certificate_tls"], "none");
    // A name check does the same job.
    let n = one(&format!("{text}verify-x509-name server name\n"));
    assert!(!codes(&n).contains(&NoticeCode::ServerRoleUnchecked));
}

#[test]
fn old_ciphers() {
    let base = openvpn_profile(&[], "").replace("cipher AES-256-GCM\n", "");
    // Named but not usable: servers that negotiate still work, and the user is told.
    let n = one(&format!("{base}cipher BF-CBC\n"));
    assert_eq!(spec(&n).fallback_cipher, None);
    assert!(codes(&n).contains(&NoticeCode::ValueReplaced));
    let n = one(&format!("{base}data-ciphers ?AES-128-GCM:BF-CBC\n"));
    assert_eq!(spec(&n).ciphers, [OpenVpnCipher::Aes128Gcm]);
    let report = import_text(&format!("{base}data-ciphers BF-CBC\n"), &opts());
    assert_eq!(
        report.failures().next().unwrap().kind,
        FailureKind::UnsupportedFeature
    );
}

#[test]
fn what_cannot_work_is_refused_with_the_reason() {
    use FailureKind as K;
    for (tags, added, kind, part) in [
        (&[][..], "dev tap0\n", K::UnsupportedFeature, "dev tap"),
        (
            &[],
            "secret static.key\n",
            K::UnsupportedFeature,
            "静态密钥",
        ),
        (&[], "pkcs12 me.p12\n", K::UnsupportedFeature, "PKCS#12"),
        (
            &[],
            "http-proxy 10.0.0.1 8080\n",
            K::UnsupportedFeature,
            "代理",
        ),
        (&[], "fragment 1300\n", K::UnsupportedFeature, "fragment"),
        (
            &[],
            "verify-hash AA:BB\n",
            K::UnsupportedFeature,
            "verify-hash",
        ),
        (
            &[],
            "<peer-fingerprint>\nAA\n</peer-fingerprint>\n",
            K::UnsupportedFeature,
            "peer-fingerprint",
        ),
        (
            &[],
            "static-challenge \"Code\" 1\n",
            K::UnsupportedFeature,
            "动态验证码",
        ),
        (&[], "auth MD5\n", K::UnsupportedFeature, "MD5"),
        (&[], "compress zstd\n", K::UnsupportedFeature, "zstd"),
        (
            &[],
            "proto tcp-server\n",
            K::UnsupportedFeature,
            "tcp-server",
        ),
        (
            &["ca"],
            "ca \"C:\\\\keys\\\\my ca.crt\"\n",
            K::UnsupportedFeature,
            "“my ca.crt”",
        ),
        (&["ca"], "", K::MissingField, "CA 证书"),
        (&["key"], "", K::MissingField, "私钥"),
        (&["cert", "key"], "", K::InvalidField, "认不出你是谁"),
        (&[], "<tls-crypt-v2>\nx\n", K::Malformed, "</tls-crypt-v2>"),
        (&[], "verify-x509-name \"open\n", K::Malformed, "引号"),
        (
            &["key"],
            "<key>\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nQUJD\n-----END ENCRYPTED PRIVATE KEY-----\n</key>\n",
            K::InvalidField,
            "密码保护",
        ),
        (
            &["tls-crypt"],
            "<tls-crypt>\nabc\n</tls-crypt>\n",
            K::InvalidField,
            "控制通道密钥",
        ),
    ] {
        let (k, message) = refused(tags, added);
        assert_eq!(k, kind, "{added}: {message}");
        assert!(message.contains(part), "{added}: {message}");
        // Only the file's name is shown, never where it is.
        assert!(!message.contains("keys"), "{message}");
    }
}

#[test]
fn accounts_on_one_server_are_different_lines() {
    let a = one(&openvpn_profile(&[], LOGIN));
    let b = one(&openvpn_profile(&[], &LOGIN.replace("fake-user", "other")));
    assert_eq!(a.draft.source.dedup_key, b.draft.source.dedup_key);
    assert!(!a.draft.spec.same_credentials(&b.draft.spec));
    assert!(a.draft.spec.same_credentials(&a.draft.spec));
    let tcp = one(&openvpn_profile(&[], &format!("proto tcp\n{LOGIN}")));
    assert_ne!(a.draft.source.dedup_key, tcp.draft.source.dedup_key);
}

#[test]
fn unsupported_endpoint_settings_are_refused() {
    let mut j = json_of(&node(one(&openvpn_profile(&[], LOGIN))));
    let import =
        |j: &serde_json::Value| import_text(&json!({"endpoints": [j]}).to_string(), &opts());
    assert_eq!(import(&j).nodes().count(), 1);
    for (key, value) in [
        ("mode", json!("static_key")),
        (
            "servers",
            json!([{"server": "a.example", "server_port": 1}]),
        ),
        ("static_challenge", json!("code")),
        ("fragment", json!(1300)),
    ] {
        let mut bad = j.clone();
        bad[key] = value;
        assert_eq!(import(&bad).nodes().count(), 0, "{key}");
    }
    j["tls"]["peer_fingerprint"] = json!(["aa"]);
    assert_eq!(import(&j).nodes().count(), 0);
}
