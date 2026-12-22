//! Every protocol qz-node supports goes from a node to backup line parameters and back to the
//! very same node (secrets included), directly and through an encrypted file.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeSet;

use qz_backup::{
    BackupContent, BackupLine, LineBody, LineSourceInfo, WriteOptions, body_from_node,
    draft_from_line, read_backup, write_backup,
};
use qz_node::{
    ImportOptions, InsecurePolicy, Node, NodeDraft, NodeId, Origin, Protocol, SourceFormat,
    import_text,
};

/// Every protocol, from qz-node's samples plus cases the samples do not cover.
fn nodes() -> Vec<(String, Node)> {
    let mut out: Vec<(String, Node)> = qz_node::samples::samples()
        .into_iter()
        .filter(|s| !s.name.ends_with("-resolved"))
        .map(|s| (s.name.to_owned(), s.node))
        .collect();
    // Inside a JSON string: the line break is written as an escape.
    let pem_body = r"QUJD\nREVG";
    let extra = [
        (
            "trojan-certificate-grpc",
            format!(
                r#"{{"outbounds":[{{"type":"trojan","tag":"证书线路","server":"203.0.113.21","server_port":8443,"password":"fake-password-0123456789",
                "tls":{{"enabled":true,"server_name":"cert.example.com","certificate":["-----BEGIN CERTIFICATE-----\n{pem_body}\n-----END CERTIFICATE-----"],"utls":{{"enabled":true,"fingerprint":"safari"}}}},
                "transport":{{"type":"grpc","service_name":"svc.Name"}}}}]}}"#
            ),
        ),
        (
            "hysteria2-port-differs-from-ranges",
            r#"{"outbounds":[{"type":"hysteria2","tag":"h","server":"203.0.113.22","server_port":443,"server_ports":["20000:20100"],
            "password":"fake-password-0123456789","tls":{"enabled":true,"server_name":"hy.example.com","alpn":["h3","h2"]}}]}"#
                .to_owned(),
        ),
        (
            "vmess-no-tls-ws-early-data-in-path",
            r#"{"outbounds":[{"type":"vmess","tag":"v","server":"203.0.113.23","server_port":80,"uuid":"11111111-2222-4333-8444-555555555555",
            "security":"chacha20-poly1305","transport":{"type":"ws","path":"/x","max_early_data":4096}}]}"#
                .to_owned(),
        ),
        (
            "vless-tls-ip-sni-http-hosts",
            r#"{"outbounds":[{"type":"vless","tag":"x","server":"203.0.113.24","server_port":443,"uuid":"11111111-2222-4333-8444-555555555555",
            "tls":{"enabled":true,"server_name":"203.0.113.24","alpn":["h2"]},
            "transport":{"type":"http","path":"/h","host":["a.example.com","b.example.com"]}}]}"#
                .to_owned(),
        ),
        (
            "shadowsocks-domain-udp",
            "ss://chacha20-ietf-poly1305:fake-password-0123456789@ss.example.org:8389#域名".to_owned(),
        ),
        (
            "wireguard-no-keepalive-ipv6-address",
            "[Interface]\nPrivateKey = dGVzdC1vbmx5LWZha2Utd2ctcHJpdmF0ZS1rZXktMDE=\nAddress = 10.9.0.2/32, fd00:9::2/128\n[Peer]\nPublicKey = dGVzdC1vbmx5LWZha2Utd2ctcHVibGljLWtleS0wMDI=\nEndpoint = 203.0.113.25:51820\n"
                .to_owned(),
        ),
        (
            "openvpn-login-still-to-be-filled-in",
            qz_node::samples::openvpn_profile(&["cert", "key"], "auth-user-pass\n"),
        ),
        (
            "tuic-cubic-idn-sni",
            "tuic://11111111-2222-4333-8444-555555555555:fake-password-0123456789@203.0.113.26:443?sni=xn--fiqs8s.example.com&alpn=h3#tuic".to_owned(),
        ),
    ];
    // A chain of three certificates (about 6 KiB, given to the import as groups of lines) and a
    // certificate written on one long line.
    let line64 = "Q".repeat(64);
    let cert = format!(
        "-----BEGIN CERTIFICATE-----\n{}-----END CERTIFICATE-----",
        format!("{line64}\n").repeat(30)
    );
    let chain = [cert.clone(), cert.clone(), cert].join("\n");
    let groups: Vec<String> = chain
        .split('\n')
        .collect::<Vec<_>>()
        .chunks(10)
        .map(|c| c.join("\n"))
        .collect();
    let long_line = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
        "R".repeat(3000)
    );
    let mut extra: Vec<(&str, String)> = extra.into_iter().collect();
    for (name, certificate) in [
        ("trojan-certificate-chain", serde_json::json!(groups)),
        (
            "trojan-certificate-one-long-line",
            serde_json::json!(long_line),
        ),
    ] {
        extra.push((
            name,
            serde_json::json!({ "outbounds": [{
                "type": "trojan", "tag": name, "server": "203.0.113.27", "server_port": 443,
                "password": "fake-password-0123456789",
                "tls": { "enabled": true, "server_name": "cert.example.com", "certificate": certificate }
            }]})
            .to_string(),
        ));
    }
    let options = ImportOptions {
        insecure: InsecurePolicy::Allow,
        ..ImportOptions::manual()
    };
    for (name, text) in extra {
        let report = import_text(&text, &options);
        let failures: Vec<String> = report.failures().map(|f| f.message.clone()).collect();
        let imported = report.into_nodes();
        assert_eq!(imported.len(), 1, "{name} did not import: {failures:?}");
        let draft = imported.into_iter().next().unwrap().draft;
        out.push((
            name.to_owned(),
            draft.into_node(NodeId::parse("sample").unwrap()),
        ));
    }
    out
}

fn backup_line(node: &Node) -> BackupLine {
    BackupLine {
        body: body_from_node(node),
        name: Some(node.name.as_str().to_owned()),
        verification: None,
        via_relay: None,
        pinned: None,
        subscription: None,
        source: LineSourceInfo {
            origin: None,
            format: Some(node.source.format),
            base64_wrapped: Some(node.source.base64_wrapped),
        },
        name_edited: None,
        insecure_confirmed: Some(node.skips_certificate_check()),
    }
}

fn assert_same(name: &str, node: &Node, draft: &NodeDraft) {
    assert_eq!(draft.name, node.name, "{name}: name");
    assert_eq!(draft.source, node.source, "{name}: source");
    assert_eq!(draft.spec, node.spec, "{name}: parameters");
    assert!(draft.spec.same_credentials(&node.spec), "{name}: secrets");
}

#[test]
fn every_protocol_round_trips() {
    let nodes = nodes();
    let protocols: BTreeSet<&str> = nodes.iter().map(|(_, n)| n.spec.protocol().id()).collect();
    for p in [
        Protocol::Shadowsocks,
        Protocol::ShadowTls,
        Protocol::Vmess,
        Protocol::Vless,
        Protocol::Trojan,
        Protocol::AnyTls,
        Protocol::Hysteria2,
        Protocol::Tuic,
        Protocol::WireGuard,
        Protocol::OpenVpn,
    ] {
        assert!(protocols.contains(p.id()), "no sample for {}", p.id());
    }
    for (name, node) in &nodes {
        let line = backup_line(node);
        match (&line.body, node.spec.protocol()) {
            (LineBody::Config(v), Protocol::ShadowTls) => {
                assert_eq!(v["outbounds"].as_array().map(Vec::len), Some(2));
                assert_eq!(v.as_object().map(serde_json::Map::len), Some(1));
            }
            (LineBody::Outbound(_), p) if p != Protocol::ShadowTls => {}
            (body, p) => panic!("{name}: {body:?} for {p:?}"),
        }
        let draft = draft_from_line(&line, 0).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_same(name, node, &draft);
        // What this crate writes reads back without anything replaced or dropped.
        let (_, notices) = qz_backup::draft_and_notices_from_line(&line, 0).unwrap();
        assert!(notices.is_empty(), "{name}: {notices:?}");
    }
}

#[test]
fn every_protocol_round_trips_through_an_encrypted_file() {
    let nodes = nodes();
    let content = BackupContent {
        lines: Some(nodes.iter().map(|(_, n)| backup_line(n)).collect()),
        ..BackupContent::default()
    };
    let text = write_backup(
        &content,
        &WriteOptions {
            created_at_ms: 1_797_408_000_000,
            app_version: None,
            passphrase: Some("fake-passphrase"),
        },
    )
    .unwrap();
    let back = read_backup(&text)
        .unwrap()
        .open(Some("fake-passphrase"))
        .unwrap();
    assert_eq!(back, content);
    for (i, (name, node)) in nodes.iter().enumerate() {
        let draft = draft_from_line(&back.lines.as_ref().unwrap()[i], i).unwrap();
        assert_same(name, node, &draft);
    }
}

#[test]
fn name_and_source_override_what_the_parameters_say() {
    let (_, node) = nodes().into_iter().find(|(n, _)| n == "ss-aead").unwrap();
    let mut line = backup_line(&node);
    line.name = Some("新名字".to_owned());
    line.source = LineSourceInfo {
        origin: Some(qz_backup::LineOrigin::File),
        format: Some(SourceFormat::ClashYaml),
        base64_wrapped: Some(true),
    };
    let draft = draft_from_line(&line, 0).unwrap();
    assert_eq!(draft.name.as_str(), "新名字");
    assert_eq!(draft.source.origin, Origin::File);
    assert_eq!(draft.source.format, SourceFormat::ClashYaml);
    assert!(draft.source.base64_wrapped);
    // Without `source`, the provenance is that of reading the parameters.
    line.source = LineSourceInfo::default();
    let draft = draft_from_line(&line, 0).unwrap();
    assert_eq!(draft.source.origin, Origin::Manual);
    assert_eq!(draft.source.format, SourceFormat::SingBoxJson);
    assert!(!draft.source.base64_wrapped);
}

#[test]
fn the_written_parameters_are_plain_sing_box_objects() {
    for (name, node) in nodes() {
        let body = body_from_node(&node);
        let objects = match &body {
            LineBody::Outbound(v) => vec![v.clone()],
            LineBody::Config(v) => v["outbounds"].as_array().cloned().unwrap(),
            LineBody::Link(_) => panic!("{name}"),
        };
        for o in &objects {
            let t = o["type"].as_str().unwrap();
            assert!(
                [
                    "shadowsocks",
                    "shadowtls",
                    "vmess",
                    "vless",
                    "trojan",
                    "anytls",
                    "hysteria2",
                    "tuic",
                    "wireguard",
                    "openvpn-client"
                ]
                .contains(&t),
                "{name}: {t}"
            );
            assert!(o["tag"].is_string(), "{name}");
        }
    }
}

/// Secrets as a backup holds them (tidied once, when first imported, or kept by an earlier
/// version): surrounding spaces, one or two pairs of quotes, full-width quotes.
const ODD_SECRETS: [&str; 6] = [
    " fake-secret-with-spaces ",
    "\"fake-secret-quoted\"",
    "\"\"fake-secret-quoted-twice\"\"",
    "'fake-secret-single'",
    "“fake-secret-full-width”",
    "\u{3000}fake-secret-ideographic-space\u{3000}",
];

/// One line of every kind with free-form secrets, each holding `secret`; the UUID and the
/// WireGuard keys have fixed forms (checked when first imported) and are carried along.
fn odd_lines(secret: &str) -> Vec<(String, String)> {
    let p = serde_json::to_string(secret).unwrap();
    let uuid = "\"00000000-0000-4000-8000-000000000001\"";
    let wg_key = serde_json::to_string(FIXED_WG_KEY).unwrap();
    let wg_psk = "\"aGVsbG8gZmFrZSBwcmVzaGFyZWQga2V5IHRlc3Q0NTY=\"";
    let tls = r#""tls":{"enabled":true,"server_name":"cert.example.com"}"#;
    [
        ("shadowsocks", format!(r#"{{"outbounds":[{{"type":"shadowsocks","tag":"s","server":"203.0.113.41","server_port":8388,"method":"aes-128-gcm","password":{p}}}]}}"#)),
        ("trojan", format!(r#"{{"outbounds":[{{"type":"trojan","tag":"t","server":"203.0.113.42","server_port":443,"password":{p},{tls}}}]}}"#)),
        ("hysteria2", format!(r#"{{"outbounds":[{{"type":"hysteria2","tag":"h","server":"203.0.113.43","server_port":443,"password":{p},"obfs":{{"type":"salamander","password":{p}}},{tls}}}]}}"#)),
        ("tuic", format!(r#"{{"outbounds":[{{"type":"tuic","tag":"u","server":"203.0.113.44","server_port":443,"uuid":{uuid},"password":{p},{tls}}}]}}"#)),
        ("shadowtls", format!(r#"{{"outbounds":[{{"type":"shadowsocks","tag":"st","method":"aes-128-gcm","password":{p},"detour":"st-tls"}},{{"type":"shadowtls","tag":"st-tls","server":"203.0.113.45","server_port":443,"version":3,"password":{p},{tls}}}]}}"#)),
        ("vless", format!(r#"{{"outbounds":[{{"type":"vless","tag":"v","server":"203.0.113.46","server_port":443,"uuid":{uuid},{tls}}}]}}"#)),
        ("wireguard", format!(r#"{{"endpoints":[{{"type":"wireguard","tag":"w","address":["10.0.0.2/32"],"private_key":{wg_key},"peers":[{{"address":"203.0.113.47","port":51820,"public_key":"ZmFrZSB3aXJlZ3VhcmQgcGVlciBwdWJsaWMga2V5ISE=","pre_shared_key":{wg_psk},"allowed_ips":["0.0.0.0/0"]}}]}}]}}"#)),
    ]
    .into_iter()
    .map(|(k, t)| (k.to_owned(), t))
    .collect()
}

fn secrets_of(spec: &qz_node::NodeSpec) -> Vec<(qz_node::SecretSlot, String)> {
    qz_node::secret_values(spec)
        .into_iter()
        .map(|(slot, s)| (slot, s.expose().to_owned()))
        .collect()
}

/// A restored backup keeps every secret byte for byte; an ordinary import still tidies them.
#[test]
fn restoring_keeps_secrets_byte_for_byte() {
    let options = ImportOptions::manual();
    let mut slots = BTreeSet::new();
    for secret in ODD_SECRETS {
        for (kind, text) in odd_lines(secret) {
            // A line holding this secret (as a backup or an earlier version would have it).
            let report = qz_node::import_text_keeping_secrets(&text, &options);
            let failures: Vec<String> = report.failures().map(|f| f.message.clone()).collect();
            let mut nodes = report.into_nodes();
            assert_eq!(nodes.len(), 1, "{kind} {secret:?}: {failures:?}");
            let node = nodes
                .remove(0)
                .draft
                .into_node(NodeId::parse("sample").unwrap());
            let held = secrets_of(&node.spec);
            for (slot, value) in &held {
                slots.insert(format!("{slot:?}"));
                let fixed = matches!(
                    slot,
                    qz_node::SecretSlot::Uuid
                        | qz_node::SecretSlot::PrivateKey
                        | qz_node::SecretSlot::PreSharedKey
                );
                if !fixed {
                    assert_eq!(value, secret, "{kind} {slot:?}");
                }
            }
            // Exported and restored: the very same bytes.
            let draft = draft_from_line(&backup_line(&node), 0)
                .unwrap_or_else(|e| panic!("{kind} {secret:?}: {e:?}"));
            assert_eq!(secrets_of(&draft.spec), held, "{kind} {secret:?}");
            // Pasted or downloaded, the same text is tidied as before.
            let tidied: Vec<(qz_node::SecretSlot, String)> = import_text(&text, &options)
                .into_nodes()
                .into_iter()
                .flat_map(|n| secrets_of(&n.draft.spec))
                .collect();
            let want = qz_node::Secret::from_input(secret.to_owned())
                .map(|s| s.expose().to_owned())
                .unwrap();
            for (slot, value) in tidied {
                if !matches!(
                    slot,
                    qz_node::SecretSlot::Uuid
                        | qz_node::SecretSlot::PrivateKey
                        | qz_node::SecretSlot::PreSharedKey
                ) {
                    assert_eq!(value, want, "{kind} {slot:?} ordinary import");
                }
            }
        }
    }
    for slot in [
        "Password",
        "Uuid",
        "ShadowTlsPassword",
        "ObfsPassword",
        "PrivateKey",
        "PreSharedKey",
    ] {
        assert!(slots.contains(slot), "{slot} not covered: {slots:?}");
    }
}

fn outbound_line(body: LineBody) -> BackupLine {
    BackupLine {
        body,
        name: None,
        verification: None,
        via_relay: None,
        pinned: None,
        subscription: None,
        source: LineSourceInfo::default(),
        name_edited: None,
        insecure_confirmed: None,
    }
}

const FIXED_UUID: &str = "00000000-0000-4000-8000-000000000001";
/// The RFC 7748 X25519 test vector (Alice), as WireGuard writes keys.
const FIXED_WG_KEY: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
const FIXED_WG_PSK: &str = "aGVsbG8gZmFrZSBwcmVzaGFyZWQga2V5IHRlc3Q0NTY=";

fn tuic_with_uuid(uuid: &str) -> LineBody {
    LineBody::Outbound(serde_json::json!({
        "type": "tuic", "tag": "u", "server": "203.0.113.61", "server_port": 443,
        "uuid": uuid, "password": "fake-password-0123456789",
        "tls": { "enabled": true, "server_name": "tuic.example.com" }
    }))
}

fn wireguard_with(private_key: &str, psk: &str) -> LineBody {
    LineBody::Outbound(serde_json::json!({
        "type": "wireguard", "tag": "w", "address": ["10.0.0.2/32"], "private_key": private_key,
        "peers": [{ "address": "203.0.113.62", "port": 51820,
                    "public_key": "ZmFrZSB3aXJlZ3VhcmQgcGVlciBwdWJsaWMga2V5ISE=",
                    "pre_shared_key": psk, "allowed_ips": ["0.0.0.0/0"] }]
    }))
}

/// Secrets of a fixed form (user id, WireGuard keys) are tidied before they are parsed, on restore
/// as on every import: surrounding whitespace and one pair of matching quotes do not matter, and
/// the value comes back in its usual spelling. A value quoted twice or not of the form is still
/// refused, and so is one with a surrounding line break or tab (checked as written first: a
/// control character); the whole backup is refused with a sentence naming the line, the import's
/// reason as the detail.
#[test]
fn restoring_reads_secrets_of_a_fixed_form_tidied() {
    let quoted = |v: &str| format!("\"{v}\"");
    let uuid_of = |line: &BackupLine| match draft_from_line(line, 0).unwrap().spec {
        qz_node::NodeSpec::Tuic(t) => t.uuid.to_secret().expose().to_owned(),
        other => panic!("{other:?}"),
    };
    for written in [
        format!("  {FIXED_UUID}  "),
        format!("\u{3000}{FIXED_UUID}\u{3000}"),
        FIXED_UUID.to_uppercase(),
        quoted(FIXED_UUID),
        format!("'{FIXED_UUID}'"),
        format!(" \"{FIXED_UUID}\" "),
    ] {
        assert_eq!(
            uuid_of(&outbound_line(tuic_with_uuid(&written))),
            FIXED_UUID,
            "{written:?}"
        );
    }
    let wg_keys = |line: &BackupLine| {
        let held = secrets_of(&draft_from_line(line, 0).unwrap().spec);
        held.into_iter().map(|(_, v)| v).collect::<Vec<_>>()
    };
    for (key, psk) in [
        (format!(" {FIXED_WG_KEY} "), format!(" {FIXED_WG_PSK} ")),
        (quoted(FIXED_WG_KEY), quoted(FIXED_WG_PSK)),
        (format!("'{FIXED_WG_KEY}'"), format!(" \"{FIXED_WG_PSK}\" ")),
    ] {
        assert_eq!(
            wg_keys(&outbound_line(wireguard_with(&key, &psk))),
            vec![FIXED_WG_KEY.to_owned(), FIXED_WG_PSK.to_owned()],
            "{key:?} {psk:?}"
        );
    }

    // (parameters, the reason in the detail, whether a paste of the same text imports)
    let refused = [
        (
            tuic_with_uuid(&quoted(&quoted(FIXED_UUID))),
            "用户 ID 写得不对",
            false,
        ),
        (tuic_with_uuid("not-a-fake-uuid"), "用户 ID 写得不对", false),
        (
            tuic_with_uuid(&format!("{FIXED_UUID}\n")),
            "用户 ID里不能有换行或控制字符",
            true,
        ),
        (
            tuic_with_uuid(&format!("\t{FIXED_UUID}")),
            "用户 ID里不能有换行或控制字符",
            true,
        ),
        (
            wireguard_with(&quoted(&quoted(FIXED_WG_KEY)), FIXED_WG_PSK),
            "WireGuard 私钥写得不对",
            false,
        ),
        (
            wireguard_with(FIXED_WG_KEY, "not-a-fake-key"),
            "WireGuard 预共享密钥写得不对",
            false,
        ),
    ];
    for (body, reason, pastes) in refused {
        let line = outbound_line(body.clone());
        let e = draft_from_line(&line, 2).unwrap_err();
        assert_eq!(e.path, "lines[2]");
        assert_eq!(e.message, "第 3 条线路的参数不完整或不正确，无法恢复。");
        let detail = e.detail.clone().unwrap_or_default();
        assert!(detail.contains(reason), "{reason}: {detail}");
        assert!(!detail.contains(FIXED_UUID) && !detail.contains(FIXED_WG_KEY));
        assert!(!detail.contains(FIXED_WG_PSK));
        // Read from a file, the whole backup is refused with the same sentence.
        let content = BackupContent {
            lines: Some(vec![line.clone()]),
            ..BackupContent::default()
        };
        let text = write_backup(
            &content,
            &WriteOptions {
                created_at_ms: 1_797_408_000_000,
                app_version: None,
                passphrase: None,
            },
        );
        let refusal = match text {
            Err(qz_backup::BackupError::Invalid(f)) => f,
            Ok(text) => match read_backup(&text).unwrap().open(None) {
                Err(qz_backup::BackupError::Invalid(f)) => f,
                other => panic!("{reason}: {other:?}"),
            },
            Err(other) => panic!("{reason}: {other:?}"),
        };
        assert_eq!(refusal.path, "lines[0]");
        assert_eq!(
            refusal.message,
            "第 1 条线路的参数不完整或不正确，无法恢复。"
        );
        assert_eq!(refusal.detail, e.detail);
        // Pasted, the same parameters are tidied before they are checked: a surrounding line
        // break or tab goes; the rest is refused there too.
        let LineBody::Outbound(v) = &body else {
            panic!()
        };
        let section = if v["type"] == "wireguard" {
            "endpoints"
        } else {
            "outbounds"
        };
        let mut wrapper = serde_json::Map::new();
        wrapper.insert(section.to_owned(), serde_json::json!([v]));
        let pasted = serde_json::Value::Object(wrapper).to_string();
        let report = import_text(&pasted, &ImportOptions::manual());
        let failures: Vec<String> = report.failures().map(|f| f.message.clone()).collect();
        assert_eq!(
            report.into_nodes().len(),
            usize::from(pastes),
            "{reason}: {failures:?}"
        );
    }
}
