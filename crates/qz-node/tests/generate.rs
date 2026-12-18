#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use qz_node::{
    AddressPolicy, GenerateError, GenerateOptions, GeneratedNode, Node, NodeId, OutboundTag,
    PrivateServers, RouteExclusion, generate, import_text, matches_node, validate_generated,
    validate_outbound,
};
use serde_json::{Value, json};

fn tag() -> OutboundTag {
    OutboundTag::new("n1").unwrap()
}

/// Every supported shape: the sample links plus TLS variants.
fn corpus() -> Vec<Node> {
    let mut sources = sample_links();
    sources.push(format!(
        "trojan://{PASSWORD}@203.0.113.40:443?allowInsecure=1#insecure"
    ));
    sources.push(format!("vmess://{}", b64(&format!(
        r#"{{"add":"203.0.113.41","port":443,"id":"{UUID}","scy":"none","tls":"tls","net":"h2","host":"a.example.com,b.example.com","path":"/h2"}}"#
    ))));
    sources.push(format!("vless://{UUID}@203.0.113.42:443?security=reality&sni=www.example.com&pbk={REALITY_PBK}&type=grpc&serviceName=g#reality-grpc"));
    sources.push(format!(
        "ss://{}@203.0.113.44:8388#udp-off",
        b64url("aes-128-gcm:fake-password-0123456789")
    ));
    let mut nodes: Vec<Node> = Vec::new();
    for (i, s) in sources.iter().enumerate() {
        let r = import_text(s, &opts_insecure());
        let n = r
            .into_nodes()
            .pop()
            .unwrap_or_else(|| panic!("source {i} failed"));
        nodes.push(n.draft.into_node(NodeId::parse(&format!("n{i}")).unwrap()));
    }
    let pinned = r#"{"outbounds":[{"type":"hysteria2","tag":"pin","server":"203.0.113.45","server_port":443,"password":"fake-password-0123456789",
        "tls":{"enabled":true,"server_name":"relay.example.com","certificate_public_key_sha256":["dGVzdC1vbmx5LWZha2Utc3BraS1zaGEyNTYtcGluMDU="]}}]}"#;
    nodes.push(node(one(pinned)));
    let hop = r#"{"outbounds":[{"type":"hysteria2","tag":"hop","server":"hop.example.com","server_ports":["20000:20010","30000:30000"],"hop_interval":"20s",
        "password":"fake-password-0123456789","obfs":{"type":"gecko","password":"fake-obfs"},"tls":{"enabled":true}}]}"#;
    nodes.push(node(one(hop)));
    nodes
}

#[test]
fn every_generated_output_passes_the_validator() {
    for n in corpus() {
        let g = generate(&n, &tag(), &GenerateOptions::default()).unwrap();
        validate_generated(&g).unwrap_or_else(|e| panic!("{}: {e}\n{}", n.name.as_str(), dump(&g)));
        assert!(matches_node(&n, &tag(), &GenerateOptions::default(), &g));
    }
}

fn dump(g: &GeneratedNode) -> String {
    serde_json::to_string_pretty(&json!({"outbounds": g.outbounds, "endpoints": g.endpoints}))
        .unwrap()
}

/// Paths of every object in a value (including the root), as key lists.
fn object_paths(v: &Value) -> Vec<Vec<PathStep>> {
    let mut out = Vec::new();
    let mut stack = vec![(v, Vec::new())];
    while let Some((node, path)) = stack.pop() {
        match node {
            Value::Object(m) => {
                out.push(path.clone());
                for (k, child) in m {
                    let mut p = path.clone();
                    p.push(PathStep::Key(k.clone()));
                    stack.push((child, p));
                }
            }
            Value::Array(a) => {
                for (i, child) in a.iter().enumerate() {
                    let mut p = path.clone();
                    p.push(PathStep::Index(i));
                    stack.push((child, p));
                }
            }
            _ => {}
        }
    }
    out
}

fn leaf_paths(v: &Value) -> Vec<Vec<PathStep>> {
    let mut out = Vec::new();
    let mut stack = vec![(v, Vec::new())];
    while let Some((node, path)) = stack.pop() {
        match node {
            Value::Object(m) => {
                for (k, child) in m {
                    let mut p = path.clone();
                    p.push(PathStep::Key(k.clone()));
                    stack.push((child, p));
                }
            }
            Value::Array(a) => {
                out.push(path.clone());
                for (i, child) in a.iter().enumerate() {
                    let mut p = path.clone();
                    p.push(PathStep::Index(i));
                    stack.push((child, p));
                }
            }
            _ => out.push(path),
        }
    }
    out
}

#[derive(Clone, Debug)]
enum PathStep {
    Key(String),
    Index(usize),
}

fn at<'a>(v: &'a mut Value, path: &[PathStep]) -> &'a mut Value {
    let mut cur = v;
    for step in path {
        cur = match step {
            PathStep::Key(k) => cur.get_mut(k.as_str()).unwrap(),
            PathStep::Index(i) => cur.get_mut(*i).unwrap(),
        };
    }
    cur
}

/// Keys that must never be accepted where the generator does not write them.
const INJECTED: &[&str] = &[
    "detour",
    "bind_interface",
    "inet4_bind_address",
    "routing_mark",
    "domain_resolver",
    "domain_strategy",
    "multiplex",
    "udp_over_tcp",
    "plugin",
    "plugin_opts",
    "certificate_path",
    "ech",
    "realm",
    "listen_port",
    "server_ports",
    "reserved_x",
    "Tag",
    "TYPE",
    "tag\u{017F}",
    "",
    "zz_extra",
];

#[test]
fn any_extra_field_is_rejected() {
    let allowed_somewhere = |obj: &serde_json::Map<String, Value>, k: &str| obj.contains_key(k);
    for n in corpus() {
        let g = generate(&n, &tag(), &GenerateOptions::default()).unwrap();
        for original in g.outbounds.iter().chain(g.endpoints.iter()) {
            for path in object_paths(original) {
                for key in INJECTED {
                    let mut mutated = original.clone();
                    let target = at(&mut mutated, &path);
                    let Value::Object(map) = target else { continue };
                    if allowed_somewhere(map, key) {
                        continue;
                    }
                    map.insert((*key).to_owned(), json!("x"));
                    assert!(
                        validate_outbound(&mutated).is_err(),
                        "{}: injected {key:?} at {path:?} accepted",
                        n.name.as_str()
                    );
                    // The regeneration check rejects it as well.
                    let mut g2 = g.clone();
                    replace(&mut g2, original, mutated.clone());
                    assert!(!matches_node(&n, &tag(), &GenerateOptions::default(), &g2));
                }
                // Optional keys the shape allows elsewhere (e.g. "insecure" in a TLS object) can pass
                // the shape check but never the regeneration check.
                for key in [
                    "insecure",
                    "alpn",
                    "utls",
                    "flow",
                    "transport",
                    "network",
                    "obfs",
                    "pre_shared_key",
                ] {
                    let mut mutated = original.clone();
                    let Value::Object(map) = at(&mut mutated, &path) else {
                        continue;
                    };
                    if map.contains_key(key) {
                        continue;
                    }
                    map.insert(key.to_owned(), json!(true));
                    let mut g2 = g.clone();
                    replace(&mut g2, original, mutated);
                    assert!(!matches_node(&n, &tag(), &GenerateOptions::default(), &g2));
                }
            }
        }
    }
}

fn replace(g: &mut GeneratedNode, original: &Value, mutated: Value) {
    for v in g.outbounds.iter_mut().chain(g.endpoints.iter_mut()) {
        if v == original {
            *v = mutated;
            return;
        }
    }
    panic!("original not found");
}

#[test]
fn any_type_change_is_rejected() {
    for n in corpus() {
        let g = generate(&n, &tag(), &GenerateOptions::default()).unwrap();
        for original in g.outbounds.iter().chain(g.endpoints.iter()) {
            for path in leaf_paths(original) {
                if path.is_empty() {
                    continue;
                }
                let mut mutated = original.clone();
                let leaf = at(&mut mutated, &path);
                *leaf = match leaf {
                    Value::String(_) => json!(12345),
                    Value::Number(_) => json!("12345"),
                    Value::Bool(b) => json!(!*b),
                    Value::Array(_) => json!({"a": 1}),
                    _ => json!(null),
                };
                assert!(
                    validate_outbound(&mutated).is_err(),
                    "{}: type change at {path:?} accepted",
                    n.name.as_str()
                );
            }
        }
    }
}

#[test]
fn removing_required_fields_is_rejected() {
    for n in corpus() {
        let g = generate(&n, &tag(), &GenerateOptions::default()).unwrap();
        for original in g.outbounds.iter().chain(g.endpoints.iter()) {
            let kind = original["type"].as_str().unwrap().to_owned();
            for key in [
                "type",
                "tag",
                "password",
                "uuid",
                "tls",
                "private_key",
                "peers",
                "method",
                "server",
                "server_port",
            ] {
                // TLS is optional for VMess (it has its own encryption).
                if key == "tls" && kind == "vmess" {
                    continue;
                }
                let mut mutated = original.clone();
                if mutated.as_object_mut().unwrap().remove(key).is_some() {
                    assert!(
                        validate_outbound(&mutated).is_err(),
                        "{}: removing {key} accepted",
                        n.name.as_str()
                    );
                }
            }
        }
    }
}

#[test]
fn validator_rejects_foreign_shapes() {
    for v in [
        json!({"type": "direct", "tag": "direct"}),
        json!({"type": "selector", "tag": "x", "outbounds": ["direct"]}),
        json!({"type": "socks", "tag": "x", "server": "203.0.113.1", "server_port": 1080}),
        json!({"type": "shadowsocks", "tag": "x", "method": "none", "password": "p", "server": "203.0.113.1", "server_port": 1}),
        json!({"type": "shadowsocks", "tag": "x", "method": "aes-128-gcm", "password": "p", "network": "tcp", "detour": "other"}),
        json!({"type": "shadowtls", "tag": "x-tls", "server": "203.0.113.1", "server_port": 443, "version": 2, "password": "p",
               "tls": {"enabled": true, "server_name": "a.example.com", "utls": {"enabled": true, "fingerprint": "chrome"}}}),
        json!({"type": "trojan", "tag": "x", "server": "203.0.113.1", "server_port": 443, "password": "p",
               "tls": {"enabled": true, "insecure": true, "certificate_public_key_sha256": ["dGVzdC1vbmx5LWZha2Utc3BraS1zaGEyNTYtcGluMDU="]}}),
        json!({"type": "trojan", "tag": "x", "server": "203.0.113.1", "server_port": 443, "password": "p",
               "tls": {"enabled": true, "insecure": false}}),
        json!({"type": "trojan", "tag": "x", "server": "203.0.113.1", "server_port": 443, "password": "p", "tls": {"enabled": false}}),
        json!({"type": "trojan", "tag": "x", "server": "203.0.113.1", "server_port": 0, "password": "p", "tls": {"enabled": true}}),
        json!({"type": "trojan", "tag": "X", "server": "203.0.113.1", "server_port": 443, "password": "p", "tls": {"enabled": true}}),
        json!({"type": "trojan", "tag": "x", "server": "Example.com", "server_port": 443, "password": "p", "tls": {"enabled": true}}),
        json!({"type": "trojan", "tag": "x", "server": "203.0.113.1", "server_port": 443, "password": "a\nb", "tls": {"enabled": true}}),
        json!({"type": "hysteria2", "tag": "x", "server": "203.0.113.1", "server_port": 443, "password": "p",
               "tls": {"enabled": true, "utls": {"enabled": true, "fingerprint": "chrome"}}}),
        json!({"type": "hysteria2", "tag": "x", "server": "203.0.113.1", "server_ports": ["2:1"], "password": "p", "tls": {"enabled": true}}),
        json!({"type": "vmess", "tag": "x", "server": "203.0.113.1", "server_port": 443, "uuid": UUID, "security": "none"}),
        json!({"type": "vmess", "tag": "x", "server": "203.0.113.1", "server_port": 443, "uuid": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_uppercase(), "security": "auto"}),
        json!({"type": "vmess", "tag": "x", "server": "203.0.113.1", "server_port": 443, "uuid": UUID.replace('-', ""), "security": "auto"}),
        json!({"type": "vless", "tag": "x", "server": "203.0.113.1", "server_port": 443, "uuid": UUID, "flow": "xtls-rprx-vision"}),
        json!({"type": "vless", "tag": "x", "server": "203.0.113.1", "server_port": 443, "uuid": UUID,
               "transport": {"type": "ws", "path": "/"}}),
        json!({"type": "trojan", "tag": "x", "server": "2001:db8::1", "server_port": 443, "password": "p", "tls": {"enabled": true}}),
        json!({"type": "wireguard", "tag": "x", "system": false, "mtu": 1280, "address": ["10.0.0.2/32"], "private_key": WG_PRIVATE,
               "peers": [{"address": "2001:db8::1", "port": 1, "public_key": WG_PUBLIC, "allowed_ips": ["0.0.0.0/0"], "persistent_keepalive_interval": 0}]}),
        json!({"type": "wireguard", "tag": "x", "system": true, "mtu": 1280, "address": ["10.0.0.2/32"], "private_key": WG_PRIVATE,
               "peers": [{"address": "203.0.113.1", "port": 1, "public_key": WG_PUBLIC, "allowed_ips": ["0.0.0.0/0"], "persistent_keepalive_interval": 0}]}),
        json!({"type": "wireguard", "tag": "x", "system": false, "mtu": 1280, "address": ["10.0.0.2/32"], "private_key": WG_PRIVATE,
               "peers": [{"address": "203.0.113.1", "port": 1, "public_key": WG_PUBLIC, "allowed_ips": ["10.0.0.0/8"], "persistent_keepalive_interval": 0}]}),
        json!([1]),
        json!("x"),
    ] {
        assert!(validate_outbound(&v).is_err(), "{v}");
    }
}

#[test]
fn previous_client_parity_wireguard_endpoint() {
    let conf = format!(
        "[Interface]\nPrivateKey = {WG_PRIVATE}\nAddress = 10.0.0.2/24\n[Peer]\nPublicKey = {WG_PUBLIC}\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n"
    );
    let n = node(one(&conf));
    let t = OutboundTag::new("wg-line").unwrap();
    let g = generate(&n, &t, &GenerateOptions::default()).unwrap();
    assert!(g.outbounds.is_empty());
    assert_eq!(
        g.endpoints,
        vec![json!({
            "type": "wireguard", "tag": "wg-line", "system": false, "mtu": 1280, "address": ["10.0.0.2/24"],
            "private_key": WG_PRIVATE,
            "peers": [{"address": "203.0.113.10", "port": 51820, "public_key": WG_PUBLIC, "allowed_ips": ["0.0.0.0/0"],
                       "persistent_keepalive_interval": 25}]
        })]
    );
    assert_eq!(g.route_exclusion.cidr().as_deref(), Some("203.0.113.10/32"));
    let quiet = generate(
        &n,
        &t,
        &GenerateOptions {
            wireguard_quiet: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        quiet.endpoints[0]["peers"][0]["persistent_keepalive_interval"],
        json!(0)
    );
}

#[test]
fn previous_client_parity_hysteria2() {
    let src = format!(
        r#"{{"outbounds":[{{"type":"hysteria2","tag":"line","server":"198.51.100.20","server_port":443,"password":"{PASSWORD}",
        "tls":{{"enabled":true,"server_name":"relay.example.com","alpn":["h3"],"certificate_public_key_sha256":["{PIN}"]}}}}]}}"#
    );
    let n = node(one(&src));
    let g = generate(
        &n,
        &OutboundTag::new("hy2-line").unwrap(),
        &GenerateOptions::default(),
    )
    .unwrap();
    assert_eq!(
        g.outbounds,
        vec![json!({
            "type": "hysteria2", "tag": "hy2-line", "server": "198.51.100.20", "server_port": 443, "password": PASSWORD,
            "tls": {"enabled": true, "server_name": "relay.example.com", "alpn": ["h3"], "certificate_public_key_sha256": [PIN]}
        })]
    );
    // Without ALPN in the source the default h3 is written.
    let src2 = src.replace(r#""alpn":["h3"],"#, "");
    let g2 = generate(
        &node(one(&src2)),
        &OutboundTag::new("hy2-line").unwrap(),
        &GenerateOptions::default(),
    )
    .unwrap();
    assert_eq!(g2.outbounds, g.outbounds);
}

#[test]
fn previous_client_parity_shadowtls() {
    let src = format!(
        r#"{{"outbounds":[
        {{"type":"shadowsocks","tag":"a","method":"2022-blake3-aes-128-gcm","password":"{SS_KEY_128}","network":"tcp","detour":"b"}},
        {{"type":"shadowtls","tag":"b","server":"198.51.100.20","server_port":443,"version":3,"password":"{PASSWORD2}",
          "tls":{{"enabled":true,"server_name":"www.example.com","utls":{{"enabled":true,"fingerprint":"chrome"}}}}}}]}}"#
    );
    let n = node(one(&src));
    let g = generate(
        &n,
        &OutboundTag::new("tcp-line").unwrap(),
        &GenerateOptions::default(),
    )
    .unwrap();
    assert_eq!(
        g.outbounds,
        vec![
            json!({"type": "shadowsocks", "tag": "tcp-line", "method": "2022-blake3-aes-128-gcm", "password": SS_KEY_128,
                   "network": "tcp", "detour": "tcp-line-tls"}),
            json!({"type": "shadowtls", "tag": "tcp-line-tls", "server": "198.51.100.20", "server_port": 443, "version": 3,
                   "password": PASSWORD2,
                   "tls": {"enabled": true, "server_name": "www.example.com", "utls": {"enabled": true, "fingerprint": "chrome"}}}),
        ]
    );
    assert_eq!(
        g.route_exclusion,
        RouteExclusion::Ip("198.51.100.20".parse().unwrap())
    );
}

#[test]
fn domain_servers_need_resolution_and_override_is_checked() {
    let n = node(one(&format!("trojan://{PASSWORD}@node.example.com:443")));
    let g = generate(&n, &tag(), &GenerateOptions::default()).unwrap();
    assert!(
        matches!(&g.route_exclusion, RouteExclusion::Resolve(d) if d.as_str() == "node.example.com")
    );
    assert_eq!(g.outbounds[0]["server"], json!("node.example.com"));

    let resolved = GenerateOptions {
        server_override: Some("203.0.113.50".parse().unwrap()),
        ..Default::default()
    };
    let g = generate(&n, &tag(), &resolved).unwrap();
    assert_eq!(g.outbounds[0]["server"], json!("203.0.113.50"));
    assert_eq!(
        g.outbounds[0]["tls"]["server_name"],
        json!("node.example.com"),
        "SNI keeps the domain"
    );
    assert_eq!(g.route_exclusion.cidr().as_deref(), Some("203.0.113.50/32"));
    validate_generated(&g).unwrap();

    for bad in ["1.1.1.1", "127.0.0.1", "172.30.0.2", "223.5.5.5", "0.0.0.0"] {
        let o = GenerateOptions {
            server_override: Some(bad.parse().unwrap()),
            ..Default::default()
        };
        assert!(
            matches!(
                generate(&n, &tag(), &o),
                Err(GenerateError::ServerRejected(_))
            ),
            "{bad}"
        );
    }
    let lan = GenerateOptions {
        server_override: Some("192.168.1.2".parse().unwrap()),
        ..Default::default()
    };
    assert!(generate(&n, &tag(), &lan).is_ok());
    let strict = GenerateOptions {
        server_override: Some("192.168.1.2".parse().unwrap()),
        address_policy: AddressPolicy {
            private_servers: PrivateServers::Reject,
        },
        ..Default::default()
    };
    assert!(matches!(
        generate(&n, &tag(), &strict),
        Err(GenerateError::ServerRejected(_))
    ));

    let ip_node = node(one(&format!("trojan://{PASSWORD}@203.0.113.1:443")));
    let o = GenerateOptions {
        server_override: Some("203.0.113.2".parse().unwrap()),
        ..Default::default()
    };
    assert_eq!(
        generate(&ip_node, &tag(), &o).unwrap_err(),
        GenerateError::OverrideConflict
    );
    assert_eq!(ip_node.spec.server().host.to_config_string(), "203.0.113.1");
}

#[test]
fn ipv6_servers_are_refused() {
    // A resolved IPv6 address for a domain server is refused.
    let n = node(one(&format!("trojan://{PASSWORD}@node.example.com:443")));
    for v6 in ["2001:db8::5", "::ffff:203.0.113.5", "::1"] {
        let o = GenerateOptions {
            server_override: Some(v6.parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(
            generate(&n, &tag(), &o).unwrap_err(),
            GenerateError::Ipv6Server,
            "{v6}"
        );
    }
    // A node holding an IPv6 literal (e.g. a hand-edited profile) is refused as well.
    let mut v6_node = n.clone();
    if let qz_node::NodeSpec::Trojan(t) = &mut v6_node.spec {
        t.server.host = qz_node::Host::Ip("2001:db8::5".parse().unwrap());
    }
    assert_eq!(
        generate(&v6_node, &tag(), &GenerateOptions::default()).unwrap_err(),
        GenerateError::Ipv6Server
    );
    // The validator refuses IPv6 servers too.
    let g = generate(&n, &tag(), &GenerateOptions::default()).unwrap();
    let mut mutated = g.outbounds[0].clone();
    mutated["server"] = json!("2001:db8::5");
    assert!(validate_outbound(&mutated).is_err());
}

#[test]
fn tags_are_validated() {
    for bad in ["", "A", "-a", "a b", "a\"b", &"a".repeat(49), "节点"] {
        assert_eq!(
            OutboundTag::new(bad).unwrap_err(),
            GenerateError::InvalidTag,
            "{bad}"
        );
    }
    assert!(OutboundTag::new("node-1_a").is_ok());
    // The longest tag still validates, including the ShadowTLS layer that appends "-tls".
    let long = OutboundTag::new(&"a".repeat(48)).unwrap();
    for n in corpus() {
        let g = generate(&n, &long, &GenerateOptions::default()).unwrap();
        validate_generated(&g).unwrap();
    }
}

#[test]
fn insecure_is_visible_in_output() {
    let n = node(one_with(
        &format!("trojan://{PASSWORD}@203.0.113.1:443?allowInsecure=1"),
        &opts_insecure(),
    ));
    let g = generate(&n, &tag(), &GenerateOptions::default()).unwrap();
    assert!(g.skips_certificate_check);
    assert_eq!(g.outbounds[0]["tls"]["insecure"], json!(true));
    let n = node(one(&format!("trojan://{PASSWORD}@203.0.113.1:443")));
    let g = generate(&n, &tag(), &GenerateOptions::default()).unwrap();
    assert!(!g.skips_certificate_check);
    assert!(g.outbounds[0]["tls"].get("insecure").is_none());
}

#[test]
fn output_key_order_is_deterministic() {
    for n in corpus() {
        let a = serde_json::to_string(
            &generate(&n, &tag(), &GenerateOptions::default())
                .unwrap()
                .outbounds,
        )
        .unwrap();
        let b = serde_json::to_string(
            &generate(&n, &tag(), &GenerateOptions::default())
                .unwrap()
                .outbounds,
        )
        .unwrap();
        assert_eq!(a, b);
    }
}

/// Generated entries as a sing-box configuration fragment, imported again: one node.
fn reimport(g: &GeneratedNode) -> Node {
    let text = json!({ "outbounds": g.outbounds, "endpoints": g.endpoints }).to_string();
    node(one_with(&text, &opts_insecure()))
}

#[test]
fn everything_generated_imports_back_to_the_same_line() {
    for n in corpus() {
        let g = generate(&n, &tag(), &GenerateOptions::default()).unwrap();
        let back = reimport(&g);
        // The same line: it generates exactly the same entries again. (The parameters may differ
        // only where the generator writes a default out, such as Hysteria2's `h3` ALPN.)
        let again = generate(&back, &tag(), &GenerateOptions::default()).unwrap();
        assert_eq!(again.outbounds, g.outbounds, "{}", n.name.as_str());
        assert_eq!(again.endpoints, g.endpoints, "{}", n.name.as_str());
        eprintln!(
            "round trip: {} normalised={}",
            n.name.as_str(),
            back.spec != n.spec
        );
    }
}

/// A fake certificate block whose base64 body is `body_len` characters, `per_line` a line.
fn fake_cert(seed: u8, body_len: usize, per_line: usize) -> String {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let body: String = (0..body_len)
        .map(|i| alphabet[(i * 7 + usize::from(seed)) % alphabet.len()] as char)
        .collect();
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(per_line)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
        lines.join("\n")
    )
}

fn trojan_with_certificate(pem: &str) -> Node {
    let text = json!({ "outbounds": [{
        "type": "trojan", "tag": "c", "server": "203.0.113.46", "server_port": 443,
        "password": "fake-password-0123456789",
        "tls": { "enabled": true, "server_name": "own-ca.example.com", "certificate": [pem] }
    }]})
    .to_string();
    node(one_with(&text, &opts_insecure()))
}

#[test]
fn long_certificates_survive_generating_and_importing_again() {
    // A chain of three certificates (well over 1 KiB), and one with a single 3000-character line.
    let chain = [
        fake_cert(1, 1600, 64),
        fake_cert(2, 1400, 64),
        fake_cert(3, 1200, 64),
    ]
    .join("\n");
    let single = fake_cert(4, 3000, 3000);
    for pem in [chain, single] {
        assert!(pem.len() > 1024);
        let n = trojan_with_certificate(&pem);
        let g = generate(&n, &tag(), &GenerateOptions::default()).unwrap();
        let written = g.outbounds[0]["tls"]["certificate"][0].as_str().unwrap();
        assert_eq!(written.trim(), pem.trim());
        assert_eq!(reimport(&g).spec, n.spec);
    }
    // The same chain given one line per item, as sing-box also accepts.
    let lines: Vec<String> = fake_cert(5, 4000, 64).lines().map(str::to_owned).collect();
    let text = json!({ "outbounds": [{
        "type": "trojan", "tag": "c", "server": "203.0.113.46", "server_port": 443,
        "password": "fake-password-0123456789",
        "tls": { "enabled": true, "server_name": "own-ca.example.com", "certificate": lines }
    }]})
    .to_string();
    let by_line = node(one_with(&text, &opts_insecure()));
    assert_eq!(
        by_line.spec,
        trojan_with_certificate(&fake_cert(5, 4000, 64)).spec
    );
    // Beyond what a line may hold: refused.
    let huge = fake_cert(6, 17 * 1024, 64);
    let text = json!({ "outbounds": [{
        "type": "trojan", "tag": "c", "server": "203.0.113.46", "server_port": 443,
        "password": "fake-password-0123456789",
        "tls": { "enabled": true, "certificate": [huge] }
    }]})
    .to_string();
    assert!(import_text(&text, &opts_insecure()).into_nodes().is_empty());
}

#[test]
fn lines_at_the_limits_import_back_from_what_was_generated() {
    let long_password = "p".repeat(1024);
    let long_path = format!("/{}", "a".repeat(1000));
    let alpn: Vec<String> = (1..=8).map(|i| format!("proto{i}")).collect();
    let pins: Vec<&str> = vec!["dGVzdC1vbmx5LWZha2Utc3BraS1zaGEyNTYtcGluMDU="; 1]
        .into_iter()
        .chain([
            "dGVzdC1vbmx5LWZha2Utc3BraS1zaGEyNTYtcGluMDY=",
            "dGVzdC1vbmx5LWZha2Utc3BraS1zaGEyNTYtcGluMDc=",
            "dGVzdC1vbmx5LWZha2Utc3BraS1zaGEyNTYtcGluMDg=",
            "dGVzdC1vbmx5LWZha2Utc3BraS1zaGEyNTYtcGluMDk=",
            "dGVzdC1vbmx5LWZha2Utc3BraS1zaGEyNTYtcGluMTA=",
            "dGVzdC1vbmx5LWZha2Utc3BraS1zaGEyNTYtcGluMTE=",
            "dGVzdC1vbmx5LWZha2Utc3BraS1zaGEyNTYtcGluMTI=",
        ])
        .collect();
    let ranges: Vec<String> = (0..16)
        .map(|i| format!("{}:{}", 20000 + i * 100, 20000 + i * 100 + 50))
        .collect();
    let sources = [
        json!({ "type": "trojan", "tag": "a", "server": "203.0.113.47", "server_port": 443,
            "password": long_password,
            "tls": { "enabled": true, "server_name": "a.example.com", "alpn": alpn,
                     "certificate_public_key_sha256": pins },
            "transport": { "type": "ws", "path": long_path, "headers": { "Host": "cdn.example.com" },
                           "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol" } }),
        json!({ "type": "vless", "tag": "b", "server": "203.0.113.48", "server_port": 443,
            "uuid": "11111111-2222-4333-8444-555555555555",
            "tls": { "enabled": true, "server_name": "b.example.com",
                     "utls": { "enabled": true, "fingerprint": "safari" } },
            "transport": { "type": "httpupgrade", "path": "/up", "host": "up.example.com" } }),
        json!({ "type": "hysteria2", "tag": "c", "server": "203.0.113.49",
            "server_ports": ranges, "hop_interval": "45s",
            "password": "fake-password-0123456789",
            "tls": { "enabled": true, "server_name": "c.example.com", "alpn": ["h3"] } }),
    ];
    for source in sources {
        let text = json!({ "outbounds": [source] }).to_string();
        let n = node(one_with(&text, &opts_insecure()));
        let g = generate(&n, &tag(), &GenerateOptions::default()).unwrap();
        let back = reimport(&g);
        assert_eq!(back.spec, n.spec, "{text}");
    }
}
