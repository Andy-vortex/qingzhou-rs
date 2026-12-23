//! The node module (`qz-node`) and the configuration: every outbound and endpoint it generates becomes a line, builds
//! into a complete configuration and passes the validator; any change to what it generated, or any added dial or routing
//! field, is refused.
#![allow(
    clippy::type_complexity,
    clippy::string_slice,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::net::Ipv4Addr;

use common::*;
use qz_config::{
    BuildOptions, DIAL_FIELDS, Expectation, Line, LineKind, ProgramRoute, SwitchMode, build,
    build_and_emit, line_from_node, validate,
};
use serde_json::{Value, json};

use SwitchMode::{Hot, Single};

fn options_for(lines: Vec<Line>, selected: &str, mode: SwitchMode) -> BuildOptions {
    let mut o = options(selected, mode, Set::All);
    o.lines = lines;
    o
}

fn accepted(o: &BuildOptions, what: &str) -> (Value, Expectation) {
    let c = build(o).unwrap_or_else(|e| panic!("{what}: {e}"));
    let e = Expectation::for_options(o);
    let problems = validate(&c, &e);
    assert!(problems.is_empty(), "{what}: {problems:?}");
    build_and_emit(o).unwrap_or_else(|e| panic!("{what}: {e}"));
    (c, e)
}

#[test]
fn every_sample_becomes_a_line() {
    for s in samples() {
        let line = sample_line(&s);
        let node = sample_node(&s);
        let expected_protocol = match node.spec {
            qz_node::NodeSpec::ShadowTls(_) => "shadowsocks",
            _ => line.node["type"].as_str().unwrap(),
        };
        assert_eq!(line.protocol, expected_protocol, "{}", s.name);
        assert_eq!(
            line.kind == LineKind::Endpoint,
            matches!(line.protocol.as_str(), "wireguard" | "openvpn-client"),
            "{}",
            s.name
        );
        assert_eq!(
            line.tls_layer.is_some(),
            s.name.contains("shadowtls"),
            "{}",
            s.name
        );
        let server = s.resolved.map(str::to_string).unwrap_or_else(|| {
            let v = line.tls_layer.as_ref().unwrap_or(&line.node);
            v["server"]
                .as_str()
                .or(v["peers"][0]["address"].as_str())
                .unwrap()
                .to_string()
        });
        assert_eq!(line.server_ips, [server], "{}", s.name);
        assert_eq!(line.allow_insecure, s.insecure, "{}", s.name);
        // What the node module generated is taken unchanged: it still passes its own shape check.
        qz_node::validate_outbound(&line.node).unwrap();
    }
}

/// The matrix: each sample alone in both modes; all of them together with the three C#-shaped lines, every one selected
/// in turn, in both modes, with and without direct programs and program routes.
#[test]
fn every_sample_builds_and_validates() {
    let all = all_sample_lines();
    let mut count = 0;
    for line in &all {
        for mode in [Hot, Single] {
            accepted(
                &options_for(vec![line.clone()], &line.tag, mode),
                &format!("{} {mode:?}", line.tag),
            );
            count += 1;
        }
    }
    let mut mixed = lines(Set::All);
    mixed.extend(all.clone());
    let routes = vec![
        ProgramRoute::line("game.exe", "exit-wg2"),
        ProgramRoute::line("tool.exe", "exit-trojan-insecure"),
        ProgramRoute::line("向日葵 15.exe", "exit-stls22"),
    ];
    for selected in mixed.iter().map(|l| l.tag.clone()) {
        for mode in [Hot, Single] {
            for (programs, with_routes) in [(vec![], false), (direct_programs(), true)] {
                let mut o = options_for(mixed.clone(), &selected, mode);
                o.direct_programs = programs;
                if with_routes {
                    o.program_routes = routes.clone();
                }
                accepted(&o, &format!("{selected} {mode:?} routes {with_routes}"));
                count += 1;
            }
        }
    }
    assert!(count > 70);
}

/// Every value in a generated node, changed in the configuration only: the validator refuses it (the node must be
/// exactly what was imported).
#[test]
fn any_changed_value_is_refused() {
    let all = all_sample_lines();
    let o = options_for(all.clone(), "exit-ss", Single);
    let mut o = o;
    o.lines = all.clone();
    o.program_routes = all
        .iter()
        .filter(|l| l.tag != "exit-ss")
        .enumerate()
        .map(|(i, l)| ProgramRoute::line(format!("p{i}.exe"), l.tag.clone()))
        .collect();
    let (base, e) = accepted(&o, "base");
    let mut checked = 0;
    for line in &all {
        let mut tags = vec![line.tag.clone()];
        tags.extend(line.tls_layer_tag());
        for tag in tags {
            let original = find(&base, &tag).clone();
            for path in leaf_paths(&original) {
                let mut c = base.clone();
                let leaf = at(find_mut(&mut c, &tag), &path);
                *leaf = changed(leaf);
                let problems = validate(&c, &e);
                assert!(!problems.is_empty(), "{tag} {path:?} changed and passed");
                checked += 1;
            }
        }
    }
    assert!(checked > 150, "{checked}");
}

/// Any dial or routing field added to a generated node is refused, even when the caller's expectation carries the same
/// field (so only the allowlist stands between it and the core); the builder refuses such a line outright.
#[test]
fn any_added_dial_or_routing_field_is_refused() {
    let mut fields: Vec<&str> = DIAL_FIELDS.to_vec();
    fields.extend([
        "domain_strategy",
        "fallback",
        "override_address",
        "override_port",
        "outbound",
        "server_ports",
        "realm",
    ]);
    for line in all_sample_lines() {
        let mut targets = vec![(line.tag.clone(), false)];
        if line.tls_layer.is_some() {
            targets.push((format!("{}-tls", line.tag), true));
        }
        for (tag, layer) in targets {
            for field in &fields {
                let target = if layer {
                    line.tls_layer.as_ref().unwrap()
                } else {
                    &line.node
                };
                if target.get(*field).is_some() {
                    continue;
                }
                let value = json!(if *field == "detour" { "direct" } else { "x" });
                let mut changed_line = line.clone();
                let node = if layer {
                    changed_line.tls_layer.as_mut().unwrap()
                } else {
                    &mut changed_line.node
                };
                node[*field] = value.clone();
                let o = options_for(vec![changed_line.clone()], &line.tag, Single);
                assert!(build(&o).is_err(), "builder took {field} on {tag}");
                let mut good = options_for(vec![line.clone()], &line.tag, Single);
                good.direct_programs = vec![];
                let mut c = build(&good).unwrap();
                find_mut(&mut c, &tag)[*field] = value.clone();
                let mut e = Expectation::for_options(&good);
                e.loaded = vec![changed_line];
                let problems = validate(&c, &e);
                assert!(!problems.is_empty(), "{field} on {tag} passed");
            }
        }
    }
}

#[test]
fn lines_the_configuration_cannot_take_are_refused() {
    let policy = qz_node::AddressPolicy::default();
    let by = |name: &str| samples().into_iter().find(|s| s.name == name).unwrap();
    // A domain server needs the address it resolved to.
    let domain = by("vmess-ws-tls-domain");
    let err = line_from_node(&sample_node(&domain), domain.tag, None, &policy, false).unwrap_err();
    assert!(err.message.contains("是域名，需要先解析成 IPv4"), "{err}");
    // ... and that address must be one a line server may have.
    for bad in ["1.1.1.1", "127.0.0.1", "182.254.116.116"] {
        let ip: Ipv4Addr = bad.parse().unwrap();
        let built = line_from_node(&sample_node(&domain), domain.tag, Some(ip), &policy, false);
        let refused = match built {
            Err(_) => true,
            Ok(line) => build(&options_for(vec![line.clone()], &line.tag, Single)).is_err(),
        };
        assert!(refused, "{bad}");
    }
    // An IP-literal server takes no other address.
    let literal = by("tuic");
    assert!(
        line_from_node(
            &sample_node(&literal),
            literal.tag,
            Some("203.0.113.99".parse().unwrap()),
            &policy,
            false
        )
        .is_err()
    );
    // A line that skips the certificate check needs the user's permission.
    let insecure = by("trojan-insecure");
    let err =
        line_from_node(&sample_node(&insecure), insecure.tag, None, &policy, false).unwrap_err();
    assert!(err.message.contains("需要用户逐条确认"), "{err}");
    // Tags the configuration reserves.
    for tag in ["exit", "direct", "x-tls"] {
        assert!(
            line_from_node(&sample_node(&literal), tag, None, &policy, false).is_err(),
            "{tag}"
        );
    }
    // VLESS without TLS and IPv6 servers: refused by the node module or by the line.
    let plain =
        format!("vless://{N_UUID}@203.0.113.40:8080?type=ws&path=%2Fp&host=w.example.com#plain");
    let v6 = format!("trojan://{N_PASSWORD}@[2001:db8::40]:443?sni=t6.example.com#v6");
    for link in [plain, v6] {
        let report = qz_node::import_text(&link, &qz_node::ImportOptions::manual());
        if let [qz_node::ImportEntry::Node(n)] = report.entries.as_slice() {
            let node = n
                .draft
                .clone()
                .into_node(qz_node::NodeId::parse("n9").unwrap());
            let line = line_from_node(&node, "exit-x", None, &policy, false);
            let refused = match line {
                Err(_) => true,
                Ok(line) => build(&options_for(vec![line.clone()], &line.tag, Single)).is_err(),
            };
            assert!(refused, "{link}");
        }
    }
}

/// The node module's WebSocket `headers: {"Host": ...}` passes unchanged; anywhere else a capitalised key is refused, and
/// the headers map holds nothing but `Host`.
#[test]
fn host_header_passes_only_where_the_node_module_writes_it() {
    let line = vmess_line();
    assert!(line.node["transport"]["headers"].get("Host").is_some());
    let o = options_for(vec![line.clone()], &line.tag, Single);
    let (base, e) = accepted(&o, "vmess ws");
    let mut c = base.clone();
    rules(&mut c)[0]["Host"] = json!("x");
    assert!(
        validate(&c, &e)
            .iter()
            .any(|p| p.starts_with("配置里的字段名必须全是小写"))
    );
    let mut c = base.clone();
    find_mut(&mut c, &line.tag)["tls"]["Host"] = json!("x");
    assert!(
        validate(&c, &e)
            .iter()
            .any(|p| p.starts_with("配置里的字段名必须全是小写"))
    );
    let mut changed_line = line.clone();
    changed_line.node["transport"]["headers"]["Cookie"] = json!("x");
    let mut c = base.clone();
    find_mut(&mut c, &line.tag)["transport"]["headers"]["Cookie"] = json!("x");
    let mut e2 = e.clone();
    e2.loaded = vec![changed_line];
    assert!(!validate(&c, &e2).is_empty());
}

#[test]
fn insecure_only_on_the_line_the_user_allowed() {
    let line = sample_by_name("trojan-insecure");
    assert!(line.allow_insecure);
    let mut lines = vec![line.clone(), vmess_line()];
    let o = options_for(lines.clone(), &line.tag, Hot);
    let (base, e) = accepted(&o, "insecure trojan");
    // The same insecure on the other line: refused.
    let mut c = base.clone();
    find_mut(&mut c, "exit-vmess")["tls"]["insecure"] = json!(true);
    let mut e2 = e.clone();
    e2.loaded[1].node["tls"]["insecure"] = json!(true);
    assert!(!validate(&c, &e2).is_empty());
    // Without the permission on the line: refused by the builder and by the validator.
    lines[0].allow_insecure = false;
    assert!(build(&options_for(lines.clone(), &line.tag, Hot)).is_err());
    let mut e3 = e.clone();
    e3.loaded[0].allow_insecure = false;
    assert!(validate(&base, &e3).contains(&"禁止跳过证书校验".to_string()));
}

/// The node module's public DNS table is inside this crate's /24 table: neither list can let a resolver through.
#[test]
fn public_dns_tables_agree() {
    let nets: Vec<qz_config::Ipv4Net> = qz_config::constants::PUBLIC_DNS_NETWORKS
        .iter()
        .map(|n| qz_config::Ipv4Net::parse(n).unwrap())
        .collect();
    for entry in qz_node::PUBLIC_DNS {
        if let std::net::IpAddr::V4(ip) = entry.ip {
            assert!(
                nets.iter().any(|n| n.contains(ip)),
                "{ip} ({})",
                entry.operator
            );
            assert!(
                qz_config::exclusion_problem(
                    ip,
                    qz_config::ExclusionPolicy {
                        allow_private: true
                    }
                )
                .is_some()
            );
        }
    }
}

// ---------------------------------------------------------------- helpers

fn find<'a>(c: &'a Value, tag: &str) -> &'a Value {
    c["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .chain(c["endpoints"].as_array().unwrap())
        .find(|o| o["tag"] == json!(tag))
        .unwrap()
}

fn find_mut<'a>(c: &'a mut Value, tag: &str) -> &'a mut Value {
    let in_endpoints = c["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o["tag"] == json!(tag));
    let list = if in_endpoints {
        "endpoints"
    } else {
        "outbounds"
    };
    c[list]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|o| o["tag"] == json!(tag))
        .unwrap()
}

#[derive(Debug, Clone)]
enum Step {
    Key(String),
    Index(usize),
}

fn leaf_paths(v: &Value) -> Vec<Vec<Step>> {
    let mut out = Vec::new();
    let mut stack = vec![(v, Vec::new())];
    while let Some((node, path)) = stack.pop() {
        match node {
            Value::Object(m) => {
                for (k, child) in m {
                    let mut p = path.clone();
                    p.push(Step::Key(k.clone()));
                    stack.push((child, p));
                }
            }
            Value::Array(a) => {
                for (i, child) in a.iter().enumerate() {
                    let mut p = path.clone();
                    p.push(Step::Index(i));
                    stack.push((child, p));
                }
            }
            _ => out.push(path),
        }
    }
    out
}

fn at<'a>(v: &'a mut Value, path: &[Step]) -> &'a mut Value {
    path.iter().fold(v, |v, step| match step {
        Step::Key(k) => &mut v[k.as_str()],
        Step::Index(i) => &mut v[*i],
    })
}

fn changed(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(format!("{s}x")),
        Value::Bool(b) => Value::Bool(!b),
        Value::Number(n) => json!(n.as_u64().map_or(1, |x| if x == 0 { 1 } else { x - 1 })),
        _ => json!("x"),
    }
}

#[test]
fn the_configuration_accepts_exactly_the_fingerprints_the_node_module_knows() {
    let node: Vec<&str> = qz_node::Fingerprint::ALL
        .iter()
        .map(|f| f.as_str())
        .collect();
    assert_eq!(node, qz_config::UTLS_FINGERPRINTS.to_vec());
}
