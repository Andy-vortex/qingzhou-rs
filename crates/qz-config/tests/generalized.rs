//! Rules added for imported lines: per-protocol allowlists, the line server address policy, line tags and counts, program routes to
//! any loaded line, the expectation binding, and the emitted bytes.
#![allow(
    clippy::type_complexity,
    clippy::string_slice,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use common::*;
use qz_config::constants::MAX_LINES;
use qz_config::{
    DIAL_FIELDS, EmitError, ExclusionPolicy, Expectation, Line, LineKind, ProgramRoute,
    ProgramTarget, SwitchMode, build, build_and_emit, emit, line_tag, parse_strict, tag_problem,
    to_stdin_bytes, validate, validate_bytes,
};
use serde_json::{Value, json};

use SwitchMode::{Hot, Single};

fn mixed_options(selected: &str, mode: SwitchMode) -> qz_config::BuildOptions {
    let mut o = options(selected, mode, Set::All);
    o.lines = mixed_lines();
    o
}

fn ok(o: &qz_config::BuildOptions) -> (Value, Expectation) {
    let c = build_ok(o);
    let e = Expectation::for_options(o);
    let problems = validate(&c, &e);
    assert!(problems.is_empty(), "{problems:?}");
    (c, e)
}

#[test]
fn mixed_protocols_build_and_validate() {
    for line in mixed_lines() {
        for mode in [Hot, Single] {
            ok(&mixed_options(&line.tag, mode));
        }
    }
    let (c, _) = ok(&mixed_options("exit-vless", Hot));
    assert_eq!(
        c["outbounds"].as_array().unwrap().last().unwrap()["outbounds"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
    // Eight lines on seven servers, and none of them is excluded from the tunnel.
    assert_eq!(c["inbounds"][0]["route_exclude_address"], json!([]));
}

/// Applies the same change to the configuration and to the expected line, so the binding to the import passes and only
/// the allowlist can refuse it.
fn mutate_both(
    o: &qz_config::BuildOptions,
    tag: &str,
    layer: bool,
    f: &dyn Fn(&mut Value),
) -> Vec<String> {
    let mut c = build_ok(o);
    let mut e = Expectation::for_options(o);
    let node_tag = if layer {
        format!("{tag}-tls")
    } else {
        tag.to_string()
    };
    f(node(&mut c, &node_tag));
    let line = e.loaded.iter_mut().find(|l| l.tag == tag).unwrap();
    if layer {
        f(line.tls_layer.as_mut().unwrap());
    } else {
        f(&mut line.node);
    }
    // The builder refuses the same line outright.
    let mut changed = o.clone();
    let line = changed.lines.iter_mut().find(|l| l.tag == tag).unwrap();
    if layer {
        f(line.tls_layer.as_mut().unwrap());
    } else {
        f(&mut line.node);
    }
    assert!(
        build(&changed).is_err(),
        "builder accepted a change to {node_tag}"
    );
    validate(&c, &e)
}

#[test]
fn every_dial_field_is_refused_on_every_line() {
    let o = mixed_options(WG, Hot);
    let mut fields: Vec<&str> = DIAL_FIELDS.to_vec();
    fields.extend(["domain_strategy", "fallback"]);
    let mut targets: Vec<(String, bool)> = o.lines.iter().map(|l| (l.tag.clone(), false)).collect();
    targets.push((STLS.to_string(), true));
    for (tag, layer) in &targets {
        for field in &fields {
            // The Shadowsocks node inside ShadowTLS already has its detour; pointing it elsewhere is the change there.
            let value = if *field == "detour" {
                json!("direct")
            } else {
                json!("x")
            };
            let problems = mutate_both(&o, tag, *layer, &|n: &mut Value| n[*field] = value.clone());
            assert!(
                !problems.is_empty(),
                "{field} on {tag} (layer {layer}) passed"
            );
        }
    }
}

#[test]
fn any_extra_field_is_refused() {
    let o = mixed_options(WG, Hot);
    for line in &o.lines {
        for field in [
            "bogus",
            "override_address",
            "server_ports",
            "realm",
            "plugin",
            "listen_port",
            "name",
            "workers",
            "udp_nat_max",
            "multiplex",
            "udp_over_tcp",
            "packet_encoding",
            "alter_id",
            "global_padding",
            "up_mbps",
            "down_mbps",
            "hop_interval_max",
        ] {
            let hy2_field = matches!(field, "server_ports");
            if line.node.get(field).is_some() || (hy2_field && line.protocol == "hysteria2") {
                continue;
            }
            let problems = mutate_both(&o, &line.tag, false, &|n: &mut Value| n[field] = json!(1));
            assert!(
                problems
                    .iter()
                    .any(|p| p.contains(&format!("不允许字段 {field}"))),
                "{field} on {}: {problems:?}",
                line.tag
            );
        }
    }
    let tls_cases: Vec<(&str, &str, Value)> = vec![
        ("exit-vmess", "certificate_path", json!("C:/x.pem")),
        ("exit-vmess", "client_certificate_path", json!("C:/x.pem")),
        ("exit-vless", "ech", json!({ "enabled": true })),
        ("exit-trojan", "spoof", json!("x")),
        ("exit-tuic", "kernel_tx", json!(true)),
        ("exit-trojan", "engine", json!("x")),
        ("exit-trojan", "fragment", json!(true)),
        (
            "exit-tuic",
            "utls",
            json!({ "enabled": true, "fingerprint": "chrome" }),
        ),
    ];
    for (tag, field, value) in tls_cases {
        let problems = mutate_both(&o, tag, false, &|n: &mut Value| {
            n["tls"][field] = value.clone()
        });
        assert!(
            problems
                .iter()
                .any(|p| p.contains(&format!("的 tls 不允许字段 {field}"))),
            "{tag} tls.{field}: {problems:?}"
        );
    }
    // insecure only on a line the user allowed, whatever its value.
    for value in [json!(true), json!(false)] {
        let problems = mutate_both(&o, "exit-vmess", false, &|n: &mut Value| {
            n["tls"]["insecure"] = value.clone()
        });
        assert!(
            problems
                .iter()
                .any(|p| p.contains("不校验证书（insecure）只能用在用户确认过的线路上")),
            "{problems:?}"
        );
    }
}

#[test]
fn protocol_values_are_checked() {
    let o = mixed_options(WG, Hot);
    let cases: Vec<(&str, &str, Box<dyn Fn(&mut Value)>)> = vec![
        (
            "exit-ss",
            "加密方式必须是 Shadowsocks 2022 或 AEAD",
            Box::new(|n| n["method"] = json!("none")),
        ),
        (
            "exit-ss",
            "加密方式必须是 Shadowsocks 2022 或 AEAD",
            Box::new(|n| n["method"] = json!("rc4-md5")),
        ),
        (
            "exit-vmess",
            "加密方式必须是 auto",
            Box::new(|n| {
                n["security"] = json!("none");
                n.as_object_mut().unwrap().shift_remove("tls");
            }),
        ),
        (
            "exit-vmess",
            "不允许字段 alter_id",
            Box::new(|n| n["alter_id"] = json!(0)),
        ),
        (
            "exit-vless",
            "VLESS 必须启用 TLS",
            Box::new(|n| n["tls"]["enabled"] = json!(false)),
        ),
        (
            "exit-vless",
            "flow 只能是",
            Box::new(|n| n["flow"] = json!("xtls-rprx-direct")),
        ),
        (
            "exit-vless",
            "REALITY 必须启用并有公钥",
            Box::new(|n| n["tls"]["reality"]["public_key"] = json!("")),
        ),
        (
            "exit-trojan",
            "Trojan 必须启用 TLS",
            Box::new(|n| {
                n.as_object_mut().unwrap().shift_remove("tls");
            }),
        ),
        (
            "exit-trojan",
            "不允许字段 multiplex",
            Box::new(|n| n["multiplex"] = json!({ "enabled": true, "protocol": "h2mux" })),
        ),
        (
            "exit-trojan",
            "类型只能是 ws、grpc、httpupgrade、http",
            Box::new(|n| n["transport"]["type"] = json!("xhttp")),
        ),
        (
            "exit-vmess",
            "的 transport 不允许字段 max_early_data_x",
            Box::new(|n| n["transport"]["max_early_data_x"] = json!(1)),
        ),
        (
            "exit-tuic",
            "congestion_control 只能是",
            Box::new(|n| n["congestion_control"] = json!("brutal")),
        ),
        (
            "exit-tuic",
            "TUIC 必须启用 TLS",
            Box::new(|n| n["tls"]["enabled"] = json!(false)),
        ),
        (
            "exit-tuic",
            "network 只能是 tcp",
            Box::new(|n| n["network"] = json!("icmp")),
        ),
        (
            "exit-vmess",
            "服务器必须是 IPv4 地址",
            Box::new(|n| n["server"] = json!("vm.example")),
        ),
        (
            "exit-vmess",
            "server_port 类型不对",
            Box::new(|n| n["server_port"] = json!(0)),
        ),
        (
            "exit-vmess",
            "tls 类型不对",
            Box::new(|n| n["tls"] = json!("on")),
        ),
        (
            "exit-vmess",
            "type 必须是 vmess",
            Box::new(|n| n["type"] = json!("vless")),
        ),
        (
            "exit-vmess",
            "缺少出口 exit-vmess",
            Box::new(|n| n["tag"] = json!("exit-other")),
        ),
        (
            "exit-vmess",
            "TLS 公钥指纹必须是 SHA-256 的 base64",
            Box::new(|n| n["tls"]["certificate_public_key_sha256"] = json!(["AAAA"])),
        ),
        (
            "exit-vmess",
            "uuid 不能为空",
            Box::new(|n| n["uuid"] = json!("")),
        ),
    ];
    for (tag, expected, f) in cases {
        let problems = mutate_both(&o, tag, false, &*f);
        assert!(
            problems.iter().any(|p| p.contains(expected)),
            "{tag} {expected}: {problems:?}"
        );
    }
    // The pair: only Shadowsocks may dial through ShadowTLS, with a Shadowsocks 2022 or AEAD method.
    let problems = mutate_both(&o, STLS, false, &|n: &mut Value| {
        n["method"] = json!("rc4-md5")
    });
    assert!(
        problems
            .iter()
            .any(|p| p.contains("加密方式必须是 Shadowsocks 2022 或 AEAD"))
    );
    let mut vmess_in_stls = vmess_line();
    vmess_in_stls.tls_layer = stls_line().tls_layer;
    let mut bad = mixed_options(WG, Hot);
    bad.lines.push(Line {
        tag: "exit-vm2".into(),
        ..vmess_in_stls
    });
    assert!(build(&bad).is_err());
}

#[test]
fn line_count_and_tags_are_pinned() {
    let many: Vec<Line> = (0..=MAX_LINES)
        .map(|i| {
            let tag = format!("exit-s{i}");
            let ip = format!("203.0.113.{}", i + 1);
            outbound_line(&tag, "shadowsocks", &ip, json!({
                "type": "shadowsocks", "tag": tag, "server": ip, "server_port": 8388, "method": "aes-128-gcm", "password": "fake",
            }))
        })
        .collect();
    let mut o = options("exit-s0", Hot, Set::All);
    o.lines = many.clone();
    assert!(build(&o).unwrap_err().message.contains("线路最多 64 条"));
    o.lines.pop();
    let (c, mut e) = ok(&o);
    e.loaded = many;
    assert!(validate(&c, &e).contains(&"线路最多 64 条".to_string()));

    for bad in [
        "exit",
        "direct",
        "tun-in",
        "dns-remote",
        "dns-cn",
        "Exit-A",
        "a.b",
        "_a",
        "-a",
        "a-",
        "",
        "a-tls",
        &"a".repeat(49),
    ] {
        assert!(tag_problem(bad).is_some(), "{bad:?}");
    }
    assert_eq!(line_tag("hk-1").unwrap(), "exit-hk-1");
    assert!(line_tag("x-tls").is_err() && line_tag("").is_err() && line_tag("A").is_err());

    // Two lines under one tag, and a line tag equal to another line's ShadowTLS layer.
    let mut dup = options(WG, Hot, Set::All);
    dup.lines[1].tag = WG.into();
    assert!(build(&dup).unwrap_err().message.contains("重复"));
    let mut collide = options(WG, Hot, Set::All);
    let mut fake = ss_line();
    fake.tag = format!("{STLS}-tls");
    fake.node["tag"] = json!(format!("{STLS}-tls"));
    collide.lines.push(fake);
    assert!(build(&collide).is_err());
    // The validator refuses duplicate tags in what the caller expects.
    let (c, mut e) = ok(&options(WG, Hot, Set::All));
    e.loaded.push(e.loaded[0].clone());
    assert!(validate(&c, &e).contains(&"线路标签不能重复".to_string()));
    // A protocol in the wrong place.
    let mut misplaced = options(WG, Hot, Set::All);
    misplaced.lines[0].kind = LineKind::Outbound;
    assert!(build(&misplaced).is_err());
}

#[test]
fn line_servers_follow_the_policy() {
    for (ip, why) in [
        ("1.1.1.1", "公共 DNS"),
        ("8.8.8.8", "公共 DNS"),
        ("223.5.5.5", "公共 DNS"),
        ("119.29.29.29", "公共 DNS"),
        ("114.114.114.114", "公共 DNS"),
        ("9.9.9.9", "公共 DNS"),
        ("127.0.0.1", "回环"),
        ("169.254.1.1", "链路本地"),
        ("0.0.0.0", "未指定"),
        ("224.0.0.1", "组播"),
        ("255.255.255.255", "广播"),
        ("240.0.0.1", "保留"),
        ("198.18.0.1", "保留"),
        ("172.30.0.2", "TUN"),
        ("10.0.0.1", "私网"),
        ("192.168.1.1", "私网"),
        ("100.64.0.1", "私网"),
    ] {
        let mut o = options(HY2, Single, Set::WgHy2);
        o.lines[1].server_ips = vec![ip.into()];
        o.lines[1].node["server"] = json!(ip);
        let err = build(&o).unwrap_err();
        assert!(err.message.contains(why), "{ip}: {err}");
        // The validator checks it on its own: the caller expects it and the configuration carries it.
        let (mut c, mut e) = ok(&options(HY2, Single, Set::WgHy2));
        e.loaded[0].server_ips = vec![ip.into()];
        e.loaded[0].node["server"] = json!(ip);
        node(&mut c, HY2)["server"] = json!(ip);
        let problems = validate(&c, &e);
        assert!(
            problems
                .iter()
                .any(|p| p.contains(why) && p.starts_with(&format!("线路 {HY2} 的服务器 {ip} "))),
            "{ip}: {problems:?}"
        );
    }
    // Private servers only with the explicit policy; the TUN's own network never.
    let mut o = options(HY2, Single, Set::WgHy2);
    o.lines[1].server_ips = vec!["192.168.1.10".into()];
    o.lines[1].node["server"] = json!("192.168.1.10");
    o.exclusion = ExclusionPolicy {
        allow_private: true,
    };
    ok(&o);
    o.lines[1].server_ips = vec!["172.30.0.2".into()];
    o.lines[1].node["server"] = json!("172.30.0.2");
    assert!(build(&o).is_err());
}

#[test]
fn only_dialed_servers_may_be_listed() {
    // The caller adds an address no node dials: the builder refuses, and so does the validator.
    let mut o = options(HY2, Single, Set::WgHy2);
    o.lines[1].server_ips.push("203.0.113.99".into());
    assert!(build(&o).unwrap_err().message.contains("不一致"));
    let (c, mut e) = ok(&options(HY2, Single, Set::WgHy2));
    e.loaded[0].server_ips.push("203.0.113.99".into());
    assert!(validate(&c, &e).contains(&"线路服务器地址 203.0.113.99 没有任何线路连接".to_string()));
    // A node that dials a server the line does not list.
    let (mut c, e) = ok(&options(HY2, Single, Set::WgHy2));
    node(&mut c, HY2)["server"] = json!(WG_IP);
    let problems = validate(&c, &e);
    assert!(
        problems.contains(&format!("线路 {HY2} 只能连接它自己的服务器")),
        "{problems:?}"
    );
}

#[test]
fn nodes_must_equal_the_import() {
    let (mut c, e) = ok(&mixed_options(WG, Hot));
    node(&mut c, "exit-vless")["tls"]["server_name"] = json!("other.example");
    assert!(
        validate(&c, &e)
            .contains(&"线路 exit-vless 的节点必须与导入的线路设置完全一致".to_string())
    );
    // Key order is not part of the binding; values are.
    let (mut c, e) = ok(&mixed_options(WG, Hot));
    let n = node(&mut c, "exit-trojan");
    let reversed: serde_json::Map<String, Value> =
        n.as_object().unwrap().clone().into_iter().rev().collect();
    *n = Value::Object(reversed);
    assert!(validate(&c, &e).is_empty());
}

#[test]
fn program_routes_to_several_lines() {
    let mut o = mixed_options(WG, Single);
    o.program_routes = vec![
        ProgramRoute::line("a.exe", "exit-trojan"),
        ProgramRoute::line("b.exe", "exit-vless"),
        ProgramRoute::line("c.exe", "exit-trojan"),
        ProgramRoute::line("d.exe", WG),
    ];
    let (c, e) = ok(&o);
    let dot = dot_index(&c);
    // One rule per line, in the order of the lines, programs in the order given.
    assert_eq!(
        compact(&rules_ref(&c)[dot + 1]),
        format!(r#"{{"process_name":["d.exe"],"action":"route","outbound":"{WG}"}}"#)
    );
    assert_eq!(
        compact(&rules_ref(&c)[dot + 2]),
        r#"{"process_name":["b.exe"],"action":"route","outbound":"exit-vless"}"#
    );
    assert_eq!(
        compact(&rules_ref(&c)[dot + 3]),
        r#"{"process_name":["a.exe","c.exe"],"action":"route","outbound":"exit-trojan"}"#
    );
    let loaded: Vec<&str> = e.loaded.iter().map(|l| l.tag.as_str()).collect();
    assert_eq!(loaded, [WG, "exit-vless", "exit-trojan"]);
    // The validator pins each rule to the caller's mapping.
    let mut swapped = e.clone();
    swapped.program_routes[0].target = ProgramTarget::Line("exit-vless".into());
    assert!(
        validate(&c, &swapped)
            .iter()
            .any(|p| p.starts_with("指定线路的程序规则必须紧接在 853 拦截之后"))
    );
    let mut unloaded = e.clone();
    unloaded.program_routes[0].target = ProgramTarget::Line("exit-tuic".into());
    assert!(
        validate(&c, &unloaded)
            .iter()
            .any(|p| p.starts_with("指定线路的程序必须是能直连的程序名"))
    );
}

#[test]
fn ipv6_servers_are_not_supported_yet() {
    let mut o = options(HY2, Single, Set::WgHy2);
    o.lines[1].server_ips = vec!["2001:db8::1".into()];
    o.lines[1].node["server"] = json!("2001:db8::1");
    assert!(build(&o).unwrap_err().message.contains("是 IPv6，暂不支持"));
}

#[test]
fn the_selected_line_must_be_loaded_and_hot_needs_a_controller() {
    let mut o = options(WG, Hot, Set::All);
    o.controller = None;
    assert!(
        build(&o)
            .unwrap_err()
            .message
            .contains("热切换需要本机控制接口")
    );
    let (c, mut e) = ok(&options(WG, Hot, Set::All));
    e.selected = "exit-none".into();
    assert!(validate(&c, &e).contains(&"所选线路必须已加载".to_string()));
    let mut network = options(WG, Hot, Set::All);
    network.rules_directory = r"\\203.0.113.5\share\rules".into();
    assert!(build(&network).is_err());
    let (c, mut e) = ok(&options(WG, Hot, Set::All));
    e.rules_directory = "//203.0.113.5/share/rules".into();
    assert!(validate(&c, &e).contains(&"规则文件夹不能在网络共享上".to_string()));
}

// ---------------------------------------------------------------- bytes for the core

#[test]
fn emitted_bytes_are_the_validated_ones() {
    let o = mixed_options(WG, Hot);
    let bytes = build_and_emit(&o).unwrap();
    assert_eq!(bytes, to_stdin_bytes(&build_ok(&o)));
    assert!(!bytes.starts_with(&[0xEF, 0xBB, 0xBF]) && !bytes.contains(&b'\n'));
    assert!(std::str::from_utf8(&bytes).is_ok());
    // A rejected configuration yields no bytes.
    let mut c = build_ok(&o);
    c["route"]["final"] = json!("direct");
    assert!(emit(&c, &Expectation::for_options(&o)).is_err());
    let mut bad = o.clone();
    bad.selected = "exit-none".into();
    assert!(matches!(build_and_emit(&bad), Err(EmitError::Build(_))));
}

#[test]
fn strict_parsing_refuses_what_could_be_read_two_ways() {
    let e = Expectation::for_options(&options(WG, Hot, Set::All));
    let good = to_stdin_bytes(&build_ok(&options(WG, Hot, Set::All)));
    assert!(validate_bytes(good.clone(), &e).is_ok());
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend(&good);
    assert!(validate_bytes(bom, &e).is_err());
    // A second "final" later in the route object: serde_json would keep one, sing-box might read the other.
    let text = String::from_utf8(good.clone()).unwrap();
    let twice = text.replacen(
        r#""final":"exit","#,
        r#""final":"exit","final":"direct","#,
        1,
    );
    assert_ne!(twice, text);
    let refused = validate_bytes(twice.into_bytes(), &e).unwrap_err();
    assert!(refused.problems[0].contains("duplicate key"), "{refused}");
    assert!(validate_bytes(b"{".to_vec(), &e).is_err());
    assert!(validate_bytes(vec![0xff, 0xfe], &e).is_err());
    assert!(validate_bytes([&good[..], b" {}"].concat(), &e).is_err());
    assert!(parse_strict("[".repeat(10_000).as_bytes()).is_err());
}

// ---------------------------------------------------------------- nothing makes the validator panic

#[test]
fn malformed_shapes_never_panic() {
    let e = Expectation::for_options(&options(WG, Hot, Set::All));
    for v in [
        json!(null),
        json!(1),
        json!("x"),
        json!([]),
        json!({}),
        json!({ "inbounds": 5, "route": [], "dns": "x", "outbounds": {}, "endpoints": null }),
    ] {
        assert!(!validate(&v, &e).is_empty());
    }
    // Replace every node of a good configuration, one at a time, with values of every shape.
    let base = build_ok(&mixed_options(WG, Hot));
    let mut paths: Vec<Vec<Step>> = Vec::new();
    collect_paths(&base, &mut Vec::new(), &mut paths);
    let replacements = [
        json!(null),
        json!(true),
        json!(-1),
        json!(1.5),
        json!(u64::MAX),
        json!(""),
        json!([]),
        json!({}),
        json!([null, 1, "a", {}]),
    ];
    let e = Expectation::for_options(&mixed_options(WG, Hot));
    let mut checked = 0;
    let mut passed: Vec<String> = Vec::new();
    for path in &paths {
        for r in &replacements {
            let mut c = base.clone();
            *at_path(&mut c, path) = r.clone();
            if c == base {
                continue;
            }
            if validate(&c, &e).is_empty() {
                let shown = path_text(path);
                if !passed.contains(&shown) {
                    passed.push(shown);
                }
            }
            checked += 1;
        }
    }
    assert!(checked > 1000);
    // What the validator deliberately leaves to the generator (as the C# README lists): values that only affect whether
    // the core starts or how it logs, never where traffic goes. sing-box check refuses the wrong types among them.
    let unlocked = [
        "log.level",
        "log.timestamp",
        "inbounds[0].tag",
        "inbounds[0].mtu",
        "experimental.clash_api.external_controller",
        "experimental.clash_api.access_control_allow_origin",
        "experimental.clash_api.access_control_allow_origin[0]",
    ];
    let unexpected: Vec<&String> = passed
        .iter()
        .filter(|p| !unlocked.contains(&p.as_str()))
        .collect();
    assert!(
        unexpected.is_empty(),
        "replacements that passed: {unexpected:?}"
    );
}

#[derive(Debug, Clone)]
enum Step {
    Key(String),
    Index(usize),
}

fn collect_paths(v: &Value, here: &mut Vec<Step>, out: &mut Vec<Vec<Step>>) {
    if !here.is_empty() {
        out.push(here.clone());
    }
    match v {
        Value::Object(map) => {
            for (k, child) in map {
                here.push(Step::Key(k.clone()));
                collect_paths(child, here, out);
                here.pop();
            }
        }
        Value::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                here.push(Step::Index(i));
                collect_paths(child, here, out);
                here.pop();
            }
        }
        _ => {}
    }
}

fn path_text(path: &[Step]) -> String {
    let mut out = String::new();
    for step in path {
        match step {
            Step::Key(k) if out.is_empty() => out.push_str(k),
            Step::Key(k) => {
                out.push('.');
                out.push_str(k);
            }
            Step::Index(i) => out.push_str(&format!("[{i}]")),
        }
    }
    out
}

fn at_path<'a>(v: &'a mut Value, path: &[Step]) -> &'a mut Value {
    path.iter().fold(v, |v, step| match step {
        Step::Key(k) => &mut v[k.as_str()],
        Step::Index(i) => &mut v[*i],
    })
}

#[test]
fn deep_and_huge_inputs_never_panic() {
    let e = Expectation::for_options(&options(WG, Hot, Set::All));
    // 50,000 levels, validated on a thread with a 256 KiB stack: the validator does not recurse. The value is leaked
    // afterwards because dropping it would recurse (serde_json's Drop, not the validator).
    let mut deep = json!(1);
    for _ in 0..50_000 {
        deep = Value::Array(vec![deep]);
    }
    let mut c = build_ok(&options(WG, Hot, Set::All));
    c["route"]["rules"].as_array_mut().unwrap().push(deep);
    let e2 = e.clone();
    let (c, problems) = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || {
            let problems = validate(&c, &e2);
            (c, problems)
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(!problems.is_empty());
    std::mem::forget(c);
    let mut huge = build_ok(&options(WG, Hot, Set::All));
    huge["route"]["rules"] = Value::Array(vec![
        json!({ "action": "route", "outbound": "direct" });
        200_000
    ]);
    let problems = validate(&huge, &e);
    assert_eq!(
        problems,
        [format!("配置过大（超过 {} 个节点）", qz_config::MAX_NODES)]
    );
    let mut wide = build_ok(&options(WG, Hot, Set::All));
    wide["route"]["rules"] = Value::Array(vec![json!(0); 50_000]);
    assert!(!validate(&wide, &e).is_empty());
    // Expectations out of range do not panic either.
    let mut odd = e.clone();
    odd.loaded.clear();
    odd.direct_programs = vec![String::new(); 100];
    assert!(!validate(&build_ok(&options(WG, Hot, Set::All)), &odd).is_empty());
}

#[test]
fn builder_is_deterministic() {
    let o = mixed_options("exit-tuic", Hot);
    assert_eq!(to_stdin_bytes(&build_ok(&o)), to_stdin_bytes(&build_ok(&o)));
}

#[test]
fn single_mode_with_routes_keeps_wireguard_keepalive() {
    let mut o = options(HY2, Single, Set::All);
    o.program_routes = vec![ProgramRoute::line("a.exe", WG)];
    let (c, _) = ok(&o);
    assert_eq!(
        c["endpoints"][0]["peers"][0]["persistent_keepalive_interval"],
        json!(25)
    );
    assert_eq!(
        rules_ref(&c)[0],
        json!({ "inbound": [WG], "action": "reject" })
    );
}

/// Qingzhou's own programs (interface, service, core) may be neither direct programs nor sent through a chosen line, in
/// any spelling of their case; the builder and the validator both refuse them on both lists.
#[test]
fn qingzhou_programs_keep_the_selected_line_on_both_lists() {
    use qz_config::constants::{
        CORE_PROGRAM, NEVER_DIRECT, NOT_A_PROGRAM, SERVICE_PROGRAM, UI_PROGRAM,
    };
    assert_eq!(NEVER_DIRECT, [UI_PROGRAM, SERVICE_PROGRAM, CORE_PROGRAM]);
    let spellings = [
        "Qingzhou.exe",
        "QINGZHOU.EXE",
        "qingzhou.exe",
        "QingzhouService.exe",
        "QINGZHOUSERVICE.EXE",
        "qingzhouservice.exe",
        "QingzhouService.EXE",
        "sing-box.exe",
        "SING-BOX.EXE",
        "Sing-Box.Exe",
    ];
    for name in spellings {
        assert_eq!(
            qz_config::program_problem(name),
            Some(NOT_A_PROGRAM),
            "{name}"
        );
        // Direct programs.
        let o = options_with(WG, Hot, Set::All, vec![name.into()]);
        assert!(
            build(&o).unwrap_err().message.contains(NOT_A_PROGRAM),
            "{name}"
        );
        let mut c = build_ok(&options(WG, Hot, Set::All));
        programs_rule(&mut c)["process_name"] = json!([name]);
        let problems = validate(
            &c,
            &expectation(WG, Hot, Set::All, vec![name.into()], vec![]),
        );
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with("直连程序必须是 .exe 程序名")),
            "{name}: {problems:?}"
        );
        // Programs sent through a chosen line.
        let route = vec![ProgramRoute::line(name, HY2)];
        let mut o = options(WG, Hot, Set::All);
        o.program_routes = route.clone();
        assert!(
            build(&o).unwrap_err().message.contains(NOT_A_PROGRAM),
            "{name}"
        );
        let mut good = options(WG, Hot, Set::All);
        good.program_routes = vec![ProgramRoute::line("tool.exe", HY2)];
        let mut c = build_ok(&good);
        let at = dot_index(&c) + 1;
        rules(&mut c)[at]["process_name"] = json!([name]);
        let problems = validate(
            &c,
            &expectation(WG, Hot, Set::All, direct_programs(), route),
        );
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with("指定线路的程序必须是能直连的程序名")),
            "{name}: {problems:?}"
        );
    }
    assert!(qz_config::is_program("QingzhouServiceHelper.exe"));
}

/// A line id may not be a word the engine uses for its own parts: `direct` (the direct outbound) and the other reserved tags.
#[test]
fn reserved_words_are_not_line_ids() {
    for id in ["direct", "exit", "tun-in", "dns-remote", "dns-cn"] {
        let err = line_tag(id).unwrap_err();
        assert!(err.message.contains("是保留字"), "{id}: {err}");
    }
    assert_eq!(line_tag("direct2").unwrap(), "exit-direct2");
    assert_eq!(line_tag("my-direct").unwrap(), "exit-my-direct");
}

/// Nothing is routed around the tunnel, whatever lines are loaded: the TUN's exclusion list is written empty and must stay
/// empty, and the core's own connections are kept off the tunnel by `auto_detect_interface`, which must stay on.
#[test]
fn nothing_is_routed_around_the_tunnel() {
    const NO_EXCLUSION: &str = "TUN 不能把任何地址排除在隧道之外（route_exclude_address 必须是空列表），线路服务器也不例外";
    const LOOP_GUARD: &str =
        "route.auto_detect_interface 必须为 true（核心自己的连接靠它绑定物理网卡，不绕回隧道）";
    let mut all = mixed_lines();
    all.extend(
        all_sample_lines()
            .into_iter()
            .filter(|l| !mixed_lines().iter().any(|m| m.tag == l.tag)),
    );
    for selected in [WG, "exit-vless", "exit-stls22", "exit-wg2"] {
        for mode in [Hot, Single] {
            let mut o = options(selected, mode, Set::All);
            o.lines = all.clone();
            o.program_routes = vec![ProgramRoute::line("game.exe", "exit-hy2-hop")];
            let (c, e) = ok(&o);
            assert_eq!(c["inbounds"][0]["route_exclude_address"], json!([]));
            assert_eq!(c["route"]["auto_detect_interface"], json!(true));

            for (name, mutate, expected) in [
                (
                    "a line server excluded",
                    Box::new(|c: &mut Value| {
                        tun(c)["route_exclude_address"] = json!(["203.0.113.27/32"])
                    }) as Box<dyn Fn(&mut Value)>,
                    NO_EXCLUSION,
                ),
                (
                    "exclusion list removed",
                    Box::new(|c: &mut Value| remove_key(tun(c), "route_exclude_address")),
                    NO_EXCLUSION,
                ),
                (
                    "exclusion list not a list",
                    Box::new(|c: &mut Value| tun(c)["route_exclude_address"] = json!("")),
                    NO_EXCLUSION,
                ),
                (
                    "loop guard off",
                    Box::new(|c: &mut Value| c["route"]["auto_detect_interface"] = json!(false)),
                    LOOP_GUARD,
                ),
                (
                    "loop guard removed",
                    Box::new(|c: &mut Value| {
                        c["route"]
                            .as_object_mut()
                            .unwrap()
                            .shift_remove("auto_detect_interface");
                    }),
                    LOOP_GUARD,
                ),
            ] {
                let mut bad = c.clone();
                mutate(&mut bad);
                let problems = validate(&bad, &e);
                assert!(
                    problems.contains(&expected.to_string()),
                    "{name} ({selected} {mode:?}): {problems:?}"
                );
            }
        }
    }
}

/// The Windows hosts that run other components' code or connect for them, and the script runtimes, can never be put on
/// a program list, in any letter case.
#[test]
fn system_hosts_and_runtimes_are_not_programs() {
    for name in [
        "backgroundTaskHost.exe",
        "BackgroundTransferHost.exe",
        "taskhostw.exe",
        "RuntimeBroker.exe",
        "sihost.exe",
        "WmiPrvSE.exe",
        "wsmprovhost.exe",
        "WWAHost.exe",
        "msiexec.exe",
        "regsvr32.exe",
        "mshta.exe",
        "cscript.exe",
        "powershell_ise.exe",
        "wsl.exe",
        "wslhost.exe",
        "java.exe",
        "javaw.exe",
        "node.exe",
        "bun.exe",
        "deno.exe",
        "NODE.EXE",
    ] {
        assert_eq!(
            qz_config::program_problem(name),
            Some(qz_config::constants::SHARED_HOST),
            "{name}"
        );
        let o = options_with(WG, Hot, Set::WgHy2, vec![name.into()]);
        assert!(build(&o).is_err(), "{name}");
    }
    // Ordinary applications stay allowed.
    for name in [
        "AweSun.exe",
        "nodepad.exe",
        "javascript-tool.exe",
        "wslconfig-ui.exe",
    ] {
        assert!(qz_config::is_program(name), "{name}");
    }
}
