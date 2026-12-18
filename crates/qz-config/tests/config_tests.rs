//! Port of the C# `ConfigTests` and the configuration part of `TcpExitTests` (2.0.4). Each test names its C# original.
//! Lines: the WireGuard line `exit-wg` stands for the C# WireGuard exit, `exit-hy2` for the Hysteria2 exit and
//! `exit-stls` for the ShadowTLS + Shadowsocks 2022 line.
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
use qz_config::constants::*;
use qz_config::{
    BuildOptions, Expectation, Line, ProgramRoute, SwitchMode, build, is_program, parse_strict,
    to_stdin_bytes, validate,
};
use serde_json::{Value, json};

use SwitchMode::{Hot, Single};

fn texts(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect()
}

fn combos() -> Vec<(&'static str, SwitchMode)> {
    vec![(WG, Hot), (STLS, Single)]
}

// ---------------------------------------------------------------- the basics

/// C#: ConfigTests.Builder_output_satisfies_every_invariant, TcpExitTests.Builder_output_satisfies_every_invariant.
#[test]
fn builder_output_satisfies_every_invariant() {
    for (selected, mode) in [(WG, Hot), (HY2, Hot), (WG, Single), (HY2, Single)] {
        assert_eq!(
            validate2(&build2(selected, mode), selected, mode),
            Vec::<String>::new(),
            "{selected} {mode:?}"
        );
    }
    for (selected, mode) in [(WG, Hot), (HY2, Hot), (STLS, Hot), (STLS, Single)] {
        assert_eq!(
            validate3(&build3(selected, mode), selected, mode),
            Vec::<String>::new(),
            "{selected} {mode:?}"
        );
    }
}

/// C#: ConfigTests.Hot_mode_routes_dns_rules_and_final_through_selector.
#[test]
fn hot_mode_routes_dns_rules_and_final_through_selector() {
    let c = build2(HY2, Hot);
    assert_eq!(c["route"]["final"], json!("exit"));
    let remote = c["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == json!("dns-remote"))
        .unwrap();
    assert_eq!(remote["detour"], json!("exit"));
    let selector = c["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == json!("exit"))
        .unwrap();
    assert_eq!(selector["outbounds"], json!([WG, HY2]));
    assert_eq!(selector["default"], json!(HY2));
    assert!(c["experimental"].get("cache_file").is_none());
    assert_eq!(c["inbounds"][0]["route_exclude_address"], json!([]));
}

/// C#: ConfigTests.Hot_mode_with_both_exits_keeps_wireguard_quiet.
#[test]
fn hot_mode_with_several_lines_keeps_wireguard_quiet() {
    assert_eq!(
        build2(HY2, Hot)["endpoints"][0]["peers"][0]["persistent_keepalive_interval"],
        json!(0)
    );
    assert_eq!(
        build2(WG, Single)["endpoints"][0]["peers"][0]["persistent_keepalive_interval"],
        json!(25)
    );
    let only = build_ok(&options(WG, Hot, Set::WgOnly));
    assert_eq!(
        only["endpoints"][0]["peers"][0]["persistent_keepalive_interval"],
        json!(25)
    );
}

/// C#: ConfigTests.Host_name_servers_must_be_resolved_first.
#[test]
fn host_name_servers_must_be_resolved_first() {
    let mut o = options(HY2, Hot, Set::WgHy2);
    o.lines[1].server_ips = vec!["n1.example.net".into()];
    let e = build(&o).unwrap_err();
    assert!(e.message.contains("还没有解析成 IPv4"), "{e}");
}

/// C#: ConfigTests.Single_mode_loads_only_selected_exit.
#[test]
fn single_mode_loads_only_the_selected_line() {
    let c = build2(HY2, Single);
    assert_eq!(c["route"]["final"], json!(HY2));
    assert!(c["endpoints"].as_array().unwrap().is_empty());
    assert!(
        !c["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["type"] == json!("selector"))
    );
}

/// C#: ConfigTests.Force_exit_domains_resolve_remotely_before_geosite.
#[test]
fn force_exit_domains_resolve_remotely_before_geosite() {
    let c = build2(WG, Hot);
    let rules: Vec<String> = c["dns"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(compact)
        .collect();
    let force = rules.iter().position(|r| r.contains("force-exit")).unwrap();
    let geosite = rules.iter().position(|r| r.contains("geosite-cn")).unwrap();
    assert!(force > 0 && force < geosite);
}

/// C#: ConfigTests.Probe_answers_a_with_the_probe_address_and_other_types_empty.
#[test]
fn probe_answers_a_with_the_probe_address_and_other_types_empty() {
    let c = build2(WG, Hot);
    let rules: Vec<String> = c["dns"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(compact)
        .collect();
    assert_eq!(rules.len(), 4);
    assert_eq!(
        rules[0],
        r#"{"domain":["probe.qingzhou.internal"],"query_type":["A"],"action":"predefined","answer":["probe.qingzhou.internal. IN A 192.0.2.53"]}"#
    );
    assert_eq!(
        rules[1],
        r#"{"domain":["probe.qingzhou.internal"],"action":"predefined","rcode":"NOERROR"}"#
    );
}

/// C#: ConfigTests.ICloud_is_pinned_to_the_selected_exit.
#[test]
fn icloud_is_pinned_to_the_selected_line() {
    let mut c = build2(WG, Hot);
    let suffixes = texts(&force_headless(&mut c)["domain_suffix"]);
    for d in [
        "icloud.com",
        "icloud-content.com",
        "apple-cloudkit.com",
        "me.com",
    ] {
        assert!(suffixes.contains(&d.to_string()));
    }
    assert!(
        !suffixes.contains(&"apple.com".to_string())
            && !suffixes.contains(&"mzstatic.com".to_string())
    );
}

/// C#: ConfigTests.Missing_secret_or_pin_is_rejected. The secret half: a selected line that is not imported. The pin half
/// changed: a Hysteria2 line without a pin verifies the server against the system CAs and is accepted; one that skips the
/// check is accepted only with the user's permission on that line.
#[test]
fn missing_line_is_rejected_and_unpinned_hy2_verifies_the_system_cas() {
    assert!(build(&options(HY2, Hot, Set::WgOnly)).is_err());
    let mut o = options(HY2, Hot, Set::WgHy2);
    o.lines[1] = hy2_line_with(hy2_tls(None, None));
    let c = build_ok(&o);
    assert!(validate(&c, &Expectation::for_options(&o)).is_empty());
    let mut tls = hy2_tls(None, None);
    tls["insecure"] = json!(true);
    o.lines[1] = hy2_line_with(tls);
    assert!(
        build(&o)
            .unwrap_err()
            .message
            .contains("不校验证书（insecure）只能用在用户确认过的线路上")
    );
    o.lines[1].allow_insecure = true;
    let c = build_ok(&o);
    assert!(validate(&c, &Expectation::for_options(&o)).is_empty());
    // The permission belongs to the line: the same configuration checked without it is refused.
    let mut e = Expectation::for_options(&o);
    e.loaded[1].allow_insecure = false;
    let problems = validate(&c, &e);
    assert!(
        problems.contains(&"禁止跳过证书校验".to_string()),
        "{problems:?}"
    );
}

// ---------------------------------------------------------------- generic mutations

/// C#: ConfigTests.Mutations / Validator_rejects_unsafe_mutation.
#[test]
fn validator_rejects_unsafe_mutation() {
    let cases: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        (
            "dns detour direct",
            Box::new(|c| c["dns"]["servers"][1]["detour"] = json!("direct")),
        ),
        (
            "dns detour missing",
            Box::new(|c| remove_key(&mut c["dns"]["servers"][1], "detour")),
        ),
        (
            "force-exit after geosite",
            Box::new(|c| {
                let force = dns_rules(c).remove(2);
                dns_rules(c).push(force);
            }),
        ),
        (
            "insecure tls",
            Box::new(|c| c["outbounds"][1]["tls"]["insecure"] = json!(true)),
        ),
        (
            "pin removed",
            Box::new(|c| {
                remove_key(
                    &mut c["outbounds"][1]["tls"],
                    "certificate_public_key_sha256",
                )
            }),
        ),
        (
            "controller on all interfaces",
            Box::new(|c| {
                c["experimental"]["clash_api"]["external_controller"] = json!("0.0.0.0:9090")
            }),
        ),
        (
            "controller short secret",
            Box::new(|c| c["experimental"]["clash_api"]["secret"] = json!("abc")),
        ),
        (
            "controller wildcard origin",
            Box::new(|c| {
                c["experimental"]["clash_api"]["access_control_allow_origin"] = json!(["*"])
            }),
        ),
        (
            "controller ui",
            Box::new(|c| c["experimental"]["clash_api"]["external_ui"] = json!("ui")),
        ),
        (
            "cache file",
            Box::new(|c| c["experimental"]["cache_file"] = json!({ "enabled": true })),
        ),
        (
            "extra proxy inbound",
            Box::new(|c| {
                c["inbounds"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({ "type": "mixed", "tag": "m", "listen_port": 7890 }))
            }),
        ),
        (
            "strict route off",
            Box::new(|c| tun(c)["strict_route"] = json!(false)),
        ),
        (
            "server excluded from the tunnel",
            Box::new(|c| tun(c)["route_exclude_address"] = json!([format!("{WG_IP}/32")])),
        ),
        (
            "selector includes direct",
            Box::new(|c| {
                node(c, "exit")["outbounds"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!("direct"))
            }),
        ),
        (
            "extra direct rule",
            Box::new(|c| {
                rules(c).insert(
                    2,
                    json!({ "domain_suffix": "example.com", "outbound": "direct" }),
                )
            }),
        ),
        (
            "ipv6 reject removed",
            Box::new(|c| {
                let i = v6_index(c);
                rules(c).remove(i);
            }),
        ),
        (
            "ipv6 reject back at the end, behind the direct rules",
            Box::new(|c| {
                let (from, to) = (v6_index(c), rules_ref(c).len() - 1);
                move_rule(c, from, to);
            }),
        ),
        (
            "unregistered outbound",
            Box::new(|c| {
                outbounds(c).push(json!({ "type": "socks", "tag": "leak", "server": "1.2.3.4", "server_port": 1080 }))
            }),
        ),
        (
            "empty password",
            Box::new(|c| c["outbounds"][1]["password"] = json!("")),
        ),
        (
            "interrupt off",
            Box::new(|c| node(c, "exit")["interrupt_exist_connections"] = json!(false)),
        ),
    ];
    for (name, mutate) in cases {
        let mut c = build2(WG, Hot);
        mutate(&mut c);
        assert!(
            !validate2(&c, WG, Hot).is_empty(),
            "{name} should be rejected"
        );
    }
}

/// C#: TcpExitTests.Mutations / Validator_rejects_unsafe_tcp_line.
#[test]
fn validator_rejects_unsafe_tcp_line() {
    let layer = format!("{STLS}-tls");
    let cases: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        (
            "shadowsocks dials directly",
            Box::new(|c| {
                remove_key(node(c, STLS), "detour");
                node(c, STLS)["server"] = json!(RELAY_IP);
            }),
        ),
        (
            "shadowtls server not a line server",
            Box::new(|c| node(c, &format!("{STLS}-tls"))["server"] = json!("203.0.113.99")),
        ),
        (
            "shadowtls chained elsewhere",
            Box::new(|c| node(c, &format!("{STLS}-tls"))["detour"] = json!(HY2)),
        ),
        (
            "shadowtls v2",
            Box::new(|c| node(c, &format!("{STLS}-tls"))["version"] = json!(2)),
        ),
        (
            "shadowtls without tls",
            Box::new(|c| node(c, &format!("{STLS}-tls"))["tls"]["enabled"] = json!(false)),
        ),
        (
            "shadowtls insecure",
            Box::new(|c| node(c, &format!("{STLS}-tls"))["tls"]["insecure"] = json!(true)),
        ),
        (
            "empty shadowtls password",
            Box::new(|c| node(c, &format!("{STLS}-tls"))["password"] = json!("")),
        ),
        (
            "empty shadowsocks key",
            Box::new(|c| node(c, STLS)["password"] = json!("")),
        ),
        (
            "stray shadowtls",
            Box::new(|c| {
                outbounds(c)
                    .push(json!({ "type": "shadowtls", "tag": "other-tls", "server": RELAY_IP }))
            }),
        ),
    ];
    let _ = layer;
    for (name, mutate) in cases {
        let mut c = build3(STLS, Hot);
        mutate(&mut c);
        assert!(!validate3(&c, STLS, Hot).is_empty(), "{name}");
    }
}

/// C#: TcpExitTests.Shadowsocks_dials_only_through_shadowtls_v3.
#[test]
fn shadowsocks_dials_only_through_shadowtls_v3() {
    let mut c = build3(STLS, Hot);
    let ss = node(&mut c, STLS).clone();
    assert_eq!(ss["type"], json!("shadowsocks"));
    assert_eq!(ss["method"], json!("2022-blake3-aes-128-gcm"));
    assert_eq!(ss["password"], json!(FAKE_SS_KEY));
    assert_eq!(ss["network"], json!("tcp"));
    assert_eq!(ss["detour"], json!(format!("{STLS}-tls")));
    assert!(ss.get("server").is_none());
    let stls = node(&mut c, &format!("{STLS}-tls")).clone();
    assert_eq!(stls["type"], json!("shadowtls"));
    assert_eq!(stls["server"], json!(RELAY_IP));
    assert_eq!(stls["server_port"], json!(443));
    assert_eq!(stls["version"], json!(3));
    assert_eq!(stls["password"], json!(FAKE_STLS_PASSWORD));
    assert_eq!(stls["tls"]["server_name"], json!("www.example.com"));
    assert_eq!(stls["tls"]["utls"]["fingerprint"], json!("chrome"));
    assert!(stls["tls"].get("insecure").is_none());
    assert_eq!(node(&mut c, "exit")["outbounds"], json!([WG, HY2, STLS]));
    assert!(texts(&tun(&mut c)["route_exclude_address"]).is_empty());
}

/// C#: TcpExitTests.Single_mode_loads_only_the_tcp_line.
#[test]
fn single_mode_loads_only_the_tcp_line() {
    let c = build3(STLS, Single);
    assert_eq!(c["route"]["final"], json!(STLS));
    let tags: Vec<&Value> = c["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| &o["tag"])
        .collect();
    assert_eq!(
        tags,
        [
            &json!("direct"),
            &json!(STLS),
            &json!(format!("{STLS}-tls"))
        ]
    );
    assert!(c["endpoints"].as_array().unwrap().is_empty());
}

// ---------------------------------------------------------------- Alibaba Cloud mainland 8.x and the direct programs

const ALIBABA_MAINLAND: [&str; 27] = [
    "8.128.4.0/22",
    "8.128.32.0/19",
    "8.128.64.0/19",
    "8.128.96.0/20",
    "8.129.0.0/16",
    "8.130.0.0/15",
    "8.132.0.0/14",
    "8.136.0.0/13",
    "8.144.0.0/14",
    "8.148.0.0/19",
    "8.148.36.0/22",
    "8.148.41.0/24",
    "8.148.43.0/24",
    "8.148.64.0/18",
    "8.148.128.0/17",
    "8.149.0.0/16",
    "8.150.0.0/19",
    "8.150.32.0/21",
    "8.150.64.0/23",
    "8.152.0.0/13",
    "8.160.0.0/15",
    "8.162.0.0/17",
    "8.163.0.0/16",
    "8.164.0.0/14",
    "8.168.0.0/15",
    "8.176.0.0/17",
    "8.176.128.0/19",
];

/// C#: ConfigTests.Awesun_and_alibaba_mainland_go_direct_in_fixed_slots.
#[test]
fn programs_and_alibaba_mainland_go_direct_in_fixed_slots() {
    for (selected, mode) in every_line_and_mode() {
        let mut c = build3(selected, mode);
        assert!(validate3(&c, selected, mode).is_empty());
        let (lan, doh, dot) = (lan_index(&c), doh_index(&c), dot_index(&c));
        let (programs, force, geoip, cn_extra) = (
            programs_index(&c),
            set_index(&c, "force-exit"),
            set_index(&c, "geoip-cn"),
            set_index(&c, "cn-extra"),
        );
        let v6 = v6_index(&c);
        assert_eq!(
            [lan + 1, programs + 1, doh + 1, dot + 1, geoip + 1],
            [programs, doh, dot, force, cn_extra]
        );
        assert!(v6 < lan && v6 < programs && v6 < geoip && v6 < cn_extra);
        assert_eq!(rules_ref(&c).len() - 1, cn_extra);
        let rule = programs_rule(&mut c).clone();
        assert_eq!(
            rule.as_object().unwrap().keys().collect::<Vec<_>>(),
            ["process_name", "action", "outbound"]
        );
        assert_eq!(texts(&rule["process_name"]), direct_programs());
        assert_eq!(rule["outbound"], json!("direct"));
        assert_eq!(
            compact(cn_extra_rule(&mut c)),
            r#"{"rule_set":["cn-extra"],"action":"route","outbound":"direct"}"#
        );
        assert_eq!(rule_set(&mut c, "cn-extra")["type"], json!("inline"));
        assert_eq!(
            texts(&Value::Array(cn_extra_cidrs(&mut c).clone())),
            ALIBABA_MAINLAND
        );
    }
}

/// C#: ConfigTests.Ipv6_is_rejected_after_the_dns_hijack_and_before_every_direct_rule.
#[test]
fn ipv6_is_rejected_after_the_dns_hijack_and_before_every_direct_rule() {
    for (selected, mode) in every_line_and_mode() {
        let c = build3(selected, mode);
        assert!(validate3(&c, selected, mode).is_empty());
        let rules: Vec<String> = rules_ref(&c).iter().map(compact).collect();
        let head = usize::from(rules[0] == format!(r#"{{"inbound":["{WG}"],"action":"reject"}}"#));
        assert_eq!(mode == Hot || selected == WG, head == 1);
        assert_eq!(rules[head], r#"{"port":53,"action":"hijack-dns"}"#);
        assert_eq!(
            rules[head + 1],
            r#"{"ip_version":6,"action":"reject","no_drop":true}"#
        );
        assert_eq!(rules[head + 2], r#"{"port":[80,443],"action":"sniff"}"#);
        assert_eq!(
            rules[head + 3],
            r#"{"ip_is_private":true,"action":"route","outbound":"direct"}"#
        );
        assert_eq!(rules.iter().filter(|r| r.contains("ip_version")).count(), 1);
        assert!(
            rules_ref(&c)
                .iter()
                .take(head + 1)
                .all(|r| r.get("outbound").is_none())
        );
        assert!(
            rules_ref(&c)
                .iter()
                .skip(head + 2)
                .all(|r| r.get("ip_version").is_none())
        );
    }
}

/// C#: ConfigTests.Cn_extra_is_alibaba_mainland_only.
#[test]
fn cn_extra_is_alibaba_mainland_only() {
    let scope = qz_config::Ipv4Net::parse("8.128.0.0/10").unwrap();
    let international = qz_config::Ipv4Net::parse("8.208.0.0/12").unwrap();
    assert_eq!(CN_EXTRA_CIDRS, ALIBABA_MAINLAND);
    assert_eq!(ALIBABA_CLOUD_INTERNATIONAL, "8.208.0.0/12");
    let blocks: Vec<_> = CN_EXTRA_CIDRS
        .iter()
        .map(|b| qz_config::Ipv4Net::parse(b).unwrap())
        .collect();
    assert!(
        blocks
            .iter()
            .all(|b| scope.contains(b.addr) && b.prefix >= scope.prefix)
    );
    assert!(blocks.iter().all(|b| !b.overlaps(international)));
    assert!(
        blocks
            .iter()
            .any(|b| b.contains("8.136.19.228".parse().unwrap()))
    );
}

const CN_EXTRA_CONTENT: &str = "cn-extra 只能是代码里核对过的阿里云大陆网段，不能增减或改宽";
const CN_EXTRA_SLOT: &str = "cn-extra 直连规则必须恰好一条，紧挨在 geoip-cn 之后";
const PROGRAMS_CONTENT: &str = "直连程序规则必须恰好一条，程序名与设置里的直连程序完全一致";
const PROGRAMS_SLOT: &str = "直连程序规则必须紧接在局域网直连之后、国内 DoH/DoT 拦截之前";
const ONLY_ALLOWED_DIRECT: &str = "只有局域网、geoip-cn、cn-extra 与设置里的直连程序允许直连";
const DNS_REJECTS: &str = "必须保留国内 DoH/DoT 拦截与 853 拦截规则，并排在强制出口域名之前";
const EMPTY_SLOT: &str = "853 拦截与强制出口域名之间只能有指定线路的程序规则";
const PROGRAM_LIST: &str =
    "直连程序必须是 .exe 程序名（不带文件夹），不重复、最多 256 个，且不能是轻舟或 sing-box 自己";
const ALLOWED_ACTIONS: &str = "路由规则只允许 route、reject、hijack-dns、sniff 四种动作";
const GEOIP_FILE: &str = "geoip-cn 必须是数据文件夹里的本地二进制规则文件 geoip-cn.srs";
const NO_ALIBABA_INTERNATIONAL: &str =
    "cn-extra 每一段都必须是 IPv4 网段，且不能碰阿里云国际 8.208.0.0/12";

fn reject9() -> Value {
    json!({ "port": 9, "action": "reject" })
}

fn after_cn_extra(c: &mut Value, rule: Value) {
    let i = set_index(c, "cn-extra") + 1;
    rules(c).insert(i, rule);
}

/// C#: ConfigTests.DirectRuleMutations / Validator_rejects_any_other_direct_rule (every case, same messages).
#[test]
fn validator_rejects_any_other_direct_rule() {
    let cases = vec![
        case("cn-extra widened to the whole /10", CN_EXTRA_CONTENT, |c| {
            rule_set(c, "cn-extra")["rules"][0]["ip_cidr"] = json!(["8.128.0.0/10"])
        }),
        case("cn-extra block widened", CN_EXTRA_CONTENT, |c| {
            cn_extra_cidrs(c)[7] = json!("8.136.0.0/12")
        }),
        case(
            "cn-extra block chnroutes2 does not list",
            CN_EXTRA_CONTENT,
            |c| cn_extra_cidrs(c).push(json!("8.150.40.0/21")),
        ),
        case("cn-extra unrelated block", CN_EXTRA_CONTENT, |c| {
            cn_extra_cidrs(c).push(json!("1.2.3.0/24"))
        }),
        case("cn-extra block dropped", CN_EXTRA_CONTENT, |c| {
            cn_extra_cidrs(c).remove(0);
        }),
        case(
            "cn-extra domain in the same headless rule",
            CN_EXTRA_CONTENT,
            |c| rule_set(c, "cn-extra")["rules"][0]["domain_suffix"] = json!(["oray.com"]),
        ),
        case("cn-extra second headless rule", CN_EXTRA_CONTENT, |c| {
            rule_set(c, "cn-extra")["rules"]
                .as_array_mut()
                .unwrap()
                .push(json!({ "domain_suffix": ["oray.com"] }))
        }),
        case("cn-extra process headless rule", CN_EXTRA_CONTENT, |c| {
            rule_set(c, "cn-extra")["rules"]
                .as_array_mut()
                .unwrap()
                .push(json!({ "process_name": ["ssh.exe"] }))
        }),
        case("cn-extra headless rule inverted", CN_EXTRA_CONTENT, |c| {
            rule_set(c, "cn-extra")["rules"][0]["invert"] = json!(true)
        }),
        case("cn-extra defined twice", CN_EXTRA_CONTENT, |c| {
            rule_sets(c).push(inline(json!({ "ip_cidr": ["0.0.0.0/0"] }), "cn-extra"))
        }),
        case("cn-extra made remote", CN_EXTRA_CONTENT, |c| {
            *rule_set(c, "cn-extra") = json!({ "type": "remote", "tag": "cn-extra", "format": "binary", "url": "https://example.com/cn.srs" });
        }),
        case("cn-extra definition missing", CN_EXTRA_CONTENT, |c| {
            let i = rule_set_position(c, "cn-extra");
            rule_sets(c).remove(i);
        }),
        case("cn-extra rule before geoip-cn", CN_EXTRA_SLOT, |c| {
            let (a, b) = (set_index(c, "cn-extra"), set_index(c, "geoip-cn"));
            move_rule(c, a, b);
        }),
        case("cn-extra rule before force-exit", CN_EXTRA_SLOT, |c| {
            let (a, b) = (set_index(c, "cn-extra"), set_index(c, "force-exit"));
            move_rule(c, a, b);
        }),
        case(
            "cn-extra rule ahead of the ipv6 reject",
            CN_EXTRA_SLOT,
            |c| {
                let (a, b) = (set_index(c, "cn-extra"), v6_index(c));
                move_rule(c, a, b);
            },
        ),
        case("cn-extra rule duplicated", CN_EXTRA_SLOT, |c| {
            let (rule, i) = (cn_extra_rule(c).clone(), set_index(c, "geoip-cn"));
            rules(c).insert(i, rule);
        }),
        case("second cn-extra rule right after it", CN_EXTRA_SLOT, |c| {
            let rule = cn_extra_rule(c).clone();
            after_cn_extra(c, rule);
        }),
        case("cn-extra rule removed", CN_EXTRA_SLOT, |c| {
            let i = set_index(c, "cn-extra");
            rules(c).remove(i);
        }),
        case(
            "cn-extra merged into the geoip-cn rule",
            ONLY_ALLOWED_DIRECT,
            |c| {
                let g = set_index(c, "geoip-cn");
                rules(c)[g]["rule_set"] = json!(["geoip-cn", "cn-extra"]);
                let i = set_index(c, "cn-extra");
                rules(c).remove(i);
            },
        ),
        case("cn-extra rule inverted", ONLY_ALLOWED_DIRECT, |c| {
            cn_extra_rule(c)["invert"] = json!(true)
        }),
        case("cn-extra rule with a domain", ONLY_ALLOWED_DIRECT, |c| {
            cn_extra_rule(c)["domain_suffix"] = json!(["oray.com"])
        }),
        case("extra AweSun binary: mcp server", PROGRAMS_CONTENT, |c| {
            programs_rule(c)["process_name"]
                .as_array_mut()
                .unwrap()
                .push(json!("awesun-mcp-server.exe"))
        }),
        case("extra AweSun binary: rdp", PROGRAMS_CONTENT, |c| {
            programs_rule(c)["process_name"]
                .as_array_mut()
                .unwrap()
                .push(json!("rdp.exe"))
        }),
        case("extra AweSun binary: ssh", PROGRAMS_CONTENT, |c| {
            programs_rule(c)["process_name"]
                .as_array_mut()
                .unwrap()
                .push(json!("ssh.exe"))
        }),
        case("AweSun name case changed", PROGRAMS_CONTENT, |c| {
            programs_rule(c)["process_name"][0] = json!("awesun.exe")
        }),
        case("AweSun name dropped", PROGRAMS_CONTENT, |c| {
            programs_rule(c)["process_name"]
                .as_array_mut()
                .unwrap()
                .remove(1);
        }),
        case("AweSun names reordered", PROGRAMS_CONTENT, |c| {
            programs_rule(c)["process_name"]
                .as_array_mut()
                .unwrap()
                .reverse()
        }),
        case("AweSun rule duplicated", PROGRAMS_CONTENT, |c| {
            let (rule, i) = (programs_rule(c).clone(), programs_index(c));
            rules(c).insert(i, rule);
        }),
        case(
            "second exact AweSun rule after cn-extra",
            PROGRAMS_CONTENT,
            |c| {
                let rule = programs_rule(c).clone();
                after_cn_extra(c, rule);
            },
        ),
        case("AweSun rule removed", PROGRAMS_CONTENT, |c| {
            let i = programs_index(c);
            rules(c).remove(i);
        }),
        case(
            "process_path instead of process_name",
            ONLY_ALLOWED_DIRECT,
            |c| {
                *programs_rule(c) = direct_rule(
                    "process_path",
                    &[
                        r"X:\AweSun\AweSun.exe",
                        r"X:\AweSun\awesun_guard\64\awesun_guard.exe",
                    ],
                );
            },
        ),
        case(
            "directory regex instead of process_name",
            ONLY_ALLOWED_DIRECT,
            |c| *programs_rule(c) = direct_rule("process_path_regex", &[r"^X:\\AweSun\\.*\.exe$"]),
        ),
        case(
            "process_path added to the AweSun rule",
            ONLY_ALLOWED_DIRECT,
            |c| programs_rule(c)["process_path"] = json!([r"X:\AweSun\ssh.exe"]),
        ),
        case(
            "process_path_regex added to the AweSun rule",
            ONLY_ALLOWED_DIRECT,
            |c| programs_rule(c)["process_path_regex"] = json!([r"^X:\\AweSun\\.*$"]),
        ),
        case("AweSun rule inverted", ONLY_ALLOWED_DIRECT, |c| {
            programs_rule(c)["invert"] = json!(true)
        }),
        case("AweSun rule as bypass", ALLOWED_ACTIONS, |c| {
            let rule = programs_rule(c);
            remove_key(rule, "outbound");
            rule["action"] = json!("bypass");
        }),
        case("AweSun rule after force-exit", PROGRAMS_SLOT, |c| {
            let (a, b) = (programs_index(c), set_index(c, "force-exit"));
            move_rule(c, a, b);
        }),
        case("AweSun rule after the 853 reject", PROGRAMS_SLOT, |c| {
            let (a, b) = (programs_index(c), dot_index(c));
            move_rule(c, a, b);
        }),
        case(
            "AweSun rule between the DoH and 853 rejects",
            PROGRAMS_SLOT,
            |c| {
                let (a, b) = (programs_index(c), doh_index(c));
                move_rule(c, a, b);
            },
        ),
        case("AweSun rule before the LAN rule", PROGRAMS_SLOT, |c| {
            let (a, b) = (programs_index(c), lan_index(c));
            move_rule(c, a, b);
        }),
        case("AweSun rule first", PROGRAMS_SLOT, |c| {
            let a = programs_index(c);
            move_rule(c, a, 0);
        }),
        case("DoH reject removed", DNS_REJECTS, |c| {
            let i = doh_index(c);
            rules(c).remove(i);
        }),
        case("853 reject removed", DNS_REJECTS, |c| {
            let i = dot_index(c);
            rules(c).remove(i);
        }),
        case("AweSun name with its folder", PROGRAMS_CONTENT, |c| {
            programs_rule(c)["process_name"][0] = json!(r"X:\AweSun\AweSun.exe")
        }),
        case(
            "another rule between AweSun and the DoH reject",
            PROGRAMS_SLOT,
            |c| {
                let i = programs_index(c) + 1;
                rules(c).insert(i, reject9());
            },
        ),
        case(
            "another rule between the LAN rule and AweSun",
            PROGRAMS_SLOT,
            |c| {
                let i = programs_index(c);
                rules(c).insert(i, reject9());
            },
        ),
        case("another rule between 853 and force-exit", EMPTY_SLOT, |c| {
            let i = dot_index(c) + 1;
            rules(c).insert(i, reject9());
        }),
        case(
            "another process_path direct rule",
            ONLY_ALLOWED_DIRECT,
            |c| after_cn_extra(c, direct_rule("process_path", &[r"X:\AweSun\ssh.exe"])),
        ),
        case("process_name direct rule", ONLY_ALLOWED_DIRECT, |c| {
            after_cn_extra(c, direct_rule("process_name", &["ssh.exe"]))
        }),
        case("process_path_regex direct rule", ONLY_ALLOWED_DIRECT, |c| {
            after_cn_extra(c, direct_rule("process_path_regex", &[r"^X:\\AweSun\\"]))
        }),
        case(
            "logical process rule going direct",
            ONLY_ALLOWED_DIRECT,
            |c| {
                after_cn_extra(
                    c,
                    json!({ "type": "logical", "mode": "or", "rules": [{ "process_name": ["ssh.exe"] }], "action": "route", "outbound": "direct" }),
                );
            },
        ),
        case("domain direct rule", ONLY_ALLOWED_DIRECT, |c| {
            after_cn_extra(c, direct_rule("domain_suffix", &["oray.com"]))
        }),
        case(
            "domain direct rule ahead of force-exit",
            ONLY_ALLOWED_DIRECT,
            |c| rules(c).insert(0, direct_rule("domain", &["rc10-g3.oray.com"])),
        ),
        case("geosite-cn direct rule", ONLY_ALLOWED_DIRECT, |c| {
            after_cn_extra(c, direct_rule("rule_set", &["geosite-cn"]))
        }),
        case("process bypass rule", ALLOWED_ACTIONS, |c| {
            after_cn_extra(
                c,
                json!({ "process_name": ["ssh.exe"], "action": "bypass" }),
            )
        }),
        case("domain bypass rule", ALLOWED_ACTIONS, |c| {
            rules(c).insert(
                0,
                json!({ "domain_suffix": ["oray.com"], "action": "bypass" }),
            )
        }),
        case("direct action", ALLOWED_ACTIONS, |c| {
            after_cn_extra(
                c,
                json!({ "process_name": ["ssh.exe"], "action": "direct" }),
            )
        }),
        case(
            "route-options rewriting the destination",
            ALLOWED_ACTIONS,
            |c| {
                rules(c).insert(
                    0,
                    json!({ "action": "route-options", "override_address": "8.136.19.228" }),
                )
            },
        ),
        case("resolve through mainland DNS", ALLOWED_ACTIONS, |c| {
            rules(c).insert(2, json!({ "action": "resolve", "server": "dns-cn" }))
        }),
        case("legacy rule without action", ALLOWED_ACTIONS, |c| {
            after_cn_extra(
                c,
                json!({ "ip_cidr": ["8.208.0.0/12"], "outbound": "direct" }),
            )
        }),
        case(
            "process matcher added to the geoip-cn rule",
            ONLY_ALLOWED_DIRECT,
            |c| {
                let i = set_index(c, "geoip-cn");
                rules(c)[i]["process_name"] = json!(["ssh.exe"]);
            },
        ),
        case(
            "process matcher added to the LAN rule",
            ONLY_ALLOWED_DIRECT,
            |c| {
                let i = lan_index(c);
                rules(c)[i]["process_path_regex"] = json!([".*"]);
            },
        ),
        case("geoip-cn rule inverted", ONLY_ALLOWED_DIRECT, |c| {
            let i = set_index(c, "geoip-cn");
            rules(c)[i]["invert"] = json!(true);
        }),
        case("LAN rule inverted", ONLY_ALLOWED_DIRECT, |c| {
            let i = lan_index(c);
            rules(c)[i]["invert"] = json!(true);
        }),
        case("geoip-cn redefined as everything", GEOIP_FILE, |c| {
            replace_set(
                c,
                "geoip-cn",
                inline(json!({ "ip_cidr": ["0.0.0.0/0"] }), "geoip-cn"),
            )
        }),
        case("geoip-cn redefined as a process", GEOIP_FILE, |c| {
            replace_set(
                c,
                "geoip-cn",
                inline(json!({ "process_name": ["ssh.exe"] }), "geoip-cn"),
            )
        }),
        case("geoip-cn redefined as domains", GEOIP_FILE, |c| {
            replace_set(
                c,
                "geoip-cn",
                inline(json!({ "domain_suffix": ["com"] }), "geoip-cn"),
            )
        }),
        case("geoip-cn pointed at geosite-cn.srs", GEOIP_FILE, |c| {
            let path = rule_set(c, "geosite-cn")["path"].clone();
            rule_set(c, "geoip-cn")["path"] = path;
        }),
        case("geoip-cn read as source", GEOIP_FILE, |c| {
            rule_set(c, "geoip-cn")["format"] = json!("source")
        }),
        case("geoip-cn made remote", GEOIP_FILE, |c| {
            *rule_set(c, "geoip-cn") = json!({ "type": "remote", "tag": "geoip-cn", "format": "binary", "url": "https://example.com/geoip-cn.srs" });
        }),
        case("geoip-cn defined twice", GEOIP_FILE, |c| {
            rule_sets(c).push(inline(json!({ "ip_cidr": ["0.0.0.0/0"] }), "geoip-cn"))
        }),
        case("geoip-cn of the same name elsewhere", GEOIP_FILE, |c| {
            rule_set(c, "geoip-cn")["path"] = json!("other/geoip-cn.srs")
        }),
        case("geoip-cn on a network share", GEOIP_FILE, |c| {
            rule_set(c, "geoip-cn")["path"] = json!(r"\\203.0.113.99\share\geoip-cn.srs")
        }),
    ];
    assert_rejected(&cases, &combos(), build3, validate3);
}

/// C#: ConfigTests.Validator_rejects_any_part_of_alibaba_international.
#[test]
fn validator_rejects_any_part_of_alibaba_international() {
    for block in [
        "8.208.0.0/12",
        "8.208.0.0/13",
        "8.216.0.0/13",
        "8.209.0.0/16",
        "8.223.255.0/24",
        "8.208.0.1/32",
        "8.192.0.0/10",
        "8.128.0.0/9",
        "8.0.0.0/8",
        "0.0.0.0/0",
    ] {
        let mut appended = build2(WG, Hot);
        cn_extra_cidrs(&mut appended).push(json!(block));
        let mut replaced = build2(WG, Hot);
        cn_extra_cidrs(&mut replaced)[0] = json!(block);
        for c in [appended, replaced] {
            assert!(
                validate2(&c, WG, Hot).contains(&NO_ALIBABA_INTERNATIONAL.to_string()),
                "{block}"
            );
        }
    }
}

/// C#: ConfigTests.Direct_programs_are_plain_exe_names and Direct_program_names_have_a_length_limit.
#[test]
fn direct_programs_are_plain_exe_names() {
    for (name, ok) in [
        ("AweSun.exe", true),
        ("awesun_guard.exe", true),
        ("向日葵 15.exe", true),
        ("app.EXE", true),
        ("a.exe", true),
        ("", false),
        (r"X:\AweSun\AweSun.exe", false),
        (r"AweSun\AweSun.exe", false),
        ("AweSun/AweSun.exe", false),
        ("E:AweSun.exe", false),
        ("*.exe", false),
        ("Awe?un.exe", false),
        ("AweSun.exe ", false),
        ("AweSun.exe.", false),
        ("AweSun.dll", false),
        ("AweSun", false),
        ("Qingzhou.exe", false),
        ("sing-box.exe", false),
        ("SING-BOX.EXE", false),
        ("sshd.exe", true),
        ("awesun-mcp-server.exe", false),
        ("RDP.exe", false),
        ("PowerShell.EXE", false),
        ("AweSun\n.exe", false),
    ] {
        assert_eq!(is_program(name), ok, "{name:?}");
    }
    assert!(is_program(&format!("{}.exe", "a".repeat(251))));
    assert!(!is_program(&format!("{}.exe", "a".repeat(252))));
}

fn expect_all(selected: &str, mode: SwitchMode, programs: Vec<String>) -> Expectation {
    expectation(selected, mode, Set::All, programs, vec![])
}

/// C#: ConfigTests.No_direct_programs_means_no_process_rule.
#[test]
fn no_direct_programs_means_no_process_rule() {
    for (selected, mode) in every_line_and_mode() {
        let c = build_ok(&options_with(selected, mode, Set::All, vec![]));
        assert!(opt_rule_index(&c, |r| r.contains_key("process_name")).is_none());
        assert_eq!(dot_index(&c) + 1, set_index(&c, "force-exit"));
        assert!(validate(&c, &expect_all(selected, mode, vec![])).is_empty());
        assert!(
            validate(&c, &expect_all(selected, mode, direct_programs()))
                .contains(&PROGRAMS_CONTENT.to_string())
        );
    }
}

/// C#: ConfigTests.A_direct_program_reaches_mainland_doh.
#[test]
fn a_direct_program_reaches_mainland_doh() {
    for (selected, mode) in every_line_and_mode() {
        let programs = vec!["ACE Studio.exe".to_string()];
        let mut c = build_ok(&options_with(selected, mode, Set::All, programs.clone()));
        assert!(validate(&c, &expect_all(selected, mode, programs)).is_empty());
        let program = programs_index(&c);
        assert_eq!(
            compact(&rules_ref(&c)[program]),
            r#"{"process_name":["ACE Studio.exe"],"action":"route","outbound":"direct"}"#
        );
        assert!(program < doh_index(&c) && program < dot_index(&c));
        let ahead = [
            format!(r#"{{"inbound":["{WG}"],"action":"reject"}}"#),
            r#"{"port":53,"action":"hijack-dns"}"#.to_string(),
            r#"{"ip_version":6,"action":"reject","no_drop":true}"#.to_string(),
            r#"{"port":[80,443],"action":"sniff"}"#.to_string(),
            r#"{"ip_is_private":true,"action":"route","outbound":"direct"}"#.to_string(),
        ];
        assert!(
            rules_ref(&c)
                .iter()
                .take(program)
                .all(|r| ahead.contains(&compact(r)))
        );
        assert_eq!(texts(&doh_rule(&mut c)["ip_cidr"]), MAINLAND_DOH_CIDRS);
        assert_eq!(dot_index(&c) + 1, set_index(&c, "force-exit"));
    }
}

/// C#: ConfigTests.Validator_checks_the_program_list_the_caller_gives.
#[test]
fn validator_checks_the_program_list_the_caller_gives() {
    let other = vec!["AweSun.exe".to_string()];
    let c = build_ok(&options_with(STLS, Hot, Set::All, other));
    assert!(validate3(&c, STLS, Hot).contains(&PROGRAMS_CONTENT.to_string()));
    let with_programs = build3(STLS, Hot);
    assert!(
        validate(&with_programs, &expect_all(STLS, Hot, vec![]))
            .contains(&ONLY_ALLOWED_DIRECT.to_string())
    );
    assert!(validate(&with_programs, &expect_all(STLS, Hot, direct_programs())).is_empty());
}

const RULES_EXACT: &str = "路由规则必须恰好是生成器写的那些、按这个顺序：（拒绝 WireGuard 对端连接）、劫持 DNS、IPv6 拒绝、（断网程序）、嗅探、局域网、（直连程序）、国内 DoH/DoT、853、（指定线路的程序）、force-exit、geoip-cn、cn-extra";

/// C#: ConfigTests.DnsRejectMovesWithoutPrograms / Validator_pins_the_dns_rejects_without_direct_programs.
#[test]
fn validator_pins_the_dns_rejects_without_direct_programs() {
    let cases = vec![
        case(
            "DoH and 853 rejects after geoip-cn, in order",
            DNS_REJECTS,
            |c| {
                let last = rules_ref(c).len() - 1;
                let d = doh_index(c);
                move_rule(c, d, last);
                let t = dot_index(c);
                move_rule(c, t, last);
            },
        ),
        case("853 reject after force-exit", DNS_REJECTS, |c| {
            let (a, b) = (dot_index(c), set_index(c, "force-exit"));
            move_rule(c, a, b);
        }),
        case("another rule between 853 and force-exit", EMPTY_SLOT, |c| {
            let i = dot_index(c) + 1;
            rules(c).insert(i, reject9());
        }),
        case("DoH reject removed", DNS_REJECTS, |c| {
            let i = doh_index(c);
            rules(c).remove(i);
        }),
        case("853 reject removed", DNS_REJECTS, |c| {
            let i = dot_index(c);
            rules(c).remove(i);
        }),
        case("a process rule going direct", ONLY_ALLOWED_DIRECT, |c| {
            let i = dot_index(c) + 1;
            rules(c).insert(i, direct_rule("process_name", &["AweSun.exe"]));
        }),
        case(
            "a process rule going direct in the programs' slot",
            ONLY_ALLOWED_DIRECT,
            |c| {
                let i = doh_index(c);
                rules(c).insert(i, direct_rule("process_name", &["AweSun.exe"]));
            },
        ),
        case(
            "another rule between the LAN rule and the DoH reject",
            RULES_EXACT,
            |c| {
                let i = doh_index(c);
                rules(c).insert(i, reject9());
            },
        ),
    ];
    assert_rejected(
        &cases,
        &combos(),
        |s, m| build_ok(&options_with(s, m, Set::All, vec![])),
        |c, s, m| validate(c, &expect_all(s, m, vec![])),
    );
}

/// C#: ConfigTests.UnsafeProgramLists / Unsafe_program_lists_are_refused.
#[test]
fn unsafe_program_lists_are_refused() {
    let too_many: Vec<String> = (0..257).map(|i| format!("app{i}.exe")).collect();
    let cases: Vec<(&str, Vec<String>)> = vec![
        ("full path", vec![r"X:\AweSun\AweSun.exe".into()]),
        ("folder and name", vec![r"agent\AweSun.exe".into()]),
        ("not an exe", vec!["AweSun.dll".into()]),
        ("Qingzhou itself", vec!["Qingzhou.exe".into()]),
        ("the core itself", vec!["sing-box.exe".into()]),
        ("duplicate", vec!["AweSun.exe".into(), "AweSun.exe".into()]),
        ("too many", too_many),
        // C# also has a null entry; Rust strings cannot be null, the empty name stands in for it.
        ("empty entry", vec!["AweSun.exe".into(), String::new()]),
    ];
    for (name, programs) in cases {
        assert!(
            build(&options_with(WG, Hot, Set::WgHy2, programs.clone())).is_err(),
            "{name}"
        );
        let mut c = build2(WG, Hot);
        programs_rule(&mut c)["process_name"] = json!(programs);
        let problems = validate(&c, &expectation(WG, Hot, Set::WgHy2, programs, vec![]));
        assert!(
            problems.contains(&PROGRAM_LIST.to_string()),
            "{name}: {problems:?}"
        );
    }
}

// ---------------------------------------------------------------- TUN scope and the mainland DoH/DoT reject

const EXCLUDED_ONLY_SERVERS: &str =
    "TUN 不能把任何地址排除在隧道之外（route_exclude_address 必须是空列表），线路服务器也不例外";
const TUN_ADDRESS_AND_STACK: &str = "TUN 地址必须是 172.30.0.1/30 和 fdfe:dcba:9876::1/126，协议栈必须是 mixed（少了 IPv4 地址，IPv4 流量就不进隧道）";
const TUN_FIELDS_ONLY: &str = "TUN 入站只能有这些字段：type、tag、interface_name、address、mtu、auto_route、strict_route、dns_mode、stack、route_exclude_address、udp_timeout、udp_nat_max";
const TUN_UDP_NAT: &str =
    "TUN 的 UDP 会话必须是空闲 1m 回收、最多 4096 个（udp_timeout、udp_nat_max）";
const TUN_HIJACKS_DNS: &str = "TUN 必须劫持 DNS（dns_mode 为 hijack）";
const DOH_REJECT_INTACT: &str = "国内 DoH/DoT 拦截规则必须原样保留：IP 与代码一致，端口恰好 443 和 853，不能加 invert 或别的条件";

fn exclude_list(c: &mut Value) -> &mut Vec<Value> {
    tun(c)["route_exclude_address"].as_array_mut().unwrap()
}

/// C#: ConfigTests.TunScopeMutations / Validator_keeps_the_tunnel_scope.
#[test]
fn validator_keeps_the_tunnel_scope() {
    let cases = vec![
        case(
            "Alibaba international excluded",
            EXCLUDED_ONLY_SERVERS,
            |c| exclude_list(c).push(json!("8.208.0.0/12")),
        ),
        case("half the internet excluded", EXCLUDED_ONLY_SERVERS, |c| {
            exclude_list(c).push(json!("0.0.0.0/1"))
        }),
        case("another host excluded", EXCLUDED_ONLY_SERVERS, |c| {
            exclude_list(c).push(json!("203.0.113.99/32"))
        }),
        case("IPv6 excluded", EXCLUDED_ONLY_SERVERS, |c| {
            exclude_list(c).push(json!("::/1"))
        }),
        case("a line server excluded", EXCLUDED_ONLY_SERVERS, |c| {
            exclude_list(c).push(json!(format!("{RELAY_IP}/32")))
        }),
        case("non-string exclusion", EXCLUDED_ONLY_SERVERS, |c| {
            exclude_list(c).push(json!(5))
        }),
        case(
            "exclusions as a single string",
            EXCLUDED_ONLY_SERVERS,
            |c| {
                tun(c)["route_exclude_address"] = json!(format!("{WG_IP}/32"));
            },
        ),
        case("IPv4 address removed", TUN_ADDRESS_AND_STACK, |c| {
            tun(c)["address"] = json!(["fdfe:dcba:9876::1/126"])
        }),
        case("IPv6 address removed", TUN_ADDRESS_AND_STACK, |c| {
            tun(c)["address"] = json!(["172.30.0.1/30"])
        }),
        case("address removed", TUN_ADDRESS_AND_STACK, |c| {
            remove_key(tun(c), "address")
        }),
        case(
            "IPv4 address without a next address",
            TUN_ADDRESS_AND_STACK,
            |c| tun(c)["address"][0] = json!("172.30.0.1/32"),
        ),
        case("address as a single string", TUN_ADDRESS_AND_STACK, |c| {
            tun(c)["address"] = json!("fdfe:dcba:9876::1/126")
        }),
        case("gvisor stack", TUN_ADDRESS_AND_STACK, |c| {
            tun(c)["stack"] = json!("gvisor")
        }),
        case("system stack", TUN_ADDRESS_AND_STACK, |c| {
            tun(c)["stack"] = json!("system")
        }),
        case(
            "gvisor stack without an address",
            TUN_ADDRESS_AND_STACK,
            |c| {
                tun(c)["stack"] = json!("gvisor");
                remove_key(tun(c), "address");
            },
        ),
        case("geoip-cn excluded by set", TUN_FIELDS_ONLY, |c| {
            tun(c)["route_exclude_address_set"] = json!(["geoip-cn"])
        }),
        case("tunnel narrowed to one host", TUN_FIELDS_ONLY, |c| {
            tun(c)["route_address"] = json!(["1.1.1.1/32"])
        }),
        case("tunnel narrowed by set", TUN_FIELDS_ONLY, |c| {
            tun(c)["route_address_set"] = json!(["geosite-cn"])
        }),
        case("legacy IPv4 exclusion", TUN_FIELDS_ONLY, |c| {
            tun(c)["inet4_route_exclude_address"] = json!(["8.208.0.0/12"])
        }),
        case("an interface left out", TUN_FIELDS_ONLY, |c| {
            tun(c)["exclude_interface"] = json!(["Ethernet"])
        }),
        case("only one interface taken", TUN_FIELDS_ONLY, |c| {
            tun(c)["include_interface"] = json!(["WLAN"])
        }),
        case("a user left out", TUN_FIELDS_ONLY, |c| {
            tun(c)["exclude_uid"] = json!([1000])
        }),
        case("auto redirect", TUN_FIELDS_ONLY, |c| {
            tun(c)["auto_redirect"] = json!(true)
        }),
        case("DNS answered by the adapter", TUN_FIELDS_ONLY, |c| {
            tun(c)["dns_address"] = json!(["223.5.5.5"])
        }),
        case("unknown field", TUN_FIELDS_ONLY, |c| {
            tun(c)["bogus"] = json!(1)
        }),
        case("native DNS", TUN_HIJACKS_DNS, |c| {
            tun(c)["dns_mode"] = json!("native")
        }),
        case("DNS not hijacked", TUN_HIJACKS_DNS, |c| {
            tun(c)["dns_mode"] = json!("disabled")
        }),
        case("dns_mode removed", TUN_HIJACKS_DNS, |c| {
            remove_key(tun(c), "dns_mode")
        }),
        case("UDP sessions kept 5 minutes again", TUN_UDP_NAT, |c| {
            tun(c)["udp_timeout"] = json!("5m")
        }),
        case("UDP sessions kept 10 minutes", TUN_UDP_NAT, |c| {
            tun(c)["udp_timeout"] = json!("10m")
        }),
        case("UDP idle time in seconds", TUN_UDP_NAT, |c| {
            tun(c)["udp_timeout"] = json!("60s")
        }),
        case("UDP idle time removed", TUN_UDP_NAT, |c| {
            remove_key(tun(c), "udp_timeout")
        }),
        case("UDP session limit raised", TUN_UDP_NAT, |c| {
            tun(c)["udp_nat_max"] = json!(16384)
        }),
        case("UDP session limit by memory", TUN_UDP_NAT, |c| {
            tun(c)["udp_nat_max"] = json!(0)
        }),
        case("UDP session limit lowered", TUN_UDP_NAT, |c| {
            tun(c)["udp_nat_max"] = json!(1024)
        }),
        case("UDP session limit as text", TUN_UDP_NAT, |c| {
            tun(c)["udp_nat_max"] = json!("4096")
        }),
        case("UDP session limit removed", TUN_UDP_NAT, |c| {
            remove_key(tun(c), "udp_nat_max")
        }),
        case("UDP mapping changed", TUN_FIELDS_ONLY, |c| {
            tun(c)["udp_mapping"] = json!("address_and_port_dependent")
        }),
        case("UDP filtering changed", TUN_FIELDS_ONLY, |c| {
            tun(c)["udp_filtering"] = json!("address_dependent")
        }),
    ];
    assert_rejected(&cases, &combos(), build3, validate3);
}

/// C#: ConfigTests.Tun_limits_udp_sessions.
#[test]
fn tun_limits_udp_sessions() {
    for (selected, mode) in every_line_and_mode() {
        let mut c = build3(selected, mode);
        assert!(validate3(&c, selected, mode).is_empty());
        assert_eq!(tun(&mut c)["udp_timeout"], json!("1m"));
        assert_eq!(tun(&mut c)["udp_nat_max"], json!(4096));
        assert!(
            tun(&mut c).get("udp_mapping").is_none() && tun(&mut c).get("udp_filtering").is_none()
        );
    }
}

/// C#: ConfigTests.DohRejectMutations / Validator_keeps_the_mainland_doh_reject_intact.
#[test]
fn validator_keeps_the_mainland_doh_reject_intact() {
    let cases: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        (
            "inverted",
            Box::new(|c| doh_rule(c)["invert"] = json!(true)),
        ),
        ("only 443", Box::new(|c| doh_rule(c)["port"] = json!([443]))),
        ("only 853", Box::new(|c| doh_rule(c)["port"] = json!([853]))),
        (
            "other port",
            Box::new(|c| doh_rule(c)["port"] = json!([9999])),
        ),
        (
            "port as a single number",
            Box::new(|c| doh_rule(c)["port"] = json!(443)),
        ),
        (
            "port removed",
            Box::new(|c| remove_key(doh_rule(c), "port")),
        ),
        (
            "ICMP only",
            Box::new(|c| doh_rule(c)["network"] = json!("icmp")),
        ),
        (
            "one program only",
            Box::new(|c| doh_rule(c)["process_name"] = json!(["chrome.exe"])),
        ),
        (
            "one resolver dropped",
            Box::new(|c| {
                doh_rule(c)["ip_cidr"].as_array_mut().unwrap().remove(0);
            }),
        ),
        (
            "resolvers reordered",
            Box::new(|c| {
                let ips = doh_rule(c)["ip_cidr"].as_array_mut().unwrap();
                let first = ips.remove(0);
                ips.push(first);
            }),
        ),
        (
            "whole internet added",
            Box::new(|c| {
                doh_rule(c)["ip_cidr"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!("0.0.0.0/0"))
            }),
        ),
        (
            "IPv6 resolvers dropped",
            Box::new(|c| {
                doh_rule(c)["ip_cidr"] = json!(
                    MAINLAND_ENCRYPTED_DNS
                        .iter()
                        .map(|ip| format!("{ip}/32"))
                        .collect::<Vec<_>>()
                );
            }),
        ),
        (
            "routed to the line instead",
            Box::new(|c| {
                let rule = doh_rule(c);
                rule["action"] = json!("route");
                rule["outbound"] = json!("exit");
            }),
        ),
        (
            "drop instead of reject",
            Box::new(|c| doh_rule(c)["method"] = json!("drop")),
        ),
        (
            "sniffed instead of rejected",
            Box::new(|c| doh_rule(c)["action"] = json!("sniff")),
        ),
        (
            "hijacked as DNS instead",
            Box::new(|c| doh_rule(c)["action"] = json!("hijack-dns")),
        ),
    ];
    for (name, mutate) in cases {
        for programs in [direct_programs(), vec![]] {
            let mut c = build_ok(&options_with(WG, Hot, Set::All, programs.clone()));
            mutate(&mut c);
            let problems = validate(&c, &expect_all(WG, Hot, programs.clone()));
            assert!(
                problems.contains(&DOH_REJECT_INTACT.to_string()),
                "{name} ({} programs): {problems:?}",
                programs.len()
            );
        }
    }
}

/// C#: ConfigTests.CapitalisedKeys / Validator_rejects_capitalised_keys.
#[test]
fn validator_rejects_capitalised_keys() {
    let cases: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        (
            "everything direct through Outbound",
            Box::new(|c| {
                rules(c).insert(
                    0,
                    json!({ "ip_cidr": ["0.0.0.0/0"], "action": "route", "Outbound": "direct" }),
                )
            }),
        ),
        (
            "a second Final",
            Box::new(|c| c["route"]["Final"] = json!("direct")),
        ),
        (
            "DNS final through dns-cn",
            Box::new(|c| c["dns"]["Final"] = json!("dns-cn")),
        ),
        (
            "an inverted LAN rule",
            Box::new(|c| {
                let i = lan_index(c);
                rules(c)[i]["Invert"] = json!(true);
            }),
        ),
        (
            "a Detour on the remote DNS",
            Box::new(|c| c["dns"]["servers"][1]["Detour"] = json!("direct")),
        ),
        (
            "DNS rules replaced through a long s",
            Box::new(|c| {
                c["dns"]["rule\u{17f}"] = json!(
                    (0..4)
                        .map(|_| json!({ "action": "route", "server": "dns-cn" }))
                        .collect::<Vec<_>>()
                );
            }),
        ),
        (
            "DNS servers replaced through a long s",
            Box::new(|c| {
                let cn = c["dns"]["servers"][0].clone();
                c["dns"]["server\u{17f}"] = json!([cn, { "type": "https", "tag": "dns-remote", "server": "223.5.5.5", "tls": { "server_name": "dns.alidns.com" } }]);
            }),
        ),
        (
            "route rules extended through a long s",
            Box::new(|c| {
                let mut extra: Vec<Value> = (0..10).map(|_| json!({})).collect();
                extra.push(json!({ "outbound": "direct" }));
                c["route"]["rule\u{17f}"] = json!(extra);
            }),
        ),
        (
            "an outbound through a long s",
            Box::new(|c| {
                rules(c).push(json!({ "action": "route", "outbound": "direct", "network": "tcp", "ip_ver\u{17f}ion": 4 }))
            }),
        ),
        (
            "a Kelvin sign",
            Box::new(|c| c["route"]["\u{212A}ey"] = json!(1)),
        ),
    ];
    for (name, mutate) in cases {
        let mut c = build2(WG, Hot);
        mutate(&mut c);
        assert!(
            validate2(&c, WG, Hot)
                .iter()
                .any(|p| p.starts_with("配置里的字段名必须全是小写")),
            "{name}"
        );
    }
}

/// C#: ConfigTests.Tunnel_without_an_interface_name_still_passes. Deliberately different: the adapter always has the
/// fixed name now (the service recognises its own adapter by it), and any other name, or none, is refused.
#[test]
fn the_tunnel_always_has_the_fixed_interface_name() {
    let o = options(HY2, Hot, Set::WgHy2);
    let mut c = build_ok(&o);
    assert_eq!(tun(&mut c)["interface_name"], TUN_INTERFACE_NAME);
    assert!(validate2(&c, HY2, Hot).is_empty());
    for other in [
        Some(json!("NorthwindSplit")),
        Some(json!("")),
        Some(json!(1)),
        None,
    ] {
        let mut d = c.clone();
        match other.clone() {
            Some(v) => {
                tun(&mut d)["interface_name"] = v;
            }
            None => {
                tun(&mut d)
                    .as_object_mut()
                    .unwrap()
                    .remove("interface_name");
            }
        }
        assert!(
            validate2(&d, HY2, Hot).iter().any(|p| p.contains("网卡名")),
            "{other:?}"
        );
    }
}

// ---------------------------------------------------------------- DNS, force-exit, hijack/sniff and the lines themselves

const DNS_RULES_EXACT: &str = "DNS 规则必须恰好是探针 A 记录、探针其余类型（空答复）、强制出口域名（dns-remote）、geosite-cn（dns-cn）四条，按这个顺序";
const DNS_SERVERS_EXACT: &str =
    "DNS 服务器必须恰好是 dns-cn（223.5.5.5 的 DoH）和 dns-remote（1.1.1.1 的 DoH，经所选出口）";
const FORCE_ROUTE_EXACT: &str =
    "强制出口域名的路由规则必须恰好一条、原样：只按 force-exit 规则集走所选出口";
const HIJACK_FIRST: &str =
    "劫持 53 端口 DNS 的规则必须排在最前（有 WireGuard 时紧跟在拒绝其对端连接的规则之后）";
const SNIFF_SECOND: &str =
    "嗅探 80/443 端口的规则必须紧跟在 IPv6 拒绝之后（有断网程序时紧跟在它们的拒绝规则之后）";
const V6_FIRST: &str = "IPv6 拒绝规则必须恰好一条、原样（带 no_drop: true），紧跟在劫持 DNS 之后（排在嗅探和所有直连规则之前）";
const GEOSITE_BUNDLED: &str = "geosite-cn 必须是数据文件夹里的本地二进制规则文件 geosite-cn.srs";
const RULE_SETS_ONLY: &str = "规则集只能是 force-exit、cn-extra、geoip-cn、geosite-cn 四个（多出的远程规则集会从真实 IP 下载）";
const OUTBOUND_TARGETS: &str = "路由规则只能指向直连或所选出口（指定线路的程序规则除外）";
const LOG_KEYS: &str = "log 只能有 level 和 timestamp（output 会让核心写到任意路径，包括网络共享）";
const ROUTE_KEYS: &str = "route 只能有 rules、rule_set、final、auto_detect_interface（为 true）、default_domain_resolver";
const DNS_KEYS: &str = "dns 只能有 servers、rules、final、strategy（为 ipv4_only）";
const EXPERIMENTAL_KEYS: &str = "experimental 只能有 clash_api";
const CLASH_KEYS: &str = "控制接口只能有生成器写的字段，且不允许来自局域网网页的访问";
const DIRECT_KEYS: &str = "直连出站只能有 type 和 tag 两个字段";
const FORCE_SET_EXACT: &str = "force-exit 规则集必须是代码里的强制出口域名，不能增减或改写";
const PIN_EMPTY: &str = "Hysteria2 线路固定的公钥指纹不能为空";
const CERT_EMPTY: &str = "Hysteria2 线路固定的证书不能为空";

fn reject25() -> Value {
    json!({ "port": 25, "action": "reject" })
}

fn insert_before(c: &mut Value, index: usize, rule: Value) {
    rules(c).insert(index, rule);
}

/// C#: ConfigTests.DnsAndRouteMutations / Validator_keeps_dns_force_exit_and_sniffing_as_generated.
#[test]
fn validator_keeps_dns_force_exit_and_sniffing_as_generated() {
    let cases = vec![
        case("extra DNS rule to dns-cn", DNS_RULES_EXACT, |c| {
            dns_rules(c).push(
                json!({ "domain_suffix": ["google.com"], "action": "route", "server": "dns-cn" }),
            )
        }),
        case("logical DNS rule to dns-cn", DNS_RULES_EXACT, |c| {
            dns_rules(c).insert(1, json!({ "type": "logical", "mode": "or", "action": "route", "server": "dns-cn", "rules": [{ "query_type": ["A"] }] }));
        }),
        case("non-object DNS rule", DNS_RULES_EXACT, |c| {
            dns_rules(c).push(json!(5))
        }),
        case("probe rule removed", DNS_RULES_EXACT, |c| {
            dns_rules(c).remove(0);
        }),
        case(
            "probe replaced by everything to dns-cn",
            DNS_RULES_EXACT,
            |c| {
                dns_rules(c)[0] =
                    json!({ "query_type": ["A", "AAAA"], "action": "route", "server": "dns-cn" })
            },
        ),
        case("probe for another name", DNS_RULES_EXACT, |c| {
            dns_rules(c)[0]["domain"] = json!(["www.google.com"])
        }),
        case("probe answers another address", DNS_RULES_EXACT, |c| {
            dns_rules(c)[0]["answer"] = json!(["probe.qingzhou.internal. IN A 1.2.3.4"])
        }),
        case("probe rejects instead", DNS_RULES_EXACT, |c| {
            dns_rules(c)[0]["action"] = json!("reject")
        }),
        case("probe inverted", DNS_RULES_EXACT, |c| {
            dns_rules(c)[0]["invert"] = json!(true)
        }),
        case("probe with an extra matcher", DNS_RULES_EXACT, |c| {
            dns_rules(c)[0]["domain_regex"] = json!([".*"])
        }),
        case(
            "probe A record for every query type (2.0.3)",
            DNS_RULES_EXACT,
            |c| {
                remove_key(&mut dns_rules(c)[0], "query_type");
                dns_rules(c).remove(1);
            },
        ),
        case("probe A record also for AAAA", DNS_RULES_EXACT, |c| {
            dns_rules(c)[0]["query_type"] = json!(["A", "AAAA"])
        }),
        case("probe A record only for AAAA", DNS_RULES_EXACT, |c| {
            dns_rules(c)[0]["query_type"] = json!(["AAAA"])
        }),
        case("probe empty answer removed", DNS_RULES_EXACT, |c| {
            dns_rules(c).remove(1);
        }),
        case(
            "probe empty answer turned into NXDOMAIN",
            DNS_RULES_EXACT,
            |c| dns_rules(c)[1]["rcode"] = json!("NXDOMAIN"),
        ),
        case(
            "probe empty answer carries a record",
            DNS_RULES_EXACT,
            |c| dns_rules(c)[1]["answer"] = json!(["probe.qingzhou.internal. IN AAAA ::1"]),
        ),
        case(
            "probe empty answer for another name",
            DNS_RULES_EXACT,
            |c| dns_rules(c)[1]["domain"] = json!(["www.google.com"]),
        ),
        case(
            "probe empty answer widened to a suffix",
            DNS_RULES_EXACT,
            |c| {
                remove_key(&mut dns_rules(c)[1], "domain");
                dns_rules(c)[1]["domain_suffix"] = json!(["internal"]);
            },
        ),
        case("probe other types sent to dns-cn", DNS_RULES_EXACT, |c| {
            dns_rules(c)[1] = json!({ "domain": ["probe.qingzhou.internal"], "action": "route", "server": "dns-cn" })
        }),
        case("probe rules swapped", DNS_RULES_EXACT, |c| {
            dns_rules(c).swap(0, 1)
        }),
        case("force-exit DNS rule inverted", DNS_RULES_EXACT, |c| {
            dns_rules(c)[2]["invert"] = json!(true)
        }),
        case("force-exit DNS rule only for AAAA", DNS_RULES_EXACT, |c| {
            dns_rules(c)[2]["query_type"] = json!(["AAAA"])
        }),
        case(
            "force-exit DNS rule only sets options",
            DNS_RULES_EXACT,
            |c| dns_rules(c)[2]["action"] = json!("route-options"),
        ),
        case(
            "force-exit DNS rule with a second set",
            DNS_RULES_EXACT,
            |c| {
                dns_rules(c)[2]["rule_set"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!("geoip-cn"))
            },
        ),
        case("force-exit DNS through dns-cn", DNS_RULES_EXACT, |c| {
            dns_rules(c)[2]["server"] = json!("dns-cn")
        }),
        case("geosite-cn DNS rule inverted", DNS_RULES_EXACT, |c| {
            dns_rules(c)[3]["invert"] = json!(true)
        }),
        case("geosite-cn DNS rule widened", DNS_RULES_EXACT, |c| {
            dns_rules(c)[3]["rule_set"]
                .as_array_mut()
                .unwrap()
                .push(json!("force-exit"))
        }),
        case("geosite-cn DNS rule by another set", DNS_RULES_EXACT, |c| {
            dns_rules(c)[3]["rule_set"] = json!(["geoip-cn"])
        }),
        case("geosite-cn DNS through dns-remote", DNS_RULES_EXACT, |c| {
            dns_rules(c)[3]["server"] = json!("dns-remote")
        }),
        case("mainland DNS in plain UDP", DNS_SERVERS_EXACT, |c| {
            dns_servers(c)[0]["type"] = json!("udp")
        }),
        case("mainland DNS by another resolver", DNS_SERVERS_EXACT, |c| {
            dns_servers(c)[0]["server"] = json!("114.114.114.114")
        }),
        case("mainland DNS checks another name", DNS_SERVERS_EXACT, |c| {
            dns_servers(c)[0]["tls"]["server_name"] = json!("evil.example")
        }),
        case(
            "mainland DNS without verification",
            DNS_SERVERS_EXACT,
            |c| dns_servers(c)[0]["tls"]["insecure"] = json!(true),
        ),
        case("mainland DNS renamed", DNS_SERVERS_EXACT, |c| {
            dns_servers(c)[0]["tag"] = json!("dns-cn2");
            dns_rules(c)[3]["server"] = json!("dns-cn2");
        }),
        case(
            "mainland DNS with a resolver of its own",
            DNS_SERVERS_EXACT,
            |c| dns_servers(c)[0]["domain_resolver"] = json!("dns-remote"),
        ),
        case("remote DNS in plain UDP", DNS_SERVERS_EXACT, |c| {
            dns_servers(c)[1]["type"] = json!("udp")
        }),
        case(
            "remote DNS by the mainland resolver",
            DNS_SERVERS_EXACT,
            |c| dns_servers(c)[1]["server"] = json!("223.5.5.5"),
        ),
        case("remote DNS straight out", DNS_SERVERS_EXACT, |c| {
            remove_key(&mut dns_servers(c)[1], "detour")
        }),
        case("remote DNS through direct", DNS_SERVERS_EXACT, |c| {
            dns_servers(c)[1]["detour"] = json!("direct")
        }),
        case(
            "remote DNS resolving its name elsewhere",
            DNS_SERVERS_EXACT,
            |c| dns_servers(c)[1]["domain_resolver"] = json!("dns-cn"),
        ),
        case(
            "remote DNS by the system resolver",
            DNS_SERVERS_EXACT,
            |c| dns_servers(c)[1] = json!({ "type": "local", "tag": "dns-remote" }),
        ),
        case("third DNS server", DNS_SERVERS_EXACT, |c| {
            dns_servers(c).push(json!({ "type": "local", "tag": "system" }))
        }),
        case("DNS servers swapped", DNS_SERVERS_EXACT, |c| {
            dns_servers(c).swap(0, 1)
        }),
        case("force-exit route inverted", FORCE_ROUTE_EXACT, |c| {
            force_route(c)["invert"] = json!(true)
        }),
        case("force-exit route only for TCP", FORCE_ROUTE_EXACT, |c| {
            force_route(c)["network"] = json!("tcp")
        }),
        case(
            "force-exit route only for one program",
            FORCE_ROUTE_EXACT,
            |c| force_route(c)["process_name"] = json!(["chrome.exe"]),
        ),
        case(
            "force-exit route only sets options",
            FORCE_ROUTE_EXACT,
            |c| force_route(c)["action"] = json!("route-options"),
        ),
        case(
            "force-exit route with a second set",
            FORCE_ROUTE_EXACT,
            |c| {
                force_route(c)["rule_set"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!("cn-extra"))
            },
        ),
        case(
            "force-exit route as a single string",
            FORCE_ROUTE_EXACT,
            |c| force_route(c)["rule_set"] = json!("force-exit"),
        ),
        case(
            "second force-exit route to direct",
            FORCE_ROUTE_EXACT,
            |c| {
                let i = set_index(c, "geoip-cn") + 2;
                insert_before(
                    c,
                    i,
                    json!({ "rule_set": ["force-exit"], "action": "route", "outbound": "direct" }),
                );
            },
        ),
        case("DNS hijack removed", HIJACK_FIRST, |c| {
            let i = hijack_index(c);
            rules(c).remove(i);
        }),
        case("DNS hijack after LAN", HIJACK_FIRST, |c| {
            let (a, b) = (hijack_index(c), lan_index(c));
            move_rule(c, a, b);
        }),
        case("DNS hijack only for UDP", HIJACK_FIRST, |c| {
            let i = hijack_index(c);
            rules(c)[i]["network"] = json!("udp");
        }),
        case("DNS hijack on another port", HIJACK_FIRST, |c| {
            let i = hijack_index(c);
            rules(c)[i]["port"] = json!(5353);
        }),
        case("DNS port routed direct", HIJACK_FIRST, |c| {
            let i = hijack_index(c);
            rules(c)[i] = json!({ "port": 53, "action": "route", "outbound": "direct" });
        }),
        case("DNS port rejected", HIJACK_FIRST, |c| {
            let i = hijack_index(c);
            rules(c)[i]["action"] = json!("reject");
        }),
        case("sniffing removed", SNIFF_SECOND, |c| {
            let i = sniff_index(c);
            rules(c).remove(i);
        }),
        case("sniffing HTTP only", SNIFF_SECOND, |c| {
            let i = sniff_index(c);
            rules(c)[i]["port"] = json!([80]);
        }),
        case("sniffing HTTP only by sniffer", SNIFF_SECOND, |c| {
            let i = sniff_index(c);
            rules(c)[i]["sniffer"] = json!(["http"]);
        }),
        case("sniffing after force-exit", SNIFF_SECOND, |c| {
            let (a, b) = (sniff_index(c), set_index(c, "force-exit"));
            move_rule(c, a, b);
        }),
        case("web ports rejected instead", SNIFF_SECOND, |c| {
            let i = sniff_index(c);
            rules(c)[i]["action"] = json!("reject");
        }),
        case("geosite-cn inline", GEOSITE_BUNDLED, |c| {
            replace_set(
                c,
                "geosite-cn",
                inline(json!({ "domain_keyword": [""] }), "geosite-cn"),
            )
        }),
        case("geosite-cn downloaded", GEOSITE_BUNDLED, |c| {
            replace_set(
                c,
                "geosite-cn",
                json!({ "type": "remote", "tag": "geosite-cn", "format": "binary", "url": "https://example.com/geosite-cn.srs" }),
            );
        }),
        case("geosite-cn from another file", GEOSITE_BUNDLED, |c| {
            rule_set(c, "geosite-cn")["path"] = json!("rules/geosite-google.srs")
        }),
        case("geosite-cn as a source file", GEOSITE_BUNDLED, |c| {
            rule_set(c, "geosite-cn")["format"] = json!("source")
        }),
        case("geosite-cn defined twice", GEOSITE_BUNDLED, |c| {
            let set = rule_set(c, "geosite-cn").clone();
            rule_sets(c).push(set);
        }),
        case(
            "geosite-cn of the same name elsewhere",
            GEOSITE_BUNDLED,
            |c| rule_set(c, "geosite-cn")["path"] = json!("other/geosite-cn.srs"),
        ),
        case("geosite-cn on a network share", GEOSITE_BUNDLED, |c| {
            rule_set(c, "geosite-cn")["path"] = json!("//203.0.113.99/share/geosite-cn.srs")
        }),
        case("force-exit domains emptied", FORCE_SET_EXACT, |c| {
            force_headless(c)["domain_suffix"] = json!([])
        }),
        case("force-exit loses google.com", FORCE_SET_EXACT, |c| {
            force_headless(c)["domain_suffix"]
                .as_array_mut()
                .unwrap()
                .remove(0);
        }),
        case("force-exit gains a domain", FORCE_SET_EXACT, |c| {
            force_headless(c)["domain_suffix"]
                .as_array_mut()
                .unwrap()
                .push(json!("example.com"))
        }),
        case("force-exit domains inverted", FORCE_SET_EXACT, |c| {
            force_headless(c)["invert"] = json!(true)
        }),
        case("force-exit by keyword instead", FORCE_SET_EXACT, |c| {
            rule_set(c, "force-exit")["rules"] = json!([{ "domain_keyword": ["google"] }])
        }),
        case("force-exit with a second rule", FORCE_SET_EXACT, |c| {
            rule_set(c, "force-exit")["rules"]
                .as_array_mut()
                .unwrap()
                .push(json!({ "domain": ["example.com"] }))
        }),
        case("force-exit defined twice", FORCE_SET_EXACT, |c| {
            let set = rule_set(c, "force-exit").clone();
            rule_sets(c).push(set);
        }),
        case("force-exit with an extra field", FORCE_SET_EXACT, |c| {
            rule_set(c, "force-exit")["format"] = json!("source")
        }),
        case("force-exit marked local", FORCE_SET_EXACT, |c| {
            rule_set(c, "force-exit")["type"] = json!("local")
        }),
        case("force-exit downloaded", FORCE_SET_EXACT, |c| {
            replace_set(
                c,
                "force-exit",
                json!({ "type": "remote", "tag": "force-exit", "format": "binary", "url": "https://example.com/force-exit.srs" }),
            );
        }),
        case(
            "extra rule set downloaded through direct",
            RULE_SETS_ONLY,
            |c| {
                rule_sets(c).push(json!({ "type": "remote", "tag": "extra", "format": "binary", "url": "https://example.com/extra.srs", "download_detour": "direct" }));
                rules(c).push(json!({ "rule_set": ["extra"], "action": "reject" }));
            },
        ),
        case("unused extra rule set", RULE_SETS_ONLY, |c| {
            rule_sets(c).push(inline(json!({ "domain": ["example.com"] }), "extra"))
        }),
        case("non-object rule set", RULE_SETS_ONLY, |c| {
            rule_sets(c).push(json!(5))
        }),
        case("extra reject at the end", RULES_EXACT, |c| {
            rules(c).push(reject25())
        }),
        case("extra rule to the line", RULES_EXACT, |c| {
            let (i, f) = (lan_index(c), c["route"]["final"].clone());
            insert_before(
                c,
                i,
                json!({ "port": 22, "action": "route", "outbound": f }),
            );
        }),
        case("non-object route rule", RULES_EXACT, |c| {
            rules(c).push(json!(5))
        }),
        case("LAN after force-exit", RULES_EXACT, |c| {
            let (a, b) = (lan_index(c), set_index(c, "force-exit"));
            move_rule(c, a, b);
        }),
        case("LAN replaced by a reject", RULES_EXACT, |c| {
            let i = lan_index(c);
            rules(c)[i] = reject25();
        }),
        case("extra rule before the DoH reject", RULES_EXACT, |c| {
            let i = doh_index(c);
            insert_before(c, i, reject25());
        }),
        case("extra rule before the 853 reject", RULES_EXACT, |c| {
            let i = dot_index(c);
            insert_before(c, i, reject25());
        }),
        case("extra rule before geoip-cn", RULES_EXACT, |c| {
            let i = set_index(c, "geoip-cn");
            insert_before(c, i, reject25());
        }),
        case("extra rule before the IPv6 reject", RULES_EXACT, |c| {
            let i = v6_index(c);
            insert_before(c, i, reject25());
        }),
        case("extra rule after cn-extra", RULES_EXACT, |c| {
            rules(c).push(json!({ "ip_cidr": ["192.0.2.0/24"], "action": "reject" }))
        }),
        case("geoip-cn routed to the line", RULES_EXACT, |c| {
            let (i, f) = (set_index(c, "geoip-cn"), c["route"]["final"].clone());
            rules(c)[i]["outbound"] = f;
        }),
        case("geoip-cn rejected", RULES_EXACT, |c| {
            let i = set_index(c, "geoip-cn");
            remove_key(&mut rules(c)[i], "outbound");
            rules(c)[i]["action"] = json!("reject");
        }),
        case("geoip-cn only for UDP, to the line", RULES_EXACT, |c| {
            let (i, f) = (set_index(c, "geoip-cn"), c["route"]["final"].clone());
            rules(c)[i]["network"] = json!("udp");
            rules(c)[i]["outbound"] = f;
        }),
        case("IPv6 reject only for TCP", V6_FIRST, |c| {
            let i = v6_index(c);
            rules(c)[i]["network"] = json!("tcp");
        }),
        case("IPv6 reject inverted", V6_FIRST, |c| {
            let i = v6_index(c);
            rules(c)[i]["invert"] = json!(true);
        }),
        case("IPv6 reject without no_drop", V6_FIRST, |c| {
            let i = v6_index(c);
            remove_key(&mut rules(c)[i], "no_drop");
        }),
        case("IPv6 reject with no_drop off", V6_FIRST, |c| {
            let i = v6_index(c);
            rules(c)[i]["no_drop"] = json!(false);
        }),
        case("IPv6 reject with no_drop as text", V6_FIRST, |c| {
            let i = v6_index(c);
            rules(c)[i]["no_drop"] = json!("true");
        }),
        case("IPv6 silently dropped", V6_FIRST, |c| {
            let i = v6_index(c);
            remove_key(&mut rules(c)[i], "no_drop");
            rules(c)[i]["method"] = json!("drop");
        }),
        case("IPv6 reject removed", V6_FIRST, |c| {
            let i = v6_index(c);
            rules(c).remove(i);
        }),
        case("IPv6 reject back at the end (2.0.3 order)", V6_FIRST, |c| {
            let (a, b) = (v6_index(c), rules_ref(c).len() - 1);
            move_rule(c, a, b);
        }),
        case("IPv6 reject after the LAN rule", V6_FIRST, |c| {
            let (a, b) = (v6_index(c), lan_index(c));
            move_rule(c, a, b);
        }),
        case("IPv6 reject after sniffing", V6_FIRST, |c| {
            let (a, b) = (v6_index(c), sniff_index(c));
            move_rule(c, a, b);
        }),
        case("IPv6 reject ahead of the DNS hijack", HIJACK_FIRST, |c| {
            let (a, b) = (v6_index(c), hijack_index(c));
            move_rule(c, a, b);
        }),
        case("IPv6 only rejected for public addresses", V6_FIRST, |c| {
            let i = v6_index(c);
            rules(c)[i]["ip_is_private"] = json!(false);
        }),
        case("second IPv6 rule routing it direct", V6_FIRST, |c| {
            let i = lan_index(c);
            insert_before(
                c,
                i,
                json!({ "ip_version": 6, "action": "route", "outbound": "direct" }),
            );
        }),
        case(
            "everything to the TCP line's TLS layer",
            OUTBOUND_TARGETS,
            |c| {
                let i = lan_index(c);
                insert_before(
                    c,
                    i,
                    json!({ "action": "route", "outbound": format!("{STLS}-tls") }),
                );
            },
        ),
        case("force-exit to the TLS layer", OUTBOUND_TARGETS, |c| {
            force_route(c)["outbound"] = json!(format!("{STLS}-tls"))
        }),
        case("log written to a share", LOG_KEYS, |c| {
            c["log"]["output"] = json!("//203.0.113.99/share/sing-box.log")
        }),
        case("log removed", LOG_KEYS, |c| remove_key(c, "log")),
        case("ECS sent with DNS", DNS_KEYS, |c| {
            c["dns"]["client_subnet"] = json!("100.100.0.0/16")
        }),
        case("DNS prefers IPv6", DNS_KEYS, |c| {
            c["dns"]["strategy"] = json!("prefer_ipv6")
        }),
        case("DNS strategy removed", DNS_KEYS, |c| {
            remove_key(&mut c["dns"], "strategy")
        }),
        case("route finds processes for everything", ROUTE_KEYS, |c| {
            c["route"]["find_process"] = json!(true)
        }),
        case("route bound to an interface", ROUTE_KEYS, |c| {
            c["route"]["default_interface"] = json!("Ethernet")
        }),
        case("route without interface detection", ROUTE_KEYS, |c| {
            c["route"]["auto_detect_interface"] = json!(false)
        }),
        case("pprof listener", EXPERIMENTAL_KEYS, |c| {
            c["experimental"]["debug"] = json!({ "listen": "0.0.0.0:6060" })
        }),
        case("controller default mode", CLASH_KEYS, |c| {
            c["experimental"]["clash_api"]["default_mode"] = json!("direct")
        }),
        case("controller open to LAN pages", CLASH_KEYS, |c| {
            c["experimental"]["clash_api"]["access_control_allow_private_network"] = json!(true)
        }),
        case("direct resolves through dns-cn", DIRECT_KEYS, |c| {
            node(c, "direct")["domain_resolver"] = json!("dns-cn")
        }),
        case("direct rewrites destinations", DIRECT_KEYS, |c| {
            node(c, "direct")["override_address"] = json!("198.18.0.1")
        }),
        case("direct bound to an interface", DIRECT_KEYS, |c| {
            node(c, "direct")["bind_interface"] = json!("Ethernet")
        }),
    ];
    assert_rejected(&cases, &combos(), build3, validate3);
}

fn bound(tag: &str, protocol: &str) -> String {
    format!("出口 {tag} 必须是 {protocol} 出站，不能换成选择器、直连或别的类型")
}

fn same_as_import(tag: &str) -> String {
    format!("线路 {tag} 的节点必须与导入的线路设置完全一致")
}

/// C#: ConfigTests.ExitMutations / Validator_binds_each_exit_to_its_protocol. The shape cases (C# HomeShape, HomePin,
/// TcpShape, TlsShape, WgShape) are named here by the allowlist or binding message that now catches them.
#[test]
fn validator_binds_each_line_to_its_protocol() {
    let layer = format!("{STLS}-tls");
    let wg_peer = format!("WireGuard 出口 {WG} 只能有一个对端，地址必须是出口服务器");
    let wg_reject = "第一条路由规则必须拒绝 WireGuard 对端主动连进来的连接";
    let cases = vec![
        case(
            "WireGuard as a selector to direct",
            &bound(WG, "wireguard"),
            |c| {
                remove_node(c, WG);
                outbounds(c)
                    .push(json!({ "type": "selector", "tag": WG, "outbounds": ["direct"] }));
            },
        ),
        case(
            "WireGuard moved to outbounds",
            &bound(WG, "wireguard"),
            |c| {
                let wg = remove_node(c, WG);
                outbounds(c).push(wg);
            },
        ),
        case(
            "hy2 as a urltest to direct",
            &bound(HY2, "hysteria2"),
            |c| {
                replace_node(
                    c,
                    HY2,
                    json!({ "type": "urltest", "tag": HY2, "outbounds": ["direct"] }),
                )
            },
        ),
        case("hy2 as direct", &bound(HY2, "hysteria2"), |c| {
            replace_node(c, HY2, json!({ "type": "direct", "tag": HY2 }))
        }),
        case("hy2 as SOCKS", &bound(HY2, "hysteria2"), |c| {
            node(c, HY2)["type"] = json!("socks")
        }),
        case(
            "a second node under hy2's tag",
            &bound(HY2, "hysteria2"),
            |c| outbounds(c).push(json!({ "type": "direct", "tag": HY2 })),
        ),
        case(
            "TCP line as a selector to direct",
            &bound(STLS, "shadowsocks"),
            |c| {
                replace_node(
                    c,
                    STLS,
                    json!({ "type": "selector", "tag": STLS, "outbounds": ["direct"] }),
                )
            },
        ),
        case("empty pin list", PIN_EMPTY, |c| {
            node(c, HY2)["tls"]["certificate_public_key_sha256"] = json!([])
        }),
        case("pin as a single string", PIN_EMPTY, |c| {
            node(c, HY2)["tls"]["certificate_public_key_sha256"] = json!(FAKE_PIN)
        }),
        case("empty certificate list", CERT_EMPTY, |c| {
            remove_key(&mut node(c, HY2)["tls"], "certificate_public_key_sha256");
            node(c, HY2)["tls"]["certificate"] = json!([]);
        }),
        case("WireGuard peer elsewhere", &wg_peer, |c| {
            node(c, WG)["peers"][0]["address"] = json!("198.18.0.1")
        }),
        case("second WireGuard peer", &wg_peer, |c| {
            let mut second = node(c, WG)["peers"][0].clone();
            second["address"] = json!("198.18.0.1");
            node(c, WG)["peers"].as_array_mut().unwrap().push(second);
        }),
        case("WireGuard peers removed", &wg_peer, |c| {
            remove_key(node(c, WG), "peers")
        }),
        case(
            "hy2 through STUN and hole punching",
            &format!("线路 {HY2} 不允许字段 realm"),
            |c| {
                let hy = node(c, HY2);
                remove_key(hy, "server");
                remove_key(hy, "server_port");
                hy["realm"] = json!({ "server_url": "https://realm.example", "stun_servers": ["stun.example:3478"] });
            },
        ),
        case(
            "hy2 on a port range",
            &format!("线路 {HY2}：server_port 与 server_ports 必须恰好有一个"),
            |c| node(c, HY2)["server_ports"] = json!(["20000:30000"]),
        ),
        case(
            "hy2 through direct",
            &format!("线路 {HY2} 不允许拨号字段 detour（会改变连接走向）"),
            |c| node(c, HY2)["detour"] = json!("direct"),
        ),
        case("hy2 with obfuscation", &same_as_import(HY2), |c| {
            node(c, HY2)["obfs"] = json!({ "type": "salamander", "password": "x" })
        }),
        case(
            "hy2 elsewhere",
            &format!("线路 {HY2} 只能连接它自己的服务器"),
            |c| node(c, HY2)["server"] = json!("198.18.0.1"),
        ),
        case("hy2 on another port", &same_as_import(HY2), |c| {
            node(c, HY2)["server_port"] = json!(8443)
        }),
        case("hy2 checks another name", &same_as_import(HY2), |c| {
            node(c, HY2)["tls"]["server_name"] = json!("evil.example")
        }),
        case(
            "hy2 trusts a certificate file",
            &format!("线路 {HY2} 的 tls 不允许字段 certificate_path"),
            |c| node(c, HY2)["tls"]["certificate_path"] = json!("C:/evil.pem"),
        ),
        case(
            "hy2 pins nothing",
            &format!("线路 {HY2}：TLS 证书不能为空"),
            |c| {
                remove_key(&mut node(c, HY2)["tls"], "certificate_public_key_sha256");
                node(c, HY2)["tls"]["certificate"] = json!([""]);
            },
        ),
        case("hy2 pins another key", &same_as_import(HY2), |c| {
            node(c, HY2)["tls"]["certificate_public_key_sha256"] =
                json!(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="])
        }),
        case(
            "hy2 pins an empty string",
            &format!("Hysteria2 线路 {HY2} 固定的公钥指纹必须是 SHA-256 的 base64"),
            |c| node(c, HY2)["tls"]["certificate_public_key_sha256"] = json!([""]),
        ),
        case(
            "TCP line without encryption",
            &format!(
                "线路 {STLS}：加密方式必须是 Shadowsocks 2022 或 AEAD（不允许 none 和旧式流加密）"
            ),
            |c| node(c, STLS)["method"] = json!("none"),
        ),
        case(
            "TCP line with RC4",
            &format!(
                "线路 {STLS}：加密方式必须是 Shadowsocks 2022 或 AEAD（不允许 none 和旧式流加密）"
            ),
            |c| node(c, STLS)["method"] = json!("rc4-md5"),
        ),
        case(
            "TCP line with a plugin",
            &format!("线路 {STLS} 不允许字段 plugin"),
            |c| node(c, STLS)["plugin"] = json!("obfs-local"),
        ),
        case(
            "TCP line with UDP over TCP",
            &format!("线路 {STLS} 不允许字段 udp_over_tcp"),
            |c| node(c, STLS)["udp_over_tcp"] = json!(true),
        ),
        case(
            "TLS layer on another port",
            &format!("线路 {STLS} 的 ShadowTLS 层必须与导入的线路设置完全一致"),
            |c| node(c, &format!("{STLS}-tls"))["server_port"] = json!(8443),
        ),
        case(
            "TLS layer trusts a certificate",
            &format!("线路 {STLS} 的 ShadowTLS 层 的 tls 不允许字段 certificate"),
            |c| node(c, &format!("{STLS}-tls"))["tls"]["certificate"] = json!(["x"]),
        ),
        case(
            "TLS layer through direct",
            &format!("线路 {STLS} 的 ShadowTLS 层 不允许拨号字段 detour（会改变连接走向）"),
            |c| node(c, &format!("{STLS}-tls"))["detour"] = json!("direct"),
        ),
        case(
            "WireGuard listening for anyone",
            &format!("线路 {WG} 不允许字段 listen_port"),
            |c| node(c, WG)["listen_port"] = json!(51820),
        ),
        case(
            "WireGuard as a system interface",
            &format!("线路 {WG}：system 必须是 false"),
            |c| node(c, WG)["system"] = json!(true),
        ),
        case("WireGuard peer on another port", &same_as_import(WG), |c| {
            node(c, WG)["peers"][0]["port"] = json!(1)
        }),
        case(
            "WireGuard peer with another key",
            &same_as_import(WG),
            |c| {
                node(c, WG)["peers"][0]["public_key"] =
                    json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            },
        ),
        case(
            "WireGuard peer with reserved bytes",
            &same_as_import(WG),
            |c| node(c, WG)["peers"][0]["reserved"] = json!([1, 2, 3]),
        ),
        case("WireGuard peer connections let in", wg_reject, |c| {
            rules(c).remove(0);
        }),
        case("WireGuard peer reject inverted", wg_reject, |c| {
            rules(c)[0]["invert"] = json!(true)
        }),
        case("WireGuard peer connections only sniffed", wg_reject, |c| {
            rules(c)[0]["action"] = json!("sniff")
        }),
        case(
            "WireGuard peer reject for the TUN instead",
            wg_reject,
            |c| rules(c)[0]["inbound"] = json!(["tun-in"]),
        ),
        case(
            "selector with extra fields",
            "出口选择器只能有生成器写的字段",
            |c| node(c, "exit")["url"] = json!("https://example.com"),
        ),
    ];
    let _ = layer;
    assert_rejected(&cases, &[(WG, Hot)], build3, validate3);
}

/// C#: ConfigTests.WireGuard_peer_connections_are_refused_first.
#[test]
fn wireguard_peer_connections_are_refused_first() {
    for (selected, mode) in every_line_and_mode() {
        let c = build3(selected, mode);
        let wireguard = mode == Hot || selected == WG;
        assert_eq!(
            wireguard,
            compact(&rules_ref(&c)[0]) == format!(r#"{{"inbound":["{WG}"],"action":"reject"}}"#)
        );
        assert_eq!(usize::from(wireguard), hijack_index(&c));
        assert!(validate3(&c, selected, mode).is_empty());
    }
}

const MAINLAND_DOH_CIDRS: [&str; 11] = [
    "223.5.5.5/32",
    "223.6.6.6/32",
    "119.29.29.29/32",
    "119.28.28.28/32",
    "1.12.12.12/32",
    "120.53.53.53/32",
    "180.76.76.76/32",
    "2400:3200::1/128",
    "2400:3200:baba::1/128",
    "2402:4e00::/128",
    "2400:da00::6666/128",
];

/// C#: ConfigTests.Mainland_doh_reject_covers_both_address_families.
#[test]
fn mainland_doh_reject_covers_both_address_families() {
    assert_eq!(mainland_encrypted_dns_cidrs(), MAINLAND_DOH_CIDRS);
    assert_eq!(
        texts(&doh_rule(&mut build2(WG, Hot))["ip_cidr"]),
        MAINLAND_DOH_CIDRS
    );
}

/// C#: ConfigTests.Validator_accepts_the_text_the_core_gets.
#[test]
fn validator_accepts_the_text_the_core_gets() {
    for (selected, mode) in every_line_and_mode() {
        let parsed = parse_strict(&to_stdin_bytes(&build3(selected, mode))).unwrap();
        assert!(validate3(&parsed, selected, mode).is_empty());
    }
}

fn hy2_single(tls: Value) -> (Value, Expectation) {
    let mut o = options(HY2, Single, Set::WgHy2);
    o.lines[1] = hy2_line_with(tls);
    let c = build_ok(&o);
    (c, Expectation::for_options(&o))
}

/// C#: ConfigTests.CertificateMutations / Home_trusts_only_its_own_certificate.
#[test]
fn hy2_trusts_only_its_own_certificate() {
    let cases: Vec<(&str, Box<dyn Fn(&mut Vec<Value>)>)> = vec![
        ("nothing trusted", Box::new(|certs| certs[0] = json!(""))),
        (
            "another certificate",
            Box::new(|certs| certs[0] = json!(CERT_B)),
        ),
        (
            "an extra certificate",
            Box::new(|certs| certs.push(json!(CERT_B))),
        ),
        ("certificate list emptied", Box::new(Vec::clear)),
    ];
    for (name, mutate) in cases {
        let (mut c, e) = hy2_single(hy2_tls(None, Some(CERT_A)));
        mutate(
            node(&mut c, HY2)["tls"]["certificate"]
                .as_array_mut()
                .unwrap(),
        );
        let problems = validate(&c, &e);
        assert!(!problems.is_empty(), "{name}");
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with(&format!("线路 {HY2}")) || p.starts_with("Hysteria2 线路")),
            "{name}: {problems:?}"
        );
    }
}

/// C#: ConfigTests.Home_certificate_must_be_the_profile_one.
#[test]
fn hy2_certificate_must_be_the_imported_one() {
    let (mut c, e) = hy2_single(hy2_tls(None, Some(CERT_A)));
    let pem = node(&mut c, HY2)["tls"]["certificate"][0].clone();
    node(&mut c, HY2)["tls"]["certificate"] = pem;
    assert!(validate(&c, &e).contains(&same_as_import(HY2)));
    // A line whose certificate is blank pins nothing, even when the config "matches" it with an empty entry.
    let mut o = options(HY2, Single, Set::WgHy2);
    o.lines[1] = hy2_line_with(hy2_tls(None, Some("   ")));
    assert!(build(&o).is_err());
    let (mut good, _) = hy2_single(hy2_tls(None, Some(CERT_A)));
    node(&mut good, HY2)["tls"]["certificate"] = json!(["   "]);
    let problems = validate(&good, &Expectation::for_options(&o));
    assert!(
        problems.iter().any(|p| p.contains("证书不能为空")),
        "{problems:?}"
    );
}

/// C#: ConfigTests.Home_pins_must_be_sha256_keys. The Rust builder already refuses such pins; the validator refuses them
/// in a configuration that carries them anyway.
#[test]
fn hy2_pins_must_be_sha256_keys() {
    for pin in ["", "x", "AAAA"] {
        let mut o = options(HY2, Single, Set::WgHy2);
        o.lines[1] = hy2_line_with(hy2_tls(Some(vec![pin]), None));
        assert!(build(&o).is_err(), "{pin:?}");
        let (mut c, _) = hy2_single(hy2_tls(Some(vec![FAKE_PIN]), None));
        node(&mut c, HY2)["tls"]["certificate_public_key_sha256"] = json!([pin]);
        let problems = validate(&c, &Expectation::for_options(&o));
        assert!(
            problems.contains(&format!(
                "Hysteria2 线路 {HY2} 固定的公钥指纹必须是 SHA-256 的 base64"
            )),
            "{pin:?}: {problems:?}"
        );
    }
}

/// C#: ConfigTests.Home_pins_its_key_or_trusts_its_certificate_never_both (the builder writes what the line holds; a line
/// holding both is refused, as sing-box refuses it).
#[test]
fn hy2_pins_its_key_or_trusts_its_certificate_never_both() {
    for (pins, cert) in [(Some(vec![FAKE_PIN]), None), (None, Some(CERT_A))] {
        let (mut c, e) = hy2_single(hy2_tls(pins.clone(), cert));
        let tls = node(&mut c, HY2)["tls"].clone();
        assert_eq!(
            pins.is_some(),
            tls.get("certificate_public_key_sha256").is_some()
        );
        assert_eq!(pins.is_none(), tls.get("certificate").is_some());
        assert!(validate(&c, &e).is_empty());
    }
    let mut both = hy2_tls(Some(vec![FAKE_PIN]), None);
    both["certificate"] = json!([CERT_A]);
    let mut o = options(HY2, Single, Set::WgHy2);
    o.lines[1] = hy2_line_with(both);
    assert!(build(&o).is_err());
}

/// C#: ConfigTests.Validator_allows_only_the_generated_top_level_fields.
#[test]
fn validator_allows_only_the_generated_top_level_fields() {
    for key in ["ntp", "certificate", "services", "provider"] {
        let mut c = build2(WG, Hot);
        c[key] = if key == "ntp" {
            json!({ "enabled": true, "server": "time.windows.com" })
        } else {
            json!({})
        };
        assert!(validate2(&c, WG, Hot).contains(&"配置顶层只能有这些字段：log、dns、inbounds、endpoints、outbounds、route、experimental".to_string()));
    }
}

/// C#: ConfigTests.Single_mode_binds_the_selected_exit_too.
#[test]
fn single_mode_binds_the_selected_line_too() {
    for selected in ALL {
        let mut c = build3(selected, Single);
        replace_node(
            &mut c,
            selected,
            json!({ "type": "direct", "tag": selected }),
        );
        let problems = validate3(&c, selected, Single);
        assert!(
            problems
                .iter()
                .any(|p| p.starts_with(&format!("出口 {selected} 必须是 "))),
            "{selected}: {problems:?}"
        );
    }
}

// ---------------------------------------------------------------- programs that keep the selected line, single checks

const AWESUN_PART_MSG: &str =
    "直连程序不能是向日葵里不该直连的组件（awesun-mcp-server.exe、ssh.exe、rdp.exe）";
const SHARED_HOST_MSG: &str =
    "直连程序不能是共享宿主或脚本解释器（svchost.exe、cmd.exe、powershell.exe、python.exe 等）";

/// C#: ConfigTests.ProgramsThatKeepTheExit / Programs_that_keep_the_exit_are_refused.
#[test]
fn programs_that_keep_the_selected_line_are_refused() {
    let mut cases: Vec<(&str, &str)> = vec![
        ("awesun-mcp-server.exe", AWESUN_PART_MSG),
        ("AWESUN-MCP-SERVER.EXE", AWESUN_PART_MSG),
        ("ssh.exe", AWESUN_PART_MSG),
        ("SSH.exe", AWESUN_PART_MSG),
        ("rdp.exe", AWESUN_PART_MSG),
        ("RDP.EXE", AWESUN_PART_MSG),
        ("PYTHON.EXE", SHARED_HOST_MSG),
    ];
    cases.extend(SHARED_HOSTS.iter().map(|n| (*n, SHARED_HOST_MSG)));
    for (name, expected) in cases {
        assert!(!is_program(name));
        let refused = build(&options_with(WG, Hot, Set::WgHy2, vec![name.into()])).unwrap_err();
        assert!(
            refused
                .message
                .contains(expected.trim_start_matches("直连程序")),
            "{name}: {refused}"
        );
        let mut c = build2(WG, Hot);
        programs_rule(&mut c)["process_name"] = json!([name]);
        assert_eq!(
            validate(
                &c,
                &expectation(WG, Hot, Set::WgHy2, vec![name.into()], vec![])
            ),
            [expected],
            "{name}"
        );
    }
}

/// C#: ConfigTests.SingleCheckMutations / Validator_reports_exactly_the_broken_check.
#[test]
fn validator_reports_exactly_the_broken_check() {
    let cases: Vec<(&str, Vec<&str>, Box<dyn Fn(&mut Value)>)> = vec![
        (
            "final direct",
            vec!["海外流量的默认出口必须是所选出口", "默认出口不能是直连"],
            Box::new(|c| c["route"]["final"] = json!("direct")),
        ),
        (
            "final to the TLS layer",
            vec!["海外流量的默认出口必须是所选出口"],
            Box::new(|c| c["route"]["final"] = json!(format!("{STLS}-tls"))),
        ),
        (
            "DNS final through dns-cn",
            vec!["DNS 默认服务器必须是 dns-remote"],
            Box::new(|c| c["dns"]["final"] = json!("dns-cn")),
        ),
        (
            "default resolver dns-cn",
            vec!["默认域名解析必须走海外 DNS"],
            Box::new(|c| c["route"]["default_domain_resolver"] = json!("dns-cn")),
        ),
        (
            "selector member TLS layer",
            vec!["出口选择器只能包含已登记的出口"],
            Box::new(|c| {
                node(c, "exit")["outbounds"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(format!("{STLS}-tls")))
            }),
        ),
        (
            "selector default another line",
            vec!["选择器默认值必须是所选出口"],
            Box::new(|c| node(c, "exit")["default"] = json!(HY2)),
        ),
        (
            "geoip-cn downloaded through direct",
            vec![GEOIP_FILE],
            Box::new(|c| rule_set(c, "geoip-cn")["download_detour"] = json!("direct")),
        ),
        (
            "geosite-cn with a url",
            vec![GEOSITE_BUNDLED],
            Box::new(|c| {
                rule_set(c, "geosite-cn")["url"] = json!("https://example.com/geosite-cn.srs")
            }),
        ),
    ];
    for (name, mut expected, mutate) in cases {
        let mut c = build3(WG, Hot);
        mutate(&mut c);
        let mut problems = validate3(&c, WG, Hot);
        problems.sort();
        expected.sort_unstable();
        assert_eq!(problems, expected, "{name}");
    }
}

/// C#: ConfigTests.ShapeMutations / Validator_names_the_rule_whose_shape_changed.
#[test]
fn validator_names_the_rule_whose_shape_changed() {
    let cases = vec![
        case("853 reject only for UDP", DNS_REJECTS, |c| {
            let i = dot_index(c);
            rules(c)[i]["network"] = json!("udp");
        }),
        case("853 reject inverted", DNS_REJECTS, |c| {
            let i = dot_index(c);
            rules(c)[i]["invert"] = json!(true);
        }),
        case("853 rule no longer rejects", DNS_REJECTS, |c| {
            let i = dot_index(c);
            rules(c)[i]["action"] = json!("sniff");
        }),
        case(
            "another rule between the programs and the DoH reject",
            PROGRAMS_SLOT,
            |c| {
                let i = doh_index(c);
                rules(c).insert(i, reject9());
            },
        ),
        case("another rule between 853 and force-exit", EMPTY_SLOT, |c| {
            let i = dot_index(c) + 1;
            rules(c).insert(i, reject9());
        }),
        case("programs after force-exit", PROGRAMS_SLOT, |c| {
            let (a, b) = (programs_index(c), set_index(c, "force-exit"));
            move_rule(c, a, b);
        }),
        case("programs after the 853 reject", PROGRAMS_SLOT, |c| {
            let (a, b) = (programs_index(c), dot_index(c));
            move_rule(c, a, b);
        }),
        case("cn-extra set with a format", CN_EXTRA_CONTENT, |c| {
            rule_set(c, "cn-extra")["format"] = json!("binary")
        }),
    ];
    assert_rejected(&cases, &[(WG, Hot)], build3, validate3);
}

/// C#: ConfigTests.Exit_servers_must_be_IPv4. A line dials the IPv4 address the caller resolved and checked. The builder
/// refuses it ("暂不支持"); this is the validator's own check on a configuration edited by hand.
#[test]
fn line_servers_must_be_ipv4() {
    for (tag, ipv4, expected) in [
        (
            WG,
            WG_IP,
            format!("WireGuard 出口 {WG} 的对端地址必须是 IPv4 地址"),
        ),
        (
            HY2,
            RELAY_IP,
            format!("出站 {HY2} 的服务器必须是 IPv4 地址"),
        ),
        (
            STLS,
            RELAY_IP,
            format!("出站 {STLS}-tls 的服务器必须是 IPv4 地址"),
        ),
    ] {
        let replace = |v: &Value| -> Value {
            serde_json::from_str(&compact(v).replace(&format!("\"{ipv4}"), "\"2a03:2880::"))
                .unwrap()
        };
        let c = replace(&build3(tag, Single));
        // Nothing is excluded from the tunnel, so the address appears only where it is dialed.
        assert_eq!(c["inbounds"][0]["route_exclude_address"], json!([]));
        let mut e = expect_all(tag, Single, direct_programs());
        for line in &mut e.loaded {
            line.node = replace(&line.node);
            line.tls_layer = line.tls_layer.as_ref().map(replace);
            line.server_ips = vec!["2a03:2880::".into()];
        }
        let problems = validate(&c, &e);
        assert!(problems.contains(&expected), "{tag}: {problems:?}");
        let mut o = options(tag, Single, Set::All);
        let at = ALL.iter().position(|t| *t == tag).unwrap();
        o.lines[at].server_ips = vec!["2a03:2880::".into()];
        assert!(build(&o).unwrap_err().message.contains("是 IPv6，暂不支持"));
    }
}

/// C#: ConfigTests.Excluded_addresses_must_be_IPv4_hosts. Nothing may be excluded from the tunnel any more, whatever its
/// form, the line's own server included.
#[test]
fn no_address_may_be_excluded() {
    for excluded in [
        "2a03:2880::/32",
        "1.2.3/32",
        "203.0.113.10/24",
        "198.51.100.20/32",
    ] {
        let mut c = build3(STLS, Single);
        tun(&mut c)["route_exclude_address"] = json!([excluded]);
        assert!(
            validate3(&c, STLS, Single).contains(&EXCLUDED_ONLY_SERVERS.to_string()),
            "{excluded}"
        );
    }
}

// ---------------------------------------------------------------- programs through a chosen line

fn route_sample() -> Vec<ProgramRoute> {
    vec![
        ProgramRoute::line("example.exe", HY2),
        ProgramRoute::line("tool.exe", STLS),
    ]
}

const ROUTE_LIST: &str =
    "指定线路的程序必须是能直连的程序名，不重复、最多 256 个、不在直连程序里，线路是已加载的线路";
const ROUTE_RULES: &str =
    "指定线路的程序规则必须紧接在 853 拦截之后，每条线路一条，程序名与设置里的完全一致";

fn routed_options(
    selected: &str,
    mode: SwitchMode,
    routes: Vec<ProgramRoute>,
    programs: Vec<String>,
) -> BuildOptions {
    let mut o = options_with(selected, mode, Set::All, programs);
    o.program_routes = routes;
    o
}

fn build_routed(
    selected: &str,
    mode: SwitchMode,
    routes: Vec<ProgramRoute>,
    programs: Vec<String>,
) -> Value {
    build_ok(&routed_options(selected, mode, routes, programs))
}

fn validate_routed(
    c: &Value,
    selected: &str,
    mode: SwitchMode,
    routes: Vec<ProgramRoute>,
    programs: Vec<String>,
) -> Vec<String> {
    validate(c, &expectation(selected, mode, Set::All, programs, routes))
}

fn expectation_with_loaded(loaded: Vec<Line>, routes: Vec<ProgramRoute>) -> Expectation {
    let mut e = expectation(WG, Single, Set::All, direct_programs(), routes);
    e.loaded = loaded;
    e
}

/// C#: ConfigTests.Home_programs_leave_through_their_line_whatever_is_selected.
#[test]
fn routed_programs_leave_through_their_line_whatever_is_selected() {
    for (selected, mode) in every_line_and_mode() {
        for programs in [direct_programs(), vec![]] {
            let mut c = build_routed(selected, mode, route_sample(), programs.clone());
            assert!(
                validate_routed(&c, selected, mode, route_sample(), programs.clone()).is_empty(),
                "{selected} {mode:?}"
            );
            let first = dot_index(&c) + 1;
            let direct_process = opt_rule_index(&c, |r| {
                r.contains_key("process_name") && r.get("outbound") == Some(&json!("direct"))
            });
            assert_eq!(
                direct_process,
                (!programs.is_empty()).then(|| lan_index(&c) + 1)
            );
            assert_eq!(
                compact(&rules_ref(&c)[first]),
                format!(
                    r#"{{"process_name":["example.exe"],"action":"route","outbound":"{HY2}"}}"#
                )
            );
            assert_eq!(
                compact(&rules_ref(&c)[first + 1]),
                format!(r#"{{"process_name":["tool.exe"],"action":"route","outbound":"{STLS}"}}"#)
            );
            assert_eq!(first + 2, set_index(&c, "force-exit"));
            let _ = node(&mut c, HY2);
            let _ = node(&mut c, STLS);
            assert_eq!(
                c["route"]["final"],
                json!(if mode == Hot { "exit" } else { selected })
            );
        }
        let none = build_routed(selected, Single, vec![], direct_programs());
        let tags: Vec<&str> = none["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .chain(none["endpoints"].as_array().unwrap())
            .filter_map(|o| o["tag"].as_str())
            .filter(|t| ALL.contains(t))
            .collect();
        assert_eq!(tags, [selected]);
    }
}

/// C#: ConfigTests.HomeProgramMutations / Validator_keeps_the_home_program_rules_as_set.
#[test]
fn validator_keeps_the_routed_program_rules_as_set() {
    let cases = vec![
        case("routed rule to the WireGuard line", ROUTE_RULES, |c| {
            let i = dot_index(c) + 1;
            rules(c)[i]["outbound"] = json!(WG);
        }),
        case("routed rule to direct", ROUTE_RULES, |c| {
            let i = dot_index(c) + 1;
            rules(c)[i]["outbound"] = json!("direct");
        }),
        case("routed rule with another program", ROUTE_RULES, |c| {
            let i = dot_index(c) + 1;
            rules(c)[i]["process_name"]
                .as_array_mut()
                .unwrap()
                .push(json!("other.exe"));
        }),
        case("routed rule only for TCP", ROUTE_RULES, |c| {
            let i = dot_index(c) + 1;
            rules(c)[i]["network"] = json!("tcp");
        }),
        case("routed rule removed", ROUTE_RULES, |c| {
            let i = dot_index(c) + 1;
            rules(c).remove(i);
        }),
        case("routed rule after force-exit", ROUTE_RULES, |c| {
            let (a, b) = (dot_index(c) + 1, set_index(c, "force-exit"));
            move_rule(c, a, b);
        }),
        case("extra process rule to a line", ROUTE_RULES, |c| {
            let i = dot_index(c) + 1;
            rules(c).insert(
                i,
                json!({ "process_name": ["other.exe"], "action": "route", "outbound": HY2 }),
            );
        }),
    ];
    assert_rejected(
        &cases,
        &[(WG, Hot), (WG, Single)],
        |s, m| build_routed(s, m, route_sample(), direct_programs()),
        |c, s, m| validate_routed(c, s, m, route_sample(), direct_programs()),
    );
}

/// C#: ConfigTests.Validator_checks_the_home_list_the_caller_gives. In the general version a program may use any loaded
/// line, so the C# case of a line outside its fixed pair becomes "a line that is not loaded".
#[test]
fn validator_checks_the_route_list_the_caller_gives() {
    let c = build_routed(WG, Single, route_sample(), direct_programs());
    let sample = route_sample();
    assert!(
        validate_routed(&c, WG, Single, vec![sample[0].clone()], direct_programs())
            .contains(&ROUTE_RULES.to_string())
    );
    let mut both = direct_programs();
    both.push("example.exe".into());
    assert!(
        validate_routed(&c, WG, Single, route_sample(), both).contains(&ROUTE_LIST.to_string())
    );
    let unknown = vec![
        sample[0].clone(),
        ProgramRoute::line("tool.exe", "exit-none"),
    ];
    assert!(
        validate_routed(&c, WG, Single, unknown, direct_programs())
            .contains(&ROUTE_LIST.to_string())
    );
    let without_stls: Vec<Line> = lines(Set::All)
        .into_iter()
        .filter(|l| l.tag != STLS)
        .collect();
    assert!(
        validate(&c, &expectation_with_loaded(without_stls, route_sample()))
            .contains(&ROUTE_LIST.to_string())
    );
    let only_first = build_routed(WG, Single, vec![sample[0].clone()], direct_programs());
    assert!(
        validate(
            &only_first,
            &expectation_with_loaded(lines(Set::All), vec![sample[0].clone()])
        )
        .contains(&"单出口模式只能加载所选出口和指定线路的程序用到的线路".to_string())
    );
    let without_hy2: Vec<Line> = lines(Set::All)
        .into_iter()
        .filter(|l| l.tag != HY2)
        .collect();
    assert!(
        validate(&c, &expectation_with_loaded(without_hy2, vec![]))
            .contains(&ROUTE_RULES.to_string())
    );
}

/// C#: ConfigTests.Builder_refuses_home_programs_it_cannot_route.
#[test]
fn builder_refuses_routed_programs_it_cannot_route() {
    let route = |program: &str, line: &str| ProgramRoute::line(program, line);
    for routes in [
        vec![route("cmd.exe", HY2)],
        vec![route("AweSun.exe", HY2)],
        vec![route("tool.exe", "exit-none")],
        vec![route("example.exe", HY2), route("example.exe", HY2)],
    ] {
        assert!(
            build(&routed_options(WG, Hot, routes.clone(), direct_programs())).is_err(),
            "{routes:?}"
        );
    }
    let mut o = options(WG, Hot, Set::WgHy2);
    o.program_routes = vec![route("tool.exe", STLS)];
    assert!(
        build(&o)
            .unwrap_err()
            .message
            .contains("不在已导入的线路里")
    );
}
