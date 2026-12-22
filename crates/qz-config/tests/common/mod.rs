//! Sample lines and helpers shared by the tests. Documentation addresses and obviously fake keys only.
#![allow(
    clippy::type_complexity,
    clippy::string_slice,
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use qz_config::{
    BuildOptions, ControllerEndpoint, Expectation, Line, LineKind, ProgramRoute, SwitchMode, build,
    validate,
};
use serde_json::{Value, json};

pub const WG_IP: &str = "203.0.113.10";
pub const RELAY_IP: &str = "198.51.100.20";
pub const FAKE_WG_KEY: &str = "aGVsbG8gd29ybGQgdGhpcyBpcyBhIGZha2Uga2V5ISE=";
pub const FAKE_PEER_KEY: &str = "ZmFrZSB3aXJlZ3VhcmQgcGVlciBwdWJsaWMga2V5ISE=";
pub const FAKE_PASSWORD: &str = "fake-hy2-password-0123456789abcdef";
pub const FAKE_PIN: &str = "ZmFrZS1zcGtpLXNoYTI1Ni1waW4tZm9yLXRlc3RzISE=";
pub const FAKE_STLS_PASSWORD: &str = "fake-shadowtls-password-0123456789";
pub const FAKE_SS_KEY: &str = "ZmFrZS1zcy0yMDIyLWtleQ==";
pub const RULES: &str = "rules";

/// The WireGuard line, the Hysteria2 line and the ShadowTLS line of the C# tests, under general tags.
pub const WG: &str = "exit-wg";
pub const HY2: &str = "exit-hy2";
pub const STLS: &str = "exit-stls";
pub const ALL: [&str; 3] = [WG, HY2, STLS];

pub fn direct_programs() -> Vec<String> {
    vec!["AweSun.exe".into(), "awesun_guard.exe".into()]
}

pub fn wg_line() -> Line {
    Line {
        tag: WG.into(),
        kind: LineKind::Endpoint,
        protocol: "wireguard".into(),
        node: json!({
            "type": "wireguard", "tag": WG, "system": false, "mtu": 1280, "address": ["10.0.0.2/32"], "private_key": FAKE_WG_KEY,
            "peers": [{ "address": WG_IP, "port": 51820, "public_key": FAKE_PEER_KEY, "allowed_ips": ["0.0.0.0/0"], "persistent_keepalive_interval": 25 }],
        }),
        tls_layer: None,
        server_ips: vec![WG_IP.into()],
        allow_insecure: false,
    }
}

pub fn hy2_tls(pins: Option<Vec<&str>>, pem: Option<&str>) -> Value {
    let mut tls = json!({ "enabled": true, "server_name": "relay.example", "alpn": ["h3"] });
    if let Some(pins) = pins {
        tls["certificate_public_key_sha256"] = json!(pins);
    } else if let Some(pem) = pem {
        tls["certificate"] = json!([pem]);
    }
    tls
}

pub fn hy2_line_with(tls: Value) -> Line {
    Line {
        tag: HY2.into(),
        kind: LineKind::Outbound,
        protocol: "hysteria2".into(),
        node: json!({ "type": "hysteria2", "tag": HY2, "server": RELAY_IP, "server_port": 443, "password": FAKE_PASSWORD, "tls": tls }),
        tls_layer: None,
        server_ips: vec![RELAY_IP.into()],
        allow_insecure: false,
    }
}

pub fn hy2_line() -> Line {
    hy2_line_with(hy2_tls(Some(vec![FAKE_PIN]), None))
}

pub fn stls_line() -> Line {
    Line {
        tag: STLS.into(),
        kind: LineKind::Outbound,
        protocol: "shadowsocks".into(),
        node: json!({
            "type": "shadowsocks", "tag": STLS, "method": "2022-blake3-aes-128-gcm", "password": FAKE_SS_KEY,
            "network": "tcp", "detour": format!("{STLS}-tls"),
        }),
        tls_layer: Some(json!({
            "type": "shadowtls", "tag": format!("{STLS}-tls"), "server": RELAY_IP, "server_port": 443, "version": 3,
            "password": FAKE_STLS_PASSWORD,
            "tls": { "enabled": true, "server_name": "www.example.com", "utls": { "enabled": true, "fingerprint": "chrome" } },
        })),
        server_ips: vec![RELAY_IP.into()],
        allow_insecure: false,
    }
}

/// Which lines are imported, like the switches of the C# test samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Set {
    WgOnly,
    WgHy2,
    All,
}

pub fn lines(set: Set) -> Vec<Line> {
    match set {
        Set::WgOnly => vec![wg_line()],
        Set::WgHy2 => vec![wg_line(), hy2_line()],
        Set::All => vec![wg_line(), hy2_line(), stls_line()],
    }
}

pub fn controller() -> ControllerEndpoint {
    ControllerEndpoint {
        port: 39123,
        secret: "s".repeat(48),
    }
}

pub fn options_with(
    selected: &str,
    mode: SwitchMode,
    set: Set,
    programs: Vec<String>,
) -> BuildOptions {
    let mut o = BuildOptions::new(lines(set), selected, RULES);
    o.mode = mode;
    o.controller = Some(controller());
    o.direct_programs = programs;
    o
}

pub fn options(selected: &str, mode: SwitchMode, set: Set) -> BuildOptions {
    options_with(selected, mode, set, direct_programs())
}

pub fn build_ok(o: &BuildOptions) -> Value {
    build(o).unwrap_or_else(|e| panic!("build failed: {e}"))
}

/// C# `ConfigTests.Build` (two lines) and `TcpExitTests.Build` (three lines).
pub fn build2(selected: &str, mode: SwitchMode) -> Value {
    build_ok(&options(selected, mode, Set::WgHy2))
}

pub fn build3(selected: &str, mode: SwitchMode) -> Value {
    build_ok(&options(selected, mode, Set::All))
}

/// C# `Validate` helpers: the loaded lines are all of them in hot mode, only the selected one in single mode.
pub fn expectation(
    selected: &str,
    mode: SwitchMode,
    set: Set,
    programs: Vec<String>,
    routes: Vec<ProgramRoute>,
) -> Expectation {
    let mut o = options_with(selected, mode, set, programs);
    o.program_routes = routes;
    Expectation::for_options(&o)
}

pub fn validate2(c: &Value, selected: &str, mode: SwitchMode) -> Vec<String> {
    validate(
        c,
        &expectation(selected, mode, Set::WgHy2, direct_programs(), vec![]),
    )
}

pub fn validate3(c: &Value, selected: &str, mode: SwitchMode) -> Vec<String> {
    validate(
        c,
        &expectation(selected, mode, Set::All, direct_programs(), vec![]),
    )
}

pub fn every_line_and_mode() -> Vec<(&'static str, SwitchMode)> {
    ALL.iter()
        .flat_map(|l| [(*l, SwitchMode::Hot), (*l, SwitchMode::Single)])
        .collect()
}

// ---------------------------------------------------------------- navigation

pub fn rules(c: &mut Value) -> &mut Vec<Value> {
    c["route"]["rules"].as_array_mut().unwrap()
}

pub fn rules_ref(c: &Value) -> &Vec<Value> {
    c["route"]["rules"].as_array().unwrap()
}

pub fn rule_index(c: &Value, f: impl Fn(&serde_json::Map<String, Value>) -> bool) -> usize {
    rules_ref(c)
        .iter()
        .position(|r| r.as_object().is_some_and(&f))
        .unwrap_or(usize::MAX)
}

pub fn opt_rule_index(
    c: &Value,
    f: impl Fn(&serde_json::Map<String, Value>) -> bool,
) -> Option<usize> {
    rules_ref(c)
        .iter()
        .position(|r| r.as_object().is_some_and(&f))
}

pub fn set_index(c: &Value, tag: &str) -> usize {
    let want = json!([tag]);
    rule_index(c, |r| r.get("rule_set") == Some(&want))
}

pub fn doh_index(c: &Value) -> usize {
    rule_index(c, |r| {
        r.get("action") == Some(&json!("reject")) && r.contains_key("ip_cidr")
    })
}

pub fn dot_index(c: &Value) -> usize {
    rule_index(c, |r| {
        Value::Object(r.clone()) == json!({ "port": 853, "action": "reject" })
    })
}

pub fn lan_index(c: &Value) -> usize {
    rule_index(c, |r| r.contains_key("ip_is_private"))
}

pub fn v6_index(c: &Value) -> usize {
    rule_index(c, |r| r.contains_key("ip_version"))
}

pub fn programs_index(c: &Value) -> usize {
    rule_index(c, |r| r.contains_key("process_name"))
}

pub fn hijack_index(c: &Value) -> usize {
    rule_index(c, |r| r.get("action") == Some(&json!("hijack-dns")))
}

pub fn sniff_index(c: &Value) -> usize {
    rule_index(c, |r| r.get("action") == Some(&json!("sniff")))
}

pub fn programs_rule(c: &mut Value) -> &mut Value {
    let i = programs_index(c);
    &mut rules(c)[i]
}

pub fn cn_extra_rule(c: &mut Value) -> &mut Value {
    let i = set_index(c, "cn-extra");
    &mut rules(c)[i]
}

pub fn force_route(c: &mut Value) -> &mut Value {
    let i = set_index(c, "force-exit");
    &mut rules(c)[i]
}

pub fn doh_rule(c: &mut Value) -> &mut Value {
    let i = doh_index(c);
    &mut rules(c)[i]
}

pub fn rule_sets(c: &mut Value) -> &mut Vec<Value> {
    c["route"]["rule_set"].as_array_mut().unwrap()
}

pub fn rule_set<'a>(c: &'a mut Value, tag: &str) -> &'a mut Value {
    rule_sets(c)
        .iter_mut()
        .find(|s| s["tag"] == json!(tag))
        .unwrap()
}

pub fn rule_set_position(c: &Value, tag: &str) -> usize {
    c["route"]["rule_set"]
        .as_array()
        .unwrap()
        .iter()
        .position(|s| s["tag"] == json!(tag))
        .unwrap()
}

pub fn cn_extra_cidrs(c: &mut Value) -> &mut Vec<Value> {
    rule_set(c, "cn-extra")["rules"][0]["ip_cidr"]
        .as_array_mut()
        .unwrap()
}

pub fn force_headless(c: &mut Value) -> &mut Value {
    &mut rule_set(c, "force-exit")["rules"][0]
}

pub fn replace_set(c: &mut Value, tag: &str, replacement: Value) {
    let i = rule_set_position(c, tag);
    rule_sets(c)[i] = replacement;
}

pub fn inline(headless: Value, tag: &str) -> Value {
    json!({ "type": "inline", "tag": tag, "rules": [headless] })
}

pub fn direct_rule(key: &str, values: &[&str]) -> Value {
    json!({ key: values, "action": "route", "outbound": "direct" })
}

pub fn move_rule(c: &mut Value, from: usize, to: usize) {
    let rule = rules(c).remove(from);
    let to = to.min(rules(c).len());
    rules(c).insert(to, rule);
}

pub fn tun(c: &mut Value) -> &mut Value {
    &mut c["inbounds"][0]
}

pub fn dns_rules(c: &mut Value) -> &mut Vec<Value> {
    c["dns"]["rules"].as_array_mut().unwrap()
}

pub fn dns_servers(c: &mut Value) -> &mut Vec<Value> {
    c["dns"]["servers"].as_array_mut().unwrap()
}

pub fn outbounds(c: &mut Value) -> &mut Vec<Value> {
    c["outbounds"].as_array_mut().unwrap()
}

pub fn endpoints(c: &mut Value) -> &mut Vec<Value> {
    c["endpoints"].as_array_mut().unwrap()
}

pub fn node<'a>(c: &'a mut Value, tag: &str) -> &'a mut Value {
    let in_endpoints = c["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o["tag"] == json!(tag));
    let list = if in_endpoints {
        endpoints(c)
    } else {
        outbounds(c)
    };
    list.iter_mut().find(|o| o["tag"] == json!(tag)).unwrap()
}

pub fn remove_node(c: &mut Value, tag: &str) -> Value {
    for list in ["endpoints", "outbounds"] {
        let items = c[list].as_array_mut().unwrap();
        if let Some(i) = items.iter().position(|o| o["tag"] == json!(tag)) {
            return items.remove(i);
        }
    }
    panic!("no node {tag}")
}

pub fn replace_node(c: &mut Value, tag: &str, replacement: Value) {
    *node(c, tag) = replacement;
}

pub fn compact(v: &Value) -> String {
    serde_json::to_string(v).unwrap()
}

pub fn remove_key(v: &mut Value, key: &str) {
    v.as_object_mut().unwrap().shift_remove(key);
}

/// A mutation case: name, the problem it must raise, and the change.
pub type Mutation = (&'static str, String, Box<dyn Fn(&mut Value)>);

pub fn case(name: &'static str, expected: &str, f: impl Fn(&mut Value) + 'static) -> Mutation {
    (name, expected.to_string(), Box::new(f))
}

/// Applies each mutation to a fresh configuration and requires the expected problem.
pub fn assert_rejected(
    cases: &[Mutation],
    combos: &[(&str, SwitchMode)],
    make: impl Fn(&str, SwitchMode) -> Value,
    check: impl Fn(&Value, &str, SwitchMode) -> Vec<String>,
) {
    let mut failures = Vec::new();
    for (name, expected, mutate) in cases {
        for (selected, mode) in combos {
            let mut c = make(selected, *mode);
            mutate(&mut c);
            let problems = check(&c, selected, *mode);
            if !problems.contains(expected) {
                failures.push(format!(
                    "{name} ({selected} · {mode:?}) should be rejected with “{expected}”, got: {}",
                    problems.join("；")
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// ---------------------------------------------------------------- more protocols

pub fn outbound_line(tag: &str, protocol: &str, ip: &str, node: Value) -> Line {
    Line {
        tag: tag.into(),
        kind: LineKind::Outbound,
        protocol: protocol.into(),
        node,
        tls_layer: None,
        server_ips: vec![ip.into()],
        allow_insecure: false,
    }
}

// ---------------------------------------------------------------- lines made by the node module (qz-node)

/// 32 bytes of 0x11 (WireGuard private key, fake).
pub const N_WG_PRIVATE: &str = "ERERERERERERERERERERERERERERERERERERERERERE=";
/// 32 bytes of 0x12 (WireGuard peer public key, fake).
pub const N_WG_PUBLIC: &str = "EhISEhISEhISEhISEhISEhISEhISEhISEhISEhISEhI=";
/// 32 bytes of 0x13 (WireGuard pre-shared key, fake).
pub const N_WG_PSK: &str = "ExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExM=";
/// 16 and 32 bytes of 0x14 / 0x15 (Shadowsocks 2022 keys, fake).
pub const N_SS_128: &str = "FBQUFBQUFBQUFBQUFBQUFA==";
pub const N_SS_256: &str = "FRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRU=";
/// 32 bytes of 0x16, URL-safe without padding (REALITY public key, fake).
pub const N_REALITY: &str = "FhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhY";
/// 32 bytes of 0x17 (SPKI pin, fake).
pub const N_PIN: &str = "FxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxc=";
pub const N_UUID: &str = "11111111-2222-4333-8444-555555555555";
pub const N_PASSWORD: &str = "fake-password-0123456789";

pub fn pct(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

pub fn b64(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(s)
}

pub fn b64url(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
}

/// One sample: a share link, the tag it gets, the IPv4 its domain resolves to (for domain servers), and whether the user
/// confirmed skipping the certificate check.
#[derive(Debug, Clone)]
pub struct Sample {
    pub name: &'static str,
    pub tag: &'static str,
    pub link: String,
    pub resolved: Option<&'static str>,
    pub insecure: bool,
}

fn sample(
    name: &'static str,
    tag: &'static str,
    link: String,
    resolved: Option<&'static str>,
) -> Sample {
    Sample {
        name,
        tag,
        link,
        resolved,
        insecure: false,
    }
}

/// Share links covering every protocol and variant the node module generates.
pub fn samples() -> Vec<Sample> {
    vec![
        sample(
            "ss-aead",
            "exit-ss",
            format!(
                "ss://{}@203.0.113.21:8388#ss",
                b64url(&format!("aes-256-gcm:{N_PASSWORD}"))
            ),
            None,
        ),
        sample(
            "ss-2022",
            "exit-ss22",
            format!(
                "ss://{}@203.0.113.22:8443#ss22",
                pct(&format!("2022-blake3-aes-128-gcm:{N_SS_128}"))
            ),
            None,
        ),
        sample(
            "ss-2022-in-shadowtls",
            "exit-stls22",
            format!(
                "ss://{}@198.51.100.23:443?plugin={}#stls",
                pct(&format!("2022-blake3-aes-256-gcm:{N_SS_256}")),
                pct("shadow-tls;host=www.example.com;password=fake-shadowtls-0123;version=3")
            ),
            None,
        ),
        sample(
            "ss-aead-in-shadowtls",
            "exit-stlsaead",
            format!(
                "ss://{}@198.51.100.24:443?plugin={}#stls2",
                b64url(&format!("chacha20-ietf-poly1305:{N_PASSWORD}")),
                pct("shadow-tls;host=www.example.org;password=fake-shadowtls-4567;version=3")
            ),
            None,
        ),
        sample(
            "vmess-ws-tls-domain",
            "exit-vmess",
            format!(
                "vmess://{}",
                b64(&format!(
                    r#"{{"v":"2","ps":"vm","add":"vm.example.com","port":"443","id":"{N_UUID}","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.com","path":"/ray?ed=2048","tls":"tls","sni":"vm.example.com","alpn":"h2,http/1.1","fp":"chrome"}}"#
                ))
            ),
            Some("203.0.113.25"),
        ),
        sample(
            "vmess-none-in-tls-grpc",
            "exit-vmess-grpc",
            format!(
                "vmess://{}",
                b64(&format!(
                    r#"{{"v":"2","ps":"vm2","add":"203.0.113.26","port":"443","id":"{N_UUID}","aid":"0","scy":"none","net":"grpc","path":"svc","tls":"tls","sni":"vm2.example.com"}}"#
                ))
            ),
            None,
        ),
        sample(
            "vless-reality-vision",
            "exit-vless",
            format!(
                "vless://{N_UUID}@203.0.113.27:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk={N_REALITY}&sid=0123abcd&type=tcp#vr"
            ),
            None,
        ),
        sample(
            "vless-tls-grpc-domain",
            "exit-vless-grpc",
            format!(
                "vless://{N_UUID}@vl.example.net:443?security=tls&type=grpc&serviceName=grpcsvc&sni=vl.example.net#vg"
            ),
            Some("203.0.113.28"),
        ),
        sample(
            "vless-tls-http",
            "exit-vless-http",
            format!(
                "vless://{N_UUID}@203.0.113.29:443?security=tls&type=http&path=%2Fh2&host=h2.example.net&sni=h2.example.net#vh"
            ),
            None,
        ),
        sample(
            "trojan-httpupgrade-domain",
            "exit-trojan",
            format!(
                "trojan://{N_PASSWORD}@tj.example.org:443?sni=tj.example.org&type=httpupgrade&path=%2Fup&host=tj.example.org#tj"
            ),
            Some("203.0.113.30"),
        ),
        Sample {
            name: "trojan-insecure",
            tag: "exit-trojan-insecure",
            link: format!(
                "trojan://{N_PASSWORD}@203.0.113.31:443?allowInsecure=1&sni=ti.example.org#ti"
            ),
            resolved: None,
            insecure: true,
        },
        sample(
            "hysteria2-obfs-pin",
            "exit-hy2-obfs",
            format!(
                "hysteria2://{N_PASSWORD}@203.0.113.32:443/?sni=hy.example.com&obfs=salamander&obfs-password=fake-obfs-pass&pinSHA256={}#hy",
                pct(N_PIN)
            ),
            None,
        ),
        sample(
            "hysteria2-obfs-gecko",
            "exit-hy2-gecko",
            format!(
                "hysteria2://{N_PASSWORD}@203.0.113.36:443/?sni=hg.example.com&obfs=gecko&obfs-password=fake-gecko-pass#hg"
            ),
            None,
        ),
        sample(
            "hysteria2-hopping-domain",
            "exit-hy2-hop",
            format!(
                "hy2://{N_PASSWORD}@hop.example.com:443,20000-30000/?alpn=h3&sni=hop.example.com#hop"
            ),
            Some("203.0.113.33"),
        ),
        sample(
            "tuic",
            "exit-tuic",
            format!(
                "tuic://{N_UUID}:{N_PASSWORD}@203.0.113.34:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tuic.example.com#tu"
            ),
            None,
        ),
        sample(
            "wireguard-reserved-psk-dual",
            "exit-wg2",
            format!(
                "wireguard://{}@203.0.113.35:51820?publickey={}&presharedkey={}&address=10.7.0.2%2F32,fd00:7::2%2F128&mtu=1420&reserved=1,2,3&keepalive=25#wg",
                pct(N_WG_PRIVATE),
                pct(N_WG_PUBLIC),
                pct(N_WG_PSK)
            ),
            None,
        ),
        sample(
            "anytls",
            "exit-anytls",
            "anytls://fake-password-0123456789@203.0.113.35:8443/?sni=any.example.com&fp=chrome#any".to_owned(),
            Some("203.0.113.35"),
        ),
        sample(
            "openvpn-certificate-login-tls-crypt",
            "exit-ovpn",
            qz_node::samples::openvpn_profile(&[], OVPN_LOGIN),
            Some("203.0.113.36"),
        ),
        sample(
            "openvpn-login-only-tcp",
            "exit-ovpn-tcp",
            qz_node::samples::openvpn_profile(
                &["cert", "key"],
                &format!(
                    "proto tcp\ncipher AES-128-CBC\ncomp-lzo no\nverify-x509-name vpn name\n{OVPN_LOGIN}"
                ),
            ),
            Some("203.0.113.37"),
        ),
        sample(
            "openvpn-certificate-tls-crypt-v2",
            "exit-ovpn-v2",
            qz_node::samples::openvpn_profile(
                &["tls-crypt"],
                &format!(
                    "<tls-crypt-v2>\n{}</tls-crypt-v2>\n",
                    qz_node::samples::OPENVPN_CRYPT_V2_KEY
                ),
            ),
            Some("203.0.113.38"),
        ),
    ]
}

const OVPN_LOGIN: &str = "<auth-user-pass>\nfake-user\nfake-password\n</auth-user-pass>\n";

/// The node module's node for a sample.
pub fn sample_node(s: &Sample) -> qz_node::Node {
    let options = qz_node::ImportOptions {
        insecure: if s.insecure {
            qz_node::InsecurePolicy::Allow
        } else {
            qz_node::InsecurePolicy::Reject
        },
        ..qz_node::ImportOptions::manual()
    };
    let report = qz_node::import_text(&s.link, &options);
    match report.entries.as_slice() {
        [qz_node::ImportEntry::Node(n)] => n
            .draft
            .clone()
            .into_node(qz_node::NodeId::parse("n1").unwrap()),
        other => panic!("{}: expected one node, got {other:#?}", s.name),
    }
}

/// The line for a sample, through `line_from_node`.
pub fn sample_line(s: &Sample) -> Line {
    let resolved = s.resolved.map(|ip| ip.parse().unwrap());
    qz_config::line_from_node(
        &sample_node(s),
        s.tag,
        resolved,
        &qz_node::AddressPolicy::default(),
        s.insecure,
    )
    .unwrap_or_else(|e| panic!("{}: {e}", s.name))
}

pub fn sample_by_name(name: &str) -> Line {
    sample_line(samples().iter().find(|s| s.name == name).unwrap())
}

pub fn vmess_line() -> Line {
    sample_by_name("vmess-ws-tls-domain")
}

pub fn vless_line() -> Line {
    sample_by_name("vless-reality-vision")
}

pub fn trojan_line() -> Line {
    sample_by_name("trojan-httpupgrade-domain")
}

pub fn tuic_line() -> Line {
    sample_by_name("tuic")
}

pub fn ss_line() -> Line {
    sample_by_name("ss-aead")
}

/// The three C#-shaped lines plus one line per other protocol, all from the node module.
pub fn mixed_lines() -> Vec<Line> {
    let mut all = lines(Set::All);
    all.extend([
        vmess_line(),
        vless_line(),
        trojan_line(),
        tuic_line(),
        ss_line(),
    ]);
    all
}

/// Every sample line.
pub fn all_sample_lines() -> Vec<Line> {
    samples().iter().map(sample_line).collect()
}

/// Throwaway self-signed certificates (CN=relay.example); their keys were discarded.
pub const CERT_A: &str = "-----BEGIN CERTIFICATE-----\nMIIBhzCCAS2gAwIBAgIUX5TcIMdbt7CE0Q3P9or1MLkAng4wCgYIKoZIzj0EAwIw\nGDEWMBQGA1UEAwwNcmVsYXkuZXhhbXBsZTAgFw0yNjEyMTcwNTA0NTFaGA8yMTI2\nMTEyMzA1MDQ1MVowGDEWMBQGA1UEAwwNcmVsYXkuZXhhbXBsZTBZMBMGByqGSM49\nAgEGCCqGSM49AwEHA0IABMfiXnJMQdOBhsOfXvrQDKzeIQc3VjGParkK/zcj1X0w\nLm8DJ5+S7crh6pkDxMl2xk6Hcd4dG7E2TggrvtcHn8qjUzBRMB0GA1UdDgQWBBQD\n5SQBrUZwk1bYszWLhbghG1qU9zAfBgNVHSMEGDAWgBQD5SQBrUZwk1bYszWLhbgh\nG1qU9zAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIHrgytheFqzT\nm0zNiCib3hiSXKe9LrwJlHL+6C2SeSq2AiEAh8heqL8sV3hsuIJeVJv/KyIVqYwU\nOj75M8RrmR3SFAk=\n-----END CERTIFICATE-----";
pub const CERT_B: &str = "-----BEGIN CERTIFICATE-----\nMIIBhjCCAS2gAwIBAgIUK6+aKBme94nV9EdASZyMGAxcX4swCgYIKoZIzj0EAwIw\nGDEWMBQGA1UEAwwNcmVsYXkuZXhhbXBsZTAgFw0yNjEyMTcwNTA0NTFaGA8yMTI2\nMTEyMzA1MDQ1MVowGDEWMBQGA1UEAwwNcmVsYXkuZXhhbXBsZTBZMBMGByqGSM49\nAgEGCCqGSM49AwEHA0IABOmcM3FLMPGIBXg5MW83lw9X5J4Rsv9PhwQM8A4ZxnIW\nKEz3O3ebrhzuhEhL88i/LVlSU0VriaBiD42ScB+O6PujUzBRMB0GA1UdDgQWBBTF\nSIWmkb3VdiDDe6g+qC9tJ4mJnzAfBgNVHSMEGDAWgBTFSIWmkb3VdiDDe6g+qC9t\nJ4mJnzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIA+coG/o6y0y\n/zSp7C2iLW+RcwjP5G9D2AGBaZaK/30iAiAtDWb+gIt25scJ+CPL62RpZWdd8MY1\nUtAHdF0E/GRvyw==\n-----END CERTIFICATE-----";
