//! Independent safety invariants checked on every configuration before the core sees it.
//!
//! `sing-box check` only proves the file parses; these pin the parts that decide what may leave outside the selected
//! line. The validator does not trust the builder: it reads only the final JSON and what the caller expects (the loaded
//! lines, the program lists, the rules directory), never anything inferred from the configuration itself.

use serde_json::{Map, Value};

use crate::address::{
    ExclusionPolicy, Ipv4Net, canonical_ipv4, exclusion_problem, is_base64_of_len,
};
use crate::builder::{BuildOptions, is_network_path, rule_set_path};
use crate::constants::{
    ALIBABA_CLOUD_INTERNATIONAL, AWESUN_PART, CN_EXTRA_CIDRS, CN_EXTRA_SET, DIRECT_TAG, FORCE_EXIT,
    FORCE_EXIT_SET, GEOIP_CN_SET, GEOSITE_CN_SET, MAINLAND_DNS, MAINLAND_DNS_NAME,
    MAINLAND_DNS_SERVER, MAX_LINES, MAX_PROGRAMS, MIN_CONTROLLER_SECRET_LEN, NOT_A_PROGRAM,
    PROBE_ANSWER, PROBE_HOST, REMOTE_DNS, REMOTE_DNS_SERVER, SELECTOR_TAG, SHARED_HOST,
    TOP_LEVEL_KEYS, TUN_ADDRESSES, TUN_INTERFACE_NAME, TUN_KEYS, TUN_STACK, TUN_UDP_NAT_MAX,
    TUN_UDP_TIMEOUT, mainland_encrypted_dns_cidrs,
};
use crate::json::{
    Obj, array_len, bool_true, exact_strings, exactly, int_of, ints, objects, str_of, strings, walk,
};
use crate::line::{
    Line, LineKind, ProgramRoute, SwitchMode, loaded_lines, protocol_kind, tag_problem,
};
use crate::programs::program_problem;
use crate::schema::{Role, check_node};

/// More JSON nodes than this and the configuration is refused outright (a generated one has well under a thousand).
pub const MAX_NODES: usize = 100_000;

/// What the caller expects the configuration to hold, taken from its own settings, not from the configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct Expectation {
    /// The lines this configuration loads, in order.
    pub loaded: Vec<Line>,
    /// Hot or single.
    pub mode: SwitchMode,
    /// Tag of the selected line.
    pub selected: String,
    /// The user's direct programs.
    pub direct_programs: Vec<String>,
    /// Programs sent through a chosen line.
    pub program_routes: Vec<ProgramRoute>,
    /// Where geoip-cn.srs and geosite-cn.srs live.
    pub rules_directory: String,
    /// Which addresses a line server may have besides public unicast ones (nothing is routed around the tunnel any more;
    /// the name is kept for compatibility).
    pub exclusion: ExclusionPolicy,
}

impl Expectation {
    /// What a configuration built from these options must hold. The loaded lines are worked out here from the options,
    /// with the same rule the app uses everywhere ([`loaded_lines`]).
    pub fn for_options(options: &BuildOptions) -> Self {
        Self {
            loaded: loaded_lines(
                &options.lines,
                options.mode,
                &options.selected,
                &options.program_routes,
            )
            .into_iter()
            .cloned()
            .collect(),
            mode: options.mode,
            selected: options.selected.clone(),
            direct_programs: options.direct_programs.clone(),
            program_routes: options.program_routes.clone(),
            rules_directory: options.rules_directory.clone(),
            exclusion: options.exclusion,
        }
    }
}

#[derive(Default)]
struct Problems(Vec<String>);

impl Problems {
    fn require(&mut self, ok: bool, message: impl Into<String>) {
        if !ok {
            self.0.push(message.into());
        }
    }
}

fn idx(position: Option<usize>) -> isize {
    position.and_then(|p| isize::try_from(p).ok()).unwrap_or(-1)
}

fn at<'a>(rules: &[&'a Obj], index: isize) -> Option<&'a Obj> {
    usize::try_from(index)
        .ok()
        .and_then(|i| rules.get(i).copied())
}

fn routes_direct(r: &Obj) -> bool {
    str_of(Some(r), "action") == Some("route") && str_of(Some(r), "outbound") == Some(DIRECT_TAG)
}

// Each allowed direct rule must have exactly this shape: an extra matcher, invert or another action would change what it lets out.
fn is_lan_direct(r: &Obj) -> bool {
    exactly(r, &["ip_is_private", "action", "outbound"])
        && bool_true(Some(r), "ip_is_private")
        && routes_direct(r)
}

fn is_set_direct(r: &Obj, set: &str) -> bool {
    exactly(r, &["rule_set", "action", "outbound"])
        && exact_strings(r.get("rule_set"), &[set])
        && routes_direct(r)
}

fn has_set(r: &Obj, set: &str) -> bool {
    strings(r.get("rule_set")).contains(&set)
}

// The mainland DoH/DoT reject exactly as generated: an extra matcher, invert or other ports would let some through.
fn is_mainland_doh_reject(r: &Obj) -> bool {
    exactly(r, &["ip_cidr", "port", "action"])
        && str_of(Some(r), "action") == Some("reject")
        && exact_strings(r.get("ip_cidr"), &mainland_encrypted_dns_cidrs())
        && matches!(r.get("port"), Some(Value::Array(ports)) if ints(ports) == [443, 853])
}

/// A rule set defined once, as the binary file of the same name in the rules directory (not a share or another copy).
fn is_bundled_set(sets: &[&Obj], tag: &str, rules_directory: &str) -> bool {
    let found: Vec<&&Obj> = sets
        .iter()
        .filter(|s| str_of(Some(s), "tag") == Some(tag))
        .collect();
    match found.as_slice() {
        [set] => {
            exactly(set, &["type", "tag", "format", "path"])
                && str_of(Some(set), "type") == Some("local")
                && str_of(Some(set), "format") == Some("binary")
                && str_of(Some(set), "path") == Some(rule_set_path(rules_directory, tag).as_str())
        }
        _ => false,
    }
}

/// The single headless rule of an inline set defined exactly once, when it has exactly one key `key`.
fn inline_only<'a>(sets: &[&'a Obj], tag: &str, key: &str) -> Option<&'a Value> {
    let found: Vec<&&Obj> = sets
        .iter()
        .filter(|s| str_of(Some(s), "tag") == Some(tag))
        .collect();
    let [set] = found.as_slice() else { return None };
    if !exactly(set, &["type", "tag", "rules"]) || str_of(Some(set), "type") != Some("inline") {
        return None;
    }
    let Some(Value::Array(rules)) = set.get("rules") else {
        return None;
    };
    let [Value::Object(only)] = rules.as_slice() else {
        return None;
    };
    if !exactly(only, &[key]) {
        return None;
    }
    only.get(key)
}

// The probe name answers A with the probe address and every other type with an empty NOERROR.
fn is_probe_rule(r: &Obj) -> bool {
    exactly(r, &["domain", "query_type", "action", "answer"])
        && exact_strings(r.get("domain"), &[PROBE_HOST])
        && exact_strings(r.get("query_type"), &["A"])
        && str_of(Some(r), "action") == Some("predefined")
        && exact_strings(
            r.get("answer"),
            &[format!("{PROBE_HOST}. IN A {PROBE_ANSWER}")],
        )
}

fn is_probe_empty_rule(r: &Obj) -> bool {
    exactly(r, &["domain", "action", "rcode"])
        && exact_strings(r.get("domain"), &[PROBE_HOST])
        && str_of(Some(r), "action") == Some("predefined")
        && str_of(Some(r), "rcode") == Some("NOERROR")
}

fn is_dns_rule(r: &Obj, set: &str, server: &str) -> bool {
    exactly(r, &["rule_set", "action", "server"])
        && exact_strings(r.get("rule_set"), &[set])
        && str_of(Some(r), "action") == Some("route")
        && str_of(Some(r), "server") == Some(server)
}

fn is_mainland_dns_server(s: &Obj) -> bool {
    exactly(s, &["type", "tag", "server", "tls"])
        && str_of(Some(s), "type") == Some("https")
        && str_of(Some(s), "tag") == Some(MAINLAND_DNS)
        && str_of(Some(s), "server") == Some(MAINLAND_DNS_SERVER)
        && matches!(s.get("tls"), Some(Value::Object(tls)) if exactly(tls, &["server_name"])
            && str_of(Some(tls), "server_name") == Some(MAINLAND_DNS_NAME))
}

fn is_remote_dns_server(s: &Obj, detour: &str) -> bool {
    exactly(s, &["type", "tag", "server", "detour"])
        && str_of(Some(s), "type") == Some("https")
        && str_of(Some(s), "tag") == Some(REMOTE_DNS)
        && str_of(Some(s), "server") == Some(REMOTE_DNS_SERVER)
        && str_of(Some(s), "detour") == Some(detour)
}

fn is_plain_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn distinct<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .all(|(i, a)| items.iter().take(i).all(|b| b != a))
}

/// The endpoint each loaded endpoint line must equal: as assembled, keepalive off for every peer when quiet.
fn expected_node(line: &Line, quiet: bool) -> Value {
    let mut node = line.node.clone();
    if quiet
        && line.kind == LineKind::Endpoint
        && let Some(Value::Array(peers)) = node.get_mut("peers")
    {
        for peer in peers.iter_mut().filter_map(Value::as_object_mut) {
            peer.insert("persistent_keepalive_interval".into(), Value::from(0));
        }
    }
    node
}

/// Checks a configuration; an empty list means it may be handed to the core. Never panics, whatever the input.
pub fn validate(config: &Value, expect: &Expectation) -> Vec<String> {
    let (nodes, truncated) = walk(config, MAX_NODES);
    if truncated {
        return vec![format!("配置过大（超过 {MAX_NODES} 个节点）")];
    }
    let mut p = Problems::default();
    let empty = Map::new();
    p.require(config.is_object(), "配置必须是 JSON 对象");
    let root = config.as_object().unwrap_or(&empty);
    let loaded = &expect.loaded;
    let direct_programs = &expect.direct_programs;
    let routes = &expect.program_routes;

    // ------------------------------------------------------------------ what the caller expects, checked on its own
    p.require(
        loaded.len() <= MAX_LINES,
        format!("线路最多 {MAX_LINES} 条"),
    );
    let mut own_tags: Vec<String> = Vec::new();
    for line in loaded {
        p.require(
            tag_problem(&line.tag).is_none(),
            format!("线路标签“{}”不合规", line.tag),
        );
        own_tags.push(line.tag.clone());
        own_tags.extend(line.tls_layer_tag());
        p.require(
            protocol_kind(&line.protocol) == Some(line.kind),
            format!(
                "线路 {} 的协议 {} 不受支持或放错了位置",
                line.tag, line.protocol
            ),
        );
        p.require(
            line.tls_layer.is_none() || line.protocol == "shadowsocks",
            format!("线路 {} 只有 Shadowsocks 能经 ShadowTLS 连接", line.tag),
        );
        p.require(
            !line.server_ips.is_empty(),
            format!("线路 {} 没有服务器地址", line.tag),
        );
        for ip in &line.server_ips {
            match canonical_ipv4(ip) {
                Some(v4) => {
                    if let Some(problem) = exclusion_problem(v4, expect.exclusion) {
                        p.0.push(format!(
                            "线路 {} 的服务器 {ip} {problem}，不能用作线路服务器",
                            line.tag
                        ));
                    }
                }
                None => {
                    p.0.push(format!("线路 {} 的服务器 {ip} 必须是 IPv4 地址", line.tag))
                }
            }
        }
    }
    p.require(distinct(&own_tags), "线路标签不能重复");
    p.require(
        loaded.iter().any(|l| l.tag == expect.selected),
        "所选线路必须已加载",
    );

    // ------------------------------------------------------------------ TUN
    let inbounds = objects(root.get("inbounds"));
    p.require(
        array_len(root.get("inbounds")).unwrap_or(0) == 1,
        "只能有一个入站（TUN），不能有本地代理端口",
    );
    let tun: Option<&Obj> = match root.get("inbounds") {
        Some(Value::Array(items)) => items.first().and_then(Value::as_object),
        _ => None,
    };
    p.require(
        inbounds.len() == array_len(root.get("inbounds")).unwrap_or(0),
        "入站必须是 JSON 对象",
    );
    p.require(str_of(tun, "type") == Some("tun"), "唯一入站必须是 TUN");
    p.require(
        bool_true(tun, "auto_route") && bool_true(tun, "strict_route"),
        "TUN 必须开启 auto_route 与 strict_route",
    );
    // Nothing may be routed around the tunnel, not even the line servers: an excluded address is reached through the real IP
    // by every program (a CDN address would send the CDN's other sites direct; a subscription could name any address).
    // The core's own connections stay off the tunnel through route.auto_detect_interface, pinned below.
    p.require(
        matches!(tun.and_then(|t| t.get("route_exclude_address")), Some(Value::Array(items)) if items.is_empty()),
        "TUN 不能把任何地址排除在隧道之外（route_exclude_address 必须是空列表），线路服务器也不例外",
    );
    p.require(
        exact_strings(tun.and_then(|t| t.get("address")), &TUN_ADDRESSES)
            && str_of(tun, "stack") == Some(TUN_STACK),
        format!(
            "TUN 地址必须是 {}，协议栈必须是 {TUN_STACK}（少了 IPv4 地址，IPv4 流量就不进隧道）",
            TUN_ADDRESSES.join(" 和 ")
        ),
    );
    p.require(
        tun.is_none_or(|t| t.keys().all(|k| TUN_KEYS.contains(&k.as_str()))),
        format!("TUN 入站只能有这些字段：{}", TUN_KEYS.join("、")),
    );
    // The fixed adapter name: the service recognises its own adapter by it (another VPN's adapter is told apart).
    p.require(
        str_of(tun, "interface_name") == Some(TUN_INTERFACE_NAME),
        format!("TUN 网卡名必须是 {TUN_INTERFACE_NAME}"),
    );
    p.require(
        str_of(tun, "dns_mode") == Some("hijack"),
        "TUN 必须劫持 DNS（dns_mode 为 hijack）",
    );
    // UDP NAT limits: longer idle sessions or more of them can use up the system's UDP ports again.
    p.require(
        str_of(tun, "udp_timeout") == Some(TUN_UDP_TIMEOUT) && int_of(tun, "udp_nat_max") == Some(TUN_UDP_NAT_MAX),
        format!("TUN 的 UDP 会话必须是空闲 {TUN_UDP_TIMEOUT} 回收、最多 {TUN_UDP_NAT_MAX} 个（udp_timeout、udp_nat_max）"),
    );

    // ------------------------------------------------------------------ log, route and DNS objects
    // Every object below holds exactly the keys the builder writes: anything else (download_detour, default_http_client,
    // log.output to a UNC path, ...) could make sing-box dial out from the real IP.
    p.require(
        matches!(root.get("log"), Some(Value::Object(log)) if exactly(log, &["level", "timestamp"])),
        "log 只能有 level 和 timestamp（output 会让核心写到任意路径，包括网络共享）",
    );
    let route = root.get("route").and_then(Value::as_object);
    p.require(
        route.is_some_and(|r| {
            exactly(r, &["rules", "rule_set", "final", "auto_detect_interface", "default_domain_resolver"])
                && bool_true(Some(r), "auto_detect_interface")
        }),
        "route 只能有 rules、rule_set、final、auto_detect_interface（为 true）、default_domain_resolver",
    );
    // The loop guard now that nothing is routed around the tunnel: the core's own connections are bound to the physical
    // interface. Without it the line servers would be dialed into the tunnel itself.
    p.require(
        bool_true(route, "auto_detect_interface"),
        "route.auto_detect_interface 必须为 true（核心自己的连接靠它绑定物理网卡，不绕回隧道）",
    );
    let expected_final = match expect.mode {
        SwitchMode::Hot => SELECTOR_TAG,
        SwitchMode::Single => expect.selected.as_str(),
    };
    p.require(
        str_of(route, "final") == Some(expected_final),
        "海外流量的默认出口必须是所选出口",
    );
    p.require(
        str_of(route, "final") != Some(DIRECT_TAG),
        "默认出口不能是直连",
    );
    p.require(
        str_of(route, "default_domain_resolver") == Some(REMOTE_DNS),
        "默认域名解析必须走海外 DNS",
    );

    let dns = root.get("dns").and_then(Value::as_object);
    p.require(
        dns.is_some_and(|d| exactly(d, &["servers", "rules", "final", "strategy"]))
            && str_of(dns, "strategy") == Some("ipv4_only"),
        "dns 只能有 servers、rules、final、strategy（为 ipv4_only）",
    );
    p.require(
        str_of(dns, "final") == Some(REMOTE_DNS),
        "DNS 默认服务器必须是 dns-remote",
    );
    let dns_servers_value = dns.and_then(|d| d.get("servers"));
    for server in objects(dns_servers_value) {
        let tag = str_of(Some(server), "tag").unwrap_or_default();
        if tag == MAINLAND_DNS {
            continue;
        }
        p.require(
            str_of(Some(server), "detour") == Some(expected_final),
            format!("DNS 服务器 {tag} 必须经所选出口"),
        );
    }
    let dns_rules_value = dns.and_then(|d| d.get("rules"));
    let dns_rules = objects(dns_rules_value);
    let force_dns = idx(dns_rules.iter().position(|r| has_set(r, FORCE_EXIT_SET)));
    let geosite_dns = idx(dns_rules.iter().position(|r| has_set(r, GEOSITE_CN_SET)));
    p.require(
        force_dns >= 0 && (geosite_dns < 0 || force_dns < geosite_dns),
        "强制出口域名的 DNS 规则必须排在 geosite-cn 之前",
    );
    if let Some(rule) = at(&dns_rules, force_dns) {
        p.require(
            str_of(Some(rule), "server") == Some(REMOTE_DNS),
            "强制出口域名必须用海外 DNS 解析",
        );
    }
    // DNS exactly as generated: any other rule or server could send queries for overseas names to the mainland resolver.
    p.require(
        array_len(dns_rules_value) == Some(4)
            && matches!(dns_rules.as_slice(), [a, b, c, d] if is_probe_rule(a) && is_probe_empty_rule(b)
                && is_dns_rule(c, FORCE_EXIT_SET, REMOTE_DNS) && is_dns_rule(d, GEOSITE_CN_SET, MAINLAND_DNS)),
        "DNS 规则必须恰好是探针 A 记录、探针其余类型（空答复）、强制出口域名（dns-remote）、geosite-cn（dns-cn）四条，按这个顺序",
    );
    p.require(
        matches!(dns_servers_value, Some(Value::Array(items)) if matches!(items.as_slice(),
            [Value::Object(cn), Value::Object(remote)] if is_mainland_dns_server(cn) && is_remote_dns_server(remote, expected_final))),
        format!(
            "DNS 服务器必须恰好是 dns-cn（{MAINLAND_DNS_SERVER} 的 DoH）和 dns-remote（{REMOTE_DNS_SERVER} 的 DoH，经所选出口）"
        ),
    );

    // ------------------------------------------------------------------ route rules
    let rules_value = route.and_then(|r| r.get("rules"));
    let rules = objects(rules_value);
    let count = |f: &dyn Fn(&Obj) -> bool| rules.iter().filter(|r| f(r)).count();
    let force = idx(rules.iter().position(|r| has_set(r, FORCE_EXIT_SET)));
    let geoip = idx(rules.iter().position(|r| has_set(r, GEOIP_CN_SET)));
    p.require(
        force >= 0 && force < geoip,
        "强制出口域名的路由规则必须排在 geoip-cn 之前",
    );
    if let Some(rule) = at(&rules, force) {
        p.require(
            str_of(Some(rule), "outbound") == Some(expected_final),
            "强制出口域名必须走所选出口",
        );
    }
    p.require(
        at(&rules, force).is_some_and(|r| {
            exactly(r, &["rule_set", "action", "outbound"])
                && exact_strings(r.get("rule_set"), &[FORCE_EXIT_SET])
                && str_of(Some(r), "action") == Some("route")
        }) && count(&|r| has_set(r, FORCE_EXIT_SET)) == 1,
        "强制出口域名的路由规则必须恰好一条、原样：只按 force-exit 规则集走所选出口",
    );
    // An endpoint is also an inbound: its peer can open connections that the rules below would send to the LAN or out of
    // the real IP. They are refused before anything else.
    let endpoint_tags: Vec<&str> = loaded
        .iter()
        .filter(|l| l.kind == LineKind::Endpoint)
        .map(|l| l.tag.as_str())
        .collect();
    let head: isize = if endpoint_tags.is_empty() { 0 } else { 1 };
    if head == 1 {
        p.require(
            rules.first().is_some_and(|r| {
                exactly(r, &["inbound", "action"])
                    && exact_strings(r.get("inbound"), &endpoint_tags)
                    && str_of(Some(r), "action") == Some("reject")
            }),
            "第一条路由规则必须拒绝 WireGuard 对端主动连进来的连接",
        );
    }
    // DNS to any resolver is answered by the split DNS, before the LAN rule; sniffing gives force-exit its domains.
    p.require(
        at(&rules, head).is_some_and(|r| {
            exactly(r, &["port", "action"])
                && int_of(Some(r), "port") == Some(53)
                && str_of(Some(r), "action") == Some("hijack-dns")
        }),
        "劫持 53 端口 DNS 的规则必须排在最前（有 WireGuard 时紧跟在拒绝其对端连接的规则之后）",
    );
    // IPv6 is refused right after the hijack, ahead of the sniff and every rule that could send it direct; no_drop keeps
    // it answering past 50 hits in 30 s.
    let v6 = idx(rules.iter().position(|r| {
        int_of(Some(r), "ip_version") == Some(6) && str_of(Some(r), "action") == Some("reject")
    }));
    p.require(
        v6 == head + 1
            && at(&rules, v6).is_some_and(|r| exactly(r, &["ip_version", "action", "no_drop"]) && bool_true(Some(r), "no_drop"))
            && count(&|r| r.contains_key("ip_version")) == 1,
        "IPv6 拒绝规则必须恰好一条、原样（带 no_drop: true），紧跟在劫持 DNS 之后（排在嗅探和所有直连规则之前）",
    );
    // Blocked programs: one reject rule, exactly the caller's list, right after the IPv6 reject and ahead of the sniff, the
    // LAN rule and everything that could let them out.
    let blocked: Vec<&str> = routes
        .iter()
        .filter(|r| r.is_blocked())
        .map(|r| r.program.as_str())
        .collect();
    let blocked_len: isize = if blocked.is_empty() { 0 } else { 1 };
    let is_blocked_rule = |r: &Obj| {
        !blocked.is_empty()
            && exactly(r, &["process_name", "action", "no_drop"])
            && exact_strings(r.get("process_name"), &blocked)
            && str_of(Some(r), "action") == Some("reject")
            && bool_true(Some(r), "no_drop")
    };
    if !blocked.is_empty() {
        p.require(
            at(&rules, head + 2).is_some_and(&is_blocked_rule)
                && count(&|r| is_blocked_rule(r)) == 1,
            "断网程序的拒绝规则必须恰好一条、原样（带 no_drop: true），紧跟在 IPv6 拒绝之后，程序名与设置里的完全一致",
        );
    }
    let sniff = head + 2 + blocked_len;
    p.require(
        at(&rules, sniff).is_some_and(|r| {
            exactly(r, &["port", "action"])
                && matches!(r.get("port"), Some(Value::Array(ports)) if ints(ports) == [80, 443])
                && str_of(Some(r), "action") == Some("sniff")
        }),
        "嗅探 80/443 端口的规则必须紧跟在 IPv6 拒绝之后（有断网程序时紧跟在它们的拒绝规则之后）",
    );
    // The only direct rules besides LAN and geoip-cn, pinned to fixed slots: the user's programs right after the LAN rule
    // and right before the mainland DoH/DoT rejects, cn-extra right after geoip-cn.
    let lan = idx(rules.iter().position(|r| is_lan_direct(r)));
    let doh = idx(rules.iter().position(|r| is_mainland_doh_reject(r)));
    p.require(doh >= 0, "国内 DoH/DoT 拦截规则必须原样保留：IP 与代码一致，端口恰好 443 和 853，不能加 invert 或别的条件");
    let dot = idx(rules.iter().position(|r| {
        exactly(r, &["port", "action"])
            && int_of(Some(r), "port") == Some(853)
            && str_of(Some(r), "action") == Some("reject")
    }));
    p.require(
        doh >= 0 && doh < dot && dot < force,
        "必须保留国内 DoH/DoT 拦截与 853 拦截规则，并排在强制出口域名之前",
    );
    p.require(
        direct_programs.iter().all(|n| program_problem(n) != Some(NOT_A_PROGRAM))
            && direct_programs.len() <= MAX_PROGRAMS
            && distinct(direct_programs),
        format!("直连程序必须是 .exe 程序名（不带文件夹），不重复、最多 {MAX_PROGRAMS} 个，且不能是轻舟或 sing-box 自己"),
    );
    for problem in [AWESUN_PART, SHARED_HOST] {
        p.require(
            direct_programs
                .iter()
                .all(|n| program_problem(n) != Some(problem)),
            format!("直连程序{problem}"),
        );
    }
    let is_programs_direct = |r: &Obj| {
        !direct_programs.is_empty()
            && exactly(r, &["process_name", "action", "outbound"])
            && exact_strings(r.get("process_name"), direct_programs)
            && routes_direct(r)
    };
    let programs = idx(rules.iter().position(|r| is_programs_direct(r)));
    // Programs sent through a chosen line: one rule per line, exactly the caller's list, right after the 853 reject.
    let groups: Vec<(&str, Vec<&str>)> = loaded
        .iter()
        .filter_map(|line| {
            let names: Vec<&str> = routes
                .iter()
                .filter(|r| r.line_tag() == Some(line.tag.as_str()))
                .map(|r| r.program.as_str())
                .collect();
            (!names.is_empty()).then_some((line.tag.as_str(), names))
        })
        .collect();
    let route_names: Vec<&str> = routes.iter().map(|r| r.program.as_str()).collect();
    p.require(
        routes.iter().all(|r| {
            program_problem(&r.program).is_none()
                && r.line_tag().is_none_or(|tag| loaded.iter().any(|l| l.tag == tag))
        })
            && routes.len() <= MAX_PROGRAMS
            && distinct(&route_names)
            && !routes.iter().any(|r| direct_programs.contains(&r.program)),
        format!("指定线路的程序必须是能直连的程序名，不重复、最多 {MAX_PROGRAMS} 个、不在直连程序里，线路是已加载的线路"),
    );
    let is_group_rule = |r: &Obj, group: &(&str, Vec<&str>)| {
        exactly(r, &["process_name", "action", "outbound"])
            && exact_strings(r.get("process_name"), &group.1)
            && str_of(Some(r), "action") == Some("route")
            && str_of(Some(r), "outbound") == Some(group.0)
    };
    let groups_len = isize::try_from(groups.len()).unwrap_or(isize::MAX);
    let group_at = dot + 1;
    p.require(
        groups.iter().enumerate().all(|(i, group)| {
            let i = isize::try_from(i).unwrap_or(isize::MAX);
            dot >= 0 && at(&rules, group_at + i).is_some_and(|r| is_group_rule(r, group))
        }) && count(&|r| r.contains_key("process_name"))
            == usize::from(!direct_programs.is_empty())
                + usize::from(!blocked.is_empty())
                + groups.len(),
        "指定线路的程序规则必须紧接在 853 拦截之后，每条线路一条，程序名与设置里的完全一致",
    );
    p.require(
        dot + 1 + groups_len == force,
        "853 拦截与强制出口域名之间只能有指定线路的程序规则",
    );
    if !direct_programs.is_empty() {
        p.require(
            programs >= 0 && count(&|r| is_programs_direct(r)) == 1,
            "直连程序规则必须恰好一条，程序名与设置里的直连程序完全一致",
        );
        p.require(
            lan >= 0 && programs == lan + 1 && doh == programs + 1,
            "直连程序规则必须紧接在局域网直连之后、国内 DoH/DoT 拦截之前",
        );
    }
    let cn_extra = idx(rules.iter().position(|r| is_set_direct(r, CN_EXTRA_SET)));
    p.require(
        cn_extra >= 0 && count(&|r| has_set(r, CN_EXTRA_SET)) == 1 && cn_extra == geoip + 1,
        "cn-extra 直连规则必须恰好一条，紧挨在 geoip-cn 之后",
    );
    let sets_value = route.and_then(|r| r.get("rule_set"));
    let sets = objects(sets_value);
    let cn_extra_cidrs = inline_only(&sets, CN_EXTRA_SET, "ip_cidr");
    p.require(
        exact_strings(cn_extra_cidrs, &CN_EXTRA_CIDRS),
        "cn-extra 只能是代码里核对过的阿里云大陆网段，不能增减或改宽",
    );
    let international = Ipv4Net::parse(ALIBABA_CLOUD_INTERNATIONAL);
    p.require(
        strings(cn_extra_cidrs)
            .iter()
            .all(|c| match (Ipv4Net::parse(c), international) {
                (Some(net), Some(intl)) => !net.overlaps(intl),
                _ => false,
            }),
        format!(
            "cn-extra 每一段都必须是 IPv4 网段，且不能碰阿里云国际 {ALIBABA_CLOUD_INTERNATIONAL}"
        ),
    );
    p.require(
        !is_network_path(&expect.rules_directory),
        "规则文件夹不能在网络共享上",
    );
    // What the geoip-cn rule lets out is whatever the set holds, so it must stay the bundled binary file.
    p.require(
        is_bundled_set(&sets, GEOIP_CN_SET, &expect.rules_directory),
        "geoip-cn 必须是数据文件夹里的本地二进制规则文件 geoip-cn.srs",
    );
    // Likewise for the names that may be resolved by dns-cn.
    p.require(
        is_bundled_set(&sets, GEOSITE_CN_SET, &expect.rules_directory),
        "geosite-cn 必须是数据文件夹里的本地二进制规则文件 geosite-cn.srs",
    );
    p.require(
        exact_strings(
            inline_only(&sets, FORCE_EXIT_SET, "domain_suffix"),
            &FORCE_EXIT,
        ),
        "force-exit 规则集必须是代码里的强制出口域名，不能增减或改写",
    );
    // The whole list, slot by slot: nothing more and nothing in between.
    p.require(
        array_len(rules_value) == Some(rules.len())
            && v6 == head + 1
            && lan == sniff + 1
            && doh == lan + if direct_programs.is_empty() { 1 } else { 2 }
            && dot == doh + 1
            && geoip == force + 1
            && at(&rules, geoip).is_some_and(|r| is_set_direct(r, GEOIP_CN_SET))
            && cn_extra == geoip + 1
            && isize::try_from(rules.len()).ok() == Some(cn_extra + 1),
        "路由规则必须恰好是生成器写的那些、按这个顺序：（拒绝 WireGuard 对端连接）、劫持 DNS、IPv6 拒绝、（断网程序）、嗅探、局域网、（直连程序）、国内 DoH/DoT、853、（指定线路的程序）、force-exit、geoip-cn、cn-extra",
    );
    let mut set_tags: Vec<&str> = sets.iter().filter_map(|s| str_of(Some(s), "tag")).collect();
    set_tags.sort_unstable();
    p.require(
        array_len(sets_value) == Some(4) && sets.len() == 4 && set_tags == [CN_EXTRA_SET, FORCE_EXIT_SET, GEOIP_CN_SET, GEOSITE_CN_SET],
        "规则集只能是 force-exit、cn-extra、geoip-cn、geosite-cn 四个（多出的远程规则集会从真实 IP 下载）",
    );
    for rule in &rules {
        if str_of(Some(rule), "outbound") == Some(DIRECT_TAG) {
            let allowed = is_lan_direct(rule)
                || is_set_direct(rule, GEOIP_CN_SET)
                || is_set_direct(rule, CN_EXTRA_SET)
                || is_programs_direct(rule);
            p.require(
                allowed,
                "只有局域网、geoip-cn、cn-extra 与设置里的直连程序允许直连",
            );
        }
        // bypass leaves the tunnel; direct, route-options and resolve can dial out or rewrite the destination.
        p.require(
            matches!(
                str_of(Some(rule), "action"),
                Some("route" | "reject" | "hijack-dns" | "sniff")
            ),
            "路由规则只允许 route、reject、hijack-dns、sniff 四种动作",
        );
        // A line's inner layer (the -tls transport) carries the app's bytes to the relay without Shadowsocks encryption.
        if rule.contains_key("outbound") {
            let target = str_of(Some(rule), "outbound");
            p.require(
                target.is_some_and(|t| t == DIRECT_TAG || t == expected_final)
                    || groups.iter().any(|g| is_group_rule(rule, g)),
                "路由规则只能指向直连或所选出口（指定线路的程序规则除外）",
            );
        }
    }

    // ------------------------------------------------------------------ outbounds and endpoints
    let outbounds = objects(root.get("outbounds"));
    let endpoints = objects(root.get("endpoints"));
    p.require(
        outbounds.len() == array_len(root.get("outbounds")).unwrap_or(0)
            && endpoints.len() == array_len(root.get("endpoints")).unwrap_or(0),
        "出站和端点都必须是 JSON 对象",
    );
    let all_nodes: Vec<&Obj> = outbounds.iter().chain(endpoints.iter()).copied().collect();
    let tags: Vec<Option<&str>> = all_nodes.iter().map(|o| str_of(Some(o), "tag")).collect();
    for line in loaded {
        p.require(
            tags.contains(&Some(line.tag.as_str())),
            format!("缺少出口 {}", line.tag),
        );
    }
    p.require(
        outbounds
            .iter()
            .filter(|o| str_of(Some(o), "type") == Some("direct"))
            .count()
            == 1,
        "只能有一个直连出站",
    );
    // Its own fields (domain_resolver, override_address, bind_interface, ...) would change where direct traffic goes.
    p.require(
        outbounds
            .iter()
            .filter(|o| str_of(Some(o), "type") == Some("direct"))
            .all(|o| exactly(o, &["type", "tag"])),
        "直连出站只能有 type 和 tag 两个字段",
    );
    let registered = |o: &Obj| {
        let (ty, tag) = (str_of(Some(o), "type"), str_of(Some(o), "tag"));
        (ty == Some("direct") && tag == Some(DIRECT_TAG))
            || (ty == Some("selector") && tag == Some(SELECTOR_TAG))
            || loaded.iter().any(|l| Some(l.tag.as_str()) == tag)
            || (ty == Some("shadowtls")
                && loaded
                    .iter()
                    .any(|l| l.tls_layer_tag().as_deref() == tag && tag.is_some()))
    };
    p.require(all_nodes.iter().all(|o| registered(o)), "存在未登记的出站");
    let quiet = expect.mode == SwitchMode::Hot && loaded.len() > 1;
    let mut dialed_all: Vec<String> = Vec::new();
    // Values the whole-tree checks below accept only inside a bound line node: `insecure: true` of a line the user
    // allowed, and the WebSocket `headers` object (whose one key, `Host`, is an HTTP header name, not an option name).
    let mut allowed_insecure: Vec<*const Value> = Vec::new();
    let mut header_maps: Vec<*const Value> = Vec::new();
    // Each line is the protocol it was imported as, where the builder puts it: a selector or urltest under a line's tag
    // could lead to direct without the hot-switch selector check ever seeing it.
    for line in loaded {
        let nodes: Vec<&Obj> = all_nodes
            .iter()
            .filter(|o| str_of(Some(o), "tag") == Some(line.tag.as_str()))
            .copied()
            .collect();
        let place = if line.kind == LineKind::Endpoint {
            &endpoints
        } else {
            &outbounds
        };
        let bound = matches!(nodes.as_slice(), [node] if place.iter().any(|x| std::ptr::eq(*x, *node))
            && str_of(Some(node), "type") == Some(line.protocol.as_str()));
        p.require(
            bound,
            format!(
                "出口 {} 必须是 {} 出站，不能换成选择器、直连或别的类型",
                line.tag, line.protocol
            ),
        );
        let mut line_dialed: Vec<String> = Vec::new();
        if let [node] = nodes.as_slice() {
            if line.allow_insecure
                && let Some(insecure) = node.get("tls").and_then(|t| t.get("insecure"))
            {
                allowed_insecure.push(insecure);
            }
            let transport = node.get("transport");
            if transport
                .and_then(|t| t.get("type"))
                .and_then(Value::as_str)
                == Some("ws")
                && let Some(headers) = transport.and_then(|t| t.get("headers"))
            {
                header_maps.push(headers);
            }
            let value = Value::Object((*node).clone());
            let report = check_node(
                &value,
                &line.protocol,
                Role::Main {
                    paired: line.tls_layer.is_some(),
                },
                &line.tag,
                line.allow_insecure,
            );
            p.0.extend(report.problems);
            line_dialed.extend(report.dialed);
            p.require(
                value == expected_node(line, quiet),
                format!("线路 {} 的节点必须与导入的线路设置完全一致", line.tag),
            );
        }
        if let (Some(layer_tag), Some(layer)) = (line.tls_layer_tag(), &line.tls_layer) {
            let layers: Vec<&Obj> = all_nodes
                .iter()
                .filter(|o| str_of(Some(o), "tag") == Some(layer_tag.as_str()))
                .copied()
                .collect();
            let ok = matches!(layers.as_slice(), [node] if outbounds.iter().any(|x| std::ptr::eq(*x, *node)));
            p.require(
                ok,
                format!("线路 {} 的 ShadowTLS 层必须恰好一个出站", line.tag),
            );
            if let [node] = layers.as_slice() {
                let value = Value::Object((*node).clone());
                let report = check_node(&value, "shadowtls", Role::TlsLayer, &line.tag, false);
                p.0.extend(report.problems);
                line_dialed.extend(report.dialed);
                p.require(
                    &value == layer,
                    format!(
                        "线路 {} 的 ShadowTLS 层必须与导入的线路设置完全一致",
                        line.tag
                    ),
                );
            }
        }
        p.require(
            line_dialed.iter().all(|ip| line.server_ips.contains(ip)),
            format!("线路 {} 只能连接它自己的服务器", line.tag),
        );
        dialed_all.extend(line_dialed);
    }
    // Every server address the caller gave is one its line really dials: the list is not trusted to hold only servers.
    for ip in loaded.iter().flat_map(|l| l.server_ips.iter()) {
        p.require(
            dialed_all.contains(ip),
            format!("线路服务器地址 {ip} 没有任何线路连接"),
        );
    }
    // Anything that dials a server directly must dial one of the loaded lines' servers, which the caller resolved and checked.
    for o in &outbounds {
        if let Some(server) = str_of(Some(o), "server") {
            let tag = str_of(Some(o), "tag").unwrap_or_default();
            p.require(
                loaded
                    .iter()
                    .any(|l| l.server_ips.iter().any(|ip| ip == server)),
                format!("出站 {tag} 的服务器必须是已装入线路的服务器地址"),
            );
            p.require(
                canonical_ipv4(server).is_some(),
                format!("出站 {tag} 的服务器必须是 IPv4 地址"),
            );
        }
    }
    match expect.mode {
        SwitchMode::Hot => {
            let selector = outbounds
                .iter()
                .find(|o| str_of(Some(o), "tag") == Some(SELECTOR_TAG))
                .copied();
            p.require(
                selector.is_some_and(|s| str_of(Some(s), "type") == Some("selector")),
                "热切换需要 exit 选择器",
            );
            let members = strings(selector.and_then(|s| s.get("outbounds")));
            p.require(
                !members.is_empty() && !members.contains(&DIRECT_TAG),
                "出口选择器不能包含直连",
            );
            let all_strings = matches!(selector.and_then(|s| s.get("outbounds")), Some(Value::Array(items)) if items.iter().all(Value::is_string));
            p.require(
                all_strings && members.iter().all(|m| loaded.iter().any(|l| l.tag == *m)),
                "出口选择器只能包含已登记的出口",
            );
            p.require(
                str_of(selector, "default") == Some(expect.selected.as_str()),
                "选择器默认值必须是所选出口",
            );
            p.require(
                bool_true(selector, "interrupt_exist_connections"),
                "切换时必须中断旧连接",
            );
            p.require(
                selector.is_some_and(|s| {
                    exactly(
                        s,
                        &[
                            "type",
                            "tag",
                            "outbounds",
                            "default",
                            "interrupt_exist_connections",
                        ],
                    )
                }),
                "出口选择器只能有生成器写的字段",
            );
        }
        SwitchMode::Single => {
            p.require(
                !outbounds
                    .iter()
                    .any(|o| matches!(str_of(Some(o), "type"), Some("selector" | "urltest"))),
                "单出口模式不应包含选择器",
            );
            let mut have: Vec<&str> = loaded.iter().map(|l| l.tag.as_str()).collect();
            have.sort_unstable();
            let mut want: Vec<&str> = groups
                .iter()
                .map(|g| g.0)
                .chain([expect.selected.as_str()])
                .collect();
            want.sort_unstable();
            want.dedup();
            p.require(
                have == want,
                "单出口模式只能加载所选出口和指定线路的程序用到的线路",
            );
        }
    }

    // ------------------------------------------------------------------ the whole tree
    for node in &nodes {
        if let Some(insecure) = node.as_object().and_then(|o| o.get("insecure")) {
            let allowed = allowed_insecure.iter().any(|a| std::ptr::eq(*a, insecure));
            p.require(
                matches!(insecure, Value::Bool(false)) || allowed,
                "禁止跳过证书校验",
            );
        }
    }
    // sing-box matches option names with Unicode case folding, these checks do not: an "Outbound" or "Final" would slip
    // past every one of them, and so would "ruleſ" (U+017F folds to s but is already lower case).
    let mut cased: Vec<&str> = Vec::new();
    for (node, key) in nodes
        .iter()
        .filter_map(|n| n.as_object().map(|o| (*n, o)))
        .flat_map(|(n, o)| o.keys().map(move |k| (n, k)))
    {
        let header = key == "Host" && header_maps.iter().any(|h| std::ptr::eq(*h, node));
        if !header && !is_plain_key(key) && !cased.contains(&key.as_str()) {
            cased.push(key);
        }
    }
    p.require(
        cased.is_empty(),
        format!(
            "配置里的字段名必须全是小写英文字母、数字或下划线：{}",
            cased.join("、")
        ),
    );
    for hy in outbounds
        .iter()
        .filter(|o| str_of(Some(o), "type") == Some("hysteria2"))
    {
        let tls = hy.get("tls").and_then(Value::as_object);
        let non_empty = |key: &str| {
            tls.and_then(|t| t.get(key))
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
        };
        p.require(
            !tls.is_some_and(|t| t.contains_key("certificate_public_key_sha256"))
                || non_empty("certificate_public_key_sha256"),
            "Hysteria2 线路固定的公钥指纹不能为空",
        );
        p.require(
            !tls.is_some_and(|t| t.contains_key("certificate")) || non_empty("certificate"),
            "Hysteria2 线路固定的证书不能为空",
        );
        p.require(
            str_of(Some(hy), "password").is_some_and(|s| !s.is_empty()),
            "Hysteria2 线路缺少密码",
        );
        if let Some(pins) = tls
            .and_then(|t| t.get("certificate_public_key_sha256"))
            .and_then(Value::as_array)
        {
            p.require(
                pins.iter()
                    .all(|pin| pin.as_str().is_some_and(|s| is_base64_of_len(s, 32))),
                format!(
                    "Hysteria2 线路 {} 固定的公钥指纹必须是 SHA-256 的 base64",
                    str_of(Some(hy), "tag").unwrap_or_default()
                ),
            );
        }
    }
    for wg in endpoints
        .iter()
        .filter(|o| str_of(Some(o), "type") == Some("wireguard"))
    {
        let tag = str_of(Some(wg), "tag").unwrap_or_default();
        p.require(
            str_of(Some(wg), "private_key").is_some_and(|s| !s.is_empty()),
            "WireGuard 出口缺少私钥",
        );
        let peers = match wg.get("peers") {
            Some(Value::Array(peers)) => peers.as_slice(),
            _ => &[],
        };
        let first = peers.first().and_then(Value::as_object);
        p.require(
            peers.len() == 1
                && first.is_some()
                && loaded.iter().any(|l| {
                    l.tag == tag
                        && str_of(first, "address")
                            .is_some_and(|a| l.server_ips.iter().any(|ip| ip == a))
                }),
            format!("WireGuard 出口 {tag} 只能有一个对端，地址必须是出口服务器"),
        );
        p.require(
            str_of(first, "address").and_then(canonical_ipv4).is_some(),
            format!("WireGuard 出口 {tag} 的对端地址必须是 IPv4 地址"),
        );
        p.require(
            matches!(wg.get("system"), Some(Value::Bool(false))) && wg.get("listen_port").is_none(),
            format!(
                "WireGuard 出口 {tag} 的字段必须是生成器写的那些，对端端口和公钥与出口设置一致"
            ),
        );
    }

    // ------------------------------------------------------------------ experimental and top level
    let experimental = root.get("experimental").and_then(Value::as_object);
    p.require(
        root.get("experimental").is_none()
            || experimental.is_some_and(|e| exactly(e, &["clash_api"])),
        "experimental 只能有 clash_api",
    );
    p.require(
        experimental.is_none_or(|e| e.get("cache_file").is_none()),
        "不启用 cache_file（它会覆盖选择器的出口）",
    );
    p.require(
        experimental.is_none_or(|e| e.get("v2ray_api").is_none()),
        "不允许 v2ray_api",
    );
    p.require(root.get("services").is_none(), "不允许额外服务");
    // ntp dials its server straight out from the real IP unless given a detour; certificate can add trusted CAs.
    p.require(
        root.keys().all(|k| TOP_LEVEL_KEYS.contains(&k.as_str())),
        format!("配置顶层只能有这些字段：{}", TOP_LEVEL_KEYS.join("、")),
    );
    let clash = experimental
        .and_then(|e| e.get("clash_api"))
        .and_then(Value::as_object);
    if expect.mode == SwitchMode::Hot {
        p.require(clash.is_some(), "热切换需要本机控制接口");
    }
    if let Some(clash) = clash {
        p.require(
            str_of(Some(clash), "external_controller")
                .unwrap_or_default()
                .starts_with("127.0.0.1:"),
            "控制接口只能监听 127.0.0.1",
        );
        p.require(
            str_of(Some(clash), "secret")
                .unwrap_or_default()
                .encode_utf16()
                .count()
                >= MIN_CONTROLLER_SECRET_LEN,
            "控制接口必须有足够长的随机密钥",
        );
        p.require(
            clash.get("external_ui").is_none() && clash.get("external_ui_download_url").is_none(),
            "不允许控制面板网页",
        );
        let origins = strings(clash.get("access_control_allow_origin"));
        p.require(
            !origins.is_empty() && !origins.contains(&"*"),
            "控制接口必须显式限制来源",
        );
        p.require(
            exactly(
                clash,
                &[
                    "external_controller",
                    "secret",
                    "access_control_allow_origin",
                    "access_control_allow_private_network",
                ],
            ) && matches!(
                clash.get("access_control_allow_private_network"),
                Some(Value::Bool(false))
            ),
            "控制接口只能有生成器写的字段，且不允许来自局域网网页的访问",
        );
    }
    p.0
}
