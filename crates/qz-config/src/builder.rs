//! Builds the complete sing-box configuration in memory. It is handed to the core through stdin and never written to disk.

use serde_json::{Map, Value, json};

use crate::address::{ExclusionPolicy, canonical_ipv4, exclusion_problem};
use crate::constants::{
    CN_EXTRA_CIDRS, CN_EXTRA_SET, DIRECT_TAG, FORCE_EXIT, FORCE_EXIT_SET, GEOIP_CN_SET,
    GEOSITE_CN_SET, MAINLAND_DNS, MAINLAND_DNS_NAME, MAINLAND_DNS_SERVER, MAX_LINES, PROBE_ANSWER,
    PROBE_HOST, REMOTE_DNS, REMOTE_DNS_SERVER, SELECTOR_TAG, TUN_ADDRESSES, TUN_INTERFACE_NAME,
    TUN_MTU, TUN_STACK, TUN_TAG, TUN_UDP_NAT_MAX, TUN_UDP_TIMEOUT, mainland_encrypted_dns_cidrs,
};
use crate::error::ConfigError;
use crate::line::{
    Line, LineKind, ProgramRoute, SwitchMode, loaded_lines, protocol_kind, tag_problem,
    too_many_lines,
};
use crate::programs::check_routing;
use crate::schema::{Role, check_node};

/// Loopback clash API used for switching and connection evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerEndpoint {
    /// Port on 127.0.0.1.
    pub port: u16,
    /// Random secret, at least 32 characters.
    pub secret: String,
}

/// Everything the builder needs.
#[derive(Debug, Clone, PartialEq)]
pub struct BuildOptions {
    /// Every usable line, in the order the user sees them.
    pub lines: Vec<Line>,
    /// Tag of the selected line, where everything not sent elsewhere leaves.
    pub selected: String,
    /// Hot (selector) or single.
    pub mode: SwitchMode,
    /// Directory holding geoip-cn.srs and geosite-cn.srs.
    pub rules_directory: String,
    /// Loopback clash API; required in hot mode.
    pub controller: Option<ControllerEndpoint>,
    /// Core log level; the activity view needs info-level route lines.
    pub log_level: String,
    /// File names of the programs the user sends direct.
    pub direct_programs: Vec<String>,
    /// Programs with a fixed destination whatever line is selected: a chosen line ([`crate::ProgramTarget::Line`]) or
    /// nowhere ([`crate::ProgramTarget::Blocked`]). No program may also be a direct program.
    ///
    /// Where their rules sit in the route rules, which sing-box applies first match first:
    /// - Port 53 is hijacked before both, so DNS is answered by the split DNS for every program.
    /// - Blocked programs are refused right after the IPv6 reject: ahead of the sniff, the LAN rule, the direct programs,
    ///   the mainland DoH/DoT rejects, force-exit, geoip-cn, cn-extra and the default line. Nothing they open leaves.
    /// - Programs sent through a line come right after the 853 reject: after the LAN rule (the LAN stays reachable), after
    ///   the mainland DoH/DoT rejects (they still apply), and ahead of force-exit, geoip-cn and cn-extra (mainland
    ///   destinations go through the line too) and of the default line.
    ///
    /// The programs that may never go direct (Qingzhou's own, the AweSun parts, shared hosts and script interpreters) may
    /// not be on this list either; see [`crate::program_problem`].
    pub program_routes: Vec<ProgramRoute>,
    /// Which addresses a line server may have besides public unicast ones (private servers only when allowed). Nothing
    /// is routed around the tunnel any more; the name is kept for compatibility.
    pub exclusion: ExclusionPolicy,
}

impl BuildOptions {
    /// Options with the defaults: hot mode, `info` logging, no programs, no adapter name.
    pub fn new(
        lines: Vec<Line>,
        selected: impl Into<String>,
        rules_directory: impl Into<String>,
    ) -> Self {
        Self {
            lines,
            selected: selected.into(),
            mode: SwitchMode::Hot,
            rules_directory: rules_directory.into(),
            controller: None,
            log_level: "info".to_string(),
            direct_programs: Vec::new(),
            program_routes: Vec::new(),
            exclusion: ExclusionPolicy::default(),
        }
    }
}

/// The path of a rule-set file in the rules directory, joined the way the platform does (as .NET's Path.Combine).
pub fn rule_set_path(rules_directory: &str, tag: &str) -> String {
    let file = format!("{tag}.srs");
    if rules_directory.is_empty() {
        return file;
    }
    let sep = std::path::MAIN_SEPARATOR;
    if rules_directory.ends_with('/') || rules_directory.ends_with(sep) {
        format!("{rules_directory}{file}")
    } else {
        format!("{rules_directory}{sep}{file}")
    }
}

/// Whether a rules directory is a network share (`\\host\share` or `//host/share`), which the core would read over SMB.
pub(crate) fn is_network_path(dir: &str) -> bool {
    dir.starts_with("\\\\")
        || dir.starts_with("//")
        || dir.starts_with("\\/")
        || dir.starts_with("/\\")
}

/// Builds the configuration. Pure: no I/O, no clock, the same input always gives the same bytes.
pub fn build(options: &BuildOptions) -> Result<Value, ConfigError> {
    check_lines(&options.lines, options.exclusion)?;
    let selected = options
        .lines
        .iter()
        .find(|l| l.tag == options.selected)
        .ok_or_else(|| {
            ConfigError::new(format!("线路“{}”不在已导入的线路里。", options.selected))
        })?;
    if options.mode == SwitchMode::Hot && options.controller.is_none() {
        return Err(ConfigError::new("热切换需要本机控制接口。"));
    }
    if let Some(controller) = &options.controller
        && controller.secret.chars().count() < crate::constants::MIN_CONTROLLER_SECRET_LEN
    {
        return Err(ConfigError::new("本机控制接口的密钥太短。"));
    }
    if is_network_path(&options.rules_directory) {
        return Err(ConfigError::new(
            "国内网站名单所在的文件夹不能在网络共享上。",
        ));
    }
    check_programs(options)?;

    let loaded = loaded_lines(
        &options.lines,
        options.mode,
        &selected.tag,
        &options.program_routes,
    );
    let overseas = match options.mode {
        SwitchMode::Hot => SELECTOR_TAG.to_string(),
        SwitchMode::Single => selected.tag.clone(),
    };
    // A WireGuard key shared with other devices must not be held while another line is selected: in hot mode with several
    // lines the tunnel only handshakes when traffic actually uses it.
    let quiet = options.mode == SwitchMode::Hot && loaded.len() > 1;

    let mut root = Map::new();
    root.insert(
        "log".into(),
        json!({ "level": options.log_level, "timestamp": true }),
    );
    root.insert("dns".into(), dns(&overseas));
    root.insert("inbounds".into(), Value::Array(vec![tun()]));
    root.insert(
        "endpoints".into(),
        Value::Array(
            loaded
                .iter()
                .filter(|l| l.kind == LineKind::Endpoint)
                .map(|l| endpoint_node(l, quiet))
                .collect(),
        ),
    );
    root.insert(
        "outbounds".into(),
        outbounds(options, &loaded, &selected.tag),
    );
    root.insert("route".into(), route(options, &loaded, &overseas));
    if let Some(controller) = &options.controller {
        root.insert(
            "experimental".into(),
            json!({
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{}", controller.port),
                    "secret": controller.secret,
                    // Left empty sing-box allows any origin; pin it explicitly.
                    "access_control_allow_origin": ["http://127.0.0.1"],
                    "access_control_allow_private_network": false,
                }
            }),
        );
    }
    Ok(Value::Object(root))
}

/// Checks every line on its own and against the others.
pub(crate) fn check_lines(lines: &[Line], policy: ExclusionPolicy) -> Result<(), ConfigError> {
    if lines.is_empty() {
        return Err(ConfigError::new("还没有可用的线路。"));
    }
    if too_many_lines(lines.len()) {
        return Err(ConfigError::new(format!("线路最多 {MAX_LINES} 条。")));
    }
    let mut tags: Vec<String> = Vec::new();
    for line in lines {
        if let Some(problem) = tag_problem(&line.tag) {
            return Err(ConfigError::new(format!(
                "线路标签“{}”{problem}。",
                line.tag
            )));
        }
        let mut own = vec![line.tag.clone()];
        own.extend(line.tls_layer_tag());
        for tag in own {
            if tags.contains(&tag) {
                return Err(ConfigError::new(format!("线路标签“{tag}”重复。")));
            }
            tags.push(tag);
        }
        match protocol_kind(&line.protocol) {
            Some(kind) if kind == line.kind => {}
            Some(_) => {
                return Err(ConfigError::new(format!(
                    "线路“{}”的协议 {} 放错了位置。",
                    line.tag, line.protocol
                )));
            }
            None => {
                return Err(ConfigError::new(format!(
                    "线路“{}”的协议 {} 暂不支持。",
                    line.tag, line.protocol
                )));
            }
        }
        if line.server_ips.is_empty() {
            return Err(ConfigError::new(format!(
                "线路“{}”没有服务器地址。",
                line.tag
            )));
        }
        for ip in &line.server_ips {
            let Some(v4) = canonical_ipv4(ip) else {
                if ip.parse::<std::net::Ipv6Addr>().is_ok() {
                    return Err(ConfigError::new(format!(
                        "线路“{}”的服务器地址 {ip} 是 IPv6，暂不支持。",
                        line.tag
                    )));
                }
                return Err(ConfigError::new(format!(
                    "线路“{}”的服务器地址 {ip} 还没有解析成 IPv4。",
                    line.tag
                )));
            };
            if let Some(problem) = exclusion_problem(v4, policy) {
                return Err(ConfigError::new(format!(
                    "线路“{}”的服务器地址 {ip} {problem}，不能用作线路服务器。",
                    line.tag
                )));
            }
        }
        let report = node_reports(line);
        if let Some(problem) = report.0.first() {
            return Err(ConfigError::new(format!("{problem}。")));
        }
        let dialed = report.1;
        let unused = line.server_ips.iter().find(|ip| !dialed.contains(ip));
        let stray = dialed.iter().find(|ip| !line.server_ips.contains(ip));
        if let Some(ip) = stray.or(unused) {
            return Err(ConfigError::new(format!(
                "线路“{}”连接的服务器与给出的服务器地址不一致（{ip}）。",
                line.tag
            )));
        }
    }
    Ok(())
}

/// The allowlist problems and the dialed addresses of all of a line's nodes.
pub(crate) fn node_reports(line: &Line) -> (Vec<String>, Vec<String>) {
    let mut problems = Vec::new();
    let mut dialed = Vec::new();
    let main = check_node(
        &line.node,
        &line.protocol,
        Role::Main {
            paired: line.tls_layer.is_some(),
        },
        &line.tag,
        line.allow_insecure,
    );
    problems.extend(main.problems);
    dialed.extend(main.dialed);
    if let Some(layer) = &line.tls_layer {
        let report = check_node(layer, "shadowtls", Role::TlsLayer, &line.tag, false);
        problems.extend(report.problems);
        dialed.extend(report.dialed);
    }
    (problems, dialed)
}

fn check_programs(options: &BuildOptions) -> Result<(), ConfigError> {
    let routed: Vec<String> = options
        .program_routes
        .iter()
        .map(|r| r.program.clone())
        .collect();
    check_routing(&options.direct_programs, &routed)?;
    if let Some((program, line)) = options.program_routes.iter().find_map(|r| {
        r.line_tag()
            .filter(|tag| options.lines.iter().all(|l| l.tag != *tag))
            .map(|tag| (&r.program, tag))
    }) {
        return Err(ConfigError::new(format!(
            "指定线路的程序“{program}”选的线路（{line}）不在已导入的线路里。"
        )));
    }
    Ok(())
}

fn strings(items: &[&str]) -> Value {
    Value::Array(
        items
            .iter()
            .map(|s| Value::String((*s).to_string()))
            .collect(),
    )
}

fn dns(overseas: &str) -> Value {
    json!({
        "servers": [
            { "type": "https", "tag": MAINLAND_DNS, "server": MAINLAND_DNS_SERVER, "tls": { "server_name": MAINLAND_DNS_NAME } },
            { "type": "https", "tag": REMOTE_DNS, "server": REMOTE_DNS_SERVER, "detour": overseas },
        ],
        "rules": [
            // Lets the app prove that system DNS really goes through the tunnel: A gets the probe answer, every other type an
            // empty NOERROR, so no query for the probe name leaves the tunnel and none gets an A record it did not ask for.
            {
                "domain": [PROBE_HOST], "query_type": ["A"], "action": "predefined",
                "answer": [format!("{PROBE_HOST}. IN A {PROBE_ANSWER}")],
            },
            { "domain": [PROBE_HOST], "action": "predefined", "rcode": "NOERROR" },
            // Must stay ahead of geosite-cn.
            { "rule_set": [FORCE_EXIT_SET], "action": "route", "server": REMOTE_DNS },
            { "rule_set": [GEOSITE_CN_SET], "action": "route", "server": MAINLAND_DNS },
        ],
        "final": REMOTE_DNS,
        "strategy": "ipv4_only",
    })
}

fn tun() -> Value {
    let mut tun = Map::new();
    tun.insert("type".into(), json!("tun"));
    tun.insert("tag".into(), json!(TUN_TAG));
    tun.insert("interface_name".into(), json!(TUN_INTERFACE_NAME));
    tun.insert("address".into(), strings(&TUN_ADDRESSES));
    tun.insert("mtu".into(), json!(TUN_MTU));
    tun.insert("auto_route".into(), json!(true));
    tun.insert("strict_route".into(), json!(true));
    tun.insert("dns_mode".into(), json!("hijack"));
    tun.insert("stack".into(), json!(TUN_STACK));
    tun.insert("udp_timeout".into(), json!(TUN_UDP_TIMEOUT));
    tun.insert("udp_nat_max".into(), json!(TUN_UDP_NAT_MAX));
    // Nothing is routed around the tunnel, not even the line servers: an excluded address is reached through the real IP
    // by every program, so a line on a CDN address would send the CDN's other sites direct, and a subscription could
    // expose the real IP for any address it names as a server. The core's own connections (lines, the direct outbound,
    // the mainland DNS server) do not loop back into the tunnel because `route.auto_detect_interface` binds them to the
    // default physical interface; that holds as long as no node carries a dial field of its own (`bind_interface`,
    // `detour` elsewhere than its own ShadowTLS layer, ...), which the node allowlist refuses. Written as an empty list,
    // so the configuration itself states that nothing is excluded.
    tun.insert("route_exclude_address".into(), Value::Array(Vec::new()));
    Value::Object(tun)
}

/// The endpoint as assembled, with every peer's keepalive turned off when the line must stay quiet.
pub(crate) fn endpoint_node(line: &Line, quiet: bool) -> Value {
    let mut node = line.node.clone();
    if quiet && let Some(Value::Array(peers)) = node.get_mut("peers") {
        for peer in peers.iter_mut().filter_map(Value::as_object_mut) {
            peer.insert("persistent_keepalive_interval".into(), json!(0));
        }
    }
    node
}

fn outbounds(options: &BuildOptions, loaded: &[&Line], selected: &str) -> Value {
    let mut list = vec![json!({ "type": "direct", "tag": DIRECT_TAG })];
    for line in loaded.iter().filter(|l| l.kind == LineKind::Outbound) {
        list.push(line.node.clone());
        list.extend(line.tls_layer.clone());
    }
    if options.mode == SwitchMode::Hot {
        list.push(json!({
            "type": "selector",
            "tag": SELECTOR_TAG,
            "outbounds": loaded.iter().map(|l| l.tag.clone()).collect::<Vec<_>>(),
            "default": selected,
            "interrupt_exist_connections": true,
        }));
    }
    Value::Array(list)
}

/// Program routes grouped by line, groups in the order of the loaded lines, programs in the order given.
pub(crate) fn route_groups<'a>(
    lines: &[&'a Line],
    routes: &[ProgramRoute],
) -> Vec<(&'a str, Vec<String>)> {
    lines
        .iter()
        .filter_map(|line| {
            let programs: Vec<String> = routes
                .iter()
                .filter(|r| r.line_tag() == Some(line.tag.as_str()))
                .map(|r| r.program.clone())
                .collect();
            (!programs.is_empty()).then_some((line.tag.as_str(), programs))
        })
        .collect()
}

/// The blocked programs, in the order given.
pub(crate) fn blocked_programs(routes: &[ProgramRoute]) -> Vec<&str> {
    routes
        .iter()
        .filter(|r| r.is_blocked())
        .map(|r| r.program.as_str())
        .collect()
}

fn route(options: &BuildOptions, loaded: &[&Line], overseas: &str) -> Value {
    let mut rules: Vec<Value> = Vec::new();
    // An endpoint is also an inbound; nothing its peer opens towards this PC (LAN, loopback, mainland IPs) is let through.
    let endpoints: Vec<&str> = loaded
        .iter()
        .filter(|l| l.kind == LineKind::Endpoint)
        .map(|l| l.tag.as_str())
        .collect();
    if !endpoints.is_empty() {
        rules.push(json!({ "inbound": endpoints, "action": "reject" }));
    }
    rules.push(json!({ "port": 53, "action": "hijack-dns" }));
    // All other IPv6 is refused before any rule could send it direct and before sniffing: system DNS answers IPv4 only, this
    // PC has no IPv6 route, and ahead of the sniff the TUN still answers with RST or ICMP so apps fall back to IPv4 at once.
    // no_drop: without it sing-box turns a reject rule hit more than 50 times in 30 s into a silent drop for a while.
    rules.push(json!({ "ip_version": 6, "action": "reject", "no_drop": true }));
    // Blocked programs: whatever they open is refused, ahead of the sniff (so the TUN answers with RST or ICMP at once and
    // the program fails fast instead of waiting), of the LAN rule and of every rule that could send it direct or through a
    // line. Only DNS on port 53 is still answered above, as it is for every program.
    let blocked: Vec<&str> = blocked_programs(&options.program_routes);
    if !blocked.is_empty() {
        rules.push(json!({ "process_name": blocked, "action": "reject", "no_drop": true }));
    }
    // Lets force-exit match by domain even for apps holding cached mainland IPs.
    rules.push(json!({ "port": [80, 443], "action": "sniff" }));
    rules.push(json!({ "ip_is_private": true, "action": "route", "outbound": DIRECT_TAG }));
    // Programs the user sends direct, ahead of the DoH/DoT rejects: everything they open already leaves through the real IP.
    if !options.direct_programs.is_empty() {
        rules.push(json!({ "process_name": options.direct_programs, "action": "route", "outbound": DIRECT_TAG }));
    }
    rules.push(json!({ "ip_cidr": mainland_encrypted_dns_cidrs(), "port": [443, 853], "action": "reject" }));
    rules.push(json!({ "port": 853, "action": "reject" }));
    // Programs sent through a chosen line whatever is selected, one rule per line: every destination but the LAN goes there.
    for (line, programs) in route_groups(loaded, &options.program_routes) {
        rules.push(json!({ "process_name": programs, "action": "route", "outbound": line }));
    }
    rules.push(json!({ "rule_set": [FORCE_EXIT_SET], "action": "route", "outbound": overseas }));
    rules.push(json!({ "rule_set": [GEOIP_CN_SET], "action": "route", "outbound": DIRECT_TAG }));
    // geoip-cn has nothing in 8.0.0.0/8; the Alibaba Cloud mainland blocks follow it whichever program connects.
    rules.push(json!({ "rule_set": [CN_EXTRA_SET], "action": "route", "outbound": DIRECT_TAG }));
    json!({
        "rules": rules,
        "rule_set": [
            { "type": "inline", "tag": FORCE_EXIT_SET, "rules": [{ "domain_suffix": strings(&FORCE_EXIT) }] },
            { "type": "inline", "tag": CN_EXTRA_SET, "rules": [{ "ip_cidr": strings(&CN_EXTRA_CIDRS) }] },
            { "type": "local", "tag": GEOIP_CN_SET, "format": "binary", "path": rule_set_path(&options.rules_directory, GEOIP_CN_SET) },
            { "type": "local", "tag": GEOSITE_CN_SET, "format": "binary", "path": rule_set_path(&options.rules_directory, GEOSITE_CN_SET) },
        ],
        "final": overseas,
        // Binds every connection the core opens itself (lines, direct, the mainland DNS server) to the default physical
        // interface, so none loops back into the tunnel. Line servers are not excluded from the tunnel's routes.
        "auto_detect_interface": true,
        "default_domain_resolver": REMOTE_DNS,
    })
}
