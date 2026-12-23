//! Field allowlists for each line protocol, checked on every outbound and endpoint of a line.
//!
//! The node objects come from Qingzhou's node module (`qz-node`), but a field that changes where traffic goes or adds an
//! outside dependency must never reach the core, so each node is checked against a fixed table of its own here. The table
//! is the upper bound of what `qz-node` generates, protocol by protocol: nothing it does not write is accepted. Every dial
//! field (sing-box `shared/dial`) is refused, except the Shadowsocks `detour` to the line's own ShadowTLS layer. On top of
//! this table each node must also pass `qz_node::validate_outbound`, the node module's own shape check.

use serde_json::Value;

use crate::address::{canonical_ipv4, is_base64_of_len};
use crate::constants::TLS_LAYER_SUFFIX;
use crate::json::Obj;

/// Dial fields (sing-box 1.14 `shared/dial`, including the deprecated `domain_strategy`). None is allowed on a line node,
/// except `detour` on a Shadowsocks node that dials through its own ShadowTLS layer.
pub const DIAL_FIELDS: [&str; 20] = [
    "detour",
    "bind_interface",
    "inet4_bind_address",
    "inet6_bind_address",
    "bind_address_no_port",
    "routing_mark",
    "reuse_addr",
    "netns",
    "connect_timeout",
    "tcp_fast_open",
    "tcp_multi_path",
    "disable_tcp_keep_alive",
    "tcp_keep_alive",
    "tcp_keep_alive_interval",
    "udp_fragment",
    "domain_resolver",
    "network_strategy",
    "network_type",
    "fallback_network_type",
    "fallback_delay",
];

/// Extra dial field names that older sing-box versions read; refused by name for a clearer message.
const LEGACY_DIAL_FIELDS: [&str; 2] = ["domain_strategy", "fallback"];

/// Shadowsocks methods a line may use, alone or inside ShadowTLS: Shadowsocks 2022 and the AEAD ciphers. `none` and the
/// old stream ciphers are refused.
pub const SS_METHODS: [&str; 8] = [
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
];

/// uTLS fingerprints.
pub const UTLS_FINGERPRINTS: [&str; 15] = [
    "chrome",
    "chrome_psk",
    "chrome_psk_shuffle",
    "chrome_padding_psk_shuffle",
    "chrome_pq",
    "chrome_pq_psk",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
];

#[derive(Debug, Clone, Copy)]
enum Kind {
    Str,
    Bool,
    Port,
    Uint(u64, u64),
    /// An array of `min..=max` strings.
    StrList(usize, usize),
    Obj(&'static [Field]),
    Transport,
    /// Exactly `{"Host": "<host>"}`, the one header the node module writes.
    Headers,
    Peers,
    /// Three integers 0-255.
    Reserved,
}

#[derive(Debug, Clone, Copy)]
struct Field {
    name: &'static str,
    kind: Kind,
    required: bool,
}

const fn opt(name: &'static str, kind: Kind) -> Field {
    Field {
        name,
        kind,
        required: false,
    }
}

const fn req(name: &'static str, kind: Kind) -> Field {
    Field {
        name,
        kind,
        required: true,
    }
}

const MANY: usize = 64;

const UTLS: &[Field] = &[req("enabled", Kind::Bool), req("fingerprint", Kind::Str)];

/// Client TLS of VMess, VLESS, Trojan and AnyTLS: name, ALPN, one way of checking the certificate (system CAs when none is
/// written, a pinned key, an inline certificate, or `insecure` for a line the user confirmed), and a uTLS fingerprint.
const TLS: &[Field] = &[
    req("enabled", Kind::Bool),
    opt("server_name", Kind::Str),
    opt("alpn", Kind::StrList(1, MANY)),
    opt("insecure", Kind::Bool),
    opt("certificate_public_key_sha256", Kind::StrList(1, MANY)),
    opt("certificate", Kind::StrList(1, 1)),
    opt("utls", Kind::Obj(UTLS)),
];

/// Client TLS of Hysteria2 and TUIC: as [`TLS`] without uTLS.
const TLS_QUIC: &[Field] = &[
    req("enabled", Kind::Bool),
    opt("server_name", Kind::Str),
    opt("alpn", Kind::StrList(1, MANY)),
    opt("insecure", Kind::Bool),
    opt("certificate_public_key_sha256", Kind::StrList(1, MANY)),
    opt("certificate", Kind::StrList(1, 1)),
];

const REALITY: &[Field] = &[
    req("enabled", Kind::Bool),
    req("public_key", Kind::Str),
    req("short_id", Kind::Str),
];

/// VLESS over REALITY.
const TLS_REALITY: &[Field] = &[
    req("enabled", Kind::Bool),
    req("server_name", Kind::Str),
    req("utls", Kind::Obj(UTLS)),
    req("reality", Kind::Obj(REALITY)),
];

/// ShadowTLS handshake TLS: the handshake site's real certificate is verified.
const TLS_SHADOWTLS: &[Field] = &[
    req("enabled", Kind::Bool),
    req("server_name", Kind::Str),
    req("utls", Kind::Obj(UTLS)),
];

const TRANSPORT_WS: &[Field] = &[
    req("type", Kind::Str),
    req("path", Kind::Str),
    opt("headers", Kind::Headers),
    opt("max_early_data", Kind::Uint(1, 65535)),
    opt("early_data_header_name", Kind::Str),
];
const TRANSPORT_GRPC: &[Field] = &[req("type", Kind::Str), req("service_name", Kind::Str)];
const TRANSPORT_HTTPUPGRADE: &[Field] = &[
    req("type", Kind::Str),
    req("path", Kind::Str),
    opt("host", Kind::Str),
];
const TRANSPORT_HTTP: &[Field] = &[
    req("type", Kind::Str),
    req("path", Kind::Str),
    opt("host", Kind::StrList(1, MANY)),
];

const SHADOWSOCKS: &[Field] = &[
    req("type", Kind::Str),
    req("tag", Kind::Str),
    req("server", Kind::Str),
    req("server_port", Kind::Port),
    req("method", Kind::Str),
    req("password", Kind::Str),
    opt("network", Kind::Str),
];

/// Shadowsocks inside ShadowTLS: no server of its own, only the detour to its layer.
const SHADOWSOCKS_IN_SHADOWTLS: &[Field] = &[
    req("type", Kind::Str),
    req("tag", Kind::Str),
    req("method", Kind::Str),
    req("password", Kind::Str),
    req("network", Kind::Str),
    req("detour", Kind::Str),
];

const SHADOWTLS: &[Field] = &[
    req("type", Kind::Str),
    req("tag", Kind::Str),
    req("server", Kind::Str),
    req("server_port", Kind::Port),
    req("version", Kind::Uint(3, 3)),
    req("password", Kind::Str),
    req("tls", Kind::Obj(TLS_SHADOWTLS)),
];

const VMESS: &[Field] = &[
    req("type", Kind::Str),
    req("tag", Kind::Str),
    req("server", Kind::Str),
    req("server_port", Kind::Port),
    req("uuid", Kind::Str),
    req("security", Kind::Str),
    opt("tls", Kind::Obj(TLS)),
    opt("transport", Kind::Transport),
];

const VLESS: &[Field] = &[
    req("type", Kind::Str),
    req("tag", Kind::Str),
    req("server", Kind::Str),
    req("server_port", Kind::Port),
    req("uuid", Kind::Str),
    opt("flow", Kind::Str),
    // REALITY or plain TLS; which table applies is decided by the `reality` key.
    req("tls", Kind::Obj(&[])),
    opt("transport", Kind::Transport),
];

const TROJAN: &[Field] = &[
    req("type", Kind::Str),
    req("tag", Kind::Str),
    req("server", Kind::Str),
    req("server_port", Kind::Port),
    req("password", Kind::Str),
    req("tls", Kind::Obj(TLS)),
    opt("transport", Kind::Transport),
];

const ANYTLS: &[Field] = &[
    req("type", Kind::Str),
    req("tag", Kind::Str),
    req("server", Kind::Str),
    req("server_port", Kind::Port),
    req("password", Kind::Str),
    req("tls", Kind::Obj(TLS)),
];

const OBFS: &[Field] = &[req("type", Kind::Str), req("password", Kind::Str)];

/// Hysteria2: one server port or port hopping on the same server, optional obfuscation. `realm` (STUN and hole punching),
/// bandwidth settings and QUIC tuning stay refused.
const HYSTERIA2: &[Field] = &[
    req("type", Kind::Str),
    req("tag", Kind::Str),
    req("server", Kind::Str),
    opt("server_port", Kind::Port),
    opt("server_ports", Kind::StrList(1, 16)),
    opt("hop_interval", Kind::Str),
    req("password", Kind::Str),
    opt("obfs", Kind::Obj(OBFS)),
    req("tls", Kind::Obj(TLS_QUIC)),
];

const TUIC: &[Field] = &[
    req("type", Kind::Str),
    req("tag", Kind::Str),
    req("server", Kind::Str),
    req("server_port", Kind::Port),
    req("uuid", Kind::Str),
    req("password", Kind::Str),
    req("congestion_control", Kind::Str),
    req("udp_relay_mode", Kind::Str),
    req("tls", Kind::Obj(TLS_QUIC)),
];

/// WireGuard endpoint: no `listen_port` (it would accept handshakes from anyone), `system` must be false (it would hand
/// the tunnel to Windows routing), no `name`, `workers` or UDP NAT fields.
const WIREGUARD: &[Field] = &[
    req("type", Kind::Str),
    req("tag", Kind::Str),
    req("system", Kind::Bool),
    req("mtu", Kind::Uint(1280, 1500)),
    req("address", Kind::StrList(1, MANY)),
    req("private_key", Kind::Str),
    req("peers", Kind::Peers),
];

const PEER: &[Field] = &[
    req("address", Kind::Str),
    req("port", Kind::Port),
    req("public_key", Kind::Str),
    req("allowed_ips", Kind::StrList(1, 2)),
    req("persistent_keepalive_interval", Kind::Uint(0, 600)),
    opt("pre_shared_key", Kind::Str),
    opt("reserved", Kind::Reserved),
];

const CONTROL_WRAP: &[Field] = &[
    req("type", Kind::Str),
    req("key", Kind::StrList(1, 1)),
    opt("direction", Kind::Str),
];

/// TLS of OpenVPN: the server must present a certificate signed by the given authority. No paths, and none of the
/// options that lower what is accepted (`certificate_profile`, `version_min`, `cipher`).
const TLS_OPENVPN: &[Field] = &[
    req("certificate", Kind::StrList(1, 1)),
    opt("client_certificate", Kind::StrList(1, 1)),
    opt("client_key", Kind::StrList(1, 1)),
    opt("server_name", Kind::Str),
    opt("server_name_type", Kind::Str),
    req("remote_certificate_tls", Kind::Str),
    opt("control_wrap", Kind::Obj(CONTROL_WRAP)),
];

/// OpenVPN endpoint: `system` must be false and `route_no_pull` true (the server may not set routes), no other server
/// than its own (`servers`), no static key mode.
const OPENVPN: &[Field] = &[
    req("type", Kind::Str),
    req("tag", Kind::Str),
    req("server", Kind::Str),
    req("server_port", Kind::Port),
    req("network", Kind::Str),
    opt("username", Kind::Str),
    opt("password", Kind::Str),
    req("tls", Kind::Obj(TLS_OPENVPN)),
    req("data_ciphers", Kind::StrList(1, 8)),
    opt("data_ciphers_fallback", Kind::Str),
    req("auth", Kind::Str),
    opt("compression", Kind::Str),
    opt("compression_lzo", Kind::Str),
    req("route_no_pull", Kind::Bool),
    req("system", Kind::Bool),
];

/// Data ciphers of OpenVPN lines: authenticated, or AES-CBC with a digest. No 64-bit blocks, no `none`.
const OPENVPN_CIPHERS: [&str; 7] = [
    "AES-256-GCM",
    "AES-192-GCM",
    "AES-128-GCM",
    "CHACHA20-POLY1305",
    "AES-256-CBC",
    "AES-192-CBC",
    "AES-128-CBC",
];

/// The role a node plays in its line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// The node carrying the line's tag; `paired` when the line has a ShadowTLS layer.
    Main { paired: bool },
    /// The ShadowTLS layer of a Shadowsocks line.
    TlsLayer,
}

/// What checking one node found.
#[derive(Debug, Default)]
pub(crate) struct NodeReport {
    pub problems: Vec<String>,
    /// Every address the node dials (its `server`, or each WireGuard peer's `address`), as written.
    pub dialed: Vec<String>,
}

/// Checks a node of a line against its allowlist and the value rules of its protocol. `allow_insecure` is the user's
/// explicit permission for this line to skip the certificate check.
pub(crate) fn check_node(
    node: &Value,
    protocol: &str,
    role: Role,
    line_tag: &str,
    allow_insecure: bool,
) -> NodeReport {
    let mut report = NodeReport::default();
    let who = match role {
        Role::Main { .. } => format!("线路 {line_tag}"),
        Role::TlsLayer => format!("线路 {line_tag} 的 ShadowTLS 层"),
    };
    let Some(obj) = node.as_object() else {
        report.problems.push(format!("{who}：必须是 JSON 对象"));
        return report;
    };
    let (schema, protocol) = match (role, protocol) {
        (Role::TlsLayer, _) => (SHADOWTLS, "shadowtls"),
        (Role::Main { paired: true }, "shadowsocks") => (SHADOWSOCKS_IN_SHADOWTLS, "shadowsocks"),
        (Role::Main { paired: true }, _) => {
            report
                .problems
                .push(format!("{who}：只有 Shadowsocks 能经 ShadowTLS 连接"));
            return report;
        }
        (Role::Main { paired: false }, "shadowsocks") => (SHADOWSOCKS, "shadowsocks"),
        (Role::Main { paired: false }, "vmess") => (VMESS, "vmess"),
        (Role::Main { paired: false }, "vless") => (VLESS, "vless"),
        (Role::Main { paired: false }, "trojan") => (TROJAN, "trojan"),
        (Role::Main { paired: false }, "anytls") => (ANYTLS, "anytls"),
        (Role::Main { paired: false }, "hysteria2") => (HYSTERIA2, "hysteria2"),
        (Role::Main { paired: false }, "tuic") => (TUIC, "tuic"),
        (Role::Main { paired: false }, "wireguard") => (WIREGUARD, "wireguard"),
        (Role::Main { paired: false }, "openvpn-client") => (OPENVPN, "openvpn-client"),
        _ => {
            report
                .problems
                .push(format!("{who}：协议 {protocol} 不受支持"));
            return report;
        }
    };
    let mut p = Checker {
        who: &who,
        problems: &mut report.problems,
    };
    p.object(obj, schema, "");
    let expected_tag = match role {
        Role::Main { .. } => line_tag.to_string(),
        Role::TlsLayer => format!("{line_tag}{TLS_LAYER_SUFFIX}"),
    };
    p.require(
        obj.get("type").and_then(Value::as_str) == Some(protocol),
        format!("type 必须是 {protocol}"),
    );
    p.require(
        obj.get("tag").and_then(Value::as_str) == Some(expected_tag.as_str()),
        format!("tag 必须是 {expected_tag}"),
    );
    if let Some(network) = obj.get("network") {
        if protocol == "openvpn-client" {
            p.require(
                matches!(network.as_str(), Some("udp" | "tcp")),
                "network 只能是 udp 或 tcp",
            );
        } else {
            p.require(network.as_str() == Some("tcp"), "network 只能是 tcp");
        }
    }
    match protocol {
        "shadowsocks" => p.shadowsocks(obj, role == Role::Main { paired: true }, line_tag),
        "shadowtls" => p.shadowtls(obj),
        "vmess" => p.vmess(obj, allow_insecure),
        "vless" => p.vless(obj, allow_insecure),
        "trojan" => p.tls(obj, "Trojan", true, allow_insecure),
        "anytls" => p.tls(obj, "AnyTLS", true, allow_insecure),
        "hysteria2" => p.hysteria2(obj, allow_insecure),
        "tuic" => p.tuic(obj, allow_insecure),
        "wireguard" => p.wireguard(obj),
        "openvpn-client" => p.openvpn(obj),
        _ => {}
    }
    if let Some(transport) = obj.get("transport").and_then(Value::as_object) {
        p.transport_values(transport);
    }
    for key in ["password", "uuid", "private_key"] {
        if obj.contains_key(key) {
            p.require(
                obj.get(key)
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty()),
                format!("{key} 不能为空"),
            );
        }
    }
    if let Some(server) = obj.get("server") {
        let text = server.as_str().unwrap_or_default();
        p.require(
            canonical_ipv4(text).is_some(),
            format!("服务器必须是 IPv4 地址（{text}）"),
        );
        report.dialed.push(text.to_string());
    }
    if let Some(Value::Array(peers)) = obj.get("peers") {
        for peer in peers {
            let text = peer
                .get("address")
                .and_then(Value::as_str)
                .unwrap_or_default();
            p.require(
                canonical_ipv4(text).is_some(),
                format!("对端地址必须是 IPv4 地址（{text}）"),
            );
            report.dialed.push(text.to_string());
        }
    }
    // The node module's own shape check: what passes here is never more than what it can generate.
    if let Err(e) = qz_node::validate_outbound(node) {
        report
            .problems
            .push(format!("{who}：不是线路模块会生成的形状（{e}）"));
    }
    report
}

struct Checker<'a> {
    who: &'a str,
    problems: &'a mut Vec<String>,
}

impl Checker<'_> {
    fn require(&mut self, ok: bool, what: impl AsRef<str>) {
        if !ok {
            self.problems
                .push(format!("{}：{}", self.who, what.as_ref()));
        }
    }

    fn object(&mut self, obj: &Obj, schema: &[Field], path: &str) {
        let here = if path.is_empty() {
            String::new()
        } else {
            format!(" 的 {path}")
        };
        for (key, value) in obj {
            match schema.iter().find(|f| f.name == key) {
                Some(field) => self.kind(value, field.kind, &join(path, key)),
                None if DIAL_FIELDS.contains(&key.as_str())
                    || LEGACY_DIAL_FIELDS.contains(&key.as_str()) =>
                {
                    self.problems.push(format!(
                        "{}{here} 不允许拨号字段 {key}（会改变连接走向）",
                        self.who
                    ))
                }
                None => self
                    .problems
                    .push(format!("{}{here} 不允许字段 {key}", self.who)),
            }
        }
        for field in schema.iter().filter(|f| f.required) {
            if !obj.contains_key(field.name) {
                self.problems
                    .push(format!("{}{here} 缺少字段 {}", self.who, field.name));
            }
        }
    }

    fn kind(&mut self, value: &Value, kind: Kind, path: &str) {
        let ok = match kind {
            Kind::Str => value.is_string(),
            Kind::Bool => value.is_boolean(),
            Kind::Port => value.as_u64().is_some_and(|n| (1..=65535).contains(&n)),
            Kind::Uint(min, max) => value.as_u64().is_some_and(|n| (min..=max).contains(&n)),
            Kind::StrList(min, max) => value
                .as_array()
                .is_some_and(|a| (min..=max).contains(&a.len()) && a.iter().all(Value::is_string)),
            Kind::Headers => value
                .as_object()
                .is_some_and(|h| h.len() == 1 && h.get("Host").is_some_and(Value::is_string)),
            Kind::Reserved => value.as_array().is_some_and(|a| {
                a.len() == 3 && a.iter().all(|b| b.as_u64().is_some_and(|v| v <= 255))
            }),
            // An empty table means the caller checks the object itself (the TLS of VLESS).
            Kind::Obj([]) => value.is_object(),
            Kind::Obj(schema) => match value.as_object() {
                Some(obj) => {
                    self.object(obj, schema, path);
                    true
                }
                None => false,
            },
            Kind::Transport => match value.as_object() {
                Some(obj) => {
                    let schema = match obj.get("type").and_then(Value::as_str) {
                        Some("ws") => Some(TRANSPORT_WS),
                        Some("grpc") => Some(TRANSPORT_GRPC),
                        Some("httpupgrade") => Some(TRANSPORT_HTTPUPGRADE),
                        Some("http") => Some(TRANSPORT_HTTP),
                        _ => None,
                    };
                    match schema {
                        Some(schema) => self.object(obj, schema, path),
                        None => self.problems.push(format!(
                            "{} 的 {path} 类型只能是 ws、grpc、httpupgrade、http",
                            self.who
                        )),
                    }
                    true
                }
                None => false,
            },
            Kind::Peers => match value.as_array() {
                Some(peers) => {
                    for (i, peer) in peers.iter().enumerate() {
                        match peer.as_object() {
                            Some(obj) => self.object(obj, PEER, &format!("{path}[{i}]")),
                            None => self
                                .problems
                                .push(format!("{} 的 {path}[{i}] 必须是 JSON 对象", self.who)),
                        }
                    }
                    true
                }
                None => false,
            },
        };
        if !ok {
            self.problems
                .push(format!("{} 的 {path} 类型不对", self.who));
        }
    }

    fn tls_enabled(obj: &Obj) -> bool {
        matches!(
            obj.get("tls").and_then(|t| t.get("enabled")),
            Some(Value::Bool(true))
        )
    }

    /// The TLS object: enabled, at most one way of checking the certificate, pins and certificates well formed, a known
    /// uTLS fingerprint, and `insecure` only as `true` on a line the user allowed.
    fn tls(&mut self, obj: &Obj, name: &str, required: bool, allow_insecure: bool) {
        let Some(tls) = obj.get("tls").and_then(Value::as_object) else {
            if required {
                self.require(false, format!("{name} 必须启用 TLS"));
            }
            return;
        };
        self.require(Self::tls_enabled(obj), format!("{name} 必须启用 TLS"));
        let verifiers = ["insecure", "certificate_public_key_sha256", "certificate"]
            .iter()
            .filter(|k| tls.contains_key(**k))
            .count();
        self.require(
            verifiers <= 1,
            "TLS 证书校验方式只能有一种（系统证书、公钥指纹、证书、不校验）",
        );
        if let Some(insecure) = tls.get("insecure") {
            self.require(
                allow_insecure && insecure == &Value::Bool(true),
                "不校验证书（insecure）只能用在用户确认过的线路上",
            );
        }
        if let Some(pins) = tls
            .get("certificate_public_key_sha256")
            .and_then(Value::as_array)
        {
            self.require(
                !pins.is_empty()
                    && pins
                        .iter()
                        .all(|p| p.as_str().is_some_and(|s| is_base64_of_len(s, 32))),
                "TLS 公钥指纹必须是 SHA-256 的 base64",
            );
        }
        if let Some(certs) = tls.get("certificate").and_then(Value::as_array) {
            self.require(
                certs
                    .iter()
                    .all(|c| c.as_str().is_some_and(|s| !s.trim().is_empty())),
                "TLS 证书不能为空",
            );
        }
        if let Some(utls) = tls.get("utls") {
            self.utls(utls);
        }
    }

    fn utls(&mut self, utls: &Value) {
        self.require(
            utls.get("enabled") == Some(&Value::Bool(true))
                && utls
                    .get("fingerprint")
                    .and_then(Value::as_str)
                    .is_some_and(|f| UTLS_FINGERPRINTS.contains(&f)),
            "uTLS 必须启用，指纹必须是已知的浏览器",
        );
    }

    fn shadowsocks(&mut self, obj: &Obj, paired: bool, line_tag: &str) {
        let method = obj
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        self.require(
            SS_METHODS.contains(&method),
            "加密方式必须是 Shadowsocks 2022 或 AEAD（不允许 none 和旧式流加密）",
        );
        if paired {
            let layer = format!("{line_tag}{TLS_LAYER_SUFFIX}");
            self.require(
                obj.get("detour").and_then(Value::as_str) == Some(layer.as_str()),
                format!("只能经 {layer} 连接"),
            );
        }
    }

    fn shadowtls(&mut self, obj: &Obj) {
        self.require(Self::tls_enabled(obj), "ShadowTLS 必须启用 TLS");
        let tls = obj.get("tls");
        let name = tls
            .and_then(|t| t.get("server_name"))
            .and_then(Value::as_str);
        self.require(
            name.is_some_and(|n| !n.is_empty()),
            "必须指定握手站点（server_name）",
        );
        if let Some(utls) = tls.and_then(|t| t.get("utls")) {
            self.utls(utls);
        }
    }

    fn vmess(&mut self, obj: &Obj, allow_insecure: bool) {
        let security = obj
            .get("security")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let encrypted = matches!(security, "auto" | "aes-128-gcm" | "chacha20-poly1305");
        let plain_in_tls = security == "none" && Self::tls_enabled(obj);
        self.require(
            encrypted || plain_in_tls,
            "加密方式必须是 auto、aes-128-gcm 或 chacha20-poly1305（none 只能在 TLS 里用）",
        );
        self.tls(obj, "VMess", false, allow_insecure);
    }

    fn vless(&mut self, obj: &Obj, allow_insecure: bool) {
        let reality = obj.get("tls").and_then(|t| t.get("reality")).is_some();
        if let Some(tls) = obj.get("tls").and_then(Value::as_object) {
            let table = if reality { TLS_REALITY } else { TLS };
            self.object(tls, table, "tls");
        }
        if reality {
            self.require(Self::tls_enabled(obj), "VLESS 必须启用 TLS");
            let tls = obj.get("tls");
            let r = tls.and_then(|t| t.get("reality"));
            self.require(
                r.and_then(|r| r.get("enabled")) == Some(&Value::Bool(true))
                    && r.and_then(|r| r.get("public_key"))
                        .and_then(Value::as_str)
                        .is_some_and(|k| !k.is_empty()),
                "REALITY 必须启用并有公钥",
            );
            if let Some(utls) = tls.and_then(|t| t.get("utls")) {
                self.utls(utls);
            }
        } else {
            self.tls(obj, "VLESS", true, allow_insecure);
        }
        if let Some(flow) = obj.get("flow") {
            self.require(
                flow.as_str() == Some("xtls-rprx-vision") && !obj.contains_key("transport"),
                "flow 只能是 xtls-rprx-vision，且不能有传输层",
            );
        }
    }

    fn hysteria2(&mut self, obj: &Obj, allow_insecure: bool) {
        self.tls(obj, "Hysteria2", true, allow_insecure);
        let ports = obj.contains_key("server_ports");
        self.require(
            ports != obj.contains_key("server_port"),
            "server_port 与 server_ports 必须恰好有一个",
        );
        if let Some(ranges) = obj.get("server_ports").and_then(Value::as_array) {
            self.require(
                ranges.iter().all(|r| r.as_str().is_some_and(port_range_ok)),
                "server_ports 每一项必须是“起:止”的端口范围",
            );
        }
        if let Some(interval) = obj.get("hop_interval") {
            self.require(
                ports && interval.as_str().is_some_and(hop_interval_ok),
                "hop_interval 只能和 server_ports 一起出现，取值 5s 到 3600s",
            );
        }
        if let Some(obfs) = obj.get("obfs") {
            self.require(
                matches!(
                    obfs.get("type").and_then(Value::as_str),
                    Some("salamander" | "gecko")
                ) && obfs
                    .get("password")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty()),
                "obfs 只能是 salamander 或 gecko，且要有密码",
            );
        }
    }

    fn tuic(&mut self, obj: &Obj, allow_insecure: bool) {
        self.tls(obj, "TUIC", true, allow_insecure);
        let cc = obj.get("congestion_control").and_then(Value::as_str);
        self.require(
            matches!(cc, Some("cubic" | "new_reno" | "bbr")),
            "congestion_control 只能是 cubic、new_reno、bbr",
        );
        let mode = obj.get("udp_relay_mode").and_then(Value::as_str);
        self.require(
            matches!(mode, Some("native" | "quic")),
            "udp_relay_mode 只能是 native 或 quic",
        );
    }

    fn wireguard(&mut self, obj: &Obj) {
        self.require(
            matches!(obj.get("system"), Some(Value::Bool(false))),
            "system 必须是 false",
        );
        let peers = obj.get("peers").and_then(Value::as_array);
        self.require(peers.is_some_and(|p| p.len() == 1), "只能有一个对端");
        for peer in peers.into_iter().flatten() {
            let allowed: Vec<&str> = peer
                .get("allowed_ips")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let full = ["0.0.0.0/0", "::/0"];
            self.require(
                !allowed.is_empty()
                    && allowed.iter().all(|a| full.contains(a))
                    && allowed
                        .iter()
                        .enumerate()
                        .all(|(i, a)| !allowed.iter().take(i).any(|b| b == a)),
                "对端的 allowed_ips 只能是 0.0.0.0/0 和 ::/0",
            );
        }
    }

    fn openvpn(&mut self, obj: &Obj) {
        self.require(
            obj.get("system") == Some(&Value::Bool(false))
                && obj.get("route_no_pull") == Some(&Value::Bool(true)),
            "system 必须是 false，route_no_pull 必须是 true（路由不由服务器决定）",
        );
        let cipher = |v: &Value| v.as_str().is_some_and(|c| OPENVPN_CIPHERS.contains(&c));
        self.require(
            obj.get("data_ciphers")
                .and_then(Value::as_array)
                .is_some_and(|l| l.iter().all(cipher))
                && obj.get("data_ciphers_fallback").is_none_or(cipher),
            "加密方式只能是 AES-GCM、AES-CBC 或 CHACHA20-POLY1305",
        );
        let tls = obj.get("tls").and_then(Value::as_object);
        let text = |key: &str| {
            tls.and_then(|t| t.get(key))
                .and_then(Value::as_array)
                .and_then(|l| l.first())
                .and_then(Value::as_str)
                .unwrap_or_default()
        };
        self.require(
            text("certificate").contains("-----BEGIN CERTIFICATE-----"),
            "必须有 CA 证书",
        );
        self.require(
            obj.contains_key("username") && obj.contains_key("password")
                || text("client_key").contains("PRIVATE KEY-----"),
            "必须有账号密码或客户端证书",
        );
        self.require(
            matches!(
                tls.and_then(|t| t.get("remote_certificate_tls"))
                    .and_then(Value::as_str),
                Some("server" | "none")
            ),
            "remote_certificate_tls 只能是 server 或 none",
        );
    }

    fn transport_values(&mut self, transport: &Obj) {
        if transport.contains_key("early_data_header_name") {
            self.require(
                transport.contains_key("max_early_data"),
                "early_data_header_name 只能和 max_early_data 一起出现",
            );
        }
        if let Some(path) = transport.get("path") {
            self.require(
                path.as_str().is_some_and(|p| p.starts_with('/')),
                "传输层的 path 必须以 / 开头",
            );
        }
    }
}

fn port_range_ok(text: &str) -> bool {
    let port = |t: &str| -> Option<u16> {
        if t.is_empty()
            || t.len() > 5
            || t.starts_with('0')
            || !t.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        t.parse::<u16>().ok().filter(|v| *v > 0)
    };
    match text.split_once(':') {
        Some((a, b)) => matches!((port(a), port(b)), (Some(x), Some(y)) if x <= y),
        None => false,
    }
}

fn hop_interval_ok(text: &str) -> bool {
    text.strip_suffix('s').is_some_and(|n| {
        !n.is_empty()
            && !n.starts_with('0')
            && n.len() <= 4
            && n.bytes().all(|b| b.is_ascii_digit())
            && n.parse::<u16>().is_ok_and(|v| (5..=3600).contains(&v))
    })
}

fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_string()
    } else {
        format!("{path}.{key}")
    }
}
