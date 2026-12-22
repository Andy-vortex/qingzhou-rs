//! Node → sing-box 1.14 outbound / endpoint JSON.
//!
//! Output contains only allow-listed fields written from the model; nothing from an imported
//! document reaches it verbatim. [`crate::validate`] checks the shape independently.

use std::fmt;
use std::net::IpAddr;

use serde_json::{Map, Value};

use crate::address::{AddressClass, AddressPolicy, AddressVerdict, check_host, check_ip};
use crate::host::{DomainName, Host};
use crate::model::{
    CertVerify, Full, Hysteria2Spec, Node, NodeSpec, RealityOptions, Security, ServerEndpoint,
    SpecError, TlsOptions, Transport, is_tag_like,
};
use crate::openvpn::{OpenVpnSpec, unpack_private_key};

/// Suffix of the auxiliary ShadowTLS outbound a ShadowTLS node's Shadowsocks outbound dials
/// through (the same suffix the previous Windows client used).
pub const SHADOWTLS_LAYER_SUFFIX: &str = "-tls";

/// Longest outbound tag accepted (the ShadowTLS layer appends four more characters).
pub const MAX_TAG_LEN: usize = 48;

/// A sing-box outbound tag chosen by the caller: 1 to 48 characters of `a-z`, `0-9`, `_`, `-`,
/// starting with a letter or digit.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OutboundTag(String);

impl OutboundTag {
    /// Validates a tag.
    pub fn new(tag: &str) -> Result<Self, GenerateError> {
        if is_tag_like(tag, MAX_TAG_LEN) {
            Ok(OutboundTag(tag.to_owned()))
        } else {
            Err(GenerateError::InvalidTag)
        }
    }

    /// The tag text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Tag of the auxiliary ShadowTLS layer.
    pub fn shadowtls_layer(&self) -> String {
        format!("{}{}", self.0, SHADOWTLS_LAYER_SUFFIX)
    }
}

/// Generation options.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GenerateOptions {
    /// The address the service layer resolved the node's domain to; written as the server so the
    /// core dials the address that was checked. Must be `None` for IP-literal servers (or equal to
    /// them).
    pub server_override: Option<IpAddr>,
    /// Server address policy, applied again here.
    pub address_policy: AddressPolicy,
    /// Writes a WireGuard keepalive of 0 ("quiet" mode: a key shared with other devices is not
    /// kept active while another line is selected).
    pub wireguard_quiet: bool,
}

/// The node's server as the configuration refers to it.
///
/// The name is historical: the tunnel once excluded each server from its routes. Nothing is
/// excluded any more (the core's outbound connections are bound to the physical adapter); the type
/// is kept, under its old name, because the configuration builder uses it to find the server
/// address to write and check.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RouteExclusion {
    /// This address (written as `/32` or `/128`).
    Ip(IpAddr),
    /// A domain the service layer still has to resolve (then check each address with
    /// [`crate::check_ip`]).
    Resolve(DomainName),
}

impl RouteExclusion {
    /// The address as a single-address CIDR block (`/32` or `/128`); `None` for a domain.
    pub fn cidr(&self) -> Option<String> {
        match self {
            RouteExclusion::Ip(IpAddr::V4(v4)) => Some(format!("{v4}/32")),
            RouteExclusion::Ip(IpAddr::V6(v6)) => Some(format!("{v6}/128")),
            RouteExclusion::Resolve(_) => None,
        }
    }
}

/// Generated configuration pieces for one node.
#[derive(Clone, PartialEq)]
pub struct GeneratedNode {
    /// Entries for the `outbounds` array (empty for WireGuard and OpenVPN). For ShadowTLS: the Shadowsocks
    /// outbound (the node's tag) followed by its ShadowTLS layer.
    pub outbounds: Vec<Value>,
    /// Entries for the `endpoints` array (WireGuard and OpenVPN).
    pub endpoints: Vec<Value>,
    /// The server (historical name, see [`RouteExclusion`]).
    pub route_exclusion: RouteExclusion,
    /// The node does not verify the server certificate.
    pub skips_certificate_check: bool,
}

impl fmt::Debug for GeneratedNode {
    /// The JSON holds secrets; only its shape is printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedNode")
            .field("outbounds", &self.outbounds.len())
            .field("endpoints", &self.endpoints.len())
            .field("route_exclusion", &self.route_exclusion)
            .field("skips_certificate_check", &self.skips_certificate_check)
            .finish()
    }
}

/// Why generation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GenerateError {
    /// The tag is not valid.
    InvalidTag,
    /// The node breaks a model rule.
    InvalidNode(SpecError),
    /// The server (or the resolved override) is refused by the address policy.
    ServerRejected(AddressClass),
    /// An override was given for an IP-literal server that differs from it.
    OverrideConflict,
    /// The server, or the resolved override, is an IPv6 address (not supported: the tunnel carries
    /// no IPv6).
    Ipv6Server,
    /// The line asks for a user name and password that are not filled in.
    MissingLogin,
}

impl fmt::Display for GenerateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GenerateError::InvalidTag => {
                f.write_str("出站标签只能是 1 到 48 个小写字母、数字、下划线或连字符")
            }
            GenerateError::InvalidNode(e) => write!(f, "线路设置不合法：{e}"),
            GenerateError::ServerRejected(c) => f.write_str(&c.message()),
            GenerateError::OverrideConflict => {
                f.write_str("线路服务器是 IP 地址，不能用解析结果替换")
            }
            GenerateError::MissingLogin => f.write_str("这条线路的账号或密码还没有填"),
            GenerateError::Ipv6Server => f.write_str("暂不支持 IPv6 服务器（轻舟的隧道不走 IPv6）"),
        }
    }
}

fn obj(entries: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in entries {
        m.insert(k.to_owned(), v);
    }
    Value::Object(m)
}

fn s(v: impl Into<String>) -> Value {
    Value::String(v.into())
}

fn n(v: impl Into<u64>) -> Value {
    let v: u64 = v.into();
    Value::Number(v.into())
}

fn yes() -> Value {
    Value::Bool(true)
}

struct Target {
    server: String,
    exclusion: RouteExclusion,
}

fn target(server: &ServerEndpoint, options: &GenerateOptions) -> Result<Target, GenerateError> {
    let reject = |v: AddressVerdict| match v {
        AddressVerdict::Reject(c) => Err(GenerateError::ServerRejected(c)),
        _ => Ok(()),
    };
    if matches!(server.host, Host::Ip(IpAddr::V6(_))) {
        return Err(GenerateError::Ipv6Server);
    }
    reject(check_host(&server.host, &options.address_policy))?;
    match (&server.host, options.server_override) {
        (Host::Ip(ip), None) => Ok(Target {
            server: ip.to_string(),
            exclusion: RouteExclusion::Ip(*ip),
        }),
        (Host::Ip(ip), Some(o)) if *ip == o => Ok(Target {
            server: ip.to_string(),
            exclusion: RouteExclusion::Ip(*ip),
        }),
        (Host::Ip(_), Some(_)) => Err(GenerateError::OverrideConflict),
        (Host::Domain(d), None) => Ok(Target {
            server: d.as_str().to_owned(),
            exclusion: RouteExclusion::Resolve(d.clone()),
        }),
        (Host::Domain(_), Some(IpAddr::V6(_))) => Err(GenerateError::Ipv6Server),
        (Host::Domain(_), Some(o)) => {
            reject(check_ip(o, &options.address_policy))?;
            Ok(Target {
                server: o.to_string(),
                exclusion: RouteExclusion::Ip(o),
            })
        }
    }
}

/// SNI written for a TLS outbound: the configured name, else the server's domain. Written
/// explicitly so a resolved IP override never changes the name checked against the certificate.
fn sni(tls: &TlsOptions, server: &ServerEndpoint) -> Option<String> {
    match (&tls.server_name, &server.host) {
        (Some(h), _) => Some(h.to_config_string()),
        (None, Host::Domain(d)) => Some(d.as_str().to_owned()),
        (None, Host::Ip(_)) => None,
    }
}

fn utls(fingerprint: &str) -> Value {
    obj(vec![("enabled", yes()), ("fingerprint", s(fingerprint))])
}

fn tls_json(tls: &TlsOptions, server: &ServerEndpoint, default_alpn: &[&str]) -> Value {
    let mut e: Vec<(&str, Value)> = vec![("enabled", yes())];
    if let Some(name) = sni(tls, server) {
        e.push(("server_name", s(name)));
    }
    let alpn: Vec<Value> = if tls.alpn.is_empty() {
        default_alpn.iter().map(|a| s(*a)).collect()
    } else {
        tls.alpn.iter().map(|a| s(a.as_str())).collect()
    };
    if !alpn.is_empty() {
        e.push(("alpn", Value::Array(alpn)));
    }
    match &tls.verify {
        CertVerify::System => {}
        CertVerify::PinnedPublicKey(pins) => {
            e.push((
                "certificate_public_key_sha256",
                Value::Array(pins.iter().map(|p| s(p.to_base64())).collect()),
            ));
        }
        CertVerify::Certificate(pem) => {
            e.push(("certificate", Value::Array(vec![s(pem.as_str())])))
        }
        CertVerify::Insecure => e.push(("insecure", yes())),
    }
    if let Some(fp) = tls.fingerprint {
        e.push(("utls", utls(fp.as_str())));
    }
    obj(e)
}

fn reality_json(r: &RealityOptions) -> Value {
    obj(vec![
        ("enabled", yes()),
        ("server_name", s(r.server_name.as_str())),
        ("utls", utls(r.fingerprint.as_str())),
        (
            "reality",
            obj(vec![
                ("enabled", yes()),
                ("public_key", s(r.public_key.to_base64())),
                ("short_id", s(r.short_id.as_str())),
            ]),
        ),
    ])
}

fn security_json(sec: &Security, server: &ServerEndpoint) -> Option<Value> {
    match sec {
        Security::None => None,
        Security::Tls(t) => Some(tls_json(t, server, &[])),
        Security::Reality(r) => Some(reality_json(r)),
    }
}

fn transport_json(t: &Transport) -> Value {
    match t {
        Transport::Ws {
            path,
            host,
            early_data,
        } => {
            let mut e: Vec<(&str, Value)> = vec![("type", s("ws")), ("path", s(path.as_str()))];
            if let Some(h) = host {
                e.push(("headers", obj(vec![("Host", s(h.to_config_string()))])));
            }
            if let Some(ed) = early_data {
                e.push(("max_early_data", n(ed.max_bytes.get())));
                if let Some(name) = &ed.header_name {
                    e.push(("early_data_header_name", s(name.as_str())));
                }
            }
            obj(e)
        }
        Transport::Grpc { service_name } => obj(vec![
            ("type", s("grpc")),
            ("service_name", s(service_name.as_str())),
        ]),
        Transport::HttpUpgrade { path, host } => {
            let mut e: Vec<(&str, Value)> =
                vec![("type", s("httpupgrade")), ("path", s(path.as_str()))];
            if let Some(h) = host {
                e.push(("host", s(h.to_config_string())));
            }
            obj(e)
        }
        Transport::Http { hosts, path } => {
            let mut e: Vec<(&str, Value)> = vec![("type", s("http")), ("path", s(path.as_str()))];
            if !hosts.is_empty() {
                e.push((
                    "host",
                    Value::Array(hosts.iter().map(|h| s(h.to_config_string())).collect()),
                ));
            }
            obj(e)
        }
    }
}

fn head<'a>(kind: &str, tag: &str, t: &Target, port: u16) -> Vec<(&'a str, Value)> {
    vec![
        ("type", s(kind)),
        ("tag", s(tag)),
        ("server", s(t.server.clone())),
        ("server_port", n(port)),
    ]
}

fn hysteria2(h: &Hysteria2Spec<Full>, tag: &str, t: &Target) -> Value {
    let mut e: Vec<(&str, Value)> = vec![
        ("type", s("hysteria2")),
        ("tag", s(tag)),
        ("server", s(t.server.clone())),
    ];
    match &h.hopping {
        None => e.push(("server_port", n(h.server.port.get()))),
        Some(hop) => {
            e.push((
                "server_ports",
                Value::Array(
                    hop.ranges
                        .iter()
                        .map(|r| s(format!("{}:{}", r.start, r.end)))
                        .collect(),
                ),
            ));
            if let Some(secs) = hop.interval_secs {
                e.push(("hop_interval", s(format!("{secs}s"))));
            }
        }
    }
    e.push(("password", s(h.password.expose())));
    if let Some(o) = &h.obfs {
        e.push((
            "obfs",
            obj(vec![
                ("type", s(o.kind.as_str())),
                ("password", s(o.password.expose())),
            ]),
        ));
    }
    // h3 when the source gave no ALPN (what Hysteria2 servers expect; the previous client wrote the same).
    e.push(("tls", tls_json(&h.tls, &h.server, &["h3"])));
    obj(e)
}

/// The sing-box `openvpn-client` endpoint of `o`: its fields exactly as the model has them, dialing
/// `server`. A login that is still to be filled in is written as far as it is known, for keeping
/// the line in a backup; [`generate`] refuses such a line. `None` when a stored key is unreadable.
pub fn openvpn_endpoint(o: &OpenVpnSpec<Full>, tag: &str, server: &str) -> Option<Value> {
    let mut e: Vec<(&str, Value)> = vec![
        ("type", s("openvpn-client")),
        ("tag", s(tag)),
        ("server", s(server)),
        ("server_port", n(o.server.port.get())),
        ("network", s(o.network.as_str())),
    ];
    if let Some(l) = &o.login {
        e.push(("username", s(l.username.as_str())));
        if let Some(p) = &l.password {
            e.push(("password", s(p.expose())));
        }
    }
    let one = |v: &str| Value::Array(vec![s(v)]);
    let mut tls: Vec<(&str, Value)> = vec![("certificate", one(o.ca.as_str()))];
    if let Some(c) = &o.client {
        tls.push(("client_certificate", one(c.certificate.as_str())));
        tls.push(("client_key", one(&unpack_private_key(c.key.expose())?)));
    }
    if let Some(name) = &o.server_name {
        tls.push(("server_name", s(name.value.as_str())));
        tls.push(("server_name_type", s(name.check.as_str())));
    }
    let role = if o.require_server_role {
        "server"
    } else {
        "none"
    };
    tls.push(("remote_certificate_tls", s(role)));
    if let Some(c) = &o.control {
        let key = c.kind.unpack_key(c.key.expose())?;
        let mut wrap = vec![("type", s(c.kind.as_str())), ("key", one(&key))];
        if let Some(d) = c.direction {
            wrap.push(("direction", s(d.as_str())));
        }
        tls.push(("control_wrap", obj(wrap)));
    }
    e.push(("tls", obj(tls)));
    e.push((
        "data_ciphers",
        Value::Array(o.ciphers.iter().map(|c| s(c.as_str())).collect()),
    ));
    if let Some(c) = o.fallback_cipher {
        e.push(("data_ciphers_fallback", s(c.as_str())));
    }
    e.push(("auth", s(o.auth.as_str())));
    if let Some(c) = o.compression {
        let (key, value) = c.field();
        e.push((key, s(value)));
    }
    // Which destinations use the line is decided by Qingzhou's routes, never by what the server
    // pushes, and the core runs the tunnel itself instead of adding a system adapter.
    e.push(("route_no_pull", yes()));
    e.push(("system", Value::Bool(false)));
    Some(obj(e))
}

/// Generates the sing-box entries for `node` under `tag`.
pub fn generate(
    node: &Node,
    tag: &OutboundTag,
    options: &GenerateOptions,
) -> Result<GeneratedNode, GenerateError> {
    let t = target(node.spec.server(), options)?;
    node.spec.check().map_err(GenerateError::InvalidNode)?;
    let tag_s = tag.as_str();
    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    match &node.spec {
        NodeSpec::Shadowsocks(ss) => {
            let mut e = head("shadowsocks", tag_s, &t, ss.server.port.get());
            e.push(("method", s(ss.method.as_str())));
            e.push(("password", s(ss.password.expose())));
            if !ss.udp {
                e.push(("network", s("tcp")));
            }
            outbounds.push(obj(e));
        }
        NodeSpec::ShadowTls(st) => {
            let layer = tag.shadowtls_layer();
            outbounds.push(obj(vec![
                ("type", s("shadowsocks")),
                ("tag", s(tag_s)),
                ("method", s(st.method.as_str())),
                ("password", s(st.ss_password.expose())),
                ("network", s("tcp")),
                ("detour", s(layer.clone())),
            ]));
            let mut e = head("shadowtls", &layer, &t, st.server.port.get());
            e.push(("version", n(3u8)));
            e.push(("password", s(st.password.expose())));
            e.push((
                "tls",
                obj(vec![
                    ("enabled", yes()),
                    ("server_name", s(st.server_name.as_str())),
                    ("utls", utls(st.fingerprint.as_str())),
                ]),
            ));
            outbounds.push(obj(e));
        }
        NodeSpec::Vmess(v) => {
            let mut e = head("vmess", tag_s, &t, v.server.port.get());
            e.push(("uuid", s(v.uuid.to_secret().expose())));
            e.push(("security", s(v.security.as_str())));
            if let Some(tls) = security_json(&v.tls, &v.server) {
                e.push(("tls", tls));
            }
            if let Some(tr) = &v.transport {
                e.push(("transport", transport_json(tr)));
            }
            outbounds.push(obj(e));
        }
        NodeSpec::Vless(v) => {
            let mut e = head("vless", tag_s, &t, v.server.port.get());
            e.push(("uuid", s(v.uuid.to_secret().expose())));
            if v.flow.is_some() {
                e.push(("flow", s("xtls-rprx-vision")));
            }
            if let Some(tls) = security_json(&v.security, &v.server) {
                e.push(("tls", tls));
            }
            if let Some(tr) = &v.transport {
                e.push(("transport", transport_json(tr)));
            }
            outbounds.push(obj(e));
        }
        NodeSpec::Trojan(tr) => {
            let mut e = head("trojan", tag_s, &t, tr.server.port.get());
            e.push(("password", s(tr.password.expose())));
            e.push(("tls", tls_json(&tr.tls, &tr.server, &[])));
            if let Some(x) = &tr.transport {
                e.push(("transport", transport_json(x)));
            }
            outbounds.push(obj(e));
        }
        NodeSpec::AnyTls(a) => {
            let mut e = head("anytls", tag_s, &t, a.server.port.get());
            e.push(("password", s(a.password.expose())));
            e.push(("tls", tls_json(&a.tls, &a.server, &[])));
            outbounds.push(obj(e));
        }
        NodeSpec::Hysteria2(h) => outbounds.push(hysteria2(h, tag_s, &t)),
        NodeSpec::Tuic(u) => {
            let mut e = head("tuic", tag_s, &t, u.server.port.get());
            e.push(("uuid", s(u.uuid.to_secret().expose())));
            e.push(("password", s(u.password.expose())));
            e.push(("congestion_control", s(u.congestion.as_str())));
            e.push(("udp_relay_mode", s(u.udp_relay_mode.as_str())));
            e.push(("tls", tls_json(&u.tls, &u.server, &[])));
            outbounds.push(obj(e));
        }
        NodeSpec::WireGuard(w) => {
            // Which destinations use the line is decided by Qingzhou's routes, never by an imported
            // AllowedIPs: the peer accepts every address of the interface's families.
            let mut allowed = Vec::new();
            if w.local_address.iter().any(|p| p.addr.is_ipv4()) {
                allowed.push(s("0.0.0.0/0"));
            }
            if w.local_address.iter().any(|p| p.addr.is_ipv6()) {
                allowed.push(s("::/0"));
            }
            let keepalive = if options.wireguard_quiet {
                0
            } else {
                w.keepalive_secs
            };
            let mut peer: Vec<(&str, Value)> = vec![
                ("address", s(t.server.clone())),
                ("port", n(w.server.port.get())),
                ("public_key", s(w.peer_public_key.to_base64())),
                ("allowed_ips", Value::Array(allowed)),
                ("persistent_keepalive_interval", n(keepalive)),
            ];
            if let Some(psk) = &w.pre_shared_key {
                peer.push(("pre_shared_key", s(psk.expose())));
            }
            if let Some(r) = w.reserved {
                peer.push(("reserved", Value::Array(r.iter().map(|b| n(*b)).collect())));
            }
            endpoints.push(obj(vec![
                ("type", s("wireguard")),
                ("tag", s(tag_s)),
                ("system", Value::Bool(false)),
                ("mtu", n(w.mtu)),
                (
                    "address",
                    Value::Array(w.local_address.iter().map(|p| s(p.to_string())).collect()),
                ),
                ("private_key", s(w.private_key.expose())),
                ("peers", Value::Array(vec![obj(peer)])),
            ]));
        }
        NodeSpec::OpenVpn(o) => {
            if o.missing_login() {
                return Err(GenerateError::MissingLogin);
            }
            endpoints.push(
                openvpn_endpoint(o, tag_s, &t.server)
                    .ok_or_else(|| GenerateError::InvalidNode(SpecError::unreadable()))?,
            );
        }
    }
    Ok(GeneratedNode {
        outbounds,
        endpoints,
        route_exclusion: t.exclusion,
        skips_certificate_check: node.skips_certificate_check(),
    })
}

/// Regenerates `node` and checks that `generated` is exactly that output. The strongest check the
/// service layer can run before handing a configuration to the core.
pub fn matches_node(
    node: &Node,
    tag: &OutboundTag,
    options: &GenerateOptions,
    generated: &GeneratedNode,
) -> bool {
    generate(node, tag, options).is_ok_and(|fresh| fresh == *generated)
}
