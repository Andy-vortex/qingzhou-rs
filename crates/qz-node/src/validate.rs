//! Independent allow-list check of generated outbounds and endpoints.
//!
//! [`validate_outbound`] accepts a JSON object only if it has a shape [`crate::generate`] can
//! produce: a known type, exactly the allowed keys (no extra key at any level), and values of the
//! right type and range. It is written separately from the generator so that a mistake in one is
//! caught by the other.

use std::fmt;

use serde_json::{Map, Value};

use crate::generate::{GeneratedNode, MAX_TAG_LEN, SHADOWTLS_LAYER_SUFFIX};
use crate::host::Host;
use crate::limits::{
    MAX_FIELD_BYTES, MAX_LIST_ITEMS, MAX_OPENVPN_CIPHERS, MAX_OPENVPN_KEY_BYTES, MAX_PORT_RANGES,
};
use crate::model::{
    Alpn, Fingerprint, HeaderName, HttpPath, IpPrefix, PemCertificate, RealityPublicKey,
    ServiceName, ShortId, SpkiPin, SsMethod, UserId, WgPublicKey, is_tag_like,
};

/// A shape violation: where and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShapeError {
    /// JSON path, e.g. `tls.utls.fingerprint`.
    pub path: String,
    /// Reason.
    pub reason: &'static str,
}

impl fmt::Display for ShapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.reason)
    }
}

type R = Result<(), ShapeError>;

struct Ck<'a> {
    map: &'a Map<String, Value>,
    path: String,
}

fn err(path: &str, reason: &'static str) -> ShapeError {
    ShapeError {
        path: path.to_owned(),
        reason,
    }
}

impl<'a> Ck<'a> {
    fn of(v: &'a Value, path: &str) -> Result<Self, ShapeError> {
        match v {
            Value::Object(map) => Ok(Ck {
                map,
                path: path.to_owned(),
            }),
            _ => Err(err(path, "应为对象")),
        }
    }

    fn p(&self, key: &str) -> String {
        if self.path.is_empty() {
            key.to_owned()
        } else {
            format!("{}.{}", self.path, key)
        }
    }

    /// Every key is in `required` or `optional`, and every `required` key is present.
    fn keys(&self, required: &[&str], optional: &[&str]) -> R {
        for k in self.map.keys() {
            if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
                return Err(err(&self.p(k), "不允许的字段"));
            }
        }
        for k in required {
            if !self.map.contains_key(*k) {
                return Err(err(&self.p(k), "缺少必需字段"));
            }
        }
        Ok(())
    }

    fn get(&self, key: &str) -> Option<&'a Value> {
        self.map.get(key)
    }

    fn str(&self, key: &str) -> Result<&'a str, ShapeError> {
        match self.get(key) {
            Some(Value::String(s)) => Ok(s),
            _ => Err(err(&self.p(key), "应为字符串")),
        }
    }

    fn uint(&self, key: &str, min: u64, max: u64) -> Result<u64, ShapeError> {
        match self.get(key).and_then(Value::as_u64) {
            Some(v) if (min..=max).contains(&v) => Ok(v),
            _ => Err(err(&self.p(key), "数值不在允许范围内")),
        }
    }

    fn is_true(&self, key: &str) -> R {
        match self.get(key) {
            Some(Value::Bool(true)) => Ok(()),
            _ => Err(err(&self.p(key), "必须为 true")),
        }
    }

    fn eq(&self, key: &str, expected: &str) -> R {
        if self.str(key)? == expected {
            Ok(())
        } else {
            Err(err(&self.p(key), "取值不对"))
        }
    }

    fn one_of(&self, key: &str, allowed: &[&str]) -> R {
        if allowed.contains(&self.str(key)?) {
            Ok(())
        } else {
            Err(err(&self.p(key), "取值不在允许范围内"))
        }
    }

    fn check(&self, key: &str, ok: impl Fn(&str) -> bool) -> R {
        if ok(self.str(key)?) {
            Ok(())
        } else {
            Err(err(&self.p(key), "格式不对"))
        }
    }

    fn list(&self, key: &str, min: usize, max: usize) -> Result<&'a [Value], ShapeError> {
        match self.get(key) {
            Some(Value::Array(a)) if (min..=max).contains(&a.len()) => Ok(a),
            _ => Err(err(&self.p(key), "应为长度合适的数组")),
        }
    }

    fn str_list(&self, key: &str, min: usize, max: usize, ok: impl Fn(&str) -> bool) -> R {
        for item in self.list(key, min, max)? {
            match item {
                Value::String(s) if ok(s) => {}
                _ => return Err(err(&self.p(key), "数组元素格式不对")),
            }
        }
        Ok(())
    }

    fn child(&self, key: &str) -> Result<Ck<'a>, ShapeError> {
        match self.get(key) {
            Some(v) => Ck::of(v, &self.p(key)),
            None => Err(err(&self.p(key), "缺少必需字段")),
        }
    }
}

fn secret_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_FIELD_BYTES && !s.chars().any(char::is_control)
}

fn host_ok(s: &str) -> bool {
    Host::try_from(s.to_owned()).is_ok()
}

/// A server address: a canonical domain or IPv4 literal (IPv6 servers are not supported).
fn server_host_ok(s: &str) -> bool {
    matches!(
        Host::try_from(s.to_owned()),
        Ok(Host::Domain(_) | Host::Ip(std::net::IpAddr::V4(_)))
    )
}

fn tag_ok(s: &str) -> bool {
    is_tag_like(s, MAX_TAG_LEN)
}

fn uuid_ok(s: &str) -> bool {
    UserId::parse(s).is_some_and(|u| u.to_secret().expose() == s)
}

fn key32_ok(s: &str) -> bool {
    WgPublicKey::try_from(s.to_owned()).is_ok()
}

fn method_ok(s: &str) -> bool {
    SsMethod::ALL.iter().any(|m| m.as_str() == s)
}

fn fingerprint_ok(s: &str) -> bool {
    Fingerprint::ALL.iter().any(|f| f.as_str() == s)
}

fn utls(c: &Ck<'_>) -> R {
    c.keys(&["enabled", "fingerprint"], &[])?;
    c.is_true("enabled")?;
    c.check("fingerprint", fingerprint_ok)
}

/// TLS object of vmess / vless / trojan / anytls / hysteria2 / tuic.
fn tls(c: &Ck<'_>, allow_utls: bool, allow_reality: bool) -> R {
    c.is_true("enabled")?;
    if c.get("reality").is_some() {
        if !allow_reality {
            return Err(err(&c.p("reality"), "这个协议不允许 REALITY"));
        }
        c.keys(&["enabled", "server_name", "utls", "reality"], &[])?;
        c.check("server_name", |s| {
            matches!(Host::try_from(s.to_owned()), Ok(Host::Domain(_)))
        })?;
        utls(&c.child("utls")?)?;
        let r = c.child("reality")?;
        r.keys(&["enabled", "public_key", "short_id"], &[])?;
        r.is_true("enabled")?;
        r.check("public_key", |s| {
            RealityPublicKey::try_from(s.to_owned()).is_ok()
        })?;
        return r.check("short_id", |s| ShortId::try_from(s.to_owned()).is_ok());
    }
    let mut optional = vec![
        "server_name",
        "alpn",
        "insecure",
        "certificate_public_key_sha256",
        "certificate",
    ];
    if allow_utls {
        optional.push("utls");
    }
    c.keys(&["enabled"], &optional)?;
    if c.get("server_name").is_some() {
        c.check("server_name", host_ok)?;
    }
    if c.get("alpn").is_some() {
        c.str_list("alpn", 1, MAX_LIST_ITEMS, |s| {
            Alpn::try_from(s.to_owned()).is_ok_and(|a| a.as_str() == s)
        })?;
    }
    let verifiers = ["insecure", "certificate_public_key_sha256", "certificate"]
        .iter()
        .filter(|k| c.get(k).is_some())
        .count();
    if verifiers > 1 {
        return Err(err(&c.path, "证书校验方式只能有一种"));
    }
    if c.get("insecure").is_some() {
        c.is_true("insecure")?;
    }
    if c.get("certificate_public_key_sha256").is_some() {
        c.str_list("certificate_public_key_sha256", 1, MAX_LIST_ITEMS, |s| {
            SpkiPin::try_from(s.to_owned()).is_ok()
        })?;
    }
    if c.get("certificate").is_some() {
        c.str_list("certificate", 1, 1, |s| {
            PemCertificate::try_from(s.to_owned()).is_ok()
        })?;
    }
    if c.get("utls").is_some() {
        utls(&c.child("utls")?)?;
    }
    Ok(())
}

fn transport(c: &Ck<'_>) -> R {
    match c.str("type")? {
        "ws" => {
            c.keys(
                &["type", "path"],
                &["headers", "max_early_data", "early_data_header_name"],
            )?;
            c.check("path", |s| HttpPath::try_from(s.to_owned()).is_ok())?;
            if c.get("headers").is_some() {
                let h = c.child("headers")?;
                h.keys(&["Host"], &[])?;
                h.check("Host", host_ok)?;
            }
            if c.get("max_early_data").is_some() {
                c.uint("max_early_data", 1, 65535)?;
            }
            if c.get("early_data_header_name").is_some() {
                if c.get("max_early_data").is_none() {
                    return Err(err(
                        &c.p("early_data_header_name"),
                        "没有 max_early_data 时不应出现",
                    ));
                }
                c.check("early_data_header_name", |s| {
                    HeaderName::try_from(s.to_owned()).is_ok()
                })?;
            }
            Ok(())
        }
        "grpc" => {
            c.keys(&["type", "service_name"], &[])?;
            c.check("service_name", |s| {
                ServiceName::try_from(s.to_owned()).is_ok()
            })
        }
        "httpupgrade" => {
            c.keys(&["type", "path"], &["host"])?;
            c.check("path", |s| HttpPath::try_from(s.to_owned()).is_ok())?;
            if c.get("host").is_some() {
                c.check("host", host_ok)?;
            }
            Ok(())
        }
        "http" => {
            c.keys(&["type", "path"], &["host"])?;
            c.check("path", |s| HttpPath::try_from(s.to_owned()).is_ok())?;
            if c.get("host").is_some() {
                c.str_list("host", 1, MAX_LIST_ITEMS, host_ok)?;
            }
            Ok(())
        }
        _ => Err(err(&c.p("type"), "不支持的传输类型")),
    }
}

fn server(c: &Ck<'_>) -> R {
    c.check("server", server_host_ok)?;
    c.uint("server_port", 1, 65535).map(|_| ())
}

fn port_range_ok(s: &str) -> bool {
    let Some((a, b)) = s.split_once(':') else {
        return false;
    };
    let p = |t: &str| -> Option<u16> {
        if t.is_empty()
            || t.len() > 5
            || !t.bytes().all(|x| x.is_ascii_digit())
            || t.starts_with('0')
        {
            return None;
        }
        t.parse::<u16>().ok().filter(|v| *v > 0)
    };
    matches!((p(a), p(b)), (Some(x), Some(y)) if x <= y)
}

fn hop_interval_ok(s: &str) -> bool {
    s.strip_suffix('s').is_some_and(|n| {
        !n.is_empty()
            && !n.starts_with('0')
            && n.bytes().all(|b| b.is_ascii_digit())
            && n.len() <= 4
            && n.parse::<u16>().is_ok_and(|v| (5..=3600).contains(&v))
    })
}

/// Checks one generated outbound or endpoint object.
pub fn validate_outbound(value: &Value) -> R {
    let c = Ck::of(value, "")?;
    // The ShadowTLS layer's tag is a node tag plus the suffix.
    let layer = c.get("type").and_then(Value::as_str) == Some("shadowtls");
    c.check("tag", |t| {
        if layer {
            t.strip_suffix(SHADOWTLS_LAYER_SUFFIX).is_some_and(tag_ok)
        } else {
            tag_ok(t)
        }
    })?;
    match c.str("type")? {
        "shadowsocks" => {
            if c.get("detour").is_some() {
                // Inner layer of a ShadowTLS node: no server of its own, TCP only, dials the layer.
                c.keys(
                    &["type", "tag", "method", "password", "network", "detour"],
                    &[],
                )?;
                c.eq("network", "tcp")?;
                let tag = c.str("tag")?;
                if c.str("detour")? != format!("{tag}{SHADOWTLS_LAYER_SUFFIX}") {
                    return Err(err("detour", "只能指向本线路的 ShadowTLS 层"));
                }
            } else {
                c.keys(
                    &["type", "tag", "server", "server_port", "method", "password"],
                    &["network"],
                )?;
                server(&c)?;
                if c.get("network").is_some() {
                    c.eq("network", "tcp")?;
                }
            }
            c.check("method", method_ok)?;
            c.check("password", secret_ok)
        }
        "shadowtls" => {
            c.keys(
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "version",
                    "password",
                    "tls",
                ],
                &[],
            )?;
            if !c.str("tag")?.ends_with(SHADOWTLS_LAYER_SUFFIX) {
                return Err(err("tag", "ShadowTLS 层的标签必须以 -tls 结尾"));
            }
            server(&c)?;
            c.uint("version", 3, 3)?;
            c.check("password", secret_ok)?;
            let t = c.child("tls")?;
            t.keys(&["enabled", "server_name", "utls"], &[])?;
            t.is_true("enabled")?;
            t.check("server_name", |s| {
                matches!(Host::try_from(s.to_owned()), Ok(Host::Domain(_)))
            })?;
            utls(&t.child("utls")?)
        }
        "vmess" => {
            c.keys(
                &["type", "tag", "server", "server_port", "uuid", "security"],
                &["tls", "transport"],
            )?;
            server(&c)?;
            c.check("uuid", uuid_ok)?;
            c.one_of(
                "security",
                &["auto", "aes-128-gcm", "chacha20-poly1305", "none"],
            )?;
            if c.get("tls").is_some() {
                tls(&c.child("tls")?, true, false)?;
            } else if c.str("security")? == "none" {
                return Err(err("security", "不加密又没有 TLS"));
            }
            if c.get("transport").is_some() {
                transport(&c.child("transport")?)?;
            }
            Ok(())
        }
        "vless" => {
            c.keys(
                &["type", "tag", "server", "server_port", "uuid", "tls"],
                &["flow", "transport"],
            )?;
            server(&c)?;
            c.check("uuid", uuid_ok)?;
            if c.get("flow").is_some() {
                c.eq("flow", "xtls-rprx-vision")?;
                if c.get("tls").is_none() || c.get("transport").is_some() {
                    return Err(err("flow", "Vision 需要 TLS 且不能有传输层"));
                }
            }
            if c.get("tls").is_some() {
                tls(&c.child("tls")?, true, true)?;
            }
            if c.get("transport").is_some() {
                transport(&c.child("transport")?)?;
            }
            Ok(())
        }
        "trojan" => {
            c.keys(
                &["type", "tag", "server", "server_port", "password", "tls"],
                &["transport"],
            )?;
            server(&c)?;
            c.check("password", secret_ok)?;
            tls(&c.child("tls")?, true, false)?;
            if c.get("transport").is_some() {
                transport(&c.child("transport")?)?;
            }
            Ok(())
        }
        "anytls" => {
            c.keys(
                &["type", "tag", "server", "server_port", "password", "tls"],
                &[],
            )?;
            server(&c)?;
            c.check("password", secret_ok)?;
            tls(&c.child("tls")?, true, false)
        }
        "hysteria2" => {
            if c.get("server_ports").is_some() {
                c.keys(
                    &["type", "tag", "server", "server_ports", "password", "tls"],
                    &["hop_interval", "obfs"],
                )?;
                c.str_list("server_ports", 1, MAX_PORT_RANGES, port_range_ok)?;
                if c.get("hop_interval").is_some() {
                    c.check("hop_interval", hop_interval_ok)?;
                }
                c.check("server", server_host_ok)?;
            } else {
                c.keys(
                    &["type", "tag", "server", "server_port", "password", "tls"],
                    &["obfs"],
                )?;
                server(&c)?;
            }
            c.check("password", secret_ok)?;
            if c.get("obfs").is_some() {
                let o = c.child("obfs")?;
                o.keys(&["type", "password"], &[])?;
                o.one_of("type", &["salamander", "gecko"])?;
                o.check("password", secret_ok)?;
            }
            tls(&c.child("tls")?, false, false)
        }
        "tuic" => {
            c.keys(
                &[
                    "type",
                    "tag",
                    "server",
                    "server_port",
                    "uuid",
                    "password",
                    "congestion_control",
                    "udp_relay_mode",
                    "tls",
                ],
                &[],
            )?;
            server(&c)?;
            c.check("uuid", uuid_ok)?;
            c.check("password", secret_ok)?;
            c.one_of("congestion_control", &["cubic", "new_reno", "bbr"])?;
            c.one_of("udp_relay_mode", &["native", "quic"])?;
            tls(&c.child("tls")?, false, false)
        }
        "wireguard" => {
            c.keys(
                &[
                    "type",
                    "tag",
                    "system",
                    "mtu",
                    "address",
                    "private_key",
                    "peers",
                ],
                &[],
            )?;
            if c.get("system") != Some(&Value::Bool(false)) {
                return Err(err("system", "必须为 false"));
            }
            c.uint("mtu", 1280, 1500)?;
            c.str_list("address", 1, MAX_LIST_ITEMS, |s| {
                IpPrefix::try_from(s.to_owned()).is_ok()
            })?;
            c.check("private_key", key32_ok_any)?;
            let peers = c.list("peers", 1, 1)?;
            let peer = Ck::of(peers.first().unwrap_or(&Value::Null), "peers[0]")?;
            peer.keys(
                &[
                    "address",
                    "port",
                    "public_key",
                    "allowed_ips",
                    "persistent_keepalive_interval",
                ],
                &["pre_shared_key", "reserved"],
            )?;
            peer.check("address", server_host_ok)?;
            peer.uint("port", 1, 65535)?;
            peer.check("public_key", key32_ok)?;
            peer.uint("persistent_keepalive_interval", 0, 600)?;
            let allowed = peer.list("allowed_ips", 1, 2)?;
            let full = ["0.0.0.0/0", "::/0"];
            let mut seen = Vec::new();
            for a in allowed {
                match a.as_str() {
                    Some(s) if full.contains(&s) && !seen.contains(&s) => seen.push(s),
                    _ => return Err(err("peers[0].allowed_ips", "只允许 0.0.0.0/0 和 ::/0")),
                }
            }
            if peer.get("pre_shared_key").is_some() {
                peer.check("pre_shared_key", key32_ok_any)?;
            }
            if peer.get("reserved").is_some() {
                let r = peer.list("reserved", 3, 3)?;
                if !r.iter().all(|b| b.as_u64().is_some_and(|v| v <= 255)) {
                    return Err(err("peers[0].reserved", "应为 3 个 0 到 255 的整数"));
                }
            }
            Ok(())
        }
        "openvpn-client" => openvpn(&c),
        _ => Err(err("type", "不是本模块会生成的类型")),
    }
}

/// One PEM block with one of `labels`, its body in lines of `ok` characters.
fn block_ok(s: &str, labels: &[&str], ok: impl Fn(u8) -> bool) -> bool {
    let lines: Vec<&str> = s.split('\n').collect();
    let [first, body @ .., last] = lines.as_slice() else {
        return false;
    };
    // Packed keys lose their line breaks and gain them again here.
    s.len() <= MAX_OPENVPN_KEY_BYTES + MAX_OPENVPN_KEY_BYTES / 8
        && labels.iter().any(|l| {
            *first == format!("-----BEGIN {l}-----") && *last == format!("-----END {l}-----")
        })
        && !body.is_empty()
        && body
            .iter()
            .all(|l| (1..=64).contains(&l.len()) && l.bytes().all(&ok))
}

fn base64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
}

fn private_key_ok(s: &str) -> bool {
    block_ok(
        s,
        &["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"],
        base64_char,
    )
}

fn static_key_ok(s: &str) -> bool {
    block_ok(
        s,
        &["OpenVPN Static key V1"],
        |b| matches!(b, b'0'..=b'9' | b'a'..=b'f'),
    ) && s.lines().count() == 18
}

fn cipher_ok(s: &str) -> bool {
    matches!(
        s,
        "AES-256-GCM"
            | "AES-192-GCM"
            | "AES-128-GCM"
            | "CHACHA20-POLY1305"
            | "AES-256-CBC"
            | "AES-192-CBC"
            | "AES-128-CBC"
    )
}

/// The two keys are both present or both absent.
fn together(c: &Ck<'_>, a: &str, b: &str) -> Result<bool, ShapeError> {
    match (c.get(a).is_some(), c.get(b).is_some()) {
        (true, true) => Ok(true),
        (false, false) => Ok(false),
        (true, false) => Err(err(&c.p(b), "缺少必需字段")),
        (false, true) => Err(err(&c.p(a), "缺少必需字段")),
    }
}

fn openvpn(c: &Ck<'_>) -> R {
    c.keys(
        &[
            "type",
            "tag",
            "server",
            "server_port",
            "network",
            "tls",
            "data_ciphers",
            "auth",
            "route_no_pull",
            "system",
        ],
        &[
            "username",
            "password",
            "data_ciphers_fallback",
            "compression",
            "compression_lzo",
        ],
    )?;
    server(c)?;
    c.one_of("network", &["udp", "tcp"])?;
    let login = together(c, "username", "password")?;
    if login {
        c.check("username", |s| secret_ok(s) && s.len() <= 256)?;
        c.check("password", secret_ok)?;
    }
    c.str_list("data_ciphers", 1, MAX_OPENVPN_CIPHERS, cipher_ok)?;
    if c.get("data_ciphers_fallback").is_some() {
        c.check("data_ciphers_fallback", cipher_ok)?;
    }
    c.one_of("auth", &["SHA1", "SHA224", "SHA256", "SHA384", "SHA512"])?;
    match (c.get("compression"), c.get("compression_lzo")) {
        (None, None) => {}
        (Some(_), None) => c.one_of("compression", &["stub", "stub-v2", "lz4", "lz4-v2"])?,
        (None, Some(_)) => c.one_of("compression_lzo", &["no", "asym"])?,
        (Some(_), Some(_)) => return Err(err("compression", "压缩方式只能有一种")),
    }
    c.is_true("route_no_pull")?;
    if c.get("system") != Some(&Value::Bool(false)) {
        return Err(err("system", "必须为 false"));
    }
    let t = c.child("tls")?;
    t.keys(
        &["certificate", "remote_certificate_tls"],
        &[
            "client_certificate",
            "client_key",
            "server_name",
            "server_name_type",
            "control_wrap",
        ],
    )?;
    let pem_ok = |s: &str| PemCertificate::try_from(s.to_owned()).is_ok();
    t.str_list("certificate", 1, 1, pem_ok)?;
    t.one_of("remote_certificate_tls", &["server", "none"])?;
    if together(&t, "client_certificate", "client_key")? {
        t.str_list("client_certificate", 1, 1, pem_ok)?;
        t.str_list("client_key", 1, 1, private_key_ok)?;
    } else if !login {
        return Err(err(
            "tls.client_certificate",
            "没有账号密码时必须有客户端证书",
        ));
    }
    if together(&t, "server_name", "server_name_type")? {
        t.check("server_name", |s| secret_ok(s) && s.len() <= 256)?;
        t.one_of("server_name_type", &["subject", "name", "name-prefix"])?;
    }
    if t.get("control_wrap").is_some() {
        let w = t.child("control_wrap")?;
        w.keys(&["type", "key"], &["direction"])?;
        match w.str("type")? {
            "tls_auth" => {
                if w.get("direction").is_some() {
                    w.one_of("direction", &["server", "client"])?;
                }
                w.str_list("key", 1, 1, static_key_ok)?;
            }
            kind @ ("tls_crypt" | "tls_crypt_v2") => {
                if w.get("direction").is_some() {
                    return Err(err(&w.p("direction"), "只有 tls_auth 能有方向"));
                }
                if kind == "tls_crypt" {
                    w.str_list("key", 1, 1, static_key_ok)?;
                } else {
                    w.str_list("key", 1, 1, |s| {
                        block_ok(s, &["OpenVPN tls-crypt-v2 client key"], base64_char)
                    })?;
                }
            }
            _ => return Err(err(&w.p("type"), "取值不在允许范围内")),
        }
    }
    Ok(())
}

/// Types that go into `endpoints` instead of `outbounds`.
fn is_endpoint(v: &Value) -> bool {
    matches!(
        v.get("type").and_then(Value::as_str),
        Some("wireguard" | "openvpn-client")
    )
}

/// A 32-byte key in canonical standard base64 (private and pre-shared keys are not public, but
/// have the same form).
fn key32_ok_any(s: &str) -> bool {
    key32_ok(s)
}

/// Checks a whole [`GeneratedNode`]: every object passes [`validate_outbound`], WireGuard and
/// OpenVPN are only in `endpoints` and everything else only in `outbounds`, and a ShadowTLS node is exactly its
/// Shadowsocks outbound followed by the layer it dials.
pub fn validate_generated(g: &GeneratedNode) -> R {
    for v in &g.outbounds {
        validate_outbound(v)?;
        if is_endpoint(v) {
            return Err(err("outbounds", "WireGuard 和 OpenVPN 只能在 endpoints 里"));
        }
    }
    for v in &g.endpoints {
        validate_outbound(v)?;
        if !is_endpoint(v) {
            return Err(err("endpoints", "endpoints 里只能有 WireGuard 和 OpenVPN"));
        }
    }
    match (g.outbounds.as_slice(), g.endpoints.as_slice()) {
        ([], [_]) => Ok(()),
        ([single], []) => {
            let t = single.get("type").and_then(Value::as_str);
            if t == Some("shadowtls") || single.get("detour").is_some() {
                Err(err("outbounds", "ShadowTLS 层和内层必须成对出现"))
            } else {
                Ok(())
            }
        }
        ([inner, layer], []) => {
            let detour = inner.get("detour").and_then(Value::as_str);
            let layer_tag = layer.get("tag").and_then(Value::as_str);
            if layer.get("type").and_then(Value::as_str) == Some("shadowtls")
                && detour.is_some()
                && detour == layer_tag
            {
                Ok(())
            } else {
                Err(err(
                    "outbounds",
                    "两个出站只能是 Shadowsocks 内层加它的 ShadowTLS 层",
                ))
            }
        }
        _ => Err(err("", "出站数量不对")),
    }
}
