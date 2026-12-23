//! A line's parameters in both directions: a [`qz_node::Node`] written as sing-box objects that
//! the ordinary import reads back into the same node, and a backup line read into a node draft
//! through that import.
//!
//! The writer is not [`qz_node::generate`]: the generator writes what the core needs (a resolved
//! server, the default ALPN `h3` of Hysteria2, no `server_port` when Hysteria2 hops ports), which
//! the importer would read back as a slightly different node. This writer writes exactly the
//! model's fields, in the shapes the importer reads.

use qz_node::{
    CertVerify, FailureKind, ImportEntry, ImportOptions, InsecurePolicy, Node, NodeDraft, NodeSpec,
    Origin, Security, TlsOptions, Transport,
};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::content::{BackupLine, LineBody, LineOrigin, wipe_value};
use crate::error::FieldError;
use crate::limits::{MAX_LINE_PARAMS_BYTES, MAX_LINK_BYTES};

/// Suffix of the ShadowTLS object's tag (the same as the generator's).
const SHADOWTLS_SUFFIX: &str = qz_node::SHADOWTLS_LAYER_SUFFIX;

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
    Value::Number(v.into().into())
}

fn yes() -> Value {
    Value::Bool(true)
}

fn utls(fingerprint: qz_node::Fingerprint) -> Value {
    obj(vec![
        ("enabled", yes()),
        ("fingerprint", s(fingerprint.as_str())),
    ])
}

/// Longest item of a text list the importer reads (`qz_node::limits::MAX_FIELD_BYTES`), and the
/// most items it reads.
const LIST_ITEM_BYTES: usize = qz_node::limits::MAX_FIELD_BYTES;
const LIST_ITEMS: usize = 64;
/// Longest single text the importer reads where a list is also accepted.
const SINGLE_TEXT_BYTES: usize = 4 * qz_node::limits::MAX_FIELD_BYTES;

/// A PEM text as sing-box's `certificate` line array. The importer joins the items with line
/// breaks and reads items of at most 1024 bytes, so consecutive lines are packed into items of
/// at most that size; joining them gives the same text. A text with a single line longer than
/// that is written as one string (read up to 4 KiB).
fn certificate_json(pem: &str) -> Value {
    let mut items: Vec<String> = Vec::new();
    for line in pem.split('\n') {
        if line.len() > LIST_ITEM_BYTES {
            return s(pem);
        }
        match items.last_mut() {
            Some(last) if last.len() + 1 + line.len() <= LIST_ITEM_BYTES => {
                last.push('\n');
                last.push_str(line);
            }
            _ => items.push(line.to_owned()),
        }
    }
    if items.len() > LIST_ITEMS && pem.len() <= SINGLE_TEXT_BYTES {
        return s(pem);
    }
    Value::Array(items.into_iter().map(Value::String).collect())
}

fn tls_json(tls: &TlsOptions) -> Value {
    let mut e: Vec<(&str, Value)> = vec![("enabled", yes())];
    if let Some(name) = &tls.server_name {
        e.push(("server_name", s(name.to_config_string())));
    }
    if !tls.alpn.is_empty() {
        e.push((
            "alpn",
            Value::Array(tls.alpn.iter().map(|a| s(a.as_str())).collect()),
        ));
    }
    match &tls.verify {
        CertVerify::System => {}
        CertVerify::PinnedPublicKey(pins) => e.push((
            "certificate_public_key_sha256",
            Value::Array(pins.iter().map(|p| s(p.to_base64())).collect()),
        )),
        CertVerify::Certificate(pem) => e.push(("certificate", certificate_json(pem.as_str()))),
        CertVerify::Insecure => e.push(("insecure", yes())),
    }
    if let Some(fp) = tls.fingerprint {
        e.push(("utls", utls(fp)));
    }
    obj(e)
}

fn security_json(security: &Security) -> Option<Value> {
    match security {
        Security::None => None,
        Security::Tls(t) => Some(tls_json(t)),
        Security::Reality(r) => Some(obj(vec![
            ("enabled", yes()),
            ("server_name", s(r.server_name.as_str())),
            ("utls", utls(r.fingerprint)),
            (
                "reality",
                obj(vec![
                    ("enabled", yes()),
                    ("public_key", s(r.public_key.to_base64())),
                    ("short_id", s(r.short_id.as_str())),
                ]),
            ),
        ])),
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

fn head(kind: &str, tag: &str, server: &qz_node::ServerEndpoint) -> Vec<(&'static str, Value)> {
    vec![
        ("type", s(kind)),
        ("tag", s(tag)),
        ("server", s(server.host.to_config_string())),
        ("server_port", n(server.port.get())),
    ]
}

/// Writes a node's parameters (with its secrets) as sing-box objects: [`LineBody::Config`] for
/// ShadowTLS (a fragment whose `outbounds` hold the Shadowsocks object and the ShadowTLS object
/// it dials through),
/// [`LineBody::Outbound`] for everything else. The tag is the display name. Reading the result
/// with [`draft_from_line`] gives back the same node (`tests/lines.rs` checks every protocol).
pub fn body_from_node(node: &Node) -> LineBody {
    let tag = node.name.as_str();
    let outbound = match &node.spec {
        NodeSpec::Shadowsocks(ss) => {
            let mut e = head("shadowsocks", tag, &ss.server);
            e.push(("method", s(ss.method.as_str())));
            e.push(("password", s(ss.password.expose())));
            if !ss.udp {
                e.push(("network", s("tcp")));
            }
            obj(e)
        }
        NodeSpec::ShadowTls(st) => {
            let layer = format!("{tag}{SHADOWTLS_SUFFIX}");
            let inner = obj(vec![
                ("type", s("shadowsocks")),
                ("tag", s(tag)),
                ("method", s(st.method.as_str())),
                ("password", s(st.ss_password.expose())),
                ("network", s("tcp")),
                ("detour", s(layer.clone())),
            ]);
            let mut e = head("shadowtls", &layer, &st.server);
            e.push(("version", n(3u8)));
            e.push(("password", s(st.password.expose())));
            e.push((
                "tls",
                obj(vec![
                    ("enabled", yes()),
                    ("server_name", s(st.server_name.as_str())),
                    ("utls", utls(st.fingerprint)),
                ]),
            ));
            return LineBody::Config(obj(vec![("outbounds", Value::Array(vec![inner, obj(e)]))]));
        }
        NodeSpec::Vmess(v) => {
            let mut e = head("vmess", tag, &v.server);
            e.push(("uuid", s(v.uuid.to_secret().expose())));
            e.push(("security", s(v.security.as_str())));
            if let Some(tls) = security_json(&v.tls) {
                e.push(("tls", tls));
            }
            if let Some(t) = &v.transport {
                e.push(("transport", transport_json(t)));
            }
            obj(e)
        }
        NodeSpec::Vless(v) => {
            let mut e = head("vless", tag, &v.server);
            e.push(("uuid", s(v.uuid.to_secret().expose())));
            if v.flow.is_some() {
                e.push(("flow", s("xtls-rprx-vision")));
            }
            if let Some(tls) = security_json(&v.security) {
                e.push(("tls", tls));
            }
            if let Some(t) = &v.transport {
                e.push(("transport", transport_json(t)));
            }
            obj(e)
        }
        NodeSpec::Trojan(t) => {
            let mut e = head("trojan", tag, &t.server);
            e.push(("password", s(t.password.expose())));
            e.push(("tls", tls_json(&t.tls)));
            if let Some(tr) = &t.transport {
                e.push(("transport", transport_json(tr)));
            }
            obj(e)
        }
        NodeSpec::AnyTls(a) => {
            let mut e = head("anytls", tag, &a.server);
            e.push(("password", s(a.password.expose())));
            e.push(("tls", tls_json(&a.tls)));
            obj(e)
        }
        NodeSpec::Hysteria2(h) => {
            // `server_port` is always written: with port hopping the model keeps it apart from
            // the ranges, and the importer reads both.
            let mut e = head("hysteria2", tag, &h.server);
            if let Some(hop) = &h.hopping {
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
            e.push(("tls", tls_json(&h.tls)));
            obj(e)
        }
        NodeSpec::Tuic(u) => {
            let mut e = head("tuic", tag, &u.server);
            e.push(("uuid", s(u.uuid.to_secret().expose())));
            e.push(("password", s(u.password.expose())));
            e.push(("congestion_control", s(u.congestion.as_str())));
            e.push(("udp_relay_mode", s(u.udp_relay_mode.as_str())));
            e.push(("tls", tls_json(&u.tls)));
            obj(e)
        }
        NodeSpec::WireGuard(w) => {
            let mut allowed = Vec::new();
            if w.local_address.iter().any(|p| p.addr.is_ipv4()) {
                allowed.push(s("0.0.0.0/0"));
            }
            if w.local_address.iter().any(|p| p.addr.is_ipv6()) {
                allowed.push(s("::/0"));
            }
            let mut peer: Vec<(&str, Value)> = vec![
                ("address", s(w.server.host.to_config_string())),
                ("port", n(w.server.port.get())),
                ("public_key", s(w.peer_public_key.to_base64())),
                ("allowed_ips", Value::Array(allowed)),
                ("persistent_keepalive_interval", n(w.keepalive_secs)),
            ];
            if let Some(psk) = &w.pre_shared_key {
                peer.push(("pre_shared_key", s(psk.expose())));
            }
            if let Some(r) = w.reserved {
                peer.push(("reserved", Value::Array(r.iter().map(|b| n(*b)).collect())));
            }
            obj(vec![
                ("type", s("wireguard")),
                ("tag", s(tag)),
                ("mtu", n(w.mtu)),
                (
                    "address",
                    Value::Array(w.local_address.iter().map(|p| s(p.to_string())).collect()),
                ),
                ("private_key", s(w.private_key.expose())),
                ("peers", Value::Array(vec![obj(peer)])),
            ])
        }
        // The generator writes this one from the model alone, so it reads back unchanged. A line
        // checked when it was stored always has readable keys; an empty object is refused on
        // reading.
        NodeSpec::OpenVpn(o) => {
            qz_node::openvpn_endpoint(o, tag, &o.server.host.to_config_string())
                .unwrap_or_else(|| obj(Vec::new()))
        }
    };
    LineBody::Outbound(outbound)
}

fn compact_len(value: &Value) -> usize {
    let mut counter = crate::envelope::Counter::default();
    if serde_json::to_writer(&mut counter, value).is_err() {
        return usize::MAX;
    }
    counter.0
}

/// Reads a backup line's parameters into a node draft through the ordinary import, the same way
/// the Qingzhou line text does, and applies the line's `name` and `source`. The draft's origin is
/// [`Origin::Manual`] or [`Origin::File`]; for subscription lines the store sets the origin.
///
/// `index` is the line's position, for the error path. Errors name the line and never contain
/// secrets.
pub fn draft_from_line(line: &BackupLine, index: usize) -> Result<NodeDraft, FieldError> {
    draft_and_notices_from_line(line, index).map(|(draft, _)| draft)
}

/// Like [`draft_from_line`], with the sentences of what reading the line changed from what the
/// file says: a value replaced (an unknown uTLS fingerprint name, for example) or a field dropped.
/// Sentences about the name (replaced by the line's `name` anyway), about an address on a local
/// network or about a certificate check the user confirmed are not included. Each sentence once.
pub fn draft_and_notices_from_line(
    line: &BackupLine,
    index: usize,
) -> Result<(NodeDraft, Vec<String>), FieldError> {
    let path = format!("lines[{index}]");
    let number = index + 1;
    let unreadable = |detail: String| {
        FieldError::new(
            path.clone(),
            format!("第 {number} 条线路的参数不完整或不正确，无法恢复。"),
        )
        .with_detail(detail)
    };
    let too_large = || {
        FieldError::new(
            path.clone(),
            format!("第 {number} 条线路的内容太大，无法恢复。"),
        )
    };
    let text: Zeroizing<String> = match &line.body {
        LineBody::Link(link) => {
            if link.len() > MAX_LINK_BYTES {
                return Err(too_large());
            }
            link.clone()
        }
        LineBody::Outbound(v) => {
            if compact_len(v) > MAX_LINE_PARAMS_BYTES {
                return Err(too_large());
            }
            let section = match v.get("type").and_then(Value::as_str) {
                Some("wireguard" | "openvpn-client") => "endpoints",
                _ => "outbounds",
            };
            let mut wrapper = obj(vec![(section, Value::Array(vec![v.clone()]))]);
            let text = Zeroizing::new(wrapper.to_string());
            wipe_value(&mut wrapper);
            text
        }
        LineBody::Config(v) => {
            // Only the `outbounds` and `endpoints` arrays, as in the line text.
            let mut fragment = Map::new();
            for section in ["outbounds", "endpoints"] {
                match v.get(section) {
                    None | Some(Value::Null) => {}
                    Some(items @ Value::Array(_)) => {
                        fragment.insert(section.to_owned(), items.clone());
                    }
                    Some(_) => {
                        return Err(FieldError::new(
                            format!("{path}.config.{section}"),
                            format!("第 {number} 条线路的线路参数格式不对。"),
                        ));
                    }
                }
            }
            if fragment.is_empty() {
                return Err(FieldError::new(
                    format!("{path}.config"),
                    format!("第 {number} 条线路的线路参数格式不对。"),
                ));
            }
            let mut fragment = Value::Object(fragment);
            if compact_len(&fragment) > MAX_LINE_PARAMS_BYTES {
                wipe_value(&mut fragment);
                return Err(too_large());
            }
            let text = Zeroizing::new(fragment.to_string());
            wipe_value(&mut fragment);
            text
        }
    };
    let allow_insecure = line.insecure_confirmed == Some(true);
    let options = ImportOptions {
        insecure: if allow_insecure {
            InsecurePolicy::Allow
        } else {
            InsecurePolicy::Reject
        },
        ..ImportOptions::manual()
    };
    // The secrets were tidied when the line was first imported: kept byte for byte now (only
    // checked). Tidying them again could change them: a second pair of quotes, or spaces an
    // earlier version kept, would be removed.
    let report = qz_node::import_text_keeping_secrets(&text, &options);
    let mut notices: Vec<String> = Vec::new();
    let mut entries = report.entries;
    if entries.len() != 1 {
        return Err(unreadable(format!(
            "线路参数读出了 {} 项，应为 1 项",
            entries.len()
        )));
    }
    let draft = match entries.pop() {
        Some(ImportEntry::Node(node)) => {
            let node = *node;
            for n in &node.notices {
                if differs_from_file(n.code) && !notices.contains(&n.message) {
                    notices.push(n.message.clone());
                }
            }
            node.draft
        }
        Some(ImportEntry::Failed(f)) if f.kind == FailureKind::InsecureRejected => {
            return Err(FieldError::new(
                format!("{path}.insecure_confirmed"),
                format!("第 {number} 条线路不校验服务器证书，备份里没有记下你曾允许过，不能恢复。"),
            ));
        }
        // The import's sentence (which may use protocol names, and never holds a secret) is the
        // detail: a user id that is not one, say.
        Some(ImportEntry::Failed(f)) => return Err(unreadable(f.message)),
        None => return Err(unreadable("线路参数什么也没读出".to_owned())),
    };
    let mut draft = draft;
    if let Some(name) = &line.name {
        if name.len() > crate::limits::MAX_RAW_NAME_BYTES {
            return Err(name_error(&path, number));
        }
        draft.name = qz_node::DisplayName::new(name).map_err(|_| name_error(&path, number))?;
    }
    if line.subscription.is_some() && line.source.origin.is_some() {
        return Err(FieldError::new(
            format!("{path}.source.origin"),
            format!("第 {number} 条线路既属于订阅，又标成了手动添加的线路。"),
        ));
    }
    draft.source.origin = match line.source.origin {
        Some(LineOrigin::File) => Origin::File,
        Some(LineOrigin::Manual) | None => Origin::Manual,
    };
    if let Some(format) = line.source.format {
        draft.source.format = format;
    }
    if let Some(wrapped) = line.source.base64_wrapped {
        draft.source.base64_wrapped = wrapped;
    }
    Ok((draft, notices))
}

/// Import notices that mean "restored, but not exactly as the file says".
fn differs_from_file(code: qz_node::NoticeCode) -> bool {
    use qz_node::NoticeCode as C;
    matches!(
        code,
        C::ValueReplaced
            | C::FingerprintReplaced
            | C::DroppedField
            | C::DroppedRoutingField
            | C::PinNotConvertible
    )
}

fn name_error(path: &str, number: usize) -> FieldError {
    FieldError::new(
        format!("{path}.name"),
        format!("第 {number} 条线路的名称不对（不能为空，也不能太长）。"),
    )
}
