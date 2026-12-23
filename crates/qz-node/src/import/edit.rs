//! Changing parameters of an existing node.
//!
//! An edit goes through exactly the path an import takes: the node is turned back into the raw
//! fields a format parser would have produced ([`to_raw`]), the changed fields replace their raw
//! values, and the import's own validation ([`super::build::finish`]) builds the node again. So
//! every rule of an import applies (address policy, protocol rules, cross-field checks), and
//! nothing is checked twice in two different ways.
//!
//! Where an import silently replaces an invalid value with a default and tells the user (an MTU
//! out of range, an unknown uTLS fingerprint), an edit refuses instead: the user typed the value
//! on purpose. Certificate checking can only be made stricter here: a node that skips it keeps
//! doing so only while its certificate fields are left alone, and no edit can turn it on.

use crate::address::AddressPolicy;
use crate::host::Host;
use crate::import::build::{Raw, RawOpenVpn, finish};
use crate::import::{Ctx, ImportOptions, InsecurePolicy};
use crate::model::{
    CertVerify, Node, NodeSpec, NodeSpecG, Origin, SecretForm, Security, TlsOptions, Transport,
};
use crate::notice::{Notice, NoticeCode};
use crate::secret::{Secret, SecretSlot};

/// A parameter that can be changed. See `qz_proto::LineParamKey` for the meaning of each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EditField {
    /// Server address.
    Server,
    /// Server port.
    Port,
    /// TLS SNI or REALITY server name.
    ServerName,
    /// ALPN ids.
    Alpn,
    /// uTLS fingerprint.
    Fingerprint,
    /// Certificate check (`system`, `pinned`, `certificate`, `insecure`).
    CertCheck,
    /// Pinned public-key hashes.
    CertPins,
    /// Shadowsocks cipher.
    Method,
    /// REALITY public key.
    RealityPublicKey,
    /// REALITY short id.
    RealityShortId,
    /// Transport path.
    Path,
    /// Transport host header(s).
    HostHeader,
    /// gRPC service name.
    ServiceName,
    /// Hysteria2 port hopping ranges.
    PortHopping,
    /// Hysteria2 hop interval.
    HopInterval,
    /// Hysteria2 obfuscation kind.
    Obfs,
    /// ShadowTLS handshake site.
    HandshakeServer,
    /// WireGuard peer public key.
    PeerPublicKey,
    /// WireGuard interface addresses.
    LocalAddress,
    /// WireGuard MTU.
    Mtu,
    /// WireGuard keepalive.
    Keepalive,
    /// OpenVPN user name.
    Username,
}

/// Why an edit was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditError {
    /// The field concerned, when the problem is about one.
    pub field: Option<EditField>,
    /// Explanation for the user.
    pub message: String,
}

impl EditError {
    fn new(field: Option<EditField>, message: impl Into<String>) -> Self {
        EditError {
            field,
            message: message.into(),
        }
    }
}

/// The changes to make. Secrets replace the slot's value; they are never read back.
#[derive(Debug, Default)]
pub struct NodeEdits {
    /// Changed parameters (text, lists separated by commas).
    pub fields: Vec<(EditField, String)>,
    /// Replaced secrets.
    pub secrets: Vec<(SecretSlot, Secret)>,
}

/// An edited node, checked.
#[derive(Debug)]
pub struct EditedNode {
    /// The new specification (secrets included).
    pub spec: NodeSpec,
    /// Notices an import would show (for example a server in the local network).
    pub notices: Vec<Notice>,
}

/// The editable parameters of a node with their current values, in a fixed order. Only the
/// fields its protocol (and its current TLS and transport choice) has.
pub fn edit_fields<F: SecretForm>(spec: &NodeSpecG<F>) -> Vec<(EditField, String)> {
    use EditField as E;
    let mut out = Vec::new();
    let server = spec.server();
    out.push((E::Server, server.host.to_config_string()));
    out.push((E::Port, server.port.get().to_string()));
    let tls_fields = |out: &mut Vec<(EditField, String)>, t: &TlsOptions, utls: bool| {
        out.push((
            E::ServerName,
            t.server_name
                .as_ref()
                .map(Host::to_config_string)
                .unwrap_or_default(),
        ));
        out.push((E::Alpn, join(t.alpn.iter().map(|a| a.as_str().to_owned()))));
        if utls {
            out.push((
                E::Fingerprint,
                t.fingerprint
                    .map(|f| f.as_str().to_owned())
                    .unwrap_or_default(),
            ));
        }
        let (mode, pins) = match &t.verify {
            CertVerify::System => ("system", String::new()),
            CertVerify::PinnedPublicKey(p) => ("pinned", join(p.iter().map(|p| p.to_base64()))),
            CertVerify::Certificate(_) => ("certificate", String::new()),
            CertVerify::Insecure => ("insecure", String::new()),
        };
        out.push((E::CertCheck, mode.to_owned()));
        out.push((E::CertPins, pins));
    };
    let security_fields = |out: &mut Vec<(EditField, String)>, s: &Security| match s {
        Security::None => {}
        Security::Tls(t) => tls_fields(out, t, true),
        Security::Reality(r) => {
            out.push((E::ServerName, r.server_name.as_str().to_owned()));
            out.push((E::Fingerprint, r.fingerprint.as_str().to_owned()));
            out.push((E::RealityPublicKey, r.public_key.to_base64()));
            out.push((E::RealityShortId, r.short_id.as_str().to_owned()));
        }
    };
    let transport_fields = |out: &mut Vec<(EditField, String)>, t: Option<&Transport>| match t {
        None => {}
        Some(Transport::Ws { path, host, .. }) | Some(Transport::HttpUpgrade { path, host }) => {
            out.push((E::Path, path.as_str().to_owned()));
            out.push((
                E::HostHeader,
                host.as_ref()
                    .map(Host::to_config_string)
                    .unwrap_or_default(),
            ));
        }
        Some(Transport::Grpc { service_name }) => {
            out.push((E::ServiceName, service_name.as_str().to_owned()));
        }
        Some(Transport::Http { hosts, path }) => {
            out.push((E::Path, path.as_str().to_owned()));
            out.push((
                E::HostHeader,
                join(hosts.iter().map(Host::to_config_string)),
            ));
        }
    };
    match spec {
        NodeSpecG::Shadowsocks(s) => out.push((E::Method, s.method.as_str().to_owned())),
        NodeSpecG::ShadowTls(s) => {
            out.push((E::Method, s.method.as_str().to_owned()));
            out.push((E::HandshakeServer, s.server_name.as_str().to_owned()));
            out.push((E::Fingerprint, s.fingerprint.as_str().to_owned()));
        }
        NodeSpecG::Vmess(s) => {
            security_fields(&mut out, &s.tls);
            transport_fields(&mut out, s.transport.as_ref());
        }
        NodeSpecG::Vless(s) => {
            security_fields(&mut out, &s.security);
            transport_fields(&mut out, s.transport.as_ref());
        }
        NodeSpecG::AnyTls(s) => tls_fields(&mut out, &s.tls, true),
        NodeSpecG::Trojan(s) => {
            tls_fields(&mut out, &s.tls, true);
            transport_fields(&mut out, s.transport.as_ref());
        }
        NodeSpecG::Hysteria2(s) => {
            let (ranges, interval) = match &s.hopping {
                Some(h) => (
                    join(h.ranges.iter().map(|r| {
                        if r.start == r.end {
                            r.start.to_string()
                        } else {
                            format!("{}-{}", r.start, r.end)
                        }
                    })),
                    h.interval_secs.map(|s| s.to_string()).unwrap_or_default(),
                ),
                None => (String::new(), String::new()),
            };
            out.push((E::PortHopping, ranges));
            out.push((E::HopInterval, interval));
            out.push((
                E::Obfs,
                s.obfs
                    .as_ref()
                    .map(|o| o.kind.as_str().to_owned())
                    .unwrap_or_default(),
            ));
            tls_fields(&mut out, &s.tls, false);
        }
        NodeSpecG::Tuic(s) => tls_fields(&mut out, &s.tls, false),
        NodeSpecG::WireGuard(w) => {
            out.push((E::PeerPublicKey, w.peer_public_key.to_base64()));
            out.push((
                E::LocalAddress,
                join(w.local_address.iter().map(|a| a.to_string())),
            ));
            out.push((E::Mtu, w.mtu.to_string()));
            out.push((E::Keepalive, w.keepalive_secs.to_string()));
        }
        NodeSpecG::OpenVpn(o) => {
            if let Some(l) = &o.login {
                out.push((E::Username, l.username.clone()));
            }
        }
    }
    out
}

/// The secret slots a node has. The password of an OpenVPN line that asks for a login is listed even
/// while it is still to be filled in.
pub fn secret_slots<F: SecretForm>(spec: &NodeSpecG<F>) -> Vec<SecretSlot> {
    match spec {
        NodeSpecG::Shadowsocks(_) | NodeSpecG::Trojan(_) | NodeSpecG::AnyTls(_) => {
            vec![SecretSlot::Password]
        }
        NodeSpecG::ShadowTls(_) => vec![SecretSlot::Password, SecretSlot::ShadowTlsPassword],
        NodeSpecG::Vmess(_) | NodeSpecG::Vless(_) => vec![SecretSlot::Uuid],
        NodeSpecG::Hysteria2(h) => {
            let mut v = vec![SecretSlot::Password];
            if h.obfs.is_some() {
                v.push(SecretSlot::ObfsPassword);
            }
            v
        }
        NodeSpecG::Tuic(_) => vec![SecretSlot::Uuid, SecretSlot::Password],
        NodeSpecG::WireGuard(w) => {
            let mut v = vec![SecretSlot::PrivateKey];
            if w.pre_shared_key.is_some() {
                v.push(SecretSlot::PreSharedKey);
            }
            v
        }
        NodeSpecG::OpenVpn(o) => {
            let mut v = Vec::new();
            if o.login.is_some() {
                v.push(SecretSlot::Password);
            }
            if o.client.is_some() {
                v.push(SecretSlot::ClientKey);
            }
            if o.control.is_some() {
                v.push(SecretSlot::ControlKey);
            }
            v
        }
    }
}

/// The value of each secret of a node, for fingerprints. Callers must not log or show them.
pub fn secret_values(spec: &NodeSpec) -> Vec<(SecretSlot, Secret)> {
    match spec {
        NodeSpecG::Shadowsocks(s) => vec![(SecretSlot::Password, s.password.clone())],
        NodeSpecG::ShadowTls(s) => vec![
            (SecretSlot::Password, s.ss_password.clone()),
            (SecretSlot::ShadowTlsPassword, s.password.clone()),
        ],
        NodeSpecG::Vmess(s) => vec![(SecretSlot::Uuid, s.uuid.to_secret())],
        NodeSpecG::Vless(s) => vec![(SecretSlot::Uuid, s.uuid.to_secret())],
        NodeSpecG::Trojan(s) => vec![(SecretSlot::Password, s.password.clone())],
        NodeSpecG::AnyTls(s) => vec![(SecretSlot::Password, s.password.clone())],
        NodeSpecG::Hysteria2(s) => {
            let mut v = vec![(SecretSlot::Password, s.password.clone())];
            if let Some(o) = &s.obfs {
                v.push((SecretSlot::ObfsPassword, o.password.clone()));
            }
            v
        }
        NodeSpecG::Tuic(s) => vec![
            (SecretSlot::Uuid, s.uuid.to_secret()),
            (SecretSlot::Password, s.password.clone()),
        ],
        NodeSpecG::WireGuard(w) => {
            let mut v = vec![(SecretSlot::PrivateKey, w.private_key.clone())];
            if let Some(p) = &w.pre_shared_key {
                v.push((SecretSlot::PreSharedKey, p.clone()));
            }
            v
        }
        NodeSpecG::OpenVpn(o) => {
            let mut v = Vec::new();
            if let Some(p) = o.login.as_ref().and_then(|l| l.password.as_ref()) {
                v.push((SecretSlot::Password, p.clone()));
            }
            if let Some(c) = &o.client {
                v.push((SecretSlot::ClientKey, c.key.clone()));
            }
            if let Some(c) = &o.control {
                v.push((SecretSlot::ControlKey, c.key.clone()));
            }
            v
        }
    }
}

fn join(items: impl Iterator<Item = String>) -> String {
    items.collect::<Vec<_>>().join(",")
}

fn split(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

fn opt(value: &str) -> Option<String> {
    let v = value.trim();
    (!v.is_empty()).then(|| v.to_owned())
}

/// Puts a TLS block back into raw fields.
fn tls_to_raw(raw: &mut Raw, t: &TlsOptions) {
    raw.sni = t.server_name.as_ref().map(Host::to_config_string);
    raw.alpn = t.alpn.iter().map(|a| a.as_str().to_owned()).collect();
    raw.fingerprint = t.fingerprint.map(|f| f.as_str().to_owned());
    match &t.verify {
        CertVerify::System => {}
        CertVerify::PinnedPublicKey(p) => raw.spki_pins = p.iter().map(|p| p.to_base64()).collect(),
        CertVerify::Certificate(c) => raw.cert_pem = Some(c.as_str().to_owned()),
        CertVerify::Insecure => raw.insecure = true,
    }
}

fn transport_to_raw(raw: &mut Raw, t: Option<&Transport>) {
    match t {
        None => {}
        Some(Transport::Ws {
            path,
            host,
            early_data,
        }) => {
            raw.network = Some("ws".to_owned());
            raw.path = Some(path.as_str().to_owned());
            raw.host_header = host.iter().map(Host::to_config_string).collect();
            if let Some(ed) = early_data {
                raw.ws_max_early_data = Some(ed.max_bytes.to_string());
                raw.ws_early_data_header = ed.header_name.as_ref().map(|h| h.as_str().to_owned());
            }
        }
        Some(Transport::Grpc { service_name }) => {
            raw.network = Some("grpc".to_owned());
            raw.service_name = Some(service_name.as_str().to_owned());
        }
        Some(Transport::HttpUpgrade { path, host }) => {
            raw.network = Some("httpupgrade".to_owned());
            raw.path = Some(path.as_str().to_owned());
            raw.host_header = host.iter().map(Host::to_config_string).collect();
        }
        Some(Transport::Http { hosts, path }) => {
            raw.network = Some("http".to_owned());
            raw.path = Some(path.as_str().to_owned());
            raw.host_header = hosts.iter().map(Host::to_config_string).collect();
        }
    }
}

/// The raw fields an import of `node` would have produced.
pub(crate) fn to_raw(node: &Node) -> Raw {
    let mut raw = Raw {
        name: Some(node.name.as_str().to_owned()),
        ..Raw::default()
    };
    let server = node.spec.server();
    raw.server = Some(server.host.to_config_string());
    raw.port = Some(server.port.get().to_string());
    match &node.spec {
        NodeSpecG::Shadowsocks(s) => {
            raw.method = Some(s.method.as_str().to_owned());
            raw.password = Some(s.password.clone());
            raw.udp = Some(s.udp);
        }
        NodeSpecG::ShadowTls(s) => {
            raw.method = Some(s.method.as_str().to_owned());
            raw.password = Some(s.ss_password.clone());
            raw.stls = true;
            raw.stls_password = Some(s.password.clone());
            raw.stls_server_name = Some(s.server_name.as_str().to_owned());
            raw.stls_version = Some("3".to_owned());
            raw.stls_fingerprint = Some(s.fingerprint.as_str().to_owned());
        }
        NodeSpecG::Vmess(s) => {
            raw.uuid = Some(s.uuid.to_secret());
            raw.vmess_security = Some(s.security.as_str().to_owned());
            match &s.tls {
                Security::Tls(t) => {
                    raw.security = Some("tls".to_owned());
                    tls_to_raw(&mut raw, t);
                }
                Security::None | Security::Reality(_) => raw.security = Some("none".to_owned()),
            }
            transport_to_raw(&mut raw, s.transport.as_ref());
        }
        NodeSpecG::Vless(s) => {
            raw.uuid = Some(s.uuid.to_secret());
            raw.flow = s.flow.map(|_| "xtls-rprx-vision".to_owned());
            match &s.security {
                Security::Tls(t) => {
                    raw.security = Some("tls".to_owned());
                    tls_to_raw(&mut raw, t);
                }
                Security::Reality(r) => {
                    raw.security = Some("reality".to_owned());
                    raw.sni = Some(r.server_name.as_str().to_owned());
                    raw.fingerprint = Some(r.fingerprint.as_str().to_owned());
                    raw.reality_public_key = Some(r.public_key.to_base64());
                    raw.reality_short_id = Some(r.short_id.as_str().to_owned());
                }
                Security::None => raw.security = Some("none".to_owned()),
            }
            transport_to_raw(&mut raw, s.transport.as_ref());
        }
        NodeSpecG::AnyTls(s) => {
            raw.password = Some(s.password.clone());
            raw.security = Some("tls".to_owned());
            tls_to_raw(&mut raw, &s.tls);
        }
        NodeSpecG::Trojan(s) => {
            raw.password = Some(s.password.clone());
            raw.security = Some("tls".to_owned());
            tls_to_raw(&mut raw, &s.tls);
            transport_to_raw(&mut raw, s.transport.as_ref());
        }
        NodeSpecG::Hysteria2(s) => {
            raw.password = Some(s.password.clone());
            if let Some(h) = &s.hopping {
                raw.ports = Some(join(h.ranges.iter().map(|r| {
                    if r.start == r.end {
                        r.start.to_string()
                    } else {
                        format!("{}-{}", r.start, r.end)
                    }
                })));
                raw.hop_interval = h.interval_secs.map(|s| s.to_string());
            }
            if let Some(o) = &s.obfs {
                raw.obfs = Some(o.kind.as_str().to_owned());
                raw.obfs_password = Some(o.password.clone());
            }
            tls_to_raw(&mut raw, &s.tls);
        }
        NodeSpecG::Tuic(s) => {
            raw.uuid = Some(s.uuid.to_secret());
            raw.password = Some(s.password.clone());
            raw.tuic_congestion = Some(s.congestion.as_str().to_owned());
            raw.tuic_udp_relay = Some(s.udp_relay_mode.as_str().to_owned());
            tls_to_raw(&mut raw, &s.tls);
        }
        NodeSpecG::WireGuard(w) => {
            raw.wg_private_key = Some(w.private_key.clone());
            raw.wg_public_key = Some(w.peer_public_key.to_base64());
            raw.wg_psk = w.pre_shared_key.clone();
            raw.wg_address = w.local_address.iter().map(|a| a.to_string()).collect();
            raw.wg_mtu = Some(w.mtu.to_string());
            raw.wg_keepalive = Some(w.keepalive_secs.to_string());
            raw.wg_reserved = w
                .reserved
                .map(|r| r.iter().map(|b| b.to_string()).collect())
                .unwrap_or_default();
        }
        NodeSpecG::OpenVpn(o) => {
            raw.network = Some(o.network.as_str().to_owned());
            raw.password = o.login.as_ref().and_then(|l| l.password.clone());
            raw.openvpn = Some(Box::new(RawOpenVpn {
                login: o.login.is_some(),
                username: o.login.as_ref().map(|l| l.username.clone()),
                ca: Some(o.ca.as_str().to_owned()),
                client_certificate: o.client.as_ref().map(|c| c.certificate.as_str().to_owned()),
                client_key: o.client.as_ref().map(|c| c.key.clone()),
                control_kind: o.control.as_ref().map(|c| c.kind.as_str().to_owned()),
                control_key: o.control.as_ref().map(|c| c.key.clone()),
                control_direction: o
                    .control
                    .as_ref()
                    .and_then(|c| c.direction)
                    .map(|d| d.as_str().to_owned()),
                server_name: o.server_name.as_ref().map(|n| n.value.clone()),
                server_name_check: o.server_name.as_ref().map(|n| n.check.as_str().to_owned()),
                require_server_role: o.require_server_role,
                data_ciphers: Some(
                    o.ciphers
                        .iter()
                        .map(|c| c.as_str())
                        .collect::<Vec<_>>()
                        .join(":"),
                ),
                cipher: None,
                fallback_cipher: o.fallback_cipher.map(|c| c.as_str().to_owned()),
                auth: Some(o.auth.as_str().to_owned()),
                compression: o.compression.map(|c| c.directive().to_owned()),
            }));
        }
    }
    raw
}

fn apply_field(
    raw: &mut Raw,
    protocol: crate::model::Protocol,
    field: EditField,
    value: &str,
) -> Result<(), EditError> {
    use EditField as E;
    match field {
        E::Server => raw.server = opt(value),
        E::Port => raw.port = opt(value),
        E::ServerName => raw.sni = opt(value),
        E::Alpn => raw.alpn = split(value),
        E::Fingerprint => {
            if protocol == crate::model::Protocol::ShadowTls {
                raw.stls_fingerprint = opt(value);
            } else {
                raw.fingerprint = opt(value);
            }
        }
        E::CertCheck => {
            if value.trim() != "system" {
                return Err(EditError::new(
                    Some(field),
                    "证书校验方式在这里只能改成按系统证书校验（system），或者填公钥指纹。",
                ));
            }
            raw.spki_pins.clear();
            raw.cert_pem = None;
            raw.insecure = false;
        }
        E::CertPins => {
            raw.spki_pins = split(value);
            if !raw.spki_pins.is_empty() {
                raw.cert_pem = None;
                raw.insecure = false;
            }
        }
        E::Method => raw.method = opt(value),
        E::RealityPublicKey => raw.reality_public_key = opt(value),
        E::RealityShortId => raw.reality_short_id = Some(value.trim().to_owned()),
        E::Path => raw.path = opt(value),
        E::HostHeader => raw.host_header = split(value),
        E::ServiceName => raw.service_name = opt(value),
        E::PortHopping => {
            raw.ports = opt(value);
            if raw.ports.is_none() {
                raw.hop_interval = None;
            }
        }
        E::HopInterval => raw.hop_interval = opt(value),
        E::Obfs => {
            raw.obfs = opt(value);
            if raw.obfs.is_none() {
                raw.obfs_password = None;
            }
        }
        E::HandshakeServer => raw.stls_server_name = opt(value),
        E::PeerPublicKey => raw.wg_public_key = opt(value),
        E::LocalAddress => raw.wg_address = split(value),
        E::Mtu => raw.wg_mtu = opt(value),
        E::Keepalive => raw.wg_keepalive = opt(value),
        E::Username => {
            let name = opt(value).ok_or_else(|| EditError::new(Some(field), "账号不能是空的。"))?;
            if let Some(o) = raw.openvpn.as_mut() {
                o.username = Some(name);
            }
        }
    }
    Ok(())
}

fn apply_secret(
    raw: &mut Raw,
    spec: &NodeSpec,
    slot: SecretSlot,
    value: Secret,
) -> Result<(), EditError> {
    let has = secret_slots(spec).contains(&slot)
        || (slot == SecretSlot::ObfsPassword && matches!(spec, NodeSpecG::Hysteria2(_)))
        || (slot == SecretSlot::PreSharedKey && matches!(spec, NodeSpecG::WireGuard(_)));
    if !has {
        return Err(EditError::new(None, "这条线路没有这项密钥。"));
    }
    if matches!(slot, SecretSlot::ClientKey | SecretSlot::ControlKey) {
        return Err(EditError::new(
            None,
            "证书和密钥文件不能在这里换，请重新导入服务方给的 .ovpn 文件。",
        ));
    }
    match slot {
        SecretSlot::Password => raw.password = Some(value),
        SecretSlot::Uuid => raw.uuid = Some(value),
        SecretSlot::ShadowTlsPassword => raw.stls_password = Some(value),
        SecretSlot::ObfsPassword => raw.obfs_password = Some(value),
        SecretSlot::PrivateKey => raw.wg_private_key = Some(value),
        SecretSlot::PreSharedKey => raw.wg_psk = Some(value),
        // Refused above: a certificate and its key only change together.
        SecretSlot::ClientKey | SecretSlot::ControlKey => {}
    }
    Ok(())
}

/// Why an edit is refused, for a value an import would have replaced or dropped: the import's
/// sentence says what it would have used instead, which an edit does not do.
fn edit_refusal(n: &crate::notice::Notice, fields: &[(EditField, String)]) -> EditError {
    let value = |f: EditField| {
        fields
            .iter()
            .find(|(k, _)| *k == f)
            .map(|(_, v)| crate::text::short_name(v.trim()))
            .unwrap_or_default()
    };
    let (field, message) = match n.field.as_deref() {
        Some("fingerprint") => (
            Some(EditField::Fingerprint),
            format!(
                "浏览器指纹“{}”轻舟不认识，请从列表里选一个。",
                value(EditField::Fingerprint)
            ),
        ),
        Some("mtu") => (
            Some(EditField::Mtu),
            "MTU 要在 1280 到 1500 之间。".to_owned(),
        ),
        Some("persistent_keepalive") => (
            Some(EditField::Keepalive),
            "保活间隔要是 0 到 600 之间的秒数。".to_owned(),
        ),
        Some("hop_interval") => (
            Some(EditField::HopInterval),
            "端口跳跃间隔要在 5 到 3600 秒之间。".to_owned(),
        ),
        Some("alpn") => (
            Some(EditField::Alpn),
            "ALPN 里有写错的，每一项要是 1 到 32 个英文字母、数字或符号，最多 8 项。".to_owned(),
        ),
        Some("host") => (
            Some(EditField::HostHeader),
            "伪装域名写得不对，要是域名或 IP 地址。".to_owned(),
        ),
        _ => (None, "改动里有轻舟用不了的值，没有保存。".to_owned()),
    };
    EditError::new(field, message)
}

/// Notices that mean "a value was not taken as given": an edit refuses them.
fn refusing(code: NoticeCode) -> bool {
    matches!(
        code,
        NoticeCode::ValueReplaced
            | NoticeCode::FingerprintReplaced
            | NoticeCode::DroppedField
            | NoticeCode::DroppedRoutingField
            | NoticeCode::PinNotConvertible
            | NoticeCode::NameGenerated
            | NoticeCode::NameCleaned
            | NoticeCode::NameTruncated
    )
}

/// Applies `edits` to `node` and checks the result as an import of the changed node would.
/// The node's name, id and provenance are not part of the result (the caller keeps them).
///
/// # Errors
///
/// When a field does not belong to this node, a value is invalid or would not be taken as
/// given, or the changed node breaks a rule (including the server address `policy`).
pub fn edit_node(
    node: &Node,
    edits: NodeEdits,
    policy: &AddressPolicy,
) -> Result<EditedNode, EditError> {
    let protocol = node.spec.protocol();
    let current = edit_fields(&node.spec);
    let allowed: Vec<EditField> = current.iter().map(|(f, _)| *f).collect();
    let touches_cert = edits.fields.iter().any(|(f, v)| {
        matches!(f, EditField::CertCheck | EditField::CertPins)
            && !current
                .iter()
                .any(|(cf, cv)| cf == f && cv.trim() == v.trim())
    });
    // A node that skips certificate checks keeps it only while that part is left alone; an
    // edit can never turn it on.
    let insecure = if node.spec.skips_certificate_check() && !touches_cert {
        InsecurePolicy::Allow
    } else {
        InsecurePolicy::Reject
    };
    let options = ImportOptions {
        origin: Origin::Manual,
        insecure,
        address_policy: *policy,
    };
    let ctx = Ctx {
        options: &options,
        format: node.source.format,
        base64_wrapped: node.source.base64_wrapped,
    };
    let base_options = ImportOptions {
        insecure: if node.spec.skips_certificate_check() {
            InsecurePolicy::Allow
        } else {
            InsecurePolicy::Reject
        },
        ..options.clone()
    };
    let base_ctx = Ctx {
        options: &base_options,
        format: node.source.format,
        base64_wrapped: node.source.base64_wrapped,
    };
    let baseline: Vec<(NoticeCode, String)> = match finish(protocol, to_raw(node), &base_ctx) {
        Ok(n) => n.notices.into_iter().map(|n| (n.code, n.message)).collect(),
        Err(e) => {
            // What the line holds no longer passes: nothing a user can fix by editing.
            let _ = e;
            return Err(EditError::new(None, crate::text::STORED_UNREADABLE));
        }
    };
    let mut raw = to_raw(node);
    for (field, value) in &edits.fields {
        if !allowed.contains(field) {
            return Err(EditError::new(Some(*field), "这条线路没有这个参数。"));
        }
        apply_field(&mut raw, protocol, *field, value)?;
    }
    for (slot, value) in edits.secrets {
        apply_secret(&mut raw, &node.spec, slot, value)?;
    }
    let imported = finish(protocol, raw, &ctx).map_err(|e| EditError::new(None, e.message))?;
    let mut notices = Vec::new();
    for n in imported.notices {
        if baseline
            .iter()
            .any(|(c, m)| *c == n.code && *m == n.message)
        {
            continue;
        }
        if refusing(n.code) {
            return Err(edit_refusal(&n, &edits.fields));
        }
        notices.push(n);
    }
    Ok(EditedNode {
        spec: imported.draft.spec,
        notices,
    })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;
    use crate::samples::samples;

    #[test]
    fn every_sample_survives_the_round_trip_unchanged() {
        for s in samples() {
            let edited = edit_node(&s.node, NodeEdits::default(), &AddressPolicy::default())
                .unwrap_or_else(|e| panic!("{}: {}", s.name, e.message));
            assert_eq!(edited.spec, s.node.spec, "{}", s.name);
            assert!(
                edited.notices.is_empty(),
                "{}: {:?}",
                s.name,
                edited.notices
            );
        }
    }

    #[test]
    fn every_listed_field_can_be_written_back_unchanged() {
        for s in samples() {
            let fields = edit_fields(&s.node.spec)
                .into_iter()
                .filter(|(f, _)| {
                    *f != EditField::CertCheck || !s.node.spec.skips_certificate_check()
                })
                .filter(|(f, v)| *f != EditField::CertCheck || v == "system")
                .collect();
            let edits = NodeEdits {
                fields,
                secrets: Vec::new(),
            };
            let edited = edit_node(&s.node, edits, &AddressPolicy::default())
                .unwrap_or_else(|e| panic!("{}: {}", s.name, e.message));
            assert_eq!(edited.spec, s.node.spec, "{}", s.name);
        }
    }

    fn sample(name: &str) -> Node {
        samples()
            .into_iter()
            .find(|s| s.name == name)
            .map(|s| s.node)
            .unwrap_or_else(|| panic!("no sample {name}"))
    }

    fn edit(node: &Node, fields: &[(EditField, &str)]) -> Result<NodeSpec, EditError> {
        let edits = NodeEdits {
            fields: fields.iter().map(|(f, v)| (*f, (*v).to_owned())).collect(),
            secrets: Vec::new(),
        };
        edit_node(node, edits, &AddressPolicy::default()).map(|e| e.spec)
    }

    #[test]
    fn one_field_of_every_protocol_can_be_changed() {
        let cases: [(&str, EditField, &str); 8] = [
            ("ss-aead", EditField::Method, "chacha20-ietf-poly1305"),
            (
                "shadowtls-ss2022",
                EditField::HandshakeServer,
                "www.example.org",
            ),
            ("vmess-tls-ws-earlydata", EditField::Path, "/other"),
            ("vless-reality-vision", EditField::RealityShortId, "abcd"),
            ("trojan-pinned-ws", EditField::Port, "8443"),
            (
                "hysteria2-hopping-gecko",
                EditField::PortHopping,
                "20000-30000",
            ),
            ("tuic-bbr", EditField::ServerName, "tuic.example.org"),
            ("wireguard-reserved-dualstack", EditField::Mtu, "1400"),
        ];
        for (name, field, value) in cases {
            let node = sample(name);
            let spec =
                edit(&node, &[(field, value)]).unwrap_or_else(|e| panic!("{name}: {}", e.message));
            assert_ne!(spec, node.spec, "{name}");
            let now = edit_fields(&spec);
            assert!(
                now.iter().any(|(f, v)| *f == field && v == value),
                "{name}: {now:?}"
            );
        }
    }

    #[test]
    fn a_value_an_import_would_replace_is_refused() {
        let wg = sample("wireguard-reserved-dualstack");
        assert!(edit(&wg, &[(EditField::Mtu, "9000")]).is_err());
        assert!(edit(&wg, &[(EditField::Keepalive, "-1")]).is_err());
        let trojan = sample("trojan-pinned-ws");
        assert!(edit(&trojan, &[(EditField::Fingerprint, "no-such-browser")]).is_err());
        assert!(edit(&trojan, &[(EditField::Port, "0")]).is_err());
        assert!(edit(&trojan, &[(EditField::Server, "127.0.0.1")]).is_err());
        assert!(edit(&trojan, &[(EditField::CertPins, "not-a-pin")]).is_err());
        let ss = sample("ss-aead");
        assert!(edit(&ss, &[(EditField::Method, "rc4-md5")]).is_err());
        // A field the protocol does not have.
        assert!(edit(&ss, &[(EditField::Mtu, "1400")]).is_err());
    }

    #[test]
    fn certificate_checking_can_be_turned_on_but_never_off() {
        let insecure = sample("trojan-insecure");
        assert!(insecure.spec.skips_certificate_check());
        // Left alone, the line keeps working as before.
        let same = edit(&insecure, &[(EditField::Port, "8443")]).unwrap();
        assert!(same.skips_certificate_check());
        let checked = edit(&insecure, &[(EditField::CertCheck, "system")]).unwrap();
        assert!(!checked.skips_certificate_check());
        let pinned = sample("trojan-pinned-ws");
        for value in ["insecure", "none", ""] {
            assert!(
                edit(&pinned, &[(EditField::CertCheck, value)]).is_err(),
                "{value}"
            );
        }
        let system = edit(&pinned, &[(EditField::CertCheck, "system")]).unwrap();
        assert!(!system.skips_certificate_check());
    }

    #[test]
    fn a_replaced_secret_changes_its_fingerprint() {
        let node = sample("trojan-pinned-ws");
        let before = secret_values(&node.spec);
        let edits = NodeEdits {
            fields: Vec::new(),
            secrets: vec![(
                SecretSlot::Password,
                Secret::new("fake-password-replaced".to_owned()).unwrap(),
            )],
        };
        let spec = edit_node(&node, edits, &AddressPolicy::default())
            .unwrap()
            .spec;
        let after = secret_values(&spec);
        assert_ne!(before[0].1.fingerprint(), after[0].1.fingerprint());
        // A slot the line does not have.
        let edits = NodeEdits {
            fields: Vec::new(),
            secrets: vec![(
                SecretSlot::PrivateKey,
                Secret::new("fake".to_owned()).unwrap(),
            )],
        };
        assert!(edit_node(&node, edits, &AddressPolicy::default()).is_err());
    }
}
