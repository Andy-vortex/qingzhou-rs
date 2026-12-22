//! The one validation path every format goes through: format parsers fill a [`Raw`] with the
//! fields they recognised (as text), and [`finish`] turns it into a [`NodeDraft`] or a failure.

use std::num::NonZeroU16;

use crate::address::{AddressVerdict, check_host};
use crate::host::{Host, parse_host};
use crate::import::{Ctx, FailureKind, ImportFailure, ImportedNode, InsecurePolicy};
use crate::limits::{MAX_LIST_ITEMS, MAX_NOTICES_PER_NODE, MAX_PORT_RANGES};
use crate::model::{
    Alpn, AnyTlsSpec, CertVerify, DisplayName, Fingerprint, HeaderName, HttpPath, Hy2Obfs,
    Hysteria2Spec, IpPrefix, NodeDraft, NodeSource, NodeSpec, ObfsKind, PemCertificate, Port,
    PortHopping, PortRange, Protocol, RealityOptions, RealityPublicKey, Security, ServerEndpoint,
    ServiceName, ShadowTlsSpec, ShadowsocksSpec, ShortId, SpkiPin, SsMethod, TlsOptions, Transport,
    TrojanSpec, TuicCongestion, TuicSpec, TuicUdpRelay, UserId, VlessFlow, VlessSpec,
    VmessSecurity, VmessSpec, WgPublicKey, WireGuardSpec, WsEarlyData,
};
use crate::notice::{Notice, NoticeCode};
use crate::openvpn::{
    ControlWrapKind, KeyDirection, OpenVpnCipher, OpenVpnClientCertificate, OpenVpnCompression,
    OpenVpnControlWrap, OpenVpnDigest, OpenVpnLogin, OpenVpnNameCheck, OpenVpnNetwork,
    OpenVpnServerName, OpenVpnSpec,
};
use crate::secret::{Secret, keeping_secrets_verbatim, normalize_input};
use crate::text::{clean_name, short_name, short_text};

/// A secret of a fixed form (user id, WireGuard key) as it is parsed: tidied once like typed input
/// (surrounding whitespace, then one pair of matching quotes), then trimmed. An ordinary import
/// has tidied it already ([`Secret::from_input`]); a restored backup keeps secrets as written, so
/// it is tidied here. Either way the same text gives the same key, and a value quoted twice still
/// fails to parse. Such a value is kept only in its usual spelling, so tidying cannot turn it into
/// another valid one.
fn fixed_form(secret: &Secret) -> zeroize::Zeroizing<String> {
    let value = secret.expose();
    if keeping_secrets_verbatim() {
        let tidied = zeroize::Zeroizing::new(normalize_input(value));
        zeroize::Zeroizing::new(tidied.trim().to_owned())
    } else {
        zeroize::Zeroizing::new(value.trim().to_owned())
    }
}

/// Fields recognised by a format parser, before validation. Secrets are wrapped as soon as they
/// are read.
#[derive(Default)]
pub(crate) struct Raw {
    pub name: Option<String>,
    pub server: Option<String>,
    pub port: Option<String>,
    /// Hysteria2 multi-port spec (`443,5000-6000`).
    pub ports: Option<String>,
    pub hop_interval: Option<String>,
    pub password: Option<Secret>,
    pub uuid: Option<Secret>,
    pub method: Option<String>,
    pub udp: Option<bool>,
    /// `tls`, `reality`, `none`, or empty.
    pub security: Option<String>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub insecure: bool,
    pub spki_pins: Vec<String>,
    pub cert_pem: Option<String>,
    /// A whole-certificate hash was given (cannot become a public-key pin).
    pub cert_hash: bool,
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
    pub network: Option<String>,
    pub path: Option<String>,
    pub host_header: Vec<String>,
    pub service_name: Option<String>,
    pub ws_max_early_data: Option<String>,
    pub ws_early_data_header: Option<String>,
    pub header_type: Option<String>,
    pub flow: Option<String>,
    pub vmess_security: Option<String>,
    pub alter_id: Option<String>,
    pub vless_encryption: Option<String>,
    pub obfs: Option<String>,
    pub obfs_password: Option<Secret>,
    pub tuic_congestion: Option<String>,
    pub tuic_udp_relay: Option<String>,
    pub wg_private_key: Option<Secret>,
    pub wg_public_key: Option<String>,
    pub wg_psk: Option<Secret>,
    pub wg_address: Vec<String>,
    pub wg_mtu: Option<String>,
    pub wg_keepalive: Option<String>,
    pub wg_reserved: Vec<String>,
    pub wg_allowed_ips: Vec<String>,
    /// ShadowTLS outer layer (from a plugin or a paired sing-box outbound).
    pub stls: bool,
    pub stls_password: Option<Secret>,
    pub stls_server_name: Option<String>,
    pub stls_version: Option<String>,
    pub stls_fingerprint: Option<String>,
    /// OpenVPN fields (the transport is `network`, the password `password`).
    pub openvpn: Option<Box<RawOpenVpn>>,
    pub notices: Vec<Notice>,
    /// Redacted summary of the source entry.
    pub excerpt: String,
}

/// OpenVPN fields as text. Keys are already packed into one line.
#[derive(Default)]
pub(crate) struct RawOpenVpn {
    /// The server asks for a user name and password.
    pub login: bool,
    pub username: Option<String>,
    pub ca: Option<String>,
    pub client_certificate: Option<String>,
    pub client_key: Option<Secret>,
    /// `tls_auth`, `tls_crypt` or `tls_crypt_v2`.
    pub control_kind: Option<String>,
    pub control_key: Option<Secret>,
    /// `0`, `1`, `server` or `client`.
    pub control_direction: Option<String>,
    pub server_name: Option<String>,
    /// `subject` (when absent), `name` or `name-prefix`.
    pub server_name_check: Option<String>,
    pub require_server_role: bool,
    /// Separated by `:`.
    pub data_ciphers: Option<String>,
    pub cipher: Option<String>,
    pub fallback_cipher: Option<String>,
    pub auth: Option<String>,
    /// A `comp-lzo …` or `compress …` directive.
    pub compression: Option<String>,
}

pub(crate) fn failure(
    kind: FailureKind,
    message: impl Into<String>,
    excerpt: &str,
) -> ImportFailure {
    ImportFailure {
        kind,
        message: message.into(),
        excerpt: excerpt.to_owned(),
    }
}

/// Wraps a secret field read as text.
pub(crate) fn secret(value: String, what: &str, excerpt: &str) -> Result<Secret, ImportFailure> {
    crate::model::secret_field(value, what)
        .map_err(|m| failure(FailureKind::InvalidField, m, excerpt))
}

fn nonempty(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

pub(crate) fn parse_port(text: &str) -> Option<Port> {
    let t = text.trim();
    if t.is_empty() || t.len() > 5 || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    t.parse::<u16>().ok().and_then(NonZeroU16::new)
}

/// Parses `443`, `443,5000-6000`, `5000:6000` style port lists.
fn parse_port_ranges(text: &str) -> Option<Vec<PortRange>> {
    let mut out = Vec::new();
    for part in text.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if out.len() >= MAX_PORT_RANGES {
            return None;
        }
        let (a, b) = match part.split_once(['-', ':']) {
            Some((a, b)) => (parse_port(a)?, parse_port(b)?),
            None => {
                let p = parse_port(part)?;
                (p, p)
            }
        };
        if a > b {
            return None;
        }
        out.push(PortRange { start: a, end: b });
    }
    (!out.is_empty()).then_some(out)
}

fn parse_seconds(text: &str) -> Option<u16> {
    let t = text.trim();
    let t = t.strip_suffix('s').unwrap_or(t);
    if t.is_empty() || t.len() > 5 || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    t.parse().ok()
}

fn parse_small_number(text: &str) -> Option<u32> {
    let t = text.trim();
    if t.is_empty() || t.len() > 9 || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    t.parse().ok()
}

struct Builder<'a> {
    excerpt: String,
    notices: Vec<Notice>,
    ctx: &'a Ctx<'a>,
}

impl Builder<'_> {
    fn fail(&self, kind: FailureKind, message: impl Into<String>) -> ImportFailure {
        failure(kind, message, &self.excerpt)
    }

    fn note(&mut self, notice: Notice) {
        self.notices.push(notice);
    }

    fn host(&mut self, text: &str, what: &str) -> Result<Host, ImportFailure> {
        let parsed = parse_host(text.trim()).map_err(|e| {
            self.fail(
                FailureKind::InvalidField,
                format!("{what}写得不对：{}", e.message()),
            )
        })?;
        if parsed.converted_from_unicode {
            self.note(Notice::new(
                NoticeCode::Punycode,
                format!(
                    "{what}含有非英文字符，按“{}”连接，请确认不是形近字仿冒域名。",
                    short_text(&parsed.host.to_config_string())
                ),
            ));
        } else if let Host::Domain(d) = &parsed.host
            && d.is_idn()
        {
            self.note(Notice::new(
                NoticeCode::Punycode,
                format!(
                    "{what}是国际化域名“{}”，请确认不是形近字仿冒的域名。",
                    short_text(&d.to_unicode())
                ),
            ));
        }
        Ok(parsed.host)
    }

    fn server(&mut self, raw: &mut Raw) -> Result<ServerEndpoint, ImportFailure> {
        let text = nonempty(raw.server.take())
            .ok_or_else(|| self.fail(FailureKind::MissingField, "没有写服务器地址。"))?;
        let host = self.host(&text, "服务器地址")?;
        if matches!(host, Host::Ip(std::net::IpAddr::V6(_))) {
            return Err(self.fail(
                FailureKind::ServerRejected,
                "轻舟的隧道不走 IPv6，暂不支持 IPv6 服务器地址；服务器有域名的话，请改用域名。",
            ));
        }
        match check_host(&host, &self.ctx.options.address_policy) {
            AddressVerdict::Allow => {}
            AddressVerdict::Warn(class) => self.note(Notice::new(
                NoticeCode::PrivateServer,
                format!(
                    "{}，只有服务器确实在你的局域网里时才能用。",
                    class.message()
                ),
            )),
            AddressVerdict::Reject(class) => {
                return Err(self.fail(
                    FailureKind::ServerRejected,
                    format!("{}。", class.message()),
                ));
            }
        }
        let port = match nonempty(raw.port.take()) {
            Some(p) => Some(parse_port(&p).ok_or_else(|| {
                self.fail(
                    FailureKind::InvalidField,
                    "端口要是 1 到 65535 之间的整数。",
                )
            })?),
            None => None,
        };
        let port = match port {
            Some(p) => p,
            None => {
                // Hysteria2 may give only a port list.
                let Some(spec) = raw.ports.as_deref() else {
                    return Err(self.fail(FailureKind::MissingField, "没有写端口。"));
                };
                parse_port_ranges(spec)
                    .and_then(|r| r.first().map(|r| r.start))
                    .ok_or_else(|| {
                        self.fail(
                            FailureKind::InvalidField,
                            "端口跳跃写得不对，要写成“443,20000-30000”这样，最多 16 段。",
                        )
                    })?
            }
        };
        Ok(ServerEndpoint { host, port })
    }

    fn name(&mut self, raw: &mut Raw, protocol: Protocol, server: &ServerEndpoint) -> DisplayName {
        if let Some(clean) = raw.name.take().as_deref().and_then(clean_name) {
            if clean.truncated {
                self.note(Notice::new(NoticeCode::NameTruncated, "名称太长，截短了。"));
            }
            if clean.changed {
                self.note(Notice::new(
                    NoticeCode::NameCleaned,
                    "名称里的换行、控制字符或看不见的字符去掉了。",
                ));
            }
            return DisplayName::from_clean(clean.value);
        }
        self.note(Notice::new(
            NoticeCode::NameGenerated,
            "导入的内容没有给名称，按协议和服务器起了一个。",
        ));
        let generated = format!(
            "{} {}:{}",
            protocol.display_name(),
            server.host.to_display_host(),
            server.port
        );
        DisplayName::new(&generated)
            .unwrap_or_else(|_| DisplayName::from_clean(protocol.display_name().to_owned()))
    }

    fn fingerprint(&mut self, value: Option<String>, field: &str) -> Option<Fingerprint> {
        let v = nonempty(value)?;
        if v.eq_ignore_ascii_case("none") {
            return None;
        }
        match Fingerprint::parse(&v) {
            Some(f) => Some(f),
            // A name was written: the line keeps a browser fingerprint, the one closest to what
            // most clients mean, and the user is told.
            None => {
                self.note(Notice::field(
                    NoticeCode::FingerprintReplaced,
                    field,
                    format!(
                        "这条线路写的浏览器指纹“{}”轻舟不认识，改用了 chrome。",
                        short_name(&v)
                    ),
                ));
                Some(Fingerprint::Chrome)
            }
        }
    }

    fn tls(
        &mut self,
        raw: &mut Raw,
        allow_fingerprint: bool,
        default_sni: Option<&Host>,
    ) -> Result<TlsOptions, ImportFailure> {
        let server_name = match nonempty(raw.sni.take()) {
            Some(s) => Some(self.host(&s, "TLS 服务器名（SNI）")?),
            None => default_sni.cloned(),
        };
        let mut alpn = Vec::new();
        for a in std::mem::take(&mut raw.alpn) {
            let a = a.trim();
            if a.is_empty() {
                continue;
            }
            match Alpn::parse(a) {
                Ok(v) if alpn.len() < MAX_LIST_ITEMS => {
                    if !alpn.contains(&v) {
                        alpn.push(v);
                    }
                }
                _ => self.note(Notice::field(
                    NoticeCode::ValueReplaced,
                    "alpn",
                    "ALPN 里有写错或多出来的，只留了能用的。",
                )),
            }
        }
        let fingerprint = if allow_fingerprint {
            self.fingerprint(raw.fingerprint.take(), "fingerprint")
        } else {
            if nonempty(raw.fingerprint.take()).is_some() {
                self.note(Notice::field(
                    NoticeCode::DroppedField,
                    "fingerprint",
                    "这种协议基于 QUIC，用不上浏览器指纹，没有带进来。",
                ));
            }
            None
        };
        let pins: Vec<String> = std::mem::take(&mut raw.spki_pins)
            .into_iter()
            .filter(|p| !p.trim().is_empty())
            .collect();
        let verify = if !pins.is_empty() {
            if pins.len() > MAX_LIST_ITEMS {
                return Err(self.fail(FailureKind::InvalidField, "公钥指纹最多 8 个。"));
            }
            let mut parsed = Vec::new();
            for p in &pins {
                parsed.push(
                    SpkiPin::parse(p).map_err(|e| self.fail(FailureKind::InvalidField, e.0))?,
                );
            }
            if raw.insecure {
                self.note(Notice::field(
                    NoticeCode::DroppedField,
                    "insecure",
                    "已经固定了公钥指纹，“不校验证书”没有带进来。",
                ));
            }
            CertVerify::PinnedPublicKey(parsed)
        } else if let Some(pem) = nonempty(raw.cert_pem.take()) {
            let cert = PemCertificate::parse(&pem)
                .map_err(|e| self.fail(FailureKind::InvalidField, e.0))?;
            if raw.insecure {
                self.note(Notice::field(
                    NoticeCode::DroppedField,
                    "insecure",
                    "已经指定了信任的证书，“不校验证书”没有带进来。",
                ));
            }
            CertVerify::Certificate(cert)
        } else if raw.insecure {
            let hash_note = if raw.cert_hash {
                "（导入的内容给的是整张证书的指纹，网络核心只能固定公钥指纹，没法换用）"
            } else {
                ""
            };
            match self.ctx.options.insecure {
                InsecurePolicy::Reject => {
                    return Err(self.fail(
                        FailureKind::InsecureRejected,
                        format!(
                            "这条线路要求不校验服务器证书{hash_note}。不校验证书时，中间人可以冒充服务器、读取和篡改流量，所以默认不导入；确认可信后，可以在导入时选择允许。"
                        ),
                    ));
                }
                InsecurePolicy::Allow => {
                    self.note(Notice::new(
                        NoticeCode::CertificateUnchecked,
                        format!("这条线路不校验服务器证书{hash_note}，按你的选择导入了。"),
                    ));
                    CertVerify::Insecure
                }
            }
        } else {
            if raw.cert_hash {
                self.note(Notice::new(
                    NoticeCode::PinNotConvertible,
                    "导入的内容给的是整张证书的指纹，网络核心只能固定公钥指纹，改成了按系统证书校验。",
                ));
            }
            CertVerify::System
        };
        Ok(TlsOptions {
            server_name,
            alpn,
            fingerprint,
            verify,
        })
    }

    fn reality(
        &mut self,
        raw: &mut Raw,
        server: &ServerEndpoint,
    ) -> Result<RealityOptions, ImportFailure> {
        let pbk = nonempty(raw.reality_public_key.take()).ok_or_else(|| {
            self.fail(
                FailureKind::MissingField,
                "REALITY 要有公钥（pbk 或 public-key）。",
            )
        })?;
        let public_key =
            RealityPublicKey::parse(&pbk).map_err(|e| self.fail(FailureKind::InvalidField, e.0))?;
        let short_id = ShortId::parse(
            nonempty(raw.reality_short_id.take())
                .as_deref()
                .unwrap_or(""),
        )
        .map_err(|e| self.fail(FailureKind::InvalidField, e.0))?;
        let sni = match nonempty(raw.sni.take()) {
            Some(s) => self.host(&s, "REALITY 服务器名")?,
            None => server.host.clone(),
        };
        let Host::Domain(server_name) = sni else {
            return Err(self.fail(
                FailureKind::MissingField,
                "REALITY 的服务器名（sni）要是一个域名。",
            ));
        };
        let fingerprint = match self.fingerprint(raw.fingerprint.take(), "fingerprint") {
            Some(f) => f,
            None => {
                self.note(Notice::new(
                    NoticeCode::ValueReplaced,
                    "REALITY 一定要有浏览器指纹，这里没有给，用了 chrome。",
                ));
                Fingerprint::Chrome
            }
        };
        if raw.insecure {
            self.note(Notice::field(
                NoticeCode::DroppedField,
                "insecure",
                "REALITY 用不上“不校验证书”，没有带进来。",
            ));
        }
        for (field, present) in [
            ("alpn", !raw.alpn.is_empty()),
            (
                "pinned certificate",
                !raw.spki_pins.is_empty() || raw.cert_pem.is_some(),
            ),
        ] {
            if present {
                self.note(Notice::field(
                    NoticeCode::DroppedField,
                    field,
                    reality_unused(field),
                ));
            }
        }
        Ok(RealityOptions {
            server_name,
            fingerprint,
            public_key,
            short_id,
        })
    }

    fn transport(&mut self, raw: &mut Raw) -> Result<Option<Transport>, ImportFailure> {
        let network = nonempty(raw.network.take())
            .map(|n| n.to_ascii_lowercase())
            .unwrap_or_default();
        let header_type = nonempty(raw.header_type.take())
            .map(|h| h.to_ascii_lowercase())
            .unwrap_or_default();
        let host_header = |b: &mut Self, raw: &mut Raw| -> Option<Host> {
            let first = std::mem::take(&mut raw.host_header)
                .into_iter()
                .map(|h| h.trim().to_owned())
                .find(|h| !h.is_empty())?;
            match parse_host(&first) {
                Ok(p) => Some(p.host),
                Err(_) => {
                    b.note(Notice::field(
                        NoticeCode::DroppedField,
                        "host",
                        "Host 请求头写得不对，没有带进来。",
                    ));
                    None
                }
            }
        };
        let path = |b: &Self, raw: &mut Raw| -> Result<String, ImportFailure> {
            let p = nonempty(raw.path.take()).unwrap_or_else(|| "/".to_owned());
            let p = if p.starts_with('/') {
                p
            } else {
                format!("/{p}")
            };
            if HttpPath::parse(&p).is_err() {
                return Err(b.fail(
                    FailureKind::InvalidField,
                    "传输路径只能用英文字母、数字和符号，不能有空格。",
                ));
            }
            Ok(p)
        };
        match network.as_str() {
            "" | "tcp" | "raw" | "none" => {
                if !header_type.is_empty() && header_type != "none" {
                    return Err(self.fail(
                        FailureKind::UnsupportedFeature,
                        format!("轻舟不支持 TCP 的“{}”伪装头。", short_name(&header_type)),
                    ));
                }
                Ok(None)
            }
            "ws" | "websocket" => {
                let full = path(self, raw)?;
                let (path_text, path_ed) = split_early_data(&full);
                let path_text = HttpPath::parse(&path_text)
                    .map_err(|e| self.fail(FailureKind::InvalidField, e.0))?;
                let host = host_header(self, raw);
                let explicit = match nonempty(raw.ws_max_early_data.take()) {
                    Some(t) => Some(parse_small_number(&t).ok_or_else(|| {
                        self.fail(FailureKind::InvalidField, "“max_early_data”要是整数。")
                    })?),
                    None => None,
                };
                let header = match nonempty(raw.ws_early_data_header.take()) {
                    Some(h) => Some(
                        HeaderName::parse(&h)
                            .map_err(|e| self.fail(FailureKind::InvalidField, e.0))?,
                    ),
                    None => None,
                };
                let max = explicit.or(path_ed).filter(|m| *m > 0);
                let early_data =
                    match max {
                        Some(m) => {
                            let m = u16::try_from(m).ok().and_then(NonZeroU16::new).ok_or_else(
                                || {
                                    self.fail(
                                        FailureKind::InvalidField,
                                        "early data 长度要在 1 到 65535 之间。",
                                    )
                                },
                            )?;
                            let header_name = match (header, path_ed.is_some()) {
                                (Some(h), _) => Some(h),
                                // Xray's "?ed=" path form sends early data in this header.
                                (None, true) => HeaderName::parse("Sec-WebSocket-Protocol").ok(),
                                (None, false) => None,
                            };
                            Some(WsEarlyData {
                                max_bytes: m,
                                header_name,
                            })
                        }
                        None => None,
                    };
                Ok(Some(Transport::Ws {
                    path: path_text,
                    host,
                    early_data,
                }))
            }
            "grpc" | "gun" => {
                let name = nonempty(raw.service_name.take().or_else(|| raw.path.take()))
                    .ok_or_else(|| {
                        self.fail(
                            FailureKind::MissingField,
                            "gRPC 要有服务名（serviceName）。",
                        )
                    })?;
                let service_name = ServiceName::parse(name.trim_start_matches('/'))
                    .map_err(|e| self.fail(FailureKind::InvalidField, e.0))?;
                Ok(Some(Transport::Grpc { service_name }))
            }
            "httpupgrade" => {
                let p = path(self, raw)?;
                let path =
                    HttpPath::parse(&p).map_err(|e| self.fail(FailureKind::InvalidField, e.0))?;
                let host = host_header(self, raw);
                Ok(Some(Transport::HttpUpgrade { path, host }))
            }
            "h2" | "http" => {
                let p = path(self, raw)?;
                let path =
                    HttpPath::parse(&p).map_err(|e| self.fail(FailureKind::InvalidField, e.0))?;
                let mut hosts = Vec::new();
                for h in std::mem::take(&mut raw.host_header) {
                    for part in h.split(',') {
                        let part = part.trim();
                        if part.is_empty() {
                            continue;
                        }
                        match parse_host(part) {
                            Ok(p) if hosts.len() < MAX_LIST_ITEMS => hosts.push(p.host),
                            _ => self.note(Notice::field(
                                NoticeCode::DroppedField,
                                "host",
                                "HTTP 伪装域名里有写错或多出来的，只留了能用的。",
                            )),
                        }
                    }
                }
                Ok(Some(Transport::Http { hosts, path }))
            }
            other => Err(self.fail(
                FailureKind::UnsupportedFeature,
                format!(
                    "轻舟不支持传输方式“{}”，可以用的有 tcp、ws、grpc、httpupgrade、h2。",
                    short_name(other)
                ),
            )),
        }
    }

    fn uuid(&self, raw: &mut Raw) -> Result<UserId, ImportFailure> {
        let s = raw
            .uuid
            .take()
            .ok_or_else(|| self.fail(FailureKind::MissingField, "没有写用户 ID（UUID）。"))?;
        UserId::parse(&fixed_form(&s)).ok_or_else(|| {
            self.fail(
                FailureKind::InvalidField,
                "用户 ID 写得不对，要是标准的 UUID，像“12345678-abcd-4ef0-8123-456789abcdef”。",
            )
        })
    }

    fn password(&self, raw: &mut Raw) -> Result<Secret, ImportFailure> {
        raw.password
            .take()
            .ok_or_else(|| self.fail(FailureKind::MissingField, "没有写密码。"))
    }

    fn openvpn(
        &mut self,
        raw: &mut Raw,
        server: &ServerEndpoint,
    ) -> Result<OpenVpnSpec<crate::model::Full>, ImportFailure> {
        let invalid = FailureKind::InvalidField;
        let mut o = raw.openvpn.take().map(|b| *b).unwrap_or_default();
        let network = match nonempty(raw.network.take())
            .map(|n| n.to_ascii_lowercase())
            .as_deref()
        {
            None | Some("udp" | "udp4" | "udp6") => OpenVpnNetwork::Udp,
            Some("tcp" | "tcp4" | "tcp6" | "tcp-client" | "tcp4-client" | "tcp6-client") => {
                OpenVpnNetwork::Tcp
            }
            Some(other) => {
                return Err(self.fail(
                    FailureKind::UnsupportedFeature,
                    format!(
                        "OpenVPN 的传输方式只能是 udp 或 tcp，不支持“{}”。",
                        short_name(other)
                    ),
                ));
            }
        };
        let certificate = |b: &Self, pem: &str, what: &str| {
            PemCertificate::parse(pem).map_err(|e| b.fail(invalid, format!("{what}：{}", e.0)))
        };
        let ca = nonempty(o.ca.take()).ok_or_else(|| {
            self.fail(
                FailureKind::MissingField,
                "OpenVPN 配置里没有 CA 证书（ca），没法确认服务器是不是真的。",
            )
        })?;
        let ca = certificate(self, &ca, "CA 证书")?;
        let client = match (nonempty(o.client_certificate.take()), o.client_key.take()) {
            (None, None) => None,
            (Some(c), Some(key)) => Some(OpenVpnClientCertificate {
                certificate: certificate(self, &c, "客户端证书")?,
                key,
            }),
            _ => {
                return Err(self.fail(
                    FailureKind::MissingField,
                    "客户端证书（cert）和它的私钥（key）要一起有，这里只有一个。",
                ));
            }
        };
        let control = match (nonempty(o.control_kind.take()), o.control_key.take()) {
            (None, None) => None,
            (Some(kind), Some(key)) => {
                let kind = ControlWrapKind::parse(&kind).ok_or_else(|| {
                    self.fail(
                        FailureKind::UnsupportedFeature,
                        format!("轻舟不认识控制通道保护方式“{}”。", short_name(&kind)),
                    )
                })?;
                let direction = match nonempty(o.control_direction.take()).as_deref() {
                    None => None,
                    Some("0") => Some(KeyDirection::Server),
                    Some("1") => Some(KeyDirection::Client),
                    Some(d) => Some(KeyDirection::parse(d).ok_or_else(|| {
                        self.fail(invalid, "密钥方向（key-direction）要是 0 或 1。")
                    })?),
                };
                Some(OpenVpnControlWrap {
                    kind,
                    direction,
                    key,
                })
            }
            _ => {
                return Err(self.fail(
                    FailureKind::MissingField,
                    "控制通道保护要同时有方式和密钥，这里只有一个。",
                ));
            }
        };
        let username = nonempty(o.username.take());
        let password = raw.password.take();
        let login = (o.login || username.is_some() || password.is_some()).then(|| OpenVpnLogin {
            username: username.unwrap_or_default(),
            password,
        });
        if login
            .as_ref()
            .is_some_and(|l| l.username.is_empty() || l.password.is_none())
        {
            self.note(Notice::field(
                NoticeCode::LoginMissing,
                "auth-user-pass",
                "这条线路要用账号密码登录，配置里没有写全；请在线路参数里填好再连接。",
            ));
        }
        let server_name = match nonempty(o.server_name.take()) {
            None => None,
            Some(value) => {
                let check = match nonempty(o.server_name_check.take()) {
                    None => OpenVpnNameCheck::Subject,
                    Some(c) => OpenVpnNameCheck::parse(&c).ok_or_else(|| {
                        self.fail(
                            FailureKind::UnsupportedFeature,
                            format!(
                                "轻舟不认识“verify-x509-name”的核对方式“{}”。",
                                short_name(&c)
                            ),
                        )
                    })?,
                };
                Some(OpenVpnServerName { value, check })
            }
        };
        if !o.require_server_role && server_name.is_none() {
            self.note(Notice::new(
                NoticeCode::ServerRoleUnchecked,
                "配置里没有要求核对服务器证书的用途（remote-cert-tls server），持有同一服务方客户端证书的人有可能冒充服务器。",
            ));
        }
        let (ciphers, fallback_cipher) = self.openvpn_ciphers(&mut o)?;
        let auth = match nonempty(o.auth.take()) {
            None => OpenVpnDigest::Sha1,
            Some(a) => OpenVpnDigest::parse(&a.replace("SHA-", "SHA").replace("sha-", "sha"))
                .ok_or_else(|| {
                    self.fail(
                        FailureKind::UnsupportedFeature,
                        format!(
                            "轻舟不支持 OpenVPN 的校验算法“{}”，可以用的有 SHA1、SHA224、SHA256、SHA384、SHA512。",
                            short_name(&a)
                        ),
                    )
                })?,
        };
        let compression = match nonempty(o.compression.take()).as_deref() {
            None | Some("compress migrate") => None,
            Some("comp-lzo no") => Some(OpenVpnCompression::LzoStub),
            Some("comp-lzo" | "comp-lzo yes" | "comp-lzo adaptive" | "compress lzo") => {
                Some(OpenVpnCompression::Lzo)
            }
            Some("compress" | "compress stub") => Some(OpenVpnCompression::Stub),
            Some("compress stub-v2") => Some(OpenVpnCompression::StubV2),
            Some("compress lz4") => Some(OpenVpnCompression::Lz4),
            Some("compress lz4-v2") => Some(OpenVpnCompression::Lz4V2),
            Some(other) => {
                return Err(self.fail(
                    FailureKind::UnsupportedFeature,
                    format!("轻舟不支持 OpenVPN 的压缩设置“{}”。", short_name(other)),
                ));
            }
        };
        Ok(OpenVpnSpec {
            server: server.clone(),
            network,
            login,
            ca,
            client,
            control,
            server_name,
            require_server_role: o.require_server_role,
            ciphers,
            fallback_cipher,
            auth,
            compression,
        })
    }

    /// The ciphers to offer. As OpenVPN 2.6 does, the modern ones are offered even when a file
    /// names only an old `cipher`; that one is added and used with servers that do not negotiate.
    fn openvpn_ciphers(
        &mut self,
        o: &mut RawOpenVpn,
    ) -> Result<(Vec<OpenVpnCipher>, Option<OpenVpnCipher>), ImportFailure> {
        let refuse = |b: &Self, c: &str| {
            b.fail(
                FailureKind::UnsupportedFeature,
                format!(
                    "OpenVPN 加密方式“{}”已经不安全或轻舟不支持，请让服务方改用 AES-GCM、AES-CBC 或 CHACHA20-POLY1305。",
                    short_name(c)
                ),
            )
        };
        let mut offered: Vec<OpenVpnCipher> = Vec::new();
        let mut skipped: Option<String> = None;
        if let Some(list) = nonempty(o.data_ciphers.take()) {
            for item in list.split(':').map(str::trim).filter(|s| !s.is_empty()) {
                let name = item.trim_start_matches('?');
                if name.eq_ignore_ascii_case("DEFAULT") {
                    offered.extend(OpenVpnCipher::DEFAULTS);
                } else if let Some(c) = OpenVpnCipher::parse(name) {
                    offered.push(c);
                } else if skipped.is_none() {
                    skipped = Some(name.to_owned());
                }
            }
            if offered.is_empty() {
                return Err(refuse(self, skipped.as_deref().unwrap_or(&list)));
            }
        } else {
            offered.extend(OpenVpnCipher::DEFAULTS);
        }
        // `cipher` alone is also what OpenVPN before 2.4 used without negotiating.
        let fallback = match nonempty(o.fallback_cipher.take()).or(nonempty(o.cipher.take())) {
            None => None,
            Some(name) => match OpenVpnCipher::parse(&name) {
                Some(c) => {
                    offered.push(c);
                    Some(c)
                }
                // Servers since 2.4 negotiate a modern cipher whatever the file names here.
                None => {
                    skipped.get_or_insert(name);
                    None
                }
            },
        };
        if let Some(name) = skipped {
            self.note(Notice::field(
                NoticeCode::ValueReplaced,
                "cipher",
                format!(
                    "加密方式“{}”已经不安全或轻舟不支持，没有带进来；服务器只支持它的话会连不上。",
                    short_name(&name)
                ),
            ));
        }
        let mut unique: Vec<OpenVpnCipher> = Vec::new();
        for c in offered {
            if !unique.contains(&c) {
                unique.push(c);
            }
        }
        Ok((unique, fallback))
    }

    fn ss_method(&self, method: Option<String>) -> Result<SsMethod, ImportFailure> {
        let m = nonempty(method)
            .ok_or_else(|| self.fail(FailureKind::MissingField, "没有写加密方式。"))?;
        if let Some(parsed) = SsMethod::parse(&m) {
            return Ok(parsed);
        }
        let lower = m.to_ascii_lowercase();
        let weak = [
            "none",
            "plain",
            "dummy",
            "table",
            "rc4",
            "rc4-md5",
            "chacha20",
            "chacha20-ietf",
            "xchacha20",
            "bf-cfb",
            "salsa20",
        ];
        if weak.contains(&lower.as_str())
            || lower.ends_with("-cfb")
            || lower.ends_with("-ctr")
            || lower.ends_with("-ofb")
        {
            return Err(self.fail(
                FailureKind::UnsupportedFeature,
                format!(
                    "加密方式“{}”不认证数据，已经不安全，轻舟不支持；请改用 AEAD 或 2022 系列。",
                    short_name(&m)
                ),
            ));
        }
        Err(self.fail(
            FailureKind::InvalidField,
            format!("加密方式“{}”轻舟不认识。", short_name(&m)),
        ))
    }
}

/// Splits Xray's `?ed=2048` early-data suffix off a WebSocket path.
fn split_early_data(path: &str) -> (String, Option<u32>) {
    let Some((base, query)) = path.split_once('?') else {
        return (path.to_owned(), None);
    };
    let mut ed = None;
    let mut rest = Vec::new();
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some(("ed", v)) if ed.is_none() => match parse_small_number(v) {
                Some(n) => ed = Some(n),
                None => rest.push(pair),
            },
            _ => rest.push(pair),
        }
    }
    if ed.is_none() {
        return (path.to_owned(), None);
    }
    if rest.is_empty() {
        (base.to_owned(), ed)
    } else {
        (format!("{base}?{}", rest.join("&")), ed)
    }
}

/// Validates the raw fields of one entry and builds the draft.
pub(crate) fn finish(
    protocol: Protocol,
    mut raw: Raw,
    ctx: &Ctx<'_>,
) -> Result<ImportedNode, ImportFailure> {
    let mut b = Builder {
        excerpt: std::mem::take(&mut raw.excerpt),
        notices: std::mem::take(&mut raw.notices),
        ctx,
    };
    let server = b.server(&mut raw)?;
    let name = b.name(&mut raw, protocol, &server);
    let default_sni = match &server.host {
        Host::Domain(_) => Some(server.host.clone()),
        Host::Ip(_) => None,
    };
    let spec = match protocol {
        Protocol::Shadowsocks | Protocol::ShadowTls => {
            let method = b.ss_method(raw.method.take())?;
            let password = b.password(&mut raw)?;
            if raw.stls || protocol == Protocol::ShadowTls {
                let version = nonempty(raw.stls_version.take());
                if version.as_deref() != Some("3") {
                    return Err(b.fail(
                        FailureKind::UnsupportedFeature,
                        "轻舟只支持 ShadowTLS v3（v1、v2 的认证较弱），版本号要是 3。",
                    ));
                }
                let stls_password = raw
                    .stls_password
                    .take()
                    .ok_or_else(|| b.fail(FailureKind::MissingField, "ShadowTLS 没有写密码。"))?;
                let sni = nonempty(raw.stls_server_name.take()).ok_or_else(|| {
                    b.fail(
                        FailureKind::MissingField,
                        "ShadowTLS 没有写握手站点（host 或 server_name）。",
                    )
                })?;
                let Host::Domain(server_name) = b.host(&sni, "ShadowTLS 握手站点")? else {
                    return Err(b.fail(FailureKind::InvalidField, "ShadowTLS 握手站点要是域名。"));
                };
                let fp_raw = raw
                    .stls_fingerprint
                    .take()
                    .or_else(|| raw.fingerprint.take());
                let fingerprint = b
                    .fingerprint(fp_raw, "fingerprint")
                    .unwrap_or(Fingerprint::Chrome);
                if raw.insecure {
                    b.note(Notice::field(
                        NoticeCode::DroppedField,
                        "insecure",
                        "ShadowTLS 握手站点的证书一定会校验，“不校验证书”没有带进来。",
                    ));
                }
                if raw.udp == Some(true) {
                    b.note(Notice::new(
                        NoticeCode::ValueReplaced,
                        "这条线路（ShadowTLS）只能走 TCP，UDP 流量不会经过它。",
                    ));
                }
                NodeSpec::ShadowTls(ShadowTlsSpec {
                    server: server.clone(),
                    password: stls_password,
                    server_name,
                    fingerprint,
                    method,
                    ss_password: password,
                })
            } else {
                NodeSpec::Shadowsocks(ShadowsocksSpec {
                    server: server.clone(),
                    method,
                    password,
                    udp: raw.udp.unwrap_or(true),
                })
            }
        }
        Protocol::Vmess => {
            let uuid = b.uuid(&mut raw)?;
            if let Some(aid) = nonempty(raw.alter_id.take()) {
                match parse_small_number(&aid) {
                    Some(0) => {}
                    Some(_) => {
                        return Err(b.fail(
                            FailureKind::UnsupportedFeature,
                            "旧版 VMess 认证（alterId 大于 0）已经不安全，轻舟不支持；请让服务方改用 alterId 0（AEAD）。",
                        ));
                    }
                    None => return Err(b.fail(FailureKind::InvalidField, "“alterId”要是整数。")),
                }
            }
            let security = match nonempty(raw.vmess_security.take())
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
            {
                None | Some("auto") => VmessSecurity::Auto,
                Some("aes-128-gcm") => VmessSecurity::Aes128Gcm,
                Some("chacha20-poly1305" | "chacha20-ietf-poly1305") => {
                    VmessSecurity::Chacha20Poly1305
                }
                Some("none") => VmessSecurity::None,
                Some(other) => {
                    return Err(b.fail(
                        FailureKind::UnsupportedFeature,
                        format!("轻舟不支持 VMess 加密方式“{}”，可以用的有 auto、aes-128-gcm、chacha20-poly1305、none。", short_name(other)),
                    ));
                }
            };
            let tls = match nonempty(raw.security.take())
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
            {
                None | Some("none") | Some("false") => {
                    discard_tls_fields(&mut b, &mut raw);
                    Security::None
                }
                Some("tls") | Some("true") => {
                    Security::Tls(b.tls(&mut raw, true, default_sni.as_ref())?)
                }
                Some(other) => {
                    return Err(b.fail(
                        FailureKind::UnsupportedFeature,
                        format!("轻舟不支持 VMess 用“{}”安全层。", short_name(other)),
                    ));
                }
            };
            let transport = b.transport(&mut raw)?;
            NodeSpec::Vmess(VmessSpec {
                server: server.clone(),
                uuid,
                security,
                tls,
                transport,
            })
        }
        Protocol::Vless => {
            let uuid = b.uuid(&mut raw)?;
            if let Some(enc) = nonempty(raw.vless_encryption.take())
                && !enc.eq_ignore_ascii_case("none")
            {
                return Err(b.fail(
                    FailureKind::UnsupportedFeature,
                    "VLESS 的 encryption 要是 none，轻舟不支持其他设置。",
                ));
            }
            let flow = match nonempty(raw.flow.take())
                .map(|f| f.to_ascii_lowercase())
                .as_deref()
            {
                None => None,
                Some("xtls-rprx-vision") => Some(VlessFlow::Vision),
                Some("xtls-rprx-vision-udp443") => {
                    b.note(Notice::new(
                        NoticeCode::ValueReplaced,
                        "流控“xtls-rprx-vision-udp443”按“xtls-rprx-vision”处理了。",
                    ));
                    Some(VlessFlow::Vision)
                }
                Some(other) => {
                    return Err(b.fail(
                        FailureKind::UnsupportedFeature,
                        format!(
                            "轻舟不支持流控“{}”，只支持 xtls-rprx-vision。",
                            short_name(other)
                        ),
                    ));
                }
            };
            let security = match nonempty(raw.security.take())
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
            {
                None | Some("none") | Some("false") => {
                    return Err(b.fail(
                        FailureKind::UnsupportedFeature,
                        "这条 VLESS 线路既没有 TLS 也没有 REALITY，连接不加密（VLESS 本身不加密），轻舟不支持。",
                    ));
                }
                Some("tls") | Some("true") => {
                    Security::Tls(b.tls(&mut raw, true, default_sni.as_ref())?)
                }
                Some("reality") => Security::Reality(b.reality(&mut raw, &server)?),
                Some(other) => {
                    return Err(b.fail(
                        FailureKind::UnsupportedFeature,
                        format!("轻舟不支持 VLESS 用“{}”安全层。", short_name(other)),
                    ));
                }
            };
            let transport = b.transport(&mut raw)?;
            NodeSpec::Vless(VlessSpec {
                server: server.clone(),
                uuid,
                flow,
                security,
                transport,
            })
        }
        Protocol::Trojan => {
            let password = b.password(&mut raw)?;
            match nonempty(raw.security.take())
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
            {
                None | Some("tls") | Some("true") => {}
                Some(other) => {
                    return Err(b.fail(
                        FailureKind::UnsupportedFeature,
                        format!("Trojan 只能用 TLS，轻舟不支持“{}”。", short_name(other)),
                    ));
                }
            }
            let tls = b.tls(&mut raw, true, default_sni.as_ref())?;
            let transport = b.transport(&mut raw)?;
            NodeSpec::Trojan(TrojanSpec {
                server: server.clone(),
                password,
                tls,
                transport,
            })
        }
        Protocol::AnyTls => {
            let password = b.password(&mut raw)?;
            match nonempty(raw.security.take())
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
            {
                None | Some("tls") | Some("true") => {}
                Some(other) => {
                    return Err(b.fail(
                        FailureKind::UnsupportedFeature,
                        format!("AnyTLS 只能用 TLS，轻舟不支持“{}”。", short_name(other)),
                    ));
                }
            }
            let tls = b.tls(&mut raw, true, default_sni.as_ref())?;
            if b.transport(&mut raw)?.is_some() {
                return Err(b.fail(
                    FailureKind::UnsupportedFeature,
                    "AnyTLS 只能直接连接，不能再套 WebSocket、gRPC 等传输方式。",
                ));
            }
            NodeSpec::AnyTls(AnyTlsSpec {
                server: server.clone(),
                password,
                tls,
            })
        }
        Protocol::Hysteria2 => {
            let password = b.password(&mut raw)?;
            let hopping = match nonempty(raw.ports.take()) {
                Some(spec) => {
                    let ranges = parse_port_ranges(&spec).ok_or_else(|| {
                        b.fail(
                            FailureKind::InvalidField,
                            "端口跳跃写得不对，要写成“443,20000-30000”这样，最多 16 段。",
                        )
                    })?;
                    let single = matches!(ranges.as_slice(), [r] if r.start == r.end && r.start == server.port);
                    if single {
                        None
                    } else {
                        let interval_secs = match nonempty(raw.hop_interval.take()) {
                            Some(t) => match parse_seconds(&t) {
                                Some(s) if (5..=3600).contains(&s) => Some(s),
                                _ => {
                                    b.note(Notice::field(
                                        NoticeCode::ValueReplaced,
                                        "hop_interval",
                                        "端口跳跃间隔要在 5 到 3600 秒之间，改用了默认的 30 秒。",
                                    ));
                                    None
                                }
                            },
                            None => None,
                        };
                        Some(PortHopping {
                            ranges,
                            interval_secs,
                        })
                    }
                }
                None => None,
            };
            let obfs = match nonempty(raw.obfs.take())
                .map(|o| o.to_ascii_lowercase())
                .as_deref()
            {
                None | Some("none") => None,
                Some(kind @ ("salamander" | "gecko")) => {
                    let kind = if kind == "salamander" {
                        ObfsKind::Salamander
                    } else {
                        ObfsKind::Gecko
                    };
                    let password = raw.obfs_password.take().ok_or_else(|| {
                        b.fail(
                            FailureKind::MissingField,
                            "混淆没有写密码（obfs-password）。",
                        )
                    })?;
                    Some(Hy2Obfs { kind, password })
                }
                Some(other) => {
                    return Err(b.fail(
                        FailureKind::UnsupportedFeature,
                        format!(
                            "轻舟不支持混淆方式“{}”，可以用的有 salamander、gecko。",
                            short_name(other)
                        ),
                    ));
                }
            };
            let tls = b.tls(&mut raw, false, default_sni.as_ref())?;
            NodeSpec::Hysteria2(Hysteria2Spec {
                server: server.clone(),
                hopping,
                password,
                obfs,
                tls,
            })
        }
        Protocol::Tuic => {
            let uuid = b.uuid(&mut raw)?;
            let password = raw.password.take().ok_or_else(|| {
                b.fail(
                    FailureKind::UnsupportedFeature,
                    "没有写密码：轻舟只支持 TUIC v5（要有 UUID 和密码），不支持只有 token 的 v4。",
                )
            })?;
            let congestion = match nonempty(raw.tuic_congestion.take())
                .map(|c| c.to_ascii_lowercase())
                .as_deref()
            {
                None | Some("cubic") => TuicCongestion::Cubic,
                Some("new_reno" | "newreno" | "new-reno") => TuicCongestion::NewReno,
                Some("bbr") => TuicCongestion::Bbr,
                Some(_) => {
                    b.note(Notice::field(
                        NoticeCode::ValueReplaced,
                        "congestion_control",
                        "写的拥塞控制算法轻舟不认识，改用了 cubic。",
                    ));
                    TuicCongestion::Cubic
                }
            };
            let udp_relay_mode = match nonempty(raw.tuic_udp_relay.take())
                .map(|c| c.to_ascii_lowercase())
                .as_deref()
            {
                None | Some("native") => TuicUdpRelay::Native,
                Some("quic") => TuicUdpRelay::Quic,
                Some(_) => {
                    b.note(Notice::field(
                        NoticeCode::ValueReplaced,
                        "udp_relay_mode",
                        "写的 UDP 转发模式轻舟不认识，改用了 native。",
                    ));
                    TuicUdpRelay::Native
                }
            };
            let tls = b.tls(&mut raw, false, default_sni.as_ref())?;
            NodeSpec::Tuic(TuicSpec {
                server: server.clone(),
                uuid,
                password,
                congestion,
                udp_relay_mode,
                tls,
            })
        }
        Protocol::WireGuard => {
            let private_key = raw
                .wg_private_key
                .take()
                .ok_or_else(|| b.fail(FailureKind::MissingField, "WireGuard 没有写私钥。"))?;
            let private_key =
                crate::model::canonical_key32(&fixed_form(&private_key)).ok_or_else(|| {
                    b.fail(
                        FailureKind::InvalidField,
                        "WireGuard 私钥写得不对，要是 32 字节的 base64。",
                    )
                })?;
            let psk = match raw.wg_psk.take() {
                Some(p) => Some(crate::model::canonical_key32(&fixed_form(&p)).ok_or_else(
                    || {
                        b.fail(
                            FailureKind::InvalidField,
                            "WireGuard 预共享密钥写得不对，要是 32 字节的 base64。",
                        )
                    },
                )?),
                None => None,
            };
            let public = nonempty(raw.wg_public_key.take())
                .ok_or_else(|| b.fail(FailureKind::MissingField, "WireGuard 没有写对端公钥。"))?;
            let peer_public_key =
                WgPublicKey::parse(&public).map_err(|e| b.fail(FailureKind::InvalidField, e.0))?;
            let mut local_address = Vec::new();
            for a in std::mem::take(&mut raw.wg_address) {
                for part in a.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    if local_address.len() >= MAX_LIST_ITEMS {
                        return Err(
                            b.fail(FailureKind::InvalidField, "WireGuard 本地地址最多 8 个。")
                        );
                    }
                    let p = IpPrefix::parse(part).map_err(|e| {
                        b.fail(
                            FailureKind::InvalidField,
                            format!("WireGuard 本地地址写得不对：{}", e.0),
                        )
                    })?;
                    if !local_address.contains(&p) {
                        local_address.push(p);
                    }
                }
            }
            if local_address.is_empty() {
                return Err(b.fail(
                    FailureKind::MissingField,
                    "WireGuard 没有写本地地址（Address）。",
                ));
            }
            let mtu = match nonempty(raw.wg_mtu.take()) {
                Some(t) => match parse_small_number(&t) {
                    Some(m) if (1280..=1500).contains(&m) => m as u16,
                    _ => {
                        b.note(Notice::field(
                            NoticeCode::ValueReplaced,
                            "mtu",
                            "MTU 要在 1280 到 1500 之间，改用了 1280。",
                        ));
                        1280
                    }
                },
                None => 1280,
            };
            let keepalive_secs = match nonempty(raw.wg_keepalive.take()) {
                Some(t) => match parse_small_number(&t) {
                    Some(k) if k <= 600 => k as u16,
                    _ => {
                        b.note(Notice::field(
                            NoticeCode::ValueReplaced,
                            "persistent_keepalive",
                            "保活间隔要在 0 到 600 秒之间，写得不对，关掉了保活。",
                        ));
                        0
                    }
                },
                // Absent means off, as in wg-quick.
                None => 0,
            };
            let reserved = parse_reserved(std::mem::take(&mut raw.wg_reserved)).map_err(|()| {
                b.fail(
                    FailureKind::InvalidField,
                    "“reserved”写得不对，要是 3 个 0 到 255 的整数，或 3 字节的 base64。",
                )
            })?;
            let allowed = std::mem::take(&mut raw.wg_allowed_ips);
            let full: Vec<String> = allowed
                .iter()
                .flat_map(|a| a.split(','))
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            if !full.is_empty() && full.iter().any(|a| a != "0.0.0.0/0" && a != "::/0") {
                b.note(Notice::field(
                    NoticeCode::DroppedRoutingField,
                    "AllowedIPs",
                    "“AllowedIPs”没有带进来：哪些流量走这条线路由轻舟的分流决定。",
                ));
            }
            NodeSpec::WireGuard(WireGuardSpec {
                server: server.clone(),
                private_key,
                peer_public_key,
                pre_shared_key: psk,
                local_address,
                mtu,
                keepalive_secs,
                reserved,
            })
        }
        Protocol::OpenVpn => NodeSpec::OpenVpn(Box::new(b.openvpn(&mut raw, &server)?)),
    };
    spec.check()
        .map_err(|e| b.fail(FailureKind::InvalidField, e.message))?;
    let mut notices = b.notices;
    if notices.len() > MAX_NOTICES_PER_NODE {
        let extra = notices.len() - MAX_NOTICES_PER_NODE;
        notices.truncate(MAX_NOTICES_PER_NODE);
        notices.push(Notice::new(
            NoticeCode::MoreNotices,
            format!("还有 {extra} 条提示没有列出。"),
        ));
    }
    let source = NodeSource {
        origin: ctx.options.origin.clone(),
        format: ctx.format,
        base64_wrapped: ctx.base64_wrapped,
        dedup_key: spec.dedup_key(),
    };
    Ok(ImportedNode {
        draft: NodeDraft { name, source, spec },
        notices,
    })
}

/// TLS fields given to a node that ends up without TLS are reported, not silently dropped.
fn discard_tls_fields(b: &mut Builder<'_>, raw: &mut Raw) {
    let present = [
        ("sni", raw.sni.take().is_some_and(|s| !s.trim().is_empty())),
        ("alpn", !std::mem::take(&mut raw.alpn).is_empty()),
        (
            "fingerprint",
            raw.fingerprint.take().is_some_and(|s| !s.trim().is_empty()),
        ),
        ("pbk", raw.reality_public_key.take().is_some()),
    ];
    for (field, there) in present {
        if there {
            b.note(Notice::field(
                NoticeCode::DroppedField,
                field,
                format!("这条线路没有开 TLS，“{field}”没有带进来。"),
            ));
        }
    }
    raw.insecure = false;
}

fn parse_reserved(items: Vec<String>) -> Result<Option<[u8; 3]>, ()> {
    let parts: Vec<String> = items
        .iter()
        .flat_map(|s| s.split(','))
        .map(|s| {
            s.trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .to_owned()
        })
        .filter(|s| !s.is_empty())
        .collect();
    match parts.as_slice() {
        [] => Ok(None),
        [one] => {
            let bytes = crate::b64::decode_any(one, 3).ok_or(())?;
            <[u8; 3]>::try_from(bytes.as_slice())
                .map(Some)
                .map_err(|_| ())
        }
        [a, b, c] => {
            let p = |s: &str| -> Result<u8, ()> {
                if s.len() > 3 || !s.bytes().all(|x| x.is_ascii_digit()) {
                    return Err(());
                }
                s.parse::<u8>().map_err(|_| ())
            };
            let r = [p(a)?, p(b)?, p(c)?];
            Ok(if r == [0, 0, 0] { None } else { Some(r) })
        }
        _ => Err(()),
    }
}

/// Why REALITY drops a field, for the two fields it reports.
fn reality_unused(field: &str) -> String {
    if field == "alpn" {
        "REALITY 用不上“alpn”，没有带进来。".to_owned()
    } else {
        "REALITY 用不上指定的证书或公钥指纹，没有带进来。".to_owned()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn ports() {
        assert_eq!(parse_port("443").map(|p| p.get()), Some(443));
        assert!(parse_port("0").is_none());
        assert!(parse_port("65536").is_none());
        assert!(parse_port("+443").is_none());
        assert!(parse_port("44 3").is_none());
        let r = parse_port_ranges("443,5000-6000").unwrap();
        assert_eq!(r.len(), 2);
        assert!(parse_port_ranges("6000-5000").is_none());
        assert!(parse_port_ranges(&"1,".repeat(40)).is_none());
        assert_eq!(parse_port_ranges("20000:30000").unwrap().len(), 1);
    }

    #[test]
    fn early_data_split() {
        assert_eq!(
            split_early_data("/ws?ed=2048"),
            ("/ws".to_owned(), Some(2048))
        );
        assert_eq!(
            split_early_data("/ws?a=1&ed=2048"),
            ("/ws?a=1".to_owned(), Some(2048))
        );
        assert_eq!(split_early_data("/ws?a=1"), ("/ws?a=1".to_owned(), None));
    }

    #[test]
    fn reserved() {
        assert_eq!(
            parse_reserved(vec!["1,2,3".into()]).unwrap(),
            Some([1, 2, 3])
        );
        assert_eq!(parse_reserved(vec!["[0, 0, 0]".into()]).unwrap(), None);
        assert_eq!(
            parse_reserved(vec!["AQID".into()]).unwrap(),
            Some([1, 2, 3])
        );
        assert!(parse_reserved(vec!["1,2".into()]).is_err());
        assert!(parse_reserved(vec!["256,0,0".into()]).is_err());
    }
}
