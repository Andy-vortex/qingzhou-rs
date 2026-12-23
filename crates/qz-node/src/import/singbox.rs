//! sing-box configuration JSON (only `outbounds` and `endpoints` of supported types are read; routes,
//! DNS, inbounds and everything else are ignored) and SIP008 JSON.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

use super::build::{Raw, RawOpenVpn, failure, finish, secret};
use super::reader::{FieldError, Obj, depth_exceeds, scalar_text};
use super::uri::redacted;
use super::{Ctx, FailureKind, ImportFailure, ImportOptions, ImportedNode, Sink};
use crate::limits::MAX_DEPTH;
use crate::model::{Protocol, SourceFormat};
use crate::notice::{Notice, NoticeCode};
use crate::openvpn::{ControlWrapKind, pack_private_key};
use crate::text::short_name;

/// Most items in a `certificate` list (a chain written one line per item; 16 KiB of PEM is
/// about 260 lines of 64 characters).
const MAX_PEM_LINES: usize = 512;

const NON_PROXY_TYPES: &[&str] = &["direct", "block", "dns", "selector", "urltest", "bridge"];

pub(crate) fn import_json(
    text: &str,
    options: &ImportOptions,
    wrapped: bool,
    sink: &mut Sink,
) -> Option<SourceFormat> {
    let value: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            sink.push(Err(failure(
                FailureKind::Malformed,
                format!("JSON 写得不对（第 {} 行第 {} 列）。", e.line(), e.column()),
                &format!("JSON（{} 字节）", text.len()),
            )));
            return None;
        }
    };
    if depth_exceeds(&value, MAX_DEPTH) {
        sink.push(Err(failure(
            FailureKind::Malformed,
            "JSON 的层次太深。",
            &format!("JSON（{} 字节）", text.len()),
        )));
        return None;
    }
    match &value {
        Value::Object(root)
            if root.get("servers").is_some_and(Value::is_array)
                && !root.contains_key("outbounds") =>
        {
            let ctx = Ctx {
                options,
                format: SourceFormat::Sip008Json,
                base64_wrapped: wrapped,
            };
            sip008(root, &ctx, sink);
            Some(SourceFormat::Sip008Json)
        }
        Value::Object(root) if root.contains_key("outbounds") || root.contains_key("endpoints") => {
            let ctx = Ctx {
                options,
                format: SourceFormat::SingBoxJson,
                base64_wrapped: wrapped,
            };
            let mut items: Vec<(&Map<String, Value>, bool)> = Vec::new();
            for (key, is_endpoint) in [("outbounds", false), ("endpoints", true)] {
                match root.get(key) {
                    None | Some(Value::Null) => {}
                    Some(Value::Array(list)) => {
                        for v in list {
                            match v {
                                Value::Object(m) => items.push((m, is_endpoint)),
                                _ => sink.push(Err(failure(
                                    FailureKind::Malformed,
                                    format!("“{key}”里每一项都要是对象（{{…}}）。"),
                                    "JSON",
                                ))),
                            }
                        }
                    }
                    Some(_) => sink.push(Err(failure(
                        FailureKind::Malformed,
                        format!("“{key}”要是数组（[…]）。"),
                        "JSON",
                    ))),
                }
            }
            if root.keys().any(|k| k != "outbounds" && k != "endpoints") {
                sink.notice(Notice::new(
                    NoticeCode::IgnoredNonProxy,
                    "配置里的路由、DNS、入站等设置没有带进来，分流和 DNS 由轻舟决定。",
                ));
            }
            outbounds(&items, &ctx, sink);
            Some(SourceFormat::SingBoxJson)
        }
        Value::Array(list) => {
            let ctx = Ctx {
                options,
                format: SourceFormat::SingBoxJson,
                base64_wrapped: wrapped,
            };
            let items: Vec<(&Map<String, Value>, bool)> = list
                .iter()
                .filter_map(|v| v.as_object().map(|m| (m, false)))
                .collect();
            if items.len() != list.len() {
                sink.push(Err(failure(
                    FailureKind::Malformed,
                    "数组里每一项都要是对象（{…}）。",
                    "JSON",
                )));
            }
            outbounds(&items, &ctx, sink);
            Some(SourceFormat::SingBoxJson)
        }
        Value::Object(single) if single.contains_key("type") => {
            let ctx = Ctx {
                options,
                format: SourceFormat::SingBoxJson,
                base64_wrapped: wrapped,
            };
            outbounds(&[(single, false)], &ctx, sink);
            Some(SourceFormat::SingBoxJson)
        }
        _ => {
            sink.push(Err(failure(
                FailureKind::UnknownFormat,
                "这个 JSON 不是 sing-box 配置（没有 outbounds 或 endpoints），也不是 SIP008 订阅。",
                &format!("JSON（{} 字节）", text.len()),
            )));
            None
        }
    }
}

fn type_of(m: &Map<String, Value>) -> String {
    m.get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn tag_of(m: &Map<String, Value>) -> Option<&str> {
    m.get("tag").and_then(Value::as_str)
}

fn outbounds(items: &[(&Map<String, Value>, bool)], ctx: &Ctx<'_>, sink: &mut Sink) {
    // ShadowTLS outbounds referenced by a Shadowsocks detour form one node together.
    let stls_by_tag: HashMap<&str, &Map<String, Value>> = items
        .iter()
        .filter(|(m, _)| type_of(m) == "shadowtls")
        .filter_map(|(m, _)| tag_of(m).map(|t| (t, *m)))
        .collect();
    let mut paired: HashSet<&str> = HashSet::new();
    for (m, _) in items {
        if type_of(m) == "shadowsocks"
            && let Some(d) = m.get("detour").and_then(Value::as_str)
            && stls_by_tag.contains_key(d)
        {
            paired.insert(d);
        }
    }
    let mut ignored = 0usize;
    for (m, is_endpoint) in items {
        if sink.is_full() {
            break;
        }
        let kind = type_of(m);
        let excerpt = excerpt_of(m, &kind);
        let result = match kind.as_str() {
            "shadowsocks" => {
                let pair = m
                    .get("detour")
                    .and_then(Value::as_str)
                    .and_then(|d| stls_by_tag.get(d).copied());
                shadowsocks(m, pair, excerpt, ctx)
            }
            "shadowtls" => {
                if tag_of(m).is_some_and(|t| paired.contains(t)) {
                    continue;
                }
                Err(failure(
                    FailureKind::UnsupportedFeature,
                    "单独的 ShadowTLS 出站用不了，要有一个经它连接（detour）的 Shadowsocks 出站。",
                    &excerpt,
                ))
            }
            "vmess" => generic(m, Protocol::Vmess, excerpt, ctx),
            "vless" => generic(m, Protocol::Vless, excerpt, ctx),
            "trojan" => generic(m, Protocol::Trojan, excerpt, ctx),
            "anytls" => generic(m, Protocol::AnyTls, excerpt, ctx),
            "hysteria2" => generic(m, Protocol::Hysteria2, excerpt, ctx),
            "tuic" => generic(m, Protocol::Tuic, excerpt, ctx),
            "wireguard" => wireguard(m, *is_endpoint, excerpt, ctx),
            "openvpn-client" => openvpn(m, excerpt, ctx),
            k if NON_PROXY_TYPES.contains(&k) => {
                ignored += 1;
                continue;
            }
            "" => Err(failure(
                FailureKind::Malformed,
                "这一项没有写 type。",
                &excerpt,
            )),
            other => Err(failure(
                FailureKind::UnsupportedProtocol,
                format!("轻舟暂不支持“{}”类型。", short_name(other)),
                &excerpt,
            )),
        };
        sink.push(result);
    }
    if ignored > 0 {
        sink.notice(Notice::new(
            NoticeCode::IgnoredNonProxy,
            format!("{ignored} 个不是线路的出站（直连、拦截、选择器、自动测速等）没有带进来。"),
        ));
    }
}

fn excerpt_of(m: &Map<String, Value>, kind: &str) -> String {
    let server = m.get("server").and_then(Value::as_str).unwrap_or("?");
    let port = m.get("server_port").and_then(scalar_text);
    redacted(
        if kind.is_empty() { "?" } else { kind },
        server,
        port.as_deref(),
        0,
    )
}

fn field_failure(e: FieldError, excerpt: &str) -> ImportFailure {
    failure(
        FailureKind::InvalidField,
        format!("“{}”{}。", short_name(&e.field), e.reason),
        excerpt,
    )
}

fn start(obj: &Obj<'_>, excerpt: &str) -> Result<Raw, ImportFailure> {
    let f = |e| field_failure(e, excerpt);
    let mut raw = Raw {
        excerpt: excerpt.to_owned(),
        ..Raw::default()
    };
    raw.name = obj.text(&["tag"]).map_err(f)?;
    raw.server = obj.text(&["server"]).map_err(f)?;
    raw.port = obj.text(&["server_port"]).map_err(f)?;
    obj.ignore(&["type"]);
    Ok(raw)
}

fn read_secret(
    obj: &Obj<'_>,
    key: &str,
    what: &str,
    excerpt: &str,
) -> Result<Option<crate::secret::Secret>, ImportFailure> {
    match obj.text(&[key]).map_err(|e| field_failure(e, excerpt))? {
        Some(v) if !v.is_empty() => Ok(Some(secret(v, what, excerpt)?)),
        _ => Ok(None),
    }
}

fn read_tls(obj: &Obj<'_>, raw: &mut Raw, allow_reality: bool) -> Result<(), ImportFailure> {
    let ex = raw.excerpt.clone();
    let f = |e| field_failure(e, &ex);
    let Some(tls) = obj.object("tls").map_err(f)? else {
        raw.security = Some("none".to_owned());
        return Ok(());
    };
    let enabled = tls.boolean(&["enabled"]).map_err(f)?.unwrap_or(false);
    if !enabled {
        raw.security = Some("none".to_owned());
        tls.leftovers(&mut raw.notices);
        return Ok(());
    }
    raw.security = Some("tls".to_owned());
    raw.sni = tls.text(&["server_name"]).map_err(f)?;
    raw.insecure = tls.boolean(&["insecure"]).map_err(f)?.unwrap_or(false);
    raw.alpn = tls.text_list(&["alpn"], false).map_err(f)?;
    // One item (the whole chain, as this crate writes it) or one item per line: limited only by
    // the size the line model accepts.
    let certs = tls
        .long_text_list(
            &["certificate"],
            MAX_PEM_LINES,
            crate::limits::MAX_PEM_BYTES,
        )
        .map_err(f)?;
    if !certs.is_empty() {
        raw.cert_pem = Some(certs.join("\n"));
    }
    raw.spki_pins = tls
        .text_list(&["certificate_public_key_sha256"], false)
        .map_err(f)?;
    if let Some(utls) = tls.object("utls").map_err(f)? {
        if utls.boolean(&["enabled"]).map_err(f)?.unwrap_or(false) {
            raw.fingerprint = Some(
                utls.text(&["fingerprint"])
                    .map_err(f)?
                    .unwrap_or_else(|| "chrome".to_owned()),
            );
        } else {
            utls.ignore(&["fingerprint"]);
        }
        utls.leftovers(&mut raw.notices);
    }
    if let Some(reality) = tls.object("reality").map_err(f)? {
        if reality.boolean(&["enabled"]).map_err(f)?.unwrap_or(false) {
            if !allow_reality {
                return Err(failure(
                    FailureKind::UnsupportedFeature,
                    "这种协议不能用 REALITY。",
                    &ex,
                ));
            }
            raw.security = Some("reality".to_owned());
            raw.reality_public_key = reality.text(&["public_key"]).map_err(f)?;
            raw.reality_short_id = reality.text(&["short_id"]).map_err(f)?;
        } else {
            reality.ignore(&["public_key", "short_id"]);
        }
        reality.leftovers(&mut raw.notices);
    }
    tls.leftovers(&mut raw.notices);
    Ok(())
}

fn read_transport(obj: &Obj<'_>, raw: &mut Raw) -> Result<(), ImportFailure> {
    let ex = raw.excerpt.clone();
    let f = |e| field_failure(e, &ex);
    let Some(t) = obj.object("transport").map_err(f)? else {
        return Ok(());
    };
    raw.network = t.text(&["type"]).map_err(f)?;
    raw.path = t.text(&["path"]).map_err(f)?;
    raw.service_name = t.text(&["service_name"]).map_err(f)?;
    raw.ws_max_early_data = t.text(&["max_early_data"]).map_err(f)?;
    raw.ws_early_data_header = t.text(&["early_data_header_name"]).map_err(f)?;
    raw.host_header = t.text_list(&["host"], false).map_err(f)?;
    if let Some(headers) = t.object("headers").map_err(f)? {
        if raw.host_header.is_empty() {
            raw.host_header = headers.text_list(&["Host", "host"], false).map_err(f)?;
        } else {
            headers.ignore(&["Host", "host"]);
        }
        headers.leftovers(&mut raw.notices);
    }
    t.leftovers(&mut raw.notices);
    Ok(())
}

fn shadowsocks(
    m: &Map<String, Value>,
    stls: Option<&Map<String, Value>>,
    excerpt: String,
    ctx: &Ctx<'_>,
) -> Result<ImportedNode, ImportFailure> {
    let obj = Obj::new(m, "");
    let mut raw = start(&obj, &excerpt)?;
    let f = |e| field_failure(e, &excerpt);
    raw.method = obj.text(&["method"]).map_err(f)?;
    raw.password = read_secret(&obj, "password", "密码", &excerpt)?;
    if let Some(network) = obj.text(&["network"]).map_err(f)?
        && network.eq_ignore_ascii_case("tcp")
    {
        raw.udp = Some(false);
    }
    if let Some(plugin) = obj.text(&["plugin"]).map_err(f)?
        && !plugin.is_empty()
    {
        return Err(failure(
            FailureKind::UnsupportedFeature,
            format!("轻舟不支持 Shadowsocks 插件“{}”。", short_name(&plugin)),
            &excerpt,
        ));
    }
    obj.ignore(&["plugin_opts"]);
    if let Some(s) = stls {
        obj.ignore(&["detour"]);
        let so = Obj::new(s, "detour");
        let excerpt2 = excerpt_of(s, "shadowtls");
        raw.excerpt = excerpt2.clone();
        raw.server = so
            .text(&["server"])
            .map_err(|e| field_failure(e, &excerpt2))?;
        raw.port = so
            .text(&["server_port"])
            .map_err(|e| field_failure(e, &excerpt2))?;
        raw.stls = true;
        raw.stls_version = so
            .text(&["version"])
            .map_err(|e| field_failure(e, &excerpt2))?
            .or(Some("1".to_owned()));
        raw.stls_password = read_secret(&so, "password", "ShadowTLS 密码", &excerpt2)?;
        so.ignore(&["type", "tag"]);
        if let Some(tls) = so.object("tls").map_err(|e| field_failure(e, &excerpt2))? {
            raw.stls_server_name = tls
                .text(&["server_name"])
                .map_err(|e| field_failure(e, &excerpt2))?;
            tls.ignore(&["enabled"]);
            if tls
                .boolean(&["insecure"])
                .map_err(|e| field_failure(e, &excerpt2))?
                .unwrap_or(false)
            {
                raw.insecure = true;
            }
            if let Some(utls) = tls
                .object("utls")
                .map_err(|e| field_failure(e, &excerpt2))?
            {
                if utls
                    .boolean(&["enabled"])
                    .map_err(|e| field_failure(e, &excerpt2))?
                    .unwrap_or(false)
                {
                    raw.stls_fingerprint = utls
                        .text(&["fingerprint"])
                        .map_err(|e| field_failure(e, &excerpt2))?;
                } else {
                    utls.ignore(&["fingerprint"]);
                }
                utls.leftovers(&mut raw.notices);
            }
            tls.leftovers(&mut raw.notices);
        }
        so.leftovers(&mut raw.notices);
    }
    obj.leftovers(&mut raw.notices);
    finish(
        if stls.is_some() {
            Protocol::ShadowTls
        } else {
            Protocol::Shadowsocks
        },
        raw,
        ctx,
    )
}

fn generic(
    m: &Map<String, Value>,
    protocol: Protocol,
    excerpt: String,
    ctx: &Ctx<'_>,
) -> Result<ImportedNode, ImportFailure> {
    let obj = Obj::new(m, "");
    let mut raw = start(&obj, &excerpt)?;
    let f = |e| field_failure(e, &excerpt);
    match protocol {
        Protocol::Vmess => {
            raw.uuid = read_secret(&obj, "uuid", "用户 ID", &excerpt)?;
            raw.vmess_security = obj.text(&["security"]).map_err(f)?;
            raw.alter_id = obj.text(&["alter_id"]).map_err(f)?;
            read_tls(&obj, &mut raw, false)?;
            read_transport(&obj, &mut raw)?;
        }
        Protocol::Vless => {
            raw.uuid = read_secret(&obj, "uuid", "用户 ID", &excerpt)?;
            raw.flow = obj.text(&["flow"]).map_err(f)?;
            read_tls(&obj, &mut raw, true)?;
            read_transport(&obj, &mut raw)?;
        }
        Protocol::Trojan => {
            raw.password = read_secret(&obj, "password", "密码", &excerpt)?;
            read_tls(&obj, &mut raw, false)?;
            if raw.security.as_deref() == Some("none") {
                return Err(failure(
                    FailureKind::UnsupportedFeature,
                    "Trojan 出站要开启 TLS。",
                    &excerpt,
                ));
            }
            read_transport(&obj, &mut raw)?;
        }
        Protocol::AnyTls => {
            raw.password = read_secret(&obj, "password", "密码", &excerpt)?;
            read_tls(&obj, &mut raw, false)?;
            if raw.security.as_deref() == Some("none") {
                return Err(failure(
                    FailureKind::UnsupportedFeature,
                    "AnyTLS 出站要开启 TLS。",
                    &excerpt,
                ));
            }
            // How long idle sessions are kept for reuse: the core's own defaults are used.
            obj.ignore(&[
                "idle_session_check_interval",
                "idle_session_timeout",
                "min_idle_session",
            ]);
        }
        Protocol::Hysteria2 => {
            if obj.has("realm") {
                return Err(failure(
                    FailureKind::UnsupportedFeature,
                    "轻舟不支持 Hysteria2 的 Realm 模式（经第三方会合服务打洞，服务器地址不固定）。",
                    &excerpt,
                ));
            }
            raw.password = read_secret(&obj, "password", "密码", &excerpt)?;
            let ports = obj.text_list(&["server_ports"], false).map_err(f)?;
            if !ports.is_empty() {
                raw.ports = Some(ports.join(","));
            }
            raw.hop_interval = obj.text(&["hop_interval"]).map_err(f)?;
            if let Some(o) = obj.object("obfs").map_err(f)? {
                raw.obfs = o.text(&["type"]).map_err(f)?;
                raw.obfs_password = read_secret(&o, "password", "混淆密码", &excerpt)?;
                o.leftovers(&mut raw.notices);
            }
            read_tls(&obj, &mut raw, false)?;
            if raw.security.as_deref() == Some("none") {
                return Err(failure(
                    FailureKind::MissingField,
                    "Hysteria2 出站要有 TLS 设置。",
                    &excerpt,
                ));
            }
        }
        Protocol::Tuic => {
            raw.uuid = read_secret(&obj, "uuid", "用户 ID", &excerpt)?;
            raw.password = read_secret(&obj, "password", "密码", &excerpt)?;
            raw.tuic_congestion = obj.text(&["congestion_control"]).map_err(f)?;
            raw.tuic_udp_relay = obj.text(&["udp_relay_mode"]).map_err(f)?;
            read_tls(&obj, &mut raw, false)?;
            if raw.security.as_deref() == Some("none") {
                return Err(failure(
                    FailureKind::MissingField,
                    "TUIC 出站要有 TLS 设置。",
                    &excerpt,
                ));
            }
        }
        _ => {}
    }
    obj.leftovers(&mut raw.notices);
    finish(protocol, raw, ctx)
}

fn wireguard(
    m: &Map<String, Value>,
    is_endpoint: bool,
    excerpt: String,
    ctx: &Ctx<'_>,
) -> Result<ImportedNode, ImportFailure> {
    let obj = Obj::new(m, "");
    let f = |e| field_failure(e, &excerpt);
    let mut raw = Raw {
        excerpt: excerpt.clone(),
        ..Raw::default()
    };
    raw.name = obj.text(&["tag"]).map_err(f)?;
    obj.ignore(&["type"]);
    raw.wg_private_key = read_secret(&obj, "private_key", "私钥", &excerpt)?;
    raw.wg_mtu = obj.text(&["mtu"]).map_err(f)?;
    if is_endpoint || obj.has("peers") || obj.has("address") {
        raw.wg_address = obj.text_list(&["address"], false).map_err(f)?;
        let peers = match obj.value("peers") {
            Some(Value::Array(p)) => p,
            Some(_) => {
                return Err(failure(
                    FailureKind::InvalidField,
                    "“peers”要是数组（[…]）。",
                    &excerpt,
                ));
            }
            None => {
                return Err(failure(
                    FailureKind::MissingField,
                    "WireGuard 没有写 peers。",
                    &excerpt,
                ));
            }
        };
        let [Value::Object(peer)] = peers.as_slice() else {
            return Err(failure(
                FailureKind::UnsupportedFeature,
                "轻舟只支持一个对端（peer）的 WireGuard。",
                &excerpt,
            ));
        };
        let p = Obj::new(peer, "peers[0]");
        raw.server = p.text(&["address"]).map_err(f)?;
        raw.port = p.text(&["port"]).map_err(f)?;
        let excerpt2 = redacted(
            "wireguard",
            raw.server.as_deref().unwrap_or("?"),
            raw.port.as_deref(),
            0,
        );
        raw.excerpt = excerpt2.clone();
        raw.wg_public_key = p.text(&["public_key"]).map_err(f)?;
        raw.wg_psk = read_secret(&p, "pre_shared_key", "预共享密钥", &excerpt2)?;
        raw.wg_allowed_ips = p.text_list(&["allowed_ips"], false).map_err(f)?;
        raw.wg_keepalive = p.text(&["persistent_keepalive_interval"]).map_err(f)?;
        raw.wg_reserved = p.text_list(&["reserved"], false).map_err(f)?;
        p.leftovers(&mut raw.notices);
    } else {
        // Outbound form of sing-box 1.12 and earlier.
        raw.server = obj.text(&["server"]).map_err(f)?;
        raw.port = obj.text(&["server_port"]).map_err(f)?;
        raw.wg_address = obj.text_list(&["local_address"], false).map_err(f)?;
        raw.wg_public_key = obj.text(&["peer_public_key"]).map_err(f)?;
        raw.wg_psk = read_secret(&obj, "pre_shared_key", "预共享密钥", &excerpt)?;
        raw.wg_reserved = obj.text_list(&["reserved"], false).map_err(f)?;
    }
    obj.leftovers(&mut raw.notices);
    finish(Protocol::WireGuard, raw, ctx)
}

/// A sing-box 1.14 `openvpn-client` endpoint.
fn openvpn(
    m: &Map<String, Value>,
    excerpt: String,
    ctx: &Ctx<'_>,
) -> Result<ImportedNode, ImportFailure> {
    let obj = Obj::new(m, "");
    let f = |e| field_failure(e, &excerpt);
    let refuse = |message: &str| Err(failure(FailureKind::UnsupportedFeature, message, &excerpt));
    let mut raw = start(&obj, &excerpt)?;
    raw.network = obj.text(&["network"]).map_err(f)?;
    raw.password = read_secret(&obj, "password", "密码", &excerpt)?;
    if obj
        .text(&["mode"])
        .map_err(f)?
        .is_some_and(|m| !m.is_empty() && m != "tls")
    {
        return refuse("轻舟只支持 OpenVPN 的 TLS 模式，不支持静态密钥模式。");
    }
    if obj.has("servers") {
        return refuse("轻舟的一条 OpenVPN 线路只能有一个服务器（server），不支持 servers。");
    }
    if obj.has("static_challenge") {
        return refuse("这台服务器每次登录都要输入动态验证码，轻舟暂不支持。");
    }
    if obj.has("fragment") {
        return refuse("这份配置要求 OpenVPN 自己分片（fragment），轻舟不支持。");
    }
    let list = |o: &Obj<'_>, key: &str| -> Result<Option<String>, ImportFailure> {
        let lines = o
            .long_text_list(&[key], MAX_PEM_LINES, crate::limits::MAX_PEM_BYTES)
            .map_err(f)?;
        Ok((!lines.is_empty()).then(|| lines.join("\n")))
    };
    let mut o = RawOpenVpn {
        username: obj.text(&["username"]).map_err(f)?,
        fallback_cipher: obj.text(&["data_ciphers_fallback"]).map_err(f)?,
        auth: obj.text(&["auth"]).map_err(f)?,
        // Named without a value: still to be filled in.
        login: obj.has("username"),
        // Absent means "server" in the core.
        require_server_role: true,
        ..RawOpenVpn::default()
    };
    let ciphers = obj.text_list(&["data_ciphers"], false).map_err(f)?;
    if !ciphers.is_empty() {
        o.data_ciphers = Some(ciphers.join(":"));
    }
    let set =
        |v: Option<String>| v.filter(|v| !matches!(v.as_str(), "" | "none" | "disabled" | "off"));
    if let Some(v) = set(obj.text(&["compression"]).map_err(f)?).filter(|v| v != "no") {
        o.compression = Some(format!("compress {v}"));
    }
    if let Some(v) = set(obj.text(&["compression_lzo"]).map_err(f)?) {
        // Never compressing what is sent is how every LZO line is written.
        let v = if v == "asym" { "yes" } else { v.as_str() };
        o.compression = Some(format!("comp-lzo {v}"));
    }
    if let Some(tls) = obj.object("tls").map_err(f)? {
        for key in [
            "peer_fingerprint",
            "crl_path",
            "remote_certificate_ku",
            "remote_certificate_eku",
        ] {
            if tls.has(key) {
                return refuse(
                    "这份配置用了轻舟不支持的服务器证书核对方式；忽略它会降低安全性，所以没有导入。",
                );
            }
        }
        o.ca = list(&tls, "certificate")?;
        o.client_certificate = list(&tls, "client_certificate")?;
        if let Some(key) = list(&tls, "client_key")?.map(zeroize::Zeroizing::new) {
            o.client_key = Some(
                pack_private_key(&key)
                    .map_err(|m| failure(FailureKind::InvalidField, m, &excerpt))?,
            );
        }
        o.server_name = tls.text(&["server_name"]).map_err(f)?;
        // The core compares the common name when the kind is absent.
        o.server_name_check = tls
            .text(&["server_name_type"])
            .map_err(f)?
            .or(Some("name".to_owned()));
        match tls.text(&["remote_certificate_tls"]).map_err(f)?.as_deref() {
            None | Some("" | "server") => {}
            Some("none") => o.require_server_role = false,
            Some(_) => return refuse("“remote_certificate_tls”只能是 server 或 none。"),
        }
        if let Some(wrap) = tls.object("control_wrap").map_err(f)? {
            let kind = wrap.text(&["type"]).map_err(f)?.unwrap_or_default();
            o.control_direction = wrap.text(&["direction"]).map_err(f)?;
            if let Some(key) = list(&wrap, "key")?.map(zeroize::Zeroizing::new) {
                let Some(k) = ControlWrapKind::parse(&kind) else {
                    return refuse(
                        "“control_wrap”的 type 要是 tls_auth、tls_crypt 或 tls_crypt_v2。",
                    );
                };
                o.control_key = Some(
                    k.pack_key(&key)
                        .map_err(|m| failure(FailureKind::InvalidField, m, &excerpt))?,
                );
            }
            o.control_kind = Some(kind);
            wrap.leftovers(&mut raw.notices);
        }
        tls.leftovers(&mut raw.notices);
    }
    // Written the same way for every line, whatever the source says.
    obj.ignore(&["route_no_pull", "system"]);
    obj.leftovers(&mut raw.notices);
    raw.openvpn = Some(Box::new(o));
    finish(Protocol::OpenVpn, raw, ctx)
}

fn sip008(root: &Map<String, Value>, ctx: &Ctx<'_>, sink: &mut Sink) {
    let Some(Value::Array(servers)) = root.get("servers") else {
        return;
    };
    for s in servers {
        if sink.is_full() {
            break;
        }
        let Value::Object(m) = s else {
            sink.push(Err(failure(
                FailureKind::Malformed,
                "“servers”里每一项都要是对象（{…}）。",
                "SIP008",
            )));
            continue;
        };
        sink.push(sip008_entry(m, ctx));
    }
}

fn sip008_entry(m: &Map<String, Value>, ctx: &Ctx<'_>) -> Result<ImportedNode, ImportFailure> {
    let excerpt = excerpt_of(m, "ss");
    let obj = Obj::new(m, "");
    let f = |e| field_failure(e, &excerpt);
    let mut raw = Raw {
        excerpt: excerpt.clone(),
        ..Raw::default()
    };
    raw.name = obj.text(&["remarks"]).map_err(f)?;
    raw.server = obj.text(&["server"]).map_err(f)?;
    raw.port = obj.text(&["server_port"]).map_err(f)?;
    raw.method = obj.text(&["method"]).map_err(f)?;
    raw.password = read_secret(&obj, "password", "密码", &excerpt)?;
    if let Some(plugin) = obj.text(&["plugin"]).map_err(f)?
        && !plugin.is_empty()
    {
        return Err(failure(
            FailureKind::UnsupportedFeature,
            format!("轻舟不支持 Shadowsocks 插件“{}”。", short_name(&plugin)),
            &excerpt,
        ));
    }
    obj.ignore(&["id", "plugin_opts"]);
    obj.leftovers(&mut raw.notices);
    finish(Protocol::Shadowsocks, raw, ctx)
}
