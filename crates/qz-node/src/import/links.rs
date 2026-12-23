//! Share links: `ss://` (SIP002 and the older all-base64 form), `vmess://` (v2rayN base64 JSON, and
//! the URI form), `vless://`, `trojan://`, `anytls://`, `hysteria2://` / `hy2://`, `tuic://`, `wireguard://` /
//! `wg://`.

use serde_json::Value;

use super::build::{Raw, failure, finish, secret};
use super::reader::{Obj, depth_exceeds};
use super::uri::{self, Link, opaque_excerpt, redacted, split_scheme};
use super::{Ctx, FailureKind, ImportFailure, ImportedNode, Sink};
use crate::limits::{MAX_DEPTH, MAX_LINK_BYTES};
use crate::model::Protocol;
use crate::notice::{Notice, NoticeCode, dropped};
use crate::text::short_name;

/// Whether the text consists of `scheme://` lines.
pub(crate) fn looks_like_links(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(50)
        .any(|l| split_scheme(l).is_some())
}

/// If the input is a single `http(s)://` line, its redacted form.
pub(crate) fn single_subscription_url(text: &str) -> Option<String> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let first = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let (scheme, _) = split_scheme(first)?;
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let link = uri::parse(first).ok()?;
    Some(redacted(&link.scheme, link.host, link.port, first.len()))
}

/// Parses each line as a share link.
pub(crate) fn import_lines(text: &str, ctx: &Ctx<'_>, sink: &mut Sink) {
    for line in text.lines() {
        if sink.is_full() {
            break;
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        sink.push(parse_line(line, ctx));
    }
}

fn parse_line(line: &str, ctx: &Ctx<'_>) -> Result<ImportedNode, ImportFailure> {
    if line.len() > MAX_LINK_BYTES {
        return Err(failure(
            FailureKind::Malformed,
            "链接太长了，最长 16 KB。",
            &opaque_excerpt(line),
        ));
    }
    let Some((scheme, _)) = split_scheme(line) else {
        return Err(failure(
            FailureKind::Malformed,
            "这一行不是分享链接。",
            &format!("（{} 字节）", line.len()),
        ));
    };
    match scheme.as_str() {
        "ss" => shadowsocks(line, ctx),
        "vmess" => vmess(line, ctx),
        "vless" => standard(line, Protocol::Vless, ctx),
        "trojan" => standard(line, Protocol::Trojan, ctx),
        "anytls" => standard(line, Protocol::AnyTls, ctx),
        "hysteria2" | "hy2" => hysteria2(line, ctx),
        "tuic" => tuic(line, ctx),
        "wireguard" | "wg" => wireguard(line, ctx),
        "http" | "https" => Err(failure(
            FailureKind::SubscriptionAddress,
            "这是网址（可能是订阅地址），不是线路链接；订阅请在“订阅”里添加。",
            &opaque_excerpt(line),
        )),
        other => Err(failure(
            FailureKind::UnsupportedProtocol,
            unsupported_scheme_message(other),
            &opaque_excerpt(line),
        )),
    }
}

fn unsupported_scheme_message(scheme: &str) -> String {
    match scheme {
        "ssr" => "轻舟不支持 ShadowsocksR（ssr://），网络核心没有这个协议。".to_owned(),
        "hysteria" | "hy" => "轻舟不支持 Hysteria v1，请改用 Hysteria2。".to_owned(),
        "hysteria2+realm" | "hysteria2+realm+http" => {
            "轻舟不支持 Hysteria2 的 Realm 模式（经第三方会合服务打洞）。".to_owned()
        }
        "naive+https" | "naive" | "snell" | "socks" | "socks5" | "ssh" | "juicity" | "mieru" => {
            format!("轻舟暂不支持“{}”协议。", short_name(scheme))
        }
        _ => format!("轻舟不认识“{}://”这种链接。", short_name(scheme)),
    }
}

fn link_or_fail<'a>(line: &'a str) -> Result<Link<'a>, ImportFailure> {
    uri::parse(line)
        .map_err(|e| failure(FailureKind::Malformed, e.message(), &opaque_excerpt(line)))
}

/// Common start for authority-form links: server, port, name, duplicate-key notices.
fn base(link: &mut Link<'_>, line: &str) -> Result<Raw, ImportFailure> {
    let excerpt = link.excerpt(line.len());
    let mut raw = Raw {
        excerpt,
        ..Raw::default()
    };
    let host = uri::decode(link.host)
        .map_err(|e| failure(FailureKind::Malformed, e.message(), &raw.excerpt))?;
    raw.server = Some(host);
    raw.port = link.port.map(str::to_owned);
    raw.name = link.fragment.take();
    for k in std::mem::take(&mut link.duplicate_keys) {
        raw.notices.push(Notice::field(
            NoticeCode::DroppedField,
            &k,
            format!("“{}”写了不止一次，只用了第一个。", short_name(&k)),
        ));
    }
    Ok(raw)
}

/// Reports every query parameter that was not consumed.
fn leftovers(link: &mut Link<'_>, raw: &mut Raw) {
    for (k, _) in std::mem::take(&mut link.query) {
        raw.notices.push(dropped(&k));
    }
}

fn truthy(v: Option<String>) -> bool {
    v.is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// TLS-related parameters shared by vless, trojan and vmess URI forms.
fn tls_params(link: &mut Link<'_>, raw: &mut Raw) {
    raw.security = link.take(&["security"]);
    raw.sni = link.take(&["sni", "peer", "serverName"]);
    if let Some(alpn) = link.take(&["alpn"]) {
        raw.alpn = alpn.split(',').map(str::to_owned).collect();
    }
    raw.fingerprint = link.take(&["fp", "fingerprint"]);
    raw.insecure = truthy(link.take(&[
        "allowInsecure",
        "insecure",
        "allow_insecure",
        "skip-cert-verify",
    ]));
    raw.reality_public_key = link.take(&["pbk", "publicKey"]);
    raw.reality_short_id = link.take(&["sid", "shortId"]);
    if link.take(&["pcs"]).is_some() {
        raw.cert_hash = true;
    }
    if link.take(&["spx", "spiderX"]).is_some() {
        raw.notices.push(Notice::field(
            NoticeCode::DroppedField,
            "spx",
            "网络核心用不上 REALITY 的“spx”（spiderX），没有带进来。",
        ));
    }
}

fn transport_params(link: &mut Link<'_>, raw: &mut Raw) {
    raw.network = link.take(&["type", "net"]);
    raw.header_type = link.take(&["headerType"]);
    raw.path = link.take(&["path"]);
    if let Some(h) = link.take(&["host"]) {
        raw.host_header = vec![h];
    }
    raw.service_name = link.take(&["serviceName", "service_name"]);
    if let Some(mode) = link.take(&["mode"])
        && !mode.is_empty()
        && mode != "gun"
    {
        raw.notices.push(Notice::field(
            NoticeCode::DroppedField,
            "mode",
            "网络核心的 gRPC 只有 gun 一种模式，写的“mode”没有带进来。",
        ));
    }
    if let Some(a) = link.take(&["authority"])
        && !a.is_empty()
    {
        raw.notices.push(Notice::field(
            NoticeCode::DroppedField,
            "authority",
            "gRPC 的“authority”没有带进来。",
        ));
    }
}

fn standard(line: &str, protocol: Protocol, ctx: &Ctx<'_>) -> Result<ImportedNode, ImportFailure> {
    let mut link = link_or_fail(line)?;
    let mut raw = base(&mut link, line)?;
    let user = link.userinfo.ok_or_else(|| {
        failure(
            FailureKind::MissingField,
            "链接里 @ 前面要有用户 ID 或密码。",
            &raw.excerpt,
        )
    })?;
    let user = uri::decode(user)
        .map_err(|e| failure(FailureKind::Malformed, e.message(), &raw.excerpt))?;
    match protocol {
        Protocol::Vless => raw.uuid = Some(secret(user, "用户 ID", &raw.excerpt)?),
        _ => raw.password = Some(secret(user, "密码", &raw.excerpt)?),
    }
    if protocol == Protocol::Vless {
        raw.flow = link.take(&["flow"]);
        raw.vless_encryption = link.take(&["encryption"]);
    }
    tls_params(&mut link, &mut raw);
    transport_params(&mut link, &mut raw);
    if matches!(protocol, Protocol::Trojan | Protocol::AnyTls) && raw.security.is_none() {
        raw.security = Some("tls".to_owned());
    }
    // The AnyTLS link format makes the port optional.
    if protocol == Protocol::AnyTls && raw.port.is_none() {
        raw.port = Some("443".to_owned());
    }
    leftovers(&mut link, &mut raw);
    finish(protocol, raw, ctx)
}

fn shadowsocks(line: &str, ctx: &Ctx<'_>) -> Result<ImportedNode, ImportFailure> {
    let mut link = link_or_fail(line)?;
    let (mut raw, method, password) = match link.userinfo {
        // Legacy form: ss://BASE64(method:password@host:port)#name.
        None => {
            let payload = link.body.trim_end_matches('/');
            let decoded = crate::b64::decode_any(payload, MAX_LINK_BYTES)
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or_else(|| {
                    failure(
                        FailureKind::Malformed,
                        "ss 链接写得不对，要是 SIP002 格式或 base64 编码。",
                        &opaque_excerpt(line),
                    )
                })?;
            let fail = || {
                failure(
                    FailureKind::Malformed,
                    "ss 链接的内容要写成“加密方式:密码@服务器:端口”。",
                    &opaque_excerpt(line),
                )
            };
            let (userinfo, hostport) = decoded.trim().rsplit_once('@').ok_or_else(fail)?;
            let (host, port) = uri::split_hostport(hostport).map_err(|_| fail())?;
            let mut raw = Raw {
                excerpt: redacted("ss", host, port, line.len()),
                server: Some(host.to_owned()),
                port: port.map(str::to_owned),
                name: link.fragment.take(),
                ..Raw::default()
            };
            for k in std::mem::take(&mut link.duplicate_keys) {
                raw.notices.push(Notice::field(
                    NoticeCode::DroppedField,
                    &k,
                    format!("“{}”写了不止一次，只用了第一个。", short_name(&k)),
                ));
            }
            let (m, p) = split_method(userinfo.to_owned());
            (raw, m, p)
        }
        Some(_) => {
            let raw = base(&mut link, line)?;
            let (m, p) = sip002_userinfo(&link, &raw)?;
            (raw, m, p)
        }
    };
    let (Some(method), Some(password)) = (method, password) else {
        return Err(failure(
            FailureKind::Malformed,
            "ss 链接 @ 前面要写成“加密方式:密码”。",
            &raw.excerpt,
        ));
    };
    raw.method = Some(method);
    raw.password = Some(secret(password, "密码", &raw.excerpt)?);
    if let Some(plugin) = link.take(&["plugin"]) {
        apply_plugin(&plugin, &mut raw)?;
    }
    leftovers(&mut link, &mut raw);
    let protocol = if raw.stls {
        Protocol::ShadowTls
    } else {
        Protocol::Shadowsocks
    };
    finish(protocol, raw, ctx)
}

type MethodAndPassword = (Option<String>, Option<String>);

fn sip002_userinfo(link: &Link<'_>, raw: &Raw) -> Result<MethodAndPassword, ImportFailure> {
    let userinfo = link.userinfo.ok_or_else(|| {
        failure(
            FailureKind::MissingField,
            "ss 链接里没有写加密方式和密码。",
            &raw.excerpt,
        )
    })?;
    Ok({
        // SIP002: base64url("method:password"), or percent-encoded "method:password" (required
        // for 2022 methods).
        let decoded_pct = uri::decode(userinfo)
            .map_err(|e| failure(FailureKind::Malformed, e.message(), &raw.excerpt))?;
        if decoded_pct.contains(':') {
            split_method(decoded_pct)
        } else {
            let decoded = crate::b64::decode_any(userinfo, MAX_LINK_BYTES)
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or_else(|| {
                    failure(
                        FailureKind::Malformed,
                        "ss 链接 @ 前面的部分写得不对，要是 base64 编码。",
                        &raw.excerpt,
                    )
                })?;
            split_method(decoded)
        }
    })
}

fn split_method(text: String) -> (Option<String>, Option<String>) {
    match text.split_once(':') {
        Some((m, p)) => (Some(m.to_owned()), Some(p.to_owned())),
        None => (None, None),
    }
}

/// SIP003 plugin string `name;opt=v;opt2=v2`. Only `shadow-tls` maps onto a supported node;
/// every other plugin needs an external program or a feature Qingzhou does not offer.
fn apply_plugin(plugin: &str, raw: &mut Raw) -> Result<(), ImportFailure> {
    let mut parts = plugin.split(';');
    let name = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    if name.is_empty() {
        return Ok(());
    }
    if name != "shadow-tls" {
        return Err(failure(
            FailureKind::UnsupportedFeature,
            format!(
                "轻舟不支持 Shadowsocks 插件“{}”（插件要用外部程序或轻舟没有的功能）。",
                short_name(&name)
            ),
            &raw.excerpt,
        ));
    }
    raw.stls = true;
    for opt in parts {
        let (k, v) = opt.split_once('=').unwrap_or((opt, ""));
        match k.trim() {
            "host" => raw.stls_server_name = Some(v.to_owned()),
            "password" | "passwd" => {
                raw.stls_password = Some(secret(v.to_owned(), "ShadowTLS 密码", &raw.excerpt)?)
            }
            "version" | "v" => raw.stls_version = Some(v.to_owned()),
            "" => {}
            other => raw.notices.push(dropped(&format!("plugin.{other}"))),
        }
    }
    Ok(())
}

fn vmess(line: &str, ctx: &Ctx<'_>) -> Result<ImportedNode, ImportFailure> {
    let after = line.get("vmess://".len()..).unwrap_or("");
    if after.contains('@') {
        // URI form (VMessAEAD share link proposal).
        let mut link = link_or_fail(line)?;
        let mut raw = base(&mut link, line)?;
        let user = link.userinfo.unwrap_or("");
        let user = uri::decode(user)
            .map_err(|e| failure(FailureKind::Malformed, e.message(), &raw.excerpt))?;
        raw.uuid = Some(secret(user, "用户 ID", &raw.excerpt)?);
        raw.vmess_security = link.take(&["encryption"]);
        tls_params(&mut link, &mut raw);
        transport_params(&mut link, &mut raw);
        leftovers(&mut link, &mut raw);
        return finish(Protocol::Vmess, raw, ctx);
    }
    let payload = after.split('#').next().unwrap_or("");
    let fail = |m: &str| failure(FailureKind::Malformed, m.to_owned(), &opaque_excerpt(line));
    let decoded = crate::b64::decode_any(payload, MAX_LINK_BYTES)
        .ok_or_else(|| fail("vmess 链接的内容写得不对，要是 base64 编码。"))?;
    let json: Value =
        serde_json::from_slice(&decoded).map_err(|_| fail("vmess 链接解码后要是 JSON。"))?;
    if depth_exceeds(&json, MAX_DEPTH) {
        return Err(fail("vmess 链接的内容层次太深。"));
    }
    let Value::Object(map) = &json else {
        return Err(fail("vmess 链接解码后要是一个 JSON 对象（{…}）。"));
    };
    let obj = Obj::new(map, "");
    let text = |keys: &[&str]| {
        obj.text(keys).map_err(|e| {
            failure(
                FailureKind::InvalidField,
                format!("“{}”{}。", short_name(&e.field), e.reason),
                &opaque_excerpt(line),
            )
        })
    };
    let server = text(&["add"])?;
    let port = text(&["port"])?;
    let excerpt = redacted(
        "vmess",
        server.as_deref().unwrap_or("?"),
        port.as_deref(),
        line.len(),
    );
    let mut raw = Raw {
        excerpt,
        server,
        port,
        ..Raw::default()
    };
    raw.name = text(&["ps"])?;
    if let Some(id) = text(&["id"])? {
        raw.uuid = Some(secret(id, "用户 ID", &raw.excerpt)?);
    }
    raw.alter_id = text(&["aid"])?;
    raw.vmess_security = text(&["scy"])?;
    raw.network = text(&["net"])?;
    raw.header_type = text(&["type"])?;
    if let Some(h) = text(&["host"])? {
        raw.host_header = vec![h];
    }
    let path = text(&["path"])?;
    if raw
        .network
        .as_deref()
        .is_some_and(|n| n.eq_ignore_ascii_case("grpc"))
    {
        raw.service_name = path;
    } else {
        raw.path = path;
    }
    raw.security = text(&["tls"])?;
    raw.sni = text(&["sni"])?;
    if let Some(a) = text(&["alpn"])? {
        raw.alpn = a.split(',').map(str::to_owned).collect();
    }
    raw.fingerprint = text(&["fp"])?;
    raw.insecure = obj
        .boolean(&["allowInsecure", "skip-cert-verify", "insecure"])
        .ok()
        .flatten()
        .unwrap_or(false);
    obj.ignore(&["v"]);
    obj.leftovers(&mut raw.notices);
    finish(Protocol::Vmess, raw, ctx)
}

fn hysteria2(line: &str, ctx: &Ctx<'_>) -> Result<ImportedNode, ImportFailure> {
    let mut link = link_or_fail(line)?;
    let mut raw = base(&mut link, line)?;
    // The authority's port part may be a port list; the server port defaults to 443.
    match link.port {
        Some(p) if p.contains(',') || p.contains('-') => {
            raw.ports = Some(p.to_owned());
            raw.port = None;
        }
        Some(_) => {}
        None => raw.port = Some("443".to_owned()),
    }
    if let Some(m) = link.take(&["mport"]) {
        raw.ports = Some(m);
    }
    let auth = link.userinfo.ok_or_else(|| {
        failure(
            FailureKind::MissingField,
            "链接里 @ 前面要有认证密码。",
            &raw.excerpt,
        )
    })?;
    let auth = uri::decode(auth)
        .map_err(|e| failure(FailureKind::Malformed, e.message(), &raw.excerpt))?;
    raw.password = Some(secret(auth, "密码", &raw.excerpt)?);
    raw.obfs = link.take(&["obfs"]);
    if let Some(p) = link.take(&["obfs-password", "obfs_password"]) {
        raw.obfs_password = Some(secret(p, "混淆密码", &raw.excerpt)?);
    }
    raw.sni = link.take(&["sni", "peer"]);
    if let Some(alpn) = link.take(&["alpn"]) {
        raw.alpn = alpn.split(',').map(str::to_owned).collect();
    }
    raw.insecure = truthy(link.take(&["insecure", "allowInsecure"]));
    if link.take(&["pinSHA256"]).is_some_and(|p| !p.is_empty()) {
        raw.cert_hash = true;
    }
    raw.fingerprint = link.take(&["fp"]);
    leftovers(&mut link, &mut raw);
    finish(Protocol::Hysteria2, raw, ctx)
}

fn tuic(line: &str, ctx: &Ctx<'_>) -> Result<ImportedNode, ImportFailure> {
    let mut link = link_or_fail(line)?;
    let mut raw = base(&mut link, line)?;
    let user = link.userinfo.ok_or_else(|| {
        failure(
            FailureKind::MissingField,
            "链接里 @ 前面要有 UUID 和密码。",
            &raw.excerpt,
        )
    })?;
    let (id, pass) = match user.split_once(':') {
        Some((i, p)) => (i, Some(p)),
        None => (user, None),
    };
    let id =
        uri::decode(id).map_err(|e| failure(FailureKind::Malformed, e.message(), &raw.excerpt))?;
    raw.uuid = Some(secret(id, "用户 ID", &raw.excerpt)?);
    if let Some(p) = pass {
        let p = uri::decode(p)
            .map_err(|e| failure(FailureKind::Malformed, e.message(), &raw.excerpt))?;
        raw.password = Some(secret(p, "密码", &raw.excerpt)?);
    }
    raw.tuic_congestion = link.take(&[
        "congestion_control",
        "congestion-control",
        "congestion_controller",
    ]);
    raw.tuic_udp_relay = link.take(&["udp_relay_mode", "udp-relay-mode"]);
    raw.sni = link.take(&["sni"]);
    if let Some(alpn) = link.take(&["alpn"]) {
        raw.alpn = alpn.split(',').map(str::to_owned).collect();
    }
    raw.insecure = truthy(link.take(&["allow_insecure", "allowInsecure", "insecure"]));
    if link.take(&["disable_sni"]).is_some() {
        raw.notices.push(Notice::field(
            NoticeCode::DroppedField,
            "disable_sni",
            "“disable_sni”没有带进来。",
        ));
    }
    leftovers(&mut link, &mut raw);
    finish(Protocol::Tuic, raw, ctx)
}

fn wireguard(line: &str, ctx: &Ctx<'_>) -> Result<ImportedNode, ImportFailure> {
    let mut link = link_or_fail(line)?;
    let mut raw = base(&mut link, line)?;
    let key = link.userinfo.ok_or_else(|| {
        failure(
            FailureKind::MissingField,
            "链接里 @ 前面要有私钥。",
            &raw.excerpt,
        )
    })?;
    let key =
        uri::decode(key).map_err(|e| failure(FailureKind::Malformed, e.message(), &raw.excerpt))?;
    raw.wg_private_key = Some(secret(key, "私钥", &raw.excerpt)?);
    raw.wg_public_key = link.take(&["publickey", "public_key", "peer_public_key", "publicKey"]);
    if let Some(psk) = link.take(&["presharedkey", "pre_shared_key", "preSharedKey", "psk"])
        && !psk.is_empty()
    {
        raw.wg_psk = Some(secret(psk, "预共享密钥", &raw.excerpt)?);
    }
    if let Some(a) = link.take(&["address", "ip", "local_address"]) {
        raw.wg_address = vec![a];
    }
    raw.wg_mtu = link.take(&["mtu"]);
    raw.wg_keepalive = link.take(&["keepalive", "persistent_keepalive"]);
    if let Some(r) = link.take(&["reserved"]) {
        raw.wg_reserved = vec![r];
    }
    if let Some(a) = link.take(&["allowedips", "allowed_ips"]) {
        raw.wg_allowed_ips = vec![a];
    }
    leftovers(&mut link, &mut raw);
    finish(Protocol::WireGuard, raw, ctx)
}
