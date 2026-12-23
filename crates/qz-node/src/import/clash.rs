//! Clash / Mihomo YAML: only the `proxies` list is read. Groups, rules, providers, DNS and every
//! other section are ignored.

use serde_json::{Map, Value};

use super::build::{Raw, failure, finish, secret};
use super::reader::{FieldError, Obj, scalar_text};
use super::uri::redacted;
use super::{Ctx, FailureKind, ImportFailure, ImportedNode, Sink};
use crate::model::Protocol;
use crate::notice::{Notice, NoticeCode};
use crate::text::short_name;

/// Whether the text looks like a Clash configuration (a top-level `proxies:` key).
pub(crate) fn looks_like_clash(text: &str) -> bool {
    text.lines()
        .take(20_000)
        .any(|l| l.starts_with("proxies:") || l.starts_with("\"proxies\":"))
}

pub(crate) fn import_yaml(text: &str, ctx: &Ctx<'_>, sink: &mut Sink) {
    let doc = match super::yaml::parse(text) {
        Ok(v) => v,
        Err(e) => {
            sink.push(Err(failure(
                FailureKind::Malformed,
                e.message(),
                &format!("YAML（{} 字节）", text.len()),
            )));
            return;
        }
    };
    let Value::Object(root) = &doc else {
        sink.push(Err(failure(
            FailureKind::Malformed,
            "YAML 最外层要是“键: 值”的映射。",
            "YAML",
        )));
        return;
    };
    let proxies = match root.get("proxies") {
        Some(Value::Array(list)) => list,
        _ => {
            sink.push(Err(failure(
                FailureKind::MissingField,
                "YAML 里没有 proxies 列表。",
                "YAML",
            )));
            return;
        }
    };
    if root.contains_key("proxy-providers") {
        sink.notice(Notice::new(
            NoticeCode::IgnoredNonProxy,
            "“proxy-providers”没有带进来：轻舟不会自动下载里面的远程地址，请把它们单独添加为订阅。",
        ));
    }
    if root
        .keys()
        .any(|k| k != "proxies" && k != "proxy-providers")
    {
        sink.notice(Notice::new(
            NoticeCode::IgnoredNonProxy,
            "配置里的规则、分组、DNS 等设置没有带进来，分流和 DNS 由轻舟决定。",
        ));
    }
    for item in proxies {
        if sink.is_full() {
            break;
        }
        match item {
            Value::Object(m) => sink.push(proxy(m, ctx)),
            _ => sink.push(Err(failure(
                FailureKind::Malformed,
                "proxies 里每一项都要是映射（锚点引用要展开）。",
                "YAML",
            ))),
        }
    }
}

fn field_failure(e: FieldError, excerpt: &str) -> ImportFailure {
    failure(
        FailureKind::InvalidField,
        format!("“{}”{}。", short_name(&e.field), e.reason),
        excerpt,
    )
}

fn read_secret(
    obj: &Obj<'_>,
    keys: &[&str],
    what: &str,
    excerpt: &str,
) -> Result<Option<crate::secret::Secret>, ImportFailure> {
    match obj.text(keys).map_err(|e| field_failure(e, excerpt))? {
        Some(v) if !v.is_empty() => Ok(Some(secret(v, what, excerpt)?)),
        _ => Ok(None),
    }
}

/// Keys every proxy may carry that are read elsewhere or carry no meaning for the node.
const COMMON_IGNORED: &[&str] = &["type", "name", "server", "port"];

fn proxy(m: &Map<String, Value>, ctx: &Ctx<'_>) -> Result<ImportedNode, ImportFailure> {
    let kind = m
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let server = m.get("server").and_then(Value::as_str).unwrap_or("?");
    let port = m.get("port").and_then(scalar_text);
    let excerpt = redacted(
        if kind.is_empty() { "?" } else { &kind },
        server,
        port.as_deref(),
        0,
    );
    let obj = Obj::new(m, "");
    let f = |e| field_failure(e, &excerpt);
    let mut raw = Raw {
        excerpt: excerpt.clone(),
        ..Raw::default()
    };
    raw.name = obj.text(&["name"]).map_err(f)?;
    raw.server = obj.text(&["server"]).map_err(f)?;
    raw.port = obj.text(&["port"]).map_err(f)?;
    obj.ignore(COMMON_IGNORED);
    let protocol = match kind.as_str() {
        "ss" => {
            raw.method = obj.text(&["cipher"]).map_err(f)?;
            raw.password = read_secret(&obj, &["password"], "密码", &excerpt)?;
            raw.udp = obj.boolean(&["udp"]).map_err(f)?;
            if let Some(plugin) = obj.text(&["plugin"]).map_err(f)? {
                if plugin.eq_ignore_ascii_case("shadow-tls") {
                    raw.stls = true;
                    let opts = obj.object("plugin-opts").map_err(f)?;
                    if let Some(o) = opts {
                        raw.stls_server_name = o.text(&["host"]).map_err(f)?;
                        raw.stls_password =
                            read_secret(&o, &["password"], "ShadowTLS 密码", &excerpt)?;
                        raw.stls_version = o.text(&["version"]).map_err(f)?;
                        o.leftovers(&mut raw.notices);
                    }
                    raw.fingerprint = obj.text(&["client-fingerprint"]).map_err(f)?;
                } else if !plugin.is_empty() {
                    return Err(failure(
                        FailureKind::UnsupportedFeature,
                        format!("轻舟不支持 Shadowsocks 插件“{}”。", short_name(&plugin)),
                        &excerpt,
                    ));
                }
            }
            if raw.stls {
                Protocol::ShadowTls
            } else {
                Protocol::Shadowsocks
            }
        }
        "vmess" => {
            raw.uuid = read_secret(&obj, &["uuid"], "用户 ID", &excerpt)?;
            raw.alter_id = obj.text(&["alterId", "alter-id"]).map_err(f)?;
            raw.vmess_security = obj.text(&["cipher"]).map_err(f)?;
            tls_fields(&obj, &mut raw, &excerpt)?;
            transport_fields(&obj, &mut raw, &excerpt)?;
            obj.ignore(&["udp"]);
            Protocol::Vmess
        }
        "vless" => {
            raw.uuid = read_secret(&obj, &["uuid"], "用户 ID", &excerpt)?;
            raw.flow = obj.text(&["flow"]).map_err(f)?;
            raw.vless_encryption = obj.text(&["encryption"]).map_err(f)?;
            tls_fields(&obj, &mut raw, &excerpt)?;
            transport_fields(&obj, &mut raw, &excerpt)?;
            obj.ignore(&["udp", "packet-encoding", "xudp"]);
            Protocol::Vless
        }
        "trojan" => {
            raw.password = read_secret(&obj, &["password"], "密码", &excerpt)?;
            tls_fields(&obj, &mut raw, &excerpt)?;
            if raw.security.is_none() {
                raw.security = Some("tls".to_owned());
            }
            transport_fields(&obj, &mut raw, &excerpt)?;
            obj.ignore(&["udp"]);
            Protocol::Trojan
        }
        "anytls" => {
            raw.password = read_secret(&obj, &["password"], "密码", &excerpt)?;
            tls_fields(&obj, &mut raw, &excerpt)?;
            if raw.security.is_none() {
                raw.security = Some("tls".to_owned());
            }
            // How long idle sessions are kept for reuse: the core's own defaults are used.
            obj.ignore(&[
                "udp",
                "idle-session-check-interval",
                "idle-session-timeout",
                "min-idle-session",
            ]);
            Protocol::AnyTls
        }
        "hysteria2" | "hy2" => {
            raw.password = read_secret(&obj, &["password", "auth"], "密码", &excerpt)?;
            raw.ports = obj.text(&["ports"]).map_err(f)?;
            raw.hop_interval = obj.text(&["hop-interval"]).map_err(f)?;
            raw.obfs = obj.text(&["obfs"]).map_err(f)?;
            raw.obfs_password = read_secret(&obj, &["obfs-password"], "混淆密码", &excerpt)?;
            tls_fields(&obj, &mut raw, &excerpt)?;
            Protocol::Hysteria2
        }
        "tuic" => {
            if obj.has("token") {
                return Err(failure(
                    FailureKind::UnsupportedFeature,
                    "轻舟只支持 TUIC v5（要有 UUID 和密码），不支持用 token 认证的 v4。",
                    &excerpt,
                ));
            }
            raw.uuid = read_secret(&obj, &["uuid"], "用户 ID", &excerpt)?;
            raw.password = read_secret(&obj, &["password"], "密码", &excerpt)?;
            raw.tuic_congestion = obj.text(&["congestion-controller"]).map_err(f)?;
            raw.tuic_udp_relay = obj.text(&["udp-relay-mode"]).map_err(f)?;
            tls_fields(&obj, &mut raw, &excerpt)?;
            obj.ignore(&["udp"]);
            Protocol::Tuic
        }
        "wireguard" => {
            if obj.has("peers") {
                return Err(failure(
                    FailureKind::UnsupportedFeature,
                    "轻舟只支持一个对端的 WireGuard，不支持 peers 列表。",
                    &excerpt,
                ));
            }
            raw.wg_private_key = read_secret(&obj, &["private-key"], "私钥", &excerpt)?;
            raw.wg_public_key = obj.text(&["public-key"]).map_err(f)?;
            raw.wg_psk = read_secret(&obj, &["pre-shared-key"], "预共享密钥", &excerpt)?;
            let mut address = Vec::new();
            for key in ["ip", "ipv6"] {
                if let Some(a) = obj.text(&[key]).map_err(f)? {
                    address.push(a);
                }
            }
            raw.wg_address = address;
            raw.wg_mtu = obj.text(&["mtu"]).map_err(f)?;
            raw.wg_reserved = obj.text_list(&["reserved"], false).map_err(f)?;
            raw.wg_allowed_ips = obj.text_list(&["allowed-ips"], false).map_err(f)?;
            raw.wg_keepalive = obj.text(&["persistent-keepalive"]).map_err(f)?;
            obj.ignore(&["udp"]);
            Protocol::WireGuard
        }
        "" => {
            return Err(failure(
                FailureKind::Malformed,
                "这一项没有写 type。",
                &excerpt,
            ));
        }
        "ssr" => {
            return Err(failure(
                FailureKind::UnsupportedProtocol,
                "轻舟不支持 ShadowsocksR，网络核心没有这个协议。",
                &excerpt,
            ));
        }
        "hysteria" => {
            return Err(failure(
                FailureKind::UnsupportedProtocol,
                "轻舟不支持 Hysteria v1，请改用 Hysteria2。",
                &excerpt,
            ));
        }
        other => {
            return Err(failure(
                FailureKind::UnsupportedProtocol,
                format!("轻舟暂不支持“{}”类型。", short_name(other)),
                &excerpt,
            ));
        }
    };
    obj.leftovers(&mut raw.notices);
    finish(protocol, raw, ctx)
}

fn tls_fields(obj: &Obj<'_>, raw: &mut Raw, excerpt: &str) -> Result<(), ImportFailure> {
    let f = |e| field_failure(e, excerpt);
    if let Some(tls) = obj.boolean(&["tls"]).map_err(f)? {
        raw.security = Some(if tls { "tls" } else { "none" }.to_owned());
    }
    raw.sni = obj.text(&["servername", "sni"]).map_err(f)?;
    raw.alpn = obj.text_list(&["alpn"], true).map_err(f)?;
    raw.insecure = obj
        .boolean(&["skip-cert-verify"])
        .map_err(f)?
        .unwrap_or(false);
    raw.fingerprint = obj.text(&["client-fingerprint"]).map_err(f)?;
    if obj
        .text(&["fingerprint"])
        .map_err(f)?
        .is_some_and(|v| !v.is_empty())
    {
        raw.cert_hash = true;
    }
    if let Some(r) = obj.object("reality-opts").map_err(f)? {
        raw.security = Some("reality".to_owned());
        raw.reality_public_key = r.text(&["public-key"]).map_err(f)?;
        raw.reality_short_id = r.text(&["short-id"]).map_err(f)?;
        r.leftovers(&mut raw.notices);
    }
    Ok(())
}

fn transport_fields(obj: &Obj<'_>, raw: &mut Raw, excerpt: &str) -> Result<(), ImportFailure> {
    let f = |e| field_failure(e, excerpt);
    raw.network = obj.text(&["network"]).map_err(f)?;
    if let Some(ws) = obj.object("ws-opts").map_err(f)? {
        raw.path = ws.text(&["path"]).map_err(f)?;
        raw.ws_max_early_data = ws.text(&["max-early-data"]).map_err(f)?;
        raw.ws_early_data_header = ws.text(&["early-data-header-name"]).map_err(f)?;
        if let Some(headers) = ws.object("headers").map_err(f)? {
            raw.host_header = headers.text_list(&["Host", "host"], false).map_err(f)?;
            headers.leftovers(&mut raw.notices);
        }
        if ws
            .boolean(&["v2ray-http-upgrade"])
            .map_err(f)?
            .unwrap_or(false)
        {
            raw.network = Some("httpupgrade".to_owned());
        }
        ws.leftovers(&mut raw.notices);
    }
    if let Some(grpc) = obj.object("grpc-opts").map_err(f)? {
        raw.service_name = grpc.text(&["grpc-service-name"]).map_err(f)?;
        grpc.leftovers(&mut raw.notices);
    }
    if let Some(h2) = obj.object("h2-opts").map_err(f)? {
        raw.host_header = h2.text_list(&["host"], false).map_err(f)?;
        raw.path = h2.text(&["path"]).map_err(f)?;
        h2.leftovers(&mut raw.notices);
    }
    // In Clash, "http" is the TCP header disguise, not HTTP/2 (which is "h2").
    if obj.has("http-opts")
        || raw
            .network
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case("http"))
    {
        return Err(failure(
            FailureKind::UnsupportedFeature,
            "轻舟不支持 TCP 的 HTTP 伪装（http-opts）。",
            excerpt,
        ));
    }
    Ok(())
}
