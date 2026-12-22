//! Every reason an import gives for not taking an entry: one sample input for each, its exact
//! wording, and the rules all of them follow (a full sentence ending in "。", none of the
//! internal or technical words ("sing-box" only as the file format "sing-box 配置"), at most the protocol's 128-character limit for a reason, and no
//! secret from the input).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use qz_node::{ImportEntry, import_text};
use serde_json::json;

/// The protocol's limit for a rejection message (`qz_proto::limits::MAX_SHORT_CHARS`).
const MAX_REASON_CHARS: usize = 128;

const SECRET_A: &str = "fake-secret-value-aa11";
const SECRET_B: &str = "fake-secret-value-bb22";

fn reasons(text: &str, insecure_allowed: bool) -> Vec<String> {
    let o = if insecure_allowed {
        opts_insecure()
    } else {
        opts()
    };
    let r = import_text(text, &o);
    let mut out: Vec<String> = r
        .entries
        .iter()
        .filter_map(|e| match e {
            ImportEntry::Failed(f) => Some(f.message.clone()),
            ImportEntry::Node(_) => None,
        })
        .collect();
    out.dedup();
    out
}

fn check_rules(reason: &str) {
    // "sing-box" may only name the file format ("sing-box 配置"); what the program that runs
    // cannot do is said of "网络核心", never with sing-box as the subject.
    let as_subject = reason.replace("sing-box 配置", "");
    assert!(
        !as_subject.contains("sing-box"),
        "sing-box as a subject: {reason}"
    );
    assert!(reason.ends_with('。'), "no full stop: {reason}");
    for banned in [
        "uTLS",
        "本模块",
        "去重键",
        "规范形式",
        "应为",
        "无效",
        "非法",
        "不合法",
    ] {
        assert!(!reason.contains(banned), "{banned}: {reason}");
    }
    assert!(
        reason.chars().count() <= MAX_REASON_CHARS,
        "{} characters: {reason}",
        reason.chars().count()
    );
    for secret in [
        SECRET_A, SECRET_B, PASSWORD, PASSWORD2, WG_PRIVATE, WG_PSK, SS_KEY_128,
    ] {
        assert!(!reason.contains(secret), "a secret in: {reason}");
    }
}

fn ob(o: serde_json::Value) -> String {
    json!({ "outbounds": [o] }).to_string()
}

fn trojan(extra: serde_json::Value) -> serde_json::Value {
    let mut o = json!({ "type": "trojan", "tag": "t", "server": "203.0.113.70", "server_port": 443,
        "password": SECRET_A, "tls": { "enabled": true, "server_name": "a.example.com" } });
    for (k, v) in extra.as_object().unwrap() {
        o[k] = v.clone();
    }
    o
}

fn wg(interface: &str, peer: &str) -> String {
    format!("[Interface]\n{interface}\n[Peer]\n{peer}\n")
}

/// (input, insecure allowed, the reason it must give).
fn samples() -> Vec<(String, bool, &'static str)> {
    let wg_peer = format!("PublicKey = {WG_PUBLIC}\nEndpoint = 203.0.113.71:51820");
    let wg_if = format!("PrivateKey = {WG_PRIVATE}\nAddress = 10.66.0.2/32");
    vec![
        // build.rs
        (ob(trojan(json!({ "server": "" }))), true, "没有写服务器地址。"),
        (ob(trojan(json!({ "server": "bad host!" }))), true, "服务器地址写得不对：只能用字母、数字、连字符和点。"),
        (ob(trojan(json!({ "server": "2001:db8::1" }))), true, "轻舟的隧道不走 IPv6，暂不支持 IPv6 服务器地址；服务器有域名的话，请改用域名。"),
        (ob(trojan(json!({ "server_port": 70000 }))), true, "端口要是 1 到 65535 之间的整数。"),
        (format!("trojan://{SECRET_A}@203.0.113.72?sni=a.example.com#p"), true, "没有写端口。"),
        (ob(json!({ "type": "hysteria2", "tag": "h", "server": "203.0.113.73", "server_ports": ["x:y"],
            "password": SECRET_A, "tls": { "enabled": true } })), true,
            "端口跳跃写得不对，要写成“443,20000-30000”这样，最多 16 段。"),
        (ob(trojan(json!({ "tls": { "enabled": true, "server_name": "a.example.com",
            "certificate_public_key_sha256": [PIN, PIN, PIN, PIN, PIN, PIN, PIN, PIN, PIN] } }))), true,
            "公钥指纹最多 8 个。"),
        (format!("trojan://{SECRET_A}@203.0.113.74:443?sni=a.example.com&allowInsecure=1#i"), false,
            "这条线路要求不校验服务器证书。不校验证书时，中间人可以冒充服务器、读取和篡改流量，所以默认不导入；确认可信后，可以在导入时选择允许。"),
        (format!("vless://{UUID}@203.0.113.75:443?security=reality&sni=www.example.com&fp=chrome#r"), true,
            "REALITY 要有公钥（pbk 或 public-key）。"),
        (format!("vless://{UUID}@203.0.113.76:443?security=reality&pbk={REALITY_PBK}&fp=chrome#r"), true,
            "REALITY 的服务器名（sni）要是一个域名。"),
        (format!("vmess://{}", b64(&format!(
            r#"{{"add":"203.0.113.77","port":443,"id":"{UUID}","tls":"tls","net":"ws","path":"/a b"}}"#))), true,
            "传输路径只能用英文字母、数字和符号，不能有空格。"),
        (format!("vmess://{}", b64(&format!(
            r#"{{"add":"203.0.113.78","port":443,"id":"{UUID}","tls":"tls","net":"tcp","type":"srtp"}}"#))), true,
            "轻舟不支持 TCP 的“srtp”伪装头。"),
        (ob(trojan(json!({ "transport": { "type": "ws", "path": "/w", "max_early_data": "many" } }))), true,
            "“max_early_data”要是整数。"),
        (ob(trojan(json!({ "transport": { "type": "ws", "path": "/w", "max_early_data": 70000 } }))), true,
            "early data 长度要在 1 到 65535 之间。"),
        (format!("vless://{UUID}@203.0.113.79:443?security=tls&sni=a.example.com&type=grpc#g"), true,
            "gRPC 要有服务名（serviceName）。"),
        (format!("vless://{UUID}@203.0.113.80:443?security=tls&sni=a.example.com&type=kcp#k"), true,
            "轻舟不支持传输方式“kcp”，可以用的有 tcp、ws、grpc、httpupgrade、h2。"),
        (ob(json!({ "type": "vless", "tag": "v", "server": "203.0.113.81", "server_port": 443,
            "tls": { "enabled": true, "server_name": "a.example.com" } })), true, "没有写用户 ID（UUID）。"),
        (ob(json!({ "type": "vless", "tag": "v", "server": "203.0.113.82", "server_port": 443, "uuid": SECRET_A,
            "tls": { "enabled": true, "server_name": "a.example.com" } })), true,
            "用户 ID 写得不对，要是标准的 UUID，像“12345678-abcd-4ef0-8123-456789abcdef”。"),
        (ob(json!({ "type": "trojan", "tag": "t", "server": "203.0.113.83", "server_port": 443,
            "tls": { "enabled": true, "server_name": "a.example.com" } })), true, "没有写密码。"),
        (ob(json!({ "type": "shadowsocks", "tag": "s", "server": "203.0.113.84", "server_port": 8388,
            "password": SECRET_A })), true, "没有写加密方式。"),
        (ob(json!({ "type": "shadowsocks", "tag": "s", "server": "203.0.113.85", "server_port": 8388,
            "method": "rc4-md5", "password": SECRET_A })), true,
            "加密方式“rc4-md5”不认证数据，已经不安全，轻舟不支持；请改用 AEAD 或 2022 系列。"),
        (ob(json!({ "type": "shadowsocks", "tag": "s", "server": "203.0.113.86", "server_port": 8388,
            "method": "made-up-cipher", "password": SECRET_A })), true, "加密方式“made-up-cipher”轻舟不认识。"),
        (json!({ "outbounds": [
            { "type": "shadowsocks", "tag": "ss", "method": "aes-128-gcm", "password": SECRET_A, "detour": "st" },
            { "type": "shadowtls", "tag": "st", "server": "203.0.113.87", "server_port": 443, "version": 2,
              "password": SECRET_B, "tls": { "enabled": true, "server_name": "www.example.com" } } ] }).to_string(), true,
            "轻舟只支持 ShadowTLS v3（v1、v2 的认证较弱），版本号要是 3。"),
        (json!({ "outbounds": [
            { "type": "shadowsocks", "tag": "ss", "method": "aes-128-gcm", "password": SECRET_A, "detour": "st" },
            { "type": "shadowtls", "tag": "st", "server": "203.0.113.88", "server_port": 443, "version": 3,
              "tls": { "enabled": true, "server_name": "www.example.com" } } ] }).to_string(), true,
            "ShadowTLS 没有写密码。"),
        (json!({ "outbounds": [
            { "type": "shadowsocks", "tag": "ss", "method": "aes-128-gcm", "password": SECRET_A, "detour": "st" },
            { "type": "shadowtls", "tag": "st", "server": "203.0.113.89", "server_port": 443, "version": 3,
              "password": SECRET_B, "tls": { "enabled": true } } ] }).to_string(), true,
            "ShadowTLS 没有写握手站点（host 或 server_name）。"),
        (json!({ "outbounds": [
            { "type": "shadowsocks", "tag": "ss", "method": "aes-128-gcm", "password": SECRET_A, "detour": "st" },
            { "type": "shadowtls", "tag": "st", "server": "203.0.113.90", "server_port": 443, "version": 3,
              "password": SECRET_B, "tls": { "enabled": true, "server_name": "203.0.113.5" } } ] }).to_string(), true,
            "ShadowTLS 握手站点要是域名。"),
        (format!("vmess://{}", b64(&format!(
            r#"{{"add":"203.0.113.91","port":443,"id":"{UUID}","aid":"2","tls":"tls"}}"#))), true,
            "旧版 VMess 认证（alterId 大于 0）已经不安全，轻舟不支持；请让服务方改用 alterId 0（AEAD）。"),
        (format!("vmess://{}", b64(&format!(
            r#"{{"add":"203.0.113.92","port":443,"id":"{UUID}","aid":"many","tls":"tls"}}"#))), true,
            "“alterId”要是整数。"),
        (format!("vmess://{}", b64(&format!(
            r#"{{"add":"203.0.113.93","port":443,"id":"{UUID}","scy":"rc4","tls":"tls"}}"#))), true,
            "轻舟不支持 VMess 加密方式“rc4”，可以用的有 auto、aes-128-gcm、chacha20-poly1305、none。"),
        (format!("vless://{UUID}@203.0.113.94:443?encryption=aes&security=tls&sni=a.example.com#e"), true,
            "VLESS 的 encryption 要是 none，轻舟不支持其他设置。"),
        (format!("vless://{UUID}@203.0.113.95:443?security=tls&sni=a.example.com&flow=xtls-rprx-direct#f"), true,
            "轻舟不支持流控“xtls-rprx-direct”，只支持 xtls-rprx-vision。"),
        (format!("vless://{UUID}@203.0.113.96:80?security=none#n"), true,
            "这条 VLESS 线路既没有 TLS 也没有 REALITY，连接不加密（VLESS 本身不加密），轻舟不支持。"),
        (format!("vless://{UUID}@203.0.113.97:443?security=xtls&sni=a.example.com#x"), true,
            "轻舟不支持 VLESS 用“xtls”安全层。"),
        (format!("trojan://{SECRET_A}@203.0.113.98:443?security=reality&sni=a.example.com#t"), true,
            "Trojan 只能用 TLS，轻舟不支持“reality”。"),
        (format!("hysteria2://{SECRET_A}@203.0.113.99:443/?sni=a.example.com&obfs=salamander#h"), true,
            "混淆没有写密码（obfs-password）。"),
        (format!("hysteria2://{SECRET_A}@203.0.113.100:443/?sni=a.example.com&obfs=xor&obfs-password={SECRET_B}#h"), true,
            "轻舟不支持混淆方式“xor”，可以用的有 salamander、gecko。"),
        (format!("tuic://{UUID}@203.0.113.101:443?sni=a.example.com#t"), true,
            "没有写密码：轻舟只支持 TUIC v5（要有 UUID 和密码），不支持只有 token 的 v4。"),
        (wg(&format!("PrivateKey = {SECRET_A}\nAddress = 10.66.0.2/32"), &wg_peer), true,
            "WireGuard 私钥写得不对，要是 32 字节的 base64。"),
        (wg(&wg_if, &format!("{wg_peer}\nPresharedKey = {SECRET_B}")), true,
            "WireGuard 预共享密钥写得不对，要是 32 字节的 base64。"),
        (wg(&wg_if, "Endpoint = 203.0.113.102:51820"), true, "WireGuard 没有写对端公钥。"),
        (wg(&format!("PrivateKey = {WG_PRIVATE}\nAddress = 10.66.0.2/33"), &wg_peer), true,
            "WireGuard 本地地址写得不对：地址要是 IP 地址或“IP/前缀长度”，像“10.0.0.2/32”。"),
        (wg(&format!("PrivateKey = {WG_PRIVATE}"), &wg_peer), true, "WireGuard 没有写本地地址（Address）。"),
        (format!("wireguard://{}@203.0.113.103:51820?publickey={}&address=10.7.0.2%2F32&reserved=1,2#w",
            pct(WG_PRIVATE), pct(WG_PUBLIC)), true,
            "“reserved”写得不对，要是 3 个 0 到 255 的整数，或 3 字节的 base64。"),
        (format!("trojan://{SECRET_A}@127.0.0.1:443?sni=a.example.com#l"), true,
            "服务器地址指向本机（回环地址），不能用。"),
        (format!("trojan://{SECRET_A}@1.1.1.1:443?sni=a.example.com#l"), true,
            "服务器地址是公共 DNS（Cloudflare），不是代理服务器，不能用。"),
        // links.rs
        (format!("trojan://{}@203.0.113.104:443#x", "a".repeat(17 * 1024)), true, "链接太长了，最长 16 KB。"),
        ("https://sub.example.com/x\nnot a link at all".to_owned(), true, "这一行不是分享链接。"),
        ("ssr://abc".to_owned(), true, "轻舟不支持 ShadowsocksR（ssr://），网络核心没有这个协议。"),
        (format!("hysteria://{SECRET_A}@203.0.113.105:443"), true, "轻舟不支持 Hysteria v1，请改用 Hysteria2。"),
        ("foo://bar".to_owned(), true, "轻舟不认识“foo://”这种链接。"),
        ("trojan://203.0.113.106:443?sni=a.example.com".to_owned(), true, "链接里 @ 前面要有用户 ID 或密码。"),
        ("trojan://%E0%A4@203.0.113.107:443?sni=a.example.com".to_owned(), true, "链接里的百分号编码写得不对，或者不是 UTF-8。"),
        (format!("ss://{}@203.0.113.108:8388#s", b64url("no-colon-here")), true, "ss 链接 @ 前面要写成“加密方式:密码”。"),
        (format!("ss://{}#s", b64url("aes-128-gcm:x")), true, "ss 链接的内容要写成“加密方式:密码@服务器:端口”。"),
        (format!("ss://{}@203.0.113.109:8388?plugin=v2ray-plugin#s", b64url(&format!("aes-128-gcm:{SECRET_A}"))), true,
            "轻舟不支持 Shadowsocks 插件“v2ray-plugin”（插件要用外部程序或轻舟没有的功能）。"),
        ("vmess://!!!".to_owned(), true, "vmess 链接的内容写得不对，要是 base64 编码。"),
        (format!("vmess://{}", b64("not json")), true, "vmess 链接解码后要是 JSON。"),
        (format!("vmess://{}", b64("[1,2]")), true, "vmess 链接解码后要是一个 JSON 对象（{…}）。"),
        ("hysteria2://203.0.113.110:443/?sni=a.example.com".to_owned(), true, "链接里 @ 前面要有认证密码。"),
        ("tuic://203.0.113.111:443?sni=a.example.com".to_owned(), true, "链接里 @ 前面要有 UUID 和密码。"),
        ("wireguard://203.0.113.112:51820?publickey=x".to_owned(), true, "链接里 @ 前面要有私钥。"),
        // singbox.rs
        (r#"{"outbounds": [ }"#.to_owned(), true, "JSON 写得不对（第 1 行第 17 列）。"),
        (json!({ "outbounds": 1 }).to_string(), true, "“outbounds”要是数组（[…]）。"),
        (json!({ "outbounds": [1] }).to_string(), true, "“outbounds”里每一项都要是对象（{…}）。"),
        (json!({ "something": 1 }).to_string(), true,
            "这个 JSON 不是 sing-box 配置（没有 outbounds 或 endpoints），也不是 SIP008 订阅。"),
        (json!({ "outbounds": [{ "type": "shadowtls", "tag": "st", "server": "203.0.113.113", "server_port": 443,
            "version": 3, "password": SECRET_B, "tls": { "enabled": true, "server_name": "www.example.com" } }] }).to_string(), true,
            "单独的 ShadowTLS 出站用不了，要有一个经它连接（detour）的 Shadowsocks 出站。"),
        (json!({ "outbounds": [{ "tag": "x", "server": "203.0.113.114" }] }).to_string(), true, "这一项没有写 type。"),
        (json!({ "outbounds": [{ "type": "anytls", "tag": "x", "server": "203.0.113.115", "server_port": 443 }] }).to_string(), true,
            "轻舟暂不支持“anytls”类型。"),
        (ob(json!({ "type": "trojan", "tag": "t", "server": "203.0.113.116", "server_port": 443, "password": SECRET_A })), true,
            "Trojan 出站要开启 TLS。"),
        (ob(json!({ "type": "hysteria2", "tag": "h", "server": "203.0.113.117", "server_port": 443, "password": SECRET_A })), true,
            "Hysteria2 出站要有 TLS 设置。"),
        (ob(json!({ "type": "tuic", "tag": "u", "server": "203.0.113.118", "server_port": 443, "uuid": UUID, "password": SECRET_A })), true,
            "TUIC 出站要有 TLS 设置。"),
        (json!({ "endpoints": [{ "type": "wireguard", "tag": "w", "private_key": WG_PRIVATE, "address": ["10.66.0.2/32"],
            "peers": 1 }] }).to_string(), true, "“peers”要是数组（[…]）。"),
        (json!({ "endpoints": [{ "type": "wireguard", "tag": "w", "private_key": WG_PRIVATE, "address": ["10.66.0.2/32"],
 }] }).to_string(), true, "WireGuard 没有写 peers。"),
        (ob(trojan(json!({ "server_port": "x" }))), true, "端口要是 1 到 65535 之间的整数。"),
        (ob(trojan(json!({ "tls": { "enabled": "maybe" } }))), true, "“tls.enabled”要是 true 或 false。"),
        (ob(trojan(json!({ "tls": "on" }))), true, "“tls”要是一个对象（{…}）。"),
        (ob(trojan(json!({ "password": [1] }))), true, "“password”要是文本。"),
        // clash.rs
        ("proxies:\n  - 1\n".to_owned(), true, "proxies 里每一项都要是映射（锚点引用要展开）。"),
        (format!("proxies:\n  - {{name: t, type: tuic, server: 203.0.113.119, port: 443, token: {SECRET_A}}}\n"), true,
            "轻舟只支持 TUIC v5（要有 UUID 和密码），不支持用 token 认证的 v4。"),
        ("proxies:\n  - {name: r, type: ssr, server: 203.0.113.120, port: 443}\n".to_owned(), true,
            "轻舟不支持 ShadowsocksR，网络核心没有这个协议。"),
        ("proxies:\n  - {name: x, server: 203.0.113.121, port: 443}\n".to_owned(), true, "这一项没有写 type。"),
        (format!("proxies:\n  - {{name: v, type: vmess, server: 203.0.113.122, port: 443, uuid: {UUID}, alterId: 0, cipher: auto, network: tcp, http-opts: {{method: GET}}}}\n"), true,
            "轻舟不支持 TCP 的 HTTP 伪装（http-opts）。"),
        // wgconf.rs
        (format!("[Interface]\nPrivateKey = {WG_PRIVATE}\nAddress = 10.66.0.2/32\n[Peer]\nPublicKey = {WG_PUBLIC}\nEndpoint = 203.0.113.123:51820\n[Other]\nX = 1\n"), true,
            "第 7 行：轻舟不认识“[Other]”这一段。"),
        (format!("[Interface]\nPrivateKey = {WG_PRIVATE}\nAddress = 10.66.0.2/32\nthis is not a pair\n[Peer]\nPublicKey = {WG_PUBLIC}\nEndpoint = 203.0.113.124:51820\n"), true,
            "第 4 行要写成“键 = 值”。"),
        (format!("[Interface]\nPrivateKey = {WG_PRIVATE}\nAddress = 10.66.0.2/32\n[Peer]\nPublicKey = {WG_PUBLIC}\nEndpoint = [2001:db8::1\n"), true,
            "Endpoint 要写成“服务器:端口”。"),
        (format!("[Interface]\nPrivateKey = {WG_PRIVATE}\nAddress = 10.66.0.2/32\n"), true, "配置里没有 [Peer] 段。"),
        // mod.rs
        ("   ".to_owned(), true, "内容是空的。"),
        ("just some words".to_owned(), true,
            "认不出这是什么内容。能导入的有：分享链接、base64 订阅内容、sing-box 配置 JSON、SIP008 JSON、Clash/Mihomo YAML、WireGuard 配置文件、OpenVPN 配置文件（.ovpn）。"),
        ("https://sub.example.com/link".to_owned(), true, "这是订阅地址，请在“订阅”里添加，轻舟会下载里面的内容再导入。"),
        (format!("trojan://{SECRET_A}@203.0.113.125:443?sni=a.example.com#a\ntrojan://{SECRET_A}@203.0.113.125:443?sni=a.example.com#b"), true,
            "和第 1 条是同一条线路（协议、服务器、端口、传输设置和凭据都相同），跳过了。"),
    ]
}

#[test]
fn every_reason_is_a_plain_full_sentence_with_its_exact_wording() {
    let mut failures = Vec::new();
    for (input, insecure, expected) in samples() {
        let got = reasons(&input, insecure);
        if !got.iter().any(|g| g == expected) {
            failures.push(format!("expected 「{expected}」, got {got:?}"));
        }
        for g in &got {
            if let Err(e) = std::panic::catch_unwind(|| check_rules(g)) {
                failures.push(format!("{:?}", e.downcast_ref::<String>()));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} mismatches: {failures:#?}",
        failures.len()
    );
}

/// More reasons, mostly from the line model's own checks and the readers.
fn more_samples() -> Vec<(String, bool, &'static str)> {
    let wg_peer = format!("PublicKey = {WG_PUBLIC}\nEndpoint = 203.0.113.71:51820");
    let many_params: String = (0..80)
        .map(|i| format!("p{i}=1"))
        .collect::<Vec<_>>()
        .join("&");
    let deep_json = format!("{}{}", "[".repeat(80), "]".repeat(80));
    let ranges: Vec<String> = (0..17)
        .map(|i| format!("{}:{}", 20000 + i * 10, 20000 + i * 10 + 5))
        .collect();
    vec![
        (
            ob(trojan(
                json!({ "tls": { "enabled": true, "server_name": "a.example.com",
            "certificate_public_key_sha256": ["not-a-pin"] } }),
            )),
            true,
            "公钥指纹写得不对，要是 SHA-256 的 base64（32 字节）。",
        ),
        (
            ob(trojan(
                json!({ "tls": { "enabled": true, "server_name": "a.example.com",
            "certificate": ["junk"] } }),
            )),
            true,
            "证书写得不对，要是 PEM 格式（BEGIN CERTIFICATE … END CERTIFICATE）。",
        ),
        (
            wg(
                &format!("PrivateKey = {WG_PRIVATE}\nAddress = 10.66.0.2/32"),
                "PublicKey = bad\nEndpoint = 203.0.113.72:51820",
            ),
            true,
            "WireGuard 公钥写得不对，要是 32 字节的 base64。",
        ),
        (
            format!(
                "vless://{UUID}@203.0.113.73:443?security=reality&sni=www.example.com&pbk=bad&fp=chrome#r"
            ),
            true,
            "REALITY 公钥写得不对，要是 32 字节的 base64。",
        ),
        (
            format!(
                "vless://{UUID}@203.0.113.74:443?security=reality&sni=www.example.com&pbk={REALITY_PBK}&sid=xyz&fp=chrome#r"
            ),
            true,
            "REALITY short id 写得不对，要是最多 16 位、偶数位的十六进制数。",
        ),
        (
            format!(
                "vless://{UUID}@203.0.113.75:443?security=tls&sni=a.example.com&type=grpc&serviceName=a%2Fb#g"
            ),
            true,
            "gRPC 服务名只能用英文字母、数字和符号，不能有 /。",
        ),
        (
            ob(trojan(
                json!({ "transport": { "type": "ws", "path": "/w", "max_early_data": 2048,
            "early_data_header_name": "bad name" } }),
            )),
            true,
            "请求头名称只能用字母、数字和连字符。",
        ),
        (
            ob(
                json!({ "type": "shadowsocks", "tag": "s", "server": "203.0.113.76", "server_port": 8388,
            "method": "2022-blake3-aes-128-gcm", "password": "c2hvcnQ=" }),
            ),
            true,
            "Shadowsocks 2022 的密钥要是 base64，解码后是 16 字节。",
        ),
        (
            format!(
                "vmess://{}",
                b64(&format!(
                    r#"{{"add":"203.0.113.77","port":80,"id":"{UUID}","scy":"none"}}"#
                ))
            ),
            true,
            "VMess 既不加密又不用 TLS，流量会以明文传输，轻舟不支持。",
        ),
        (
            format!(
                "vless://{UUID}@203.0.113.78:443?security=tls&sni=a.example.com&flow=xtls-rprx-vision&type=ws&path=%2Fw#v"
            ),
            true,
            "Vision 流控只能用在不加传输层的 TCP 上。",
        ),
        (
            format!(
                "vless://{UUID}@203.0.113.79:443?security=reality&sni=www.example.com&pbk={REALITY_PBK}&fp=chrome&type=ws&path=%2Fw#r"
            ),
            true,
            "REALITY 只能配合 TCP 或 gRPC 传输。",
        ),
        (
            ob(
                json!({ "type": "hysteria2", "tag": "h", "server": "203.0.113.80", "server_ports": ranges,
            "password": SECRET_A, "tls": { "enabled": true } }),
            ),
            true,
            "端口跳跃写得不对，要写成“443,20000-30000”这样，最多 16 段。",
        ),
        (
            ob(
                json!({ "type": "hysteria2", "tag": "h", "server": "203.0.113.81", "server_ports": ["30000:20000"],
            "password": SECRET_A, "tls": { "enabled": true } }),
            ),
            true,
            "端口跳跃写得不对，要写成“443,20000-30000”这样，最多 16 段。",
        ),
        (
            wg(
                &format!("PrivateKey = {WG_PRIVATE}\nAddress = 127.0.0.2/32"),
                &wg_peer,
            ),
            true,
            "WireGuard 本地地址“127.0.0.2/32”用不了（是回环、组播、保留地址，或和轻舟的隧道网段冲突）。",
        ),
        (
            wg(
                &format!(
                    "PrivateKey = {WG_PRIVATE}\nAddress = {}",
                    (1..=9)
                        .map(|i| format!("10.66.0.{i}/32"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                &wg_peer,
            ),
            true,
            "WireGuard 本地地址最多 8 个。",
        ),
        (
            ob(trojan(
                json!({ "server": format!("{}.example.com", "a".repeat(250)) }),
            )),
            true,
            "服务器地址写得不对：域名要在 253 个字符以内，每一段不超过 63 个字符。",
        ),
        (
            ob(trojan(json!({ "server": "fe80::1%eth0" }))),
            true,
            "服务器地址写得不对：不能带 IPv6 区域标识（%）。",
        ),
        (
            ob(trojan(json!({ "server": "127.1" }))),
            true,
            "服务器地址写得不对：要写成标准的 IP 地址或域名，像“127.1”“0x7f.1”这样的写法容易被当成意外的地址。",
        ),
        (
            ob(trojan(json!({ "password": "p".repeat(2000) }))),
            true,
            "“password”太长了。",
        ),
        (
            ob(trojan(json!({ "password": "a\u{1}b" }))),
            true,
            "密码里不能有换行或控制字符。",
        ),
        (
            format!("trojan://{SECRET_A}@203.0.113.82:443?{many_params}#m"),
            true,
            "链接的参数太多了。",
        ),
        (
            format!("trojan://{SECRET_A}@[2001:db8::1:443?sni=a.example.com#b"),
            true,
            "链接的服务器部分写得不对。",
        ),
        (
            "proxies:\n  - [unclosed\n".to_owned(),
            true,
            "YAML 写得不对（大约在第 3 行）。",
        ),
        (
            format!("{{\"outbounds\": {deep_json}}}"),
            true,
            "JSON 的层次太深。",
        ),
        (
            "hysteria2+realm://x@203.0.113.83:443".to_owned(),
            true,
            "轻舟不支持 Hysteria2 的 Realm 模式（经第三方会合服务打洞）。",
        ),
        (
            "anytls://x@203.0.113.84:443".to_owned(),
            true,
            "轻舟暂不支持“anytls”协议。",
        ),
        (
            "trojan://x@203.0.113.85:443?sni=a.example.com\nhttp://example.com/sub".to_owned(),
            true,
            "这是网址（可能是订阅地址），不是线路链接；订阅请在“订阅”里添加。",
        ),
        (
            format!("ss://{}#s", "!!!notbase64"),
            true,
            "ss 链接写得不对，要是 SIP002 格式或 base64 编码。",
        ),
        (
            format!("ss://{}@203.0.113.86:8388#s", "%21%21"),
            true,
            "ss 链接 @ 前面的部分写得不对，要是 base64 编码。",
        ),
        (
            format!(
                "vmess://{}",
                b64(&format!("{}1{}", "{\"a\":".repeat(40), "}".repeat(40)))
            ),
            true,
            "vmess 链接的内容层次太深。",
        ),
        (
            ob(trojan(
                json!({ "tls": { "enabled": true, "server_name": "a.example.com",
            "reality": { "enabled": true, "public_key": REALITY_PBK } } }),
            )),
            true,
            "这种协议不能用 REALITY。",
        ),
        (
            json!({ "version": 1, "servers": [1] }).to_string(),
            true,
            "“servers”里每一项都要是对象（{…}）。",
        ),
        (
            ob(
                json!({ "type": "hysteria2", "tag": "h", "server": "203.0.113.87", "server_port": 443, "realm": {},
            "password": SECRET_A, "tls": { "enabled": true } }),
            ),
            true,
            "轻舟不支持 Hysteria2 的 Realm 模式（经第三方会合服务打洞，服务器地址不固定）。",
        ),
        (
            ob(
                json!({ "type": "shadowsocks", "tag": "s", "server": "203.0.113.88", "server_port": 8388,
            "method": "aes-128-gcm", "password": SECRET_A, "plugin": "obfs-local" }),
            ),
            true,
            "轻舟不支持 Shadowsocks 插件“obfs-local”。",
        ),
        (
            format!(
                "proxies:\n  - {{name: s, type: ss, server: 203.0.113.89, port: 8388, cipher: aes-128-gcm, password: {SECRET_A}, plugin: obfs}}\n"
            ),
            true,
            "轻舟不支持 Shadowsocks 插件“obfs”。",
        ),
        (
            "proxies:\n  - {name: h, type: hysteria, server: 203.0.113.90, port: 443}\n".to_owned(),
            true,
            "轻舟不支持 Hysteria v1，请改用 Hysteria2。",
        ),
        (
            "proxies:\n  - {name: h, type: snell, server: 203.0.113.91, port: 443}\n".to_owned(),
            true,
            "轻舟暂不支持“snell”类型。",
        ),
        (
            format!(
                "proxies:\n  - {{name: w, type: wireguard, server: 203.0.113.92, port: 51820, private-key: {WG_PRIVATE}, ip: 10.66.0.2, peers: [{{public-key: {WG_PUBLIC}}}]}}\n"
            ),
            true,
            "轻舟只支持一个对端的 WireGuard，不支持 peers 列表。",
        ),
        ("proxies:\n".to_owned(), true, "YAML 里没有 proxies 列表。"),
        (
            format!(
                "[Interface]\nPrivateKey = {WG_PRIVATE}\n[Interface]\nAddress = 10.66.0.2/32\n[Peer]\n{wg_peer}\n"
            ),
            true,
            "轻舟只支持一个 [Interface] 和一个 [Peer] 的配置。",
        ),
    ]
}

#[test]
fn more_reasons_are_plain_full_sentences_with_their_exact_wording() {
    let mut failures = Vec::new();
    for (input, insecure, expected) in more_samples() {
        let got = reasons(&input, insecure);
        if !got.iter().any(|g| g == expected) {
            failures.push(format!("expected 「{expected}」, got {got:?}"));
        }
        for g in &got {
            if let Err(e) = std::panic::catch_unwind(|| check_rules(g)) {
                failures.push(format!("{:?}", e.downcast_ref::<String>()));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} mismatches: {failures:#?}",
        failures.len()
    );
}

#[test]
fn reasons_about_the_input_as_a_whole() {
    let o = opts();
    let message = |r: qz_node::ImportReport| match r.entries.as_slice() {
        [ImportEntry::Failed(f)] => f.message.clone(),
        other => panic!("{other:?}"),
    };
    let utf16: Vec<u8> = [0xFF, 0xFE, b'a', 0, b'b', 0].to_vec();
    assert_eq!(
        message(qz_node::import(&utf16, &o)),
        "内容是 UTF-16 编码，请另存为 UTF-8 后再导入。"
    );
    assert_eq!(
        message(qz_node::import(&[0x66, 0xC3, 0x28], &o)),
        "内容不是 UTF-8 文本（可能是二进制文件或别的编码）。"
    );
    let big = vec![b'a'; 6 * 1024 * 1024];
    assert_eq!(
        message(qz_node::import(&big, &o)),
        "内容超过 5 MB，太大了，没有处理。"
    );
    for m in [
        "内容是 UTF-16 编码，请另存为 UTF-8 后再导入。",
        "内容不是 UTF-8 文本（可能是二进制文件或别的编码）。",
        "内容超过 5 MB，太大了，没有处理。",
    ] {
        check_rules(m);
    }
}
