//! Sample nodes and their generated output, covering every protocol and variant the generator can
//! produce. For integration tests of crates that consume the output (enable the `samples` feature).
//!
//! Every server is a documentation address (RFC 5737) or a reserved domain, and every key is an
//! base64 of readable fake text (e.g. "test-only-fake-wg-private-key-01").

use std::net::{IpAddr, Ipv4Addr};

use base64::Engine;

use crate::generate::{GenerateOptions, GeneratedNode, OutboundTag, generate};
use crate::import::{ImportOptions, InsecurePolicy, import_text};
use crate::model::{Node, NodeId};

/// One sample: the node, the options it was generated with, and the output.
#[derive(Debug, Clone)]
pub struct Sample {
    /// Short stable name, e.g. `vless-reality-vision`.
    pub name: &'static str,
    /// The node.
    pub node: Node,
    /// Tag used for generation.
    pub tag: OutboundTag,
    /// Options used for generation.
    pub options: GenerateOptions,
    /// The generated entries.
    pub generated: GeneratedNode,
}

const UUID: &str = "11111111-2222-4333-8444-555555555555";
const PASSWORD: &str = "fake-password-0123456789";
const WG_PRIVATE: &str = "dGVzdC1vbmx5LWZha2Utd2ctcHJpdmF0ZS1rZXktMDE=";
const WG_PUBLIC: &str = "dGVzdC1vbmx5LWZha2Utd2ctcHVibGljLWtleS0wMDI=";
const WG_PSK: &str = "dGVzdC1vbmx5LWZha2Utd2ctcHJlc2hhcmVka2V5MDM=";
const SS_KEY_128: &str = "ZmFrZS1zczIwMjItazEyOA==";
const SS_KEY_256: &str = "dGVzdC1vbmx5LWZha2Utc3MyMDIyLWtleS0yNTYtMDE=";
const REALITY_PBK: &str = "dGVzdC1vbmx5LWZha2UtcmVhbGl0eS1wdWJrZXktMDQ";
const PIN: &str = "dGVzdC1vbmx5LWZha2Utc3BraS1zaGEyNTYtcGluMDU=";

/// An OpenVPN profile with a client certificate and `tls-crypt`. The keys are test-only.
pub const OPENVPN_PROFILE: &str = include_str!("samples_data/openvpn.ovpn");
/// A `tls-crypt-v2` client key. Test-only.
pub const OPENVPN_CRYPT_V2_KEY: &str = include_str!("samples_data/openvpn-tls-crypt-v2-key.txt");

/// [`OPENVPN_PROFILE`] without the inline blocks `tags`, followed by `added`.
pub fn openvpn_profile(tags: &[&str], added: &str) -> String {
    let mut out = String::new();
    let mut skipping: Option<String> = None;
    for line in OPENVPN_PROFILE.lines() {
        if let Some(end) = &skipping {
            if line == end {
                skipping = None;
            }
            continue;
        }
        if let Some(tag) = tags.iter().find(|t| line == format!("<{t}>")) {
            skipping = Some(format!("</{tag}>"));
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(added);
    out
}

fn sources() -> Vec<(&'static str, String)> {
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    let b64url = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
    vec![
        (
            "ss-aead",
            format!(
                "ss://{}@203.0.113.1:8388#ss-aead",
                b64url(&format!("aes-256-gcm:{PASSWORD}"))
            ),
        ),
        (
            "ss-2022-tcp-only",
            format!(
                r#"{{"outbounds":[{{"type":"shadowsocks","tag":"s","server":"203.0.113.2","server_port":8443,
                "method":"2022-blake3-aes-128-gcm","password":"{SS_KEY_128}","network":"tcp"}}]}}"#
            ),
        ),
        (
            "shadowtls-ss2022",
            format!(
                "ss://2022-blake3-aes-256-gcm:{}@198.51.100.3:443?plugin=shadow-tls%3Bhost%3Dwww.example.com%3Bpassword%3Dfake-shadowtls-password%3Bversion%3D3#stls",
                SS_KEY_256
                    .replace('=', "%3D")
                    .replace('+', "%2B")
                    .replace('/', "%2F")
            ),
        ),
        (
            "vmess-tls-ws-earlydata",
            format!(
                "vmess://{}",
                b64(&format!(
                    r#"{{"ps":"vmess","add":"node.example.com","port":"443","id":"{UUID}","aid":"0","net":"ws","host":"cdn.example.com","path":"/ray?ed=2048","tls":"tls","alpn":"h2,http/1.1","fp":"chrome"}}"#
                ))
            ),
        ),
        (
            "vmess-plain-grpc",
            format!(
                "vmess://{}",
                b64(&format!(
                    r#"{{"ps":"vmess-grpc","add":"203.0.113.13","port":80,"id":"{UUID}","scy":"aes-128-gcm","net":"grpc","path":"svc"}}"#
                ))
            ),
        ),
        (
            "vmess-none-tls-h2",
            format!(
                "vmess://{}",
                b64(&format!(
                    r#"{{"ps":"vmess-h2","add":"203.0.113.41","port":443,"id":"{UUID}","scy":"none","tls":"tls","net":"h2","host":"a.example.com,b.example.com","path":"/h2"}}"#
                ))
            ),
        ),
        (
            "vless-reality-vision",
            format!(
                "vless://{UUID}@203.0.113.4:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk={REALITY_PBK}&sid=0123abcd#vless-reality"
            ),
        ),
        (
            "vless-reality-grpc",
            format!(
                "vless://{UUID}@203.0.113.42:443?security=reality&sni=www.example.com&pbk={REALITY_PBK}&type=grpc&serviceName=g#reality-grpc"
            ),
        ),
        (
            "vless-tls-httpupgrade",
            format!(
                "vless://{UUID}@node.example.net:443?security=tls&type=httpupgrade&path=%2Fup&host=node.example.net&fp=firefox#vless-hu"
            ),
        ),
        (
            "trojan-pinned-ws",
            format!(
                r#"{{"outbounds":[{{"type":"trojan","tag":"t","server":"node.example.org","server_port":443,"password":"{PASSWORD}",
                "tls":{{"enabled":true,"server_name":"node.example.org","alpn":["h2"],"certificate_public_key_sha256":["{PIN}"]}},
                "transport":{{"type":"ws","path":"/ws","headers":{{"Host":"cdn.example.com"}},"max_early_data":2048}}}}]}}"#
            ),
        ),
        (
            "trojan-insecure",
            format!("trojan://{PASSWORD}@203.0.113.40:443?allowInsecure=1#trojan-insecure"),
        ),
        (
            "anytls-link",
            format!("anytls://{PASSWORD}@203.0.113.45:8443/?sni=any.example.com&fp=chrome#anytls"),
        ),
        (
            "anytls-clash-insecure",
            format!(
                "proxies:\n  - name: any\n    type: anytls\n    server: 203.0.113.46\n    port: 443\n    password: {PASSWORD}\n    client-fingerprint: firefox\n    udp: true\n    idle-session-timeout: 30\n    alpn: [h2, http/1.1]\n    skip-cert-verify: true\n"
            ),
        ),
        (
            "hysteria2-salamander",
            format!(
                "hysteria2://{PASSWORD}@203.0.113.5:443/?sni=hy.example.com&obfs=salamander&obfs-password=fake-obfs-password#hy2"
            ),
        ),
        (
            "hysteria2-pinned",
            format!(
                r#"{{"outbounds":[{{"type":"hysteria2","tag":"p","server":"203.0.113.45","server_port":443,"password":"{PASSWORD}",
                "tls":{{"enabled":true,"server_name":"relay.example.com","certificate_public_key_sha256":["{PIN}"]}}}}]}}"#
            ),
        ),
        (
            "hysteria2-hopping-gecko",
            format!(
                r#"{{"outbounds":[{{"type":"hysteria2","tag":"h","server":"hop.example.com","server_ports":["20000:20010","30000:30000"],
                "hop_interval":"20s","password":"{PASSWORD}","obfs":{{"type":"gecko","password":"fake-obfs-password"}},"tls":{{"enabled":true}}}}]}}"#
            ),
        ),
        (
            "tuic-bbr",
            format!(
                "tuic://{UUID}:{PASSWORD}@203.0.113.6:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tuic.example.com#tuic"
            ),
        ),
        (
            "tuic-quic-relay",
            format!(
                "tuic://{UUID}:{PASSWORD}@203.0.113.47:443?congestion_control=new_reno&udp_relay_mode=quic&sni=t.example.com#tuic2"
            ),
        ),
        (
            "wireguard-reserved-dualstack",
            format!(
                "wireguard://{}@203.0.113.7:51820?publickey={}&address=10.7.0.2%2F32,fd00:7::2%2F128&mtu=1280&reserved=1,2,3&keepalive=25#wg",
                WG_PRIVATE.replace('=', "%3D"),
                WG_PUBLIC.replace('=', "%3D")
            ),
        ),
        (
            "wireguard-conf-psk",
            format!(
                "[Interface]\nPrivateKey = {WG_PRIVATE}\nAddress = 10.1.0.2/32\nMTU = 1420\n[Peer]\nPublicKey = {WG_PUBLIC}\nPresharedKey = {WG_PSK}\nEndpoint = wg.example.com:51820\n"
            ),
        ),
        (
            "openvpn-cert-login-tls-crypt",
            openvpn_profile(
                &[],
                &format!("<auth-user-pass>\nfake-user\n{PASSWORD}\n</auth-user-pass>\n"),
            ),
        ),
        (
            "openvpn-login-tls-auth-tcp",
            openvpn_profile(
                &["cert", "key", "tls-crypt"],
                &format!(
                    "proto tcp-client\nremote 203.0.113.60 443\ncipher AES-128-CBC\ncomp-lzo no\nkey-direction 1\nverify-x509-name vpn-server name\n<auth-user-pass>\nfake-user\n{PASSWORD}\n</auth-user-pass>\n<tls-auth>\n{}\n</tls-auth>\n",
                    static_key()
                ),
            ),
        ),
        (
            "openvpn-cert-tls-crypt-v2",
            openvpn_profile(
                &["tls-crypt"],
                &format!(
                    "compress lz4-v2\n<tls-crypt-v2>\n{OPENVPN_CRYPT_V2_KEY}</tls-crypt-v2>\n"
                ),
            ),
        ),
    ]
}

/// The static key of [`OPENVPN_PROFILE`].
fn static_key() -> &'static str {
    OPENVPN_PROFILE
        .split_once("<tls-crypt>\n")
        .and_then(|(_, r)| r.split_once("\n</tls-crypt>"))
        .map_or("", |(k, _)| k)
}

/// Every sample. Domain-server samples appear twice: as written (server still to resolve) and
/// with a resolved IPv4 override (suffix `-resolved`). Panics never: a sample that fails to import
/// or generate is left out, and this crate's own tests check that none is.
pub fn samples() -> Vec<Sample> {
    let import_options = ImportOptions {
        insecure: InsecurePolicy::Allow,
        ..ImportOptions::manual()
    };
    let resolved = GenerateOptions {
        server_override: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))),
        ..GenerateOptions::default()
    };
    let mut out = Vec::new();
    for (name, text) in sources() {
        let Some(imported) = import_text(&text, &import_options).into_nodes().pop() else {
            continue;
        };
        let Ok(id) = NodeId::parse("sample") else {
            continue;
        };
        let node = imported.draft.into_node(id);
        let Ok(tag) = OutboundTag::new("node-a") else {
            continue;
        };
        let domain = matches!(node.spec.server().host, crate::host::Host::Domain(_));
        let mut variants = vec![(name, GenerateOptions::default())];
        if domain {
            variants.push((resolved_name(name), resolved.clone()));
        }
        for (variant_name, options) in variants {
            if let Ok(generated) = generate(&node, &tag, &options) {
                out.push(Sample {
                    name: variant_name,
                    node: node.clone(),
                    tag: tag.clone(),
                    options,
                    generated,
                });
            }
        }
    }
    out
}

/// Names of the resolved variants (static so [`Sample::name`] stays `&'static str`).
fn resolved_name(name: &str) -> &'static str {
    match name {
        "vmess-tls-ws-earlydata" => "vmess-tls-ws-earlydata-resolved",
        "vless-tls-httpupgrade" => "vless-tls-httpupgrade-resolved",
        "trojan-pinned-ws" => "trojan-pinned-ws-resolved",
        "hysteria2-hopping-gecko" => "hysteria2-hopping-gecko-resolved",
        "wireguard-conf-psk" => "wireguard-conf-psk-resolved",
        "openvpn-cert-login-tls-crypt" => "openvpn-cert-login-tls-crypt-resolved",
        "openvpn-login-tls-auth-tcp" => "openvpn-login-tls-auth-tcp-resolved",
        "openvpn-cert-tls-crypt-v2" => "openvpn-cert-tls-crypt-v2-resolved",
        _ => "resolved",
    }
}

/// Number of distinct sources (for tests).
pub fn source_count() -> usize {
    sources().len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate::validate_generated;

    #[test]
    fn every_sample_imports_generates_and_validates() {
        let all = samples();
        let base = all
            .iter()
            .filter(|s| !s.name.ends_with("-resolved"))
            .count();
        assert_eq!(
            base,
            source_count(),
            "a sample failed to import or generate"
        );
        assert!(all.iter().all(|s| s.name != "resolved"));
        for s in &all {
            validate_generated(&s.generated).unwrap();
        }
        let types: std::collections::BTreeSet<String> = all
            .iter()
            .flat_map(|s| s.generated.outbounds.iter().chain(&s.generated.endpoints))
            .filter_map(|v| v.get("type").and_then(|t| t.as_str()).map(str::to_owned))
            .collect();
        for t in [
            "shadowsocks",
            "shadowtls",
            "vmess",
            "vless",
            "trojan",
            "anytls",
            "hysteria2",
            "tuic",
            "wireguard",
            "openvpn-client",
        ] {
            assert!(types.contains(t), "{t}");
        }
    }
}
