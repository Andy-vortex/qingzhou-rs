//! Shared fixtures. Every server is a documentation address (RFC 5737 / RFC 3849) or a reserved
//! domain, and every key is an base64 of readable fake text (e.g. "test-only-fake-wg-private-key-01").

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use qz_node::{
    ImportEntry, ImportOptions, ImportReport, ImportedNode, InsecurePolicy, Node, NodeId,
    import_text,
};

/// Base64 of "test-only-fake-wg-private-key-01".
pub const WG_PRIVATE: &str = "dGVzdC1vbmx5LWZha2Utd2ctcHJpdmF0ZS1rZXktMDE=";
/// Base64 of "test-only-fake-wg-public-key-002".
pub const WG_PUBLIC: &str = "dGVzdC1vbmx5LWZha2Utd2ctcHVibGljLWtleS0wMDI=";
/// Base64 of "test-only-fake-wg-presharedkey03".
pub const WG_PSK: &str = "dGVzdC1vbmx5LWZha2Utd2ctcHJlc2hhcmVka2V5MDM=";
/// Base64 of "fake-ss2022-k128" (16 bytes: Shadowsocks 2022, AES-128).
pub const SS_KEY_128: &str = "ZmFrZS1zczIwMjItazEyOA==";
/// Base64 of "test-only-fake-ss2022-key-256-01" (32 bytes: Shadowsocks 2022, AES-256).
pub const SS_KEY_256: &str = "dGVzdC1vbmx5LWZha2Utc3MyMDIyLWtleS0yNTYtMDE=";
/// URL-safe base64 without padding of "test-only-fake-reality-pubkey-04" (REALITY public key).
pub const REALITY_PBK: &str = "dGVzdC1vbmx5LWZha2UtcmVhbGl0eS1wdWJrZXktMDQ";
/// Base64 of "test-only-fake-spki-sha256-pin05" (SPKI pin).
pub const PIN: &str = "dGVzdC1vbmx5LWZha2Utc3BraS1zaGEyNTYtcGluMDU=";
/// Fake user id.
pub const UUID: &str = "11111111-2222-4333-8444-555555555555";
/// Fake passwords.
pub const PASSWORD: &str = "fake-password-0123456789";
pub const PASSWORD2: &str = "fake-shadowtls-password-0123";

pub fn opts() -> ImportOptions {
    ImportOptions::manual()
}

pub fn opts_insecure() -> ImportOptions {
    ImportOptions {
        insecure: InsecurePolicy::Allow,
        ..ImportOptions::manual()
    }
}

/// Imports `text` and expects exactly one node.
pub fn one(text: &str) -> ImportedNode {
    one_with(text, &opts())
}

pub fn one_with(text: &str, o: &ImportOptions) -> ImportedNode {
    let report = import_text(text, o);
    match report.entries.as_slice() {
        [ImportEntry::Node(n)] => (**n).clone(),
        other => panic!("expected one node, got {other:#?}"),
    }
}

/// Imports `text` and expects exactly one failure; returns it.
pub fn fail(text: &str) -> qz_node::ImportFailure {
    fail_with(text, &opts())
}

pub fn fail_with(text: &str, o: &ImportOptions) -> qz_node::ImportFailure {
    let report = import_text(text, o);
    match report.entries.as_slice() {
        [ImportEntry::Failed(f)] => f.clone(),
        other => panic!("expected one failure, got {other:#?}"),
    }
}

pub fn node(imported: ImportedNode) -> Node {
    imported.draft.into_node(NodeId::parse("n1").unwrap())
}

pub fn report(text: &str) -> ImportReport {
    import_text(text, &opts())
}

pub fn pct(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

pub fn b64(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(s)
}

pub fn b64url(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
}

/// Sample share links, one per supported protocol and notable variant.
pub fn sample_links() -> Vec<String> {
    vec![
        format!(
            "ss://{}@203.0.113.1:8388#SS%20AEAD",
            b64url("aes-256-gcm:fake-password-0123456789")
        ),
        format!(
            "ss://{}@203.0.113.2:8443#SS2022",
            pct(&format!("2022-blake3-aes-128-gcm:{SS_KEY_128}"))
        ),
        format!(
            "ss://{}@198.51.100.3:443?plugin={}#STLS",
            pct(&format!("2022-blake3-aes-256-gcm:{SS_KEY_256}")),
            pct(&format!(
                "shadow-tls;host=www.example.com;password={PASSWORD2};version=3"
            ))
        ),
        format!(
            "vmess://{}",
            b64(&format!(
                r#"{{"v":"2","ps":"VMess WS","add":"node.example.com","port":"443","id":"{UUID}","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.com","path":"/ray?ed=2048","tls":"tls","sni":"node.example.com","alpn":"h2,http/1.1","fp":"chrome"}}"#
            ))
        ),
        format!(
            "vless://{UUID}@203.0.113.4:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk={REALITY_PBK}&sid=0123abcd&type=tcp#VLESS%20Reality"
        ),
        format!(
            "vless://{UUID}@node.example.net:443?security=tls&type=grpc&serviceName=grpcsvc&sni=node.example.net#VLESS%20gRPC"
        ),
        format!(
            "trojan://{PASSWORD}@node.example.org:443?sni=node.example.org&type=httpupgrade&path=%2Fup&host=node.example.org#Trojan"
        ),
        format!(
            "hysteria2://{PASSWORD}@203.0.113.5:443/?sni=hy.example.com&obfs=salamander&obfs-password=fake-obfs-pass#HY2"
        ),
        format!("hy2://{PASSWORD}@hy.example.com:443,20000-30000/?alpn=h3#HY2%20hop"),
        format!(
            "tuic://{UUID}:{PASSWORD}@203.0.113.6:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=tuic.example.com#TUIC"
        ),
        format!(
            "wireguard://{}@203.0.113.7:51820?publickey={}&address=10.7.0.2%2F32,fd00:7::2%2F128&mtu=1280&reserved=1,2,3#WG",
            pct(WG_PRIVATE),
            pct(WG_PUBLIC)
        ),
    ]
}
