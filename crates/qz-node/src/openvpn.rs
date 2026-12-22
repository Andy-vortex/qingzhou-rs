//! OpenVPN: the model types of an OpenVPN line and the one-line form its key files are kept in.
//!
//! Certificates are public and stay in the profile as PEM. The client's private key and the
//! control-channel key are secrets. Secrets never contain line breaks anywhere in Qingzhou (bag,
//! backup, protocol), so the two key files are packed into one line ([`pack_private_key`],
//! [`ControlWrapKind::pack_key`]) and turned back into PEM only when the configuration is written.

use base64::Engine;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::limits::{MAX_OPENVPN_CIPHERS, MAX_OPENVPN_KEY_BYTES, MAX_PEM_BYTES};
use crate::model::{PemCertificate, SecretForm, ServerEndpoint};
use crate::secret::Secret;

/// Longest user name and certificate name accepted, in bytes.
pub(crate) const MAX_LOGIN_NAME_BYTES: usize = 256;

macro_rules! named_enum {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident => $text:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $name {
            $($(#[$vmeta])* #[serde(rename = $text)] $variant,)+
        }

        impl $name {
            /// All values.
            pub const ALL: &'static [$name] = &[$($name::$variant,)+];

            /// The name written to the core's configuration.
            pub fn as_str(self) -> &'static str {
                match self {
                    $($name::$variant => $text,)+
                }
            }

            /// Parses a name (case-insensitive).
            pub fn parse(name: &str) -> Option<Self> {
                $name::ALL
                    .iter()
                    .copied()
                    .find(|v| v.as_str().eq_ignore_ascii_case(name))
            }
        }
    };
}

named_enum! {
    /// Transport the server listens on.
    OpenVpnNetwork {
        /// UDP.
        Udp => "udp",
        /// TCP.
        Tcp => "tcp",
    }
}

named_enum! {
    /// Data-channel cipher. Ciphers with 64-bit blocks or without encryption are not offered.
    OpenVpnCipher {
        /// AES-256-GCM.
        Aes256Gcm => "AES-256-GCM",
        /// AES-192-GCM.
        Aes192Gcm => "AES-192-GCM",
        /// AES-128-GCM.
        Aes128Gcm => "AES-128-GCM",
        /// ChaCha20-Poly1305.
        Chacha20Poly1305 => "CHACHA20-POLY1305",
        /// AES-256-CBC (authenticated by `auth`).
        Aes256Cbc => "AES-256-CBC",
        /// AES-192-CBC (authenticated by `auth`).
        Aes192Cbc => "AES-192-CBC",
        /// AES-128-CBC (authenticated by `auth`).
        Aes128Cbc => "AES-128-CBC",
    }
}

impl OpenVpnCipher {
    /// What OpenVPN 2.6 offers when a file says nothing.
    pub const DEFAULTS: [OpenVpnCipher; 3] = [
        OpenVpnCipher::Aes256Gcm,
        OpenVpnCipher::Aes128Gcm,
        OpenVpnCipher::Chacha20Poly1305,
    ];
}

named_enum! {
    /// HMAC digest of CBC data packets and of `tls-auth`.
    OpenVpnDigest {
        /// SHA1 (OpenVPN's default; HMAC-SHA1 is not affected by SHA-1 collisions).
        Sha1 => "SHA1",
        /// SHA224.
        Sha224 => "SHA224",
        /// SHA256.
        Sha256 => "SHA256",
        /// SHA384.
        Sha384 => "SHA384",
        /// SHA512.
        Sha512 => "SHA512",
    }
}

/// Compression framing both ends must agree on. Qingzhou never compresses what it sends
/// (compressing before encrypting leaks contents); it only speaks the framing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenVpnCompression {
    /// `comp-lzo no`: LZO framing, nothing compressed.
    LzoStub,
    /// `comp-lzo`: the server may compress with LZO.
    Lzo,
    /// `compress` without an algorithm.
    Stub,
    /// `compress stub-v2`.
    StubV2,
    /// `compress lz4`.
    Lz4,
    /// `compress lz4-v2`.
    Lz4V2,
}

impl OpenVpnCompression {
    /// All values.
    pub const ALL: [OpenVpnCompression; 6] = [
        OpenVpnCompression::LzoStub,
        OpenVpnCompression::Lzo,
        OpenVpnCompression::Stub,
        OpenVpnCompression::StubV2,
        OpenVpnCompression::Lz4,
        OpenVpnCompression::Lz4V2,
    ];

    /// The directive of an OpenVPN file.
    pub(crate) fn directive(self) -> &'static str {
        match self {
            OpenVpnCompression::LzoStub => "comp-lzo no",
            OpenVpnCompression::Lzo => "comp-lzo",
            OpenVpnCompression::Stub => "compress",
            OpenVpnCompression::StubV2 => "compress stub-v2",
            OpenVpnCompression::Lz4 => "compress lz4",
            OpenVpnCompression::Lz4V2 => "compress lz4-v2",
        }
    }

    /// Field and value written to the core's configuration.
    pub fn field(self) -> (&'static str, &'static str) {
        match self {
            OpenVpnCompression::LzoStub => ("compression_lzo", "no"),
            OpenVpnCompression::Lzo => ("compression_lzo", "asym"),
            OpenVpnCompression::Stub => ("compression", "stub"),
            OpenVpnCompression::StubV2 => ("compression", "stub-v2"),
            OpenVpnCompression::Lz4 => ("compression", "lz4"),
            OpenVpnCompression::Lz4V2 => ("compression", "lz4-v2"),
        }
    }
}

named_enum! {
    /// How `verify-x509-name` compares the server certificate's name.
    OpenVpnNameCheck {
        /// The whole subject.
        Subject => "subject",
        /// The common name.
        Name => "name",
        /// The start of the common name.
        NamePrefix => "name-prefix",
    }
}

/// The server certificate name to expect.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OpenVpnServerName {
    /// Expected text (1 to 256 bytes, no control characters).
    pub value: String,
    /// What it is compared with.
    pub check: OpenVpnNameCheck,
}

named_enum! {
    /// Protection of the control channel.
    ControlWrapKind {
        /// `tls-auth`.
        TlsAuth => "tls_auth",
        /// `tls-crypt`.
        TlsCrypt => "tls_crypt",
        /// `tls-crypt-v2`.
        TlsCryptV2 => "tls_crypt_v2",
    }
}

named_enum! {
    /// `key-direction` of `tls-auth`.
    KeyDirection {
        /// `0`.
        Server => "server",
        /// `1`.
        Client => "client",
    }
}

/// User name and password. A file may ask for them without holding them; such a line is kept, and
/// connects only after both are filled in ([`crate::NodeSpecG::missing_login`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F::Text: Serialize",
    deserialize = "F::Text: Deserialize<'de>"
))]
pub struct OpenVpnLogin<F: SecretForm> {
    /// User name; empty when still to be filled in.
    pub username: String,
    /// Password (slot [`crate::SecretSlot::Password`]); `None` when still to be filled in.
    pub password: Option<F::Text>,
}

/// Client certificate and its key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F::Text: Serialize",
    deserialize = "F::Text: Deserialize<'de>"
))]
pub struct OpenVpnClientCertificate<F: SecretForm> {
    /// Certificate (and intermediates).
    pub certificate: PemCertificate,
    /// Private key, packed (slot [`crate::SecretSlot::ClientKey`]).
    pub key: F::Text,
}

/// Control-channel protection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F::Text: Serialize",
    deserialize = "F::Text: Deserialize<'de>"
))]
pub struct OpenVpnControlWrap<F: SecretForm> {
    /// Kind.
    pub kind: ControlWrapKind,
    /// Key direction (`tls-auth` only).
    pub direction: Option<KeyDirection>,
    /// Key, packed (slot [`crate::SecretSlot::ControlKey`]).
    pub key: F::Text,
}

/// OpenVPN in TLS client mode (a sing-box endpoint, not an outbound).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F::Text: Serialize",
    deserialize = "F::Text: Deserialize<'de>"
))]
pub struct OpenVpnSpec<F: SecretForm> {
    /// Server.
    pub server: ServerEndpoint,
    /// UDP or TCP.
    pub network: OpenVpnNetwork,
    /// User name and password, when the server asks for them.
    pub login: Option<OpenVpnLogin<F>>,
    /// Certificate authority that must have signed the server certificate.
    pub ca: PemCertificate,
    /// Client certificate.
    pub client: Option<OpenVpnClientCertificate<F>>,
    /// Control-channel protection.
    pub control: Option<OpenVpnControlWrap<F>>,
    /// Expected name of the server certificate.
    pub server_name: Option<OpenVpnServerName>,
    /// Whether the certificate must be marked for server use (`remote-cert-tls server`).
    pub require_server_role: bool,
    /// Data ciphers offered, in order (1 to 8).
    pub ciphers: Vec<OpenVpnCipher>,
    /// Cipher used with servers that do not negotiate.
    pub fallback_cipher: Option<OpenVpnCipher>,
    /// Digest.
    pub auth: OpenVpnDigest,
    /// Compression framing.
    pub compression: Option<OpenVpnCompression>,
}

/// A user or certificate name: 1 to 256 bytes, no control characters.
pub(crate) fn name_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_LOGIN_NAME_BYTES && !s.chars().any(char::is_control)
}

impl<F: SecretForm> OpenVpnSpec<F> {
    /// Rules that do not involve secret values.
    pub(crate) fn check_structure(&self) -> Result<(), String> {
        if self.login.is_none() && self.client.is_none() {
            return Err(
                "这份 OpenVPN 配置既不要求账号密码，也没有客户端证书，服务器认不出你是谁。"
                    .to_owned(),
            );
        }
        if let Some(l) = &self.login
            && !l.username.is_empty()
            && !name_ok(&l.username)
        {
            return Err("账号最多 256 字节，不能有换行或控制字符。".to_owned());
        }
        if let Some(n) = &self.server_name
            && !name_ok(&n.value)
        {
            return Err("要核对的服务器证书名称最多 256 字节，不能有换行或控制字符。".to_owned());
        }
        let certs = self.ca.as_str().len()
            + self
                .client
                .as_ref()
                .map_or(0, |c| c.certificate.as_str().len());
        if certs > MAX_PEM_BYTES {
            return Err("CA 证书和客户端证书加起来超过 16 KB，太大了。".to_owned());
        }
        if self.ciphers.is_empty() || self.ciphers.len() > MAX_OPENVPN_CIPHERS {
            return Err("OpenVPN 数据加密方式要有 1 到 8 种。".to_owned());
        }
        if let Some(c) = &self.control
            && c.direction.is_some()
            && c.kind != ControlWrapKind::TlsAuth
        {
            return Err("只有 tls-auth 能设密钥方向（key-direction）。".to_owned());
        }
        Ok(())
    }

    /// Whether the server asks for a login that is not (fully) filled in.
    pub fn missing_login(&self) -> bool {
        self.login
            .as_ref()
            .is_some_and(|l| l.username.is_empty() || l.password.is_none())
    }
}

/// Labels of the private keys the core reads.
const KEY_LABELS: [&str; 3] = ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"];
const STATIC_KEY_LABEL: &str = "OpenVPN Static key V1";
const CRYPT_V2_LABEL: &str = "OpenVPN tls-crypt-v2 client key";
/// A static key is 256 bytes.
const STATIC_KEY_HEX: usize = 512;

/// The body of the first `label` block of `text`: everything between its markers, without
/// whitespace and comment lines.
fn block_body(text: &str, label: &str) -> Option<Zeroizing<String>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let (_, rest) = text.split_once(&begin)?;
    let (body, _) = rest.split_once(&end)?;
    let mut out = Zeroizing::new(String::with_capacity(body.len()));
    for line in body.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        out.extend(line.chars().filter(|c| !c.is_whitespace()));
    }
    Some(out)
}

fn base64_ok(body: &str) -> bool {
    !body.is_empty()
        && base64::engine::general_purpose::STANDARD
            .decode(body)
            .map(Zeroizing::new)
            .is_ok()
}

fn armor(label: &str, body: &str, width: usize) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(
        body.len() + body.len() / width + 2 * label.len() + 40,
    ));
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for (i, c) in body.chars().enumerate() {
        if i > 0 && i.is_multiple_of(width) {
            out.push('\n');
        }
        out.push(c);
    }
    out.push_str("\n-----END ");
    out.push_str(label);
    out.push_str("-----");
    out
}

fn packed(value: &str, what: &str) -> Result<Secret, String> {
    if value.len() > MAX_OPENVPN_KEY_BYTES {
        return Err(format!("{what}太长了。"));
    }
    Ok(Secret::new_unchecked(value.to_owned()))
}

/// Packs a PEM private key into one line, `<label>:<base64>`.
pub(crate) fn pack_private_key(pem: &str) -> Result<Secret, String> {
    if pem.contains("BEGIN ENCRYPTED PRIVATE KEY") || pem.contains("Proc-Type: 4,ENCRYPTED") {
        return Err(
            "客户端私钥加了密码保护，轻舟用不了；请先用 openssl 去掉私钥的密码，再导入。"
                .to_owned(),
        );
    }
    for label in KEY_LABELS {
        if let Some(body) = block_body(pem, label) {
            if !base64_ok(&body) {
                break;
            }
            let line = Zeroizing::new(format!("{label}:{}", *body));
            return packed(&line, "客户端私钥");
        }
    }
    Err("客户端私钥写得不对，要是 PEM 格式（BEGIN PRIVATE KEY … END PRIVATE KEY）。".to_owned())
}

/// The PEM text of a key packed by [`pack_private_key`]; `None` when it is not one.
pub(crate) fn unpack_private_key(line: &str) -> Option<Zeroizing<String>> {
    let (label, body) = line.split_once(':')?;
    (KEY_LABELS.contains(&label) && base64_ok(body)).then(|| armor(label, body, 64))
}

impl ControlWrapKind {
    /// Packs the key file of this kind into one line: 512 hex digits for a static key, base64 for
    /// a `tls-crypt-v2` client key.
    pub(crate) fn pack_key(self, text: &str) -> Result<Secret, String> {
        match self {
            ControlWrapKind::TlsAuth | ControlWrapKind::TlsCrypt => {
                let body = block_body(text, STATIC_KEY_LABEL)
                    .filter(|b| static_key_ok(&b.to_ascii_lowercase()))
                    .ok_or_else(|| {
                        "控制通道密钥（tls-auth 或 tls-crypt）写得不对，要是完整的 OpenVPN Static key V1。"
                            .to_owned()
                    })?;
                let lower = Zeroizing::new(body.to_ascii_lowercase());
                packed(&lower, "控制通道密钥")
            }
            ControlWrapKind::TlsCryptV2 => {
                let body = block_body(text, CRYPT_V2_LABEL)
                    .filter(|b| base64_ok(b))
                    .ok_or_else(|| {
                        "tls-crypt-v2 密钥写得不对，要是完整的客户端密钥（OpenVPN tls-crypt-v2 client key）。"
                            .to_owned()
                    })?;
                packed(&body, "控制通道密钥")
            }
        }
    }

    /// The key file text of a key packed by [`ControlWrapKind::pack_key`].
    pub(crate) fn unpack_key(self, line: &str) -> Option<Zeroizing<String>> {
        match self {
            ControlWrapKind::TlsAuth | ControlWrapKind::TlsCrypt => {
                static_key_ok(line).then(|| armor(STATIC_KEY_LABEL, line, 32))
            }
            ControlWrapKind::TlsCryptV2 => base64_ok(line).then(|| armor(CRYPT_V2_LABEL, line, 64)),
        }
    }
}

fn static_key_ok(hex: &str) -> bool {
    hex.len() == STATIC_KEY_HEX && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Keeps only the `CERTIFICATE` blocks of a file: `easy-rsa` and `openssl` put a readable dump of
/// the certificate before it.
pub(crate) fn certificate_blocks(text: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for line in text.lines().map(str::trim) {
        if line == "-----BEGIN CERTIFICATE-----" {
            inside = true;
        }
        if inside {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(line);
        }
        if line == "-----END CERTIFICATE-----" {
            inside = false;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_keys_pack_into_one_line_and_back() {
        let pem = format!(
            "Bag Attributes\n-----BEGIN PRIVATE KEY-----\r\n{}\r\n{}\r\n-----END PRIVATE KEY-----\r\n",
            "QUJD".repeat(16),
            "QUJD"
        );
        let packed = pack_private_key(&pem).unwrap();
        assert!(!packed.expose().contains('\n'));
        let back = unpack_private_key(packed.expose()).unwrap();
        assert_eq!(
            back.as_str(),
            format!(
                "-----BEGIN PRIVATE KEY-----\n{}\nQUJD\n-----END PRIVATE KEY-----",
                "QUJD".repeat(16)
            )
        );
        assert_eq!(pack_private_key(&back).unwrap(), packed);
    }

    #[test]
    fn encrypted_or_broken_keys_are_refused() {
        for pem in [
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nQUJD\n-----END ENCRYPTED PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nQUJD\n-----END RSA PRIVATE KEY-----",
        ] {
            assert!(pack_private_key(pem).unwrap_err().contains("密码保护"));
        }
        for pem in [
            "",
            "-----BEGIN PRIVATE KEY-----\n!!\n-----END PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\nQUJD",
        ] {
            assert!(pack_private_key(pem).is_err(), "{pem}");
        }
        assert!(unpack_private_key("CERTIFICATE:QUJD").is_none());
    }

    #[test]
    fn static_keys_pack_as_hex() {
        let hex = "0123456789ABCDEF".repeat(32);
        let file = format!(
            "#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n{}\n-----END OpenVPN Static key V1-----\n",
            ["0123456789ABCDEF0123456789ABCDEF"; 16].join("\n")
        );
        let k = ControlWrapKind::TlsCrypt.pack_key(&file).unwrap();
        assert_eq!(k.expose(), hex.to_ascii_lowercase());
        let back = ControlWrapKind::TlsCrypt.unpack_key(k.expose()).unwrap();
        assert_eq!(back.lines().count(), 18);
        assert_eq!(ControlWrapKind::TlsAuth.pack_key(&back).unwrap(), k);
        assert!(
            ControlWrapKind::TlsAuth
                .pack_key(&file.replacen("0123456789ABCDEF", "", 1))
                .is_err()
        );
        assert!(ControlWrapKind::TlsCryptV2.pack_key(&file).is_err());
    }

    #[test]
    fn certificate_dumps_are_stripped() {
        let c = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----";
        let file =
            format!("Certificate:\n    Data:\n        Version: 3\n{c}\nsubject=CN = x\n{c}\n");
        assert_eq!(certificate_blocks(&file), format!("{c}\n{c}"));
    }
}
