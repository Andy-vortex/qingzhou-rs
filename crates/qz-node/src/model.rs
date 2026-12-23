//! The node model.
//!
//! A [`Node`] is Qingzhou's own description of one line: an id, a display name, where it came from,
//! and a protocol specification ([`NodeSpec`]) whose fields are an explicit allow-list per protocol.
//! Nothing from an imported document is carried over verbatim; the sing-box outbound is generated
//! from this model alone.
//!
//! The model is generic over [`SecretForm`]: [`Node`] holds the secrets themselves, [`NodeProfile`]
//! holds only [`SecretSlot`] markers and is safe to store in plain text. [`Node::split`] and
//! [`NodeProfile::merge`] convert between the two without loss.

use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU16;

use base64::Engine;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::host::{DomainName, Host};
use crate::limits::{MAX_FIELD_BYTES, MAX_LIST_ITEMS, MAX_PEM_BYTES, MAX_PORT_RANGES};
use crate::openvpn::{
    OpenVpnClientCertificate, OpenVpnControlWrap, OpenVpnLogin, OpenVpnSpec, unpack_private_key,
};
use crate::secret::{Secret, SecretBag, SecretSlot};
use crate::text::{clean_name, hex, http_token_ok};

// ---------------------------------------------------------------------------------------------
// Secret forms
// ---------------------------------------------------------------------------------------------

mod sealed {
    pub trait Sealed {}
}

/// Selects how secret fields are represented. Implemented only by [`Full`] and [`Stored`].
pub trait SecretForm: sealed::Sealed + Clone + fmt::Debug + PartialEq + Eq {
    /// Representation of a secret string.
    type Text: Clone + fmt::Debug + PartialEq + Eq;
    /// Representation of a user id (UUID).
    type Uuid: Clone + fmt::Debug + PartialEq + Eq;
}

/// Secrets present ([`Node`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Full {}

/// Secrets replaced by slot markers ([`NodeProfile`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {}

impl sealed::Sealed for Full {}
impl sealed::Sealed for Stored {}

impl SecretForm for Full {
    type Text = Secret;
    type Uuid = UserId;
}

impl SecretForm for Stored {
    type Text = SecretSlot;
    type Uuid = SecretSlot;
}

// ---------------------------------------------------------------------------------------------
// Small validated types
// ---------------------------------------------------------------------------------------------

/// A validated UUID used as a VMess, VLESS or TUIC user id. Treated as a credential: zeroed on drop,
/// redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct UserId([u8; 16]);

impl UserId {
    /// Parses the hyphenated (8-4-4-4-12) or plain 32-digit hex form, either case.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let hyphenated = bytes.len() == 36;
        if !(hyphenated || bytes.len() == 32) {
            return None;
        }
        let mut out = [0u8; 16];
        let mut nibbles = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            if hyphenated && matches!(i, 8 | 13 | 18 | 23) {
                if b != b'-' {
                    return None;
                }
                continue;
            }
            let v = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => return None,
            };
            let slot = out.get_mut(nibbles / 2)?;
            *slot = if nibbles.is_multiple_of(2) {
                v << 4
            } else {
                *slot | v
            };
            nibbles += 1;
        }
        (nibbles == 32).then_some(UserId(out))
    }

    /// The canonical lower-case hyphenated form, as a secret.
    pub fn to_secret(&self) -> Secret {
        let h = hex(&self.0);
        let mut s = String::with_capacity(36);
        for (i, c) in h.chars().enumerate() {
            if matches!(i, 8 | 12 | 16 | 20) {
                s.push('-');
            }
            s.push(c);
        }
        let mut h = h;
        h.zeroize();
        Secret::new_unchecked(s)
    }
}

impl fmt::Debug for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserId(<redacted>)")
    }
}

macro_rules! string_newtype_serde {
    ($ty:ident) => {
        impl TryFrom<String> for $ty {
            type Error = ModelError;
            fn try_from(value: String) -> Result<Self, Self::Error> {
                $ty::parse(&value)
            }
        }
        impl From<$ty> for String {
            fn from(value: $ty) -> Self {
                value.0
            }
        }
        impl $ty {
            /// The validated text.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
    };
}

/// Error for a value that does not pass a model type's validation (mostly when reading a stored
/// profile that was edited by hand).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelError(pub &'static str);

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// Node identifier, generated by the service layer: 1 to 32 characters of `a-z`, `0-9`, `_`, `-`,
/// starting with a letter or digit.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NodeId(String);

impl NodeId {
    /// Validates an id.
    pub fn parse(s: &str) -> Result<Self, ModelError> {
        if is_tag_like(s, 32) {
            Ok(NodeId(s.to_owned()))
        } else {
            Err(ModelError("这条线路保存的内容读不出来，请删掉后重新导入。"))
        }
    }
}
string_newtype_serde!(NodeId);

/// Subscription identifier, same rules as [`NodeId`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SubscriptionId(String);

impl SubscriptionId {
    /// Validates an id.
    pub fn parse(s: &str) -> Result<Self, ModelError> {
        if is_tag_like(s, 32) {
            Ok(SubscriptionId(s.to_owned()))
        } else {
            Err(ModelError("这个订阅保存的内容读不出来，请删掉后重新添加。"))
        }
    }
}
string_newtype_serde!(SubscriptionId);

pub(crate) fn is_tag_like(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// A cleaned display name (cleaned by the crate's text module): no control or invisible characters, one line, at
/// most 64 characters.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DisplayName(String);

impl DisplayName {
    /// Cleans and validates a name. Fails only when nothing printable is left.
    pub fn new(raw: &str) -> Result<Self, ModelError> {
        clean_name(raw)
            .map(|c| DisplayName(c.value))
            .ok_or(ModelError("名称不能是空的。"))
    }

    fn parse(s: &str) -> Result<Self, ModelError> {
        let cleaned = DisplayName::new(s)?;
        if cleaned.0 == s {
            Ok(cleaned)
        } else {
            Err(ModelError("这条线路保存的内容读不出来，请删掉后重新导入。"))
        }
    }

    pub(crate) fn from_clean(value: String) -> Self {
        DisplayName(value)
    }
}
string_newtype_serde!(DisplayName);

/// Stable key that identifies "the same line" across imports and subscription updates. It is derived
/// from the protocol, server, port, TLS name and transport, never from secrets.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DedupKey(String);

impl DedupKey {
    fn parse(s: &str) -> Result<Self, ModelError> {
        if s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(DedupKey(s.to_owned()))
        } else {
            Err(ModelError("这条线路保存的内容读不出来，请删掉后重新导入。"))
        }
    }

    pub(crate) fn from_digest(bytes: &[u8]) -> Self {
        DedupKey(hex(bytes.get(..16).unwrap_or(bytes)))
    }
}
string_newtype_serde!(DedupKey);

/// A server port (never 0).
pub type Port = NonZeroU16;

/// Server host and port.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ServerEndpoint {
    /// Host (IP literal or domain).
    pub host: Host,
    /// Port.
    pub port: Port,
}

/// Shadowsocks ciphers accepted. `none` and the legacy stream ciphers are refused: they do not
/// authenticate traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SsMethod {
    /// `2022-blake3-aes-128-gcm`
    #[serde(rename = "2022-blake3-aes-128-gcm")]
    Blake3Aes128Gcm,
    /// `2022-blake3-aes-256-gcm`
    #[serde(rename = "2022-blake3-aes-256-gcm")]
    Blake3Aes256Gcm,
    /// `2022-blake3-chacha20-poly1305`
    #[serde(rename = "2022-blake3-chacha20-poly1305")]
    Blake3Chacha20Poly1305,
    /// `aes-128-gcm`
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    /// `aes-192-gcm`
    #[serde(rename = "aes-192-gcm")]
    Aes192Gcm,
    /// `aes-256-gcm`
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    /// `chacha20-ietf-poly1305`
    #[serde(rename = "chacha20-ietf-poly1305")]
    Chacha20IetfPoly1305,
    /// `xchacha20-ietf-poly1305`
    #[serde(rename = "xchacha20-ietf-poly1305")]
    Xchacha20IetfPoly1305,
}

impl SsMethod {
    /// All accepted methods.
    pub const ALL: [SsMethod; 8] = [
        SsMethod::Blake3Aes128Gcm,
        SsMethod::Blake3Aes256Gcm,
        SsMethod::Blake3Chacha20Poly1305,
        SsMethod::Aes128Gcm,
        SsMethod::Aes192Gcm,
        SsMethod::Aes256Gcm,
        SsMethod::Chacha20IetfPoly1305,
        SsMethod::Xchacha20IetfPoly1305,
    ];

    /// The sing-box name.
    pub fn as_str(self) -> &'static str {
        match self {
            SsMethod::Blake3Aes128Gcm => "2022-blake3-aes-128-gcm",
            SsMethod::Blake3Aes256Gcm => "2022-blake3-aes-256-gcm",
            SsMethod::Blake3Chacha20Poly1305 => "2022-blake3-chacha20-poly1305",
            SsMethod::Aes128Gcm => "aes-128-gcm",
            SsMethod::Aes192Gcm => "aes-192-gcm",
            SsMethod::Aes256Gcm => "aes-256-gcm",
            SsMethod::Chacha20IetfPoly1305 => "chacha20-ietf-poly1305",
            SsMethod::Xchacha20IetfPoly1305 => "xchacha20-ietf-poly1305",
        }
    }

    /// Parses a method name (case-insensitive; `chacha20-poly1305` is accepted as the IETF one,
    /// as several clients write it).
    pub fn parse(name: &str) -> Option<Self> {
        let lower = name.to_ascii_lowercase();
        if lower == "chacha20-poly1305" {
            return Some(SsMethod::Chacha20IetfPoly1305);
        }
        SsMethod::ALL.into_iter().find(|m| m.as_str() == lower)
    }

    /// Whether this is a Shadowsocks 2022 method.
    pub fn is_2022(self) -> bool {
        matches!(
            self,
            SsMethod::Blake3Aes128Gcm
                | SsMethod::Blake3Aes256Gcm
                | SsMethod::Blake3Chacha20Poly1305
        )
    }

    /// Key length in bytes required by a 2022 method.
    fn key_len_2022(self) -> Option<usize> {
        match self {
            SsMethod::Blake3Aes128Gcm => Some(16),
            SsMethod::Blake3Aes256Gcm | SsMethod::Blake3Chacha20Poly1305 => Some(32),
            _ => None,
        }
    }
}

/// uTLS client fingerprints sing-box 1.14 accepts: every name `sing-box check` (1.14.2) accepts in
/// `tls.utls.fingerprint`, and no other. Names are lower case; sing-box refuses other spellings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Fingerprint {
    /// `chrome`
    Chrome,
    /// `chrome_psk`
    #[serde(rename = "chrome_psk")]
    ChromePsk,
    /// `chrome_psk_shuffle`
    #[serde(rename = "chrome_psk_shuffle")]
    ChromePskShuffle,
    /// `chrome_padding_psk_shuffle`
    #[serde(rename = "chrome_padding_psk_shuffle")]
    ChromePaddingPskShuffle,
    /// `chrome_pq`
    #[serde(rename = "chrome_pq")]
    ChromePq,
    /// `chrome_pq_psk`
    #[serde(rename = "chrome_pq_psk")]
    ChromePqPsk,
    /// `firefox`
    Firefox,
    /// `edge`
    Edge,
    /// `safari`
    Safari,
    /// `360`
    #[serde(rename = "360")]
    Browser360,
    /// `qq`
    Qq,
    /// `ios`
    Ios,
    /// `android`
    Android,
    /// `random`
    Random,
    /// `randomized`
    Randomized,
}

impl Fingerprint {
    /// All values.
    pub const ALL: [Fingerprint; 15] = [
        Fingerprint::Chrome,
        Fingerprint::ChromePsk,
        Fingerprint::ChromePskShuffle,
        Fingerprint::ChromePaddingPskShuffle,
        Fingerprint::ChromePq,
        Fingerprint::ChromePqPsk,
        Fingerprint::Firefox,
        Fingerprint::Edge,
        Fingerprint::Safari,
        Fingerprint::Browser360,
        Fingerprint::Qq,
        Fingerprint::Ios,
        Fingerprint::Android,
        Fingerprint::Random,
        Fingerprint::Randomized,
    ];

    /// The sing-box name.
    pub fn as_str(self) -> &'static str {
        match self {
            Fingerprint::Chrome => "chrome",
            Fingerprint::ChromePsk => "chrome_psk",
            Fingerprint::ChromePskShuffle => "chrome_psk_shuffle",
            Fingerprint::ChromePaddingPskShuffle => "chrome_padding_psk_shuffle",
            Fingerprint::ChromePq => "chrome_pq",
            Fingerprint::ChromePqPsk => "chrome_pq_psk",
            Fingerprint::Firefox => "firefox",
            Fingerprint::Edge => "edge",
            Fingerprint::Safari => "safari",
            Fingerprint::Browser360 => "360",
            Fingerprint::Qq => "qq",
            Fingerprint::Ios => "ios",
            Fingerprint::Android => "android",
            Fingerprint::Random => "random",
            Fingerprint::Randomized => "randomized",
        }
    }

    /// Parses a name (case-insensitive).
    pub fn parse(name: &str) -> Option<Self> {
        let lower = name.to_ascii_lowercase();
        Fingerprint::ALL.into_iter().find(|f| f.as_str() == lower)
    }
}

/// One ALPN protocol id: 1 to 32 visible ASCII characters, no comma.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Alpn(String);

impl Alpn {
    /// Validates an ALPN id.
    pub fn parse(s: &str) -> Result<Self, ModelError> {
        if !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_graphic() && b != b',') {
            Ok(Alpn(s.to_owned()))
        } else {
            Err(ModelError(
                "ALPN 每一项要是 1 到 32 个英文字母、数字或符号。",
            ))
        }
    }
}
string_newtype_serde!(Alpn);

/// SHA-256 of a server certificate's SubjectPublicKeyInfo (what sing-box's
/// `certificate_public_key_sha256` pins). Stored as standard base64.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SpkiPin([u8; 32]);

impl SpkiPin {
    /// Parses standard or URL-safe base64 of exactly 32 bytes.
    pub fn parse(s: &str) -> Result<Self, ModelError> {
        decode_key32(s).map(SpkiPin).ok_or(ModelError(
            "公钥指纹写得不对，要是 SHA-256 的 base64（32 字节）。",
        ))
    }

    /// Standard base64 with padding.
    pub fn to_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.0)
    }
}

impl TryFrom<String> for SpkiPin {
    type Error = ModelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        let pin = SpkiPin::parse(&value)?;
        if pin.to_base64() == value {
            Ok(pin)
        } else {
            Err(ModelError("这条线路保存的内容读不出来，请删掉后重新导入。"))
        }
    }
}

impl From<SpkiPin> for String {
    fn from(value: SpkiPin) -> Self {
        value.to_base64()
    }
}

/// A WireGuard public key (32 bytes, base64). Not secret.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WgPublicKey([u8; 32]);

impl WgPublicKey {
    /// Parses standard or URL-safe base64 of exactly 32 bytes.
    pub fn parse(s: &str) -> Result<Self, ModelError> {
        decode_key32(s).map(WgPublicKey).ok_or(ModelError(
            "WireGuard 公钥写得不对，要是 32 字节的 base64。",
        ))
    }

    /// Standard base64 with padding.
    pub fn to_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.0)
    }
}

impl TryFrom<String> for WgPublicKey {
    type Error = ModelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        let key = WgPublicKey::parse(&value)?;
        if key.to_base64() == value {
            Ok(key)
        } else {
            Err(ModelError("这条线路保存的内容读不出来，请删掉后重新导入。"))
        }
    }
}

impl From<WgPublicKey> for String {
    fn from(value: WgPublicKey) -> Self {
        value.to_base64()
    }
}

/// REALITY server public key (X25519, 32 bytes), stored as URL-safe base64 without padding, the
/// form sing-box and Xray print.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RealityPublicKey([u8; 32]);

impl RealityPublicKey {
    /// Parses URL-safe or standard base64, with or without padding.
    pub fn parse(s: &str) -> Result<Self, ModelError> {
        decode_key32(s)
            .map(RealityPublicKey)
            .ok_or(ModelError("REALITY 公钥写得不对，要是 32 字节的 base64。"))
    }

    /// URL-safe base64 without padding.
    pub fn to_base64(&self) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.0)
    }
}

impl TryFrom<String> for RealityPublicKey {
    type Error = ModelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        let key = RealityPublicKey::parse(&value)?;
        if key.to_base64() == value {
            Ok(key)
        } else {
            Err(ModelError("这条线路保存的内容读不出来，请删掉后重新导入。"))
        }
    }
}

impl From<RealityPublicKey> for String {
    fn from(value: RealityPublicKey) -> Self {
        value.to_base64()
    }
}

/// REALITY short id: 0 to 16 lower-case hex digits, even count.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ShortId(String);

impl ShortId {
    /// Validates a short id (input may be upper case; stored lower case).
    pub fn parse(s: &str) -> Result<Self, ModelError> {
        let lower = s.to_ascii_lowercase();
        if lower.len() <= 16
            && lower.len().is_multiple_of(2)
            && lower.bytes().all(|b| b.is_ascii_hexdigit())
        {
            Ok(ShortId(lower))
        } else {
            Err(ModelError(
                "REALITY short id 写得不对，要是最多 16 位、偶数位的十六进制数。",
            ))
        }
    }
}

impl TryFrom<String> for ShortId {
    type Error = ModelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        let id = ShortId::parse(&value)?;
        if id.0 == value {
            Ok(id)
        } else {
            Err(ModelError("这条线路保存的内容读不出来，请删掉后重新导入。"))
        }
    }
}

impl From<ShortId> for String {
    fn from(value: ShortId) -> Self {
        value.0
    }
}

impl ShortId {
    /// The hex text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An inline PEM certificate trusted for this server (only from sing-box JSON imports).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PemCertificate(String);

impl PemCertificate {
    /// Validates PEM text: one or more `CERTIFICATE` blocks, base64 bodies, at most 16 KiB.
    /// Line endings are normalised to `\n`.
    pub fn parse(s: &str) -> Result<Self, ModelError> {
        const BAD: ModelError =
            ModelError("证书写得不对，要是 PEM 格式（BEGIN CERTIFICATE … END CERTIFICATE）。");
        let normalised = s.replace("\r\n", "\n");
        let text = normalised.trim();
        if text.is_empty() || text.len() > MAX_PEM_BYTES {
            return Err(BAD);
        }
        let mut inside = false;
        let mut blocks = 0usize;
        for line in text.lines() {
            let line = line.trim_end();
            if line == "-----BEGIN CERTIFICATE-----" && !inside {
                inside = true;
            } else if line == "-----END CERTIFICATE-----" && inside {
                inside = false;
                blocks += 1;
            } else if inside
                && line
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
            {
            } else {
                return Err(BAD);
            }
        }
        if inside || blocks == 0 {
            return Err(BAD);
        }
        let canonical: Vec<&str> = text.lines().map(str::trim_end).collect();
        Ok(PemCertificate(canonical.join("\n")))
    }
}

impl TryFrom<String> for PemCertificate {
    type Error = ModelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        let pem = PemCertificate::parse(&value)?;
        if pem.0 == value {
            Ok(pem)
        } else {
            Err(ModelError("这条线路保存的内容读不出来，请删掉后重新导入。"))
        }
    }
}

impl From<PemCertificate> for String {
    fn from(value: PemCertificate) -> Self {
        value.0
    }
}

impl PemCertificate {
    /// The PEM text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// HTTP request path for WebSocket, HTTPUpgrade and HTTP transports: starts with `/`, visible ASCII.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HttpPath(String);

impl HttpPath {
    /// Validates a path.
    pub fn parse(s: &str) -> Result<Self, ModelError> {
        if s.starts_with('/') && http_token_ok(s) {
            Ok(HttpPath(s.to_owned()))
        } else {
            Err(ModelError("路径要以 / 开头，只能用英文字母、数字和符号。"))
        }
    }
}
string_newtype_serde!(HttpPath);

/// gRPC service name: visible ASCII, no `/`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ServiceName(String);

impl ServiceName {
    /// Validates a service name.
    pub fn parse(s: &str) -> Result<Self, ModelError> {
        if http_token_ok(s) && !s.contains('/') {
            Ok(ServiceName(s.to_owned()))
        } else {
            Err(ModelError(
                "gRPC 服务名只能用英文字母、数字和符号，不能有 /。",
            ))
        }
    }
}
string_newtype_serde!(ServiceName);

/// HTTP header name for WebSocket early data: letters, digits and `-`, at most 64.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HeaderName(String);

impl HeaderName {
    /// Validates a header name.
    pub fn parse(s: &str) -> Result<Self, ModelError> {
        if !s.is_empty()
            && s.len() <= 64
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            Ok(HeaderName(s.to_owned()))
        } else {
            Err(ModelError("请求头名称只能用字母、数字和连字符。"))
        }
    }
}
string_newtype_serde!(HeaderName);

/// An IP prefix (WireGuard interface address).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct IpPrefix {
    /// Address.
    pub addr: IpAddr,
    /// Prefix length.
    pub len: u8,
}

impl IpPrefix {
    /// Parses `addr/len`, or a bare address (full-length prefix).
    pub fn parse(s: &str) -> Result<Self, ModelError> {
        const BAD: ModelError = ModelError("地址要是 IP 地址或“IP/前缀长度”，像“10.0.0.2/32”。");
        let (addr, len) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (s, None),
        };
        let addr: IpAddr = addr.trim().parse().map_err(|_| BAD)?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let len = match len {
            Some(l) => {
                let l = l.trim();
                if l.is_empty() || l.len() > 3 || !l.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(BAD);
                }
                l.parse::<u8>().map_err(|_| BAD)?
            }
            None => max,
        };
        if len > max {
            return Err(BAD);
        }
        Ok(IpPrefix { addr, len })
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl TryFrom<String> for IpPrefix {
    type Error = ModelError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        let p = IpPrefix::parse(&value)?;
        if p.to_string() == value {
            Ok(p)
        } else {
            Err(ModelError("这条线路保存的内容读不出来，请删掉后重新导入。"))
        }
    }
}

impl From<IpPrefix> for String {
    fn from(value: IpPrefix) -> Self {
        value.to_string()
    }
}

/// An inclusive port range for Hysteria2 port hopping.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PortRange {
    /// First port.
    pub start: Port,
    /// Last port (>= start).
    pub end: Port,
}

fn decode_key32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() > 64 {
        return None;
    }
    let engine = if s.contains('-') || s.contains('_') {
        &crate::b64::URL_LENIENT
    } else {
        &crate::b64::STANDARD_LENIENT
    };
    let bytes = engine.decode(s).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

// ---------------------------------------------------------------------------------------------
// TLS and transports
// ---------------------------------------------------------------------------------------------

/// How the server certificate is checked.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", content = "value", rename_all = "snake_case")]
pub enum CertVerify {
    /// The system's trusted certificate authorities.
    System,
    /// Pinned SubjectPublicKeyInfo hashes (any match is accepted).
    PinnedPublicKey(Vec<SpkiPin>),
    /// A specific trusted certificate (PEM).
    Certificate(PemCertificate),
    /// Not checked at all. Only present when the import policy allowed it; the interface must
    /// mark such a node ("此线路不校验证书").
    Insecure,
}

/// TLS options of an outbound.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TlsOptions {
    /// Name sent as SNI and checked against the certificate. `None` means the server host.
    pub server_name: Option<Host>,
    /// ALPN ids, in order.
    pub alpn: Vec<Alpn>,
    /// uTLS fingerprint; `None` uses Go's own TLS stack.
    pub fingerprint: Option<Fingerprint>,
    /// Certificate check.
    pub verify: CertVerify,
}

/// REALITY options.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RealityOptions {
    /// Handshake server name (the site being borrowed).
    pub server_name: DomainName,
    /// uTLS fingerprint (REALITY requires uTLS).
    pub fingerprint: Fingerprint,
    /// Server public key.
    pub public_key: RealityPublicKey,
    /// Short id.
    pub short_id: ShortId,
}

/// Transport security of VMess / VLESS.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Security {
    /// No TLS.
    None,
    /// TLS.
    Tls(TlsOptions),
    /// REALITY (VLESS only).
    Reality(RealityOptions),
}

/// WebSocket early data.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WsEarlyData {
    /// Maximum early data bytes (1 to 65535).
    pub max_bytes: NonZeroU16,
    /// Header that carries it; `None` puts it in the path.
    pub header_name: Option<HeaderName>,
}

/// V2Ray-style transport.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Transport {
    /// WebSocket.
    Ws {
        /// Request path.
        path: HttpPath,
        /// `Host` header.
        host: Option<Host>,
        /// Early data.
        early_data: Option<WsEarlyData>,
    },
    /// gRPC.
    Grpc {
        /// Service name.
        service_name: ServiceName,
    },
    /// HTTPUpgrade.
    HttpUpgrade {
        /// Request path.
        path: HttpPath,
        /// `Host` header.
        host: Option<Host>,
    },
    /// HTTP/2 (or plain HTTP/1.1 without TLS).
    Http {
        /// Host names (one is picked at random).
        hosts: Vec<Host>,
        /// Request path.
        path: HttpPath,
    },
}

// ---------------------------------------------------------------------------------------------
// Protocol specifications
// ---------------------------------------------------------------------------------------------

/// Shadowsocks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F::Text: Serialize",
    deserialize = "F::Text: Deserialize<'de>"
))]
pub struct ShadowsocksSpec<F: SecretForm> {
    /// Server.
    pub server: ServerEndpoint,
    /// Cipher.
    pub method: SsMethod,
    /// Password or 2022 key (slot [`SecretSlot::Password`]).
    pub password: F::Text,
    /// Whether UDP is relayed (`false` writes `network: tcp`).
    pub udp: bool,
}

/// ShadowTLS v3 carrying Shadowsocks: TCP only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F::Text: Serialize",
    deserialize = "F::Text: Deserialize<'de>"
))]
pub struct ShadowTlsSpec<F: SecretForm> {
    /// ShadowTLS server.
    pub server: ServerEndpoint,
    /// ShadowTLS v3 password (slot [`SecretSlot::ShadowTlsPassword`]).
    pub password: F::Text,
    /// Handshake site name (its real certificate is verified).
    pub server_name: DomainName,
    /// uTLS fingerprint of the handshake.
    pub fingerprint: Fingerprint,
    /// Inner Shadowsocks cipher.
    pub method: SsMethod,
    /// Inner Shadowsocks key (slot [`SecretSlot::Password`]).
    pub ss_password: F::Text,
}

/// VMess security (payload encryption).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VmessSecurity {
    /// `auto`
    Auto,
    /// `aes-128-gcm`
    Aes128Gcm,
    /// `chacha20-poly1305`
    Chacha20Poly1305,
    /// `none` (only allowed with TLS)
    None,
}

impl VmessSecurity {
    /// The sing-box name.
    pub fn as_str(self) -> &'static str {
        match self {
            VmessSecurity::Auto => "auto",
            VmessSecurity::Aes128Gcm => "aes-128-gcm",
            VmessSecurity::Chacha20Poly1305 => "chacha20-poly1305",
            VmessSecurity::None => "none",
        }
    }
}

/// VMess (AEAD, alter id 0).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F::Uuid: Serialize",
    deserialize = "F::Uuid: Deserialize<'de>"
))]
pub struct VmessSpec<F: SecretForm> {
    /// Server.
    pub server: ServerEndpoint,
    /// User id (slot [`SecretSlot::Uuid`]).
    pub uuid: F::Uuid,
    /// Payload encryption.
    pub security: VmessSecurity,
    /// TLS (`Security::Reality` is not valid for VMess).
    pub tls: Security,
    /// Transport.
    pub transport: Option<Transport>,
}

/// VLESS flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VlessFlow {
    /// `xtls-rprx-vision`
    #[serde(rename = "xtls-rprx-vision")]
    Vision,
}

/// VLESS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F::Uuid: Serialize",
    deserialize = "F::Uuid: Deserialize<'de>"
))]
pub struct VlessSpec<F: SecretForm> {
    /// Server.
    pub server: ServerEndpoint,
    /// User id (slot [`SecretSlot::Uuid`]).
    pub uuid: F::Uuid,
    /// Flow.
    pub flow: Option<VlessFlow>,
    /// TLS or REALITY.
    pub security: Security,
    /// Transport.
    pub transport: Option<Transport>,
}

/// Trojan (always TLS).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F::Text: Serialize",
    deserialize = "F::Text: Deserialize<'de>"
))]
pub struct TrojanSpec<F: SecretForm> {
    /// Server.
    pub server: ServerEndpoint,
    /// Password (slot [`SecretSlot::Password`]).
    pub password: F::Text,
    /// TLS.
    pub tls: TlsOptions,
    /// Transport.
    pub transport: Option<Transport>,
}

/// AnyTLS (always TLS, no other transport). Session pooling keeps the core's defaults.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F::Text: Serialize",
    deserialize = "F::Text: Deserialize<'de>"
))]
pub struct AnyTlsSpec<F: SecretForm> {
    /// Server.
    pub server: ServerEndpoint,
    /// Password (slot [`SecretSlot::Password`]).
    pub password: F::Text,
    /// TLS.
    pub tls: TlsOptions,
}

/// Hysteria2 obfuscation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ObfsKind {
    /// `salamander`
    Salamander,
    /// `gecko` (sing-box 1.14)
    Gecko,
}

impl ObfsKind {
    /// The sing-box name.
    pub fn as_str(self) -> &'static str {
        match self {
            ObfsKind::Salamander => "salamander",
            ObfsKind::Gecko => "gecko",
        }
    }
}

/// Hysteria2 obfuscation settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F::Text: Serialize",
    deserialize = "F::Text: Deserialize<'de>"
))]
pub struct Hy2Obfs<F: SecretForm> {
    /// Kind.
    pub kind: ObfsKind,
    /// Password (slot [`SecretSlot::ObfsPassword`]).
    pub password: F::Text,
}

/// Hysteria2 port hopping.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PortHopping {
    /// Port ranges (1 to 16).
    pub ranges: Vec<PortRange>,
    /// Hop interval in seconds (5 to 3600); `None` keeps sing-box's default (30 s).
    pub interval_secs: Option<u16>,
}

/// Hysteria2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F::Text: Serialize",
    deserialize = "F::Text: Deserialize<'de>"
))]
pub struct Hysteria2Spec<F: SecretForm> {
    /// Server (the port is the first hopping port when hopping is set).
    pub server: ServerEndpoint,
    /// Port hopping.
    pub hopping: Option<PortHopping>,
    /// Authentication password (slot [`SecretSlot::Password`]).
    pub password: F::Text,
    /// Obfuscation.
    pub obfs: Option<Hy2Obfs<F>>,
    /// TLS (no uTLS: QUIC).
    pub tls: TlsOptions,
}

/// TUIC congestion control.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TuicCongestion {
    /// `cubic`
    Cubic,
    /// `new_reno`
    NewReno,
    /// `bbr`
    Bbr,
}

impl TuicCongestion {
    /// The sing-box name.
    pub fn as_str(self) -> &'static str {
        match self {
            TuicCongestion::Cubic => "cubic",
            TuicCongestion::NewReno => "new_reno",
            TuicCongestion::Bbr => "bbr",
        }
    }
}

/// TUIC UDP relay mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TuicUdpRelay {
    /// `native`
    Native,
    /// `quic`
    Quic,
}

impl TuicUdpRelay {
    /// The sing-box name.
    pub fn as_str(self) -> &'static str {
        match self {
            TuicUdpRelay::Native => "native",
            TuicUdpRelay::Quic => "quic",
        }
    }
}

/// TUIC v5.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F::Text: Serialize, F::Uuid: Serialize",
    deserialize = "F::Text: Deserialize<'de>, F::Uuid: Deserialize<'de>"
))]
pub struct TuicSpec<F: SecretForm> {
    /// Server.
    pub server: ServerEndpoint,
    /// User id (slot [`SecretSlot::Uuid`]).
    pub uuid: F::Uuid,
    /// Password (slot [`SecretSlot::Password`]).
    pub password: F::Text,
    /// Congestion control.
    pub congestion: TuicCongestion,
    /// UDP relay mode.
    pub udp_relay_mode: TuicUdpRelay,
    /// TLS (no uTLS: QUIC).
    pub tls: TlsOptions,
}

/// WireGuard (a sing-box endpoint, not an outbound).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F::Text: Serialize",
    deserialize = "F::Text: Deserialize<'de>"
))]
pub struct WireGuardSpec<F: SecretForm> {
    /// Peer endpoint.
    pub server: ServerEndpoint,
    /// Interface private key (slot [`SecretSlot::PrivateKey`]).
    pub private_key: F::Text,
    /// Peer public key.
    pub peer_public_key: WgPublicKey,
    /// Pre-shared key (slot [`SecretSlot::PreSharedKey`]).
    pub pre_shared_key: Option<F::Text>,
    /// Interface addresses (1 to 8).
    pub local_address: Vec<IpPrefix>,
    /// MTU (1280 to 1500).
    pub mtu: u16,
    /// Persistent keepalive in seconds (0 disables; at most 600).
    pub keepalive_secs: u16,
    /// Reserved bytes (Cloudflare WARP client id).
    pub reserved: Option<[u8; 3]>,
}

/// Protocol specification of a node. Each variant holds only allow-listed fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "protocol",
    rename_all = "snake_case",
    bound(
        serialize = "F::Text: Serialize, F::Uuid: Serialize",
        deserialize = "F::Text: Deserialize<'de>, F::Uuid: Deserialize<'de>"
    )
)]
pub enum NodeSpecG<F: SecretForm> {
    /// Shadowsocks.
    Shadowsocks(ShadowsocksSpec<F>),
    /// ShadowTLS v3 + Shadowsocks.
    ShadowTls(ShadowTlsSpec<F>),
    /// VMess.
    Vmess(VmessSpec<F>),
    /// VLESS.
    Vless(VlessSpec<F>),
    /// Trojan.
    Trojan(TrojanSpec<F>),
    /// AnyTLS.
    AnyTls(AnyTlsSpec<F>),
    /// Hysteria2.
    Hysteria2(Hysteria2Spec<F>),
    /// TUIC v5.
    Tuic(TuicSpec<F>),
    /// WireGuard.
    WireGuard(WireGuardSpec<F>),
    /// OpenVPN.
    #[serde(rename = "openvpn")]
    OpenVpn(Box<OpenVpnSpec<F>>),
}

/// Specification with secrets.
pub type NodeSpec = NodeSpecG<Full>;

/// Protocol of a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// Shadowsocks.
    Shadowsocks,
    /// ShadowTLS v3 + Shadowsocks.
    ShadowTls,
    /// VMess.
    Vmess,
    /// VLESS.
    Vless,
    /// Trojan.
    Trojan,
    /// AnyTLS.
    AnyTls,
    /// Hysteria2.
    Hysteria2,
    /// TUIC v5.
    Tuic,
    /// WireGuard.
    WireGuard,
    /// OpenVPN.
    #[serde(rename = "openvpn")]
    OpenVpn,
}

impl Protocol {
    /// Name shown to users.
    pub fn display_name(self) -> &'static str {
        match self {
            Protocol::Shadowsocks => "Shadowsocks",
            Protocol::ShadowTls => "ShadowTLS",
            Protocol::Vmess => "VMess",
            Protocol::Vless => "VLESS",
            Protocol::Trojan => "Trojan",
            Protocol::AnyTls => "AnyTLS",
            Protocol::Hysteria2 => "Hysteria2",
            Protocol::Tuic => "TUIC",
            Protocol::WireGuard => "WireGuard",
            Protocol::OpenVpn => "OpenVPN",
        }
    }

    /// Stable lower-case id.
    pub fn id(self) -> &'static str {
        match self {
            Protocol::Shadowsocks => "shadowsocks",
            Protocol::ShadowTls => "shadowtls",
            Protocol::Vmess => "vmess",
            Protocol::Vless => "vless",
            Protocol::Trojan => "trojan",
            Protocol::AnyTls => "anytls",
            Protocol::Hysteria2 => "hysteria2",
            Protocol::Tuic => "tuic",
            Protocol::WireGuard => "wireguard",
            Protocol::OpenVpn => "openvpn",
        }
    }
}

impl<F: SecretForm> NodeSpecG<F> {
    /// The protocol.
    pub fn protocol(&self) -> Protocol {
        match self {
            NodeSpecG::Shadowsocks(_) => Protocol::Shadowsocks,
            NodeSpecG::ShadowTls(_) => Protocol::ShadowTls,
            NodeSpecG::Vmess(_) => Protocol::Vmess,
            NodeSpecG::Vless(_) => Protocol::Vless,
            NodeSpecG::Trojan(_) => Protocol::Trojan,
            NodeSpecG::AnyTls(_) => Protocol::AnyTls,
            NodeSpecG::Hysteria2(_) => Protocol::Hysteria2,
            NodeSpecG::Tuic(_) => Protocol::Tuic,
            NodeSpecG::WireGuard(_) => Protocol::WireGuard,
            NodeSpecG::OpenVpn(_) => Protocol::OpenVpn,
        }
    }

    /// The server the core dials.
    pub fn server(&self) -> &ServerEndpoint {
        match self {
            NodeSpecG::Shadowsocks(s) => &s.server,
            NodeSpecG::ShadowTls(s) => &s.server,
            NodeSpecG::Vmess(s) => &s.server,
            NodeSpecG::Vless(s) => &s.server,
            NodeSpecG::Trojan(s) => &s.server,
            NodeSpecG::AnyTls(s) => &s.server,
            NodeSpecG::Hysteria2(s) => &s.server,
            NodeSpecG::Tuic(s) => &s.server,
            NodeSpecG::WireGuard(s) => &s.server,
            NodeSpecG::OpenVpn(s) => &s.server,
        }
    }

    /// TLS options whose certificate is checked (none for ShadowTLS's borrowed handshake,
    /// REALITY, plain, WireGuard, or OpenVPN, which checks the server against its own CA).
    pub fn tls(&self) -> Option<&TlsOptions> {
        match self {
            NodeSpecG::Vmess(s) => match &s.tls {
                Security::Tls(t) => Some(t),
                _ => None,
            },
            NodeSpecG::Vless(s) => match &s.security {
                Security::Tls(t) => Some(t),
                _ => None,
            },
            NodeSpecG::Trojan(s) => Some(&s.tls),
            NodeSpecG::AnyTls(s) => Some(&s.tls),
            NodeSpecG::Hysteria2(s) => Some(&s.tls),
            NodeSpecG::Tuic(s) => Some(&s.tls),
            _ => None,
        }
    }

    /// Whether the node was imported with certificate checking turned off. The interface must
    /// show this ("此线路不校验证书").
    pub fn skips_certificate_check(&self) -> bool {
        self.tls().is_some_and(|t| t.verify == CertVerify::Insecure)
    }

    /// Whether the line still needs a user name or password before it can connect (an OpenVPN file
    /// that asks for a login without holding one).
    pub fn missing_login(&self) -> bool {
        matches!(self, NodeSpecG::OpenVpn(o) if o.missing_login())
    }

    /// Whether the line has a password that is still to be filled in.
    pub fn missing_password(&self) -> bool {
        matches!(self, NodeSpecG::OpenVpn(o)
            if o.login.as_ref().is_some_and(|l| l.password.is_none()))
    }

    /// The stable duplicate key (no secrets involved).
    pub fn dedup_key(&self) -> DedupKey {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        let mut put = |s: &str| {
            h.update((s.len() as u64).to_le_bytes());
            h.update(s.as_bytes());
        };
        put("qz-node-dedup-v1");
        put(self.protocol().id());
        let server = self.server();
        put(&server.host.to_config_string());
        put(&server.port.get().to_string());
        match self {
            NodeSpecG::ShadowTls(s) => put(s.server_name.as_str()),
            NodeSpecG::WireGuard(w) => put(&w.peer_public_key.to_base64()),
            NodeSpecG::OpenVpn(o) => put(o.network.as_str()),
            NodeSpecG::Vless(VlessSpec {
                security: Security::Reality(r),
                ..
            }) => {
                put(r.server_name.as_str());
                put(&r.public_key.to_base64());
                put(r.short_id.as_str());
            }
            _ => {}
        }
        if let Some(t) = self.tls() {
            put(&t
                .server_name
                .as_ref()
                .map(Host::to_config_string)
                .unwrap_or_default());
        }
        let transport = match self {
            NodeSpecG::Vmess(s) => s.transport.as_ref(),
            NodeSpecG::Vless(s) => s.transport.as_ref(),
            NodeSpecG::Trojan(s) => s.transport.as_ref(),
            _ => None,
        };
        match transport {
            None => put("-"),
            Some(Transport::Ws { path, .. }) => {
                put("ws");
                put(path.as_str());
            }
            Some(Transport::Grpc { service_name }) => {
                put("grpc");
                put(service_name.as_str());
            }
            Some(Transport::HttpUpgrade { path, .. }) => {
                put("httpupgrade");
                put(path.as_str());
            }
            Some(Transport::Http { path, .. }) => {
                put("http");
                put(path.as_str());
            }
        }
        DedupKey::from_digest(&h.finalize())
    }
}

// ---------------------------------------------------------------------------------------------
// Invariants
// ---------------------------------------------------------------------------------------------

/// A violated cross-field rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecError {
    /// Explanation for the user.
    pub message: String,
}

impl SpecError {
    fn new(message: impl Into<String>) -> Self {
        SpecError {
            message: message.into(),
        }
    }

    pub(crate) fn unreadable() -> Self {
        SpecError::new(crate::text::STORED_UNREADABLE)
    }
}

impl fmt::Display for SpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

fn check_tls(t: &TlsOptions, allow_fingerprint: bool) -> Result<(), SpecError> {
    if t.alpn.len() > MAX_LIST_ITEMS {
        return Err(SpecError::new("ALPN 最多 8 项。"));
    }
    if !allow_fingerprint && t.fingerprint.is_some() {
        return Err(SpecError::new("这种协议基于 QUIC，不能设浏览器指纹。"));
    }
    if let CertVerify::PinnedPublicKey(pins) = &t.verify
        && (pins.is_empty() || pins.len() > MAX_LIST_ITEMS)
    {
        return Err(SpecError::new("公钥指纹要有 1 到 8 个。"));
    }
    Ok(())
}

fn check_transport(t: &Transport) -> Result<(), SpecError> {
    if let Transport::Http { hosts, .. } = t
        && hosts.len() > MAX_LIST_ITEMS
    {
        return Err(SpecError::new("HTTP 伪装域名最多 8 个。"));
    }
    Ok(())
}

fn check_ss_key(method: SsMethod, key: &str) -> Result<(), SpecError> {
    if let Some(len) = method.key_len_2022() {
        // A 2022 relay may chain identity keys as "iPSK:uPSK"; each must have the method's length.
        for part in key.split(':') {
            let ok = crate::b64::STANDARD_LENIENT
                .decode(part)
                .map(|mut b| {
                    let ok = b.len() == len;
                    b.zeroize();
                    ok
                })
                .unwrap_or(false);
            if !ok {
                return Err(SpecError::new(format!(
                    "Shadowsocks 2022 的密钥要是 base64，解码后是 {len} 字节。"
                )));
            }
        }
    }
    Ok(())
}

fn check_wg_key(key: &str, what: &str) -> Result<(), SpecError> {
    match canonical_key32(key) {
        Some(c) if c.expose() == key => Ok(()),
        _ => Err(SpecError::new(format!(
            "WireGuard {what}写得不对，要是 32 字节的标准 base64。"
        ))),
    }
}

/// Re-encodes a 32-byte key given in any base64 spelling as standard base64 with padding.
pub(crate) fn canonical_key32(key: &str) -> Option<Secret> {
    let mut bytes = decode_key32(key)?;
    let out = base64::engine::general_purpose::STANDARD.encode(bytes);
    bytes.zeroize();
    Some(Secret::new_unchecked(out))
}

impl<F: SecretForm> NodeSpecG<F> {
    /// Checks cross-field rules that do not involve secret values.
    pub fn check_structure(&self) -> Result<(), SpecError> {
        if matches!(self.server().host, Host::Ip(IpAddr::V6(_))) {
            return Err(SpecError::new(
                "轻舟的隧道不走 IPv6，暂不支持 IPv6 服务器地址。",
            ));
        }
        match self {
            NodeSpecG::Shadowsocks(_) => Ok(()),
            NodeSpecG::ShadowTls(_) => Ok(()),
            NodeSpecG::Vmess(v) => {
                match &v.tls {
                    Security::Reality(_) => return Err(SpecError::new("VMess 不能用 REALITY。")),
                    Security::Tls(t) => check_tls(t, true)?,
                    Security::None => {
                        if v.security == VmessSecurity::None {
                            return Err(SpecError::new(
                                "VMess 既不加密又不用 TLS，流量会以明文传输，轻舟不支持。",
                            ));
                        }
                    }
                }
                if let Some(t) = &v.transport {
                    check_transport(t)?;
                }
                Ok(())
            }
            NodeSpecG::Vless(v) => {
                if v.security == Security::None {
                    return Err(SpecError::new(
                        "VLESS 既没有 TLS 也没有 REALITY，连接不加密，轻舟不支持。",
                    ));
                }
                if let Security::Tls(t) = &v.security {
                    check_tls(t, true)?;
                }
                if let Some(t) = &v.transport {
                    check_transport(t)?;
                }
                if v.flow == Some(VlessFlow::Vision) {
                    if v.security == Security::None {
                        return Err(SpecError::new("Vision 流控要配合 TLS 或 REALITY。"));
                    }
                    if v.transport.is_some() {
                        return Err(SpecError::new("Vision 流控只能用在不加传输层的 TCP 上。"));
                    }
                }
                if let Security::Reality(_) = v.security
                    && matches!(
                        v.transport,
                        Some(
                            Transport::Ws { .. }
                                | Transport::HttpUpgrade { .. }
                                | Transport::Http { .. }
                        )
                    )
                {
                    return Err(SpecError::new("REALITY 只能配合 TCP 或 gRPC 传输。"));
                }
                Ok(())
            }
            NodeSpecG::AnyTls(a) => check_tls(&a.tls, true),
            NodeSpecG::Trojan(t) => {
                check_tls(&t.tls, true)?;
                if let Some(tr) = &t.transport {
                    check_transport(tr)?;
                }
                Ok(())
            }
            NodeSpecG::Hysteria2(h) => {
                check_tls(&h.tls, false)?;
                if let Some(hop) = &h.hopping {
                    if hop.ranges.is_empty() || hop.ranges.len() > MAX_PORT_RANGES {
                        return Err(SpecError::new("端口跳跃要有 1 到 16 段端口。"));
                    }
                    if hop.ranges.iter().any(|r| r.start > r.end) {
                        return Err(SpecError::new("端口段的起点不能大于终点。"));
                    }
                    if hop.interval_secs.is_some_and(|s| !(5..=3600).contains(&s)) {
                        return Err(SpecError::new("端口跳跃间隔要在 5 到 3600 秒之间。"));
                    }
                }
                Ok(())
            }
            NodeSpecG::Tuic(t) => check_tls(&t.tls, false),
            NodeSpecG::WireGuard(w) => {
                if w.local_address.is_empty() || w.local_address.len() > MAX_LIST_ITEMS {
                    return Err(SpecError::new("WireGuard 本地地址要有 1 到 8 个。"));
                }
                for p in &w.local_address {
                    if !matches!(
                        crate::address::classify_ip(p.addr),
                        crate::address::AddressClass::Public
                            | crate::address::AddressClass::Private(_)
                    ) {
                        return Err(SpecError::new(format!(
                            "WireGuard 本地地址“{p}”用不了（是回环、组播、保留地址，或和轻舟的隧道网段冲突）。"
                        )));
                    }
                }
                if !(1280..=1500).contains(&w.mtu) {
                    return Err(SpecError::new("WireGuard MTU 要在 1280 到 1500 之间。"));
                }
                if w.keepalive_secs > 600 {
                    return Err(SpecError::new("WireGuard 保活间隔不能超过 600 秒。"));
                }
                Ok(())
            }
            NodeSpecG::OpenVpn(o) => o.check_structure().map_err(SpecError::new),
        }
    }
}

/// Constant-time equality of two byte strings of equal length (the length itself is not hidden).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

impl NodeSpec {
    /// Every credential of the node, in a fixed order, as bytes.
    fn credentials(&self) -> Vec<&[u8]> {
        match self {
            NodeSpecG::Shadowsocks(s) => vec![s.password.expose().as_bytes()],
            NodeSpecG::ShadowTls(s) => vec![
                s.password.expose().as_bytes(),
                s.ss_password.expose().as_bytes(),
            ],
            NodeSpecG::Vmess(v) => vec![&v.uuid.0[..]],
            NodeSpecG::Vless(v) => vec![&v.uuid.0[..]],
            NodeSpecG::Trojan(t) => vec![t.password.expose().as_bytes()],
            NodeSpecG::AnyTls(a) => vec![a.password.expose().as_bytes()],
            NodeSpecG::Hysteria2(h) => {
                let mut out = vec![h.password.expose().as_bytes()];
                out.push(
                    h.obfs
                        .as_ref()
                        .map_or(&[][..], |o| o.password.expose().as_bytes()),
                );
                out
            }
            NodeSpecG::Tuic(t) => vec![&t.uuid.0[..], t.password.expose().as_bytes()],
            NodeSpecG::WireGuard(w) => vec![
                w.private_key.expose().as_bytes(),
                w.pre_shared_key
                    .as_ref()
                    .map_or(&[][..], |p| p.expose().as_bytes()),
            ],
            NodeSpecG::OpenVpn(o) => {
                fn secret(s: Option<&Secret>) -> &[u8] {
                    s.map_or("", Secret::expose).as_bytes()
                }
                vec![
                    o.login.as_ref().map_or("", |l| &l.username).as_bytes(),
                    secret(o.login.as_ref().and_then(|l| l.password.as_ref())),
                    secret(o.client.as_ref().map(|c| &c.key)),
                    secret(o.control.as_ref().map(|c| &c.key)),
                ]
            }
        }
    }

    /// Completes a missing OpenVPN login with the one of `other`, unless a different user name is
    /// given already. Changes nothing else.
    pub fn fill_login_from(&mut self, other: &NodeSpec) {
        if !self.missing_login() {
            return;
        }
        if let (NodeSpecG::OpenVpn(a), NodeSpecG::OpenVpn(b)) = (self, other)
            && let (Some(mine), Some(theirs)) = (&mut a.login, &b.login)
            && (mine.username.is_empty() || mine.username == theirs.username)
        {
            *mine = theirs.clone();
        }
    }

    /// Whether two nodes carry the same credentials (passwords, user ids, keys). Compares in
    /// constant time per credential and produces nothing that could be stored; used at import to
    /// tell a true duplicate from another account on the same server.
    pub fn same_credentials(&self, other: &NodeSpec) -> bool {
        if self.protocol() != other.protocol() {
            return false;
        }
        let (a, b) = (self.credentials(), other.credentials());
        if a.len() != b.len() {
            return false;
        }
        let mut equal = true;
        for (x, y) in a.iter().zip(&b) {
            equal &= ct_eq(x, y);
        }
        equal
    }

    /// Checks every rule, including the format of secret values.
    pub fn check(&self) -> Result<(), SpecError> {
        self.check_structure()?;
        match self {
            NodeSpecG::Shadowsocks(s) => check_ss_key(s.method, s.password.expose()),
            NodeSpecG::ShadowTls(s) => check_ss_key(s.method, s.ss_password.expose()),
            NodeSpecG::WireGuard(w) => {
                check_wg_key(w.private_key.expose(), "私钥")?;
                if let Some(psk) = &w.pre_shared_key {
                    check_wg_key(psk.expose(), "预共享密钥")?;
                }
                Ok(())
            }
            NodeSpecG::OpenVpn(o) => {
                if let Some(c) = &o.client
                    && unpack_private_key(c.key.expose()).is_none()
                {
                    return Err(SpecError::new("OpenVPN 客户端私钥写得不对。"));
                }
                if let Some(c) = &o.control
                    && c.kind.unpack_key(c.key.expose()).is_none()
                {
                    return Err(SpecError::new("OpenVPN 控制通道密钥写得不对。"));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Node
// ---------------------------------------------------------------------------------------------

/// Where a node came from.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Origin {
    /// Pasted or typed by the user.
    Manual,
    /// Imported from a local file.
    File,
    /// Part of a subscription.
    Subscription {
        /// Subscription id.
        id: SubscriptionId,
    },
}

/// Format the node was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceFormat {
    /// Share link (`ss://`, `vless://`, ...).
    ShareLink,
    /// sing-box configuration JSON.
    SingBoxJson,
    /// SIP008 JSON.
    Sip008Json,
    /// Clash / Mihomo YAML.
    ClashYaml,
    /// WireGuard `.conf`.
    WireGuardConf,
    /// OpenVPN `.ovpn` or `.conf`.
    #[serde(rename = "openvpn_conf")]
    OpenVpnConf,
}

/// Provenance of a node.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NodeSource {
    /// Origin.
    pub origin: Origin,
    /// Format.
    pub format: SourceFormat,
    /// Whether the content was wrapped in base64 (typical subscription body).
    pub base64_wrapped: bool,
    /// Duplicate key at import time.
    pub dedup_key: DedupKey,
}

/// A node, generic over the secret form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(
    serialize = "F::Text: Serialize, F::Uuid: Serialize",
    deserialize = "F::Text: Deserialize<'de>, F::Uuid: Deserialize<'de>"
))]
pub struct NodeG<F: SecretForm> {
    /// Identifier (also the default sing-box tag).
    pub id: NodeId,
    /// Display name.
    pub name: DisplayName,
    /// Provenance.
    pub source: NodeSource,
    /// Protocol specification.
    pub spec: NodeSpecG<F>,
}

/// A node with its secrets. `Debug` never prints secret values.
pub type Node = NodeG<Full>;

/// A node with secrets replaced by slot markers: safe to store as plain JSON.
pub type NodeProfile = NodeG<Stored>;

/// A node before the service layer assigned an id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeDraft {
    /// Display name.
    pub name: DisplayName,
    /// Provenance.
    pub source: NodeSource,
    /// Protocol specification.
    pub spec: NodeSpec,
}

impl NodeDraft {
    /// Assigns an id.
    pub fn into_node(self, id: NodeId) -> Node {
        Node {
            id,
            name: self.name,
            source: self.source,
            spec: self.spec,
        }
    }
}

/// Why a profile and a secret bag could not be merged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeError {
    /// A slot marker in the profile is not the slot of that field.
    SlotMismatch(SecretSlot),
    /// The bag lacks a secret the profile needs.
    MissingSecret(SecretSlot),
    /// The bag holds a secret the profile does not use.
    UnusedSecret(SecretSlot),
    /// A user id in the bag is not a UUID.
    InvalidUuid,
    /// The merged node breaks a rule.
    Invalid(SpecError),
}

impl fmt::Display for MergeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MergeError::SlotMismatch(s) => write!(f, "档案里密钥位置 {} 与字段不符", s.key()),
            MergeError::MissingSecret(s) => write!(f, "缺少密钥：{}", s.key()),
            MergeError::UnusedSecret(s) => write!(f, "密钥包里有多余的密钥：{}", s.key()),
            MergeError::InvalidUuid => f.write_str("密钥包里的用户 ID 不是 UUID"),
            MergeError::Invalid(e) => write!(f, "合并后的线路不合法：{e}"),
        }
    }
}

trait SecretMap<A: SecretForm, B: SecretForm> {
    type Error;
    fn text(&mut self, slot: SecretSlot, value: &A::Text) -> Result<B::Text, Self::Error>;
    fn uuid(&mut self, slot: SecretSlot, value: &A::Uuid) -> Result<B::Uuid, Self::Error>;
}

fn map_spec<A: SecretForm, B: SecretForm, M: SecretMap<A, B>>(
    spec: &NodeSpecG<A>,
    m: &mut M,
) -> Result<NodeSpecG<B>, M::Error> {
    Ok(match spec {
        NodeSpecG::Shadowsocks(s) => NodeSpecG::Shadowsocks(ShadowsocksSpec {
            server: s.server.clone(),
            method: s.method,
            password: m.text(SecretSlot::Password, &s.password)?,
            udp: s.udp,
        }),
        NodeSpecG::ShadowTls(s) => NodeSpecG::ShadowTls(ShadowTlsSpec {
            server: s.server.clone(),
            password: m.text(SecretSlot::ShadowTlsPassword, &s.password)?,
            server_name: s.server_name.clone(),
            fingerprint: s.fingerprint,
            method: s.method,
            ss_password: m.text(SecretSlot::Password, &s.ss_password)?,
        }),
        NodeSpecG::Vmess(s) => NodeSpecG::Vmess(VmessSpec {
            server: s.server.clone(),
            uuid: m.uuid(SecretSlot::Uuid, &s.uuid)?,
            security: s.security,
            tls: s.tls.clone(),
            transport: s.transport.clone(),
        }),
        NodeSpecG::Vless(s) => NodeSpecG::Vless(VlessSpec {
            server: s.server.clone(),
            uuid: m.uuid(SecretSlot::Uuid, &s.uuid)?,
            flow: s.flow,
            security: s.security.clone(),
            transport: s.transport.clone(),
        }),
        NodeSpecG::AnyTls(s) => NodeSpecG::AnyTls(AnyTlsSpec {
            server: s.server.clone(),
            password: m.text(SecretSlot::Password, &s.password)?,
            tls: s.tls.clone(),
        }),
        NodeSpecG::Trojan(s) => NodeSpecG::Trojan(TrojanSpec {
            server: s.server.clone(),
            password: m.text(SecretSlot::Password, &s.password)?,
            tls: s.tls.clone(),
            transport: s.transport.clone(),
        }),
        NodeSpecG::Hysteria2(s) => NodeSpecG::Hysteria2(Hysteria2Spec {
            server: s.server.clone(),
            hopping: s.hopping.clone(),
            password: m.text(SecretSlot::Password, &s.password)?,
            obfs: match &s.obfs {
                Some(o) => Some(Hy2Obfs {
                    kind: o.kind,
                    password: m.text(SecretSlot::ObfsPassword, &o.password)?,
                }),
                None => None,
            },
            tls: s.tls.clone(),
        }),
        NodeSpecG::Tuic(s) => NodeSpecG::Tuic(TuicSpec {
            server: s.server.clone(),
            uuid: m.uuid(SecretSlot::Uuid, &s.uuid)?,
            password: m.text(SecretSlot::Password, &s.password)?,
            congestion: s.congestion,
            udp_relay_mode: s.udp_relay_mode,
            tls: s.tls.clone(),
        }),
        NodeSpecG::WireGuard(s) => NodeSpecG::WireGuard(WireGuardSpec {
            server: s.server.clone(),
            private_key: m.text(SecretSlot::PrivateKey, &s.private_key)?,
            peer_public_key: s.peer_public_key.clone(),
            pre_shared_key: match &s.pre_shared_key {
                Some(p) => Some(m.text(SecretSlot::PreSharedKey, p)?),
                None => None,
            },
            local_address: s.local_address.clone(),
            mtu: s.mtu,
            keepalive_secs: s.keepalive_secs,
            reserved: s.reserved,
        }),
        NodeSpecG::OpenVpn(s) => NodeSpecG::OpenVpn(Box::new(OpenVpnSpec {
            server: s.server.clone(),
            network: s.network,
            login: match &s.login {
                Some(l) => Some(OpenVpnLogin {
                    username: l.username.clone(),
                    password: match &l.password {
                        Some(p) => Some(m.text(SecretSlot::Password, p)?),
                        None => None,
                    },
                }),
                None => None,
            },
            ca: s.ca.clone(),
            client: match &s.client {
                Some(c) => Some(OpenVpnClientCertificate {
                    certificate: c.certificate.clone(),
                    key: m.text(SecretSlot::ClientKey, &c.key)?,
                }),
                None => None,
            },
            control: match &s.control {
                Some(c) => Some(OpenVpnControlWrap {
                    kind: c.kind,
                    direction: c.direction,
                    key: m.text(SecretSlot::ControlKey, &c.key)?,
                }),
                None => None,
            },
            server_name: s.server_name.clone(),
            require_server_role: s.require_server_role,
            ciphers: s.ciphers.clone(),
            fallback_cipher: s.fallback_cipher,
            auth: s.auth,
            compression: s.compression,
        })),
    })
}

struct Splitter<'a> {
    bag: &'a mut SecretBag,
}

impl SecretMap<Full, Stored> for Splitter<'_> {
    type Error = std::convert::Infallible;
    fn text(&mut self, slot: SecretSlot, value: &Secret) -> Result<SecretSlot, Self::Error> {
        self.bag.insert(slot, value.clone());
        Ok(slot)
    }
    fn uuid(&mut self, slot: SecretSlot, value: &UserId) -> Result<SecretSlot, Self::Error> {
        self.bag.insert(slot, value.to_secret());
        Ok(slot)
    }
}

struct Merger<'a> {
    bag: &'a SecretBag,
    used: Vec<SecretSlot>,
}

impl SecretMap<Stored, Full> for Merger<'_> {
    type Error = MergeError;
    fn text(&mut self, slot: SecretSlot, value: &SecretSlot) -> Result<Secret, MergeError> {
        if *value != slot {
            return Err(MergeError::SlotMismatch(*value));
        }
        self.used.push(slot);
        self.bag
            .get(slot)
            .cloned()
            .ok_or(MergeError::MissingSecret(slot))
    }
    fn uuid(&mut self, slot: SecretSlot, value: &SecretSlot) -> Result<UserId, MergeError> {
        if *value != slot {
            return Err(MergeError::SlotMismatch(*value));
        }
        self.used.push(slot);
        let secret = self.bag.get(slot).ok_or(MergeError::MissingSecret(slot))?;
        UserId::parse(secret.expose()).ok_or(MergeError::InvalidUuid)
    }
}

impl Node {
    /// Splits into a plain profile and the secret bag.
    pub fn split(&self) -> (NodeProfile, SecretBag) {
        let mut bag = SecretBag::new();
        let spec = match map_spec(&self.spec, &mut Splitter { bag: &mut bag }) {
            Ok(spec) => spec,
            Err(never) => match never {},
        };
        (
            NodeProfile {
                id: self.id.clone(),
                name: self.name.clone(),
                source: self.source.clone(),
                spec,
            },
            bag,
        )
    }

    /// See [`NodeSpecG::skips_certificate_check`].
    pub fn skips_certificate_check(&self) -> bool {
        self.spec.skips_certificate_check()
    }
}

impl NodeProfile {
    /// Restores the node from its profile and secret bag, re-validating every rule. Fails when the
    /// bag misses a secret, holds one the profile does not use, or the result is invalid.
    pub fn merge(&self, bag: &SecretBag) -> Result<Node, MergeError> {
        let mut merger = Merger {
            bag,
            used: Vec::new(),
        };
        let spec = map_spec(&self.spec, &mut merger)?;
        if let Some(extra) = bag.slots().find(|s| !merger.used.contains(s)) {
            return Err(MergeError::UnusedSecret(extra));
        }
        spec.check().map_err(MergeError::Invalid)?;
        Ok(Node {
            id: self.id.clone(),
            name: self.name.clone(),
            source: self.source.clone(),
            spec,
        })
    }
}

/// Builds a [`Secret`] for a field, mapping validation errors to a message.
pub(crate) fn secret_field(value: String, what: &str) -> Result<Secret, String> {
    if value.len() > MAX_FIELD_BYTES {
        let mut v = value;
        v.zeroize();
        return Err(format!("{what}太长了，最多 1024 字节。"));
    }
    Secret::from_input(value).map_err(|e| match e {
        crate::secret::SecretError::Empty => format!("{what}不能是空的。"),
        crate::secret::SecretError::TooLong => format!("{what}太长了，最多 1024 字节。"),
        crate::secret::SecretError::ControlCharacter => format!("{what}里不能有换行或控制字符。"),
    })
}
