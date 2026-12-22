//! Editing the parameters of one line, and the fingerprints of its secrets.
//!
//! Parameters travel as text, one [`LineParam`] per field, keyed by [`LineParamKey`]: the
//! service fills in only the keys the line's protocol has, and checks every change exactly as
//! an import would (the server address policy, the protocol rules, the configuration check).
//! Secrets are never sent to the interface: [`LineParams::secrets`] says which secret slots the
//! line has and whether they hold a value, and [`LineParamsUpdate::secrets`] can replace them.

use serde::{Deserialize, Serialize};

use crate::ids::{LineId, SecretText};
use crate::validate::{
    Problem, TextRule, Validate, ValidationError, nested, opt_text, text, unique,
};

/// Longest parameter value in characters (a list of eight public-key pins fits).
pub const MAX_PARAM_CHARS: usize = 512;
/// Most parameters of one line.
pub const MAX_PARAMS: usize = 32;
/// Longest replacement secret in bytes.
pub const MAX_SECRET_BYTES: usize = 4096;

/// One editable parameter. Lists are written separated by commas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum LineParamKey {
    /// Server address (domain or IPv4).
    Server,
    /// Server port.
    Port,
    /// TLS server name (SNI), or the REALITY server name. Empty means the server address.
    ServerName,
    /// ALPN ids, comma separated (TLS only).
    Alpn,
    /// uTLS fingerprint name (`chrome`, `firefox`, ...); empty for none where allowed.
    Fingerprint,
    /// How the server certificate is checked: `system`, `pinned`, `certificate` or
    /// `insecure`. Read only: change it with [`LineParamKey::CertPins`] or set it to `system`.
    /// `insecure` can never be set here (only by importing the line again and confirming).
    CertCheck,
    /// Pinned public-key hashes (base64 SHA-256), comma separated. Setting a non-empty value
    /// turns pinning on; set [`LineParamKey::CertCheck`] to `system` to turn it off.
    CertPins,
    /// Shadowsocks cipher.
    Method,
    /// REALITY public key.
    RealityPublicKey,
    /// REALITY short id.
    RealityShortId,
    /// Transport path (WebSocket, HTTPUpgrade, HTTP).
    Path,
    /// Transport `Host` header (WebSocket, HTTPUpgrade) or hosts (HTTP), comma separated.
    HostHeader,
    /// gRPC service name.
    ServiceName,
    /// Hysteria2 port hopping ranges such as `443,20000-30000`; empty turns hopping off.
    PortHopping,
    /// Hysteria2 hop interval in seconds (5 to 3600); empty keeps the default.
    HopInterval,
    /// Hysteria2 obfuscation: `salamander`, `gecko` or empty for none.
    Obfs,
    /// ShadowTLS handshake site (domain).
    HandshakeServer,
    /// WireGuard peer public key.
    PeerPublicKey,
    /// WireGuard interface addresses, comma separated.
    LocalAddress,
    /// WireGuard MTU (1280 to 1500).
    Mtu,
    /// WireGuard keepalive in seconds (0 to 600; 0 is off).
    Keepalive,
    /// OpenVPN user name.
    Username,
}

/// Which secret of a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SecretSlotName {
    /// Password or key (Shadowsocks, Trojan, AnyTLS, Hysteria2, TUIC, OpenVPN; the inner key of ShadowTLS).
    Password,
    /// User id (VMess, VLESS, TUIC).
    Uuid,
    /// ShadowTLS password (outer layer).
    ShadowtlsPassword,
    /// Hysteria2 obfuscation password.
    ObfsPassword,
    /// WireGuard private key.
    PrivateKey,
    /// WireGuard pre-shared key.
    PreSharedKey,
    /// OpenVPN client private key (only replaced by importing the file again).
    ClientKey,
    /// OpenVPN `tls-auth` / `tls-crypt` key (only replaced by importing the file again).
    ControlKey,
}

/// One parameter and its current (or new) value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct LineParam {
    /// Which parameter.
    pub key: LineParamKey,
    /// Its value as text; empty where the parameter may be empty.
    pub value: String,
}

impl Validate for LineParam {
    fn validate(&self) -> Result<(), ValidationError> {
        text("value", &self.value, TextRule::line(MAX_PARAM_CHARS))
    }
}

/// Whether a secret slot holds a value. The value itself is never sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct SecretSlotState {
    /// Which secret.
    pub slot: SecretSlotName,
    /// It holds a value.
    pub set: bool,
}

/// The editable parameters of one line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct LineParams {
    /// The line.
    pub line_id: LineId,
    /// Protocol id (`shadowsocks`, `shadowtls`, `vmess`, `vless`, `trojan`, `anytls`, `hysteria2`,
    /// `tuic`, `wireguard`, `openvpn`).
    pub protocol: String,
    /// The parameters can be changed here. False for lines from a subscription (the next
    /// refresh would overwrite a change); see `locked_reason`.
    pub editable: bool,
    /// Why the parameters cannot be changed, for the interface to show.
    pub locked_reason: Option<String>,
    /// The parameters this line's protocol has, with their current values.
    pub params: Vec<LineParam>,
    /// The secret slots this line has.
    pub secrets: Vec<SecretSlotState>,
}

impl Validate for LineParams {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("line_id", &self.line_id)?;
        text("protocol", &self.protocol, TextRule::required(32))?;
        opt_text(
            "locked_reason",
            self.locked_reason.as_ref(),
            TextRule::line(crate::limits::MAX_TEXT_CHARS),
        )?;
        crate::validate::list("params", &self.params, MAX_PARAMS)?;
        unique("params", self.params.iter().map(|p| p.key))?;
        if self.secrets.len() > 8 {
            return Err(ValidationError::new(Problem::TooMany {
                max: 8,
                actual: self.secrets.len(),
            })
            .at("secrets"));
        }
        unique("secrets", self.secrets.iter().map(|s| s.slot))
    }
}

/// A new value for one secret slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct SecretReplacement {
    /// Which secret.
    pub slot: SecretSlotName,
    /// The new value.
    pub value: SecretText,
}

/// Changes to the parameters of one line. Fields not listed keep their value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct LineParamsUpdate {
    /// The line.
    pub line_id: LineId,
    /// Parameters to change.
    pub params: Vec<LineParam>,
    /// Secrets to replace.
    pub secrets: Vec<SecretReplacement>,
}

impl Validate for LineParamsUpdate {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("line_id", &self.line_id)?;
        crate::validate::list("params", &self.params, MAX_PARAMS)?;
        unique("params", self.params.iter().map(|p| p.key))?;
        if self.secrets.len() > 8 {
            return Err(ValidationError::new(Problem::TooMany {
                max: 8,
                actual: self.secrets.len(),
            })
            .at("secrets"));
        }
        unique("secrets", self.secrets.iter().map(|s| s.slot))?;
        for (index, s) in self.secrets.iter().enumerate() {
            let v = s.value.expose();
            if v.is_empty() || v.trim().is_empty() {
                return Err(ValidationError::new(Problem::Empty)
                    .at_index(index)
                    .at("secrets"));
            }
            if v.len() > MAX_SECRET_BYTES || v.chars().any(char::is_control) {
                return Err(ValidationError::new(Problem::TooLong {
                    max: MAX_SECRET_BYTES,
                    actual: v.len(),
                })
                .at_index(index)
                .at("secrets"));
            }
        }
        if self.params.is_empty() && self.secrets.is_empty() {
            return Err(ValidationError::new(Problem::Empty).at("params"));
        }
        Ok(())
    }
}

/// The fingerprint of one secret: the first 4 bytes of the SHA-256 of its text (UTF-8) as
/// lower-case hex, the same value earlier versions of Qingzhou showed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct SecretFingerprint {
    /// Which secret.
    pub slot: SecretSlotName,
    /// Eight lower-case hex digits.
    pub fingerprint: String,
}

impl Validate for SecretFingerprint {
    fn validate(&self) -> Result<(), ValidationError> {
        let ok = self.fingerprint.len() == 8
            && self
                .fingerprint
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if ok {
            Ok(())
        } else {
            Err(ValidationError::new(Problem::InvalidCode).at("fingerprint"))
        }
    }
}

/// Fingerprints of the secrets of one line, for comparing with what the provider gave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct LineFingerprints {
    /// The line.
    pub line_id: LineId,
    /// One entry per secret the line holds.
    pub secrets: Vec<SecretFingerprint>,
    /// WireGuard only: the public key derived from the private key (public information, to
    /// compare with the server's peer configuration).
    pub wireguard_public_key: Option<String>,
}

impl Validate for LineFingerprints {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("line_id", &self.line_id)?;
        crate::validate::list("secrets", &self.secrets, 8)?;
        unique("secrets", self.secrets.iter().map(|s| s.slot))?;
        opt_text(
            "wireguard_public_key",
            self.wireguard_public_key.as_ref(),
            TextRule::line(64),
        )
    }
}
