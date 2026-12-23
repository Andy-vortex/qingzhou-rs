//! Secret values (passwords, keys, user ids) and the per-node secret bag.
//!
//! A [`Secret`] never prints its contents: `Debug` shows only a marker, there is no `Display`, and
//! the buffer is zeroed on drop. The only way to read it is [`Secret::expose`], which call sites
//! use when writing the sing-box configuration or the encrypted bag.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::limits::{MAX_FIELD_BYTES, MAX_OPENVPN_KEY_BYTES};

/// A secret string. Zeroed on drop, redacted in `Debug`, no `Display`, no `Serialize`.
#[derive(Clone, Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Secret(String);

impl Secret {
    /// Wraps a value that has already been validated by the caller.
    pub(crate) fn new_unchecked(value: String) -> Self {
        Secret(value)
    }

    /// Builds a secret from user input: non-empty, at most [`MAX_FIELD_BYTES`], no control
    /// characters. The input buffer is consumed; on failure it is zeroed.
    pub fn new(value: String) -> Result<Self, SecretError> {
        Self::checked(value, MAX_FIELD_BYTES)
    }

    /// As [`Secret::new`], with the length `slot` allows: key files are longer than passwords.
    pub fn for_slot(slot: SecretSlot, value: String) -> Result<Self, SecretError> {
        Self::checked(value, slot.max_bytes())
    }

    fn checked(value: String, max: usize) -> Result<Self, SecretError> {
        let secret = Secret(value);
        if secret.0.is_empty() {
            return Err(SecretError::Empty);
        }
        if secret.0.len() > max {
            return Err(SecretError::TooLong);
        }
        if secret.0.chars().any(char::is_control) {
            return Err(SecretError::ControlCharacter);
        }
        Ok(secret)
    }

    /// Builds a secret from what a user typed or pasted, or an import read: the value is tidied
    /// as the earlier version did (surrounding whitespace, then one pair of matching surrounding
    /// quotes `"…"` or `'…'`, as some configuration files quote passwords), then checked as
    /// [`Secret::new`] does; nothing left counts as empty. Every secret that comes from outside
    /// goes through here: pastes, files, subscriptions and parameter edits are tidied. A backup
    /// being restored ([`crate::import_text_keeping_secrets`]) is the one exception: its secrets
    /// were tidied when first imported, so on that thread, while it is read, this only checks
    /// them as [`Secret::new`] does and keeps them byte for byte.
    pub fn from_input(value: String) -> Result<Self, SecretError> {
        if keeping_secrets_verbatim() {
            return Secret::new(value);
        }
        let mut value = Zeroizing::new(value);
        Secret::new(normalize_input(&value))
            .inspect(|_| value.zeroize())
            .inspect_err(|_| value.zeroize())
    }

    /// The plain text. Callers must not log or display it.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Length in bytes (safe to show).
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty (never true for a validated secret).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Short non-reversible fingerprint for display ("已设置 · 3f2a9c1e"): the first 4 bytes of
    /// SHA-256 as lower-case hex.
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(self.0.as_bytes());
        digest.iter().take(4).map(|b| format!("{b:02x}")).collect()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        // Length and contents; timing is irrelevant here (no remote comparison).
        self.0.as_bytes() == other.0.as_bytes()
    }
}

impl Eq for Secret {}

/// Why a secret value was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretError {
    /// The value is empty.
    Empty,
    /// The value is longer than allowed.
    TooLong,
    /// The value contains a control character.
    ControlCharacter,
}

/// Which secret of a node a bag entry holds. Every node has at most one of each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretSlot {
    /// Protocol password (Shadowsocks, Trojan, AnyTLS, Hysteria2, TUIC; the inner Shadowsocks key of a
    /// ShadowTLS node).
    Password,
    /// User id of VMess, VLESS and TUIC. Treated as a credential.
    Uuid,
    /// ShadowTLS v3 password (outer layer).
    #[serde(rename = "shadowtls_password")]
    ShadowTlsPassword,
    /// Hysteria2 obfuscation password.
    ObfsPassword,
    /// WireGuard interface private key.
    PrivateKey,
    /// WireGuard peer pre-shared key.
    PreSharedKey,
    /// OpenVPN client private key, packed into one line.
    ClientKey,
    /// OpenVPN control-channel key (`tls-auth`, `tls-crypt`, `tls-crypt-v2`), packed into one line.
    ControlKey,
}

impl SecretSlot {
    /// Every slot.
    pub const ALL: [SecretSlot; 8] = [
        SecretSlot::Password,
        SecretSlot::Uuid,
        SecretSlot::ShadowTlsPassword,
        SecretSlot::ObfsPassword,
        SecretSlot::PrivateKey,
        SecretSlot::PreSharedKey,
        SecretSlot::ClientKey,
        SecretSlot::ControlKey,
    ];

    /// Longest value the slot holds, in bytes.
    pub const fn max_bytes(self) -> usize {
        match self {
            SecretSlot::ClientKey | SecretSlot::ControlKey => MAX_OPENVPN_KEY_BYTES,
            _ => MAX_FIELD_BYTES,
        }
    }

    /// Stable key used in the serialized bag.
    pub fn key(self) -> &'static str {
        match self {
            SecretSlot::Password => "password",
            SecretSlot::Uuid => "uuid",
            SecretSlot::ShadowTlsPassword => "shadowtls_password",
            SecretSlot::ObfsPassword => "obfs_password",
            SecretSlot::PrivateKey => "private_key",
            SecretSlot::PreSharedKey => "pre_shared_key",
            SecretSlot::ClientKey => "client_key",
            SecretSlot::ControlKey => "control_key",
        }
    }

    fn from_key(key: &str) -> Option<Self> {
        Some(match key {
            "password" => SecretSlot::Password,
            "uuid" => SecretSlot::Uuid,
            "shadowtls_password" => SecretSlot::ShadowTlsPassword,
            "obfs_password" => SecretSlot::ObfsPassword,
            "private_key" => SecretSlot::PrivateKey,
            "pre_shared_key" => SecretSlot::PreSharedKey,
            "client_key" => SecretSlot::ClientKey,
            "control_key" => SecretSlot::ControlKey,
            _ => return None,
        })
    }
}

/// The secrets of one node, keyed by slot. This is what the service layer encrypts (DPAPI); the
/// rest of the node is the plain [`crate::NodeProfile`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretBag {
    entries: BTreeMap<SecretSlot, Secret>,
}

impl fmt::Debug for SecretBag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.entries.keys()).finish()
    }
}

/// Why serialized bag bytes could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretBagError {
    /// Not a JSON object of strings.
    Malformed,
    /// A key is not a known slot.
    UnknownSlot,
    /// A value failed [`Secret::for_slot`].
    InvalidValue(SecretError),
}

impl SecretBag {
    /// An empty bag.
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores a secret, replacing any previous value of the slot.
    pub fn insert(&mut self, slot: SecretSlot, secret: Secret) {
        self.entries.insert(slot, secret);
    }

    /// The secret in `slot`, if any.
    pub fn get(&self, slot: SecretSlot) -> Option<&Secret> {
        self.entries.get(&slot)
    }

    /// Slots present (safe to show).
    pub fn slots(&self) -> impl Iterator<Item = SecretSlot> + '_ {
        self.entries.keys().copied()
    }

    /// Number of stored secrets.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the bag is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Serializes as a JSON object `{"slot": "value", ...}` in a zeroizing buffer, ready to be
    /// encrypted by the caller.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(64 * (self.entries.len() + 1)));
        out.push(b'{');
        for (i, (slot, secret)) in self.entries.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            push_json_string(&mut out, slot.key());
            out.push(b':');
            push_json_string(&mut out, secret.expose());
        }
        out.push(b'}');
        out
    }

    /// Reads bytes produced by [`SecretBag::to_bytes`] (after decryption).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SecretBagError> {
        let map: BTreeMap<String, String> =
            serde_json::from_slice(bytes).map_err(|_| SecretBagError::Malformed)?;
        // Wrap every value first so that an early return still zeroes the rest.
        let wrapped: Vec<(String, Zeroizing<String>)> = map
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect();
        let mut bag = SecretBag::new();
        for (key, mut value) in wrapped {
            let slot = SecretSlot::from_key(&key).ok_or(SecretBagError::UnknownSlot)?;
            let secret = Secret::for_slot(slot, std::mem::take(&mut *value))
                .map_err(SecretBagError::InvalidValue)?;
            bag.insert(slot, secret);
        }
        Ok(bag)
    }
}

/// Writes `value` as a JSON string literal without intermediate copies outside `out`.
fn push_json_string(out: &mut Vec<u8>, value: &str) {
    out.push(b'"');
    for ch in value.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let hex = b"0123456789abcdef";
                out.extend_from_slice(b"\\u00");
                out.push(hex.get((code >> 4) as usize).copied().unwrap_or(b'0'));
                out.push(hex.get((code & 0xf) as usize).copied().unwrap_or(b'0'));
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                buf.zeroize();
            }
        }
    }
    out.push(b'"');
}

thread_local! {
    /// Set while a backup is restored: secrets are taken byte for byte as stored (see
    /// [`KeepSecretsVerbatim`]).
    static VERBATIM: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether a [`KeepSecretsVerbatim`] guard is held on this thread.
pub(crate) fn keeping_secrets_verbatim() -> bool {
    VERBATIM.with(std::cell::Cell::get)
}

/// While held, [`Secret::from_input`] on this thread only checks values (not empty, not too long,
/// no control characters) and keeps them exactly as given: for restoring a backup, whose secrets
/// were tidied when they were first imported. Tidying again is not harmless: a value quoted twice
/// would lose its second pair of quotes, one with surrounding spaces (kept by an earlier version)
/// its spaces.
pub(crate) struct KeepSecretsVerbatim {
    before: bool,
}

impl KeepSecretsVerbatim {
    pub(crate) fn enter() -> Self {
        Self {
            before: VERBATIM.with(|v| v.replace(true)),
        }
    }
}

impl Drop for KeepSecretsVerbatim {
    fn drop(&mut self) {
        VERBATIM.with(|v| v.set(self.before));
    }
}

/// Surrounding whitespace, then one pair of matching surrounding ASCII quotes, removed (the
/// earlier version's `SecretBag.Normalize`). Full-width quotes are left alone, as before: they can
/// be part of a password.
pub(crate) fn normalize_input(value: &str) -> String {
    let v = value.trim();
    let unquoted = v
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')));
    match unquoted {
        Some(inner) if v.len() >= 2 => inner.to_owned(),
        _ => v.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_keys_match_serde_names() {
        for slot in SecretSlot::ALL {
            assert_eq!(
                serde_json::to_string(&slot).unwrap(),
                format!("\"{}\"", slot.key())
            );
            assert_eq!(SecretSlot::from_key(slot.key()), Some(slot));
        }
    }

    #[test]
    fn secret_debug_is_redacted() {
        let s = Secret::new("hunter2-fake".into()).unwrap();
        assert!(!format!("{s:?}").contains("hunter2"));
        assert_eq!(s.fingerprint().len(), 8);
        let mut bag = SecretBag::new();
        bag.insert(SecretSlot::Password, s);
        assert!(!format!("{bag:?}").contains("hunter2"));
    }

    fn verbatim() -> bool {
        VERBATIM.with(std::cell::Cell::get)
    }

    fn read(value: &str) -> String {
        Secret::from_input(value.to_owned())
            .unwrap()
            .expose()
            .to_owned()
    }

    const ODD: &str = " \"fake-secret-quoted\" ";

    #[test]
    fn keeping_secrets_verbatim_ends_with_the_guard() {
        assert!(!verbatim());
        assert_eq!(read(ODD), "fake-secret-quoted");
        {
            let _guard = KeepSecretsVerbatim::enter();
            assert!(verbatim());
            assert_eq!(read(ODD), ODD);
            // Only checked, as `Secret::new` does.
            assert_eq!(
                Secret::from_input(String::new()).unwrap_err(),
                SecretError::Empty
            );
            assert_eq!(
                Secret::from_input("a\nb".to_owned()).unwrap_err(),
                SecretError::ControlCharacter
            );
            // Whitespace only is not empty when kept as it is.
            assert_eq!(read("  "), "  ");
        }
        assert!(!verbatim());
        // The next ordinary read on the same thread is tidied again.
        assert_eq!(read(ODD), "fake-secret-quoted");
        assert_eq!(
            Secret::from_input("  ".to_owned()).unwrap_err(),
            SecretError::Empty
        );
    }

    #[test]
    fn nested_guards_restore_the_outer_state() {
        let outer = KeepSecretsVerbatim::enter();
        {
            let _inner = KeepSecretsVerbatim::enter();
            assert_eq!(read(ODD), ODD);
        }
        // Leaving the inner one keeps the outer one in force.
        assert!(verbatim());
        assert_eq!(read(ODD), ODD);
        drop(outer);
        assert!(!verbatim());
        assert_eq!(read(ODD), "fake-secret-quoted");
    }

    #[test]
    fn a_panic_inside_the_guard_restores_the_state() {
        let caught = std::panic::catch_unwind(|| {
            let _guard = KeepSecretsVerbatim::enter();
            assert!(verbatim());
            panic!("unwinding through the guard");
        });
        assert!(caught.is_err());
        assert!(!verbatim());
        assert_eq!(read(ODD), "fake-secret-quoted");
    }

    #[test]
    fn other_threads_do_not_see_the_guard() {
        let _guard = KeepSecretsVerbatim::enter();
        assert_eq!(read(ODD), ODD);
        let other = std::thread::spawn(|| (verbatim(), read(ODD)))
            .join()
            .unwrap();
        assert_eq!(other, (false, "fake-secret-quoted".to_owned()));
        assert_eq!(read(ODD), ODD);
    }

    #[test]
    fn control_characters_are_escaped() {
        let mut bag = SecretBag::new();
        bag.insert(
            SecretSlot::Password,
            Secret::new_unchecked("a\u{1}b\"\\".into()),
        );
        let bytes = bag.to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["password"], "a\u{1}b\"\\");
    }
}
