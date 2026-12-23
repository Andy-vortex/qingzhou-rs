//! On-disk formats.
//!
//! Every file starts with (plain JSON) or contains (sealed files: inside the encrypted payload)
//! a `format` number. A reader accepts the formats it knows, treats a larger number as
//! "written by a newer version" (not loaded, never overwritten) and anything else as damage.
//! Schema changes that an older reader would misread or drop must increase the number; only
//! the preferences keep unknown fields (see [`crate::Preferences`]).
//!
//! `lines.json` and `secrets.bin` have two formats. Format 2 is format 1 plus what version 0.1.0
//! cannot read (AnyTLS and OpenVPN lines, OpenVPN keys). It is written only while such content
//! is there, so that everyone else can still go back to 0.1.0.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Write;

use qz_engine::time::Timestamp;
use qz_engine::verify::LineMemory;
use qz_node::{
    DisplayName, NodeId, NodeProfile, Protocol, Secret, SecretBag, SecretSlot, SubscriptionId,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{FileKind, StoreError};
use crate::model::{ExitCheckSetting, Preferences, Routing, SubscriptionFailure, SubscriptionUrl};

/// Newest format of `lines.json`.
pub const LINES_FORMAT: u32 = 2;
/// Newest format of the plaintext inside `secrets.bin`.
pub const SECRETS_FORMAT: u32 = 2;
/// Format of `lines.json` and `secrets.bin` without anything that version 0.1.0 cannot read.
const FIRST_FORMAT: u32 = 1;
/// Format of `prefs.json`.
pub const PREFS_FORMAT: u32 = 1;
/// Format of `memory.json`.
pub const MEMORY_FORMAT: u32 = 1;
/// Format of `servers.json`.
pub const SERVERS_FORMAT: u32 = 1;
/// Format byte of the plaintext inside `labelkey.bin`.
pub const LABEL_KEY_FORMAT: u8 = 1;

/// Outcome of decoding a file's bytes.
pub(crate) enum Decoded<T> {
    Ok(T),
    Corrupt,
    Newer,
}

#[derive(Deserialize)]
struct Probe {
    format: u32,
}

/// What [`decode_lines`] changed before the typed parse.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IdRepairs {
    /// Lines whose id could not be represented at all; they got a placeholder id (still
    /// refused by the usable-id rule, so they stay unusable and can only be removed).
    pub(crate) replaced: usize,
    /// References (selection, program assignments) to such ids, dropped.
    pub(crate) dropped_refs: usize,
}

/// Placeholder ids for lines whose stored id is not even a valid `NodeId`. The `-` makes them
/// fail [`crate::validate::line_id_usable`].
const PLACEHOLDER_PREFIX: &str = "invalid-id-";

/// Reads `lines.json`. Line ids that `NodeId` refuses (upper case, too long, ...) would make
/// the typed parse fail and the whole file count as damaged; they are replaced by placeholder
/// ids first and references to them dropped, so only those lines become unusable.
pub(crate) fn decode_lines(bytes: &[u8]) -> (Decoded<LinesState>, IdRepairs) {
    let mut repairs = IdRepairs::default();
    let mut value: serde_json::Value = match decode_since(bytes, FIRST_FORMAT, LINES_FORMAT) {
        Decoded::Ok(v) => v,
        Decoded::Corrupt => return (Decoded::Corrupt, repairs),
        Decoded::Newer => return (Decoded::Newer, repairs),
    };
    let valid = |s: &str| NodeId::parse(s).is_ok();
    if let Some(lines) = value
        .get_mut("lines")
        .and_then(serde_json::Value::as_array_mut)
    {
        let existing: std::collections::BTreeSet<String> = lines
            .iter()
            .filter_map(|l| l.get("profile")?.get("id")?.as_str().map(str::to_owned))
            .collect();
        let mut n = 0usize;
        for line in lines.iter_mut() {
            let Some(id) = line.get_mut("profile").and_then(|p| p.get_mut("id")) else {
                continue;
            };
            if id.as_str().is_some_and(|s| !valid(s)) {
                let placeholder = loop {
                    n += 1;
                    let candidate = format!("{PLACEHOLDER_PREFIX}{n}");
                    if !existing.contains(&candidate) {
                        break candidate;
                    }
                };
                *id = serde_json::Value::String(placeholder);
                repairs.replaced += 1;
            }
        }
    }
    if let Some(sel) = value.get_mut("selected")
        && sel.as_str().is_some_and(|s| !valid(s))
    {
        *sel = serde_json::Value::Null;
        repairs.dropped_refs += 1;
    }
    if let Some(pins) = value
        .get_mut("routing")
        .and_then(|r| r.get_mut("program_lines"))
        .and_then(serde_json::Value::as_array_mut)
    {
        let before = pins.len();
        pins.retain(|p| {
            p.get("line_id")
                .and_then(serde_json::Value::as_str)
                .is_none_or(valid)
        });
        repairs.dropped_refs += before - pins.len();
    }
    match serde_json::from_value(value) {
        Ok(state) => (Decoded::Ok(state), repairs),
        Err(_) => (Decoded::Corrupt, repairs),
    }
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8], current: u32) -> Decoded<T> {
    decode_since(bytes, current, current)
}

/// Reads any format from `oldest` to `current`.
fn decode_since<T: DeserializeOwned>(bytes: &[u8], oldest: u32, current: u32) -> Decoded<T> {
    let Ok(probe) = serde_json::from_slice::<Probe>(bytes) else {
        return Decoded::Corrupt;
    };
    if probe.format > current {
        return Decoded::Newer;
    }
    if probe.format < oldest {
        return Decoded::Corrupt;
    }
    match serde_json::from_slice(bytes) {
        Ok(v) => Decoded::Ok(v),
        Err(_) => Decoded::Corrupt,
    }
}

/// Counts bytes, so that the real output buffer can be allocated once at its final size (no
/// reallocation leaves copies of secrets behind in freed memory).
struct Counter(usize);

impl Write for Counter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn encode_error(kind: FileKind) -> StoreError {
    StoreError::Io {
        file: Some(kind),
        kind: std::io::ErrorKind::InvalidData,
        code: None,
    }
}

/// Serializes into an exactly sized zeroizing buffer, refusing output above `max` bytes.
pub(crate) fn encode<T: Serialize>(
    value: &T,
    kind: FileKind,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, value).map_err(|_| encode_error(kind))?;
    if counter.0 > max {
        return Err(StoreError::limit(format!(
            "{}超过大小上限",
            kind.description()
        )));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *out, value).map_err(|_| encode_error(kind))?;
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// lines.json
// ---------------------------------------------------------------------------------------------

/// One line in `lines.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LineRecord {
    pub(crate) profile: NodeProfile,
    #[serde(default)]
    pub(crate) pinned: bool,
    #[serde(default)]
    pub(crate) name_edited: bool,
    #[serde(default)]
    pub(crate) exit_check: ExitCheckSetting,
    #[serde(default)]
    pub(crate) insecure_confirmed: bool,
    pub(crate) created_at: Timestamp,
    /// Which secret bag in `secrets.bin` belongs to this line: `(id, secret_rev)`.
    pub(crate) secret_rev: u64,
    /// Which exit-check memory in `memory.json` belongs to this line. Raised in the same write
    /// that changes the exit check, so the old memory is void from that commit on even if
    /// `memory.json` is not rewritten (crash).
    #[serde(default)]
    pub(crate) memory_epoch: u64,
}

/// One subscription in `lines.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SubscriptionRecord {
    pub(crate) id: SubscriptionId,
    pub(crate) name: DisplayName,
    pub(crate) created_at: Timestamp,
    #[serde(default)]
    pub(crate) updated_at: Option<Timestamp>,
    #[serde(default)]
    pub(crate) last_error: Option<SubscriptionFailure>,
    /// Which URL in `secrets.bin` belongs to this subscription: `(id, url_rev)`.
    pub(crate) url_rev: u64,
}

/// Contents of `lines.json` (and the in-memory state it mirrors).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LinesState {
    pub(crate) format: u32,
    pub(crate) revision: u64,
    #[serde(default)]
    pub(crate) selected: Option<NodeId>,
    #[serde(default)]
    pub(crate) lines: Vec<LineRecord>,
    #[serde(default)]
    pub(crate) subscriptions: Vec<SubscriptionRecord>,
    #[serde(default)]
    pub(crate) routing: Routing,
    /// Revision of `routing` alone.
    #[serde(default)]
    pub(crate) routing_revision: u64,
}

impl LinesState {
    /// The oldest format that can hold these lines.
    pub(crate) fn needed_format(&self) -> u32 {
        let new = |l: &LineRecord| {
            matches!(
                l.profile.spec.protocol(),
                Protocol::AnyTls | Protocol::OpenVpn
            )
        };
        if self.lines.iter().any(new) {
            LINES_FORMAT
        } else {
            FIRST_FORMAT
        }
    }
}

impl Default for LinesState {
    fn default() -> Self {
        LinesState {
            format: FIRST_FORMAT,
            revision: 0,
            selected: None,
            lines: Vec::new(),
            subscriptions: Vec::new(),
            routing: Routing::default(),
            routing_revision: 0,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// prefs.json / memory.json
// ---------------------------------------------------------------------------------------------

/// Contents of `prefs.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct PrefsFile {
    pub(crate) format: u32,
    pub(crate) revision: u64,
    pub(crate) preferences: Preferences,
    #[serde(default)]
    pub(crate) troubleshoot_until: Option<Timestamp>,
}

impl Default for PrefsFile {
    fn default() -> Self {
        PrefsFile {
            format: PREFS_FORMAT,
            revision: 0,
            preferences: Preferences::default(),
            troubleshoot_until: None,
        }
    }
}

/// One line's exit-check memory, tagged with the line's `memory_epoch` when it was saved.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MemoryEntry {
    #[serde(default)]
    pub(crate) epoch: u64,
    #[serde(flatten)]
    pub(crate) memory: LineMemory,
}

/// Contents of `memory.json`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct MemoryFile {
    pub(crate) format: u32,
    #[serde(default)]
    /// Keyed by line id as text; keys that are not valid ids (hand edits) are skipped on load.
    pub(crate) lines: BTreeMap<String, MemoryEntry>,
}

/// The last successful resolution of one server name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ServerRecord {
    /// IPv4 address, canonical text.
    pub(crate) ip: String,
    /// When it was resolved.
    pub(crate) at: Timestamp,
}

/// Contents of `servers.json`: keyed by lower-case server name.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct ServersFile {
    pub(crate) format: u32,
    #[serde(default)]
    pub(crate) servers: BTreeMap<String, ServerRecord>,
}

// ---------------------------------------------------------------------------------------------
// secrets.bin (plaintext inside the sealed file)
// ---------------------------------------------------------------------------------------------

/// The secrets, keyed by `(owner id, revision)`. A key not referenced by `lines.json` is an
/// orphan: it is dropped when loading and so disappears from the file at the next write.
#[derive(Clone, Default)]
pub(crate) struct Secrets {
    pub(crate) lines: BTreeMap<(NodeId, u64), SecretBag>,
    pub(crate) urls: BTreeMap<(SubscriptionId, u64), SubscriptionUrl>,
}

impl fmt::Debug for Secrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secrets")
            .field("line_bags", &self.lines.len())
            .field("urls", &self.urls.len())
            .finish()
    }
}

#[derive(Serialize)]
struct SecretsOut<'a> {
    format: u32,
    lines: Vec<BagOut<'a>>,
    subscriptions: Vec<UrlOut<'a>>,
}

#[derive(Serialize)]
struct BagOut<'a> {
    id: &'a str,
    rev: u64,
    bag: BTreeMap<SecretSlot, &'a str>,
}

#[derive(Serialize)]
struct UrlOut<'a> {
    id: &'a str,
    rev: u64,
    url: &'a str,
}

#[derive(Deserialize)]
struct SecretsIn {
    #[serde(default)]
    lines: Vec<BagIn>,
    #[serde(default)]
    subscriptions: Vec<UrlIn>,
}

#[derive(Deserialize)]
struct BagIn {
    /// Read as text: a bag of a line whose id this version cannot represent (hand edit) is
    /// skipped as an orphan instead of making the whole file count as damaged.
    id: String,
    rev: u64,
    bag: BTreeMap<SecretSlot, Zeroizing<String>>,
}

#[derive(Deserialize)]
struct UrlIn {
    id: SubscriptionId,
    rev: u64,
    url: Zeroizing<String>,
}

impl Secrets {
    /// The plaintext of `secrets.bin`, in a zeroizing buffer.
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        self.encode_with_max(crate::limits::MAX_SECRETS_BYTES)
    }

    pub(crate) fn encode_with_max(&self, max: usize) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let new = |bag: &SecretBag| {
            bag.slots()
                .any(|s| matches!(s, SecretSlot::ClientKey | SecretSlot::ControlKey))
        };
        let out = SecretsOut {
            format: if self.lines.values().any(new) {
                SECRETS_FORMAT
            } else {
                FIRST_FORMAT
            },
            lines: self
                .lines
                .iter()
                .map(|((id, rev), bag)| BagOut {
                    id: id.as_str(),
                    rev: *rev,
                    bag: bag
                        .slots()
                        .filter_map(|s| bag.get(s).map(|v| (s, v.expose())))
                        .collect(),
                })
                .collect(),
            subscriptions: self
                .urls
                .iter()
                .map(|((id, rev), url)| UrlOut {
                    id: id.as_str(),
                    rev: *rev,
                    url: url.expose(),
                })
                .collect(),
        };
        encode(&out, FileKind::Secrets, max)
    }

    /// Reads the plaintext of `secrets.bin`.
    pub(crate) fn decode(bytes: &[u8]) -> Decoded<Secrets> {
        let parsed: SecretsIn = match decode_since(bytes, FIRST_FORMAT, SECRETS_FORMAT) {
            Decoded::Ok(p) => p,
            Decoded::Corrupt => return Decoded::Corrupt,
            Decoded::Newer => return Decoded::Newer,
        };
        let mut secrets = Secrets::default();
        for entry in parsed.lines {
            let mut bag = SecretBag::new();
            for (slot, mut value) in entry.bag {
                match Secret::for_slot(slot, std::mem::take(&mut *value)) {
                    Ok(s) => bag.insert(slot, s),
                    Err(_) => return Decoded::Corrupt,
                }
            }
            let Ok(id) = NodeId::parse(&entry.id) else {
                continue;
            };
            if secrets.lines.insert((id, entry.rev), bag).is_some() {
                return Decoded::Corrupt;
            }
        }
        for entry in parsed.subscriptions {
            let mut raw = entry.url;
            let Ok(url) = SubscriptionUrl::new(std::mem::take(&mut *raw)) else {
                return Decoded::Corrupt;
            };
            if secrets.urls.insert((entry.id, entry.rev), url).is_some() {
                return Decoded::Corrupt;
            }
        }
        Decoded::Ok(secrets)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.lines.is_empty() && self.urls.is_empty()
    }
}

// ---------------------------------------------------------------------------------------------
// labelkey.bin (plaintext inside the sealed file): "QZLK", format byte, 32 key bytes
// ---------------------------------------------------------------------------------------------

const LABEL_MAGIC: &[u8; 4] = b"QZLK";

pub(crate) fn encode_label_key(key: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(37));
    out.extend_from_slice(LABEL_MAGIC);
    out.push(LABEL_KEY_FORMAT);
    out.extend_from_slice(key);
    out
}

pub(crate) fn decode_label_key(bytes: &[u8]) -> Decoded<Zeroizing<[u8; 32]>> {
    let (Some(magic), Some(&format)) = (bytes.get(..4), bytes.get(4)) else {
        return Decoded::Corrupt;
    };
    if magic != LABEL_MAGIC {
        return Decoded::Corrupt;
    }
    if format > LABEL_KEY_FORMAT {
        return Decoded::Newer;
    }
    if format != LABEL_KEY_FORMAT || bytes.len() != 37 {
        return Decoded::Corrupt;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    match bytes.get(5..) {
        Some(src) if src.len() == 32 => key.copy_from_slice(src),
        _ => return Decoded::Corrupt,
    }
    Decoded::Ok(key)
}
