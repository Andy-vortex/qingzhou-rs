//! Removes secrets from anything that may be displayed, logged or exported.
//!
//! # What the C# `Sanitizer` did
//! Five steps over a string: strip ANSI colour codes; replace the registered secret values verbatim (only values of six
//! or more characters, longest first, case-sensitive) with `[已隐藏]`; replace the value after
//! `password|private_key|secret|psk|token` followed by `:` or `=`; replace anything shaped like a WireGuard key (43 base64
//! characters and `=`) with `[密钥已隐藏]`; hide `gateway_mac [...]`. It learned what to hide from
//! `Sanitizer.Shared.Register(Secrets.Values)`: the passwords and keys of the built-in exits. Server addresses were not
//! registered (they were fixed and known), so exports carried them in clear.
//!
//! # What this one does
//! Lines are imported by the user, so nothing is assumed about them. Callers register *sensitive values* in named groups
//! (one group per line, say) and can replace or drop a group at any time. On top of that, built-in pattern rules hide
//! what looks secret even if nobody registered it (see [`Sanitizer::clean`]).
//!
//! # Placeholders
//! A hidden value becomes `<kind-xxxxxxxx>`: its kind (`server`, `secret`, `url`, `user`, `value`, `link`, `mac`) and
//! the first [`LABEL_HEX_CHARS`] hex digits of HMAC-SHA256(label key, kind ‖ 0x00 ‖ normalised value). The label key is
//! 32 bytes the caller keeps per installation (this crate never touches the disk for it). So on one machine the same
//! value gets the same placeholder in every process and on every day (the events file of last week and today's core log
//! agree), while placeholders from two machines cannot be compared, and without the key a placeholder cannot be checked
//! against a guessed value. Every placeholder has the same length, so it says nothing about the value's length.
//! The normalised value is the value trimmed and lower-cased; an IP address is reduced to its canonical form first, so
//! `2001:DB8:0::1`, `[2001:db8::1]:443` and `2001:db8::1` share one placeholder.
//!
//! Collisions: two values of one kind share a placeholder with probability about n²/2³³ for n distinct values
//! (32-bit tags): 1.2·10⁻⁴ for a thousand values, 1.2·10⁻⁶ for a hundred. A collision only makes two hidden values look
//! the same; it never reveals anything.
//!
//! The registered values themselves are never written anywhere: there is no accessor for them and `Debug` prints counts
//! only.
//!
//! In memory, a group's values are wiped when the group is replaced or dropped, and so are the copies the matcher
//! is built from (patterns, normalised values) when it is rebuilt. Not reachable for wiping: the matching
//! automaton's own internal copy of the patterns (aho-corasick keeps one and offers no way to clear it; it is freed
//! when the next rebuild replaces the automaton), and short-lived case and percent-decoded variants while a
//! rebuild runs.

mod decode;
mod ip;
mod json;
mod rules;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use aho_corasick::{AhoCorasick, MatchKind};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use decode::View;

/// Values shorter than this many characters are ignored when registered (they would hide every other word).
pub const MIN_VALUE_CHARS: usize = 3;
/// Values shorter than this many characters are only hidden where they stand alone (not inside a longer word).
pub const SHORT_VALUE_CHARS: usize = 6;
/// Hex digits of the HMAC in a placeholder (32 bits).
pub const LABEL_HEX_CHARS: usize = 8;
/// Length of the label key.
pub const LABEL_KEY_BYTES: usize = 32;
/// Path segments of a registered URL at least this long are hidden on their own too.
const URL_TOKEN_CHARS: usize = 16;
/// The group used by [`Sanitizer::register`].
pub const DEFAULT_GROUP: &str = "";

/// What a registered value is; decides its placeholder and how strictly it is matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensitiveKind {
    /// A server address or domain name, and the user's real or exit IP. Matched only as a whole token: `192.0.2.1` does
    /// not hide part of `192.0.2.10`, `example.com` does not hide part of `myexample.com` (it does hide the
    /// `example.com` in `cdn.example.com`). [`Scope::KeepServers`] leaves these in clear.
    Server,
    /// A password, key, token or UUID. Matched anywhere, also inside longer words.
    Secret,
    /// A subscription or share URL. The URL is hidden whole, and so are its host, credentials, long path segments and
    /// query values wherever they appear on their own (all of them also under [`Scope::KeepServers`]).
    Url,
    /// A user name.
    User,
    /// Anything else.
    Other,
}

/// Which hidden values a cleaning pass hides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Scope {
    /// Everything: files, the diagnostic bundle, anything that leaves the machine.
    #[default]
    All,
    /// Everything except server addresses and IPs ([`SensitiveKind::Server`] values, and string values under
    /// server-looking JSON keys): for the local user's own UI, which has to show "exit IP x.x.x.x". Secrets, URLs,
    /// subscription hosts, user names, links and MAC addresses are still hidden.
    KeepServers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Tag {
    Server,
    Secret,
    Url,
    User,
    Value,
    Link,
    Mac,
}

impl Tag {
    fn name(self) -> &'static str {
        match self {
            Tag::Server => "server",
            Tag::Secret => "secret",
            Tag::Url => "url",
            Tag::User => "user",
            Tag::Value => "value",
            Tag::Link => "link",
            Tag::Mac => "mac",
        }
    }
}

impl From<SensitiveKind> for Tag {
    fn from(kind: SensitiveKind) -> Self {
        match kind {
            SensitiveKind::Server => Tag::Server,
            SensitiveKind::Secret => Tag::Secret,
            SensitiveKind::Url => Tag::Url,
            SensitiveKind::User => Tag::User,
            SensitiveKind::Other => Tag::Value,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Label {
    tag: Tag,
    hash: u32,
}

impl Label {
    fn render(self, out: &mut String) {
        out.push('<');
        out.push_str(self.tag.name());
        out.push('-');
        out.push_str(&format!("{:0width$x}", self.hash, width = LABEL_HEX_CHARS));
        out.push('>');
    }

    fn text(self) -> String {
        let mut s = String::new();
        self.render(&mut s);
        s
    }

    fn hidden_in(self, scope: Scope) -> bool {
        !(scope == Scope::KeepServers && self.tag == Tag::Server)
    }
}

/// Derives placeholders from the label key.
struct Labeler {
    key: [u8; LABEL_KEY_BYTES],
    /// The HMAC with the key already absorbed, cloned for each placeholder.
    keyed: Option<Hmac<Sha256>>,
}

impl Labeler {
    fn new(key: [u8; LABEL_KEY_BYTES]) -> Self {
        Self {
            key,
            keyed: <Hmac<Sha256> as KeyInit>::new_from_slice(&key).ok(),
        }
    }

    fn label(&self, tag: Tag, normalized: &str) -> Label {
        let digest: [u8; 32] = match self.keyed.clone() {
            Some(mut mac) => {
                mac.update(tag.name().as_bytes());
                mac.update(&[0]);
                mac.update(normalized.as_bytes());
                mac.finalize().into_bytes().into()
            }
            // HMAC accepts keys of any length, so this does not happen; a keyed plain hash is the safe fallback.
            None => {
                let mut hasher = Sha256::new();
                hasher.update(self.key);
                hasher.update(tag.name().as_bytes());
                hasher.update([0]);
                hasher.update(normalized.as_bytes());
                hasher.finalize().into()
            }
        };
        Label {
            tag,
            hash: u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]),
        }
    }
}

/// The form a value is hashed in: trimmed and lower-cased; an IP address in its canonical form.
fn normalize(value: &str) -> String {
    let value = value.trim();
    match ip::parse_loose(value) {
        Some(ip) => ip.to_string(),
        None => value.to_lowercase(),
    }
}

pub(crate) enum LabelRef {
    Fixed(Label),
    /// A value found by a pattern rule; its label is derived when the text is rendered.
    Auto(Tag, String),
}

/// A byte range of the text to hide.
pub(crate) struct Span {
    pub start: usize,
    pub end: usize,
    pub label: LabelRef,
}

#[derive(Debug, Clone, Copy)]
struct PatternInfo {
    label: Label,
    /// Only hide where the match is not part of a longer word (no ASCII letter or digit right before or after it).
    bounded: bool,
}

#[derive(Default)]
struct Compiled {
    matcher: Option<AhoCorasick>,
    /// The patterns in lower case, used only if the automaton could not be built.
    fallback: Vec<Vec<u8>>,
    infos: Vec<PatternInfo>,
    ips: HashMap<IpAddr, Label>,
    /// Normalised registered values, so a value a rule finds keeps its registered placeholder.
    registered: HashMap<String, Label>,
}

#[derive(Default)]
struct Registry {
    /// The registered values, wiped when a group is replaced or dropped.
    groups: BTreeMap<String, Vec<(SensitiveKind, Zeroizing<String>)>>,
    compiled: Arc<Compiled>,
}

impl Registry {
    fn rebuild(&mut self, labeler: &Labeler) {
        let mut builder = PatternSet::default();
        for (kind, value) in self.groups.values().flatten() {
            add_value(labeler, *kind, value, &mut builder, true);
        }
        let matcher = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(&builder.patterns)
            .ok();
        let fallback = if matcher.is_none() {
            builder
                .patterns
                .iter()
                .map(|p| p.to_ascii_lowercase())
                .collect()
        } else {
            Vec::new()
        };
        // The automaton keeps its own copy of the patterns (see the module documentation);
        // the builder's copies are wiped here.
        for p in &mut builder.patterns {
            p.zeroize();
        }
        for mut p in builder.seen.drain() {
            p.zeroize();
        }
        self.compiled = Arc::new(Compiled {
            matcher,
            fallback,
            infos: builder.infos,
            ips: builder.ips,
            registered: builder.registered,
        });
    }
}

fn add_value(
    labeler: &Labeler,
    kind: SensitiveKind,
    raw: &str,
    set: &mut PatternSet,
    derive: bool,
) {
    let value = raw.trim();
    let chars = value.chars().count();
    if chars < MIN_VALUE_CHARS {
        return;
    }
    let mut key = normalize(value);
    let label = match set.registered.get(&key) {
        Some(label) => {
            key.zeroize();
            *label
        }
        None => {
            let label = labeler.label(kind.into(), &key);
            set.registered.insert(key, label);
            label
        }
    };
    let bounded = kind == SensitiveKind::Server || chars < SHORT_VALUE_CHARS;
    let info = PatternInfo { label, bounded };
    let mut variants = vec![value.to_owned(), value.to_lowercase(), value.to_uppercase()];
    if value.contains(' ') {
        variants.push(value.replace(' ', "+"));
    }
    if let Some(decoded) = decode::percent_decoded(value) {
        variants.push(decoded);
    }
    for variant in variants {
        set.add(variant.into_bytes(), info);
    }
    if let Some(ip) = ip::parse_loose(value) {
        set.ips.entry(ip).or_insert(label);
        return;
    }
    if !derive {
        return;
    }
    for (part_kind, mut part) in derived_parts(kind, value) {
        add_value(labeler, part_kind, &part, set, false);
        part.zeroize();
    }
}

#[derive(Default)]
struct PatternSet {
    patterns: Vec<Vec<u8>>,
    infos: Vec<PatternInfo>,
    seen: HashSet<Vec<u8>>,
    ips: HashMap<IpAddr, Label>,
    registered: HashMap<String, Label>,
}

impl PatternSet {
    fn add(&mut self, pattern: Vec<u8>, info: PatternInfo) {
        if pattern.is_empty() || !self.seen.insert(pattern.to_ascii_lowercase()) {
            return;
        }
        self.patterns.push(pattern);
        self.infos.push(info);
    }
}

/// The parts of a URL (or `host:port`) that identify a line on their own. The host of a subscription URL counts as part
/// of the URL (kind `Url`), so the UI's [`Scope::KeepServers`] still hides it.
fn derived_parts(kind: SensitiveKind, value: &str) -> Vec<(SensitiveKind, String)> {
    let mut parts = Vec::new();
    let Some((_, rest)) = value.split_once("://") else {
        if kind == SensitiveKind::Server
            && let Some((host, port)) = value.rsplit_once(':')
            && !host.contains(':')
            && !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
        {
            parts.push((SensitiveKind::Server, host.to_owned()));
        }
        return parts;
    };
    let host_kind = if kind == SensitiveKind::Url {
        SensitiveKind::Url
    } else {
        SensitiveKind::Server
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    let (userinfo, host_port) = match authority.rsplit_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, authority),
    };
    if let Some(user) = userinfo {
        parts.push((SensitiveKind::Secret, user.to_owned()));
        for piece in user.split(':') {
            parts.push((SensitiveKind::Secret, piece.to_owned()));
        }
    }
    let host = if let Some(inner) = host_port.strip_prefix('[') {
        inner.split(']').next().unwrap_or(inner)
    } else {
        match host_port.rsplit_once(':') {
            Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => host_port,
        }
    };
    parts.push((host_kind, host.to_owned()));
    // Path segments and query values long enough to be tokens; ordinary words such as "subscribe" stay readable.
    let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
    for segment in tail[..path_end].split('/') {
        if segment.chars().count() >= URL_TOKEN_CHARS {
            parts.push((SensitiveKind::Secret, segment.to_owned()));
        }
    }
    if let Some(query) = tail[path_end..].strip_prefix('?') {
        let query = query.split('#').next().unwrap_or(query);
        for pair in query.split('&') {
            let (key, v) = pair.split_once('=').unwrap_or(("", pair));
            if rules::is_secret_key(key) || v.chars().count() >= 8 {
                parts.push((SensitiveKind::Secret, v.to_owned()));
            }
        }
    }
    parts
}

/// Removes secrets from text and JSON. Thread-safe; share it with `Arc`.
pub struct Sanitizer {
    labeler: Labeler,
    registry: Mutex<Registry>,
}

impl fmt::Debug for Sanitizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let registry = self.lock();
        f.debug_struct("Sanitizer")
            .field("groups", &registry.groups.len())
            .field(
                "values",
                &registry.groups.values().map(Vec::len).sum::<usize>(),
            )
            .finish_non_exhaustive()
    }
}

impl Sanitizer {
    /// A sanitizer whose placeholders are derived from `label_key`. The caller generates the key once per installation
    /// (from a cryptographic random source) and keeps it in its own data folder; the same key gives the same
    /// placeholders in every process.
    pub fn new(label_key: [u8; LABEL_KEY_BYTES]) -> Self {
        Self {
            labeler: Labeler::new(label_key),
            registry: Mutex::new(Registry::default()),
        }
    }

    /// For tests only: a fixed all-zero label key, so placeholders are the same on every machine and can be recomputed
    /// by anyone. Never use it for anything that is written or shown.
    pub fn unkeyed() -> Self {
        Self::new([0; LABEL_KEY_BYTES])
    }

    fn lock(&self) -> MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn compiled(&self) -> Arc<Compiled> {
        Arc::clone(&self.lock().compiled)
    }

    fn update(
        &self,
        change: impl FnOnce(&mut BTreeMap<String, Vec<(SensitiveKind, Zeroizing<String>)>>),
    ) {
        let mut registry = self.lock();
        change(&mut registry.groups);
        registry.groups.retain(|_, entries| !entries.is_empty());
        registry.rebuild(&self.labeler);
    }

    /// Replaces the values of one group (one line, the subscription list, the local user...). The same value may sit in
    /// several groups; it stays hidden until it is in none.
    pub fn set_group<I, S>(&self, group: &str, entries: I)
    where
        I: IntoIterator<Item = (SensitiveKind, S)>,
        S: Into<String>,
    {
        let entries: Vec<(SensitiveKind, Zeroizing<String>)> = entries
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v.into())))
            .collect();
        self.update(|groups| {
            groups.insert(group.to_owned(), entries);
        });
    }

    /// Drops a group's values (for example when a line is deleted). If a value comes back it gets the same placeholder.
    pub fn remove_group(&self, group: &str) {
        self.update(|groups| {
            groups.remove(group);
        });
    }

    /// Adds one value to the default group.
    pub fn register(&self, kind: SensitiveKind, value: impl Into<String>) {
        let value = value.into();
        self.update(|groups| {
            groups
                .entry(DEFAULT_GROUP.to_owned())
                .or_default()
                .push((kind, Zeroizing::new(value)))
        });
    }

    /// Removes a value (compared case-insensitively) from every group.
    pub fn unregister(&self, value: &str) {
        let target = normalize(value);
        self.update(|groups| {
            for entries in groups.values_mut() {
                entries.retain(|(_, v)| normalize(v) != target);
            }
        });
    }

    /// Drops every registered value.
    pub fn clear(&self) {
        self.update(BTreeMap::clear);
    }

    /// How many values are registered (all groups together; a value in two groups counts twice).
    pub fn registered_count(&self) -> usize {
        self.lock().groups.values().map(Vec::len).sum()
    }

    fn resolve(&self, compiled: &Compiled, tag: Tag, value: &str) -> Label {
        let key = normalize(value);
        compiled
            .registered
            .get(&key)
            .copied()
            .unwrap_or_else(|| self.labeler.label(tag, &key))
    }

    /// The placeholder for a value: its registered one, otherwise the one its kind and value give.
    pub(crate) fn label_text(&self, tag: Tag, value: &str) -> String {
        self.resolve(&self.compiled(), tag, value).text()
    }

    /// The placeholder of a registered value, if it is registered and hidden in `scope`.
    pub(crate) fn registered_label(&self, value: &str, scope: Scope) -> Option<String> {
        self.compiled()
            .registered
            .get(&normalize(value))
            .filter(|l| l.hidden_in(scope))
            .map(|l| l.text())
    }

    /// Cleans a text with [`Scope::All`]:
    /// 1. removes ANSI escape sequences;
    /// 2. hides every registered value: case-insensitively, also percent-encoded (`%40`, any mix, up to two layers),
    ///    JSON/backslash-escaped (`\u002B`, `\"`, `\\`), with `+` for spaces; overlapping values are merged and the longest
    ///    match wins; IP addresses also in every other notation (see [`SensitiveKind::Server`]);
    /// 3. hides what the pattern rules find: proxy share links (`vless://...`), URL credentials (`scheme://user:pass@`),
    ///    `Bearer`/`Basic` tokens, the value after a secret-looking key (`password`, `private_key`, `ssKey`, `token`,
    ///    `uuid`, `psk`, `pbk`, `auth`, ...) in `k=v`, `k: v`, `"k": "v"` and `--k v` forms, user names in profile paths
    ///    (`C:\Users\name`, `/home/name`, `/Users/name`), MAC addresses and `gateway_mac`, certificate fingerprints, and
    ///    runs that look like keys (padded base64, 24+ mixed-case base64url characters, 32+ hex digits, UUIDs).
    ///
    /// Never panics, for any input.
    pub fn clean(&self, text: &str) -> String {
        self.clean_with(text, Scope::All)
    }

    /// Cleans a text, hiding what `scope` asks for (see [`Scope`]).
    pub fn clean_with(&self, text: &str, scope: Scope) -> String {
        if text.is_empty() {
            return String::new();
        }
        let text = rules::strip_ansi(text);
        let compiled = self.compiled();
        let mut spans = Vec::new();
        let raw = View::raw(&text);
        registered_spans(&compiled, &raw, &mut spans);
        ip::ip_spans(&compiled.ips, &raw, &mut spans);
        if let Some(once) = raw.decoded() {
            registered_spans(&compiled, &once, &mut spans);
            ip::ip_spans(&compiled.ips, &once, &mut spans);
            if let Some(twice) = once.decoded() {
                registered_spans(&compiled, &twice, &mut spans);
                ip::ip_spans(&compiled.ips, &twice, &mut spans);
            }
        }
        rules::pattern_spans(&text, &mut spans);
        if spans.is_empty() {
            return text.into_owned();
        }
        self.render(&text, &compiled, spans, scope)
    }

    fn render(&self, text: &str, compiled: &Compiled, spans: Vec<Span>, scope: Scope) -> String {
        // A text full of one repeated value derives its placeholder once.
        let mut derived: HashMap<(Tag, String), Label> = HashMap::new();
        let mut spans: Vec<(usize, usize, Label)> = spans
            .into_iter()
            .map(|span| {
                let label = match span.label {
                    LabelRef::Fixed(label) => label,
                    LabelRef::Auto(tag, value) => *derived
                        .entry((tag, value))
                        .or_insert_with_key(|(tag, value)| self.resolve(compiled, *tag, value)),
                };
                (
                    floor_boundary(text, span.start),
                    ceil_boundary(text, span.end),
                    label,
                )
            })
            .filter(|&(start, end, label)| start < end && label.hidden_in(scope))
            .collect();
        spans.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));

        // Regions: overlapping spans merge; a span inside another adds nothing, one that sticks out adds its label.
        let mut regions: Vec<(usize, usize, Vec<Label>)> = Vec::new();
        for (start, end, label) in spans {
            match regions.last_mut() {
                Some((_, region_end, labels)) if start < *region_end => {
                    if end > *region_end {
                        *region_end = end;
                        if !labels.contains(&label) {
                            labels.push(label);
                        }
                    }
                }
                _ => regions.push((start, end, vec![label])),
            }
        }

        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for (start, end, labels) in regions {
            out.push_str(text.get(cursor..start).unwrap_or(""));
            for label in labels {
                label.render(&mut out);
            }
            cursor = end;
        }
        out.push_str(text.get(cursor..).unwrap_or(""));
        out
    }
}

fn floor_boundary(text: &str, mut i: usize) -> usize {
    i = i.min(text.len());
    while i > 0 && !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_boundary(text: &str, mut i: usize) -> usize {
    i = i.min(text.len());
    while i < text.len() && !text.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn registered_spans(compiled: &Compiled, view: &View<'_>, spans: &mut Vec<Span>) {
    let bytes: &[u8] = &view.bytes;
    let mut accept = |start: usize, end: usize, info: PatternInfo| {
        if info.bounded {
            let before = start.checked_sub(1).and_then(|i| bytes.get(i)).copied();
            let after = bytes.get(end).copied();
            if before.is_some_and(is_word_byte) || after.is_some_and(is_word_byte) {
                return;
            }
        }
        let (s, e) = view.span(start, end);
        spans.push(Span {
            start: s,
            end: e,
            label: LabelRef::Fixed(info.label),
        });
    };
    if let Some(matcher) = &compiled.matcher {
        for m in matcher.find_overlapping_iter(bytes) {
            if let Some(info) = compiled.infos.get(m.pattern().as_usize()) {
                accept(m.start(), m.end(), *info);
            }
        }
    } else if !compiled.fallback.is_empty() {
        let lower = bytes.to_ascii_lowercase();
        for (pattern, info) in compiled.fallback.iter().zip(&compiled.infos) {
            if pattern.len() > lower.len() {
                continue;
            }
            for start in 0..=lower.len() - pattern.len() {
                if lower[start..].starts_with(pattern) {
                    accept(start, start + pattern.len(), *info);
                }
            }
        }
    }
}

/// Candidate user names of the account running this process (from `USERNAME`, `USER`, `LOGNAME` and the last part of
/// `USERPROFILE`/`HOME`), for callers that want to register them as [`SensitiveKind::User`].
pub fn os_user_names() -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for var in ["USERNAME", "USER", "LOGNAME"] {
        if let Ok(v) = std::env::var(var) {
            names.push(v);
        }
    }
    for var in ["USERPROFILE", "HOME"] {
        if let Ok(v) = std::env::var(var)
            && let Some(last) = std::path::Path::new(&v)
                .file_name()
                .and_then(|n| n.to_str())
        {
            names.push(last.to_owned());
        }
    }
    let mut seen = HashSet::new();
    names.retain(|n| !n.trim().is_empty() && seen.insert(n.to_lowercase()));
    names
}

#[cfg(test)]
mod tests;

impl Drop for Compiled {
    /// The values this holds (patterns, normalised values) are wiped when it goes; the
    /// automaton's own copy is not reachable (see the module documentation).
    fn drop(&mut self) {
        for p in &mut self.fallback {
            p.zeroize();
        }
        for (mut key, _) in self.registered.drain() {
            key.zeroize();
        }
    }
}
