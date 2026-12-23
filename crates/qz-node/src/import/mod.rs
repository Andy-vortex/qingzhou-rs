//! Import: turn pasted text, files or subscription bodies into node drafts.
//!
//! The single entry point is [`import`]. It detects the format, parses every entry into Qingzhou's
//! own model through one shared validation path, and reports each entry as a draft (plus notices
//! about anything dropped) or as a classified failure with a message and a redacted excerpt. The
//! input is treated as hostile: sizes, counts, depths and field lengths are bounded, decoding is
//! linear, and no input can panic the importer.

mod build;
mod clash;
mod edit;
mod links;
mod ovpn;
mod reader;
mod singbox;
mod uri;
mod wgconf;
mod yaml;

pub use edit::{
    EditError, EditField, EditedNode, NodeEdits, edit_fields, edit_node, secret_slots,
    secret_values,
};
use std::collections::HashMap;

use serde::Serialize;

use crate::address::AddressPolicy;
use crate::limits::{MAX_ENTRIES, MAX_INPUT_BYTES, MAX_NODES};
use crate::model::{DedupKey, NodeDraft, Origin, SourceFormat};
use crate::notice::{Notice, NoticeCode};

/// What to do with nodes that turn certificate checking off (`insecure`, `allowInsecure`,
/// `skip-cert-verify`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InsecurePolicy {
    /// Refuse them with an explanation (default).
    #[default]
    Reject,
    /// Import them; the node records it ([`crate::CertVerify::Insecure`]) and carries a notice.
    /// Only pass this after the user explicitly confirmed.
    Allow,
}

/// Import options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportOptions {
    /// Recorded in every node's source.
    pub origin: Origin,
    /// Certificate-check policy.
    pub insecure: InsecurePolicy,
    /// Server address policy.
    pub address_policy: AddressPolicy,
}

impl ImportOptions {
    /// Defaults for a manual paste: insecure refused, private servers allowed with a warning.
    pub fn manual() -> Self {
        ImportOptions {
            origin: Origin::Manual,
            insecure: InsecurePolicy::Reject,
            address_policy: AddressPolicy::default(),
        }
    }
}

/// Category of a failed entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// The input exceeds the size limit.
    TooLarge,
    /// The input is not UTF-8 text.
    NotText,
    /// The input format was not recognised.
    UnknownFormat,
    /// The input is a subscription address: download it first (service layer).
    SubscriptionAddress,
    /// The entry is syntactically broken.
    Malformed,
    /// The protocol is not supported.
    UnsupportedProtocol,
    /// The protocol is supported, but a feature this entry needs is not.
    UnsupportedFeature,
    /// A required field is missing.
    MissingField,
    /// A field has an invalid value.
    InvalidField,
    /// The entry turns certificate checking off and the policy refuses that.
    InsecureRejected,
    /// The server address is refused by the address policy.
    ServerRejected,
    /// The same line appeared earlier in the input.
    Duplicate,
}

/// A failed entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportFailure {
    /// Category.
    pub kind: FailureKind,
    /// Explanation for the user (Simplified Chinese). Never contains secrets.
    pub message: String,
    /// Redacted summary of the source entry (scheme, host, port, length). Never contains secrets.
    pub excerpt: String,
}

/// A successfully parsed entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedNode {
    /// The node, waiting for an id.
    pub draft: NodeDraft,
    /// What was dropped, replaced or should be pointed out.
    pub notices: Vec<Notice>,
}

impl ImportedNode {
    /// Duplicate key of the node.
    pub fn dedup_key(&self) -> &DedupKey {
        &self.draft.source.dedup_key
    }
}

/// One entry of an import, in input order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportEntry {
    /// Parsed.
    Node(Box<ImportedNode>),
    /// Refused.
    Failed(ImportFailure),
}

/// Result of an import.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImportReport {
    /// Detected format (`None` when nothing was recognised).
    pub format: Option<SourceFormat>,
    /// Whether the whole input was base64 (typical subscription body).
    pub base64_wrapped: bool,
    /// Entries in input order.
    pub entries: Vec<ImportEntry>,
    /// Notices about the import as a whole (truncation, ignored sections).
    pub notices: Vec<Notice>,
}

impl ImportReport {
    /// Parsed nodes.
    pub fn nodes(&self) -> impl Iterator<Item = &ImportedNode> {
        self.entries.iter().filter_map(|e| match e {
            ImportEntry::Node(n) => Some(n.as_ref()),
            ImportEntry::Failed(_) => None,
        })
    }

    /// Failures.
    pub fn failures(&self) -> impl Iterator<Item = &ImportFailure> {
        self.entries.iter().filter_map(|e| match e {
            ImportEntry::Failed(f) => Some(f),
            ImportEntry::Node(_) => None,
        })
    }

    /// Consumes the report, returning the parsed nodes.
    pub fn into_nodes(self) -> Vec<ImportedNode> {
        self.entries
            .into_iter()
            .filter_map(|e| match e {
                ImportEntry::Node(n) => Some(*n),
                ImportEntry::Failed(_) => None,
            })
            .collect()
    }

    fn whole_failure(kind: FailureKind, message: &str, excerpt: String) -> Self {
        ImportReport {
            entries: vec![ImportEntry::Failed(ImportFailure {
                kind,
                message: message.to_owned(),
                excerpt,
            })],
            ..ImportReport::default()
        }
    }
}

/// Shared state while parsing one input.
pub(crate) struct Ctx<'a> {
    pub options: &'a ImportOptions,
    pub format: SourceFormat,
    pub base64_wrapped: bool,
}

/// Collects entries, enforcing limits and removing duplicates.
pub(crate) struct Sink {
    entries: Vec<ImportEntry>,
    seen: HashMap<DedupKey, Vec<usize>>,
    nodes: usize,
    notices: Vec<Notice>,
    full: bool,
}

impl Sink {
    fn new() -> Self {
        Sink {
            entries: Vec::new(),
            seen: HashMap::new(),
            nodes: 0,
            notices: Vec::new(),
            full: false,
        }
    }

    /// Whether no further entries are accepted.
    pub(crate) fn is_full(&self) -> bool {
        self.full
    }

    pub(crate) fn push(&mut self, entry: Result<ImportedNode, ImportFailure>) {
        if self.full {
            return;
        }
        if self.entries.len() >= MAX_ENTRIES {
            self.truncate(format!("内容超过 {MAX_ENTRIES} 项，后面的没有处理。"));
            return;
        }
        match entry {
            Ok(node) => {
                if self.nodes >= MAX_NODES {
                    self.truncate(format!("线路超过 {MAX_NODES} 条，后面的没有导入。"));
                    return;
                }
                let key = node.draft.source.dedup_key.clone();
                // Same key and same credentials: a true duplicate. Same key with other credentials
                // is another account on the same server and is kept. At most MAX_NODES entries
                // share a key, so this stays bounded.
                let entries = &self.entries;
                let first = self.seen.get(&key).and_then(|indices| {
                    indices.iter().copied().find(|&i| match entries.get(i) {
                        Some(ImportEntry::Node(n)) => {
                            n.draft.spec.same_credentials(&node.draft.spec)
                        }
                        _ => false,
                    })
                });
                if let Some(first) = first {
                    let excerpt = format!(
                        "{} {}:{}",
                        node.draft.spec.protocol().display_name(),
                        node.draft.spec.server().host.to_display_host(),
                        node.draft.spec.server().port
                    );
                    self.entries.push(ImportEntry::Failed(ImportFailure {
                        kind: FailureKind::Duplicate,
                        message: format!(
                            "和第 {} 条是同一条线路（协议、服务器、端口、传输设置和凭据都相同），跳过了。",
                            first + 1
                        ),
                        excerpt,
                    }));
                } else {
                    self.seen.entry(key).or_default().push(self.entries.len());
                    self.nodes += 1;
                    self.entries.push(ImportEntry::Node(Box::new(node)));
                }
            }
            Err(f) => self.entries.push(ImportEntry::Failed(f)),
        }
    }

    pub(crate) fn notice(&mut self, notice: Notice) {
        if !self.notices.contains(&notice) {
            self.notices.push(notice);
        }
    }

    fn truncate(&mut self, message: String) {
        self.full = true;
        self.notices
            .push(Notice::new(NoticeCode::Truncated, message));
    }
}

/// Imports nodes from raw bytes (a paste, a file, or a downloaded subscription body).
pub fn import(input: &[u8], options: &ImportOptions) -> ImportReport {
    if input.len() > MAX_INPUT_BYTES {
        return ImportReport::whole_failure(
            FailureKind::TooLarge,
            "内容超过 5 MB，太大了，没有处理。",
            format!("{} 字节", input.len()),
        );
    }
    let input = input.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(input);
    if input.starts_with(b"\xFF\xFE") || input.starts_with(b"\xFE\xFF") {
        return ImportReport::whole_failure(
            FailureKind::NotText,
            "内容是 UTF-16 编码，请另存为 UTF-8 后再导入。",
            format!("{} 字节", input.len()),
        );
    }
    match std::str::from_utf8(input) {
        Ok(text) => import_text(text, options),
        Err(e) => ImportReport::whole_failure(
            FailureKind::NotText,
            "内容不是 UTF-8 文本（可能是二进制文件或别的编码）。",
            format!("{} 字节，第 {} 字节处无效", input.len(), e.valid_up_to()),
        ),
    }
}

/// [`import_text`] for restoring a backup: every secret is kept byte for byte as written (only
/// checked: not empty, not too long, no control characters), not tidied like typed or pasted
/// input. Only for a backup's own line parameters; ordinary imports use [`import_text`].
///
/// Secrets of a fixed form (user ids, WireGuard keys) are read into their usual spelling as on
/// every import: surrounding whitespace and one pair of matching quotes do not matter (tidying
/// cannot turn such a value into another valid one). A value quoted twice or not of the form is
/// refused ([`FailureKind::InvalidField`]), and so is one with a surrounding tab or line break: it
/// is checked as written first, and those are control characters.
pub fn import_text_keeping_secrets(text: &str, options: &ImportOptions) -> ImportReport {
    let _verbatim = crate::secret::KeepSecretsVerbatim::enter();
    import_text(text, options)
}

/// Imports nodes from text.
pub fn import_text(text: &str, options: &ImportOptions) -> ImportReport {
    if text.len() > MAX_INPUT_BYTES {
        return ImportReport::whole_failure(
            FailureKind::TooLarge,
            "内容超过 5 MB，太大了，没有处理。",
            format!("{} 字节", text.len()),
        );
    }
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mut sink = Sink::new();
    let (format, wrapped) = dispatch(text, options, &mut sink, false);
    ImportReport {
        format,
        base64_wrapped: wrapped,
        entries: sink.entries,
        notices: sink.notices,
    }
}

fn first_meaningful_line(text: &str) -> Option<&str> {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
}

fn dispatch(
    text: &str,
    options: &ImportOptions,
    sink: &mut Sink,
    wrapped: bool,
) -> (Option<SourceFormat>, bool) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        sink.push(Err(ImportFailure {
            kind: FailureKind::UnknownFormat,
            message: "内容是空的。".to_owned(),
            excerpt: String::new(),
        }));
        return (None, wrapped);
    }
    // Checked before JSON: a WireGuard file also starts with '['.
    if first_meaningful_line(trimmed).is_some_and(|l| l.eq_ignore_ascii_case("[interface]")) {
        let ctx = Ctx {
            options,
            format: SourceFormat::WireGuardConf,
            base64_wrapped: wrapped,
        };
        sink.push(wgconf::parse(trimmed, &ctx));
        return (Some(SourceFormat::WireGuardConf), wrapped);
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let format = singbox::import_json(trimmed, options, wrapped, sink);
        return (format, wrapped);
    }
    if ovpn::looks_like_openvpn(trimmed) {
        let ctx = Ctx {
            options,
            format: SourceFormat::OpenVpnConf,
            base64_wrapped: wrapped,
        };
        sink.push(ovpn::parse(trimmed, &ctx));
        return (Some(SourceFormat::OpenVpnConf), wrapped);
    }
    if links::looks_like_links(trimmed) {
        if let Some(url) = links::single_subscription_url(trimmed) {
            sink.notice(Notice::new(
                NoticeCode::SubscriptionAddress,
                "这是订阅地址，要先下载订阅内容才能导入。",
            ));
            sink.push(Err(ImportFailure {
                kind: FailureKind::SubscriptionAddress,
                message: "这是订阅地址，请在“订阅”里添加，轻舟会下载里面的内容再导入。".to_owned(),
                excerpt: url,
            }));
            return (None, wrapped);
        }
        let ctx = Ctx {
            options,
            format: SourceFormat::ShareLink,
            base64_wrapped: wrapped,
        };
        links::import_lines(trimmed, &ctx, sink);
        return (Some(SourceFormat::ShareLink), wrapped);
    }
    if clash::looks_like_clash(trimmed) {
        let ctx = Ctx {
            options,
            format: SourceFormat::ClashYaml,
            base64_wrapped: wrapped,
        };
        clash::import_yaml(trimmed, &ctx, sink);
        return (Some(SourceFormat::ClashYaml), wrapped);
    }
    if !wrapped
        && let Some(decoded) = crate::b64::decode_any(trimmed, MAX_INPUT_BYTES)
        && let Ok(inner) = String::from_utf8(decoded)
    {
        return dispatch(&inner, options, sink, true);
    }
    sink.push(Err(ImportFailure {
        kind: FailureKind::UnknownFormat,
        message: "认不出这是什么内容。能导入的有：分享链接、base64 订阅内容、sing-box 配置 JSON、SIP008 JSON、Clash/Mihomo YAML、WireGuard 配置文件、OpenVPN 配置文件（.ovpn）。".to_owned(),
        excerpt: format!("{} 字节", text.len()),
    }));
    (None, wrapped)
}
