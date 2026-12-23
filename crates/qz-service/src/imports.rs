//! Two-step import: previews parsed by qz-node and held in memory until confirmed or expired.
//!
//! A preview keeps the parsed drafts (with their secrets, in qz-node's zeroizing types) and, for a
//! subscription, its URL. Previews are bounded in number and in total source size, and expire;
//! the oldest are dropped first. Confirming consumes the preview.

use qz_node::{FailureKind, ImportEntry, ImportReport, NodeDraft, NodeId, NoticeCode};
use qz_proto::limits::{
    MAX_IMPORT_WARNINGS, MAX_NAME_CHARS, MAX_NOTE_CHARS, MAX_PREVIEW_ENTRIES, MAX_SHORT_CHARS,
};
use qz_proto::{
    ImportFormat, ImportRejection, ImportSourceKind, ImportWarning, ImportWarningCode, LineId,
    PreviewEntry, RejectReason,
};
use qz_store::{Store, SubscriptionUrl};

use crate::convert::{line_kind, server_text};
use crate::util::one_line;

/// Most previews held at once.
pub(crate) const MAX_PREVIEWS: usize = 8;
/// Most source bytes held over all previews.
pub(crate) const MAX_PREVIEW_BYTES: usize = 8 * 1024 * 1024;

/// One entry as held for confirmation.
#[derive(Debug)]
pub(crate) struct HeldEntry {
    pub index: u32,
    pub name: Option<String>,
    pub draft: Option<Box<NodeDraft>>,
    pub insecure: bool,
    pub duplicate_of: Option<NodeId>,
    pub rejection: Option<ImportRejection>,
    /// Settings carried by the source (Qingzhou's own line text), applied on confirmation.
    pub settings: Option<qz_proto::ImportedSettings>,
}

/// A preview waiting for confirmation.
#[derive(Debug)]
pub(crate) struct Preview {
    pub id: String,
    pub expires_at: i64,
    pub kind: ImportSourceKind,
    pub url: Option<SubscriptionUrl>,
    pub group_name: Option<String>,
    pub entries: Vec<HeldEntry>,
    pub size: usize,
}

/// Previews held in memory.
#[derive(Debug, Default)]
pub(crate) struct Previews {
    items: Vec<Preview>,
}

impl Previews {
    fn expire(&mut self, now: i64) {
        self.items.retain(|p| p.expires_at > now);
    }

    /// Holds a preview, dropping expired and, when over the limits, the oldest ones.
    pub fn insert(&mut self, preview: Preview, now: i64) {
        self.expire(now);
        self.items.push(preview);
        while self.items.len() > MAX_PREVIEWS
            || self.items.iter().map(|p| p.size).sum::<usize>() > MAX_PREVIEW_BYTES
        {
            if self.items.len() <= 1 {
                break;
            }
            self.items.remove(0);
        }
    }

    /// Removes and returns a live preview.
    pub fn take(&mut self, id: &str, now: i64) -> Option<Preview> {
        self.expire(now);
        let pos = self.items.iter().position(|p| p.id == id)?;
        Some(self.items.remove(pos))
    }

    /// Drops expired previews.
    pub fn sweep(&mut self, now: i64) {
        self.expire(now);
    }

    /// Number held (tests).
    pub fn len(&self) -> usize {
        self.items.len()
    }
}

/// The protocol's format of a qz-node source format.
pub(crate) fn format(f: qz_node::SourceFormat) -> ImportFormat {
    match f {
        qz_node::SourceFormat::ShareLink => ImportFormat::ShareLinks,
        qz_node::SourceFormat::SingBoxJson => ImportFormat::SingBoxJson,
        qz_node::SourceFormat::Sip008Json => ImportFormat::Sip008Json,
        qz_node::SourceFormat::ClashYaml => ImportFormat::ClashYaml,
        qz_node::SourceFormat::WireGuardConf => ImportFormat::WireguardConf,
        qz_node::SourceFormat::OpenVpnConf => ImportFormat::OpenvpnConf,
    }
}

fn reject_reason(k: FailureKind) -> RejectReason {
    match k {
        FailureKind::TooLarge => RejectReason::TooLarge,
        FailureKind::Malformed => RejectReason::Malformed,
        FailureKind::NotText => RejectReason::NotText,
        FailureKind::UnknownFormat => RejectReason::UnknownFormat,
        FailureKind::SubscriptionAddress => RejectReason::SubscriptionAddress,
        FailureKind::UnsupportedProtocol => RejectReason::UnsupportedProtocol,
        FailureKind::UnsupportedFeature => RejectReason::UnsupportedFeature,
        FailureKind::MissingField => RejectReason::MissingField,
        FailureKind::InvalidField => RejectReason::InvalidField,
        FailureKind::InsecureRejected => RejectReason::InsecureNotAllowed,
        FailureKind::ServerRejected => RejectReason::ServerRejected,
        FailureKind::Duplicate => RejectReason::Duplicate,
    }
}

fn warning_code(c: NoticeCode) -> Option<ImportWarningCode> {
    Some(match c {
        NoticeCode::DroppedField => ImportWarningCode::DroppedField,
        NoticeCode::DroppedRoutingField => ImportWarningCode::DroppedRoutingField,
        NoticeCode::ValueReplaced => ImportWarningCode::ValueReplaced,
        NoticeCode::FingerprintReplaced => ImportWarningCode::ValueReplaced,
        NoticeCode::Punycode => ImportWarningCode::Punycode,
        NoticeCode::NameCleaned => ImportWarningCode::NameCleaned,
        NoticeCode::NameTruncated => ImportWarningCode::NameTruncated,
        NoticeCode::NameGenerated => ImportWarningCode::NameGenerated,
        NoticeCode::PrivateServer => ImportWarningCode::PrivateServer,
        NoticeCode::CertificateUnchecked => ImportWarningCode::InsecureTls,
        NoticeCode::PinNotConvertible => ImportWarningCode::PinNotConvertible,
        NoticeCode::LoginMissing => ImportWarningCode::LoginMissing,
        NoticeCode::ServerRoleUnchecked => ImportWarningCode::ServerRoleUnchecked,
        _ => return None,
    })
}

/// A stored line with the same duplicate key and the same credentials, if any (qz-node's
/// comparison; the duplicate key alone says nothing about the account).
pub(crate) fn duplicate_of(store: &Store, draft: &NodeDraft) -> Option<NodeId> {
    let key = draft.spec.dedup_key();
    store.find_by_dedup_key(&key).into_iter().find(|id| {
        match store.node(id) {
            Ok(mut node) => {
                // A stored line still waiting for its login is the line this one completes.
                node.spec.fill_login_from(&draft.spec);
                node.spec.same_credentials(&draft.spec)
            }
            // The stored line lost its secrets: the same line when every other parameter is equal
            // (confirming then gives the secrets back to that line, keeping what refers to it).
            Err(_) => store.line(id).is_some_and(|view| {
                view.status == qz_store::LineStatus::MissingSecrets
                    && draft.clone().into_node(id.clone()).split().0.spec == view.profile.spec
            }),
        }
    })
}

/// An OpenVPN file does not hold the login. When the same file is imported again, the login filled
/// in on the stored line is kept instead of asked for once more (or lost). Returns whether it was.
fn keep_login(store: &Store, draft: &mut NodeDraft) -> bool {
    if !draft.spec.missing_login() {
        return false;
    }
    for id in store.find_by_dedup_key(&draft.spec.dedup_key()) {
        let Ok(node) = store.node(&id) else { continue };
        let mut filled = draft.spec.clone();
        filled.fill_login_from(&node.spec);
        if !filled.missing_login() && filled.same_credentials(&node.spec) {
            draft.spec = filled;
            return true;
        }
    }
    false
}

/// Turns an import report into held entries and their protocol view.
pub(crate) fn entries(
    report: ImportReport,
    settings: &[Option<qz_proto::ImportedSettings>],
    store: &Store,
) -> (Vec<HeldEntry>, Vec<PreviewEntry>, bool) {
    let mut truncated = report
        .notices
        .iter()
        .any(|n| n.code == NoticeCode::Truncated);
    if report.entries.len() > MAX_PREVIEW_ENTRIES {
        truncated = true;
    }
    let mut held = Vec::new();
    let mut shown = Vec::new();
    for (i, entry) in report
        .entries
        .into_iter()
        .take(MAX_PREVIEW_ENTRIES)
        .enumerate()
    {
        let index = u32::try_from(i).unwrap_or(u32::MAX);
        let line_settings = settings.get(i).cloned().flatten();
        match entry {
            ImportEntry::Node(node) => {
                let node = *node;
                let mut draft = node.draft;
                let login_kept = keep_login(store, &mut draft);
                let name = Some(one_line(draft.name.as_str(), MAX_NAME_CHARS, "未命名线路"));
                let insecure = draft.spec.skips_certificate_check();
                let dup = duplicate_of(store, &draft);
                let mut warnings: Vec<ImportWarning> = Vec::new();
                for n in &node.notices {
                    if login_kept && n.code == NoticeCode::LoginMissing {
                        continue;
                    }
                    if warnings.len() >= MAX_IMPORT_WARNINGS {
                        break;
                    }
                    // Every notice is told in its own sentence (the note), the same one the restore
                    // preview gives; only an identical sentence is not repeated.
                    if let Some(code) = warning_code(n.code) {
                        let note = Some(one_line(&n.message, MAX_NOTE_CHARS, "-"));
                        if !warnings.iter().any(|w| w.code == code && w.note == note) {
                            warnings.push(ImportWarning { code, note });
                        }
                    }
                }
                if insecure
                    && !warnings
                        .iter()
                        .any(|w| w.code == ImportWarningCode::InsecureTls)
                {
                    if warnings.len() >= MAX_IMPORT_WARNINGS {
                        warnings.pop();
                    }
                    warnings.push(ImportWarning {
                        code: ImportWarningCode::InsecureTls,
                        note: None,
                    });
                }
                shown.push(PreviewEntry {
                    index,
                    name: name.clone(),
                    kind: Some(line_kind(draft.spec.protocol())),
                    detected: None,
                    server: Some(server_text(&draft.spec)),
                    insecure_tls: insecure,
                    duplicate_of: dup.as_ref().and_then(|d| LineId::new(d.as_str()).ok()),
                    warnings,
                    rejection: None,
                    settings: line_settings.clone(),
                });
                held.push(HeldEntry {
                    index,
                    name,
                    draft: Some(Box::new(draft)),
                    insecure,
                    duplicate_of: dup,
                    rejection: None,
                    settings: line_settings,
                });
            }
            ImportEntry::Failed(f) => {
                let rejection = ImportRejection {
                    reason: reject_reason(f.kind),
                    message: one_line(&f.message, MAX_SHORT_CHARS, "无法导入"),
                };
                shown.push(PreviewEntry {
                    index,
                    name: None,
                    kind: None,
                    detected: None,
                    server: None,
                    insecure_tls: false,
                    duplicate_of: None,
                    warnings: Vec::new(),
                    rejection: Some(rejection.clone()),
                    settings: None,
                });
                held.push(HeldEntry {
                    index,
                    name: None,
                    draft: None,
                    insecure: false,
                    duplicate_of: None,
                    rejection: Some(rejection),
                    settings: None,
                });
            }
        }
    }
    (held, shown, truncated)
}

/// Whether two drafts describe the same line with the same parameters and name.
pub(crate) fn same_line(a: &qz_node::Node, b: &NodeDraft) -> bool {
    a.spec == b.spec && a.name == b.name
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_too_large_is_reported_as_such() {
        assert_eq!(reject_reason(FailureKind::TooLarge), RejectReason::TooLarge);
        assert_eq!(
            reject_reason(FailureKind::InsecureRejected),
            RejectReason::InsecureNotAllowed
        );
    }
}
