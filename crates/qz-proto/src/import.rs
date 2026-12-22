//! Importing lines in two steps: preview, then confirm.
//!
//! 1. `preview_import { source }`: the interface hands over pasted text, file content or a
//!    subscription URL, once. The service parses it (downloading a subscription first), keeps
//!    the parsed result in memory under a [`PreviewId`] and answers with one [`PreviewEntry`]
//!    per entry. Nothing is saved yet. Previews expire (`expires_at`); confirming an expired one
//!    fails with `not_found`.
//! 2. `confirm_import { preview_id, accept, allow_insecure }`: the service saves the accepted
//!    entries. An entry that turns certificate verification off is only saved when its index is
//!    also in `allow_insecure`; otherwise it is reported as failed with `insecure_not_allowed`.
//!
//! The secret material (links with passwords, files with private keys, subscription URLs with
//! tokens) travels only in step 1, as [`SecretText`].

use serde::{Deserialize, Serialize};

use crate::ids::{LineId, PreviewId, SecretText, SubscriptionId, Timestamp};
use crate::limits::{
    MAX_FILE_NAME_CHARS, MAX_IMPORT_TEXT_BYTES, MAX_IMPORT_WARNINGS, MAX_NAME_CHARS,
    MAX_NOTE_CHARS, MAX_PREVIEW_ENTRIES, MAX_SHORT_CHARS, MAX_URL_CHARS,
};
use crate::lines::{LineKind, LineVerifyMode};
use crate::validate::{
    Problem, TextRule, Validate, ValidationError, check_chars, list, nested, opt_nested, opt_text,
    text, unique,
};

/// What the user handed over for import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ImportSource {
    /// Pasted text: share links, a base64 subscription body, a WireGuard `.conf`, and so on.
    Text {
        /// The text.
        text: SecretText,
    },
    /// The content of a file the user picked. The interface reads the file; the service never
    /// opens paths given by the interface.
    File {
        /// File name without directories, used to guess the format and as a default name.
        file_name: String,
        /// File content as UTF-8 text.
        content: SecretText,
    },
    /// A subscription URL. The service downloads it now and keeps it updated after confirming.
    Subscription {
        /// `https://` URL; usually contains an access token, which must sit in the path or the
        /// query. `http://` and `user:password@host` forms are refused with `unsafe_url`: the
        /// first sends the token in clear text, the second puts credentials where logs and
        /// proxies record them.
        url: SecretText,
        /// Optional display name for the subscription.
        name: Option<String>,
    },
}

impl ImportSource {
    /// Which kind of source this is.
    #[must_use]
    pub fn kind(&self) -> ImportSourceKind {
        match self {
            Self::Text { .. } => ImportSourceKind::Text,
            Self::File { .. } => ImportSourceKind::File,
            Self::Subscription { .. } => ImportSourceKind::Subscription,
        }
    }
}

/// Kind of an [`ImportSource`], without its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ImportSourceKind {
    /// Pasted text.
    Text,
    /// File content.
    File,
    /// Subscription URL.
    Subscription,
}

fn check_import_text(field: &str, value: &SecretText) -> Result<(), ValidationError> {
    if value.len() > MAX_IMPORT_TEXT_BYTES {
        return Err(ValidationError::new(Problem::ImportTooLarge {
            max: MAX_IMPORT_TEXT_BYTES,
            actual: value.len(),
        })
        .at(field));
    }
    if value.expose().trim().is_empty() {
        return Err(ValidationError::new(Problem::EmptyImport).at(field));
    }
    // Deliberately no "looks like a core configuration" check: importing nodes from a
    // sing-box JSON file is supported. The service only takes allow-listed node fields from
    // it and never runs or forwards the document.
    check_chars(value.expose(), true).map_err(|e| e.at(field))
}

fn check_url(field: &str, value: &SecretText) -> Result<(), ValidationError> {
    let url = value.expose();
    let chars = url.chars().count();
    if chars > MAX_URL_CHARS {
        return Err(ValidationError::new(Problem::TooLong {
            max: MAX_URL_CHARS,
            actual: chars,
        })
        .at(field));
    }
    check_chars(url, false).map_err(|e| e.at(field))?;
    let fail = |problem| Err(ValidationError::new(problem).at(field));
    if url.chars().any(char::is_whitespace) || url.contains('\\') {
        return fail(Problem::UnsupportedUrl);
    }
    let has_scheme = |scheme: &str| {
        url.get(..scheme.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
    };
    let rest = if has_scheme("https://") {
        url.get("https://".len()..).unwrap_or_default()
    } else if has_scheme("http://") {
        return fail(Problem::InsecureUrl);
    } else {
        return fail(Problem::UnsupportedUrl);
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return fail(Problem::UrlCredentials);
    }
    let authority_ok = !authority.is_empty()
        && authority.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']')
        });
    if authority_ok {
        Ok(())
    } else {
        fail(Problem::UnsupportedUrl)
    }
}

impl Validate for ImportSource {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Text { text } => check_import_text("text", text),
            Self::File { file_name, content } => {
                text(
                    "file_name",
                    file_name,
                    TextRule::required(MAX_FILE_NAME_CHARS),
                )?;
                if file_name.contains(['/', '\\', ':']) {
                    return Err(ValidationError::new(Problem::Invalid(
                        "file name must not contain directories",
                    ))
                    .at("file_name"));
                }
                check_import_text("content", content)
            }
            Self::Subscription { url, name } => {
                check_url("url", url)?;
                opt_text("name", name.as_ref(), TextRule::required(MAX_NAME_CHARS))
            }
        }
    }
}

/// Format the service recognised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ImportFormat {
    /// Share links (`ss://`, `vless://`, `hysteria2://` and so on).
    ShareLinks,
    /// A sing-box JSON document (only its outbounds and endpoints are read).
    SingBoxJson,
    /// A SIP008 JSON document.
    Sip008Json,
    /// A Clash or mihomo YAML document (only its proxies are read).
    ClashYaml,
    /// A WireGuard `.conf` file.
    WireguardConf,
    /// An OpenVPN `.ovpn` file.
    OpenvpnConf,
    /// Qingzhou's own line text (JSON with `"format": "qingzhou-lines"`): each line with its
    /// settings (see the crate README, "轻舟线路文本").
    QingzhouLines,
}

/// Something worth pointing out about an importable entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ImportWarningCode {
    /// Certificate verification is off for this entry; it needs the user's confirmation.
    InsecureTls,
    /// A field Qingzhou does not use was dropped.
    DroppedField,
    /// A routing field (detour, bind interface and the like) was dropped.
    DroppedRoutingField,
    /// A value was replaced by a supported one.
    ValueReplaced,
    /// An internationalized server name was converted to punycode.
    Punycode,
    /// Control or invisible characters were removed from the name.
    NameCleaned,
    /// The name was shortened.
    NameTruncated,
    /// The entry had no name; one was generated.
    NameGenerated,
    /// The server is on a private network.
    PrivateServer,
    /// A certificate pin could not be converted and was dropped.
    PinNotConvertible,
    /// The server asks for a user name and password the file does not hold: fill them in as line
    /// parameters before connecting.
    LoginMissing,
    /// The file does not ask to check that the peer's certificate is a server certificate.
    ServerRoleUnchecked,
}

/// A warning about an importable entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ImportWarning {
    /// Stable code.
    pub code: ImportWarningCode,
    /// The service's own sentence for the user, complete and ending in a full stop (for
    /// example "轻舟用不上“foo”这一项，没有带进来。"); at most [`MAX_NOTE_CHARS`] characters.
    /// Earlier services put only a field name here.
    pub note: Option<String>,
}

impl Validate for ImportWarning {
    fn validate(&self) -> Result<(), ValidationError> {
        opt_text(
            "note",
            self.note.as_ref(),
            TextRule::required(MAX_NOTE_CHARS),
        )
    }
}

/// Why an entry is not imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    /// The format was not recognised.
    UnknownFormat,
    /// The content is not UTF-8 text.
    NotText,
    /// The text is a subscription URL: add it as a subscription instead.
    SubscriptionAddress,
    /// The entry is syntactically broken.
    Malformed,
    /// The protocol is not supported (for example ShadowsocksR).
    UnsupportedProtocol,
    /// The protocol is supported but a feature the entry needs is not.
    UnsupportedFeature,
    /// A required field (server, port, credential) is missing.
    MissingField,
    /// A field has an invalid value.
    InvalidField,
    /// The server is a loopback, reserved or otherwise refused address.
    ServerRejected,
    /// The same node appears earlier in the source.
    Duplicate,
    /// The entry is larger than a single line may be, so it was skipped.
    TooLarge,
    /// Certificate verification is off and the user did not agree (confirm step only).
    InsecureNotAllowed,
    /// The line limit was reached (confirm step only).
    TooMany,
}

/// A rejected entry: stable reason plus the service's explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ImportRejection {
    /// Stable reason.
    pub reason: RejectReason,
    /// Explanation for the user, never containing secrets.
    pub message: String,
}

impl Validate for ImportRejection {
    fn validate(&self) -> Result<(), ValidationError> {
        text(
            "message",
            &self.message,
            TextRule::required(MAX_SHORT_CHARS),
        )
    }
}

/// One entry of an import preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct PreviewEntry {
    /// Position in the source, counting from zero; used to refer to the entry when confirming.
    pub index: u32,
    /// Name, when one could be read.
    pub name: Option<String>,
    /// Protocol family, when it could be recognised.
    pub kind: Option<LineKind>,
    /// Scheme or format found for an unsupported entry, such as `ssr`.
    pub detected: Option<String>,
    /// Server as displayed, when it could be read.
    pub server: Option<String>,
    /// Certificate verification is off for this entry: it is only imported when the user
    /// confirms it in `allow_insecure`.
    pub insecure_tls: bool,
    /// An existing line with the same protocol, server, port and transport; confirming updates
    /// that line instead of adding a new one.
    pub duplicate_of: Option<LineId>,
    /// Warnings about the entry.
    pub warnings: Vec<ImportWarning>,
    /// Present when the entry cannot be imported.
    pub rejection: Option<ImportRejection>,
    /// Settings the source gives for this line (only Qingzhou's own line text carries them);
    /// they are applied when the import is confirmed.
    #[serde(default)]
    pub settings: Option<ImportedSettings>,
}

/// Settings of one line carried by Qingzhou's own line text. Absent fields keep the defaults
/// (an updated line keeps its current value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ImportedSettings {
    /// How the exit is checked.
    pub verification: Option<LineVerifyMode>,
    /// The server is only a relay.
    pub via_relay: Option<bool>,
    /// Starred.
    pub pinned: Option<bool>,
}

impl Validate for ImportedSettings {
    fn validate(&self) -> Result<(), ValidationError> {
        opt_nested("verification", self.verification.as_ref())
    }
}

impl Validate for PreviewEntry {
    fn validate(&self) -> Result<(), ValidationError> {
        opt_text(
            "name",
            self.name.as_ref(),
            TextRule::required(MAX_NAME_CHARS),
        )?;
        opt_text(
            "detected",
            self.detected.as_ref(),
            TextRule::required(MAX_NOTE_CHARS),
        )?;
        opt_text(
            "server",
            self.server.as_ref(),
            TextRule::required(MAX_SHORT_CHARS),
        )?;
        opt_nested("duplicate_of", self.duplicate_of.as_ref())?;
        list("warnings", &self.warnings, MAX_IMPORT_WARNINGS)?;
        opt_nested("rejection", self.rejection.as_ref())?;
        opt_nested("settings", self.settings.as_ref())
    }
}

/// The result of `preview_import`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ImportPreview {
    /// Handle for `confirm_import`.
    pub preview_id: PreviewId,
    /// When the preview is dropped by the service.
    pub expires_at: Timestamp,
    /// What kind of source was given.
    pub source: ImportSourceKind,
    /// Format recognised, absent when nothing was.
    pub format: Option<ImportFormat>,
    /// The whole content was base64 (a typical subscription body).
    pub base64_wrapped: bool,
    /// Suggested name for a new subscription (subscription sources only).
    pub group_name: Option<String>,
    /// Entries in source order, indices strictly increasing.
    pub entries: Vec<PreviewEntry>,
    /// The source had more entries than [`MAX_PREVIEW_ENTRIES`]; the rest were dropped.
    pub truncated: bool,
}

impl Validate for ImportPreview {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("preview_id", &self.preview_id)?;
        nested("expires_at", &self.expires_at)?;
        opt_text(
            "group_name",
            self.group_name.as_ref(),
            TextRule::required(MAX_NAME_CHARS),
        )?;
        if self.group_name.is_some() && self.source != ImportSourceKind::Subscription {
            return Err(ValidationError::new(Problem::Invalid(
                "only subscriptions have a group name",
            ))
            .at("group_name"));
        }
        list("entries", &self.entries, MAX_PREVIEW_ENTRIES)?;
        let increasing = self.entries.windows(2).all(|pair| match pair {
            [a, b] => a.index < b.index,
            _ => true,
        });
        if !increasing {
            return Err(
                ValidationError::new(Problem::Invalid("entries must be in source order"))
                    .at("entries"),
            );
        }
        if let Some(last) = self.entries.last()
            && last.index as usize >= MAX_PREVIEW_ENTRIES
        {
            return Err(ValidationError::new(Problem::OutOfRange).at("entries"));
        }
        Ok(())
    }
}

fn indices(field: &str, values: &[u32]) -> Result<(), ValidationError> {
    if values.len() > MAX_PREVIEW_ENTRIES {
        return Err(ValidationError::new(Problem::TooMany {
            max: MAX_PREVIEW_ENTRIES,
            actual: values.len(),
        })
        .at(field));
    }
    for (index, value) in values.iter().enumerate() {
        if *value as usize >= MAX_PREVIEW_ENTRIES {
            return Err(ValidationError::new(Problem::OutOfRange)
                .at_index(index)
                .at(field));
        }
    }
    unique(field, values.iter())
}

/// The arguments of `confirm_import`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ImportConfirmation {
    /// The preview to confirm.
    pub preview_id: PreviewId,
    /// Indices of the entries to import.
    pub accept: Vec<u32>,
    /// Indices of entries whose certificate warning the user accepted; each must also be in
    /// `accept`.
    pub allow_insecure: Vec<u32>,
    /// Name for a new subscription (subscription sources only); the suggested one when absent.
    pub group_name: Option<String>,
}

impl Validate for ImportConfirmation {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("preview_id", &self.preview_id)?;
        indices("accept", &self.accept)?;
        indices("allow_insecure", &self.allow_insecure)?;
        if let Some(position) = self
            .allow_insecure
            .iter()
            .position(|i| !self.accept.contains(i))
        {
            return Err(ValidationError::new(Problem::Invalid(
                "every allowed entry must also be accepted",
            ))
            .at_index(position)
            .at("allow_insecure"));
        }
        opt_text(
            "group_name",
            self.group_name.as_ref(),
            TextRule::required(MAX_NAME_CHARS),
        )
    }
}

/// An accepted entry that was not imported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ImportFailure {
    /// Index of the entry in the preview.
    pub index: u32,
    /// Name of the entry, when known.
    pub name: Option<String>,
    /// Why it was not imported.
    pub rejection: ImportRejection,
}

impl Validate for ImportFailure {
    fn validate(&self) -> Result<(), ValidationError> {
        opt_text(
            "name",
            self.name.as_ref(),
            TextRule::required(MAX_NAME_CHARS),
        )?;
        nested("rejection", &self.rejection)
    }
}

/// The result of `confirm_import`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ImportResult {
    /// Lines added, in source order.
    pub added: Vec<LineId>,
    /// Existing lines updated.
    pub updated: Vec<LineId>,
    /// Accepted entries that were already present unchanged.
    pub unchanged: u32,
    /// Accepted entries that were not imported.
    pub failed: Vec<ImportFailure>,
    /// The subscription created or updated (subscription sources only).
    pub subscription_id: Option<SubscriptionId>,
}

impl Validate for ImportResult {
    fn validate(&self) -> Result<(), ValidationError> {
        list("added", &self.added, crate::limits::MAX_LINES)?;
        list("updated", &self.updated, crate::limits::MAX_LINES)?;
        unique("added", self.added.iter().chain(self.updated.iter()))?;
        list("failed", &self.failed, MAX_PREVIEW_ENTRIES)?;
        unique("failed", self.failed.iter().map(|f| f.index))?;
        opt_nested("subscription_id", self.subscription_id.as_ref())
    }
}
