//! Public value types of the store. They are the store's own types; the service layer converts
//! them to and from the protocol types.

use std::collections::BTreeMap;
use std::fmt;

use qz_engine::time::Timestamp;
use qz_node::{NodeDraft, NodeId, NodeProfile, Origin, SubscriptionId};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::StoreError;
use crate::limits::MAX_URL_CHARS;

/// How the exit of a line is checked after connecting. Same modes and fields as the
/// protocol's `LineVerifyMode`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ExitCheckMode {
    /// Remember the first exit seen; a later change is accepted and reported (the default).
    #[default]
    Learn,
    /// The exit must be one of these IPv4 addresses or inside one of these IPv4 networks
    /// (`198.51.100.7`, `203.0.113.0/24`). IPv6 is refused: the exit check works on IPv4 only.
    Fixed {
        /// Addresses or networks, canonical text.
        exits: Vec<String>,
    },
    /// The exit must match what this domain resolves to.
    FollowDomain {
        /// Lower-case ASCII domain (internationalized names in punycode).
        domain: String,
        /// Minutes a differing exit is tolerated (1 to [`MAX_GRACE_MINUTES`]); records written
        /// before this field existed read as [`DEFAULT_GRACE_MINUTES`].
        #[serde(default = "default_grace_minutes")]
        grace_minutes: u32,
    },
}

/// Grace period of a follow-domain check when none is set, in minutes.
pub const DEFAULT_GRACE_MINUTES: u32 = qz_engine::line::DEFAULT_GRACE_MINUTES;
/// Longest grace period, in minutes (one day).
pub const MAX_GRACE_MINUTES: u32 = 1440;

fn default_grace_minutes() -> u32 {
    DEFAULT_GRACE_MINUTES
}

/// A line's exit check: the mode plus whether the server is only a relay (the protocol's
/// `LineVerification` without the display fields).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitCheckSetting {
    /// The mode.
    #[serde(flatten)]
    pub mode: ExitCheckMode,
    /// The server is only a relay: traffic must leave somewhere else, so an exit equal to a
    /// line server is reported.
    #[serde(default)]
    pub via_relay: bool,
}

impl ExitCheckSetting {
    /// The engine's view of the mode (`via_relay` maps to `LineInfo::server_is_relay`).
    pub fn to_engine(&self) -> qz_engine::ExitCheck {
        match &self.mode {
            ExitCheckMode::Learn => qz_engine::ExitCheck::Learn,
            ExitCheckMode::Fixed { exits } => qz_engine::ExitCheck::FixedIp { ips: exits.clone() },
            ExitCheckMode::FollowDomain {
                domain,
                grace_minutes,
            } => qz_engine::ExitCheck::FollowDomain {
                domain: domain.clone(),
                grace_minutes: *grace_minutes,
            },
        }
    }
}

/// Whether a stored line can be connected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LineStatus {
    /// Profile and secrets are present and fit together.
    Ready,
    /// The secrets are missing ("incomplete"): import the line again, or refresh its
    /// subscription.
    MissingSecrets,
    /// Everything stored is there, but the line asks for a user name and password the imported
    /// file did not hold: fill them in as line parameters.
    MissingLogin,
    /// Profile and secrets are present but do not fit together or break a rule. The text never
    /// contains secret values.
    Invalid(String),
}

/// One stored line, without its secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineView {
    /// Identifier (equal to `profile.id`).
    pub id: NodeId,
    /// The line without secrets: name, source and protocol parameters.
    pub profile: NodeProfile,
    /// Starred (protocol `pinned`): shown on the home page and in the tray.
    pub pinned: bool,
    /// The user renamed the line; subscription refreshes keep the name.
    pub name_edited: bool,
    /// How the exit is checked.
    pub exit_check: ExitCheckSetting,
    /// The user confirmed that this line may skip certificate verification.
    pub insecure_confirmed: bool,
    /// When the line was first added.
    pub created_at: Timestamp,
    /// Whether it can be used.
    pub status: LineStatus,
}

impl LineView {
    /// Display name.
    pub fn name(&self) -> &str {
        self.profile.name.as_str()
    }

    /// Where the line came from.
    pub fn origin(&self) -> &Origin {
        &self.profile.source.origin
    }

    /// The subscription the line belongs to, if any.
    pub fn subscription(&self) -> Option<&SubscriptionId> {
        match &self.profile.source.origin {
            Origin::Subscription { id } => Some(id),
            Origin::Manual | Origin::File => None,
        }
    }
}

/// A line to add (or to put in place of an existing one).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewLine {
    /// The parsed node.
    pub draft: NodeDraft,
    /// The user confirmed that this line may skip certificate verification. Required when
    /// the node does; ignored otherwise.
    pub insecure_confirmed: bool,
}

/// One subscription. Its URL lives in the secrets file and is not part of this view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionView {
    /// Identifier.
    pub id: SubscriptionId,
    /// Display name.
    pub name: String,
    /// Host of the URL, for display (no path, query or port); `None` when the URL is missing.
    pub host: Option<String>,
    /// Number of lines that belong to it.
    pub line_count: u32,
    /// When it was added.
    pub created_at: Timestamp,
    /// Last successful refresh.
    pub updated_at: Option<Timestamp>,
    /// The most recent refresh failed (cleared by a successful one).
    pub last_error: Option<SubscriptionFailure>,
    /// The URL is saved. When false, the subscription cannot be refreshed until the URL is
    /// entered again ([`crate::Store::set_subscription_url`]).
    pub has_url: bool,
}

/// Why a subscription refresh failed (the protocol's `SubscriptionErrorCode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionErrorCode {
    /// The download failed (no connection, timeout, TLS error).
    Network,
    /// The server answered with an error status.
    HttpStatus,
    /// The response was larger than accepted.
    TooLarge,
    /// The response contained nothing recognisable.
    Unrecognized,
}

/// The last failed refresh of a subscription (the protocol's `SubscriptionError`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionFailure {
    /// Stable code.
    pub code: SubscriptionErrorCode,
    /// When it failed.
    pub at: Timestamp,
    /// Sanitized detail (for example the HTTP status): single line, at most 256 characters,
    /// never the URL.
    #[serde(default)]
    pub detail: Option<String>,
}

/// A subscription URL. It usually embeds an access token, so it is treated as a secret:
/// zeroed on drop, redacted in `Debug`, no `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct SubscriptionUrl(Zeroizing<String>);

impl SubscriptionUrl {
    /// Validates a URL: `https://`, at most 2048 characters, no white space or control
    /// characters, no `user:password@` part, a plain host name or address.
    pub fn new(url: String) -> Result<Self, StoreError> {
        let url = SubscriptionUrl(Zeroizing::new(url));
        url.check()?;
        Ok(url)
    }

    fn check(&self) -> Result<(), StoreError> {
        let u = self.0.as_str();
        if u.chars().count() > MAX_URL_CHARS {
            return Err(StoreError::invalid("订阅地址过长"));
        }
        if u.chars().any(|c| c.is_control() || c.is_whitespace()) || u.contains('\\') {
            return Err(StoreError::invalid("订阅地址含有不允许的字符"));
        }
        let rest = match u.get(..8) {
            Some(p) if p.eq_ignore_ascii_case("https://") => u.get(8..).unwrap_or_default(),
            _ => return Err(StoreError::invalid("订阅地址必须以 https:// 开头")),
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.contains('@') {
            return Err(StoreError::invalid("订阅地址不能包含用户名或密码"));
        }
        let ok = !authority.is_empty()
            && authority.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']')
            });
        if ok {
            Ok(())
        } else {
            Err(StoreError::invalid("订阅地址的主机部分无效"))
        }
    }

    /// The URL. Callers must not log or display it.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// The host part, for display (lower case, no port).
    pub fn host(&self) -> String {
        let rest = self.0.get(8..).unwrap_or_default();
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let host = if authority.starts_with('[') {
            match authority.find(']') {
                Some(end) => authority.get(..=end).unwrap_or(authority),
                None => authority,
            }
        } else {
            authority.split(':').next().unwrap_or(authority)
        };
        host.to_ascii_lowercase()
    }
}

impl fmt::Debug for SubscriptionUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SubscriptionUrl(<redacted>)")
    }
}

/// A program pinned to one line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramLine {
    /// Program file name, such as `example.exe`.
    pub program: String,
    /// The line it uses.
    pub line_id: NodeId,
}

/// Per-program routing (the protocol's `Routing` without its revision).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Routing {
    /// Programs whose traffic always goes direct.
    #[serde(default)]
    pub direct_programs: Vec<String>,
    /// Programs whose traffic always uses one particular line.
    #[serde(default)]
    pub program_lines: Vec<ProgramLine>,
}

/// Routing with its own revision. The revision increases only when the routing content changes,
/// including the automatic removal of assignments to deleted lines; changes to lines do not
/// touch it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutingSnapshot {
    /// Revision; pass it back to [`crate::Store::set_routing`] to detect concurrent edits.
    pub revision: u64,
    /// The routing.
    pub routing: Routing,
}

/// How the service switches lines while connected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchMode {
    /// Bring up the new line before closing the old one.
    #[default]
    Hot,
    /// Restart the network core.
    Restart,
}

/// Colour theme of the interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    /// Follow Windows.
    #[default]
    System,
    /// Light.
    Light,
    /// Dark.
    Dark,
}

fn yes() -> bool {
    true
}

/// User preferences: the same fields as the protocol's `Preferences`. The troubleshooting
/// mode's end time is state, not a preference, and is kept separately
/// ([`PreferencesSnapshot::troubleshoot_until`]).
///
/// Fields this version does not know (written by a newer version with the same file format)
/// are kept in memory and written back unchanged, so a downgrade followed by an upgrade loses
/// nothing. They cannot be edited through this type; [`crate::Store::set_preferences`] always
/// keeps the stored ones.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Preferences {
    /// Colour theme.
    #[serde(default)]
    pub theme: Theme,
    /// Closing the window keeps the interface in the tray.
    #[serde(default = "yes")]
    pub close_to_tray: bool,
    /// Start the interface at sign-in.
    #[serde(default)]
    pub launch_at_login: bool,
    /// Connect with the selected line when the interface starts.
    #[serde(default)]
    pub connect_on_launch: bool,
    /// How to switch lines while connected.
    #[serde(default)]
    pub switch_mode: SwitchMode,
    /// Hide the window once a connection has been checked.
    #[serde(default)]
    pub hide_after_connect: bool,
    #[serde(flatten)]
    pub(crate) unknown: BTreeMap<String, serde_json::Value>,
}

impl Default for Preferences {
    fn default() -> Self {
        Preferences {
            theme: Theme::System,
            close_to_tray: true,
            launch_at_login: false,
            connect_on_launch: false,
            switch_mode: SwitchMode::Hot,
            hide_after_connect: false,
            unknown: BTreeMap::new(),
        }
    }
}

impl Preferences {
    /// Names of preserved fields this version does not understand.
    pub fn unknown_fields(&self) -> impl Iterator<Item = &str> {
        self.unknown.keys().map(String::as_str)
    }
}

/// Preferences with their revision (the protocol's `PreferencesView`, without the fields the
/// service fills in itself).
#[derive(Clone, Debug, PartialEq)]
pub struct PreferencesSnapshot {
    /// Increases with every saved change of the preferences or of `troubleshoot_until`; pass it
    /// back to [`crate::Store::set_preferences`] to detect concurrent edits.
    pub revision: u64,
    /// The preferences.
    pub preferences: Preferences,
    /// Troubleshooting mode is on until this time; `None` when off.
    pub troubleshoot_until: Option<Timestamp>,
}
/// The 32-byte key of the diagnostics labeler. Treated as a secret: zeroed on drop, redacted
/// in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct LabelKey(pub(crate) Zeroizing<[u8; 32]>);

impl LabelKey {
    /// The key bytes. Callers must not log them.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for LabelKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LabelKey(<redacted>)")
    }
}

/// What removing lines (directly or through a subscription) also changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Removal {
    /// Lines removed.
    pub removed_lines: Vec<NodeId>,
    /// Programs whose line assignment was removed because the line went away.
    pub cleared_programs: Vec<String>,
    /// The selected line was removed; nothing is selected now.
    pub selected_cleared: bool,
}

/// Result of replacing a subscription's lines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RefreshOutcome {
    /// Lines that were matched and did not change.
    pub unchanged: Vec<NodeId>,
    /// Lines that were matched and got new parameters or secrets (id, name edits, pin, exit
    /// check and its memory are kept).
    pub updated: Vec<NodeId>,
    /// New lines.
    pub added: Vec<NodeId>,
    /// Lines that are no longer in the subscription and what their removal changed.
    pub removal: Removal,
}

/// Settings of one line to change in one go ([`crate::Store::set_line_settings`]); `None`
/// leaves that setting as it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LineSettings {
    /// Star or unstar.
    pub pinned: Option<bool>,
    /// Rename (cleaned as [`crate::Store::rename_line`] does; refreshes keep it).
    pub name: Option<String>,
    /// How the exit is checked (as [`crate::Store::set_exit_check`]).
    pub exit_check: Option<ExitCheckSetting>,
}
