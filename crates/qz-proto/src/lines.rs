//! Lines (user-imported nodes), subscriptions and per-line exit verification settings.
//!
//! The interface only ever sees display fields. Server addresses arrive as ready-made display
//! text, credentials as a "saved" flag, subscriptions by their host only; the full node
//! parameters and subscription URLs stay inside the service.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::ids::{LineId, SubscriptionId, Timestamp};
use crate::limits::{
    MAX_ADDRESS_CHARS, MAX_DOMAIN_CHARS, MAX_LABEL_CHARS, MAX_LINES, MAX_NAME_CHARS,
    MAX_SHORT_CHARS, MAX_SUBSCRIPTIONS, MAX_TEXT_CHARS, MAX_VERIFY_EXITS,
};
use crate::status::{FindingCode, Verdict};
use crate::validate::{
    Problem, TextRule, Validate, ValidationError, list, nested, opt_nested, opt_text, text, unique,
};

/// Protocol family of a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum LineKind {
    /// Shadowsocks (AEAD and 2022 ciphers).
    Shadowsocks,
    /// ShadowTLS v3 wrapping Shadowsocks.
    Shadowtls,
    /// VMess.
    Vmess,
    /// VLESS, including REALITY.
    Vless,
    /// Trojan.
    Trojan,
    /// AnyTLS.
    Anytls,
    /// Hysteria 2.
    Hysteria2,
    /// TUIC v5.
    Tuic,
    /// WireGuard.
    Wireguard,
    /// OpenVPN.
    Openvpn,
}

/// Where a line came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LineSource {
    /// Pasted or imported from a file.
    Manual,
    /// Kept up to date by a subscription.
    Subscription {
        /// The subscription.
        subscription_id: SubscriptionId,
    },
}

/// How the exit of a line is checked after connecting.
///
/// Whatever the mode, the service always checks for leaks of the real address, DNS bypass,
/// domain-based mismatches and broken mainland splitting; the mode only decides what the exit
/// address is compared with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LineVerifyMode {
    /// Default. Remember the exit seen by the first check after connecting. A later change is
    /// accepted automatically and reported as information (`exit_ip_changed`), not as a fault.
    Learn,
    /// The exit must be one of these IPv4 addresses or inside one of these IPv4 networks.
    Fixed {
        /// IPv4 addresses or networks, such as `198.51.100.7` or `198.51.100.0/24`.
        exits: Vec<String>,
    },
    /// The exit must match what this domain currently resolves to (for example a dynamic DNS
    /// name pointing at a home connection).
    FollowDomain {
        /// The domain, in ASCII (internationalized names in punycode).
        domain: String,
        /// Minutes an exit that differs from what the domain resolves to is tolerated before it
        /// counts as a mismatch (the domain may just have moved). 1 to [`MAX_GRACE_MINUTES`];
        /// absent means [`DEFAULT_GRACE_MINUTES`]. The service always fills it in its answers.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(test, ts(optional))]
        grace_minutes: Option<u32>,
    },
}

/// Default grace period of [`LineVerifyMode::FollowDomain`], in minutes.
pub const DEFAULT_GRACE_MINUTES: u32 = 10;
/// Longest grace period of [`LineVerifyMode::FollowDomain`]: one day. (Earlier versions took any
/// value and treated anything below 1 as 1.)
pub const MAX_GRACE_MINUTES: u32 = 1440;

/// Checks `a.b.c.d` or `a.b.c.d/n` text. The exit check works on IPv4 only.
fn check_address(value: &str) -> Result<(), ValidationError> {
    if value.len() > MAX_ADDRESS_CHARS {
        return Err(ValidationError::new(Problem::TooLong {
            max: MAX_ADDRESS_CHARS,
            actual: value.chars().count(),
        }));
    }
    let (addr, prefix) = match value.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (value, None),
    };
    if addr.parse::<Ipv4Addr>().is_err() {
        return Err(ValidationError::new(Problem::InvalidAddress));
    }
    if let Some(prefix) = prefix {
        let canonical = !prefix.is_empty()
            && prefix.bytes().all(|b| b.is_ascii_digit())
            && (prefix == "0" || !prefix.starts_with('0'));
        match prefix.parse::<u8>() {
            Ok(bits) if canonical && bits <= 32 => {}
            _ => return Err(ValidationError::new(Problem::InvalidAddress)),
        }
    }
    Ok(())
}

/// Checks a domain name: ASCII labels of letters, digits and hyphens, at least two labels,
/// no trailing dot, and a top-level label that is not all digits (so it is not an address).
fn check_domain(value: &str) -> Result<(), ValidationError> {
    if value.len() > MAX_DOMAIN_CHARS {
        return Err(ValidationError::new(Problem::TooLong {
            max: MAX_DOMAIN_CHARS,
            actual: value.chars().count(),
        }));
    }
    let labels: Vec<&str> = value.split('.').collect();
    let label_ok = |label: &&str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let tld_ok = labels
        .last()
        .is_some_and(|tld| !tld.bytes().all(|b| b.is_ascii_digit()));
    if labels.len() >= 2 && labels.iter().all(label_ok) && tld_ok {
        Ok(())
    } else {
        Err(ValidationError::new(Problem::InvalidDomain))
    }
}

impl Validate for LineVerifyMode {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Self::Learn => Ok(()),
            Self::Fixed { exits } => {
                if exits.is_empty() {
                    return Err(ValidationError::new(Problem::Empty).at("exits"));
                }
                if exits.len() > MAX_VERIFY_EXITS {
                    return Err(ValidationError::new(Problem::TooMany {
                        max: MAX_VERIFY_EXITS,
                        actual: exits.len(),
                    })
                    .at("exits"));
                }
                for (index, exit) in exits.iter().enumerate() {
                    check_address(exit).map_err(|e| e.at_index(index).at("exits"))?;
                }
                unique("exits", exits.iter())
            }
            Self::FollowDomain {
                domain,
                grace_minutes,
            } => {
                check_domain(domain).map_err(|e| e.at("domain"))?;
                match grace_minutes {
                    Some(m) => crate::validate::range("grace_minutes", *m, 1, MAX_GRACE_MINUTES),
                    None => Ok(()),
                }
            }
        }
    }
}

/// How a line's exit is checked, as shown in the line list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct LineVerification {
    /// The mode.
    pub mode: LineVerifyMode,
    /// The line's server is only a relay and the exit is elsewhere: an exit address equal to
    /// any line's server address is then reported as `exit_via_relay` (danger).
    pub via_relay: bool,
    /// The exit remembered for this line: in `learn` mode the recorded exit, in
    /// `follow_domain` mode the last exit that matched the domain. Absent until known.
    pub remembered_exit: Option<String>,
    /// When `remembered_exit` was recorded or last confirmed.
    pub remembered_at: Option<Timestamp>,
}

impl Validate for LineVerification {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("mode", &self.mode)?;
        if let Some(exit) = &self.remembered_exit {
            check_address(exit).map_err(|e| e.at("remembered_exit"))?;
        }
        if matches!(self.mode, LineVerifyMode::Fixed { .. }) && self.remembered_exit.is_some() {
            return Err(ValidationError::new(Problem::Invalid(
                "fixed mode does not remember an exit",
            ))
            .at("remembered_exit"));
        }
        opt_nested("remembered_at", self.remembered_at.as_ref())
    }
}

/// Summary of the most recent exit check made through a line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct LineCheck {
    /// When the check ran.
    pub at: Timestamp,
    /// Overall result.
    pub verdict: Verdict,
    /// The finding the headline would show (warning or worse), if any.
    pub worst: Option<FindingCode>,
    /// Exit address seen, if any; masked when it was the real address.
    pub exit_ip: Option<String>,
}

impl Validate for LineCheck {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("at", &self.at)?;
        opt_text(
            "exit_ip",
            self.exit_ip.as_ref(),
            TextRule::required(MAX_ADDRESS_CHARS),
        )
    }
}

/// Why a line cannot be used right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum UnusableReason {
    /// The credentials for this line are missing (for example they could not be decrypted).
    MissingSecret,
    /// The server asks for a user name and password that are not filled in yet (an OpenVPN
    /// configuration file only says that they are needed).
    MissingLogin,
    /// The saved parameters are no longer valid for this version.
    InvalidParameters,
}

/// One line as shown in lists. Contains no credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct LineSummary {
    /// Stable identifier.
    pub id: LineId,
    /// Display name.
    pub name: String,
    /// Protocol family.
    pub kind: LineKind,
    /// Transport or security layer worth showing, such as `reality`, `ws` or `grpc`.
    pub transport: Option<String>,
    /// Server as displayed, for example `203.0.113.10:443`.
    pub server: String,
    /// Where it came from.
    pub source: LineSource,
    /// Starred: shown on the home page and in the tray.
    pub pinned: bool,
    /// Whether the line can be connected right now.
    pub usable: bool,
    /// Why not, when `usable` is false.
    pub unusable_reason: Option<UnusableReason>,
    /// Whether the credentials for this line are saved.
    pub has_secret: bool,
    /// Certificate verification is turned off for this line (the user confirmed it at import);
    /// the interface marks such lines.
    pub insecure_tls: bool,
    /// How the exit is checked.
    pub verification: LineVerification,
    /// Most recent exit check through this line.
    pub last_check: Option<LineCheck>,
}

impl Validate for LineSummary {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("id", &self.id)?;
        text("name", &self.name, TextRule::required(MAX_NAME_CHARS))?;
        if let Some(transport) = &self.transport {
            let ok = !transport.is_empty()
                && transport.len() <= MAX_LABEL_CHARS
                && transport
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !ok {
                return Err(ValidationError::new(Problem::Invalid(
                    "expected a short lowercase label",
                ))
                .at("transport"));
            }
        }
        text("server", &self.server, TextRule::required(MAX_SHORT_CHARS))?;
        if let LineSource::Subscription { subscription_id } = &self.source {
            nested("source.subscription_id", subscription_id)?;
        }
        if self.usable == self.unusable_reason.is_some() {
            return Err(ValidationError::new(Problem::Invalid(
                "an unusable line needs a reason, a usable one none",
            ))
            .at("unusable_reason"));
        }
        nested("verification", &self.verification)?;
        opt_nested("last_check", self.last_check.as_ref())
    }
}

/// Why the last subscription update failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionErrorCode {
    /// The download failed (no connection, timeout, TLS error).
    Network,
    /// The server answered with an error status.
    HttpStatus,
    /// The response was larger than the service accepts.
    TooLarge,
    /// The response contained nothing recognisable.
    Unrecognized,
}

/// The last failed subscription update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct SubscriptionError {
    /// Stable code.
    pub code: SubscriptionErrorCode,
    /// When it failed.
    pub at: Timestamp,
    /// Sanitized detail (for example the HTTP status), never the URL.
    pub detail: Option<String>,
}

impl Validate for SubscriptionError {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("at", &self.at)?;
        opt_text(
            "detail",
            self.detail.as_ref(),
            TextRule::required(MAX_TEXT_CHARS),
        )
    }
}

/// One subscription (a group of lines). The URL is never sent back: it usually embeds an access
/// token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct SubscriptionSummary {
    /// Stable identifier.
    pub id: SubscriptionId,
    /// Display name.
    pub name: String,
    /// Host of the subscription URL, for display only, such as `sub.example.com`.
    pub host: String,
    /// Number of lines that came from it.
    pub line_count: u32,
    /// Last successful update.
    pub updated_at: Option<Timestamp>,
    /// An update is running now.
    pub updating: bool,
    /// The most recent update failed.
    pub last_error: Option<SubscriptionError>,
}

impl Validate for SubscriptionSummary {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("id", &self.id)?;
        text("name", &self.name, TextRule::required(MAX_NAME_CHARS))?;
        text("host", &self.host, TextRule::required(MAX_SHORT_CHARS))?;
        crate::validate::range("line_count", self.line_count, 0, MAX_LINES as u32)?;
        opt_nested("updated_at", self.updated_at.as_ref())?;
        opt_nested("last_error", self.last_error.as_ref())
    }
}

/// All lines and subscriptions, in the user's order. Lines without a subscription form the
/// manual group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct LineList {
    /// Increases with every change; lets the interface drop stale copies.
    pub revision: u64,
    /// The line used for the next connection (or the current one).
    pub selected: Option<LineId>,
    /// Lines in display order.
    pub lines: Vec<LineSummary>,
    /// Subscriptions in display order.
    pub subscriptions: Vec<SubscriptionSummary>,
}

impl Validate for LineList {
    fn validate(&self) -> Result<(), ValidationError> {
        list("lines", &self.lines, MAX_LINES)?;
        list("subscriptions", &self.subscriptions, MAX_SUBSCRIPTIONS)?;
        unique("lines", self.lines.iter().map(|l| &l.id))?;
        unique("subscriptions", self.subscriptions.iter().map(|s| &s.id))?;
        if let Some(selected) = &self.selected {
            nested("selected", selected)?;
            if !self.lines.iter().any(|l| &l.id == selected) {
                return Err(ValidationError::new(Problem::DanglingReference).at("selected"));
            }
        }
        for (index, line) in self.lines.iter().enumerate() {
            if let LineSource::Subscription { subscription_id } = &line.source
                && !self.subscriptions.iter().any(|s| &s.id == subscription_id)
            {
                return Err(ValidationError::new(Problem::DanglingReference)
                    .at("source.subscription_id")
                    .at_index(index)
                    .at("lines"));
            }
        }
        Ok(())
    }
}

/// Text rule for a line name given by the user (rename).
pub(crate) const LINE_NAME: TextRule = TextRule::required(MAX_NAME_CHARS);
