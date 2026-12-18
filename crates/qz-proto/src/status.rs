//! The status snapshot: structured connection state, rendered into words by the interface.
//!
//! The service sends facts (stage, lines, check results as codes with their parameters, times),
//! never sentences; the interface turns them into text. The only user-facing sentences the
//! service writes are in events: activity entries and alerts.
//!
//! The machine's real public address never travels in full: wherever it would appear (the
//! address seen by mainland sites, or an exit address that turned out to be the real one), the
//! service sends the masked form produced by [`mask_ip`].

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::ids::{LineId, Timestamp};
use crate::limits::{
    MAX_ADDRESS_CHARS, MAX_FINDINGS, MAX_NAME_CHARS, MAX_NOTICES, MAX_PROCESS_PATH_CHARS,
    MAX_PROGRAM_CHARS, MAX_TEXT_CHARS, MAX_VERIFY_EXITS,
};
use crate::validate::{
    Problem, TextRule, Validate, ValidationError, list, nested, opt_nested, opt_text, text, unique,
};

/// Connection stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Not connected.
    Idle,
    /// Connecting.
    Starting,
    /// Connected (a check may still be running).
    Connected,
    /// Moving to another line while connected.
    Switching,
    /// The network core exited unexpectedly; traffic uses the real address until it is back.
    Restarting,
    /// Disconnecting.
    Stopping,
    /// The last attempt did not complete; see [`StatusSnapshot::failure`].
    Failed,
}

/// Traffic-light health, as the service judges it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum Health {
    /// Not connected.
    Gray,
    /// Connected and checked.
    Green,
    /// Working, or connected with warnings.
    Yellow,
    /// Traffic may be leaking.
    Red,
}

/// How lines are swapped while connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SwitchMode {
    /// Every usable line is loaded; switching never leaves the tunnel (traffic pauses).
    Seamless,
    /// Only the chosen line is loaded; switching restarts the core and may use the real address
    /// for a few seconds.
    Restart,
}

/// Severity of a finding or of a whole verification, in increasing order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Fine.
    Ok,
    /// Worth knowing, not a fault.
    Info,
    /// Needs attention.
    Warning,
    /// Traffic may not be protected.
    Danger,
}

/// Conclusion codes of the exit check. Their parameters are the fields of [`Verification`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum FindingCode {
    /// The exit is the expected one (`exit_ip`, `expected_ips`).
    ExitOk,
    /// Learn mode, first check: the exit (`exit_ip`) was recorded as this line's exit.
    ExitLearned,
    /// Follow-domain mode: the exit is the local network itself (`exit_ip`).
    Colocated,
    /// Learn mode: the exit (`exit_ip`) differs from the recorded one (`expected_ips`). The
    /// service has already recorded the new one; this is information, not a fault.
    ExitIpChanged,
    /// The exit is the real address (`exit_ip` holds its masked form).
    ExitLeak,
    /// A line declared as a relay left through a line's server (`exit_ip`).
    ExitViaRelay,
    /// The exit (`exit_ip`) is not the expected one (`expected_ips`).
    ExitMismatch,
    /// Visiting by domain leaves through another exit (`domain_exit_ip`).
    DomainExitMismatch,
    /// The exit probe has failed for several minutes.
    ExitUnreachable,
    /// The exit probe failed this round.
    ExitProbeFailed,
    /// Mainland sites could not be reached this round.
    ChinaUnreachable,
    /// Mainland traffic goes through the line.
    SplitBroken,
    /// System DNS bypasses the tunnel.
    DnsBypass,
    /// Follow-domain mode: the domain disagrees with the exit, within the grace period.
    DdnsChanging,
    /// Follow-domain mode: the domain could not be resolved.
    DdnsUnverified,
    /// Learn mode: the exit cannot be confirmed because the real address is unknown.
    ExitUnverified,
    /// The domain exit probe failed this round.
    DomainProbeFailed,
    /// The system DNS probe got no answer this round.
    DnsProbeFailed,
}

/// One conclusion of a verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Finding {
    /// Conclusion.
    pub code: FindingCode,
    /// Severity.
    pub verdict: Verdict,
}

/// Masks an IP address for display: `198.51.100.7` becomes `198.51.x.x`, `2001:db8::7` becomes
/// `2001:db8:x::`. Returns `None` when `ip` is not an address.
#[must_use]
pub fn mask_ip(ip: &str) -> Option<String> {
    match ip.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            Some(format!("{a}.{b}.x.x"))
        }
        IpAddr::V6(v6) => {
            let [a, b, ..] = v6.segments();
            Some(format!("{a:x}:{b:x}:x::"))
        }
    }
}

/// Whether `value` has exactly the shape [`mask_ip`] produces.
#[must_use]
pub fn is_masked_ip(value: &str) -> bool {
    if let Some(head) = value.strip_suffix(".x.x") {
        let parts: Vec<&str> = head.split('.').collect();
        return parts.len() == 2
            && parts
                .iter()
                .all(|p| p.parse::<u8>().is_ok_and(|n| n.to_string() == *p));
    }
    if let Some(head) = value.strip_suffix(":x::") {
        let parts: Vec<&str> = head.split(':').collect();
        return parts.len() == 2
            && parts.iter().all(|p| {
                (1..=4).contains(&p.len())
                    && p.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    && (p.len() == 1 || !p.starts_with('0'))
            });
    }
    false
}

/// An address field: a plain IP address or a masked one.
fn address(field: &str, value: &str) -> Result<(), ValidationError> {
    text(field, value, TextRule::required(MAX_ADDRESS_CHARS))?;
    if value.parse::<IpAddr>().is_ok() || is_masked_ip(value) {
        Ok(())
    } else {
        Err(ValidationError::new(Problem::InvalidAddress).at(field))
    }
}

fn opt_address(field: &str, value: Option<&String>) -> Result<(), ValidationError> {
    value.map_or(Ok(()), |v| address(field, v))
}

/// The latest exit check of the line in use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Verification {
    /// The line that was checked.
    pub line_id: LineId,
    /// When the check finished.
    pub checked_at: Timestamp,
    /// Highest verdict among the findings (`ok` when there are none).
    pub overall: Verdict,
    /// Exit seen for overseas traffic; the masked form when it is the real address.
    pub exit_ip: Option<String>,
    /// Exit seen when visiting by domain, when it differs from `exit_ip`; the masked form when
    /// it is the real address.
    pub domain_exit_ip: Option<String>,
    /// The machine's real public address as seen by a mainland site, masked.
    pub real_ip_masked: Option<String>,
    /// What the exit was compared with: fixed entries (addresses or networks), the followed
    /// domain's answer, or the previously recorded exit.
    pub expected_ips: Vec<String>,
    /// True: system DNS went through the tunnel. False: another resolver answered. Absent: no
    /// answer this round.
    pub dns_through_tunnel: Option<bool>,
    /// Mainland sites answered.
    pub china_reachable: bool,
    /// Conclusions, each code at most once.
    pub findings: Vec<Finding>,
}

impl Verification {
    /// Whether a finding with this code is present.
    #[must_use]
    pub fn has(&self, code: FindingCode) -> bool {
        self.findings.iter().any(|f| f.code == code)
    }
}

impl Validate for Verification {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("line_id", &self.line_id)?;
        nested("checked_at", &self.checked_at)?;
        opt_address("exit_ip", self.exit_ip.as_ref())?;
        opt_address("domain_exit_ip", self.domain_exit_ip.as_ref())?;
        if let Some(real) = &self.real_ip_masked
            && !is_masked_ip(real)
        {
            return Err(
                ValidationError::new(Problem::Invalid("the real address must be masked"))
                    .at("real_ip_masked"),
            );
        }
        if self.expected_ips.len() > MAX_VERIFY_EXITS {
            return Err(ValidationError::new(Problem::TooMany {
                max: MAX_VERIFY_EXITS,
                actual: self.expected_ips.len(),
            })
            .at("expected_ips"));
        }
        for (index, ip) in self.expected_ips.iter().enumerate() {
            text("", ip, TextRule::required(MAX_ADDRESS_CHARS)).map_err(|e| {
                ValidationError::new(e.problem)
                    .at_index(index)
                    .at("expected_ips")
            })?;
        }
        if self.findings.len() > MAX_FINDINGS {
            return Err(ValidationError::new(Problem::TooMany {
                max: MAX_FINDINGS,
                actual: self.findings.len(),
            })
            .at("findings"));
        }
        unique("findings", self.findings.iter().map(|f| f.code))?;
        let highest = self
            .findings
            .iter()
            .map(|f| f.verdict)
            .max()
            .unwrap_or(Verdict::Ok);
        if highest != self.overall {
            return Err(ValidationError::new(Problem::Invalid(
                "overall must be the highest finding verdict",
            ))
            .at("overall"));
        }
        if self.has(FindingCode::ExitLeak)
            && let Some(exit) = &self.exit_ip
            && !is_masked_ip(exit)
        {
            return Err(ValidationError::new(Problem::Invalid(
                "a leaked exit is the real address and must be masked",
            ))
            .at("exit_ip"));
        }
        Ok(())
    }
}

/// Automatic restarts after the core exited unexpectedly.
///
/// Present in stage `restarting`, and in stage `failed` with reason `restart_failed` (the
/// restart budget is used up). In `failed` there is no next restart, so `reconnect_at` is
/// always absent there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct RestartInfo {
    /// When the core last exited.
    pub core_stopped_at: Timestamp,
    /// Stage `restarting`: when the next automatic restart happens (the countdown target), or
    /// absent while it is happening now. Stage `failed`: always absent.
    pub reconnect_at: Option<Timestamp>,
    /// Unexpected exits within the restart window, counting the latest one.
    pub attempt: u32,
}

impl Validate for RestartInfo {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("core_stopped_at", &self.core_stopped_at)?;
        opt_nested("reconnect_at", self.reconnect_at.as_ref())
    }
}

/// The line is not answering: the latest exit check failed (timeout or error) and the service
/// is retrying the check, after 5, 15, 30, then every 60 seconds.
///
/// Only while connected. The connection itself is left alone: traffic keeps flowing through
/// the line, nothing is restarted and the stage does not change. After three minutes of failed
/// checks the verification also carries `exit_unreachable` and health turns red.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct LineRetry {
    /// Consecutive check rounds that failed, from 1.
    pub attempt: u32,
    /// When the next check round is due.
    pub next_at: Timestamp,
}

impl Validate for LineRetry {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("next_at", &self.next_at)
    }
}

/// Why the last attempt failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    /// No line is selected, or the selected one is not usable.
    NoLine,
    /// Another sing-box process holds the network.
    ForeignCore,
    /// Another VPN client controls the network.
    OtherVpn,
    /// The generated configuration did not pass the check; nothing was changed.
    ConfigRejected,
    /// The network core did not start.
    CoreFailed,
    /// Automatic restarts after core exits failed; traffic uses the real address.
    RestartFailed,
    /// Disconnecting did not complete cleanly.
    StopFailed,
}

/// Transport protocol of a port table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PortProtocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

/// What a system notice is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SystemNoticeKind {
    /// Windows ran out of ephemeral ports.
    PortsExhausted {
        /// Which table ran out.
        protocol: PortProtocol,
        /// Program holding the most ports, file name only.
        top_program: Option<String>,
    },
}

/// A system condition shown as a notice, independent of the connection stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct SystemNotice {
    /// Identifies the notice (stable while it is shown).
    pub id: u64,
    /// When it was raised.
    pub at: Timestamp,
    /// What happened.
    pub notice: SystemNoticeKind,
}

impl Validate for SystemNotice {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("at", &self.at)?;
        match &self.notice {
            SystemNoticeKind::PortsExhausted { top_program, .. } => opt_text(
                "notice.top_program",
                top_program.as_ref(),
                TextRule::required(MAX_PROGRAM_CHARS),
            ),
        }
    }
}

/// The other core process found running, so the user can find and close it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ForeignCoreProcess {
    /// Process id (not zero).
    pub pid: u32,
    /// Full program path, when it could be read; at most [`MAX_PROCESS_PATH_CHARS`] characters
    /// (a longer one is shortened by the service, keeping the end, after a leading `…`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub path: Option<String>,
}

impl Validate for ForeignCoreProcess {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.pid == 0 {
            return Err(ValidationError::new(Problem::OutOfRange).at("pid"));
        }
        opt_text(
            "path",
            self.path.as_ref(),
            TextRule::required(MAX_PROCESS_PATH_CHARS),
        )
    }
}

/// Everything about the connection, as facts. The interface renders it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct StatusSnapshot {
    /// Stage.
    pub stage: Stage,
    /// Health.
    pub health: Health,
    /// The line the user chose (used for the next connection, or being switched to).
    pub selected_line: Option<LineId>,
    /// The line carrying traffic now.
    pub active_line: Option<LineId>,
    /// While switching: the line being left.
    pub previous_line: Option<LineId>,
    /// When the current connection was established.
    pub connected_since: Option<Timestamp>,
    /// A check is running now.
    pub checking: bool,
    /// The preferred switch mode.
    pub switch_mode: SwitchMode,
    /// How the running core was built; absent when no core runs. When it differs from
    /// `switch_mode`, the new mode applies at the next connection.
    pub loaded_switch_mode: Option<SwitchMode>,
    /// The switch in progress keeps traffic inside the tunnel.
    pub switching_seamless: bool,
    /// Old connections closed by the last seamless switch.
    pub last_switch_closed: Option<u32>,
    /// Latest check of the line in use.
    pub verification: Option<Verification>,
    /// Automatic restarts (stage `restarting`, or `failed` with reason `restart_failed`).
    pub restart: Option<RestartInfo>,
    /// The line is not answering and the check is being retried (stage `connected` only).
    pub line_retry: Option<LineRetry>,
    /// Why the last attempt failed (stage `failed`).
    pub failure: Option<FailureReason>,
    /// Sanitized technical detail about the failure, for the diagnostics view.
    pub failure_detail: Option<String>,
    /// Another proxy core runs on this machine.
    pub foreign_core: bool,
    /// Which process that is, when known (added in 1.0; absent from older services). Only
    /// connections with full access receive it; a guest's snapshot never has it, and it is kept
    /// out of diagnostics packages. Present only with `foreign_core`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub foreign_core_process: Option<ForeignCoreProcess>,
    /// Number of programs that always use the real address.
    pub direct_program_count: u32,
    /// System notices, oldest first.
    pub notices: Vec<SystemNotice>,
    /// When this snapshot was taken.
    pub updated_at: Timestamp,
}

impl Validate for StatusSnapshot {
    fn validate(&self) -> Result<(), ValidationError> {
        for (field, id) in [
            ("selected_line", &self.selected_line),
            ("active_line", &self.active_line),
            ("previous_line", &self.previous_line),
        ] {
            opt_nested(field, id.as_ref())?;
        }
        opt_nested("connected_since", self.connected_since.as_ref())?;
        opt_nested("verification", self.verification.as_ref())?;
        opt_nested("restart", self.restart.as_ref())?;
        opt_nested("line_retry", self.line_retry.as_ref())?;
        if self.failure.is_some() != (self.stage == Stage::Failed) {
            return Err(ValidationError::new(Problem::Invalid(
                "a failure reason goes with the failed stage, and only there",
            ))
            .at("failure"));
        }
        if self.line_retry.is_some() && self.stage != Stage::Connected {
            return Err(ValidationError::new(Problem::Invalid(
                "a line retry only happens while connected",
            ))
            .at("line_retry"));
        }
        if let Some(restart) = &self.restart {
            let exhausted = self.failure == Some(FailureReason::RestartFailed);
            if self.stage != Stage::Restarting && !exhausted {
                return Err(ValidationError::new(Problem::Invalid(
                    "restart information goes with the restarting stage or a failed restart",
                ))
                .at("restart"));
            }
            if exhausted && restart.reconnect_at.is_some() {
                return Err(ValidationError::new(Problem::Invalid(
                    "no further restart is due after restarts failed",
                ))
                .at("restart.reconnect_at"));
            }
        }
        if self.foreign_core_process.is_some() && !self.foreign_core {
            return Err(ValidationError::new(Problem::Invalid(
                "the other core's process goes with foreign_core",
            ))
            .at("foreign_core_process"));
        }
        opt_nested("foreign_core_process", self.foreign_core_process.as_ref())?;
        opt_text(
            "failure_detail",
            self.failure_detail.as_ref(),
            TextRule::multiline(MAX_TEXT_CHARS),
        )?;
        list("notices", &self.notices, MAX_NOTICES)?;
        unique("notices", self.notices.iter().map(|n| n.id))?;
        nested("updated_at", &self.updated_at)
    }
}

/// A line the user can switch to right away, offered with an alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct SwitchOffer {
    /// The line.
    pub line_id: LineId,
    /// Short name for a button such as "切换到 …".
    pub short_name: String,
}

impl Validate for SwitchOffer {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("line_id", &self.line_id)?;
        text(
            "short_name",
            &self.short_name,
            TextRule::required(MAX_NAME_CHARS),
        )
    }
}
