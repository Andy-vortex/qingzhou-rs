//! The exit check: data types, the probe transport the host provides, and [`ExitVerifier`].

mod parse;
mod verifier;

use std::cmp::Ordering;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::line::LineId;
use crate::time::Timestamp;

pub use parse::{first_ipv4, parse_doh_answers, trace_ip};
pub use verifier::{Cancelled, ExitVerifier, ProbeEndpoints, verify_with_store};

/// The probe name answered by the tunnel's DNS rules (it exists nowhere else).
pub const PROBE_HOST: &str = "probe.qingzhou.internal";
/// The address the tunnel answers for [`PROBE_HOST`].
pub const PROBE_ANSWER: &str = "192.0.2.53";
/// Wait before asking system DNS a second time after a timeout, an error or "no such name".
pub const DNS_RETRY_DELAY: Duration = Duration::from_millis(1500);
/// Time limit of the second system DNS attempt, so the DNS probe (8 + 1.5 + 4 s at worst) stays shorter than the
/// exit probe (two 8 s requests) and does not lengthen the round.
pub const DNS_RETRY_TIMEOUT: Duration = Duration::from_secs(4);

/// Finding codes.
pub mod codes {
    /// The exit is the expected one.
    pub const EXIT_OK: &str = "EXIT_OK";
    /// Learn mode: no exit was recorded yet and this round recorded the exit.
    pub const EXIT_LEARNED: &str = "EXIT_LEARNED";
    /// The exit network is the local network (follow-domain mode).
    pub const COLOCATED: &str = "COLOCATED";
    /// Learn mode: the exit differs from the recorded one (information only).
    pub const EXIT_IP_CHANGED: &str = "EXIT_IP_CHANGED";
    /// The exit is the real IP.
    pub const EXIT_LEAK: &str = "EXIT_LEAK";
    /// The exit landed on a relay server.
    pub const EXIT_VIA_RELAY: &str = "EXIT_VIA_RELAY";
    /// The exit is not the expected one.
    pub const EXIT_MISMATCH: &str = "EXIT_MISMATCH";
    /// Domain traffic leaves through another exit than IP-literal traffic.
    pub const DOMAIN_EXIT_MISMATCH: &str = "DOMAIN_EXIT_MISMATCH";
    /// The exit probe has failed for a while (added by the session).
    pub const EXIT_UNREACHABLE: &str = "EXIT_UNREACHABLE";
    /// The exit probe failed this round.
    pub const EXIT_PROBE_FAILED: &str = "EXIT_PROBE_FAILED";
    /// Mainland sites unreachable.
    pub const CHINA_UNREACHABLE: &str = "CHINA_UNREACHABLE";
    /// Mainland traffic goes through the tunnel.
    pub const SPLIT_BROKEN: &str = "SPLIT_BROKEN";
    /// System DNS bypasses the tunnel.
    pub const DNS_BYPASS: &str = "DNS_BYPASS";
    /// Follow-domain mode: the domain disagrees, within the grace period.
    pub const DDNS_CHANGING: &str = "DDNS_CHANGING";
    /// Follow-domain mode: the domain could not be resolved.
    pub const DDNS_UNVERIFIED: &str = "DDNS_UNVERIFIED";
    /// Learn mode: the exit cannot be confirmed because the real IP is unknown.
    pub const EXIT_UNVERIFIED: &str = "EXIT_UNVERIFIED";
    /// The domain exit probe failed.
    pub const DOMAIN_PROBE_FAILED: &str = "DOMAIN_PROBE_FAILED";
    /// The system DNS probe got no answer.
    pub const DNS_PROBE_FAILED: &str = "DNS_PROBE_FAILED";
}

/// Severity of a finding, in increasing order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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

/// One conclusion of a verification round.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable code (see [`codes`]).
    pub code: String,
    /// Severity.
    pub verdict: Verdict,
    /// User-facing sentence.
    pub message: String,
}

impl Finding {
    /// Builds a finding.
    pub fn new(code: &str, verdict: Verdict, message: impl Into<String>) -> Self {
        Finding {
            code: code.to_owned(),
            verdict,
            message: message.into(),
        }
    }
}

/// What kind of answer the system resolver gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResolveOutcome {
    /// The resolver returned addresses.
    Answered,
    /// A resolver answered that the name does not exist (NXDOMAIN) or has no IPv4 record (NOERROR, empty).
    NotFound,
    /// No answer within the time limit.
    TimedOut,
    /// Any other resolver error (server failure, no network, ...).
    Failed,
}

impl ResolveOutcome {
    /// Classifies a Windows Sockets resolver error by its fixed name: `HostNotFound` is the NXDOMAIN answer and
    /// `NoData` an empty NOERROR (both mean some resolver answered); `TimedOut` is a timeout; `TryAgain` (server
    /// failure or no response) and everything else mean no answer was had.
    pub fn from_error_name(name: &str) -> Self {
        match name {
            "HostNotFound" | "NoData" => ResolveOutcome::NotFound,
            "TimedOut" => ResolveOutcome::TimedOut,
            _ => ResolveOutcome::Failed,
        }
    }
}

/// What the system resolver said. `error` is a fixed name (for example `HostNotFound`, `TryAgain` or `Timeout`),
/// never an address or a free-form message, so it can go into the event log as is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveResult {
    /// IPv4 addresses returned.
    pub addresses: Vec<String>,
    /// Kind of answer.
    pub outcome: ResolveOutcome,
    /// Fixed error name.
    pub error: Option<String>,
    /// How long the query took.
    pub elapsed: Duration,
}

impl ResolveResult {
    /// `Answered` when there are addresses, otherwise `NotFound` with error `NoData`.
    pub fn of(addresses: Vec<String>, elapsed: Duration) -> Self {
        let found = !addresses.is_empty();
        ResolveResult {
            addresses,
            outcome: if found {
                ResolveOutcome::Answered
            } else {
                ResolveOutcome::NotFound
            },
            error: if found {
                None
            } else {
                Some("NoData".to_owned())
            },
            elapsed,
        }
    }
}

/// Why a probe request failed: a short Chinese reason shown to the user.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ProbeError(pub String);

/// Network access used by the exit check. One instance should serve one round only, so that no pooled connection
/// opened through a previous exit is reused after a switch. Implementations must not use a proxy and must not
/// follow redirects; each request should have its own time limit (8 seconds in the desktop client).
///
/// Cancellation is by dropping the returned future.
#[async_trait::async_trait]
pub trait ProbeTransport: Send + Sync {
    /// GET a small text resource (at most 64 KiB is kept), optionally with an `Accept` header.
    async fn get(&self, url: &str, accept: Option<&str>) -> Result<String, ProbeError>;
    /// Resolve `host` through the operating system's resolver, IPv4 only. Never fails: resolver errors and timeouts
    /// are reported in the result.
    async fn resolve(&self, host: &str) -> ResolveResult;
}

/// One system DNS probe attempt: no address, only what kind of answer came back and how long it took.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsAttempt {
    /// Kind of answer.
    pub outcome: ResolveOutcome,
    /// Fixed error name.
    pub error: Option<String>,
    /// Duration in whole milliseconds.
    pub elapsed_ms: u32,
    /// The answer contained the tunnel's probe address.
    pub probe_answered: bool,
}

impl DnsAttempt {
    /// Summarizes a resolver result.
    pub fn from_result(result: &ResolveResult) -> Self {
        // Whole milliseconds, ties to even (as the desktop client rounds), saturating.
        let nanos = result.elapsed.as_nanos();
        let (whole, rest) = (nanos / 1_000_000, nanos % 1_000_000);
        let rounded = if rest > 500_000 || (rest == 500_000 && whole % 2 == 1) {
            whole + 1
        } else {
            whole
        };
        let elapsed_ms = u32::try_from(rounded).unwrap_or(u32::MAX);
        DnsAttempt {
            outcome: result.outcome,
            error: result.error.clone(),
            elapsed_ms,
            probe_answered: result.addresses.iter().any(|a| a == PROBE_ANSWER),
        }
    }
}

/// What a line's exit check remembers between rounds (persisted by the host).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineMemory {
    /// Learn mode: the exit recorded for this line.
    #[serde(default)]
    pub learned_ip: Option<String>,
    /// When `learned_ip` was recorded.
    #[serde(default)]
    pub learned_at: Option<Timestamp>,
    /// Follow-domain mode: the last exit that matched the domain.
    #[serde(default)]
    pub last_confirmed_ip: Option<String>,
    /// When `last_confirmed_ip` matched.
    #[serde(default)]
    pub last_confirmed_at: Option<Timestamp>,
    /// Follow-domain mode: when the current disagreement was first seen.
    #[serde(default)]
    pub first_mismatch_at: Option<Timestamp>,
}

/// Loads and saves [`LineMemory`] per line. Implemented by the host's state store.
pub trait LineMemoryStore: Send + Sync {
    /// The memory of a line (default when none was saved).
    fn load(&self, line: &LineId) -> LineMemory;
    /// Saves the memory of a line.
    fn save(&self, line: &LineId, memory: &LineMemory);
}

/// Codes ordered by which speaks first within one verdict level: exit problems before domain ones; within warnings,
/// the exit or the mainland being unreachable first, then routing problems, then probes that only could not be run
/// (DNS last). Codes not listed keep their order after the listed ones.
pub const PRIORITY: [&str; 14] = [
    codes::EXIT_LEAK,
    codes::EXIT_VIA_RELAY,
    codes::EXIT_MISMATCH,
    codes::DOMAIN_EXIT_MISMATCH,
    codes::EXIT_UNREACHABLE,
    codes::EXIT_PROBE_FAILED,
    codes::CHINA_UNREACHABLE,
    codes::SPLIT_BROKEN,
    codes::DNS_BYPASS,
    codes::DDNS_CHANGING,
    codes::DDNS_UNVERIFIED,
    codes::EXIT_UNVERIFIED,
    codes::DOMAIN_PROBE_FAILED,
    codes::DNS_PROBE_FAILED,
];

fn rank(code: &str) -> usize {
    PRIORITY
        .iter()
        .position(|c| *c == code)
        .unwrap_or(PRIORITY.len())
}

/// The outcome of one verification round.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationResult {
    /// The line that was checked.
    pub line_id: LineId,
    /// When the round finished.
    pub at: Timestamp,
    /// Exit seen by IP-literal traffic.
    #[serde(default)]
    pub exit_ip: Option<String>,
    /// Exit seen by domain traffic.
    #[serde(default)]
    pub domain_exit_ip: Option<String>,
    /// Real IP seen by mainland traffic.
    #[serde(default)]
    pub real_ip: Option<String>,
    /// What the exit was compared with (fixed entries, the domain's answer or the recorded exit).
    #[serde(default)]
    pub expected_ips: Vec<String>,
    /// True: the probe name got the tunnel's answer. False: another resolver answered. None: no answer this round.
    #[serde(default)]
    pub dns_through_tunnel: Option<bool>,
    /// Each system DNS probe attempt of the round, for the event log.
    #[serde(default)]
    pub dns_attempts: Vec<DnsAttempt>,
    /// Mainland sites answered.
    #[serde(default)]
    pub china_reachable: bool,
    /// Conclusions, in the order they were reached.
    pub findings: Vec<Finding>,
}

impl VerificationResult {
    /// A result with only the given findings (other fields empty).
    pub fn with_findings(line_id: LineId, at: Timestamp, findings: Vec<Finding>) -> Self {
        VerificationResult {
            line_id,
            at,
            exit_ip: None,
            domain_exit_ip: None,
            real_ip: None,
            expected_ips: Vec::new(),
            dns_through_tunnel: None,
            dns_attempts: Vec::new(),
            china_reachable: false,
            findings,
        }
    }

    /// The highest verdict (Ok when there are no findings).
    pub fn overall(&self) -> Verdict {
        self.findings
            .iter()
            .map(|f| f.verdict)
            .max()
            .unwrap_or(Verdict::Ok)
    }

    /// The exit was positively confirmed and nothing dangerous was found.
    pub fn exit_confirmed(&self) -> bool {
        self.findings.iter().any(|f| {
            matches!(
                f.code.as_str(),
                codes::EXIT_OK | codes::EXIT_LEARNED | codes::COLOCATED | codes::EXIT_IP_CHANGED
            )
        }) && self.overall() < Verdict::Danger
    }

    /// The finding the headline shows: the highest level of Warning or above, then [`PRIORITY`], then list order.
    pub fn worst(&self) -> Option<&Finding> {
        let mut best: Option<&Finding> = None;
        for f in self
            .findings
            .iter()
            .filter(|f| f.verdict >= Verdict::Warning)
        {
            best = match best {
                None => Some(f),
                Some(b) => {
                    let order = f
                        .verdict
                        .cmp(&b.verdict)
                        .then_with(|| rank(&b.code).cmp(&rank(&f.code)));
                    if order == Ordering::Greater {
                        Some(f)
                    } else {
                        Some(b)
                    }
                }
            };
        }
        best
    }

    /// True when a finding with this code is present.
    pub fn has(&self, code: &str) -> bool {
        self.findings.iter().any(|f| f.code == code)
    }

    /// The first finding with one of these codes.
    pub fn find(&self, codes: &[&str]) -> Option<&Finding> {
        self.findings
            .iter()
            .find(|f| codes.contains(&f.code.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attempt_ms(nanos: u64) -> u32 {
        DnsAttempt::from_result(&ResolveResult::of(vec![], Duration::from_nanos(nanos))).elapsed_ms
    }

    #[test]
    fn elapsed_rounds_half_to_even() {
        assert_eq!(attempt_ms(2_500_000), 2);
        assert_eq!(attempt_ms(3_500_000), 4);
        assert_eq!(attempt_ms(3_500_001), 4);
        assert_eq!(attempt_ms(2_499_999), 2);
        assert_eq!(attempt_ms(0), 0);
        assert_eq!(attempt_ms(u64::MAX), u32::MAX);
    }
}
