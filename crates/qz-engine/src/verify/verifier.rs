//! [`ExitVerifier`]: one verification round, probes run concurrently.

use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use super::parse::{first_ipv4, parse_doh_answers, trace_ip};
use super::{
    DNS_RETRY_DELAY, DNS_RETRY_TIMEOUT, DnsAttempt, Finding, LineMemory, LineMemoryStore,
    PROBE_HOST, ProbeTransport, ResolveOutcome, ResolveResult, Verdict, VerificationResult, codes,
};
use crate::line::{ExitCheck, LineInfo, fixed_list_accepts, normalize_ipv4};
use crate::text;
use crate::time::{Clock, Timestamp};

/// The round was cancelled before it finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("cancelled")]
pub struct Cancelled;

/// Where the probes go. The defaults are the public services the desktop client uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeEndpoints {
    /// Trace by IP literal (primary, then backup): the exit IP.
    pub ip_trace_urls: Vec<String>,
    /// Trace by domain (primary, then backup): the exit IP seen by domain traffic.
    pub domain_trace_urls: Vec<String>,
    /// Mainland echo services (primary, then backup): the real IP.
    pub mainland_echo_urls: Vec<String>,
    /// Mainland site requested only when the echo services fail.
    pub mainland_reach_url: String,
    /// DNS-over-HTTPS JSON endpoint used to resolve follow-domain lines.
    pub doh_url: String,
}

impl Default for ProbeEndpoints {
    fn default() -> Self {
        ProbeEndpoints {
            ip_trace_urls: vec![
                "https://1.1.1.1/cdn-cgi/trace".into(),
                "https://1.0.0.1/cdn-cgi/trace".into(),
            ],
            domain_trace_urls: vec![
                "https://chatgpt.com/cdn-cgi/trace".into(),
                "https://www.cloudflare.com/cdn-cgi/trace".into(),
            ],
            mainland_echo_urls: vec!["https://4.ipw.cn".into(), "https://myip.ipip.net".into()],
            mainland_reach_url: "https://www.baidu.com/".into(),
            doh_url: "https://1.1.1.1/dns-query".into(),
        }
    }
}

/// Verifies the selected line end to end: system DNS goes through the tunnel; IP-literal and domain traffic leave
/// through the same exit; that exit is not the real IP and matches what the line expects; mainland traffic really
/// goes direct.
///
/// Five probes run concurrently (system DNS, exit by IP, exit by domain, real IP, and the followed domain when the
/// line has one). The mainland reachability request runs afterwards and only when the real IP is unknown.
pub struct ExitVerifier<T> {
    transport: T,
    clock: Arc<dyn Clock>,
    endpoints: ProbeEndpoints,
    dns_retry_delay: Duration,
    dns_retry_timeout: Duration,
}

impl<T> std::fmt::Debug for ExitVerifier<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExitVerifier")
            .field("endpoints", &self.endpoints)
            .field("dns_retry_delay", &self.dns_retry_delay)
            .field("dns_retry_timeout", &self.dns_retry_timeout)
            .finish_non_exhaustive()
    }
}

struct DnsProbe {
    first: DnsAttempt,
    second: Option<DnsAttempt>,
}

impl DnsProbe {
    fn last(&self) -> &DnsAttempt {
        self.second.as_ref().unwrap_or(&self.first)
    }

    fn into_vec(self) -> Vec<DnsAttempt> {
        let mut v = vec![self.first];
        v.extend(self.second);
        v
    }
}

impl<T: ProbeTransport> ExitVerifier<T> {
    /// A verifier with the default endpoints and DNS retry timing.
    pub fn new(transport: T, clock: Arc<dyn Clock>) -> Self {
        ExitVerifier {
            transport,
            clock,
            endpoints: ProbeEndpoints::default(),
            dns_retry_delay: DNS_RETRY_DELAY,
            dns_retry_timeout: DNS_RETRY_TIMEOUT,
        }
    }

    /// Replaces the probe endpoints.
    pub fn with_endpoints(mut self, endpoints: ProbeEndpoints) -> Self {
        self.endpoints = endpoints;
        self
    }

    /// Replaces the wait before the second system DNS attempt.
    pub fn with_dns_retry_delay(mut self, delay: Duration) -> Self {
        self.dns_retry_delay = delay;
        self
    }

    /// The transport in use.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// The probe endpoints in use.
    pub fn endpoints(&self) -> &ProbeEndpoints {
        &self.endpoints
    }

    /// Runs one round for `line`. `all_lines` are every known line (used to recognise another line's fixed exit and
    /// relay servers). `memory` is this line's memory; it is only changed when the round completes.
    pub async fn verify(
        &self,
        line: &LineInfo,
        all_lines: &[LineInfo],
        memory: &mut LineMemory,
        cancel: &CancellationToken,
    ) -> Result<VerificationResult, Cancelled> {
        let ep = &self.endpoints;
        let follow = match &line.check {
            ExitCheck::FollowDomain { domain, .. } if !domain.trim().is_empty() => {
                Some(domain.trim())
            }
            _ => None,
        };
        let round = async {
            tokio::join!(
                self.probe_dns(),
                self.first_ip(&ep.ip_trace_urls, trace_ip),
                self.first_ip(&ep.domain_trace_urls, trace_ip),
                self.first_ip(&ep.mainland_echo_urls, first_ipv4),
                async {
                    match follow {
                        Some(name) => self.resolve_doh(name).await,
                        None => None,
                    }
                },
            )
        };
        let (dns, (ip_a, exit_error), (ip_b, domain_error), (real_ip, _), followed) = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(Cancelled),
            r = round => r,
        };
        if cancel.is_cancelled() {
            return Err(Cancelled);
        }

        let mut findings = Vec::new();

        // Only an answer that did not come from the tunnel is a bypass. The tunnel answers the probe name itself, so a
        // different address, or "no such name" (the name exists nowhere else) while the network otherwise works, means
        // the query went to another resolver. A timeout or resolver error proves nothing either way.
        let last = dns.last();
        let network_up = ip_a.is_some() || real_ip.is_some();
        let dns_ok = if last.probe_answered {
            Some(true)
        } else if last.outcome == ResolveOutcome::Answered
            || (last.outcome == ResolveOutcome::NotFound && network_up)
        {
            Some(false)
        } else {
            None
        };
        match dns_ok {
            Some(false) => findings.push(Finding::new(
                codes::DNS_BYPASS,
                Verdict::Warning,
                text::DNS_BYPASS,
            )),
            None => findings.push(Finding::new(
                codes::DNS_PROBE_FAILED,
                Verdict::Warning,
                text::DNS_PROBE_FAILED,
            )),
            Some(true) => {}
        }

        let china_reachable = if real_ip.is_some() {
            true
        } else {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(Cancelled),
                ok = self.reachable(&ep.mainland_reach_url) => ok,
            }
        };
        if cancel.is_cancelled() {
            return Err(Cancelled);
        }

        let now = self.clock.now();
        let mut expected: Vec<String> = Vec::new();
        match &line.check {
            ExitCheck::FixedIp { ips } => expected.extend(ips.iter().map(|s| s.trim().to_owned())),
            ExitCheck::FollowDomain { .. } => expected.extend(followed.iter().flatten().cloned()),
            ExitCheck::Learn => expected.extend(memory.learned_ip.iter().cloned()),
        }
        let mut distinct: Vec<String> = Vec::new();
        for ip in expected {
            if !distinct.contains(&ip) {
                distinct.push(ip);
            }
        }

        match &ip_a {
            None => findings.push(Finding::new(
                codes::EXIT_PROBE_FAILED,
                Verdict::Warning,
                text::exit_probe_failed(exit_error.as_deref().unwrap_or_default()),
            )),
            Some(exit_ip) => {
                let domain_differs = ip_b.as_ref().is_some_and(|b| b != exit_ip);
                let finding = exit_finding(
                    &ExitRound {
                        line,
                        all_lines,
                        exit_ip,
                        real_ip: real_ip.as_deref(),
                        followed: followed.as_deref(),
                        domain_differs,
                        now,
                    },
                    memory,
                );
                findings.push(finding);
                if real_ip.as_deref() == Some(exit_ip.as_str())
                    && !findings
                        .iter()
                        .any(|f| f.code == codes::EXIT_LEAK || f.code == codes::COLOCATED)
                {
                    findings.push(Finding::new(
                        codes::SPLIT_BROKEN,
                        Verdict::Warning,
                        text::SPLIT_BROKEN,
                    ));
                }
            }
        }

        match (&ip_a, &ip_b) {
            (Some(a), Some(b)) if a != b => findings.push(Finding::new(
                codes::DOMAIN_EXIT_MISMATCH,
                Verdict::Danger,
                text::domain_exit_mismatch(b, a),
            )),
            (Some(_), None) => findings.push(Finding::new(
                codes::DOMAIN_PROBE_FAILED,
                Verdict::Warning,
                text::domain_probe_failed(domain_error.as_deref().unwrap_or_default()),
            )),
            _ => {}
        }

        if !china_reachable {
            findings.push(Finding::new(
                codes::CHINA_UNREACHABLE,
                Verdict::Warning,
                text::CHINA_UNREACHABLE,
            ));
        }

        Ok(VerificationResult {
            line_id: line.id.clone(),
            at: now,
            exit_ip: ip_a,
            domain_exit_ip: ip_b,
            real_ip,
            expected_ips: distinct,
            dns_through_tunnel: dns_ok,
            dns_attempts: dns.into_vec(),
            china_reachable,
            findings,
        })
    }

    /// Resolves the probe name through system DNS. An answer (right or wrong) settles it at once; after a timeout, an
    /// error or "no such name" it asks once more, after the retry delay and within the retry time limit, and the
    /// second attempt decides.
    async fn probe_dns(&self) -> DnsProbe {
        let first = DnsAttempt::from_result(&self.transport.resolve(PROBE_HOST).await);
        if first.probe_answered || first.outcome == ResolveOutcome::Answered {
            return DnsProbe {
                first,
                second: None,
            };
        }
        if !self.dns_retry_delay.is_zero() {
            tokio::time::sleep(self.dns_retry_delay).await;
        }
        let started = tokio::time::Instant::now();
        let second =
            match tokio::time::timeout(self.dns_retry_timeout, self.transport.resolve(PROBE_HOST))
                .await
            {
                Ok(result) => result,
                Err(_) => ResolveResult {
                    addresses: Vec::new(),
                    outcome: ResolveOutcome::TimedOut,
                    error: Some("Timeout".to_owned()),
                    elapsed: started.elapsed(),
                },
            };
        DnsProbe {
            first,
            second: Some(DnsAttempt::from_result(&second)),
        }
    }

    /// Tries each URL in turn; the first parsable address wins. Otherwise the last failure reason.
    async fn first_ip(
        &self,
        urls: &[String],
        parse: fn(&str) -> Option<String>,
    ) -> (Option<String>, Option<String>) {
        let mut error = None;
        for url in urls {
            match self.transport.get(url, None).await {
                Ok(body) => match parse(&body) {
                    Some(ip) => return (Some(ip), None),
                    None => error = Some(text::NO_VALID_IP.to_owned()),
                },
                Err(e) => error = Some(e.0),
            }
        }
        (None, error)
    }

    async fn reachable(&self, url: &str) -> bool {
        self.transport.get(url, None).await.is_ok()
    }

    /// A records of `name` through DNS-over-HTTPS. `None` when the lookup failed.
    async fn resolve_doh(&self, name: &str) -> Option<Vec<String>> {
        let url = format!(
            "{}?name={}&type=A",
            self.endpoints.doh_url,
            escape_data(name)
        );
        let body = self
            .transport
            .get(&url, Some("application/dns-json"))
            .await
            .ok()?;
        parse_doh_answers(&body)
    }
}

/// Runs a round with the line's memory loaded from and saved back to `store` (saved only when the round completes).
pub async fn verify_with_store<T: ProbeTransport, S: LineMemoryStore + ?Sized>(
    verifier: &ExitVerifier<T>,
    line: &LineInfo,
    all_lines: &[LineInfo],
    store: &S,
    cancel: &CancellationToken,
) -> Result<VerificationResult, Cancelled> {
    let mut memory = store.load(&line.id);
    let result = verifier
        .verify(line, all_lines, &mut memory, cancel)
        .await?;
    store.save(&line.id, &memory);
    Ok(result)
}

/// Percent-encodes everything but RFC 3986 unreserved characters.
fn escape_data(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

struct ExitRound<'a> {
    line: &'a LineInfo,
    all_lines: &'a [LineInfo],
    exit_ip: &'a str,
    real_ip: Option<&'a str>,
    /// Follow-domain answer: `None` when the lookup failed, empty when the domain has no A record.
    followed: Option<&'a [String]>,
    /// Domain traffic left through another exit this round.
    domain_differs: bool,
    now: Timestamp,
}

/// The finding about the exit itself.
///
/// Order: the real IP as exit (unless the line's own expectation names exactly this address), another line's fixed
/// exit, a relay server (only for lines declared as relays), then the line's own mode.
fn exit_finding(r: &ExitRound<'_>, memory: &mut LineMemory) -> Finding {
    let ip = r.exit_ip;
    let fixed_match = r.line.check.fixed_accepts(ip);
    let domain_match = matches!(r.line.check, ExitCheck::FollowDomain { .. })
        && r.followed.is_some_and(|ips| ips.iter().any(|x| x == ip));
    let own_match = fixed_match || domain_match;
    // Only an expectation naming exactly this address may explain the real IP showing up as the exit; a network
    // entry (say a /16 that happens to contain the local address) never hides a leak.
    let fixed_exact = match &r.line.check {
        ExitCheck::FixedIp { ips } => ips.iter().any(|e| normalize_ipv4(e).as_deref() == Some(ip)),
        _ => false,
    };

    if !(fixed_exact || domain_match) && r.real_ip == Some(ip) {
        return Finding::new(codes::EXIT_LEAK, Verdict::Danger, text::exit_leak(ip));
    }
    if !own_match
        && r.all_lines
            .iter()
            .any(|o| o.id != r.line.id && o.check.fixed_accepts(ip))
    {
        return Finding::new(
            codes::EXIT_MISMATCH,
            Verdict::Danger,
            text::exit_is_other_line(ip),
        );
    }
    if r.line.server_is_relay
        && !fixed_match
        && (r.line.server_ip.as_deref() == Some(ip)
            || r.all_lines
                .iter()
                .any(|o| o.server_ip.as_deref() == Some(ip)))
    {
        return Finding::new(
            codes::EXIT_VIA_RELAY,
            Verdict::Danger,
            text::exit_via_relay(ip),
        );
    }

    match &r.line.check {
        ExitCheck::FixedIp { ips } => {
            if fixed_list_accepts(ips, ip) {
                Finding::new(codes::EXIT_OK, Verdict::Ok, text::exit_ok(ip))
            } else {
                let trimmed: Vec<String> = ips.iter().map(|s| s.trim().to_owned()).collect();
                Finding::new(
                    codes::EXIT_MISMATCH,
                    Verdict::Danger,
                    text::fixed_mismatch(ip, &trimmed),
                )
            }
        }
        ExitCheck::FollowDomain { grace_minutes, .. } => {
            check_followed(ip, r.followed, r.real_ip, *grace_minutes, memory, r.now)
        }
        ExitCheck::Learn => check_learned(ip, r.real_ip, r.domain_differs, memory, r.now),
    }
}

/// Follow-domain mode (the dynamic-DNS rule): a disagreement is tolerated for the grace period, counted from when it
/// was first seen, because the domain may lag behind an address change.
fn check_followed(
    ip: &str,
    followed: Option<&[String]>,
    real_ip: Option<&str>,
    grace_minutes: u32,
    memory: &mut LineMemory,
    now: Timestamp,
) -> Finding {
    let grace = Duration::from_secs(60 * u64::from(grace_minutes.max(1)));
    if let Some(ips) = followed
        && ips.iter().any(|x| x == ip)
    {
        memory.last_confirmed_ip = Some(ip.to_owned());
        memory.last_confirmed_at = Some(now);
        memory.first_mismatch_at = None;
        if real_ip == Some(ip) {
            return Finding::new(codes::COLOCATED, Verdict::Info, text::colocated(ip));
        }
        return Finding::new(codes::EXIT_OK, Verdict::Ok, text::exit_ok_domain(ip));
    }
    if real_ip == Some(ip) {
        return Finding::new(codes::EXIT_LEAK, Verdict::Danger, text::exit_leak(ip));
    }
    let resolved = match followed {
        Some(ips) if !ips.is_empty() => ips,
        _ => {
            return if memory.last_confirmed_ip.as_deref() == Some(ip) {
                Finding::new(
                    codes::DDNS_UNVERIFIED,
                    Verdict::Warning,
                    text::domain_unverified_same(ip),
                )
            } else {
                Finding::new(
                    codes::DDNS_UNVERIFIED,
                    Verdict::Warning,
                    text::domain_unverified(ip),
                )
            };
        }
    };
    let first = *memory.first_mismatch_at.get_or_insert(now);
    if !now.at_least(first, grace) {
        Finding::new(
            codes::DDNS_CHANGING,
            Verdict::Warning,
            text::domain_changing(ip, resolved),
        )
    } else {
        Finding::new(
            codes::EXIT_MISMATCH,
            Verdict::Danger,
            text::domain_mismatch(ip, resolved),
        )
    }
}

/// Learn mode. Reached only when the exit is not the real IP. An exit is recorded only when the real IP is known (so
/// the recorded address is provably not the real one) and domain traffic agrees with it.
fn check_learned(
    ip: &str,
    real_ip: Option<&str>,
    domain_differs: bool,
    memory: &mut LineMemory,
    now: Timestamp,
) -> Finding {
    let learned = memory.learned_ip.clone();
    if learned.as_deref() == Some(ip) {
        return Finding::new(codes::EXIT_OK, Verdict::Ok, text::exit_ok(ip));
    }
    if real_ip.is_none() {
        return match learned {
            None => Finding::new(
                codes::EXIT_UNVERIFIED,
                Verdict::Warning,
                text::exit_unverified(ip),
            ),
            Some(previous) => Finding::new(
                codes::EXIT_UNVERIFIED,
                Verdict::Warning,
                text::exit_unverified_changed(ip, &previous),
            ),
        };
    }
    let record = !domain_differs;
    if record {
        memory.learned_ip = Some(ip.to_owned());
        memory.learned_at = Some(now);
    }
    match learned {
        None if record => Finding::new(codes::EXIT_LEARNED, Verdict::Ok, text::exit_learned(ip)),
        None => Finding::new(codes::EXIT_OK, Verdict::Ok, text::exit_ok(ip)),
        Some(previous) => Finding::new(
            codes::EXIT_IP_CHANGED,
            Verdict::Info,
            text::exit_ip_changed(&previous, ip),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_keeps_unreserved() {
        assert_eq!(escape_data("line.example.net"), "line.example.net");
        assert_eq!(escape_data("a b&c"), "a%20b%26c");
    }
}
