//! Exit check behaviour. Tests marked "VerifierTests.X" are ports of the desktop client's tests of the same name.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use qz_engine::line::{ExitCheck, LineId, LineInfo};
use qz_engine::time::ManualClock;
use qz_engine::verify::{
    Cancelled, DnsAttempt, ExitVerifier, Finding, LineMemory, LineMemoryStore, PRIORITY,
    PROBE_ANSWER, PROBE_HOST, ProbeEndpoints, ProbeError, ProbeTransport, ResolveOutcome,
    ResolveResult, Verdict, VerificationResult, codes, verify_with_store,
};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct TransportState {
    exit_ip: Option<String>,
    domain_ip: Option<String>,
    real_ip: Option<String>,
    ddns: Option<Vec<String>>,
    dns_hijacked: bool,
    baidu_ok: bool,
    /// Scripted system DNS answers, one per attempt; when empty, the tunnel's answer (or none if not hijacked).
    dns: VecDeque<ResolveResult>,
    /// The second and later resolves never answer.
    hang_after_first: bool,
    resolve_calls: u32,
    gets: Vec<String>,
}

#[derive(Clone)]
struct FakeTransport(Arc<Mutex<TransportState>>);

impl FakeTransport {
    fn new() -> Self {
        FakeTransport(Arc::new(Mutex::new(TransportState {
            exit_ip: Some(FIXED_IP.into()),
            domain_ip: Some(FIXED_IP.into()),
            real_ip: Some(REAL_IP.into()),
            ddns: Some(vec![DOMAIN_IP.into()]),
            dns_hijacked: true,
            baidu_ok: true,
            ..TransportState::default()
        })))
    }

    fn set(&self, f: impl FnOnce(&mut TransportState)) -> Self {
        f(&mut self.0.lock().unwrap());
        self.clone()
    }

    fn exits(&self, ip: Option<&str>) -> Self {
        self.set(|s| {
            s.exit_ip = ip.map(str::to_owned);
            s.domain_ip = ip.map(str::to_owned);
        })
    }

    fn resolve_calls(&self) -> u32 {
        self.0.lock().unwrap().resolve_calls
    }
}

fn fail<T>() -> Result<T, ProbeError> {
    Err(ProbeError("检测超时".into()))
}

#[async_trait::async_trait]
impl ProbeTransport for FakeTransport {
    async fn get(&self, url: &str, accept: Option<&str>) -> Result<String, ProbeError> {
        let ep = ProbeEndpoints::default();
        let s = {
            self.0.lock().unwrap().gets.push(url.to_owned());
            self.0.lock().unwrap().clone_view()
        };
        if url.starts_with(&ep.doh_url) {
            assert_eq!(accept, Some("application/dns-json"));
            assert_eq!(url, format!("{}?name={FOLLOWED_DOMAIN}&type=A", ep.doh_url));
            return match s.ddns {
                None => fail(),
                Some(ips) => Ok(format!(
                    "{{\"Answer\":[{}]}}",
                    ips.iter()
                        .map(|ip| format!("{{\"type\":1,\"data\":\"{ip}\"}}"))
                        .collect::<Vec<_>>()
                        .join(",")
                )),
            };
        }
        if ep.ip_trace_urls.iter().any(|u| u == url) {
            return s
                .exit_ip
                .map(|ip| format!("fl=1\nip={ip}\nloc=US\n"))
                .map_or_else(fail, Ok);
        }
        if ep.domain_trace_urls.iter().any(|u| u == url) {
            return s
                .domain_ip
                .map(|ip| format!("ip={ip}\n"))
                .map_or_else(fail, Ok);
        }
        if ep.mainland_echo_urls.iter().any(|u| u == url) {
            return s.real_ip.map_or_else(fail, Ok);
        }
        if url == ep.mainland_reach_url {
            return if s.baidu_ok {
                Ok("<html>".into())
            } else {
                fail()
            };
        }
        panic!("unexpected url {url}");
    }

    async fn resolve(&self, host: &str) -> ResolveResult {
        let (scripted, hijacked, hang) = {
            let mut s = self.0.lock().unwrap();
            s.resolve_calls += 1;
            let hang = s.hang_after_first && s.resolve_calls > 1;
            (s.dns.pop_front(), s.dns_hijacked, hang)
        };
        if hang {
            std::future::pending::<()>().await;
        }
        if let Some(r) = scripted {
            return r;
        }
        let addresses = if hijacked && host == PROBE_HOST {
            vec![PROBE_ANSWER.to_owned()]
        } else {
            vec![]
        };
        ResolveResult::of(addresses, Duration::from_millis(3))
    }
}

struct View {
    exit_ip: Option<String>,
    domain_ip: Option<String>,
    real_ip: Option<String>,
    ddns: Option<Vec<String>>,
    baidu_ok: bool,
}

impl TransportState {
    fn clone_view(&self) -> View {
        View {
            exit_ip: self.exit_ip.clone(),
            domain_ip: self.domain_ip.clone(),
            real_ip: self.real_ip.clone(),
            ddns: self.ddns.clone(),
            baidu_ok: self.baidu_ok,
        }
    }
}

fn all() -> Vec<LineInfo> {
    vec![fixed_line(), domain_line()]
}

fn verifier(t: &FakeTransport, clock: &ManualClock) -> ExitVerifier<FakeTransport> {
    ExitVerifier::new(t.clone(), Arc::new(clock.clone())).with_dns_retry_delay(Duration::ZERO)
}

async fn run_with(
    t: &FakeTransport,
    line: &LineInfo,
    lines: &[LineInfo],
    memory: &mut LineMemory,
    clock: &ManualClock,
) -> VerificationResult {
    verifier(t, clock)
        .verify(line, lines, memory, &CancellationToken::new())
        .await
        .unwrap()
}

async fn run(t: &FakeTransport, line: &LineInfo) -> VerificationResult {
    run_with(
        t,
        line,
        &all(),
        &mut LineMemory::default(),
        &ManualClock::new(T0),
    )
    .await
}

fn timeout() -> ResolveResult {
    ResolveResult {
        addresses: vec![],
        outcome: ResolveOutcome::TimedOut,
        error: Some("Timeout".into()),
        elapsed: Duration::from_secs(8),
    }
}

fn nxdomain() -> ResolveResult {
    ResolveResult {
        addresses: vec![],
        outcome: ResolveOutcome::NotFound,
        error: Some("HostNotFound".into()),
        elapsed: Duration::from_millis(40),
    }
}

fn server_failure() -> ResolveResult {
    ResolveResult {
        addresses: vec![],
        outcome: ResolveOutcome::Failed,
        error: Some("TryAgain".into()),
        elapsed: Duration::from_millis(900),
    }
}

fn answer(ips: &[&str]) -> ResolveResult {
    ResolveResult::of(
        ips.iter().map(|s| (*s).to_owned()).collect(),
        Duration::from_millis(20),
    )
}

fn learn_line() -> LineInfo {
    LineInfo {
        id: LineId::new("line-l"),
        name: "线路 L".into(),
        server_ip: Some("203.0.113.50".into()),
        check: ExitCheck::Learn,
        server_is_relay: false,
    }
}

// ------------------------------------------------------------------ ports

/// VerifierTests.Static_exit_match_is_green
#[tokio::test(start_paused = true)]
async fn fixed_exit_match_is_green() {
    let r = run(&FakeTransport::new(), &fixed_line()).await;
    assert_eq!(r.overall(), Verdict::Ok);
    assert!(r.exit_confirmed());
    assert_eq!(r.real_ip.as_deref(), Some(REAL_IP));
}

/// VerifierTests.Exit_equal_to_real_ip_is_a_leak
#[tokio::test(start_paused = true)]
async fn exit_equal_to_real_ip_is_a_leak() {
    let r = run(&FakeTransport::new().exits(Some(REAL_IP)), &fixed_line()).await;
    assert!(r.has(codes::EXIT_LEAK));
    assert_eq!(r.overall(), Verdict::Danger);
    assert_eq!(
        r.worst().unwrap().message,
        format!("海外网站正在用本地真实 IP（{REAL_IP}）访问！")
    );
}

/// VerifierTests.Other_exits_ip_means_switch_did_not_apply
#[tokio::test(start_paused = true)]
async fn other_lines_fixed_ip_means_switch_did_not_apply() {
    let r = run(&FakeTransport::new().exits(Some(FIXED_IP)), &domain_line()).await;
    assert!(r.has(codes::EXIT_MISMATCH));
    assert_eq!(
        r.worst().unwrap().message,
        format!("出口 IP 是另一条线路的（{FIXED_IP}），切换没有生效。")
    );
}

/// VerifierTests #4 (relay landing)
#[tokio::test(start_paused = true)]
async fn relay_line_landing_on_relay_is_flagged() {
    let r = run(&FakeTransport::new().exits(Some(RELAY_IP)), &domain_line()).await;
    assert!(r.has(codes::EXIT_VIA_RELAY));
}

/// VerifierTests #5 (domain match remembered)
#[tokio::test(start_paused = true)]
async fn domain_line_matching_its_domain_is_green_and_remembered() {
    let mut memory = LineMemory::default();
    let t = FakeTransport::new().exits(Some(DOMAIN_IP));
    let r = run_with(
        &t,
        &domain_line(),
        &all(),
        &mut memory,
        &ManualClock::new(T0),
    )
    .await;
    assert_eq!(r.overall(), Verdict::Ok);
    assert_eq!(memory.last_confirmed_ip.as_deref(), Some(DOMAIN_IP));
    assert!(r.expected_ips.contains(&DOMAIN_IP.to_owned()));
    assert_eq!(
        r.find(&[codes::EXIT_OK]).unwrap().message,
        format!("出口 IP 已核对：{DOMAIN_IP}（跟随域名）")
    );
}

/// VerifierTests #6 (grace period, then red)
#[tokio::test(start_paused = true)]
async fn domain_change_gets_grace_period_then_turns_red() {
    let clock = ManualClock::new(T0);
    let mut memory = LineMemory::default();
    let t = FakeTransport::new().exits(Some("192.0.2.99"));
    assert!(
        run_with(&t, &domain_line(), &all(), &mut memory, &clock)
            .await
            .has(codes::DDNS_CHANGING)
    );
    clock.advance(Duration::from_secs(300));
    assert_eq!(
        run_with(&t, &domain_line(), &all(), &mut memory, &clock)
            .await
            .overall(),
        Verdict::Warning
    );
    clock.advance(Duration::from_secs(360));
    assert!(
        run_with(&t, &domain_line(), &all(), &mut memory, &clock)
            .await
            .has(codes::EXIT_MISMATCH)
    );
    t.set(|s| s.ddns = Some(vec!["192.0.2.99".into()]));
    assert_eq!(
        run_with(&t, &domain_line(), &all(), &mut memory, &clock)
            .await
            .overall(),
        Verdict::Ok
    );
    assert_eq!(memory.first_mismatch_at, None);
}

/// VerifierTests.Ddns_lookup_failure_is_a_warning_not_a_pass
#[tokio::test(start_paused = true)]
async fn domain_lookup_failure_is_a_warning_not_a_pass() {
    let r = run(
        &FakeTransport::new()
            .exits(Some(DOMAIN_IP))
            .set(|s| s.ddns = None),
        &domain_line(),
    )
    .await;
    assert!(r.has(codes::DDNS_UNVERIFIED));
    assert!(!r.exit_confirmed());
}

/// VerifierTests #8 (colocated, not a leak)
#[tokio::test(start_paused = true)]
async fn being_inside_the_exit_network_is_colocated_not_leak() {
    let t = FakeTransport::new()
        .exits(Some(DOMAIN_IP))
        .set(|s| s.real_ip = Some(DOMAIN_IP.into()));
    let r = run(&t, &domain_line()).await;
    assert!(r.has(codes::COLOCATED));
    assert_eq!(r.overall(), Verdict::Info);
}

/// VerifierTests.Mainland_traffic_through_tunnel_is_split_broken
#[tokio::test(start_paused = true)]
async fn mainland_traffic_through_tunnel_is_split_broken() {
    let r = run(
        &FakeTransport::new().set(|s| s.real_ip = Some(FIXED_IP.into())),
        &fixed_line(),
    )
    .await;
    assert!(r.has(codes::SPLIT_BROKEN));
    assert_eq!(r.overall(), Verdict::Warning);
}

/// VerifierTests.Domain_traffic_on_different_exit_is_danger
#[tokio::test(start_paused = true)]
async fn domain_traffic_on_different_exit_is_danger() {
    let r = run(
        &FakeTransport::new().set(|s| s.domain_ip = Some("203.0.113.55".into())),
        &fixed_line(),
    )
    .await;
    assert!(r.has(codes::DOMAIN_EXIT_MISMATCH));
    assert_eq!(r.overall(), Verdict::Danger);
}

/// VerifierTests.Dns_not_through_tunnel_is_warned
#[tokio::test(start_paused = true)]
async fn dns_not_through_tunnel_is_warned() {
    let r = run(
        &FakeTransport::new().set(|s| s.dns_hijacked = false),
        &fixed_line(),
    )
    .await;
    assert!(r.has(codes::DNS_BYPASS));
    assert_eq!(r.dns_through_tunnel, Some(false));
}

/// VerifierTests.Dns_through_tunnel_asks_once_and_passes
#[tokio::test(start_paused = true)]
async fn dns_through_tunnel_asks_once_and_passes() {
    let t = FakeTransport::new();
    let r = run(&t, &fixed_line()).await;
    assert_eq!(r.dns_through_tunnel, Some(true));
    assert!(!r.has(codes::DNS_BYPASS) && !r.has(codes::DNS_PROBE_FAILED));
    assert_eq!(t.resolve_calls(), 1);
    assert_eq!(
        r.dns_attempts,
        vec![DnsAttempt {
            outcome: ResolveOutcome::Answered,
            error: None,
            elapsed_ms: 3,
            probe_answered: true
        }]
    );
}

/// VerifierTests.Wrong_dns_answer_is_a_bypass_at_once
#[tokio::test(start_paused = true)]
async fn wrong_dns_answer_is_a_bypass_at_once() {
    let t = FakeTransport::new().set(|s| s.dns.push_back(answer(&["203.0.113.7"])));
    let r = run(&t, &fixed_line()).await;
    assert!(r.has(codes::DNS_BYPASS));
    assert!(!r.has(codes::DNS_PROBE_FAILED));
    assert_eq!(r.dns_through_tunnel, Some(false));
    assert_eq!(t.resolve_calls(), 1);
    assert_eq!(r.overall(), Verdict::Warning);
}

/// VerifierTests.Dns_timeout_is_not_a_bypass
#[tokio::test(start_paused = true)]
async fn dns_timeout_is_not_a_bypass() {
    let t = FakeTransport::new().set(|s| {
        s.dns.push_back(timeout());
        s.dns.push_back(timeout());
    });
    let r = run(&t, &fixed_line()).await;
    assert!(!r.has(codes::DNS_BYPASS));
    assert!(r.has(codes::DNS_PROBE_FAILED));
    assert_eq!(r.dns_through_tunnel, None);
    assert_eq!(t.resolve_calls(), 2);
    assert_eq!(r.overall(), Verdict::Warning);
    assert_eq!(
        r.worst().unwrap().message,
        "暂时无法检测系统 DNS，稍后自动复查。"
    );
    let attempt = DnsAttempt {
        outcome: ResolveOutcome::TimedOut,
        error: Some("Timeout".into()),
        elapsed_ms: 8000,
        probe_answered: false,
    };
    assert_eq!(r.dns_attempts, vec![attempt.clone(), attempt]);
    assert!(r.exit_confirmed());
}

/// VerifierTests.Dns_server_failure_is_not_a_bypass
#[tokio::test(start_paused = true)]
async fn dns_server_failure_is_not_a_bypass() {
    let t = FakeTransport::new().set(|s| {
        s.dns.push_back(server_failure());
        s.dns.push_back(server_failure());
    });
    let r = run(&t, &fixed_line()).await;
    assert!(!r.has(codes::DNS_BYPASS));
    assert!(r.has(codes::DNS_PROBE_FAILED));
    assert_eq!(
        r.dns_attempts.last().unwrap().error.as_deref(),
        Some("TryAgain")
    );
}

/// VerifierTests.Dns_success_on_the_retry_raises_nothing
#[tokio::test(start_paused = true)]
async fn dns_success_on_the_retry_raises_nothing() {
    for failure in [timeout(), server_failure(), nxdomain()] {
        let outcome = failure.outcome;
        let t = FakeTransport::new().set(|s| s.dns.push_back(failure));
        let r = run(&t, &fixed_line()).await;
        assert_eq!(t.resolve_calls(), 2);
        assert_eq!(r.dns_through_tunnel, Some(true));
        assert_eq!(r.overall(), Verdict::Ok);
        assert!(!r.findings.iter().any(|f| f.code.starts_with("DNS_")));
        let outcomes: Vec<ResolveOutcome> = r.dns_attempts.iter().map(|a| a.outcome).collect();
        assert_eq!(outcomes, vec![outcome, ResolveOutcome::Answered]);
    }
}

/// VerifierTests.Dns_retry_uses_the_last_attempt
#[tokio::test(start_paused = true)]
async fn dns_retry_uses_the_last_attempt() {
    let t = FakeTransport::new().set(|s| s.dns.push_back(answer(&[PROBE_ANSWER])));
    assert_eq!(run(&t, &fixed_line()).await.dns_through_tunnel, Some(true));
    let t = FakeTransport::new().set(|s| {
        s.dns.push_back(timeout());
        s.dns.push_back(answer(&["203.0.113.7"]));
    });
    assert!(run(&t, &fixed_line()).await.has(codes::DNS_BYPASS));
}

/// VerifierTests.Nxdomain_is_a_bypass_only_while_the_network_works
#[tokio::test(start_paused = true)]
async fn nxdomain_is_a_bypass_only_while_the_network_works() {
    let t = FakeTransport::new().set(|s| {
        s.dns.push_back(nxdomain());
        s.dns.push_back(nxdomain());
    });
    let r = run(&t, &fixed_line()).await;
    assert!(r.has(codes::DNS_BYPASS));
    assert_eq!(r.dns_through_tunnel, Some(false));
    assert_eq!(t.resolve_calls(), 2);

    let offline = FakeTransport::new().exits(None).set(|s| {
        s.real_ip = None;
        s.baidu_ok = false;
        s.dns.push_back(nxdomain());
        s.dns.push_back(nxdomain());
    });
    let o = run(&offline, &fixed_line()).await;
    assert!(!o.has(codes::DNS_BYPASS));
    assert!(o.has(codes::DNS_PROBE_FAILED));
    assert_eq!(o.dns_through_tunnel, None);
}

/// VerifierTests.Resolver_errors_are_classified
#[test]
fn resolver_errors_are_classified() {
    let cases = [
        ("HostNotFound", ResolveOutcome::NotFound),
        ("NoData", ResolveOutcome::NotFound),
        ("TryAgain", ResolveOutcome::Failed),
        ("NetworkUnreachable", ResolveOutcome::Failed),
        ("TimedOut", ResolveOutcome::TimedOut),
    ];
    for (name, expected) in cases {
        assert_eq!(ResolveOutcome::from_error_name(name), expected, "{name}");
    }
}

/// VerifierTests.Offline_headline_is_the_exit_probe_not_dns
#[tokio::test(start_paused = true)]
async fn offline_headline_is_the_exit_probe_not_dns() {
    let t = FakeTransport::new().exits(None).set(|s| {
        s.real_ip = None;
        s.baidu_ok = false;
        s.dns.push_back(timeout());
        s.dns.push_back(timeout());
    });
    let r = run(&t, &fixed_line()).await;
    assert!(
        r.has(codes::DNS_PROBE_FAILED)
            && r.has(codes::CHINA_UNREACHABLE)
            && r.has(codes::EXIT_PROBE_FAILED)
    );
    assert_eq!(r.findings[0].code, codes::DNS_PROBE_FAILED);
    assert_eq!(r.worst().unwrap().code, codes::EXIT_PROBE_FAILED);
}

fn with_findings(findings: &[(&str, Verdict)]) -> VerificationResult {
    VerificationResult::with_findings(
        a(),
        T0,
        findings
            .iter()
            .map(|(c, v)| Finding::new(c, *v, *c))
            .collect(),
    )
}

/// VerifierTests.Worst_prefers_level_then_fixed_priority
#[test]
fn worst_prefers_level_then_fixed_priority() {
    let w = Verdict::Warning;
    let worst = |f: &[(&str, Verdict)]| with_findings(f).worst().map(|x| x.code.clone());
    assert_eq!(
        worst(&[
            ("DNS_PROBE_FAILED", w),
            ("DNS_BYPASS", w),
            ("EXIT_PROBE_FAILED", w)
        ])
        .as_deref(),
        Some("EXIT_PROBE_FAILED")
    );
    assert_eq!(
        worst(&[
            ("DNS_PROBE_FAILED", w),
            ("DOMAIN_PROBE_FAILED", w),
            ("CHINA_UNREACHABLE", w)
        ])
        .as_deref(),
        Some("CHINA_UNREACHABLE")
    );
    assert_eq!(
        worst(&[("DNS_BYPASS", w), ("DOMAIN_PROBE_FAILED", w)]).as_deref(),
        Some("DNS_BYPASS")
    );
    assert_eq!(
        worst(&[("DNS_PROBE_FAILED", w), ("DOMAIN_PROBE_FAILED", w)]).as_deref(),
        Some("DOMAIN_PROBE_FAILED")
    );
    // A higher level always wins, whatever its place in the list.
    assert_eq!(
        worst(&[
            ("EXIT_PROBE_FAILED", w),
            ("EXIT_UNREACHABLE", Verdict::Danger)
        ])
        .as_deref(),
        Some("EXIT_UNREACHABLE")
    );
    assert_eq!(
        worst(&[
            ("DOMAIN_EXIT_MISMATCH", Verdict::Danger),
            ("EXIT_MISMATCH", Verdict::Danger)
        ])
        .as_deref(),
        Some("EXIT_MISMATCH")
    );
    // Codes the list does not know come after the known ones, in their own order.
    assert_eq!(
        worst(&[("SOMETHING_NEW", w), ("DNS_PROBE_FAILED", w)]).as_deref(),
        Some("DNS_PROBE_FAILED")
    );
    assert_eq!(
        worst(&[("NEW_A", w), ("NEW_B", w)]).as_deref(),
        Some("NEW_A")
    );
    assert_eq!(
        worst(&[
            ("EXIT_OK", Verdict::Ok),
            ("COLOCATED", Verdict::Info),
            ("EXIT_IP_CHANGED", Verdict::Info)
        ]),
        None
    );
    // New codes of the generalized check sit with their kin.
    assert_eq!(
        worst(&[("DOMAIN_PROBE_FAILED", w), ("EXIT_UNVERIFIED", w)]).as_deref(),
        Some("EXIT_UNVERIFIED")
    );
    assert_eq!(
        worst(&[("EXIT_UNVERIFIED", w), ("DNS_BYPASS", w)]).as_deref(),
        Some("DNS_BYPASS")
    );
}

/// VerifierTests.Every_warning_and_danger_code_has_a_priority
#[test]
fn every_warning_and_danger_code_has_a_priority() {
    let mut codes_list = vec![
        "EXIT_LEAK",
        "EXIT_MISMATCH",
        "EXIT_VIA_RELAY",
        "DOMAIN_EXIT_MISMATCH",
        "EXIT_UNREACHABLE",
        "EXIT_PROBE_FAILED",
        "DOMAIN_PROBE_FAILED",
        "SPLIT_BROKEN",
        "CHINA_UNREACHABLE",
        "DDNS_UNVERIFIED",
        "DDNS_CHANGING",
        "DNS_BYPASS",
        "DNS_PROBE_FAILED",
        "EXIT_UNVERIFIED",
    ];
    codes_list.sort_unstable();
    let mut priority = PRIORITY.to_vec();
    priority.sort_unstable();
    assert_eq!(codes_list, priority);
    let pos = |c: &str| PRIORITY.iter().position(|x| *x == c).unwrap();
    assert!(pos("EXIT_PROBE_FAILED") < pos("DNS_PROBE_FAILED"));
    assert!(pos("CHINA_UNREACHABLE") < pos("DNS_PROBE_FAILED"));
}

/// VerifierTests.Cancelling_during_the_dns_retry_stops_the_round
#[tokio::test(start_paused = true)]
async fn cancelling_during_the_dns_retry_stops_the_round() {
    let t = FakeTransport::new().set(|s| s.dns.push_back(timeout()));
    let v = ExitVerifier::new(t.clone(), Arc::new(ManualClock::new(T0)))
        .with_dns_retry_delay(Duration::from_secs(30));
    let cancel = CancellationToken::new();
    let started = tokio::time::Instant::now();
    let mut memory = LineMemory::default();
    let line = fixed_line();
    let lines = all();
    let (result, ()) = tokio::join!(v.verify(&line, &lines, &mut memory, &cancel), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        cancel.cancel();
    });
    assert_eq!(result, Err(Cancelled));
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(t.resolve_calls(), 1);
}

/// VerifierTests.Exit_probe_failure_is_warning_with_reason
#[tokio::test(start_paused = true)]
async fn exit_probe_failure_is_warning_with_reason() {
    let r = run(
        &FakeTransport::new().set(|s| s.exit_ip = None),
        &fixed_line(),
    )
    .await;
    assert!(r.has(codes::EXIT_PROBE_FAILED));
    assert!(r.worst().unwrap().message.contains("检测超时"));
    assert!(!r.exit_confirmed());
}

/// VerifierTests.China_unreachable_only_when_both_mainland_probes_fail
#[tokio::test(start_paused = true)]
async fn china_unreachable_only_when_both_mainland_probes_fail() {
    assert!(
        !run(
            &FakeTransport::new().set(|s| s.real_ip = None),
            &fixed_line()
        )
        .await
        .has(codes::CHINA_UNREACHABLE)
    );
    let t = FakeTransport::new().set(|s| {
        s.real_ip = None;
        s.baidu_ok = false;
    });
    assert!(run(&t, &fixed_line()).await.has(codes::CHINA_UNREACHABLE));
}

// VerifierTests.Trace_parsing and Echo_parsing are ported as unit tests in src/verify/parse.rs.

// ------------------------------------------------------------------ timing of the DNS retry

#[tokio::test(start_paused = true)]
async fn second_dns_attempt_is_cut_off_after_four_seconds() {
    let t = FakeTransport::new().set(|s| {
        s.dns.push_back(timeout());
        s.hang_after_first = true;
    });
    let v = ExitVerifier::new(t.clone(), Arc::new(ManualClock::new(T0)));
    let started = tokio::time::Instant::now();
    let r = v
        .verify(
            &fixed_line(),
            &all(),
            &mut LineMemory::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        started.elapsed(),
        Duration::from_millis(5500),
        "1.5 s delay + 4 s limit"
    );
    assert_eq!(r.dns_attempts.len(), 2);
    assert_eq!(
        r.dns_attempts[1],
        DnsAttempt {
            outcome: ResolveOutcome::TimedOut,
            error: Some("Timeout".into()),
            elapsed_ms: 4000,
            probe_answered: false
        }
    );
    assert!(r.has(codes::DNS_PROBE_FAILED));
}

#[tokio::test(start_paused = true)]
async fn cancelled_before_start_returns_at_once_and_keeps_memory() {
    let t = FakeTransport::new().exits(Some("203.0.113.77"));
    let cancel = CancellationToken::new();
    cancel.cancel();
    let mut memory = LineMemory::default();
    let r = verifier(&t, &ManualClock::new(T0))
        .verify(&learn_line(), &all(), &mut memory, &cancel)
        .await;
    assert_eq!(r, Err(Cancelled));
    assert_eq!(memory, LineMemory::default());
}

// ------------------------------------------------------------------ learn mode

#[tokio::test(start_paused = true)]
async fn learn_mode_records_the_first_exit() {
    let t = FakeTransport::new().exits(Some("203.0.113.77"));
    let mut memory = LineMemory::default();
    let r = run_with(
        &t,
        &learn_line(),
        &all(),
        &mut memory,
        &ManualClock::new(T0),
    )
    .await;
    assert_eq!(r.overall(), Verdict::Ok);
    assert!(r.exit_confirmed());
    assert_eq!(memory.learned_ip.as_deref(), Some("203.0.113.77"));
    assert_eq!(memory.learned_at, Some(T0));
    assert!(!r.has(codes::EXIT_OK), "a first record is not a match");
    assert_eq!(
        r.find(&[codes::EXIT_LEARNED]).unwrap().message,
        "出口 IP 已核对：203.0.113.77（已记为这条线路的出口 IP）"
    );
    assert_eq!(r.find(&[codes::EXIT_LEARNED]).unwrap().verdict, Verdict::Ok);
    assert!(
        r.expected_ips.is_empty(),
        "nothing was expected before this round"
    );

    let again = run_with(
        &t,
        &learn_line(),
        &all(),
        &mut memory,
        &ManualClock::new(T0),
    )
    .await;
    assert_eq!(
        again.find(&[codes::EXIT_OK]).unwrap().message,
        "出口 IP 已核对：203.0.113.77"
    );
    assert_eq!(again.expected_ips, vec!["203.0.113.77".to_owned()]);
}

#[tokio::test(start_paused = true)]
async fn learn_mode_change_is_information_not_a_fault() {
    let t = FakeTransport::new().exits(Some("203.0.113.78"));
    let mut memory = LineMemory {
        learned_ip: Some("203.0.113.77".into()),
        ..LineMemory::default()
    };
    let r = run_with(
        &t,
        &learn_line(),
        &all(),
        &mut memory,
        &ManualClock::new(T0),
    )
    .await;
    assert!(r.has(codes::EXIT_IP_CHANGED));
    assert_eq!(r.overall(), Verdict::Info);
    assert!(r.exit_confirmed());
    assert!(r.worst().is_none());
    assert_eq!(memory.learned_ip.as_deref(), Some("203.0.113.78"));
    assert_eq!(
        r.find(&[codes::EXIT_IP_CHANGED]).unwrap().message,
        "出口 IP 变了：203.0.113.77 → 203.0.113.78。不少线路的出口 IP 本来就会变化，这不算故障。"
    );
}

#[tokio::test(start_paused = true)]
async fn learn_mode_never_learns_the_real_ip() {
    let t = FakeTransport::new().exits(Some(REAL_IP));
    let mut memory = LineMemory::default();
    let r = run_with(
        &t,
        &learn_line(),
        &all(),
        &mut memory,
        &ManualClock::new(T0),
    )
    .await;
    assert!(r.has(codes::EXIT_LEAK));
    assert!(!r.has(codes::SPLIT_BROKEN));
    assert_eq!(memory.learned_ip, None);

    // Even an address recorded earlier is a leak once it is the real IP.
    let mut memory = LineMemory {
        learned_ip: Some(REAL_IP.into()),
        ..LineMemory::default()
    };
    let r = run_with(
        &t,
        &learn_line(),
        &all(),
        &mut memory,
        &ManualClock::new(T0),
    )
    .await;
    assert!(r.has(codes::EXIT_LEAK));
}

#[tokio::test(start_paused = true)]
async fn learn_mode_without_the_real_ip_does_not_record() {
    let t = FakeTransport::new()
        .exits(Some("203.0.113.77"))
        .set(|s| s.real_ip = None);
    let mut memory = LineMemory::default();
    let r = run_with(
        &t,
        &learn_line(),
        &all(),
        &mut memory,
        &ManualClock::new(T0),
    )
    .await;
    assert!(r.has(codes::EXIT_UNVERIFIED));
    assert_eq!(r.overall(), Verdict::Warning);
    assert!(!r.exit_confirmed());
    assert_eq!(memory.learned_ip, None);

    // With a matching record the exit is confirmed even without the real IP.
    let mut memory = LineMemory {
        learned_ip: Some("203.0.113.77".into()),
        ..LineMemory::default()
    };
    assert_eq!(
        run_with(
            &t,
            &learn_line(),
            &all(),
            &mut memory,
            &ManualClock::new(T0)
        )
        .await
        .overall(),
        Verdict::Ok
    );

    let mut memory = LineMemory {
        learned_ip: Some("203.0.113.70".into()),
        ..LineMemory::default()
    };
    let r = run_with(
        &t,
        &learn_line(),
        &all(),
        &mut memory,
        &ManualClock::new(T0),
    )
    .await;
    assert!(r.has(codes::EXIT_UNVERIFIED));
    assert_eq!(memory.learned_ip.as_deref(), Some("203.0.113.70"));
}

#[tokio::test(start_paused = true)]
async fn learn_mode_does_not_record_when_domain_traffic_disagrees() {
    let t = FakeTransport::new().set(|s| {
        s.exit_ip = Some("203.0.113.77".into());
        s.domain_ip = Some("203.0.113.88".into());
    });
    let mut memory = LineMemory::default();
    let r = run_with(
        &t,
        &learn_line(),
        &all(),
        &mut memory,
        &ManualClock::new(T0),
    )
    .await;
    assert!(r.has(codes::DOMAIN_EXIT_MISMATCH));
    assert_eq!(memory.learned_ip, None);
    assert_eq!(
        r.find(&[codes::EXIT_OK]).unwrap().message,
        "出口 IP 已核对：203.0.113.77"
    );
}

#[tokio::test(start_paused = true)]
async fn learn_mode_still_catches_another_lines_fixed_exit() {
    let t = FakeTransport::new().exits(Some(FIXED_IP));
    let mut memory = LineMemory::default();
    let r = run_with(
        &t,
        &learn_line(),
        &all(),
        &mut memory,
        &ManualClock::new(T0),
    )
    .await;
    assert!(r.has(codes::EXIT_MISMATCH));
    assert_eq!(memory.learned_ip, None);
}

#[tokio::test(start_paused = true)]
async fn learn_mode_still_checks_dns_split_and_domain() {
    let t = FakeTransport::new().set(|s| {
        s.exit_ip = Some("203.0.113.77".into());
        s.domain_ip = Some("203.0.113.77".into());
        s.dns_hijacked = false;
        s.real_ip = None;
        s.baidu_ok = false;
    });
    let mut memory = LineMemory {
        learned_ip: Some("203.0.113.77".into()),
        ..LineMemory::default()
    };
    let r = run_with(
        &t,
        &learn_line(),
        &all(),
        &mut memory,
        &ManualClock::new(T0),
    )
    .await;
    assert!(r.has(codes::DNS_BYPASS));
    assert!(r.has(codes::CHINA_UNREACHABLE));
    assert!(r.has(codes::EXIT_OK));
}

// ------------------------------------------------------------------ fixed-IP mode

#[tokio::test(start_paused = true)]
async fn fixed_mode_accepts_any_listed_address_or_network() {
    let line = LineInfo {
        check: ExitCheck::FixedIp {
            ips: vec!["192.0.2.1".into(), "203.0.113.64/26".into()],
        },
        ..fixed_line()
    };
    let lines = vec![line.clone(), domain_line()];
    let t = FakeTransport::new().exits(Some("203.0.113.100"));
    let r = run_with(
        &t,
        &line,
        &lines,
        &mut LineMemory::default(),
        &ManualClock::new(T0),
    )
    .await;
    assert_eq!(r.overall(), Verdict::Ok);
    assert_eq!(
        r.expected_ips,
        vec!["192.0.2.1".to_owned(), "203.0.113.64/26".to_owned()]
    );

    let t = FakeTransport::new().exits(Some("203.0.113.10"));
    let r = run_with(
        &t,
        &line,
        &lines,
        &mut LineMemory::default(),
        &ManualClock::new(T0),
    )
    .await;
    assert!(r.has(codes::EXIT_MISMATCH));
    assert_eq!(
        r.worst().unwrap().message,
        "出口 IP 203.0.113.10 与固定 IP 192.0.2.1、203.0.113.64/26 不一致。"
    );
}

#[tokio::test(start_paused = true)]
async fn fixed_mode_mismatch_equal_to_real_ip_is_a_leak() {
    let t = FakeTransport::new().exits(Some(REAL_IP));
    let r = run(&t, &fixed_line()).await;
    assert!(r.has(codes::EXIT_LEAK));
    assert!(!r.has(codes::EXIT_MISMATCH));
}

#[tokio::test(start_paused = true)]
async fn fixed_mode_match_equal_to_real_ip_is_split_broken_not_leak() {
    // Same as the desktop client: a matching fixed exit is accepted; the real IP equal to it means mainland
    // traffic went through the tunnel.
    let t = FakeTransport::new().set(|s| s.real_ip = Some(FIXED_IP.into()));
    let r = run(&t, &fixed_line()).await;
    assert!(r.has(codes::EXIT_OK) && r.has(codes::SPLIT_BROKEN));
    assert!(!r.has(codes::EXIT_LEAK));
}

#[tokio::test(start_paused = true)]
async fn backup_line_sharing_a_fixed_exit_is_not_another_lines_ip() {
    let backup = LineInfo {
        id: LineId::new("line-a-tcp"),
        name: "Line A TCP".into(),
        ..fixed_line()
    };
    let lines = vec![fixed_line(), backup.clone(), domain_line()];
    let r = run_with(
        &FakeTransport::new(),
        &backup,
        &lines,
        &mut LineMemory::default(),
        &ManualClock::new(T0),
    )
    .await;
    assert_eq!(r.overall(), Verdict::Ok);
}

#[tokio::test(start_paused = true)]
async fn real_ip_equal_to_another_lines_fixed_exit_is_reported_as_leak() {
    let t = FakeTransport::new()
        .exits(Some(FIXED_IP))
        .set(|s| s.real_ip = Some(FIXED_IP.into()));
    let r = run(&t, &domain_line()).await;
    assert!(r.has(codes::EXIT_LEAK));
}

// ------------------------------------------------------------------ relay switch

#[tokio::test(start_paused = true)]
async fn relay_check_is_off_unless_the_line_says_so() {
    // A line whose server is its exit (the common case): exit equal to its server is fine.
    let direct = LineInfo {
        id: LineId::new("line-d"),
        name: "线路 D".into(),
        server_ip: Some("203.0.113.30".into()),
        check: ExitCheck::Learn,
        server_is_relay: false,
    };
    let lines = vec![direct.clone(), domain_line()];
    let t = FakeTransport::new().exits(Some("203.0.113.30"));
    let r = run_with(
        &t,
        &direct,
        &lines,
        &mut LineMemory::default(),
        &ManualClock::new(T0),
    )
    .await;
    assert!(!r.has(codes::EXIT_VIA_RELAY));
    assert_eq!(r.overall(), Verdict::Ok);

    // Landing on another line's relay is not flagged for it either.
    let t = FakeTransport::new().exits(Some(RELAY_IP));
    let r = run_with(
        &t,
        &direct,
        &lines,
        &mut LineMemory::default(),
        &ManualClock::new(T0),
    )
    .await;
    assert!(!r.has(codes::EXIT_VIA_RELAY));
    // (Several lines often share one server, or one line fronts another's server: a learning line
    // simply learns that exit; nothing is danger.)
    assert_ne!(r.overall(), Verdict::Danger);
    // A line that names its exit still notices it is somewhere else.
    let fixed = LineInfo {
        check: ExitCheck::FixedIp {
            ips: vec!["198.51.100.40".into()],
        },
        ..direct.clone()
    };
    let lines_fixed = vec![fixed.clone(), domain_line()];
    let r = run_with(
        &t,
        &fixed,
        &lines_fixed,
        &mut LineMemory::default(),
        &ManualClock::new(T0),
    )
    .await;
    assert!(!r.has(codes::EXIT_VIA_RELAY));
    assert!(r.has(codes::EXIT_MISMATCH));

    // Declared as a relay: its own server and any line's server are flagged.
    let relay = LineInfo {
        server_is_relay: true,
        ..direct.clone()
    };
    let lines = vec![relay.clone(), domain_line()];
    for ip in ["203.0.113.30", RELAY_IP] {
        let t = FakeTransport::new().exits(Some(ip));
        let r = run_with(
            &t,
            &relay,
            &lines,
            &mut LineMemory::default(),
            &ManualClock::new(T0),
        )
        .await;
        assert!(r.has(codes::EXIT_VIA_RELAY), "{ip}");
        assert_eq!(
            r.worst().unwrap().message,
            format!("出口 IP 落在了中转服务器上（{ip}），不是线路的落地 IP。")
        );
    }
}

#[tokio::test(start_paused = true)]
async fn relay_line_with_a_fixed_exit_equal_to_a_server_is_fine() {
    let line = LineInfo {
        check: ExitCheck::FixedIp {
            ips: vec![RELAY_IP.into()],
        },
        ..domain_line()
    };
    let lines = vec![fixed_line(), line.clone()];
    let t = FakeTransport::new().exits(Some(RELAY_IP));
    let r = run_with(
        &t,
        &line,
        &lines,
        &mut LineMemory::default(),
        &ManualClock::new(T0),
    )
    .await;
    assert_eq!(r.overall(), Verdict::Ok);
}

// ------------------------------------------------------------------ follow-domain extras

#[tokio::test(start_paused = true)]
async fn domain_lookup_failure_mentions_the_last_confirmed_exit() {
    let t = FakeTransport::new()
        .exits(Some(DOMAIN_IP))
        .set(|s| s.ddns = None);
    let mut memory = LineMemory {
        last_confirmed_ip: Some(DOMAIN_IP.into()),
        ..LineMemory::default()
    };
    let r = run_with(
        &t,
        &domain_line(),
        &all(),
        &mut memory,
        &ManualClock::new(T0),
    )
    .await;
    assert_eq!(
        r.worst().unwrap().message,
        format!("暂时查不到所跟随域名的解析结果，出口 IP {DOMAIN_IP} 与上次确认的 IP 相同。")
    );
    // An empty answer counts as "could not resolve" too.
    let t = FakeTransport::new()
        .exits(Some(DOMAIN_IP))
        .set(|s| s.ddns = Some(vec![]));
    let r = run_with(
        &t,
        &domain_line(),
        &all(),
        &mut LineMemory::default(),
        &ManualClock::new(T0),
    )
    .await;
    assert!(r.has(codes::DDNS_UNVERIFIED));
}

#[tokio::test(start_paused = true)]
async fn domain_mismatch_equal_to_real_ip_is_a_leak() {
    let t = FakeTransport::new().exits(Some(REAL_IP));
    let r = run(&t, &domain_line()).await;
    assert!(r.has(codes::EXIT_LEAK));
}

#[tokio::test(start_paused = true)]
async fn grace_of_zero_minutes_still_allows_one_minute() {
    let line = LineInfo {
        check: ExitCheck::FollowDomain {
            domain: FOLLOWED_DOMAIN.into(),
            grace_minutes: 0,
        },
        ..domain_line()
    };
    let clock = ManualClock::new(T0);
    let mut memory = LineMemory::default();
    let t = FakeTransport::new().exits(Some("192.0.2.99"));
    assert!(
        run_with(&t, &line, &all(), &mut memory, &clock)
            .await
            .has(codes::DDNS_CHANGING)
    );
    clock.advance(Duration::from_secs(59));
    assert!(
        run_with(&t, &line, &all(), &mut memory, &clock)
            .await
            .has(codes::DDNS_CHANGING)
    );
    clock.advance(Duration::from_secs(1));
    assert!(
        run_with(&t, &line, &all(), &mut memory, &clock)
            .await
            .has(codes::EXIT_MISMATCH)
    );
}

// ------------------------------------------------------------------ many lines and storage

#[tokio::test(start_paused = true)]
async fn any_number_of_lines_is_handled() {
    let mut lines: Vec<LineInfo> = (0..40)
        .map(|n| LineInfo {
            id: LineId::new(format!("line-{n}")),
            name: format!("线路 {n}"),
            server_ip: Some(format!("198.51.100.{}", n + 1)),
            check: if n % 2 == 0 {
                ExitCheck::Learn
            } else {
                ExitCheck::FixedIp {
                    ips: vec![format!("203.0.113.{}", n + 100)],
                }
            },
            server_is_relay: false,
        })
        .collect();
    lines.push(fixed_line());
    let target = lines[10].clone();
    // The exit is line 11's fixed address: the switch did not apply.
    let t = FakeTransport::new().exits(Some("203.0.113.111"));
    let r = run_with(
        &t,
        &target,
        &lines,
        &mut LineMemory::default(),
        &ManualClock::new(T0),
    )
    .await;
    assert!(r.has(codes::EXIT_MISMATCH));
    // Its own address passes.
    let own = lines[11].clone();
    let r = run_with(
        &t,
        &own,
        &lines,
        &mut LineMemory::default(),
        &ManualClock::new(T0),
    )
    .await;
    assert_eq!(r.overall(), Verdict::Ok);
}

#[derive(Default)]
struct MemoryStore(Mutex<Vec<(LineId, LineMemory)>>);

impl LineMemoryStore for MemoryStore {
    fn load(&self, line: &LineId) -> LineMemory {
        self.0
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == line)
            .map(|(_, m)| m.clone())
            .unwrap_or_default()
    }
    fn save(&self, line: &LineId, memory: &LineMemory) {
        let mut v = self.0.lock().unwrap();
        v.retain(|(id, _)| id != line);
        v.push((line.clone(), memory.clone()));
    }
}

#[tokio::test(start_paused = true)]
async fn store_helper_persists_memory_per_line() {
    let store = MemoryStore::default();
    let t = FakeTransport::new().exits(Some("203.0.113.77"));
    let v = verifier(&t, &ManualClock::new(T0));
    let cancel = CancellationToken::new();
    verify_with_store(&v, &learn_line(), &all(), &store, &cancel)
        .await
        .unwrap();
    assert_eq!(
        store.load(&learn_line().id).learned_ip.as_deref(),
        Some("203.0.113.77")
    );
    assert_eq!(store.load(&a()), LineMemory::default());
}

#[tokio::test(start_paused = true)]
async fn result_round_trips_through_json() {
    let r = run(&FakeTransport::new(), &fixed_line()).await;
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(json["line_id"], "line-a");
    assert_eq!(json["findings"][0]["verdict"], "Ok");
    assert_eq!(json["dns_attempts"][0]["outcome"], "Answered");
    let back: VerificationResult = serde_json::from_value(json).unwrap();
    assert_eq!(back, r);
}

#[tokio::test(start_paused = true)]
async fn endpoints_are_tried_in_order() {
    let t = FakeTransport::new().set(|s| s.real_ip = None);
    run(&t, &fixed_line()).await;
    let gets = t.0.lock().unwrap().gets.clone();
    let ep = ProbeEndpoints::default();
    let echo: Vec<&String> = gets
        .iter()
        .filter(|g| ep.mainland_echo_urls.contains(g))
        .collect();
    assert_eq!(
        echo,
        vec![&ep.mainland_echo_urls[0], &ep.mainland_echo_urls[1]]
    );
    assert!(
        gets.contains(&ep.mainland_reach_url),
        "reachability asked only when the echo failed"
    );
    let t = FakeTransport::new();
    run(&t, &fixed_line()).await;
    assert!(!t.0.lock().unwrap().gets.contains(&ep.mainland_reach_url));
}

#[tokio::test(start_paused = true)]
async fn a_fixed_network_never_hides_the_real_ip() {
    let line = LineInfo {
        check: ExitCheck::FixedIp {
            ips: vec!["198.51.100.0/24".into()],
        },
        ..fixed_line()
    };
    let lines = vec![line.clone(), domain_line()];
    let t = FakeTransport::new().exits(Some(REAL_IP));
    let r = run_with(
        &t,
        &line,
        &lines,
        &mut LineMemory::default(),
        &ManualClock::new(T0),
    )
    .await;
    assert!(r.has(codes::EXIT_LEAK));
    assert_eq!(r.overall(), Verdict::Danger);
    assert!(!r.exit_confirmed());
}

// ------------------------------------------------------------------ leak before everything else

/// Exit equal to the real IP and to another line's fixed IP: a leak, not "another line's IP".
#[tokio::test(start_paused = true)]
async fn leak_beats_another_lines_fixed_ip() {
    let t = FakeTransport::new()
        .exits(Some(FIXED_IP))
        .set(|s| s.real_ip = Some(FIXED_IP.into()));
    let r = run(&t, &domain_line()).await;
    assert_eq!(
        r.find(&[codes::EXIT_LEAK, codes::EXIT_MISMATCH])
            .unwrap()
            .code,
        codes::EXIT_LEAK
    );
    assert!(!r.has(codes::EXIT_MISMATCH));
    assert!(!r.has(codes::SPLIT_BROKEN));
    assert_eq!(r.worst().unwrap().code, codes::EXIT_LEAK);
    for line in [learn_line()] {
        let r = run(&t, &line).await;
        assert_eq!(r.worst().unwrap().code, codes::EXIT_LEAK);
    }
}

/// Exit equal to the real IP and to a line's server while the relay check is on: a leak, not "landed on a relay".
#[tokio::test(start_paused = true)]
async fn leak_beats_relay_landing() {
    let relay = LineInfo {
        server_is_relay: true,
        check: ExitCheck::Learn,
        ..domain_line()
    };
    let lines = vec![fixed_line(), relay.clone()];
    for ip in [RELAY_IP, FIXED_IP] {
        let t = FakeTransport::new()
            .exits(Some(ip))
            .set(|s| s.real_ip = Some(ip.into()));
        let r = run_with(
            &t,
            &relay,
            &lines,
            &mut LineMemory::default(),
            &ManualClock::new(T0),
        )
        .await;
        assert_eq!(r.worst().unwrap().code, codes::EXIT_LEAK, "{ip}");
        assert!(!r.has(codes::EXIT_VIA_RELAY), "{ip}");
        assert!(!r.has(codes::EXIT_MISMATCH), "{ip}");
    }
    // The follow-domain relay line from the shared samples behaves the same.
    let t = FakeTransport::new()
        .exits(Some(RELAY_IP))
        .set(|s| s.real_ip = Some(RELAY_IP.into()));
    let r = run(&t, &domain_line()).await;
    assert_eq!(r.worst().unwrap().code, codes::EXIT_LEAK);
    assert!(!r.has(codes::EXIT_VIA_RELAY));
}

/// A fixed-IP network that contains the real IP: a leak, never a pass.
#[tokio::test(start_paused = true)]
async fn leak_beats_a_fixed_network_containing_the_real_ip() {
    for network in ["198.51.100.0/24", "198.51.0.0/16", "0.0.0.0/0"] {
        let line = LineInfo {
            check: ExitCheck::FixedIp {
                ips: vec![network.into()],
            },
            ..fixed_line()
        };
        let lines = vec![line.clone(), domain_line()];
        let t = FakeTransport::new().exits(Some(REAL_IP));
        let r = run_with(
            &t,
            &line,
            &lines,
            &mut LineMemory::default(),
            &ManualClock::new(T0),
        )
        .await;
        assert_eq!(r.worst().unwrap().code, codes::EXIT_LEAK, "{network}");
        assert!(!r.has(codes::EXIT_OK), "{network}");
        assert!(!r.exit_confirmed(), "{network}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_longer_grace_period_is_counted_with_its_own_length() {
    let line = LineInfo {
        check: ExitCheck::FollowDomain {
            domain: FOLLOWED_DOMAIN.into(),
            grace_minutes: 25,
        },
        ..domain_line()
    };
    let clock = ManualClock::new(T0);
    let mut memory = LineMemory::default();
    let t = FakeTransport::new().exits(Some("192.0.2.99"));
    assert!(
        run_with(&t, &line, &all(), &mut memory, &clock)
            .await
            .has(codes::DDNS_CHANGING)
    );
    // Past the default 10 minutes, still within 25.
    clock.advance(Duration::from_secs(24 * 60 + 59));
    assert!(
        run_with(&t, &line, &all(), &mut memory, &clock)
            .await
            .has(codes::DDNS_CHANGING)
    );
    clock.advance(Duration::from_secs(1));
    assert!(
        run_with(&t, &line, &all(), &mut memory, &clock)
            .await
            .has(codes::EXIT_MISMATCH)
    );
}
