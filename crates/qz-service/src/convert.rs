//! Conversions between the engine, the store and the protocol (see `qz-proto/docs/engine-mapping.md`).
//!
//! Every value that leaves here is meant to pass the protocol's validation: texts are cut to their
//! limits, unknown codes are dropped (and the overall verdict recomputed from what remains), and
//! the machine's real address only appears masked.

use std::net::Ipv4Addr;

use qz_engine::session::{
    FailureReason as EFailure, Health as EHealth, SessionSnapshot, Stage as EStage,
    SwitchMode as EMode,
};
use qz_engine::verify::{Verdict as EVerdict, VerificationResult, codes};
use qz_node::{NodeSpecG, Protocol, Security, Transport};
use qz_proto::limits::{MAX_NAME_CHARS, MAX_SHORT_CHARS, MAX_TEXT_CHARS, MAX_VERIFY_EXITS};
use qz_proto::{
    FailureReason, Finding, FindingCode, Health, Level, LineCheck, LineId, LineKind, LineSource,
    LineSummary, LineVerification, LineVerifyMode, RestartInfo, Stage, StatusSnapshot,
    SubscriptionError, SubscriptionErrorCode, SubscriptionSummary, SwitchMode, SystemNotice,
    Verdict, Verification,
};
use qz_store::{ExitCheckMode, ExitCheckSetting, LineStatus, LineView, SubscriptionView};

use crate::util::{cut, mask_real_ips, one_line, to_proto_time};

/// A store or engine id as a protocol line id. Store ids always pass; anything else is dropped.
pub(crate) fn line_id(id: &str) -> Option<LineId> {
    LineId::new(id).ok()
}

/// Engine stage to protocol stage.
pub(crate) fn stage(s: EStage) -> Stage {
    match s {
        EStage::Idle => Stage::Idle,
        EStage::Starting => Stage::Starting,
        EStage::Running => Stage::Connected,
        EStage::Switching => Stage::Switching,
        EStage::Restarting => Stage::Restarting,
        EStage::Stopping => Stage::Stopping,
        EStage::Failed => Stage::Failed,
    }
}

fn health(h: EHealth) -> Health {
    match h {
        EHealth::Gray => Health::Gray,
        EHealth::Green => Health::Green,
        EHealth::Yellow => Health::Yellow,
        EHealth::Red => Health::Red,
    }
}

fn failure(f: EFailure) -> FailureReason {
    match f {
        EFailure::NoLine => FailureReason::NoLine,
        EFailure::ForeignCore => FailureReason::ForeignCore,
        EFailure::OtherVpn => FailureReason::OtherVpn,
        EFailure::ConfigRejected => FailureReason::ConfigRejected,
        EFailure::CoreFailed => FailureReason::CoreFailed,
        EFailure::RestartFailed => FailureReason::RestartFailed,
        EFailure::StopFailed => FailureReason::StopFailed,
    }
}

/// Engine switch mode to protocol switch mode.
pub(crate) fn switch_mode(m: EMode) -> SwitchMode {
    match m {
        EMode::Hot => SwitchMode::Seamless,
        EMode::Single => SwitchMode::Restart,
    }
}

/// Store switch mode to engine switch mode.
pub(crate) fn engine_mode(m: qz_store::SwitchMode) -> EMode {
    match m {
        qz_store::SwitchMode::Hot => EMode::Hot,
        qz_store::SwitchMode::Restart => EMode::Single,
    }
}

/// Engine verdict to protocol verdict.
pub(crate) fn verdict(v: EVerdict) -> Verdict {
    match v {
        EVerdict::Ok => Verdict::Ok,
        EVerdict::Info => Verdict::Info,
        EVerdict::Warning => Verdict::Warning,
        EVerdict::Danger => Verdict::Danger,
    }
}

/// Engine verdict to protocol level (alerts).
pub(crate) fn level(v: EVerdict) -> Level {
    match v {
        EVerdict::Ok => Level::Ok,
        EVerdict::Info => Level::Info,
        EVerdict::Warning => Level::Warn,
        EVerdict::Danger => Level::Danger,
    }
}

/// Engine finding code to protocol code.
pub(crate) fn finding_code(code: &str) -> Option<FindingCode> {
    Some(match code {
        codes::EXIT_OK => FindingCode::ExitOk,
        codes::EXIT_LEARNED => FindingCode::ExitLearned,
        codes::COLOCATED => FindingCode::Colocated,
        codes::EXIT_IP_CHANGED => FindingCode::ExitIpChanged,
        codes::EXIT_LEAK => FindingCode::ExitLeak,
        codes::EXIT_VIA_RELAY => FindingCode::ExitViaRelay,
        codes::EXIT_MISMATCH => FindingCode::ExitMismatch,
        codes::DOMAIN_EXIT_MISMATCH => FindingCode::DomainExitMismatch,
        codes::EXIT_UNREACHABLE => FindingCode::ExitUnreachable,
        codes::EXIT_PROBE_FAILED => FindingCode::ExitProbeFailed,
        codes::CHINA_UNREACHABLE => FindingCode::ChinaUnreachable,
        codes::SPLIT_BROKEN => FindingCode::SplitBroken,
        codes::DNS_BYPASS => FindingCode::DnsBypass,
        codes::DDNS_CHANGING => FindingCode::DdnsChanging,
        codes::DDNS_UNVERIFIED => FindingCode::DdnsUnverified,
        codes::EXIT_UNVERIFIED => FindingCode::ExitUnverified,
        codes::DOMAIN_PROBE_FAILED => FindingCode::DomainProbeFailed,
        codes::DNS_PROBE_FAILED => FindingCode::DnsProbeFailed,
        _ => return None,
    })
}

fn masked_or(ip: &str, mask: bool) -> Option<String> {
    if mask {
        qz_proto::mask_ip(ip)
    } else if ip.parse::<std::net::IpAddr>().is_ok() {
        Some(ip.to_owned())
    } else {
        None
    }
}

/// Engine verification result to the protocol's verification.
pub(crate) fn verification(r: &VerificationResult) -> Option<Verification> {
    let line_id = line_id(r.line_id.as_str())?;
    let mut findings: Vec<Finding> = Vec::new();
    for f in &r.findings {
        if let Some(code) = finding_code(&f.code)
            && !findings.iter().any(|x| x.code == code)
        {
            findings.push(Finding {
                code,
                verdict: verdict(f.verdict),
            });
        }
    }
    findings.truncate(qz_proto::limits::MAX_FINDINGS);
    let overall = findings
        .iter()
        .map(|f| f.verdict)
        .max()
        .unwrap_or(Verdict::Ok);
    let leak = r.has(codes::EXIT_LEAK);
    let real = r.real_ip.as_deref();
    let exit_ip = r
        .exit_ip
        .as_deref()
        .and_then(|ip| masked_or(ip, leak || Some(ip) == real));
    let domain_exit_ip = r.domain_exit_ip.as_deref().and_then(|ip| {
        masked_or(
            ip,
            Some(ip) == real || (leak && r.exit_ip.as_deref() == Some(ip)),
        )
    });
    let mut expected: Vec<String> = r
        .expected_ips
        .iter()
        .map(|e| cut(e, qz_proto::limits::MAX_ADDRESS_CHARS))
        .filter(|e| !e.is_empty())
        .collect();
    expected.truncate(MAX_VERIFY_EXITS);
    Some(Verification {
        line_id,
        checked_at: to_proto_time(r.at),
        overall,
        exit_ip,
        domain_exit_ip,
        real_ip_masked: real.and_then(qz_proto::mask_ip),
        expected_ips: expected,
        dns_through_tunnel: r.dns_through_tunnel,
        china_reachable: r.china_reachable,
        findings,
    })
}

/// The per-line summary of a verification (for the line list).
pub(crate) fn line_check(r: &VerificationResult) -> Option<LineCheck> {
    let v = verification(r)?;
    let worst = r
        .worst()
        .and_then(|f| finding_code(&f.code))
        .filter(|_| v.overall >= Verdict::Warning);
    Some(LineCheck {
        at: v.checked_at,
        verdict: v.overall,
        worst,
        exit_ip: v.exit_ip,
    })
}

/// What the status snapshot needs beyond the session.
#[derive(Debug, Clone, Default)]
pub(crate) struct StatusExtra {
    pub foreign_core: bool,
    pub foreign_core_process: Option<qz_proto::ForeignCoreProcess>,
    pub direct_program_count: u32,
    pub notices: Vec<SystemNotice>,
    pub real_ips: Vec<String>,
}

/// The session snapshot as the protocol's status snapshot.
pub(crate) fn status(
    s: &SessionSnapshot,
    extra: &StatusExtra,
    now: qz_proto::Timestamp,
) -> StatusSnapshot {
    let st = stage(s.stage);
    let failure_reason = if st == Stage::Failed {
        Some(s.failure.map_or(FailureReason::CoreFailed, failure))
    } else {
        None
    };
    let restart = match (st, s.last_core_exit_at) {
        (Stage::Restarting, Some(exit)) => Some(RestartInfo {
            core_stopped_at: to_proto_time(exit),
            reconnect_at: s.restart_at.map(to_proto_time),
            attempt: s.restart_attempt,
        }),
        (Stage::Failed, Some(exit)) if failure_reason == Some(FailureReason::RestartFailed) => {
            Some(RestartInfo {
                core_stopped_at: to_proto_time(exit),
                reconnect_at: None,
                attempt: s.restart_attempt,
            })
        }
        _ => None,
    };
    let line_retry = if st == Stage::Connected {
        s.line_retry.map(|r| qz_proto::LineRetry {
            attempt: r.attempt,
            next_at: to_proto_time(r.next_at),
        })
    } else {
        None
    };
    let failure_detail = if st == Stage::Failed {
        let text = mask_real_ips(&s.message, &extra.real_ips);
        Some(one_line(&text, MAX_TEXT_CHARS, "连接失败"))
    } else {
        None
    };
    let connected_since = if matches!(st, Stage::Connected | Stage::Switching) {
        s.started.map(to_proto_time)
    } else {
        None
    };
    let mut notices = extra.notices.clone();
    if notices.len() > qz_proto::limits::MAX_NOTICES {
        let drop = notices.len() - qz_proto::limits::MAX_NOTICES;
        notices.drain(..drop);
    }
    StatusSnapshot {
        stage: st,
        health: health(s.health),
        selected_line: s.desired_line.as_ref().and_then(|l| line_id(l.as_str())),
        active_line: s.active_line.as_ref().and_then(|l| line_id(l.as_str())),
        previous_line: s.previous_line.as_ref().and_then(|l| line_id(l.as_str())),
        connected_since,
        checking: s.checking,
        switch_mode: switch_mode(s.mode),
        loaded_switch_mode: s.loaded_mode.map(switch_mode),
        switching_seamless: s.switching_hot && st == Stage::Switching,
        last_switch_closed: s.last_switch_closed,
        verification: s.verification.as_ref().and_then(verification),
        restart,
        line_retry,
        failure: failure_reason,
        failure_detail,
        foreign_core: extra.foreign_core,
        foreign_core_process: extra
            .foreign_core
            .then(|| extra.foreign_core_process.clone())
            .flatten(),
        direct_program_count: extra.direct_program_count,
        notices,
        updated_at: now,
    }
}

/// Protocol family of a node.
pub(crate) fn line_kind(p: Protocol) -> LineKind {
    match p {
        Protocol::Shadowsocks => LineKind::Shadowsocks,
        Protocol::ShadowTls => LineKind::Shadowtls,
        Protocol::Vmess => LineKind::Vmess,
        Protocol::Vless => LineKind::Vless,
        Protocol::Trojan => LineKind::Trojan,
        Protocol::AnyTls => LineKind::Anytls,
        Protocol::Hysteria2 => LineKind::Hysteria2,
        Protocol::Tuic => LineKind::Tuic,
        Protocol::WireGuard => LineKind::Wireguard,
        Protocol::OpenVpn => LineKind::Openvpn,
    }
}

fn transport_name(t: &Transport) -> &'static str {
    match t {
        Transport::Ws { .. } => "ws",
        Transport::Grpc { .. } => "grpc",
        Transport::HttpUpgrade { .. } => "httpupgrade",
        Transport::Http { .. } => "http",
    }
}

/// The transport or security layer worth showing for a line.
pub(crate) fn transport_label<F: qz_node::SecretForm>(spec: &NodeSpecG<F>) -> Option<String> {
    let label = match spec {
        NodeSpecG::Vmess(s) => s.transport.as_ref().map(transport_name),
        NodeSpecG::Vless(s) => match &s.security {
            Security::Reality(_) => Some("reality"),
            _ => s.transport.as_ref().map(transport_name),
        },
        NodeSpecG::Trojan(s) => s.transport.as_ref().map(transport_name),
        _ => None,
    };
    label.map(str::to_owned)
}

/// `host:port` for display.
pub(crate) fn server_text<F: qz_node::SecretForm>(spec: &NodeSpecG<F>) -> String {
    let server = spec.server();
    one_line(
        &format!("{}:{}", server.host.to_display_host(), server.port),
        MAX_SHORT_CHARS,
        "?",
    )
}

/// Store check mode to protocol mode.
pub(crate) fn verify_mode(setting: &ExitCheckSetting) -> LineVerifyMode {
    match &setting.mode {
        ExitCheckMode::Learn => LineVerifyMode::Learn,
        ExitCheckMode::Fixed { exits } => LineVerifyMode::Fixed {
            exits: exits.clone(),
        },
        ExitCheckMode::FollowDomain {
            domain,
            grace_minutes,
        } => LineVerifyMode::FollowDomain {
            domain: domain.clone(),
            grace_minutes: Some(*grace_minutes),
        },
    }
}

/// Protocol check mode to store setting.
pub(crate) fn exit_check(mode: &LineVerifyMode, via_relay: bool) -> ExitCheckSetting {
    let mode = match mode {
        LineVerifyMode::Learn => ExitCheckMode::Learn,
        LineVerifyMode::Fixed { exits } => ExitCheckMode::Fixed {
            exits: exits.clone(),
        },
        LineVerifyMode::FollowDomain {
            domain,
            grace_minutes,
        } => ExitCheckMode::FollowDomain {
            domain: domain.clone(),
            grace_minutes: grace_minutes.unwrap_or(qz_store::DEFAULT_GRACE_MINUTES),
        },
    };
    ExitCheckSetting { mode, via_relay }
}

fn ipv4_text(ip: Option<&String>) -> Option<String> {
    ip.and_then(|s| s.parse::<Ipv4Addr>().ok())
        .map(|ip| ip.to_string())
}

/// One stored line as shown in the list.
pub(crate) fn line_summary(
    view: &LineView,
    memory: &qz_engine::verify::LineMemory,
    last_check: Option<LineCheck>,
) -> Option<LineSummary> {
    let id = line_id(view.id.as_str())?;
    let spec = &view.profile.spec;
    let (usable, unusable_reason) = match &view.status {
        LineStatus::Ready => (true, None),
        LineStatus::MissingSecrets => (false, Some(qz_proto::UnusableReason::MissingSecret)),
        LineStatus::MissingLogin => (false, Some(qz_proto::UnusableReason::MissingLogin)),
        LineStatus::Invalid(_) => (false, Some(qz_proto::UnusableReason::InvalidParameters)),
    };
    let (remembered_exit, remembered_at) = match &view.exit_check.mode {
        ExitCheckMode::Learn => (
            ipv4_text(memory.learned_ip.as_ref()),
            memory.learned_at.map(to_proto_time),
        ),
        ExitCheckMode::FollowDomain { .. } => (
            ipv4_text(memory.last_confirmed_ip.as_ref()),
            memory.last_confirmed_at.map(to_proto_time),
        ),
        ExitCheckMode::Fixed { .. } => (None, None),
    };
    let remembered_at = remembered_exit.as_ref().and(remembered_at);
    let source = match view.subscription() {
        Some(sub) => LineSource::Subscription {
            subscription_id: qz_proto::SubscriptionId::new(sub.as_str()).ok()?,
        },
        None => LineSource::Manual,
    };
    Some(LineSummary {
        id,
        name: one_line(view.name(), MAX_NAME_CHARS, "未命名线路"),
        kind: line_kind(spec.protocol()),
        transport: transport_label(spec),
        server: server_text(spec),
        source,
        pinned: view.pinned,
        usable,
        unusable_reason,
        has_secret: view.status != LineStatus::MissingSecrets,
        insecure_tls: spec.skips_certificate_check(),
        verification: LineVerification {
            mode: verify_mode(&view.exit_check),
            via_relay: view.exit_check.via_relay,
            remembered_exit,
            remembered_at,
        },
        last_check,
    })
}

fn subscription_error_code(c: qz_store::SubscriptionErrorCode) -> SubscriptionErrorCode {
    match c {
        qz_store::SubscriptionErrorCode::Network => SubscriptionErrorCode::Network,
        qz_store::SubscriptionErrorCode::HttpStatus => SubscriptionErrorCode::HttpStatus,
        qz_store::SubscriptionErrorCode::TooLarge => SubscriptionErrorCode::TooLarge,
        qz_store::SubscriptionErrorCode::Unrecognized => SubscriptionErrorCode::Unrecognized,
    }
}

/// One subscription as shown in the list.
pub(crate) fn subscription_summary(
    view: &SubscriptionView,
    updating: bool,
) -> Option<SubscriptionSummary> {
    Some(SubscriptionSummary {
        id: qz_proto::SubscriptionId::new(view.id.as_str()).ok()?,
        name: one_line(&view.name, MAX_NAME_CHARS, "订阅"),
        host: one_line(
            view.host.as_deref().unwrap_or_default(),
            MAX_SHORT_CHARS,
            "地址缺失",
        ),
        line_count: view.line_count.min(qz_proto::limits::MAX_LINES as u32),
        updated_at: view.updated_at.map(to_proto_time),
        updating,
        last_error: view.last_error.as_ref().map(|e| SubscriptionError {
            code: subscription_error_code(e.code),
            at: to_proto_time(e.at),
            detail: e
                .detail
                .as_deref()
                .map(|d| one_line(d, MAX_TEXT_CHARS, "-")),
        }),
    })
}

/// Store preferences to protocol preferences.
pub(crate) fn preferences(p: &qz_store::Preferences) -> qz_proto::Preferences {
    qz_proto::Preferences {
        theme: match p.theme {
            qz_store::Theme::System => qz_proto::Theme::System,
            qz_store::Theme::Light => qz_proto::Theme::Light,
            qz_store::Theme::Dark => qz_proto::Theme::Dark,
        },
        close_to_tray: p.close_to_tray,
        launch_at_login: p.launch_at_login,
        connect_on_launch: p.connect_on_launch,
        switch_mode: match p.switch_mode {
            qz_store::SwitchMode::Hot => SwitchMode::Seamless,
            qz_store::SwitchMode::Restart => SwitchMode::Restart,
        },
        hide_after_connect: p.hide_after_connect,
    }
}

/// Protocol preferences written onto a copy of the stored ones (unknown stored fields are kept
/// by the store itself).
pub(crate) fn store_preferences(
    current: &qz_store::Preferences,
    p: &qz_proto::Preferences,
) -> qz_store::Preferences {
    let mut next = current.clone();
    next.theme = match p.theme {
        qz_proto::Theme::System => qz_store::Theme::System,
        qz_proto::Theme::Light => qz_store::Theme::Light,
        qz_proto::Theme::Dark => qz_store::Theme::Dark,
    };
    next.close_to_tray = p.close_to_tray;
    next.launch_at_login = p.launch_at_login;
    next.connect_on_launch = p.connect_on_launch;
    next.switch_mode = match p.switch_mode {
        SwitchMode::Seamless => qz_store::SwitchMode::Hot,
        SwitchMode::Restart => qz_store::SwitchMode::Restart,
    };
    next.hide_after_connect = p.hide_after_connect;
    next
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use qz_engine::verify::Finding as EFinding;

    #[test]
    fn every_engine_code_has_a_protocol_code() {
        for code in [
            codes::EXIT_OK,
            codes::EXIT_LEARNED,
            codes::COLOCATED,
            codes::EXIT_IP_CHANGED,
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
        ] {
            assert!(finding_code(code).is_some(), "{code}");
        }
    }

    #[test]
    fn a_leaked_exit_is_masked() {
        let mut r = VerificationResult::with_findings(
            qz_engine::LineId::new("abc"),
            qz_engine::Timestamp(1_800_000_000_000),
            vec![EFinding::new(codes::EXIT_LEAK, EVerdict::Danger, "x")],
        );
        r.exit_ip = Some("198.51.100.7".into());
        r.real_ip = Some("198.51.100.7".into());
        let v = verification(&r).unwrap();
        assert_eq!(v.exit_ip.as_deref(), Some("198.51.x.x"));
        assert_eq!(v.real_ip_masked.as_deref(), Some("198.51.x.x"));
        assert_eq!(v.overall, Verdict::Danger);
        use qz_proto::Validate;
        assert!(v.validate().is_ok());
    }
}
