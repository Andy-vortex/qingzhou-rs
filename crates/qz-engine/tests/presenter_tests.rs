//! Status presentation. Tests marked "PresenterTests.X" are ports of the desktop client's tests of the same name.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::time::Duration;

use common::*;
use qz_engine::line::{ExitCheck, LineId};
use qz_engine::present::{
    CheckState, HeroAction, LineEntry, PresenterInput, RingIcon, RingMode, Stat, StatusView, Tag,
    Tone, present,
};
use qz_engine::session::{Health, Stage, SwitchMode};
use qz_engine::time::Timestamp;
use qz_engine::verify::{Finding, Verdict, VerificationResult};

/// 2026-10-06T14:32:08Z
const NOW: Timestamp = Timestamp(1_791_297_128_000);
const LOCAL_ECHO: &str = "198.51.100.7";

fn entries() -> Vec<LineEntry> {
    vec![
        LineEntry {
            id: b(),
            name: "线路 B".into(),
            descriptor: Some("Hysteria2 · 经中转".into()),
            check: ExitCheck::FollowDomain {
                domain: FOLLOWED_DOMAIN.into(),
                grace_minutes: 10,
            },
            learned_ip: None,
            last_confirmed_ip: Some(DOMAIN_IP.into()),
        },
        LineEntry {
            id: a(),
            name: "Line A".into(),
            descriptor: None,
            check: ExitCheck::FixedIp {
                ips: vec![FIXED_IP.into()],
            },
            learned_ip: None,
            last_confirmed_ip: None,
        },
    ]
}

fn base(stage: Stage, health: Health) -> PresenterInput {
    PresenterInput {
        stage,
        health,
        message: "m".into(),
        desired_line: Some(b()),
        active_line: None,
        previous_line: None,
        switch_closed: None,
        verification: None,
        started: None,
        checking: false,
        restart_at: None,
        last_core_exit_at: None,
        restart_attempt: 0,
        mode: SwitchMode::Hot,
        loaded_mode: None,
        switching_hot: true,
        lines: entries(),
        usable_lines: vec![a(), b()],
        foreign_core: false,
        direct_program_count: 0,
        now: NOW,
        local_offset_minutes: 0,
    }
}

fn input(
    stage: Stage,
    health: Health,
    v: Option<VerificationResult>,
    desired: LineId,
    usable: Option<Vec<LineId>>,
    previous: Option<LineId>,
) -> PresenterInput {
    let mut i = base(stage, health);
    i.active_line = match stage {
        Stage::Running => Some(desired.clone()),
        Stage::Switching => previous.clone(),
        _ => None,
    };
    i.previous_line = previous;
    i.desired_line = Some(desired);
    i.verification = v;
    i.started = Some(Timestamp(NOW.0 - (3600 + 12 * 60 + 45) * 1000));
    if let Some(u) = usable {
        i.usable_lines = u;
    }
    i
}

fn result(findings: Vec<Finding>) -> VerificationResult {
    VerificationResult {
        line_id: b(),
        at: NOW,
        exit_ip: Some(DOMAIN_IP.into()),
        domain_exit_ip: Some(DOMAIN_IP.into()),
        real_ip: Some(LOCAL_ECHO.into()),
        expected_ips: vec![DOMAIN_IP.into()],
        dns_through_tunnel: Some(true),
        dns_attempts: vec![],
        china_reachable: true,
        findings,
    }
}

fn ok() -> Finding {
    Finding::new("EXIT_OK", Verdict::Ok, "ok")
}

fn row<'a>(view: &'a StatusView, key: &str) -> &'a qz_engine::present::CheckRow {
    view.checks.iter().find(|c| c.key == key).unwrap()
}

fn utf16(s: &str) -> usize {
    s.encode_utf16().count()
}

// ------------------------------------------------------------------ ports

/// PresenterTests #1 (connected, green, all checks passing)
#[test]
fn connected_domain_line_is_green_with_all_checks_passing() {
    let view = present(&input(
        Stage::Running,
        Health::Green,
        Some(result(vec![ok()])),
        b(),
        None,
        None,
    ));
    assert_eq!(view.title, "已连接 · 线路 B");
    assert_eq!(view.tone, Tone::Ok);
    assert_eq!(view.chip, "核对通过");
    assert_eq!(view.ring, RingMode::Ok);
    let labels: Vec<&str> = view.stats.iter().map(|s| s.label.as_str()).collect();
    assert_eq!(labels, ["连接时长", "当前出口 IP", "切换方式"]);
    assert_eq!(view.stats[0].value, "01:12:45");
    assert_eq!(view.stats[1].value, DOMAIN_IP);
    assert!(view.checks.iter().all(|c| c.state == CheckState::Pass));
    assert_eq!(view.checks[3].title, "与域名解析结果一致");
    assert_eq!(view.checks[3].detail, FOLLOWED_DOMAIN);
    assert_eq!(view.checks[4].detail, "本地 IP 198.51.x.x");
    assert_eq!(view.check_summary, Tag::new("5 / 5 通过", Tone::Ok));
    assert!(view.show_disconnect);
    assert_eq!(view.danger_strip, None);
    let ids: Vec<&LineId> = view.lines.iter().map(|e| &e.id).collect();
    assert_eq!(ids, [&b(), &a()]);
    assert_eq!(view.lines[0].tag, Some(Tag::new("当前", Tone::Accent)));
    assert_eq!(
        view.tray_status_line,
        format!("已连接 · 线路 B · {DOMAIN_IP}")
    );
    assert_eq!(
        view.tray_sub_line.as_deref(),
        Some("上次核对 14:32:08 · 连接时长 01:12:45")
    );
    assert_eq!(view.nav_status, Tag::new("已连接", Tone::Ok));
}

/// PresenterTests.Dns_probe_without_answer_is_not_shown_as_a_takeover
#[test]
fn dns_probe_without_answer_is_not_shown_as_a_takeover() {
    let mut failed = result(vec![
        ok(),
        Finding::new(
            "DNS_PROBE_FAILED",
            Verdict::Warning,
            "暂时无法检测系统 DNS，稍后自动复查。",
        ),
    ]);
    failed.dns_through_tunnel = None;
    let view = present(&input(
        Stage::Running,
        Health::Yellow,
        Some(failed.clone()),
        b(),
        None,
        None,
    ));
    let dns = row(&view, "dns");
    assert_eq!(dns.state, CheckState::Warn);
    assert_eq!(dns.detail, "暂时无法检测");
    assert_eq!(view.message, "暂时无法检测系统 DNS，稍后自动复查。");
    assert_eq!(view.title, "已连接 · 线路 B");

    let mut bypass = failed;
    bypass.dns_through_tunnel = Some(false);
    bypass.findings = vec![ok(), Finding::new("DNS_BYPASS", Verdict::Warning, "x")];
    let view = present(&input(
        Stage::Running,
        Health::Yellow,
        Some(bypass),
        b(),
        None,
        None,
    ));
    assert_eq!(row(&view, "dns").detail, "可能被其他软件接管");
}

/// PresenterTests #3 (fixed-IP row names the line)
#[test]
fn fixed_line_row_names_the_line() {
    let mut v = result(vec![ok()]);
    v.line_id = a();
    let view = present(&input(
        Stage::Running,
        Health::Green,
        Some(v),
        a(),
        None,
        None,
    ));
    assert_eq!(view.checks[3].title, "与“Line A”一致");
    assert_eq!(view.checks[3].detail, "一致");
}

/// PresenterTests.Leak_is_danger_with_caution_and_switch_offer
#[test]
fn leak_is_danger_with_caution_and_switch_offer() {
    let v = result(vec![Finding::new(
        "EXIT_LEAK",
        Verdict::Danger,
        "海外网站正在用本地真实 IP（x）访问！",
    )]);
    let view = present(&input(
        Stage::Running,
        Health::Red,
        Some(v),
        b(),
        None,
        None,
    ));
    assert_eq!(view.tone, Tone::Danger);
    assert_eq!(view.action, HeroAction::Danger);
    assert_eq!(view.offer_switch_to, Some(a()));
    assert_eq!(view.offer_switch_name.as_deref(), Some("Line A"));
    assert!(view.caution.is_some());
    assert_eq!(row(&view, "expected").state, CheckState::Fail);
    assert_eq!(row(&view, "expected").detail, format!("应为 {DOMAIN_IP}"));
    assert_eq!(row(&view, "exit").detail, "192.0.x.x 为真实 IP");
    assert!(view.danger_strip.is_some());
    assert!(view.tray_status_line.starts_with("危险"));
    assert_eq!(view.title, "海外网站正在用你的真实 IP");
}

/// PresenterTests.Restarting_counts_down_and_reports_attempt
#[test]
fn restarting_counts_down_and_reports_attempt() {
    let mut i = base(Stage::Restarting, Health::Red);
    i.message = "x".into();
    i.restart_at = Some(NOW.plus(Duration::from_millis(7200)));
    i.last_core_exit_at = Some(Timestamp(NOW.0 - 2800));
    i.restart_attempt = 1;
    let view = present(&i);
    assert_eq!(view.title, "连接已中断");
    assert_eq!(view.ring, RingMode::Countdown);
    assert_eq!(view.countdown_seconds, 8);
    assert!(
        (0.71..=0.73).contains(&view.countdown_fraction),
        "{}",
        view.countdown_fraction
    );
    assert!(
        view.message.contains("8 秒后自动重连“线路 B”"),
        "{}",
        view.message
    );
    assert!(
        view.danger_meta
            .as_deref()
            .unwrap()
            .ends_with("退出 · 第 1 次")
    );
    assert_eq!(view.danger_meta.as_deref(), Some("14:32:05 退出 · 第 1 次"));
    assert_eq!(
        view.lines[0].tag,
        Some(Tag::new("8 秒后重连", Tone::Danger))
    );
    assert_eq!(row(&view, "china").state, CheckState::Pass);
    assert_eq!(row(&view, "exit").state, CheckState::Fail);
    assert_eq!(view.check_summary, Tag::new("4 项异常", Tone::Danger));
    assert_eq!(view.line_footnote.text, "也可立即改用“Line A”。");
}

/// PresenterTests.Switching_tags_old_and_new_exit_and_waits_on_checks
#[test]
fn switching_tags_old_and_new_line_and_waits_on_checks() {
    let view = present(&input(
        Stage::Switching,
        Health::Yellow,
        None,
        a(),
        None,
        Some(b()),
    ));
    assert_eq!(view.title, "正在切换到“Line A”…");
    assert_eq!(view.ring_icon, RingIcon::Swap);
    assert_eq!(
        view.lines.iter().find(|e| e.id == b()).unwrap().tag,
        Some(Tag::new("旧线路", Tone::Idle))
    );
    assert_eq!(
        view.lines.iter().find(|e| e.id == a()).unwrap().tag,
        Some(Tag::new("切换中", Tone::Working))
    );
    assert_eq!(view.checks[0].state, CheckState::Run);
    assert!(
        view.checks
            .iter()
            .skip(1)
            .all(|c| c.state == CheckState::Wait)
    );
    assert!(view.lines.iter().all(|e| !e.enabled));
    assert_eq!(view.nav_status, Tag::new("切换中", Tone::Working));
}

/// PresenterTests #7 (idle with an unconfigured line)
#[test]
fn idle_with_an_unconfigured_line() {
    let view = present(&input(
        Stage::Idle,
        Health::Gray,
        None,
        a(),
        Some(vec![a()]),
        None,
    ));
    assert_eq!(view.title, "未连接");
    assert_eq!(view.action, HeroAction::Connect);
    assert!(view.message.contains("Line A"));
    assert_eq!(view.message, "海外网站不经过轻舟。连接后走“Line A”。");
    assert!(view.checks.iter().all(|c| c.state == CheckState::Off));
    assert_eq!(view.check_summary, Tag::new("未开始", Tone::Idle));
    let incomplete = &view.lines[0];
    assert!(!incomplete.configured);
    assert_eq!(incomplete.expected_value, "去补全");
    assert_eq!(incomplete.descriptor, "尚未填写完整");
    assert_eq!(view.lines[1].tag, Some(Tag::new("将使用", Tone::Accent)));
    assert_eq!(view.line_footnote.title, "热切换 · 不经过真实 IP");
    assert_eq!(view.tray_lines[0].ip, "未配置");
}

/// PresenterTests.Ddns_changing_is_a_warning
#[test]
fn domain_changing_is_a_warning() {
    let v = result(vec![Finding::new(
        "DDNS_CHANGING",
        Verdict::Warning,
        "可能对方刚换了 IP",
    )]);
    let view = present(&input(
        Stage::Running,
        Health::Yellow,
        Some(v),
        b(),
        None,
        None,
    ));
    assert_eq!(view.tone, Tone::Warn);
    assert_eq!(view.chip, "需要留意");
    assert_eq!(row(&view, "expected").state, CheckState::Warn);
    assert_eq!(row(&view, "expected").detail, "域名指向的 IP 可能刚变化");
    assert_eq!(view.check_summary, Tag::new("1 项需留意", Tone::Warn));
}

/// PresenterTests.Restart_in_progress_spins_instead_of_showing_zero
#[test]
fn restart_in_progress_spins_instead_of_showing_zero() {
    let mut i = base(Stage::Restarting, Health::Red);
    i.desired_line = Some(a());
    let view = present(&i);
    assert_eq!(view.ring, RingMode::Spin);
    assert_eq!(view.countdown_seconds, 0);
    assert!(
        view.message.contains("正在重连“Line A”…"),
        "{}",
        view.message
    );
    assert_eq!(
        view.lines.iter().find(|e| e.id == a()).unwrap().tag,
        Some(Tag::new("正在重连", Tone::Danger))
    );
}

/// PresenterTests.First_connect_failure_is_not_a_leak_alarm
#[test]
fn first_connect_failure_is_not_a_leak_alarm() {
    let mut i = input(Stage::Failed, Health::Red, None, b(), None, None);
    i.message = "连接配置无法识别：unknown field".into();
    let view = present(&i);
    assert_eq!(view.tone, Tone::Warn);
    assert_eq!(view.chip, "未完成");
    assert_eq!(view.action, HeroAction::Connect);
    assert_eq!(view.danger_strip, None);
}

/// PresenterTests.Restart_switch_admits_the_real_ip_window
#[test]
fn restart_switch_admits_the_real_ip_window() {
    let mut i = base(Stage::Switching, Health::Yellow);
    i.message = "x".into();
    i.active_line = Some(a());
    i.previous_line = Some(a());
    i.switching_hot = false;
    i.loaded_mode = Some(SwitchMode::Single);
    let view = present(&i);
    assert!(view.message.contains("可能用真实 IP"));
    assert!(view.line_footnote.text.contains("可能用真实 IP"));
    assert!(!view.line_footnote.shield);
}

/// PresenterTests.Closed_connection_count_is_shown_after_hot_switch
#[test]
fn closed_connection_count_is_shown_after_hot_switch() {
    let mut i = base(Stage::Running, Health::Yellow);
    i.message = "x".into();
    i.active_line = Some(b());
    i.switch_closed = Some(12);
    i.started = Some(NOW);
    let view = present(&i);
    assert_eq!(
        view.stats[2],
        Stat {
            label: "已关闭旧连接".into(),
            value: "12 条".into(),
            tone: Tone::Idle
        }
    );
}

/// PresenterTests.Tooltip_fits_notify_icon_limit
#[test]
fn tooltip_fits_notify_icon_limit() {
    let view = present(&input(
        Stage::Running,
        Health::Green,
        Some(result(vec![ok()])),
        b(),
        None,
        None,
    ));
    assert!(utf16(&view.tray_tooltip) <= 127);
    assert!(!view.tray_tooltip.contains("直连"));
}

/// PresenterTests.Tooltip_counts_direct_programs
#[test]
fn tooltip_counts_direct_programs() {
    let mut i = input(
        Stage::Running,
        Health::Green,
        Some(result(vec![ok()])),
        b(),
        None,
        None,
    );
    i.direct_program_count = 4;
    // A very long line name makes the status line long enough to be cut; the count line must survive.
    i.lines[0].name = "长".repeat(200);
    let view = present(&i);
    assert!(view.tray_tooltip.ends_with("\n4 个程序直连（真实 IP）"));
    assert!(utf16(&view.tray_tooltip) <= 127);
    assert_eq!(utf16(&view.tray_tooltip), 120);
}

// ------------------------------------------------------------------ beyond the ports

#[test]
fn tooltip_never_splits_a_surrogate_pair() {
    let mut i = input(
        Stage::Running,
        Health::Green,
        Some(result(vec![ok()])),
        b(),
        None,
        None,
    );
    i.lines[0].name = "😀".repeat(100);
    let view = present(&i);
    assert!(utf16(&view.tray_tooltip) <= 120);
    assert!(
        view.tray_tooltip
            .chars()
            .all(|c| c != char::REPLACEMENT_CHARACTER)
    );
}

#[test]
fn learn_line_card_and_checks() {
    let learn = LineEntry {
        id: LineId::new("line-l"),
        name: "线路 L".into(),
        descriptor: None,
        check: ExitCheck::Learn,
        learned_ip: Some("203.0.113.77".into()),
        last_confirmed_ip: None,
    };
    let mut i = input(
        Stage::Running,
        Health::Green,
        None,
        learn.id.clone(),
        None,
        None,
    );
    i.lines.push(learn.clone());
    i.usable_lines.push(learn.id.clone());
    let mut v = result(vec![Finding::new(
        "EXIT_OK",
        Verdict::Ok,
        "出口 IP 已核对：203.0.113.77",
    )]);
    v.line_id = learn.id.clone();
    v.exit_ip = Some("203.0.113.77".into());
    v.domain_exit_ip = Some("203.0.113.77".into());
    v.expected_ips = vec!["203.0.113.77".into()];
    i.verification = Some(v.clone());
    let view = present(&i);
    let card = view.lines.iter().find(|c| c.id == learn.id).unwrap();
    assert_eq!(card.expected_label, "已见过的出口 IP");
    assert_eq!(card.expected_value, "203.0.113.77");
    assert_eq!(card.descriptor, "核对方式：已见过的出口 IP");
    assert_eq!(row(&view, "expected").title, "与已见过的出口 IP一致");
    assert_eq!(row(&view, "expected").detail, "一致");

    v.findings = vec![Finding::new("EXIT_LEARNED", Verdict::Ok, "首次记录")];
    v.expected_ips = vec![];
    i.verification = Some(v.clone());
    let view = present(&i);
    assert_eq!(row(&view, "expected").state, CheckState::Pass);
    assert_eq!(row(&view, "expected").detail, "已记录");
    assert_eq!(view.tone, Tone::Ok);
    v.expected_ips = vec!["203.0.113.77".into()];

    v.findings = vec![Finding::new(
        "EXIT_IP_CHANGED",
        Verdict::Info,
        "出口 IP 变了",
    )];
    i.verification = Some(v.clone());
    let view = present(&i);
    assert_eq!(view.tone, Tone::Ok);
    assert_eq!(row(&view, "expected").state, CheckState::Pass);
    assert_eq!(row(&view, "expected").detail, "已变为 203.0.113.77");

    v.findings = vec![Finding::new(
        "EXIT_UNVERIFIED",
        Verdict::Warning,
        "暂时查不到本机真实 IP",
    )];
    i.verification = Some(v);
    i.health = Health::Yellow;
    let view = present(&i);
    assert_eq!(row(&view, "expected").state, CheckState::Warn);
    assert_eq!(row(&view, "expected").detail, "暂时无法确认");

    let mut pending = learn;
    pending.learned_ip = None;
    i.lines = vec![pending];
    let view = present(&i);
    assert_eq!(view.lines[0].expected_value, "待记录");
}

#[test]
fn relay_landing_is_titled_generically() {
    let v = result(vec![Finding::new(
        "EXIT_VIA_RELAY",
        Verdict::Danger,
        "出口 IP 落在了中转服务器上",
    )]);
    let view = present(&input(
        Stage::Running,
        Health::Red,
        Some(v),
        b(),
        None,
        None,
    ));
    assert_eq!(view.title, "流量停在了中转服务器");
    assert_eq!(row(&view, "exit").state, CheckState::Fail);
    assert_eq!(
        view.danger_strip.as_deref(),
        Some("流量停在了中转服务器 · 请回到连接页处理")
    );
}

#[test]
fn colocated_chip_speaks_of_the_exit_network() {
    let v = result(vec![Finding::new(
        "COLOCATED",
        Verdict::Info,
        "在出口 IP 所在网络内",
    )]);
    let view = present(&input(
        Stage::Running,
        Health::Green,
        Some(v),
        b(),
        None,
        None,
    ));
    assert_eq!(view.chip, "核对通过 · 在出口 IP 所在网络内");
}

#[test]
fn footnotes_for_missing_lines() {
    let mut i = base(Stage::Idle, Health::Gray);
    i.usable_lines = vec![];
    assert_eq!(present(&i).line_footnote.title, "还没有可用的线路");
    i.usable_lines = vec![a()];
    assert_eq!(present(&i).line_footnote.title, "所选线路尚未配置完整");
    assert_eq!(
        present(&i).message,
        "海外网站不经过轻舟。请先在“线路”页导入线路。"
    );
    i.desired_line = None;
    assert_eq!(
        present(&i).message,
        "海外网站不经过轻舟。请先在“线路”页导入线路。"
    );
    let mut complete = base(Stage::Idle, Health::Gray);
    complete.mode = SwitchMode::Single;
    assert_eq!(present(&complete).line_footnote.title, "重启切换");
    complete.mode = SwitchMode::Hot;
    assert!(present(&complete).line_footnote.shield);
}

#[test]
fn many_lines_keep_input_order_and_offer_the_first_other_usable() {
    let mut i = input(Stage::Running, Health::Red, None, b(), None, None);
    let mut extra: Vec<LineEntry> = (0..20)
        .map(|n| LineEntry {
            id: LineId::new(format!("x{n}")),
            name: format!("线路 {n}"),
            descriptor: None,
            check: ExitCheck::Learn,
            learned_ip: None,
            last_confirmed_ip: None,
        })
        .collect();
    extra.append(&mut i.lines);
    i.lines = extra;
    i.usable_lines = vec![b(), LineId::new("x3"), LineId::new("x7")];
    i.verification = Some(result(vec![Finding::new(
        "DOMAIN_EXIT_MISMATCH",
        Verdict::Danger,
        "x",
    )]));
    let view = present(&i);
    assert_eq!(view.lines.len(), 22);
    assert_eq!(view.lines[0].id, LineId::new("x0"));
    assert_eq!(view.offer_switch_to, Some(LineId::new("x3")));
    assert_eq!(view.tray_lines.len(), 22);
}

#[test]
fn view_serializes() {
    let view = present(&input(
        Stage::Running,
        Health::Green,
        Some(result(vec![ok()])),
        b(),
        None,
        None,
    ));
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["tone"], "Ok");
    assert_eq!(json["checks"][0]["key"], "dns");
    let back: StatusView = serde_json::from_value(json).unwrap();
    assert_eq!(back, view);
}

#[test]
fn local_offset_applies_to_clock_times() {
    let mut i = input(
        Stage::Running,
        Health::Green,
        Some(result(vec![ok()])),
        b(),
        None,
        None,
    );
    i.local_offset_minutes = 480;
    assert_eq!(
        present(&i).check_footer,
        "上次核对 22:32:08 · 每 2 分钟自动复查"
    );
}
