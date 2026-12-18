//! Session behaviour. Tests marked "SessionTests.X" are ports of the desktop client's tests of the same name.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::time::Duration;

use common::*;
use qz_engine::line::LineId;
use qz_engine::session::{
    Command, Completion, EventLevel, Health, ReadyOutcome, SessionOptions, Stage, SwitchMode,
    Ticket, VerifyOutcome,
};
use qz_engine::text;
use qz_engine::verify::{DnsAttempt, Finding, ResolveOutcome, Verdict, VerificationResult};

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

// ------------------------------------------------------------------ ports

/// SessionTests.Start_verifies_and_turns_green
#[test]
fn start_verifies_and_turns_green() {
    let mut h = Harness::new(Some(a()));
    h.start();
    assert_eq!(h.session.stage(), Stage::Running);
    assert_eq!(h.session.health(), Health::Green);
    assert_eq!(h.session.active_line(), Some(&a()));
    assert_eq!(h.builds(), vec![(a(), SwitchMode::Hot)]);
    assert_eq!(h.flushes, 1);
    assert!(h.verify_calls.contains(&a()));
}

/// SessionTests.Only_one_usable_exit_uses_single_mode
#[test]
fn only_one_usable_line_uses_single_mode() {
    let mut h = Harness::new(Some(a()));
    h.set_usable(&[a()]);
    h.start();
    assert_eq!(h.builds(), vec![(a(), SwitchMode::Single)]);
}

/// SessionTests.Cancel_during_check_never_starts_core
#[test]
fn cancel_during_check_never_starts_core() {
    let mut h = Harness::new(Some(a()));
    h.core().hold_checks = true;
    h.start();
    assert!(h.has_pending_check());
    assert_eq!(h.session.stage(), Stage::Starting);
    h.stop();
    assert!(!h.has_pending_check(), "the check was cancelled");
    assert_eq!(h.core().starts, 0);
    assert_eq!(h.session.stage(), Stage::Idle);
}

/// SessionTests.Check_failure_reports_reason_and_never_starts
#[test]
fn check_failure_reports_reason_and_never_starts() {
    let mut h = Harness::new(Some(a()));
    h.core().check_error = Some("FATAL decode config at stdin: unknown field \"bogus\"".into());
    h.start();
    assert_eq!(h.session.stage(), Stage::Failed);
    assert_eq!(h.core().starts, 0);
    assert!(
        h.session.message().contains("配置"),
        "{}",
        h.session.message()
    );
}

/// SessionTests.Build_failure_fails_before_check
#[test]
fn build_failure_fails_before_check() {
    let mut h = Harness::new(Some(a()));
    *h.build_error.lock().unwrap() = Some("线路缺少证书指纹".into());
    h.start();
    assert_eq!(h.session.stage(), Stage::Failed);
    assert_eq!(h.core().checks, 0);
}

/// SessionTests.Core_dying_before_ready_fails_with_exit_code
#[test]
fn core_dying_before_ready_fails_with_exit_code() {
    let mut h = Harness::new(Some(a()));
    h.core().die_on_start_with = Some(1);
    h.start();
    assert_eq!(h.session.stage(), Stage::Failed);
    assert!(
        h.session.message().contains("退出码 1"),
        "{}",
        h.session.message()
    );
}

/// SessionTests.Ready_timeout_fails_and_stops_core
#[test]
fn ready_timeout_fails_and_stops_core() {
    let mut h = Harness::new(Some(a()));
    h.core().not_ready_on_start = true;
    h.start();
    assert_eq!(h.session.stage(), Stage::Starting);
    h.advance(secs(9));
    h.tick();
    assert_eq!(h.session.stage(), Stage::Starting, "not yet");
    h.advance(secs(2));
    h.tick();
    assert_eq!(h.session.stage(), Stage::Failed);
    assert!(!h.core().alive);
    assert!(
        h.session.message().contains("超时"),
        "{}",
        h.session.message()
    );
}

/// SessionTests.Late_probe_cannot_overwrite_disconnect
#[test]
fn late_probe_cannot_overwrite_disconnect() {
    let mut h = Harness::new(Some(a()));
    h.verify_script.push_back(Scripted::Hold);
    h.start();
    let held = *h.verify_tickets().last().unwrap();
    h.stop();
    // The host delivers the result anyway.
    let late = ok_result(&a(), h.now());
    h.session.complete(
        held,
        Completion::Verified(VerifyOutcome::Done(Box::new(late))),
    );
    h.settle();
    assert_eq!(h.session.stage(), Stage::Idle);
    assert!(h.session.last_verification().is_none());
    assert_eq!(h.session.health(), Health::Gray);
    assert!(h.cancelled.contains(&held));
}

/// SessionTests.Hot_switch_selects_closes_foreign_connections_and_reverifies
#[test]
fn hot_switch_selects_closes_foreign_connections_and_reverifies() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.controller.live = vec![
        conn("old-a", &["line-a", "exit"]),
        conn("prematch", &["line-a"]),
        conn("cn", &["direct"]),
        conn("already-b", &["line-b", "exit"]),
    ];
    h.switch(&b());
    assert_eq!(h.controller.selections, vec!["line-b"]);
    assert_eq!(h.controller.closed, vec!["old-a", "prematch"]);
    assert_eq!(h.session.active_line(), Some(&b()));
    assert_eq!(h.session.stage(), Stage::Running);
    assert_eq!(h.verify_calls.last(), Some(&b()));
    assert_eq!(h.core().starts, 1);
    assert_eq!(h.flushes, 2);
}

/// SessionTests.Switch_while_idle_only_changes_the_choice
#[test]
fn switch_while_idle_only_changes_the_choice() {
    let mut h = Harness::new(Some(a()));
    h.switch(&b());
    assert_eq!(h.session.desired_line(), Some(&b()));
    assert_eq!(h.desired_changes, vec![b()]);
    assert_eq!(h.core().starts, 0);
    h.start();
    assert_eq!(h.builds()[0].0, b());
}

/// SessionTests.Switch_to_unconfigured_exit_is_refused_with_alert
#[test]
fn switch_to_unconfigured_line_is_refused_with_alert() {
    let mut h = Harness::new(Some(a()));
    h.set_usable(&[a()]);
    h.start();
    h.switch(&b());
    assert_eq!(h.session.desired_line(), Some(&a()));
    assert!(h.alerts.iter().any(|x| x.code == "EXIT_NOT_CONFIGURED"));
}

/// SessionTests.Failed_hot_switch_falls_back_to_restart
#[test]
fn failed_hot_switch_falls_back_to_restart() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.controller.select_error = Some("api down".into());
    h.switch(&b());
    assert_eq!(h.core().starts, 2);
    assert_eq!(h.core().stops, 1);
    assert_eq!(h.builds().last().unwrap().0, b());
    assert_eq!(h.session.active_line(), Some(&b()));
    assert_eq!(h.session.stage(), Stage::Running);
    let fallback = h.events_of("switch-fallback");
    assert_eq!(fallback.len(), 1);
    assert_eq!(fallback[0].level, EventLevel::Warn);
}

/// SessionTests.Single_mode_switch_restarts_core
#[test]
fn single_mode_switch_restarts_core() {
    let mut h = Harness::new(Some(a()));
    h.session.set_mode(SwitchMode::Single);
    h.start();
    h.switch(&b());
    assert!(h.controller.selections.is_empty());
    assert_eq!(h.core().starts, 2);
    assert_eq!(h.builds().last(), Some(&(b(), SwitchMode::Single)));
}

/// SessionTests.Switch_requested_during_start_is_applied_after_start
#[test]
fn switch_requested_during_start_is_applied_after_start() {
    let mut h = Harness::new(Some(a()));
    h.core().hold_checks = true;
    h.start();
    h.switch(&b());
    assert_eq!(h.session.stage(), Stage::Starting);
    h.release_check();
    assert_eq!(h.session.active_line(), Some(&b()));
    assert_eq!(h.session.stage(), Stage::Running);
    assert!(!h.session.busy());
}

/// SessionTests.Unexpected_exit_alerts_and_restarts_same_exit
#[test]
fn unexpected_exit_alerts_and_restarts_same_line() {
    let mut h = Harness::new(Some(b()));
    h.start();
    h.crash(2);
    h.tick();
    assert_eq!(h.session.stage(), Stage::Restarting);
    assert_eq!(h.session.health(), Health::Red);
    assert!(
        h.alerts
            .iter()
            .any(|x| x.code == "CORE_EXITED" && x.level == Verdict::Danger)
    );
    h.tick();
    assert_eq!(h.core().starts, 1);
    h.advance(secs(3));
    h.tick();
    assert_eq!(h.core().starts, 2);
    assert_eq!(h.builds().last(), Some(&(b(), SwitchMode::Hot)));
    assert_eq!(h.session.stage(), Stage::Running);
    assert_eq!(h.session.health(), Health::Green);
}

/// SessionTests.Restart_now_skips_the_wait_and_can_change_exit
#[test]
fn restart_now_skips_the_wait_and_can_change_line() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.crash(2);
    h.tick();
    assert_eq!(h.session.stage(), Stage::Restarting);
    h.switch(&b());
    h.session.restart_now();
    h.settle();
    assert_eq!(h.core().starts, 2);
    assert_eq!(h.builds().last().unwrap().0, b());
    assert_eq!(h.session.stage(), Stage::Running);
}

/// SessionTests.Restart_now_while_running_rebuilds_the_core
#[test]
fn restart_now_while_running_rebuilds_the_core() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.session.restart_now();
    h.settle();
    assert_eq!(h.core().starts, 2);
    assert_eq!(h.core().stops, 1);
    assert_eq!(h.session.stage(), Stage::Running);
    assert_eq!(h.events_of("reconnect").len(), 1);
}

/// SessionTests.Switch_reports_whether_it_stays_in_the_tunnel
#[test]
fn switch_reports_whether_it_stays_in_the_tunnel() {
    let mut h = Harness::new(Some(a()));
    h.start();
    assert_eq!(h.session.loaded_mode(), Some(SwitchMode::Hot));
    h.switch(&b());
    assert!(h.session.switching_hot());
    assert_eq!(h.session.last_switch_closed(), Some(0));
    h.session.set_mode(SwitchMode::Single);
    assert_eq!(h.session.loaded_mode(), Some(SwitchMode::Hot));
}

/// SessionTests.Restart_budget_exhaustion_stops_retrying
#[test]
fn restart_budget_exhaustion_stops_retrying() {
    let mut h = Harness::new(Some(a()));
    h.start();
    for _ in 0..3 {
        h.crash(2);
        h.tick();
        assert_eq!(h.session.stage(), Stage::Restarting);
        h.advance(secs(31));
        h.tick();
    }
    h.crash(2);
    h.tick();
    assert_eq!(h.session.stage(), Stage::Failed);
    assert!(h.alerts.iter().any(|x| x.code == "CORE_RESTART_EXHAUSTED"));
    assert_eq!(h.core().starts, 4);
}

/// SessionTests.User_stop_during_restart_wait_cancels_restart
#[test]
fn user_stop_during_restart_wait_cancels_restart() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.crash(2);
    h.tick();
    h.stop();
    h.advance(secs(60));
    h.tick();
    assert_eq!(h.core().starts, 1);
    assert_eq!(h.session.stage(), Stage::Idle);
}

/// SessionTests.Network_change_discards_inflight_probe_and_reverifies_after_debounce
#[test]
fn network_change_discards_inflight_probe_and_reverifies_after_debounce() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.verify_script.push_back(Scripted::Hold);
    h.advance(secs(180));
    h.tick();
    assert!(h.session.checking());
    let held = *h.verify_tickets().last().unwrap();
    h.session.network_changed();
    h.settle();
    let late = ok_result(&a(), h.now());
    h.session.complete(
        held,
        Completion::Verified(VerifyOutcome::Done(Box::new(late))),
    );
    h.settle();
    assert!(h.session.last_verification().is_none());
    assert_eq!(h.session.health(), Health::Yellow);
    h.advance(secs(2));
    h.tick();
    assert!(
        h.session.last_verification().is_none(),
        "still inside the debounce"
    );
    h.advance(secs(2));
    h.tick();
    assert!(h.session.last_verification().is_some());
    assert_eq!(h.session.health(), Health::Green);
}

/// SessionTests.Network_change_while_running_is_logged_once_per_burst
#[test]
fn network_change_while_running_is_logged_once_per_burst() {
    let mut h = Harness::new(Some(a()));
    h.start();
    assert!(h.session.last_verification().is_some());
    h.session.network_changed();
    h.session.network_changed();
    h.session.network_changed();
    h.settle();
    assert_eq!(h.events_of("network").len(), 1);
    h.advance(secs(4));
    h.tick();
    assert!(h.session.last_verification().is_some());
    h.session.network_changed();
    h.settle();
    assert_eq!(h.events_of("network").len(), 2);
    assert!(h.events_of("network").iter().all(|e| e.data.is_none()));
    // Not running: nothing to recheck, nothing written.
    h.stop();
    h.session.network_changed();
    h.settle();
    assert_eq!(h.events_of("network").len(), 2);
}

/// SessionTests.Verify_event_carries_dns_probe_kind_and_duration_only
#[test]
fn verify_event_carries_dns_probe_kind_and_duration_only() {
    let mut h = Harness::new(Some(a()));
    h.push_verify(|line, at| VerificationResult {
        line_id: line.clone(),
        at,
        exit_ip: Some(FIXED_IP.into()),
        domain_exit_ip: None,
        real_ip: Some(REAL_IP.into()),
        expected_ips: vec![],
        dns_through_tunnel: None,
        dns_attempts: vec![
            DnsAttempt {
                outcome: ResolveOutcome::TimedOut,
                error: Some("Timeout".into()),
                elapsed_ms: 8000,
                probe_answered: false,
            },
            DnsAttempt {
                outcome: ResolveOutcome::Failed,
                error: Some("TryAgain".into()),
                elapsed_ms: 812,
                probe_answered: false,
            },
        ],
        china_reachable: true,
        findings: vec![
            Finding::new("EXIT_OK", Verdict::Ok, "ok"),
            Finding::new("DNS_PROBE_FAILED", Verdict::Warning, text::DNS_PROBE_FAILED),
        ],
    });
    h.start();
    assert!(
        h.session
            .last_verification()
            .unwrap()
            .has("DNS_PROBE_FAILED")
    );
    assert_eq!(h.session.health(), Health::Yellow);
    assert!(h.alerts.is_empty());
    let verify = h.events_of("verify");
    assert_eq!(verify.len(), 1);
    let data = verify[0].data.clone().unwrap();
    let dns = data["dns"].as_array().unwrap();
    assert_eq!(dns.len(), 2);
    assert_eq!(dns[0]["outcome"], "TimedOut");
    assert_eq!(dns[0]["error"], "Timeout");
    assert_eq!(dns[0]["ms"], 8000);
    assert_eq!(dns[1]["error"], "TryAgain");
    let keys: Vec<&String> = dns[1].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["outcome", "error", "ms", "probe"]);
    assert_eq!(data["realIp"], "198.51.x.x");
}

/// SessionTests.Probe_failing_for_three_minutes_escalates_to_unreachable
#[test]
fn probe_failing_for_three_minutes_escalates_to_unreachable() {
    let mut h = Harness::new(Some(a()));
    for _ in 0..10 {
        h.push_verify(|line, at| result_with(line, "EXIT_PROBE_FAILED", Verdict::Warning, at));
    }
    h.start();
    assert_eq!(h.session.health(), Health::Yellow);
    for _ in 0..6 {
        if h.session
            .last_verification()
            .unwrap()
            .has("EXIT_UNREACHABLE")
        {
            break;
        }
        h.advance(secs(61));
        h.tick();
    }
    assert!(
        h.session
            .last_verification()
            .unwrap()
            .has("EXIT_UNREACHABLE")
    );
    assert_eq!(h.session.health(), Health::Red);
    assert!(h.alerts.iter().any(|x| x.code == "EXIT_UNREACHABLE"));
    assert!(
        h.session.message().starts_with("“Line A”已连续 3 分钟"),
        "{}",
        h.session.message()
    );
}

/// SessionTests.Mismatch_in_hot_mode_self_heals_once
#[test]
fn mismatch_in_hot_mode_self_heals_once() {
    let mut h = Harness::new(Some(a()));
    h.push_verify(|line, at| result_with(line, "EXIT_MISMATCH", Verdict::Danger, at));
    h.start();
    assert_eq!(h.controller.selections, vec!["line-a"]);
    assert_eq!(h.session.health(), Health::Green);
    assert!(h.alerts.iter().any(|x| x.code == "RECOVERED"));
    assert_eq!(h.events_of("self-heal").len(), 1);
}

/// SessionTests.Danger_alerts_are_rate_limited
#[test]
fn danger_alerts_are_rate_limited() {
    let mut h = Harness::new(Some(a()));
    h.session.set_mode(SwitchMode::Single);
    for _ in 0..5 {
        h.push_verify(|line, at| result_with(line, "DOMAIN_EXIT_MISMATCH", Verdict::Danger, at));
    }
    h.start();
    for _ in 0..3 {
        h.advance(secs(16));
        h.tick();
    }
    assert_eq!(
        h.alerts
            .iter()
            .filter(|x| x.code == "DOMAIN_EXIT_MISMATCH")
            .count(),
        1
    );
}

/// SessionTests.Fifty_cycles_leave_no_core_running
#[test]
fn fifty_cycles_leave_no_core_running() {
    let mut h = Harness::new(Some(a()));
    for i in 0..50 {
        h.start();
        h.switch(&if i % 2 == 0 { b() } else { a() });
        h.stop();
    }
    assert_eq!(h.core().starts, 50);
    assert_eq!(h.core().stops, 50);
    assert!(!h.core().alive);
    assert_eq!(h.session.stage(), Stage::Idle);
    assert!(!h.session.busy());
}

// ------------------------------------------------------------------ beyond the ports

#[test]
fn resuming_from_sleep_is_a_network_change() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.session.resumed();
    h.settle();
    assert_eq!(h.events_of("network").len(), 1);
    assert!(h.session.last_verification().is_none());
    assert_eq!(h.session.message(), text::NETWORK_CHANGED);
}

#[test]
fn unknown_line_is_ignored() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.switch(&LineId::new("nope"));
    assert_eq!(h.session.desired_line(), Some(&a()));
    assert!(h.alerts.is_empty());
}

#[test]
fn starting_without_a_chosen_line_fails_plainly() {
    let mut h = Harness::new(None);
    h.start();
    assert_eq!(h.session.stage(), Stage::Failed);
    assert_eq!(h.session.message(), text::NO_LINE_CHOSEN);
    assert_eq!(h.core().checks, 0);
}

#[test]
fn chosen_line_no_longer_usable_fails_before_building() {
    let mut h = Harness::new(Some(b()));
    h.set_usable(&[a()]);
    h.start();
    assert_eq!(h.session.stage(), Stage::Failed);
    assert_eq!(
        h.session.message(),
        "“线路 B”尚未配置完整，请先在“线路”页补全。"
    );
    assert!(h.builds().is_empty());
}

#[test]
fn check_timeout_fails_through_the_clock() {
    let mut h = Harness::new(Some(a()));
    h.core().hold_checks = true;
    h.start();
    assert_eq!(h.session.next_wakeup(), Some(T0.plus(secs(15))));
    h.advance(secs(15));
    h.tick();
    assert_eq!(h.session.stage(), Stage::Failed);
    assert_eq!(h.session.message(), text::CHECK_TIMEOUT);
    assert!(!h.has_pending_check());
    assert_eq!(h.core().starts, 0);
}

#[test]
fn core_exit_while_waiting_for_ready_is_caught_on_tick() {
    let mut h = Harness::new(Some(a()));
    h.core().not_ready_on_start = true;
    h.start();
    h.crash(3);
    h.tick();
    assert_eq!(h.session.stage(), Stage::Failed);
    assert!(
        h.session.message().contains("退出码 3"),
        "{}",
        h.session.message()
    );
}

#[test]
fn stop_while_waiting_for_ready_stops_the_core() {
    let mut h = Harness::new(Some(a()));
    h.core().not_ready_on_start = true;
    h.start();
    assert!(h.core().alive);
    h.stop();
    assert!(!h.core().alive);
    assert_eq!(h.core().stops, 1);
    assert_eq!(h.session.stage(), Stage::Idle);
    // A ready signal arriving afterwards changes nothing.
    h.make_ready();
    assert_eq!(h.session.stage(), Stage::Idle);
}

#[test]
fn hot_switch_running_out_of_time_falls_back_to_restart() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.controller.hold = true;
    h.switch(&b());
    assert_eq!(h.session.stage(), Stage::Switching);
    assert!(h.has_pending_controller());
    h.advance(secs(3));
    h.tick();
    assert!(!h.has_pending_controller());
    assert_eq!(h.session.active_line(), Some(&b()));
    assert_eq!(h.core().starts, 2);
    assert!(
        h.events_of("switch-fallback")[0]
            .message
            .contains(text::SWITCH_TIMEOUT)
    );
}

#[test]
fn selector_reading_back_another_member_falls_back_to_restart() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.controller.stuck_on = Some("line-a".into());
    h.switch(&b());
    assert_eq!(h.session.stage(), Stage::Running);
    assert_eq!(h.session.active_line(), Some(&b()));
    assert_eq!(h.core().starts, 2);
    assert!(h.controller.closed.is_empty());
    assert_eq!(
        h.events_of("switch-fallback")[0].message,
        "热切换失败，改用重启切换：选择器仍在 line-a"
    );
}

#[test]
fn held_controller_completes_the_hot_switch_when_released() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.controller.hold = true;
    h.switch(&b());
    assert_eq!(h.session.stage(), Stage::Switching);
    for _ in 0..3 {
        h.release_controller();
        h.controller.hold = true;
    }
    h.release_controller();
    assert_eq!(h.session.stage(), Stage::Running);
    assert_eq!(h.session.active_line(), Some(&b()));
    assert_eq!(h.core().starts, 1);
}

#[test]
fn stop_during_hot_switch_cancels_it() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.controller.hold = true;
    h.switch(&b());
    h.stop();
    assert!(!h.has_pending_controller());
    assert_eq!(h.session.stage(), Stage::Idle);
    assert!(!h.core().alive);
    assert_eq!(h.core().starts, 1);
}

#[test]
fn failed_self_heal_is_logged_and_not_retried() {
    let mut h = Harness::new(Some(a()));
    h.push_verify(|line, at| result_with(line, "DOMAIN_EXIT_MISMATCH", Verdict::Danger, at));
    h.push_verify(|line, at| result_with(line, "DOMAIN_EXIT_MISMATCH", Verdict::Danger, at));
    h.controller.select_error = Some("api down".into());
    h.start();
    assert_eq!(h.events_of("self-heal-failed").len(), 1);
    assert_eq!(h.session.health(), Health::Red);
    h.advance(secs(5));
    h.tick();
    assert_eq!(
        h.events_of("self-heal-failed").len(),
        1,
        "one self-heal per connection"
    );
}

#[test]
fn verification_error_becomes_a_probe_failure() {
    let mut h = Harness::new(Some(a()));
    h.verify_script.push_back(Scripted::Fail("内部错误".into()));
    h.start();
    let v = h.session.last_verification().unwrap();
    assert!(v.has("EXIT_PROBE_FAILED"));
    assert_eq!(v.findings[0].message, "暂时无法检测出口 IP：内部错误");
    assert_eq!(h.session.health(), Health::Yellow);
    assert_eq!(h.session.next_check(), Some(h.now().plus(secs(5))));
}

#[test]
fn retry_waits_grow_then_hold_and_reset_after_a_pass() {
    let mut h = Harness::new(Some(a()));
    for _ in 0..5 {
        h.push_verify(|line, at| result_with(line, "CHINA_UNREACHABLE", Verdict::Warning, at));
    }
    h.start();
    let mut waits = Vec::new();
    for _ in 0..5 {
        let due = h.session.next_check().unwrap();
        waits.push(due.millis_since(h.now()) / 1000);
        h.clock.set(due);
        h.tick();
    }
    assert_eq!(waits, vec![5, 15, 30, 60, 60]);
    // The sixth round passes: back to the two-minute interval.
    assert_eq!(
        h.session.next_check().unwrap().millis_since(h.now()),
        120_000
    );
}

#[test]
fn cancelled_verification_is_rescheduled_soon() {
    let mut h = Harness::new(Some(a()));
    h.verify_script.push_back(Scripted::Hold);
    h.start();
    let held = *h.verify_tickets().last().unwrap();
    h.session
        .complete(held, Completion::Verified(VerifyOutcome::Cancelled));
    h.settle();
    assert!(!h.session.checking());
    assert_eq!(h.session.next_check(), Some(h.now().plus(secs(5))));
}

#[test]
fn stale_and_mismatched_completions_are_ignored() {
    let mut h = Harness::new(Some(a()));
    h.core().hold_checks = true;
    h.start();
    h.session
        .complete(Ticket(9_999), Completion::ConfigChecked(Ok(())));
    h.session
        .complete(Ticket(1), Completion::CoreStopped(Ok(true)));
    h.settle();
    assert_eq!(h.session.stage(), Stage::Starting);
    assert!(h.has_pending_check());
    h.release_check();
    assert_eq!(h.session.stage(), Stage::Running);
}

#[test]
fn shutdown_terminates_the_core_and_ignores_later_input() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.session.shutdown();
    h.settle();
    assert!(h.disposed);
    h.start();
    h.tick();
    h.switch(&b());
    assert_eq!(h.core().starts, 1);
    assert!(h.session.take_commands().is_empty());
}

#[test]
fn learned_exit_change_is_information_with_a_quiet_alert() {
    let mut h = Harness::new(Some(a()));
    h.push_verify(|line, at| {
        let mut r = ok_result(line, at);
        r.findings = vec![Finding::new(
            "EXIT_IP_CHANGED",
            Verdict::Info,
            "出口 IP 变了：x → y",
        )];
        r
    });
    h.start();
    assert_eq!(h.session.health(), Health::Green);
    assert_eq!(h.session.message(), "出口 IP 变了：x → y");
    let alert = h
        .alerts
        .iter()
        .find(|x| x.code == "EXIT_IP_CHANGED")
        .unwrap();
    assert_eq!(alert.level, Verdict::Info);
    assert_eq!(h.session.next_check(), Some(h.now().plus(secs(120))));
}

#[test]
fn any_number_of_lines_can_be_switched_through() {
    let mut h = Harness::new(Some(a()));
    let ids: Vec<LineId> = (0..7).map(|n| LineId::new(format!("line-{n}"))).collect();
    for (n, id) in ids.iter().enumerate() {
        h.add_line(id, &format!("线路 {n}"));
    }
    let mut usable = vec![a(), b()];
    usable.extend(ids.iter().cloned());
    h.set_usable(&usable);
    h.start();
    for id in &ids {
        h.switch(id);
        assert_eq!(h.session.active_line(), Some(id));
        assert_eq!(h.session.stage(), Stage::Running);
    }
    assert_eq!(h.core().starts, 1, "every switch was hot");
    assert_eq!(h.controller.selections.len(), 7);
}

#[test]
fn line_completed_after_connecting_needs_a_restart_switch() {
    let mut h = Harness::new(Some(a()));
    let c = LineId::new("line-c");
    h.add_line(&c, "线路 C");
    h.start();
    h.set_usable(&[a(), b(), c.clone()]);
    h.switch(&c);
    assert_eq!(
        h.core().starts,
        2,
        "not loaded at start, so the core restarts"
    );
    assert_eq!(h.session.active_line(), Some(&c));
}

#[test]
fn failed_automatic_restart_uses_the_shared_budget() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.crash(2);
    h.tick();
    h.core().check_error = Some("FATAL decode config: unknown field".into());
    h.advance(secs(2));
    h.tick();
    assert_eq!(
        h.session.stage(),
        Stage::Restarting,
        "second attempt scheduled"
    );
    assert!(
        h.session.message().starts_with("重连失败："),
        "{}",
        h.session.message()
    );
    assert_eq!(h.session.restart_at(), Some(h.now().plus(secs(10))));
    h.advance(secs(10));
    h.tick();
    h.advance(secs(30));
    h.tick();
    assert_eq!(h.session.stage(), Stage::Failed);
    assert!(
        h.alerts
            .iter()
            .any(|x| x.code == "CORE_RESTART_EXHAUSTED" && x.title == "自动重连失败")
    );
}

#[test]
fn starting_twice_is_ignored_while_starting() {
    let mut h = Harness::new(Some(a()));
    h.core().hold_checks = true;
    h.start();
    h.start();
    h.release_check();
    assert_eq!(h.core().checks, 1);
    assert_eq!(h.core().starts, 1);
}

#[test]
fn wakeup_points_follow_the_schedule() {
    let mut h = Harness::new(Some(a()));
    assert_eq!(h.session.next_wakeup(), None);
    h.start();
    assert_eq!(h.session.next_wakeup(), Some(h.now().plus(secs(120))));
    h.crash(2);
    h.tick();
    assert_eq!(h.session.next_wakeup(), Some(h.now().plus(secs(2))));
}

#[test]
fn ready_outcome_exited_reports_the_code() {
    let mut h = Harness::new(Some(a()));
    h.core().not_ready_on_start = true;
    h.start();
    let ticket = h
        .issued
        .iter()
        .find_map(|c| match c {
            Command::WaitReady { ticket } => Some(*ticket),
            _ => None,
        })
        .unwrap();
    h.session.complete(
        ticket,
        Completion::CoreReady(ReadyOutcome::Exited { code: Some(7) }),
    );
    h.settle();
    assert_eq!(h.session.stage(), Stage::Failed);
    assert!(
        h.session.message().contains("退出码 7"),
        "{}",
        h.session.message()
    );
}

#[test]
fn state_events_skip_running_and_name_the_stage() {
    let mut h = Harness::new(Some(a()));
    h.start();
    let states: Vec<String> = h
        .events_of("state")
        .into_iter()
        .map(|e| e.message)
        .collect();
    assert_eq!(
        states,
        vec!["Starting：正在连接“Line A”并核对出口 IP，可随时取消。".to_owned()]
    );
}

#[test]
fn snapshot_serializes() {
    let mut h = Harness::new(Some(a()));
    h.start();
    let snap = h.session.snapshot();
    let json = serde_json::to_value(&snap).unwrap();
    assert_eq!(json["stage"], "Running");
    assert_eq!(json["health"], "Green");
    assert_eq!(json["active_line"], "line-a");
    let back: qz_engine::session::SessionSnapshot = serde_json::from_value(json).unwrap();
    assert_eq!(back, snap);
}

#[test]
fn options_can_shorten_the_restart_budget() {
    let options = SessionOptions {
        restart_delays: vec![secs(1)],
        ..SessionOptions::default()
    };
    let mut h = Harness::with_options(Some(a()), options);
    h.start();
    h.crash(2);
    h.tick();
    h.advance(secs(1));
    h.tick();
    assert_eq!(h.session.stage(), Stage::Running);
    h.crash(2);
    h.tick();
    assert_eq!(h.session.stage(), Stage::Failed);
}

#[test]
fn verification_stuck_past_its_limit_counts_as_a_failed_probe() {
    let mut h = Harness::new(Some(a()));
    h.verify_script.push_back(Scripted::Hold);
    h.start();
    let held = *h.verify_tickets().last().unwrap();
    assert_eq!(h.session.next_wakeup(), Some(h.now().plus(secs(60))));
    h.advance(secs(59));
    h.tick();
    assert!(h.session.checking());
    h.advance(secs(1));
    h.tick();
    assert!(!h.session.checking());
    assert!(h.cancelled.contains(&held));
    let v = h.session.last_verification().unwrap();
    assert_eq!(v.findings[0].message, "暂时无法检测出口 IP：核对超时");
    assert_eq!(h.session.health(), Health::Yellow);
}

// ------------------------------------------------------------------ failure reasons

use qz_engine::session::{FailureReason, LineRetry, StartRefusal};

fn failed_with(h: &Harness, reason: FailureReason) {
    assert_eq!(h.session.stage(), Stage::Failed, "{}", h.session.message());
    assert_eq!(h.session.failure(), Some(reason), "{}", h.session.message());
    assert_eq!(h.session.snapshot().failure, Some(reason));
    assert!(!h.session.message().is_empty(), "the detail is kept");
}

#[test]
fn failure_no_line_chosen() {
    let mut h = Harness::new(None);
    h.start();
    failed_with(&h, FailureReason::NoLine);
}

#[test]
fn failure_chosen_line_incomplete() {
    let mut h = Harness::new(Some(b()));
    h.set_usable(&[a()]);
    h.start();
    failed_with(&h, FailureReason::NoLine);
}

#[test]
fn failure_config_not_built() {
    let mut h = Harness::new(Some(a()));
    *h.build_error.lock().unwrap() = Some("缺少证书指纹".into());
    h.start();
    failed_with(&h, FailureReason::ConfigRejected);
}

#[test]
fn failure_config_rejected_by_check() {
    let mut h = Harness::new(Some(a()));
    h.core().check_error = Some("FATAL decode config: unknown field".into());
    h.start();
    failed_with(&h, FailureReason::ConfigRejected);
}

#[test]
fn failure_check_timeout_is_a_core_failure() {
    let mut h = Harness::new(Some(a()));
    h.core().hold_checks = true;
    h.start();
    h.advance(secs(15));
    h.tick();
    failed_with(&h, FailureReason::CoreFailed);
}

#[test]
fn failure_core_launch_error() {
    let mut h = Harness::new(Some(a()));
    h.core().start_error = Some("launch refused".into());
    h.start();
    failed_with(&h, FailureReason::CoreFailed);
}

#[test]
fn failure_core_exits_right_after_launch() {
    let mut h = Harness::new(Some(a()));
    h.core().die_on_start_with = Some(1);
    h.start();
    failed_with(&h, FailureReason::CoreFailed);
}

#[test]
fn failure_core_reported_exited_while_waiting() {
    let mut h = Harness::new(Some(a()));
    h.core().not_ready_on_start = true;
    h.start();
    let ticket = h
        .issued
        .iter()
        .find_map(|c| match c {
            Command::WaitReady { ticket } => Some(*ticket),
            _ => None,
        })
        .unwrap();
    h.session.complete(
        ticket,
        Completion::CoreReady(ReadyOutcome::Exited { code: Some(4) }),
    );
    h.settle();
    failed_with(&h, FailureReason::CoreFailed);
}

#[test]
fn failure_core_exit_seen_on_tick_while_waiting() {
    let mut h = Harness::new(Some(a()));
    h.core().not_ready_on_start = true;
    h.start();
    h.crash(3);
    h.tick();
    failed_with(&h, FailureReason::CoreFailed);
}

#[test]
fn failure_ready_timeout() {
    let mut h = Harness::new(Some(a()));
    h.core().not_ready_on_start = true;
    h.start();
    h.advance(secs(10));
    h.tick();
    failed_with(&h, FailureReason::CoreFailed);
}

#[test]
fn failure_restart_attempts_that_fail_end_as_restart_failed() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.crash(2);
    h.tick();
    h.core().check_error = Some("FATAL decode config: unknown field".into());
    for wait in [2, 10, 30] {
        h.advance(secs(wait));
        h.tick();
    }
    failed_with(&h, FailureReason::RestartFailed);
}

#[test]
fn failure_restart_after_a_crash_failing_for_a_core_reason_is_still_restart_failed() {
    let options = SessionOptions {
        restart_delays: vec![secs(1)],
        ..SessionOptions::default()
    };
    let mut h = Harness::with_options(Some(a()), options);
    h.start();
    h.crash(2);
    h.tick();
    h.core().die_on_start_with = Some(9);
    h.advance(secs(1));
    h.tick();
    failed_with(&h, FailureReason::RestartFailed);
}

#[test]
fn failure_repeated_crashes() {
    let options = SessionOptions {
        restart_delays: vec![],
        ..SessionOptions::default()
    };
    let mut h = Harness::with_options(Some(a()), options);
    h.start();
    h.crash(2);
    h.tick();
    failed_with(&h, FailureReason::RestartFailed);
}

#[test]
fn failure_stop_error() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.core().stop_error = Some("terminate failed".into());
    h.stop();
    failed_with(&h, FailureReason::StopFailed);
}

#[test]
fn refused_start_enters_failed_with_the_hosts_reason() {
    for (refusal, reason) in [
        (StartRefusal::ForeignCore, FailureReason::ForeignCore),
        (StartRefusal::OtherVpn, FailureReason::OtherVpn),
    ] {
        let mut h = Harness::new(Some(a()));
        h.session.refuse_start(refusal);
        h.settle();
        failed_with(&h, reason);
        assert_eq!(h.core().checks, 0);
        assert!(h.builds().is_empty());
        // Connecting later works and clears the reason.
        h.start();
        assert_eq!(h.session.stage(), Stage::Running);
        assert_eq!(h.session.failure(), None);
    }
}

#[test]
fn refused_start_is_ignored_while_connected() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.session.refuse_start(StartRefusal::OtherVpn);
    h.settle();
    assert_eq!(h.session.stage(), Stage::Running);
    assert_eq!(h.session.failure(), None);
}

#[test]
fn failure_reason_is_absent_outside_failed() {
    let mut h = Harness::new(None);
    h.start();
    assert_eq!(h.session.failure(), Some(FailureReason::NoLine));
    h.switch(&a());
    h.start();
    assert_eq!(h.session.stage(), Stage::Running);
    assert_eq!(h.session.failure(), None);
    assert_eq!(h.session.snapshot().failure, None);
    let json = serde_json::to_value(h.session.snapshot()).unwrap();
    assert!(json["failure"].is_null());
}

// ------------------------------------------------------------------ line retry

#[test]
fn failing_exit_probe_is_retried_with_back_off_and_exposed() {
    let mut h = Harness::new(Some(a()));
    for _ in 0..4 {
        h.push_verify(|line, at| result_with(line, "EXIT_PROBE_FAILED", Verdict::Warning, at));
    }
    h.start();
    let mut seen = Vec::new();
    for _ in 0..4 {
        let retry = h.session.line_retry().unwrap();
        assert_eq!(h.session.snapshot().line_retry, Some(retry));
        seen.push((retry.attempt, retry.next_at.millis_since(h.now()) / 1000));
        h.clock.set(retry.next_at);
        h.tick();
    }
    assert_eq!(seen, vec![(1, 5), (2, 15), (3, 30), (4, 60)]);
    // The fifth round passes: no retry any more.
    assert_eq!(h.session.line_retry(), None);
    assert_eq!(h.session.stage(), Stage::Running);
    assert_eq!(h.core().starts, 1, "the core is never restarted for this");
}

#[test]
fn other_warnings_are_not_a_line_retry() {
    let mut h = Harness::new(Some(a()));
    h.push_verify(|line, at| result_with(line, "DNS_PROBE_FAILED", Verdict::Warning, at));
    h.start();
    assert_eq!(h.session.health(), Health::Yellow);
    assert_eq!(h.session.line_retry(), None);
}

#[test]
fn line_retry_counts_rounds_until_unreachable_and_resets_on_reconnect() {
    let mut h = Harness::new(Some(a()));
    for _ in 0..8 {
        h.push_verify(|line, at| result_with(line, "EXIT_PROBE_FAILED", Verdict::Warning, at));
    }
    h.start();
    for _ in 0..6 {
        let next = h.session.line_retry().unwrap().next_at;
        h.clock.set(next);
        h.tick();
    }
    assert!(
        h.session
            .last_verification()
            .unwrap()
            .has("EXIT_UNREACHABLE")
    );
    assert_eq!(
        h.session.line_retry(),
        Some(LineRetry {
            attempt: 7,
            next_at: h.now().plus(secs(60))
        })
    );
    h.session.network_changed();
    h.settle();
    assert_eq!(
        h.session.line_retry(),
        None,
        "no result after a network change"
    );
    h.session.restart_now();
    h.settle();
    let retry = h.session.line_retry().unwrap();
    assert_eq!(retry.attempt, 1, "a new connection counts from 1");
}

#[test]
fn core_started_event_says_whether_it_was_an_automatic_restart() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.crash(2);
    h.tick();
    h.advance(secs(2));
    h.tick();
    let started: Vec<serde_json::Value> = h
        .events_of("core-started")
        .into_iter()
        .map(|e| e.data.unwrap())
        .collect();
    assert_eq!(
        started,
        vec![
            serde_json::json!({ "restart": false }),
            serde_json::json!({ "restart": true })
        ]
    );
}

// ------------------------------------------------------------------ clearing the chosen line

fn c() -> LineId {
    LineId::new("line-c")
}

#[test]
fn clear_selection_while_idle_forgets_the_line_and_asks_to_persist_none() {
    let mut h = Harness::new(Some(a()));
    assert!(h.session.clear_selection());
    h.settle();
    assert_eq!(h.session.desired_line(), None);
    assert_eq!(h.desired_notices, vec![None]);
    assert_eq!(h.session.snapshot().desired_line, None);
    assert_eq!(h.session.stage(), Stage::Idle, "the stage is left alone");
    assert_eq!(h.events_of("desired-exit").len(), 1);

    // Starting now behaves exactly like a session that never had a line.
    h.start();
    let mut fresh = Harness::new(None);
    fresh.start();
    assert_eq!(h.session.stage(), Stage::Failed);
    assert_eq!(h.session.failure(), Some(FailureReason::NoLine));
    assert_eq!(h.session.message(), text::NO_LINE_CHOSEN);
    assert_eq!(h.session.stage(), fresh.session.stage());
    assert_eq!(h.session.failure(), fresh.session.failure());
    assert_eq!(h.session.message(), fresh.session.message());
    assert!(h.builds().is_empty());
    assert_eq!(h.core().checks, 0);
    assert_eq!(h.core().starts, 0);
}

#[test]
fn clear_selection_in_the_failed_stage_applies() {
    let mut h = Harness::new(Some(a()));
    *h.build_error.lock().unwrap() = Some("线路缺少证书指纹".into());
    h.start();
    assert_eq!(h.session.stage(), Stage::Failed);
    assert!(h.session.clear_selection());
    h.settle();
    assert_eq!(h.session.desired_line(), None);
    assert_eq!(h.desired_notices, vec![None]);
    // A line chosen afterwards is chosen and persisted as usual.
    h.switch(&b());
    assert_eq!(h.desired_notices, vec![None, Some(b())]);
    *h.build_error.lock().unwrap() = None;
    h.start();
    assert_eq!(h.session.active_line(), Some(&b()));
}

#[test]
fn clear_selection_without_a_line_changes_nothing() {
    let mut h = Harness::new(None);
    assert!(h.session.clear_selection());
    h.settle();
    assert!(h.desired_notices.is_empty());
    assert!(h.events_of("desired-exit").is_empty());
}

#[test]
fn clear_selection_is_ignored_while_a_connection_exists() {
    // Running.
    let mut h = Harness::new(Some(a()));
    h.start();
    let before = h.session.snapshot();
    assert!(!h.session.clear_selection());
    h.settle();
    assert_eq!(h.session.snapshot(), before);
    assert!(h.desired_notices.is_empty());

    // Starting.
    let mut h = Harness::new(Some(a()));
    h.core().hold_checks = true;
    h.start();
    assert_eq!(h.session.stage(), Stage::Starting);
    let before = h.session.snapshot();
    assert!(!h.session.clear_selection());
    h.settle();
    assert_eq!(h.session.snapshot(), before);
    h.release_check();
    assert_eq!(h.session.active_line(), Some(&a()));

    // Restarting after a crash (the core is down, but the connection is still wanted).
    let mut h = Harness::new(Some(a()));
    h.start();
    h.crash(2);
    h.tick();
    assert_eq!(h.session.stage(), Stage::Restarting);
    let before = h.session.snapshot();
    assert!(!h.session.clear_selection());
    h.settle();
    assert_eq!(h.session.snapshot(), before);
    assert!(h.desired_notices.is_empty());
}

#[test]
fn clear_selection_is_ignored_while_failed_with_the_core_still_running() {
    let mut h = Harness::new(Some(a()));
    h.session.set_mode(SwitchMode::Single);
    h.start();
    {
        let mut core = h.core();
        core.stop_keeps_alive = true;
        core.stop_error = Some("access denied".into());
    }
    h.switch(&b());
    assert_eq!(h.session.stage(), Stage::Failed);
    assert!(h.session.is_running());
    assert!(!h.session.clear_selection());
    assert_eq!(h.session.desired_line(), Some(&b()));
}

// ------------------------------------------------------------------ hot switch and the loaded lines

/// Three usable lines, of which the builder loads only two (the chosen one first).
fn three_lines_two_loaded() -> Harness {
    let h = Harness::new(Some(a()));
    h.add_line(&c(), "Line C");
    h.set_usable(&[a(), b(), c()]);
    *h.load_limit.lock().unwrap() = Some(2);
    h
}

#[test]
fn hot_switch_to_a_loaded_line_uses_the_controller() {
    let mut h = three_lines_two_loaded();
    h.start();
    assert_eq!(h.loaded_sets.lock().unwrap().clone(), vec![vec![a(), b()]]);
    h.switch(&b());
    assert_eq!(h.controller.selections, vec!["line-b"]);
    assert!(h.session.switching_hot());
    assert_eq!(h.core().starts, 1);
    assert_eq!(h.session.active_line(), Some(&b()));
    assert_eq!(h.session.stage(), Stage::Running);
    assert!(h.events_of("switch-not-loaded").is_empty());
}

#[test]
fn hot_switch_to_a_line_not_loaded_restarts_onto_it() {
    let mut h = three_lines_two_loaded();
    h.start();
    h.switch(&c());
    assert_eq!(
        h.controller.requests, 0,
        "the controller is not asked at all"
    );
    assert!(h.controller.selections.is_empty());
    assert!(!h.session.switching_hot());
    assert_eq!(h.core().stops, 1);
    assert_eq!(h.core().starts, 2);
    assert_eq!(h.builds().last(), Some(&(c(), SwitchMode::Hot)));
    assert_eq!(h.session.active_line(), Some(&c()));
    assert_eq!(h.session.stage(), Stage::Running);
    assert_eq!(h.verify_calls.last(), Some(&c()));
    let not_loaded = h.events_of("switch-not-loaded");
    assert_eq!(not_loaded.len(), 1);
    assert_eq!(not_loaded[0].level, EventLevel::Info);
    assert!(h.events_of("switch-fallback").is_empty(), "nothing failed");
    let switch = h.events_of("switch");
    assert_eq!(
        switch.last().unwrap().data.as_ref().unwrap()["mode"],
        "restart"
    );
}

#[test]
fn the_restarted_configuration_brings_its_own_loaded_lines() {
    let mut h = three_lines_two_loaded();
    h.start();
    h.switch(&c());
    assert_eq!(
        h.loaded_sets.lock().unwrap().clone(),
        vec![vec![a(), b()], vec![c(), a()]]
    );
    // `a` is loaded in the new configuration: hot.
    h.switch(&a());
    assert_eq!(h.controller.selections, vec!["line-a"]);
    assert_eq!(h.core().starts, 2);
    assert_eq!(h.session.active_line(), Some(&a()));
    // `b` was loaded before the restart but is not any more: restart.
    h.switch(&b());
    assert_eq!(h.controller.selections, vec!["line-a"]);
    assert_eq!(h.core().starts, 3);
    assert_eq!(h.session.active_line(), Some(&b()));
    assert_eq!(h.session.stage(), Stage::Running);
    assert_eq!(h.events_of("switch-not-loaded").len(), 2);
}

#[test]
fn single_mode_switch_does_not_report_a_line_as_not_loaded() {
    let mut h = three_lines_two_loaded();
    h.session.set_mode(SwitchMode::Single);
    h.start();
    assert_eq!(h.loaded_sets.lock().unwrap().clone(), vec![vec![a()]]);
    h.switch(&c());
    assert_eq!(h.core().starts, 2);
    assert_eq!(h.session.active_line(), Some(&c()));
    assert!(h.events_of("switch-not-loaded").is_empty());
}

// ------------------------------------------------------------------ a core that cannot be stopped

#[test]
fn failed_hot_switch_with_a_core_that_will_not_stop_fails_visibly() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.controller.select_error = Some("api down".into());
    {
        let mut core = h.core();
        core.stop_keeps_alive = true;
        core.stop_error = Some("access denied".into());
    }
    h.switch(&b());
    assert_eq!(h.events_of("switch-fallback").len(), 1);
    assert_eq!(h.session.stage(), Stage::Failed, "not stuck in Switching");
    assert_eq!(h.session.failure(), Some(FailureReason::StopFailed));
    assert_eq!(h.session.health(), Health::Red);
    assert_eq!(h.session.message(), text::RESTART_STOP_FAILED);
    assert!(!h.session.busy());
    assert_eq!(h.session.next_wakeup(), None);
    let failed = h.events_of("stop-failed");
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].level, EventLevel::Danger);
    assert_eq!(failed[0].data.as_ref().unwrap()["detail"], "access denied");
    assert_eq!(h.core().starts, 1, "no second core was launched");

    // Disconnecting still works once the core can be stopped.
    {
        let mut core = h.core();
        core.stop_keeps_alive = false;
        core.stop_error = None;
    }
    h.stop();
    assert_eq!(h.session.stage(), Stage::Idle);
    assert!(!h.core().alive);
}

#[test]
fn reconnect_with_a_core_that_will_not_stop_fails_visibly() {
    let mut h = Harness::new(Some(a()));
    h.start();
    h.core().stop_keeps_alive = true;
    h.session.restart_now();
    h.settle();
    assert_eq!(h.session.stage(), Stage::Failed, "not stuck in Starting");
    assert_eq!(h.session.failure(), Some(FailureReason::StopFailed));
    assert!(!h.session.busy());
    assert_eq!(h.core().starts, 1);
}

#[test]
fn restart_switch_whose_stop_reports_an_error_but_ends_the_core_continues() {
    let mut h = Harness::new(Some(a()));
    h.session.set_mode(SwitchMode::Single);
    h.start();
    h.core().stop_error = Some("killed after timeout".into());
    h.switch(&b());
    assert_eq!(h.session.stage(), Stage::Running);
    assert_eq!(h.session.active_line(), Some(&b()));
    assert!(h.events_of("stop-failed").is_empty());
}

#[test]
fn a_loaded_line_the_host_changed_is_reached_by_restarting() {
    let mut h = three_lines_two_loaded();
    h.start();
    // The host changed `b` after the configuration was built: its loaded copy is stale.
    h.session.forget_loaded(&b());
    h.switch(&b());
    assert!(
        h.controller.selections.is_empty(),
        "the stale copy is not selected"
    );
    assert!(!h.session.switching_hot());
    assert_eq!(h.core().starts, 2);
    assert_eq!(h.builds().last(), Some(&(b(), SwitchMode::Hot)));
    assert_eq!(h.session.active_line(), Some(&b()));
    assert_eq!(h.events_of("switch-not-loaded").len(), 1);
    // The rebuilt configuration loads `a` again: switching back is hot.
    h.switch(&a());
    assert_eq!(h.controller.selections, vec!["line-a"]);
    assert_eq!(h.core().starts, 2);
}
