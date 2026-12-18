//! "Hide the window after connecting" (`hide_after_connect`), as the previous version did it:
//! after a fresh connection, hide the window the first time a check of that connection passes
//! (turns green), even when earlier checks of it did not; once per connection. Leaving the
//! connected stage (a disconnect, a switch, a restart) ends the wait. Hiding a window the user
//! already hid changes nothing; a window the user opened again afterwards stays open.

use qz_proto::{Stage, StatusSnapshot, Verdict};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AutoHide {
    armed: bool,
}

impl AutoHide {
    /// Feeds one status snapshot; `previous` is the stage before it, `enabled` the preference.
    /// Returns true exactly when the window should be hidden now.
    pub fn observe(
        &mut self,
        previous: Option<Stage>,
        status: &StatusSnapshot,
        enabled: bool,
    ) -> bool {
        if status.stage != Stage::Connected {
            self.armed = false;
            return false;
        }
        if previous == Some(Stage::Starting) {
            // A fresh connection (not a switch or a restart).
            self.armed = enabled;
        }
        if !self.armed || status.checking {
            return false;
        }
        // Only a check made for this connection counts.
        let check = status.verification.as_ref().filter(|v| {
            status
                .connected_since
                .is_none_or(|since| v.checked_at.0 >= since.0)
        });
        let Some(check) = check else {
            return false;
        };
        // A check that did not pass keeps waiting for one that does.
        let passed = matches!(check.overall, Verdict::Ok | Verdict::Info);
        if passed {
            self.armed = false;
        }
        passed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::snapshot;
    use qz_proto::{Health, LineId, Timestamp, Verification};

    fn with_check(mut s: StatusSnapshot, overall: Verdict, at: i64) -> StatusSnapshot {
        s.verification = Some(Verification {
            line_id: LineId::new("a").unwrap_or_else(|_| unreachable!()),
            checked_at: Timestamp(at),
            overall,
            exit_ip: None,
            domain_exit_ip: None,
            real_ip_masked: None,
            expected_ips: Vec::new(),
            dns_through_tunnel: None,
            china_reachable: true,
            findings: Vec::new(),
        });
        s
    }

    fn connected(since: i64) -> StatusSnapshot {
        let mut s = snapshot(Stage::Connected, Health::Gray, Some("a"));
        s.connected_since = Some(Timestamp(since));
        s
    }

    #[test]
    fn hides_once_after_the_first_passing_check() {
        let mut auto = AutoHide::default();
        // Connected, not yet checked: wait.
        assert!(!auto.observe(Some(Stage::Starting), &connected(1_000), true));
        // Checking: wait.
        let mut checking = connected(1_000);
        checking.checking = true;
        assert!(!auto.observe(Some(Stage::Connected), &checking, true));
        // Passed: hide, once.
        let passed = with_check(connected(1_000), Verdict::Ok, 2_000);
        assert!(auto.observe(Some(Stage::Connected), &passed, true));
        assert!(!auto.observe(Some(Stage::Connected), &passed, true));
        // Information (the exit changed and was learned) counts as passed.
        let mut auto = AutoHide::default();
        auto.observe(Some(Stage::Starting), &connected(1_000), true);
        assert!(auto.observe(
            Some(Stage::Connected),
            &with_check(connected(1_000), Verdict::Info, 2_000),
            true
        ));
    }

    #[test]
    fn a_check_that_did_not_pass_waits_for_the_first_one_that_does() {
        let mut auto = AutoHide::default();
        auto.observe(Some(Stage::Starting), &connected(1_000), true);
        for (overall, at) in [(Verdict::Warning, 2_000), (Verdict::Danger, 3_000)] {
            let bad = with_check(connected(1_000), overall, at);
            assert!(
                !auto.observe(Some(Stage::Connected), &bad, true),
                "{overall:?}"
            );
        }
        // The first passing check of this connection hides the window, once.
        let good = with_check(connected(1_000), Verdict::Ok, 4_000);
        assert!(auto.observe(Some(Stage::Connected), &good, true));
        assert!(!auto.observe(Some(Stage::Connected), &good, true));
        // A later failure and another pass in the same connection do not hide it again.
        let bad = with_check(connected(1_000), Verdict::Warning, 5_000);
        assert!(!auto.observe(Some(Stage::Connected), &bad, true));
        let again = with_check(connected(1_000), Verdict::Ok, 6_000);
        assert!(!auto.observe(Some(Stage::Connected), &again, true));
    }

    #[test]
    fn a_check_from_before_this_connection_does_not_count() {
        let mut auto = AutoHide::default();
        let stale = with_check(connected(5_000), Verdict::Ok, 4_000);
        assert!(!auto.observe(Some(Stage::Starting), &stale, true));
        let fresh = with_check(connected(5_000), Verdict::Ok, 6_000);
        assert!(auto.observe(Some(Stage::Connected), &fresh, true));
    }

    #[test]
    fn only_fresh_connections_and_only_when_enabled() {
        // Preference off.
        let mut auto = AutoHide::default();
        assert!(!auto.observe(
            Some(Stage::Starting),
            &with_check(connected(1_000), Verdict::Ok, 2_000),
            false
        ));
        // After a switch or a restart: not a fresh connection.
        for previous in [Stage::Switching, Stage::Restarting, Stage::Connected] {
            let mut auto = AutoHide::default();
            assert!(
                !auto.observe(
                    Some(previous),
                    &with_check(connected(1_000), Verdict::Ok, 2_000),
                    true
                ),
                "{previous:?}"
            );
        }
        // Leaving the connected stage disarms.
        let mut auto = AutoHide::default();
        auto.observe(Some(Stage::Starting), &connected(1_000), true);
        auto.observe(
            Some(Stage::Connected),
            &snapshot(Stage::Stopping, Health::Gray, Some("a")),
            true,
        );
        assert!(!auto.observe(
            Some(Stage::Stopping),
            &with_check(connected(1_000), Verdict::Ok, 2_000),
            true
        ));
    }
}
