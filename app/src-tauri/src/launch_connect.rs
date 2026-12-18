//! "Connect when Qingzhou starts" (`connect_on_launch`): carried out by the shell once per
//! start of this process, after the first successful sync with the service. Reconnecting to
//! the service, or a second launch that only brings the window up, does not count as a start.

use std::sync::atomic::{AtomicBool, Ordering};

use qz_proto::Stage;

use crate::service::supervisor::Synced;

#[derive(Debug, Default)]
pub struct LaunchConnect {
    decided: AtomicBool,
}

impl LaunchConnect {
    /// The first sync was a guest's: this start never connects on its own, even if the access
    /// later becomes full.
    pub fn skip(&self) {
        self.decided.store(true, Ordering::SeqCst);
    }

    /// Called on every sync; true at most once, on the first sync, when the preference is on
    /// and the connection is idle.
    pub fn should_connect(&self, synced: &Synced) -> bool {
        if self.decided.swap(true, Ordering::SeqCst) {
            return false;
        }
        synced.preferences.preferences.connect_on_launch && synced.status.stage == Stage::Idle
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{line, line_list, preferences, snapshot};
    use qz_proto::Health;

    fn synced(connect_on_launch: bool, stage: Stage) -> Synced {
        let mut prefs = preferences(true);
        prefs.preferences.connect_on_launch = connect_on_launch;
        Synced {
            status: snapshot(stage, Health::Gray, Some("a")),
            lines: line_list(vec![line("a", "A", true)], Some("a")),
            preferences: prefs,
        }
    }

    #[test]
    fn a_guest_start_never_connects_later() {
        let launch = LaunchConnect::default();
        launch.skip();
        assert!(!launch.should_connect(&synced(true, Stage::Idle)));
    }

    #[test]
    fn connects_once_on_the_first_sync_only() {
        let launch = LaunchConnect::default();
        assert!(launch.should_connect(&synced(true, Stage::Idle)));
        // A reconnect to the service syncs again: no second connect.
        assert!(!launch.should_connect(&synced(true, Stage::Idle)));
    }

    #[test]
    fn respects_the_preference_and_the_stage() {
        assert!(!LaunchConnect::default().should_connect(&synced(false, Stage::Idle)));
        for stage in [
            Stage::Connected,
            Stage::Starting,
            Stage::Failed,
            Stage::Restarting,
        ] {
            assert!(
                !LaunchConnect::default().should_connect(&synced(true, stage)),
                "{stage:?}"
            );
        }
    }

    #[test]
    fn the_first_sync_decides_even_when_it_does_not_connect() {
        let launch = LaunchConnect::default();
        assert!(!launch.should_connect(&synced(true, Stage::Connected)));
        // The connection later drops and the service link reconnects: still no connect.
        assert!(!launch.should_connect(&synced(true, Stage::Idle)));
    }
}
