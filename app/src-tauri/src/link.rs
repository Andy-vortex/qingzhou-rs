//! Pure state machine for the shell's link to the background service, with reconnect backoff.
//! No I/O and no clocks: the supervisor feeds it outcomes and asks it for delays.

use std::time::Duration;

use qz_proto::{AccessInfo, AccessLevel};
use serde::Serialize;

/// Exponential backoff with bounded, caller-supplied jitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    pub initial: Duration,
    pub max: Duration,
    /// Jitter as a percentage of the computed delay, applied symmetrically (±).
    pub jitter_percent: u32,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            initial: Duration::from_millis(500),
            max: Duration::from_secs(15),
            jitter_percent: 20,
        }
    }
}

impl Backoff {
    /// Delay before the next attempt after `failures` consecutive failures (`failures >= 1`).
    /// `jitter` is a sample in `[0, 1]`; values outside are clamped. The result never exceeds
    /// `max` and never drops below `initial / 2`.
    pub fn delay(&self, failures: u32, jitter: f64) -> Duration {
        let exponent = failures.saturating_sub(1).min(16);
        let base = self
            .initial
            .saturating_mul(1u32 << exponent)
            .min(self.max)
            .as_millis() as f64;
        let jitter = if jitter.is_finite() {
            jitter.clamp(0.0, 1.0)
        } else {
            0.5
        };
        let spread = base * f64::from(self.jitter_percent.min(100)) / 100.0;
        let millis = base - spread + 2.0 * spread * jitter;
        let floor = self.initial.as_millis() as f64 / 2.0;
        let ceiling = self.max.as_millis() as f64;
        Duration::from_millis(millis.clamp(floor, ceiling).round() as u64)
    }
}

/// Failures tolerated before the UI says "service not running" rather than "connecting".
/// Avoids flashing the error during normal start-up races.
pub const GRACE_FAILURES: u32 = 2;

/// Delay before the first retry after an established link drops.
pub const RETRY_AFTER_LOSS: Duration = Duration::from_millis(250);

/// Delay between attempts while the service speaks an incompatible protocol: it will not fix
/// itself quickly (it needs an update), so do not hammer it.
pub const RETRY_WHEN_INCOMPATIBLE: Duration = Duration::from_secs(60);

/// The link state reported to the frontend (`qz_link` / `qz:link`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkState {
    /// Trying to reach the service (also during the short grace period after a failure).
    Connecting,
    /// Handshake done; requests can be sent.
    Ready,
    /// The service could not be reached; retries continue in the background.
    Unavailable,
    /// The service answered but speaks an incompatible protocol version.
    Incompatible,
}

/// Payload of `qz_link` and `qz:link`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkView {
    pub state: LinkState,
    /// Version of the service program, when it told us (ready or incompatible).
    pub service_version: Option<String>,
    /// What this interface may do, exactly as the service reports it (`get_access`); always
    /// present while `ready`, `null` otherwise. A `guest` shows the read-only page.
    pub access: Option<AccessInfo>,
}

impl LinkView {
    /// Ready, with guest access: only the connection stage may be read.
    pub fn is_guest(&self) -> bool {
        self.state == LinkState::Ready && self.access.is_some_and(|a| a.level == AccessLevel::Guest)
    }
}

/// Why an attempt failed, as far as the state machine cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptFailure {
    /// Pipe missing, busy, refused, failed the identity check, or broke during the handshake.
    Unavailable,
    /// The service answered with a protocol version we cannot speak.
    Incompatible { service_version: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkMachine {
    backoff: Backoff,
    state: LinkState,
    failures: u32,
    service_version: Option<String>,
    access: Option<AccessInfo>,
}

impl LinkMachine {
    pub fn new(backoff: Backoff) -> Self {
        Self {
            backoff,
            state: LinkState::Connecting,
            failures: 0,
            service_version: None,
            access: None,
        }
    }

    pub fn ready(&mut self, service_version: String, access: AccessInfo) {
        self.state = LinkState::Ready;
        self.failures = 0;
        self.service_version = Some(service_version);
        self.access = Some(access);
    }

    /// The service reported a different access while the link is up.
    pub fn access_changed(&mut self, access: AccessInfo) {
        if self.state == LinkState::Ready {
            self.access = Some(access);
        }
    }

    /// An attempt failed. Returns how long to wait before the next one.
    pub fn attempt_failed(&mut self, failure: AttemptFailure, jitter: f64) -> Duration {
        self.failures = self.failures.saturating_add(1);
        self.access = None;
        match failure {
            AttemptFailure::Incompatible { service_version } => {
                self.state = LinkState::Incompatible;
                self.service_version = service_version;
                RETRY_WHEN_INCOMPATIBLE
            }
            AttemptFailure::Unavailable => {
                // An incompatible service that went away is now simply unavailable.
                self.service_version = None;
                self.state =
                    if self.failures > GRACE_FAILURES || self.state == LinkState::Incompatible {
                        LinkState::Unavailable
                    } else {
                        LinkState::Connecting
                    };
                self.backoff.delay(self.failures, jitter)
            }
        }
    }

    /// An established link dropped. Retry quickly; the next failure resumes normal backoff.
    pub fn link_lost(&mut self) -> Duration {
        self.state = LinkState::Connecting;
        self.failures = 0;
        self.service_version = None;
        self.access = None;
        RETRY_AFTER_LOSS
    }

    /// The user asked to retry, or the machine resumed from sleep: try immediately and restart
    /// the backoff sequence, but keep showing the current verdict until it resolves.
    pub fn retry_now(&mut self) {
        self.failures = self.failures.min(GRACE_FAILURES);
    }

    pub fn view(&self) -> LinkView {
        LinkView {
            state: self.state,
            service_version: self.service_version.clone(),
            access: self.access.filter(|_| self.state == LinkState::Ready),
        }
    }
}

/// Small deterministic generator for jitter samples (no external RNG needed).
#[derive(Debug, Clone)]
pub struct JitterSource(u64);

impl JitterSource {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    /// Next sample in `[0, 1]`.
    pub fn sample(&mut self) -> f64 {
        // xorshift64
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        (x >> 11) as f64 / (1u64 << 53) as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MID: f64 = 0.5;
    const DOWN: AttemptFailure = AttemptFailure::Unavailable;
    const FULL: AccessInfo = AccessInfo {
        level: AccessLevel::Full,
        managed: true,
        shared_control: false,
    };
    const GUEST: AccessInfo = AccessInfo {
        level: AccessLevel::Guest,
        managed: true,
        shared_control: false,
    };

    #[test]
    fn backoff_doubles_then_caps() {
        let b = Backoff::default();
        assert_eq!(b.delay(1, MID), Duration::from_millis(500));
        assert_eq!(b.delay(2, MID), Duration::from_millis(1000));
        assert_eq!(b.delay(3, MID), Duration::from_millis(2000));
        assert_eq!(b.delay(5, MID), Duration::from_millis(8000));
        assert_eq!(b.delay(6, MID), Duration::from_secs(15));
        assert_eq!(b.delay(u32::MAX, MID), Duration::from_secs(15));
        assert_eq!(b.delay(0, MID), b.delay(1, MID));
    }

    #[test]
    fn backoff_jitter_is_bounded() {
        let b = Backoff::default();
        assert_eq!(b.delay(3, 0.0), Duration::from_millis(1600));
        assert_eq!(b.delay(3, 1.0), Duration::from_millis(2400));
        assert_eq!(b.delay(10, 1.0), Duration::from_secs(15));
        assert!(b.delay(1, 0.0) >= Duration::from_millis(250));
        assert_eq!(b.delay(2, f64::NAN), Duration::from_millis(1000));
        assert_eq!(b.delay(2, 7.0), b.delay(2, 1.0));
        assert_eq!(b.delay(2, -3.0), b.delay(2, 0.0));
    }

    #[test]
    fn grace_period_then_unavailable() {
        let mut m = LinkMachine::new(Backoff::default());
        assert_eq!(m.view().state, LinkState::Connecting);
        for _ in 0..GRACE_FAILURES {
            m.attempt_failed(DOWN, MID);
            assert_eq!(m.view().state, LinkState::Connecting);
        }
        m.attempt_failed(DOWN, MID);
        assert_eq!(
            m.view(),
            LinkView {
                state: LinkState::Unavailable,
                service_version: None,
                access: None
            }
        );
    }

    #[test]
    fn ready_resets_and_reports_version() {
        let mut m = LinkMachine::new(Backoff::default());
        for _ in 0..5 {
            m.attempt_failed(DOWN, MID);
        }
        m.ready("1.2.3".into(), FULL);
        assert_eq!(
            m.view(),
            LinkView {
                state: LinkState::Ready,
                service_version: Some("1.2.3".into()),
                access: Some(FULL)
            }
        );
        assert_eq!(m.attempt_failed(DOWN, MID), Duration::from_millis(500));
    }

    #[test]
    fn incompatible_is_shown_at_once_and_retried_slowly() {
        let mut m = LinkMachine::new(Backoff::default());
        let delay = m.attempt_failed(
            AttemptFailure::Incompatible {
                service_version: Some("9.0.0".into()),
            },
            MID,
        );
        assert_eq!(delay, RETRY_WHEN_INCOMPATIBLE);
        assert_eq!(
            m.view(),
            LinkView {
                state: LinkState::Incompatible,
                service_version: Some("9.0.0".into()),
                access: None
            }
        );
        // The old service goes away: it is reported as unavailable, not "connecting".
        m.attempt_failed(DOWN, MID);
        assert_eq!(m.view().state, LinkState::Unavailable);
        assert_eq!(m.view().service_version, None);
    }

    #[test]
    fn loss_retries_quickly_and_shows_connecting() {
        let mut m = LinkMachine::new(Backoff::default());
        m.ready("1.0.0".into(), GUEST);
        assert!(m.view().is_guest());
        assert_eq!(m.link_lost(), RETRY_AFTER_LOSS);
        assert_eq!(m.view().state, LinkState::Connecting);
        assert_eq!(m.view().service_version, None);
        assert_eq!(m.view().access, None, "access is only known while ready");
        assert!(!m.view().is_guest());
    }

    #[test]
    fn retry_now_restarts_backoff_without_hiding_the_verdict() {
        let mut m = LinkMachine::new(Backoff::default());
        for _ in 0..8 {
            m.attempt_failed(DOWN, MID);
        }
        m.retry_now();
        assert_eq!(m.view().state, LinkState::Unavailable);
        let delay = m.attempt_failed(DOWN, MID);
        assert_eq!(m.view().state, LinkState::Unavailable);
        assert!(delay <= Duration::from_secs(2), "{delay:?}");
    }

    #[test]
    fn link_view_serializes_to_the_agreed_shape() {
        let view = LinkView {
            state: LinkState::Ready,
            service_version: Some("1.0.0".into()),
            access: Some(GUEST),
        };
        assert_eq!(
            serde_json::to_value(&view).ok(),
            Some(serde_json::json!({
                "state": "ready",
                "service_version": "1.0.0",
                "access": {"level": "guest", "managed": true, "shared_control": false}
            }))
        );
        let view = LinkView {
            state: LinkState::Unavailable,
            service_version: None,
            access: None,
        };
        assert_eq!(
            serde_json::to_value(&view).ok(),
            Some(
                serde_json::json!({"state": "unavailable", "service_version": null, "access": null})
            )
        );
    }

    #[test]
    fn access_changes_while_ready_only() {
        let mut m = LinkMachine::new(Backoff::default());
        m.access_changed(FULL);
        assert_eq!(m.view().access, None, "not ready yet");
        m.ready("1.0.0".into(), GUEST);
        assert!(m.view().is_guest());
        m.access_changed(FULL);
        assert_eq!(m.view().access, Some(FULL));
        assert!(!m.view().is_guest());
        m.attempt_failed(DOWN, MID);
        assert_eq!(m.view().access, None);
    }

    #[test]
    fn jitter_source_stays_in_range() {
        let mut j = JitterSource::new(0);
        for _ in 0..10_000 {
            assert!((0.0..=1.0).contains(&j.sample()));
        }
    }
}
