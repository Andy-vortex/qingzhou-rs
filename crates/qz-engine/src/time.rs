//! Wall-clock time as the engine sees it: millisecond timestamps from an injected [`Clock`].

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Milliseconds since the Unix epoch (UTC). Serialized as a plain number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Timestamp(pub i64);

impl Timestamp {
    /// The earliest representable instant (used as "due immediately").
    pub const MIN: Timestamp = Timestamp(i64::MIN);

    /// From milliseconds since the Unix epoch.
    pub const fn from_unix_millis(ms: i64) -> Self {
        Timestamp(ms)
    }

    /// Milliseconds since the Unix epoch.
    pub const fn unix_millis(self) -> i64 {
        self.0
    }

    /// This instant moved forward by `span` (saturating).
    pub fn plus(self, span: Duration) -> Self {
        Timestamp(self.0.saturating_add(millis(span)))
    }

    /// Signed milliseconds from `earlier` to `self` (negative when `earlier` is later).
    pub fn millis_since(self, earlier: Timestamp) -> i64 {
        self.0.saturating_sub(earlier.0)
    }

    /// `self - earlier >= span`.
    pub fn at_least(self, earlier: Timestamp, span: Duration) -> bool {
        self.millis_since(earlier) >= millis(span)
    }

    /// Local wall-clock time of day as `HH:MM:SS`, for a zone `offset_minutes` east of UTC.
    pub fn clock_text(self, offset_minutes: i32) -> String {
        let local = self
            .0
            .div_euclid(1000)
            .saturating_add(i64::from(offset_minutes).saturating_mul(60));
        let day = local.rem_euclid(86_400);
        format!("{:02}:{:02}:{:02}", day / 3600, (day / 60) % 60, day % 60)
    }
}

/// A span as whole milliseconds, saturating at `i64::MAX`.
pub fn millis(span: Duration) -> i64 {
    i64::try_from(span.as_millis()).unwrap_or(i64::MAX)
}

/// Source of the current time. Injected so that every time-dependent decision can be tested with a manual clock.
pub trait Clock: Send + Sync {
    /// The current instant.
    fn now(&self) -> Timestamp;
}

/// The operating system's clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(millis)
            .unwrap_or(0);
        Timestamp(ms)
    }
}

/// A clock that only moves when told to. Cloning shares the same time.
#[derive(Clone, Debug)]
pub struct ManualClock {
    now: Arc<AtomicI64>,
}

impl ManualClock {
    /// A clock standing at `start`.
    pub fn new(start: Timestamp) -> Self {
        ManualClock {
            now: Arc::new(AtomicI64::new(start.0)),
        }
    }

    /// Moves the clock forward.
    pub fn advance(&self, span: Duration) {
        self.now.fetch_add(millis(span), Ordering::SeqCst);
    }

    /// Sets the clock to an instant.
    pub fn set(&self, at: Timestamp) {
        self.now.store(at.0, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.now.load(Ordering::SeqCst))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_text_wraps_days_and_offsets() {
        // 2026-10-06T14:32:08Z
        let t = Timestamp(1_791_297_128_000);
        assert_eq!(t.clock_text(0), "14:32:08");
        assert_eq!(t.clock_text(480), "22:32:08");
        assert_eq!(t.clock_text(-900), "23:32:08");
        assert_eq!(Timestamp(-1).clock_text(0), "23:59:59");
    }

    #[test]
    fn arithmetic_saturates() {
        assert_eq!(
            Timestamp(i64::MAX).plus(Duration::from_secs(1)),
            Timestamp(i64::MAX)
        );
        assert_eq!(Timestamp::MIN.millis_since(Timestamp(1)), i64::MIN);
        assert!(Timestamp(10_000).at_least(Timestamp(0), Duration::from_secs(10)));
        assert!(!Timestamp(9_999).at_least(Timestamp(0), Duration::from_secs(10)));
    }
}
