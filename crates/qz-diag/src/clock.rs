//! Injectable time source and the timestamp format shared with the C# event log.

use std::sync::Mutex;

use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{Duration, OffsetDateTime};

/// Where every component of this crate reads the time. Production code uses [`SystemClock`]; tests use [`FakeClock`].
pub trait Clock: std::fmt::Debug + Send + Sync {
    /// The current time in the local offset (the C# version used `TimeProvider.GetLocalNow()`).
    fn now(&self) -> OffsetDateTime;
}

/// The operating system's clock in the local offset; UTC when the local offset cannot be determined.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc())
    }
}

/// A clock that only moves when told to. Thread-safe.
#[derive(Debug)]
pub struct FakeClock {
    now: Mutex<OffsetDateTime>,
}

impl FakeClock {
    pub fn new(start: OffsetDateTime) -> Self {
        Self {
            now: Mutex::new(start),
        }
    }

    pub fn set(&self, at: OffsetDateTime) {
        *self.now.lock().unwrap_or_else(|e| e.into_inner()) = at;
    }

    pub fn advance(&self, by: Duration) {
        let mut now = self.now.lock().unwrap_or_else(|e| e.into_inner());
        *now = now.saturating_add(by);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> OffsetDateTime {
        *self.now.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Formats a time like .NET's round-trip format `"o"` for a `DateTimeOffset`:
/// `2026-10-06T00:40:15.1234567+08:00` (seven fractional digits, the offset always written as `±hh:mm`, never `Z`).
pub fn format_round_trip(at: OffsetDateTime) -> String {
    let format = format_description!(
        "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:7][offset_hour sign:mandatory]:[offset_minute]"
    );
    match at.format(&format) {
        Ok(text) => text,
        // Only years outside 0..=9999 can fail here; RFC 3339 is the closest fallback and also parses back.
        Err(_) => at.format(&Rfc3339).unwrap_or_default(),
    }
}

/// Parses the `"at"` field of an event line: the .NET round-trip format and any RFC 3339 time.
pub fn parse_round_trip(text: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(text, &Rfc3339).ok()
}

/// `HH:mm:ss` in the time's own offset (the C# activity view's fallback time).
pub fn format_clock_time(at: OffsetDateTime) -> String {
    let format = format_description!("[hour]:[minute]:[second]");
    at.format(&format).unwrap_or_default()
}

/// `yyyyMMdd-HHmmss`, used in the diagnostic bundle's file name.
pub fn format_file_stamp(at: OffsetDateTime) -> String {
    let format = format_description!("[year][month][day]-[hour][minute][second]");
    at.format(&format).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::UtcOffset;
    use time::macros::datetime;

    #[test]
    fn round_trip_format_matches_dotnet_o() {
        let at = datetime!(2026-10-06 00:40:15.123_456_7 +08:00);
        assert_eq!(format_round_trip(at), "2026-10-06T00:40:15.1234567+08:00");
        let utc = datetime!(2026-12-16 03:00:00 UTC);
        assert_eq!(format_round_trip(utc), "2026-12-16T03:00:00.0000000+00:00");
        let west = datetime!(2026-01-02 03:04:05.5 -05:30);
        assert_eq!(format_round_trip(west), "2026-01-02T03:04:05.5000000-05:30");
    }

    #[test]
    fn round_trip_parses_back_and_accepts_rfc3339() {
        let at = datetime!(2026-10-06 00:40:15.123_456_7 +08:00);
        assert_eq!(parse_round_trip(&format_round_trip(at)), Some(at));
        assert_eq!(
            parse_round_trip("2026-10-06T00:40:15Z"),
            Some(datetime!(2026-10-06 00:40:15 UTC))
        );
        assert_eq!(parse_round_trip("not a time"), None);
    }

    #[test]
    fn fake_clock_moves_only_when_told() {
        let clock = FakeClock::new(datetime!(2026-12-16 03:00:00 UTC));
        assert_eq!(clock.now(), datetime!(2026-12-16 03:00:00 UTC));
        clock.advance(Duration::minutes(10));
        assert_eq!(clock.now(), datetime!(2026-12-16 03:10:00 UTC));
        clock.set(datetime!(2026-01-01 00:00:00 UTC));
        assert_eq!(format_clock_time(clock.now()), "00:00:00");
        assert_eq!(
            format_file_stamp(datetime!(2026-12-16 03:04:05 UTC)),
            "20261216-030405"
        );
        assert_eq!(clock.now().offset(), UtcOffset::UTC);
    }
}
