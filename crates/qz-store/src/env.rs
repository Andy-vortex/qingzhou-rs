//! Injected sources of time and randomness, and the helpers built on them.

use std::fmt;
use std::sync::Arc;

use qz_engine::time::{Clock, SystemClock, Timestamp};
use qz_winsys::dpapi::Scope;

use crate::error::StoreError;

/// The random source failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomError;

/// Source of random bytes (ids, the label key). Injected so tests are deterministic.
pub trait RandomSource: Send + Sync {
    /// Fills `dest` with random bytes.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError>;
}

/// The operating system's cryptographic random number generator.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRandom;

impl RandomSource for OsRandom {
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        getrandom::fill(dest).map_err(|_| RandomError)
    }
}

/// How a [`crate::Store`] is set up.
#[derive(Clone)]
pub struct StoreOptions {
    /// Wall clock (creation times, update times, names of renamed files).
    pub clock: Arc<dyn Clock>,
    /// Random bytes (ids, the label key).
    pub random: Arc<dyn RandomSource>,
    /// DPAPI scope of the sealed files. The service runs as LocalSystem and uses
    /// [`Scope::CurrentUser`], which binds the files to the SYSTEM account of this machine.
    pub scope: Scope,
}

impl Default for StoreOptions {
    fn default() -> Self {
        StoreOptions {
            clock: Arc::new(SystemClock),
            random: Arc::new(OsRandom),
            scope: Scope::CurrentUser,
        }
    }
}

impl fmt::Debug for StoreOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreOptions")
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// Length of generated ids.
pub const ID_LEN: usize = 12;
const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// A random id of [`ID_LEN`] characters from `a-z0-9`: valid as a qz-node `NodeId` /
/// `SubscriptionId`, a qz-proto `LineId` and a sing-box tag (about 62 bits of entropy).
pub(crate) fn random_id(random: &dyn RandomSource) -> Result<String, StoreError> {
    let mut out = String::with_capacity(ID_LEN);
    let mut buf = [0u8; 32];
    for _ in 0..8 {
        random.fill(&mut buf).map_err(|_| StoreError::Random)?;
        for &b in &buf {
            if out.len() == ID_LEN {
                return Ok(out);
            }
            // 252 = 7 * 36: rejecting the top four values keeps the draw uniform.
            if b < 252
                && let Some(&c) = ALPHABET.get(usize::from(b % 36))
            {
                out.push(char::from(c));
            }
        }
        if out.len() == ID_LEN {
            return Ok(out);
        }
    }
    Err(StoreError::Random)
}

/// `YYYYMMDDTHHMMSSZ` (UTC) for names of files renamed aside.
pub(crate) fn file_stamp(at: Timestamp) -> String {
    // Clamp to 1970..=9999 so the arithmetic below stays small and the text fixed-width.
    let ms = at.unix_millis().clamp(0, 253_402_300_799_999);
    let secs = ms / 1000;
    let days = secs / 86_400;
    let sod = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60
    )
}

/// Proleptic Gregorian date of a day count since 1970-01-01 (H. Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_are_utc_civil_times() {
        assert_eq!(file_stamp(Timestamp(0)), "19700101T000000Z");
        // 2026-10-06T14:32:08Z
        assert_eq!(file_stamp(Timestamp(1_791_297_128_000)), "20261006T143208Z");
        // 2024-02-29T23:59:59Z (leap day)
        assert_eq!(file_stamp(Timestamp(1_709_251_199_000)), "20240229T235959Z");
        assert_eq!(file_stamp(Timestamp(-5)), "19700101T000000Z");
        assert_eq!(file_stamp(Timestamp(i64::MAX)), "99991231T235959Z");
    }

    struct Fixed(u8);
    impl RandomSource for Fixed {
        fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
            dest.fill(self.0);
            Ok(())
        }
    }

    #[test]
    fn ids_use_the_alphabet_and_reject_biased_bytes() {
        let id = random_id(&Fixed(37)).unwrap();
        assert_eq!(id, "bbbbbbbbbbbb");
        assert!(matches!(random_id(&Fixed(255)), Err(StoreError::Random)));
        let os = random_id(&OsRandom).unwrap();
        assert_eq!(os.len(), ID_LEN);
        assert!(qz_node::NodeId::parse(&os).is_ok());
    }
}
