//! Time on xrs. Every hart reads the `time` counter (`rdtime`), which
//! counts from 0 at boot at a fixed frequency: `Instant` is that counter
//! in nanoseconds. PM gives the frequency and the time of day at which the
//! counter was 0, so `SystemTime` is that plus the counter; it moves when
//! root sets the time of day.

use core::num::niche_types::Nanoseconds;

use xrs_rt::posix;

use crate::sync::atomic::{AtomicU64, Ordering};
use crate::time::{Duration, Instant};

/// Frequency of the counter (0 until first asked for); it never changes.
static TIMEBASE: AtomicU64 = AtomicU64::new(0);

/// The clock, with the frequency PM gave the first time.
fn clock() -> posix::Clock {
    let timebase = TIMEBASE.load(Ordering::Relaxed);
    if timebase != 0 {
        return posix::Clock { timebase, epoch_ns: 0 };
    }
    let c = posix::clock();
    TIMEBASE.store(c.timebase, Ordering::Relaxed);
    c
}

pub fn now() -> Instant {
    let ns = clock().monotonic_ns();
    let secs = (ns / 1_000_000_000) as i64;
    let nanos = Nanoseconds::new((ns % 1_000_000_000) as u32).unwrap();
    Instant { secs, nanos }
}

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct SystemTime(Duration);

pub const UNIX_EPOCH: SystemTime = SystemTime(Duration::from_secs(0));

impl SystemTime {
    pub const MAX: SystemTime = SystemTime(Duration::MAX);

    pub const MIN: SystemTime = SystemTime(Duration::ZERO);

    pub fn now() -> SystemTime {
        // The time of day can be set at any time: ask PM each time.
        let c = posix::clock();
        SystemTime(Duration::from_nanos(c.realtime_ns()))
    }

    pub fn sub_time(&self, other: &SystemTime) -> Result<Duration, Duration> {
        self.0.checked_sub(other.0).ok_or_else(|| other.0 - self.0)
    }

    pub fn checked_add_duration(&self, other: &Duration) -> Option<SystemTime> {
        Some(SystemTime(self.0.checked_add(*other)?))
    }

    pub fn checked_sub_duration(&self, other: &Duration) -> Option<SystemTime> {
        Some(SystemTime(self.0.checked_sub(*other)?))
    }
}
