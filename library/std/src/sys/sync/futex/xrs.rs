//! Futexes of xrs: the kernel's FUTEX_WAIT and FUTEX_WAKE traps, on a u32
//! of the calling process.

use xrs_rt::abi::ETIMEDOUT;
use xrs_rt::posix;

use crate::sync::atomic::Atomic;
use crate::time::Duration;

/// An atomic for use as a futex that is at least 32-bits but may be larger
pub type Futex = Atomic<Primitive>;
/// Must be the underlying type of Futex
pub type Primitive = u32;

/// An atomic for use as a futex that is at least 8-bits but may be larger.
pub type SmallFutex = Atomic<SmallPrimitive>;
/// Must be the underlying type of SmallFutex
pub type SmallPrimitive = u32;

/// Waits while `futex` holds `expected`, for `timeout` at most. Returns
/// false only on a timeout.
pub fn futex_wait(futex: &Atomic<u32>, expected: u32, timeout: Option<Duration>) -> bool {
    // A timeout too long for u64 nanoseconds is no timeout.
    let ns = timeout.and_then(|d| u64::try_from(d.as_nanos()).ok());
    posix::futex_wait(futex, expected, ns) != ETIMEDOUT
}

/// Wakes one thread waiting on `futex`. Returns whether one was woken.
#[inline]
pub fn futex_wake(futex: &Atomic<u32>) -> bool {
    posix::futex_wake(futex, 1) > 0
}

/// Wakes all the threads waiting on `futex`.
#[inline]
pub fn futex_wake_all(futex: &Atomic<u32>) {
    posix::futex_wake(futex, u32::MAX);
}
