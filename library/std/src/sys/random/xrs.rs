//! Random data from /dev/urandom, which FS reads from RNG, the driver of
//! the virtio entropy device. The descriptor is opened once (close on
//! exec) and kept.
//!
//! HashMap keys only need to differ between runs: without the device they
//! mix the `time` and `cycle` counters, which U-mode may read, rather than
//! fail.

use xrs_rt::abi::fs::{O_CLOEXEC, O_RDONLY};
use xrs_rt::abi::{EBADF, EINTR};
use xrs_rt::posix;

use crate::sync::atomic::{AtomicI32, Ordering};

/// The descriptor of /dev/urandom, or -1.
static FD: AtomicI32 = AtomicI32::new(-1);

/// The descriptor of /dev/urandom, opened the first time.
fn device() -> Result<i32, i32> {
    let fd = FD.load(Ordering::Acquire);
    if fd >= 0 {
        return Ok(fd);
    }
    let new = posix::open("/dev/urandom", O_RDONLY | O_CLOEXEC, 0)?;
    match FD.compare_exchange(-1, new, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Ok(new),
        Err(other) => {
            // Another thread opened it first.
            posix::close(new);
            Ok(other)
        }
    }
}

/// Fills `buf` from the device.
fn read_device(buf: &mut [u8]) -> Result<(), i32> {
    let mut done = 0;
    let mut reopened = false;
    while done < buf.len() {
        let fd = device()?;
        match posix::read(fd, &mut buf[done..]) {
            Ok(0) => return Err(xrs_rt::abi::EIO),
            Ok(n) => done += n,
            Err(EINTR) => {}
            // The program closed the descriptor behind our back: open it
            // again, once.
            Err(EBADF) if !reopened => {
                reopened = true;
                let _ = FD.compare_exchange(fd, -1, Ordering::AcqRel, Ordering::Acquire);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn fill_bytes(buf: &mut [u8]) {
    if let Err(e) = read_device(buf) {
        panic!("failed to read random data from /dev/urandom: {}", xrs_rt::abi::strerror(e));
    }
}

fn counters() -> (u64, u64) {
    let (time, cycle): (u64, u64);
    // SAFETY: reads two counters; the kernel lets U-mode read them.
    unsafe {
        crate::arch::asm!("rdtime {0}", "rdcycle {1}", out(reg) time, out(reg) cycle, options(nomem, nostack));
    }
    (time, cycle)
}

/// SplitMix64: spreads the few changing bits of the counters over the
/// whole word.
fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

pub fn hashmap_random_keys() -> (u64, u64) {
    let mut keys = [0u8; 16];
    if read_device(&mut keys).is_ok() {
        let (a, b) = keys.split_at(8);
        return (
            u64::from_ne_bytes(a.try_into().unwrap()),
            u64::from_ne_bytes(b.try_into().unwrap()),
        );
    }
    let (time, cycle) = counters();
    let k1 = mix(time ^ cycle.rotate_left(32));
    let k2 = mix(k1 ^ cycle ^ posix::getpid() as u64);
    (k1, k2)
}
