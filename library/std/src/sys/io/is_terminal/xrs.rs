use xrs_rt::abi::fs::TIOCGWINSZ;
use xrs_rt::posix;

use crate::os::fd::{AsFd, AsRawFd};

/// A descriptor is a terminal when TTY answers TIOCGWINSZ for it; FS
/// answers ENOTTY for anything else.
pub fn is_terminal(fd: &impl AsFd) -> bool {
    let mut size = [0u16; 4];
    posix::ioctl(fd.as_fd().as_raw_fd(), TIOCGWINSZ, size.as_mut_ptr().addr() as u64).is_ok()
}
