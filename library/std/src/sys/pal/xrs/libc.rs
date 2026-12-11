//! The few C names `std::os::fd` uses, for xrs (which has no libc).

/// Standard input.
pub const STDIN_FILENO: i32 = 0;
/// Standard output.
pub const STDOUT_FILENO: i32 = 1;
/// Standard error.
pub const STDERR_FILENO: i32 = 2;

/// Closes a descriptor (an `OwnedFd` being dropped).
///
/// # Safety
/// The descriptor is not used again.
pub unsafe fn close(fd: i32) -> i32 {
    xrs_rt::posix::close(fd)
}
