//! Command line arguments: PM leaves argc and argv on the initial stack,
//! and `_start` passes them to `init`. The strings stay there for the whole
//! life of the program.

pub use super::common::Args;
use crate::ffi::{CStr, OsString};
use crate::os::xrs::ffi::OsStringExt;
use crate::ptr;
use crate::sync::atomic::{AtomicIsize, AtomicPtr, Ordering};

static ARGC: AtomicIsize = AtomicIsize::new(0);
static ARGV: AtomicPtr<*const u8> = AtomicPtr::new(ptr::null_mut());

/// Remembers argc and argv.
///
/// # Safety
/// `argv` must hold `argc` pointers to NUL-terminated strings that are never
/// freed.
pub unsafe fn init(argc: isize, argv: *const *const u8) {
    ARGC.store(argc, Ordering::Relaxed);
    ARGV.store(argv as *mut _, Ordering::Relaxed);
}

/// Returns the command line arguments.
pub fn args() -> Args {
    let argc = ARGC.load(Ordering::Relaxed);
    let argv = ARGV.load(Ordering::Relaxed);
    let mut vec = Vec::with_capacity(argc.max(0) as usize);
    for i in 0..argc {
        // SAFETY: `init` was given `argc` valid pointers.
        let p = unsafe { argv.offset(i).read() };
        if p.is_null() {
            break;
        }
        // SAFETY: each argument is a NUL-terminated string that lives forever.
        let bytes = unsafe { CStr::from_ptr(p.cast()) }.to_bytes().to_vec();
        vec.push(OsString::from_vec(bytes));
    }
    Args::new(vec)
}
