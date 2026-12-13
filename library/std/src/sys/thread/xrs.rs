//! Threads of xrs. PM creates a thread in the process (THREAD_CREATE) on a
//! stack std maps in the map region, with a guard page below it
//! (`pal::stack`), and std gives it its own thread-local storage (`tp`). A thread ends with THREAD_EXIT, which has the kernel clear the
//! thread's `alive` word once it is gone and wake whoever waits on it: `join` waits
//! for that, and only then frees the stack. A detached thread's memory is
//! freed later, by the next spawn, once its word is clear.

use xrs_rt::posix;

use crate::num::NonZero;
use crate::sync::atomic::{Atomic, AtomicU32, Ordering};
use crate::sys::pal::stack::{self, Stack};
use crate::sys::pal::stack_overflow;
use crate::sys::pal::{cvt, tls};
use crate::thread::ThreadInit;
use crate::time::Duration;
use crate::{io, mem};

/// As on Linux. The pages of a stack are only reserved: each one gets its
/// memory the first time the thread touches it.
pub const DEFAULT_MIN_STACK_SIZE: usize = 2 * 1024 * 1024;

/// What a thread needs, shared by it and its `Thread` handle. `tls` comes
/// first: the start code loads `tp` from offset 0.
#[repr(C)]
struct Control {
    /// The thread's thread-local storage (`tp`).
    tls: *mut u8,
    /// 1 while the thread lives; PM writes 0 once it is gone.
    alive: AtomicU32,
    stack: Stack,
    /// Taken by the thread when it starts.
    init: Option<Box<ThreadInit>>,
}

impl Control {
    /// Frees the stack, the thread-local storage and the control itself.
    ///
    /// # Safety
    /// The thread is gone (`alive` is 0) or never started.
    unsafe fn free(this: *mut Control) {
        // SAFETY: the caller's; `this` came from `Box::into_raw`.
        unsafe {
            let c = Box::from_raw(this);
            stack::free(c.stack);
            tls::free_block(c.tls);
        }
    }
}

/// Threads that were detached, freed once gone (see `reap`).
static DETACHED: crate::sync::Mutex<Vec<SendPtr>> = crate::sync::Mutex::new(Vec::new());

struct SendPtr(*mut Control);
// SAFETY: the pointer is only freed, by whoever takes it out of the list.
unsafe impl Send for SendPtr {}

/// Frees the detached threads that are gone.
fn reap() {
    let mut list = DETACHED.lock().unwrap_or_else(|e| e.into_inner());
    list.retain(|p| {
        // SAFETY: a detached control lives until it is freed here.
        let gone = unsafe { (*p.0).alive.load(Ordering::Acquire) } == 0;
        if gone {
            // SAFETY: the thread is gone.
            unsafe { Control::free(p.0) };
        }
        !gone
    });
}

pub struct Thread {
    control: *mut Control,
}

// SAFETY: the handle only waits for the thread and frees its memory.
unsafe impl Send for Thread {}
unsafe impl Sync for Thread {}

// `thread_entry` loads `tp` from offset 0.
const _: () = assert!(mem::offset_of!(Control, tls) == 0);

/// Where a new thread starts, with its control in a0: sets `tp` before any
/// Rust code may use a thread-local.
#[unsafe(naked)]
unsafe extern "C" fn thread_entry(control: *mut Control) -> ! {
    core::arch::naked_asm!("ld tp, 0(a0)", "call {main}", "1:", "j 1b", main = sym thread_main)
}

/// The thread, once `tp` is set.
extern "C" fn thread_main(control: *mut Control) -> ! {
    // SAFETY: the control lives until `alive` is 0, after this thread.
    let init = unsafe { (*control).init.take() };
    if let Some(init) = init {
        let rust_start = init.init();
        // An alternate signal stack, for the stack overflow message.
        // SAFETY: as above.
        let handler = stack_overflow::Handler::new(unsafe { (*control).stack.guard() });
        rust_start();
        drop(handler);
        // SAFETY: the thread's code is done.
        unsafe { crate::sys::thread_local::destructors::run() };
        crate::rt::thread_cleanup();
    }
    // SAFETY: as above.
    posix::thread_exit_clear(unsafe { &raw const (*control).alive })
}

impl Thread {
    // unsafe: see thread::Builder::spawn_unchecked for safety requirements
    pub unsafe fn new(stack: usize, init: Box<ThreadInit>) -> io::Result<Thread> {
        reap();
        let Some(stack) = stack::alloc(stack.max(DEFAULT_MIN_STACK_SIZE)) else {
            return Err(no_memory());
        };
        let tls = tls::new_block();
        if tls.is_null() {
            // SAFETY: no thread runs on it.
            unsafe { stack::free(stack) };
            return Err(no_memory());
        }
        let sp = stack.top();
        let control =
            Box::into_raw(Box::new(Control { tls, alive: AtomicU32::new(1), stack, init: Some(init) }));
        let r = posix::thread_create_raw(
            (thread_entry as *const ()).addr() as u64,
            sp as u64,
            control.addr() as u64,
        );
        match cvt(r) {
            Ok(_) => Ok(Thread { control }),
            Err(e) => {
                // SAFETY: the thread never started.
                unsafe { Control::free(control) };
                Err(e)
            }
        }
    }

    pub fn join(self) {
        let control = self.control;
        mem::forget(self);
        // SAFETY: the control lives until we free it below.
        let alive: &Atomic<u32> = unsafe { &(*control).alive };
        loop {
            let v = alive.load(Ordering::Acquire);
            if v == 0 {
                break;
            }
            let _ = posix::futex_wait(alive, v, None);
        }
        // SAFETY: the thread is gone.
        unsafe { Control::free(control) };
    }
}

impl Drop for Thread {
    /// Detaches the thread: its memory is freed once it is gone.
    fn drop(&mut self) {
        let mut list = DETACHED.lock().unwrap_or_else(|e| e.into_inner());
        if list.try_reserve(1).is_ok() {
            list.push(SendPtr(self.control));
        }
        // Without room in the list, the memory is lost; it cannot be freed
        // while the thread may still run.
    }
}

fn no_memory() -> io::Error {
    io::const_error!(io::ErrorKind::OutOfMemory, "no memory for a new thread")
}

pub fn available_parallelism() -> io::Result<NonZero<usize>> {
    NonZero::new(posix::harts()).ok_or(io::Error::UNKNOWN_THREAD_COUNT)
}

/// The thread's endpoint.
pub fn current_os_id() -> Option<u64> {
    Some(posix::self_endpoint() as i64 as u64)
}

/// YIELD: the other ready threads of this thread's queue run first.
pub fn yield_now() {
    xrs_rt::ipc::yield_now();
}

pub fn set_name(_name: &crate::ffi::CStr) {}

pub fn sleep(dur: Duration) {
    let mut ns = u64::try_from(dur.as_nanos()).unwrap_or(u64::MAX);
    // A handled signal ends the sleep early: sleep for the rest.
    while ns > 0 {
        match posix::nanosleep(ns) {
            Ok(()) => return,
            Err((_, left)) => ns = left,
        }
    }
}
