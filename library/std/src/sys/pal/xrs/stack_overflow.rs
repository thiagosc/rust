//! The "has overflowed its stack" message.
//!
//! Every thread's stack has an unmapped guard page below it (`stack`), so
//! an overflow is a page fault there: SIGSEGV. PM cannot run a handler on
//! the stack that overflowed, so each thread gets a small alternate signal
//! stack (SIGALTSTACK), and the SIGSEGV handler runs there (SA_ONSTACK).
//! The kernel gives the handler the fault's address in its `SigContext`;
//! when it is on the thread's guard page, the handler prints the message
//! and aborts. Any other SIGSEGV goes back to the default action: a fault
//! comes again when the handler returns, a signal from `kill` is sent
//! again.
//!
//! All this only when the program has no SIGSEGV handler of its own at
//! start-up, as on Unix. A guard page is always a page fault, so SIGBUS
//! (misaligned accesses) is left alone.

use xrs_rt::abi::sig::{SA_ONSTACK, SIGSEGV, SIG_DFL, SS_DISABLE};
use xrs_rt::abi::{ProcInfo, SigContext};
use xrs_rt::posix::{self, SigAction, SigStack};

use crate::cell::Cell;
use crate::ops::Range;
use crate::sync::atomic::{AtomicBool, Ordering};
use crate::sys::pal::stack::{self, Stack};

/// Size of the alternate stacks. Their pages are only reserved: a thread
/// that never overflows touches none of them.
const ALT_STACK_SIZE: usize = 64 * 1024;

/// The handler is installed, so threads need an alternate stack.
static NEED_ALTSTACK: AtomicBool = AtomicBool::new(false);

/// The guard page of this thread's stack (empty when unknown).
#[thread_local]
static GUARD: Cell<(usize, usize)> = Cell::new((0, 0));

/// Records the guard page of the calling thread's stack.
pub(crate) fn set_guard(guard: Range<usize>) {
    GUARD.set((guard.start, guard.end));
}

/// Installs the handler, unless the program already has one, and gives
/// the main thread its alternate stack. Called once, by `pal::init`.
pub(crate) fn init() {
    if cfg!(panic = "immediate-abort") {
        return;
    }
    if !posix::sigaction(SIGSEGV, None).is_ok_and(|a| a.handler == SIG_DFL) {
        return;
    }
    // The main thread ends the process; its stack is never freed.
    let Some(alt) = install_altstack() else { return };
    crate::mem::forget(alt);
    NEED_ALTSTACK.store(true, Ordering::Release);
    let action = SigAction { handler: (on_segv as *const ()).addr() as u64, mask: 0, flags: SA_ONSTACK };
    let _ = posix::sigaction(SIGSEGV, Some(action));
}

/// A thread's alternate stack, given back when dropped.
pub(crate) struct Handler {
    stack: Option<Stack>,
}

impl Handler {
    /// Gives the calling thread an alternate stack (if the handler is
    /// installed) and records `guard`, the guard page of its stack.
    pub(crate) fn new(guard: Range<usize>) -> Handler {
        set_guard(guard);
        if !NEED_ALTSTACK.load(Ordering::Acquire) {
            return Handler { stack: None };
        }
        install_altstack().unwrap_or(Handler { stack: None })
    }
}

impl Drop for Handler {
    fn drop(&mut self) {
        if let Some(s) = self.stack.take() {
            let _ = posix::sigaltstack(Some(SigStack { base: 0, size: 0, flags: SS_DISABLE }));
            // SAFETY: no handler runs on it any more.
            unsafe { stack::free(s) };
        }
    }
}

/// Maps an alternate stack and makes it the calling thread's.
fn install_altstack() -> Option<Handler> {
    let s = stack::alloc(ALT_STACK_SIZE)?;
    let alt = SigStack { base: s.usable().start as u64, size: s.usable().len() as u64, flags: 0 };
    if posix::sigaltstack(Some(alt)).is_err() {
        // SAFETY: nothing runs on it.
        unsafe { stack::free(s) };
        return None;
    }
    Some(Handler { stack: Some(s) })
}

/// The SIGSEGV handler, on the alternate stack. PM passes the context the
/// kernel saved, which holds the fault.
extern "C" fn on_segv(signo: u32, ctx: *mut SigContext) {
    // SAFETY: the kernel wrote the context there.
    let (cause, addr) = unsafe { ((*ctx).fault_cause, (*ctx).fault_addr as usize) };
    let (lo, hi) = GUARD.get();
    if cause != ProcInfo::NO_FAULT && (lo..hi).contains(&addr) {
        // Only thread-locals are read here: no locks, no allocation.
        let tid = posix::self_endpoint();
        crate::thread::with_current_name(|name| {
            let name = name.unwrap_or("<unknown>");
            rtprintpanic!("\nthread '{name}' ({tid}) has overflowed its stack\n");
        });
        rtabort!("stack overflow");
    }
    // Not an overflow: the default action from now on. A fault happens
    // again when this returns; a signal sent by `kill` is sent again.
    let _ = posix::sigaction(signo, Some(SigAction::default()));
    if cause == ProcInfo::NO_FAULT {
        posix::kill(posix::getpid(), signo);
    }
}
