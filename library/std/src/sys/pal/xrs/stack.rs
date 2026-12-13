//! Stacks of the threads, the main thread's included. Each one lives in the
//! map region (`MAP_BASE..MAP_END`), where VM maps memory at an address the
//! process chooses, with one unmapped page below it: a stack overflow
//! faults on that page (SIGSEGV) instead of writing over other memory. The
//! pages are only reserved (MAP_LAZY): each one gets its memory the first
//! time it is touched, so a big stack costs only what the thread uses.
//!
//! The process keeps track of its own addresses here. Only std uses the
//! map region in a std program; a std program links two copies of
//! `xrs-rt`, so this record could not live there.

use xrs_rt::abi::{MAP_BASE, MAP_END, PAGE_SIZE};
use xrs_rt::posix;

use crate::alloc::System;
use crate::sys::sync::Mutex;

/// A stack: its guard page at `base`, then `len - PAGE_SIZE` mapped bytes.
pub(crate) struct Stack {
    base: usize,
    len: usize,
}

impl Stack {
    /// The initial stack pointer: the end of the stack (page aligned).
    pub(crate) fn top(&self) -> usize {
        self.base + self.len
    }

    /// The guard page: a fault there is a stack overflow.
    pub(crate) fn guard(&self) -> crate::ops::Range<usize> {
        self.base..self.base + PAGE_SIZE
    }

    /// The mapped bytes, above the guard page.
    pub(crate) fn usable(&self) -> crate::ops::Range<usize> {
        self.base + PAGE_SIZE..self.top()
    }
}

/// The addresses of the map region in use: everything below `next` except
/// the `free` ranges, sorted by address, disjoint and never adjacent.
struct Space {
    next: usize,
    free: Vec<(usize, usize), System>,
}

impl Space {
    /// Takes `len` bytes of addresses: the first free range that holds
    /// them, else the next ones.
    fn reserve(&mut self, len: usize) -> Option<usize> {
        if let Some(i) = self.free.iter().position(|&(_, l)| l >= len) {
            let (base, l) = self.free[i];
            if l == len {
                self.free.remove(i);
            } else {
                self.free[i] = (base + len, l - len);
            }
            return Some(base);
        }
        let base = self.next;
        self.next = base.checked_add(len).filter(|&end| end <= MAP_END)?;
        Some(base)
    }

    /// Gives back `base..base + len`, merging it with its neighbours.
    fn release(&mut self, base: usize, len: usize) {
        let end = base + len;
        let i = self.free.partition_point(|&(b, _)| b < base);
        let joins_prev = i > 0 && {
            let (b, l) = self.free[i - 1];
            b + l == base
        };
        let joins_next = i < self.free.len() && self.free[i].0 == end;
        match (joins_prev, joins_next) {
            (true, true) => {
                let (_, l) = self.free.remove(i);
                self.free[i - 1].1 += len + l;
            }
            (true, false) => self.free[i - 1].1 += len,
            (false, true) => self.free[i] = (base, len + self.free[i].1),
            (false, false) => {
                // Without room in the list the addresses are lost, not the
                // memory: it was unmapped already.
                if self.free.try_reserve(1).is_ok() {
                    self.free.insert(i, (base, len));
                }
            }
        }
        // A free range at the end goes back to `next`.
        if let Some(&(b, l)) = self.free.last()
            && b + l == self.next
        {
            self.next = b;
            self.free.pop();
        }
    }
}

/// Guards SPACE: std's futex mutex, which needs no thread-locals.
static LOCK: Mutex = Mutex::new();
static mut SPACE: Space = Space { next: MAP_BASE, free: Vec::new_in(System) };

fn with_space<R>(f: impl FnOnce(&mut Space) -> R) -> R {
    LOCK.lock();
    // SAFETY: the lock gives unique access to SPACE.
    let r = f(unsafe { &mut *(&raw mut SPACE) });
    // SAFETY: locked above.
    unsafe { LOCK.unlock() };
    r
}

/// Takes `len` bytes (a multiple of the page size) of addresses of the map
/// region, for something else than a stack (`FileMap`).
pub(crate) fn reserve(len: usize) -> Option<usize> {
    with_space(|s| s.reserve(len))
}

/// Gives back addresses of `reserve`, once nothing is mapped there.
pub(crate) fn release(base: usize, len: usize) {
    with_space(|s| s.release(base, len));
}

/// Reserves a stack of at least `size` bytes, with a guard page below it.
/// None when out of addresses, or of memory for the page tables.
pub(crate) fn alloc(size: usize) -> Option<Stack> {
    let size = size.max(1).checked_next_multiple_of(PAGE_SIZE)?;
    let len = size.checked_add(PAGE_SIZE)?;
    let base = with_space(|s| s.reserve(len))?;
    if posix::map_lazy((base + PAGE_SIZE) as u64, size as u64).is_err() {
        with_space(|s| s.release(base, len));
        return None;
    }
    Some(Stack { base, len })
}

/// Unmaps a stack of `alloc`.
///
/// # Safety
/// No thread runs on the stack any more.
pub(crate) unsafe fn free(stack: Stack) {
    // Unmapping a range this process mapped cannot fail.
    let _ = posix::unmap((stack.base + PAGE_SIZE) as u64, (stack.len - PAGE_SIZE) as u64);
    with_space(|s| s.release(stack.base, stack.len));
}
