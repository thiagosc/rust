//! Thread-local storage. The linker script puts the TLS segment at the
//! start of the data segment, page aligned: `.tdata` (the initial values)
//! and then `.tbss` (zeros). Each thread gets a block with a copy of it,
//! and `tp` points at the block (RISC-V variant I, with no thread control
//! block before it): the local-exec accesses rustc emits add their offset
//! in the segment to `tp`.

use crate::alloc::{GlobalAlloc, Layout, System};
use crate::ptr;

unsafe extern "C" {
    static __xrs_tdata_start: u8;
    static __xrs_tdata_end: u8;
    static __xrs_tls_end: u8;
}

/// Alignment of a block (the linker script allows no more).
const ALIGN: usize = 64;

/// The layout of a block, and the size of its initialized part.
fn layout() -> (Layout, usize) {
    let start = (&raw const __xrs_tdata_start).addr();
    let tdata_end = (&raw const __xrs_tdata_end).addr();
    let end = (&raw const __xrs_tls_end).addr();
    let size = (end - start).max(1);
    // SAFETY: ALIGN is a power of two; a TLS segment is small.
    (unsafe { Layout::from_size_align_unchecked(size, ALIGN) }, tdata_end - start)
}

/// Makes a block for a new thread: a copy of `.tdata`, then zeros. It
/// comes from `System`, since the global allocator may use thread-locals.
/// Returns null when out of memory.
pub fn new_block() -> *mut u8 {
    let (layout, init) = layout();
    // SAFETY: the layout is not empty.
    let block = unsafe { System.alloc_zeroed(layout) };
    if !block.is_null() {
        // SAFETY: the block holds `init` bytes or more; `.tdata` is that long.
        unsafe { ptr::copy_nonoverlapping(&raw const __xrs_tdata_start, block, init) };
    }
    block
}

/// Frees a block of `new_block`, once its thread is gone.
///
/// # Safety
/// `block` comes from `new_block` and no thread uses it.
pub unsafe fn free_block(block: *mut u8) {
    // SAFETY: the caller's.
    unsafe { System.dealloc(block, layout().0) };
}

/// Makes `block` the thread-local storage of the calling thread.
///
/// # Safety
/// No thread-local of the old block is used again by this thread.
pub unsafe fn set_tp(block: *mut u8) {
    // SAFETY: the caller's.
    unsafe { crate::arch::asm!("mv tp, {0}", in(reg) block, options(nostack, preserves_flags)) };
}
