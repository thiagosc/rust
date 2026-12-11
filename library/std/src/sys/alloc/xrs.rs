//! The heap of a program: dlmalloc over the program break, which VM moves
//! with BRK (new pages are zeroed).

use crate::alloc::Layout;
use crate::ptr;

struct Brk;

/// Smallest amount the break grows by.
const GROW: usize = 64 * 1024;
const PAGE: usize = 4096;

unsafe impl dlmalloc::Allocator for Brk {
    fn alloc(&self, size: usize) -> (*mut u8, usize, u32) {
        let size = size.max(GROW).next_multiple_of(PAGE);
        let Ok(incr) = i64::try_from(size) else { return (ptr::null_mut(), 0, 0) };
        match xrs_rt::posix::sbrk(incr) {
            Ok(old) => (ptr::with_exposed_provenance_mut(old as usize), size, 0),
            Err(_) => (ptr::null_mut(), 0, 0),
        }
    }

    fn remap(&self, _ptr: *mut u8, _oldsize: usize, _newsize: usize, _can_move: bool) -> *mut u8 {
        ptr::null_mut()
    }

    fn free_part(&self, _ptr: *mut u8, _oldsize: usize, _newsize: usize) -> bool {
        false
    }

    fn free(&self, _ptr: *mut u8, _size: usize) -> bool {
        false
    }

    fn can_release_part(&self, _flags: u32) -> bool {
        false
    }

    fn allocates_zeros(&self) -> bool {
        true
    }

    fn page_size(&self) -> usize {
        PAGE
    }
}

static mut DLMALLOC: dlmalloc::Dlmalloc<Brk> = dlmalloc::Dlmalloc::new_with_allocator(Brk);

/// Guards DLMALLOC: std's futex mutex, which never allocates.
static LOCK: crate::sys::sync::Mutex = crate::sys::sync::Mutex::new();

struct Guard;

fn lock() -> Guard {
    LOCK.lock();
    Guard
}

impl Drop for Guard {
    fn drop(&mut self) {
        // SAFETY: `lock` locked it, and this guard is its only owner.
        unsafe { LOCK.unlock() };
    }
}

#[inline]
pub unsafe fn alloc(layout: Layout) -> *mut u8 {
    let _g = lock();
    // SAFETY: the lock gives unique access to DLMALLOC; the preconditions
    // match those of `GlobalAlloc::alloc`.
    unsafe { (*(&raw mut DLMALLOC)).malloc(layout.size(), layout.align()) }
}

#[inline]
pub unsafe fn alloc_zeroed(layout: Layout) -> *mut u8 {
    let _g = lock();
    // SAFETY: as in `alloc`.
    unsafe { (*(&raw mut DLMALLOC)).calloc(layout.size(), layout.align()) }
}

#[inline]
pub unsafe fn dealloc(ptr: *mut u8, layout: Layout) {
    let _g = lock();
    // SAFETY: as in `alloc`.
    unsafe { (*(&raw mut DLMALLOC)).free(ptr, layout.size(), layout.align()) }
}

#[inline]
pub unsafe fn realloc(ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    let _g = lock();
    // SAFETY: as in `alloc`.
    unsafe { (*(&raw mut DLMALLOC)).realloc(ptr, layout.size(), layout.align(), new_size) }
}
