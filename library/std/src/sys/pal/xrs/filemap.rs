//! Read-only mappings of files (FS's MMAP), at addresses of the map region
//! std keeps track of (`stack`). The backtrace code reads the program's
//! debug information through one: FS reads a page of the file when it is
//! first touched.

use xrs_rt::abi::{PAGE_SIZE, PROT_READ};
use xrs_rt::posix;

use crate::fs::File;
use crate::os::fd::AsRawFd;
use crate::sys::pal::stack;

/// `len` bytes of a file, mapped read-only; unmapped when dropped.
pub struct FileMap {
    base: usize,
    len: usize,
    /// The bytes mapped: `len` rounded up to pages (0 for an empty map).
    map_len: usize,
}

impl FileMap {
    /// Maps `len` bytes of `file` from `offset` (a multiple of the page
    /// size). None when out of addresses or memory, or when FS refuses.
    pub fn new(file: &File, len: usize, offset: u64) -> Option<FileMap> {
        if len == 0 {
            return Some(FileMap { base: PAGE_SIZE, len: 0, map_len: 0 });
        }
        let map_len = len.checked_next_multiple_of(PAGE_SIZE)?;
        let base = stack::reserve(map_len)?;
        if posix::map_file(file.as_raw_fd(), base as u64, map_len as u64, offset, PROT_READ).is_err() {
            stack::release(base, map_len);
            return None;
        }
        Some(FileMap { base, len, map_len })
    }

    /// The bytes of the file.
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: mapped readable until `self` is dropped (the base of an
        // empty map is aligned and never read).
        unsafe { crate::slice::from_raw_parts(crate::ptr::with_exposed_provenance::<u8>(self.base), self.len) }
    }
}

impl Drop for FileMap {
    fn drop(&mut self) {
        if self.map_len > 0 {
            // Unmapping what this process mapped cannot fail.
            let _ = posix::unmap(self.base as u64, self.map_len as u64);
            let _ = posix::unmap_file(self.base as u64, self.map_len as u64);
            stack::release(self.base, self.map_len);
        }
    }
}
