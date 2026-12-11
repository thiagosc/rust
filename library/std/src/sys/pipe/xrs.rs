//! Anonymous pipes of the file server.

use xrs_rt::abi::fs::O_CLOEXEC;

use crate::io;
use crate::os::fd::FromRawFd;
use crate::sys::fd::FileDesc;
use crate::sys::pal::cvt;

pub type Pipe = FileDesc;

/// A new pipe: (read end, write end), both closed on exec.
pub fn pipe() -> io::Result<(Pipe, Pipe)> {
    let [r, w] = cvt(xrs_rt::posix::pipe2(O_CLOEXEC))?;
    // SAFETY: new descriptors, owned by nobody else.
    unsafe { Ok((FileDesc::from_raw_fd(r), FileDesc::from_raw_fd(w))) }
}
