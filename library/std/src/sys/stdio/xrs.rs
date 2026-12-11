//! Standard input, output and error: descriptors 0, 1 and 2, which init
//! opens on the console and children inherit.

use xrs_rt::posix;

use crate::io::{self, BorrowedCursor, IoSlice, IoSliceMut};
use crate::sys::pal::cvt;

pub struct Stdin;
pub struct Stdout;
pub struct Stderr;

fn read(fd: i32, buf: &mut [u8]) -> io::Result<usize> {
    cvt(posix::read(fd, buf))
}

fn write(fd: i32, buf: &[u8]) -> io::Result<usize> {
    cvt(posix::write(fd, buf))
}

impl Stdin {
    pub const fn new() -> Stdin {
        Stdin
    }
}

impl io::Read for Stdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        read(0, buf)
    }

    fn read_buf(&mut self, cursor: BorrowedCursor<'_, u8>) -> io::Result<()> {
        io::default_read_buf(|buf| read(0, buf), cursor)
    }

    fn read_vectored(&mut self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        io::default_read_vectored(|buf| read(0, buf), bufs)
    }
}

impl Stdout {
    pub const fn new() -> Stdout {
        Stdout
    }
}

impl io::Write for Stdout {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        write(1, buf)
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        io::default_write_vectored(|buf| write(1, buf), bufs)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Stderr {
    pub const fn new() -> Stderr {
        Stderr
    }
}

impl io::Write for Stderr {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        write(2, buf)
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        io::default_write_vectored(|buf| write(2, buf), bufs)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub const STDIN_BUF_SIZE: usize = crate::sys::io::DEFAULT_BUF_SIZE;

/// A closed standard stream is treated as a sink, as on Unix.
pub fn is_ebadf(err: &io::Error) -> bool {
    err.raw_os_error() == Some(-xrs_rt::abi::EBADF)
}

pub fn panic_output() -> Option<impl io::Write> {
    Some(Stderr::new())
}
