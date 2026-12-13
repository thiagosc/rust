//! The working directory and the standard places of xrs.

use xrs_rt::posix;

use crate::ffi::OsString;
use crate::io;
use crate::os::xrs::ffi::{OsStrExt, OsStringExt};
use crate::path::{Path, PathBuf};
use crate::sys::pal::{cvt, cvt_status};

pub fn getcwd() -> io::Result<PathBuf> {
    let mut buf = vec![0u8; xrs_rt::abi::fs::PATH_MAX];
    let n = cvt(posix::getcwd(&mut buf))?;
    buf.truncate(n);
    Ok(PathBuf::from(OsString::from_vec(buf)))
}

/// The path exec found the program at, made absolute by FS (EXE_PATH):
/// it stays the same after a chdir. NotFound for a program FS did not load
/// (a service).
pub fn current_exe() -> io::Result<PathBuf> {
    let mut buf = vec![0u8; xrs_rt::abi::fs::PATH_MAX];
    let n = cvt(posix::exe_path(&mut buf))?;
    buf.truncate(n);
    Ok(PathBuf::from(OsString::from_vec(buf)))
}

pub fn chdir(p: &Path) -> io::Result<()> {
    cvt_status(posix::chdir(p.as_os_str().as_bytes()))
}

pub fn temp_dir() -> PathBuf {
    PathBuf::from("/tmp")
}
