//! Environment variables of xrs: PM puts the `NAME=value` strings of EXEC
//! on the initial stack, after argv; `init` copies them into a table of the
//! process, which `set_var` and `remove_var` change. `Command` passes the
//! table (with its own changes) to the program it runs.

pub use super::common::Env;
use crate::ffi::{CStr, OsStr, OsString};
use crate::io;
use crate::os::xrs::ffi::{OsStrExt, OsStringExt};
use crate::sync::RwLock;

/// The variables, in the order of the initial environment; new ones go at
/// the end.
static ENV: RwLock<Vec<(OsString, OsString)>> = RwLock::new(Vec::new());

/// Splits `NAME=value`. As glibc does, a name may start with `=` but not be
/// empty; strings without `=` are left out.
fn parse(s: &[u8]) -> Option<(OsString, OsString)> {
    let eq = s.iter().skip(1).position(|&c| c == b'=')? + 1;
    Some((OsString::from_vec(s[..eq].to_vec()), OsString::from_vec(s[eq + 1..].to_vec())))
}

/// Fills the table from `envp`.
///
/// # Safety
/// `envp` is null or points to a list of NUL-terminated strings ending with
/// a null pointer.
pub unsafe fn init(envp: *const *const u8) {
    if envp.is_null() {
        return;
    }
    let mut env = ENV.write().unwrap_or_else(|e| e.into_inner());
    let mut p = envp;
    loop {
        // SAFETY: the list ends with a null pointer (the caller's).
        let s = unsafe { *p };
        if s.is_null() {
            break;
        }
        // SAFETY: a NUL-terminated string (the caller's).
        let bytes = unsafe { CStr::from_ptr(s.cast()) }.to_bytes();
        if let Some((k, v)) = parse(bytes) {
            // The first of two strings with the same name wins.
            if !env.iter().any(|(ek, _)| *ek == k) {
                env.push((k, v));
            }
        }
        // SAFETY: not past the null pointer.
        p = unsafe { p.add(1) };
    }
}

/// A copy of all the variables.
pub fn env() -> Env {
    Env::new(ENV.read().unwrap_or_else(|e| e.into_inner()).clone())
}

pub fn getenv(k: &OsStr) -> Option<OsString> {
    let env = ENV.read().unwrap_or_else(|e| e.into_inner());
    env.iter().find(|(ek, _)| ek == k).map(|(_, v)| v.clone())
}

/// A name may not be empty or hold `=` or NUL; a value may not hold NUL.
fn check(k: &OsStr, v: &OsStr) -> io::Result<()> {
    let k = k.as_bytes();
    if k.is_empty() || k.contains(&b'=') || k.contains(&0) || v.as_bytes().contains(&0) {
        return Err(io::const_error!(io::ErrorKind::InvalidInput, "invalid environment variable"));
    }
    Ok(())
}

pub unsafe fn setenv(k: &OsStr, v: &OsStr) -> io::Result<()> {
    check(k, v)?;
    let mut env = ENV.write().unwrap_or_else(|e| e.into_inner());
    match env.iter_mut().find(|(ek, _)| ek == k) {
        Some((_, ev)) => *ev = v.to_owned(),
        None => env.push((k.to_owned(), v.to_owned())),
    }
    Ok(())
}

pub unsafe fn unsetenv(k: &OsStr) -> io::Result<()> {
    check(k, OsStr::new(""))?;
    ENV.write().unwrap_or_else(|e| e.into_inner()).retain(|(ek, _)| ek != k);
    Ok(())
}
