//! Errors of xrs: the calls return negative error numbers with the Linux
//! values; std keeps them positive (`io::Error::raw_os_error`).

use crate::{fmt, io};

/// xrs has no `errno`: every call returns its error.
pub fn errno() -> i32 {
    0
}

#[inline]
pub fn is_interrupted(errno: i32) -> bool {
    -errno == xrs_rt::abi::EINTR
}

pub fn decode_error_kind(errno: i32) -> io::ErrorKind {
    use io::ErrorKind::*;
    use xrs_rt::abi::*;
    match -errno {
        E2BIG => ArgumentListTooLong,
        EBUSY => ResourceBusy,
        EDEADLK => Deadlock,
        EEXIST => AlreadyExists,
        EFBIG => FileTooLarge,
        EINTR => Interrupted,
        EINVAL => InvalidInput,
        EISDIR => IsADirectory,
        ELOOP => FilesystemLoop,
        ENOENT => NotFound,
        ENOMEM => OutOfMemory,
        ENOSPC => StorageFull,
        EMLINK => TooManyLinks,
        ENAMETOOLONG => InvalidFilename,
        ENOTDIR => NotADirectory,
        ENOTEMPTY => DirectoryNotEmpty,
        EPIPE => BrokenPipe,
        EROFS => ReadOnlyFilesystem,
        ESPIPE => NotSeekable,
        EXDEV => CrossesDevices,
        EMFILE | ENFILE => TooManyOpenFiles,
        EIO => InputOutputError,
        EACCES | EPERM => PermissionDenied,
        ENOSYS => Unsupported,
        EAGAIN => WouldBlock,
        EADDRINUSE => AddrInUse,
        EADDRNOTAVAIL => AddrNotAvailable,
        ECONNABORTED => ConnectionAborted,
        ECONNREFUSED => ConnectionRefused,
        ECONNRESET => ConnectionReset,
        EHOSTUNREACH => HostUnreachable,
        EINPROGRESS => InProgress,
        ENETDOWN => NetworkDown,
        ENETUNREACH => NetworkUnreachable,
        ENOTCONN => NotConnected,
        ETIMEDOUT => TimedOut,
        _ => Uncategorized,
    }
}

pub fn format_error(errno: i32, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(xrs_rt::abi::strerror(-errno))
}
