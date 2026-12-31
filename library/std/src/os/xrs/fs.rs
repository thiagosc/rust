//! xrs-specific extensions to the primitives in the `std::fs` module: the
//! owner, group and permission bits of files, as on Unix.

#![unstable(feature = "xrs_ext", issue = "none")]

use xrs_rt::abi::fs::{self as abi_fs, NO_ID};
use xrs_rt::posix;

use crate::fs::{self, Permissions};
use crate::io;
use crate::os::fd::{AsFd, AsRawFd};
use crate::os::xrs::ffi::OsStrExt;
use crate::path::Path;
use crate::sys::fs::FilePermissions;
use crate::sys::cvt_status;
use crate::sys::{AsInner, AsInnerMut, FromInner};

/// The fields of the status of a file (`stat`), as on Unix.
pub trait MetadataExt {
    /// Device of the file system that holds the file.
    fn dev(&self) -> u64;
    /// Inode number.
    fn ino(&self) -> u64;
    /// Type and permission bits.
    fn mode(&self) -> u32;
    /// Number of hard links.
    fn nlink(&self) -> u64;
    /// User id of the owner.
    fn uid(&self) -> u32;
    /// Group id of the file.
    fn gid(&self) -> u32;
    /// Device number, for a device special file.
    fn rdev(&self) -> u64;
    /// Size in bytes.
    fn size(&self) -> u64;
    /// Last access, in seconds since the epoch.
    fn atime(&self) -> i64;
    /// Nanoseconds of `atime`.
    fn atime_nsec(&self) -> i64;
    /// Last modification, in seconds since the epoch.
    fn mtime(&self) -> i64;
    /// Nanoseconds of `mtime`.
    fn mtime_nsec(&self) -> i64;
    /// Last status change, in seconds since the epoch.
    fn ctime(&self) -> i64;
    /// Nanoseconds of `ctime`.
    fn ctime_nsec(&self) -> i64;
    /// Preferred size of a transfer.
    fn blksize(&self) -> u64;
    /// Number of 512-byte blocks the file holds.
    fn blocks(&self) -> u64;
}

impl MetadataExt for fs::Metadata {
    fn dev(&self) -> u64 {
        self.as_inner().stat().st_dev
    }
    fn ino(&self) -> u64 {
        self.as_inner().stat().st_ino
    }
    fn mode(&self) -> u32 {
        self.as_inner().stat().st_mode
    }
    fn nlink(&self) -> u64 {
        self.as_inner().stat().st_nlink as u64
    }
    fn uid(&self) -> u32 {
        self.as_inner().stat().st_uid
    }
    fn gid(&self) -> u32 {
        self.as_inner().stat().st_gid
    }
    fn rdev(&self) -> u64 {
        self.as_inner().stat().st_rdev
    }
    fn size(&self) -> u64 {
        self.as_inner().stat().st_size as u64
    }
    fn atime(&self) -> i64 {
        self.as_inner().stat().st_atime
    }
    fn atime_nsec(&self) -> i64 {
        self.as_inner().stat().st_atime_nsec as i64
    }
    fn mtime(&self) -> i64 {
        self.as_inner().stat().st_mtime
    }
    fn mtime_nsec(&self) -> i64 {
        self.as_inner().stat().st_mtime_nsec as i64
    }
    fn ctime(&self) -> i64 {
        self.as_inner().stat().st_ctime
    }
    fn ctime_nsec(&self) -> i64 {
        self.as_inner().stat().st_ctime_nsec as i64
    }
    fn blksize(&self) -> u64 {
        self.as_inner().stat().st_blksize as u64
    }
    fn blocks(&self) -> u64 {
        self.as_inner().stat().st_blocks as u64
    }
}

/// The permission bits of a file (with set-user-id, set-group-id and the
/// sticky bit), as on Unix.
pub trait PermissionsExt {
    /// The bits.
    fn mode(&self) -> u32;
    /// Sets the bits.
    fn set_mode(&mut self, mode: u32);
    /// Permissions with the bits `mode`.
    fn from_mode(mode: u32) -> Self;
}

impl PermissionsExt for Permissions {
    fn mode(&self) -> u32 {
        self.as_inner().mode()
    }

    fn set_mode(&mut self, mode: u32) {
        *self = Permissions::from_inner(FilePermissions::from_mode(mode));
    }

    fn from_mode(mode: u32) -> Permissions {
        Permissions::from_inner(FilePermissions::from_mode(mode))
    }
}

/// The permission bits of a file that `OpenOptions` creates.
pub trait OpenOptionsExt {
    /// Bits of a new file, before the umask (0o666 by default).
    fn mode(&mut self, mode: u32) -> &mut Self;
}

impl OpenOptionsExt for fs::OpenOptions {
    fn mode(&mut self, mode: u32) -> &mut fs::OpenOptions {
        self.as_inner_mut().mode(mode);
        self
    }
}

/// The permission bits of the directories `DirBuilder` makes.
pub trait DirBuilderExt {
    /// Bits of a new directory, before the umask (0o777 by default).
    fn mode(&mut self, mode: u32) -> &mut Self;
}

impl DirBuilderExt for fs::DirBuilder {
    fn mode(&mut self, mode: u32) -> &mut fs::DirBuilder {
        self.as_inner_mut().set_mode(mode);
        self
    }
}

/// The types of special files.
pub trait FileTypeExt {
    /// A block device.
    fn is_block_device(&self) -> bool;
    /// A character device.
    fn is_char_device(&self) -> bool;
    /// A FIFO (named pipe).
    fn is_fifo(&self) -> bool;
    /// The name of a socket (`std::os::xrs::net`).
    fn is_socket(&self) -> bool;
}

impl FileTypeExt for fs::FileType {
    fn is_block_device(&self) -> bool {
        self.as_inner().is(abi_fs::S_IFBLK)
    }
    fn is_char_device(&self) -> bool {
        self.as_inner().is(abi_fs::S_IFCHR)
    }
    fn is_fifo(&self) -> bool {
        self.as_inner().is(abi_fs::S_IFIFO)
    }
    fn is_socket(&self) -> bool {
        self.as_inner().is(abi_fs::S_IFSOCK)
    }
}

fn id(v: Option<u32>) -> u32 {
    v.unwrap_or(NO_ID)
}

/// Changes the owner and the group of the file at `path` (None: leave it),
/// following symbolic links. Only root changes the owner; the owner may
/// change the group to one of its own.
pub fn chown<P: AsRef<Path>>(path: P, uid: Option<u32>, gid: Option<u32>) -> io::Result<()> {
    cvt_status(posix::chown(path.as_ref().as_os_str().as_bytes(), id(uid), id(gid)))
}

/// As `chown`, on an open file.
pub fn fchown<F: AsFd>(fd: F, uid: Option<u32>, gid: Option<u32>) -> io::Result<()> {
    cvt_status(posix::fchown(fd.as_fd().as_raw_fd(), id(uid), id(gid)))
}

/// As `chown`, but a symbolic link is changed itself.
pub fn lchown<P: AsRef<Path>>(path: P, uid: Option<u32>, gid: Option<u32>) -> io::Result<()> {
    cvt_status(posix::lchown(path.as_ref().as_os_str().as_bytes(), id(uid), id(gid)))
}

/// Makes a symbolic link at `link` that points to `original`.
pub fn symlink<P: AsRef<Path>, Q: AsRef<Path>>(original: P, link: Q) -> io::Result<()> {
    crate::sys::fs::symlink(original.as_ref(), link.as_ref())
}
