//! Files of xrs: the calls of the file server (FS), through `xrs-rt`.
//! Paths are bytes and travel as (address, length), without a NUL.

use xrs_rt::abi::EAGAIN;
use xrs_rt::abi::fs::{self as abi_fs, LOCK_EX, LOCK_NB, LOCK_SH, LOCK_UN, Stat};
use xrs_rt::posix;

use crate::ffi::OsString;
use crate::fmt;
use crate::fs::TryLockError;
use crate::hash::Hash;
use crate::io::{self, BorrowedCursor, IoSlice, IoSliceMut, SeekFrom};
use crate::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, RawFd};
use crate::os::xrs::ffi::{OsStrExt, OsStringExt};
use crate::path::{Path, PathBuf};
use crate::sync::Arc;
use crate::sys::fd::FileDesc;
pub use crate::sys::fs::common::{Dir, ExtraHomeDirs, ExtraMediaDirs, remove_dir_all};
use crate::sys::pal::{cvt, cvt_status, unsupported};
use crate::sys::time::{SystemTime, UNIX_EPOCH};
use crate::sys::{AsInner, AsInnerMut, FromInner, IntoInner};
use crate::time::Duration;

fn bytes(p: &Path) -> &[u8] {
    p.as_os_str().as_bytes()
}

#[derive(Clone)]
pub struct FileAttr {
    stat: Stat,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct FilePermissions {
    mode: u32,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct FileTimes {
    accessed: Option<SystemTime>,
    modified: Option<SystemTime>,
}

#[derive(Copy, Clone, PartialEq, Eq, Hash, Debug)]
pub struct FileType {
    mode: u32,
}

#[derive(Clone, Debug)]
pub struct OpenOptions {
    read: bool,
    write: bool,
    append: bool,
    truncate: bool,
    create: bool,
    create_new: bool,
    pub(crate) nofollow: bool,
    /// Permission bits of a file it creates (before the umask).
    mode: u32,
}

#[derive(Debug)]
pub struct File(FileDesc);

#[derive(Debug)]
pub struct DirBuilder {
    mode: u32,
}

/// Time from seconds and nanoseconds since the epoch.
fn time(sec: i64, nsec: u64) -> io::Result<SystemTime> {
    let sec = u64::try_from(sec)
        .map_err(|_| io::const_error!(io::ErrorKind::InvalidData, "time before the epoch"))?;
    UNIX_EPOCH
        .checked_add_duration(&Duration::new(sec, nsec as u32))
        .ok_or(io::const_error!(io::ErrorKind::InvalidData, "time out of range"))
}

impl FileAttr {
    pub fn size(&self) -> u64 {
        self.stat.st_size as u64
    }

    pub fn perm(&self) -> FilePermissions {
        FilePermissions { mode: self.stat.st_mode & abi_fs::S_IALLUGO }
    }

    pub fn file_type(&self) -> FileType {
        FileType { mode: self.stat.st_mode }
    }

    pub fn modified(&self) -> io::Result<SystemTime> {
        time(self.stat.st_mtime, self.stat.st_mtime_nsec)
    }

    pub fn accessed(&self) -> io::Result<SystemTime> {
        time(self.stat.st_atime, self.stat.st_atime_nsec)
    }

    pub fn created(&self) -> io::Result<SystemTime> {
        unsupported()
    }

    /// The status FS gave (`std::os::xrs::fs::MetadataExt`).
    pub(crate) fn stat(&self) -> &Stat {
        &self.stat
    }
}

impl fmt::Debug for FileAttr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileAttr")
            .field("mode", &format_args!("{:o}", self.stat.st_mode))
            .field("size", &self.stat.st_size)
            .finish_non_exhaustive()
    }
}

impl FilePermissions {
    pub fn readonly(&self) -> bool {
        self.mode & 0o222 == 0
    }

    pub fn set_readonly(&mut self, readonly: bool) {
        if readonly { self.mode &= !0o222 } else { self.mode |= 0o222 }
    }

    /// The permission bits (`std::os::xrs::fs::PermissionsExt`).
    pub fn mode(&self) -> u32 {
        self.mode
    }

    /// Permissions with the bits `mode`.
    pub fn from_mode(mode: u32) -> FilePermissions {
        FilePermissions { mode: mode & abi_fs::S_IALLUGO }
    }
}

impl FileTimes {
    pub fn set_accessed(&mut self, t: SystemTime) {
        self.accessed = Some(t);
    }

    pub fn set_modified(&mut self, t: SystemTime) {
        self.modified = Some(t);
    }
}

impl FileType {
    /// True if the file is of type `kind` (an `S_IF*` value).
    pub fn is(&self, kind: u32) -> bool {
        self.mode & abi_fs::S_IFMT == kind
    }

    pub fn is_dir(&self) -> bool {
        self.is(abi_fs::S_IFDIR)
    }

    pub fn is_file(&self) -> bool {
        self.is(abi_fs::S_IFREG)
    }

    pub fn is_symlink(&self) -> bool {
        self.is(abi_fs::S_IFLNK)
    }
}

impl OpenOptions {
    pub fn new() -> OpenOptions {
        OpenOptions {
            read: false,
            write: false,
            append: false,
            truncate: false,
            create: false,
            create_new: false,
            nofollow: false,
            mode: 0o666,
        }
    }

    /// Permission bits of a created file (`std::os::xrs::fs::OpenOptionsExt`).
    pub fn mode(&mut self, mode: u32) {
        self.mode = mode;
    }

    pub fn read(&mut self, read: bool) {
        self.read = read;
    }
    pub fn write(&mut self, write: bool) {
        self.write = write;
    }
    pub fn append(&mut self, append: bool) {
        self.append = append;
    }
    pub fn truncate(&mut self, truncate: bool) {
        self.truncate = truncate;
    }
    pub fn create(&mut self, create: bool) {
        self.create = create;
    }
    pub fn create_new(&mut self, create_new: bool) {
        self.create_new = create_new;
    }
    pub fn nofollow(&mut self, nofollow: bool) {
        self.nofollow = nofollow;
    }

    /// The O_* flags, checked as on Unix.
    fn flags(&self) -> io::Result<u64> {
        let access = match (self.read, self.write || self.append) {
            (true, false) => abi_fs::O_RDONLY,
            (false, true) => abi_fs::O_WRONLY,
            (true, true) => abi_fs::O_RDWR,
            (false, false) => return Err(io::Error::from_raw_os_error(-xrs_rt::abi::EINVAL)),
        };
        if !self.write && !self.append && (self.truncate || self.create || self.create_new) {
            return Err(io::Error::from_raw_os_error(-xrs_rt::abi::EINVAL));
        }
        if self.append && self.truncate && !self.create_new {
            return Err(io::Error::from_raw_os_error(-xrs_rt::abi::EINVAL));
        }
        let mut flags = access | abi_fs::O_CLOEXEC;
        if self.append {
            flags |= abi_fs::O_APPEND;
        }
        if self.create_new {
            flags |= abi_fs::O_CREAT | abi_fs::O_EXCL;
        } else {
            if self.create {
                flags |= abi_fs::O_CREAT;
            }
            if self.truncate {
                flags |= abi_fs::O_TRUNC;
            }
        }
        if self.nofollow {
            flags |= abi_fs::O_NOFOLLOW;
        }
        Ok(flags)
    }
}

impl File {
    pub fn open(path: &Path, opts: &OpenOptions) -> io::Result<File> {
        let fd = cvt(posix::open(bytes(path), opts.flags()?, opts.mode))?;
        // SAFETY: a new descriptor, owned by nobody else.
        Ok(File(unsafe { FileDesc::from_raw_fd(fd) }))
    }

    pub fn fd(&self) -> &FileDesc {
        &self.0
    }

    pub fn from_fd(fd: FileDesc) -> File {
        File(fd)
    }

    pub fn file_attr(&self) -> io::Result<FileAttr> {
        cvt(posix::fstat(self.0.as_raw_fd())).map(|stat| FileAttr { stat })
    }

    pub fn fsync(&self) -> io::Result<()> {
        cvt_status(posix::fsync(self.0.as_raw_fd()))
    }

    pub fn datasync(&self) -> io::Result<()> {
        self.fsync()
    }

    pub fn lock(&self) -> io::Result<()> {
        cvt_status(posix::flock(self.0.as_raw_fd(), LOCK_EX))
    }

    pub fn lock_shared(&self) -> io::Result<()> {
        cvt_status(posix::flock(self.0.as_raw_fd(), LOCK_SH))
    }

    pub fn try_lock(&self) -> Result<(), TryLockError> {
        self.try_flock(LOCK_EX)
    }

    pub fn try_lock_shared(&self) -> Result<(), TryLockError> {
        self.try_flock(LOCK_SH)
    }

    fn try_flock(&self, op: u64) -> Result<(), TryLockError> {
        match posix::flock(self.0.as_raw_fd(), op | LOCK_NB) {
            EAGAIN => Err(TryLockError::WouldBlock),
            r => cvt_status(r).map_err(TryLockError::Error),
        }
    }

    pub fn unlock(&self) -> io::Result<()> {
        cvt_status(posix::flock(self.0.as_raw_fd(), LOCK_UN))
    }

    pub fn truncate(&self, size: u64) -> io::Result<()> {
        cvt_status(posix::ftruncate(self.0.as_raw_fd(), size))
    }

    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }

    pub fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        self.0.read_vectored(bufs)
    }

    pub fn is_read_vectored(&self) -> bool {
        false
    }

    pub fn read_buf(&self, cursor: BorrowedCursor<'_, u8>) -> io::Result<()> {
        self.0.read_buf(cursor)
    }

    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    pub fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.0.write_vectored(bufs)
    }

    pub fn is_write_vectored(&self) -> bool {
        false
    }

    /// Reads at `offset` (`std::os::xrs::fs::FileExt`).
    pub fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        self.0.read_at(buf, offset)
    }

    /// Writes at `offset` (`std::os::xrs::fs::FileExt`).
    pub fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
        self.0.write_at(buf, offset)
    }

    pub fn flush(&self) -> io::Result<()> {
        Ok(())
    }

    pub fn seek(&self, pos: SeekFrom) -> io::Result<u64> {
        let (offset, whence) = match pos {
            SeekFrom::Start(off) => (off as i64, abi_fs::SEEK_SET),
            SeekFrom::End(off) => (off, abi_fs::SEEK_END),
            SeekFrom::Current(off) => (off, abi_fs::SEEK_CUR),
        };
        cvt(posix::lseek(self.0.as_raw_fd(), offset, whence))
    }

    pub fn size(&self) -> Option<io::Result<u64>> {
        Some(self.file_attr().map(|a| a.size()))
    }

    pub fn tell(&self) -> io::Result<u64> {
        self.seek(SeekFrom::Current(0))
    }

    pub fn duplicate(&self) -> io::Result<File> {
        self.0.duplicate().map(File)
    }

    pub fn set_permissions(&self, perm: FilePermissions) -> io::Result<()> {
        cvt_status(posix::fchmod(self.0.as_raw_fd(), perm.mode))
    }

    pub fn set_times(&self, times: FileTimes) -> io::Result<()> {
        let attr = self.file_attr()?;
        let buf = abi_fs::Utimbuf {
            actime: utime_secs(times.accessed, || attr.accessed())?,
            modtime: utime_secs(times.modified, || attr.modified())?,
        };
        cvt_status(posix::futime(self.0.as_raw_fd(), Some(&buf)))
    }
}

impl DirBuilder {
    pub fn new() -> DirBuilder {
        DirBuilder { mode: 0o777 }
    }

    /// Permission bits of the directories it makes
    /// (`std::os::xrs::fs::DirBuilderExt`).
    pub fn set_mode(&mut self, mode: u32) {
        self.mode = mode;
    }

    pub fn mkdir(&self, p: &Path) -> io::Result<()> {
        cvt_status(posix::mkdir(bytes(p), self.mode))
    }
}

/// An open directory and a buffer of GETDENTS records.
struct DirStream {
    fd: FileDesc,
    root: PathBuf,
}

pub struct ReadDir {
    dir: Arc<DirStream>,
    buf: Vec<u8>,
    /// Start and end of the records not handed out yet.
    pos: usize,
    end: usize,
    done: bool,
}

pub struct DirEntry {
    dir: Arc<DirStream>,
    name: OsString,
    dtype: u8,
}

impl fmt::Debug for ReadDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&*self.dir.root, f)
    }
}

impl ReadDir {
    pub fn dir(&self) -> io::Result<Dir> {
        let mut options = OpenOptions::new();
        options.read(true);
        Dir::open(&self.dir.root, &options)
    }
}

impl Iterator for ReadDir {
    type Item = io::Result<DirEntry>;

    fn next(&mut self) -> Option<io::Result<DirEntry>> {
        loop {
            if self.done {
                return None;
            }
            if self.pos >= self.end {
                match posix::getdents(self.dir.fd.as_raw_fd(), &mut self.buf) {
                    Ok(0) => {
                        self.done = true;
                        return None;
                    }
                    Ok(n) => {
                        self.pos = 0;
                        self.end = n;
                    }
                    Err(e) => {
                        self.done = true;
                        return Some(Err(crate::sys::pal::error(e)));
                    }
                }
            }
            // Each record holds its length at bytes 16..18.
            let rest = &self.buf[self.pos..self.end];
            let len = match rest.get(16..18) {
                Some(b) => u16::from_le_bytes([b[0], b[1]]) as usize,
                None => 0,
            };
            let entry = rest.get(..len).and_then(|rec| posix::Dirents::new(rec).next());
            let Some(entry) = entry else {
                // A broken record: drop the rest of the buffer.
                self.pos = self.end;
                continue;
            };
            self.pos += len;
            if entry.name == b"." || entry.name == b".." {
                continue;
            }
            return Some(Ok(DirEntry {
                dir: self.dir.clone(),
                name: OsString::from_vec(entry.name.to_vec()),
                dtype: entry.dtype,
            }));
        }
    }
}

impl DirEntry {
    pub fn path(&self) -> PathBuf {
        self.dir.root.join(&self.name)
    }

    pub fn file_name(&self) -> OsString {
        self.name.clone()
    }

    pub fn metadata(&self) -> io::Result<FileAttr> {
        lstat(&self.path())
    }

    pub fn file_type(&self) -> io::Result<FileType> {
        if self.dtype == abi_fs::DT_UNKNOWN {
            return self.metadata().map(|m| m.file_type());
        }
        Ok(FileType { mode: (self.dtype as u32) << 12 })
    }
}

/// Bytes of the buffer of `read_dir`.
const DIR_BUF: usize = 4096;

pub fn readdir(p: &Path) -> io::Result<ReadDir> {
    let flags = abi_fs::O_RDONLY | abi_fs::O_DIRECTORY | abi_fs::O_CLOEXEC;
    let fd = cvt(posix::open(bytes(p), flags, 0))?;
    // SAFETY: a new descriptor, owned by nobody else.
    let fd = unsafe { FileDesc::from_raw_fd(fd) };
    let dir = Arc::new(DirStream { fd, root: p.to_path_buf() });
    Ok(ReadDir { dir, buf: vec![0; DIR_BUF], pos: 0, end: 0, done: false })
}

pub fn unlink(p: &Path) -> io::Result<()> {
    cvt_status(posix::unlink(bytes(p)))
}

pub fn rename(old: &Path, new: &Path) -> io::Result<()> {
    cvt_status(posix::rename(bytes(old), bytes(new)))
}

pub fn rename_noreplace(_old: &Path, _new: &Path) -> io::Result<()> {
    unsupported()
}

pub fn set_perm(p: &Path, perm: FilePermissions) -> io::Result<()> {
    cvt_status(posix::chmod(bytes(p), perm.mode))
}

pub fn set_perm_nofollow(_p: &Path, _perm: FilePermissions) -> io::Result<()> {
    unsupported()
}

/// Seconds since the epoch of a time, or of the current time of the file
/// when `t` is None.
fn utime_secs(
    t: Option<SystemTime>,
    current: impl Fn() -> io::Result<SystemTime>,
) -> io::Result<i64> {
    let t = match t {
        Some(t) => t,
        None => current()?,
    };
    let since = t
        .sub_time(&UNIX_EPOCH)
        .map_err(|_| io::const_error!(io::ErrorKind::InvalidInput, "time before the epoch"))?;
    i64::try_from(since.as_secs())
        .map_err(|_| io::const_error!(io::ErrorKind::InvalidInput, "time out of range"))
}

pub fn set_times(p: &Path, times: FileTimes) -> io::Result<()> {
    let attr = stat(p)?;
    let buf = abi_fs::Utimbuf {
        actime: utime_secs(times.accessed, || attr.accessed())?,
        modtime: utime_secs(times.modified, || attr.modified())?,
    };
    cvt_status(posix::utime(bytes(p), Some(&buf)))
}

pub fn set_times_nofollow(_p: &Path, _times: FileTimes) -> io::Result<()> {
    unsupported()
}

pub fn rmdir(p: &Path) -> io::Result<()> {
    cvt_status(posix::rmdir(bytes(p)))
}

pub fn exists(p: &Path) -> io::Result<bool> {
    match lstat(p) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn readlink(p: &Path) -> io::Result<PathBuf> {
    let mut buf = vec![0u8; abi_fs::PATH_MAX];
    let n = cvt(posix::readlink(bytes(p), &mut buf))?;
    buf.truncate(n);
    Ok(PathBuf::from(OsString::from_vec(buf)))
}

pub fn symlink(original: &Path, link: &Path) -> io::Result<()> {
    cvt_status(posix::symlink(bytes(original), bytes(link)))
}

pub fn link(src: &Path, dst: &Path) -> io::Result<()> {
    cvt_status(posix::link(bytes(src), bytes(dst)))
}

pub fn stat(p: &Path) -> io::Result<FileAttr> {
    cvt(posix::stat(bytes(p))).map(|stat| FileAttr { stat })
}

pub fn lstat(p: &Path) -> io::Result<FileAttr> {
    cvt(posix::lstat(bytes(p))).map(|stat| FileAttr { stat })
}

/// The absolute path with every symbolic link, `.` and `..` resolved, as
/// FS does not offer it: walks the path one component at a time.
pub fn canonicalize(p: &Path) -> io::Result<PathBuf> {
    use crate::path::Component;
    let mut todo: Vec<OsString> = Vec::new();
    let start = if p.is_absolute() { PathBuf::from("/") } else { crate::env::current_dir()? };
    for c in p.components().rev() {
        todo.push(c.as_os_str().to_owned());
    }
    let mut out = start;
    let mut links = 0;
    while let Some(part) = todo.pop() {
        match Path::new(&part).components().next() {
            Some(Component::RootDir) => out = PathBuf::from("/"),
            Some(Component::CurDir) | None => {}
            Some(Component::ParentDir) => {
                out.pop();
            }
            Some(Component::Normal(name)) => {
                let next = out.join(name);
                let attr = lstat(&next)?;
                if attr.file_type().is_symlink() {
                    links += 1;
                    if links > 40 {
                        return Err(io::Error::from_raw_os_error(-xrs_rt::abi::ELOOP));
                    }
                    let target = readlink(&next)?;
                    for c in target.components().rev() {
                        todo.push(c.as_os_str().to_owned());
                    }
                } else {
                    out = next;
                }
            }
            Some(Component::Prefix(_)) => {}
        }
    }
    // The result must exist, as on Unix.
    stat(&out)?;
    Ok(out)
}

/// Copies a regular file and its permission bits.
pub fn copy(from: &Path, to: &Path) -> io::Result<u64> {
    let mut reader = crate::fs::File::open(from)?;
    let attr = stat(from)?;
    if !attr.file_type().is_file() {
        return Err(crate::sys::fs::common::NOT_FILE_ERROR);
    }
    let mut writer = crate::fs::File::create(to)?;
    let n = io::copy(&mut reader, &mut writer)?;
    cvt_status(posix::fchmod(writer.as_raw_fd(), attr.perm().mode))?;
    Ok(n)
}

impl AsInner<FileDesc> for File {
    #[inline]
    fn as_inner(&self) -> &FileDesc {
        &self.0
    }
}

impl AsInnerMut<FileDesc> for File {
    #[inline]
    fn as_inner_mut(&mut self) -> &mut FileDesc {
        &mut self.0
    }
}

impl IntoInner<FileDesc> for File {
    fn into_inner(self) -> FileDesc {
        self.0
    }
}

impl FromInner<FileDesc> for File {
    fn from_inner(file_desc: FileDesc) -> Self {
        Self(file_desc)
    }
}

impl AsFd for File {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl AsRawFd for File {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl IntoRawFd for File {
    fn into_raw_fd(self) -> RawFd {
        self.0.into_raw_fd()
    }
}

impl FromRawFd for File {
    unsafe fn from_raw_fd(raw_fd: RawFd) -> Self {
        // SAFETY: the caller's.
        unsafe { Self(FromRawFd::from_raw_fd(raw_fd)) }
    }
}
