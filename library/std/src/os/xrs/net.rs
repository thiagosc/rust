//! Sockets between the processes of a machine (AF_UNIX), named by files, as
//! `std::os::unix::net` has them.

#![unstable(feature = "xrs_ext", issue = "none")]

use xrs_rt::abi::socket::*;
use xrs_rt::posix;

use crate::ffi::OsStr;
use crate::io::{self, BorrowedCursor, IoSlice, IoSliceMut};
use crate::net::Shutdown;
use crate::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use crate::os::xrs::ffi::OsStrExt;
use crate::path::Path;
use crate::sys::fd::FileDesc;
use crate::sys::net::Socket;
use crate::sys::{FromInner, IntoInner, cvt};
use crate::time::Duration;
use crate::{fmt, iter};

/// Where the name begins in a `SockaddrUn`.
const PATH: usize = 2;
/// Room for a `SockaddrUn`, and for the NUL after the longest path.
const ROOM: usize = SOCKADDR_UN_LEN + 1;

/// The name of a socket of AF_UNIX.
#[derive(Clone)]
pub struct SocketAddr {
    bytes: [u8; ROOM],
    len: usize,
}

impl SocketAddr {
    fn with_name(name: &[u8]) -> SocketAddr {
        let mut bytes = [0; ROOM];
        bytes[..PATH].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
        bytes[PATH..PATH + name.len()].copy_from_slice(name);
        SocketAddr { bytes, len: PATH + name.len() }
    }

    /// The name that `f` writes; it returns the length.
    fn read(f: impl FnOnce(&mut [u8]) -> Result<usize, i32>) -> io::Result<SocketAddr> {
        let mut bytes = [0; ROOM];
        let len = cvt(f(&mut bytes))?;
        Ok(SocketAddr { bytes, len: len.clamp(PATH, ROOM) })
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// The name of the socket bound to the file at `path`.
    pub fn from_pathname<P: AsRef<Path>>(path: P) -> io::Result<SocketAddr> {
        let p = path.as_ref().as_os_str().as_bytes();
        if p.contains(&0) {
            return Err(io::const_error!(
                io::ErrorKind::InvalidInput,
                "paths must not contain interior null bytes",
            ));
        }
        // With its NUL, as in C.
        if p.len() + PATH >= SOCKADDR_UN_LEN {
            return Err(io::const_error!(
                io::ErrorKind::InvalidInput,
                "path must be shorter than SUN_LEN",
            ));
        }
        let mut a = SocketAddr::with_name(p);
        // No name for an empty path, as on Unix.
        a.len += !p.is_empty() as usize;
        Ok(a)
    }

    /// The abstract name `name`, which is no file.
    pub fn from_abstract_name<N: AsRef<[u8]>>(name: N) -> io::Result<SocketAddr> {
        let name = name.as_ref();
        if name.len() + PATH + 1 > SOCKADDR_UN_LEN {
            return Err(io::const_error!(
                io::ErrorKind::InvalidInput,
                "abstract socket name must be shorter than SUN_LEN",
            ));
        }
        let mut a = SocketAddr::with_name(&[]);
        a.bytes[PATH + 1..PATH + 1 + name.len()].copy_from_slice(name);
        a.len += 1 + name.len();
        Ok(a)
    }

    /// Whether the socket has no name.
    pub fn is_unnamed(&self) -> bool {
        self.len == PATH
    }

    /// The path, if the name is a file.
    pub fn as_pathname(&self) -> Option<&Path> {
        let name = &self.as_bytes()[PATH..];
        match name.first() {
            None | Some(0) => None,
            Some(_) => {
                let n = name.iter().position(|&c| c == 0).unwrap_or(name.len());
                Some(Path::new(OsStr::from_bytes(&name[..n])))
            }
        }
    }

    /// The name, if it is an abstract one.
    pub fn as_abstract_name(&self) -> Option<&[u8]> {
        let name = &self.as_bytes()[PATH..];
        if name.first() == Some(&0) { Some(&name[1..]) } else { None }
    }
}

impl fmt::Debug for SocketAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(p) = self.as_pathname() {
            write!(f, "{p:?} (pathname)")
        } else if let Some(n) = self.as_abstract_name() {
            write!(f, "\"{}\" (abstract)", n.escape_ascii())
        } else {
            f.write_str("(unnamed)")
        }
    }
}

/// Who is at the other side of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UCred {
    /// The user.
    pub uid: u32,
    /// The group.
    pub gid: u32,
    /// The process, if known.
    pub pid: Option<i32>,
}

fn new_socket(ty: u64) -> io::Result<Socket> {
    let fd = cvt(posix::socket(AF_UNIX, ty | SOCK_CLOEXEC, 0))?;
    // SAFETY: a new descriptor, owned by nobody else.
    Ok(unsafe { Socket::from_raw_fd(fd) })
}

fn new_pair(ty: u64) -> io::Result<(Socket, Socket)> {
    let [a, b] = cvt(posix::socketpair(AF_UNIX, ty | SOCK_CLOEXEC, 0))?;
    // SAFETY: new descriptors, owned by nobody else.
    Ok(unsafe { (Socket::from_raw_fd(a), Socket::from_raw_fd(b)) })
}

fn local(s: &Socket) -> io::Result<SocketAddr> {
    SocketAddr::read(|b| posix::getsockname(s.fd(), b))
}

fn peer(s: &Socket) -> io::Result<SocketAddr> {
    SocketAddr::read(|b| posix::getpeername(s.fd(), b))
}

/// Who sends, in a control message (`SocketAncillary::add_creds`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketCred(Ucred);

impl SocketCred {
    /// The calling process, with its real user and group.
    pub fn new() -> SocketCred {
        let pid = posix::getpid() as i32;
        SocketCred(Ucred { pid, uid: posix::getuid(), gid: posix::getgid() })
    }

    /// Sets the process; only root may name another.
    pub fn set_pid(&mut self, pid: i32) {
        self.0.pid = pid;
    }

    /// The process.
    pub fn get_pid(&self) -> i32 {
        self.0.pid
    }

    /// Sets the user: one of the process's, unless it is root.
    pub fn set_uid(&mut self, uid: u32) {
        self.0.uid = uid;
    }

    /// The user.
    pub fn get_uid(&self) -> u32 {
        self.0.uid
    }

    /// Sets the group: one of the process's, unless it is root.
    pub fn set_gid(&mut self, gid: u32) {
        self.0.gid = gid;
    }

    /// The group.
    pub fn get_gid(&self) -> u32 {
        self.0.gid
    }
}

/// The `N` bytes at `at` of `b`.
fn array<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    crate::array::from_fn(|k| b[at + k])
}

/// The descriptors of a control message. They belong to the receiver, who
/// has to close them.
#[derive(Clone, Debug)]
pub struct ScmRights<'a>(crate::slice::ChunksExact<'a, u8>);

impl Iterator for ScmRights<'_> {
    type Item = RawFd;

    fn next(&mut self) -> Option<RawFd> {
        self.0.next().map(|b| RawFd::from_ne_bytes(array(b, 0)))
    }
}

/// Who sent, in a control message.
#[derive(Clone, Debug)]
pub struct ScmCredentials<'a>(crate::slice::ChunksExact<'a, u8>);

impl Iterator for ScmCredentials<'_> {
    type Item = SocketCred;

    fn next(&mut self) -> Option<SocketCred> {
        self.0.next().map(|b| {
            SocketCred(Ucred {
                pid: i32::from_ne_bytes(array(b, 0)),
                uid: u32::from_ne_bytes(array(b, 4)),
                gid: u32::from_ne_bytes(array(b, 8)),
            })
        })
    }
}

/// A control message that `Messages` does not know.
#[derive(Debug)]
#[non_exhaustive]
pub enum AncillaryError {
    /// Its level and type.
    Unknown {
        /// The level.
        cmsg_level: i32,
        /// The type.
        cmsg_type: i32,
    },
}

/// A control message.
#[derive(Debug)]
pub enum AncillaryData<'a> {
    /// Open descriptors.
    ScmRights(ScmRights<'a>),
    /// Who sent.
    ScmCredentials(ScmCredentials<'a>),
}

/// The control messages of a `SocketAncillary`.
#[derive(Clone, Debug)]
pub struct Messages<'a> {
    left: &'a [u8],
}

impl<'a> Iterator for Messages<'a> {
    type Item = Result<AncillaryData<'a>, AncillaryError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.left.len() < CMSGHDR_LEN {
            return None;
        }
        let len = u64::from_ne_bytes(array(self.left, 0)) as usize;
        let cmsg_level = i32::from_ne_bytes(array(self.left, 8));
        let cmsg_type = i32::from_ne_bytes(array(self.left, 12));
        let data = self.left.get(CMSGHDR_LEN..len)?;
        self.left = self.left.get(len.next_multiple_of(8)..).unwrap_or(&[]);
        Some(match (cmsg_level as u64, cmsg_type) {
            (SOL_SOCKET, SCM_RIGHTS) => {
                Ok(AncillaryData::ScmRights(ScmRights(data.chunks_exact(size_of::<RawFd>()))))
            }
            (SOL_SOCKET, SCM_CREDENTIALS) => Ok(AncillaryData::ScmCredentials(ScmCredentials(
                data.chunks_exact(size_of::<Ucred>()),
            ))),
            _ => Err(AncillaryError::Unknown { cmsg_level, cmsg_type }),
        })
    }
}

/// Control messages, to send or received, in a buffer of the caller.
#[derive(Debug)]
pub struct SocketAncillary<'a> {
    buffer: &'a mut [u8],
    length: usize,
    truncated: bool,
}

impl<'a> SocketAncillary<'a> {
    /// None yet; `buffer` limits how many there may be.
    pub fn new(buffer: &'a mut [u8]) -> SocketAncillary<'a> {
        SocketAncillary { buffer, length: 0, truncated: false }
    }

    /// The size of the buffer.
    pub fn capacity(&self) -> usize {
        self.buffer.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// The bytes they take.
    pub fn len(&self) -> usize {
        self.length
    }

    /// The control messages.
    pub fn messages(&self) -> Messages<'_> {
        Messages { left: &self.buffer[..self.length] }
    }

    /// Whether some that came did not fit. (Descriptors that do not are
    /// closed.)
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// Adds a message with `n` pieces of data. False: no room.
    fn add<const N: usize>(
        &mut self,
        ty: i32,
        data: impl ExactSizeIterator<Item = [u8; N]>,
    ) -> bool {
        self.truncated = false;
        let len = CMSGHDR_LEN + N * data.len();
        let Some(b) = self.buffer.get_mut(self.length..self.length + len.next_multiple_of(8))
        else {
            return false;
        };
        b.fill(0);
        b[..8].copy_from_slice(&(len as u64).to_ne_bytes());
        b[8..12].copy_from_slice(&(SOL_SOCKET as i32).to_ne_bytes());
        b[12..16].copy_from_slice(&ty.to_ne_bytes());
        for (to, from) in b[CMSGHDR_LEN..].chunks_exact_mut(N).zip(data) {
            to.copy_from_slice(&from);
        }
        self.length += b.len();
        true
    }

    /// Adds descriptors, which the receiver gets as its own; ours stay
    /// open. False: no room.
    pub fn add_fds(&mut self, fds: &[RawFd]) -> bool {
        self.add(SCM_RIGHTS, fds.iter().map(|fd| fd.to_ne_bytes()))
    }

    /// Adds who sends. False: no room.
    pub fn add_creds(&mut self, creds: &[SocketCred]) -> bool {
        let bytes = |c: &SocketCred| {
            let mut b = [0u8; size_of::<Ucred>()];
            b[..4].copy_from_slice(&c.0.pid.to_ne_bytes());
            b[4..8].copy_from_slice(&c.0.uid.to_ne_bytes());
            b[8..].copy_from_slice(&c.0.gid.to_ne_bytes());
            b
        };
        self.add(SCM_CREDENTIALS, creds.iter().map(bytes))
    }

    /// Forgets them all. (Descriptors received stay open.)
    pub fn clear(&mut self) {
        self.length = 0;
        self.truncated = false;
    }
}

/// Sends the pieces `bufs` as one message, with control messages.
fn send_with(
    s: &Socket,
    bufs: &[IoSlice<'_>],
    ancillary: &mut SocketAncillary<'_>,
    addr: Option<&SocketAddr>,
) -> io::Result<usize> {
    ancillary.truncated = false;
    let control = &ancillary.buffer[..ancillary.length];
    let addr = addr.map(SocketAddr::as_bytes);
    let data: Vec<u8> = bufs.iter().flat_map(|b| b.iter().copied()).collect();
    cvt(posix::sendmsg(s.fd(), &data, MSG_NOSIGNAL, addr, control))
}

/// Receives one message into the pieces `bufs`, with its control messages:
/// the bytes, whether it was cut, and the name of the sender.
fn recv_with(
    s: &Socket,
    bufs: &mut [IoSliceMut<'_>],
    ancillary: &mut SocketAncillary<'_>,
) -> io::Result<(usize, bool, SocketAddr)> {
    let mut data = vec![0u8; bufs.iter().map(|b| b.len()).sum()];
    let mut got = None;
    let addr = SocketAddr::read(|b| {
        // MSG_TRUNC: the whole length of a message that is cut.
        let flags = MSG_TRUNC | MSG_CMSG_CLOEXEC;
        let r = posix::recvmsg(s.fd(), &mut data, flags, Some(b), ancillary.buffer)?;
        got = Some(r);
        Ok(r.addr_len)
    })?;
    let (len, control, flags) = got.map_or((0, 0, 0), |r| (r.len, r.control_len, r.flags));
    ancillary.length = control;
    ancillary.truncated = flags & MSG_CTRUNC != 0;
    let n = len.min(data.len());
    let mut left = &data[..n];
    for b in bufs {
        let k = b.len().min(left.len());
        b[..k].copy_from_slice(&left[..k]);
        left = &left[k..];
    }
    Ok((n, len > n, addr))
}

/// What the types of this module have in common.
macro_rules! socket {
    ($($t:ident)*) => {$(
        impl $t {
            /// Another handle of the same socket.
            pub fn try_clone(&self) -> io::Result<$t> {
                self.0.duplicate().map($t)
            }

            /// Its name.
            pub fn local_addr(&self) -> io::Result<SocketAddr> {
                local(&self.0)
            }

            /// Turns non-blocking mode on or off.
            pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
                self.0.set_nonblocking(nonblocking)
            }

            /// The error pending on the socket, which is cleared.
            pub fn take_error(&self) -> io::Result<Option<io::Error>> {
                self.0.take_error()
            }
        }

        impl fmt::Debug for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut d = f.debug_struct(stringify!($t));
                d.field("fd", &self.0.fd());
                if let Ok(a) = local(&self.0) {
                    d.field("local", &a);
                }
                if let Ok(a) = peer(&self.0) {
                    d.field("peer", &a);
                }
                d.finish()
            }
        }

        impl AsFd for $t {
            fn as_fd(&self) -> BorrowedFd<'_> {
                self.0.as_fd()
            }
        }

        impl AsRawFd for $t {
            fn as_raw_fd(&self) -> RawFd {
                self.0.as_raw_fd()
            }
        }

        impl IntoRawFd for $t {
            fn into_raw_fd(self) -> RawFd {
                self.0.into_raw_fd()
            }
        }

        impl FromRawFd for $t {
            unsafe fn from_raw_fd(fd: RawFd) -> $t {
                // SAFETY: the caller owns `fd`.
                $t(unsafe { Socket::from_raw_fd(fd) })
            }
        }

        impl From<$t> for OwnedFd {
            fn from(s: $t) -> OwnedFd {
                s.0.into_inner().into_inner()
            }
        }

        impl From<OwnedFd> for $t {
            fn from(fd: OwnedFd) -> $t {
                $t(Socket::from_inner(FileDesc::from_inner(fd)))
            }
        }
    )*};
}

/// What those that carry data have in common.
macro_rules! connected {
    ($($t:ident)*) => {$(
        impl $t {
            /// The name of the other side.
            pub fn peer_addr(&self) -> io::Result<SocketAddr> {
                peer(&self.0)
            }

            /// Limits the time of a receive (None: no limit).
            pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
                self.0.set_timeout(timeout, SO_RCVTIMEO)
            }

            /// Limits the time of a send (None: no limit).
            pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
                self.0.set_timeout(timeout, SO_SNDTIMEO)
            }

            /// The limit of a receive.
            pub fn read_timeout(&self) -> io::Result<Option<Duration>> {
                self.0.timeout(SO_RCVTIMEO)
            }

            /// The limit of a send.
            pub fn write_timeout(&self) -> io::Result<Option<Duration>> {
                self.0.timeout(SO_SNDTIMEO)
            }

            /// Asks for the credentials of who sends, with each message
            /// (`AncillaryData::ScmCredentials`).
            pub fn set_passcred(&self, passcred: bool) -> io::Result<()> {
                self.0.setopt(SOL_SOCKET, SO_PASSCRED, passcred as i32)
            }

            /// Whether `set_passcred` was asked for.
            pub fn passcred(&self) -> io::Result<bool> {
                self.0.getopt::<i32>(SOL_SOCKET, SO_PASSCRED).map(|v| v != 0)
            }

            /// Sends data with control messages (open descriptors, who
            /// sends); the bytes sent. A stream passes them with data only.
            pub fn send_vectored_with_ancillary(
                &self,
                bufs: &[IoSlice<'_>],
                ancillary: &mut SocketAncillary<'_>,
            ) -> io::Result<usize> {
                send_with(&self.0, bufs, ancillary, None)
            }

            /// Ends the receiving, the sending or both.
            pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
                self.0.shutdown(how)
            }
        }
    )*};
}

socket!(UnixStream UnixListener UnixDatagram);
connected!(UnixStream UnixDatagram);

/// A connection between processes: a stream of bytes both ways.
pub struct UnixStream(Socket);

impl UnixStream {
    /// Connects to the listener bound to the file at `path`.
    pub fn connect<P: AsRef<Path>>(path: P) -> io::Result<UnixStream> {
        UnixStream::connect_addr(&SocketAddr::from_pathname(path)?)
    }

    /// Connects to the listener with the name `addr`.
    pub fn connect_addr(addr: &SocketAddr) -> io::Result<UnixStream> {
        let s = new_socket(SOCK_STREAM)?;
        cvt(posix::connect(s.fd(), addr.as_bytes()))?;
        Ok(UnixStream(s))
    }

    /// Two streams connected to each other.
    pub fn pair() -> io::Result<(UnixStream, UnixStream)> {
        new_pair(SOCK_STREAM).map(|(a, b)| (UnixStream(a), UnixStream(b)))
    }

    /// Who is at the other side: who connected, or who listened.
    pub fn peer_cred(&self) -> io::Result<UCred> {
        let mut b = [0u8; 12];
        cvt(posix::getsockopt(self.0.fd(), SOL_SOCKET, SO_PEERCRED, &mut b))?;
        let int = |k: usize| i32::from_ne_bytes([b[k], b[k + 1], b[k + 2], b[k + 3]]);
        let pid = int(0);
        Ok(UCred { uid: int(4) as u32, gid: int(8) as u32, pid: (pid != 0).then_some(pid) })
    }

    /// Reads data and the control messages that come with it.
    pub fn recv_vectored_with_ancillary(
        &self,
        bufs: &mut [IoSliceMut<'_>],
        ancillary: &mut SocketAncillary<'_>,
    ) -> io::Result<usize> {
        recv_with(&self.0, bufs, ancillary).map(|r| r.0)
    }

    /// Reads without taking what it reads.
    pub fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv_with_flags(buf, MSG_PEEK)
    }
}

impl io::Read for UnixStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buf)
    }

    fn read_buf(&mut self, buf: BorrowedCursor<'_, u8>) -> io::Result<()> {
        (&*self).read_buf(buf)
    }

    fn read_vectored(&mut self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        (&*self).read_vectored(bufs)
    }
}

impl io::Read for &UnixStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv_with_flags(buf, 0)
    }
}

impl io::Write for UnixStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self).write(buf)
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        (&*self).write_vectored(bufs)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl io::Write for &UnixStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.send(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A socket that takes the connections made to its name.
pub struct UnixListener(Socket);

impl UnixListener {
    /// Listens at `path`, where it makes the file. The file stays when the
    /// listener is dropped, and one that is there already is an error.
    pub fn bind<P: AsRef<Path>>(path: P) -> io::Result<UnixListener> {
        UnixListener::bind_addr(&SocketAddr::from_pathname(path)?)
    }

    /// Listens at the name `addr`.
    pub fn bind_addr(addr: &SocketAddr) -> io::Result<UnixListener> {
        let s = new_socket(SOCK_STREAM)?;
        cvt(posix::bind(s.fd(), addr.as_bytes()))?;
        cvt(posix::listen(s.fd(), SOMAXCONN))?;
        Ok(UnixListener(s))
    }

    /// Waits for a connection; the stream and the name of who connected.
    pub fn accept(&self) -> io::Result<(UnixStream, SocketAddr)> {
        let mut fd = -1;
        let addr = SocketAddr::read(|b| {
            let (new, len) = posix::accept4(self.0.fd(), Some(b), SOCK_CLOEXEC)?;
            fd = new;
            Ok(len)
        })?;
        // SAFETY: a new descriptor, owned by nobody else.
        Ok((UnixStream(unsafe { Socket::from_raw_fd(fd) }), addr))
    }

    /// The connections, one after the other, for ever.
    pub fn incoming(&self) -> Incoming<'_> {
        Incoming { listener: self }
    }
}

impl<'a> IntoIterator for &'a UnixListener {
    type Item = io::Result<UnixStream>;
    type IntoIter = Incoming<'a>;

    fn into_iter(self) -> Incoming<'a> {
        self.incoming()
    }
}

/// The connections of a `UnixListener`.
#[derive(Debug)]
pub struct Incoming<'a> {
    listener: &'a UnixListener,
}

impl iter::Iterator for Incoming<'_> {
    type Item = io::Result<UnixStream>;

    fn next(&mut self) -> Option<io::Result<UnixStream>> {
        Some(self.listener.accept().map(|s| s.0))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (usize::MAX, None)
    }
}

/// A socket of datagrams: messages that arrive whole and in order.
pub struct UnixDatagram(Socket);

impl UnixDatagram {
    /// A socket with the name `path`, where it makes the file.
    pub fn bind<P: AsRef<Path>>(path: P) -> io::Result<UnixDatagram> {
        UnixDatagram::bind_addr(&SocketAddr::from_pathname(path)?)
    }

    /// A socket with the name `addr`.
    pub fn bind_addr(addr: &SocketAddr) -> io::Result<UnixDatagram> {
        let s = UnixDatagram::unbound()?;
        cvt(posix::bind(s.0.fd(), addr.as_bytes()))?;
        Ok(s)
    }

    /// A socket with an abstract name that the system chooses.
    pub fn bind_any() -> io::Result<UnixDatagram> {
        UnixDatagram::bind_addr(&SocketAddr::with_name(&[]))
    }

    /// A socket with no name.
    pub fn unbound() -> io::Result<UnixDatagram> {
        new_socket(SOCK_DGRAM).map(UnixDatagram)
    }

    /// Two sockets connected to each other.
    pub fn pair() -> io::Result<(UnixDatagram, UnixDatagram)> {
        new_pair(SOCK_DGRAM).map(|(a, b)| (UnixDatagram(a), UnixDatagram(b)))
    }

    /// Makes `path` where `send` sends to, and the only one it receives
    /// from.
    pub fn connect<P: AsRef<Path>>(&self, path: P) -> io::Result<()> {
        self.connect_addr(&SocketAddr::from_pathname(path)?)
    }

    /// As `connect`, for the name `addr`.
    pub fn connect_addr(&self, addr: &SocketAddr) -> io::Result<()> {
        cvt(posix::connect(self.0.fd(), addr.as_bytes()))
    }

    /// Receives a message, cut to the buffer; its length.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.recv_with_flags(buf, 0)
    }

    /// Receives a message with its control messages; its length and whether
    /// it was cut.
    pub fn recv_vectored_with_ancillary(
        &self,
        bufs: &mut [IoSliceMut<'_>],
        ancillary: &mut SocketAncillary<'_>,
    ) -> io::Result<(usize, bool)> {
        recv_with(&self.0, bufs, ancillary).map(|r| (r.0, r.1))
    }

    /// As `recv_vectored_with_ancillary`, with the name of the sender.
    pub fn recv_vectored_with_ancillary_from(
        &self,
        bufs: &mut [IoSliceMut<'_>],
        ancillary: &mut SocketAncillary<'_>,
    ) -> io::Result<(usize, bool, SocketAddr)> {
        recv_with(&self.0, bufs, ancillary)
    }

    /// Sends a message with control messages to the socket bound to `path`.
    pub fn send_vectored_with_ancillary_to<P: AsRef<Path>>(
        &self,
        bufs: &[IoSlice<'_>],
        ancillary: &mut SocketAncillary<'_>,
        path: P,
    ) -> io::Result<usize> {
        send_with(&self.0, bufs, ancillary, Some(&SocketAddr::from_pathname(path)?))
    }

    /// Receives a message, and the name of its sender.
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut n = 0;
        let addr = SocketAddr::read(|b| {
            let (len, alen) = posix::recvfrom(self.0.fd(), buf, 0, Some(b))?;
            n = len;
            Ok(alen)
        })?;
        Ok((n, addr))
    }

    /// Sends a message to the one it is connected to.
    pub fn send(&self, buf: &[u8]) -> io::Result<usize> {
        self.0.send(buf)
    }

    /// Sends a message to the socket bound to `path`.
    pub fn send_to<P: AsRef<Path>>(&self, buf: &[u8], path: P) -> io::Result<usize> {
        self.send_to_addr(buf, &SocketAddr::from_pathname(path)?)
    }

    /// Sends a message to the socket with the name `addr`.
    pub fn send_to_addr(&self, buf: &[u8], addr: &SocketAddr) -> io::Result<usize> {
        cvt(posix::sendto(self.0.fd(), buf, MSG_NOSIGNAL, Some(addr.as_bytes())))
    }
}
