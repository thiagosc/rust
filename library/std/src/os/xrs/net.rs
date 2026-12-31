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
