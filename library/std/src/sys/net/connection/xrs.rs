//! Sockets of xrs: descriptors of FS on the sockets of the network server
//! INET (TCP and UDP, IPv4 and IPv6), through `xrs_rt::posix`.
//!
//! Host names are looked up in `/etc/hosts` first (`localhost` without
//! one), then with DNS through INET (`posix::resolve`).
//!
//! `std::os::xrs::net` builds the sockets of AF_UNIX on `Socket` too.

use xrs_rt::abi::socket::*;
use xrs_rt::abi::{EAGAIN, EINVAL};
use xrs_rt::posix;

use super::each_addr;
use crate::io::{self, BorrowedCursor, IoSlice, IoSliceMut};
use crate::net::{
    Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs,
};
use crate::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, RawFd};
use crate::sys::fd::FileDesc;
use crate::sys::{AsInner, FromInner, IntoInner, cvt, unsupported};
use crate::time::Duration;
use crate::{fmt, mem};

/// A socket address as xrs takes it: a `SockaddrIn` or `SockaddrIn6`.
struct RawAddr {
    bytes: [u8; SOCKADDR_IN6_LEN],
    len: usize,
}

impl RawAddr {
    fn new(addr: &SocketAddr) -> RawAddr {
        let mut bytes = [0u8; SOCKADDR_IN6_LEN];
        let len = match addr {
            SocketAddr::V4(a) => {
                bytes[..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
                bytes[2..4].copy_from_slice(&a.port().to_be_bytes());
                bytes[4..8].copy_from_slice(&a.ip().octets());
                SOCKADDR_IN_LEN
            }
            SocketAddr::V6(a) => {
                bytes[..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
                bytes[2..4].copy_from_slice(&a.port().to_be_bytes());
                bytes[4..8].copy_from_slice(&a.flowinfo().to_ne_bytes());
                bytes[8..24].copy_from_slice(&a.ip().octets());
                bytes[24..28].copy_from_slice(&a.scope_id().to_ne_bytes());
                SOCKADDR_IN6_LEN
            }
        };
        RawAddr { bytes, len }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Reads a socket address written by xrs (`len` bytes of it).
fn from_raw(b: &[u8; SOCKADDR_IN6_LEN], len: usize) -> io::Result<SocketAddr> {
    let port = u16::from_be_bytes([b[2], b[3]]);
    match u16::from_ne_bytes([b[0], b[1]]) as u64 {
        AF_INET if len >= SOCKADDR_IN_LEN => {
            let ip = Ipv4Addr::new(b[4], b[5], b[6], b[7]);
            Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        AF_INET6 if len >= SOCKADDR_IN6_LEN => {
            let flow = u32::from_ne_bytes([b[4], b[5], b[6], b[7]]);
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&b[8..24]);
            let scope = u32::from_ne_bytes([b[24], b[25], b[26], b[27]]);
            Ok(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(ip), port, flow, scope)))
        }
        _ => Err(io::const_error!(io::ErrorKind::InvalidInput, "invalid socket address")),
    }
}

fn family(addr: &SocketAddr) -> u64 {
    match addr {
        SocketAddr::V4(..) => AF_INET,
        SocketAddr::V6(..) => AF_INET6,
    }
}

/// A socket: a descriptor of FS.
pub struct Socket(FileDesc);

impl Socket {
    fn new(addr: &SocketAddr, ty: u64) -> io::Result<Socket> {
        let fd = cvt(posix::socket(family(addr), ty | SOCK_CLOEXEC, 0))?;
        // SAFETY: a new descriptor, owned by nobody else.
        Ok(unsafe { Socket::from_raw_fd(fd) })
    }

    pub fn fd(&self) -> i32 {
        self.0.as_raw_fd()
    }

    pub fn setopt<T: Copy>(&self, level: u64, name: u64, value: T) -> io::Result<()> {
        // SAFETY: the bytes of a plain value.
        let b = unsafe {
            crate::slice::from_raw_parts(&value as *const T as *const u8, mem::size_of::<T>())
        };
        cvt(posix::setsockopt(self.fd(), level, name, b))
    }

    pub fn getopt<T: Copy + Default>(&self, level: u64, name: u64) -> io::Result<T> {
        let mut value = T::default();
        // SAFETY: the bytes of a plain value, borrowed mutably.
        let b = unsafe {
            crate::slice::from_raw_parts_mut(&mut value as *mut T as *mut u8, mem::size_of::<T>())
        };
        cvt(posix::getsockopt(self.fd(), level, name, b))?;
        Ok(value)
    }

    fn set_flag(&self, level: u64, name: u64, on: bool) -> io::Result<()> {
        self.setopt(level, name, on as i32)
    }

    fn flag(&self, level: u64, name: u64) -> io::Result<bool> {
        self.getopt::<i32>(level, name).map(|v| v != 0)
    }

    pub fn set_timeout(&self, timeout: Option<Duration>, name: u64) -> io::Result<()> {
        let tv = match timeout {
            Some(d) if d.is_zero() => {
                return Err(io::const_error!(
                    io::ErrorKind::InvalidInput,
                    "cannot set a 0 duration timeout",
                ));
            }
            Some(d) => {
                let sec = d.as_secs().min(i64::MAX as u64) as i64;
                // At least a microsecond: 0 would mean no timeout.
                let usec = if sec == 0 { d.subsec_micros().max(1) } else { d.subsec_micros() };
                Timeval { tv_sec: sec, tv_usec: usec as i64 }
            }
            None => Timeval { tv_sec: 0, tv_usec: 0 },
        };
        self.setopt(SOL_SOCKET, name, tv)
    }

    pub fn timeout(&self, name: u64) -> io::Result<Option<Duration>> {
        let tv: Timeval = self.getopt(SOL_SOCKET, name)?;
        if tv.tv_sec == 0 && tv.tv_usec == 0 {
            Ok(None)
        } else {
            Ok(Some(Duration::new(tv.tv_sec as u64, (tv.tv_usec * 1000) as u32)))
        }
    }

    fn connect(&self, addr: &SocketAddr) -> io::Result<()> {
        cvt(posix::connect(self.fd(), RawAddr::new(addr).as_bytes()))
    }

    fn connect_timeout(&self, addr: &SocketAddr, timeout: Duration) -> io::Result<()> {
        if timeout.is_zero() {
            return Err(io::const_error!(
                io::ErrorKind::InvalidInput,
                "cannot set a 0 duration timeout",
            ));
        }
        // INET gives a connect SO_SNDTIMEO as its deadline.
        self.set_timeout(Some(timeout), SO_SNDTIMEO)?;
        let r = self.connect(addr);
        self.set_timeout(None, SO_SNDTIMEO)?;
        match r {
            Err(e) if e.raw_os_error() == Some(-EAGAIN) => {
                Err(io::Error::from(io::ErrorKind::TimedOut))
            }
            r => r,
        }
    }

    fn accept(&self) -> io::Result<(Socket, SocketAddr)> {
        let mut b = [0u8; SOCKADDR_IN6_LEN];
        let (fd, len) = cvt(posix::accept4(self.fd(), Some(&mut b[..]), SOCK_CLOEXEC))?;
        // SAFETY: a new descriptor, owned by nobody else.
        let s = unsafe { Socket::from_raw_fd(fd) };
        Ok((s, from_raw(&b, len)?))
    }

    pub fn recv_with_flags(&self, buf: &mut [u8], flags: u64) -> io::Result<usize> {
        cvt(posix::recvfrom(self.fd(), buf, flags, None)).map(|(n, _)| n)
    }

    fn recv_from_with_flags(&self, buf: &mut [u8], flags: u64) -> io::Result<(usize, SocketAddr)> {
        let mut b = [0u8; SOCKADDR_IN6_LEN];
        let (n, len) = cvt(posix::recvfrom(self.fd(), buf, flags, Some(&mut b[..])))?;
        Ok((n, from_raw(&b, len)?))
    }

    pub fn send(&self, buf: &[u8]) -> io::Result<usize> {
        // EPIPE rather than SIGPIPE, as std does on Unix.
        cvt(posix::sendto(self.fd(), buf, MSG_NOSIGNAL, None))
    }

    fn name(&self, peer: bool) -> io::Result<SocketAddr> {
        let mut b = [0u8; SOCKADDR_IN6_LEN];
        let len = if peer {
            cvt(posix::getpeername(self.fd(), &mut b))?
        } else {
            cvt(posix::getsockname(self.fd(), &mut b))?
        };
        from_raw(&b, len)
    }

    pub fn duplicate(&self) -> io::Result<Socket> {
        self.0.duplicate().map(Socket)
    }

    pub fn set_nonblocking(&self, on: bool) -> io::Result<()> {
        let mut v = on as i32;
        cvt(posix::ioctl(self.fd(), FIONBIO, (&raw mut v).addr() as u64)).map(drop)
    }

    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        let e: i32 = self.getopt(SOL_SOCKET, SO_ERROR)?;
        Ok(if e == 0 { None } else { Some(io::Error::from_raw_os_error(e)) })
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        let how = match how {
            Shutdown::Read => SHUT_RD,
            Shutdown::Write => SHUT_WR,
            Shutdown::Both => SHUT_RDWR,
        };
        cvt(posix::shutdown(self.fd(), how))
    }

    fn set_ttl(&self, ttl: u32) -> io::Result<()> {
        if ttl == 0 || ttl > 255 {
            return Err(io::Error::from_raw_os_error(-EINVAL));
        }
        self.setopt(IPPROTO_IP, IP_TTL, ttl as i32)
    }

    fn ttl(&self) -> io::Result<u32> {
        self.getopt::<i32>(IPPROTO_IP, IP_TTL).map(|v| v as u32)
    }

    fn set_hop_limit_v6(&self, limit: u8) -> io::Result<()> {
        if limit == 0 {
            return Err(io::Error::from_raw_os_error(-EINVAL));
        }
        self.setopt(IPPROTO_IPV6, IPV6_UNICAST_HOPS, limit as i32)
    }

    fn hop_limit_v6(&self) -> io::Result<u8> {
        self.getopt::<i32>(IPPROTO_IPV6, IPV6_UNICAST_HOPS).map(|v| v as u8)
    }
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Socket").field(&self.fd()).finish()
    }
}

impl AsInner<FileDesc> for Socket {
    #[inline]
    fn as_inner(&self) -> &FileDesc {
        &self.0
    }
}

impl IntoInner<FileDesc> for Socket {
    fn into_inner(self) -> FileDesc {
        self.0
    }
}

impl FromInner<FileDesc> for Socket {
    fn from_inner(fd: FileDesc) -> Socket {
        Socket(fd)
    }
}

impl AsFd for Socket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl AsRawFd for Socket {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl IntoRawFd for Socket {
    fn into_raw_fd(self) -> RawFd {
        self.0.into_raw_fd()
    }
}

impl FromRawFd for Socket {
    unsafe fn from_raw_fd(fd: RawFd) -> Socket {
        // SAFETY: the caller owns `fd`.
        Socket(unsafe { FileDesc::from_raw_fd(fd) })
    }
}

/// A TCP connection.
pub struct TcpStream {
    inner: Socket,
}

impl TcpStream {
    pub fn socket(&self) -> &Socket {
        &self.inner
    }

    pub fn into_socket(self) -> Socket {
        self.inner
    }

    pub fn connect<A: ToSocketAddrs>(addr: A) -> io::Result<TcpStream> {
        return each_addr(addr, inner);

        fn inner(addr: &SocketAddr) -> io::Result<TcpStream> {
            let s = Socket::new(addr, SOCK_STREAM)?;
            s.connect(addr)?;
            Ok(TcpStream { inner: s })
        }
    }

    pub fn connect_timeout(addr: &SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
        let s = Socket::new(addr, SOCK_STREAM)?;
        s.connect_timeout(addr, timeout)?;
        Ok(TcpStream { inner: s })
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_timeout(timeout, SO_RCVTIMEO)
    }

    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_timeout(timeout, SO_SNDTIMEO)
    }

    pub fn read_timeout(&self) -> io::Result<Option<Duration>> {
        self.inner.timeout(SO_RCVTIMEO)
    }

    pub fn write_timeout(&self) -> io::Result<Option<Duration>> {
        self.inner.timeout(SO_SNDTIMEO)
    }

    pub fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.recv_with_flags(buf, MSG_PEEK)
    }

    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.0.read(buf)
    }

    pub fn read_buf(&self, cursor: BorrowedCursor<'_, u8>) -> io::Result<()> {
        io::default_read_buf(|buf| self.read(buf), cursor)
    }

    pub fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        io::default_read_vectored(|buf| self.read(buf), bufs)
    }

    pub fn is_read_vectored(&self) -> bool {
        false
    }

    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        self.inner.send(buf)
    }

    pub fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        io::default_write_vectored(|buf| self.write(buf), bufs)
    }

    pub fn is_write_vectored(&self) -> bool {
        false
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.name(true)
    }

    pub fn socket_addr(&self) -> io::Result<SocketAddr> {
        self.inner.name(false)
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.inner.shutdown(how)
    }

    pub fn duplicate(&self) -> io::Result<TcpStream> {
        self.inner.duplicate().map(|inner| TcpStream { inner })
    }

    pub fn set_linger(&self, linger: Option<Duration>) -> io::Result<()> {
        let l = Linger {
            l_onoff: linger.is_some() as i32,
            l_linger: linger.map_or(0, |d| d.as_secs().min(i32::MAX as u64) as i32),
        };
        self.inner.setopt(SOL_SOCKET, SO_LINGER, l)
    }

    pub fn linger(&self) -> io::Result<Option<Duration>> {
        let l: Linger = self.inner.getopt(SOL_SOCKET, SO_LINGER)?;
        Ok((l.l_onoff != 0).then(|| Duration::from_secs(l.l_linger as u64)))
    }

    pub fn set_keepalive(&self, on: bool) -> io::Result<()> {
        self.inner.set_flag(SOL_SOCKET, SO_KEEPALIVE, on)
    }

    pub fn keepalive(&self) -> io::Result<bool> {
        self.inner.flag(SOL_SOCKET, SO_KEEPALIVE)
    }

    pub fn set_nodelay(&self, on: bool) -> io::Result<()> {
        self.inner.set_flag(IPPROTO_TCP, TCP_NODELAY, on)
    }

    pub fn nodelay(&self) -> io::Result<bool> {
        self.inner.flag(IPPROTO_TCP, TCP_NODELAY)
    }

    pub fn set_ttl(&self, ttl: u32) -> io::Result<()> {
        self.inner.set_ttl(ttl)
    }

    pub fn ttl(&self) -> io::Result<u32> {
        self.inner.ttl()
    }

    pub fn set_hop_limit_v6(&self, limit: u8) -> io::Result<()> {
        self.inner.set_hop_limit_v6(limit)
    }

    pub fn hop_limit_v6(&self) -> io::Result<u8> {
        self.inner.hop_limit_v6()
    }

    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        self.inner.take_error()
    }

    pub fn set_nonblocking(&self, on: bool) -> io::Result<()> {
        self.inner.set_nonblocking(on)
    }
}

impl fmt::Debug for TcpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("TcpStream");
        if let Ok(a) = self.socket_addr() {
            d.field("addr", &a);
        }
        if let Ok(p) = self.peer_addr() {
            d.field("peer", &p);
        }
        d.field("fd", &self.inner.fd()).finish()
    }
}

/// A listening TCP socket.
pub struct TcpListener {
    inner: Socket,
}

impl TcpListener {
    pub fn socket(&self) -> &Socket {
        &self.inner
    }

    pub fn into_socket(self) -> Socket {
        self.inner
    }

    pub fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<TcpListener> {
        return each_addr(addr, inner);

        fn inner(addr: &SocketAddr) -> io::Result<TcpListener> {
            let s = Socket::new(addr, SOCK_STREAM)?;
            // As on Unix: the port of old connections may be bound again
            // at once.
            s.set_flag(SOL_SOCKET, SO_REUSEADDR, true)?;
            cvt(posix::bind(s.fd(), RawAddr::new(addr).as_bytes()))?;
            cvt(posix::listen(s.fd(), SOMAXCONN))?;
            Ok(TcpListener { inner: s })
        }
    }

    pub fn socket_addr(&self) -> io::Result<SocketAddr> {
        self.inner.name(false)
    }

    pub fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let (s, a) = self.inner.accept()?;
        Ok((TcpStream { inner: s }, a))
    }

    pub fn duplicate(&self) -> io::Result<TcpListener> {
        self.inner.duplicate().map(|inner| TcpListener { inner })
    }

    pub fn set_ttl(&self, ttl: u32) -> io::Result<()> {
        self.inner.set_ttl(ttl)
    }

    pub fn ttl(&self) -> io::Result<u32> {
        self.inner.ttl()
    }

    pub fn set_hop_limit_v6(&self, limit: u8) -> io::Result<()> {
        self.inner.set_hop_limit_v6(limit)
    }

    pub fn hop_limit_v6(&self) -> io::Result<u8> {
        self.inner.hop_limit_v6()
    }

    pub fn set_only_v6(&self, on: bool) -> io::Result<()> {
        self.inner.set_flag(IPPROTO_IPV6, IPV6_V6ONLY, on)
    }

    pub fn only_v6(&self) -> io::Result<bool> {
        self.inner.flag(IPPROTO_IPV6, IPV6_V6ONLY)
    }

    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        self.inner.take_error()
    }

    pub fn set_nonblocking(&self, on: bool) -> io::Result<()> {
        self.inner.set_nonblocking(on)
    }
}

impl fmt::Debug for TcpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("TcpListener");
        if let Ok(a) = self.socket_addr() {
            d.field("addr", &a);
        }
        d.field("fd", &self.inner.fd()).finish()
    }
}

/// A UDP socket.
pub struct UdpSocket {
    inner: Socket,
}

impl UdpSocket {
    pub fn socket(&self) -> &Socket {
        &self.inner
    }

    pub fn into_socket(self) -> Socket {
        self.inner
    }

    pub fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<UdpSocket> {
        return each_addr(addr, inner);

        fn inner(addr: &SocketAddr) -> io::Result<UdpSocket> {
            let s = Socket::new(addr, SOCK_DGRAM)?;
            cvt(posix::bind(s.fd(), RawAddr::new(addr).as_bytes()))?;
            Ok(UdpSocket { inner: s })
        }
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.name(true)
    }

    pub fn socket_addr(&self) -> io::Result<SocketAddr> {
        self.inner.name(false)
    }

    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from_with_flags(buf, 0)
    }

    pub fn peek_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from_with_flags(buf, MSG_PEEK)
    }

    pub fn send_to(&self, buf: &[u8], dst: &SocketAddr) -> io::Result<usize> {
        let a = RawAddr::new(dst);
        cvt(posix::sendto(self.inner.fd(), buf, MSG_NOSIGNAL, Some(a.as_bytes())))
    }

    pub fn duplicate(&self) -> io::Result<UdpSocket> {
        self.inner.duplicate().map(|inner| UdpSocket { inner })
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_timeout(timeout, SO_RCVTIMEO)
    }

    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_timeout(timeout, SO_SNDTIMEO)
    }

    pub fn read_timeout(&self) -> io::Result<Option<Duration>> {
        self.inner.timeout(SO_RCVTIMEO)
    }

    pub fn write_timeout(&self) -> io::Result<Option<Duration>> {
        self.inner.timeout(SO_SNDTIMEO)
    }

    pub fn set_broadcast(&self, on: bool) -> io::Result<()> {
        self.inner.set_flag(SOL_SOCKET, SO_BROADCAST, on)
    }

    pub fn broadcast(&self) -> io::Result<bool> {
        self.inner.flag(SOL_SOCKET, SO_BROADCAST)
    }

    // INET has no multicast.

    pub fn set_multicast_loop_v4(&self, _: bool) -> io::Result<()> {
        unsupported()
    }

    pub fn multicast_loop_v4(&self) -> io::Result<bool> {
        unsupported()
    }

    pub fn set_multicast_ttl_v4(&self, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn multicast_ttl_v4(&self) -> io::Result<u32> {
        unsupported()
    }

    pub fn set_multicast_loop_v6(&self, _: bool) -> io::Result<()> {
        unsupported()
    }

    pub fn multicast_loop_v6(&self) -> io::Result<bool> {
        unsupported()
    }

    pub fn join_multicast_v4(&self, _: &Ipv4Addr, _: &Ipv4Addr) -> io::Result<()> {
        unsupported()
    }

    pub fn join_multicast_v6(&self, _: &Ipv6Addr, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn leave_multicast_v4(&self, _: &Ipv4Addr, _: &Ipv4Addr) -> io::Result<()> {
        unsupported()
    }

    pub fn leave_multicast_v6(&self, _: &Ipv6Addr, _: u32) -> io::Result<()> {
        unsupported()
    }

    pub fn set_ttl(&self, ttl: u32) -> io::Result<()> {
        self.inner.set_ttl(ttl)
    }

    pub fn ttl(&self) -> io::Result<u32> {
        self.inner.ttl()
    }

    pub fn set_hop_limit_v6(&self, limit: u8) -> io::Result<()> {
        self.inner.set_hop_limit_v6(limit)
    }

    pub fn hop_limit_v6(&self) -> io::Result<u8> {
        self.inner.hop_limit_v6()
    }

    pub fn set_multicast_hop_limit_v6(&self, _: u8) -> io::Result<()> {
        unsupported()
    }

    pub fn multicast_hop_limit_v6(&self) -> io::Result<u8> {
        unsupported()
    }

    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        self.inner.take_error()
    }

    pub fn set_nonblocking(&self, on: bool) -> io::Result<()> {
        self.inner.set_nonblocking(on)
    }

    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.recv_with_flags(buf, 0)
    }

    pub fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.recv_with_flags(buf, MSG_PEEK)
    }

    pub fn send(&self, buf: &[u8]) -> io::Result<usize> {
        self.inner.send(buf)
    }

    pub fn connect<A: ToSocketAddrs>(&self, addr: A) -> io::Result<()> {
        each_addr(addr, |addr| self.inner.connect(addr))
    }
}

impl fmt::Debug for UdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("UdpSocket");
        if let Ok(a) = self.socket_addr() {
            d.field("addr", &a);
        }
        d.field("fd", &self.inner.fd()).finish()
    }
}

impl AsInner<Socket> for TcpStream {
    #[inline]
    fn as_inner(&self) -> &Socket {
        &self.inner
    }
}

impl FromInner<Socket> for TcpStream {
    fn from_inner(inner: Socket) -> TcpStream {
        TcpStream { inner }
    }
}

impl IntoInner<Socket> for TcpStream {
    fn into_inner(self) -> Socket {
        self.inner
    }
}

impl AsInner<Socket> for TcpListener {
    #[inline]
    fn as_inner(&self) -> &Socket {
        &self.inner
    }
}

impl FromInner<Socket> for TcpListener {
    fn from_inner(inner: Socket) -> TcpListener {
        TcpListener { inner }
    }
}

impl IntoInner<Socket> for TcpListener {
    fn into_inner(self) -> Socket {
        self.inner
    }
}

impl AsInner<Socket> for UdpSocket {
    #[inline]
    fn as_inner(&self) -> &Socket {
        &self.inner
    }
}

impl FromInner<Socket> for UdpSocket {
    fn from_inner(inner: Socket) -> UdpSocket {
        UdpSocket { inner }
    }
}

impl IntoInner<Socket> for UdpSocket {
    fn into_inner(self) -> Socket {
        self.inner
    }
}

/// The addresses of a host name.
pub struct LookupHost {
    addrs: crate::vec::IntoIter<SocketAddr>,
}

impl Iterator for LookupHost {
    type Item = SocketAddr;
    fn next(&mut self) -> Option<SocketAddr> {
        self.addrs.next()
    }
}

/// The addresses `/etc/hosts` gives `host`, in its order.
fn from_hosts_file(host: &str) -> Option<Vec<crate::net::IpAddr>> {
    let text = crate::fs::read_to_string("/etc/hosts").ok()?;
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut words = line.split_ascii_whitespace();
        let Some(ip) = words.next().and_then(|w| w.parse::<crate::net::IpAddr>().ok()) else {
            continue;
        };
        if words.any(|name| name.eq_ignore_ascii_case(host)) && !found.contains(&ip) {
            found.push(ip);
        }
    }
    Some(found)
}

pub fn lookup_host(host: &str, port: u16) -> io::Result<LookupHost> {
    use crate::net::IpAddr;
    let name = host.strip_suffix('.').unwrap_or(host);
    let mut ips: Vec<IpAddr> = match from_hosts_file(name) {
        Some(found) => found,
        None => Vec::new(),
    };
    // Without /etc/hosts (or a line for it), localhost is still this
    // machine.
    if ips.is_empty() && name.eq_ignore_ascii_case("localhost") {
        ips = vec![IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)];
    }
    if ips.is_empty() {
        use xrs_rt::abi::inet::{RESOLVE_MAX, RESOLVE_V4, RESOLVE_V6};
        let mut out = [[0u8; 16]; 2 * RESOLVE_MAX];
        let n = match posix::resolve(name.as_bytes(), RESOLVE_V4 | RESOLVE_V6, &mut out) {
            Ok(n) => n,
            Err(e) if e == xrs_rt::abi::ENOENT => {
                return Err(io::const_error!(
                    io::ErrorKind::NotFound,
                    "failed to lookup address information: name not found",
                ));
            }
            Err(e) => return Err(crate::sys::error(e)),
        };
        for a in &out[..n] {
            let v6 = Ipv6Addr::from(*a);
            ips.push(match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            });
        }
    }
    let addrs: Vec<SocketAddr> = ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
    Ok(LookupHost { addrs: addrs.into_iter() })
}
