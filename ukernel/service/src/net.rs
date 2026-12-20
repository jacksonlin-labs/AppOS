//! AF_UNIX SOCK_SEQPACKET wrapper: one datagram per call, SCM_RIGHTS on receive.

use appos_proto::Msg;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

pub struct Sock(OwnedFd);

impl From<OwnedFd> for Sock {
    fn from(fd: OwnedFd) -> Sock {
        Sock(fd)
    }
}

/// What `Sock::wait` found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ready {
    /// A datagram or EOF is waiting on the socket.
    Sock,
    /// The extra fd became readable.
    Extra,
    Timeout,
}

fn check(r: isize) -> io::Result<usize> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r as usize)
    }
}

/// Retry a call the kernel cut short: service threads have no signal handlers,
/// but a debugger or a stop can still end a wait early.
fn retry(mut call: impl FnMut() -> isize) -> io::Result<usize> {
    loop {
        match check(call()) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

impl Sock {
    pub fn raw(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    pub fn send(&self, msg: &Msg) -> io::Result<()> {
        self.send_bytes(&msg.encode())
    }

    pub fn send_bytes(&self, bytes: &[u8]) -> io::Result<()> {
        let n = retry(|| unsafe {
            libc::send(self.raw(), bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL)
        })?;
        if n == bytes.len() {
            Ok(())
        } else {
            Err(io::Error::from(io::ErrorKind::WriteZero))
        }
    }

    /// One datagram and one fd for the peer to receive.
    pub fn send_with_fd(&self, msg: &Msg, fd: RawFd) -> io::Result<()> {
        let bytes = msg.encode();
        let mut iov = libc::iovec { iov_base: bytes.as_ptr() as *mut _, iov_len: bytes.len() };
        let mut control = [0u64; 4];
        // msghdr has private padding on some targets, so it starts zeroed.
        let mut header: libc::msghdr = unsafe { mem::zeroed() };
        header.msg_iov = &mut iov;
        header.msg_iovlen = 1;
        header.msg_control = control.as_mut_ptr().cast();
        header.msg_controllen = unsafe { libc::CMSG_SPACE(4) } as _;
        // The buffer above holds one header and one int, which is what SPACE(4) said.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&header);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(4) as _;
            ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd);
        }
        let n = retry(|| unsafe { libc::sendmsg(self.raw(), &header, libc::MSG_NOSIGNAL) })?;
        if n == bytes.len() {
            Ok(())
        } else {
            Err(io::Error::from(io::ErrorKind::WriteZero))
        }
    }

    /// Bytes that fit now, on a stream socket. A full socket is `Ok(0)`.
    pub fn try_send(&self, bytes: &[u8]) -> io::Result<usize> {
        let flags = libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT;
        match retry(|| unsafe { libc::send(self.raw(), bytes.as_ptr().cast(), bytes.len(), flags) }) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(0),
            other => other,
        }
    }

    /// What is there now: `None` if nothing is, `Some(0)` at EOF.
    pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let flags = libc::MSG_DONTWAIT;
        match retry(|| unsafe { libc::recv(self.raw(), buf.as_mut_ptr().cast(), buf.len(), flags) }) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
            Ok(n) => Ok(Some(n)),
        }
    }

    pub fn shutdown_write(&self) -> io::Result<()> {
        check(unsafe { libc::shutdown(self.raw(), libc::SHUT_WR) } as isize).map(|_| ())
    }

    /// One datagram. `Ok(0)` is EOF: the protocol never sends an empty one.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        retry(|| unsafe { libc::recv(self.raw(), buf.as_mut_ptr().cast(), buf.len(), 0) })
    }

    /// One datagram and the one fd it may carry. Any extra fds are closed.
    pub fn recv_fd(&self, buf: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
        // u64 storage gives the cmsghdr its alignment.
        let mut control = [0u64; 8];
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        // msghdr has private padding on some targets, so it starts zeroed.
        let mut header: libc::msghdr = unsafe { mem::zeroed() };
        header.msg_iov = &mut iov;
        header.msg_iovlen = 1;
        header.msg_control = control.as_mut_ptr().cast();
        header.msg_controllen = mem::size_of_val(&control) as _;
        let n = retry(|| unsafe {
            libc::recvmsg(self.raw(), &mut header, libc::MSG_CMSG_CLOEXEC)
        })?;
        let mut first = None;
        // The kernel wrote these headers; the walk stays inside msg_controllen.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&header);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let base = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                    let bytes = (*cmsg).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                    for i in 0..bytes / mem::size_of::<RawFd>() {
                        let fd = OwnedFd::from_raw_fd(ptr::read_unaligned(base.add(i)));
                        if first.is_none() {
                            first = Some(fd);
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&header, cmsg);
            }
        }
        Ok((n, first))
    }

    /// Wait until the socket or `extra` is readable, for at most `timeout_ms`
    /// (negative: no limit). The socket wins a tie, so a cancel is never missed.
    pub fn wait(&self, extra: Option<RawFd>, timeout_ms: i32) -> io::Result<Ready> {
        let mut fds = [
            libc::pollfd { fd: self.raw(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: extra.unwrap_or(-1), events: libc::POLLIN, revents: 0 },
        ];
        let n = retry(|| unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) as isize })?;
        if n == 0 {
            Ok(Ready::Timeout)
        } else if fds[0].revents != 0 {
            Ok(Ready::Sock)
        } else {
            Ok(Ready::Extra)
        }
    }
}

#[cfg(test)]
pub fn pair() -> (Sock, Sock) {
    let mut fds = [0; 2];
    let r = unsafe {
        libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr())
    };
    assert_eq!(r, 0);
    unsafe { (Sock(OwnedFd::from_raw_fd(fds[0])), Sock(OwnedFd::from_raw_fd(fds[1]))) }
}

#[cfg(test)]
pub fn send_with_fd(sock: &Sock, msg: &Msg, fd: RawFd) {
    sock.send_with_fd(msg, fd).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use appos_proto::{KIND_CANCEL, MSG_SIZE};

    #[test]
    fn datagrams_stay_whole_and_eof_reads_as_zero() {
        let (a, b) = pair();
        let msg = Msg::new(KIND_CANCEL);
        a.send(&msg).unwrap();
        a.send_bytes(b"xy").unwrap();
        let mut buf = [0u8; MSG_SIZE + 8];
        assert_eq!(b.recv(&mut buf).unwrap(), MSG_SIZE);
        assert_eq!(Msg::decode(&buf[..MSG_SIZE]).unwrap(), msg);
        assert_eq!(b.recv(&mut buf).unwrap(), 2);
        drop(a);
        assert_eq!(b.recv(&mut buf).unwrap(), 0);
    }

    #[test]
    fn fd_arrives_usable() {
        let (a, b) = pair();
        let (c, d) = pair();
        send_with_fd(&a, &Msg::new(KIND_CANCEL), c.raw());
        drop(c);
        let mut buf = [0u8; MSG_SIZE];
        let (n, fd) = b.recv_fd(&mut buf).unwrap();
        assert_eq!(n, MSG_SIZE);
        let c = Sock::from(fd.expect("fd"));
        c.send_bytes(b"hi").unwrap();
        assert_eq!(d.recv(&mut buf).unwrap(), 2);
    }

    #[test]
    fn wait_reports_the_socket_before_the_extra_fd() {
        let (a, b) = pair();
        let (c, d) = pair();
        assert_eq!(b.wait(Some(d.raw()), 0).unwrap(), Ready::Timeout);
        c.send_bytes(b"x").unwrap();
        assert_eq!(b.wait(Some(d.raw()), 0).unwrap(), Ready::Extra);
        a.send_bytes(b"x").unwrap();
        assert_eq!(b.wait(Some(d.raw()), 0).unwrap(), Ready::Sock);
    }
}
