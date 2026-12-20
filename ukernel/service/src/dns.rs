//! M7-05 (docs/12 §5.4, §4.3): the guest's DNS server, the virtual address 10.0.2.3:53,
//! answered by the host's system resolver.
//!
//! The guest's resolver (netd's, or anyone's) sends its queries to 10.0.2.3 over UDP or TCP
//! as to any server. They never reach a network: the stand-in's datagrams to 10.0.2.3:53 come
//! here from the relay (relay.rs, `outbound`), and a TCP connection to it is joined to a
//! stream served here (netns.rs, `connect_stream_dns`). Each query goes to the shell App as
//! the control channel's `dns-query` (ctl.rs, `Hub::resolve`); the App asks
//! `DnsResolver.rawQuery()` on the phone's default network and answers with `dns-answer`.
//! So the guest resolves exactly as an App on the phone does: Private DNS (strict too), a VPN
//! that takes DNS over, the carrier's policies, all followed, and the phone's encrypted DNS
//! is never bypassed with a query in clear. No host DNS server address ever reaches the guest.
//!
//! The service exists only while the outbound gate is open and an App is attached to answer
//! (`available`): with the gate shut, 10.0.2.3 has no route (ENETUNREACH, §4.3), and no
//! query leaves the phone, nor even reaches the App.
//!
//! Everything here comes from the guest and is untrusted: a query must pass
//! `appos_proto::dns::check_query` (header, one question, no answer records, at most one OPT
//! record, at most QUERY_MAX bytes) before it is sent on; one that does not is answered
//! FORMERR (or dropped, if it does not even look like a query). The App's answer is checked
//! too (`fit_answer`: a response, at most ANSWER_MAX bytes) and carries the query's ID; over
//! UDP one longer than the client's limit is cut to a TC answer, so the client asks again
//! over TCP, the same way. No answer within `WAIT`, an error from the App, more than
//! `INFLIGHT_MAX` queries at once, or no App: SERVFAIL. Nothing of a query or an answer is
//! logged, only counts.
//! UDP takes a query slot on the relay thread before starting a worker thread.

use appos_proto::dns as wire;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// The guest's DNS server (§4.3: a virtual service).
pub const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);
/// Queries waiting for the App at once; past this, SERVFAIL at once.
const INFLIGHT_MAX: usize = 32;
/// The App gives up after TIMEOUT_MS; this side waits a little longer.
const WAIT: Duration = Duration::from_millis(wire::TIMEOUT_MS + 1500);
/// A TCP client silent this long is closed (RFC 7766 §6.2.3 leaves it to the server).
const STREAM_IDLE_MS: i32 = 30_000;
/// Threads here only wait and copy a few kilobytes.
const STACK: usize = 128 << 10;

static INFLIGHT: AtomicUsize = AtomicUsize::new(0);
static FAILED: AtomicUsize = AtomicUsize::new(0);

/// 10.0.2.3:53.
pub fn is_server(dest: SocketAddrV4) -> bool {
    *dest.ip() == SERVER && dest.port() == wire::PORT
}

/// Whether 10.0.2.3:53 answers: the outbound gate open and an App attached to ask.
pub fn available(gate_open: bool) -> bool {
    gate_open && crate::ctl::hub().attached()
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

/// One slot of `INFLIGHT_MAX`, given back on drop.
struct Slot(&'static AtomicUsize);

impl Slot {
    fn take(slots: &'static AtomicUsize) -> Option<Slot> {
        let mut now = slots.load(Ordering::Relaxed);
        loop {
            if now >= INFLIGHT_MAX {
                return None;
            }
            match slots.compare_exchange_weak(now, now + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return Some(Slot(slots)),
                Err(seen) => now = seen,
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn failed(why: &str) {
    // The first few, then every 100th: a resolver retries, and the reason is all there is.
    let n = FAILED.fetch_add(1, Ordering::Relaxed) + 1;
    if n <= 5 || n.is_multiple_of(100) {
        eprintln!("appos-kernel: dns: SERVFAIL ({why}), {n} so far");
    }
}

/// What the guest gets for `q`: an answer, SERVFAIL or FORMERR; None drops it (bytes that
/// are no query at all). Blocks while the App resolves.
pub fn answer(q: &[u8], udp: bool) -> Option<Vec<u8>> {
    answer_with(q, udp, &|q| crate::ctl::hub().resolve(q, WAIT))
}

fn answer_with(q: &[u8], udp: bool, resolve: &dyn Fn(&[u8]) -> Result<Vec<u8>, i32>) -> Option<Vec<u8>> {
    match admit_with(q, &INFLIGHT) {
        Admit::Reply(a) => Some(a),
        Admit::Drop => None,
        Admit::Ask(slot, query) => Some(resolve_with(slot, q, query, udp, resolve)),
    }
}

enum Admit {
    Reply(Vec<u8>),
    Drop,
    Ask(Slot, wire::Query),
}

fn admit_with(q: &[u8], slots: &'static AtomicUsize) -> Admit {
    let query = match wire::check_query(q) {
        Ok(query) => query,
        Err(_) => return wire::formerr(q).map_or(Admit::Drop, Admit::Reply),
    };
    let Some(slot) = Slot::take(slots) else {
        failed("too many queries at once");
        return Admit::Reply(wire::error_reply(q, &query, wire::SERVFAIL));
    };
    Admit::Ask(slot, query)
}

fn resolve_with(
    _slot: Slot,
    q: &[u8],
    query: wire::Query,
    udp: bool,
    resolve: &dyn Fn(&[u8]) -> Result<Vec<u8>, i32>,
) -> Vec<u8> {
    match resolve(q) {
        Ok(a) => match wire::fit_answer(q, &query, &a, udp) {
            Ok(fit) => fit,
            Err(bad) => {
                failed(bad.name());
                wire::error_reply(q, &query, wire::SERVFAIL)
            }
        },
        Err(e) => {
            failed(appos_proto::ctl::errno_name(e));
            wire::error_reply(q, &query, wire::SERVFAIL)
        }
    }
}

fn dup(fd: &OwnedFd) -> Option<OwnedFd> {
    // SAFETY: plain fcntl; the duplicate is owned at once.
    let raw = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw) })
}

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) {
    if std::thread::Builder::new().name(name.into()).stack_size(STACK).spawn(f).is_err() {
        eprintln!("appos-kernel: dns: cannot start a thread");
    }
}

/// UDP (relay.rs): a datagram a stand-in sent to 10.0.2.3:53 through `peer`, the socket that
/// stands for 10.0.2.3:53 to it in the port directory. Admitted on the caller's thread,
/// then resolved on a thread of its own. Replies go through `peer` to the stand-in's own
/// path, so the stand-in reads 10.0.2.3:53 as the source.
pub fn serve_datagram(q: &[u8], peer: &OwnedFd, standin: &Path) {
    let (slot, query) = match admit_with(q, &INFLIGHT) {
        Admit::Reply(a) => {
            reply_datagram(peer, standin, &a);
            return;
        }
        Admit::Drop => return,
        Admit::Ask(slot, query) => (slot, query),
    };
    let Some(peer) = dup(peer) else { return };
    let (q, standin): (Vec<u8>, PathBuf) = (q.to_vec(), standin.to_path_buf());
    spawn("dns-udp", move || {
        let a = resolve_with(slot, &q, query, true, &|q| crate::ctl::hub().resolve(q, WAIT));
        reply_datagram(&peer, &standin, &a);
    });
}

fn reply_datagram(peer: &OwnedFd, standin: &Path, a: &[u8]) {
    let Ok(to) = crate::porttable::path_addr(standin) else { return };
    // SAFETY: `a` is ours; `to` is a valid sockaddr_un of its length. A stand-in gone or
    // with a full queue loses the answer, as UDP would.
    unsafe {
        libc::sendto(peer.as_raw_fd(), a.as_ptr().cast(), a.len(), libc::MSG_DONTWAIT,
                     (&to.0 as *const libc::sockaddr_un).cast(), to.1)
    };
}

/// TCP (netns.rs): `end` is joined to a stand-in connected to 10.0.2.3:53 (relay.rs,
/// `attach_stream`). Queries are read and answered in turn, each a two-byte length and the
/// message (RFC 1035 §4.2.2), until the client closes, sends a length of 0 or above
/// QUERY_MAX, or is silent for `STREAM_IDLE_MS`.
pub fn serve_stream(end: OwnedFd) {
    spawn("dns-tcp", move || {
        let fd = end.as_raw_fd();
        let mut q = vec![0u8; wire::QUERY_MAX];
        loop {
            let mut len = [0u8; 2];
            if read_full(fd, &mut len).is_err() {
                break;
            }
            let n = u16::from_be_bytes(len) as usize;
            if n == 0 || n > wire::QUERY_MAX || read_full(fd, &mut q[..n]).is_err() {
                break;
            }
            let Some(a) = answer(&q[..n], false) else { continue };
            let mut out = Vec::with_capacity(2 + a.len());
            out.extend_from_slice(&(a.len() as u16).to_be_bytes());
            out.extend_from_slice(&a);
            if write_all(fd, &out).is_err() {
                break;
            }
        }
        // SAFETY: plain shutdown; the pumps see EOF.
        unsafe { libc::shutdown(fd, libc::SHUT_RDWR) };
    });
}

/// Fills `buf`; Err on EOF, an error, or `STREAM_IDLE_MS` of silence.
fn read_full(fd: RawFd, buf: &mut [u8]) -> Result<(), i32> {
    let mut got = 0;
    while got < buf.len() {
        let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        let ready = unsafe { libc::poll(&mut p, 1, STREAM_IDLE_MS) };
        if ready == 0 {
            return Err(libc::ETIMEDOUT);
        }
        if ready < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return Err(errno());
        }
        // SAFETY: the rest of buf is ours.
        let n = unsafe { libc::read(fd, buf[got..].as_mut_ptr().cast(), buf.len() - got) };
        match n {
            0 => return Err(libc::EPIPE),
            n if n < 0 => {
                if errno() != libc::EINTR {
                    return Err(errno());
                }
            }
            n => got += n as usize,
        }
    }
    Ok(())
}

fn write_all(fd: RawFd, buf: &[u8]) -> Result<(), i32> {
    let mut sent = 0;
    while sent < buf.len() {
        // SAFETY: the rest of buf is ours.
        let n = unsafe { libc::send(fd, buf[sent..].as_ptr().cast(), buf.len() - sent, libc::MSG_NOSIGNAL) };
        if n < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return Err(errno());
        }
        sent += n as usize;
    }
    Ok(())
}

/// A connected AF_UNIX stream pair: the stand-in's side (for the relay) and the server's.
pub fn stream_pair() -> Result<(OwnedFd, OwnedFd), i32> {
    let mut sv = [0 as libc::c_int; 2];
    // SAFETY: two ints for the pair.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) } < 0 {
        return Err(errno());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// www.example.com A, RD, id 0x1234.
    fn query() -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["www", "example", "com"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        q
    }

    fn rcode(a: &[u8]) -> u8 {
        a[3] & 0x0f
    }

    #[test]
    fn server_is_10_0_2_3_port_53() {
        assert!(is_server(SocketAddrV4::new(SERVER, 53)));
        assert!(!is_server(SocketAddrV4::new(SERVER, 54)));
        assert!(!is_server(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53)));
    }

    #[test]
    fn gate_shut_means_no_server() {
        assert!(!available(false));
    }

    #[test]
    fn udp_slot_is_taken_before_any_thread() {
        static SLOTS: AtomicUsize = AtomicUsize::new(0);
        let mut held: Vec<_> = (0..INFLIGHT_MAX).map(|_| Slot::take(&SLOTS).unwrap()).collect();
        assert_eq!(SLOTS.load(Ordering::Relaxed), INFLIGHT_MAX);
        let q = query();
        match admit_with(&q, &SLOTS) {
            Admit::Reply(a) => {
                assert_eq!(rcode(&a), 2);
                assert_eq!(&a[..2], &q[..2]);
            }
            _ => panic!("a full counter must reply SERVFAIL before starting a thread"),
        }
        assert_eq!(SLOTS.load(Ordering::Relaxed), INFLIGHT_MAX);

        drop(held.pop());
        assert_eq!(SLOTS.load(Ordering::Relaxed), INFLIGHT_MAX - 1);
        match admit_with(&q, &SLOTS) {
            Admit::Ask(slot, query) => {
                assert_eq!(query, wire::check_query(&q).unwrap());
                assert_eq!(SLOTS.load(Ordering::Relaxed), INFLIGHT_MAX);
                drop(slot);
            }
            _ => panic!("an available slot must be taken before starting a thread"),
        }
        assert_eq!(SLOTS.load(Ordering::Relaxed), INFLIGHT_MAX - 1);

        // Invalid queries are rejected before even taking an available slot.
        let mut two = q.clone();
        two[5] = 2;
        for bad in [&[0u8; 3][..], &two[..]] {
            let reply = match admit_with(bad, &SLOTS) {
                Admit::Reply(a) => {
                    assert_eq!(rcode(&a), 1);
                    Some(a)
                }
                Admit::Drop => None,
                Admit::Ask(..) => panic!("invalid queries must not take a slot"),
            };
            assert_eq!(reply, wire::formerr(bad));
            assert_eq!(SLOTS.load(Ordering::Relaxed), INFLIGHT_MAX - 1);
        }
        drop(held);
        assert_eq!(SLOTS.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn answer_carries_the_query_id_and_failures_are_servfail() {
        let q = query();
        let mut a = q.clone();
        a[0] = 0xab;
        a[1] = 0xcd;
        a[2] |= 0x80;
        let got = answer_with(&q, true, &|_| Ok(a.clone())).unwrap();
        assert_eq!(&got[..2], &[0x12, 0x34]);
        assert_eq!(&got[2..], &a[2..]);
        let fail = answer_with(&q, true, &|_| Err(libc::ETIMEDOUT)).unwrap();
        assert_eq!(rcode(&fail), 2);
        assert_eq!(&fail[..2], &[0x12, 0x34]);
        // Not a response: SERVFAIL, never the App's bytes.
        let bad = answer_with(&q, true, &|q| Ok(q.to_vec())).unwrap();
        assert_eq!(rcode(&bad), 2);
    }

    #[test]
    fn malformed_queries_never_reach_the_resolver() {
        let asked = std::cell::Cell::new(0);
        let resolve = |_: &[u8]| -> Result<Vec<u8>, i32> {
            asked.set(asked.get() + 1);
            Err(libc::EIO)
        };
        let mut two = query();
        two[5] = 2;
        assert_eq!(rcode(&answer_with(&two, true, &resolve).unwrap()), 1);
        let mut response = query();
        response[2] |= 0x80;
        assert!(answer_with(&response, true, &resolve).is_none());
        assert!(answer_with(&[0u8; 5], true, &resolve).is_none());
        assert_eq!(asked.get(), 0);
    }

    #[test]
    fn udp_answer_over_the_limit_is_truncated_tcp_is_not() {
        let q = query();
        let mut a = q.clone();
        a[2] |= 0x80;
        a.resize(700, 0);
        let udp = answer_with(&q, true, &|_| Ok(a.clone())).unwrap();
        assert_ne!(udp[2] & 0x02, 0);
        assert!(udp.len() <= 512);
        let tcp = answer_with(&q, false, &|_| Ok(a.clone())).unwrap();
        assert_eq!(tcp.len(), 700);
    }
}
