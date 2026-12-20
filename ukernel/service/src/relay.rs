//! M6-04 (docs/12 §4.5): the relay that carries the guest's traffic to external
//! destinations through the service's own host sockets, behind the outbound gate (§4.0).
//! First the address-restricted table of a datagram stand-in's destinations (`Peers`):
//! the caller supplies time and owns sockets; ICMP echo uses port 0. Then the relay.

use std::collections::HashMap;
use std::net::{SocketAddr, SocketAddrV6};
use std::time::{Duration, Instant};

pub const UDP_IDLE: Duration = Duration::from_secs(120);
pub const MAX_PEERS: usize = 256;

/// One key for IPv4 and mapped IPv6; native IPv6 ignores flow and scope.
pub fn normalize(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::from((ip, v6.port())),
            None => SocketAddr::V6(SocketAddrV6::new(*v6.ip(), v6.port(), 0, 0)),
        },
        v4 => v4,
    }
}

struct Entry<T> {
    value: T,
    last: Instant,
    pinned: bool,
}

impl<T> Entry<T> {
    fn expired(&self, now: Instant, idle: Duration) -> bool {
        !self.pinned && now.saturating_duration_since(self.last) >= idle
    }
}

/// Destinations sent to by one stand-in; pinned peers neither expire nor get evicted.
pub struct Peers<T> {
    entries: HashMap<SocketAddr, Entry<T>>,
    idle: Duration,
}

impl<T> Peers<T> {
    pub fn new(idle: Duration) -> Self {
        Self { entries: HashMap::new(), idle }
    }

    /// Refreshes a live peer, or evicts the oldest unpinned peer before making a missing one.
    /// A failed make inserts nothing; any expiry or eviction has already taken effect.
    pub fn sent(&mut self, to: SocketAddr, now: Instant,
                make: impl FnOnce() -> Result<T, i32>) -> Result<&mut T, i32> {
        let to = normalize(to);
        self.remove_expired(to, now);
        if !self.entries.contains_key(&to) {
            if self.len() == MAX_PEERS {
                let oldest = self.entries.iter().filter(|(_, entry)| !entry.pinned)
                    .min_by_key(|(_, entry)| entry.last).map(|(&addr, _)| addr);
                let oldest = oldest.ok_or(libc::ENOBUFS)?;
                self.entries.remove(&oldest);
            }
            let value = make()?;
            self.entries.insert(to, Entry { value, last: now, pinned: false });
        }
        let entry = self.entries.get_mut(&to).unwrap();
        entry.last = now;
        Ok(&mut entry.value)
    }

    /// Only an exact live destination may reply; accepted traffic refreshes its clock.
    pub fn admit(&mut self, from: SocketAddr, now: Instant) -> Option<&mut T> {
        let from = normalize(from);
        self.remove_expired(from, now);
        let entry = self.entries.get_mut(&from)?;
        entry.last = now;
        Some(&mut entry.value)
    }

    pub fn pin(&mut self, addr: SocketAddr, pinned: bool) -> bool {
        let Some(entry) = self.entries.get_mut(&normalize(addr)) else { return false };
        entry.pinned = pinned;
        true
    }

    /// Takes all idle unpinned peers, in unspecified order.
    pub fn expire(&mut self, now: Instant) -> Vec<(SocketAddr, T)> {
        let expired: Vec<_> = self.entries.iter()
            .filter_map(|(&addr, entry)| entry.expired(now, self.idle).then_some(addr)).collect();
        expired.into_iter().map(|addr| (addr, self.entries.remove(&addr).unwrap().value)).collect()
    }

    pub fn next_expiry(&self) -> Option<Instant> {
        self.entries.values().filter(|entry| !entry.pinned).map(|entry| entry.last + self.idle).min()
    }

    /// Presence only; expiry and activity are unchanged.
    pub fn get(&self, addr: SocketAddr) -> Option<&T> {
        self.entries.get(&normalize(addr)).map(|entry| &entry.value)
    }

    pub fn remove(&mut self, addr: SocketAddr) -> Option<T> {
        self.entries.remove(&normalize(addr)).map(|entry| entry.value)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (SocketAddr, &T)> {
        self.entries.iter().map(|(&addr, entry)| (addr, &entry.value))
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (SocketAddr, &mut T)> {
        self.entries.iter_mut().map(|(&addr, entry)| (addr, &mut entry.value))
    }

    pub fn drain(&mut self) -> Vec<(SocketAddr, T)> {
        self.entries.drain().map(|(addr, entry)| (addr, entry.value)).collect()
    }

    fn remove_expired(&mut self, addr: SocketAddr, now: Instant) {
        if self.entries.get(&addr).is_some_and(|entry| entry.expired(now, self.idle)) {
            self.entries.remove(&addr);
        }
    }
}

// ---------------------------------------------------------------------------------------
// The relay itself (docs/12 §4.5): the service's own host sockets for the guest's external
// traffic, like a user-mode network backend of an emulator. Every socket here is created
// by the service process, so it follows the host's per-uid default rules (VPN included);
// the guest never holds one. Nothing here runs unless the outbound gate is open (§4.0), and
// the gate is a launch parameter of the instance: `Relay::open` is set once, before any
// guest runs.
//
// TCP: `dial` makes the host connection; `Relay::attach_stream` connects the stand-in to a
// one-time AF_UNIX path in the port directory, accepts it, removes the path, and moves
// bytes both ways (`splice` through a pipe, a read/write loop where splice cannot). EOF on
// one side is shutdown(SHUT_WR) on the other; an error on either closes both.
//
// UDP and ICMP echo: one host socket per stand-in (`Flow`), and per destination it sent to
// an AF_UNIX datagram socket bound at `peer_name` in the port directory. The stand-in's
// datagrams to that path go out to the destination; a datagram arriving at the host socket
// goes back to the stand-in only from a destination it sent to (`Peers::admit`), through
// that destination's socket, so the shim reads the source from its name. Entries idle for
// `UDP_IDLE` go; one a stand-in connect(2)ed to stays while the stand-in lives.
// CR M7-06-1: a UDP host socket is made only when the first external datagram is sent.
// A stand-in that only connects, like getaddrinfo's source-address probes, has none.
// The host socket connects to its sole destination and falls back to unconnected before
// sending to a second destination; an explicit bind keeps its port unchanged throughout.
//
// M7-05 (docs/12 §5.4): 10.0.2.3:53 is a destination like any for the stand-in (its socket
// in the port directory, x<local>-0a000203-53, connect and the source of what comes back),
// but what the stand-in sends there goes to `dns::serve_datagram`, not out: the answer
// comes back from that socket. The host socket is made only for a real destination, so a
// stand-in that only asks the guest's DNS has none.

use crate::sockrec::{Key, Liveness, ProcFds};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

/// A datagram's largest payload.
const DGRAM_MAX: usize = 65_536;
/// A pump's pipe holds this much between the two splices.
const SPLICE_CHUNK: usize = 1 << 16;
/// How often a dial in progress looks whether the guest thread was interrupted.
const DIAL_SLICE_MS: i32 = 25;
/// Pump threads: they only move bytes.
const PUMP_STACK: usize = 64 << 10;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

fn new_socket(family: libc::c_int, kind: libc::c_int, protocol: libc::c_int) -> Result<OwnedFd, i32> {
    // SAFETY: no pointer arguments; the fresh fd is owned at once.
    let raw = unsafe { libc::socket(family, kind | libc::SOCK_CLOEXEC, protocol) };
    if raw < 0 {
        return Err(errno());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn sockaddr_in(addr: SocketAddrV4) -> libc::sockaddr_in {
    // SAFETY: an all-zero sockaddr_in is valid.
    let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sin.sin_family = libc::AF_INET as libc::sa_family_t;
    sin.sin_port = addr.port().to_be();
    sin.sin_addr.s_addr = u32::from_ne_bytes(addr.ip().octets());
    sin
}

fn bind_udp_port(fd: RawFd, port: u16) -> Result<(), i32> {
    let sin = sockaddr_in(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port));
    // SAFETY: sin is a valid sockaddr_in of its size.
    let r = unsafe {
        libc::bind(fd, (&sin as *const libc::sockaddr_in).cast(),
                   std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
    };
    if r < 0 { Err(errno()) } else { Ok(()) }
}

fn local_port(fd: RawFd) -> Result<u16, i32> {
    // SAFETY: an all-zero sockaddr_in is valid; the address and its length are ours.
    let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    if unsafe { libc::getsockname(fd, (&mut sin as *mut libc::sockaddr_in).cast(), &mut len) } < 0 {
        return Err(errno());
    }
    Ok(u16::from_be(sin.sin_port))
}

fn bound_udp() -> Result<OwnedFd, i32> {
    let host = new_socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0)?;
    for _ in 0..16 {
        // An explicit nonzero bind sets Linux's SOCK_BINDPORT_LOCK, so AF_UNSPEC
        // disconnect keeps the source port. Release the probe before claiming its port.
        let probe = new_socket(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
        let bound = bind_udp_port(probe.as_raw_fd(), 0).and_then(|_| local_port(probe.as_raw_fd()));
        drop(probe);
        let bound = bound.and_then(|port| bind_udp_port(host.as_raw_fd(), port));
        match bound {
            Ok(()) => return Ok(host),
            Err(libc::EADDRINUSE) => {}
            Err(e) => return Err(e),
        }
    }
    Err(libc::EADDRINUSE)
}

fn set_blocking(fd: RawFd, blocking: bool) -> Result<(), i32> {
    // SAFETY: plain fcntl on a valid fd.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(errno());
    }
    let flags = if blocking { flags & !libc::O_NONBLOCK } else { flags | libc::O_NONBLOCK };
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags) } < 0 {
        return Err(errno());
    }
    Ok(())
}

/// An int socket option on a host socket of the relay's.
pub fn set_int_opt(fd: RawFd, level: i32, optname: i32, value: i32) -> Result<(), i32> {
    // SAFETY: an int option from an int.
    let r = unsafe {
        libc::setsockopt(fd, level, optname, (&value as *const i32).cast(), std::mem::size_of::<i32>() as libc::socklen_t)
    };
    if r < 0 { Err(errno()) } else { Ok(()) }
}

fn shutdown(fd: RawFd, how: libc::c_int) {
    // SAFETY: plain shutdown; a socket already shut or disconnected only says so.
    unsafe { libc::shutdown(fd, how) };
}

/// The host TCP connection to `dest`, blocking once made. The errno of a real failure is
/// the kernel's (ECONNREFUSED, ETIMEDOUT, ENETUNREACH, EHOSTUNREACH, …) and goes back to the
/// guest as connect(2)'s. `interrupted` is asked between short waits: true abandons the
/// dial with EINTR, as a signal does to a blocking connect.
pub fn dial(dest: SocketAddrV4, interrupted: &dyn Fn() -> bool) -> Result<OwnedFd, i32> {
    let fd = new_socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_NONBLOCK, 0)?;
    let sin = sockaddr_in(dest);
    // SAFETY: sin is a valid sockaddr_in of its size.
    let r = unsafe {
        libc::connect(fd.as_raw_fd(), (&sin as *const libc::sockaddr_in).cast(),
                      std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
    };
    if r < 0 {
        let e = errno();
        if e != libc::EINPROGRESS && e != libc::EINTR {
            return Err(e);
        }
        loop {
            let mut p = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
            // SAFETY: one valid pollfd.
            let n = unsafe { libc::poll(&mut p, 1, DIAL_SLICE_MS) };
            if n > 0 {
                break;
            }
            if n < 0 && errno() != libc::EINTR {
                return Err(errno());
            }
            if interrupted() {
                return Err(libc::EINTR);
            }
        }
        let mut so_error: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: an int option into an int.
        if unsafe {
            libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ERROR,
                             (&mut so_error as *mut libc::c_int).cast(), &mut len)
        } < 0 {
            return Err(errno());
        }
        if so_error != 0 {
            return Err(so_error);
        }
    }
    set_blocking(fd.as_raw_fd(), true)?;
    Ok(fd)
}

/// The name of the socket in the port directory that stands for `peer` to the stand-in
/// whose own name carries `local`: x<local>-<ip hex>-<port> for UDP, y<local>-<ip hex>-0 for
/// ICMP echo. The shim spells it the same way (net.c, relay_path) and reads the source of
/// a datagram back from it.
pub fn peer_name(icmp: bool, local: u16, peer: SocketAddrV4) -> String {
    let ip = u32::from(*peer.ip());
    if icmp {
        format!("y{local}-{ip:08x}-0")
    } else {
        format!("x{local}-{ip:08x}-{}", peer.port())
    }
}

/// The address a peer name stands for; None for any other name.
pub fn parse_peer_name(name: &str) -> Option<(bool, u16, SocketAddrV4)> {
    let (&kind, rest) = name.as_bytes().split_first()?;
    let icmp = match kind { b'x' => false, b'y' => true, _ => return None };
    let mut parts = std::str::from_utf8(rest).ok()?.split('-');
    let (local, ip, port) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || ip.len() != 8 {
        return None;
    }
    let local = local.parse::<u16>().ok().filter(|l| *l != 0 && !local.starts_with('0'))?;
    let ip = u32::from_str_radix(ip, 16).ok()?;
    let port = port.parse::<u16>().ok().filter(|_| port == "0" || !port.starts_with('0'))?;
    if icmp && port != 0 {
        return None;
    }
    Some((icmp, local, SocketAddrV4::new(Ipv4Addr::from(ip), port)))
}

/// One destination's socket: removed from the directory with it.
pub struct PeerSock {
    fd: OwnedFd,
    path: PathBuf,
}

impl Drop for PeerSock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// A bound AF_UNIX datagram socket at `path`, nonblocking; a file left there by a socket
/// that is gone is replaced.
fn bound_dgram(path: &Path) -> Result<PeerSock, i32> {
    let fd = new_socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0)?;
    let addr = crate::porttable::path_addr(path)?;
    match crate::porttable::bind_to(fd.as_raw_fd(), &addr) {
        Ok(()) => {}
        Err(libc::EADDRINUSE) if crate::porttable::probe(path, false) == Some(false) => {
            let _ = std::fs::remove_file(path);
            crate::porttable::bind_to(fd.as_raw_fd(), &addr)?;
        }
        Err(e) => return Err(e),
    }
    Ok(PeerSock { fd, path: path.to_path_buf() })
}

#[derive(Clone, Copy)]
enum UdpMode { Fresh, Connected(SocketAddrV4), Unconnected }

/// One stand-in's datagram traffic to the outside.
struct Flow {
    /// Made for the first external UDP datagram, or ICMP route; never for DNS alone.
    host: OnceLock<OwnedFd>,
    udp_mode: Mutex<UdpMode>,
    icmp: bool,
    owner: Key,
    /// The stand-in's own path, where answers go.
    standin: PathBuf,
    peers: Mutex<Peers<PeerSock>>,
    wake: OwnedFd,
    dead: AtomicBool,
}

impl Flow {
    fn poke(&self) {
        let one: u64 = 1;
        // SAFETY: eight bytes into an eventfd.
        unsafe { libc::write(self.wake.as_raw_fd(), (&one as *const u64).cast(), 8) };
    }
}

type Flows = Arc<Mutex<std::collections::HashMap<Key, Arc<Flow>>>>;

/// What kind of datagram stand-in a route is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dgram { Udp, Icmp }

pub struct Relay {
    open: AtomicBool,
    seq: AtomicU32,
    flows: Flows,
    /// M6-05: each relayed TCP connection's host socket by its stand-in's key, while its
    /// pumps hold it: where the guest's TCP_NODELAY, SO_KEEPALIVE and TCP_KEEP* go.
    streams: Mutex<std::collections::HashMap<Key, Weak<OwnedFd>>>,
}

impl Default for Relay {
    fn default() -> Self {
        Relay::new()
    }
}

impl Relay {
    pub fn new() -> Relay {
        Relay { open: AtomicBool::new(false), seq: AtomicU32::new(0), flows: Arc::default(), streams: Mutex::default() }
    }

    /// The outbound gate (docs/12 §4.0): closed unless the instance was launched with it
    /// open, and fixed from then on.
    pub fn open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    pub fn set_open(&self, open: bool) {
        self.open.store(open, Ordering::Release);
    }

    fn next(&self) -> u32 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    /// An ICMP echo stand-in's own name, i<ident> in `dir`, bound on it: its ident.
    pub fn bind_icmp(&self, dir: &Path, standin: &OwnedFd) -> Result<u16, i32> {
        for _ in 0..64 {
            let ident = (self.next() % 65_535 + 1) as u16;
            let path = dir.join(format!("i{ident}"));
            let addr = crate::porttable::path_addr(&path)?;
            match crate::porttable::bind_to(standin.as_raw_fd(), &addr) {
                Ok(()) => return Ok(ident),
                Err(libc::EADDRINUSE) => {
                    if crate::porttable::probe(&path, false) == Some(false) {
                        let _ = std::fs::remove_file(&path);
                        if crate::porttable::bind_to(standin.as_raw_fd(), &addr).is_ok() {
                            return Ok(ident);
                        }
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(libc::EADDRINUSE)
    }

    /// Joins a connected host stream to the stand-in: the stand-in is connected to a path
    /// used once, and from then on the two are pumped. Err(errno) of the stand-in's connect
    /// (EISCONN, …) leaves the host connection closed. M6-05: `opts` (level, optname, value),
    /// what the guest set of the options `sockrec::relay_synced` names, go on the host
    /// socket first, and the socket stays known by `key` for later ones (`sync`).
    pub fn attach_stream(&self, dir: &Path, standin: &OwnedFd, host: OwnedFd, key: Key, opts: &[(i32, i32, i32)])
                         -> Result<(), i32> {
        for &(level, optname, value) in opts {
            let _ = set_int_opt(host.as_raw_fd(), level, optname, value);
        }
        let listener = new_socket(libc::AF_UNIX, libc::SOCK_STREAM, 0)?;
        let path = dir.join(format!("c{}", self.next()));
        let addr = crate::porttable::path_addr(&path)?;
        let _ = std::fs::remove_file(&path);
        crate::porttable::bind_to(listener.as_raw_fd(), &addr)?;
        let joined = (|| {
            // SAFETY: plain listen on our socket.
            if unsafe { libc::listen(listener.as_raw_fd(), 1) } < 0 {
                return Err(errno());
            }
            // The stand-in's connect completes at once into the backlog, blocking or not.
            loop {
                // SAFETY: addr is a valid sockaddr_un of its length.
                let r = unsafe {
                    libc::connect(standin.as_raw_fd(), (&addr.0 as *const libc::sockaddr_un).cast(), addr.1)
                };
                if r == 0 {
                    break;
                }
                match errno() {
                    libc::EINTR => continue,
                    e => return Err(e),
                }
            }
            loop {
                // SAFETY: no address wanted.
                let raw = unsafe {
                    libc::accept4(listener.as_raw_fd(), std::ptr::null_mut(), std::ptr::null_mut(), libc::SOCK_CLOEXEC)
                };
                if raw >= 0 {
                    return Ok(unsafe { OwnedFd::from_raw_fd(raw) });
                }
                if errno() != libc::EINTR {
                    return Err(errno());
                }
            }
        })();
        let _ = std::fs::remove_file(&path);
        drop(listener);
        let end = joined?;
        let host = spawn_pumps(end, host);
        let mut streams = self.streams.lock().expect("relay streams");
        streams.retain(|_, s| s.strong_count() > 0);
        streams.insert(key, Arc::downgrade(&host));
        Ok(())
    }

    /// M6-05: an option the guest set on a relayed TCP connection's stand-in, onto the host
    /// socket, while the connection lasts. The guest's call has succeeded whatever the host
    /// says: the record keeps the value it reads back.
    pub fn sync(&self, key: Key, level: i32, optname: i32, value: i32) {
        let host = self.streams.lock().expect("relay streams").get(&key).and_then(Weak::upgrade);
        if let Some(host) = host {
            let _ = set_int_opt(host.as_raw_fd(), level, optname, value);
        }
    }

    /// The route of a datagram stand-in (`owner`, named `local` at `standin`) to `dest`:
    /// the destination's socket, made or refreshed, and an ICMP host socket if needed.
    /// With `connect`, the stand-in is connected to that socket, which then stays while the
    /// stand-in lives. EACCES when the host has no ICMP echo socket for this App.
    pub fn route(&self, dir: &Path, owner: Key, kind: Dgram, local: u16, standin: PathBuf, dest: SocketAddrV4,
                 connect: Option<&OwnedFd>) -> Result<(), i32> {
        let icmp = kind == Dgram::Icmp;
        let dest = if icmp { SocketAddrV4::new(*dest.ip(), 0) } else { dest };
        let mut flows = self.flows.lock().expect("relay flows");
        let flow = match flows.get(&owner) {
            Some(flow) if !flow.dead.load(Ordering::Acquire) && flow.standin == standin && flow.icmp == icmp => {
                flow.clone()
            }
            _ => {
                // SAFETY: no pointer arguments.
                let wake = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
                if wake < 0 {
                    return Err(errno());
                }
                let flow = Arc::new(Flow {
                    host: OnceLock::new(),
                    udp_mode: Mutex::new(UdpMode::Fresh),
                    icmp,
                    owner,
                    standin,
                    peers: Mutex::new(Peers::new(UDP_IDLE)),
                    wake: unsafe { OwnedFd::from_raw_fd(wake) },
                    dead: AtomicBool::new(false),
                });
                let (f, all) = (flow.clone(), self.flows.clone());
                std::thread::Builder::new()
                    .name("relay-dgram".into())
                    .stack_size(PUMP_STACK.max(DGRAM_MAX + (64 << 10)))
                    .spawn(move || run_flow(f, all))
                    .map_err(|_| libc::EAGAIN)?;
                flows.insert(owner, flow.clone());
                flow
            }
        };
        if icmp && !crate::dns::is_server(dest) && flow.host.get().is_none() {
            let host = new_socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, libc::IPPROTO_ICMP)
                .map_err(|_| libc::EACCES);
            // Under the flow table's lock: no one else sets it meanwhile. A flow left with
            // no peer ends on its own (run_flow).
            let _ = flow.host.set(host.inspect_err(|_| flow.poke())?);
        }
        let mut peers = flow.peers.lock().expect("relay peers");
        let path = dir.join(peer_name(icmp, local, dest));
        let made = peers.len();
        let peer = peers.sent(SocketAddr::V4(dest), Instant::now(), || bound_dgram(&path))?;
        if let Some(standin) = connect {
            let addr = crate::porttable::path_addr(&peer.path)?;
            // SAFETY: addr is a valid sockaddr_un of its length.
            if unsafe { libc::connect(standin.as_raw_fd(), (&addr.0 as *const libc::sockaddr_un).cast(), addr.1) } < 0 {
                return Err(errno());
            }
            peers.pin(SocketAddr::V4(dest), true);
        }
        if peers.len() != made {
            drop(peers);
            flow.poke();
        }
        Ok(())
    }

    /// How many datagram flows are open (tests).
    #[allow(dead_code)]
    pub fn flows(&self) -> usize {
        self.flows.lock().expect("relay flows").len()
    }

    /// The host socket's kernel peer, if the flow has a host socket (tests).
    #[cfg(test)]
    pub fn host_peer(&self, owner: Key) -> Option<Result<SocketAddrV4, i32>> {
        let flows = self.flows.lock().expect("relay flows");
        let host = flows.get(&owner)?.host.get()?;
        // SAFETY: an all-zero sockaddr_in is valid; the address and its length are ours.
        let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        if unsafe { libc::getpeername(host.as_raw_fd(), (&mut sin as *mut libc::sockaddr_in).cast(), &mut len) } < 0 {
            return Some(Err(errno()));
        }
        Some(Ok(SocketAddrV4::new(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)), u16::from_be(sin.sin_port))))
    }

    /// The host socket's local port, if the flow has a host socket (tests).
    #[cfg(test)]
    pub fn host_local_port(&self, owner: Key) -> Option<Result<u16, i32>> {
        let flows = self.flows.lock().expect("relay flows");
        Some(local_port(flows.get(&owner)?.host.get()?.as_raw_fd()))
    }
}

/// Moves one stand-in's datagrams until its last destination went idle or the stand-in
/// is gone.
fn run_flow(flow: Arc<Flow>, flows: Flows) {
    let mut buf = vec![0u8; DGRAM_MAX];
    let mut next_live_check = Instant::now() + UDP_IDLE;
    loop {
        let now = Instant::now();
        let (fds, addrs, wait) = {
            let peers = flow.peers.lock().expect("relay peers");
            let mut fds = vec![
                libc::pollfd { fd: flow.wake.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                // poll(2) skips a negative fd: no host socket yet.
                libc::pollfd { fd: flow.host.get().map_or(-1, |h| h.as_raw_fd()), events: libc::POLLIN, revents: 0 },
            ];
            let mut addrs = Vec::new();
            for (addr, peer) in peers.iter() {
                fds.push(libc::pollfd { fd: peer.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                addrs.push(addr);
            }
            let until = peers.next_expiry().unwrap_or(next_live_check).min(next_live_check);
            (fds, addrs, until.saturating_duration_since(now))
        };
        let mut fds = fds;
        let ms = wait.as_millis().clamp(1, i32::MAX as u128) as i32;
        // SAFETY: a valid pollfd array of its length.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
        let mut gone = false;
        if n > 0 {
            if fds[0].revents != 0 {
                let mut v = 0u64;
                // SAFETY: eight bytes from an eventfd.
                unsafe { libc::read(flow.wake.as_raw_fd(), (&mut v as *mut u64).cast(), 8) };
            }
            if fds[1].revents != 0 {
                gone = inbound(&flow, &mut buf);
            }
            for (i, addr) in addrs.iter().enumerate() {
                if fds[2 + i].revents != 0 {
                    outbound(&flow, *addr, &mut buf);
                }
            }
        }
        let now = Instant::now();
        if !gone && now >= next_live_check {
            next_live_check = now + UDP_IDLE;
            gone = ProcFds.live_socket_inodes().is_some_and(|live| !live.contains(&flow.owner.1));
        }
        // Lock order: the flow table, then this flow's peers (as `Relay::route`).
        let mut all = flows.lock().expect("relay flows");
        let mut peers = flow.peers.lock().expect("relay peers");
        drop(peers.expire(now));
        if gone || peers.is_empty() {
            flow.dead.store(true, Ordering::Release);
            if all.get(&flow.owner).is_some_and(|f| Arc::ptr_eq(f, &flow)) {
                all.remove(&flow.owner);
            }
            drop(peers.drain());
            return;
        }
    }
}

/// Datagrams at the host socket: each goes on to the stand-in only from a destination it
/// sent to, through that destination's socket. True when the stand-in is gone.
fn inbound(flow: &Flow, buf: &mut [u8]) -> bool {
    let Some(host) = flow.host.get() else { return false };
    loop {
        // SAFETY: an all-zero sockaddr_in is valid; buf and the address are ours.
        let mut from: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(host.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT,
                           (&mut from as *mut libc::sockaddr_in).cast(), &mut len)
        };
        if n < 0 {
            return false;
        }
        let ip = Ipv4Addr::from(u32::from_be(from.sin_addr.s_addr));
        let port = if flow.icmp { 0 } else { u16::from_be(from.sin_port) };
        let mut peers = flow.peers.lock().expect("relay peers");
        let Some(peer) = peers.admit(SocketAddr::V4(SocketAddrV4::new(ip, port)), Instant::now()) else {
            continue;
        };
        let Ok(to) = crate::porttable::path_addr(&flow.standin) else { return true };
        // SAFETY: buf holds n bytes; `to` is a valid sockaddr_un of its length.
        let r = unsafe {
            libc::sendto(peer.fd.as_raw_fd(), buf.as_ptr().cast(), n as usize, libc::MSG_DONTWAIT,
                         (&to.0 as *const libc::sockaddr_un).cast(), to.1)
        };
        if r < 0 && matches!(errno(), libc::ECONNREFUSED | libc::ENOENT) {
            return true;
        }
        // EAGAIN: the stand-in's queue is full and the datagram is lost, as UDP's would be.
    }
}

/// Makes the UDP host socket and sets its mode before an external datagram is sent.
fn udp_host_for(flow: &Flow, dest: SocketAddrV4) -> Option<&OwnedFd> {
    if flow.host.get().is_none() {
        let host = match bound_udp() {
            Ok(host) => host,
            Err(e) => {
                eprintln!("appos-kernel: relay: cannot make UDP host socket: {e}; datagram lost");
                return None;
            }
        };
        // Only this flow's run_flow thread makes its UDP host socket.
        let _ = flow.host.set(host);
        flow.poke();
    }
    let host = flow.host.get()?;
    let mut mode = flow.udp_mode.lock().expect("relay UDP mode");
    match *mode {
        UdpMode::Fresh => {
            let sin = sockaddr_in(dest);
            // SAFETY: sin is a valid sockaddr_in of its size.
            let r = unsafe {
                libc::connect(host.as_raw_fd(), (&sin as *const libc::sockaddr_in).cast(),
                              std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
            };
            *mode = if r == 0 { UdpMode::Connected(dest) } else { UdpMode::Unconnected };
        }
        UdpMode::Connected(peer) if peer != dest => {
            // SAFETY: an all-zero sockaddr with AF_UNSPEC disconnects UDP.
            let mut addr: libc::sockaddr = unsafe { std::mem::zeroed() };
            addr.sa_family = libc::AF_UNSPEC as libc::sa_family_t;
            unsafe {
                libc::connect(host.as_raw_fd(), &addr, std::mem::size_of::<libc::sockaddr>() as libc::socklen_t)
            };
            // Even if disconnect fails, keep the fallback sticky and attempt the send.
            *mode = UdpMode::Unconnected;
        }
        UdpMode::Connected(_) | UdpMode::Unconnected => {}
    }
    Some(host)
}

/// The stand-in's datagrams to one destination: out through the host socket. A send the
/// host refuses is lost, as the guest's send already succeeded.
fn outbound(flow: &Flow, addr: SocketAddr, buf: &mut [u8]) {
    let SocketAddr::V4(dest) = addr else { return };
    let fd = {
        let peers = flow.peers.lock().expect("relay peers");
        match peers.get(addr) {
            // SAFETY: the duplicate is owned at once; the peer may go meanwhile.
            Some(peer) => match unsafe { libc::fcntl(peer.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) } {
                raw if raw >= 0 => unsafe { OwnedFd::from_raw_fd(raw) },
                _ => return,
            },
            None => return,
        }
    };
    let dns = crate::dns::is_server(dest);
    let sin = sockaddr_in(dest);
    let mut sent = false;
    loop {
        // SAFETY: buf is ours.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if n < 0 {
            break;
        }
        sent = true;
        if dns {
            crate::dns::serve_datagram(&buf[..n as usize], &fd, &flow.standin);
            continue;
        }
        let host = if flow.icmp { flow.host.get() } else { udp_host_for(flow, dest) };
        let Some(host) = host else { continue };
        // SAFETY: n bytes of buf; sin is a valid sockaddr_in.
        unsafe {
            libc::sendto(host.as_raw_fd(), buf.as_ptr().cast(), n as usize, 0,
                         (&sin as *const libc::sockaddr_in).cast(),
                         std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
        };
    }
    if sent {
        let mut peers = flow.peers.lock().expect("relay peers");
        let _ = peers.sent(addr, Instant::now(), || Err(libc::ENOENT));
    }
}

/// The two directions of a relayed stream, each on its own thread. The host socket, which
/// lives as long as either pump.
fn spawn_pumps(end: OwnedFd, host: OwnedFd) -> Arc<OwnedFd> {
    let (end, host) = (Arc::new(end), Arc::new(host));
    let kept = host.clone();
    for (from, to, guest_side) in [(end.clone(), host.clone(), true), (host, end, false)] {
        let spawned = std::thread::Builder::new()
            .name("relay-pump".into())
            .stack_size(PUMP_STACK)
            .spawn(move || pump(&from, &to, guest_side));
        if spawned.is_err() {
            eprintln!("appos-kernel: relay: cannot start a pump thread");
        }
    }
    kept
}

/// One direction. EOF passes on as shutdown(SHUT_WR); an error closes both sides. The
/// guest's direction then waits for the guest to let go of its end altogether, and only
/// then drops the host connection, so a half-closed stream keeps its other half.
fn pump(from: &OwnedFd, to: &OwnedFd, guest_side: bool) {
    let moved = match splice_all(from.as_raw_fd(), to.as_raw_fd()) {
        Err(Splice::Unsupported) => copy_all(from.as_raw_fd(), to.as_raw_fd()),
        Err(Splice::Failed) => false,
        Ok(()) => true,
    };
    if !moved {
        shutdown(from.as_raw_fd(), libc::SHUT_RDWR);
        shutdown(to.as_raw_fd(), libc::SHUT_RDWR);
        return;
    }
    shutdown(to.as_raw_fd(), libc::SHUT_WR);
    if guest_side {
        // The guest's end hangs up once the guest closed it (or both halves are shut).
        let mut p = libc::pollfd { fd: from.as_raw_fd(), events: 0, revents: 0 };
        loop {
            // SAFETY: one valid pollfd.
            let n = unsafe { libc::poll(&mut p, 1, -1) };
            if n > 0 || errno() != libc::EINTR {
                break;
            }
        }
        shutdown(to.as_raw_fd(), libc::SHUT_RDWR);
    }
}

enum Splice { Unsupported, Failed }

fn splice_all(from: RawFd, to: RawFd) -> Result<(), Splice> {
    let mut pipe = [0 as libc::c_int; 2];
    // SAFETY: two ints for the pipe's ends.
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(Splice::Unsupported);
    }
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(pipe[0]), OwnedFd::from_raw_fd(pipe[1])) };
    let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_MORE;
    let mut first = true;
    loop {
        // SAFETY: valid fds, no offsets.
        let n = unsafe {
            libc::splice(from, std::ptr::null_mut(), w.as_raw_fd(), std::ptr::null_mut(), SPLICE_CHUNK, flags)
        };
        if n == 0 {
            return Ok(());
        }
        if n < 0 {
            match errno() {
                libc::EINTR => continue,
                libc::EINVAL | libc::ENOSYS if first => return Err(Splice::Unsupported),
                _ => return Err(Splice::Failed),
            }
        }
        let mut left = n as usize;
        while left > 0 {
            // SAFETY: as above.
            let m = unsafe {
                libc::splice(r.as_raw_fd(), std::ptr::null_mut(), to, std::ptr::null_mut(), left, flags)
            };
            if m > 0 {
                left -= m as usize;
                continue;
            }
            match errno() {
                libc::EINTR => continue,
                // Bytes are in the pipe already: a fallback would lose them.
                _ => return Err(Splice::Failed),
            }
        }
        first = false;
    }
}

fn copy_all(from: RawFd, to: RawFd) -> bool {
    let mut buf = vec![0u8; SPLICE_CHUNK];
    loop {
        // SAFETY: buf is ours.
        let n = unsafe { libc::read(from, buf.as_mut_ptr().cast(), buf.len()) };
        if n == 0 {
            return true;
        }
        if n < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return false;
        }
        let mut done = 0usize;
        while done < n as usize {
            // SAFETY: the unsent part of buf.
            let m = unsafe {
                libc::send(to, buf[done..].as_ptr().cast(), n as usize - done, libc::MSG_NOSIGNAL)
            };
            if m > 0 {
                done += m as usize;
            } else if errno() != libc::EINTR {
                return false;
            }
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    fn mapped(port: u16) -> SocketAddr {
        SocketAddr::V6(SocketAddrV6::new(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped(), port, 7, 9))
    }

    fn later(now: Instant, secs: u64) -> Instant {
        now + Duration::from_secs(secs)
    }

    #[test]
    fn admit_refused_before_send() {
        let mut peers = Peers::<u32>::new(UDP_IDLE);
        assert_eq!(peers.admit(addr(53), Instant::now()), None);
        assert!(peers.is_empty());
    }

    #[test]
    fn admit_after_send_returns_mutable_value() {
        let now = Instant::now();
        let mut peers = Peers::new(UDP_IDLE);
        *peers.sent(addr(53), now, || Ok(1)).unwrap() = 2;
        *peers.admit(addr(53), now).unwrap() += 1;
        assert_eq!(peers.get(addr(53)), Some(&3));
    }

    #[test]
    fn same_ip_other_port_refused() {
        let now = Instant::now();
        let mut peers = Peers::new(UDP_IDLE);
        peers.sent(addr(53), now, || Ok(1)).unwrap();
        assert_eq!(peers.admit(addr(54), later(now, 100)), None);
        assert_eq!(peers.next_expiry(), Some(later(now, 120)));
    }

    #[test]
    fn other_ip_same_port_refused() {
        let now = Instant::now();
        let mut peers = Peers::new(UDP_IDLE);
        peers.sent(addr(53), now, || Ok(1)).unwrap();
        assert_eq!(peers.admit(SocketAddr::from(([192, 0, 2, 2], 53)), now), None);
    }

    #[test]
    fn mapped_v6_and_v4_match_both_directions() {
        let now = Instant::now();
        let mut peers = Peers::new(UDP_IDLE);
        peers.sent(mapped(53), now, || Ok(1)).unwrap();
        assert_eq!(peers.admit(addr(53), now), Some(&mut 1));
        peers.sent(addr(54), now, || Ok(2)).unwrap();
        assert_eq!(peers.admit(mapped(54), now), Some(&mut 2));
        assert_eq!(peers.sent(mapped(54), now, || panic!("existing")), Ok(&mut 2));
        assert!(peers.pin(mapped(53), true));
        assert_eq!(peers.get(mapped(53)), Some(&1));
        assert_eq!(peers.remove(mapped(53)), Some(1));
        assert_eq!(peers.iter().map(|(key, _)| key).collect::<Vec<_>>(), vec![addr(54)]);
    }

    #[test]
    fn native_v6_ignores_flowinfo_and_scope() {
        let now = Instant::now();
        let ip: Ipv6Addr = "fe80::1234".parse().unwrap();
        let a = SocketAddr::V6(SocketAddrV6::new(ip, 53, 7, 9));
        let b = SocketAddr::V6(SocketAddrV6::new(ip, 53, 11, 13));
        let canonical = SocketAddr::V6(SocketAddrV6::new(ip, 53, 0, 0));
        assert_eq!(normalize(a), canonical);
        let mut peers = Peers::new(UDP_IDLE);
        peers.sent(a, now, || Ok(1)).unwrap();
        assert_eq!(peers.admit(b, now), Some(&mut 1));
        assert!(peers.pin(b, true));
        assert_eq!(peers.get(b), Some(&1));
        assert_eq!(peers.drain(), vec![(canonical, 1)]);
        let compatible: SocketAddr = "[::192.0.2.1]:53".parse().unwrap();
        assert_eq!(normalize(compatible), compatible);
        assert_eq!(normalize(addr(53)), addr(53));
    }

    #[test]
    fn expiry_boundary_is_120_seconds() {
        let now = Instant::now();
        let mut peers = Peers::new(UDP_IDLE);
        peers.sent(addr(53), now, || Ok(1)).unwrap();
        peers.sent(addr(54), now, || Ok(2)).unwrap();
        assert_eq!(peers.admit(addr(53), later(now, 119)), Some(&mut 1));
        assert_eq!(peers.admit(addr(54), later(now, 120)), None);
        assert_eq!(peers.get(addr(54)), None);
        assert_eq!(peers.len(), 1);
    }

    #[test]
    fn admit_and_sent_refresh_activity() {
        let now = Instant::now();
        let mut peers = Peers::new(UDP_IDLE);
        peers.sent(addr(53), now, || Ok(1)).unwrap();
        assert_eq!(peers.admit(addr(53), later(now, 119)), Some(&mut 1));
        assert_eq!(peers.next_expiry(), Some(later(now, 239)));
        assert_eq!(peers.sent(addr(53), later(now, 238), || panic!("live")), Ok(&mut 1));
        assert_eq!(peers.next_expiry(), Some(later(now, 358)));
        assert_eq!(peers.admit(addr(53), later(now, 358)), None);
    }

    #[test]
    fn sent_replaces_expired_value() {
        let now = Instant::now();
        let mut peers = Peers::new(UDP_IDLE);
        peers.sent(addr(53), now, || Ok(String::from("old"))).unwrap();
        let value = peers.sent(addr(53), later(now, 120), || Ok(String::from("new"))).unwrap();
        assert_eq!(value, "new");
        assert_eq!(peers.len(), 1);
        assert_eq!(peers.next_expiry(), Some(later(now, 240)));
    }

    #[test]
    fn pinned_survives_idle_and_unpin_restores_expiry() {
        let now = Instant::now();
        let mut peers = Peers::new(UDP_IDLE);
        assert!(!peers.pin(addr(53), true));
        peers.sent(addr(53), now, || Ok(1)).unwrap();
        assert!(peers.pin(addr(53), true));
        assert_eq!(peers.next_expiry(), None);
        assert!(peers.expire(later(now, 1000)).is_empty());
        assert_eq!(peers.admit(addr(53), later(now, 1000)), Some(&mut 1));
        assert_eq!(peers.sent(addr(53), later(now, 2000), || panic!("pinned")), Ok(&mut 1));
        assert!(peers.pin(addr(53), false));
        assert_eq!(peers.next_expiry(), Some(later(now, 2120)));
        assert_eq!(peers.admit(addr(53), later(now, 2120)), None);
    }

    #[test]
    fn expire_takes_exactly_idle_unpinned_peers() {
        let now = Instant::now();
        let mut peers = Peers::new(UDP_IDLE);
        for port in 1..=4 {
            peers.sent(addr(port), later(now, u64::from(port - 1)), || Ok(port)).unwrap();
        }
        peers.pin(addr(2), true);
        let mut expired = peers.expire(later(now, 122));
        expired.sort_by_key(|(addr, _)| *addr);
        assert_eq!(expired, vec![(addr(1), 1), (addr(3), 3)]);
        assert_eq!(peers.len(), 2);
        assert_eq!(peers.get(addr(2)), Some(&2));
        assert_eq!(peers.get(addr(4)), Some(&4));
        assert!(peers.expire(later(now, 122)).is_empty());
    }

    #[test]
    fn next_expiry_picks_earliest_unpinned() {
        let now = Instant::now();
        let mut peers = Peers::new(UDP_IDLE);
        assert_eq!(peers.next_expiry(), None);
        peers.sent(addr(1), now, || Ok(1)).unwrap();
        peers.sent(addr(2), later(now, 10), || Ok(2)).unwrap();
        peers.sent(addr(3), later(now, 20), || Ok(3)).unwrap();
        peers.pin(addr(1), true);
        assert_eq!(peers.next_expiry(), Some(later(now, 130)));
        peers.admit(addr(2), later(now, 30));
        assert_eq!(peers.next_expiry(), Some(later(now, 140)));
    }

    #[test]
    fn full_table_evicts_least_active_unpinned() {
        let now = Instant::now();
        let mut peers = Peers::new(Duration::from_secs(10000));
        for i in 0..MAX_PEERS {
            peers.sent(addr(i as u16), later(now, i as u64), || Ok(i)).unwrap();
        }
        peers.pin(addr(0), true);
        peers.admit(addr(1), later(now, 300));
        peers.sent(addr(2), later(now, 301), || panic!("live")).unwrap();
        peers.sent(addr(1000), later(now, 1000), || Ok(1000)).unwrap();
        assert_eq!(peers.len(), MAX_PEERS);
        assert_eq!(peers.get(addr(3)), None);
        for port in 0..=2 {
            assert_eq!(peers.get(addr(port)), Some(&(port as usize)));
        }
        assert_eq!(peers.get(addr(1000)), Some(&1000));
    }

    #[test]
    fn all_pinned_full_table_refuses_without_make() {
        let now = Instant::now();
        let mut peers = Peers::new(UDP_IDLE);
        for i in 0..MAX_PEERS {
            peers.sent(addr(i as u16), now, || Ok(i)).unwrap();
            peers.pin(addr(i as u16), true);
        }
        assert_eq!(peers.sent(addr(1000), later(now, 1000), || panic!("full")), Err(libc::ENOBUFS));
        assert_eq!(peers.len(), MAX_PEERS);
        assert_eq!(peers.sent(addr(0), later(now, 1000), || panic!("existing")), Ok(&mut 0));
    }

    #[test]
    fn make_error_leaves_table_unchanged_with_spare_capacity() {
        let now = Instant::now();
        let mut peers = Peers::new(UDP_IDLE);
        peers.sent(addr(53), now, || Ok(1)).unwrap();
        assert_eq!(peers.sent(addr(54), later(now, 10), || Err(libc::EACCES)), Err(libc::EACCES));
        assert_eq!(peers.len(), 1);
        assert_eq!(peers.get(addr(53)), Some(&1));
        assert_eq!(peers.get(addr(54)), None);
        assert_eq!(peers.next_expiry(), Some(later(now, 120)));
    }

    #[test]
    fn make_error_keeps_prior_eviction() {
        let now = Instant::now();
        let mut peers = Peers::new(Duration::from_secs(10000));
        for i in 0..MAX_PEERS {
            peers.sent(addr(i as u16), later(now, i as u64), || Ok(i)).unwrap();
        }
        assert_eq!(peers.sent(addr(1000), later(now, 300), || Err(libc::EIO)), Err(libc::EIO));
        assert_eq!(peers.len(), MAX_PEERS - 1);
        assert_eq!(peers.get(addr(0)), None);
        assert_eq!(peers.get(addr(1000)), None);
    }

    #[test]
    fn port_zero_has_normal_admission_and_expiry() {
        let now = Instant::now();
        let mut peers = Peers::new(UDP_IDLE);
        assert_eq!(peers.admit(addr(0), now), None);
        peers.sent(mapped(0), now, || Ok(7)).unwrap();
        assert_eq!(peers.admit(addr(0), now), Some(&mut 7));
        assert_eq!(peers.admit(addr(1), now), None);
        assert_eq!(peers.expire(later(now, 120)), vec![(addr(0), 7)]);
    }

    #[test]
    fn presence_iteration_removal_and_drain_do_not_refresh() {
        let now = Instant::now();
        let mut peers = Peers::new(UDP_IDLE);
        peers.sent(mapped(53), now, || Ok(1)).unwrap();
        peers.sent(addr(54), now, || Ok(2)).unwrap();
        assert_eq!(peers.get(mapped(53)), Some(&1));
        let mut snapshot: Vec<_> = peers.iter().map(|(addr, value)| (addr, *value)).collect();
        snapshot.sort();
        assert_eq!(snapshot, vec![(addr(53), 1), (addr(54), 2)]);
        for (_, value) in peers.iter_mut() {
            *value += 10;
        }
        assert_eq!(peers.next_expiry(), Some(later(now, 120)));
        assert_eq!(peers.remove(mapped(53)), Some(11));
        assert_eq!(peers.remove(addr(53)), None);
        assert_eq!(peers.drain(), vec![(addr(54), 12)]);
        assert!(peers.is_empty());
        assert_eq!(peers.next_expiry(), None);
        assert!(peers.drain().is_empty());
    }

    // ---- the relay's sockets, on the loopback of wherever the tests run ----

    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};
    use std::os::unix::net::{UnixDatagram, UnixStream};

    fn scratch(tag: &str) -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir()
            .join(format!("relay-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn v4(port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
    }

    #[test]
    fn peer_names_round_trip() {
        let to = SocketAddrV4::new(Ipv4Addr::new(192, 168, 31, 145), 8080);
        assert_eq!(peer_name(false, 40000, to), "x40000-c0a81f91-8080");
        assert_eq!(peer_name(true, 7, to), "y7-c0a81f91-0");
        assert_eq!(parse_peer_name("x40000-c0a81f91-8080"), Some((false, 40000, to)));
        assert_eq!(parse_peer_name("y7-c0a81f91-0"), Some((true, 7, SocketAddrV4::new(*to.ip(), 0))));
        for bad in ["u40000", "x0-c0a81f91-1", "x1-c0a81f9-1", "x1-c0a81f91-01", "y1-c0a81f91-5", "x1-c0a81f91-1-2", ""] {
            assert_eq!(parse_peer_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn dial_gives_the_real_errno() {
        // A port of the loopback nobody listens on: freed just before.
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        assert_eq!(dial(v4(port), &|| false).err(), Some(libc::ECONNREFUSED));
    }

    /// The guest's stream and the host's are joined; each EOF passes on as a half close, so
    /// the far side still answers after the guest stops sending.
    #[test]
    fn stream_carries_both_ways_and_half_closes() {
        let dir = scratch("tcp");
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let relay = Relay::new();
        let host = dial(v4(port), &|| false).unwrap();
        let (mut conn, _) = server.accept().unwrap();
        let standin_fd = new_socket(libc::AF_UNIX, libc::SOCK_STREAM, 0).unwrap();
        let key = (1, 2);
        relay.attach_stream(&dir, &standin_fd, host, key, &[(libc::IPPROTO_TCP, libc::TCP_NODELAY, 1)]).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "the one-time path is gone");
        // M6-05: options set before the dial are on the host socket, and later ones follow.
        relay.sync(key, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
        let held = relay.streams.lock().unwrap().get(&key).and_then(Weak::upgrade).expect("host socket known");
        let get = |level, name| {
            let mut v: libc::c_int = -1;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: an int option into an int.
            unsafe { libc::getsockopt(held.as_raw_fd(), level, name, (&mut v as *mut libc::c_int).cast(), &mut len) };
            v
        };
        assert_eq!(get(libc::IPPROTO_TCP, libc::TCP_NODELAY), 1);
        assert_eq!(get(libc::SOL_SOCKET, libc::SO_KEEPALIVE), 1);
        drop(held);
        let mut guest = UnixStream::from(standin_fd);
        let big = vec![0x5au8; 1 << 20];
        guest.write_all(&big).unwrap();
        guest.shutdown(std::net::Shutdown::Write).unwrap();
        let mut got = Vec::new();
        conn.read_to_end(&mut got).unwrap();
        assert_eq!(got.len(), big.len());
        conn.write_all(b"bye").unwrap();
        drop(conn);
        let mut back = Vec::new();
        guest.read_to_end(&mut back).unwrap();
        assert_eq!(back, b"bye");
    }

    /// A UDP stand-in's datagrams reach the destination; only that destination's answers
    /// come back, from the socket named for it.
    #[test]
    fn datagrams_come_back_only_from_where_they_went() {
        let dir = scratch("udp");
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sport = server.local_addr().unwrap().port();
        let standin_path = dir.join("u40001");
        let standin = UnixDatagram::bind(&standin_path).unwrap();
        standin.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let relay = Relay::new();
        relay.route(&dir, (1, 2), Dgram::Udp, 40001, standin_path.clone(), v4(sport), None).unwrap();
        let peer_path = dir.join(peer_name(false, 40001, v4(sport)));
        standin.send_to(b"ping", &peer_path).unwrap();
        let mut buf = [0u8; 64];
        server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (n, relay_addr) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");
        stranger.send_to(b"stranger", relay_addr).unwrap();
        server.send_to(b"pong", relay_addr).unwrap();
        let (n, from) = standin.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(from.as_pathname(), Some(peer_path.as_path()));
        assert!(standin.recv_from(&mut buf).is_err(), "nothing from an address never sent to");
        assert_eq!(relay.flows(), 1);
    }

    /// A connected stand-in sends and receives with plain send and recv.
    #[test]
    fn connected_datagram_stand_in() {
        let dir = scratch("udpc");
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sport = server.local_addr().unwrap().port();
        let standin_path = dir.join("u40002");
        let standin = UnixDatagram::bind(&standin_path).unwrap();
        standin.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let fd: OwnedFd = standin.try_clone().unwrap().into();
        let relay = Relay::new();
        relay.route(&dir, (1, 3), Dgram::Udp, 40002, standin_path, v4(sport), Some(&fd)).unwrap();
        standin.send(b"one").unwrap();
        let mut buf = [0u8; 16];
        server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (n, back) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"one");
        server.send_to(b"two", back).unwrap();
        let n = standin.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"two");
    }

    #[test]
    fn connect_only_flow_makes_no_host_socket() {
        let dir = scratch("udp-connect-only");
        let relay = Relay::new();
        for (i, dest) in [v4(9), SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)].into_iter().enumerate() {
            let local = 40005 + i as u16;
            let owner = (1, 6 + i as u64);
            let standin_path = dir.join(format!("u{local}"));
            let standin = UnixDatagram::bind(&standin_path).unwrap();
            let fd: OwnedFd = standin.try_clone().unwrap().into();
            relay.route(&dir, owner, Dgram::Udp, local, standin_path, dest, Some(&fd)).unwrap();
            assert_eq!(relay.host_peer(owner), None);
            assert_eq!(relay.host_local_port(owner), None);
        }
    }

    #[test]
    fn single_destination_host_socket_is_connected() {
        let dir = scratch("udp-one");
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let dest = v4(server.local_addr().unwrap().port());
        let standin_path = dir.join("u40003");
        let standin = UnixDatagram::bind(&standin_path).unwrap();
        standin.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let relay = Relay::new();
        let owner = (1, 4);
        assert_eq!(relay.host_peer(owner), None);
        assert_eq!(relay.host_local_port(owner), None);
        relay.route(&dir, owner, Dgram::Udp, 40003, standin_path.clone(), dest, None).unwrap();
        assert_eq!(relay.host_peer(owner), None, "no host socket before the first datagram");
        let peer_path = dir.join(peer_name(false, 40003, dest));
        standin.send_to(b"ping", &peer_path).unwrap();
        let mut buf = [0u8; 64];
        let (n, back) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(relay.host_peer(owner), Some(Ok(dest)));
        assert_eq!(relay.host_local_port(owner), Some(Ok(back.port())));
        relay.route(&dir, owner, Dgram::Udp, 40003, standin_path, dest, None).unwrap();
        assert_eq!(relay.host_peer(owner), Some(Ok(dest)), "the same destination stays connected");
        stranger.send_to(b"stranger", back).unwrap();
        server.send_to(b"pong", back).unwrap();
        let (n, from) = standin.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(from.as_pathname(), Some(peer_path.as_path()));
        standin.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let err = standin.recv_from(&mut buf).unwrap_err();
        assert!(matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
                "nothing from the stranger: {err}");
    }

    #[test]
    fn second_destination_falls_back_to_unconnected() {
        let dir = scratch("udp-two");
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
        a.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        b.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let dest_a = v4(a.local_addr().unwrap().port());
        let dest_b = v4(b.local_addr().unwrap().port());
        let standin_path = dir.join("u40004");
        let standin = UnixDatagram::bind(&standin_path).unwrap();
        standin.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let relay = Relay::new();
        let owner = (1, 5);
        relay.route(&dir, owner, Dgram::Udp, 40004, standin_path.clone(), dest_a, None).unwrap();
        let path_a = dir.join(peer_name(false, 40004, dest_a));
        let path_b = dir.join(peer_name(false, 40004, dest_b));
        standin.send_to(b"to A", &path_a).unwrap();
        let mut buf = [0u8; 64];
        let (n, back_a) = a.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"to A");
        assert_eq!(relay.host_peer(owner), Some(Ok(dest_a)));
        let port = relay.host_local_port(owner).unwrap().unwrap();
        assert_ne!(port, 0);
        assert_eq!(port, back_a.port());
        relay.route(&dir, owner, Dgram::Udp, 40004, standin_path.clone(), dest_b, None).unwrap();
        assert_eq!(relay.host_peer(owner), Some(Ok(dest_a)), "still connected before sending to B");
        assert_eq!(relay.host_local_port(owner), Some(Ok(port)));
        standin.send_to(b"to B", &path_b).unwrap();
        let (n, back_b) = b.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"to B");
        assert_eq!(relay.host_peer(owner), Some(Err(libc::ENOTCONN)));
        assert_eq!(relay.host_local_port(owner), Some(Ok(port)));
        assert_eq!(back_a.port(), back_b.port());
        stranger.send_to(b"stranger", back_a).unwrap();
        a.send_to(b"from A", back_a).unwrap();
        b.send_to(b"from B", back_b).unwrap();
        let (mut got_a, mut got_b) = (false, false);
        for _ in 0..2 {
            let (n, from) = standin.recv_from(&mut buf).unwrap();
            match &buf[..n] {
                b"from A" => {
                    assert!(!got_a);
                    assert_eq!(from.as_pathname(), Some(path_a.as_path()));
                    got_a = true;
                }
                b"from B" => {
                    assert!(!got_b);
                    assert_eq!(from.as_pathname(), Some(path_b.as_path()));
                    got_b = true;
                }
                other => panic!("unexpected reply: {other:?}"),
            }
        }
        assert!(got_a && got_b);
        standin.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let err = standin.recv_from(&mut buf).unwrap_err();
        assert!(matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut),
                "nothing from the stranger: {err}");
        relay.route(&dir, owner, Dgram::Udp, 40004, standin_path, dest_a, None).unwrap();
        assert_eq!(relay.host_peer(owner), Some(Err(libc::ENOTCONN)), "fallback is sticky");
        assert_eq!(relay.host_local_port(owner), Some(Ok(port)));
    }
}
