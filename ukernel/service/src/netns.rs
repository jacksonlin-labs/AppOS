//! The instance's network namespace (M3-02): its iptables tables (`crate::xtables`) and
//! the netlink families NETLINK_ROUTE and NETLINK_NETFILTER (`crate::netlink`), reached
//! from calls. `loader/shim/proto.h`, Network, has the wire; `loader/shim/net.c` the guest
//! side.
//!
//! A guest netlink socket is one end of an AF_UNIX SOCK_SEQPACKET pair; this file holds
//! the other end and the socket's netlink state, by the guest end's (st_dev, st_ino): the
//! portid, its multicast groups, a connected destination, the options. A send is answered
//! here before it returns, as `netlink_sendmsg` runs the kernel's input in the sender's
//! context: whatever the kernel would queue for the sender is sent into the pair. The
//! guest end closing shows here as a hang-up; such sockets are dropped, with what they
//! owned, before the next socket is opened, bound or sent on.
//!
//! Not modelled: multicast delivery (no notifications reach a group), user-to-user
//! broadcast, SCM_CREDENTIALS sent by the guest, NETLINK_PKTINFO's cmsg.
//!
//! M6-02: a guest inet socket is an AF_UNIX stand-in (docs/12 §4.2) and its record lives
//! here (`crate::sockrec`), by the stand-in's (st_dev, st_ino). bind keeps the address
//! after inet_bind's and inet6_bind's checks; until the relay (M6-04) connect finds no
//! route to an external destination, which is the outbound gate closed.
//!
//! M6-03 (docs/12 §4.4): a local destination is the port table's (`crate::porttable`), one
//! per instance under `guest/tmpfs/<pid>/net/`. bind and listen give a TCP or UDP stand-in
//! the path of its port, which this file binds on the stand-in the shim sends; connect
//! names the path the shim connects the stand-in to. A TCP client without a port gets an
//! abstract name carrying one, so the socket accept(2) gives the listener can be told
//! where it came from (`adopt`). Nothing here hears of a close: a port is checked when
//! somebody wants it (`stale`), and the directory goes with the instance (`end`).

use crate::channel::Call;
use crate::identity;
use crate::netlink::{self, Net, Sender, NETLINK_NETFILTER, NETLINK_ROUTE};
use crate::channel::Wait;
use crate::porttable::{self, Entry, Kind, PortTable, Proto};
use crate::relay::{self, Dgram, Relay};
use crate::sockrec::{self, Class, InetAddr, Key, Liveness, ProcFds, SockRec, SockRecs, State};
use crate::xtables::{self, Family, GuestMem, Xtables};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const fn err(e: i32) -> i64 {
    -(e as i64)
}

const CAP_NET_ADMIN: u32 = 12;
const CAP_NET_BIND_SERVICE: u32 = 10;
/// inet_prot_sock: ports below need CAP_NET_BIND_SERVICE.
const PROT_SOCK: u16 = 1024;
/// `struct sockaddr_in`, and SIN6_LEN_RFC2133: a `struct sockaddr_in6` without its scope.
const SIN_LEN: usize = 16;
const SIN6_LEN_RFC2133: usize = 24;
/// move_addr_to_kernel: a `struct sockaddr_storage`.
const SOCKADDR_MAX: i64 = 128;
const CAP_NET_BROADCAST: u32 = 11;
/// Room for a dump: a connected pair's datagrams count against the sender's buffer.
const SNDBUF: libc::c_int = 4 << 20;
/// The guest end's sk_sndbuf as created (net.core.wmem_default), less netlink_sendmsg's 32.
const SEND_MAX: usize = 212_992 - 32;
const UIO_MAXIOV: u64 = 1024;
const AF_NETLINK: u16 = 16;
const AF_UNSPEC: u16 = 0;
/// `struct sockaddr_nl`.
const NL_ADDR: usize = 12;
/// `struct msghdr` and `struct iovec` of a 64-bit guest.
const MSGHDR: usize = 56;
const IOVEC: usize = 16;
const MSG_OOB: i64 = 1;

const NETLINK_ADD_MEMBERSHIP: i64 = 1;
const NETLINK_DROP_MEMBERSHIP: i64 = 2;
const NETLINK_PKTINFO: i64 = 3;
const NETLINK_BROADCAST_ERROR: i64 = 4;
const NETLINK_NO_ENOBUFS: i64 = 5;
const NETLINK_LISTEN_ALL_NSID: i64 = 8;
const NETLINK_LIST_MEMBERSHIPS: i64 = 9;
const NETLINK_CAP_ACK: i64 = 10;
const NETLINK_EXT_ACK: i64 = 11;
const NETLINK_GET_STRICT_CHK: i64 = 12;
/// The options that are a flag each, as `nlk->flags` keeps them.
const FLAG_OPTS: [i64; 7] = [
    NETLINK_PKTINFO,
    NETLINK_BROADCAST_ERROR,
    NETLINK_NO_ENOBUFS,
    NETLINK_LISTEN_ALL_NSID,
    NETLINK_CAP_ACK,
    NETLINK_EXT_ACK,
    NETLINK_GET_STRICT_CHK,
];

/// What each family's `netlink_kernel_cfg` says: multicast groups, and whether an
/// unprivileged socket may join them (NL_CFG_F_NONROOT_RECV). Neither lets one send to a
/// group or a user port (NL_CFG_F_NONROOT_SEND).
fn family(protocol: i32) -> (u32, bool) {
    match protocol {
        NETLINK_ROUTE => (36, true),     // RTNLGRP_MAX, rtnetlink_net_init
        _ => (9, false),                 // NFNLGRP_MAX, nfnetlink_net_init
    }
}

struct Sock {
    protocol: i32,
    end: OwnedFd,
    /// 0 until bound: no kernel socket of a family has port 0 but the kernel's own.
    portid: u32,
    groups: u64,
    dst_portid: u32,
    dst_group: u32,
    flags: u32,
}

impl Sock {
    fn flag(&self, opt: i64) -> bool {
        self.flags & (1 << opt) != 0
    }
    fn closed(&self) -> bool {
        let mut p = libc::pollfd { fd: self.end.as_raw_fd(), events: 0, revents: 0 };
        // SAFETY: one valid pollfd, no wait.
        let n = unsafe { libc::poll(&mut p, 1, 0) };
        n > 0 && p.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
    }
}

struct Socks {
    by_key: HashMap<(u64, u64), Sock>,
    /// `netlink_autobind`'s rover: where the next port goes when the tgid is taken.
    rover: i32,
}

pub struct NetNs {
    xt: Mutex<Xtables>,
    net: Mutex<Net>,
    socks: Mutex<Socks>,
    /// M6-02: the inet stand-ins' records.
    recs: Mutex<SockRecs>,
    /// M6-03: the local port table. Locked after `recs` when both are held.
    ports: Mutex<PortTable>,
    /// Which socket inodes some process has open, read at most once per `LIVE_TTL`.
    live: Mutex<Option<(Instant, Option<HashSet<u64>>)>>,
    /// M6-04: the relay to external destinations, and the outbound gate.
    pub relay: Relay,
    /// M6-05: the non-blocking connects whose dial runs on, by the stand-in's key. Locked
    /// after `recs`.
    dials: Mutex<HashMap<Key, Arc<Dial>>>,
}

/// M6-05: a dial a non-blocking connect left running. Its eventfd becomes readable, for
/// good, once the record has the outcome.
struct Dial {
    done: OwnedFd,
}

/// One /proc walk answers every port a claim looks at.
const LIVE_TTL: Duration = Duration::from_secs(2);
/// Bytes of an option kept by SOCK_OPT (an ip_mreqn, a group_source_req, …).
const OPT_MAX: usize = 256;
/// Tries at an ephemeral port whose name turns out to be taken all the same.
const AUTOBIND_TRIES: usize = 8;
/// M6-05: a non-blocking connect's dial thread; it only waits and joins.
const DIAL_STACK: usize = 128 << 10;

/// The instance's port directory: beside its tmpfs contents (storage.rs `tmpfs_root`), so a
/// crashed instance's is cleared by the next one with the rest.
fn net_dir() -> PathBuf {
    crate::porttable::instance_dir()
}

/// Guest memory as `crate::xtables` reads and writes it.
struct Mem<'a, 'b>(&'a Call<'b>);

impl GuestMem for Mem<'_, '_> {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), i32> {
        self.0.read_mem(addr, buf).map_err(|e| (-e) as i32)
    }
    fn write(&self, addr: u64, data: &[u8]) -> Result<(), i32> {
        self.0.write_mem(addr, data).map_err(|e| (-e) as i32)
    }
}

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_ne_bytes([b[off], b[off + 1]])
}
fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes(b[off..off + 4].try_into().expect("4 bytes"))
}
fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes(b[off..off + 8].try_into().expect("8 bytes"))
}

/// The lowest set bit, counted from 1, as ffs.
fn ffs(v: u32) -> u32 {
    if v == 0 {
        0
    } else {
        v.trailing_zeros() + 1
    }
}

impl NetNs {
    pub fn new() -> NetNs {
        NetNs {
            xt: Mutex::new(Xtables::new()),
            net: Mutex::new(Net::new()),
            socks: Mutex::new(Socks { by_key: HashMap::new(), rover: -4096 }),
            recs: Mutex::new(SockRecs::new()),
            ports: Mutex::new(PortTable::new(net_dir())),
            live: Mutex::new(None),
            relay: Relay::new(),
            dials: Mutex::new(HashMap::new()),
        }
    }

    /// M6-04 (docs/12 §4.0): the instance's outbound gate, from its launch parameters;
    /// set before any guest runs and never again.
    pub fn set_outbound(&self, open: bool) {
        self.relay.set_open(open);
    }

    /// The instance ends: its port directory goes with every path in it.
    pub fn end(&self) {
        self.ports.lock().expect("port table").clear();
    }

    /// iptables' sockopts. The capability is do_ipt_{get,set}_ctl's first check.
    fn xt(&self, call: &Call) -> i64 {
        let [family, set, optname, optval, optlen, _] = call.args;
        let fam = match family {
            2 => Family::Ipv4,
            10 => Family::Ipv6,
            _ => return err(libc::ENOPROTOOPT),
        };
        if !identity::capable(call, CAP_NET_ADMIN) {
            return err(libc::EPERM);
        }
        let mem = Mem(call);
        let (mut optname, optval, optlen) = (optname as i32, optval as u64, optlen as u32);
        // ip6_tables.h numbers the revisions 68 and 69; 66 and 67 fall in its range unused.
        if fam == Family::Ipv6 && set == 0 {
            optname = match optname {
                66 | 67 => return err(libc::EINVAL),
                68 => xtables::SO_GET_REVISION_MATCH,
                69 => xtables::SO_GET_REVISION_TARGET,
                o => o,
            };
        }
        let result = if set != 0 {
            self.xt.lock().expect("xtables").set_with_nodes(
                fam, optname, optval, optlen, &mem, &crate::xtquota::ProcNodes(&call.inst().vfs),
            ).map(|()| 0)
        } else {
            self.xt.lock().expect("xtables").get(fam, optname, optval, optlen, &mem)
        };
        match result {
            Ok(v) => i64::from(v),
            Err(e) => {
                if set != 0 {
                    eprintln!("appos-kernel: xtables: setsockopt {optname} of family {family}: errno {e}");
                }
                err(e)
            }
        }
    }

    /// Drop the sockets whose guest end is gone, and what their ports held.
    fn sweep(&self, socks: &mut Socks) {
        let gone: Vec<(u64, u64)> = socks.by_key.iter().filter(|(_, s)| s.closed()).map(|(k, _)| *k).collect();
        for key in gone {
            if let Some(sock) = socks.by_key.remove(&key) {
                if sock.portid != 0 {
                    self.net.lock().expect("net").release(sock.protocol, sock.portid);
                }
            }
        }
    }

    fn open(&self, call: &Call) -> i64 {
        let Some(end) = call.take_fd() else { return err(libc::EBADF) };
        let protocol = call.args[0] as i32;
        if protocol != NETLINK_ROUTE && protocol != NETLINK_NETFILTER {
            return err(libc::EPROTONOSUPPORT);
        }
        // The host's wmem_max caps it; failing leaves the default.
        // SAFETY: a valid fd and a c_int option value.
        unsafe {
            libc::setsockopt(
                end.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&SNDBUF as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let key = (call.args[1] as u64, call.args[2] as u64);
        let mut socks = self.socks.lock().expect("netlink socks");
        self.sweep(&mut socks);
        socks.by_key.insert(key, Sock { protocol, end, portid: 0, groups: 0, dst_portid: 0, dst_group: 0, flags: 0 });
        0
    }

    /// M7-03: NET_IFREQ (proto.h), an interface ioctl on any guest socket, answered from
    /// the instance's links (`Net::ifreq`); the host's are never asked. `struct ifreq` is
    /// read whole and written back whole, as get_user_ifreq and put_user_ifreq do.
    fn ifreq(&self, call: &Call) -> i64 {
        let (cmd, arg, family) = (call.args[0] as u32, call.args[1] as u64, call.args[2] as u16);
        let admin = identity::capable(call, CAP_NET_ADMIN);
        let net = self.net.lock().expect("net");
        if cmd == netlink::SIOCGIFCONF {
            return Self::ifconf(call, &net, arg);
        }
        let mut ifr = [0u8; netlink::IFREQ_SIZE];
        if call.read_mem(arg, &mut ifr).is_err() {
            return err(libc::EFAULT);
        }
        match net.ifreq(cmd, family, admin, &mut ifr) {
            Ok(true) => {
                if call.write_mem(arg, &ifr).is_err() {
                    return err(libc::EFAULT);
                }
                0
            }
            Ok(false) => 0,
            Err(e) => err(e),
        }
    }

    /// SIOCGIFCONF: `struct ifconf` (ifc_len, then the buffer at 8). No buffer, the length
    /// all would take; else as many whole entries as fit, and the length they took.
    fn ifconf(call: &Call, net: &Net, arg: u64) -> i64 {
        let mut ifc = [0u8; 16];
        if call.read_mem(arg, &mut ifc).is_err() {
            return err(libc::EFAULT);
        }
        let (len, buf) = (u32_at(&ifc, 0) as i32, u64_at(&ifc, 8));
        let entries = net.ifconf();
        let mut total = 0usize;
        if buf == 0 {
            total = entries.len() * netlink::IFREQ_SIZE;
        } else {
            let mut room = len.max(0) as usize;
            for ifr in &entries {
                if room < netlink::IFREQ_SIZE {
                    break;
                }
                if call.write_mem(buf + total as u64, ifr).is_err() {
                    return err(libc::EFAULT);
                }
                total += netlink::IFREQ_SIZE;
                room -= netlink::IFREQ_SIZE;
            }
        }
        if call.write_mem(arg, &(total as i32).to_ne_bytes()).is_err() {
            return err(libc::EFAULT);
        }
        0
    }

    /// M6-02: SOCK, a stand-in's record (proto.h).
    fn sock(&self, call: &Call) -> i64 {
        let r = match call.args[0] {
            appos_proto::SOCK_OPEN => return self.sock_open(call),
            appos_proto::SOCK_BIND => self.sock_bind(call),
            appos_proto::SOCK_CONNECT => self.sock_connect(call),
            appos_proto::SOCK_QUERY => self.sock_query(call),
            appos_proto::SOCK_AUTOBIND => self.sock_autobind(call),
            appos_proto::SOCK_RECLAIM => self.sock_reclaim(call),
            appos_proto::SOCK_NETDIR => self.sock_netdir(call),
            appos_proto::SOCK_OPT => self.sock_opt(call),
            appos_proto::SOCK_ADDR => self.sock_name(call),
            appos_proto::SOCK_ROUTE => self.sock_route(call),
            appos_proto::SOCK_GETOPT => self.sock_getopt(call),
            _ => Err(libc::EINVAL),
        };
        match r {
            Ok(v) => v,
            Err(e) => err(e),
        }
    }

    /// A new stand-in: its key is read from the file itself, not taken from the guest.
    fn sock_open(&self, call: &Call) -> i64 {
        let Some(standin) = call.take_fd() else { return err(libc::EBADF) };
        let rec = match SockRec::new(call.args[1] as u16, call.args[2] as i32, call.args[3] as i32) {
            Ok(rec) => rec,
            Err(e) => return err(e),
        };
        let key = match fd_key(&standin) {
            Ok(key) => key,
            Err(e) => return err(e),
        };
        self.recs.lock().expect("socket records").insert(key, rec, &ProcFds, Instant::now());
        0
    }

    /// The stand-in a request sent, and its key: the file's own when it came, else the
    /// guest's numbers (a call that needs no socket).
    fn standin(call: &Call) -> Result<(Key, Option<OwnedFd>), i32> {
        match call.take_fd() {
            Some(fd) => Ok((fd_key(&fd)?, Some(fd))),
            None => Ok(((call.args[1] as u64, call.args[2] as u64), None)),
        }
    }

    fn read_sockaddr(call: &Call) -> Result<Vec<u8>, i32> {
        let (addr, len) = (call.args[3] as u64, call.args[4]);
        if !(0..=SOCKADDR_MAX).contains(&len) {
            return Err(libc::EINVAL);
        }
        let mut raw = vec![0u8; len as usize];
        if !raw.is_empty() && call.read_mem(addr, &mut raw).is_err() {
            return Err(libc::EFAULT);
        }
        Ok(raw)
    }

    /// Whether a socket inode is still open somewhere; true when /proc cannot tell.
    fn holder_alive(&self, recs: &SockRecs, owner: Key) -> bool {
        if recs.get(owner).is_none() {
            return false;
        }
        let mut live = self.live.lock().expect("live sockets");
        let now = Instant::now();
        if live.as_ref().is_none_or(|(at, _)| now.duration_since(*at) >= LIVE_TTL) {
            *live = Some((now, ProcFds.live_socket_inodes()));
        }
        live.as_ref().and_then(|(_, set)| set.as_ref()).is_none_or(|set| set.contains(&owner.1))
    }

    /// Whether the holder of a port is gone (docs/12 §4.4): a try at its path that nobody
    /// answers. A TCP path refuses also while its socket is bound and not listening, so
    /// that one, and a client's port that has no path, is gone only when its socket is.
    fn stale(&self, recs: &SockRecs, dir: &std::path::Path, proto: Proto, port: u16, held: &Entry) -> bool {
        match held.kind {
            Kind::Client => !self.holder_alive(recs, held.owner),
            Kind::Path => {
                let path = PortTable::new(dir.to_path_buf()).path(proto, port);
                match porttable::probe(&path, proto == Proto::Tcp) {
                    Some(true) | None => false,
                    Some(false) if proto == Proto::Udp => true,
                    Some(false) => match recs.get(held.owner) {
                        Some(r) if r.state != State::Listening => !self.holder_alive(recs, held.owner),
                        _ => true,
                    },
                }
            }
        }
    }

    /// A port and its name for `standin`: a path (net/t<port>, net/u<port>), or for a TCP
    /// client an abstract name that only carries the port. Ok(the port).
    fn port_autobind(&self, recs: &SockRecs, ports: &mut PortTable, key: Key, standin: &OwnedFd, proto: Proto,
                client: bool) -> Result<u16, i32> {
        ports.ensure_dir().map_err(|_| libc::EIO)?;
        let dir = ports.dir().to_path_buf();
        let kind = if client { Kind::Client } else { Kind::Path };
        for _ in 0..AUTOBIND_TRIES {
            let port = ports.claim(proto, 0, Entry { owner: key, kind },
                                   &mut |p, n, held| self.stale(recs, &dir, p, n, held))?;
            let addr = if client {
                porttable::abstract_addr(format!("appos-net.{}.t{port}", std::process::id()).as_bytes())
            } else {
                porttable::path_addr(&ports.path(proto, port))
            };
            match addr.and_then(|a| porttable::bind_to(standin.as_raw_fd(), &a)) {
                Ok(()) => return Ok(port),
                Err(libc::EADDRINUSE) => {
                    // Some file or name is there all the same: leave the port to its check.
                    ports.release(proto, port, key);
                    if !client {
                        let _ = std::fs::remove_file(ports.path(proto, port));
                    }
                }
                Err(e) => {
                    ports.release(proto, port, key);
                    return Err(e);
                }
            }
        }
        Err(libc::EADDRINUSE)
    }

    /// bind(2) of an inet address on a stand-in: the kernel's checks, then the port table.
    fn sock_bind(&self, call: &Call) -> Result<i64, i32> {
        let (key, standin) = Self::standin(call)?;
        let raw = Self::read_sockaddr(call)?;
        let may_bind_low = identity::capable(call, CAP_NET_BIND_SERVICE);
        let mut recs = self.recs.lock().expect("socket records");
        let mut rec = recs.get(key).ok_or(libc::ENOTSOCK)?.clone();
        bind_rec(&mut rec, &raw, may_bind_low)?;
        if let Some(proto) = proto_of(&rec) {
            let standin = standin.ok_or(libc::EBADF)?;
            let local = rec.local.expect("bound");
            let mut ports = self.ports.lock().expect("port table");
            ports.ensure_dir().map_err(|_| libc::EIO)?;
            let dir = ports.dir().to_path_buf();
            let port = if local.port() == 0 {
                self.port_autobind(&recs, &mut ports, key, &standin, proto, false)?
            } else {
                let port = ports.claim(proto, local.port(), Entry { owner: key, kind: Kind::Path },
                                       &mut |p, n, held| self.stale(&recs, &dir, p, n, held))?;
                let path = ports.path(proto, port);
                let bound = porttable::path_addr(&path).and_then(|a| {
                    porttable::bind_to(standin.as_raw_fd(), &a).or_else(|e| {
                        // A file no entry speaks for: nobody's, since the table is the
                        // only one that names a port.
                        if e != libc::EADDRINUSE {
                            return Err(e);
                        }
                        let _ = std::fs::remove_file(&path);
                        porttable::bind_to(standin.as_raw_fd(), &a)
                    })
                });
                if let Err(e) = bound {
                    ports.release(proto, port, key);
                    return Err(e);
                }
                port
            };
            rec.local = Some(with_port(&local, port));
        }
        *recs.get_mut(key).ok_or(libc::ENOTSOCK)? = rec;
        Ok(0)
    }

    /// connect(2) of an inet address (or AF_UNSPEC) on a stand-in. RESULT args[0] is what
    /// the shim does to the stand-in (proto.h).
    fn sock_connect(&self, call: &Call) -> Result<i64, i32> {
        let (key, standin) = Self::standin(call)?;
        // M6-05: the connect(2) after one that said EINPROGRESS reports the dial once, as
        // inet_stream_connect does in SS_CONNECTING: 0 once connected, else the dial's
        // error (ECONNABORTED when SO_ERROR took it), and the socket may dial again.
        if self.recs.lock().expect("socket records").get(key).ok_or(libc::ENOTSOCK)?.sock_connecting {
            self.wait_dial(call, key)?;
            let mut recs = self.recs.lock().expect("socket records");
            let rec = recs.get_mut(key).ok_or(libc::ENOTSOCK)?;
            rec.sock_connecting = false;
            if rec.state == State::Connected {
                call.reply_args([0, 0, 0]);
                return Ok(0);
            }
            let e = std::mem::take(&mut rec.so_error);
            return Err(if e != 0 { e } else { libc::ECONNABORTED });
        }
        let raw = Self::read_sockaddr(call)?;
        let mut recs = self.recs.lock().expect("socket records");
        let mut rec = recs.get(key).ok_or(libc::ENOTSOCK)?.clone();
        let gate = self.relay.open();
        let Some(dest) = connect_rec_gated(&mut rec, &raw, gate, crate::dns::available(gate))? else {
            let dissolve = !rec.is_stream();
            *recs.get_mut(key).ok_or(libc::ENOTSOCK)? = rec;
            call.reply_args([if dissolve { 2 } else { 0 }, 0, 0]);
            return Ok(0);
        };
        let class = sockrec::classify(&dest);
        if class == Class::External || class == Class::Dns {
            let standin = standin.ok_or(libc::EBADF)?;
            let dest = v4_of(&dest).ok_or(libc::ENETUNREACH)?;
            if rec.is_stream() {
                drop(recs);
                if class == Class::Dns {
                    return self.connect_stream_dns(call, key, &standin, dest);
                }
                if call.args[5] != 0 {
                    return self.connect_stream_async(call, key, standin, dest);
                }
                return self.connect_stream_out(call, key, &standin, dest);
            }
            let mut ports = self.ports.lock().expect("port table");
            let (kind, local, path) = self.dgram_name(&recs, &mut ports, key, &standin, &mut rec)?;
            // The name the stand-in now has is the record's whatever the route says.
            *recs.get_mut(key).ok_or(libc::ENOTSOCK)? = rec.clone();
            let dir = ports.dir().to_path_buf();
            self.relay.route(&dir, key, kind, local, path, dest, Some(&standin))?;
            rec.local = Some(InetAddr::V4 { ip: sockrec::GUEST_V4, port: local });
            rec.peer = Some(InetAddr::V4 { ip: dest.ip().octets(), port: dest.port() });
            rec.state = State::Connected;
            *recs.get_mut(key).ok_or(libc::ENOTSOCK)? = rec;
            call.reply_args([0, 0, 0]);
            return Ok(0);
        }
        let proto = proto_of(&rec).ok_or(libc::ECONNREFUSED)?;
        let port = dest.port();
        let mut ports = self.ports.lock().expect("port table");
        let held = ports.get(proto, port).filter(|_| port != 0).ok_or(libc::ECONNREFUSED)?;
        if proto == Proto::Tcp
            && (held.kind != Kind::Path || recs.get(held.owner).is_none_or(|r| r.state != State::Listening))
        {
            return Err(libc::ECONNREFUSED);
        }
        let standin = standin.ok_or(libc::EBADF)?;
        let local = match rec.local {
            Some(local) => local,
            None => {
                let mine = self.port_autobind(&recs, &mut ports, key, &standin, proto, proto == Proto::Tcp)?;
                with_port(&unspecified(rec.family), mine)
            }
        };
        // What getsockname says once connected: the address the guest bound, or the one
        // the route gives, which for a local destination is that destination.
        let dest = dest.normalized();
        let source = match sockrec::classify(&local) {
            Class::Unspecified => match sockrec::classify(&dest) {
                Class::Unspecified => with_port(&loopback(&dest), local.port()),
                _ => with_port(&dest, local.port()),
            },
            _ => local,
        };
        rec.local = Some(source);
        rec.peer = Some(dest);
        rec.state = State::Connected;
        *recs.get_mut(key).ok_or(libc::ENOTSOCK)? = rec;
        call.reply_args([1, i64::from(port), 0]);
        Ok(0)
    }

    /// M6-04 (docs/12 §4.5): connect(2) of a TCP stand-in to an external IPv4 destination,
    /// the gate open. The relay dials from a host socket of the service's own; once
    /// connected, the stand-in is joined to it and getsockname says 10.0.2.15 with the
    /// stand-in's port: the one it bound, else an ephemeral one held for the connection. A
    /// failed dial's errno is the guest's, the record as it was.
    fn connect_stream_out(&self, call: &Call, key: Key, standin: &OwnedFd, dest: SocketAddrV4) -> Result<i64, i32> {
        let (port, claimed, dir) = self.begin_stream_out(key)?;
        let joined = relay::dial(dest, &|| matches!(call.wait(Some(Duration::ZERO), None), Wait::Cancelled))
            .and_then(|host| self.relay.attach_stream(&dir, standin, host, key, &self.synced_opts(key)));
        self.finish_stream_out(key, port, claimed, dest, joined, false)?;
        call.reply_args([0, 0, 0]);
        Ok(0)
    }

    /// M7-05 (docs/12 §5.4): connect(2) of a TCP stand-in to the guest's DNS server,
    /// 10.0.2.3:53, while it answers (`dns::available`). Nothing is dialled: the stand-in is
    /// joined, as a relayed connection is, to one end of a stream pair whose other end
    /// dns.rs serves. It is connected at once, blocking or not; getsockname says
    /// 10.0.2.15 with its port, getpeername 10.0.2.3:53.
    fn connect_stream_dns(&self, call: &Call, key: Key, standin: &OwnedFd, dest: SocketAddrV4) -> Result<i64, i32> {
        let (port, claimed, dir) = self.begin_stream_out(key)?;
        let joined = crate::dns::stream_pair().and_then(|(guest_side, server)| {
            self.relay.attach_stream(&dir, standin, guest_side, key, &[])?;
            crate::dns::serve_stream(server);
            Ok(())
        });
        self.finish_stream_out(key, port, claimed, dest, joined, false)?;
        call.reply_args([0, 0, 0]);
        Ok(0)
    }

    /// M6-05 (docs/12 §4.6): the same connect(2) of a non-blocking stand-in. The dial goes
    /// on in a thread of its own and the guest has EINPROGRESS at once; the stand-in stays
    /// unconnected until the dial is through, when the thread joins it to the relay as the
    /// blocking connect does. SO_ERROR, the next connect(2) and getpeername wait for that
    /// outcome (`wait_dial`); a failed dial's errno is kept for them (`so_error`).
    fn connect_stream_async(&self, call: &Call, key: Key, standin: OwnedFd, dest: SocketAddrV4) -> Result<i64, i32> {
        // SAFETY: plain eventfd; the fd is owned at once.
        let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::ENOMEM));
        }
        let dial = Arc::new(Dial { done: unsafe { OwnedFd::from_raw_fd(raw) } });
        let (port, claimed, dir) = self.begin_stream_out(key)?;
        {
            let mut recs = self.recs.lock().expect("socket records");
            if let Some(rec) = recs.get_mut(key) {
                rec.sock_connecting = true;
                rec.so_error = 0;
            }
            self.dials.lock().expect("dials").insert(key, dial.clone());
        }
        let (inst, _) = call.owners();
        let mine = dial.clone();
        let spawned = std::thread::Builder::new()
            .name("relay-dial".into())
            .stack_size(DIAL_STACK)
            .spawn(move || {
                let ns = &inst.netns;
                let joined = relay::dial(dest, &|| false)
                    .and_then(|host| ns.relay.attach_stream(&dir, &standin, host, key, &ns.synced_opts(key)));
                drop(standin);
                let _ = ns.finish_stream_out(key, port, claimed, dest, joined, true);
                ns.dial_done(key, &mine);
            });
        if spawned.is_err() {
            let _ = self.finish_stream_out(key, port, claimed, dest, Err(libc::EAGAIN), true);
            self.dial_done(key, &dial);
        }
        Err(libc::EINPROGRESS)
    }

    /// The record's outcome is in: wake whoever waits for it.
    fn dial_done(&self, key: Key, dial: &Arc<Dial>) {
        let mut dials = self.dials.lock().expect("dials");
        if dials.get(&key).is_some_and(|d| Arc::ptr_eq(d, dial)) {
            dials.remove(&key);
        }
        drop(dials);
        let one = 1u64;
        // SAFETY: eight bytes into our eventfd; it stays readable from now on.
        unsafe { libc::write(dial.done.as_raw_fd(), (&one as *const u64).cast(), 8) };
    }

    /// What the guest set of the options the relay copies onto the host socket.
    fn synced_opts(&self, key: Key) -> Vec<(i32, i32, i32)> {
        let recs = self.recs.lock().expect("socket records");
        let Some(rec) = recs.get(key) else { return Vec::new() };
        rec.opts.iter()
            .filter(|((level, optname), raw)| sockrec::relay_synced(*level, *optname) && raw.len() >= 4)
            .map(|(&(level, optname), raw)| (level, optname, i32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]])))
            .collect()
    }

    /// A dial's start: the record says Connecting, and the stand-in has its port, the one it
    /// bound or an ephemeral one claimed now (true). (port, claimed, the port directory).
    fn begin_stream_out(&self, key: Key) -> Result<(u16, bool, PathBuf), i32> {
        let recs = self.recs.lock().expect("socket records");
        let rec = recs.get(key).ok_or(libc::ENOTSOCK)?;
        if rec.state == State::Connecting {
            return Err(libc::EALREADY);
        }
        if rec.state == State::Connected {
            return Err(libc::EISCONN);
        }
        let mut ports = self.ports.lock().expect("port table");
        let dir = ports.dir().to_path_buf();
        let (port, claimed) = match rec.local {
            Some(local) => {
                // ip_route_connect: a loopback source never leaves the host (EINVAL).
                if matches!(as_family(&local, sockrec::AF_INET), InetAddr::V4 { ip, .. } if ip[0] == 127) {
                    return Err(libc::EINVAL);
                }
                (local.port(), false)
            }
            None => {
                ports.ensure_dir().map_err(|_| libc::EIO)?;
                let port = ports.claim(Proto::Tcp, 0, Entry { owner: key, kind: Kind::Client },
                                       &mut |p, n, held| self.stale(&recs, &dir, p, n, held))?;
                (port, true)
            }
        };
        drop(ports);
        drop(recs);
        let mut recs = self.recs.lock().expect("socket records");
        let rec = recs.get_mut(key).ok_or(libc::ENOTSOCK)?;
        rec.state = State::Connecting;
        Ok((port, claimed, dir))
    }

    /// A dial's end in the record: connected, or as it was before with the port given back
    /// (and, for a non-blocking connect, the errno kept for SO_ERROR).
    fn finish_stream_out(&self, key: Key, port: u16, claimed: bool, dest: SocketAddrV4, joined: Result<(), i32>,
                         keep_error: bool) -> Result<(), i32> {
        let mut recs = self.recs.lock().expect("socket records");
        let Some(rec) = recs.get_mut(key) else { return joined };
        match joined {
            Ok(()) => {
                rec.local = Some(InetAddr::V4 { ip: sockrec::GUEST_V4, port });
                rec.peer = Some(InetAddr::V4 { ip: dest.ip().octets(), port: dest.port() });
                rec.state = State::Connected;
                Ok(())
            }
            Err(e) => {
                if claimed {
                    self.ports.lock().expect("port table").release(Proto::Tcp, port, key);
                }
                rec.state = if rec.local.is_some() { State::Bound } else { State::Fresh };
                if keep_error {
                    rec.so_error = e;
                }
                Err(e)
            }
        }
    }

    /// A datagram stand-in's own name for the relay to answer at, made when it has none:
    /// a UDP one's port path (as a first send gives it), an ICMP echo one's i<ident>.
    /// (its kind, the port or ident, the path).
    fn dgram_name(&self, recs: &SockRecs, ports: &mut PortTable, key: Key, standin: &OwnedFd, rec: &mut SockRec)
                  -> Result<(Dgram, u16, PathBuf), i32> {
        match rec.protocol {
            sockrec::IPPROTO_UDP => {
                let port = match rec.local {
                    Some(local) => local.port(),
                    None => {
                        let port = self.port_autobind(recs, ports, key, standin, Proto::Udp, false)?;
                        rec.local = Some(with_port(&unspecified(rec.family), port));
                        if rec.state == State::Fresh {
                            rec.state = State::Bound;
                        }
                        port
                    }
                };
                Ok((Dgram::Udp, port, ports.path(Proto::Udp, port)))
            }
            sockrec::IPPROTO_ICMP => {
                ports.ensure_dir().map_err(|_| libc::EIO)?;
                let named = porttable::unix_name(standin.as_raw_fd(), false).ok()
                    .and_then(|name| icmp_ident(&name));
                let ident = match named {
                    Some(ident) => ident,
                    None => {
                        let ident = self.relay.bind_icmp(ports.dir(), standin)?;
                        let local = rec.local.unwrap_or_else(|| unspecified(rec.family));
                        rec.local = Some(with_port(&local, ident));
                        if rec.state == State::Fresh {
                            rec.state = State::Bound;
                        }
                        ident
                    }
                };
                Ok((Dgram::Icmp, ident, ports.dir().join(format!("i{ident}"))))
            }
            // ICMPv6: the guest has no global IPv6 address to ping from.
            _ => Err(libc::ENETUNREACH),
        }
    }

    /// M6-04: SOCK_ROUTE, a datagram to an external destination from a UDP or ICMP echo
    /// stand-in that is not connected to it: the relay's route, made or refreshed. The shim
    /// then sends to the destination's path itself. RESULT args[0] the stand-in's port or
    /// ident. ENETUNREACH with the gate shut.
    fn sock_route(&self, call: &Call) -> Result<i64, i32> {
        let (key, standin) = Self::standin(call)?;
        let raw = Self::read_sockaddr(call)?;
        let mut recs = self.recs.lock().expect("socket records");
        let mut rec = recs.get(key).ok_or(libc::ENOTSOCK)?.clone();
        if rec.is_stream() {
            return Err(libc::ENOTSOCK);
        }
        let dest = rec_addr(&rec, &raw, true)?;
        let gate = self.relay.open();
        match sockrec::classify(&dest) {
            Class::External if gate => {}
            // M7-05: the guest's DNS server, over UDP, while it answers.
            Class::Dns if rec.protocol == sockrec::IPPROTO_UDP && crate::dns::available(gate) => {
                if dest.port() != appos_proto::dns::PORT {
                    return Err(libc::ECONNREFUSED);
                }
            }
            _ => return Err(libc::ENETUNREACH),
        }
        let dest = v4_of(&dest).ok_or(libc::ENETUNREACH)?;
        let standin = standin.ok_or(libc::EBADF)?;
        let mut ports = self.ports.lock().expect("port table");
        let (kind, local, path) = self.dgram_name(&recs, &mut ports, key, &standin, &mut rec)?;
        *recs.get_mut(key).ok_or(libc::ENOTSOCK)? = rec.clone();
        let dir = ports.dir().to_path_buf();
        self.relay.route(&dir, key, kind, local, path, dest, None)?;
        *recs.get_mut(key).ok_or(libc::ENOTSOCK)? = rec;
        call.reply_args([i64::from(local), 0, 0]);
        Ok(0)
    }

    /// listen(2) (1) or a first datagram (0) of a stand-in that may have no port yet.
    fn sock_autobind(&self, call: &Call) -> Result<i64, i32> {
        let (key, standin) = Self::standin(call)?;
        let listen = call.args[3] != 0;
        let mut recs = self.recs.lock().expect("socket records");
        let mut rec = recs.get(key).ok_or(libc::ENOTSOCK)?.clone();
        let Some(proto) = proto_of(&rec) else { return Err(libc::ENOTSOCK) };
        if listen != (proto == Proto::Tcp) {
            return Err(libc::ENOTSOCK);
        }
        if listen && (rec.state == State::Connected || rec.state == State::Connecting) {
            return Err(libc::EINVAL);
        }
        let port = match rec.local {
            Some(local) => local.port(),
            None => {
                let standin = standin.ok_or(libc::EBADF)?;
                let mut ports = self.ports.lock().expect("port table");
                let port = self.port_autobind(&recs, &mut ports, key, &standin, proto, false)?;
                rec.local = Some(with_port(&unspecified(rec.family), port));
                if rec.state == State::Fresh {
                    rec.state = State::Bound;
                }
                port
            }
        };
        if listen {
            rec.state = State::Listening;
        }
        *recs.get_mut(key).ok_or(libc::ENOTSOCK)? = rec;
        call.reply_args([i64::from(port), 0, 0]);
        Ok(0)
    }

    /// The shim's connect to a port's path found nobody: the entry goes if its holder has.
    fn sock_reclaim(&self, call: &Call) -> Result<i64, i32> {
        let key = (call.args[1] as u64, call.args[2] as u64);
        let port = u16::try_from(call.args[3]).map_err(|_| libc::EINVAL)?;
        let mut recs = self.recs.lock().expect("socket records");
        let mut rec = recs.get(key).ok_or(libc::ENOTSOCK)?.clone();
        if let Some(proto) = proto_of(&rec) {
            let mut ports = self.ports.lock().expect("port table");
            let dir = ports.dir().to_path_buf();
            ports.reclaim(proto, port, &mut |p, n, held| self.stale(&recs, &dir, p, n, held));
        }
        rec.peer = None;
        rec.state = if rec.local.is_some() { State::Bound } else { State::Fresh };
        *recs.get_mut(key).ok_or(libc::ENOTSOCK)? = rec;
        Ok(0)
    }

    /// The port directory, for the shim to name a port's path itself.
    fn sock_netdir(&self, call: &Call) -> Result<i64, i32> {
        let ports = self.ports.lock().expect("port table");
        ports.ensure_dir().map_err(|_| libc::EIO)?;
        let mut path = ports.dir().as_os_str().as_bytes().to_vec();
        let len = path.len();
        // The longest name under it, "/t65535", must fit a sun_path with its NUL.
        if len + 7 + 1 > 108 {
            return Err(libc::ENAMETOOLONG);
        }
        path.push(0);
        if (call.args[2] as u64) < path.len() as u64 {
            return Err(libc::ENAMETOOLONG);
        }
        call.write_mem(call.args[1] as u64, &path).map_err(|e| (-e) as i32)?;
        Ok(len as i64)
    }

    /// setsockopt(2) of a stand-in (M6-03 multicast membership, M6-05 docs/12 §4.6 the rest):
    /// the record keeps the value (`sockrec::opt_set`); on an external TCP connection the
    /// relay's host socket gets TCP_NODELAY, SO_KEEPALIVE and TCP_KEEP* too. The optname
    /// argument carries the length in its high half (proto.h).
    fn sock_opt(&self, call: &Call) -> Result<i64, i32> {
        let key = (call.args[1] as u64, call.args[2] as u64);
        let (level, optname) = (call.args[3] as i32, call.args[4] as i32);
        let len = (call.args[4] as u64 >> 32) as usize;
        let mut value = vec![0u8; len.min(OPT_MAX)];
        if !value.is_empty() && call.read_mem(call.args[5] as u64, &mut value).is_err() {
            return Err(libc::EFAULT);
        }
        let mut recs = self.recs.lock().expect("socket records");
        let rec = recs.get_mut(key).ok_or(libc::ENOTSOCK)?;
        let relayed = sockrec::opt_set(rec, level, optname, &value)?
            && rec.state == State::Connected
            && rec.peer.is_some_and(|peer| sockrec::classify(&peer) == Class::External);
        if relayed {
            let v = rec.opts.get(&(level, optname)).map_or(0, |raw| i32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]));
            drop(recs);
            self.relay.sync(key, level, optname, v);
        }
        Ok(0)
    }

    /// M6-05: getsockopt(2) of a stand-in at SOL_IP, SOL_IPV6, SOL_TCP, SOL_UDP and the
    /// SOL_SOCKET options the record keeps (proto.h, SOCK_GETOPT). SO_ERROR waits out a
    /// non-blocking connect's dial and takes its error (RESULT args[0]).
    fn sock_getopt(&self, call: &Call) -> Result<i64, i32> {
        let (key, standin) = Self::standin(call)?;
        let (level, optname) = (call.args[3] as i32, call.args[4] as i32);
        let len = (call.args[4] as u64 >> 32) as usize;
        self.ensure_rec(key, standin.as_ref())?;
        if level == sockrec::SOL_SOCKET && optname == sockrec::SO_ERROR {
            self.wait_dial(call, key)?;
            let mut recs = self.recs.lock().expect("socket records");
            let rec = recs.get_mut(key).ok_or(libc::ENOTSOCK)?;
            call.reply_args([i64::from(std::mem::take(&mut rec.so_error)), 0, 0]);
            return Ok(0);
        }
        let out = {
            let recs = self.recs.lock().expect("socket records");
            sockrec::opt_get(recs.get(key).ok_or(libc::ENOTSOCK)?, level, optname, len)?
        };
        if !out.is_empty() {
            call.write_mem(call.args[5] as u64, &out).map_err(|e| (-e) as i32)?;
        }
        Ok(out.len() as i64)
    }

    /// SOCK_QUERY: what the stand-in is. A socket accept(2) gave a listening stand-in gets
    /// its record here when the shim sends it (`adopt`).
    fn sock_query(&self, call: &Call) -> Result<i64, i32> {
        let (key, standin) = Self::standin(call)?;
        self.ensure_rec(key, standin.as_ref())?;
        let recs = self.recs.lock().expect("socket records");
        let rec = recs.get(key).ok_or(libc::ENOTSOCK)?;
        call.reply_args([i64::from(rec.family), i64::from(rec.sock_type), i64::from(rec.protocol)]);
        Ok(0)
    }

    /// The record of `key`, made from the socket's AF_UNIX names when accept(2) gave it.
    fn ensure_rec(&self, key: Key, standin: Option<&OwnedFd>) -> Result<(), i32> {
        let mut recs = self.recs.lock().expect("socket records");
        if recs.get(key).is_none() {
            let standin = standin.ok_or(libc::ENOTSOCK)?;
            let ports = self.ports.lock().expect("port table");
            let rec = adopt(&recs, &ports, standin)?;
            recs.insert(key, rec, &ProcFds, Instant::now());
        }
        Ok(())
    }

    /// M6-05: until the stand-in's dial has its outcome in the record. A guest signal ends
    /// the wait with ERESTARTSYS; the call runs again.
    fn wait_dial(&self, call: &Call, key: Key) -> Result<(), i32> {
        loop {
            let dial = {
                let recs = self.recs.lock().expect("socket records");
                if recs.get(key).ok_or(libc::ENOTSOCK)?.state != State::Connecting {
                    return Ok(());
                }
                self.dials.lock().expect("dials").get(&key).cloned()
            };
            // A blocking connect of another thread dials inline: look again shortly.
            let waited = match &dial {
                Some(dial) => call.wait(None, Some(dial.done.as_raw_fd())),
                None => call.wait(Some(Duration::from_millis(25)), None),
            };
            if waited == Wait::Cancelled {
                return Err(appos_proto::ERESTARTSYS as i32);
            }
        }
    }

    /// The address a record keeps, for getsockname (0) or getpeername (1). getpeername of a
    /// stand-in whose non-blocking connect is dialing waits for the outcome (M6-05).
    fn sock_name(&self, call: &Call) -> Result<i64, i32> {
        let (key, standin) = Self::standin(call)?;
        let peer = call.args[3] != 0;
        let (buf, size) = (call.args[4] as u64, call.args[5] as u64);
        self.ensure_rec(key, standin.as_ref())?;
        if peer {
            self.wait_dial(call, key)?;
        }
        let recs = self.recs.lock().expect("socket records");
        let rec = recs.get(key).ok_or(libc::ENOTSOCK)?;
        let addr = if peer {
            rec.peer.ok_or(libc::ENOTCONN)?
        } else {
            rec.local.unwrap_or_else(|| unspecified(rec.family))
        };
        let raw = encode_for(&addr, rec.family);
        let n = raw.len().min(size as usize);
        if n > 0 {
            call.write_mem(buf, &raw[..n]).map_err(|e| (-e) as i32)?;
        }
        Ok(raw.len() as i64)
    }

    fn key(call: &Call) -> (u64, u64) {
        (call.args[0] as u64, call.args[1] as u64)
    }

    fn taken(socks: &Socks, protocol: i32, portid: u32) -> bool {
        socks.by_key.values().any(|s| s.protocol == protocol && s.portid == portid)
    }

    /// `netlink_autobind`: the caller's tgid, else the rover's next negative number.
    fn autobind(socks: &mut Socks, key: (u64, u64), call: &Call) {
        if socks.by_key[&key].portid != 0 {
            return;
        }
        let protocol = socks.by_key[&key].protocol;
        let tgid = call.inst().identity.h2g(i64::from(call.proc().host_pid)) as u32;
        let mut portid = tgid;
        while portid == 0 || Self::taken(socks, protocol, portid) {
            portid = socks.rover as u32;
            socks.rover -= 1;
            if socks.rover > -4096 {
                socks.rover = -4096;
            }
        }
        socks.by_key.get_mut(&key).expect("socket").portid = portid;
    }

    fn read_addr(call: &Call, addr: u64, len: usize) -> Result<Vec<u8>, i64> {
        let mut buf = vec![0u8; len.min(128)];
        call.read_mem(addr, &mut buf).map_err(|_| err(libc::EFAULT))?;
        Ok(buf)
    }

    /// `netlink_bind`, or `netlink_connect`.
    fn bind(&self, call: &Call) -> i64 {
        let key = Self::key(call);
        let (addr, len, connect) = (call.args[2] as u64, call.args[3] as i64, call.args[4] != 0);
        if !(0..=128).contains(&len) {
            return err(libc::EINVAL);
        }
        let raw = match Self::read_addr(call, addr, len as usize) {
            Ok(raw) => raw,
            Err(e) => return e,
        };
        let admin = identity::capable(call, CAP_NET_ADMIN);
        let mut socks = self.socks.lock().expect("netlink socks");
        self.sweep(&mut socks);
        let Some(sock) = socks.by_key.get(&key) else { return err(libc::ENOTSOCK) };
        let (ngroups, nonroot_recv) = family(sock.protocol);
        if connect {
            if raw.len() < 2 {
                return err(libc::EINVAL);
            }
            if u16_at(&raw, 0) == AF_UNSPEC {
                let sock = socks.by_key.get_mut(&key).expect("socket");
                sock.dst_portid = 0;
                sock.dst_group = 0;
                return 0;
            }
            if u16_at(&raw, 0) != AF_NETLINK || raw.len() < NL_ADDR {
                return err(libc::EINVAL);
            }
            let (pid, groups) = (u32_at(&raw, 4), u32_at(&raw, 8));
            if (groups != 0 || pid != 0) && !admin {
                return err(libc::EPERM);
            }
            Self::autobind(&mut socks, key, call);
            let sock = socks.by_key.get_mut(&key).expect("socket");
            sock.dst_portid = pid;
            sock.dst_group = ffs(groups);
            return 0;
        }
        if raw.len() < NL_ADDR || u16_at(&raw, 0) != AF_NETLINK {
            return err(libc::EINVAL);
        }
        let (pid, mut groups) = (u32_at(&raw, 4), u64::from(u32_at(&raw, 8)));
        if groups != 0 && !nonroot_recv && !admin {
            return err(libc::EPERM);
        }
        if ngroups < 64 {
            groups &= (1u64 << ngroups) - 1;
        }
        let bound = sock.portid;
        let protocol = sock.protocol;
        if bound != 0 {
            if pid != bound {
                return err(libc::EINVAL);
            }
        } else if pid != 0 {
            if Self::taken(&socks, protocol, pid) {
                return err(libc::EADDRINUSE);
            }
            socks.by_key.get_mut(&key).expect("socket").portid = pid;
        } else {
            Self::autobind(&mut socks, key, call);
        }
        let sock = socks.by_key.get_mut(&key).expect("socket");
        sock.groups = (sock.groups & !0xffff_ffff) | groups;
        0
    }

    /// `netlink_getname`: RESULT args[1] the port, args[2] the first 32 groups.
    fn name(&self, call: &Call) -> i64 {
        let key = Self::key(call);
        let socks = self.socks.lock().expect("netlink socks");
        let Some(sock) = socks.by_key.get(&key) else { return err(libc::ENOTSOCK) };
        if call.args[2] != 0 {
            let group = if sock.dst_group == 0 { 0 } else { 1u64 << (sock.dst_group - 1) };
            call.reply_args([i64::from(sock.dst_portid), group as i64, 0]);
        } else {
            call.reply_args([i64::from(sock.portid), (sock.groups & 0xffff_ffff) as i64, 0]);
        }
        0
    }

    /// The bytes a msghdr names, gathered, with its destination.
    fn gather(call: &Call, msg: u64) -> Result<(Vec<u8>, Option<Vec<u8>>), i64> {
        let mut hdr = [0u8; MSGHDR];
        call.read_mem(msg, &mut hdr).map_err(|_| err(libc::EFAULT))?;
        let (name, namelen) = (u64_at(&hdr, 0), u32_at(&hdr, 8) as usize);
        let (iov, iovlen) = (u64_at(&hdr, 16), u64_at(&hdr, 24));
        if iovlen > UIO_MAXIOV {
            return Err(err(libc::EMSGSIZE));
        }
        let mut vecs = vec![0u8; iovlen as usize * IOVEC];
        if !vecs.is_empty() {
            call.read_mem(iov, &mut vecs).map_err(|_| err(libc::EFAULT))?;
        }
        let mut total = 0usize;
        let mut ranges = Vec::new();
        for v in vecs.chunks(IOVEC) {
            let (base, len) = (u64_at(v, 0), u64_at(v, 8));
            if len > i32::MAX as u64 {
                return Err(err(libc::EINVAL));
            }
            total += len as usize;
            ranges.push((base, len as usize));
        }
        let dest = if namelen != 0 { Some(Self::read_addr(call, name, namelen)?) } else { None };
        if total > SEND_MAX {
            return Err(err(libc::EMSGSIZE));
        }
        let mut data = vec![0u8; total];
        let mut at = 0;
        for (base, len) in ranges {
            call.read_mem(base, &mut data[at..at + len]).map_err(|_| err(libc::EFAULT))?;
            at += len;
        }
        Ok((data, dest))
    }

    fn put(end: &OwnedFd, datagram: &[u8]) -> bool {
        // SAFETY: a valid fd and a byte slice.
        let n = unsafe {
            libc::send(end.as_raw_fd(), datagram.as_ptr().cast(), datagram.len(), libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
        };
        n == datagram.len() as isize
    }

    /// `netlink_sendmsg`, and the kernel's input for what is sent to port 0.
    fn send(&self, call: &Call) -> i64 {
        let key = Self::key(call);
        let (msg, flags) = (call.args[2] as u64, call.args[3]);
        if flags & MSG_OOB != 0 {
            return err(libc::EOPNOTSUPP);
        }
        let (data, dest) = match Self::gather(call, msg) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let admin = identity::capable(call, CAP_NET_ADMIN);
        let mut socks = self.socks.lock().expect("netlink socks");
        self.sweep(&mut socks);
        let Some(sock) = socks.by_key.get(&key) else { return err(libc::ENOTSOCK) };
        let (dst_portid, dst_group) = match &dest {
            Some(raw) => {
                if raw.len() < NL_ADDR || u16_at(raw, 0) != AF_NETLINK {
                    return err(libc::EINVAL);
                }
                let (pid, group) = (u32_at(raw, 4), ffs(u32_at(raw, 8)));
                if (group != 0 || pid != 0) && !admin {
                    return err(libc::EPERM);
                }
                (pid, group)
            }
            None => (sock.dst_portid, sock.dst_group),
        };
        Self::autobind(&mut socks, key, call);
        let sock = &socks.by_key[&key];
        let len = data.len() as i64;
        // A group gets nothing here (no multicast); the unicast still goes to dst_portid.
        let _ = dst_group;
        if dst_portid != 0 {
            let Some(peer) = socks.by_key.values().find(|s| s.protocol == sock.protocol && s.portid == dst_portid)
            else {
                return err(libc::ECONNREFUSED);
            };
            return if Self::put(&peer.end, &data) { len } else { err(libc::EAGAIN) };
        }
        let uid = identity::caller(call).uid;
        let from = Sender { portid: sock.portid, net_admin: admin, cap_ack: sock.flag(NETLINK_CAP_ACK), uid };
        let replies = self.net.lock().expect("net").input(sock.protocol, &from, &data);
        for reply in replies {
            if !Self::put(&sock.end, &reply) {
                // netlink_overrun: the kernel drops it; the reader gets ENOBUFS later.
                eprintln!("appos-kernel: netlink: a reply of {} bytes for port {} was dropped", reply.len(), sock.portid);
            }
        }
        len
    }

    /// netlink_setsockopt and netlink_getsockopt.
    fn opt(&self, call: &Call) -> i64 {
        let key = Self::key(call);
        let [_, _, set, optname, optval, optlen] = call.args;
        let admin = identity::capable(call, CAP_NET_ADMIN);
        let broadcast = identity::capable(call, CAP_NET_BROADCAST);
        if set != 0 {
            let mut val = 0u32;
            if optlen >= 4 {
                let mut b = [0u8; 4];
                if call.read_mem(optval as u64, &mut b).is_err() {
                    return err(libc::EFAULT);
                }
                val = u32::from_ne_bytes(b);
            }
            let mut socks = self.socks.lock().expect("netlink socks");
            let Some(sock) = socks.by_key.get_mut(&key) else { return err(libc::ENOTSOCK) };
            let (ngroups, nonroot_recv) = family(sock.protocol);
            match optname {
                NETLINK_ADD_MEMBERSHIP | NETLINK_DROP_MEMBERSHIP => {
                    if !nonroot_recv && !admin {
                        return err(libc::EPERM);
                    }
                    if val == 0 || val - 1 >= ngroups {
                        return err(libc::EINVAL);
                    }
                    let bit = 1u64 << (val - 1);
                    if optname == NETLINK_ADD_MEMBERSHIP {
                        sock.groups |= bit;
                    } else {
                        sock.groups &= !bit;
                    }
                    0
                }
                NETLINK_LISTEN_ALL_NSID if !broadcast => err(libc::EPERM),
                o if FLAG_OPTS.contains(&o) => {
                    if val != 0 {
                        sock.flags |= 1 << o;
                    } else {
                        sock.flags &= !(1 << o);
                    }
                    0
                }
                _ => err(libc::ENOPROTOOPT),
            }
        } else {
            let mut b = [0u8; 4];
            if call.read_mem(optlen as u64, &mut b).is_err() {
                return err(libc::EFAULT);
            }
            let len = i32::from_ne_bytes(b);
            if len < 0 {
                return err(libc::EINVAL);
            }
            let socks = self.socks.lock().expect("netlink socks");
            let Some(sock) = socks.by_key.get(&key) else { return err(libc::ENOTSOCK) };
            let (out, size): (Vec<u8>, i32) = match optname {
                NETLINK_LIST_MEMBERSHIPS => {
                    let (ngroups, _) = family(sock.protocol);
                    let need = (ngroups.div_ceil(8) as i32 + 3) & !3;
                    let bytes = sock.groups.to_ne_bytes();
                    let n = (len.min(need) as usize).min(8);
                    (bytes[..n].to_vec(), need)
                }
                o if FLAG_OPTS.contains(&o) => {
                    if len < 4 {
                        return err(libc::EINVAL);
                    }
                    (u32::from(sock.flag(o)).to_ne_bytes().to_vec(), 4)
                }
                _ => return err(libc::ENOPROTOOPT),
            };
            if call.write_mem(optlen as u64, &size.to_ne_bytes()).is_err()
                || (!out.is_empty() && call.write_mem(optval as u64, &out).is_err())
            {
                return err(libc::EFAULT);
            }
            0
        }
    }
}

impl Default for NetNs {
    fn default() -> Self {
        NetNs::new()
    }
}

/// A socket's (st_dev, st_ino), from the file itself.
fn fd_key(fd: &OwnedFd) -> Result<Key, i32> {
    // SAFETY: a valid fd and a zeroed stat to fill.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EBADF));
    }
    if st.st_mode & libc::S_IFMT != libc::S_IFSOCK {
        return Err(libc::ENOTSOCK);
    }
    Ok((st.st_dev as u64, st.st_ino as u64))
}

/// The port table's protocol of a record: ICMP echo sockets have none.
fn proto_of(rec: &SockRec) -> Option<Proto> {
    match rec.protocol {
        sockrec::IPPROTO_TCP => Some(Proto::Tcp),
        sockrec::IPPROTO_UDP => Some(Proto::Udp),
        _ => None,
    }
}

/// An external destination as the relay dials it: IPv4, or ::ffff:a.b.c.d.
fn v4_of(addr: &InetAddr) -> Option<SocketAddrV4> {
    match addr.normalized() {
        InetAddr::V4 { ip, port } => Some(SocketAddrV4::new(Ipv4Addr::from(ip), port)),
        InetAddr::V6 { .. } => None,
    }
}

/// The ident an ICMP echo stand-in's own name (i<ident>) carries.
fn icmp_ident(name: &[u8]) -> Option<u16> {
    let end = name.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    let tail = name[..end].rsplit(|&b| b == b'/').next()?;
    let digits = std::str::from_utf8(tail.strip_prefix(b"i")?).ok()?;
    digits.parse::<u16>().ok().filter(|v| *v != 0 && !digits.starts_with('0'))
}

fn with_port(addr: &InetAddr, port: u16) -> InetAddr {
    match *addr {
        InetAddr::V4 { ip, .. } => InetAddr::V4 { ip, port },
        InetAddr::V6 { ip, flowinfo, scope_id, .. } => InetAddr::V6 { ip, port, flowinfo, scope_id },
    }
}

fn unspecified(family: u16) -> InetAddr {
    if family == sockrec::AF_INET6 {
        InetAddr::V6 { ip: [0; 16], port: 0, flowinfo: 0, scope_id: 0 }
    } else {
        InetAddr::V4 { ip: [0; 4], port: 0 }
    }
}

fn loopback(like: &InetAddr) -> InetAddr {
    match like {
        InetAddr::V4 { .. } => InetAddr::V4 { ip: [127, 0, 0, 1], port: 0 },
        InetAddr::V6 { .. } => {
            let mut ip = [0; 16];
            ip[15] = 1;
            InetAddr::V6 { ip, port: 0, flowinfo: 0, scope_id: 0 }
        }
    }
}

/// An address as a socket of `family` names it: a v4 one on an AF_INET6 socket is
/// ::ffff:a.b.c.d.
fn encode_for(addr: &InetAddr, family: u16) -> Vec<u8> {
    match *addr {
        InetAddr::V4 { ip, port } if family == sockrec::AF_INET6 => {
            let mut v6 = [0u8; 16];
            v6[10] = 0xff;
            v6[11] = 0xff;
            v6[12..].copy_from_slice(&ip);
            InetAddr::V6 { ip: v6, port, flowinfo: 0, scope_id: 0 }.encode()
        }
        _ => addr.encode(),
    }
}

/// An address as a socket of `family` would see it, the guest being one host: on an
/// AF_INET socket ::1 is 127.0.0.1 and the guest's link-local address 10.0.2.15. What has
/// no v4 form stays as it is.
fn as_family(addr: &InetAddr, family: u16) -> InetAddr {
    let addr = addr.normalized();
    match addr {
        InetAddr::V6 { ip, port, .. } if family == sockrec::AF_INET => {
            let mut loop6 = [0u8; 16];
            loop6[15] = 1;
            if ip == loop6 {
                InetAddr::V4 { ip: [127, 0, 0, 1], port }
            } else if ip == sockrec::GUEST_V6 {
                InetAddr::V4 { ip: sockrec::GUEST_V4, port }
            } else {
                addr
            }
        }
        _ => addr,
    }
}

/// The record of a socket accept(2) gave a listening stand-in, from its two AF_UNIX names:
/// its own is the listener's path, its peer's the client's port (an abstract name, or the
/// path of a port it bound). The client's record has both ends as it dialed them.
fn adopt(recs: &SockRecs, ports: &PortTable, standin: &OwnedFd) -> Result<SockRec, i32> {
    let fd = standin.as_raw_fd();
    let mine = porttable::unix_name(fd, false)?;
    let theirs = porttable::unix_name(fd, true)?;
    let (Some((Proto::Tcp, lport)), Some((Proto::Tcp, cport))) =
        (porttable::port_of_name(&mine), porttable::port_of_name(&theirs))
    else {
        return Err(libc::ENOTSOCK);
    };
    let listener = ports.get(Proto::Tcp, lport).ok_or(libc::ENOTSOCK)?;
    let client = ports.get(Proto::Tcp, cport).ok_or(libc::ENOTSOCK)?;
    let lrec = recs.get(listener.owner).ok_or(libc::ENOTSOCK)?;
    let crec = recs.get(client.owner).ok_or(libc::ENOTSOCK)?;
    let mut rec = SockRec::new(lrec.family, sockrec::SOCK_STREAM, sockrec::IPPROTO_TCP)?;
    rec.local = crec.peer.map(|a| as_family(&a, lrec.family));
    rec.peer = crec.local.map(|a| as_family(&a, lrec.family));
    rec.state = State::Connected;
    Ok(rec)
}

/// The address a stand-in's bind(2) or connect(2) names, by the socket's family, with the
/// kernel's checks in its order: the length (EINVAL), then the family (EAFNOSUPPORT). An
/// AF_INET socket takes AF_UNSPEC with INADDR_ANY to bind (inet_bind's compatibility); a
/// datagram AF_INET6 socket takes an AF_INET address to connect (ip6_datagram_connect).
fn rec_addr(rec: &SockRec, raw: &[u8], connect: bool) -> Result<InetAddr, i32> {
    let family = if raw.len() >= 2 { u16_at(raw, 0) } else { u16::MAX };
    if rec.family == sockrec::AF_INET6 && !(connect && !rec.is_stream() && family == sockrec::AF_INET) {
        if raw.len() < SIN6_LEN_RFC2133 {
            return Err(libc::EINVAL);
        }
        if family != sockrec::AF_INET6 {
            return Err(libc::EAFNOSUPPORT);
        }
        return InetAddr::parse(raw);
    }
    if raw.len() < SIN_LEN {
        return Err(libc::EINVAL);
    }
    let any = raw[4..8] == [0u8; 4];
    if family == sockrec::AF_INET || (!connect && family == sockrec::AF_UNSPEC && any) {
        let port = u16::from_be_bytes([raw[2], raw[3]]);
        return Ok(InetAddr::V4 { ip: [raw[4], raw[5], raw[6], raw[7]], port });
    }
    Err(libc::EAFNOSUPPORT)
}

/// `__inet_bind`, `__inet6_bind`: the address must be the guest's own (or any, or a
/// multicast group), a port below 1024 needs CAP_NET_BIND_SERVICE, a socket binds once.
/// The record keeps the address; the port table (`NetNs::sock_bind`) makes it reachable.
fn bind_rec(rec: &mut SockRec, raw: &[u8], may_bind_low: bool) -> Result<(), i32> {
    let addr = rec_addr(rec, raw, false)?;
    match sockrec::classify(&addr) {
        Class::Unspecified | Class::Local | Class::Multicast => {}
        Class::Gateway | Class::Dns | Class::External => return Err(libc::EADDRNOTAVAIL),
    }
    let port = addr.port();
    if port != 0 && port < PROT_SOCK && !may_bind_low {
        return Err(libc::EACCES);
    }
    if rec.local.is_some() || rec.state != State::Fresh {
        return Err(libc::EINVAL);
    }
    rec.local = Some(addr);
    rec.state = State::Bound;
    Ok(())
}

/// The gate shut, as every test of the checks alone has it.
#[cfg(test)]
fn connect_rec(rec: &mut SockRec, raw: &[u8]) -> Result<Option<InetAddr>, i32> {
    connect_rec_gated(rec, raw, false, false)
}

/// `inet_stream_connect`, `inet_dgram_connect`: AF_UNSPEC dissolves the peer (Ok(None)).
/// An external destination has no route while the outbound gate is shut (M6-04, docs/12
/// §4.0); with it open, an IPv4 one (or ::ffff:a.b.c.d) is the relay's: Ok(Some(it)). The
/// guest has no global IPv6 address, so a native IPv6 one has no route either way.
/// 10.0.2.3 (DNS, M7-05) has no route either unless its service answers (`dns`: the gate
/// open and an App attached, dns::available); then port 53 is it (Ok(Some(it))) and any
/// other port refuses. 10.0.2.2 (the gateway) answers nothing. A local one is the port
/// table's: Ok(Some(it)).
fn connect_rec_gated(rec: &mut SockRec, raw: &[u8], outbound: bool, dns: bool) -> Result<Option<InetAddr>, i32> {
    if raw.len() < 2 {
        return Err(libc::EINVAL);
    }
    if u16_at(raw, 0) == sockrec::AF_UNSPEC {
        rec.peer = None;
        if rec.state == State::Connected || rec.state == State::Connecting {
            rec.state = if rec.local.is_some() { State::Bound } else { State::Fresh };
        }
        return Ok(None);
    }
    let addr = rec_addr(rec, raw, true)?;
    if rec.is_stream() && rec.state == State::Connected {
        return Err(libc::EISCONN);
    }
    if rec.is_stream() && rec.state == State::Listening {
        return Err(libc::EINVAL);
    }
    match sockrec::classify(&addr) {
        Class::Unspecified | Class::Local => Ok(Some(addr)),
        Class::Gateway => Err(libc::ECONNREFUSED),
        Class::External if outbound && matches!(addr.normalized(), InetAddr::V4 { .. }) => Ok(Some(addr)),
        // TCP and UDP only: an ICMP echo socket's 10.0.2.3 would be a real host's.
        Class::Dns if dns && (rec.is_stream() || rec.protocol == sockrec::IPPROTO_UDP) => {
            if addr.port() == appos_proto::dns::PORT { Ok(Some(addr)) } else { Err(libc::ECONNREFUSED) }
        }
        Class::Dns | Class::Multicast | Class::External => Err(libc::ENETUNREACH),
    }
}

pub fn syscall(call: &Call) -> i64 {
    let ns = &call.inst().netns;
    match call.nr {
        appos_proto::NR_XT => ns.xt(call),
        appos_proto::NR_NL_OPEN => ns.open(call),
        appos_proto::NR_NL_BIND => ns.bind(call),
        appos_proto::NR_NL_NAME => ns.name(call),
        appos_proto::NR_NL_SEND => ns.send(call),
        appos_proto::NR_NL_OPT => ns.opt(call),
        appos_proto::NR_SOCK => ns.sock(call),
        appos_proto::NR_NET_IFREQ => ns.ifreq(call),
        _ => err(libc::ENOSYS),
    }
}

#[cfg(test)]
mod standin_tests {
    use super::*;

    fn v4(ip: [u8; 4], port: u16) -> Vec<u8> {
        let mut b = vec![0u8; SIN_LEN];
        b[0..2].copy_from_slice(&sockrec::AF_INET.to_ne_bytes());
        b[2..4].copy_from_slice(&port.to_be_bytes());
        b[4..8].copy_from_slice(&ip);
        b
    }
    fn v6(ip: [u8; 16], port: u16) -> Vec<u8> {
        let mut b = vec![0u8; 28];
        b[0..2].copy_from_slice(&sockrec::AF_INET6.to_ne_bytes());
        b[2..4].copy_from_slice(&port.to_be_bytes());
        b[8..24].copy_from_slice(&ip);
        b
    }
    fn mapped(ip: [u8; 4]) -> [u8; 16] {
        let mut a = [0u8; 16];
        a[10] = 0xff;
        a[11] = 0xff;
        a[12..].copy_from_slice(&ip);
        a
    }
    const LOOP6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const EXT6: [u8; 16] = [0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88];

    fn tcp4() -> SockRec {
        SockRec::new(sockrec::AF_INET, sockrec::SOCK_STREAM, 0).expect("tcp")
    }
    fn tcp6() -> SockRec {
        SockRec::new(sockrec::AF_INET6, sockrec::SOCK_STREAM, 0).expect("tcp6")
    }
    fn udp6() -> SockRec {
        SockRec::new(sockrec::AF_INET6, sockrec::SOCK_DGRAM, 0).expect("udp6")
    }

    #[test]
    fn external_connect_has_no_route_and_local_is_refused() {
        let mut r = tcp4();
        assert_eq!(connect_rec(&mut r, &v4([8, 8, 8, 8], 53)), Err(libc::ENETUNREACH));
        assert_eq!(connect_rec(&mut r, &v4([10, 0, 2, 3], 53)), Err(libc::ENETUNREACH));
        assert_eq!(connect_rec(&mut r, &v4([127, 0, 0, 1], 5555)), Ok(Some(InetAddr::V4 { ip: [127, 0, 0, 1], port: 5555 })));
        assert_eq!(connect_rec(&mut r, &v4([10, 0, 2, 2], 80)), Err(libc::ECONNREFUSED));
        assert_eq!(r.state, State::Fresh);
        assert_eq!(r.peer, None);
        let mut r = tcp6();
        assert_eq!(connect_rec(&mut r, &v6(EXT6, 443)), Err(libc::ENETUNREACH));
        assert_eq!(connect_rec(&mut r, &v6(mapped([1, 1, 1, 1]), 443)), Err(libc::ENETUNREACH));
        assert!(matches!(connect_rec(&mut r, &v6(LOOP6, 5555)), Ok(Some(InetAddr::V6 { port: 5555, .. }))));
        let to = connect_rec(&mut r, &v6(mapped([127, 0, 0, 1]), 5555)).expect("local").expect("addr");
        assert_eq!(to.normalized(), InetAddr::V4 { ip: [127, 0, 0, 1], port: 5555 });
        assert_eq!(sockrec::classify(&to), Class::Local);
    }

    #[test]
    fn dns_is_reachable_only_while_it_answers() {
        let mut r = tcp4();
        assert_eq!(connect_rec_gated(&mut r, &v4([10, 0, 2, 3], 53), true, false), Err(libc::ENETUNREACH));
        assert_eq!(connect_rec_gated(&mut r, &v4([10, 0, 2, 3], 53), false, false), Err(libc::ENETUNREACH));
        assert_eq!(connect_rec_gated(&mut r, &v4([10, 0, 2, 3], 53), true, true),
                   Ok(Some(InetAddr::V4 { ip: [10, 0, 2, 3], port: 53 })));
        assert_eq!(connect_rec_gated(&mut r, &v4([10, 0, 2, 3], 80), true, true), Err(libc::ECONNREFUSED));
        let mut u = udp6();
        assert!(matches!(connect_rec_gated(&mut u, &v6(mapped([10, 0, 2, 3]), 53), true, true),
                         Ok(Some(InetAddr::V6 { port: 53, .. }))));
    }

    #[test]
    fn connect_checks_length_then_family() {
        let mut r = tcp4();
        assert_eq!(connect_rec(&mut r, &[2]), Err(libc::EINVAL));
        assert_eq!(connect_rec(&mut r, &v4([8, 8, 8, 8], 1)[..15]), Err(libc::EINVAL));
        assert_eq!(connect_rec(&mut r, &v6(EXT6, 1)), Err(libc::EAFNOSUPPORT));
        let mut r = tcp6();
        assert_eq!(connect_rec(&mut r, &v6(EXT6, 1)[..23]), Err(libc::EINVAL));
        assert_eq!(connect_rec(&mut r, &v4([8, 8, 8, 8], 1)), Err(libc::EINVAL));
        let mut long4 = v4([8, 8, 8, 8], 1);
        long4.resize(28, 0);
        assert_eq!(connect_rec(&mut r, &long4), Err(libc::EAFNOSUPPORT));
        // A datagram AF_INET6 socket takes an AF_INET destination.
        let mut r = udp6();
        assert_eq!(connect_rec(&mut r, &v4([8, 8, 8, 8], 53)), Err(libc::ENETUNREACH));
        // AF_UNSPEC dissolves; on an unconnected socket it is a no-op.
        assert_eq!(connect_rec(&mut r, &[0, 0]), Ok(None));
        assert_eq!(r.state, State::Fresh);
    }

    #[test]
    fn bind_keeps_the_address_once() {
        let mut r = tcp4();
        assert_eq!(bind_rec(&mut r, &v4([0, 0, 0, 0], 5555), false), Ok(()));
        assert_eq!(r.local, Some(InetAddr::V4 { ip: [0; 4], port: 5555 }));
        assert_eq!(r.state, State::Bound);
        assert_eq!(bind_rec(&mut r, &v4([127, 0, 0, 1], 5556), false), Err(libc::EINVAL));
        let mut r = tcp6();
        assert_eq!(bind_rec(&mut r, &v6([0; 16], 5555), false), Ok(()));
        let mut r = tcp6();
        assert_eq!(bind_rec(&mut r, &v6(mapped([10, 0, 2, 15]), 80), true), Ok(()));
    }

    #[test]
    fn bind_refuses_what_the_kernel_refuses() {
        let mut r = tcp4();
        assert_eq!(bind_rec(&mut r, &v4([8, 8, 8, 8], 1), true), Err(libc::EADDRNOTAVAIL));
        assert_eq!(bind_rec(&mut r, &v4([10, 0, 2, 2], 1), true), Err(libc::EADDRNOTAVAIL));
        assert_eq!(bind_rec(&mut r, &v4([127, 0, 0, 1], 80), false), Err(libc::EACCES));
        assert_eq!(bind_rec(&mut r, &v4([127, 0, 0, 1], 80)[..15], true), Err(libc::EINVAL));
        assert_eq!(bind_rec(&mut r, &v6(LOOP6, 80), true), Err(libc::EAFNOSUPPORT));
        let mut unspec = v4([0, 0, 0, 0], 4000);
        unspec[0..2].copy_from_slice(&0u16.to_ne_bytes());
        let mut r2 = tcp4();
        assert_eq!(bind_rec(&mut r2, &unspec, false), Ok(()));
        unspec[4] = 127;
        let mut r3 = tcp4();
        assert_eq!(bind_rec(&mut r3, &unspec, false), Err(libc::EAFNOSUPPORT));
        let mut r = tcp6();
        assert_eq!(bind_rec(&mut r, &v4([127, 0, 0, 1], 4000), false), Err(libc::EINVAL));
        assert_eq!(bind_rec(&mut r, &v6(EXT6, 4000), false), Err(libc::EADDRNOTAVAIL));
        assert_eq!(r.state, State::Fresh);
    }
}
