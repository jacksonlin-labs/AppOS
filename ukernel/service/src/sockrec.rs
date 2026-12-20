//! Guest inet socket identities and addresses for AF_UNIX stand-ins (M6-02).
//!
//! Records are keyed by (st_dev, st_ino), following the open file rather than a
//! process's fd number: dup, fork, SCM_RIGHTS and exec preserve that identity while
//! the file stays open. We do not depend on close notifications, which can miss
//! inherited descriptors, transfers and process exits. Instead, a lazy sweep checks
//! the socket inodes in readable /proc/<pid>/fd directories. Two consecutive absent
//! observations are required to delete a record: SCM_RIGHTS can temporarily hold a
//! socket outside every process's fd table while the descriptor is in transit.
//! On Android, ProcFds sees only same-uid processes, exactly the App and its guests.
//! Errnos are positive; ports are host order, flowinfo retains its wire bytes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

pub type Key = (u64, u64);

pub const AF_UNSPEC: u16 = 0;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const IPPROTO_ICMP: i32 = 1;
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;
pub const IPPROTO_ICMPV6: i32 = 58;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InetAddr {
    V4 { ip: [u8; 4], port: u16 },
    V6 { ip: [u8; 16], port: u16, flowinfo: u32, scope_id: u32 },
}

impl InetAddr {
    pub fn parse(raw: &[u8]) -> Result<InetAddr, i32> {
        if raw.len() < 2 {
            return Err(libc::EINVAL);
        }
        match u16::from_ne_bytes([raw[0], raw[1]]) {
            AF_INET => {
                if raw.len() < 16 {
                    return Err(libc::EINVAL);
                }
                Ok(InetAddr::V4 {
                    ip: [raw[4], raw[5], raw[6], raw[7]],
                    port: u16::from_be_bytes([raw[2], raw[3]]),
                })
            }
            AF_INET6 => {
                if raw.len() < 24 {
                    return Err(libc::EINVAL);
                }
                let mut ip = [0; 16];
                ip.copy_from_slice(&raw[8..24]);
                let scope_id = if raw.len() >= 28 {
                    u32::from_ne_bytes([raw[24], raw[25], raw[26], raw[27]])
                } else {
                    0
                };
                Ok(InetAddr::V6 {
                    ip,
                    port: u16::from_be_bytes([raw[2], raw[3]]),
                    flowinfo: u32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]),
                    scope_id,
                })
            }
            _ => Err(libc::EAFNOSUPPORT),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut raw = vec![0; if self.family() == AF_INET { 16 } else { 28 }];
        raw[..2].copy_from_slice(&self.family().to_ne_bytes());
        raw[2..4].copy_from_slice(&self.port().to_be_bytes());
        match self {
            InetAddr::V4 { ip, .. } => raw[4..8].copy_from_slice(ip),
            InetAddr::V6 { ip, flowinfo, scope_id, .. } => {
                raw[4..8].copy_from_slice(&flowinfo.to_ne_bytes());
                raw[8..24].copy_from_slice(ip);
                raw[24..28].copy_from_slice(&scope_id.to_ne_bytes());
            }
        }
        raw
    }

    pub fn port(&self) -> u16 {
        match self {
            InetAddr::V4 { port, .. } | InetAddr::V6 { port, .. } => *port,
        }
    }

    pub fn family(&self) -> u16 {
        match self {
            InetAddr::V4 { .. } => AF_INET,
            InetAddr::V6 { .. } => AF_INET6,
        }
    }

    pub fn normalized(&self) -> InetAddr {
        if let InetAddr::V6 { ip, port, .. } = self {
            if ip[..10] == [0; 10] && ip[10..12] == [0xff; 2] {
                return InetAddr::V4 { ip: [ip[12], ip[13], ip[14], ip[15]], port: *port };
            }
        }
        *self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class { Unspecified, Local, Gateway, Dns, Multicast, External }

pub const GUEST_V4: [u8; 4] = [10, 0, 2, 15];
pub const GATEWAY_V4: [u8; 4] = [10, 0, 2, 2];
pub const DNS_V4: [u8; 4] = [10, 0, 2, 3];
pub const GUEST_V6: [u8; 16] = [
    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0x00, 0xff, 0xfe, 0x12, 0x34, 0x56,
];

pub fn classify(addr: &InetAddr) -> Class {
    match addr.normalized() {
        InetAddr::V4 { ip, .. } => {
            if ip == [0; 4] {
                Class::Unspecified
            } else if ip[0] == 127 || ip == GUEST_V4 {
                Class::Local
            } else if ip == GATEWAY_V4 {
                Class::Gateway
            } else if ip == DNS_V4 {
                Class::Dns
            } else if ip[0] & 0xf0 == 0xe0 || ip == [255; 4] || ip == [10, 0, 2, 255] {
                Class::Multicast
            } else {
                Class::External
            }
        }
        InetAddr::V6 { ip, .. } => {
            let mut loopback = [0; 16];
            loopback[15] = 1;
            if ip == [0; 16] {
                Class::Unspecified
            } else if ip == loopback || ip == GUEST_V6 {
                Class::Local
            } else if ip[0] == 0xff {
                Class::Multicast
            } else {
                Class::External
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State { Fresh, Bound, Listening, Connecting, Connected }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SockRec {
    /// The family requested by the guest, AF_INET or AF_INET6.
    pub family: u16,
    /// SOCK_STREAM or SOCK_DGRAM, without flags.
    pub sock_type: i32,
    /// Resolved TCP, UDP, ICMP or ICMPV6 protocol.
    pub protocol: i32,
    pub local: Option<InetAddr>,
    pub peer: Option<InetAddr>,
    pub state: State,
    pub opts: BTreeMap<(i32, i32), Vec<u8>>,
    /// M6-05: a non-blocking connect's dial that failed, for the next SO_ERROR or
    /// connect(2) to take (the kernel's sk_err); 0 for none.
    pub so_error: i32,
    /// M6-05: connect(2) said EINPROGRESS and has not been called again since (the
    /// kernel's SS_CONNECTING): the next connect(2) reports the dial's outcome once.
    pub sock_connecting: bool,
}

impl SockRec {
    pub fn new(family: u16, sock_type: i32, protocol: i32) -> Result<SockRec, i32> {
        if family != AF_INET && family != AF_INET6 {
            return Err(libc::EAFNOSUPPORT);
        }
        if protocol < 0 {
            return Err(libc::EINVAL);
        }
        let protocol = match sock_type {
            SOCK_STREAM => match protocol {
                0 | IPPROTO_TCP => IPPROTO_TCP,
                _ => return Err(libc::EPROTONOSUPPORT),
            },
            SOCK_DGRAM => match protocol {
                0 | IPPROTO_UDP => IPPROTO_UDP,
                IPPROTO_ICMP if family == AF_INET => IPPROTO_ICMP,
                IPPROTO_ICMPV6 if family == AF_INET6 => IPPROTO_ICMPV6,
                _ => return Err(libc::EPROTONOSUPPORT),
            },
            _ => return Err(libc::ESOCKTNOSUPPORT),
        };
        Ok(SockRec {
            family, sock_type, protocol, local: None, peer: None, state: State::Fresh, opts: BTreeMap::new(),
            so_error: 0, sock_connecting: false,
        })
    }

    pub fn is_stream(&self) -> bool {
        self.sock_type == SOCK_STREAM
    }
}

// M6-05 (docs/12 §4.6): a stand-in's options. The record keeps what the guest set at
// SOL_IP, SOL_IPV6, SOL_TCP and SOL_UDP, and the few SOL_SOCKET ones an AF_UNIX socket
// cannot hold (SO_MARK, SO_BINDTODEVICE, SO_BINDTOIFINDEX, SO_REUSEPORT; SO_KEEPALIVE for the
// relay). A get reads back what was set, else what a fresh socket of the kind reads as
// (the kernel's defaults), else ENOPROTOOPT. Nothing here reaches a host socket but the
// options `relay_synced` names, which the relay copies onto an external TCP connection's.

pub const SOL_IP: i32 = 0;
pub const SOL_SOCKET: i32 = 1;
pub const SOL_TCP: i32 = 6;
pub const SOL_UDP: i32 = 17;
pub const SOL_IPV6: i32 = 41;
pub const SO_ERROR: i32 = 4;
pub const SO_KEEPALIVE: i32 = 9;
pub const SO_REUSEPORT: i32 = 15;
pub const SO_BINDTODEVICE: i32 = 25;
pub const SO_MARK: i32 = 36;
pub const SO_BINDTOIFINDEX: i32 = 62;
pub const TCP_NODELAY: i32 = 1;
pub const TCP_KEEPIDLE: i32 = 4;
pub const TCP_KEEPINTVL: i32 = 5;
pub const TCP_KEEPCNT: i32 = 6;
pub const TCP_INFO: i32 = 11;
pub const TCP_CONGESTION: i32 = 13;
pub const UDP_SEGMENT: i32 = 103;
pub const UDP_GRO: i32 = 104;
const IP_TTL: i32 = 2;
const IP_MTU: i32 = 14;
const IP_MULTICAST_IF: i32 = 32;
const IP_MULTICAST_TTL: i32 = 33;
const IPV6_UNICAST_HOPS: i32 = 16;
const IPV6_MULTICAST_HOPS: i32 = 18;
const IPV6_MTU: i32 = 24;
const IPV6_V6ONLY: i32 = 26;
const IFNAMSIZ: usize = 16;
/// struct tcp_info as 6.1 has it (through tcpi_snd_wnd).
pub const TCP_INFO_LEN: usize = 232;
/// Bytes of a struct-valued option kept (an ip_mreqn, a group_source_req, …).
pub const OPT_MAX: usize = 256;
/// The MTU a connected socket reads (IP_MTU, IPV6_MTU): an Ethernet link's.
const LINK_MTU: i32 = 1500;
/// TCP_MAXSEG: TCP_MSS_DEFAULT before a connection, then what 1500 bytes leave with
/// timestamps on.
const MSS_DEFAULT: i32 = 536;
const MSS_CONNECTED: i32 = 1448;

/// An option the relay also sets on an external TCP connection's host socket.
pub fn relay_synced(level: i32, optname: i32) -> bool {
    matches!((level, optname),
             (SOL_SOCKET, SO_KEEPALIVE) | (SOL_TCP, TCP_NODELAY | TCP_KEEPIDLE | TCP_KEEPINTVL | TCP_KEEPCNT))
}

/// Whether the socket has options at `level`. A protocol's handler passes a level it does
/// not know down to its family's IP layer, which answers ENOPROTOOPT; an AF_INET6 socket
/// takes SOL_IP too (ipv6_setsockopt hands it on).
fn level_ok(rec: &SockRec, level: i32) -> bool {
    match level {
        SOL_SOCKET | SOL_IP => true,
        SOL_IPV6 => rec.family == AF_INET6,
        SOL_TCP => rec.protocol == IPPROTO_TCP,
        SOL_UDP => rec.protocol == IPPROTO_UDP,
        _ => false,
    }
}

/// Membership changes: set only (a get is the IP layer's default case, ENOPROTOOPT).
fn set_only(level: i32, optname: i32) -> bool {
    match level {
        SOL_IP => (35..=40).contains(&optname) || (42..=47).contains(&optname),
        SOL_IPV6 => optname == 20 || optname == 21 || (42..=47).contains(&optname),
        _ => false,
    }
}

/// The int options the record knows, with what a fresh socket of the record's kind reads
/// (None: one with no default, IP_MTU). Any other option is kept as the bytes it was set to.
fn int_default(rec: &SockRec, level: i32, optname: i32) -> Option<Option<i32>> {
    let connected = rec.state == State::Connected;
    let v = match (level, optname) {
        (SOL_SOCKET, SO_KEEPALIVE | SO_REUSEPORT | SO_MARK | SO_BINDTOIFINDEX) => 0,
        // IP_TOS, IP_HDRINCL, IP_RECVOPTS .. IP_PKTINFO, IP_RECVERR .. IP_RECVTOS,
        // IP_FREEBIND .. IP_RECVERR_RFC4884, IP_UNICAST_IF.
        (SOL_IP, 1 | 3 | 6..=8 | 11..=13 | 15..=26 | 50) => 0,
        (SOL_IP, IP_TTL) => 64,
        (SOL_IP, 10) => 1,                             // IP_MTU_DISCOVER: IP_PMTUDISC_WANT
        (SOL_IP, IP_MTU) => return Some(connected.then_some(LINK_MTU)),
        (SOL_IP, IP_MULTICAST_TTL | 34 | 49) => 1,     // _TTL, _LOOP, _ALL
        (SOL_IPV6, IPV6_UNICAST_HOPS) => 64,
        (SOL_IPV6, 17) => 0,                           // IPV6_MULTICAST_IF: an ifindex
        (SOL_IPV6, IPV6_MULTICAST_HOPS | 19 | 29) => 1, // _HOPS, _LOOP, IPV6_MULTICAST_ALL
        (SOL_IPV6, 23) => 1,                           // IPV6_MTU_DISCOVER: IPV6_PMTUDISC_WANT
        (SOL_IPV6, IPV6_MTU) => return Some(connected.then_some(LINK_MTU)),
        // IPV6_RECVERR, _V6ONLY, _RECVPKTINFO, _RECVHOPLIMIT, _DONTFRAG, _RECVTCLASS,
        // _TCLASS, _TRANSPARENT, _UNICAST_IF, _FREEBIND, _RECVERR_RFC4884.
        (SOL_IPV6, 25 | IPV6_V6ONLY | 49 | 51 | 62 | 66 | 67 | 75 | 76 | 78 | 80) => 0,
        (SOL_TCP, TCP_NODELAY | 3 | 9 | 10 | 14 | 15 | 18 | 23 | 25 | 30 | 34) => 0,
        (SOL_TCP, 2) => if connected { MSS_CONNECTED } else { MSS_DEFAULT },   // TCP_MAXSEG
        (SOL_TCP, TCP_KEEPIDLE) => 7200,
        (SOL_TCP, TCP_KEEPINTVL) => 75,
        (SOL_TCP, TCP_KEEPCNT) => 9,
        (SOL_TCP, 7) => 6,                             // TCP_SYNCNT
        (SOL_TCP, 8) => 60,                            // TCP_LINGER2
        (SOL_TCP, 12) => 1,                            // TCP_QUICKACK
        (SOL_UDP, 1 | 100..=102) => 0,                 // UDP_CORK, _ENCAP, _NO_CHECK6_TX/RX
        _ => return None,
    };
    Some(Some(v))
}

fn int_of(raw: &[u8]) -> i32 {
    match raw.len() {
        0 => 0,
        1..=3 => i32::from(raw[0]),
        _ => i32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]),
    }
}

/// setsockopt(2) of a stand-in at `level`: the kernel's checks for the options it knows,
/// then the record keeps the value. Ok(true) when the value should go on to the relay.
pub fn opt_set(rec: &mut SockRec, level: i32, optname: i32, raw: &[u8]) -> Result<bool, i32> {
    if !level_ok(rec, level) || (level == SOL_UDP && (optname == UDP_SEGMENT || optname == UDP_GRO)) {
        return Err(libc::ENOPROTOOPT);
    }
    if level == SOL_SOCKET && optname == SO_BINDTODEVICE {
        // sock_setbindtodevice: up to IFNAMSIZ - 1 bytes of name; none unbinds.
        let name = &raw[..raw.len().min(IFNAMSIZ - 1)];
        let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
        if name.is_empty() {
            rec.opts.remove(&(level, optname));
        } else {
            rec.opts.insert((level, optname), name.to_vec());
        }
        return Ok(false);
    }
    if int_default(rec, level, optname).is_none() || level == SOL_IP && optname == IP_MULTICAST_IF {
        rec.opts.insert((level, optname), raw[..raw.len().min(OPT_MAX)].to_vec());
        return Ok(false);
    }
    // ip_setsockopt reads an int, or a byte when that is all there is; the others want an int.
    if raw.len() < if level == SOL_IP { 1 } else { 4 } {
        return Err(libc::EINVAL);
    }
    let v = int_of(raw);
    let range = |lo: i32, hi: i32| if (lo..=hi).contains(&v) { Ok(()) } else { Err(libc::EINVAL) };
    match (level, optname) {
        (SOL_TCP, TCP_KEEPIDLE | TCP_KEEPINTVL) => range(1, 32767)?,    // MAX_TCP_KEEPIDLE
        (SOL_TCP, TCP_KEEPCNT) => range(1, 127)?,                        // MAX_TCP_KEEPCNT
        (SOL_IP, IP_TTL) if v == -1 => {
            rec.opts.remove(&(level, optname));
            return Ok(false);
        }
        (SOL_IP, IP_TTL) => range(1, 255)?,
        (SOL_IP, IP_MULTICAST_TTL) if v == -1 => {
            rec.opts.insert((level, optname), 1i32.to_ne_bytes().to_vec());
            return Ok(false);
        }
        (SOL_IP, IP_MULTICAST_TTL) => range(0, 255)?,
        (SOL_IPV6, IPV6_UNICAST_HOPS | IPV6_MULTICAST_HOPS) if v == -1 => {
            rec.opts.remove(&(level, optname));
            return Ok(false);
        }
        (SOL_IPV6, IPV6_UNICAST_HOPS | IPV6_MULTICAST_HOPS) => range(0, 255)?,
        // A bound socket's family use is settled (do_ipv6_setsockopt).
        (SOL_IPV6, IPV6_V6ONLY) if rec.local.is_some() => return Err(libc::EINVAL),
        _ => {}
    }
    rec.opts.insert((level, optname), v.to_ne_bytes().to_vec());
    Ok(rec.is_stream() && relay_synced(level, optname))
}

/// getsockopt(2) of a stand-in at `level`, for a buffer of `len` bytes: the bytes the
/// guest gets (their count is the length it reads back).
pub fn opt_get(rec: &SockRec, level: i32, optname: i32, len: usize) -> Result<Vec<u8>, i32> {
    if !level_ok(rec, level) || (level == SOL_UDP && (optname == UDP_SEGMENT || optname == UDP_GRO))
        || set_only(level, optname)
    {
        return Err(libc::ENOPROTOOPT);
    }
    match (level, optname) {
        (SOL_TCP, TCP_INFO) => {
            let mut info = tcp_info(rec);
            info.truncate(len);
            return Ok(info);
        }
        (SOL_TCP, TCP_CONGESTION) if !rec.opts.contains_key(&(level, optname)) => {
            // TCP_CA_NAME_MAX bytes of the name, NUL-padded.
            let mut name = b"cubic".to_vec();
            name.resize(16, 0);
            name.truncate(len);
            return Ok(name);
        }
        (SOL_SOCKET, SO_BINDTODEVICE) => {
            // sock_getbindtodevice: no device is length 0; a short buffer EINVAL.
            let Some(name) = rec.opts.get(&(level, optname)) else { return Ok(Vec::new()) };
            if len < name.len() + 1 {
                return Err(libc::EINVAL);
            }
            let mut out = name.clone();
            out.push(0);
            return Ok(out);
        }
        _ => {}
    }
    let Some(default) = int_default(rec, level, optname).filter(|_| !(level == SOL_IP && optname == IP_MULTICAST_IF))
    else {
        let stored = match rec.opts.get(&(level, optname)) {
            Some(raw) => raw.clone(),
            None if level == SOL_IP && optname == IP_MULTICAST_IF => vec![0; 4],   // an in_addr
            None => return Err(libc::ENOPROTOOPT),
        };
        let mut out = if level == SOL_IP && optname == IP_MULTICAST_IF {
            // ip_getsockopt answers an in_addr, whichever struct set it.
            let addr = match stored.len() {
                12.. => stored[4..8].to_vec(),     // ip_mreqn: imr_address
                4.. => stored[..4].to_vec(),       // in_addr, or ip_mreq's imr_multiaddr first
                _ => vec![0; 4],
            };
            addr
        } else {
            stored
        };
        out.truncate(len);
        return Ok(out);
    };
    let v = match rec.opts.get(&(level, optname)) {
        Some(raw) => int_of(raw),
        None => default.ok_or(libc::ENOTCONN)?,
    };
    // ip_getsockopt: a short buffer gets a byte when the value fits one.
    if level == SOL_IP && len > 0 && len < 4 && (0..=255).contains(&v) {
        return Ok(vec![v as u8]);
    }
    let mut out = v.to_ne_bytes().to_vec();
    out.truncate(len);
    Ok(out)
}

/// TCP_INFO: a fixed picture of an established connection (a listening or unconnected
/// socket says so in tcpi_state), with Linux's usual numbers for a LAN path.
fn tcp_info(rec: &SockRec) -> Vec<u8> {
    let mut info = vec![0u8; TCP_INFO_LEN];
    info[0] = match rec.state {
        State::Connected => 1,       // TCP_ESTABLISHED
        State::Connecting => 2,      // TCP_SYN_SENT
        State::Listening => 10,      // TCP_LISTEN
        _ => 7,                      // TCP_CLOSE
    };
    if rec.state != State::Connected {
        return info;
    }
    info[5] = 0x07;                  // tcpi_options: TIMESTAMPS | SACK | WSCALE
    info[6] = 0x77;                  // snd_wscale 7, rcv_wscale 7
    let mut put = |at: usize, v: u32| info[at..at + 4].copy_from_slice(&v.to_ne_bytes());
    put(8, 204_000);                 // tcpi_rto (us)
    put(12, 40_000);                 // tcpi_ato
    put(16, MSS_CONNECTED as u32);   // tcpi_snd_mss
    put(20, MSS_CONNECTED as u32);   // tcpi_rcv_mss
    put(60, LINK_MTU as u32);        // tcpi_pmtu
    put(64, 65_535);                 // tcpi_rcv_ssthresh
    put(68, 1_000);                  // tcpi_rtt
    put(72, 500);                    // tcpi_rttvar
    put(76, 0x7fff_ffff);            // tcpi_snd_ssthresh (TCP_INFINITE_SSTHRESH)
    put(80, 10);                     // tcpi_snd_cwnd
    put(84, MSS_CONNECTED as u32);   // tcpi_advmss
    put(88, 3);                      // tcpi_reordering
    put(96, 14_600);                 // tcpi_rcv_space
    put(148, 1_000);                 // tcpi_min_rtt
    put(228, 65_535);                // tcpi_snd_wnd
    info
}

pub trait Liveness {
    /// The st_ino of every socket some readable process still has open, or None when it cannot tell.
    fn live_socket_inodes(&self) -> Option<HashSet<u64>>;
}

pub struct ProcFds;

impl Liveness for ProcFds {
    fn live_socket_inodes(&self) -> Option<HashSet<u64>> {
        let processes = std::fs::read_dir("/proc").ok()?;
        let mut live = HashSet::new();
        for process in processes.flatten() {
            let name = process.file_name();
            let Some(pid) = name.to_str() else { continue };
            if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
                continue;
            }
            let Ok(fds) = std::fs::read_dir(process.path().join("fd")) else { continue };
            for fd in fds.flatten() {
                let Ok(target) = std::fs::read_link(fd.path()) else { continue };
                let Some(ino) = target.to_str()
                    .and_then(|s| s.strip_prefix("socket:["))
                    .and_then(|s| s.strip_suffix(']')) else { continue };
                if !ino.is_empty() && ino.bytes().all(|byte| byte.is_ascii_digit()) {
                    if let Ok(ino) = ino.parse::<u64>() {
                        live.insert(ino);
                    }
                }
            }
        }
        Some(live)
    }
}

struct Entry {
    rec: SockRec,
    suspect: bool,
}

pub struct SockRecs {
    by_key: HashMap<Key, Entry>,
    high_water: usize,
    interval: Duration,
    last_sweep: Option<Instant>,
}

impl SockRecs {
    pub fn new() -> SockRecs {
        Self::with_limits(1024, Duration::from_secs(30))
    }

    pub fn with_limits(high_water: usize, interval: Duration) -> SockRecs {
        SockRecs { by_key: HashMap::new(), high_water, interval, last_sweep: None }
    }

    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    pub fn insert(&mut self, key: Key, rec: SockRec, oracle: &dyn Liveness, now: Instant) {
        if self.len() >= self.high_water
            && self.last_sweep.map_or(true, |last| now.saturating_duration_since(last) >= self.interval)
        {
            self.sweep(oracle, now);
        }
        self.by_key.insert(key, Entry { rec, suspect: false });
    }

    pub fn get(&self, key: Key) -> Option<&SockRec> {
        self.by_key.get(&key).map(|entry| &entry.rec)
    }

    pub fn get_mut(&mut self, key: Key) -> Option<&mut SockRec> {
        self.by_key.get_mut(&key).map(|entry| &mut entry.rec)
    }

    pub fn remove(&mut self, key: Key) -> Option<SockRec> {
        self.by_key.remove(&key).map(|entry| entry.rec)
    }

    pub fn sweep(&mut self, oracle: &dyn Liveness, now: Instant) -> usize {
        self.last_sweep = Some(now);
        let Some(live) = oracle.live_socket_inodes() else { return 0 };
        let before = self.len();
        self.by_key.retain(|key, entry| {
            if live.contains(&key.1) {
                entry.suspect = false;
                true
            } else if entry.suspect {
                false
            } else {
                entry.suspect = true;
                true
            }
        });
        before - self.len()
    }
}

impl Default for SockRecs {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;

    struct Fake(Option<HashSet<u64>>);

    impl Liveness for Fake {
        fn live_socket_inodes(&self) -> Option<HashSet<u64>> {
            self.0.clone()
        }
    }

    fn v4(ip: [u8; 4]) -> InetAddr {
        InetAddr::V4 { ip, port: 8080 }
    }

    fn v6(ip: [u8; 16]) -> InetAddr {
        InetAddr::V6 { ip, port: 8080, flowinfo: 0, scope_id: 0 }
    }

    fn mapped(ip: [u8; 4]) -> InetAddr {
        let mut bytes = [0; 16];
        bytes[10..12].copy_from_slice(&[0xff; 2]);
        bytes[12..].copy_from_slice(&ip);
        v6(bytes)
    }

    fn tcp() -> SockRec {
        SockRec::new(AF_INET, SOCK_STREAM, 0).unwrap()
    }

    #[test]
    fn parse_rejects_short_and_unsupported_addresses() {
        let raw = v4(GUEST_V4).encode();
        for len in 0..16 {
            assert_eq!(InetAddr::parse(&raw[..len]), Err(libc::EINVAL), "length {len}");
        }
        let raw = v6(GUEST_V6).encode();
        for len in 2..24 {
            assert_eq!(InetAddr::parse(&raw[..len]), Err(libc::EINVAL), "length {len}");
        }
        assert_eq!(InetAddr::parse(&1u16.to_ne_bytes()), Err(libc::EAFNOSUPPORT));
        assert_eq!(InetAddr::parse(&AF_UNSPEC.to_ne_bytes()), Err(libc::EAFNOSUPPORT));
    }

    #[test]
    fn parse_ipv4_network_port_and_padding() {
        let mut raw = vec![0; 16];
        raw[..2].copy_from_slice(&AF_INET.to_ne_bytes());
        raw[2..4].copy_from_slice(&[0x1f, 0x90]);
        raw[4..8].copy_from_slice(&GUEST_V4);
        raw[8..].fill(0xff);
        assert_eq!(InetAddr::parse(&raw), Ok(v4(GUEST_V4)));
        raw.extend_from_slice(&[1, 2, 3]);
        assert_eq!(InetAddr::parse(&raw), Ok(v4(GUEST_V4)));
    }

    #[test]
    fn parse_ipv6_optional_scope_and_wire_flowinfo() {
        let mut raw = vec![0; 28];
        raw[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        raw[2..4].copy_from_slice(&[0x1f, 0x90]);
        let flow = [0x01, 0x23, 0x45, 0x67];
        raw[4..8].copy_from_slice(&flow);
        raw[8..24].copy_from_slice(&GUEST_V6);
        raw[24..28].copy_from_slice(&0x12345678u32.to_ne_bytes());
        for len in 24..28 {
            assert_eq!(InetAddr::parse(&raw[..len]), Ok(InetAddr::V6 {
                ip: GUEST_V6, port: 8080, flowinfo: u32::from_ne_bytes(flow), scope_id: 0,
            }));
        }
        let addr = InetAddr::V6 {
            ip: GUEST_V6, port: 8080, flowinfo: u32::from_ne_bytes(flow), scope_id: 0x12345678,
        };
        assert_eq!(InetAddr::parse(&raw), Ok(addr));
        assert_eq!(addr.encode(), raw);
    }

    #[test]
    fn encode_roundtrips_and_accessors() {
        let a = v4(GUEST_V4);
        assert_eq!(a.family(), AF_INET);
        assert_eq!(a.port(), 8080);
        let raw = a.encode();
        assert_eq!(raw.len(), 16);
        assert_eq!(&raw[..2], &AF_INET.to_ne_bytes());
        assert_eq!(&raw[2..4], &[0x1f, 0x90]);
        assert_eq!(&raw[8..], &[0; 8]);
        assert_eq!(InetAddr::parse(&raw), Ok(a));
        let b = InetAddr::V6 { ip: GUEST_V6, port: 65535, flowinfo: 0x12345678, scope_id: 42 };
        assert_eq!(b.family(), AF_INET6);
        assert_eq!(b.port(), 65535);
        assert_eq!(b.encode().len(), 28);
        assert_eq!(InetAddr::parse(&b.encode()), Ok(b));
    }

    #[test]
    fn normalized_only_converts_ipv4_mapped_addresses() {
        assert_eq!(mapped([127, 0, 0, 1]).normalized(), v4([127, 0, 0, 1]));
        let mut loopback = [0; 16];
        loopback[15] = 1;
        let loopback = v6(loopback);
        assert_eq!(loopback.normalized(), loopback);
        let guest = InetAddr::V6 { ip: GUEST_V6, port: 42, flowinfo: 3, scope_id: 7 };
        assert_eq!(guest.normalized(), guest);
        assert_eq!(v4(GUEST_V4).normalized(), v4(GUEST_V4));
        let mut compatible = [0; 16];
        compatible[12..].copy_from_slice(&[127, 0, 0, 1]);
        assert_eq!(v6(compatible).normalized(), v6(compatible));
    }

    #[test]
    fn classify_ipv4_and_mapped_addresses() {
        for (ip, class) in [
            ([0; 4], Class::Unspecified),
            ([127, 0, 0, 1], Class::Local),
            ([127, 255, 255, 255], Class::Local),
            (GUEST_V4, Class::Local),
            (GATEWAY_V4, Class::Gateway),
            (DNS_V4, Class::Dns),
            ([224, 0, 0, 0], Class::Multicast),
            ([239, 255, 255, 255], Class::Multicast),
            ([255; 4], Class::Multicast),
            ([10, 0, 2, 255], Class::Multicast),
            ([8, 8, 8, 8], Class::External),
            ([223, 255, 255, 255], Class::External),
            ([240, 0, 0, 0], Class::External),
            ([10, 0, 3, 255], Class::External),
        ] {
            assert_eq!(classify(&v4(ip)), class, "{ip:?}");
            assert_eq!(classify(&mapped(ip)), class, "mapped {ip:?}");
        }
        assert_eq!(classify(&mapped([127, 0, 0, 2])), Class::Local);
    }

    #[test]
    fn classify_ipv6_addresses() {
        let mut loopback = [0; 16];
        loopback[15] = 1;
        let mut multicast = [0; 16];
        multicast[0] = 0xff;
        let mut external = [0; 16];
        external[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        for (ip, class) in [
            ([0; 16], Class::Unspecified),
            (loopback, Class::Local),
            (GUEST_V6, Class::Local),
            (multicast, Class::Multicast),
            (external, Class::External),
        ] {
            assert_eq!(classify(&v6(ip)), class, "{ip:?}");
        }
    }

    #[test]
    fn new_resolves_protocols_and_initializes_fields() {
        for (family, sock_type, protocol, resolved) in [
            (AF_INET, SOCK_STREAM, 0, IPPROTO_TCP),
            (AF_INET, SOCK_STREAM, IPPROTO_TCP, IPPROTO_TCP),
            (AF_INET6, SOCK_STREAM, 0, IPPROTO_TCP),
            (AF_INET6, SOCK_STREAM, IPPROTO_TCP, IPPROTO_TCP),
            (AF_INET, SOCK_DGRAM, 0, IPPROTO_UDP),
            (AF_INET6, SOCK_DGRAM, 0, IPPROTO_UDP),
            (AF_INET, SOCK_DGRAM, IPPROTO_UDP, IPPROTO_UDP),
            (AF_INET6, SOCK_DGRAM, IPPROTO_UDP, IPPROTO_UDP),
            (AF_INET, SOCK_DGRAM, IPPROTO_ICMP, IPPROTO_ICMP),
            (AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6, IPPROTO_ICMPV6),
        ] {
            let rec = SockRec::new(family, sock_type, protocol).unwrap();
            assert_eq!(rec.family, family);
            assert_eq!(rec.sock_type, sock_type);
            assert_eq!(rec.protocol, resolved);
            assert_eq!(rec.local, None);
            assert_eq!(rec.peer, None);
            assert_eq!(rec.state, State::Fresh);
            assert!(rec.opts.is_empty());
            assert_eq!(rec.is_stream(), sock_type == SOCK_STREAM);
        }
    }

    #[test]
    fn new_rejects_invalid_inputs_in_order() {
        for (family, sock_type, protocol, errno) in [
            (AF_INET, SOCK_STREAM, IPPROTO_UDP, libc::EPROTONOSUPPORT),
            (AF_INET6, SOCK_STREAM, IPPROTO_ICMPV6, libc::EPROTONOSUPPORT),
            (AF_INET6, SOCK_DGRAM, IPPROTO_ICMP, libc::EPROTONOSUPPORT),
            (AF_INET, SOCK_DGRAM, IPPROTO_ICMPV6, libc::EPROTONOSUPPORT),
            (AF_INET, SOCK_DGRAM, IPPROTO_TCP, libc::EPROTONOSUPPORT),
            (AF_INET, 3, 0, libc::ESOCKTNOSUPPORT),
            (AF_INET, 5, 0, libc::ESOCKTNOSUPPORT),
            (AF_INET, SOCK_STREAM | 0x800, 0, libc::ESOCKTNOSUPPORT),
            (1, SOCK_STREAM, 0, libc::EAFNOSUPPORT),
            (1, 3, -1, libc::EAFNOSUPPORT),
            (AF_INET, SOCK_STREAM, -1, libc::EINVAL),
            (AF_INET, 3, -1, libc::EINVAL),
            (AF_INET, 3, IPPROTO_TCP, libc::ESOCKTNOSUPPORT),
        ] {
            assert_eq!(SockRec::new(family, sock_type, protocol), Err(errno));
        }
    }

    #[test]
    fn table_insert_get_mutate_and_remove() {
        let mut table = SockRecs::default();
        let oracle = Fake(None);
        let key = (1, 123);
        assert_eq!(table.len(), 0);
        assert_eq!(table.get(key), None);
        assert_eq!(table.get_mut(key), None);
        assert_eq!(table.remove(key), None);
        table.insert(key, tcp(), &oracle, Instant::now());
        assert_eq!(table.len(), 1);
        assert_eq!(table.get(key), Some(&tcp()));
        let rec = table.get_mut(key).unwrap();
        rec.local = Some(v4(GUEST_V4));
        rec.peer = Some(v4([127, 0, 0, 1]));
        rec.state = State::Connected;
        rec.opts.insert((1, 2), vec![3, 4]);
        let expected = rec.clone();
        assert_eq!(table.get(key), Some(&expected));
        assert_eq!(table.remove(key), Some(expected));
        assert_eq!(table.len(), 0);
        assert_eq!(table.get(key), None);
    }

    #[test]
    fn table_replacement_resets_suspect_and_all_fields() {
        let mut table = SockRecs::new();
        let absent = Fake(Some(HashSet::new()));
        let now = Instant::now();
        let key = (1, 123);
        let mut old = tcp();
        old.local = Some(v4(GUEST_V4));
        old.peer = Some(v4(DNS_V4));
        old.state = State::Connected;
        old.opts.insert((1, 2), vec![3]);
        table.insert(key, old, &absent, now);
        assert_eq!(table.sweep(&absent, now), 0);
        let replacement = SockRec::new(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6).unwrap();
        table.insert(key, replacement.clone(), &absent, now);
        assert_eq!(table.len(), 1);
        assert_eq!(table.get(key), Some(&replacement));
        assert_eq!(table.sweep(&absent, now), 0);
        assert_eq!(table.get(key), Some(&replacement));
        assert_eq!(table.sweep(&absent, now), 1);
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn sweep_requires_two_absences_and_reads_do_not_clear_suspect() {
        let mut table = SockRecs::new();
        let absent = Fake(Some(HashSet::new()));
        let now = Instant::now();
        let key = (1, 123);
        table.insert(key, tcp(), &absent, now);
        assert_eq!(table.sweep(&absent, now), 0);
        assert_eq!(table.len(), 1);
        assert_eq!(table.get(key), Some(&tcp()));
        table.get_mut(key).unwrap().state = State::Bound;
        assert_eq!(table.get(key).unwrap().state, State::Bound);
        assert_eq!(table.sweep(&absent, now + Duration::from_secs(1)), 1);
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn live_inode_clears_suspect_for_every_device() {
        let mut table = SockRecs::new();
        let absent = Fake(Some(HashSet::new()));
        let live = Fake(Some(HashSet::from([123])));
        let now = Instant::now();
        for key in [(1, 123), (2, 123), (1, 456)] {
            table.insert(key, tcp(), &absent, now);
        }
        assert_eq!(table.len(), 3);
        assert_eq!(table.sweep(&absent, now), 0);
        assert_eq!(table.sweep(&live, now), 1);
        assert_eq!(table.get((1, 456)), None);
        assert_eq!(table.sweep(&absent, now), 0);
        assert_eq!(table.len(), 2);
        assert_eq!(table.sweep(&absent, now), 2);
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn unknown_liveness_preserves_both_suspect_states_and_updates_time() {
        let mut table = SockRecs::new();
        let absent = Fake(Some(HashSet::new()));
        let unknown = Fake(None);
        let now = Instant::now();
        table.insert((1, 123), tcp(), &absent, now);
        assert_eq!(table.sweep(&absent, now), 0);
        table.insert((1, 456), tcp(), &absent, now);
        let later = now + Duration::from_secs(1);
        assert_eq!(table.sweep(&unknown, later), 0);
        assert_eq!(table.len(), 2);
        assert_eq!(table.last_sweep, Some(later));
        assert_eq!(table.sweep(&absent, later), 1);
        assert_eq!(table.get((1, 123)), None);
        assert_eq!(table.get((1, 456)), Some(&tcp()));
        assert_eq!(table.sweep(&absent, later), 1);
    }

    #[test]
    fn insert_sweeps_before_inserting_only_at_watermark_and_interval() {
        let interval = Duration::from_secs(30);
        let mut table = SockRecs::with_limits(2, interval);
        let absent = Fake(Some(HashSet::new()));
        let now = Instant::now();
        table.insert((1, 1), tcp(), &absent, now);
        table.insert((1, 2), tcp(), &absent, now);
        assert_eq!(table.last_sweep, None);
        assert_eq!(table.len(), 2);
        table.insert((1, 3), tcp(), &absent, now);
        assert_eq!(table.last_sweep, Some(now));
        assert_eq!(table.len(), 3);
        table.insert((1, 4), tcp(), &absent, now + interval - Duration::from_nanos(1));
        assert_eq!(table.last_sweep, Some(now));
        assert_eq!(table.len(), 4);
        table.insert((1, 5), tcp(), &absent, now + interval);
        assert_eq!(table.last_sweep, Some(now + interval));
        assert_eq!(table.get((1, 1)), None);
        assert_eq!(table.get((1, 2)), None);
        assert_eq!(table.len(), 3);
        // The third entry was inserted after the first sweep, so only now becomes suspect.
        assert_eq!(table.get((1, 3)), Some(&tcp()));
        assert_eq!(table.sweep(&absent, now + interval), 2);
        assert_eq!(table.get((1, 5)), Some(&tcp()));
        assert_eq!(table.len(), 1);
        let later = now + interval + interval;
        table.insert((1, 6), tcp(), &absent, later);
        assert_eq!(table.last_sweep, Some(now + interval));
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn failed_automatic_sweep_also_obeys_interval() {
        let interval = Duration::from_secs(30);
        let mut table = SockRecs::with_limits(1, interval);
        let absent = Fake(Some(HashSet::new()));
        let now = Instant::now();
        table.insert((1, 1), tcp(), &absent, now);
        table.insert((1, 2), tcp(), &Fake(None), now);
        assert_eq!(table.last_sweep, Some(now));
        table.insert((1, 3), tcp(), &absent, now + Duration::from_secs(29));
        assert_eq!(table.len(), 3);
        table.insert((1, 4), tcp(), &absent, now + interval);
        assert_eq!(table.len(), 4);
        assert_eq!(table.sweep(&absent, now + interval), 3);
        assert_eq!(table.get((1, 4)), Some(&tcp()));
    }

    #[test]
    fn default_limits_and_zero_limits() {
        let table = SockRecs::default();
        assert_eq!(table.high_water, 1024);
        assert_eq!(table.interval, Duration::from_secs(30));
        let mut table = SockRecs::with_limits(0, Duration::ZERO);
        let absent = Fake(Some(HashSet::new()));
        let now = Instant::now();
        table.insert((1, 1), tcp(), &absent, now);
        assert_eq!(table.last_sweep, Some(now));
        table.insert((1, 2), tcp(), &absent, now);
        assert_eq!(table.len(), 2);
        table.insert((1, 3), tcp(), &absent, now);
        assert_eq!(table.get((1, 1)), None);
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn proc_fds_observes_open_socket_and_its_close() {
        let (left, right) = UnixStream::pair().unwrap();
        let left = File::from(OwnedFd::from(left));
        let right = File::from(OwnedFd::from(right));
        let left_ino = left.metadata().unwrap().ino();
        let right_ino = right.metadata().unwrap().ino();
        let live = ProcFds.live_socket_inodes().unwrap();
        assert!(live.contains(&left_ino));
        assert!(live.contains(&right_ino));
        drop(left);
        drop(right);
        let live = ProcFds.live_socket_inodes().unwrap();
        assert!(!live.contains(&left_ino));
        assert!(!live.contains(&right_ino));
    }

    fn int(v: i32) -> Vec<u8> {
        v.to_ne_bytes().to_vec()
    }

    #[test]
    fn options_read_back_defaults_then_what_was_set() {
        let mut rec = tcp();
        assert_eq!(opt_get(&rec, SOL_TCP, TCP_KEEPIDLE, 4), Ok(int(7200)));
        assert_eq!(opt_get(&rec, SOL_IP, 2, 4), Ok(int(64)));
        assert_eq!(opt_get(&rec, SOL_IP, 2, 1), Ok(vec![64]));
        assert_eq!(opt_set(&mut rec, SOL_TCP, TCP_NODELAY, &int(1)), Ok(true));
        assert_eq!(opt_get(&rec, SOL_TCP, TCP_NODELAY, 8), Ok(int(1)));
        assert_eq!(opt_set(&mut rec, SOL_SOCKET, SO_MARK, &int(0xc0000)), Ok(false));
        assert_eq!(opt_get(&rec, SOL_SOCKET, SO_MARK, 4), Ok(int(0xc0000)));
        assert_eq!(opt_set(&mut rec, SOL_IP, 2, &int(-1)), Ok(false));
        assert_eq!(opt_get(&rec, SOL_IP, 2, 4), Ok(int(64)));
        assert_eq!(opt_get(&rec, SOL_IP, 14, 4), Err(libc::ENOTCONN));
        assert_eq!(opt_get(&rec, SOL_IP, 60, 4), Err(libc::ENOPROTOOPT));
    }

    #[test]
    fn options_follow_the_kernel_checks() {
        let mut rec = tcp();
        assert_eq!(opt_set(&mut rec, SOL_TCP, TCP_KEEPIDLE, &int(0)), Err(libc::EINVAL));
        assert_eq!(opt_set(&mut rec, SOL_TCP, TCP_KEEPCNT, &int(128)), Err(libc::EINVAL));
        assert_eq!(opt_set(&mut rec, SOL_TCP, TCP_NODELAY, &[1, 0]), Err(libc::EINVAL));
        assert_eq!(opt_set(&mut rec, SOL_IPV6, IPV6_V6ONLY, &int(1)), Err(libc::ENOPROTOOPT));
        assert_eq!(opt_get(&rec, SOL_UDP, 1, 4), Err(libc::ENOPROTOOPT));
        let mut udp = SockRec::new(AF_INET6, SOCK_DGRAM, 0).unwrap();
        assert_eq!(opt_set(&mut udp, SOL_UDP, UDP_SEGMENT, &int(1200)), Err(libc::ENOPROTOOPT));
        assert_eq!(opt_get(&udp, SOL_UDP, UDP_GRO, 4), Err(libc::ENOPROTOOPT));
        assert_eq!(opt_get(&udp, SOL_TCP, TCP_NODELAY, 4), Err(libc::ENOPROTOOPT));
        assert_eq!(opt_set(&mut udp, SOL_IPV6, IPV6_V6ONLY, &int(1)), Ok(false));
        udp.local = Some(v6(GUEST_V6));
        assert_eq!(opt_set(&mut udp, SOL_IPV6, IPV6_V6ONLY, &int(0)), Err(libc::EINVAL));
        assert_eq!(opt_get(&udp, SOL_IP, 35, 8), Err(libc::ENOPROTOOPT));
    }

    #[test]
    fn tcp_info_is_a_fixed_picture() {
        let mut rec = tcp();
        assert_eq!(opt_get(&rec, SOL_TCP, TCP_INFO, 1000).unwrap()[0], 7);
        rec.state = State::Connected;
        let info = opt_get(&rec, SOL_TCP, TCP_INFO, 1000).unwrap();
        assert_eq!(info.len(), TCP_INFO_LEN);
        assert_eq!(info[0], 1);
        assert_eq!(u32::from_ne_bytes(info[16..20].try_into().unwrap()), 1448);
        assert_eq!(opt_get(&rec, SOL_TCP, TCP_INFO, 8).unwrap().len(), 8);
        assert_eq!(opt_get(&rec, SOL_TCP, 2, 4), Ok(int(1448)));
        assert_eq!(opt_get(&rec, SOL_IP, 14, 4), Ok(int(1500)));
    }

    #[test]
    fn relay_takes_only_the_keepalive_and_nodelay_options() {
        assert!(relay_synced(SOL_TCP, TCP_NODELAY) && relay_synced(SOL_SOCKET, SO_KEEPALIVE));
        assert!(relay_synced(SOL_TCP, TCP_KEEPCNT) && !relay_synced(SOL_SOCKET, SO_MARK));
        let mut rec = tcp();
        assert_eq!(opt_set(&mut rec, SOL_SOCKET, SO_BINDTODEVICE, b"wlan0\0"), Ok(false));
        assert_eq!(opt_get(&rec, SOL_SOCKET, SO_BINDTODEVICE, 16), Ok(b"wlan0\0".to_vec()));
        assert_eq!(opt_get(&rec, SOL_SOCKET, SO_BINDTODEVICE, 3), Err(libc::EINVAL));
        assert_eq!(opt_set(&mut rec, SOL_SOCKET, SO_BINDTODEVICE, b""), Ok(false));
        assert_eq!(opt_get(&rec, SOL_SOCKET, SO_BINDTODEVICE, 16), Ok(Vec::new()));
    }
}
