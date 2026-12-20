//! Pure Linux 6.1 NETLINK_ROUTE / NETLINK_NETFILTER request and reply model.
//! Follows net/netlink/af_netlink.c, net/core/{rtnetlink,fib_rules}.c,
//! net/ipv4/{devinet,fib_frontend,fib_semantics}.c, net/ipv6/{addrconf,route}.c,
//! net/netfilter/{nfnetlink,nfnetlink_log}.c and include/uapi/linux headers.
//! State belongs to one instance (lo, eth0, addresses, FIBs, rules, NFLOG).
//! No sockets, I/O, multicast notifications, NETLINK_EXT_ACK TLVs, strict
//! checking, packet logging, or per-route metrics beyond priority are modelled.
//! Scalars use the little-endian guest ABI; IP addresses and NFULA values
//! (including nfgenmsg.res_id) retain their network byte order. Errnos inside
//! the module are positive; only the nlmsgerr wire field negates them.

use std::collections::BTreeMap;

pub const NETLINK_ROUTE: i32 = 0;
pub const NETLINK_NETFILTER: i32 = 12;
/// Max bytes of one dump datagram: NLMSG_GOODSIZE = SKB_WITH_OVERHEAD(4096).
/// On the 64-bit, 4 KiB-page guest, skb_shared_info occupies 320 bytes after
/// SKB_DATA_ALIGN, so 4096 - 320 = 3776 (already NLMSG_ALIGNed).
pub const DUMP_CHUNK: usize = 3776;

const REQUEST: u16 = 1;
const MULTI: u16 = 2;
const ACK: u16 = 4;
const CAPPED: u16 = 0x100;
const DUMP: u16 = 0x300;
const REPLACE: u16 = 0x100;
const EXCL: u16 = 0x200;
const CREATE: u16 = 0x400;
const NEWLINK: u16 = 16;
const DELLINK: u16 = 17;
const GETLINK: u16 = 18;
const SETLINK: u16 = 19;
const NEWADDR: u16 = 20;
const DELADDR: u16 = 21;
const GETADDR: u16 = 22;
const NEWROUTE: u16 = 24;
const DELROUTE: u16 = 25;
const GETROUTE: u16 = 26;
const GETNEIGH: u16 = 30;
const NEWRULE: u16 = 32;
const DELRULE: u16 = 33;
const GETRULE: u16 = 34;
const GETQDISC: u16 = 38;
const INET: u8 = 2;
const INET6: u8 = 10;
const MAIN: u32 = 254;
const LOCAL: u32 = 255;
const UP: u32 = 1;
const LOOPBACK: u32 = 8;
const RUNNING: u32 = 0x40;
const LOWER_UP: u32 = 0x10000;
const PERMANENT: u32 = 0x80;
const NOPREFIXROUTE: u32 = 0x200;
const ENOTSUPP: i32 = 524;

const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINKINFO: u16 = 18;
const IFLA_ALT_IFNAME: u16 = 53;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;
const IFA_BROADCAST: u16 = 4;
const IFA_CACHEINFO: u16 = 6;
const IFA_FLAGS: u16 = 8;
const IFA_RT_PRIORITY: u16 = 9;
const IFA_PROTO: u16 = 11;
const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_IIF: u16 = 3;
const RTA_TABLE: u16 = 15;
const RTA_MARK: u16 = 16;
const RTA_UID: u16 = 25;
const RTA_IP_PROTO: u16 = 27;
const RTA_SPORT: u16 = 28;
const RTA_DPORT: u16 = 29;
/// fib_rule actions (FR_ACT_*) and flags.
const FR_ACT_TO_TBL: u8 = 1;
const FR_ACT_GOTO: u8 = 2;
const FR_ACT_NOP: u8 = 3;
const FR_ACT_BLACKHOLE: u8 = 6;
const FR_ACT_UNREACHABLE: u8 = 7;
const FR_ACT_PROHIBIT: u8 = 8;
const FIB_RULE_INVERT: u32 = 2;
/// Route types (RTN_*) that are not a destination.
const RTN_BLACKHOLE: u8 = 6;
const RTN_UNREACHABLE: u8 = 7;
const RTN_PROHIBIT: u8 = 8;
const RTN_THROW: u8 = 9;

/// M7-03: `struct ifreq` of a 64-bit guest, and the socket ioctls on it (uapi sockios.h).
pub const IFREQ_SIZE: usize = 40;
pub const SIOCGIFCONF: u32 = 0x8912;
const SIOCADDRT: u32 = 0x890b;
const SIOCDELRT: u32 = 0x890c;
const SIOCRTMSG: u32 = 0x890d;
const SIOCGIFNAME: u32 = 0x8910;
const SIOCGIFFLAGS: u32 = 0x8913;
const SIOCSIFFLAGS: u32 = 0x8914;
const SIOCGIFADDR: u32 = 0x8915;
const SIOCSIFADDR: u32 = 0x8916;
const SIOCGIFDSTADDR: u32 = 0x8917;
const SIOCSIFDSTADDR: u32 = 0x8918;
const SIOCGIFBRDADDR: u32 = 0x8919;
const SIOCSIFBRDADDR: u32 = 0x891a;
const SIOCGIFNETMASK: u32 = 0x891b;
const SIOCSIFNETMASK: u32 = 0x891c;
const SIOCGIFMETRIC: u32 = 0x891d;
const SIOCGIFMTU: u32 = 0x8921;
const SIOCGIFHWADDR: u32 = 0x8927;
const SIOCGIFSLAVE: u32 = 0x8929;
const SIOCGIFINDEX: u32 = 0x8933;
const SIOCSIFPFLAGS: u32 = 0x8934;
const SIOCDIFADDR: u32 = 0x8936;
const SIOCGIFTXQLEN: u32 = 0x8942;
const SIOCDARP: u32 = 0x8953;
const SIOCSARP: u32 = 0x8955;
const SIOCGIFMAP: u32 = 0x8970;
const SIOCIWFIRST: u32 = 0x8b00;
const SIOCIWLAST: u32 = 0x8bff;

/// The interface ioctls that change something, as dev_ioctl checks CAP_NET_ADMIN for them
/// before it looks for the device.
fn ifreq_change(cmd: u32) -> bool {
    matches!(
        cmd,
        0x8911 // SIOCSIFLINK
            | SIOCSIFFLAGS
            | 0x891e // SIOCSIFMETRIC
            | 0x8920 // SIOCSIFMEM
            | 0x8922 // SIOCSIFMTU
            | 0x8923 // SIOCSIFNAME
            | 0x8924 // SIOCSIFHWADDR
            | 0x8926 // SIOCSIFENCAP
            | 0x8930 // SIOCSIFSLAVE
            | 0x8931 // SIOCADDMULTI
            | 0x8932 // SIOCDELMULTI
            | SIOCSIFPFLAGS
            | 0x8937 // SIOCSIFHWBROADCAST
            | 0x8943 // SIOCSIFTXQLEN
            | 0x8946 // SIOCETHTOOL
            | 0x8947..=0x8949 // SIOCGMIIPHY, SIOCGMIIREG, SIOCSMIIREG
            | 0x894a // SIOCWANDEV
            | 0x8971 // SIOCSIFMAP
            | 0x8990..=0x8995 // bonding
            | 0x89a0..=0x89a3 // bridge
            | 0x89b0..=0x89b1 // SIOCSHWTSTAMP, SIOCGHWTSTAMP
            | 0x89f0..=0x89ff // SIOCDEVPRIVATE
    )
}
const FRA_DST: u16 = 1;
const FRA_SRC: u16 = 2;
const FRA_IIFNAME: u16 = 3;
const FRA_GOTO: u16 = 4;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_FLOW: u16 = 11;
const FRA_TUN_ID: u16 = 12;
const FRA_SUPPRESS_IFGROUP: u16 = 13;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_OIFNAME: u16 = 17;
const FRA_L3MDEV: u16 = 19;
const FRA_UID_RANGE: u16 = 20;
const FRA_PROTOCOL: u16 = 21;
const FRA_IP_PROTO: u16 = 22;
const FRA_SPORT_RANGE: u16 = 23;
const FRA_DPORT_RANGE: u16 = 24;

pub struct Sender {
    pub portid: u32,
    pub net_admin: bool,
    pub cap_ack: bool,
    /// The sender's uid (current_uid()): an output RTM_GETROUTE's flow has it (M7-03).
    pub uid: u32,
}

/// M7-03: a route lookup's flow, as fib_rules_lookup matches it.
struct Flow {
    family: u8,
    dst: Ip,
    src: Ip,
    tos: u8,
    iif: u32,
    oif: u32,
    mark: u32,
    uid: u32,
    proto: u8,
    sport: u16,
    dport: u16,
}

type Ip = [u8; 16];
type Attrs = BTreeMap<u16, Vec<u8>>;

#[derive(Clone)]
struct Link {
    index: i32,
    name: String,
    kind: u16,
    flags: u32,
    mtu: u32,
    min_mtu: u32,
    max_mtu: u32,
    operstate: u8,
    qdisc: &'static str,
    address: [u8; 6],
    broadcast: [u8; 6],
}

#[derive(Clone)]
struct Address {
    family: u8,
    index: u32,
    prefix: u8,
    flags: u32,
    scope: u8,
    address: Ip,
    local: Ip,
    broadcast: Option<Ip>,
    label: String,
    priority: u32,
    proto: u8,
    preferred: u32,
    valid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Route {
    family: u8,
    table: u32,
    dst: Ip,
    prefix: u8,
    src: Ip,
    src_prefix: u8,
    tos: u8,
    proto: u8,
    scope: u8,
    kind: u8,
    flags: u32,
    priority: u32,
    oif: u32,
    gateway: Option<Ip>,
    prefsrc: Option<Ip>,
}

#[derive(Clone, PartialEq, Eq)]
struct Rule {
    header: [u8; 12],
    table: u32,
    priority: u32,
    attrs: Attrs,
}

struct Nflog {
    owner: u32,
    mode: u8,
    range: u32,
    timeout: u32,
    qthresh: u32,
    nlbufsiz: u32,
    flags: u16,
}

pub struct Net {
    links: Vec<Link>,
    addrs: Vec<Address>,
    routes: BTreeMap<(u8, u32), Vec<Route>>,
    rules: BTreeMap<u8, Vec<Rule>>,
    nflog: BTreeMap<u16, Nflog>,
}

struct Request<'a> {
    raw: &'a [u8],
    kind: u16,
    flags: u16,
    seq: u32,
}

impl Request<'_> {
    fn payload(&self) -> &[u8] {
        &self.raw[16..]
    }
    fn attrs(&self, header: usize) -> Result<Attrs, i32> {
        if self.payload().len() < header {
            return Err(libc::EINVAL);
        }
        Ok(parse_attrs(&self.payload()[align(header)..]))
    }
    fn dump(&self) -> bool {
        self.flags & DUMP != 0
    }
}

enum Reply {
    Complete(Option<Vec<u8>>),
    Dump(Vec<Vec<u8>>),
}

fn align(n: usize) -> usize {
    (n + 3) & !3
}
fn u16_at(b: &[u8], n: usize) -> u16 {
    u16::from_le_bytes(b[n..n + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], n: usize) -> u32 {
    u32::from_le_bytes(b[n..n + 4].try_into().unwrap())
}
fn put32(b: &mut [u8], n: usize, value: u32) {
    b[n..n + 4].copy_from_slice(&value.to_le_bytes());
}
fn width(family: u8) -> Result<usize, i32> {
    match family {
        INET => Ok(4),
        INET6 => Ok(16),
        _ => Err(libc::EAFNOSUPPORT),
    }
}
fn family_matches(want: u8, family: u8) -> bool {
    want == 0 || want == family
}
fn ip(b: &[u8]) -> Ip {
    let mut value = [0; 16];
    value[..b.len()].copy_from_slice(b);
    value
}
fn network(mut value: Ip, prefix: u8) -> Ip {
    for (n, byte) in value.iter_mut().enumerate() {
        let bits = (prefix as usize).saturating_sub(n * 8).min(8);
        *byte &= (0xff00u16 >> bits) as u8;
    }
    value
}
fn string(b: &[u8]) -> String {
    String::from_utf8_lossy(b.split(|&v| v == 0).next().unwrap_or_default()).into_owned()
}
fn nul(s: &str) -> Vec<u8> {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    b
}
// nla_parse_deprecated: last duplicate wins; incomplete trailing attributes
// are ignored. Policies for the attributes we consume are checked separately.
fn parse_attrs(mut b: &[u8]) -> Attrs {
    let mut attrs = Attrs::new();
    while b.len() >= 4 {
        let len = u16_at(b, 0) as usize;
        if len < 4 || len > b.len() {
            break;
        }
        attrs.insert(u16_at(b, 2) & 0x3fff, b[4..len].to_vec());
        b = &b[align(len).min(b.len())..];
    }
    attrs
}
fn min_len(attrs: &Attrs, kind: u16, len: usize) -> Result<(), i32> {
    if attrs.get(&kind).is_some_and(|v| v.len() < len) {
        Err(libc::ERANGE)
    } else {
        Ok(())
    }
}
fn attr32(attrs: &Attrs, kind: u16, default: u32) -> Result<u32, i32> {
    min_len(attrs, kind, 4)?;
    Ok(attrs.get(&kind).map_or(default, |v| u32_at(v, 0)))
}
fn attr_ip(attrs: &Attrs, kind: u16, size: usize) -> Result<Option<Ip>, i32> {
    min_len(attrs, kind, size)?;
    Ok(attrs.get(&kind).map(|v| ip(&v[..size])))
}
fn attr_string(attrs: &Attrs, kind: u16, max: usize) -> Result<Option<String>, i32> {
    match attrs.get(&kind) {
        None => Ok(None),
        Some(v) if v.is_empty() || string(v).len() > max => Err(libc::ERANGE),
        Some(v) => Ok(Some(string(v))),
    }
}
fn attr(b: &mut Vec<u8>, kind: u16, value: &[u8]) {
    b.extend_from_slice(&((value.len() + 4) as u16).to_le_bytes());
    b.extend_from_slice(&kind.to_le_bytes());
    b.extend_from_slice(value);
    b.resize(align(b.len()), 0);
}
fn a32(b: &mut Vec<u8>, kind: u16, value: u32) {
    attr(b, kind, &value.to_le_bytes());
}
fn message(kind: u16, flags: u16, seq: u32, pid: u32, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(align(16 + payload.len()));
    b.extend_from_slice(&((16 + payload.len()) as u32).to_le_bytes());
    b.extend_from_slice(&kind.to_le_bytes());
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(&seq.to_le_bytes());
    b.extend_from_slice(&pid.to_le_bytes());
    b.extend_from_slice(payload);
    b.resize(align(b.len()), 0);
    b
}
fn ack(req: &Request<'_>, from: &Sender, errno: i32) -> Vec<u8> {
    let capped = errno == 0 || from.cap_ack;
    let mut b = (-errno).to_le_bytes().to_vec();
    b.extend_from_slice(if capped { &req.raw[..16] } else { req.raw });
    message(2, if capped { CAPPED } else { 0 }, req.seq, from.portid, &b)
}
fn dump_datagrams(mut objects: Vec<Vec<u8>>, req: &Request<'_>, from: &Sender) -> Vec<Vec<u8>> {
    objects.push(message(3, MULTI, req.seq, from.portid, &0i32.to_le_bytes()));
    let mut out: Vec<Vec<u8>> = Vec::new();
    for object in objects {
        if out
            .last()
            .is_none_or(|last| last.len() + object.len() > DUMP_CHUNK)
        {
            out.push(Vec::new());
        }
        out.last_mut().unwrap().extend_from_slice(&object);
    }
    out
}

impl Net {
    pub fn new() -> Net {
        let mut net = Net {
            links: vec![
                Link {
                    index: 1,
                    name: "lo".into(),
                    kind: 772,
                    flags: UP | LOOPBACK | RUNNING | LOWER_UP,
                    mtu: 65536,
                    min_mtu: 0,
                    max_mtu: 0,
                    operstate: 0,
                    qdisc: "noqueue",
                    address: [0; 6],
                    broadcast: [0; 6],
                },
                Link {
                    index: 2,
                    name: "eth0".into(),
                    kind: 1,
                    flags: UP | 2 | 0x1000 | RUNNING | LOWER_UP,
                    mtu: 1500,
                    min_mtu: 68,
                    max_mtu: 65535,
                    operstate: 6,
                    qdisc: "pfifo_fast",
                    address: [0x52, 0x54, 0, 0x12, 0x34, 0x56],
                    broadcast: [255; 6],
                },
            ],
            addrs: Vec::new(),
            routes: BTreeMap::new(),
            rules: BTreeMap::new(),
            nflog: BTreeMap::new(),
        };
        for (family, index, prefix, scope, bytes, broadcast, label) in [
            (INET, 1, 8, 254, ip(&[127, 0, 0, 1]), None, "lo"),
            (
                INET,
                2,
                8,
                0,
                ip(&[10, 0, 2, 15]),
                Some(ip(&[10, 255, 255, 255])),
                "eth0",
            ),
            (
                INET6,
                1,
                128,
                254,
                ip(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                None,
                "",
            ),
            (
                INET6,
                2,
                64,
                253,
                ip(&[
                    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0, 0xff, 0xfe, 0x12, 0x34, 0x56,
                ]),
                None,
                "",
            ),
        ] {
            net.addrs.push(Address {
                family,
                index,
                prefix,
                flags: PERMANENT,
                scope,
                address: bytes,
                local: bytes,
                broadcast,
                label: label.into(),
                priority: 0,
                proto: 0,
                preferred: u32::MAX,
                valid: u32::MAX,
            });
        }
        for route in net.address_routes() {
            net.insert_route(route);
        }
        net.insert_route(Route::connected(
            INET6,
            LOCAL,
            ip(&[0xff]),
            8,
            2,
            5,
            256,
            None,
        ));
        for family in [INET, INET6] {
            for (priority, table) in [(0, LOCAL), (32766, MAIN), (32767, 253)] {
                if family == INET6 && priority == 32767 {
                    continue;
                }
                net.rules
                    .entry(family)
                    .or_default()
                    .push(Rule::default_rule(family, priority, table));
            }
        }
        net
    }

    pub fn link_names(&self) -> Vec<(i32, String)> {
        self.links
            .iter()
            .map(|l| (l.index, l.name.clone()))
            .collect()
    }

    /// M7-03: an interface ioctl on a guest socket of `family` (proto.h, NET_IFREQ), with
    /// `ifr` the guest's `struct ifreq` as read. Ok(true) when the kernel copies the struct
    /// back. The links are this table's, never the host's: netd's if_nametoindex("eth0")
    /// (SIOCGIFINDEX) went to the host, which has no eth0, and RouteController said ESRCH;
    /// iproute2's SIOCGIFNAME named the host's ifindex 2 (M7-01).
    ///
    /// Modelled: dev_ioctl's reads (SIOCGIFNAME, _FLAGS, _METRIC, _MTU, _SLAVE, _MAP,
    /// _INDEX, _TXQLEN, _HWADDR) for any family, and devinet_ioctl's (SIOCGIFADDR,
    /// _BRDADDR, _NETMASK, _DSTADDR) for AF_INET. A change (SIOCS*, routes, ARP, multicast,
    /// bonding, bridges, hardware stamps, device-private) is EPERM without CAP_NET_ADMIN and
    /// otherwise EOPNOTSUPP: not modelled, and never the host's. SIOCGIFCONF is `ifconf`.
    pub fn ifreq(&self, cmd: u32, family: u16, admin: bool, ifr: &mut [u8; IFREQ_SIZE]) -> Result<bool, i32> {
        if family == u16::from(INET) {
            if let Some(r) = self.devinet_ioctl(cmd, admin, ifr) {
                return r;
            }
        }
        if family == u16::from(INET6) && matches!(cmd, SIOCADDRT | SIOCDELRT | SIOCSIFADDR | SIOCDIFADDR | SIOCSIFDSTADDR) {
            return Err(if admin { libc::EOPNOTSUPP } else { libc::EPERM });
        }
        if cmd == SIOCGIFNAME {
            let index = u32_at(ifr, 16) as i32;
            let link = self.links.iter().find(|l| l.index == index).ok_or(libc::ENODEV)?;
            ifr[..16].fill(0);
            ifr[..link.name.len()].copy_from_slice(link.name.as_bytes());
            return Ok(true);
        }
        // dev_ioctl: the name is cut to IFNAMSIZ and an alias (":n") looked up as its device.
        ifr[15] = 0;
        let name_end = ifr[..16].iter().position(|b| *b == 0).unwrap_or(15);
        let colon = ifr[..name_end].iter().position(|b| *b == b':');
        let name = String::from_utf8_lossy(&ifr[..colon.unwrap_or(name_end)]).into_owned();
        let link = self.links.iter().find(|l| l.name == name);
        let reads = [
            SIOCGIFFLAGS, SIOCGIFMETRIC, SIOCGIFMTU, SIOCGIFSLAVE, SIOCGIFMAP, SIOCGIFINDEX, SIOCGIFTXQLEN, SIOCGIFHWADDR,
        ];
        if reads.contains(&cmd) {
            let link = link.ok_or(libc::ENODEV)?;
            let value = &mut ifr[16..];
            match cmd {
                // dev_get_flags: the low 16 bits (IFF_LOWER_UP and above do not fit).
                SIOCGIFFLAGS => value[..2].copy_from_slice(&(link.flags as u16).to_ne_bytes()),
                SIOCGIFMETRIC => value[..4].fill(0),
                SIOCGIFMTU => value[..4].copy_from_slice(&link.mtu.to_ne_bytes()),
                SIOCGIFSLAVE => return Err(libc::EINVAL),
                SIOCGIFMAP => value.fill(0),
                SIOCGIFINDEX => value[..4].copy_from_slice(&link.index.to_ne_bytes()),
                // Link::encode's IFLA_TXQLEN.
                SIOCGIFTXQLEN => value[..4].copy_from_slice(&1000u32.to_ne_bytes()),
                _ => {
                    // dev_get_mac_address: sa_family is the device type, sa_data its address.
                    value[..16].fill(0);
                    value[..2].copy_from_slice(&link.kind.to_ne_bytes());
                    value[2..8].copy_from_slice(&link.address);
                }
            }
            return Ok(true);
        }
        if ifreq_change(cmd) {
            if !admin {
                return Err(libc::EPERM);
            }
            link.ok_or(libc::ENODEV)?;
            return Err(libc::EOPNOTSUPP);
        }
        // wext_handle_ioctl: no device ENODEV, no wireless one EOPNOTSUPP.
        if (SIOCIWFIRST..=SIOCIWLAST).contains(&cmd) {
            link.ok_or(libc::ENODEV)?;
            return Err(libc::EOPNOTSUPP);
        }
        // dev_ioctl's default.
        Err(libc::ENOTTY)
    }

    /// devinet_ioctl and the rest of inet_ioctl, for an AF_INET socket; None for what falls
    /// through to dev_ioctl.
    fn devinet_ioctl(&self, cmd: u32, admin: bool, ifr: &mut [u8; IFREQ_SIZE]) -> Option<Result<bool, i32>> {
        if matches!(cmd, SIOCADDRT | SIOCDELRT | SIOCDARP | SIOCSARP)
            || matches!(cmd, SIOCSIFADDR | SIOCSIFBRDADDR | SIOCSIFNETMASK | SIOCSIFDSTADDR | SIOCSIFFLAGS | SIOCSIFPFLAGS)
        {
            return Some(Err(if admin { libc::EOPNOTSUPP } else { libc::EPERM }));
        }
        if cmd == SIOCRTMSG {
            return Some(Err(libc::EINVAL));
        }
        if !matches!(cmd, SIOCGIFADDR | SIOCGIFBRDADDR | SIOCGIFNETMASK | SIOCGIFDSTADDR) {
            return None;
        }
        ifr[15] = 0;
        let name_end = ifr[..16].iter().position(|b| *b == 0).unwrap_or(15);
        let label = String::from_utf8_lossy(&ifr[..name_end]).into_owned();
        let device = label.split(':').next().unwrap_or_default();
        if !self.links.iter().any(|l| l.name == device) {
            return Some(Err(libc::ENODEV));
        }
        // The caller's own AF_INET address picks that one of the label's, if it is there.
        let wanted = (u16_at(ifr, 16) == u16::from(INET)).then(|| ip(&ifr[20..24]));
        let ours: Vec<_> = self.addrs.iter().filter(|a| a.family == INET && a.label == label).collect();
        let Some(a) = wanted
            .and_then(|w| ours.iter().find(|a| a.local == w))
            .or_else(|| ours.first())
        else {
            return Some(Err(libc::EADDRNOTAVAIL));
        };
        let value = match cmd {
            SIOCGIFADDR => a.local,
            SIOCGIFBRDADDR => a.broadcast.unwrap_or([0; 16]),
            SIOCGIFDSTADDR => a.address,
            _ => network([0xff; 16], a.prefix),
        };
        ifr[16..32].fill(0);
        ifr[16..18].copy_from_slice(&u16::from(INET).to_ne_bytes());
        ifr[20..24].copy_from_slice(&value[..4]);
        Some(Ok(true))
    }

    /// M7-03: SIOCGIFCONF (dev_ifconf, inet_gifconf): a `struct ifreq` per IPv4 address,
    /// by device and then address, named by the address's label.
    pub fn ifconf(&self) -> Vec<[u8; IFREQ_SIZE]> {
        let mut links: Vec<_> = self.links.iter().map(|l| l.index).collect();
        links.sort();
        let mut out = Vec::new();
        for index in links {
            for a in self.addrs.iter().filter(|a| a.family == INET && a.index == index as u32) {
                let mut ifr = [0; IFREQ_SIZE];
                let label = a.label.as_bytes();
                ifr[..label.len().min(15)].copy_from_slice(&label[..label.len().min(15)]);
                ifr[16..18].copy_from_slice(&u16::from(INET).to_ne_bytes());
                ifr[20..24].copy_from_slice(&a.local[..4]);
                out.push(ifr);
            }
        }
        out
    }

    pub fn release(&mut self, protocol: i32, portid: u32) {
        if protocol == NETLINK_NETFILTER {
            self.nflog.retain(|_, n| n.owner != portid);
        }
    }

    pub fn input(&mut self, protocol: i32, from: &Sender, mut buf: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while buf.len() >= 16 {
            let len = u32_at(buf, 0) as usize;
            if len < 16 || len > buf.len() {
                break;
            }
            let req = Request {
                raw: &buf[..len],
                kind: u16_at(buf, 4),
                flags: u16_at(buf, 6),
                seq: u32_at(buf, 8),
            };
            // nfnetlink_rcv checks the credential once, before netlink_rcv_skb.
            if protocol == NETLINK_NETFILTER && !from.net_admin {
                out.push(ack(&req, from, libc::EPERM));
                break;
            }
            let reply = if req.flags & REQUEST == 0 || req.kind < 16 {
                Ok(Reply::Complete(None))
            } else {
                match protocol {
                    NETLINK_ROUTE => self.route_input(&req, from),
                    NETLINK_NETFILTER => self.nf_input(&req, from),
                    _ => Err(libc::EOPNOTSUPP),
                }
            };
            match reply {
                Ok(Reply::Dump(objects)) => out.extend(dump_datagrams(objects, &req, from)),
                Ok(Reply::Complete(reply)) => {
                    if let Some(reply) = reply {
                        out.push(reply);
                    }
                    if req.flags & ACK != 0 {
                        out.push(ack(&req, from, 0));
                    }
                }
                Err(errno) => out.push(ack(&req, from, errno)),
            }
            buf = &buf[align(len).min(buf.len())..];
        }
        out
    }

    fn route_input(&mut self, req: &Request<'_>, from: &Sender) -> Result<Reply, i32> {
        if req.kind & 3 != 2 && !from.net_admin {
            return Err(libc::EPERM);
        }
        if !matches!(
            req.kind,
            GETLINK
                | NEWLINK
                | SETLINK
                | DELLINK
                | GETADDR
                | NEWADDR
                | DELADDR
                | GETROUTE
                | NEWROUTE
                | DELROUTE
                | GETRULE
                | NEWRULE
                | DELRULE
                | GETNEIGH
                | GETQDISC
        ) {
            return Err(libc::EOPNOTSUPP);
        }
        if req.payload().is_empty() {
            return Ok(Reply::Complete(None));
        }
        let family = req.payload()[0];
        match req.kind {
            GETLINK if req.dump() => Ok(Reply::Dump(
                self.links
                    .iter()
                    .map(|l| l.encode(req, from, MULTI))
                    .collect(),
            )),
            GETLINK | NEWLINK | SETLINK | DELLINK => self.link_input(req, from),
            GETADDR if req.dump() => {
                let objects = [INET, INET6]
                    .iter()
                    .flat_map(|&f| self.addrs.iter().filter(move |a| a.family == f))
                    .filter(|a| family_matches(family, a.family))
                    .map(|a| a.encode(req, from))
                    .collect();
                Ok(Reply::Dump(objects))
            }
            NEWADDR | DELADDR => {
                self.addr_input(req)?;
                Ok(Reply::Complete(None))
            }
            GETROUTE if req.dump() => {
                let mut objects = Vec::new();
                for (&(f, _), routes) in &self.routes {
                    if !family_matches(family, f) {
                        continue;
                    }
                    let mut sorted: Vec<_> = routes.iter().collect();
                    sorted.sort_by_key(|r| (r.dst, r.prefix, r.priority));
                    objects.extend(sorted.into_iter().map(|r| r.encode(req, from, MULTI)));
                }
                Ok(Reply::Dump(objects))
            }
            GETROUTE => self.lookup(req, from),
            NEWROUTE | DELROUTE => {
                self.route_modify(req)?;
                Ok(Reply::Complete(None))
            }
            GETRULE if req.dump() => {
                let mut objects = Vec::new();
                for (&f, rules) in &self.rules {
                    if family_matches(family, f) {
                        objects.extend(
                            rules
                                .iter()
                                .map(|r| r.encode(req, from, rules, &self.links)),
                        );
                    }
                }
                Ok(Reply::Dump(objects))
            }
            NEWRULE | DELRULE => {
                self.rule_input(req)?;
                Ok(Reply::Complete(None))
            }
            GETNEIGH | GETQDISC if req.dump() => Ok(Reply::Dump(Vec::new())),
            _ => Err(libc::EOPNOTSUPP),
        }
    }

    fn link_input(&mut self, req: &Request<'_>, from: &Sender) -> Result<Reply, i32> {
        let attrs = req.attrs(16)?;
        let p = req.payload();
        let index = u32_at(p, 4) as i32;
        let name = attr_string(&attrs, IFLA_IFNAME, 15)?;
        let alt = attr_string(&attrs, IFLA_ALT_IFNAME, 127)?;
        let found = self.links.iter().position(|l| {
            if index > 0 {
                l.index == index
            } else {
                name.as_ref().or(alt.as_ref()).is_some_and(|s| *s == l.name)
            }
        });
        let Some(n) = found else {
            if req.kind == NEWLINK && req.flags & CREATE != 0 {
                return Err(libc::EOPNOTSUPP);
            }
            if req.kind == GETLINK && index <= 0 && name.is_none() && alt.is_none() {
                return Err(libc::EINVAL);
            }
            return Err(libc::ENODEV);
        };
        if req.kind == GETLINK {
            return Ok(Reply::Complete(Some(self.links[n].encode(req, from, 0))));
        }
        if req.kind == DELLINK {
            return Err(libc::EOPNOTSUPP);
        }
        if req.kind == NEWLINK && req.flags & EXCL != 0 {
            return Err(libc::EEXIST);
        }
        let mtu = attr32(&attrs, IFLA_MTU, self.links[n].mtu)?;
        let l = &self.links[n];
        // max_mtu == 0 means no upper bound in dev_set_mtu_ext (loopback).
        if mtu > i32::MAX as u32 || mtu < l.min_mtu || (l.max_mtu != 0 && mtu > l.max_mtu) {
            return Err(libc::EINVAL);
        }
        let previous = self.address_routes();
        let l = &mut self.links[n];
        l.mtu = mtu;
        let change = u32_at(p, 12);
        // ifi_change == 0 is the legacy full-flags operation.
        if (u32_at(p, 8) != 0 || change != 0) && (change == 0 || change & UP != 0) {
            if u32_at(p, 8) & UP != 0 {
                l.flags |= UP | RUNNING | LOWER_UP;
                l.operstate = if l.flags & LOOPBACK != 0 { 0 } else { 6 };
            } else {
                l.flags &= !(UP | RUNNING | LOWER_UP);
                l.operstate = 2;
            }
        }
        self.sync_address_routes(previous);
        Ok(Reply::Complete(None))
    }
}

impl Link {
    fn encode(&self, req: &Request<'_>, from: &Sender, flags: u16) -> Vec<u8> {
        let mut b = vec![0; 16];
        b[2..4].copy_from_slice(&self.kind.to_le_bytes());
        put32(&mut b, 4, self.index as u32);
        put32(&mut b, 8, self.flags);
        attr(&mut b, IFLA_IFNAME, &nul(&self.name));
        a32(&mut b, 13, 1000); // TXQLEN
        attr(&mut b, 16, &[self.operstate]);
        attr(&mut b, 17, &[0]); // LINKMODE
        a32(&mut b, IFLA_MTU, self.mtu);
        a32(&mut b, 50, self.min_mtu);
        a32(&mut b, 51, self.max_mtu);
        a32(&mut b, 27, 0); // GROUP
        a32(&mut b, 30, 0); // PROMISCUITY
        a32(&mut b, 61, 0); // ALLMULTI
        a32(&mut b, 31, 1); // NUM_TX_QUEUES
        a32(&mut b, 32, 1); // NUM_RX_QUEUES
        attr(&mut b, 33, &[u8::from(self.flags & LOWER_UP != 0)]);
        attr(&mut b, 6, &nul(self.qdisc));
        attr(&mut b, 1, &self.address);
        attr(&mut b, 2, &self.broadcast);
        // nla_reserve_64bit adds IFLA_PAD if the payload needs alignment.
        if (16 + b.len() + 4) % 8 != 0 {
            attr(&mut b, 42, &[]);
        }
        attr(&mut b, 23, &[0; 25 * 8]); // STATS64 (incl. rx_otherhost_dropped)
        attr(&mut b, 7, &[0; 24 * 4]); // STATS
        message(NEWLINK, flags, req.seq, from.portid, &b)
    }
}

impl Address {
    fn encode(&self, req: &Request<'_>, from: &Sender) -> Vec<u8> {
        let size = width(self.family).unwrap();
        let mut b = vec![self.family, self.prefix, self.flags as u8, self.scope];
        b.extend_from_slice(&self.index.to_le_bytes());
        if self.family == INET {
            if self.address != [0; 16] {
                attr(&mut b, IFA_ADDRESS, &self.address[..size]);
            }
            if self.local != [0; 16] {
                attr(&mut b, IFA_LOCAL, &self.local[..size]);
            }
            if let Some(brd) = self.broadcast.filter(|a| *a != [0; 16]) {
                attr(&mut b, IFA_BROADCAST, &brd[..size]);
            }
            if !self.label.is_empty() {
                attr(&mut b, IFA_LABEL, &nul(&self.label));
            }
            if self.proto != 0 {
                attr(&mut b, IFA_PROTO, &[self.proto]);
            }
            a32(&mut b, IFA_FLAGS, self.flags);
            if self.priority != 0 {
                a32(&mut b, IFA_RT_PRIORITY, self.priority);
            }
        } else {
            if self.local != self.address {
                attr(&mut b, IFA_LOCAL, &self.local);
            }
            attr(&mut b, IFA_ADDRESS, &self.address);
            if self.priority != 0 {
                a32(&mut b, IFA_RT_PRIORITY, self.priority);
            }
        }
        // No clock or expiry worker: lifetimes are retained, stamps are zero.
        let mut cache = vec![0; 16];
        put32(&mut cache, 0, self.preferred);
        put32(&mut cache, 4, self.valid);
        attr(&mut b, IFA_CACHEINFO, &cache);
        if self.family == INET6 {
            a32(&mut b, IFA_FLAGS, self.flags);
            if self.proto != 0 {
                attr(&mut b, IFA_PROTO, &[self.proto]);
            }
        }
        message(NEWADDR, MULTI, req.seq, from.portid, &b)
    }
}

impl Route {
    fn connected(
        family: u8,
        table: u32,
        dst: Ip,
        prefix: u8,
        oif: u32,
        kind: u8,
        priority: u32,
        prefsrc: Option<Ip>,
    ) -> Route {
        Route {
            family,
            table,
            dst,
            prefix,
            src: [0; 16],
            src_prefix: 0,
            tos: 0,
            proto: if kind == 5 { 3 } else { 2 },
            scope: if family == INET6 {
                0
            } else if kind == 2 {
                254
            } else {
                253
            },
            kind,
            flags: 0,
            priority,
            oif,
            gateway: None,
            prefsrc,
        }
    }

    fn encode(&self, req: &Request<'_>, from: &Sender, flags: u16) -> Vec<u8> {
        let size = width(self.family).unwrap();
        let mut b = vec![
            self.family,
            self.prefix,
            self.src_prefix,
            self.tos,
            if self.table < 256 {
                self.table as u8
            } else {
                252
            },
            self.proto,
            self.scope,
            self.kind,
        ];
        b.extend_from_slice(&self.flags.to_le_bytes());
        a32(&mut b, RTA_TABLE, self.table);
        if self.prefix != 0 {
            attr(&mut b, RTA_DST, &self.dst[..size]);
        }
        if self.src_prefix != 0 {
            attr(&mut b, RTA_SRC, &self.src[..size]);
        }
        if self.family == INET6 {
            if let Some(src) = self.prefsrc {
                attr(&mut b, RTA_PREFSRC, &src[..size]);
            }
            a32(&mut b, RTA_PRIORITY, self.priority);
        } else {
            if self.priority != 0 {
                a32(&mut b, RTA_PRIORITY, self.priority);
            }
            if let Some(src) = self.prefsrc {
                attr(&mut b, RTA_PREFSRC, &src[..size]);
            }
        }
        if let Some(gw) = self.gateway {
            attr(&mut b, RTA_GATEWAY, &gw[..size]);
        }
        if self.oif != 0 {
            a32(&mut b, RTA_OIF, self.oif);
        }
        if self.family == INET6 {
            attr(&mut b, 12, &[0; 32]); // RTA_CACHEINFO, struct rta_cacheinfo
            attr(&mut b, 20, &[0]); // RTA_PREF, ICMPV6_ROUTER_PREF_MEDIUM
        }
        message(NEWROUTE, flags, req.seq, from.portid, &b)
    }

    fn same_key(&self, r: &Route) -> bool {
        (
            self.dst,
            self.prefix,
            self.src,
            self.src_prefix,
            self.tos,
            self.priority,
        ) == (r.dst, r.prefix, r.src, r.src_prefix, r.tos, r.priority)
    }
}

impl Net {
    fn insert_route(&mut self, route: Route) {
        let routes = self.routes.entry((route.family, route.table)).or_default();
        if !routes.contains(&route) {
            routes.push(route);
        }
    }

    fn address_routes(&self) -> Vec<Route> {
        let mut out = Vec::new();
        for a in &self.addrs {
            let link = self
                .links
                .iter()
                .find(|l| l.index as u32 == a.index)
                .unwrap();
            let mut add = |table, dst, prefix, kind, priority, prefsrc| {
                let r = Route::connected(
                    a.family, table, dst, prefix, a.index, kind, priority, prefsrc,
                );
                if !out.contains(&r) {
                    out.push(r);
                }
            };
            if a.family == INET6 {
                add(LOCAL, a.local, 128, 2, 0, None);
                if a.flags & NOPREFIXROUTE == 0 {
                    add(
                        MAIN,
                        network(a.address, a.prefix),
                        a.prefix,
                        1,
                        if a.priority == 0 { 256 } else { a.priority },
                        None,
                    );
                }
                continue;
            }
            if a.local == [0; 16] {
                continue;
            } // __inet_insert_ifa discards 0.0.0.0
            let primary = self
                .addrs
                .iter()
                .find(|p| {
                    p.family == INET
                        && p.index == a.index
                        && p.prefix == a.prefix
                        && network(p.address, p.prefix) == network(a.address, a.prefix)
                })
                .unwrap();
            let secondary = !std::ptr::eq(primary, a);
            let src = Some(primary.local);
            add(LOCAL, a.local, 32, 2, 0, src);
            if link.flags & UP == 0 {
                continue;
            }
            if let Some(brd) = a.broadcast.filter(|v| *v != [0; 16] && v[..4] != [255; 4]) {
                add(LOCAL, brd, 32, 3, 0, src);
            }
            let prefix = network(a.address, a.prefix);
            if prefix[0] != 0 && !secondary && (prefix != a.local || a.prefix < 32) {
                if a.flags & NOPREFIXROUTE == 0 {
                    let loopback = link.flags & LOOPBACK != 0;
                    add(
                        if loopback { LOCAL } else { MAIN },
                        prefix,
                        a.prefix,
                        if loopback { 2 } else { 1 },
                        a.priority,
                        src,
                    );
                }
                if a.prefix < 31 {
                    let mut brd = prefix;
                    for (n, v) in brd[..4].iter_mut().enumerate() {
                        let bits = (a.prefix as usize).saturating_sub(n * 8).min(8);
                        *v |= (0xffu16 >> bits) as u8;
                    }
                    add(LOCAL, brd, 32, 3, 0, src);
                }
            }
        }
        out
    }

    // Reconcile only routes affected by this address change. Explicit deletes
    // of unrelated connected routes must not be undone by another NEWADDR.
    fn sync_address_routes(&mut self, previous: Vec<Route>) {
        let next = self.address_routes();
        for r in &previous {
            if !next.contains(r) {
                if let Some(routes) = self.routes.get_mut(&(r.family, r.table)) {
                    routes.retain(|old| old != r);
                }
            }
        }
        for r in next {
            if !previous.contains(&r) {
                self.insert_route(r);
            }
        }
    }

    fn addr_input(&mut self, req: &Request<'_>) -> Result<(), i32> {
        let attrs = req.attrs(8)?;
        let p = req.payload();
        let family = p[0];
        let size = width(family)?;
        if p[1] as usize > size * 8 {
            return Err(libc::EINVAL);
        }
        let index = u32_at(p, 4);
        let address = attr_ip(&attrs, IFA_ADDRESS, size)?;
        let local = attr_ip(&attrs, IFA_LOCAL, size)?;
        let label = attr_string(&attrs, IFA_LABEL, 15)?;
        let broadcast = attr_ip(&attrs, IFA_BROADCAST, size)?;
        if req.kind == NEWADDR
            && ((family == INET && local.is_none())
                || (family == INET6 && local.or(address).is_none()))
        {
            return Err(libc::EINVAL);
        }
        if family == INET6 && local.or(address).is_none() {
            return Err(libc::EINVAL);
        }
        let link = self
            .links
            .iter()
            .find(|l| l.index as u32 == index)
            .ok_or(libc::ENODEV)?;
        let existing = self.addrs.iter().position(|a| {
            if a.family != family || a.index != index {
                return false;
            }
            if req.kind == DELADDR {
                if family == INET6 {
                    return a.local == local.or(address).unwrap() && a.prefix == p[1];
                }
                return local.is_none_or(|v| a.local == v)
                    && label.as_ref().is_none_or(|v| a.label == *v)
                    && address.is_none_or(|v| {
                        a.prefix == p[1] && network(v, p[1]) == network(a.address, p[1])
                    });
            }
            a.local == local.or(address).unwrap()
                && (family == INET6
                    || (a.prefix == p[1]
                        && network(a.address, a.prefix)
                            == network(address.or(local).unwrap(), p[1])))
        });
        if req.kind == DELADDR {
            let n = existing.ok_or(libc::EADDRNOTAVAIL)?;
            let previous = self.address_routes();
            let removed = self.addrs.remove(n);
            // With promote_secondaries=0, deleting a v4 primary removes its
            // secondary addresses too (__inet_del_ifa).
            if family == INET && removed.flags & 1 == 0 {
                self.addrs.retain(|a| {
                    !(a.family == INET
                        && a.index == index
                        && a.flags & 1 != 0
                        && a.prefix == removed.prefix
                        && network(a.address, a.prefix) == network(removed.address, removed.prefix))
                });
            }
            self.sync_address_routes(previous);
            return Ok(());
        }
        if existing.is_some() && (req.flags & EXCL != 0 || req.flags & REPLACE == 0) {
            return Err(libc::EEXIST);
        }
        min_len(&attrs, IFA_CACHEINFO, 16)?;
        min_len(&attrs, IFA_PROTO, 1)?;
        let preferred = attrs.get(&IFA_CACHEINFO).map_or(u32::MAX, |c| u32_at(c, 0));
        let valid = attrs.get(&IFA_CACHEINFO).map_or(u32::MAX, |c| u32_at(c, 4));
        if valid == 0 || preferred > valid {
            return Err(libc::EINVAL);
        }
        let mut flags = attr32(&attrs, IFA_FLAGS, p[2] as u32)?;
        if family == INET6 {
            flags &= 0x02 | 0x04 | 0x10 | 0x100 | 0x200 | 0x400;
            if flags & 0x02 != 0 && flags & 0x04 != 0 {
                return Err(libc::EINVAL);
            }
            let value = local.or(address).unwrap();
            if value == [0; 16] || value[0] == 0xff {
                return Err(libc::EADDRNOTAVAIL);
            }
        } else {
            flags &= !1;
            if self.addrs.iter().enumerate().any(|(n, a)| {
                Some(n) != existing
                    && a.family == INET
                    && a.index == index
                    && a.prefix == p[1]
                    && network(a.address, a.prefix) == network(address.or(local).unwrap(), p[1])
            }) {
                flags |= 1;
            }
        }
        if valid == u32::MAX {
            flags |= PERMANENT;
        } else {
            flags &= !PERMANENT;
        }
        if preferred == 0 {
            flags |= 0x20;
        }
        let local = local.or(address).unwrap();
        let scope = if family == INET6 {
            if local == ip(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]) {
                254
            } else if local[0] == 0xfe && local[1] & 0xc0 == 0x80 {
                253
            } else {
                0
            }
        } else if local[0] == 127 {
            254
        } else {
            p[3]
        };
        let addr = Address {
            family,
            index,
            prefix: p[1],
            flags,
            scope,
            local,
            address: address.unwrap_or(local),
            broadcast,
            label: label.unwrap_or_else(|| link.name.clone()),
            priority: attr32(&attrs, IFA_RT_PRIORITY, 0)?,
            proto: attrs.get(&IFA_PROTO).map_or(0, |v| v[0]),
            preferred,
            valid,
        };
        let previous = self.address_routes();
        if let Some(n) = existing {
            // Linux replacement retains the address identity, label and scope.
            self.addrs[n].priority = addr.priority;
            self.addrs[n].preferred = addr.preferred;
            self.addrs[n].valid = addr.valid;
            self.addrs[n].flags =
                (self.addrs[n].flags & !(PERMANENT | 0x20)) | (flags & (PERMANENT | 0x20));
        } else if family != INET || local != [0; 16] {
            self.addrs.push(addr);
        }
        self.sync_address_routes(previous);
        Ok(())
    }

    fn decode_route(&self, req: &Request<'_>) -> Result<(Route, Attrs), i32> {
        let attrs = req.attrs(12)?;
        let p = req.payload();
        let size = width(p[0])?;
        if p[1] as usize > size * 8 || p[2] as usize > size * 8 || p[7] > 11 {
            return Err(libc::EINVAL);
        }
        let dst = attr_ip(&attrs, RTA_DST, size)?.unwrap_or([0; 16]);
        if p[0] == INET && (dst != network(dst, p[1]) || p[3] & 3 != 0) {
            return Err(libc::EINVAL);
        }
        let table = attr32(&attrs, RTA_TABLE, p[4] as u32)?;
        let oif = attr32(&attrs, RTA_OIF, 0)?;
        if oif != 0 && !self.links.iter().any(|l| l.index as u32 == oif) {
            return Err(libc::ENODEV);
        }
        let route = Route {
            family: p[0],
            table: if table == 0 { MAIN } else { table },
            dst: network(dst, p[1]),
            prefix: p[1],
            src: network(attr_ip(&attrs, RTA_SRC, size)?.unwrap_or([0; 16]), p[2]),
            src_prefix: p[2],
            tos: p[3],
            proto: p[5],
            scope: if p[0] == INET6 { 0 } else { p[6] },
            kind: p[7],
            flags: u32_at(p, 8),
            priority: attr32(&attrs, RTA_PRIORITY, 0)?,
            oif,
            gateway: attr_ip(&attrs, RTA_GATEWAY, size)?,
            prefsrc: attr_ip(&attrs, RTA_PREFSRC, size)?,
        };
        Ok((route, attrs))
    }

    fn route_modify(&mut self, req: &Request<'_>) -> Result<(), i32> {
        let (mut route, attrs) = self.decode_route(req)?;
        if req.kind == NEWROUTE && route.family == INET6 && route.priority == 0 {
            route.priority = 1024;
        }
        let routes = self.routes.entry((route.family, route.table)).or_default();
        if req.kind == DELROUTE {
            let found = routes.iter().position(|r| {
                r.dst == route.dst
                    && r.prefix == route.prefix
                    && r.tos == route.tos
                    && r.src == route.src
                    && r.src_prefix == route.src_prefix
                    && (route.kind == 0 || route.kind == r.kind)
                    && (route.proto == 0 || route.proto == r.proto)
                    && (route.scope == 255 || route.family == INET6 || route.scope == r.scope)
                    && (route.oif == 0 || route.oif == r.oif)
                    && route.gateway.is_none_or(|v| Some(v) == r.gateway)
                    && (route.priority == 0 || route.priority == r.priority)
                    && route.prefsrc.is_none_or(|v| Some(v) == r.prefsrc)
            });
            routes.remove(found.ok_or(libc::ESRCH)?);
            return Ok(());
        }
        if route.kind == 0 || route.kind > 11 {
            return Err(libc::EINVAL);
        }
        if route.family == INET && route.src_prefix != 0 {
            return Err(libc::EINVAL);
        }
        if let Some(n) = routes.iter().position(|r| r.same_key(&route)) {
            if req.flags & EXCL != 0 || req.flags & REPLACE == 0 {
                return Err(libc::EEXIST);
            }
            routes[n] = route;
            return Ok(());
        }
        if route.family == INET && req.flags & CREATE == 0 {
            return Err(libc::ENOENT);
        }
        // Infer an output device for a gateway-only request from connected FIBs.
        if route.oif == 0 && route.kind == 1 {
            let target = route.gateway.unwrap_or(route.dst);
            let best = self
                .routes
                .values()
                .flatten()
                .filter(|r| {
                    r.family == route.family
                        && r.table == MAIN
                        && r.oif != 0
                        && r.gateway.is_none()
                        && network(target, r.prefix) == r.dst
                })
                .max_by_key(|r| r.prefix)
                .ok_or(libc::ENETUNREACH)?;
            route.oif = best.oif;
        }
        if route.family == INET6 && !attrs.contains_key(&RTA_PRIORITY) {
            route.priority = 1024;
        }
        self.insert_route(route);
        Ok(())
    }

    fn lookup(&self, req: &Request<'_>, from: &Sender) -> Result<Reply, i32> {
        let attrs = req.attrs(12)?;
        let p = req.payload();
        let size = width(p[0])?;
        if p[1] as usize > size * 8 {
            return Err(libc::EINVAL);
        }
        let dst = attr_ip(&attrs, RTA_DST, size)?.unwrap_or([0; 16]);
        let oif = attr32(&attrs, RTA_OIF, 0)?;
        if oif != 0 && !self.links.iter().any(|l| l.index as u32 == oif) {
            return Err(libc::ENODEV);
        }
        let iif = attr32(&attrs, RTA_IIF, 0)?;
        if iif != 0 && !self.links.iter().any(|l| l.index as u32 == iif) {
            return Err(libc::ENODEV);
        }
        // inet_rtm_getroute / inet6_rtm_getroute: an output lookup comes from loopback; the
        // uid is RTA_UID, else the caller's for an output lookup and nobody's for input.
        let flow = Flow {
            family: p[0],
            dst,
            src: attr_ip(&attrs, RTA_SRC, size)?.unwrap_or([0; 16]),
            tos: p[3],
            iif: if iif != 0 { iif } else { 1 },
            oif,
            mark: attr32(&attrs, RTA_MARK, 0)?,
            uid: attr32(&attrs, RTA_UID, if iif != 0 { u32::MAX } else { from.uid })?,
            proto: attrs.get(&RTA_IP_PROTO).and_then(|v| v.first().copied()).unwrap_or(0),
            sport: attrs.get(&RTA_SPORT).filter(|v| v.len() >= 2).map_or(0, |v| u16::from_be_bytes([v[0], v[1]])),
            dport: attrs.get(&RTA_DPORT).filter(|v| v.len() >= 2).map_or(0, |v| u16::from_be_bytes([v[0], v[1]])),
        };
        let mut route = self.rules_lookup(&flow)?;
        route.dst = dst;
        route.prefix = (size * 8) as u8;
        route.flags |= 0x200; // RTM_F_CLONED
        if route.prefsrc.is_none() {
            let mut addrs: Vec<_> = self
                .addrs
                .iter()
                .filter(|a| a.family == route.family && a.index == route.oif)
                .collect();
            addrs.sort_by_key(|a| {
                (
                    std::cmp::Reverse(network(dst, a.prefix) == network(a.local, a.prefix)),
                    a.scope,
                )
            });
            route.prefsrc = Some(addrs.first().map_or([0; 16], |a| a.local));
        }
        Ok(Reply::Complete(Some(route.encode(req, from, 0))))
    }

    /// M7-03: fib_rules_lookup — the family's rules in priority order, each matched against
    /// the flow (fib_rule_match), a matching rule's action taken; a table with no route for
    /// the destination (or a throw route) lets the walk go on. No rule giving a route is
    /// ENETUNREACH (ESRCH, as __fib_lookup and fib6_rule_lookup turn it). Netd's rules
    /// select by mark, iif lo, oif and uid range, so a lookup is what the kernel would say
    /// under the same rules: before a default network (rule 31000) nothing past the empty
    /// legacy tables matches and 32000 is unreachable — the ENETUNREACH M7-01 saw.
    fn rules_lookup(&self, flow: &Flow) -> Result<Route, i32> {
        let Some(rules) = self.rules.get(&flow.family) else { return Err(libc::ENETUNREACH) };
        let mut n = 0;
        while n < rules.len() {
            let rule = &rules[n];
            n += 1;
            if !rule.matches(flow, &self.links) {
                continue;
            }
            match rule.header[7] {
                FR_ACT_GOTO => {
                    // The goto target is the first rule of that priority; none, the rule is
                    // unresolved and passed over.
                    if let Some(target) = rule
                        .attrs
                        .get(&FRA_GOTO)
                        .map(|v| u32_at(v, 0))
                        .and_then(|p| rules.iter().position(|r| r.priority == p))
                    {
                        n = target;
                    }
                    continue;
                }
                FR_ACT_NOP => continue,
                FR_ACT_BLACKHOLE => return Err(libc::EINVAL),
                FR_ACT_UNREACHABLE => return Err(libc::ENETUNREACH),
                FR_ACT_PROHIBIT => return Err(libc::EACCES),
                FR_ACT_TO_TBL => {}
                _ => continue,
            }
            let table = if rule.table == 0 { MAIN } else { rule.table };
            let Some(route) = self.table_lookup(flow, table) else { continue };
            match route.kind {
                RTN_THROW => continue,
                RTN_BLACKHOLE => return Err(libc::EINVAL),
                RTN_PROHIBIT => return Err(libc::EACCES),
                // fib_props for IPv4; ip6_route_info_create for IPv6.
                RTN_UNREACHABLE if flow.family == INET => return Err(libc::EHOSTUNREACH),
                RTN_UNREACHABLE => return Err(libc::ENETUNREACH),
                1..=5 => {}
                _ => return Err(libc::EINVAL),
            }
            // fib4_rule_suppress / fib6_rule_suppress: a route no longer than the prefix
            // length is suppressed, and the walk goes on.
            let suppress = rule.attrs.get(&FRA_SUPPRESS_PREFIXLEN).map_or(u32::MAX, |v| u32_at(v, 0));
            if suppress != u32::MAX && i64::from(route.prefix) <= i64::from(suppress as i32) {
                continue;
            }
            return Ok(route.clone());
        }
        Err(libc::ENETUNREACH)
    }

    /// The table's longest prefix for the flow's destination (and oif, when it has one).
    fn table_lookup(&self, flow: &Flow, table: u32) -> Option<&Route> {
        self.routes
            .get(&(flow.family, table))
            .into_iter()
            .flatten()
            .filter(|r| (flow.oif == 0 || flow.oif == r.oif || r.oif == 0) && network(flow.dst, r.prefix) == r.dst)
            .min_by_key(|r| (std::cmp::Reverse(r.prefix), r.priority))
    }
}

impl Rule {
    /// fib_rule_match and fib4_rule_match / fib6_rule_match.
    fn matches(&self, flow: &Flow, links: &[Link]) -> bool {
        let index = |kind| {
            self.attrs.get(&kind).map(|v| {
                let name = string(v);
                // A rule naming a device that is not there matches nothing (iifindex -1).
                links.iter().find(|l| l.name == name).map_or(-1, |l| l.index as i64)
            })
        };
        let mut ok = true;
        if let Some(i) = index(FRA_IIFNAME) {
            ok &= i == i64::from(flow.iif);
        }
        if let Some(i) = index(FRA_OIFNAME) {
            ok &= i == i64::from(flow.oif);
        }
        let mark = self.attrs.get(&FRA_FWMARK).map_or(0, |v| u32_at(v, 0));
        let mask = self.attrs.get(&FRA_FWMASK).map_or(0, |v| u32_at(v, 0));
        ok &= (mark ^ flow.mark) & mask == 0;
        if let Some(v) = self.attrs.get(&FRA_UID_RANGE) {
            ok &= flow.uid >= u32_at(v, 0) && flow.uid <= u32_at(v, 4);
        }
        if let Some(v) = self.attrs.get(&FRA_TUN_ID) {
            ok &= v.iter().all(|b| *b == 0);
        }
        ok &= !self.attrs.contains_key(&FRA_L3MDEV);
        for (kind, prefix, addr) in [(FRA_SRC, self.header[2], flow.src), (FRA_DST, self.header[1], flow.dst)] {
            if prefix != 0 {
                ok &= self.attrs.get(&kind).is_some_and(|v| network(addr, prefix) == network(ip(v), prefix));
            }
        }
        ok &= self.header[3] == 0 || self.header[3] == flow.tos;
        if let Some(v) = self.attrs.get(&FRA_IP_PROTO) {
            ok &= v[0] == 0 || v[0] == flow.proto;
        }
        for (kind, port) in [(FRA_SPORT_RANGE, flow.sport), (FRA_DPORT_RANGE, flow.dport)] {
            if let Some(v) = self.attrs.get(&kind) {
                let (start, end) = (u16_at(v, 0), u16_at(v, 2));
                ok &= (start == 0 && end == 0) || (port >= start && port <= end);
            }
        }
        if u32_at(&self.header, 8) & FIB_RULE_INVERT != 0 {
            !ok
        } else {
            ok
        }
    }
    fn default_rule(family: u8, priority: u32, table: u32) -> Rule {
        let mut header = [0; 12];
        header[0] = family;
        header[4] = table as u8;
        header[7] = 1;
        let mut attrs = Attrs::new();
        attrs.insert(FRA_SUPPRESS_PREFIXLEN, u32::MAX.to_le_bytes().to_vec());
        attrs.insert(FRA_PROTOCOL, vec![2]);
        Rule {
            header,
            table,
            priority,
            attrs,
        }
    }

    fn decode(req: &Request<'_>, rules: &[Rule]) -> Result<(Rule, Attrs), i32> {
        let mut attrs = req.attrs(12)?;
        let original = attrs.clone();
        let mut header: [u8; 12] = req.payload()[..12].try_into().unwrap();
        let size = width(header[0])?;
        for (kind, len) in [
            (FRA_PRIORITY, 4),
            (FRA_FWMARK, 4),
            (FRA_FWMASK, 4),
            (FRA_FLOW, 4),
            (FRA_TABLE, 4),
            (FRA_SUPPRESS_PREFIXLEN, 4),
            (FRA_SUPPRESS_IFGROUP, 4),
            (FRA_GOTO, 4),
            (FRA_TUN_ID, 8),
            (FRA_L3MDEV, 1),
            (FRA_UID_RANGE, 8),
            (FRA_PROTOCOL, 1),
            (FRA_IP_PROTO, 1),
            (FRA_SPORT_RANGE, 4),
            (FRA_DPORT_RANGE, 4),
        ] {
            min_len(&attrs, kind, len)?;
            if let Some(value) = attrs.get_mut(&kind) {
                value.truncate(len);
            }
        }
        for (kind, prefix) in [(FRA_DST, header[1]), (FRA_SRC, header[2])] {
            if prefix as usize > size * 8
                || (prefix != 0 && attrs.get(&kind).is_none_or(|v| v.len() != size))
            {
                return Err(libc::EINVAL);
            }
            if prefix == 0 {
                attrs.remove(&kind);
            }
        }
        for kind in [FRA_IIFNAME, FRA_OIFNAME] {
            if let Some(name) = attr_string(&attrs, kind, 15)? {
                attrs.insert(kind, nul(&name));
            }
        }
        let priority = attr32(
            &attrs,
            FRA_PRIORITY,
            rules.get(1).map_or(0, |r| r.priority.saturating_sub(1)),
        )?;
        let table = attr32(&attrs, FRA_TABLE, header[4] as u32)?;
        let mark = attr32(&attrs, FRA_FWMARK, 0)?;
        let mask = attr32(&attrs, FRA_FWMASK, if mark == 0 { 0 } else { u32::MAX })?;
        if mark != 0 {
            attrs.insert(FRA_FWMARK, mark.to_le_bytes().to_vec());
        } else {
            attrs.remove(&FRA_FWMARK);
        }
        if mask != 0 || mark != 0 {
            attrs.insert(FRA_FWMASK, mask.to_le_bytes().to_vec());
        } else {
            attrs.remove(&FRA_FWMASK);
        }
        if let Some(v) = attrs.get(&FRA_L3MDEV) {
            if v[0] != 1 || table != 0 {
                return Err(libc::EINVAL);
            }
        }
        match (header[7], attrs.get(&FRA_GOTO)) {
            (2, Some(v)) if u32_at(v, 0) > priority => (),
            (2, _) | (_, Some(_)) => return Err(libc::EINVAL),
            _ => (),
        }
        if let Some(v) = attrs.get(&FRA_UID_RANGE) {
            if u32_at(v, 0) > u32_at(v, 4) || u32_at(v, 4) == u32::MAX {
                return Err(libc::EINVAL);
            }
        }
        for kind in [FRA_SPORT_RANGE, FRA_DPORT_RANGE] {
            if let Some(v) = attrs.get(&kind) {
                if u16_at(v, 0) > u16_at(v, 2) {
                    return Err(libc::EINVAL);
                }
            }
        }
        attrs
            .entry(FRA_SUPPRESS_PREFIXLEN)
            .or_insert_with(|| u32::MAX.to_le_bytes().to_vec());
        attrs.entry(FRA_PROTOCOL).or_insert_with(|| vec![0]);
        attrs.remove(&FRA_TABLE);
        attrs.remove(&FRA_PRIORITY);
        attrs.retain(|k, v| {
            matches!(
                *k,
                FRA_DST
                    | FRA_SRC
                    | FRA_IIFNAME
                    | FRA_GOTO
                    | FRA_FWMARK
                    | FRA_FLOW
                    | FRA_TUN_ID
                    | FRA_SUPPRESS_IFGROUP
                    | FRA_SUPPRESS_PREFIXLEN
                    | FRA_FWMASK
                    | FRA_OIFNAME
                    | FRA_L3MDEV
                    | FRA_UID_RANGE
                    | FRA_PROTOCOL
                    | FRA_IP_PROTO
                    | FRA_SPORT_RANGE
                    | FRA_DPORT_RANGE
            ) && !v.is_empty()
        });
        header[4] = if table < 256 { table as u8 } else { 252 };
        header[5] = 0;
        header[6] = 0;
        Ok((
            Rule {
                header,
                table,
                priority,
                attrs,
            },
            original,
        ))
    }

    fn encode(&self, req: &Request<'_>, from: &Sender, rules: &[Rule], links: &[Link]) -> Vec<u8> {
        let mut b = self.header.to_vec();
        let mut flags = u32_at(&b, 8);
        if b[7] == 2
            && !rules
                .iter()
                .any(|r| r.priority == attr32(&self.attrs, FRA_GOTO, 0).unwrap())
        {
            flags |= 4;
        }
        for (kind, detached) in [(FRA_IIFNAME, 8), (FRA_OIFNAME, 16)] {
            if let Some(name) = self.attrs.get(&kind) {
                if !links.iter().any(|l| l.name == string(name)) {
                    flags |= detached;
                }
            }
        }
        put32(&mut b, 8, flags);
        a32(&mut b, FRA_TABLE, self.table);
        attr(
            &mut b,
            FRA_SUPPRESS_PREFIXLEN,
            &self.attrs[&FRA_SUPPRESS_PREFIXLEN],
        );
        attr(&mut b, FRA_PROTOCOL, &self.attrs[&FRA_PROTOCOL]);
        for kind in [FRA_IIFNAME, FRA_OIFNAME] {
            if let Some(v) = self.attrs.get(&kind).filter(|v| !string(v).is_empty()) {
                attr(&mut b, kind, v);
            }
        }
        if self.priority != 0 {
            a32(&mut b, FRA_PRIORITY, self.priority);
        }
        for kind in [
            FRA_FWMARK,
            FRA_FWMASK,
            FRA_GOTO,
            FRA_TUN_ID,
            FRA_L3MDEV,
            FRA_UID_RANGE,
            FRA_SPORT_RANGE,
            FRA_DPORT_RANGE,
            FRA_IP_PROTO,
            FRA_SUPPRESS_IFGROUP,
            FRA_DST,
            FRA_SRC,
            FRA_FLOW,
        ] {
            if let Some(v) = self.attrs.get(&kind) {
                if matches!(kind, FRA_TUN_ID | FRA_IP_PROTO | FRA_FLOW) && v.iter().all(|b| *b == 0)
                {
                    continue;
                }
                if kind == FRA_SUPPRESS_IFGROUP && u32_at(v, 0) == u32::MAX {
                    continue;
                }
                if kind == FRA_TUN_ID && (16 + b.len() + 4) % 8 != 0 {
                    attr(&mut b, 18, &[]);
                }
                attr(&mut b, kind, v);
            }
        }
        message(NEWRULE, MULTI, req.seq, from.portid, &b)
    }

    fn matches_delete(&self, query: &Rule, original: &Attrs) -> bool {
        if (query.header[7] != 0 && self.header[7] != query.header[7])
            || (query.table != 0 && self.table != query.table)
            || (original.contains_key(&FRA_PRIORITY) && self.priority != query.priority)
            || self.header[0] != query.header[0]
            || (query.header[1] != 0 && self.header[1] != query.header[1])
            || (query.header[2] != 0 && self.header[2] != query.header[2])
            || (query.header[3] != 0 && self.header[3] != query.header[3])
        {
            return false;
        }
        query.attrs.iter().all(|(kind, value)| {
            if !original.contains_key(kind) {
                return true;
            }
            if matches!(
                *kind,
                FRA_FWMARK | FRA_FWMASK | FRA_TUN_ID | FRA_IP_PROTO | FRA_PROTOCOL | FRA_FLOW
            ) && value.iter().all(|v| *v == 0)
            {
                return true;
            }
            if matches!(*kind, FRA_SUPPRESS_PREFIXLEN | FRA_SUPPRESS_IFGROUP)
                && u32_at(value, 0) == u32::MAX
            {
                return true;
            }
            self.attrs.get(kind) == Some(value)
        })
    }
}

impl Net {
    fn rule_input(&mut self, req: &Request<'_>) -> Result<(), i32> {
        if req.payload().len() < 12 {
            return Err(libc::EINVAL);
        }
        let family = req.payload()[0];
        width(family)?;
        let rules = self.rules.entry(family).or_default();
        let (rule, original) = Rule::decode(req, rules)?;
        if req.kind == DELRULE {
            let n = rules
                .iter()
                .position(|r| r.matches_delete(&rule, &original))
                .ok_or(libc::ENOENT)?;
            if u32_at(&rules[n].header, 8) & 1 != 0 {
                return Err(libc::EPERM);
            }
            rules.remove(n);
        } else {
            if req.flags & EXCL != 0 && rules.contains(&rule) {
                return Err(libc::EEXIST);
            }
            rules.push(rule);
            rules.sort_by_key(|r| r.priority);
        }
        Ok(())
    }

    fn nf_input(&mut self, req: &Request<'_>, from: &Sender) -> Result<Reply, i32> {
        if !from.net_admin {
            return Err(libc::EPERM);
        }
        if req.payload().len() < 4 {
            return Ok(Reply::Complete(None));
        }
        if req.kind >> 8 != 4 {
            return Err(libc::EINVAL);
        } // no registered subsystem
        if req.kind & 0xff == 0 {
            return Err(ENOTSUPP);
        }
        if req.kind & 0xff != 1 {
            return Err(libc::EINVAL);
        }
        let attrs = req.attrs(4)?;
        for (kind, size) in [(1, 1), (2, 6), (3, 4), (4, 4), (5, 4), (6, 2)] {
            min_len(&attrs, kind, size)?;
        }
        let command = attrs.get(&1).map(|v| v[0]);
        if matches!(command, Some(3 | 4)) {
            return Ok(Reply::Complete(None));
        }
        let group = u16::from_be_bytes(req.payload()[2..4].try_into().unwrap());
        if self
            .nflog
            .get(&group)
            .is_some_and(|n| n.owner != from.portid)
        {
            return Err(libc::EPERM);
        }
        let flags = attrs
            .get(&6)
            .map(|v| u16::from_be_bytes(v[..2].try_into().unwrap()));
        // No conntrack hook is installed in this pure packet-logging model.
        if flags.is_some_and(|f| f & 4 != 0) {
            return Err(libc::EOPNOTSUPP);
        }
        match command {
            Some(1) => {
                if self.nflog.contains_key(&group) {
                    return Err(libc::EBUSY);
                }
                self.nflog.insert(
                    group,
                    Nflog {
                        owner: from.portid,
                        mode: 2,
                        range: 65531,
                        timeout: 100,
                        qthresh: 100,
                        nlbufsiz: DUMP_CHUNK as u32,
                        flags: 0,
                    },
                );
            }
            Some(2) => {
                if self.nflog.remove(&group).is_none() {
                    return Err(libc::ENODEV);
                }
                return Ok(Reply::Complete(None));
            }
            Some(_) => return Err(ENOTSUPP),
            None => (),
        }
        let inst = self.nflog.get_mut(&group).ok_or(libc::ENODEV)?;
        if let Some(mode) = attrs.get(&2) {
            let range = u32::from_be_bytes(mode[..4].try_into().unwrap());
            // nfulnl_recv_config deliberately ignores set_mode's -EINVAL.
            match mode[4] {
                0 | 1 => {
                    inst.mode = mode[4];
                    inst.range = 0;
                }
                2 => {
                    inst.mode = 2;
                    inst.range = if range == 0 { 65531 } else { range.min(65531) };
                }
                _ => (),
            }
        }
        for kind in [4, 3, 5] {
            if let Some(v) = attrs.get(&kind) {
                let value = u32::from_be_bytes(v[..4].try_into().unwrap());
                match kind {
                    4 => inst.timeout = value,
                    5 => inst.qthresh = value,
                    // set_nlbufsiz's -ERANGE is ignored by recv_config too.
                    3 if (DUMP_CHUNK as u32..=131072).contains(&value) => inst.nlbufsiz = value,
                    _ => (),
                }
            }
        }
        if let Some(flags) = flags {
            inst.flags = flags;
        }
        Ok(Reply::Complete(None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sender() -> Sender {
        Sender {
            portid: 1234,
            net_admin: true,
            cap_ack: false,
            uid: 0,
        }
    }
    fn request(kind: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
        message(kind, REQUEST | flags, 42, 777, payload)
    }
    fn messages(datagrams: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for datagram in datagrams {
            let mut b = datagram.as_slice();
            while !b.is_empty() {
                assert!(b.len() >= 16);
                let len = u32_at(b, 0) as usize;
                assert!(len >= 16 && len <= b.len());
                out.push(b[..len].to_vec());
                b = &b[align(len)..];
            }
        }
        out
    }
    fn send(net: &mut Net, req: &[u8]) -> Vec<Vec<u8>> {
        messages(&net.input(NETLINK_ROUTE, &sender(), req))
    }
    fn error(out: &[Vec<u8>], errno: i32) {
        error_to(out, errno, 1234);
    }
    fn error_to(out: &[Vec<u8>], errno: i32, portid: u32) {
        assert_eq!(out.len(), 1);
        assert_eq!(u16_at(&out[0], 4), 2);
        assert_eq!(u32_at(&out[0], 16) as i32, -errno);
        assert_eq!(u32_at(&out[0], 8), 42);
        assert_eq!(u32_at(&out[0], 12), portid);
    }
    fn attributes(m: &[u8], header: usize) -> Attrs {
        parse_attrs(&m[16 + header..])
    }
    fn done(m: &[u8]) {
        assert_eq!(u16_at(m, 4), 3);
        assert_eq!(u16_at(m, 6), MULTI);
        assert_eq!(&m[16..], &[0; 4]);
    }
    fn link_payload(index: u32) -> Vec<u8> {
        let mut b = vec![0; 16];
        put32(&mut b, 4, index);
        b
    }
    fn route_payload(family: u8, table: u32, dst: &[u8], prefix: u8, oif: u32) -> Vec<u8> {
        let mut b = vec![family, prefix, 0, 0, 0, 4, 253, 1, 0, 0, 0, 0];
        a32(&mut b, RTA_TABLE, table);
        attr(&mut b, RTA_DST, dst);
        if oif != 0 {
            a32(&mut b, RTA_OIF, oif);
        }
        b
    }
    fn address_payload(family: u8, value: &[u8], prefix: u8, index: u32) -> Vec<u8> {
        let mut b = vec![family, prefix, 0, 0];
        b.extend_from_slice(&index.to_le_bytes());
        attr(&mut b, IFA_ADDRESS, value);
        if family == INET {
            attr(&mut b, IFA_LOCAL, value);
        }
        b
    }
    fn nf_request(group: u16, flags: u16, attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut b = vec![0, 0];
        b.extend_from_slice(&group.to_be_bytes());
        for (kind, value) in attrs {
            attr(&mut b, *kind, value);
        }
        request(0x401, flags, &b)
    }
    fn nf(net: &mut Net, from: &Sender, req: &[u8]) -> Vec<Vec<u8>> {
        messages(&net.input(NETLINK_NETFILTER, from, req))
    }

    #[test]
    fn getlink_dump() {
        let mut net = Net::new();
        // bionic uses only rtgenmsg, padded to four bytes, not ifinfomsg.
        let out = send(&mut net, &request(GETLINK, DUMP | ACK, &[0]));
        assert_eq!(out.len(), 3);
        for (n, m) in out[..2].iter().enumerate() {
            assert_eq!(u16_at(m, 4), NEWLINK);
            assert_eq!(u16_at(m, 6), MULTI);
            assert_eq!(u32_at(m, 20), n as u32 + 1);
            assert_eq!(u32_at(m, 8), 42);
            assert_eq!(u32_at(m, 12), 1234);
            let attrs = attributes(m, 16);
            assert_eq!(u32_at(&attrs[&13], 0), 1000);
            assert_eq!(attrs[&23], vec![0; 200]);
            assert_eq!(attrs[&7], vec![0; 96]);
            for kind in [3, 13, 16, 17, 4, 50, 51, 27, 30, 31, 32, 33, 6, 1, 2, 23, 7] {
                assert!(attrs.contains_key(&kind));
            }
        }
        assert_eq!(attributes(&out[0], 16)[&3], b"lo\0");
        assert_eq!(attributes(&out[1], 16)[&3], b"eth0\0");
        done(out.last().unwrap());
        assert_eq!(u32_at(out.last().unwrap(), 8), 42);
        assert_eq!(u32_at(out.last().unwrap(), 12), 1234);
        assert_eq!(net.link_names(), vec![(1, "lo".into()), (2, "eth0".into())]);
    }

    #[test]
    fn getlink_by_name_and_miss() {
        let mut net = Net::new();
        let mut b = link_payload(0);
        attr(&mut b, IFLA_IFNAME, b"eth0\0");
        let out = send(&mut net, &request(GETLINK, ACK, &b));
        assert_eq!(out.len(), 2); // doit datagram precedes its ACK
        assert_eq!(u32_at(&out[0], 20), 2);
        assert_eq!(u16_at(&out[0], 6), 0);
        error(&out[1..], 0);
        let mut b = link_payload(0);
        attr(&mut b, IFLA_ALT_IFNAME, b"eth0\0");
        assert_eq!(u32_at(&send(&mut net, &request(GETLINK, 0, &b))[0], 20), 2);
        let mut b = link_payload(0);
        attr(&mut b, IFLA_IFNAME, b"nope\0");
        let req = request(GETLINK, 0, &b);
        let out = send(&mut net, &req);
        error(&out, libc::ENODEV);
        assert_eq!(&out[0][20..], &req[..u32_at(&req, 0) as usize]);
        assert_eq!(u16_at(&out[0], 6), 0);
    }

    #[test]
    fn getaddr_dump_families() {
        let mut net = Net::new();
        for (family, want) in [
            (INET, vec![INET, INET]),
            (INET6, vec![INET6, INET6]),
            (0, vec![INET, INET, INET6, INET6]),
        ] {
            let out = send(&mut net, &request(GETADDR, DUMP, &[family]));
            done(out.last().unwrap());
            assert_eq!(
                out[..out.len() - 1]
                    .iter()
                    .map(|m| m[16])
                    .collect::<Vec<_>>(),
                want
            );
            for m in &out[..out.len() - 1] {
                assert_eq!(u16_at(m, 4), NEWADDR);
                let a = attributes(m, 8);
                assert_eq!(u32_at(&a[&IFA_FLAGS], 0), PERMANENT);
                assert_eq!(u32_at(&a[&IFA_CACHEINFO], 4), u32::MAX);
                if m[16] == INET {
                    assert!(a.contains_key(&IFA_LOCAL));
                    assert!(a.contains_key(&IFA_LABEL));
                }
            }
        }
        let out = send(&mut net, &request(GETADDR, DUMP, &[INET]));
        assert_eq!(
            attributes(&out[1], 8)[&IFA_BROADCAST],
            vec![10, 255, 255, 255]
        );
    }

    #[test]
    fn newroute_then_getroute_v4() {
        let mut net = Net::new();
        let b = route_payload(INET, 1000, &[192, 0, 2, 0], 24, 2);
        error(&send(&mut net, &request(NEWROUTE, CREATE | ACK, &b)), 0);
        let out = send(&mut net, &request(GETROUTE, DUMP, &[INET]));
        let route = out
            .iter()
            .find(|m| {
                u16_at(m, 4) == NEWROUTE
                    && attributes(m, 12).get(&RTA_DST) == Some(&vec![192, 0, 2, 0])
            })
            .unwrap();
        assert_eq!(route[20], 252);
        assert_eq!(u32_at(&attributes(route, 12)[&RTA_TABLE], 0), 1000);
        error(
            &send(&mut net, &request(NEWROUTE, CREATE | EXCL | ACK, &b)),
            libc::EEXIST,
        );
        error(
            &send(&mut net, &request(NEWROUTE, CREATE | ACK, &b)),
            libc::EEXIST,
        );
        error(&send(&mut net, &request(DELROUTE, ACK, &b)), 0);
        error(&send(&mut net, &request(DELROUTE, ACK, &b)), libc::ESRCH);
        error(&send(&mut net, &request(NEWROUTE, ACK, &b)), libc::ENOENT);
        let lookup = route_payload(INET, 0, &[10, 23, 4, 5], 32, 0);
        let out = send(&mut net, &request(GETROUTE, ACK, &lookup));
        assert_eq!(out.len(), 2);
        let attrs = attributes(&out[0], 12);
        assert_eq!(out[0][17], 32);
        assert_eq!(attrs[&RTA_DST], vec![10, 23, 4, 5]);
        assert_eq!(attrs[&RTA_PREFSRC], vec![10, 0, 2, 15]);
        assert_eq!(u32_at(&attrs[&RTA_OIF], 0), 2);
        error(&out[1..], 0);
    }

    #[test]
    fn newroute_then_getroute_v6() {
        let mut net = Net::new();
        let dst = [0x20, 1, 0xd, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let b = route_payload(INET6, MAIN, &dst, 64, 2);
        // ip6_route_add does not require CREATE.
        error(&send(&mut net, &request(NEWROUTE, ACK, &b)), 0);
        let out = send(&mut net, &request(GETROUTE, DUMP, &[INET6]));
        let m = out
            .iter()
            .find(|m| {
                u16_at(m, 4) == NEWROUTE && attributes(m, 12).get(&RTA_DST) == Some(&dst.to_vec())
            })
            .unwrap();
        assert_eq!(u32_at(&attributes(m, 12)[&RTA_PRIORITY], 0), 1024);
        assert!(attributes(m, 12).contains_key(&12));
        assert!(attributes(m, 12).contains_key(&20));
        error(
            &send(&mut net, &request(NEWROUTE, EXCL | ACK, &b)),
            libc::EEXIST,
        );
        let mut host = dst;
        host[15] = 42;
        let out = send(
            &mut net,
            &request(GETROUTE, 0, &route_payload(INET6, 0, &host, 128, 0)),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0][17], 128);
        assert_eq!(attributes(&out[0], 12)[&RTA_DST], host.to_vec());
        assert_eq!(u32_at(&attributes(&out[0], 12)[&RTA_OIF], 0), 2);
        assert_eq!(attributes(&out[0], 12)[&RTA_PREFSRC].len(), 16);
        error(&send(&mut net, &request(DELROUTE, ACK, &b)), 0);
        error(&send(&mut net, &request(DELROUTE, ACK, &b)), libc::ESRCH);
        error(
            &send(
                &mut net,
                &request(GETROUTE, 0, &route_payload(INET6, 0, &host, 128, 0)),
            ),
            libc::ENETUNREACH,
        );
    }

    #[test]
    fn route_without_admin_eperm() {
        let mut net = Net::new();
        let from = Sender {
            net_admin: false,
            ..sender()
        };
        for kind in [
            NEWLINK, DELLINK, SETLINK, NEWADDR, DELADDR, NEWROUTE, DELROUTE, NEWRULE, DELRULE,
        ] {
            error(
                &messages(&net.input(NETLINK_ROUTE, &from, &request(kind, 0, &[INET]))),
                libc::EPERM,
            );
        }
    }

    #[test]
    fn get_without_admin_ok() {
        let mut net = Net::new();
        let from = Sender {
            net_admin: false,
            ..sender()
        };
        for kind in [GETLINK, GETADDR, GETROUTE, GETRULE, GETNEIGH, GETQDISC] {
            let out = messages(&net.input(NETLINK_ROUTE, &from, &request(kind, DUMP, &[0])));
            assert!(out.iter().all(|m| u16_at(m, 4) != 2));
            done(out.last().unwrap());
        }
    }

    #[test]
    fn rules_add_dump_delete() {
        let mut net = Net::new();
        for family in [INET, INET6] {
            let mut b = vec![family, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
            for (kind, value) in [
                (FRA_TABLE, 1000),
                (FRA_PRIORITY, 12000),
                (FRA_FWMARK, 0x1234),
                (FRA_FWMASK, 0xffff),
            ] {
                a32(&mut b, kind, value);
            }
            attr(&mut b, FRA_IIFNAME, b"lo\0");
            attr(&mut b, FRA_OIFNAME, b"eth0\0");
            let mut uid = 1000u32.to_le_bytes().to_vec();
            uid.extend_from_slice(&2000u32.to_le_bytes());
            attr(&mut b, FRA_UID_RANGE, &uid);
            error(
                &send(&mut net, &request(NEWRULE, CREATE | EXCL | ACK, &b)),
                0,
            );
            error(
                &send(&mut net, &request(NEWRULE, CREATE | EXCL | ACK, &b)),
                libc::EEXIST,
            );
            let out = send(&mut net, &request(GETRULE, DUMP, &[family]));
            let objects = &out[..out.len() - 1];
            let priorities: Vec<_> = objects
                .iter()
                .map(|m| attr32(&attributes(m, 12), FRA_PRIORITY, 0).unwrap())
                .collect();
            assert!(priorities.windows(2).all(|v| v[0] <= v[1]));
            let m = objects
                .iter()
                .find(|m| attr32(&attributes(m, 12), FRA_PRIORITY, 0).unwrap() == 12000)
                .unwrap();
            let a = attributes(m, 12);
            assert_eq!(m[20], 252);
            assert_eq!(u32_at(&a[&FRA_TABLE], 0), 1000);
            assert_eq!(a[&FRA_UID_RANGE], uid);
            assert_eq!(a[&FRA_IIFNAME], b"lo\0");
            assert_eq!(a[&FRA_OIFNAME], b"eth0\0");
            assert_eq!(u32_at(&a[&FRA_FWMASK], 0), 0xffff);
            assert_eq!(u32_at(&a[&FRA_SUPPRESS_PREFIXLEN], 0), u32::MAX);
            assert_eq!(a[&FRA_PROTOCOL], vec![0]);
            error(&send(&mut net, &request(DELRULE, ACK, &b)), 0);
            error(&send(&mut net, &request(DELRULE, ACK, &b)), libc::ENOENT);
        }
    }

    #[test]
    fn addr_add_delete_v4_v6() {
        let mut net = Net::new();
        for (family, value, prefix) in [
            (INET, vec![192, 0, 2, 9], 24),
            (
                INET6,
                vec![0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
                64,
            ),
        ] {
            let b = address_payload(family, &value, prefix, 2);
            error(&send(&mut net, &request(NEWADDR, ACK, &b)), 0);
            error(&send(&mut net, &request(NEWADDR, ACK, &b)), libc::EEXIST);
            let out = send(&mut net, &request(GETADDR, DUMP, &[family]));
            assert!(out
                .iter()
                .any(|m| u16_at(m, 4) == NEWADDR
                    && attributes(m, 8).get(&IFA_ADDRESS) == Some(&value)));
            let routes = send(&mut net, &request(GETROUTE, DUMP, &[family]));
            assert!(routes.iter().any(
                |m| u16_at(m, 4) == NEWROUTE && attributes(m, 12).get(&RTA_DST) == Some(&value)
            ));
            error(&send(&mut net, &request(DELADDR, ACK, &b)), 0);
            error(
                &send(&mut net, &request(DELADDR, ACK, &b)),
                libc::EADDRNOTAVAIL,
            );
            let out = send(&mut net, &request(GETADDR, DUMP, &[family]));
            assert!(!out
                .iter()
                .any(|m| u16_at(m, 4) == NEWADDR
                    && attributes(m, 8).get(&IFA_ADDRESS) == Some(&value)));
            let routes = send(&mut net, &request(GETROUTE, DUMP, &[family]));
            assert!(!routes.iter().any(
                |m| u16_at(m, 4) == NEWROUTE && attributes(m, 12).get(&RTA_DST) == Some(&value)
            ));
        }
        let bad = address_payload(INET, &[192, 0, 2, 1], 33, 2);
        error(&send(&mut net, &request(NEWADDR, ACK, &bad)), libc::EINVAL);
        let bad = address_payload(INET, &[192, 0, 2, 1], 24, 99);
        error(&send(&mut net, &request(NEWADDR, ACK, &bad)), libc::ENODEV);
    }

    #[test]
    fn no_request_flag_no_reply() {
        let mut net = Net::new();
        let b = link_payload(2);
        assert!(send(&mut net, &message(GETLINK, 0, 42, 777, &b)).is_empty());
        error(&send(&mut net, &message(GETLINK, ACK, 42, 777, &b)), 0);
        for kind in [1, 2, 3, 4, 15] {
            assert!(send(&mut net, &request(kind, 0, &[])).is_empty());
            error(&send(&mut net, &request(kind, ACK, &[])), 0);
        }
    }

    #[test]
    fn two_messages_two_replies() {
        let mut net = Net::new();
        let mut b = request(GETLINK, 0, &link_payload(1));
        b.extend_from_slice(&message(GETLINK, REQUEST, 43, 888, &link_payload(2)));
        let datagrams = net.input(NETLINK_ROUTE, &sender(), &b);
        assert_eq!(datagrams.len(), 2);
        let out = messages(&datagrams);
        assert_eq!(u32_at(&out[0], 20), 1);
        assert_eq!(u32_at(&out[1], 20), 2);
        assert_eq!(u32_at(&out[0], 8), 42);
        assert_eq!(u32_at(&out[1], 8), 43);
    }

    #[test]
    fn truncated_message_stops() {
        let mut net = Net::new();
        let valid = request(GETLINK, 0, &link_payload(1));
        for len in [0, 15, 4096] {
            let mut b = valid.clone();
            let mut invalid = request(GETLINK, ACK, &link_payload(2));
            put32(&mut invalid, 0, len);
            b.extend_from_slice(&invalid);
            b.extend_from_slice(&valid);
            let out = send(&mut net, &b);
            assert_eq!(out.len(), 1);
            assert_eq!(u32_at(&out[0], 20), 1);
        }
        for n in 0..16 {
            assert!(send(&mut net, &valid[..n]).is_empty());
        }
        let mut final_unpadded = request(GETLINK, DUMP, &[0]);
        final_unpadded.truncate(17);
        assert_eq!(send(&mut net, &final_unpadded).len(), 3);
    }

    #[test]
    fn unknown_type_eopnotsupp() {
        error(
            &send(&mut Net::new(), &request(0x7fff, 0, &[0])),
            libc::EOPNOTSUPP,
        );
        error(
            &send(&mut Net::new(), &request(0x7fff, 0, &[])),
            libc::EOPNOTSUPP,
        );
    }

    #[test]
    fn dump_spans_chunks() {
        let mut net = Net::new();
        for n in 0..200u8 {
            let b = route_payload(INET, 1000, &[198, 18, n, 0], 24, 2);
            error(&send(&mut net, &request(NEWROUTE, CREATE | ACK, &b)), 0);
        }
        let out = net.input(NETLINK_ROUTE, &sender(), &request(GETROUTE, DUMP, &[INET]));
        assert!(out.len() >= 2);
        assert!(out.iter().all(|b| b.len() <= DUMP_CHUNK));
        let all = messages(&out);
        assert_eq!(all.iter().filter(|m| u16_at(m, 4) == 3).count(), 1);
        done(all.last().unwrap());
        let routes: Vec<_> = all.iter().filter(|m| u16_at(m, 4) == NEWROUTE).collect();
        assert_eq!(routes.len(), 206); // six initial fib_add_ifaddr routes
        let mut seen = std::collections::BTreeSet::new();
        for m in routes {
            assert_eq!(u16_at(m, 6), MULTI);
            let a = attributes(m, 12);
            if u32_at(&a[&RTA_TABLE], 0) == 1000 {
                assert!(seen.insert(a[&RTA_DST].clone()));
            }
        }
        assert_eq!(seen.len(), 200);
    }

    #[test]
    fn nflog_bind_unbind() {
        let mut net = Net::new();
        let from = sender();
        assert!(nf(&mut net, &from, &nf_request(0, 0, &[(1, vec![4])])).is_empty());
        error(
            &nf(&mut net, &from, &nf_request(0, ACK, &[(1, vec![4])])),
            0,
        );
        error(
            &nf(&mut net, &from, &nf_request(0, ACK, &[(1, vec![3])])),
            0,
        );
        let bind = nf_request(1, ACK, &[(1, vec![1])]);
        error(&nf(&mut net, &from, &bind), 0);
        error(&nf(&mut net, &from, &bind), libc::EBUSY);
        let other = Sender {
            portid: 5678,
            ..sender()
        };
        error_to(
            &nf(&mut net, &other, &nf_request(1, ACK, &[(1, vec![2])])),
            libc::EPERM,
            other.portid,
        );
        error(
            &nf(
                &mut net,
                &from,
                &nf_request(2, ACK, &[(2, vec![0, 0, 0, 64, 2, 0])]),
            ),
            libc::ENODEV,
        );
        error(
            &nf(&mut net, &from, &nf_request(1, ACK, &[(1, vec![2])])),
            0,
        );
        error(
            &nf(&mut net, &from, &nf_request(1, ACK, &[(1, vec![2])])),
            libc::ENODEV,
        );
        error(&nf(&mut net, &from, &bind), 0);
        net.release(NETLINK_ROUTE, from.portid);
        error(&nf(&mut net, &from, &bind), libc::EBUSY);
        net.release(NETLINK_NETFILTER, other.portid);
        error(&nf(&mut net, &from, &bind), libc::EBUSY);
        net.release(NETLINK_NETFILTER, from.portid);
        error_to(&nf(&mut net, &other, &bind), 0, other.portid);
    }

    #[test]
    fn nfnetlink_without_admin_eperm() {
        let from = Sender {
            net_admin: false,
            ..sender()
        };
        error(
            &nf(&mut Net::new(), &from, &nf_request(1, 0, &[(1, vec![1])])),
            libc::EPERM,
        );
    }

    #[test]
    fn capped_ack_and_doit_datagrams() {
        let mut net = Net::new();
        let req = request(GETLINK, ACK, &link_payload(99));
        let from = Sender {
            cap_ack: true,
            ..sender()
        };
        let out = net.input(NETLINK_ROUTE, &from, &req);
        error(&out, libc::ENODEV);
        assert_eq!(out[0].len(), 36);
        assert_eq!(u16_at(&out[0], 6), CAPPED);
        assert_eq!(&out[0][20..], &req[..16]);
        let req = request(GETLINK, ACK, &link_payload(2));
        let out = net.input(NETLINK_ROUTE, &sender(), &req);
        assert_eq!(out.len(), 2);
        assert_eq!(u16_at(&out[0], 4), NEWLINK);
        assert_eq!(out[1].len(), 36);
        assert_eq!(u16_at(&out[1], 6), CAPPED);
        assert_eq!(&out[1][20..], &req[..16]);
    }

    #[test]
    fn link_flags_mtu_and_errors() {
        let mut net = Net::new();
        let mut b = link_payload(2);
        a32(&mut b, IFLA_MTU, 1400);
        error(&send(&mut net, &request(SETLINK, ACK, &b)), 0);
        let m = &send(&mut net, &request(GETLINK, 0, &link_payload(2)))[0];
        assert_eq!(u32_at(&attributes(m, 16)[&IFLA_MTU], 0), 1400);
        assert_ne!(u32_at(m, 24) & UP, 0); // MTU-only request retains flags
        for mtu in [67, 65536] {
            let mut b = link_payload(2);
            a32(&mut b, IFLA_MTU, mtu);
            error(&send(&mut net, &request(NEWLINK, ACK, &b)), libc::EINVAL);
        }
        let mut b = link_payload(2);
        put32(&mut b, 12, UP);
        error(&send(&mut net, &request(SETLINK, ACK, &b)), 0);
        let m = &send(&mut net, &request(GETLINK, 0, &link_payload(2)))[0];
        assert_eq!(u32_at(m, 24) & (UP | RUNNING | LOWER_UP), 0);
        assert_eq!(attributes(m, 16)[&16], vec![2]);
        put32(&mut b, 8, UP);
        error(&send(&mut net, &request(NEWLINK, ACK, &b)), 0);
        let m = &send(&mut net, &request(GETLINK, 0, &link_payload(2)))[0];
        assert_eq!(
            u32_at(m, 24) & (UP | RUNNING | LOWER_UP),
            UP | RUNNING | LOWER_UP
        );
        assert_eq!(attributes(m, 16)[&16], vec![6]);
        error(
            &send(&mut net, &request(DELLINK, ACK, &link_payload(1))),
            libc::EOPNOTSUPP,
        );
        error(
            &send(&mut net, &request(DELLINK, ACK, &link_payload(99))),
            libc::ENODEV,
        );
        let mut create = link_payload(0);
        attr(&mut create, IFLA_IFNAME, b"dummy0\0");
        let mut info = Vec::new();
        attr(&mut info, 1, b"dummy\0");
        attr(&mut create, IFLA_LINKINFO, &info);
        error(
            &send(&mut net, &request(NEWLINK, CREATE | ACK, &create)),
            libc::EOPNOTSUPP,
        );
        error(
            &send(&mut net, &request(NEWLINK, ACK, &create)),
            libc::ENODEV,
        );
    }

    #[test]
    fn dump_done_boundaries_and_large_object() {
        let raw = request(GETROUTE, DUMP, &[INET]);
        let req = Request {
            raw: &raw[..17],
            kind: GETROUTE,
            flags: REQUEST | DUMP,
            seq: 42,
        };
        let object = message(NEWROUTE, MULTI, 42, 1234, &vec![0; DUMP_CHUNK - 16 - 20]);
        let out = dump_datagrams(vec![object], &req, &sender());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].len(), DUMP_CHUNK);
        done(messages(&out).last().unwrap());
        let object = message(NEWROUTE, MULTI, 42, 1234, &vec![0; DUMP_CHUNK - 16]);
        let out = dump_datagrams(vec![object], &req, &sender());
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].len(), 20);
        let object = message(NEWROUTE, MULTI, 42, 1234, &vec![0; DUMP_CHUNK]);
        let out = dump_datagrams(vec![object.clone()], &req, &sender());
        assert_eq!(out, vec![object, message(3, MULTI, 42, 1234, &[0; 4])]);
    }

    #[test]
    fn nflog_config_wire_values_and_ignored_setter_errors() {
        let mut net = Net::new();
        let from = sender();
        let attrs = vec![
            (1, vec![1]),
            (2, vec![0, 0, 1, 0, 2, 0]),
            (3, 8192u32.to_be_bytes().to_vec()),
            (4, 25u32.to_be_bytes().to_vec()),
            (5, 7u32.to_be_bytes().to_vec()),
            (6, 3u16.to_be_bytes().to_vec()),
        ];
        error(&nf(&mut net, &from, &nf_request(0x1234, ACK, &attrs)), 0);
        let inst = &net.nflog[&0x1234];
        assert_eq!(
            (
                inst.mode,
                inst.range,
                inst.nlbufsiz,
                inst.timeout,
                inst.qthresh,
                inst.flags
            ),
            (2, 256, 8192, 25, 7, 3)
        );
        error(
            &nf(
                &mut net,
                &from,
                &nf_request(
                    0x1234,
                    ACK,
                    &[
                        (2, vec![0, 0, 0, 1, 255, 0]),
                        (3, 1u32.to_be_bytes().to_vec()),
                    ],
                ),
            ),
            0,
        );
        assert_eq!(net.nflog[&0x1234].mode, 2);
        assert_eq!(net.nflog[&0x1234].range, 256);
        assert_eq!(net.nflog[&0x1234].nlbufsiz, 8192);
        error(
            &nf(
                &mut net,
                &from,
                &nf_request(0x1234, ACK, &[(2, vec![0, 0, 0, 0, 2, 0])]),
            ),
            0,
        );
        assert_eq!(net.nflog[&0x1234].range, 65531);
        error(
            &nf(&mut net, &from, &nf_request(0x1234, ACK, &[(2, vec![0])])),
            libc::ERANGE,
        );
        error(&nf(&mut net, &from, &request(0x400, 0, &[0; 4])), ENOTSUPP);
        error(
            &nf(&mut net, &from, &request(0x301, 0, &[0; 4])),
            libc::EINVAL,
        );
    }

    #[test]
    fn route_replacement_longest_prefix_and_instance_isolation() {
        let mut net = Net::new();
        let b = route_payload(INET, MAIN, &[10, 1, 2, 0], 24, 1);
        error(&send(&mut net, &request(NEWROUTE, CREATE | ACK, &b)), 0);
        let lookup = request(GETROUTE, 0, &route_payload(INET, 0, &[10, 1, 2, 3], 32, 0));
        assert_eq!(
            u32_at(&attributes(&send(&mut net, &lookup)[0], 12)[&RTA_OIF], 0),
            1
        );
        let b = route_payload(INET, MAIN, &[10, 1, 2, 0], 24, 2);
        error(&send(&mut net, &request(NEWROUTE, REPLACE | ACK, &b)), 0);
        assert_eq!(
            u32_at(&attributes(&send(&mut net, &lookup)[0], 12)[&RTA_OIF], 0),
            2
        );
        let mut other = Net::new();
        let m = &send(&mut other, &lookup)[0];
        assert_eq!(u32_at(&attributes(m, 12)[&RTA_TABLE], 0), MAIN);
        assert!(other.routes[&(INET, MAIN)].iter().all(|r| r.prefix != 24));
        let b = route_payload(INET, MAIN, &[192, 0, 2, 0], 24, 99);
        error(
            &send(&mut net, &request(NEWROUTE, CREATE | ACK, &b)),
            libc::ENODEV,
        );
        error(
            &send(
                &mut net,
                &request(
                    GETROUTE,
                    0,
                    &route_payload(INET, 0, &[203, 0, 113, 1], 32, 0),
                ),
            ),
            libc::ENETUNREACH,
        );
    }

    #[test]
    fn rule_delete_with_unspecified_prefixes() {
        let mut net = Net::new();
        let mut b = vec![INET, 24, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        a32(&mut b, FRA_PRIORITY, 500);
        a32(&mut b, FRA_TABLE, 1000);
        attr(&mut b, FRA_DST, &[192, 0, 2, 0]);
        error(&send(&mut net, &request(NEWRULE, ACK, &b)), 0);
        let mut delete = vec![INET, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        a32(&mut delete, FRA_PRIORITY, 500);
        error(&send(&mut net, &request(DELRULE, ACK, &delete)), 0);
        error(
            &send(&mut net, &request(DELRULE, ACK, &delete)),
            libc::ENOENT,
        );
    }

    fn ifr(name: &str) -> [u8; IFREQ_SIZE] {
        let mut b = [0; IFREQ_SIZE];
        b[..name.len()].copy_from_slice(name.as_bytes());
        b
    }

    #[test]
    fn ifreq_is_the_instance_links() {
        let net = Net::new();
        let unix = 1;
        // SIOCGIFINDEX, as if_nametoindex asks it; an alias is its device; unknown ENODEV.
        for (name, index) in [("lo", 1), ("eth0", 2), ("eth0:1", 2)] {
            let mut b = ifr(name);
            assert_eq!(net.ifreq(SIOCGIFINDEX, unix, false, &mut b), Ok(true));
            assert_eq!(u32_at(&b, 16), index);
        }
        for name in ["wlan0", "bond0", "dummy0", ""] {
            assert_eq!(net.ifreq(SIOCGIFINDEX, unix, false, &mut ifr(name)), Err(libc::ENODEV));
        }
        // A name of 16 bytes is cut to 15.
        let mut b = ifr("eth0");
        b[4..16].fill(b'x');
        assert_eq!(net.ifreq(SIOCGIFINDEX, unix, false, &mut b), Err(libc::ENODEV));
        // SIOCGIFNAME, as if_indextoname and iproute2 ask it.
        for (index, name) in [(1u32, "lo"), (2, "eth0")] {
            let mut b = [0; IFREQ_SIZE];
            b[..4].copy_from_slice(b"junk");
            put32(&mut b, 16, index);
            assert_eq!(net.ifreq(SIOCGIFNAME, unix, false, &mut b), Ok(true));
            assert_eq!(&b[..16], &ifr(name)[..16]);
        }
        for index in [0u32, 3, 0xffff_ffff] {
            let mut b = [0; IFREQ_SIZE];
            put32(&mut b, 16, index);
            assert_eq!(net.ifreq(SIOCGIFNAME, unix, false, &mut b), Err(libc::ENODEV));
        }
        let mut b = ifr("eth0");
        assert_eq!(net.ifreq(SIOCGIFFLAGS, unix, false, &mut b), Ok(true));
        assert_eq!(u16_at(&b, 16) as u32, (UP | 2 | 0x1000 | RUNNING) & 0xffff);
        let mut b = ifr("lo");
        assert_eq!(net.ifreq(SIOCGIFMTU, unix, false, &mut b), Ok(true));
        assert_eq!(u32_at(&b, 16), 65536);
        let mut b = ifr("eth0");
        assert_eq!(net.ifreq(SIOCGIFHWADDR, unix, false, &mut b), Ok(true));
        assert_eq!(u16_at(&b, 16), 1);
        assert_eq!(&b[18..24], &[0x52, 0x54, 0, 0x12, 0x34, 0x56]);
        let mut b = ifr("eth0");
        assert_eq!(net.ifreq(SIOCGIFTXQLEN, unix, false, &mut b), Ok(true));
        assert_eq!(u32_at(&b, 16), 1000);
        assert_eq!(net.ifreq(SIOCGIFSLAVE, unix, false, &mut ifr("eth0")), Err(libc::EINVAL));
        // A change: EPERM without CAP_NET_ADMIN, else not modelled; never the host.
        for cmd in [SIOCSIFFLAGS, 0x8922, 0x8924, 0x89f0] {
            assert_eq!(net.ifreq(cmd, unix, false, &mut ifr("eth0")), Err(libc::EPERM));
            assert_eq!(net.ifreq(cmd, unix, true, &mut ifr("eth0")), Err(libc::EOPNOTSUPP));
            assert_eq!(net.ifreq(cmd, unix, true, &mut ifr("wlan0")), Err(libc::ENODEV));
        }
        // Wireless: no such device, or not a wireless one.
        assert_eq!(net.ifreq(0x8b01, unix, false, &mut ifr("wlan0")), Err(libc::ENODEV));
        assert_eq!(net.ifreq(0x8b01, unix, false, &mut ifr("eth0")), Err(libc::EOPNOTSUPP));
        // SIOCGIFADDR is inet_ioctl's: dev_ioctl does not know it.
        assert_eq!(net.ifreq(SIOCGIFADDR, unix, false, &mut ifr("eth0")), Err(libc::ENOTTY));
        assert_eq!(net.ifreq(SIOCGIFADDR, INET6 as u16, false, &mut ifr("eth0")), Err(libc::ENOTTY));
    }

    #[test]
    fn ifreq_devinet_and_ifconf() {
        let net = Net::new();
        let inet = INET as u16;
        for (cmd, want) in [
            (SIOCGIFADDR, [10, 0, 2, 15]),
            (SIOCGIFNETMASK, [255, 0, 0, 0]),
            (SIOCGIFBRDADDR, [10, 255, 255, 255]),
            (SIOCGIFDSTADDR, [10, 0, 2, 15]),
        ] {
            let mut b = ifr("eth0");
            assert_eq!(net.ifreq(cmd, inet, false, &mut b), Ok(true));
            assert_eq!(u16_at(&b, 16), INET as u16);
            assert_eq!(&b[20..24], &want);
        }
        let mut b = ifr("lo");
        assert_eq!(net.ifreq(SIOCGIFADDR, inet, false, &mut b), Ok(true));
        assert_eq!(&b[20..24], &[127, 0, 0, 1]);
        assert_eq!(net.ifreq(SIOCGIFADDR, inet, false, &mut ifr("eth0:1")), Err(libc::EADDRNOTAVAIL));
        assert_eq!(net.ifreq(SIOCGIFADDR, inet, false, &mut ifr("wlan0")), Err(libc::ENODEV));
        assert_eq!(net.ifreq(SIOCSIFADDR, inet, false, &mut ifr("eth0")), Err(libc::EPERM));
        assert_eq!(net.ifreq(SIOCADDRT, inet, true, &mut ifr("eth0")), Err(libc::EOPNOTSUPP));
        // The flags of an AF_INET socket are still dev_ioctl's.
        let mut b = ifr("eth0");
        assert_eq!(net.ifreq(SIOCGIFINDEX, inet, false, &mut b), Ok(true));
        assert_eq!(u32_at(&b, 16), 2);
        let all = net.ifconf();
        assert_eq!(all.len(), 2);
        assert_eq!(&all[0][..3], b"lo\0");
        assert_eq!(&all[0][20..24], &[127, 0, 0, 1]);
        assert_eq!(&all[1][..5], b"eth0\0");
        assert_eq!(u16_at(&all[1], 16), INET as u16);
        assert_eq!(&all[1][20..24], &[10, 0, 2, 15]);
    }

    fn rule(family: u8, action: u8, priority: u32, table: u32, mark: Option<(u32, u32)>, iif: Option<&[u8]>) -> Vec<u8> {
        let mut b = vec![family, 0, 0, 0, 0, 0, 0, action, 0, 0, 0, 0];
        a32(&mut b, FRA_PRIORITY, priority);
        if table != 0 {
            a32(&mut b, FRA_TABLE, table);
        }
        if let Some((mark, mask)) = mark {
            a32(&mut b, FRA_FWMARK, mark);
            a32(&mut b, FRA_FWMASK, mask);
        }
        if let Some(name) = iif {
            attr(&mut b, FRA_IIFNAME, name);
        }
        b
    }

    /// M7-03: RTM_GETROUTE walks the rules, as the kernel's fib_rules_lookup does. With
    /// netd's boot rules and no default network, an unmarked lookup ends at 32000
    /// unreachable (ENETUNREACH, M7-01's Netlink Monitor); networkSetDefault's 31000 rule
    /// sends it to the network's table.
    #[test]
    fn getroute_follows_netd_rules() {
        let mut net = Net::new();
        let lookup = |mark: Option<u32>| {
            let mut b = route_payload(INET, 0, &[23, 219, 91, 27], 32, 0);
            if let Some(mark) = mark {
                a32(&mut b, RTA_MARK, mark);
            }
            request(GETROUTE, 0, &b)
        };
        // Netd deletes main and default and adds its own, ending in unreachable.
        for (priority, table) in [(32766, MAIN), (32767, 253)] {
            error(&send(&mut net, &request(DELRULE, ACK, &rule(INET, 1, priority, table, None, None))), 0);
        }
        for (priority, table, mark) in [(18000, 99, (0, 0x10000)), (19000, 98, (0, 0x10000)), (20000, 97, (0, 0x10000))] {
            error(&send(&mut net, &request(NEWRULE, CREATE | ACK, &rule(INET, 1, priority, table, Some(mark), None))), 0);
        }
        error(&send(&mut net, &request(NEWRULE, CREATE | ACK, &rule(INET, FR_ACT_UNREACHABLE, 32000, 0, None, None))), 0);
        error(&send(&mut net, &lookup(None)), libc::ENETUNREACH);
        // networkAddInterface / networkAddRoute / networkSetDefault for netId 100 on eth0.
        let mut b = route_payload(INET, 1002, &[0, 0, 0, 0], 0, 2);
        attr(&mut b, RTA_GATEWAY, &[10, 0, 2, 2]);
        error(&send(&mut net, &request(NEWROUTE, CREATE | EXCL | ACK, &b)), 0);
        error(&send(&mut net, &request(NEWRULE, CREATE | ACK, &rule(INET, 1, 16000, 1002, Some((0x10064, 0x1ffff)), Some(b"lo\0")))), 0);
        error(&send(&mut net, &lookup(None)), libc::ENETUNREACH);
        // The network's own mark finds its table.
        let out = send(&mut net, &lookup(Some(0x10064)));
        assert_eq!(u32_at(&attributes(&out[0], 12)[&RTA_TABLE], 0), 1002);
        error(&send(&mut net, &request(NEWRULE, CREATE | ACK, &rule(INET, 1, 31000, 1002, Some((0, 0xffff)), Some(b"lo\0")))), 0);
        let out = send(&mut net, &lookup(None));
        assert_eq!(out.len(), 1);
        let attrs = attributes(&out[0], 12);
        assert_eq!(u32_at(&attrs[&RTA_TABLE], 0), 1002);
        assert_eq!(u32_at(&attrs[&RTA_OIF], 0), 2);
        assert_eq!(attrs[&RTA_GATEWAY], vec![10, 0, 2, 2]);
        assert_eq!(attrs[&RTA_PREFSRC], vec![10, 0, 2, 15]);
        // A mark the default network's rule does not take still ends at unreachable.
        error(&send(&mut net, &lookup(Some(0x5))), libc::ENETUNREACH);
        // An input lookup from eth0 does not match "iif lo".
        let mut b = route_payload(INET, 0, &[23, 219, 91, 27], 32, 0);
        a32(&mut b, RTA_IIF, 2);
        error(&send(&mut net, &request(GETROUTE, 0, &b)), libc::ENETUNREACH);
        // A rule naming a device that is not there matches nothing; prohibit is EACCES.
        error(&send(&mut net, &request(NEWRULE, CREATE | ACK, &rule(INET, FR_ACT_PROHIBIT, 100, 0, None, Some(b"wlan0\0")))), 0);
        assert_eq!(send(&mut net, &lookup(None)).len(), 1);
        error(&send(&mut net, &request(NEWRULE, CREATE | ACK, &rule(INET, FR_ACT_PROHIBIT, 101, 0, None, Some(b"lo\0")))), 0);
        error(&send(&mut net, &lookup(None)), libc::EACCES);
    }
}
