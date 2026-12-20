//! Pure 64-bit Linux 6.1 ip_tables.c, ip6_tables.c and x_tables.c sockopt state.
//! Initial rules follow net/netfilter/xt_repldata.h; layouts follow their UAPI
//! headers. Errnos are positive. One instance represents one network namespace.
//! No packet filtering/counting. Per-extension checkentry (except quota2) and
//! usersize zeroing of kernel-private tails, such as
//! xt_bpf's filter pointer, are not modelled. User extension headers are retained.

use crate::xtquota::{Counters, Nodes, Spec};

pub trait GuestMem {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), i32>;
    fn write(&self, addr: u64, data: &[u8]) -> Result<(), i32>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Ipv4,
    Ipv6,
}

pub const SO_SET_REPLACE: i32 = 64;
pub const SO_SET_ADD_COUNTERS: i32 = 65;
pub const SO_GET_INFO: i32 = 64;
pub const SO_GET_ENTRIES: i32 = 65;
// This module's shared API uses these optnames for both families.
pub const SO_GET_REVISION_MATCH: i32 = 66;
pub const SO_GET_REVISION_TARGET: i32 = 67;

const MAX_TABLE_SIZE: usize = 64 * 1024 * 1024;
const XT_MAX_TABLE_SIZE: usize = 512 * 1024 * 1024;
const REPLACE_SIZE: usize = 96;
const GET_ENTRIES_SIZE: usize = 40;
const EXT_HEADER: usize = 32;

impl Family {
    fn index(self) -> usize {
        match self {
            Self::Ipv4 => 0,
            Self::Ipv6 => 1,
        }
    }
    fn af(self) -> u8 {
        match self {
            Self::Ipv4 => 2,
            Self::Ipv6 => 10,
        }
    }
    fn layout(self) -> Layout {
        match self {
            Self::Ipv4 => Layout {
                ip_size: 84,
                entry_size: 112,
                offsets: 88,
                flags: 82,
                flag_mask: 3,
                invflags: 83,
            },
            Self::Ipv6 => Layout {
                ip_size: 136,
                entry_size: 168,
                offsets: 140,
                flags: 131,
                flag_mask: 7,
                invflags: 132,
            },
        }
    }
}

#[derive(Clone, Copy)]
struct Layout {
    ip_size: usize,
    entry_size: usize,
    offsets: usize,
    flags: usize,
    flag_mask: u8,
    invflags: usize,
}
impl Layout {
    fn comefrom(self) -> usize {
        self.offsets + 4
    }
    fn counters(self) -> usize {
        self.entry_size - 16
    }
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    off: usize,
    target: usize,
    next: usize,
}

struct Table {
    name: &'static str,
    valid_hooks: u32,
    hook_entry: [u32; 5],
    underflow: [u32; 5],
    blob: Vec<u8>,
    entries: Vec<Entry>,
    quotas: Vec<Spec>,
}

pub struct Xtables {
    tables: [Vec<Table>; 2],
    quotas: Counters,
}

impl Xtables {
    pub fn new() -> Xtables {
        let mut tables = [Vec::new(), Vec::new()];
        // iptable_{filter,mangle,nat,raw,security}.c / ip6table_*.c link order.
        for fam in [Family::Ipv4, Family::Ipv6] {
            let registrations: &[(&str, u32)] = if fam == Family::Ipv4 {
                &[
                    ("filter", 14),
                    ("mangle", 31),
                    ("nat", 27),
                    ("raw", 9),
                    ("security", 14),
                ]
            } else {
                &[("filter", 14), ("mangle", 31), ("raw", 9)]
            };
            for &(name, hooks) in registrations {
                let mut header = [0; REPLACE_SIZE];
                put32(&mut header, 32, hooks);
                let mut blob = Vec::new();
                for h in 0..5 {
                    if hooks & (1 << h) != 0 {
                        put32(&mut header, 44 + 4 * h, blob.len() as u32);
                        put32(&mut header, 64 + 4 * h, blob.len() as u32);
                        blob.extend(standard_entry(fam, -2)); // -NF_ACCEPT - 1
                    }
                }
                blob.extend(error_entry(fam, b"ERROR"));
                put32(&mut header, 36, hooks.count_ones() + 1);
                put32(&mut header, 40, blob.len() as u32);
                tables[fam.index()].push(
                    translate_table(fam, name, &header, blob).expect("xt_repldata initial table"),
                );
            }
        }
        Xtables {
            tables,
            quotas: Counters::default(),
        }
    }

    /// getsockopt after the CAP check; optlen is the value read from *optlen. Ok = syscall return value.
    pub fn get(
        &self,
        fam: Family,
        optname: i32,
        optval: u64,
        optlen: u32,
        mem: &dyn GuestMem,
    ) -> Result<i32, i32> {
        match optname {
            SO_GET_INFO => {
                if optlen != 84 {
                    return Err(libc::EINVAL);
                }
                let mut name = [0; 32];
                mem.read(optval, &mut name)?;
                name[31] = 0;
                let t = self.find(fam, cstr(&name))?;
                let mut info = [0; 84];
                info[..t.name.len()].copy_from_slice(t.name.as_bytes());
                put32(&mut info, 32, t.valid_hooks);
                for h in 0..5 {
                    put32(&mut info, 36 + 4 * h, t.hook_entry[h]);
                    put32(&mut info, 56 + 4 * h, t.underflow[h]);
                }
                put32(&mut info, 76, t.entries.len() as u32);
                put32(&mut info, 80, t.blob.len() as u32);
                mem.write(optval, &info)?;
                Ok(0)
            }
            SO_GET_ENTRIES => {
                if optlen < GET_ENTRIES_SIZE as u32 {
                    return Err(libc::EINVAL);
                }
                let mut get = [0; GET_ENTRIES_SIZE];
                mem.read(optval, &mut get)?;
                let size = u32_at(&get, 32) as u64;
                if optlen as u64 != GET_ENTRIES_SIZE as u64 + size {
                    return Err(libc::EINVAL);
                }
                get[31] = 0;
                let t = self.find(fam, cstr(&get[..32]))?;
                if size != t.blob.len() as u64 {
                    return Err(libc::EAGAIN);
                }
                mem.write(address(optval, GET_ENTRIES_SIZE)?, &t.blob)?;
                Ok(0)
            }
            SO_GET_REVISION_MATCH | SO_GET_REVISION_TARGET => {
                if optlen != 30 {
                    return Err(libc::EINVAL);
                }
                let mut rev = [0; 30];
                mem.read(optval, &mut rev)?;
                rev[28] = 0;
                find_revision(
                    fam,
                    cstr(&rev[..29]),
                    rev[29],
                    optname == SO_GET_REVISION_TARGET,
                )
            }
            _ => Err(libc::EINVAL),
        }
    }

    /// setsockopt after the CAP check.
    pub fn set(
        &mut self,
        fam: Family,
        optname: i32,
        optval: u64,
        optlen: u32,
        mem: &dyn GuestMem,
    ) -> Result<(), i32> {
        self.set_with_nodes(fam, optname, optval, optlen, mem, &())
    }

    pub fn set_with_nodes(
        &mut self,
        fam: Family,
        optname: i32,
        optval: u64,
        optlen: u32,
        mem: &dyn GuestMem,
        nodes: &dyn Nodes,
    ) -> Result<(), i32> {
        match optname {
            SO_SET_REPLACE => self.replace(fam, optval, optlen, mem, nodes),
            SO_SET_ADD_COUNTERS => self.add_counters(fam, optval, optlen, mem),
            _ => Err(libc::EINVAL),
        }
    }

    /// /proc/net/ip_tables_names order (registration order), for diagnostics.
    pub fn table_names(&self, fam: Family) -> Vec<String> {
        self.tables[fam.index()]
            .iter()
            .map(|t| t.name.to_owned())
            .collect()
    }

    fn find(&self, fam: Family, name: &[u8]) -> Result<&Table, i32> {
        self.tables[fam.index()]
            .iter()
            .find(|t| t.name.as_bytes() == name)
            .ok_or(libc::ENOENT)
    }

    fn replace(
        &mut self,
        fam: Family,
        addr: u64,
        len: u32,
        mem: &dyn GuestMem,
        nodes: &dyn Nodes,
    ) -> Result<(), i32> {
        if len < REPLACE_SIZE as u32 {
            return Err(libc::EINVAL);
        }
        let mut header = [0; REPLACE_SIZE];
        mem.read(addr, &mut header)?;
        let count = u32_at(&header, 84) as usize;
        if count >= i32::MAX as usize / 16 {
            return Err(libc::ENOMEM);
        }
        if count == 0 {
            return Err(libc::EINVAL);
        }
        let size = u32_at(&header, 40) as usize;
        if (len as u64) < size as u64 + REPLACE_SIZE as u64 {
            return Err(libc::EINVAL);
        }
        header[31] = 0;
        if size > MAX_TABLE_SIZE {
            return Err(libc::ENOMEM);
        }
        let mut blob = zeroed(size)?;
        mem.read(address(addr, REPLACE_SIZE)?, &mut blob)?;
        // translate_table precedes __do_replace's table lookup and counter check.
        let name = cstr(&header[..32]);
        let mut new = translate_table(fam, "", &header, blob)?;
        if count * 16 > XT_MAX_TABLE_SIZE {
            return Err(libc::ENOMEM);
        }
        let t = self.tables[fam.index()]
            .iter_mut()
            .find(|t| t.name.as_bytes() == name)
            .ok_or(libc::ENOENT)?;
        if new.valid_hooks != t.valid_hooks {
            return Err(libc::EINVAL);
        }
        if count != t.entries.len() {
            return Err(libc::EAGAIN);
        }
        let mut counters = zeroed(count * 16)?;
        let layout = fam.layout();
        for (i, e) in t.entries.iter().enumerate() {
            counters[i * 16..i * 16 + 16].copy_from_slice(
                &t.blob[e.off + layout.counters()..e.off + layout.counters() + 16],
            );
        }
        new.name = t.name;
        // Acquire all new references before destroying old ones. A failed acquisition
        // rolls back its new nodes; no fallible work remains after this point.
        self.quotas.replace(&t.quotas, &new.quotas, nodes)?;
        *t = new;
        // The kernel has already installed the new table; this fault is ignored.
        let _ = mem.write(u64_at(&header, 88), &counters);
        Ok(())
    }

    fn add_counters(
        &mut self,
        fam: Family,
        addr: u64,
        len: u32,
        mem: &dyn GuestMem,
    ) -> Result<(), i32> {
        // xt_copy_counters: sizeof(xt_counters_info) includes four padding bytes.
        if len <= 40 {
            return Err(libc::EINVAL);
        }
        let mut info = [0; 40];
        mem.read(addr, &mut info)?;
        info[31] = 0;
        let count = u32_at(&info, 32) as usize;
        if count as u64 * 16 != len as u64 - 40 {
            return Err(libc::EINVAL);
        }
        let mut counters = zeroed(len as usize - 40)?;
        mem.read(address(addr, 40)?, &mut counters)?;
        let t = self.tables[fam.index()]
            .iter_mut()
            .find(|t| t.name.as_bytes() == cstr(&info[..32]))
            .ok_or(libc::ENOENT)?;
        if count != t.entries.len() {
            return Err(libc::EINVAL);
        }
        for (i, e) in t.entries.iter().enumerate() {
            for field in [0, 8] {
                let off = e.off + fam.layout().counters() + field;
                let value = u64_at(&t.blob, off).wrapping_add(u64_at(&counters, i * 16 + field));
                put64(&mut t.blob, off, value);
            }
        }
        Ok(())
    }
}

fn translate_table(
    fam: Family,
    name: &'static str,
    header: &[u8],
    mut blob: Vec<u8>,
) -> Result<Table, i32> {
    let l = fam.layout();
    let count = u32_at(header, 36) as usize;
    if count > XT_MAX_TABLE_SIZE / 4 {
        return Err(libc::ENOMEM);
    }
    let hooks = u32_at(header, 32);
    let mut hook_entry = [u32::MAX; 5];
    let mut underflow = [u32::MAX; 5];
    let mut entries = Vec::new();
    let mut off = 0;
    while off < blob.len() {
        // check_entry_size_and_hooks, ip[6]_checkentry, xt_check_entry_offsets.
        if off % 8 != 0 || off + l.entry_size >= blob.len() {
            return Err(libc::EINVAL);
        }
        let next = u16_at(&blob, off + l.offsets + 2) as usize;
        let target = u16_at(&blob, off + l.offsets) as usize;
        if off + next > blob.len() || next < l.entry_size + EXT_HEADER {
            return Err(libc::EINVAL);
        }
        if blob[off + l.flags] & !l.flag_mask != 0 || blob[off + l.invflags] & !0x7f != 0 {
            return Err(libc::EINVAL);
        }
        if target < l.entry_size || target + EXT_HEADER > next {
            return Err(libc::EINVAL);
        }
        let t = off + target;
        let tsize = u16_at(&blob, t) as usize;
        if tsize < EXT_HEADER || target + tsize > next {
            return Err(libc::EINVAL);
        }
        let tname = cstr(&blob[t + 2..t + 31]);
        if tname.is_empty() {
            if align(target + 40) != next {
                return Err(libc::EINVAL);
            }
            let verdict = i32_at(&blob, t + EXT_HEADER);
            if !(verdict > 0 || [-1, -2, -4, -5].contains(&verdict)) {
                return Err(libc::EINVAL);
            }
        } else if tname == b"ERROR" && (tsize != 64 || !blob[t + 32..t + 62].contains(&0)) {
            return Err(libc::EINVAL);
        }
        let mut m = off + l.entry_size;
        while m < t {
            if m % 8 != 0 || t - m < EXT_HEADER {
                return Err(libc::EINVAL);
            }
            let size = u16_at(&blob, m) as usize;
            if size < EXT_HEADER || size > t - m {
                return Err(libc::EINVAL);
            }
            m += size;
        }
        let e = Entry {
            off,
            target: t,
            next,
        };
        for h in 0..5 {
            if hooks & (1 << h) == 0 {
                continue;
            }
            if off as u32 == u32_at(header, 44 + h * 4) {
                hook_entry[h] = off as u32;
            }
            if off as u32 == u32_at(header, 64 + h * 4) {
                if !unconditional(l, &blob, e)
                    || !tname.is_empty()
                    || ![-1, -2].contains(&i32_at(&blob, t + 32))
                {
                    return Err(libc::EINVAL);
                }
                underflow[h] = off as u32;
            }
        }
        put32(&mut blob, off + l.comefrom(), 0);
        blob[off + l.counters()..off + l.counters() + 16].fill(0);
        entries.push(e);
        off += next;
    }
    if entries.len() != count {
        return Err(libc::EINVAL);
    }
    // xt_check_table_hooks: valid hook and policy offsets are strictly ordered.
    let mut previous = None;
    for h in 0..5 {
        if hooks & (1 << h) == 0 {
            continue;
        }
        if hook_entry[h] == u32::MAX || underflow[h] == u32::MAX {
            return Err(libc::EINVAL);
        }
        if let Some((entry, policy)) = previous {
            if entry >= hook_entry[h] || policy >= underflow[h] {
                return Err(libc::EINVAL);
            }
        }
        previous = Some((hook_entry[h], underflow[h]));
    }
    mark_source_chains(l, hooks, &hook_entry, &entries, &mut blob)?;
    // find_check_entry: look up matches in order, then the target. Only quota2's
    // checkentry is modelled; other payloads may have any aligned size.
    let mut quotas = Vec::new();
    for e in &entries {
        let mut m = e.off + l.entry_size;
        while m < e.target {
            find_extension(fam, &blob[m + 2..m + 31], blob[m + 31], false)?;
            let size = u16_at(&blob, m) as usize;
            if size % 8 != 0 {
                return Err(libc::EINVAL);
            }
            if cstr(&blob[m + 2..m + 31]) == b"quota2" {
                if size != EXT_HEADER + 32 || blob[m + EXT_HEADER + 15] & !0x0f != 0 {
                    return Err(libc::EINVAL);
                }
                blob[m + EXT_HEADER + 14] = 0;
                quotas.push(Spec {
                    name: cstr(&blob[m + EXT_HEADER..m + EXT_HEADER + 15]).to_vec(),
                    quota: u64_at(&blob, m + EXT_HEADER + 16),
                });
            }
            m += size;
        }
        let t = e.target;
        find_extension(fam, &blob[t + 2..t + 31], blob[t + 31], true)?;
        let size = u16_at(&blob, t) as usize;
        let name = cstr(&blob[t + 2..t + 31]);
        if size % 8 != 0 || (name.is_empty() && size != 40) || (name == b"ERROR" && size != 64) {
            return Err(libc::EINVAL);
        }
    }
    Ok(Table {
        name,
        valid_hooks: hooks,
        hook_entry,
        underflow,
        blob,
        entries,
        quotas,
    })
}

fn unconditional(l: Layout, blob: &[u8], e: Entry) -> bool {
    e.target == e.off + l.entry_size && blob[e.off..e.off + l.ip_size].iter().all(|&b| b == 0)
}

fn mark_source_chains(
    l: Layout,
    hooks: u32,
    hook_entry: &[u32; 5],
    entries: &[Entry],
    blob: &mut [u8],
) -> Result<(), i32> {
    // Same iterative backtracking as ip[6]_tables.c. Separate back pointers
    // replace the kernel's temporary use of pcnt; all counters remain zero.
    let mut back = vec![0; entries.len()];
    let index = |off: usize| {
        entries
            .binary_search_by_key(&off, |e| e.off)
            .map_err(|_| libc::EINVAL)
    };
    'hooks: for h in 0..5 {
        if hooks & (1 << h) == 0 {
            continue;
        }
        let mut pos = index(hook_entry[h] as usize)?;
        back[pos] = pos;
        loop {
            let e = entries[pos];
            let come = u32_at(blob, e.off + l.comefrom());
            let visited = come & (1 << h) != 0;
            if come & (1 << 5) != 0 {
                return Err(libc::ELOOP);
            }
            put32(blob, e.off + l.comefrom(), come | (1 << h) | (1 << 5));
            let standard = blob[e.target + 2] == 0;
            if (unconditional(l, blob, e) && standard && i32_at(blob, e.target + 32) < 0) || visited
            {
                loop {
                    let e = entries[pos];
                    let come = u32_at(blob, e.off + l.comefrom());
                    put32(blob, e.off + l.comefrom(), come ^ (1 << 5));
                    let old = pos;
                    pos = back[pos];
                    back[old] = 0;
                    if pos == old {
                        continue 'hooks;
                    }
                    if entries[old].off != entries[pos].off + entries[pos].next {
                        let next = entries[pos].off + entries[pos].next;
                        if next >= blob.len() {
                            return Err(libc::ELOOP);
                        }
                        let next = index(next)?;
                        back[next] = pos;
                        pos = next;
                        break;
                    }
                }
            } else {
                let next = if standard && i32_at(blob, e.target + 32) >= 0 {
                    // The public model reports malformed jump offsets as EINVAL.
                    index(i32_at(blob, e.target + 32) as usize)?
                } else {
                    let next = e.off + e.next;
                    if next >= blob.len() {
                        return Err(libc::ELOOP);
                    }
                    index(next)?
                };
                back[next] = pos;
                pos = next;
            }
        }
    }
    Ok(())
}

fn standard_entry(fam: Family, verdict: i32) -> Vec<u8> {
    let l = fam.layout();
    let mut entry = vec![0; l.entry_size + 40];
    put16(&mut entry, l.offsets, l.entry_size as u16);
    put16(&mut entry, l.offsets + 2, (l.entry_size + 40) as u16);
    put16(&mut entry, l.entry_size, 40);
    put32(&mut entry, l.entry_size + 32, verdict as u32);
    entry
}

fn error_entry(fam: Family, name: &[u8]) -> Vec<u8> {
    let l = fam.layout();
    let mut entry = vec![0; l.entry_size + 64];
    put16(&mut entry, l.offsets, l.entry_size as u16);
    put16(&mut entry, l.offsets + 2, (l.entry_size + 64) as u16);
    put16(&mut entry, l.entry_size, 64);
    entry[l.entry_size + 2..l.entry_size + 7].copy_from_slice(b"ERROR");
    entry[l.entry_size + 32..l.entry_size + 32 + name.len()].copy_from_slice(name);
    entry
}

fn address(base: u64, off: usize) -> Result<u64, i32> {
    base.checked_add(off as u64).ok_or(libc::EFAULT)
}
fn zeroed(size: usize) -> Result<Vec<u8>, i32> {
    let mut v = Vec::new();
    v.try_reserve_exact(size).map_err(|_| libc::ENOMEM)?;
    v.resize(size, 0);
    Ok(v)
}
fn align(size: usize) -> usize {
    (size + 7) & !7
}
fn cstr(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len())]
}
fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn i32_at(b: &[u8], o: usize) -> i32 {
    u32_at(b, o) as i32
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

fn find_extension(fam: Family, name: &[u8], rev: u8, target: bool) -> Result<(), i32> {
    if !name.contains(&0) {
        return Err(libc::EINVAL);
    }
    let name = cstr(name);
    let registry = if target { TARGETS } else { MATCHES };
    // xt_find_{match,target} discard a family-list revision error when falling
    // back to UNSPEC. Only the UNSPEC list determines the eventual error.
    for af in [fam.af(), 0] {
        if registry
            .iter()
            .any(|&(f, n, r)| f == af && n.as_bytes() == name && r == rev)
        {
            return Ok(());
        }
    }
    if registry
        .iter()
        .any(|&(f, n, _)| f == 0 && n.as_bytes() == name)
    {
        Err(libc::EPROTOTYPE)
    } else {
        Err(libc::ENOENT)
    }
}

fn find_revision(fam: Family, name: &[u8], rev: u8, target: bool) -> Result<i32, i32> {
    let registry = if target { TARGETS } else { MATCHES };
    let mut best = None;
    for af in [fam.af(), 0] {
        let mut have = false;
        for &(f, n, r) in registry {
            if f == af && n.as_bytes() == name {
                best = Some(best.map_or(r, |b: u8| b.max(r)));
                have |= r == rev;
            }
        }
        if have {
            return Ok(best.unwrap() as i32);
        }
    }
    Err(if best.is_some() {
        libc::EPROTONOSUPPORT
    } else {
        libc::ENOENT
    })
}

// gki_defconfig =y registrations, including Kconfig-selected hidden symbols.
// NFPROTO_UNSPEC=0, IPV4=2, IPV6=10. Modules are unavailable.
const MATCHES: &[(u8, &str, u8)] = &[
    (2, "tcp", 0),        // net/netfilter/xt_tcpudp.c
    (10, "tcp", 0),       // net/netfilter/xt_tcpudp.c
    (2, "udp", 0),        // net/netfilter/xt_tcpudp.c
    (10, "udp", 0),       // net/netfilter/xt_tcpudp.c
    (2, "udplite", 0),    // net/netfilter/xt_tcpudp.c
    (10, "udplite", 0),   // net/netfilter/xt_tcpudp.c
    (0, "mark", 1),       // net/netfilter/xt_mark.c
    (0, "connmark", 1),   // net/netfilter/xt_connmark.c
    (0, "bpf", 0),        // net/netfilter/xt_bpf.c
    (0, "bpf", 1),        // net/netfilter/xt_bpf.c
    (0, "comment", 0),    // net/netfilter/xt_comment.c
    (0, "connbytes", 0),  // net/netfilter/xt_connbytes.c
    (2, "connlimit", 1),  // net/netfilter/xt_connlimit.c
    (10, "connlimit", 1), // net/netfilter/xt_connlimit.c
    (0, "conntrack", 1),  // net/netfilter/xt_conntrack.c
    (0, "conntrack", 2),  // net/netfilter/xt_conntrack.c
    (0, "conntrack", 3),  // net/netfilter/xt_conntrack.c
    (2, "dscp", 0),       // net/netfilter/xt_dscp.c
    (10, "dscp", 0),      // net/netfilter/xt_dscp.c
    (2, "tos", 1),        // net/netfilter/xt_dscp.c
    (10, "tos", 1),       // net/netfilter/xt_dscp.c
    (2, "ecn", 0),        // net/netfilter/xt_ecn.c
    (10, "ecn", 0),       // net/netfilter/xt_ecn.c
    (2, "esp", 0),        // net/netfilter/xt_esp.c
    (10, "esp", 0),       // net/netfilter/xt_esp.c
    (2, "hashlimit", 1),  // net/netfilter/xt_hashlimit.c
    (2, "hashlimit", 2),  // net/netfilter/xt_hashlimit.c
    (2, "hashlimit", 3),  // net/netfilter/xt_hashlimit.c
    (10, "hashlimit", 1), // net/netfilter/xt_hashlimit.c
    (10, "hashlimit", 2), // net/netfilter/xt_hashlimit.c
    (10, "hashlimit", 3), // net/netfilter/xt_hashlimit.c
    (0, "helper", 0),     // net/netfilter/xt_helper.c
    (2, "ttl", 0),        // net/netfilter/xt_hl.c
    (10, "hl", 0),        // net/netfilter/xt_hl.c
    (2, "iprange", 1),    // net/netfilter/xt_iprange.c
    (10, "iprange", 1),   // net/netfilter/xt_iprange.c
    (2, "l2tp", 0),       // net/netfilter/xt_l2tp.c
    (10, "l2tp", 0),      // net/netfilter/xt_l2tp.c
    (2, "length", 0),     // net/netfilter/xt_length.c
    (10, "length", 0),    // net/netfilter/xt_length.c
    (0, "limit", 0),      // net/netfilter/xt_limit.c
    (2, "mac", 0),        // net/netfilter/xt_mac.c
    (10, "mac", 0),       // net/netfilter/xt_mac.c
    (2, "multiport", 1),  // net/netfilter/xt_multiport.c
    (10, "multiport", 1), // net/netfilter/xt_multiport.c
    (2, "owner", 1),      // net/netfilter/xt_owner.c
    (10, "owner", 1),     // net/netfilter/xt_owner.c
    (0, "pkttype", 0),    // net/netfilter/xt_pkttype.c
    (2, "policy", 0),     // net/netfilter/xt_policy.c
    (10, "policy", 0),    // net/netfilter/xt_policy.c
    (0, "quota", 0),      // net/netfilter/xt_quota.c
    (2, "quota2", 3),     // net/netfilter/xt_quota2.c
    (10, "quota2", 3),    // net/netfilter/xt_quota2.c
    (2, "socket", 0),     // net/netfilter/xt_socket.c
    (2, "socket", 1),     // net/netfilter/xt_socket.c
    (10, "socket", 1),    // net/netfilter/xt_socket.c
    (2, "socket", 2),     // net/netfilter/xt_socket.c
    (10, "socket", 2),    // net/netfilter/xt_socket.c
    (2, "socket", 3),     // net/netfilter/xt_socket.c
    (10, "socket", 3),    // net/netfilter/xt_socket.c
    (0, "state", 0),      // net/netfilter/xt_state.c
    (0, "statistic", 0),  // net/netfilter/xt_statistic.c
    (0, "string", 1),     // net/netfilter/xt_string.c
    (0, "time", 0),       // net/netfilter/xt_time.c
    (0, "u32", 0),        // net/netfilter/xt_u32.c
    (2, "icmp", 0),       // net/ipv4/netfilter/ip_tables.c
    (10, "icmp6", 0),     // net/ipv6/netfilter/ip6_tables.c
    (10, "rpfilter", 0),  // net/ipv6/netfilter/ip6t_rpfilter.c
];
const TARGETS: &[(u8, &str, u8)] = &[
    (2, "MARK", 2),         // net/netfilter/xt_mark.c
    (10, "MARK", 2),        // net/netfilter/xt_mark.c
    (2, "CONNMARK", 1),     // net/netfilter/xt_connmark.c
    (2, "CONNMARK", 2),     // net/netfilter/xt_connmark.c
    (10, "CONNMARK", 1),    // net/netfilter/xt_connmark.c
    (10, "CONNMARK", 2),    // net/netfilter/xt_connmark.c
    (2, "SNAT", 0),         // net/netfilter/xt_nat.c
    (2, "DNAT", 0),         // net/netfilter/xt_nat.c
    (0, "SNAT", 1),         // net/netfilter/xt_nat.c
    (0, "DNAT", 1),         // net/netfilter/xt_nat.c
    (0, "SNAT", 2),         // net/netfilter/xt_nat.c
    (0, "DNAT", 2),         // net/netfilter/xt_nat.c
    (2, "CLASSIFY", 0),     // net/netfilter/xt_CLASSIFY.c
    (10, "CLASSIFY", 0),    // net/netfilter/xt_CLASSIFY.c
    (2, "CONNSECMARK", 0),  // net/netfilter/xt_CONNSECMARK.c
    (10, "CONNSECMARK", 0), // net/netfilter/xt_CONNSECMARK.c
    (2, "NOTRACK", 0),      // net/netfilter/xt_CT.c
    (2, "CT", 0),           // net/netfilter/xt_CT.c
    (2, "CT", 1),           // net/netfilter/xt_CT.c
    (2, "CT", 2),           // net/netfilter/xt_CT.c
    (10, "NOTRACK", 0),     // net/netfilter/xt_CT.c
    (10, "CT", 0),          // net/netfilter/xt_CT.c
    (10, "CT", 1),          // net/netfilter/xt_CT.c
    (10, "CT", 2),          // net/netfilter/xt_CT.c
    (2, "DSCP", 0),         // net/netfilter/xt_DSCP.c
    (10, "DSCP", 0),        // net/netfilter/xt_DSCP.c
    (2, "TOS", 1),          // net/netfilter/xt_DSCP.c
    (10, "TOS", 1),         // net/netfilter/xt_DSCP.c
    (10, "NETMAP", 0),      // net/netfilter/xt_NETMAP.c
    (2, "NETMAP", 0),       // net/netfilter/xt_NETMAP.c
    (2, "NFLOG", 0),        // net/netfilter/xt_NFLOG.c
    (10, "NFLOG", 0),       // net/netfilter/xt_NFLOG.c
    (0, "NFQUEUE", 0),      // net/netfilter/xt_NFQUEUE.c
    (0, "NFQUEUE", 1),      // net/netfilter/xt_NFQUEUE.c
    (0, "NFQUEUE", 2),      // net/netfilter/xt_NFQUEUE.c
    (0, "NFQUEUE", 3),      // net/netfilter/xt_NFQUEUE.c
    (10, "REDIRECT", 0),    // net/netfilter/xt_REDIRECT.c
    (2, "REDIRECT", 0),     // net/netfilter/xt_REDIRECT.c
    (10, "MASQUERADE", 0),  // net/netfilter/xt_MASQUERADE.c
    (2, "MASQUERADE", 0),   // net/netfilter/xt_MASQUERADE.c
    (2, "SECMARK", 0),      // net/netfilter/xt_SECMARK.c
    (2, "SECMARK", 1),      // net/netfilter/xt_SECMARK.c
    (10, "SECMARK", 0),     // net/netfilter/xt_SECMARK.c
    (10, "SECMARK", 1),     // net/netfilter/xt_SECMARK.c
    (2, "TPROXY", 0),       // net/netfilter/xt_TPROXY.c
    (2, "TPROXY", 1),       // net/netfilter/xt_TPROXY.c
    (10, "TPROXY", 1),      // net/netfilter/xt_TPROXY.c
    (2, "TCPMSS", 0),       // net/netfilter/xt_TCPMSS.c
    (10, "TCPMSS", 0),      // net/netfilter/xt_TCPMSS.c
    (2, "TEE", 1),          // net/netfilter/xt_TEE.c
    (10, "TEE", 1),         // net/netfilter/xt_TEE.c
    (2, "TRACE", 0),        // net/netfilter/xt_TRACE.c
    (10, "TRACE", 0),       // net/netfilter/xt_TRACE.c
    (2, "IDLETIMER", 0),    // net/netfilter/xt_IDLETIMER.c
    (2, "IDLETIMER", 1),    // net/netfilter/xt_IDLETIMER.c
    (10, "IDLETIMER", 0),   // net/netfilter/xt_IDLETIMER.c
    (10, "IDLETIMER", 1),   // net/netfilter/xt_IDLETIMER.c
    (2, "", 0),             // net/ipv4/netfilter/ip_tables.c
    (2, "ERROR", 0),        // net/ipv4/netfilter/ip_tables.c
    (2, "REJECT", 0),       // net/ipv4/netfilter/ipt_REJECT.c
    (10, "", 0),            // net/ipv6/netfilter/ip6_tables.c
    (10, "ERROR", 0),       // net/ipv6/netfilter/ip6_tables.c
    (10, "REJECT", 0),      // net/ipv6/netfilter/ip6t_REJECT.c
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const BASE: u64 = 0x1000;
    const OLD_COUNTERS: u64 = BASE + 0x10000;

    struct Memory(RefCell<Vec<u8>>);
    impl Memory {
        fn new() -> Self {
            Self(RefCell::new(vec![0; 0x20000]))
        }
        fn put(&self, data: &[u8]) {
            self.write(BASE, data).unwrap();
        }
        fn bytes(&self, addr: u64, size: usize) -> Vec<u8> {
            let mut bytes = vec![0; size];
            self.read(addr, &mut bytes).unwrap();
            bytes
        }
        fn range(&self, addr: u64, size: usize) -> Result<std::ops::Range<usize>, i32> {
            let start = addr.checked_sub(BASE).ok_or(libc::EFAULT)?;
            let end = start.checked_add(size as u64).ok_or(libc::EFAULT)?;
            if end > self.0.borrow().len() as u64 {
                return Err(libc::EFAULT);
            }
            Ok(start as usize..end as usize)
        }
    }
    impl GuestMem for Memory {
        fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), i32> {
            let range = self.range(addr, buf.len())?;
            buf.copy_from_slice(&self.0.borrow()[range]);
            Ok(())
        }
        fn write(&self, addr: u64, data: &[u8]) -> Result<(), i32> {
            let range = self.range(addr, data.len())?;
            self.0.borrow_mut()[range].copy_from_slice(data);
            Ok(())
        }
    }

    fn info(x: &Xtables, fam: Family, mem: &Memory, name: &str) -> Vec<u8> {
        let mut request = [0; 84];
        request[..name.len()].copy_from_slice(name.as_bytes());
        mem.put(&request);
        assert_eq!(x.get(fam, SO_GET_INFO, BASE, 84, mem), Ok(0));
        mem.bytes(BASE, 84)
    }

    fn read_table(x: &Xtables, fam: Family, mem: &Memory) -> (Vec<u8>, Vec<u8>) {
        let info = info(x, fam, mem, "filter");
        let size = u32_at(&info, 80) as usize;
        let mut request = [0; 40];
        request[..6].copy_from_slice(b"filter");
        put32(&mut request, 32, size as u32);
        mem.put(&request);
        assert_eq!(
            x.get(fam, SO_GET_ENTRIES, BASE, (40 + size) as u32, mem),
            Ok(0)
        );
        (info, mem.bytes(BASE + 40, size))
    }

    fn offsets(fam: Family, blob: &[u8]) -> Vec<usize> {
        let mut result = Vec::new();
        let mut off = 0;
        while off < blob.len() {
            result.push(off);
            off += u16_at(blob, off + fam.layout().offsets + 2) as usize;
        }
        assert_eq!(off, blob.len());
        result
    }

    fn packet(fam: Family, info: &[u8], blob: &[u8], counters: u32) -> Vec<u8> {
        let mut request = vec![0; 96];
        request[..32].copy_from_slice(&info[..32]);
        put32(&mut request, 32, u32_at(info, 32));
        put32(&mut request, 36, offsets(fam, blob).len() as u32);
        put32(&mut request, 40, blob.len() as u32);
        request[44..64].copy_from_slice(&info[36..56]);
        request[64..84].copy_from_slice(&info[56..76]);
        put32(&mut request, 84, counters);
        put64(&mut request, 88, OLD_COUNTERS);
        request.extend_from_slice(blob);
        request
    }

    fn install(x: &mut Xtables, fam: Family, mem: &Memory, request: &[u8]) -> Result<(), i32> {
        mem.put(request);
        x.set(fam, SO_SET_REPLACE, BASE, request.len() as u32, mem)
    }

    fn add(x: &mut Xtables, fam: Family, mem: &Memory, values: &[(u64, u64)]) -> Result<(), i32> {
        let mut request = vec![0; 40 + 16 * values.len()];
        request[..6].copy_from_slice(b"filter");
        put32(&mut request, 32, values.len() as u32);
        for (i, &(pcnt, bcnt)) in values.iter().enumerate() {
            put64(&mut request, 40 + 16 * i, pcnt);
            put64(&mut request, 48 + 16 * i, bcnt);
        }
        mem.put(&request);
        x.set(fam, SO_SET_ADD_COUNTERS, BASE, request.len() as u32, mem)
    }

    fn user_chain(fam: Family, old_info: &[u8], old: &[u8], match_name: Option<&str>) -> Vec<u8> {
        let l = fam.layout();
        let standard = l.entry_size + 40;
        let mut jump = standard_entry(fam, 1);
        if let Some(name) = match_name {
            let mut m = [0; 40];
            put16(&mut m, 0, 40);
            m[2..2 + name.len()].copy_from_slice(name.as_bytes());
            jump.splice(l.entry_size..l.entry_size, m);
            let size = jump.len();
            put16(&mut jump, l.offsets, (l.entry_size + 40) as u16);
            put16(&mut jump, l.offsets + 2, size as u16);
        }
        let first_policy = jump.len();
        let chain_head = first_policy + 3 * standard;
        let chain_rule = chain_head + l.entry_size + 64;
        let target = u16_at(&jump, l.offsets) as usize;
        put32(&mut jump, target + 32, chain_rule as u32);
        let mut blob = jump;
        blob.extend_from_slice(&old[..3 * standard]);
        blob.extend(error_entry(fam, b"m302"));
        blob.extend(standard_entry(fam, -5)); // XT_RETURN
        blob.extend_from_slice(&old[3 * standard..]);
        let mut new_info = old_info.to_vec();
        for h in 1..=3 {
            let policy = first_policy + (h - 1) * standard;
            put32(
                &mut new_info,
                36 + h * 4,
                if h == 1 { 0 } else { policy as u32 },
            );
            put32(&mut new_info, 56 + h * 4, policy as u32);
        }
        // Deliberately supply bogus counters and comefrom; translation clears them.
        for off in offsets(fam, &blob) {
            put32(&mut blob, off + l.comefrom(), 0xdeadbeef);
            put64(&mut blob, off + l.counters(), 123);
            put64(&mut blob, off + l.counters() + 8, 456);
        }
        packet(fam, &new_info, &blob, 4)
    }

    #[test]
    fn get_info_filter_v4() {
        let x = Xtables::new();
        let mem = Memory::new();
        let i = info(&x, Family::Ipv4, &mem, "filter");
        assert_eq!(u32_at(&i, 32), 14);
        assert_eq!(u32_at(&i, 76), 4);
        assert_eq!(u32_at(&i, 80), 3 * 152 + 176);
        for (h, expected) in [u32::MAX, 0, 152, 304, u32::MAX].into_iter().enumerate() {
            assert_eq!(u32_at(&i, 36 + h * 4), expected);
            assert_eq!(u32_at(&i, 56 + h * 4), expected);
        }
        let (_, blob) = read_table(&x, Family::Ipv4, &mem);
        for (off, come) in [(0, 2), (152, 4), (304, 8), (456, 0)] {
            assert_eq!(u32_at(&blob, off + 92), come);
        }
        assert_eq!(
            x.table_names(Family::Ipv4),
            ["filter", "mangle", "nat", "raw", "security"]
        );
    }

    #[test]
    fn get_info_bad_len() {
        let x = Xtables::new();
        for len in [0, 32, 83, 85, u32::MAX] {
            assert_eq!(
                x.get(Family::Ipv4, SO_GET_INFO, 0, len, &Memory::new()),
                Err(libc::EINVAL)
            );
        }
    }

    #[test]
    fn get_info_unknown_table_enoent() {
        let x = Xtables::new();
        let mem = Memory::new();
        mem.put(b"does-not-exist\0");
        assert_eq!(
            x.get(Family::Ipv4, SO_GET_INFO, BASE, 84, &mem),
            Err(libc::ENOENT)
        );
    }

    #[test]
    fn get_entries_size_mismatch_eagain() {
        let x = Xtables::new();
        let mem = Memory::new();
        let mut request = [0; 40];
        request[..6].copy_from_slice(b"filter");
        put32(&mut request, 32, 1);
        mem.put(&request);
        assert_eq!(
            x.get(Family::Ipv4, SO_GET_ENTRIES, BASE, 41, &mem),
            Err(libc::EAGAIN)
        );
        assert_eq!(
            x.get(Family::Ipv4, SO_GET_ENTRIES, BASE, 40, &mem),
            Err(libc::EINVAL)
        );
    }

    fn roundtrip(fam: Family) {
        let mut x = Xtables::new();
        let mem = Memory::new();
        let other = if fam == Family::Ipv4 {
            Family::Ipv6
        } else {
            Family::Ipv4
        };
        let other_before = read_table(&x, other, &mem);
        let (initial, old) = read_table(&x, fam, &mem);
        let values = [(1, 100), (2, 200), (3, 300), (4, 400)];
        assert_eq!(add(&mut x, fam, &mem, &values), Ok(()));
        let request = user_chain(fam, &initial, &old, None);
        mem.write(OLD_COUNTERS, &[0xff; 64]).unwrap();
        assert_eq!(install(&mut x, fam, &mem, &request), Ok(()));
        let old_counters = mem.bytes(OLD_COUNTERS, 64);
        for (i, &(p, b)) in values.iter().enumerate() {
            assert_eq!(u64_at(&old_counters, i * 16), p);
            assert_eq!(u64_at(&old_counters, i * 16 + 8), b);
        }
        let (new_info, mut got) = read_table(&x, fam, &mem);
        assert_eq!(u32_at(&new_info, 76), 7);
        assert_eq!(u32_at(&new_info, 80) as usize, request.len() - 96);
        let l = fam.layout();
        let mut expected = request[96..].to_vec();
        for (i, off) in offsets(fam, &got).into_iter().enumerate() {
            assert_eq!(u32_at(&got, off + l.comefrom()), [2, 2, 4, 8, 0, 2, 0][i]);
            assert_eq!(&got[off + l.counters()..off + l.counters() + 16], &[0; 16]);
            for b in [&mut got, &mut expected] {
                put32(b, off + l.comefrom(), 0);
                b[off + l.counters()..off + l.counters() + 16].fill(0);
            }
        }
        assert_eq!(got, expected);
        assert_eq!(read_table(&x, other, &mem), other_before);
    }

    #[test]
    fn get_entries_roundtrip_v4() {
        roundtrip(Family::Ipv4);
    }
    #[test]
    fn get_entries_roundtrip_v6() {
        roundtrip(Family::Ipv6);
    }

    fn quota_request(
        fam: Family,
        initial: &(Vec<u8>, Vec<u8>),
        specs: &[(&[u8], u64, u8)],
        count: u32,
    ) -> Vec<u8> {
        let l = fam.layout();
        let mut request = user_chain(fam, &initial.0, &initial.1, None);
        // Insert separate quota2 rules before the user chain's RETURN foot.
        let foot = 96 + 4 * (l.entry_size + 40) + l.entry_size + 64;
        let mut rules = Vec::new();
        for &(name, quota, flags) in specs {
            let mut rule = standard_entry(fam, -5);
            let mut m = [0u8; 64];
            put16(&mut m, 0, 64);
            m[2..8].copy_from_slice(b"quota2");
            m[31] = 3;
            m[32..32 + name.len().min(15)].copy_from_slice(&name[..name.len().min(15)]);
            m[47] = flags;
            put64(&mut m, 48, quota);
            rule.splice(l.entry_size..l.entry_size, m);
            put16(&mut rule, l.offsets, (l.entry_size + 64) as u16);
            put16(&mut rule, l.offsets + 2, (l.entry_size + 64 + 40) as u16);
            rules.extend(rule);
        }
        request.splice(foot..foot, rules);
        put32(&mut request, 36, 7 + specs.len() as u32);
        let size = request.len() - 96;
        put32(&mut request, 40, size as u32);
        put32(&mut request, 84, count);
        request
    }

    #[test]
    fn quota2_tables_share_across_families_and_rollback_invalid_replace() {
        let mut x = Xtables::new();
        let mem = Memory::new();
        let v4 = read_table(&x, Family::Ipv4, &mem);
        let v6 = read_table(&x, Family::Ipv6, &mem);
        let specs = [
            (b"appos_q".as_slice(), 12345, 0),
            (b"appos_q".as_slice(), 999, 1),
        ];
        let req4 = quota_request(Family::Ipv4, &v4, &specs, 4);
        assert_eq!(install(&mut x, Family::Ipv4, &mem, &req4), Ok(()));
        let req6 = quota_request(Family::Ipv6, &v6, &[(b"appos_q", 7, 0)], 4);
        assert_eq!(install(&mut x, Family::Ipv6, &mem, &req6), Ok(()));
        let before = read_table(&x, Family::Ipv4, &mem);
        let invalid = quota_request(
            Family::Ipv4,
            &v4,
            &[(b"new", 1, 0), (b"appos_q", 0, 0x10)],
            9,
        );
        assert_eq!(
            install(&mut x, Family::Ipv4, &mem, &invalid),
            Err(libc::EINVAL)
        );
        assert_eq!(read_table(&x, Family::Ipv4, &mem), before);
        // A valid translation followed by a stale counter count also leaves state alone.
        let stale = quota_request(Family::Ipv4, &v4, &[(b"new", 1, 0)], 4);
        assert_eq!(
            install(&mut x, Family::Ipv4, &mem, &stale),
            Err(libc::EAGAIN)
        );
        assert_eq!(read_table(&x, Family::Ipv4, &mem), before);
        let empty4 = packet(Family::Ipv4, &v4.0, &v4.1, 9);
        assert_eq!(install(&mut x, Family::Ipv4, &mem, &empty4), Ok(()));
        // IPv6's reference must keep the same counter alive after IPv4 removal.
        let req4 = quota_request(Family::Ipv4, &v4, &[(b"appos_q", 5, 0)], 4);
        assert_eq!(install(&mut x, Family::Ipv4, &mem, &req4), Ok(()));
        assert_eq!(x.quotas.text(b"appos_q"), Some("12345\n".into()));
        assert_eq!(x.quotas.text(b"new"), None);
        let empty4 = packet(Family::Ipv4, &v4.0, &v4.1, 8);
        let empty6 = packet(Family::Ipv6, &v6.0, &v6.1, 8);
        assert_eq!(install(&mut x, Family::Ipv4, &mem, &empty4), Ok(()));
        assert_eq!(install(&mut x, Family::Ipv6, &mem, &empty6), Ok(()));
        assert_eq!(x.quotas.text(b"appos_q"), None);
    }

    #[test]
    fn quota2_truncates_name_and_ignores_anonymous_matches() {
        let mut x = Xtables::new();
        let mem = Memory::new();
        let initial = read_table(&x, Family::Ipv4, &mem);
        let specs = [
            (b"123456789abcdef".as_slice(), 12, 0),
            (b"".as_slice(), 3, 0xf),
        ];
        let request = quota_request(Family::Ipv4, &initial, &specs, 4);
        assert_eq!(install(&mut x, Family::Ipv4, &mem, &request), Ok(()));
        assert_eq!(x.quotas.text(b"123456789abcde"), Some("12\n".into()));
        assert_eq!(x.quotas.text(b"123456789abcdef"), None);
        assert_eq!(x.quotas.text(b""), None);
        let (_, blob) = read_table(&x, Family::Ipv4, &mem);
        let rule = 4 * (112 + 40) + 112 + 64;
        assert_eq!(blob[rule + 112 + 32 + 14], 0);
    }

    #[test]
    fn replace_num_counters_mismatch_eagain() {
        let mut x = Xtables::new();
        let mem = Memory::new();
        let (i, b) = read_table(&x, Family::Ipv4, &mem);
        let request = packet(Family::Ipv4, &i, &b, 3);
        assert_eq!(
            install(&mut x, Family::Ipv4, &mem, &request),
            Err(libc::EAGAIN)
        );
        assert_eq!(read_table(&x, Family::Ipv4, &mem), (i, b));
    }

    #[test]
    fn replace_zero_counters_einval() {
        let mut x = Xtables::new();
        let mem = Memory::new();
        let mut header = [0; 96];
        put32(&mut header, 40, u32::MAX);
        assert_eq!(
            install(&mut x, Family::Ipv4, &mem, &header),
            Err(libc::EINVAL)
        );
        put32(&mut header, 84, i32::MAX as u32 / 16);
        assert_eq!(
            install(&mut x, Family::Ipv4, &mem, &header),
            Err(libc::ENOMEM)
        );
    }

    #[test]
    fn replace_bad_underflow_einval() {
        let mut x = Xtables::new();
        let mem = Memory::new();
        let (i, b) = read_table(&x, Family::Ipv4, &mem);
        let mut request = packet(Family::Ipv4, &i, &b, 4);
        put32(&mut request, 68, 456); // ERROR is not an ACCEPT/DROP policy.
        assert_eq!(
            install(&mut x, Family::Ipv4, &mem, &request),
            Err(libc::EINVAL)
        );
        put32(&mut request, 68, 1); // not an entry boundary
        assert_eq!(
            install(&mut x, Family::Ipv4, &mem, &request),
            Err(libc::EINVAL)
        );
    }

    #[test]
    fn replace_loop_eloop() {
        let mut x = Xtables::new();
        let mem = Memory::new();
        let (i, b) = read_table(&x, Family::Ipv4, &mem);
        let mut request = user_chain(Family::Ipv4, &i, &b, None);
        let return_rule = u32_at(&request, 96 + 112 + 32) as usize;
        put32(
            &mut request,
            96 + return_rule + 112 + 32,
            return_rule as u32,
        );
        assert_eq!(
            install(&mut x, Family::Ipv4, &mem, &request),
            Err(libc::ELOOP)
        );
    }

    #[test]
    fn replace_unknown_match_enoent() {
        let mut x = Xtables::new();
        let mem = Memory::new();
        let (i, b) = read_table(&x, Family::Ipv4, &mem);
        let request = user_chain(Family::Ipv4, &i, &b, Some("no-such-match"));
        assert_eq!(
            install(&mut x, Family::Ipv4, &mem, &request),
            Err(libc::ENOENT)
        );
    }

    #[test]
    fn replace_unknown_table_enoent() {
        let mut x = Xtables::new();
        let mem = Memory::new();
        let (i, b) = read_table(&x, Family::Ipv4, &mem);
        let mut request = packet(Family::Ipv4, &i, &b, 4);
        request[..32].fill(0);
        request[..7].copy_from_slice(b"unknown");
        assert_eq!(
            install(&mut x, Family::Ipv4, &mem, &request),
            Err(libc::ENOENT)
        );
        // Translation errors win over the table lookup.
        put32(&mut request, 36, 99);
        assert_eq!(
            install(&mut x, Family::Ipv4, &mem, &request),
            Err(libc::EINVAL)
        );
    }

    #[test]
    fn replace_entries_efault() {
        let mut x = Xtables::new();
        let mem = Memory::new();
        let (i, b) = read_table(&x, Family::Ipv4, &mem);
        let request = packet(Family::Ipv4, &i, &b, 4);
        let short = Memory(RefCell::new(request[..96].to_vec()));
        assert_eq!(
            x.set(
                Family::Ipv4,
                SO_SET_REPLACE,
                BASE,
                request.len() as u32,
                &short
            ),
            Err(libc::EFAULT)
        );
        assert_eq!(read_table(&x, Family::Ipv4, &mem), (i, b));
    }

    #[test]
    fn add_counters_then_read() {
        let mut x = Xtables::new();
        let mem = Memory::new();
        let values = [(u64::MAX, 10), (2, 20), (3, 30), (4, 40)];
        for fam in [Family::Ipv4, Family::Ipv6] {
            assert_eq!(add(&mut x, fam, &mem, &values), Ok(()));
            assert_eq!(add(&mut x, fam, &mem, &[(1, 2); 4]), Ok(()));
            let (_, b) = read_table(&x, fam, &mem);
            for (n, off) in offsets(fam, &b).into_iter().enumerate() {
                assert_eq!(
                    u64_at(&b, off + fam.layout().counters()),
                    values[n].0.wrapping_add(1)
                );
                assert_eq!(
                    u64_at(&b, off + fam.layout().counters() + 8),
                    values[n].1 + 2
                );
            }
        }
    }

    #[test]
    fn add_counters_bad_len_einval() {
        let mut x = Xtables::new();
        let mem = Memory::new();
        for len in [0, 39, 40] {
            assert_eq!(
                x.set(Family::Ipv4, SO_SET_ADD_COUNTERS, 0, len, &mem),
                Err(libc::EINVAL)
            );
        }
        let mut header = [0; 40];
        put32(&mut header, 32, 4);
        mem.put(&header);
        assert_eq!(
            x.set(Family::Ipv4, SO_SET_ADD_COUNTERS, BASE, 103, &mem),
            Err(libc::EINVAL)
        );
        assert_eq!(
            add(&mut x, Family::Ipv4, &mem, &[(0, 0); 3]),
            Err(libc::EINVAL)
        );
    }

    fn revision(x: &Xtables, fam: Family, name: &str, rev: u8, target: bool) -> Result<i32, i32> {
        let mem = Memory::new();
        let mut request = [0; 30];
        request[..name.len()].copy_from_slice(name.as_bytes());
        request[29] = rev;
        mem.put(&request);
        x.get(
            fam,
            if target {
                SO_GET_REVISION_TARGET
            } else {
                SO_GET_REVISION_MATCH
            },
            BASE,
            30,
            &mem,
        )
    }

    #[test]
    fn revision_known_unknown() {
        let x = Xtables::new();
        for fam in [Family::Ipv4, Family::Ipv6] {
            assert_eq!(revision(&x, fam, "owner", 1, false), Ok(1));
            assert_eq!(revision(&x, fam, "IDLETIMER", 0, true), Ok(1));
            assert_eq!(revision(&x, fam, "bogus", 0, false), Err(libc::ENOENT));
            assert_eq!(
                revision(&x, fam, "owner", 0, false),
                Err(libc::EPROTONOSUPPORT)
            );
            assert_eq!(revision(&x, fam, "conntrack", 1, false), Ok(3));
            assert_eq!(revision(&x, fam, "NFQUEUE", 0, true), Ok(3));
            assert_eq!(revision(&x, fam, "CT", 0, true), Ok(2));
            assert_eq!(revision(&x, fam, "DSCP", 0, true), Ok(0));
            assert_eq!(revision(&x, fam, "TCPMSS", 0, true), Ok(0));
        }
        // A matching family revision stops the search before UNSPEC.
        assert_eq!(revision(&x, Family::Ipv4, "SNAT", 0, true), Ok(0));
        assert_eq!(revision(&x, Family::Ipv4, "SNAT", 1, true), Ok(2));
        assert_eq!(
            revision(&x, Family::Ipv6, "SNAT", 0, true),
            Err(libc::EPROTONOSUPPORT)
        );
        assert_eq!(
            revision(&x, Family::Ipv6, "icmp", 0, false),
            Err(libc::ENOENT)
        );
    }

    #[test]
    fn nat_absent_on_v6() {
        let x = Xtables::new();
        assert_eq!(x.table_names(Family::Ipv6), ["filter", "mangle", "raw"]);
        let mem = Memory::new();
        mem.put(b"nat\0");
        assert_eq!(
            x.get(Family::Ipv6, SO_GET_INFO, BASE, 84, &mem),
            Err(libc::ENOENT)
        );
    }

    #[test]
    fn guest_faults_and_unknown_options() {
        let mut x = Xtables::new();
        let mem = Memory::new();
        for fam in [Family::Ipv4, Family::Ipv6] {
            assert_eq!(x.get(fam, SO_GET_INFO, 0, 84, &mem), Err(libc::EFAULT));
            assert_eq!(x.get(fam, SO_GET_ENTRIES, 0, 40, &mem), Err(libc::EFAULT));
            assert_eq!(x.get(fam, SO_GET_ENTRIES, 0, 39, &mem), Err(libc::EINVAL));
            assert_eq!(
                x.get(fam, SO_GET_REVISION_MATCH, 0, 30, &mem),
                Err(libc::EFAULT)
            );
            assert_eq!(
                x.get(fam, SO_GET_REVISION_TARGET, 0, 29, &mem),
                Err(libc::EINVAL)
            );
            assert_eq!(x.get(fam, 999, 0, 0, &mem), Err(libc::EINVAL));
            assert_eq!(x.set(fam, 999, 0, 0, &mem), Err(libc::EINVAL));
            assert_eq!(x.set(fam, SO_SET_REPLACE, 0, 96, &mem), Err(libc::EFAULT));
            assert_eq!(
                x.set(fam, SO_SET_ADD_COUNTERS, 0, 104, &mem),
                Err(libc::EFAULT)
            );
        }
    }

    #[test]
    fn replacement_ignores_counter_write_fault() {
        let mut x = Xtables::new();
        let mem = Memory::new();
        let (i, b) = read_table(&x, Family::Ipv4, &mem);
        let mut request = user_chain(Family::Ipv4, &i, &b, None);
        put64(&mut request, 88, 0);
        assert_eq!(install(&mut x, Family::Ipv4, &mem, &request), Ok(()));
        assert_eq!(u32_at(&info(&x, Family::Ipv4, &mem, "filter"), 76), 7);
    }

    #[test]
    fn extension_lookup_and_bad_jump() {
        let mut x = Xtables::new();
        let mem = Memory::new();
        let (i, b) = read_table(&x, Family::Ipv4, &mem);
        let mut request = user_chain(Family::Ipv4, &i, &b, Some("comment"));
        assert_eq!(install(&mut x, Family::Ipv4, &mem, &request), Ok(()));
        request[96 + 112 + 31] = 99;
        assert_eq!(
            install(&mut x, Family::Ipv4, &mem, &request),
            Err(libc::EPROTOTYPE)
        );
        // A family-only revision mismatch falls back to UNSPEC's ENOENT.
        request[96 + 112 + 2..96 + 112 + 31].fill(0);
        request[96 + 112 + 2..96 + 112 + 7].copy_from_slice(b"owner");
        assert_eq!(
            install(&mut x, Family::Ipv4, &mem, &request),
            Err(libc::ENOENT)
        );
        put32(&mut request, 96 + 152 + 32, 1);
        assert_eq!(
            install(&mut x, Family::Ipv4, &mem, &request),
            Err(libc::EINVAL)
        );
    }
}
