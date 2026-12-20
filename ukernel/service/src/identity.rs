//! Who the guests are: `loader/shim/proto.h`, Identity. A guest id is its host id with
//! init's pid and 1 swapped, so the kernel keeps doing process groups, sessions, parents
//! and reparenting, and this table holds only what it cannot know: credentials and which
//! host pids are guests at all. The rules live in `crate::cred`; here they meet the wire.

use crate::channel::{Call, Wait};
use crate::cred::{self, Cred, ExecFile, FileCaps};
use crate::instance::Proc;
use crate::procfs;
use appos_proto::*;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Long enough to answer for the children a parent has not reaped yet.
const GONE_CAP: usize = 256;
const NGROUPS_MAX: i64 = 65536;
const VERSION_1: u32 = 0x1998_0330;
const VERSION_2: u32 = 0x2007_1026;
const VERSION_3: u32 = 0x2008_0522;
const CAP_HEADER_SIZE: usize = 8;
const CAP_DATA_SIZE: usize = 12;
const SECCOMP_MODE_FILTER: i64 = 2;
const PR_SET_KEEPCAPS: i64 = 8;
const PR_CAPBSET_DROP: i64 = 24;
const PR_SET_SECUREBITS: i64 = 28;
const PR_SET_NO_NEW_PRIVS: i64 = 38;
const PR_CAP_AMBIENT: i64 = 47;

const fn err(errno: i32) -> i64 {
    -(errno as i64)
}

/// Every distinct `Cred` once: the id is what crosses the wire, and a guest system has
/// a few dozen distinct identities however many processes come and go.
#[derive(Default)]
struct CredStore {
    list: Vec<Arc<Cred>>,
    ids: HashMap<Arc<Cred>, u64>,
}

impl CredStore {
    fn intern(&mut self, cred: Cred) -> u64 {
        if let Some(&id) = self.ids.get(&cred) {
            return id;
        }
        let cred = Arc::new(cred);
        self.list.push(cred.clone());
        let id = self.list.len() as u64;
        self.ids.insert(cred, id);
        id
    }

    fn get(&self, id: u64) -> Option<Arc<Cred>> {
        self.list.get((id as usize).checked_sub(1)?).cloned()
    }
}

/// A process past its control socket: it may be a zombie, or between exec's two images.
#[derive(Clone)]
struct Gone {
    host: u32,
    gen: u32,
    cred: u64,
    file: ExecFile,
    nofile: [u64; 2],
    ns: u32,
}

/// A counter of ended processes, and whoever sleeps on it.
#[derive(Default)]
struct ChildEvents {
    seq: AtomicU64,
    waiters: Mutex<Vec<Arc<OwnedFd>>>,
}

impl ChildEvents {
    fn notify(&self) {
        self.seq.fetch_add(1, Ordering::AcqRel);
        for waiter in self.waiters.lock().expect("waiters").drain(..) {
            let one = 1u64.to_ne_bytes();
            let _ = unsafe { libc::write(waiter.as_raw_fd(), one.as_ptr().cast(), one.len()) };
        }
    }

    fn enter(&self) -> io::Result<Arc<OwnedFd>> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let waiter = Arc::new(unsafe { OwnedFd::from_raw_fd(fd) });
        self.waiters.lock().expect("waiters").push(waiter.clone());
        Ok(waiter)
    }

    fn leave(&self, waiter: &Arc<OwnedFd>) {
        self.waiters.lock().expect("waiters").retain(|w| !Arc::ptr_eq(w, waiter));
    }
}

pub struct Identity {
    init_host: AtomicU32,
    creds: Mutex<CredStore>,
    by_host: Mutex<HashMap<u32, Arc<Proc>>>,
    gone: Mutex<VecDeque<Gone>>,
    exits: ChildEvents,
}

/// What a process starts from.
pub struct Admitted {
    pub cred: u64,
    pub nofile: [u64; 2],
    /// It execed: same process, new image.
    pub known: bool,
    /// The proc_gen of the image it replaces, which `enter` forgets.
    pub replaces: u32,
    /// The mount namespace it keeps, if it is not a child's to inherit.
    pub ns: Option<u32>,
}

impl Identity {
    pub fn new() -> Identity {
        Identity {
            init_host: AtomicU32::new(0),
            creds: Mutex::new(CredStore::default()),
            by_host: Mutex::new(HashMap::new()),
            gone: Mutex::new(VecDeque::new()),
            exits: ChildEvents::default(),
        }
    }

    pub fn init_host(&self) -> u32 {
        self.init_host.load(Ordering::Acquire)
    }

    pub fn h2g(&self, host: i64) -> i64 {
        if host != 0 && host == self.init_host() as i64 {
            1
        } else {
            host
        }
    }

    fn cred(&self, id: u64) -> Option<Arc<Cred>> {
        self.creds.lock().expect("credentials").get(id)
    }

    fn intern(&self, cred: Cred) -> u64 {
        self.creds.lock().expect("credentials").intern(cred)
    }

    pub fn cred_or(&self, id: u64, fallback: u64) -> u64 {
        if self.cred(id).is_some() {
            id
        } else {
            fallback
        }
    }

    /// The newest record: the host reuses pids, and `replaces` tells them apart.
    fn find_gone(&self, host: u32, replaces: u32) -> Option<Gone> {
        let gone = self.gone.lock().expect("gone");
        gone.iter().rev().find(|g| g.host == host && (replaces == 0 || g.gen == replaces)).cloned()
    }

    fn after_exec(&self, cred: u64, file: &ExecFile) -> u64 {
        let Some(old) = self.cred(cred) else { return cred };
        let mut next = (*old).clone();
        next.exec(file);
        self.intern(next)
    }

    /// The identity of a process registering. `parent` is the registering fork's
    /// proc_gen, 0 for a process attaching after boot or exec. An exec finds its record
    /// by host pid, in either order with the old image's end.
    pub fn admit(
        &self,
        host: u32,
        parent: Option<&Proc>,
        cred: u64,
        host_parent: u32,
        replaces: u32,
    ) -> Admitted {
        if self.init_host.compare_exchange(0, host, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            return Admitted { cred: self.intern(Cred::init()), nofile: NOFILE_INIT, known: false, replaces: 0, ns: None };
        }
        if let Some(parent) = parent {
            let cred = self.cred_or(cred, parent.main_cred());
            return Admitted { cred, nofile: parent.nofile(), known: false, replaces: 0, ns: Some(parent.ns()) };
        }
        let live = self.by_host.lock().expect("process table").get(&host).cloned();
        let old = match live {
            Some(proc) => Some((proc.gen, proc.exec_cred(), proc.exec_file(), proc.nofile(), proc.ns())),
            None => self.find_gone(host, replaces).map(|g| (g.gen, g.cred, g.file, g.nofile, g.ns)),
        };
        if let Some((gen, cred, file, nofile, ns)) = old {
            return Admitted { cred: self.after_exec(cred, &file), nofile, known: true, replaces: gen, ns: Some(ns) };
        }
        let table = self.by_host.lock().expect("process table");
        let parent = table.get(&host_parent);
        let cred = parent.map_or_else(|| self.intern(Cred::init()), |p| p.main_cred());
        Admitted { cred, nofile: NOFILE_INIT, known: false, replaces: 0, ns: parent.map(|p| p.ns()) }
    }

    /// Both tables under the one lock, here and in `left`: a process between exec's two
    /// images must never read as no process at all, or a guest's kill gets -ESRCH.
    /// Returns the namespaces references were dropped from.
    pub fn enter(&self, proc: Arc<Proc>, replaces: u32) -> Vec<u32> {
        let mut table = self.by_host.lock().expect("process table");
        table.insert(proc.host_pid, proc);
        let mut dropped = Vec::new();
        if replaces != 0 {
            self.gone.lock().expect("gone").retain(|g| {
                if g.gen == replaces {
                    dropped.push(g.ns);
                }
                g.gen != replaces
            });
        }
        dropped
    }

    /// The control socket closed. Exec did that too, so the record stays for a while,
    /// and its mount namespace reference with it: the next image needs that alive. Returns
    /// the namespaces references were dropped from.
    pub fn left(&self, proc: &Proc) -> Vec<u32> {
        let mut dropped = Vec::new();
        {
            let mut table = self.by_host.lock().expect("process table");
            if table.get(&proc.host_pid).is_none_or(|p| p.gen != proc.gen) {
                dropped.push(proc.ns());
                return dropped;
            }
            table.remove(&proc.host_pid);
            let mut gone = self.gone.lock().expect("gone");
            if gone.len() == GONE_CAP {
                dropped.extend(gone.pop_front().map(|g| g.ns));
            }
            gone.push_back(Gone {
                host: proc.host_pid,
                gen: proc.gen,
                cred: proc.exec_cred(),
                file: proc.exec_file(),
                nofile: proc.nofile(),
                ns: proc.ns(),
            });
        }
        self.exits.notify();
        dropped
    }

    /// The mount namespace of a process, gone or not.
    pub fn ns_of(&self, host: u32) -> Option<u32> {
        let table = self.by_host.lock().expect("process table");
        if let Some(proc) = table.get(&host) {
            return Some(proc.ns());
        }
        self.gone.lock().expect("gone").iter().rev().find(|g| g.host == host).map(|g| g.ns)
    }

    fn table_cred(&self, host: u32) -> Option<u64> {
        let table = self.by_host.lock().expect("process table");
        if let Some(proc) = table.get(&host) {
            return Some(proc.main_cred());
        }
        self.gone.lock().expect("gone").iter().rev().find(|g| g.host == host).map(|g| g.cred)
    }

    /// Whose credentials `host` runs under, for anything the guest can name: a process,
    /// one of its threads, or a vfork child that has not spoken yet. None is not a guest.
    pub fn resolve(&self, host: u32) -> Option<Arc<Cred>> {
        if let Some(id) = self.table_cred(host) {
            return self.cred(id);
        }
        let ids = procfs::host_ids(host)?;
        let owner = if ids.tgid != host { ids.tgid } else { ids.ppid };
        self.cred(self.table_cred(owner)?)
    }

    fn proc(&self, host: u32) -> Option<Arc<Proc>> {
        self.by_host.lock().expect("process table").get(&host).cloned()
    }

    pub fn proc_cred(&self, host: u32, tid: u32) -> Option<Arc<Cred>> {
        if tid != 0 {
            if let Some(proc) = self.proc(host) {
                return self.cred(proc.cred_of(tid));
            }
        }
        self.resolve(host)
    }

    fn all(&self) -> Vec<Arc<Proc>> {
        self.by_host.lock().expect("process table").values().cloned().collect()
    }

    /// Every guest with its credentials. A fork returns to its parent before the child
    /// has registered, so the table alone would miss a child that exists.
    /// Every guest host pid, init first.
    pub fn all_hosts(&self) -> Vec<u32> {
        let mut hosts = vec![self.init_host()];
        let init = hosts[0];
        hosts.extend(self.everyone().into_iter().map(|(host, _)| host).filter(|&h| h != init));
        hosts.retain(|&h| h != 0);
        hosts
    }

    fn everyone(&self) -> Vec<(u32, Arc<Cred>)> {
        let mut found: Vec<(u32, Arc<Cred>)> = Vec::new();
        for proc in self.all() {
            if let Some(cred) = self.cred(proc.main_cred()) {
                found.push((proc.host_pid, cred));
            }
        }
        for host in procfs::host_pids() {
            if found.iter().any(|(h, _)| *h == host) {
                continue;
            }
            // Registered since the snapshot above: a child between fork and its first
            // word must be in one list or the other, never neither (M3-08).
            if let Some(proc) = self.proc(host) {
                if let Some(cred) = self.cred(proc.main_cred()) {
                    found.push((host, cred));
                }
                continue;
            }
            let Some(ids) = procfs::host_ids(host) else { continue };
            let Some(parent) = self.proc(ids.ppid) else { continue };
            if ids.tgid == host {
                if let Some(cred) = self.cred(parent.main_cred()) {
                    found.push((host, cred));
                }
            }
        }
        found
    }
}

pub const NOFILE_INIT: [u64; 2] = [1024, 4096];

/// The snapshot of `Cred` a shim caches.
pub fn wire(id: u64, cred: &Cred) -> [u8; CRED_SIZE] {
    CredWire {
        id,
        ids: [cred.uid, cred.euid, cred.suid, cred.fsuid, cred.gid, cred.egid, cred.sgid, cred.fsgid],
        caps: [cred.cap_inh, cred.cap_prm, cred.cap_eff, cred.cap_bnd, cred.cap_amb],
        securebits: cred.securebits,
        flags: if cred.no_new_privs { CRED_F_NNP } else { 0 },
        seccomp_mode: cred.seccomp_mode,
        seccomp_filters: cred.seccomp_filters,
        groups: cred.groups.clone(),
    }
    .encode()
}

/// `--trace` (M3-03 debugging): a thread's credentials as its `/proc/<pid>/status` and
/// `attr/current` would show them, each time they change.
#[cfg(feature = "debug-switches")]
fn trace_cred(call: &Call, cred: &Cred) {
    if !call.inst().trace.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let host = call.host_tid();
    let comm = std::fs::read_to_string(format!("/proc/{host}/comm")).unwrap_or_default();
    let groups: Vec<String> = cred.groups.iter().map(u32::to_string).collect();
    eprintln!(
        "appos-kernel: cred {}/{host} {}: Uid {} {} {} {} Gid {} {} {} {} Groups {} CapPrm {:016x} CapEff {:016x} \
         CapBnd {:016x} NoNewPrivs {} Seccomp {} filters {} current {}",
        call.tid(),
        comm.trim_end(),
        cred.uid, cred.euid, cred.suid, cred.fsuid, cred.gid, cred.egid, cred.sgid, cred.fsgid,
        groups.join(","),
        cred.cap_prm, cred.cap_eff, cred.cap_bnd,
        cred.no_new_privs as u32,
        cred.seccomp_mode, cred.seccomp_filters,
        cred.sec.current
    );
}

/// The calling thread now runs under `next`; its shim learns it at `snapshot_at`.
pub fn set_caller(call: &Call, next: Cred, snapshot_at: u64) -> i64 {
    #[cfg(feature = "debug-switches")]
    trace_cred(call, &next);
    let id = call.inst().identity.intern(next);
    call.proc().set_cred(call.host_tid(), id);
    match call.write_mem(snapshot_at, &snapshot(call.inst(), id)) {
        Ok(()) => 0,
        Err(errno) => errno,
    }
}

pub fn snapshot(inst: &crate::instance::Instance, id: u64) -> [u8; CRED_SIZE] {
    let cred = inst.identity.cred(id).expect("an interned credential");
    wire(id, &cred)
}

/// The calling thread's credentials.
pub fn caller(call: &Call) -> Arc<Cred> {
    let id = call.proc().cred_of(call.host_tid());
    call.inst().identity.cred(id).expect("an interned credential")
}

fn status(result: Result<(), i32>) -> i64 {
    result.map_or_else(err, |()| 0)
}

fn valid_version(call: &Call, addr: u64) -> Result<(usize, i32), i64> {
    let mut header = [0u8; CAP_HEADER_SIZE];
    call.read_mem(addr, &mut header)?;
    let version = u32::from_le_bytes(header[0..4].try_into().expect("4 bytes"));
    let pid = i32::from_le_bytes(header[4..8].try_into().expect("4 bytes"));
    match version {
        VERSION_1 => Ok((1, pid)),
        VERSION_2 | VERSION_3 => Ok((2, pid)),
        _ => {
            call.write_mem(addr, &VERSION_3.to_le_bytes())?;
            Err(err(cred::EINVAL))
        }
    }
}

fn capget(call: &Call, header: u64, data: u64) -> i64 {
    let (words, pid) = match valid_version(call, header) {
        Ok(found) => found,
        Err(errno) if data == 0 && errno == err(cred::EINVAL) => return 0,
        Err(errno) => return errno,
    };
    if data == 0 {
        return 0;
    }
    if pid < 0 {
        return err(cred::EINVAL);
    }
    let identity = &call.inst().identity;
    let target = if pid == 0 || pid as u32 == call.tid() {
        caller(call)
    } else {
        let host = if pid == 1 { identity.init_host() } else { pid as u32 };
        match identity.resolve(host) {
            Some(cred) => cred,
            None => return err(libc::ESRCH),
        }
    };
    let mut out = [0u8; 2 * CAP_DATA_SIZE];
    for word in 0..words {
        let shift = 32 * word;
        let at = word * CAP_DATA_SIZE;
        out[at..at + 4].copy_from_slice(&((target.cap_eff >> shift) as u32).to_le_bytes());
        out[at + 4..at + 8].copy_from_slice(&((target.cap_prm >> shift) as u32).to_le_bytes());
        out[at + 8..at + 12].copy_from_slice(&((target.cap_inh >> shift) as u32).to_le_bytes());
    }
    call.write_mem(data, &out[..words * CAP_DATA_SIZE]).map_or_else(|errno| errno, |()| 0)
}

fn capset(call: &Call, next: &mut Cred, header: u64, data: u64) -> i64 {
    let (words, pid) = match valid_version(call, header) {
        Ok(found) => found,
        Err(errno) => return errno,
    };
    if pid != 0 && pid as u32 != call.tid() {
        return err(cred::EPERM);
    }
    let mut raw = [0u8; 2 * CAP_DATA_SIZE];
    if let Err(errno) = call.read_mem(data, &mut raw[..words * CAP_DATA_SIZE]) {
        return errno;
    }
    let field = |word: usize, at: usize| {
        let start = word * CAP_DATA_SIZE + at;
        u32::from_le_bytes(raw[start..start + 4].try_into().expect("4 bytes")) as u64
    };
    let set = |at: usize| field(0, at) | field(1, at) << 32;
    status(next.capset(set(0), set(4), set(8)))
}

fn setgroups(call: &Call, next: &mut Cred, size: i64, list: u64) -> i64 {
    if !(0..=NGROUPS_MAX).contains(&size) {
        return err(cred::EINVAL);
    }
    let mut raw = vec![0u8; size as usize * 4];
    if let Err(errno) = call.read_mem(list, &mut raw) {
        return errno;
    }
    let groups: Vec<u32> =
        raw.chunks_exact(4).map(|g| u32::from_le_bytes(g.try_into().expect("4 bytes"))).collect();
    status(next.setgroups(&groups))
}

/// Only for lists too long for the shim's snapshot.
fn getgroups(call: &Call, cred: &Cred, list: u64) -> i64 {
    let raw: Vec<u8> = cred.groups.iter().flat_map(|g| g.to_le_bytes()).collect();
    call.write_mem(list, &raw).map_or_else(|errno| errno, |()| cred.groups.len() as i64)
}

fn prctl(next: &mut Cred, option: i64, a: u64, b: u64, c: u64) -> i64 {
    match option {
        PR_SET_KEEPCAPS => status(next.set_keepcaps(a)),
        PR_CAPBSET_DROP => status(next.capbset_drop(a)),
        PR_SET_SECUREBITS => status(next.set_securebits(a)),
        PR_SET_NO_NEW_PRIVS => {
            if a != 1 || b != 0 || c != 0 {
                return err(cred::EINVAL);
            }
            next.no_new_privs = true;
            0
        }
        PR_CAP_AMBIENT => next.ambient(a, b, c, 0).map_or_else(err, |value| value),
        _ => err(cred::EINVAL),
    }
}

/// Requests under `NR_CRED`: anything that reads or changes the caller's credentials.
fn cred_call(call: &Call) -> i64 {
    let a = &call.args;
    let base = caller(call);
    let mut next = (*base).clone();
    let (x, y, z) = (a[1] as u32, a[2] as u32, a[3] as u32);
    let ret = match a[0] {
        libc::SYS_setuid => status(next.setuid(x)),
        libc::SYS_setreuid => status(next.setreuid(x, y)),
        libc::SYS_setresuid => status(next.setresuid(x, y, z)),
        libc::SYS_setfsuid => next.setfsuid(x) as i64,
        libc::SYS_setgid => status(next.setgid(x)),
        libc::SYS_setregid => status(next.setregid(x, y)),
        libc::SYS_setresgid => status(next.setresgid(x, y, z)),
        libc::SYS_setfsgid => next.setfsgid(x) as i64,
        libc::SYS_setgroups => setgroups(call, &mut next, a[1] as i32 as i64, a[2] as u64),
        libc::SYS_getgroups => getgroups(call, &base, a[2] as u64),
        libc::SYS_capget => capget(call, a[1] as u64, a[2] as u64),
        libc::SYS_capset => capset(call, &mut next, a[1] as u64, a[2] as u64),
        libc::SYS_prctl => prctl(&mut next, a[1], a[2] as u64, a[3] as u64, a[4] as u64),
        CRED_SECCOMP => {
            next.seccomp_mode = a[1] as u32;
            if a[1] == SECCOMP_MODE_FILTER {
                next.seccomp_filters += 1;
            }
            0
        }
        _ => err(libc::ENOSYS),
    };
    if next != *base {
        #[cfg(feature = "debug-switches")]
    trace_cred(call, &next);
        let identity = &call.inst().identity;
        let id = identity.intern(next);
        call.proc().set_cred(call.host_tid(), id);
        if let Err(errno) = call.write_mem(a[5] as u64, &snapshot(call.inst(), id)) {
            return errno;
        }
    }
    ret
}

/// ID_QUERY: a process's ids, and with args[1] an address and args[2] its size, its
/// `current` context with the NUL there too when it fits (SO_PEERSEC, M3-13). The
/// context's length counts the NUL and comes back either way.
fn query(call: &Call) -> i64 {
    let Some(cred) = call.inst().identity.resolve(call.args[0] as u32) else {
        return outside_query(call);
    };
    let mut context = cred.sec.current.as_bytes().to_vec();
    context.push(0);
    let (addr, cap) = (call.args[1] as u64, call.args[2] as u64);
    if addr != 0 && context.len() as u64 <= cap {
        if let Err(errno) = call.write_mem(addr, &context) {
            return errno;
        }
    }
    let pair = |real: u32, effective: u32| real as i64 | (effective as i64) << 32;
    call.reply_args([pair(cred.uid, cred.euid), pair(cred.gid, cred.egid), context.len() as i64]);
    0
}

/// M4-02: the service's own peer on init's property socket (`power::shutdown`) is the
/// host's `adb shell`: AID_SHELL in `u:r:shell:s0`, which may set sys.powerctl.
const SHELL_ID: u32 = 2000;
const SHELL_CONTEXT: &[u8] = b"u:r:shell:s0\0";

/// A peer outside the instance. The service itself reads as the shell when it is a
/// socket's peer (M4-02), never as a member of the instance otherwise. With
/// `--host-root` (M3-07 debugging) a process with the service's own host uid reads as
/// root in `u:r:su:s0`. Anything else outside stays unknown.
fn outside_query(call: &Call) -> i64 {
    let host = call.args[0] as u32;
    let (id, context): (u32, &[u8]) = if host == std::process::id() && call.args[3] == appos_proto::ID_PEER {
        (SHELL_ID, SHELL_CONTEXT)
    } else {
        #[cfg(feature = "debug-switches")]
        if call.inst().host_root.load(std::sync::atomic::Ordering::Relaxed)
        && host_uid(host) == Some(unsafe { libc::geteuid() })
    {
        (0, b"u:r:su:s0\0")
        } else {
            return err(libc::ESRCH);
        }
        #[cfg(not(feature = "debug-switches"))]
        return err(libc::ESRCH);
    };
    let (addr, cap) = (call.args[1] as u64, call.args[2] as u64);
    if addr != 0 && context.len() as u64 <= cap {
        if let Err(errno) = call.write_mem(addr, context) {
            return errno;
        }
    }
    let both = id as i64 | (id as i64) << 32;
    call.reply_args([both, both, context.len() as i64]);
    0
}

/// The real uid on a host process's `Uid:` line.
#[cfg(feature = "debug-switches")]
fn host_uid(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status_uid(&status)
}

#[cfg(any(test, feature = "debug-switches"))]
fn status_uid(status: &str) -> Option<u32> {
    status.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|v| v.split_whitespace().next()).and_then(|v| v.parse().ok())
}

fn same_session(a: u32, b: u32) -> bool {
    match (procfs::host_ids(a), procfs::host_ids(b)) {
        (Some(a), Some(b)) => a.session == b.session,
        _ => false,
    }
}

fn may_signal(sender: &Cred, sender_host: u32, target: &Cred, target_host: u32, sig: i32) -> bool {
    sender.may_signal(target) || (sig == libc::SIGCONT && same_session(sender_host, target_host))
}

fn signal_group(call: &Call, me: &Cred, pgid: u32, sig: i32) -> i64 {
    let identity = &call.inst().identity;
    let mut found = false;
    for proc in identity.all() {
        if procfs::host_ids(proc.host_pid).is_none_or(|ids| ids.pgrp != pgid) {
            continue;
        }
        found = true;
        let Some(target) = identity.cred(proc.main_cred()) else { continue };
        if may_signal(me, call.proc().host_pid, &target, proc.host_pid, sig) {
            return 0;
        }
    }
    if found {
        err(cred::EPERM)
    } else {
        err(libc::ESRCH)
    }
}

fn signal(call: &Call) -> i64 {
    let [kind, host, sig, ..] = call.args;
    let (host, sig) = (host as u32, sig as i32);
    let me = caller(call);
    if kind == SIGNAL_GROUP {
        return signal_group(call, &me, host, sig);
    }
    let Some(target) = call.inst().identity.resolve(host) else { return err(libc::ESRCH) };
    if !may_signal(&me, call.proc().host_pid, &target, host, sig) {
        return err(cred::EPERM);
    }
    0
}

/// kill(-1): everything but init and the caller, by the caller's permissions.
fn list(call: &Call) -> i64 {
    let [addr, cap, sig, ..] = call.args;
    let identity = &call.inst().identity;
    let me = caller(call);
    let mut seen = 0;
    let mut hosts: Vec<u8> = Vec::new();
    for (host, target) in identity.everyone() {
        if host == identity.init_host() || host == call.proc().host_pid {
            continue;
        }
        seen += 1;
        let allowed = may_signal(&me, call.proc().host_pid, &target, host, sig as i32);
        if allowed && (hosts.len() / 4) < cap as usize {
            hosts.extend_from_slice(&(host as i32).to_le_bytes());
        }
    }
    call.reply_args([seen, 0, 0]);
    match call.write_mem(addr as u64, &hosts) {
        Ok(()) => hosts.len() as i64 / 4,
        Err(errno) => errno,
    }
}

fn wait(call: &Call) -> i64 {
    let events = &call.inst().identity.exits;
    let seen = call.args[0] as u64;
    let now = events.seq.load(Ordering::Acquire);
    if now != seen {
        return now as i64;
    }
    let Ok(waiter) = events.enter() else { return err(libc::EAGAIN) };
    let again = events.seq.load(Ordering::Acquire);
    let ended = if again != seen {
        Wait::Woken
    } else {
        call.wait(Some(Duration::from_millis(call.args[1].max(1) as u64)), Some(waiter.as_raw_fd()))
    };
    events.leave(&waiter);
    if ended == Wait::Cancelled {
        return -ERESTARTSYS;
    }
    events.seq.load(Ordering::Acquire) as i64
}

fn nofile(call: &Call) -> i64 {
    let [target, set, cur, max, ..] = call.args;
    let identity = &call.inst().identity;
    let me = caller(call);
    let proc = if target == 0 {
        None
    } else {
        let Some(proc) = identity.proc(target as u32) else { return err(libc::ESRCH) };
        let Some(cred) = identity.cred(proc.main_cred()) else { return err(libc::ESRCH) };
        if !me.may_prlimit(&cred) {
            return err(cred::EPERM);
        }
        Some(proc)
    };
    let proc = proc.as_deref().unwrap_or(call.proc());
    let was = proc.nofile();
    if set != 0 {
        if max as u64 > was[1] && !me.capable(cred::CAP_SYS_RESOURCE) {
            return err(cred::EPERM);
        }
        proc.set_nofile([cur as u64, max as u64]);
    }
    call.reply_args([was[0] as i64, was[1] as i64, 0]);
    0
}

/// Set-gid without group execute is mandatory locking, which grants nothing. args is
/// `ID_EXEC`'s: mode with file capabilities above it, owner, and the two capability sets.
fn exec_file(mode: u64, uid: u32, gid: u32, prm: u64, inh: u64) -> ExecFile {
    let bits = mode as u32;
    ExecFile {
        setuid: (bits & libc::S_ISUID != 0).then_some(uid),
        setgid: (bits & libc::S_ISGID != 0 && bits & libc::S_IXGRP != 0).then_some(gid),
        fcaps: (mode & 1 << 32 != 0).then_some(FileCaps { prm, inh, effective: mode & 1 << 33 != 0 }),
        domain: None,
    }
}

pub fn syscall(call: &Call) -> i64 {
    match call.nr {
        NR_CRED => cred_call(call),
        NR_ID_QUERY => query(call),
        NR_ID_SIGNAL => signal(call),
        NR_ID_LIST => list(call),
        NR_ID_WAIT => wait(call),
        NR_ID_NOFILE => nofile(call),
        NR_ID_PROC => procfs::open(call),
        NR_ID_EXEC => note_exec(call, call.args),
        _ => err(libc::ENOSYS),
    }
}

/// ID_EXEC: what the coming exec runs under, and the file, with the label SEC_EXEC left.
pub fn note_exec(call: &Call, [id, mode, uid, gid, prm, inh]: [i64; 6]) -> i64 {
    let identity = &call.inst().identity;
    let id = identity.cred_or(id as u64, call.proc().main_cred());
    let mut file = exec_file(mode as u64, uid as u32, gid as u32, prm as u64, inh as u64);
    let label = call.proc().take_exec_label();
    if let (Some(label), Some(cred)) = (label, identity.cred(id)) {
        file.domain = call.inst().selinux.exec_domain(&cred.sec.current, &label);
    }
    call.proc().note_exec(id, file);
    0
}

/// The caller's effective uid.
pub fn euid_of(call: &Call) -> u32 {
    caller(call).euid
}

/// Whether the caller holds a capability, as the kernel's `capable`.
pub fn capable(call: &Call, cap: u32) -> bool {
    caller(call).capable(cap)
}

/// The effective uid of a process's main thread.
pub fn main_euid(inst: &crate::instance::Instance, proc: &Proc) -> u32 {
    inst.identity.cred(proc.main_cred()).map_or(0, |cred| cred.euid)
}

/// What a virtual node's mode allows the caller. Paths are faccessat's: it checks with
/// the real ids unless asked for AT_EACCESS.
pub fn node_allows(call: &Call, uid: u32, gid: u32, mode: u32, want: u32, effective: bool) -> bool {
    let me = caller(call);
    if effective {
        me.dac_allows(uid, gid, mode, want)
    } else {
        me.access_view().dac_allows(uid, gid, mode, want)
    }
}
